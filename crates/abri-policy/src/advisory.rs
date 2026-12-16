// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Advisory feed: a hash-chained sequence of signed deltas.
//!
//! An advisory carries a sequence number, the hash of its predecessor, the hash of the signed
//! global policy that results from applying its deltas, an issue time, a validity period, the
//! deltas and the signatures of an M-of-N quorum, and optionally a reference to a witnessed
//! checkpoint of the issuers' log that certifies it. The signed message is derived from the body
//! hash, so the signatures cover every field except themselves and the witness reference (which
//! is checked through the witnessed log itself). Application is atomic: any failure leaves the
//! policy unchanged.
//!
//! Signature verification is abstracted behind [`QuorumVerifier`]. [`IssuerQuorum`] builds a
//! quorum from [`IssuerKey`]s, so issuers can sign with authority composites that include
//! SLH-DSA; it refuses an issuer without a hash-based component and an unsafe threshold.

use std::collections::BTreeSet;

use abri_core::enc::decode_exact;
use abri_core::{digest2, AlgId, AlgState, Decoder, Encoder, Family, Group, ImplId};

use crate::error::{PolicyError, Result};
use crate::labels;
use crate::policy::{AuthMode, Policy};
use crate::profile::Profile;

/// Largest tolerated clock skew, in seconds, between an advisory issuer and the verifier.
pub const MAX_SKEW_SECS: u64 = 300;

/// Largest number of deltas in one advisory.
pub const MAX_DELTAS: usize = 1024;

/// Largest number of signatures in one advisory, and of issuers in an [`IssuerQuorum`].
pub const MAX_SIGNATURES: usize = 256;

/// One change to the signed policy carried by an advisory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delta {
    /// Registers a new implementation identity in the given state (and its algorithm in the
    /// same state when the algorithm is new).
    Register {
        /// Implementation.
        id: ImplId,
        /// Initial state.
        state: AlgState,
    },
    /// Moves an implementation identity forward (implementation scope), including to
    /// Compromised. This selects which engine may run; it never changes counting.
    SetState {
        /// Implementation.
        id: ImplId,
        /// Target state, never earlier than the current one.
        to: AlgState,
    },
    /// Moves an algorithm forward (algorithm scope), including to Compromised. This governs
    /// counting, weaving and opening.
    SetAlgState {
        /// Algorithm.
        alg: AlgId,
        /// Target state, never earlier than the current one.
        to: AlgState,
    },
    /// Places a Hold on an implementation identity.
    PlaceHold {
        /// Implementation.
        id: ImplId,
    },
    /// Releases the Holds (advisory and local) on an implementation identity. Reachable only
    /// through an advisory.
    ReleaseHold {
        /// Implementation.
        id: ImplId,
    },
    /// Places a Hold on an algorithm.
    PlaceAlgHold {
        /// Algorithm.
        alg: AlgId,
    },
    /// Releases the Holds (advisory and local) on an algorithm. Reachable only through an
    /// advisory.
    ReleaseAlgHold {
        /// Algorithm.
        alg: AlgId,
    },
    /// Records explicit risk acceptance so a Watch algorithm counts toward floors.
    AcceptRisk {
        /// Implementation whose algorithm is accepted.
        id: ImplId,
    },
    /// Retires an implementation identity: it never runs again and cannot be registered again.
    /// Recovery from a faulty identity is a new identity.
    Retire {
        /// Implementation.
        id: ImplId,
    },
    /// Enables a standby strand so that it is woven.
    EnableStandby {
        /// Algorithm of the standby strand.
        alg: AlgId,
    },
    /// Raises the profile of an intent, by name. The raise is part of the signed policy and
    /// overlays the locally configured intents: an intent's effective profile is the highest of
    /// its configured profile and the raises that name it.
    RaiseProfile {
        /// Intent name.
        intent: String,
        /// New, higher profile.
        to: Profile,
    },
}

impl Delta {
    fn encode(&self, e: &mut Encoder) {
        match self {
            Delta::Register { id, state } => {
                e.put_u8(1);
                id.encode(e);
                e.put_u8(state.code());
            }
            Delta::SetState { id, to } => {
                e.put_u8(2);
                id.encode(e);
                e.put_u8(to.code());
            }
            Delta::PlaceHold { id } => {
                e.put_u8(3);
                id.encode(e);
            }
            Delta::ReleaseHold { id } => {
                e.put_u8(4);
                id.encode(e);
            }
            Delta::AcceptRisk { id } => {
                e.put_u8(5);
                id.encode(e);
            }
            Delta::EnableStandby { alg } => {
                e.put_u8(6).put_u16(alg.code());
            }
            Delta::RaiseProfile { intent, to } => {
                e.put_u8(7).put_str(intent).put_u8(to.code());
            }
            Delta::SetAlgState { alg, to } => {
                e.put_u8(8).put_u16(alg.code()).put_u8(to.code());
            }
            Delta::PlaceAlgHold { alg } => {
                e.put_u8(9).put_u16(alg.code());
            }
            Delta::ReleaseAlgHold { alg } => {
                e.put_u8(10).put_u16(alg.code());
            }
            Delta::Retire { id } => {
                e.put_u8(11);
                id.encode(e);
            }
        }
    }

    fn decode(d: &mut Decoder<'_>) -> Result<Self> {
        fn state(d: &mut Decoder<'_>) -> Result<AlgState> {
            AlgState::from_code(d.get_u8()?).ok_or(PolicyError::Malformed("unknown state code"))
        }
        fn alg(d: &mut Decoder<'_>) -> Result<AlgId> {
            AlgId::from_code(d.get_u16()?).ok_or(PolicyError::Malformed("unknown algorithm"))
        }
        Ok(match d.get_u8()? {
            1 => Delta::Register {
                id: ImplId::decode(d)?,
                state: state(d)?,
            },
            2 => Delta::SetState {
                id: ImplId::decode(d)?,
                to: state(d)?,
            },
            3 => Delta::PlaceHold {
                id: ImplId::decode(d)?,
            },
            4 => Delta::ReleaseHold {
                id: ImplId::decode(d)?,
            },
            5 => Delta::AcceptRisk {
                id: ImplId::decode(d)?,
            },
            6 => Delta::EnableStandby { alg: alg(d)? },
            7 => {
                let intent = d.get_str()?.to_string();
                let code = d.get_u8()?;
                let to = Profile::ALL
                    .into_iter()
                    .find(|p| p.code() == code)
                    .ok_or(PolicyError::Malformed("unknown profile"))?;
                Delta::RaiseProfile { intent, to }
            }
            8 => Delta::SetAlgState {
                alg: alg(d)?,
                to: state(d)?,
            },
            9 => Delta::PlaceAlgHold { alg: alg(d)? },
            10 => Delta::ReleaseAlgHold { alg: alg(d)? },
            11 => Delta::Retire {
                id: ImplId::decode(d)?,
            },
            _ => return Err(PolicyError::Malformed("unknown delta tag")),
        })
    }
}

/// One quorum member's signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisorySignature {
    /// Index of the signer in the quorum, below N.
    pub signer: u16,
    /// Signature bytes, opaque to this crate.
    pub bytes: Vec<u8>,
}

/// Reference to a witnessed checkpoint of the issuers' log that certifies an advisory.
///
/// The reference travels with the advisory outside the signed body, because the checkpoint is
/// cosigned after the advisory is signed. The verifier ([`QuorumVerifier::check_witness`])
/// confirms that the checkpoint is certified by the witnesses and covers the advisory hash at its
/// sequence number, so issuers that show different chains to different clients are detected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessRef {
    /// Identifier of the issuers' log (for example the controller identifier of their key event
    /// log).
    pub log_id: [u8; 64],
    /// Number of the witnessed checkpoint.
    pub checkpoint: u64,
    /// Digest of the witnessed checkpoint body.
    pub digest: [u8; 64],
}

/// Verifies quorum signatures. The implementation owns the key set of the N members.
pub trait QuorumVerifier {
    /// Returns N, the number of quorum members.
    fn signers(&self) -> usize;
    /// Returns M, the number of distinct valid signatures required. The policy requires
    /// `1 <= M <= N` and `2M > N`.
    fn threshold(&self) -> usize;
    /// Returns true when `signature` is member `signer`'s valid signature over `message`.
    fn verify_signer(&self, signer: u16, message: &[u8], signature: &[u8]) -> bool;
    /// Returns the algorithms of the components with which member `signer` signs, when the
    /// verifier knows them. The default, `None`, declares nothing: such signatures count only
    /// in composite mode and only while the policy does not require hash-based issuers.
    fn signer_algs(&self, signer: u16) -> Option<Vec<AlgId>> {
        let _ = signer;
        None
    }
    /// Returns true when `witness` names a checkpoint of the issuers' log that the witnesses
    /// certified and that covers the advisory hash `advisory_hash` at sequence `seq`. The
    /// default refuses every reference, so a verifier that cannot check witnesses fails closed.
    fn check_witness(&self, advisory_hash: &[u8; 64], seq: u64, witness: &WitnessRef) -> bool {
        let _ = (advisory_hash, seq, witness);
        false
    }
}

/// Verifying key of one advisory issuer, for example an authority composite of ML-DSA,
/// ECDSA P-384 and SLH-DSA from `abri-sig`.
pub trait IssuerKey {
    /// Returns the algorithms of the components, all of which must verify.
    fn algs(&self) -> Vec<AlgId>;
    /// Returns true when `signature` is a valid signature over `message` under this key, with the
    /// context string [`labels::ADVISORY_SIG`].
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool;
    /// Returns the encoded verifying key, by which [`IssuerQuorum::new`] refuses a key listed
    /// twice.
    fn verifying_key(&self) -> Vec<u8>;
}

/// An M-of-N quorum of [`IssuerKey`]s; member `i` is `issuers[i]`.
pub struct IssuerQuorum {
    issuers: Vec<Box<dyn IssuerKey + Send + Sync>>,
    threshold: usize,
}

impl IssuerQuorum {
    /// Creates a quorum.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::WeakQuorum`] unless `1 <= threshold <= N <= MAX_SIGNATURES` and
    /// `2 * threshold > N` (any two quorums then share a member), and
    /// [`PolicyError::InvalidIssuer`] for an issuer key without a hash-based component or for a
    /// verifying key listed twice (one key would count as two members).
    pub fn new(issuers: Vec<Box<dyn IssuerKey + Send + Sync>>, threshold: usize) -> Result<Self> {
        check_quorum(threshold, issuers.len())?;
        if issuers.len() > MAX_SIGNATURES {
            return Err(PolicyError::WeakQuorum {
                threshold,
                signers: issuers.len(),
            });
        }
        if issuers
            .iter()
            .any(|k| !k.algs().iter().any(|a| a.family() == Family::HashBased))
        {
            return Err(PolicyError::InvalidIssuer(
                "an advisory issuer key needs a hash-based component",
            ));
        }
        let mut keys: Vec<Vec<u8>> = issuers.iter().map(|k| k.verifying_key()).collect();
        keys.sort();
        if keys.windows(2).any(|w| w[0] == w[1]) {
            return Err(PolicyError::InvalidIssuer(
                "an advisory issuer key is listed twice",
            ));
        }
        Ok(Self { issuers, threshold })
    }
}

impl QuorumVerifier for IssuerQuorum {
    fn signers(&self) -> usize {
        self.issuers.len()
    }

    fn threshold(&self) -> usize {
        self.threshold
    }

    fn verify_signer(&self, signer: u16, message: &[u8], signature: &[u8]) -> bool {
        self.issuers
            .get(usize::from(signer))
            .is_some_and(|k| k.verify(message, signature))
    }

    fn signer_algs(&self, signer: u16) -> Option<Vec<AlgId>> {
        self.issuers.get(usize::from(signer)).map(|k| k.algs())
    }
}

/// Returns an error unless `1 <= m <= n` and `2m > n`.
fn check_quorum(m: usize, n: usize) -> Result<()> {
    if m == 0 || m > n || m.saturating_mul(2) <= n {
        return Err(PolicyError::WeakQuorum {
            threshold: m,
            signers: n,
        });
    }
    Ok(())
}

/// A signed policy advisory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advisory {
    /// Sequence number; the first advisory is 1.
    pub seq: u64,
    /// Hash of the previous advisory (zeros for the first).
    pub prev_hash: [u8; 64],
    /// State hash of the signed global policy after applying `deltas`.
    pub policy_hash: [u8; 64],
    /// Issue time, Unix seconds.
    pub issued_at: u64,
    /// Validity period in seconds from `issued_at`.
    pub valid_secs: u64,
    /// Changes to apply, in order.
    pub deltas: Vec<Delta>,
    /// Quorum signatures over [`Advisory::signing_message`].
    pub signatures: Vec<AdvisorySignature>,
    /// Optional reference to a witnessed checkpoint of the issuers' log that certifies this
    /// advisory; not covered by the signatures (see [`WitnessRef`]).
    pub witness: Option<WitnessRef>,
}

impl Advisory {
    /// Creates an unsigned advisory that extends `policy` with `deltas`, with its policy hash
    /// filled in and no witness reference.
    ///
    /// # Errors
    ///
    /// Returns the first delta error.
    pub fn new(
        policy: &Policy,
        deltas: Vec<Delta>,
        issued_at: u64,
        valid_secs: u64,
    ) -> Result<Self> {
        let mut a = Self {
            seq: policy.seq().saturating_add(1),
            prev_hash: policy.head(),
            policy_hash: [0u8; 64],
            issued_at,
            valid_secs,
            deltas,
            signatures: Vec::new(),
            witness: None,
        };
        a.seal_policy_hash(policy)?;
        Ok(a)
    }

    fn encode_body(&self, e: &mut Encoder) {
        e.put_u64(self.seq)
            .put_bytes(&self.prev_hash)
            .put_bytes(&self.policy_hash);
        e.put_u64(self.issued_at).put_u64(self.valid_secs);
        e.put_u32(self.deltas.len() as u32);
        for d in &self.deltas {
            d.encode(e);
        }
    }

    /// Returns the canonical body encoding (everything except signatures and witness).
    pub fn body_bytes(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        self.encode_body(&mut e);
        e.finish()
    }

    /// Returns the advisory hash that links the chain.
    pub fn hash(&self) -> [u8; 64] {
        digest2(labels::ADVISORY, &[&self.body_bytes()])
    }

    /// Returns the message that quorum members sign.
    pub fn signing_message(&self) -> [u8; 64] {
        digest2(labels::ADVISORY_SIG, &[&self.hash()])
    }

    /// Returns the canonical encoding: body, signatures, then the optional witness reference.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        self.encode_body(&mut e);
        e.put_u32(self.signatures.len() as u32);
        for s in &self.signatures {
            e.put_u16(s.signer).put_bytes(&s.bytes);
        }
        match &self.witness {
            None => {
                e.put_bool(false);
            }
            Some(w) => {
                e.put_bool(true)
                    .put_bytes(&w.log_id)
                    .put_u64(w.checkpoint)
                    .put_bytes(&w.digest);
            }
        }
        e.finish()
    }

    /// Decodes an advisory strictly.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::Malformed`] for truncated, oversized, non-canonical or trailing input.
    pub fn decode(input: &[u8]) -> Result<Self> {
        decode_exact(input, |d| {
            let seq = d.get_u64()?;
            let prev_hash = d.get_array::<64>()?;
            let policy_hash = d.get_array::<64>()?;
            let issued_at = d.get_u64()?;
            let valid_secs = d.get_u64()?;
            let n = d.get_u32()? as usize;
            if n > MAX_DELTAS {
                return Err(abri_core::Error::NonCanonical("too many deltas"));
            }
            let mut deltas = Vec::with_capacity(n);
            for _ in 0..n {
                deltas.push(
                    Delta::decode(d).map_err(|_| abri_core::Error::NonCanonical("bad delta"))?,
                );
            }
            let m = d.get_u32()? as usize;
            if m > MAX_SIGNATURES {
                return Err(abri_core::Error::NonCanonical("too many signatures"));
            }
            let mut signatures = Vec::with_capacity(m);
            for _ in 0..m {
                signatures.push(AdvisorySignature {
                    signer: d.get_u16()?,
                    bytes: d.get_bytes()?.to_vec(),
                });
            }
            let witness = if d.get_bool()? {
                Some(WitnessRef {
                    log_id: d.get_array::<64>()?,
                    checkpoint: d.get_u64()?,
                    digest: d.get_array::<64>()?,
                })
            } else {
                None
            };
            Ok(Advisory {
                seq,
                prev_hash,
                policy_hash,
                issued_at,
                valid_secs,
                deltas,
                signatures,
                witness,
            })
        })
        .map_err(|_| PolicyError::Malformed("canonical encoding"))
    }

    /// Fills `policy_hash` from the signed policy that results from applying the deltas to
    /// `policy`. Used by advisory authors. Local intents and automation do not enter the hash.
    ///
    /// # Errors
    ///
    /// Returns the first delta error.
    pub fn seal_policy_hash(&mut self, policy: &Policy) -> Result<()> {
        let mut next = policy.clone();
        for d in &self.deltas {
            next.apply_delta(d)?;
        }
        self.policy_hash = next.state_hash();
        Ok(())
    }
}

impl Policy {
    /// Returns true when a signature by `signer` may count toward the quorum: its declared
    /// components include a hash-based algorithm that is not Compromised, or, when nothing is
    /// declared, the policy is in composite mode and does not require hash-based issuers.
    fn signer_acceptable(&self, quorum: &dyn QuorumVerifier, signer: u16) -> bool {
        match quorum.signer_algs(signer) {
            Some(algs) => algs.iter().any(|a| {
                a.family() == Family::HashBased
                    && a.group() != Group::Ec256
                    && matches!(self.registry.alg_state(*a), Some(s) if s < AlgState::Compromised)
            }),
            None => !self.hash_based_issuers && self.auth_mode() == AuthMode::Composite,
        }
    }

    /// Verifies and applies `adv` at time `now`, atomically.
    ///
    /// Checks, in order, the cheap ones first:
    ///
    /// 1. sequence and chain link, and the size limits;
    /// 2. the quorum parameters: `1 <= M <= N` and `2M > N`, so two quorums always share a
    ///    member;
    /// 3. the signer indices: an index outside the quorum or repeated rejects the advisory before
    ///    any signature is verified;
    /// 4. the issue time (not in the future beyond [`MAX_SKEW_SECS`], not before the previous
    ///    advisory);
    /// 5. the signatures, in order, stopping as soon as M have verified; a signature counts only
    ///    when its signer is acceptable (in worst-case mode, or when hash-based issuers are
    ///    required, the signer must sign with a hash-based component that is not Compromised);
    /// 6. the witness reference, when the advisory carries one or the policy requires one;
    /// 7. each delta (forward-only states, raise-only profiles) and the resulting hash of the
    ///    signed global policy.
    ///
    /// On success the chain head and freshness advance. The local overlay (intents, automation
    /// Holds, standby strands and raises) is kept and is not part of the hash.
    ///
    /// # Errors
    ///
    /// Returns the first failing check as a [`PolicyError`]; the policy is unchanged.
    pub fn apply_advisory(
        &mut self,
        adv: &Advisory,
        quorum: &dyn QuorumVerifier,
        now: u64,
    ) -> Result<()> {
        if adv.seq != self.seq.saturating_add(1) {
            return Err(PolicyError::BadSequence {
                got: adv.seq,
                head: self.seq,
            });
        }
        if !abri_core::ct_eq(&adv.prev_hash, &self.head) {
            return Err(PolicyError::BadChain);
        }
        if adv.deltas.len() > MAX_DELTAS || adv.signatures.len() > MAX_SIGNATURES {
            return Err(PolicyError::Malformed("advisory too large"));
        }
        let n = quorum.signers();
        let m = quorum.threshold();
        check_quorum(m, n)?;
        let mut seen = BTreeSet::new();
        for s in &adv.signatures {
            if usize::from(s.signer) >= n || !seen.insert(s.signer) {
                return Err(PolicyError::BadSigner(s.signer));
            }
        }
        if adv.issued_at > now.saturating_add(MAX_SKEW_SECS) {
            return Err(PolicyError::IssuedInFuture);
        }
        // Advisory issue times are monotone along the chain. The first advisory may predate
        // local genesis (a node deployed after the chain started); it is accepted, and the
        // freshness update below keeps it from moving `valid_until` backwards.
        if self.seq > 0 && adv.issued_at < self.last_adv_issued_at {
            return Err(PolicyError::IssuedBackward);
        }
        let msg = adv.signing_message();
        let mut valid = 0usize;
        for s in &adv.signatures {
            if valid >= m {
                break;
            }
            if self.signer_acceptable(quorum, s.signer)
                && quorum.verify_signer(s.signer, &msg, &s.bytes)
            {
                valid += 1;
            }
        }
        if valid < m {
            return Err(PolicyError::QuorumNotReached { valid, needed: m });
        }
        if adv.witness.is_some() || self.witness_required {
            let w = adv.witness.as_ref().ok_or(PolicyError::WitnessRequired)?;
            if !quorum.check_witness(&adv.hash(), adv.seq, w) {
                return Err(PolicyError::WitnessInvalid);
            }
        }
        let before = self.base_of();
        let mut next = self.clone();
        for d in &adv.deltas {
            next.apply_delta(d)?;
        }
        if !abri_core::ct_eq(&next.state_hash(), &adv.policy_hash) {
            return Err(PolicyError::PolicyHashMismatch);
        }
        next.record_applied(&before, adv);
        next.seq = adv.seq;
        next.head = adv.hash();
        next.last_adv_issued_at = adv.issued_at;
        next.issued_at = self.issued_at.max(adv.issued_at);
        next.valid_secs = adv.valid_secs;
        *self = next;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::policy::{SealContext, Staleness};
    use crate::registry::strand_ids;
    use std::cell::Cell;

    /// Toy quorum: member i signs with a tag derived from its index. Offers no security.
    pub(crate) struct ToyQuorum {
        pub n: usize,
        pub m: usize,
    }

    pub(crate) fn tag(signer: u16, msg: &[u8]) -> Vec<u8> {
        digest2("ABRI-TEST-TOY-SIG-v1", &[&signer.to_be_bytes(), msg]).to_vec()
    }

    impl QuorumVerifier for ToyQuorum {
        fn signers(&self) -> usize {
            self.n
        }
        fn threshold(&self) -> usize {
            self.m
        }
        fn verify_signer(&self, signer: u16, message: &[u8], signature: &[u8]) -> bool {
            signature == tag(signer, message).as_slice()
        }
    }

    pub(crate) fn sign(adv: &mut Advisory, signers: &[u16]) {
        let msg = adv.signing_message();
        adv.signatures = signers
            .iter()
            .map(|s| AdvisorySignature {
                signer: *s,
                bytes: tag(*s, &msg),
            })
            .collect();
    }

    const T0: u64 = 1_800_000_000;
    const Q: ToyQuorum = ToyQuorum { n: 5, m: 3 };

    fn base() -> Policy {
        let mut p = Policy::standard(T0, 1000);
        p.load_intents_toml("[[intent]]\nname='x'\nprofile='compact'\nsecrecy_years=1\n")
            .unwrap();
        p
    }

    fn mk(p: &Policy, deltas: Vec<Delta>, at: u64) -> Advisory {
        let mut a = Advisory::new(p, deltas, at, 5000).unwrap();
        sign(&mut a, &[0, 2, 4]);
        a
    }

    fn hqc() -> ImplId {
        ImplId::new(AlgId::Hqc3, strand_ids::HQC.0, strand_ids::HQC.1)
    }

    #[test]
    fn applies_a_chain_and_extends_freshness() {
        let mut p = base();
        let a1 = mk(
            &p,
            vec![Delta::SetAlgState {
                alg: AlgId::Hqc3,
                to: AlgState::Active,
            }],
            T0 + 10,
        );
        p.apply_advisory(&a1, &Q, T0 + 10).unwrap();
        assert_eq!((p.seq(), p.head()), (1, a1.hash()));
        assert_eq!(p.registry().alg_state(AlgId::Hqc3), Some(AlgState::Active));
        assert_eq!(
            p.staleness(T0 + 5000),
            Staleness::Fresh,
            "validity restarts at the advisory"
        );
        let a2 = mk(&p, vec![Delta::PlaceHold { id: hqc() }], T0 + 20);
        p.apply_advisory(&a2, &Q, T0 + 20).unwrap();
        assert_eq!(p.seq(), 2);
        assert!(p.registry().alg_held(AlgId::Hqc3));
        assert!(p
            .check_seal(
                "x",
                T0 + 30,
                &SealContext {
                    secret_strand: true
                }
            )
            .is_ok());
    }

    #[test]
    fn rejects_bad_sequence_chain_and_replay() {
        let mut p = base();
        let a1 = mk(&p, vec![], T0 + 1);
        p.apply_advisory(&a1, &Q, T0 + 1).unwrap();
        assert!(matches!(
            p.apply_advisory(&a1, &Q, T0 + 1),
            Err(PolicyError::BadSequence { got: 1, head: 1 })
        ));
        let mut skip = mk(&p, vec![], T0 + 2);
        skip.seq = 3;
        sign(&mut skip, &[0, 1, 2]);
        assert!(matches!(
            p.apply_advisory(&skip, &Q, T0 + 2),
            Err(PolicyError::BadSequence { .. })
        ));
        let mut fork = mk(&p, vec![], T0 + 2);
        fork.prev_hash = [9; 64];
        sign(&mut fork, &[0, 1, 2]);
        assert_eq!(
            p.apply_advisory(&fork, &Q, T0 + 2),
            Err(PolicyError::BadChain)
        );
    }

    #[test]
    fn quorum_rules() {
        let p0 = base();
        let msgless = |signers: &[u16]| {
            let mut a = mk(&p0, vec![], T0 + 1);
            sign(&mut a, signers);
            a
        };
        let mut p = p0.clone();
        assert!(matches!(
            p.apply_advisory(&msgless(&[0, 1]), &Q, T0),
            Err(PolicyError::QuorumNotReached {
                valid: 2,
                needed: 3
            })
        ));
        // Repeated and out-of-range signer indices reject the advisory.
        assert_eq!(
            p.apply_advisory(&msgless(&[1, 2, 1]), &Q, T0),
            Err(PolicyError::BadSigner(1))
        );
        assert_eq!(
            p.apply_advisory(&msgless(&[0, 1, 9]), &Q, T0),
            Err(PolicyError::BadSigner(9))
        );
        // A corrupted signature does not count.
        let mut a = msgless(&[0, 1, 2]);
        a.signatures[2].bytes[0] ^= 1;
        assert!(p.apply_advisory(&a, &Q, T0).is_err());
        // Signatures bind the body: changing a delta invalidates them.
        let mut a = msgless(&[0, 1, 2]);
        a.deltas.push(Delta::PlaceHold { id: hqc() });
        assert!(matches!(
            p.apply_advisory(&a, &Q, T0),
            Err(PolicyError::QuorumNotReached { .. })
        ));
        // Unsafe thresholds are refused: two disjoint quorums must be impossible.
        for (n, m) in [(4, 2), (5, 0), (3, 4), (2, 1)] {
            assert_eq!(
                p.apply_advisory(&msgless(&[0]), &ToyQuorum { n, m }, T0),
                Err(PolicyError::WeakQuorum {
                    threshold: m,
                    signers: n
                })
            );
        }
        assert!(p.apply_advisory(&msgless(&[0, 1, 2]), &Q, T0).is_ok());
        assert_eq!(p0.seq(), 0);
    }

    struct Counting {
        calls: Cell<usize>,
    }

    impl QuorumVerifier for Counting {
        fn signers(&self) -> usize {
            5
        }
        fn threshold(&self) -> usize {
            3
        }
        fn verify_signer(&self, signer: u16, message: &[u8], signature: &[u8]) -> bool {
            self.calls.set(self.calls.get() + 1);
            signature == tag(signer, message).as_slice()
        }
    }

    #[test]
    fn verification_stops_at_the_threshold() {
        let mut p = base();
        let a = {
            let mut a = mk(&p, vec![], T0 + 1);
            sign(&mut a, &[0, 1, 2, 3, 4]);
            a
        };
        let q = Counting {
            calls: Cell::new(0),
        };
        p.apply_advisory(&a, &q, T0 + 1).unwrap();
        assert_eq!(q.calls.get(), 3);
    }

    struct Issuer {
        algs: Vec<AlgId>,
        index: u16,
    }

    impl IssuerKey for Issuer {
        fn algs(&self) -> Vec<AlgId> {
            self.algs.clone()
        }
        fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
            signature == tag(self.index, message).as_slice()
        }
        fn verifying_key(&self) -> Vec<u8> {
            self.index.to_be_bytes().to_vec()
        }
    }

    fn issuers(algs: &[AlgId], n: u16) -> Vec<Box<dyn IssuerKey + Send + Sync>> {
        (0..n)
            .map(|index| {
                Box::new(Issuer {
                    algs: algs.to_vec(),
                    index,
                }) as Box<dyn IssuerKey + Send + Sync>
            })
            .collect()
    }

    #[test]
    fn issuer_quorum_needs_hash_based_keys_and_a_safe_threshold() {
        let authority = [AlgId::MlDsa65, AlgId::EcdsaP384, AlgId::SlhDsaSha2_128s];
        let operational = [AlgId::MlDsa65, AlgId::EcdsaP384];
        assert!(matches!(
            IssuerQuorum::new(issuers(&operational, 3), 2),
            Err(PolicyError::InvalidIssuer(_))
        ));
        assert!(matches!(
            IssuerQuorum::new(issuers(&authority, 4), 2),
            Err(PolicyError::WeakQuorum { .. })
        ));
        // One key listed twice would count as two members.
        let mut twice = issuers(&authority, 2);
        twice.push(Box::new(Issuer {
            algs: authority.to_vec(),
            index: 0,
        }));
        assert!(matches!(
            IssuerQuorum::new(twice, 2),
            Err(PolicyError::InvalidIssuer(_))
        ));
        let q = IssuerQuorum::new(issuers(&authority, 3), 2).unwrap();
        assert_eq!(q.signer_algs(1), Some(authority.to_vec()));
        let mut p = base();
        p.set_require_hash_based_issuers(true);
        let mut a = mk(&p, vec![], T0 + 1);
        sign(&mut a, &[0, 2]);
        // A declared-nothing quorum no longer counts once hash-based issuers are required.
        assert!(matches!(
            p.clone()
                .apply_advisory(&a, &ToyQuorum { n: 3, m: 2 }, T0 + 1),
            Err(PolicyError::QuorumNotReached { valid: 0, .. })
        ));
        p.apply_advisory(&a, &q, T0 + 1).unwrap();
        assert_eq!(p.seq(), 1);
    }

    #[test]
    fn worst_case_mode_requires_a_holding_hash_based_signer() {
        let mut p = base();
        let lattice_ec = [
            AlgId::MlKem768,
            AlgId::MlKem1024,
            AlgId::FrodoKem976,
            AlgId::FrodoKem1344,
            AlgId::MlDsa65,
            AlgId::MlDsa87,
            AlgId::EcdsaP384,
            AlgId::P384Ecdh,
        ];
        let deltas = lattice_ec
            .iter()
            .map(|alg| Delta::SetAlgState {
                alg: *alg,
                to: AlgState::Compromised,
            })
            .collect();
        let a = mk(&p, deltas, T0 + 1);
        p.apply_advisory(&a, &Q, T0 + 1).unwrap();
        assert_eq!(p.auth_mode(), AuthMode::WorstCase);
        // Operational composites (declared or not) cannot move the chain any more.
        let a2 = mk(&p, vec![], T0 + 2);
        assert!(matches!(
            p.clone().apply_advisory(&a2, &Q, T0 + 2),
            Err(PolicyError::QuorumNotReached { valid: 0, .. })
        ));
        let authority = [AlgId::MlDsa65, AlgId::EcdsaP384, AlgId::SlhDsaSha2_128s];
        let q = IssuerQuorum::new(issuers(&authority, 5), 3).unwrap();
        p.clone().apply_advisory(&a2, &q, T0 + 2).unwrap();
        // Once SLH-DSA-SHA2-128s falls too, those issuers do not count either.
        let mut broken = p.clone();
        broken
            .apply_delta(&Delta::SetAlgState {
                alg: AlgId::SlhDsaSha2_128s,
                to: AlgState::Compromised,
            })
            .unwrap();
        assert!(matches!(
            broken.apply_advisory(&a2, &q, T0 + 2),
            Err(PolicyError::QuorumNotReached { .. })
        ));
    }

    struct Witnessed;

    impl QuorumVerifier for Witnessed {
        fn signers(&self) -> usize {
            5
        }
        fn threshold(&self) -> usize {
            3
        }
        fn verify_signer(&self, signer: u16, message: &[u8], signature: &[u8]) -> bool {
            signature == tag(signer, message).as_slice()
        }
        fn check_witness(&self, h: &[u8; 64], seq: u64, w: &WitnessRef) -> bool {
            w.digest == *h && w.checkpoint == seq
        }
    }

    #[test]
    fn witness_reference_is_checked_when_present_or_required() {
        let mut p = base();
        let mut a = mk(&p, vec![], T0 + 1);
        let good = WitnessRef {
            log_id: [1; 64],
            checkpoint: 1,
            digest: a.hash(),
        };
        // A verifier that cannot check witnesses fails closed on a reference.
        a.witness = Some(good.clone());
        assert_eq!(
            p.clone().apply_advisory(&a, &Q, T0 + 1),
            Err(PolicyError::WitnessInvalid)
        );
        a.witness = Some(WitnessRef {
            checkpoint: 7,
            ..good.clone()
        });
        assert_eq!(
            p.clone().apply_advisory(&a, &Witnessed, T0 + 1),
            Err(PolicyError::WitnessInvalid)
        );
        p.set_witness_required(true);
        a.witness = None;
        assert_eq!(
            p.clone().apply_advisory(&a, &Witnessed, T0 + 1),
            Err(PolicyError::WitnessRequired)
        );
        a.witness = Some(good);
        assert_eq!(Advisory::decode(&a.encode()).unwrap(), a);
        p.apply_advisory(&a, &Witnessed, T0 + 1).unwrap();
        assert_eq!(p.seq(), 1);
    }

    #[test]
    fn local_intents_do_not_break_the_feed() {
        // Two clients with different local intents accept the same advisory.
        let mut a = base();
        let mut b = Policy::standard(T0, 1000);
        b.load_intents_toml("[[intent]]\nname='other'\nprofile='maximum'\nsecrecy_years=30\n")
            .unwrap();
        b.set_grace(1);
        b.apply_safe(&crate::detector::SafeAction::PlaceHold { id: hqc() })
            .unwrap();
        let adv = mk(
            &a,
            vec![
                Delta::SetAlgState {
                    alg: AlgId::Hqc3,
                    to: AlgState::Active,
                },
                Delta::RaiseProfile {
                    intent: "x".into(),
                    to: Profile::Default,
                },
            ],
            T0 + 1,
        );
        a.apply_advisory(&adv, &Q, T0 + 1).unwrap();
        b.apply_advisory(&adv, &Q, T0 + 1).unwrap();
        assert_eq!(a.state_hash(), b.state_hash());
        assert_eq!(a.intent("x").unwrap().profile, Profile::Default);
        assert!(b.intent("x").is_none());
        assert!(b.registry().alg_held(AlgId::Hqc3), "automation Hold kept");
    }

    #[test]
    fn policy_hash_deltas_time_and_atomicity() {
        let mut p = base();
        let before = p.clone();
        // Wrong policy hash.
        let mut a = mk(&p, vec![Delta::PlaceHold { id: hqc() }], T0 + 1);
        a.policy_hash[0] ^= 1;
        sign(&mut a, &[0, 1, 2]);
        assert_eq!(
            p.apply_advisory(&a, &Q, T0 + 1),
            Err(PolicyError::PolicyHashMismatch)
        );
        // A backward state change fails and the earlier delta in the same advisory is not kept.
        let mut a = mk(
            &p,
            vec![Delta::SetAlgState {
                alg: AlgId::Hqc3,
                to: AlgState::Watch,
            }],
            T0 + 1,
        );
        a.deltas.push(Delta::SetAlgState {
            alg: AlgId::Hqc3,
            to: AlgState::Candidate,
        });
        sign(&mut a, &[0, 1, 2]);
        assert!(matches!(
            p.apply_advisory(&a, &Q, T0 + 1),
            Err(PolicyError::StateRegression { .. })
        ));
        // Issued in the future.
        let a = mk(&p, vec![], T0 + 10_000);
        assert_eq!(
            p.apply_advisory(&a, &Q, T0),
            Err(PolicyError::IssuedInFuture)
        );
        assert_eq!(p, before, "failed advisories change nothing");
        // Issue time cannot move backward once a chain exists.
        let a1 = mk(&p, vec![], T0 + 100);
        p.apply_advisory(&a1, &Q, T0 + 100).unwrap();
        let a2 = mk(&p, vec![], T0 + 50);
        assert_eq!(
            p.apply_advisory(&a2, &Q, T0 + 100),
            Err(PolicyError::IssuedBackward)
        );
        // Lowering a profile is refused.
        let mut up = base();
        let raise = mk(
            &up,
            vec![Delta::RaiseProfile {
                intent: "x".into(),
                to: Profile::Maximum,
            }],
            T0 + 1,
        );
        up.apply_advisory(&raise, &Q, T0 + 1).unwrap();
        let mut lower = Advisory {
            deltas: vec![Delta::RaiseProfile {
                intent: "x".into(),
                to: Profile::Compact,
            }],
            ..mk(&up, vec![], T0 + 2)
        };
        lower.policy_hash = up.state_hash();
        sign(&mut lower, &[0, 1, 2]);
        assert!(matches!(
            up.apply_advisory(&lower, &Q, T0 + 2),
            Err(PolicyError::ProfileLowered { .. })
        ));
    }

    #[test]
    fn encoding_round_trips_and_is_strict() {
        let p = base();
        let a = mk(
            &p,
            vec![
                Delta::Register {
                    id: ImplId::new(AlgId::MlKem768, "new", 2),
                    state: AlgState::Candidate,
                },
                Delta::SetState {
                    id: hqc(),
                    to: AlgState::Watch,
                },
                Delta::SetAlgState {
                    alg: AlgId::Hqc3,
                    to: AlgState::Active,
                },
                Delta::PlaceHold { id: hqc() },
                Delta::ReleaseHold { id: hqc() },
                Delta::PlaceAlgHold { alg: AlgId::Hqc3 },
                Delta::ReleaseAlgHold { alg: AlgId::Hqc3 },
                Delta::AcceptRisk {
                    id: ImplId::new(
                        AlgId::McEliece6960119,
                        strand_ids::MCELIECE.0,
                        strand_ids::MCELIECE.1,
                    ),
                },
                Delta::EnableStandby {
                    alg: AlgId::McEliece6960119,
                },
                Delta::RaiseProfile {
                    intent: "x".into(),
                    to: Profile::Default,
                },
                Delta::Retire {
                    id: ImplId::new(AlgId::MlKem768, "new", 2),
                },
            ],
            T0,
        );
        let bytes = a.encode();
        assert_eq!(Advisory::decode(&bytes).unwrap(), a);
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(Advisory::decode(&trailing).is_err());
        for cut in [0, 1, bytes.len() / 2, bytes.len() - 1] {
            assert!(Advisory::decode(&bytes[..cut]).is_err(), "cut {cut}");
        }
        assert!(Advisory::decode(&[]).is_err());
    }

    /// Report 1 item 3 and report 3 H5: a correctly signed but wrong advisory (a Classic McEliece
    /// Compromised, certified in a thief's window) is withdrawn by an erratum; only what that
    /// advisory alone caused is rolled back, later advisories and the local overlay stay.
    #[test]
    fn forged_compromised_advisory_is_rolled_back_by_an_erratum() {
        let mut p = base();
        let a1 = mk(
            &p,
            vec![Delta::SetAlgState {
                alg: AlgId::Hqc3,
                to: AlgState::Active,
            }],
            T0 + 10,
        );
        p.apply_advisory(&a1, &Q, T0 + 10).unwrap();
        let before_forgery = p.state_hash();
        let forged = mk(
            &p,
            vec![
                Delta::SetAlgState {
                    alg: AlgId::McEliece6960119,
                    to: AlgState::Compromised,
                },
                Delta::SetAlgState {
                    alg: AlgId::Hqc3,
                    to: AlgState::Deprecated,
                },
            ],
            T0 + 20,
        );
        p.apply_advisory(&forged, &Q, T0 + 20).unwrap();
        // A later, genuine advisory moves HQC further; it does not depend on ML-KEM.
        let later = mk(
            &p,
            vec![Delta::SetAlgState {
                alg: AlgId::Hqc3,
                to: AlgState::Deprecated,
            }],
            T0 + 30,
        );
        p.apply_advisory(&later, &Q, T0 + 30).unwrap();
        let local = hqc();
        p.apply_safe(&crate::detector::SafeAction::PlaceHold { id: local.clone() })
            .unwrap();
        assert_eq!(
            p.registry().alg_state(AlgId::McEliece6960119),
            Some(AlgState::Compromised)
        );
        let w = p.withdraw_advisory(&forged.hash()).unwrap();
        assert_eq!((w.seq, w.deltas, w.state_changed), (2, 2, true));
        assert_eq!(
            p.registry().alg_state(AlgId::McEliece6960119),
            Some(AlgState::Watch)
        );
        // Deprecated stays: advisory 3 set it too.
        assert_eq!(
            p.registry().alg_state(AlgId::Hqc3),
            Some(AlgState::Deprecated)
        );
        assert_ne!(p.state_hash(), before_forgery);
        assert!(p.registry().get(&local).is_some_and(|e| e.local_hold));
        // The chain is untouched, and a second withdrawal or an unknown hash is refused.
        assert_eq!((p.seq(), p.head()), (3, later.hash()));
        assert!(p.withdraw_advisory(&forged.hash()).is_err());
        assert!(p.withdraw_advisory(&[9; 64]).is_err());
    }

    #[test]
    fn early_first_advisory_does_not_backdate_freshness() {
        // Genesis at T0 with 1000 s validity. The chain's first advisory predates genesis.
        let mut p = base();
        let before = p.valid_until();
        let a1 = mk(&p, vec![], T0 - 10_000);
        p.apply_advisory(&a1, &Q, T0).unwrap();
        assert!(
            p.valid_until() >= before,
            "an advisory issued before local genesis must not shorten freshness"
        );
        assert_eq!(p.valid_until(), T0 + 5000);
        // A catch-up advisory issued after a1 but still before genesis is accepted.
        let a2 = mk(&p, vec![], T0 - 5_000);
        p.apply_advisory(&a2, &Q, T0).unwrap();
        assert_eq!(p.seq(), 2);
        // Going backwards relative to the last advisory is still refused.
        let a3 = mk(&p, vec![], T0 - 6_000);
        assert_eq!(
            p.apply_advisory(&a3, &Q, T0),
            Err(PolicyError::IssuedBackward)
        );
    }
}
