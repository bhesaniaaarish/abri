// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Key events and their canonical encodings.
//!
//! Event kinds: inception, delegation (a delegate key or an advisory-issuer key), primary
//! escape, reserve escape, bundle certification, revocation of a certified bundle or
//! delegation, witness-set rotation, and advisory head.
//!
//! A lifeboat is committed as `C = SHA3-512(X) || SHA-512(X)` over
//!
//! ```text
//! X = enc(KEL_LIFEBOAT, controller, chain, generation, index, family_list,
//!         successor authority public key, LMS public key, salt)
//! ```
//!
//! At the lifeboat ceremony the one-time LMS key signs exactly one escape statement
//!
//! ```text
//! S = enc(KEL_ESCAPE, controller_id, chain, generation, index,
//!         digest2(KEL_SUCCESSOR, [successor public key]), next primary commit, next reserve commit)
//! ```
//!
//! which depends on no sequence number, previous digest or other log state, and is then
//! destroyed. An escape event reveals `X` and the next commitments; its
//! [`SignedEvent::escape_signature`] is the ceremony LMS signature over `S`, and its
//! [`SignedEvent::signature`] is a signature by the committed successor authority key over the
//! event digest (which covers `seq` and `prev`). The new authority key is the committed
//! successor. An escape that loses a race against a competing event is re-signed by the
//! successor key only, so no one-time key ever signs twice.

use abri_core::enc::{decode_exact, Decoder, Encoder};
use abri_core::{digest2, Error as CoreError};
use abri_sig::SignatureScheme;

use crate::error::{KelError, Result};
use crate::labels;
use crate::types::{
    get_families, put_families, BundleKind, Cadence, Chain, Commitment, ControllerId,
    DelegationKind, FamilyList, LifeboatCommit, Position, WitnessConfig, DIGEST_LEN, SALT_LEN,
};

/// Content of the inception event.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Inception {
    /// Verifying key of the first authority key.
    pub authority: Vec<u8>,
    /// Primary lifeboat commitment, at position `(0, 0)`.
    pub primary: LifeboatCommit,
    /// Reserve lifeboat commitment, at position `(0, 1)`.
    pub reserve: LifeboatCommit,
    /// The witness set.
    pub witnesses: WitnessConfig,
    /// Witness period `P` and checkpoint validity `V`.
    pub cadence: Cadence,
    /// Reserve escape delay `D`, counted in certified checkpoints from the first certified
    /// checkpoint that covers the reserve escape (at least two).
    pub reserve_delay: u32,
}

/// The lifeboat encoding `X`, revealed by an escape.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LifeboatReveal {
    /// The controller the lifeboat belongs to; [`ControllerId::ZERO`] for the two lifeboats
    /// committed in the inception event, whose digest is the controller identifier.
    pub controller: ControllerId,
    /// Chain of the lifeboat.
    pub chain: Chain,
    /// Position of the lifeboat.
    pub position: Position,
    /// Component algorithms of the successor authority key.
    pub families: FamilyList,
    /// Verifying key of the successor authority key, installed when the escape takes effect.
    pub successor: Vec<u8>,
    /// The 56-byte one-time LMS public key.
    pub lms_key: Vec<u8>,
    /// 32 random bytes.
    pub salt: [u8; SALT_LEN],
}

impl LifeboatReveal {
    /// The canonical encoding `X`.
    ///
    /// # Panics
    ///
    /// Panics when the family list holds more than 255 algorithms (no accepted list does).
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_str(labels::LIFEBOAT)
            .put_bytes(&self.controller.0)
            .put_u8(self.chain.code());
        self.position.encode(&mut e);
        put_families(&mut e, &self.families);
        e.put_bytes(&self.successor)
            .put_bytes(&self.lms_key)
            .put_bytes(&self.salt);
        e.finish()
    }

    /// Strict decoding of `X`.
    ///
    /// # Errors
    ///
    /// Fails on a wrong label, truncation, trailing bytes or unknown codes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Ok(decode_exact(bytes, |d| {
            if d.get_str()? != labels::LIFEBOAT {
                return Err(CoreError::NonCanonical("not a lifeboat encoding"));
            }
            Ok(Self {
                controller: ControllerId(d.get_array::<DIGEST_LEN>()?),
                chain: Chain::from_code(d.get_u8()?)?,
                position: Position::decode(d)?,
                families: get_families(d)?,
                successor: d.get_bytes()?.to_vec(),
                lms_key: d.get_bytes()?.to_vec(),
                salt: d.get_array::<SALT_LEN>()?,
            })
        })?)
    }

    /// The dual commitment `C = SHA3-512(X) || SHA-512(X)`.
    pub fn commitment(&self) -> Commitment {
        Commitment::of(&self.encode())
    }

    /// The published form: position, family list and commitment.
    pub fn commit(&self) -> LifeboatCommit {
        LifeboatCommit {
            position: self.position,
            families: self.families.clone(),
            commitment: self.commitment(),
        }
    }
}

/// The escape statement `S` that the one-time LMS key of a lifeboat signs at its ceremony.
///
/// It fixes the controller, the lifeboat (chain and position), the successor authority key
/// (through its dual digest) and the next commitments, and nothing that depends on the state
/// of the log.
pub fn escape_statement(
    controller: ControllerId,
    reveal: &LifeboatReveal,
    next_primary: &LifeboatCommit,
    next_reserve: &LifeboatCommit,
) -> Vec<u8> {
    let mut e = Encoder::new();
    e.put_str(labels::ESCAPE)
        .put_bytes(&controller.0)
        .put_u8(reveal.chain.code());
    reveal.position.encode(&mut e);
    e.put_bytes(&digest2(labels::SUCCESSOR, &[&reveal.successor]));
    next_primary.encode_into(&mut e);
    next_reserve.encode_into(&mut e);
    e.finish()
}

/// Content of a primary or a reserve escape.
///
/// For a primary escape the next commitments replace both chains at once. For a reserve
/// escape `next_primary` is the fresh primary commitment that restores the primary chain when
/// the escape takes effect, and `next_reserve` is the next reserve commitment.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EscapeBody {
    /// The revealed lifeboat encoding `X`.
    pub reveal: LifeboatReveal,
    /// The next primary commitment.
    pub next_primary: LifeboatCommit,
    /// The next reserve commitment.
    pub next_reserve: LifeboatCommit,
}

impl EscapeBody {
    /// The escape statement `S` of this escape for `controller`.
    pub fn statement(&self, controller: ControllerId) -> Vec<u8> {
        escape_statement(
            controller,
            &self.reveal,
            &self.next_primary,
            &self.next_reserve,
        )
    }
}

/// What a revocation event revokes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RevocationTarget {
    /// The active certification of the bundle with this fingerprint.
    Bundle([u8; DIGEST_LEN]),
    /// The delegation made by the event with this sequence number.
    Delegation(u64),
    /// The last live advisory head, of this advisory sequence number, while no certified
    /// checkpoint covers it.
    AdvisoryHead(u64),
}

/// Body of an event.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum EventBody {
    /// Starts the log.
    Inception(Inception),
    /// Delegates to a key; signed by the current authority key.
    Delegation {
        /// Kind of delegation.
        kind: DelegationKind,
        /// Verifying key of the delegate or advisory issuer.
        key: Vec<u8>,
        /// Free-form scope bytes.
        scope: Vec<u8>,
    },
    /// Escape through the primary lifeboat; takes effect at once.
    PrimaryEscape(EscapeBody),
    /// Escape through the reserve lifeboat; takes effect after the reserve delay.
    ReserveEscape(EscapeBody),
    /// Certifies a bundle by its fingerprint; signed by the current authority key.
    BundleCertification {
        /// The 64-byte bundle fingerprint.
        fingerprint: [u8; DIGEST_LEN],
        /// What the bundle contains.
        kind: BundleKind,
        /// Last second (Unix time) at which the bundle may be used.
        valid_until: u64,
    },
    /// Revokes a certified bundle or a delegation; signed by the current authority key.
    Revocation(RevocationTarget),
    /// Replaces the witness set; signed by the current authority key, certified by the
    /// outgoing set, and in force after the reserve delay unless an escape cancels it. Refused
    /// while a reserve escape is pending.
    WitnessRotation(WitnessConfig),
    /// Records the head of the advisory chain of the log's advisory issuers: advisory `seq`
    /// has hash `digest`. Signed by the current authority key; each live head succeeds the last
    /// live one, and every escape that takes effect voids the heads of earlier generations. A
    /// certified checkpoint covering it is the witness of the advisory
    /// (`abri_policy::WitnessRef`).
    AdvisoryHead {
        /// Advisory sequence number (at least one).
        seq: u64,
        /// Advisory hash.
        digest: [u8; DIGEST_LEN],
    },
    /// Withdraws one advisory head of an earlier generation (an erratum): advisory `seq` with
    /// hash `digest`, recorded before the last escape took effect. Signed by the current
    /// authority key, so only the authority installed by an escape can log it; refused while a
    /// reserve escape is pending. Relying parties roll back the state changes that only that
    /// advisory caused.
    Erratum {
        /// Advisory sequence number of the withdrawn head.
        seq: u64,
        /// Advisory hash of the withdrawn head.
        digest: [u8; DIGEST_LEN],
    },
}

/// An unsigned event: position in the log and body.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Event {
    /// Controller identifier ([`ControllerId::ZERO`] in the inception event).
    pub controller: ControllerId,
    /// Sequence number, zero for inception.
    pub seq: u64,
    /// Digest of the previous event (all zero for inception).
    pub prev: [u8; DIGEST_LEN],
    /// The body.
    pub body: EventBody,
}

fn put_escape(e: &mut Encoder, b: &EscapeBody) {
    e.put_bytes(&b.reveal.encode());
    b.next_primary.encode_into(e);
    b.next_reserve.encode_into(e);
}

fn get_escape(d: &mut Decoder<'_>) -> core::result::Result<EscapeBody, CoreError> {
    let x = d.get_bytes()?;
    let reveal = LifeboatReveal::decode(x).map_err(|e| match e {
        KelError::Core(c) => c,
        _ => CoreError::NonCanonical("malformed lifeboat encoding"),
    })?;
    Ok(EscapeBody {
        reveal,
        next_primary: LifeboatCommit::decode(d)?,
        next_reserve: LifeboatCommit::decode(d)?,
    })
}

impl Event {
    /// Canonical encoding.
    ///
    /// # Panics
    ///
    /// Panics when a family list holds more than 255 algorithms (no accepted list does).
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_bytes(&self.controller.0)
            .put_u64(self.seq)
            .put_bytes(&self.prev);
        match &self.body {
            EventBody::Inception(i) => {
                e.put_u8(1).put_bytes(&i.authority);
                i.primary.encode_into(&mut e);
                i.reserve.encode_into(&mut e);
                i.witnesses.encode(&mut e);
                i.cadence.encode(&mut e);
                e.put_u32(i.reserve_delay);
            }
            EventBody::Delegation { kind, key, scope } => {
                e.put_u8(2)
                    .put_u8(kind.code())
                    .put_bytes(key)
                    .put_bytes(scope);
            }
            EventBody::PrimaryEscape(b) => {
                e.put_u8(3);
                put_escape(&mut e, b);
            }
            EventBody::ReserveEscape(b) => {
                e.put_u8(4);
                put_escape(&mut e, b);
            }
            EventBody::BundleCertification {
                fingerprint,
                kind,
                valid_until,
            } => {
                e.put_u8(5)
                    .put_bytes(fingerprint)
                    .put_u8(kind.code())
                    .put_u64(*valid_until);
            }
            EventBody::Revocation(t) => {
                e.put_u8(6);
                match t {
                    RevocationTarget::Bundle(fp) => {
                        e.put_u8(1).put_bytes(fp);
                    }
                    RevocationTarget::Delegation(seq) => {
                        e.put_u8(2).put_u64(*seq);
                    }
                    RevocationTarget::AdvisoryHead(seq) => {
                        e.put_u8(3).put_u64(*seq);
                    }
                }
            }
            EventBody::WitnessRotation(w) => {
                e.put_u8(7);
                w.encode(&mut e);
            }
            EventBody::AdvisoryHead { seq, digest } => {
                e.put_u8(8).put_u64(*seq).put_bytes(digest);
            }
            EventBody::Erratum { seq, digest } => {
                e.put_u8(9).put_u64(*seq).put_bytes(digest);
            }
        }
        e.finish()
    }

    /// Strict decoding.
    ///
    /// # Errors
    ///
    /// Fails on truncation, trailing bytes or unknown codes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Ok(decode_exact(bytes, |d| {
            let controller = ControllerId(d.get_array::<DIGEST_LEN>()?);
            let seq = d.get_u64()?;
            let prev = d.get_array::<DIGEST_LEN>()?;
            let body = match d.get_u8()? {
                1 => EventBody::Inception(Inception {
                    authority: d.get_bytes()?.to_vec(),
                    primary: LifeboatCommit::decode(d)?,
                    reserve: LifeboatCommit::decode(d)?,
                    witnesses: WitnessConfig::decode(d)?,
                    cadence: Cadence::decode(d)?,
                    reserve_delay: d.get_u32()?,
                }),
                2 => EventBody::Delegation {
                    kind: DelegationKind::from_code(d.get_u8()?)?,
                    key: d.get_bytes()?.to_vec(),
                    scope: d.get_bytes()?.to_vec(),
                },
                3 => EventBody::PrimaryEscape(get_escape(d)?),
                4 => EventBody::ReserveEscape(get_escape(d)?),
                5 => EventBody::BundleCertification {
                    fingerprint: d.get_array::<DIGEST_LEN>()?,
                    kind: BundleKind::from_code(d.get_u8()?)?,
                    valid_until: d.get_u64()?,
                },
                6 => EventBody::Revocation(match d.get_u8()? {
                    1 => RevocationTarget::Bundle(d.get_array::<DIGEST_LEN>()?),
                    2 => RevocationTarget::Delegation(d.get_u64()?),
                    3 => RevocationTarget::AdvisoryHead(d.get_u64()?),
                    _ => return Err(CoreError::NonCanonical("unknown revocation target")),
                }),
                7 => EventBody::WitnessRotation(WitnessConfig::decode(d)?),
                8 => EventBody::AdvisoryHead {
                    seq: d.get_u64()?,
                    digest: d.get_array::<DIGEST_LEN>()?,
                },
                9 => EventBody::Erratum {
                    seq: d.get_u64()?,
                    digest: d.get_array::<DIGEST_LEN>()?,
                },
                _ => return Err(CoreError::NonCanonical("unknown event kind")),
            };
            Ok(Event {
                controller,
                seq,
                prev,
                body,
            })
        })?)
    }

    /// The dual digest that every signature over this event covers.
    pub fn digest(&self) -> [u8; DIGEST_LEN] {
        digest2(labels::EVENT, &[&self.encode()])
    }

    /// The controller identifier an inception event defines.
    pub fn controller_id(&self) -> ControllerId {
        ControllerId(digest2(labels::CONTROLLER, &[&self.encode()]))
    }
}

/// An event with its signatures.
///
/// * inception, delegation, bundle certification, revocation and witness rotation:
///   `signature` is the signature of the authority key in force (the new key at inception)
///   over the event digest with context `KEL_EVENT`; `escape_signature` is empty;
/// * escapes: `signature` is the signature of the committed successor authority key over the
///   event digest with context `KEL_POSSESSION`, and `escape_signature` is the ceremony LMS
///   signature over the escape statement `S`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SignedEvent {
    /// The event.
    pub event: Event,
    /// Authority or successor signature over the event digest.
    pub signature: Vec<u8>,
    /// Ceremony LMS signature of an escape, empty otherwise.
    pub escape_signature: Vec<u8>,
}

impl SignedEvent {
    /// Signs an inception, delegation, bundle-certification, revocation or witness-rotation
    /// event with the authority key `sk`.
    ///
    /// # Errors
    ///
    /// Propagates signing failures.
    pub fn sign_authority(scheme: &dyn SignatureScheme, sk: &[u8], event: Event) -> Result<Self> {
        let signature = scheme.sign(sk, &event.digest(), labels::EVENT.as_bytes())?;
        Ok(Self {
            event,
            signature,
            escape_signature: Vec::new(),
        })
    }

    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_bytes(&self.event.encode())
            .put_bytes(&self.signature)
            .put_bytes(&self.escape_signature);
        e.finish()
    }

    /// Strict decoding.
    ///
    /// # Errors
    ///
    /// Fails on truncation, trailing bytes or unknown codes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let (ev, signature, escape_signature) = decode_exact(bytes, |d| {
            Ok((
                d.get_bytes()?.to_vec(),
                d.get_bytes()?.to_vec(),
                d.get_bytes()?.to_vec(),
            ))
        })
        .map_err(KelError::from)?;
        Ok(Self {
            event: Event::decode(&ev)?,
            signature,
            escape_signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abri_core::AlgId;

    fn families() -> FamilyList {
        vec![AlgId::MlDsa65, AlgId::SlhDsaShake128s, AlgId::EcdsaP384]
    }

    fn lc(g: u32, i: u32) -> LifeboatCommit {
        LifeboatCommit {
            position: Position::new(g, i),
            families: families(),
            commitment: Commitment::of(&[g as u8, i as u8]),
        }
    }

    fn reveal(chain: Chain) -> LifeboatReveal {
        LifeboatReveal {
            controller: ControllerId([5; 64]),
            chain,
            position: Position::new(1, 0),
            families: families(),
            successor: vec![2; 10],
            lms_key: vec![1; 56],
            salt: [9; SALT_LEN],
        }
    }

    fn sample_events() -> Vec<Event> {
        let esc = EscapeBody {
            reveal: reveal(Chain::Primary),
            next_primary: lc(2, 0),
            next_reserve: lc(2, 1),
        };
        let c = ControllerId([5; 64]);
        let ev = |seq: u64, body| Event {
            controller: c,
            seq,
            prev: [seq as u8; 64],
            body,
        };
        vec![
            Event {
                controller: ControllerId::ZERO,
                seq: 0,
                prev: [0; 64],
                body: EventBody::Inception(Inception {
                    authority: vec![9; 33],
                    primary: lc(0, 0),
                    reserve: lc(0, 1),
                    witnesses: WitnessConfig {
                        f: 1,
                        max_skew_secs: 3,
                        keys: (1..=4u8).map(|i| vec![i]).collect(),
                    },
                    cadence: Cadence {
                        period_secs: 60,
                        validity_secs: 600,
                    },
                    reserve_delay: 3,
                }),
            },
            ev(
                1,
                EventBody::Delegation {
                    kind: DelegationKind::AdvisoryIssuer,
                    key: vec![3; 4],
                    scope: b"scope".to_vec(),
                },
            ),
            ev(2, EventBody::PrimaryEscape(esc.clone())),
            ev(
                3,
                EventBody::ReserveEscape(EscapeBody {
                    reveal: reveal(Chain::Reserve),
                    ..esc
                }),
            ),
            ev(
                4,
                EventBody::BundleCertification {
                    fingerprint: [7; 64],
                    kind: BundleKind::Recipient,
                    valid_until: 99,
                },
            ),
            ev(5, EventBody::Revocation(RevocationTarget::Bundle([7; 64]))),
            ev(6, EventBody::Revocation(RevocationTarget::Delegation(1))),
            ev(7, EventBody::Revocation(RevocationTarget::AdvisoryHead(3))),
            ev(
                7,
                EventBody::WitnessRotation(WitnessConfig {
                    f: 0,
                    max_skew_secs: 3,
                    keys: vec![vec![8]],
                }),
            ),
        ]
    }

    #[test]
    fn events_round_trip_and_reject_damage() {
        for ev in sample_events() {
            let bytes = ev.encode();
            assert_eq!(Event::decode(&bytes).unwrap(), ev);
            let mut long = bytes.clone();
            long.push(0);
            assert!(Event::decode(&long).is_err());
            assert!(Event::decode(&bytes[..bytes.len() - 1]).is_err());
            let signed = SignedEvent {
                event: ev,
                signature: vec![1, 2, 3],
                escape_signature: vec![4],
            };
            assert_eq!(SignedEvent::decode(&signed.encode()).unwrap(), signed);
        }
        let mut bad = sample_events()[1].encode();
        let kind_at = 4 + 64 + 8 + 4 + 64;
        bad[kind_at] = 77;
        assert!(Event::decode(&bad).is_err());
    }

    #[test]
    fn lifeboat_encoding_is_strict_and_committed_by_both_hashes() {
        let r = reveal(Chain::Reserve);
        let x = r.encode();
        assert_eq!(LifeboatReveal::decode(&x).unwrap(), r);
        assert!(r.commitment().matches(&x));
        assert_eq!(r.commit().position, r.position);
        let mut long = x.clone();
        long.push(1);
        assert!(LifeboatReveal::decode(&long).is_err());
        // A different label is rejected.
        let mut e = Encoder::new();
        e.put_str(labels::ESCAPE);
        let mut wrong = e.finish();
        wrong.extend_from_slice(&x[4 + labels::LIFEBOAT.len()..]);
        assert!(LifeboatReveal::decode(&wrong).is_err());
        // Every field changes the commitment.
        let base = r.commitment();
        let mut variants = Vec::new();
        let mut v = r.clone();
        v.controller = ControllerId::ZERO;
        variants.push(v);
        let mut v = r.clone();
        v.chain = Chain::Primary;
        variants.push(v);
        let mut v = r.clone();
        v.position.index ^= 1;
        variants.push(v);
        let mut v = r.clone();
        v.families.pop();
        variants.push(v);
        let mut v = r.clone();
        v.successor[0] ^= 1;
        variants.push(v);
        let mut v = r.clone();
        v.lms_key[0] ^= 1;
        variants.push(v);
        let mut v = r.clone();
        v.salt[0] ^= 1;
        variants.push(v);
        for v in variants {
            assert_ne!(v.commitment(), base);
        }
    }

    #[test]
    fn the_escape_statement_ignores_log_state_and_binds_its_fields() {
        let body = EscapeBody {
            reveal: reveal(Chain::Primary),
            next_primary: lc(2, 0),
            next_reserve: lc(2, 1),
        };
        let c = ControllerId([5; 64]);
        let s = body.statement(c);
        // The same body in events at other sequence numbers has the same statement.
        let e1 = Event {
            controller: c,
            seq: 4,
            prev: [1; 64],
            body: EventBody::PrimaryEscape(body.clone()),
        };
        let mut e2 = e1.clone();
        e2.seq = 9;
        e2.prev = [2; 64];
        assert_ne!(e1.digest(), e2.digest());
        let EventBody::PrimaryEscape(b1) = &e1.body else {
            unreachable!()
        };
        let EventBody::PrimaryEscape(b2) = &e2.body else {
            unreachable!()
        };
        assert_eq!(b1.statement(c), b2.statement(c));
        // But it binds controller, successor and next commitments.
        assert_ne!(body.statement(ControllerId([6; 64])), s);
        let mut b = body.clone();
        b.reveal.successor[3] ^= 1;
        assert_ne!(b.statement(c), s);
        let mut b = body.clone();
        b.next_primary.commitment.0[0] ^= 1;
        assert_ne!(b.statement(c), s);
        let mut b = body;
        b.next_reserve.position.index = 3;
        assert_ne!(b.statement(c), s);
    }

    #[test]
    fn digests_separate_events_and_controllers() {
        let evs = sample_events();
        let digests: std::collections::HashSet<_> = evs.iter().map(|e| e.digest()).collect();
        assert_eq!(digests.len(), evs.len());
        assert_ne!(evs[0].digest(), evs[0].controller_id().0);
    }
}
