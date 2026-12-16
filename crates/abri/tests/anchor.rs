// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Regression tests on the facade: the trust anchor built from a certified key event
//! log, authority-composite advisories, worst-case authenticity mode and archive stamps at
//! certified checkpoint times. Each attack scenario is reproduced and must fail.
//!
//! The logs here use a fast test scheme (ECDSA P-384 with the context prepended) that declares
//! an SLH-DSA component, as the key event log's own logic tests do; the facade's checks do not
//! depend on the scheme.

use std::sync::{Arc, Mutex};

use abri::kel::{
    escape_positions, BundleKind, Cadence, Certificate, CertifiedState, Chain, ControllerId,
    DelegationKind, Event, EventBody, FamilyList, Inception, Kel, KelScheme, Lifeboat,
    LifeboatKeys, ManualClock, RevocationTarget, SignedEvent, Witness, WitnessConfig,
    INCEPTION_POSITIONS,
};
use abri::ops::{ErasureRecord, HashScheme, KeyRing, MigrationKind, MigrationRecord};
use abri::*;
use abri_core::{AlgId, SigComponent, Zeroizing};
use abri_sig::{EcdsaP384, SignatureScheme};

const T0: u64 = 1_800_000_000;
const PERIOD: u64 = 60;
const VALIDITY: u64 = 3_600;
/// A Compact first-contact payments intent without the signature and single-use rules of
/// payment-otp, so these anchor tests can seal unsigned.
const OTP: &str = "payment-notice";

struct CtxEcdsa;

fn with_ctx(msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    let mut m = vec![ctx.len() as u8];
    m.extend_from_slice(ctx);
    m.extend_from_slice(msg);
    m
}

impl SignatureScheme for CtxEcdsa {
    fn name(&self) -> &'static str {
        "test-ecdsa-p384"
    }
    fn keygen(&self) -> abri_core::Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        EcdsaP384.keygen()
    }
    fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> abri_core::Result<Vec<u8>> {
        EcdsaP384.sign(sk, &with_ctx(msg, ctx), b"")
    }
    fn verify(&self, vk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> abri_core::Result<()> {
        EcdsaP384.verify(vk, &with_ctx(msg, ctx), sig, b"")
    }
}

impl KelScheme for CtxEcdsa {
    fn components(&self) -> FamilyList {
        vec![AlgId::EcdsaP384, AlgId::SlhDsaSha2_128s]
    }
}

/// Lifeboat keys of the generation after an escape, for both branches.
struct NextGen {
    after_primary: (LifeboatKeys, LifeboatKeys),
    after_reserve: (LifeboatKeys, LifeboatKeys),
}

fn next_gen(scheme: &dyn KelScheme, controller: ControllerId, g: u32) -> NextGen {
    let (p0, r0) = escape_positions(Chain::Primary, g).unwrap();
    let (p1, r1) = escape_positions(Chain::Reserve, g).unwrap();
    let k = |chain, pos| LifeboatKeys::generate(scheme, controller, chain, pos).unwrap();
    NextGen {
        after_primary: (k(Chain::Primary, p0), k(Chain::Reserve, r0)),
        after_reserve: (k(Chain::Primary, p1), k(Chain::Reserve, r1)),
    }
}

fn seal_pair(
    pair: (LifeboatKeys, LifeboatKeys),
    controller: ControllerId,
    next: &NextGen,
) -> (Lifeboat, Lifeboat) {
    let (mut p, mut r) = pair;
    let lp = p
        .seal(
            controller,
            next.after_primary.0.commit(),
            next.after_primary.1.commit(),
        )
        .unwrap();
    let lr = r
        .seal(
            controller,
            next.after_reserve.0.commit(),
            next.after_reserve.1.commit(),
        )
        .unwrap();
    (lp, lr)
}

/// A controller's key event log with one honest witness (f = 0).
struct Log {
    scheme: Arc<dyn KelScheme>,
    kel: Kel,
    auth_sk: Zeroizing<Vec<u8>>,
    primary: Option<Lifeboat>,
    witness: Witness,
    clock: Arc<ManualClock>,
}

impl Log {
    fn new() -> Log {
        let scheme: Arc<dyn KelScheme> = Arc::new(CtxEcdsa);
        let clock = Arc::new(ManualClock::new(T0));
        let (auth_pk, auth_sk) = scheme.keygen().unwrap();
        let k = |chain, pos| {
            LifeboatKeys::generate(scheme.as_ref(), ControllerId::ZERO, chain, pos).unwrap()
        };
        let p0 = k(Chain::Primary, INCEPTION_POSITIONS.0);
        let r0 = k(Chain::Reserve, INCEPTION_POSITIONS.1);
        let (wk, wsk) = scheme.keygen().unwrap();
        let inc = Inception {
            authority: auth_pk,
            primary: p0.commit(),
            reserve: r0.commit(),
            witnesses: WitnessConfig {
                f: 0,
                max_skew_secs: 10,
                keys: vec![wk],
            },
            cadence: Cadence {
                period_secs: PERIOD,
                validity_secs: VALIDITY,
            },
            reserve_delay: 2,
        };
        let ev = Event {
            controller: ControllerId::ZERO,
            seq: 0,
            prev: [0; 64],
            body: EventBody::Inception(inc),
        };
        let signed = SignedEvent::sign_authority(scheme.as_ref(), &auth_sk, ev).unwrap();
        let kel = Kel::incept(scheme.clone(), signed).unwrap();
        let c = kel.controller();
        let next = next_gen(scheme.as_ref(), c, 0);
        let (primary, _reserve) = seal_pair((p0, r0), c, &next);
        let witness = Witness::new(0, wsk, clock.clone());
        Log {
            scheme,
            kel,
            auth_sk,
            primary: Some(primary),
            witness,
            clock,
        }
    }

    fn event(&mut self, body: EventBody) -> u64 {
        let ev = self.kel.next_event(body);
        let seq = ev.seq;
        let s = SignedEvent::sign_authority(self.scheme.as_ref(), &self.auth_sk, ev).unwrap();
        self.kel.append_event(s).unwrap();
        seq
    }

    fn certify(&mut self, bundle: &PeerBundle, kind: BundleKind) {
        self.event(EventBody::BundleCertification {
            fingerprint: bundle.fingerprint(),
            kind,
            valid_until: T0 + 365 * 86_400,
        });
    }

    fn delegate(&mut self, key: &[u8], scope: DelegateScope) -> u64 {
        self.event(EventBody::Delegation {
            kind: DelegationKind::Delegate,
            key: key.to_vec(),
            scope: scope.label().as_bytes().to_vec(),
        })
    }

    fn issuer(&mut self, key: &[u8]) -> u64 {
        self.event(EventBody::Delegation {
            kind: DelegationKind::AdvisoryIssuer,
            key: key.to_vec(),
            scope: Vec::new(),
        })
    }

    fn revoke(&mut self, target: RevocationTarget) {
        self.event(EventBody::Revocation(target));
    }

    /// The primary escape: the successor key becomes the authority and every delegation and
    /// bundle certification is voided.
    fn escape(&mut self) {
        let lb = self.primary.take().unwrap();
        let ev = self.kel.next_event(lb.escape_event_body());
        let s = lb.sign_escape(self.scheme.as_ref(), ev).unwrap();
        self.kel.append_event(s).unwrap();
        self.auth_sk = lb.into_successor_key();
    }

    /// Advances one witness period and certifies every event so far; returns the time.
    fn checkpoint(&mut self) -> u64 {
        self.clock.advance(PERIOD);
        let t = self.clock_now();
        let body = self.kel.next_checkpoint_body();
        let sig = self
            .witness
            .cosign(self.scheme.as_ref(), &self.kel, &body, t)
            .unwrap();
        self.kel
            .append_checkpoint(Certificate::assemble(body, vec![sig]), t)
            .unwrap();
        t
    }

    /// Certifies the events so far and waits out the reserve delay `D` (two checkpoints), so
    /// that advisory issuers delegated before are in force; returns the time.
    fn checkpoint_past_issuer_delay(&mut self) -> u64 {
        self.checkpoint();
        self.checkpoint();
        self.checkpoint()
    }

    fn clock_now(&self) -> u64 {
        use abri::kel::Clock;
        self.clock.now()
    }

    fn certified(&self) -> CertifiedState {
        self.kel.certified().unwrap().clone()
    }

    /// The relying party's pin of this log: its controller, with a reserve delay bound that
    /// admits the short cadence of these tests.
    fn pin(&self) -> AnchorPin {
        AnchorPin::new(self.kel.controller().0).with_min_reserve_delay(2 * PERIOD)
    }

    fn anchor(&self) -> TrustAnchor {
        TrustAnchor::from_kel(
            self.scheme.clone(),
            &self.kel,
            self.clock_now(),
            &self.pin(),
        )
        .unwrap()
    }
}

fn engine_at(t: u64) -> Engine {
    Engine::with_policy(default_policy(T0, DEFAULT_POLICY_VALIDITY_SECS)).at(t)
}

fn bundle(identity: &Identity) -> PeerBundle {
    identity.export_public_until(T0 + 365 * 86_400).unwrap()
}

/// Installs a fresh relationship secret in `receiver` and returns the sender's bundle with it.
fn link(receiver: &mut Identity) -> PeerBundle {
    let s = SecretStrand::generate().unwrap();
    receiver.install_secret("sender", s.clone()).unwrap();
    bundle(receiver).with_secret(s)
}

fn compact(id: &str) -> Identity {
    Identity::generate_for(id, &[Profile::Compact]).unwrap()
}

fn logged(engine: Engine) -> (Engine, Arc<Mutex<Vec<Error>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = log.clone();
    (
        engine.with_failure_log(move |e| sink.lock().unwrap().push(e.clone())),
        log,
    )
}

fn last(log: &Arc<Mutex<Vec<Error>>>) -> Error {
    log.lock()
        .unwrap()
        .last()
        .cloned()
        .expect("a logged failure")
}

/// Three advisory officers, delegated as advisory issuers in `log` when one is given.
fn officers(log: Option<&mut Log>) -> Vec<AuthorityKey> {
    let members: Vec<AuthorityKey> = (0..3)
        .map(|_| AuthorityKey::generate_for(Profile::Compact).unwrap())
        .collect();
    if let Some(log) = log {
        for m in &members {
            log.issuer(m.verifying_key());
        }
    }
    members
}

/// Marks `alg` with `state` through a 2-of-3 authority advisory of `members`.
fn advise(engine: &Engine, members: &[AuthorityKey], alg: AlgId, state: AlgState) {
    let issuers: Vec<AuthorityPublic> = members.iter().map(AuthorityKey::public).collect();
    let mut adv = engine
        .build_advisory(vec![Delta::SetAlgState { alg, to: state }], 90 * 86_400)
        .unwrap();
    sign_advisory(&mut adv, &[(0, &members[0]), (2, &members[2])]).unwrap();
    engine.apply_authority_advisory(&adv, &issuers, 2).unwrap();
}

/// As [`advise`] on an anchored engine: the advisory head is logged and certified, the anchor
/// advanced, and the advisory carries the witness reference to that checkpoint.
fn advise_anchored(
    engine: &Engine,
    log: &mut Log,
    members: &[AuthorityKey],
    alg: AlgId,
    state: AlgState,
) {
    let issuers: Vec<AuthorityPublic> = members.iter().map(AuthorityKey::public).collect();
    let mut adv = engine
        .build_advisory(vec![Delta::SetAlgState { alg, to: state }], 90 * 86_400)
        .unwrap();
    sign_advisory(&mut adv, &[(0, &members[0]), (2, &members[2])]).unwrap();
    log.event(EventBody::AdvisoryHead {
        seq: adv.seq,
        digest: adv.hash(),
    });
    let t = log.checkpoint();
    engine.set_time(t);
    engine.advance_trust_anchor(log.certified()).unwrap();
    adv.witness = Some(engine.trust_anchor().unwrap().witness_ref());
    engine.apply_certified_advisory(&adv, &issuers).unwrap();
}

#[test]
fn b06_without_an_anchor_nothing_changes_and_opened_reports_no_anchor() {
    let engine = engine_at(T0);
    let mut bank = compact("bank");
    let to_bank = link(&mut bank);
    let env = engine.seal(OTP, &[to_bank], b"123456").unwrap();
    let opened = engine.open(&bank, &env, &Expect::intent(OTP)).unwrap();
    assert!(opened.anchor.is_none());
    assert!(engine.trust_anchor().is_none());
    assert!(engine.anchor_status().is_none());
    assert!(!opened.pairwise);
}

#[test]
fn b06_seal_requires_a_certified_recipient_bundle_and_reports_the_anchor() {
    let mut log = Log::new();
    let mut bank = compact("bank");
    let mut stranger = compact("stranger");
    let to_bank = link(&mut bank);
    let to_stranger = link(&mut stranger);
    log.certify(&to_bank, BundleKind::Recipient);
    // A bundle certified as a signing bundle cannot be sealed to.
    log.certify(&to_stranger, BundleKind::Signing);
    let t = log.checkpoint();
    let engine = engine_at(t).with_trust_anchor(log.anchor()).unwrap();
    let env = engine
        .seal(OTP, std::slice::from_ref(&to_bank), b"1")
        .unwrap();
    let opened = engine.open(&bank, &env, &Expect::intent(OTP)).unwrap();
    let used = opened.anchor.expect("anchor reported");
    assert_eq!(used.checkpoint, 1);
    assert_eq!(used.time, t);
    assert_eq!(used.controller, log.kel.controller().0);
    assert!(!used.flagged);
    assert!(matches!(
        engine.seal(OTP, std::slice::from_ref(&to_stranger), b"1"),
        Err(Error::Anchor(_))
    ));
    // A substituted bundle (same identifier, other keys) is not certified.
    let substitute = link(&mut compact("bank"));
    assert!(matches!(
        engine.seal(OTP, &[substitute], b"1"),
        Err(Error::Anchor(_))
    ));
}

#[test]
fn b06_events_count_only_once_certified_and_revocation_then_takes_effect() {
    let mut log = Log::new();
    let mut bank = compact("bank");
    let to_bank = link(&mut bank);
    let mut late = compact("late");
    let to_late = link(&mut late);
    log.certify(&to_bank, BundleKind::Recipient);
    let t = log.checkpoint();
    let engine = engine_at(t).with_trust_anchor(log.anchor()).unwrap();
    // The certification of `late` and the revocation of `bank` are pending: no effect.
    log.certify(&to_late, BundleKind::Recipient);
    log.revoke(RevocationTarget::Bundle(to_bank.fingerprint()));
    assert_eq!(log.kel.certified().unwrap().checkpoint().number, 1);
    assert!(engine
        .seal(OTP, std::slice::from_ref(&to_bank), b"1")
        .is_ok());
    assert!(matches!(
        engine.seal(OTP, std::slice::from_ref(&to_late), b"1"),
        Err(Error::Anchor(_))
    ));
    // Once certified and the anchor advanced, the revocation is seen.
    let t2 = log.checkpoint();
    engine.set_time(t2);
    engine.advance_trust_anchor(log.certified()).unwrap();
    assert!(matches!(
        engine.seal(OTP, std::slice::from_ref(&to_bank), b"1"),
        Err(Error::Anchor(_))
    ));
    assert!(engine
        .seal(OTP, std::slice::from_ref(&to_late), b"1")
        .is_ok());
    // Rollback to the older certified state is refused, and so is another controller's state.
    let older = Log::new();
    assert!(matches!(
        engine.advance_trust_anchor(log.certified()),
        Err(Error::Anchor(_))
    ));
    let mut other = older;
    other.checkpoint();
    assert!(matches!(
        engine.advance_trust_anchor(other.certified()),
        Err(Error::Anchor(_))
    ));
}

#[test]
fn b06_a_stale_anchor_refuses_sealing() {
    let mut log = Log::new();
    let mut bank = compact("bank");
    let to_bank = link(&mut bank);
    log.certify(&to_bank, BundleKind::Recipient);
    let t = log.checkpoint();
    let engine = engine_at(t + VALIDITY)
        .with_trust_anchor(log.anchor())
        .unwrap();
    assert!(engine
        .seal(OTP, std::slice::from_ref(&to_bank), b"1")
        .is_ok());
    engine.set_time(t + VALIDITY + 1);
    assert_eq!(
        engine.seal(OTP, std::slice::from_ref(&to_bank), b"1"),
        Err(Error::Anchor("the trust anchor is stale"))
    );
    // Data still opens without a signer: staleness never blocks reading.
    engine.set_time(t);
    let env = engine
        .seal(OTP, std::slice::from_ref(&to_bank), b"2")
        .unwrap();
    engine.set_time(t + VALIDITY + 1);
    assert!(engine.open(&bank, &env, &Expect::intent(OTP)).is_ok());
}

#[test]
fn b06_signers_must_be_certified_or_delegated() {
    let mut log = Log::new();
    let mut bank = compact("bank");
    let to_bank = link(&mut bank);
    let payer = compact("payer");
    let payer_bundle = bundle(&payer);
    let rogue = compact("rogue");
    let authority = AuthorityKey::generate_for(Profile::Compact).unwrap();
    let rogue_authority = AuthorityKey::generate_for(Profile::Compact).unwrap();
    log.certify(&to_bank, BundleKind::Recipient);
    log.certify(&payer_bundle, BundleKind::Signing);
    log.delegate(authority.verifying_key(), DelegateScope::Signer);
    // A delegation of another scope does not make a signer.
    log.delegate(rogue_authority.verifying_key(), DelegateScope::Archive);
    let t = log.checkpoint();
    let (engine, failures) = logged(engine_at(t));
    let engine = engine.with_trust_anchor(log.anchor()).unwrap();
    let peers = std::slice::from_ref(&to_bank);

    let env = engine.seal_signed(OTP, &payer, peers, b"1").unwrap();
    let opened = engine
        .open(
            &bank,
            &env,
            &Expect::intent(OTP).signed_by(std::slice::from_ref(&payer_bundle)),
        )
        .unwrap();
    assert_eq!(opened.signer, Some(payer_bundle.fingerprint()));
    assert_eq!(opened.signer_kind, Some(SignerKind::Operational));

    let env = engine.seal_signed(OTP, &rogue, peers, b"1").unwrap();
    let expect = Expect::intent(OTP).signed_by(&[bundle(&rogue)]);
    assert_eq!(
        engine.open(&bank, &env, &expect).unwrap_err(),
        Error::OpenFailed
    );
    assert!(matches!(last(&failures), Error::Anchor(_)));

    let env = engine
        .seal_authority_signed(OTP, &authority, peers, b"1")
        .unwrap();
    let opened = engine
        .open(
            &bank,
            &env,
            &Expect::intent(OTP).signed_by_authority(&[authority.public()]),
        )
        .unwrap();
    assert_eq!(opened.signer, Some(authority.public().fingerprint()));
    assert_eq!(opened.signer_kind, Some(SignerKind::Authority));

    let env = engine
        .seal_authority_signed(OTP, &rogue_authority, peers, b"1")
        .unwrap();
    let expect = Expect::intent(OTP).signed_by_authority(&[rogue_authority.public()]);
    assert_eq!(
        engine.open(&bank, &env, &expect).unwrap_err(),
        Error::OpenFailed
    );
    assert!(matches!(last(&failures), Error::Anchor(_)));

    // Endorsements follow the same rules.
    let endorsed = endorse(&payer, &env).unwrap();
    assert!(engine.verify_endorsed(&payer_bundle, &endorsed).is_ok());
    let endorsed = endorse(&rogue, &env).unwrap();
    assert!(matches!(
        engine.verify_endorsed(&bundle(&rogue), &endorsed),
        Err(Error::Anchor(_))
    ));
    let endorsed = endorse_authority(&authority, &env).unwrap();
    assert_eq!(
        engine
            .verify_endorsed_authority(&authority.public(), &endorsed)
            .unwrap(),
        &env[..]
    );
    let endorsed = endorse_authority(&rogue_authority, &env).unwrap();
    assert!(matches!(
        engine.verify_endorsed_authority(&rogue_authority.public(), &endorsed),
        Err(Error::Anchor(_))
    ));
}

#[test]
fn b06_rewrap_targets_must_be_certified_and_delegated() {
    let mut log = Log::new();
    let mut switch = compact("switch");
    let mut bank = compact("bank");
    // The payer and the bank share an independently provisioned pad secret; the switch
    // re-wraps `mu` and never holds it.
    let pad = abri::PadSecret::generate(5).unwrap();
    bank.install_pad_secret(pad.clone()).unwrap();
    let to_switch = link(&mut switch).with_pad_secret(pad);
    let to_bank = link(&mut bank);
    log.certify(&to_switch, BundleKind::Recipient);
    log.certify(&to_bank, BundleKind::Recipient);
    let t = log.checkpoint();
    let engine = engine_at(t).with_trust_anchor(log.anchor()).unwrap();
    let otp = Expect::intent(OTP);
    let env = engine
        .seal(OTP, std::slice::from_ref(&to_switch), b"1")
        .unwrap();
    // Certified but not a delegated re-wrap target.
    assert!(matches!(
        engine.rewrap(&switch, &env, &otp, std::slice::from_ref(&to_bank)),
        Err(Error::Anchor(_))
    ));
    log.delegate(&to_bank.fingerprint(), DelegateScope::Rewrap);
    let t2 = log.checkpoint();
    engine.set_time(t2);
    engine.advance_trust_anchor(log.certified()).unwrap();
    let moved = engine
        .rewrap(&switch, &env, &otp, std::slice::from_ref(&to_bank))
        .unwrap();
    assert_eq!(&*engine.open(&bank, &moved, &otp).unwrap().plaintext, b"1");
    // A delegated target whose bundle is not certified is still refused.
    let mut other = compact("other");
    let to_other = link(&mut other);
    log.delegate(&to_other.fingerprint(), DelegateScope::Rewrap);
    let t3 = log.checkpoint();
    engine.set_time(t3);
    engine.advance_trust_anchor(log.certified()).unwrap();
    assert!(matches!(
        engine.migrate_rewrap(&switch, &env, &otp, std::slice::from_ref(&to_other)),
        Err(Error::Anchor(_))
    ));
}

#[test]
fn b07_advisories_need_authority_issuers_delegated_in_the_certified_log() {
    let mut log = Log::new();
    // The floor of the issuer set has its own regression tests; here one revocation is
    // immediate.
    log.kel = log.kel.clone().with_weak_issuer_floor(0).unwrap();
    let members: Vec<AuthorityKey> = (0..3)
        .map(|_| AuthorityKey::generate_for(Profile::Compact).unwrap())
        .collect();
    let issuers: Vec<AuthorityPublic> = members.iter().map(AuthorityKey::public).collect();
    let mut seqs = Vec::new();
    for m in &members {
        seqs.push(log.issuer(m.verifying_key()));
    }
    let t = log.checkpoint_past_issuer_delay();
    let engine = engine_at(t).with_trust_anchor(log.anchor()).unwrap();
    let raise = |engine: &Engine| {
        let mut adv = engine
            .build_advisory(
                vec![Delta::RaiseProfile {
                    intent: OTP.into(),
                    to: Profile::Default,
                }],
                86_400,
            )
            .unwrap();
        sign_advisory(&mut adv, &[(0, &members[0]), (1, &members[1])]).unwrap();
        adv
    };
    let mut adv = raise(&engine);
    // The generic path and the caller-quorum path cannot resolve issuers in the log: refused.
    let quorum = authority_quorum(&issuers, 2).unwrap();
    assert!(matches!(
        engine.apply_advisory(&adv, &quorum),
        Err(Error::Anchor(_))
    ));
    assert!(matches!(
        engine.apply_authority_advisory(&adv, &issuers[..2], 2),
        Err(Error::Anchor(_))
    ));
    // Revoke issuer 2, log the advisory head and certify both: the certified quorum is the
    // two remaining issuers, 2 of 2, and keys listing the revoked issuer are refused.
    log.revoke(RevocationTarget::Delegation(seqs[2]));
    log.event(EventBody::AdvisoryHead {
        seq: adv.seq,
        digest: adv.hash(),
    });
    let t2 = log.checkpoint();
    engine.set_time(t2);
    engine.advance_trust_anchor(log.certified()).unwrap();
    adv.witness = Some(engine.trust_anchor().unwrap().witness_ref());
    assert!(matches!(
        engine.apply_certified_advisory(&adv, &issuers),
        Err(Error::Anchor(_))
    ));
    assert_eq!(engine.profile_of(OTP), Some(Profile::Compact));
    engine
        .apply_certified_advisory(&adv, &issuers[..2])
        .unwrap();
    assert_eq!(engine.profile_of(OTP), Some(Profile::Default));
}

#[test]
fn b07_issuer_quorums_require_a_majority_and_a_hash_based_component() {
    let keys: Vec<AuthorityPublic> = (0..4)
        .map(|_| {
            AuthorityKey::generate_for(Profile::Compact)
                .unwrap()
                .public()
        })
        .collect();
    assert!(authority_quorum(&keys[..3], 2).is_ok());
    for (n, m) in [(3, 1), (4, 2), (2, 1), (3, 0), (3, 4)] {
        assert!(
            matches!(
                authority_quorum(&keys[..n], m),
                Err(Error::Policy(abri_policy::PolicyError::WeakQuorum { .. }))
            ),
            "{m} of {n} accepted"
        );
    }
}

#[test]
fn b07_operational_issuer_signatures_never_count() {
    // An advisory signed with operational composites (no hash-based component) is refused even
    // in composite mode, because the engine requires hash-based issuers.
    struct Operational(Vec<PeerBundle>);
    impl abri_policy::QuorumVerifier for Operational {
        fn signers(&self) -> usize {
            self.0.len()
        }
        fn threshold(&self) -> usize {
            2
        }
        fn verify_signer(&self, i: u16, msg: &[u8], sig: &[u8]) -> bool {
            self.0[usize::from(i)]
                .verify(msg, sig, ADVISORY_CONTEXT)
                .is_ok()
        }
    }
    let engine = engine_at(T0);
    let officers: Vec<Identity> = (0..3).map(|i| compact(&format!("o{i}"))).collect();
    let mut adv = engine
        .build_advisory(
            vec![Delta::SetAlgState {
                alg: AlgId::MlKem768,
                to: AlgState::Compromised,
            }],
            86_400,
        )
        .unwrap();
    let msg = adv.signing_message();
    adv.signatures = (0..2u16)
        .map(|i| abri_policy::AdvisorySignature {
            signer: i,
            bytes: officers[usize::from(i)]
                .sign(&msg, ADVISORY_CONTEXT)
                .unwrap(),
        })
        .collect();
    let quorum = Operational(officers.iter().map(bundle).collect());
    assert!(engine.apply_advisory(&adv, &quorum).is_err());
    assert_eq!(
        engine.policy().registry().alg_state(AlgId::MlKem768),
        Some(AlgState::Active)
    );
}

#[test]
fn b07_worst_case_refuses_operational_signatures_and_keeps_authority_and_pairwise_paths() {
    let (engine, failures) = logged(engine_at(T0));
    let mut bank = compact("bank");
    let s = SecretStrand::generate().unwrap();
    let relationship = s.relationship();
    bank.install_secret("sender", s.clone()).unwrap();
    let to_bank = bundle(&bank).with_secret(s);
    let peers = std::slice::from_ref(&to_bank);
    let payer = compact("payer");
    let payer_bundle = bundle(&payer);
    let authority = AuthorityKey::generate_for(Profile::Compact).unwrap();
    let signed_before = engine.seal_signed(OTP, &payer, peers, b"old").unwrap();
    let endorsed = endorse(&payer, &signed_before).unwrap();
    let by_payer = Expect::intent(OTP).signed_by(std::slice::from_ref(&payer_bundle));
    assert!(engine.open(&bank, &signed_before, &by_payer).is_ok());
    assert!(engine.verify_endorsed(&payer_bundle, &endorsed).is_ok());
    assert_eq!(engine.auth_mode(), AuthMode::Composite);

    // A lattice break marks ML-DSA-65 Compromised.
    advise(
        &engine,
        &officers(None),
        AlgId::MlDsa65,
        AlgState::Compromised,
    );
    assert_eq!(engine.auth_mode(), AuthMode::WorstCase);
    assert_eq!(
        engine.seal_signed(OTP, &payer, peers, b"x"),
        Err(Error::OperationalRefused)
    );
    assert_eq!(
        engine.open(&bank, &signed_before, &by_payer).unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(last(&failures), Error::OperationalRefused);
    assert_eq!(
        engine.verify_endorsed(&payer_bundle, &endorsed),
        Err(Error::OperationalRefused)
    );
    // The free function checks the signature only, as documented.
    assert!(verify_endorsed(&payer_bundle, &endorsed).is_ok());

    // Authority signatures carry on.
    let env = engine
        .seal_authority_signed(OTP, &authority, peers, b"new")
        .unwrap();
    let opened = engine
        .open(
            &bank,
            &env,
            &Expect::intent(OTP).signed_by_authority(&[authority.public()]),
        )
        .unwrap();
    assert_eq!(opened.signer_kind, Some(SignerKind::Authority));
    let endorsed = endorse_authority(&authority, &env).unwrap();
    assert!(engine
        .verify_endorsed_authority(&authority.public(), &endorsed)
        .is_ok());
    assert_eq!(endorser_of(&endorsed).unwrap(), &authority.signer_id()[..]);

    // The pairwise path: the relationship secret authenticates the old envelope.
    let pairwise = Expect::intent(OTP)
        .signed_by(std::slice::from_ref(&payer_bundle))
        .authenticated_by_relationship(&[relationship]);
    let opened = engine.open(&bank, &signed_before, &pairwise).unwrap();
    assert!(opened.pairwise);
    assert_eq!(opened.signer, None);
    // Another relationship does not.
    let other = Expect::intent(OTP).authenticated_by_relationship(&[[0u8; 16]]);
    assert_eq!(
        engine.open(&bank, &signed_before, &other).unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(last(&failures), Error::NotExpected("signer"));
}

#[test]
fn b07_authority_signatures_do_not_verify_under_another_key_or_as_operational() {
    let engine = engine_at(T0);
    let mut bank = compact("bank");
    let to_bank = link(&mut bank);
    let a = AuthorityKey::generate_for(Profile::Compact).unwrap();
    let b = AuthorityKey::generate_for(Profile::Compact).unwrap();
    let env = engine
        .seal_authority_signed(OTP, &a, std::slice::from_ref(&to_bank), b"1")
        .unwrap();
    let wrong = Expect::intent(OTP).signed_by_authority(&[b.public()]);
    assert_eq!(
        engine.open(&bank, &env, &wrong).unwrap_err(),
        Error::OpenFailed
    );
    // Tampering with the authority endorsement breaks it.
    let mut endorsed = endorse_authority(&a, &env).unwrap();
    let n = endorsed.len();
    endorsed[n - 10] ^= 1;
    assert!(verify_endorsed_authority(&a.public(), &endorsed).is_err());
    let endorsed = endorse_authority(&a, &env).unwrap();
    assert_eq!(
        verify_endorsed_authority(&b.public(), &endorsed),
        Err(Error::BadSignature)
    );
    assert!(verify_endorsed(&bundle(&bank), &endorsed).is_err());
}

#[test]
fn b08_archive_stamps_carry_certified_checkpoint_times() {
    let mut log = Log::new();
    let authority = ArchiveAuthority::generate(b"archive-2026", Profile::Maximum).unwrap();
    let rogue = ArchiveAuthority::generate(b"rogue", Profile::Maximum).unwrap();
    log.delegate(authority.verifying_key(), DelegateScope::Archive);
    let t1 = log.checkpoint();
    let engine = engine_at(t1 + 5).with_trust_anchor(log.anchor()).unwrap();
    let object = b"sealed envelope bytes";
    let records = engine
        .archive(&authority, HashScheme::DualV1, &[&object[..]])
        .unwrap();
    assert_eq!(records[0].stamps[0].issued_at, t1);
    let mut ring = KeyRing::new();
    ring.add(authority.verify_key(T0 + 10 * 365 * 86_400))
        .unwrap();
    ring.add(rogue.verify_key(T0 + 10 * 365 * 86_400)).unwrap();
    engine
        .verify_evidence(&records[0], Some(&object[..]), &ring)
        .unwrap();
    // An undelegated key cannot stamp through the engine.
    assert!(matches!(
        engine.archive(&rogue, HashScheme::DualV1, &[&object[..]]),
        Err(Error::Anchor(_))
    ));
    // A stamp at a self-asserted time verifies under the rules of abri-ops, but no
    // certified checkpoint covers it.
    let backdated = authority
        .archiver()
        .archive(HashScheme::DualV1, &[&object[..]], t1 - 1)
        .unwrap();
    backdated[0]
        .verify(Some(&object[..]), &ring, t1 + 5)
        .unwrap();
    assert!(matches!(
        engine.verify_evidence(&backdated[0], Some(&object[..]), &ring),
        Err(Error::Anchor(_))
    ));
    // A stamp by an undelegated key at a certified time is refused too.
    let forged = rogue
        .archiver()
        .archive(HashScheme::DualV1, &[&object[..]], t1)
        .unwrap();
    assert!(matches!(
        engine.verify_evidence(&forged[0], Some(&object[..]), &ring),
        Err(Error::Anchor(_))
    ));
    // After the next checkpoint the old stamp is still covered by the history, and a renewal
    // carries the new checkpoint time.
    let t2 = log.checkpoint();
    engine.set_time(t2 + 1);
    engine.advance_trust_anchor(log.certified()).unwrap();
    engine
        .verify_evidence(&records[0], Some(&object[..]), &ring)
        .unwrap();
    let renewed = engine.renew_timestamp(&authority, &records).unwrap();
    assert_eq!(renewed[0].stamps[1].issued_at, t2);
    engine
        .verify_evidence(&renewed[0], Some(&object[..]), &ring)
        .unwrap();
    // An anchor without the history cannot vouch for the first checkpoint's time.
    let bare = engine_at(t2 + 1)
        .with_trust_anchor(TrustAnchor::new(log.certified(), &log.pin()).unwrap())
        .unwrap();
    assert!(matches!(
        bare.verify_evidence(&records[0], Some(&object[..]), &ring),
        Err(Error::Anchor(_))
    ));
    // Revoking the archive key makes its newest stamps unacceptable until renewed.
    log.revoke(RevocationTarget::Delegation(1));
    let t3 = log.checkpoint();
    engine.set_time(t3);
    engine.advance_trust_anchor(log.certified()).unwrap();
    assert!(matches!(
        engine.verify_evidence(&renewed[0], Some(&object[..]), &ring),
        Err(Error::Anchor(_))
    ));
}

#[test]
fn b06_migration_and_erasure_signers_must_be_delegated() {
    let mut log = Log::new();
    let migration = ArchiveAuthority::generate(b"migration", Profile::Compact).unwrap();
    let erasure = ArchiveAuthority::generate(b"erasure", Profile::Compact).unwrap();
    log.delegate(migration.verifying_key(), DelegateScope::Migration);
    // The erasure key is delegated with the wrong scope.
    log.delegate(erasure.verifying_key(), DelegateScope::Migration);
    let t = log.checkpoint();
    let engine = engine_at(t).with_trust_anchor(log.anchor()).unwrap();
    let mut switch = compact("switch");
    let mut bank = compact("bank");
    let to_switch = link(&mut switch);
    let to_bank = link(&mut bank);
    let plain = engine_at(t);
    let env = plain
        .seal(OTP, std::slice::from_ref(&to_switch), b"1")
        .unwrap();
    let moved = plain
        .rewrap_remask(
            &switch,
            &env,
            &Expect::intent(OTP),
            std::slice::from_ref(&to_bank),
        )
        .unwrap();
    let rec = MigrationRecord::issue(
        MigrationKind::Rewrap,
        record_of(&env).unwrap(),
        record_of(&moved).unwrap(),
        t,
        1,
        &migration.signer(),
    )
    .unwrap();
    let mut ring = KeyRing::new();
    ring.add(migration.verify_key(T0 + 86_400 * 365)).unwrap();
    ring.add(erasure.verify_key(T0 + 86_400 * 365)).unwrap();
    engine.verify_migration(&rec, &ring).unwrap();
    engine
        .verify_migration_chain(std::slice::from_ref(&rec), &ring)
        .unwrap();
    plain.verify_migration(&rec, &ring).unwrap();
    let mut erased = ErasureRecord {
        subject_id: b"subject".to_vec(),
        key_fingerprint: [3u8; 64],
        erased_at: t,
        reason: 7,
        unrecoverable: vec![[1u8; 16]],
        still_readable: Vec::new(),
        key_id: Vec::new(),
        signature: Vec::new(),
    };
    erased.sign(&erasure.signer()).unwrap();
    plain.verify_erasure(&erased, &ring).unwrap();
    assert!(matches!(
        engine.verify_erasure(&erased, &ring),
        Err(Error::Anchor(_))
    ));
    // A migration record by the erasure key fails the migration scope only if undelegated;
    // revoke the migration key and the record is refused.
    log.revoke(RevocationTarget::Delegation(1));
    let t2 = log.checkpoint();
    engine.set_time(t2);
    engine.advance_trust_anchor(log.certified()).unwrap();
    assert!(matches!(
        engine.verify_migration(&rec, &ring),
        Err(Error::Anchor(_))
    ));
}

#[test]
fn b06_successor_diversity_is_checked_against_the_certified_advisory_state() {
    let mut log = Log::new();
    let mut bank = compact("bank");
    let to_bank = link(&mut bank);
    log.certify(&to_bank, BundleKind::Recipient);
    let members = officers(Some(&mut log));
    let t = log.checkpoint_past_issuer_delay();
    let engine = engine_at(t).with_trust_anchor(log.anchor()).unwrap();
    assert_eq!(engine.anchor_status(), Some(Succession::Eligible));

    // SLH-DSA-SHA2-128s moves to Watch after the lifeboats were committed: accepted, flagged.
    advise_anchored(
        &engine,
        &mut log,
        &members,
        AlgId::SlhDsaSha2_128s,
        AlgState::Watch,
    );
    assert_eq!(
        engine.anchor_status(),
        Some(Succession::Flagged(vec![AlgId::SlhDsaSha2_128s]))
    );
    let env = engine
        .seal(OTP, std::slice::from_ref(&to_bank), b"1")
        .unwrap();
    let opened = engine.open(&bank, &env, &Expect::intent(OTP)).unwrap();
    assert!(opened.anchor.unwrap().flagged);

    // An escape that publishes commitments with the Watch family while SLH-DSA-SHAKE-128s is
    // Active is refused, and the anchor stays where it was.
    log.escape();
    let t2 = log.checkpoint();
    engine.set_time(t2);
    assert!(matches!(
        engine.advance_trust_anchor(log.certified()),
        Err(Error::Anchor(_))
    ));
    // Checkpoints 1 to 3 certify the issuers and their delay, 4 the advisory head.
    assert_eq!(engine.trust_anchor().unwrap().checkpoint().number, 4);

    // A Compromised committed algorithm is never accepted.
    let fresh = engine_at(t2);
    advise(
        &fresh,
        &officers(None),
        AlgId::EcdsaP384,
        AlgState::Compromised,
    );
    assert!(matches!(
        fresh.set_trust_anchor(log.anchor()),
        Err(Error::Anchor(_))
    ));
}

#[test]
fn b06_an_escape_with_no_eligible_alternative_is_accepted_flagged_and_voids_certifications() {
    let mut log = Log::new();
    let mut bank = compact("bank");
    let to_bank = link(&mut bank);
    log.certify(&to_bank, BundleKind::Recipient);
    let members = officers(Some(&mut log));
    let t = log.checkpoint_past_issuer_delay();
    let engine = engine_at(t).with_trust_anchor(log.anchor()).unwrap();
    // ECDSA P-384 on Watch: no other elliptic-curve signature algorithm is eligible (the 256-bit
    // curves hold only sentinels), so the escape is accepted under the flagged exception.
    advise_anchored(
        &engine,
        &mut log,
        &members,
        AlgId::EcdsaP384,
        AlgState::Watch,
    );
    log.escape();
    let t2 = log.checkpoint();
    engine.set_time(t2);
    engine.advance_trust_anchor(log.certified()).unwrap();
    assert!(engine.anchor_status().unwrap().is_flagged());
    assert_eq!(engine.trust_anchor().unwrap().state().generation(), 1);
    // The escape voided every bundle certification.
    assert!(matches!(
        engine.seal(OTP, std::slice::from_ref(&to_bank), b"1"),
        Err(Error::Anchor(_))
    ));
}

#[test]
fn b06_an_anchor_needs_a_verified_and_certified_log() {
    let mut log = Log::new();
    let scheme = log.scheme.clone();
    let pin = log.pin();
    assert!(matches!(
        TrustAnchor::from_entries(scheme.clone(), &[], T0, &pin),
        Err(Error::Anchor(_))
    ));
    // No checkpoint yet: nothing is certified.
    assert_eq!(
        TrustAnchor::from_kel(scheme.clone(), &log.kel, T0, &pin).unwrap_err(),
        Error::Anchor("no certified checkpoint")
    );
    log.checkpoint();
    log.checkpoint();
    let anchor = log.anchor();
    assert_eq!(anchor.history().len(), 2);
    assert!(anchor.history()[0].time < anchor.history()[1].time);
    assert_eq!(
        TrustAnchor::new(log.certified(), &pin)
            .unwrap()
            .history()
            .len(),
        1
    );
    // A tampered entry does not verify.
    let mut entries = log.kel.entries().to_vec();
    if let abri::kel::Entry::Checkpoint(c) = entries.last_mut().unwrap() {
        c.cosignatures[0].time += 1;
    }
    assert!(matches!(
        TrustAnchor::from_entries(scheme, &entries, T0, &pin),
        Err(Error::Kel(_))
    ));
}

/// The pin of a log built by [`authority_log`]: its controller and inception digest.
fn authority_log_pin(entries: &[abri::kel::Entry]) -> AnchorPin {
    let abri::kel::Entry::Event(first) = &entries[0] else {
        panic!("inception first")
    };
    AnchorPin::new(first.event.controller_id().0)
        .with_inception(first.event.digest())
        .with_min_reserve_delay(2 * PERIOD)
}

/// A log signed with the real authority composite (ML-DSA-65, SLH-DSA-SHA2-128s, ECDSA P-384):
/// inception, the certification of `bundles` and one checkpoint at time `t`.
fn authority_log(bundles: &[&PeerBundle], t: u64) -> Vec<abri::kel::Entry> {
    use abri_sig::{AuthorityComposite, AuthoritySuite};
    let scheme: Arc<dyn KelScheme> = Arc::new(AuthorityComposite::new(
        AuthoritySuite::MlDsa65P384Sha2_128s,
    ));
    let clock = Arc::new(ManualClock::new(t));
    let (auth_pk, auth_sk) = scheme.keygen().unwrap();
    let k = |chain, pos| {
        LifeboatKeys::generate(scheme.as_ref(), ControllerId::ZERO, chain, pos).unwrap()
    };
    let (wk, wsk) = scheme.keygen().unwrap();
    let inc = Inception {
        authority: auth_pk,
        primary: k(Chain::Primary, INCEPTION_POSITIONS.0).commit(),
        reserve: k(Chain::Reserve, INCEPTION_POSITIONS.1).commit(),
        witnesses: WitnessConfig {
            f: 0,
            max_skew_secs: 10,
            keys: vec![wk],
        },
        cadence: Cadence {
            period_secs: PERIOD,
            validity_secs: VALIDITY,
        },
        reserve_delay: 2,
    };
    let ev = Event {
        controller: ControllerId::ZERO,
        seq: 0,
        prev: [0; 64],
        body: EventBody::Inception(inc),
    };
    let signed = SignedEvent::sign_authority(scheme.as_ref(), &auth_sk, ev).unwrap();
    let mut kel = Kel::incept(scheme.clone(), signed).unwrap();
    for b in bundles {
        let ev = kel.next_event(EventBody::BundleCertification {
            fingerprint: b.fingerprint(),
            kind: BundleKind::Recipient,
            valid_until: t + 365 * 86_400,
        });
        kel.append_event(SignedEvent::sign_authority(scheme.as_ref(), &auth_sk, ev).unwrap())
            .unwrap();
    }
    let mut witness = Witness::new(0, wsk, clock);
    let body = kel.next_checkpoint_body();
    let sig = witness.cosign(scheme.as_ref(), &kel, &body, t).unwrap();
    kel.append_checkpoint(Certificate::assemble(body, vec![sig]), t)
        .unwrap();
    kel.entries().to_vec()
}

#[test]
fn b06_an_authority_composite_log_file_anchors_the_engine() {
    use abri_sig::AuthoritySuite;
    let mut bank = compact("bank");
    let to_bank = link(&mut bank);
    let mut other = compact("other");
    let to_other = link(&mut other);
    let entries = authority_log(&[&to_bank], T0);
    let file = encode_log(AuthoritySuite::MlDsa65P384Sha2_128s, &entries);
    assert_eq!(&file[..8], LOG_FILE_MAGIC);
    let (suite, back) = decode_log(&file).unwrap();
    assert_eq!(
        (suite, back.len()),
        (AuthoritySuite::MlDsa65P384Sha2_128s, entries.len())
    );
    let pin = authority_log_pin(&entries);
    let anchor = TrustAnchor::from_log_file(&file, T0, &pin).unwrap();
    let engine = engine_at(T0).with_trust_anchor(anchor).unwrap();
    let env = engine
        .seal(OTP, std::slice::from_ref(&to_bank), b"1")
        .unwrap();
    assert!(engine
        .open(&bank, &env, &Expect::intent(OTP))
        .unwrap()
        .anchor
        .is_some());
    assert!(matches!(
        engine.seal(OTP, std::slice::from_ref(&to_other), b"1"),
        Err(Error::Anchor(_))
    ));
    // A file of another suite, a flipped byte, a truncation or a wrong magic are refused.
    let wrong_suite = encode_log(AuthoritySuite::MlDsa87P384Sha2_256s, &entries);
    assert!(TrustAnchor::from_log_file(&wrong_suite, T0, &pin).is_err());
    let mut flipped = file.clone();
    let n = flipped.len();
    flipped[n - 40] ^= 1;
    assert!(TrustAnchor::from_log_file(&flipped, T0, &pin).is_err());
    assert!(TrustAnchor::from_log_file(&file[..n - 1], T0, &pin).is_err());
    assert!(matches!(
        TrustAnchor::from_log_file(b"ABRIKEL0", T0, &pin),
        Err(Error::Format(_))
    ));
}

// =============================================================================================
// Pinning, freshness and backdating of anchored checks.
// =============================================================================================

/// A log of another
/// controller (a substituted `--anchor` file) is refused by every constructor, and so is a log
/// whose inception differs from the pinned digest.
#[test]
fn rb02_an_anchor_pins_the_controller_and_the_inception() {
    let genuine = Log::new();
    let mut rogue = Log::new();
    let attacker = compact("attacker");
    rogue.certify(&bundle(&attacker), BundleKind::Recipient);
    let t = rogue.checkpoint();
    assert_ne!(genuine.kel.controller(), rogue.kel.controller());
    let pin = genuine.pin();
    let refused = Error::Anchor("the key event log is not of the pinned controller");
    assert_eq!(
        TrustAnchor::from_kel(rogue.scheme.clone(), &rogue.kel, t, &pin).unwrap_err(),
        refused
    );
    assert_eq!(
        TrustAnchor::from_entries(rogue.scheme.clone(), rogue.kel.entries(), t, &pin).unwrap_err(),
        refused
    );
    assert_eq!(
        TrustAnchor::new(rogue.certified(), &pin).unwrap_err(),
        refused
    );
    // The genuine controller with a wrong inception digest is refused too.
    let wrong = rogue.pin().with_inception([7; 64]);
    assert!(matches!(
        TrustAnchor::from_kel(rogue.scheme.clone(), &rogue.kel, t, &wrong),
        Err(Error::Anchor(_))
    ));
    let right = rogue
        .pin()
        .with_inception(rogue.kel.tentative_state().inception);
    let engine = engine_at(t + 1)
        .with_trust_anchor(
            TrustAnchor::from_kel(rogue.scheme.clone(), &rogue.kel, t, &right).unwrap(),
        )
        .unwrap();
    let mut a = attacker;
    let to = link(&mut a);
    // Only the pinned controller's certification counts.
    log_free_seal_ok(&engine, &to);
}

fn log_free_seal_ok(engine: &Engine, to: &PeerBundle) {
    assert!(engine
        .seal(OTP, std::slice::from_ref(to), b"123456")
        .is_ok());
}

/// The relying party bounds `V` and `D * P`; the defaults are one day and one hour.
#[test]
fn rb10_relying_party_bounds_on_validity_and_reserve_delay() {
    let mut log = Log::new();
    let t = log.checkpoint();
    let id = log.kel.controller().0;
    // Default pin: D * P = 120 s is below one hour.
    assert_eq!(
        TrustAnchor::from_kel(log.scheme.clone(), &log.kel, t, &AnchorPin::new(id)).unwrap_err(),
        Error::Anchor("the reserve delay of the log is below the pinned bound")
    );
    assert_eq!(DEFAULT_MIN_RESERVE_DELAY_SECS, 3_600);
    assert_eq!(DEFAULT_MAX_VALIDITY_SECS, 86_400);
    // V = 3600 above a pinned maximum of 1800.
    let strict = log.pin().with_max_validity(1_800);
    assert_eq!(
        TrustAnchor::from_kel(log.scheme.clone(), &log.kel, t, &strict).unwrap_err(),
        Error::Anchor("the checkpoint validity of the log exceeds the pinned bound")
    );
    assert!(TrustAnchor::from_kel(log.scheme.clone(), &log.kel, t, &log.pin()).is_ok());
    // R35: a pin outside the compiled range is a hard refusal, whatever the log says.
    let wide = log.pin().with_max_validity(10_000_000);
    assert_eq!(
        TrustAnchor::from_kel(log.scheme.clone(), &log.kel, t, &wide).unwrap_err(),
        Error::Anchor("a pinned bound is outside its compiled range")
    );
    // R56: a weakened but legal bound is reported.
    assert_eq!(
        log.pin().startup_report().len(),
        1,
        "the test pin lowers the reserve delay"
    );
    assert_eq!(
        log.pin().with_max_validity(172_800).startup_report().len(),
        2
    );
}

/// A
/// stale anchor applies no advisory, the caller cannot choose a subset of the issuers or the
/// threshold, and one stolen issuer key alone is not a quorum.
#[test]
fn rb03_anchored_advisories_need_freshness_and_the_certified_quorum() {
    let mut log = Log::new();
    let members = officers(Some(&mut log));
    let issuers: Vec<AuthorityPublic> = members.iter().map(AuthorityKey::public).collect();
    let t = log.checkpoint_past_issuer_delay();
    let engine = engine_at(t + 1).with_trust_anchor(log.anchor()).unwrap();
    let compromise = vec![Delta::SetAlgState {
        alg: AlgId::MlKem768,
        to: AlgState::Compromised,
    }];
    let mut adv = engine.build_advisory(compromise, 90 * 86_400).unwrap();
    sign_advisory(&mut adv, &[(0, &members[1])]).unwrap();
    log.event(EventBody::AdvisoryHead {
        seq: adv.seq,
        digest: adv.hash(),
    });
    let t2 = log.checkpoint();
    engine.set_time(t2);
    engine.advance_trust_anchor(log.certified()).unwrap();
    adv.witness = Some(engine.trust_anchor().unwrap().witness_ref());
    // The attacker's call: one issuer, threshold 1, chosen by the caller.
    assert!(matches!(
        engine.apply_authority_advisory(&adv, &issuers[1..2], 1),
        Err(Error::Anchor(_))
    ));
    // A subset of the certified issuers is refused.
    assert!(matches!(
        engine.apply_certified_advisory(&adv, &issuers[1..2]),
        Err(Error::Anchor(_))
    ));
    // The certified quorum is 2 of 3: one signature is not enough.
    assert_eq!(engine.trust_anchor().unwrap().advisory_threshold(), 2);
    assert!(matches!(
        engine.apply_certified_advisory(&adv, &issuers),
        Err(Error::Policy(
            abri_policy::PolicyError::QuorumNotReached { .. }
        ))
    ));
    // Stale by ten validity periods: refused before any signature is checked.
    sign_advisory(&mut adv, &[(0, &members[0]), (1, &members[1])]).unwrap();
    engine.set_time(t2 + 10 * VALIDITY);
    assert_eq!(
        engine.apply_certified_advisory(&adv, &issuers),
        Err(Error::Anchor("the trust anchor is stale"))
    );
    assert_eq!(engine.auth_mode(), AuthMode::Composite);
    // Fresh again, with the certified quorum: applied.
    engine.set_time(t2 + 1);
    engine.apply_certified_advisory(&adv, &issuers).unwrap();
    assert_eq!(engine.auth_mode(), AuthMode::WorstCase);
}

/// Evidence, migration
/// and erasure records are refused under a stale anchor; the age bound is configurable.
#[test]
fn rb03_anchored_record_checks_need_a_fresh_anchor() {
    let mut log = Log::new();
    let authority = ArchiveAuthority::generate(b"arch", Profile::Compact).unwrap();
    log.delegate(authority.verifying_key(), DelegateScope::Archive);
    let migration = ArchiveAuthority::generate(b"migration", Profile::Compact).unwrap();
    log.delegate(migration.verifying_key(), DelegateScope::Migration);
    let t1 = log.checkpoint();
    let engine = engine_at(t1 + 1).with_trust_anchor(log.anchor()).unwrap();
    let recs = engine
        .archive(&authority, HashScheme::DualV1, &[&b"obj"[..]])
        .unwrap();
    let mut ring = KeyRing::new();
    ring.add(authority.verify_key(T0 + 10 * 365 * 86_400))
        .unwrap();
    ring.add(migration.verify_key(T0 + 10 * 365 * 86_400))
        .unwrap();
    engine
        .verify_evidence(&recs[0], Some(&b"obj"[..]), &ring)
        .unwrap();
    let mut erased = ErasureRecord {
        subject_id: b"subject".to_vec(),
        key_fingerprint: [3u8; 64],
        erased_at: t1,
        reason: 7,
        unrecoverable: vec![[1u8; 16]],
        still_readable: Vec::new(),
        key_id: Vec::new(),
        signature: Vec::new(),
    };
    erased.sign(&migration.signer()).unwrap();
    engine.set_time(t1 + 100 * VALIDITY);
    let stale = Error::Anchor("the trust anchor is stale");
    assert_eq!(
        engine.verify_evidence(&recs[0], Some(&b"obj"[..]), &ring),
        Err(stale.clone())
    );
    assert_eq!(engine.verify_erasure(&erased, &ring), Err(stale));
    // A tighter age bound on the anchor makes it stale sooner.
    let tight = TrustAnchor::from_kel(
        log.scheme.clone(),
        &log.kel,
        t1,
        &log.pin().with_max_age(10),
    )
    .unwrap();
    assert!(tight.is_fresh(t1 + 10) && !tight.is_fresh(t1 + 11));
}

/// An anchored advisory must carry a witness reference to a certified checkpoint of the
/// issuers' log that covers its advisory head; two advisories with one sequence number cannot
/// both pass, so equivocating issuers are caught.
#[test]
fn b15_anchored_advisories_are_witnessed_by_the_issuers_log() {
    let mut log = Log::new();
    let members = officers(Some(&mut log));
    let issuers: Vec<AuthorityPublic> = members.iter().map(AuthorityKey::public).collect();
    let t = log.checkpoint_past_issuer_delay();
    let engine = engine_at(t + 1).with_trust_anchor(log.anchor()).unwrap();
    let build = |to: Profile| {
        let mut a = engine
            .build_advisory(
                vec![Delta::RaiseProfile {
                    intent: OTP.into(),
                    to,
                }],
                86_400,
            )
            .unwrap();
        sign_advisory(&mut a, &[(0, &members[0]), (2, &members[2])]).unwrap();
        a
    };
    // The issuers sign two different advisories with the same sequence number.
    let mut shown = build(Profile::Default);
    let mut hidden = build(Profile::Maximum);
    assert_eq!(shown.seq, hidden.seq);
    assert_ne!(shown.hash(), hidden.hash());
    // Without a witness reference: refused.
    assert_eq!(
        engine.apply_certified_advisory(&shown, &issuers),
        Err(abri_policy::PolicyError::WitnessRequired.into())
    );
    // A reference to a checkpoint that does not cover the head (none logged yet): refused.
    shown.witness = Some(engine.trust_anchor().unwrap().witness_ref());
    assert_eq!(
        engine.apply_certified_advisory(&shown, &issuers),
        Err(abri_policy::PolicyError::WitnessInvalid.into())
    );
    // The log records one head per number; the second is refused by the log itself.
    log.event(EventBody::AdvisoryHead {
        seq: shown.seq,
        digest: shown.hash(),
    });
    let ev = log.kel.next_event(EventBody::AdvisoryHead {
        seq: hidden.seq,
        digest: hidden.hash(),
    });
    let s = SignedEvent::sign_authority(log.scheme.as_ref(), &log.auth_sk, ev).unwrap();
    assert!(log.kel.append_event(s).is_err());
    let t2 = log.checkpoint();
    engine.set_time(t2);
    engine.advance_trust_anchor(log.certified()).unwrap();
    let w = engine.trust_anchor().unwrap().witness_ref();
    // The hidden advisory, with a valid reference, is refused; so is a reference with another
    // log identifier or checkpoint digest.
    hidden.witness = Some(w.clone());
    assert_eq!(
        engine.apply_certified_advisory(&hidden, &issuers),
        Err(abri_policy::PolicyError::WitnessInvalid.into())
    );
    for bad in [
        abri_policy::WitnessRef {
            log_id: [9; 64],
            ..w.clone()
        },
        abri_policy::WitnessRef {
            digest: [9; 64],
            ..w.clone()
        },
    ] {
        shown.witness = Some(bad);
        assert_eq!(
            engine.apply_certified_advisory(&shown, &issuers),
            Err(abri_policy::PolicyError::WitnessInvalid.into())
        );
    }
    shown.witness = Some(w);
    engine.apply_certified_advisory(&shown, &issuers).unwrap();
    assert_eq!(engine.profile_of(OTP), Some(Profile::Default));
}

/// An archive
/// key delegated before checkpoint 1 stamps after checkpoint 6 with the time of checkpoint 1.
/// The at-issue check refuses it; stamping itself only uses a recent checkpoint.
#[test]
fn rb04_backdated_stamps_are_refused_at_issue_and_stamping_has_a_bounded_lag() {
    let mut log = Log::new();
    let authority = ArchiveAuthority::generate(b"arch", Profile::Compact).unwrap();
    log.delegate(authority.verifying_key(), DelegateScope::Archive);
    let t1 = log.checkpoint();
    let mut last = t1;
    for _ in 0..5 {
        last = log.checkpoint();
    }
    let engine = engine_at(last + 1).with_trust_anchor(log.anchor()).unwrap();
    let doc = b"contract drafted at the sixth checkpoint";
    let back = authority
        .archiver()
        .archive(HashScheme::DualV1, &[&doc[..]], t1)
        .unwrap();
    let mut ring = KeyRing::new();
    ring.add(authority.verify_key(T0 + 10 * 365 * 86_400))
        .unwrap();
    // What verification later can say: the key was delegated at checkpoint 1 (documented).
    engine
        .verify_evidence(&back[0], Some(&doc[..]), &ring)
        .unwrap();
    // At issue, under a stamp lag of two periods, the stamp is five periods old: refused.
    let lagged = engine_at(last + 1)
        .with_trust_anchor(
            TrustAnchor::from_kel(
                log.scheme.clone(),
                &log.kel,
                last + 1,
                &log.pin().with_stamp_lag(2 * PERIOD),
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(
        lagged.accept_evidence(&back[0], Some(&doc[..]), &ring),
        Err(Error::Anchor(
            "the newest stamp is older than the anchor's checkpoint by more than the lag"
        ))
    );
    // A stamp made now carries the newest checkpoint's time and is accepted at issue.
    let fresh = lagged
        .archive(&authority, HashScheme::DualV1, &[&doc[..]])
        .unwrap();
    assert_eq!(fresh[0].stamps[0].issued_at, last);
    lagged
        .accept_evidence(&fresh[0], Some(&doc[..]), &ring)
        .unwrap();
    // Stamping refuses a newest checkpoint older than the lag, even while the anchor is fresh.
    lagged.set_time(last + 2 * PERIOD + 1);
    assert!(lagged
        .trust_anchor()
        .unwrap()
        .is_fresh(last + 2 * PERIOD + 1));
    assert_eq!(
        lagged.archive(&authority, HashScheme::DualV1, &[&doc[..]]),
        Err(Error::Anchor(
            "the newest certified checkpoint is older than the stamp lag"
        ))
    );
}

/// Advancing with the whole log keeps the skipped checkpoints, so stamps made at them
/// still verify; the history is bounded.
#[test]
fn rb11_the_anchor_keeps_skipped_checkpoints_within_a_bound() {
    let mut log = Log::new();
    let authority = ArchiveAuthority::generate(b"arch", Profile::Compact).unwrap();
    log.delegate(authority.verifying_key(), DelegateScope::Archive);
    let t1 = log.checkpoint();
    let engine = engine_at(t1 + 1).with_trust_anchor(log.anchor()).unwrap();
    let twin = engine_at(t1 + 1).with_trust_anchor(log.anchor()).unwrap();
    // Stamps made by the archive at checkpoints 2 and 3, which these relying parties skip.
    let mut stamps = Vec::new();
    for _ in 0..2 {
        let t = log.checkpoint();
        stamps.push(
            authority
                .archiver()
                .archive(HashScheme::DualV1, &[&b"obj"[..]], t)
                .unwrap()
                .remove(0),
        );
    }
    let t4 = log.checkpoint();
    let mut ring = KeyRing::new();
    ring.add(authority.verify_key(T0 + 10 * 365 * 86_400))
        .unwrap();
    engine.set_time(t4);
    twin.set_time(t4);
    engine.advance_trust_anchor(log.certified()).unwrap();
    twin.advance_trust_anchor_with_entries(log.scheme.clone(), log.kel.entries())
        .unwrap();
    assert_eq!(engine.trust_anchor().unwrap().history().len(), 2);
    assert_eq!(twin.trust_anchor().unwrap().history().len(), 4);
    for s in &stamps {
        assert!(matches!(
            engine.verify_evidence(s, Some(&b"obj"[..]), &ring),
            Err(Error::Anchor(_))
        ));
        twin.verify_evidence(s, Some(&b"obj"[..]), &ring).unwrap();
    }
    // Another controller's log, or one without the anchor's checkpoint, is refused.
    let mut other = Log::new();
    other.checkpoint();
    assert!(twin
        .advance_trust_anchor_with_entries(other.scheme.clone(), other.kel.entries())
        .is_err());
    // A history bound of two keeps the newest two checkpoints.
    let small = TrustAnchor::from_kel(
        log.scheme.clone(),
        &log.kel,
        t4,
        &log.pin().with_max_history(2),
    )
    .unwrap();
    let kept: Vec<u64> = small.history().iter().map(|r| r.number).collect();
    assert_eq!(kept, vec![3, 4]);
}

/// After the grace period a continuity intent seals on Maximum only to a recipient whose
/// bundle carries the Maximum keys; to any other it seals on its own profile, flagged.
#[test]
fn rb09_stale_continuity_intents_follow_the_recipient_keys() {
    let mut policy = default_policy(T0, DEFAULT_POLICY_VALIDITY_SECS);
    policy
        .load_intents_toml(
            "[[intent]]\nname='notes'\nprofile='compact'\nsecrecy_days=30\nstrict=false\n\
             [[intent]]\nname='ledger'\nprofile='compact'\nsecrecy_days=30\nstrict=true\n",
        )
        .unwrap();
    let late = T0 + DEFAULT_POLICY_VALIDITY_SECS + abri_policy::policy::DEFAULT_GRACE_SECS + 1;
    let engine = Engine::with_policy(policy).at(late);
    let mut small = compact("small");
    let to_small = link(&mut small);
    let mut big = Identity::generate_for("big", &Profile::ALL).unwrap();
    let to_big = link(&mut big);
    let o = engine
        .open(
            &small,
            &engine
                .seal("notes", std::slice::from_ref(&to_small), b"1")
                .unwrap(),
            &Expect::intent("notes"),
        )
        .unwrap();
    let env_big = engine
        .seal("notes", std::slice::from_ref(&to_big), b"2")
        .unwrap();
    let o_big = engine
        .open(&big, &env_big, &Expect::intent("notes"))
        .unwrap();
    assert!(
        o_big.algs.len() > o.algs.len(),
        "{:?} vs {:?}",
        o_big.algs,
        o.algs
    );
    assert_eq!(
        engine.seal("ledger", std::slice::from_ref(&to_small), b"3"),
        Err(Error::Policy(abri_policy::PolicyError::StalePolicy))
    );
}

/// Verified canary claims reach `Detector::observe_claim` through the facade.
#[test]
fn rb12_canary_claims_drive_the_response_ladder() {
    use abri_canary::{
        Action as Ceiling, Canary, Claim, ClaimVerifier, Evidence, HashFn, Rung, Scope, Verdict,
    };
    // A real claim on a reduced hash target: calibration, alarm only, policy unchanged.
    let engine = engine_at(T0);
    let before = engine.policy();
    let target = Canary::hash_target(HashFn::Sha256, 16, "rb12").unwrap();
    let verifier = ClaimVerifier::standard();
    let verdict = (0u32..1 << 22)
        .find_map(|i| {
            verifier
                .verify(&target, &Claim::preimage(&target, &i.to_be_bytes()))
                .ok()
        })
        .expect("a 16-bit target falls");
    assert_eq!(verdict.scope, Scope::Calibration);
    let actions = engine.observe_canary_claim(&target, &verdict).unwrap();
    assert!(actions
        .iter()
        .all(|a| matches!(a, SafeAction::Alarm { .. })));
    assert!(!actions.is_empty());
    assert_eq!(engine.policy(), before);
    // A verdict of another canary is refused.
    let other = Canary::keyless_p384("other").unwrap();
    assert!(matches!(
        engine.observe_canary_claim(&other, &verdict),
        Err(Error::Format(_))
    ));

    // The mapping of accepted evidence (verdicts built here, since no deployed canary falls).
    let accepted = |c: &Canary, scope, evidence, implementation: Option<&str>, ceiling| Verdict {
        canary_id: c.id(),
        subject: c.subject(),
        scope,
        rung: Rung::Deployed,
        independent_engines: 2,
        engines: vec!["a".into(), "b".into()],
        dissent: Vec::new(),
        implementation: implementation.map(str::to_owned),
        evidence,
        ceiling,
    };
    // Keyless P-384 at full width: the algorithms of the group are held, standby enabled, when
    // the claim carries a recent certified checkpoint head.
    let mut log = Log::new();
    let t = log.checkpoint();
    let engine = engine_at(t + 1).with_trust_anchor(log.anchor()).unwrap();
    let p384 = Canary::keyless_p384("rb12").unwrap();
    let v = accepted(
        &p384,
        Scope::Algorithm,
        Evidence::Keyless,
        None,
        Ceiling::Advisory,
    );
    let head = engine.trust_anchor().unwrap().claim_head();
    let actions = engine.observe_bound_canary_claim(&p384, &v, &head).unwrap();
    assert!(actions.contains(&SafeAction::HoldAlgorithm {
        alg: AlgId::P384Ecdh
    }));
    assert!(engine.policy().registry().alg_held(AlgId::EcdsaP384));
    // A destroyed-randomness cipher canary: its implementation identity is held.
    let engine = engine_at(T0);
    let aes = Canary::destroyed_cipher(AlgId::Aes256Gcm).unwrap();
    let v = accepted(
        &aes,
        Scope::Implementation,
        Evidence::DestroyedRandomness,
        Some("aes-gcm"),
        Ceiling::Hold,
    );
    let actions = engine.observe_canary_claim(&aes, &v).unwrap();
    let id = ImplId::new(AlgId::Aes256Gcm, "aes-gcm", 1);
    assert!(actions.contains(&SafeAction::PlaceHold { id: id.clone() }));
    assert!(engine.policy().registry().get(&id).unwrap().is_held());
    // A validation-scope ML-DSA claim holds the accepting engines, never the algorithm.
    let engine = engine_at(T0);
    let ml = Canary::keyless_ml_dsa(AlgId::MlDsa65, "rb12").unwrap();
    let v = accepted(
        &ml,
        Scope::Implementation,
        Evidence::Validation,
        Some("ml-dsa-0.1.3+libcrux-ml-dsa-0.0.13"),
        Ceiling::Hold,
    );
    let actions = engine.observe_canary_claim(&ml, &v).unwrap();
    assert!(actions
        .iter()
        .any(|a| matches!(a, SafeAction::PlaceHold { id } if id.implementation == "ml-dsa@0.1.3")));
    assert!(actions
        .iter()
        .all(|a| !matches!(a, SafeAction::HoldAlgorithm { .. })));
    // A ceiling below Hold (one lineage or dissent) raises an alarm only.
    let engine = engine_at(T0);
    let mut v = accepted(
        &p384,
        Scope::Algorithm,
        Evidence::Keyless,
        None,
        Ceiling::Watch,
    );
    v.independent_engines = 1;
    let actions = engine.observe_canary_claim(&p384, &v).unwrap();
    assert!(actions
        .iter()
        .all(|a| matches!(a, SafeAction::Alarm { .. })));
}

// ---------------------------------------------------------------------------------------------
// Advisory heads and issuers through the facade.
// ---------------------------------------------------------------------------------------------

impl Log {
    /// Appends an event signed by the authority in force and returns the log's verdict.
    fn try_event(&mut self, body: EventBody) -> std::result::Result<(), abri::kel::KelError> {
        let ev = self.kel.next_event(body);
        let s = SignedEvent::sign_authority(self.scheme.as_ref(), &self.auth_sk, ev).unwrap();
        self.kel.append_event(s)
    }
}

/// A holder of the authority key front-runs the next
/// advisory number with a hash of its choosing and tries a far-future number. The far number is
/// refused, the escape voids the thief's head, and after the controller re-delegates the
/// issuers the genuine Compromised advisory of that number is logged, witnessed and applied.
#[test]
fn fa1_a_thief_head_does_not_block_the_advisory_channel_after_an_escape() {
    let mut log = Log::new();
    let members = officers(Some(&mut log));
    let issuers: Vec<AuthorityPublic> = members.iter().map(AuthorityKey::public).collect();
    let t = log.checkpoint_past_issuer_delay();
    let engine = engine_at(t + 1).with_trust_anchor(log.anchor()).unwrap();
    let mut adv = engine
        .build_advisory(
            vec![Delta::SetAlgState {
                alg: AlgId::MlKem768,
                to: AlgState::Compromised,
            }],
            86_400,
        )
        .unwrap();
    sign_advisory(&mut adv, &[(0, &members[0]), (2, &members[2])]).unwrap();
    log.event(EventBody::AdvisoryHead {
        seq: adv.seq,
        digest: [0x5a; 64],
    });
    assert!(log
        .try_event(EventBody::AdvisoryHead {
            seq: u64::MAX,
            digest: [0x5b; 64],
        })
        .is_err());
    // The genuine head cannot be logged beside the thief's in this generation.
    assert!(log
        .try_event(EventBody::AdvisoryHead {
            seq: adv.seq,
            digest: adv.hash(),
        })
        .is_err());
    log.escape();
    for m in &members {
        log.issuer(m.verifying_key());
    }
    log.event(EventBody::AdvisoryHead {
        seq: adv.seq,
        digest: adv.hash(),
    });
    let t2 = log.checkpoint_past_issuer_delay();
    engine.set_time(t2);
    engine.advance_trust_anchor(log.certified()).unwrap();
    let st = engine.trust_anchor().unwrap().state().clone();
    assert_eq!(st.advisory_head(adv.seq).unwrap().digest, adv.hash());
    adv.witness = Some(engine.trust_anchor().unwrap().witness_ref());
    engine.apply_certified_advisory(&adv, &issuers).unwrap();
    assert_eq!(engine.policy().seq(), adv.seq);
}

/// A key delegated twice as advisory issuer is refused by
/// the log, a quorum never lists one key twice, and issuers that a thief of the authority key
/// delegates are not in force before the delay has passed, so an escape within it voids them.
#[test]
fn fa3_duplicate_and_thief_issuers_never_count() {
    let mut log = Log::new();
    let a = AuthorityKey::generate_for(Profile::Compact).unwrap();
    let b = AuthorityKey::generate_for(Profile::Compact).unwrap();
    log.issuer(a.verifying_key());
    assert!(log
        .try_event(EventBody::Delegation {
            kind: DelegationKind::AdvisoryIssuer,
            key: a.verifying_key().to_vec(),
            scope: Vec::new(),
        })
        .is_err());
    log.issuer(b.verifying_key());
    let t = log.checkpoint_past_issuer_delay();
    let engine = engine_at(t + 1).with_trust_anchor(log.anchor()).unwrap();
    let anchor = engine.trust_anchor().unwrap();
    assert_eq!(anchor.advisory_issuers().len(), 2);
    assert_eq!(anchor.advisory_threshold(), 2);
    assert!(matches!(
        authority_quorum(&[a.public(), a.public(), b.public()], 2),
        Err(Error::Policy(abri_policy::PolicyError::InvalidIssuer(_)))
    ));
    // The thief delegates three issuers of its own, a majority of five once in force, and
    // logs the head of its advisory.
    let thieves: Vec<AuthorityKey> = (0..3)
        .map(|_| AuthorityKey::generate_for(Profile::Compact).unwrap())
        .collect();
    for k in &thieves {
        log.issuer(k.verifying_key());
    }
    let mut adv = engine
        .build_advisory(
            vec![Delta::SetAlgState {
                alg: AlgId::MlKem768,
                to: AlgState::Compromised,
            }],
            86_400,
        )
        .unwrap();
    sign_advisory(
        &mut adv,
        &[(2, &thieves[0]), (3, &thieves[1]), (4, &thieves[2])],
    )
    .unwrap();
    log.event(EventBody::AdvisoryHead {
        seq: adv.seq,
        digest: adv.hash(),
    });
    let t2 = log.checkpoint();
    engine.set_time(t2);
    engine.advance_trust_anchor(log.certified()).unwrap();
    adv.witness = Some(engine.trust_anchor().unwrap().witness_ref());
    let mut all: Vec<AuthorityPublic> = vec![a.public(), b.public()];
    all.extend(thieves.iter().map(AuthorityKey::public));
    // Within the delay the certified quorum is still {a, b}: the thief's keys are refused.
    assert_eq!(engine.trust_anchor().unwrap().advisory_issuers().len(), 2);
    assert!(engine.apply_certified_advisory(&adv, &all).is_err());
    assert!(engine.apply_certified_advisory(&adv, &all[..2]).is_err());
    // The controller escapes within the delay: every issuer is void, the thief's never count.
    log.escape();
    let t3 = log.checkpoint_past_issuer_delay();
    engine.set_time(t3);
    engine.advance_trust_anchor(log.certified()).unwrap();
    assert!(engine.trust_anchor().unwrap().advisory_issuers().is_empty());
    assert!(engine.apply_certified_advisory(&adv, &all).is_err());
    assert_eq!(engine.auth_mode(), AuthMode::Composite);
}

/// The default stamp lag is two witness periods, not the checkpoint validity, so a stamp
/// backdated by five periods is refused at issue under the default pin.
#[test]
fn fa8_the_default_stamp_lag_is_two_periods() {
    let mut log = Log::new();
    let authority = ArchiveAuthority::generate(b"arch", Profile::Compact).unwrap();
    log.delegate(authority.verifying_key(), DelegateScope::Archive);
    let t1 = log.checkpoint();
    let mut last = t1;
    for _ in 0..5 {
        last = log.checkpoint();
    }
    let engine = engine_at(last + 1).with_trust_anchor(log.anchor()).unwrap();
    assert_eq!(
        engine.trust_anchor().unwrap().stamp_lag_secs(),
        DEFAULT_STAMP_LAG_PERIODS * PERIOD
    );
    let doc = b"contract drafted at the sixth checkpoint";
    let back = authority
        .archiver()
        .archive(HashScheme::DualV1, &[&doc[..]], t1)
        .unwrap();
    let mut ring = KeyRing::new();
    ring.add(authority.verify_key(T0 + 10 * 365 * 86_400))
        .unwrap();
    assert!(engine
        .accept_evidence(&back[0], Some(&doc[..]), &ring)
        .is_err());
    let fresh = engine
        .archive(&authority, HashScheme::DualV1, &[&doc[..]])
        .unwrap();
    engine
        .accept_evidence(&fresh[0], Some(&doc[..]), &ring)
        .unwrap();
}

/// An engine that renews its own policy (`Engine::new`) stops doing so once it is anchored, so
/// a withheld advisory makes the policy stale: strict intents refuse to seal after the validity
/// and the grace period, while an unanchored self-renewing engine keeps sealing.
#[test]
fn anchored_self_renewing_engines_detect_withheld_advisories() {
    let mut log = Log::new();
    let mut bank = compact("bank");
    let to_bank = link(&mut bank);
    log.certify(&to_bank, BundleKind::Recipient);
    let t = log.checkpoint();
    let validity = 2 * 86_400;
    let local = Engine::new().at(t).with_policy_validity(validity);
    assert!(local.renews_itself());
    let anchored = Engine::new()
        .at(t)
        .with_policy_validity(validity)
        .with_trust_anchor(log.anchor())
        .unwrap();
    assert!(!anchored.renews_itself());
    anchored
        .seal(OTP, std::slice::from_ref(&to_bank), b"1")
        .unwrap();

    // No advisory for longer than the validity and the grace period; the anchor stays fresh.
    log.clock
        .advance(validity + abri_policy::policy::DEFAULT_GRACE_SECS + 10);
    let late = log.checkpoint();
    anchored.advance_trust_anchor(log.certified()).unwrap();
    anchored.set_time(late);
    local.set_time(late);
    assert_eq!(
        anchored.seal(OTP, std::slice::from_ref(&to_bank), b"2"),
        Err(Error::Policy(abri_policy::PolicyError::StalePolicy))
    );
    local
        .seal(OTP, std::slice::from_ref(&to_bank), b"2")
        .unwrap();

    // `expect_advisories` does the same for an engine without an anchor.
    let follower = Engine::new().at(t);
    follower.expect_advisories(validity).unwrap();
    assert!(!follower.renews_itself());
    follower.set_time(late);
    assert_eq!(
        follower.seal(OTP, std::slice::from_ref(&to_bank), b"3"),
        Err(Error::Policy(abri_policy::PolicyError::StalePolicy))
    );
}

// ---------------------------------------------------------------------------------------
// Second external review: erratum, delayed revocation, certified time against the local clock
// ---------------------------------------------------------------------------------------

/// Report 1 item 3 and report 3 H5: a forged Compromised advisory certified in the thief's
/// window is withdrawn by the post-escape authority's erratum; the relying party rolls back
/// exactly that advisory, as a logged event.
#[test]
fn forged_compromised_advisory_is_withdrawn_by_a_certified_erratum() {
    let mut log = Log::new();
    let members = officers(Some(&mut log));
    let issuers: Vec<AuthorityPublic> = members.iter().map(AuthorityKey::public).collect();
    let t = log.checkpoint_past_issuer_delay();
    let (engine, events) = logged(engine_at(t + 1));
    let engine = engine.with_trust_anchor(log.anchor()).unwrap();
    // The thief forges ML-KEM-768 Compromised with a quorum of stolen issuer keys.
    let mut adv = engine
        .build_advisory(
            vec![Delta::SetAlgState {
                alg: AlgId::MlKem768,
                to: AlgState::Compromised,
            }],
            90 * 86_400,
        )
        .unwrap();
    sign_advisory(&mut adv, &[(0, &members[0]), (2, &members[2])]).unwrap();
    log.event(EventBody::AdvisoryHead {
        seq: adv.seq,
        digest: adv.hash(),
    });
    let t2 = log.checkpoint();
    engine.set_time(t2);
    engine.advance_trust_anchor(log.certified()).unwrap();
    adv.witness = Some(engine.trust_anchor().unwrap().witness_ref());
    engine.apply_certified_advisory(&adv, &issuers).unwrap();
    assert_eq!(
        engine.policy().registry().alg_state(AlgId::MlKem768),
        Some(AlgState::Compromised)
    );
    // No erratum is certified yet.
    assert!(engine.apply_erratum(&adv.hash()).is_err());
    // The controller escapes and its new authority logs the erratum.
    log.escape();
    let t3 = log.checkpoint();
    log.event(EventBody::Erratum {
        seq: adv.seq,
        digest: adv.hash(),
    });
    let t4 = log.checkpoint();
    engine.set_time(t4.max(t3));
    engine.advance_trust_anchor(log.certified()).unwrap();
    assert!(engine
        .trust_anchor()
        .unwrap()
        .is_advisory_withdrawn(&adv.hash()));
    assert!(engine.apply_erratum(&[9; 64]).is_err());
    let w = engine.apply_erratum(&adv.hash()).unwrap();
    assert!(w.state_changed);
    assert_eq!(
        engine.policy().registry().alg_state(AlgId::MlKem768),
        Some(AlgState::Active)
    );
    assert_eq!(engine.auth_mode(), AuthMode::Composite);
    assert!(matches!(
        last(&events),
        Error::AdvisoryWithdrawn {
            seq: 1,
            state_changed: true,
            ..
        }
    ));
    assert!(engine.apply_erratum(&adv.hash()).is_err());
}

/// Report 1 item 2 on the facade: a thief of the authority key that revokes below the floor
/// does not shrink the certified issuers or the quorum before an escape.
#[test]
fn revoke_all_issuers_attack_leaves_the_anchored_quorum_in_place() {
    let mut log = Log::new();
    let first = log.issuer(&[1; 8]);
    let second = log.issuer(&[2; 8]);
    let third = log.issuer(&[3; 8]);
    let t = log.checkpoint_past_issuer_delay();
    let engine = engine_at(t + 1).with_trust_anchor(log.anchor()).unwrap();
    for seq in [first, second, third] {
        log.revoke(RevocationTarget::Delegation(seq));
    }
    let t2 = log.checkpoint();
    engine.set_time(t2);
    engine.advance_trust_anchor(log.certified()).unwrap();
    let anchor = engine.trust_anchor().unwrap();
    assert_eq!(anchor.advisory_issuers().len(), 3);
    assert_eq!(anchor.advisory_threshold(), 2);
    // Two more checkpoints mature the revocations; the threshold keeps its basis.
    log.checkpoint();
    let t3 = log.checkpoint();
    engine.set_time(t3);
    engine.advance_trust_anchor(log.certified()).unwrap();
    let anchor = engine.trust_anchor().unwrap();
    assert_eq!(anchor.advisory_issuers().len(), 0);
    assert_eq!(anchor.advisory_threshold(), 3 / 2 + 1);
}

/// Report 3 H9: five fast time sources move the certified time ahead of the local monotonic
/// clock; the anchor records a time anomaly, the engine reports it and refuses
/// horizon-extending decisions until an operator clears it.
#[test]
fn fast_certified_time_is_a_time_anomaly_and_refuses_horizon_extension() {
    let mut log = Log::new();
    let t = log.checkpoint();
    let (engine, events) = logged(engine_at(t + 1));
    engine.set_monotonic(Some(10_000));
    let engine = engine.with_trust_anchor(log.anchor()).unwrap();
    // An honest checkpoint: certified and monotonic time advance together.
    let t2 = log.checkpoint();
    engine.set_time(t2);
    engine.set_monotonic(Some(10_000 + PERIOD));
    engine.advance_trust_anchor(log.certified()).unwrap();
    assert!(engine.trust_anchor().unwrap().time_anomaly().is_none());
    // The next one is certified two hours ahead of what the local monotonic clock saw.
    let mut fast = 0;
    for _ in 0..3 {
        fast = log.checkpoint();
    }
    log.clock.advance(7_200);
    let t4 = log.checkpoint();
    assert!(t4 > fast);
    engine.set_time(t4);
    engine.set_monotonic(Some(10_000 + 2 * PERIOD + 3 * PERIOD));
    engine.advance_trust_anchor(log.certified()).unwrap();
    assert!(matches!(last(&events), Error::TimeAnomaly { .. }));
    assert!(engine.trust_anchor().unwrap().time_anomaly().is_some());
    let bob = compact("bob");
    let err = engine.seal(OTP, &[bundle(&bob)], b"x").unwrap_err();
    assert!(matches!(err, Error::Anchor(_)), "{err:?}");
    engine.clear_time_anomaly().unwrap();
    assert!(engine.trust_anchor().unwrap().time_anomaly().is_none());
}

/// Report 3 H8: a keyless canary claim is not freshness-bound by itself. Unbound it raises an
/// alarm only; bound to a certified checkpoint head it must be recent, certified and not from
/// the future, so a banked solve cannot be fired at a chosen moment.
#[test]
fn banked_keyless_claim_cannot_be_fired_later() {
    use abri_canary::{
        Action as Ceiling, BoundClaim, Canary, CheckpointHead, Evidence, Rung, Scope, Verdict,
    };
    let mut log = Log::new();
    let t = log.checkpoint();
    let engine = engine_at(t + 1).with_trust_anchor(log.anchor()).unwrap();
    let p384 = Canary::keyless_p384("h8").unwrap();
    let v = Verdict {
        canary_id: p384.id(),
        subject: p384.subject(),
        scope: Scope::Algorithm,
        rung: Rung::Deployed,
        independent_engines: 2,
        engines: vec!["a".into(), "b".into()],
        dissent: Vec::new(),
        implementation: None,
        evidence: Evidence::Keyless,
        ceiling: Ceiling::Advisory,
    };
    // Without a head: alarm only.
    let actions = engine.observe_canary_claim(&p384, &v).unwrap();
    assert!(actions
        .iter()
        .all(|a| matches!(a, SafeAction::Alarm { .. })));
    assert!(!engine.policy().registry().alg_held(AlgId::EcdsaP384));
    let head = engine.trust_anchor().unwrap().claim_head();
    // A head that no certified checkpoint has is refused.
    let forged = CheckpointHead {
        digest: [5; 64],
        ..head
    };
    assert!(matches!(
        engine.observe_bound_canary_claim(&p384, &v, &forged),
        Err(Error::Anchor(_))
    ));
    // The solve is banked: a day later its head is stale.
    log.clock.advance(86_400);
    let t2 = log.checkpoint();
    engine.set_time(t2 + 1);
    engine.advance_trust_anchor(log.certified()).unwrap();
    assert!(matches!(
        engine.observe_bound_canary_claim(&p384, &v, &head),
        Err(Error::Anchor(_))
    ));
    // A head from the future is refused as well.
    let future = CheckpointHead {
        time: t2 + 10_000,
        ..engine.trust_anchor().unwrap().claim_head()
    };
    assert!(engine
        .observe_bound_canary_claim(&p384, &v, &future)
        .is_err());
    // The newest head acts.
    let fresh = engine.trust_anchor().unwrap().claim_head();
    let actions = engine
        .observe_bound_canary_claim(&p384, &v, &fresh)
        .unwrap();
    assert!(actions.contains(&SafeAction::HoldAlgorithm {
        alg: AlgId::P384Ecdh
    }));
    // The bound claim round-trips and the verifier refuses a stale head before any engine runs.
    let claim = abri_canary::Claim::discrete_log(&p384, &[1u8; 8]);
    let bound = BoundClaim::new(claim, head);
    assert_eq!(BoundClaim::decode(&bound.encode()).unwrap(), bound);
    let verifier = abri_canary::ClaimVerifier::standard();
    assert!(verifier
        .verify_bound(&p384, &bound, t2 + 1, 4 * 3600, &|_| true)
        .is_err());
}
