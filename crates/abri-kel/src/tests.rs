// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Tests of the verified log with real signatures. Most use ECDSA P-384 for speed; one
//! end-to-end test uses `AuthorityComposite`. Tests named `b01_` to `b22_` reproduce the
//! earlier proofs of concept against the current code and show that each attack now
//! fails.

use std::collections::HashSet;
use std::sync::Arc;

use abri_core::{AlgId, SigComponent, Zeroizing};
use abri_sig::{AuthorityComposite, AuthoritySuite, EcdsaP384, SignatureScheme};

use crate::*;

/// A fast scheme for logic tests: ECDSA P-384, which has no context input, so the context is
/// prepended to the message (keeping the domain separation that the log relies on).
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
    /// Declares an SLH-DSA component that this test scheme does not compute, so that the
    /// logic tests run fast. The diversity rule itself is tested with [`NoHashScheme`], and
    /// the end-to-end test uses the real authority composite.
    fn components(&self) -> FamilyList {
        vec![AlgId::EcdsaP384, AlgId::SlhDsaSha2_128s]
    }
}

/// The same signatures, declared honestly: no hash-based component.
struct NoHashScheme;

impl SignatureScheme for NoHashScheme {
    fn name(&self) -> &'static str {
        "test-ecdsa-p384-only"
    }
    fn keygen(&self) -> abri_core::Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        CtxEcdsa.keygen()
    }
    fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> abri_core::Result<Vec<u8>> {
        CtxEcdsa.sign(sk, msg, ctx)
    }
    fn verify(&self, vk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> abri_core::Result<()> {
        CtxEcdsa.verify(vk, msg, sig, ctx)
    }
}

impl KelScheme for NoHashScheme {
    fn components(&self) -> FamilyList {
        vec![AlgId::EcdsaP384]
    }
}

fn fast() -> Arc<dyn KelScheme> {
    Arc::new(CtxEcdsa)
}

/// Witness period `P` of the test logs.
const PERIOD: u64 = 60;
/// Checkpoint validity `V` of the test logs.
const VALIDITY: u64 = 3_600;
/// Start of the test clock.
const T0: u64 = 1_000_000;

fn cadence() -> Cadence {
    Cadence {
        period_secs: PERIOD,
        validity_secs: VALIDITY,
    }
}

/// Unsealed lifeboat keys of the next generation, for both branches: the pair that a primary
/// escape publishes and the pair that a reserve escape publishes.
struct NextGen {
    after_primary: (LifeboatKeys, LifeboatKeys),
    after_reserve: (LifeboatKeys, LifeboatKeys),
}

/// The ceremony for the generation after `g`: four lifeboat key sets at the allocated
/// positions.
fn next_gen(scheme: &dyn KelScheme, controller: ControllerId, g: u32) -> NextGen {
    let (p0, r0) = escape_positions(Chain::Primary, g).unwrap();
    let (p1, r1) = escape_positions(Chain::Reserve, g).unwrap();
    let k = |chain, pos| LifeboatKeys::generate(scheme, controller, chain, pos).unwrap();
    NextGen {
        after_primary: (k(Chain::Primary, p0), k(Chain::Reserve, r0)),
        after_reserve: (k(Chain::Primary, p1), k(Chain::Reserve, r1)),
    }
}

/// Seals a primary and a reserve lifeboat with the commitments their escapes will publish.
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

/// Verifying keys, signing keys and honest witnesses of a witness set.
type WitnessSet = (Vec<Vec<u8>>, Vec<Zeroizing<Vec<u8>>>, Vec<Witness>);

fn witness_set(scheme: &dyn KelScheme, f: u32, clock: &Arc<ManualClock>) -> WitnessSet {
    let mut keys = Vec::new();
    let mut sks = Vec::new();
    let mut witnesses = Vec::new();
    for i in 0..(3 * f + 1) {
        let (vk, sk) = scheme.keygen().unwrap();
        keys.push(vk);
        sks.push(sk.clone());
        witnesses.push(Witness::new(i, sk, clock.clone()));
    }
    (keys, sks, witnesses)
}

struct World {
    scheme: Arc<dyn KelScheme>,
    kel: Kel,
    auth_sk: Zeroizing<Vec<u8>>,
    primary: Option<Lifeboat>,
    reserve: Option<Lifeboat>,
    next: Option<NextGen>,
    witnesses: Vec<Witness>,
    witness_sks: Vec<Zeroizing<Vec<u8>>>,
    clock: Arc<ManualClock>,
}

impl World {
    fn new(scheme: Arc<dyn KelScheme>, f: u32, delay: u32) -> World {
        let clock = Arc::new(ManualClock::new(T0));
        let (auth_pk, auth_sk) = scheme.keygen().unwrap();
        let p0 = LifeboatKeys::generate(
            scheme.as_ref(),
            ControllerId::ZERO,
            Chain::Primary,
            INCEPTION_POSITIONS.0,
        )
        .unwrap();
        let r0 = LifeboatKeys::generate(
            scheme.as_ref(),
            ControllerId::ZERO,
            Chain::Reserve,
            INCEPTION_POSITIONS.1,
        )
        .unwrap();
        let (keys, witness_sks, witnesses) = witness_set(scheme.as_ref(), f, &clock);
        let inc = Inception {
            authority: auth_pk,
            primary: p0.commit(),
            reserve: r0.commit(),
            witnesses: WitnessConfig {
                f,
                max_skew_secs: 10,
                keys,
            },
            cadence: cadence(),
            reserve_delay: delay,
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
        let (primary, reserve) = seal_pair((p0, r0), c, &next);
        World {
            scheme,
            kel,
            auth_sk,
            primary: Some(primary),
            reserve: Some(reserve),
            next: Some(next),
            witnesses,
            witness_sks,
            clock,
        }
    }

    fn sk(&self) -> &dyn SignatureScheme {
        self.scheme.as_ref()
    }

    fn st(&self) -> &KelState {
        self.kel.tentative_state()
    }

    fn certified(&self) -> &CertifiedState {
        self.kel.certified().expect("a certified checkpoint")
    }

    /// Signs `body` with the authority key and appends it.
    fn authority_event(&mut self, body: EventBody) -> Result<()> {
        let ev = self.kel.next_event(body);
        let s = SignedEvent::sign_authority(self.sk(), &self.auth_sk, ev)?;
        self.kel.append_event(s)
    }

    fn delegate(&mut self, kind: DelegationKind, key: &[u8]) -> Result<()> {
        self.authority_event(EventBody::Delegation {
            kind,
            key: key.to_vec(),
            scope: b"scope".to_vec(),
        })
    }

    fn lifeboat(&self, chain: Chain) -> &Lifeboat {
        match chain {
            Chain::Primary => self.primary.as_ref(),
            Chain::Reserve => self.reserve.as_ref(),
        }
        .expect("lifeboat held")
    }

    /// The escape through `chain` as the next event of the log, signed by the successor key.
    fn escape_event(&self, chain: Chain) -> SignedEvent {
        let lb = self.lifeboat(chain);
        let ev = self.kel.next_event(lb.escape_event_body());
        lb.sign_escape(self.sk(), ev).unwrap()
    }

    /// Adopts the outcome of an escape through `chain` that took effect: the successor key
    /// becomes the authority key, the next lifeboats of that branch are sealed with a fresh
    /// ceremony for the generation after.
    fn adopt(&mut self, chain: Chain) {
        let used = match chain {
            Chain::Primary => self.primary.take(),
            Chain::Reserve => self.reserve.take(),
        }
        .unwrap();
        assert_eq!(self.st().authority, used.successor());
        self.auth_sk = used.into_successor_key();
        let next = self.next.take().unwrap();
        let c = self.kel.controller();
        let after = next_gen(self.scheme.as_ref(), c, self.st().generation);
        let pair = match chain {
            Chain::Primary => next.after_primary,
            Chain::Reserve => next.after_reserve,
        };
        let (p, r) = seal_pair(pair, c, &after);
        assert_eq!(p.commit(), self.st().primary);
        assert_eq!(r.commit(), self.st().reserve);
        self.primary = Some(p);
        self.reserve = Some(r);
        self.next = Some(after);
    }

    /// Cosignatures of the first quorum of honest witnesses at time `t`.
    fn certificate_at(&mut self, t: u64) -> Result<Certificate> {
        let body = self.kel.next_checkpoint_body();
        let q = self.st().witnesses.quorum();
        let mut sigs = Vec::new();
        for w in self.witnesses.iter_mut().take(q) {
            sigs.push(w.cosign(self.scheme.as_ref(), &self.kel, &body, t)?);
        }
        Ok(Certificate::assemble(body, sigs))
    }

    /// A certificate over `body` signed by every witness key without any check (more than f
    /// faulty witnesses, or a forged request path).
    fn forced_certificate(&self, body: CheckpointBody, t: u64) -> Certificate {
        let sigs = self
            .witness_sks
            .iter()
            .enumerate()
            .map(|(i, sk)| sign_cosignature(self.sk(), sk, i as u32, &body, t).unwrap())
            .collect();
        Certificate::assemble(body, sigs)
    }

    /// Advances the clock by one witness period and appends an honest checkpoint received
    /// at once.
    fn checkpoint(&mut self) -> CheckpointEffects {
        self.clock.advance(PERIOD);
        let t = self.clock.now();
        let cert = self.certificate_at(t).unwrap();
        self.kel.append_checkpoint(cert, t).unwrap()
    }
}

fn escape_body(s: &SignedEvent) -> &EscapeBody {
    match &s.event.body {
        EventBody::PrimaryEscape(b) | EventBody::ReserveEscape(b) => b,
        _ => panic!("not an escape"),
    }
}

/// Signs `ev` with `sk` as an escape authorisation and attaches `lms`.
fn escape_with(scheme: &dyn SignatureScheme, sk: &[u8], ev: Event, lms: &[u8]) -> SignedEvent {
    let signature = scheme
        .sign(sk, &ev.digest(), crate::labels::POSSESSION.as_bytes())
        .unwrap();
    SignedEvent {
        event: ev,
        signature,
        escape_signature: lms.to_vec(),
    }
}

// ---------------------------------------------------------------------------------------
// Inception, delegation, encodings
// ---------------------------------------------------------------------------------------

#[test]
fn inception_defines_the_controller_and_rejects_bad_signatures() {
    let w = World::new(fast(), 1, 3);
    let first = match &w.kel.entries()[0] {
        Entry::Event(s) => s.clone(),
        _ => unreachable!(),
    };
    assert_eq!(w.kel.controller(), first.event.controller_id());
    assert_eq!(w.st().generation, 0);
    assert_eq!(w.st().event_count, 1);
    assert!(w.kel.certified().is_none(), "nothing is certified yet");
    let mut bad = first.clone();
    let last = bad.signature.len() - 1;
    bad.signature[last] ^= 1;
    assert!(matches!(
        Kel::incept(fast(), bad),
        Err(KelError::BadSignature(_))
    ));
    let (_, other_sk) = fast().keygen().unwrap();
    let forged =
        SignedEvent::sign_authority(fast().as_ref(), &other_sk, first.event.clone()).unwrap();
    assert!(matches!(
        Kel::incept(fast(), forged),
        Err(KelError::BadSignature(_))
    ));
    let mut ev = first.event.clone();
    ev.controller = ControllerId([1; 64]);
    let s = SignedEvent::sign_authority(fast().as_ref(), &w.auth_sk, ev).unwrap();
    assert!(matches!(
        Kel::incept(fast(), s),
        Err(KelError::InvalidInception(_))
    ));
}

#[test]
fn inception_rules_on_positions_delay_cadence_witnesses_and_families() {
    let w = World::new(fast(), 1, 3);
    let Entry::Event(first) = w.kel.entries()[0].clone() else {
        unreachable!()
    };
    let EventBody::Inception(inc) = first.event.body.clone() else {
        unreachable!()
    };
    let try_with = |edit: &dyn Fn(&mut Inception)| {
        let mut i = inc.clone();
        edit(&mut i);
        let mut ev = first.event.clone();
        ev.body = EventBody::Inception(i);
        let s = SignedEvent::sign_authority(fast().as_ref(), &w.auth_sk, ev).unwrap();
        Kel::incept(fast(), s)
    };
    // The reserve delay is at least two checkpoints.
    for d in [0, 1] {
        assert!(matches!(
            try_with(&|i| i.reserve_delay = d),
            Err(KelError::InvalidInception(_))
        ));
    }
    assert!(try_with(&|i| i.reserve_delay = 2).is_ok());
    // Positions are exactly (0, 0) and (0, 1).
    assert!(
        try_with(&|i| std::mem::swap(&mut i.primary.position, &mut i.reserve.position)).is_err()
    );
    assert!(try_with(&|i| i.primary.position = Position::new(1, 0)).is_err());
    assert!(try_with(&|i| i.reserve.position = Position::new(0, u32::MAX)).is_err());
    // Cadence 0 < P < V.
    assert!(try_with(&|i| i.cadence.period_secs = 0).is_err());
    assert!(try_with(&|i| i.cadence.validity_secs = i.cadence.period_secs).is_err());
    // Witness sets: 3f + 1 distinct keys.
    assert!(try_with(&|i| {
        i.witnesses.keys.pop();
    })
    .is_err());
    assert!(matches!(
        try_with(&|i| i.witnesses.keys[3] = i.witnesses.keys[0].clone()),
        Err(KelError::InvalidWitnessSet("duplicate witness key"))
    ));
    // Family lists: diverse and equal to the log scheme's components.
    assert!(matches!(
        try_with(&|i| i.primary.families = vec![AlgId::EcdsaP384]),
        Err(KelError::NotDiverse(_))
    ));
    assert!(matches!(
        try_with(&|i| i.reserve.families = vec![AlgId::MlDsa65, AlgId::SlhDsaSha2_128s]),
        Err(KelError::NotDiverse(_))
    ));
    assert!(try_with(&|_| {}).is_ok());
}

#[test]
fn b02_the_diversity_rule_needs_a_hash_based_successor_component() {
    // A scheme without a hash-based component cannot hold a lifeboat ceremony.
    let scheme = NoHashScheme;
    assert!(matches!(
        LifeboatKeys::generate(
            &scheme,
            ControllerId::ZERO,
            Chain::Primary,
            INCEPTION_POSITIONS.0
        ),
        Err(KelError::NotDiverse(_))
    ));
    // Slots that no lifeboat can occupy are refused at the ceremony.
    assert_eq!(
        LifeboatKeys::generate(
            &CtxEcdsa,
            ControllerId::ZERO,
            Chain::Primary,
            INCEPTION_POSITIONS.1
        )
        .err(),
        Some(KelError::UnexpectedPosition)
    );
    // Sealing checks the controller binding and the allocated next positions, and changes
    // nothing when it refuses.
    let c = ControllerId([3; 64]);
    let mut k = LifeboatKeys::generate(&CtxEcdsa, c, Chain::Reserve, Position::new(4, 1)).unwrap();
    let n = next_gen(&CtxEcdsa, c, 4);
    assert_eq!(
        k.seal(c, n.after_primary.0.commit(), n.after_primary.1.commit())
            .err(),
        Some(KelError::UnexpectedPosition),
        "a reserve lifeboat publishes the reserve branch positions"
    );
    assert_eq!(
        k.seal(
            ControllerId([4; 64]),
            n.after_reserve.0.commit(),
            n.after_reserve.1.commit()
        )
        .err(),
        Some(KelError::WrongController)
    );
    let mut bad = n.after_reserve.0.commit();
    bad.families = vec![AlgId::EcdsaP384];
    assert!(matches!(
        k.seal(c, bad, n.after_reserve.1.commit()),
        Err(KelError::NotDiverse(_))
    ));
    assert!(!k.is_sealed());
    let lb = k
        .seal(c, n.after_reserve.0.commit(), n.after_reserve.1.commit())
        .unwrap();
    assert!(k.is_sealed());
    assert_eq!(
        k.seal(c, n.after_reserve.0.commit(), n.after_reserve.1.commit())
            .err(),
        Some(KelError::InvalidEvent("lifeboat already sealed")),
        "the one-time key signs once"
    );
    // The ceremony signature verifies over the statement and nothing else.
    abri_sig::LmsOneTime
        .verify(
            &lb.reveal().lms_key,
            &lb.escape_body().statement(c),
            lb.lms_signature(),
            b"",
        )
        .unwrap();
    assert!(format!("{lb:?}").starts_with("Lifeboat"));
    assert!(format!("{k:?}").starts_with("LifeboatKeys"));
}

#[test]
fn delegations_are_signed_ordered_and_replay_is_rejected() {
    let mut w = World::new(fast(), 1, 3);
    w.delegate(DelegationKind::Delegate, b"delegate-1").unwrap();
    w.delegate(DelegationKind::AdvisoryIssuer, b"issuer-1")
        .unwrap();
    w.checkpoint();
    let c = w.certified();
    assert!(c.is_active_delegate(b"delegate-1"));
    assert!(c.is_active_advisory_issuer(b"issuer-1"));
    assert!(!c.is_active_delegate(b"issuer-1"));
    assert_eq!(c.active_delegations(DelegationKind::Delegate).len(), 1);
    let Entry::Event(last) = w.kel.entries()[2].clone() else {
        unreachable!()
    };
    assert!(matches!(
        w.kel.append_event(last.clone()),
        Err(KelError::BadSequence { .. })
    ));
    let mut stale = w.kel.next_event(EventBody::Delegation {
        kind: DelegationKind::Delegate,
        key: b"x".to_vec(),
        scope: vec![],
    });
    stale.prev = [3; 64];
    let s = SignedEvent::sign_authority(w.sk(), &w.auth_sk, stale).unwrap();
    assert!(matches!(w.kel.append_event(s), Err(KelError::BadPrevious)));
    let (_, rogue) = w.scheme.keygen().unwrap();
    let ev = w.kel.next_event(EventBody::Delegation {
        kind: DelegationKind::Delegate,
        key: b"evil".to_vec(),
        scope: vec![],
    });
    let s = SignedEvent::sign_authority(w.sk(), &rogue, ev).unwrap();
    assert!(matches!(
        w.kel.append_event(s),
        Err(KelError::BadSignature(_))
    ));
    let mut ev = w.kel.next_event(EventBody::Delegation {
        kind: DelegationKind::Delegate,
        key: b"good".to_vec(),
        scope: vec![],
    });
    let s = SignedEvent::sign_authority(w.sk(), &w.auth_sk, ev.clone()).unwrap();
    ev.body = EventBody::Delegation {
        kind: DelegationKind::Delegate,
        key: b"evil".to_vec(),
        scope: vec![],
    };
    let tampered = SignedEvent { event: ev, ..s };
    assert!(matches!(
        w.kel.append_event(tampered),
        Err(KelError::BadSignature(_))
    ));
    // An authority event may not carry an escape signature.
    let ev = w.kel.next_event(EventBody::Delegation {
        kind: DelegationKind::Delegate,
        key: b"k".to_vec(),
        scope: vec![],
    });
    let mut s = SignedEvent::sign_authority(w.sk(), &w.auth_sk, ev).unwrap();
    s.escape_signature = vec![1];
    assert!(matches!(
        w.kel.append_event(s),
        Err(KelError::InvalidEvent(_))
    ));
    assert_eq!(w.st().event_count, 3);
}

#[test]
fn replay_rebuilds_the_same_state_and_rejects_reordering() {
    let mut w = World::new(fast(), 1, 2);
    w.delegate(DelegationKind::Delegate, b"d1").unwrap();
    w.authority_event(EventBody::BundleCertification {
        fingerprint: [5; 64],
        kind: BundleKind::Recipient,
        valid_until: T0 + 10_000,
    })
    .unwrap();
    w.checkpoint();
    let e = w.escape_event(Chain::Primary);
    w.kel.append_event(e).unwrap();
    w.adopt(Chain::Primary);
    w.checkpoint();
    let entries = w.kel.entries().to_vec();
    let at = w.certified().received_at();
    let again = Kel::replay(fast(), &entries, at).unwrap();
    assert_eq!(again.tentative_state(), w.st());
    assert_eq!(again.certified(), w.kel.certified());
    let mut swapped = entries.clone();
    swapped.swap(1, 2);
    assert!(Kel::replay(fast(), &swapped, at).is_err());
    assert!(Kel::replay(fast(), &entries[1..], at).is_err());
    for e in &entries {
        match e {
            Entry::Event(s) => assert_eq!(&SignedEvent::decode(&s.encode()).unwrap(), s),
            Entry::Checkpoint(c) => assert_eq!(&Certificate::decode(&c.encode()).unwrap(), c),
        }
    }
}

// ---------------------------------------------------------------------------------------
// Certification: relying parties see only the certified prefix
// ---------------------------------------------------------------------------------------

#[test]
fn b06_events_take_effect_for_relying_parties_only_when_certified() {
    let mut w = World::new(fast(), 1, 2);
    w.delegate(DelegationKind::Delegate, b"early").unwrap();
    assert!(w.kel.certified().is_none());
    w.checkpoint();
    assert!(w.certified().is_active_delegate(b"early"));
    // A delegation in the pending suffix is invisible until a checkpoint covers it.
    w.delegate(DelegationKind::Delegate, b"late").unwrap();
    assert!(!w.certified().is_active_delegate(b"late"));
    assert_eq!(w.certified().state().event_count, 2);
    // A primary escape in the suffix changes the tentative authority only.
    let old = w.certified().authority().to_vec();
    let e = w.escape_event(Chain::Primary);
    let successor = w.lifeboat(Chain::Primary).successor().to_vec();
    w.kel.append_event(e).unwrap();
    assert_eq!(w.st().authority, successor);
    assert_eq!(w.certified().authority(), &old[..]);
    assert_eq!(w.certified().generation(), 0);
    assert!(w.certified().is_active_delegate(b"early"));
    w.adopt(Chain::Primary);
    w.checkpoint();
    let c = w.certified();
    assert_eq!(c.authority(), &successor[..]);
    assert_eq!(c.generation(), 1);
    assert!(!c.is_active_delegate(b"early") && !c.is_active_delegate(b"late"));
    assert_eq!(c.controller(), w.kel.controller());
    assert_eq!(c.cadence(), cadence());
    assert_eq!(c.witnesses().quorum(), 3);
    assert!(c.pending_reserve().is_none());
}

#[test]
fn b06_bundles_are_certified_revoked_and_voided_by_escapes() {
    let mut w = World::new(fast(), 1, 2);
    let (fp1, fp2) = ([1u8; 64], [2u8; 64]);
    let until = T0 + 50_000;
    let certify = |fp: [u8; 64], kind, valid_until| EventBody::BundleCertification {
        fingerprint: fp,
        kind,
        valid_until,
    };
    w.authority_event(certify(fp1, BundleKind::Recipient, until))
        .unwrap();
    w.authority_event(certify(fp2, BundleKind::Signing, until))
        .unwrap();
    assert!(w.kel.certified().is_none());
    w.checkpoint();
    let now = w.clock.now();
    {
        let c = w.certified();
        assert!(c.is_bundle_certified(&fp1, BundleKind::Recipient, now));
        assert!(!c.is_bundle_certified(&fp1, BundleKind::Signing, now));
        assert!(c.is_bundle_certified(&fp2, BundleKind::Signing, until));
        assert!(!c.is_bundle_certified(&fp2, BundleKind::Signing, until + 1));
        assert!(!c.is_bundle_certified(&[3; 64], BundleKind::Recipient, now));
    }
    // Re-certification must keep the kind and extend the validity.
    assert!(w
        .authority_event(certify(fp1, BundleKind::Recipient, until))
        .is_err());
    assert!(w
        .authority_event(certify(fp1, BundleKind::Signing, until + 1))
        .is_err());
    assert!(w
        .authority_event(certify([0; 64], BundleKind::Signing, until))
        .is_err());
    w.authority_event(certify(fp1, BundleKind::Recipient, until + 9))
        .unwrap();
    // Revocation: of an active bundle only; uncertified until the next checkpoint.
    w.authority_event(EventBody::Revocation(RevocationTarget::Bundle(fp2)))
        .unwrap();
    assert!(w
        .authority_event(EventBody::Revocation(RevocationTarget::Bundle(fp2)))
        .is_err());
    assert!(w
        .authority_event(EventBody::Revocation(RevocationTarget::Bundle([7; 64])))
        .is_err());
    assert!(w
        .certified()
        .is_bundle_certified(&fp2, BundleKind::Signing, now));
    w.checkpoint();
    let c = w.certified();
    assert!(!c.is_bundle_certified(&fp2, BundleKind::Signing, now));
    assert!(c.is_bundle_certified(&fp1, BundleKind::Recipient, until + 9));
    assert_eq!(c.bundle(&fp1).unwrap().valid_until, until + 9);
    c.state().check_invariants().unwrap();
    // An escape voids every bundle; the successor re-certifies what it keeps.
    let e = w.escape_event(Chain::Primary);
    w.kel.append_event(e).unwrap();
    w.adopt(Chain::Primary);
    w.authority_event(certify(fp2, BundleKind::Signing, until))
        .unwrap();
    w.checkpoint();
    let c = w.certified();
    assert!(!c.is_bundle_certified(&fp1, BundleKind::Recipient, now));
    assert!(c.is_bundle_certified(&fp2, BundleKind::Signing, now));
    c.state().check_invariants().unwrap();
}

#[test]
fn b06_delegations_can_be_revoked_one_by_one() {
    let mut w = World::new(fast(), 1, 2);
    w.delegate(DelegationKind::Delegate, b"d1").unwrap(); // seq 1
    w.delegate(DelegationKind::AdvisoryIssuer, b"i1").unwrap(); // seq 2
    w.authority_event(EventBody::Revocation(RevocationTarget::Delegation(1)))
        .unwrap();
    assert!(w
        .authority_event(EventBody::Revocation(RevocationTarget::Delegation(1)))
        .is_err());
    assert!(w
        .authority_event(EventBody::Revocation(RevocationTarget::Delegation(0)))
        .is_err());
    w.checkpoint();
    let c = w.certified();
    assert!(!c.is_active_delegate(b"d1"));
    assert!(c.is_active_advisory_issuer(b"i1"));
}

// ---------------------------------------------------------------------------------------
// Escapes
// ---------------------------------------------------------------------------------------

#[test]
fn primary_escape_takes_effect_at_once_with_the_committed_successor() {
    let mut w = World::new(fast(), 1, 3);
    let old_auth = w.st().authority.clone();
    let successor = w.lifeboat(Chain::Primary).successor().to_vec();
    let e = w.escape_event(Chain::Primary);
    w.kel.append_event(e).unwrap();
    w.adopt(Chain::Primary);
    let st = w.st();
    assert_eq!(st.generation, 1);
    assert_eq!(st.authority, successor);
    assert_ne!(st.authority, old_auth);
    assert_eq!(st.primary.position, Position::new(1, 0));
    assert_eq!(st.reserve.position, Position::new(1, 1));
    st.check_invariants().unwrap();
    // The old authority key no longer signs; the successor does.
    let ev = w.kel.next_event(EventBody::Delegation {
        kind: DelegationKind::Delegate,
        key: b"k".to_vec(),
        scope: vec![],
    });
    let (_, old_sk) = fast().keygen().unwrap();
    assert!(w
        .kel
        .append_event(SignedEvent::sign_authority(w.sk(), &old_sk, ev.clone()).unwrap())
        .is_err());
    w.kel
        .append_event(SignedEvent::sign_authority(w.sk(), &w.auth_sk, ev).unwrap())
        .unwrap();
}

#[test]
fn forged_escapes_are_rejected() {
    let mut w = World::new(fast(), 1, 3);
    let before = w.st().clone();
    let lb = w.lifeboat(Chain::Primary);
    let real = lb.escape_body();
    let lms = lb.lms_signature().to_vec();
    let succ_sk = lb.successor_signing_key().clone();
    let c = w.kel.controller();
    let try_body = |w: &mut World, body: EscapeBody, sk: &[u8], lms: &[u8]| {
        let ev = w.kel.next_event(EventBody::PrimaryEscape(body));
        let s = escape_with(w.sk(), sk, ev, lms);
        w.kel.append_event(s)
    };

    // 1. Another lifeboat's encoding does not match the commitment.
    let mut other = LifeboatKeys::generate(
        &CtxEcdsa,
        ControllerId::ZERO,
        Chain::Primary,
        INCEPTION_POSITIONS.0,
    )
    .unwrap();
    let n = next_gen(&CtxEcdsa, c, 0);
    let attacker = other
        .seal(c, n.after_primary.0.commit(), n.after_primary.1.commit())
        .unwrap();
    assert_eq!(
        try_body(
            &mut w,
            attacker.escape_body(),
            attacker.successor_signing_key(),
            attacker.lms_signature()
        ),
        Err(KelError::CommitmentMismatch)
    );
    // 2. Each field of X matters: successor, LMS key, salt, binding, families.
    let edits: [&dyn Fn(&mut EscapeBody); 5] = [
        &|b: &mut EscapeBody| b.reveal.successor[0] ^= 1,
        &|b: &mut EscapeBody| b.reveal.lms_key[20] ^= 1,
        &|b: &mut EscapeBody| b.reveal.salt[0] ^= 1,
        &|b: &mut EscapeBody| b.reveal.controller = c,
        &|b: &mut EscapeBody| b.reveal.families.reverse(),
    ];
    for edit in edits {
        let mut b = real.clone();
        edit(&mut b);
        assert_eq!(
            try_body(&mut w, b, &succ_sk, &lms),
            Err(KelError::CommitmentMismatch)
        );
    }
    // 3. The right encoding with a signature from another LMS key, a flipped bit, a
    //    truncation, or nothing.
    assert_eq!(
        try_body(&mut w, real.clone(), &succ_sk, attacker.lms_signature()),
        Err(KelError::BadEscapeSignature)
    );
    let mut flipped = lms.clone();
    flipped[600] ^= 0x40;
    for bad in [flipped, lms[..100].to_vec(), Vec::new()] {
        assert_eq!(
            try_body(&mut w, real.clone(), &succ_sk, &bad),
            Err(KelError::BadEscapeSignature)
        );
    }
    // 4. Changed next commitments are not covered by the ceremony statement.
    let mut b = real.clone();
    b.next_reserve.commitment = n.after_reserve.1.commit().commitment;
    assert_eq!(
        try_body(&mut w, b, &succ_sk, &lms),
        Err(KelError::BadEscapeSignature)
    );
    // 5. A next family list that differs from the scheme is refused.
    let mut b = real.clone();
    b.next_primary.families = vec![AlgId::SlhDsaSha2_128s];
    assert!(matches!(
        try_body(&mut w, b, &succ_sk, &lms),
        Err(KelError::NotDiverse(_))
    ));
    // 6. The chain must match the event kind.
    let ev = w.kel.next_event(EventBody::ReserveEscape(real.clone()));
    assert!(w
        .kel
        .append_event(escape_with(w.sk(), &succ_sk, ev, &lms))
        .is_err());
    assert_eq!(w.st(), &before, "failed appends must not change the log");
    assert_eq!(w.kel.entries().len(), 1);
}

#[test]
fn b02_escape_needs_the_committed_successor_to_authorise_it() {
    let mut w = World::new(fast(), 1, 3);
    let lb = w.lifeboat(Chain::Primary);
    let ev = w.kel.next_event(lb.escape_event_body());
    let lms = lb.lms_signature().to_vec();
    let succ = lb.successor_signing_key().clone();
    // An unrelated key's signature, the successor under the wrong context, and the old
    // authority key are all rejected.
    let (_, other_sk) = w.scheme.keygen().unwrap();
    let s = escape_with(w.sk(), &other_sk, ev.clone(), &lms);
    assert!(matches!(
        w.kel.append_event(s),
        Err(KelError::BadSignature(_))
    ));
    let s = SignedEvent {
        signature: w
            .scheme
            .sign(&succ, &ev.digest(), crate::labels::EVENT.as_bytes())
            .unwrap(),
        escape_signature: lms.clone(),
        event: ev.clone(),
    };
    assert!(matches!(
        w.kel.append_event(s),
        Err(KelError::BadSignature(_))
    ));
    let s = escape_with(w.sk(), &w.auth_sk, ev.clone(), &lms);
    assert!(matches!(
        w.kel.append_event(s),
        Err(KelError::BadSignature(_))
    ));
    // The lifeboat refuses to sign an event that is not its escape.
    let other = w.kel.next_event(EventBody::Delegation {
        kind: DelegationKind::Delegate,
        key: b"x".to_vec(),
        scope: vec![],
    });
    assert!(w
        .lifeboat(Chain::Primary)
        .sign_escape(w.sk(), other)
        .is_err());
    let s = escape_with(w.sk(), &succ, ev, &lms);
    w.kel.append_event(s).unwrap();
}

#[test]
fn replayed_escapes_are_rejected_everywhere() {
    let mut w = World::new(fast(), 1, 3);
    let first = w.escape_event(Chain::Primary);
    w.kel.append_event(first.clone()).unwrap();
    w.adopt(Chain::Primary);
    // Verbatim replay: stale sequence.
    assert!(matches!(
        w.kel.append_event(first.clone()),
        Err(KelError::BadSequence { .. })
    ));
    // Re-targeted replay with fixed seq and prev: the position is stale.
    let mut retarget = first.clone();
    retarget.event.seq = w.st().event_count;
    retarget.event.prev = w.st().head;
    assert_eq!(w.kel.append_event(retarget), Err(KelError::StalePosition));
    // Cross-controller replay: another log rejects it.
    let mut other = World::new(fast(), 1, 3);
    assert_eq!(
        other.kel.append_event(first),
        Err(KelError::WrongController)
    );
    other.delegate(DelegationKind::Delegate, b"d").unwrap();
}

/// Regression: a raced escape is re-submitted after a competing event, signed
/// again by the successor key only, and verifies; its body and LMS signature are unchanged.
#[test]
fn b01_raced_escape_resubmitted_after_a_competing_event_verifies() {
    let mut w = World::new(fast(), 1, 2);
    let first = w.escape_event(Chain::Primary);
    // A thief with the stolen authority key appends first.
    let stolen = w.auth_sk.clone();
    let ev = w.kel.next_event(EventBody::Delegation {
        kind: DelegationKind::Delegate,
        key: b"thief".to_vec(),
        scope: vec![],
    });
    w.kel
        .append_event(SignedEvent::sign_authority(w.sk(), &stolen, ev).unwrap())
        .unwrap();
    assert!(matches!(
        w.kel.append_event(first.clone()),
        Err(KelError::BadSequence { .. })
    ));
    let again = w.escape_event(Chain::Primary);
    assert_eq!(escape_body(&again), escape_body(&first));
    assert_eq!(again.escape_signature, first.escape_signature);
    assert_ne!(again.event.digest(), first.event.digest());
    w.kel.append_event(again).unwrap();
    w.adopt(Chain::Primary);
    w.checkpoint();
    assert!(!w.certified().is_active_delegate(b"thief"));
    assert_eq!(w.certified().generation(), 1);
}

/// Regression: the thief races the escape
/// three times, but every attempt carries the one ceremony LMS signature over one statement,
/// so there is nothing to combine; and a valid LMS signature is not enough anyway, because
/// the escape installs only the committed successor and needs its signature.
#[test]
fn b01_raced_escapes_give_the_thief_nothing() {
    let mut w = World::new(fast(), 1, 2);
    let c = w.kel.controller();
    let stolen = w.auth_sk.clone();
    let mut attempts = Vec::new();
    for round in 0..3 {
        let e = w.escape_event(Chain::Primary);
        let ev = w.kel.next_event(EventBody::Delegation {
            kind: DelegationKind::Delegate,
            key: format!("thief-{round}").into_bytes(),
            scope: vec![],
        });
        w.kel
            .append_event(SignedEvent::sign_authority(w.sk(), &stolen, ev).unwrap())
            .unwrap();
        assert!(matches!(
            w.kel.append_event(e.clone()),
            Err(KelError::BadSequence { .. })
        ));
        attempts.push(e);
    }
    let lms: HashSet<Vec<u8>> = attempts
        .iter()
        .map(|e| e.escape_signature.clone())
        .collect();
    let statements: HashSet<Vec<u8>> = attempts
        .iter()
        .map(|e| escape_body(e).statement(c))
        .collect();
    assert_eq!(lms.len(), 1, "one LMS signature in total");
    assert_eq!(statements.len(), 1, "over one statement");
    let sig = lms.into_iter().next().unwrap();
    assert_eq!(&sig[..4], &[0, 0, 0, 0]);

    let real = w.lifeboat(Chain::Primary).escape_body();
    let real_event_body = w.lifeboat(Chain::Primary).escape_event_body();
    let (thief_pk, thief_sk) = w.scheme.keygen().unwrap();
    // (a) Its own successor key in X: the reveal does not match the commitment.
    let mut b = real.clone();
    b.reveal.successor = thief_pk;
    let ev = w.kel.next_event(EventBody::PrimaryEscape(b));
    let s = escape_with(w.sk(), &thief_sk, ev, &sig);
    assert_eq!(w.kel.append_event(s), Err(KelError::CommitmentMismatch));
    // (b) The real X with its own next commitments: the ceremony statement does not cover
    //     them.
    let mut b = real;
    let mine = next_gen(&CtxEcdsa, c, 0);
    b.next_primary = mine.after_primary.0.commit();
    b.next_reserve = mine.after_primary.1.commit();
    let ev = w.kel.next_event(EventBody::PrimaryEscape(b));
    let s = escape_with(w.sk(), &thief_sk, ev, &sig);
    assert_eq!(w.kel.append_event(s), Err(KelError::BadEscapeSignature));
    // (c) Everything genuine, including the LMS signature, but authorised by the thief.
    let ev = w.kel.next_event(real_event_body);
    let s = escape_with(w.sk(), &thief_sk, ev, &sig);
    assert!(matches!(
        w.kel.append_event(s),
        Err(KelError::BadSignature(_))
    ));
    // The controller's escape, re-signed by the successor, still works, and voids the
    // thief's delegations.
    let e = w.escape_event(Chain::Primary);
    assert_eq!(e.escape_signature, sig);
    w.kel.append_event(e).unwrap();
    w.adopt(Chain::Primary);
    w.checkpoint();
    let cs = w.certified();
    assert!(cs.active_delegations(DelegationKind::Delegate).is_empty());
    assert_ne!(cs.authority(), &w.scheme.keygen().unwrap().0[..]);
}

// ---------------------------------------------------------------------------------------
// Positions
// ---------------------------------------------------------------------------------------

#[test]
fn b04_new_positions_must_be_the_allocated_ones() {
    let mut w = World::new(fast(), 1, 5);
    assert_eq!(
        w.st().next_positions(Chain::Primary).unwrap(),
        (Position::new(1, 0), Position::new(1, 1))
    );
    assert_eq!(
        w.st().next_positions(Chain::Reserve).unwrap(),
        (Position::new(1, 2), Position::new(1, 3))
    );
    // The attack: a reserve escape that publishes (1, u32::MAX - 1) and
    // (1, u32::MAX) is refused before any signature check.
    for (chain, p, r) in [
        (Chain::Reserve, (1, u32::MAX - 1), (1, u32::MAX)),
        (Chain::Reserve, (1, 0), (1, 1)),
        (Chain::Primary, (1, 2), (1, 3)),
        (Chain::Primary, (0, 5), (0, 6)),
        (Chain::Primary, (2, 0), (2, 1)),
        (Chain::Primary, (1, 1), (1, 1)),
    ] {
        let lb = w.lifeboat(chain);
        let mut b = lb.escape_body();
        b.next_primary.position = Position::new(p.0, p.1);
        b.next_reserve.position = Position::new(r.0, r.1);
        let body = match chain {
            Chain::Primary => EventBody::PrimaryEscape(b),
            Chain::Reserve => EventBody::ReserveEscape(b),
        };
        let ev = w.kel.next_event(body);
        let s = escape_with(w.sk(), lb.successor_signing_key(), ev, lb.lms_signature());
        assert_eq!(
            w.kel.append_event(s),
            Err(KelError::UnexpectedPosition),
            "{chain:?} {p:?} {r:?}"
        );
    }
    // The honest reserve escape is cancelled by the primary escape inside the delay.
    let e = w.escape_event(Chain::Reserve);
    w.kel.append_event(e).unwrap();
    w.checkpoint();
    let e = w.escape_event(Chain::Primary);
    w.kel.append_event(e).unwrap();
    assert!(w.st().pending.is_none());
    assert_eq!(w.st().primary.position, Position::new(1, 0));
    assert_eq!(w.st().reserve.position, Position::new(1, 1));
    w.st().check_invariants().unwrap();
}

#[test]
fn b04_generation_exhaustion_is_an_error() {
    let w = World::new(fast(), 1, 2);
    let mut st = w.st().clone();
    st.generation = u32::MAX;
    assert_eq!(
        st.next_positions(Chain::Primary),
        Err(KelError::Exhausted("generation"))
    );
    assert_eq!(
        escape_positions(Chain::Reserve, u32::MAX),
        Err(KelError::Exhausted("generation"))
    );
    // A state whose generation is the last one refuses every escape, and stays unchanged.
    st.primary.position = Position::new(u32::MAX, 0);
    let mut body = w.lifeboat(Chain::Primary).escape_body();
    body.reveal.position = st.primary.position;
    body.reveal.controller = st.controller;
    st.primary.commitment = body.reveal.commitment();
    let before = st.clone();
    assert_eq!(
        st.apply_primary_escape([1; 64], &body),
        Err(KelError::Exhausted("generation"))
    );
    assert_eq!(st, before);
}

#[test]
fn positions_across_a_cancelled_reserve_escape() {
    let mut w = World::new(fast(), 1, 3);
    let r = w.escape_event(Chain::Reserve);
    w.kel.append_event(r.clone()).unwrap();
    let pend = w.st().pending.clone().unwrap();
    assert_eq!(pend.fresh_primary.position, Position::new(1, 2));
    assert_eq!(pend.next_reserve.position, Position::new(1, 3));
    assert_eq!(pend.due, None, "the delay has not started");
    let p = w.escape_event(Chain::Primary);
    w.kel.append_event(p).unwrap();
    w.adopt(Chain::Primary);
    let st = w.st();
    assert_eq!(st.primary.position, Position::new(1, 0));
    assert_eq!(st.reserve.position, Position::new(1, 1));
    assert!(st.pending.is_none());
}

// ---------------------------------------------------------------------------------------
// Revocation by escapes
// ---------------------------------------------------------------------------------------

#[test]
fn primary_escape_revokes_all_earlier_delegations_and_issuers() {
    let mut w = World::new(fast(), 1, 3);
    w.delegate(DelegationKind::Delegate, b"d1").unwrap();
    w.delegate(DelegationKind::AdvisoryIssuer, b"i1").unwrap();
    w.checkpoint();
    w.delegate(DelegationKind::Delegate, b"d2").unwrap();
    let e = w.escape_event(Chain::Primary);
    w.kel.append_event(e).unwrap();
    w.adopt(Chain::Primary);
    w.checkpoint();
    let c = w.certified();
    for k in [&b"d1"[..], b"d2"] {
        assert!(!c.is_active_delegate(k));
    }
    assert!(!c.is_active_advisory_issuer(b"i1"));
    assert!(c.state().delegations.iter().all(|d| !d.active));
    c.state().check_invariants().unwrap();
    w.delegate(DelegationKind::Delegate, b"d3").unwrap();
    w.delegate(DelegationKind::Delegate, b"d1").unwrap();
    w.checkpoint();
    assert!(w.certified().is_active_delegate(b"d3"));
    assert!(w.certified().is_active_delegate(b"d1"), "explicit re-grant");
}

#[test]
fn reserve_escape_revokes_everything_when_it_takes_effect() {
    let mut w = World::new(fast(), 1, 2);
    w.delegate(DelegationKind::Delegate, b"d1").unwrap();
    w.delegate(DelegationKind::AdvisoryIssuer, b"i1").unwrap();
    let e = w.escape_event(Chain::Reserve);
    w.kel.append_event(e).unwrap();
    // During the delay the old authority still works; its delegations are void later.
    w.delegate(DelegationKind::Delegate, b"d-late").unwrap();
    assert!(!w.checkpoint().reserve_matured); // 1: covers the escape, due = 3
    assert!(w.certified().is_active_delegate(b"d1"));
    assert!(w.certified().is_active_delegate(b"d-late"));
    assert!(!w.checkpoint().reserve_matured); // 2
    assert!(w.checkpoint().reserve_matured); // 3
    w.adopt(Chain::Reserve);
    let c = w.certified();
    assert!(c.state().delegations.iter().all(|d| !d.active));
    assert!(!c.is_active_advisory_issuer(b"i1"));
    c.state().check_invariants().unwrap();
}

// ---------------------------------------------------------------------------------------
// Reserve escape: delay counted from the first covering checkpoint, cancellation,
// restored primary chain
// ---------------------------------------------------------------------------------------

#[test]
fn b18_reserve_delay_counts_from_the_first_covering_checkpoint() {
    let mut w = World::new(fast(), 1, 3);
    w.checkpoint(); // 1, before the escape
    let old_auth = w.st().authority.clone();
    let lb = w.lifeboat(Chain::Reserve);
    let fresh = (
        lb.next_primary().clone(),
        lb.next_reserve().clone(),
        lb.successor().to_vec(),
    );
    let e = w.escape_event(Chain::Reserve);
    w.kel.append_event(e).unwrap();
    assert_eq!(w.st().pending.as_ref().unwrap().due, None);
    assert!(!w.checkpoint().reserve_matured); // 2: first covering checkpoint
    assert_eq!(w.st().pending.as_ref().unwrap().due, Some(2 + 3));
    let covered_at = w.kel.latest_certified().unwrap().time;
    let pend = w.certified().pending_reserve().unwrap().clone();
    assert_eq!(
        pend.due,
        Some(5),
        "relying parties see the certified pending escape"
    );
    assert!(!w.checkpoint().reserve_matured); // 3
    assert!(!w.checkpoint().reserve_matured); // 4
    assert_eq!(w.st().generation, 0);
    assert_eq!(w.st().authority, old_auth);
    assert!(w.checkpoint().reserve_matured); // 5 = due
    let matured_at = w.kel.latest_certified().unwrap().time;
    assert!(matured_at - covered_at >= 3 * PERIOD);
    w.adopt(Chain::Reserve);
    let st = w.st();
    assert_eq!(st.generation, 1);
    assert_eq!(st.authority, fresh.2);
    assert!(st.pending.is_none());
    assert_eq!(
        st.primary, fresh.0,
        "the fresh primary restores the primary chain"
    );
    assert_eq!(st.reserve, fresh.1);
    st.check_invariants().unwrap();
    // The restored primary chain works.
    let again = w.escape_event(Chain::Primary);
    w.kel.append_event(again).unwrap();
    assert_eq!(w.st().generation, 2);
}

#[test]
fn a_pending_reserve_escape_blocks_a_second_one() {
    let mut w = World::new(fast(), 1, 3);
    let e = w.escape_event(Chain::Reserve);
    w.kel.append_event(e.clone()).unwrap();
    let mut again = e;
    again.event.seq = w.st().event_count;
    again.event.prev = w.st().head;
    assert_eq!(w.kel.append_event(again), Err(KelError::ReservePending));
}

#[test]
fn primary_escape_inside_the_delay_cancels_the_reserve_escape() {
    let mut w = World::new(fast(), 1, 3);
    let attacker_auth = w.lifeboat(Chain::Reserve).successor().to_vec();
    let res = w.escape_event(Chain::Reserve);
    w.kel.append_event(res).unwrap();
    w.checkpoint(); // covers it: due = 4
    assert!(w.certified().pending_reserve().is_some());
    let defender_auth = w.lifeboat(Chain::Primary).successor().to_vec();
    let prim = w.escape_event(Chain::Primary);
    w.kel.append_event(prim).unwrap();
    w.adopt(Chain::Primary);
    assert!(w.st().pending.is_none());
    assert_eq!(w.st().generation, 1);
    assert_eq!(w.st().authority, defender_auth);
    for _ in 0..5 {
        assert!(!w.checkpoint().reserve_matured);
    }
    assert_eq!(w.certified().generation(), 1);
    assert_eq!(w.certified().authority(), &defender_auth[..]);
    assert_ne!(w.certified().authority(), &attacker_auth[..]);
    w.st().check_invariants().unwrap();
}

#[test]
fn a_primary_escape_after_the_reserve_took_effect_needs_the_fresh_primary() {
    let mut w = World::new(fast(), 1, 2);
    let res = w.escape_event(Chain::Reserve);
    w.kel.append_event(res).unwrap();
    w.checkpoint();
    w.checkpoint();
    assert!(w.checkpoint().reserve_matured);
    assert_eq!(w.st().generation, 1);
    // The superseded generation-zero primary is stale now.
    let stale = w.escape_event(Chain::Primary);
    assert_eq!(w.kel.append_event(stale), Err(KelError::StalePosition));
}

// ---------------------------------------------------------------------------------------
// Checkpoints: certification, cadence, validity and staleness, extension
// ---------------------------------------------------------------------------------------

#[test]
fn checkpoint_certificates_verify_and_reject_damage() {
    let mut w = World::new(fast(), 1, 3);
    let t = w.clock.now();
    let body = w.kel.next_checkpoint_body();
    let sign = |w: &World, i: usize, t: u64| {
        sign_cosignature(w.sk(), &w.witness_sks[i], i as u32, &body, t).unwrap()
    };
    let cert = Certificate::assemble(
        body.clone(),
        vec![sign(&w, 0, t), sign(&w, 1, t + 1), sign(&w, 2, t + 2)],
    );
    let cfg = w.st().witnesses.clone();
    let c = cert.verify(w.sk(), &cfg).unwrap();
    assert_eq!(c.time, t + 1);
    assert_eq!(c.valid_until, t + 1 + VALIDITY);
    let mut few = cert.clone();
    few.cosignatures.pop();
    assert_eq!(
        few.verify(w.sk(), &cfg),
        Err(KelError::QuorumNotReached { have: 2, need: 3 })
    );
    let mut bad = cert.clone();
    let l = bad.cosignatures[0].signature.len() - 1;
    bad.cosignatures[0].signature[l] ^= 1;
    assert!(matches!(
        bad.verify(w.sk(), &cfg),
        Err(KelError::BadSignature(_))
    ));
    let mut moved = cert.clone();
    moved.cosignatures[1].time += 1;
    assert!(moved.verify(w.sk(), &cfg).is_err());
    let mut other_body = cert.clone();
    other_body.body.validity_secs += 1;
    assert!(other_body.verify(w.sk(), &cfg).is_err());
    let mut dup = cert.clone();
    dup.cosignatures[2] = dup.cosignatures[1].clone();
    assert_eq!(dup.verify(w.sk(), &cfg), Err(KelError::DuplicateWitness));
    let mut range = cert.clone();
    range.cosignatures[2].witness = 9;
    assert_eq!(range.verify(w.sk(), &cfg), Err(KelError::UnknownWitness(9)));
    assert_eq!(Certificate::decode(&cert.encode()).unwrap(), cert);
    let mut long = cert.encode();
    long.push(0);
    assert!(Certificate::decode(&long).is_err());
    w.kel.append_checkpoint(cert, t).unwrap();
}

#[test]
fn certified_time_is_the_median_with_bounded_skew() {
    let w = World::new(fast(), 1, 3);
    let t = w.clock.now();
    let cfg = w.st().witnesses.clone(); // max skew 10
    let body = w.kel.next_checkpoint_body();
    let cert_at = |times: &[u64]| {
        let sigs = times
            .iter()
            .enumerate()
            .map(|(i, tt)| {
                sign_cosignature(w.sk(), &w.witness_sks[i], i as u32, &body, *tt).unwrap()
            })
            .collect();
        Certificate::assemble(body.clone(), sigs)
    };
    let c = cert_at(&[t, t + 4, t + 9]).verify(w.sk(), &cfg).unwrap();
    assert_eq!(c.time, t + 4);
    assert_eq!(c.valid_until, t + 4 + VALIDITY);
    assert_eq!(
        cert_at(&[t, t + 1, t + 50]).verify(w.sk(), &cfg),
        Err(KelError::SkewExceeded)
    );
    // With four cosigners the lower median is used.
    assert_eq!(
        cert_at(&[t + 2, t + 1, t + 3, t])
            .verify(w.sk(), &cfg)
            .unwrap()
            .time,
        t + 1
    );
    // Overflowing validity is an error, not a wrap.
    assert_eq!(
        cert_at(&[u64::MAX - 1, u64::MAX - 1, u64::MAX - 1]).verify(w.sk(), &cfg),
        Err(KelError::TimeOverflow)
    );
}

/// Regression: three checkpoints in one second
/// no longer exhaust the reserve delay.
#[test]
fn b03_reserve_delay_cannot_collapse_without_witness_cadence() {
    let mut w = World::new(fast(), 1, 3);
    let attacker = w.lifeboat(Chain::Reserve).successor().to_vec();
    let e = w.escape_event(Chain::Reserve);
    w.kel.append_event(e).unwrap();
    let t = w.clock.now();
    let cert = w.certificate_at(t).unwrap();
    w.kel.append_checkpoint(cert, t).unwrap(); // covers the escape: due = 4
                                               // Honest witnesses refuse a second checkpoint in the same second, or before P has passed.
    assert!(matches!(
        w.certificate_at(t),
        Err(KelError::WitnessRefused(_))
    ));
    w.clock.advance(PERIOD - 1);
    assert!(matches!(
        w.certificate_at(t + PERIOD - 1),
        Err(KelError::WitnessRefused(_))
    ));
    // Verifiers reject such a certificate even when every witness signs it.
    let body = w.kel.next_checkpoint_body();
    for tt in [t, t + PERIOD - 1, t - 1] {
        assert_eq!(
            w.kel
                .append_checkpoint(w.forced_certificate(body.clone(), tt), tt),
            Err(KelError::CadenceViolated)
        );
    }
    w.clock.set(t);
    assert!(!w.checkpoint().reserve_matured); // 2 at t + P
    assert!(!w.checkpoint().reserve_matured); // 3 at t + 2P
    assert_ne!(w.st().authority, attacker);
    assert!(w.checkpoint().reserve_matured); // 4 at t + 3P
    assert_eq!(w.st().authority, attacker);
    assert_eq!(w.kel.latest_certified().unwrap().time, t + 3 * PERIOD);
}

#[test]
fn witnesses_cosign_only_near_their_own_clock() {
    let mut w = World::new(fast(), 1, 3);
    let t = w.clock.now();
    assert!(w.certificate_at(t + CLOCK_TOLERANCE_SECS).is_ok());
    let mut w = World::new(fast(), 1, 3);
    let t = w.clock.now();
    for tt in [t + CLOCK_TOLERANCE_SECS + 1, t - CLOCK_TOLERANCE_SECS - 1] {
        assert!(matches!(
            w.certificate_at(tt),
            Err(KelError::WitnessRefused(
                "time differs from the witness clock"
            ))
        ));
    }
    assert!(w.certificate_at(t - CLOCK_TOLERANCE_SECS).is_ok());
}

/// Regression: a 100-year checkpoint is
/// neither cosigned by honest witnesses nor accepted by verifiers, and staleness follows the
/// local receipt time.
#[test]
fn b05_validity_is_fixed_and_staleness_follows_receipt_time() {
    let mut w = World::new(fast(), 1, 2);
    let t = w.clock.now();
    let mut body = w.kel.next_checkpoint_body();
    assert_eq!(body.validity_secs, VALIDITY);
    body.validity_secs = 100 * 31_557_600;
    let s = w.scheme.clone();
    for wi in w.witnesses.iter_mut() {
        assert_eq!(
            wi.cosign(s.as_ref(), &w.kel, &body, t),
            Err(KelError::ValidityMismatch)
        );
    }
    assert_eq!(
        w.kel.append_checkpoint(w.forced_certificate(body, t), t),
        Err(KelError::ValidityMismatch)
    );
    // Freshness lasts V seconds of local time from receipt.
    w.checkpoint();
    let r = w.certified().received_at();
    assert!(!w.kel.is_fresh(r - 1));
    assert!(w.kel.is_fresh(r));
    assert!(w.kel.is_fresh(r + VALIDITY));
    assert!(
        !w.kel.is_fresh(r + VALIDITY + 1),
        "withholding later checkpoints makes the log stale after V"
    );
    // A checkpoint delivered after its validity ended is recorded but never fresh.
    let mut w2 = World::new(fast(), 1, 2);
    w2.clock.advance(PERIOD);
    let t2 = w2.clock.now();
    let cert = w2.certificate_at(t2).unwrap();
    w2.kel.append_checkpoint(cert, t2 + VALIDITY + 1).unwrap();
    assert!(!w2.kel.is_fresh(t2 + VALIDITY + 1));
    assert!(!w2.kel.is_fresh(t2 + VALIDITY + 2));
}

#[test]
fn b22_the_honest_cosign_path_checks_that_the_body_extends_the_log() {
    let mut w = World::new(fast(), 1, 3);
    w.checkpoint();
    let Entry::Checkpoint(cert) = w.kel.entries().last().unwrap().clone() else {
        unreachable!()
    };
    assert!(matches!(
        w.kel.append_checkpoint(cert, T0),
        Err(KelError::CheckpointMismatch(_))
    ));
    w.delegate(DelegationKind::Delegate, b"d").unwrap();
    w.clock.advance(PERIOD);
    let t = w.clock.now();
    let s = w.scheme.clone();
    let good = w.kel.next_checkpoint_body();
    let mut bodies = Vec::new();
    let mut b = good.clone();
    b.head = [0xee; 64];
    bodies.push(b);
    let mut b = good.clone();
    b.event_count -= 1;
    bodies.push(b);
    let mut b = good.clone();
    b.prev = [1; 64];
    bodies.push(b);
    let mut b = good.clone();
    b.number += 1;
    bodies.push(b);
    let mut b = good.clone();
    b.controller = ControllerId([2; 64]);
    bodies.push(b);
    for b in &bodies {
        assert!(w.witnesses[0].cosign(s.as_ref(), &w.kel, b, t).is_err());
    }
    // Faulty witnesses can sign a body that does not cover the head; the log still refuses.
    let forced = w.forced_certificate(bodies[0].clone(), t);
    assert!(matches!(
        w.kel.append_checkpoint(forced, t),
        Err(KelError::CheckpointMismatch(_))
    ));
    assert!(w.witnesses[0].cosign(s.as_ref(), &w.kel, &good, t).is_ok());
}

#[test]
fn honest_witnesses_never_sign_two_checkpoints_for_one_number() {
    let w = World::new(fast(), 1, 3);
    let a = w.kel.next_checkpoint_body();
    let mut b = a.clone();
    b.head = [9; 64];
    let cad = cadence();
    let mut g = WitnessGuard::new();
    g.admit(&a, 5, 5, cad).unwrap();
    assert_eq!(g.admit(&b, 5, 5, cad), Err(KelError::WitnessConflict));
    g.admit(&a, 6, 6, cad).unwrap();
    // A later number after a gap is admitted (the witness missed checkpoints); the
    // cosign path checks it against the witness's copy of the log. A lower number never is.
    let mut skip = a.clone();
    skip.number = 3;
    let mut after_gap = g.clone();
    after_gap.admit(&skip, 500, 500, cad).unwrap();
    // Only the last cosignature is kept: the body signed for number 1 is below it and
    // refused like any lower number; the last one is admitted again only with its own body.
    assert!(matches!(
        after_gap.admit(&a, 600, 600, cad),
        Err(KelError::WitnessRefused(_))
    ));
    assert_eq!(after_gap.admit(&skip, 600, 600, cad), Ok(()));
    let mut other = skip.clone();
    other.head = [7; 64];
    assert_eq!(
        after_gap.admit(&other, 600, 600, cad),
        Err(KelError::WitnessConflict)
    );
    assert_eq!(
        WitnessGuard::decode(&after_gap.encode()).unwrap(),
        after_gap
    );
    assert_eq!(
        after_gap.encode().len(),
        4 + (4 + 64) + 8 + (4 + 64) + 8 + 8
    );
    let mut lower = a.clone();
    lower.number = 2;
    lower.prev = a.digest();
    assert!(matches!(
        after_gap.admit(&lower, 600, 600, cad),
        Err(KelError::WitnessRefused(_))
    ));
    let mut unchained = a.clone();
    unchained.number = 2;
    unchained.prev = [1; 64];
    assert!(matches!(
        g.admit(&unchained, 500, 500, cad),
        Err(KelError::WitnessRefused(_))
    ));
    let mut chained = a.clone();
    chained.number = 2;
    chained.prev = a.digest();
    chained.event_count = 0;
    assert!(matches!(
        g.admit(&chained, 500, 500, cad),
        Err(KelError::WitnessRefused(_))
    ));
    // The cadence rule: the next number only P after the last cosignature, by both the
    // signed time and the witness's clock.
    chained.event_count = a.event_count;
    for (time, now) in [(5 + PERIOD - 1, 500), (500, 5 + PERIOD - 1)] {
        assert!(matches!(
            g.admit(&chained, time, now, cad),
            Err(KelError::WitnessRefused(_))
        ));
    }
    let mut long = chained.clone();
    long.validity_secs = VALIDITY + 1;
    assert!(matches!(
        g.admit(&long, 500, 500, cad),
        Err(KelError::WitnessRefused(_))
    ));
    g.admit(&chained, 5 + PERIOD, 5 + PERIOD, cad).unwrap();
}

/// With at most f faulty witnesses, two conflicting checkpoints for one number cannot both
/// gather a quorum, for every split of the honest witnesses (real signatures, W = 4 and 7).
#[test]
fn conflicting_checkpoints_cannot_both_certify_with_at_most_f_faulty() {
    for f in 1..=2u32 {
        let n = 3 * f as usize + 1;
        let honest = n - f as usize;
        let scheme = fast();
        let keys: Vec<_> = (0..n).map(|_| scheme.keygen().unwrap()).collect();
        let cfg = WitnessConfig {
            f,
            max_skew_secs: 10,
            keys: keys.iter().map(|(vk, _)| vk.clone()).collect(),
        };
        let a = CheckpointBody {
            controller: ControllerId([4; 64]),
            number: 1,
            prev: [0; 64],
            event_count: 5,
            head: [0xaa; 64],
            validity_secs: VALIDITY,
        };
        let mut b = a.clone();
        b.head = [0xbb; 64];
        let mut certified_one = 0usize;
        for code in 0..3usize.pow(honest as u32) {
            let mut sigs_a = Vec::new();
            let mut sigs_b = Vec::new();
            let mut c = code;
            for (i, (_, sk)) in keys.iter().enumerate().take(honest) {
                // An honest witness: its guard, then its signature.
                let mut guard = WitnessGuard::new();
                let mut honest_sign = |body: &CheckpointBody| {
                    guard.admit(body, 100, 100, cadence()).unwrap();
                    sign_cosignature(scheme.as_ref(), sk, i as u32, body, 100).unwrap()
                };
                match c % 3 {
                    0 => sigs_a.push(honest_sign(&a)),
                    1 => sigs_b.push(honest_sign(&b)),
                    _ => {}
                }
                c /= 3;
            }
            for (i, (_, sk)) in keys.iter().enumerate().skip(honest) {
                sigs_a.push(sign_cosignature(scheme.as_ref(), sk, i as u32, &a, 100).unwrap());
                sigs_b.push(sign_cosignature(scheme.as_ref(), sk, i as u32, &b, 100).unwrap());
            }
            let ca = Certificate::assemble(a.clone(), sigs_a)
                .verify(scheme.as_ref(), &cfg)
                .is_ok();
            let cb = Certificate::assemble(b.clone(), sigs_b)
                .verify(scheme.as_ref(), &cfg)
                .is_ok();
            assert!(
                !(ca && cb),
                "both conflicting checkpoints certified (f = {f}, code = {code})"
            );
            certified_one += usize::from(ca || cb);
        }
        assert!(certified_one > 0, "some assignment must certify one body");
    }
}

/// With f + 1 faulty witnesses the guarantee is gone, which shows the quorum size matters.
#[test]
fn f_plus_one_faulty_witnesses_can_certify_conflicting_checkpoints() {
    let f = 1u32;
    let scheme = fast();
    let keys: Vec<_> = (0..4).map(|_| scheme.keygen().unwrap()).collect();
    let cfg = WitnessConfig {
        f,
        max_skew_secs: 10,
        keys: keys.iter().map(|(v, _)| v.clone()).collect(),
    };
    let a = CheckpointBody {
        controller: ControllerId([4; 64]),
        number: 1,
        prev: [0; 64],
        event_count: 5,
        head: [0xaa; 64],
        validity_secs: VALIDITY,
    };
    let mut b = a.clone();
    b.head = [0xbb; 64];
    let sign = |i: usize, body: &CheckpointBody| {
        sign_cosignature(scheme.as_ref(), &keys[i].1, i as u32, body, 100).unwrap()
    };
    let sa = vec![sign(0, &a), sign(1, &a), sign(2, &a)];
    let sb = vec![sign(0, &b), sign(1, &b), sign(3, &b)];
    assert!(Certificate::assemble(a, sa)
        .verify(scheme.as_ref(), &cfg)
        .is_ok());
    assert!(Certificate::assemble(b, sb)
        .verify(scheme.as_ref(), &cfg)
        .is_ok());
}

// ---------------------------------------------------------------------------------------
// Witness-set rotation
// ---------------------------------------------------------------------------------------

#[test]
fn b21_witness_rotation_is_certified_by_the_outgoing_set_after_the_delay() {
    let mut w = World::new(fast(), 1, 2);
    let (keys, sks, new_witnesses) = witness_set(w.scheme.as_ref(), 1, &w.clock);
    let incoming = WitnessConfig {
        f: 1,
        max_skew_secs: 10,
        keys,
    };
    // Rules: a malformed or unchanged set, a non-authority signer, a second pending rotation.
    let mut dup = incoming.clone();
    dup.keys[1] = dup.keys[0].clone();
    assert!(w.authority_event(EventBody::WitnessRotation(dup)).is_err());
    let same = w.st().witnesses.clone();
    assert!(w.authority_event(EventBody::WitnessRotation(same)).is_err());
    let ev = w
        .kel
        .next_event(EventBody::WitnessRotation(incoming.clone()));
    let (_, rogue) = w.scheme.keygen().unwrap();
    assert!(w
        .kel
        .append_event(SignedEvent::sign_authority(w.sk(), &rogue, ev).unwrap())
        .is_err());
    w.authority_event(EventBody::WitnessRotation(incoming.clone()))
        .unwrap();
    assert_eq!(
        w.authority_event(EventBody::WitnessRotation(incoming.clone())),
        Err(KelError::RotationPending)
    );
    // Checkpoint 1 covers the rotation (due = 3); 1 and 2 are certified by the old set.
    assert!(!w.checkpoint().witnesses_rotated);
    assert!(!w.checkpoint().witnesses_rotated);
    // Checkpoint 3 is still certified by the outgoing set; the new set takes over after it.
    assert!(w.checkpoint().witnesses_rotated);
    assert_eq!(w.certified().witnesses(), &incoming);
    // The old set can no longer certify; the new witnesses, with no history, can.
    w.clock.advance(PERIOD);
    let t = w.clock.now();
    let old = w.certificate_at(t).unwrap();
    assert!(w.kel.append_checkpoint(old, t).is_err());
    w.witnesses = new_witnesses;
    w.witness_sks = sks;
    let new = w.certificate_at(t).unwrap();
    w.kel.append_checkpoint(new, t).unwrap();
    w.checkpoint();
    w.st().check_invariants().unwrap();
}

#[test]
fn b21_an_escape_cancels_a_witness_rotation_made_with_a_stolen_key() {
    let mut w = World::new(fast(), 1, 2);
    let (keys, _, _) = witness_set(w.scheme.as_ref(), 1, &w.clock);
    let thief_set = WitnessConfig {
        f: 1,
        max_skew_secs: 10,
        keys,
    };
    let original = w.st().witnesses.clone();
    w.authority_event(EventBody::WitnessRotation(thief_set))
        .unwrap();
    w.checkpoint(); // covers the rotation: due = 3
    assert!(w.certified().state().pending_rotation.is_some());
    // The controller escapes inside the delay; the rotation is void.
    let e = w.escape_event(Chain::Primary);
    w.kel.append_event(e).unwrap();
    w.adopt(Chain::Primary);
    for _ in 0..4 {
        assert!(!w.checkpoint().witnesses_rotated);
    }
    assert_eq!(w.certified().witnesses(), &original);
    assert!(w.certified().state().pending_rotation.is_none());
}

// ---------------------------------------------------------------------------------------
// End to end with the real authority composite, and sizes
// ---------------------------------------------------------------------------------------

#[test]
fn end_to_end_with_the_authority_composite_and_sizes() {
    // W = 1 (f = 0) keeps the number of SLH-DSA signatures small.
    let suite = AuthoritySuite::MlDsa65P384Sha2_128s;
    let scheme: Arc<dyn KelScheme> = Arc::new(AuthorityComposite::new(suite));
    let mut w = World::new(scheme, 0, 2);
    let commit_len = w.st().primary.encoded_len();
    assert_eq!(commit_len, 8 + 1 + 2 * 3 + 4 + COMMITMENT_LEN);
    w.delegate(DelegationKind::AdvisoryIssuer, b"issuer")
        .unwrap();
    w.checkpoint();
    assert!(w.certified().is_active_advisory_issuer(b"issuer"));
    let e = w.escape_event(Chain::Primary);
    let x_len = escape_body(&e).reveal.encode().len();
    let event_len = e.event.encode().len();
    let signed_len = e.encode().len();
    assert_eq!(e.escape_signature.len(), abri_sig::lms::SIGNATURE_LEN);
    assert!(e.signature.len() <= suite.max_signature_len());
    w.kel.append_event(e).unwrap();
    w.adopt(Chain::Primary);
    assert!(!w.checkpoint().reserve_matured);
    assert!(!w.certified().is_active_advisory_issuer(b"issuer"));
    assert!(w.kel.is_fresh(w.clock.now()));
    let entries = w.kel.entries().to_vec();
    let again = Kel::replay(w.scheme.clone(), &entries, w.clock.now()).unwrap();
    assert_eq!(again.tentative_state(), w.st());
    println!(
        "sizes ({}): lifeboat commitment {commit_len} bytes; X {x_len} bytes; escape event \
         {event_len} bytes; signed escape {signed_len} bytes",
        suite.label()
    );
}

// ---------------------------------------------------------------------------------------
// Rotation against the reserve escape, witness liveness and advisory heads
// ---------------------------------------------------------------------------------------

impl World {
    /// Cosignatures of the witnesses `who`, one witness period later, and the checkpoint.
    fn checkpoint_by(&mut self, who: &[usize]) -> Result<CheckpointEffects> {
        self.clock.advance(PERIOD);
        let t = self.clock.now();
        let body = self.kel.next_checkpoint_body();
        let mut sigs = Vec::new();
        for &i in who {
            sigs.push(self.witnesses[i].cosign(self.scheme.as_ref(), &self.kel, &body, t)?);
        }
        self.kel
            .append_checkpoint(Certificate::assemble(body, sigs), t)
    }
}

/// A thief of the authority key rotates the
/// witnesses to its own set; the controller, without primary custody, submits the reserve
/// escape inside the delay. The escape cancels the rotation, the honest outgoing set keeps
/// certifying, and the reserve escape matures at its due checkpoint.
#[test]
fn rb01_a_key_thief_rotating_the_witnesses_cannot_defeat_the_reserve_escape() {
    let mut w = World::new(fast(), 1, 2);
    w.checkpoint_by(&[0, 1, 2]).unwrap(); // 1
    let (tkeys, _, _) = witness_set(w.scheme.as_ref(), 1, &w.clock);
    let thief = WitnessConfig {
        f: 1,
        max_skew_secs: 10,
        keys: tkeys,
    };
    let original = w.st().witnesses.clone();
    w.authority_event(EventBody::WitnessRotation(thief.clone()))
        .unwrap();
    w.checkpoint_by(&[0, 1, 2]).unwrap(); // 2 covers the rotation, due 4
    assert_eq!(
        w.certified()
            .state()
            .pending_rotation
            .as_ref()
            .and_then(|r| r.due),
        Some(4)
    );
    let e = w.escape_event(Chain::Reserve);
    w.kel.append_event(e).unwrap();
    // The escape cancels the rotation at once, and the thief cannot propose another one.
    assert!(w.st().pending_rotation.is_none());
    assert_eq!(
        w.authority_event(EventBody::WitnessRotation(thief.clone())),
        Err(KelError::ReservePending)
    );
    w.checkpoint_by(&[0, 1, 2]).unwrap(); // 3 covers the escape, due 5
    assert_eq!(w.certified().pending_reserve().unwrap().due, Some(5));
    let fx = w.checkpoint_by(&[0, 1, 2]).unwrap(); // 4: nothing rotates
    assert!(!fx.witnesses_rotated && !fx.reserve_matured);
    assert_eq!(w.certified().witnesses(), &original);
    // 5: the honest outgoing set certifies and the reserve escape takes effect.
    let fx = w.checkpoint_by(&[0, 1, 2]).unwrap();
    assert!(fx.reserve_matured && !fx.witnesses_rotated);
    assert_eq!(w.certified().generation(), 1);
    assert_eq!(w.certified().witnesses(), &original);
    w.adopt(Chain::Reserve);
    w.st().check_invariants().unwrap();
}

/// The order does not matter: a rotation submitted after the reserve escape is
/// refused, and a rotation that was uncovered when the escape arrived is cancelled too.
#[test]
fn rb01_rotation_and_reserve_escape_in_either_order() {
    let mut w = World::new(fast(), 1, 2);
    let (tkeys, _, _) = witness_set(w.scheme.as_ref(), 1, &w.clock);
    let thief = WitnessConfig {
        f: 1,
        max_skew_secs: 10,
        keys: tkeys,
    };
    w.authority_event(EventBody::WitnessRotation(thief.clone()))
        .unwrap();
    let e = w.escape_event(Chain::Reserve);
    w.kel.append_event(e).unwrap();
    assert!(w.st().pending_rotation.is_none());
    for _ in 0..2 {
        assert!(!w.checkpoint().witnesses_rotated);
    }
    let fx = w.checkpoint();
    assert!(fx.reserve_matured && !fx.witnesses_rotated);
    // After the escape matured, the new authority may rotate again.
    w.adopt(Chain::Reserve);
    w.authority_event(EventBody::WitnessRotation(thief))
        .unwrap();
    w.st().check_invariants().unwrap();
}

/// A witness that missed a checkpoint cosigns
/// the next one, so a later crash of another witness does not halt the log.
#[test]
fn rb06_a_witness_that_missed_checkpoints_cosigns_again() {
    let mut w = World::new(fast(), 1, 2);
    w.checkpoint_by(&[0, 1, 2]).unwrap(); // 1
    w.checkpoint_by(&[0, 1, 3]).unwrap(); // 2: witness 2 unreachable
    w.checkpoint_by(&[0, 1, 3]).unwrap(); // 3: still unreachable
                                          // Witness 0 now crashes; witnesses 1, 2 and 3 certify checkpoint 4.
    w.checkpoint_by(&[1, 2, 3]).unwrap();
    assert_eq!(w.certified().checkpoint().number, 4);
    // The rejoined witness keeps the cadence rule and never signs a number twice.
    let t = w.clock.now();
    let body = w.kel.next_checkpoint_body();
    assert!(matches!(
        w.witnesses[2].cosign(w.scheme.as_ref(), &w.kel, &body, t),
        Err(KelError::WitnessRefused(_))
    ));
    w.checkpoint_by(&[0, 1, 2]).unwrap(); // witness 0 back as well
}

/// The guard has a durable encoding, and a witness with a store keeps refusing a
/// conflicting body after a restart.
#[test]
fn rb06_the_witness_guard_survives_a_restart() {
    let w = World::new(fast(), 1, 2);
    let dir = std::env::temp_dir().join(format!(
        "abri-kel-guard-{}-{}",
        std::process::id(),
        w.kel.controller().0[0]
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("witness-0.guard");
    let _ = std::fs::remove_file(&path);
    let store: Arc<dyn GuardStore> = Arc::new(FileGuardStore::new(&path));
    let sk = w.witness_sks[0].clone();
    let clock: Arc<dyn Clock> = w.clock.clone();
    let mut durable = Witness::with_store(0, sk.clone(), clock.clone(), store.clone()).unwrap();
    w.clock.advance(PERIOD);
    let t = w.clock.now();
    let body = w.kel.next_checkpoint_body();
    durable.cosign(w.scheme.as_ref(), &w.kel, &body, t).unwrap();
    // Encoding round trip, and strict decoding.
    let bytes = durable.guard().encode();
    assert_eq!(&WitnessGuard::decode(&bytes).unwrap(), durable.guard());
    let mut long = bytes.clone();
    long.push(0);
    assert!(WitnessGuard::decode(&long).is_err());
    // After a restart the conflicting body for the same number is refused.
    let restarted = Witness::with_store(0, sk.clone(), clock.clone(), store).unwrap();
    assert_eq!(restarted.guard(), durable.guard());
    let mut other = body.clone();
    other.head = [7; 64];
    assert_eq!(
        restarted.guard().clone().admit(&other, t, t, cadence()),
        Err(KelError::WitnessConflict)
    );
    // A witness whose store cannot persist refuses to cosign.
    struct Broken;
    impl GuardStore for Broken {
        fn load(&self) -> Result<Option<Vec<u8>>> {
            Ok(None)
        }
        fn persist(&self, _: &[u8]) -> Result<()> {
            Err(KelError::GuardStore("full"))
        }
    }
    let mut broken = Witness::with_store(0, sk, clock, Arc::new(Broken)).unwrap();
    assert_eq!(
        broken.cosign(w.scheme.as_ref(), &w.kel, &body, t),
        Err(KelError::GuardStore("full"))
    );
    assert_eq!(broken.guard(), &WitnessGuard::new());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Advisory heads are logged once per sequence number, each the successor of
/// the last live head, are visible to relying parties once certified, can be revoked only
/// before certification, and are voided by an escape, after which the chain resumes at any
/// number.
#[test]
fn b15_fa1_advisory_heads_are_consecutive_and_voided_by_escapes() {
    let mut w = World::new(fast(), 1, 2);
    let head = |seq: u64| EventBody::AdvisoryHead {
        seq,
        digest: [(seq as u8).wrapping_add(1); 64],
    };
    assert!(w.authority_event(head(0)).is_err());
    assert!(w
        .authority_event(EventBody::AdvisoryHead {
            seq: 1,
            digest: [0; 64]
        })
        .is_err());
    w.authority_event(head(1)).unwrap();
    assert!(w.authority_event(head(1)).is_err());
    // No number may be skipped or pre-empted.
    assert!(w.authority_event(head(3)).is_err());
    assert!(w.authority_event(head(u64::MAX)).is_err());
    w.authority_event(head(2)).unwrap();
    // Signed by the authority in force only.
    let ev = w.kel.next_event(head(3));
    let (_, rogue) = w.scheme.keygen().unwrap();
    assert!(w
        .kel
        .append_event(SignedEvent::sign_authority(w.sk(), &rogue, ev.clone()).unwrap())
        .is_err());
    assert_eq!(Event::decode(&ev.encode()).unwrap(), ev);
    w.checkpoint();
    let c = w.certified();
    assert_eq!(c.advisory_head(1).unwrap().digest, [2; 64]);
    assert!(c.advisory_head(2).unwrap().event_seq < c.covered());
    assert_eq!(c.next_advisory_seq(), Some(3));
    // A certified head cannot be revoked; the uncertified last one can, and its number is then
    // free again (an operator's correction before the next checkpoint).
    let revoke = |seq| EventBody::Revocation(RevocationTarget::AdvisoryHead(seq));
    assert!(w.authority_event(revoke(2)).is_err());
    w.authority_event(EventBody::AdvisoryHead {
        seq: 3,
        digest: [0x77; 64],
    })
    .unwrap();
    assert!(
        w.authority_event(revoke(2)).is_err(),
        "not the last live head"
    );
    w.authority_event(revoke(3)).unwrap();
    assert!(w.authority_event(revoke(3)).is_err());
    w.authority_event(head(3)).unwrap();
    w.checkpoint();
    assert_eq!(w.certified().advisory_head(3).unwrap().digest, [4; 64]);
    w.st().check_invariants().unwrap();
    // A primary escape voids every head of the earlier generation; the chain resumes at any
    // number, so the controller re-logs from where its relying parties stand.
    let e = w.escape_event(Chain::Primary);
    w.kel.append_event(e).unwrap();
    w.adopt(Chain::Primary);
    w.checkpoint();
    assert!(w.certified().advisory_head(3).is_none());
    assert_eq!(w.certified().next_advisory_seq(), None);
    w.authority_event(EventBody::AdvisoryHead {
        seq: 3,
        digest: [0x33; 64],
    })
    .unwrap();
    w.authority_event(head(4)).unwrap();
    w.checkpoint();
    assert_eq!(w.certified().advisory_head(3).unwrap().digest, [0x33; 64]);
    assert!(w.certified().advisory_head(4).is_some());
    w.st().check_invariants().unwrap();
}

/// A thief of the authority key front-runs the next
/// advisory number with a hash of its choosing (and tries a far-future number). The escape
/// voids its head, and the genuine head of that number is logged and certified afterwards.
#[test]
fn fa1_a_thief_head_does_not_survive_an_escape() {
    for chain in [Chain::Primary, Chain::Reserve] {
        let mut w = World::new(fast(), 1, 2);
        w.authority_event(EventBody::AdvisoryHead {
            seq: 1,
            digest: [1; 64],
        })
        .unwrap();
        w.checkpoint();
        // The thief: the next number with its own hash; a skipped number is refused.
        w.authority_event(EventBody::AdvisoryHead {
            seq: 2,
            digest: [0x5a; 64],
        })
        .unwrap();
        assert!(w
            .authority_event(EventBody::AdvisoryHead {
                seq: u64::MAX,
                digest: [0x5b; 64],
            })
            .is_err());
        w.checkpoint();
        assert_eq!(w.certified().advisory_head(2).unwrap().digest, [0x5a; 64]);
        let e = w.escape_event(chain);
        w.kel.append_event(e).unwrap();
        if chain == Chain::Reserve {
            // The old key stays in force until the reserve escape matures; so does the head.
            assert!(!w.checkpoint().reserve_matured);
            assert!(w.certified().advisory_head(2).is_some());
            assert!(!w.checkpoint().reserve_matured);
            assert!(w.checkpoint().reserve_matured);
        } else {
            w.checkpoint();
        }
        w.adopt(chain);
        assert!(w.certified().advisory_head(1).is_none());
        assert!(w.certified().advisory_head(2).is_none());
        w.authority_event(EventBody::AdvisoryHead {
            seq: 2,
            digest: [0x22; 64],
        })
        .unwrap();
        w.checkpoint();
        assert_eq!(w.certified().advisory_head(2).unwrap().digest, [0x22; 64]);
        w.st().check_invariants().unwrap();
    }
}

/// A key is never delegated twice for one kind; advisory issuers are in force only `D`
/// checkpoints after the first covering checkpoint; a reserve escape cancels issuers not yet in
/// force, and no issuer joins while it is pending.
#[test]
fn fa3_issuers_are_unique_and_take_effect_after_the_delay() {
    let mut w = World::new(fast(), 1, 2);
    // The issuer floor has its own tests; here a single issuer may be revoked at once.
    w.kel = w.kel.clone().with_weak_issuer_floor(0).unwrap();
    w.delegate(DelegationKind::AdvisoryIssuer, b"i1").unwrap();
    assert!(w.delegate(DelegationKind::AdvisoryIssuer, b"i1").is_err());
    assert!(w
        .authority_event(EventBody::Delegation {
            kind: DelegationKind::AdvisoryIssuer,
            key: b"i1".to_vec(),
            scope: b"other scope".to_vec(),
        })
        .is_err());
    // A delegate key is unique per scope.
    w.delegate(DelegationKind::Delegate, b"d1").unwrap();
    assert!(w.delegate(DelegationKind::Delegate, b"d1").is_err());
    w.authority_event(EventBody::Delegation {
        kind: DelegationKind::Delegate,
        key: b"d1".to_vec(),
        scope: b"other".to_vec(),
    })
    .unwrap();
    w.checkpoint(); // 1: covers i1, due 3
    assert!(w.certified().is_active_advisory_issuer(b"i1"));
    assert!(!w.certified().is_advisory_issuer_in_force(b"i1"));
    w.checkpoint(); // 2
    assert!(!w.certified().is_advisory_issuer_in_force(b"i1"));
    w.checkpoint(); // 3
    assert!(w.certified().is_advisory_issuer_in_force(b"i1"));
    assert_eq!(w.certified().advisory_issuers_in_force().len(), 1);
    // A revoked issuer may be delegated again, and waits out the delay again.
    let seq = w.certified().advisory_issuers_in_force()[0].seq;
    w.authority_event(EventBody::Revocation(RevocationTarget::Delegation(seq)))
        .unwrap();
    w.delegate(DelegationKind::AdvisoryIssuer, b"i1").unwrap();
    // The thief adds an issuer; the controller's reserve escape cancels it before it is in
    // force, and no issuer joins while the escape is pending.
    w.delegate(DelegationKind::AdvisoryIssuer, b"thief")
        .unwrap();
    w.checkpoint(); // 4: covers both, due 6
    let e = w.escape_event(Chain::Reserve);
    w.kel.append_event(e).unwrap();
    assert!(matches!(
        w.delegate(DelegationKind::AdvisoryIssuer, b"late"),
        Err(KelError::ReservePending)
    ));
    w.st().check_invariants().unwrap();
    w.checkpoint(); // 5: covers the escape, due 7
    assert!(!w.certified().is_active_advisory_issuer(b"thief"));
    w.checkpoint(); // 6: the cancelled issuers never take effect
    assert!(w.certified().advisory_issuers_in_force().is_empty());
    assert!(w.checkpoint().reserve_matured); // 7
    w.adopt(Chain::Reserve);
    w.certified().state().check_invariants().unwrap();
}

// ---------------------------------------------------------------------------------------
// Regression tests of the second external review: authority-key theft
// ---------------------------------------------------------------------------------------

/// Delegates `n` advisory issuers and checkpoints until they are all in force.
fn issuers_in_force(w: &mut World, n: usize) -> Vec<u64> {
    let mut seqs = Vec::new();
    for i in 0..n {
        seqs.push(w.st().event_count);
        w.delegate(DelegationKind::AdvisoryIssuer, &[i as u8 + 1; 8])
            .unwrap();
    }
    for _ in 0..=w.st().reserve_delay {
        w.checkpoint();
    }
    assert_eq!(w.certified().advisory_issuers_in_force().len(), n);
    seqs
}

fn revoke(w: &mut World, seq: u64) -> Result<()> {
    w.authority_event(EventBody::Revocation(RevocationTarget::Delegation(seq)))
}

/// Report 1 item 2 and report 3 H1/H2: a thief of the authority key that revokes the advisory
/// issuers one by one cannot take the certified set below the floor before an escape; the
/// quorum threshold is computed over the set at the start of the delay.
#[test]
fn revoke_all_issuers_attack_is_delayed_and_an_escape_cancels_it() {
    let mut w = World::new(fast(), 1, 2);
    let seqs = issuers_in_force(&mut w, 5);
    assert_eq!(w.certified().advisory_threshold(), 3);
    // Above the floor a revocation is immediate (5 -> 4 -> 3).
    revoke(&mut w, seqs[0]).unwrap();
    revoke(&mut w, seqs[1]).unwrap();
    w.checkpoint();
    assert_eq!(w.certified().advisory_issuers_in_force().len(), 3);
    // Below the floor it is not.
    for s in &seqs[2..] {
        revoke(&mut w, *s).unwrap();
    }
    assert_eq!(w.st().pending_revocations.len(), 3);
    assert!(revoke(&mut w, seqs[2]).is_err());
    let alerts = w.kel.drain_alerts();
    assert_eq!(
        alerts
            .iter()
            .filter(|a| matches!(a, KelAlert::IssuerRevocationDelayed { .. }))
            .count(),
        3
    );
    w.checkpoint(); // covers them: due = c + D
    assert_eq!(w.certified().advisory_issuers_in_force().len(), 3);
    // FIX-M2 (audit M-1): the two immediate revocations raised the basis to 5, so the
    // threshold stays 3 over the 3 issuers in force (it decayed to 2 before the fix).
    assert_eq!(w.certified().advisory_threshold(), 3);
    // The controller escapes inside the delay: every pending revocation is cancelled.
    let e = w.escape_event(Chain::Primary);
    w.kel.append_event(e).unwrap();
    w.adopt(Chain::Primary);
    assert!(w.st().pending_revocations.is_empty());
    assert_eq!(w.st().quorum_basis, w.st().issuer_floor);
    assert!(w
        .kel
        .drain_alerts()
        .contains(&KelAlert::IssuerRevocationCancelled { count: 3 }));
}

/// Without an escape the delayed revocation matures, and the threshold stays computed over
/// the set at the start of the delay, so one or two genuine keys never form a quorum.
#[test]
fn revoke_down_to_one_issuer_does_not_lower_the_quorum() {
    let mut w = World::new(fast(), 1, 2);
    let seqs = issuers_in_force(&mut w, 3);
    for s in &seqs[..2] {
        revoke(&mut w, *s).unwrap();
    }
    assert_eq!(w.st().pending_revocations.len(), 2);
    w.checkpoint();
    w.checkpoint();
    let eff = w.checkpoint();
    assert!(eff.revocations_matured);
    let c = w.certified();
    assert_eq!(c.advisory_issuers_in_force().len(), 1);
    assert_eq!(c.advisory_threshold(), 3 / 2 + 1);
    assert!(c.advisory_threshold() > c.advisory_issuers_in_force().len());
}

/// Report 3 H3: a witness-set change takes effect only after `D` checkpoints, raises alerts,
/// and any escape cancels it.
#[test]
fn witness_set_replacement_by_a_thief_is_delayed_alerted_and_cancelled() {
    let mut w = World::new(fast(), 1, 2);
    let (keys, _, _) = witness_set(w.scheme.as_ref(), 1, &w.clock);
    let thief = WitnessConfig {
        f: 1,
        max_skew_secs: 10,
        keys,
    };
    let original = w.st().witnesses.clone();
    w.authority_event(EventBody::WitnessRotation(thief))
        .unwrap();
    assert!(matches!(
        w.kel.drain_alerts()[..],
        [KelAlert::WitnessSetChangePending { .. }]
    ));
    assert!(!w.checkpoint().witnesses_rotated);
    assert_eq!(w.certified().witnesses(), &original);
    let e = w.escape_event(Chain::Primary);
    w.kel.append_event(e).unwrap();
    w.adopt(Chain::Primary);
    assert!(w
        .kel
        .drain_alerts()
        .contains(&KelAlert::WitnessSetChangeCancelled));
    for _ in 0..4 {
        assert!(!w.checkpoint().witnesses_rotated);
    }
    assert_eq!(w.certified().witnesses(), &original);
}

/// Report 3 H4: while a reserve escape is pending, a competing reserve escape, a revocation,
/// a witness change and a new issuer are all refused; only the primary escape overrides it.
#[test]
fn thief_cannot_outrun_a_pending_reserve_escape() {
    let mut w = World::new(fast(), 1, 3);
    let seqs = issuers_in_force(&mut w, 4);
    let (keys, _, _) = witness_set(w.scheme.as_ref(), 1, &w.clock);
    let thief_set = WitnessConfig {
        f: 1,
        max_skew_secs: 10,
        keys,
    };
    let res = w.escape_event(Chain::Reserve);
    w.kel.append_event(res.clone()).unwrap();
    w.checkpoint();
    assert!(w.certified().pending_reserve().is_some());
    let mut again = res;
    again.event.seq = w.st().event_count;
    again.event.prev = w.st().head;
    assert_eq!(w.kel.append_event(again), Err(KelError::ReservePending));
    assert_eq!(revoke(&mut w, seqs[0]), Err(KelError::ReservePending));
    assert_eq!(
        w.authority_event(EventBody::Revocation(RevocationTarget::AdvisoryHead(1))),
        Err(KelError::ReservePending)
    );
    assert_eq!(
        w.authority_event(EventBody::WitnessRotation(thief_set)),
        Err(KelError::ReservePending)
    );
    assert_eq!(
        w.delegate(DelegationKind::AdvisoryIssuer, &[99; 8]),
        Err(KelError::ReservePending)
    );
    let prim = w.escape_event(Chain::Primary);
    w.kel.append_event(prim).unwrap();
    w.adopt(Chain::Primary);
    assert!(w.st().pending.is_none());
    assert_eq!(w.st().generation, 1);
}

/// Report 1 item 3 and report 3 H5: a forged advisory head certified in the thief's window is
/// withdrawn by the post-escape authority with a logged erratum; an erratum is refused before
/// an escape, for a head that never existed and twice.
#[test]
fn forged_head_in_the_thiefs_window_is_withdrawn_by_an_erratum() {
    let mut w = World::new(fast(), 1, 2);
    let forged = [7u8; 64];
    assert!(w
        .authority_event(EventBody::Erratum {
            seq: 1,
            digest: forged
        })
        .is_err());
    w.authority_event(EventBody::AdvisoryHead {
        seq: 1,
        digest: forged,
    })
    .unwrap();
    w.checkpoint();
    // Not withdrawable by the authority that logged it: no escape has taken effect.
    assert!(w
        .authority_event(EventBody::Erratum {
            seq: 1,
            digest: forged
        })
        .is_err());
    let e = w.escape_event(Chain::Primary);
    w.kel.append_event(e).unwrap();
    w.adopt(Chain::Primary);
    assert!(w
        .authority_event(EventBody::Erratum {
            seq: 1,
            digest: [8; 64]
        })
        .is_err());
    w.authority_event(EventBody::Erratum {
        seq: 1,
        digest: forged,
    })
    .unwrap();
    assert!(w
        .authority_event(EventBody::Erratum {
            seq: 1,
            digest: forged
        })
        .is_err());
    assert!(w
        .kel
        .drain_alerts()
        .contains(&KelAlert::ErratumLogged { advisory_seq: 1 }));
    w.checkpoint();
    assert!(w.certified().is_advisory_withdrawn(&forged));
    assert!(!w.certified().is_advisory_withdrawn(&[8; 64]));
    let ev = w.kel.next_event(EventBody::Erratum {
        seq: 1,
        digest: forged,
    });
    assert_eq!(Event::decode(&ev.encode()).unwrap(), ev);
}

/// Q4: a witness quorum position is never satisfiable by a classical signature alone. A scheme
/// whose components hold no post-quantum family is refused; the authority composites hold
/// ML-DSA and SLH-DSA beside ECDSA and pass.
#[test]
fn witness_schemes_need_a_post_quantum_component() {
    use crate::scheme::has_post_quantum_component as pq;
    assert!(!pq(&[AlgId::EcdsaP384]));
    assert!(!pq(&[AlgId::EcdsaP384, AlgId::Ed25519]));
    assert!(!pq(&[]));
    assert!(pq(&[AlgId::EcdsaP384, AlgId::MlDsa65]));
    assert!(pq(&[
        AlgId::MlDsa65,
        AlgId::SlhDsaSha2_128s,
        AlgId::EcdsaP384
    ]));
    assert!(pq(&[AlgId::EcdsaP384, AlgId::LmsSha256M32H5]));
    // Every real authority suite passes.
    for suite in [
        abri_sig::AuthoritySuite::MlDsa65P384Sha2_128s,
        abri_sig::AuthoritySuite::MlDsa87P384Sha2_256s,
    ] {
        assert!(pq(&abri_sig::AuthorityComposite::new(suite).components()));
    }
}

/// FIX-H7: with the default floor 3 a single advisory issuer is never the whole quorum.
#[test]
fn the_threshold_never_falls_below_the_floor() {
    let mut w = World::new(fast(), 1, 2); // default floor 3
    issuers_in_force(&mut w, 1);
    let c = w.certified();
    assert_eq!(c.advisory_issuers_in_force().len(), 1);
    assert!(
        c.advisory_threshold() >= 2,
        "a single issuer was the whole quorum"
    );
    assert!(c.advisory_threshold() > c.advisory_issuers_in_force().len());
}

/// FIX-H7: an escape re-arms the quorum basis from the floor, so the first issuer
/// re-delegated after the escape is not the whole quorum.
#[test]
fn an_escape_does_not_reset_the_quorum_to_one() {
    let mut w = World::new(fast(), 1, 2);
    issuers_in_force(&mut w, 3);
    let e = w.escape_event(Chain::Primary);
    w.kel.append_event(e).unwrap();
    w.adopt(Chain::Primary);
    assert_eq!(w.st().quorum_basis, w.st().issuer_floor);
    // Certify the escape before the new authority delegates (correct whether or not a
    // delegation is accepted in the same uncertified window as the escape).
    w.checkpoint();
    w.delegate(DelegationKind::AdvisoryIssuer, &[0xA5; 8])
        .unwrap();
    for _ in 0..=w.st().reserve_delay {
        w.checkpoint();
    }
    let c = w.certified();
    assert_eq!(c.advisory_issuers_in_force().len(), 1);
    assert!(
        c.advisory_threshold() >= 2,
        "one post-escape issuer was the whole quorum"
    );
    assert!(c.advisory_threshold() > c.advisory_issuers_in_force().len());
}

/// FIX-H7: a floor below 3 is refused unless explicitly requested as weak.
#[test]
fn a_weak_issuer_floor_needs_the_explicit_setter() {
    let w = World::new(fast(), 1, 2);
    assert!(w.kel.clone().with_issuer_floor(0).is_err());
    assert!(w.kel.clone().with_issuer_floor(2).is_err());
    assert!(w.kel.clone().with_issuer_floor(3).is_ok());
    assert!(w.kel.clone().with_weak_issuer_floor(0).is_ok());
}

/// FIX-M2 (audit M-1): revocations above the floor never lower the advisory threshold, and a
/// revocation that would leave fewer issuers in force than the threshold waits out the delay
/// instead of halting the advisory channel at once.
#[test]
fn revoking_issuers_above_the_floor_never_lowers_the_advisory_threshold() {
    let mut w = World::new(fast(), 1, 2);
    let seqs = issuers_in_force(&mut w, 7); // default floor 3
    let before = w.certified().advisory_threshold();
    assert_eq!(before, 4);
    // 7 -> 6 -> 5 -> 4: each leaves at least the threshold in force, so each is immediate.
    for s in &seqs[..3] {
        revoke(&mut w, *s).unwrap();
    }
    assert!(w.st().pending_revocations.is_empty());
    // A fourth would leave 3 < 4 issuers in force: it is delayed, not immediate.
    revoke(&mut w, seqs[3]).unwrap();
    assert_eq!(w.st().pending_revocations.len(), 1);
    assert!(w
        .kel
        .drain_alerts()
        .iter()
        .any(|a| matches!(a, KelAlert::IssuerRevocationDelayed { .. })));
    w.checkpoint();
    assert_eq!(w.certified().advisory_issuers_in_force().len(), 4);
    assert_eq!(w.certified().advisory_threshold(), before);
    assert!(w.certified().advisory_threshold() <= w.certified().advisory_issuers_in_force().len());
    // An escape inside the delay cancels it and resets the basis.
    let e = w.escape_event(Chain::Primary);
    w.kel.append_event(e).unwrap();
    w.adopt(Chain::Primary);
    assert!(w.st().pending_revocations.is_empty());
    assert_eq!(w.st().quorum_basis, w.st().issuer_floor); // FIX-H7 re-arms from the floor
    assert!(w
        .kel
        .drain_alerts()
        .contains(&KelAlert::IssuerRevocationCancelled { count: 1 }));
}

/// FIX-M2: without an escape the delayed revocation matures and the threshold keeps its
/// basis, so policy renewal halts only after the delay (WP 3.10), never immediately.
#[test]
fn a_halting_issuer_revocation_matures_only_after_the_delay_and_keeps_the_basis() {
    let mut w = World::new(fast(), 1, 2);
    let seqs = issuers_in_force(&mut w, 7);
    for s in &seqs[..4] {
        revoke(&mut w, *s).unwrap();
    }
    assert_eq!(w.st().pending_revocations.len(), 1);
    for _ in 0..=w.st().reserve_delay {
        w.checkpoint(); // the first covers it (due = c + D), the last matures it
    }
    assert!(w.st().pending_revocations.is_empty());
    let c = w.certified();
    assert_eq!(c.advisory_issuers_in_force().len(), 3);
    assert_eq!(c.advisory_threshold(), 7 / 2 + 1);
    assert!(c.advisory_threshold() > c.advisory_issuers_in_force().len());
}
