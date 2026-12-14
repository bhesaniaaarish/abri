// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Key event log rows: the thief of the authority key, the forged advisory, the competing reserve
//! escape and the banked canary claim, against the real log and the real anchored engine.
//!
//! The log signs with a fast two-component scheme (ECDSA P-384 with the context prepended, which
//! declares an SLH-DSA component), the scheme that the unit tests of the log use: the rules under
//! attack here (delays, quorums, pending escapes, certification) do not depend on the scheme. The
//! composite signature rows are covered by `abri-sig` tests listed in `docs/ATTACKS-TESTED.md`.

use std::sync::Arc;

use abri::kel::{
    escape_positions, Cadence, Certificate, CertifiedState, Chain, ControllerId, DelegationKind,
    Event, EventBody, FamilyList, Inception, Kel, KelError, KelScheme, Lifeboat, LifeboatKeys,
    ManualClock, RevocationTarget, SignedEvent, Witness, WitnessConfig, INCEPTION_POSITIONS,
};
use abri::{
    default_policy, sign_advisory, AnchorPin, AuthorityKey, AuthorityPublic, Delta, Engine,
    Profile, TrustAnchor, DEFAULT_POLICY_VALIDITY_SECS,
};
use abri_core::{AlgId, AlgState, SigComponent, Zeroizing};
use abri_sig::{EcdsaP384, SignatureScheme};

use super::{Attempt, Outcome, Row, Want};

const T0: u64 = 1_800_000_000;
const PERIOD: u64 = 60;
const VALIDITY: u64 = 3_600;

struct CtxEcdsa;

fn with_ctx(msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    let mut m = vec![ctx.len() as u8];
    m.extend_from_slice(ctx);
    m.extend_from_slice(msg);
    m
}

impl SignatureScheme for CtxEcdsa {
    fn name(&self) -> &'static str {
        "redteam-ecdsa-p384"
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

fn e<T: std::fmt::Display>(x: T) -> String {
    x.to_string()
}

struct NextGen {
    after_primary: (LifeboatKeys, LifeboatKeys),
    after_reserve: (LifeboatKeys, LifeboatKeys),
}

fn next_gen(scheme: &dyn KelScheme, controller: ControllerId, g: u32) -> Result<NextGen, String> {
    let (p0, r0) = escape_positions(Chain::Primary, g).map_err(e)?;
    let (p1, r1) = escape_positions(Chain::Reserve, g).map_err(e)?;
    let k = |chain, pos| LifeboatKeys::generate(scheme, controller, chain, pos).map_err(e);
    Ok(NextGen {
        after_primary: (k(Chain::Primary, p0)?, k(Chain::Reserve, r0)?),
        after_reserve: (k(Chain::Primary, p1)?, k(Chain::Reserve, r1)?),
    })
}

fn seal_pair(
    pair: (LifeboatKeys, LifeboatKeys),
    controller: ControllerId,
    next: &NextGen,
) -> Result<(Lifeboat, Lifeboat), String> {
    let (mut p, mut r) = pair;
    let lp = p
        .seal(
            controller,
            next.after_primary.0.commit(),
            next.after_primary.1.commit(),
        )
        .map_err(e)?;
    let lr = r
        .seal(
            controller,
            next.after_reserve.0.commit(),
            next.after_reserve.1.commit(),
        )
        .map_err(e)?;
    Ok((lp, lr))
}

/// A controller's key event log with one honest witness (f = 0).
struct Log {
    scheme: Arc<dyn KelScheme>,
    kel: Kel,
    auth_sk: Zeroizing<Vec<u8>>,
    primary: Option<Lifeboat>,
    reserve: Option<Lifeboat>,
    witness: Witness,
    clock: Arc<ManualClock>,
}

impl Log {
    fn new() -> Result<Log, String> {
        let scheme: Arc<dyn KelScheme> = Arc::new(CtxEcdsa);
        let clock = Arc::new(ManualClock::new(T0));
        let (auth_pk, auth_sk) = scheme.keygen().map_err(e)?;
        let k = |chain, pos| {
            LifeboatKeys::generate(scheme.as_ref(), ControllerId::ZERO, chain, pos).map_err(e)
        };
        let p0 = k(Chain::Primary, INCEPTION_POSITIONS.0)?;
        let r0 = k(Chain::Reserve, INCEPTION_POSITIONS.1)?;
        let (wk, wsk) = scheme.keygen().map_err(e)?;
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
        let signed = SignedEvent::sign_authority(scheme.as_ref(), &auth_sk, ev).map_err(e)?;
        let kel = Kel::incept(scheme.clone(), signed).map_err(e)?;
        let c = kel.controller();
        let next = next_gen(scheme.as_ref(), c, 0)?;
        let (primary, reserve) = seal_pair((p0, r0), c, &next)?;
        let witness = Witness::new(0, wsk, clock.clone());
        Ok(Log {
            scheme,
            kel,
            auth_sk,
            primary: Some(primary),
            reserve: Some(reserve),
            witness,
            clock,
        })
    }

    /// An event signed by the authority key that this log holds (a thief's, when stolen).
    fn try_event(&mut self, body: EventBody) -> Result<u64, KelError> {
        let ev = self.kel.next_event(body);
        let seq = ev.seq;
        let s = SignedEvent::sign_authority(self.scheme.as_ref(), &self.auth_sk, ev)?;
        self.kel.append_event(s)?;
        Ok(seq)
    }

    fn event(&mut self, body: EventBody) -> Result<u64, String> {
        self.try_event(body).map_err(e)
    }

    fn issuer(&mut self, key: &[u8]) -> Result<u64, String> {
        self.event(EventBody::Delegation {
            kind: DelegationKind::AdvisoryIssuer,
            key: key.to_vec(),
            scope: Vec::new(),
        })
    }

    fn escape(&mut self, chain: Chain) -> Result<SignedEvent, String> {
        let lb = match chain {
            Chain::Primary => self.primary.take(),
            Chain::Reserve => self.reserve.take(),
        }
        .ok_or("the lifeboat is spent")?;
        let ev = self.kel.next_event(lb.escape_event_body());
        let s = lb.sign_escape(self.scheme.as_ref(), ev).map_err(e)?;
        self.kel.append_event(s.clone()).map_err(e)?;
        if chain == Chain::Primary {
            self.auth_sk = lb.into_successor_key();
        }
        Ok(s)
    }

    fn checkpoint(&mut self) -> Result<u64, String> {
        self.clock.advance(PERIOD);
        let t = self.clock_now();
        let body = self.kel.next_checkpoint_body();
        let sig = self
            .witness
            .cosign(self.scheme.as_ref(), &self.kel, &body, t)
            .map_err(e)?;
        self.kel
            .append_checkpoint(Certificate::assemble(body, vec![sig]), t)
            .map_err(e)?;
        Ok(t)
    }

    fn checkpoint_past_issuer_delay(&mut self) -> Result<u64, String> {
        self.checkpoint()?;
        self.checkpoint()?;
        self.checkpoint()
    }

    fn clock_now(&self) -> u64 {
        use abri::kel::Clock;
        self.clock.now()
    }

    fn certified(&self) -> Result<CertifiedState, String> {
        self.kel
            .certified()
            .cloned()
            .ok_or_else(|| "nothing certified".into())
    }

    fn anchor(&self) -> Result<TrustAnchor, String> {
        let pin = AnchorPin::new(self.kel.controller().0).with_min_reserve_delay(2 * PERIOD);
        TrustAnchor::from_kel(self.scheme.clone(), &self.kel, self.clock_now(), &pin).map_err(e)
    }
}

fn engine_at(t: u64) -> Engine {
    Engine::with_policy(default_policy(T0, DEFAULT_POLICY_VALIDITY_SECS)).at(t)
}

fn officers(n: usize) -> Result<Vec<AuthorityKey>, String> {
    (0..n)
        .map(|_| AuthorityKey::generate_for(Profile::Compact).map_err(e))
        .collect()
}

fn compromise_mlkem(engine: &Engine) -> Result<abri::Advisory, String> {
    engine
        .build_advisory(
            vec![Delta::SetAlgState {
                alg: AlgId::MlKem768,
                to: AlgState::Compromised,
            }],
            86_400,
        )
        .map_err(e)
}

fn publics(k: &[AuthorityKey]) -> Vec<AuthorityPublic> {
    k.iter().map(AuthorityKey::public).collect()
}

/// An anchored engine whose log has three delegated, matured advisory issuers.
fn anchored() -> Result<(Log, Engine, Vec<AuthorityKey>), String> {
    let mut log = Log::new()?;
    let members = officers(3)?;
    for m in &members {
        log.issuer(m.verifying_key())?;
    }
    let t = log.checkpoint_past_issuer_delay()?;
    let engine = engine_at(t).with_trust_anchor(log.anchor()?).map_err(e)?;
    Ok((log, engine, members))
}

/// The honest path: the advisory head is logged, certified, the anchor advanced, and the
/// advisory applied under the certified issuers.
fn honest_advisory(log: &mut Log, engine: &Engine, members: &[AuthorityKey]) -> Result<(), String> {
    let mut adv = compromise_mlkem(engine)?;
    sign_advisory(&mut adv, &[(0, &members[0]), (2, &members[2])]).map_err(e)?;
    log.event(EventBody::AdvisoryHead {
        seq: adv.seq,
        digest: adv.hash(),
    })?;
    let t = log.checkpoint()?;
    engine.set_time(t);
    engine.advance_trust_anchor(log.certified()?).map_err(e)?;
    adv.witness = Some(engine.trust_anchor().ok_or("no anchor")?.witness_ref());
    engine
        .apply_certified_advisory(&adv, &publics(members))
        .map_err(e)
}

/// A forged advisory against an anchored engine: rogue officers, and a copy of an honest
/// advisory with its witness reference removed.
fn k01() -> Outcome {
    let (mut log, engine, members) = anchored()?;
    let rogue = officers(3)?;
    let mut adv = compromise_mlkem(&engine)?;
    sign_advisory(&mut adv, &[(0, &rogue[0]), (2, &rogue[2])]).map_err(e)?;
    let mut won = engine
        .apply_certified_advisory(&adv, &publics(&rogue))
        .is_ok();
    won |= engine
        .apply_certified_advisory(&adv, &publics(&members))
        .is_ok();
    if engine.policy().registry().alg_held(AlgId::MlKem768) {
        return Err("a refused advisory still moved the algorithm".into());
    }
    honest_advisory(&mut log, &engine, &members).map_err(|x| format!("control: {x}"))?;
    Ok(Attempt::new(
        won,
        "rogue officers refused; the certified quorum applies",
    ))
}

/// A thief of the authority key delegates three issuers of its own and signs an advisory with
/// them inside the delay; the controller then escapes.
fn k02() -> Outcome {
    let (mut log, engine, members) = anchored()?;
    let thieves = officers(3)?;
    for k in &thieves {
        log.issuer(k.verifying_key())?;
    }
    let mut adv = compromise_mlkem(&engine)?;
    sign_advisory(
        &mut adv,
        &[(3, &thieves[0]), (4, &thieves[1]), (5, &thieves[2])],
    )
    .map_err(e)?;
    log.event(EventBody::AdvisoryHead {
        seq: adv.seq,
        digest: adv.hash(),
    })?;
    let t = log.checkpoint()?;
    engine.set_time(t);
    engine.advance_trust_anchor(log.certified()?).map_err(e)?;
    adv.witness = Some(engine.trust_anchor().ok_or("no anchor")?.witness_ref());
    let mut all = publics(&members);
    all.extend(publics(&thieves));
    let mut won = engine.apply_certified_advisory(&adv, &all).is_ok();
    won |= engine
        .apply_certified_advisory(&adv, &publics(&thieves))
        .is_ok();
    // The controller escapes inside the delay; the thief's delegations never count.
    let stolen_sk = log.auth_sk.clone();
    log.escape(Chain::Primary)?;
    let t = log.checkpoint_past_issuer_delay()?;
    engine.set_time(t);
    engine.advance_trust_anchor(log.certified()?).map_err(e)?;
    won |= engine.apply_certified_advisory(&adv, &all).is_ok();
    // The thief's old key signs nothing after the escape.
    let ev = log.kel.next_event(EventBody::Delegation {
        kind: DelegationKind::AdvisoryIssuer,
        key: vec![7; 8],
        scope: Vec::new(),
    });
    let stolen = SignedEvent::sign_authority(log.scheme.as_ref(), &stolen_sk, ev).map_err(e)?;
    won |= log.kel.append_event(stolen).is_ok();
    Ok(Attempt::new(
        won,
        "issuers delegated by the thief refused in the delay and after the escape",
    ))
}

/// Revoke-all with a stolen authority key: no immediate effect on the quorum, and the quorum
/// threshold keeps its basis when the delay matures.
fn k03() -> Outcome {
    let (mut log, engine, members) = anchored()?;
    let before = engine
        .trust_anchor()
        .ok_or("no anchor")?
        .advisory_issuers()
        .len();
    // The three issuers were delegated first, at sequence numbers 1 to 3 after the inception.
    for seq in 1..=3u64 {
        log.event(EventBody::Revocation(RevocationTarget::Delegation(seq)))?;
    }
    let t = log.checkpoint()?;
    engine.set_time(t);
    engine.advance_trust_anchor(log.certified()?).map_err(e)?;
    let a = engine.trust_anchor().ok_or("no anchor")?;
    let immediate = a.advisory_issuers().len() != before;
    // The honest quorum still applies at once.
    let mut adv = compromise_mlkem(&engine)?;
    sign_advisory(&mut adv, &[(0, &members[0]), (2, &members[2])]).map_err(e)?;
    log.event(EventBody::AdvisoryHead {
        seq: adv.seq,
        digest: adv.hash(),
    })?;
    let honest_still_applies = {
        let t = log.checkpoint()?;
        engine.set_time(t);
        engine.advance_trust_anchor(log.certified()?).map_err(e)?;
        adv.witness = Some(engine.trust_anchor().ok_or("no anchor")?.witness_ref());
        engine
            .apply_certified_advisory(&adv, &publics(&members))
            .is_ok()
    };
    // Matured without an escape: no issuer is left, and the threshold is not lowered.
    log.checkpoint()?;
    let t = log.checkpoint()?;
    engine.set_time(t);
    engine.advance_trust_anchor(log.certified()?).map_err(e)?;
    let a = engine.trust_anchor().ok_or("no anchor")?;
    let lowered = a.advisory_threshold() < 2;
    let note = format!(
        "after the delay: {} issuers, threshold {}; honest quorum applied during it: {honest_still_applies}",
        a.advisory_issuers().len(),
        a.advisory_threshold()
    );
    Ok(Attempt::new(
        immediate || lowered || !honest_still_applies,
        note,
    ))
}

/// R28: a reserve escape is pending; the stolen authority key tries a second escape, a new
/// issuer and a revocation.
fn k04() -> Outcome {
    let mut log = Log::new()?;
    let first = officers(1)?;
    let seq = log.issuer(first[0].verifying_key())?;
    log.checkpoint_past_issuer_delay()?;
    // The control: before any escape the same delegation is accepted.
    let ok = log.try_event(EventBody::Delegation {
        kind: DelegationKind::AdvisoryIssuer,
        key: officers(1)?[0].verifying_key().to_vec(),
        scope: Vec::new(),
    });
    if ok.is_err() {
        return Err("control: a delegation before the escape was refused".into());
    }
    let pending = log.escape(Chain::Reserve)?;
    log.checkpoint()?;
    let mut accepted = 0;
    let mut tried = 0;
    // A second reserve escape: a copy of the pending one at the next position.
    tried += 1;
    let mut again = pending;
    again.event.seq = log
        .kel
        .next_event(EventBody::Revocation(RevocationTarget::Delegation(seq)))
        .seq;
    again.event.prev = log
        .kel
        .next_event(EventBody::Revocation(RevocationTarget::Delegation(seq)))
        .prev;
    if log.kel.append_event(again).is_ok() {
        accepted += 1;
    }
    // A new issuer, and a revocation.
    tried += 1;
    let spare = officers(1)?;
    if log
        .try_event(EventBody::Delegation {
            kind: DelegationKind::AdvisoryIssuer,
            key: spare[0].verifying_key().to_vec(),
            scope: Vec::new(),
        })
        .is_ok()
    {
        accepted += 1;
    }
    tried += 1;
    if log
        .try_event(EventBody::Revocation(RevocationTarget::Delegation(seq)))
        .is_ok()
    {
        accepted += 1;
    }
    // The primary escape still supersedes the pending reserve escape.
    log.escape(Chain::Primary)
        .map_err(|x| format!("control: the primary escape was refused: {x}"))?;
    Ok(Attempt::new(
        accepted > 0,
        format!("{tried} authority actions during the pending escape, {accepted} accepted"),
    ))
}

/// A banked keyless canary claim fired later, with a forged head, and from the future.
fn k05() -> Outcome {
    use abri::SafeAction;
    use abri_canary::{
        Action as Ceiling, BoundClaim, Canary, CheckpointHead, Evidence, Rung, Scope, Verdict,
    };
    let mut log = Log::new()?;
    let t = log.checkpoint()?;
    let engine = engine_at(t + 1)
        .with_trust_anchor(log.anchor()?)
        .map_err(e)?;
    let p384 = Canary::keyless_p384("redteam").map_err(e)?;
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
    let unbound = engine.observe_canary_claim(&p384, &v).map_err(e)?;
    let mut won = !unbound
        .iter()
        .all(|a| matches!(a, SafeAction::Alarm { .. }));
    won |= engine.policy().registry().alg_held(AlgId::EcdsaP384);
    let head = engine.trust_anchor().ok_or("no anchor")?.claim_head();
    let forged = CheckpointHead {
        digest: [5; 64],
        ..head
    };
    won |= engine
        .observe_bound_canary_claim(&p384, &v, &forged)
        .is_ok();
    // Banked: a day later the old head is stale.
    log.clock.advance(86_400);
    let t2 = log.checkpoint()?;
    engine.set_time(t2 + 1);
    engine.advance_trust_anchor(log.certified()?).map_err(e)?;
    won |= engine.observe_bound_canary_claim(&p384, &v, &head).is_ok();
    let future = CheckpointHead {
        time: t2 + 10_000,
        ..engine.trust_anchor().ok_or("no anchor")?.claim_head()
    };
    won |= engine
        .observe_bound_canary_claim(&p384, &v, &future)
        .is_ok();
    let _ = BoundClaim::decode;
    // The control: the newest head acts.
    let fresh = engine.trust_anchor().ok_or("no anchor")?.claim_head();
    let acts = engine
        .observe_bound_canary_claim(&p384, &v, &fresh)
        .map_err(|x| format!("control: {x}"))?;
    if !acts.contains(&SafeAction::HoldAlgorithm {
        alg: AlgId::P384Ecdh,
    }) {
        return Err("control: the fresh claim did not hold the algorithm".into());
    }
    Ok(Attempt::new(
        won,
        "unbound, forged, banked and future heads refused; the fresh head acts",
    ))
}

pub(super) fn rows() -> Vec<Row> {
    use Want::Survives as Lives;
    vec![
        Row { id: "K01", attack: "Forged advisory against an anchored engine", had: "three rogue officer keys; the honest keys with a rogue signature set", expect: Lives, mechanism: "issuers are the keys delegated in the certified log; a quorum of valid signatures is required", run: k01 },
        Row { id: "K02", attack: "Stolen authority key delegates its own issuers and signs an advisory", had: "the authority key; three fresh issuer keys; the controller escapes inside the delay", expect: Lives, mechanism: "new issuers take effect after the reserve delay; a primary escape voids every delegation", run: k02 },
        Row { id: "K03", attack: "Revoke-all issuers with a stolen authority key", had: "the authority key; revocation of every advisory issuer", expect: Lives, mechanism: "revocation below the issuer floor is delayed and alerted; the threshold keeps its basis (no one-key quorum)", run: k03 },
        Row { id: "K04", attack: "Competing reserve escape: authority actions while one is pending", had: "the authority key while a reserve escape is pending", expect: Lives, mechanism: "a pending escape freezes a second escape, new issuers and revocations; only a primary escape supersedes (R28)", run: k04 },
        Row { id: "K05", attack: "Banked canary claim fired later, forged head, head from the future", had: "a solved keyless canary claim and an old checkpoint head", expect: Lives, mechanism: "a claim acts only when bound to a recent certified checkpoint head", run: k05 },
    ]
}
