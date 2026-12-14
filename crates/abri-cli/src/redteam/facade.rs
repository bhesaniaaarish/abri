// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Engine-level rows: the facade as an application uses it, with an attacker at the network, a
//! rogue sender or a thief of one secret.

use std::io::Cursor;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use abri::{
    sign_advisory, AuthorityKey, AuthorityPublic, Delta, Engine, Expect, Identity,
    MemoryRecordReplayStore, PeerBundle, Preset, Profile, SecretStrand, StreamAcceptor,
    StreamSession, MAX_EPOCH_AHEAD, MIN_COMMIT_INTERVAL_SECS,
};
use abri_core::{AlgId, AlgState};

use super::{Attempt, Outcome, Row, Want};

pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_800_000_000, |d| d.as_secs())
}

fn e<T: std::fmt::Display>(x: T) -> String {
    x.to_string()
}

/// Installs a fresh relationship secret in `receiver` and returns the sender's bundle with it.
pub(super) fn link(receiver: &mut Identity) -> Result<PeerBundle, String> {
    let s = SecretStrand::generate().map_err(e)?;
    let label = format!("sender-{}", receiver.relationships().len());
    receiver.install_secret(&label, s.clone()).map_err(e)?;
    Ok(receiver.export_public().map_err(e)?.with_secret(s))
}

fn compact(id: &[u8]) -> Result<Identity, String> {
    Identity::generate_for(id, &[Profile::Compact]).map_err(e)
}

/// The secret of `s` stepped `n` times, as a sender that has stepped that often holds it.
fn stepped(s: &SecretStrand, mailbox: &[u8], n: u64) -> Result<SecretStrand, String> {
    let mut t = s.clone();
    for _ in 0..n {
        t.advance(mailbox).map_err(e)?;
    }
    Ok(t)
}

fn intent_def(
    name: &str,
    profile: Profile,
    first_contact: bool,
    signed: bool,
) -> abri_policy::Intent {
    abri_policy::Intent {
        name: name.to_string(),
        profile,
        secrecy_secs: 86_400,
        strict: true,
        first_contact,
        signed,
        single_use: false,
    }
}

fn rogue_engine(t: u64, intents: Vec<abri_policy::Intent>) -> Engine {
    Engine::with_policy(abri_policy::Policy::from_parts(
        abri_policy::Registry::standard(),
        intents,
        t,
        86_400,
    ))
    .at(t)
}

// ------------------------------------------------------------------------------------- replay

/// A captured record sent again, and a single-use payment record sent again (A-02).
fn f01() -> Outcome {
    let engine = Engine::with_preset(Preset::Payments);
    let payer = compact(b"payer")?;
    let mut bank = Identity::generate(b"bank").map_err(e)?;
    let to_bank = link(&mut bank)?;
    let store: Arc<dyn abri::RecordReplayStore> = Arc::new(MemoryRecordReplayStore::new());
    let instr = Expect::intent("payment-instruction").record_unseen(store);
    let env = engine
        .seal(
            "payment-instruction",
            std::slice::from_ref(&to_bank),
            b"pay 100",
        )
        .map_err(e)?;
    engine
        .open(&bank, &env, &instr)
        .map_err(|x| format!("control open: {x}"))?;
    let mut won = engine.open(&bank, &env, &instr).is_ok();
    let otp = Expect::intent("payment-otp").signed_by(&[payer.export_public().map_err(e)?]);
    let env = engine
        .seal_signed(
            "payment-otp",
            &payer,
            std::slice::from_ref(&to_bank),
            b"123456",
        )
        .map_err(e)?;
    engine
        .open(&bank, &env, &otp)
        .map_err(|x| format!("control open: {x}"))?;
    won |= engine.open(&bank, &env, &otp).is_ok();
    Ok(Attempt::new(won, "two intents, second open refused"))
}

/// Stream session messages: replayed, duplicated, damaged, truncated.
fn f02() -> Outcome {
    let engine = Engine::with_preset(Preset::ApiTraffic);
    let mut server = compact(b"server")?;
    let bundle = link(&mut server)?;
    let (mut client, hs) =
        StreamSession::initiate(&engine, "api-window", &bundle, 11).map_err(e)?;
    let acceptor = StreamAcceptor::new();
    let mut srv = StreamSession::accept(
        &engine,
        &acceptor,
        &server,
        &hs,
        &Expect::intent("api-window"),
    )
    .map_err(e)?;
    let m: Vec<Vec<u8>> = (0..4)
        .map(|i| {
            client
                .seal(format!("message {i}").as_bytes(), b"")
                .map_err(e)
        })
        .collect::<Result<_, _>>()?;
    srv.open(&m[0], b"").map_err(|x| format!("control: {x}"))?;
    let mut bad: Vec<Vec<u8>> = vec![m[0].clone(), m[0].clone()];
    for i in (0..m[1].len()).step_by(3) {
        let mut v = m[1].clone();
        v[i] ^= 1;
        bad.push(v);
    }
    for c in (0..m[1].len()).step_by(5) {
        bad.push(m[1][..c].to_vec());
    }
    let mut accepted = 0;
    for v in &bad {
        if srv.open(v, b"").is_ok() {
            accepted += 1;
        }
    }
    // The honest messages still open, out of order, once each.
    srv.open(&m[2], b"").map_err(|x| format!("control: {x}"))?;
    srv.open(&m[1], b"").map_err(|x| format!("control: {x}"))?;
    if srv.open(&m[2], b"").is_ok() {
        accepted += 1;
    }
    if srv.open(&m[1], b"").is_ok() {
        accepted += 1;
    }
    // The wrong associated data.
    if srv.open(&m[3], b"other").is_ok() {
        accepted += 1;
    }
    Ok(Attempt::new(
        accepted > 0,
        format!("{} bad messages, {accepted} accepted", bad.len() + 3),
    ))
}

fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 131 % 251) as u8).collect()
}

/// Streamed envelope: truncated, reordered, duplicated, dropped, extended, damaged.
fn f03() -> Outcome {
    let engine = Engine::new();
    let bob = compact(b"bob")?;
    let to_bob = bob.export_public().map_err(e)?;
    let pt = data(3 * 65_536 + 10);
    let mut env = Vec::new();
    engine
        .seal_stream(
            "compact",
            std::slice::from_ref(&to_bob),
            Cursor::new(&pt),
            &mut env,
        )
        .map_err(e)?;
    let opens = |v: &[u8]| {
        let mut out = Vec::new();
        engine
            .open_stream(
                &bob,
                Cursor::new(v),
                &mut out,
                &Expect::intent("compact").allow_first_contact(true),
            )
            .is_ok()
    };
    if !opens(&env) {
        return Err("control open failed".into());
    }
    let head = abri_envelope::read_head(&mut &env[1..]).map_err(e)?.len() + 1;
    let frame = 5 + 65_536 + 32;
    let mut vs: Vec<Vec<u8>> = Vec::new();
    let mut cuts: Vec<usize> = (0..head + 64).step_by(11).collect();
    cuts.extend([env.len() - 1, env.len() - 2, env.len() - 40, env.len() / 2]);
    for k in 1..4 {
        cuts.push(head + k * frame);
        cuts.push(head + k * frame - 1);
    }
    vs.extend(cuts.into_iter().map(|c| env[..c].to_vec()));
    // Frames 0 and 1 swapped.
    let mut sw = env.clone();
    sw[head..head + frame].copy_from_slice(&env[head + frame..head + 2 * frame]);
    sw[head + frame..head + 2 * frame].copy_from_slice(&env[head..head + frame]);
    vs.push(sw);
    // Frame 0 dropped; frame 0 duplicated; trailing byte; frame appended.
    let mut dropped = env[..head].to_vec();
    dropped.extend_from_slice(&env[head + frame..]);
    vs.push(dropped);
    let mut dup = env[..head + frame].to_vec();
    dup.extend_from_slice(&env[head..]);
    vs.push(dup);
    let mut extra = env.clone();
    extra.push(0);
    vs.push(extra);
    let mut more = env[..].to_vec();
    more.extend_from_slice(&env[head..head + frame]);
    vs.push(more);
    // Bit flips across the head, the frame headers and the trailer.
    let mut at: Vec<usize> = (0..head).step_by(7).collect();
    at.extend([head, head + 1, head + 5, head + frame, head + frame + 3]);
    at.extend((head..env.len()).step_by(4_999));
    at.extend(env.len() - 70..env.len());
    for i in at {
        let mut v = env.clone();
        v[i] ^= 1;
        vs.push(v);
    }
    let accepted = vs.iter().filter(|v| opens(v)).count();
    Ok(Attempt::new(
        accepted > 0,
        format!("{} variants, {accepted} accepted", vs.len()),
    ))
}

// ---------------------------------------------------------------- addressing and downgrades

/// A record for one mailbox delivered to another.
fn f04() -> Outcome {
    let engine = Engine::new();
    let alice = compact(b"alice")?;
    let bob = compact(b"bob")?;
    let to_alice = alice.export_public().map_err(e)?;
    let x = Expect::intent("compact").allow_first_contact(true);
    let env = engine
        .seal("compact", std::slice::from_ref(&to_alice), b"for alice")
        .map_err(e)?;
    engine
        .open(&alice, &env, &x)
        .map_err(|e| format!("control: {e}"))?;
    let won = engine.open(&bob, &env, &x).is_ok();
    Ok(Attempt::new(won, "another identity opens"))
}

/// First-contact downgrade: an attacker with the public bundle seals without the secret.
fn f05() -> Outcome {
    let engine = Engine::new();
    let mut bank = compact(b"bank")?;
    let to_bank = link(&mut bank)?;
    let public = bank.export_public().map_err(e)?;
    let x = Expect::intent("compact");
    let honest = engine
        .seal("compact", std::slice::from_ref(&to_bank), b"x")
        .map_err(e)?;
    engine
        .open(&bank, &honest, &x)
        .map_err(|e| format!("control: {e}"))?;
    let forged = engine
        .seal("compact", std::slice::from_ref(&public), b"x")
        .map_err(e)?;
    let won = engine.open(&bank, &forged, &x).is_ok();
    // The explicit opt-in is the only way in: with it the downgrade is reported, not hidden.
    let opted = engine
        .open(
            &bank,
            &forged,
            &Expect::intent("compact").allow_first_contact(true),
        )
        .map_err(|e| format!("opt-in control: {e}"))?;
    if !opted.first_contact {
        return Err("the opted-in open did not report first contact".into());
    }
    Ok(Attempt::new(
        won,
        "refused unless allowed; reported as first_contact when allowed",
    ))
}

/// R3: a rogue sender seals first contact (no pad) under payment-otp.
fn f06() -> Outcome {
    let t = now();
    let receiver = Engine::with_preset(Preset::Payments).at(t);
    let payer = compact(b"payer")?;
    let bank = compact(b"bank")?;
    let public = bank.export_public().map_err(e)?;
    // The honest engine refuses to seal it.
    let sealed_by_honest = receiver
        .seal_signed(
            "payment-otp",
            &payer,
            std::slice::from_ref(&public),
            b"123456",
        )
        .is_ok();
    // A rogue sender with a policy that allows it.
    let rogue = rogue_engine(
        t,
        vec![intent_def("payment-otp", Profile::Compact, true, true)],
    );
    let env = rogue
        .seal_signed(
            "payment-otp",
            &payer,
            std::slice::from_ref(&public),
            b"123456",
        )
        .map_err(|x| format!("rogue seal: {x}"))?;
    let x = Expect::intent("payment-otp")
        .signed_by(&[payer.export_public().map_err(e)?])
        .allow_first_contact(true);
    // Control: the same intent with a secret opens.
    let mut bank2 = compact(b"bank2")?;
    let to_bank2 = link(&mut bank2)?;
    let good = receiver
        .seal_signed(
            "payment-otp",
            &payer,
            std::slice::from_ref(&to_bank2),
            b"123456",
        )
        .map_err(e)?;
    receiver
        .open(&bank2, &good, &x)
        .map_err(|e| format!("control: {e}"))?;
    let won = sealed_by_honest || receiver.open(&bank, &env, &x).is_ok();
    Ok(Attempt::new(
        won,
        "seal refused, open refused even with allow_first_contact",
    ))
}

/// A rogue sender whose policy lowers a Maximum intent to Compact; refused by the floor in a
/// normal open and again in migration mode (A-01).
fn f07() -> Outcome {
    let t = now();
    let receiver = Engine::with_preset(Preset::SecureStorage).at(t);
    let mut vault = Identity::generate(b"vault").map_err(e)?;
    let to_vault = link(&mut vault)?;
    let name = "pii-record";
    let x = Expect::intent(name);
    let honest = receiver
        .seal(name, std::slice::from_ref(&to_vault), b"x")
        .map_err(e)?;
    receiver
        .open(&vault, &honest, &x)
        .map_err(|e| format!("control: {e}"))?;
    let rogue = rogue_engine(t, vec![intent_def(name, Profile::Compact, true, false)]);
    let env = rogue
        .seal(name, std::slice::from_ref(&to_vault), b"x")
        .map_err(|x| format!("rogue seal: {x}"))?;
    let normal = receiver.open(&vault, &env, &x).is_ok();
    let migration = receiver.open_for_migration(&vault, &env, &[], &x).is_ok();
    Ok(Attempt::new(
        normal || migration,
        "open and open_for_migration both refuse",
    ))
}

/// The secrecy horizon: a record opened after its intent's horizon is refused.
fn f08() -> Outcome {
    let t = now();
    let mut server = compact(b"server")?;
    let to_server = link(&mut server)?;
    let x = Expect::intent("api-window");
    let env = Engine::with_preset(Preset::ApiTraffic)
        .at(t)
        .seal("api-window", std::slice::from_ref(&to_server), b"x")
        .map_err(e)?;
    Engine::with_preset(Preset::ApiTraffic)
        .at(t + 89 * 86_400)
        .open(&server, &env, &x)
        .map_err(|e| format!("control: {e}"))?;
    let won = Engine::with_preset(Preset::ApiTraffic)
        .at(t + 91 * 86_400)
        .open(&server, &env, &x)
        .is_ok();
    Ok(Attempt::new(
        won,
        "opened 91 days after sealing, horizon 90 days",
    ))
}

// ------------------------------------------------------------------------------------- epochs

/// A sender (or thief) seals beyond the epoch window ahead of the receiver.
fn f09() -> Outcome {
    let engine = Engine::with_preset(Preset::Payments);
    let mut bank = Identity::generate(b"bank").map_err(e)?;
    let s = SecretStrand::generate().map_err(e)?;
    bank.install_secret("peer", s.clone()).map_err(e)?;
    let (public, mailbox) = (bank.export_public().map_err(e)?, bank.id().to_vec());
    let x = Expect::intent("payment-instruction");
    let seal = |epoch: u64| -> Result<Vec<u8>, String> {
        let b = public.clone().with_secret(stepped(&s, &mailbox, epoch)?);
        engine
            .seal("payment-instruction", std::slice::from_ref(&b), b"x")
            .map_err(e)
    };
    engine
        .open(&bank, &seal(MAX_EPOCH_AHEAD)?, &x)
        .map_err(|e| format!("control at the bound: {e}"))?;
    let t = std::time::Instant::now();
    let won = engine.open(&bank, &seal(MAX_EPOCH_AHEAD + 1)?, &x).is_ok();
    let ms = t.elapsed().as_millis();
    Ok(Attempt::new(
        won,
        format!("one epoch beyond the bound refused ({ms} ms)"),
    ))
}

/// R22: a thief of an old epoch secret against a receiver that moved on by more than the window.
fn f10() -> Outcome {
    let engine = Engine::with_preset(Preset::Payments);
    let mut bank = Identity::generate(b"bank").map_err(e)?;
    let s = SecretStrand::generate().map_err(e)?;
    let kept = s.clone().with_retention(0, u64::MAX);
    bank.install_secret("peer", kept).map_err(e)?;
    let rel = s.relationship();
    let (public, mailbox) = (bank.export_public().map_err(e)?, bank.id().to_vec());
    let t0 = engine.now().map_err(e)?;
    for i in 0..20u64 {
        bank.commit_epoch(&rel, 40, t0 + i * MIN_COMMIT_INTERVAL_SECS)
            .map_err(e)?;
    }
    let committed = bank
        .secret(&rel)
        .map(SecretStrand::epoch)
        .ok_or("no secret")?;
    if committed != 40 {
        return Err(format!("the receiver is at epoch {committed}, not 40"));
    }
    let x = Expect::intent("payment-instruction");
    let seal = |epoch: u64| -> Result<Vec<u8>, String> {
        let b = public.clone().with_secret(stepped(&s, &mailbox, epoch)?);
        engine
            .seal("payment-instruction", std::slice::from_ref(&b), b"x")
            .map_err(e)
    };
    engine
        .open(&bank, &seal(38)?, &x)
        .map_err(|e| format!("control (epoch 38): {e}"))?;
    let won = engine.open(&bank, &seal(0)?, &x).is_ok();
    Ok(Attempt::new(
        won,
        "epoch 0 stolen, receiver at epoch 40, window 32",
    ))
}

/// A flood of handshakes from one sender: bounded memory, bounded rate, other senders unharmed.
fn f11() -> Outcome {
    let engine = Engine::with_preset(Preset::ApiTraffic);
    let mut server = compact(b"server")?;
    let attacker = link(&mut server)?;
    let honest = link(&mut server)?;
    let x = Expect::intent("api-window");
    let acceptor = StreamAcceptor::new();
    let mut accepted = 0usize;
    let total = 300usize;
    for i in 0..total {
        let (_, hs) =
            StreamSession::initiate(&engine, "api-window", &attacker, i as u64 + 1).map_err(e)?;
        if StreamSession::accept(&engine, &acceptor, &server, &hs, &x).is_ok() {
            accepted += 1;
        }
    }
    let (_, hs) = StreamSession::initiate(&engine, "api-window", &honest, 9_999).map_err(e)?;
    StreamSession::accept(&engine, &acceptor, &server, &hs, &x)
        .map_err(|e| format!("the honest sender was refused: {e}"))?;
    let bounded = accepted <= abri::DEFAULT_HANDSHAKES_PER_SENDER as usize
        && acceptor.remembered() <= abri::DEFAULT_ACCEPTOR_CAPACITY;
    Ok(Attempt::new(
        !bounded,
        format!(
            "{accepted} of {total} accepted, {} remembered",
            acceptor.remembered()
        ),
    ))
}

/// An advisory signed by keys that are not the receiver's issuers.
fn f12() -> Outcome {
    let engine = Engine::with_preset(Preset::Payments);
    let make = || -> Result<Vec<AuthorityKey>, String> {
        (0..3)
            .map(|_| AuthorityKey::generate_for(Profile::Compact).map_err(e))
            .collect()
    };
    let (legit, rogue) = (make()?, make()?);
    let issuers: Vec<AuthorityPublic> = legit.iter().map(AuthorityKey::public).collect();
    let advisory = |signers: &[AuthorityKey]| -> Result<abri::Advisory, String> {
        let mut adv = engine
            .build_advisory(
                vec![Delta::SetAlgState {
                    alg: AlgId::MlKem768,
                    to: AlgState::Compromised,
                }],
                86_400,
            )
            .map_err(e)?;
        sign_advisory(&mut adv, &[(0, &signers[0]), (2, &signers[2])]).map_err(e)?;
        Ok(adv)
    };
    let forged = advisory(&rogue)?;
    let won = engine
        .apply_authority_advisory(&forged, &issuers, 2)
        .is_ok();
    // A replayed copy of an honest advisory with one signature byte changed.
    let mut tampered = advisory(&legit)?;
    if let Some(sig) = tampered.signatures.first_mut() {
        if let Some(b) = sig.bytes.last_mut() {
            *b ^= 1;
        }
    }
    let won2 = engine
        .apply_authority_advisory(&tampered, &issuers, 2)
        .is_ok();
    if engine.policy().registry().alg_held(AlgId::MlKem768) {
        return Err("a refused advisory still moved the algorithm".into());
    }
    let honest = advisory(&legit)?;
    engine
        .apply_authority_advisory(&honest, &issuers, 2)
        .map_err(|x| format!("control: {x}"))?;
    Ok(Attempt::new(
        won || won2,
        "rogue quorum and damaged signature refused; 2-of-3 honest applies",
    ))
}

pub(super) fn rows() -> Vec<Row> {
    use Want::Survives as Lives;
    macro_rules! r {
        ($id:expr, $attack:expr, $had:expr, $mech:expr, $run:expr) => {
            Row {
                id: $id,
                attack: $attack,
                had: $had,
                expect: Lives,
                mechanism: $mech,
                run: $run,
            }
        };
    }
    vec![
        r!("F01", "Replay of a captured record, and of a single-use payment record", "a captured envelope, no keys", "record identifier store: one open per identifier (A-02); payment-otp is single use", f01),
        r!("F02", "Stream messages replayed, duplicated, damaged, truncated, wrong associated data", "captured session messages", "per-window replay window with a store, sequence in the nonce, AEAD tag", f02),
        r!("F03", "Streamed envelope truncated, frames reordered, duplicated, dropped, extended, bit-flipped", "a streamed envelope", "STREAM nonce (counter and final flag), body digest in the trailer tags, nothing released before the trailer verifies", f03),
        r!("F04", "Mailbox misdirection: a record for one mailbox given to another identity", "an envelope for alice; bob's identity", "no wrap addressed to the identity; weave under keys the identity lacks", f04),
        r!("F05", "First-contact downgrade: seal with the public bundle only to an established relationship", "the recipient's public bundle", "first contact refused unless the receiver allows it, and reported as first_contact when allowed", f05),
        r!("F06", "no_pad (first contact) on payment-otp from a rogue sender", "a rogue sender with a weaker policy and a valid signing key", "the receiver's intent forbids first contact; the honest engine refuses to seal it (R3)", f06),
        r!("F07", "Profile downgrade and migration-mode floor bypass", "a rogue sender that seals a Maximum intent as Compact", "the receiver's floor for the intent applies in open and in open_for_migration (A-01)", f07),
        r!("F08", "Secrecy-horizon expiry", "an envelope opened 91 days after sealing under a 90 day horizon", "the horizon is enforced at open (strict intent), an error and not a flag", f08),
        r!("F09", "Epoch jump: a seal beyond the epoch window ahead", "the relationship secret ratcheted past MAX_EPOCH_AHEAD", "MAX_EPOCH_AHEAD is checked before any ratchet work", f09),
        r!("F10", "Stale epoch: a stolen old epoch secret after the receiver moved on", "the epoch-0 secret; receiver at epoch 40; retention configured to the maximum", "retention never exceeds MAX_EPOCH_BEHIND and the hint window ends there (R22)", f10),
        r!("F11", "Handshake flood from one sender", "300 handshakes from a sender with a valid secret", "per-sender rate and a bounded acceptor; other senders are unaffected", f11),
        r!("F12", "Forged advisory: rogue quorum and damaged signature", "three rogue officer keys; an honest advisory with a flipped signature byte", "issuer keys are the receiver's, quorum of valid signatures required", f12),
    ]
}
