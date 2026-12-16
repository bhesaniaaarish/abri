// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The eight verification checks of the worst-case review (report 10, section 6), run live.

use abri::{
    sign_advisory, AuthorityKey, Delta, Engine, Expect, Identity, Preset, Profile, SafeAction,
    Signal,
};
use abri_core::{dcommit, dkdf, dkdf_pair, labels, AlgId, AlgState, KeyPair};
use abri_envelope::cascade::{decrypt_with_nonce, encrypt_with_nonce, CascadeKeys};
use abri_envelope::{
    parse, AllowAll, OpenRecipient, OpenSecret, PadSecret, Recipient, SealParams, SecretRef,
};

use super::facade::{link, now};
use super::rig::{
    control, params, rand_pair, seal_for, Mode, Rig, Secrets, AAD, COMPACT, DEFAULT, ID, ID2, NOW,
    PT,
};
use super::{Attempt, Outcome, Row, Want};

fn e<T: std::fmt::Display>(x: T) -> String {
    x.to_string()
}

/// Every public-key family compromised, applied by a 2-of-3 authority advisory.
fn worst_case_engine() -> Result<Engine, String> {
    let engine = Engine::with_preset(Preset::Payments);
    let members: Vec<AuthorityKey> = (0..3)
        .map(|_| AuthorityKey::generate_for(Profile::Compact).map_err(e))
        .collect::<Result<_, _>>()?;
    let issuers: Vec<abri::AuthorityPublic> = members.iter().map(AuthorityKey::public).collect();
    let deltas = [
        AlgId::MlKem768,
        AlgId::MlKem1024,
        AlgId::FrodoKem976,
        AlgId::FrodoKem1344,
        AlgId::Hqc3,
        AlgId::Hqc5,
        AlgId::P384Ecdh,
        AlgId::MlDsa65,
        AlgId::MlDsa87,
        AlgId::EcdsaP384,
    ]
    .into_iter()
    .map(|alg| Delta::SetAlgState {
        alg,
        to: AlgState::Compromised,
    })
    .collect();
    let mut adv = engine.build_advisory(deltas, 86_400).map_err(e)?;
    sign_advisory(&mut adv, &[(0, &members[0]), (2, &members[2])]).map_err(e)?;
    engine
        .apply_authority_advisory(&adv, &issuers, 2)
        .map_err(e)?;
    Ok(engine)
}

/// Check 1: Worst-case mode refusal: with every public-key family compromised the engine refuses to
/// seal without the secret strand; it does not fall back to public-key strands alone.
fn c1() -> Outcome {
    let engine = worst_case_engine()?;
    if engine.auth_mode() != abri::AuthMode::WorstCase {
        return Err("the engine is not in worst-case mode".into());
    }
    let bank = Identity::generate_for(b"bank", &[Profile::Compact]).map_err(e)?;
    let public = bank.export_public().map_err(e)?;
    let mut refused = 0;
    let mut sealed = 0;
    for intent in ["compact", "payment-notice", "payment-instruction"] {
        match engine.seal(intent, std::slice::from_ref(&public), b"x") {
            Ok(_) => sealed += 1,
            Err(_) => refused += 1,
        }
    }
    Ok(Attempt::new(
        sealed > 0,
        format!("{refused} seals without the secret strand refused"),
    ))
}

/// Check 2: Key-half isolation: `k` never enters the HMAC construction and `h` never enters KMAC256.
/// A dual derivation is `KMAC(k) XOR HMAC(h)`, so it is separable: the output for `(k, h)` equals
/// the XOR of the outputs for `(k, 0)`, `(0, h)` and `(0, 0)` exactly when neither construction
/// sees the other's half. Checked for the single derivation and for both halves of a derived pair.
fn c2() -> Outcome {
    let xor = |a: &[u8], b: &[u8]| -> Vec<u8> { a.iter().zip(b).map(|(x, y)| x ^ y).collect() };
    let mut cross = 0usize;
    let mut trials = 0usize;
    for round in 0..8u8 {
        let p = rand_pair()?;
        let only_k = KeyPair { k: p.k, h: [0; 32] };
        let only_h = KeyPair { k: [0; 32], h: p.h };
        let none = KeyPair::zero();
        let input = [round; 37];
        for label in [labels::PAD, labels::STORAGE, labels::RATCHET] {
            let d = |key: &KeyPair| dkdf(key, &input, label).to_vec();
            let sep = xor(&xor(&d(&p), &d(&only_k)), &xor(&d(&only_h), &d(&none)));
            trials += 1;
            if sep.iter().any(|b| *b != 0) {
                cross += 1;
            }
        }
        let dp = |key: &KeyPair| {
            let q = dkdf_pair(key, &input, labels::PAD);
            [q.k.to_vec(), q.h.to_vec()].concat()
        };
        let sep = xor(&xor(&dp(&p), &dp(&only_k)), &xor(&dp(&only_h), &dp(&none)));
        trials += 1;
        if sep.iter().any(|b| *b != 0) {
            cross += 1;
        }
    }
    Ok(Attempt::new(
        cross > 0,
        format!("{trials} separability trials, {cross} with a cross term"),
    ))
}

/// Check 3: Epoch erasure: a strict ratchet step erases the retained window, and the ratchet is one way.
fn c3() -> Outcome {
    let mailbox = b"mailbox";
    let mut s = abri::SecretStrand::generate().map_err(e)?;
    let before = s.to_bytes();
    s.commit_epoch(2, mailbox, 0).map_err(e)?;
    if s.retained_epochs().is_empty() {
        return Err("control: nothing was retained after a commit".into());
    }
    s.advance(mailbox).map_err(e)?;
    let erased = s.retained_epochs().is_empty();
    // The epoch-0 secret is not recoverable from the current pair: the bytes differ and no
    // retained pair equals the old one.
    let moved = s.to_bytes()[..] != before[..];
    Ok(Attempt::new(
        !(erased && moved),
        format!("epoch {}, retained {:?}", s.epoch(), s.retained_epochs()),
    ))
}

/// Check 4: Re-wrap independence: a record re-wrapped to new strands and a new pad cannot be opened
/// with every key and secret of the old recipient; a plain re-wrap keeps the data key (so an
/// attacker that holds it still reads the body); re-encryption changes it.
type Fixture = (Rig, Secrets, Rig, Secrets, Vec<u8>, Vec<u8>, Vec<u8>);
fn rewrap_fixture() -> Result<Fixture, String> {
    let (rig1, sec1) = (Rig::new(&DEFAULT)?, Secrets::new()?);
    let (rig2, sec2) = (Rig::new(&DEFAULT)?, Secrets::new()?);
    let old = seal_for(&rig1, &sec1, ID, Mode::Independent, PT, 1024)?;
    control(&old, ID, &rig1, &sec1, Mode::Independent)?;
    let enc2 = rig2.enc();
    let new_recipient = |pad: bool| Recipient {
        id: ID2,
        secret: Some(SecretRef {
            root: &sec2.root,
            epoch: 0,
            key: &sec2.key,
            pad: pad.then_some(PadSecret {
                key: &sec2.pad,
                epoch: 0,
            }),
        }),
        strands: &enc2,
    };
    let dec1 = rig1.real_dec();
    let me = OpenRecipient {
        id: ID,
        secret: Some(OpenSecret {
            root: &sec1.root,
            epoch: 0,
            key: &sec1.key,
            pad: Some(&sec1.pad),
        }),
        strands: &dec1,
    };
    let rewrapped = abri::ops::rewrap_remask(&old, &me, &[new_recipient(true)], NOW, &AllowAll)
        .map_err(|x| format!("rewrap_remask: {x}"))?
        .record;
    // `seal_for` seals with `params`, whose intent is `payment-notice` (rig.rs:201), which is
    // not single-use, so the re-encryption guard lets it through.
    let notice = abri::all_intents()
        .into_iter()
        .find(|i| i.name == "payment-notice")
        .ok_or_else(|| "payment-notice intent missing".to_string())?;
    let reenc = abri::ops::reencrypt(
        &old,
        AAD,
        &me,
        NOW,
        &SealParams {
            aad: AAD,
            ..params(1024)
        },
        &[new_recipient(true)],
        &AllowAll,
        &notice,
    )
    .map_err(|x| format!("reencrypt: {x}"))?
    .record;
    Ok((rig1, sec1, rig2, sec2, old, rewrapped, reenc))
}

fn c4() -> Outcome {
    let (rig1, sec1, rig2, sec2, old, rewrapped, _) = rewrap_fixture()?;
    control(&rewrapped, ID2, &rig2, &sec2, Mode::Independent)?;
    // Every key and secret of the old recipient, tried against the new wrap.
    let dec1 = rig1.real_dec();
    let secret = OpenSecret {
        root: &KeyPair::zero(),
        epoch: 0,
        key: &sec1.key,
        pad: Some(&sec1.pad),
    };
    let parsed = parse(&rewrapped).map_err(e)?;
    let won = parsed.redteam_unwrap(ID2, &dec1, 0, Some(&secret)).is_ok();
    let _ = old;
    Ok(Attempt::new(
        won,
        "old strands, relationship secret and pad against the new wrap",
    ))
}

/// The limit that goes with C4: a plain re-wrap leaves the data key unchanged.
fn c4b() -> Outcome {
    let (rig1, sec1, _, _, old, rewrapped, _) = rewrap_fixture()?;
    let dec1 = rig1.real_dec();
    let secret = OpenSecret {
        root: &sec1.root,
        epoch: 0,
        key: &sec1.key,
        pad: Some(&sec1.pad),
    };
    let data = parse(&old)
        .map_err(e)?
        .redteam_unwrap(ID, &dec1, 0, Some(&secret))
        .map_err(e)?;
    let won = parse(&rewrapped)
        .map_err(e)?
        .decrypt(&data, AAD)
        .is_ok_and(|p| p[..] == *PT);
    Ok(Attempt::new(
        won,
        "the old data key opens the re-wrapped body",
    ))
}

/// Re-encryption: the old data key opens nothing of the new record.
fn c4c() -> Outcome {
    let (rig1, sec1, _, _, old, _, reenc) = rewrap_fixture()?;
    let dec1 = rig1.real_dec();
    let secret = OpenSecret {
        root: &sec1.root,
        epoch: 0,
        key: &sec1.key,
        pad: Some(&sec1.pad),
    };
    let data = parse(&old)
        .map_err(e)?
        .redteam_unwrap(ID, &dec1, 0, Some(&secret))
        .map_err(e)?;
    let won = parse(&reenc)
        .map_err(e)?
        .decrypt(&data, AAD)
        .is_ok_and(|p| p[..] == *PT);
    Ok(Attempt::new(
        won,
        "the old data key against a re-encrypted record",
    ))
}

/// Check 5: Cascade independence: with every layer key but one, the ciphertext does not open, for the
/// two-layer and the three-layer cascade.
fn c5() -> Outcome {
    let (good, bad) = (rand_pair()?, rand_pair()?);
    let mut opened = 0;
    let mut tried = 0;
    for layers in [2u8, 3] {
        let k = CascadeKeys::derive_layers(&good, b"redteam", layers);
        let wrong = CascadeKeys::derive_layers(&bad, b"redteam", layers);
        let nonce = [7u8; 12];
        let ct = encrypt_with_nonce(&k, &nonce, b"ad", PT).map_err(e)?;
        if decrypt_with_nonce(&k, &nonce, b"ad", &ct).map_err(e)?[..] != *PT {
            return Err("control: the cascade did not round trip".into());
        }
        for layer in 0..layers {
            tried += 1;
            let mixed = k.with_layer_from(layer, &wrong);
            if decrypt_with_nonce(&mixed, &nonce, b"ad", &ct).is_ok() {
                opened += 1;
            }
        }
    }
    Ok(Attempt::new(
        opened > 0,
        format!("{tried} one-wrong-layer attempts, {opened} opened"),
    ))
}

/// Check 6: Commitment split: each half of the key commitment comes from its own key half alone.
fn c6() -> Outcome {
    let p = rand_pair()?;
    let (mut pk, mut ph) = (p.clone(), p.clone());
    pk.k[3] ^= 1;
    ph.h[3] ^= 1;
    let base = dcommit(&p, labels::COMMIT);
    let by_k = dcommit(&pk, labels::COMMIT);
    let by_h = dcommit(&ph, labels::COMMIT);
    let split = by_k[32..] == base[32..]
        && by_k[..32] != base[..32]
        && by_h[..32] == base[..32]
        && by_h[32..] != base[32..];
    Ok(Attempt::new(
        !split,
        "KMAC half moves with k only, HMAC half with h only",
    ))
}

/// Check 7: Hold safety: placing a Hold changes flags only, never what is accepted or refused.
fn c7() -> Outcome {
    let engine = Engine::with_preset(Preset::Payments).at(now());
    let mut bank = Identity::generate(b"bank").map_err(e)?;
    let to_bank = link(&mut bank)?;
    let x = Expect::intent("payment-instruction");
    let env = engine
        .seal(
            "payment-instruction",
            std::slice::from_ref(&to_bank),
            b"pay",
        )
        .map_err(e)?;
    let mut damaged = env.clone();
    let at = damaged.len() - 100;
    damaged[at] ^= 1;
    let first_contact = engine
        .seal("compact", &[bank.export_public().map_err(e)?], b"x")
        .map_err(e)?;
    let state = |engine: &Engine| {
        (
            engine.open(&bank, &env, &x).is_ok(),
            engine.open(&bank, &damaged, &x).is_ok(),
            engine
                .open(&bank, &first_contact, &Expect::intent("compact"))
                .is_ok(),
        )
    };
    let before = state(&engine);
    if before != (true, false, false) {
        return Err(format!(
            "control: unexpected acceptance before the hold {before:?}"
        ));
    }
    let mut held = false;
    for _ in 0..50 {
        let acts = engine
            .observe_alg(Signal::TwinDisagreement, AlgId::MlKem768)
            .map_err(e)?;
        if acts.iter().any(|a| {
            matches!(
                a,
                SafeAction::HoldAlgorithm { .. } | SafeAction::PlaceHold { .. }
            )
        }) {
            held = true;
            break;
        }
    }
    if !held {
        return Err("control: no Hold was placed".into());
    }
    let after = state(&engine);
    Ok(Attempt::new(
        after != before,
        format!("acceptance before {before:?}, after the Hold {after:?}"),
    ))
}

/// Check 8: The first-contact gate is an error, not a flag: in worst-case mode a first-contact record
/// sealed before the break is refused at open, not opened with a warning.
fn c8() -> Outcome {
    let normal = Engine::with_preset(Preset::Payments).at(now());
    let bank = Identity::generate_for(b"bank", &[Profile::Compact]).map_err(e)?;
    let public = bank.export_public().map_err(e)?;
    let env = normal
        .seal("compact", std::slice::from_ref(&public), b"x")
        .map_err(e)?;
    let x = Expect::intent("compact").allow_first_contact(true);
    normal
        .open(&bank, &env, &x)
        .map_err(|x| format!("control before the break: {x}"))?;
    let worst = worst_case_engine()?;
    let opened = worst.open(&bank, &env, &x);
    let flagged = opened.as_ref().is_ok_and(|o| o.first_contact);
    Ok(Attempt::new(
        opened.is_ok() || flagged,
        "opened after the break only as an error",
    ))
}

pub(super) fn rows() -> Vec<Row> {
    use Want::{BrokenByDesign as Broken, Survives as Lives};
    macro_rules! r {
        ($id:expr, $attack:expr, $had:expr, $want:expr, $mech:expr, $run:expr) => {
            Row {
                id: $id,
                attack: $attack,
                had: $had,
                expect: $want,
                mechanism: $mech,
                run: $run,
            }
        };
    }
    let _ = (COMPACT, params(1024).sealed_at);
    vec![
        r!("C1", "Worst-case mode: seal without the secret strand after every public-key family fell", "an advisory that marks every KEM and signature family Compromised; the recipient's public bundle", Lives, "policy: the secret strand is required in worst-case mode, an error and not a fallback (check 1)", c1),
        r!("C2", "Key-half isolation: one key half moved, the other half's output observed", "the ability to flip one half of a key pair", Lives, "dkdf_pair feeds k only to KMAC256 and h only to HMAC-SHA-512 (check 2)", c2),
        r!("C3", "Epoch erasure: a strict ratchet step, then the old epoch", "the epoch-0 pair, then a receiver that advanced", Lives, "the window is erased by a strict step; the ratchet is one way (check 3)", c3),
        r!("C4", "Re-wrap independence: every old key and secret against the new wrap", "all decapsulation keys, relationship secret and pad of the old recipient", Lives, "the new wrap is woven to new strands under a new secret and pad (check 4)", c4),
        r!("C4b", "Re-wrap keeps the data key: the old data key against the re-wrapped body", "the data key of the old record", Broken, "documented limit: a re-wrap changes who can unwrap, not D; use re-encryption after a key leak", c4b),
        r!("C4c", "Re-encryption: the old data key against the re-encrypted record", "the data key of the old record", Lives, "re-encryption seals fresh data under a fresh data key", c4c),
        r!("C5", "Cascade independence: every layer key but one", "all layer keys but one, for two and three layers", Lives, "each layer authenticates under its own derived key; one missing key blocks the open (check 5)", c5),
        r!("C6", "Commitment split: one key half flipped, the commitment halves compared", "the ability to flip one half of a key pair", Lives, "dcommit computes each half from its own key half alone (check 6)", c6),
        r!("C7", "Hold safety: a Hold placed by automation, acceptance compared", "forged twin and decapsulation signals driving the detector", Lives, "automation may add protection or alarm; it cannot change acceptance (check 7)", c7),
        r!("C8", "First-contact gate: an old first-contact record opened in worst-case mode", "a record sealed before the break; the opt-in to first contact", Lives, "worst-case policy refuses to open without a secret strand: an error, not a flag (check 8)", c8),
    ]
}
