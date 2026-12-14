// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Unverified signals only raise an alarm; a verified canary claim tightens the policy. The
//! example shows both: a bare signal for ML-KEM-768 changes nothing but the alarm, while a
//! verdict of a canary claim that two independent engines confirmed (here a demonstration
//! verdict, since no deployed canary has fallen; in production it comes from
//! `abri_canary::ClaimVerifier::verify`) places a Hold on the affected implementation and
//! enables the standby strands of its family (FrodoKEM-976 in the Compact profile), and the next
//! seal weaves them with no round trip, because recipients already hold the standby keys. The example also raises a profile through an
//! advisory signed by authority-composite issuers (with an SLH-DSA component), shows that the
//! safety rule refuses unsafe automatic actions, and shows worst-case authenticity mode: once
//! ML-DSA is marked Compromised, operational signatures are refused and authority-composite
//! signatures carry on.
//!
//! Run with `cargo run --release --example realtime_switch -p abri`.

use abri_canary::{Action as Ceiling, Canary, Evidence, Rung, Scope, Verdict};

use abri::{
    inspect, AlgId, AlgState, AuthorityKey, AuthorityPublic, Delta, Engine, Expect, Identity,
    Preset, Profile, SafeAction, SecretStrand, Signal,
};

fn algs(engine: &Engine, intent: &str, secret: bool) -> String {
    match engine.plan(intent, secret) {
        Ok(a) => a.iter().map(|x| x.name()).collect::<Vec<_>>().join(", "),
        Err(e) => format!("refused: {e}"),
    }
}

fn main() -> abri::Result<()> {
    println!("== realtime_switch ==");
    let engine = Engine::with_preset(Preset::Payments);
    let mut bank = Identity::generate(b"beneficiary-bank")?;
    let secret = SecretStrand::generate()?;
    bank.install_secret("payment-switch", secret.clone())?;
    let expect = Expect::intent("payment-notice");
    let with_secret = bank.export_public()?.with_secret(secret);

    println!("1. Normal operation, intent payment-notice (Compact):");
    println!("   weave: {}", algs(&engine, "payment-notice", true));
    let before = engine.seal(
        "payment-notice",
        std::slice::from_ref(&with_secret),
        b"111111",
    )?;
    println!("   envelope: {} bytes", before.len());

    println!("2. An unverified signal arrives for ML-KEM-768 (a bare alarm from monitoring).");
    let actions = engine.observe_alg(Signal::CanaryTriggered, AlgId::MlKem768)?;
    for a in &actions {
        println!("   action: {a:?}");
    }
    println!("   weave: {}", algs(&engine, "payment-notice", true));
    println!("   an unverified signal only raises an alarm; nothing in the policy changed.");

    println!("3. A verified claim: two independent engines confirm that an ML-DSA implementation");
    println!("   lost its randomness (a destroyed-randomness canary of ML-DSA-65).");
    let weave_before = algs(&engine, "payment-notice", true);
    let canary = Canary::destroyed_ml_dsa(AlgId::MlDsa65)?;
    // Demonstration verdict: in production `ClaimVerifier::verify` returns it for a real claim.
    let verdict = Verdict {
        canary_id: canary.id(),
        subject: canary.subject(),
        scope: Scope::Implementation,
        rung: Rung::Deployed,
        independent_engines: 2,
        engines: vec!["engine-a".into(), "engine-b".into()],
        dissent: Vec::new(),
        implementation: canary
            .implementation
            .as_ref()
            .map(|i| i.implementation.clone()),
        evidence: Evidence::DestroyedRandomness,
        ceiling: Ceiling::Hold,
    };
    let actions = engine.observe_canary_claim(&canary, &verdict)?;
    for a in &actions {
        match a {
            SafeAction::EnableStandby { family } => {
                println!("   action: enable standby strands of the {family:?} family")
            }
            SafeAction::HoldAlgorithm { alg } => println!("   action: hold {alg}"),
            other => println!("   action: {other:?}"),
        }
    }
    let weave_after = algs(&engine, "payment-notice", true);
    println!("   weave before: {weave_before}");
    println!("   weave after:  {weave_after}");
    let after = engine.seal(
        "payment-notice",
        std::slice::from_ref(&with_secret),
        b"222222",
    )?;
    println!(
        "   the next seal: {} bytes (was {}), wrap {:?}",
        after.len(),
        before.len(),
        inspect(&after)?.record.wraps[0]
            .algs
            .iter()
            .map(|a| a.name())
            .collect::<Vec<_>>()
    );
    println!(
        "   the recipient opens it with the keys it already holds: {}",
        String::from_utf8_lossy(&engine.open(&bank, &after, &expect)?.plaintext)
    );
    println!(
        "   envelopes sealed before the claim still open: {}",
        String::from_utf8_lossy(&engine.open(&bank, &before, &expect)?.plaintext)
    );

    println!("4. Raise the profile of payment-notice from Compact to Default with a 2-of-3 signed advisory.");
    let members: Vec<AuthorityKey> = (0..3)
        .map(|_| AuthorityKey::generate_for(Profile::Compact))
        .collect::<abri::Result<_>>()?;
    let issuers: Vec<AuthorityPublic> = members.iter().map(AuthorityKey::public).collect();
    let mut raise = engine.build_advisory(
        vec![Delta::RaiseProfile {
            intent: "payment-notice".into(),
            to: Profile::Default,
        }],
        90 * 86_400,
    )?;
    engine.sign_advisory(&mut raise, &[(0, &members[0]), (2, &members[2])])?;
    engine.apply_authority_advisory(&raise, &issuers, 2)?;
    println!(
        "   applied; weave now: {}",
        algs(&engine, "payment-notice", true)
    );
    let raised = engine.seal(
        "payment-notice",
        std::slice::from_ref(&with_secret),
        b"333333",
    )?;
    println!(
        "   next envelope: {} bytes (Default profile); the standby strand keeps the floor met",
        raised.len()
    );
    println!(
        "   opened by the recipient: {}",
        String::from_utf8_lossy(&engine.open(&bank, &raised, &expect)?.plaintext)
    );
    println!(
        "   lowering the profile again: {}",
        match engine.build_advisory(
            vec![Delta::RaiseProfile {
                intent: "payment-notice".into(),
                to: Profile::Compact
            }],
            1
        ) {
            Ok(_) => "accepted".to_string(),
            Err(e) => format!("refused ({e})"),
        }
    );

    println!("5. A bare signal for P-384 again only raises an alarm; sealing continues.");
    let actions = engine.observe_alg(Signal::CanaryTriggered, AlgId::P384Ecdh)?;
    println!("   actions: {actions:?}");
    println!(
        "   sealing now: {}",
        match engine.seal("payment-notice", std::slice::from_ref(&with_secret), b"x") {
            Ok(env) => format!("accepted ({} bytes)", env.len()),
            Err(e) => format!("refused ({e})"),
        }
    );
    println!(
        "   a signed advisory, not a bare signal, is how an operator changes the policy further."
    );

    println!("6. The safety rule: automation can only add protection.");
    println!("   the detector's action type has no Compromised, no release of a Hold and no removal of a strand.");
    let mut registry = engine.policy().registry().clone();
    let ml = registry
        .iter()
        .map(|(i, _)| i.clone())
        .find(|i| i.alg == AlgId::MlKem768)
        .expect("registered");
    registry.advance(&ml, AlgState::Compromised)?;
    let back = registry.advance(&ml, AlgState::Active);
    println!(
        "   moving a Compromised ML-KEM-768 back to Active: {}",
        back.map(|_| "accepted".to_string())
            .unwrap_or_else(|e| format!("refused ({e})"))
    );

    println!("7. A forged advisory that marks ML-KEM-768 Compromised, signed by one outsider, is refused.");
    let mut forged = engine.build_advisory(
        vec![Delta::SetState {
            id: ml.clone(),
            to: AlgState::Compromised,
        }],
        90 * 86_400,
    )?;
    let outsider = AuthorityKey::generate_for(Profile::Compact)?;
    engine.sign_advisory(&mut forged, &[(0, &outsider)])?;
    println!(
        "   result: {}",
        engine
            .apply_authority_advisory(&forged, &issuers, 2)
            .map(|_| "applied".to_string())
            .unwrap_or_else(|e| format!("refused ({e})"))
    );
    println!("   the same advisory with two valid officer signatures would be the only way to mark it Compromised.");

    println!("8. Worst case: a 2-of-3 advisory marks ML-DSA-65 Compromised.");
    let sender = Identity::generate_for(b"payer-app", &[Profile::Compact])?;
    let signer = AuthorityKey::generate_for(Profile::Compact)?;
    let mut broken = engine.build_advisory(
        vec![Delta::SetAlgState {
            alg: AlgId::MlDsa65,
            to: AlgState::Compromised,
        }],
        90 * 86_400,
    )?;
    engine.sign_advisory(&mut broken, &[(1, &members[1]), (2, &members[2])])?;
    engine.apply_authority_advisory(&broken, &issuers, 2)?;
    println!("   authenticity mode: {:?}", engine.auth_mode());
    println!(
        "   operational signature: {}",
        match engine.seal_signed(
            "payment-notice",
            &sender,
            std::slice::from_ref(&with_secret),
            b"4"
        ) {
            Ok(_) => "accepted".to_string(),
            Err(e) => format!("refused ({e})"),
        }
    );
    let signed = engine.seal_authority_signed(
        "payment-notice",
        &signer,
        std::slice::from_ref(&with_secret),
        b"444444",
    )?;
    let opened = engine.open(
        &bank,
        &signed,
        &Expect::intent("payment-notice").signed_by_authority(&[signer.public()]),
    )?;
    println!(
        "   authority-composite signature (ML-DSA, SLH-DSA and P-384): opened {}, signer kind {:?}",
        String::from_utf8_lossy(&opened.plaintext),
        opened.signer_kind
    );
    println!("done");
    Ok(())
}
