// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! `abri selftest`: known-answer and canary checks reachable through the public crates.
//!
//! Every check prints one line. The command exits non-zero when any check fails.

use std::time::Instant;

use abri::{
    endorse, inspect, verify_endorsed, Engine, Expect, Identity, PasswordParams, PasswordStore,
    PeerBundle, Profile, Role, SecretStrand, StreamAcceptor, StreamSession,
};
use abri_canary::hashes::matches as hash_matches;
use abri_canary::kem::{all_strands, answer_digest};
use abri_canary::{Action, Canary, CanaryKind, Claim, ClaimVerifier, HashFn, Scope};
use abri_core::{digest2, AlgId, AlgKind};
use abri_sig::{AuthorityComposite, AuthoritySuite, OperationalAlg, OperationalComposite};
use abri_strands::{available, strand, twin_strand};

use crate::args::Parsed;
use crate::error::{CliError, CliResult};
use crate::util::unhex;

type Check = Result<(), String>;

struct Report {
    passed: usize,
    failed: usize,
}

impl Report {
    fn run(&mut self, name: &str, f: impl FnOnce() -> Check) {
        let t = Instant::now();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
            .unwrap_or_else(|_| Err("panic".to_string()));
        let ms = t.elapsed().as_millis();
        match outcome {
            Ok(()) => {
                self.passed += 1;
                outln!("ok    {name} ({ms} ms)");
            }
            Err(e) => {
                self.failed += 1;
                outln!("FAIL  {name}: {e}");
            }
        }
    }
}

fn ensure(cond: bool, what: &str) -> Check {
    if cond {
        Ok(())
    } else {
        Err(what.to_string())
    }
}

fn e<T: std::fmt::Display>(x: T) -> String {
    x.to_string()
}

fn pattern(len: usize, salt: u16) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u16).wrapping_mul(7).wrapping_add(salt) as u8)
        .collect()
}

fn hash_kat(hash: HashFn, expect: &str) -> Check {
    let want = unhex(expect).ok_or("bad vector")?;
    ensure(
        hash.digest_primary(b"abc") == want[..],
        "primary engine differs from the published vector",
    )?;
    ensure(
        hash.digest_second(b"abc") == want[..],
        "second engine differs from the published vector",
    )
}

fn kem_check(alg: AlgId) -> Check {
    let s = strand(alg).map_err(e)?;
    let seed = pattern(s.keygen_seed_len(), alg.code());
    let coins = pattern(s.encaps_coins_len(), alg.code() ^ 0x55);
    let (ek, dk) = s.keygen_derand(&seed).map_err(e)?;
    let (ek2, dk2) = s.keygen_derand(&seed).map_err(e)?;
    ensure(
        ek == ek2 && dk[..] == dk2[..],
        "key generation is not deterministic",
    )?;
    ensure(ek.len() == s.ek_len(), "encapsulation key length")?;
    ensure(dk.len() == s.dk_len(), "decapsulation key length")?;
    let (ct, ss) = s.encaps_derand(&ek, &coins).map_err(e)?;
    let (ct2, ss2) = s.encaps_derand(&ek, &coins).map_err(e)?;
    ensure(
        ct == ct2 && ss[..] == ss2[..],
        "encapsulation is not deterministic",
    )?;
    ensure(ct.len() == s.ct_len(), "ciphertext length")?;
    ensure(ss.len() == s.ss_len(), "shared secret length")?;
    let back = s.decaps(&dk, &ct).map_err(e)?;
    ensure(
        back[..] == ss[..],
        "decapsulation does not recover the shared secret",
    )?;
    let mut bad = ct.clone();
    bad[0] ^= 1;
    let rejected = match s.decaps(&dk, &bad) {
        Ok(other) => other[..] != ss[..],
        Err(_) => true,
    };
    ensure(
        rejected,
        "a tampered ciphertext gives the same shared secret",
    )?;
    // Fresh randomness still round-trips.
    let (ek3, dk3) = s.keygen().map_err(e)?;
    let (ct3, ss3) = s.encaps(&ek3).map_err(e)?;
    ensure(
        s.decaps(&dk3, &ct3).map_err(e)?[..] == ss3[..],
        "round trip with fresh randomness",
    )
}

fn twin_check(alg: AlgId) -> Check {
    let s = twin_strand(alg).map_err(e)?;
    let (ek, dk) = s.keygen().map_err(e)?;
    let (ct, ss) = s.encaps(&ek).map_err(e)?;
    ensure(
        s.decaps(&dk, &ct).map_err(e)?[..] == ss[..],
        "twin engines round trip",
    )
}

fn wrong_claim_rejected(v: &ClaimVerifier, c: &Canary, proof: &[u8]) -> Check {
    c.validate().map_err(e)?;
    ensure(
        v.verify(
            c,
            &Claim {
                canary_id: c.id(),
                proof: proof.to_vec(),
            },
        )
        .is_err(),
        "a wrong answer was accepted",
    )?;
    let again = Canary::decode(&c.encode()).map_err(e)?;
    ensure(
        again.encode() == c.encode(),
        "canary encoding does not round trip",
    )
}

fn keyless_canaries() -> Check {
    let v = ClaimVerifier::standard();
    let label = "abri-selftest";
    for c in [
        Canary::keyless_p384(label).map_err(e)?,
        Canary::keyless_p256(label).map_err(e)?,
        Canary::keyless_ed25519(label).map_err(e)?,
    ] {
        wrong_claim_rejected(&v, &c, &[1u8; 32])?;
        wrong_claim_rejected(&v, &c, &[])?;
    }
    for alg in [
        AlgId::SlhDsaSha2_128s,
        AlgId::SlhDsaSha2_256s,
        AlgId::SlhDsaShake128s,
        AlgId::SlhDsaShake256s,
    ] {
        let c = Canary::keyless_slh_dsa(alg, label).map_err(e)?;
        ensure(
            c.public.len() == alg.public_key_len().unwrap_or(0),
            "SLH-DSA key length",
        )?;
        wrong_claim_rejected(&v, &c, &[0u8; 16])?;
    }
    Ok(())
}

fn hash_canaries() -> Check {
    let v = ClaimVerifier::standard();
    for hash in HashFn::ALL {
        let c = Canary::hash_target(hash, 16, "abri-selftest").map_err(e)?;
        c.validate().map_err(e)?;
        ensure(
            matches!(c.kind, CanaryKind::HashTarget(h, 16) if h == hash),
            "kind",
        )?;
        // A 16-bit target has a preimage among the first few hundred thousand counters.
        let mut found = None;
        for i in 0u32..2_000_000 {
            let candidate = i.to_be_bytes();
            if hash_matches(hash, 16, &c.public, &candidate, false) {
                found = Some(candidate);
                break;
            }
        }
        let preimage = found.ok_or("no preimage found for a 16-bit target")?;
        let verdict = v.verify(&c, &Claim::preimage(&c, &preimage)).map_err(e)?;
        // A 16-bit target is below the deployed width: the claim is a calibration result
        // whose ceiling is a Watch alarm, never an advisory about the hash family.
        ensure(verdict.scope == Scope::Calibration, "hash claim scope")?;
        ensure(
            verdict.engines.len() == 2 && verdict.dissent.is_empty(),
            "two engines confirm",
        )?;
        ensure(
            verdict.ceiling == Action::Watch,
            "a reduced-width claim raises only a Watch alarm",
        )?;
        let mut wrong = preimage;
        wrong[0] ^= 0xff;
        wrong[3] ^= 0xff;
        if !hash_matches(hash, 16, &c.public, &wrong, false) {
            ensure(
                v.verify(&c, &Claim::preimage(&c, &wrong)).is_err(),
                "a wrong preimage was accepted",
            )?;
        }
    }
    Ok(())
}

fn kem_canaries() -> Check {
    let v = ClaimVerifier::standard();
    let canaries = all_strands().map_err(e)?;
    ensure(!canaries.is_empty(), "no destroyed-randomness canary")?;
    for c in &canaries {
        ensure(
            c.answer.is_some() && c.implementation.is_some(),
            "KEM canary fields",
        )?;
        wrong_claim_rejected(&v, c, &[0u8; 32])?;
    }
    // A canary whose answer is kept in the test: the positive path of the claim verifier.
    let s = strand(AlgId::MlKem768).map_err(e)?;
    let (ek, _dk) = s
        .keygen_derand(&pattern(s.keygen_seed_len(), 9))
        .map_err(e)?;
    let (ct, ss) = s
        .encaps_derand(&ek, &pattern(s.encaps_coins_len(), 10))
        .map_err(e)?;
    let canary = Canary {
        kind: CanaryKind::KemDestroyed(AlgId::MlKem768),
        label: "abri-selftest-known-answer".to_string(),
        implementation: Some(s.implementation()),
        public: ek.clone(),
        aux: ct.clone(),
        answer: Some(answer_digest(AlgId::MlKem768, &ek, &ct, &ss)),
    };
    canary.validate().map_err(e)?;
    let verdict = v
        .verify(&canary, &Claim::shared_secret(&canary, &ss))
        .map_err(e)?;
    ensure(verdict.scope == Scope::Implementation, "KEM claim scope")?;
    ensure(
        verdict.ceiling == Action::Hold,
        "one implementation may only trigger a Hold",
    )
}

/// Destroyed-randomness ML-DSA and cipher canaries, and the validation-scope keyless ML-DSA
/// canary (Table 8): each keeps only public data and a commitment, and rejects a wrong claim.
fn signature_and_cipher_canaries() -> Check {
    let v = ClaimVerifier::standard();
    let mut canaries = Vec::new();
    for alg in [AlgId::MlDsa65, AlgId::MlDsa87] {
        canaries.push(Canary::destroyed_ml_dsa(alg).map_err(e)?);
    }
    for alg in [AlgId::Aes256Gcm, AlgId::ChaCha20Poly1305] {
        canaries.push(Canary::destroyed_cipher(alg).map_err(e)?);
    }
    for c in &canaries {
        ensure(
            c.answer.is_some() && c.implementation.is_some(),
            "destroyed-randomness canary fields",
        )?;
        let again = Canary::decode(&c.encode()).map_err(e)?;
        ensure(&again == c, "canary encoding does not round trip")?;
        wrong_claim_rejected(&v, c, &[0u8; 32])?;
    }
    let keyless = Canary::keyless_ml_dsa(AlgId::MlDsa65, "abri-selftest").map_err(e)?;
    keyless.validate().map_err(e)?;
    wrong_claim_rejected(
        &v,
        &keyless,
        &Claim::signature(&keyless, b"m", &[0u8; 3309]).proof,
    )
}

fn operational_signatures() -> Check {
    let msg = pattern(300, 3);
    for alg in OperationalAlg::ALL {
        let c = OperationalComposite::new(alg);
        let (vk, sk) = c.keygen().map_err(e)?;
        ensure(
            c.public_key(&sk).map_err(e)? == vk,
            "public key from the signing key",
        )?;
        let sig = c.sign(&sk, &msg, b"ctx").map_err(e)?;
        ensure(
            sig.len() <= alg.max_signature_len(),
            "signature length bound",
        )?;
        c.verify(&vk, &msg, &sig, b"ctx").map_err(e)?;
        ensure(
            c.verify(&vk, &pattern(300, 4), &sig, b"ctx").is_err(),
            "wrong message",
        )?;
        ensure(
            c.verify(&vk, &msg, &sig, b"other").is_err(),
            "wrong context",
        )?;
        let mut bad = sig.clone();
        let mid = bad.len() / 2;
        bad[mid] ^= 1;
        ensure(
            c.verify(&vk, &msg, &bad, b"ctx").is_err(),
            "flipped signature byte",
        )?;
        ensure(
            c.verify(&vk, &msg, &sig[..sig.len() - 1], b"ctx").is_err(),
            "truncated signature",
        )?;
        let rfc = c.rfc10073_sign(&sk, &msg, b"ctx").map_err(e)?;
        c.rfc10073_verify(&vk, &msg, &rfc, b"ctx").map_err(e)?;
    }
    Ok(())
}

fn authority_signatures() -> Check {
    let msg = pattern(300, 5);
    for suite in AuthoritySuite::ALL {
        let c = AuthorityComposite::new(suite);
        let (pk, sk) = c.keygen().map_err(e)?;
        ensure(
            pk.len() == suite.public_key_len(),
            "authority public key length",
        )?;
        let sig = c.sign(&sk, &msg, b"ctx").map_err(e)?;
        ensure(
            sig.len() <= suite.max_signature_len(),
            "authority signature bound",
        )?;
        c.verify(&pk, &msg, &sig, b"ctx").map_err(e)?;
        ensure(
            c.verify(&pk, &pattern(300, 6), &sig, b"ctx").is_err(),
            "wrong message",
        )?;
        let mut bad = sig.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        ensure(
            c.verify(&pk, &msg, &bad, b"ctx").is_err(),
            "flipped signature byte",
        )?;
    }
    Ok(())
}

fn flip_rejected(
    engine: &Engine,
    id: &Identity,
    env: &[u8],
    plain: &[u8],
    expect: &Expect,
) -> Check {
    let n = env.len();
    for pos in [0, 1, 5, n / 4, n / 2, n - n / 4, n - 40, n - 1] {
        let mut bad = env.to_vec();
        bad[pos] ^= 1;
        if let Ok(p) = engine.open(id, &bad, expect) {
            return Err(format!(
                "a flipped byte at {pos} opened ({} bytes)",
                p.plaintext.len()
            ));
        }
    }
    ensure(
        engine.open(id, &env[..n - 1], expect).is_err(),
        "truncated envelope",
    )?;
    ensure(
        engine
            .open(id, &[env, &[0u8][..]].concat(), expect)
            .is_err(),
        "extended envelope",
    )?;
    ensure(
        engine.open(id, env, expect).map_err(e)?.plaintext[..] == plain[..],
        "untouched envelope",
    )
}

fn facade_profile(profile: Profile) -> Check {
    let engine = Engine::new();
    let name = profile.name();
    let mut bank = Identity::generate_for(b"selftest-bank", &[profile]).map_err(e)?;
    let secret = SecretStrand::generate().map_err(e)?;
    bank.install_secret("selftest-payer", secret.clone())
        .map_err(e)?;
    let peer = bank.export_public().map_err(e)?.with_secret(secret);
    let plain = pattern(1024, 11);
    let expect = Expect::intent(name);
    let env = engine
        .seal(name, std::slice::from_ref(&peer), &plain)
        .map_err(e)?;
    let info = inspect(&env).map_err(e)?;
    ensure(info.intent == name, "intent in the header")?;
    ensure(
        info.record.wraps[0].algs.contains(&AlgId::SecretStrand),
        "the secret strand is woven",
    )?;
    flip_rejected(&engine, &bank, &env, &plain, &expect)?;
    let stranger = Identity::generate_for(b"selftest-bank", &[profile]).map_err(e)?;
    ensure(
        engine.open(&stranger, &env, &expect).is_err(),
        "another identity opened the record",
    )?;
    ensure(
        engine
            .open(&bank, &env, &Expect::intent("payment-notice"))
            .is_err(),
        "an unexpected intent opened",
    )?;
    let aad_env = engine
        .seal_with(name, std::slice::from_ref(&peer), &plain, b"row-1")
        .map_err(e)?;
    ensure(
        engine
            .open_with(&bank, &aad_env, b"row-2", &expect)
            .is_err(),
        "wrong associated data",
    )?;
    ensure(
        engine
            .open_with(&bank, &aad_env, b"row-1", &expect)
            .map_err(e)?
            .plaintext[..]
            == plain[..],
        "associated data round trip",
    )?;
    if profile != Profile::Compact {
        let no_secret = bank.export_public().map_err(e)?;
        ensure(
            engine
                .seal(name, std::slice::from_ref(&no_secret), &plain)
                .is_err(),
            "the secret strand is mandatory",
        )?;
    }
    Ok(())
}

fn rewrap_check() -> Check {
    let engine = Engine::new();
    let switch = Identity::generate_for(b"selftest-switch", &[Profile::Compact]).map_err(e)?;
    let bank = Identity::generate_for(b"selftest-bank", &[Profile::Compact]).map_err(e)?;
    let plain = pattern(700, 12);
    let expect = Expect::intent("payment-notice").allow_first_contact(true);
    let sealed = engine
        .seal(
            "payment-notice",
            &[switch.export_public().map_err(e)?],
            &plain,
        )
        .map_err(e)?;
    ensure(
        engine.open(&bank, &sealed, &expect).is_err(),
        "the bank must not open the first hop",
    )?;
    let hop = engine
        .rewrap(
            &switch,
            &sealed,
            &expect,
            &[bank.export_public().map_err(e)?],
        )
        .map_err(e)?;
    ensure(
        engine.open(&bank, &hop, &expect).map_err(e)?.plaintext[..] == plain[..],
        "bank opens the second hop",
    )?;
    ensure(
        engine.open(&switch, &hop, &expect).is_err(),
        "the switch cannot open the second hop",
    )?;
    ensure(
        engine
            .open(&bank, &hop, &Expect::intent("payment-notice"))
            .is_err(),
        "first contact is refused unless allowed",
    )?;
    let a = inspect(&sealed).map_err(e)?;
    let b = inspect(&hop).map_err(e)?;
    ensure(
        a.record.record_id == b.record.record_id,
        "the record identifier is kept",
    )
}

fn endorse_check() -> Check {
    let switch = Identity::generate_for(b"selftest-switch", &[Profile::Compact]).map_err(e)?;
    let signer = switch.export_public().map_err(e)?;
    let payload = pattern(200, 13);
    let endorsed = endorse(&switch, &payload).map_err(e)?;
    ensure(
        verify_endorsed(&signer, &endorsed).map_err(e)? == &payload[..],
        "endorsement round trip",
    )?;
    let mut bad = endorsed.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    ensure(
        verify_endorsed(&signer, &bad).is_err(),
        "tampered endorsement",
    )
}

fn stream_check() -> Check {
    let engine = Engine::new();
    let bob = Identity::generate_for(b"selftest-api", &[Profile::Compact]).map_err(e)?;
    let (mut client, hs) =
        StreamSession::initiate(&engine, "api-window", &bob.export_public().map_err(e)?, 7)
            .map_err(e)?;
    let acceptor = StreamAcceptor::new();
    let expect = Expect::intent("api-window").allow_first_contact(true);
    let mut server = StreamSession::accept(&engine, &acceptor, &bob, &hs, &expect).map_err(e)?;
    ensure(
        StreamSession::accept(&engine, &acceptor, &bob, &hs, &expect).is_err(),
        "a replayed handshake was accepted",
    )?;
    ensure(
        client.role() == Role::Initiator && server.role() == Role::Acceptor,
        "roles",
    )?;
    let m = client.seal(b"hello", b"aad").map_err(e)?;
    ensure(
        server.open(&m, b"aad").map_err(e)?[..] == b"hello"[..],
        "stream round trip",
    )?;
    ensure(
        server.open(&m, b"aad").is_err(),
        "a replayed message was accepted",
    )?;
    let m2 = client.seal(b"second", b"aad").map_err(e)?;
    ensure(server.open(&m2, b"other").is_err(), "wrong associated data")?;
    let reply = server.seal(b"pong", b"aad").map_err(e)?;
    ensure(
        client.open(&reply, b"aad").map_err(e)?[..] == b"pong"[..],
        "reverse direction",
    )
}

fn password_check() -> Check {
    let engine = Engine::new();
    let mut vault = Identity::generate_for(b"selftest-vault", &[Profile::Maximum]).map_err(e)?;
    let secret = SecretStrand::generate().map_err(e)?;
    vault
        .install_secret("selftest-vault", secret.clone())
        .map_err(e)?;
    let protector = vault.export_public().map_err(e)?.with_secret(secret);
    let params = PasswordParams::rfc9106_second();
    let (store, sealed) = PasswordStore::create(&engine, &protector, params).map_err(e)?;
    let hash = store.hash(b"correct horse").map_err(e)?;
    ensure(hash.starts_with("$argon2id$v=19$"), "encoded hash prefix")?;
    ensure(
        store.verify(b"correct horse", &hash).map_err(e)?.matches,
        "right password",
    )?;
    ensure(
        !store.verify(b"wrong horse", &hash).map_err(e)?.matches,
        "wrong password",
    )?;
    let again = PasswordStore::load(&engine, &vault, &[&sealed], params).map_err(e)?;
    ensure(
        again.verify(b"correct horse", &hash).map_err(e)?.matches,
        "reloaded store",
    )?;
    let thief = Identity::generate_for(b"selftest-thief", &[Profile::Maximum]).map_err(e)?;
    ensure(
        PasswordStore::load(&engine, &thief, &[&sealed], params).is_err(),
        "a stranger loaded the pepper",
    )
}

fn serialization_check() -> Check {
    let id = Identity::generate_for(b"selftest-id", &[Profile::Compact]).map_err(e)?;
    let bytes = id.to_secret_bytes();
    let back = Identity::from_secret_bytes(&bytes).map_err(e)?;
    ensure(
        back.id() == id.id() && back.algs() == id.algs(),
        "identity round trip",
    )?;
    ensure(
        Identity::from_secret_bytes(&bytes[..bytes.len() - 1]).is_err(),
        "truncated identity",
    )?;
    ensure(
        id.to_protected_bytes(b"pass phrase", &PasswordParams::light())
            .is_err(),
        "weak identity file parameters are refused",
    )?;
    let params = PasswordParams::rfc9106_second();
    let protected = id.to_protected_bytes(b"pass phrase", &params).map_err(e)?;
    ensure(
        Identity::from_protected_bytes(&protected, b"pass phrase").is_ok(),
        "protected file",
    )?;
    ensure(
        Identity::from_protected_bytes(&protected, b"wrong").is_err(),
        "wrong pass phrase",
    )?;
    let bundle = id.export_public().map_err(e)?;
    let bb = bundle.to_bytes();
    ensure(
        PeerBundle::from_bytes(&bb).map_err(e)?.fingerprint() == bundle.fingerprint(),
        "bundle",
    )?;
    let mut bad = bb.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    ensure(PeerBundle::from_bytes(&bad).is_err(), "tampered bundle")?;
    ensure(
        PeerBundle::from_bytes(&bb[..bb.len() - 1]).is_err(),
        "truncated bundle",
    )?;
    let sig = id.sign(b"message", b"").map_err(e)?;
    ensure(
        bundle.verify(b"message", &sig, b"").is_ok(),
        "bundle verifies the signature",
    )?;
    ensure(
        bundle.verify(b"messagE", &sig, b"").is_err(),
        "bundle rejects another message",
    )
}

fn secret_check() -> Check {
    let s = SecretStrand::generate().map_err(e)?;
    let kcv = s.check_value();
    let (a, b) = s.split().map_err(e)?;
    ensure(
        a.to_bytes()[24..] != s.to_bytes()[..],
        "a component equals the secret",
    )?;
    ensure(
        SecretStrand::join(&a, &b, &kcv).map_err(e)?.to_bytes()[..] == s.to_bytes()[..],
        "split and join",
    )?;
    let (a2, _) = s.split().map_err(e)?;
    ensure(
        SecretStrand::join(&a2, &b, &kcv).is_err(),
        "mismatched components fail the check value",
    )
}

fn policy_check() -> Check {
    let engine = Engine::new();
    let policy = engine.policy();
    for profile in Profile::ALL {
        let spec = policy.profile(profile);
        let woven = policy.woven_strands(profile, true);
        let (fam, grp) = policy.counted(&woven);
        ensure(
            fam.len() >= spec.floor.families && grp.len() >= spec.floor.groups,
            &format!("the {} profile meets its floor", profile.name()),
        )?;
        ensure(
            spec.require_secret == (profile != Profile::Compact),
            "secret strand rule",
        )?;
    }
    ensure(
        engine.plan("default", false).is_err(),
        "default without a secret is refused",
    )?;
    ensure(
        engine.plan("default", true).is_ok(),
        "default with a secret is planned",
    )?;
    ensure(
        engine.plan("compact", false).is_ok(),
        "compact at first contact is planned",
    )?;
    ensure(
        engine.plan("no-such-intent", true).is_err(),
        "unknown intent",
    )
}

fn dual_digest_check() -> Check {
    let a = digest2("ABRI-TEST-SELFTEST-v1", &[b"x"]);
    ensure(
        a == digest2("ABRI-TEST-SELFTEST-v1", &[b"x"]),
        "digest2 is deterministic",
    )?;
    ensure(
        a != digest2("ABRI-TEST-SELFTEST-v2", &[b"x"]),
        "digest2 separates labels",
    )?;
    ensure(
        a != digest2("ABRI-TEST-SELFTEST-v1", &[b"y"]),
        "digest2 separates inputs",
    )?;
    ensure(a[..32] != a[32..], "the two halves differ")
}

/// `abri selftest`.
pub fn run(p: Parsed) -> CliResult {
    p.done()?;
    let mut r = Report {
        passed: 0,
        failed: 0,
    };
    r.run("SHA-256 known answer, both engines", || {
        hash_kat(
            HashFn::Sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
    });
    r.run("SHA-512 known answer, both engines", || {
        hash_kat(
            HashFn::Sha512,
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        )
    });
    r.run("SHA3-256 known answer, both engines", || {
        hash_kat(
            HashFn::Sha3_256,
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
        )
    });
    r.run("SHA3-512 known answer, both engines", || {
        hash_kat(
            HashFn::Sha3_512,
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
        )
    });
    r.run("dual digest separation", dual_digest_check);
    for alg in available() {
        if alg.kind() == AlgKind::Kem {
            r.run(
                &format!(
                    "KEM strand {}: deterministic vectors, round trip, tamper",
                    alg.name()
                ),
                || kem_check(alg),
            );
        }
    }
    for alg in [AlgId::MlKem768, AlgId::MlKem1024] {
        r.run(
            &format!("ML-KEM twin engines agree ({})", alg.name()),
            || twin_check(alg),
        );
    }
    r.run(
        "keyless curve and SLH-DSA canaries reject wrong claims",
        keyless_canaries,
    );
    r.run(
        "hash target canaries: preimage claim and rejection",
        hash_canaries,
    );
    r.run(
        "destroyed-randomness KEM canaries and known-answer claim",
        kem_canaries,
    );
    r.run(
        "destroyed ML-DSA, AES and ChaCha20 canaries; validation-scope ML-DSA canary",
        signature_and_cipher_canaries,
    );
    r.run(
        "operational composite signatures (ML-DSA with P-384)",
        operational_signatures,
    );
    r.run(
        "authority composite signatures (all four suites)",
        authority_signatures,
    );
    r.run("secret strand split and join", secret_check);
    r.run(
        "identity, bundle and key file serialization",
        serialization_check,
    );
    r.run("policy floors, profiles and intents", policy_check);
    for profile in Profile::ALL {
        r.run(
            &format!(
                "seal and open, {} profile, tamper rejection",
                profile.name()
            ),
            || facade_profile(profile),
        );
    }
    r.run("payment switch re-wrap", rewrap_check);
    r.run("endorsement by a relay", endorse_check);
    r.run("stream session, replay rejection", stream_check);
    r.run(
        "password store (Argon2id with sealed pepper)",
        password_check,
    );
    outln!();
    outln!("selftest: {} passed, {} failed", r.passed, r.failed);
    if r.failed > 0 {
        return Err(CliError::Crypto(format!(
            "{} self-test check(s) failed",
            r.failed
        )));
    }
    Ok(())
}
