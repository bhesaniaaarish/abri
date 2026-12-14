// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Composite properties: every component must verify, stripping or swapping a component fails,
//! context and label separation hold, the operational layer signs the dual digest,
//! and batch proofs verify and fail on tamper under several signing schemes.

mod common;

use abri_core::{Error, SigComponent};
use abri_sig::ecdsa_p384::decode_ec_private_key;
use abri_sig::{
    dual_prehash, AuthorityComposite, AuthoritySuite, BatchSignature, ComponentScheme, EcdsaP384,
    LmsOneTime, LmsOneTimeKey, MlDsa, MlDsaEngine, OperationalAlg, OperationalComposite,
    SignatureScheme, SignedBatch, SlhDsa, SlhDsaParam,
};
use common::flip;

#[test]
fn operational_every_component_must_verify() {
    for alg in OperationalAlg::ALL {
        let c = OperationalComposite::new(alg);
        let (pk, sk) = c.keygen().unwrap();
        let (pk2, sk2) = c.keygen().unwrap();
        assert_eq!(
            (pk.len(), sk.len()),
            (alg.public_key_len(), alg.secret_key_len())
        );
        let msg = b"payment instruction";
        let sig = c.sign(&sk, msg, b"ctx").unwrap();
        assert!(sig.len() <= alg.max_signature_len());
        c.verify(&pk, msg, &sig, b"ctx").unwrap();
        let ml_len = alg.ml_dsa().signature_len();
        assert!(c.verify(&pk, msg, &flip(&sig, 10), b"ctx").is_err());
        assert!(c
            .verify(&pk, msg, &flip(&sig, ml_len + 10), b"ctx")
            .is_err());
        // Stripping a component.
        assert_eq!(
            c.verify(&pk, msg, &sig[..ml_len], b"ctx"),
            Err(Error::VerificationFailed)
        );
        assert_eq!(
            c.verify(&pk, msg, &sig[ml_len..], b"ctx"),
            Err(Error::VerificationFailed)
        );
        // Swapping in a component made under another key.
        let other = c.sign(&sk2, msg, b"ctx").unwrap();
        assert!(c
            .verify(
                &pk,
                msg,
                &[&sig[..ml_len], &other[ml_len..]].concat(),
                b"ctx"
            )
            .is_err());
        assert!(c
            .verify(
                &pk,
                msg,
                &[&other[..ml_len], &sig[ml_len..]].concat(),
                b"ctx"
            )
            .is_err());
        let vk_len = alg.ml_dsa().verifying_key_len();
        assert!(c
            .verify(&[&pk[..vk_len], &pk2[vk_len..]].concat(), msg, &sig, b"ctx")
            .is_err());
        assert!(c
            .verify(&[&pk2[..vk_len], &pk[vk_len..]].concat(), msg, &sig, b"ctx")
            .is_err());
        // Each component valid, but over different messages: neither message verifies.
        let sig_b = c.sign(&sk, b"other instruction", b"ctx").unwrap();
        for mixed in [
            [&sig[..ml_len], &sig_b[ml_len..]].concat(),
            [&sig_b[..ml_len], &sig[ml_len..]].concat(),
        ] {
            assert!(c.verify(&pk, msg, &mixed, b"ctx").is_err());
            assert!(c.verify(&pk, b"other instruction", &mixed, b"ctx").is_err());
        }
        // Each component verifies alone over M' of the dual digest, ML-DSA only under the label
        // as its context.
        let m_prime = alg.operational_message_representative(msg, b"ctx").unwrap();
        assert_eq!(
            m_prime,
            alg.message_representative(&dual_prehash(msg), b"ctx")
                .unwrap()
        );
        let (ml_pk, ec_pk) = c.split_public_key(&pk).unwrap();
        let (ml_sig, ec_sig) = c.split_signature(&sig).unwrap();
        let ml = MlDsa::new(alg.ml_dsa(), MlDsaEngine::Twin);
        ml.verify(ml_pk, &m_prime, ml_sig, alg.label().as_bytes())
            .unwrap();
        assert_eq!(
            ml.verify(ml_pk, &m_prime, ml_sig, b""),
            Err(Error::VerificationFailed)
        );
        EcdsaP384.verify(ec_pk, &m_prime, ec_sig, b"").unwrap();
    }
}

#[test]
fn operational_signs_the_dual_digest_and_separates_contexts_and_labels() {
    let alg = OperationalAlg::MlDsa65EcdsaP384Sha512;
    let c = OperationalComposite::with_engine(alg, MlDsaEngine::Twin);
    let (pk, sk) = c.keygen().unwrap();
    let sig = c.sign(&sk, b"m", b"ctx-a").unwrap();
    assert_eq!(
        c.verify(&pk, b"m", &sig, b"ctx-b"),
        Err(Error::VerificationFailed)
    );
    assert_eq!(
        c.verify(&pk, b"m", &sig, b""),
        Err(Error::VerificationFailed)
    );
    // The operational form is RFC 10073 over the 128-byte dual digest, not over the message.
    c.rfc10073_verify(&pk, &dual_prehash(b"m"), &sig, b"ctx-a")
        .unwrap();
    assert_eq!(
        c.rfc10073_verify(&pk, b"m", &sig, b"ctx-a"),
        Err(Error::VerificationFailed)
    );
    let raw = c.rfc10073_sign(&sk, b"m", b"").unwrap();
    c.rfc10073_verify(&pk, b"m", &raw, b"").unwrap();
    assert_eq!(
        c.verify(&pk, b"m", &raw, b""),
        Err(Error::VerificationFailed)
    );
    // The inherent methods and the SignatureScheme implementation are the same layer.
    let scheme: &dyn SignatureScheme = &c;
    let via_scheme = scheme.sign(&sk, b"m", b"ctx-a").unwrap();
    c.verify(&pk, b"m", &via_scheme, b"ctx-a").unwrap();
    scheme.verify(&pk, b"m", &sig, b"ctx-a").unwrap();
    // A component signature made under another label does not lift into the composite.
    let other_label = OperationalAlg::MlDsa87EcdsaP384Sha512.label();
    let m_prime = alg.operational_message_representative(b"x", b"").unwrap();
    let ml_sig = MlDsa::ML_DSA_65
        .sign(&sk[..32], &m_prime, other_label.as_bytes())
        .unwrap();
    let good = c.sign(&sk, b"x", b"").unwrap();
    let (_, ec_sig) = c.split_signature(&good).unwrap();
    assert_eq!(
        c.verify(&pk, b"x", &[ml_sig.as_slice(), ec_sig].concat(), b""),
        Err(Error::VerificationFailed)
    );
    // Signatures of one algorithm never verify under the other.
    let c87 = OperationalComposite::new(OperationalAlg::MlDsa87EcdsaP384Sha512);
    assert!(c87.verify(&pk, b"x", &good, b"").is_err());
    // Oversized context.
    assert!(matches!(
        c.sign(&sk, b"m", &[0u8; 256]),
        Err(Error::InvalidLength { .. })
    ));
    assert!(matches!(
        c.verify(&pk, b"m", &sig, &[0u8; 256]),
        Err(Error::InvalidLength { .. })
    ));
}

#[test]
fn authority_every_component_must_verify() {
    let suite = AuthoritySuite::MlDsa65P384Sha2_128s;
    let c = AuthorityComposite::new(suite);
    assert_eq!(c.engine(), MlDsaEngine::Twin);
    assert_eq!(c.suite(), suite);
    let (pk, sk) = c.keygen().unwrap();
    let (pk2, sk2) = c.keygen().unwrap();
    assert_eq!(
        (pk.len(), sk.len()),
        (suite.public_key_len(), suite.secret_key_len())
    );
    assert_eq!(c.public_key(&sk).unwrap(), pk);
    let msg = b"key event";
    let sig = c.sign(&sk, msg, b"kel").unwrap();
    assert!(sig.len() <= 11_269);
    c.verify(&pk, msg, &sig, b"kel").unwrap();
    let parts = c.split_signature(&sig).unwrap();
    let (ml, slh) = (parts.ml_dsa.len(), parts.slh_dsa.len());
    // Tampering with any one of the three components fails.
    for i in [5, ml + 5, ml + slh + 5] {
        assert!(
            c.verify(&pk, msg, &flip(&sig, i), b"kel").is_err(),
            "byte {i}"
        );
    }
    // Stripping a component fails.
    assert!(c
        .verify(&pk, msg, &[parts.ml_dsa, parts.ecdsa].concat(), b"kel")
        .is_err());
    assert!(c
        .verify(&pk, msg, &[parts.slh_dsa, parts.ecdsa].concat(), b"kel")
        .is_err());
    assert!(c.verify(&pk, msg, &sig[..ml + slh], b"kel").is_err());
    // Swapping a component signature or key from another authority fails.
    let ec_other = EcdsaP384.sign(&[1u8; 48], b"x", b"").unwrap();
    assert!(c
        .verify(
            &pk,
            msg,
            &[parts.ml_dsa, parts.slh_dsa, &ec_other].concat(),
            b"kel"
        )
        .is_err());
    let keys = c.split_public_key(&pk).unwrap();
    let keys2 = c.split_public_key(&pk2).unwrap();
    for mixed in [
        [keys2.ml_dsa, keys.slh_dsa, keys.ecdsa].concat(),
        [keys.ml_dsa, keys2.slh_dsa, keys.ecdsa].concat(),
        [keys.ml_dsa, keys.slh_dsa, keys2.ecdsa].concat(),
    ] {
        assert!(c.verify(&mixed, msg, &sig, b"kel").is_err());
    }
    // A component that is valid under the right key, but over another message, fails.
    let label = suite.label().as_bytes();
    let other_m_prime = suite
        .message_representative(b"other event", b"kel")
        .unwrap();
    let slh_end = 32 + suite.slh_dsa().signing_key_len();
    let ml_other = MlDsa::ML_DSA_65
        .sign(&sk[..32], &other_m_prime, label)
        .unwrap();
    let scalar = decode_ec_private_key(&sk[slh_end..]).unwrap();
    let ec_other_msg = EcdsaP384.sign(&scalar[..], &other_m_prime, b"").unwrap();
    assert!(c
        .verify(
            &pk,
            msg,
            &[&ml_other, parts.slh_dsa, parts.ecdsa].concat(),
            b"kel"
        )
        .is_err());
    assert!(c
        .verify(
            &pk,
            msg,
            &[parts.ml_dsa, parts.slh_dsa, &ec_other_msg].concat(),
            b"kel"
        )
        .is_err());
    // Context separation, and a signature of one suite never verifies under another suite of
    // equal sizes.
    assert_eq!(
        c.verify(&pk, msg, &sig, b"kem"),
        Err(Error::VerificationFailed)
    );
    let shake = AuthorityComposite::new(AuthoritySuite::MlDsa65P384Shake128s);
    assert!(shake.verify(&pk, msg, &sig, b"kel").is_err());
    // Each component verifies alone over M' with the suite label.
    let m_prime = suite.message_representative(msg, b"kel").unwrap();
    MlDsa::new(suite.ml_dsa(), MlDsaEngine::Twin)
        .verify(keys.ml_dsa, &m_prime, parts.ml_dsa, label)
        .unwrap();
    SlhDsa::new(suite.slh_dsa())
        .verify(keys.slh_dsa, &m_prime, parts.slh_dsa, label)
        .unwrap();
    EcdsaP384
        .verify(keys.ecdsa, &m_prime, parts.ecdsa, b"")
        .unwrap();
    assert!(SlhDsa::new(suite.slh_dsa())
        .verify(keys.slh_dsa, &m_prime, parts.slh_dsa, b"")
        .is_err());
    // The primary engine verifies the same signature; malformed keys are rejected.
    AuthorityComposite::with_engine(suite, MlDsaEngine::Primary)
        .verify(&pk, msg, &sig, b"kel")
        .unwrap();
    assert_eq!(
        c.verify(&pk[1..], msg, &sig, b"kel"),
        Err(Error::InvalidPublicKey)
    );
    assert_eq!(c.sign(&sk2[1..], msg, b""), Err(Error::InvalidSecretKey));
    let scheme: &dyn SignatureScheme = &c;
    assert_eq!(scheme.name(), suite.label());
    scheme.verify(&pk, msg, &sig, b"kel").unwrap();
}

#[test]
fn authority_maximum_suite_round_trip() {
    let suite = AuthoritySuite::MlDsa87P384Sha2_256s;
    let c = AuthorityComposite::new(suite);
    let (pk, sk) = c.keygen().unwrap();
    let sig = c.sign(&sk, b"advisory", b"").unwrap();
    assert!(sig.len() <= suite.max_signature_len());
    c.verify(&pk, b"advisory", &sig, b"").unwrap();
    assert!(c.verify(&pk, b"advisorz", &sig, b"").is_err());
    let parts = c.split_signature(&sig).unwrap();
    assert_eq!((parts.ml_dsa.len(), parts.slh_dsa.len()), (4_627, 29_792));
    assert!(c
        .verify(&pk, b"advisory", &flip(&sig, 4_627 + 20_000), b"")
        .is_err());
}

#[test]
fn authority_shake_suites_from_parts() {
    // Unoptimized SLH-DSA-SHAKE-256s signing takes minutes, so the 256s suite signs once and
    // determinism is checked on the 128s suite.
    for (suite, repeat) in [
        (AuthoritySuite::MlDsa65P384Shake128s, true),
        (AuthoritySuite::MlDsa87P384Shake256s, false),
    ] {
        let c = AuthorityComposite::new(suite);
        let slh = SlhDsa::new(suite.slh_dsa());
        let n = suite.slh_dsa().n();
        let (_, slh_sk) = slh
            .keygen_from_seeds(&vec![1; n], &vec![2; n], &vec![3; n])
            .unwrap();
        let (pk, sk) = c
            .keygen_from_parts(&[4u8; 32], &slh_sk, &[5u8; 48])
            .unwrap();
        let (pk2, _) = c
            .keygen_from_parts(&[4u8; 32], &slh_sk, &[5u8; 48])
            .unwrap();
        assert_eq!(pk, pk2);
        assert_eq!(
            c.keygen_from_parts(&[4u8; 32], &slh_sk[1..], &[5u8; 48])
                .err(),
            Some(Error::InvalidSecretKey)
        );
        let sig = c
            .sign_derand(&sk, b"checkpoint", b"w", &[6u8; 32], None, b"")
            .unwrap();
        c.verify(&pk, b"checkpoint", &sig, b"w").unwrap();
        assert!(c.verify(&pk, b"checkpoint", &sig, b"x").is_err());
        if repeat {
            assert_eq!(
                c.sign_derand(&sk, b"checkpoint", b"w", &[6u8; 32], None, b"")
                    .unwrap(),
                sig
            );
        }
    }
}

#[test]
fn batch_signatures_under_several_schemes() {
    let msgs: Vec<Vec<u8>> = (0..13)
        .map(|i| format!("api request {i}").into_bytes())
        .collect();
    let refs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
    let ecdsa = ComponentScheme(&EcdsaP384);
    let slh = SlhDsa::new(SlhDsaParam::Sha2_128s);
    let slh_scheme = ComponentScheme(&slh);
    let op = OperationalComposite::new(OperationalAlg::MlDsa65EcdsaP384Sha512);
    let schemes: [(&dyn SignatureScheme, &[u8]); 3] =
        [(&ecdsa, b""), (&slh_scheme, b"batch"), (&op, b"batch")];
    for (scheme, ctx) in schemes {
        let (vk, sk) = scheme.keygen().unwrap();
        let batch = SignedBatch::sign(scheme, &sk, &refs, ctx).unwrap();
        assert_eq!(batch.tree().len(), refs.len());
        let statement = abri_sig::batch::root_statement(&batch.tree().root(), 13);
        scheme
            .verify(&vk, &statement, batch.root_signature(), ctx)
            .unwrap();
        for (i, m) in refs.iter().enumerate() {
            let item = batch.item(i).unwrap();
            item.verify(scheme, &vk, m, ctx).unwrap();
            let decoded = BatchSignature::decode(&item.encode()).unwrap();
            assert_eq!(decoded, item);
            assert!(
                item.verify(scheme, &vk, b"forged", ctx).is_err(),
                "{}",
                scheme.name()
            );
        }
        let item = batch.item(4).unwrap();
        let mut bad_root = item.clone();
        bad_root.root_signature[3] ^= 1;
        assert!(bad_root.verify(scheme, &vk, refs[4], ctx).is_err());
        let mut bad_path = item.clone();
        bad_path.proof.path[0][0] ^= 1;
        assert!(bad_path.verify(scheme, &vk, refs[4], ctx).is_err());
        let mut moved = item.clone();
        moved.proof.index = 5;
        assert!(moved.verify(scheme, &vk, refs[4], ctx).is_err());
        let mut resized = item.clone();
        resized.proof.size = 12;
        assert!(resized.verify(scheme, &vk, refs[4], ctx).is_err());
        let mut short = item.clone();
        short.proof.path.pop();
        assert!(short.verify(scheme, &vk, refs[4], ctx).is_err());
        let mut long = item;
        long.proof.path.push([0u8; 64]);
        assert!(long.verify(scheme, &vk, refs[4], ctx).is_err());
        assert!(batch.item(13).is_err());
    }
    assert!(SignedBatch::sign(&ecdsa, &[1u8; 48], &[], b"").is_err());
}

#[test]
fn lms_escape_key_signs_once() {
    // The seed never leaves the key: the component refuses keygen, and the only signing key
    // comes from generate().
    assert_eq!(
        LmsOneTime.keygen().err(),
        Some(Error::Unsupported(abri_core::AlgId::LmsSha256M32H5))
    );
    let key = LmsOneTimeKey::generate().unwrap();
    let vk = key.verifying_key().unwrap();
    let sig = key
        .sign_once(b"escape: lifeboat 2, next commitment", b"")
        .unwrap();
    LmsOneTime
        .verify(&vk, b"escape: lifeboat 2, next commitment", &sig, b"")
        .unwrap();
    assert_eq!(
        LmsOneTime.verify(&vk, b"escape: lifeboat 3, next commitment", &sig, b""),
        Err(Error::VerificationFailed)
    );
    let scheme = ComponentScheme(&LmsOneTime);
    assert_eq!(scheme.name(), "LMS-SHA256-M32-H5");
    assert_eq!(
        scheme.sign(&[0u8; 32], b"m", b""),
        Err(Error::Unsupported(abri_core::AlgId::LmsSha256M32H5))
    );
    scheme
        .verify(&vk, b"escape: lifeboat 2, next commitment", &sig, b"")
        .unwrap();
    // The verification-only path recomputes a public key from a seed held elsewhere.
    let a = abri_sig::lms::public_key_from_seed(&[9u8; 32]).unwrap();
    assert_eq!(a, abri_sig::lms::public_key_from_seed(&[9u8; 32]).unwrap());
    assert_eq!(a.len(), abri_sig::lms::PUBLIC_KEY_LEN);
}
