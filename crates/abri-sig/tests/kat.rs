// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Known-answer tests against published vectors: RFC 10073 Appendix E (composites and ML-DSA),
//! RFC 6979 Appendix A.2.6 (deterministic ECDSA P-384 with SHA-384), RFC 8554 Appendix F Test
//! Case 1 (LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W8) and NIST ACVP SLH-DSA (FIPS 205).

mod common;

use abri_core::{Error, SigComponent};
use abri_sig::{
    dual_prehash, EcdsaP384, LmsOneTime, MlDsa, MlDsaEngine, MlDsaLevel, OperationalAlg,
    OperationalComposite, SlhDsa, SlhDsaParam,
};
use common::{flip, hex, vectors};

const RFC10073_COMMON: &str = include_str!("vectors/rfc10073_common.hex");
const RFC10073_MLDSA65_P384: &str = include_str!("vectors/rfc10073_mldsa65_ecdsa_p384.hex");
const RFC10073_MLDSA87_P384: &str = include_str!("vectors/rfc10073_mldsa87_ecdsa_p384.hex");
const RFC10073_MLDSA65: &str = include_str!("vectors/rfc10073_mldsa65_alone.hex");
const RFC10073_MLDSA87: &str = include_str!("vectors/rfc10073_mldsa87_alone.hex");
const RFC8554_TC1: &str = include_str!("vectors/rfc8554_tc1.hex");
const ACVP_SLH_DSA: &str = include_str!("vectors/acvp_slh_dsa.hex");

fn composite_kat(alg: OperationalAlg, text: &str) {
    let common = vectors(RFC10073_COMMON);
    let v = vectors(text);
    let (m, ctx) = (&common["m"], &common["ctx"]);
    assert_eq!(v["pk"].len(), alg.public_key_len());
    assert_eq!(v["sk"].len(), alg.secret_key_len());
    for engine in [
        MlDsaEngine::Primary,
        MlDsaEngine::Twin,
        MlDsaEngine::Secondary,
    ] {
        let c = OperationalComposite::with_engine(alg, engine);
        assert_eq!(
            c.public_key(&v["sk"]).unwrap(),
            v["pk"],
            "public key derived from the RFC private key"
        );
        c.rfc10073_verify(&v["pk"], m, &v["s"], b"").unwrap();
        c.rfc10073_verify(&v["pk"], m, &v["sWithContext"], ctx)
            .unwrap();
        assert_eq!(
            c.rfc10073_verify(&v["pk"], m, &v["s"], ctx),
            Err(Error::VerificationFailed)
        );
        assert_eq!(
            c.rfc10073_verify(&v["pk"], m, &v["sWithContext"], b""),
            Err(Error::VerificationFailed)
        );
        assert!(c
            .rfc10073_verify(&v["pk"], m, &flip(&v["s"], 3), b"")
            .is_err());
        assert!(c
            .rfc10073_verify(&v["pk"], &flip(m, 0), &v["s"], b"")
            .is_err());
        let fresh = c.rfc10073_sign(&v["sk"], m, ctx).unwrap();
        c.rfc10073_verify(&v["pk"], m, &fresh, ctx).unwrap();
        // Decision 5: an operational signature under the RFC key is the RFC algorithm applied
        // to the 128-byte dual digest SHA-512(m) || SHA3-512(m).
        let operational = c.sign(&v["sk"], m, ctx).unwrap();
        c.verify(&v["pk"], m, &operational, ctx).unwrap();
        c.rfc10073_verify(&v["pk"], &dual_prehash(m), &operational, ctx)
            .unwrap();
        assert_eq!(
            c.rfc10073_verify(&v["pk"], m, &operational, ctx),
            Err(Error::VerificationFailed)
        );
        assert_eq!(
            c.verify(&v["pk"], m, &v["sWithContext"], ctx),
            Err(Error::VerificationFailed)
        );
    }
    // Each component of the published signature verifies on its own over M'.
    let c = OperationalComposite::new(alg);
    let m_prime = alg.message_representative(m, b"").unwrap();
    let (ml_pk, ec_pk) = c.split_public_key(&v["pk"]).unwrap();
    let (ml_sig, ec_sig) = c.split_signature(&v["s"]).unwrap();
    MlDsa::new(alg.ml_dsa(), MlDsaEngine::Twin)
        .verify(ml_pk, &m_prime, ml_sig, alg.label().as_bytes())
        .unwrap();
    EcdsaP384.verify(ec_pk, &m_prime, ec_sig, b"").unwrap();
}

#[test]
fn rfc10073_mldsa65_ecdsa_p384_sha512() {
    composite_kat(
        OperationalAlg::MlDsa65EcdsaP384Sha512,
        RFC10073_MLDSA65_P384,
    );
}

#[test]
fn rfc10073_mldsa87_ecdsa_p384_sha512() {
    composite_kat(
        OperationalAlg::MlDsa87EcdsaP384Sha512,
        RFC10073_MLDSA87_P384,
    );
}

fn mldsa_kat(level: MlDsaLevel, text: &str) {
    let common = vectors(RFC10073_COMMON);
    let v = vectors(text);
    let (m, ctx) = (&common["m"], &common["ctx"]);
    let seed: [u8; 32] = v["sk"].clone().try_into().unwrap();
    for engine in [
        MlDsaEngine::Primary,
        MlDsaEngine::Twin,
        MlDsaEngine::Secondary,
    ] {
        let c = MlDsa::new(level, engine);
        assert_eq!(c.verifying_key_from_seed(&seed).unwrap(), v["pk"]);
        c.verify(&v["pk"], m, &v["s"], b"").unwrap();
        c.verify(&v["pk"], m, &v["sWithContext"], ctx).unwrap();
        assert_eq!(
            c.verify(&v["pk"], m, &v["s"], ctx),
            Err(Error::VerificationFailed)
        );
        assert_eq!(
            c.verify(&v["pk"], m, &flip(&v["sWithContext"], 40), ctx),
            Err(Error::VerificationFailed)
        );
    }
}

#[test]
fn rfc10073_mldsa65_alone() {
    mldsa_kat(MlDsaLevel::MlDsa65, RFC10073_MLDSA65);
}

#[test]
fn rfc10073_mldsa87_alone() {
    mldsa_kat(MlDsaLevel::MlDsa87, RFC10073_MLDSA87);
}

/// DER `Ecdsa-Sig-Value` of two big-endian integers.
fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
    fn int(mut x: &[u8]) -> Vec<u8> {
        while x.len() > 1 && x[0] == 0 && x[1] < 0x80 {
            x = &x[1..];
        }
        let pad = x[0] >= 0x80;
        let mut v = vec![0x02, (x.len() + usize::from(pad)) as u8];
        if pad {
            v.push(0);
        }
        v.extend_from_slice(x);
        v
    }
    let body = [int(r), int(s)].concat();
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}

#[test]
fn rfc6979_a26_p384_sha384() {
    let x = hex("6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5");
    let ux = hex("EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13");
    let uy = hex("8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720");
    let vk = EcdsaP384::verifying_key(&x).unwrap();
    assert_eq!(vk, [vec![0x04], ux, uy].concat());
    let cases = [
        (
            "sample",
            "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46",
            "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8",
        ),
        (
            "test",
            "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB",
            "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5",
        ),
    ];
    for (msg, r, s) in cases {
        let sig = EcdsaP384.sign_derand(&x, msg.as_bytes(), b"", b"").unwrap();
        assert_eq!(sig, der(&hex(r), &hex(s)), "RFC 6979 signature of {msg:?}");
        EcdsaP384.verify(&vk, msg.as_bytes(), &sig, b"").unwrap();
        assert_eq!(
            EcdsaP384.verify(&vk, b"other", &sig, b""),
            Err(Error::VerificationFailed)
        );
    }
}

#[test]
fn rfc8554_test_case_1_both_levels() {
    let v = vectors(RFC8554_TC1);
    let (hss_pk, msg, hss_sig) = (&v["pk"], &v["msg"], &v["sig"]);
    assert_eq!(hss_pk[..4], [0, 0, 0, 2], "two HSS levels");
    assert_eq!(hss_sig[..4], [0, 0, 0, 1], "one signed public key");
    let top = &hss_pk[4..];
    let sig0 = &hss_sig[4..4 + 1292];
    let pub1 = &hss_sig[4 + 1292..4 + 1292 + 56];
    let sig1 = &hss_sig[4 + 1292 + 56..];
    assert_eq!(sig1.len(), 1292);
    // Level 1 signs the level 2 public key; level 2 signs the message. Both are
    // LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W8, the parameter set of this crate.
    LmsOneTime.verify(top, pub1, sig0, b"").unwrap();
    LmsOneTime.verify(pub1, msg, sig1, b"").unwrap();
    assert_eq!(
        LmsOneTime.verify(pub1, &flip(msg, 5), sig1, b""),
        Err(Error::VerificationFailed)
    );
    assert_eq!(
        LmsOneTime.verify(top, pub1, &flip(sig0, 100), b""),
        Err(Error::VerificationFailed)
    );
    assert_eq!(
        LmsOneTime.verify(top, msg, sig1, b""),
        Err(Error::VerificationFailed)
    );
}

#[test]
fn acvp_slh_dsa_keygen() {
    let v = vectors(ACVP_SLH_DSA);
    for (param, tag) in [
        (SlhDsaParam::Sha2_128s, "sha2_128s"),
        (SlhDsaParam::Shake128s, "shake_128s"),
        (SlhDsaParam::Sha2_256s, "sha2_256s"),
        (SlhDsaParam::Shake256s, "shake_256s"),
    ] {
        let g = |k: &str| v[&format!("keygen.{tag}.{k}")].clone();
        let (vk, sk) = SlhDsa::new(param)
            .keygen_from_seeds(&g("skSeed"), &g("skPrf"), &g("pkSeed"))
            .unwrap();
        assert_eq!(vk, g("pk"), "{tag} public key");
        assert_eq!(sk.to_vec(), g("sk"), "{tag} secret key");
    }
}

#[test]
fn acvp_slh_dsa_sigver_with_context() {
    let v = vectors(ACVP_SLH_DSA);
    for (param, tag) in [
        (SlhDsaParam::Sha2_128s, "sha2_128s"),
        (SlhDsaParam::Shake128s, "shake_128s"),
    ] {
        let c = SlhDsa::new(param);
        let g = |case: &str, k: &str| v[&format!("sigver.{tag}.{case}.{k}")].clone();
        assert!(!g("pass", "context").is_empty());
        c.verify(
            &g("pass", "pk"),
            &g("pass", "message"),
            &g("pass", "signature"),
            &g("pass", "context"),
        )
        .unwrap();
        assert_eq!(
            c.verify(
                &g("fail", "pk"),
                &g("fail", "message"),
                &g("fail", "signature"),
                &g("fail", "context")
            ),
            Err(Error::VerificationFailed)
        );
        assert_eq!(
            c.verify(
                &g("pass", "pk"),
                &g("pass", "message"),
                &g("pass", "signature"),
                b""
            ),
            Err(Error::VerificationFailed)
        );
    }
}

/// The libcrux-only engine (selected when policy forbids the RustCrypto engine) signs what the
/// RustCrypto engine and the twin verify, and verifies what they sign.
#[test]
fn secondary_engine_interoperates_with_primary_and_twin() {
    for level in [MlDsaLevel::MlDsa65, MlDsaLevel::MlDsa87] {
        let secondary = MlDsa::new(level, MlDsaEngine::Secondary);
        let (vk, sk) = secondary.keygen().unwrap();
        let sig = secondary.sign(&sk, b"msg", b"ctx").unwrap();
        for other in [MlDsaEngine::Primary, MlDsaEngine::Twin] {
            let o = MlDsa::new(level, other);
            o.verify(&vk, b"msg", &sig, b"ctx").unwrap();
            let back = o.sign(&sk, b"msg", b"ctx").unwrap();
            secondary.verify(&vk, b"msg", &back, b"ctx").unwrap();
        }
        assert_eq!(
            secondary.verify(&vk, b"msh", &sig, b"ctx"),
            Err(Error::VerificationFailed)
        );
    }
}
