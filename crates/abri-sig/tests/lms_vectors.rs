// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! RFC 8554 Appendix F (Test Cases 1 and 2) and NIST ACVP LMS sigVer against the verification
//! path. Sources and SHA-256 of the files are in testdata/kat/SOURCES.json.

use std::path::PathBuf;

use abri_core::{Error, SigComponent};
use abri_sig::LmsOneTime;
use serde_json::Value;

fn kat(name: &str) -> Value {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "..",
        "testdata",
        "kat",
        name,
    ]
    .iter()
    .collect();
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes(b[..4].try_into().unwrap())
}

/// Length of an RFC 8554 LMS signature with `n`-byte hashes, `p` Winternitz chains and height `h`.
fn lms_sig_len(n: usize, p: usize, h: usize) -> usize {
    4 + 4 + n * (p + 1) + 4 + n * h
}

#[test]
fn rfc8554_test_cases_1_and_2() {
    let v = kat("rfc8554_lms.json");
    for t in v["tests"].as_array().unwrap() {
        let case = t["case"].as_u64().unwrap();
        let (pk, msg, sig) = (
            hex(t["public_key"].as_str().unwrap()),
            hex(t["message"].as_str().unwrap()),
            hex(t["signature"].as_str().unwrap()),
        );
        // The whole two-level HSS signature through hbs-lms.
        hbs_lms::verify::<hbs_lms::Sha256_256>(&msg, &sig, &pk).unwrap();
        let mut wrong = msg.clone();
        wrong[0] ^= 1;
        assert!(hbs_lms::verify::<hbs_lms::Sha256_256>(&wrong, &sig, &pk).is_err());

        // Split into the two LMS levels (RFC 8554 Section 6.2): Nspk, sig[0], pub[1], sig[1].
        assert_eq!(be32(&pk), 2);
        assert_eq!(be32(&sig), 1);
        let top_pk = &pk[4..];
        let top_sig_len = if case == 1 {
            lms_sig_len(32, 34, 5)
        } else {
            lms_sig_len(32, 67, 10)
        };
        let top_sig = &sig[4..4 + top_sig_len];
        let child_pk = &sig[4 + top_sig_len..4 + top_sig_len + 56];
        let child_sig = &sig[4 + top_sig_len + 56..];
        assert_eq!(child_sig.len(), abri_sig::lms::SIGNATURE_LEN);

        // The bottom level is LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W8 in both cases: the
        // production verification accepts it and rejects any change.
        LmsOneTime.verify(child_pk, &msg, child_sig, b"").unwrap();
        assert_eq!(
            LmsOneTime.verify(child_pk, &wrong, child_sig, b""),
            Err(Error::VerificationFailed)
        );
        for at in [0usize, 3, 7, 40, 600, 1131, 1291] {
            let mut bad = child_sig.to_vec();
            bad[at] ^= 0x01;
            assert!(
                LmsOneTime.verify(child_pk, &msg, &bad, b"").is_err(),
                "byte {at}"
            );
        }
        // The top level signs the child public key; in case 1 it has the production parameter
        // set, in case 2 (H10, W4) the production path refuses the key type.
        if case == 1 {
            LmsOneTime.verify(top_pk, child_pk, top_sig, b"").unwrap();
            assert_eq!(
                be32(&top_sig[..4]),
                5,
                "RFC 8554 Test Case 1 signs at q = 5"
            );
        } else {
            assert_eq!(
                LmsOneTime.verify(top_pk, child_pk, top_sig, b""),
                Err(Error::InvalidPublicKey)
            );
        }
    }
}

/// SP 800-208 type codes of the SHA-256/192 sets, mapped onto the codes `hbs-lms` uses for
/// the same structure (it selects the hash by type parameter, not by code).
fn m24_codes(lms: u32, ots: u32) -> Option<(u32, u32, usize, usize)> {
    let h = match lms {
        0x0A => 5,
        0x0B => 10,
        0x0C => 15,
        0x0D => 20,
        0x0E => 25,
        _ => return None,
    };
    let p = match ots {
        0x05 => 200,
        0x06 => 101,
        0x07 => 51,
        0x08 => 26,
        _ => return None,
    };
    Some((lms - 0x0A + 5, ots - 0x05 + 1, h, p))
}

/// Verifies an LMS_SHA256_M24 signature with `hbs-lms` over SHA-256/192, checking the shape
/// first (as the production path does), so that `hbs-lms` never parses foreign codes.
fn verify_m24(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() != 8 + 16 + 24 || sig.len() < 8 {
        return false;
    }
    let Some((lms, ots, h, p)) = m24_codes(be32(&pk[..4]), be32(&pk[4..8])) else {
        return false;
    };
    if sig.len() != lms_sig_len(24, p, h) {
        return false;
    }
    let lms_at = 8 + 24 * (p + 1);
    if sig[4..8] != pk[4..8] || sig[lms_at..lms_at + 4] != pk[..4] || be32(sig) >= 1 << h {
        return false;
    }
    let mut hpk = vec![0, 0, 0, 1];
    hpk.extend_from_slice(&lms.to_be_bytes());
    hpk.extend_from_slice(&ots.to_be_bytes());
    hpk.extend_from_slice(&pk[8..]);
    let mut hsig = vec![0, 0, 0, 0];
    hsig.extend_from_slice(sig);
    hsig[8..12].copy_from_slice(&ots.to_be_bytes());
    hsig[4 + lms_at..8 + lms_at].copy_from_slice(&lms.to_be_bytes());
    hbs_lms::verify::<hbs_lms::Sha256_192>(msg, &hsig, &hpk).is_ok()
}

/// NIST ACVP LMS sigVer 1.0. The published set exercises SHA-256/192 parameter sets only, so it
/// runs against the `hbs-lms` verification code that the production path calls (with the
/// SP 800-208 type codes mapped to the codes `hbs-lms` expects), and the production component
/// must refuse every case without panicking.
#[test]
fn acvp_lms_sigver() {
    let v = kat("acvp_lms_sigver_internalProjection.json");
    assert_eq!(v["algorithm"], "LMS");
    assert_eq!(v["mode"], "sigVer");
    let (mut valid, mut invalid) = (0, 0);
    for g in v["testGroups"].as_array().unwrap() {
        let pk = hex(g["publicKey"].as_str().unwrap());
        for t in g["tests"].as_array().unwrap() {
            let (msg, sig) = (
                hex(t["message"].as_str().unwrap()),
                hex(t["signature"].as_str().unwrap()),
            );
            let expected = t["testPassed"].as_bool().unwrap();
            let got = verify_m24(&pk, &msg, &sig);
            if g["lmOtsMode"] == "LMOTS_SHA256_N24_W1" && expected {
                // hbs-lms 0.2.0-alpha.1 hard-codes the LMOTS checksum shift of the N = 32 sets
                // (ls = 7 for W1); for N = 24 and W1, RFC 8554 Section 4.4 gives ls = 8, so the
                // library rejects the valid case. Every other set has the same ls for N = 24 and
                // N = 32, and the production set (N = 32, W8, ls = 0) is unaffected. If this
                // starts passing, the upstream defect is fixed and this branch can go.
                assert!(!got, "tcId {}: hbs-lms now handles N24 W1", t["tcId"]);
            } else {
                assert_eq!(got, expected, "tcId {}", t["tcId"]);
            }
            assert_eq!(
                LmsOneTime.verify(&pk, &msg, &sig, b""),
                Err(Error::InvalidPublicKey)
            );
            if expected {
                valid += 1;
            } else {
                invalid += 1;
            }
        }
    }
    assert_eq!((valid, invalid), (2, 6));
}
