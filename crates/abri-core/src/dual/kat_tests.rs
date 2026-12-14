// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Known-answer and differential tests of the KMAC256 and HMAC-SHA-512 halves.
//!
//! * NIST ACVP KMAC-256 (all 800 cases, bit-oriented) through an independent bit-level KMAC
//!   oracle written here on its own Keccak-f\[1600\]; the byte-aligned cases also through the
//!   production KMAC256 and libcrux-kmac.
//! * Wycheproof HMAC-SHA-512 and RFC 4231 (all seven cases) through the production HMAC and a
//!   minimal independent HMAC built here on `sha2::Sha512`.
//! * Property tests of the production KMAC256 against libcrux-kmac, tiny-keccak and the bit
//!   oracle, over random keys, inputs of 0 to 8192 bytes, labels of 0 to 96 bytes and the
//!   output lengths Abri uses.
//!
//! The vendored files and their SHA-256 are listed in `testdata/kat/SOURCES.json`.

use std::path::PathBuf;

use proptest::prelude::*;
use serde_json::Value;
use sha2::{Digest, Sha512};

use super::kmac;
use super::*;
use crate::test_util::hex;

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
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    serde_json::from_str(&text).unwrap()
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("missing {key}"))
}

fn n(v: &Value, key: &str) -> usize {
    v[key].as_u64().unwrap_or_else(|| panic!("missing {key}")) as usize
}

// ---------------------------------------------------------------------------------------------
// Independent bit-level KMAC256 oracle (FIPS 202 and SP 800-185 on bit strings).
// ---------------------------------------------------------------------------------------------

const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

const ROT: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

/// Keccak-f\[1600\] written from FIPS 202 Section 3.2; lane (x, y) is `a[x + 5 * y]`.
fn keccak_f(a: &mut [u64; 25]) {
    for rc in RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(ROT[x][y]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= rc;
    }
}

/// Sponge over a bit string (one bit per `u8`), rate `r` bits, with the given domain bits
/// appended before pad10*1; returns `out_bits` bits.
fn sponge_bits(msg: &[u8], domain: &[u8], r: usize, out_bits: usize) -> Vec<u8> {
    let mut m = msg.to_vec();
    m.extend_from_slice(domain);
    m.push(1);
    while !(m.len() + 1).is_multiple_of(r) {
        m.push(0);
    }
    m.push(1);
    let mut a = [0u64; 25];
    for block in m.chunks(r) {
        for (j, bit) in block.iter().enumerate() {
            a[j / 64] ^= u64::from(*bit) << (j % 64);
        }
        keccak_f(&mut a);
    }
    let mut out = Vec::with_capacity(out_bits);
    loop {
        for j in 0..r {
            if out.len() == out_bits {
                return out;
            }
            out.push(((a[j / 64] >> (j % 64)) & 1) as u8);
        }
        keccak_f(&mut a);
    }
}

/// Bytes to bits, least significant bit of each byte first (FIPS 202 Appendix B.1).
fn byte_bits(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .flat_map(|b| (0..8).map(move |i| (b >> i) & 1))
        .collect()
}

fn bits_to_bytes(bits: &[u8]) -> Vec<u8> {
    bits.chunks(8)
        .map(|c| c.iter().enumerate().fold(0u8, |acc, (i, b)| acc | (b << i)))
        .collect()
}

fn enc_bits(x: u128, left: bool) -> Vec<u8> {
    let mut buf = [0u8; kmac::ENCODE_MAX];
    // Built from the definition, independently of the production encoders.
    let be = x.to_be_bytes();
    let first = be.iter().position(|&b| b != 0).unwrap_or(15);
    let body = &be[first..];
    let mut v = Vec::new();
    if left {
        v.push(body.len() as u8);
        v.extend_from_slice(body);
    } else {
        v.extend_from_slice(body);
        v.push(body.len() as u8);
    }
    buf[..v.len()].copy_from_slice(&v);
    byte_bits(&buf[..v.len()])
}

fn encode_string_bits(x: &[u8]) -> Vec<u8> {
    let mut v = enc_bits(x.len() as u128, true);
    v.extend_from_slice(x);
    v
}

fn bytepad_bits(x: &[u8], w: usize) -> Vec<u8> {
    let mut z = enc_bits(w as u128, true);
    z.extend_from_slice(x);
    while !z.len().is_multiple_of(8) {
        z.push(0);
    }
    while !(z.len() / 8).is_multiple_of(w) {
        z.extend_from_slice(&[0; 8]);
    }
    z
}

/// KMAC256 or KMACXOF256 on bit strings: `key`, `x` and `custom` are bit strings.
fn oracle_kmac256(key: &[u8], x: &[u8], custom: &[u8], out_bits: usize, xof: bool) -> Vec<u8> {
    oracle_kmac256_key_len(key, key.len(), x, custom, out_bits, xof)
}

/// As [`oracle_kmac256`], with the key length written into `encode_string(K)` given apart from
/// the key bits (see [`acvp_kmac256_vectors`] for why).
fn oracle_kmac256_key_len(
    key: &[u8],
    key_len: usize,
    x: &[u8],
    custom: &[u8],
    out_bits: usize,
    xof: bool,
) -> Vec<u8> {
    let mut prefix = encode_string_bits(&byte_bits(b"KMAC"));
    prefix.extend(encode_string_bits(custom));
    let mut m = bytepad_bits(&prefix, 136);
    let mut k = enc_bits(key_len as u128, true);
    k.extend_from_slice(key);
    m.extend(bytepad_bits(&k, 136));
    m.extend_from_slice(x);
    m.extend(enc_bits(if xof { 0 } else { out_bits as u128 }, false));
    sponge_bits(&m, &[0, 0], 1088, out_bits)
}

/// Converts an ACVP bit string of `len` bits to FIPS 202 bit order. ACVP writes bit strings in
/// hexadecimal, left-justified: whole bytes are ordinary bytes (least significant bit first in
/// FIPS 202 order), and a final partial byte of `r` bits holds them in its `r` most significant
/// bits, whose FIPS 202 order is that of the value `byte >> (8 - r)`.
fn acvp_to_fips(hex_str: &str, len: usize) -> Vec<u8> {
    let bytes = hex(hex_str);
    let (full, r) = (len / 8, len % 8);
    let mut out = byte_bits(&bytes[..full]);
    if r > 0 {
        out.extend((0..r).map(|i| (bytes[full] >> (8 - r + i)) & 1));
    }
    out
}

#[test]
fn oracle_matches_sha3_and_shake256_and_production_kmac() {
    for len in [0usize, 1, 135, 136, 137, 300] {
        let msg: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
        let ours = bits_to_bytes(&sponge_bits(&byte_bits(&msg), &[0, 1], 1088, 256));
        assert_eq!(
            ours,
            sha3::Sha3_256::digest(&msg).to_vec(),
            "SHA3-256 {len}"
        );
        let ours = bits_to_bytes(&sponge_bits(&byte_bits(&msg), &[1, 1, 1, 1], 1088, 800));
        let mut expected = [0u8; 100];
        {
            use sha3::digest::{ExtendableOutput, Update, XofReader};
            let mut h = cshake::CShake256::default();
            h.update(&msg);
            h.finalize_xof().read(&mut expected);
        }
        assert_eq!(ours, expected.to_vec(), "SHAKE256 {len}");
    }
    let key: Vec<u8> = (0x40..0x60).collect();
    let data: Vec<u8> = (0..200).map(|i| i as u8).collect();
    let mut prod = [0u8; 64];
    kmac::kmac256(&key, &data, b"My Tagged Application", &mut prod);
    let oracle = oracle_kmac256(
        &byte_bits(&key),
        &byte_bits(&data),
        &byte_bits(b"My Tagged Application"),
        512,
        false,
    );
    assert_eq!(bits_to_bytes(&oracle), prod.to_vec());
}

/// NIST SP 800-185 KMAC256 samples 4 to 6 and KMACXOF256 samples 4 to 6.
#[test]
fn kmac256_sp800_185_sample_set() {
    let key: Vec<u8> = (0x40..0x60).collect();
    let short = [0u8, 1, 2, 3];
    let long: Vec<u8> = (0..200).map(|i| i as u8).collect();
    let tag = b"My Tagged Application";
    let cases: [(&[u8], &[u8], bool, &str); 6] = [
        (&short, tag, false, "20C570C31346F703C9AC36C61C03CB64C3970D0CFC787E9B79599D273A68D2F7F69D4CC3DE9D104A351689F27CF6F5951F0103F33F4F24871024D9C27773A8DD"),
        (&long, b"", false, "75358CF39E41494E949707927CEE0AF20A3FF553904C86B08F21CC414BCFD691589D27CF5E15369CBBFF8B9A4C2EB17800855D0235FF635DA82533EC6B759B69"),
        (&long, tag, false, "B58618F71F92E1D56C1B8C55DDD7CD188B97B4CA4D99831EB2699A837DA2E4D970FBACFDE50033AEA585F1A2708510C32D07880801BD182898FE476876FC8965"),
        (&short, tag, true, "1755133F1534752AAD0748F2C706FB5C784512CAB835CD15676B16C0C6647FA96FAA7AF634A0BF8FF6DF39374FA00FAD9A39E322A7C92065A64EB1FB0801EB2B"),
        (&long, b"", true, "FF7B171F1E8A2B24683EED37830EE797538BA8DC563F6DA1E667391A75EDC02CA633079F81CE12A25F45615EC89972031D18337331D24CEB8F8CA8E6A19FD98B"),
        (&long, tag, true, "D5BE731C954ED7732846BB59DBE3A8E30F83E77A4BFF4459F2F1C2B4ECEBB8CE67BA01C62E8AB8578D2D499BD1BB276768781190020A306A97DE281DCC30305D"),
    ];
    for (i, (x, custom, xof, expected)) in cases.into_iter().enumerate() {
        let oracle = oracle_kmac256(
            &byte_bits(&key),
            &byte_bits(x),
            &byte_bits(custom),
            512,
            xof,
        );
        assert_eq!(bits_to_bytes(&oracle), hex(expected), "sample {}", i + 4);
        if !xof {
            let mut ours = [0u8; 64];
            kmac::kmac256(&key, x, custom, &mut ours);
            assert_eq!(ours.to_vec(), hex(expected), "sample {}", i + 4);
        }
    }
}

/// NIST ACVP KMAC-256: every case through the bit oracle; byte-aligned KMAC cases also through
/// the production KMAC256 and libcrux-kmac.
///
/// Message and MAC are bit strings of `msgLen` and `macLen` bits. The key is not: the ACVP
/// server (gen-val, KMAC-256 1.0) absorbs every byte of the hexadecimal key, including the zero
/// bits that pad a final partial byte, while `encode_string(K)` carries `keyLen`. All 800 cases
/// match under that reading and none of the 356 cases with a partial key byte matches when the
/// key is truncated to `keyLen` bits; Abri keys are whole bytes, so the difference never
/// reaches production code.
#[test]
#[cfg_attr(miri, ignore = "slow under Miri; run natively in CI")]
fn acvp_kmac256_vectors() {
    let v = kat("acvp_kmac256_internalProjection.json");
    assert_eq!(s(&v, "algorithm"), "KMAC-256");
    let (mut total, mut passed_valid, mut rejected_invalid, mut byte_aligned) = (0, 0, 0, 0);
    for group in v["testGroups"].as_array().unwrap() {
        let xof = group["xof"].as_bool().unwrap();
        let hex_custom = group["hexCustomization"].as_bool().unwrap();
        for t in group["tests"].as_array().unwrap() {
            total += 1;
            let (key_len, msg_len, mac_len) = (n(t, "keyLen"), n(t, "msgLen"), n(t, "macLen"));
            let custom_bytes = if hex_custom {
                hex(s(t, "customizationHex"))
            } else {
                s(t, "customization").as_bytes().to_vec()
            };
            let key = byte_bits(&hex(s(t, "key")));
            let msg = acvp_to_fips(s(t, "msg"), msg_len);
            let custom = byte_bits(&custom_bytes);
            let out = oracle_kmac256_key_len(&key, key_len, &msg, &custom, mac_len, xof);
            let expected = acvp_to_fips(s(t, "mac"), mac_len);
            let matches = out == expected;
            let should_pass = t["testPassed"].as_bool().unwrap_or(true);
            assert_eq!(matches, should_pass, "tcId {}", t["tcId"]);
            if should_pass {
                passed_valid += 1;
            } else {
                rejected_invalid += 1;
            }
            if !xof && key_len % 8 == 0 && msg_len % 8 == 0 && mac_len % 8 == 0 {
                byte_aligned += 1;
                let (k, m) = (hex(s(t, "key")), hex(s(t, "msg")));
                let mut ours = vec![0u8; mac_len / 8];
                kmac::kmac256(&k, &m, &custom_bytes, &mut ours);
                assert_eq!(ours == hex(s(t, "mac")), should_pass, "tcId {}", t["tcId"]);
                let mut lib = vec![0u8; mac_len / 8];
                libcrux_kmac::kmac_256(&mut lib, &k, &m, &custom_bytes);
                assert_eq!(ours, lib, "tcId {}", t["tcId"]);
            }
        }
    }
    // 400 AFT cases and 400 MVT cases, 211 of the MVT cases with a wrong MAC. The only case with
    // whole-byte key, message and MAC is a KMACXOF256 case, so the production KMAC256 is pinned
    // by the SP 800-185 samples and the differential tests rather than by ACVP.
    assert_eq!((total, passed_valid, rejected_invalid), (800, 589, 211));
    assert_eq!(byte_aligned, 0);
}

// ---------------------------------------------------------------------------------------------
// HMAC-SHA-512.
// ---------------------------------------------------------------------------------------------

/// Minimal HMAC-SHA-512 written from RFC 2104 on `sha2::Sha512`, independent of the `hmac` crate.
fn oracle_hmac_sha512(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k = [0u8; 128];
    if key.len() > 128 {
        k[..64].copy_from_slice(&Sha512::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let inner = Sha512::new()
        .chain_update(&ipad)
        .chain_update(msg)
        .finalize();
    Sha512::new()
        .chain_update(&opad)
        .chain_update(inner)
        .finalize()
        .to_vec()
}

#[test]
fn rfc4231_all_test_cases() {
    let v = kat("rfc4231_hmac_sha512.json");
    let tests = v["tests"].as_array().unwrap();
    assert_eq!(tests.len(), 7);
    for t in tests {
        let (key, data, expected) = (
            hex(s(t, "key")),
            hex(s(t, "data")),
            hex(s(t, "hmac_sha512")),
        );
        let ours = hmac_sha512(&key, &[&data]);
        let oracle = oracle_hmac_sha512(&key, &data);
        assert_eq!(ours.to_vec(), oracle, "case {}", t["case"]);
        assert_eq!(
            ours[..expected.len()].to_vec(),
            expected,
            "case {}",
            t["case"]
        );
        // Case 5 is truncated to 128 bits; every other case gives the full tag.
        assert_eq!(expected.len() == 16, t["case"] == 5);
    }
}

#[test]
#[cfg_attr(miri, ignore = "slow under Miri; run natively in CI")]
fn wycheproof_hmac_sha512() {
    let v = kat("wycheproof_hmac_sha512_test.json");
    assert_eq!(s(&v, "algorithm"), "HMACSHA512");
    let mut count = 0;
    for group in v["testGroups"].as_array().unwrap() {
        let tag_bytes = n(group, "tagSize") / 8;
        for t in group["tests"].as_array().unwrap() {
            count += 1;
            let (key, msg, tag) = (hex(s(t, "key")), hex(s(t, "msg")), hex(s(t, "tag")));
            let ours = hmac_sha512(&key, &[&msg]);
            assert_eq!(
                ours.to_vec(),
                oracle_hmac_sha512(&key, &msg),
                "tcId {}",
                t["tcId"]
            );
            let ok = tag.len() == tag_bytes && ct_eq(&ours[..tag_bytes], &tag);
            assert_eq!(ok, s(t, "result") == "valid", "tcId {}", t["tcId"]);
        }
    }
    assert_eq!(count, n(&v, "numberOfTests"));
}

// ---------------------------------------------------------------------------------------------
// Differential property tests.
// ---------------------------------------------------------------------------------------------

fn tiny_kmac256(key: &[u8], x: &[u8], custom: &[u8], out_len: usize) -> Vec<u8> {
    use tiny_keccak::{Hasher as _, Kmac};
    let mut out = vec![0u8; out_len];
    let mut k = Kmac::v256(key, custom);
    k.update(x);
    k.finalize(&mut out);
    out
}

fn label_strategy() -> impl Strategy<Value = String> {
    proptest::collection::vec(0x20u8..0x7F, 0..=labels::MAX_LEN)
        .prop_map(|b| String::from_utf8(b).unwrap())
}

/// 256 cases, or `PROPTEST_CASES` when set (the Miri job lowers it).
fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(256)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), ..ProptestConfig::default() })]

    /// KMAC256 against libcrux-kmac and tiny-keccak, for the output lengths Abri uses (32 bytes
    /// for every derivation and commitment half) and two more.
    #[test]
    fn kmac256_differential(
        key in any::<[u8; 32]>(),
        x in proptest::collection::vec(any::<u8>(), 0..=8192),
        label in label_strategy(),
        out_len in prop_oneof![Just(32usize), Just(64usize), 0usize..300],
    ) {
        let mut ours = vec![0u8; out_len];
        kmac256(&key, &x, &label, &mut ours);
        let mut lib = vec![0u8; out_len];
        libcrux_kmac::kmac_256(&mut lib, &key, &x, label.as_bytes());
        prop_assert_eq!(&ours, &lib);
        prop_assert_eq!(&ours, &tiny_kmac256(&key, &x, label.as_bytes(), out_len));
    }

    /// The bit oracle over shorter inputs (it is slow), with arbitrary key lengths.
    #[test]
    fn kmac256_matches_bit_oracle(
        key in proptest::collection::vec(any::<u8>(), 0..300),
        x in proptest::collection::vec(any::<u8>(), 0..600),
        custom in proptest::collection::vec(any::<u8>(), 0..300),
    ) {
        let mut ours = [0u8; 32];
        kmac::kmac256(&key, &x, &custom, &mut ours);
        let oracle = oracle_kmac256(&byte_bits(&key), &byte_bits(&x), &byte_bits(&custom), 256, false);
        prop_assert_eq!(ours.to_vec(), bits_to_bytes(&oracle));
    }

    /// The HMAC half against the independent HMAC, for 32-byte keys and any input.
    #[test]
    fn hmac_sha512_differential(
        key in any::<[u8; 32]>(),
        x in proptest::collection::vec(any::<u8>(), 0..=8192),
        split in any::<prop::sample::Index>(),
    ) {
        let at = split.index(x.len() + 1);
        let ours = hmac_sha512(&key, &[&x[..at], &x[at..]]);
        prop_assert_eq!(ours.to_vec(), oracle_hmac_sha512(&key, &x));
    }

    /// The whole dual PRF against its formula built from libcrux-kmac and the independent HMAC.
    #[test]
    fn dkdf_differential(
        k in any::<[u8; 32]>(),
        h in any::<[u8; 32]>(),
        x in proptest::collection::vec(any::<u8>(), 1..=8192),
        label in label_strategy(),
    ) {
        prop_assume!(!labels::COMMITMENT_LABELS.contains(&label.as_str()));
        let key = KeyPair { k, h };
        let mut expected = [0u8; 32];
        libcrux_kmac::kmac_256(&mut expected, &k, &x, label.as_bytes());
        let mut msg = (label.len() as u32).to_be_bytes().to_vec();
        msg.extend_from_slice(label.as_bytes());
        msg.extend_from_slice(&x);
        for (e, m) in expected.iter_mut().zip(oracle_hmac_sha512(&h, &msg)) {
            *e ^= m;
        }
        prop_assert_eq!(*dkdf(&key, &x, &label), expected);
    }
}
