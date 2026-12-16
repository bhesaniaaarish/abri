// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Frozen known-answer vectors of Abri's own dual constructions (testdata/kat/abri-dual-v2.json)
//! and the label rules seen through the public interface.
//!
//! The vector file was generated once from this code and is never regenerated silently: any
//! change to `dkdf`, `dkdf_split`, `dkdf_pair`, `dcommit`, `weave`, `digest2`, `ek_digest` or
//! `StreamDigest2` fails here. A deliberate format change bumps the file version; the file is
//! rewritten only with `ABRI_REGEN_KAT=1`, which also makes the test fail so that a
//! regeneration can never pass unnoticed.

use std::panic::catch_unwind;
use std::path::PathBuf;

use abri_core::{
    dcommit, digest2, dkdf, dkdf_pair, dkdf_split, ek_digest, labels, weave, weave_digests,
    KeyPair, StreamDigest2,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha512};

const FILE: &str = "abri-dual-v2.json";

fn path() -> PathBuf {
    [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "..",
        "testdata",
        "kat",
        FILE,
    ]
    .iter()
    .collect()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn from_hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Deterministic bytes: SHA-512 of a seed and a counter.
struct Gen(u64);

impl Gen {
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let block = Sha512::new()
                .chain_update(b"abri-dual-v1 vectors")
                .chain_update(self.0.to_be_bytes())
                .finalize();
            self.0 += 1;
            out.extend_from_slice(&block[..(n - out.len()).min(64)]);
        }
        out
    }

    fn key(&mut self) -> KeyPair {
        KeyPair::from_bytes(self.bytes(64).try_into().unwrap())
    }

    fn half(&mut self) -> [u8; 32] {
        self.bytes(32).try_into().unwrap()
    }
}

fn key_of(v: &Value) -> KeyPair {
    KeyPair::from_bytes(from_hex(v["key"].as_str().unwrap()).try_into().unwrap())
}

fn hx(v: &Value, k: &str) -> Vec<u8> {
    from_hex(v[k].as_str().unwrap())
}

/// A synthetic label of `len` bytes that is not registered, not a commitment label and not a
/// reserved derivation label.
fn synthetic_label(len: usize) -> String {
    "ABRI-TEST-LENGTH-0123456789-abcdefghijklmnopqrstuvwxyz-0123456789-ABCDEFGHIJKLMNOPQRSTUVWXYZ-x"
        .chars()
        .cycle()
        .take(len)
        .collect()
}

fn derivation_labels() -> Vec<String> {
    let mut out: Vec<String> = labels::ALL
        .iter()
        .filter(|l| !labels::COMMITMENT_LABELS.contains(l))
        .map(|l| l.to_string())
        .collect();
    out.extend((0..=labels::MAX_LEN).map(synthetic_label));
    out
}

fn generate() -> Value {
    let mut g = Gen(0);
    let input_lens = [0usize, 1, 32, 136, 137, 1000];
    let mut dkdf_v = Vec::new();
    let mut pair_v = Vec::new();
    for (i, label) in derivation_labels().iter().enumerate() {
        let key = g.key();
        let input = g.bytes(input_lens[i % input_lens.len()]);
        dkdf_v.push(json!({
            "key": to_hex(&key.to_bytes()[..]), "input": to_hex(&input), "label": label,
            "out": to_hex(&dkdf(&key, &input, label)[..]),
        }));
        if label.len() + 2 <= labels::MAX_LEN {
            let p = dkdf_pair(&key, &input, label);
            pair_v.push(json!({
                "key": to_hex(&key.to_bytes()[..]), "input": to_hex(&input), "label": label,
                "out": to_hex(&p.to_bytes()[..]),
            }));
        }
    }
    let mut split_v = Vec::new();
    for label in [labels::WEAVE_K, labels::WEAVE_H, labels::RATCHET] {
        for _ in 0..3 {
            let (key, x_k, x_h) = (g.key(), g.half(), g.half());
            split_v.push(json!({
                "key": to_hex(&key.to_bytes()[..]), "x_k": to_hex(&x_k), "x_h": to_hex(&x_h),
                "label": label, "out": to_hex(&dkdf_split(&key, &x_k, &x_h, label)[..]),
            }));
        }
    }
    let mut commit_v = Vec::new();
    let mut commit_labels: Vec<String> = labels::COMMITMENT_LABELS
        .iter()
        .map(|l| l.to_string())
        .collect();
    commit_labels.extend([0usize, 1, 47, 94].map(synthetic_label));
    for label in &commit_labels {
        let key = g.key();
        commit_v.push(json!({
            "key": to_hex(&key.to_bytes()[..]), "label": label,
            "out": to_hex(&dcommit(&key, label)),
        }));
    }
    let mut weave_v = Vec::new();
    for strands in [1usize, 2, 4] {
        let secret = if strands == 1 {
            KeyPair::zero()
        } else {
            g.key()
        };
        let header = g.bytes(64);
        let fields: Vec<(Vec<u8>, Vec<u8>, [u8; 64])> = (0..strands)
            .map(|i| {
                let ss = g.bytes(24 + 8 * i);
                let ct = g.bytes(97 + 50 * i);
                let ekd = ek_digest(&g.bytes(64 + i));
                (ss, ct, ekd)
            })
            .collect();
        let refs: Vec<_> = fields
            .iter()
            .map(|(s, c, e)| (s.as_slice(), c.as_slice(), e))
            .collect();
        let (k1, k2) = weave_digests(&header, &refs);
        weave_v.push(json!({
            "secret": to_hex(&secret.to_bytes()[..]), "header_core": to_hex(&header),
            "strands": fields.iter().map(|(s, c, e)| json!([to_hex(s), to_hex(c), to_hex(e)])).collect::<Vec<_>>(),
            "k1": to_hex(&k1[..]), "k2": to_hex(&k2[..]),
            "out": to_hex(&weave(&secret, &header, &refs).to_bytes()[..]),
        }));
    }
    let mut digest_v = Vec::new();
    for parts in [0usize, 1, 3] {
        let ps: Vec<Vec<u8>> = (0..parts).map(|i| g.bytes(i * 70)).collect();
        let refs: Vec<&[u8]> = ps.iter().map(|p| p.as_slice()).collect();
        digest_v.push(json!({
            "label": labels::EK, "parts": ps.iter().map(|p| to_hex(p)).collect::<Vec<_>>(),
            "out": to_hex(&digest2(labels::EK, &refs)),
        }));
    }
    let data = g.bytes(1000);
    let mut sd = StreamDigest2::new(labels::ENV_BODY);
    sd.update(&data);
    json!({
        "format": "abri-dual-v2",
        "note": "Frozen outputs of the Abri dual constructions; see crates/abri-core/tests/abri_dual_kat.rs.",
        "dkdf": dkdf_v, "dkdf_pair": pair_v, "dkdf_split": split_v, "dcommit": commit_v,
        "weave": weave_v, "digest2": digest_v,
        "stream_digest2": [{"label": labels::ENV_BODY, "data": to_hex(&data), "out": to_hex(&sd.finalize())}],
    })
}

#[test]
fn frozen_dual_vectors() {
    if std::env::var_os("ABRI_REGEN_KAT").is_some() {
        let text = serde_json::to_string_pretty(&generate()).unwrap() + "\n";
        std::fs::write(path(), text).unwrap();
        panic!("{FILE} regenerated; review the change, then run again without ABRI_REGEN_KAT");
    }
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path()).unwrap()).unwrap();
    assert_eq!(v["format"], "abri-dual-v2");
    let list = |k: &str| v[k].as_array().unwrap().clone();
    let mut checked = 0;
    for t in list("dkdf") {
        let label = t["label"].as_str().unwrap();
        assert_eq!(
            to_hex(&dkdf(&key_of(&t), &hx(&t, "input"), label)[..]),
            t["out"],
            "dkdf {label}"
        );
        checked += 1;
    }
    for t in list("dkdf_pair") {
        let label = t["label"].as_str().unwrap();
        let p = dkdf_pair(&key_of(&t), &hx(&t, "input"), label);
        assert_eq!(to_hex(&p.to_bytes()[..]), t["out"], "dkdf_pair {label}");
        checked += 1;
    }
    for t in list("dkdf_split") {
        let (x_k, x_h): ([u8; 32], [u8; 32]) = (
            hx(&t, "x_k").try_into().unwrap(),
            hx(&t, "x_h").try_into().unwrap(),
        );
        let out = dkdf_split(&key_of(&t), &x_k, &x_h, t["label"].as_str().unwrap());
        assert_eq!(to_hex(&out[..]), t["out"]);
        checked += 1;
    }
    for t in list("dcommit") {
        assert_eq!(
            to_hex(&dcommit(&key_of(&t), t["label"].as_str().unwrap())),
            t["out"]
        );
        checked += 1;
    }
    for t in list("weave") {
        let secret = KeyPair::from_bytes(hx(&t, "secret").try_into().unwrap());
        let header = hx(&t, "header_core");
        let fields: Vec<(Vec<u8>, Vec<u8>, [u8; 64])> = t["strands"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| {
                let f = |i: usize| from_hex(s[i].as_str().unwrap());
                (f(0), f(1), f(2).try_into().unwrap())
            })
            .collect();
        let refs: Vec<_> = fields
            .iter()
            .map(|(s, c, e)| (s.as_slice(), c.as_slice(), e))
            .collect();
        let (k1, k2) = weave_digests(&header, &refs);
        assert_eq!(to_hex(&k1[..]), t["k1"]);
        assert_eq!(to_hex(&k2[..]), t["k2"]);
        assert_eq!(
            to_hex(&weave(&secret, &header, &refs).to_bytes()[..]),
            t["out"]
        );
        checked += 1;
    }
    for t in list("digest2") {
        let ps: Vec<Vec<u8>> = t["parts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| from_hex(p.as_str().unwrap()))
            .collect();
        let refs: Vec<&[u8]> = ps.iter().map(|p| p.as_slice()).collect();
        assert_eq!(
            to_hex(&digest2(t["label"].as_str().unwrap(), &refs)),
            t["out"]
        );
        checked += 1;
    }
    for t in list("stream_digest2") {
        let data = hx(&t, "data");
        for step in [1usize, 7, 1000] {
            let mut sd = StreamDigest2::new(t["label"].as_str().unwrap());
            data.chunks(step).for_each(|c| sd.update(c));
            assert_eq!(to_hex(&sd.finalize()), t["out"]);
        }
        checked += 1;
    }
    // Every synthetic label length from 0 to MAX_LEN appears in the frozen dkdf vectors.
    let lens: std::collections::BTreeSet<usize> = list("dkdf")
        .iter()
        .map(|t| t["label"].as_str().unwrap().len())
        .collect();
    assert!((0..=labels::MAX_LEN).all(|l| lens.contains(&l)));
    assert!(checked > 200, "{checked}");
}

/// Every registered label works at its own length in every construction that may use it.
#[test]
fn every_registered_label_length_works() {
    let key = Gen(99).key();
    for label in labels::ALL {
        assert!(label.len() <= labels::MAX_LEN, "{label}");
        if labels::COMMITMENT_LABELS.contains(label) {
            let c = dcommit(&key, label);
            assert_ne!(c[..32], c[32..]);
            continue;
        }
        let a = dkdf(&key, b"", label);
        let b = dkdf(&key, b"x", label);
        assert_ne!(a[..], b[..], "{label}");
        let p = dkdf_pair(&key, b"x", label);
        assert_ne!(p.k, p.h, "{label}");
        let x = [7u8; 32];
        assert_eq!(
            dkdf_split(&key, &x, &x, label)[..],
            dkdf(&key, &x, label)[..]
        );
    }
    for len in 0..=labels::MAX_LEN {
        let label = synthetic_label(len);
        let _ = dkdf(&key, b"input", &label);
        if len + 2 <= labels::MAX_LEN {
            let _ = dkdf_pair(&key, b"input", &label);
            let _ = dcommit(&key, &label);
        }
    }
    let over = synthetic_label(labels::MAX_LEN + 1);
    assert!(catch_unwind(|| dkdf(&KeyPair::zero(), b"x", &over)).is_err());
    let pair_over = synthetic_label(labels::MAX_LEN - 1);
    assert!(catch_unwind(|| dkdf_pair(&KeyPair::zero(), b"x", &pair_over)).is_err());
    assert!(catch_unwind(|| dcommit(&KeyPair::zero(), &pair_over)).is_err());
}

/// The reserved `-K` and `-H` rule (labels::is_reserved_derivation): with an empty input, a
/// registered label followed by `-K` or `-H` is refused, because it would reproduce a half of a
/// commitment or of a derived pair; a commitment label is refused as a derivation label always.
#[test]
fn reserved_k_and_h_rule_through_the_public_interface() {
    let key = Gen(7).key();
    for label in labels::ALL {
        for suffix in [labels::PAIR_K_SUFFIX, labels::PAIR_H_SUFFIX] {
            let derived = format!("{label}{suffix}");
            assert!(labels::is_reserved_derivation(&derived));
            let d = derived.clone();
            assert!(
                catch_unwind(move || dkdf(&KeyPair::zero(), b"", &d)).is_err(),
                "{derived}"
            );
            if !labels::COMMITMENT_LABELS.contains(label) {
                let _ = dkdf(&key, b"non-empty", &derived);
            }
        }
    }
    for label in labels::COMMITMENT_LABELS {
        let l = label.to_string();
        assert!(catch_unwind(move || dkdf(&KeyPair::zero(), b"x", &l)).is_err());
        let l = label.to_string();
        assert!(catch_unwind(move || dkdf_pair(&KeyPair::zero(), b"x", &l)).is_err());
    }
    // The commitment halves are not reachable through any public derivation.
    let c = dcommit(&key, labels::COMMIT);
    for label in derivation_labels() {
        let d = dkdf(&key, b"", &label);
        assert_ne!(c[..32], d[..]);
        assert_ne!(c[32..], d[..]);
    }
}
