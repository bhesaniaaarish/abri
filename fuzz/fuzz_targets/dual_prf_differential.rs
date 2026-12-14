// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Differential fuzzing of the dual PRF: `dkdf` and `dkdf_split` against the formula built from
//! tiny-keccak KMAC256 and the `hmac` crate's HMAC-SHA-512.
//!
//! Input layout: key (64 bytes, `k || h`), label length byte (taken modulo 97), label bytes
//! (mapped into printable ASCII), then the derivation input.

#![no_main]

use abri_core::{dkdf, dkdf_split, labels, KeyPair};
use hmac::{Hmac, KeyInit, Mac};
use libfuzzer_sys::fuzz_target;
use sha2::Sha512;
use tiny_keccak::{Hasher, Kmac};

fn reference(k: &[u8; 32], h: &[u8; 32], x_k: &[u8], x_h: &[u8], label: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut kmac = Kmac::v256(k, label.as_bytes());
    kmac.update(x_k);
    kmac.finalize(&mut out);
    let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(h).unwrap();
    mac.update(&(label.len() as u32).to_be_bytes());
    mac.update(label.as_bytes());
    mac.update(x_h);
    let tag = mac.finalize().into_bytes();
    for (o, t) in out.iter_mut().zip(tag.iter()) {
        *o ^= t;
    }
    out
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 65 {
        return;
    }
    let k: [u8; 32] = data[..32].try_into().unwrap();
    let h: [u8; 32] = data[32..64].try_into().unwrap();
    let label_len = (data[64] as usize % (labels::MAX_LEN + 1)).min(data.len() - 65);
    let label: String = data[65..65 + label_len]
        .iter()
        .map(|b| char::from(0x20 + b % 0x5F))
        .collect();
    let input = &data[65 + label_len..];
    if labels::COMMITMENT_LABELS.contains(&label.as_str())
        || (input.is_empty() && labels::is_reserved_derivation(&label))
    {
        return;
    }
    let key = KeyPair { k, h };
    assert_eq!(
        *dkdf(&key, input, &label),
        reference(&k, &h, input, input, &label)
    );
    if input.len() >= 64 {
        let x_k: [u8; 32] = input[..32].try_into().unwrap();
        let x_h: [u8; 32] = input[32..64].try_into().unwrap();
        assert_eq!(
            *dkdf_split(&key, &x_k, &x_h, &label),
            reference(&k, &h, &x_k, &x_h, &label)
        );
    }
});
