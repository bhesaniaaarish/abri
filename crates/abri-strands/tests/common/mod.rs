// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Helpers shared by the integration tests.

#![allow(dead_code)]

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use sha2::{Digest, Sha256};

/// Decodes a hexadecimal string, ignoring ASCII whitespace.
pub fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(
        digits.len().is_multiple_of(2),
        "odd number of hexadecimal digits"
    );
    digits
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

/// Returns SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

/// Clamps an X25519 private key as `decodeScalar25519` of RFC 7748 does; RFC 9180 Section 7.1.2
/// requires `SerializePrivateKey` to output the clamped form.
pub fn clamp25519(k: &[u8]) -> Vec<u8> {
    let mut out = k.to_vec();
    out[0] &= 248;
    out[31] &= 127;
    out[31] |= 64;
    out
}

/// Flips bit `bit` of `bytes`.
pub fn flip(bytes: &mut [u8], bit: usize) {
    bytes[bit / 8] ^= 1 << (bit % 8);
}

/// The AES-256 CTR_DRBG of the NIST post-quantum known-answer test harness (`rng.c`), without a
/// derivation function or prediction resistance.
pub struct NistDrbg {
    key: [u8; 32],
    v: [u8; 16],
}

impl NistDrbg {
    /// `randombytes_init(entropy_input, NULL, 256)`.
    pub fn new(entropy: &[u8]) -> Self {
        assert_eq!(entropy.len(), 48);
        let mut drbg = Self {
            key: [0; 32],
            v: [0; 16],
        };
        drbg.update(Some(entropy));
        drbg
    }

    fn next_block(&mut self) -> [u8; 16] {
        for b in self.v.iter_mut().rev() {
            if *b == 0xFF {
                *b = 0;
            } else {
                *b += 1;
                break;
            }
        }
        let cipher = aes::Aes256::new_from_slice(&self.key).unwrap();
        let mut block = aes::Block::from(self.v);
        cipher.encrypt_block(&mut block);
        let mut out = [0u8; 16];
        out.copy_from_slice(&block);
        out
    }

    fn update(&mut self, provided: Option<&[u8]>) {
        let mut temp = [0u8; 48];
        for i in 0..3 {
            let block = self.next_block();
            temp[16 * i..16 * (i + 1)].copy_from_slice(&block);
        }
        if let Some(p) = provided {
            for (t, x) in temp.iter_mut().zip(p) {
                *t ^= x;
            }
        }
        self.key.copy_from_slice(&temp[..32]);
        self.v.copy_from_slice(&temp[32..]);
    }

    /// `randombytes(x, n)`: one call, which advances the state once at the end.
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let block = self.next_block();
            let take = (n - out.len()).min(16);
            out.extend_from_slice(&block[..take]);
        }
        self.update(None);
        out
    }
}
