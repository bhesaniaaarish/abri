// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Test helpers: hexadecimal decoding and a deterministic byte generator.

use sha2::{Digest, Sha512};

use crate::dual::KeyPair;

/// Decodes a hexadecimal string, ignoring ASCII whitespace.
pub(crate) fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(
        digits.len().is_multiple_of(2),
        "odd number of hexadecimal digits"
    );
    digits
        .chunks(2)
        .map(|p| (nibble(p[0]) << 4) | nibble(p[1]))
        .collect()
}

fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("invalid hexadecimal digit {c:#04x}"),
    }
}

/// Deterministic generator for reproducible tests: SHA-512 of a seed and a block counter.
pub(crate) struct Drbg {
    seed: Vec<u8>,
    counter: u64,
}

impl Drbg {
    pub(crate) fn new(seed: &[u8]) -> Self {
        Self {
            seed: seed.to_vec(),
            counter: 0,
        }
    }

    pub(crate) fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(64) {
            let block = Sha512::new()
                .chain_update(&self.seed)
                .chain_update(self.counter.to_be_bytes())
                .finalize();
            self.counter += 1;
            chunk.copy_from_slice(&block.as_slice()[..chunk.len()]);
        }
    }

    pub(crate) fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut out = vec![0u8; n];
        self.fill(&mut out);
        out
    }

    pub(crate) fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        self.fill(&mut out);
        out
    }

    pub(crate) fn key_pair(&mut self) -> KeyPair {
        KeyPair {
            k: self.array(),
            h: self.array(),
        }
    }
}
