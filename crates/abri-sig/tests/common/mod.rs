// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Helpers shared by the integration tests.

#![allow(dead_code)]

use std::collections::HashMap;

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

/// Parses `name hex` lines, ignoring blank lines and lines that start with `#`.
pub fn vectors(text: &str) -> HashMap<String, Vec<u8>> {
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| {
            let (k, v) = l.split_once(' ').expect("name and value");
            (k.to_string(), hex(v))
        })
        .collect()
}

/// Returns a copy of `v` with bit 0 of byte `i` flipped.
pub fn flip(v: &[u8], i: usize) -> Vec<u8> {
    let mut w = v.to_vec();
    w[i] ^= 1;
    w
}
