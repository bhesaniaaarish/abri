// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! KMAC256 of NIST SP 800-185 Section 4, on RustCrypto cSHAKE256.
//!
//! `KMAC256(K, X, L, S) = cSHAKE256(bytepad(encode_string(K), 136) || X || right_encode(L), L,
//! "KMAC", S)`.
//!
//! # Line-by-line correspondence with SP 800-185
//!
//! * `left_encode(x)` and `right_encode(x)` (Section 2.3.1) are [`left_encode`] and
//!   [`right_encode`]: the big-endian bytes of `x` without leading zero bytes, at least one
//!   byte, preceded (left) or followed (right) by their count `n`. SP 800-185 allows
//!   `0 <= x < 2^2040`; every bit length that a Rust slice can have is below `2^67`, so the
//!   encoders take a `u128` and `n` is at most 16. `x = 0` encodes as `01 00` (left) and
//!   `00 01` (right), as Section 2.3.1 requires.
//! * `encode_string(K) = left_encode(len(K)) || K` (Section 2.3.2), with `len(K)` in bits.
//! * `bytepad(X, w)` (Section 2.3.3) prefixes `left_encode(w)` and appends zero bytes until the
//!   length is a multiple of `w`; no zero byte is appended when it already is (the loop
//!   condition is `len(z)/8 mod w != 0`). [`absorb_bytepad_key`] streams exactly these bytes.
//! * `encode_string("KMAC")`, `encode_string(S)` and their `bytepad(., 136)` are done by
//!   `cshake::CShake256::new_with_function_name`, reviewed against Section 3.3: its
//!   `left_encode` keeps at least one byte, it absorbs `left_encode(136) || encode_string(N) ||
//!   encode_string(S)` and permutes once more only when the last block is partial (the sponge
//!   permutes eagerly when a block fills, so an exactly full prefix is not padded twice, which
//!   is the case where tiny-keccak 2.0.2 departs from the standard).
//! * `L` is the output length in bits, `8 * out.len()`, encoded with [`right_encode`] after `X`;
//!   KMAC (not KMACXOF) is used, so the output depends on `L`.
//! * The key may have any length (the KMAC256 known-answer tests use 32 to 512 bytes); the
//!   production callers pass 32-byte keys only.
//!
//! # Secrets and constant time
//!
//! The key is absorbed straight from the caller's buffer: no copy of it is made in this module.
//! The cSHAKE256 state, which holds key-dependent data, zeroizes on drop (crate feature
//! `zeroize`), as does the output reader. Every branch and every index in this module and in
//! the absorb and squeeze paths of `cshake` and `sponge-cursor` depends only on lengths, which
//! are public; Keccak-f\[1600\] uses only XOR, AND, NOT and fixed rotations, with no table
//! lookups and no data-dependent branches, so the running time does not depend on the key or
//! the input bytes. What Rust cannot guarantee: moves of the sponge state (for example from
//! the hasher into the reader in `finalize_xof`) are bitwise copies that the compiler may
//! leave on the stack, and registers are not cleared. Callers that need those regions cleared
//! must scrub the stack themselves.

use cshake::CShake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};

/// Rate in bytes of cSHAKE256 and KMAC256 (`w` in `bytepad(., 136)`).
pub(crate) const RATE: usize = 136;

/// Largest encoding produced by [`left_encode`] or [`right_encode`]: 16 value bytes and the count.
pub(crate) const ENCODE_MAX: usize = 17;

/// Zero bytes used for `bytepad`.
const ZEROS: [u8; RATE] = [0u8; RATE];

/// Returns the number of value bytes of `x` in the SP 800-185 encodings (at least 1).
fn encoded_width(x: u128) -> usize {
    let leading = (x.leading_zeros() / 8) as usize;
    (16 - leading).max(1)
}

/// `left_encode(x)` of NIST SP 800-185 Section 2.3.1.
pub(crate) fn left_encode(x: u128, buf: &mut [u8; ENCODE_MAX]) -> &[u8] {
    let n = encoded_width(x);
    buf[0] = n as u8;
    buf[1..=n].copy_from_slice(&x.to_be_bytes()[16 - n..]);
    &buf[..=n]
}

/// `right_encode(x)` of NIST SP 800-185 Section 2.3.1.
pub(crate) fn right_encode(x: u128, buf: &mut [u8; ENCODE_MAX]) -> &[u8] {
    let n = encoded_width(x);
    buf[..n].copy_from_slice(&x.to_be_bytes()[16 - n..]);
    buf[n] = n as u8;
    &buf[..=n]
}

/// Returns the length of `bytes` in bits. Exact for every slice length, since a slice is at
/// most `isize::MAX` bytes long.
fn bits(bytes: usize) -> u128 {
    (bytes as u128) * 8
}

/// Absorbs `bytepad(encode_string(key), 136)` into `h` without copying the key.
fn absorb_bytepad_key(h: &mut CShake256, key: &[u8]) {
    let mut w = [0u8; ENCODE_MAX];
    let mut k = [0u8; ENCODE_MAX];
    let w_enc = left_encode(RATE as u128, &mut w);
    let k_enc = left_encode(bits(key.len()), &mut k);
    h.update(w_enc);
    h.update(k_enc);
    h.update(key);
    let used = (w_enc.len() + k_enc.len() + key.len()) % RATE;
    if used != 0 {
        h.update(&ZEROS[..RATE - used]);
    }
}

/// Writes `KMAC256(K = key, X = x, L = 8 * out.len(), S = custom)` into `out`.
pub(crate) fn kmac256(key: &[u8], x: &[u8], custom: &[u8], out: &mut [u8]) {
    let mut h = CShake256::new_with_function_name(b"KMAC", custom);
    absorb_bytepad_key(&mut h, key);
    h.update(x);
    let mut l = [0u8; ENCODE_MAX];
    h.update(right_encode(bits(out.len()), &mut l));
    h.finalize_xof().read(out);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodings_match_sp800_185_including_edge_cases() {
        let mut b = [0u8; ENCODE_MAX];
        assert_eq!(left_encode(0, &mut b), &[0x01, 0x00]);
        assert_eq!(right_encode(0, &mut b), &[0x00, 0x01]);
        assert_eq!(left_encode(1, &mut b), &[0x01, 0x01]);
        assert_eq!(left_encode(136, &mut b), &[0x01, 0x88]);
        assert_eq!(left_encode(255, &mut b), &[0x01, 0xFF]);
        assert_eq!(left_encode(256, &mut b), &[0x02, 0x01, 0x00]);
        assert_eq!(right_encode(255, &mut b), &[0xFF, 0x01]);
        assert_eq!(right_encode(256, &mut b), &[0x01, 0x00, 0x02]);
        assert_eq!(right_encode(512, &mut b), &[0x02, 0x00, 0x02]);
        assert_eq!(
            right_encode(u64::MAX.into(), &mut b),
            &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x08]
        );
        let mut nine = vec![0x09, 0x01];
        nine.extend_from_slice(&[0u8; 8]);
        assert_eq!(left_encode(1u128 << 64, &mut b), nine.as_slice());
        let mut max = vec![0x10];
        max.extend_from_slice(&[0xFF; 16]);
        assert_eq!(left_encode(u128::MAX, &mut b), max.as_slice());
        let mut max_r = vec![0xFF; 16];
        max_r.push(0x10);
        assert_eq!(right_encode(u128::MAX, &mut b), max_r.as_slice());
        // Every width from 1 to 16 bytes, at both ends of its range.
        for n in 1..=16u32 {
            let low = if n == 1 { 0 } else { 1u128 << (8 * (n - 1)) };
            let high = if n == 16 {
                u128::MAX
            } else {
                (1u128 << (8 * n)) - 1
            };
            for x in [low, high] {
                assert_eq!(left_encode(x, &mut b)[0] as u32, n);
                assert_eq!(left_encode(x, &mut b).len() as u32, n + 1);
                let r = right_encode(x, &mut b);
                assert_eq!(r[r.len() - 1] as u32, n);
            }
        }
        assert_eq!(bits(usize::MAX), (usize::MAX as u128) * 8);
    }

    /// The streamed `bytepad(encode_string(K), 136)` equals the formula built in a buffer, for
    /// key lengths around every block boundary.
    #[test]
    fn bytepad_of_the_key_matches_its_definition() {
        for key_len in [
            0usize, 1, 32, 64, 130, 131, 132, 133, 134, 135, 136, 268, 269, 270, 512,
        ] {
            let key: Vec<u8> = (0..key_len).map(|i| i as u8 ^ 0x5A).collect();
            let mut z = vec![0x01, 0x88];
            let mut b = [0u8; ENCODE_MAX];
            z.extend_from_slice(left_encode(bits(key_len), &mut b));
            z.extend_from_slice(&key);
            while z.len() % RATE != 0 {
                z.push(0);
            }
            let mut a = CShake256::new_with_function_name(b"KMAC", b"S");
            absorb_bytepad_key(&mut a, &key);
            let mut c = CShake256::new_with_function_name(b"KMAC", b"S");
            c.update(&z);
            let (mut x, mut y) = ([0u8; 64], [0u8; 64]);
            a.finalize_xof().read(&mut x);
            c.finalize_xof().read(&mut y);
            assert_eq!(x, y, "key of {key_len} bytes");
        }
    }
}
