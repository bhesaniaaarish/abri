// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Dual-construction primitives.
//!
//! Each primitive runs a Keccak construction and a SHA-2 construction side by side, so that
//! its security property holds while either hash family holds:
//!
//! * the pseudorandom functions [`dkdf`], [`dkdf_split`], [`dkdf_pair`] and [`weave`] compute
//!   `KMAC256 XOR HMAC-SHA-512[..32]`, each construction keyed by its own independent 256-bit
//!   half of a [`KeyPair`]; the XOR of two PRFs under independent keys is a PRF if either is;
//! * the digest [`digest2`] concatenates a SHA-3 value and a SHA-2 value, so that it binds if
//!   either function is collision resistant;
//! * the key commitment [`dcommit`] concatenates a KMAC256 value under the KMAC half and an
//!   HMAC-SHA-512 value under the HMAC half, each construction seeing only its own key half, so
//!   that it hides the key if either construction is a PRF and binds the key if both
//!   constructions are key-collision resistant.
//!
//! Every variable-length field that enters a hash is length-prefixed with [`lp`], so the
//! encodings are injective.
//!
//! # Fixed-length key inputs
//!
//! The dual-PRF analysis of HMAC-SHA-512 (Backendal, Bellare, Guenther and Scarlata) needs
//! fixed-length keys, so every input that acts as a key is a `[u8; 32]` in this interface
//!: the two halves of a [`KeyPair`] and the transcript digests `k1` and `k2` that
//! [`dkdf_split`] takes.
//!
//! # Implementation notes
//!
//! KMAC256 is built on RustCrypto's cSHAKE256 (crate `cshake`) exactly as NIST SP 800-185
//! Section 4.3 defines it, and the tests compare it with the SP 800-185 samples and with two
//! independent implementations, Cryspen's `libcrux-kmac` and `tiny-keccak`, over every label
//! length. `tiny-keccak` 2.0.2 departs from SP 800-185 when a padded prefix fills an exact
//! multiple of the 136-byte rate, which first happens for a 125-byte customization string, so it
//! serves only as a test cross-check and labels are limited to [`labels::MAX_LEN`] bytes, which
//! keeps that cross-check valid for every label. The cSHAKE256, SHA-2, SHA-3 and HMAC states
//! zeroize on drop. The KMAC256 encodings, their review against SP 800-185 and the
//! constant-time argument are in the `kmac` submodule; the known-answer tests (NIST ACVP
//! KMAC-256, Wycheproof and RFC 4231 HMAC-SHA-512, and the frozen Abri vectors) are in
//! `kat_tests`.
//!
//! # Constant time
//!
//! No branch and no index in this module depends on a key or on derived key material: label
//! checks and length prefixes depend on public lengths and public labels only, the XOR of the
//! two halves runs over all 32 bytes, and key comparisons use `subtle`. HMAC-SHA-512 and SHA-2
//! are table-free and branch-free in the data.

use core::fmt;

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha512, Sha512_256};
use sha3::Sha3_256;
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::enc::len_prefix;
use crate::error::{Error, Result};
use crate::labels;

mod kmac;

#[cfg(test)]
mod kat_tests;

/// Length in bytes of one key half.
pub const HALF_LEN: usize = 32;

/// Length in bytes of a [`KeyPair`].
pub const PAIR_LEN: usize = 64;

/// Length in bytes of a [`digest2`] value.
pub const DIGEST2_LEN: usize = 64;

/// Length in bytes of a [`dcommit`] value.
pub const COMMIT_LEN: usize = 64;

/// One strand's contribution to the weave: `(shared secret, ciphertext, encapsulation key
/// digest)`, where the digest is [`ek_digest`] of the strand's encapsulation key.
pub type WeaveStrand<'a> = (&'a [u8], &'a [u8], &'a [u8; DIGEST2_LEN]);

/// Returns `lp(x)`: the length of `x` as a 4-byte big-endian integer, followed by `x`.
///
/// The returned vector is not zeroized; hashing functions in this module stream the same
/// encoding instead of building it, so secret fields are never copied into such a buffer.
///
/// # Panics
///
/// Panics if `x` is longer than `u32::MAX` bytes.
pub fn lp(x: &[u8]) -> Vec<u8> {
    let prefix = len_prefix(x.len());
    let mut out = Vec::with_capacity(prefix.len() + x.len());
    out.extend_from_slice(&prefix);
    out.extend_from_slice(x);
    out
}

/// SHA3-256 and SHA-512/256 computed over the same byte stream.
#[derive(Clone)]
struct Dual256 {
    sha3: Sha3_256,
    sha2: Sha512_256,
}

impl Dual256 {
    fn new() -> Self {
        Self {
            sha3: Sha3_256::new(),
            sha2: Sha512_256::new(),
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.sha3.update(data);
        self.sha2.update(data);
    }

    fn update_lp(&mut self, data: &[u8]) {
        self.update(&len_prefix(data.len()));
        self.update(data);
    }

    /// Returns `(SHA3-256, SHA-512/256)` of the stream.
    fn finalize(self) -> (Zeroizing<[u8; HALF_LEN]>, Zeroizing<[u8; HALF_LEN]>) {
        let mut a = Zeroizing::new([0u8; HALF_LEN]);
        let mut b = Zeroizing::new([0u8; HALF_LEN]);
        let mut out3 = self.sha3.finalize();
        a.copy_from_slice(out3.as_slice());
        out3.as_mut_slice().zeroize();
        let mut out2 = self.sha2.finalize();
        b.copy_from_slice(out2.as_slice());
        out2.as_mut_slice().zeroize();
        (a, b)
    }
}

/// Incremental form of a digest over data whose length is not known in advance, with the same
/// two hash functions as [`digest2`].
///
/// The hashed byte string is `B = lp(label) || data || be64(len(data))`: the label is
/// length-prefixed, the data is streamed as given and its total length is appended at the end,
/// so no two (label, data) pairs share an encoding (the suffix is parsed from the end) and the
/// length need not be known when hashing starts. The value binds the label and the data if
/// either hash function is collision resistant.
#[derive(Clone)]
pub struct StreamDigest2 {
    inner: Dual256,
    len: u64,
}

impl StreamDigest2 {
    /// Starts a digest under `label`.
    pub fn new(label: &str) -> Self {
        let mut inner = Dual256::new();
        inner.update_lp(label.as_bytes());
        Self { inner, len: 0 }
    }

    /// Appends `data`.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
        self.len = self.len.saturating_add(data.len() as u64);
    }

    /// Returns the number of data bytes hashed so far.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Returns true when no data byte has been hashed.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Appends the length and returns `SHA3-256(B) || SHA-512/256(B)`.
    pub fn finalize(mut self) -> [u8; DIGEST2_LEN] {
        let len = self.len.to_be_bytes();
        self.inner.update(&len);
        let (a, b) = self.inner.finalize();
        let mut out = [0u8; DIGEST2_LEN];
        out[..HALF_LEN].copy_from_slice(&a[..]);
        out[HALF_LEN..].copy_from_slice(&b[..]);
        out
    }
}

/// Returns `digest2(label, parts) = SHA3-256(B) || SHA-512/256(B)`, where
/// `B = lp(label) || lp(parts[0]) || lp(parts[1]) || ...`.
///
/// The value binds `label` and every part if either hash function is collision resistant.
///
/// # Panics
///
/// Panics if the label or a part is longer than `u32::MAX` bytes.
pub fn digest2(label: &str, parts: &[&[u8]]) -> [u8; DIGEST2_LEN] {
    let mut d = Dual256::new();
    d.update_lp(label.as_bytes());
    for part in parts {
        d.update_lp(part);
    }
    let (a, b) = d.finalize();
    let mut out = [0u8; DIGEST2_LEN];
    out[..HALF_LEN].copy_from_slice(&a[..]);
    out[HALF_LEN..].copy_from_slice(&b[..]);
    out
}

/// Returns the encapsulation key digest `ekd = digest2(labels::EK, [ek])` that [`weave`]
/// takes for each strand.
pub fn ek_digest(ek: &[u8]) -> [u8; DIGEST2_LEN] {
    digest2(labels::EK, &[ek])
}

/// A secret symmetric key held as two independent 256-bit halves.
///
/// `k` keys KMAC256 and `h` keys HMAC-SHA-512, so every derivation stays pseudorandom while
/// either half and its construction hold. The relationship secret, data key, stream window key
/// and storage secret are all key pairs. The pair zeroizes on drop, compares in constant time
/// and never prints its bytes.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct KeyPair {
    /// Half that keys KMAC256.
    pub k: [u8; HALF_LEN],
    /// Half that keys HMAC-SHA-512.
    pub h: [u8; HALF_LEN],
}

impl KeyPair {
    /// Draws both halves independently from the operating system random number generator.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Random`] when the operating system cannot supply randomness.
    pub fn random() -> Result<Self> {
        let mut pair = Self::zero();
        getrandom::fill(&mut pair.k).map_err(|_| Error::Random)?;
        getrandom::fill(&mut pair.h).map_err(|_| Error::Random)?;
        Ok(pair)
    }

    /// Returns the all-zero pair, which stands for the absent secret at first contact; a wrap woven under it must be flagged.
    pub const fn zero() -> Self {
        Self {
            k: [0; HALF_LEN],
            h: [0; HALF_LEN],
        }
    }

    /// Returns true when both halves are zero, in constant time.
    pub fn is_zero(&self) -> bool {
        bool::from(self.ct_eq(&Self::zero()))
    }

    /// Builds a pair from 64 bytes laid out as `k || h`, then zeroizes the argument's copy.
    pub fn from_bytes(mut bytes: [u8; PAIR_LEN]) -> Self {
        let mut pair = Self::zero();
        pair.k.copy_from_slice(&bytes[..HALF_LEN]);
        pair.h.copy_from_slice(&bytes[HALF_LEN..]);
        bytes.zeroize();
        pair
    }

    /// Returns the 64-byte encoding `k || h` in a zeroizing buffer.
    pub fn to_bytes(&self) -> Zeroizing<[u8; PAIR_LEN]> {
        let mut out = Zeroizing::new([0u8; PAIR_LEN]);
        out[..HALF_LEN].copy_from_slice(&self.k);
        out[HALF_LEN..].copy_from_slice(&self.h);
        out
    }
}

impl fmt::Debug for KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyPair { k: <redacted>, h: <redacted> }")
    }
}

impl ConstantTimeEq for KeyPair {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.k[..].ct_eq(&other.k[..]) & self.h[..].ct_eq(&other.h[..])
    }
}

impl PartialEq for KeyPair {
    /// Compares in constant time.
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for KeyPair {}

/// Writes `KMAC256(K = key, X = x, L = 8 * out.len(), S = label)` into `out`.
///
/// The label cap [`labels::MAX_LEN`] (96 bytes) keeps the whole cSHAKE256 prefix
/// `bytepad(encode_string("KMAC") || encode_string(S), 136)` within one 136-byte block
/// (2 + 6 + 3 + 96 = 107 bytes), well below 125 bytes, the first customization length at which
/// the tiny-keccak cross-check departs from SP 800-185; it also leaves room for the `-K` and
/// `-H` suffixes of derived pair and commitment labels.
fn kmac256(key: &[u8; HALF_LEN], x: &[u8], label: &str, out: &mut [u8]) {
    assert!(
        label.len() <= labels::MAX_LEN,
        "label of {} bytes exceeds labels::MAX_LEN ({})",
        label.len(),
        labels::MAX_LEN
    );
    kmac::kmac256(key, x, label.as_bytes(), out);
}

/// Returns `HMAC-SHA-512(key, parts[0] || parts[1] || ...)`.
fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut mac =
        <Hmac<Sha512> as KeyInit>::new_from_slice(key).expect("HMAC accepts keys of every length");
    for part in parts {
        mac.update(part);
    }
    let mut tag = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(tag.as_slice());
    tag.as_mut_slice().zeroize();
    out
}

/// Returns `KMAC256(key.k, x_k, 256, label) XOR HMAC-SHA-512(key.h, lp(label) || x_h)[..32]`.
fn dual_prf(key: &KeyPair, x_k: &[u8], x_h: &[u8], label: &str) -> Zeroizing<[u8; HALF_LEN]> {
    let mut out = Zeroizing::new([0u8; HALF_LEN]);
    kmac256(&key.k, x_k, label, &mut out[..]);
    let prefix = len_prefix(label.len());
    let mac = hmac_sha512(&key.h, &[&prefix[..], label.as_bytes(), x_h]);
    for (o, m) in out.iter_mut().zip(mac.iter()) {
        *o ^= m;
    }
    out
}

/// Derives 32 bytes from `key`, `input` and `label`:
///
/// `dkdf = KMAC256(K = key.k, X = input, L = 256, S = label)
///         XOR HMAC-SHA-512(key.h, lp(label) || input)[..32]`.
///
/// A derived key that feeds further derivations must be a pair; use [`dkdf_pair`] for it.
///
/// # Panics
///
/// Panics if `label` is longer than [`labels::MAX_LEN`] bytes, if `label` is a commitment
/// label ([`labels::COMMITMENT_LABELS`]), or if `input` is empty and `label` is a registered
/// label followed by `-K` or `-H` ([`labels::is_reserved_derivation`]): those derivations
/// would reproduce a half of a key commitment or of a key pair derived by [`dkdf_pair`]. The
/// checks run in every build.
pub fn dkdf(key: &KeyPair, input: &[u8], label: &str) -> Zeroizing<[u8; HALF_LEN]> {
    check_derivation_label(input, label);
    dual_prf(key, input, input, label)
}

/// Returns why `label` is refused as a derivation label for `input`, or `None` when it is
/// accepted: too long for KMAC256 (`max_len` bytes), a commitment label, or a registered label
/// followed by `-K` or `-H` with an empty input (see [`dkdf`]).
fn derivation_label_error(input: &[u8], label: &str, max_len: usize) -> Option<&'static str> {
    if label.len() > max_len {
        Some("label exceeds labels::MAX_LEN")
    } else if labels::COMMITMENT_LABELS.contains(&label) {
        Some("a commitment label never serves as a derivation label")
    } else if input.is_empty() && labels::is_reserved_derivation(label) {
        Some(
            "a registered label followed by -K or -H is reserved for derived pairs and commitments",
        )
    } else {
        None
    }
}

/// Refuses the derivation labels that would collide with a key commitment or with the halves
/// of a derived pair (see [`dkdf`]). Labels are compile-time constants from [`labels`], so a
/// refusal is a programming error; [`try_dkdf`], [`try_dkdf_split`] and [`try_dkdf_pair`]
/// return it as [`Error::InvalidLabel`] instead.
fn check_derivation_label(input: &[u8], label: &str) {
    if let Some(why) = derivation_label_error(input, label, labels::MAX_LEN) {
        panic!("{why}");
    }
}

/// Like [`dkdf`], but returns [`Error::InvalidLabel`] for a refused label instead of panicking.
pub fn try_dkdf(key: &KeyPair, input: &[u8], label: &str) -> Result<Zeroizing<[u8; HALF_LEN]>> {
    match derivation_label_error(input, label, labels::MAX_LEN) {
        Some(why) => Err(Error::InvalidLabel(why)),
        None => Ok(dual_prf(key, input, input, label)),
    }
}

/// Like [`dkdf_split`], but returns [`Error::InvalidLabel`] for a refused label instead of
/// panicking.
pub fn try_dkdf_split(
    key: &KeyPair,
    x_k: &[u8; HALF_LEN],
    x_h: &[u8; HALF_LEN],
    label: &str,
) -> Result<Zeroizing<[u8; HALF_LEN]>> {
    match derivation_label_error(x_k, label, labels::MAX_LEN) {
        Some(why) => Err(Error::InvalidLabel(why)),
        None => Ok(dual_prf(key, x_k, x_h, label)),
    }
}

/// Like [`dkdf_pair`], but returns [`Error::InvalidLabel`] for a refused label instead of
/// panicking.
pub fn try_dkdf_pair(key: &KeyPair, input: &[u8], label: &str) -> Result<KeyPair> {
    let max = labels::MAX_LEN - labels::PAIR_K_SUFFIX.len();
    match derivation_label_error(input, label, max) {
        Some(why) => Err(Error::InvalidLabel(why)),
        None => Ok(dkdf_pair(key, input, label)),
    }
}

/// Derives 32 bytes with a separate fixed-length input for each construction (see the white paper):
///
/// `dkdf_split = KMAC256(K = key.k, X = x_k, L = 256, S = label)
///               XOR HMAC-SHA-512(key.h, lp(label) || x_h)[..32]`.
///
/// [`weave`] uses it with `x_k = k1` (SHA3-256 of the transcript) and `x_h = k2` (SHA-512/256
/// of the transcript), so each construction gets its own key half and its own input half. When
/// `x_k == x_h`, the result equals [`dkdf`] of that input.
///
/// # Panics
///
/// Panics if `label` is longer than [`labels::MAX_LEN`] bytes.
pub fn dkdf_split(
    key: &KeyPair,
    x_k: &[u8; HALF_LEN],
    x_h: &[u8; HALF_LEN],
    label: &str,
) -> Zeroizing<[u8; HALF_LEN]> {
    check_derivation_label(x_k, label);
    dual_prf(key, x_k, x_h, label)
}

/// Derives a key pair: `k = dkdf(key, input, "<label>-K")` and
/// `h = dkdf(key, input, "<label>-H")`.
///
/// # Panics
///
/// Panics if `label` is longer than [`labels::MAX_LEN`] minus 2 bytes, and for the labels that
/// [`dkdf`] refuses (checked on `label` itself; the derived labels `<label>-K` and `<label>-H`
/// are the purpose of this function).
pub fn dkdf_pair(key: &KeyPair, input: &[u8], label: &str) -> KeyPair {
    check_derivation_label(input, label);
    let k_label = [label, labels::PAIR_K_SUFFIX].concat();
    let h_label = [label, labels::PAIR_H_SUFFIX].concat();
    let mut pair = KeyPair::zero();
    pair.k
        .copy_from_slice(&dual_prf(key, input, input, &k_label)[..]);
    pair.h
        .copy_from_slice(&dual_prf(key, input, input, &h_label)[..]);
    pair
}

/// Returns the 64-byte key commitment:
///
/// `dcommit = KMAC256(K = key.k, X = "", L = 256, S = label || "-K")
///            || HMAC-SHA-512(key.h, lp(label || "-H"))[..32]`.
///
/// Each construction sees only its own key half, exactly as in [`dkdf`], so the commitment
/// reveals nothing about either half while at least one construction is a PRF: if KMAC256
/// fails outright, the HMAC half of every key derived from `key` stays pseudorandom under
/// `key.h`, and symmetrically. Binding requires key-collision resistance of both
/// constructions (a second pair with the same commitment must collide in the KMAC half and in
/// the HMAC half). The key halves are fixed-length 32-byte strings, so key-collision
/// resistance follows from collision resistance of Keccak for the first half and of SHA-512
/// for the second. With only these two constructions, a deterministic commitment cannot both
/// hide if either construction is a PRF and bind if either is collision resistant: binding
/// through construction `i` alone forces its input to determine the whole pair, which an
/// arbitrary construction `i` may then reveal.
///
/// The first half equals the KMAC part of `dkdf(key, b"", "<label>-K")` and the second half
/// equals the HMAC part of `dkdf(key, b"", "<label>-H")`, so a commitment label (such as
/// [`labels::COMMIT`]) must never serve as a derivation label, neither directly nor through
/// [`dkdf_pair`].
///
/// # Panics
///
/// Panics if `label` is longer than [`labels::MAX_LEN`] minus 2 bytes.
pub fn dcommit(key: &KeyPair, label: &str) -> [u8; COMMIT_LEN] {
    let k_label = [label, labels::PAIR_K_SUFFIX].concat();
    let h_label = [label, labels::PAIR_H_SUFFIX].concat();
    let mut out = [0u8; COMMIT_LEN];
    kmac256(&key.k, b"", &k_label, &mut out[..HALF_LEN]);
    let prefix = len_prefix(h_label.len());
    let mac = hmac_sha512(&key.h, &[&prefix[..], h_label.as_bytes()]);
    out[HALF_LEN..].copy_from_slice(&mac[..HALF_LEN]);
    out
}

/// Returns the transcript digests `(k1, k2) = (SHA3-256(T), SHA-512/256(T))` of the weave, where
///
/// `T = lp("ABRI-KEM-v4") || lp(header_core) || lp(ss_1) || lp(ct_1) || lp(ekd_1) || ...`
///
/// over the strands in the order given. Every field, `header_core` included, enters `T` with a
/// 4-byte big-endian length prefix, so `T` is an injective encoding of
/// `(header_core, ss_1, ct_1, ekd_1, ...)` for any caller-supplied header, fixed-length or not.
///
/// # Panics
///
/// Panics if a field is longer than `u32::MAX` bytes.
pub fn weave_digests(
    header_core: &[u8],
    strands: &[WeaveStrand<'_>],
) -> (Zeroizing<[u8; HALF_LEN]>, Zeroizing<[u8; HALF_LEN]>) {
    let mut t = Dual256::new();
    t.update_lp(labels::KEM.as_bytes());
    t.update_lp(header_core);
    for (ss, ct, ekd) in strands {
        t.update_lp(ss);
        t.update_lp(ct);
        t.update_lp(&ekd[..]);
    }
    t.finalize()
}

/// Weaves the strands of one wrap into the weave key pair:
///
/// `k = dkdf_split(secret, k1, k2, "ABRI-WEAVE-K-v3")` and
/// `h = dkdf_split(secret, k1, k2, "ABRI-WEAVE-H-v3")`, with `(k1, k2)` from [`weave_digests`].
///
/// Each strand is `(ss_i, ct_i, ekd_i)` with `ekd_i = ek_digest(ek_i)`. The result depends on
/// the order of the strands and on every byte of every shared secret, ciphertext and key
/// digest. At first contact `secret` is [`KeyPair::zero`] and the wrap must be flagged.
///
/// # Panics
///
/// Panics if a field is longer than `u32::MAX` bytes.
pub fn weave(secret: &KeyPair, header_core: &[u8], strands: &[WeaveStrand<'_>]) -> KeyPair {
    let (k1, k2) = weave_digests(header_core, strands);
    let mut pair = KeyPair::zero();
    pair.k
        .copy_from_slice(&dkdf_split(secret, &k1, &k2, labels::WEAVE_K)[..]);
    pair.h
        .copy_from_slice(&dkdf_split(secret, &k1, &k2, labels::WEAVE_H)[..]);
    pair
}

/// Compares two byte strings in constant time with respect to their contents.
///
/// Strings of different lengths compare unequal; the lengths themselves are not secret.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{hex, Drbg};
    use std::collections::HashSet;

    // NIST SP 800-185 KMAC samples 4 to 6 (KMAC256, L = 512): key 0x40..0x5F, data either
    // 00 01 02 03 or 0x00..0xC7, customization "My Tagged Application" or empty.
    const NIST_KEY: &str = "404142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F";
    const NIST_SAMPLE_4: &str = "20C570C31346F703C9AC36C61C03CB64C3970D0CFC787E9B79599D273A68D2F7\
                                 F69D4CC3DE9D104A351689F27CF6F5951F0103F33F4F24871024D9C27773A8DD";
    const NIST_SAMPLE_5: &str = "75358CF39E41494E949707927CEE0AF20A3FF553904C86B08F21CC414BCFD691\
                                 589D27CF5E15369CBBFF8B9A4C2EB17800855D0235FF635DA82533EC6B759B69";
    const NIST_SAMPLE_6: &str = "B58618F71F92E1D56C1B8C55DDD7CD188B97B4CA4D99831EB2699A837DA2E4D9\
                                 70FBACFDE50033AEA585F1A2708510C32D07880801BD182898FE476876FC8965";

    // RFC 4231 test cases 1 and 2, HMAC-SHA-512.
    const RFC4231_TC1: &str = "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
                               daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854";
    const RFC4231_TC2: &str = "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
                               9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737";

    fn ref_lp(x: &[u8]) -> Vec<u8> {
        let mut v = u32::try_from(x.len()).unwrap().to_be_bytes().to_vec();
        v.extend_from_slice(x);
        v
    }

    /// Independent KMAC256 (Cryspen libcrux, built on libcrux-sha3).
    fn ref_kmac256(key: &[u8], x: &[u8], custom: &[u8], out_len: usize) -> Vec<u8> {
        let mut out = vec![0u8; out_len];
        libcrux_kmac::kmac_256(&mut out, key, x, custom);
        out
    }

    /// Second independent KMAC256 (tiny-keccak 2.0.2), valid for customizations below 125 bytes.
    fn tiny_kmac256(key: &[u8], x: &[u8], custom: &[u8], out_len: usize) -> Vec<u8> {
        use tiny_keccak::{Hasher as _, Kmac};
        let mut out = vec![0u8; out_len];
        let mut kmac = Kmac::v256(key, custom);
        kmac.update(x);
        kmac.finalize(&mut out);
        out
    }

    fn ref_hmac_sha512(key: &[u8], msg: &[u8]) -> Vec<u8> {
        let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(key).unwrap();
        mac.update(msg);
        mac.finalize().into_bytes().to_vec()
    }

    /// The dual-derivation formula, built from whole buffers and the independent KMAC256.
    fn ref_dual_prf(key: &KeyPair, x_k: &[u8], x_h: &[u8], label: &str) -> [u8; 32] {
        let a = ref_kmac256(&key.k, x_k, label.as_bytes(), 32);
        let b = ref_hmac_sha512(&key.h, &[ref_lp(label.as_bytes()), x_h.to_vec()].concat());
        let mut out = [0u8; 32];
        for (o, (x, y)) in out.iter_mut().zip(a.iter().zip(b.iter())) {
            *o = x ^ y;
        }
        out
    }

    fn ref_transcript(header_core: &[u8], strands: &[WeaveStrand<'_>]) -> Vec<u8> {
        let mut t = ref_lp(labels::KEM.as_bytes());
        t.extend(ref_lp(header_core));
        for (ss, ct, ekd) in strands {
            t.extend(ref_lp(ss));
            t.extend(ref_lp(ct));
            t.extend(ref_lp(&ekd[..]));
        }
        t
    }

    fn flip(bytes: &mut [u8], bit: usize) {
        bytes[bit / 8] ^= 1 << (bit % 8);
    }

    #[test]
    fn kmac256_matches_nist_sp800_185_samples() {
        let key: [u8; 32] = hex(NIST_KEY).try_into().unwrap();
        let data: Vec<u8> = (0u8..=0xC7).collect();
        let cases: [(&[u8], &str, &str); 3] = [
            (&[0, 1, 2, 3], "My Tagged Application", NIST_SAMPLE_4),
            (&data, "", NIST_SAMPLE_5),
            (&data, "My Tagged Application", NIST_SAMPLE_6),
        ];
        for (x, custom, expected) in cases {
            let mut ours = [0u8; 64];
            kmac256(&key, x, custom, &mut ours);
            assert_eq!(ours.to_vec(), hex(expected));
            assert_eq!(ref_kmac256(&key, x, custom.as_bytes(), 64), hex(expected));
            assert_eq!(tiny_kmac256(&key, x, custom.as_bytes(), 64), hex(expected));
        }
    }

    #[test]
    fn kmac256_matches_libcrux_and_tiny_keccak_for_every_label_length() {
        let mut rng = Drbg::new(b"kmac256 cross-check");
        let alphabet = "ABRI-ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789";
        for custom_len in 0..=labels::MAX_LEN {
            let custom: String = alphabet.chars().cycle().take(custom_len).collect();
            for x_len in [0usize, 1, 31, 32, 33, 135, 136, 137, 271, 272, 273, 1000] {
                let key: [u8; 32] = rng.array();
                let x = rng.bytes(x_len);
                for out_len in [32usize, 64, 200] {
                    let mut ours = vec![0u8; out_len];
                    kmac256(&key, &x, &custom, &mut ours);
                    let what =
                        format!("customization {custom_len}, input {x_len}, output {out_len}");
                    assert_eq!(
                        ours,
                        ref_kmac256(&key, &x, custom.as_bytes(), out_len),
                        "{what}"
                    );
                    assert_eq!(
                        ours,
                        tiny_kmac256(&key, &x, custom.as_bytes(), out_len),
                        "{what}"
                    );
                }
            }
        }
    }

    /// The cSHAKE256-based KMAC256 follows SP 800-185 beyond the label cap too, including the
    /// 125 + 136n byte customizations where tiny-keccak departs from it.
    #[test]
    fn kmac256_matches_libcrux_beyond_the_label_cap() {
        let mut rng = Drbg::new(b"kmac256 long customization");
        for custom_len in (labels::MAX_LEN + 1)..=420 {
            let custom = rng.bytes(custom_len);
            for x_len in [0usize, 5, 136] {
                let key: [u8; 32] = rng.array();
                let x = rng.bytes(x_len);
                let mut ours = [0u8; 32];
                kmac::kmac256(&key, &x, &custom, &mut ours);
                assert_eq!(
                    ours.to_vec(),
                    ref_kmac256(&key, &x, &custom, 32),
                    "customization {custom_len}, input {x_len}"
                );
            }
        }
    }

    /// Records why tiny-keccak is only a cross-check and why labels::MAX_LEN stays below 125:
    /// at a 125-byte customization string the pinned tiny-keccak leaves NIST SP 800-185, while
    /// libcrux-kmac and the cSHAKE256-based KMAC256 do not. A compile-time assertion in `labels`
    /// keeps MAX_LEN below 125, so the tiny-keccak cross-check is valid for every label.
    #[test]
    fn tiny_keccak_departs_from_sp800_185_only_beyond_max_len() {
        let key = [7u8; 32];
        for len in [124usize, 125, 126] {
            let custom = vec![b'A'; len];
            let upstream = tiny_kmac256(&key, b"input", &custom, 32);
            let agrees = upstream == ref_kmac256(&key, b"input", &custom, 32);
            assert_eq!(agrees, len != 125, "customization of {len} bytes");
            let mut ours = [0u8; 32];
            kmac::kmac256(&key, b"input", &custom, &mut ours);
            assert_eq!(ours.to_vec(), ref_kmac256(&key, b"input", &custom, 32));
        }
    }

    #[test]
    #[should_panic(expected = "exceeds labels::MAX_LEN")]
    fn overlong_labels_are_refused() {
        let label = "A".repeat(labels::MAX_LEN + 1);
        let _ = dkdf(&KeyPair::zero(), b"", &label);
    }

    #[test]
    fn hmac_sha512_matches_rfc4231_cases_1_and_2() {
        let tc1 = hmac_sha512(&[0x0b; 20], &[b"Hi There".as_slice()]);
        assert_eq!(tc1.to_vec(), hex(RFC4231_TC1));
        let tc2 = hmac_sha512(
            b"Jefe",
            &[b"what do ya want ".as_slice(), b"for nothing?".as_slice()],
        );
        assert_eq!(tc2.to_vec(), hex(RFC4231_TC2));
    }

    #[test]
    fn sha3_256_and_sha512_256_of_the_empty_string() {
        let (a, b) = Dual256::new().finalize();
        assert_eq!(
            a.to_vec(),
            hex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
        );
        assert_eq!(
            b.to_vec(),
            hex("c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a")
        );
    }

    #[test]
    fn lp_prefixes_the_big_endian_length() {
        assert_eq!(lp(b""), vec![0, 0, 0, 0]);
        assert_eq!(lp(b"abc"), vec![0, 0, 0, 3, b'a', b'b', b'c']);
        let long = vec![7u8; 0x0102];
        assert_eq!(lp(&long)[..4], [0, 0, 1, 2]);
        assert_eq!(lp(&long).len(), 4 + 0x0102);
    }

    #[test]
    fn digest2_matches_its_definition() {
        let parts: [&[u8]; 3] = [b"alpha", b"", &[0xFF; 300]];
        let bytes = [
            ref_lp(labels::EK.as_bytes()),
            ref_lp(parts[0]),
            ref_lp(parts[1]),
            ref_lp(parts[2]),
        ]
        .concat();
        let mut expected = Sha3_256::digest(&bytes).as_slice().to_vec();
        expected.extend_from_slice(Sha512_256::digest(&bytes).as_slice());
        assert_eq!(digest2(labels::EK, &parts).to_vec(), expected);
    }

    #[test]
    fn stream_digest_matches_its_definition_for_any_split() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
        let mut b = ref_lp(labels::ENV_BODY.as_bytes());
        b.extend_from_slice(&data);
        b.extend_from_slice(&(data.len() as u64).to_be_bytes());
        let mut expected = Sha3_256::digest(&b).as_slice().to_vec();
        expected.extend_from_slice(Sha512_256::digest(&b).as_slice());
        for step in [1usize, 7, 64, 999, 1000] {
            let mut d = StreamDigest2::new(labels::ENV_BODY);
            for part in data.chunks(step) {
                d.update(part);
            }
            assert_eq!(d.len(), 1000);
            assert_eq!(d.finalize().to_vec(), expected);
        }
        let empty = StreamDigest2::new(labels::ENV_BODY);
        assert!(empty.is_empty());
        assert_ne!(empty.finalize().to_vec(), expected);
    }

    #[test]
    fn stream_digest_separates_labels_and_lengths() {
        let mut a = StreamDigest2::new(labels::ENV_BODY);
        a.update(b"abc");
        let mut b = StreamDigest2::new(labels::ENV_STREAM_BODY);
        b.update(b"abc");
        let mut c = StreamDigest2::new(labels::ENV_BODY);
        c.update(b"abcd");
        let (a, b, c) = (a.finalize(), b.finalize(), c.finalize());
        assert_ne!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn digest2_separates_labels_and_part_boundaries() {
        let abc = digest2(labels::EK, &[b"abc".as_slice()]);
        assert_ne!(abc, digest2(labels::KEM, &[b"abc".as_slice()]));
        assert_ne!(
            abc,
            digest2(labels::EK, &[b"ab".as_slice(), b"c".as_slice()])
        );
        assert_ne!(
            digest2(labels::EK, &[b"ab".as_slice(), b"c".as_slice()]),
            digest2(labels::EK, &[b"a".as_slice(), b"bc".as_slice()])
        );
        assert_ne!(
            digest2(labels::EK, &[]),
            digest2(labels::EK, &[b"".as_slice()])
        );
        assert_ne!(abc[..32], abc[32..]);
    }

    #[test]
    fn ek_digest_is_digest2_under_the_ek_label() {
        assert_eq!(
            ek_digest(b"encapsulation key"),
            digest2(labels::EK, &[b"encapsulation key".as_slice()])
        );
    }

    #[test]
    fn ct_eq_compares_contents_and_lengths() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
        assert!(!ct_eq(b"", b"a"));
    }

    #[test]
    fn key_pair_bytes_round_trip_as_k_then_h() {
        let mut bytes = [0u8; 64];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap();
        }
        let pair = KeyPair::from_bytes(bytes);
        assert_eq!(pair.k[..], bytes[..32]);
        assert_eq!(pair.h[..], bytes[32..]);
        assert_eq!(*pair.to_bytes(), bytes);
    }

    #[test]
    fn key_pair_random_zero_comparison_and_zeroize() {
        let a = KeyPair::random().unwrap();
        let b = KeyPair::random().unwrap();
        assert_ne!(a, b);
        assert!(!a.is_zero());
        assert_eq!(a.clone(), a);
        assert!(KeyPair::zero().is_zero());
        let mut only_k = KeyPair::zero();
        only_k.k[31] = 1;
        assert!(!only_k.is_zero());
        let mut only_h = KeyPair::zero();
        only_h.h[0] = 1;
        assert!(!only_h.is_zero());
        assert_ne!(only_k, only_h);
        assert!(bool::from(a.ct_eq(&a.clone())));
        let mut c = a.clone();
        c.zeroize();
        assert!(c.is_zero());
    }

    #[test]
    fn key_pair_debug_redacts_both_halves() {
        let pair = KeyPair {
            k: [0xAA; 32],
            h: [0xBB; 32],
        };
        assert_eq!(
            format!("{pair:?}"),
            "KeyPair { k: <redacted>, h: <redacted> }"
        );
    }

    #[test]
    fn dkdf_matches_decision_1() {
        let mut rng = Drbg::new(b"dkdf formula");
        for len in [0usize, 1, 32, 64, 135, 136, 137, 500] {
            let key = rng.key_pair();
            let input = rng.bytes(len);
            for label in labels::ALL
                .iter()
                .filter(|l| !labels::COMMITMENT_LABELS.contains(l))
            {
                assert_eq!(
                    *dkdf(&key, &input, label),
                    ref_dual_prf(&key, &input, &input, label)
                );
            }
        }
    }

    #[test]
    fn dkdf_split_matches_its_definition_and_dkdf_on_equal_inputs() {
        let mut rng = Drbg::new(b"dkdf split");
        let key = rng.key_pair();
        let x_k: [u8; 32] = rng.array();
        let x_h: [u8; 32] = rng.array();
        let split = *dkdf_split(&key, &x_k, &x_h, labels::WEAVE_K);
        assert_eq!(split, ref_dual_prf(&key, &x_k, &x_h, labels::WEAVE_K));
        assert_eq!(
            *dkdf_split(&key, &x_k, &x_k, labels::RATCHET),
            *dkdf(&key, &x_k, labels::RATCHET)
        );
        assert_ne!(split, *dkdf_split(&key, &x_h, &x_k, labels::WEAVE_K));
        let mut x_k2 = x_k;
        flip(&mut x_k2, 77);
        assert_ne!(split, *dkdf_split(&key, &x_k2, &x_h, labels::WEAVE_K));
        let mut x_h2 = x_h;
        flip(&mut x_h2, 200);
        assert_ne!(split, *dkdf_split(&key, &x_k, &x_h2, labels::WEAVE_K));
    }

    #[test]
    fn dkdf_changes_when_any_input_label_or_key_half_changes() {
        let mut rng = Drbg::new(b"dkdf sensitivity");
        let key = rng.key_pair();
        let input = rng.bytes(40);
        let label = labels::RATCHET;
        let mut seen = HashSet::new();
        assert!(seen.insert(*dkdf(&key, &input, label)));
        for bit in 0..input.len() * 8 {
            let mut changed = input.clone();
            flip(&mut changed, bit);
            assert!(seen.insert(*dkdf(&key, &changed, label)), "input bit {bit}");
        }
        assert!(seen.insert(*dkdf(&key, &input[..39], label)));
        let mut longer = input.clone();
        longer.push(0);
        assert!(seen.insert(*dkdf(&key, &longer, label)));
        for other in labels::ALL
            .iter()
            .filter(|l| **l != label && !labels::COMMITMENT_LABELS.contains(l))
        {
            assert!(seen.insert(*dkdf(&key, &input, other)), "label {other}");
        }
        for bit in 0..256 {
            let mut k = key.clone();
            flip(&mut k.k, bit);
            assert!(seen.insert(*dkdf(&k, &input, label)), "k bit {bit}");
            let mut h = key.clone();
            flip(&mut h.h, bit);
            assert!(seen.insert(*dkdf(&h, &input, label)), "h bit {bit}");
        }
    }

    #[test]
    fn dkdf_with_one_half_zeroed_differs_from_the_other_construction_alone() {
        let mut rng = Drbg::new(b"dkdf half zeroed");
        let input = rng.bytes(48);
        let label = labels::STORAGE;

        let kmac_only = KeyPair {
            k: rng.array(),
            h: [0; 32],
        };
        let bare_kmac = ref_kmac256(&kmac_only.k, &input, label.as_bytes(), 32);
        assert_ne!(dkdf(&kmac_only, &input, label).to_vec(), bare_kmac);
        assert_eq!(
            *dkdf(&kmac_only, &input, label),
            ref_dual_prf(&kmac_only, &input, &input, label)
        );

        let hmac_only = KeyPair {
            k: [0; 32],
            h: rng.array(),
        };
        let bare_hmac = ref_hmac_sha512(
            &hmac_only.h,
            &[ref_lp(label.as_bytes()), input.clone()].concat(),
        );
        assert_ne!(
            dkdf(&hmac_only, &input, label).to_vec(),
            bare_hmac[..32].to_vec()
        );
        assert_eq!(
            *dkdf(&hmac_only, &input, label),
            ref_dual_prf(&hmac_only, &input, &input, label)
        );

        let zero = KeyPair::zero();
        let z = *dkdf(&zero, &input, label);
        assert_ne!(z, [0u8; 32]);
        assert_ne!(z, *dkdf(&zero, &input[1..], label));
        assert_ne!(z, *dkdf(&kmac_only, &input, label));
        assert_ne!(z, *dkdf(&hmac_only, &input, label));
    }

    #[test]
    fn dkdf_pair_derives_its_halves_under_suffixed_labels() {
        let mut rng = Drbg::new(b"dkdf pair");
        let key = rng.key_pair();
        let input = rng.bytes(20);
        let pair = dkdf_pair(&key, &input, labels::WINDOW);
        assert_eq!(pair.k, *dkdf(&key, &input, "ABRI-WINDOW-v3-K"));
        assert_eq!(pair.h, *dkdf(&key, &input, "ABRI-WINDOW-v3-H"));
        assert_ne!(pair.k, pair.h);
        assert_ne!(pair.k, *dkdf(&key, &input, labels::WINDOW));
        assert_ne!(pair, dkdf_pair(&key, &input, labels::STORAGE));
        assert_ne!(pair, dkdf_pair(&key, &input[1..], labels::WINDOW));
        let mut other = key.clone();
        flip(&mut other.h, 5);
        assert_ne!(pair, dkdf_pair(&other, &input, labels::WINDOW));
    }

    #[test]
    fn dcommit_matches_decision_3() {
        let mut rng = Drbg::new(b"dcommit formula");
        let key = rng.key_pair();
        let c = dcommit(&key, labels::COMMIT);
        let k_label = format!("{}-K", labels::COMMIT);
        let h_label = format!("{}-H", labels::COMMIT);
        assert_eq!(
            c[..32].to_vec(),
            ref_kmac256(&key.k, b"", k_label.as_bytes(), 32)
        );
        assert_eq!(
            c[32..].to_vec(),
            ref_hmac_sha512(&key.h, &ref_lp(h_label.as_bytes()))[..32].to_vec()
        );
    }

    #[test]
    fn dcommit_halves_see_only_their_own_key_half() {
        let mut rng = Drbg::new(b"dcommit separation");
        let key = rng.key_pair();
        let base = dcommit(&key, labels::COMMIT);
        // Changing the KMAC half changes only the KMAC part of the commitment, and changing the
        // HMAC half changes only the HMAC part: neither construction receives the other half.
        let mut k = key.clone();
        flip(&mut k.k, 0);
        let ck = dcommit(&k, labels::COMMIT);
        assert_ne!(ck[..32], base[..32]);
        assert_eq!(ck[32..], base[32..]);
        let mut h = key.clone();
        flip(&mut h.h, 255);
        let ch = dcommit(&h, labels::COMMIT);
        assert_eq!(ch[..32], base[..32]);
        assert_ne!(ch[32..], base[32..]);
        // The label enters both halves.
        let cl = dcommit(&key, labels::AUTH);
        assert_ne!(cl[..32], base[..32]);
        assert_ne!(cl[32..], base[32..]);
    }

    #[test]
    fn dcommit_is_not_a_derivation_output() {
        // The commitment halves are the KMAC part of dkdf under "<label>-K" and the HMAC part of
        // dkdf under "<label>-H"; no derivation under the commitment label equals a half or the
        // XOR of the halves, and the full derivation under "<label>-K" differs from the KMAC
        // half because it adds the HMAC part.
        let mut rng = Drbg::new(b"dcommit relation");
        let key = rng.key_pair();
        let c = dcommit(&key, labels::COMMIT);
        let mut x = [0u8; 32];
        for (i, o) in x.iter_mut().enumerate() {
            *o = c[i] ^ c[32 + i];
        }
        let d = dual_prf(&key, b"", b"", labels::COMMIT);
        assert_ne!(*d, x);
        assert_ne!(c[..32], d[..]);
        assert_ne!(c[32..], d[..]);
        let k_label = format!("{}-K", labels::COMMIT);
        let h_label = format!("{}-H", labels::COMMIT);
        assert_ne!(c[..32], dual_prf(&key, b"", b"", &k_label)[..]);
        assert_ne!(c[32..], dual_prf(&key, b"", b"", &h_label)[..]);
        // The public derivations refuse every one of these labels, in every build.
        for (input, label) in [
            (&b""[..], labels::COMMIT.to_string()),
            (&b"x"[..], labels::COMMIT.to_string()),
            (&b""[..], k_label.clone()),
            (&b""[..], h_label.clone()),
        ] {
            let l = label.clone();
            assert!(std::panic::catch_unwind(move || dkdf(&KeyPair::zero(), input, &l)).is_err());
            assert!(
                std::panic::catch_unwind(move || dkdf_pair(&KeyPair::zero(), input, &label))
                    .is_err()
            );
        }
    }

    /// Report 1 item 7: a registered label followed by -K or -H is reserved when the input is
    /// empty (it would reproduce a half of `dcommit` or of `dkdf_pair` under that label), for
    /// every registered label, and still usable with a non-empty input.
    #[test]
    fn reserved_derivation_labels_are_refused_with_an_empty_input() {
        for label in labels::ALL {
            for suffix in [labels::PAIR_K_SUFFIX, labels::PAIR_H_SUFFIX] {
                let derived = format!("{label}{suffix}");
                assert!(labels::is_reserved_derivation(&derived), "{derived}");
                let d = derived.clone();
                assert!(
                    std::panic::catch_unwind(move || dkdf(&KeyPair::zero(), b"", &d)).is_err(),
                    "{derived}"
                );
                let d = derived.clone();
                assert!(
                    std::panic::catch_unwind(move || dkdf_pair(&KeyPair::zero(), b"", &d)).is_err(),
                    "{derived}"
                );
                if !labels::COMMITMENT_LABELS.contains(label) {
                    let _ = dkdf(&KeyPair::zero(), b"x", &derived);
                }
            }
            assert!(!labels::is_reserved_derivation(label));
        }
        // dkdf_pair under a registered label with an empty input stays allowed (the storage
        // secret uses it); it is the commitment label alone that is refused.
        let _ = dkdf_pair(&KeyPair::zero(), b"", labels::STORAGE_SECRET);
    }

    #[derive(Clone)]
    struct Fixture {
        ss: Vec<Vec<u8>>,
        ct: Vec<Vec<u8>>,
        ekd: Vec<[u8; 64]>,
        header: Vec<u8>,
        secret: KeyPair,
    }

    impl Fixture {
        fn new(n: usize) -> Self {
            let mut rng = Drbg::new(b"weave fixture");
            let ss: Vec<Vec<u8>> = (0..n).map(|i| rng.bytes(24 + 8 * i)).collect();
            let ct: Vec<Vec<u8>> = (0..n).map(|i| rng.bytes(97 + 50 * i)).collect();
            let ekd: Vec<[u8; 64]> = (0..n).map(|i| ek_digest(&rng.bytes(64 + i))).collect();
            Self {
                ss,
                ct,
                ekd,
                header: rng.bytes(64),
                secret: rng.key_pair(),
            }
        }

        fn strands(&self) -> Vec<WeaveStrand<'_>> {
            self.ss
                .iter()
                .zip(&self.ct)
                .zip(&self.ekd)
                .map(|((s, c), e)| (s.as_slice(), c.as_slice(), e))
                .collect()
        }

        fn weave(&self) -> KeyPair {
            weave(&self.secret, &self.header, &self.strands())
        }
    }

    #[test]
    fn weave_matches_decision_2() {
        let f = Fixture::new(4);
        let strands = f.strands();
        let t = ref_transcript(&f.header, &strands);
        let k1: [u8; 32] = Sha3_256::digest(&t).as_slice().try_into().unwrap();
        let k2: [u8; 32] = Sha512_256::digest(&t).as_slice().try_into().unwrap();
        let (d1, d2) = weave_digests(&f.header, &strands);
        assert_eq!(*d1, k1);
        assert_eq!(*d2, k2);
        let w = f.weave();
        assert_eq!(w.k, ref_dual_prf(&f.secret, &k1, &k2, labels::WEAVE_K));
        assert_eq!(w.h, ref_dual_prf(&f.secret, &k1, &k2, labels::WEAVE_H));
        assert_ne!(w.k, w.h);
    }

    #[test]
    fn weave_is_order_sensitive() {
        let f = Fixture::new(3);
        let base = f.weave();
        let strands = f.strands();
        for (i, j) in [(0, 1), (0, 2), (1, 2)] {
            let mut swapped = strands.clone();
            swapped.swap(i, j);
            assert_ne!(
                weave(&f.secret, &f.header, &swapped),
                base,
                "swap {i} and {j}"
            );
        }
        let reversed: Vec<WeaveStrand<'_>> = strands.iter().rev().copied().collect();
        assert_ne!(weave(&f.secret, &f.header, &reversed), base);
    }

    #[test]
    fn weave_binds_every_byte_of_every_ss_ct_and_ekd() {
        let f = Fixture::new(4);
        let mut seen = HashSet::new();
        assert!(seen.insert(*f.weave().to_bytes()));
        for i in 0..4 {
            for b in 0..f.ss[i].len() {
                let mut g = f.clone();
                g.ss[i][b] ^= 1 << (b % 8);
                assert!(seen.insert(*g.weave().to_bytes()), "ss {i} byte {b}");
            }
            for b in 0..f.ct[i].len() {
                let mut g = f.clone();
                g.ct[i][b] ^= 1 << (b % 8);
                assert!(seen.insert(*g.weave().to_bytes()), "ct {i} byte {b}");
            }
            for b in 0..64 {
                let mut g = f.clone();
                g.ekd[i][b] ^= 1 << (b % 8);
                assert!(seen.insert(*g.weave().to_bytes()), "ekd {i} byte {b}");
            }
        }
        let mut g = f.clone();
        g.header[10] ^= 4;
        assert!(seen.insert(*g.weave().to_bytes()), "header core");
        let strands = f.strands();
        assert!(
            seen.insert(*weave(&f.secret, &f.header, &strands[..3]).to_bytes()),
            "strand removed"
        );
        let mut more = strands.clone();
        more.push(strands[0]);
        assert!(
            seen.insert(*weave(&f.secret, &f.header, &more).to_bytes()),
            "strand added"
        );
    }

    #[test]
    fn weave_length_prefixes_keep_fields_apart() {
        let secret = KeyPair::zero();
        let ekd = ek_digest(b"ek");
        let a = weave(
            &secret,
            b"hdr",
            &[(b"abc".as_slice(), b"d".as_slice(), &ekd)],
        );
        let b = weave(
            &secret,
            b"hdr",
            &[(b"ab".as_slice(), b"cd".as_slice(), &ekd)],
        );
        assert_ne!(a, b);
    }

    #[test]
    fn the_weave_transcript_is_injective_in_the_header() {
        // Header "hdr" with one strand, versus a header that already contains that strand's
        // encoding and no strands. On 0.1.3 both transcripts are the same byte string.
        let ekd = ek_digest(b"ek");
        let (ss, ct) = (b"abc".as_slice(), b"d".as_slice());
        let mut folded = b"hdr".to_vec();
        folded.extend(lp(ss));
        folded.extend(lp(ct));
        folded.extend(lp(&ekd[..]));
        let a = weave_digests(b"hdr", &[(ss, ct, &ekd)]);
        let b = weave_digests(&folded, &[]);
        assert_ne!((&a.0[..], &a.1[..]), (&b.0[..], &b.1[..]));
    }

    #[test]
    fn weave_depends_on_both_secret_halves() {
        let f = Fixture::new(2);
        let base = f.weave();
        let mut g = f.clone();
        flip(&mut g.secret.k, 25);
        assert_ne!(g.weave(), base);
        let mut g = f.clone();
        flip(&mut g.secret.h, 241);
        assert_ne!(g.weave(), base);
    }

    #[test]
    fn weave_at_first_contact_uses_the_zero_secret() {
        let mut f = Fixture::new(2);
        let keyed = f.weave();
        f.secret = KeyPair::zero();
        let first = f.weave();
        assert_eq!(first, f.weave());
        assert_ne!(first, keyed);
        assert!(!first.is_zero());
        assert_ne!(first.k, first.h);
    }
}

#[cfg(test)]
mod try_label_tests {
    use super::*;

    #[test]
    fn fallible_derivations_refuse_without_panicking() {
        let key = KeyPair::zero();
        let long = "L".repeat(labels::MAX_LEN + 1);
        assert!(matches!(
            try_dkdf(&key, b"x", &long),
            Err(Error::InvalidLabel(_))
        ));
        assert!(matches!(
            try_dkdf_split(&key, &[0; HALF_LEN], &[0; HALF_LEN], &long),
            Err(Error::InvalidLabel(_))
        ));
        let near = "L".repeat(labels::MAX_LEN - 1);
        assert!(matches!(
            try_dkdf_pair(&key, b"x", &near),
            Err(Error::InvalidLabel(_))
        ));
        for c in labels::COMMITMENT_LABELS {
            assert!(matches!(
                try_dkdf(&key, b"x", c),
                Err(Error::InvalidLabel(_))
            ));
        }
        let reserved = [labels::STORAGE, labels::PAIR_K_SUFFIX].concat();
        assert!(matches!(
            try_dkdf(&key, b"", &reserved),
            Err(Error::InvalidLabel(_))
        ));
    }

    #[test]
    fn fallible_derivations_match_the_infallible_ones() {
        let key = KeyPair::zero();
        assert_eq!(
            *try_dkdf(&key, b"in", labels::STORAGE).unwrap(),
            *dkdf(&key, b"in", labels::STORAGE)
        );
        assert_eq!(
            try_dkdf_pair(&key, b"in", labels::WINDOW).unwrap(),
            dkdf_pair(&key, b"in", labels::WINDOW)
        );
    }
}
