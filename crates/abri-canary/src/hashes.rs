// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Hash targets derived under the other hash family.
//!
//! A SHA-2 target is the leading part of `SHAKE256(seed)` and a SHA-3 target is the leading part
//! of `SHA-512(seed)`, where the seed is derived from a public label. The target therefore is
//! not the output of the function it guards on any input anyone knows, and a preimage of it is
//! a preimage break of the guarded function. Reduced targets keep only the first `bits` bits,
//! which lets a ladder calibrate attacks on a weakened instance.

use abri_core::{lp, Error, Result};
use sha2::Digest as _;
use shake::{ExtendableOutput, Update, XofReader};

use crate::labels;

/// Hash function guarded by a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HashFn {
    /// SHA-256 (SHA-2 family).
    Sha256,
    /// SHA-512 (SHA-2 family).
    Sha512,
    /// SHA3-256 (SHA-3 family).
    Sha3_256,
    /// SHA3-512 (SHA-3 family).
    Sha3_512,
}

/// Hash family of a function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HashFamily {
    /// SHA-2.
    Sha2,
    /// SHA-3 and SHAKE.
    Sha3,
}

impl HashFn {
    /// Every guarded function.
    pub const ALL: [HashFn; 4] = [
        HashFn::Sha256,
        HashFn::Sha512,
        HashFn::Sha3_256,
        HashFn::Sha3_512,
    ];

    /// Returns the stable one-byte code.
    pub const fn code(self) -> u8 {
        match self {
            HashFn::Sha256 => 1,
            HashFn::Sha512 => 2,
            HashFn::Sha3_256 => 3,
            HashFn::Sha3_512 => 4,
        }
    }

    /// Returns the function with `code`.
    pub const fn from_code(code: u8) -> Option<HashFn> {
        match code {
            1 => Some(HashFn::Sha256),
            2 => Some(HashFn::Sha512),
            3 => Some(HashFn::Sha3_256),
            4 => Some(HashFn::Sha3_512),
            _ => None,
        }
    }

    /// Returns the canonical name.
    pub const fn name(self) -> &'static str {
        match self {
            HashFn::Sha256 => "SHA-256",
            HashFn::Sha512 => "SHA-512",
            HashFn::Sha3_256 => "SHA3-256",
            HashFn::Sha3_512 => "SHA3-512",
        }
    }

    /// Returns the family of the function.
    pub const fn family(self) -> HashFamily {
        match self {
            HashFn::Sha256 | HashFn::Sha512 => HashFamily::Sha2,
            HashFn::Sha3_256 | HashFn::Sha3_512 => HashFamily::Sha3,
        }
    }

    /// Returns the digest length in bytes.
    pub const fn digest_len(self) -> usize {
        match self {
            HashFn::Sha256 | HashFn::Sha3_256 => 32,
            HashFn::Sha512 | HashFn::Sha3_512 => 64,
        }
    }

    /// Hashes `data` with the primary engine (the RustCrypto `sha2` and `sha3` crates).
    pub fn digest_primary(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashFn::Sha256 => sha2::Sha256::digest(data).to_vec(),
            HashFn::Sha512 => sha2::Sha512::digest(data).to_vec(),
            HashFn::Sha3_256 => sha3::Sha3_256::digest(data).to_vec(),
            HashFn::Sha3_512 => sha3::Sha3_512::digest(data).to_vec(),
        }
    }

    /// Hashes `data` with the second engine (the verified libcrux implementations).
    pub fn digest_second(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashFn::Sha256 => libcrux_sha2::sha256(data).to_vec(),
            HashFn::Sha512 => libcrux_sha2::sha512(data).to_vec(),
            HashFn::Sha3_256 => libcrux_sha3::sha256(data).to_vec(),
            HashFn::Sha3_512 => libcrux_sha3::sha512(data).to_vec(),
        }
    }
}

/// Returns `out_len` bytes of SHAKE256 over `data`, computed by the primary engine.
pub fn shake256_primary(data: &[u8], out_len: usize) -> Vec<u8> {
    let mut hasher = shake::Shake256::default();
    hasher.update(data);
    let mut reader = hasher.finalize_xof();
    let mut out = vec![0u8; out_len];
    reader.read(&mut out);
    out
}

/// Returns `out_len` bytes of SHAKE256 over `data`, computed by the second engine (libcrux).
pub fn shake256_second(data: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = vec![0u8; out_len];
    libcrux_sha3::shake256_ema(&mut out, data);
    out
}

/// Returns the seed `lp(HASH) || lp(subject) || lp(label)` from which a target is derived.
pub fn seed(subject: &str, label: &str) -> Vec<u8> {
    let mut s = lp(labels::HASH.as_bytes());
    s.extend_from_slice(&lp(subject.as_bytes()));
    s.extend_from_slice(&lp(label.as_bytes()));
    s
}

/// Checks that `bits` is a usable target width for `hash`.
fn check_bits(hash: HashFn, bits: u16) -> Result<()> {
    if bits < 16 || usize::from(bits) > hash.digest_len() * 8 {
        return Err(Error::NonCanonical("hash target width"));
    }
    Ok(())
}

/// Keeps the first `bits` bits of `digest` and clears the rest.
fn truncate_bits(digest: &[u8], bits: u16) -> Vec<u8> {
    let bytes = usize::from(bits).div_ceil(8);
    let mut out = digest[..bytes].to_vec();
    let rem = bits % 8;
    if rem != 0 {
        let last = out.len() - 1;
        out[last] &= 0xFFu8 << (8 - rem);
    }
    out
}

/// Derives the public target of `hash` for `label`, truncated to `bits` bits, under the other
/// hash family.
///
/// A SHA-2 function receives a prefix of `SHAKE256(seed)` and a SHA-3 function a prefix of
/// `SHA-512(seed)`.
///
/// # Errors
///
/// Returns [`Error::NonCanonical`] when `bits` is below 16 or above the digest length.
pub fn derive_target(hash: HashFn, bits: u16, label: &str) -> Result<Vec<u8>> {
    check_bits(hash, bits)?;
    let seed = seed(hash.name(), label);
    let full = match hash.family() {
        HashFamily::Sha2 => shake256_primary(&seed, hash.digest_len()),
        HashFamily::Sha3 => HashFn::Sha512.digest_primary(&seed),
    };
    Ok(truncate_bits(&full, bits))
}

/// Derives the same target with the second engines; used to cross-check [`derive_target`].
///
/// # Errors
///
/// Returns [`Error::NonCanonical`] when `bits` is below 16 or above the digest length.
pub fn derive_target_second(hash: HashFn, bits: u16, label: &str) -> Result<Vec<u8>> {
    check_bits(hash, bits)?;
    let seed = seed(hash.name(), label);
    let full = match hash.family() {
        HashFamily::Sha2 => shake256_second(&seed, hash.digest_len()),
        HashFamily::Sha3 => HashFn::Sha512.digest_second(&seed),
    };
    Ok(truncate_bits(&full, bits))
}

/// Returns true when the first `bits` bits of `hash(preimage)` equal `target`, using the primary
/// engine when `second` is false and the libcrux engine otherwise.
pub fn matches(hash: HashFn, bits: u16, target: &[u8], preimage: &[u8], second: bool) -> bool {
    if check_bits(hash, bits).is_err() || target.len() != usize::from(bits).div_ceil(8) {
        return false;
    }
    let d = if second {
        hash.digest_second(preimage)
    } else {
        hash.digest_primary(preimage)
    };
    abri_core::ct_eq(&truncate_bits(&d, bits), target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engines_agree_on_every_function_and_on_shake() {
        for h in HashFn::ALL {
            for msg in [&b""[..], b"abc", &[7u8; 300]] {
                assert_eq!(h.digest_primary(msg), h.digest_second(msg), "{}", h.name());
            }
        }
        for n in [16, 32, 64, 200] {
            assert_eq!(shake256_primary(b"abc", n), shake256_second(b"abc", n));
        }
    }

    #[test]
    fn known_answers() {
        assert_eq!(
            HashFn::Sha256.digest_primary(b"abc")[..4],
            [0xba, 0x78, 0x16, 0xbf]
        );
        assert_eq!(
            HashFn::Sha3_256.digest_primary(b"abc")[..4],
            [0x3a, 0x98, 0x5d, 0xa7]
        );
        // SHAKE256("") begins 46b9dd2b.
        assert_eq!(shake256_primary(b"", 4), [0x46, 0xb9, 0xdd, 0x2b]);
    }

    #[test]
    fn targets_come_from_the_other_family_and_are_cross_checked() {
        for h in HashFn::ALL {
            let t = derive_target(h, (h.digest_len() * 8) as u16, "label").unwrap();
            assert_eq!(t.len(), h.digest_len());
            assert_eq!(
                t,
                derive_target_second(h, (h.digest_len() * 8) as u16, "label").unwrap()
            );
        }
        // SHA-2 target equals SHAKE256 of the seed; SHA-3 target equals SHA-512 of the seed.
        let s = seed("SHA-256", "x");
        assert_eq!(
            derive_target(HashFn::Sha256, 256, "x").unwrap(),
            shake256_primary(&s, 32)
        );
        let s = seed("SHA3-512", "x");
        assert_eq!(
            derive_target(HashFn::Sha3_512, 512, "x").unwrap(),
            HashFn::Sha512.digest_primary(&s)
        );
        assert_ne!(
            derive_target(HashFn::Sha256, 256, "x").unwrap(),
            derive_target(HashFn::Sha256, 256, "y").unwrap()
        );
    }

    #[test]
    fn truncation_masks_trailing_bits() {
        let t = derive_target(HashFn::Sha256, 20, "x").unwrap();
        assert_eq!(t.len(), 3);
        assert_eq!(t[2] & 0x0F, 0);
        assert!(derive_target(HashFn::Sha256, 8, "x").is_err());
        assert!(derive_target(HashFn::Sha256, 257, "x").is_err());
    }

    #[test]
    fn reduced_target_can_be_brute_forced_and_wrong_input_fails() {
        let t = derive_target(HashFn::Sha256, 16, "calibration").unwrap();
        let hit = (0u32..)
            .map(|i| i.to_be_bytes())
            .find(|p| matches(HashFn::Sha256, 16, &t, p, false))
            .unwrap();
        assert!(matches(HashFn::Sha256, 16, &t, &hit, true));
        let mut other = hit;
        other[0] ^= 1;
        let _ = other;
        assert!(!matches(HashFn::Sha256, 16, &t[..1], &hit, false));
        let full = derive_target(HashFn::Sha256, 256, "calibration").unwrap();
        assert!(!matches(HashFn::Sha256, 256, &full, &hit, false));
    }
}
