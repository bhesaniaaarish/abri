// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Pre-hash functions.
//!
//! The dual pre-hash `SHA-512(M) || SHA3-512(M)` collides only when both SHA-512 and SHA3-512
//! collide on the same pair of messages. Operational signatures pass it to RFC 10073 as the
//! message and authority signatures place it in their message representative.

use sha2::{Digest, Sha512};
use sha3::Sha3_512;

/// Length of a SHA-512 or SHA3-512 digest.
pub const DIGEST_LEN: usize = 64;

/// Length of the dual pre-hash.
pub const DUAL_PREHASH_LEN: usize = 128;

/// Returns `SHA-512(msg)`.
pub fn sha512(msg: &[u8]) -> [u8; DIGEST_LEN] {
    let mut out = [0u8; DIGEST_LEN];
    out.copy_from_slice(&Sha512::digest(msg));
    out
}

/// Returns `SHA3-512(msg)`.
pub fn sha3_512(msg: &[u8]) -> [u8; DIGEST_LEN] {
    let mut out = [0u8; DIGEST_LEN];
    out.copy_from_slice(&Sha3_512::digest(msg));
    out
}

/// Returns the 128-byte dual digest `SHA-512(msg) || SHA3-512(msg)`.
pub fn dual_prehash(msg: &[u8]) -> [u8; DUAL_PREHASH_LEN] {
    let mut out = [0u8; DUAL_PREHASH_LEN];
    out[..DIGEST_LEN].copy_from_slice(&sha512(msg));
    out[DIGEST_LEN..].copy_from_slice(&sha3_512(msg));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::hex;

    // FIPS 180-4 and FIPS 202 examples for "abc", and the PH(M) value of RFC 10073 Appendix D.
    const SHA512_ABC: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                              2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
    const SHA3_512_ABC: &str = "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
                                10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0";
    const SHA512_0_9: &str = "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f\
                              202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533";

    #[test]
    fn known_answers() {
        assert_eq!(sha512(b"abc").to_vec(), hex(SHA512_ABC));
        assert_eq!(sha3_512(b"abc").to_vec(), hex(SHA3_512_ABC));
        assert_eq!(
            sha512(&hex("00010203040506070809")).to_vec(),
            hex(SHA512_0_9)
        );
        let dual = dual_prehash(b"abc");
        assert_eq!(dual[..64].to_vec(), hex(SHA512_ABC));
        assert_eq!(dual[64..].to_vec(), hex(SHA3_512_ABC));
        assert_ne!(dual_prehash(b"abd"), dual);
    }
}
