// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Error type shared by `abri-core` and by implementations of its traits.
//!
//! Messages carry only lengths, codes, algorithm names and fixed descriptions. They never
//! contain key material, shared secrets, plaintext or any other secret byte.

use crate::alg::AlgId;

/// Errors raised by `abri-core` and by implementations of [`crate::traits`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The input ended before a field could be read completely.
    #[error("truncated input: {needed} bytes needed, {remaining} remaining")]
    Truncated {
        /// Number of bytes the field required.
        needed: usize,
        /// Number of bytes left in the input.
        remaining: usize,
    },
    /// Bytes remained after the last expected field.
    #[error("{0} trailing bytes after the last field")]
    TrailingBytes(usize),
    /// A field holds a value that has no canonical meaning.
    #[error("non-canonical encoding: {0}")]
    NonCanonical(&'static str),
    /// An input has the wrong length.
    #[error("invalid length for {what}: expected {expected} bytes, got {actual}")]
    InvalidLength {
        /// Description of the input.
        what: &'static str,
        /// Required length in bytes.
        expected: usize,
        /// Length received in bytes.
        actual: usize,
    },
    /// An algorithm code is not assigned.
    #[error("unknown algorithm code {0:#06x}")]
    UnknownAlgorithm(u16),
    /// An algorithm state code is not assigned.
    #[error("unknown algorithm state code {0}")]
    UnknownState(u8),
    /// The algorithm is not available in this build or for this operation.
    #[error("algorithm {0} is not supported here")]
    Unsupported(AlgId),
    /// A public, encapsulation or verifying key failed validation.
    #[error("invalid public key")]
    InvalidPublicKey,
    /// A secret, signing or decapsulation key failed validation.
    #[error("invalid secret key")]
    InvalidSecretKey,
    /// A ciphertext failed validation or decapsulation.
    #[error("invalid ciphertext")]
    InvalidCiphertext,
    /// A signature did not verify.
    #[error("signature verification failed")]
    VerificationFailed,
    /// The operating system random number generator failed.
    #[error("operating system randomness is unavailable")]
    Random,
    /// A cryptographic backend reported a failure; the text is a fixed description.
    #[error("cryptographic backend failure: {0}")]
    Backend(&'static str),
    /// A derivation label is refused (too long, a commitment label, or reserved for derived
    /// pairs and commitments); the text is a fixed description.
    #[error("invalid derivation label: {0}")]
    InvalidLabel(&'static str),
}

/// Result type that uses [`Error`].
pub type Result<T> = core::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_carry_only_lengths_codes_and_names() {
        assert_eq!(
            Error::Truncated {
                needed: 4,
                remaining: 1
            }
            .to_string(),
            "truncated input: 4 bytes needed, 1 remaining"
        );
        assert_eq!(
            Error::TrailingBytes(3).to_string(),
            "3 trailing bytes after the last field"
        );
        assert_eq!(
            Error::UnknownAlgorithm(0x0abc).to_string(),
            "unknown algorithm code 0x0abc"
        );
        assert_eq!(
            Error::Unsupported(AlgId::Hqc5).to_string(),
            "algorithm HQC-5 is not supported here"
        );
        assert_eq!(
            Error::InvalidLength {
                what: "ciphertext",
                expected: 1088,
                actual: 1087
            }
            .to_string(),
            "invalid length for ciphertext: expected 1088 bytes, got 1087"
        );
    }
}
