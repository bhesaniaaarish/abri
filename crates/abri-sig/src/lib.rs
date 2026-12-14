// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Signatures of break-survivable cryptography (working name `abri`).
//!
//! Components, each implementing [`abri_core::SigComponent`] (wrap one in [`ComponentScheme`]
//! to use it where a [`SignatureScheme`] is expected):
//!
//! * [`MlDsa`]: ML-DSA-65 and ML-DSA-87 (FIPS 204) on RustCrypto `ml-dsa`, optionally twinned
//!   with Cryspen `libcrux-ml-dsa` so that any disagreement fails closed;
//! * [`EcdsaP384`]: ECDSA over P-384 with SHA-384, hedged RFC 6979 nonces and strict DER;
//! * [`SlhDsa`]: SLH-DSA-SHA2-128s, SLH-DSA-SHA2-256s, SLH-DSA-SHAKE-128s and
//!   SLH-DSA-SHAKE-256s (FIPS 205);
//! * [`LmsOneTime`] and [`LmsOneTimeKey`]: single-tree LMS (RFC 8554, LMS_SHA256_M32_H5 with
//!   LMOTS_SHA256_N32_W8) whose private key signs once and is zeroized.
//!
//! Composites:
//!
//! * [`OperationalComposite`]: RFC 10073 id-MLDSA65-ECDSA-P384-SHA512 and
//!   id-MLDSA87-ECDSA-P384-SHA512. Its `sign` and `verify` pass the 128-byte dual digest
//!   `SHA-512(M) || SHA3-512(M)` to RFC 10073 as the message; `rfc10073_sign` and
//!   `rfc10073_verify` are the RFC algorithms over `M` itself;
//! * [`AuthorityComposite`]: ML-DSA, SLH-DSA and ECDSA P-384 over the message representative
//!   `"ABRI-AUTH-v1" || Label || len(ctx) || ctx || SHA-512(M) || SHA3-512(M)`;
//! * [`batch`]: batch signatures over a dual-hash Merkle tree whose leaves and nodes are
//!   [`abri_core::digest2`] values, with RFC 9162 inclusion proofs.
//!
//! Every component of a composite must verify. Every signer verifies its own signature before
//! releasing it, as a guard against faults. The crate performs no network access, contains no
//! unsafe code and draws randomness only from the operating system.
//!
//! # Stack use
//!
//! In unoptimized builds ML-DSA and SLH-DSA need up to 1 MiB of stack per call, which fits the
//! 2 MiB default of spawned threads. LMS key generation and signing need up to 2 MiB and run
//! on an internal worker thread with an 8 MiB stack.
//!
//! Part of Abri by Aarish Bhesania: encryption that survives quantum and AI attacks.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod authority;
pub mod batch;
pub mod composite;
pub mod ecdsa_p384;
pub mod labels;
pub mod lms;
pub mod mldsa;
pub mod prehash;
pub mod scheme;
pub mod slhdsa;

pub use authority::{AuthorityComposite, AuthorityParts, AuthoritySuite};
pub use batch::{BatchProof, BatchSignature, BatchTree, SignedBatch};
pub use composite::{OperationalAlg, OperationalComposite};
pub use ecdsa_p384::EcdsaP384;
pub use lms::{LmsOneTime, LmsOneTimeKey};
pub use mldsa::{MlDsa, MlDsaEngine, MlDsaImpl, MlDsaLevel};
pub use prehash::{dual_prehash, DUAL_PREHASH_LEN};
pub use scheme::{ComponentScheme, SignatureScheme};
pub use slhdsa::{SlhDsa, SlhDsaParam};

pub use abri_core::{Error, Result, SigComponent};

/// Longest context string accepted by every component and composite (FIPS 204, FIPS 205 and
/// RFC 10073 encode its length in one byte).
pub const MAX_CONTEXT_LEN: usize = 255;

/// Text of the [`Error::Backend`] value returned when the two ML-DSA engines of a twin
/// disagree. A disagreement always fails closed.
pub const TWIN_DISAGREEMENT: &str = "ML-DSA twin engines disagree";

/// Text of the [`Error::Backend`] value returned when a freshly made signature fails its own
/// verification, which points to a fault or a corrupted signing key.
pub const SELF_CHECK_FAILED: &str = "signature failed verification before release";

/// Returns true when `err` reports a disagreement between the two ML-DSA engines.
pub fn is_twin_disagreement(err: &Error) -> bool {
    matches!(err, Error::Backend(text) if *text == TWIN_DISAGREEMENT)
}

/// Fills a zeroizing array from the operating system random number generator.
pub(crate) fn os_random<const N: usize>() -> Result<zeroize::Zeroizing<[u8; N]>> {
    let mut out = zeroize::Zeroizing::new([0u8; N]);
    getrandom::fill(&mut out[..]).map_err(|_| Error::Random)?;
    Ok(out)
}

/// Returns the context length as one byte, or an error when it exceeds [`MAX_CONTEXT_LEN`].
pub(crate) fn check_ctx(ctx: &[u8]) -> Result<u8> {
    u8::try_from(ctx.len()).map_err(|_| Error::InvalidLength {
        what: "context string",
        expected: MAX_CONTEXT_LEN,
        actual: ctx.len(),
    })
}

/// Rejects a non-empty context for an algorithm that has no context input.
pub(crate) fn reject_ctx(ctx: &[u8], what: &'static str) -> Result<()> {
    if ctx.is_empty() {
        Ok(())
    } else {
        Err(Error::InvalidLength {
            what,
            expected: 0,
            actual: ctx.len(),
        })
    }
}

#[cfg(test)]
pub(crate) mod test_util {
    /// Decodes a hexadecimal string, ignoring ASCII whitespace.
    pub(crate) fn hex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert!(
            digits.len().is_multiple_of(2),
            "odd number of hexadecimal digits"
        );
        digits
            .chunks(2)
            .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers_check_context_lengths() {
        assert_eq!(check_ctx(&[0u8; 255]).unwrap(), 255);
        assert_eq!(check_ctx(b"").unwrap(), 0);
        assert!(matches!(
            check_ctx(&[0u8; 256]),
            Err(Error::InvalidLength { actual: 256, .. })
        ));
        assert!(reject_ctx(b"", "x").is_ok());
        assert!(matches!(
            reject_ctx(b"a", "x"),
            Err(Error::InvalidLength { expected: 0, .. })
        ));
        assert!(is_twin_disagreement(&Error::Backend(TWIN_DISAGREEMENT)));
        assert!(!is_twin_disagreement(&Error::Backend(SELF_CHECK_FAILED)));
        assert!(!is_twin_disagreement(&Error::VerificationFailed));
        let a = os_random::<32>().unwrap();
        let b = os_random::<32>().unwrap();
        assert_ne!(*a, *b);
    }
}
