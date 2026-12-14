// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Labels and fixed constants of the signature layer.
//!
//! The RFC 10073 prefix, labels and object identifiers are external constants reproduced byte
//! for byte from RFC 10073 (Sections 2.2 and 6). The `ABRI-` labels belong to this library and
//! are registered in [`abri_core::labels`].

/// RFC 10073 prefix, the ASCII string `CompositeAlgorithmSignatures2025` (RFC 10073 Section 2.2,
/// hex `436F6D706F73697465416C676F726974686D5369676E61747572657332303235`).
pub const RFC10073_PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// RFC 10073 label of id-MLDSA65-ECDSA-P384-SHA512 (RFC 10073 Section 6).
pub const COMPSIG_MLDSA65_ECDSA_P384_SHA512: &str = "COMPSIG-MLDSA65-ECDSA-P384-SHA512";

/// RFC 10073 label of id-MLDSA87-ECDSA-P384-SHA512 (RFC 10073 Section 6).
pub const COMPSIG_MLDSA87_ECDSA_P384_SHA512: &str = "COMPSIG-MLDSA87-ECDSA-P384-SHA512";

/// Object identifier of id-MLDSA65-ECDSA-P384-SHA512, in dotted form.
pub const OID_MLDSA65_ECDSA_P384_SHA512: &str = "1.3.6.1.5.5.7.6.46";

/// Object identifier of id-MLDSA87-ECDSA-P384-SHA512, in dotted form.
pub const OID_MLDSA87_ECDSA_P384_SHA512: &str = "1.3.6.1.5.5.7.6.49";

/// Prefix of the authority message representative, registered as [`abri_core::labels::AUTH`].
pub const AUTH_PREFIX: &str = abri_core::labels::AUTH;

pub use abri_core::labels::{
    AUTH_MLDSA65_P384_SHA2_128S, AUTH_MLDSA65_P384_SHAKE_128S, AUTH_MLDSA87_P384_SHA2_256S,
    AUTH_MLDSA87_P384_SHAKE_256S, BATCH_LEAF, BATCH_NODE, BATCH_ROOT,
};

/// Every `ABRI-` label used by this crate apart from [`AUTH_PREFIX`].
pub const ALL: &[&str] = &[
    AUTH_MLDSA65_P384_SHA2_128S,
    AUTH_MLDSA65_P384_SHAKE_128S,
    AUTH_MLDSA87_P384_SHA2_256S,
    AUTH_MLDSA87_P384_SHAKE_256S,
    BATCH_LEAF,
    BATCH_NODE,
    BATCH_ROOT,
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::hex;
    use std::collections::BTreeSet;

    #[test]
    fn rfc10073_constants_have_their_published_values() {
        assert_eq!(
            RFC10073_PREFIX.to_vec(),
            hex("436F6D706F73697465416C676F726974686D5369676E61747572657332303235")
        );
        assert_eq!(
            COMPSIG_MLDSA65_ECDSA_P384_SHA512,
            "COMPSIG-MLDSA65-ECDSA-P384-SHA512"
        );
        assert_eq!(
            COMPSIG_MLDSA87_ECDSA_P384_SHA512,
            "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
        );
        assert_eq!(AUTH_PREFIX, "ABRI-AUTH-v1");
    }

    #[test]
    fn labels_are_registered_in_core() {
        let mut seen = BTreeSet::new();
        for label in ALL {
            assert!(seen.insert(*label), "{label} is listed twice");
            assert!(
                abri_core::labels::ALL.contains(label),
                "{label} is not registered in abri-core"
            );
        }
    }

    #[test]
    fn authority_labels_are_prefix_free() {
        let auth = &ALL[..4];
        for a in auth {
            for b in auth {
                if a != b {
                    assert!(!b.starts_with(a), "{a} is a prefix of {b}");
                }
            }
        }
    }
}
