// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Labels of the canary layer, registered in [`abri_core::labels`].
//!
//! The two curve labels double as RFC 9380 domain separation tags; each carries its suite
//! identifier, as RFC 9380 Section 3.1 recommends.

pub use abri_core::labels::{
    CANARY_CIPHER as CIPHER, CANARY_CLAIM as CLAIM_CTX, CANARY_DESTROYED as DESTROYED,
    CANARY_ED25519 as ED25519, CANARY_HASH as HASH, CANARY_HONEY as HONEY, CANARY_ID as ID,
    CANARY_KEM_ANSWER as KEM_ANSWER, CANARY_LADDER as LADDER, CANARY_MLDSA as MLDSA,
    CANARY_P256_DST as P256_DST, CANARY_P384_DST as P384_DST, CANARY_SLH_DSA as SLH_DSA,
};

/// Every label of this crate.
pub const ALL: &[&str] = &[
    P384_DST, P256_DST, ED25519, SLH_DSA, HASH, KEM_ANSWER, ID, CLAIM_CTX, HONEY, LADDER, MLDSA,
    DESTROYED, CIPHER,
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn labels_are_registered_in_core_and_unique() {
        let mut seen = BTreeSet::new();
        for l in ALL {
            assert!(seen.insert(*l));
            assert!(abri_core::labels::ALL.contains(l), "{l} is not registered");
        }
    }
}
