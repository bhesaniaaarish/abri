// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Domain-separation labels of the facade, registered in [`abri_core::labels`].

pub use abri_core::labels::{
    ADVISORY_SIG, AUTHORITY_FILE, AUTHORITY_FP, BLIND_INDEX, BLIND_KEY, BUNDLE as BUNDLE_CONTEXT,
    BUNDLE_FP as BUNDLE_FINGERPRINT, ENDORSE, ENV_CONTENT_SIG, FACADE_AAD, HONEY_TAG,
    IDENTITY_FILE, PEPPER_AAD, RECORD_JOURNAL, RECORD_STORE, RECORD_STORE_KEY, RECORD_STORE_OWNER,
    REL_ROOT, SCOPE_ARCHIVE, SCOPE_ERASURE, SCOPE_MIGRATION, SCOPE_REWRAP, SCOPE_SIGNER,
    SECRET_KCV, SIGNER_ID, STORAGE_SECRET, STREAM_HANDSHAKE,
};

/// Every label used by the facade.
pub const ALL: &[&str] = &[
    BUNDLE_CONTEXT,
    BUNDLE_FINGERPRINT,
    IDENTITY_FILE,
    FACADE_AAD,
    ENDORSE,
    ADVISORY_SIG,
    BLIND_KEY,
    BLIND_INDEX,
    HONEY_TAG,
    PEPPER_AAD,
    STREAM_HANDSHAKE,
    SIGNER_ID,
    SECRET_KCV,
    ENV_CONTENT_SIG,
    AUTHORITY_FP,
    AUTHORITY_FILE,
    SCOPE_MIGRATION,
    SCOPE_ERASURE,
    SCOPE_ARCHIVE,
    SCOPE_REWRAP,
    SCOPE_SIGNER,
    REL_ROOT,
    STORAGE_SECRET,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_registered_in_core_and_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for l in ALL {
            assert!(seen.insert(*l), "duplicate {l}");
            assert!(abri_core::labels::ALL.contains(l), "{l} is not registered");
        }
    }
}
