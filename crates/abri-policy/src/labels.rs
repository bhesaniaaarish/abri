// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Domain-separation labels of the policy layer, registered in [`abri_core::labels`].

pub use abri_core::labels::{ADVISORY, ADVISORY_SIG, POLICY};

/// Every label used by this crate.
pub const ALL: &[&str] = &[POLICY, ADVISORY, ADVISORY_SIG];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_registered_in_core() {
        for l in ALL {
            assert!(abri_core::labels::ALL.contains(l), "{l} is not registered");
        }
    }
}
