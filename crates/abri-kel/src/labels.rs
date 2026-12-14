// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Domain-separation labels of the key event log, registered in [`abri_core::labels`].

pub use abri_core::labels::{
    KEL_CHECKPOINT as CHECKPOINT, KEL_CONTROLLER as CONTROLLER, KEL_COSIGN as COSIGN,
    KEL_ESCAPE as ESCAPE, KEL_EVENT as EVENT, KEL_LIFEBOAT as LIFEBOAT,
    KEL_POSSESSION as POSSESSION, KEL_SUCCESSOR as SUCCESSOR,
};

/// Every label of this crate.
pub const ALL: &[&str] = &[
    CONTROLLER, EVENT, POSSESSION, ESCAPE, CHECKPOINT, COSIGN, LIFEBOAT, SUCCESSOR,
];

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
