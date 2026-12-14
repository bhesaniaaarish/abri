// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Domain-separation labels of the lifecycle operations, registered in [`abri_core::labels`].

pub use abri_core::labels::{
    OPS_CENSUS, OPS_ENV_DIGEST, OPS_ERASURE, OPS_EV_DATA, OPS_EV_LINK, OPS_EV_LINK_STMT,
    OPS_EV_RENEW, OPS_EV_STAMP, OPS_KEYSET, OPS_MIGRATION,
};

/// Every label above.
pub const ALL: &[&str] = &[
    OPS_ENV_DIGEST,
    OPS_MIGRATION,
    OPS_EV_DATA,
    OPS_EV_LINK,
    OPS_EV_LINK_STMT,
    OPS_EV_RENEW,
    OPS_EV_STAMP,
    OPS_ERASURE,
    OPS_KEYSET,
    OPS_CENSUS,
];
