// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Domain-separation labels of the envelope formats, registered in [`abri_core::labels`].

pub use abri_core::labels::{
    ENV_BODY, ENV_CHUNK_AAD, ENV_CONTENT_SIG, ENV_DATA_CTX, ENV_HEADER, ENV_PLAINTEXT,
    ENV_RECIPIENTS, ENV_RECIPIENT_KEYS, ENV_STREAM_BODY, ENV_STREAM_END, ENV_STREAM_HEAD_SIG,
    ENV_STREAM_WRAP_AD, ENV_WRAP_AD, ENV_WRAP_CORE, ENV_WRAP_CT, ENV_WRAP_HINT, ENV_WRAP_TAG,
    STREAM_AAD, STREAM_HEADER,
};

/// Every label above.
pub const ALL: &[&str] = &[
    ENV_HEADER,
    ENV_WRAP_CORE,
    ENV_BODY,
    ENV_RECIPIENTS,
    ENV_WRAP_CT,
    ENV_WRAP_AD,
    ENV_RECIPIENT_KEYS,
    ENV_STREAM_BODY,
    ENV_STREAM_WRAP_AD,
    ENV_STREAM_END,
    ENV_STREAM_HEAD_SIG,
    ENV_WRAP_TAG,
    ENV_WRAP_HINT,
    ENV_CONTENT_SIG,
    ENV_PLAINTEXT,
    ENV_DATA_CTX,
    ENV_CHUNK_AAD,
    STREAM_HEADER,
    STREAM_AAD,
];
