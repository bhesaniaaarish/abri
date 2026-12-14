// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Envelope layer of break-survivable cryptography.
//!
//! * [`weave`]: encapsulation to every strand through `&dyn KemStrand` and the weave key pair
//!   of the white paper, plus the [`weave::Ratchet`] of the relationship secret, bounded by
//!   [`MAX_EPOCH_AHEAD`].
//! * [`cascade`]: AES-256-GCM inside ChaCha20-Poly1305 with independent `dkdf` keys and STREAM
//!   chunking (64 KiB, 11-byte counter and a final-flag byte as the nonce).
//! * [`record`]: the record envelope with the body sealed first, one wrap per recipient bound to
//!   the body, the recipient set and its own ciphertexts, located by an unlinkable tag, a key commitment checked before any
//!   plaintext, parse-once opening and re-wrapping, and exact size accounting.
//! * [`record::streamed`]: the streamed record, sealed and opened chunk by chunk from any reader
//!   to any writer with memory that does not depend on the input size.
//! * [`stream`]: stream sessions with a window key pair, per-message keys, a shareable replay
//!   store and window limits.
//! * [`policy`]: the [`PolicyView`] hooks for seal-time and open-time checks.
//!
//! The crate has no network access and no unsafe code.
//!
//! Part of Abri by Aarish Bhesania: encryption that survives quantum and AI attacks.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod cascade;
pub mod error;
pub mod labels;
pub mod policy;
pub mod record;
pub mod stream;
pub mod weave;

#[cfg(test)]
mod test_strands;
#[cfg(test)]
mod tests;

pub use error::{Error, Result};
pub use policy::{AllowAll, Denial, OpenContext, PolicyView, SealContext, StreamContext};
pub use record::streamed::{
    parse_stream_head, read_head, seal_stream, ContentSigner, ContentVerifier, OpenOutcome,
    SealOutcome, SignaturePart, StagingSink, VerifiedStream, MAX_FINGERPRINTS, MAX_HEAD_LEN,
    MAX_SIGNATURE_LEN, STREAM_RECORD_VERSION, TRAILER_TAG_LEN,
};
pub use record::{
    header_len, hint_period, inspect, known_flags, open, padded_len, parse, parse_head, record_len,
    record_len_with, rewrap, rewrap_remask, seal, seal_with_digest, wrap_encoded_len,
    wrap_encoded_len_layers, wrap_payload_len, wrap_payload_len_layers, DataKey, HintKey,
    OpenRecipient, OpenSecret, PadMode, PadSecret, ParsedRecord, ParsedWrap, Recipient, RecordInfo,
    SealParams, SecretRef, WrapInfo, DEFAULT_PAD_GRANULE, FLAG_NO_PAD, FLAG_PADDED, FLAG_SIGNED,
    HINT_PERIOD_SHIFT, LOCATOR_HINT_LEN, LOCATOR_LEN, LOCATOR_TAG_LEN, MAX_RECIPIENT_ID_BYTES,
    MAX_WRAPS, PAD_BUCKETS, PAD_KIND_INDEPENDENT, PAD_KIND_NONE, PAD_KIND_RELATIONSHIP,
    PLAINTEXT_SALT_LEN, POW2_MIN, SENDER_ID_LEN, WRAPPED_KEY_LEN, WRAPPED_KEY_LEN_3,
};
pub use stream::{
    window_key, MemoryReplayStore, ReplayState, ReplayStore, ReplayWindow, StreamReceiver,
    StreamSender, WindowLimits, WindowRef, MAX_SEQ_AHEAD,
};
pub use weave::{
    ratchet_step, weave_decaps, weave_encaps, weave_encaps_sequential, Ratchet, StrandDecaps,
    StrandEncaps, Woven, MAX_EPOCH_AHEAD,
};
