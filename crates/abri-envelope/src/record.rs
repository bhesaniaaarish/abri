// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Record envelope: data header, sealed body, per-recipient wraps and key commitment.
//!
//! Layout (all fields canonical, see `abri_core::enc`):
//!
//! ```text
//! record = bytes(header) || u32 wrap_count || bytes(wrap)* || bytes(body)
//! header = u8 version (6) || u64 sealed_at || bytes(record_id:16) || u32 chunk_size
//!          || u8 flags || bytes(sender_key_id: empty or 64) || bytes(intent: 0..255)
//!          || u8 profile || bytes(dcommit:64)
//! wrap   = bytes(prefix) || bytes(ct)* || bytes(wrapped_key:96)
//! prefix = bytes(recipient_id) || bool first_contact || bytes(locator: empty or 44)
//!          || u8 pad_kind || u64 pad_epoch || u16 n || u16 alg_code * n
//! locator = nonce (16) || hint (4) || tag (16) || sealed_epoch (8)
//! ```
//!
//! The locator replaces a cleartext relationship identifier and epoch, so that wraps of one
//! relationship cannot be linked by an observer. With `R` the relationship root of the secret
//! (an epoch-independent key derived from the relationship secret when it is created), a fresh
//! random `nonce` per wrap and
//!
//! ```text
//! L = dkdf(R, bytes(recipient_id) || nonce, ENV_WRAP_TAG)
//! tag = L[0..16]      sealed_epoch = be64(epoch) XOR L[16..24]
//! (k, h) = dkdf_pair(R, bytes(recipient_id) || be64(epoch >> 4), ENV_WRAP_HINT)
//! hint = (AES-256(k, nonce) XOR SHA-256(h || nonce)[0..16])[0..4]
//! ```
//!
//! the receiver finds the relationship by computing the hint under the hint key of every
//! relationship it holds for the addressed mailbox ([`HintKey`], [`ParsedWrap::hint_matches`]:
//! one AES-256 block and one SHA-256 compression each, with the keys derived once when the
//! relationship is installed), then recomputing the tag only under the roots whose hint matched
//! ([`ParsedWrap::resolve`]), which recovers the epoch. A forged locator thus costs a receiver
//! no `dkdf` at all, except with probability `2^-32` per relationship. The hint is
//! a pseudorandom function of the fresh nonce if either AES-256 is a PRF or the SHA-256
//! compression function is a PRF when keyed through half of its message block, so it links no
//! two wraps.
//!
//! Flag bit 0 says that a content signature by `sender_key_id` accompanies the record; the
//! signature itself travels next to the record (the facade envelope carries it), and the flag
//! and the key identifier are bound into every wrap through the header, so the signature can
//! be neither stripped nor replaced. Other flag bits must be zero.
//!
//! Sealing encrypts the body first. With
//!
//! ```text
//! header_core       = digest2(ENV_HEADER, [header])
//! body_digest       = digest2(ENV_BODY, [body])
//! recipients_digest = digest2(ENV_RECIPIENTS, [recipient_id_1, ..., recipient_id_k])
//! ct_digest         = digest2(ENV_WRAP_CT, [ct_1, ..., ct_n])
//! recipient_keys    = digest2(ENV_RECIPIENT_KEYS, [recipient_id, ek_1, ..., ek_n])
//! wrap_core         = digest2(ENV_WRAP_CORE, [header_core, prefix, be64(epoch)])
//! a_w               = digest2(ENV_WRAP_AD, [header_core, body_digest, recipients_digest,
//!                                           ct_digest, prefix, be32(wrap_count),
//!                                           recipient_keys])
//! ```
//!
//! `recipient_keys` binds the recipient identifier of a wrap to the encapsulation keys of its
//! public-key strands (in wrap order): the sender computes it from the recipient's bundle and the
//! opener from its own keys for the identifier it answers to, so a wrap labelled for one
//! recipient but woven to another's keys opens for neither. `wrap_count` is the count read
//! before the wraps, so it is authenticated by every wrap. The recipient identifier is
//! length-prefixed in the prefix (`bytes(recipient_id)`, 1 to 255 bytes), so the prefix parses
//! the same whatever its length. A record may carry at most [`MAX_RECIPIENT_ID_BYTES`] bytes of
//! recipient identifiers in all, checked while the wraps are parsed.
//!
//! each wrap weaves its strands with `wrap_core` as the weave header core (so the recipient,
//! the locator, the epoch and the strand list enter `T`), derives the wrap keys from the
//! weave key pair with `a_w` as context, and encrypts the 64-byte data key pair under the
//! cascade with `a_w` as associated data. A co-recipient that knows the data key can therefore
//! neither replace the body nor add or remove a wrap without the other recipients' weave keys.
//! The data key commitment `dcommit(data_key, "ABRI-COMMIT-v3")` sits in the header and is
//! checked before any chunk is decrypted.

use core::cell::OnceCell;
use std::collections::BTreeSet;

use abri_core::{
    ct_eq, dcommit, digest2, dkdf, dkdf_pair, labels, AlgId, AlgKind, Decoder, Encoder, KeyPair,
    Zeroizing,
};

use crate::cascade::{
    decrypt_stream, decrypt_with_nonce, encrypt_stream, encrypt_with_nonce, overhead,
    stream_len_layers, CascadeKeys, DEFAULT_CHUNK_SIZE, LAYERS_THREE, LAYERS_TWO, MAX_CHUNK_SIZE,
    TAG_LEN,
};
use crate::error::{Error, Result};
use crate::labels as env_labels;
use crate::policy::{OpenContext, PolicyView, SealContext};
use crate::weave::{weave_decaps, weave_encaps, StrandDecaps, StrandEncaps};

pub mod streamed;

/// Record format version.
pub const RECORD_VERSION: u8 = 6;
/// Length of a wrapped payload (the masked data key pair `mu`) under the two-layer cascade: 64
/// bytes plus one tag per layer.
pub const WRAPPED_KEY_LEN: usize = 64 + 2 * TAG_LEN;
/// Length of a wrapped payload under the three-layer cascade.
pub const WRAPPED_KEY_LEN_3: usize = 64 + 3 * TAG_LEN;
/// Largest number of wraps in one record, checked right after the count is read.
pub const MAX_WRAPS: usize = 1_024;
/// Longest recipient identifier in bytes.
pub const MAX_RECIPIENT_ID: usize = 255;
/// Largest total length of the recipient identifiers of one record: 64 KiB. Checked while the
/// wraps are parsed (and at seal), so a record cannot make the receiver digest more identifier
/// bytes than this before any key operation.
pub const MAX_RECIPIENT_ID_BYTES: usize = 64 * 1024;
/// Largest number of strands in one wrap.
pub const MAX_ALGS: usize = 16;
/// Longest intent name in bytes.
pub const MAX_INTENT_LEN: usize = 255;
/// Length of a sender key identifier in bytes; a signed header carries exactly this many.
pub const SENDER_ID_LEN: usize = 64;
/// Length of the per-wrap nonce of a locator.
pub const LOCATOR_NONCE_LEN: usize = 16;
/// Length of the keyed hint of a locator.
pub const LOCATOR_HINT_LEN: usize = 4;
/// Length of the tag of a locator: 128 bits.
pub const LOCATOR_TAG_LEN: usize = 16;
/// Length of a wrap locator: nonce, hint, tag and sealed epoch.
pub const LOCATOR_LEN: usize = LOCATOR_NONCE_LEN + LOCATOR_HINT_LEN + LOCATOR_TAG_LEN + 8;
// The module header documents these values as the interop spec; changing any of them must
// update the layout block at the top of this file (and the `header_layout_matches_constants`
// test in `tests.rs`).
const _: () = assert!(
    LOCATOR_LEN == 44,
    "update the locator layout in the record module header"
);
const _: () = assert!(
    LOCATOR_TAG_LEN == 16,
    "update the locator tag width in the record module header"
);
const _: () = assert!(
    RECORD_VERSION == 6,
    "update the header version in the record module header"
);
/// Offset of the epoch mask in the locator stream `L`.
const EPOCH_MASK_AT: usize = 16;
/// Header flag: a content signature by the sender key identifier accompanies the record.
pub const FLAG_SIGNED: u8 = 0x01;
/// Header flag: at least one wrap of the record was sealed without a pad (first contact). It is
/// set at seal time and covered by the header core, so it cannot be cleared afterwards.
pub const FLAG_NO_PAD: u8 = 0x02;
/// Header flag: the plaintext carries ISO/IEC 7816-4 padding (`0x80` then zeros).
pub const FLAG_PADDED: u8 = 0x04;
/// The flag bits that format version `version` defines. A new flag needs a new version, so an
/// old reader never meets a bit it does not know under a version it accepts.
pub const fn known_flags(version: u8) -> u8 {
    match version {
        6 | 7 => FLAG_SIGNED | FLAG_NO_PAD | FLAG_PADDED,
        _ => 0,
    }
}
/// Length of the salt that opens the framed plaintext of a signed record.
pub const PLAINTEXT_SALT_LEN: usize = 32;
/// The fixed body buckets of [`PadMode::Buckets`], smallest first: 4 KiB, 64 KiB, 1 MiB, 8 MiB.
pub const PAD_BUCKETS: [usize; 4] = [4 << 10, 64 << 10, 1 << 20, 8 << 20];
/// Pad key kind of a wrap: none (first contact).
pub const PAD_KIND_NONE: u8 = 0;
/// Pad key kind of a wrap: derived from the relationship secret at the pad epoch.
pub const PAD_KIND_RELATIONSHIP: u8 = 1;
/// Pad key kind of a wrap: derived from an independently provisioned pad secret.
pub const PAD_KIND_INDEPENDENT: u8 = 2;

/// The default padding granule in bytes: a body is padded to the next multiple of it.
///
/// 256 bytes bounds the overhead to under 256 bytes for any record, so a 1 KiB record stays near
/// 1 KiB plus the fixed wrap cost, and the cost does not grow with the record. It hides the
/// length only within 256 bytes. An intent whose plaintext length is itself sensitive selects
/// [`PadMode::Buckets`] or [`PadMode::Pow2`] (see `Engine::set_intent_padding`).
pub const DEFAULT_PAD_GRANULE: u32 = 256;
/// The smallest class of [`PadMode::Pow2`] in bytes.
pub const POW2_MIN: usize = 1 << 10;

/// How the body plaintext is padded before sealing, to hide its exact length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PadMode {
    /// Pad up to a multiple of the given granule in bytes (a zero granule counts as one byte).
    /// The default is `Granule(DEFAULT_PAD_GRANULE)`.
    Granule(u32),
    /// Pad up to a multiple of the chunk size (64 KiB unless set otherwise): the strongest
    /// hiding of the multiple-based modes and the largest overhead.
    Chunk,
    /// Pad up to the smallest of the fixed buckets [`PAD_BUCKETS`]; beyond the largest bucket,
    /// to a multiple of it.
    Buckets,
    /// Pad up to the next power of two, at least [`POW2_MIN`] (1 KiB); above 8 MiB, to a
    /// multiple of 8 MiB, so the overhead of a large record stays bounded.
    Pow2,
    /// No padding. The exact plaintext length is visible to anyone who sees the record.
    None,
}

impl Default for PadMode {
    fn default() -> Self {
        PadMode::Granule(DEFAULT_PAD_GRANULE)
    }
}

/// The padded length of `framed_len` bytes of framed plaintext (one byte is always added for
/// the delimiter).
pub fn padded_len(framed_len: usize, chunk_size: u32, mode: PadMode) -> usize {
    let need = framed_len + 1;
    match mode {
        PadMode::None => framed_len,
        PadMode::Granule(g) => need.next_multiple_of((g as usize).max(1)),
        PadMode::Chunk => need.next_multiple_of((chunk_size as usize).max(1)),
        PadMode::Pow2 => {
            let top = PAD_BUCKETS[PAD_BUCKETS.len() - 1];
            if need > top {
                need.next_multiple_of(top)
            } else {
                need.next_power_of_two().max(POW2_MIN)
            }
        }
        PadMode::Buckets => {
            let top = PAD_BUCKETS[PAD_BUCKETS.len() - 1];
            PAD_BUCKETS
                .iter()
                .copied()
                .find(|b| *b >= need)
                .unwrap_or_else(|| need.next_multiple_of(top))
        }
    }
}

/// Parameters of one seal operation.
#[derive(Debug, Clone, Copy, Default)]
pub struct SealParams<'a> {
    /// Seal time recorded in the header, in seconds on the caller's clock.
    pub sealed_at: u64,
    /// Associated data authenticated with every chunk but not stored in the record.
    pub aad: &'a [u8],
    /// Chunk size in bytes; 0 selects the default of 64 KiB.
    pub chunk_size: u32,
    /// Intent name recorded in the header (at most 255 bytes of UTF-8).
    pub intent: &'a str,
    /// Profile code recorded in the header; opaque to this crate.
    pub profile: u8,
    /// Key identifier of the content signer (exactly 64 bytes), or empty when no content
    /// signature follows. A non-empty value sets [`FLAG_SIGNED`].
    pub sender: &'a [u8],
    /// Cascade layers of the body and the wraps: 0 or 2 select the two-layer cascade, 3 adds
    /// Ascon-AEAD128 as the outermost layer. Recorded in the header, so it is authenticated by
    /// every wrap and by the content signature.
    pub layers: u8,
    /// Body padding; see [`PadMode`].
    pub pad: PadMode,
}

/// An independently provisioned pad secret at one pad epoch (R2). When a [`SecretRef`] carries
/// one, the pad key derives from it and not from the relationship secret, so a thief of the
/// relationship secret (or an ingress that holds it) still cannot unmask the data key.
#[derive(Clone, Copy)]
pub struct PadSecret<'a> {
    /// The pad secret pair at `epoch`.
    pub key: &'a KeyPair,
    /// The pad epoch, sealed in the wrap prefix.
    pub epoch: u64,
}

/// The relationship secret of one wrap on the sender side.
#[derive(Clone, Copy)]
pub struct SecretRef<'a> {
    /// The relationship root `R`, which keys the wrap locator; it does not change with the epoch.
    pub root: &'a KeyPair,
    /// Ratchet epoch of `key`, sealed in the locator and bound into the weave.
    pub epoch: u64,
    /// The relationship secret pair at `epoch`.
    pub key: &'a KeyPair,
    /// An independent pad secret, or `None` to derive the pad key from `key` under its own
    /// label (the pad epoch is then `epoch`).
    pub pad: Option<PadSecret<'a>>,
}

impl core::fmt::Debug for SecretRef<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretRef")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// One recipient on the sender side.
pub struct Recipient<'a> {
    /// Recipient identifier, 1 to 255 bytes, unique within the record.
    pub id: &'a [u8],
    /// Relationship secret under the secret strand, or `None` for first contact.
    pub secret: Option<SecretRef<'a>>,
    /// The recipient's strands, in the order the wrap will list them.
    pub strands: &'a [StrandEncaps<'a>],
}

/// The relationship secret of the wrap to open on the receiver side: the root that resolves the
/// locator, the epoch that it resolved to, and the secret pair at that epoch.
#[derive(Clone, Copy)]
pub struct OpenSecret<'a> {
    /// The relationship root `R`.
    pub root: &'a KeyPair,
    /// The epoch that the locator resolves to under `root` (see [`ParsedWrap::resolve`]).
    pub epoch: u64,
    /// The relationship secret pair at `epoch`.
    pub key: &'a KeyPair,
    /// The pad base at the wrap's pad epoch: the relationship secret at that epoch for a wrap of
    /// kind [`PAD_KIND_RELATIONSHIP`] (`None` means `key`, which requires the pad epoch to be
    /// `epoch`), or the independent pad secret at that epoch for [`PAD_KIND_INDEPENDENT`]. An
    /// opener that must only carry the masked payload (re-wrap) passes `None`.
    pub pad: Option<&'a KeyPair>,
}

impl core::fmt::Debug for OpenSecret<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenSecret")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// The recipient's keys on the receiver side.
pub struct OpenRecipient<'a> {
    /// Recipient identifier of the wrap to open.
    pub id: &'a [u8],
    /// Relationship secret of the wrap; unused when the wrap is flagged first contact.
    pub secret: Option<OpenSecret<'a>>,
    /// The recipient's strands, in the order the wrap lists them.
    pub strands: &'a [StrandDecaps<'a>],
}

/// Public description of one wrap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrapInfo {
    /// Recipient identifier.
    pub recipient_id: Vec<u8>,
    /// True when woven under the zero secret.
    pub first_contact: bool,
    /// The locator (nonce, hint, tag, sealed epoch); `None` at first contact. It names neither the
    /// relationship nor the epoch to anyone without the relationship root.
    pub locator: Option<[u8; LOCATOR_LEN]>,
    /// Strands woven, `SecretStrand` last when present.
    pub algs: Vec<AlgId>,
    /// Pad key kind ([`PAD_KIND_NONE`], [`PAD_KIND_RELATIONSHIP`] or [`PAD_KIND_INDEPENDENT`]).
    pub pad_kind: u8,
    /// Pad epoch; 0 without a pad.
    pub pad_epoch: u64,
}

/// Public description of a record, read without any key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordInfo {
    /// Seal time.
    pub sealed_at: u64,
    /// Random record identifier.
    pub record_id: [u8; 16],
    /// Chunk size in bytes.
    pub chunk_size: u32,
    /// Header flags.
    pub flags: u8,
    /// Key identifier of the content signer; empty when unsigned.
    pub sender: Vec<u8>,
    /// Intent name.
    pub intent: String,
    /// Profile code.
    pub profile: u8,
    /// Cascade layers (2 or 3).
    pub layers: u8,
    /// The wraps, in record order.
    pub wraps: Vec<WrapInfo>,
}

pub(crate) struct Header<'a> {
    sealed_at: u64,
    record_id: [u8; 16],
    chunk_size: u32,
    flags: u8,
    sender: &'a [u8],
    intent: &'a str,
    profile: u8,
    layers: u8,
    /// Plaintext commitment of a signed byte record (empty otherwise).
    pub(crate) pt_commit: &'a [u8],
    commit: [u8; 64],
}

impl<'a> Header<'a> {
    fn encode(&self) -> Vec<u8> {
        self.encode_version(RECORD_VERSION)
    }

    fn encode_version(&self, version: u8) -> Vec<u8> {
        let mut e = Encoder::with_capacity(header_len(self.intent.len(), self.sender.len()));
        e.put_u8(version)
            .put_u64(self.sealed_at)
            .put_bytes(&self.record_id)
            .put_u32(self.chunk_size)
            .put_u8(self.flags)
            .put_bytes(self.sender)
            .put_str(self.intent)
            .put_u8(self.profile)
            .put_u8(self.layers)
            .put_bytes(self.pt_commit)
            .put_bytes(&self.commit);
        e.finish()
    }

    fn decode(bytes: &'a [u8]) -> Result<Self> {
        Self::decode_version(bytes, RECORD_VERSION)
    }

    fn decode_version(bytes: &'a [u8], version: u8) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        if d.get_u8()? != version {
            return Err(Error::Format("unknown record version"));
        }
        let h = Self {
            sealed_at: d.get_u64()?,
            record_id: d.get_array()?,
            chunk_size: d.get_u32()?,
            flags: d.get_u8()?,
            sender: d.get_bytes()?,
            intent: d.get_str()?,
            profile: d.get_u8()?,
            layers: d.get_u8()?,
            pt_commit: d.get_bytes()?,
            commit: d.get_array()?,
        };
        d.end()?;
        if h.layers != LAYERS_TWO && h.layers != LAYERS_THREE {
            return Err(Error::Format("cascade layer count"));
        }
        if !(h.pt_commit.is_empty() || h.pt_commit.len() == 64) {
            return Err(Error::Format("plaintext commitment length"));
        }
        if h.chunk_size == 0 || h.chunk_size > MAX_CHUNK_SIZE {
            return Err(Error::Format("chunk size out of range"));
        }
        if h.flags & !known_flags(version) != 0 {
            return Err(Error::Format("unknown header flag"));
        }
        if (h.flags & FLAG_SIGNED != 0) == h.sender.is_empty() {
            return Err(Error::Format(
                "signature flag disagrees with the sender key",
            ));
        }
        if !(h.sender.is_empty() || h.sender.len() == SENDER_ID_LEN) {
            return Err(Error::Format("sender key identifier length"));
        }
        if h.intent.len() > MAX_INTENT_LEN {
            return Err(Error::Format("intent too long"));
        }
        Ok(h)
    }
}

/// One parsed wrap of a record, read without any key.
pub struct ParsedWrap<'a> {
    prefix: &'a [u8],
    id: &'a [u8],
    first_contact: bool,
    locator: Option<[u8; LOCATOR_LEN]>,
    pad_kind: u8,
    pad_epoch: u64,
    algs: Vec<AlgId>,
    cts: Vec<&'a [u8]>,
    wrapped: &'a [u8],
    /// The whole encoded wrap, as it appears in the record.
    encoded: &'a [u8],
}

impl core::fmt::Debug for ParsedWrap<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ParsedWrap")
            .field("recipient_id", &self.id)
            .field("first_contact", &self.first_contact)
            .field("algs", &self.algs)
            .finish_non_exhaustive()
    }
}

impl<'a> ParsedWrap<'a> {
    /// Returns the recipient identifier.
    pub fn recipient_id(&self) -> &'a [u8] {
        self.id
    }

    /// Returns true when the wrap is woven under the zero secret.
    pub fn first_contact(&self) -> bool {
        self.first_contact
    }

    /// Returns the pad key kind of the wrap.
    pub fn pad_kind(&self) -> u8 {
        self.pad_kind
    }

    /// Returns the pad epoch of the wrap (0 without a pad).
    pub fn pad_epoch(&self) -> u64 {
        self.pad_epoch
    }

    /// Returns the locator, `None` at first contact.
    pub fn locator(&self) -> Option<&[u8; LOCATOR_LEN]> {
        self.locator.as_ref()
    }

    /// True when the locator's keyed hint matches under `key` (the [`HintKey`] of one installed
    /// relationship of the addressed mailbox). The comparison runs in constant time and the cost
    /// is one AES-256 block and one SHA-256 compression whatever the outcome. A match says only
    /// that [`ParsedWrap::resolve`] is worth running under that relationship's root (a foreign
    /// locator matches with probability `2^-32`); `false` at first contact.
    pub fn hint_matches(&self, key: &HintKey) -> bool {
        let Some(loc) = self.locator.as_ref() else {
            return false;
        };
        let (nonce, rest) = loc.split_at(LOCATOR_NONCE_LEN);
        let nonce: &[u8; LOCATOR_NONCE_LEN] = nonce.try_into().expect("nonce length");
        ct_eq(&key.hint(nonce), &rest[..LOCATOR_HINT_LEN])
    }

    /// Recomputes the locator tag under the relationship root `root` and, when it matches,
    /// returns the epoch that the wrap seals. The comparison runs in constant time, and the
    /// cost is one `dkdf` whatever the outcome. Returns `None` at first contact and for a tag
    /// that does not match. Receivers call it only for the roots whose hint matched
    /// ([`ParsedWrap::hint_matches`]).
    pub fn resolve(&self, root: &KeyPair) -> Option<u64> {
        let loc = self.locator.as_ref()?;
        let (nonce, rest) = loc.split_at(LOCATOR_NONCE_LEN);
        let (tag, sealed) = rest[LOCATOR_HINT_LEN..].split_at(LOCATOR_TAG_LEN);
        let l = locator_stream(root, self.id, nonce);
        let mut epoch = [0u8; 8];
        for (i, b) in epoch.iter_mut().enumerate() {
            *b = sealed[i] ^ l[EPOCH_MASK_AT + i];
        }
        ct_eq(&l[..LOCATOR_TAG_LEN], tag).then(|| u64::from_be_bytes(epoch))
    }

    /// Returns the strands, `SecretStrand` last when present.
    pub fn algs(&self) -> &[AlgId] {
        &self.algs
    }

    /// Returns the key encapsulation strands, without `SecretStrand`.
    pub fn kem_algs(&self) -> Vec<AlgId> {
        self.algs
            .iter()
            .copied()
            .filter(|a| *a != AlgId::SecretStrand)
            .collect()
    }

    fn info(&self) -> WrapInfo {
        WrapInfo {
            recipient_id: self.id.to_vec(),
            first_contact: self.first_contact,
            locator: self.locator,
            algs: self.algs.clone(),
            pad_kind: self.pad_kind,
            pad_epoch: self.pad_epoch,
        }
    }
}

/// Returns `dkdf(root, bytes(recipient_id) || nonce, ENV_WRAP_TAG)`.
fn locator_stream(root: &KeyPair, id: &[u8], nonce: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut e = Encoder::with_capacity(4 + id.len() + nonce.len());
    e.put_bytes(id);
    let mut ctx = e.finish();
    ctx.extend_from_slice(nonce);
    dkdf(root, &ctx, env_labels::ENV_WRAP_TAG)
}

/// Number of low epoch bits dropped to form a hint period: a hint key serves 16 epochs.
pub const HINT_PERIOD_SHIFT: u32 = 4;

/// The hint period of `epoch`.
pub const fn hint_period(epoch: u64) -> u64 {
    epoch >> HINT_PERIOD_SHIFT
}

/// The hint key of one relationship for one mailbox and one hint period: the AES-256 key
/// schedule and the SHA-256 prefix key of
/// `dkdf_pair(R, bytes(recipient_id) || be64(period), ENV_WRAP_HINT)`. Hint keys change every
/// 16 epochs, so a hint key that leaks links the wraps of one period only, not the relationship
/// for ever. A receiver derives the keys of the periods that its epoch window covers
/// ([`HintKey::window`]); both halves are erased on drop.
pub struct HintKey {
    aes: aes::Aes256,
    h: Zeroizing<[u8; 32]>,
}

impl core::fmt::Debug for HintKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HintKey").finish_non_exhaustive()
    }
}

impl Clone for HintKey {
    fn clone(&self) -> Self {
        Self {
            aes: self.aes.clone(),
            h: self.h.clone(),
        }
    }
}

impl HintKey {
    /// Derives the hint key of the relationship root `root` for the mailbox `recipient_id` at
    /// `epoch` (its hint period).
    pub fn new(root: &KeyPair, recipient_id: &[u8], epoch: u64) -> Self {
        use aes::cipher::KeyInit;
        let mut e = Encoder::with_capacity(4 + recipient_id.len() + 8);
        e.put_bytes(recipient_id).put_u64(hint_period(epoch));
        let pair = abri_core::dkdf_pair(root, &e.finish(), env_labels::ENV_WRAP_HINT);
        Self {
            aes: aes::Aes256::new(&pair.k.into()),
            h: Zeroizing::new(pair.h),
        }
    }

    /// The hint keys of every hint period that touches the epochs `lo..=hi`, oldest first.
    pub fn window(root: &KeyPair, recipient_id: &[u8], lo: u64, hi: u64) -> Vec<Self> {
        (hint_period(lo)..=hint_period(hi.max(lo)))
            .map(|p| Self::new(root, recipient_id, p << HINT_PERIOD_SHIFT))
            .collect()
    }

    /// The 4-byte hint of `nonce`: `(AES-256(k, nonce) XOR SHA-256(h || nonce)[0..16])[0..4]`.
    pub fn hint(&self, nonce: &[u8; LOCATOR_NONCE_LEN]) -> [u8; LOCATOR_HINT_LEN] {
        use aes::cipher::BlockCipherEncrypt;
        use sha2::Digest;
        let mut block = aes::Block::from(*nonce);
        self.aes.encrypt_block(&mut block);
        let mut sha = sha2::Sha256::new();
        sha.update(&self.h[..]);
        sha.update(nonce);
        let d = sha.finalize();
        let mut out = [0u8; LOCATOR_HINT_LEN];
        for (i, b) in out.iter_mut().enumerate() {
            *b = block[i] ^ d[i];
        }
        out
    }
}

/// Builds the locator of a wrap of `secret` addressed to `id`, with a fresh random nonce.
fn make_locator(id: &[u8], secret: &SecretRef<'_>) -> Result<[u8; LOCATOR_LEN]> {
    let mut nonce = [0u8; LOCATOR_NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| Error::Random)?;
    let l = locator_stream(secret.root, id, &nonce);
    let hint = HintKey::new(secret.root, id, secret.epoch).hint(&nonce);
    let mut out = [0u8; LOCATOR_LEN];
    let (n, rest) = out.split_at_mut(LOCATOR_NONCE_LEN);
    n.copy_from_slice(&nonce);
    let (h, rest) = rest.split_at_mut(LOCATOR_HINT_LEN);
    h.copy_from_slice(&hint);
    let (t, sealed) = rest.split_at_mut(LOCATOR_TAG_LEN);
    t.copy_from_slice(&l[..LOCATOR_TAG_LEN]);
    for (i, b) in secret.epoch.to_be_bytes().iter().enumerate() {
        sealed[i] = b ^ l[EPOCH_MASK_AT + i];
    }
    Ok(out)
}

/// The pad of one wrap: its kind and epoch, both bound into the wrap prefix.
#[derive(Clone, Copy)]
pub(crate) struct PadInfo {
    pub(crate) kind: u8,
    pub(crate) epoch: u64,
}

fn encode_prefix(
    id: &[u8],
    locator: Option<&[u8; LOCATOR_LEN]>,
    pad: PadInfo,
    algs: &[AlgId],
) -> Vec<u8> {
    let loc: &[u8] = match locator {
        Some(l) => l,
        None => &[],
    };
    let mut e = Encoder::with_capacity(4 + id.len() + 1 + 4 + loc.len() + 9 + 2 + 2 * algs.len());
    e.put_bytes(id)
        .put_bool(locator.is_none())
        .put_bytes(loc)
        .put_u8(pad.kind)
        .put_u64(pad.epoch)
        .put_u16(algs.len() as u16);
    for a in algs {
        e.put_u16(a.code());
    }
    e.finish()
}

fn check_algs(algs: &[AlgId], first_contact: bool) -> Result<()> {
    if algs.len() > MAX_ALGS {
        return Err(Error::Format("too many strands"));
    }
    let mut seen = BTreeSet::new();
    for (i, a) in algs.iter().enumerate() {
        let last = i + 1 == algs.len();
        match a.kind() {
            AlgKind::Kem => {}
            AlgKind::PreSharedKey if last => {}
            _ => return Err(Error::Format("strand list holds an unusable algorithm")),
        }
        if !seen.insert(a.code()) {
            return Err(Error::Format("strand list repeats an algorithm"));
        }
    }
    let has_secret = algs.last() == Some(&AlgId::SecretStrand);
    if has_secret == first_contact {
        return Err(Error::Format(
            "first-contact flag disagrees with the strand list",
        ));
    }
    if first_contact && algs.is_empty() {
        return Err(Error::Format("first contact without a strand"));
    }
    Ok(())
}

fn decode_wrap(bytes: &[u8], layers: u8) -> Result<ParsedWrap<'_>> {
    let mut d = Decoder::new(bytes);
    let prefix = d.get_bytes()?;
    let mut p = Decoder::new(prefix);
    let id = p.get_bytes()?;
    let first_contact = p.get_bool()?;
    let loc = p.get_bytes()?;
    let pad_kind = p.get_u8()?;
    let pad_epoch = p.get_u64()?;
    let n = usize::from(p.get_u16()?);
    if n > MAX_ALGS {
        return Err(Error::Format("too many strands"));
    }
    let mut algs = Vec::with_capacity(n);
    for _ in 0..n {
        let code = p.get_u16()?;
        algs.push(AlgId::from_code(code).ok_or(abri_core::Error::UnknownAlgorithm(code))?);
    }
    p.end()?;
    if id.is_empty() || id.len() > MAX_RECIPIENT_ID {
        return Err(Error::Format("recipient identifier length"));
    }
    let locator = if first_contact {
        if !loc.is_empty() {
            return Err(Error::Format("first-contact wrap carries a locator"));
        }
        None
    } else {
        Some(<[u8; LOCATOR_LEN]>::try_from(loc).map_err(|_| Error::Format("locator length"))?)
    };
    check_algs(&algs, first_contact)?;
    let pad_ok = if first_contact {
        pad_kind == PAD_KIND_NONE && pad_epoch == 0
    } else {
        pad_kind == PAD_KIND_RELATIONSHIP || pad_kind == PAD_KIND_INDEPENDENT
    };
    if !pad_ok {
        return Err(Error::Format("pad kind disagrees with the wrap"));
    }
    let mut cts = Vec::with_capacity(n);
    for a in &algs {
        if *a != AlgId::SecretStrand {
            cts.push(d.get_bytes()?);
        }
    }
    let wrapped = d.get_bytes()?;
    d.end()?;
    if wrapped.len() != 64 + overhead(layers) {
        return Err(Error::Format("wrapped key length"));
    }
    Ok(ParsedWrap {
        encoded: bytes,
        prefix,
        id,
        first_contact,
        locator,
        pad_kind,
        pad_epoch,
        algs,
        cts,
        wrapped,
    })
}

/// The result of unwrapping one wrap: the data key pair, the weave key pair and the wrap
/// associated data.
pub(crate) struct Unwrapped {
    /// The data key pair, or zero when the unwrap only carries the payload (re-wrap).
    pub(crate) data: KeyPair,
    /// The wrapped payload: `mu = D XOR pi`, or `D` itself for a wrap without a pad.
    pub(crate) payload: KeyPair,
    /// The pad of the wrap that was opened.
    pub(crate) pad: PadInfo,
    pub(crate) weave: KeyPair,
    pub(crate) ad: [u8; 64],
}

/// The data key pair of one record, unwrapped and checked against its key commitment. It
/// zeroizes on drop and cannot be read out.
pub struct DataKey(KeyPair);

impl core::fmt::Debug for DataKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DataKey(..)")
    }
}

/// A record parsed once, without any key, ready to be inspected, opened or re-wrapped.
///
/// Parsing checks the whole structure: the header, at most [`MAX_WRAPS`] wraps with distinct
/// recipient identifiers (found with an ordered set, so the check is not quadratic), the strand
/// lists of every wrap (no repeated algorithm) and the absence of trailing bytes.
pub struct ParsedRecord<'a> {
    header_bytes: &'a [u8],
    pub(crate) header: Header<'a>,
    wraps: Vec<ParsedWrap<'a>>,
    body: &'a [u8],
    header_core: [u8; 64],
    body_digest: OnceCell<[u8; 64]>,
    /// True for the head of a streamed record (header version 5, no body).
    stream: bool,
    /// The head signature of a signed streamed record (empty otherwise).
    head_signature: &'a [u8],
}

impl core::fmt::Debug for ParsedRecord<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ParsedRecord")
            .field("intent", &self.header.intent)
            .field("record_id", &self.header.record_id)
            .field("wraps", &self.wraps)
            .finish_non_exhaustive()
    }
}

/// Parses a record once. See [`ParsedRecord`].
///
/// # Errors
///
/// Returns [`Error::Format`] (or a decoding error) for a malformed record, more than
/// [`MAX_WRAPS`] wraps, a repeated recipient or a repeated strand.
pub fn parse(record: &[u8]) -> Result<ParsedRecord<'_>> {
    parse_inner(record, false)
}

/// Parses the head of a streamed record: `bytes(header) || u32 wrap_count || bytes(wrap)*`, with
/// the header of version [`streamed::STREAM_RECORD_VERSION`] and no body. See [`streamed`].
///
/// # Errors
///
/// As [`parse`], and [`Error::Format`] when the header is not a streamed header.
pub fn parse_head(head: &[u8]) -> Result<ParsedRecord<'_>> {
    parse_inner(head, true)
}

fn parse_inner(record: &[u8], stream: bool) -> Result<ParsedRecord<'_>> {
    let mut d = Decoder::new(record);
    let header_bytes = d.get_bytes()?;
    let header = if stream {
        Header::decode_version(header_bytes, streamed::STREAM_RECORD_VERSION)?
    } else {
        Header::decode(header_bytes)?
    };
    let n = d.get_u32()? as usize;
    if n == 0 {
        return Err(Error::Format("record without wraps"));
    }
    if n > MAX_WRAPS {
        return Err(Error::Format("too many wraps"));
    }
    let mut wraps: Vec<ParsedWrap<'_>> = Vec::with_capacity(n);
    let mut ids: BTreeSet<&[u8]> = BTreeSet::new();
    let mut id_bytes = 0usize;
    for _ in 0..n {
        let w = decode_wrap(d.get_bytes()?, header.layers)?;
        id_bytes += w.id.len();
        if id_bytes > MAX_RECIPIENT_ID_BYTES {
            return Err(Error::Format("recipient identifiers too long in all"));
        }
        if !ids.insert(w.id) {
            return Err(Error::Format("duplicate recipient"));
        }
        wraps.push(w);
    }
    let body: &[u8] = if stream { &[] } else { d.get_bytes()? };
    let head_signature: &[u8] = if stream { d.get_bytes()? } else { &[] };
    d.end()?;
    if wraps.iter().any(|w| w.first_contact) && header.flags & FLAG_NO_PAD == 0 {
        return Err(Error::Format("a first-contact wrap needs the no-pad flag"));
    }
    if stream {
        if !header.pt_commit.is_empty() {
            return Err(Error::Format(
                "a streamed record has no plaintext commitment",
            ));
        }
    } else if (header.flags & FLAG_SIGNED != 0) == header.pt_commit.is_empty() {
        return Err(Error::Format(
            "the plaintext commitment disagrees with the signature flag",
        ));
    }
    if stream {
        let signed = header.flags & FLAG_SIGNED != 0;
        if signed == head_signature.is_empty() {
            return Err(Error::Format(
                "the head signature disagrees with the header flag",
            ));
        }
        if head_signature.len() > streamed::MAX_SIGNATURE_LEN {
            return Err(Error::Format("head signature too long"));
        }
    }
    Ok(ParsedRecord {
        header_core: digest2(env_labels::ENV_HEADER, &[header_bytes]),
        header_bytes,
        header,
        wraps,
        body,
        body_digest: OnceCell::new(),
        stream,
        head_signature,
    })
}

fn recipients_digest<'b>(ids: impl Iterator<Item = &'b [u8]>) -> [u8; 64] {
    let ids: Vec<&[u8]> = ids.collect();
    // TEST-ONLY mutants: R11 drops the identifiers (the count stays), R12 drops the whole set.
    #[cfg(feature = "mutants")]
    let ids: Vec<&[u8]> = if abri_core::mutant::is(abri_core::mutant::Mutant::R12WrapCount) {
        Vec::new()
    } else if abri_core::mutant::is(abri_core::mutant::Mutant::R11RecipientBinding) {
        vec![&[][..]; ids.len()]
    } else {
        ids
    };
    digest2(env_labels::ENV_RECIPIENTS, &ids)
}

/// TEST-ONLY mutant R11: the leading `bytes(recipient_id)` of a wrap prefix is not authenticated.
#[cfg(feature = "mutants")]
pub(crate) fn mutant_prefix(prefix: &[u8]) -> &[u8] {
    if abri_core::mutant::is(abri_core::mutant::Mutant::R11RecipientBinding) {
        let n = u32::from_be_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]) as usize;
        &prefix[4 + n..]
    } else {
        prefix
    }
}

fn wrap_core(header_core: &[u8; 64], prefix: &[u8], epoch: u64) -> [u8; 64] {
    #[cfg(feature = "mutants")]
    let prefix = mutant_prefix(prefix);
    digest2(
        env_labels::ENV_WRAP_CORE,
        &[header_core, prefix, &epoch.to_be_bytes()],
    )
}

/// `recipient_keys = digest2(ENV_RECIPIENT_KEYS, [recipient_id, ek_1, ..., ek_n])`.
pub(crate) fn recipient_keys<'b>(id: &'b [u8], eks: impl Iterator<Item = &'b [u8]>) -> [u8; 64] {
    #[cfg(feature = "mutants")]
    let id: &[u8] = if abri_core::mutant::is(abri_core::mutant::Mutant::R11RecipientBinding) {
        &[]
    } else {
        id
    };
    let mut parts: Vec<&[u8]> = vec![id];
    parts.extend(eks);
    digest2(env_labels::ENV_RECIPIENT_KEYS, &parts)
}

/// The wrap count as it enters the associated data of every wrap.
pub(crate) fn count_bytes(wrap_count: usize) -> [u8; 4] {
    #[cfg(feature = "mutants")]
    if abri_core::mutant::is(abri_core::mutant::Mutant::R12WrapCount) {
        return [0; 4];
    }
    u32::try_from(wrap_count).unwrap_or(u32::MAX).to_be_bytes()
}

fn wrap_ad(
    header_core: &[u8; 64],
    body_digest: &[u8; 64],
    recipients_digest: &[u8; 64],
    cts: &[&[u8]],
    prefix: &[u8],
    wrap_count: usize,
    recipient_keys: &[u8; 64],
) -> [u8; 64] {
    #[cfg(feature = "mutants")]
    let prefix = mutant_prefix(prefix);
    let ct_digest = digest2(env_labels::ENV_WRAP_CT, cts);
    digest2(
        env_labels::ENV_WRAP_AD,
        &[
            header_core,
            body_digest,
            recipients_digest,
            &ct_digest,
            prefix,
            &count_bytes(wrap_count),
            recipient_keys,
        ],
    )
}

pub(crate) fn data_keys(data: &KeyPair, header_bytes: &[u8], layers: u8) -> CascadeKeys {
    debug_assert!(layers == LAYERS_TWO || layers == LAYERS_THREE);
    CascadeKeys::derive_layers(
        data,
        &digest2(env_labels::ENV_DATA_CTX, &[header_bytes]),
        layers,
    )
}

/// `pi = dkdf_pair(pad_key, record_id || be64(pad_epoch), PAD)` with the pad key
/// `dkdf_pair(base, "", PAD_KEY)` (relationship pad) or `dkdf_pair(base, "", PAD_SECRET)`
/// (independent pad secret).
pub(crate) fn pad_pi(base: &KeyPair, kind: u8, record_id: &[u8; 16], epoch: u64) -> KeyPair {
    #[cfg(feature = "mutants")]
    if abri_core::mutant::is(abri_core::mutant::Mutant::R1PadRemoved) {
        return KeyPair::zero();
    }
    let label = if kind == PAD_KIND_INDEPENDENT {
        labels::PAD_SECRET
    } else {
        labels::PAD_KEY
    };
    let pad_key = dkdf_pair(base, b"", label);
    let mut ctx = [0u8; 24];
    ctx[..16].copy_from_slice(record_id);
    ctx[16..].copy_from_slice(&epoch.to_be_bytes());
    dkdf_pair(&pad_key, &ctx, labels::PAD)
}

pub(crate) fn xor_pair(a: &KeyPair, b: &KeyPair) -> KeyPair {
    let mut out = KeyPair::zero();
    for i in 0..32 {
        out.k[i] = a.k[i] ^ b.k[i];
        out.h[i] = a.h[i] ^ b.h[i];
    }
    out
}

/// The pad and the payload of one wrap at seal time: `mu = D XOR pi` under the secret's pad, or
/// `D` at first contact.
pub(crate) fn payload_for(
    data: &KeyPair,
    record_id: &[u8; 16],
    secret: Option<&SecretRef<'_>>,
) -> (PadInfo, KeyPair) {
    match secret {
        None => (
            PadInfo {
                kind: PAD_KIND_NONE,
                epoch: 0,
            },
            data.clone(),
        ),
        Some(s) => {
            let (kind, base, epoch) = match s.pad {
                Some(p) => (PAD_KIND_INDEPENDENT, p.key, p.epoch),
                None => (PAD_KIND_RELATIONSHIP, s.key, s.epoch),
            };
            (
                PadInfo { kind, epoch },
                xor_pair(data, &pad_pi(base, kind, record_id, epoch)),
            )
        }
    }
}

/// Recovers the data key pair from the payload of a wrap with the pad base of the opener.
fn unmask(
    payload: &KeyPair,
    pad: PadInfo,
    record_id: &[u8; 16],
    secret: Option<&OpenSecret<'_>>,
) -> Result<KeyPair> {
    if pad.kind == PAD_KIND_NONE {
        return Ok(payload.clone());
    }
    let s = secret.ok_or(Error::NoSecret)?;
    let base: &KeyPair = match (pad.kind, s.pad) {
        (_, Some(b)) => b,
        (PAD_KIND_RELATIONSHIP, None) if pad.epoch == s.epoch => s.key,
        (PAD_KIND_RELATIONSHIP, None) => return Err(Error::Locator),
        _ => return Err(Error::NoSecret),
    };
    Ok(xor_pair(
        payload,
        &pad_pi(base, pad.kind, record_id, pad.epoch),
    ))
}

/// Strips the framing of an opened body: padding, then the salt of a signed record, which is
/// checked against the plaintext commitment of the header.
pub(crate) fn unframe(
    mut framed: Zeroizing<Vec<u8>>,
    flags: u8,
    pt_commit: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if flags & FLAG_PADDED != 0 {
        while framed.last() == Some(&0) {
            framed.pop();
        }
        if framed.pop() != Some(0x80) {
            return Err(Error::Format("body padding"));
        }
    }
    if flags & FLAG_SIGNED == 0 {
        return Ok(framed);
    }
    if framed.len() < PLAINTEXT_SALT_LEN {
        return Err(Error::Format("signed body shorter than its salt"));
    }
    let (salt, pt) = framed.split_at(PLAINTEXT_SALT_LEN);
    let c = digest2(env_labels::ENV_PLAINTEXT, &[salt, pt]);
    if !ct_eq(&c, pt_commit) {
        return Err(Error::PlaintextCommitment);
    }
    Ok(Zeroizing::new(pt.to_vec()))
}

fn chunk_aad(header_bytes: &[u8], aad: &[u8]) -> [u8; 64] {
    digest2(env_labels::ENV_CHUNK_AAD, &[header_bytes, aad])
}

fn content_digest_of(header_core: &[u8; 64], body_digest: &[u8; 64]) -> [u8; 64] {
    digest2(env_labels::ENV_CONTENT_SIG, &[header_core, body_digest])
}

impl<'a> ParsedRecord<'a> {
    /// Returns the public description of the record.
    pub fn info(&self) -> RecordInfo {
        RecordInfo {
            sealed_at: self.header.sealed_at,
            record_id: self.header.record_id,
            chunk_size: self.header.chunk_size,
            flags: self.header.flags,
            sender: self.header.sender.to_vec(),
            intent: self.header.intent.to_string(),
            profile: self.header.profile,
            layers: self.header.layers,
            wraps: self.wraps.iter().map(ParsedWrap::info).collect(),
        }
    }

    /// Returns the intent name recorded in the header.
    pub fn intent(&self) -> &'a str {
        self.header.intent
    }

    /// Returns the profile code recorded in the header.
    pub fn profile(&self) -> u8 {
        self.header.profile
    }

    /// Returns the number of cascade layers of the body and the wraps (2 or 3).
    pub fn layers(&self) -> u8 {
        self.header.layers
    }

    /// Returns true when at least one wrap was sealed without a pad (first contact).
    pub fn no_pad(&self) -> bool {
        self.header.flags & FLAG_NO_PAD != 0
    }

    /// Returns the seal time recorded in the header.
    pub fn sealed_at(&self) -> u64 {
        self.header.sealed_at
    }

    /// Returns the record identifier.
    pub fn record_id(&self) -> [u8; 16] {
        self.header.record_id
    }

    /// Returns true when the header announces a content signature.
    pub fn signed(&self) -> bool {
        self.header.flags & FLAG_SIGNED != 0
    }

    /// Returns the key identifier of the content signer (empty when unsigned).
    pub fn sender(&self) -> &'a [u8] {
        self.header.sender
    }

    /// Returns the wraps in record order.
    pub fn wraps(&self) -> &[ParsedWrap<'a>] {
        &self.wraps
    }

    /// Returns the wrap addressed to `id`, if any.
    pub fn wrap_for(&self, id: &[u8]) -> Option<&ParsedWrap<'a>> {
        self.wraps.iter().find(|w| w.id == id)
    }

    /// Returns `header_core = digest2(ENV_HEADER, [header])`.
    pub fn header_core(&self) -> [u8; 64] {
        self.header_core
    }

    /// Returns `body_digest = digest2(ENV_BODY, [body])`, computed once.
    pub fn body_digest(&self) -> [u8; 64] {
        *self
            .body_digest
            .get_or_init(|| digest2(env_labels::ENV_BODY, &[self.body]))
    }

    /// Returns the digest that a content signature covers:
    /// `digest2(ENV_CONTENT_SIG, [header_core, body_digest])`.
    pub fn content_digest(&self) -> [u8; 64] {
        content_digest_of(&self.header_core, &self.body_digest())
    }

    fn recipients_digest(&self) -> [u8; 64] {
        recipients_digest(self.wraps.iter().map(|w| w.id))
    }

    /// Returns true for the head of a streamed record.
    pub fn is_stream(&self) -> bool {
        self.stream
    }

    /// Returns the head signature of a signed streamed record (empty when unsigned or for a
    /// byte record).
    pub fn head_signature(&self) -> &'a [u8] {
        self.head_signature
    }

    /// Returns the digest that the head signature of a streamed record covers:
    /// `digest2(ENV_STREAM_HEAD_SIG, [header_core, recipients_digest, u32 wrap_count, wrap_1,
    /// ..., wrap_k])` over the encoded wraps as they appear in the head.
    pub fn stream_head_digest(&self) -> [u8; 64] {
        let wraps: Vec<&[u8]> = self.wraps.iter().map(|w| w.encoded).collect();
        streamed::head_digest_of(&self.header_core, &self.recipients_digest(), &wraps)
    }

    /// Unwraps the data key pair of the wrap addressed to `me` and checks the key commitment.
    ///
    /// The order is fixed: policy check, strand match, weave, wrap associated data over the
    /// header, the body digest of the body actually present, the recipient set and the strand
    /// ciphertexts, unwrap, and the key commitment.
    pub(crate) fn unwrap_key(
        &self,
        me: &OpenRecipient<'_>,
        now: u64,
        policy: &dyn PolicyView,
    ) -> Result<KeyPair> {
        if self.stream {
            return Err(Error::Format(
                "a streamed record is opened with open_stream",
            ));
        }
        Ok(self.unwrap_parts(me, now, policy, false)?.data)
    }

    /// The unwrapping shared by both layouts: the associated data of the wrap covers the body
    /// digest of a v3 record and does not cover the body of a streamed record, whose body is
    /// bound by the trailer tag instead.
    pub(crate) fn unwrap_parts(
        &self,
        me: &OpenRecipient<'_>,
        now: u64,
        policy: &dyn PolicyView,
        carry: bool,
    ) -> Result<Unwrapped> {
        let w = self.wrap_for(me.id).ok_or(Error::NoWrap)?;
        let epoch = if w.first_contact {
            0
        } else {
            // A wrap woven under a relationship secret cannot be opened without it: a distinct
            // error, so the operator sees a missing secret rather than a failed authentication.
            let s = me.secret.ok_or(Error::NoSecret)?;
            if w.resolve(s.root) != Some(s.epoch) {
                return Err(Error::Locator);
            }
            s.epoch
        };
        policy
            .check_open(&OpenContext {
                sealed_at: self.header.sealed_at,
                now,
                record_id: self.header.record_id,
                chunk_size: self.header.chunk_size,
                intent: self.header.intent.to_string(),
                profile: self.header.profile,
                signed: self.signed(),
                recipient_id: w.id.to_vec(),
                epoch,
                algs: w.algs.clone(),
                first_contact: w.first_contact,
            })
            .map_err(|d| Error::Policy(d.reason))?;
        let kem_algs = w.kem_algs();
        if me.strands.len() != kem_algs.len()
            || me
                .strands
                .iter()
                .zip(&kem_algs)
                .any(|(s, a)| s.strand.alg() != *a)
        {
            return Err(Error::InvalidArgument(
                "recipient strands do not match the wrap",
            ));
        }
        self.unwrap_wrap(w, epoch, me.secret.as_ref(), me.strands, carry)
    }

    /// The cryptographic part of [`ParsedRecord::unwrap_parts`] for the wrap `w` at `epoch`:
    /// weave, wrap associated data, unwrap, unmask and key commitment.
    fn unwrap_wrap(
        &self,
        w: &ParsedWrap<'a>,
        epoch: u64,
        me_secret: Option<&OpenSecret<'_>>,
        strands: &[StrandDecaps<'_>],
        carry: bool,
    ) -> Result<Unwrapped> {
        let zero = KeyPair::zero();
        let secret: &KeyPair = match me_secret {
            Some(s) if !w.first_contact => s.key,
            _ => &zero,
        };
        let core = wrap_core(&self.header_core, w.prefix, epoch);
        let weave_key = weave_decaps(secret, &core, strands, &w.cts)?;
        // The opener binds the identifier it answers to to its own encapsulation keys.
        let keys = recipient_keys(w.id, strands.iter().map(|s| s.ek));
        let ad = if self.stream {
            streamed::stream_wrap_ad(
                &self.header_core,
                &self.recipients_digest(),
                &w.cts,
                w.prefix,
                self.wraps.len(),
                &keys,
            )
        } else {
            wrap_ad(
                &self.header_core,
                &self.body_digest(),
                &self.recipients_digest(),
                &w.cts,
                w.prefix,
                self.wraps.len(),
                &keys,
            )
        };
        let wrap_keys = CascadeKeys::try_derive_wrap_layers(&weave_key, &ad, self.header.layers)?;
        let raw = decrypt_with_nonce(&wrap_keys, &[0u8; 12], &ad, w.wrapped)?;
        if raw.len() != 64 {
            return Err(Error::Format("data key length"));
        }
        let mut arr = Zeroizing::new([0u8; 64]);
        arr.copy_from_slice(&raw);
        let payload = KeyPair::from_bytes(*arr);
        let pad = PadInfo {
            kind: w.pad_kind,
            epoch: w.pad_epoch,
        };
        // A carrying unwrap (re-wrap) never unmasks: the ingress does not hold the pad key and
        // keeps `mu` opaque. A masked payload cannot be checked against the key commitment
        // without the pad, so the recipient checks it when it opens.
        let data = if carry && pad.kind != PAD_KIND_NONE {
            KeyPair::zero()
        } else {
            let d = unmask(&payload, pad, &self.header.record_id, me_secret)?;
            if !ct_eq(&dcommit(&d, labels::COMMIT), &self.header.commit) {
                return Err(Error::KeyCommitment);
            }
            d
        };
        Ok(Unwrapped {
            data,
            payload,
            pad,
            weave: weave_key,
            ad,
        })
    }

    /// The attacker's view of an open (feature `redteam`, used only by `abri redteam`): the
    /// cryptographic part of an open for the wrap of `id`, without the locator gate and without a
    /// policy. It is a function of the keys and shared secrets that the caller supplies, so it
    /// opens nothing that the full open would refuse to an attacker who holds the same inputs;
    /// the red team uses it to hand an attacker guessed secrets and leaked strand outputs and
    /// observe what the weave and the wrap authentication do with them.
    ///
    /// # Errors
    ///
    /// [`Error::NoWrap`] when no wrap is addressed to `id`, and the errors of an open.
    #[cfg(feature = "redteam")]
    pub fn redteam_unwrap(
        &self,
        id: &[u8],
        strands: &[StrandDecaps<'_>],
        epoch: u64,
        secret: Option<&OpenSecret<'_>>,
    ) -> Result<DataKey> {
        if self.stream {
            return Err(Error::Format(
                "a streamed record is opened with open_stream",
            ));
        }
        let w = self.wrap_for(id).ok_or(Error::NoWrap)?;
        let epoch = if w.first_contact { 0 } else { epoch };
        Ok(DataKey(
            self.unwrap_wrap(w, epoch, secret, strands, false)?.data,
        ))
    }

    /// Opens the record for one recipient.
    ///
    /// The order is fixed: policy check, weave, unwrap the data key under associated data that
    /// covers the body digest, check the key commitment, and only then decrypt the chunks.
    /// Nothing is returned unless every chunk authenticates and the final chunk is present.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoWrap`] when no wrap is addressed to `me`, [`Error::Policy`] when the
    /// policy refuses, [`Error::KeyCommitment`] when the unwrapped key does not match the header,
    /// and [`Error::Aead`] for any authentication failure (including a replaced body).
    pub fn open(
        &self,
        aad: &[u8],
        me: &OpenRecipient<'_>,
        now: u64,
        policy: &dyn PolicyView,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let data = self.unwrap(me, now, policy)?;
        self.decrypt(&data, aad)
    }

    /// The first half of [`ParsedRecord::open`]: unwraps the data key pair of the wrap addressed
    /// to `me` and checks it against the key commitment, without decrypting any chunk. A caller
    /// that must check something else first (a content signature, for example) does so between
    /// this call and [`ParsedRecord::decrypt`].
    ///
    /// # Errors
    ///
    /// See [`ParsedRecord::open`].
    pub fn unwrap(
        &self,
        me: &OpenRecipient<'_>,
        now: u64,
        policy: &dyn PolicyView,
    ) -> Result<DataKey> {
        Ok(DataKey(self.unwrap_key(me, now, policy)?))
    }

    /// The second half of [`ParsedRecord::open`]: decrypts every chunk under the data key pair
    /// that [`ParsedRecord::unwrap`] returned for this record.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aead`] for any authentication failure.
    pub fn decrypt(&self, data: &DataKey, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if self.stream {
            return Err(Error::Format(
                "a streamed record is opened with open_stream",
            ));
        }
        let framed = decrypt_stream(
            &data_keys(&data.0, self.header_bytes, self.header.layers),
            self.header.chunk_size,
            &chunk_aad(self.header_bytes, aad),
            self.body,
        )?;
        unframe(framed, self.header.flags, self.header.pt_commit)
    }

    /// Replaces every wrap with wraps for `recipients` and returns the new record.
    ///
    /// The data key pair is unwrapped under `me`, checked against the key commitment, wrapped
    /// for the new recipients and dropped. The header and the body are copied byte for byte, so
    /// the record identifier, the body digest and any content signature stay valid; the
    /// recipients digest is recomputed over the new wrap set. The seal-time policy check runs
    /// for every new recipient before any key operation.
    ///
    /// # Errors
    ///
    /// Returns an error for inconsistent new recipients, a policy refusal, or any error of
    /// unwrapping (see [`ParsedRecord::open`]).
    pub fn rewrap(
        &self,
        me: &OpenRecipient<'_>,
        recipients: &[Recipient<'_>],
        now: u64,
        policy: &dyn PolicyView,
    ) -> Result<Vec<u8>> {
        self.rewrap_with(me, recipients, now, policy, false)
    }

    /// Like [`ParsedRecord::rewrap`], for the holder of the pad: the data key pair is unmasked
    /// under the pad base that `me` carries ([`OpenSecret::pad`], or its relationship secret),
    /// checked against the key commitment, and masked again under the pad of every new
    /// recipient, so the new recipients need not share the pad of the old one. This is the
    /// re-wrap of an owner that rotates its own key or migrates a strand; it must not run on an
    /// ingress that is meant never to hold the data key.
    ///
    /// # Errors
    ///
    /// See [`ParsedRecord::rewrap`]; a wrong pad base is [`Error::KeyCommitment`].
    pub fn rewrap_remask(
        &self,
        me: &OpenRecipient<'_>,
        recipients: &[Recipient<'_>],
        now: u64,
        policy: &dyn PolicyView,
    ) -> Result<Vec<u8>> {
        self.rewrap_with(me, recipients, now, policy, true)
    }

    fn rewrap_with(
        &self,
        me: &OpenRecipient<'_>,
        recipients: &[Recipient<'_>],
        now: u64,
        policy: &dyn PolicyView,
        remask: bool,
    ) -> Result<Vec<u8>> {
        if self.stream {
            return Err(Error::Format("a streamed record cannot be re-wrapped"));
        }
        let plaintext_len =
            plaintext_len_of(self.body.len(), self.header.chunk_size, self.header.layers);
        let base = SealContextBase {
            sealed_at: self.header.sealed_at,
            plaintext_len,
            intent: self.header.intent,
            profile: self.header.profile,
            chunk_size: self.header.chunk_size,
        };
        let plans = plan_recipients(recipients, &base, policy)?;
        let un = self.unwrap_parts(me, now, policy, !remask)?;
        let masked = un.pad.kind != PAD_KIND_NONE && !remask;
        // The ingress carries `mu` and never holds the pad key. A relationship pad is derived
        // from the secret of the old relationship, which the next recipient does not hold, so
        // the carried record could never be opened: refuse it now rather than return an
        // unopenable record. Only an independent pad secret shared end to end can be carried.
        if masked && un.pad.kind == PAD_KIND_RELATIONSHIP {
            return Err(Error::PadNotCarriable);
        }
        if recipients.iter().any(|r| r.secret.is_none()) && self.header.flags & FLAG_NO_PAD == 0 {
            return Err(Error::InvalidArgument(
                "a first-contact wrap cannot be added to a record sealed with a pad",
            ));
        }
        if masked && recipients.iter().any(|r| r.secret.is_none()) {
            return Err(Error::InvalidArgument(
                "a masked record cannot be re-wrapped to first contact",
            ));
        }
        // A pad-less source carries the data key itself, so the new wraps are masked as at
        // seal. A masked source carries `mu` and its pad unchanged: the ingress never holds the
        // pad key, and the new recipients must hold the same pad base.
        let carry = masked.then_some(Carry {
            payload: &un.payload,
            pad: un.pad,
        });
        let wraps = build_wraps(
            &self.header_core,
            &self.body_digest(),
            if remask { &un.data } else { &un.payload },
            &self.header.record_id,
            self.header.layers,
            recipients,
            &plans,
            carry,
        )?;
        Ok(assemble(self.header_bytes, &wraps, self.body))
    }
}

/// Estimates the plaintext length from the body length (every chunk adds two tags).
fn plaintext_len_of(body_len: usize, chunk_size: u32, layers: u8) -> u64 {
    let oh = overhead(layers);
    let per = (chunk_size as usize).max(1) + oh;
    let chunks = body_len.div_ceil(per).max(1);
    body_len.saturating_sub(chunks * oh) as u64
}

/// The masked payload and pad that a re-wrap copies into every new wrap.
#[derive(Clone, Copy)]
struct Carry<'a> {
    payload: &'a KeyPair,
    pad: PadInfo,
}

struct SealContextBase<'a> {
    sealed_at: u64,
    plaintext_len: u64,
    intent: &'a str,
    profile: u8,
    chunk_size: u32,
}

/// Validates every recipient and consults the policy before any key operation. Returns the
/// strand list of each wrap.
fn plan_recipients(
    recipients: &[Recipient<'_>],
    base: &SealContextBase<'_>,
    policy: &dyn PolicyView,
) -> Result<Vec<Vec<AlgId>>> {
    if recipients.is_empty() {
        return Err(Error::InvalidArgument("no recipient"));
    }
    if recipients.len() > MAX_WRAPS {
        return Err(Error::InvalidArgument("too many recipients"));
    }
    let mut ids: BTreeSet<&[u8]> = BTreeSet::new();
    let mut plans = Vec::with_capacity(recipients.len());
    if recipients.iter().map(|r| r.id.len()).sum::<usize>() > MAX_RECIPIENT_ID_BYTES {
        return Err(Error::InvalidArgument(
            "recipient identifiers too long in all",
        ));
    }
    for r in recipients {
        if r.id.is_empty() || r.id.len() > MAX_RECIPIENT_ID {
            return Err(Error::InvalidArgument("recipient identifier length"));
        }
        if !ids.insert(r.id) {
            return Err(Error::InvalidArgument("duplicate recipient identifier"));
        }
        if r.secret.is_some_and(|s| s.key.is_zero()) {
            return Err(Error::InvalidArgument(
                "the relationship secret is all zero",
            ));
        }
        let mut algs: Vec<AlgId> = r.strands.iter().map(|s| s.strand.alg()).collect();
        if algs.iter().any(|a| a.kind() != AlgKind::Kem) {
            return Err(Error::InvalidArgument(
                "a strand is not a key encapsulation",
            ));
        }
        let first_contact = r.secret.is_none();
        if first_contact && algs.is_empty() {
            return Err(Error::InvalidArgument(
                "first contact needs at least one strand",
            ));
        }
        if !first_contact {
            algs.push(AlgId::SecretStrand);
        }
        if algs.len() > MAX_ALGS {
            return Err(Error::InvalidArgument("too many strands"));
        }
        let mut seen = BTreeSet::new();
        if !algs.iter().all(|a| seen.insert(a.code())) {
            return Err(Error::InvalidArgument("a strand is listed twice"));
        }
        policy
            .check_seal(&SealContext {
                sealed_at: base.sealed_at,
                plaintext_len: base.plaintext_len,
                intent: base.intent.to_string(),
                profile: base.profile,
                recipient_id: r.id.to_vec(),
                epoch: r.secret.map_or(0, |s| s.epoch),
                algs: algs.clone(),
                first_contact,
                chunk_size: base.chunk_size,
            })
            .map_err(|d| Error::Policy(d.reason))?;
        plans.push(algs);
    }
    Ok(plans)
}

/// Builds the encoded wraps for `recipients` over the given header core and body digest.
#[allow(clippy::too_many_arguments)]
fn build_wraps(
    header_core: &[u8; 64],
    body_digest: &[u8; 64],
    data: &KeyPair,
    record_id: &[u8; 16],
    layers: u8,
    recipients: &[Recipient<'_>],
    plans: &[Vec<AlgId>],
    carry: Option<Carry<'_>>,
) -> Result<Vec<Vec<u8>>> {
    let recipients_digest = recipients_digest(recipients.iter().map(|r| r.id));
    let zero = KeyPair::zero();
    let mut out = Vec::with_capacity(recipients.len());
    for (r, algs) in recipients.iter().zip(plans) {
        let locator = r
            .secret
            .as_ref()
            .map(|s| make_locator(r.id, s))
            .transpose()?;
        let (pad, payload) = match carry {
            Some(c) => (c.pad, c.payload.clone()),
            None => payload_for(data, record_id, r.secret.as_ref()),
        };
        let data_bytes = payload.to_bytes();
        let prefix = encode_prefix(r.id, locator.as_ref(), pad, algs);
        let core = wrap_core(header_core, &prefix, r.secret.map_or(0, |s| s.epoch));
        let secret = r.secret.map_or(&zero, |s| s.key);
        let woven = weave_encaps(secret, &core, r.strands)?;
        let cts: Vec<&[u8]> = woven.cts.iter().map(Vec::as_slice).collect();
        let keys = recipient_keys(r.id, r.strands.iter().map(|s| s.ek));
        let ad = wrap_ad(
            header_core,
            body_digest,
            &recipients_digest,
            &cts,
            &prefix,
            recipients.len(),
            &keys,
        );
        let wrap_keys = CascadeKeys::try_derive_wrap_layers(&woven.key, &ad, layers)?;
        // The weave key is unique to this wrap (fresh encapsulation, or a secret-only wrap whose
        // weave key depends on the random record identifier and data key commitment through the
        // header core), so a fixed zero nonce is safe here.
        let wrapped = encrypt_with_nonce(&wrap_keys, &[0u8; 12], &ad, &data_bytes[..])?;
        let mut w = Encoder::new();
        w.put_bytes(&prefix);
        for ct in &cts {
            w.put_bytes(ct);
        }
        w.put_bytes(&wrapped);
        out.push(w.finish());
    }
    Ok(out)
}

fn assemble(header_bytes: &[u8], wraps: &[Vec<u8>], body: &[u8]) -> Vec<u8> {
    // Every caller builds `wraps` through `plan_recipients`, which rejects more than
    // `MAX_WRAPS` recipients, so the count always fits in a `u32`. The assertion makes a
    // future removal of that bound loud in debug builds instead of emitting a wrong count.
    debug_assert!(wraps.len() <= MAX_WRAPS);
    let len = 4
        + header_bytes.len()
        + 4
        + wraps.iter().map(|w| 4 + w.len()).sum::<usize>()
        + 4
        + body.len();
    let mut wire = Encoder::with_capacity(len);
    wire.put_bytes(header_bytes)
        .put_u32(u32::try_from(wraps.len()).unwrap_or(u32::MAX));
    for w in wraps {
        wire.put_bytes(w);
    }
    wire.put_bytes(body);
    wire.finish()
}

/// Seals `plaintext` for every recipient.
///
/// # Errors
///
/// Returns an error when an argument is inconsistent (no recipient, more than [`MAX_WRAPS`],
/// duplicate or oversized identifier, a zero secret, a repeated strand, first contact without a
/// strand, an oversized intent or sender key identifier), when the policy refuses, or when a
/// strand or the operating system fails.
pub fn seal(
    plaintext: &[u8],
    params: &SealParams<'_>,
    recipients: &[Recipient<'_>],
    policy: &dyn PolicyView,
) -> Result<Vec<u8>> {
    Ok(seal_inner(plaintext, params, recipients, policy, None)?.0)
}

/// Like [`seal`], and also returns the content digest
/// `digest2(ENV_CONTENT_SIG, [header_core, body_digest])` that a content signature covers.
///
/// # Errors
///
/// See [`seal`].
pub fn seal_with_digest(
    plaintext: &[u8],
    params: &SealParams<'_>,
    recipients: &[Recipient<'_>],
    policy: &dyn PolicyView,
) -> Result<(Vec<u8>, [u8; 64])> {
    seal_inner(plaintext, params, recipients, policy, None)
}

fn seal_inner(
    plaintext: &[u8],
    params: &SealParams<'_>,
    recipients: &[Recipient<'_>],
    policy: &dyn PolicyView,
    commit_override: Option<[u8; 64]>,
) -> Result<(Vec<u8>, [u8; 64])> {
    let chunk_size = if params.chunk_size == 0 {
        DEFAULT_CHUNK_SIZE
    } else {
        params.chunk_size
    };
    if chunk_size > MAX_CHUNK_SIZE {
        return Err(Error::InvalidArgument("chunk size out of range"));
    }
    if params.intent.len() > MAX_INTENT_LEN {
        return Err(Error::InvalidArgument("intent name too long"));
    }
    if !(params.sender.is_empty() || params.sender.len() == SENDER_ID_LEN) {
        return Err(Error::InvalidArgument(
            "a sender key identifier must be 64 bytes",
        ));
    }
    let layers = match params.layers {
        0 | LAYERS_TWO => LAYERS_TWO,
        LAYERS_THREE => LAYERS_THREE,
        _ => return Err(Error::InvalidArgument("cascade layer count")),
    };
    let base = SealContextBase {
        sealed_at: params.sealed_at,
        plaintext_len: plaintext.len() as u64,
        intent: params.intent,
        profile: params.profile,
        chunk_size,
    };
    let plans = plan_recipients(recipients, &base, policy)?;

    let data = KeyPair::random()?;
    let mut record_id = [0u8; 16];
    getrandom::fill(&mut record_id).map_err(|_| Error::Random)?;
    let signed = !params.sender.is_empty();
    // Framing: a signed record carries a random salt before the plaintext, and the header
    // carries the plaintext commitment `digest2(ENV_PLAINTEXT, [salt, plaintext])`, which the
    // content signature covers through the header core; then the padding.
    let mut framed = Zeroizing::new(Vec::with_capacity(PLAINTEXT_SALT_LEN + plaintext.len() + 1));
    let mut pt_commit = [0u8; 64];
    if signed {
        let mut salt = [0u8; PLAINTEXT_SALT_LEN];
        getrandom::fill(&mut salt).map_err(|_| Error::Random)?;
        pt_commit = digest2(env_labels::ENV_PLAINTEXT, &[&salt, plaintext]);
        framed.extend_from_slice(&salt);
    }
    framed.extend_from_slice(plaintext);
    let padded = params.pad != PadMode::None;
    if padded {
        let target = padded_len(framed.len(), chunk_size, params.pad);
        framed.push(0x80);
        framed.resize(target, 0);
    }
    let no_pad = recipients.iter().any(|r| r.secret.is_none());
    let header = Header {
        sealed_at: params.sealed_at,
        record_id,
        chunk_size,
        flags: (u8::from(signed) * FLAG_SIGNED)
            | (u8::from(no_pad) * FLAG_NO_PAD)
            | (u8::from(padded) * FLAG_PADDED),
        sender: params.sender,
        intent: params.intent,
        profile: params.profile,
        layers,
        pt_commit: if signed { &pt_commit } else { &[] },
        commit: commit_override.unwrap_or_else(|| dcommit(&data, labels::COMMIT)),
    };
    let header_bytes = header.encode();
    let header_core = digest2(env_labels::ENV_HEADER, &[&header_bytes]);
    // The body is sealed first, so that every wrap can authenticate its digest.
    let body = encrypt_stream(
        &data_keys(&data, &header_bytes, layers),
        chunk_size,
        &chunk_aad(&header_bytes, params.aad),
        &framed,
    )?;
    let body_digest = digest2(env_labels::ENV_BODY, &[&body]);
    let wraps = build_wraps(
        &header_core,
        &body_digest,
        &data,
        &record_id,
        layers,
        recipients,
        &plans,
        None,
    )?;
    Ok((
        assemble(&header_bytes, &wraps, &body),
        content_digest_of(&header_core, &body_digest),
    ))
}

/// Reads the public description of a record without any key.
///
/// # Errors
///
/// Returns an error for a malformed record.
pub fn inspect(record: &[u8]) -> Result<RecordInfo> {
    Ok(parse(record)?.info())
}

/// Opens a record for one recipient: [`parse`] followed by [`ParsedRecord::open`].
///
/// # Errors
///
/// See [`ParsedRecord::open`].
pub fn open(
    record: &[u8],
    aad: &[u8],
    me: &OpenRecipient<'_>,
    now: u64,
    policy: &dyn PolicyView,
) -> Result<Zeroizing<Vec<u8>>> {
    parse(record)?.open(aad, me, now, policy)
}

/// Re-wraps a record for the holder of the pad: [`parse`] followed by
/// [`ParsedRecord::rewrap_remask`].
///
/// # Errors
///
/// See [`ParsedRecord::rewrap_remask`].
pub fn rewrap_remask(
    record: &[u8],
    me: &OpenRecipient<'_>,
    recipients: &[Recipient<'_>],
    now: u64,
    policy: &dyn PolicyView,
) -> Result<Vec<u8>> {
    parse(record)?.rewrap_remask(me, recipients, now, policy)
}

/// Re-wraps a record: [`parse`] followed by [`ParsedRecord::rewrap`].
///
/// # Errors
///
/// See [`ParsedRecord::rewrap`].
pub fn rewrap(
    record: &[u8],
    me: &OpenRecipient<'_>,
    recipients: &[Recipient<'_>],
    now: u64,
    policy: &dyn PolicyView,
) -> Result<Vec<u8>> {
    parse(record)?.rewrap(me, recipients, now, policy)
}

/// Returns the bytes one wrap carries according to the white paper: the strand ciphertexts plus the wrapped data
/// key pair (64 bytes and two 16-byte tags). `SecretStrand` contributes nothing.
///
/// For Compact (ML-KEM-768, P-384, secret strand) this is 1,281.
///
/// # Errors
///
/// Returns an error when an algorithm has no fixed ciphertext length.
pub fn wrap_payload_len(algs: &[AlgId]) -> Result<usize> {
    wrap_payload_len_layers(algs, LAYERS_TWO)
}

/// Like [`wrap_payload_len`] under a cascade of `layers` layers.
///
/// # Errors
///
/// Returns an error when an algorithm has no fixed ciphertext length.
pub fn wrap_payload_len_layers(algs: &[AlgId], layers: u8) -> Result<usize> {
    let mut n = 64 + overhead(layers);
    for a in algs {
        n += a
            .ciphertext_len()
            .ok_or(abri_core::Error::Unsupported(*a))?;
    }
    Ok(n)
}

/// Returns the exact encoded length of one wrap, including its framing (length prefixes, the
/// recipient identifier, the flag, the locator, and the algorithm codes). The wrap uses the
/// secret strand, and carries a locator, when `algs` ends with `SecretStrand`.
///
/// # Errors
///
/// Returns an error when an algorithm has no fixed ciphertext length.
pub fn wrap_encoded_len(id_len: usize, algs: &[AlgId]) -> Result<usize> {
    wrap_encoded_len_layers(id_len, algs, LAYERS_TWO)
}

/// Like [`wrap_encoded_len`] under a cascade of `layers` layers.
///
/// # Errors
///
/// Returns an error when an algorithm has no fixed ciphertext length.
pub fn wrap_encoded_len_layers(id_len: usize, algs: &[AlgId], layers: u8) -> Result<usize> {
    let loc = if algs.last() == Some(&AlgId::SecretStrand) {
        LOCATOR_LEN
    } else {
        0
    };
    // bytes(id) || bool || bytes(locator) || u8 pad kind || u64 pad epoch || u16 n || codes
    let prefix = 4 + id_len + 1 + 4 + loc + 1 + 8 + 2 + 2 * algs.len();
    let mut n = 4 + prefix + 4 + 64 + overhead(layers);
    for a in algs {
        if *a != AlgId::SecretStrand {
            n += 4 + a
                .ciphertext_len()
                .ok_or(abri_core::Error::Unsupported(*a))?;
        }
    }
    Ok(n)
}

/// Returns the encoded length of a record header for an intent name of `intent_len` bytes and
/// a sender key identifier of `sender_len` bytes (0 when unsigned): `116 + intent_len +
/// sender_len`, plus 64 when the record is signed (the plaintext commitment).
pub fn header_len(intent_len: usize, sender_len: usize) -> usize {
    let commit = if sender_len == 0 { 0 } else { 64 };
    1 + 8 + (4 + 16) + 4 + 1 + (4 + sender_len) + (4 + intent_len) + 1 + 1 + (4 + commit) + (4 + 64)
}

/// Returns the exact length of a sealed record for the given plaintext length, chunk size,
/// header field lengths and recipients `(identifier length, strand list)`.
///
/// # Errors
///
/// Returns an error when an algorithm has no fixed ciphertext length.
pub fn record_len(
    plaintext_len: usize,
    chunk_size: u32,
    intent_len: usize,
    sender_len: usize,
    recipients: &[(usize, &[AlgId])],
) -> Result<usize> {
    record_len_with(
        plaintext_len,
        chunk_size,
        intent_len,
        sender_len,
        recipients,
        LAYERS_TWO,
        PadMode::None,
    )
}

/// Like [`record_len`] for a record sealed with `layers` cascade layers and body padding `pad`.
/// A signed record (`sender_len` of 64) carries a 32-byte salt before the plaintext.
///
/// # Errors
///
/// Returns an error when an algorithm has no fixed ciphertext length.
pub fn record_len_with(
    plaintext_len: usize,
    chunk_size: u32,
    intent_len: usize,
    sender_len: usize,
    recipients: &[(usize, &[AlgId])],
    layers: u8,
    pad: PadMode,
) -> Result<usize> {
    let chunk_size = if chunk_size == 0 {
        DEFAULT_CHUNK_SIZE
    } else {
        chunk_size
    };
    let mut n = 4 + header_len(intent_len, sender_len) + 4;
    for (id_len, algs) in recipients {
        n += 4 + wrap_encoded_len_layers(*id_len, algs, layers)?;
    }
    let framed = plaintext_len
        + if sender_len == 0 {
            0
        } else {
            PLAINTEXT_SALT_LEN
        };
    let framed = padded_len(framed, chunk_size, pad);
    Ok(n + 4 + stream_len_layers(framed, chunk_size, layers))
}

#[cfg(test)]
impl<'a> Recipient<'a> {
    pub(crate) fn test_seal_with_commit(
        pt: &[u8],
        params: &SealParams<'_>,
        recipients: &[Recipient<'_>],
        commit: [u8; 64],
    ) -> Result<Vec<u8>> {
        Ok(seal_inner(
            pt,
            params,
            recipients,
            &crate::policy::AllowAll,
            Some(commit),
        )?
        .0)
    }
}
