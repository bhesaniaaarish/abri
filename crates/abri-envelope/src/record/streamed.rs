// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Streamed records: the record format for data of any size, sealed and opened chunk by chunk
//! with memory that does not depend on the input size.
//!
//! The record of [`super`] seals the body first because every wrap authenticates the body
//! digest, and it frames the body with a 4-byte length; both need the whole input in memory (or a
//! second pass over it). A streamed record keeps the same header fields, the same wraps (weave,
//! locator, key commitment) and the same STREAM chunking of the cascade, and changes only what
//! cannot be done in one pass:
//!
//! ```text
//! streamed = head || frame* || trailer
//! head     = bytes(header) || u32 wrap_count || bytes(wrap)* || bytes(head_signature)
//! header   = as a record header, with version byte 5
//! frame    = u8 kind (0 data, 1 final) || u32 ct_len || ct        (ct = one cascade chunk)
//! trailer  = tag_1 || ... || tag_k (32 bytes each, in wrap order) || bytes(content_signature)
//! ```
//!
//! * The head (header and wraps) comes first, so a receiver can unwrap the data key before it
//!   reads any chunk and a sender can write it before it has seen the input. The associated data
//!   of a wrap, `a_w = digest2(ENV_STREAM_WRAP_AD, [header_core, recipients_digest, ct_digest,
//!   prefix, be32(wrap_count), recipient_keys])`, covers the header, the recipient set, the
//!   strand ciphertexts, the prefix, the wrap count and the binding of the recipient identifier
//!   to its encapsulation keys, but not the body, which is not known yet.
//! * When the header names a sender (flag [`FLAG_SIGNED`]), the head ends with the sender's
//!   signature over `head_digest = digest2(ENV_STREAM_HEAD_SIG, [header_core,
//!   recipients_digest, u32 wrap_count, wrap_1, ..., wrap_k])`. The header carries the key
//!   commitment, so a verified head signature means that the data key under which the chunks
//!   decrypt was chosen by the signer: a party that only knows the receiver's public bundle can
//!   no longer write a stream that claims a signer, and the receiver refuses such a stream before
//!   the first chunk.
//! * The body is bound at the end. Every frame (kind, length and ciphertext) is hashed as it
//!   is written into `body_digest = StreamDigest2(ENV_STREAM_BODY)` (the length of the body is
//!   appended, not prefixed). The trailer holds, for each wrap, `tag_i = dkdf(weave_key_i,
//!   a_w_i || body_digest, ENV_STREAM_END)`. Only a holder of the weave key of wrap `i` can
//!   compute `tag_i`, so a co-recipient that knows the data key can neither replace, truncate nor
//!   extend the body of a wrap whose weave key it lacks.
//! * Chunks are the STREAM chunks of the cascade: the nonce holds the chunk counter and the
//!   final flag, the associated data is the header digest and the caller's data, so chunks
//!   cannot be reordered, dropped, duplicated, moved to another record or cut short. The frame
//!   kind byte is not trusted: it selects the final flag of the nonce, so a wrong kind fails
//!   authentication.
//! * The content signature (when the header names a sender) covers
//!   `digest2(ENV_CONTENT_SIG, [header_core, body_digest])` and travels in the trailer.
//!
//! ## No plaintext before every check
//!
//! A one-pass open cannot know that a stream authenticates before it has read the trailer, so
//! no function of this module hands plaintext to the caller before then:
//!
//! * [`ParsedRecord::open_stream`] stages each authenticated chunk in a [`StagingSink`], whose
//!   contract is that staged bytes are not readable by anyone, and calls
//!   [`StagingSink::commit`] only after the trailer tag, the content signature and the end of
//!   the input have been checked; on any failure it calls [`StagingSink::abort`].
//! * [`ParsedRecord::verify_stream`] reads the whole stream once, decrypting and discarding
//!   every chunk, and checks the trailer and the signatures; [`VerifiedStream::write_verified`]
//!   then reads the frames a second time (the input must be seekable) and writes plaintext only
//!   for frames whose running digest matches the fingerprints recorded in the first pass, so a
//!   file changed between the passes yields an error, never different plaintext.
//!
//! A streamed record cannot be re-wrapped without reading the body (a re-wrap would have to
//! recompute the trailer tags over the whole body); use a v3 record for relay by re-wrapping.

use std::io::{Read, Write};

use abri_core::{
    ct_eq, dcommit, digest2, dkdf, labels, Encoder, KeyPair, StreamDigest2, Zeroizing,
};

use super::{
    chunk_aad, content_digest_of, count_bytes, data_keys, encode_prefix, make_locator, parse_head,
    payload_for, plan_recipients, recipient_keys, recipients_digest, wrap_core, Header,
    OpenRecipient, ParsedRecord, Recipient, SealContextBase, SealParams, Unwrapped, FLAG_NO_PAD,
    FLAG_SIGNED, MAX_INTENT_LEN, MAX_WRAPS, SENDER_ID_LEN,
};
use crate::cascade::{
    chunk_nonce, decrypt_with_nonce, encrypt_with_nonce, CascadeKeys, CHUNK_OVERHEAD,
    DEFAULT_CHUNK_SIZE, LAYERS_TWO, MAX_CHUNK_SIZE,
};
use crate::error::{Error, Result};
use crate::labels as env_labels;
use crate::policy::PolicyView;
use crate::weave::weave_encaps;

/// Header version byte of a streamed record.
pub const STREAM_RECORD_VERSION: u8 = 7;
/// Length of one trailer tag in bytes.
pub const TRAILER_TAG_LEN: usize = 32;
/// Largest head or content signature accepted: 128 KiB.
pub const MAX_SIGNATURE_LEN: usize = 128 * 1024;
/// Largest head (header and wraps) accepted when reading: 64 MiB.
pub const MAX_HEAD_LEN: usize = 64 * 1024 * 1024;
/// Largest number of frame fingerprints that [`ParsedRecord::verify_stream`] keeps (4 MiB of
/// memory); beyond it fingerprints cover groups of frames, doubled as needed.
pub const MAX_FINGERPRINTS: usize = 1 << 17;
/// Largest plaintext that the second pass of a two-pass open holds at once (one group of
/// frames between two fingerprints): 64 MiB. A stream whose frame count would make a group
/// larger than this is refused at seal ([`Error::TooLarge`]), so nothing sealable is unopenable,
/// and the same bound refuses it at open with the same error. With [`MAX_FINGERPRINTS`]
/// fingerprints it admits about 2^43 bytes (8 TiB) of plaintext at every chunk size.
pub const MAX_GROUP_BYTES: u64 = 64 * 1024 * 1024;
/// Largest header accepted when reading: 1 KiB.
const MAX_HEADER_LEN: usize = 1024;
/// Frame kind of a chunk that is followed by another chunk.
const FRAME_DATA: u8 = 0;
/// Frame kind of the last chunk.
const FRAME_FINAL: u8 = 1;
/// Length of the frame head: kind and ciphertext length.
const FRAME_HEAD: usize = 5;
/// Length of one frame fingerprint: 16 bytes of each half of the running body digest.
const PRINT_LEN: usize = 32;

/// What a streamed seal produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealOutcome {
    /// Plaintext bytes read from the input.
    pub plaintext_len: u64,
    /// Bytes written to the output.
    pub written: u64,
    /// Number of chunks.
    pub chunks: u64,
    /// The digest that a content signature covers.
    pub content_digest: [u8; 64],
}

/// What a streamed open produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenOutcome {
    /// Plaintext bytes committed to the sink or written to the output.
    pub plaintext_len: u64,
    /// Number of chunks.
    pub chunks: u64,
}

/// Where a one-pass streamed open puts the plaintext until the whole stream has been checked.
///
/// The contract: bytes given to [`StagingSink::stage`] must not become readable by anyone (no
/// other process, no other part of the program) until [`StagingSink::commit`] returns, and
/// [`StagingSink::abort`] must destroy them. The facade crate implements it for an anonymous
/// temporary file renamed into place on commit and for a bounded memory buffer; it is the
/// extension point for a store with transactions (stage in a transaction, commit it).
pub trait StagingSink {
    /// Stages authenticated, not yet verified plaintext.
    ///
    /// # Errors
    ///
    /// Any error ends the open with that error and the sink is aborted.
    fn stage(&mut self, plaintext: &[u8]) -> Result<()>;
    /// Makes everything staged visible, once, after every check has passed.
    ///
    /// # Errors
    ///
    /// A failing commit ends the open with that error; the sink is then aborted.
    fn commit(&mut self) -> Result<()>;
    /// Destroys everything staged. Called on every failure, also after a failed commit.
    fn abort(&mut self);
}

/// Which signature a [`ContentVerifier`] is asked to check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignaturePart {
    /// The head signature, over [`ParsedRecord::stream_head_digest`], checked before the first
    /// chunk.
    Head,
    /// The content signature, over the content digest, checked after the trailer tag.
    Content,
}

/// The verification of the signatures of a streamed open: called with the part, the digest and
/// the signature (empty when the header announces none).
pub type ContentVerifier<'a> = &'a mut dyn FnMut(SignaturePart, &[u8; 64], &[u8]) -> Result<()>;

/// Associated data of one wrap of a streamed record (see the module documentation).
pub(super) fn stream_wrap_ad(
    header_core: &[u8; 64],
    recipients_digest: &[u8; 64],
    cts: &[&[u8]],
    prefix: &[u8],
    wrap_count: usize,
    recipient_keys: &[u8; 64],
) -> [u8; 64] {
    #[cfg(feature = "mutants")]
    let prefix = super::mutant_prefix(prefix);
    let ct_digest = digest2(env_labels::ENV_WRAP_CT, cts);
    digest2(
        env_labels::ENV_STREAM_WRAP_AD,
        &[
            header_core,
            recipients_digest,
            &ct_digest,
            prefix,
            &count_bytes(wrap_count),
            recipient_keys,
        ],
    )
}

/// The digest that the head signature covers (see the module documentation).
pub(super) fn head_digest_of(
    header_core: &[u8; 64],
    recipients_digest: &[u8; 64],
    wraps: &[&[u8]],
) -> [u8; 64] {
    let count = (wraps.len() as u32).to_be_bytes();
    let mut parts: Vec<&[u8]> = Vec::with_capacity(wraps.len() + 3);
    parts.push(header_core);
    parts.push(recipients_digest);
    parts.push(&count);
    parts.extend_from_slice(wraps);
    digest2(env_labels::ENV_STREAM_HEAD_SIG, &parts)
}

fn end_tag(weave: &KeyPair, ad: &[u8; 64], body_digest: &[u8; 64]) -> [u8; TRAILER_TAG_LEN] {
    let mut input = Zeroizing::new([0u8; 128]);
    input[..64].copy_from_slice(ad);
    input[64..].copy_from_slice(body_digest);
    let t = dkdf(weave, &input[..], env_labels::ENV_STREAM_END);
    let mut out = [0u8; TRAILER_TAG_LEN];
    out.copy_from_slice(&t[..]);
    out
}

fn io_error(e: &std::io::Error) -> Error {
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        Error::Format("truncated stream")
    } else {
        Error::Io(e.kind().to_string())
    }
}

/// Reads into `buf` until it is full or the input ends; returns the number of bytes read.
fn fill<R: Read + ?Sized>(input: &mut R, buf: &mut [u8]) -> Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match input.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(io_error(&e)),
        }
    }
    Ok(n)
}

fn read_exact<R: Read + ?Sized>(input: &mut R, buf: &mut [u8]) -> Result<()> {
    if fill(input, buf)? == buf.len() {
        Ok(())
    } else {
        Err(Error::Format("truncated stream"))
    }
}

fn write_all<W: Write + ?Sized>(output: &mut W, bytes: &[u8], written: &mut u64) -> Result<()> {
    output.write_all(bytes).map_err(|e| io_error(&e))?;
    *written += bytes.len() as u64;
    Ok(())
}

/// Builds the wraps of a streamed record and keeps, for each, the weave key and associated data
/// that the trailer tag needs.
type WrapKeys = Vec<(KeyPair, [u8; 64])>;

fn build_stream_wraps(
    header_core: &[u8; 64],
    data: &KeyPair,
    record_id: &[u8; 16],
    recipients: &[Recipient<'_>],
    plans: &[Vec<abri_core::AlgId>],
) -> Result<(Vec<Vec<u8>>, WrapKeys)> {
    let recipients_digest = recipients_digest(recipients.iter().map(|r| r.id));
    let zero = KeyPair::zero();
    let mut out = Vec::with_capacity(recipients.len());
    let mut keys = Vec::with_capacity(recipients.len());
    for (r, algs) in recipients.iter().zip(plans) {
        let locator = r
            .secret
            .as_ref()
            .map(|s| make_locator(r.id, s))
            .transpose()?;
        let (pad, payload) = payload_for(data, record_id, r.secret.as_ref());
        let data_bytes = payload.to_bytes();
        let prefix = encode_prefix(r.id, locator.as_ref(), pad, algs);
        let core = wrap_core(header_core, &prefix, r.secret.map_or(0, |s| s.epoch));
        let secret = r.secret.map_or(&zero, |s| s.key);
        let woven = weave_encaps(secret, &core, r.strands)?;
        let cts: Vec<&[u8]> = woven.cts.iter().map(Vec::as_slice).collect();
        let bound = recipient_keys(r.id, r.strands.iter().map(|s| s.ek));
        let ad = stream_wrap_ad(
            header_core,
            &recipients_digest,
            &cts,
            &prefix,
            recipients.len(),
            &bound,
        );
        let wrap_keys = CascadeKeys::derive_wrap(&woven.key, &ad);
        let wrapped = encrypt_with_nonce(&wrap_keys, &[0u8; 12], &ad, &data_bytes[..])?;
        let mut w = Encoder::new();
        w.put_bytes(&prefix);
        for ct in &cts {
            w.put_bytes(ct);
        }
        w.put_bytes(&wrapped);
        out.push(w.finish());
        keys.push((woven.key, ad));
    }
    Ok((out, keys))
}

/// The function that signs a digest of a streamed record (called twice for a signed record:
/// with the head digest before the first chunk and with the content digest at the end).
pub type ContentSigner<'a> = &'a dyn Fn(&[u8; 64]) -> Result<Vec<u8>>;

fn signed_by(signer: ContentSigner<'_>, digest: &[u8; 64]) -> Result<Vec<u8>> {
    let signature = signer(digest)?;
    if signature.is_empty() || signature.len() > MAX_SIGNATURE_LEN {
        return Err(Error::InvalidArgument("signature length out of range"));
    }
    Ok(signature)
}

/// Seals everything read from `input` for every recipient and writes the streamed record to
/// `output`, chunk by chunk. Memory use is one chunk plus the head, whatever the input size.
///
/// `max_plaintext` bounds the plaintext length: the seal fails with [`Error::TooLarge`] when
/// the input is longer (what was written up to then is incomplete and must be discarded). When
/// `params.sender` is non-empty, `signer` must be given and is called twice, with the head
/// digest before anything is written and with the content digest at the end; when it is empty,
/// `signer` must be `None`. The seal-time policy check sees `plaintext_len == 0` because the
/// length is not known in advance.
///
/// # Errors
///
/// As [`super::seal`] for inconsistent arguments and policy refusals, [`Error::TooLarge`] and
/// [`Error::Io`] for failing input or output. On any error the output is incomplete.
pub fn seal_stream<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
    params: &SealParams<'_>,
    recipients: &[Recipient<'_>],
    policy: &dyn PolicyView,
    max_plaintext: u64,
    signer: Option<ContentSigner<'_>>,
) -> Result<SealOutcome> {
    seal_stream_bounded(
        input,
        output,
        params,
        recipients,
        policy,
        max_plaintext,
        signer,
        (MAX_FINGERPRINTS, MAX_GROUP_BYTES),
    )
}

/// [`seal_stream`] with given fingerprint and group bounds `(max_prints, max_group)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn seal_stream_bounded<R: Read + ?Sized, W: Write + ?Sized>(
    input: &mut R,
    output: &mut W,
    params: &SealParams<'_>,
    recipients: &[Recipient<'_>],
    policy: &dyn PolicyView,
    max_plaintext: u64,
    signer: Option<ContentSigner<'_>>,
    (max_prints, max_group): (usize, u64),
) -> Result<SealOutcome> {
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
    if params.sender.is_empty() != signer.is_none() {
        return Err(Error::InvalidArgument(
            "a signer is needed exactly when a sender key identifier is given",
        ));
    }
    let base = SealContextBase {
        sealed_at: params.sealed_at,
        plaintext_len: 0,
        intent: params.intent,
        profile: params.profile,
        chunk_size,
    };
    let plans = plan_recipients(recipients, &base, policy)?;

    let data = KeyPair::random()?;
    let mut record_id = [0u8; 16];
    getrandom::fill(&mut record_id).map_err(|_| Error::Random)?;
    let header = Header {
        sealed_at: params.sealed_at,
        record_id,
        chunk_size,
        flags: (u8::from(!params.sender.is_empty()) * FLAG_SIGNED)
            | (u8::from(recipients.iter().any(|r| r.secret.is_none())) * FLAG_NO_PAD),
        sender: params.sender,
        intent: params.intent,
        profile: params.profile,
        layers: LAYERS_TWO,
        pt_commit: &[],
        commit: dcommit(&data, labels::COMMIT),
    };
    let header_bytes = header.encode_version(STREAM_RECORD_VERSION);
    let header_core = digest2(env_labels::ENV_HEADER, &[&header_bytes]);
    let (wraps, wrap_keys) =
        build_stream_wraps(&header_core, &data, &record_id, recipients, &plans)?;
    let head_signature = match signer {
        Some(sign) => {
            let rd = recipients_digest(recipients.iter().map(|r| r.id));
            let encoded: Vec<&[u8]> = wraps.iter().map(Vec::as_slice).collect();
            signed_by(sign, &head_digest_of(&header_core, &rd, &encoded))?
        }
        None => Vec::new(),
    };

    let mut written = 0u64;
    let mut head = Encoder::new();
    head.put_bytes(&header_bytes).put_u32(wraps.len() as u32);
    for w in &wraps {
        head.put_bytes(w);
    }
    head.put_bytes(&head_signature);
    write_all(output, &head.finish(), &mut written)?;

    let keys = data_keys(&data, &header_bytes, LAYERS_TWO);
    let aad = chunk_aad(&header_bytes, params.aad);
    drop(data);
    let cs = chunk_size as usize;
    let mut buf = Zeroizing::new(vec![0u8; cs]);
    let mut pending: Option<u8> = None;
    let mut digest = StreamDigest2::new(env_labels::ENV_STREAM_BODY);
    let mut total = 0u64;
    let mut counter = 0u64;
    loop {
        let mut n = 0;
        if let Some(b) = pending.take() {
            buf[0] = b;
            n = 1;
        }
        n += fill(input, &mut buf[n..])?;
        let is_final = if n < cs {
            true
        } else {
            let mut one = [0u8; 1];
            if fill(input, &mut one)? == 0 {
                true
            } else {
                pending = Some(one[0]);
                false
            }
        };
        total += n as u64;
        if total > max_plaintext {
            return Err(Error::TooLarge);
        }
        // Never seal what the two-pass open would refuse.
        check_openable(counter + 1, u64::from(chunk_size), max_prints, max_group)?;
        let ad = frame_ad(&aad, n + CHUNK_OVERHEAD);
        let ct = encrypt_with_nonce(&keys, &chunk_nonce(counter, is_final), &ad, &buf[..n])?;
        let mut frame_head = [0u8; FRAME_HEAD];
        frame_head[0] = if is_final { FRAME_FINAL } else { FRAME_DATA };
        frame_head[1..].copy_from_slice(&(ct.len() as u32).to_be_bytes());
        digest.update(&frame_head);
        digest.update(&ct);
        write_all(output, &frame_head, &mut written)?;
        write_all(output, &ct, &mut written)?;
        if is_final {
            break;
        }
        counter = counter
            .checked_add(1)
            .ok_or(Error::InvalidArgument("chunk counter exhausted"))?;
    }
    let chunks = counter + 1;
    let body_digest = digest.finalize();
    let content_digest = content_digest_of(&header_core, &body_digest);
    let mut trailer = Vec::with_capacity(TRAILER_TAG_LEN * wrap_keys.len() + 4);
    for (weave, ad) in &wrap_keys {
        trailer.extend_from_slice(&end_tag(weave, ad, &body_digest));
    }
    let signature = match signer {
        Some(sign) => signed_by(sign, &content_digest)?,
        None => Vec::new(),
    };
    trailer.extend_from_slice(&(signature.len() as u32).to_be_bytes());
    trailer.extend_from_slice(&signature);
    write_all(output, &trailer, &mut written)?;
    output.flush().map_err(|e| io_error(&e))?;
    Ok(SealOutcome {
        plaintext_len: total,
        written,
        chunks,
        content_digest,
    })
}

/// Reads the head of a streamed record (`bytes(header) || u32 wrap_count || bytes(wrap)* ||
/// bytes(head_signature)`) from `input` and returns its canonical bytes, ready for
/// [`parse_head`]. Nothing is allocated from a claimed length before the bytes arrive, and the
/// head may not exceed [`MAX_HEAD_LEN`].
///
/// # Errors
///
/// Returns [`Error::Format`] for a truncated or oversized head and [`Error::Io`] for a failing
/// input.
///
/// The whole head (header, wraps, signature and every length prefix) stays within
/// [`MAX_HEAD_LEN`] bytes; each field is checked before it is read.
pub fn read_head<R: Read + ?Sized>(input: &mut R) -> Result<Vec<u8>> {
    let mut head = Vec::new();
    let mut len4 = [0u8; 4];
    read_exact(input, &mut len4)?;
    let hl = u32::from_be_bytes(len4) as usize;
    if hl > MAX_HEADER_LEN {
        return Err(Error::Format("header too long"));
    }
    head.extend_from_slice(&len4);
    read_into(input, hl, &mut head)?;
    read_exact(input, &mut len4)?;
    let n = u32::from_be_bytes(len4) as usize;
    if n == 0 || n > MAX_WRAPS {
        return Err(Error::Format("wrap count out of range"));
    }
    head.extend_from_slice(&len4);
    for _ in 0..n {
        read_exact(input, &mut len4)?;
        let wl = u32::from_be_bytes(len4) as usize;
        check_head_room(head.len(), wl)?;
        head.extend_from_slice(&len4);
        read_into(input, wl, &mut head)?;
    }
    read_exact(input, &mut len4)?;
    let sl = u32::from_be_bytes(len4) as usize;
    if sl > MAX_SIGNATURE_LEN {
        return Err(Error::Format("head signature too long"));
    }
    check_head_room(head.len(), sl)?;
    head.extend_from_slice(&len4);
    read_into(input, sl, &mut head)?;
    Ok(head)
}

/// Refuses a field of `len` bytes, with its 4-byte length prefix, that would take a head of
/// `current` bytes past [`MAX_HEAD_LEN`]; the check runs before anything is read or allocated.
fn check_head_room(current: usize, len: usize) -> Result<()> {
    if current.saturating_add(4).saturating_add(len) > MAX_HEAD_LEN {
        Err(Error::Format("head too long"))
    } else {
        Ok(())
    }
}

/// Appends exactly `len` bytes from `input` to `out`, without trusting `len` for allocation.
fn read_into<R: Read + ?Sized>(input: &mut R, len: usize, out: &mut Vec<u8>) -> Result<()> {
    let before = out.len();
    input
        .take(len as u64)
        .read_to_end(out)
        .map_err(|e| io_error(&e))?;
    if out.len() - before != len {
        return Err(Error::Format("truncated stream"));
    }
    Ok(())
}

/// Parses the head that [`read_head`] returned. See [`parse_head`].
///
/// # Errors
///
/// See [`parse_head`].
pub fn parse_stream_head(head: &[u8]) -> Result<ParsedRecord<'_>> {
    let parsed = parse_head(head)?;
    // Streamed chunks are sealed and opened with the two-layer cascade only. A head that names
    // another layer count is refused here, so the authenticated field cannot disagree with the
    // keys that the frames use.
    if parsed.layers() != LAYERS_TWO {
        return Err(Error::Format("stream cascade layers"));
    }
    Ok(parsed)
}

/// The keys of a streamed open after the data key has been unwrapped and the head checked.
struct FrameKeys {
    keys: CascadeKeys,
    aad: [u8; 64],
    full: usize,
    max_plaintext: u64,
}

/// One frame read and decrypted.
struct Frame {
    is_final: bool,
}

impl FrameKeys {
    /// Reads one frame into `ct`, feeds its bytes to `digest` and returns its plaintext.
    fn next<R: Read + ?Sized>(
        &self,
        input: &mut R,
        counter: u64,
        ct: &mut [u8],
        digest: &mut StreamDigest2,
        keyed: Option<&mut StreamDigest2>,
    ) -> Result<(Frame, Zeroizing<Vec<u8>>)> {
        let mut fh = [0u8; FRAME_HEAD];
        read_exact(input, &mut fh)?;
        let is_final = match fh[0] {
            FRAME_DATA => false,
            FRAME_FINAL => true,
            _ => return Err(Error::Format("unknown frame kind")),
        };
        let len = u32::from_be_bytes([fh[1], fh[2], fh[3], fh[4]]) as usize;
        let ok = if is_final {
            (CHUNK_OVERHEAD..=self.full).contains(&len)
        } else {
            len == self.full
        };
        if !ok {
            return Err(Error::Format("frame length"));
        }
        read_exact(input, &mut ct[..len])?;
        digest.update(&fh);
        digest.update(&ct[..len]);
        if let Some(k) = keyed {
            k.update(&fh);
            k.update(&ct[..len]);
        }
        let pt = decrypt_with_nonce(
            &self.keys,
            &chunk_nonce(counter, is_final),
            &frame_ad(&self.aad, len),
            &ct[..len],
        )?;
        Ok((Frame { is_final }, pt))
    }
}

/// The group (frames per fingerprint) that the first pass reaches after `frames` frames when it
/// keeps at most `max_prints` fingerprints: the smallest power of two `g` with
/// `frames / g <= max_prints`.
fn group_for(frames: u64, max_prints: usize) -> u64 {
    let max = (max_prints.max(2)) as u64;
    let mut g = 1u64;
    while frames / g > max {
        g = g.saturating_mul(2);
    }
    g
}

/// Refuses a stream of `frames` frames of `chunk_size` plaintext bytes whose second pass would
/// hold more than `max_group` bytes at once.
fn check_openable(frames: u64, chunk_size: u64, max_prints: usize, max_group: u64) -> Result<()> {
    if group_for(frames, max_prints).saturating_mul(chunk_size.max(1)) > max_group {
        return Err(Error::TooLarge);
    }
    Ok(())
}

/// Associated data of one frame: the chunk associated data and the frame's ciphertext length,
/// so the length field read ahead of the ciphertext is authenticated by the chunk itself.
fn frame_ad(aad: &[u8; 64], ct_len: usize) -> [u8; 68] {
    let mut out = [0u8; 68];
    out[..64].copy_from_slice(aad);
    out[64..].copy_from_slice(&count_bytes(ct_len));
    out
}

/// A running digest of the frames keyed by a secret salt (the salt is absorbed first).
fn keyed_digest(salt: &[u8; 32]) -> StreamDigest2 {
    let mut d = StreamDigest2::new(env_labels::ENV_STREAM_BODY);
    d.update(salt);
    d
}

/// The running fingerprint of the frames read so far: 16 bytes of each half of the keyed digest.
fn print_of(digest: &StreamDigest2) -> [u8; PRINT_LEN] {
    let d = digest.clone().finalize();
    let mut p = [0u8; PRINT_LEN];
    p[..16].copy_from_slice(&d[..16]);
    p[16..].copy_from_slice(&d[32..48]);
    p
}

/// A streamed record whose every check passed in a first pass ([`ParsedRecord::verify_stream`]),
/// ready to be decrypted again from the same bytes.
pub struct VerifiedStream {
    frame_keys: FrameKeys,
    /// Frames per fingerprint (a power of two).
    pub(crate) group: u64,
    pub(crate) prints: Vec<[u8; PRINT_LEN]>,
    /// The keyed digest of every frame of the first pass, compared at the end of the second.
    keyed_final: [u8; 64],
    /// The secret salt of the keyed fingerprints of this open.
    salt: Zeroizing<[u8; 32]>,
    body_digest: [u8; 64],
    outcome: OpenOutcome,
}

impl core::fmt::Debug for VerifiedStream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifiedStream")
            .field("outcome", &self.outcome)
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

impl VerifiedStream {
    /// What the first pass found: plaintext length and number of chunks.
    pub fn outcome(&self) -> OpenOutcome {
        self.outcome
    }

    /// The second pass: reads the frames again from `input`, which must be positioned at the
    /// first frame (right after the head), and writes the plaintext to `output`. Plaintext is
    /// written only for frames whose running digest equals the fingerprint recorded by the first
    /// pass (one fingerprint per group of frames, at most [`MAX_FINGERPRINTS`] in all, so at
    /// most one group of chunks is held in memory), so bytes that changed between the two
    /// passes are never written: the call fails before them. The trailer is not read again.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Aead`] when the frames differ from the first pass, [`Error::Format`] for
    /// a malformed or truncated frame, and [`Error::Io`] for a failing input or output (what was
    /// written up to then is verified plaintext, but incomplete).
    pub fn write_verified<R: Read + ?Sized, W: Write + ?Sized>(
        &self,
        input: &mut R,
        output: &mut W,
    ) -> Result<OpenOutcome> {
        let fk = &self.frame_keys;
        let mut ct = vec![0u8; fk.full];
        let mut digest = StreamDigest2::new(env_labels::ENV_STREAM_BODY);
        let mut keyed = keyed_digest(&self.salt);
        let mut held: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        let mut total = 0u64;
        let mut counter = 0u64;
        loop {
            if counter >= self.outcome.chunks {
                return Err(Error::Aead);
            }
            let (frame, pt) = fk.next(input, counter, &mut ct, &mut digest, Some(&mut keyed))?;
            held.extend_from_slice(&pt);
            let boundary = (counter + 1).is_multiple_of(self.group);
            if boundary {
                let index =
                    usize::try_from((counter + 1) / self.group - 1).map_err(|_| Error::Aead)?;
                match self.prints.get(index) {
                    Some(p) if ct_eq(p, &print_of(&keyed)) => {}
                    Some(_) => return Err(Error::Aead),
                    // Past the last full group: only the final digest is compared.
                    None if frame.is_final => {}
                    None => return Err(Error::Aead),
                }
            }
            if frame.is_final {
                // The second pass must have read exactly the bytes of the first: the body digest
                // and the keyed digest of every frame both match.
                if !ct_eq(&digest.clone().finalize(), &self.body_digest)
                    || !ct_eq(&keyed.clone().finalize(), &self.keyed_final)
                {
                    return Err(Error::Aead);
                }
            } else if !boundary {
                counter += 1;
                continue;
            }
            output.write_all(&held).map_err(|e| io_error(&e))?;
            total += held.len() as u64;
            held.clear();
            if frame.is_final {
                break;
            }
            counter += 1;
        }
        output.flush().map_err(|e| io_error(&e))?;
        if total != self.outcome.plaintext_len {
            return Err(Error::Aead);
        }
        Ok(self.outcome)
    }
}

impl ParsedRecord<'_> {
    /// Test hook: overrides the parsed layer count without touching `header_bytes`, to model a
    /// head that reaches the streamed open without passing parse_stream_head.
    #[cfg(test)]
    pub(crate) fn set_layers_for_test(&mut self, layers: u8) {
        self.header.layers = layers;
    }

    /// The steps shared by both opens before the first frame: unwrap the data key and check the
    /// key commitment, then check the head signature (before any chunk is decrypted).
    fn stream_prelude(
        &self,
        aad: &[u8],
        me: &OpenRecipient<'_>,
        now: u64,
        policy: &dyn PolicyView,
        max_plaintext: u64,
        verify: ContentVerifier<'_>,
    ) -> Result<(FrameKeys, Unwrapped, usize)> {
        if !self.stream {
            return Err(Error::Format("not a streamed record"));
        }
        // Streamed frames are sealed and opened with the two-layer cascade only (CHUNK_OVERHEAD
        // below is the two-tag overhead). parse_stream_head refuses other counts, but a caller
        // that parsed with parse_head reaches this point too, so check again before any KEM work.
        if self.header.layers != LAYERS_TWO {
            return Err(Error::Format("stream cascade layers"));
        }
        let unwrapped = self.unwrap_parts(me, now, policy, false)?;
        let my_index = self
            .wraps
            .iter()
            .position(|w| w.id == me.id)
            .ok_or(Error::NoWrap)?;
        if self.signed() {
            verify(
                SignaturePart::Head,
                &self.stream_head_digest(),
                self.head_signature,
            )?;
        }
        let fk = FrameKeys {
            keys: data_keys(&unwrapped.data, self.header_bytes, self.header.layers),
            aad: chunk_aad(self.header_bytes, aad),
            full: self.header.chunk_size as usize + CHUNK_OVERHEAD,
            max_plaintext,
        };
        Ok((fk, unwrapped, my_index))
    }

    /// Reads the trailer after the final frame, requires the end of the input, checks the tag
    /// of the wrap at `my_index` and the content signature.
    fn stream_trailer<R: Read + ?Sized>(
        &self,
        input: &mut R,
        unwrapped: &Unwrapped,
        my_index: usize,
        body_digest: &[u8; 64],
        verify: ContentVerifier<'_>,
    ) -> Result<()> {
        let mut tags = vec![0u8; TRAILER_TAG_LEN * self.wraps.len()];
        read_exact(input, &mut tags)?;
        let mut sl = [0u8; 4];
        read_exact(input, &mut sl)?;
        let sig_len = u32::from_be_bytes(sl) as usize;
        if sig_len > MAX_SIGNATURE_LEN {
            return Err(Error::Format("content signature too long"));
        }
        let mut signature = Vec::new();
        read_into(input, sig_len, &mut signature)?;
        let mut extra = [0u8; 1];
        if fill(input, &mut extra)? != 0 {
            return Err(Error::Format("trailing bytes after the trailer"));
        }
        let expected = end_tag(&unwrapped.weave, &unwrapped.ad, body_digest);
        let mine = &tags[my_index * TRAILER_TAG_LEN..(my_index + 1) * TRAILER_TAG_LEN];
        if !ct_eq(&expected, mine) {
            return Err(Error::Aead);
        }
        if self.signed() == signature.is_empty() {
            return Err(Error::Format(
                "the signature disagrees with the header flag",
            ));
        }
        if self.signed() {
            verify(
                SignaturePart::Content,
                &content_digest_of(&self.header_core, body_digest),
                &signature,
            )?;
        }
        Ok(())
    }

    /// Opens a streamed record for one recipient in one pass, reading the frames from `input`
    /// (positioned right after the head) and staging the plaintext in `sink` as each chunk
    /// authenticates. Memory use is one chunk.
    ///
    /// The order is fixed: policy check, weave, unwrap the data key and check the key
    /// commitment, check the head signature (`verify` with [`SignaturePart::Head`]) when the
    /// header announces one; then for every frame: decrypt it under its counter and final flag
    /// and stage it; after the final frame read the trailer, require the end of the input, check
    /// the tag of the wrap addressed to `me` against the digest of every frame read, check the
    /// content signature (`verify` with [`SignaturePart::Content`]), and only then
    /// [`StagingSink::commit`]. On any error the sink is aborted, so nothing staged becomes
    /// visible.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoWrap`], [`Error::Policy`], [`Error::KeyCommitment`] as for
    /// [`ParsedRecord::open`], [`Error::Aead`] for a chunk or trailer that does not
    /// authenticate (including a truncated, reordered, extended or substituted body),
    /// [`Error::Format`] for a malformed frame, trailer or trailing bytes, [`Error::TooLarge`]
    /// when more than `max_plaintext` bytes would be staged, the errors of `verify` and of the
    /// sink, and [`Error::Io`].
    #[allow(clippy::too_many_arguments)]
    pub fn open_stream<R: Read + ?Sized>(
        &self,
        input: &mut R,
        sink: &mut dyn StagingSink,
        aad: &[u8],
        me: &OpenRecipient<'_>,
        now: u64,
        policy: &dyn PolicyView,
        max_plaintext: u64,
        verify: ContentVerifier<'_>,
    ) -> Result<OpenOutcome> {
        let result =
            self.open_stream_staged(input, sink, aad, me, now, policy, max_plaintext, verify);
        if result.is_err() {
            sink.abort();
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn open_stream_staged<R: Read + ?Sized>(
        &self,
        input: &mut R,
        sink: &mut dyn StagingSink,
        aad: &[u8],
        me: &OpenRecipient<'_>,
        now: u64,
        policy: &dyn PolicyView,
        max_plaintext: u64,
        verify: ContentVerifier<'_>,
    ) -> Result<OpenOutcome> {
        let (fk, unwrapped, my_index) =
            self.stream_prelude(aad, me, now, policy, max_plaintext, &mut *verify)?;
        let mut digest = StreamDigest2::new(env_labels::ENV_STREAM_BODY);
        let mut ct = vec![0u8; fk.full];
        let mut total = 0u64;
        let mut counter = 0u64;
        loop {
            let (frame, pt) = fk.next(input, counter, &mut ct, &mut digest, None)?;
            total += pt.len() as u64;
            if total > fk.max_plaintext {
                return Err(Error::TooLarge);
            }
            sink.stage(&pt)?;
            if frame.is_final {
                break;
            }
            counter = counter
                .checked_add(1)
                .ok_or(Error::Format("too many chunks"))?;
        }
        let body_digest = digest.finalize();
        self.stream_trailer(input, &unwrapped, my_index, &body_digest, &mut *verify)?;
        sink.commit()?;
        Ok(OpenOutcome {
            plaintext_len: total,
            chunks: counter + 1,
        })
    }

    /// The first pass of a two-pass open: checks a whole streamed record for one recipient
    /// without releasing any plaintext. Everything [`ParsedRecord::open_stream`] checks is
    /// checked, in the same order (every chunk is decrypted and its plaintext dropped); in
    /// addition a fingerprint of the running body digest is kept every `g` frames (`g` starts at
    /// one and doubles whenever [`MAX_FINGERPRINTS`] would be exceeded) for
    /// [`VerifiedStream::write_verified`]. `input` is positioned right after the head.
    ///
    /// # Errors
    ///
    /// As [`ParsedRecord::open_stream`].
    #[allow(clippy::too_many_arguments)]
    pub fn verify_stream<R: Read + ?Sized>(
        &self,
        input: &mut R,
        aad: &[u8],
        me: &OpenRecipient<'_>,
        now: u64,
        policy: &dyn PolicyView,
        max_plaintext: u64,
        verify: ContentVerifier<'_>,
    ) -> Result<VerifiedStream> {
        self.verify_stream_bounded(
            input,
            aad,
            me,
            now,
            policy,
            max_plaintext,
            verify,
            (MAX_FINGERPRINTS, MAX_GROUP_BYTES),
        )
    }

    /// [`ParsedRecord::verify_stream`] with given bounds on the number of fingerprints and on
    /// the plaintext of one group.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_stream_bounded<R: Read + ?Sized>(
        &self,
        input: &mut R,
        aad: &[u8],
        me: &OpenRecipient<'_>,
        now: u64,
        policy: &dyn PolicyView,
        max_plaintext: u64,
        verify: ContentVerifier<'_>,
        (max_prints, max_group): (usize, u64),
    ) -> Result<VerifiedStream> {
        let max_prints = max_prints.max(2);

        let (fk, unwrapped, my_index) =
            self.stream_prelude(aad, me, now, policy, max_plaintext, &mut *verify)?;
        let mut digest = StreamDigest2::new(env_labels::ENV_STREAM_BODY);
        let mut ct = vec![0u8; fk.full];
        let mut prints: Vec<[u8; PRINT_LEN]> = Vec::new();
        // The fingerprints are keyed by a secret salt drawn for this open, so frames changed
        // between the passes cannot be chosen to match them (no precomputed collision).
        let mut salt = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut salt[..]).map_err(|_| Error::Random)?;
        let mut keyed = keyed_digest(&salt);
        let mut group = 1u64;
        let mut total = 0u64;
        let mut counter = 0u64;
        loop {
            let (frame, pt) = fk.next(input, counter, &mut ct, &mut digest, Some(&mut keyed))?;
            total += pt.len() as u64;
            drop(pt);
            if total > fk.max_plaintext {
                return Err(Error::TooLarge);
            }
            if (counter + 1).is_multiple_of(group) {
                if prints.len() == max_prints {
                    // Keep the fingerprints at the boundaries of groups twice as long.
                    let kept: Vec<_> = prints.iter().skip(1).step_by(2).copied().collect();
                    prints = kept;
                    group *= 2;
                    // The second pass holds one group: refuse what it could not hold, as the
                    // seal does.
                    if group.saturating_mul((fk.full - CHUNK_OVERHEAD) as u64) > max_group {
                        return Err(Error::TooLarge);
                    }
                }
                if (counter + 1).is_multiple_of(group) {
                    prints.push(print_of(&keyed));
                }
            }
            if frame.is_final {
                break;
            }
            counter = counter
                .checked_add(1)
                .ok_or(Error::Format("too many chunks"))?;
        }
        let body_digest = digest.finalize();
        self.stream_trailer(input, &unwrapped, my_index, &body_digest, &mut *verify)?;
        Ok(VerifiedStream {
            frame_keys: fk,
            group,
            prints,
            keyed_final: keyed.finalize(),
            salt,
            body_digest,
            outcome: OpenOutcome {
                plaintext_len: total,
                chunks: counter + 1,
            },
        })
    }
}

#[cfg(test)]
mod head_room_tests {
    use super::*;

    #[test]
    fn head_room_counts_prefixes_and_stops_at_the_limit() {
        assert!(check_head_room(0, MAX_HEAD_LEN - 4).is_ok());
        assert!(check_head_room(0, MAX_HEAD_LEN - 3).is_err());
        assert!(check_head_room(MAX_HEAD_LEN - 4, 0).is_ok());
        assert!(check_head_room(MAX_HEAD_LEN - 3, 0).is_err());
        assert!(check_head_room(usize::MAX, 1).is_err());
    }
}
