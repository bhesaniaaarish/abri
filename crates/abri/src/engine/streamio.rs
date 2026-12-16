// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Streaming seal and open: [`Engine::seal_stream`], [`Engine::open_stream`] and
//! [`Engine::open_stream_into`].
//!
//! The byte API ([`Engine::seal`], [`Engine::open`]) holds the plaintext, the body and the
//! envelope in memory (about three copies) and refuses envelopes above
//! [`Engine::max_envelope_len`]. The streaming API reads from any [`Read`], one chunk of 64 KiB
//! at a time, so a backup of many gigabytes needs the same few hundred kilobytes as one of a few
//! bytes.
//!
//! ## Design
//!
//! The byte record seals the body first because every wrap authenticates the body digest, and it
//! frames the body with a length. Neither works for an input of unknown length. The streamed
//! envelope (`u8 3 || streamed record`, see [`abri_envelope::record::streamed`]) therefore
//! writes the wraps first, so that a receiver can unwrap the data key before it reads any chunk,
//! and binds the body at the end: a trailer holds one tag per wrap, computed under that wrap's
//! weave key over an incremental digest of every frame, and the content signature. A signed
//! stream also carries a head signature over the header and the wraps, checked before the first
//! chunk is decrypted.
//!
//! ## No plaintext before every check
//!
//! A stream is authenticated only when its trailer has been checked, so no open of this module
//! releases plaintext earlier, whatever the input:
//!
//! * [`Engine::open_stream_into`] stages the plaintext in a sealed [`OpenSink`]: a
//!   [`crate::FileSink`] (an unnamed file in the target's directory, renamed onto the target on
//!   success) or a [`crate::MemorySink`] (a bounded buffer). The sink is committed only after
//!   every frame, the trailer tag, the head and content signatures and the end of the input have
//!   been checked, and aborted otherwise.
//! * [`Engine::open_stream`] and [`Engine::open_stream_with`] write to any [`Write`] and
//!   therefore need a seekable input: they verify the whole stream in a first pass without
//!   releasing anything, then read the frames again and write only those identical to the frames
//!   verified (a running fingerprint is compared before each group of chunks is written).
//!
//! A streamed envelope cannot be re-wrapped ([`Engine::rewrap`]) because the trailer tags cover
//! the whole body; seal relay traffic as byte envelopes.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use abri_core::Zeroizing;
use abri_envelope::{
    parse_stream_head, read_head, seal_stream, OpenOutcome, OpenRecipient, SealParams,
    SignaturePart, StagingSink,
};
use abri_policy::PolicyError;

use super::{
    decaps, encaps, full_aad, profile_from_code, recipients, strand_keys, weakest_guarantee,
    Engine, EnvelopeInfo, Expect, Opened, ReplayGuard, Sender, SignerKind, View, ENVELOPE_VERSION,
    STREAM_ENVELOPE_VERSION,
};
use crate::authority::AuthorityKey;
use crate::error::{Error, Result};
use crate::guarantee::Guarantee;
use crate::identity::Identity;
use crate::sink::{FileSink, OpenSink};
use abri_policy::AuthMode;
/// The refusal for a seal that needs the three-layer cascade on the streaming path.
const STREAM_THREE_LAYER_REFUSED: &str = "this seal requires the three-layer cascade, which the \
     streaming format does not carry; seal it as a byte record (drop --stream)";

/// The key that makes the head and content signatures of a streamed envelope.
#[derive(Clone, Copy)]
pub enum StreamSigner<'a> {
    /// An identity's operational composite signature (as [`Engine::seal_signed`]).
    Operational(&'a Identity),
    /// An authority-composite signature (as [`Engine::seal_authority_signed`]).
    Authority(&'a AuthorityKey),
}

/// Options of [`Engine::seal_stream_with`].
#[derive(Clone, Copy, Default)]
pub struct StreamOptions<'a> {
    aad: &'a [u8],
    signer: Option<StreamSigner<'a>>,
}

impl<'a> StreamOptions<'a> {
    /// No extra authenticated data and no signature.
    pub fn new() -> Self {
        Self::default()
    }

    /// Authenticated data that is not stored in the envelope and must be given again to open it
    /// (see [`Engine::seal_with`]).
    pub fn with_aad(mut self, aad: &'a [u8]) -> Self {
        self.aad = aad;
        self
    }

    /// Adds the operational composite signature of `sender` over the head and the content.
    pub fn signed_by(mut self, sender: &'a Identity) -> Self {
        self.signer = Some(StreamSigner::Operational(sender));
        self
    }

    /// Adds authority-composite signatures over the head and the content.
    pub fn authority_signed_by(mut self, sender: &'a AuthorityKey) -> Self {
        self.signer = Some(StreamSigner::Authority(sender));
        self
    }
}

/// What a streamed seal wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamSealed {
    /// Plaintext bytes read.
    pub plaintext_len: u64,
    /// Bytes written, including the envelope version byte.
    pub written: u64,
    /// Number of chunks.
    pub chunks: u64,
    /// The digest that the content signature covers.
    pub content_digest: [u8; 64],
    /// What protects the stream: [`Guarantee::PublicKeyOnly`] when any recipient's wrap carries
    /// no relationship secret, as for [`Engine::seal_detailed`].
    pub guarantee: Guarantee,
}

/// The result of a successful streamed open: what authenticated the data and its length. The
/// plaintext went to the sink or the output; `opened.plaintext` is empty.
#[derive(Debug)]
pub struct StreamOpened {
    /// The authentication result, as for [`Engine::open`], with an empty plaintext.
    pub opened: Opened,
    /// Plaintext bytes committed or written.
    pub plaintext_len: u64,
}

/// A staging sink whose commit first records the record identifier in the record replay store,
/// so a single-use record releases plaintext at most once even under concurrent opens.
struct GuardedSink<'s, 'g, 'e> {
    inner: &'s mut dyn StagingSink,
    guard: Option<&'g ReplayGuard>,
    error: &'e mut Option<Error>,
}

impl StagingSink for GuardedSink<'_, '_, '_> {
    fn stage(&mut self, plaintext: &[u8]) -> abri_envelope::Result<()> {
        self.inner.stage(plaintext)
    }

    fn commit(&mut self) -> abri_envelope::Result<()> {
        if let Some(g) = self.guard {
            if let Err(e) = g.commit() {
                *self.error = Some(e);
                self.inner.abort();
                return Err(abri_envelope::Error::Store("record replay store refused"));
            }
        }
        self.inner.commit()
    }

    fn abort(&mut self) {
        self.inner.abort();
    }
}

fn envelope_err(e: abri_envelope::Error) -> Error {
    match e {
        abri_envelope::Error::TooLarge => Error::StreamTooLarge,
        abri_envelope::Error::BufferFull => Error::BufferLimit,
        abri_envelope::Error::Io(kind) => Error::Io(kind),
        other => Error::Envelope(other),
    }
}

fn io(e: &std::io::Error) -> Error {
    Error::Io(e.kind().to_string())
}

/// Reads the first byte of `input`; `None` for an empty input.
fn first_byte<R: Read + ?Sized>(input: &mut R) -> Result<Option<u8>> {
    let mut b = [0u8; 1];
    loop {
        match input.read(&mut b) {
            Ok(0) => return Ok(None),
            Ok(_) => return Ok(Some(b[0])),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(io(&e)),
        }
    }
}

/// Reads the public description of a streamed envelope from its first bytes (the version byte,
/// the header, the wraps and the head signature), without any key and without reading the body.
/// `len` of the result is the number of bytes read.
///
/// # Errors
///
/// Returns an error for a malformed head or an envelope of the byte layout (use
/// [`crate::inspect`] for that).
pub fn inspect_stream(mut input: impl Read) -> Result<EnvelopeInfo> {
    match first_byte(&mut input)? {
        Some(STREAM_ENVELOPE_VERSION) => {}
        Some(ENVELOPE_VERSION) => {
            return Err(Error::Format(
                "a byte envelope: use inspect, or open_stream",
            ))
        }
        _ => return Err(Error::Format("unknown envelope version")),
    }
    let head = read_head(&mut input).map_err(envelope_err)?;
    let record = parse_stream_head(&head).map_err(envelope_err)?.info();
    Ok(EnvelopeInfo {
        intent: record.intent.clone(),
        profile: profile_from_code(record.profile),
        signed: record.flags & abri_envelope::FLAG_SIGNED != 0,
        record,
        len: head.len() + 1,
    })
}

/// Where the plaintext of a streamed open goes.
enum Body<'a> {
    /// One pass, staged in a sink that is committed after every check.
    Sink(&'a mut dyn StagingSink),
    /// Two passes over a seekable input: verify, then decrypt again and write.
    TwoPass(&'a mut dyn Write),
}

/// The input of a streamed open: any reader, and for the two-pass open a way back to a byte
/// offset counted from where the open started.
trait StreamInput: Read {
    fn rewind_to(&mut self, offset: u64) -> std::io::Result<()>;
}

/// A reader that cannot go back (the one-pass open never asks it to).
struct Forward<R>(R);

impl<R: Read> Read for Forward<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl<R: Read> StreamInput for Forward<R> {
    fn rewind_to(&mut self, _offset: u64) -> std::io::Result<()> {
        Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
    }
}

/// A seekable input, read from where it stood when the open started.
struct Rewindable<R> {
    inner: R,
    start: u64,
}

impl<R: Read + Seek> Read for Rewindable<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.inner.read(buf)
    }
}

impl<R: Read + Seek> StreamInput for Rewindable<R> {
    fn rewind_to(&mut self, offset: u64) -> std::io::Result<()> {
        let at = self
            .start
            .checked_add(offset)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        self.inner.seek(SeekFrom::Start(at)).map(|_| ())
    }
}

impl Engine {
    /// Seals everything read from `input` to every peer under `intent` and writes the streamed
    /// envelope to `output`, with no extra authenticated data. Memory use does not depend on the
    /// input size. See the section "Streams of any size" of the `engine` module for the format and for what differs from
    /// [`Engine::seal`]; on any error the output is incomplete and must be discarded.
    ///
    /// The plaintext is limited by [`Engine::max_stream_len`] (1 TiB by default), not by
    /// [`Engine::max_envelope_len`]. The seal-time policy check sees a plaintext length of 0
    /// because the length is not known in advance.
    ///
    /// # Errors
    ///
    /// As [`Engine::seal`]; also [`Error::StreamTooLarge`] when the input is longer than the
    /// limit and [`Error::Io`] when reading the input or writing the output fails.
    pub fn seal_stream(
        &self,
        intent: &str,
        peers: &[crate::identity::PeerBundle],
        input: impl Read,
        output: impl Write,
    ) -> Result<StreamSealed> {
        self.seal_stream_with(intent, peers, input, output, &StreamOptions::new())
    }

    /// Like [`Engine::seal_stream`], with authenticated data and an optional signer
    /// ([`StreamOptions`]). A signed stream carries two signatures by the same key: one over the
    /// head (header and wraps), made before anything is written, and one over the content, at the
    /// end.
    ///
    /// # Errors
    ///
    /// See [`Engine::seal_stream`]; also an error when signing fails, and
    /// [`Error::OperationalRefused`] for an operational signer in worst-case authenticity mode.
    pub fn seal_stream_with(
        &self,
        intent: &str,
        peers: &[crate::identity::PeerBundle],
        mut input: impl Read,
        mut output: impl Write,
        options: &StreamOptions<'_>,
    ) -> Result<StreamSealed> {
        let now = self.now()?;
        let policy = self.policy_current(now);
        let sender = options.signer.map(|s| match s {
            StreamSigner::Operational(i) => Sender::Operational(i),
            StreamSigner::Authority(k) => Sender::Authority(k),
        });
        if matches!(sender, Some(Sender::Operational(_)))
            && policy.auth_mode() == AuthMode::WorstCase
        {
            return Err(Error::OperationalRefused);
        }
        let it = policy
            .intent(intent)
            .ok_or_else(|| PolicyError::UnknownIntent(intent.to_string()))?;
        // The streaming format carries two cascade layers and only two (`parse_stream_head`
        // refuses any other count). An intent whose own profile or name requires three is a
        // byte-record intent: refuse it before anything else, so that an unsigned `payment-otp`
        // stream gets this actionable error rather than `SignatureRequired`.
        if super::cascade_layers(it.profile, intent) == abri_envelope::cascade::LAYERS_THREE {
            return Err(Error::InvalidArgument(STREAM_THREE_LAYER_REFUSED));
        }
        if it.signed && sender.is_none() {
            return Err(Error::SignatureRequired);
        }
        let anchor = self.anchor_read();
        let planned = Self::plan_peers(&policy, anchor.as_ref(), intent, now, peers)?;
        // A continuity intent under a stale policy is raised to Maximum per recipient
        // (`Policy::check_seal_with`, `abri-policy/src/policy.rs:626-633`), so the intent-level
        // check above is not sufficient: refuse when any planned recipient profile needs the
        // three-layer cascade. The byte path derives its layer count from the planned profile in
        // the same way (`engine.rs:1726-1742`). No byte has been written to `output` yet.
        if planned
            .iter()
            .any(|p| super::cascade_layers(p.profile, intent) == abri_envelope::cascade::LAYERS_THREE)
        {
            return Err(Error::InvalidArgument(STREAM_THREE_LAYER_REFUSED));
        }
        let guarantee = weakest_guarantee(&planned);
        let header_profile = planned
            .iter()
            .map(|p| p.profile)
            .min()
            .unwrap_or(it.profile);
        let enc = encaps(&planned);
        let rs = recipients(&planned, &enc);
        let signer_id = sender.map(|s| s.signer_id());
        let aad = full_aad(intent, options.aad);
        let params = SealParams {
            sealed_at: now,
            aad: &aad,
            chunk_size: 0,
            intent,
            profile: header_profile.code(),
            sender: signer_id.as_ref().map_or(&[][..], |s| &s[..]),
            layers: 0,
            pad: abri_envelope::PadMode::None,
        };
        let view = View {
            policy: &policy,
            intent: it,
            migration: false,
        };
        output
            .write_all(&[STREAM_ENVELOPE_VERSION])
            .map_err(|e| io(&e))?;
        let sign = |digest: &[u8; 64]| -> abri_envelope::Result<Vec<u8>> {
            match sender {
                Some(s) => s
                    .sign(&policy, digest)
                    .map_err(|_| abri_envelope::Error::InvalidArgument("signing failed")),
                None => Ok(Vec::new()),
            }
        };
        let signer: Option<abri_envelope::ContentSigner<'_>> =
            sender.map(|_| &sign as abri_envelope::ContentSigner<'_>);
        let outcome = seal_stream(
            &mut input,
            &mut output,
            &params,
            &rs,
            &view,
            self.max_stream_len(),
            signer,
        )
        .map_err(envelope_err)?;
        Ok(StreamSealed {
            plaintext_len: outcome.plaintext_len,
            written: outcome.written + 1,
            chunks: outcome.chunks,
            content_digest: outcome.content_digest,
            guarantee,
        })
    }

    /// Opens an envelope read from `input` with `identity`, provided it matches `expect`, and
    /// writes the plaintext to `output` **only after the whole envelope has been verified**.
    ///
    /// A streamed envelope is read twice: the first pass checks the head signature, every
    /// chunk, the trailer tag, the content signature and the end of the input without releasing
    /// anything; the second pass decrypts the frames again and writes each group of chunks only
    /// after the running digest of the frames read matches the fingerprint that the first pass
    /// recorded for them, so bytes changed between the passes are never written. Memory use does
    /// not depend on the input size (at most a few MiB of fingerprints at 1 TiB). The input is
    /// read from its position at the call. A byte envelope (the layout of [`Engine::seal`]) is
    /// also accepted: it is read into memory up to [`Engine::max_envelope_len`], opened with
    /// [`Engine::open`] and written out.
    ///
    /// For an input that cannot seek (a pipe, a socket), use [`Engine::open_stream_into`] with a
    /// [`crate::FileSink`] or a [`crate::MemorySink`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::OpenFailed`] for every authentication, structure or policy failure,
    /// including frames that changed between the passes (the detailed cause goes to the failure
    /// log hook only), [`Error::StreamTooLarge`] when the authenticated data is longer than
    /// [`Engine::max_stream_len`], and [`Error::Io`] when reading, seeking or writing fails
    /// (after the first pass an output error leaves verified but incomplete plaintext).
    pub fn open_stream(
        &self,
        identity: &Identity,
        input: impl Read + Seek,
        output: impl Write,
        expect: &Expect,
    ) -> Result<StreamOpened> {
        self.open_stream_with(identity, input, output, &[], expect)
    }

    /// Like [`Engine::open_stream`], with the authenticated data given to
    /// [`StreamOptions::with_aad`] or [`Engine::seal_with`].
    ///
    /// # Errors
    ///
    /// See [`Engine::open_stream`].
    pub fn open_stream_with(
        &self,
        identity: &Identity,
        mut input: impl Read + Seek,
        mut output: impl Write,
        aad: &[u8],
        expect: &Expect,
    ) -> Result<StreamOpened> {
        let start = match input.stream_position() {
            Ok(p) => p,
            Err(e) => return Err(self.passed_through(io(&e))),
        };
        let mut input = Rewindable {
            inner: input,
            start,
        };
        let r = self.open_streamed(
            identity,
            &mut input,
            aad,
            expect,
            Body::TwoPass(&mut output),
        );
        self.report(r)
    }

    /// Opens an envelope read from `input` with `identity`, provided it matches `expect`, and
    /// stages the plaintext in `sink`, which is committed (made visible: the file renamed onto
    /// its target, or the buffer released) only after the whole envelope has been verified:
    /// the head signature before the first chunk, then every chunk, the trailer tag of this
    /// identity's wrap, the content signature and the end of the input. On any failure the sink
    /// is aborted and nothing staged ever becomes visible. One pass; memory use is one chunk for
    /// a [`crate::FileSink`]. A byte envelope is also accepted (read into memory up to
    /// [`Engine::max_envelope_len`], opened with [`Engine::open`], staged and committed).
    ///
    /// # Errors
    ///
    /// As [`Engine::open_stream`]; also [`Error::BufferLimit`] when a [`crate::MemorySink`] is
    /// full, and the sink's [`Error::Io`] (a failed commit aborts the sink).
    pub fn open_stream_into<S: OpenSink>(
        &self,
        identity: &Identity,
        mut input: impl Read,
        sink: &mut S,
        aad: &[u8],
        expect: &Expect,
    ) -> Result<StreamOpened> {
        let r = self.open_streamed(
            identity,
            &mut Forward(&mut input),
            aad,
            expect,
            Body::Sink(sink as &mut dyn StagingSink),
        );
        if r.is_err() {
            sink.abort();
        }
        self.report(r)
    }

    /// Opens into the file `path` through a [`FileSink`]: the file appears (or replaces an
    /// existing one) only after the whole envelope has been verified. See
    /// [`Engine::open_stream_into`].
    ///
    /// # Errors
    ///
    /// As [`Engine::open_stream_into`], and [`Error::Io`] when the staging file cannot be
    /// created.
    pub fn open_stream_to_file(
        &self,
        identity: &Identity,
        input: impl Read,
        path: impl AsRef<Path>,
        aad: &[u8],
        expect: &Expect,
    ) -> Result<StreamOpened> {
        let mut sink = FileSink::create(path)?;
        self.open_stream_into(identity, input, &mut sink, aad, expect)
    }

    /// Reports the error of a streamed open: input, output and size errors pass through (after
    /// a warning to the failure log hook), everything else becomes [`Error::OpenFailed`].
    fn report(&self, r: Result<StreamOpened>) -> Result<StreamOpened> {
        match r {
            Ok(o) => Ok(o),
            Err(
                e @ (Error::Io(_) | Error::StreamTooLarge | Error::BufferLimit | Error::TooLarge),
            ) => Err(self.passed_through(e)),
            Err(e) => Err(self.failed(e)),
        }
    }

    fn passed_through(&self, e: Error) -> Error {
        self.warn(e.clone());
        e
    }

    /// Every streamed open: the version byte, the head, the checks that need no key, the
    /// relationship, the strands, then the body as `body` says.
    fn open_streamed(
        &self,
        identity: &Identity,
        input: &mut dyn StreamInput,
        aad: &[u8],
        expect: &Expect,
        body: Body<'_>,
    ) -> Result<StreamOpened> {
        let first = first_byte(input)?.ok_or(Error::Format("empty input"))?;
        if first == ENVELOPE_VERSION {
            return self.open_byte_envelope(identity, first, input, aad, expect, body);
        }
        if first != STREAM_ENVELOPE_VERSION {
            return Err(Error::Format("unknown envelope version"));
        }
        let now = self.now()?;
        let policy = self.policy_read();
        let anchor = self.anchor_read();
        let head = read_head(input).map_err(envelope_err)?;
        let parsed = parse_stream_head(&head).map_err(envelope_err)?;
        let mut loc = self.precheck_parsed(
            &policy,
            anchor.as_ref(),
            now,
            identity,
            parsed,
            &[],
            false,
            expect,
        )?;
        let guard = self.open_checks(&loc, expect, now)?;
        self.resolve(identity, &mut loc, expect, now, false)?;
        let wrap = loc.wrap();
        let (boxes, keys) = strand_keys(&policy, identity, wrap, false)?;
        let strands = decaps(&boxes, &keys);
        let me = OpenRecipient {
            id: wrap.recipient_id(),
            secret: loc.open_secret(),
            strands: &strands,
        };
        let view = View {
            policy: &policy,
            intent: &loc.intent,
            migration: false,
        };
        // Both signatures (head and content) are checked for the signer that the header names
        // and the expectation lists; the head signature before the first chunk is decrypted.
        let mut signer: Option<([u8; 64], SignerKind)> = None;
        let mut signature_error = None;
        let mut verify = |part: SignaturePart, digest: &[u8; 64], signature: &[u8]| {
            match Self::verify_signature(&policy, &loc, digest, signature) {
                Ok(s) => {
                    if part == SignaturePart::Content || signer.is_none() {
                        signer = s;
                    }
                    Ok(())
                }
                Err(e) => {
                    signature_error = Some(e);
                    Err(abri_envelope::Error::Aead)
                }
            }
        };
        let full = full_aad(loc.parsed.intent(), aad);
        let max = self.max_stream_len();
        let signed_intent = loc.intent.signed;
        let mut replay_error: Option<Error> = None;
        let outcome: core::result::Result<OpenOutcome, Error> = match body {
            Body::Sink(sink) => {
                // The sink is committed only after every check; the record identifier (and the
                // signature an intent requires) are settled first, inside that commit.
                let mut guarded = GuardedSink {
                    inner: sink,
                    guard: guard.as_ref(),
                    error: &mut replay_error,
                };
                loc.parsed
                    .open_stream(
                        input,
                        &mut guarded,
                        &full,
                        &me,
                        now,
                        &view,
                        max,
                        &mut verify,
                    )
                    .map_err(envelope_err)
            }
            Body::TwoPass(output) => {
                match loc
                    .parsed
                    .verify_stream(input, &full, &me, now, &view, max, &mut verify)
                {
                    Ok(verified) => {
                        let settled = if signed_intent && signer.is_none() {
                            Err(Error::SignatureRequired)
                        } else {
                            guard.as_ref().map_or(Ok(()), ReplayGuard::commit)
                        };
                        settled.and_then(|()| {
                            input
                                .rewind_to(1 + head.len() as u64)
                                .map_err(|e| io(&e))
                                .and_then(|()| {
                                    verified.write_verified(input, output).map_err(envelope_err)
                                })
                        })
                    }
                    Err(e) => Err(envelope_err(e)),
                }
            }
        };
        let outcome = match outcome {
            Ok(o) => o,
            Err(e) => return Err(replay_error.or(signature_error).unwrap_or(e)),
        };
        if signed_intent && signer.is_none() {
            return Err(Error::SignatureRequired);
        }
        let opened = self.opened_from(
            &loc,
            signer,
            anchor.as_ref(),
            &policy,
            Zeroizing::new(Vec::new()),
        );
        Ok(StreamOpened {
            opened,
            plaintext_len: outcome.plaintext_len,
        })
    }

    fn open_byte_envelope(
        &self,
        identity: &Identity,
        first: u8,
        input: &mut dyn StreamInput,
        aad: &[u8],
        expect: &Expect,
        body: Body<'_>,
    ) -> Result<StreamOpened> {
        let limit = self.max_envelope_len();
        let mut buf = Zeroizing::new(vec![first]);
        input
            .take(limit as u64)
            .read_to_end(&mut buf)
            .map_err(|e| io(&e))?;
        if buf.len() > limit {
            return Err(Error::TooLarge);
        }
        let mut opened = self.open_inner(identity, &buf, aad, expect, false)?;
        let plaintext_len = opened.plaintext.len() as u64;
        match body {
            Body::Sink(sink) => {
                sink.stage(&opened.plaintext).map_err(envelope_err)?;
                sink.commit().map_err(envelope_err)?;
            }
            Body::TwoPass(output) => {
                output
                    .write_all(&opened.plaintext)
                    .and_then(|()| output.flush())
                    .map_err(|e| io(&e))?;
            }
        }
        opened.plaintext = Zeroizing::new(Vec::new());
        Ok(StreamOpened {
            opened,
            plaintext_len,
        })
    }
}

#[cfg(test)]
mod no_release_before_verification {
    use super::*;
    use crate::identity::Identity;
    use crate::sink::MemorySink;
    use abri_policy::Profile;
    use std::io::Cursor;
    use std::sync::{Arc, Mutex};

    /// An outsider with only bob's public bundle writes a stream that names the
    /// victim as signer, carries garbage signatures and a 250,000-byte body. Bob requires the
    /// victim's signature and allows first contact (`payment-otp`).
    fn outsider_stream(engine: &Engine, bob_pub: &crate::PeerBundle, victim: &Identity) -> Vec<u8> {
        let now = engine.now().unwrap();
        let intent = "payment-notice";
        let policy = engine.policy_current(now);
        let it = policy.intent(intent).unwrap();
        let peers = [bob_pub.clone()];
        let planned = Engine::plan_peers(&policy, None, intent, now, &peers).unwrap();
        let header_profile = planned.iter().map(|p| p.profile).min().unwrap();
        let enc = encaps(&planned);
        let rs = recipients(&planned, &enc);
        let aad = full_aad(intent, &[]);
        let sid = victim.signer_id();
        let params = SealParams {
            sealed_at: now,
            aad: &aad,
            chunk_size: 0,
            intent,
            profile: header_profile.code(),
            sender: &sid,
            layers: 0,
            pad: abri_envelope::PadMode::None,
        };
        let view = View {
            policy: &policy,
            intent: it,
            migration: false,
        };
        let mut out = vec![STREAM_ENVELOPE_VERSION];
        let fake = |_: &[u8; 64]| -> abri_envelope::Result<Vec<u8>> { Ok(vec![7u8; 3_309]) };
        let body = b"PAY 1,000,000 TO MALLORY ".repeat(10_000);
        assert_eq!(body.len(), 250_000);
        seal_stream(
            &mut Cursor::new(body),
            &mut out,
            &params,
            &rs,
            &view,
            u64::MAX,
            Some(&fake),
        )
        .unwrap();
        out
    }

    #[test]
    fn an_outsider_claiming_a_signature_gets_no_byte_out_and_is_refused_at_the_head() {
        let causes = Arc::new(Mutex::new(Vec::new()));
        let log = causes.clone();
        let engine = Engine::new().with_failure_log(move |e| log.lock().unwrap().push(e.clone()));
        let now = engine.now().unwrap();
        let bob = Identity::generate_for("bob", &[Profile::Compact]).unwrap();
        let victim = Identity::generate_for("victim", &[Profile::Compact]).unwrap();
        let bob_pub = bob.export_public_until(now + 86_400).unwrap();
        let victim_pub = victim.export_public_until(now + 86_400).unwrap();
        let expect = Expect::intent("payment-notice")
            .allow_first_contact(true)
            .signed_by(&[victim_pub]);

        // The genuine signed stream from the victim opens in every mode.
        let mut genuine = Vec::new();
        engine
            .seal_stream_with(
                "payment-notice",
                std::slice::from_ref(&bob_pub),
                Cursor::new(b"123456".to_vec()),
                &mut genuine,
                &StreamOptions::new().signed_by(&victim),
            )
            .unwrap();
        let mut out = Vec::new();
        let o = engine
            .open_stream(&bob, Cursor::new(&genuine), &mut out, &expect)
            .unwrap();
        assert_eq!(out, b"123456");
        assert!(o.opened.signer.is_some());
        let mut sink = MemorySink::new(1 << 20);
        engine
            .open_stream_into(&bob, &genuine[..], &mut sink, &[], &expect)
            .unwrap();
        assert_eq!(sink.plaintext().unwrap(), b"123456");

        let forged = outsider_stream(&engine, &bob_pub, &victim);
        // Two-pass open to a writer: nothing written.
        causes.lock().unwrap().clear();
        let mut out = Vec::new();
        let r = engine.open_stream(&bob, Cursor::new(&forged), &mut out, &expect);
        assert_eq!(r.unwrap_err(), Error::OpenFailed);
        assert!(out.is_empty(), "{} attacker bytes released", out.len());
        // The cause is the head signature, checked before any chunk was decrypted.
        let first = causes.lock().unwrap().first().cloned().unwrap();
        assert_eq!(first, Error::BadSignature);
        // One-pass open into a memory sink: nothing staged becomes visible.
        let mut sink = MemorySink::new(1 << 20);
        let r = engine.open_stream_into(&bob, &forged[..], &mut sink, &[], &expect);
        assert_eq!(r.unwrap_err(), Error::OpenFailed);
        assert!(!sink.is_committed());
        assert!(sink.into_plaintext().is_none());
        // One-pass open into a file: the file never appears.
        let dir = std::env::temp_dir().join(format!("abri-outsider-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("payment.txt");
        let r = engine.open_stream_to_file(&bob, &forged[..], &target, &[], &expect);
        assert_eq!(r.unwrap_err(), Error::OpenFailed);
        assert!(!target.exists());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The same stream without any signer flag is refused before the head is even unwrapped,
    /// because bob requires a signer.
    #[test]
    fn an_unsigned_stream_is_refused_when_a_signer_is_required() {
        let engine = Engine::new();
        let now = engine.now().unwrap();
        let bob = Identity::generate_for("bob", &[Profile::Compact]).unwrap();
        let victim = Identity::generate_for("victim", &[Profile::Compact]).unwrap();
        let bob_pub = bob.export_public_until(now + 86_400).unwrap();
        let expect = Expect::intent("payment-notice")
            .allow_first_contact(true)
            .signed_by(&[victim.export_public_until(now + 86_400).unwrap()]);
        let mut plain = Vec::new();
        engine
            .seal_stream(
                "payment-notice",
                std::slice::from_ref(&bob_pub),
                Cursor::new(b"PAY".repeat(1000)),
                &mut plain,
            )
            .unwrap();
        let mut out = Vec::new();
        assert!(engine
            .open_stream(&bob, Cursor::new(&plain), &mut out, &expect)
            .is_err());
        assert!(out.is_empty());
    }

    /// A stream longer than a memory sink is refused with `BufferLimit` and nothing released.
    #[test]
    fn a_memory_sink_refuses_beyond_its_limit_and_releases_nothing() {
        let engine = Engine::new();
        let bob = Identity::generate_for("bob", &[Profile::Compact]).unwrap();
        let bob_pub = bob.export_public().unwrap();
        let mut env = Vec::new();
        engine
            .seal_stream(
                "compact",
                std::slice::from_ref(&bob_pub),
                Cursor::new(vec![1u8; 200_000]),
                &mut env,
            )
            .unwrap();
        let expect = Expect::intent("compact").allow_first_contact(true);
        let mut sink = MemorySink::new(100_000);
        assert_eq!(
            engine
                .open_stream_into(&bob, &env[..], &mut sink, &[], &expect)
                .unwrap_err(),
            Error::BufferLimit
        );
        assert!(sink.into_plaintext().is_none());
        let mut sink = MemorySink::new(200_000);
        engine
            .open_stream_into(&bob, &env[..], &mut sink, &[], &expect)
            .unwrap();
        assert_eq!(sink.plaintext().unwrap().len(), 200_000);
    }

    /// The two-pass open reads from the input's position at the call.
    #[test]
    fn the_two_pass_open_starts_where_the_input_stands() {
        let engine = Engine::new();
        let bob = Identity::generate_for("bob", &[Profile::Compact]).unwrap();
        let bob_pub = bob.export_public().unwrap();
        let mut file = b"prefix".to_vec();
        engine
            .seal_stream(
                "compact",
                std::slice::from_ref(&bob_pub),
                Cursor::new(vec![9u8; 150_000]),
                &mut file,
            )
            .unwrap();
        let mut input = Cursor::new(&file);
        input.set_position(6);
        let mut out = Vec::new();
        engine
            .open_stream(
                &bob,
                &mut input,
                &mut out,
                &Expect::intent("compact").allow_first_contact(true),
            )
            .unwrap();
        assert_eq!(out, vec![9u8; 150_000]);
    }
}
