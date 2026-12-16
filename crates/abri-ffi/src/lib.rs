// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! C ABI over the Abri facade.
//!
//! The API is small: opaque handles (`abri_identity`, `abri_engine`, `abri_password_store`),
//! byte buffers that Rust allocates and zeroizes when freed (`abri_buffer`), and an `int` status
//! on every call (`ABRI_OK` is 0, errors are negative). The header `include/abri.h` is written by
//! hand and documents ownership; the tests check that it matches this file.
//!
//! Unsafe code appears only at the boundary: reading caller memory and turning handles and
//! buffers into references and back. Each block carries a `// SAFETY:` comment. No panic crosses
//! the boundary: every entry point runs inside `catch_unwind`.
//!
//! The crate makes no network call.
//!
//! Part of Abri by Aarish Bhesania: encryption that survives quantum and AI attacks.

// Lint policy. This crate is the one workspace member that may contain unsafe code, so it does
// not inherit `[workspace.lints]` (which forbids `unsafe_code`). Every other workspace lint and
// the per-crate `missing_docs` rule of the other crates are set here instead; the test
// `tests/lint_policy.rs` fails if the workspace table gains a lint that is not mirrored here.
#![deny(missing_docs)]
#![deny(unsafe_op_in_unsafe_fn)]
#![allow(non_camel_case_types)]
#![allow(clippy::missing_safety_doc)]

use std::cell::RefCell;
use std::ffi::{c_char, c_int, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use abri::{
    AuthorityKey, AuthorityPublic, Engine, Expect, Identity, Opened, PasswordParams, PasswordStore,
    PeerBundle, Profile, ReplayStore, SecretStrand, StreamAcceptor, StreamSession, WindowLimits,
    WindowRef, CHECK_VALUE_LEN,
};
use abri_core::zeroize::Zeroize;
use abri_core::{Decoder, SecretEncoder};
use std::sync::Arc;

pub mod os;

/// Success.
pub const ABRI_OK: c_int = 0;
/// A required pointer argument was null.
pub const ABRI_ERR_NULL: c_int = -1;
/// A length is invalid: too large for a slice, or a count is out of range.
pub const ABRI_ERR_LENGTH: c_int = -2;
/// An argument has an invalid value (unknown profile, bad intent text, no recipient).
pub const ABRI_ERR_ARGUMENT: c_int = -3;
/// An input is malformed (truncated, trailing bytes, wrong format).
pub const ABRI_ERR_FORMAT: c_int = -4;
/// A cryptographic check failed (authentication, signature, wrong key, no wrap for the identity).
pub const ABRI_ERR_CRYPTO: c_int = -5;
/// The policy refuses the request (unknown intent, missing secret strand, expired bundle).
pub const ABRI_ERR_POLICY: c_int = -6;
/// A panic was caught at the boundary.
pub const ABRI_ERR_PANIC: c_int = -7;
/// Any other internal failure.
pub const ABRI_ERR_INTERNAL: c_int = -8;
/// Reading the input or writing the output of a streaming call failed (a callback returned an
/// error, or a file descriptor failed).
pub const ABRI_ERR_IO: c_int = -9;
/// A streamed open was refused before releasing anything: its plaintext is longer than the
/// engine's buffer limit (`abri_engine_set_max_envelope`) and the input cannot be read twice.
/// Open into a file (`abri_open_stream_to_path`), from a seekable descriptor (`abri_open_fd`), or
/// raise the limit.
pub const ABRI_ERR_BUFFER: c_int = -10;
/// An authenticated single-use record was already opened. Returned only by the record opens
/// (`abri_open`, `abri_open_ex`, `abri_open_signed`, `abri_open_signed_ex`) and only when the
/// caller passes [`ABRI_OPEN_REPORT_REPLAY`]; otherwise a replay is `ABRI_ERR_CRYPTO` like every
/// other opening failure. Streams and sessions never return it.
pub const ABRI_ERR_REPLAY: c_int = -11;
/// A call failed after writing to a regular-file `out_fd`, and the output could not be restored
/// to its length and offset at the call (truncation, `fstat` or seek failed). The file holds
/// partial output and must be discarded. The message names the original failure as well.
pub const ABRI_ERR_ROLLBACK: c_int = -12;

/// Profile code: Compact.
pub const ABRI_PROFILE_COMPACT: c_int = 0;
/// Profile code: Default.
pub const ABRI_PROFILE_DEFAULT: c_int = 1;
/// Profile code: Maximum.
pub const ABRI_PROFILE_MAXIMUM: c_int = 2;
/// Opened profile code: the strands meet no profile under the receiver's policy (the sender
/// applied an advisory this receiver has not; the receiver's floor for the intent was met).
pub const ABRI_PROFILE_NONE: c_int = -1;

/// Password parameters: RFC 9106 second recommended option (64 MiB, 3 passes, 4 lanes).
pub const ABRI_PASSWORD_DEFAULT: c_int = 0;
/// Password parameters: light (8 MiB, 1 pass, 1 lane). Below the RFC 9106 minimum: store
/// create and load refuse it with an argument error. Kept so the value stays reserved.
pub const ABRI_PASSWORD_LIGHT: c_int = 1;

/// Open flag: accept a first-contact wrap (one woven without a relationship secret, which anyone
/// holding the receiver's public bundle can produce). Refused unless this flag is set.
pub const ABRI_OPEN_ALLOW_FIRST_CONTACT: c_int = 1;
/// Open flag: report a replayed single-use record as [`ABRI_ERR_REPLAY`] instead of
/// `ABRI_ERR_CRYPTO`. The report is given only for a record that fully authenticates, so an
/// unauthenticated sender learns nothing. Accepted by every call that takes open flags; it has
/// an effect on the record opens only.
pub const ABRI_OPEN_REPORT_REPLAY: c_int = 2;

/// Length of an encoded relationship secret: relationship identifier (16), epoch (8), pair (64)
/// and relationship root (64).
pub const ABRI_SECRET_LEN: usize = 152;
/// Length of the signer fingerprint that [`abri_open_signed`] reports.
pub const ABRI_SIGNER_FINGERPRINT_LEN: usize = 64;
/// Length of a key check value of a relationship secret.
pub const ABRI_CHECK_VALUE_LEN: usize = 8;
/// Install flag: replace the secret installed under the same relationship identifier. Requires
/// the installed secret's key check value; without the flag an installed relationship is never
/// replaced.
pub const ABRI_INSTALL_REPLACE: c_int = 1;
/// Size of the text fields of [`abri_opened`]: 255 bytes and the terminating NUL.
pub const ABRI_OPENED_TEXT_LEN: usize = 256;

/// Tag at the start of an authority key pair (secret material) in the C API.
const AUTHORITY_KEY_TAG: &[u8; 8] = b"ABRIAUK1";
/// Tag at the start of an authority public key in the C API.
const AUTHORITY_PUBLIC_TAG: &[u8; 8] = b"ABRIAUP1";

/// Tag at the start of an attached bundle (peer bundle together with the secret strand).
const ATTACHED_TAG: &[u8; 8] = b"ABRIATT2";
/// Largest number of recipients of one call.
const MAX_PEERS: usize = 1024;

/// A byte buffer owned by Rust. Release it only with [`abri_buffer_free`].
#[repr(C)]
#[derive(Debug)]
pub struct abri_buffer {
    /// Start of the bytes, or null for an empty buffer.
    pub ptr: *mut u8,
    /// Number of bytes.
    pub len: usize,
}

/// A borrowed byte range that the caller owns (used for arrays of peer bundles).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct abri_slice {
    /// Start of the bytes.
    pub ptr: *const u8,
    /// Number of bytes.
    pub len: usize,
}

/// What authenticated an opened envelope, filled by [`abri_open_ex`] and
/// [`abri_open_signed_ex`]. Every field is written on success; on failure the structure is
/// zeroed.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct abri_opened {
    /// Ratchet epoch of the relationship secret (0 at first contact).
    pub epoch: u64,
    /// 1 when the wrap was woven without a relationship secret (first contact), else 0.
    pub first_contact: u8,
    /// 1 when `relationship` and `peer` are set (never at first contact), else 0.
    pub has_relationship: u8,
    /// 1 when `signer` holds the fingerprint of a verified content signer, else 0.
    pub has_signer: u8,
    /// 1 when the engine judged the envelope against a trust anchor, else 0.
    pub anchored: u8,
    /// Profile that the wrap's strands meet under the receiver's policy: `ABRI_PROFILE_*`, or
    /// [`ABRI_PROFILE_NONE`].
    pub profile: c_int,
    /// Profile code of the authenticated header (the sender's plan): `ABRI_PROFILE_*`. Above
    /// `profile` under advisory skew; authorize on `profile` only.
    pub claimed_profile: c_int,
    /// Relationship identifier of the secret that authenticated the wrap.
    pub relationship: [u8; 16],
    /// Fingerprint of the verified content signer.
    pub signer: [u8; ABRI_SIGNER_FINGERPRINT_LEN],
    /// Record identifier.
    pub record_id: [u8; 16],
    /// Intent name, NUL-terminated.
    pub intent: [c_char; ABRI_OPENED_TEXT_LEN],
    /// Peer label of the relationship, NUL-terminated; empty at first contact.
    pub peer: [c_char; ABRI_OPENED_TEXT_LEN],
}

impl abri_opened {
    const fn zero() -> Self {
        Self {
            epoch: 0,
            first_contact: 0,
            has_relationship: 0,
            has_signer: 0,
            anchored: 0,
            profile: 0,
            claimed_profile: 0,
            relationship: [0; 16],
            signer: [0; ABRI_SIGNER_FINGERPRINT_LEN],
            record_id: [0; 16],
            intent: [0; ABRI_OPENED_TEXT_LEN],
            peer: [0; ABRI_OPENED_TEXT_LEN],
        }
    }

    fn from_opened(o: &Opened) -> Self {
        let mut out = Self::zero();
        out.epoch = o.epoch;
        out.first_contact = u8::from(o.first_contact);
        if let Some(r) = o.relationship {
            out.has_relationship = 1;
            out.relationship = r;
        }
        if let Some(sig) = o.signer {
            out.has_signer = 1;
            out.signer = sig;
        }
        out.anchored = u8::from(o.anchor.is_some());
        out.profile = o.profile.map_or(ABRI_PROFILE_NONE, profile_code);
        out.claimed_profile = profile_code(o.claimed_profile);
        out.record_id = o.record_id;
        copy_text(&mut out.intent, &o.intent);
        copy_text(&mut out.peer, o.peer.as_deref().unwrap_or(""));
        out
    }
}

fn profile_code(p: Profile) -> c_int {
    match p {
        Profile::Compact => ABRI_PROFILE_COMPACT,
        Profile::Default => ABRI_PROFILE_DEFAULT,
        Profile::Maximum => ABRI_PROFILE_MAXIMUM,
    }
}

/// Copies `s` (at most 255 bytes, as intents and peer labels are) into a NUL-terminated field.
fn copy_text(dst: &mut [c_char; ABRI_OPENED_TEXT_LEN], s: &str) {
    for (d, b) in dst.iter_mut().zip(s.bytes().take(ABRI_OPENED_TEXT_LEN - 1)) {
        *d = b as c_char;
    }
}

/// Opaque identity (secret keys).
pub struct abri_identity(Identity);
/// Opaque engine (policy and clock). The flag is true when the engine was made with a durable
/// record replay store (`abri_engine_new_with_record_store`); without one, single-use intents
/// are refused on every record-open entry point.
pub struct abri_engine(Engine, bool);
/// Opaque password store (Argon2id with an unsealed pepper).
pub struct abri_password_store(PasswordStore);

struct Fail {
    code: c_int,
    msg: String,
}

fn fail(code: c_int, msg: impl Into<String>) -> Fail {
    Fail {
        code,
        msg: msg.into(),
    }
}

fn map_error(e: abri::Error) -> Fail {
    let code = match e.class() {
        abri::ErrorClass::Format => ABRI_ERR_FORMAT,
        abri::ErrorClass::Argument => ABRI_ERR_ARGUMENT,
        abri::ErrorClass::Length => ABRI_ERR_LENGTH,
        abri::ErrorClass::Io => ABRI_ERR_IO,
        abri::ErrorClass::Buffer => ABRI_ERR_BUFFER,
        abri::ErrorClass::Crypto => ABRI_ERR_CRYPTO,
        abri::ErrorClass::Policy => ABRI_ERR_POLICY,
        abri::ErrorClass::Replay => ABRI_ERR_REPLAY,
        abri::ErrorClass::Internal => ABRI_ERR_INTERNAL,
    };
    fail(code, e.to_string())
}

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::default());
}

fn set_last_error(msg: &str) {
    let clean: String = msg.chars().filter(|c| *c != '\0').collect();
    let c = CString::new(clean).unwrap_or_default();
    // A failed `try_with` happens only while the thread is shutting down.
    let _ = LAST_ERROR.try_with(|slot| *slot.borrow_mut() = c);
}

/// Runs `f`, converts its result to a status and keeps panics inside.
fn guard(f: impl FnOnce() -> Result<(), Fail>) -> c_int {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => {
            set_last_error("");
            ABRI_OK
        }
        Ok(Err(e)) => {
            set_last_error(&e.msg);
            e.code
        }
        Err(_) => {
            set_last_error("internal error: a panic was caught at the boundary");
            ABRI_ERR_PANIC
        }
    }
}

/// Borrows `len` bytes at `ptr`. A null pointer is an error unless `len` is 0 and `allow_null`.
unsafe fn bytes<'a>(
    ptr: *const u8,
    len: usize,
    allow_null: bool,
    what: &str,
) -> Result<&'a [u8], Fail> {
    if len > isize::MAX as usize {
        return Err(fail(ABRI_ERR_LENGTH, format!("{what}: length too large")));
    }
    if len == 0 {
        if ptr.is_null() && !allow_null {
            return Err(fail(ABRI_ERR_NULL, format!("{what}: null pointer")));
        }
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(fail(
            ABRI_ERR_NULL,
            format!("{what}: null pointer with a length"),
        ));
    }
    // SAFETY: the pointer is non-null and the length fits in isize; the caller guarantees that
    // `len` readable bytes live at `ptr` for the duration of the call (documented in abri.h).
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// Refuses an envelope above the engine's limit with a clear cause. The size is public, so the
/// distinct error reveals nothing about keys or state.
fn check_envelope_len(engine: &abri_engine, len: usize) -> Result<(), Fail> {
    let max = engine.0.max_envelope_len();
    if len > max {
        return Err(fail(
            ABRI_ERR_LENGTH,
            format!(
                "the envelope ({len} bytes) is longer than the engine limit ({max} bytes); raise it with abri_engine_set_max_envelope"
            ),
        ));
    }
    Ok(())
}

/// Borrows a handle.
unsafe fn handle<'a, T>(p: *const T, what: &str) -> Result<&'a T, Fail> {
    // SAFETY: `as_ref` checks for null; a non-null handle was produced by this library and not
    // yet freed (documented in abri.h).
    unsafe { p.as_ref() }.ok_or_else(|| fail(ABRI_ERR_NULL, format!("{what}: null handle")))
}

/// Prepares an output buffer: checks for null and leaves it empty.
unsafe fn out_buffer<'a>(out: *mut abri_buffer) -> Result<&'a mut abri_buffer, Fail> {
    // SAFETY: `as_mut` checks for null; the caller passes a valid, writable `abri_buffer`.
    let b = unsafe { out.as_mut() }
        .ok_or_else(|| fail(ABRI_ERR_NULL, "output buffer: null pointer"))?;
    b.ptr = ptr::null_mut();
    b.len = 0;
    Ok(b)
}

/// Fills an output buffer with a copy of `data` in an exactly sized allocation.
fn fill(out: &mut abri_buffer, data: &[u8]) {
    if data.is_empty() {
        out.ptr = ptr::null_mut();
        out.len = 0;
        return;
    }
    let mut owned = vec![0u8; data.len()].into_boxed_slice();
    owned.copy_from_slice(data);
    out.len = owned.len();
    out.ptr = Box::into_raw(owned).cast::<u8>();
}

fn new_handle<T>(out: *mut *mut T, value: T) -> Result<(), Fail> {
    // SAFETY: `as_mut` checks for null; the caller passes a valid, writable pointer slot.
    let slot = unsafe { out.as_mut() }
        .ok_or_else(|| fail(ABRI_ERR_NULL, "output handle: null pointer"))?;
    *slot = Box::into_raw(Box::new(value));
    Ok(())
}

unsafe fn reset_handle<T>(out: *mut *mut T) -> Result<(), Fail> {
    // SAFETY: `as_mut` checks for null; the caller passes a valid, writable pointer slot.
    let slot = unsafe { out.as_mut() }
        .ok_or_else(|| fail(ABRI_ERR_NULL, "output handle: null pointer"))?;
    *slot = ptr::null_mut();
    Ok(())
}

fn encode_secret(s: &SecretStrand) -> abri_core::Zeroizing<Vec<u8>> {
    s.to_secret_bytes()
}

fn decode_secret(raw: &[u8]) -> Result<SecretStrand, Fail> {
    SecretStrand::from_secret_bytes(raw).map_err(|_| {
        fail(
            ABRI_ERR_FORMAT,
            "secret must be 152 bytes (relationship identifier, epoch, secret and root)",
        )
    })
}

fn attach(bundle: &[u8], secret: &SecretStrand) -> Result<abri_core::Zeroizing<Vec<u8>>, Fail> {
    peer_from_bytes(bundle)?;
    let secret = secret.to_secret_bytes();
    let mut e = SecretEncoder::with_capacity(8 + 4 + bundle.len() + 4 + secret.len());
    for b in ATTACHED_TAG {
        e.put_u8(*b);
    }
    e.put_bytes(bundle).put_bytes(&secret);
    Ok(e.finish())
}

fn load_peer(raw: &[u8]) -> Result<PeerBundle, Fail> {
    let format = |_| fail(ABRI_ERR_FORMAT, "malformed attached peer bundle");
    if let Some(rest) = raw.strip_prefix(&ATTACHED_TAG[..]) {
        let mut d = Decoder::new(rest);
        let bundle = d.get_bytes().map_err(format)?;
        let secret = d.get_bytes().map_err(format)?;
        d.end().map_err(format)?;
        let secret = decode_secret(secret)?;
        let b = peer_from_bytes(bundle)?;
        Ok(b.with_secret(secret))
    } else {
        peer_from_bytes(raw)
    }
}

/// A bundle that does not parse is malformed input (`ABRI_ERR_FORMAT`), never a crypto failure.
fn peer_from_bytes(raw: &[u8]) -> Result<PeerBundle, Fail> {
    PeerBundle::from_bytes(raw).map_err(|e| fail(ABRI_ERR_FORMAT, e.to_string()))
}

/// Builds the receiver's expectation from a comma-separated list of intent names and flags.
fn expectation(intents: &str, flags: c_int) -> Result<Expect, Fail> {
    if flags & !(ABRI_OPEN_ALLOW_FIRST_CONTACT | ABRI_OPEN_REPORT_REPLAY) != 0 {
        return Err(fail(ABRI_ERR_ARGUMENT, "unknown open flag"));
    }
    let names: Vec<&str> = intents
        .split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .collect();
    if names.is_empty() {
        return Err(fail(
            ABRI_ERR_ARGUMENT,
            "expected intents: give at least one intent name",
        ));
    }
    Ok(Expect::intents(&names)
        .allow_first_contact(flags & ABRI_OPEN_ALLOW_FIRST_CONTACT != 0)
        .report_replay(flags & ABRI_OPEN_REPORT_REPLAY != 0))
}

/// Builds the expectation of a record open and refuses a single-use expected intent unless the
/// engine has a durable record replay store: with the default in-memory store the same record
/// would open again in the next process.
fn open_expectation(engine: &abri_engine, intents: &str, flags: c_int) -> Result<Expect, Fail> {
    let expect = expectation(intents, flags)?;
    if !engine.1
        && expect
            .intent_names()
            .iter()
            .filter_map(|n| engine.0.intent(n))
            .any(|i| i.single_use)
    {
        return Err(fail(
            ABRI_ERR_POLICY,
            "open refused: a single-use intent needs an engine made by \
             abri_engine_new_with_record_store",
        ));
    }
    Ok(expect)
}

unsafe fn load_peers(peers: *const abri_slice, count: usize) -> Result<Vec<PeerBundle>, Fail> {
    if count == 0 {
        return Err(fail(ABRI_ERR_ARGUMENT, "no recipient"));
    }
    if count > MAX_PEERS {
        return Err(fail(ABRI_ERR_LENGTH, "too many recipients"));
    }
    if peers.is_null() {
        return Err(fail(ABRI_ERR_NULL, "peers: null pointer"));
    }
    // SAFETY: non-null, and the caller guarantees `count` valid `abri_slice` entries.
    let list = unsafe { std::slice::from_raw_parts(peers, count) };
    let mut out = Vec::with_capacity(count);
    for s in list {
        // SAFETY: each entry describes caller memory valid for the call (see abri.h).
        let raw = unsafe { bytes(s.ptr, s.len, false, "peer bundle") }?;
        out.push(load_peer(raw)?);
    }
    Ok(out)
}

/// A signer that a receiver accepts: a peer bundle or a tagged authority public key.
enum SignerArg {
    Operational(Box<PeerBundle>),
    Authority(AuthorityPublic),
}

fn load_signer(raw: &[u8]) -> Result<SignerArg, Fail> {
    if let Some(rest) = raw.strip_prefix(&AUTHORITY_PUBLIC_TAG[..]) {
        return AuthorityPublic::from_bytes(rest)
            .map(SignerArg::Authority)
            .map_err(map_error);
    }
    Ok(SignerArg::Operational(Box::new(
        load_peer(raw)?.public_only(),
    )))
}

unsafe fn load_signers(list: *const abri_slice, count: usize) -> Result<Vec<SignerArg>, Fail> {
    if count == 0 {
        return Err(fail(ABRI_ERR_ARGUMENT, "no signer"));
    }
    if count > MAX_PEERS {
        return Err(fail(ABRI_ERR_LENGTH, "too many signers"));
    }
    if list.is_null() {
        return Err(fail(ABRI_ERR_NULL, "signers: null pointer"));
    }
    // SAFETY: non-null, and the caller guarantees `count` valid `abri_slice` entries.
    let items = unsafe { std::slice::from_raw_parts(list, count) };
    let mut out = Vec::with_capacity(count);
    for s in items {
        // SAFETY: each entry describes caller memory valid for the call (see abri.h).
        let raw = unsafe { bytes(s.ptr, s.len, false, "signer") }?;
        out.push(load_signer(raw)?);
    }
    Ok(out)
}

fn load_authority_key(raw: &[u8]) -> Result<AuthorityKey, Fail> {
    let rest = raw
        .strip_prefix(&AUTHORITY_KEY_TAG[..])
        .ok_or_else(|| fail(ABRI_ERR_FORMAT, "not an authority key (tag ABRIAUK1)"))?;
    AuthorityKey::from_secret_bytes(rest).map_err(map_error)
}

fn profile_arg(profile: c_int) -> Result<Profile, Fail> {
    match profile {
        ABRI_PROFILE_COMPACT => Ok(Profile::Compact),
        ABRI_PROFILE_DEFAULT => Ok(Profile::Default),
        ABRI_PROFILE_MAXIMUM => Ok(Profile::Maximum),
        _ => Err(fail(ABRI_ERR_ARGUMENT, "unknown profile")),
    }
}

unsafe fn text<'a>(p: *const c_char, what: &str) -> Result<&'a str, Fail> {
    if p.is_null() {
        return Err(fail(ABRI_ERR_NULL, format!("{what}: null pointer")));
    }
    // SAFETY: non-null; the caller guarantees a NUL-terminated string valid for the call.
    let c = unsafe { CStr::from_ptr(p) };
    c.to_str()
        .map_err(|_| fail(ABRI_ERR_ARGUMENT, format!("{what}: not valid UTF-8")))
}

static VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");

/// Returns the library version as a static NUL-terminated string.
#[no_mangle]
pub extern "C" fn abri_version() -> *const c_char {
    VERSION.as_ptr().cast::<c_char>()
}

mod abi_hash;

/// Version of the C ABI. It changes whenever an exported signature, a `#[repr(C)]` layout, an
/// `ABRI_*` constant or a callback type changes incompatibly; [`abri_abi_version`] also reports
/// the digest of the whole surface.
pub const ABRI_ABI_VERSION: u32 = 1;

/// Returns [`ABRI_ABI_VERSION`] and, when `hash_out` is not null, writes the 64-byte digest of
/// the C ABI surface (struct layouts, constants, callback types and function signatures;
/// `digest2("ABRI-FFI-ABI-v2", [surface])`, generated by `scripts/abi_hash.py` and checked by CI
/// and by the test suite), so a caller can refuse a library whose surface differs from the
/// header it was compiled against (`ABRI_ABI_HASH` in abri.h).
///
/// When `hash_out` is not null and `hash_len` is less than 64, nothing is written and the
/// function returns 0, which is never a valid ABI version. A caller that passes a buffer must
/// treat 0 as "digest not written" and must not compare the buffer. With a null `hash_out` the
/// function only reports the version.
///
/// # Safety
///
/// `hash_out`, when not null, must be valid for writes of `hash_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn abri_abi_version(hash_out: *mut u8, hash_len: usize) -> u32 {
    if !hash_out.is_null() {
        if hash_len < abi_hash::ABI_HASH.len() {
            return 0;
        }
        // SAFETY: the caller guarantees `hash_len` writable bytes at `hash_out`, and
        // `hash_len >= ABI_HASH.len()` was checked above.
        unsafe {
            core::ptr::copy_nonoverlapping(
                abi_hash::ABI_HASH.as_ptr(),
                hash_out,
                abi_hash::ABI_HASH.len(),
            );
        }
    }
    ABRI_ABI_VERSION
}

/// Returns the message of the last failed call on this thread (empty after a success). The
/// pointer is valid until the next call into the library on the same thread.
#[no_mangle]
pub extern "C" fn abri_last_error_message() -> *const c_char {
    LAST_ERROR
        .try_with(|slot| slot.borrow().as_ptr())
        .unwrap_or(c"".as_ptr())
}

/// Generates an identity for `profile` with the identifier `id` (1 to 255 bytes).
#[no_mangle]
pub unsafe extern "C" fn abri_identity_generate(
    profile: c_int,
    id: *const u8,
    id_len: usize,
    out: *mut *mut abri_identity,
) -> c_int {
    guard(|| {
        // SAFETY: `out` is a writable pointer slot (checked for null inside).
        unsafe { reset_handle(out) }?;
        let p = profile_arg(profile)?;
        // SAFETY: caller memory per abri.h.
        let id = unsafe { bytes(id, id_len, false, "identifier") }?;
        let identity = Identity::generate_for(id, &[p]).map_err(map_error)?;
        new_handle(out, abri_identity(identity))
    })
}

/// Restores an identity from the bytes of [`abri_identity_to_bytes`].
#[no_mangle]
pub unsafe extern "C" fn abri_identity_from_bytes(
    data: *const u8,
    len: usize,
    out: *mut *mut abri_identity,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        unsafe { reset_handle(out) }?;
        let raw = unsafe { bytes(data, len, false, "identity bytes") }?;
        let identity = Identity::from_secret_bytes(raw).map_err(map_error)?;
        new_handle(out, abri_identity(identity))
    })
}

/// Exports the secret bytes of an identity. The caller must protect and free the buffer.
#[no_mangle]
pub unsafe extern "C" fn abri_identity_to_bytes(
    identity: *const abri_identity,
    out: *mut abri_buffer,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        let out = unsafe { out_buffer(out) }?;
        let id = unsafe { handle(identity, "identity") }?;
        fill(out, &id.0.to_secret_bytes());
        Ok(())
    })
}

/// Exports the public bundle of an identity (valid for 365 days from the engine's time),
/// self-signed on the ML-DSA engine that the engine's policy selects.
#[no_mangle]
pub unsafe extern "C" fn abri_identity_public(
    engine: *const abri_engine,
    identity: *const abri_identity,
    out: *mut abri_buffer,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        let out = unsafe { out_buffer(out) }?;
        let engine = unsafe { handle(engine, "engine") }?;
        let id = unsafe { handle(identity, "identity") }?;
        let bundle = engine.0.export_public(&id.0).map_err(map_error)?;
        fill(out, &bundle.to_bytes());
        Ok(())
    })
}

/// Installs a relationship secret (152 bytes from [`abri_secret_generate`]) in an identity, for
/// its primary mailbox, bound to the peer label `peer`. An installed relationship is refused
/// (`ABRI_ERR_POLICY`) unless `flags` is [`ABRI_INSTALL_REPLACE`] and `old_check_value` holds the
/// 8-byte key check value of the installed secret.
#[no_mangle]
pub unsafe extern "C" fn abri_identity_install_secret(
    identity: *mut abri_identity,
    peer: *const c_char,
    secret: *const u8,
    secret_len: usize,
    flags: c_int,
    old_check_value: *const u8,
    old_check_value_len: usize,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h; the handle is borrowed mutably for this call only.
        let id = unsafe { identity.as_mut() }
            .ok_or_else(|| fail(ABRI_ERR_NULL, "identity: null handle"))?;
        let peer = unsafe { text(peer, "peer") }?;
        let raw = unsafe { bytes(secret, secret_len, false, "secret") }?;
        let kcv = unsafe { bytes(old_check_value, old_check_value_len, true, "check value") }?;
        let s = decode_secret(raw)?;
        match flags {
            0 => {
                if !kcv.is_empty() {
                    return Err(fail(
                        ABRI_ERR_ARGUMENT,
                        "a check value is given only with ABRI_INSTALL_REPLACE",
                    ));
                }
                id.0.install_secret(peer, s).map_err(map_error)
            }
            ABRI_INSTALL_REPLACE => {
                let kcv: [u8; CHECK_VALUE_LEN] = kcv
                    .try_into()
                    .map_err(|_| fail(ABRI_ERR_LENGTH, "the old check value must be 8 bytes"))?;
                let mailbox = id.0.id().to_vec();
                id.0.replace_secret_for(&mailbox, peer, s, &kcv)
                    .map_err(map_error)
            }
            _ => Err(fail(ABRI_ERR_ARGUMENT, "unknown install flag")),
        }
    })
}

/// Frees an identity. Passing null is allowed and does nothing.
#[no_mangle]
pub unsafe extern "C" fn abri_identity_free(identity: *mut abri_identity) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !identity.is_null() {
            // SAFETY: the pointer came from `abri_identity_generate` or `abri_identity_from_bytes`
            // and is freed once (documented in abri.h); the identity zeroizes its keys on drop.
            drop(unsafe { Box::from_raw(identity) });
        }
    }));
}

/// Writes the 8-byte key check value of an encoded relationship secret to `out`, for dual
/// control and for [`ABRI_INSTALL_REPLACE`].
#[no_mangle]
pub unsafe extern "C" fn abri_secret_check_value(
    secret: *const u8,
    secret_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    guard(|| {
        if out_len != ABRI_CHECK_VALUE_LEN {
            return Err(fail(
                ABRI_ERR_LENGTH,
                "the check value output must be 8 bytes",
            ));
        }
        if out.is_null() {
            return Err(fail(ABRI_ERR_NULL, "check value output: null pointer"));
        }
        // SAFETY: see abri.h.
        let raw = unsafe { bytes(secret, secret_len, false, "secret") }?;
        let kcv = decode_secret(raw)?.check_value();
        // SAFETY: non-null, and the caller guarantees `out_len` (8) writable bytes at `out`.
        unsafe { std::slice::from_raw_parts_mut(out, ABRI_CHECK_VALUE_LEN) }.copy_from_slice(&kcv);
        Ok(())
    })
}

/// Generates a relationship secret: 152 bytes (relationship identifier, epoch, the 64-byte pair
/// and the 64-byte relationship root).
#[no_mangle]
pub unsafe extern "C" fn abri_secret_generate(out: *mut abri_buffer) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        let out = unsafe { out_buffer(out) }?;
        let s = SecretStrand::generate().map_err(map_error)?;
        fill(out, &encode_secret(&s));
        Ok(())
    })
}

/// Attaches a secret to a public bundle for sealing at the sender.
#[no_mangle]
pub unsafe extern "C" fn abri_peer_attach_secret(
    bundle: *const u8,
    bundle_len: usize,
    secret: *const u8,
    secret_len: usize,
    out: *mut abri_buffer,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        let out = unsafe { out_buffer(out) }?;
        let b = unsafe { bytes(bundle, bundle_len, false, "bundle") }?;
        let s = unsafe { bytes(secret, secret_len, false, "secret") }?;
        let att = attach(b, &decode_secret(s)?)?;
        fill(out, &att);
        Ok(())
    })
}

/// Creates an engine with the default policy and every built-in intent.
#[no_mangle]
pub unsafe extern "C" fn abri_engine_new(out: *mut *mut abri_engine) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        unsafe { reset_handle(out) }?;
        new_handle(out, abri_engine(Engine::new(), false))
    })
}

/// Frees an engine. Passing null is allowed and does nothing.
#[no_mangle]
pub unsafe extern "C" fn abri_engine_free(engine: *mut abri_engine) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !engine.is_null() {
            // SAFETY: the pointer came from `abri_engine_new` and is freed once.
            drop(unsafe { Box::from_raw(engine) });
        }
    }));
}

/// Creates an engine whose locally managed policy is valid for `validity_secs` seconds per
/// renewal (0 selects the default of ten years).
#[no_mangle]
pub unsafe extern "C" fn abri_engine_new_with_validity(
    validity_secs: u64,
    out: *mut *mut abri_engine,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        unsafe { reset_handle(out) }?;
        let engine = if validity_secs == 0 {
            Engine::new()
        } else {
            Engine::new().with_policy_validity(validity_secs)
        };
        new_handle(out, abri_engine(engine, false))
    })
}

/// Creates an engine like [`abri_engine_new_with_validity`] whose record replay store is the
/// file at `path` (a NUL-terminated UTF-8 path; created when absent, with a `.lock` sidecar
/// beside it), keyed by `identity` and refused when tampered with, owned by another identity or
/// rolled back within the process. Records of single-use intents open at most once across every
/// engine, process and restart that uses the same file. Only engines made here open single-use
/// intents.
#[no_mangle]
pub unsafe extern "C" fn abri_engine_new_with_record_store(
    identity: *const abri_identity,
    path: *const c_char,
    validity_secs: u64,
    out: *mut *mut abri_engine,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        unsafe { reset_handle(out) }?;
        let path = unsafe { text(path, "record store path") }?;
        // SAFETY: `identity` is a live handle per abri.h.
        let identity = unsafe { handle(identity, "identity") }?;
        let opts = abri::StoreOptions {
            missing: abri::MissingStore::Create,
            ..abri::StoreOptions::default()
        };
        let store = abri::FileRecordReplayStore::open_for_identity_with(path, &identity.0, opts)
            .map_err(map_error)?;
        let store: std::sync::Arc<dyn abri::RecordReplayStore> = std::sync::Arc::new(store);
        let engine = if validity_secs == 0 {
            Engine::new()
        } else {
            Engine::new().with_policy_validity(validity_secs)
        };
        new_handle(
            out,
            abri_engine(engine.with_record_replay_store(store), true),
        )
    })
}

/// Renews the locally managed policy of an engine now. Engines made by `abri_engine_new` renew
/// themselves; this restarts the validity period at a known time.
#[no_mangle]
pub unsafe extern "C" fn abri_engine_renew(engine: *const abri_engine) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        let engine = unsafe { handle(engine, "engine") }?;
        engine.0.renew_default_policy().map_err(map_error)
    })
}

/// Reports the end of the policy validity period (Unix seconds) to `*valid_until`.
#[no_mangle]
pub unsafe extern "C" fn abri_engine_policy_valid_until(
    engine: *const abri_engine,
    valid_until: *mut u64,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        let engine = unsafe { handle(engine, "engine") }?;
        let slot = unsafe { valid_until.as_mut() }
            .ok_or_else(|| fail(ABRI_ERR_NULL, "valid_until: null pointer"))?;
        *slot = engine.0.policy_valid_until();
        Ok(())
    })
}

/// Sets the largest envelope, in bytes, that the engine seals, opens or re-wraps. Safe while
/// other threads use the engine; it applies to calls that start afterwards.
#[no_mangle]
pub unsafe extern "C" fn abri_engine_set_max_envelope(
    engine: *const abri_engine,
    max_len: usize,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        let engine = unsafe { handle(engine, "engine") }?;
        if max_len == 0 || max_len > isize::MAX as usize {
            return Err(fail(ABRI_ERR_LENGTH, "the envelope limit is out of range"));
        }
        engine.0.set_max_envelope_len(max_len);
        Ok(())
    })
}

/// Sets the largest plaintext, in bytes, of a streaming seal or open (default 1 TiB).
#[no_mangle]
pub unsafe extern "C" fn abri_engine_set_max_stream(
    engine: *const abri_engine,
    max_len: u64,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        let engine = unsafe { handle(engine, "engine") }?;
        if max_len == 0 {
            return Err(fail(ABRI_ERR_LENGTH, "the stream limit is out of range"));
        }
        engine.0.set_max_stream_len(max_len);
        Ok(())
    })
}

/// Sets how many relationships of one mailbox an open searches (see `abri_engine_new`).
#[no_mangle]
pub unsafe extern "C" fn abri_engine_set_max_relationship_search(
    engine: *const abri_engine,
    max: usize,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        let engine = unsafe { handle(engine, "engine") }?;
        engine.0.set_max_relationship_search(max);
        Ok(())
    })
}

/// Exports the identity protected by a pass phrase (Argon2id, then the cascade AEAD): the file
/// content of `Identity::save`. `params` is `ABRI_PASSWORD_DEFAULT` (RFC 9106 second option).
#[no_mangle]
pub unsafe extern "C" fn abri_identity_to_protected_bytes(
    identity: *const abri_identity,
    passphrase: *const u8,
    passphrase_len: usize,
    out: *mut abri_buffer,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        let out = unsafe { out_buffer(out) }?;
        let id = unsafe { handle(identity, "identity") }?;
        let pass = unsafe { bytes(passphrase, passphrase_len, false, "pass phrase") }?;
        let file =
            id.0.to_protected_bytes(pass, &PasswordParams::default())
                .map_err(map_error)?;
        fill(out, &file);
        Ok(())
    })
}

/// Restores an identity from the output of `abri_identity_to_protected_bytes`. A wrong pass
/// phrase or a damaged file returns `ABRI_ERR_CRYPTO`.
#[no_mangle]
pub unsafe extern "C" fn abri_identity_from_protected_bytes(
    data: *const u8,
    len: usize,
    passphrase: *const u8,
    passphrase_len: usize,
    out: *mut *mut abri_identity,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        unsafe { reset_handle(out) }?;
        let raw = unsafe { bytes(data, len, false, "protected identity") }?;
        let pass = unsafe { bytes(passphrase, passphrase_len, false, "pass phrase") }?;
        let identity = Identity::from_protected_bytes(raw, pass).map_err(map_error)?;
        new_handle(out, abri_identity(identity))
    })
}

// ------------------------------------------------------------------------------ stream sessions

/// Opaque stream acceptor.
pub struct abri_acceptor(StreamAcceptor);
/// Opaque stream session. Not thread safe: one thread at a time per session.
pub struct abri_stream(StreamSession);

/// Replay store callbacks of a caller supplied (for example database backed) store. `check`
/// returns 0 when `seq` may be new for the window; `commit` atomically records an authenticated
/// message and returns 0, or non-zero for a replay or a store failure. Both receive `user`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct abri_replay_callbacks {
    /// Early check, without recording.
    pub check: Option<
        unsafe extern "C" fn(
            user: *mut std::ffi::c_void,
            window_id: u64,
            session: *const u8,
            seq: u64,
        ) -> c_int,
    >,
    /// Atomic record of an authenticated message of `len` plaintext bytes.
    pub commit: Option<
        unsafe extern "C" fn(
            user: *mut std::ffi::c_void,
            window_id: u64,
            session: *const u8,
            seq: u64,
            len: u64,
        ) -> c_int,
    >,
    /// Opaque pointer handed to both callbacks; must stay valid while the acceptor lives.
    pub user: *mut std::ffi::c_void,
}

struct CallbackStore(abri_replay_callbacks);

// SAFETY: the caller guarantees in abri.h that the callbacks and `user` may be used from any
// thread, and that commit is atomic.
unsafe impl Send for CallbackStore {}
// SAFETY: as above.
unsafe impl Sync for CallbackStore {}

impl ReplayStore for CallbackStore {
    fn check(&self, w: &WindowRef, seq: u64) -> abri_envelope::Result<()> {
        let f = self
            .0
            .check
            .ok_or(abri_envelope::Error::Store("callback missing"))?;
        // SAFETY: the session pointer is 16 readable bytes; the callback contract is in abri.h.
        let rc = unsafe { f(self.0.user, w.window_id, w.session.as_ptr(), seq) };
        if rc == 0 {
            Ok(())
        } else {
            Err(abri_envelope::Error::Replay)
        }
    }

    fn commit(
        &self,
        w: &WindowRef,
        seq: u64,
        len: u64,
        _limits: &WindowLimits,
    ) -> abri_envelope::Result<()> {
        let f = self
            .0
            .commit
            .ok_or(abri_envelope::Error::Store("callback missing"))?;
        // SAFETY: as in `check`.
        let rc = unsafe { f(self.0.user, w.window_id, w.session.as_ptr(), seq, len) };
        if rc == 0 {
            Ok(())
        } else {
            Err(abri_envelope::Error::Replay)
        }
    }
}

/// Creates a stream acceptor with an in-memory replay store.
#[no_mangle]
pub unsafe extern "C" fn abri_acceptor_new(out: *mut *mut abri_acceptor) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        unsafe { reset_handle(out) }?;
        new_handle(out, abri_acceptor(StreamAcceptor::new()))
    })
}

/// Creates a stream acceptor whose sessions record sequence numbers through the caller's
/// callbacks, so that several processes can share one replay store.
#[no_mangle]
pub unsafe extern "C" fn abri_acceptor_new_with_store(
    callbacks: *const abri_replay_callbacks,
    out: *mut *mut abri_acceptor,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        unsafe { reset_handle(out) }?;
        let cb = unsafe { callbacks.as_ref() }
            .ok_or_else(|| fail(ABRI_ERR_NULL, "callbacks: null pointer"))?;
        if cb.check.is_none() || cb.commit.is_none() {
            return Err(fail(
                ABRI_ERR_NULL,
                "callbacks: check and commit are required",
            ));
        }
        let store: Arc<dyn ReplayStore> = Arc::new(CallbackStore(*cb));
        new_handle(
            out,
            abri_acceptor(StreamAcceptor::new().with_replay_store(store)),
        )
    })
}

/// Frees an acceptor. Passing null is allowed.
#[no_mangle]
pub unsafe extern "C" fn abri_acceptor_free(acceptor: *mut abri_acceptor) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !acceptor.is_null() {
            // SAFETY: the pointer came from an acceptor constructor and is freed once.
            drop(unsafe { Box::from_raw(acceptor) });
        }
    }));
}

/// Starts a stream window: seals a handshake to `peer` under `intent` and returns the session
/// and the handshake envelope to send.
#[no_mangle]
pub unsafe extern "C" fn abri_stream_initiate(
    engine: *const abri_engine,
    peer: *const u8,
    peer_len: usize,
    intent: *const c_char,
    window_id: u64,
    out_stream: *mut *mut abri_stream,
    out_handshake: *mut abri_buffer,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        unsafe { reset_handle(out_stream) }?;
        let hs = unsafe { out_buffer(out_handshake) }?;
        let engine = unsafe { handle(engine, "engine") }?;
        let intent = unsafe { text(intent, "intent") }?;
        let peer = load_peer(unsafe { bytes(peer, peer_len, false, "peer") }?)?;
        let (session, handshake) =
            StreamSession::initiate(&engine.0, intent, &peer, window_id).map_err(map_error)?;
        fill(hs, &handshake);
        new_handle(out_stream, abri_stream(session))
    })
}

/// Accepts a handshake once and returns the acceptor side session. `intents` and `flags` are as
/// in `abri_open`. Every failure (including a replayed or stale handshake) is `ABRI_ERR_CRYPTO`.
#[no_mangle]
pub unsafe extern "C" fn abri_stream_accept(
    engine: *const abri_engine,
    acceptor: *const abri_acceptor,
    identity: *const abri_identity,
    handshake: *const u8,
    handshake_len: usize,
    intents: *const c_char,
    flags: c_int,
    out_stream: *mut *mut abri_stream,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        unsafe { reset_handle(out_stream) }?;
        let engine = unsafe { handle(engine, "engine") }?;
        let acceptor = unsafe { handle(acceptor, "acceptor") }?;
        let id = unsafe { handle(identity, "identity") }?;
        let hs = unsafe { bytes(handshake, handshake_len, false, "handshake") }?;
        check_envelope_len(engine, hs.len())?;
        let intents = unsafe { text(intents, "intents") }?;
        let expect = expectation(intents, flags)?;
        let session =
            StreamSession::accept(&engine.0, &acceptor.0, &id.0, hs, &expect).map_err(map_error)?;
        new_handle(out_stream, abri_stream(session))
    })
}

/// Seals one message of a stream session.
#[no_mangle]
pub unsafe extern "C" fn abri_stream_seal(
    stream: *mut abri_stream,
    body: *const u8,
    body_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut abri_buffer,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        let out = unsafe { out_buffer(out) }?;
        let s =
            unsafe { stream.as_mut() }.ok_or_else(|| fail(ABRI_ERR_NULL, "stream: null handle"))?;
        let body = unsafe { bytes(body, body_len, true, "body") }?;
        let aad = unsafe { bytes(aad, aad_len, true, "aad") }?;
        let m = s.0.seal(body, aad).map_err(map_error)?;
        fill(out, &m);
        Ok(())
    })
}

/// Opens one message of a stream session. A replayed, stale or forged message is
/// `ABRI_ERR_CRYPTO`.
#[no_mangle]
pub unsafe extern "C" fn abri_stream_open(
    stream: *mut abri_stream,
    message: *const u8,
    message_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut abri_buffer,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        let out = unsafe { out_buffer(out) }?;
        let s =
            unsafe { stream.as_mut() }.ok_or_else(|| fail(ABRI_ERR_NULL, "stream: null handle"))?;
        let msg = unsafe { bytes(message, message_len, false, "message") }?;
        let aad = unsafe { bytes(aad, aad_len, true, "aad") }?;
        let m = s.0.open(msg, aad).map_err(map_error)?;
        fill(out, &m);
        Ok(())
    })
}

/// Frees a stream session and zeroizes its keys. Passing null is allowed.
#[no_mangle]
pub unsafe extern "C" fn abri_stream_free(stream: *mut abri_stream) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !stream.is_null() {
            // SAFETY: the pointer came from a stream constructor and is freed once.
            drop(unsafe { Box::from_raw(stream) });
        }
    }));
}

/// Seals `plaintext` to every peer under `intent`, with optional associated data.
#[no_mangle]
pub unsafe extern "C" fn abri_seal(
    engine: *const abri_engine,
    peers: *const abri_slice,
    peer_count: usize,
    intent: *const c_char,
    plaintext: *const u8,
    plaintext_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut abri_buffer,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        let out = unsafe { out_buffer(out) }?;
        let engine = unsafe { handle(engine, "engine") }?;
        let intent = unsafe { text(intent, "intent") }?;
        let data = unsafe { bytes(plaintext, plaintext_len, true, "plaintext") }?;
        let aad = unsafe { bytes(aad, aad_len, true, "aad") }?;
        let peers = unsafe { load_peers(peers, peer_count) }?;
        let env = engine
            .0
            .seal_with(intent, &peers, data, aad)
            .map_err(map_error)?;
        fill(out, &env);
        Ok(())
    })
}

/// Opens an envelope with an identity, provided its intent is one of `intents` (a comma-separated
/// list) and, unless `flags` has [`ABRI_OPEN_ALLOW_FIRST_CONTACT`], its wrap names a relationship.
#[no_mangle]
pub unsafe extern "C" fn abri_open(
    engine: *const abri_engine,
    identity: *const abri_identity,
    envelope: *const u8,
    envelope_len: usize,
    aad: *const u8,
    aad_len: usize,
    intents: *const c_char,
    flags: c_int,
    out: *mut abri_buffer,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        let out = unsafe { out_buffer(out) }?;
        let engine = unsafe { handle(engine, "engine") }?;
        let id = unsafe { handle(identity, "identity") }?;
        let env = unsafe { bytes(envelope, envelope_len, false, "envelope") }?;
        check_envelope_len(engine, env.len())?;
        let aad = unsafe { bytes(aad, aad_len, true, "aad") }?;
        let intents = unsafe { text(intents, "intents") }?;
        let expect = open_expectation(engine, intents, flags)?;
        let opened = engine
            .0
            .open_with(&id.0, env, aad, &expect)
            .map_err(map_error)?;
        fill(out, &opened.plaintext);
        Ok(())
    })
}

/// Opens like [`abri_open`] and fills `opened` with what authenticated the envelope: intent,
/// profile, first contact, relationship and its peer label, epoch, record identifier, signer and
/// anchor flag. `opened` is zeroed on failure.
#[no_mangle]
pub unsafe extern "C" fn abri_open_ex(
    engine: *const abri_engine,
    identity: *const abri_identity,
    envelope: *const u8,
    envelope_len: usize,
    aad: *const u8,
    aad_len: usize,
    intents: *const c_char,
    flags: c_int,
    out: *mut abri_buffer,
    opened: *mut abri_opened,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        let ctx = unsafe { out_opened(opened) }?;
        let out = unsafe { out_buffer(out) }?;
        let engine = unsafe { handle(engine, "engine") }?;
        let id = unsafe { handle(identity, "identity") }?;
        let env = unsafe { bytes(envelope, envelope_len, false, "envelope") }?;
        check_envelope_len(engine, env.len())?;
        let aad = unsafe { bytes(aad, aad_len, true, "aad") }?;
        let intents = unsafe { text(intents, "intents") }?;
        let expect = open_expectation(engine, intents, flags)?;
        let o = engine
            .0
            .open_with(&id.0, env, aad, &expect)
            .map_err(map_error)?;
        fill(out, &o.plaintext);
        *ctx = abri_opened::from_opened(&o);
        Ok(())
    })
}

/// Reader callback of the streaming calls: writes up to `cap` bytes to `buf` and returns the
/// number of bytes written, 0 at the end of the input, or a negative value on failure.
pub type abri_read_fn =
    Option<unsafe extern "C" fn(user: *mut std::ffi::c_void, buf: *mut u8, cap: usize) -> i64>;

/// Writer callback of the streaming calls: consumes `len` bytes at `buf` and returns 0, or a
/// non-zero value on failure.
pub type abri_write_fn =
    Option<unsafe extern "C" fn(user: *mut std::ffi::c_void, buf: *const u8, len: usize) -> c_int>;

struct CbReader {
    f: unsafe extern "C" fn(*mut std::ffi::c_void, *mut u8, usize) -> i64,
    user: *mut std::ffi::c_void,
}

impl std::io::Read for CbReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // SAFETY: `buf` is valid for `buf.len()` writable bytes; the callback contract is in
        // abri.h.
        let n = unsafe { (self.f)(self.user, buf.as_mut_ptr(), buf.len()) };
        match usize::try_from(n) {
            Ok(n) if n <= buf.len() => Ok(n),
            _ => Err(std::io::Error::other("read callback failed")),
        }
    }
}

struct CbWriter {
    f: unsafe extern "C" fn(*mut std::ffi::c_void, *const u8, usize) -> c_int,
    user: *mut std::ffi::c_void,
}

impl std::io::Write for CbWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        // SAFETY: `buf` is valid for `buf.len()` readable bytes; the callback contract is in
        // abri.h.
        let rc = unsafe { (self.f)(self.user, buf.as_ptr(), buf.len()) };
        if rc == 0 {
            Ok(buf.len())
        } else {
            Err(std::io::Error::other("write callback failed"))
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

unsafe fn callbacks(
    read: abri_read_fn,
    read_user: *mut std::ffi::c_void,
    write: abri_write_fn,
    write_user: *mut std::ffi::c_void,
) -> Result<(CbReader, CbWriter), Fail> {
    let r = read.ok_or_else(|| fail(ABRI_ERR_NULL, "read: null callback"))?;
    let w = write.ok_or_else(|| fail(ABRI_ERR_NULL, "write: null callback"))?;
    Ok((
        CbReader {
            f: r,
            user: read_user,
        },
        CbWriter {
            f: w,
            user: write_user,
        },
    ))
}

fn write_counts(plaintext_len: *mut u64, written: *mut u64, a: u64, b: u64) {
    // SAFETY: each pointer is NULL or a writable `uint64_t` (abri.h).
    unsafe {
        if let Some(p) = plaintext_len.as_mut() {
            *p = a;
        }
        if let Some(p) = written.as_mut() {
            *p = b;
        }
    }
}

fn seal_stream_inner(
    engine: &abri_engine,
    peers: &[PeerBundle],
    intent: &str,
    aad: &[u8],
    reader: impl std::io::Read,
    writer: impl std::io::Write,
) -> Result<abri::StreamSealed, Fail> {
    engine
        .0
        .seal_stream_with(
            intent,
            peers,
            reader,
            writer,
            &abri::StreamOptions::new().with_aad(aad),
        )
        .map_err(map_error)
}

/// Opens into a memory buffer of at most the engine's envelope limit and hands the plaintext to
/// `output` only after the whole envelope has been verified.
#[allow(clippy::too_many_arguments)]
fn open_buffered(
    engine: &abri_engine,
    id: &abri_identity,
    aad: &[u8],
    intents: &str,
    flags: c_int,
    reader: impl std::io::Read,
    mut output: impl std::io::Write,
    opened: &mut abri_opened,
    plaintext_len: *mut u64,
) -> Result<(), Fail> {
    let expect = open_expectation(engine, intents, flags)?;
    let mut sink = abri::MemorySink::new(engine.0.max_envelope_len());
    let o = engine
        .0
        .open_stream_into(&id.0, reader, &mut sink, aad, &expect)
        .map_err(map_error)?;
    let plaintext = sink
        .into_plaintext()
        .ok_or_else(|| fail(ABRI_ERR_INTERNAL, "the sink was not committed"))?;
    output
        .write_all(&plaintext)
        .and_then(|()| output.flush())
        .map_err(|e| fail(ABRI_ERR_IO, format!("output: {}", e.kind())))?;
    *opened = abri_opened::from_opened(&o.opened);
    write_counts(plaintext_len, ptr::null_mut(), o.plaintext_len, 0);
    Ok(())
}

/// Seals everything that `read` delivers to every peer under `intent` and hands the streamed
/// envelope to `write` chunk by chunk, in memory that does not depend on the input size.
#[no_mangle]
pub unsafe extern "C" fn abri_seal_stream(
    engine: *const abri_engine,
    peers: *const abri_slice,
    peer_count: usize,
    intent: *const c_char,
    aad: *const u8,
    aad_len: usize,
    read: abri_read_fn,
    read_user: *mut std::ffi::c_void,
    write: abri_write_fn,
    write_user: *mut std::ffi::c_void,
    plaintext_len: *mut u64,
    written: *mut u64,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        let engine = unsafe { handle(engine, "engine") }?;
        let intent = unsafe { text(intent, "intent") }?;
        let aad = unsafe { bytes(aad, aad_len, true, "aad") }?;
        let peers = unsafe { load_peers(peers, peer_count) }?;
        let (r, w) = unsafe { callbacks(read, read_user, write, write_user) }?;
        let s = seal_stream_inner(engine, &peers, intent, aad, r, w)?;
        write_counts(plaintext_len, written, s.plaintext_len, s.written);
        Ok(())
    })
}

/// Opens an envelope that `read` delivers (streamed or byte layout) and hands the plaintext to
/// `write` only after the whole envelope has been verified: the plaintext is held in a buffer of
/// at most the engine's envelope limit until then, and a longer stream is refused with
/// `ABRI_ERR_BUFFER` before anything is written. `opened` is filled on success and zeroed on
/// failure.
#[no_mangle]
pub unsafe extern "C" fn abri_open_stream(
    engine: *const abri_engine,
    identity: *const abri_identity,
    aad: *const u8,
    aad_len: usize,
    intents: *const c_char,
    flags: c_int,
    read: abri_read_fn,
    read_user: *mut std::ffi::c_void,
    write: abri_write_fn,
    write_user: *mut std::ffi::c_void,
    opened: *mut abri_opened,
    plaintext_len: *mut u64,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        let ctx = unsafe { out_opened(opened) }?;
        let engine = unsafe { handle(engine, "engine") }?;
        let id = unsafe { handle(identity, "identity") }?;
        let aad = unsafe { bytes(aad, aad_len, true, "aad") }?;
        let intents = unsafe { text(intents, "intents") }?;
        let (r, w) = unsafe { callbacks(read, read_user, write, write_user) }?;
        open_buffered(engine, id, aad, intents, flags, r, w, ctx, plaintext_len)
    })
}

/// Opens an envelope that `read` delivers into the file at `path` (UTF-8, NUL-terminated): the
/// plaintext is staged in a file without a name in the directory of `path` and appears under
/// `path` (replacing an existing file atomically) only after the whole envelope has been
/// verified. Any size up to the engine's stream limit; nothing is left behind on failure.
#[no_mangle]
pub unsafe extern "C" fn abri_open_stream_to_path(
    engine: *const abri_engine,
    identity: *const abri_identity,
    aad: *const u8,
    aad_len: usize,
    intents: *const c_char,
    flags: c_int,
    read: abri_read_fn,
    read_user: *mut std::ffi::c_void,
    path: *const c_char,
    opened: *mut abri_opened,
    plaintext_len: *mut u64,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        let ctx = unsafe { out_opened(opened) }?;
        let engine = unsafe { handle(engine, "engine") }?;
        let id = unsafe { handle(identity, "identity") }?;
        let aad = unsafe { bytes(aad, aad_len, true, "aad") }?;
        let intents = unsafe { text(intents, "intents") }?;
        let path = unsafe { text(path, "path") }?;
        let f = read.ok_or_else(|| fail(ABRI_ERR_NULL, "read: null callback"))?;
        let reader = CbReader { f, user: read_user };
        let expect = open_expectation(engine, intents, flags)?;
        os::install_linker();
        let o = engine
            .0
            .open_stream_to_file(&id.0, reader, path, aad, &expect)
            .map_err(map_error)?;
        *ctx = abri_opened::from_opened(&o.opened);
        write_counts(plaintext_len, ptr::null_mut(), o.plaintext_len, 0);
        Ok(())
    })
}

/// Borrows a file descriptor as a `File` that is never closed here.
#[cfg(unix)]
unsafe fn borrow_fd(fd: c_int, what: &str) -> Result<std::mem::ManuallyDrop<std::fs::File>, Fail> {
    use std::os::fd::FromRawFd;
    if fd < 0 {
        return Err(fail(
            ABRI_ERR_ARGUMENT,
            format!("{what}: invalid descriptor"),
        ));
    }
    // SAFETY: the caller owns the open descriptor and keeps it open during the call; the
    // `ManuallyDrop` ensures it is not closed.
    Ok(std::mem::ManuallyDrop::new(unsafe {
        std::fs::File::from_raw_fd(fd)
    }))
}

/// Restores a regular-file output of a failed `abri_open_fd` to its state at the call: the file
/// is truncated back to its length at entry (never below it, so bytes that were there before the
/// call survive, including on an `O_APPEND` descriptor, where writes land at the end whatever the
/// offset), and the file offset is put back to its value at entry. Every failure is returned so
/// that the caller can report it instead of claiming a rollback that did not happen.
#[cfg(unix)]
fn rollback_output(output: &std::fs::File, pos: u64, len: u64) -> std::io::Result<()> {
    use std::io::Seek;
    let now = output.metadata()?.len();
    if now > len {
        output.set_len(len)?;
    }
    let mut f = output;
    f.seek(std::io::SeekFrom::Start(pos))?;
    Ok(())
}

/// Like [`abri_seal_stream`], reading from the file descriptor `in_fd` and writing to `out_fd`
/// (POSIX only). The descriptors stay open and owned by the caller.
#[cfg(unix)]
#[no_mangle]
pub unsafe extern "C" fn abri_seal_fd(
    engine: *const abri_engine,
    peers: *const abri_slice,
    peer_count: usize,
    intent: *const c_char,
    aad: *const u8,
    aad_len: usize,
    in_fd: c_int,
    out_fd: c_int,
    plaintext_len: *mut u64,
    written: *mut u64,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        let engine = unsafe { handle(engine, "engine") }?;
        let intent = unsafe { text(intent, "intent") }?;
        let aad = unsafe { bytes(aad, aad_len, true, "aad") }?;
        let peers = unsafe { load_peers(peers, peer_count) }?;
        let input = unsafe { borrow_fd(in_fd, "in_fd") }?;
        let output = unsafe { borrow_fd(out_fd, "out_fd") }?;
        let s = seal_stream_inner(
            engine,
            &peers,
            intent,
            aad,
            std::io::BufReader::with_capacity(1 << 20, &*input),
            std::io::BufWriter::with_capacity(1 << 20, &*output),
        )?;
        write_counts(plaintext_len, written, s.plaintext_len, s.written);
        Ok(())
    })
}

/// Like [`abri_open_stream`], reading from `in_fd` and writing the plaintext to `out_fd` (POSIX
/// only). Nothing is written to `out_fd` before the whole envelope has been verified: an input
/// that is a regular file is read twice from its current offset (verify, then decrypt again and
/// write only the frames verified), any other input is buffered within the engine's envelope
/// limit and refused with `ABRI_ERR_BUFFER` beyond it. When `out_fd` is a regular file and the
/// call fails after writing started (an output error), the file is truncated back to its length
/// at the call (never below it, so an `O_APPEND` target keeps its earlier content) and its offset
/// is restored; if that rollback fails the call returns `ABRI_ERR_ROLLBACK` and the file must be
/// discarded. Bytes overwritten in place (an offset below the file length) cannot be restored,
/// and bytes appended by another writer during the call are removed with the partial output.
/// The descriptors stay open and owned by the caller.
#[cfg(unix)]
#[no_mangle]
pub unsafe extern "C" fn abri_open_fd(
    engine: *const abri_engine,
    identity: *const abri_identity,
    aad: *const u8,
    aad_len: usize,
    intents: *const c_char,
    flags: c_int,
    in_fd: c_int,
    out_fd: c_int,
    opened: *mut abri_opened,
    plaintext_len: *mut u64,
) -> c_int {
    guard(|| {
        use std::io::Seek;
        // SAFETY: see abri.h for every pointer below.
        let ctx = unsafe { out_opened(opened) }?;
        let engine = unsafe { handle(engine, "engine") }?;
        let id = unsafe { handle(identity, "identity") }?;
        let aad = unsafe { bytes(aad, aad_len, true, "aad") }?;
        let intents = unsafe { text(intents, "intents") }?;
        let input = unsafe { borrow_fd(in_fd, "in_fd") }?;
        let output = unsafe { borrow_fd(out_fd, "out_fd") }?;
        let expect = open_expectation(engine, intents, flags)?;
        let seekable =
            input.metadata().is_ok_and(|m| m.is_file()) && (&*input).stream_position().is_ok();
        // (offset, length) of a regular-file output at entry. The length, not the offset, is the
        // rollback floor: on an O_APPEND descriptor the offset is usually 0 while every write
        // lands at the end, and on any descriptor the bytes past the offset predate the call.
        let out_start = output
            .metadata()
            .ok()
            .filter(|m| m.is_file())
            .and_then(|m| (&*output).stream_position().ok().map(|p| (p, m.len())));
        let result = if seekable {
            engine
                .0
                .open_stream_with(
                    &id.0,
                    std::io::BufReader::with_capacity(1 << 20, &*input),
                    &*output,
                    aad,
                    &expect,
                )
                .map_err(map_error)
                .map(|o| {
                    *ctx = abri_opened::from_opened(&o.opened);
                    write_counts(plaintext_len, ptr::null_mut(), o.plaintext_len, 0);
                })
        } else {
            open_buffered(
                engine,
                id,
                aad,
                intents,
                flags,
                std::io::BufReader::with_capacity(1 << 20, &*input),
                &*output,
                ctx,
                plaintext_len,
            )
        };
        let e = match result {
            Ok(()) => return Ok(()),
            Err(e) => e,
        };
        *ctx = abri_opened::zero();
        if let Some((pos, len)) = out_start {
            if let Err(undo) = rollback_output(&output, pos, len) {
                return Err(fail(
                    ABRI_ERR_ROLLBACK,
                    format!("{}; output rollback failed: {undo}", e.msg),
                ));
            }
        }
        Err(e)
    })
}

/// Prepares an output context: checks for null and zeroes it.
unsafe fn out_opened<'a>(p: *mut abri_opened) -> Result<&'a mut abri_opened, Fail> {
    // SAFETY: `as_mut` checks for null; the caller passes a valid, writable `abri_opened`.
    let o = unsafe { p.as_mut() }.ok_or_else(|| fail(ABRI_ERR_NULL, "opened: null pointer"))?;
    *o = abri_opened::zero();
    Ok(o)
}

/// Re-wraps the data key of an envelope for the next hop; the payload is not decrypted. The
/// envelope must match `intents` and `flags` as in [`abri_open`].
#[no_mangle]
pub unsafe extern "C" fn abri_rewrap(
    engine: *const abri_engine,
    identity: *const abri_identity,
    envelope: *const u8,
    envelope_len: usize,
    intents: *const c_char,
    flags: c_int,
    peers: *const abri_slice,
    peer_count: usize,
    out: *mut abri_buffer,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        let out = unsafe { out_buffer(out) }?;
        let engine = unsafe { handle(engine, "engine") }?;
        let id = unsafe { handle(identity, "identity") }?;
        let env = unsafe { bytes(envelope, envelope_len, false, "envelope") }?;
        check_envelope_len(engine, env.len())?;
        let intents = unsafe { text(intents, "intents") }?;
        let expect = expectation(intents, flags)?;
        let next = unsafe { load_peers(peers, peer_count) }?;
        let hop = engine
            .0
            .rewrap(&id.0, env, &expect, &next)
            .map_err(map_error)?;
        fill(out, &hop);
        Ok(())
    })
}

/// Seals like [`abri_seal`] and adds the sender identity's operational content signature.
#[no_mangle]
pub unsafe extern "C" fn abri_seal_signed(
    engine: *const abri_engine,
    sender: *const abri_identity,
    peers: *const abri_slice,
    peer_count: usize,
    intent: *const c_char,
    plaintext: *const u8,
    plaintext_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut abri_buffer,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        let out = unsafe { out_buffer(out) }?;
        let engine = unsafe { handle(engine, "engine") }?;
        let sender = unsafe { handle(sender, "sender") }?;
        let intent = unsafe { text(intent, "intent") }?;
        let data = unsafe { bytes(plaintext, plaintext_len, true, "plaintext") }?;
        let aad = unsafe { bytes(aad, aad_len, true, "aad") }?;
        let peers = unsafe { load_peers(peers, peer_count) }?;
        let env = engine
            .0
            .seal_signed_with(intent, &sender.0, &peers, data, aad)
            .map_err(map_error)?;
        fill(out, &env);
        Ok(())
    })
}

/// Seals like [`abri_seal`] and adds an authority-composite content signature made with the
/// authority key `key` (from [`abri_authority_generate`]).
#[no_mangle]
pub unsafe extern "C" fn abri_seal_authority_signed(
    engine: *const abri_engine,
    key: *const u8,
    key_len: usize,
    peers: *const abri_slice,
    peer_count: usize,
    intent: *const c_char,
    plaintext: *const u8,
    plaintext_len: usize,
    aad: *const u8,
    aad_len: usize,
    out: *mut abri_buffer,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        let out = unsafe { out_buffer(out) }?;
        let engine = unsafe { handle(engine, "engine") }?;
        let key = load_authority_key(unsafe { bytes(key, key_len, false, "authority key") }?)?;
        let intent = unsafe { text(intent, "intent") }?;
        let data = unsafe { bytes(plaintext, plaintext_len, true, "plaintext") }?;
        let aad = unsafe { bytes(aad, aad_len, true, "aad") }?;
        let peers = unsafe { load_peers(peers, peer_count) }?;
        let env = engine
            .0
            .seal_authority_signed_with(intent, &key, &peers, data, aad)
            .map_err(map_error)?;
        fill(out, &env);
        Ok(())
    })
}

/// Opens like [`abri_open`] and requires a content signature by one of `signers` (peer bundles
/// or authority public keys). The fingerprint of the signer that verified goes to `out_signer`
/// (64 bytes).
#[no_mangle]
pub unsafe extern "C" fn abri_open_signed(
    engine: *const abri_engine,
    identity: *const abri_identity,
    envelope: *const u8,
    envelope_len: usize,
    aad: *const u8,
    aad_len: usize,
    intents: *const c_char,
    flags: c_int,
    signers: *const abri_slice,
    signer_count: usize,
    out: *mut abri_buffer,
    out_signer: *mut abri_buffer,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        let out = unsafe { out_buffer(out) }?;
        let out_signer = unsafe { out_buffer(out_signer) }?;
        let engine = unsafe { handle(engine, "engine") }?;
        let id = unsafe { handle(identity, "identity") }?;
        let env = unsafe { bytes(envelope, envelope_len, false, "envelope") }?;
        check_envelope_len(engine, env.len())?;
        let aad = unsafe { bytes(aad, aad_len, true, "aad") }?;
        let intents = unsafe { text(intents, "intents") }?;
        let signers = unsafe { load_signers(signers, signer_count) }?;
        let (opened, signer) = open_signed_inner(engine, id, env, aad, intents, flags, &signers)?;
        fill(out, &opened.plaintext);
        fill(out_signer, &signer);
        Ok(())
    })
}

/// Opens like [`abri_open_signed`] and fills `opened` as [`abri_open_ex`] does; the signer
/// fingerprint is `opened->signer`.
#[no_mangle]
pub unsafe extern "C" fn abri_open_signed_ex(
    engine: *const abri_engine,
    identity: *const abri_identity,
    envelope: *const u8,
    envelope_len: usize,
    aad: *const u8,
    aad_len: usize,
    intents: *const c_char,
    flags: c_int,
    signers: *const abri_slice,
    signer_count: usize,
    out: *mut abri_buffer,
    opened: *mut abri_opened,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        let ctx = unsafe { out_opened(opened) }?;
        let out = unsafe { out_buffer(out) }?;
        let engine = unsafe { handle(engine, "engine") }?;
        let id = unsafe { handle(identity, "identity") }?;
        let env = unsafe { bytes(envelope, envelope_len, false, "envelope") }?;
        check_envelope_len(engine, env.len())?;
        let aad = unsafe { bytes(aad, aad_len, true, "aad") }?;
        let intents = unsafe { text(intents, "intents") }?;
        let signers = unsafe { load_signers(signers, signer_count) }?;
        let (o, _) = open_signed_inner(engine, id, env, aad, intents, flags, &signers)?;
        fill(out, &o.plaintext);
        *ctx = abri_opened::from_opened(&o);
        Ok(())
    })
}

/// Opens with a required signer among `signers` and returns the opened envelope with the
/// fingerprint of the signer that verified.
fn open_signed_inner(
    engine: &abri_engine,
    id: &abri_identity,
    env: &[u8],
    aad: &[u8],
    intents: &str,
    flags: c_int,
    signers: &[SignerArg],
) -> Result<(Opened, [u8; 64]), Fail> {
    {
        let mut expect = open_expectation(engine, intents, flags)?;
        let bundles: Vec<PeerBundle> = signers
            .iter()
            .filter_map(|s| match s {
                SignerArg::Operational(b) => Some((**b).clone()),
                SignerArg::Authority(_) => None,
            })
            .collect();
        let keys: Vec<AuthorityPublic> = signers
            .iter()
            .filter_map(|s| match s {
                SignerArg::Authority(k) => Some(k.clone()),
                SignerArg::Operational(_) => None,
            })
            .collect();
        if !bundles.is_empty() {
            expect = expect.signed_by(&bundles);
        }
        if !keys.is_empty() {
            expect = expect.signed_by_authority(&keys);
        }
        let opened = engine
            .0
            .open_with(&id.0, env, aad, &expect)
            .map_err(map_error)?;
        let signer = opened
            .signer
            .ok_or_else(|| fail(ABRI_ERR_CRYPTO, abri::Error::OpenFailed.to_string()))?;
        Ok((opened, signer))
    }
}

/// Generates an authority-composite key (ML-DSA, SLH-DSA and ECDSA P-384) for `profile`. The
/// result (tag `ABRIAUK1`) is secret material.
#[no_mangle]
pub unsafe extern "C" fn abri_authority_generate(profile: c_int, out: *mut abri_buffer) -> c_int {
    guard(|| {
        // SAFETY: the caller passes a writable buffer.
        let out = unsafe { out_buffer(out) }?;
        let key = AuthorityKey::generate_for(profile_arg(profile)?).map_err(map_error)?;
        let secret = key.to_secret_bytes();
        let mut e = SecretEncoder::with_capacity(8 + secret.len());
        for b in AUTHORITY_KEY_TAG.iter().chain(secret.iter()) {
            e.put_u8(*b);
        }
        fill(out, &e.finish());
        Ok(())
    })
}

/// Returns the public key (tag `ABRIAUP1`) of an authority key.
#[no_mangle]
pub unsafe extern "C" fn abri_authority_public(
    key: *const u8,
    key_len: usize,
    out: *mut abri_buffer,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        let out = unsafe { out_buffer(out) }?;
        let key = load_authority_key(unsafe { bytes(key, key_len, false, "authority key") }?)?;
        let mut v = AUTHORITY_PUBLIC_TAG.to_vec();
        v.extend_from_slice(&key.public().to_bytes());
        fill(out, &v);
        Ok(())
    })
}

/// Wraps an envelope in an endorsement signed by an identity (operational composite), on the
/// ML-DSA engine that the engine's policy selects.
#[no_mangle]
pub unsafe extern "C" fn abri_endorse(
    engine: *const abri_engine,
    identity: *const abri_identity,
    envelope: *const u8,
    envelope_len: usize,
    out: *mut abri_buffer,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        let out = unsafe { out_buffer(out) }?;
        let engine = unsafe { handle(engine, "engine") }?;
        let id = unsafe { handle(identity, "identity") }?;
        let env = unsafe { bytes(envelope, envelope_len, false, "envelope") }?;
        fill(out, &engine.0.endorse(&id.0, env).map_err(map_error)?);
        Ok(())
    })
}

/// Wraps an envelope in an endorsement signed by an authority key, on the ML-DSA engine that
/// the engine's policy selects.
#[no_mangle]
pub unsafe extern "C" fn abri_endorse_authority(
    engine: *const abri_engine,
    key: *const u8,
    key_len: usize,
    envelope: *const u8,
    envelope_len: usize,
    out: *mut abri_buffer,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        let out = unsafe { out_buffer(out) }?;
        let engine = unsafe { handle(engine, "engine") }?;
        let key = load_authority_key(unsafe { bytes(key, key_len, false, "authority key") }?)?;
        let env = unsafe { bytes(envelope, envelope_len, false, "envelope") }?;
        fill(
            out,
            &engine.0.endorse_authority(&key, env).map_err(map_error)?,
        );
        Ok(())
    })
}

/// Verifies an endorsement under the engine's policy against the signer (a peer bundle or an
/// authority public key) and returns the inner envelope.
#[no_mangle]
pub unsafe extern "C" fn abri_verify_endorsed(
    engine: *const abri_engine,
    signer: *const u8,
    signer_len: usize,
    endorsed: *const u8,
    endorsed_len: usize,
    out: *mut abri_buffer,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h.
        let out = unsafe { out_buffer(out) }?;
        let engine = unsafe { handle(engine, "engine") }?;
        let signer = load_signer(unsafe { bytes(signer, signer_len, false, "signer") }?)?;
        let endorsed = unsafe { bytes(endorsed, endorsed_len, false, "endorsement") }?;
        let inner = match &signer {
            SignerArg::Operational(b) => engine.0.verify_endorsed(b, endorsed),
            SignerArg::Authority(k) => engine.0.verify_endorsed_authority(k, endorsed),
        }
        .map_err(map_error)?;
        fill(out, inner);
        Ok(())
    })
}

fn params_of(kind: c_int) -> Result<PasswordParams, Fail> {
    match kind {
        ABRI_PASSWORD_DEFAULT => Ok(PasswordParams::default()),
        ABRI_PASSWORD_LIGHT => Ok(PasswordParams::light()),
        _ => Err(fail(ABRI_ERR_ARGUMENT, "unknown password parameter set")),
    }
}

/// Creates a password store. `protector` is an attached bundle of a Maximum identity (see
/// [`abri_peer_attach_secret`]); `sealed_pepper` receives the sealed pepper to persist.
#[no_mangle]
pub unsafe extern "C" fn abri_password_store_create(
    engine: *const abri_engine,
    protector: *const u8,
    protector_len: usize,
    params: c_int,
    out_store: *mut *mut abri_password_store,
    sealed_pepper: *mut abri_buffer,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        unsafe { reset_handle(out_store) }?;
        let sealed_out = unsafe { out_buffer(sealed_pepper) }?;
        let engine = unsafe { handle(engine, "engine") }?;
        let raw = unsafe { bytes(protector, protector_len, false, "protector") }?;
        let bundle = load_peer(raw)?;
        let (store, sealed) =
            PasswordStore::create(&engine.0, &bundle, params_of(params)?).map_err(map_error)?;
        fill(sealed_out, &sealed);
        new_handle(out_store, abri_password_store(store))
    })
}

/// Loads a password store from one sealed pepper with the protecting identity (secret installed).
#[no_mangle]
pub unsafe extern "C" fn abri_password_store_load(
    engine: *const abri_engine,
    identity: *const abri_identity,
    sealed_pepper: *const u8,
    sealed_len: usize,
    params: c_int,
    out_store: *mut *mut abri_password_store,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        unsafe { reset_handle(out_store) }?;
        let engine = unsafe { handle(engine, "engine") }?;
        let id = unsafe { handle(identity, "identity") }?;
        let sealed = unsafe { bytes(sealed_pepper, sealed_len, false, "sealed pepper") }?;
        let store = PasswordStore::load(&engine.0, &id.0, &[sealed], params_of(params)?)
            .map_err(map_error)?;
        new_handle(out_store, abri_password_store(store))
    })
}

/// Frees a password store. Passing null is allowed and does nothing.
#[no_mangle]
pub unsafe extern "C" fn abri_password_store_free(store: *mut abri_password_store) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !store.is_null() {
            // SAFETY: the pointer came from a store constructor and is freed once; the pepper
            // zeroizes on drop.
            drop(unsafe { Box::from_raw(store) });
        }
    }));
}

/// Hashes a password. The result is the encoded hash text (ASCII, no terminating NUL).
#[no_mangle]
pub unsafe extern "C" fn abri_password_hash(
    store: *const abri_password_store,
    password: *const u8,
    password_len: usize,
    out: *mut abri_buffer,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        let out = unsafe { out_buffer(out) }?;
        let store = unsafe { handle(store, "password store") }?;
        let pw = unsafe { bytes(password, password_len, false, "password") }?;
        let hash = store.0.hash(pw).map_err(map_error)?;
        fill(out, hash.as_bytes());
        Ok(())
    })
}

/// Checks a password against an encoded hash. A wrong password is not an error: `*matches` is 0.
#[no_mangle]
pub unsafe extern "C" fn abri_password_verify(
    store: *const abri_password_store,
    password: *const u8,
    password_len: usize,
    hash: *const u8,
    hash_len: usize,
    matches: *mut c_int,
    needs_rehash: *mut c_int,
) -> c_int {
    guard(|| {
        // SAFETY: see abri.h for every pointer below.
        let matches = unsafe { matches.as_mut() }
            .ok_or_else(|| fail(ABRI_ERR_NULL, "matches: null pointer"))?;
        *matches = 0;
        // SAFETY: `needs_rehash` may be null; otherwise it is a writable int.
        if let Some(r) = unsafe { needs_rehash.as_mut() } {
            *r = 0;
        }
        let store = unsafe { handle(store, "password store") }?;
        let pw = unsafe { bytes(password, password_len, false, "password") }?;
        let h = unsafe { bytes(hash, hash_len, false, "hash") }?;
        let h = std::str::from_utf8(h).map_err(|_| fail(ABRI_ERR_FORMAT, "hash is not text"))?;
        let verdict = store.0.verify(pw, h).map_err(map_error)?;
        *matches = c_int::from(verdict.matches);
        // SAFETY: as above.
        if let Some(r) = unsafe { needs_rehash.as_mut() } {
            *r = c_int::from(verdict.needs_rehash);
        }
        Ok(())
    })
}

/// Zeroizes and releases a buffer returned by this library, and resets it to empty. Passing null
/// or an empty buffer is allowed. Freeing a buffer twice is safe because the first call resets it.
#[no_mangle]
pub unsafe extern "C" fn abri_buffer_free(buffer: *mut abri_buffer) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `as_mut` checks for null; the caller passes a buffer that this library filled
        // (or that is empty) and that has not been modified since.
        let Some(b) = (unsafe { buffer.as_mut() }) else {
            return;
        };
        if !b.ptr.is_null() {
            // SAFETY: `ptr` and `len` describe the exactly sized boxed slice that `fill` made.
            let slice = unsafe { std::slice::from_raw_parts_mut(b.ptr, b.len) };
            slice.zeroize();
            // SAFETY: the same allocation, released once because the buffer is reset below.
            drop(unsafe { Box::from_raw(slice as *mut [u8]) });
        }
        b.ptr = ptr::null_mut();
        b.len = 0;
    }));
}
