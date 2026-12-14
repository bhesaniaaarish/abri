// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Stream sessions: a window key pair, per-message keys from the sequence number and a 128-bit
//! salt, a replay window over sequence numbers, and window limits.
//!
//! Replay detection uses sequence numbers only: the salt diversifies the message key but plays
//! no part in replay detection. A receiver records a sequence number only after the message
//! authenticated, in a [`ReplayStore`] that several workers may share and that a deployment may
//! persist ([`ReplayState::export`] and [`ReplayState::import`]). Every window is limited by
//! message count, plaintext volume and age ([`WindowLimits`]); both sides enforce the limits,
//! so a long-lived session must rotate to a new window.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use abri_core::{digest2, dkdf_pair, labels, Decoder, Encoder, KeyPair, Zeroizing};

use crate::cascade::{
    decrypt_stream, encrypt_stream, CascadeKeys, DEFAULT_CHUNK_SIZE, MAX_CHUNK_SIZE,
};
use crate::error::{Error, Result};
use crate::labels as env_labels;
use crate::policy::{PolicyView, StreamContext};

/// Stream message format version.
pub const STREAM_VERSION: u8 = 1;
/// Width of the replay window in messages.
pub const REPLAY_WINDOW: u64 = 128;
/// Default message limit of one window: 2^20 messages.
pub const DEFAULT_MAX_MESSAGES: u64 = 1 << 20;
/// Default plaintext volume limit of one window: 2^34 bytes (16 GiB).
pub const DEFAULT_MAX_BYTES: u64 = 1 << 34;
/// Default age limit of one window: 24 hours.
pub const DEFAULT_MAX_AGE_SECS: u64 = 86_400;
/// Default largest distance by which one message may move the replay window forward:
/// 2^16 sequence numbers. A captured message cannot jump the window further than that.
pub const MAX_SEQ_AHEAD: u64 = 1 << 16;

/// Derives the window key pair of `window_id` from the relationship secret.
pub fn window_key(secret: &KeyPair, window_id: u64) -> KeyPair {
    dkdf_pair(secret, &window_id.to_be_bytes(), labels::WINDOW)
}

/// Limits after which a window must be replaced by a new one. Both the sender and the receiver
/// enforce them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowLimits {
    /// Largest number of messages; sequence numbers run from 0 to `max_messages - 1`.
    pub max_messages: u64,
    /// Largest total plaintext volume in bytes.
    pub max_bytes: u64,
    /// Largest age in seconds, counted from the start of the window.
    pub max_age_secs: u64,
    /// Largest distance between a new sequence number and the highest one recorded (or, before
    /// the first message, between the sequence number and zero): a message further ahead is
    /// refused before it is recorded, so one message cannot move the replay window forward by
    /// more than this. At least 1; 0 is treated as 1.
    pub max_seq_ahead: u64,
}

impl Default for WindowLimits {
    fn default() -> Self {
        Self {
            max_messages: DEFAULT_MAX_MESSAGES,
            max_bytes: DEFAULT_MAX_BYTES,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            max_seq_ahead: MAX_SEQ_AHEAD,
        }
    }
}

impl WindowLimits {
    /// Returns an error when a window that started at `started_at` is too old at `now`.
    fn check_age(&self, started_at: u64, now: u64) -> Result<()> {
        if now > started_at.saturating_add(self.max_age_secs) {
            return Err(Error::WindowExpired);
        }
        Ok(())
    }
}

/// Sliding replay window over sequence numbers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplayWindow {
    highest: Option<u64>,
    mask: u128,
}

/// Length of [`ReplayWindow::export`].
pub const REPLAY_WINDOW_LEN: usize = 1 + 8 + 16;

impl ReplayWindow {
    /// Creates an empty window.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the highest sequence number recorded, if any.
    pub fn highest(&self) -> Option<u64> {
        self.highest
    }

    /// Returns `Ok` when `seq` is at most `max_ahead` sequence numbers ahead of the highest one
    /// recorded (before the first message: `seq < max_ahead`), without recording it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SeqTooFar`] when `seq` is further ahead.
    pub fn check_ahead(&self, seq: u64, max_ahead: u64) -> Result<()> {
        let max_ahead = max_ahead.max(1);
        let ok = match self.highest {
            None => seq < max_ahead,
            Some(h) => seq <= h || seq - h <= max_ahead,
        };
        if ok {
            Ok(())
        } else {
            Err(Error::SeqTooFar)
        }
    }

    /// Returns `Ok` when `seq` is new and inside the window, without recording it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Replay`] for a repeated or too old sequence number.
    pub fn check(&self, seq: u64) -> Result<()> {
        match self.highest {
            None => Ok(()),
            Some(h) if seq > h => Ok(()),
            Some(h) => {
                let d = h - seq;
                if d >= REPLAY_WINDOW || (self.mask >> d) & 1 == 1 {
                    Err(Error::Replay)
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Records `seq` as seen. Call it only after the message authenticated.
    pub fn commit(&mut self, seq: u64) {
        match self.highest {
            None => {
                self.highest = Some(seq);
                self.mask = 1;
            }
            Some(h) if seq > h => {
                let s = seq - h;
                self.mask = if s >= REPLAY_WINDOW {
                    0
                } else {
                    self.mask << s
                };
                self.mask |= 1;
                self.highest = Some(seq);
            }
            Some(h) => {
                let d = h - seq;
                if d < REPLAY_WINDOW {
                    self.mask |= 1u128 << d;
                }
            }
        }
    }

    /// Encodes the window: `u8 present || u64 highest || 16-byte mask`, big endian.
    pub fn export(&self) -> [u8; REPLAY_WINDOW_LEN] {
        let mut out = [0u8; REPLAY_WINDOW_LEN];
        if let Some(h) = self.highest {
            out[0] = 1;
            out[1..9].copy_from_slice(&h.to_be_bytes());
            out[9..].copy_from_slice(&self.mask.to_be_bytes());
        }
        out
    }

    /// Decodes the output of [`ReplayWindow::export`], strictly.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] for a malformed encoding.
    pub fn import(bytes: &[u8]) -> Result<Self> {
        let b: &[u8; REPLAY_WINDOW_LEN] = bytes
            .try_into()
            .map_err(|_| Error::Format("replay window length"))?;
        let highest = u64::from_be_bytes(b[1..9].try_into().expect("eight bytes"));
        let mask = u128::from_be_bytes(b[9..].try_into().expect("sixteen bytes"));
        match b[0] {
            0 if highest == 0 && mask == 0 => Ok(Self::default()),
            1 if mask & 1 == 1 => Ok(Self {
                highest: Some(highest),
                mask,
            }),
            _ => Err(Error::Format("replay window encoding")),
        }
    }
}

/// The replay state of one receiving window: the replay window and the counters that the
/// window limits apply to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplayState {
    /// Sequence numbers seen.
    pub window: ReplayWindow,
    /// Messages accepted.
    pub messages: u64,
    /// Plaintext bytes accepted.
    pub bytes: u64,
}

/// Length of [`ReplayState::export`].
pub const REPLAY_STATE_LEN: usize = REPLAY_WINDOW_LEN + 8 + 8;

impl ReplayState {
    /// Encodes the state: the replay window, then the message and byte counters (big endian).
    pub fn export(&self) -> [u8; REPLAY_STATE_LEN] {
        let mut out = [0u8; REPLAY_STATE_LEN];
        out[..REPLAY_WINDOW_LEN].copy_from_slice(&self.window.export());
        out[REPLAY_WINDOW_LEN..REPLAY_WINDOW_LEN + 8].copy_from_slice(&self.messages.to_be_bytes());
        out[REPLAY_WINDOW_LEN + 8..].copy_from_slice(&self.bytes.to_be_bytes());
        out
    }

    /// Decodes the output of [`ReplayState::export`], strictly.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] for a malformed encoding.
    pub fn import(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != REPLAY_STATE_LEN {
            return Err(Error::Format("replay state length"));
        }
        Ok(Self {
            window: ReplayWindow::import(&bytes[..REPLAY_WINDOW_LEN])?,
            messages: u64::from_be_bytes(
                bytes[REPLAY_WINDOW_LEN..REPLAY_WINDOW_LEN + 8]
                    .try_into()
                    .expect("eight bytes"),
            ),
            bytes: u64::from_be_bytes(
                bytes[REPLAY_WINDOW_LEN + 8..]
                    .try_into()
                    .expect("eight bytes"),
            ),
        })
    }

    /// Records an authenticated message of `len` plaintext bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Replay`] for a repeated or stale sequence number,
    /// [`Error::SeqTooFar`] for one more than `limits.max_seq_ahead` ahead of the window and
    /// [`Error::WindowExhausted`] when the message would pass a limit; the state is unchanged
    /// on error.
    pub fn record(&mut self, seq: u64, len: u64, limits: &WindowLimits) -> Result<()> {
        self.window.check(seq)?;
        self.window.check_ahead(seq, limits.max_seq_ahead)?;
        if seq >= limits.max_messages || self.messages >= limits.max_messages {
            return Err(Error::WindowExhausted("messages"));
        }
        let bytes = self
            .bytes
            .checked_add(len)
            .filter(|b| *b <= limits.max_bytes)
            .ok_or(Error::WindowExhausted("bytes"))?;
        self.window.commit(seq);
        self.messages += 1;
        self.bytes = bytes;
        Ok(())
    }
}

/// Names one receiving window in a [`ReplayStore`]: the session (for example the record
/// identifier of the handshake that created it) and the directional window identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
///
/// The session identifier separates replay state only; it is not an input to the window keys.
/// Two windows that share a window secret and a window identifier accept each other's
/// messages, so every window needs a fresh secret (as `StreamSession` gives each handshake a
/// fresh random seed). Callers of the low-level API must keep that rule.
pub struct WindowRef {
    /// Session identifier, unique per handshake.
    pub session: [u8; 16],
    /// Window identifier carried in every message of the window.
    pub window_id: u64,
}

/// Shared and possibly persistent replay state, so that several workers that receive the same
/// window reject each other's replays, and a restarted receiver keeps rejecting old messages.
///
/// `commit` must be atomic: two workers that commit the same sequence number concurrently must
/// not both succeed. A receiver calls `check` before decryption (an early rejection) and
/// `commit` only after the message authenticated.
pub trait ReplayStore: Send + Sync {
    /// Returns `Ok` when `seq` may be new for `window`, without recording it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Replay`] for a known or stale sequence number, or [`Error::Store`].
    fn check(&self, window: &WindowRef, seq: u64) -> Result<()>;

    /// Returns `Ok` when `seq` is at most `limits.max_seq_ahead` ahead of what `window` has
    /// recorded, so a receiver refuses a far-ahead message before it derives keys and decrypts.
    /// `commit` still enforces the bound atomically; this is the early rejection. The default
    /// accepts everything, for stores written before this check existed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SeqTooFar`] or [`Error::Store`].
    fn check_ahead(&self, window: &WindowRef, seq: u64, limits: &WindowLimits) -> Result<()> {
        let _ = (window, seq, limits);
        Ok(())
    }

    /// Atomically records an authenticated message of `len` plaintext bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Replay`], [`Error::WindowExhausted`] or [`Error::Store`]; nothing is
    /// recorded on error.
    fn commit(&self, window: &WindowRef, seq: u64, len: u64, limits: &WindowLimits) -> Result<()>;
}

/// An in-memory [`ReplayStore`], shareable between workers of one process through an `Arc`, with
/// export and import for persistence.
#[derive(Debug, Default)]
pub struct MemoryReplayStore {
    states: Mutex<BTreeMap<WindowRef, ReplayState>>,
}

impl MemoryReplayStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<WindowRef, ReplayState>> {
        self.states.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Returns the state of `window`, if any message was recorded.
    pub fn get(&self, window: &WindowRef) -> Option<ReplayState> {
        self.lock().get(window).copied()
    }

    /// Replaces the state of `window`, for example after loading it from persistent storage.
    pub fn put(&self, window: WindowRef, state: ReplayState) {
        self.lock().insert(window, state);
    }

    /// Forgets `window`, for example after it expired.
    pub fn remove(&self, window: &WindowRef) {
        self.lock().remove(window);
    }

    /// Returns the number of windows held.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Returns true when no window is held.
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// Encodes every window state: `u32 n || (session:16 || u64 window_id || state)*`.
    pub fn export(&self) -> Vec<u8> {
        let states = self.lock();
        let mut e = Encoder::with_capacity(4 + states.len() * (16 + 8 + REPLAY_STATE_LEN));
        e.put_u32(states.len() as u32);
        for (k, v) in states.iter() {
            for b in k.session {
                e.put_u8(b);
            }
            e.put_u64(k.window_id);
            for b in v.export() {
                e.put_u8(b);
            }
        }
        e.finish()
    }

    /// Decodes the output of [`MemoryReplayStore::export`], strictly.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] for a malformed encoding or a repeated window.
    pub fn import(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        let n = d.get_u32()? as usize;
        if n.saturating_mul(16 + 8 + REPLAY_STATE_LEN) != d.remaining() {
            return Err(Error::Format("replay store length"));
        }
        let mut states = BTreeMap::new();
        for _ in 0..n {
            let mut session = [0u8; 16];
            for b in &mut session {
                *b = d.get_u8()?;
            }
            let window_id = d.get_u64()?;
            let mut raw = [0u8; REPLAY_STATE_LEN];
            for b in &mut raw {
                *b = d.get_u8()?;
            }
            let key = WindowRef { session, window_id };
            if states.insert(key, ReplayState::import(&raw)?).is_some() {
                return Err(Error::Format("replay store repeats a window"));
            }
        }
        d.end()?;
        Ok(Self {
            states: Mutex::new(states),
        })
    }
}

impl ReplayStore for MemoryReplayStore {
    fn check(&self, window: &WindowRef, seq: u64) -> Result<()> {
        match self.lock().get(window) {
            Some(s) => s.window.check(seq),
            None => Ok(()),
        }
    }

    fn check_ahead(&self, window: &WindowRef, seq: u64, limits: &WindowLimits) -> Result<()> {
        let window = self
            .lock()
            .get(window)
            .map(|s| s.window)
            .unwrap_or_default();
        window.check_ahead(seq, limits.max_seq_ahead)
    }

    fn commit(&self, window: &WindowRef, seq: u64, len: u64, limits: &WindowLimits) -> Result<()> {
        let mut states = self.lock();
        let mut state = states.get(window).copied().unwrap_or_default();
        state.record(seq, len, limits)?;
        states.insert(*window, state);
        Ok(())
    }
}

fn header_bytes(window_id: u64, seq: u64, salt: &[u8; 16], chunk_size: u32) -> Vec<u8> {
    let mut e = Encoder::with_capacity(1 + 8 + 8 + 4 + 16 + 4);
    e.put_u8(STREAM_VERSION)
        .put_u64(window_id)
        .put_u64(seq)
        .put_bytes(salt)
        .put_u32(chunk_size);
    e.finish()
}

fn message_keys(window: &KeyPair, seq: u64, salt: &[u8; 16], header: &[u8]) -> CascadeKeys {
    let mut e = Encoder::with_capacity(8 + 4 + 16);
    e.put_u64(seq).put_bytes(salt);
    let msg_key = dkdf_pair(window, e.as_bytes(), labels::MSG);
    CascadeKeys::derive(&msg_key, &digest2(env_labels::STREAM_HEADER, &[header]))
}

fn message_aad(header: &[u8], aad: &[u8]) -> [u8; 64] {
    digest2(env_labels::STREAM_AAD, &[header, aad])
}

/// Sending side of a stream window.
pub struct StreamSender {
    window: KeyPair,
    window_id: u64,
    next_seq: u64,
    bytes: u64,
    started_at: u64,
    limits: WindowLimits,
}

impl StreamSender {
    /// Creates a sender for `window_id` under `window`, starting at sequence number 0, for a
    /// window that started at `started_at` (seconds) and is bounded by `limits`.
    pub fn new(window: KeyPair, window_id: u64, started_at: u64, limits: WindowLimits) -> Self {
        Self {
            window,
            window_id,
            next_seq: 0,
            bytes: 0,
            started_at,
            limits,
        }
    }

    /// Returns the next sequence number.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Returns the limits of the window.
    pub fn limits(&self) -> WindowLimits {
        self.limits
    }

    /// Seals one message at time `now` and consumes one sequence number.
    ///
    /// # Errors
    ///
    /// Returns an error when the policy refuses, the sequence space or a window limit is
    /// exhausted, the window has expired, or randomness is unavailable.
    pub fn seal(
        &mut self,
        plaintext: &[u8],
        aad: &[u8],
        now: u64,
        policy: &dyn PolicyView,
    ) -> Result<Vec<u8>> {
        let seq = self.next_seq;
        if seq == u64::MAX {
            return Err(Error::SequenceExhausted);
        }
        if seq >= self.limits.max_messages {
            return Err(Error::WindowExhausted("messages"));
        }
        let bytes = self
            .bytes
            .checked_add(plaintext.len() as u64)
            .filter(|b| *b <= self.limits.max_bytes)
            .ok_or(Error::WindowExhausted("bytes"))?;
        self.limits.check_age(self.started_at, now)?;
        policy
            .check_stream(&StreamContext {
                window_id: self.window_id,
                seq,
            })
            .map_err(|d| Error::Policy(d.reason))?;
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|_| Error::Random)?;
        let header = header_bytes(self.window_id, seq, &salt, DEFAULT_CHUNK_SIZE);
        let keys = message_keys(&self.window, seq, &salt, &header);
        let body = encrypt_stream(
            &keys,
            DEFAULT_CHUNK_SIZE,
            &message_aad(&header, aad),
            plaintext,
        )?;
        self.next_seq = seq + 1;
        self.bytes = bytes;
        let mut e = Encoder::with_capacity(4 + header.len() + 4 + body.len());
        e.put_bytes(&header).put_bytes(&body);
        Ok(e.finish())
    }
}

/// Receiving side of a stream window.
pub struct StreamReceiver {
    window: KeyPair,
    window_ref: WindowRef,
    started_at: u64,
    limits: WindowLimits,
    store: Arc<dyn ReplayStore>,
}

impl StreamReceiver {
    /// Creates a receiver for `window_ref` under `window`, for a window that started at
    /// `started_at` and is bounded by `limits`, recording sequence numbers in `store`. Workers
    /// that share `store` reject each other's replays.
    pub fn new(
        window: KeyPair,
        window_ref: WindowRef,
        started_at: u64,
        limits: WindowLimits,
        store: Arc<dyn ReplayStore>,
    ) -> Self {
        Self {
            window,
            window_ref,
            started_at,
            limits,
            store,
        }
    }

    /// Like [`StreamReceiver::new`], with a private in-memory replay store.
    pub fn local(
        window: KeyPair,
        window_ref: WindowRef,
        started_at: u64,
        limits: WindowLimits,
    ) -> Self {
        Self::new(
            window,
            window_ref,
            started_at,
            limits,
            Arc::new(MemoryReplayStore::new()),
        )
    }

    /// Returns the window this receiver accepts.
    pub fn window_ref(&self) -> WindowRef {
        self.window_ref
    }

    /// Opens one message at time `now`. The sequence number is recorded only after
    /// authentication, so a forged message cannot burn a sequence number.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Replay`] for a repeated or stale message, [`Error::Aead`] for a forged
    /// one, [`Error::WindowExhausted`] or [`Error::WindowExpired`] past a window limit, and a
    /// format, store or policy error otherwise.
    pub fn open(
        &mut self,
        message: &[u8],
        aad: &[u8],
        now: u64,
        policy: &dyn PolicyView,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut d = Decoder::new(message);
        let header = d.get_bytes()?;
        let body = d.get_bytes()?;
        d.end()?;
        let mut h = Decoder::new(header);
        if h.get_u8()? != STREAM_VERSION {
            return Err(Error::Format("unknown stream version"));
        }
        let window_id = h.get_u64()?;
        let seq = h.get_u64()?;
        let salt: [u8; 16] = h.get_array()?;
        let chunk_size = h.get_u32()?;
        h.end()?;
        if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
            return Err(Error::Format("chunk size out of range"));
        }
        if window_id != self.window_ref.window_id {
            return Err(Error::Format("message belongs to another window"));
        }
        if seq >= self.limits.max_messages {
            return Err(Error::WindowExhausted("messages"));
        }
        self.limits.check_age(self.started_at, now)?;
        policy
            .check_stream(&StreamContext { window_id, seq })
            .map_err(|x| Error::Policy(x.reason))?;
        self.store.check(&self.window_ref, seq)?;
        self.store
            .check_ahead(&self.window_ref, seq, &self.limits)?;
        let keys = message_keys(&self.window, seq, &salt, header);
        let pt = decrypt_stream(&keys, chunk_size, &message_aad(header, aad), body)?;
        self.store
            .commit(&self.window_ref, seq, pt.len() as u64, &self.limits)?;
        Ok(pt)
    }
}

#[cfg(test)]
impl StreamSender {
    pub(crate) fn set_next_seq_for_test(&mut self, seq: u64) {
        self.next_seq = seq;
    }
}

#[cfg(test)]
mod ahead_tests {
    use super::*;

    #[test]
    fn far_ahead_sequence_is_refused_before_commit() {
        let store = MemoryReplayStore::new();
        let w = WindowRef {
            session: [7; 16],
            window_id: 9,
        };
        let limits = WindowLimits::default();
        assert!(store.check_ahead(&w, 0, &limits).is_ok());
        assert_eq!(
            store.check_ahead(&w, limits.max_seq_ahead + 5, &limits),
            Err(Error::SeqTooFar)
        );
        store.commit(&w, 3, 1, &limits).unwrap();
        assert!(store
            .check_ahead(&w, 3 + limits.max_seq_ahead, &limits)
            .is_ok());
        assert_eq!(
            store.check_ahead(&w, 4 + limits.max_seq_ahead, &limits),
            Err(Error::SeqTooFar)
        );
    }
}
