// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Stream sessions for API traffic: one weave per window, then a small fixed cost per message.
//!
//! The initiator draws a fresh window seed and seals it to the peer in a record envelope (the
//! handshake: the weave, once per window). Both sides then derive one window key pair per
//! direction from the seed, and each message uses a per-message key derived from its sequence
//! number and a 128-bit random salt. A message costs `45 + 4 + 32 = 81` bytes of framing and
//! tags on top of the payload (of which 56 bytes are the sequence number, the salt and the two
//! tags).
//!
//! Replay protection:
//!
//! * A handshake is single use. The [`StreamAcceptor`] remembers every handshake it accepted
//!   (by record identifier, with its window identifier) until the window expires, and refuses a
//!   handshake sealed more than five minutes ago (configurable), so replaying a recorded
//!   handshake cannot reset the replay window of its session. Its memory is bounded (65,536
//!   handshakes by default; when full of unexpired handshakes it refuses new ones rather than
//!   forgetting accepted ones) and each sender is rate limited (64 handshakes per 60 seconds
//!   by default). Its state can be exported and restored across a restart.
//! * Messages are checked by sequence number (only; the salt plays no part) against a
//!   [`ReplayStore`]. Workers that receive the same window share one store (for example
//!   [`MemoryReplayStore`] behind an `Arc`, or a persistent implementation), so they reject each
//!   other's replays, and a restarted receiver restores the store before accepting messages.
//!   The window is 128 sequence numbers wide, so the messages that workers of one window handle
//!   concurrently must not drift more than 128 apart (a message older than that is refused).
//!   One message may move the window forward by at most `max_seq_ahead` sequence numbers
//!   (2^16 by default), so a captured message cannot jump the window arbitrarily far.
//! * Every window is limited by message count (default 2^20), plaintext volume (default 2^34
//!   bytes) and age (default 24 hours). Both sides enforce the limits; the sender's `seal`
//!   reports [`Error::Envelope`] with a window error when a new window must be initiated.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use abri_core::{Decoder, Encoder, KeyPair, SecretEncoder, Zeroizing};
use abri_envelope::{window_key, AllowAll, StreamReceiver, StreamSender};
pub use abri_envelope::{MemoryReplayStore, ReplayStore, WindowLimits, WindowRef};

use crate::engine::{inspect, Clock, Engine, Expect};
use crate::error::{Error, Result};
use crate::identity::{Identity, PeerBundle};

const HANDSHAKE_AAD: &[u8] = crate::labels::STREAM_HANDSHAKE.as_bytes();

/// Fixed bytes of a stream message beyond the payload: framing, header and two tags.
pub const MESSAGE_OVERHEAD: usize = 4 + 41 + 4 + 32;

/// Default largest age of a handshake that a [`StreamAcceptor`] accepts: 300 seconds.
pub const DEFAULT_HANDSHAKE_MAX_AGE_SECS: u64 = 300;

/// Largest window identifier: the directional identifiers `2 * window_id + dir` (dir 0 for the
/// initiator, 1 for the acceptor) are computed with checked arithmetic and must fit in 64 bits,
/// so the two directions can never collide.
pub const MAX_WINDOW_ID: u64 = (u64::MAX - 1) / 2;

/// Default largest number of handshakes a [`StreamAcceptor`] remembers at once: 65,536. When
/// it is full of handshakes still inside their window, new handshakes are refused; an accepted
/// handshake is never forgotten before its window expires.
pub const DEFAULT_ACCEPTOR_CAPACITY: usize = 65_536;

/// Default largest number of handshakes a [`StreamAcceptor`] accepts from one sender in one
/// rate period: 64.
pub const DEFAULT_HANDSHAKES_PER_SENDER: u32 = 64;

/// Default rate period of a [`StreamAcceptor`]: 60 seconds.
pub const DEFAULT_SENDER_RATE_PERIOD_SECS: u64 = 60;

/// Largest number of senders whose rate a [`StreamAcceptor`] tracks; the least recently seen
/// sender is evicted beyond it.
const MAX_RATE_ENTRIES: usize = 4_096;

/// Returns the directional window identifier `2 * window_id + dir`, with checked arithmetic.
fn directional_id(window_id: u64, dir: u64) -> Result<u64> {
    window_id
        .checked_mul(2)
        .and_then(|w| w.checked_add(dir))
        .filter(|_| dir <= 1)
        .ok_or(Error::InvalidArgument("window identifier out of range"))
}

/// Which side of the session a key belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The side that sealed the window seed.
    Initiator,
    /// The side that received the window seed.
    Acceptor,
}

impl Role {
    fn send_dir(self) -> u64 {
        match self {
            Role::Initiator => 0,
            Role::Acceptor => 1,
        }
    }

    fn recv_dir(self) -> u64 {
        1 - self.send_dir()
    }
}

/// Length of the handshake plaintext: `bytes(seed:64) || u64 window_id`.
const HANDSHAKE_LEN: usize = 4 + 64 + 8;
/// Length of [`WindowSecret::to_bytes`].
const WINDOW_SECRET_LEN: usize = HANDSHAKE_LEN + 4 + 16 + 8 + 8 + 8 + 8 + 8;

fn encode_handshake(seed: &KeyPair, window_id: u64) -> Zeroizing<Vec<u8>> {
    let mut e = SecretEncoder::with_capacity(HANDSHAKE_LEN);
    e.put_bytes(&seed.to_bytes()[..]).put_u64(window_id);
    e.finish()
}

fn decode_seed(d: &mut Decoder<'_>) -> Result<(KeyPair, u64)> {
    let raw = d.get_bytes()?;
    if raw.len() != 64 {
        return Err(Error::Format("window seed length"));
    }
    let mut arr = Zeroizing::new([0u8; 64]);
    arr.copy_from_slice(raw);
    let window_id = d.get_u64()?;
    if window_id > MAX_WINDOW_ID {
        return Err(Error::Format("window identifier out of range"));
    }
    Ok((KeyPair::from_bytes(*arr), window_id))
}

/// The secret of one window: a seed pair, the window identifier, the session (the record
/// identifier of its handshake), its start time and its limits. Hand it to stateless workers
/// over a protected channel ([`WindowSecret::to_bytes`]).
#[derive(Clone)]
pub struct WindowSecret {
    seed: KeyPair,
    window_id: u64,
    session: [u8; 16],
    started_at: u64,
    limits: WindowLimits,
}

impl core::fmt::Debug for WindowSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WindowSecret")
            .field("window_id", &self.window_id)
            .field("session", &crate::hex(&self.session))
            .field("started_at", &self.started_at)
            .finish_non_exhaustive()
    }
}

impl WindowSecret {
    /// Returns the window identifier.
    pub fn window_id(&self) -> u64 {
        self.window_id
    }

    /// Returns the session identifier: the record identifier of the handshake.
    pub fn session(&self) -> [u8; 16] {
        self.session
    }

    /// Returns the start time of the window: the seal time of the handshake.
    pub fn started_at(&self) -> u64 {
        self.started_at
    }

    /// Returns the window limits.
    pub fn limits(&self) -> WindowLimits {
        self.limits
    }

    /// Returns the secret with other window limits, for the senders and receivers built from it.
    pub fn with_limits(mut self, limits: WindowLimits) -> Self {
        self.limits = limits;
        self
    }

    fn id_for(&self, dir: u64) -> u64 {
        // Every constructor refuses a window identifier above MAX_WINDOW_ID, so the checked
        // computation cannot fail here.
        directional_id(self.window_id, dir).expect("window identifier checked at construction")
    }

    fn window_ref(&self, dir: u64) -> WindowRef {
        WindowRef {
            session: self.session,
            window_id: self.id_for(dir),
        }
    }

    /// Returns a sender for the direction that `role` sends in, on the system clock.
    pub fn sender(&self, role: Role) -> Sender {
        self.sender_on(role, Clock::System)
    }

    fn sender_on(&self, role: Role, clock: Clock) -> Sender {
        let id = self.id_for(role.send_dir());
        Sender {
            inner: StreamSender::new(window_key(&self.seed, id), id, self.started_at, self.limits),
            clock,
        }
    }

    /// Returns a receiver for the direction that `role` receives in, with a private replay
    /// store, on the system clock.
    pub fn receiver(&self, role: Role) -> Receiver {
        self.receiver_with_store(role, Arc::new(MemoryReplayStore::new()))
    }

    /// Returns a receiver that records sequence numbers in `store`. Workers that receive the
    /// same window must share one store, so that they reject each other's replays.
    pub fn receiver_with_store(&self, role: Role, store: Arc<dyn ReplayStore>) -> Receiver {
        self.receiver_on(role, store, Clock::System)
    }

    fn receiver_on(&self, role: Role, store: Arc<dyn ReplayStore>, clock: Clock) -> Receiver {
        let dir = role.recv_dir();
        Receiver {
            inner: StreamReceiver::new(
                window_key(&self.seed, self.id_for(dir)),
                self.window_ref(dir),
                self.started_at,
                self.limits,
                store,
            ),
            clock,
        }
    }

    /// Encodes the window secret for a worker, in a zeroizing buffer:
    /// `bytes(seed) || u64 window_id || bytes(session) || u64 started_at || u64 max_messages ||
    /// u64 max_bytes || u64 max_age_secs || u64 max_seq_ahead`. The result is secret material.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut e = SecretEncoder::with_capacity(WINDOW_SECRET_LEN);
        e.put_bytes(&self.seed.to_bytes()[..])
            .put_u64(self.window_id)
            .put_bytes(&self.session)
            .put_u64(self.started_at)
            .put_u64(self.limits.max_messages)
            .put_u64(self.limits.max_bytes)
            .put_u64(self.limits.max_age_secs)
            .put_u64(self.limits.max_seq_ahead);
        e.finish()
    }

    /// Decodes the output of [`WindowSecret::to_bytes`].
    ///
    /// # Errors
    ///
    /// Returns an error for malformed input.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        let (seed, window_id) = decode_seed(&mut d)?;
        let session: [u8; 16] = d
            .get_bytes()?
            .try_into()
            .map_err(|_| Error::Format("session length"))?;
        let started_at = d.get_u64()?;
        let limits = WindowLimits {
            max_messages: d.get_u64()?,
            max_bytes: d.get_u64()?,
            max_age_secs: d.get_u64()?,
            max_seq_ahead: d.get_u64()?,
        };
        d.end()?;
        Ok(Self {
            seed,
            window_id,
            session,
            started_at,
            limits,
        })
    }
}

/// The sending half of one direction of a window.
pub struct Sender {
    inner: StreamSender,
    clock: Clock,
}

impl Sender {
    /// Returns the next sequence number.
    pub fn next_seq(&self) -> u64 {
        self.inner.next_seq()
    }

    /// Seals one message now and consumes one sequence number.
    ///
    /// # Errors
    ///
    /// Returns an error when the sequence space or a window limit is exhausted, the window has
    /// expired (initiate a new window), the clock is unavailable, or randomness is unavailable.
    pub fn seal(&mut self, body: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let now = self.clock.now()?;
        self.seal_at(body, aad, now)
    }

    /// Like [`Sender::seal`], at an explicit time (Unix seconds).
    ///
    /// # Errors
    ///
    /// See [`Sender::seal`].
    pub fn seal_at(&mut self, body: &[u8], aad: &[u8], now: u64) -> Result<Vec<u8>> {
        Ok(self.inner.seal(body, aad, now, &AllowAll)?)
    }
}

/// The receiving half of one direction of a window, with its replay store.
pub struct Receiver {
    inner: StreamReceiver,
    clock: Clock,
}

impl Receiver {
    /// Opens one message now. A replayed or stale message, a forged one, and a message past the
    /// window limits are refused; a forged message does not burn a sequence number.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OpenFailed`] for every failure, so the replay state is not revealed.
    pub fn open(&mut self, message: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let now = self.clock.now().map_err(|_| Error::OpenFailed)?;
        self.open_at(message, aad, now)
    }

    /// Like [`Receiver::open`], at an explicit time (Unix seconds).
    ///
    /// # Errors
    ///
    /// See [`Receiver::open`].
    pub fn open_at(&mut self, message: &[u8], aad: &[u8], now: u64) -> Result<Zeroizing<Vec<u8>>> {
        self.inner
            .open(message, aad, now, &AllowAll)
            .map_err(|_| Error::OpenFailed)
    }
}

/// The state an acceptor keeps per accepted handshake: the window identifier and the time until
/// which the handshake is remembered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Accepted {
    window_id: u64,
    expires_at: u64,
}

/// How many handshakes one sender had admitted in the current rate period, and when it was last
/// seen (for least-recently-used eviction).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rate {
    period_start: u64,
    count: u32,
    last_used: u64,
}

#[derive(Default)]
struct AcceptorState {
    seen: BTreeMap<[u8; 16], Accepted>,
    rates: BTreeMap<Vec<u8>, Rate>,
    tick: u64,
}

/// Accepts stream handshakes at most once each.
///
/// The acceptor refuses a handshake sealed more than `max_handshake_age` seconds before now (or
/// as far in the future), remembers each accepted handshake by its record identifier until its
/// window expires, and refuses a second acceptance. Its memory is bounded: it holds at most
/// `capacity` handshakes ([`DEFAULT_ACCEPTOR_CAPACITY`]); expired ones are dropped first, and
/// when it is still full a new handshake is refused rather than an accepted one forgotten
/// inside its window. Each sender (its signer, else its relationship, else the first-contact
/// mailbox) may have at most `per_sender` handshakes admitted per rate period
/// ([`DEFAULT_HANDSHAKES_PER_SENDER`] per [`DEFAULT_SENDER_RATE_PERIOD_SECS`] seconds); the
/// rate table keeps the 4,096 most recently seen senders. Sessions it accepts record their
/// sequence numbers in its replay store, which workers may share. Its memory of handshakes can
/// be exported and restored, so a restarted acceptor keeps refusing handshakes it accepted
/// before.
pub struct StreamAcceptor {
    state: Mutex<AcceptorState>,
    max_handshake_age: u64,
    capacity: usize,
    per_sender: u32,
    rate_period: u64,
    limits: WindowLimits,
    store: Arc<dyn ReplayStore>,
}

impl core::fmt::Debug for StreamAcceptor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StreamAcceptor")
            .field("remembered", &self.remembered())
            .field("max_handshake_age", &self.max_handshake_age)
            .field("capacity", &self.capacity)
            .field("per_sender", &self.per_sender)
            .field("rate_period", &self.rate_period)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl Default for StreamAcceptor {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamAcceptor {
    /// Creates an acceptor with a handshake age bound of 300 seconds, the default capacity and
    /// sender rate, the default window limits and an in-memory replay store.
    pub fn new() -> Self {
        Self {
            state: Mutex::new(AcceptorState::default()),
            max_handshake_age: DEFAULT_HANDSHAKE_MAX_AGE_SECS,
            capacity: DEFAULT_ACCEPTOR_CAPACITY,
            per_sender: DEFAULT_HANDSHAKES_PER_SENDER,
            rate_period: DEFAULT_SENDER_RATE_PERIOD_SECS,
            limits: WindowLimits::default(),
            store: Arc::new(MemoryReplayStore::new()),
        }
    }

    /// Sets the largest handshake age in seconds.
    pub fn with_max_handshake_age(mut self, secs: u64) -> Self {
        self.max_handshake_age = secs;
        self
    }

    /// Sets the largest number of handshakes remembered at once (at least 1).
    pub fn with_capacity(mut self, capacity: usize) -> Self {
        self.capacity = capacity.max(1);
        self
    }

    /// Sets the sender rate limit: at most `handshakes` (at least 1) admitted per sender in each
    /// period of `period_secs` seconds (at least 1).
    pub fn with_sender_rate(mut self, handshakes: u32, period_secs: u64) -> Self {
        self.per_sender = handshakes.max(1);
        self.rate_period = period_secs.max(1);
        self
    }

    /// Sets the window limits of the sessions it accepts.
    pub fn with_limits(mut self, limits: WindowLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Sets the replay store of the sessions it accepts (share it with the workers).
    pub fn with_replay_store(mut self, store: Arc<dyn ReplayStore>) -> Self {
        self.store = store;
        self
    }

    /// Returns the replay store of the sessions it accepts.
    pub fn replay_store(&self) -> Arc<dyn ReplayStore> {
        self.store.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, AcceptorState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Returns the number of handshakes remembered.
    pub fn remembered(&self) -> usize {
        self.lock().seen.len()
    }

    /// Admits a handshake once: checks its age, that it was not accepted before, that the
    /// memory has room and that its sender is under its rate. Nothing is recorded on error.
    fn admit(
        &self,
        record_id: [u8; 16],
        window_id: u64,
        sealed_at: u64,
        now: u64,
        sender: &[u8],
    ) -> Result<()> {
        if sealed_at.saturating_add(self.max_handshake_age) < now {
            return Err(Error::Handshake("stale"));
        }
        if sealed_at > now.saturating_add(self.max_handshake_age) {
            return Err(Error::Handshake("sealed in the future"));
        }
        let mut st = self.lock();
        st.seen.retain(|_, a| a.expires_at >= now);
        if st.seen.contains_key(&record_id) {
            return Err(Error::Handshake("replayed"));
        }
        if st.seen.len() >= self.capacity {
            // Never forget an accepted handshake inside its window: refuse the new one.
            return Err(Error::Handshake("acceptor full"));
        }
        st.tick = st.tick.wrapping_add(1);
        let tick = st.tick;
        let period = self.rate_period;
        let mut rate = st.rates.get(sender).copied().unwrap_or(Rate {
            period_start: now,
            count: 0,
            last_used: tick,
        });
        if now >= rate.period_start.saturating_add(period) || now < rate.period_start {
            rate.period_start = now;
            rate.count = 0;
        }
        if rate.count >= self.per_sender {
            return Err(Error::Handshake("sender over its handshake rate"));
        }
        rate.count += 1;
        rate.last_used = tick;
        if !st.rates.contains_key(sender) && st.rates.len() >= MAX_RATE_ENTRIES {
            let oldest = st
                .rates
                .iter()
                .min_by_key(|(_, r)| r.last_used)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                st.rates.remove(&k);
            }
        }
        st.rates.insert(sender.to_vec(), rate);
        let keep = self.max_handshake_age.max(self.limits.max_age_secs);
        st.seen.insert(
            record_id,
            Accepted {
                window_id,
                expires_at: sealed_at.saturating_add(keep),
            },
        );
        Ok(())
    }

    /// Encodes the remembered handshakes: `u32 n || (record_id:16 || u64 window_id ||
    /// u64 expires_at)*`.
    pub fn export(&self) -> Vec<u8> {
        let st = self.lock();
        let seen = &st.seen;
        let mut e = Encoder::with_capacity(4 + seen.len() * 32);
        e.put_u32(seen.len() as u32);
        for (id, a) in seen.iter() {
            for b in id {
                e.put_u8(*b);
            }
            e.put_u64(a.window_id).put_u64(a.expires_at);
        }
        e.finish()
    }

    /// Restores remembered handshakes from [`StreamAcceptor::export`], adding them to the
    /// current memory.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed input; nothing is restored then.
    pub fn restore(&self, bytes: &[u8]) -> Result<()> {
        let mut d = Decoder::new(bytes);
        let n = d.get_u32()? as usize;
        if n.saturating_mul(32) != d.remaining() || n > self.capacity {
            return Err(Error::Format("acceptor state length"));
        }
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            let mut id = [0u8; 16];
            for b in &mut id {
                *b = d.get_u8()?;
            }
            let window_id = d.get_u64()?;
            let expires_at = d.get_u64()?;
            entries.push((
                id,
                Accepted {
                    window_id,
                    expires_at,
                },
            ));
        }
        d.end()?;
        if n > self.capacity {
            return Err(Error::Format("acceptor state exceeds the capacity"));
        }
        let mut ids = std::collections::BTreeSet::new();
        if !entries.iter().all(|(id, _)| ids.insert(*id)) {
            return Err(Error::Format("acceptor state repeats a handshake"));
        }
        let mut st = self.lock();
        let added = entries
            .iter()
            .filter(|(id, _)| !st.seen.contains_key(id))
            .count();
        if st.seen.len() + added > self.capacity {
            return Err(Error::Format("acceptor state exceeds the capacity"));
        }
        for (id, a) in entries {
            st.seen.insert(id, a);
        }
        Ok(())
    }
}

/// The key under which a [`StreamAcceptor`] counts a sender's handshakes: its verified signer,
/// else its relationship, else the mailbox that a first-contact handshake addressed.
fn sender_key(opened: &crate::engine::Opened) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + 64);
    if let Some(s) = opened.signer {
        key.push(b's');
        key.extend_from_slice(&s);
    } else if let Some(r) = opened.relationship {
        key.push(b'r');
        key.extend_from_slice(&r);
    } else {
        key.push(b'f');
        key.extend_from_slice(&opened.mailbox);
    }
    key
}

/// One side of a stream session.
pub struct StreamSession {
    role: Role,
    secret: WindowSecret,
    sender: Sender,
    receiver: Receiver,
}

impl core::fmt::Debug for StreamSession {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StreamSession")
            .field("role", &self.role)
            .field("window_id", &self.secret.window_id)
            .finish_non_exhaustive()
    }
}

impl StreamSession {
    fn from_secret(
        role: Role,
        secret: WindowSecret,
        store: Arc<dyn ReplayStore>,
        clock: Clock,
    ) -> Self {
        Self {
            role,
            sender: secret.sender_on(role, clock.clone()),
            receiver: secret.receiver_on(role, store, clock),
            secret,
        }
    }

    /// Starts a window with the default limits: draws a seed, seals it to `peer` under `intent`
    /// (the one weave of the window) and returns the session with the handshake envelope to
    /// send. The session follows the engine's clock.
    ///
    /// # Errors
    ///
    /// Returns an error when the policy refuses or sealing fails.
    pub fn initiate(
        engine: &Engine,
        intent: &str,
        peer: &PeerBundle,
        window_id: u64,
    ) -> Result<(Self, Vec<u8>)> {
        Self::initiate_with_limits(engine, intent, peer, window_id, WindowLimits::default())
    }

    /// Like [`StreamSession::initiate`], with explicit window limits for this side.
    ///
    /// # Errors
    ///
    /// See [`StreamSession::initiate`].
    pub fn initiate_with_limits(
        engine: &Engine,
        intent: &str,
        peer: &PeerBundle,
        window_id: u64,
        limits: WindowLimits,
    ) -> Result<(Self, Vec<u8>)> {
        if window_id > MAX_WINDOW_ID {
            return Err(Error::InvalidArgument("window identifier out of range"));
        }
        let seed = KeyPair::random()?;
        let handshake = engine.seal_with(
            intent,
            std::slice::from_ref(peer),
            &encode_handshake(&seed, window_id),
            HANDSHAKE_AAD,
        )?;
        let info = inspect(&handshake)?;
        let secret = WindowSecret {
            seed,
            window_id,
            session: info.record.record_id,
            started_at: info.record.sealed_at,
            limits,
        };
        Ok((
            Self::from_secret(
                Role::Initiator,
                secret,
                Arc::new(MemoryReplayStore::new()),
                engine.clock(),
            ),
            handshake,
        ))
    }

    /// Accepts a window from a handshake envelope, once.
    ///
    /// The handshake must match `expect` (its intent, and first contact only when `expect`
    /// allows it), must be fresh for `acceptor` and must not have been accepted by it before.
    /// The session uses the acceptor's window limits and replay store and the engine's clock.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OpenFailed`] for every failure: a handshake that `identity` cannot open
    /// under `expect`, a malformed seed, and a stale or replayed handshake. The cause (for the
    /// last two [`Error::Handshake`]) goes only to the engine's failure log hook, so a prober
    /// learns nothing from the error about the acceptor's memory.
    pub fn accept(
        engine: &Engine,
        acceptor: &StreamAcceptor,
        identity: &Identity,
        handshake: &[u8],
        expect: &Expect,
    ) -> Result<Self> {
        let opened = engine.open_with(identity, handshake, HANDSHAKE_AAD, expect)?;
        let admitted = (|| {
            let mut d = Decoder::new(&opened.plaintext);
            let (seed, window_id) = decode_seed(&mut d)?;
            d.end()?;
            acceptor.admit(
                opened.record_id,
                window_id,
                opened.sealed_at,
                engine.now()?,
                &sender_key(&opened),
            )?;
            Ok::<_, Error>((seed, window_id))
        })();
        let (seed, window_id) = admitted.map_err(|e| engine.failed(e))?;
        let secret = WindowSecret {
            seed,
            window_id,
            session: opened.record_id,
            started_at: opened.sealed_at,
            limits: acceptor.limits,
        };
        Ok(Self::from_secret(
            Role::Acceptor,
            secret,
            acceptor.store.clone(),
            engine.clock(),
        ))
    }

    /// Returns the window secret, for building stateless workers.
    pub fn window_secret(&self) -> &WindowSecret {
        &self.secret
    }

    /// Returns the role of this side.
    pub fn role(&self) -> Role {
        self.role
    }

    /// Returns the next sequence number of this side's sender.
    pub fn next_seq(&self) -> u64 {
        self.sender.next_seq()
    }

    /// Seals one request or response body and consumes one sequence number.
    ///
    /// # Errors
    ///
    /// Returns an error when the sequence space or a window limit is exhausted, the window has
    /// expired, or randomness is unavailable.
    pub fn seal(&mut self, body: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        self.sender.seal(body, aad)
    }

    /// Opens one message from the peer. A replayed or stale message is refused, and a forged one
    /// does not burn a sequence number.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OpenFailed`] for every failure.
    pub fn open(&mut self, message: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.receiver.open(message, aad)
    }
}

/// The sliding replay window of the envelope layer, re-exported for custom replay stores.
pub type ReplayWindow = abri_envelope::ReplayWindow;
