// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Record replay stores: an open of a single-use record refuses a record identifier it has
//! already accepted.
//!
//! A record envelope carries a fresh random 16-byte record identifier. A receiver that must act
//! on each record at most once (a one-time password, a payment instruction) states it with
//! [`crate::Expect::record_unseen`], or the intent says so (`single_use`, on by default for the
//! `payment-otp` intent of the payments preset, where the engine's own store is used). The open
//! then refuses an identifier the store has seen before any key operation, and records the
//! identifier only after the open has fully authenticated (unwrap, key commitment, content
//! signature and every chunk), atomically, so two concurrent opens of one record cannot both
//! succeed.
//!
//! The memory of a store is bounded by the intent's horizon: an identifier is kept until the
//! record's seal time plus the intent's secrecy lifetime (and the future skew), after which an
//! open of that record is refused by the horizon check anyway (strict intents). A store is also
//! bounded in size: when it is full of unexpired identifiers it refuses new ones rather than
//! forgetting any.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use abri_core::{Decoder, Encoder};

use crate::error::{Error, Result};

/// Default largest number of record identifiers a [`MemoryRecordReplayStore`] keeps: 2^20.
pub const DEFAULT_RECORD_STORE_CAPACITY: usize = 1 << 20;

/// Format version of [`MemoryRecordReplayStore::export`].
const STORE_VERSION: u8 = 1;

/// Error returned when an imported store holds more live identifiers than the capacity.
const OVER_CAPACITY: &str = "record store holds more live identifiers than its capacity";

/// Version byte of the authenticated file store format (FIX-H3).
const STORE_VERSION_AUTH: u8 = 2;

/// Fixed bytes of a version 2 file around the entries:
/// version (1) + owner (32) + generation (8) + count (4) before, tag (32) after.
const AUTH_HEADER_LEN: usize = 1 + 32 + 8 + 4;
const AUTH_TAG_LEN: usize = 32;

/// One journal entry: `record_id:16 || expires_at:u64 || chained tag:32`.
const JOURNAL_ENTRY_LEN: usize = 16 + 8 + 32;

/// Entries after which a writer considers compaction.
const COMPACT_EVERY: u64 = 4096;

/// Where this instance has read the keyed file up to. Guarded by its own mutex; taken after
/// the store file lock and before the memory mutex.
#[derive(Debug, Default, Clone, Copy)]
struct JournalCursor {
    /// Bytes of the file verified so far (snapshot plus whole verified entries); 0 = not read.
    verified_len: u64,
    /// Tag of the snapshot this cursor belongs to; a different snapshot means a compaction.
    snapshot_tag: [u8; 32],
    /// Generation of that snapshot.
    snapshot_gen: u64,
    /// Rows in the snapshot.
    snapshot_rows: u64,
    /// Verified journal entries after the snapshot.
    entries: u64,
    /// Chain value the next entry extends.
    chain: [u8; 32],
}

/// Owner fingerprint of a store opened without an identity (part 2 uses the same constant).
const UNBOUND_OWNER: [u8; 32] = [0u8; 32];

/// Secret key that authenticates a record replay store file. It zeroizes on drop and never
/// prints its bytes.
#[derive(Clone, Debug)]
pub struct RecordStoreKey(abri_core::KeyPair);

impl RecordStoreKey {
    /// Builds a key from 64 stored bytes (first half keys KMAC256, second half HMAC-SHA-512).
    pub fn from_bytes(bytes: &[u8; 64]) -> Self {
        let mut pair = abri_core::KeyPair::zero();
        pair.k.copy_from_slice(&bytes[..32]);
        pair.h.copy_from_slice(&bytes[32..]);
        Self(pair)
    }

    /// Draws a fresh key from the operating system random number generator. Store it outside
    /// the store directory; a lost key makes the store unreadable (fail closed).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Core`] when the operating system cannot supply randomness.
    pub fn random() -> Result<Self> {
        abri_core::KeyPair::random().map(Self).map_err(Error::from)
    }

    pub(crate) fn from_pair(pair: abri_core::KeyPair) -> Self {
        Self(pair)
    }

    fn tag(&self, body: &[u8], label: &str) -> [u8; AUTH_TAG_LEN] {
        let t = abri_core::dkdf(&self.0, body, label);
        let mut out = [0u8; AUTH_TAG_LEN];
        out.copy_from_slice(&t[..]);
        out
    }

    /// Chained tag of journal entry `index` (1-based) extending `chain`.
    fn journal_tag(&self, chain: &[u8; 32], index: u64, id: &[u8; 16], exp: u64) -> [u8; 32] {
        let mut m = [0u8; 32 + 8 + 16 + 8];
        m[..32].copy_from_slice(chain);
        m[32..40].copy_from_slice(&index.to_be_bytes());
        m[40..56].copy_from_slice(id);
        m[56..].copy_from_slice(&exp.to_be_bytes());
        self.tag(&m, abri_core::labels::RECORD_JOURNAL)
    }
}

/// The last store generation, kept where an attacker who can replace the store file cannot
/// roll it back too: a TPM or HSM monotonic counter, a remote service, or a file in another
/// trust domain. Without one, a restarted process accepts any correctly tagged older file.
pub trait GenerationCheckpoint: std::fmt::Debug + Send + Sync {
    /// Returns the highest generation stored, or 0 when none was ever stored.
    ///
    /// # Errors
    ///
    /// Any error makes the store refuse the read (fail closed).
    fn load(&self) -> Result<u64>;

    /// Records `generation`. Called after each successful file write, with strictly
    /// increasing values.
    ///
    /// # Errors
    ///
    /// Any error makes the commit report failure (fail closed; see the rustdoc of
    /// [`FileRecordReplayStore::open_keyed`]).
    fn store(&self, generation: u64) -> Result<()>;
}

/// What a keyed store does when its file is absent at open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingStore {
    /// Refuse to open (the default). A deleted store is an error, never an empty store.
    Refuse,
    /// Create an empty store, only when the checkpoint (if any) has never recorded a write.
    Create,
}

/// Options of a keyed store.
#[derive(Clone, Debug)]
pub struct StoreOptions {
    /// Maximum number of live identifiers.
    pub capacity: usize,
    /// Absence policy at open.
    pub missing: MissingStore,
    /// Optional out-of-file generation checkpoint.
    pub checkpoint: Option<Arc<dyn GenerationCheckpoint>>,
}

impl Default for StoreOptions {
    fn default() -> Self {
        Self {
            capacity: DEFAULT_RECORD_STORE_CAPACITY,
            missing: MissingStore::Refuse,
            checkpoint: None,
        }
    }
}

/// Authentication state of a keyed store.
#[derive(Debug)]
struct StoreAuth {
    key: RecordStoreKey,
    checkpoint: Option<Arc<dyn GenerationCheckpoint>>,
    /// Highest generation this instance has accepted or written.
    generation: AtomicU64,
}

/// A decoded, authenticated store file (part 2 names this type in its hooks).
#[derive(Debug)]
struct DecodedStore {
    owner_fingerprint: [u8; 32],
    generation: u64,
    rows: Vec<([u8; 16], u64)>,
}

/// Remembers the identifiers of records already opened.
///
/// `commit` must be atomic: two concurrent commits of one identifier must not both succeed.
pub trait RecordReplayStore: Send + Sync {
    /// Returns true when `record_id` was committed and has not expired at `now`.
    ///
    /// # Errors
    ///
    /// Returns an error when the store cannot be read.
    fn seen(&self, record_id: &[u8; 16], now: u64) -> Result<bool>;

    /// Atomically records `record_id` until `expires_at`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Replayed`] when the identifier is already recorded and unexpired, and
    /// [`Error::ReplayStore`] when the store is full or cannot be written; nothing is recorded
    /// on error.
    fn commit(&self, record_id: [u8; 16], expires_at: u64, now: u64) -> Result<()>;
}

/// An in-memory [`RecordReplayStore`], with export and import for persistence.
#[derive(Debug)]
pub struct MemoryRecordReplayStore {
    entries: Mutex<BTreeMap<[u8; 16], u64>>,
    capacity: usize,
    /// Sweep bookkeeping, only touched while `entries` is locked (see `commit_locked`).
    sweep: Mutex<SweepState>,
}

/// When the next walk of the map can find an expired identifier.
#[derive(Debug)]
struct SweepState {
    /// Lower bound on the earliest expiry in the map (`u64::MAX` when the map is empty).
    min_exp: u64,
    /// Commits since the last walk.
    since: u32,
    /// Number of walks so far (observability and the regression test).
    walks: u64,
}

/// Commits between two sweeps while nothing forces one.
const SWEEP_EVERY: u32 = 1024;

impl Default for MemoryRecordReplayStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryRecordReplayStore {
    /// Creates an empty store of the default capacity.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_RECORD_STORE_CAPACITY)
    }

    /// Creates an empty store that keeps at most `capacity` identifiers (at least 1).
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Mutex::new(BTreeMap::new()),
            capacity: capacity.max(1),
            sweep: Mutex::new(SweepState {
                min_exp: u64::MAX,
                since: 0,
                walks: 0,
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<[u8; 16], u64>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Returns the number of identifiers kept.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Returns true when no identifier is kept.
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// Encodes the store: `u8 version (1) || u32 n || (record_id:16 || u64 expires_at)*`.
    pub fn export(&self) -> Vec<u8> {
        let entries = self.lock();
        let mut e = Encoder::with_capacity(5 + entries.len() * 24);
        e.put_u8(STORE_VERSION).put_u32(entries.len() as u32);
        for (id, exp) in entries.iter() {
            for b in id {
                e.put_u8(*b);
            }
            e.put_u64(*exp);
        }
        e.finish()
    }

    /// Adds the identifiers of [`MemoryRecordReplayStore::export`] to the store. Identifiers
    /// already expired at the current wall clock are skipped.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] for malformed input or when the store would then hold more
    /// live identifiers than its capacity, and [`Error::Clock`] when the clock is unavailable;
    /// nothing is added then.
    pub fn import(&self, bytes: &[u8]) -> Result<()> {
        self.import_at(bytes, crate::identity::unix_now()?)
    }

    /// Like [`MemoryRecordReplayStore::import`] with an explicit `now`, so a caller with an
    /// injected clock passes the engine clock.
    ///
    /// # Errors
    ///
    /// See [`MemoryRecordReplayStore::import`].
    pub fn import_at(&self, bytes: &[u8], now: u64) -> Result<()> {
        // PART-1 HOOK: part 1 replaces this decode with the authenticated version 2 decode
        // (MAC, generation, expiry ceiling) and passes its rows to `merge_bounded`.
        let mut d = Decoder::new(bytes);
        if d.get_u8()? != STORE_VERSION {
            return Err(Error::Format("unknown record store version"));
        }
        let n = d.get_u32()? as usize;
        if n.saturating_mul(24) != d.remaining() {
            return Err(Error::Format("record store length"));
        }
        let mut read = Vec::with_capacity(n.min(self.capacity));
        for _ in 0..n {
            let mut id = [0u8; 16];
            for b in &mut id {
                *b = d.get_u8()?;
            }
            read.push((id, d.get_u64()?));
        }
        d.end()?;
        self.merge_bounded(read, now)
    }

    /// Merges decoded rows into the store, all or nothing: rows expired at `now` are skipped,
    /// a known identifier keeps the later expiry, and the merge is refused when the live
    /// identifiers after it (rows already held plus new ones, both counted at `now`) would
    /// exceed the capacity. Every import path, including the file store's reload, ends here.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] with [`OVER_CAPACITY`]; nothing is added then.
    pub(crate) fn merge_bounded(&self, read: Vec<([u8; 16], u64)>, now: u64) -> Result<()> {
        let mut entries = self.lock();
        let held_live = entries.values().filter(|exp| **exp >= now).count();
        let mut new_live = 0usize;
        for (id, exp) in &read {
            if *exp >= now && !entries.get(id).is_some_and(|e| *e >= now) {
                new_live += 1;
            }
        }
        if held_live.saturating_add(new_live) > self.capacity {
            return Err(Error::Format(OVER_CAPACITY));
        }
        for (id, exp) in read {
            if exp < now {
                continue;
            }
            let e = entries.entry(id).or_insert(exp);
            *e = (*e).max(exp);
            self.note_expiry(exp);
        }
        Ok(())
    }

    /// Checks and inserts under the caller's lock. The map is walked only when its earliest
    /// expiry has passed **and** either 1024 commits have gone by or the store is full, so a
    /// store of live identifiers is never walked and an expiring store is walked at most once
    /// per 1024 commits while it has room. The duplicate and capacity checks are unchanged.
    fn commit_locked(
        &self,
        entries: &mut BTreeMap<[u8; 16], u64>,
        record_id: [u8; 16],
        expires_at: u64,
        now: u64,
    ) -> Result<()> {
        let mut sw = self.sweep.lock().unwrap_or_else(|e| e.into_inner());
        sw.since = sw.since.saturating_add(1);
        if sw.min_exp < now && (sw.since >= SWEEP_EVERY || entries.len() >= self.capacity) {
            entries.retain(|_, exp| *exp >= now);
            sw.min_exp = entries.values().copied().min().unwrap_or(u64::MAX);
            sw.since = 0;
            sw.walks = sw.walks.saturating_add(1);
        }
        // An expired duplicate is not a replay: its record can no longer open.
        if entries.get(&record_id).is_some_and(|exp| *exp >= now) {
            return Err(Error::Replayed);
        }
        if entries.len() >= self.capacity && !entries.contains_key(&record_id) {
            return Err(Error::ReplayStore("record replay store full"));
        }
        entries.insert(record_id, expires_at);
        sw.min_exp = sw.min_exp.min(expires_at);
        Ok(())
    }

    /// Records that identifiers with `expires_at` were merged from outside `commit_locked`
    /// (imports and journal replay), so the sweep bound stays a lower bound.
    fn note_expiry(&self, expires_at: u64) {
        let mut sw = self.sweep.lock().unwrap_or_else(|e| e.into_inner());
        sw.min_exp = sw.min_exp.min(expires_at);
    }

    /// Number of full walks of the map so far.
    #[cfg(test)]
    pub(crate) fn sweep_walks(&self) -> u64 {
        self.sweep.lock().unwrap_or_else(|e| e.into_inner()).walks
    }

    /// Walks the map now, dropping expired identifiers (compaction only).
    fn sweep_now(&self, entries: &mut BTreeMap<[u8; 16], u64>, now: u64) {
        entries.retain(|_, exp| *exp >= now);
        let mut sw = self.sweep.lock().unwrap_or_else(|e| e.into_inner());
        sw.min_exp = entries.values().copied().min().unwrap_or(u64::MAX);
        sw.since = 0;
        sw.walks = sw.walks.saturating_add(1);
    }
}

impl RecordReplayStore for MemoryRecordReplayStore {
    fn seen(&self, record_id: &[u8; 16], now: u64) -> Result<bool> {
        Ok(self.lock().get(record_id).is_some_and(|exp| *exp >= now))
    }

    fn commit(&self, record_id: [u8; 16], expires_at: u64, now: u64) -> Result<()> {
        let mut entries = self.lock();
        self.commit_locked(&mut entries, record_id, expires_at, now)
    }
}

/// How long a commit waits for another process or instance to release the store lock before it
/// fails closed.
const STORE_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Poll interval while waiting for the store lock.
const STORE_LOCK_POLL: std::time::Duration = std::time::Duration::from_millis(5);

/// A [`RecordReplayStore`] persisted in a file: every commit rewrites the file atomically
/// (mode 0600, [`crate::fsio::write_private_atomic`]) before it returns, so a restarted receiver
/// keeps refusing the records it opened.
///
/// Commits are safe across processes and across instances on one path: each commit takes an
/// exclusive operating system advisory lock on the sidecar file `<path>.lock` (see
/// [`FileRecordReplayStore::lock_path`]), re-reads the store file, applies the commit and writes
/// the file before it releases the lock. The kernel releases the lock when the holder exits or
/// crashes, so no lock file is ever removed and no stale lock needs breaking. Abri never deletes
/// the sidecar; keep it beside the store and do not name another store `<path>.lock`.
/// Advisory locks are only honoured by processes that take them, and some network file systems
/// do not implement them: keep the store on a local file system.
/// A store opened with [`FileRecordReplayStore::open_keyed`] or
/// [`FileRecordReplayStore::open_for_identity`] is authenticated: every byte of the file is
/// covered by a keyed tag, a missing file is an error, and every write increments a generation
/// that the store refuses to see go backwards. Rollback to an older, correctly tagged file is
/// detected within a process lifetime always, and across restarts only with a
/// [`GenerationCheckpoint`]. [`FileRecordReplayStore::open`] keeps the unauthenticated
/// version 1 format for compatibility and must not be used where the file is exposed to
/// anyone who must not reset the store.
#[derive(Debug)]
pub struct FileRecordReplayStore {
    path: PathBuf,
    lock_path: PathBuf,
    memory: MemoryRecordReplayStore,
    /// Owner fingerprint written into, and required from, the authenticated header
    /// ([`UNBOUND_OWNER`] when no identity is bound).
    owner: [u8; 32],
    /// `Some` for a keyed (version 2) store, `None` for the legacy version 1 store.
    auth: Option<StoreAuth>,
    /// Incremental read position of a keyed store.
    journal: Mutex<JournalCursor>,
}

/// An exclusive cross-process lock on a store's sidecar file. Dropping the guard unlocks it,
/// and closing the handle releases it, so every return path (including `?` and unwinding)
/// releases the lock.
#[derive(Debug)]
pub(crate) struct StoreLock {
    file: std::fs::File,
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        // Closing the handle right after this also releases the lock; the explicit unlock makes
        // the release immediate.
        let _ = self.file.unlock();
    }
}

/// Returns `<path>.lock`, appending the suffix (never replacing an extension, so `store.lock`
/// maps to `store.lock.lock`, not to itself, and `a.x` and `a.y` get distinct locks).
fn lock_path_for(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(".lock");
    PathBuf::from(s)
}

/// Opens (creating when absent, never truncating) the sidecar lock file, mode 0600 on Unix.
fn open_lock_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Encodes the entries: `u8 version (1) || u32 n || (record_id:16 || u64 expires_at)*`, the
/// format [`MemoryRecordReplayStore::import`] reads.
fn encode_entries(entries: &BTreeMap<[u8; 16], u64>) -> Vec<u8> {
    let mut e = Encoder::with_capacity(5 + entries.len() * 24);
    e.put_u8(STORE_VERSION).put_u32(entries.len() as u32);
    for (id, exp) in entries.iter() {
        for b in id {
            e.put_u8(*b);
        }
        e.put_u64(*exp);
    }
    e.finish()
}

impl FileRecordReplayStore {
    /// Opens the store at `path`, reading it when it exists, with the default capacity.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when the file cannot be read and [`Error::Format`] when it is
    /// malformed.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_capacity(path, DEFAULT_RECORD_STORE_CAPACITY)
    }

    /// Like [`FileRecordReplayStore::open`], keeping at most `capacity` identifiers. Legacy,
    /// unauthenticated version 1 store: a missing file is an empty store. It refuses a version 2
    /// (keyed) file, so it can never strip a keyed store's tag by rewriting it.
    ///
    /// # Errors
    ///
    /// See [`FileRecordReplayStore::open`]; also [`Error::ReplayStore`] for a keyed file.
    pub fn open_with_capacity(path: impl AsRef<Path>, capacity: usize) -> Result<Self> {
        Self::open_inner(
            path.as_ref(),
            UNBOUND_OWNER,
            None,
            capacity,
            MissingStore::Create,
        )
    }

    /// Opens an authenticated store keyed by `key`, not bound to an identity.
    ///
    /// When the checkpoint fails to store a generation after a successful file write, the
    /// commit returns the error and is not kept in memory; the identifier is in the file, so
    /// the record stays refused after the next reload (fail closed).
    ///
    /// # Errors
    ///
    /// Returns [`Error::ReplayStore`] when the file is missing (under [`MissingStore::Refuse`]),
    /// its tag does not verify, its generation is below the last one seen or checkpointed, or
    /// it names an owner; [`Error::Format`] when it is malformed; [`Error::Io`] on read errors.
    pub fn open_keyed(
        path: impl AsRef<Path>,
        key: RecordStoreKey,
        opts: StoreOptions,
    ) -> Result<Self> {
        let auth = StoreAuth {
            key,
            checkpoint: opts.checkpoint,
            generation: AtomicU64::new(0),
        };
        Self::open_inner(
            path.as_ref(),
            UNBOUND_OWNER,
            Some(auth),
            opts.capacity,
            opts.missing,
        )
    }

    /// Opens the authenticated store at `path` bound to `identity`, keyed by
    /// [`crate::identity::Identity::record_store_key`], refusing a missing file.
    ///
    /// # Errors
    ///
    /// See [`FileRecordReplayStore::open_keyed`]; also [`Error::ReplayStore`] when the file
    /// belongs to another identity.
    pub fn open_for_identity(
        path: impl AsRef<Path>,
        identity: &crate::identity::Identity,
        capacity: usize,
    ) -> Result<Self> {
        let opts = StoreOptions {
            capacity,
            ..StoreOptions::default()
        };
        Self::open_for_identity_with(path, identity, opts)
    }

    /// Like [`FileRecordReplayStore::open_for_identity`] with explicit options (absence policy
    /// and checkpoint).
    ///
    /// # Errors
    ///
    /// See [`FileRecordReplayStore::open_for_identity`].
    pub fn open_for_identity_with(
        path: impl AsRef<Path>,
        identity: &crate::identity::Identity,
        opts: StoreOptions,
    ) -> Result<Self> {
        let auth = StoreAuth {
            key: identity.record_store_key(),
            checkpoint: opts.checkpoint,
            generation: AtomicU64::new(0),
        };
        Self::open_inner(
            path.as_ref(),
            identity.record_store_owner(),
            Some(auth),
            opts.capacity,
            opts.missing,
        )
    }

    fn open_inner(
        path: &Path,
        owner: [u8; 32],
        auth: Option<StoreAuth>,
        capacity: usize,
        missing: MissingStore,
    ) -> Result<Self> {
        let path = path.to_path_buf();
        let lock_path = lock_path_for(&path);
        let store = Self {
            path,
            lock_path,
            memory: MemoryRecordReplayStore::with_capacity(capacity),
            owner,
            auth,
            journal: Mutex::new(JournalCursor::default()),
        };
        if store.auth.is_some() && missing == MissingStore::Create {
            store.create_if_absent()?;
        }
        store.reload()?;
        Ok(store)
    }

    /// Creates an empty keyed store at generation 0 when the file is absent, under the store
    /// lock. Refuses when a checkpoint records any earlier write: a deleted store is never
    /// silently recreated.
    fn create_if_absent(&self) -> Result<()> {
        let auth = self
            .auth
            .as_ref()
            .ok_or(Error::ReplayStore("record store has no key"))?;
        let _file_lock = self.lock_exclusive()?;
        match std::fs::symlink_metadata(&self.path) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::Io(e.kind().to_string())),
        }
        if let Some(cp) = &auth.checkpoint {
            if cp.load()? != 0 {
                return Err(Error::ReplayStore("record store file missing"));
            }
        }
        let bytes = self.encode_store(&BTreeMap::new(), 0)?;
        crate::fsio::write_private_atomic(&self.path, &bytes)
    }

    /// Verifies the tag over every byte before the last 32, then parses the version 2 body.
    /// The tag is checked before any field is interpreted.
    fn decode_store(&self, bytes: &[u8]) -> Result<DecodedStore> {
        let auth = self
            .auth
            .as_ref()
            .ok_or(Error::ReplayStore("record store has no key"))?;
        if bytes.len() < AUTH_HEADER_LEN + AUTH_TAG_LEN {
            return Err(Error::ReplayStore("record store tag mismatch"));
        }
        let (body, tag) = bytes.split_at(bytes.len() - AUTH_TAG_LEN);
        let want = auth.key.tag(body, abri_core::labels::RECORD_STORE);
        if !abri_core::ct_eq(&want, tag) {
            return Err(Error::ReplayStore("record store tag mismatch"));
        }
        let mut d = Decoder::new(body);
        if d.get_u8()? != STORE_VERSION_AUTH {
            return Err(Error::Format("unknown record store version"));
        }
        let mut owner_fingerprint = [0u8; 32];
        for b in &mut owner_fingerprint {
            *b = d.get_u8()?;
        }
        let generation = d.get_u64()?;
        let n = d.get_u32()? as usize;
        if n.checked_mul(24) != Some(d.remaining()) {
            return Err(Error::Format("record store length"));
        }
        let mut rows = Vec::with_capacity(n.min(self.memory.capacity));
        for _ in 0..n {
            let mut id = [0u8; 16];
            for b in &mut id {
                *b = d.get_u8()?;
            }
            rows.push((id, d.get_u64()?));
        }
        d.end()?;
        Ok(DecodedStore {
            owner_fingerprint,
            generation,
            rows,
        })
    }

    /// Encodes a version 2 file: `2 || owner:32 || generation:u64 || n:u32 || entry* || tag:32`.
    fn encode_store(&self, entries: &BTreeMap<[u8; 16], u64>, generation: u64) -> Result<Vec<u8>> {
        let auth = self
            .auth
            .as_ref()
            .ok_or(Error::ReplayStore("record store has no key"))?;
        let n = u32::try_from(entries.len()).map_err(|_| Error::Format("record store length"))?;
        let mut e = Encoder::with_capacity(AUTH_HEADER_LEN + entries.len() * 24 + AUTH_TAG_LEN);
        e.put_u8(STORE_VERSION_AUTH);
        for b in &self.owner {
            e.put_u8(*b);
        }
        e.put_u64(generation).put_u32(n);
        for (id, exp) in entries.iter() {
            for b in id {
                e.put_u8(*b);
            }
            e.put_u64(*exp);
        }
        let mut out = e.finish();
        let tag = auth.key.tag(&out, abri_core::labels::RECORD_STORE);
        out.extend_from_slice(&tag);
        Ok(out)
    }

    /// Re-reads the store and merges new identifiers into memory.
    ///
    /// Legacy store: as c-h3a (whole file, version 1, missing file empty).
    /// Keyed store: when the snapshot is the one already read, only the bytes appended since
    /// are read and verified; otherwise the whole file is read again. The FIX-H3 checks (tag,
    /// owner, generation not below the instance floor or the checkpoint) apply to the
    /// effective generation `snapshot generation + entries`.
    fn reload(&self) -> Result<()> {
        let Some(auth) = self.auth.as_ref() else {
            let bytes = match std::fs::read(&self.path) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(Error::Io(e.kind().to_string())),
            };
            if bytes.first() == Some(&STORE_VERSION_AUTH) {
                return Err(Error::ReplayStore(
                    "record store is keyed; open it with its key",
                ));
            }
            return self.memory.import_at(&bytes, crate::identity::unix_now()?);
        };
        let mut cur = self.journal.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_keyed(auth, &mut cur)
    }

    fn reload_keyed(&self, auth: &StoreAuth, cur: &mut JournalCursor) -> Result<()> {
        use std::io::{Read, Seek, SeekFrom};
        let io = |e: std::io::Error| Error::Io(e.kind().to_string());
        let mut f = match std::fs::File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::ReplayStore("record store file missing"));
            }
            Err(e) => return Err(io(e)),
        };
        let len = f.metadata().map_err(io)?.len();
        let now = crate::identity::unix_now()?;

        // Fast path: same snapshot, read only the tail.
        if cur.verified_len != 0 && len >= cur.verified_len {
            let snap_len = AUTH_HEADER_LEN as u64 + cur.snapshot_rows * 24 + AUTH_TAG_LEN as u64;
            let mut tag = [0u8; 32];
            f.seek(SeekFrom::Start(snap_len - AUTH_TAG_LEN as u64))
                .map_err(io)?;
            f.read_exact(&mut tag).map_err(io)?;
            if tag == cur.snapshot_tag {
                f.seek(SeekFrom::Start(cur.verified_len)).map_err(io)?;
                let mut tail = Vec::new();
                f.read_to_end(&mut tail).map_err(io)?;
                return self.apply_entries(auth, cur, &tail, now);
            }
        }

        // Full read: new snapshot (compaction by another writer), first read, or shrink.
        let mut bytes = Vec::new();
        f.seek(SeekFrom::Start(0)).map_err(io)?;
        f.read_to_end(&mut bytes).map_err(io)?;
        if bytes.len() < AUTH_HEADER_LEN {
            return Err(Error::ReplayStore("record store tag mismatch"));
        }
        let n = u32::from_be_bytes(bytes[41..45].try_into().expect("4 bytes")) as usize;
        let snap_len = n
            .checked_mul(24)
            .and_then(|b| b.checked_add(AUTH_HEADER_LEN + AUTH_TAG_LEN))
            .filter(|l| *l <= bytes.len())
            .ok_or(Error::ReplayStore("record store tag mismatch"))?;
        let decoded = self.decode_store(&bytes[..snap_len])?;
        if !abri_core::ct_eq(&decoded.owner_fingerprint, &self.owner) {
            return Err(Error::ReplayStore(
                "record store belongs to another identity",
            ));
        }
        let mut snapshot_tag = [0u8; 32];
        snapshot_tag.copy_from_slice(&bytes[snap_len - AUTH_TAG_LEN..snap_len]);
        let mut next = JournalCursor {
            verified_len: snap_len as u64,
            snapshot_tag,
            snapshot_gen: decoded.generation,
            snapshot_rows: n as u64,
            entries: 0,
            chain: snapshot_tag,
        };
        // Verify the entries into a scratch cursor first; nothing is merged until the
        // generation check passes.
        let rows = self.verify_entries(auth, &mut next, &bytes[snap_len..])?;
        self.check_generation(auth, next.snapshot_gen + next.entries)?;
        self.memory.merge_bounded(decoded.rows, now)?;
        self.memory.merge_bounded(rows, now)?;
        auth.generation
            .fetch_max(next.snapshot_gen + next.entries, Ordering::AcqRel);
        *cur = next;
        Ok(())
    }

    /// Verifies and merges entries appended after `cur`.
    fn apply_entries(
        &self,
        auth: &StoreAuth,
        cur: &mut JournalCursor,
        tail: &[u8],
        now: u64,
    ) -> Result<()> {
        let mut next = JournalCursor { ..*cur };
        let rows = self.verify_entries(auth, &mut next, tail)?;
        self.check_generation(auth, next.snapshot_gen + next.entries)?;
        self.memory.merge_bounded(rows, now)?;
        auth.generation
            .fetch_max(next.snapshot_gen + next.entries, Ordering::AcqRel);
        *cur = next;
        Ok(())
    }

    /// Walks whole 56-byte entries, checking each chained tag. A trailing partial entry, or a
    /// final whole entry whose tag fails, is a torn append and is left unread (not counted).
    /// A failing entry with a verified entry after it is a forgery.
    fn verify_entries(
        &self,
        auth: &StoreAuth,
        cur: &mut JournalCursor,
        tail: &[u8],
    ) -> Result<Vec<([u8; 16], u64)>> {
        let whole = tail.len() / JOURNAL_ENTRY_LEN;
        let mut rows = Vec::with_capacity(whole.min(self.memory.capacity));
        for (k, e) in tail.as_chunks::<JOURNAL_ENTRY_LEN>().0.iter().enumerate() {
            let mut id = [0u8; 16];
            id.copy_from_slice(&e[..16]);
            let exp = u64::from_be_bytes(e[16..24].try_into().expect("8 bytes"));
            let index = cur.entries + 1;
            let want = auth.key.journal_tag(&cur.chain, index, &id, exp);
            if !abri_core::ct_eq(&want, &e[24..]) {
                if k + 1 == whole {
                    break; // torn final entry
                }
                return Err(Error::ReplayStore("record store tag mismatch"));
            }
            rows.push((id, exp));
            cur.chain = want;
            cur.entries = index;
            cur.verified_len += JOURNAL_ENTRY_LEN as u64;
        }
        Ok(rows)
    }

    /// Refuses an effective generation below this instance's floor or the checkpoint.
    fn check_generation(&self, auth: &StoreAuth, generation: u64) -> Result<()> {
        let mut floor = auth.generation.load(Ordering::Acquire);
        if let Some(cp) = &auth.checkpoint {
            floor = floor.max(cp.load()?);
        }
        if generation < floor {
            return Err(Error::ReplayStore("record store rolled back"));
        }
        Ok(())
    }

    /// Appends one chained entry after the verified bytes, cutting any torn tail first, and
    /// makes it durable. Opens the path afresh: the caller holds the store lock and has just
    /// verified this file, so no stale handle can survive a compaction.
    fn append_entry(
        &self,
        auth: &StoreAuth,
        cur: &mut JournalCursor,
        id: [u8; 16],
        exp: u64,
    ) -> Result<()> {
        use std::io::{Seek, SeekFrom, Write};
        let io = |e: std::io::Error| Error::Io(e.kind().to_string());
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&self.path)
            .map_err(io)?;
        f.set_len(cur.verified_len).map_err(io)?;
        f.seek(SeekFrom::Start(cur.verified_len)).map_err(io)?;
        let index = cur.entries + 1;
        let tag = auth.key.journal_tag(&cur.chain, index, &id, exp);
        let mut buf = [0u8; JOURNAL_ENTRY_LEN];
        buf[..16].copy_from_slice(&id);
        buf[16..24].copy_from_slice(&exp.to_be_bytes());
        buf[24..].copy_from_slice(&tag);
        f.write_all(&buf).map_err(io)?;
        f.sync_data().map_err(io)?;
        cur.chain = tag;
        cur.entries = index;
        cur.verified_len += JOURNAL_ENTRY_LEN as u64;
        auth.generation
            .fetch_max(cur.snapshot_gen + index, Ordering::AcqRel);
        Ok(())
    }

    /// Every `COMPACT_EVERY` entries: sweeps memory and, when the file holds at least twice as
    /// many rows as there are live identifiers, writes a new snapshot through the c-h3a `flush`
    /// (atomic rename, next generation, checkpoint). The cursor is reset so the next read
    /// takes the full path against the new snapshot.
    fn maybe_compact(&self, cur: &mut JournalCursor, now: u64) -> Result<()> {
        if cur.entries == 0 || !cur.entries.is_multiple_of(COMPACT_EVERY) {
            return Ok(());
        }
        let mut entries = self.memory.lock();
        self.memory.sweep_now(&mut entries, now);
        let rows = cur.snapshot_rows + cur.entries;
        if rows < (entries.len() as u64).saturating_mul(2) {
            return Ok(());
        }
        self.flush(&entries)?;
        drop(entries);
        *cur = JournalCursor::default();
        Ok(())
    }

    /// Keyed commit: lock, incremental reload, check, append, insert, checkpoint, maybe compact.
    fn commit_keyed(
        &self,
        auth: &StoreAuth,
        record_id: [u8; 16],
        expires_at: u64,
        now: u64,
    ) -> Result<()> {
        let _file_lock = self.lock_exclusive()?;
        let mut cur = self.journal.lock().unwrap_or_else(|e| e.into_inner());
        self.reload_keyed(auth, &mut cur)?;
        {
            let mut entries = self.memory.lock();
            let prev = entries.get(&record_id).copied();
            self.memory
                .commit_locked(&mut entries, record_id, expires_at, now)?;
            if let Err(err) = self.append_entry(auth, &mut cur, record_id, expires_at) {
                match prev {
                    Some(p) => entries.insert(record_id, p),
                    None => entries.remove(&record_id),
                };
                return Err(err);
            }
        }
        if let Some(cp) = &auth.checkpoint {
            cp.store(cur.snapshot_gen + cur.entries)?;
        }
        // The entry is durable: a failed compaction is retried at the next threshold and never
        // turns a recorded commit into an error.
        let _ = self.maybe_compact(&mut cur, now);
        Ok(())
    }

    /// Writes `entries` atomically. Keyed store: at the next generation, then records that
    /// generation in the checkpoint. Called only from `with_lock`, after `reload`, so the
    /// generation read here is the file's current one.
    ///
    /// FIX-M4 replaces the full rewrite with an authenticated journal append.
    fn flush(&self, entries: &BTreeMap<[u8; 16], u64>) -> Result<()> {
        let Some(auth) = self.auth.as_ref() else {
            return crate::fsio::write_private_atomic(&self.path, &encode_entries(entries));
        };
        let next = auth
            .generation
            .load(Ordering::Acquire)
            .checked_add(1)
            .ok_or(Error::ReplayStore("record store generation exhausted"))?;
        crate::fsio::write_private_atomic(&self.path, &self.encode_store(entries, next)?)?;
        auth.generation.fetch_max(next, Ordering::AcqRel);
        if let Some(cp) = &auth.checkpoint {
            cp.store(next)?;
        }
        Ok(())
    }

    /// Returns the number of identifiers kept.
    pub fn len(&self) -> usize {
        self.memory.len()
    }

    /// Returns true when no identifier is kept.
    pub fn is_empty(&self) -> bool {
        self.memory.is_empty()
    }

    /// Returns the sidecar file whose operating system lock serialises commits to this store
    /// (`<path>.lock`). It is created on the first commit and never removed by Abri.
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    /// Takes the exclusive cross-process lock of this store, waiting up to 10 s.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when the lock file cannot be opened or locked, and
    /// [`Error::ReplayStore`] when another holder keeps the lock longer than the wait. It never
    /// returns without holding the lock on success.
    pub(crate) fn lock_exclusive(&self) -> Result<StoreLock> {
        let io = |e: std::io::Error| Error::Io(e.kind().to_string());
        let file = open_lock_file(&self.lock_path).map_err(io)?;
        let started = std::time::Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(StoreLock { file }),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if started.elapsed() >= STORE_LOCK_WAIT {
                        return Err(Error::ReplayStore("record store lock timed out"));
                    }
                    std::thread::sleep(STORE_LOCK_POLL);
                }
                Err(std::fs::TryLockError::Error(e)) => return Err(io(e)),
            }
        }
    }

    /// Runs `f` with exclusive cross-process access: takes the store lock, re-reads the file so
    /// every commit made by another process or instance is seen, applies `f` to the entries and
    /// writes them before the lock is released. When `f` or the write fails, the in-memory
    /// entries are restored to their state before `f`, so memory never holds an identifier the
    /// file lacks.
    ///
    /// Lock order: the file lock, then the in-memory mutex. The mutex guard is declared after
    /// the file lock guard, so it drops first.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`FileRecordReplayStore::lock_exclusive`], of the re-read
    /// ([`Error::Io`], [`Error::Format`]), of `f`, and of the write ([`Error::Io`]).
    pub(crate) fn with_lock<T>(
        &self,
        f: impl FnOnce(&mut BTreeMap<[u8; 16], u64>) -> Result<T>,
    ) -> Result<T> {
        let _file_lock = self.lock_exclusive()?;
        self.reload()?;
        let mut entries = self.memory.lock();
        let before = entries.clone();
        let out = match f(&mut entries) {
            Ok(out) => out,
            Err(err) => {
                *entries = before;
                return Err(err);
            }
        };
        if let Err(err) = self.flush(&entries) {
            *entries = before;
            return Err(err);
        }
        Ok(out)
    }
}

impl RecordReplayStore for FileRecordReplayStore {
    /// Re-reads the store file (without the lock and without writing) so a commit made by
    /// another process or instance is seen, then checks memory. [`RecordReplayStore::commit`]
    /// remains the authoritative check: it re-reads under the exclusive lock.
    fn seen(&self, record_id: &[u8; 16], now: u64) -> Result<bool> {
        self.reload()?;
        self.memory.seen(record_id, now)
    }

    fn commit(&self, record_id: [u8; 16], expires_at: u64, now: u64) -> Result<()> {
        match self.auth.as_ref() {
            Some(auth) => self.commit_keyed(auth, record_id, expires_at, now),
            // Legacy unkeyed store: c-m3 full rewrite, unchanged.
            None => self.with_lock(|entries| {
                self.memory
                    .commit_locked(entries, record_id, expires_at, now)
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_store_refuses_a_second_commit_until_expiry_and_when_full() {
        let s = MemoryRecordReplayStore::with_capacity(2);
        s.commit([1; 16], 100, 10).unwrap();
        assert!(s.seen(&[1; 16], 50).unwrap());
        assert_eq!(s.commit([1; 16], 100, 50).unwrap_err(), Error::Replayed);
        s.commit([2; 16], 100, 50).unwrap();
        assert_eq!(
            s.commit([3; 16], 100, 50).unwrap_err(),
            Error::ReplayStore("record replay store full")
        );
        // After expiry the entries are dropped and the space is free again.
        assert!(!s.seen(&[1; 16], 101).unwrap());
        s.commit([3; 16], 300, 101).unwrap();
        let back = MemoryRecordReplayStore::new();
        back.import_at(&s.export(), 200).unwrap(); // import skips rows expired at its clock
        assert!(back.seen(&[3; 16], 200).unwrap());
        assert!(back.import(&[9]).is_err());
    }

    /// FIX-M4: a store of live identifiers is never walked on commit (0.1.3 walked it on
    /// every commit at `replay.rs:151`).
    #[test]
    fn m4_live_store_commits_without_walking_the_map() {
        let s = MemoryRecordReplayStore::with_capacity(1 << 16);
        for i in 0u32..50_000 {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            s.commit(id, 1_000_000, 10).unwrap();
        }
        assert_eq!(
            s.sweep_walks(),
            0,
            "a store with nothing expired must not be walked"
        );
        // Once everything has expired and 1024 commits pass, exactly one walk runs.
        for i in 0u32..1024 {
            let mut id = [0xffu8; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            s.commit(id, 3_000_000, 2_000_000).unwrap();
        }
        assert_eq!(s.sweep_walks(), 1);
        assert_eq!(s.len(), 1024, "only the second loop's identifiers remain");
    }

    #[test]
    fn import_refuses_more_live_entries_than_capacity() {
        let now = crate::identity::unix_now().unwrap();
        let live = now + 86_400;
        let big = MemoryRecordReplayStore::with_capacity(3);
        for id in 1u8..=3 {
            big.commit([id; 16], live, now).unwrap();
        }
        let bytes = big.export();

        // Into an empty store: three live rows do not fit in two.
        let small = MemoryRecordReplayStore::with_capacity(2);
        assert_eq!(
            small.import(&bytes).unwrap_err(),
            Error::Format(OVER_CAPACITY)
        );
        assert!(small.is_empty(), "a refused import must add nothing");
        // The refused store stays usable.
        small.commit([9; 16], live, now).unwrap();

        // Into a non-empty store: one held plus three new exceeds three.
        let held = MemoryRecordReplayStore::with_capacity(3);
        held.commit([7; 16], live, now).unwrap();
        assert_eq!(
            held.import(&bytes).unwrap_err(),
            Error::Format(OVER_CAPACITY)
        );
        assert_eq!(held.len(), 1);

        // Rows already expired do not count: the same file with past expiries imports.
        let old = MemoryRecordReplayStore::with_capacity(3);
        for id in 1u8..=3 {
            old.commit([id; 16], now - 10, now - 20).unwrap();
        }
        let tiny = MemoryRecordReplayStore::with_capacity(1);
        tiny.import(&old.export()).unwrap();
        assert!(tiny.is_empty());
    }

    /// Malformed or truncated input adds nothing, also after the parse was folded into the
    /// insert loop; well-formed input merges by keeping the later expiry.
    #[test]
    fn import_of_malformed_input_adds_nothing_and_merges_by_max_expiry() {
        let s = MemoryRecordReplayStore::new();
        s.commit([1; 16], 100, 10).unwrap();
        s.commit([2; 16], 200, 10).unwrap();
        let wire = s.export();

        let back = MemoryRecordReplayStore::new();
        // Truncated by one byte, and extended by one byte: both rejected, nothing added.
        assert!(back.import(&wire[..wire.len() - 1]).is_err());
        let mut longer = wire.clone();
        longer.push(0);
        assert!(back.import(&longer).is_err());
        assert!(!back.seen(&[1; 16], 50).unwrap());
        assert!(!back.seen(&[2; 16], 50).unwrap());

        // A later expiry already present is kept; a missing entry is added.
        back.commit([1; 16], 500, 10).unwrap();
        back.import_at(&wire, 10).unwrap(); // import skips rows expired at its clock
        assert!(back.seen(&[1; 16], 400).unwrap());
        assert!(back.seen(&[2; 16], 150).unwrap());
    }
}
