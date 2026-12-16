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
use std::sync::Mutex;

use abri_core::{Decoder, Encoder};

use crate::error::{Error, Result};

/// Default largest number of record identifiers a [`MemoryRecordReplayStore`] keeps: 2^20.
pub const DEFAULT_RECORD_STORE_CAPACITY: usize = 1 << 20;

/// Format version of [`MemoryRecordReplayStore::export`].
const STORE_VERSION: u8 = 1;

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
}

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

    /// Adds the identifiers of [`MemoryRecordReplayStore::export`] to the store.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] for malformed input; nothing is added then.
    pub fn import(&self, bytes: &[u8]) -> Result<()> {
        let mut d = Decoder::new(bytes);
        if d.get_u8()? != STORE_VERSION {
            return Err(Error::Format("unknown record store version"));
        }
        let n = d.get_u32()? as usize;
        if n.saturating_mul(24) != d.remaining() {
            return Err(Error::Format("record store length"));
        }
        let mut read = Vec::with_capacity(n);
        for _ in 0..n {
            let mut id = [0u8; 16];
            for b in &mut id {
                *b = d.get_u8()?;
            }
            read.push((id, d.get_u64()?));
        }
        d.end()?;
        let mut entries = self.lock();
        for (id, exp) in read {
            let e = entries.entry(id).or_insert(exp);
            *e = (*e).max(exp);
        }
        Ok(())
    }

    /// The commit under the lock, shared with [`FileRecordReplayStore`].
    fn commit_locked(
        &self,
        entries: &mut BTreeMap<[u8; 16], u64>,
        record_id: [u8; 16],
        expires_at: u64,
        now: u64,
    ) -> Result<()> {
        entries.retain(|_, exp| *exp >= now);
        if entries.contains_key(&record_id) {
            return Err(Error::Replayed);
        }
        if entries.len() >= self.capacity {
            return Err(Error::ReplayStore("record replay store full"));
        }
        entries.insert(record_id, expires_at);
        Ok(())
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
#[derive(Debug)]
pub struct FileRecordReplayStore {
    path: PathBuf,
    lock_path: PathBuf,
    memory: MemoryRecordReplayStore,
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

    /// Like [`FileRecordReplayStore::open`], keeping at most `capacity` identifiers.
    ///
    /// # Errors
    ///
    /// See [`FileRecordReplayStore::open`].
    pub fn open_with_capacity(path: impl AsRef<Path>, capacity: usize) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let lock_path = lock_path_for(&path);
        let store = Self {
            path,
            lock_path,
            memory: MemoryRecordReplayStore::with_capacity(capacity),
        };
        // The store file is replaced by rename, so this unlocked read sees a whole version.
        store.reload()?;
        Ok(store)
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

    /// Re-reads the store file and merges it into memory (identifiers are only added, keeping
    /// the later expiry). A missing file is an empty store.
    ///
    /// FIX-H3 replaces the `import` call with its authenticated, generation-checked import.
    fn reload(&self) -> Result<()> {
        match std::fs::read(&self.path) {
            Ok(bytes) => self.memory.import(&bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::Io(e.kind().to_string())),
        }
    }

    /// Writes `entries` to the store file atomically.
    ///
    /// FIX-M4 replaces this full rewrite with a journal append.
    fn flush(&self, entries: &BTreeMap<[u8; 16], u64>) -> Result<()> {
        crate::fsio::write_private_atomic(&self.path, &encode_entries(entries))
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
        self.with_lock(|entries| {
            self.memory
                .commit_locked(entries, record_id, expires_at, now)
        })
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
        back.import(&s.export()).unwrap();
        assert!(back.seen(&[3; 16], 200).unwrap());
        assert!(back.import(&[9]).is_err());
    }
}
