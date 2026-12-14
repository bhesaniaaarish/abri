// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! A durable replay store: a [`ReplayStore`] that writes its state to a file after every
//! accepted message, so a restarted receiver keeps refusing messages it already accepted.
//!
//! This is the integration point for stream mode in a service that restarts or runs several
//! workers: implement `ReplayStore` over your database (a unique key per window and sequence
//! number gives the atomic commit) or, as here, over a private file. Opening the file again
//! restores the windows.
//!
//! Run with `cargo run --release --example persistent_replay_store -p abri`.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use abri::fsio::write_private_atomic;
use abri::stream::{MemoryReplayStore, ReplayStore, WindowLimits, WindowRef};
use abri_envelope::Error as EnvError;

/// Write-through store: the memory store answers, the file makes the answer survive a restart.
struct FileReplayStore {
    path: PathBuf,
    inner: MemoryReplayStore,
    // One writer at a time, so the file always holds a state that a commit completed.
    write: Mutex<()>,
}

impl FileReplayStore {
    fn open(path: impl AsRef<Path>) -> Result<Self, EnvError> {
        let path = path.as_ref().to_path_buf();
        let inner = match std::fs::read(&path) {
            Ok(bytes) => MemoryReplayStore::import(&bytes)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => MemoryReplayStore::new(),
            Err(_) => return Err(EnvError::Store("replay file unreadable")),
        };
        Ok(Self {
            path,
            inner,
            write: Mutex::new(()),
        })
    }
}

impl ReplayStore for FileReplayStore {
    fn check(&self, window: &WindowRef, seq: u64) -> Result<(), EnvError> {
        self.inner.check(window, seq)
    }

    fn commit(
        &self,
        window: &WindowRef,
        seq: u64,
        len: u64,
        limits: &WindowLimits,
    ) -> Result<(), EnvError> {
        let _guard = self.write.lock().unwrap_or_else(|e| e.into_inner());
        self.inner.commit(window, seq, len, limits)?;
        // Persist before the message is released to the application. If the write fails, the
        // message is refused: the safe direction.
        write_private_atomic(&self.path, &self.inner.export())
            .map_err(|_| EnvError::Store("replay file not writable"))
    }
}

fn main() -> Result<(), EnvError> {
    println!("== persistent_replay_store ==");
    let dir = std::env::temp_dir().join(format!("abri-replay-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|_| EnvError::Store("temp dir"))?;
    let path = dir.join("replay.bin");
    let window = WindowRef {
        session: [7; 16],
        window_id: 1,
    };
    let limits = WindowLimits::default();

    let store = FileReplayStore::open(&path)?;
    store.commit(&window, 1, 100, &limits)?;
    store.commit(&window, 2, 100, &limits)?;
    println!(
        "1. two messages accepted; sequence 2 again is refused: {}",
        store.commit(&window, 2, 100, &limits).is_err()
    );

    drop(store);
    let restarted = FileReplayStore::open(&path)?;
    println!(
        "2. after a restart, sequence 1 is still refused: {}",
        restarted.check(&window, 1).is_err()
    );
    println!(
        "3. a new sequence number is accepted: {}",
        restarted.commit(&window, 3, 100, &limits).is_ok()
    );
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}
