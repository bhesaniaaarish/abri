// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Private, atomic file writes for key material, unique temporary names, and the registry of
//! named temporary files that a termination handler removes.
//!
//! Every temporary file that this crate (and the command line tool) creates under a name is
//! registered here for as long as the name exists, so a process that receives SIGINT or SIGTERM
//! can remove them all with [`remove_temporary_files`] before it exits (the command line tool
//! installs such a handler). Temporary names carry the process identifier, a per-process
//! counter and 64 random bits, so threads and processes never collide.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use crate::error::{Error, Result};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static LIVE: Mutex<Vec<(u64, PathBuf)>> = Mutex::new(Vec::new());

fn live() -> std::sync::MutexGuard<'static, Vec<(u64, PathBuf)>> {
    LIVE.lock().unwrap_or_else(|e| e.into_inner())
}

/// A registered temporary name: while it lives, [`remove_temporary_files`] removes the file;
/// dropping it only forgets the name (the owner removes or renames the file itself).
#[derive(Debug)]
pub struct TempRegistration {
    id: u64,
    path: PathBuf,
    active: bool,
}

impl TempRegistration {
    /// Registers `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = path.into();
        live().push((id, path.clone()));
        Self {
            id,
            path,
            active: true,
        }
    }

    /// The registered path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Renames the registered file to `target` and forgets the name.
    ///
    /// The registry lock is not held across the rename, so a rename that blocks (for example
    /// on a stalled mount) does not stall the termination handler or other threads. A handler
    /// that runs concurrently either removes the temporary file before the rename (the rename
    /// then fails with `NotFound` and `target` is untouched) or finds the file already renamed
    /// (its removal of the temporary name fails and nothing is removed). It never touches
    /// `target`.
    ///
    /// # Errors
    ///
    /// The error of the rename. The registration is consumed either way, so on error the name
    /// is forgotten and the file is left in place: the caller must remove it (copy the path
    /// with [`TempRegistration::path`] before calling).
    pub fn rename_to(mut self, target: &Path) -> std::io::Result<()> {
        std::fs::rename(&self.path, target)?;
        live().retain(|(id, _)| *id != self.id);
        self.active = false;
        Ok(())
    }

    /// Publishes the registered file under `target` only if `target` does not exist, and
    /// forgets the name. The file is hard-linked to `target` (which never replaces an existing
    /// file) and the temporary name is removed; on a file system without hard links the name
    /// is claimed with an exclusive create and the file renamed over the claim. Every step runs
    /// while no termination handler can run its removal in between.
    ///
    /// # Errors
    ///
    /// [`std::io::ErrorKind::AlreadyExists`] when `target` exists, or the error of the link,
    /// the claim or the rename; the name stays registered and the temporary file is kept, and
    /// no file is left at `target` by this call.
    pub fn publish_new(mut self, target: &Path) -> std::io::Result<()> {
        let mut list = live();
        let published = match std::fs::hard_link(&self.path, target) {
            Ok(()) => {
                // The data is now reachable under `target`; a failure to drop the temporary
                // name only leaves a hidden sibling, never a wrong output.
                let _ = std::fs::remove_file(&self.path);
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e),
            Err(_) => match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(target)
            {
                Ok(claim) => {
                    drop(claim);
                    match std::fs::rename(&self.path, target) {
                        Ok(()) => Ok(()),
                        Err(e) => {
                            // The claim is ours and empty: remove it so no residue remains.
                            let _ = std::fs::remove_file(target);
                            Err(e)
                        }
                    }
                }
                Err(e) => Err(e),
            },
        };
        if published.is_ok() {
            list.retain(|(id, _)| *id != self.id);
            self.active = false;
        }
        published
    }

    /// Removes the file and forgets the name.
    pub fn remove(self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for TempRegistration {
    fn drop(&mut self) {
        if self.active {
            live().retain(|(id, _)| *id != self.id);
        }
    }
}

/// Removes every registered temporary file and returns how many were removed. Meant for a
/// termination handler (a thread that waits for SIGINT and SIGTERM), not for normal use.
pub fn remove_temporary_files() -> usize {
    remove_registered(None)
}

/// One registered temporary file: its registration identifier and path.
type Live = (u64, PathBuf);

fn remove_registered(under: Option<&Path>) -> usize {
    // Take the matching names under the lock, then unlink them with the lock released, so a
    // removal that blocks on a stalled mount does not hold up registrations, renames or drops
    // in other threads.
    let taken: Vec<Live> = {
        let mut list = live();
        let (take, keep): (Vec<Live>, Vec<Live>) = std::mem::take(&mut *list)
            .into_iter()
            .partition(|(_, p)| !under.is_some_and(|d| !p.starts_with(d)));
        *list = keep;
        take
    };
    taken
        .iter()
        .filter(|(_, p)| std::fs::remove_file(p).is_ok())
        .count()
}

/// Returns a fresh temporary name beside `target`: `.<file name>.abri-<tag>-<pid>-<n>-<random>`,
/// hidden, in the same directory (so a rename to `target` is atomic).
pub fn temporary_sibling(target: &Path, tag: &str) -> PathBuf {
    let mut r = [0u8; 8];
    // A failing generator leaves the counter and process identifier, which are still unique
    // within one host.
    let _ = getrandom::fill(&mut r);
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let unique = format!(
        ".{name}.abri-{tag}-{}-{}-{}",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed),
        crate::hex(&r)
    );
    match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(unique),
        _ => PathBuf::from(unique),
    }
}

/// Creates `path` for writing, failing when it exists, with mode 0600 on Unix.
pub(crate) fn create_private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Makes a rename in the directory of `path` durable (Unix; elsewhere a no-op).
pub(crate) fn sync_parent(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        std::fs::File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Writes `bytes` to `path` through a uniquely named temporary sibling file and a rename, so
/// that a crash or a full disk never destroys an existing copy, and concurrent writers of one
/// name (threads or processes) never disturb each other: the last rename wins. On Unix the file
/// is created with mode 0600, `sync_all` is called before the rename and the directory is synced
/// after it. On other platforms no owner-only access control list is set: protect the directory
/// instead.
///
/// # Errors
///
/// Returns [`Error::Io`] when the temporary file cannot be created, written or renamed; the
/// temporary file is then removed (only this call's own file).
pub fn write_private_atomic(path: impl AsRef<Path>, bytes: &[u8]) -> Result<()> {
    let path = path.as_ref();
    let io = |e: std::io::Error| Error::Io(e.kind().to_string());
    let tmp = TempRegistration::new(temporary_sibling(path, "tmp"));
    let mut f = match create_private(tmp.path()) {
        Ok(f) => f,
        // Nothing was created under this name: do not remove anything.
        Err(e) => return Err(io(e)),
    };
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = written {
        tmp.remove();
        return Err(io(e));
    }
    let tmp_path = tmp.path().to_path_buf();
    if let Err(e) = tmp.rename_to(path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(io(e));
    }
    sync_parent(path).map_err(io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_atomically_with_owner_only_mode() {
        let dir = std::env::temp_dir().join(format!("abri-fsio-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("k.id");
        write_private_atomic(&f, b"one").unwrap();
        write_private_atomic(&f, b"two").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"two");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        // Only the target remains.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Concurrent writes of one name from several threads all succeed and leave one file.
    #[test]
    fn concurrent_writers_of_one_name_do_not_collide() {
        let dir = std::env::temp_dir().join(format!("abri-fsio-mt-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = std::sync::Arc::new(dir.join("bank.id"));
        let handles: Vec<_> = (0..8u8)
            .map(|t| {
                let f = f.clone();
                std::thread::spawn(move || {
                    for _ in 0..50 {
                        write_private_atomic(&*f, &[t; 100]).unwrap();
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let v = std::fs::read(&*f).unwrap();
        assert_eq!(v.len(), 100);
        assert!(v.iter().all(|b| *b == v[0]));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn registered_names_are_removed_by_the_handler_and_forgotten_after_rename() {
        let dir = std::env::temp_dir().join(format!("abri-fsio-reg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = TempRegistration::new(temporary_sibling(&dir.join("a"), "t"));
        std::fs::write(a.path(), b"x").unwrap();
        let b = TempRegistration::new(temporary_sibling(&dir.join("b"), "t"));
        std::fs::write(b.path(), b"y").unwrap();
        b.rename_to(&dir.join("b")).unwrap();
        assert_eq!(remove_registered(Some(&dir)), 1);
        assert!(!a.path().exists());
        assert_eq!(std::fs::read(dir.join("b")).unwrap(), b"y");
        drop(a);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A rename does not wait for the registry lock (a termination handler holding it, or
    /// blocked while holding it, must not stall renames).
    #[test]
    fn rename_does_not_wait_for_the_registry_lock() {
        let dir = std::env::temp_dir().join(format!("abri-fsio-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("t");
        let r = TempRegistration::new(temporary_sibling(&target, "t"));
        std::fs::write(r.path(), b"z").unwrap();
        let guard = live();
        let t2 = target.clone();
        let h = std::thread::spawn(move || r.rename_to(&t2).unwrap());
        let start = std::time::Instant::now();
        while !target.exists() && start.elapsed() < std::time::Duration::from_secs(5) {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let renamed = target.exists();
        drop(guard);
        h.join().unwrap();
        assert!(renamed, "rename waited for the registry lock");
        assert_eq!(std::fs::read(&target).unwrap(), b"z");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
