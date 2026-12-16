// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Sinks of a streamed open: where plaintext waits, unreadable, until the whole stream has been
//! verified.
//!
//! A streamed envelope is authenticated only at its end (the trailer tags and the content
//! signature), so [`crate::Engine::open_stream_into`] stages every decrypted chunk in an
//! [`OpenSink`] and commits the sink only after every check has passed; on any failure the
//! sink is aborted and nothing staged ever becomes visible. Two sinks exist, and the trait is
//! sealed so that no other sink can release plaintext early:
//!
//! * [`FileSink`] stages into a file that has no name: on Linux an `O_TMPFILE` file in the
//!   directory of the target; on other Unix systems a uniquely named file created with mode
//!   0600 and unlinked at once (a terminated process leaves nothing behind in either case);
//!   elsewhere a uniquely named 0600 file removed on abort, on drop and by
//!   [`crate::fsio::remove_temporary_files`]. On commit the verified file is given a temporary
//!   name in the target's directory (by linking the unnamed file when a linker is installed
//!   with [`set_unnamed_linker`], otherwise by copying it into a new 0600 file), synced, and
//!   renamed atomically onto the target.
//! * [`MemorySink`] stages into a zeroizing buffer of bounded size and returns the plaintext only
//!   after the commit.
//!
//! For a seekable input that must go to an arbitrary writer (standard output, a socket), use the
//! two-pass [`crate::Engine::open_stream`] instead: it verifies the whole stream first, then
//! decrypts it again and writes only frames identical to those it verified.

use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use abri_core::Zeroizing;
use abri_envelope::StagingSink;

use crate::error::{Error, Result};
use crate::fsio::{create_private, sync_parent, temporary_sibling, TempRegistration};

mod private {
    pub trait Sealed {}
}

/// A sink that a streamed open may stage plaintext in: [`FileSink`] or [`MemorySink`]. Sealed:
/// only sinks of this crate, whose staged bytes cannot be read before the commit, implement it.
pub trait OpenSink: private::Sealed + StagingSink {
    /// True once every check of the open passed and the plaintext became visible.
    fn is_committed(&self) -> bool;
}

/// Links an unnamed (`O_TMPFILE`) file to a new name: `linkat` of `/proc/self/fd/<fd>` with
/// `AT_SYMLINK_FOLLOW`. It needs a system call that this crate, which contains no unsafe code,
/// cannot make; `abri_ffi::os::link_unnamed` provides it.
pub type UnnamedLinker = fn(&File, &Path) -> std::io::Result<()>;

static LINKER: OnceLock<UnnamedLinker> = OnceLock::new();

/// Installs the linker that [`FileSink`] uses to name its unnamed file on commit (once per
/// process; later calls return false). Without one, the commit copies the verified file into a
/// new file, which costs a second write of the plaintext.
pub fn set_unnamed_linker(linker: UnnamedLinker) -> bool {
    LINKER.set(linker).is_ok()
}

fn sink_io(e: &std::io::Error) -> abri_envelope::Error {
    abri_envelope::Error::Io(e.kind().to_string())
}

/// A bounded buffer that holds the plaintext of a streamed open until the open has verified the
/// whole stream. [`MemorySink::plaintext`] returns nothing before the commit; staging more than
/// the limit fails the open with [`Error::BufferLimit`]. The buffer zeroizes when it grows, is
/// aborted or is dropped.
pub struct MemorySink {
    staged: Zeroizing<Vec<u8>>,
    limit: usize,
    committed: bool,
}

impl core::fmt::Debug for MemorySink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MemorySink")
            .field("limit", &self.limit)
            .field("committed", &self.committed)
            .finish_non_exhaustive()
    }
}

impl MemorySink {
    /// A sink that holds at most `limit` bytes of plaintext.
    pub fn new(limit: usize) -> Self {
        Self {
            staged: Zeroizing::new(Vec::new()),
            limit,
            committed: false,
        }
    }

    /// The buffer limit in bytes.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// The verified plaintext, after the commit; `None` before it and after an abort.
    pub fn plaintext(&self) -> Option<&[u8]> {
        self.committed.then_some(&self.staged[..])
    }

    /// Takes the verified plaintext, after the commit; `None` before it and after an abort.
    pub fn into_plaintext(mut self) -> Option<Zeroizing<Vec<u8>>> {
        self.committed
            .then(|| std::mem::replace(&mut self.staged, Zeroizing::new(Vec::new())))
    }
}

impl private::Sealed for MemorySink {}

impl OpenSink for MemorySink {
    fn is_committed(&self) -> bool {
        self.committed
    }
}

impl StagingSink for MemorySink {
    fn stage(&mut self, plaintext: &[u8]) -> abri_envelope::Result<()> {
        if self.committed {
            return Err(abri_envelope::Error::InvalidArgument(
                "the sink is already committed",
            ));
        }
        let need = self
            .staged
            .len()
            .checked_add(plaintext.len())
            .filter(|n| *n <= self.limit)
            .ok_or(abri_envelope::Error::BufferFull)?;
        if need > self.staged.capacity() {
            // Grow into a new buffer and zeroize the old one, so no copy of staged plaintext is
            // left in freed memory.
            let cap = need.max(self.staged.capacity() * 2).min(self.limit);
            let mut grown = Zeroizing::new(Vec::with_capacity(cap));
            grown.extend_from_slice(&self.staged);
            self.staged = grown;
        }
        self.staged.extend_from_slice(plaintext);
        Ok(())
    }

    fn commit(&mut self) -> abri_envelope::Result<()> {
        self.committed = true;
        Ok(())
    }

    fn abort(&mut self) {
        self.committed = false;
        self.staged = Zeroizing::new(Vec::new());
    }
}

/// How a [`FileSink`] holds its staged plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Staging {
    /// An `O_TMPFILE` file: it never had a name and disappears with the process.
    Unnamed,
    /// A file whose name was removed right after it was created: it disappears with the
    /// process.
    Unlinked,
    /// A uniquely named 0600 file, removed on abort, on drop and by
    /// [`crate::fsio::remove_temporary_files`] (platforms without the two above).
    Named,
}

/// A file that receives the plaintext of a streamed open and appears under its final name only
/// after the open has verified the whole stream (see the module documentation). An existing
/// file of that name is replaced atomically on commit and left untouched otherwise.
pub struct FileSink {
    target: PathBuf,
    file: Option<File>,
    staging: Staging,
    named: Option<TempRegistration>,
    committed: bool,
}

impl core::fmt::Debug for FileSink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FileSink")
            .field("target", &self.target)
            .field("staging", &self.staging)
            .field("committed", &self.committed)
            .finish_non_exhaustive()
    }
}

/// `O_TMPFILE` on the Linux architectures whose value is known here.
#[cfg(target_os = "linux")]
const O_TMPFILE: Option<i32> = if cfg!(any(
    target_arch = "x86_64",
    target_arch = "x86",
    target_arch = "riscv64"
)) {
    Some(0o20200000)
} else if cfg!(any(target_arch = "aarch64", target_arch = "arm")) {
    Some(0o20040000)
} else {
    None
};

impl FileSink {
    /// Prepares a sink for `path`: the staging file is created in the directory of `path` (so
    /// the final rename is atomic), with mode 0600 on Unix.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] when `path` has no file name and [`Error::Io`] when the
    /// staging file cannot be created.
    pub fn create(path: impl AsRef<Path>) -> Result<Self> {
        let target = path.as_ref().to_path_buf();
        if target.file_name().is_none() {
            return Err(Error::InvalidArgument("the output path names no file"));
        }
        let io = |e: std::io::Error| Error::Io(e.kind().to_string());
        #[cfg(target_os = "linux")]
        if let Some(flag) = O_TMPFILE {
            use std::os::unix::fs::OpenOptionsExt;
            let dir = match target.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            let opened = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .mode(0o600)
                .custom_flags(flag)
                .open(dir);
            if let Ok(file) = opened {
                return Ok(Self {
                    target,
                    file: Some(file),
                    staging: Staging::Unnamed,
                    named: None,
                    committed: false,
                });
            }
        }
        let reg = TempRegistration::new(temporary_sibling(&target, "stage"));
        let file = create_private(reg.path()).map_err(io)?;
        #[cfg(unix)]
        if std::fs::remove_file(reg.path()).is_ok() {
            return Ok(Self {
                target,
                file: Some(file),
                staging: Staging::Unlinked,
                named: None,
                committed: false,
            });
        }
        Ok(Self {
            target,
            file: Some(file),
            staging: Staging::Named,
            named: Some(reg),
            committed: false,
        })
    }

    /// The final path.
    pub fn target(&self) -> &Path {
        &self.target
    }

    /// How the staged plaintext is held.
    pub fn staging(&self) -> Staging {
        self.staging
    }

    fn commit_inner(&mut self) -> std::io::Result<()> {
        let mut file = self
            .file
            .take()
            .ok_or_else(|| std::io::Error::other("the sink is closed"))?;
        if let Some(reg) = self.named.take() {
            let path = reg.path().to_path_buf();
            let synced = file.sync_all();
            if synced.is_err() {
                // Same hygiene as abort(): shrink the staged plaintext before the descriptor goes.
                let _ = file.set_len(0);
            }
            drop(file);
            if let Err(e) = synced {
                reg.remove();
                return Err(e);
            }
            if let Err(e) = reg.rename_to(&self.target) {
                // rename_to consumed and dropped the registration; the file is still on disk.
                let _ = std::fs::remove_file(&path);
                return Err(e);
            }
            return sync_parent(&self.target);
        }
        let reg = TempRegistration::new(temporary_sibling(&self.target, "commit"));
        let linked = match (self.staging, LINKER.get()) {
            (Staging::Unnamed, Some(link)) => link(&file, reg.path()).is_ok(),
            _ => false,
        };
        let result = (|| -> std::io::Result<()> {
            if linked {
                file.sync_all()?;
            } else {
                let mut out = create_private(reg.path())?;
                file.seek(SeekFrom::Start(0))?;
                std::io::copy(&mut file, &mut out)?;
                out.sync_all()?;
            }
            Ok(())
        })();
        drop(file);
        if let Err(e) = result {
            reg.remove();
            return Err(e);
        }
        let path = reg.path().to_path_buf();
        if let Err(e) = reg.rename_to(&self.target) {
            let _ = std::fs::remove_file(path);
            return Err(e);
        }
        sync_parent(&self.target)
    }
}

impl private::Sealed for FileSink {}

impl OpenSink for FileSink {
    fn is_committed(&self) -> bool {
        self.committed
    }
}

impl StagingSink for FileSink {
    fn stage(&mut self, plaintext: &[u8]) -> abri_envelope::Result<()> {
        let f = self
            .file
            .as_mut()
            .ok_or(abri_envelope::Error::InvalidArgument("the sink is closed"))?;
        f.write_all(plaintext).map_err(|e| sink_io(&e))
    }

    fn commit(&mut self) -> abri_envelope::Result<()> {
        if self.committed {
            return Err(abri_envelope::Error::InvalidArgument(
                "the sink is already committed",
            ));
        }
        self.commit_inner().map_err(|e| sink_io(&e))?;
        self.committed = true;
        Ok(())
    }

    fn abort(&mut self) {
        // Truncate first so the staged plaintext does not outlive the call in the page cache
        // longer than needed, then drop the descriptor (the unnamed file disappears with it).
        if let Some(f) = self.file.take() {
            let _ = f.set_len(0);
        }
        if let Some(reg) = self.named.take() {
            reg.remove();
        }
    }
}

impl Drop for FileSink {
    fn drop(&mut self) {
        if !self.committed {
            self.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_sink_shows_nothing_before_commit_and_respects_its_limit() {
        let mut s = MemorySink::new(10);
        s.stage(b"hello").unwrap();
        assert!(s.plaintext().is_none());
        assert_eq!(
            s.stage(b"world!").unwrap_err(),
            abri_envelope::Error::BufferFull
        );
        s.stage(b"world").unwrap();
        s.commit().unwrap();
        assert_eq!(s.plaintext().unwrap(), b"helloworld");
        let mut t = MemorySink::new(10);
        t.stage(b"abc").unwrap();
        t.abort();
        assert!(t.into_plaintext().is_none());
    }

    #[test]
    fn file_sink_leaves_no_name_while_staging_and_renames_on_commit() {
        let dir = std::env::temp_dir().join(format!("abri-sink-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("out.bin");
        std::fs::write(&target, b"old").unwrap();
        let mut s = FileSink::create(&target).unwrap();
        s.stage(b"unverified").unwrap();
        // Only the old target is in the directory while staging (Unix).
        #[cfg(unix)]
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        s.commit().unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"unverified");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // An aborted sink leaves the target as it was and nothing else.
        let mut s = FileSink::create(&target).unwrap();
        s.stage(b"forged").unwrap();
        s.abort();
        drop(s);
        assert_eq!(std::fs::read(&target).unwrap(), b"unverified");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        // Dropped without commit: likewise.
        let mut s = FileSink::create(dir.join("never")).unwrap();
        s.stage(b"x").unwrap();
        drop(s);
        assert!(!dir.join("never").exists());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn named_staging_file_is_removed_when_the_commit_rename_fails() {
        let dir = std::env::temp_dir().join(format!("abri-sink-named-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let staging_path = dir.join(".out.bin.stage-test");
        let reg = TempRegistration::new(staging_path.clone());
        let file = create_private(reg.path()).unwrap();
        // The parent of the target does not exist, so the rename in commit fails with NotFound
        // after sync_all has succeeded.
        let target = dir.join("missing-subdir").join("out.bin");
        let mut s = FileSink {
            target,
            file: Some(file),
            staging: Staging::Named,
            named: Some(reg),
            committed: false,
        };
        s.stage(b"verified plaintext").unwrap();
        assert!(staging_path.exists());
        assert!(s.commit().is_err());
        assert!(!s.is_committed());
        // abort() and Drop run as the stream opener would; neither may be needed for cleanup.
        s.abort();
        drop(s);
        assert!(
            !staging_path.exists(),
            "the named staging file must not outlive a failed commit"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
