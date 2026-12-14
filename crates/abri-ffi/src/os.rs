// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Operating system calls that need unsafe code, kept in this crate by the project's rule that
//! unsafe code lives only here. Used by the C functions of this crate and by the command line
//! tool; not part of the C interface.
//!
//! * [`link_unnamed`] gives an `O_TMPFILE` file a name (Linux), so a verified streamed open is
//!   committed without copying the plaintext; install it with
//!   [`abri::set_unnamed_linker`] through [`install_linker`].
//! * [`install_termination_cleanup`] makes SIGINT, SIGTERM and SIGHUP remove every registered
//!   temporary file ([`abri::fsio::remove_temporary_files`]) before the process ends with the
//!   signal (Linux and macOS).

use std::fs::File;
use std::path::Path;

/// Installs [`link_unnamed`] as the linker of [`abri::FileSink`] where it is available (Linux).
/// Returns true when a linker is in place afterwards.
pub fn install_linker() -> bool {
    #[cfg(target_os = "linux")]
    {
        let _ = abri::set_unnamed_linker(link_unnamed);
        true
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// Links the unnamed file `file` (opened with `O_TMPFILE`) at `path`, which must not exist:
/// `linkat(AT_FDCWD, "/proc/self/fd/<fd>", AT_FDCWD, path, AT_SYMLINK_FOLLOW)`.
///
/// # Errors
///
/// The operating system error; `Unsupported` on other systems.
#[cfg(target_os = "linux")]
pub fn link_unnamed(file: &File, path: &Path) -> std::io::Result<()> {
    use std::ffi::{c_char, c_int, CString};
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;

    extern "C" {
        fn linkat(
            olddirfd: c_int,
            oldpath: *const c_char,
            newdirfd: c_int,
            newpath: *const c_char,
            flags: c_int,
        ) -> c_int;
    }
    const AT_FDCWD: c_int = -100;
    const AT_SYMLINK_FOLLOW: c_int = 0x400;

    let from = CString::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let to = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    // SAFETY: both pointers are valid NUL-terminated strings that outlive the call; linkat reads
    // them and keeps no reference.
    let rc = unsafe {
        linkat(
            AT_FDCWD,
            from.as_ptr(),
            AT_FDCWD,
            to.as_ptr(),
            AT_SYMLINK_FOLLOW,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Not available on this system.
///
/// # Errors
///
/// Always `Unsupported`.
#[cfg(not(target_os = "linux"))]
pub fn link_unnamed(_file: &File, _path: &Path) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod signals {
    use std::ffi::c_int;

    /// Large enough for `sigset_t` on Linux (128 bytes) and macOS (4 bytes).
    #[repr(C, align(8))]
    pub struct SigSet([u64; 16]);

    extern "C" {
        fn sigemptyset(set: *mut SigSet) -> c_int;
        fn sigaddset(set: *mut SigSet, signum: c_int) -> c_int;
        fn pthread_sigmask(how: c_int, set: *const SigSet, old: *mut SigSet) -> c_int;
        fn sigwait(set: *const SigSet, sig: *mut c_int) -> c_int;
        fn raise(sig: c_int) -> c_int;
    }

    #[cfg(target_os = "linux")]
    const SIG_BLOCK: c_int = 0;
    #[cfg(target_os = "linux")]
    const SIG_UNBLOCK: c_int = 1;
    #[cfg(target_os = "macos")]
    const SIG_BLOCK: c_int = 1;
    #[cfg(target_os = "macos")]
    const SIG_UNBLOCK: c_int = 2;
    pub const SIGHUP: c_int = 1;
    pub const SIGINT: c_int = 2;
    pub const SIGTERM: c_int = 15;

    pub fn set_of(signals: &[c_int]) -> SigSet {
        let mut set = SigSet([0; 16]);
        // SAFETY: `set` is a writable buffer at least as large as `sigset_t`.
        unsafe {
            sigemptyset(&mut set);
            for s in signals {
                sigaddset(&mut set, *s);
            }
        }
        set
    }

    /// Blocks the signals of `set` in the calling thread (and in every thread it starts later).
    pub fn block(set: &SigSet) -> std::io::Result<()> {
        // SAFETY: `set` is a valid signal set; the old mask is not requested.
        let rc = unsafe { pthread_sigmask(SIG_BLOCK, set, std::ptr::null_mut()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::from_raw_os_error(rc))
        }
    }

    /// Waits for one of the signals of `set`, which must be blocked.
    pub fn wait(set: &SigSet) -> Option<c_int> {
        let mut sig: c_int = 0;
        // SAFETY: `set` is a valid signal set and `sig` a writable int.
        let rc = unsafe { sigwait(set, &mut sig) };
        (rc == 0).then_some(sig)
    }

    /// Unblocks `set` in this thread and raises `sig` with its default action (termination).
    pub fn reraise(set: &SigSet, sig: c_int) {
        // SAFETY: plain calls with a valid set and signal number.
        unsafe {
            pthread_sigmask(SIG_UNBLOCK, set, std::ptr::null_mut());
            raise(sig);
        }
    }
}

/// Blocks SIGINT, SIGTERM and SIGHUP in the calling thread and starts a thread that waits for
/// them; on the first one it calls `cleanup` (normal code, no signal handler restrictions) and
/// then ends the process with that signal. Call it at the start of `main`, before any other
/// thread exists, so every thread inherits the blocked mask. Does nothing on systems other than
/// Linux and macOS.
///
/// # Errors
///
/// The operating system error when the mask cannot be set or the thread cannot start.
pub fn install_termination_cleanup(cleanup: fn()) -> std::io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use signals::{SIGHUP, SIGINT, SIGTERM};
        let list = [SIGINT, SIGTERM, SIGHUP];
        signals::block(&signals::set_of(&list))?;
        std::thread::Builder::new()
            .name("abri-termination".to_string())
            .spawn(move || {
                let set = signals::set_of(&list);
                if let Some(sig) = signals::wait(&set) {
                    cleanup();
                    signals::reraise(&set, sig);
                    std::process::exit(128 + sig);
                }
            })?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = cleanup;
    Ok(())
}

/// [`install_termination_cleanup`] with [`abri::fsio::remove_temporary_files`].
///
/// # Errors
///
/// As [`install_termination_cleanup`].
pub fn remove_temporary_files_on_termination() -> std::io::Result<()> {
    install_termination_cleanup(|| {
        let _ = abri::fsio::remove_temporary_files();
    })
}
