// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! File, stream, hexadecimal and time helpers.

use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use abri_core::Zeroizing;

use crate::error::{usage, CliError, CliResult};

/// Largest input accepted from a file or a stream when no envelope limit applies (1 GiB).
pub const MAX_INPUT: u64 = 1 << 30;

/// Writes formatted text to standard output. A closed pipe (for example `abri intents | head`)
/// ends the program with exit code 3 and one line on standard error, never a panic.
pub fn out_text(args: std::fmt::Arguments<'_>) {
    let mut out = std::io::stdout().lock();
    if let Err(e) = out.write_fmt(args) {
        let what = if e.kind() == std::io::ErrorKind::BrokenPipe {
            "broken pipe".to_string()
        } else {
            e.kind().to_string()
        };
        eprintln!("abri: standard output: {what}");
        std::process::exit(i32::from(crate::error::EXIT_IO));
    }
}

/// Writes formatted text to standard error. A warning is advice, never the result of a command,
/// so a closed or failing standard error is ignored: it neither panics nor changes the exit code.
pub fn warn_text(args: std::fmt::Arguments<'_>) {
    let mut err = std::io::stderr().lock();
    let _ = err.write_fmt(args);
}

fn io_err(path: &str, e: &std::io::Error) -> CliError {
    CliError::Io(format!("{path}: {}", e.kind()))
}

/// Reads a whole file, or standard input when `path` is `-`, up to [`MAX_INPUT`].
pub fn read_input(path: &str) -> CliResult<Vec<u8>> {
    read_input_limited(path, MAX_INPUT)
}

/// Reads a whole file, or standard input when `path` is `-`, and refuses more than `limit`
/// bytes. A file is measured before it is read, so an oversized file costs no memory.
pub fn read_input_limited(path: &str, limit: u64) -> CliResult<Vec<u8>> {
    let too_large = |what: &str| {
        CliError::Io(format!(
            "{what}: input is larger than the limit of {} bytes (raise it with --max-envelope-mib)",
            thousands(usize::try_from(limit).unwrap_or(usize::MAX))
        ))
    };
    let mut buf = Vec::new();
    if path == "-" {
        std::io::stdin()
            .lock()
            .take(limit + 1)
            .read_to_end(&mut buf)
            .map_err(|e| io_err("standard input", &e))?;
    } else {
        let f = fs::File::open(path).map_err(|e| io_err(path, &e))?;
        if let Ok(meta) = f.metadata() {
            if meta.is_file() && meta.len() > limit {
                return Err(too_large(path));
            }
        }
        f.take(limit + 1)
            .read_to_end(&mut buf)
            .map_err(|e| io_err(path, &e))?;
    }
    if buf.len() as u64 > limit {
        return Err(too_large(path));
    }
    Ok(buf)
}

/// Reads a whole file or standard input into a zeroizing buffer.
pub fn read_secret_input(path: &str) -> CliResult<Zeroizing<Vec<u8>>> {
    read_input(path).map(Zeroizing::new)
}

/// Writes `bytes` to `path`, or to standard output when `path` is `-`. An existing file is
/// replaced.
pub fn write_output(path: &str, bytes: &[u8], private: bool) -> CliResult {
    if path == "-" {
        let mut out = std::io::stdout().lock();
        out.write_all(bytes)
            .and_then(|()| out.flush())
            .map_err(|e| io_err("standard output", &e))
    } else {
        write_file(path, bytes, private, true)
    }
}

/// Creates a uniquely named temporary sibling of `target` for writing (mode 0600 on Unix when
/// `private`), registered so that the termination handler removes it on SIGINT or SIGTERM.
fn create_temporary(
    target: &Path,
    private: bool,
) -> std::io::Result<(abri::fsio::TempRegistration, fs::File)> {
    let reg = abri::fsio::TempRegistration::new(abri::fsio::temporary_sibling(target, "tmp"));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let f = opts.open(reg.path())?;
    Ok((reg, f))
}

/// Writes a file through a uniquely named temporary sibling and a rename. With `private` the
/// file has mode 0600 on Unix from its creation. Without `overwrite` an existing file is an
/// error. The temporary file is removed on every failure and on SIGINT or SIGTERM.
pub fn write_file(path: &str, bytes: &[u8], private: bool, overwrite: bool) -> CliResult {
    let target = Path::new(path);
    if !overwrite && target.exists() {
        return Err(usage(format!("{path} exists; use --force to overwrite it")));
    }
    let (reg, mut f) = create_temporary(target, private).map_err(|e| io_err(path, &e))?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = written {
        reg.remove();
        return Err(io_err(path, &e));
    }
    let tmp = reg.path().to_path_buf();
    if let Err(e) = reg.rename_to(target) {
        let _ = fs::remove_file(&tmp);
        return Err(io_err(path, &e));
    }
    Ok(())
}

/// Lower-case hexadecimal.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[usize::from(b >> 4)] as char);
        s.push(DIGITS[usize::from(b & 15)] as char);
    }
    s
}

/// Decodes hexadecimal text; returns `None` for odd length or a non-hex digit.
pub fn unhex(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(b.len() / 2));
    for p in b.chunks(2) {
        let hi = (p[0] as char).to_digit(16)?;
        let lo = (p[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

/// Current Unix time in seconds.
pub fn now() -> CliResult<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| CliError::Io("the system clock is unavailable".to_string()))
}

/// Formats Unix seconds as `YYYY-MM-DD HH:MM:SS UTC`.
pub fn utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil date from a day count (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Formats an integer with thousands separators.
pub fn thousands(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A file written through a uniquely named temporary sibling that replaces the target only on
/// [`Staged::commit`]; the temporary file is removed when dropped without a commit, when the
/// commit fails, and on SIGINT or SIGTERM. Used for the output of a streamed seal (ciphertext);
/// the plaintext of a streamed open goes through [`abri::FileSink`] instead, which never gives
/// unverified plaintext a name.
pub struct Staged {
    file: Option<std::io::BufWriter<fs::File>>,
    reg: Option<abri::fsio::TempRegistration>,
    target: String,
}

impl Staged {
    /// Creates the temporary file next to `path` (mode 0600 on Unix when `private`). Without
    /// `overwrite` an existing `path` is an error.
    pub fn create(path: &str, private: bool, overwrite: bool) -> CliResult<Self> {
        if !overwrite && Path::new(path).exists() {
            return Err(usage(format!("{path} exists; use --force to overwrite it")));
        }
        let (reg, f) = create_temporary(Path::new(path), private).map_err(|e| io_err(path, &e))?;
        Ok(Self {
            file: Some(std::io::BufWriter::with_capacity(1 << 20, f)),
            reg: Some(reg),
            target: path.to_string(),
        })
    }

    /// Flushes, syncs and renames the file to its final name; on failure the temporary file is
    /// removed.
    pub fn commit(mut self) -> CliResult {
        let f = self.file.take().expect("not committed twice");
        let reg = self.reg.take().expect("not committed twice");
        let synced = f
            .into_inner()
            .map_err(|e| e.into_error())
            .and_then(|f| f.sync_all());
        if let Err(e) = synced {
            reg.remove();
            return Err(io_err(&self.target, &e));
        }
        let tmp = reg.path().to_path_buf();
        if let Err(e) = reg.rename_to(Path::new(&self.target)) {
            let _ = fs::remove_file(&tmp);
            return Err(io_err(&self.target, &e));
        }
        Ok(())
    }
}

impl Write for Staged {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.file.as_mut().expect("open").write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.as_mut().expect("open").flush()
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        self.file = None;
        if let Some(reg) = self.reg.take() {
            reg.remove();
        }
    }
}

/// Opens the regular file `path` as a buffered, seekable reader; `None` for standard input, a
/// pipe, a device or an unreadable path.
pub fn open_seekable(path: &str) -> Option<std::io::BufReader<fs::File>> {
    if path == "-" {
        return None;
    }
    let f = fs::File::open(path).ok()?;
    f.metadata()
        .ok()
        .filter(|m| m.is_file())
        .map(|_| std::io::BufReader::with_capacity(1 << 20, f))
}

/// Opens `path` (or standard input for `-`) as a reader that is not read into memory.
pub fn open_reader(path: &str) -> CliResult<Box<dyn Read>> {
    if path == "-" {
        Ok(Box::new(std::io::BufReader::with_capacity(
            1 << 20,
            std::io::stdin(),
        )))
    } else {
        let f = fs::File::open(path).map_err(|e| io_err(path, &e))?;
        Ok(Box::new(std::io::BufReader::with_capacity(1 << 20, f)))
    }
}

/// Returns the size of the regular file `path`, or `None` for standard input, a pipe or an
/// unreadable path.
pub fn file_len(path: &str) -> Option<u64> {
    if path == "-" {
        return None;
    }
    fs::metadata(path)
        .ok()
        .filter(|m| m.is_file())
        .map(|m| m.len())
}

/// Returns the first byte of the file `path`, or `None` when it is empty or unreadable.
pub fn first_byte_of(path: &str) -> Option<u8> {
    let mut f = fs::File::open(path).ok()?;
    let mut b = [0u8; 1];
    (f.read(&mut b).ok()? == 1).then_some(b[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip_and_rejects() {
        assert_eq!(hex(&[0, 1, 0xab, 0xff]), "0001abff");
        assert_eq!(&unhex("0001abff").unwrap()[..], &[0, 1, 0xab, 0xff]);
        assert!(unhex("abc").is_none());
        assert!(unhex("zz").is_none());
    }

    #[test]
    fn dates_and_numbers() {
        assert_eq!(utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc(1_767_225_600), "2026-01-01 00:00:00 UTC");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00:00 UTC");
        assert_eq!(thousands(1), "1");
        assert_eq!(thousands(1281), "1,281");
        assert_eq!(thousands(1_000_000), "1,000,000");
    }
}
