// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! File, stream, hexadecimal and time helpers.

use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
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

/// The refusal for an input above `limit`, with the flag that raises it.
fn too_large(what: &str, limit: u64) -> CliError {
    CliError::Io(format!(
        "{what}: input is larger than the limit of {} bytes (raise it with --max-envelope-mib)",
        thousands(usize::try_from(limit).unwrap_or(usize::MAX))
    ))
}

/// Reads a whole file, or standard input when `path` is `-`, and refuses more than `limit`
/// bytes. A file is measured before it is read, so an oversized file costs no memory.
pub fn read_input_limited(path: &str, limit: u64) -> CliResult<Vec<u8>> {
    if path == "-" {
        let mut buf = Vec::new();
        std::io::stdin()
            .lock()
            .take(limit + 1)
            .read_to_end(&mut buf)
            .map_err(|e| io_err("standard input", &e))?;
        if buf.len() as u64 > limit {
            return Err(too_large(path, limit));
        }
        return Ok(buf);
    }
    let f = fs::File::open(path).map_err(|e| io_err(path, &e))?;
    read_limited_from(f, path, limit)
}

/// Reads the already opened file `f` (named `path` in messages) from its current offset to the
/// end, and refuses more than `limit` bytes. A regular file is measured before it is read, so an
/// oversized file costs no memory; the read is capped in any case.
pub fn read_limited_from(f: fs::File, path: &str, limit: u64) -> CliResult<Vec<u8>> {
    if let Ok(meta) = f.metadata() {
        if meta.is_file() && meta.len() > limit {
            return Err(too_large(path, limit));
        }
    }
    let mut buf = Vec::new();
    f.take(limit + 1)
        .read_to_end(&mut buf)
        .map_err(|e| io_err(path, &e))?;
    if buf.len() as u64 > limit {
        return Err(too_large(path, limit));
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

/// Moves the finished temporary file of `reg` to `target`. With `overwrite` an existing file
/// is replaced atomically; without it the publish fails, atomically and with nothing left
/// behind, when `target` exists, however late it appeared. The temporary file is removed on
/// every failure.
fn publish(
    reg: abri::fsio::TempRegistration,
    target: &Path,
    path: &str,
    overwrite: bool,
) -> CliResult {
    let tmp = reg.path().to_path_buf();
    let published = if overwrite {
        reg.rename_to(target)
    } else {
        reg.publish_new(target)
    };
    if let Err(e) = published {
        let _ = fs::remove_file(&tmp);
        if !overwrite && e.kind() == std::io::ErrorKind::AlreadyExists {
            return Err(usage(format!("{path} exists; use --force to overwrite it")));
        }
        return Err(io_err(path, &e));
    }
    Ok(())
}

/// Writes a file through a uniquely named temporary sibling and a rename. With `private` the
/// file has mode 0600 on Unix from its creation. Without `overwrite` an existing file is an
/// error, checked atomically at publication. The temporary file is removed on every failure
/// and on SIGINT or SIGTERM.
pub fn write_file(path: &str, bytes: &[u8], private: bool, overwrite: bool) -> CliResult {
    let target = Path::new(path);
    // Fast, non-authoritative check: saves the work when the file is already there.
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
    publish(reg, target, path, overwrite)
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
    overwrite: bool,
}

impl Staged {
    /// Creates the temporary file next to `path` (mode 0600 on Unix when `private`). Without
    /// `overwrite` an existing `path` is an error, here and again atomically at [`Self::commit`].
    pub fn create(path: &str, private: bool, overwrite: bool) -> CliResult<Self> {
        // Fast, non-authoritative check; `commit` makes the binding one.
        if !overwrite && Path::new(path).exists() {
            return Err(usage(format!("{path} exists; use --force to overwrite it")));
        }
        let (reg, f) = create_temporary(Path::new(path), private).map_err(|e| io_err(path, &e))?;
        Ok(Self {
            file: Some(std::io::BufWriter::with_capacity(1 << 20, f)),
            reg: Some(reg),
            target: path.to_string(),
            overwrite,
        })
    }

    /// Flushes, syncs and publishes the file under its final name (without `overwrite`, only
    /// if that name still does not exist); on failure the temporary file is removed.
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
        publish(reg, Path::new(&self.target), &self.target, self.overwrite)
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

/// Layout of an envelope file, read from its fixed bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeKind {
    /// Outer version [`abri::ENVELOPE_VERSION`] at offset 0 and inner header version
    /// `RECORD_VERSION` at offset 9 (after the record and header length prefixes).
    Bytes,
    /// Outer version [`abri::STREAM_ENVELOPE_VERSION`] at offset 0 and inner header version
    /// `STREAM_RECORD_VERSION` at offset 5 (after the header length prefix).
    Stream,
    /// Neither layout: too short, an unknown version, or an inner version that does not match.
    Neither,
}

/// A regular file opened once, classified, and rewound to offset 0.
pub struct Classified {
    /// The open file, at offset 0. The caller reads it; the path is not opened again.
    pub file: fs::File,
    /// The layout its first bytes show.
    pub kind: EnvelopeKind,
    /// Its size in bytes when it was opened.
    pub len: u64,
}

/// Number of leading bytes needed to tell the two layouts apart.
const CLASSIFY_PREFIX: usize = 10;

/// Opens the regular file `path` once and classifies it by its fixed bytes: the outer version
/// at offset 0 and the inner header version behind the length prefixes. Neither layout has a
/// magic; bytes 1 to 8 are length prefixes and are not compared.
///
/// Returns `Ok(None)` without opening anything for standard input (`-`) and for a path that is
/// not a regular file (a pipe or a device), since peeking would consume bytes the reader
/// needs; the caller then reads it once through the streaming path.
///
/// # Errors
///
/// An input or output error when the file cannot be opened, measured, read or rewound.
pub fn open_classified(path: &str) -> CliResult<Option<Classified>> {
    if path == "-" {
        return Ok(None);
    }
    // `stat` first, so that a pipe or a device is never opened (and never drained) here.
    match fs::metadata(path) {
        Ok(m) if m.is_file() => {}
        Ok(_) => return Ok(None),
        Err(e) => return Err(io_err(path, &e)),
    }
    let mut file = fs::File::open(path).map_err(|e| io_err(path, &e))?;
    let meta = file.metadata().map_err(|e| io_err(path, &e))?;
    if !meta.is_file() {
        return Err(CliError::Io(format!(
            "{path}: replaced by something other than a regular file while it was opened"
        )));
    }
    let mut b = [0u8; CLASSIFY_PREFIX];
    let mut n = 0;
    while n < b.len() {
        match file.read(&mut b[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(io_err(path, &e)),
        }
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|e| io_err(path, &e))?;
    let kind = if n >= 10
        && b[0] == abri::ENVELOPE_VERSION
        && b[9] == abri_envelope::record::RECORD_VERSION
    {
        EnvelopeKind::Bytes
    } else if n >= 6
        && b[0] == abri::STREAM_ENVELOPE_VERSION
        && b[5] == abri_envelope::STREAM_RECORD_VERSION
    {
        EnvelopeKind::Stream
    } else {
        EnvelopeKind::Neither
    };
    Ok(Some(Classified {
        file,
        kind,
        len: meta.len(),
    }))
}

/// The refusal for a file whose first bytes match neither envelope layout.
pub fn not_an_envelope(path: &str) -> CliError {
    CliError::Crypto(format!(
        "not an Abri envelope: the first bytes match neither the byte layout nor the streamed \
         layout ({path})"
    ))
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

    /// A file that appears at the target after the existence check, while output is being
    /// staged, is neither replaced nor followed by an empty file; the temporary is removed.
    #[test]
    fn staged_commit_without_force_never_replaces_a_late_file() {
        use std::io::Write as _;
        let dir = std::env::temp_dir().join(format!("abri-cli-l5-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("out.abri");
        let path = target.to_str().unwrap().to_string();

        let mut staged = Staged::create(&path, false, false).unwrap();
        staged.write_all(b"ours").unwrap();
        // Another process creates the target after the check in `create`.
        std::fs::write(&target, b"theirs").unwrap();
        let err = staged.commit().unwrap_err();
        assert!(matches!(err, crate::error::CliError::Usage(_)));
        assert_eq!(std::fs::read(&target).unwrap(), b"theirs");
        // Only the late file remains: no temporary sibling, no placeholder.
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

        // With overwrite the late file is replaced, as before.
        let mut staged = Staged::create(&path, false, true).unwrap();
        staged.write_all(b"ours").unwrap();
        staged.commit().unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"ours");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
