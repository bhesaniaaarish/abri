// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Streaming seal and open of inputs of several hundred MiB, generated on the fly and never
//! stored, with a check that peak memory stays far below the input size.

use std::io::{Read, Write};

use abri::{Engine, Expect, Identity, Profile};

/// Deterministic pseudo-random bytes, `len` of them.
struct Gen {
    left: u64,
    state: u64,
}

impl Gen {
    fn new(len: u64, seed: u64) -> Self {
        Self {
            left: len,
            state: seed,
        }
    }
}

impl Read for Gen {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = (self.left as usize).min(buf.len());
        for b in &mut buf[..n] {
            self.state = self
                .state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (self.state >> 56) as u8;
        }
        self.left -= n as u64;
        Ok(n)
    }
}

/// A writer that keeps only an FNV-1a style digest and the length.
#[derive(Default)]
struct Hasher {
    h: u64,
    len: u64,
}

impl Hasher {
    fn new() -> Self {
        Self {
            h: 0xcbf29ce484222325,
            len: 0,
        }
    }
}

impl Write for Hasher {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        for b in buf {
            self.h = (self.h ^ u64::from(*b)).wrapping_mul(0x100000001b3);
        }
        self.len += buf.len() as u64;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn digest_of(len: u64, seed: u64) -> u64 {
    let mut h = Hasher::new();
    std::io::copy(&mut Gen::new(len, seed), &mut h).unwrap();
    h.h
}

/// Peak resident set size in KiB, from /proc (Linux); `None` elsewhere.
fn peak_rss_kib() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("VmHWM:"))?;
    line.split_whitespace().nth(1)?.parse().ok()
}

/// A temporary file that is removed on drop; the sealed data of the large test goes to disk so
/// that nothing but one chunk is ever in memory.
struct TempFile(std::path::PathBuf);

impl TempFile {
    fn new(name: &str) -> Self {
        Self(std::env::temp_dir().join(format!("abri-{name}-{}", std::process::id())))
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn several_hundred_mib_stream_with_bounded_memory() {
    const LEN: u64 = 320 * 1024 * 1024;
    let engine = Engine::new();
    let bob = Identity::generate_for(b"bob", &[Profile::Compact]).unwrap();
    let to_bob = bob.export_public().unwrap();
    let expect = Expect::intent("compact").allow_first_contact(true);
    let before = peak_rss_kib();

    let file = TempFile::new("large");
    let sealed = engine
        .seal_stream(
            "compact",
            std::slice::from_ref(&to_bob),
            Gen::new(LEN, 7),
            std::io::BufWriter::new(std::fs::File::create(&file.0).unwrap()),
        )
        .unwrap();
    assert_eq!(sealed.plaintext_len, LEN);
    assert_eq!(sealed.chunks, LEN / 65_536);
    let on_disk = std::fs::metadata(&file.0).unwrap().len();
    assert_eq!(on_disk, sealed.written);
    // Overhead: 32 bytes of tags and 5 bytes of framing per 64 KiB chunk, plus head and trailer.
    assert!(on_disk > LEN && on_disk < LEN + sealed.chunks * 40 + 8_192);
    // The byte API refuses what the default limits do not allow, the stream API does not.
    assert!(on_disk as usize > engine.max_envelope_len());

    let mut sink = Hasher::new();
    let opened = engine
        .open_stream(
            &bob,
            std::io::BufReader::new(std::fs::File::open(&file.0).unwrap()),
            &mut sink,
            &expect,
        )
        .unwrap();
    assert_eq!(opened.plaintext_len, LEN);
    assert_eq!(sink.len, LEN);
    assert_eq!(sink.h, digest_of(LEN, 7));
    assert_eq!(opened.opened.intent, "compact");
    assert!(opened.opened.plaintext.is_empty());

    if let (Some(b), Some(a)) = (before, peak_rss_kib()) {
        let grew_mib = a.saturating_sub(b) / 1024;
        assert!(
            grew_mib < 64,
            "peak memory grew by {grew_mib} MiB for a {} MiB stream",
            LEN / (1024 * 1024)
        );
    }

    // Truncation of the large file (cut in the middle of a chunk and at a chunk boundary),
    // read once, through a file sink: the target never appears and nothing is left beside it.
    let out_dir = std::env::temp_dir().join(format!("abri-large-out-{}", std::process::id()));
    std::fs::create_dir_all(&out_dir).unwrap();
    for cut in [on_disk - 1, on_disk - 100, on_disk / 2] {
        let f = std::fs::File::open(&file.0).unwrap().take(cut);
        let target = out_dir.join("plain");
        assert!(engine
            .open_stream_to_file(&bob, std::io::BufReader::new(f), &target, &[], &expect)
            .is_err());
        assert!(!target.exists());
        assert_eq!(std::fs::read_dir(&out_dir).unwrap().count(), 0);
    }
    let _ = std::fs::remove_dir_all(&out_dir);
}

#[test]
fn a_stream_over_the_limit_is_refused_when_sealing_and_opening() {
    let engine = Engine::new().with_max_stream_len(1_000_000);
    let bob = Identity::generate_for(b"bob", &[Profile::Compact]).unwrap();
    let to_bob = bob.export_public().unwrap();
    let mut out = Vec::new();
    let e = engine
        .seal_stream(
            "compact",
            std::slice::from_ref(&to_bob),
            Gen::new(1_000_001, 1),
            &mut out,
        )
        .unwrap_err();
    assert_eq!(e, abri::Error::StreamTooLarge);

    let mut ok = Vec::new();
    Engine::new()
        .seal_stream(
            "compact",
            std::slice::from_ref(&to_bob),
            Gen::new(1_000_001, 1),
            &mut ok,
        )
        .unwrap();
    let e = engine
        .open_stream(
            &bob,
            std::io::Cursor::new(&ok[..]),
            std::io::sink(),
            &Expect::intent("compact").allow_first_contact(true),
        )
        .unwrap_err();
    assert_eq!(e, abri::Error::StreamTooLarge);
}
