// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Report 3 K3 and FIX-M13: the library reports a version and the digest of its whole C ABI
//! surface (struct layouts, `ABRI_*` constants, callback types and exported function signatures);
//! this test recomputes the digest from the source exactly as scripts/abi_hash.py does, so
//! changing any of them without regenerating `src/abi_hash.rs` (scripts/abi_hash.py --write)
//! fails the build's tests.

use abri_ffi::{abri_abi_version, ABRI_ABI_VERSION};

/// Removes `//` comments line by line (Python: `re.sub(r'//[^\n]*', '', s)`).
fn strip_comments(s: &str) -> String {
    s.lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Comments removed and whitespace collapsed (Python: `norm`).
fn norm(s: &str) -> String {
    strip_comments(s)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Byte index of the end of the identifier at the start of `s`.
fn ident_end(s: &str) -> usize {
    s.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(s.len())
}

/// Python: `STRUCT` = `#[repr(C)]`, any further attributes, `pub struct NAME { FIELDS }`.
fn structs(text: &str, out: &mut Vec<String>) {
    for (i, _) in text.match_indices("#[repr(C)]") {
        let mut rest = text[i + "#[repr(C)]".len()..].trim_start();
        while rest.starts_with("#[") {
            match rest.find(']') {
                Some(c) => rest = rest[c + 1..].trim_start(),
                None => break,
            }
        }
        let Some(after) = rest.strip_prefix("pub struct ") else {
            continue;
        };
        let n = ident_end(after);
        if n == 0 {
            continue;
        }
        let Some(body) = after[n..].trim_start().strip_prefix('{') else {
            continue;
        };
        let Some(end) = body.find('}') else { continue };
        out.push(format!(
            "struct {} {{ {} }}",
            &after[..n],
            norm(&body[..end])
        ));
    }
}

/// Python: `CONST` = `pub const ABRI_NAME: TYPE = VALUE;`.
fn consts(text: &str, out: &mut Vec<String>) {
    for (i, _) in text.match_indices("pub const ABRI_") {
        let s = &text[i + "pub const ".len()..];
        let n = ident_end(s);
        let Some(r) = s[n..].trim_start().strip_prefix(':') else {
            continue;
        };
        let r = r.trim_start();
        let k = ident_end(r);
        if k == 0 {
            continue;
        }
        let Some(v) = r[k..].trim_start().strip_prefix('=') else {
            continue;
        };
        let Some(end) = v.find(';') else { continue };
        out.push(format!(
            "const {}: {} = {}",
            &s[..n],
            &r[..k],
            norm(&v[..end])
        ));
    }
}

/// Python: `TYPE` = `pub type abri_NAME = TYPE;`.
fn types(text: &str, out: &mut Vec<String>) {
    for (i, _) in text.match_indices("pub type abri_") {
        let s = &text[i + "pub type ".len()..];
        let n = ident_end(s);
        let Some(v) = s[n..].trim_start().strip_prefix('=') else {
            continue;
        };
        let Some(end) = v.find(';') else { continue };
        out.push(format!("type {} = {}", &s[..n], norm(&v[..end])));
    }
}

/// Python: `SIG`, from `pub` to the `{` that opens the body, in source order.
fn signatures(text: &str, out: &mut Vec<String>) {
    let mut starts: Vec<usize> = Vec::new();
    for pat in ["pub extern \"C\" fn ", "pub unsafe extern \"C\" fn "] {
        starts.extend(text.match_indices(pat).map(|(i, _)| i));
    }
    starts.sort_unstable();
    for i in starts {
        let end = i + text[i..].find('{').expect("a body follows");
        out.push(norm(&text[i..end]));
    }
}

/// Python: `surface`, grouped by kind in the order structs, constants, types, functions.
fn surface(text: &str) -> String {
    let mut out = Vec::new();
    structs(text, &mut out);
    consts(text, &mut out);
    types(text, &mut out);
    signatures(text, &mut out);
    out.join("\n")
}

#[test]
fn the_abi_digest_matches_the_exported_signatures() {
    let src = include_str!("../src/lib.rs");
    let surf = surface(src);
    assert!(surf.lines().filter(|l| l.starts_with("pub ")).count() >= 50);
    assert!(surf.contains(
        "pub unsafe extern \"C\" fn abri_abi_version(hash_out: *mut u8, hash_len: usize) -> u32"
    ));
    // FIX-M13: layouts, constants (including the non-c_int ones that size abri_opened) and the
    // callback types are part of the digest input.
    assert!(surf.contains("struct abri_buffer { pub ptr: *mut u8, pub len: usize, }"));
    assert_eq!(surf.lines().filter(|l| l.starts_with("struct ")).count(), 4);
    assert!(surf.contains("const ABRI_OPENED_TEXT_LEN: usize = 256"));
    assert!(surf.contains("const ABRI_ABI_VERSION: u32 = 1"));
    // 24 in 0.1.3, plus ABRI_ERR_REPLAY, ABRI_OPEN_REPORT_REPLAY (FIX-M12) and ABRI_ERR_ROLLBACK (FIX-M9).
    assert_eq!(
        surf.lines()
            .filter(|l| l.starts_with("const ABRI_"))
            .count(),
        27
    );
    assert!(surf.contains(
        "type abri_write_fn = Option<unsafe extern \"C\" fn(user: *mut std::ffi::c_void, \
         buf: *const u8, len: usize) -> c_int>"
    ));
    let want = abri_core::digest2(abri_core::labels::FFI_ABI, &[surf.as_bytes()]);
    let mut got = [0u8; 64];
    // SAFETY: `got` holds 64 writable bytes.
    let v = unsafe { abri_abi_version(got.as_mut_ptr(), got.len()) };
    assert_eq!(v, ABRI_ABI_VERSION);
    assert_eq!(
        got, want,
        "the C ABI surface changed: run python3 scripts/abi_hash.py --write"
    );
    // abri.h publishes the same digest for C callers.
    let header = include_str!("../include/abri.h");
    let hex: String = want.iter().map(|b| format!("{b:02x}")).collect();
    assert!(
        header.contains(&format!("#define ABRI_ABI_HASH \"{hex}\"")),
        "abri.h ABRI_ABI_HASH is stale: run python3 scripts/abi_hash.py --print"
    );
    // A short buffer is left untouched and reported with 0 (never a valid version); a null
    // pointer is accepted and returns the version only.
    let mut short = [0u8; 63];
    // SAFETY: `short` holds 63 writable bytes.
    assert_eq!(
        unsafe { abri_abi_version(short.as_mut_ptr(), short.len()) },
        0
    );
    assert_eq!(short, [0u8; 63]);
    let mut empty = [0u8; 1];
    // SAFETY: a zero length is never written through.
    assert_eq!(unsafe { abri_abi_version(empty.as_mut_ptr(), 0) }, 0);
    assert_eq!(empty, [0u8; 1]);
    // SAFETY: a null pointer is never written.
    assert_eq!(unsafe { abri_abi_version(core::ptr::null_mut(), 64) }, 1);
}
