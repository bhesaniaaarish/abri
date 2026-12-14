// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Report 3 K3: the library reports a version and the digest of its exported C function
//! signatures; this test recomputes the digest from the source, so changing a signature without
//! regenerating `src/abi_hash.rs` (scripts/abi_hash.py --write) fails the build's tests.

use abri_ffi::{abri_abi_version, ABRI_ABI_VERSION};

fn signatures(text: &str) -> String {
    let mut starts: Vec<usize> = Vec::new();
    for pat in ["pub extern \"C\" fn ", "pub unsafe extern \"C\" fn "] {
        starts.extend(text.match_indices(pat).map(|(i, _)| i));
    }
    starts.sort_unstable();
    starts
        .iter()
        .map(|&i| {
            let end = i + text[i..].find('{').expect("a body follows");
            text[i..end]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_abi_digest_matches_the_exported_signatures() {
    let src = include_str!("../src/lib.rs");
    let sigs = signatures(src);
    assert!(sigs.lines().count() >= 50);
    assert!(sigs.contains(
        "pub unsafe extern \"C\" fn abri_abi_version(hash_out: *mut u8, hash_len: usize) -> u32"
    ));
    let want = abri_core::digest2(abri_core::labels::FFI_ABI, &[sigs.as_bytes()]);
    let mut got = [0u8; 64];
    // SAFETY: `got` holds 64 writable bytes.
    let v = unsafe { abri_abi_version(got.as_mut_ptr(), got.len()) };
    assert_eq!(v, ABRI_ABI_VERSION);
    assert_eq!(
        got, want,
        "an exported C signature changed: run python3 scripts/abi_hash.py --write"
    );
    // A short buffer is left untouched and a null pointer is accepted.
    let mut short = [0u8; 63];
    // SAFETY: `short` holds 63 writable bytes.
    assert_eq!(
        unsafe { abri_abi_version(short.as_mut_ptr(), short.len()) },
        1
    );
    assert_eq!(short, [0u8; 63]);
    // SAFETY: a null pointer is never written.
    assert_eq!(unsafe { abri_abi_version(core::ptr::null_mut(), 64) }, 1);
}
