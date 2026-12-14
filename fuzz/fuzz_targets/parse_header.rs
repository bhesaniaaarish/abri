// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Header parsing through the public head parsers (`parse_head` and `parse_stream_head`) must
//! never panic. The header decoder itself is not public; these are the entry points that run it
//! on untrusted bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let a = abri_envelope::parse_head(data).map(|p| p.header_core());
    let b = abri_envelope::parse_stream_head(data).map(|p| p.header_core());
    assert_eq!(a.is_ok(), b.is_ok());
    if let (Ok(x), Ok(y)) = (a, b) {
        assert_eq!(x, y);
    }
});
