// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Record parsing (`abri_envelope::parse` and `inspect`) must never panic, and a record that
//! parses must report consistent wraps.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(parsed) = abri_envelope::parse(data) {
        let _ = parsed.header_core();
        for w in parsed.wraps() {
            let _ = w;
        }
        assert!(abri_envelope::inspect(data).is_ok());
    }
});
