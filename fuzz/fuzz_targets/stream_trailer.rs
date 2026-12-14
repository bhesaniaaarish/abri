// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Stream framing: reading a streamed head from an untrusted reader, and importing the replay
//! state that a receiver persists. The trailer itself is checked inside the keyed one-pass open
//! (it needs the weave key), so this target covers the unkeyed stream parsers that exist in the
//! public interface today.

#![no_main]

use abri_envelope::{MemoryReplayStore, ReplayState, ReplayWindow};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut reader = data;
    if let Ok(head) = abri_envelope::read_head(&mut reader) {
        assert!(head.len() <= abri_envelope::MAX_HEAD_LEN + 4 || head.len() <= data.len());
        let _ = abri_envelope::parse_stream_head(&head);
    }
    if let Ok(w) = ReplayWindow::import(data) {
        assert_eq!(
            ReplayWindow::import(&w.export()).map(|x| x.export()),
            Ok(w.export())
        );
    }
    if let Ok(s) = ReplayState::import(data) {
        assert_eq!(
            ReplayState::import(&s.export()).map(|x| x.export()),
            Ok(s.export())
        );
    }
    if let Ok(m) = MemoryReplayStore::import(data) {
        let again = MemoryReplayStore::import(&m.export()).unwrap();
        assert_eq!(again.len(), m.len());
    }
});
