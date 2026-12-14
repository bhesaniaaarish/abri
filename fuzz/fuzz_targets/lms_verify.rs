// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! LMS verification must return an error, never panic, on any input.
//!
//! The first byte selects the layout: in mode 0 the public key and signature lengths come from
//! the next two bytes (any length); otherwise the input is `vk (56) || sig (1292) || msg`, and
//! in mode 1 the type codes and the leaf index are forced valid so that the input reaches the
//! `hbs-lms` parser and the hash chains.

#![no_main]

use abri_core::SigComponent;
use abri_sig::lms::{LMOTS_TYPE, LMS_TYPE, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use abri_sig::LmsOneTime;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode % 3 == 0 {
        if rest.len() < 2 {
            return;
        }
        let vk_len = (rest[0] as usize).min(rest.len() - 2);
        let sig_len = ((rest[1] as usize) * 8).min(rest.len() - 2 - vk_len);
        let vk = &rest[2..2 + vk_len];
        let sig = &rest[2 + vk_len..2 + vk_len + sig_len];
        let msg = &rest[2 + vk_len + sig_len..];
        let _ = LmsOneTime.verify(vk, msg, sig, b"");
        return;
    }
    if rest.len() < PUBLIC_KEY_LEN + SIGNATURE_LEN {
        return;
    }
    let mut vk = rest[..PUBLIC_KEY_LEN].to_vec();
    let mut sig = rest[PUBLIC_KEY_LEN..PUBLIC_KEY_LEN + SIGNATURE_LEN].to_vec();
    let msg = &rest[PUBLIC_KEY_LEN + SIGNATURE_LEN..];
    if mode % 3 == 1 {
        vk[..4].copy_from_slice(&LMS_TYPE.to_be_bytes());
        vk[4..8].copy_from_slice(&LMOTS_TYPE.to_be_bytes());
        sig[..3].fill(0);
        sig[3] %= 32;
        sig[4..8].copy_from_slice(&LMOTS_TYPE.to_be_bytes());
        sig[1128..1132].copy_from_slice(&LMS_TYPE.to_be_bytes());
    }
    let _ = LmsOneTime.verify(&vk, msg, &sig, b"");
    let _ = LmsOneTime.verify(&vk, msg, &sig, b"ctx");
});
