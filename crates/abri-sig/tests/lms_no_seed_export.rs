// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Fails if a seed-export or key-duplication path is added to the one-time LMS key.
//!
//! Two layers: trait assertions that stop compiling if `LmsOneTimeKey` gains `Clone`, `Copy`,
//! `Default`, `AsRef<[u8]>`, `Deref`, `Borrow<[u8]>` or a conversion into bytes; and a scan of
//! the public items of `lms.rs` and of the crate root against an allowlist, so that any new
//! public function, constant, type or re-export there needs a deliberate review here.

use std::collections::BTreeSet;

use abri_sig::LmsOneTimeKey;

/// Does not compile when `$t` implements `$tr` (the method would be ambiguous).
macro_rules! assert_not_impl {
    ($t:ty, $($tr:tt)+) => {{
        trait AmbiguousIfImpl<A> {
            fn item() {}
        }
        impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
        #[allow(dead_code)]
        struct Invalid;
        impl<T: ?Sized + $($tr)+> AmbiguousIfImpl<Invalid> for T {}
        <$t as AmbiguousIfImpl<_>>::item();
    }};
}

#[test]
fn the_key_type_cannot_be_copied_or_read() {
    assert_not_impl!(LmsOneTimeKey, Clone);
    assert_not_impl!(LmsOneTimeKey, Copy);
    assert_not_impl!(LmsOneTimeKey, Default);
    assert_not_impl!(LmsOneTimeKey, AsRef<[u8]>);
    assert_not_impl!(LmsOneTimeKey, core::borrow::Borrow<[u8]>);
    assert_not_impl!(LmsOneTimeKey, core::ops::Deref<Target = [u8]>);
    assert_not_impl!(LmsOneTimeKey, core::ops::Deref<Target = [u8; 32]>);
    assert_not_impl!(LmsOneTimeKey, Into<Vec<u8>>);
    assert_not_impl!(LmsOneTimeKey, Into<[u8; 32]>);
    assert_not_impl!(LmsOneTimeKey, std::fmt::LowerHex);
    assert_not_impl!(LmsOneTimeKey, std::fmt::Display);
}

fn source(rel: &str) -> String {
    std::fs::read_to_string(format!("{}/{rel}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// Public items of production code (the part before `#[cfg(test)]`), one per line.
fn public_items(text: &str) -> BTreeSet<String> {
    let production = text.split("#[cfg(test)]\nmod tests").next().unwrap();
    production
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("pub ") || l.starts_with("impl"))
        .map(|l| {
            l.split(['(', '{', '=', ':', '<'])
                .next()
                .unwrap()
                .trim()
                .to_string()
        })
        .collect()
}

#[test]
fn lms_public_interface_matches_the_reviewed_allowlist() {
    let found = public_items(&source("src/lms.rs"));
    let allowed: BTreeSet<String> = [
        "pub const SEED_LEN",
        "pub const PUBLIC_KEY_LEN",
        "pub const SIGNATURE_LEN",
        "pub const LMS_TYPE",
        "pub const LMOTS_TYPE",
        "pub fn public_key_from_seed",
        "pub struct LmsOneTimeKey",
        "impl LmsOneTimeKey",
        "pub fn generate",
        "pub fn verifying_key",
        "pub fn sign_once",
        "impl fmt",
        "pub struct LmsOneTime;",
        "pub struct LmsOneTime",
        "impl SigComponent for LmsOneTime",
        "impl Drop for ScrubOnDrop",
        "impl Drop for ExpandedKey",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let unexpected: Vec<_> = found.difference(&allowed).collect();
    assert!(
        unexpected.is_empty(),
        "new public items in lms.rs need a seed-export review: {unexpected:?}"
    );
    for required in [
        "pub fn sign_once",
        "pub fn generate",
        "pub struct LmsOneTimeKey",
    ] {
        assert!(found.contains(required), "{required}");
    }
    // sign_once consumes the key; no public method borrows it mutably.
    let text = source("src/lms.rs");
    assert!(text.contains("pub fn sign_once(mut self, msg: &[u8], ctx: &[u8])"));
    assert!(!text.contains("pub fn sign_once(&"));
    assert!(!text.contains("pub fn from_seed"));
    assert!(!text.contains("pub(crate) fn from_seed"));
    assert!(!text.contains("pub fn seed"));
}

#[test]
fn crate_root_re_exports_only_the_reviewed_lms_items() {
    let lib = source("src/lib.rs");
    let reexports: Vec<&str> = lib
        .lines()
        .filter(|l| l.contains("lms::"))
        .map(str::trim)
        .collect();
    assert_eq!(reexports, ["pub use lms::{LmsOneTime, LmsOneTimeKey};"]);
}
