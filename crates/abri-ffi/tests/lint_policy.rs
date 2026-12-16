// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! M-11: abri-ffi cannot inherit `[workspace.lints]` (it forbids `unsafe_code`), so it must set
//! every other workspace lint itself, plus the `missing_docs` rule every other crate carries.
//! This test reads the workspace manifest and the crate root and fails if one is missing.

const LIB_RS: &str = include_str!("../src/lib.rs");
const WORKSPACE_TOML: &str = include_str!("../../../Cargo.toml");
const CRATE_TOML: &str = include_str!("../Cargo.toml");

/// The leading inner attributes of the crate root (`#![...]` lines before the first item),
/// with comment and blank lines skipped.
fn crate_attributes(src: &str) -> Vec<String> {
    src.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .take_while(|l| l.starts_with("#!["))
        .map(|l| l.split_whitespace().collect::<String>())
        .collect()
}

/// Lint names (with their tool prefix, e.g. `clippy::x`) set in the workspace lint tables.
fn workspace_lints(toml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut tool: Option<String> = None;
    for line in toml.lines().map(str::trim) {
        if line.starts_with('[') {
            tool = line
                .strip_prefix("[workspace.lints.")
                .and_then(|r| r.strip_suffix(']'))
                .map(str::to_owned);
            continue;
        }
        let Some(t) = tool.as_deref() else { continue };
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((name, _)) = line.split_once('=') {
            let name = name.trim().to_owned();
            out.push(if t == "rust" {
                name
            } else {
                format!("{t}::{name}")
            });
        }
    }
    out
}

#[test]
fn abri_ffi_denies_missing_docs() {
    let attrs = crate_attributes(LIB_RS);
    assert!(
        attrs.iter().any(|a| a == "#![deny(missing_docs)]"),
        "abri-ffi must carry #![deny(missing_docs)] like every other crate; found {attrs:?}"
    );
}

#[test]
fn abri_ffi_mirrors_every_workspace_lint_except_unsafe_code() {
    let attrs = crate_attributes(LIB_RS);
    let lints = workspace_lints(WORKSPACE_TOML);
    assert!(
        lints.iter().any(|l| l == "unsafe_code"),
        "the workspace table is expected to forbid unsafe_code; parsed {lints:?}"
    );
    for lint in lints.iter().filter(|l| l.as_str() != "unsafe_code") {
        let set = attrs.iter().any(|a| {
            ["deny", "forbid", "warn"]
                .iter()
                .any(|level| a.starts_with(&format!("#![{level}(")) && a.contains(lint.as_str()))
        });
        assert!(
            set,
            "workspace lint `{lint}` is not set in abri-ffi/src/lib.rs"
        );
    }
}

#[test]
fn abri_ffi_manifest_does_not_override_workspace_lints() {
    // `[lints] workspace = true` plus any other key is rejected by Cargo and breaks the whole
    // workspace; inheriting alone would forbid the unsafe code this crate needs.
    let in_lints = CRATE_TOML
        .lines()
        .map(str::trim)
        .skip_while(|l| *l != "[lints]")
        .skip(1)
        .take_while(|l| !l.starts_with('['))
        .any(|l| l.starts_with("workspace"));
    assert!(!in_lints, "abri-ffi must not inherit [workspace.lints]");
}
