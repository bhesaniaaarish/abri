// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Compiles the C example with `cc` and runs it against the built static library. When no C
//! compiler is on PATH, or the static library has not been built, the test prints a skip note,
//! unless the environment variable `ABRI_REQUIRE_C_TEST` is set (as it is on the Linux CI job),
//! in which case a skip is a failure.

use std::path::{Path, PathBuf};
use std::process::Command;

/// Skips the test, or fails it when `ABRI_REQUIRE_C_TEST` is set.
fn skip(why: &str) {
    assert!(
        std::env::var_os("ABRI_REQUIRE_C_TEST").is_none(),
        "the C test is required but was skipped: {why}"
    );
    eprintln!("SKIP: {why}");
}

fn on_path(tool: &str) -> bool {
    Command::new(tool)
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Finds `libabri_ffi.a` in the profile directory of the test executable, building it with cargo
/// (same profile, same target directory) when `cargo test` did not produce it.
fn static_library() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    // Cargo does not always place a test binary in target/<profile>/deps: here it can land under
    // target/<profile>/build/<crate>/<hash>/out/, so find the profile directory by name.
    let profile_dir = exe.ancestors().find(|p| {
        matches!(
            p.file_name().and_then(|n| n.to_str()),
            Some("debug" | "release")
        )
    })?;
    // MSVC names the static library abri_ffi.lib, other toolchains libabri_ffi.a.
    let lib = if cfg!(all(windows, target_env = "msvc")) {
        profile_dir.join("abri_ffi.lib")
    } else {
        profile_dir.join("libabri_ffi.a")
    };
    // `cargo test` already builds this crate as a dependency of this test binary, and
    // Cargo.toml declares the staticlib crate type, so the library is normally present.
    // Use it as-is: a nested cargo invocation would contend for the target directory that
    // the outer `cargo test` uses, and in the network-isolated CI job it has no network to
    // recover from. Build only when the library is genuinely missing.
    if !lib.exists() {
        let mut cargo = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
        cargo
            .args([
                "build",
                "--offline",
                "--locked",
                "-p",
                "abri-ffi",
                "--lib",
                "--manifest-path",
            ])
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
            .arg("--target-dir")
            .arg(profile_dir.parent()?);
        if profile_dir.file_name()? == "release" {
            cargo.arg("--release");
        }
        let ok = cargo.status().map(|s| s.success()).unwrap_or(false);
        if !ok {
            return None;
        }
    }
    lib.exists().then_some(lib)
}

#[test]
fn c_example_seals_and_opens() {
    // The link line below is the Unix one (-lpthread -ldl -lm), and the Rust toolchain on Windows
    // targets MSVC, whose static library a MinGW `cc` cannot link. Linux and macOS cover the C ABI.
    if cfg!(windows) {
        skip("the C example uses the Unix link line; it is built and run on Linux and macOS");
        return;
    }
    if !on_path("cc") {
        skip("no C compiler (cc) on PATH; the C example was not built");
        return;
    }
    let Some(lib) = static_library() else {
        skip("the static library of abri-ffi was not found and could not be built");
        return;
    };
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let out = std::env::temp_dir().join(format!("abri-seal-open-{}", std::process::id()));
    let compile = Command::new("cc")
        .args(["-std=c99", "-Wall", "-Wextra", "-Werror", "-pedantic"])
        .arg("-I")
        .arg(root.join("include"))
        .arg(root.join("examples/c/seal_open.c"))
        .arg(&lib)
        .args(["-lpthread", "-ldl", "-lm", "-o"])
        .arg(&out)
        .output()
        .unwrap();
    assert!(
        compile.status.success(),
        "cc failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let store = std::env::temp_dir().join(format!("abri-seal-open-{}.replay", std::process::id()));
    let mut store_lock = store.clone().into_os_string();
    store_lock.push(".lock");
    let run = Command::new(&out).arg(&store).output().unwrap();
    let _ = std::fs::remove_file(&out);
    let _ = std::fs::remove_file(&store);
    let _ = std::fs::remove_file(&store_lock);
    let text = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        text.contains("compact")
            && text.contains("default")
            && text.contains("another signer refused")
            && text.contains("authority opened")
            && text.contains("a second install of one relationship refused")
            && text.contains("(payer-app)")
            && text.contains("done"),
        "{text}"
    );
    assert_eq!(
        text.matches("tampered envelope refused").count(),
        2,
        "{text}"
    );
}
