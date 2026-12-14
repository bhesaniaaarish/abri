# Building abri

## Prerequisites

- A stable Rust toolchain, version **1.91 or later** (install with rustup; tested with 1.97). Three locked dependencies need 1.89 and the workspace uses `usize::is_multiple_of`, which Rust stabilised in 1.91. CI builds with exactly 1.91 to keep this statement true. The workspace uses edition 2021.
- A C compiler (`cc`) is needed only for the C library test, which the Linux CI job requires (`ABRI_REQUIRE_C_TEST=1`); elsewhere it is skipped when `cc` is absent.
- No network access is needed once the dependencies are vendored. The release step writes the vendored sources to `vendor/` (`cargo vendor --locked vendor`) and a `.cargo/config.toml` that replaces the crates.io source with that directory; a checkout that lacks both builds with network access to the registry.
- Disk and time: `vendor/` is a few tens of MiB (the code-based key encapsulation crate `hqc-kem` alone is about 12 MB). A cold build of the whole workspace with all targets took about 24 minutes on a two core machine; plan 30 to 60 minutes for a cold CI job and use the build cache. Later builds only rebuild what changed.

## Vendored sources

```sh
cargo vendor --locked vendor > .cargo/config.toml     # once, with network access, then commit both
```

The lock file lists about 184 third-party crates, including target specific ones (Windows and WebAssembly crates), which `cargo vendor` includes by default so that the Windows and macOS jobs work offline. A few optional crates in the lock file (`bindgen`, `clang-sys`, `crabgrind`, reached through `libcrux-secrets`) are vendored but never built: they would need libclang only if a feature that nobody enables were turned on, so there is no native build dependency. `cargo tree` confirms that none of them is built.

The CI job `vendor-complete` proves the vendor directory: it builds with an empty registry cache and compares `vendor/` with a fresh `cargo vendor` output. `.gitignore` excludes only `/target/` (not `**/target`), because the vendored crate `cc` contains a `src/target/` directory that must be committed.

## Offline build and checks

```sh
cargo build --offline --locked --workspace
cargo test --offline --locked --workspace
cargo clippy --offline --locked --workspace --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
RUSTDOCFLAGS="-D warnings" cargo doc --offline --locked --workspace --no-deps --all-features
python3 scripts/check_policy.py          # networking, unsafe, headers, dashes
python3 scripts/check_labels.py all      # domain-separation labels
python3 scripts/abi_hash.py --check      # digest of the exported C signatures is current
python3 scripts/test_scripts.py          # self-tests of the repository scripts
```

Debug and test builds are optimized (opt-level 2 for workspace crates, 3 for dependencies) so that the test suite runs in a reasonable time; debug assertions and overflow checks stay on. The first build is the slow one (see above).

Release build (thin LTO, one codegen unit, as set in the workspace manifest):

```sh
cargo build --offline --release --workspace
```

The command line tool is then at `target/release/abri`.

## C library and header

```sh
cargo build --offline --release -p abri-ffi
```

The libraries (`libabri_ffi.a`, `libabri_ffi.so` or the platform equivalents) are written to `target/release/`; the hand-written C header is `crates/abri-ffi/include/abri.h` and a C example is in `crates/abri-ffi/examples/c/`. All unsafe code in the workspace is confined to `abri-ffi`. See [docs/FFI.md](docs/FFI.md).

## Examples and benchmarks

```sh
cargo run --offline --release -p abri --example payment_otp   # also pii_storage, api_payloads,
                                                               # password_storage, backup_archive,
                                                               # realtime_switch
target/release/abri selftest                                   # known answers, canaries, round trips
target/release/abri bench                                      # sizes and timings as a markdown table
```

## Verifying that no network is used

1. Build with `cargo build --offline --locked`. Cargo fails if any package is missing from `vendor/`, so a successful offline build shows that no download is needed.
2. Policy: no crate in this workspace opens sockets, resolves names or performs HTTP, and no build script downloads anything. `python3 scripts/check_policy.py` fails on networking APIs in `crates/` (including Unix domain sockets and `libc::socket`) and on networking crates in the normal dependency tree (`cargo tree`).
3. Run the tests inside a network-less namespace (Linux): build first, then run with the same flags, because `sudo` drops the environment and a different `RUSTFLAGS` would recompile everything:
   ```sh
   cargo test --workspace --all-features --offline --locked --no-run
   sudo unshare --net -- sudo -u "$(id -un)" env "PATH=$PATH" "HOME=$HOME" "RUSTFLAGS=$RUSTFLAGS" \
     "CARGO_HOME=${CARGO_HOME:-$HOME/.cargo}" "CARGO_NET_OFFLINE=true" \
     cargo test --workspace --all-features --offline --locked
   ```
4. Prove that the tool makes no network system call (a failed `connect` inside a namespace can be swallowed, so this checks that none is attempted): `strace -f -e trace=network target/debug/abri selftest` must show no `socket`, `connect`, `bind` or `sendto`.

## Reproducibility notes

- `Cargo.lock` is committed and dependency versions are pinned in each crate; build with `--locked` to refuse any lock change.
- Vendored sources are the exact bytes referenced by `Cargo.lock`.
- For comparable binaries, use the same Rust version, target triple and path prefix (`RUSTFLAGS="--remap-path-prefix=$PWD=/src"`).
- Each crate has its own target directory option, for example `CARGO_TARGET_DIR=/tmp/targets/abri-core cargo test --offline -p abri-core`, to avoid lock contention during parallel work.

---

*Abri by Aarish Bhesania. Encryption that survives quantum and AI attacks.*
