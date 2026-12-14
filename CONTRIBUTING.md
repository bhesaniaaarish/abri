# Contributing

Contributions are welcome under the Apache License 2.0.

## Rules

- No unsafe code outside `abri-ffi`. Every other crate declares `#![forbid(unsafe_code)]`.
- Secrets live in `zeroize::Zeroizing` or in types that zeroize on drop. Error messages never contain secret bytes.
- Compare secrets and tags only with constant-time operations (`subtle::ConstantTimeEq` or `abri_core::ct_eq`).
- No network access: no HTTP, DNS or sockets, and no build script that downloads anything.
- Domain-separation labels are ASCII strings that start with `ABRI-` and end with a version. Register every new label in `abri_core::labels`.
- Use the canonical encoding in `abri_core::enc` for anything hashed or signed. Never hash or sign serde output.
- Randomness comes only from the operating system; deterministic variants exist for tests.
- Every public function needs unit tests, negative tests (tampering, wrong key, truncated input) and known-answer tests where a published vector exists.
- Every public item has a doc comment. Write documentation and comments in formal English without em or en dashes.
- Every source file begins with `// SPDX-License-Identifier: Apache-2.0` and `// Copyright 2026 Aarish Bhesania`.
- Dependencies must be vendored and pinned. Before submitting, run the checks of [BUILD.md](BUILD.md): `cargo clippy --offline --locked --workspace --all-targets --all-features -- -D warnings`, the tests, and `python3 scripts/check_policy.py`.

## Commit conventions

- Use short imperative subject lines of at most 72 characters, prefixed by the crate, for example `abri-envelope: reject truncated final chunk`.
- Explain the reason for the change in the body. One logical change per commit.
- Sign off each commit with `git commit -s`. The `dco` workflow checks every commit of a pull request for the sign-off line and fails the pull request without it.

## Sign-off

By adding a `Signed-off-by: Name <email>` line you certify the Developer Certificate of Origin 1.1 (developercertificate.org) and that your contribution is submitted under the Apache License 2.0, as provided in section 5 of that license.

## Credit

Every merged pull request credits its author automatically: the `credit-contributors` workflow (`.github/workflows/credit.yml`) adds a row to `CONTRIBUTORS.md` with the contributor, the change, the pull request and the merge date. Security reports, reviews, proofs and test vectors are credited by the maintainer in the same table. `AUTHORS` names the creator and points to both files, and `ACKNOWLEDGEMENTS.md` credits the upstream libraries and research.

---

*Abri by Aarish Bhesania. Encryption that survives quantum and AI attacks.*
