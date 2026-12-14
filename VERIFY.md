<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Aarish Bhesania -->

# Verifying an Abri release

Abri 0.1.0 was released on 14 December 2026 by Aarish Bhesania.

1. The release tag `v0.1.0` points to a commit that GitHub shows as **Verified**: GitHub signed it on behalf of the account `bhesaniaaarish`.
2. Download the source archive from the Releases page and compare its SHA-256 with the value listed in the release notes:

   ```
   sha256sum abri-0.1.0.tar.gz
   ```

3. Build offline from the vendored sources and run the checks:

   ```
   cargo test --offline --locked --workspace --all-features
   cargo run --offline --release -p abri-cli -- selftest
   cargo run --offline --release -p abri-cli -- redteam
   ```

   `redteam` must end with `0 unexpected`.

4. Reproduce the build: `scripts/reproducible.sh` builds twice in different paths and compares the hashes.

Later releases may add a signature by the author's own key; when they do, the key fingerprint will be published here.

*Abri by Aarish Bhesania. Encryption that survives quantum and AI attacks.*
