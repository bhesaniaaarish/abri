<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Copyright 2026 Aarish Bhesania -->

# Verifying an Abri release

Abri 0.1.0 was released on 14 December 2026 by Aarish Bhesania.
All CI checks passed on the release commit.
1. The release tag `v0.1.0` points to a commit that GitHub shows as **Verified**: GitHub signed it on behalf of the account `bhesaniaaarish` when the author committed through the GitHub website.
2. Check out the tag and confirm it: `git clone --branch v0.1.0 https://github.com/bhesaniaaarish/abri` and compare `git rev-parse HEAD` with the commit shown on the release page.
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
