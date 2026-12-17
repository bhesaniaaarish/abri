# Changelog

## Unreleased

- CI: Miri now runs the abri-ffi boundary tests on every push (a few minutes) and the abri-core tests weekly. The previous single job could not finish inside the six-hour runner limit and could never run tests that generate ML-KEM keys, because the ML-KEM backend probes the CPU with inline assembly that Miri cannot execute.

## 0.2.0 (16 December 2026)

Hardening release from the second external audit. **Breaking:** records and streams sealed by 0.1.x do not open under 0.2.0 (the weave transcript changed, FIX-M7). Open and re-seal stored data with 0.1.3 before upgrading, and upgrade receivers before senders.

Replay protection and stores
- The file record replay store is safe across processes: commits take an OS lock on a `<path>.lock` sidecar and re-read the file (FIX-M3).
- A keyed store (`FileRecordReplayStore::open_keyed`, `open_for_identity`) authenticates every byte, refuses a missing file unless creation is asked for, refuses rollback within a process and, with a `GenerationCheckpoint`, across restarts, binds the file to its identity and caps imports at the capacity (FIX-H3).
- Keyed stores append a chained, authenticated 56-byte journal entry per commit instead of rewriting the file; the in-memory store walks its map only when something can have expired (FIX-M4).
- The CLI `open` and `rewrap` take `--replay-store <file>` (`--create-replay-store` for a new one); `open` refuses a single-use intent without it. The C API adds `abri_engine_new_with_record_store`, and single-use opens are refused on other engines (FIX-H1, FIX-H6).
- Replay retention is floored at the intent's lifetime from the open (FIX-M1).

Relays and re-wraps
- Every re-wrap runs the ingress signature and replay checks, keeps its own replay store, and bounds the fan-out (default 8 next-hop recipients) (FIX-H6).
- A re-wrap cannot plan below the inbound profile or drop an inbound strand (FIX-M17).
- `abri::ops::reencrypt` takes the record's intent, refuses single-use intents, and for a signed record requires the declared hop (`relay_hop_aad`) and refuses a changed intent, lowered layers or the original signer as sender (FIX-H4, FIX-H5).
- `migrate_rewrap` no longer unmasks; `migrate_rewrap_remask` and the CLI `--remask` do (FIX-M16).
- Not changed by design: the content signature does not cover the recipient set, so a switch can carry a signed record from one bank to another by re-wrap. Binding the set needs a relay re-attestation format and is left for a later release.

Streams and records
- Seals that need the three-layer cascade (Maximum profile, `payment-otp`) are refused on the streaming path; use byte records for them. A two-layer stream of such an intent is refused on open. `Opened::layers` reports the cascade depth (FIX-H2, FIX-L11).
- The weave transcript length-prefixes the header core (`ABRI-KEM-v4`); the dual KAT file is now `abri-dual-v2.json` (FIX-M7).
- The CLI classifies envelope files by their fixed bytes and opens each input once (FIX-M8).

Trust anchor and policy
- The advisory quorum never falls below the issuer floor, including after an escape; `with_weak_issuer_floor` is the explicit lab setting (FIX-H7).
- The advisory threshold never decays on revocation; a revocation that would leave fewer issuers than the threshold is delayed like a below-floor one (FIX-M2).
- Advisory freshness only moves forward (FIX-L15); witness and cosignature counts are capped (FIX-L14).

C API
- `ABRI_ERR_REPLAY` (-11) with the opt-in flag `ABRI_OPEN_REPORT_REPLAY`, reported only after full authentication; `ABRI_ERR_ROLLBACK` (-12) when `abri_open_fd` cannot restore its output (FIX-M12, FIX-M9).
- `abri_open_fd` rolls a regular-file output back to its length and offset at entry, so an O_APPEND file keeps its earlier content (FIX-M9).
- The ABI digest covers structs, constants, callback types and signatures; `ABRI_ABI_HASH` is published in abri.h and CI checks the header against the library (FIX-M13). `abri_abi_version` returns 0 for a short buffer (FIX-L13).
- abri-ffi denies missing docs (FIX-M6).

Other
- Secrecy deadlines are never shortened by re-encryption (FIX-M15); a re-wrap keeps crypto-shred evidence (FIX-L9).
- Password stores refuse parameters below RFC 9106 (64 MiB, 3 passes, 4 lanes); the CLI `--params light` is gone (FIX-L16).
- Sharded per-algorithm key cache; no threads for two strands (FIX-M10, FIX-M11).
- CLI outputs without `--force` never replace a file that appears late; temp-file and staging cleanup fixes (FIX-L2, FIX-L5, FIX-L10).
- HQC (a release candidate) can be left out with `default-features = false` (FIX-L8).
- Every GitHub Action is pinned by commit SHA; publishing runs only from a `v*` tag inside the protected `crates-io` environment; Miri now gates the assurance workflow (FIX-M5, FIX-L1).

## 0.1.3 (14 December 2026)

Documentation only; no code change.

- README links are absolute, so they open from crates.io, docs.rs and lib.rs. The white paper, attacks-tested and use-case links open the web pages on the Abri site.

## 0.1.2 (14 December 2026)

Follow-up to the second pass of the external review. Wire format and key derivations unchanged.

- Weave: a worker thread that the operating system refuses to start now runs on the calling thread instead of panicking; results and their order are unchanged.
- Stream head: the 64 MiB head limit now counts every length prefix and the trailing signature, and each field is checked before it is read.

## 0.1.1 (14 December 2026)

Security hardening from an external source review. The wire format, the record layout and every key derivation are unchanged; records sealed by 0.1.0 open with 0.1.1 and the reverse.

- Weave: the public `weave_encaps`, `weave_encaps_sequential` and `weave_decaps` refuse a weave with no strand and no relationship secret, whose key would come from the public header alone (the record API already refused it). They also refuse more than 16 strands and run on at most 8 threads, bounded by the host's parallelism, instead of one thread per strand.
- Streams: a receiver refuses a message too far ahead of its replay window before deriving keys and decrypting (new `ReplayStore::check_ahead`, implemented by `MemoryReplayStore`; the default keeps older stores working). The atomic check at commit stays.
- `StreamAcceptor::restore` refuses state that exceeds the configured capacity, repeats a handshake, or would overflow the live map, and restores nothing then.
- Fallible forms for code that builds labels or layer counts at run time: `try_dkdf`, `try_dkdf_split` and `try_dkdf_pair` return `Error::InvalidLabel`; `CascadeKeys::try_derive_layers` and `try_derive_wrap_layers` refuse unsupported layer counts. Record sealing and opening use the checked layer forms.
- Documentation: the session identifier of a stream window separates replay state but is not a key input, so every window needs a fresh secret; the exact size bound of a stream head is stated.
- Regression tests for each change.

## 0.1.0 (14 December 2026)

Initial research release.

- Design v3.2: woven keys using paired key halves and dual constructions (KMAC256 with HMAC-SHA-512), strands from ML-KEM, FrodoKEM, HQC (Candidate) and P-384 DHKEM, a counted symmetric secret strand, cascade AEAD, and key commitment.
- Composite signatures in the RFC 10073 shape over a dual digest, with authority composites, SLH-DSA and LMS options, and lifeboat commitments in a witnessed key event log.
- Signed forward-only policy with profiles (Compact, Default, Maximum), intents, advisories, stale-policy rules, canaries and a detector limited to safe actions.
- Workspace of eleven crates: the `abri` facade with presets for payments and API traffic, secure storage, passwords and backups; the `abri` command line tool; a C ABI with a hand-written header.
- Runnable examples for each use case (payment one-time password end to end and hop by hop, personal data storage, API payloads, password storage, backup archive, real-time switching).
- One registry for every domain-separation label, enforced in continuous integration; KMAC256 on RustCrypto cSHAKE256 with two independent implementations as test cross-checks.
- Offline build from vendored dependencies; continuous integration runs the Linux tests with the network removed.
- Trust anchor in the facade: bundles, signers, advisory issuers, migration, erasure and archive keys and re-wrap targets resolved through the certified state of a witnessed key event log; archive stamps at certified checkpoint times.
- Authority-composite keys (with SLH-DSA) for advisories, content signatures and endorsements; worst-case authenticity mode refuses operational signatures and keeps the authority and pairwise paths, in Rust, the C API and the command line.
- Validation-scope ML-DSA canary and destroyed-randomness canaries for ML-DSA, AES-256-GCM and ChaCha20-Poly1305.
- Relationship hardening: installed relationships are bound to a peer label and never replaced silently (explicit replacement with the installed check value); wraps carry an unlinkable per-wrap locator instead of the relationship identifier and epoch (record format version 3); the opened profile is derived from the strands; engines are selected per implementation identity (ML-KEM and ML-DSA twins fall back to a single permitted engine); the C API reports the opened context; blind index keys come from an epoch-independent storage secret.
- Engine policy lifecycle: engines built with `Engine::new`, `Engine::try_new` and `Engine::with_preset` renew their locally managed policy themselves (10 years of validity); `Engine::renew_default_policy`, `Engine::with_policy_validity`, `Engine::policy_valid_until`, `abri_engine_renew` and `abri_engine_new_with_validity` cover policies managed by hand, and the stale-policy error names the remedy.
- One envelope size limit (64 MiB by default) for seal, open and re-wrap, configurable on the engine, on the command line (`--max-envelope-mib`) and in C (`abri_engine_set_max_envelope`); too-large data is refused with `Error::TooLarge` and a message that names the limit.
- Guarantee reporting: `Guarantee` (`SecretStrand` or `PublicKeyOnly`), `Engine::seal_detailed` and the `seal_with_detailed`, `seal_signed_with_detailed` and `seal_authority_signed_with_detailed` variants, `StreamSealed::guarantee` and `Opened::guarantee()`; `abri seal` warns on standard error when a record carries no relationship secret. Additive: no wire-format change, and the existing calls keep their signatures. `ascon-aead` key-schedule non-zeroization is recorded as an accepted risk in SECURITY.md.
- C ABI: stream sessions with caller-supplied replay stores, protected identity bytes, engine options, `ABRI_ERR_LENGTH` for oversized envelopes and `ABRI_ERR_FORMAT` for malformed bundles.
- `Engine::seal_record_fields` and `Engine::open_record_fields` seal all columns of a row in one envelope; `examples/persistent_replay_store.rs` shows a durable replay store; `examples/trust_anchor.rs` writes a key event log for the command line trust anchor flow.
- Hardening: identity files are written with mode 0600 through an atomic rename and refuse an empty pass phrase; a stored password row may not cost more than twice the store's own Argon2id parameters; the command line reports a closed output pipe with exit code 3 instead of panicking.
- Build and release: workspace-wide package metadata, lints (unsafe code forbidden except in the C boundary), minimum Rust version 1.91, a continuous integration pipeline with policy, vendored-sources, no-network, minimum-version and cross-platform jobs, a developer certificate of origin check, and scripts with tests for labels, credits, policy and acknowledgements.
- Final audit remediation: advisory heads in the key event log are consecutive, revocable before certification and voided by every escape; advisory issuers are unique and come into force only after the reserve delay, cancelled by an escape; a header profile above what the strands meet is reported (`Opened::claimed_profile`, `Opened::profile_diverges`, `Opened::profile` now optional) rather than refused; the wrap locator carries a 4-byte keyed hint (AES-256 with SHA-256) so forged envelopes cost no derivation per relationship; bundle export, endorsements, advisory signatures, archive stamps and loaded logs sign and verify on the ML-DSA engine the policy selects (engine methods; the C functions `abri_identity_public`, `abri_endorse` and `abri_endorse_authority` take the engine); peer labels are unique per mailbox; the default stamp lag is two witness periods; witness guards keep one entry per log.
- Streams without early release: streamed records (header version 7) carry a head signature checked before the first chunk; no streamed open releases plaintext before every check (`Engine::open_stream_into` with the sealed `FileSink` and `MemorySink`, `Engine::open_stream_to_file`, and a two-pass `Engine::open_stream` that needs a seekable input); the command line tool opens to a file through an unnamed staging file, to standard output in two passes or within its memory limit, and removes temporary files on SIGINT, SIGTERM and SIGHUP; in C, `abri_open_fd` reads a regular file twice and buffers other input, `abri_open_stream` buffers, `abri_open_stream_to_path` stages in a file, and `ABRI_ERR_BUFFER` refuses what cannot be verified first. `Engine::expect_advisories` and an anchor stop self-renewal so that withheld advisories are detected; the file key store uses unique temporary names, refuses open directories instead of changing them and erases superseded epochs on load; `abri keystore put-identity` needs `--store-passphrase-file` or `--unprotected`.

- Release notes: several pinned engines are pre-1.0 releases. `hqc-kem` 0.1.0-rc.2 is a release candidate; it implements the HQC Candidate strand, which is never counted toward a floor, and is enabled by the default feature `hqc` of `abri-strands` (disable it to leave HQC out). `hbs-lms` 0.2.0-alpha.1, `libcrux-ml-kem` and `libcrux-ml-dsa` 0.0.13, `ml-kem` 0.3.7, `ml-dsa` 0.1.3, `slh-dsa` 0.2.0 and `frodo-kem-rs` 0.10.0 are pinned exactly.
- Review status: Abri was assessed by several large-parameter open AI models run outside the development process, after internal adversarial reviews by separate independent reviewer passes during development; every finding is traced in docs/TRACEABILITY.md. No independent human audit has been performed yet (white paper, Section 7.4).
- Documentation: docs/RUNBOOK-BREAK-DAY.md (alert signals, break-day procedure, desynchronization, ceremonies); white paper comparison page, survival matrix (Section 5.5), profile doctrine (5.6), time horizons and the difference between security survival and business continuity (5.7).
- White paper: AI-assisted attacks defined and the tagline traced to Theorems 1 and 2 and Corollary 2 (Section 2.6); quantum work factors and every use of P-384 (Section 2.7); `StreamDigest2` defined; Corollary 1 restated for records with a first-contact wrap; IND-KS scope and evidence; Theorem 7(b) quantum clause; non-repudiation under a one-hash break; pricing of pre-authentication work, authority-key theft and anchor bootstrap; one-process lifeboat ceremony; scheme migration and governance of irreversible states; dependency patching; engine verification status; streamed-open disk and file-system requirements; scale of per-customer erasure; roadmap (Section 9.2).
- Phase 2 wire-format hardening (record format version 6, streamed version 7): the data key is secret-masked (ciphertext carries `mu = D XOR pi`, `pi` from the relationship pad key or an independent pad secret, so a curve-only or lattice-only break of the strands no longer reveals `D`; first contact is an explicit `no_pad` downgrade and `payment-otp` refuses it); signed byte records carry a plaintext commitment; 128-bit locator tag with separate per-period hint keys; profile, cascade layers and flags authenticated and tied to the format version; third cascade layer Ascon-AEAD128 for Maximum and `payment-otp` (measured +195 percent at 1 MiB, so not for every profile); witness quorum positions need a post-quantum component; body padding (a 256-byte granule by default, fixed buckets for `payment-otp`, configurable per intent) and blind index minimum of 8 bytes; retained epochs and pad secrets persist across restarts (identity file version 4); strands encapsulate and decapsulate in parallel in fixed order with a validated-key cache; `bounds.toml`, `scripts/check_bounds.py`, hard refusal of out-of-range pin bounds and `Engine::startup_report`.

Earlier design versions (v1 to v3.0) were internal review drafts and were not released.
- Phase 2 (record format versions 6 and streamed versions 7, identity file version 4): the data key is masked by a pad that no strand carries (`mu = D XOR pi`; pad kinds none, relationship-derived and independent pad secret; `no_pad` flag for first contact, refused by `payment-otp`), and Theorem 1 has two branches; a plaintext commitment in the header of signed byte records moves non-repudiation off the key commitment; the locator tag is 128 bits and hint keys change every 16 epochs; profile and cascade layers are authenticated in `wrap_core`, so a re-wrap keeps the content signature valid; Ascon-AEAD128 is a third cascade layer for Maximum and `payment-otp` only (+195.4 percent at 1 MiB, so not used elsewhere); witness schemes need a post-quantum component; body padding to chunk multiples or buckets and an 8-byte blind-index minimum; retained epochs and pad secrets persist across restarts; parallel strands with a bounded key cache; `bounds.toml` with a CI check and a startup report. CO-410 to CO-413 were evaluated and not adopted, with measurements (white paper Section 7.7). Receiver-only storage is a provisioning rule, not a cryptographic separation. Benchmarks (Table 23) are pending a re-run on the new formats; `ascon-aead` is a new, unaudited dependency that does not zeroize its key schedule.

---

*Abri by Aarish Bhesania. Encryption that survives quantum and AI attacks.*
- Red team: `abri redteam` runs 60 live attacks against the real code (real KEMs) and fails on any unexpected result; a mutation matrix of six test-only mutants (pad removed, first-contact gate, recipient binding, wrap count, epoch window, pending escape) shows that each attack bites; the `mutants` feature cannot be built in release. `docs/ATTACKS-TESTED.md` lists every attack, test, result and known limit, and `scripts/check_attacks.py` checks its references in continuous integration.
- Pre-release verification fixes: a hop-by-hop re-wrap (`Engine::rewrap`) carries the masked payload and works only for a record sealed under an independent pad secret shared end to end; a relationship pad is refused with `PadNotCarriable` (use `Engine::rewrap_remask` for key rotation, which needs the pad base); the receiver enforces the cascade layer count of its policy and refuses a streamed head with any layer count but two; a key store persists the retained-epoch window; `Identity::epoch_checkpoint` and `Identity::check_not_rolled_back` detect a restored older identity file against an external checkpoint; the default body padding is a 256-byte granule (fixed buckets stay for `payment-otp`), configurable per intent with `Engine::set_intent_padding`; `abri bench` prints the sizes that the code computes.
