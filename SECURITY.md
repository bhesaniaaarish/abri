# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes, security fixes on the latest 0.1 release |
| Earlier | No |

## Reporting a vulnerability

Report vulnerabilities privately to the author, Aarish Bhesania, through a GitHub security advisory on this repository (the Security tab, then "Report a vulnerability"). Do not open a public issue for a suspected vulnerability. Include the affected crate and version, a description, and a reproduction if possible. Reports are acknowledged within 5 working days, a first assessment follows within 14 days, and a coordinated disclosure date (90 days by default, sooner for a fix that is ready) is agreed with you.

If the Security tab offers no "Report a vulnerability" button (private vulnerability reporting must be enabled in the repository settings under Code security), open a public issue titled "Security contact request" that contains no technical details, and the maintainer will arrange a private channel and a public key for encrypted reports.

## Scope

In scope: logic errors, key or plaintext leakage, nonce or key reuse, missing authentication, key commitment failures, policy or advisory bypass, key event log and checkpoint consistency flaws, memory safety in `abri-ffi`, and incorrect handling of malformed input in any crate.

Out of scope: weaknesses in the underlying standardised algorithms themselves (report these to the relevant standards body or crate author), attacks that require control of the host operating system or physical access, and issues in vendored third-party crates that are not reachable through this workspace (report them upstream).

## Known limitations

- The HQC strand is pre-standard. It is a Candidate and is never counted toward a security floor until a signed advisory marks it Active.
- Security proofs in the quantum random oracle model (QROM) for parts of the construction are open items; see the limitations section of docs/WHITEPAPER.md.
- No independent human audit has been performed, and one is recommended before production use; it is a research release. Abri was assessed by several large-parameter open AI models run outside the development process, after internal adversarial reviews by separate independent reviewer passes during development (docs/WHITEPAPER.md, Section 7.4; docs/TRACEABILITY.md). Priorities for a human audit: the one-time LMS layer over hbs-lms and the KMAC256 composition on cSHAKE256.
- A whole older copy of an identity file or key store cannot be detected by the file itself: a restored file reopens records of epochs that were since erased. Keep `Identity::epoch_checkpoint()` in a store that is not rolled back with the file and call `Identity::check_not_rolled_back` after every load; without that anchor the limit stands. The retained-epoch window is persisted by the identity file and by a key store, but not by the portable 152-byte secret exchange form.
- A hop-by-hop re-wrap (`Engine::rewrap`) carries the masked data key and works only for a record sealed under an independent pad secret that the sender shares with the final recipient (or for a first-contact record). A relationship-pad record is refused with `PadNotCarriable`; key rotation of one's own data uses `Engine::rewrap_remask`. The ingress cannot check the key commitment of a carried payload; the final recipient does. The C ABI and the command line tool cannot provision a pad secret yet.
- The `redteam` feature of `abri-envelope` (the attacker's view of an open, for `abri redteam`) is enabled by `abri-cli`, so a workspace build that unifies features compiles it into `libabri_ffi.a` and the rlib; the `cdylib` and any package built on its own (`cargo build --release -p abri-ffi`) do not contain it. Build release libraries per package. The `mutants` and `testing` features refuse to compile only in builds without debug assertions, so a deliberate build with debug assertions and those features is a test build and must never ship.
- `Engine::set_monotonic` and the fixed clock are public test seams; they expose no secret, but a caller that sets one controls the time the engine uses.
- Accepted risk: the key schedule of `ascon-aead` 0.6.1, the third cascade layer, is not zeroized after use, because the crate's `zeroize` feature does not build at that version and the vendored crate is not patched by hand (that would break its recorded checksums). The layer exists only for the `Maximum` profile and the `payment-otp` intent. The residual exposure is a copy of the Ascon layer key in freed memory of a process the attacker can already read, which is the host-compromise case that is out of scope above. It does not weaken the cascade: Proposition 5 needs only one sound layer, and the two layers AES-256-GCM and ChaCha20-Poly1305, whose keys are zeroized through their dependencies, already satisfy it, so a leaked Ascon key leaves the cascade as strong as its other two layers. The risk is revisited when `ascon-aead` ships a build with a working `zeroize` feature (docs/WHITEPAPER.md, Section 6.3, residual copies, and the limits of Phase 2).
- Constant-time behaviour depends on the dependencies and the compiler; it has not been verified on every platform.
- Several dependencies are young: libcrux ML-KEM and ML-DSA (0.0.13), RustCrypto ml-kem 0.3.7, ml-dsa 0.1.3 and slh-dsa 0.2.0, hqc-kem 0.1.0-rc.2 (a release candidate, enabled by the default feature `hqc` of `abri`, `abri-cli` and `abri-canary`; build `abri` with `default-features = false` to exclude it, in which case the Default and Maximum profiles run without their HQC Candidate strand), hbs-lms 0.2.0-alpha.1 and frodo-kem-rs 0.10.0. Accepted risk: hbs-lms 0.2.0-alpha.1 is a pre-release crate and is not feature-gated, because the one-time LMS layer is part of every signature verification; it is pinned exactly, vendored, covered by the RFC 8554 and NIST ACVP known-answer files and by the `lms_verify` fuzz target, and is a stated priority for a human audit. FrodoKEM, HQC, SLH-DSA and LMS run on one engine each, without a twin, and only the libcrux ML-KEM engine is relied on as formally verified. Abri limits the effect of a defect in one of them by running ML-KEM on two independent engines that must agree, by requiring every signature component to verify, and by never depending on a single strand, but a defect in a shared primitive (for example SHA-2 or SHA-3) affects every construction that uses it. ACKNOWLEDGEMENTS.md lists every dependency and its license.
- Dependencies are pinned and vendored, so upstream fixes are not picked up automatically. A fix in a dependency is handled as a vulnerability report: the pin is raised, the vendor directory is regenerated and reviewed, the offline suite runs, and a 0.1.x patch release follows; an advisory can retire the faulty implementation identity before every host upgrades (docs/WHITEPAPER.md, Section 6.4). Continuous integration has no networked advisory check yet.
- Operational limits are stated in Section 10 of docs/WHITEPAPER.md, among them pre-authentication work per envelope, the lifeboat ceremony that must run in one process, and governance controls for irreversible algorithm states that the code does not enforce.

---

*Abri by Aarish Bhesania. Encryption that survives quantum and AI attacks.*
