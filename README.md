<p align="center"><img src="https://raw.githubusercontent.com/bhesaniaaarish/abri/main/docs/brand/abri-lockup.png" alt="Abri: encryption that survives quantum and AI attacks" width="720"></p>

<p align="center">
  <a href="https://github.com/bhesaniaaarish/abri/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/bhesaniaaarish/abri/ci.yml?branch=main&style=for-the-badge&label=CI&labelColor=0e1b2a" alt="CI"></a>
  <a href="https://github.com/bhesaniaaarish/abri/actions/workflows/assurance.yml"><img src="https://img.shields.io/github/actions/workflow/status/bhesaniaaarish/abri/assurance.yml?branch=main&style=for-the-badge&label=assurance&labelColor=0e1b2a" alt="Assurance"></a>
  <a href="https://github.com/bhesaniaaarish/abri/releases/latest"><img src="https://img.shields.io/github/v/release/bhesaniaaarish/abri?include_prereleases&style=for-the-badge&color=e3c53a&labelColor=0e1b2a" alt="Release"></a>
  <a href="https://bhesaniaaarish.github.io/abri/attacks-tested.html"><img src="https://img.shields.io/badge/red%20team-60%20attacks%2C%200%20unexpected-3fd08a?style=for-the-badge&labelColor=0e1b2a" alt="Red team"></a>
  <img src="https://img.shields.io/badge/rust-1.91%2B-c22a36?style=for-the-badge&logo=rust&labelColor=0e1b2a" alt="Rust 1.91+">
  <a href="https://github.com/bhesaniaaarish/abri/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2ec5ee?style=for-the-badge&labelColor=0e1b2a" alt="Apache-2.0"></a>
</p>

<p align="center">
  <a href="https://bhesaniaaarish.github.io/abri/"><b>Website</b></a> &nbsp;&middot;&nbsp;
  <a href="https://bhesaniaaarish.github.io/abri/whitepaper.html"><b>White paper</b></a> &nbsp;&middot;&nbsp;
  <a href="https://bhesaniaaarish.github.io/abri/attacks-tested.html"><b>Attacks tested</b></a> &nbsp;&middot;&nbsp;
  <a href="https://bhesaniaaarish.github.io/abri/use-cases.html"><b>Use cases</b></a> &nbsp;&middot;&nbsp;
  <a href="https://github.com/bhesaniaaarish/abri/blob/main/VERIFY.md"><b>Verify a release</b></a> &nbsp;&middot;&nbsp;
  <a href="https://github.com/bhesaniaaarish/abri-payments-modular"><b>Payments fork</b></a>
</p>

# Abri

**Encryption that survives quantum and AI attacks.** Designed and built by [Aarish Bhesania](https://github.com/bhesaniaaarish).

Abri (crate and command `abri`) is an open-source Rust cryptography workspace that keeps data confidential and authentic even when one or more cryptographic algorithms are broken. It combines several independent key-establishment and signature algorithms so that no single break exposes protected data, it carries a pre-committed recovery path for signing keys, and it detects signs of a break and tightens policy in real time. Abri is French for shelter, as in *abri antiatomique*, a fallout shelter: it shelters data against quantum and AI-assisted attacks. Here an AI attack means AI-assisted cryptanalysis and attack automation; the tagline claims no more than Section 2.6 of the [white paper](https://bhesaniaaarish.github.io/abri/whitepaper.html) states: data sealed with a pairwise secret stays confidential after every public-key family breaks, by any means, while that secret is not stolen and one derivation construction and one cipher hold. It does not claim protection of compromised endpoints, of custodians against social engineering, or against side channels beyond constant-time code.

**Headline claim.** Confidentiality is preserved even under the simultaneous collapse of all participating public-key families, provided the independently provisioned secret and the surviving symmetric primitives hold (white paper, Theorem 1). It covers records whose wraps carry the pairwise secret: every Default and Maximum wrap, and Compact wraps when a secret is provisioned. A Compact wrap without one, including every first-contact wrap, rests on its public-key strands alone.

### Abri compared

Abri does not raise the floor. It raises the number of things that must fall after the floor is breached. Against a pure cryptanalyst its floor equals ML-KEM-768 with AES-256 (2^256 classically, about 2^128 with Grover's algorithm).

| | Classical (age or OpenPGP style) | PQC only (ML-KEM-768, AES-256) | Hybrid TLS 1.3 (X25519, ML-KEM-768) | Abri |
|---|---|---|---|---|
| Quantum floor | Broken by Shor | About 2^128 | That of ML-KEM-768 | About 2^128, the same rung |
| After AES-256 falls | Lost if AES is the cipher | Lost | Lost for AES suites | Holds through ChaCha20-Poly1305 |
| After every public-key family falls | Lost | Lost | Lost | Holds when the wrap carries the secret |
| Stolen long-term secret | Past messages lost | Past messages lost | Past sessions keep forward secrecy | Secret or decapsulation keys alone: holds; both: lost |
| 1 KiB message | | | | Compact 2,842 bytes, seal 1.49 ms; Default 27,624 bytes, seal 1.95 ms; stream message 1,105 bytes, 0.0115 ms |
| Maturity | Decades, interoperable | FIPS 203, validated modules | Standardized, widely deployed | Research release, own format, no validation |

Which to use: transport uses hybrid TLS 1.3; archives that must stay secret for 10 to 30 years use Abri with the pairwise secret; regulated environments use a FIPS-validated module. The full comparison is at the start of the [white paper](https://bhesaniaaarish.github.io/abri/whitepaper.html).

Requires Rust 1.91 or newer. The C interface (`abri-ffi`) covers a subset of the Rust facade: sealing, opening, re-wrapping, signed seals, authority keys, endorsements, protected identities, streaming seal and open, and stream sessions. Advisories, the trust anchor, the pairwise path and evidence records are Rust only (see [docs/FFI.md](https://github.com/bhesaniaaarish/abri/blob/main/docs/FFI.md)).

## Why it exists

Algorithms can break silently. A large quantum computer would break RSA and elliptic curve schemes without warning to the people who rely on them, and AI-assisted cryptanalysis may weaken a lattice, code-based or symmetric construction before any public announcement. Data recorded today can be decrypted later, and a signature scheme that fails invalidates trust in everything it signed. Systems that depend on one algorithm, or on one family of algorithms, have no recovery path. `abri` is designed so that a single break is an event that the system survives and reports, not a catastrophe.

## The three ideas

1. **Woven keys.** Each message key is derived from the shared secrets of several strands (ML-KEM, FrodoKEM, HQC as a candidate, and P-384), from every ciphertext, and from a relationship secret that advances with each exchange. The derivation uses two independent constructions, KMAC256 and HMAC-SHA-512, combined by XOR. An attacker must break every counted strand, or the relationship secret, to recover a key. Data is then encrypted with AES-256-GCM inside ChaCha20-Poly1305.
2. **Composite signatures with lifeboats.** Operational signatures combine ML-DSA with ECDSA P-384 in the RFC 10073 composite shape, and both components must verify. Each signing identity commits in advance to a recovery key (a lifeboat) held in a witnessed key event log, so that a forged or broken signing algorithm can be escaped without losing the identity.
3. **Detection with real-time switching.** Canaries, sentinels and telemetry detect evidence that an algorithm has failed. A signed, forward-only policy moves algorithm states from Candidate to Active, Watch, Deprecated and Compromised. Automation can only add protection: it can never remove a strand, clear a hold or declare a compromise without signed authority.

## Plug and play

Abri builds from vendored sources with no network access (see [BUILD.md](https://github.com/bhesaniaaarish/abri/blob/main/BUILD.md)):

```sh
cargo build --offline --release        # the CLI is then target/release/abri
target/release/abri selftest           # known answers, canaries and round trips
```

Command line, a payment notice relayed through a payment switch (the switch re-wraps the key and never sees the payload). A one-time password uses the `payment-otp` intent instead, which also needs `--sign` at seal and `--signer` at open and opens only once (see [docs/CLI.md](https://github.com/bhesaniaaarish/abri/blob/main/docs/CLI.md)):

```sh
abri keygen --profile compact --out keys --name payment-switch
abri keygen --profile compact --out keys --name beneficiary-bank
abri seal   --to keys/payment-switch.pub --intent payment-notice --in otp.txt --out hop1.env
abri rewrap --id keys/payment-switch.id --intent payment-notice --allow-first-contact \
            --to keys/beneficiary-bank.pub --in hop1.env --out hop2.env
abri open   --id keys/beneficiary-bank.id --intent payment-notice --allow-first-contact \
            --in hop2.env --out otp.out
```

Receivers always name the intents they accept; first contact (no relationship secret yet) must be allowed explicitly. Default and Maximum intents also need the symmetric secret strand, provisioned out of band and never sent over public-key transport (`abri secret new`, `split`, `join`, `install`, `attach`). [docs/CLI.md](https://github.com/bhesaniaaarish/abri/blob/main/docs/CLI.md) lists every command; [docs/FFI.md](https://github.com/bhesaniaaarish/abri/blob/main/docs/FFI.md) covers the C library.

Rust, with the `abri` facade crate:

```rust
use abri::{Engine, Expect, Guarantee, Identity, Profile, SecretStrand};

fn main() -> abri::Result<()> {
    let engine = Engine::new(); // default policy and intents

    // The recipient creates an identity and a secret strand for this sender, installs the
    // secret, and hands the sender its public bundle with the secret attached (out of band).
    let mut bank = Identity::generate_for(b"beneficiary-bank", &[Profile::Default])?;
    let secret = SecretStrand::generate()?;
    bank.install_secret("payment-switch", secret.clone())?; // bound to the peer label
    let to_bank = bank.export_public()?.with_secret(secret.clone());

    // Seal by intent: the policy picks the strands, profile and floors.
    // `seal_detailed` also says what protects the record: SecretStrand here, PublicKeyOnly for a
    // wrap without a relationship secret (first contact).
    let (sealed, guarantee) = engine.seal_detailed("default", &[to_bank], b"payment instruction")?;
    assert_eq!(guarantee, Guarantee::SecretStrand);

    // The receiver states what it expects and learns what authenticated the data.
    let opened = engine.open(&bank, &sealed, &Expect::intent("default"))?;
    assert_eq!(&opened.plaintext[..], b"payment instruction");
    assert_eq!(opened.relationship, Some(secret.relationship()));
    assert_eq!(opened.peer.as_deref(), Some("payment-switch"));
    assert!(!opened.first_contact);
    assert_eq!(opened.guarantee(), Guarantee::SecretStrand);
    Ok(())
}
```

### Running for longer than 90 days

`Engine::new`, `Engine::try_new` and `Engine::with_preset` build a policy that the engine renews itself (valid for 10 years), so a server that starts once keeps sealing and opening for years with no action. Profile horizons still apply and end with a clear error that says to raise the profile. If you build an engine from a policy of your own (`Engine::with_policy`), a policy past its validity and the 7-day grace is refused with an error that names the remedy: apply a newer advisory, or call `Engine::renew_default_policy` (C: `abri_engine_renew`) for a locally managed policy. See section 1.7 of [docs/USE-CASES.md](https://bhesaniaaarish.github.io/abri/use-cases.html).

### Size limits

One envelope holds at most 64 MiB by default, and the same limit applies when sealing, opening and re-wrapping, so an envelope that seals also opens. Data of any size is sealed as a stream instead: `Engine::seal_stream` reads from any `Read` and writes to any `Write` one 64 KiB chunk at a time, in memory that does not depend on the size (`abri seal` does it by itself for a file above the limit; C: `abri_seal_stream`, `abri_seal_fd`). No streamed open releases plaintext before the whole stream is verified: `Engine::open_stream_to_file` and `open_stream_into` stage it in a file without a name or a bounded buffer that becomes visible only then, and `Engine::open_stream` reads a seekable input twice (C: `abri_open_stream_to_path`, `abri_open_fd`, `abri_open_stream`; see section 6 of [docs/USE-CASES.md](https://bhesaniaaarish.github.io/abri/use-cases.html)). Keys can be kept behind the `KeyStore` trait (`FileKeyStore`, `MemoryKeyStore`, or your own over an HSM or a cloud key service, see section 1.8).

Runnable examples (`cargo run --offline --release -p abri --example <name>`):

| Example | Use case |
|---|---|
| `payment_otp` | Payer app to payment switch to beneficiary bank, end to end and hop by hop |
| `pii_storage` | Personal data per field, blind-index search, key rotation, crypto-shredding, honey records |
| `api_payloads` | Stream sessions for API traffic with a small per-request overhead |
| `password_storage` | Argon2id with a pepper sealed under the Maximum profile |
| `backup_archive` | Long-lived archives under authority signatures and evidence renewal |
| `realtime_switch` | Detection signals and signed advisories that switch algorithms without redeploying |
| `trust_anchor` | Writes a key event log and shows the certified trust anchor flow on the command line |
| `persistent_replay_store` | A file-backed replay store that survives a restart |

[docs/USE-CASES.md](https://bhesaniaaarish.github.io/abri/use-cases.html) explains how to deploy each case modularly and at scale.

## Crate map

| Crate | Purpose |
|---|---|
| `abri-core` | Canonical encoding, labels registry, dual-construction primitives, algorithm identities, strand and signature traits |
| `abri-strands` | KEM strands: ML-KEM, FrodoKEM, HQC (candidate), P-384 DHKEM, X25519 sentinel |
| `abri-sig` | ML-DSA, ECDSA P-384, SLH-DSA, LMS, composite and batch signatures |
| `abri-envelope` | Weave, secret-strand ratchet, cascade AEAD, record envelopes, stream sessions |
| `abri-kel` | Key event log, witnessed checkpoints, lifeboat commitments, escape and reserve chain |
| `abri-policy` | Signed forward-only policy, profiles, intents, advisories, stale-policy rules, safe-action detector |
| `abri-canary` | Keyless canaries, sentinels and honey records for break detection |
| `abri-ops` | Census, re-wrap, re-key, migration records, evidence trees, ML-KEM twin engine |
| `abri` | Plug-and-play facade: identities, bundles, seal and open by intent, streams, storage presets |
| `abri-cli` | The `abri` command line tool |
| `abri-ffi` | C ABI over the facade, with a hand-written header (`crates/abri-ffi/include/abri.h`) |

## Fork: abri-payments-modular

[abri-payments-modular](https://github.com/bhesaniaaarish/abri-payments-modular) is a fork of Abri by the same author for post-quantum payment messaging: party A sends through a central switch to party B, with tokens from third-party issuers, one source of trust, and automatic algorithm fallback on a signed break notice. Every primitive comes from the FIPS 140-3 validated AWS-LC module (ML-KEM-512/768/1024, ML-DSA-44/65/87, ECDH and ECDSA on P-256, P-384, P-521, Ed25519). Read its [white paper](https://github.com/bhesaniaaarish/abri-payments-modular/blob/main/docs/payments/index.html) and [full text](https://github.com/bhesaniaaarish/abri-payments-modular/blob/main/crates/abri-payments-modular/docs/WHITEPAPER.md). The fork keeps this workspace unchanged and links back here.

## Status

Research release. Abri was assessed by several different large-parameter open AI models, run outside the development process, each asked to attack the release package under worst-case assumptions (simulated classical, quantum and AI-assisted attacks, a compromised authority key, stolen secrets, hostile peers and operators); earlier, separate independent reviewer passes ran internal adversarial reviews during development. Every finding was fixed, documented as a limit or placed on the roadmap ([docs/TRACEABILITY.md](https://github.com/bhesaniaaarish/abri/blob/main/docs/TRACEABILITY.md)). Several assessors could not run the code; their executed attacks are reproduced in the test suite, which is what demonstrates survival. These were AI-model assessments, not a human audit: no independent human audit has been performed yet, and one is recommended before production use. Do not use Abri as the sole protection for high-value data until then.

Several pinned engines are pre-1.0 releases, among them `hqc-kem` 0.1.0-rc.2, a release candidate that implements the uncounted HQC Candidate strand and is on by default (feature `hqc`); build with `--no-default-features` on `abri-strands`, or leave HQC out of the policy, to avoid it. FrodoKEM, HQC, SLH-DSA and LMS each run on a single engine (white paper, Section 6.5).

## Tested against

`abri redteam` runs 60 live attacks against the real code with real ML-KEM-768, FrodoKEM-976, HQC-3 and P-384: 56 are survived and 4 are controls that Abri is documented to lose (the secret, the pad secret and every strand together; a derived pad; first contact with every strand broken; a re-wrap that keeps the data key). Six test-only mutants, each removing one protection, are beaten by the same attacks, and the real build beats them. The workspace has 662 passing tests and eight TLA+ configurations. Every attack, what the attacker held, where its test lives and the known limits are in [docs/ATTACKS-TESTED.md](https://bhesaniaaarish.github.io/abri/attacks-tested.html).

## Documentation

- [docs/WHITEPAPER.md](https://bhesaniaaarish.github.io/abri/whitepaper.html): design, threat model, security analysis and limitations
- [docs/USE-CASES.md](https://bhesaniaaarish.github.io/abri/use-cases.html): payments, storage, passwords, backups and messaging
- [BUILD.md](https://github.com/bhesaniaaarish/abri/blob/main/BUILD.md): offline build, test and release instructions
- [docs/RUNBOOK-BREAK-DAY.md](https://github.com/bhesaniaaarish/abri/blob/main/docs/RUNBOOK-BREAK-DAY.md): alert signals, the break-day procedure, desynchronized relationships and ceremonies
- [docs/ATTACKS-TESTED.md](https://bhesaniaaarish.github.io/abri/attacks-tested.html): every attack tested, the red team table and the known limits
- [docs/TRACEABILITY.md](https://github.com/bhesaniaaarish/abri/blob/main/docs/TRACEABILITY.md): every assessment finding, its disposition and where it is handled
- [SECURITY.md](https://github.com/bhesaniaaarish/abri/blob/main/SECURITY.md): reporting vulnerabilities and known limitations
- [CONTRIBUTING.md](https://github.com/bhesaniaaarish/abri/blob/main/CONTRIBUTING.md), [CHANGELOG.md](https://github.com/bhesaniaaarish/abri/blob/main/CHANGELOG.md), [ACKNOWLEDGEMENTS.md](https://github.com/bhesaniaaarish/abri/blob/main/ACKNOWLEDGEMENTS.md)

## Author

<table><tr>
<td width="110" align="center"><a href="https://github.com/bhesaniaaarish"><img src="https://github.com/bhesaniaaarish.png?size=200" width="96" alt="Aarish Bhesania"></a></td>
<td>

**Aarish Bhesania**, creator of Abri. Abri is designed, built and maintained by Aarish Bhesania, who works on payment and cryptography infrastructure in Mumbai, India. Reviews, questions and build work are welcome.

<a href="https://github.com/bhesaniaaarish"><img src="https://img.shields.io/badge/GitHub-bhesaniaaarish-0e1b2a?style=for-the-badge&logo=github" alt="GitHub"></a>
<a href="https://www.linkedin.com/in/aarishbhesania"><img src="https://img.shields.io/badge/LinkedIn-aarishbhesania-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white" alt="LinkedIn"></a>

</td></tr></table>

## License

Apache-2.0. Copyright 2026 Aarish Bhesania. See [LICENSE](https://github.com/bhesaniaaarish/abri/blob/main/LICENSE) and [NOTICE](https://github.com/bhesaniaaarish/abri/blob/main/NOTICE). The Abri name and logo identify Aarish Bhesania's project; Apache-2.0 Section 6 grants no right to use them as marks.

<p align="center"><img src="https://raw.githubusercontent.com/bhesaniaaarish/abri/main/docs/brand/abri-emblem-512.png" alt="Abri emblem" width="110"><br><b>Abri</b> by Aarish Bhesania<br><sub>Encryption that survives quantum and AI attacks</sub></p>
