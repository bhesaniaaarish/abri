# Use cases of the Abri facade

Six use cases ship as runnable examples of the `abri` crate, beside two integration examples (`trust_anchor`, `persistent_replay_store`). Each section names the preset and intent, shows the flow as a Mermaid diagram, lists the exact algorithms used at every step (what seals with, what opens with), gives the sizes that the examples print, and explains how to plug the use case into an existing system.

Payment examples use generic terms only: payer app, payment switch and beneficiary bank. The beneficiary bank may be the payer's own bank in many networks, and the same code applies.

Run any example offline with:

```sh
cargo run --release --example <name> -p abri
```

| Example | Preset | Intents | Profile | Run time (release build, measured on a 4-core cloud virtual machine) |
|---|---|---|---|---|
| `payment_otp` | Payments | `payment-otp` (signed, single use), `payment-instruction` | Compact, Default | 0.1 s |
| `pii_storage` | SecureStorage | `pii-record` | Maximum | 0.2 s |
| `api_payloads` | ApiTraffic | `api-window` | Compact | 0.1 s |
| `password_storage` | Passwords | `password-pepper` | Maximum | 0.6 s |
| `backup_archive` | Backups | `backup-archive` | Maximum | 1.4 s |
| `realtime_switch` | Payments | `payment-notice` | Compact raised to Default | 1.3 s |
| `trust_anchor` | Payments | `payment-otp` | Compact | 0.5 s |
| `persistent_replay_store` | none (stream receiver state) | none | none | 0.01 s |

## 1. Common building blocks

### 1.1 The API

| Call | Purpose |
|---|---|
| `Identity::generate(id)`, `Identity::generate_for(id, &[Profile])` | Create keys: one key pair per strand of the chosen profiles (with their standby strands) and an operational signing key. |
| `Engine::export_public(&Identity)`, `Identity::export_public()` | Produce the `PeerBundle`: public keys, a validity time and a self-signature, made on the ML-DSA engine the policy permits (the `Identity` method uses the twin engine and no policy). Safe to publish; pin `PeerBundle::fingerprint()` out of band. `Engine::verify_bundle` re-checks a received bundle under the policy. |
| `Identity::save(path, passphrase)`, `Identity::load(path, passphrase)` | Store the identity encrypted: Argon2id (RFC 9106) derives a key pair from the pass phrase, and the cascade AEAD protects the content. |
| `Engine::seal(intent, &[PeerBundle], data)` | Record mode: seal to one or more recipients. |
| `Engine::seal_detailed(intent, &[PeerBundle], data)` | As `seal`, and also returns the `Guarantee` of the record: `SecretStrand` when every wrap carries a relationship secret, `PublicKeyOnly` when any wrap rests on the public-key strands alone (first contact, or Compact with no secret provisioned). It is computed from the strands and first-contact flag that the engine weaves, not by reading the envelope. `seal_with_detailed`, `seal_signed_with_detailed` and `seal_authority_signed_with_detailed` do the same for the other seals, and `StreamSealed::guarantee` for streams. `seal` and the other existing calls are unchanged. |
| `Engine::seal_signed(intent, &Identity, &[PeerBundle], data)` | Record mode with the sender's content signature, which every recipient can verify. |
| `AuthorityKey`, `Engine::seal_authority_signed(intent, &AuthorityKey, &[PeerBundle], data)` | Content signature by an authority composite (ML-DSA, SLH-DSA, ECDSA P-384), valid in worst-case authenticity mode; required with `Expect::signed_by_authority`. |
| `Engine::open(&Identity, envelope, &Expect)` | Open a record of an expected intent (`Expect::intent("payment-otp")`), optionally from a required signer (`Expect::signed_by`) and with first contact only when allowed (`Expect::allow_first_contact`). Returns an `Opened`: the plaintext and the intent, mailbox, relationship with the peer label it was installed for, epoch, strands, the profile that the strands meet under the receiver's policy (`None` when they meet none, under advisory skew), the profile the header claims, and the signer that authenticated it; `Opened::guarantee()` gives the `Guarantee` that the record actually met, the same answer that `seal_detailed` gave the sender. Every failure is `Error::OpenFailed`. |
| `Engine::rewrap(&Identity, envelope, &Expect, &[PeerBundle])` | Replace the wraps without decrypting the data (payment switch hop, Pattern B). It carries the masked payload, so it needs a record sealed under an independent `PadSecret` shared by the sender and the final recipient; a relationship-pad record is refused with `PadNotCarriable`. `Engine::rewrap_remask` is the owner's re-wrap (key rotation, moving data to another mailbox); never opens Compromised strands (`Engine::migrate_rewrap` and `Engine::migrate_rewrap_remask` are for the migration orchestrator; only the latter unmasks). |
| `Engine::seal_stream`, `Engine::open_stream_into` with `FileSink` or `MemorySink`, `Engine::open_stream_to_file`, `Engine::open_stream` | Seal from any `Read` to any `Write` chunk by chunk, in memory that does not depend on the size; open without releasing any plaintext before the whole stream is verified: into a file that appears only then, into a bounded buffer, or to any `Write` from a seekable input read twice (section 6). |
| `KeyStore`, `FileKeyStore`, `MemoryKeyStore`, `Engine::with_key_store` | Identities, relationship secrets and peer bundles behind a trait; HSM or key service integration in section 1.8. |
| `StreamSession::initiate`, `StreamSession::accept`, `StreamAcceptor` | Stream mode for API traffic: one weave per window, single-use handshakes, shared replay stores, window limits. |
| `Engine::seal_field`, `Engine::open_field`, `BlindIndexKey`, `HoneyLedger` | Field-level protection of personal data (values padded to length buckets). |
| `PasswordStore` | Argon2id password hashes with a protected pepper. |
| `ArchiveAuthority`, `Engine::census_register` | Evidence records and the census ledger for backups. |
| `Engine::observe(signal, impl)` | Detection hook: apply a policy signal as safe actions. |
| `Engine::sign_advisory(adv, &[(i, &AuthorityKey)])`, `Engine::apply_authority_advisory(adv, issuers, m)` | Policy advisories signed by M of N distinct authority-composite issuers (2M > N, hash-based component required), signed and verified on the ML-DSA engine the policy permits (`sign_advisory` without an engine uses the twin). |
| `AnchorPin`, `TrustAnchor`, `Engine::with_trust_anchor`, `Engine::advance_trust_anchor_with_entries`, `Engine::apply_certified_advisory` | Resolve bundles, signers, advisory issuers, record and archive keys and re-wrap targets through the certified state of a pinned key event log (section 1.6). |
| `Engine::archive`, `Engine::verify_evidence`, `Engine::verify_migration`, `Engine::verify_erasure` | Evidence and lifecycle records at the engine's time, checked against the trust anchor when one is configured. |
| `Engine::endorse`, `Engine::endorse_authority`, `Engine::verify_endorsed`, `Engine::verify_endorsed_authority` | Endorsements under the policy (operational endorsements refused in worst-case mode), signed and verified on the ML-DSA engine the policy permits. |
| `Preset`, `default_policy`, `default_intents` | Intents per kind of system, and the default policy. |

### 1.2 Profiles and default intents

An intent is a named data class with a profile and a secrecy lifetime. The default intents are `compact` (Compact, 30 days, allowed at first contact), `default` (Default, 10 years) and `maximum` (Maximum, 30 years). Maximum and `payment-otp` records use three cascade layers (AES-256-GCM, ChaCha20-Poly1305, Ascon-AEAD128), because the third layer is measured at +195 percent for 1 MiB and is kept for them only. The secret strand is mandatory for the Default and Maximum profiles: the engine refuses to seal without it, and first contact may seal only Compact data with a secrecy lifetime of at most one year. The profile horizon applies as an error: the engine refuses to seal when the seal time plus the secrecy lifetime passes the horizon of the profile.

| Profile | Strands woven | Counted floor (families, groups) | Horizon | Operational signature |
|---|---|---|---|---|
| Compact | ML-KEM-768, DHKEM(P-384, HKDF-SHA384), secret strand when provisioned. Standby: FrodoKEM-976. | 2, 2 | 2031-01-01 | ML-DSA-65 with ECDSA P-384 (RFC 10073) |
| Default | ML-KEM-768, FrodoKEM-976, HQC-3 (Candidate), DHKEM(P-384, HKDF-SHA384), secret strand. Standby: Classic McEliece-6960119 (cargo feature `mceliece`). | 3, 3 | 2046-01-01 | ML-DSA-65 with ECDSA P-384 |
| Maximum | ML-KEM-1024, FrodoKEM-1344, HQC-5 (Candidate), DHKEM(P-384, HKDF-SHA384), secret strand. Standby: Classic McEliece-6960119. | 3, 4 | 2076-01-01 | ML-DSA-87 with ECDSA P-384 |

A Candidate strand (HQC) is woven but never counted toward the floor until an advisory marks it Active. The secret strand counts as the Symmetric family.

Which theorem covers which profile: the worst-case guarantee of the white paper (Theorem 1(a): the data key is masked by a pad that no strand carries, so confidentiality survives the break of every public-key family while the pad key is not stolen) covers only wraps that carry a pad, which Default and Maximum always do. A Compact wrap without a provisioned secret, including every first-contact (`no_pad`) wrap, is outside Theorem 1(a): it is secure only while ML-KEM-768 or DHKEM(P-384) is (Theorem 2), so a quantum computer together with a module-lattice break opens it. Compact is the profile a new integration reaches first; provision the secret strand before relying on Compact for anything that must outlive a break. The sender is told which case it got: `Engine::seal_detailed` returns `Guarantee::PublicKeyOnly` for exactly the wraps outside Theorem 1(a) (Compact, no secret provisioned, first contact allowed, short secrecy lifetime; Default and Maximum refuse to seal without the secret, so they never return it), and `abri seal` prints a warning to standard error in that case. Check the guarantee in code that must not weaken silently: `let (envelope, guarantee) = engine.seal_detailed(...)?; assert_eq!(guarantee, Guarantee::SecretStrand);`.

Choose the profile by how long the data must stay secret (white paper, Section 5.6):

| Data lifetime | Profile | Required with it |
|---|---|---|
| Minutes to hours (a one-time password, a session key) | Compact is acceptable | A record replay store or your own set of record identifiers; a short intent lifetime; first contact refused by `payment-otp` and otherwise allowed only explicitly; the secret strand provisioned as soon as the relationship exists |
| Days to a year (payment instructions, personal data in transit) | Default | The secret strand installed out of band; re-wrap on receipt; record replay protection |
| Years to decades (records that cannot be re-encrypted later) | Maximum | The secret and the storage secret in separate custody; a re-wrap cadence shorter than the profile horizon; an accepted migration plan for the day FrodoKEM or HQC breaks |

Envelope sizes show the profile to anyone who sees the traffic (a wrap with the secret strand is about 1.4 KB in Compact, 26 KB in Default and 38 KB in Maximum) and the body length shows the plaintext length; pad sensitive bodies if their length matters.

### 1.3 What `seal` does

For every recipient the engine asks the policy for the strands (profile, states, Holds, enabled standby strands), then:

1. Draws a random 64-byte data key pair (two independent 256-bit halves).
2. Encapsulates to every strand of the recipient: ML-KEM (libcrux-ml-kem, cross-checked by RustCrypto ml-kem, fail closed on disagreement), FrodoKEM salted with AES, HQC, DHKEM(P-384, HKDF-SHA384) per RFC 9180.
3. Weaves the shared secrets: `T = lp("ABRI-KEM-v4") || lp(header core) || for each strand lp(ss) || lp(ct) || lp(digest of the encapsulation key)`, `k1 = SHA3-256(T)`, `k2 = SHA-512/256(T)`, and the weave key pair is `KMAC256(secret.k, k1) XOR HMAC-SHA-512(secret.h, k2)` for each half. The secret strand is the relationship secret pair that keys the weave. Without it (first contact) the pair is zero, the wrap is flagged and carries pad kind 0 and the record flag `no_pad`.
4. Masks the data key pair with a pad that no strand carries (`mu = D XOR pi`, `pi` derived from the relationship secret, or from an independent pad secret when one is installed, and bound to the record identifier and the pad epoch), then wraps `mu` under the weave key pair with the cascade: AES-256-GCM inside ChaCha20-Poly1305 (Ascon-AEAD128 outermost for Maximum and `payment-otp`), keys from the dual KDF (KMAC256 XOR HMAC-SHA-512) under distinct labels. A wrapped key is 64 bytes plus one 16-byte tag per layer. First contact has no pad and carries `D` itself.
5. Commits to the data key pair with `dcommit` (KMAC256 and HMAC-SHA-512, 64 bytes) in the header, and, for a signed record, commits to the plaintext with a 64-byte `digest2` value that the content signature covers, so a signer cannot later claim another plaintext. Both are checked before any plaintext is returned.
6. Pads the framed plaintext (to a multiple of the chunk size by default, to a size bucket for `payment-otp`; streams are not padded) and encrypts it with the same cascade in 64 KiB chunks (STREAM: 11-byte chunk counter and a final-flag byte as the nonce).

The body is sealed first. Each wrap then authenticates, as associated data, the digest of the record header (which carries the intent name, the profile code, the signature flag and the signer key identifier), the digest of the body, the digest of the recipient set and the digest of its own strand ciphertexts; its prefix names the recipient and, for a wrap with the secret strand, carries a 44-byte locator (a fresh 16-byte nonce, a 4-byte keyed hint, keyed per period of 16 epochs, that lets the receiver discard foreign locators cheaply, a 16-byte tag and the epoch masked, all under the relationship root), the pad kind and the pad epoch, instead of the relationship identifier and epoch, so wraps of one relationship cannot be linked by an observer; the prefix and the epoch enter the weave. A co-recipient that knows the data key can therefore neither replace the body nor add or remove a wrap whose relationship secret it does not hold. The wrap payload sizes are: Compact 1,281 bytes, Default 26,051 bytes, Maximum 37,894 bytes (ciphertexts of the strands plus the wrapped masked key pair); with framing, a wrap with the secret strand takes `wrap payload + 72 + L + 2n + 4k` bytes for `n` strands (the secret strand included) of which `k` are key encapsulations and a recipient identifier of `L` bytes, that is 1,367 + L in Compact, 26,149 + L in Default and 37,992 + L in Maximum; a first-contact wrap takes `wrap payload + 28 + L + 2n + 4k` (1,321 + L in Compact). A record adds a header of `116 + intent length` bytes (128 more when signed: the signer identifier and the plaintext commitment), 32 bytes of salt in a signed body, padding, and 32 bytes per 64 KiB chunk (48 with three layers), and the facade envelope adds 9 bytes plus the content signature, if any.

`open` runs the same steps in the other direction: parse once (at most 1,024 wraps, no repeated recipient or strand, at most 64 MiB by default), check the receiver's expectation (intent, signer, first contact), derive the profile that the wrap's strands meet (a header code above it is reported in `Opened::claimed_profile` and as a warning, not refused, so advisory skew between sender and receiver never blocks an open; the floor decides), find the relationship by recomputing the locator tag under every relationship installed for the addressed mailbox (a keyed hint over the window of hint periods, one AES-256 block and one SHA-256 compression per key, with no early exit, and the tag is recomputed only where the hint matched; the bound is `Engine::with_max_relationship_search`; the C interface has `abri_engine_set_max_relationship_search`) and refuse an epoch more than 64 ahead of it, then the policy check (a Compromised algorithm is refused), decapsulate every strand on an engine whose implementation identity may run, weave, unwrap the masked key pair under associated data that covers the body actually received and remove the pad, check the key commitment, verify the content signature, and only then decrypt the chunks. Nothing is returned unless everything authenticates, and every failure is the same error.

### 1.4 Provisioning the secret strand

The secret strand never travels by public-key transport. `SecretStrand::generate()` draws the 512-bit secret and a random 16-byte relationship identifier (a local handle, never on the wire), and derives the relationship root `R = dkdf_pair(s_0, relationship, "ABRI-REL-ROOT-v1")`, which the ratchet leaves unchanged and which keys the wrap locator and the storage secret. `SecretStrand::split()` produces two components (one share of the secret and the root is uniformly random, the other is the secret and the root XOR the first; both carry the relationship identifier and epoch). Two custodians carry or enter them separately together with the key check value (`SecretStrand::check_value()`, the first 8 bytes of `dkdf(secret, relationship || root, "ABRI-SECRET-KCV-v1")`), and `SecretStrand::join(a, b, &check_value)` rebuilds the secret at the destination and refuses a mistyped or tampered component. The sender attaches the secret to the recipient's bundle with `PeerBundle::with_secret`, and the recipient installs it with `Identity::install_secret(peer_label, secret)`. An installed relationship identifier is never installed again: `install_secret` refuses it with `Error::RelationshipExists`, whatever the epoch, so a counterparty that hands over a secret under another sender's identifier cannot take over that sender's relationship; a deliberate re-provisioning uses `Identity::replace_secret_for(mailbox, peer_label, secret, &old_check_value)` with the installed secret's check value (`Identity::relationships()` lists it). The secret ratchets forward with `Identity::advance_secret(&relationship)`: the old epoch is destroyed, so re-wrap data before advancing. A receiver follows at most 64 epochs in one step. The secret is never part of `PeerBundle::to_bytes`.

**Pad secret, padding and startup report (format version 6).** A relationship can carry an independent pad secret (`PadSecret`, attached to a peer bundle with `PeerBundle::with_pad_secret` and installed on the recipient with `Identity::install_pad_secret`, found by its pad epoch when a wrap opens). It is provisioned out of band like the secret strand, has no ratchet, and is replaced by installing a new one; without it the pad derives from the relationship secret. Bodies are padded to a multiple of the chunk size by default and to size buckets (4 KiB, 64 KiB, 1 MiB, 8 MiB, then multiples of 8 MiB) for `payment-otp`; `Engine::set_padding` overrides the choice, and streams are not padded. `Engine::startup_report` returns one line for every bound weaker than its default and for padding `none`, and every pinned bound is checked against its compiled range when an anchor is built. A storage service keeps its blind-index secret in a receiver-only relationship by provisioning, not by cryptographic separation: it must never be handed a sending strand.

Each relationship (one sender and one recipient mailbox) has its own secret and is bound to the peer label it was installed for. One mailbox holds one secret per sender, found through the locator that every wrap carries, and `Opened::relationship` and `Opened::peer` tell the application which sender's secret authenticated the data. Aliases (`Identity::add_alias`) remain available for separate mailboxes.

### 1.5 Operational signatures

`Identity::sign` signs with the RFC 10073 composite id-MLDSA65-ECDSA-P384-SHA512 (id-MLDSA87-ECDSA-P384-SHA512 when the identity was generated for Maximum). The message passed to RFC 10073 is the 128-byte dual digest `SHA-512(M) || SHA3-512(M)`, so SHA-512 alone is not load-bearing. A composite signature is at most 3,413 bytes (ML-DSA-65) or 4,731 bytes (ML-DSA-87).

Operational signatures have no hash-based component. Once a signed advisory marks a production lattice or elliptic-curve algorithm Compromised, the policy is in worst-case authenticity mode and the engine neither makes nor accepts them: `seal_signed` and `Engine::verify_endorsed` return `Error::OperationalRefused`, and an operational `Expect::signed_by` signer no longer counts. Authenticity then comes from two paths that survive the break:

- an `AuthorityKey` (ML-DSA, SLH-DSA and ECDSA P-384, all verified): `seal_authority_signed` with `Expect::signed_by_authority`, `endorse_authority` with `Engine::verify_endorsed_authority`; an authority signature is about 11,300 bytes (ML-DSA-65 suite) or 34,500 bytes (ML-DSA-87 suite);
- the pairwise path: a wrap woven under the relationship secret authenticates its sender, because each sender has its own relationship; the receiver names the relationships it shares with expected senders in `Expect::authenticated_by_relationship`, and `Opened::pairwise` reports it.

Advisories are always signed with authority keys: the engine requires a hash-based component in every issuer signature (`authority_quorum`, `Engine::apply_authority_advisory` without an anchor, `Engine::apply_certified_advisory` with one), so a forged quorum of operational signatures can never move the policy.

### 1.6 Trust anchor: the certified key event log

A sender seals only to bundles that the recipient's organisation certified, and every authority is a delegation that an escape can revoke. The controller (an organisation or scheme operator) keeps a key event log (`abri::kel`): it certifies member bundles by fingerprint (`BundleCertification`, kind `Recipient` or `Signing`), revokes them, and delegates keys with a scope: advisory issuers (`AdvisoryIssuer`), and `Delegate` keys with the scopes `ABRI-SCOPE-MIGRATION-v1`, `-ERASURE-`, `-ARCHIVE-`, `-SIGNER-` (authority keys) and `-REWRAP-` (the bundle fingerprint of a re-wrap target). Witnesses certify checkpoints; only events that a certified checkpoint covers count.

```rust
// The controller identifier comes out of band (never from the log file itself).
let pin = AnchorPin::new(controller_id);                  // bounds: V <= 1 day, D * P >= 1 hour
let anchor = TrustAnchor::from_log_file(&log_bytes, engine.now()?, &pin)?;   // or from_kel, new
let engine = Engine::new().with_trust_anchor(anchor)?;
engine.seal("payment-otp", &[bank], otp)?;            // bank's bundle must be certified
engine.advance_trust_anchor_with_entries(scheme, kel.entries())?;  // after each new checkpoint
engine.apply_certified_advisory(&adv, &issuer_keys)?; // issuers and majority from the log
```

With an anchor the engine refuses (`Error::Anchor`) a log of another controller or inception, or with `V` or `D * P` outside the pin's bounds; a stale anchor (no checkpoint received within the validity `V` or the pin's age bound) for every anchored check, opening without a signer excepted; an uncertified, revoked or escape-voided bundle; a signer or record key that is not an active delegation of its scope; an advisory whose issuer keys are not exactly the certified issuers in force (an issuer delegation takes effect `D` checkpoints after it is first certified, and an escape before then cancels it), that lacks a majority of them, or whose witness reference does not name a certified checkpoint covering its advisory head (`AdvisoryHead` event); a re-wrap target that is not delegated; and an archive stamp whose time is not a certified checkpoint time. `Engine::accept_evidence` also refuses, at issue, a stamp older than the anchor's newest checkpoint by more than the stamp lag (two witness periods by default); an anchored stamp time is otherwise bounded only below, by its key's delegation. `Opened::anchor` reports the checkpoint used. The anchor also applies the lifeboat diversity rule against the policy's states: a lifeboat that commits a Compromised algorithm is refused, one on Watch is accepted flagged (a routine escape is due), and an escape that commits a family on Watch while an eligible alternative exists is refused. Without an anchor the engine behaves as before and pins bundles by fingerprint.

### 1.7 Running for longer than 90 days

A long-running service never has to renew anything by hand.

- `Engine::new`, `Engine::try_new` and `Engine::with_preset` build a locally managed policy (no advisory chain). It is valid for 10 years (`LOCAL_POLICY_VALIDITY_SECS`) and the engine renews it itself from the clock whenever it is older than the staleness rules allow. A server started once keeps sealing, re-wrapping and opening for years with no action.
- The profile horizons are separate: a Compact intent seals only until the Compact horizon (2031-01-01), a Default intent until 2046, a Maximum intent until 2076. After a horizon the engine refuses with an error that says the profile must be raised; that is a deliberate migration decision, not a silent halt.
- `Engine::with_policy(policy)` takes a policy that you manage yourself. A policy older than its validity plus the 7-day grace is refused with `Error::Policy(StalePolicy)`, and the message names the remedies: apply a newer advisory, or renew a locally managed policy. A locally managed policy (sequence 0) renews with `Engine::renew_default_policy()` in Rust and `abri_engine_renew` in C; `abri_engine_policy_valid_until` reports the end of validity. The CLI builds a fresh engine for every command, so it never goes stale. A policy that carries advisories (sequence above 0) does not renew itself: renewing would discard the chain, so renewal returns `PolicyError::NotRenewable` and you apply the next signed advisory instead.
- `Engine::with_policy_validity(secs)` and `abri_engine_new_with_validity` choose another validity; `Engine::policy_valid_until()` reports when the policy needs renewal.
- A self-renewing engine never goes stale, so it also never notices that advisories stopped arriving. An engine that follows signed advisories must notice: configuring a trust anchor (`Engine::with_trust_anchor`) stops self-renewal, and `Engine::expect_advisories(cadence_secs)` stops it and restarts the validity at the issuers' cadence, so a withheld advisory makes strict intents refuse to seal after the cadence plus the 7-day grace (Section 3.13 of the white paper). `Engine::renews_itself()` reports which kind of engine you have.

### 1.8 Records, key stores and replay stores

- One envelope per row: `Engine::seal_record_fields(intent, peers, table, row, &[(column, value)])` seals all sensitive columns of a row in one envelope with one wrap, bound to the table and row; `Engine::open_record_fields` returns the columns in order. Use `seal_field` for columns that are read or rotated on their own.
- Key storage: the `KeyStore` trait holds identities, relationship secrets and peer bundles under names. `FileKeyStore` keeps them in a directory (`identities/NAME.id`, `peers/NAME.pub`, `secrets/OWNER/RELATIONSHIP.sec`) with the atomic private writes of `abri::fsio` (uniquely named temporary files, so concurrent writers of one name never collide; mode 0600 files in mode 0700 directories; an existing directory open to others or owned by another user is refused, never changed), and protects identities with a pass phrase (Argon2id) when you call `with_passphrase`; `MemoryKeyStore` serves tests and short-lived processes. `Engine::with_key_store(Arc<dyn KeyStore>)` gives an engine a store, after which `seal_stored`, `open_stored`, `seal_stream_stored`, `open_stream_stored` (seekable input) and `open_stream_stored_into` (any input, into a sink) take names instead of objects, and the CLI takes `--key-store <dir>` with `--to-name` and `--id-name` (see `abri keystore`). `load_with_secrets` installs the secrets that the store holds apart from the identity, at the higher epoch, and erases the superseded copy (it rewrites the identity entry without a relationship whose stored secret is newer, and deletes a stored secret that the identity has advanced past).
- HSM or cloud key service: the post-quantum strands of Abri are not available inside today's HSMs and key services, so the engine needs the key bytes of an identity in process memory while it works, and the trait therefore moves whole values. Implement `KeyStore` over your blob store (object storage, a database row, a secret manager) and let the module or the service be the custodian of an AES-256 wrapping key that never leaves it: `put_identity` encrypts `Identity::to_secret_bytes` through the PKCS#11 session or the provider's KMS `Encrypt` call and stores the result; `get_identity` calls decrypt, builds the `Identity` once per process and drops it (it zeroizes) at shutdown; do the same for secrets in `put_secret` and `get_secret`. Access to the wrapping key is then audited, revocable and rate limited by the module's own policy, a stolen blob is useless, and no application code handles a pass phrase. Return `Error::Io` with a fixed text for a failing back end and `Error::NoSecret` for a missing name. The statement that a switch "keeps its identity in the HSM boundary" below is realized this way: the HSM or key service holds the wrapping key and the audit trail, the process holds the plaintext key only while it runs. The other integration points remain `Identity::to_protected_bytes` and `Identity::from_protected_bytes` (the protected form, for a vault or a database column), `Identity::save` and `Identity::load`, and `abri_identity_to_protected_bytes` in C.
- Record replay: `RecordReplayStore` (with `MemoryRecordReplayStore` and the persisted `FileRecordReplayStore`) remembers the record identifiers of single-use opens; pass one with `Expect::record_unseen`, or set the engine's default for single-use intents with `Engine::with_record_replay_store`.
- Replay state: stream workers share a `ReplayStore`. `MemoryReplayStore` serves one process (with `export` and `import`); for a restart-proof or multi-process receiver implement the trait over a database or a file. `examples/persistent_replay_store.rs` shows a write-through file store, and the C interface takes the same two callbacks (`abri_replay_callbacks`, `abri_acceptor_new_with_store`).
- Ratchets: `Identity::advance_secret` takes `&mut self`, so two threads cannot advance one identity at once; keep one `Identity` per key service worker, or guard it with a mutex, and re-wrap data before advancing because the old epoch is destroyed. Persist the step where the relationship lives, so that no copy of the old epoch stays behind (Proposition 6 of the white paper needs it erased): `put_identity` when the secret is inside the identity entry, `put_secret` with the advanced secret when it is kept in `secrets/`. Keep each relationship in one of the two places; `load_with_secrets` removes a copy that the other place has superseded.

## 2. Payment OTP through a payment switch (`payment_otp`)

A payer app sends a one-time password to the beneficiary bank through a payment switch. Intent `payment-otp`: profile Compact, secrecy lifetime 1 day, first contact refused, content signature mandatory, single use, three cascade layers and padding to buckets. The payer signs every OTP (`seal_signed`; `seal` refuses the intent with `Error::SignatureRequired`), and every receiver names the payer as signer (`Expect::signed_by`; an expectation without a signer is refused), so the bank's guarantee that the OTP is the payer's does not rest on the switch. Each OTP record opens once per receiver: the engine keeps the record identifiers of `payment-otp` in its record replay store (`Engine::with_record_replay_store`, in memory by default), or the receiver names a store with `Expect::record_unseen` (for example a `FileRecordReplayStore` shared by restarts, or a database implementation of `RecordReplayStore`). The longer-lived `payment-instruction` intent is Default. Payment status notices that carry no credential use `payment-notice` (Compact, 1 day, first contact, unsigned, not single use).

> This guarantee holds for Pattern (a) and Pattern (b) only. It does **not** hold for
> `reencrypt`, which decrypts and re-seals: the payer's detached content signature covers the
> inbound record and cannot verify against the outbound one, so the outbound record is signed by
> the relay or by nobody. A relay that re-encrypts provides hop-by-hop authentication only, and
> the bank's assurance becomes "the switch attests", not "the payer signed". `reencrypt` refuses a
> signed inbound record unless the outbound associated data begins with the declared hop
> `abri-relay:` followed by the 64-byte envelope digest of the inbound record, `:`, and the
> inbound 64-byte signer key identifier (build it with `abri_ops::rewrap::relay_hop_aad`), keeps
> the inbound intent, does not lower the cascade layers, and does not name the payer as signer.
> The declared hop is authenticated but not stored in the record: the bank must be given the
> same bytes to open it and can only confirm them against its own records. It is a convention,
> not a cryptographic proof. Use Pattern (a) or (b) whenever the bank must verify the payer.

### Pattern (a): end to end, the switch relays unread

```mermaid
sequenceDiagram
    participant P as Payer app
    participant S as Payment switch
    participant B as Beneficiary bank
    P->>P: seal payment-otp to the bank bundle
    P->>S: envelope
    S->>S: endorse with the switch signature
    S->>B: endorsement containing the envelope
    B->>B: verify the switch signature
    B->>B: open the envelope
```

| Step | Operation | Algorithms |
|---|---|---|
| 1 | Payer app `seal_signed("payment-otp", payer, [bank], otp)` | Signs with the payer's operational composite and seals with ML-KEM-768, DHKEM(P-384, HKDF-SHA384) and the secret strand, woven with KMAC256 and HMAC-SHA-512; data key wrapped and OTP encrypted with AES-256-GCM inside ChaCha20-Poly1305; key commitment with `dcommit`. |
| 2 | Switch `endorse(switch, envelope)` | Signs `digest2("ABRI-ENDORSE-v1", [switch id, envelope])` (SHA3-256 and SHA-512/256) with ML-DSA-65 plus ECDSA P-384 over the dual digest SHA-512 and SHA3-512. The switch holds no wrap, so it cannot read the OTP. |
| 3 | Bank `engine.verify_endorsed(switch bundle, bytes)` | Verifies both signature components; refused in worst-case mode, where the switch endorses with `endorse_authority` (SLH-DSA included) instead. With a trust anchor the switch bundle must be certified. |
| 4 | Bank `open(bank, envelope, Expect::intent("payment-otp").signed_by([payer]))` | Checks the record replay store and the payer as signer before any key operation; opens with ML-KEM-768 decapsulation (both engines), P-384 decapsulation and the secret strand; checks the key commitment; decrypts with the cascade. |

### Pattern (b): hop by hop, the switch re-wraps the data key

```mermaid
sequenceDiagram
    participant P as Payer app
    participant S as Payment switch HSM
    participant B as Beneficiary bank
    P->>S: envelope sealed to the switch
    S->>S: unwrap the data key pair, check the commitment
    S->>S: wrap the data key pair for the bank
    S->>B: envelope with new wrap and the same ciphertext
    B->>B: open the envelope
```

| Step | Operation | Algorithms |
|---|---|---|
| 0 | Provision a `PadSecret` shared by the payer and the bank (`bank.install_pad_secret(pad)`, `switch_bundle.with_pad_secret(pad)` in the payer's copy); the switch never holds it | An independent pad secret, because the switch carries the masked payload and the bank must compute the same pad. A pad derived from the payer-switch relationship is refused by `rewrap` with `PadNotCarriable`. |
| 1 | Payer app `seal_signed("payment-otp", payer, [switch], otp)` | As in pattern (a), addressed to the switch; the wrap carries `mu = D XOR pi` under the shared pad. |
| 2 | Switch `rewrap(switch, envelope, Expect::intent("payment-otp").signed_by([payer]), [bank])` | Opens its wrap with ML-KEM-768, P-384 and the secret strand; unwraps the 64-byte masked payload `mu` with the cascade (it cannot unmask it, so it cannot check `dcommit`; the bank does); encapsulates to the bank strands; weaves; wraps `mu` again; drops it. The header, the data ciphertext and any payer content signature are copied byte for byte, so the record identifier is unchanged and the OTP is never decrypted; the new wrap binds the new recipient set and uses the switch-bank relationship at its own epoch. |
| 3 | Bank `open(bank, envelope, Expect::intent("payment-otp").signed_by([payer]))` | Opens the new wrap exactly as in pattern (a) and verifies the payer's signature, which the re-wrap copied byte for byte. |

### Replay protection

- Record mode: every envelope carries a random 16-byte record identifier inside the authenticated header. For `payment-otp` the engine refuses an identifier it has already accepted (checked before any key operation, recorded atomically only after the open has fully authenticated, kept until the seal time plus the intent's lifetime). Any other intent gets the same with `Expect::record_unseen(store)`. The open also refuses a seal time more than 300 seconds ahead of the receiver's clock (`Engine::with_max_future_skew`) and a record older than its intent's secrecy lifetime on the receiver's clock (flagged only for a non-strict intent); `Opened::sealed_at` is the sender's claim, not a trusted time.
- Relays and re-encryption: single-use survives a hop only when the record identifier does. Pattern (b) `rewrap` copies the header, so the bank's replay store sees the payer's identifier and a second delivery of the same OTP is refused. Decrypting and re-encrypting (`abri::ops::reencrypt`, or `open` followed by `seal`) mints a fresh random identifier with no link to the inbound one, so the bank cannot recognise a second re-encryption of the same OTP as a replay. `abri::ops::reencrypt` therefore takes the record's intent and refuses a single-use intent with `Error::InvalidArgument`. That check is a guard against mistakes: it trusts the intent the caller supplies, and a switch that calls `open` and `seal` itself is not checked. A switch that must decrypt a single-use record becomes its single-use receiver: it must open it through the engine with a durable record replay store (`FileRecordReplayStore` or a database `RecordReplayStore`) so each inbound record is opened at most once, and the outbound record is a new message whose single-use property holds for the next hop only.
- Stream mode: messages between switch and bank carry an 8-byte sequence number that is part of the message key derivation, and the receiver keeps a replay window of 128 sequence numbers (sequence numbers only). A replay or a stale message is refused, a forged message does not consume a sequence number, and a replayed handshake is refused by the `StreamAcceptor`.

### Sizes

| Item | Bytes |
|---|---|
| Envelope, 6-byte OTP, Compact with secret strand, 16-byte recipient identifier | 9,234 bytes with a 14-byte identifier (measured by `examples/payment_otp.rs`: three cascade layers, a content signature, a plaintext commitment and the 4 KiB body bucket); 9,248 after the hop to a 28-byte bank mailbox name |
| First contact | refused by `payment-otp` |
| After the switch hop (longer recipient alias) | the same, plus the alias difference |
| Endorsement of the envelope by the switch (ML-DSA-65 with ECDSA P-384) | about 3,440 added |
| Endorsement by an authority key (ML-DSA-65, SLH-DSA-SHA2-128s, ECDSA P-384) | about 11,350 added |
| Default `payment-instruction` envelope | about 26,300 |

### Plugging it into an existing system

- The envelope is an opaque byte string. Carry it base64 encoded in the field that held the plaintext OTP or in an attachment of the existing message; the message format does not change.
- The payer app links the crate (or the C interface of `abri-ffi`), holds the bank bundle (pinned by fingerprint, refreshed before `valid_until`) and calls `seal`.
- The switch exposes two operations: `endorse` for pattern (a) and `rewrap` for pattern (b). Load its `Identity` at start through a `KeyStore` (a `FileKeyStore` with a pass phrase, or your own implementation over the HSM or key service of section 1.8) or with `Identity::load`.
- The bank calls `open` with `Expect::intent("payment-otp")` (and `Engine::verify_endorsed` for pattern (a)) in the service that verifies OTPs, then applies its replay set. Where the bank must know who wrote an instruction, the payer seals with `seal_signed` and the bank adds `Expect::signed_by(&[payer bundle])`; the signature survives the switch hop. The content signature covers the header, which holds the key commitment and the plaintext commitment, so a signer cannot later claim another plaintext without a collision in both SHA3-256 and SHA-512/256 and without breaking the composite signature (white paper, Section 3.6). A streamed message carries no plaintext commitment, so a stream instruction that needs non-repudiation of its content carries a signature over the plaintext inside the body.
- Where the scheme operator runs a key event log, configure it as the trust anchor of every engine (section 1.6): payer apps then seal only to certified bank bundles, and the switch re-wraps only to banks delegated as re-wrap targets.
- Provision one relationship secret per payer app (or payer app group) with dual control, as in section 1.4. Until it is provisioned, only Compact data of short life other than `payment-otp` flows at first contact, and the bank must accept it explicitly with `allow_first_contact(true)`; `payment-otp` waits for the secret.

## 3. Personal data at rest (`pii_storage`)

Field-level sealing of personal data under a storage identity. Intent `pii-record`: profile Maximum, secrecy lifetime 30 years, secret strand mandatory.

```mermaid
flowchart TD
    A[Customer record] --> B[Normalise phone and email]
    B --> C[Blind index with the column key]
    A --> D[Seal each field with the table, column and row as associated data]
    C --> E[(Row: key, blind indexes, sealed fields)]
    D --> E
    E --> F[Search by blind index]
    F --> G[Open only the matching row]
    E --> H[Rotate: re-wrap to a new storage identity]
    E --> I[Shred: destroy the customer key pair]
    E --> J[Honey rows: decoys that nobody can open]
```

| Step | Operation | Algorithms |
|---|---|---|
| 1 | `seal_field("pii-record", [storage], field, value)` | Pads the value to a length bucket (16, 32, 64, 128 bytes, then multiples of 256) and seals with ML-KEM-1024, FrodoKEM-1344 (salted), HQC-5 (Candidate), DHKEM(P-384, HKDF-SHA384) and the secret strand; cascade AES-256-GCM inside ChaCha20-Poly1305. The associated data is `lp(table) \|\| lp(column) \|\| lp(row)`, bound with the intent name. |
| 2 | `BlindIndexKey::for_column(secret, table, column, schema_version)` | Key pair `dkdf_pair(S, bytes(table) \|\| bytes(column) \|\| u32 version, "ABRI-BLIND-KEY-v1")` from the epoch-independent storage secret `S = dkdf_pair(R, "", "ABRI-STORAGE-SECRET-v1")` of the relationship root `R`, where `dkdf` is KMAC256 XOR HMAC-SHA-512, so equal values in two tables do not link and advancing the relationship epoch changes no index. |
| 3 | `index(Normalizer, value)` | `dkdf(key, lp(normaliser) \|\| normalised value, "ABRI-BLIND-INDEX-v1")`, 32 bytes, or truncated with `truncated(n)` (8 to 32 bytes, the minimum raised from 4; `BlindIndex::from_hex` refuses shorter values; about `(N - 1) / 2^(8n)` false candidates per lookup in a column of `N` values). Phone numbers keep digits and a leading plus (a leading 00 becomes plus); e-mail is trimmed and lower-cased. |
| 4 | Search | Compute the index of the query value and compare in constant time with the stored column; open only the matching row with `open_field(storage, field, envelope, Expect::intent("pii-record"))`, which removes the padding. |
| 5 | Retrieval by intent | The envelope carries its intent name; select a class with `inspect(envelope).intent` or an indexed column, and the intent is also bound into the ciphertext. |
| 6 | Key rotation | `rewrap_remask(old storage, envelope, Expect::intent("pii-record"), [new storage])`: unwrap the data key pair with the old keys and the old pad base, check `dcommit`, mask it under the pad of the new identity and wrap it for that identity. (The plain `rewrap` is the relay re-wrap; it refuses a relationship-pad record.) The data ciphertext is byte-identical. Blind index keys rotate separately: increment `schema_version` (or move to a new relationship), write the new index of every row beside the old one from its opened value, switch lookups to it, then drop the old column. `Identity::advance_secret` alone rotates no index key. |
| 7 | Crypto-shredding | Give each customer an identity and seal that customer's fields only to it. `shred(identity.into_subject_keys(), ledger, time, reason)` zeroizes every private key, including the secret strand, and returns an erasure record that lists the unrecoverable envelopes. |
| 8 | Honey records | `HoneyLedger::plant` seals decoy rows to a throw-away identity whose keys are dropped immediately. The ledger stores keyed tags (`dkdf`) of the decoy rows only. A read of a decoy row is an alert. The probability that a thief who copies `m` of `N` rows, `h` of them decoys, touches a decoy is `1 - (1 - h/N)^m`. |

Crypto-shredding at scale: an identity per customer costs about 7.4 ms of key generation and a 37,900-byte public bundle each (Maximum), so 10^6 customers need about two hours of one core and about 38 GB of public bundles plus their private keys in the key service. The alternative is one storage identity per up to 4,096 customers with one storage relationship per customer: every wrap of a customer's fields carries that customer's secret strand, and destroying that secret (`Identity::remove_secret`) and every copy of it makes those wraps impossible to open even with the identity's private keys; 10^6 customers then need about 245 identities, and each open searches the hints of up to 4,096 relationships (about 0.28 ms). Shredding removes decryption only: header fields, ledgers, the erasure record and blind index entries remain, and an index keyed by a storage relationship shared with other customers still lets the service test a guessed value of the erased customer, so delete the customer's index entries and metadata rows too.

Sizes: one Maximum field envelope is 38,452 bytes (measured: 37,878 bytes of wrap payload plus the wrap framing, the header and a 16-byte value padded by the field and body padding). For many small fields that are read together, seal one record per customer (a JSON or protobuf row) instead of one envelope per field. Use the field form for fields that are read and rotated independently.

Blind index limits: an index reveals equality of values within a column. Keys are per table, column and schema version; keep the secret out of the database, and do not index low-entropy values such as a yes or no flag. Index keys derive from the relationship root, which both holders of a relationship keep for its lifetime, so key the indexes by a storage relationship the store generates and installs for itself, never by a transit relationship that a sender shares. Normalisation folds ASCII letters only; normalise other text (for example NFKC with case folding) before indexing. An index over a field with few distinct values reveals each row's value class and the frequency of every value, and one known row reveals every row with the same index; truncation does not help, so do not index such fields.

Plugging it in:

- Add columns `intent`, one sealed `BYTEA` column per sensitive field, and one `CHAR(64)` blind index column per searchable field. Keep plaintext key and non-sensitive columns as they are.
- Wrap the data access layer: on write call `seal_field` and `BlindIndexKey::index`; on search compute the index of the query and use `WHERE phone_idx = ?`; on read call `open_field`.
- Run the storage identity inside the key service. Application servers hold only the bundle for writing, and only the key service holds the private keys for reading.
- Crypto-shredding is sound only if no other copy of the customer keys exists. Keep customer keys out of backups, or rotate and shred backups together with the records.

## 4. API request and response bodies (`api_payloads`)

Stream mode: one weave per window, then a fixed cost per message. Intent `api-window`: profile Compact, secrecy lifetime 90 days. Use `api-window-long` (Default) for traffic that must stay secret for years.

```mermaid
sequenceDiagram
    participant C as Client
    participant G as API gateway
    participant W as Workers
    C->>C: draw a window seed
    C->>G: handshake envelope with the seed, sealed once per window
    G->>G: open the handshake
    G-->>W: window secret over a protected channel
    C->>W: request messages with sequence numbers
    W->>C: response messages in the other direction
```

| Step | Operation | Algorithms |
|---|---|---|
| 1 | `StreamSession::initiate(engine, "api-window", gateway, window_id)` | Draws a 64-byte window seed and seals it to the gateway in a record envelope: ML-KEM-768, DHKEM(P-384, HKDF-SHA384), secret strand; cascade AES-256-GCM inside ChaCha20-Poly1305. |
| 2 | `StreamSession::accept(engine, acceptor, gateway, handshake, Expect::intent("api-window"))` | Opens the handshake once: the `StreamAcceptor` refuses a handshake older than 300 seconds or one it accepted before (it remembers accepted handshakes until their window expires, and its memory can be exported and restored). |
| 3 | Window keys | One key pair per direction: `window_key = dkdf_pair(seed, be64(2 * window id + direction), "ABRI-WINDOW-v3")`. Direction 0 is initiator to acceptor and 1 is the reverse, so a message cannot be reflected. |
| 4 | `seal(body, aad)` | Message key pair `dkdf_pair(window key, be64(seq) \|\| salt, "ABRI-MSG-v3")` with a fresh 128-bit random salt; cascade AES-256-GCM inside ChaCha20-Poly1305; the header is bound into the authenticated data. |
| 5 | `open(message, aad)` | Checks the window limits and the replay window (128 sequence numbers), derives the message keys, authenticates, then records the sequence number in the replay store. Every failure is the same error. |

Windows rotate: each side refuses more than 2^20 messages, 2^34 bytes of plaintext or 24 hours per window (configurable with `WindowLimits`); the sender's `seal` reports when a new window must be initiated.

Sizes: handshake 1,619 bytes (once per window). Every message adds a fixed 81 bytes to the body: 45 bytes of header (version, window identifier, sequence number, salt, chunk size), 4 bytes of body length and two 16-byte tags. Of these, 56 bytes are the sequence number, the salt and the two tags. The example measures 2,048 requests sealed in about 22 ms and opened by four workers in about 14 ms.

Stateless workers: every worker builds its receiver from the window secret (`WindowSecret::receiver_with_store(Role, store)`, the secret travels with `WindowSecret::to_bytes`) and records sequence numbers in a shared `ReplayStore` (an in-memory `MemoryReplayStore` behind an `Arc`, or a persistent implementation of the trait), so a message replayed to another worker is refused, and a restarted worker restores the store first. Because the replay window is 128 sequence numbers wide, the load balancer must keep the workers of one window within 128 messages of each other.

Plugging it in:

- Put the sealing in a client library or a gateway filter. The HTTP body becomes the message bytes (`Content-Type: application/octet-stream`); the method, path and a request identifier travel in clear and are passed as associated data, so they are authenticated.
- Open a window per client connection or per time slice (for example per hour) and send the handshake in the first request. Rotate the window before the sequence number space or the policy freshness runs out.
- The gateway keeps the `Identity` of the API server. Workers receive only the window secret.

## 5. Password storage (`password_storage`)

Argon2id (RFC 9106) with a server-side pepper protected by the engine. Passwords are hashed, never encrypted: the API has no function that returns a password. Intent `password-pepper`: profile Maximum, secrecy lifetime 30 years.

```mermaid
flowchart TD
    A[Create store] --> B[Draw a random 32-byte pepper]
    B --> C[Seal the pepper under password-pepper]
    C --> D[(Sealed pepper stored with the service configuration)]
    E[Service start] --> F[Open the sealed pepper with the vault identity]
    F --> G[Pepper in memory only]
    H[Register or change password] --> I[Argon2id with salt and pepper]
    I --> J[(Hash string in the user table)]
    K[Login] --> L[Recompute and compare in constant time]
    L --> M{Old pepper or parameters?}
    M -->|yes| N[Store a new hash]
```

| Step | Operation | Algorithms |
|---|---|---|
| 1 | `PasswordStore::create(engine, vault bundle, params)` | Draws a 32-byte pepper from the operating system and seals `u32 id \|\| pepper` with ML-KEM-1024, FrodoKEM-1344, HQC-5, DHKEM(P-384, HKDF-SHA384) and the secret strand; cascade AES-256-GCM inside ChaCha20-Poly1305. |
| 2 | `PasswordStore::load(engine, vault, [sealed])` | Opens the sealed pepper under the `password-pepper` intent, refusing first contact, so a pepper substituted by someone who holds only the public bundle is refused. Only the vault identity can open it. |
| 3 | `hash(password)` | Argon2id version 0x13 (RFC 9106), memory 65,536 KiB, 3 passes, 4 lanes (the second recommended option of RFC 9106 Section 4), 16-byte random salt, 32-byte tag. The pepper is the Argon2 secret input (`K` of RFC 9106 Section 3.1). |
| 4 | `verify(password, hash)` | Recomputes with the parameters and pepper identifier read from the hash string and compares the tags in constant time. |
| 5 | `rotate_pepper(engine, vault bundle)` | A new pepper with the next identifier. Old hashes still verify and report `needs_rehash`. |

Stored value: `$argon2id$v=19$m=65536,t=3,p=4,k=1$<salt, base64>$<tag, base64>` (105 characters). Parameters read from a stored string other than the store's own are bounded (at most 1 GiB, 10 passes, 16 lanes), so a tampered row cannot exhaust memory, and a hash below 64 MiB, 3 passes and 4 lanes reports `needs_rehash`. The sealed pepper is about 38,180 bytes and is stored once.

Choose the cost parameters for the login latency your service can accept. `PasswordParams::rfc9106_first()` (2 GiB, 1 pass, 4 lanes) is the first recommended option and needs 2 GiB per concurrent hash. The example takes 0.1 to 0.2 s per hash on a laptop-class CPU with the second option.

Plugging it in:

- Replace the call sites of the current hash function with `PasswordStore::hash` and `verify`. Keep the old verifier for old rows: on a successful login with an old hash, store `hash(password)` and drop the old value. `needs_rehash` signals this for pepper and parameter changes.
- Store the sealed pepper(s) in the service configuration or in a table. The vault identity lives in the key service or the HSM boundary of the login service.
- A database dump alone does not allow an offline attack: without the pepper every guess is wasted. A dump plus the vault identity is equivalent to the Argon2id strength alone. The pepper is therefore a second factor against theft of the database and its backups, not against a compromise of the key service or of a running login host, which holds the pepper in memory.
- Every `hash` and `verify` allocates the full Argon2id memory (64 MiB by default, 2 GiB with `rfc9106_first()`), and the library does not limit how many run at once. Bound concurrent verifications to the memory available divided by the memory cost (a semaphore in front of `verify`), and rate-limit per account and per source before calling it, or a flood of login attempts exhausts memory before any password is checked.

## 6. Backup archive with evidence (`backup_archive`)

Maximum profile for long-term backups, a census entry, an evidence record and renewal. Intent `backup-archive`: profile Maximum, secrecy lifetime 30 years.

```mermaid
flowchart TD
    A[Archive bytes] --> B[Seal under backup-archive]
    B --> C[(Sealed archive)]
    B --> D[Census ledger entry]
    C --> E[Evidence: tree over the sealed archive, signed root]
    E --> F[Timestamp renewal under a new authority key]
    F --> G[Hash tree renewal under a new hash scheme]
    G --> H[(Evidence chain)]
    C --> I[Restore: open with the vault identity]
```

| Step | Operation | Algorithms |
|---|---|---|
| 1 | `seal("backup-archive", [vault], archive)` | ML-KEM-1024, FrodoKEM-1344, HQC-5, DHKEM(P-384, HKDF-SHA384), secret strand; archive encrypted with AES-256-GCM inside ChaCha20-Poly1305 in 64 KiB chunks. |
| 2 | `census_register(ledger, envelope)` | Records the envelope digest (`digest2` of the record), profile, seal time, strands and secrecy lifetime, so a later break can be traced to the envelopes it exposes. |
| 3 | `engine.archive(&authority, HashScheme::DualV1, [envelope])` | The leaf is `digest2` (SHA3-256 and SHA-512/256) of the sealed envelope, so the plaintext is never read. The tree uses `digest2` for leaves and nodes. The root is signed by the authority composite: ML-DSA-87, ECDSA P-384 and SLH-DSA-SHA2-256s over the message representative `"ABRI-AUTH-v1" \|\| label \|\| len(ctx) \|\| ctx \|\| SHA-512(M) \|\| SHA3-512(M)`. |
| 4 | `engine.renew_timestamp(&authority2, records)` | A new tree whose leaf is the hash of the previous stamp, signed under a new authority key (the RFC 4998 pattern). |
| 5 | `engine.renew_hash_tree(&authority2, records, [envelope], DualPrehashV2)` | The data is hashed under a new scheme, `SHA-512(M) \|\| SHA3-512(M)`, and linked to the previous stamp. |
| 6 | `engine.verify_evidence(record, Some(envelope), key ring)` | Verifies every stamp, every link, the time order and the key validity of the whole chain at the engine's current time: the newest stamp's key must still be valid, so evidence that was not renewed in time fails. |
| 7 | `open(vault, envelope, Expect::intent("backup-archive"))` | Restores the archive. |

Issue times: without a trust anchor a stamp carries the engine's time. With one, it carries the certified time of the anchor's newest checkpoint, the stamp key must be delegated with the scope `ABRI-SCOPE-ARCHIVE-v1`, and `verify_evidence` accepts a stamp only when its time is the certified time of a checkpoint in the anchor's history and its key was delegated at that checkpoint, so a stamp backdated under an old or stolen key is refused.

Sizes: a 4 MiB archive becomes 4,234,477 bytes: a fixed overhead of about 38,100 bytes for the wrap and framing, plus 32 bytes per 64 KiB chunk.

Plugging it in:

- Run the backup job as today and pass the archive (or each segment) through `seal`. One envelope holds at most 64 MiB by default (`DEFAULT_MAX_ENVELOPE_LEN`), and the same limit applies to `seal`, `open` and `rewrap`, so an archive that seals also opens. A segment bigger than the limit is refused with `Error::TooLarge`, which names the limit. For archives of any size seal as a stream instead: `Engine::seal_stream(intent, peers, reader, writer)` reads from any `std::io::Read` and writes the streamed envelope to any `std::io::Write` one 64 KiB chunk at a time, so a 300 MiB or a 300 GiB archive needs the same few hundred kilobytes. A streamed envelope authenticates at its end, so no open releases plaintext earlier: restore into a file with `Engine::open_stream_to_file(identity, reader, path, aad, expect)` (the plaintext is staged in a file without a name in the target's directory and renamed onto the target only after every check; on failure, or if the process is killed, nothing is left), into memory with `Engine::open_stream_into` and a `MemorySink` of bounded size (`MemorySink::plaintext` returns nothing before the commit), or to any `Write` with `Engine::open_stream`, which needs a seekable input and reads it twice (verify everything, then decrypt again and write only what was verified). A signed stream also carries a head signature, checked before the first chunk, so a stream that claims a signer you require is refused before any decryption unless that signer wrote it. The CLI does this by itself for any file above the envelope limit (`abri seal --in backup.tar --out backup.env`, or `--stream` to force it, also from standard input) and `abri open` accepts both layouts with the same rules; C callers use `abri_seal_stream`, `abri_seal_fd`, `abri_open_stream_to_path`, `abri_open_fd` (two passes on a regular file) or `abri_open_stream` (buffered within the envelope limit). A streamed envelope has its wraps first, one tag per recipient and the signature in a trailer, and cannot be re-wrapped; keep byte envelopes (segments of at most 32 MiB, or a raised `Engine::set_max_envelope_len`) for relay by `rewrap`. The plaintext of a stream is limited by `Engine::set_max_stream_len` (1 TiB by default), `--max-stream-gib` and `abri_engine_set_max_stream`.
- Store the envelope in the existing backup target. Store the evidence record (`EvidenceRecord::encode`) next to it, and schedule renewals before the validity time of each authority key (`ArchiveAuthority::verify_key(valid_until)`).
- The vault identity and its secret strand are kept offline or in an HSM, with dual control for the secret. Keep a second recipient (a recovery identity held by a different custodian) in `seal`.

## 7. Real-time algorithm switch (`realtime_switch`)

A detector signal places an algorithm under protection and the next seal uses the standby strands with no round trip, because recipients already hold their standby keys. Automation only adds protection (a Hold, standby strands, a profile raise, an alarm); Watch, Deprecated and Compromised come only from signed advisories.

```mermaid
flowchart TD
    A[Canary or twin signal] --> B[Detector with thresholds and rate limits]
    B --> C{Safe action}
    C --> D[Place a Hold: the strand stops counting unless the floor needs it]
    C --> E[Raise a profile]
    C --> F[Enable standby strands of the family]
    C --> G[Alarm only]
    D --> H[Next seal uses the new strand set]
    E --> H
    F --> H
    H --> I{Floor met?}
    I -->|yes| J[Seal]
    I -->|no| K[Refuse: fail closed]
    L[Advisory signed by M of N authority keys] --> M[Raise a profile, move a state, release a Hold]
    M --> H
```

| Step | Operation | Algorithms |
|---|---|---|
| 1 | `engine.observe_alg(Signal::CanaryTriggered, AlgId::MlKem768)` | The detector counts the signal against its threshold and emits only `SafeAction` values: `PlaceHold`, `HoldAlgorithm`, `EnableStandby`, `RaiseProfile` and `Alarm`. An unverified canary signal raises an alarm only; a canary claim verified at full width by two independent engines (`Detector::observe_claim`) also Holds and enables standby strands. The policy applies them to its local overlay. |
| 2 | Effect | A Hold stops the strand from counting unless the floor needs it (the envelope is then flagged); enabled standby strands join the weave. |
| 3 | `seal` | The policy returns the strand set in force; when standby strands were enabled, the sender encapsulates to them with the keys already in the recipient bundle. No network round trip and no new key exchange. Envelopes sealed before the signal still open. |
| 4 | Profile raise | `build_advisory([Delta::RaiseProfile])`, signed by 2 of 3 policy officers with authority keys (ML-DSA-65, SLH-DSA-SHA2-128s and ECDSA P-384) under the context `ABRI-ADVISORY-SIG-v1`, then `apply_authority_advisory(adv, issuers, 2)`. A profile can only be raised, never lowered. With a trust anchor the officers must be advisory issuers of the certified log. |
| 5 | Floor | A second signal, for P-384, raises another alarm. Automation never takes a seal below its floor: Holds change only flags, and a strict intent below its floor would be refused (fail closed) rather than sealed weaker. |
| 6 | Safety rule | The detector cannot express Compromised, the release of a Hold or the removal of a strand. A state cannot move backward. A forged advisory without a quorum is refused and leaves the policy unchanged. Only a signed advisory changes these things. |
| 7 | Worst case | A 2-of-3 advisory marks ML-DSA-65 Compromised: `auth_mode()` becomes `WorstCase`, `seal_signed` is refused with `OperationalRefused`, and `seal_authority_signed` with `Expect::signed_by_authority` keeps working. |

Sizes (measured, 6-byte payload, 16-byte recipient identifier, default 256-byte padding granule): Compact 1,826 bytes before and after an unverified signal (it enables nothing); Default 26,613 bytes after the profile raise; an authority-signed Compact envelope 13,223 bytes.

Plugging it in:

- Feed the signals from the canary service, the twin-engine disagreement counter and the decapsulation failure metrics: one call to `observe` per event. The detector applies thresholds, a cooldown and a rate limit.
- Distribute signed advisories through your configuration channel. Every engine must apply them in sequence (the advisory chain is hash-linked), and an engine refuses strict intents when the policy is stale beyond the grace period.
- Recipients must hold their standby keys before the signal: `Identity::generate` includes every standby strand of the profiles it supports, and the bundle carries them.

## 8. Limits of the facade

- Without a trust anchor the facade checks only the validity time of a bundle; trust in the owner comes from pinning the fingerprint. With a trust anchor (section 1.6) bundles and authorities must be certified or delegated in a witnessed checkpoint. The anchor follows one controller; peers of other organisations need their bundles certified in that controller's log.
- A bundle self-signature shows that the keys belong together and uses the operational composite; in worst-case mode trust in a bundle must come from the trust anchor or pinning, not from the self-signature.
- The C API offers streaming seal and open (callbacks, a path and file descriptors, none of which releases plaintext before verification), signed seals, signer checks, authority keys, endorsements, refusal of a second install of a relationship, the opened context (`abri_open_ex`: intent, profile, first contact, relationship and peer label, epoch, signer, anchor flag), protected identity bytes, engine options (validity, renewal, size limits) and stream sessions with caller-supplied replay stores. Advisories, the trust anchor, the pairwise path and evidence are Rust-only (`docs/FFI.md` lists every function).
- Classic McEliece-6960119 is available as the standby strand of Default and Maximum only with the cargo feature `mceliece`; its public key is about 1 MB.
- The canary crate is not used here. The detection hook takes policy signals, so any source of signals can drive it; feed it verified claims through `Detector::observe_claim` with the verdict's width and its number of independent engines (SLH-DSA claims have one engine in this build, so they only raise an alarm).
- A streamed open into a file needs up to twice the plaintext size on disk while it runs (the staging file, and a copy at commit unless the unnamed-file linker is installed, which the command line tool and the C library do on Linux), and `O_TMPFILE` works only on Linux file systems that support it; elsewhere an unlinked or uniquely named 0600 file is used. A receiver that accepts first contact for streams lowers `Engine::set_max_stream_len`, because an unknown sender could otherwise make it stage up to 1 TiB.
- Identity files and secrets are held in memory in zeroizing buffers, but `Identity::to_secret_bytes` returns the full key material: keep it inside an HSM or a protected store.

### Operational limits

| Limit | Value | Where to change it |
|---|---|---|
| Envelope size (seal, open, rewrap) | 64 MiB (`DEFAULT_MAX_ENVELOPE_LEN`), the same on every path | `Engine::set_max_envelope_len`, `--max-envelope-mib`, `abri_engine_set_max_envelope` |
| Stream plaintext (`seal_stream`, the streamed opens) | 1 TiB (`DEFAULT_MAX_STREAM_LEN`); memory does not depend on it | `Engine::set_max_stream_len`, `--max-stream-gib`, `abri_engine_set_max_stream` |
| Streamed open held in memory until verified (a pipe to standard output, `abri_open_stream`, `abri_open_fd` on a pipe) | the envelope limit (64 MiB); a longer stream is refused before anything is written | `MemorySink::new(limit)`, `--max-envelope-mib`, `abri_engine_set_max_envelope`; or open into a file or from a seekable input |
| Wraps per envelope | 1,024 | fixed |
| Record columns per sealed record | 1,024 | fixed |
| Relationships per identity | 4,096 (`MAX_RELATIONSHIPS`); the intended scale is thousands of counterparties per mailbox, not millions | `Engine::set_max_relationship_search` bounds the work per open |
| Epochs followed in one step | 64 | fixed |
| Stream replay window | 128 sequence numbers per direction; a message more than 128 behind the newest is refused, so a receiver that must accept widely reordered traffic starts a new window | fixed |
| Stream window | 2^20 messages, 2^34 bytes, 24 hours (about 12 messages a second over a full day; a channel of 10,000 messages a second would need about 824 handshakes a day, so raise `max_messages` instead: every message has its own key pair) | `WindowLimits` |
| Handshake age | 300 seconds | `StreamAcceptor` |
| Pass phrase | not empty; Argon2id parameters bounded | fixed |
| Password hash parameters read from a stored row | at most twice the store's own parameters | fixed |
| Policy validity (locally managed) | 10 years, renewed by the engine | `Engine::with_policy_validity` |

Memory: the byte API (`seal`, `open`, `rewrap`) holds the whole envelope (and, for `seal`, the plaintext) in memory, so peak memory is a small multiple of the envelope size; for large data use the streaming API, whose memory is one 64 KiB chunk plus the envelope head (plus at most 4 MiB of frame fingerprints for the two-pass `open_stream`) (measured by the test `several_hundred_mib_stream_with_bounded_memory`: a 320 MiB stream grows the peak resident size by under 64 MiB).

---

*Abri by Aarish Bhesania. Encryption that survives quantum and AI attacks.*
