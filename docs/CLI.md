# The `abri` command-line tool

`abri` is the command-line tool of Abri. It creates keys (identities and authority-composite keys), seals and opens records, re-wraps the data key for the next hop of a payment relay, signs, checks peers and authorities against a certified key event log, inspects, shows the policy, runs a self-test and benchmarks the machine. It makes no network call and sends no telemetry.

Build it with `cargo build --release -p abri-cli`; the binary is `target/release/abri`.

## Conventions

- `--in -` reads standard input and `--out -` writes standard output. Informational lines then go to standard error so that the data stream stays clean.
- Secret files (`*.id`, secret strand files, attached bundles) are created with mode 0600 on Unix through a temporary file and a rename. `keygen` and the `secret` commands refuse to overwrite an existing file without `--force`.
- An identity file can be protected by a pass phrase: give `--passphrase-file <file>` to `keygen` and to every command that loads the identity. The file holds the pass phrase on its first line. The key is derived with Argon2id (RFC 9106 second recommended option).
- Size limit: every envelope command (`seal`, `open`, `rewrap`, `inspect`) takes `--max-envelope-mib <n>` (1 to 4096, default 64). The limit applies to sealing as well as to opening: `seal` refuses a payload whose envelope would be longer, and `open`, `rewrap` and `inspect` refuse a longer envelope before reading it (the file is measured first). Both messages name the flag, so what `seal` writes is always something `open` accepts with the same flag. Sealing a byte envelope needs memory for about three copies of the payload. A file above the limit is not refused: `seal` then writes a streamed envelope chunk by chunk (see `seal and open`), in memory that does not depend on the file size.
- Closed pipe: a print-only command whose output is closed early (for example `abri intents | head -1`) ends with `abri: standard output: broken pipe` and exit code 3, never a panic.
- Exit codes: 0 success, 1 usage (wrong arguments, or a request the policy refuses, such as a missing secret strand), 2 cryptographic failure (open or verify failed, malformed envelope), 3 input or output error. Errors go to standard error without stack traces and without secret material.
- Every failure to open an envelope is reported with the same message ("the envelope cannot be opened"), whatever the cause (no wrap for the identity, unknown relationship, epoch, intent, signer or authentication), so that a sender cannot probe the receiver's state.

## Commands

### keygen

```
abri keygen --profile compact|default|maximum[,...] --out <dir> [--name <n>] [--force]
            [--valid-days <n>] [--passphrase-file <f>]
```

Writes `<n>.id` (secret) and `<n>.pub` (public bundle, valid for `--valid-days`, default 365). The name is the identifier of the party and defaults to `abri`. A comma list generates the keys of several profiles in one identity (for example `compact,default`).

### export

```
abri export --id <f> --out <pub|-> [--alias <a>] [--valid-days <n>]
```

Writes the public bundle again, or the bundle of a registered alias.

### secret

The secret strand is mandatory for the Default and Maximum profiles. It never travels by public-key transport: two custodians carry the components separately.

```
abri secret new    --out <f>
abri secret split  --in <f> --out-a <f> --out-b <f>
abri secret join   --a <f> --b <f> --kcv <hex> --out <f>
abri secret attach --pub <f> --secret <f> --out <f>
abri secret install --id <f> --secret <f> --peer <label> [--alias <a>]
                    [--replace --old-kcv <hex>]
```

- `new` generates a relationship secret for one relationship (one sender and one recipient mailbox): a text file of 304 hexadecimal digits holding the 16-byte relationship identifier, the 8-byte epoch, the 64-byte pair and the 64-byte relationship root (derived from the secret when it is created and unchanged by the ratchet; it keys the wrap locator and the storage secret of blind indexes). It prints the relationship identifier and the key check value. The relationship identifier is a local handle: wraps never carry it.
- `split` and `join` implement dual control: each share alone is uniformly random. A component file (304 hexadecimal digits) carries the relationship identifier and the epoch, and the 128-byte share of the pair and the root. `split` prints the key check value (the first 8 bytes of `dkdf(secret, relationship || root, "ABRI-SECRET-KCV-v1")`, 16 hexadecimal digits, which confirms the relationship identifier and the root with the secret); give it to both custodians. `join` requires it with `--kcv` and refuses (exit code 2) components that belong to different relationships or epochs, or whose joined secret does not match the check value, so a mistyped or tampered component is caught before activation.
- `attach` is the sender side (`PeerBundle::with_secret`). It writes an attached bundle (tag `ABRIATT2`): the recipient's public bundle together with the secret. The facade keeps the secret out of the public bundle on purpose, so the result is secret material (mode 0600). Use it with `seal --to` and `rewrap --to` in place of a plain `.pub`.
- `install` is the recipient side (`Identity::install_secret_for`). `--peer` binds the relationship to a label (for example the name of the sending institution) that `open` reports with the relationship. One mailbox holds one secret per sender; each wrap carries a fresh locator from which the recipient finds the relationship and its epoch, and opens with that secret. A secret whose relationship identifier is already installed is refused, whatever its epoch, so nobody can take over another sender's relationship by handing over a secret under its identifier. `--replace --old-kcv <hex>` replaces an installed secret deliberately; it needs the key check value of the installed secret at its current epoch and the label it was installed for. With `--alias` the secret is installed for an alias (registered when new).

### authority

```
abri authority keygen --profile compact|default|maximum --out <dir> [--name <n>] [--force]
                      [--passphrase-file <f>]
abri authority export --key <f> --out <apub|-> [--passphrase-file <f>]
```

An authority key is an authority composite: ML-DSA-65, SLH-DSA-SHA2-128s and ECDSA P-384 (ML-DSA-87 with SLH-DSA-SHA2-256s for `maximum`), all of which must verify. Because it carries a hash-based component, its signatures stay valid in worst-case authenticity mode (after a signed advisory marks a production lattice or elliptic-curve algorithm Compromised), when operational signatures are refused. `keygen` writes `<n>.ak` (secret, mode 0600; tag `ABRIAUK1`, or the pass-phrase-protected format `ABRIAK01` with `--passphrase-file`) and `<n>.apub` (tag `ABRIAUP1`), and prints the fingerprint. The same files work with the C API. Use `<n>.ak` with `seal --sign-authority` and `<n>.apub` with `open --authority-signer`. To use the key with `--anchor`, the controller of the key event log delegates its verifying key with the scope `ABRI-SCOPE-SIGNER-v1` (or as an advisory issuer).

### anchor

```
abri anchor show --log <f> [--controller <hex> [--inception <hex>] [--max-validity <s>] [--min-delay <s>]]
```

A trust anchor is a key event log (`abri_kel`) signed with an authority composite and certified by witnesses, stored as a log file (magic `ABRIKEL1`, written by `abri::encode_log`). The example `crates/abri/examples/trust_anchor.rs` is the controller's tooling for a demonstration log (see session 4); a real controller keeps its authority and witness keys and appends events and checkpoints with `abri::kel`. `anchor show` verifies the whole log now and prints the controller (marked pinned when `--controller` was given, otherwise to be compared with the identifier obtained out of band), the inception digest, the cadence, the generation, the newest certified checkpoint and the size of the history, whether the anchor is fresh (the checkpoint was received within its validity `V`), the certified bundles, the delegations per facade scope and the advisory issuers, and the status of the lifeboat diversity rule under the current policy (eligible, flagged with the algorithms that are on Watch, or refused). A log that does not verify exits with 2.

### seal and open

```
abri seal --to <peer> [--to ...] --intent <name> --in <file|-> --out <file|-> [--aad <text>]
          [--sign <sender.id> | --sign-authority <key.ak>] [--passphrase-file <f>]
          [--anchor <log>] [--max-envelope-mib <n>] [--stream] [--max-stream-gib <n>]
          [--key-store <dir> [--store-passphrase-file <f>] --to-name <name> ...]
abri open (--id <f> | --key-store <dir> [--store-passphrase-file <f>] --id-name <name>)
          [--max-stream-gib <n>] --intent <name> [--intent ...] --in <file|-> --out <file|-> [--aad <text>]
          [--signer <peer.pub> ...] [--authority-signer <key.apub> ...]
          [--relationship <hex> ...] [--allow-first-contact] [--passphrase-file <f>]
          [--anchor <log>] [--max-envelope-mib <n>]
```

`--to` takes a public bundle or an attached bundle. `--aad` is authenticated but not stored; the same text is needed to open. `abri intents` lists the intent names. `--sign` adds the sender's content signature (operational composite over the record header and body digest); `--sign-authority` adds an authority-composite signature instead (the two are exclusive). The header then names the signer, so the signature can be neither stripped nor replaced. In worst-case authenticity mode `--sign` is refused (exit 1). An intent that requires a content signature (`payment-otp`) refuses a seal without `--sign` or `--sign-authority`, and an open of it must name the signer (`--signer` or `--authority-signer`); a `payment-otp` record also opens only once per engine (its record identifier is remembered for the intent's lifetime). An open refuses a record whose seal time is more than 300 seconds ahead of the local clock, or older than its intent's secrecy lifetime.

**The guarantee warning.** When any recipient's wrap carries no relationship secret (a plain `.pub` bundle sealed under a Compact first-contact intent), `seal` prints one extra line to standard error and still exits with 0: `warning: this record carries no relationship secret: it is protected by the public-key strands alone. Provision a secret strand (abri secret new) to survive the collapse of every public-key family.` It applies to byte and streamed seals alike. Standard output is unchanged: the `sealed ...` line is exactly the line without the warning, and `--out -` still carries only the envelope, so scripts that parse either are not affected. A record sealed to an attached bundle (`secret attach`) prints no warning. A closed standard error is ignored. The Rust API gives the same answer as `Guarantee` (`Engine::seal_detailed`, `StreamSealed::guarantee`, `Opened::guarantee()`).

`open` requires the receiver to state what it expects: at least one `--intent` (an envelope of any other intent is refused before any key operation), optionally `--signer` bundles or `--authority-signer` keys (a signature by one of them is then required), `--relationship` identifiers (32 hexadecimal digits, as printed by `secret new` and by `open`: a wrap woven under one of these relationship secrets authenticates the sender in place of a signature, which is the pairwise path of worst-case mode), and `--allow-first-contact` to accept a wrap woven without a relationship secret, which anyone holding the public bundle can produce. In worst-case mode an operational `--signer` no longer counts. Open writes nothing unless the whole envelope authenticates, and it reports the intent, the mailbox, the relationship with its peer label and epoch (or first contact), the verified signer (and whether it is an authority key), the pairwise path, and the trust anchor checkpoint on the informational line.

**Streams.** A file above `--max-envelope-mib` (or any input with `--stream`, including standard input) is sealed as a streamed envelope (first byte 3): the input is read in 64 KiB chunks, each is encrypted and written at once, and the wraps (with a head signature when signed), one authentication tag per recipient and the content signature are written around the body, so memory does not depend on the size (a 320 MiB file was sealed and opened in the tests with under 64 MiB of growth). The sealed output goes to a uniquely named temporary file next to `--out` that is renamed on success; a failure, SIGINT, SIGTERM or SIGHUP removes it. `open` reads both layouts and never releases plaintext before the whole envelope has authenticated (the head signature before the first chunk, then every chunk, the trailer tag and the content signature, and the end of the input):

| `--out` | `--in` | What happens |
|---|---|---|
| a file | any | the plaintext is staged in a file without a name in the directory of `--out` (Linux `O_TMPFILE`, elsewhere a 0600 file unlinked at once) and appears under `--out` only on success; on failure, and when the process is killed, nothing is left behind |
| `-` | a file | the file is read twice: the first pass checks everything and writes nothing, the second decrypts again and writes only frames identical to those checked |
| `-` | `-` (a pipe) | the plaintext waits in memory, within `--max-envelope-mib`, until the stream has authenticated; a longer stream is refused (exit 3, nothing written): give `--out <file>`, the envelope as `--in <file>`, or a higher limit |

Exit 2 (authentication) and exit 3 (input or output) leave standard output empty; only an output error after authentication (a closed pipe, a full disk) can cut verified plaintext short. `--max-stream-gib <n>` (1 to 1048576, default 1024) limits the plaintext. A streamed envelope cannot be re-wrapped: `rewrap` says so from its first byte, whatever its size.

**Key stores.** `--key-store <dir>` names a directory kept by `abri keystore`: `--to-name <name>` takes recipient bundles from it (in addition to any `--to`), and `--id-name <name>` replaces `--id` (the relationship secrets stored for the identity are installed). The identity is stored pass phrase protected when the store is used with `--store-passphrase-file`.

`--anchor <log>` loads a trust anchor from a key event log file; it needs `--anchor-controller <128 hex digits>`, the controller identifier obtained out of band, so a substituted log of another controller is refused (exit 2), and takes `--anchor-inception <hex>` (the inception digest), `--anchor-max-validity <s>` (largest `V`, default 86400) and `--anchor-min-delay <s>` (smallest `D * P`, default 3600). Sealing then requires the anchor to be fresh and every peer bundle to be certified in the log as a recipient bundle, unrevoked (exit 1 otherwise, before any cryptography); opening requires an expected signer's bundle to be certified, or an authority signer to be delegated with the scope `ABRI-SCOPE-SIGNER-v1`; only events covered by a certified checkpoint count.

### keystore

```
abri keystore put-identity --dir <d> --name <n> --id <f> [--passphrase-file <f>]
                           (--store-passphrase-file <f> | --unprotected)
abri keystore put-peer     --dir <d> --name <n> --pub <f> [--store-passphrase-file <f>]
abri keystore list         --dir <d> [--store-passphrase-file <f>]
abri keystore delete       --dir <d> --kind identity|peer --name <n>
```

Maintains a key store directory (the `FileKeyStore` of the library): `identities/<n>.id`, `peers/<n>.pub` and `secrets/<n>/<relationship>.sec`, written atomically through uniquely named temporary files with mode 0600 inside mode 0700 directories. A directory that does not exist is created with mode 0700; an existing one is used only when it is closed to group and others and owned by the user, and is otherwise refused, never changed. Names are 1 to 128 letters, digits, dots, underscores and hyphens. `put-identity` stores secret keys and needs a choice: with `--store-passphrase-file` identities are stored in the Argon2id protected form and read back only with the same pass phrase; `--unprotected` stores the plain secret bytes, protected by file permissions only (also for an identity read from a pass phrase protected file). To keep keys in an HSM or a cloud key service, implement the `KeyStore` trait in your own program (docs/USE-CASES.md section 1.8); the command-line tool ships the file store only.

### rewrap

`abri rewrap` is the relay re-wrap: it carries the masked payload and works for a record sealed under an independent pad secret or for a first-contact record. The CLI cannot provision a pad secret yet, so a record sealed with a relationship secret is refused (`PadNotCarriable`); use the Rust API (`Engine::rewrap_remask`) to rotate the keys of your own data.

```
abri rewrap --id <switch.id> --intent <name> [--intent ...] --to <next peer> --in <file|->
            --out <file|-> [--signer <peer.pub> ...] [--authority-signer <key.apub> ...]
            [--relationship <hex> ...] [--allow-first-contact] [--migrate] [--remask] [--anchor <log>]
            [--max-envelope-mib <n>]
```

The payment switch unwraps only the data key (inside its own boundary), wraps it for the next hop and copies the header, the payload and any content signature byte for byte. The payload is never decrypted and the record identifier stays the same. The envelope must match the expectation as for `open`. Each new wrap uses the next peer's own relationship secret and epoch. Compromised strands are never opened, except with `--migrate`, which is reserved for the migration orchestrator. Without `--remask` the data key stays masked and a record masked under a relationship pad is refused ("cannot be carried to another recipient"). `--remask` unmasks the data key under the pad base and masks it again for the next hop; the identity running it must hold the relationship or pad secret and becomes a reader of the payload. `--migrate` and `--remask` are independent: `--migrate` alone never unmasks. With `--anchor`, every next peer must be certified as a recipient bundle and its bundle fingerprint delegated with the scope `ABRI-SCOPE-REWRAP-v1`.

### inspect

```
abri inspect <envelope|-> [--max-envelope-mib <n>]
```

For a streamed envelope only the head (version byte, header and wraps) is read, so a file of any size is inspected at once and the output says `(streamed)`. Prints the intent, its profile, the record identifier, seal time, chunk size, whether a content signature is present (with the signer key identifier), and for each recipient the locator tag (the relationship and its epoch are not on the wire; only the recipient can resolve them) or first contact, the strands and the wrap size. It reads only public fields and never prints secret material.

### sign and verify

```
abri sign   --id <f> --in <file|-> --out <sig|-> [--context <text>]
abri verify --pub <f> --in <file|-> --sig <f> [--context <text>]
```

The facade exposes the operational composite signature (ML-DSA-65 with ECDSA P-384, or ML-DSA-87 with ECDSA P-384 for an identity generated for Maximum; RFC 10073 shape over the dual digest of the message). The context defaults to empty, so a signature made here cannot be confused with a bundle signature or an endorsement, which use their own contexts. `verify` exits with 2 when the signature does not verify.

### password

```
abri password hash   --id <f> --secret <f> --pepper <f> [--params default|first]
abri password verify --id <f> --secret <f> --pepper <f> (--hash <s> | --hash-file <f>) [--params ...]
```

The password is read from standard input (one trailing newline is removed), never from the command line. Hashes are Argon2id with a pepper that the engine seals under the `password-pepper` intent (Maximum profile, secret strand mandatory); a sealed pepper of another intent or of first contact is refused. The identity must be generated for `maximum`. If the `--pepper` file does not exist, `hash` creates it. `verify` exits with 0 on a match and 2 otherwise; it recommends a rehash for an old pepper, other parameters, or parameters below 64 MiB, 3 passes and 4 lanes, and refuses hash strings whose parameters exceed twice the configured memory, passes or lanes (or 1 GiB, 10 passes, 16 lanes) unless they equal the configured set, so a crafted row costs at most a few times a normal verification. `light` parameters are for tests only. A pass-phrase-protected identity file always uses at least 64 MiB, 3 passes and 4 lanes and at most 1 GiB, 10 passes and 16 lanes; files outside that range are refused before any hashing.

### policy and intents

```
abri policy show
abri intents
```

`policy show` prints the policy sequence and freshness, the end of its validity (`valid until`; the policy of the tool is a locally managed policy that the engine renews itself, so a command never fails because of the policy's age), then, per profile, the horizon, the floor, the strands with their role and state, the signature suites and the count of counted families and groups, then the registry of implementations and their states. `intents` lists the built-in intents with profile, secrecy lifetime and whether first contact is allowed.

### selftest

```
abri selftest
```

Runs the published hash vectors on both hash engines, deterministic round trips and tamper checks of every key-establishment strand, the ML-KEM twin engines, the keyless curve, SLH-DSA, hash-target and destroyed-randomness KEM canaries (including a known-answer claim), the destroyed-randomness ML-DSA, AES-256-GCM and ChaCha20-Poly1305 canaries and the validation-scope keyless ML-DSA canary, operational and authority signatures, the policy floors, seal and open for every profile with tamper rejection and intent pinning, the payment switch re-wrap, endorsements, stream sessions with message and handshake replay rejection, the password store and dual control with the key check value. It exits with 2 when any check fails.

### redteam

```
abri redteam [--only <id>[,<id>...]]
```

Runs the live attacks of [ATTACKS-TESTED.md](ATTACKS-TESTED.md) against the real code and prints one markdown row per attack (id, attack, what the attacker had, expected, result, mechanism), then a summary line. It uses real ML-KEM-768, FrodoKEM-976, HQC-3 and P-384 strands and takes about 8 seconds in a release build. It exits with 2 when a row expected to survive is broken, or a row documented as broken by design is no longer broken. `--only` selects rows by id (`S06,T10`). No insecure code is reachable from the default API: the attacker's access to unwrapped keys comes from the `redteam` feature of `abri-envelope`, which only the command line tool enables.

### bench

```
abri bench [--iterations <n>]
```

Prints one line naming the CPU, the operating system and the build profile, then one markdown table (Operation, Profile, Size in bytes, Median time). The median is taken over `--iterations` runs (default 20), or 3 runs for operations whose first run takes longer than one second. Run it with a release build; a debug build is much slower.

## Example session 1: a payment notice through a payment switch

The session uses `payment-notice` (Compact, first contact, unsigned). A one-time password uses `payment-otp`, which additionally needs `--sign` (or `--sign-authority`) at seal and the signer at open; see session 4.

The payer app seals to the payment switch, and the switch re-wraps the data key for the beneficiary bank.

```
$ abri keygen --profile compact --out keys --name payment-switch
wrote keys/payment-switch.id (secret, mode 0600)
wrote keys/payment-switch.pub (public bundle, valid 365 days)
profiles: compact
fingerprint: 7fe50e967c5275d0bd943ec6481cdb6c
$ abri keygen --profile compact --out keys --name beneficiary-bank
$ echo -n 482913 > otp.txt
$ abri seal --to keys/payment-switch.pub --intent payment-notice --in otp.txt --out hop1.env
sealed 6 bytes into 1,778 bytes (intent payment-notice, 1 recipient(s))
warning: this record carries no relationship secret: it is protected by the public-key strands alone. Provision a secret strand (abri secret new) to survive the collapse of every public-key family.
$ abri rewrap --id keys/payment-switch.id --intent payment-notice --allow-first-contact \
      --to keys/beneficiary-bank.pub --in hop1.env --out hop2.env
re-wrapped the data key for 1 recipient(s); payload untouched (1,780 bytes)
$ abri open --id keys/beneficiary-bank.id --intent payment-notice --allow-first-contact \
      --in hop2.env --out otp.out && cat otp.out
opened 6 bytes (intent payment-notice, mailbox "beneficiary-bank", first contact)
482913
$ abri open --id keys/beneficiary-bank.id --intent payment-notice --allow-first-contact \
      --in hop1.env --out nope; echo $?
abri: open failed: the envelope cannot be opened
2
```

(Fingerprints and identifiers differ on every run; the sizes shown are exact.) This session uses plain public bundles, so every wrap is first contact and both the switch and the bank must allow it explicitly; with relationship secrets attached (session 2) the flag is not needed and first contact stays refused.

## Example session 2: a Default record with the secret strand

```
$ abri keygen --profile default --out keys --name ledger-bank
$ abri secret new --out bank.secret
wrote bank.secret (relationship secret, epoch 0, mode 0600)
relationship: 38b3977c3db3d13c904d87702341a2eb
check value: 5253ffdd85b4bd48
$ abri secret split --in bank.secret --out-a bank.a --out-b bank.b      # two custodians
$ abri secret join --a bank.a --b bank.b --kcv 5253ffdd85b4bd48 --out bank.secret2   # destination
$ abri secret install --id keys/ledger-bank.id --secret bank.secret2 --peer payer-app
installed the secret of relationship 38b3977c3db3d13c904d87702341a2eb (epoch 0, peer "payer-app") in keys/ledger-bank.id
$ abri secret attach --pub keys/ledger-bank.pub --secret bank.secret --out bank.att
$ abri seal --to bank.att --intent payment-instruction --in instruction.json --out instruction.env
sealed 15 bytes into 26,343 bytes (intent payment-instruction, 1 recipient(s))
$ abri inspect instruction.env
envelope: 26,343 bytes, format version 2
intent: payment-instruction
profile: default (secrecy lifetime 2556 days, first contact refused)
record id: 4dd1c00bd4d1a2b98ba25c5af7b506d6
sealed at: 2026-12-12 18:35:11 UTC (unix 1797100511)
content signature: none
chunk size: 65,536 bytes
recipients: 1
  wrap 1: recipient "ledger-bank", 26,141 bytes, secret strand keyed (locator tag 1707c0ebeedd6df9e4cee3ec209e47dc; relationship and epoch hidden), strands: ML-KEM-768, FrodoKEM-976, HQC-3, DHKEM-P384-HKDF-SHA384, Secret-Strand
sizes: wraps 26,141 bytes, header and payload 202 bytes
$ abri open --id keys/ledger-bank.id --intent payment-instruction --in instruction.env --out -
{"amount":100}
opened 15 bytes (intent payment-instruction, mailbox "ledger-bank", relationship 38b3977c3db3d13c904d87702341a2eb (peer "payer-app") epoch 0)
$ abri seal --to keys/ledger-bank.pub --intent payment-instruction --in instruction.json --out x.env; echo $?
abri: seal: the secret strand is required for this seal
run 'abri help' for the list of commands
1
```

Sealing to the plain `.pub` instead of `bank.att` fails with exit code 1 because the policy refuses a Default intent without the secret strand. (On a terminal the informational lines go to standard error when the data goes to standard output, so `--out -` interleaves them with the data.)

## Example session 3: signatures, passwords, checks

```
$ abri sign --id keys/ledger-bank.id --in statement.txt --out statement.sig
signed 10 bytes: operational composite signature of 3,412 bytes
$ abri verify --pub keys/ledger-bank.pub --in statement.txt --sig statement.sig
signature valid (signer "ledger-bank", fingerprint 38b593bfece3cb4f4cc611fd25521d23)

$ abri keygen --profile maximum --out keys --name vault
$ abri secret new --out vault.secret
$ printf 'correct horse battery staple' | abri password hash --id keys/vault.id --secret vault.secret --pepper vault.pepper
$argon2id$v=19$m=65536,t=3,p=4,k=1$ZrJb6YXfiws0dM6nDkZpYw$CmG7QpFIjiqrRofL23bmdGCeXWcq62qo38s8l1nSWrI
$ printf 'correct horse battery staple' | abri password verify --id keys/vault.id --secret vault.secret --pepper vault.pepper --hash '$argon2id$v=19$m=65536,t=3,p=4,k=1$ZrJb6YXfiws0dM6nDkZpYw$CmG7QpFIjiqrRofL23bmdGCeXWcq62qo38s8l1nSWrI'
match

$ abri selftest
ok    stream session, replay rejection (13 ms)
ok    password store (Argon2id with sealed pepper) (48 ms)

selftest: 31 passed, 0 failed

$ abri bench --iterations 5
bench: CPU Intel(R) Xeon(R) Processor | OS Ubuntu 24.04.5 LTS (linux x86_64) | build profile release | median of 5 runs (3 for operations slower than 1 s)

| Operation | Profile | Size (bytes) | Median time |
|---|---|---:|---:|
| identity keygen (public bundle size) | Compact | 22,427 | 9.66 ms |
| identity keygen (public bundle size) | Default | 26,947 | 10.08 ms |
| identity keygen (public bundle size) | Maximum | 37,900 | 11.95 ms |
| seal 1 KiB (wrap 1,382 B, record 2,833 B) | Compact | 2,842 | 1.49 ms |

(First four rows of the table, from a two core Intel Xeon with a release build; the sizes are exact and the command prints one row per operation.)
```

## Example session 4: authority keys, the pairwise path and a trust anchor

```
$ abri keygen --profile default --out keys --name ledger-bank      # as in session 2
$ abri secret new --out bank.secret                                # relationship: f137...
$ abri secret install --id keys/ledger-bank.id --secret bank.secret --peer payer-app
$ abri secret attach --pub keys/ledger-bank.pub --secret bank.secret --out bank.att
$ abri authority keygen --profile compact --out keys --name payer-authority
wrote keys/payer-authority.ak (secret) and keys/payer-authority.apub: authority composite MlDsa65P384Sha2_128s, fingerprint 9cc741d30c58b5f805bac4da500665e6
delegate its verifying key in the key event log (2081 bytes) to use it with --anchor
$ abri seal --to bank.att --intent payment-otp --in otp.txt --out otp.env --sign-authority keys/payer-authority.ak
sealed 6 bytes into 17,086 bytes (intent payment-otp, 1 recipient(s), signed by an authority key)
$ abri open --id keys/ledger-bank.id --intent payment-otp --authority-signer keys/payer-authority.apub --in otp.env --out -
482913
opened 6 bytes (intent payment-otp, mailbox "ledger-bank", relationship f1376596... (peer "payer-app") epoch 0, signed by authority key 9cc741d30c58b5f805bac4da500665e6)

$ abri seal --to bank.att --intent payment-notice --in otp.txt --out unsigned.env
sealed 6 bytes into 1,550 bytes (intent payment-notice, 1 recipient(s))
$ abri open --id keys/ledger-bank.id --intent payment-notice --relationship f137659646d77298056f778754dcce5d --in unsigned.env --out -
482913
opened 6 bytes (intent payment-notice, mailbox "ledger-bank", relationship f1376596... (peer "payer-app") epoch 0, authenticated by the relationship secret)
```

The trust anchor needs a key event log. The controller's tooling writes it; the repository ships a demonstration controller as an example program, which certifies the given bundles as recipient bundles (`--recipient`) and delegates re-wrap targets (`--rewrap`):

```
$ cargo run --release -p abri --example trust_anchor -- org.kel --recipient keys/ledger-bank.pub
wrote org.kel: 1 recipient bundle(s), 0 re-wrap delegation(s)
controller: e67fa254f8f6bde27cb86c956a1ae2c9f61d524fd1ae09609aff88ae48ce49031735c32a25e8909ede5d69a8cb134ee51fbfdb027512b1a1462b6ac0476188dd
$ abri anchor show --log org.kel --controller e67fa254...88dd
controller      e67fa254...88dd (pinned)
inception       04adfffe...0ea0e
cadence         P 1800 s, V 3600 s, D 2 checkpoints
generation      0
checkpoint      1 at 2026-12-12 18:35:34 UTC (1 checkpoints in the history)
fresh           yes
bundles         1 certified
delegations     0 Migration
delegations     0 Erasure
delegations     0 Archive
delegations     0 Rewrap
delegations     0 Signer
issuers         0 advisory issuers (0 in force, 0 waiting out the delay)
succession      eligible
$ abri seal --to bank.att --intent payment-notice --in otp.txt --out anch.env --anchor org.kel --anchor-controller e67fa254...88dd
sealed 6 bytes into 1,550 bytes (intent payment-notice, 1 recipient(s))
$ abri seal --to stranger.att --intent payment-notice --in otp.txt --out x.env --anchor org.kel --anchor-controller e67fa254...88dd
abri: seal: refused by the trust anchor: the peer bundle is not certified as a recipient bundle
$ abri open --id keys/ledger-bank.id --intent payment-notice --relationship f137659646d77298056f778754dcce5d --in anch.env --out - --anchor org.kel --anchor-controller e67fa254...88dd
482913
opened 6 bytes (intent payment-notice, mailbox "ledger-bank", relationship f1376596... (peer "payer-app") epoch 0, authenticated by the relationship secret, trust anchor checkpoint 1)
```

(Identifiers are shortened with `...` for width; the tool prints them in full. The example's log is a demonstration: its keys are generated in memory and discarded, so it is a log that cannot be extended. A real controller keeps its keys and appends delegations such as `ABRI-SCOPE-SIGNER-v1` for an authority key, and later checkpoints, with `abri::kel`; the tests in `crates/abri/tests/anchor.rs` show every event type.)

The authority-signed envelope is larger than an operationally signed one (the SLH-DSA-SHA2-128s signature is 7,856 bytes) and stays valid after a signed advisory moves the policy to worst-case authenticity mode, when `--sign` and an operational `--signer` are refused. The command line tool only reads key event logs and never writes them.

---

*Abri by Aarish Bhesania. Encryption that survives quantum and AI attacks.*
