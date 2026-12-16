# The C ABI of Abri (`abri-ffi`)

`abri-ffi` is a small C API over the Abri facade. It exposes opaque handles, byte buffers that Rust owns and zeroizes, and an `int` status on every call. The header is `crates/abri-ffi/include/abri.h` (C99, include guards, `extern "C"` for C++). The library makes no network call.

## Build and link

```
cargo build --release -p abri-ffi
```

This produces, in `target/release`:

- `libabri_ffi.a`, the static library;
- `libabri_ffi.so` (`.dylib` on macOS, `abri_ffi.dll` on Windows), the dynamic library.

Compile and link a C program against the static library on Linux:

```
cc -std=c99 -Icrates/abri-ffi/include crates/abri-ffi/examples/c/seal_open.c \
   target/release/libabri_ffi.a -lpthread -ldl -lm -o seal_open
```

Or against the dynamic library:

```
cc -std=c99 -Icrates/abri-ffi/include example.c -Ltarget/release -labri_ffi -o example
LD_LIBRARY_PATH=target/release ./example
```

`rustc --print native-static-libs` lists the system libraries that a static link needs on your platform.

## Ownership

| Object | Created by | Released by |
|---|---|---|
| `abri_identity *` | `abri_identity_generate`, `abri_identity_from_bytes` | `abri_identity_free` (zeroizes keys) |
| `abri_engine *` | `abri_engine_new`, `abri_engine_new_with_validity` | `abri_engine_free` |
| `abri_acceptor *` | `abri_acceptor_new`, `abri_acceptor_new_with_store` | `abri_acceptor_free` (after every stream accepted through it) |
| `abri_stream *` | `abri_stream_initiate`, `abri_stream_accept` | `abri_stream_free` (zeroizes the window keys) |
| `abri_password_store *` | `abri_password_store_create`, `abri_password_store_load` | `abri_password_store_free` (zeroizes the pepper) |
| `abri_buffer` | any function with an `abri_buffer *out` argument | `abri_buffer_free` only |

Rules:

- A buffer `{ uint8_t *ptr; size_t len; }` is allocated by Rust. Release it only with `abri_buffer_free`: it zeroizes the bytes, frees them and resets the buffer to `{NULL, 0}`. Never call `free()` on `ptr` and never resize it. A second `abri_buffer_free` on the same variable is harmless.
- Input pointers (bytes, arrays of `abri_slice`, strings) stay owned by the caller. The library reads them during the call only.
- On failure an output buffer is left `{NULL, 0}` and an output handle is left `NULL`. `abri_open` writes nothing unless the whole envelope authenticates.
- An `abri_opened` (see below) is a plain structure owned by the caller; `abri_open_ex` and `abri_open_signed_ex` fill it on success and zero it on failure.
- Buffers returned by `abri_open`, `abri_identity_to_bytes`, `abri_secret_generate` and `abri_peer_attach_secret` are secret material: free them as soon as you are done.
- Reusing an `abri_buffer` variable for a second call without `abri_buffer_free` leaks the first allocation: the library overwrites the structure. Free it, or use a new variable, before every call.
- Freeing `NULL` is allowed for every `*_free` function. Freeing a handle twice, or passing a handle or buffer that did not come from this library, is undefined behaviour.
- An engine may be shared between threads. An identity may be read from several threads but not modified (`abri_identity_install_secret`) or freed while in use.

## Errors

Every function that can fail returns an `int`: `ABRI_OK` (0) or a negative code.

| Code | Name | Meaning |
|---:|---|---|
| 0 | `ABRI_OK` | success |
| -1 | `ABRI_ERR_NULL` | a required pointer was null |
| -2 | `ABRI_ERR_LENGTH` | a length is too large for a memory range, a count is out of range, or an envelope is larger than the engine's limit (the message names `abri_engine_set_max_envelope`) |
| -3 | `ABRI_ERR_ARGUMENT` | an invalid value (unknown profile, no recipient, text not UTF-8) |
| -4 | `ABRI_ERR_FORMAT` | malformed input |
| -5 | `ABRI_ERR_CRYPTO` | authentication or key failure, or no wrap for this identity |
| -6 | `ABRI_ERR_POLICY` | the policy refuses (unknown intent, missing secret strand, expired bundle) |
| -7 | `ABRI_ERR_PANIC` | a panic was caught at the boundary |
| -8 | `ABRI_ERR_INTERNAL` | any other internal failure |
| -9 | `ABRI_ERR_IO` | reading or writing in a streaming call failed (a callback returned an error, or a file descriptor failed) |
| -10 | `ABRI_ERR_BUFFER` | a streamed open was refused before anything was written: the plaintext is longer than the engine's buffer limit (`abri_engine_set_max_envelope`) and the input cannot be read twice; open into a file (`abri_open_stream_to_path`), from a regular-file descriptor (`abri_open_fd`), or raise the limit |
| -11 | `ABRI_ERR_REPLAY` | An authenticated single-use record was already opened; returned by the record opens only when the caller passes `ABRI_OPEN_REPORT_REPLAY` (otherwise a replay is `ABRI_ERR_CRYPTO`) |
| -12 | `ABRI_ERR_ROLLBACK` | `abri_open_fd` failed after writing to a regular-file `out_fd` and could not restore the file to its length and offset at the call; the file holds partial output and must be discarded (the message names the original failure) |

`abri_last_error_message()` returns a thread-local, NUL-terminated description of the last failure on the calling thread (an empty string after a success). The pointer stays valid until the next call into the library on that thread. Messages never contain secret bytes. Every failure to open an envelope (malformed, tampered, another intent, first contact not allowed, no wrap for the identity, unknown relationship, epoch out of range) returns `ABRI_ERR_CRYPTO` with the same message, so a sender cannot probe the receiver's state; argument errors (null pointers, an empty intent list, unknown flags) keep their own codes. Treat any negative status from `abri_open` as a refusal.

Every entry point checks null pointers and lengths and runs inside `catch_unwind`, so no panic crosses the boundary. Unsafe code appears only at the boundary, each block with a `// SAFETY:` comment.

## Functions

| Function | Purpose |
|---|---|
| `abri_version` | static version string |
| `abri_abi_version` | ABI version (`ABRI_ABI_VERSION`, 1) and, into a 64-byte buffer, the digest of the whole C ABI surface: struct layouts, `ABRI_*` constants, callback types and function signatures (`digest2("ABRI-FFI-ABI-v2", [surface])`), published in abri.h as `ABRI_ABI_HASH`. A non-NULL buffer shorter than 64 bytes is not written and the call returns 0, which is never a valid version; a NULL buffer returns the version only. `scripts/abi_hash.py --check` and `tests/abi.rs` fail when the surface changes without the digest being regenerated, and `scripts/abi_hash.py --check-header` fails when abri.h differs from lib.rs, so a caller can refuse a library built from another surface. |
| `abri_last_error_message` | thread-local message of the last failure |
| `abri_identity_generate(profile, id, id_len, &handle)` | new identity for `ABRI_PROFILE_COMPACT`, `_DEFAULT` or `_MAXIMUM` with identifier `id` |
| `abri_identity_to_bytes`, `abri_identity_from_bytes` | save and restore the secret bytes (store them encrypted) |
| `abri_identity_public(engine, identity, &out)` | public bundle (365 days from the engine's time), self-signed on the ML-DSA engine the engine's policy permits |
| `abri_identity_install_secret(identity, peer, secret, len, flags, old_kcv, old_kcv_len)` | install a 152-byte relationship secret (recipient side) bound to the peer label `peer`; one identity holds one secret per sender; an installed relationship is refused unless `flags` is `ABRI_INSTALL_REPLACE` with the installed secret's 8-byte check value |
| `abri_identity_free` | release an identity |
| `abri_secret_generate` | new 152-byte relationship secret (`ABRI_SECRET_LEN`: relationship identifier, epoch, pair and relationship root) |
| `abri_secret_check_value(secret, len, out, 8)` | the 8-byte key check value of a secret (dual control, replacement) |
| `abri_peer_attach_secret` | attach the secret to a public bundle (sender side) |
| `abri_engine_new`, `abri_engine_new_with_validity(secs, &engine)`, `abri_engine_free` | engine with the default policy, which the engine renews itself (10 years by default) |
| `abri_engine_renew`, `abri_engine_policy_valid_until(engine, &t)` | renew a locally managed policy by hand and read the end of its validity; an engine whose policy carries advisories is not renewed (apply the next advisory instead) |
| `abri_engine_set_max_envelope(engine, bytes)`, `abri_engine_set_max_relationship_search(engine, n)` | size limit of an envelope (64 MiB by default, the same for seal, open and re-wrap) and the bound on the relationships tried per open; safe on an engine shared between threads |
| `abri_identity_to_protected_bytes(identity, passphrase, len, &out)`, `abri_identity_from_protected_bytes(data, len, passphrase, len, &identity)` | the identity encrypted under a non-empty pass phrase (Argon2id and the cascade AEAD), the form to store or back up |
| `abri_acceptor_new(&acceptor)`, `abri_acceptor_new_with_store(&callbacks, &acceptor)`, `abri_acceptor_free` | handshake acceptor with an in-memory replay store, or with your own `abri_replay_callbacks` (check and commit, called from any thread) |
| `abri_stream_initiate(engine, peer, len, intent, window_id, &stream, &handshake)`, `abri_stream_accept(engine, acceptor, identity, handshake, len, intents, flags, &stream)` | stream mode: one weave per window; the acceptor refuses a replayed or old handshake |
| `abri_stream_seal(stream, body, len, aad, aad_len, &out)`, `abri_stream_open(stream, message, len, aad, aad_len, &out)`, `abri_stream_free` | a message costs a fixed 81 bytes; a replay or a message more than 128 sequence numbers behind is refused |
| `abri_engine_set_max_stream(engine, bytes)` | limit of the plaintext of a streaming seal or open (1 TiB by default); longer data gives `ABRI_ERR_LENGTH` |
| `abri_seal_stream(engine, peers, count, intent, aad, aad_len, read, read_user, write, write_user, &plain_len, &written)` | seal everything that `read` delivers and hand the streamed envelope to `write` chunk by chunk; memory does not depend on the size |
| `abri_open_stream(engine, identity, aad, aad_len, intents, flags, read, read_user, write, write_user, &opened, &plain_len)` | open an envelope delivered by `read` (streamed or byte layout) and hand the plaintext to `write` only after the whole envelope has been verified, holding it in memory within the engine's envelope limit (`ABRI_ERR_BUFFER` beyond it, nothing written); fills `abri_opened` |
| `abri_open_stream_to_path(engine, identity, aad, aad_len, intents, flags, read, read_user, path, &opened, &plain_len)` | open into the file `path` (UTF-8): staged in a file without a name beside it and renamed onto it only after verification; any size, nothing left on failure or termination |
| `abri_seal_fd(..., in_fd, out_fd, &plain_len, &written)`, `abri_open_fd(..., in_fd, out_fd, &opened, &plain_len)` | the same through POSIX file descriptors that stay open and owned by the caller; `abri_open_fd` reads a regular-file `in_fd` twice (verify, then write) and buffers any other input within the limit; declared only when `_WIN32` is not defined |
| `abri_seal(engine, peers, count, intent, plaintext, len, aad, aad_len, &out)` | seal to one or more peers |
| `abri_open(engine, identity, envelope, len, aad, aad_len, intents, flags, &out)` | open an envelope of one of the expected intents |
| `abri_open_ex(..., &out, &opened)` | open as `abri_open` and fill an `abri_opened` with what authenticated the data |
| `abri_rewrap(engine, identity, envelope, len, intents, flags, peers, count, &out)` | payment switch hop: carries the masked payload and only the wraps change; it needs a record sealed under an independent pad secret, which the C ABI and the CLI cannot provision yet, so through them it works for first-contact records only (a relationship-pad record is refused) |
| `abri_seal_signed(engine, sender, peers, count, intent, plaintext, len, aad, aad_len, &out)` | seal with the sender identity's operational content signature |
| `abri_seal_authority_signed(engine, key, key_len, peers, count, intent, plaintext, len, aad, aad_len, &out)` | seal with an authority-composite content signature (ML-DSA, SLH-DSA, ECDSA P-384) |
| `abri_open_signed(engine, identity, envelope, len, aad, aad_len, intents, flags, signers, count, &out, &out_signer)` | open only when one of the expected signers made the content signature; reports its 64-byte fingerprint |
| `abri_open_signed_ex(..., signers, count, &out, &opened)` | as `abri_open_signed`, with the opened context (the signer fingerprint in `opened.signer`) |
| `abri_authority_generate(profile, &out)`, `abri_authority_public(key, len, &out)` | authority-composite key pair (tag `ABRIAUK1`, secret) and its public key (tag `ABRIAUP1`) |
| `abri_endorse(engine, identity, envelope, len, &out)`, `abri_endorse_authority(engine, key, len, envelope, len, &out)` | wrap an envelope in an endorsement (operational or authority), signed on the ML-DSA engine the engine's policy permits |
| `abri_verify_endorsed(engine, signer, len, endorsed, len, &out)` | verify an endorsement under the engine's policy and return the inner envelope |
| `abri_password_store_create`, `abri_password_store_load`, `abri_password_store_free` | Argon2id store with a sealed pepper |
| `abri_password_hash`, `abri_password_verify` | hash and verify; a wrong password gives `ABRI_OK` and `*matches == 0` |
| `abri_buffer_free` | zeroize and release a buffer |

Deviations from a minimal API, all required by the facade: `abri_identity_generate` takes the identifier of the party, because every identity has one; the Default and Maximum profiles need the secret strand, so the API adds `abri_secret_generate`, `abri_peer_attach_secret` and `abri_identity_install_secret`; a password store needs a handle, so the password functions take an `abri_password_store`.

An element of `peers` is either a plain public bundle (`abri_identity_public`) or an attached bundle (`abri_peer_attach_secret`). The attached format (tag `ABRIATT2`) and the 152-byte secret format are shared with the command-line tool, so files produced by `abri secret attach` can be passed to `abri_seal`.

### Streams of any size

`abri_seal_stream` and `abri_open_stream` take a reader and a writer callback (`abri_read_fn`: write up to `cap` bytes into `buf` and return how many, 0 at the end, negative on failure; `abri_write_fn`: consume `len` bytes and return 0, non-zero on failure). The callbacks run on the calling thread only. `abri_seal_fd` and `abri_open_fd` (POSIX; the header declares them only when `_WIN32` is not defined) do the same with descriptors; the library never closes them. The streamed envelope starts with the byte 3 and is read only by the streaming open functions (`abri_open`, `abri_open_ex` and `abri_rewrap` refuse it with `ABRI_ERR_FORMAT`); the streaming open functions also read the byte layout.

**Nothing unverified is released.** A streamed envelope authenticates at its end (the trailer tag of your wrap and the content signature; a signed stream also carries a head signature that is checked before the first chunk is decrypted). No streaming open hands plaintext to you before every check has passed:

| Function | Input | Where the plaintext waits | Size |
|---|---|---|---|
| `abri_open_stream_to_path` | any reader | a file without a name in the directory of `path` (Linux `O_TMPFILE`, elsewhere a 0600 file unlinked at once), renamed onto `path` on success | any, up to the stream limit |
| `abri_open_fd` | a regular file | nowhere: the first pass verifies everything, the second decrypts again from the descriptor's offset at the call and writes only frames identical to those verified | any |
| `abri_open_fd` | a pipe or socket | memory, at most the engine's envelope limit | refused with `ABRI_ERR_BUFFER` beyond it |
| `abri_open_stream` | any reader | memory, at most the engine's envelope limit | refused with `ABRI_ERR_BUFFER` beyond it |

On any error nothing has reached `write`, `out_fd` or `path`, with one exception: after verification an output error can leave verified but incomplete plaintext; `abri_open_fd` then truncates a regular output file back to its offset at the call, and a pipe or socket receiver must discard what it got when the status is not `ABRI_OK`. A failing callback gives `ABRI_ERR_IO`; a stream over the stream limit gives `ABRI_ERR_LENGTH`; every authentication failure gives `ABRI_ERR_CRYPTO` as for `abri_open`. Memory is one 64 KiB chunk plus the envelope head for the path and two-pass opens, and the buffer for the others.

### Stating what the receiver expects

`abri_open` and `abri_rewrap` take the receiver's expectation:

- `intents` is a NUL-terminated, comma-separated list of the intents that the receiver accepts, for example `"payment-otp"` or `"compact,default"`. There is no value that accepts every intent. The intent is bound into the authenticated record header, so an envelope of another intent, or one relabelled with another intent, is refused before any key operation.
- `flags` is 0 or `ABRI_OPEN_ALLOW_FIRST_CONTACT`. A first-contact wrap is woven without a relationship secret, so anyone holding the receiver's public bundle can produce one; it is refused unless the flag is set. Data sealed to an attached bundle (with the relationship secret) never needs the flag.

### Installing relationship secrets

`abri_identity_install_secret` binds each relationship to a peer label (1 to 255 bytes of UTF-8, for example the name of the payer app or institution) and installs it for the identity's primary mailbox. A secret whose relationship identifier is already installed is refused with `ABRI_ERR_POLICY` when `flags` is 0, whatever its epoch: a party that hands over a secret under another sender's identifier cannot take over that sender's relationship. To re-provision deliberately, pass `ABRI_INSTALL_REPLACE` and the installed secret's key check value (`abri_secret_check_value` of the secret being replaced, or the value the custodians recorded); the peer label must be the one the relationship was installed for. A wrong check value returns `ABRI_ERR_CRYPTO`, another label `ABRI_ERR_ARGUMENT`.

### The opened context

`abri_open` returns only the plaintext. It cannot be used to authorize on the sender when `ABRI_OPEN_ALLOW_FIRST_CONTACT` is set or several intents are accepted: a first-contact envelope, which anyone holding the public bundle can produce, opens exactly like provisioned traffic. Such receivers must call `abri_open_ex` (or `abri_open_signed_ex`), which fills:

```c
typedef struct {
    uint64_t epoch;                 /* ratchet epoch; 0 at first contact */
    uint8_t first_contact;          /* 1: no relationship secret authenticated the wrap */
    uint8_t has_relationship;       /* 1: relationship and peer are set */
    uint8_t has_signer;             /* 1: signer holds the verified content signer */
    uint8_t anchored;               /* 1: judged against a trust anchor */
    int profile;                    /* ABRI_PROFILE_* the strands meet here, or ABRI_PROFILE_NONE */
    int claimed_profile;            /* ABRI_PROFILE_* of the header: the sender's plan */
    uint8_t relationship[16];
    uint8_t signer[ABRI_SIGNER_FINGERPRINT_LEN];
    uint8_t record_id[16];
    char intent[ABRI_OPENED_TEXT_LEN];   /* NUL-terminated */
    char peer[ABRI_OPENED_TEXT_LEN];     /* NUL-terminated; empty at first contact */
} abri_opened;
```

Authorize on `peer` (the label the relationship was installed for) or `relationship`, after checking `first_contact`. `profile` is derived from the strands of the verified wrap under the receiver's policy, never taken from the sender; `claimed_profile` is the header code. A header above the strands is not refused: a sender that applied an advisory the receiver has not yet applied weaves without a strand the receiver still expects, and the open is decided by the receiver's floor for the intent on the strands present. `profile` is then lower than `claimed_profile`, or `ABRI_PROFILE_NONE` when the strands meet no profile; authorize on `profile` only.

`abri_rewrap` never opens a wrap whose strands are Compromised; moving data off a broken algorithm is the job of the migration orchestrator in the Rust API (`Engine::migrate_rewrap`, which carries the masked payload, or `Engine::migrate_rewrap_remask`, which unmasks it).

### Signed seals and signer checks

`abri_seal_signed` adds the sender identity's operational composite signature over the content; `abri_seal_authority_signed` adds an authority-composite signature made with an `ABRIAUK1` key from `abri_authority_generate` (ML-DSA-65 with SLH-DSA-SHA2-128s and ECDSA P-384, or ML-DSA-87 with SLH-DSA-SHA2-256s for `ABRI_PROFILE_MAXIMUM`). The record header names the signer and flags the signature, so it can be neither stripped nor replaced, and it survives `abri_rewrap`.

`abri_open_signed` takes the expected signers as an array of `abri_slice`: each is a peer bundle (plain or attached) or an `ABRIAUP1` authority public key. The envelope opens only when its content signature verifies under one of them; the 64-byte fingerprint of that signer (`ABRI_SIGNER_FINGERPRINT_LEN`) goes to `out_signer`. An unsigned envelope, a signer that is not expected, a bad signature, or an operational signature while the policy is in worst-case authenticity mode, all return `ABRI_ERR_CRYPTO` like every other opening failure. `abri_open` itself does not check signers.

Endorsements wrap an envelope that the endorsing party cannot read (the payment switch pattern). `abri_verify_endorsed` applies the engine's policy: an operational endorsement is refused with `ABRI_ERR_POLICY` in worst-case authenticity mode, and an authority endorsement is accepted in every mode.

Worst-case authenticity mode starts when a signed advisory marks a production lattice or elliptic-curve algorithm Compromised; `abri_seal_signed` then returns `ABRI_ERR_POLICY`. Advisories, the trust anchor built from a certified key event log (`TrustAnchor`, `Engine::with_trust_anchor`), the pairwise authentication path (`Expect::authenticated_by_relationship`), and archive evidence are available in the Rust API only; an engine created by `abri_engine_new` has no trust anchor. Stream sessions are available in C (`abri_stream_*`).

## The C example

`crates/abri-ffi/examples/c/seal_open.c` generates an identity for the Compact profile and one for the Default profile (with a relationship secret), seals a one-time password to each, opens it with `abri_open_ex` under the expected intent (allowing first contact only for the Compact identity, which has no secret) and checks the opened context (first contact, or the relationship's peer label), then flips one byte and shows that the open is refused with a negative status and an empty output buffer. It then shows that a second install of one relationship is refused and that a replacement with the installed check value succeeds, seals a signed envelope from a payer identity, opens it with the payer as the expected signer, shows that another expected signer is refused, and repeats the signed seal with an authority-composite key. Build and run it with the commands above; the output looks like:

```
abri 0.1.0
compact  sealed 6 bytes into 1509 bytes and opened them again (first contact)
         tampered envelope refused (-5): the envelope cannot be opened
default  sealed 6 bytes into 26333 bytes and opened them again (payer-app)
         tampered envelope refused (-5): the envelope cannot be opened
install  a second install of one relationship refused (-6); replaced with its check value
signed   opened the payer's signed envelope (5020 bytes)
         another signer refused (-5)
authority opened an envelope signed with SLH-DSA (12874 bytes)
done
```

Sizes vary by a few bytes with the identifier lengths.

The Rust test `tests/c_example.rs` compiles the example with `cc -std=c99 -Wall -Wextra -Werror -pedantic`, links it against the static library (building it with cargo when needed) and runs it. When no `cc` is on `PATH` it prints a skip note and passes, unless `ABRI_REQUIRE_C_TEST=1` is set (CI sets it), in which case a missing compiler fails the test.

---

*Abri by Aarish Bhesania. Encryption that survives quantum and AI attacks.*
