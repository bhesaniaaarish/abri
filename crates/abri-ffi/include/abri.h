/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Aarish Bhesania */

/*
 * abri.h: C99 header of the Abri C ABI (library abri_ffi).
 *
 * Abri by Aarish Bhesania: encryption that survives quantum and AI attacks.
 *
 * OWNERSHIP
 *   - Handles (abri_identity, abri_engine, abri_password_store) are created by the library and
 *     must be released with the matching *_free function, exactly once. Freeing NULL is allowed.
 *   - An abri_buffer filled by a function is owned by the library's allocator. Release it only
 *     with abri_buffer_free, which zeroizes the bytes first and resets the buffer to {NULL, 0}.
 *     Never call free() on it and never resize it. Copy the bytes out if you need them longer.
 *   - Every input pointer (bytes, abri_slice arrays, strings) stays owned by the caller. The
 *     library reads it only during the call and keeps no reference to it.
 *   - On failure an output buffer is left empty ({NULL, 0}) and an output handle is left NULL.
 *   - Pass an output buffer that is empty ({NULL, 0}) or freshly initialised, never one that
 *     still holds data: the function overwrites it without freeing, so the old bytes would leak
 *     and stay unzeroized. Call abri_buffer_free first when reusing a variable.
 *
 * ERRORS
 *   Every function returns an int status: ABRI_OK (0) or a negative ABRI_ERR_* code. After a
 *   failure, abri_last_error_message() describes it for the calling thread. Messages never
 *   contain secret bytes. No panic crosses the boundary.
 *
 * THREADS
 *   An abri_engine may be used from several threads at once. An abri_identity may be used from
 *   several threads for reading (open, public, to_bytes) but not while it is being modified
 *   (abri_identity_install_secret) or freed. The last error message is per thread.
 *
 * The library makes no network call.
 */

#ifndef ABRI_H
#define ABRI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Status codes ------------------------------------------------------------------------- */

/** Success. */
#define ABRI_OK 0
/** A required pointer argument was NULL. */
#define ABRI_ERR_NULL (-1)
/**
 * A length is invalid: too large for a memory range, a count is out of range, or an envelope is
 * longer than the engine limit (default 64 MiB; sealing refuses to produce one, and open and
 * re-wrap refuse one before parsing). Raise the limit with abri_engine_set_max_envelope.
 */
#define ABRI_ERR_LENGTH (-2)
/** An argument has an invalid value (unknown profile, intent text not UTF-8, no recipient). */
#define ABRI_ERR_ARGUMENT (-3)
/** An input is malformed: truncated, trailing bytes, a peer bundle that does not parse, or not in the expected format. */
#define ABRI_ERR_FORMAT (-4)
/** A cryptographic check failed: authentication, wrong key, or no wrap addressed to the identity. */
#define ABRI_ERR_CRYPTO (-5)
/** The policy refuses the request: unknown intent, missing secret strand, expired bundle. */
#define ABRI_ERR_POLICY (-6)
/** A panic was caught at the boundary (a bug); the library state stays valid. */
#define ABRI_ERR_PANIC (-7)
/** Any other internal failure. */
#define ABRI_ERR_INTERNAL (-8)
/** Reading the input or writing the output of a streaming call failed (a callback or a file descriptor reported an error). */
#define ABRI_ERR_IO (-9)
/**
 * A streamed open was refused before anything was written: the plaintext is longer than the
 * engine's buffer limit (abri_engine_set_max_envelope) and the input cannot be read twice. Open
 * into a file (abri_open_stream_to_path), from a regular file descriptor (abri_open_fd), or raise
 * the limit.
 */
#define ABRI_ERR_BUFFER (-10)
/**
 * An authenticated single-use record was already opened. Returned only by abri_open,
 * abri_open_ex, abri_open_signed and abri_open_signed_ex, and only when flags has
 * ABRI_OPEN_REPORT_REPLAY; otherwise a replay is ABRI_ERR_CRYPTO. Streams and sessions never
 * return it.
 */
#define ABRI_ERR_REPLAY (-11)
/**
 * A call failed after writing to a regular-file out_fd, and the output could not be restored to
 * its length and offset at the call. The file holds partial output and must be discarded; the
 * error message also names the original failure.
 */
#define ABRI_ERR_ROLLBACK (-12)

/* ---- Constants ---------------------------------------------------------------------------- */

/** Profile code: Compact (ML-KEM-768 and P-384; secret strand optional). */
#define ABRI_PROFILE_COMPACT 0
/** Profile code: Default (adds FrodoKEM and HQC; secret strand mandatory). */
#define ABRI_PROFILE_DEFAULT 1
/** Profile code: Maximum (largest parameter sets; secret strand mandatory). */
#define ABRI_PROFILE_MAXIMUM 2
/** Opened profile only: the strands meet no profile under the receiver's policy (advisory skew). */
#define ABRI_PROFILE_NONE (-1)

/** Password parameters: RFC 9106 second recommended option (64 MiB, 3 passes, 4 lanes). */
#define ABRI_PASSWORD_DEFAULT 0
/** Password parameters: light (8 MiB, 1 pass, 1 lane). Below the RFC 9106 minimum: store create and load refuse it. Kept so the value stays reserved. */
#define ABRI_PASSWORD_LIGHT 1

/**
 * Open flag: accept a first-contact wrap, one woven without a relationship secret. Anyone who
 * holds the receiver's public bundle can produce such a wrap, so it is refused unless this flag
 * is set.
 */
#define ABRI_OPEN_ALLOW_FIRST_CONTACT 1
/**
 * Open flag: report a replayed single-use record as ABRI_ERR_REPLAY instead of ABRI_ERR_CRYPTO.
 * The report is given only for a record that fully authenticates (key commitment, content
 * signature and every chunk), so an unauthenticated sender learns nothing about replay state.
 * It has an effect on the record opens only.
 */
#define ABRI_OPEN_REPORT_REPLAY 2

/**
 * Length of an encoded relationship secret: identifier (16), epoch (8), pair (64) and
 * relationship root (64).
 */
#define ABRI_SECRET_LEN 152

/** Length of the signer fingerprint that abri_open_signed reports. */
#define ABRI_SIGNER_FINGERPRINT_LEN 64

/** Length of the key check value of a relationship secret. */
#define ABRI_CHECK_VALUE_LEN 8

/**
 * Install flag: replace the secret installed under the same relationship identifier. It needs
 * the key check value of the installed secret; without it an installed relationship is never
 * replaced.
 */
#define ABRI_INSTALL_REPLACE 1

/** Size of the text fields of abri_opened: up to 255 bytes and the terminating NUL. */
#define ABRI_OPENED_TEXT_LEN 256

/* ---- Types -------------------------------------------------------------------------------- */

/** A byte buffer owned by the library. Release it only with abri_buffer_free. */
typedef struct {
    uint8_t *ptr; /**< Start of the bytes, or NULL when empty. */
    size_t len;   /**< Number of bytes. */
} abri_buffer;

/** A byte range owned by the caller, used for arrays of peer bundles. */
typedef struct {
    const uint8_t *ptr; /**< Start of the bytes. */
    size_t len;         /**< Number of bytes. */
} abri_slice;

/**
 * What authenticated an opened envelope (abri_open_ex, abri_open_signed_ex). A C receiver that
 * allows first contact must check first_contact before it treats the data as coming from a
 * provisioned sender, and should authorize on peer (the label the relationship was installed
 * for) or relationship, never on the plaintext alone. On failure the structure is zeroed.
 */
typedef struct {
    uint64_t epoch;          /**< Ratchet epoch of the relationship secret; 0 at first contact. */
    uint8_t first_contact;   /**< 1 when no relationship secret authenticated the wrap. */
    uint8_t has_relationship; /**< 1 when relationship and peer are set. */
    uint8_t has_signer;      /**< 1 when signer holds a verified content signer. */
    uint8_t anchored;        /**< 1 when the open was judged against a trust anchor. */
    int profile;             /**< ABRI_PROFILE_* the strands meet here, or ABRI_PROFILE_NONE. */
    int claimed_profile;     /**< ABRI_PROFILE_* of the header (the sender's plan); may exceed profile. */
    uint8_t relationship[16]; /**< Relationship identifier. */
    uint8_t signer[ABRI_SIGNER_FINGERPRINT_LEN]; /**< Fingerprint of the content signer. */
    uint8_t record_id[16];   /**< Record identifier. */
    char intent[ABRI_OPENED_TEXT_LEN]; /**< Intent name, NUL-terminated. */
    char peer[ABRI_OPENED_TEXT_LEN];   /**< Peer label, NUL-terminated; empty at first contact. */
} abri_opened;

/** Opaque identity: the secret keys of one party. */
typedef struct abri_identity abri_identity;
/** Opaque engine: policy and clock. */
typedef struct abri_engine abri_engine;
/** Opaque password store: Argon2id with an unsealed pepper in memory. */
typedef struct abri_password_store abri_password_store;
/** Opaque stream acceptor: remembers accepted handshakes and holds the replay store. */
typedef struct abri_acceptor abri_acceptor;
/** Opaque stream session. One thread at a time per session; sessions are independent. */
typedef struct abri_stream abri_stream;

/**
 * Replay store callbacks for abri_acceptor_new_with_store. check returns 0 when seq may be new
 * for the window (session is 16 bytes), without recording it. commit atomically records an
 * authenticated message of len plaintext bytes and returns 0; it returns non-zero for a replay
 * or a store failure, and two threads that commit the same seq at once must not both get 0.
 * Both may be called from several threads at once with the same user pointer, which must stay
 * valid until the acceptor and every session accepted through it are freed.
 */
typedef struct {
    int (*check)(void *user, uint64_t window_id, const uint8_t *session, uint64_t seq);
    int (*commit)(void *user, uint64_t window_id, const uint8_t *session, uint64_t seq,
                  uint64_t len);
    void *user;
} abri_replay_callbacks;

/* ---- Library information ------------------------------------------------------------------ */

/** Returns the library version as a static NUL-terminated string (never NULL, never freed). */
const char *abri_version(void);

/* Version of the C ABI (1). When hash_out is not NULL and hash_len >= 64, writes the 64-byte
 * digest of the whole C ABI surface: the layout of every struct, every ABRI_ constant, both
 * callback types and every exported signature (digest2("ABRI-FFI-ABI-v2", [surface]); printed by
 * scripts/abi_hash.py --print). ABRI_ABI_HASH is that digest in hex for the surface this header
 * declares; a caller should compare it with the bytes written here and refuse a library built
 * from another surface. scripts/abi_hash.py --check-header checks this header against lib.rs.
 * When hash_out is not NULL and hash_len < 64, writes nothing and returns 0 (never a valid
 * version): treat 0 as "digest not written". With hash_out NULL only the version is returned. */
#define ABRI_ABI_VERSION 1
#define ABRI_ABI_HASH "7606dc3197bddcbc30639bce422f81d32bcf1e0b5deba2cf0ceba037e87060817b4035f9230671c61e2f4278e3d6b0530f2b0bee9a08739b79c0893a623ce72b"
uint32_t abri_abi_version(uint8_t *hash_out, size_t hash_len);

/**
 * Returns the message of the last failed call on the calling thread; an empty string after a
 * success. The pointer is valid until the next call into the library on the same thread. Never
 * NULL, never freed.
 */
const char *abri_last_error_message(void);

/* ---- Identities --------------------------------------------------------------------------- */

/**
 * Generates an identity for a profile (ABRI_PROFILE_*) with the identifier id (1 to 255 bytes).
 * On success *out is a new handle to release with abri_identity_free.
 */
int abri_identity_generate(int profile, const uint8_t *id, size_t id_len, abri_identity **out);

/**
 * Restores an identity from the bytes of abri_identity_to_bytes. On success *out is a new handle
 * to release with abri_identity_free.
 */
int abri_identity_from_bytes(const uint8_t *data, size_t len, abri_identity **out);

/**
 * Exports the SECRET bytes of an identity (all private keys and any installed secret). Store
 * them encrypted. The buffer is released with abri_buffer_free.
 */
int abri_identity_to_bytes(const abri_identity *identity, abri_buffer *out);

/**
 * Exports the identity protected by a pass phrase (1 or more bytes): Argon2id (RFC 9106 second
 * option, 64 MiB, 3 passes, 4 lanes) derives the key and the cascade AEAD encrypts the secret
 * bytes. This is the file content of the Rust and command line tools, so the same file loads
 * everywhere. Store it with owner-only permissions and write it atomically (temporary file,
 * fsync, rename). An empty pass phrase is refused with ABRI_ERR_ARGUMENT.
 */
int abri_identity_to_protected_bytes(const abri_identity *identity, const uint8_t *passphrase,
                                     size_t passphrase_len, abri_buffer *out);

/**
 * Restores an identity from the output of abri_identity_to_protected_bytes. A wrong pass phrase
 * or a damaged file returns ABRI_ERR_CRYPTO; Argon2id parameters outside the accepted range
 * return ABRI_ERR_ARGUMENT before any hashing.
 */
int abri_identity_from_protected_bytes(const uint8_t *data, size_t len, const uint8_t *passphrase,
                                       size_t passphrase_len, abri_identity **out);

/**
 * Exports the public bundle of an identity, valid for 365 days from the engine's time and
 * self-signed on the ML-DSA engine that the engine's policy permits. It is safe to publish. The
 * buffer is released with abri_buffer_free.
 */
int abri_identity_public(const abri_engine *engine, const abri_identity *identity,
                         abri_buffer *out);

/**
 * Installs a relationship secret (ABRI_SECRET_LEN bytes from abri_secret_generate, delivered by a
 * separate channel or dual control, never by public-key transport) for the identity's primary
 * mailbox, bound to the NUL-terminated peer label peer (1 to 255 bytes), so that the identity
 * can open data sealed with the secret strand. One identity can hold one secret per sender; the
 * receiver finds each through the locator of the wraps sealed under it, and abri_open_ex reports
 * its peer label. With flags 0 (old_check_value NULL, old_check_value_len 0) a secret whose
 * relationship identifier is already installed is refused with ABRI_ERR_POLICY, so nobody can
 * take over another sender's relationship. With flags ABRI_INSTALL_REPLACE the installed secret
 * is replaced, provided old_check_value holds its ABRI_CHECK_VALUE_LEN-byte key check value and
 * peer is the label it was installed for.
 */
int abri_identity_install_secret(abri_identity *identity, const char *peer, const uint8_t *secret,
                                 size_t secret_len, int flags, const uint8_t *old_check_value,
                                 size_t old_check_value_len);

/** Frees an identity and zeroizes its keys. NULL is allowed. */
void abri_identity_free(abri_identity *identity);

/* ---- Secret strand ------------------------------------------------------------------------ */

/**
 * Generates a relationship secret: ABRI_SECRET_LEN (152) bytes, the 16-byte relationship
 * identifier, the 8-byte big-endian epoch, the 64-byte pair, then the 64-byte relationship root.
 * The buffer is secret material and is released with abri_buffer_free.
 */
int abri_secret_generate(abri_buffer *out);

/**
 * Writes the ABRI_CHECK_VALUE_LEN-byte key check value of an encoded relationship secret to out
 * (out_len must be ABRI_CHECK_VALUE_LEN). Both custodians compare it before activation, and
 * abri_identity_install_secret with ABRI_INSTALL_REPLACE needs the installed secret's value.
 */
int abri_secret_check_value(const uint8_t *secret, size_t secret_len, uint8_t *out,
                            size_t out_len);

/**
 * Attaches a secret to a public bundle, for the sender. The result is a "peer" in the format
 * that abri_seal, abri_rewrap and abri_password_store_create accept in place of a plain public
 * bundle, and it is secret material. The bundle file format is shared with the command-line tool
 * (tag "ABRIATT2"). Default and Maximum intents need a peer with a secret.
 */
int abri_peer_attach_secret(const uint8_t *bundle, size_t bundle_len, const uint8_t *secret,
                            size_t secret_len, abri_buffer *out);

/* ---- Engine ------------------------------------------------------------------------------- */

/**
 * Creates an engine with the default policy and every built-in intent. The policy is locally
 * managed: valid for ten years and renewed by the engine itself whenever it is no longer fresh
 * and no advisory has been applied, so a long-running service never stops sealing or
 * re-wrapping because of the policy's age. (Advisories are not available through the C API.)
 */
int abri_engine_new(abri_engine **out);

/**
 * Like abri_engine_new, with a policy validity of validity_secs seconds per renewal (0 selects
 * the default of ten years; values below one day are raised to one day).
 */
int abri_engine_new_with_validity(uint64_t validity_secs, abri_engine **out);

/**
 * Like abri_engine_new_with_validity, with a durable record replay store in the file at path (a
 * NUL-terminated UTF-8 path, created when absent, with a path.lock sidecar beside it), keyed by
 * identity and refused when tampered with, owned by another identity or rolled back.
 * Records of single-use intents (payment-otp) open at most once across every engine, process and
 * restart that uses the same file. The record open functions refuse a single-use intent
 * (ABRI_ERR_POLICY) on an engine made by abri_engine_new or abri_engine_new_with_validity.
 * Keep the file on a local file system.
 */
int abri_engine_new_with_record_store(const abri_identity *identity, const char *path,
                                      uint64_t validity_secs, abri_engine **out);

/**
 * Renews the policy now (validity restarts at the current time). Engines made by
 * abri_engine_new and abri_engine_new_with_validity already renew themselves; call this from a
 * timer only to restart the period at a known time. Safe while other threads use the engine.
 */
int abri_engine_renew(const abri_engine *engine);

/** Writes the end of the policy validity period (Unix seconds) to *valid_until. */
int abri_engine_policy_valid_until(const abri_engine *engine, uint64_t *valid_until);

/**
 * Sets the largest envelope, in bytes, that the engine seals, opens or re-wraps (default 64
 * MiB, 67108864). Sealing returns ABRI_ERR_LENGTH for a payload whose envelope would be longer,
 * so everything that is sealed can be opened. Opening needs memory for about three copies of the
 * envelope. The same limit bounds the buffer in which abri_open_stream, and abri_open_fd on an
 * input that is not a regular file, hold the plaintext of a streamed envelope until it has been
 * verified. Safe while other threads use the engine; it applies to calls that start afterwards.
 * Prefer sealing large data in segments of at most 32 MiB.
 */
int abri_engine_set_max_envelope(const abri_engine *engine, size_t max_len);

/**
 * Sets how many relationships of one mailbox an open searches for the wrap's locator (default
 * 4096, the most an identity can hold). The search costs one key derivation per relationship
 * (about 1.7 microseconds each).
 */
int abri_engine_set_max_relationship_search(const abri_engine *engine, size_t max);

/** Frees an engine. NULL is allowed. */
void abri_engine_free(abri_engine *engine);

/* ---- Records ------------------------------------------------------------------------------ */

/**
 * Seals plaintext to peer_count peers under an intent, for example "compact", "default",
 * "maximum", "payment-otp". Each peers[i] is a public bundle or an attached bundle. aad (may be
 * NULL when aad_len is 0) is authenticated but not stored; give the same bytes to abri_open.
 * plaintext may be NULL when plaintext_len is 0. The envelope goes to *out.
 */
int abri_seal(const abri_engine *engine, const abri_slice *peers, size_t peer_count,
              const char *intent, const uint8_t *plaintext, size_t plaintext_len,
              const uint8_t *aad, size_t aad_len, abri_buffer *out);

/**
 * Opens an envelope with an identity. The receiver states what it expects: intents is a
 * NUL-terminated, comma-separated list of the intents it accepts (for example "payment-otp" or
 * "compact,default"); an envelope of any other intent is refused before any key operation.
 * flags is 0 or a combination of ABRI_OPEN_ALLOW_FIRST_CONTACT and ABRI_OPEN_REPORT_REPLAY.
 * Nothing is written to *out unless the whole envelope authenticates. Every opening failure
 * returns ABRI_ERR_CRYPTO with the same message, so that the reason is not revealed to a
 * sender; the one exception is an authenticated replay of a single-use record when flags has
 * ABRI_OPEN_REPORT_REPLAY, which returns ABRI_ERR_REPLAY. The plaintext buffer is secret material:
 * release it with abri_buffer_free.
 */
int abri_open(const abri_engine *engine, const abri_identity *identity, const uint8_t *envelope,
              size_t envelope_len, const uint8_t *aad, size_t aad_len, const char *intents,
              int flags, abri_buffer *out);

/**
 * Opens as abri_open does and fills *opened with what authenticated the envelope. abri_open
 * reports nothing of the kind, so a receiver that sets ABRI_OPEN_ALLOW_FIRST_CONTACT or accepts
 * several intents must use this function (or abri_open_signed_ex) to tell first-contact data
 * from provisioned traffic and one sender's relationship from another's.
 */
int abri_open_ex(const abri_engine *engine, const abri_identity *identity,
                 const uint8_t *envelope, size_t envelope_len, const uint8_t *aad, size_t aad_len,
                 const char *intents, int flags, abri_buffer *out, abri_opened *opened);

/* ---- Streams of any size ------------------------------------------------------------------ */

/**
 * The streaming calls seal and open data of any size in memory that does not depend on its size
 * (one 64 KiB chunk plus the envelope head), through callbacks or, on POSIX, file descriptors.
 * They use the streamed envelope (first byte 3), which abri_open, abri_open_ex and abri_rewrap
 * do not read; the streaming opens read both the streamed and the byte layout (first byte 2).
 * The limit of the plaintext is set with abri_engine_set_max_stream (default 1 TiB).
 *
 * No streaming open hands plaintext to the caller before the whole envelope has been verified:
 * the head signature (for a signed stream, before the first chunk is decrypted), every chunk,
 * the trailer tag of your wrap, the content signature and the end of the input. Nothing reaches
 * the writer callback, the output descriptor or the output path on any error:
 *
 *   abri_open_stream          holds the plaintext in a buffer of at most the engine's envelope
 *                             limit (abri_engine_set_max_envelope) and calls write only after
 *                             verification; a longer stream returns ABRI_ERR_BUFFER.
 *   abri_open_stream_to_path  stages the plaintext in a file without a name in the directory of
 *                             the path and renames it onto the path only after verification;
 *                             any size, nothing left behind on failure.
 *   abri_open_fd              reads an input that is a regular file twice from its current
 *                             offset (verify everything, then decrypt again and write only frames
 *                             identical to those verified); any other input is buffered as for
 *                             abri_open_stream and refused with ABRI_ERR_BUFFER beyond the limit.
 *
 * After verification an output error (a failing write callback or descriptor) can leave verified
 * but incomplete plaintext; abri_open_fd then truncates a regular output file back to its offset
 * at the call. On error from a sealing call the output is incomplete and must be discarded.
 */

/**
 * Reader callback: write up to cap bytes to buf and return how many (at least 1 unless the input
 * has ended), 0 at the end of the input, or a negative value on failure (the call then returns
 * ABRI_ERR_IO). Called from the calling thread only.
 */
typedef int64_t (*abri_read_fn)(void *user, uint8_t *buf, size_t cap);

/** Writer callback: consume len bytes at buf and return 0, or non-zero on failure (ABRI_ERR_IO). */
typedef int (*abri_write_fn)(void *user, const uint8_t *buf, size_t len);

/**
 * Sets the largest plaintext, in bytes, of a streaming seal or open (default 1 TiB). Longer data
 * returns ABRI_ERR_LENGTH. Must be greater than 0. Safe while other threads use the engine.
 */
int abri_engine_set_max_stream(const abri_engine *engine, uint64_t max_len);

/**
 * Seals everything that read delivers to peer_count peers under an intent and hands the streamed
 * envelope to write. aad (may be NULL when aad_len is 0) is authenticated but not stored. On
 * success *plaintext_len and *written (each may be NULL) receive the plaintext length and the
 * number of envelope bytes handed to write.
 */
int abri_seal_stream(const abri_engine *engine, const abri_slice *peers, size_t peer_count,
                     const char *intent, const uint8_t *aad, size_t aad_len, abri_read_fn read,
                     void *read_user, abri_write_fn write, void *write_user,
                     uint64_t *plaintext_len, uint64_t *written);

/**
 * Opens the envelope that read delivers with an identity, as abri_open_ex does (intents is a
 * comma-separated list, flags as for abri_open), and hands the plaintext to write only after the
 * whole envelope has been verified (see above): the plaintext is held in a buffer of at most the
 * engine's envelope limit, and a longer stream returns ABRI_ERR_BUFFER with nothing written.
 * *opened (zeroed on failure) reports what authenticated the data; *plaintext_len (may be NULL)
 * receives the plaintext length.
 */
int abri_open_stream(const abri_engine *engine, const abri_identity *identity,
                     const uint8_t *aad, size_t aad_len, const char *intents, int flags,
                     abri_read_fn read, void *read_user, abri_write_fn write, void *write_user,
                     abri_opened *opened, uint64_t *plaintext_len);

/**
 * Opens the envelope that read delivers into the file at path (UTF-8, NUL-terminated). The
 * plaintext is staged in a file without a name (Linux O_TMPFILE, elsewhere a 0600 file unlinked
 * at once) in the directory of path, and appears under path, replacing an existing file
 * atomically, only after the whole envelope has been verified; on failure path is untouched and
 * nothing is left behind, also when the process is killed. Any size up to the stream limit.
 */
int abri_open_stream_to_path(const abri_engine *engine, const abri_identity *identity,
                             const uint8_t *aad, size_t aad_len, const char *intents, int flags,
                             abri_read_fn read, void *read_user, const char *path,
                             abri_opened *opened, uint64_t *plaintext_len);

#if !defined(_WIN32)
/**
 * POSIX only: like abri_seal_stream, reading from the descriptor in_fd and writing to out_fd. The
 * descriptors stay open and owned by the caller; the call buffers 1 MiB and flushes before it
 * returns.
 */
int abri_seal_fd(const abri_engine *engine, const abri_slice *peers, size_t peer_count,
                 const char *intent, const uint8_t *aad, size_t aad_len, int in_fd, int out_fd,
                 uint64_t *plaintext_len, uint64_t *written);

/**
 * POSIX only: like abri_open_stream, reading from in_fd and writing the plaintext to out_fd, and
 * nothing to out_fd before the whole envelope has been verified. An in_fd that is a regular file
 * is read twice from its current offset (verify, then decrypt again and write only the frames
 * verified), so any size opens; any other in_fd (a pipe, a socket) is buffered within the
 * engine's envelope limit and refused with ABRI_ERR_BUFFER beyond it. When out_fd is a regular
 * file and the call fails after writing began (an output error), it is truncated back to its
 * length at the call (never below it, so an O_APPEND file keeps its earlier content) and its
 * offset is restored; if that rollback fails the call returns ABRI_ERR_ROLLBACK and the file
 * must be discarded. Bytes overwritten in place (out_fd positioned before the end of the file)
 * cannot be restored, and on a file shared with other writers the rollback also removes bytes
 * they appended during the call. A pipe or socket receiver must discard output on any error
 * status.
 */
int abri_open_fd(const abri_engine *engine, const abri_identity *identity, const uint8_t *aad,
                 size_t aad_len, const char *intents, int flags, int in_fd, int out_fd,
                 abri_opened *opened, uint64_t *plaintext_len);
#endif

/**
 * Re-wraps the data key of an envelope for the next hop (the payment switch pattern). The
 * identity is the one that the envelope was sealed to; the envelope must match intents and flags
 * as in abri_open; peers are the next hop's bundles, each wrapped under its own relationship
 * secret and epoch. The payload is never decrypted and Compromised strands are never opened. The
 * new envelope goes to *out.
 */
int abri_rewrap(const abri_engine *engine, const abri_identity *identity, const uint8_t *envelope,
                size_t envelope_len, const char *intents, int flags, const abri_slice *peers,
                size_t peer_count, abri_buffer *out);

/* ---- Stream sessions ---------------------------------------------------------------------- */

/*
 * A stream session carries many messages of one window with symmetric work only (81 bytes of
 * overhead per message). One side initiates (abri_stream_initiate) and sends the handshake; the
 * other accepts it once (abri_stream_accept). Both sides then seal and open messages. Replay
 * protection uses a sliding window of 128 sequence numbers per direction.
 */

/** Creates an acceptor with an in-memory replay store. Release with abri_acceptor_free. */
int abri_acceptor_new(abri_acceptor **out);

/**
 * Creates an acceptor whose sessions record sequence numbers through callbacks, so that several
 * processes share one replay store. Both callbacks are required.
 */
int abri_acceptor_new_with_store(const abri_replay_callbacks *callbacks, abri_acceptor **out);

/** Frees an acceptor. NULL is allowed. */
void abri_acceptor_free(abri_acceptor *acceptor);

/**
 * Starts a window with the default limits: seals a handshake to peer (a public or attached
 * bundle) under intent and returns the initiator session in *out_stream and the handshake
 * envelope in *out_handshake. window_id identifies the window and is carried in every message.
 */
int abri_stream_initiate(const abri_engine *engine, const uint8_t *peer, size_t peer_len,
                         const char *intent, uint64_t window_id, abri_stream **out_stream,
                         abri_buffer *out_handshake);

/**
 * Accepts a handshake once. intents and flags are as in abri_open. A replayed, stale or
 * unopenable handshake returns ABRI_ERR_CRYPTO with the same message as every opening failure.
 */
int abri_stream_accept(const abri_engine *engine, const abri_acceptor *acceptor,
                       const abri_identity *identity, const uint8_t *handshake,
                       size_t handshake_len, const char *intents, int flags,
                       abri_stream **out_stream);

/**
 * Seals one message (a request or response body) with optional associated data. body may be
 * NULL when body_len is 0. Fails with ABRI_ERR_POLICY or ABRI_ERR_CRYPTO when the window has
 * expired or reached its limits; start a new window then.
 */
int abri_stream_seal(abri_stream *stream, const uint8_t *body, size_t body_len, const uint8_t *aad,
                     size_t aad_len, abri_buffer *out);

/** Opens one message of the peer. Replayed, stale or forged: ABRI_ERR_CRYPTO. */
int abri_stream_open(abri_stream *stream, const uint8_t *message, size_t message_len,
                     const uint8_t *aad, size_t aad_len, abri_buffer *out);

/** Frees a session and zeroizes its keys. NULL is allowed. */
void abri_stream_free(abri_stream *stream);

/* ---- Signatures and endorsements ---------------------------------------------------------- */

/*
 * A content signature proves to every recipient who wrote the content. It is made either by an
 * identity's operational composite (ML-DSA with ECDSA P-384) or by an authority-composite key
 * (ML-DSA, SLH-DSA and ECDSA P-384). Once the engine's policy is in worst-case authenticity mode
 * (a production lattice or elliptic-curve algorithm is Compromised by a signed advisory),
 * operational signatures are neither made nor accepted (ABRI_ERR_POLICY when signing or verifying
 * an endorsement, ABRI_ERR_CRYPTO when opening) and authority signatures carry on.
 *
 * An authority key is a buffer that starts with the tag "ABRIAUK1" and is secret material; its
 * public key starts with the tag "ABRIAUP1". A signer argument (signers[i] of abri_open_signed,
 * signer of abri_verify_endorsed) is either a public or attached peer bundle or such an
 * authority public key.
 */

/**
 * Seals as abri_seal does and adds the operational content signature of the identity sender.
 * The record header names the signer and flags the signature, so it can be neither stripped nor
 * replaced.
 */
int abri_seal_signed(const abri_engine *engine, const abri_identity *sender,
                     const abri_slice *peers, size_t peer_count, const char *intent,
                     const uint8_t *plaintext, size_t plaintext_len, const uint8_t *aad,
                     size_t aad_len, abri_buffer *out);

/**
 * Seals as abri_seal does and adds an authority-composite content signature made with key (an
 * "ABRIAUK1" buffer from abri_authority_generate). Accepted in every authenticity mode.
 */
int abri_seal_authority_signed(const abri_engine *engine, const uint8_t *key, size_t key_len,
                               const abri_slice *peers, size_t peer_count, const char *intent,
                               const uint8_t *plaintext, size_t plaintext_len,
                               const uint8_t *aad, size_t aad_len, abri_buffer *out);

/**
 * Opens as abri_open does and requires a content signature by one of signer_count signers (peer
 * bundles or "ABRIAUP1" authority public keys; signer_count at least 1). On success the
 * plaintext goes to *out and the ABRI_SIGNER_FINGERPRINT_LEN-byte fingerprint of the signer that
 * verified (the bundle fingerprint, or the authority key fingerprint) to *out_signer. An
 * unsigned envelope, another signer, a bad signature or an operational signer in worst-case mode
 * is refused with ABRI_ERR_CRYPTO, like every other opening failure.
 */
int abri_open_signed(const abri_engine *engine, const abri_identity *identity,
                     const uint8_t *envelope, size_t envelope_len, const uint8_t *aad,
                     size_t aad_len, const char *intents, int flags, const abri_slice *signers,
                     size_t signer_count, abri_buffer *out, abri_buffer *out_signer);

/**
 * Opens as abri_open_signed does and fills *opened as abri_open_ex does; the signer fingerprint
 * is opened->signer (opened->has_signer is 1 on success).
 */
int abri_open_signed_ex(const abri_engine *engine, const abri_identity *identity,
                        const uint8_t *envelope, size_t envelope_len, const uint8_t *aad,
                        size_t aad_len, const char *intents, int flags,
                        const abri_slice *signers, size_t signer_count, abri_buffer *out,
                        abri_opened *opened);

/**
 * Generates an authority-composite key for ABRI_PROFILE_* (ML-DSA-87 with SLH-DSA-SHA2-256s for
 * Maximum, ML-DSA-65 with SLH-DSA-SHA2-128s otherwise, both with ECDSA P-384). *out receives
 * the "ABRIAUK1" key pair: secret material, released with abri_buffer_free.
 */
int abri_authority_generate(int profile, abri_buffer *out);

/** Writes the "ABRIAUP1" public key of an authority key to *out. */
int abri_authority_public(const uint8_t *key, size_t key_len, abri_buffer *out);

/**
 * Wraps an envelope in an endorsement signed by the identity's operational composite, on the
 * ML-DSA engine that the engine's policy permits.
 */
int abri_endorse(const abri_engine *engine, const abri_identity *identity,
                 const uint8_t *envelope, size_t envelope_len, abri_buffer *out);

/** Wraps an envelope in an endorsement signed by an authority key, as abri_endorse. */
int abri_endorse_authority(const abri_engine *engine, const uint8_t *key, size_t key_len,
                           const uint8_t *envelope, size_t envelope_len, abri_buffer *out);

/**
 * Verifies an endorsement under the engine's policy against signer (a peer bundle for an
 * identity's endorsement, an "ABRIAUP1" public key for an authority endorsement) and writes the
 * inner envelope to *out. ABRI_ERR_CRYPTO for a bad signature or another signer, ABRI_ERR_POLICY
 * for an operational endorsement in worst-case mode.
 */
int abri_verify_endorsed(const abri_engine *engine, const uint8_t *signer, size_t signer_len,
                         const uint8_t *endorsed, size_t endorsed_len, abri_buffer *out);

/* ---- Passwords ---------------------------------------------------------------------------- */

/**
 * Creates a password store. protector is an attached bundle (see abri_peer_attach_secret) of an
 * identity generated for ABRI_PROFILE_MAXIMUM. *sealed_pepper receives the sealed pepper: persist
 * it; it is useless without the protecting identity. params is ABRI_PASSWORD_*.
 */
int abri_password_store_create(const abri_engine *engine, const uint8_t *protector,
                               size_t protector_len, int params, abri_password_store **out_store,
                               abri_buffer *sealed_pepper);

/**
 * Loads a password store from a sealed pepper. The identity must have the secret installed
 * (abri_identity_install_secret); a pepper sealed under another intent or without the
 * relationship secret (first contact) is refused.
 */
int abri_password_store_load(const abri_engine *engine, const abri_identity *identity,
                             const uint8_t *sealed_pepper, size_t sealed_len, int params,
                             abri_password_store **out_store);

/** Frees a password store and zeroizes its pepper. NULL is allowed. */
void abri_password_store_free(abri_password_store *store);

/**
 * Hashes a password with a fresh salt. The result is the encoded hash as ASCII text without a
 * terminating NUL, in *out. Passwords are hashed, never encrypted. The password pointer must not
 * be NULL, even for an empty password (length 0): pass any valid pointer, otherwise the call
 * returns ABRI_ERR_NULL. The same holds for abri_password_verify.
 */
int abri_password_hash(const abri_password_store *store, const uint8_t *password,
                       size_t password_len, abri_buffer *out);

/**
 * Checks a password against an encoded hash. A wrong password is not an error: the call returns
 * ABRI_OK and sets *matches to 0. needs_rehash may be NULL; when set, *needs_rehash is 1 if the
 * hash uses an old pepper, other parameters than the store, or parameters below 64 MiB, 3 passes
 * and 4 lanes (so every ABRI_PASSWORD_LIGHT hash is flagged). Parameters other than the store's
 * own are refused above 1 GiB, 10 passes or 16 lanes.
 */
int abri_password_verify(const abri_password_store *store, const uint8_t *password,
                         size_t password_len, const uint8_t *hash, size_t hash_len, int *matches,
                         int *needs_rehash);

/* ---- Buffers ------------------------------------------------------------------------------ */

/**
 * Zeroizes and releases a buffer that the library filled, and resets it to {NULL, 0}. NULL and
 * empty buffers are allowed; calling it twice on the same buffer is safe.
 */
void abri_buffer_free(abri_buffer *buffer);

#ifdef __cplusplus
}
#endif

#endif /* ABRI_H */
