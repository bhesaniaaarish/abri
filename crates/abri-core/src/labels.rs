// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Domain-separation labels: the single registry of the whole workspace.
//!
//! Every label is an ASCII string that starts with [`PREFIX`] and ends with a version such as
//! `-v3`. A label names exactly one purpose and is never reused for a second one. Every label
//! that any crate of the workspace uses is defined in this module and listed in [`ALL`]; the
//! other crates refer to these constants and never spell a label out themselves, and a
//! continuous-integration check (`scripts/check_labels.py`) rejects any `ABRI-` string literal
//! outside this file and outside test code. The tests check that every registered label is well
//! formed and unique.
//!
//! Several labels serve one object in two roles, as the digest label of a structure and as the
//! context string of the signatures over that structure. Both roles concern the same statement,
//! so they share the label; no label serves two different statements.
//!
//! [`crate::dual::dkdf_pair`] derives the two halves of a key pair under `<label>-K` and
//! `<label>-H`. Those derived labels end in a suffix instead of a version, so they
//! can never equal a registered label.
//!
//! Labels enter KMAC256 as its customization string, so every label, including a derived pair
//! label, must be at most [`MAX_LEN`] bytes long. Strings that begin with `ABRI-TEST-` are
//! reserved for test code and are never registered.

/// Prefix shared by every label.
pub const PREFIX: &str = "ABRI-";

/// Prefix reserved for labels that exist only in test code.
pub const TEST_PREFIX: &str = "ABRI-TEST-";

/// Suffix appended to a label to derive the KMAC half of a key pair.
pub const PAIR_K_SUFFIX: &str = "-K";

/// Suffix appended to a label to derive the HMAC half of a key pair.
pub const PAIR_H_SUFFIX: &str = "-H";

/// Longest label, in bytes, accepted as a KMAC256 customization string.
///
/// The bound applies to derived pair labels as well. It keeps every customization string below
/// 125 bytes, the shortest length at which the `tiny-keccak` 2.0.2 cSHAKE prefix padding departs
/// from NIST SP 800-185, so that `tiny-keccak` remains a valid cross-check in the tests for every
/// label (see [`crate::dual`]).
pub const MAX_LEN: usize = 96;

// tiny-keccak 2.0.2, a test cross-check, computes non-standard KMAC256 values for customization
// strings of 125 + 136n bytes; this bound must stay below the first of them.
const _: () = assert!(MAX_LEN < 125, "labels::MAX_LEN must stay below 125 bytes");

// ---------------------------------------------------------------------------------------------
// Key establishment and key derivation (abri-core)
// ---------------------------------------------------------------------------------------------

/// Prefix of the weave transcript `T`. Version 4: `header_core` enters `T` length-prefixed.
pub const KEM: &str = "ABRI-KEM-v4";

/// Label of an encapsulation key digest, `ekd_i = digest2(EK, [ek_i])`.
pub const EK: &str = "ABRI-EK-v3";

/// Label of the KMAC half of the weave key pair.
pub const WEAVE_K: &str = "ABRI-WEAVE-K-v3";

/// Label of the HMAC half of the weave key pair.
pub const WEAVE_H: &str = "ABRI-WEAVE-H-v3";

/// Label of the data key commitment, `dcommit(data_key, COMMIT)`.
///
/// This label is reserved for commitments. The first half of `dcommit(key, COMMIT)` is the
/// KMAC part of `dkdf(key, b"", "ABRI-COMMIT-v3-K")` and the second half is the HMAC part of
/// `dkdf(key, b"", "ABRI-COMMIT-v3-H")`, so a derivation under this label, directly or through
/// `dkdf_pair`, would publish one of the two parts of a derived key. It must therefore never
/// serve as a derivation label.
pub const COMMIT: &str = "ABRI-COMMIT-v3";

/// Label of a ratchet step of the relationship secret pair.
pub const RATCHET: &str = "ABRI-RATCHET-v3";

/// Label of a stream window key pair.
pub const WINDOW: &str = "ABRI-WINDOW-v3";

/// Label of a per-message key derived from a stream window key pair.
pub const MSG: &str = "ABRI-MSG-v3";

/// Label of a storage secret pair for one store and retention class.
pub const STORAGE: &str = "ABRI-STORAGE-v3";

/// Label of the AES-256-GCM key of the data layer, derived from the data key pair.
pub const DATA_AES: &str = "ABRI-DATA-AES-v3";

/// Label of the ChaCha20-Poly1305 key of the data layer, derived from the data key pair.
pub const DATA_CHACHA: &str = "ABRI-DATA-CHACHA-v3";

/// Label of the AES-256-GCM key that wraps the data key pair, derived from the weave key pair.
pub const WRAP_AES: &str = "ABRI-WRAP-AES-v3";

/// Label of the ChaCha20-Poly1305 key that wraps the data key pair, derived from the weave key
/// pair.
pub const WRAP_CHACHA: &str = "ABRI-WRAP-CHACHA-v3";

/// Label of the pairwise AEAD authenticity key under the secret strand, used when operational
/// signatures fall back after a lattice or elliptic-curve compromise.
pub const PAIRWISE_AUTH: &str = "ABRI-PAIRWISE-AUTH-v3";

// ---------------------------------------------------------------------------------------------
// Envelopes and stream sessions (abri-envelope)
// ---------------------------------------------------------------------------------------------

/// Record header digest `header_core = digest2(ENV_HEADER, [header])`, bound into every wrap
/// and into the content signature.
pub const ENV_HEADER: &str = "ABRI-ENV-HEADER-v3";

/// Weave header core of one wrap, `digest2(ENV_WRAP_CORE, [header_core, wrap_prefix])`, which
/// enters the weave transcript `T`.
pub const ENV_WRAP_CORE: &str = "ABRI-ENV-WRAP-CORE-v3";

/// Digest of the sealed body (all chunks), `digest2(ENV_BODY, [body])`.
pub const ENV_BODY: &str = "ABRI-ENV-BODY-v3";

/// Digest of the recipient identifiers in record order, `digest2(ENV_RECIPIENTS, [id_1, ...])`.
pub const ENV_RECIPIENTS: &str = "ABRI-ENV-RECIPIENTS-v3";

/// Digest of the strand ciphertexts of one wrap, `digest2(ENV_WRAP_CT, [ct_1, ..., ct_n])`.
pub const ENV_WRAP_CT: &str = "ABRI-ENV-WRAP-CT-v3";

/// Associated data of one wrap, `digest2(ENV_WRAP_AD, [header_core, body_digest,
/// recipients_digest, ct_digest, wrap_prefix, be32(wrap_count), recipient_keys])`.
pub const ENV_WRAP_AD: &str = "ABRI-ENV-WRAP-AD-v3";

/// Digest of the C ABI surface of `abri-ffi`, reported by `abri_abi_version`:
/// `digest2(FFI_ABI, [surface])` over the normalized `#[repr(C)]` structs, `ABRI_*` constants,
/// `abri_*` callback types and exported function signatures, one per line, grouped in that order.
pub const FFI_ABI: &str = "ABRI-FFI-ABI-v2";

/// Digest that binds a wrap's recipient identifier to the encapsulation keys it is woven to,
/// `recipient_keys = digest2(ENV_RECIPIENT_KEYS, [recipient_id, ek_1, ..., ek_n])` over the
/// public-key strands of the wrap in its order; it enters the wrap's associated data.
pub const ENV_RECIPIENT_KEYS: &str = "ABRI-ENV-RECIPIENT-KEYS-v1";

/// Digest that the optional content signature covers, `digest2(ENV_CONTENT_SIG, [header_core,
/// body_digest])`, and the context string of that signature.
pub const ENV_CONTENT_SIG: &str = "ABRI-ENV-CONTENT-SIG-v3";

/// Digest of the sealed body of a streamed record, computed incrementally over the chunk
/// frames with the total length appended: see `abri_core::StreamDigest2`.
pub const ENV_STREAM_BODY: &str = "ABRI-ENV-STREAM-BODY-v1";

/// Associated data of one wrap of a streamed record, `digest2(ENV_STREAM_WRAP_AD, [header_core,
/// recipients_digest, ct_digest, wrap_prefix, be32(wrap_count), recipient_keys])`. It does not cover the body, which is not known
/// when the wraps are written; the trailer tag of the wrap does.
pub const ENV_STREAM_WRAP_AD: &str = "ABRI-ENV-STREAM-WRAP-AD-v1";

/// Label of the trailer tag of a streamed record, derived under the weave key of each wrap:
/// `dkdf(weave_key, wrap_ad || body_digest, ENV_STREAM_END)`.
pub const ENV_STREAM_END: &str = "ABRI-ENV-STREAM-END-v1";

/// Digest that the head signature of a signed streamed record covers,
/// `digest2(ENV_STREAM_HEAD_SIG, [header_core, recipients_digest, wrap_count, wrap_1, ...,
/// wrap_k])`: the sender signs the header and every encoded wrap before the first chunk, so a
/// receiver verifies the sender before it decrypts anything.
pub const ENV_STREAM_HEAD_SIG: &str = "ABRI-ENV-STREAM-HEAD-SIG-v1";

/// Context under which the data layer keys are derived from the data key pair.
pub const ENV_DATA_CTX: &str = "ABRI-ENV-DATA-CTX-v3";

/// Associated data of every data chunk: header plus the caller's associated data.
pub const ENV_CHUNK_AAD: &str = "ABRI-ENV-CHUNK-AAD-v3";

/// Header of a stream message.
pub const STREAM_HEADER: &str = "ABRI-STREAM-HEADER-v3";

/// Associated data of a stream message body.
pub const STREAM_AAD: &str = "ABRI-STREAM-AAD-v3";

// ---------------------------------------------------------------------------------------------
// Signatures (abri-sig)
// ---------------------------------------------------------------------------------------------

/// Prefix of the authority composite signature message representative.
pub const AUTH: &str = "ABRI-AUTH-v1";

/// Label of the authority suite ML-DSA-65, ECDSA P-384 and SLH-DSA-SHA2-128s.
pub const AUTH_MLDSA65_P384_SHA2_128S: &str = "ABRI-AUTH-MLDSA65-ECDSA-P384-SLHDSA-SHA2-128S-v1";

/// Label of the authority suite ML-DSA-65, ECDSA P-384 and SLH-DSA-SHAKE-128s.
pub const AUTH_MLDSA65_P384_SHAKE_128S: &str = "ABRI-AUTH-MLDSA65-ECDSA-P384-SLHDSA-SHAKE-128S-v1";

/// Label of the authority suite ML-DSA-87, ECDSA P-384 and SLH-DSA-SHA2-256s.
pub const AUTH_MLDSA87_P384_SHA2_256S: &str = "ABRI-AUTH-MLDSA87-ECDSA-P384-SLHDSA-SHA2-256S-v1";

/// Label of the authority suite ML-DSA-87, ECDSA P-384 and SLH-DSA-SHAKE-256s.
pub const AUTH_MLDSA87_P384_SHAKE_256S: &str = "ABRI-AUTH-MLDSA87-ECDSA-P384-SLHDSA-SHAKE-256S-v1";

/// Label of a batch leaf: `leaf = digest2(BATCH_LEAF, [message])`.
pub const BATCH_LEAF: &str = "ABRI-BATCH-LEAF-v1";

/// Label of a batch node: `node = digest2(BATCH_NODE, [left, right])`.
pub const BATCH_NODE: &str = "ABRI-BATCH-NODE-v1";

/// Label that opens the signed batch root statement.
pub const BATCH_ROOT: &str = "ABRI-BATCH-ROOT-v1";

/// Label of a batch leaf in a tree on the 512-bit dual hash `SHA-512 || SHA3-512` (the target of
/// a hash-tree renewal): `leaf = D512(BATCH_LEAF_D512, [message])`.
pub const BATCH_LEAF_D512: &str = "ABRI-BATCH-LEAF-D512-v1";

/// Label of a batch node in a tree on the 512-bit dual hash: `node = D512(BATCH_NODE_D512,
/// [left, right])`.
pub const BATCH_NODE_D512: &str = "ABRI-BATCH-NODE-D512-v1";

/// Label that opens the signed root statement of a tree on the 512-bit dual hash.
pub const BATCH_ROOT_D512: &str = "ABRI-BATCH-ROOT-D512-v1";

// ---------------------------------------------------------------------------------------------
// Key event log (abri-kel)
// ---------------------------------------------------------------------------------------------

/// Label of the controller identifier, the dual digest of the inception event.
pub const KEL_CONTROLLER: &str = "ABRI-KEL-CONTROLLER-v1";

/// Label of the event digest, and the context string of authority signatures over events.
pub const KEL_EVENT: &str = "ABRI-KEL-EVENT-v1";

/// Context string of the proof-of-possession signature by the new authority key on an escape.
pub const KEL_POSSESSION: &str = "ABRI-KEL-POSSESSION-v1";

/// Label of the message that the one-time LMS lifeboat key signs in an escape.
pub const KEL_ESCAPE: &str = "ABRI-KEL-ESCAPE-v1";

/// Label of the checkpoint body digest.
pub const KEL_CHECKPOINT: &str = "ABRI-KEL-CHECKPOINT-v1";

/// Context string of witness cosignatures.
pub const KEL_COSIGN: &str = "ABRI-KEL-COSIGN-v1";

/// Label that opens the encoding `X` of a lifeboat (controller, chain, position, family list,
/// successor authority public key, LMS public key and salt), committed as
/// `SHA3-512(X) || SHA-512(X)`.
pub const KEL_LIFEBOAT: &str = "ABRI-KEL-LIFEBOAT-v1";

/// Label of the dual digest of a successor authority public key inside an escape statement.
pub const KEL_SUCCESSOR: &str = "ABRI-KEL-SUCCESSOR-v1";

// ---------------------------------------------------------------------------------------------
// Algorithm policy and advisories (abri-policy)
// ---------------------------------------------------------------------------------------------

/// Label of the policy state hash that an advisory commits to.
pub const POLICY: &str = "ABRI-POLICY-v1";

/// Label of the advisory body hash, which links the advisory chain.
pub const ADVISORY: &str = "ABRI-ADVISORY-v1";

/// Label of the message that advisory signers sign, derived from the advisory body hash, and
/// the context string of the signatures that identities make over it.
pub const ADVISORY_SIG: &str = "ABRI-ADVISORY-SIG-v1";

// ---------------------------------------------------------------------------------------------
// Canaries and sentinels (abri-canary)
// ---------------------------------------------------------------------------------------------

/// Domain separation tag of the keyless P-384 point (RFC 9380 suite `P384_XMD:SHA-384_SSWU_RO_`;
/// the tag carries its suite identifier, as RFC 9380 Section 3.1 recommends).
pub const CANARY_P384_DST: &str = "ABRI-CANARY-P384_XMD:SHA-384_SSWU_RO_-v1";

/// Domain separation tag of the keyless P-256 sentinel point (RFC 9380 suite
/// `P256_XMD:SHA-256_SSWU_RO_`).
pub const CANARY_P256_DST: &str = "ABRI-CANARY-P256_XMD:SHA-256_SSWU_RO_-v1";

/// Label of the keyless Ed25519 sentinel point derivation.
pub const CANARY_ED25519: &str = "ABRI-CANARY-ED25519-v1";

/// Label of the keyless SLH-DSA verifying key derivation.
pub const CANARY_SLH_DSA: &str = "ABRI-CANARY-SLHDSA-v1";

/// Label of the cross-family hash target derivation.
pub const CANARY_HASH: &str = "ABRI-CANARY-HASH-v1";

/// Label of the digest that a destroyed-randomness KEM canary keeps instead of its answer.
pub const CANARY_KEM_ANSWER: &str = "ABRI-CANARY-KEM-ANSWER-v1";

/// Label of a canary identifier.
pub const CANARY_ID: &str = "ABRI-CANARY-ID-v1";

/// Context string of an SLH-DSA claim signature.
pub const CANARY_CLAIM: &str = "ABRI-CANARY-CLAIM-v1";

/// Label of a honey marker digest.
pub const CANARY_HONEY: &str = "ABRI-CANARY-HONEY-v1";

/// Label of a ladder record identifier.
pub const CANARY_LADDER: &str = "ABRI-CANARY-LADDER-v1";

/// Label of the keyless ML-DSA verifying key of a validation-scope canary (`rho || t1` derived
/// from a public label).
pub const CANARY_MLDSA: &str = "ABRI-CANARY-MLDSA-v1";

/// Label of the commitment that a destroyed-randomness signature or cipher canary keeps in place
/// of what a break would reveal: `digest2(CANARY_DESTROYED, [alg code, public, aux, secret])`.
pub const CANARY_DESTROYED: &str = "ABRI-CANARY-DESTROYED-v1";

/// Label of the public plaintext and associated data of a destroyed-randomness cipher canary.
pub const CANARY_CIPHER: &str = "ABRI-CANARY-CIPHER-v1";

// ---------------------------------------------------------------------------------------------
// Lifecycle operations (abri-ops)
// ---------------------------------------------------------------------------------------------

/// Digest that identifies one exact envelope encoding.
pub const OPS_ENV_DIGEST: &str = "ABRI-OPS-ENV-DIGEST-v1";

/// Signature context and body label of a migration record.
pub const OPS_MIGRATION: &str = "ABRI-OPS-MIGRATION-v1";

/// Evidence leaf under hash scheme 1: the data object.
pub const OPS_EV_DATA: &str = "ABRI-OPS-EV-DATA-v1";

/// Hash of a previous archive timestamp, linked into a renewal.
pub const OPS_EV_LINK: &str = "ABRI-OPS-EV-LINK-v1";

/// Combination of a data leaf and a chain link in a hash-tree renewal under scheme 1.
pub const OPS_EV_RENEW: &str = "ABRI-OPS-EV-RENEW-v1";

/// Signature context prefix of an archive timestamp (the issue time follows it).
pub const OPS_EV_STAMP: &str = "ABRI-OPS-EV-STAMP-v1";

/// Signature context and body label of an erasure record.
pub const OPS_ERASURE: &str = "ABRI-OPS-ERASURE-v1";

/// Fingerprint of a public key set.
pub const OPS_KEYSET: &str = "ABRI-OPS-KEYSET-v1";

/// Digest of a whole census ledger.
pub const OPS_CENSUS: &str = "ABRI-OPS-CENSUS-v1";

/// Chain link of an archive timestamp, computed under the stamp's own hash scheme over the stamp
/// fields and its signed root statement, never over signature bytes.
pub const OPS_EV_LINK_STMT: &str = "ABRI-OPS-EV-LINK-v2";

// ---------------------------------------------------------------------------------------------
// Facade (abri)
// ---------------------------------------------------------------------------------------------

/// Signature context of the self-signature of a peer bundle.
pub const BUNDLE: &str = "ABRI-BUNDLE-v1";

/// Label of the bundle fingerprint.
pub const BUNDLE_FP: &str = "ABRI-BUNDLE-FP-v1";

/// Label of the key derivation of a protected identity file.
pub const IDENTITY_FILE: &str = "ABRI-IDENTITY-FILE-v1";

/// Label of the authenticated data of a facade envelope.
pub const FACADE_AAD: &str = "ABRI-FACADE-AAD-v1";

/// Signature context and digest label of an endorsement.
pub const ENDORSE: &str = "ABRI-ENDORSE-v1";

/// Label of the per-column blind index key.
pub const BLIND_KEY: &str = "ABRI-BLIND-KEY-v1";

/// Label of the blind index digest.
pub const BLIND_INDEX: &str = "ABRI-BLIND-INDEX-v1";

/// Label of the tag of a honey row.
pub const HONEY_TAG: &str = "ABRI-HONEY-TAG-v1";

/// Authenticated data of a sealed pepper.
pub const PEPPER_AAD: &str = "ABRI-PEPPER-v1";

/// Authenticated data of a stream window handshake.
pub const STREAM_HANDSHAKE: &str = "ABRI-STREAM-HANDSHAKE-v1";

/// Label of the signer key identifier carried in a signed record header:
/// `digest2(SIGNER_ID, [signature algorithm tag, verifying key])`.
pub const SIGNER_ID: &str = "ABRI-SIGNER-ID-v1";

/// Label of the owner fingerprint written into the record replay store header:
/// the first 32 bytes of `digest2(RECORD_STORE_OWNER, [signer key identifier])`. It binds a
/// store file to the identity that opens records against it.
pub const RECORD_STORE_OWNER: &str = "ABRI-RECORD-STORE-OWNER-v1";

/// Label of the key check value of a relationship secret: the first 8 bytes of
/// `dkdf(secret, b"", SECRET_KCV)`, compared by both custodians before activation. It is a
/// derivation label, never a commitment label.
pub const SECRET_KCV: &str = "ABRI-SECRET-KCV-v1";

/// Delegation scope of a migration-record signing key in a key event log (an active
/// `Delegate` delegation whose key is the authority verifying key).
pub const SCOPE_MIGRATION: &str = "ABRI-SCOPE-MIGRATION-v1";

/// Delegation scope of an erasure-record signing key in a key event log.
pub const SCOPE_ERASURE: &str = "ABRI-SCOPE-ERASURE-v1";

/// Delegation scope of an archive stamp key (evidence records) in a key event log.
pub const SCOPE_ARCHIVE: &str = "ABRI-SCOPE-ARCHIVE-v1";

/// Delegation scope of a re-wrap target in a key event log: the delegated key is the
/// fingerprint of the target's peer bundle.
pub const SCOPE_REWRAP: &str = "ABRI-SCOPE-REWRAP-v1";

/// Delegation scope of an authority-composite content signer or endorser in a key event log.
pub const SCOPE_SIGNER: &str = "ABRI-SCOPE-SIGNER-v1";

/// Label of the fingerprint of an authority-composite public key held by the facade.
pub const AUTHORITY_FP: &str = "ABRI-AUTHORITY-FP-v1";

/// Label of the key derivation of a protected authority key file.
pub const AUTHORITY_FILE: &str = "ABRI-AUTHORITY-FILE-v1";

/// Label of the unlinkable wrap locator: `dkdf(R, bytes(recipient_id) || nonce, ENV_WRAP_TAG)`
/// under the relationship root `R` gives the 12-byte tag (bytes 0 to 11) and the 8-byte mask of
/// the sealed epoch (bytes 16 to 23) of one wrap.
pub const ENV_WRAP_TAG: &str = "ABRI-ENV-WRAP-TAG-v1";

/// Label of the locator hint key pair `dkdf_pair(R, bytes(recipient_id), ENV_WRAP_HINT)`: the
/// AES-256 key (`k`) and the SHA-256 prefix key (`h`) of the 4-byte keyed hint that lets a
/// receiver discard a foreign locator for one block cipher call and one hash compression per
/// relationship, before any `dkdf`.
pub const ENV_WRAP_HINT: &str = "ABRI-ENV-WRAP-HINT-v1";

/// Label of the relationship root `R = dkdf_pair(s_0, relationship, REL_ROOT)`, derived once from
/// the relationship secret when it is created and kept unchanged by the ratchet; it keys the wrap
/// locator and the storage secret.
pub const REL_ROOT: &str = "ABRI-REL-ROOT-v1";

/// Label of the epoch-independent storage secret `dkdf_pair(R, "", STORAGE_SECRET)`, from which
/// blind index keys derive, so that advancing the relationship epoch never changes an index.
pub const STORAGE_SECRET: &str = "ABRI-STORAGE-SECRET-v1";

/// Label of the record pad `pi = dkdf_pair(pad_key, record_id || be64(pad_epoch), PAD)`. A
/// secret-bearing wrap carries `mu = D XOR pi` in place of the data key pair `D`, so the wrap
/// ciphertext alone never reveals `D` to anyone who lacks the pad key.
pub const PAD: &str = "ABRI-PAD-v1";

/// Label of the pad key derived from the relationship secret at one epoch,
/// `dkdf_pair(s_e, "", PAD_KEY)`. It is independent of the weave, the locator and the storage
/// secret, and ratchets with the relationship secret.
pub const PAD_KEY: &str = "ABRI-PAD-KEY-v1";

/// Label of the pad key derived from an independently provisioned pad secret at one pad epoch,
/// `dkdf_pair(p_e, "", PAD_SECRET)`.
pub const PAD_SECRET: &str = "ABRI-PAD-SECRET-v1";

/// Digest of the plaintext that the content signature covers and that the encrypted body
/// carries, `digest2(ENV_PLAINTEXT, [plaintext])`.
pub const ENV_PLAINTEXT: &str = "ABRI-ENV-PLAINTEXT-v1";

/// Label of the third cascade layer key (Ascon-AEAD128) of a record body.
pub const DATA_ASCON: &str = "ABRI-DATA-ASCON-v1";

/// Label of the third cascade layer key (Ascon-AEAD128) of a key wrap.
pub const WRAP_ASCON: &str = "ABRI-WRAP-ASCON-v1";

/// Label of the tag over a version 2 record replay store file (header, generation and entries).
pub const RECORD_STORE: &str = "ABRI-RECORD-STORE-v2";

/// Label of the derivation of a record replay store key from an identity's signing secret.
pub const RECORD_STORE_KEY: &str = "ABRI-RECORD-STORE-KEY-v1";

/// Label of the chained tag over one record replay store journal entry.
pub const RECORD_JOURNAL: &str = "ABRI-RECORD-JOURNAL-v1";

/// Every registered label, grouped as above.
pub const ALL: &[&str] = &[
    // key establishment and key derivation
    KEM,
    EK,
    WEAVE_K,
    WEAVE_H,
    COMMIT,
    RATCHET,
    WINDOW,
    MSG,
    STORAGE,
    DATA_AES,
    DATA_CHACHA,
    WRAP_AES,
    WRAP_CHACHA,
    PAIRWISE_AUTH,
    // envelopes and stream sessions
    ENV_HEADER,
    ENV_WRAP_CORE,
    ENV_BODY,
    ENV_RECIPIENTS,
    ENV_WRAP_CT,
    ENV_WRAP_AD,
    ENV_RECIPIENT_KEYS,
    FFI_ABI,
    ENV_STREAM_BODY,
    ENV_STREAM_WRAP_AD,
    ENV_STREAM_END,
    ENV_STREAM_HEAD_SIG,
    ENV_CONTENT_SIG,
    ENV_DATA_CTX,
    ENV_CHUNK_AAD,
    STREAM_HEADER,
    STREAM_AAD,
    // signatures
    AUTH,
    AUTH_MLDSA65_P384_SHA2_128S,
    AUTH_MLDSA65_P384_SHAKE_128S,
    AUTH_MLDSA87_P384_SHA2_256S,
    AUTH_MLDSA87_P384_SHAKE_256S,
    BATCH_LEAF,
    BATCH_NODE,
    BATCH_ROOT,
    BATCH_LEAF_D512,
    BATCH_NODE_D512,
    BATCH_ROOT_D512,
    // key event log
    KEL_CONTROLLER,
    KEL_EVENT,
    KEL_POSSESSION,
    KEL_ESCAPE,
    KEL_CHECKPOINT,
    KEL_COSIGN,
    KEL_LIFEBOAT,
    KEL_SUCCESSOR,
    // policy and advisories
    POLICY,
    ADVISORY,
    ADVISORY_SIG,
    // canaries and sentinels
    CANARY_P384_DST,
    CANARY_P256_DST,
    CANARY_ED25519,
    CANARY_SLH_DSA,
    CANARY_HASH,
    CANARY_KEM_ANSWER,
    CANARY_ID,
    CANARY_CLAIM,
    CANARY_HONEY,
    CANARY_LADDER,
    CANARY_MLDSA,
    CANARY_DESTROYED,
    CANARY_CIPHER,
    // lifecycle operations
    OPS_ENV_DIGEST,
    OPS_MIGRATION,
    OPS_EV_DATA,
    OPS_EV_LINK,
    OPS_EV_RENEW,
    OPS_EV_STAMP,
    OPS_ERASURE,
    OPS_KEYSET,
    OPS_CENSUS,
    OPS_EV_LINK_STMT,
    // facade
    BUNDLE,
    BUNDLE_FP,
    IDENTITY_FILE,
    FACADE_AAD,
    ENDORSE,
    BLIND_KEY,
    BLIND_INDEX,
    HONEY_TAG,
    PEPPER_AAD,
    STREAM_HANDSHAKE,
    SIGNER_ID,
    SECRET_KCV,
    SCOPE_MIGRATION,
    SCOPE_ERASURE,
    SCOPE_ARCHIVE,
    SCOPE_REWRAP,
    SCOPE_SIGNER,
    AUTHORITY_FP,
    AUTHORITY_FILE,
    ENV_WRAP_TAG,
    ENV_WRAP_HINT,
    REL_ROOT,
    STORAGE_SECRET,
    PAD,
    PAD_KEY,
    PAD_SECRET,
    ENV_PLAINTEXT,
    DATA_ASCON,
    WRAP_ASCON,
    // record replay store
    RECORD_STORE,
    RECORD_STORE_KEY,
    RECORD_JOURNAL,
    RECORD_STORE_OWNER,
];

/// Labels used with [`crate::dual::dcommit`]. A commitment label never serves as a derivation
/// label: [`crate::dual::dkdf`] and [`crate::dual::dkdf_pair`] refuse it in every build.
pub const COMMITMENT_LABELS: &[&str] = &[COMMIT];

/// Returns true when `label` is a registered label followed by [`PAIR_K_SUFFIX`] or
/// [`PAIR_H_SUFFIX`]. With an empty input such a derivation label would reproduce a half of a
/// key commitment (`dcommit`) or of a derived pair (`dkdf_pair`) under the registered label, so
/// [`crate::dual::dkdf`] and [`crate::dual::dkdf_pair`] refuse it when the input is empty.
pub fn is_reserved_derivation(label: &str) -> bool {
    [PAIR_K_SUFFIX, PAIR_H_SUFFIX].iter().any(|suffix| {
        label
            .strip_suffix(suffix)
            .is_some_and(|stem| ALL.contains(&stem))
    })
}

/// Returns true when `label` is a well-formed registrable label.
///
/// A well-formed label consists of printable ASCII characters without spaces, starts with
/// [`PREFIX`] but not with [`TEST_PREFIX`], has a non-empty name, ends with `-v` followed by
/// decimal digits, and is short enough that both derived pair labels fit within [`MAX_LEN`].
pub fn is_well_formed(label: &str) -> bool {
    if label.len() + PAIR_K_SUFFIX.len() > MAX_LEN
        || !label.starts_with(PREFIX)
        || label.starts_with(TEST_PREFIX)
        || !label.bytes().all(|b| b.is_ascii_graphic())
    {
        return false;
    }
    match label.rfind("-v") {
        Some(i) if i > PREFIX.len() => {
            let digits = &label[i + 2..];
            !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn decision_labels_have_their_exact_values() {
        assert_eq!(KEM, "ABRI-KEM-v4");
        assert_eq!(EK, "ABRI-EK-v3");
        assert_eq!(WEAVE_K, "ABRI-WEAVE-K-v3");
        assert_eq!(WEAVE_H, "ABRI-WEAVE-H-v3");
        assert_eq!(AUTH, "ABRI-AUTH-v1");
        assert_eq!(PAIR_K_SUFFIX, "-K");
        assert_eq!(PAIR_H_SUFFIX, "-H");
    }

    #[test]
    fn registered_labels_are_well_formed_and_unique() {
        let mut seen = BTreeSet::new();
        for label in ALL {
            assert!(is_well_formed(label), "{label} is malformed");
            assert!(seen.insert(*label), "{label} is registered twice");
        }
        assert_eq!(ALL.len(), 109);
    }

    #[test]
    fn no_registered_label_is_a_test_label() {
        for label in ALL {
            assert!(!label.starts_with(TEST_PREFIX), "{label}");
        }
    }

    #[test]
    fn derived_pair_labels_never_collide_with_registered_labels() {
        for label in ALL {
            for suffix in [PAIR_K_SUFFIX, PAIR_H_SUFFIX] {
                let derived = format!("{label}{suffix}");
                assert!(!ALL.contains(&derived.as_str()));
                assert!(!is_well_formed(&derived));
                assert!(derived.len() <= MAX_LEN);
            }
        }
    }

    /// Report 1 item 6: no registered label is a prefix of another, so a label followed by
    /// further bytes (as in the authority message representative, where the suite label is not
    /// length-prefixed) can never be read as another label. Every label ends in `-v<digits>`,
    /// so a prefix pair could only arise from a label such as `X-v1` beside `X-v10` or `X-v1...`;
    /// this test refuses it for the whole registry.
    #[test]
    fn the_whole_registry_is_prefix_free() {
        for a in ALL {
            for b in ALL {
                if a != b {
                    assert!(!b.starts_with(a), "{a} is a prefix of {b}");
                }
            }
            for c in COMMITMENT_LABELS {
                assert!(ALL.contains(c));
            }
        }
    }

    #[test]
    fn authority_suite_labels_are_prefix_free() {
        let suites = [
            AUTH_MLDSA65_P384_SHA2_128S,
            AUTH_MLDSA65_P384_SHAKE_128S,
            AUTH_MLDSA87_P384_SHA2_256S,
            AUTH_MLDSA87_P384_SHAKE_256S,
        ];
        for a in suites {
            for b in suites {
                if a != b {
                    assert!(!b.starts_with(a), "{a} is a prefix of {b}");
                }
            }
        }
    }

    #[test]
    fn malformed_labels_are_rejected() {
        for bad in [
            "",
            "ABRI-",
            "ABRI-X",
            "ABRI-X-v",
            "ABRI-X-vx",
            "ABRI--v1",
            "abri-X-v1",
            "XSC-X-v1",
            "ABRI-X Y-v1",
            "ABRI-\u{e9}-v1",
            "ABRI-X-v1-K",
            "ABRI-X-v1\n",
            "ABRI-TEST-X-v1",
        ] {
            assert!(!is_well_formed(bad), "{bad:?} accepted");
        }
        let at_limit = format!("ABRI-{}-v1", "A".repeat(MAX_LEN - 2 - 8));
        assert_eq!(at_limit.len(), MAX_LEN - 2);
        assert!(is_well_formed(&at_limit));
        let over = format!("ABRI-{}-v1", "A".repeat(MAX_LEN - 2 - 7));
        assert!(!is_well_formed(&over));
    }
}
