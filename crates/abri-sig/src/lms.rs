// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! One-time LMS (RFC 8554) for escape signatures.
//!
//! The parameter set is LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W8: one tree (no HSS levels),
//! the smallest SHA-256 M32 tree height and the smallest one-time signature. Keys and
//! signatures use the RFC 8554 Section 5 encodings, a 56-byte public key and a 1,292-byte
//! signature. The private key is expanded from a 32-byte seed with the pseudorandom key
//! generation of RFC 8554 Appendix A, as implemented by `hbs-lms`.
//!
//! An LMS key may sign each leaf only once, and an escape key signs exactly one message: the
//! escape statement fixed at the lifeboat ceremony. One-time use is enforced by construction,
//! not by a counter:
//!
//! * the only way to obtain a signing key is [`LmsOneTimeKey::generate`], which draws a fresh
//!   seed from the operating system and never exports it; no function rebuilds a signing key
//!   from a stored seed, and [`LmsOneTime`]'s `keygen` refuses, because returning the seed would
//!   hand out a key that could sign a second message at leaf 0;
//! * [`LmsOneTimeKey::sign_once`] consumes the key and destroys it before it signs: the seed is
//!   zeroized first, the expanded `hbs-lms` private key is zeroized right after the signature at
//!   leaf 0, and the stack region that `hbs-lms` used is overwritten with zeros before the call
//!   returns;
//! * [`public_key_from_seed`] is the verification-only path for a seed held elsewhere (a
//!   known-answer test or an HSM restore drill): it returns the public key and nothing that
//!   can sign.
//!
//! [`LmsOneTime`] verifies through [`SigComponent`] but refuses to sign there, because a
//! signing key passed by reference could be used twice. LMS has no context input, so a
//! non-empty context is rejected.
//!
//! # Review of the `hbs-lms` usage
//!
//! * Parameter set: one HSS level, `HssParameter::new(LmotsW8, LmsH5)` over `Sha256_256`; the
//!   expanded public key is checked to be a one-level HSS key of the expected length, and every
//!   signature is checked to be a one-level HSS signature at leaf `q = 0`, then verified before
//!   it is released.
//! * `I` and the leaf seeds are derived by `hbs-lms` from the 32-byte seed (RFC 8554
//!   Appendix A pseudorandom key generation, with `I` taken from the same derivation), so a
//!   fresh seed gives a fresh `I` with overwhelming probability.
//! * State: `hbs-lms` advances its in-memory private key after signing; the advanced key is
//!   zeroized and dropped, never stored, because the key signs once and is gone.
//! * Verification: `hbs-lms` 0.2.0-alpha.1 unwraps the type codes it parses and slices without
//!   bounds checks, so a signature of the right length with a foreign LMOTS or LMS type code
//!   would panic inside it. `verify_lms` therefore checks both type codes and `q < 32` itself
//!   before `hbs-lms` sees the bytes; the `lms_verify` fuzz target holds this.
//! * Zeroization: `hbs_lms::SigningKey` derives `Clone` and `Debug` and does not zeroize on
//!   drop, and its signing routine copies the private key onto the stack. The expanded key is
//!   therefore held in a guard that zeroizes it on every exit, unwinding included, and the
//!   worker's stack is scrubbed on every exit as well.
//!
//! # One signature only, even across a crash
//!
//! The seed exists only in process memory, inside the key object: it is never written to
//! storage, never returned and never rebuilt from anything stored. A crash or an abort at any
//! point therefore destroys the key rather than rolling it back, so no sequence of crashes can
//! yield two signatures from one key. Within a process, [`LmsOneTimeKey::sign_once`] takes the
//! key by value and the seed is zeroized before the signing thread starts; the unit tests
//! inject a failure at every step of signing and check that the key is spent afterwards.
//!
//! `hbs-lms` keeps its state in large fixed-size buffers: key generation and signing need up
//! to 2 MiB of stack in unoptimized builds, so they run on a short-lived worker thread with an
//! 8 MiB stack. Verification needs less than 256 KiB and runs on the calling thread.

use core::fmt;

use abri_core::{AlgId, Error, Result, SigComponent, Zeroizing};
use hbs_lms::{HssParameter, LmotsAlgorithm, LmsAlgorithm, Seed, Sha256_256};
use zeroize::Zeroize;

use crate::{os_random, reject_ctx, SELF_CHECK_FAILED};

/// Length of the seed from which the private key is expanded.
pub const SEED_LEN: usize = 32;

/// Length of an LMS public key: `lms_type || lmots_type || I || T[1]` (RFC 8554 Section 5.3).
pub const PUBLIC_KEY_LEN: usize = 56;

/// Length of an LMS signature for LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W8: `q` (4), the
/// one-time signature (4 + 32 + 34 * 32), `lms_type` (4) and the authentication path (5 * 32).
pub const SIGNATURE_LEN: usize = 1_292;

/// RFC 8554 type code of LMS_SHA256_M32_H5.
pub const LMS_TYPE: u32 = 5;

/// RFC 8554 type code of LMOTS_SHA256_N32_W8.
pub const LMOTS_TYPE: u32 = 4;

/// HSS wrapper of a one-level public key: `L = 1`.
const HSS_ONE_LEVEL: [u8; 4] = [0, 0, 0, 1];

/// HSS wrapper of a one-level signature: no signed public keys.
const HSS_NO_SIGNED_KEYS: [u8; 4] = [0, 0, 0, 0];

/// What the component reports for a non-empty context.
const CTX_WHAT: &str = "LMS context string (none allowed)";

/// Stack size of the worker thread that runs `hbs-lms` key generation and signing.
const LMS_WORKER_STACK: usize = 8 << 20;

/// Stack bytes overwritten after `hbs-lms` has handled private key material: twice the deepest
/// use measured in an unoptimized build.
const SCRUB_LEN: usize = 4 << 20;

/// Runs `job` on a scoped worker thread with [`LMS_WORKER_STACK`] bytes of stack.
fn on_lms_worker<T: Send>(job: impl FnOnce() -> Result<T> + Send) -> Result<T> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("abri-lms".into())
            .stack_size(LMS_WORKER_STACK)
            .spawn_scoped(scope, job)
            .map_err(|_| Error::Backend("cannot start the LMS worker thread"))?
            .join()
            .map_err(|_| Error::Backend("the LMS worker thread failed"))?
    })
}

/// Overwrites [`SCRUB_LEN`] bytes of stack below the caller's frame with zeros, removing what
/// `hbs-lms` left there (its private key copies and one-time key chains are plain arrays).
#[inline(never)]
fn scrub_stack() {
    let mut area = [0u64; SCRUB_LEN / 8];
    area.zeroize();
    core::hint::black_box(&area);
}

/// Zeroizes the stack region below it when dropped, also while unwinding.
struct ScrubOnDrop;

impl Drop for ScrubOnDrop {
    fn drop(&mut self) {
        scrub_stack();
    }
}

/// An expanded `hbs-lms` private key that is zeroized on every exit, unwinding included
/// (`hbs_lms::SigningKey` does not zeroize itself).
struct ExpandedKey(hbs_lms::SigningKey<Sha256_256>);

impl Drop for ExpandedKey {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

/// Points at which the unit tests inject a failure into signing.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// No fault.
    None,
    /// Fail after the seed is zeroized, before the worker starts.
    BeforeWorker,
    /// Panic inside the worker after the private key is expanded (a crash mid-signature).
    WorkerPanic,
    /// Fail after the signature is computed, before it is released.
    AfterSign,
    /// Corrupt the signature so that the self-check fails.
    SelfCheck,
}

#[cfg(test)]
std::thread_local! {
    static FAULT: core::cell::Cell<Fault> = const { core::cell::Cell::new(Fault::None) };
}

/// Returns the fault planned for the next signature on this thread; always [`Fault::None`]
/// outside unit tests.
fn planned_fault() -> Fault {
    #[cfg(test)]
    {
        FAULT.with(|f| f.replace(Fault::None))
    }
    #[cfg(not(test))]
    {
        Fault::None
    }
}

fn parameters() -> [HssParameter<Sha256_256>; 1] {
    [HssParameter::new(
        LmotsAlgorithm::LmotsW8,
        LmsAlgorithm::LmsH5,
    )]
}

/// Expands `seed` into the `hbs-lms` private key and the 56-byte LMS public key. Runs on an
/// LMS worker.
fn expand(seed: &[u8; SEED_LEN]) -> Result<(ExpandedKey, Vec<u8>)> {
    // `Seed` zeroizes itself on drop.
    let mut lms_seed = Seed::<Sha256_256>::default();
    lms_seed.as_mut_slice().copy_from_slice(seed);
    let (sk, vk) = hbs_lms::keygen::<Sha256_256>(&parameters(), &lms_seed, None)
        .map_err(|_| Error::Backend("LMS key generation failed"))?;
    let sk = ExpandedKey(sk);
    let hss = vk.as_slice();
    if hss.len() != HSS_ONE_LEVEL.len() + PUBLIC_KEY_LEN || hss[..4] != HSS_ONE_LEVEL {
        return Err(Error::Backend("unexpected LMS public key encoding"));
    }
    Ok((sk, hss[4..].to_vec()))
}

/// Computes the public key of `seed`. Runs on an LMS worker.
fn public_key_of(seed: &[u8; SEED_LEN]) -> Result<Vec<u8>> {
    let (_sk, vk) = expand(seed)?;
    Ok(vk)
}

/// Signs `msg` at leaf 0 of the tree of `seed`, zeroizes the expanded key and checks the
/// result. Runs on an LMS worker.
fn sign_at_leaf_zero(seed: &[u8; SEED_LEN], msg: &[u8], fault: Fault) -> Result<Vec<u8>> {
    let (mut sk, vk) = expand(seed)?;
    if fault == Fault::WorkerPanic {
        panic!("injected fault: crash while the expanded key is live");
    }
    let result = sk.0.try_sign_with_aux(msg, None);
    drop(sk);
    let hss_sig = result.map_err(|_| Error::Backend("LMS signing failed"))?;
    if fault == Fault::AfterSign {
        return Err(Error::Backend("injected fault after signing"));
    }
    let hss = hss_sig.as_ref();
    if hss.len() != HSS_NO_SIGNED_KEYS.len() + SIGNATURE_LEN || hss[..4] != HSS_NO_SIGNED_KEYS {
        return Err(Error::Backend("unexpected LMS signature encoding"));
    }
    let mut sig = hss[4..].to_vec();
    if sig[..4] != [0u8; 4] {
        return Err(Error::Backend("LMS signed at a leaf other than 0"));
    }
    if fault == Fault::SelfCheck {
        sig[SIGNATURE_LEN - 1] ^= 1;
    }
    verify_lms(&vk, msg, &sig).map_err(|_| Error::Backend(SELF_CHECK_FAILED))?;
    Ok(sig)
}

/// Offset of the LMS type code in a signature: `q` (4), LMOTS type (4), `C` (32), `y` (34 * 32).
const SIG_LMS_TYPE_AT: usize = 4 + 4 + 32 + 34 * 32;

/// Number of leaves of an LMS_SHA256_M32_H5 tree.
const LEAVES: u32 = 32;

/// Checks the public key type codes, the signature length, both signature type codes and the
/// leaf index (RFC 8554 Section 5.4.2, steps 2b to 2h of Algorithm 6a), so that `hbs-lms`,
/// which panics on foreign type codes, only ever parses well-formed input.
fn check_shapes(vk: &[u8], sig: &[u8]) -> Result<()> {
    if vk.len() != PUBLIC_KEY_LEN
        || vk[..4] != LMS_TYPE.to_be_bytes()
        || vk[4..8] != LMOTS_TYPE.to_be_bytes()
    {
        return Err(Error::InvalidPublicKey);
    }
    if sig.len() != SIGNATURE_LEN
        || sig[4..8] != LMOTS_TYPE.to_be_bytes()
        || sig[SIG_LMS_TYPE_AT..SIG_LMS_TYPE_AT + 4] != LMS_TYPE.to_be_bytes()
        || u32::from_be_bytes([sig[0], sig[1], sig[2], sig[3]]) >= LEAVES
    {
        return Err(Error::VerificationFailed);
    }
    Ok(())
}

/// Verifies an RFC 8554 Section 5 LMS signature for LMS_SHA256_M32_H5 with
/// LMOTS_SHA256_N32_W8, on the calling thread.
pub(crate) fn verify_lms(vk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    check_shapes(vk, sig)?;
    let mut hss_pk = Vec::with_capacity(4 + PUBLIC_KEY_LEN);
    hss_pk.extend_from_slice(&HSS_ONE_LEVEL);
    hss_pk.extend_from_slice(vk);
    let mut hss_sig = Vec::with_capacity(4 + SIGNATURE_LEN);
    hss_sig.extend_from_slice(&HSS_NO_SIGNED_KEYS);
    hss_sig.extend_from_slice(sig);
    hbs_lms::verify::<Sha256_256>(msg, &hss_sig, &hss_pk).map_err(|_| Error::VerificationFailed)
}

/// Computes the 56-byte public key of a 32-byte seed held elsewhere, for known-answer tests and
/// HSM restore drills. This is a verification-only path: nothing that can sign is returned.
///
/// # Errors
///
/// Returns [`Error::InvalidSecretKey`] when `seed` is not 32 bytes and [`Error::Backend`] when
/// the LMS implementation or the worker thread fails.
pub fn public_key_from_seed(seed: &[u8]) -> Result<Vec<u8>> {
    let seed: &[u8; SEED_LEN] = seed.try_into().map_err(|_| Error::InvalidSecretKey)?;
    on_lms_worker(move || {
        let _scrub = ScrubOnDrop;
        public_key_of(seed)
    })
}

/// A one-time LMS private key, held as its 32-byte seed and zeroized on drop.
///
/// The seed never leaves the object: there is no accessor, no serialization and no `Clone`.
/// The key signs once, through [`LmsOneTimeKey::sign_once`], which consumes it.
pub struct LmsOneTimeKey {
    seed: Zeroizing<[u8; SEED_LEN]>,
    spent: bool,
}

impl LmsOneTimeKey {
    /// Draws a fresh key from the operating system random number generator.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Random`] when randomness is unavailable.
    pub fn generate() -> Result<Self> {
        Ok(Self {
            seed: os_random::<SEED_LEN>()?,
            spent: false,
        })
    }

    /// Builds a key from a fixed seed, for deterministic unit tests only.
    #[cfg(test)]
    fn from_seed_for_test(seed: [u8; SEED_LEN]) -> Self {
        Self {
            seed: Zeroizing::new(seed),
            spent: false,
        }
    }

    /// Computes the 56-byte public key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Backend`] when the LMS implementation or the worker thread fails.
    pub fn verifying_key(&self) -> Result<Vec<u8>> {
        let seed = &self.seed;
        on_lms_worker(move || {
            let _scrub = ScrubOnDrop;
            public_key_of(seed)
        })
    }

    /// Signs `msg` once at leaf 0, destroys the key and returns the 1,292-byte signature.
    ///
    /// The key is destroyed in every case, also when signing fails.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] for a non-empty context and [`Error::Backend`] when the
    /// LMS implementation, the worker thread or the self-check fails.
    pub fn sign_once(mut self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        self.sign_and_destroy(msg, ctx)
    }

    /// Zeroizes the seed held by the key, then signs with a transient copy that is zeroized on
    /// return. A destroyed key refuses to sign again.
    fn sign_and_destroy(&mut self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        if self.spent {
            return Err(Error::InvalidSecretKey);
        }
        self.spent = true;
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        seed.copy_from_slice(&self.seed[..]);
        self.seed.zeroize();
        reject_ctx(ctx, CTX_WHAT)?;
        let fault = planned_fault();
        if fault == Fault::BeforeWorker {
            return Err(Error::Backend("injected fault before signing"));
        }
        let seed = &seed;
        on_lms_worker(move || {
            let _scrub = ScrubOnDrop;
            sign_at_leaf_zero(seed, msg, fault)
        })
    }
}

impl fmt::Debug for LmsOneTimeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LmsOneTimeKey { seed: <redacted> }")
    }
}

/// One-time LMS signature component: verification only through [`SigComponent`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct LmsOneTime;

impl SigComponent for LmsOneTime {
    fn alg(&self) -> AlgId {
        AlgId::LmsSha256M32H5
    }

    /// Always returns [`Error::Unsupported`]: the seed of a one-time key is never handed out.
    /// Use [`LmsOneTimeKey::generate`], [`LmsOneTimeKey::verifying_key`] and
    /// [`LmsOneTimeKey::sign_once`].
    fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        Err(Error::Unsupported(AlgId::LmsSha256M32H5))
    }

    /// Always returns [`Error::Unsupported`]: use [`LmsOneTimeKey::sign_once`], which consumes
    /// the key.
    fn sign(&self, _sk: &[u8], _msg: &[u8], _ctx: &[u8]) -> Result<Vec<u8>> {
        Err(Error::Unsupported(AlgId::LmsSha256M32H5))
    }

    fn verify(&self, vk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<()> {
        reject_ctx(ctx, CTX_WHAT)?;
        verify_lms(vk, msg, sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_once_round_trip() {
        let key = LmsOneTimeKey::from_seed_for_test([7u8; 32]);
        let vk = key.verifying_key().unwrap();
        assert_eq!(vk.len(), PUBLIC_KEY_LEN);
        assert_eq!(vk[..8], [0, 0, 0, 5, 0, 0, 0, 4]);
        assert_eq!(
            public_key_from_seed(&[7u8; 32]).unwrap(),
            vk,
            "the verification-only path recomputes the same public key"
        );
        let sig = key.sign_once(b"escape body", b"").unwrap();
        assert_eq!(sig.len(), SIGNATURE_LEN);
        assert_eq!(sig[..4], [0, 0, 0, 0], "the single signature uses leaf 0");
        LmsOneTime.verify(&vk, b"escape body", &sig, b"").unwrap();
        assert_eq!(
            LmsOneTime.verify(&vk, b"escape bodz", &sig, b""),
            Err(Error::VerificationFailed)
        );
        let mut bad = sig.clone();
        bad[600] ^= 1;
        assert_eq!(
            LmsOneTime.verify(&vk, b"escape body", &bad, b""),
            Err(Error::VerificationFailed)
        );
        assert_eq!(
            LmsOneTime.verify(&vk, b"escape body", &sig[1..], b""),
            Err(Error::VerificationFailed)
        );
        assert!(matches!(
            LmsOneTime.verify(&vk, b"escape body", &sig, b"c"),
            Err(Error::InvalidLength { .. })
        ));
        let mut wrong_type = vk.clone();
        wrong_type[3] = 6;
        assert_eq!(
            LmsOneTime.verify(&wrong_type, b"escape body", &sig, b""),
            Err(Error::InvalidPublicKey)
        );
        let mut other_root = vk.clone();
        other_root[40] ^= 1;
        assert_eq!(
            LmsOneTime.verify(&other_root, b"escape body", &sig, b""),
            Err(Error::VerificationFailed)
        );
        assert_eq!(
            public_key_from_seed(&[7u8; 31]).err(),
            Some(Error::InvalidSecretKey)
        );
    }

    #[test]
    fn private_key_is_zeroized_after_its_single_signature() {
        let mut key = LmsOneTimeKey::from_seed_for_test([0x5a; SEED_LEN]);
        let vk = key.verifying_key().unwrap();
        let sig = key.sign_and_destroy(b"escape", b"").unwrap();
        LmsOneTime.verify(&vk, b"escape", &sig, b"").unwrap();
        assert!(key.spent);
        assert_eq!(
            *key.seed, [0u8; SEED_LEN],
            "the seed is zeroized after the signature"
        );
        assert_eq!(
            key.sign_and_destroy(b"second", b""),
            Err(Error::InvalidSecretKey)
        );
        // A rejected context still destroys the key.
        let mut key = LmsOneTimeKey::from_seed_for_test([1u8; SEED_LEN]);
        assert!(matches!(
            key.sign_and_destroy(b"m", b"x"),
            Err(Error::InvalidLength { .. })
        ));
        assert_eq!(*key.seed, [0u8; SEED_LEN]);
        assert_eq!(
            key.sign_and_destroy(b"m", b""),
            Err(Error::InvalidSecretKey)
        );
    }

    #[test]
    fn component_refuses_keygen_and_signing_and_keys_are_redacted() {
        assert_eq!(LmsOneTime.alg(), AlgId::LmsSha256M32H5);
        assert_eq!(
            LmsOneTime.keygen().err(),
            Some(Error::Unsupported(AlgId::LmsSha256M32H5)),
            "the component never hands out a seed"
        );
        assert_eq!(
            LmsOneTime.sign(&[0u8; SEED_LEN], b"m", b""),
            Err(Error::Unsupported(AlgId::LmsSha256M32H5))
        );
        let key = LmsOneTimeKey::generate().unwrap();
        let vk = key.verifying_key().unwrap();
        assert_eq!(format!("{key:?}"), "LmsOneTimeKey { seed: <redacted> }");
        let sig = key.sign_once(b"m", b"").unwrap();
        LmsOneTime.verify(&vk, b"m", &sig, b"").unwrap();
        let fresh = LmsOneTimeKey::generate().unwrap();
        assert_ne!(fresh.verifying_key().unwrap(), vk);
        assert!(matches!(
            fresh.sign_once(b"m", b"x"),
            Err(Error::InvalidLength { .. })
        ));
    }

    /// Injects a failure at every step of signing, including a panic while the expanded key is
    /// live, and checks that the key is spent and its seed zeroized in every case, so that no
    /// failure can leave a key that signs a second time.
    #[test]
    fn every_injected_fault_leaves_the_key_spent() {
        for fault in [
            Fault::BeforeWorker,
            Fault::WorkerPanic,
            Fault::AfterSign,
            Fault::SelfCheck,
        ] {
            let mut key = LmsOneTimeKey::from_seed_for_test([0x33; SEED_LEN]);
            FAULT.with(|f| f.set(fault));
            let result = key.sign_and_destroy(b"escape", b"");
            match fault {
                Fault::WorkerPanic => {
                    assert_eq!(result, Err(Error::Backend("the LMS worker thread failed")))
                }
                Fault::SelfCheck => assert_eq!(result, Err(Error::Backend(SELF_CHECK_FAILED))),
                _ => assert!(matches!(result, Err(Error::Backend(_))), "{fault:?}"),
            }
            assert!(key.spent, "{fault:?}");
            assert_eq!(*key.seed, [0u8; SEED_LEN], "{fault:?}");
            assert_eq!(
                key.sign_and_destroy(b"second", b""),
                Err(Error::InvalidSecretKey),
                "{fault:?}"
            );
        }
        // The plan is consumed by one signature: the next key signs normally.
        let key = LmsOneTimeKey::from_seed_for_test([0x34; SEED_LEN]);
        let vk = key.verifying_key().unwrap();
        let sig = key.sign_once(b"escape", b"").unwrap();
        LmsOneTime.verify(&vk, b"escape", &sig, b"").unwrap();
    }

    /// A signature of the right length whose type codes or leaf index are foreign is rejected
    /// before `hbs-lms` parses it (that parser panics on foreign type codes).
    #[test]
    fn malformed_signature_headers_are_rejected_without_panic() {
        let key = LmsOneTimeKey::from_seed_for_test([9u8; SEED_LEN]);
        let vk = key.verifying_key().unwrap();
        let sig = key.sign_once(b"m", b"").unwrap();
        assert_eq!(
            sig[SIG_LMS_TYPE_AT..SIG_LMS_TYPE_AT + 4],
            LMS_TYPE.to_be_bytes()
        );
        let patches: [(usize, [u8; 4]); 7] = [
            (4, [0, 0, 0, 1]),
            (4, [0xFF; 4]),
            (4, [0, 0, 0, 0]),
            (SIG_LMS_TYPE_AT, [0, 0, 0, 6]),
            (SIG_LMS_TYPE_AT, [0xFF; 4]),
            (0, [0, 0, 0, 32]),
            (0, [0xFF; 4]),
        ];
        for (at, bytes) in patches {
            let mut bad = sig.clone();
            bad[at..at + 4].copy_from_slice(&bytes);
            assert_eq!(
                LmsOneTime.verify(&vk, b"m", &bad, b""),
                Err(Error::VerificationFailed),
                "offset {at}"
            );
        }
        // Another leaf index in range parses and fails verification normally.
        let mut other_leaf = sig.clone();
        other_leaf[3] = 31;
        assert_eq!(
            LmsOneTime.verify(&vk, b"m", &other_leaf, b""),
            Err(Error::VerificationFailed)
        );
    }

    /// Records the upstream defect that the header checks guard against: `hbs-lms` panics when
    /// it parses a signature with a foreign LMOTS type code.
    #[test]
    fn hbs_lms_panics_on_a_foreign_type_code_without_the_guard() {
        let key = LmsOneTimeKey::from_seed_for_test([9u8; SEED_LEN]);
        let vk = key.verifying_key().unwrap();
        let mut sig = key.sign_once(b"m", b"").unwrap();
        sig[4..8].copy_from_slice(&[0xFF; 4]);
        let mut pk = HSS_ONE_LEVEL.to_vec();
        pk.extend_from_slice(&vk);
        let mut hss = HSS_NO_SIGNED_KEYS.to_vec();
        hss.extend_from_slice(&sig);
        let unguarded = std::panic::catch_unwind(|| hbs_lms::verify::<Sha256_256>(b"m", &hss, &pk));
        assert!(
            unguarded.is_err(),
            "hbs-lms no longer panics; the guard stays regardless"
        );
    }
}
