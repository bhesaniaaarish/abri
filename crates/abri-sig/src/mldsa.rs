// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! ML-DSA-65 and ML-DSA-87 (FIPS 204).
//!
//! The signing key is the 32-byte seed `xi` of FIPS 204 Algorithm 6 (the form RFC 10073 also
//! uses) and the verifying key is the FIPS 204 encoding. Signing is pure ML-DSA with a context
//! string (FIPS 204 Algorithm 2) and is hedged: each signature draws a fresh 32-byte `rnd` from
//! the operating system. Every signature is verified before release.
//!
//! [`MlDsaEngine::Twin`] runs every operation on RustCrypto `ml-dsa` and on Cryspen
//! `libcrux-ml-dsa` (a hax-verified implementation) and fails closed on any difference
//!: key generation compares the verifying keys, signing compares the two
//! signatures made with the same `rnd` byte for byte, and verification requires both engines to
//! agree. A disagreement returns [`Error::Backend`] with [`crate::TWIN_DISAGREEMENT`], so the
//! policy can put the implementation on Hold.

use abri_core::alg::{ML_DSA_65_SIG_LEN, ML_DSA_65_VK_LEN, ML_DSA_87_SIG_LEN, ML_DSA_87_VK_LEN};
use abri_core::{AlgId, Error, Result, SigComponent, Zeroizing};
use libcrux_ml_dsa as lx;
use ml_dsa as rc;
use zeroize::Zeroize;

use crate::{check_ctx, os_random, SELF_CHECK_FAILED, TWIN_DISAGREEMENT};

/// Length of an ML-DSA signing key: the FIPS 204 key generation seed `xi`.
pub const SEED_LEN: usize = 32;

/// Length of the per-signature randomness `rnd` of FIPS 204 Algorithm 2.
pub const RND_LEN: usize = 32;

/// ML-DSA parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MlDsaLevel {
    /// ML-DSA-65, security category 3.
    MlDsa65,
    /// ML-DSA-87, security category 5.
    MlDsa87,
}

impl MlDsaLevel {
    /// Returns the algorithm identity.
    pub const fn alg(self) -> AlgId {
        match self {
            MlDsaLevel::MlDsa65 => AlgId::MlDsa65,
            MlDsaLevel::MlDsa87 => AlgId::MlDsa87,
        }
    }

    /// Returns the verifying key length in bytes.
    pub const fn verifying_key_len(self) -> usize {
        match self {
            MlDsaLevel::MlDsa65 => ML_DSA_65_VK_LEN,
            MlDsaLevel::MlDsa87 => ML_DSA_87_VK_LEN,
        }
    }

    /// Returns the signature length in bytes.
    pub const fn signature_len(self) -> usize {
        match self {
            MlDsaLevel::MlDsa65 => ML_DSA_65_SIG_LEN,
            MlDsaLevel::MlDsa87 => ML_DSA_87_SIG_LEN,
        }
    }
}

/// Engines that compute ML-DSA.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum MlDsaEngine {
    /// RustCrypto `ml-dsa` alone.
    #[default]
    Primary,
    /// RustCrypto `ml-dsa` and Cryspen `libcrux-ml-dsa` together; any disagreement fails closed.
    Twin,
    /// Cryspen `libcrux-ml-dsa` alone, for when policy forbids the RustCrypto engine (and with it
    /// the twin).
    Secondary,
}

/// ML-DSA signature component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MlDsa {
    level: MlDsaLevel,
    engine: MlDsaEngine,
}

impl MlDsa {
    /// ML-DSA-65 on the primary engine.
    pub const ML_DSA_65: MlDsa = MlDsa::new(MlDsaLevel::MlDsa65, MlDsaEngine::Primary);

    /// ML-DSA-87 on the primary engine.
    pub const ML_DSA_87: MlDsa = MlDsa::new(MlDsaLevel::MlDsa87, MlDsaEngine::Primary);

    /// Creates a component for `level` computed by `engine`.
    pub const fn new(level: MlDsaLevel, engine: MlDsaEngine) -> Self {
        Self { level, engine }
    }

    /// Returns the parameter set.
    pub const fn level(&self) -> MlDsaLevel {
        self.level
    }

    /// Returns the engine.
    pub const fn engine(&self) -> MlDsaEngine {
        self.engine
    }

    /// Derives the verifying key from a seed (FIPS 204 ML-DSA.KeyGen_internal).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Backend`] with [`crate::TWIN_DISAGREEMENT`] when twin engines derive
    /// different keys.
    pub fn verifying_key_from_seed(&self, seed: &[u8; SEED_LEN]) -> Result<Vec<u8>> {
        vk_from_seed(self.level, self.engine, seed)
    }

    /// Signs with caller-chosen randomness `rnd` (FIPS 204 Algorithm 2); an all-zero `rnd`
    /// gives the deterministic variant. Intended for tests and canaries.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSecretKey`] for a key that is not 32 bytes,
    /// [`Error::InvalidLength`] for a context longer than 255 bytes, and [`Error::Backend`] when
    /// the twin engines disagree or the self-check fails.
    pub fn sign_derand(
        &self,
        sk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        rnd: &[u8; RND_LEN],
    ) -> Result<Vec<u8>> {
        let seed = seed_from(sk)?;
        sign_with_rnd(self.level, self.engine, &seed, msg, ctx, rnd)
    }
}

impl SigComponent for MlDsa {
    fn alg(&self) -> AlgId {
        self.level.alg()
    }

    fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let seed = os_random::<SEED_LEN>()?;
        let vk = vk_from_seed(self.level, self.engine, &seed)?;
        Ok((vk, Zeroizing::new(seed.to_vec())))
    }

    fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        let seed = seed_from(sk)?;
        check_ctx(ctx)?;
        let rnd = os_random::<RND_LEN>()?;
        sign_with_rnd(self.level, self.engine, &seed, msg, ctx, &rnd)
    }

    fn verify(&self, vk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<()> {
        verify(self.level, self.engine, vk, msg, ctx, sig)
    }
}

/// Copies a 32-byte signing key into a zeroizing seed.
pub(crate) fn seed_from(sk: &[u8]) -> Result<Zeroizing<[u8; SEED_LEN]>> {
    if sk.len() != SEED_LEN {
        return Err(Error::InvalidSecretKey);
    }
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    seed.copy_from_slice(sk);
    Ok(seed)
}

/// Derives the encoded verifying key from `seed` on the chosen engines.
pub(crate) fn vk_from_seed(
    level: MlDsaLevel,
    engine: MlDsaEngine,
    seed: &[u8; SEED_LEN],
) -> Result<Vec<u8>> {
    if engine == MlDsaEngine::Secondary {
        return Ok(match level {
            MlDsaLevel::MlDsa65 => lx65::vk(seed),
            MlDsaLevel::MlDsa87 => lx87::vk(seed),
        });
    }
    let primary = match level {
        MlDsaLevel::MlDsa65 => rc_vk::<rc::MlDsa65>(seed),
        MlDsaLevel::MlDsa87 => rc_vk::<rc::MlDsa87>(seed),
    };
    if engine == MlDsaEngine::Twin {
        let twin = match level {
            MlDsaLevel::MlDsa65 => lx65::vk(seed),
            MlDsaLevel::MlDsa87 => lx87::vk(seed),
        };
        if twin != primary {
            return Err(Error::Backend(TWIN_DISAGREEMENT));
        }
    }
    Ok(primary)
}

/// Signs `msg` under `ctx` with `rnd`, checks the result on every engine and returns it.
pub(crate) fn sign_with_rnd(
    level: MlDsaLevel,
    engine: MlDsaEngine,
    seed: &[u8; SEED_LEN],
    msg: &[u8],
    ctx: &[u8],
    rnd: &[u8; RND_LEN],
) -> Result<Vec<u8>> {
    let ctx_len = check_ctx(ctx)?;
    if engine == MlDsaEngine::Secondary {
        let (sig, vk) = match level {
            MlDsaLevel::MlDsa65 => lx65::sign(seed, msg, ctx, rnd)?,
            MlDsaLevel::MlDsa87 => lx87::sign(seed, msg, ctx, rnd)?,
        };
        let accepts = match level {
            MlDsaLevel::MlDsa65 => lx65::verify(&vk, msg, ctx, &sig),
            MlDsaLevel::MlDsa87 => lx87::verify(&vk, msg, ctx, &sig),
        };
        if !accepts {
            return Err(Error::Backend(SELF_CHECK_FAILED));
        }
        return Ok(sig);
    }
    let (sig, vk) = match level {
        MlDsaLevel::MlDsa65 => rc_sign::<rc::MlDsa65>(seed, msg, ctx, ctx_len, rnd)?,
        MlDsaLevel::MlDsa87 => rc_sign::<rc::MlDsa87>(seed, msg, ctx, ctx_len, rnd)?,
    };
    if engine == MlDsaEngine::Twin {
        let (twin_sig, twin_vk) = match level {
            MlDsaLevel::MlDsa65 => lx65::sign(seed, msg, ctx, rnd)?,
            MlDsaLevel::MlDsa87 => lx87::sign(seed, msg, ctx, rnd)?,
        };
        let twin_accepts = match level {
            MlDsaLevel::MlDsa65 => lx65::verify(&vk, msg, ctx, &sig),
            MlDsaLevel::MlDsa87 => lx87::verify(&vk, msg, ctx, &sig),
        };
        if twin_sig != sig || twin_vk != vk || !twin_accepts {
            return Err(Error::Backend(TWIN_DISAGREEMENT));
        }
    }
    Ok(sig)
}

/// Verifies `sig` over `msg` under `ctx` on the chosen engines.
pub(crate) fn verify(
    level: MlDsaLevel,
    engine: MlDsaEngine,
    vk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> Result<()> {
    if vk.len() != level.verifying_key_len() {
        return Err(Error::InvalidPublicKey);
    }
    check_ctx(ctx)?;
    let libcrux = || match level {
        MlDsaLevel::MlDsa65 => lx65::verify(vk, msg, ctx, sig),
        MlDsaLevel::MlDsa87 => lx87::verify(vk, msg, ctx, sig),
    };
    if engine == MlDsaEngine::Secondary {
        let ok = libcrux();
        return twin_verdict(ok, ok);
    }
    let primary = match level {
        MlDsaLevel::MlDsa65 => rc_verify::<rc::MlDsa65>(vk, msg, ctx, sig),
        MlDsaLevel::MlDsa87 => rc_verify::<rc::MlDsa87>(vk, msg, ctx, sig),
    };
    let twin = match engine {
        MlDsaEngine::Primary => primary,
        MlDsaEngine::Twin | MlDsaEngine::Secondary => libcrux(),
    };
    twin_verdict(primary, twin)
}

/// Combines the verdicts of the two engines: valid only if both accept, and a split verdict
/// fails closed as a disagreement.
fn twin_verdict(primary: bool, twin: bool) -> Result<()> {
    match (primary, twin) {
        (true, true) => Ok(()),
        (false, false) => Err(Error::VerificationFailed),
        _ => Err(Error::Backend(TWIN_DISAGREEMENT)),
    }
}

fn rc_vk<P: rc::MlDsaParams>(seed: &[u8; SEED_LEN]) -> Vec<u8> {
    let xi = Zeroizing::new(rc::B32::from(*seed));
    let sk = rc::ExpandedSigningKey::<P>::from_seed(&xi);
    sk.verifying_key().encode().to_vec()
}

/// Signs with RustCrypto and returns `(signature, verifying key)` after a self-check.
fn rc_sign<P: rc::MlDsaParams>(
    seed: &[u8; SEED_LEN],
    msg: &[u8],
    ctx: &[u8],
    ctx_len: u8,
    rnd: &[u8; RND_LEN],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let xi = Zeroizing::new(rc::B32::from(*seed));
    let sk = rc::ExpandedSigningKey::<P>::from_seed(&xi);
    let rnd = Zeroizing::new(rc::B32::from(*rnd));
    // FIPS 204 Algorithm 2: M' = 0 || len(ctx) || ctx || M, then ML-DSA.Sign_internal.
    let domain = [0u8, ctx_len];
    let sig = sk.sign_internal(&[&domain[..], ctx, msg], &rnd);
    let vk = sk.verifying_key();
    if !vk.verify_with_context(msg, ctx, &sig) {
        return Err(Error::Backend(SELF_CHECK_FAILED));
    }
    Ok((sig.encode().to_vec(), vk.encode().to_vec()))
}

fn rc_verify<P: rc::MlDsaParams>(vk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(encoded) = rc::EncodedVerifyingKey::<P>::try_from(vk) else {
        return false;
    };
    let Ok(sig) = rc::Signature::<P>::try_from(sig) else {
        return false;
    };
    rc::VerifyingKey::<P>::decode(&encoded).verify_with_context(msg, ctx, &sig)
}

/// Declares the libcrux engine functions for one parameter set.
/// One ML-DSA implementation, for checks that must report which engine accepted an input (for
/// example the validation-scope canary of `abri-canary`, where a forgery accepted by one
/// engine is a fault of that engine).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MlDsaImpl {
    /// RustCrypto `ml-dsa`.
    RustCrypto,
    /// Cryspen `libcrux-ml-dsa`.
    Libcrux,
}

impl MlDsaImpl {
    /// Both implementations.
    pub const ALL: [MlDsaImpl; 2] = [MlDsaImpl::RustCrypto, MlDsaImpl::Libcrux];

    /// Returns the implementation name with its pinned version.
    pub const fn name(self) -> &'static str {
        match self {
            MlDsaImpl::RustCrypto => "ml-dsa-0.1.3",
            MlDsaImpl::Libcrux => "libcrux-ml-dsa-0.0.13",
        }
    }
}

/// Verifies an ML-DSA signature (pure FIPS 204 with context `ctx`) with one implementation only,
/// and returns its answer. A key or signature of the wrong length is refused.
pub fn verify_single(
    level: MlDsaLevel,
    implementation: MlDsaImpl,
    vk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> bool {
    if vk.len() != level.verifying_key_len() || sig.len() != level.signature_len() {
        return false;
    }
    if check_ctx(ctx).is_err() {
        return false;
    }
    match (level, implementation) {
        (MlDsaLevel::MlDsa65, MlDsaImpl::RustCrypto) => rc_verify::<rc::MlDsa65>(vk, msg, ctx, sig),
        (MlDsaLevel::MlDsa87, MlDsaImpl::RustCrypto) => rc_verify::<rc::MlDsa87>(vk, msg, ctx, sig),
        (MlDsaLevel::MlDsa65, MlDsaImpl::Libcrux) => lx65::verify(vk, msg, ctx, sig),
        (MlDsaLevel::MlDsa87, MlDsaImpl::Libcrux) => lx87::verify(vk, msg, ctx, sig),
    }
}

/// Length of the packed secret vectors `s1 || s2` of FIPS 204 `skEncode` (Algorithm 24): 1,408
/// bytes for ML-DSA-65 (eta 4) and 1,440 bytes for ML-DSA-87 (eta 2).
pub const fn secret_vectors_len(level: MlDsaLevel) -> usize {
    match level {
        MlDsaLevel::MlDsa65 => (5 + 6) * 128,
        MlDsaLevel::MlDsa87 => (7 + 8) * 96,
    }
}

/// Offset of `s1` in the FIPS 204 signing key encoding: `rho (32) || K (32) || tr (64)`.
const SK_S1_OFFSET: usize = 32 + 32 + 64;

/// Returns the packed secret vectors `s1 || s2` of the key generated from `seed`, as FIPS 204
/// `skEncode` lays them out, together with the verifying key, and checks the verifying key
/// against the RustCrypto engine. A key-recovery break of ML-DSA reveals exactly these vectors
/// (unique with overwhelming probability for a given verifying key), so a destroyed-randomness
/// canary keeps a commitment to them and nothing else.
///
/// # Errors
///
/// Returns [`Error::Backend`] when the two engines derive different verifying keys.
pub fn secret_vectors_from_seed(
    level: MlDsaLevel,
    seed: &[u8; SEED_LEN],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let (vk, sk) = match level {
        MlDsaLevel::MlDsa65 => lx65::expanded(seed),
        MlDsaLevel::MlDsa87 => lx87::expanded(seed),
    };
    let primary = match level {
        MlDsaLevel::MlDsa65 => rc_vk::<rc::MlDsa65>(seed),
        MlDsaLevel::MlDsa87 => rc_vk::<rc::MlDsa87>(seed),
    };
    if primary != vk {
        return Err(Error::Backend(TWIN_DISAGREEMENT));
    }
    let end = SK_S1_OFFSET + secret_vectors_len(level);
    Ok((vk, Zeroizing::new(sk[SK_S1_OFFSET..end].to_vec())))
}

macro_rules! libcrux_engine {
    ($name:ident, $module:ident, $vk:ident, $sig:ident, $vk_len:expr, $sig_len:expr) => {
        mod $name {
            use super::*;

            pub(super) fn expanded(seed: &[u8; SEED_LEN]) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
                let mut pair = lx::$module::generate_key_pair(*seed);
                let sk = Zeroizing::new(pair.signing_key.as_slice().to_vec());
                pair.signing_key.as_mut_slice().zeroize();
                (pair.verification_key.as_slice().to_vec(), sk)
            }

            pub(super) fn vk(seed: &[u8; SEED_LEN]) -> Vec<u8> {
                let mut pair = lx::$module::generate_key_pair(*seed);
                pair.signing_key.as_mut_slice().zeroize();
                pair.verification_key.as_slice().to_vec()
            }

            pub(super) fn sign(
                seed: &[u8; SEED_LEN],
                msg: &[u8],
                ctx: &[u8],
                rnd: &[u8; RND_LEN],
            ) -> Result<(Vec<u8>, Vec<u8>)> {
                let mut pair = lx::$module::generate_key_pair(*seed);
                let result = lx::$module::sign(&pair.signing_key, msg, ctx, *rnd);
                pair.signing_key.as_mut_slice().zeroize();
                let sig = result.map_err(|_| Error::Backend(TWIN_DISAGREEMENT))?;
                Ok((
                    sig.as_slice().to_vec(),
                    pair.verification_key.as_slice().to_vec(),
                ))
            }

            pub(super) fn verify(vk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
                let (Ok(vk), Ok(sig)) = (
                    <[u8; $vk_len]>::try_from(vk),
                    <[u8; $sig_len]>::try_from(sig),
                ) else {
                    return false;
                };
                lx::$module::verify(
                    &lx::$module::$vk::new(vk),
                    msg,
                    ctx,
                    &lx::$module::$sig::new(sig),
                )
                .is_ok()
            }
        }
    };
}

libcrux_engine!(
    lx65,
    ml_dsa_65,
    MLDSA65VerificationKey,
    MLDSA65Signature,
    ML_DSA_65_VK_LEN,
    ML_DSA_65_SIG_LEN
);
libcrux_engine!(
    lx87,
    ml_dsa_87,
    MLDSA87VerificationKey,
    MLDSA87Signature,
    ML_DSA_87_VK_LEN,
    ML_DSA_87_SIG_LEN
);

#[cfg(test)]
mod tests {
    use super::*;

    const LEVELS: [MlDsaLevel; 2] = [MlDsaLevel::MlDsa65, MlDsaLevel::MlDsa87];
    const ENGINES: [MlDsaEngine; 2] = [MlDsaEngine::Primary, MlDsaEngine::Twin];

    #[test]
    fn round_trip_sizes_and_rejections() {
        for level in LEVELS {
            for engine in ENGINES {
                let c = MlDsa::new(level, engine);
                assert_eq!(c.alg(), level.alg());
                let (vk, sk) = c.keygen().unwrap();
                assert_eq!(vk.len(), level.verifying_key_len());
                assert_eq!(sk.len(), SEED_LEN);
                let sig = c.sign(&sk, b"message", b"ctx").unwrap();
                assert_eq!(sig.len(), level.signature_len());
                c.verify(&vk, b"message", &sig, b"ctx").unwrap();
                assert_eq!(
                    c.verify(&vk, b"messagf", &sig, b"ctx"),
                    Err(Error::VerificationFailed)
                );
                assert_eq!(
                    c.verify(&vk, b"message", &sig, b"ctz"),
                    Err(Error::VerificationFailed)
                );
                assert_eq!(
                    c.verify(&vk, b"message", &sig, b""),
                    Err(Error::VerificationFailed)
                );
                let mut bad = sig.clone();
                bad[100] ^= 1;
                assert!(c.verify(&vk, b"message", &bad, b"ctx").is_err());
                assert!(c
                    .verify(&vk, b"message", &sig[..sig.len() - 1], b"ctx")
                    .is_err());
                let (other_vk, _) = c.keygen().unwrap();
                assert_eq!(
                    c.verify(&other_vk, b"message", &sig, b"ctx"),
                    Err(Error::VerificationFailed)
                );
                assert_eq!(
                    c.verify(&vk[1..], b"message", &sig, b"ctx"),
                    Err(Error::InvalidPublicKey)
                );
                assert_eq!(c.sign(&sk[1..], b"m", b""), Err(Error::InvalidSecretKey));
                assert!(matches!(
                    c.sign(&sk, b"m", &[0u8; 256]),
                    Err(Error::InvalidLength { .. })
                ));
                assert!(matches!(
                    c.verify(&vk, b"m", &sig, &[0u8; 256]),
                    Err(Error::InvalidLength { .. })
                ));
            }
        }
    }

    #[test]
    fn single_engine_verification_and_secret_vectors() {
        for level in LEVELS {
            let c = MlDsa::new(level, MlDsaEngine::Twin);
            let (vk, sk) = c.keygen().unwrap();
            let sig = c.sign(&sk, b"m", b"ctx").unwrap();
            for imp in MlDsaImpl::ALL {
                assert!(verify_single(level, imp, &vk, b"m", b"ctx", &sig));
                assert!(!verify_single(level, imp, &vk, b"n", b"ctx", &sig));
                assert!(!verify_single(level, imp, &vk[1..], b"m", b"ctx", &sig));
                assert!(!verify_single(level, imp, &vk, b"m", &[0u8; 256], &sig));
                assert!(!imp.name().is_empty());
            }
            let seed: [u8; SEED_LEN] = sk.as_slice().try_into().unwrap();
            let (vk2, s) = secret_vectors_from_seed(level, &seed).unwrap();
            assert_eq!(vk2, vk);
            assert_eq!(s.len(), secret_vectors_len(level));
            let (_, s_again) = secret_vectors_from_seed(level, &seed).unwrap();
            assert_eq!(s, s_again);
            let mut other = seed;
            other[0] ^= 1;
            assert_ne!(secret_vectors_from_seed(level, &other).unwrap().1, s);
        }
    }

    #[test]
    fn engines_agree_on_keys_and_derandomized_signatures() {
        for level in LEVELS {
            let seed = os_random::<SEED_LEN>().unwrap();
            let rnd = os_random::<RND_LEN>().unwrap();
            let primary = MlDsa::new(level, MlDsaEngine::Primary);
            let twin = MlDsa::new(level, MlDsaEngine::Twin);
            let vk = primary.verifying_key_from_seed(&seed).unwrap();
            assert_eq!(twin.verifying_key_from_seed(&seed).unwrap(), vk);
            assert_eq!(lx_vk(level, &seed), vk);
            for r in [[0u8; RND_LEN], *rnd] {
                let a = primary.sign_derand(&seed[..], b"msg", b"c", &r).unwrap();
                let b = twin.sign_derand(&seed[..], b"msg", b"c", &r).unwrap();
                assert_eq!(a, b);
                let (c, _) = lx_sign(level, &seed, b"msg", b"c", &r);
                assert_eq!(a, c);
            }
            let a = primary
                .sign_derand(&seed[..], b"msg", b"c", &[1u8; RND_LEN])
                .unwrap();
            let b = primary
                .sign_derand(&seed[..], b"msg", b"c", &[2u8; RND_LEN])
                .unwrap();
            assert_ne!(a, b, "hedging must change the signature");
        }
    }

    #[test]
    fn twin_verdicts_fail_closed() {
        // A signature that only one engine accepts cannot be built from outside, so the verdict
        // table is checked directly: a split verdict is a disagreement, never a success.
        assert_eq!(twin_verdict(true, true), Ok(()));
        assert_eq!(twin_verdict(false, false), Err(Error::VerificationFailed));
        for split in [twin_verdict(true, false), twin_verdict(false, true)] {
            assert!(crate::is_twin_disagreement(&split.unwrap_err()));
        }
        let (vk, sk) = MlDsa::new(MlDsaLevel::MlDsa65, MlDsaEngine::Twin)
            .keygen()
            .unwrap();
        let sig = MlDsa::ML_DSA_65.sign(&sk, b"x", b"").unwrap();
        MlDsa::new(MlDsaLevel::MlDsa65, MlDsaEngine::Twin)
            .verify(&vk, b"x", &sig, b"")
            .unwrap();
        assert_eq!(MlDsa::ML_DSA_65.level(), MlDsaLevel::MlDsa65);
        assert_eq!(MlDsa::ML_DSA_87.engine(), MlDsaEngine::Primary);
        assert_eq!(MlDsaEngine::default(), MlDsaEngine::Primary);
    }

    fn lx_vk(level: MlDsaLevel, seed: &[u8; SEED_LEN]) -> Vec<u8> {
        match level {
            MlDsaLevel::MlDsa65 => lx65::vk(seed),
            MlDsaLevel::MlDsa87 => lx87::vk(seed),
        }
    }

    fn lx_sign(
        level: MlDsaLevel,
        seed: &[u8; SEED_LEN],
        msg: &[u8],
        ctx: &[u8],
        rnd: &[u8; RND_LEN],
    ) -> (Vec<u8>, Vec<u8>) {
        match level {
            MlDsaLevel::MlDsa65 => lx65::sign(seed, msg, ctx, rnd).unwrap(),
            MlDsaLevel::MlDsa87 => lx87::sign(seed, msg, ctx, rnd).unwrap(),
        }
    }
}
