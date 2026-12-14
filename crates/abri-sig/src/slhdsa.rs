// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! SLH-DSA (FIPS 205) in its four small-signature parameter sets.
//!
//! Keys use the FIPS 205 encodings: the verifying key is `PK.seed || PK.root` (2n bytes) and
//! the signing key is `SK.seed || SK.prf || PK.seed || PK.root` (4n bytes). Signing follows the
//! pure FIPS 205 interface with a context string (Algorithm 22) and is hedged with n fresh
//! bytes from the operating system as `opt_rand`. Every signature is verified before release,
//! which also catches a signing key whose `PK.root` does not match its seeds.

use abri_core::alg::{
    SLH_DSA_128S_SIG_LEN, SLH_DSA_128S_VK_LEN, SLH_DSA_256S_SIG_LEN, SLH_DSA_256S_VK_LEN,
};
use abri_core::{AlgId, Error, Result, SigComponent, Zeroizing};
use zeroize::Zeroize;

use crate::{check_ctx, os_random, SELF_CHECK_FAILED};

/// SLH-DSA parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SlhDsaParam {
    /// SLH-DSA-SHA2-128s.
    Sha2_128s,
    /// SLH-DSA-SHA2-256s.
    Sha2_256s,
    /// SLH-DSA-SHAKE-128s.
    Shake128s,
    /// SLH-DSA-SHAKE-256s.
    Shake256s,
}

impl SlhDsaParam {
    /// Every parameter set.
    pub const ALL: [SlhDsaParam; 4] = [
        SlhDsaParam::Sha2_128s,
        SlhDsaParam::Sha2_256s,
        SlhDsaParam::Shake128s,
        SlhDsaParam::Shake256s,
    ];

    /// Returns the algorithm identity.
    pub const fn alg(self) -> AlgId {
        match self {
            SlhDsaParam::Sha2_128s => AlgId::SlhDsaSha2_128s,
            SlhDsaParam::Sha2_256s => AlgId::SlhDsaSha2_256s,
            SlhDsaParam::Shake128s => AlgId::SlhDsaShake128s,
            SlhDsaParam::Shake256s => AlgId::SlhDsaShake256s,
        }
    }

    /// Returns the parameter set of `alg`, or `None` when `alg` is not SLH-DSA.
    pub const fn from_alg(alg: AlgId) -> Option<Self> {
        match alg {
            AlgId::SlhDsaSha2_128s => Some(SlhDsaParam::Sha2_128s),
            AlgId::SlhDsaSha2_256s => Some(SlhDsaParam::Sha2_256s),
            AlgId::SlhDsaShake128s => Some(SlhDsaParam::Shake128s),
            AlgId::SlhDsaShake256s => Some(SlhDsaParam::Shake256s),
            _ => None,
        }
    }

    /// Returns the security parameter n in bytes.
    pub const fn n(self) -> usize {
        match self {
            SlhDsaParam::Sha2_128s | SlhDsaParam::Shake128s => 16,
            SlhDsaParam::Sha2_256s | SlhDsaParam::Shake256s => 32,
        }
    }

    /// Returns the verifying key length in bytes.
    pub const fn verifying_key_len(self) -> usize {
        match self {
            SlhDsaParam::Sha2_128s | SlhDsaParam::Shake128s => SLH_DSA_128S_VK_LEN,
            SlhDsaParam::Sha2_256s | SlhDsaParam::Shake256s => SLH_DSA_256S_VK_LEN,
        }
    }

    /// Returns the signing key length in bytes.
    pub const fn signing_key_len(self) -> usize {
        4 * self.n()
    }

    /// Returns the signature length in bytes.
    pub const fn signature_len(self) -> usize {
        match self {
            SlhDsaParam::Sha2_128s | SlhDsaParam::Shake128s => SLH_DSA_128S_SIG_LEN,
            SlhDsaParam::Sha2_256s | SlhDsaParam::Shake256s => SLH_DSA_256S_SIG_LEN,
        }
    }
}

/// Runs `$body` with `$p` bound to the `slh-dsa` type of `$param`.
macro_rules! with_param {
    ($param:expr, $p:ident => $body:expr) => {
        match $param {
            SlhDsaParam::Sha2_128s => {
                type $p = slh_dsa::Sha2_128s;
                $body
            }
            SlhDsaParam::Sha2_256s => {
                type $p = slh_dsa::Sha2_256s;
                $body
            }
            SlhDsaParam::Shake128s => {
                type $p = slh_dsa::Shake128s;
                $body
            }
            SlhDsaParam::Shake256s => {
                type $p = slh_dsa::Shake256s;
                $body
            }
        }
    };
}

/// SLH-DSA signature component.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SlhDsa {
    param: SlhDsaParam,
}

impl SlhDsa {
    /// Creates a component for `param`.
    pub const fn new(param: SlhDsaParam) -> Self {
        Self { param }
    }

    /// Returns the parameter set.
    pub const fn param(&self) -> SlhDsaParam {
        self.param
    }

    /// Generates a key pair from the three n-byte seeds (FIPS 205 slh_keygen_internal) and
    /// returns `(verifying key, signing key)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] when a seed is not n bytes long.
    pub fn keygen_from_seeds(
        &self,
        sk_seed: &[u8],
        sk_prf: &[u8],
        pk_seed: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let n = self.param.n();
        for seed in [sk_seed, sk_prf, pk_seed] {
            if seed.len() != n {
                return Err(Error::InvalidLength {
                    what: "SLH-DSA seed",
                    expected: n,
                    actual: seed.len(),
                });
            }
        }
        Ok(with_param!(self.param, P => keygen_internal::<P>(sk_seed, sk_prf, pk_seed)))
    }

    /// Signs with a caller-chosen n-byte randomizer, or deterministically when `opt_rand` is
    /// `None` (FIPS 205 Algorithm 22). Intended for tests and canaries.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSecretKey`] for a malformed key, [`Error::InvalidLength`] for a
    /// randomizer that is not n bytes or a context longer than 255 bytes, and
    /// [`Error::Backend`] when the self-check fails.
    pub fn sign_derand(
        &self,
        sk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        opt_rand: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let n = self.param.n();
        if let Some(rand) = opt_rand {
            if rand.len() != n {
                return Err(Error::InvalidLength {
                    what: "SLH-DSA randomizer",
                    expected: n,
                    actual: rand.len(),
                });
            }
        }
        if sk.len() != self.param.signing_key_len() {
            return Err(Error::InvalidSecretKey);
        }
        check_ctx(ctx)?;
        with_param!(self.param, P => sign_internal::<P>(sk, msg, ctx, opt_rand))
    }
}

impl SigComponent for SlhDsa {
    fn alg(&self) -> AlgId {
        self.param.alg()
    }

    fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let n = self.param.n();
        let seeds = os_random::<96>()?;
        self.keygen_from_seeds(&seeds[..n], &seeds[n..2 * n], &seeds[2 * n..3 * n])
    }

    fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        let rand = os_random::<32>()?;
        self.sign_derand(sk, msg, ctx, Some(&rand[..self.param.n()]))
    }

    fn verify(&self, vk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<()> {
        if vk.len() != self.param.verifying_key_len() {
            return Err(Error::InvalidPublicKey);
        }
        check_ctx(ctx)?;
        with_param!(self.param, P => verify_internal::<P>(vk, msg, ctx, sig))
    }
}

fn keygen_internal<P: slh_dsa::ParameterSet>(
    sk_seed: &[u8],
    sk_prf: &[u8],
    pk_seed: &[u8],
) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    let key = slh_dsa::SigningKey::<P>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
    let vk = AsRef::<slh_dsa::VerifyingKey<P>>::as_ref(&key)
        .to_bytes()
        .to_vec();
    let mut bytes = key.to_bytes();
    let sk = Zeroizing::new(bytes.to_vec());
    bytes.zeroize();
    (vk, sk)
}

fn sign_internal<P: slh_dsa::ParameterSet>(
    sk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    opt_rand: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let key = slh_dsa::SigningKey::<P>::try_from(sk).map_err(|_| Error::InvalidSecretKey)?;
    let sig = key
        .try_sign_with_context(msg, ctx, opt_rand)
        .map_err(|_| Error::InvalidLength {
            what: "context string",
            expected: crate::MAX_CONTEXT_LEN,
            actual: ctx.len(),
        })?;
    AsRef::<slh_dsa::VerifyingKey<P>>::as_ref(&key)
        .try_verify_with_context(msg, ctx, &sig)
        .map_err(|_| Error::Backend(SELF_CHECK_FAILED))?;
    Ok(sig.to_bytes().to_vec())
}

fn verify_internal<P: slh_dsa::ParameterSet>(
    vk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> Result<()> {
    let key = slh_dsa::VerifyingKey::<P>::try_from(vk).map_err(|_| Error::InvalidPublicKey)?;
    let sig = slh_dsa::Signature::<P>::try_from(sig).map_err(|_| Error::VerificationFailed)?;
    key.try_verify_with_context(msg, ctx, &sig)
        .map_err(|_| Error::VerificationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha2_128s_round_trip_and_rejections() {
        let c = SlhDsa::new(SlhDsaParam::Sha2_128s);
        let (vk, sk) = c.keygen().unwrap();
        assert_eq!(vk.len(), 32);
        assert_eq!(sk.len(), 64);
        assert_eq!(
            &sk[32..],
            &vk[..],
            "the signing key ends with the verifying key"
        );
        let sig = c.sign(&sk, b"message", b"ctx").unwrap();
        assert_eq!(sig.len(), SLH_DSA_128S_SIG_LEN);
        c.verify(&vk, b"message", &sig, b"ctx").unwrap();
        assert_eq!(
            c.verify(&vk, b"messagf", &sig, b"ctx"),
            Err(Error::VerificationFailed)
        );
        assert_eq!(
            c.verify(&vk, b"message", &sig, b"ctz"),
            Err(Error::VerificationFailed)
        );
        let mut bad = sig.clone();
        bad[5000] ^= 1;
        assert_eq!(
            c.verify(&vk, b"message", &bad, b"ctx"),
            Err(Error::VerificationFailed)
        );
        assert_eq!(
            c.verify(&vk, b"message", &sig[1..], b"ctx"),
            Err(Error::VerificationFailed)
        );
        assert_eq!(
            c.verify(&vk[1..], b"message", &sig, b"ctx"),
            Err(Error::InvalidPublicKey)
        );
        assert_eq!(c.sign(&sk[1..], b"m", b""), Err(Error::InvalidSecretKey));
        assert!(matches!(
            c.verify(&vk, b"m", &sig, &[0u8; 256]),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            c.sign_derand(&sk, b"m", b"", Some(&[0u8; 15])),
            Err(Error::InvalidLength { .. })
        ));
        assert!(matches!(
            c.keygen_from_seeds(&[0u8; 15], &[0u8; 16], &[0u8; 16]),
            Err(Error::InvalidLength { .. })
        ));
        // A key whose PK.root does not match its seeds fails the self-check.
        let mut corrupt = sk.to_vec();
        corrupt[63] ^= 1;
        assert_eq!(
            c.sign(&corrupt, b"m", b""),
            Err(Error::Backend(SELF_CHECK_FAILED))
        );
    }

    #[test]
    fn deterministic_variant_and_parameter_tables() {
        let c = SlhDsa::new(SlhDsaParam::Sha2_128s);
        let (vk, sk) = c
            .keygen_from_seeds(&[1u8; 16], &[2u8; 16], &[3u8; 16])
            .unwrap();
        let (vk2, _) = c
            .keygen_from_seeds(&[1u8; 16], &[2u8; 16], &[3u8; 16])
            .unwrap();
        assert_eq!(vk, vk2);
        let a = c.sign_derand(&sk, b"m", b"", None).unwrap();
        c.verify(&vk, b"m", &a, b"").unwrap();
        for p in SlhDsaParam::ALL {
            assert_eq!(SlhDsaParam::from_alg(p.alg()), Some(p));
            assert_eq!(p.verifying_key_len(), 2 * p.n());
            assert_eq!(p.alg().signature_len(), Some(p.signature_len()));
            assert_eq!(p.alg().public_key_len(), Some(p.verifying_key_len()));
        }
        assert_eq!(SlhDsaParam::from_alg(AlgId::MlDsa65), None);
    }

    #[test]
    fn other_parameter_sets_generate_keys_and_reject_forgeries() {
        // Signing in these parameter sets is exercised by the authority suites, which use one
        // each, so the unoptimized test build signs each set only once.
        for p in [
            SlhDsaParam::Sha2_256s,
            SlhDsaParam::Shake128s,
            SlhDsaParam::Shake256s,
        ] {
            let c = SlhDsa::new(p);
            let (vk, sk) = c.keygen().unwrap();
            assert_eq!(
                (vk.len(), sk.len()),
                (p.verifying_key_len(), p.signing_key_len())
            );
            assert_eq!(&sk[2 * p.n()..], &vk[..]);
            let forged = vec![0u8; p.signature_len()];
            assert_eq!(
                c.verify(&vk, b"m", &forged, b""),
                Err(Error::VerificationFailed)
            );
            assert_eq!(
                c.verify(&vk, b"m", &forged[1..], b""),
                Err(Error::VerificationFailed)
            );
        }
    }
}
