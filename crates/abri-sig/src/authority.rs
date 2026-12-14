// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Authority composite: ML-DSA, SLH-DSA and ECDSA P-384 over a dual pre-hash.
//!
//! Authority keys sign key events, delegations, advisories, checkpoints and evidence. All three
//! components sign the same message representative
//!
//! `M' = "ABRI-AUTH-v1" || Label || len(ctx) || ctx || SHA-512(M) || SHA3-512(M)`
//!
//! in the RFC 10073 pattern: ML-DSA and SLH-DSA receive the suite label as their context string
//! and ECDSA P-384 signs `M'` with SHA-384. A signature is valid only if all three components
//! verify. The dual pre-hash collides only if SHA-512 and SHA3-512 both collide, so the
//! composite stays EUF-CMA while one component is EUF-CMA and one pre-hash holds; with SLH-DSA
//! in every suite, authority signatures survive a simultaneous lattice and elliptic-curve break.
//!
//! The encodings put the fixed-length components first and the variable-length DER ECDSA
//! signature last, so they need no length prefixes: the signature is
//! `mldsaSig || slhSig || ecdsaSig` (at most 11,269 bytes in the Default suite), the public key
//! `mldsaPK || slhPK || ecdsaPK` and the private key `mldsaSeed || slhSK || ecdsaSK`, where
//! `ecdsaSK` is the 64-byte RFC 5915 ECPrivateKey used by RFC 10073.
//!
//! [`AuthorityComposite::new`] uses the twin ML-DSA engine, because authority operations are
//! low-rate and always checked by two engines.

use abri_core::alg::{ECDSA_P384_SIG_DER_MAX_LEN, ECDSA_P384_VK_LEN};
use abri_core::{AlgId, Error, Result, SigComponent, Zeroizing};

use crate::ecdsa_p384::{self, EcdsaP384, EC_PRIVATE_KEY_LEN, HEDGE_LEN, SCALAR_LEN};
use crate::labels;
use crate::mldsa::{self, MlDsaEngine, MlDsaLevel, RND_LEN, SEED_LEN};
use crate::prehash::dual_prehash;
use crate::scheme::SignatureScheme;
use crate::slhdsa::{SlhDsa, SlhDsaParam};
use crate::{check_ctx, os_random};

/// Authority composite suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthoritySuite {
    /// ML-DSA-65, ECDSA P-384 and SLH-DSA-SHA2-128s (Compact and Default profiles).
    MlDsa65P384Sha2_128s,
    /// ML-DSA-65, ECDSA P-384 and SLH-DSA-SHAKE-128s (Default lifeboats).
    MlDsa65P384Shake128s,
    /// ML-DSA-87, ECDSA P-384 and SLH-DSA-SHA2-256s (Maximum profile).
    MlDsa87P384Sha2_256s,
    /// ML-DSA-87, ECDSA P-384 and SLH-DSA-SHAKE-256s (Maximum lifeboats).
    MlDsa87P384Shake256s,
}

impl AuthoritySuite {
    /// Every suite.
    pub const ALL: [AuthoritySuite; 4] = [
        AuthoritySuite::MlDsa65P384Sha2_128s,
        AuthoritySuite::MlDsa65P384Shake128s,
        AuthoritySuite::MlDsa87P384Sha2_256s,
        AuthoritySuite::MlDsa87P384Shake256s,
    ];

    /// Returns the suite label bound into `M'` and passed as the ML-DSA and SLH-DSA context.
    pub const fn label(self) -> &'static str {
        match self {
            AuthoritySuite::MlDsa65P384Sha2_128s => labels::AUTH_MLDSA65_P384_SHA2_128S,
            AuthoritySuite::MlDsa65P384Shake128s => labels::AUTH_MLDSA65_P384_SHAKE_128S,
            AuthoritySuite::MlDsa87P384Sha2_256s => labels::AUTH_MLDSA87_P384_SHA2_256S,
            AuthoritySuite::MlDsa87P384Shake256s => labels::AUTH_MLDSA87_P384_SHAKE_256S,
        }
    }

    /// Returns the ML-DSA parameter set.
    pub const fn ml_dsa(self) -> MlDsaLevel {
        match self {
            AuthoritySuite::MlDsa65P384Sha2_128s | AuthoritySuite::MlDsa65P384Shake128s => {
                MlDsaLevel::MlDsa65
            }
            AuthoritySuite::MlDsa87P384Sha2_256s | AuthoritySuite::MlDsa87P384Shake256s => {
                MlDsaLevel::MlDsa87
            }
        }
    }

    /// Returns the SLH-DSA parameter set.
    pub const fn slh_dsa(self) -> SlhDsaParam {
        match self {
            AuthoritySuite::MlDsa65P384Sha2_128s => SlhDsaParam::Sha2_128s,
            AuthoritySuite::MlDsa65P384Shake128s => SlhDsaParam::Shake128s,
            AuthoritySuite::MlDsa87P384Sha2_256s => SlhDsaParam::Sha2_256s,
            AuthoritySuite::MlDsa87P384Shake256s => SlhDsaParam::Shake256s,
        }
    }

    /// Returns the component algorithms in encoding order.
    pub const fn components(self) -> [AlgId; 3] {
        [self.ml_dsa().alg(), self.slh_dsa().alg(), AlgId::EcdsaP384]
    }

    /// Returns the public key length.
    pub const fn public_key_len(self) -> usize {
        self.ml_dsa().verifying_key_len() + self.slh_dsa().verifying_key_len() + ECDSA_P384_VK_LEN
    }

    /// Returns the private key length.
    pub const fn secret_key_len(self) -> usize {
        SEED_LEN + self.slh_dsa().signing_key_len() + EC_PRIVATE_KEY_LEN
    }

    /// Returns the largest signature: 11,269 bytes for ML-DSA-65 with a 128s parameter set and
    /// 34,523 bytes for ML-DSA-87 with a 256s parameter set.
    pub const fn max_signature_len(self) -> usize {
        self.ml_dsa().signature_len() + self.slh_dsa().signature_len() + ECDSA_P384_SIG_DER_MAX_LEN
    }

    /// Returns `M' = "ABRI-AUTH-v1" || Label || len(ctx) || ctx || SHA-512(M) || SHA3-512(M)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] for a context longer than 255 bytes.
    pub fn message_representative(self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        let ctx_len = check_ctx(ctx)?;
        let label = self.label();
        let mut out =
            Vec::with_capacity(labels::AUTH_PREFIX.len() + label.len() + 1 + ctx.len() + 128);
        out.extend_from_slice(labels::AUTH_PREFIX.as_bytes());
        out.extend_from_slice(label.as_bytes());
        out.push(ctx_len);
        out.extend_from_slice(ctx);
        out.extend_from_slice(&dual_prehash(msg));
        Ok(out)
    }
}

/// The three parts of an authority public key or signature, in encoding order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthorityParts<'a> {
    /// The ML-DSA part.
    pub ml_dsa: &'a [u8],
    /// The SLH-DSA part.
    pub slh_dsa: &'a [u8],
    /// The ECDSA P-384 part.
    pub ecdsa: &'a [u8],
}

/// An authority composite signer and verifier with a chosen ML-DSA engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuthorityComposite {
    suite: AuthoritySuite,
    engine: MlDsaEngine,
}

impl AuthorityComposite {
    /// Creates a composite on the twin ML-DSA engine.
    pub const fn new(suite: AuthoritySuite) -> Self {
        Self {
            suite,
            engine: MlDsaEngine::Twin,
        }
    }

    /// Creates a composite on the chosen ML-DSA engine.
    pub const fn with_engine(suite: AuthoritySuite, engine: MlDsaEngine) -> Self {
        Self { suite, engine }
    }

    /// Returns the suite.
    pub const fn suite(&self) -> AuthoritySuite {
        self.suite
    }

    /// Returns the ML-DSA engine.
    pub const fn engine(&self) -> MlDsaEngine {
        self.engine
    }

    fn slh(&self) -> SlhDsa {
        SlhDsa::new(self.suite.slh_dsa())
    }

    /// Generates a key pair and returns `(public key, private key)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Random`] when randomness is unavailable.
    pub fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let seed = os_random::<SEED_LEN>()?;
        let (_, slh_sk) = SigComponent::keygen(&self.slh())?;
        let (_, scalar) = SigComponent::keygen(&EcdsaP384)?;
        self.keygen_from_parts(&seed, &slh_sk, &scalar)
    }

    /// Builds a key pair from an ML-DSA seed, an SLH-DSA signing key and a P-384 scalar.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSecretKey`] when a part is malformed.
    pub fn keygen_from_parts(
        &self,
        mldsa_seed: &[u8; SEED_LEN],
        slh_dsa_sk: &[u8],
        ecdsa_scalar: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        if slh_dsa_sk.len() != self.suite.slh_dsa().signing_key_len() {
            return Err(Error::InvalidSecretKey);
        }
        let ec = ecdsa_p384::encode_ec_private_key(ecdsa_scalar)?;
        let mut sk = Zeroizing::new(Vec::with_capacity(self.suite.secret_key_len()));
        sk.extend_from_slice(mldsa_seed);
        sk.extend_from_slice(slh_dsa_sk);
        sk.extend_from_slice(&ec[..]);
        let pk = self.public_key(&sk)?;
        Ok((pk, sk))
    }

    /// Derives the public key from a private key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSecretKey`] for a malformed private key.
    pub fn public_key(&self, sk: &[u8]) -> Result<Vec<u8>> {
        let (seed, slh_sk, scalar) = self.split_secret_key(sk)?;
        let n = self.suite.slh_dsa().n();
        let mut pk = mldsa::vk_from_seed(self.suite.ml_dsa(), self.engine, &seed)?;
        pk.extend_from_slice(&slh_sk[2 * n..]);
        pk.extend_from_slice(&EcdsaP384::verifying_key(&scalar[..])?);
        Ok(pk)
    }

    /// Signs `msg` under `ctx` with all three components, each hedged with fresh randomness.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSecretKey`] for a malformed key, [`Error::InvalidLength`] for a
    /// context longer than 255 bytes and [`Error::Backend`] when a self-check or the twin fails.
    pub fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        let rnd = os_random::<RND_LEN>()?;
        let slh_rand = os_random::<32>()?;
        let entropy = os_random::<HEDGE_LEN>()?;
        let n = self.suite.slh_dsa().n();
        self.sign_derand(sk, msg, ctx, &rnd, Some(&slh_rand[..n]), &entropy[..])
    }

    /// Signs with caller-chosen randomness for every component. Intended for tests and
    /// canaries.
    ///
    /// # Errors
    ///
    /// As for [`AuthorityComposite::sign`].
    pub fn sign_derand(
        &self,
        sk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        mldsa_rnd: &[u8; RND_LEN],
        slh_opt_rand: Option<&[u8]>,
        ecdsa_entropy: &[u8],
    ) -> Result<Vec<u8>> {
        let m_prime = self.suite.message_representative(msg, ctx)?;
        let (seed, slh_sk, scalar) = self.split_secret_key(sk)?;
        let label = self.suite.label().as_bytes();
        let mut sig = mldsa::sign_with_rnd(
            self.suite.ml_dsa(),
            self.engine,
            &seed,
            &m_prime,
            label,
            mldsa_rnd,
        )?;
        sig.extend_from_slice(
            &self
                .slh()
                .sign_derand(slh_sk, &m_prime, label, slh_opt_rand)?,
        );
        sig.extend_from_slice(&ecdsa_p384::sign_message(
            &scalar[..],
            &m_prime,
            ecdsa_entropy,
        )?);
        Ok(sig)
    }

    /// Verifies a signature: valid only if all three components verify.
    ///
    /// # Errors
    ///
    /// Returns [`Error::VerificationFailed`] for an invalid or malformed signature,
    /// [`Error::InvalidPublicKey`] for a malformed public key and [`Error::InvalidLength`] for a
    /// context longer than 255 bytes.
    pub fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<()> {
        check_ctx(ctx)?;
        let keys = self.split_public_key(pk)?;
        let parts = self.split_signature(sig)?;
        let m_prime = self.suite.message_representative(msg, ctx)?;
        let label = self.suite.label().as_bytes();
        let ml = mldsa::verify(
            self.suite.ml_dsa(),
            self.engine,
            keys.ml_dsa,
            &m_prime,
            label,
            parts.ml_dsa,
        );
        let slh = SigComponent::verify(&self.slh(), keys.slh_dsa, &m_prime, parts.slh_dsa, label);
        let ec = ecdsa_p384::verify_message(keys.ecdsa, &m_prime, parts.ecdsa);
        ml.and(slh).and(ec)
    }

    /// Splits a public key into its three parts.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPublicKey`] when the length is wrong.
    pub fn split_public_key<'a>(&self, pk: &'a [u8]) -> Result<AuthorityParts<'a>> {
        if pk.len() != self.suite.public_key_len() {
            return Err(Error::InvalidPublicKey);
        }
        let (ml_dsa, rest) = pk.split_at(self.suite.ml_dsa().verifying_key_len());
        let (slh_dsa, ecdsa) = rest.split_at(self.suite.slh_dsa().verifying_key_len());
        Ok(AuthorityParts {
            ml_dsa,
            slh_dsa,
            ecdsa,
        })
    }

    /// Splits a signature into its three parts.
    ///
    /// # Errors
    ///
    /// Returns [`Error::VerificationFailed`] when the length is impossible.
    pub fn split_signature<'a>(&self, sig: &'a [u8]) -> Result<AuthorityParts<'a>> {
        let fixed = self.suite.ml_dsa().signature_len() + self.suite.slh_dsa().signature_len();
        if sig.len() <= fixed || sig.len() > self.suite.max_signature_len() {
            return Err(Error::VerificationFailed);
        }
        let (ml_dsa, rest) = sig.split_at(self.suite.ml_dsa().signature_len());
        let (slh_dsa, ecdsa) = rest.split_at(self.suite.slh_dsa().signature_len());
        Ok(AuthorityParts {
            ml_dsa,
            slh_dsa,
            ecdsa,
        })
    }

    /// Splits a private key into the ML-DSA seed, the SLH-DSA signing key and the P-384 scalar.
    #[allow(clippy::type_complexity)]
    fn split_secret_key<'a>(
        &self,
        sk: &'a [u8],
    ) -> Result<(
        Zeroizing<[u8; SEED_LEN]>,
        &'a [u8],
        Zeroizing<[u8; SCALAR_LEN]>,
    )> {
        if sk.len() != self.suite.secret_key_len() {
            return Err(Error::InvalidSecretKey);
        }
        let slh_end = SEED_LEN + self.suite.slh_dsa().signing_key_len();
        let seed = mldsa::seed_from(&sk[..SEED_LEN])?;
        let scalar = ecdsa_p384::decode_ec_private_key(&sk[slh_end..])?;
        Ok((seed, &sk[SEED_LEN..slh_end], scalar))
    }
}

impl SignatureScheme for AuthorityComposite {
    fn name(&self) -> &'static str {
        self.suite.label()
    }

    fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        AuthorityComposite::keygen(self)
    }

    fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        AuthorityComposite::sign(self, sk, msg, ctx)
    }

    fn verify(&self, vk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<()> {
        AuthorityComposite::verify(self, vk, msg, sig, ctx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prehash::{sha3_512, sha512};

    #[test]
    fn suite_tables_and_sizes() {
        let d = AuthoritySuite::MlDsa65P384Sha2_128s;
        assert_eq!(
            d.max_signature_len(),
            11_269,
            "brief: Default authority signature size"
        );
        assert_eq!(d.public_key_len(), 1952 + 32 + 97);
        assert_eq!(d.secret_key_len(), 32 + 64 + 64);
        let m = AuthoritySuite::MlDsa87P384Sha2_256s;
        assert_eq!(m.max_signature_len(), 4627 + 29_792 + 104);
        assert_eq!(m.public_key_len(), 2592 + 64 + 97);
        assert_eq!(m.secret_key_len(), 32 + 128 + 64);
        for s in AuthoritySuite::ALL {
            assert_eq!(s.components()[2], AlgId::EcdsaP384);
            assert!(abri_core::labels::is_well_formed(s.label()));
        }
    }

    #[test]
    fn message_representative_layout() {
        let s = AuthoritySuite::MlDsa65P384Shake128s;
        let m = s.message_representative(b"event", b"ctx").unwrap();
        let mut expected = b"ABRI-AUTH-v1".to_vec();
        expected.extend_from_slice(s.label().as_bytes());
        expected.push(3);
        expected.extend_from_slice(b"ctx");
        expected.extend_from_slice(&sha512(b"event"));
        expected.extend_from_slice(&sha3_512(b"event"));
        assert_eq!(m, expected);
        for other in AuthoritySuite::ALL {
            if other != s {
                assert_ne!(other.message_representative(b"event", b"ctx").unwrap(), m);
            }
        }
        assert!(matches!(
            s.message_representative(b"e", &[0u8; 256]),
            Err(Error::InvalidLength { .. })
        ));
    }
}
