// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! RFC 10073 composite ML-DSA with ECDSA P-384, used for operational signatures.
//!
//! # RFC 10073 layer
//!
//! [`OperationalComposite::rfc10073_sign`] and [`OperationalComposite::rfc10073_verify`] are
//! Composite-ML-DSA.Sign and Composite-ML-DSA.Verify of RFC 10073 Section 3 for
//! id-MLDSA65-ECDSA-P384-SHA512 (1.3.6.1.5.5.7.6.46) and id-MLDSA87-ECDSA-P384-SHA512
//! (1.3.6.1.5.5.7.6.49), byte for byte:
//!
//! * the message representative is `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)`,
//!   where `Prefix` is the ASCII string `CompositeAlgorithmSignatures2025`, `Label` is
//!   `COMPSIG-MLDSA65-ECDSA-P384-SHA512` or `COMPSIG-MLDSA87-ECDSA-P384-SHA512`, and `len(ctx)`
//!   is one byte;
//! * ML-DSA signs `M'` with `Label` as its context string (`mldsa_ctx = Label`), and ECDSA P-384
//!   signs `M'` with SHA-384 (ecdsa-with-SHA384);
//! * the signature is `mldsaSig || tradSig` with `tradSig` a DER `Ecdsa-Sig-Value`, the public
//!   key is `mldsaPK || tradPK` with `tradPK` an uncompressed point, and the private key is
//!   `mldsaSeed || tradSK` with `tradSK` an RFC 5915 `ECPrivateKey` (named curve, no public key);
//! * a signature is valid only if both components verify.
//!
//! The tests check this layer against the message representative examples of RFC 10073
//! Appendix D and the test vectors of RFC 10073 Appendix E.
//!
//! # Operational layer
//!
//! [`OperationalComposite::sign`] and [`OperationalComposite::verify`] pass the 128-byte dual
//! digest `D = SHA-512(M) || SHA3-512(M)` to the RFC 10073 layer as its message, so both
//! components sign `M' = Prefix || Label || len(ctx) || ctx || SHA-512(D)`. A collision attack
//! on SHA-512 alone does not give two messages with the same `M'`: the attacker must also match
//! the SHA3-512 half of `D`. A verifier that implements only RFC 10073 checks an operational
//! signature by computing `D` and verifying the signature over it. The [`SignatureScheme`]
//! implementation is the operational layer.
//!
//! RFC 10073 composites are not strongly unforgeable (ECDSA signatures are malleable);
//! consumers detect duplicates by message identity, never by signature bytes.

use abri_core::alg::{ECDSA_P384_SIG_DER_MAX_LEN, ECDSA_P384_VK_LEN};
use abri_core::{Error, Result, SigComponent, Zeroizing};

use crate::ecdsa_p384::{self, EcdsaP384, EC_PRIVATE_KEY_LEN, HEDGE_LEN, SCALAR_LEN};
use crate::labels;
use crate::mldsa::{self, MlDsaEngine, MlDsaLevel, RND_LEN, SEED_LEN};
use crate::prehash::{dual_prehash, sha512};
use crate::scheme::SignatureScheme;
use crate::{check_ctx, os_random};

/// RFC 10073 composite algorithms used for operational signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationalAlg {
    /// id-MLDSA65-ECDSA-P384-SHA512 (Compact and Default profiles).
    MlDsa65EcdsaP384Sha512,
    /// id-MLDSA87-ECDSA-P384-SHA512 (Maximum profile).
    MlDsa87EcdsaP384Sha512,
}

impl OperationalAlg {
    /// Both algorithms.
    pub const ALL: [OperationalAlg; 2] = [
        OperationalAlg::MlDsa65EcdsaP384Sha512,
        OperationalAlg::MlDsa87EcdsaP384Sha512,
    ];

    /// Returns the RFC 10073 label.
    pub const fn label(self) -> &'static str {
        match self {
            OperationalAlg::MlDsa65EcdsaP384Sha512 => labels::COMPSIG_MLDSA65_ECDSA_P384_SHA512,
            OperationalAlg::MlDsa87EcdsaP384Sha512 => labels::COMPSIG_MLDSA87_ECDSA_P384_SHA512,
        }
    }

    /// Returns the object identifier in dotted form.
    pub const fn oid(self) -> &'static str {
        match self {
            OperationalAlg::MlDsa65EcdsaP384Sha512 => labels::OID_MLDSA65_ECDSA_P384_SHA512,
            OperationalAlg::MlDsa87EcdsaP384Sha512 => labels::OID_MLDSA87_ECDSA_P384_SHA512,
        }
    }

    /// Returns the ML-DSA parameter set.
    pub const fn ml_dsa(self) -> MlDsaLevel {
        match self {
            OperationalAlg::MlDsa65EcdsaP384Sha512 => MlDsaLevel::MlDsa65,
            OperationalAlg::MlDsa87EcdsaP384Sha512 => MlDsaLevel::MlDsa87,
        }
    }

    /// Returns the composite public key length: 2,049 or 2,689 bytes.
    pub const fn public_key_len(self) -> usize {
        self.ml_dsa().verifying_key_len() + ECDSA_P384_VK_LEN
    }

    /// Returns the composite private key length: 96 bytes.
    pub const fn secret_key_len(self) -> usize {
        SEED_LEN + EC_PRIVATE_KEY_LEN
    }

    /// Returns the largest composite signature: 3,413 or 4,731 bytes (RFC 10073 Appendix A).
    pub const fn max_signature_len(self) -> usize {
        self.ml_dsa().signature_len() + ECDSA_P384_SIG_DER_MAX_LEN
    }

    /// Returns the RFC 10073 message representative
    /// `M' = Prefix || Label || len(ctx) || ctx || SHA-512(msg)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] for a context longer than 255 bytes.
    pub fn message_representative(self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        message_representative(self.label(), msg, ctx)
    }

    /// Returns the message representative of an operational signature: the RFC
    /// 10073 representative of the dual digest, `Prefix || Label || len(ctx) || ctx ||
    /// SHA-512(SHA-512(msg) || SHA3-512(msg))`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] for a context longer than 255 bytes.
    pub fn operational_message_representative(self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        message_representative(self.label(), &dual_prehash(msg), ctx)
    }
}

/// Builds `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)` (RFC 10073 Section 2.2).
pub(crate) fn message_representative(label: &str, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
    let ctx_len = check_ctx(ctx)?;
    let mut out =
        Vec::with_capacity(labels::RFC10073_PREFIX.len() + label.len() + 1 + ctx.len() + 64);
    out.extend_from_slice(labels::RFC10073_PREFIX);
    out.extend_from_slice(label.as_bytes());
    out.push(ctx_len);
    out.extend_from_slice(ctx);
    out.extend_from_slice(&sha512(msg));
    Ok(out)
}

/// The ML-DSA seed and the P-384 scalar of a composite private key.
type SecretParts = (Zeroizing<[u8; SEED_LEN]>, Zeroizing<[u8; SCALAR_LEN]>);

/// An RFC 10073 composite signer and verifier with a chosen ML-DSA engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OperationalComposite {
    alg: OperationalAlg,
    engine: MlDsaEngine,
}

impl OperationalComposite {
    /// Creates a composite on the primary ML-DSA engine.
    pub const fn new(alg: OperationalAlg) -> Self {
        Self {
            alg,
            engine: MlDsaEngine::Primary,
        }
    }

    /// Creates a composite on the chosen ML-DSA engine.
    pub const fn with_engine(alg: OperationalAlg, engine: MlDsaEngine) -> Self {
        Self { alg, engine }
    }

    /// Returns the algorithm.
    pub const fn alg(&self) -> OperationalAlg {
        self.alg
    }

    /// Returns the ML-DSA engine.
    pub const fn engine(&self) -> MlDsaEngine {
        self.engine
    }

    /// Generates a key pair and returns `(public key, private key)` in RFC 10073 form.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Random`] when randomness is unavailable.
    pub fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let seed = os_random::<SEED_LEN>()?;
        let (_, scalar) = EcdsaP384.keygen()?;
        self.keygen_from_parts(&seed, &scalar)
    }

    /// Builds a key pair from an ML-DSA seed and a 48-byte P-384 scalar.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSecretKey`] for an invalid scalar.
    pub fn keygen_from_parts(
        &self,
        mldsa_seed: &[u8; SEED_LEN],
        ecdsa_scalar: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let ec = ecdsa_p384::encode_ec_private_key(ecdsa_scalar)?;
        let mut sk = Zeroizing::new(Vec::with_capacity(self.alg.secret_key_len()));
        sk.extend_from_slice(mldsa_seed);
        sk.extend_from_slice(&ec[..]);
        let pk = self.public_key(&sk)?;
        Ok((pk, sk))
    }

    /// Derives the public key `mldsaPK || tradPK` from a private key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSecretKey`] for a malformed private key.
    pub fn public_key(&self, sk: &[u8]) -> Result<Vec<u8>> {
        let (seed, scalar) = split_secret_key(sk)?;
        let mut pk = mldsa::vk_from_seed(self.alg.ml_dsa(), self.engine, &seed)?;
        pk.extend_from_slice(&EcdsaP384::verifying_key(&scalar[..])?);
        Ok(pk)
    }

    /// Makes an operational signature: RFC 10073 Composite-ML-DSA.Sign over the
    /// dual digest `SHA-512(msg) || SHA3-512(msg)`, with hedged components.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSecretKey`] for a malformed key, [`Error::InvalidLength`] for a
    /// context longer than 255 bytes, [`Error::Random`] when randomness is unavailable and
    /// [`Error::Backend`] when a self-check or the twin engines fail.
    pub fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        self.rfc10073_sign(sk, &dual_prehash(msg), ctx)
    }

    /// Makes an operational signature with caller-chosen ML-DSA randomness and ECDSA nonce
    /// entropy (empty entropy gives deterministic RFC 6979). Intended for tests and canaries.
    ///
    /// # Errors
    ///
    /// As for [`OperationalComposite::sign`].
    pub fn sign_derand(
        &self,
        sk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        mldsa_rnd: &[u8; RND_LEN],
        ecdsa_entropy: &[u8],
    ) -> Result<Vec<u8>> {
        self.rfc10073_sign_derand(sk, &dual_prehash(msg), ctx, mldsa_rnd, ecdsa_entropy)
    }

    /// Verifies an operational signature: RFC 10073 Composite-ML-DSA.Verify over
    /// the dual digest `SHA-512(msg) || SHA3-512(msg)`. Valid only if both components verify.
    ///
    /// # Errors
    ///
    /// Returns [`Error::VerificationFailed`] for an invalid or malformed signature,
    /// [`Error::InvalidPublicKey`] for a malformed public key, [`Error::InvalidLength`] for a
    /// context longer than 255 bytes, and [`Error::Backend`] when the twin engines disagree.
    pub fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<()> {
        self.rfc10073_verify(pk, &dual_prehash(msg), sig, ctx)
    }

    /// RFC 10073 Composite-ML-DSA.Sign(sk, M, ctx) over `msg` itself, with hedged components.
    /// Operational signatures use [`OperationalComposite::sign`] instead.
    ///
    /// # Errors
    ///
    /// As for [`OperationalComposite::sign`].
    pub fn rfc10073_sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        let rnd = os_random::<RND_LEN>()?;
        let entropy = os_random::<HEDGE_LEN>()?;
        self.rfc10073_sign_derand(sk, msg, ctx, &rnd, &entropy[..])
    }

    /// RFC 10073 Composite-ML-DSA.Sign with caller-chosen ML-DSA randomness and ECDSA nonce
    /// entropy. Intended for tests and canaries.
    ///
    /// # Errors
    ///
    /// As for [`OperationalComposite::sign`].
    pub fn rfc10073_sign_derand(
        &self,
        sk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        mldsa_rnd: &[u8; RND_LEN],
        ecdsa_entropy: &[u8],
    ) -> Result<Vec<u8>> {
        let m_prime = self.alg.message_representative(msg, ctx)?;
        let (seed, scalar) = split_secret_key(sk)?;
        let label = self.alg.label().as_bytes();
        let mut sig = mldsa::sign_with_rnd(
            self.alg.ml_dsa(),
            self.engine,
            &seed,
            &m_prime,
            label,
            mldsa_rnd,
        )?;
        sig.extend_from_slice(&ecdsa_p384::sign_message(
            &scalar[..],
            &m_prime,
            ecdsa_entropy,
        )?);
        Ok(sig)
    }

    /// RFC 10073 Composite-ML-DSA.Verify(pk, M, s, ctx) over `msg` itself: valid only if both
    /// components verify. Operational signatures use [`OperationalComposite::verify`] instead.
    ///
    /// # Errors
    ///
    /// As for [`OperationalComposite::verify`].
    pub fn rfc10073_verify(&self, pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<()> {
        check_ctx(ctx)?;
        let (ml_pk, ec_pk) = self.split_public_key(pk)?;
        let (ml_sig, ec_sig) = self.split_signature(sig)?;
        let m_prime = self.alg.message_representative(msg, ctx)?;
        let label = self.alg.label().as_bytes();
        // Both components are always checked; the signature is valid only if both verify.
        let ml = mldsa::verify(
            self.alg.ml_dsa(),
            self.engine,
            ml_pk,
            &m_prime,
            label,
            ml_sig,
        );
        let ec = ecdsa_p384::verify_message(ec_pk, &m_prime, ec_sig);
        ml.and(ec)
    }

    /// Splits a public key into `(mldsaPK, tradPK)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidPublicKey`] when the length is wrong.
    pub fn split_public_key<'a>(&self, pk: &'a [u8]) -> Result<(&'a [u8], &'a [u8])> {
        if pk.len() != self.alg.public_key_len() {
            return Err(Error::InvalidPublicKey);
        }
        Ok(pk.split_at(self.alg.ml_dsa().verifying_key_len()))
    }

    /// Splits a signature into `(mldsaSig, tradSig)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::VerificationFailed`] when the length is impossible.
    pub fn split_signature<'a>(&self, sig: &'a [u8]) -> Result<(&'a [u8], &'a [u8])> {
        let ml_len = self.alg.ml_dsa().signature_len();
        if sig.len() <= ml_len || sig.len() > self.alg.max_signature_len() {
            return Err(Error::VerificationFailed);
        }
        Ok(sig.split_at(ml_len))
    }
}

/// The operational layer: signs and verifies over the dual digest.
impl SignatureScheme for OperationalComposite {
    fn name(&self) -> &'static str {
        self.alg.label()
    }

    fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        OperationalComposite::keygen(self)
    }

    fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        OperationalComposite::sign(self, sk, msg, ctx)
    }

    fn verify(&self, vk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<()> {
        OperationalComposite::verify(self, vk, msg, sig, ctx)
    }
}

/// Splits `mldsaSeed || ECPrivateKey` into the seed and the scalar.
fn split_secret_key(sk: &[u8]) -> Result<SecretParts> {
    if sk.len() != SEED_LEN + EC_PRIVATE_KEY_LEN {
        return Err(Error::InvalidSecretKey);
    }
    let seed = mldsa::seed_from(&sk[..SEED_LEN])?;
    let scalar = ecdsa_p384::decode_ec_private_key(&sk[SEED_LEN..])?;
    Ok((seed, scalar))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prehash::sha3_512;
    use crate::test_util::hex;

    // RFC 10073 Appendix D: M = 00 01 ... 09 under the label of id-MLDSA65-ECDSA-P256-SHA512.
    const APPENDIX_D_LABEL: &str = "COMPSIG-MLDSA65-ECDSA-P256-SHA512";
    const APPENDIX_D_NO_CTX: &str =
        "436f6d706f73697465416c676f726974686d5369676e6174757265733230323\
        5434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132\
        000f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f2\
        02f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533";
    const APPENDIX_D_CTX: &str = "436f6d706f73697465416c676f726974686d5369676e6174757265733230323\
        5434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132\
        0808130612051626230f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c\
        3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d85\
        4c342f903533";

    #[test]
    fn message_representative_matches_rfc10073_appendix_d() {
        let m = hex("00010203040506070809");
        assert_eq!(
            message_representative(APPENDIX_D_LABEL, &m, b"").unwrap(),
            hex(APPENDIX_D_NO_CTX)
        );
        let ctx = hex("0813061205162623");
        assert_eq!(
            message_representative(APPENDIX_D_LABEL, &m, &ctx).unwrap(),
            hex(APPENDIX_D_CTX)
        );
        assert!(matches!(
            message_representative(APPENDIX_D_LABEL, &m, &[0u8; 256]),
            Err(Error::InvalidLength { .. })
        ));
    }

    #[test]
    fn operational_representative_is_rfc10073_over_the_dual_digest() {
        for alg in OperationalAlg::ALL {
            let msg = b"payment instruction";
            let ctx = b"api";
            // Built by hand: Prefix || Label || len(ctx) || ctx || SHA-512(SHA-512(M) || SHA3-512(M)).
            let mut d = sha512(msg).to_vec();
            d.extend_from_slice(&sha3_512(msg));
            assert_eq!(d.len(), 128);
            let mut expected =
                hex("436F6D706F73697465416C676F726974686D5369676E61747572657332303235");
            expected.extend_from_slice(alg.label().as_bytes());
            expected.push(3);
            expected.extend_from_slice(ctx);
            expected.extend_from_slice(&sha512(&d));
            assert_eq!(
                alg.operational_message_representative(msg, ctx).unwrap(),
                expected
            );
            assert_eq!(alg.message_representative(&d, ctx).unwrap(), expected);
            assert_ne!(alg.message_representative(msg, ctx).unwrap(), expected);
        }
    }

    #[test]
    fn algorithm_tables() {
        let a = OperationalAlg::MlDsa65EcdsaP384Sha512;
        let b = OperationalAlg::MlDsa87EcdsaP384Sha512;
        assert_eq!(
            (
                a.public_key_len(),
                a.secret_key_len(),
                a.max_signature_len()
            ),
            (2049, 96, 3413)
        );
        assert_eq!(
            (
                b.public_key_len(),
                b.secret_key_len(),
                b.max_signature_len()
            ),
            (2689, 96, 4731)
        );
        assert_eq!(
            (a.label(), a.oid()),
            ("COMPSIG-MLDSA65-ECDSA-P384-SHA512", "1.3.6.1.5.5.7.6.46")
        );
        assert_eq!(
            (b.label(), b.oid()),
            ("COMPSIG-MLDSA87-ECDSA-P384-SHA512", "1.3.6.1.5.5.7.6.49")
        );
        assert_eq!(
            (a.ml_dsa(), b.ml_dsa()),
            (MlDsaLevel::MlDsa65, MlDsaLevel::MlDsa87)
        );
        let m = a.message_representative(b"x", b"").unwrap();
        assert_eq!(&m[..32], labels::RFC10073_PREFIX);
        assert_eq!(&m[32..32 + a.label().len()], a.label().as_bytes());
        assert_ne!(m, b.message_representative(b"x", b"").unwrap());
        let c = OperationalComposite::with_engine(b, MlDsaEngine::Twin);
        assert_eq!((c.alg(), c.engine()), (b, MlDsaEngine::Twin));
        assert_eq!(
            SignatureScheme::name(&c),
            "COMPSIG-MLDSA87-ECDSA-P384-SHA512"
        );
    }

    #[test]
    fn keys_from_parts_and_malformed_private_keys() {
        let c = OperationalComposite::new(OperationalAlg::MlDsa65EcdsaP384Sha512);
        let (pk, sk) = c.keygen_from_parts(&[9u8; 32], &[3u8; 48]).unwrap();
        assert_eq!(c.keygen_from_parts(&[9u8; 32], &[3u8; 48]).unwrap().0, pk);
        assert_eq!(&sk[..32], &[9u8; 32]);
        assert_eq!(&sk[32..39], &[0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30]);
        assert_eq!(c.public_key(&sk).unwrap(), pk);
        assert_eq!(
            c.keygen_from_parts(&[9u8; 32], &[0u8; 48]).err(),
            Some(Error::InvalidSecretKey)
        );
        let (pk, sk) = c.keygen().unwrap();
        assert_eq!(c.public_key(&sk).unwrap(), pk);
        assert_eq!(c.sign(&sk[1..], b"m", b""), Err(Error::InvalidSecretKey));
        let mut bad = sk.to_vec();
        bad[33] ^= 1;
        assert_eq!(c.sign(&bad, b"m", b""), Err(Error::InvalidSecretKey));
        assert_eq!(
            c.verify(&pk[1..], b"m", &[0u8; 3400], b""),
            Err(Error::InvalidPublicKey)
        );
        assert_eq!(
            c.split_signature(&[0u8; 3309]),
            Err(Error::VerificationFailed)
        );
        assert_eq!(
            c.split_signature(&[0u8; 3414]),
            Err(Error::VerificationFailed)
        );
    }

    #[test]
    fn derandomized_operational_signatures_are_reproducible() {
        let c = OperationalComposite::new(OperationalAlg::MlDsa65EcdsaP384Sha512);
        let (pk, sk) = c.keygen_from_parts(&[1u8; 32], &[2u8; 48]).unwrap();
        let a = c.sign_derand(&sk, b"m", b"c", &[5u8; 32], b"").unwrap();
        assert_eq!(c.sign_derand(&sk, b"m", b"c", &[5u8; 32], b"").unwrap(), a);
        c.verify(&pk, b"m", &a, b"c").unwrap();
        assert_eq!(
            c.rfc10073_sign_derand(&sk, &dual_prehash(b"m"), b"c", &[5u8; 32], b"")
                .unwrap(),
            a
        );
        assert_ne!(c.sign_derand(&sk, b"m", b"c", &[6u8; 32], b"").unwrap(), a);
        assert_ne!(c.sign_derand(&sk, b"m", b"c", &[5u8; 32], b"e").unwrap(), a);
    }
}
