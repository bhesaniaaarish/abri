// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Authority-composite keys of the facade: advisory issuers, content signers and endorsers that
//! keep working after a lattice or elliptic-curve break.
//!
//! An [`AuthorityKey`] is a three-component authority composite of `abri-sig` (ML-DSA, SLH-DSA
//! and ECDSA P-384, all of which must verify), so every signature it makes carries a hash-based
//! component. Its public half, [`AuthorityPublic`], is what verifiers hold; it implements
//! [`abri_policy::IssuerKey`], so a set of them forms an [`abri_policy::IssuerQuorum`] for
//! advisories, and it names its signer in a signed record header exactly like an operational
//! bundle does (`digest2("ABRI-SIGNER-ID-v1", [tag, verifying key])`, with the tags 16 to 19 of
//! the four authority suites).
//!
//! With a trust anchor ([`crate::TrustAnchor`]), an authority key is accepted as an advisory
//! issuer only while it is an active advisory-issuer delegation of the certified key event log,
//! and as a content signer or endorser only while it is an active delegation with the scope
//! `ABRI-SCOPE-SIGNER-v1`.

use abri_core::{digest2, AlgId, Decoder, Encoder, SecretEncoder, Zeroizing};
use abri_policy::{IssuerKey, Profile};
use abri_sig::{AuthorityComposite, AuthoritySuite};

use crate::error::{Error, Result};
use crate::password::PasswordParams;

const PUBLIC_VERSION: u8 = 1;
const SECRET_VERSION: u8 = 1;
const FILE_MAGIC: &[u8; 8] = b"ABRIAK01";

/// Returns the one-byte code of an authority suite (1 to 4), as encoded in public keys and log
/// files.
pub(crate) fn suite_code(suite: AuthoritySuite) -> u8 {
    suite_tag(suite)
}

/// Returns the authority suite of a one-byte code.
pub(crate) fn suite_from_code(code: u8) -> Result<AuthoritySuite> {
    suite_from_tag(code)
}

fn suite_tag(suite: AuthoritySuite) -> u8 {
    match suite {
        AuthoritySuite::MlDsa65P384Sha2_128s => 1,
        AuthoritySuite::MlDsa65P384Shake128s => 2,
        AuthoritySuite::MlDsa87P384Sha2_256s => 3,
        AuthoritySuite::MlDsa87P384Shake256s => 4,
    }
}

fn suite_from_tag(tag: u8) -> Result<AuthoritySuite> {
    match tag {
        1 => Ok(AuthoritySuite::MlDsa65P384Sha2_128s),
        2 => Ok(AuthoritySuite::MlDsa65P384Shake128s),
        3 => Ok(AuthoritySuite::MlDsa87P384Sha2_256s),
        4 => Ok(AuthoritySuite::MlDsa87P384Shake256s),
        _ => Err(Error::Format("unknown authority suite")),
    }
}

/// Signer key identifier tag of an authority suite in a signed record header: 16 to 19, beside
/// the operational tags 1 and 2.
pub(crate) fn signer_tag(suite: AuthoritySuite) -> u8 {
    15 + suite_tag(suite)
}

/// Returns the suite of authority keys for `profile`: ML-DSA-87, P-384 and SLH-DSA-SHA2-256s for
/// Maximum, ML-DSA-65, P-384 and SLH-DSA-SHA2-128s otherwise.
pub fn suite_for(profile: Profile) -> AuthoritySuite {
    if profile == Profile::Maximum {
        AuthoritySuite::MlDsa87P384Sha2_256s
    } else {
        AuthoritySuite::MlDsa65P384Sha2_128s
    }
}

/// The public half of an authority-composite key.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthorityPublic {
    suite: AuthoritySuite,
    vk: Vec<u8>,
}

impl core::fmt::Debug for AuthorityPublic {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthorityPublic")
            .field("suite", &self.suite)
            .field("fingerprint", &crate::hex(&self.fingerprint()[..16]))
            .finish()
    }
}

impl AuthorityPublic {
    /// Creates a public key of `suite` from its encoding `vk`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when the length does not match the suite.
    pub fn new(suite: AuthoritySuite, vk: Vec<u8>) -> Result<Self> {
        AuthorityComposite::new(suite)
            .split_public_key(&vk)
            .map_err(|_| Error::Format("authority public key length"))?;
        Ok(Self { suite, vk })
    }

    /// Returns the suite.
    pub fn suite(&self) -> AuthoritySuite {
        self.suite
    }

    /// Returns the verifying key, as delegated in a key event log.
    pub fn key(&self) -> &[u8] {
        &self.vk
    }

    /// Returns the component algorithms: ML-DSA, SLH-DSA and ECDSA P-384.
    pub fn algs(&self) -> Vec<AlgId> {
        self.suite.components().to_vec()
    }

    /// Returns the signer key identifier that a record signed by this key names in its header.
    pub fn signer_id(&self) -> [u8; 64] {
        digest2(
            crate::labels::SIGNER_ID,
            &[&[signer_tag(self.suite)], &self.vk],
        )
    }

    /// Returns the 64-byte fingerprint `digest2("ABRI-AUTHORITY-FP-v1", [encoding])`.
    pub fn fingerprint(&self) -> [u8; 64] {
        digest2(crate::labels::AUTHORITY_FP, &[&self.to_bytes()])
    }

    /// Verifies an authority-composite signature (every component must verify) over `msg` under
    /// the context `ctx`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::BadSignature`] when the signature does not verify.
    pub fn verify(&self, msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<()> {
        AuthorityComposite::new(self.suite)
            .verify(&self.vk, msg, sig, ctx)
            .map_err(|_| Error::BadSignature)
    }

    /// Like [`AuthorityPublic::verify`], on the ML-DSA engine that the engine selected under its
    /// policy ([`crate::select::authority_engine`]).
    pub(crate) fn verify_with_engine(
        &self,
        engine: abri_sig::MlDsaEngine,
        msg: &[u8],
        sig: &[u8],
        ctx: &[u8],
    ) -> Result<()> {
        AuthorityComposite::with_engine(self.suite, engine)
            .verify(&self.vk, msg, sig, ctx)
            .map_err(|_| Error::BadSignature)
    }

    /// Encodes the key: `u8 version (1) || u8 suite || bytes(vk)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = Encoder::with_capacity(2 + 4 + self.vk.len());
        e.put_u8(PUBLIC_VERSION)
            .put_u8(suite_tag(self.suite))
            .put_bytes(&self.vk);
        e.finish()
    }

    /// Decodes the output of [`AuthorityPublic::to_bytes`] strictly.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed encoding or a key of the wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        if d.get_u8()? != PUBLIC_VERSION {
            return Err(Error::Format("unknown authority key version"));
        }
        let suite = suite_from_tag(d.get_u8()?)?;
        let vk = d.get_bytes()?.to_vec();
        d.end()?;
        Self::new(suite, vk)
    }
}

impl IssuerKey for AuthorityPublic {
    fn algs(&self) -> Vec<AlgId> {
        AuthorityPublic::algs(self)
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        AuthorityPublic::verify(self, message, signature, crate::engine::ADVISORY_CONTEXT).is_ok()
    }

    fn verifying_key(&self) -> Vec<u8> {
        self.vk.clone()
    }
}

/// An authority-composite signing key.
pub struct AuthorityKey {
    public: AuthorityPublic,
    sk: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for AuthorityKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthorityKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl AuthorityKey {
    /// Generates a key of `suite`.
    ///
    /// # Errors
    ///
    /// Returns an error when key generation fails.
    pub fn generate(suite: AuthoritySuite) -> Result<Self> {
        let (vk, sk) = AuthorityComposite::new(suite).keygen()?;
        Ok(Self {
            public: AuthorityPublic { suite, vk },
            sk,
        })
    }

    /// Generates a key of the suite for `profile` ([`suite_for`]).
    ///
    /// # Errors
    ///
    /// Returns an error when key generation fails.
    pub fn generate_for(profile: Profile) -> Result<Self> {
        Self::generate(suite_for(profile))
    }

    /// Returns the public half.
    pub fn public(&self) -> AuthorityPublic {
        self.public.clone()
    }

    /// Returns the suite.
    pub fn suite(&self) -> AuthoritySuite {
        self.public.suite
    }

    /// Returns the verifying key.
    pub fn verifying_key(&self) -> &[u8] {
        &self.public.vk
    }

    /// Returns the signer key identifier, as [`AuthorityPublic::signer_id`] computes it.
    pub fn signer_id(&self) -> [u8; 64] {
        self.public.signer_id()
    }

    pub(crate) fn secret_key(&self) -> &[u8] {
        &self.sk
    }

    /// Signs `msg` under the context `ctx` (at most 255 bytes) with every component.
    ///
    /// # Errors
    ///
    /// Returns an error when the context is too long or signing fails.
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        Ok(AuthorityComposite::new(self.public.suite).sign(&self.sk, msg, ctx)?)
    }

    /// Like [`AuthorityKey::sign`], on the ML-DSA engine that the engine selected under its
    /// policy.
    pub(crate) fn sign_with_engine(
        &self,
        engine: abri_sig::MlDsaEngine,
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<Vec<u8>> {
        Ok(AuthorityComposite::with_engine(self.public.suite, engine).sign(&self.sk, msg, ctx)?)
    }

    /// Encodes the key pair: `u8 version (1) || u8 suite || bytes(vk) || bytes(sk)`. The result
    /// is secret material, written into a zeroizing buffer.
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let len = 2 + 4 + self.public.vk.len() + 4 + self.sk.len();
        let mut e = SecretEncoder::with_capacity(len);
        e.put_u8(SECRET_VERSION)
            .put_u8(suite_tag(self.public.suite))
            .put_bytes(&self.public.vk)
            .put_bytes(&self.sk);
        e.finish()
    }

    /// Decodes the output of [`AuthorityKey::to_secret_bytes`] and checks that the signing key
    /// matches the verifying key.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed input or a mismatched key pair.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        if d.get_u8()? != SECRET_VERSION {
            return Err(Error::Format("unknown authority key version"));
        }
        let suite = suite_from_tag(d.get_u8()?)?;
        let vk = d.get_bytes()?.to_vec();
        let sk = Zeroizing::new(d.get_bytes()?.to_vec());
        d.end()?;
        let derived = AuthorityComposite::new(suite)
            .public_key(&sk)
            .map_err(|_| Error::Format("authority signing key"))?;
        if derived != vk {
            return Err(Error::Format(
                "signing key does not match its verifying key",
            ));
        }
        Ok(Self {
            public: AuthorityPublic::new(suite, vk)?,
            sk,
        })
    }

    /// Encodes the key pair protected by `passphrase` (Argon2id and the cascade AEAD, as an
    /// identity file, with its own magic `ABRIAK01` and label).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Parameters`] for parameters outside the identity-file range, and an
    /// error when hashing or encryption fails.
    pub fn to_protected_bytes(
        &self,
        passphrase: &[u8],
        params: &PasswordParams,
    ) -> Result<Vec<u8>> {
        crate::identity::protect(
            FILE_MAGIC,
            crate::labels::AUTHORITY_FILE,
            &self.to_secret_bytes(),
            passphrase,
            params,
        )
    }

    /// Decodes the output of [`AuthorityKey::to_protected_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unlock`] for a wrong pass phrase or a damaged file.
    pub fn from_protected_bytes(bytes: &[u8], passphrase: &[u8]) -> Result<Self> {
        let pt = crate::identity::unprotect(
            FILE_MAGIC,
            crate::labels::AUTHORITY_FILE,
            bytes,
            passphrase,
        )?;
        Self::from_secret_bytes(&pt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_sign_verify_and_round_trip() {
        let k = AuthorityKey::generate_for(Profile::Default).unwrap();
        assert_eq!(k.suite(), AuthoritySuite::MlDsa65P384Sha2_128s);
        let p = k.public();
        let sig = k.sign(b"m", b"ctx").unwrap();
        p.verify(b"m", &sig, b"ctx").unwrap();
        assert_eq!(p.verify(b"n", &sig, b"ctx"), Err(Error::BadSignature));
        assert_eq!(p.verify(b"m", &sig, b"cty"), Err(Error::BadSignature));
        assert_eq!(AuthorityPublic::from_bytes(&p.to_bytes()).unwrap(), p);
        let mut bad = p.to_bytes();
        bad[1] = 9;
        assert!(AuthorityPublic::from_bytes(&bad).is_err());
        assert!(AuthorityPublic::from_bytes(&p.to_bytes()[..10]).is_err());
        let again = AuthorityKey::from_secret_bytes(&k.to_secret_bytes()).unwrap();
        assert_eq!(again.public(), p);
        assert!(p
            .algs()
            .iter()
            .any(|a| a.family() == abri_core::Family::HashBased));
        assert_eq!(IssuerKey::algs(&p).len(), 3);
        // The signer identifier differs from that of an operational key and between keys.
        let other = AuthorityKey::generate_for(Profile::Default).unwrap();
        assert_ne!(other.signer_id(), k.signer_id());
        assert_ne!(other.public().fingerprint(), p.fingerprint());
    }

    #[test]
    fn a_mismatched_secret_encoding_is_rejected() {
        let a = AuthorityKey::generate_for(Profile::Default).unwrap();
        let b = AuthorityKey::generate_for(Profile::Default).unwrap();
        let mut e = Encoder::new();
        e.put_u8(SECRET_VERSION)
            .put_u8(suite_tag(a.suite()))
            .put_bytes(a.verifying_key())
            .put_bytes(b.secret_key());
        assert!(AuthorityKey::from_secret_bytes(&e.finish()).is_err());
        let enc = a.to_secret_bytes();
        assert!(AuthorityKey::from_secret_bytes(&enc[..enc.len() - 1]).is_err());
    }

    #[test]
    fn protected_files_need_the_pass_phrase() {
        let k = AuthorityKey::generate_for(Profile::Default).unwrap();
        let params = PasswordParams::rfc9106_second();
        let bytes = k.to_protected_bytes(b"pass", &params).unwrap();
        assert_eq!(&bytes[..8], FILE_MAGIC);
        let back = AuthorityKey::from_protected_bytes(&bytes, b"pass").unwrap();
        assert_eq!(back.public(), k.public());
        assert_eq!(
            AuthorityKey::from_protected_bytes(&bytes, b"wrong").unwrap_err(),
            Error::Unlock
        );
    }
}
