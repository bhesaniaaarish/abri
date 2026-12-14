// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! ECDSA over P-384 with SHA-384.
//!
//! The verifying key is the 97-byte uncompressed SEC1 point. The signing key of the component
//! is the 48-byte big-endian scalar; composites store it as the 64-byte RFC 5915 ECPrivateKey
//! that RFC 10073 specifies (named curve, no public key). Signatures are strict DER
//! `Ecdsa-Sig-Value` (RFC 3279 Section 2.2.3), at most 104 bytes, the form RFC 10073 places in
//! its composites; a signature whose DER is not canonical is rejected.
//!
//! Nonces are hedged: RFC 6979 with 48 fresh bytes from the operating system as additional data
//! (RFC 6979 Section 3.6), so a weak random number generator degrades to deterministic RFC 6979
//! and fresh entropy masks faults in the deterministic path. ECDSA has no context input, so the
//! component rejects a non-empty context. ECDSA signatures are malleable (`s` and `n - s` both
//! verify); consumers detect duplicates by message identity, never by signature bytes.

use abri_core::alg::{ECDSA_P384_SIG_DER_MAX_LEN, ECDSA_P384_VK_LEN};
use abri_core::{AlgId, Error, Result, SigComponent, Zeroizing};
use p384::ecdsa::signature::hazmat::PrehashVerifier;
use p384::ecdsa::{Signature, SigningKey, VerifyingKey};
use p384::NistP384;
use sha2::{Digest, Sha384};

use crate::{os_random, reject_ctx, SELF_CHECK_FAILED};

/// Length of a P-384 scalar, the component signing key.
pub const SCALAR_LEN: usize = 48;

/// Length of the RFC 5915 ECPrivateKey encoding used inside composites.
pub const EC_PRIVATE_KEY_LEN: usize = 64;

/// Length of the fresh entropy mixed into each RFC 6979 nonce.
pub const HEDGE_LEN: usize = 48;

/// `SEQUENCE (62 bytes) { INTEGER 1, OCTET STRING (48 bytes) ...`
const EC_PRIVATE_KEY_PREFIX: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];

/// `... [0] { OBJECT IDENTIFIER secp384r1 (1.3.132.0.34) } }`
const EC_PRIVATE_KEY_SUFFIX: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

/// What the component reports for a non-empty context.
const CTX_WHAT: &str = "ECDSA P-384 context string (none allowed)";

/// ECDSA P-384 signature component.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct EcdsaP384;

impl EcdsaP384 {
    /// Returns the uncompressed verifying key of the 48-byte scalar `sk`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSecretKey`] unless `sk` is a scalar in `[1, n - 1]`.
    pub fn verifying_key(sk: &[u8]) -> Result<Vec<u8>> {
        Ok(encode_vk(signing_key(sk)?.verifying_key()))
    }

    /// Signs with caller-chosen nonce entropy; empty entropy gives plain deterministic
    /// RFC 6979, which the known-answer tests use. Intended for tests and canaries.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] for a non-empty context and [`Error::InvalidSecretKey`]
    /// for an invalid scalar.
    pub fn sign_derand(
        &self,
        sk: &[u8],
        msg: &[u8],
        ctx: &[u8],
        added_entropy: &[u8],
    ) -> Result<Vec<u8>> {
        reject_ctx(ctx, CTX_WHAT)?;
        sign_message(sk, msg, added_entropy)
    }
}

impl SigComponent for EcdsaP384 {
    fn alg(&self) -> AlgId {
        AlgId::EcdsaP384
    }

    fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        // A uniform 48-byte string is a valid scalar except with probability below 2^-189.
        for _ in 0..64 {
            let candidate = os_random::<SCALAR_LEN>()?;
            if let Ok(key) = SigningKey::from_slice(&candidate[..]) {
                return Ok((
                    encode_vk(key.verifying_key()),
                    Zeroizing::new(candidate.to_vec()),
                ));
            }
        }
        Err(Error::Random)
    }

    fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        reject_ctx(ctx, CTX_WHAT)?;
        sign_hedged(sk, msg)
    }

    fn verify(&self, vk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<()> {
        reject_ctx(ctx, CTX_WHAT)?;
        verify_message(vk, msg, sig)
    }
}

/// Encodes a scalar as the RFC 5915 ECPrivateKey that RFC 10073 uses (64 bytes).
///
/// # Errors
///
/// Returns [`Error::InvalidSecretKey`] unless `scalar` is a valid 48-byte P-384 scalar.
pub fn encode_ec_private_key(scalar: &[u8]) -> Result<Zeroizing<[u8; EC_PRIVATE_KEY_LEN]>> {
    signing_key(scalar)?;
    let mut out = Zeroizing::new([0u8; EC_PRIVATE_KEY_LEN]);
    out[..7].copy_from_slice(&EC_PRIVATE_KEY_PREFIX);
    out[7..7 + SCALAR_LEN].copy_from_slice(scalar);
    out[7 + SCALAR_LEN..].copy_from_slice(&EC_PRIVATE_KEY_SUFFIX);
    Ok(out)
}

/// Decodes the RFC 5915 ECPrivateKey written by [`encode_ec_private_key`], strictly.
///
/// # Errors
///
/// Returns [`Error::InvalidSecretKey`] for any other encoding or an invalid scalar.
pub fn decode_ec_private_key(der: &[u8]) -> Result<Zeroizing<[u8; SCALAR_LEN]>> {
    if der.len() != EC_PRIVATE_KEY_LEN
        || der[..7] != EC_PRIVATE_KEY_PREFIX
        || der[7 + SCALAR_LEN..] != EC_PRIVATE_KEY_SUFFIX
    {
        return Err(Error::InvalidSecretKey);
    }
    let mut scalar = Zeroizing::new([0u8; SCALAR_LEN]);
    scalar.copy_from_slice(&der[7..7 + SCALAR_LEN]);
    signing_key(&scalar[..])?;
    Ok(scalar)
}

fn signing_key(scalar: &[u8]) -> Result<SigningKey> {
    if scalar.len() != SCALAR_LEN {
        return Err(Error::InvalidSecretKey);
    }
    SigningKey::from_slice(scalar).map_err(|_| Error::InvalidSecretKey)
}

fn encode_vk(vk: &VerifyingKey) -> Vec<u8> {
    vk.to_sec1_point(false).as_bytes().to_vec()
}

fn parse_vk(vk: &[u8]) -> Result<VerifyingKey> {
    if vk.len() != ECDSA_P384_VK_LEN || vk[0] != 0x04 {
        return Err(Error::InvalidPublicKey);
    }
    VerifyingKey::from_sec1_bytes(vk).map_err(|_| Error::InvalidPublicKey)
}

fn parse_signature(sig: &[u8]) -> Result<Signature> {
    if sig.len() > ECDSA_P384_SIG_DER_MAX_LEN {
        return Err(Error::VerificationFailed);
    }
    let parsed = Signature::from_der(sig).map_err(|_| Error::VerificationFailed)?;
    if parsed.to_der().as_bytes() != sig {
        return Err(Error::VerificationFailed);
    }
    Ok(parsed)
}

/// Signs `msg` (hashed with SHA-384) with RFC 6979 nonces mixed with `added_entropy`, checks the
/// signature and returns its DER encoding.
pub(crate) fn sign_message(sk: &[u8], msg: &[u8], added_entropy: &[u8]) -> Result<Vec<u8>> {
    let key = signing_key(sk)?;
    let z = Sha384::digest(msg);
    let (sig, _) = ecdsa::hazmat::sign_prehashed_rfc6979::<NistP384, Sha384>(
        key.as_nonzero_scalar(),
        &z,
        added_entropy,
    );
    key.verifying_key()
        .verify_prehash(&z, &sig)
        .map_err(|_| Error::Backend(SELF_CHECK_FAILED))?;
    Ok(sig.to_der().as_bytes().to_vec())
}

/// Signs `msg` with hedged nonces.
pub(crate) fn sign_hedged(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let entropy = os_random::<HEDGE_LEN>()?;
    sign_message(sk, msg, &entropy[..])
}

/// Verifies a DER signature over `msg` (hashed with SHA-384).
pub(crate) fn verify_message(vk: &[u8], msg: &[u8], sig: &[u8]) -> Result<()> {
    let key = parse_vk(vk)?;
    let sig = parse_signature(sig)?;
    key.verify_prehash(&Sha384::digest(msg), &sig)
        .map_err(|_| Error::VerificationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_rejections() {
        let c = EcdsaP384;
        let (vk, sk) = c.keygen().unwrap();
        assert_eq!(vk.len(), ECDSA_P384_VK_LEN);
        assert_eq!(sk.len(), SCALAR_LEN);
        assert_eq!(EcdsaP384::verifying_key(&sk).unwrap(), vk);
        let sig = c.sign(&sk, b"message", b"").unwrap();
        assert!(sig.len() <= ECDSA_P384_SIG_DER_MAX_LEN);
        c.verify(&vk, b"message", &sig, b"").unwrap();
        assert_eq!(
            c.verify(&vk, b"messagf", &sig, b""),
            Err(Error::VerificationFailed)
        );
        assert!(matches!(
            c.sign(&sk, b"m", b"x"),
            Err(Error::InvalidLength { expected: 0, .. })
        ));
        assert!(matches!(
            c.verify(&vk, b"message", &sig, b"x"),
            Err(Error::InvalidLength { .. })
        ));
        // Hedging: two signatures of one message differ.
        assert_ne!(c.sign(&sk, b"message", b"").unwrap(), sig);
        // Deterministic with fixed entropy.
        let d1 = c.sign_derand(&sk, b"m", b"", b"seed").unwrap();
        assert_eq!(c.sign_derand(&sk, b"m", b"", b"seed").unwrap(), d1);
        assert_ne!(c.sign_derand(&sk, b"m", b"", b"seed2").unwrap(), d1);
    }

    #[test]
    fn strict_der_and_key_validation() {
        let c = EcdsaP384;
        let (vk, sk) = c.keygen().unwrap();
        let sig = c.sign(&sk, b"m", b"").unwrap();
        let mut trailing = sig.clone();
        trailing.push(0);
        assert_eq!(
            c.verify(&vk, b"m", &trailing, b""),
            Err(Error::VerificationFailed)
        );
        // Non-minimal length form for the outer SEQUENCE (0x81 prefix) is not DER.
        let mut long_form = vec![0x30, 0x81, sig[1]];
        long_form.extend_from_slice(&sig[2..]);
        assert_eq!(
            c.verify(&vk, b"m", &long_form, b""),
            Err(Error::VerificationFailed)
        );
        // Compressed and malformed keys.
        let compressed = {
            let mut k = vec![0x02 | (vk[96] & 1)];
            k.extend_from_slice(&vk[1..49]);
            k
        };
        assert_eq!(
            c.verify(&compressed, b"m", &sig, b""),
            Err(Error::InvalidPublicKey)
        );
        let mut off_curve = vk.clone();
        off_curve[96] ^= 1;
        assert_eq!(
            c.verify(&off_curve, b"m", &sig, b""),
            Err(Error::InvalidPublicKey)
        );
        // Invalid scalars.
        assert_eq!(c.sign(&[0u8; 48], b"m", b""), Err(Error::InvalidSecretKey));
        assert_eq!(
            c.sign(&[0xffu8; 48], b"m", b""),
            Err(Error::InvalidSecretKey)
        );
        assert_eq!(c.sign(&sk[1..], b"m", b""), Err(Error::InvalidSecretKey));
    }

    #[test]
    fn ec_private_key_encoding() {
        let (_, sk) = EcdsaP384.keygen().unwrap();
        let der = encode_ec_private_key(&sk).unwrap();
        assert_eq!(der.len(), EC_PRIVATE_KEY_LEN);
        assert_eq!(&decode_ec_private_key(&der[..]).unwrap()[..], &sk[..]);
        let mut bad = *der;
        bad[2] ^= 1;
        assert_eq!(
            decode_ec_private_key(&bad).err(),
            Some(Error::InvalidSecretKey)
        );
        let mut bad = *der;
        bad[63] ^= 1;
        assert_eq!(
            decode_ec_private_key(&bad).err(),
            Some(Error::InvalidSecretKey)
        );
        assert_eq!(
            decode_ec_private_key(&der[..63]).err(),
            Some(Error::InvalidSecretKey)
        );
        assert_eq!(
            encode_ec_private_key(&[0u8; 48]).err(),
            Some(Error::InvalidSecretKey)
        );
    }
}
