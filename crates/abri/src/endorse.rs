// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Endorsements: a relay adds its own signature around an envelope that it cannot read.
//!
//! In the end-to-end payment pattern the payer app seals to the beneficiary bank, and the payment
//! switch relays the envelope unread. The switch wraps it in an endorsement (a nested envelope):
//! the endorsement carries the switch identifier and an operational composite signature over the
//! digest of the inner envelope. The bank checks the endorsement and then opens the inner
//! envelope.
//!
//! ```text
//! version 1 (operational): u8 1 || bytes(signer id)         || bytes(envelope) || bytes(sig)
//! version 2 (authority):   u8 2 || bytes(signer key id: 64) || bytes(envelope) || bytes(sig)
//! sig over digest2("ABRI-ENDORSE-v1", [signer id or signer key id, envelope])
//! ```
//!
//! Version 2 is signed by an authority-composite key ([`AuthorityKey`]) and names it by its
//! signer key identifier; it stays valid in worst-case authenticity mode. The engine methods
//! [`Engine::verify_endorsed`] and [`Engine::verify_endorsed_authority`] apply the policy (no
//! operational endorsement in worst-case mode) and the trust anchor (certified signer bundle, or
//! an authority key delegated with the scope `ABRI-SCOPE-SIGNER-v1`) and sign and verify on the
//! ML-DSA engine the policy selects ([`Engine::endorse`], [`Engine::endorse_authority`]);
//! the free functions [`endorse`], [`endorse_authority`], [`verify_endorsed`] and
//! [`verify_endorsed_authority`] consult no policy and run on the twin ML-DSA engine.

use abri_core::{digest2, Decoder, Encoder};
use abri_policy::{AuthMode, EngineUse};
use abri_sig::MlDsaEngine;

use crate::anchor::DelegateScope;
use crate::authority::{AuthorityKey, AuthorityPublic};
use crate::engine::Engine;
use crate::error::{Error, Result};
use crate::identity::{Identity, PeerBundle};

/// Format version of an endorsement by an operational composite.
pub const ENDORSEMENT_VERSION: u8 = 1;
/// Format version of an endorsement by an authority composite.
pub const AUTHORITY_ENDORSEMENT_VERSION: u8 = 2;
/// Signature context and digest label of an endorsement.
pub const ENDORSEMENT_CONTEXT: &str = crate::labels::ENDORSE;

fn message(signer_id: &[u8], envelope: &[u8]) -> [u8; 64] {
    digest2(ENDORSEMENT_CONTEXT, &[signer_id, envelope])
}

/// Wraps `envelope` in an endorsement signed by `signer`, on the twin ML-DSA engine (no policy;
/// see [`Engine::endorse`]).
///
/// # Errors
///
/// Returns an error when signing fails.
pub fn endorse(signer: &Identity, envelope: &[u8]) -> Result<Vec<u8>> {
    endorse_with(signer, envelope, MlDsaEngine::Twin)
}

fn endorse_with(signer: &Identity, envelope: &[u8], engine: MlDsaEngine) -> Result<Vec<u8>> {
    let sig = signer.sign_with_engine(
        engine,
        &message(signer.id(), envelope),
        ENDORSEMENT_CONTEXT.as_bytes(),
    )?;
    let mut e = Encoder::with_capacity(envelope.len() + sig.len() + 64);
    e.put_u8(ENDORSEMENT_VERSION)
        .put_bytes(signer.id())
        .put_bytes(envelope)
        .put_bytes(&sig);
    Ok(e.finish())
}

/// Wraps `envelope` in an endorsement (version 2) signed by the authority-composite key
/// `signer`, on the twin ML-DSA engine (no policy; see [`Engine::endorse_authority`]).
///
/// # Errors
///
/// Returns an error when signing fails.
pub fn endorse_authority(signer: &AuthorityKey, envelope: &[u8]) -> Result<Vec<u8>> {
    endorse_authority_with(signer, envelope, MlDsaEngine::Twin)
}

fn endorse_authority_with(
    signer: &AuthorityKey,
    envelope: &[u8],
    engine: MlDsaEngine,
) -> Result<Vec<u8>> {
    let id = signer.signer_id();
    let sig = signer.sign_with_engine(
        engine,
        &message(&id, envelope),
        ENDORSEMENT_CONTEXT.as_bytes(),
    )?;
    let mut e = Encoder::with_capacity(envelope.len() + sig.len() + 80);
    e.put_u8(AUTHORITY_ENDORSEMENT_VERSION)
        .put_bytes(&id)
        .put_bytes(envelope)
        .put_bytes(&sig);
    Ok(e.finish())
}

/// Returns the identifier of the endorsing party (version 1) or the signer key identifier of the
/// endorsing authority key (version 2), without verifying anything.
///
/// # Errors
///
/// Returns an error for a malformed endorsement.
pub fn endorser_of(endorsed: &[u8]) -> Result<&[u8]> {
    let mut d = Decoder::new(endorsed);
    match d.get_u8()? {
        ENDORSEMENT_VERSION | AUTHORITY_ENDORSEMENT_VERSION => Ok(d.get_bytes()?),
        _ => Err(Error::Format("unknown endorsement version")),
    }
}

fn split(endorsed: &[u8], version: u8) -> Result<(&[u8], &[u8], &[u8])> {
    let mut d = Decoder::new(endorsed);
    if d.get_u8()? != version {
        return Err(Error::Format("unexpected endorsement version"));
    }
    let id = d.get_bytes()?;
    let envelope = d.get_bytes()?;
    let sig = d.get_bytes()?;
    d.end()?;
    Ok((id, envelope, sig))
}

/// Verifies an authority endorsement (version 2) against the endorsing authority key and returns
/// the inner envelope. This checks the signature only; see [`Engine::verify_endorsed_authority`].
///
/// # Errors
///
/// Returns [`Error::BadSignature`] when the signature or the signer key identifier does not
/// match, and [`Error::Format`] for a malformed endorsement or another version.
pub fn verify_endorsed_authority<'a>(
    signer: &AuthorityPublic,
    endorsed: &'a [u8],
) -> Result<&'a [u8]> {
    verify_endorsed_authority_with(signer, endorsed, MlDsaEngine::Twin)
}

fn verify_endorsed_authority_with<'a>(
    signer: &AuthorityPublic,
    endorsed: &'a [u8],
    engine: MlDsaEngine,
) -> Result<&'a [u8]> {
    let (id, envelope, sig) = split(endorsed, AUTHORITY_ENDORSEMENT_VERSION)?;
    if id != signer.signer_id() {
        return Err(Error::BadSignature);
    }
    signer.verify_with_engine(
        engine,
        &message(id, envelope),
        sig,
        ENDORSEMENT_CONTEXT.as_bytes(),
    )?;
    Ok(envelope)
}

impl Engine {
    /// Wraps `envelope` in an operational endorsement signed by `signer` on the ML-DSA engine
    /// that the policy selects.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoEngine`] when no permitted engine may sign, and signing errors.
    pub fn endorse(&self, signer: &Identity, envelope: &[u8]) -> Result<Vec<u8>> {
        let engine = self.operational_engine_for(signer.sig_alg(), EngineUse::Seal)?;
        endorse_with(signer, envelope, engine)
    }

    /// Wraps `envelope` in an authority endorsement signed by `signer` on the ML-DSA engine that
    /// the policy selects.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoEngine`] when no permitted engine may sign, and signing errors.
    pub fn endorse_authority(&self, signer: &AuthorityKey, envelope: &[u8]) -> Result<Vec<u8>> {
        let engine = self.authority_engine_for(&signer.public().algs(), EngineUse::Seal)?;
        endorse_authority_with(signer, envelope, engine)
    }

    /// Verifies an operational endorsement (version 1) under the engine's policy and trust
    /// anchor, on the ML-DSA engine that the policy selects, and returns the inner envelope.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OperationalRefused`] in worst-case authenticity mode, [`Error::Anchor`]
    /// when a trust anchor is configured and is stale or does not certify the signer's bundle,
    /// and the errors of [`verify_endorsed`].
    pub fn verify_endorsed<'a>(&self, signer: &PeerBundle, endorsed: &'a [u8]) -> Result<&'a [u8]> {
        if self.auth_mode() == AuthMode::WorstCase {
            return Err(Error::OperationalRefused);
        }
        if let Some(a) = self.trust_anchor() {
            let now = self.now()?;
            a.require_fresh(now)?;
            a.check_signer(signer, now)?;
        }
        let engine = self.operational_engine_for(signer.sig_alg(), EngineUse::Open)?;
        verify_endorsed_with(signer, endorsed, engine)
    }

    /// Verifies an authority endorsement (version 2) under the engine's trust anchor, on the
    /// ML-DSA engine that the policy selects, and returns the inner envelope. It is accepted in
    /// every authenticity mode.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Anchor`] when a trust anchor is configured and is stale or does not list
    /// the key as an active delegation of scope [`DelegateScope::Signer`], and the errors of
    /// [`verify_endorsed_authority`].
    pub fn verify_endorsed_authority<'a>(
        &self,
        signer: &AuthorityPublic,
        endorsed: &'a [u8],
    ) -> Result<&'a [u8]> {
        if let Some(a) = self.trust_anchor() {
            a.require_fresh(self.now()?)?;
            a.require_delegate(signer.key(), DelegateScope::Signer)?;
        }
        let engine = self.authority_engine_for(&signer.algs(), EngineUse::Open)?;
        verify_endorsed_authority_with(signer, endorsed, engine)
    }
}

/// Verifies an operational endorsement (version 1) against the bundle of the endorsing party and
/// returns the inner envelope. This checks the signature only and consults no policy: services
/// use [`Engine::verify_endorsed`], which refuses operational endorsements in worst-case mode
/// and applies the trust anchor.
///
/// # Errors
///
/// Returns [`Error::BadSignature`] when the signature or the signer identifier does not match.
pub fn verify_endorsed<'a>(signer: &PeerBundle, endorsed: &'a [u8]) -> Result<&'a [u8]> {
    verify_endorsed_with(signer, endorsed, MlDsaEngine::Twin)
}

fn verify_endorsed_with<'a>(
    signer: &PeerBundle,
    endorsed: &'a [u8],
    engine: MlDsaEngine,
) -> Result<&'a [u8]> {
    let (id, envelope, sig) = split(endorsed, ENDORSEMENT_VERSION)?;
    if id != signer.id() {
        return Err(Error::BadSignature);
    }
    signer.verify_with_engine(
        engine,
        &message(id, envelope),
        sig,
        ENDORSEMENT_CONTEXT.as_bytes(),
    )?;
    Ok(envelope)
}
