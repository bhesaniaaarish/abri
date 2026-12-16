// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Identities and peer bundles.
//!
//! An [`Identity`] holds the private keys of one party: a key pair for every strand of the
//! profiles it supports, an operational composite signing key (RFC 10073 shape), the mailboxes
//! (recipient identifiers) it answers to and the relationship secrets installed for them, keyed
//! by relationship identifier, so that one mailbox can hold one secret per sender. Each
//! relationship is bound to the peer label it was installed for; [`crate::Opened::peer`]
//! reports that label, and an installed relationship is never replaced silently.
//! [`Identity::export_public`] produces the [`PeerBundle`] that senders hold. A bundle carries
//! only public keys, a validity time and a self-signature; it can be pinned by its fingerprint.

use std::collections::BTreeSet;
use std::path::Path;

use abri_core::{ct_eq, digest2, AlgId, Decoder, Encoder, KemStrand, SecretEncoder, Zeroizing};
use abri_ops::SubjectKeys;
use abri_policy::{Profile, ProfileSpec};
use abri_sig::{OperationalAlg, OperationalComposite};
use abri_strands::{strand, twin_strand};

use crate::error::{Error, Result};
use crate::password::PasswordParams;
use crate::secret::{PadSecret, SecretStrand, CHECK_VALUE_LEN, RELATIONSHIP_LEN};

const BUNDLE_VERSION: u8 = 1;
const IDENTITY_VERSION: u8 = 4;
/// Largest number of pad secrets in one identity.
const MAX_PADS: usize = 64;
/// Fixed bytes of a persisted retention window: keep, transit seconds, last commit, count.
const WINDOW_FIXED_LEN: usize = 8 + 8 + 8 + 4;
/// Longest peer label of a relationship, in bytes of UTF-8.
pub const MAX_PEER_LABEL: usize = 255;
const MAX_ID: usize = 255;
const MAX_KEYS: usize = 16;
/// Largest number of mailboxes, and of installed relationship secrets, in one identity.
pub const MAX_RELATIONSHIPS: usize = 4_096;
/// Signature context of the self-signature of a bundle.
pub const BUNDLE_CONTEXT: &[u8] = crate::labels::BUNDLE_CONTEXT.as_bytes();
const BUNDLE_LABEL: &str = crate::labels::BUNDLE_FINGERPRINT;
const FILE_MAGIC: &[u8; 8] = b"ABRIID01";
const FILE_LABEL: &str = crate::labels::IDENTITY_FILE;
/// Default validity of an exported bundle: one year.
pub const DEFAULT_BUNDLE_VALIDITY_SECS: u64 = 365 * 86_400;

/// Returns the default strand for `alg`, used for key generation and key length checks: ML-KEM
/// runs on both engines and fails closed on disagreement. Sealing and opening select their
/// engine under the policy instead ([`crate::select::kem_engine`]).
pub(crate) fn make_strand(alg: AlgId) -> Result<Box<dyn KemStrand>> {
    let boxed: Box<dyn KemStrand> = match alg {
        AlgId::MlKem768 | AlgId::MlKem1024 => twin_strand(alg)?,
        other => strand(other)?,
    };
    Ok(boxed)
}

/// Returns the system time in Unix seconds.
///
/// # Errors
///
/// Returns [`Error::Clock`] when the clock is unavailable or before 1970; time is never assumed
/// to be zero, so freshness and horizon checks cannot pass silently.
pub(crate) fn unix_now() -> Result<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Clock)
}

/// Returns the signer key identifier `digest2("ABRI-SIGNER-ID-v1", [tag, verifying key])`.
fn signer_id_of(alg: OperationalAlg, vk: &[u8]) -> [u8; 64] {
    digest2(crate::labels::SIGNER_ID, &[&[sig_tag(alg)], vk])
}

fn sig_tag(alg: OperationalAlg) -> u8 {
    match alg {
        OperationalAlg::MlDsa65EcdsaP384Sha512 => 1,
        OperationalAlg::MlDsa87EcdsaP384Sha512 => 2,
    }
}

fn sig_from_tag(tag: u8) -> Result<OperationalAlg> {
    match tag {
        1 => Ok(OperationalAlg::MlDsa65EcdsaP384Sha512),
        2 => Ok(OperationalAlg::MlDsa87EcdsaP384Sha512),
        _ => Err(Error::Format("unknown operational signature algorithm")),
    }
}

/// The public keys of one party, held by senders.
///
/// A bundle can carry a locally provisioned [`SecretStrand`] (see [`PeerBundle::with_secret`]).
/// The secret is a local attachment: it is never part of [`PeerBundle::to_bytes`].
#[derive(Clone)]
pub struct PeerBundle {
    id: Vec<u8>,
    keys: Vec<(AlgId, Vec<u8>)>,
    sig_alg: OperationalAlg,
    sig_vk: Vec<u8>,
    valid_until: u64,
    signature: Vec<u8>,
    secret: Option<SecretStrand>,
    pad: Option<PadSecret>,
}

impl core::fmt::Debug for PeerBundle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PeerBundle")
            .field("id", &String::from_utf8_lossy(&self.id))
            .field("algs", &self.algs())
            .field("valid_until", &self.valid_until)
            .field("has_secret", &self.secret.is_some())
            .finish()
    }
}

impl PeerBundle {
    fn body(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_u8(BUNDLE_VERSION)
            .put_bytes(&self.id)
            .put_u32(self.keys.len() as u32);
        for (alg, ek) in &self.keys {
            e.put_u16(alg.code()).put_bytes(ek);
        }
        e.put_u8(sig_tag(self.sig_alg))
            .put_bytes(&self.sig_vk)
            .put_u64(self.valid_until);
        e.finish()
    }

    /// Returns the recipient identifier.
    pub fn id(&self) -> &[u8] {
        &self.id
    }

    /// Returns the strand algorithms that the bundle holds keys for.
    pub fn algs(&self) -> Vec<AlgId> {
        self.keys.iter().map(|(a, _)| *a).collect()
    }

    /// Returns the public encapsulation key for `alg`, if present.
    pub fn key(&self, alg: AlgId) -> Option<&[u8]> {
        self.keys
            .iter()
            .find(|(a, _)| *a == alg)
            .map(|(_, k)| k.as_slice())
    }

    /// Returns the last second at which the bundle may be used for sealing.
    pub fn valid_until(&self) -> u64 {
        self.valid_until
    }

    /// Returns true when the bundle is usable at `now`.
    pub fn is_fresh(&self, now: u64) -> bool {
        now <= self.valid_until
    }

    /// Returns the operational signature verifying key.
    pub fn signing_key(&self) -> &[u8] {
        &self.sig_vk
    }

    /// Returns a 64-byte fingerprint of the public content, for out-of-band pinning.
    pub fn fingerprint(&self) -> [u8; 64] {
        digest2(BUNDLE_LABEL, &[&self.body()])
    }

    /// Returns the signer key identifier of the bundle's operational signing key, which a signed
    /// record names in its header: `digest2("ABRI-SIGNER-ID-v1", [algorithm tag, verifying
    /// key])`. It does not depend on the validity time, so every bundle exported from one
    /// identity has the same signer key identifier.
    pub fn signer_id(&self) -> [u8; 64] {
        signer_id_of(self.sig_alg, &self.sig_vk)
    }

    /// Returns a copy without the attached relationship secret.
    pub fn public_only(&self) -> PeerBundle {
        PeerBundle {
            secret: None,
            pad: None,
            ..self.clone()
        }
    }

    /// Returns the first 16 bytes of the fingerprint as lower-case hexadecimal.
    pub fn fingerprint_hex(&self) -> String {
        crate::hex(&self.fingerprint()[..16])
    }

    /// Attaches the locally provisioned relationship secret of this recipient. The secret makes
    /// the secret strand part of every wrap sealed to this bundle.
    pub fn with_secret(mut self, secret: SecretStrand) -> Self {
        self.secret = Some(secret);
        self
    }

    /// Attaches an independently provisioned pad secret ([`PadSecret`]) of this recipient. Every
    /// wrap sealed to this bundle then masks its data key under a pad key derived from the pad
    /// secret instead of the relationship secret, so a hop that holds only the relationship
    /// secret (and re-wraps) never reaches the data key, while a recipient that holds the pad
    /// secret opens the record whichever relationship it came through. Requires a relationship
    /// secret as well; first-contact wraps are never masked.
    pub fn with_pad_secret(mut self, pad: PadSecret) -> Self {
        self.pad = Some(pad);
        self
    }

    pub(crate) fn pad(&self) -> Option<&PadSecret> {
        self.pad.as_ref()
    }

    /// Returns true when a relationship secret is attached.
    pub fn has_secret(&self) -> bool {
        self.secret.is_some()
    }

    /// Returns the epoch of the attached secret.
    pub fn secret_epoch(&self) -> Option<u64> {
        self.secret.as_ref().map(SecretStrand::epoch)
    }

    /// Returns the relationship identifier of the attached secret.
    pub fn relationship(&self) -> Option<[u8; RELATIONSHIP_LEN]> {
        self.secret.as_ref().map(SecretStrand::relationship)
    }

    pub(crate) fn secret(&self) -> Option<&SecretStrand> {
        self.secret.as_ref()
    }

    /// Verifies an operational signature made by the owner of this bundle, without a policy:
    /// on the twin ML-DSA engine, which accepts only when both implementations accept.
    /// [`crate::Engine`] verifies on the engine its policy selects instead
    /// ([`crate::Engine::verify_bundle`]).
    ///
    /// # Errors
    ///
    /// Returns [`Error::BadSignature`] when the signature does not verify.
    pub fn verify(&self, msg: &[u8], sig: &[u8], ctx: &[u8]) -> Result<()> {
        self.verify_with_engine(abri_sig::MlDsaEngine::Twin, msg, sig, ctx)
    }

    /// Verifies the bundle's self-signature on the ML-DSA engine `engine`.
    pub(crate) fn verify_self_with_engine(&self, engine: abri_sig::MlDsaEngine) -> Result<()> {
        self.verify_with_engine(engine, &self.body(), &self.signature, BUNDLE_CONTEXT)
    }

    /// Returns the operational signature algorithm.
    pub(crate) fn sig_alg(&self) -> OperationalAlg {
        self.sig_alg
    }

    /// Like [`PeerBundle::verify`], on the ML-DSA engine that the engine selected under its
    /// policy ([`crate::select::operational_engine`]).
    pub(crate) fn verify_with_engine(
        &self,
        engine: abri_sig::MlDsaEngine,
        msg: &[u8],
        sig: &[u8],
        ctx: &[u8],
    ) -> Result<()> {
        OperationalComposite::with_engine(self.sig_alg, engine)
            .verify(&self.sig_vk, msg, sig, ctx)
            .map_err(|_| Error::BadSignature)
    }

    /// Validates every encapsulation key of the bundle with its strand
    /// ([`abri_core::KemStrand::check_ek`]: for ML-KEM the encapsulation key check of FIPS 203
    /// Section 7.2, for P-384 point decoding and validation, for FrodoKEM, HQC and Classic
    /// McEliece the length and structure). A key of an algorithm this build does not implement
    /// is checked for length only (it was checked at decoding).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when a key fails validation.
    pub fn check_keys(&self) -> Result<()> {
        for (alg, ek) in &self.keys {
            if let Ok(s) = make_strand(*alg) {
                s.check_ek(ek)
                    .map_err(|_| Error::Format("an encapsulation key fails validation"))?;
            }
        }
        Ok(())
    }

    /// Encodes the public content and the self-signature. The attached secret is not included.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_bytes(&self.body()).put_bytes(&self.signature);
        e.finish()
    }

    /// Decodes a bundle strictly, checks the key lengths and verifies the self-signature.
    ///
    /// The self-signature shows that the keys belong together; trust in the owner comes from
    /// pinning [`PeerBundle::fingerprint`] or from a witnessed checkpoint.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed input or a bad self-signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        let body = d.get_bytes()?;
        let signature = d.get_bytes()?.to_vec();
        d.end()?;
        let mut b = Decoder::new(body);
        if b.get_u8()? != BUNDLE_VERSION {
            return Err(Error::Format("unknown bundle version"));
        }
        let id = b.get_bytes()?.to_vec();
        if id.is_empty() || id.len() > MAX_ID {
            return Err(Error::Format("identifier length"));
        }
        let n = b.get_u32()? as usize;
        if n > MAX_KEYS {
            return Err(Error::Format("too many keys"));
        }
        let mut keys = Vec::with_capacity(n);
        for _ in 0..n {
            let code = b.get_u16()?;
            let alg = AlgId::from_code(code).ok_or(abri_core::Error::UnknownAlgorithm(code))?;
            let ek = b.get_bytes()?.to_vec();
            if Some(ek.len()) != alg.public_key_len() || keys.iter().any(|(a, _)| *a == alg) {
                return Err(Error::Format("public key length or duplicate"));
            }
            keys.push((alg, ek));
        }
        let sig_alg = sig_from_tag(b.get_u8()?)?;
        let sig_vk = b.get_bytes()?.to_vec();
        let valid_until = b.get_u64()?;
        b.end()?;
        let bundle = Self {
            id,
            keys,
            sig_alg,
            sig_vk,
            valid_until,
            signature,
            secret: None,
            pad: None,
        };
        bundle.verify(&bundle.body(), &bundle.signature, BUNDLE_CONTEXT)?;
        bundle.check_keys()?;
        Ok(bundle)
    }
}

struct StrandKey {
    alg: AlgId,
    ek: Vec<u8>,
    dk: Zeroizing<Vec<u8>>,
}

/// One installed relationship: the mailbox it serves, the peer label it was installed for and
/// its secret. The locator hint keys derive from the root, the mailbox and the hint periods of
/// the epoch window (never stored; derived when a wrap is looked up).
struct Installed {
    mailbox: Vec<u8>,
    peer: String,
    secret: SecretStrand,
}

impl Installed {
    fn new(mailbox: &[u8], peer: &str, secret: SecretStrand) -> Self {
        Self {
            mailbox: mailbox.to_vec(),
            peer: peer.to_string(),
            secret,
        }
    }

    /// The hint keys of every hint period that the epoch window of this relationship touches:
    /// from `MAX_EPOCH_BEHIND` behind the committed epoch to `MAX_EPOCH_AHEAD` ahead of it.
    fn hints(&self) -> Vec<abri_envelope::HintKey> {
        let e = self.secret.epoch();
        abri_envelope::HintKey::window(
            self.secret.root(),
            &self.mailbox,
            e.saturating_sub(crate::epoch::max_behind()),
            e.saturating_add(abri_envelope::MAX_EPOCH_AHEAD),
        )
    }
}

/// Public description of one installed relationship.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationshipInfo {
    /// Relationship identifier (a local handle; wraps never carry it).
    pub relationship: [u8; RELATIONSHIP_LEN],
    /// The mailbox that the relationship serves.
    pub mailbox: Vec<u8>,
    /// The peer label the relationship was installed for.
    pub peer: String,
    /// The current ratchet epoch.
    pub epoch: u64,
    /// The key check value of the installed secret at its current epoch, which
    /// [`Identity::replace_secret_for`] requires.
    pub check_value: [u8; CHECK_VALUE_LEN],
}

fn check_peer_label(peer: &str) -> Result<()> {
    if peer.is_empty() || peer.len() > MAX_PEER_LABEL {
        return Err(Error::InvalidArgument(
            "a peer label must be 1 to 255 bytes",
        ));
    }
    Ok(())
}

/// The private keys of one party.
pub struct Identity {
    id: Vec<u8>,
    strands: Vec<StrandKey>,
    sig_alg: OperationalAlg,
    sig_vk: Vec<u8>,
    sig_sk: Zeroizing<Vec<u8>>,
    /// Recipient identifiers this identity answers to, the primary identifier first.
    mailboxes: Vec<Vec<u8>>,
    /// Installed relationships; relationship identifiers are unique.
    secrets: Vec<Installed>,
    /// Independently provisioned pad secrets, found by their pad epoch.
    pads: Vec<PadSecret>,
    /// Relationships removed by [`Identity::remove_secret`] in this process; a rollback check
    /// skips them. Not persisted.
    removed: Vec<[u8; RELATIONSHIP_LEN]>,
}

impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Identity")
            .field("id", &String::from_utf8_lossy(&self.id))
            .field(
                "algs",
                &self.strands.iter().map(|s| s.alg).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Generates keys for every profile (Compact, Default and Maximum, with their standby strands).
    ///
    /// # Errors
    ///
    /// Returns an error when `id` is empty or longer than 255 bytes, or when a key generation
    /// fails.
    pub fn generate(id: impl AsRef<[u8]>) -> Result<Self> {
        Self::generate_for(id, &Profile::ALL)
    }

    /// Generates keys for the given profiles only (fewer keys, smaller bundle).
    ///
    /// The operational signature is ML-DSA-87 with ECDSA P-384 when `Maximum` is included and
    /// ML-DSA-65 with ECDSA P-384 otherwise.
    ///
    /// # Errors
    ///
    /// Returns an error for a bad identifier, an empty profile list or a key generation failure.
    pub fn generate_for(id: impl AsRef<[u8]>, profiles: &[Profile]) -> Result<Self> {
        let id = id.as_ref();
        if id.is_empty() || id.len() > MAX_ID {
            return Err(Error::InvalidArgument("identifier must be 1 to 255 bytes"));
        }
        if profiles.is_empty() {
            return Err(Error::InvalidArgument("no profile"));
        }
        let mut wanted: Vec<AlgId> = Vec::new();
        for p in profiles {
            for s in &ProfileSpec::standard(*p).strands {
                if s.alg != AlgId::SecretStrand && strand(s.alg).is_ok() && !wanted.contains(&s.alg)
                {
                    wanted.push(s.alg);
                }
            }
        }
        let mut strands = Vec::with_capacity(wanted.len());
        for alg in wanted {
            let (ek, dk) = make_strand(alg)?.keygen()?;
            strands.push(StrandKey { alg, ek, dk });
        }
        let sig_alg = if profiles.contains(&Profile::Maximum) {
            OperationalAlg::MlDsa87EcdsaP384Sha512
        } else {
            OperationalAlg::MlDsa65EcdsaP384Sha512
        };
        let (sig_vk, sig_sk) = OperationalComposite::new(sig_alg).keygen()?;
        Ok(Self {
            id: id.to_vec(),
            strands,
            sig_alg,
            sig_vk,
            sig_sk,
            mailboxes: vec![id.to_vec()],
            secrets: Vec::new(),
            pads: Vec::new(),
            removed: Vec::new(),
        })
    }

    /// Installs an independently provisioned pad secret ([`PadSecret`]). The pad epoch names it:
    /// a second secret with the same epoch is refused.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] for a repeated pad epoch or when the identity already
    /// holds the largest number of pad secrets.
    pub fn install_pad_secret(&mut self, pad: PadSecret) -> Result<()> {
        if self.pads.iter().any(|p| p.epoch() == pad.epoch()) {
            return Err(Error::InvalidArgument(
                "a pad secret has this epoch already",
            ));
        }
        if self.pads.len() >= MAX_PADS {
            return Err(Error::InvalidArgument("too many pad secrets"));
        }
        self.pads.push(pad);
        Ok(())
    }

    /// The pad secret of pad epoch `epoch`, if installed.
    pub(crate) fn pad_secret(&self, epoch: u64) -> Option<&PadSecret> {
        self.pads.iter().find(|p| p.epoch() == epoch)
    }

    /// Returns the primary identifier.
    pub fn id(&self) -> &[u8] {
        &self.id
    }

    /// Returns the strand algorithms that this identity holds keys for.
    pub fn algs(&self) -> Vec<AlgId> {
        self.strands.iter().map(|s| s.alg).collect()
    }

    /// Installs a relationship secret for the primary identifier, bound to the peer label
    /// `peer`. One mailbox may hold one secret per sender; the receiver finds each through the
    /// locator of the wraps sealed under it.
    ///
    /// # Errors
    ///
    /// See [`Identity::install_secret_for`].
    pub fn install_secret(&mut self, peer: &str, secret: SecretStrand) -> Result<()> {
        let primary = self.id.clone();
        self.install_secret_for(&primary, peer, secret)
    }

    /// Installs a new relationship secret for the mailbox `mailbox`, bound to the peer label
    /// `peer` (1 to 255 bytes, for example the name under which the application knows the
    /// sender). [`crate::Opened::peer`] reports the label of the relationship that
    /// authenticated a wrap.
    ///
    /// An installed relationship is never replaced by this call: a secret whose relationship
    /// identifier is already installed is refused, whatever its epoch, so a party that learns or
    /// chooses another sender's identifier cannot take over that sender's relationship. Use
    /// [`Identity::replace_secret_for`] for a deliberate re-provisioning.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RelationshipExists`] when the relationship identifier is installed, and
    /// [`Error::InvalidArgument`] when the mailbox is not registered, the label is empty or too
    /// long, or the identity already holds the largest number of secrets.
    pub fn install_secret_for(
        &mut self,
        mailbox: &[u8],
        peer: &str,
        secret: SecretStrand,
    ) -> Result<()> {
        if !self.owns(mailbox) {
            return Err(Error::InvalidArgument("the mailbox is not registered"));
        }
        check_peer_label(peer)?;
        let rel = secret.relationship();
        if self.secrets.iter().any(|i| i.secret.relationship() == rel) {
            return Err(Error::RelationshipExists);
        }
        if self
            .secrets
            .iter()
            .any(|i| i.mailbox == mailbox && i.peer == peer)
        {
            // Receivers authorize on the peer label: one label names one relationship of a
            // mailbox.
            return Err(Error::InvalidArgument(
                "the peer label is already installed for this mailbox",
            ));
        }
        if self.secrets.len() >= MAX_RELATIONSHIPS {
            return Err(Error::InvalidArgument("too many relationship secrets"));
        }
        self.secrets.push(Installed::new(mailbox, peer, secret));
        Ok(())
    }

    /// Replaces the installed secret of the relationship that `secret` names, deliberately (for
    /// example after a compromise or when the sender re-provisions). The caller proves that it
    /// knows what it replaces: `old_check_value` must equal the key check value of the installed
    /// secret at its current epoch ([`Identity::relationships`] shows it), and the mailbox and
    /// the peer label must be those the relationship was installed for.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoSecret`] when the relationship is not installed,
    /// [`Error::KeyCheckValue`] when `old_check_value` does not match, and
    /// [`Error::InvalidArgument`] when the mailbox or the peer label differs.
    pub fn replace_secret_for(
        &mut self,
        mailbox: &[u8],
        peer: &str,
        secret: SecretStrand,
        old_check_value: &[u8; CHECK_VALUE_LEN],
    ) -> Result<()> {
        let rel = secret.relationship();
        let slot = self
            .secrets
            .iter_mut()
            .find(|i| i.secret.relationship() == rel)
            .ok_or(Error::NoSecret)?;
        if !ct_eq(&slot.secret.check_value(), old_check_value) {
            return Err(Error::KeyCheckValue);
        }
        if slot.mailbox != mailbox || slot.peer != peer {
            return Err(Error::InvalidArgument(
                "the relationship is bound to another mailbox or peer label",
            ));
        }
        *slot = Installed::new(mailbox, peer, secret);
        Ok(())
    }

    /// Removes the secret of `relationship`. Returns true when one was installed.
    pub fn remove_secret(&mut self, relationship: &[u8; RELATIONSHIP_LEN]) -> bool {
        let before = self.secrets.len();
        self.secrets
            .retain(|i| i.secret.relationship() != *relationship);
        let gone = before != self.secrets.len();
        if gone && !self.removed.contains(relationship) {
            self.removed.push(*relationship);
        }
        gone
    }

    /// Registers an additional recipient identifier (an alias) that senders may address,
    /// optionally with a relationship secret for it and the peer label it is bound to.
    ///
    /// # Errors
    ///
    /// Returns an error for a bad or duplicate alias, or when the secret cannot be installed.
    pub fn add_alias(
        &mut self,
        alias: impl AsRef<[u8]>,
        secret: Option<(&str, SecretStrand)>,
    ) -> Result<()> {
        let alias = alias.as_ref();
        if alias.is_empty() || alias.len() > MAX_ID || self.owns(alias) {
            return Err(Error::InvalidArgument(
                "alias is empty, too long or a duplicate",
            ));
        }
        if self.mailboxes.len() >= MAX_RELATIONSHIPS {
            return Err(Error::InvalidArgument("too many mailboxes"));
        }
        self.mailboxes.push(alias.to_vec());
        if let Some((peer, s)) = secret {
            if let Err(e) = self.install_secret_for(alias, peer, s) {
                self.mailboxes.pop();
                return Err(e);
            }
        }
        Ok(())
    }

    /// Returns true when this identity answers to the recipient identifier `id`.
    pub fn owns(&self, id: &[u8]) -> bool {
        self.mailboxes.iter().any(|m| m == id)
    }

    /// Returns the mailboxes, the primary identifier first.
    pub fn mailboxes(&self) -> impl Iterator<Item = &[u8]> {
        self.mailboxes.iter().map(Vec::as_slice)
    }

    /// Returns the public description of every installed relationship.
    pub fn relationships(&self) -> Vec<RelationshipInfo> {
        self.secrets
            .iter()
            .map(|i| RelationshipInfo {
                relationship: i.secret.relationship(),
                mailbox: i.mailbox.clone(),
                peer: i.peer.clone(),
                epoch: i.secret.epoch(),
                check_value: i.secret.check_value(),
            })
            .collect()
    }

    /// The epoch of every installed relationship, as `(relationship, epoch)` pairs sorted by
    /// relationship: the value to keep in a store that cannot be rolled back together with the
    /// identity file (an HSM counter, a signed log, a database row under separate backup
    /// control). Take it after every [`Identity::advance_secret`] and commit.
    ///
    /// The identity file cannot detect by itself that the whole file was replaced by an older
    /// copy: every field is internally consistent. [`Identity::check_not_rolled_back`] closes
    /// that gap against a checkpoint held elsewhere.
    pub fn epoch_checkpoint(&self) -> Vec<([u8; RELATIONSHIP_LEN], u64)> {
        let mut v: Vec<_> = self
            .secrets
            .iter()
            .map(|i| (i.secret.relationship(), i.secret.epoch()))
            .collect();
        v.sort_unstable();
        v
    }

    /// Checks this identity against a checkpoint of [`Identity::epoch_checkpoint`] taken
    /// earlier: every relationship of the checkpoint must be installed at an epoch at least as
    /// high. Call it right after loading an identity file, before the first open.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Rollback`] when a relationship is missing or behind its checkpoint. A
    /// relationship removed with [`Identity::remove_secret`] on this value is skipped. That
    /// record is not persisted, so after a reload take a new checkpoint following a removal.
    pub fn check_not_rolled_back(
        &self,
        checkpoint: &[([u8; RELATIONSHIP_LEN], u64)],
    ) -> Result<()> {
        for (rel, epoch) in checkpoint {
            match self
                .secrets
                .iter()
                .find(|i| i.secret.relationship() == *rel)
            {
                Some(i) if i.secret.epoch() >= *epoch => {}
                None if self.removed.contains(rel) => {}
                _ => return Err(Error::Rollback),
            }
        }
        Ok(())
    }

    /// Returns the mailbox, peer label and secret of `relationship`, if installed.
    pub fn relationship(&self, relationship: &[u8; RELATIONSHIP_LEN]) -> Option<RelationshipInfo> {
        self.relationships()
            .into_iter()
            .find(|i| i.relationship == *relationship)
    }

    /// Returns the secret of `relationship`, if installed, with its storage secret for blind
    /// index keys.
    pub fn secret(&self, relationship: &[u8; RELATIONSHIP_LEN]) -> Option<&SecretStrand> {
        self.secrets
            .iter()
            .find(|i| i.secret.relationship() == *relationship)
            .map(|i| &i.secret)
    }

    /// Returns `(peer label, secret)` of every relationship installed for `mailbox`, in
    /// installation order.
    pub(crate) fn mailbox_secrets<'a>(
        &'a self,
        mailbox: &'a [u8],
    ) -> impl Iterator<Item = (&'a str, &'a SecretStrand, Vec<abri_envelope::HintKey>)> + 'a {
        self.secrets
            .iter()
            .filter(move |i| i.mailbox == mailbox)
            .map(|i| (i.peer.as_str(), &i.secret, i.hints()))
    }

    /// Commits the epoch of an envelope that has just opened under `relationship`
    /// ([`crate::Opened::relationship`] and [`crate::Opened::epoch`] name them): the committed epoch
    /// moves toward it by a bounded step and the epochs it leaves stay in the window
    /// ([`SecretStrand::commit_epoch`]).
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoSecret`] when the relationship is not installed and
    /// [`Error::EpochTooFar`] when `opened` is too far ahead.
    pub fn commit_epoch(
        &mut self,
        relationship: &[u8; RELATIONSHIP_LEN],
        opened: u64,
        now: u64,
    ) -> Result<crate::epoch::EpochCommit> {
        let slot = self
            .secrets
            .iter_mut()
            .find(|i| i.secret.relationship() == *relationship)
            .ok_or(Error::NoSecret)?;
        slot.secret.commit_epoch(opened, &slot.mailbox, now)
    }

    /// Advances the secret of `relationship` by one epoch (the old secret is destroyed).
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoSecret`] when the relationship is not installed.
    pub fn advance_secret(&mut self, relationship: &[u8; RELATIONSHIP_LEN]) -> Result<()> {
        let slot = self
            .secrets
            .iter_mut()
            .find(|i| i.secret.relationship() == *relationship)
            .ok_or(Error::NoSecret)?;
        slot.secret.advance(&slot.mailbox)
    }

    /// Returns the signer key identifier of this identity's operational signing key, as
    /// [`PeerBundle::signer_id`] computes it.
    pub fn signer_id(&self) -> [u8; 64] {
        signer_id_of(self.sig_alg, &self.sig_vk)
    }

    /// Returns a record replay store key derived from this identity's operational signing
    /// secret: `dkdf_pair(K0, sig_sk, "ABRI-RECORD-STORE-KEY-v1")` with `K0` the all-zero pair,
    /// so the derivation is a keyed extraction of a secret the identity already holds.
    ///
    /// The key changes when the signing secret changes. A deployment that replaces the signing
    /// key and must keep its store passes a stored key through
    /// [`crate::replay::RecordStoreKey::from_bytes`] instead.
    pub fn record_store_key(&self) -> crate::replay::RecordStoreKey {
        let pair = abri_core::dkdf_pair(
            &abri_core::KeyPair::zero(),
            &self.sig_sk,
            crate::labels::RECORD_STORE_KEY,
        );
        crate::replay::RecordStoreKey::from_pair(pair)
    }

    /// Returns the 32-byte owner fingerprint that binds a record replay store to this identity:
    /// the first 32 bytes of `digest2("ABRI-RECORD-STORE-OWNER-v1", [signer key identifier])`.
    /// It is public and stable across bundle re-exports (it does not depend on validity time).
    /// It identifies the owner; it does not authenticate the store, which is the job of the
    /// store's keyed tag.
    pub fn record_store_owner(&self) -> [u8; 32] {
        let full = digest2(crate::labels::RECORD_STORE_OWNER, &[&self.signer_id()]);
        let mut out = [0u8; 32];
        out.copy_from_slice(&full[..32]);
        out
    }

    pub(crate) fn strand_key(&self, alg: AlgId) -> Option<(&[u8], &[u8])> {
        self.strands
            .iter()
            .find(|s| s.alg == alg)
            .map(|s| (s.ek.as_slice(), s.dk.as_slice()))
    }

    /// Exports the public bundle of the primary identifier, valid for one year from now.
    ///
    /// # Errors
    ///
    /// Returns an error when the clock is unavailable or signing fails.
    pub fn export_public(&self) -> Result<PeerBundle> {
        self.export_public_until(unix_now()?.saturating_add(DEFAULT_BUNDLE_VALIDITY_SECS))
    }

    /// Exports the public bundle of the primary identifier with an explicit validity end.
    ///
    /// # Errors
    ///
    /// Returns an error when signing fails.
    pub fn export_public_until(&self, valid_until: u64) -> Result<PeerBundle> {
        self.bundle_for(&self.id, valid_until, abri_sig::MlDsaEngine::Twin)
    }

    /// Exports the bundle of a registered alias.
    ///
    /// # Errors
    ///
    /// Returns an error when the alias is not registered or signing fails.
    pub fn export_public_as(&self, alias: &[u8], valid_until: u64) -> Result<PeerBundle> {
        self.bundle_with_engine(alias, valid_until, abri_sig::MlDsaEngine::Twin)
    }

    /// Exports the bundle of the mailbox `id` (the primary identifier or an alias), signed on
    /// the ML-DSA engine `engine`.
    pub(crate) fn bundle_with_engine(
        &self,
        id: &[u8],
        valid_until: u64,
        engine: abri_sig::MlDsaEngine,
    ) -> Result<PeerBundle> {
        if !self.owns(id) {
            return Err(Error::InvalidArgument("alias is not registered"));
        }
        self.bundle_for(id, valid_until, engine)
    }

    fn bundle_for(
        &self,
        id: &[u8],
        valid_until: u64,
        engine: abri_sig::MlDsaEngine,
    ) -> Result<PeerBundle> {
        let mut bundle = PeerBundle {
            id: id.to_vec(),
            keys: self.strands.iter().map(|s| (s.alg, s.ek.clone())).collect(),
            sig_alg: self.sig_alg,
            sig_vk: self.sig_vk.clone(),
            valid_until,
            signature: Vec::new(),
            secret: None,
            pad: None,
        };
        bundle.signature = self.sign_with_engine(engine, &bundle.body(), BUNDLE_CONTEXT)?;
        Ok(bundle)
    }

    /// Signs `msg` with the operational composite signature under the context `ctx` (at most 255
    /// bytes), without a policy: on the twin ML-DSA engine, which releases a signature only when
    /// both implementations produce it byte for byte. [`crate::Engine`] signs on the engine its
    /// policy selects instead.
    ///
    /// # Errors
    ///
    /// Returns an error when the context is too long or signing fails.
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        self.sign_with_engine(abri_sig::MlDsaEngine::Twin, msg, ctx)
    }

    /// Returns the operational signature algorithm.
    pub(crate) fn sig_alg(&self) -> OperationalAlg {
        self.sig_alg
    }

    /// Like [`Identity::sign`], on the ML-DSA engine that the engine selected under its policy.
    pub(crate) fn sign_with_engine(
        &self,
        engine: abri_sig::MlDsaEngine,
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<Vec<u8>> {
        Ok(OperationalComposite::with_engine(self.sig_alg, engine).sign(&self.sig_sk, msg, ctx)?)
    }

    /// Turns the identity into the key set of `abri_ops::shred`, for crypto-shredding. The
    /// identity is consumed.
    pub fn into_subject_keys(self) -> SubjectKeys {
        let mut keys = SubjectKeys::new(&self.id);
        for s in &self.strands {
            keys.add_strand(s.alg, s.ek.clone(), s.dk.clone());
        }
        if let Some(i) = self.secrets.iter().find(|i| i.mailbox == self.id) {
            keys.set_secret(i.secret.pair().clone());
        }
        keys
    }

    /// Returns the exact length of [`Identity::to_secret_bytes`].
    fn secret_bytes_len(&self) -> usize {
        let mut n = 1 + 4 + self.id.len() + 4;
        for st in &self.strands {
            n += 2 + 4 + st.ek.len() + 4 + st.dk.len();
        }
        n += 1 + 4 + self.sig_vk.len() + 4 + self.sig_sk.len() + 4;
        n += self.mailboxes.iter().map(|m| 4 + m.len()).sum::<usize>();
        n += 4;
        n += self
            .secrets
            .iter()
            .map(|i| {
                4 + i.mailbox.len()
                    + 4
                    + i.peer.len()
                    + 4
                    + RELATIONSHIP_LEN
                    + 8
                    + 4
                    + 64
                    + 4
                    + 64
                    + WINDOW_FIXED_LEN
                    + i.secret.window_state().retained.len() * (8 + 4 + 64 + 8)
            })
            .sum::<usize>();
        n += 4 + self.pads.len() * (8 + 4 + 64);
        n
    }

    /// Encodes every key. The result is secret material: keep it in an HSM or a protected store.
    ///
    /// ```text
    /// u8 version (4) || bytes(id) || u32 n || (u16 alg || bytes(ek) || bytes(dk))*
    /// || u8 sig_alg || bytes(sig_vk) || bytes(sig_sk) || u32 m || bytes(mailbox)*
    /// || u32 k || (bytes(mailbox) || bytes(peer label) || bytes(relationship:16) || u64 epoch
    ///              || bytes(secret:64) || bytes(root:64)
    ///              || u64 keep || u64 transit_secs || u64 last_commit_at (u64::MAX: none)
    ///              || u32 r || (u64 epoch || bytes(secret:64) || u64 superseded_at)*)*
    /// || u32 p || (u64 pad epoch || bytes(pad secret:64))*
    /// ```
    ///
    /// The encoding is written into a zeroizing buffer sized exactly up front, so no unwiped
    /// copy is left behind.
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let len = self.secret_bytes_len();
        let mut e = SecretEncoder::with_capacity(len);
        e.put_u8(IDENTITY_VERSION)
            .put_bytes(&self.id)
            .put_u32(self.strands.len() as u32);
        for st in &self.strands {
            e.put_u16(st.alg.code()).put_bytes(&st.ek).put_bytes(&st.dk);
        }
        e.put_u8(sig_tag(self.sig_alg))
            .put_bytes(&self.sig_vk)
            .put_bytes(&self.sig_sk);
        e.put_u32(self.mailboxes.len() as u32);
        for m in &self.mailboxes {
            e.put_bytes(m);
        }
        e.put_u32(self.secrets.len() as u32);
        for i in &self.secrets {
            e.put_bytes(&i.mailbox)
                .put_bytes(i.peer.as_bytes())
                .put_bytes(&i.secret.relationship())
                .put_u64(i.secret.epoch())
                .put_bytes(&i.secret.to_bytes()[..])
                .put_bytes(&i.secret.root().to_bytes()[..]);
            let w = i.secret.window_state();
            e.put_u64(w.keep)
                .put_u64(w.transit_secs)
                .put_u64(w.last_commit_at)
                .put_u32(w.retained.len() as u32);
            for (epoch, pair, superseded_at) in &w.retained {
                e.put_u64(*epoch)
                    .put_bytes(&pair.to_bytes()[..])
                    .put_u64(*superseded_at);
            }
        }
        e.put_u32(self.pads.len() as u32);
        for p in &self.pads {
            e.put_u64(p.epoch()).put_bytes(&p.key().to_bytes()[..]);
        }
        debug_assert_eq!(e.len(), len);
        e.finish()
    }

    /// Decodes the output of [`Identity::to_secret_bytes`], with strict checks of every length.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed input.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        if d.get_u8()? != IDENTITY_VERSION {
            return Err(Error::Format("unknown identity version"));
        }
        let id = d.get_bytes()?.to_vec();
        if id.is_empty() || id.len() > MAX_ID {
            return Err(Error::Format("identifier length"));
        }
        let n = d.get_u32()? as usize;
        if n > MAX_KEYS {
            return Err(Error::Format("too many keys"));
        }
        let mut strands = Vec::with_capacity(n);
        let mut seen = BTreeSet::new();
        for _ in 0..n {
            let code = d.get_u16()?;
            let alg = AlgId::from_code(code).ok_or(abri_core::Error::UnknownAlgorithm(code))?;
            let ek = d.get_bytes()?.to_vec();
            let dk = Zeroizing::new(d.get_bytes()?.to_vec());
            let s = make_strand(alg)?;
            if ek.len() != s.ek_len() || dk.is_empty() || !seen.insert(alg) {
                return Err(Error::Format("strand key length or duplicate"));
            }
            strands.push(StrandKey { alg, ek, dk });
        }
        let sig_alg = sig_from_tag(d.get_u8()?)?;
        let sig_vk = d.get_bytes()?.to_vec();
        let sig_sk = Zeroizing::new(d.get_bytes()?.to_vec());
        let m = d.get_u32()? as usize;
        if m == 0 || m > MAX_RELATIONSHIPS {
            return Err(Error::Format("mailbox count"));
        }
        let mut mailboxes: Vec<Vec<u8>> = Vec::with_capacity(m);
        let mut names = BTreeSet::new();
        for _ in 0..m {
            let mid = d.get_bytes()?;
            if mid.is_empty() || mid.len() > MAX_ID || !names.insert(mid) {
                return Err(Error::Format("mailbox length or duplicate"));
            }
            mailboxes.push(mid.to_vec());
        }
        let k = d.get_u32()? as usize;
        if k > MAX_RELATIONSHIPS {
            return Err(Error::Format("relationship count"));
        }
        let mut secrets: Vec<Installed> = Vec::with_capacity(k);
        let mut rels = BTreeSet::new();
        let mut labels = BTreeSet::new();
        for _ in 0..k {
            let mailbox = d.get_bytes()?;
            let peer = d.get_str()?;
            check_peer_label(peer).map_err(|_| Error::Format("peer label length"))?;
            let rel: [u8; RELATIONSHIP_LEN] = d
                .get_bytes()?
                .try_into()
                .map_err(|_| Error::Format("relationship length"))?;
            let epoch = d.get_u64()?;
            let raw = d.get_bytes()?;
            let raw_root = d.get_bytes()?;
            if raw.len() != 64 || raw_root.len() != 64 {
                return Err(Error::Format("secret length"));
            }
            if !names.contains(mailbox)
                || !rels.insert(rel)
                || !labels.insert((mailbox.to_vec(), peer.to_string()))
            {
                return Err(Error::Format("secret of an unknown mailbox or duplicate"));
            }
            let mut arr = Zeroizing::new([0u8; 64]);
            arr.copy_from_slice(raw);
            let mut root = Zeroizing::new([0u8; 64]);
            root.copy_from_slice(raw_root);
            let keep = d.get_u64()?;
            let transit_secs = d.get_u64()?;
            let last_commit_at = d.get_u64()?;
            let nr = d.get_u32()? as usize;
            if nr as u64 > crate::epoch::MAX_EPOCH_BEHIND || keep > crate::epoch::MAX_EPOCH_BEHIND {
                return Err(Error::Format("retained epochs"));
            }
            let mut retained = Vec::with_capacity(nr);
            let mut seen_epochs = BTreeSet::new();
            for _ in 0..nr {
                let re = d.get_u64()?;
                let rp = d.get_bytes()?;
                let sup = d.get_u64()?;
                if rp.len() != 64
                    || re >= epoch
                    || epoch - re > crate::epoch::MAX_EPOCH_BEHIND
                    || !seen_epochs.insert(re)
                {
                    return Err(Error::Format("retained epoch"));
                }
                let mut a = Zeroizing::new([0u8; 64]);
                a.copy_from_slice(rp);
                retained.push((re, abri_core::KeyPair::from_bytes(*a), sup));
            }
            secrets.push(Installed::new(
                mailbox,
                peer,
                SecretStrand::from_parts_with_root(
                    rel,
                    abri_core::KeyPair::from_bytes(*arr),
                    abri_core::KeyPair::from_bytes(*root),
                    epoch,
                )
                .with_window_state(crate::epoch::WindowState {
                    keep,
                    transit_secs,
                    last_commit_at,
                    retained,
                }),
            ));
        }
        let np = d.get_u32()? as usize;
        if np > MAX_PADS {
            return Err(Error::Format("pad secret count"));
        }
        let mut pads: Vec<PadSecret> = Vec::with_capacity(np);
        for _ in 0..np {
            let pe = d.get_u64()?;
            let raw = d.get_bytes()?;
            if raw.len() != 64 || pads.iter().any(|p| p.epoch() == pe) {
                return Err(Error::Format("pad secret length or duplicate"));
            }
            let mut a = Zeroizing::new([0u8; 64]);
            a.copy_from_slice(raw);
            pads.push(PadSecret::from_parts(
                pe,
                abri_core::KeyPair::from_bytes(*a),
            ));
        }
        d.end()?;
        if mailboxes[0] != id {
            return Err(Error::Format("primary mailbox"));
        }
        // The signing key must match the stored verifying key.
        let derived = OperationalComposite::new(sig_alg).public_key(&sig_sk)?;
        if derived != sig_vk {
            return Err(Error::Format(
                "signing key does not match its verifying key",
            ));
        }
        Ok(Self {
            id,
            strands,
            sig_alg,
            sig_vk,
            sig_sk,
            mailboxes,
            secrets,
            pads,
            removed: Vec::new(),
        })
    }

    /// Saves the identity to `path`, protected by `passphrase`: Argon2id (RFC 9106) derives a key
    /// pair, and the cascade AEAD (AES-256-GCM inside ChaCha20-Poly1305) protects the content.
    /// The file is written atomically with mode 0600 ([`crate::fsio::write_private_atomic`]), so
    /// a crash never destroys an existing copy. An empty pass phrase is refused; the strength of
    /// the pass phrase is the caller's responsibility.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Parameters`] for an empty pass phrase, and an error when hashing,
    /// encryption or writing fails.
    pub fn save(&self, path: impl AsRef<Path>, passphrase: &[u8]) -> Result<()> {
        let bytes = self.to_protected_bytes(passphrase, &PasswordParams::rfc9106_second())?;
        crate::fsio::write_private_atomic(path, &bytes)
    }

    /// Loads an identity saved by [`Identity::save`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unlock`] for a wrong pass phrase or a damaged file.
    pub fn load(path: impl AsRef<Path>, passphrase: &[u8]) -> Result<Self> {
        let bytes = std::fs::read(path).map_err(|e| Error::Io(e.kind().to_string()))?;
        Self::from_protected_bytes(&bytes, passphrase)
    }

    /// Like [`Identity::save`], with explicit Argon2id parameters, and returns the file bytes.
    ///
    /// The parameters must be at least the second recommended option of RFC 9106 (64 MiB, 3
    /// passes, 4 lanes) and at most 1 GiB, 10 passes and 16 lanes, the range that
    /// [`Identity::from_protected_bytes`] accepts.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Parameters`] for parameters outside that range, and an error when
    /// hashing or encryption fails.
    pub fn to_protected_bytes(
        &self,
        passphrase: &[u8],
        params: &PasswordParams,
    ) -> Result<Vec<u8>> {
        params.check_identity_file()?;
        if passphrase.is_empty() {
            return Err(Error::Parameters("the pass phrase is empty"));
        }
        protect(
            FILE_MAGIC,
            FILE_LABEL,
            &self.to_secret_bytes(),
            passphrase,
            params,
        )
    }

    /// Decodes the output of [`Identity::to_protected_bytes`].
    ///
    /// The Argon2id parameters come from the file, which is untrusted input: they are refused
    /// before any hashing when they exceed 1 GiB, 10 passes or 16 lanes, or fall below 64 MiB,
    /// 3 passes or 4 lanes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Unlock`] for a wrong pass phrase or a damaged file, and
    /// [`Error::Parameters`] for parameters outside the accepted range.
    pub fn from_protected_bytes(bytes: &[u8], passphrase: &[u8]) -> Result<Self> {
        let pt = unprotect(FILE_MAGIC, FILE_LABEL, bytes, passphrase)?;
        Self::from_secret_bytes(&pt)
    }
}

/// Protects `secret` under `passphrase`: Argon2id (RFC 9106) derives a key pair, and the cascade
/// AEAD (AES-256-GCM inside ChaCha20-Poly1305) encrypts it with `magic` as associated data and
/// `label` in the key derivation.
///
/// ```text
/// magic (8) || bytes(head) || bytes(ciphertext)
/// head = u32 m_cost || u32 t_cost || u32 p_cost || bytes(salt:16) || bytes(nonce:12)
/// ```
pub(crate) fn protect(
    magic: &[u8; 8],
    label: &str,
    secret: &[u8],
    passphrase: &[u8],
    params: &PasswordParams,
) -> Result<Vec<u8>> {
    use abri_envelope::cascade::encrypt_with_nonce;
    params.check_identity_file()?;
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut salt).map_err(|_| abri_core::Error::Random)?;
    getrandom::fill(&mut nonce).map_err(|_| abri_core::Error::Random)?;
    let mut head = Encoder::new();
    head.put_u32(params.m_cost)
        .put_u32(params.t_cost)
        .put_u32(params.p_cost)
        .put_bytes(&salt)
        .put_bytes(&nonce);
    let head = head.finish();
    let keys = file_keys(passphrase, params, &salt, &head, label)?;
    let ct = encrypt_with_nonce(&keys, &nonce, magic, secret)?;
    let mut out = magic.to_vec();
    let mut e = Encoder::new();
    e.put_bytes(&head).put_bytes(&ct);
    out.extend_from_slice(&e.finish());
    Ok(out)
}

/// Opens the output of [`protect`]. The Argon2id parameters come from the file, which is
/// untrusted input: they are refused before any hashing outside the identity-file range.
pub(crate) fn unprotect(
    magic: &[u8; 8],
    label: &str,
    bytes: &[u8],
    passphrase: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    use abri_envelope::cascade::decrypt_with_nonce;
    let rest = bytes
        .strip_prefix(&magic[..])
        .ok_or(Error::Format("not a protected key file of this kind"))?;
    let mut d = Decoder::new(rest);
    let head = d.get_bytes()?;
    let ct = d.get_bytes()?;
    d.end()?;
    let mut h = Decoder::new(head);
    let params = PasswordParams {
        m_cost: h.get_u32()?,
        t_cost: h.get_u32()?,
        p_cost: h.get_u32()?,
    };
    let salt: [u8; 16] = h
        .get_bytes()?
        .try_into()
        .map_err(|_| Error::Format("salt length"))?;
    let nonce: [u8; 12] = h
        .get_bytes()?
        .try_into()
        .map_err(|_| Error::Format("nonce length"))?;
    h.end()?;
    params.check_identity_file()?;
    let keys = file_keys(passphrase, &params, &salt, head, label)?;
    let pt = decrypt_with_nonce(&keys, &nonce, magic, ct).map_err(|_| Error::Unlock)?;
    Ok(pt)
}

fn file_keys(
    passphrase: &[u8],
    params: &PasswordParams,
    salt: &[u8; 16],
    head: &[u8],
    label: &str,
) -> Result<abri_envelope::cascade::CascadeKeys> {
    let mut raw = Zeroizing::new([0u8; 64]);
    params
        .argon2(None)?
        .hash_password_into(passphrase, salt, &mut raw[..])
        .map_err(|e| Error::PasswordHash(e.to_string()))?;
    let pair = abri_core::KeyPair::from_bytes(*raw);
    Ok(abri_envelope::cascade::CascadeKeys::derive(
        &pair,
        &digest2(label, &[head]),
    ))
}
