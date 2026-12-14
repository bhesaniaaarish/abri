// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Claim verification, scope and engines.
//!
//! A claim names a canary and carries a proof of the answer: a discrete logarithm, a preimage,
//! a signature under a keyless key (SLH-DSA, or the validation-scope ML-DSA key), the destroyed
//! shared secret of a KEM canary, or the destroyed secret of an ML-DSA or cipher canary.
//! Independent [`ClaimEngine`]s check the proof. The verdict maps to a scope and to a ceiling on
//! the action it may trigger:
//!
//! * scope and ceiling derive from the target width: a claim on a canary below its deployed
//!   width (a reduced or intermediate hash rung) is a calibration result, [`Scope::Calibration`]
//!   with an [`Action::Watch`] (alarm only) ceiling, and the verdict carries the rung;
//! * at the deployed width, a keyless canary (curve, SLH-DSA, hash) speaks for the algorithm
//!   or group, so its scope is [`Scope::Algorithm`]; a destroyed-randomness canary (KEM,
//!   ML-DSA, AES-256-GCM, ChaCha20-Poly1305) comes from one implementation in one ceremony, so
//!   its scope is [`Scope::Implementation`] until canaries of two implementations of the same
//!   algorithm both fall (see [`ClaimBoard`]); a validation-scope canary (keyless ML-DSA) speaks
//!   only for the engines that accepted the forgery ([`Evidence::Validation`]), with an
//!   implementation Hold ceiling, and never escalates;
//! * engines count as independent only when their lineages differ ([`ClaimEngine::lineage`]):
//!   two curve checks on the same curve crate are one lineage. A claim confirmed by fewer than
//!   two lineages, or on which the engines disagree, may only raise an alarm
//!   ([`Action::Watch`]); an implementation-scope claim that two lineages confirm may trigger a
//!   Hold, and only a claim of algorithm scope that two independent engines confirm, with no
//!   dissent, may support an advisory proposal ([`Action::Advisory`]), which still needs the
//!   policy quorum. This matches `abri_policy::Detector::observe_claim`, which acts only on
//!   full-width claims with two independent engines.
//!
//! The standard curve engines are the curve crates and an independent arithmetic on
//! `num-bigint` ([`crate::bigcurve`]); hash claims use RustCrypto and libcrux; destroyed answers
//! are checked by the full dual digest and by a libcrux recomputation of its SHA3-256 half, and
//! cipher keys also by decryption with the AEAD crate; validation-scope ML-DSA claims run on
//! RustCrypto `ml-dsa` and `libcrux-ml-dsa`. SLH-DSA has one engine, because no independent
//! SLH-DSA implementation is in the locked dependency graph (only `slh-dsa` 0.2.0), so its
//! claims stay at the single-engine Watch ceiling (alarm only).
//!
//! This crate never changes a state; it only reports.

use std::collections::{BTreeMap, BTreeSet};

use abri_core::enc::decode_exact;
use abri_core::{ct_eq, lp, AlgKind, Decoder, Encoder, Error, Result};
use abri_sig::mldsa::{self, MlDsaImpl};
use abri_sig::{SigComponent, SlhDsa, SlhDsaParam};

use crate::bigcurve;
use crate::canary::{Canary, CanaryKind, Subject};
use crate::curves::{ed25519, nist256, nist384};
use crate::destroyed;
use crate::hashes;
use crate::kem::answer_digest;
use crate::labels;
use crate::ladder::Rung;

/// Scope of a verified claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Scope {
    /// A canary below its deployed width fell: a calibration result about attack cost that
    /// speaks for no deployed algorithm or implementation.
    Calibration,
    /// One implementation fails; the algorithm may still be sound.
    Implementation,
    /// The algorithm, group or hash family itself fails.
    Algorithm,
}

/// What kind of evidence a canary yields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Evidence {
    /// A keyless canary (curve point, SLH-DSA key, hash target): nobody ever knew the answer.
    Keyless,
    /// A destroyed-randomness canary (KEM, ML-DSA, AES-256-GCM, ChaCha20-Poly1305): the answer
    /// existed once inside one ceremony and was erased.
    DestroyedRandomness,
    /// A validation-scope canary (keyless ML-DSA): an accepted signature proves a verifier or
    /// validation flaw of the engines that accepted it, never a break of the algorithm.
    Validation,
}

/// Strongest action that a verdict may trigger. The order is the order of severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Action {
    /// Nothing.
    None,
    /// Record and watch.
    Watch,
    /// Place the algorithm or implementation on Hold (reversible).
    Hold,
    /// Support an advisory proposal to the policy quorum.
    Advisory,
}

/// A claim that a canary has been answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// Identifier of the canary, from [`Canary::id`].
    pub canary_id: [u8; 64],
    /// Proof; its format depends on the canary kind (see the constructors).
    pub proof: Vec<u8>,
}

impl Claim {
    /// Claim of a discrete logarithm: big-endian scalar for P-384 and P-256, little-endian
    /// canonical scalar for Ed25519.
    pub fn discrete_log(canary: &Canary, scalar: &[u8]) -> Self {
        Self {
            canary_id: canary.id(),
            proof: scalar.to_vec(),
        }
    }

    /// Claim of a preimage of a hash target.
    pub fn preimage(canary: &Canary, preimage: &[u8]) -> Self {
        Self {
            canary_id: canary.id(),
            proof: preimage.to_vec(),
        }
    }

    /// Claim of a destroyed shared secret.
    pub fn shared_secret(canary: &Canary, secret: &[u8]) -> Self {
        Self {
            canary_id: canary.id(),
            proof: secret.to_vec(),
        }
    }

    /// Claim of what a break of a destroyed-randomness signature or cipher canary reveals: the
    /// packed secret vectors `s1 || s2` of an ML-DSA canary, or the key of a cipher canary.
    pub fn destroyed_secret(canary: &Canary, secret: &[u8]) -> Self {
        Self {
            canary_id: canary.id(),
            proof: secret.to_vec(),
        }
    }

    /// Claim of a signature by a keyless key (SLH-DSA, or the validation-scope ML-DSA key), over
    /// any message, under the context [`labels::CLAIM_CTX`].
    pub fn signature(canary: &Canary, message: &[u8], signature: &[u8]) -> Self {
        let mut e = Encoder::new();
        e.put_bytes(message).put_bytes(signature);
        Self {
            canary_id: canary.id(),
            proof: e.finish(),
        }
    }

    /// Returns the canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_bytes(&self.canary_id).put_bytes(&self.proof);
        e.finish()
    }

    /// Decodes a claim.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed encoding or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_exact(bytes, |d| {
            let id = d.get_bytes()?;
            let canary_id: [u8; 64] = id.try_into().map_err(|_| Error::InvalidLength {
                what: "canary id",
                expected: 64,
                actual: id.len(),
            })?;
            Ok(Claim {
                canary_id,
                proof: d.get_bytes()?.to_vec(),
            })
        })
    }
}

/// A certified checkpoint head of the key event log of the relying party: its number, body
/// digest and certified time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointHead {
    /// Checkpoint number.
    pub number: u64,
    /// Digest of the checkpoint body.
    pub digest: [u8; 64],
    /// Certified (median witness) time of the checkpoint.
    pub time: u64,
}

/// Default largest age of the checkpoint head that a keyless claim carries: four hours.
pub const DEFAULT_MAX_CLAIM_HEAD_AGE_SECS: u64 = 4 * 3600;

/// A claim bound to a recent certified checkpoint head, so that a solved keyless canary cannot
/// be banked and fired at a chosen moment: the claim is valid only while the head is recent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundClaim {
    /// The claim.
    pub claim: Claim,
    /// The checkpoint head that it carries.
    pub head: CheckpointHead,
}

impl BoundClaim {
    /// Binds `claim` to `head`.
    pub fn new(claim: Claim, head: CheckpointHead) -> Self {
        Self { claim, head }
    }

    /// Returns the canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_bytes(&self.claim.encode())
            .put_u64(self.head.number)
            .put_bytes(&self.head.digest)
            .put_u64(self.head.time);
        e.finish()
    }

    /// Decodes a bound claim.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed encoding or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_exact(bytes, |d| {
            let claim = Claim::decode(d.get_bytes()?)?;
            Ok(BoundClaim {
                claim,
                head: CheckpointHead {
                    number: d.get_u64()?,
                    digest: d.get_array::<64>()?,
                    time: d.get_u64()?,
                },
            })
        })
    }
}

/// One independent way of checking a proof.
pub trait ClaimEngine: Send + Sync {
    /// Returns the engine name, which appears in verdicts.
    fn name(&self, canary: &Canary) -> String;

    /// Returns true when the engine can check claims against `canary`.
    fn applies(&self, canary: &Canary) -> bool;

    /// Checks `proof` against `canary`.
    ///
    /// # Errors
    ///
    /// Returns an error when the proof is malformed.
    fn check(&self, canary: &Canary, proof: &[u8]) -> Result<bool>;

    /// Returns the lineage of the code that does the arithmetic. Two engines are independent
    /// only when their lineages differ. The default is the engine name.
    fn lineage(&self, canary: &Canary) -> String {
        self.name(canary)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CurveMethod {
    Multiply,
    Ladder,
    BigInt,
}

/// Checks `d * G = Q` on a curve: by the curve crate's multiplication, by a double-and-add loop
/// over the same crate's group law, or by the independent `num-bigint` arithmetic.
#[derive(Debug, Clone, Copy)]
pub struct CurveEngine {
    method: CurveMethod,
}

impl CurveEngine {
    /// Engine that uses the curve crate's scalar multiplication.
    pub const fn multiply() -> Self {
        Self {
            method: CurveMethod::Multiply,
        }
    }
    /// Engine that uses a double-and-add loop over the curve crate's group law. It shares the
    /// field arithmetic of [`CurveEngine::multiply`], so it is the same lineage.
    pub const fn ladder() -> Self {
        Self {
            method: CurveMethod::Ladder,
        }
    }
    /// Engine with independent arithmetic: affine formulas over `num-bigint`
    /// ([`crate::bigcurve`]).
    pub const fn bigint() -> Self {
        Self {
            method: CurveMethod::BigInt,
        }
    }

    fn crate_engine(canary: &Canary) -> &'static str {
        match canary.kind {
            CanaryKind::KeylessP384 => nist384::ENGINE,
            CanaryKind::KeylessP256 => nist256::ENGINE,
            _ => ed25519::ENGINE,
        }
    }
}

impl ClaimEngine for CurveEngine {
    fn name(&self, canary: &Canary) -> String {
        match self.method {
            CurveMethod::Multiply => format!("{}:mul-generator", Self::crate_engine(canary)),
            CurveMethod::Ladder => format!("{}:double-and-add", Self::crate_engine(canary)),
            CurveMethod::BigInt => format!("{}:affine-double-and-add", bigcurve::ENGINE),
        }
    }
    fn lineage(&self, canary: &Canary) -> String {
        match self.method {
            CurveMethod::BigInt => bigcurve::ENGINE.to_owned(),
            _ => Self::crate_engine(canary).to_owned(),
        }
    }
    fn applies(&self, c: &Canary) -> bool {
        matches!(
            c.kind,
            CanaryKind::KeylessP384 | CanaryKind::KeylessP256 | CanaryKind::KeylessEd25519
        )
    }
    fn check(&self, c: &Canary, proof: &[u8]) -> Result<bool> {
        use CurveMethod::*;
        match (c.kind, self.method) {
            (CanaryKind::KeylessP384, Multiply) => nist384::check_mul(&c.public, proof),
            (CanaryKind::KeylessP384, Ladder) => nist384::check_ladder(&c.public, proof),
            (CanaryKind::KeylessP384, BigInt) => {
                bigcurve::check_nist(bigcurve::Nist::P384, &c.public, proof)
            }
            (CanaryKind::KeylessP256, Multiply) => nist256::check_mul(&c.public, proof),
            (CanaryKind::KeylessP256, Ladder) => nist256::check_ladder(&c.public, proof),
            (CanaryKind::KeylessP256, BigInt) => {
                bigcurve::check_nist(bigcurve::Nist::P256, &c.public, proof)
            }
            (CanaryKind::KeylessEd25519, Multiply) => ed25519::check_mul(&c.public, proof),
            (CanaryKind::KeylessEd25519, Ladder) => ed25519::check_ladder(&c.public, proof),
            (CanaryKind::KeylessEd25519, BigInt) => bigcurve::check_ed25519(&c.public, proof),
            _ => Ok(false),
        }
    }
}

/// Checks a hash preimage with the RustCrypto or the libcrux implementation.
#[derive(Debug, Clone, Copy)]
pub struct HashEngine {
    second: bool,
}

impl HashEngine {
    /// Engine on the RustCrypto `sha2` and `sha3` crates.
    pub const fn primary() -> Self {
        Self { second: false }
    }
    /// Engine on the libcrux implementations.
    pub const fn libcrux() -> Self {
        Self { second: true }
    }
}

impl ClaimEngine for HashEngine {
    fn name(&self, _: &Canary) -> String {
        if self.second {
            "libcrux-sha2-0.0.11/sha3-0.0.13"
        } else {
            "sha2-0.11.3/sha3-0.12.0"
        }
        .to_owned()
    }
    fn applies(&self, c: &Canary) -> bool {
        matches!(c.kind, CanaryKind::HashTarget(..))
    }
    fn check(&self, c: &Canary, proof: &[u8]) -> Result<bool> {
        match c.kind {
            CanaryKind::HashTarget(h, bits) => {
                Ok(hashes::matches(h, bits, &c.public, proof, self.second))
            }
            _ => Ok(false),
        }
    }
}

/// Checks an SLH-DSA signature under the keyless verifying key.
#[derive(Debug, Clone, Copy, Default)]
pub struct SlhDsaEngine;

impl ClaimEngine for SlhDsaEngine {
    fn name(&self, _: &Canary) -> String {
        "slh-dsa-0.2.0".to_owned()
    }
    fn applies(&self, c: &Canary) -> bool {
        matches!(c.kind, CanaryKind::KeylessSlhDsa(_))
    }
    fn check(&self, c: &Canary, proof: &[u8]) -> Result<bool> {
        let CanaryKind::KeylessSlhDsa(alg) = c.kind else {
            return Ok(false);
        };
        let param = SlhDsaParam::from_alg(alg).ok_or(Error::Unsupported(alg))?;
        let (msg, sig) = decode_exact(proof, |d: &mut Decoder<'_>| {
            Ok((d.get_bytes()?, d.get_bytes()?))
        })?;
        Ok(SlhDsa::new(param)
            .verify(&c.public, msg, sig, labels::CLAIM_CTX.as_bytes())
            .is_ok())
    }
}

/// Checks a destroyed shared secret against the kept digest: the primary engine recomputes the
/// whole dual digest, the second engine recomputes its SHA3-256 half with libcrux.
#[derive(Debug, Clone, Copy, Default)]
pub struct KemAnswerEngine {
    second: bool,
}

impl KemAnswerEngine {
    /// Engine that recomputes the dual digest with `abri-core`.
    pub const fn primary() -> Self {
        Self { second: false }
    }
    /// Engine that recomputes the SHA3-256 half of the dual digest with libcrux.
    pub const fn libcrux() -> Self {
        Self { second: true }
    }
}

impl ClaimEngine for KemAnswerEngine {
    fn name(&self, c: &Canary) -> String {
        let what = if matches!(c.kind, CanaryKind::KemDestroyed(_)) {
            "kem-answer"
        } else {
            "destroyed-answer"
        };
        if self.second {
            format!("libcrux-sha3-0.0.13:{what}")
        } else {
            format!("abri-core-digest2:{what}")
        }
    }
    fn lineage(&self, _: &Canary) -> String {
        if self.second {
            "libcrux-sha3-0.0.13"
        } else {
            "abri-core-digest2"
        }
        .to_owned()
    }
    fn applies(&self, c: &Canary) -> bool {
        matches!(
            c.kind,
            CanaryKind::KemDestroyed(_)
                | CanaryKind::SigDestroyed(_)
                | CanaryKind::CipherDestroyed(_)
        )
    }
    fn check(&self, c: &Canary, proof: &[u8]) -> Result<bool> {
        let Some(answer) = c.answer else {
            return Ok(false);
        };
        let (alg, label) = match c.kind {
            CanaryKind::KemDestroyed(a) => (a, labels::KEM_ANSWER),
            CanaryKind::SigDestroyed(a) | CanaryKind::CipherDestroyed(a) => {
                if proof.len() != destroyed::secret_len(a)? {
                    return Ok(false);
                }
                (a, labels::DESTROYED)
            }
            _ => return Ok(false),
        };
        if self.second {
            let mut input = lp(label.as_bytes());
            for part in [&alg.code().to_be_bytes()[..], &c.public, &c.aux, proof] {
                input.extend_from_slice(&lp(part));
            }
            return Ok(ct_eq(&libcrux_sha3::sha256(&input), &answer[..32]));
        }
        let expect = if label == labels::KEM_ANSWER {
            answer_digest(alg, &c.public, &c.aux, proof)
        } else {
            destroyed::commitment(alg, &c.public, &c.aux, proof)
        };
        Ok(ct_eq(&expect, &answer))
    }
}

/// Checks a claimed cipher canary key by decrypting the canary ciphertext with the production
/// AEAD crate and comparing the result with the public plaintext. This is a different check
/// from the commitment, on different code, so it is its own lineage.
#[derive(Debug, Clone, Copy, Default)]
pub struct CipherEngine;

impl ClaimEngine for CipherEngine {
    fn name(&self, c: &Canary) -> String {
        match c.kind {
            CanaryKind::CipherDestroyed(abri_core::AlgId::ChaCha20Poly1305) => {
                "chacha20poly1305-0.11.0:decrypt"
            }
            _ => "aes-gcm-0.11.1:decrypt",
        }
        .to_owned()
    }
    fn applies(&self, c: &Canary) -> bool {
        matches!(c.kind, CanaryKind::CipherDestroyed(_))
    }
    fn check(&self, c: &Canary, proof: &[u8]) -> Result<bool> {
        let CanaryKind::CipherDestroyed(alg) = c.kind else {
            return Ok(false);
        };
        destroyed::cipher_key_opens(c, alg, proof)
    }
}

/// Checks a signature under the keyless ML-DSA key of a validation-scope canary with one ML-DSA
/// implementation. An engine that accepts such a signature has a verifier or validation flaw.
#[derive(Debug, Clone, Copy)]
pub struct MlDsaVerifyEngine {
    implementation: MlDsaImpl,
}

impl MlDsaVerifyEngine {
    /// Engine on RustCrypto `ml-dsa`.
    pub const fn rustcrypto() -> Self {
        Self {
            implementation: MlDsaImpl::RustCrypto,
        }
    }
    /// Engine on Cryspen `libcrux-ml-dsa`.
    pub const fn libcrux() -> Self {
        Self {
            implementation: MlDsaImpl::Libcrux,
        }
    }
}

impl ClaimEngine for MlDsaVerifyEngine {
    fn name(&self, _: &Canary) -> String {
        self.implementation.name().to_owned()
    }
    fn applies(&self, c: &Canary) -> bool {
        matches!(c.kind, CanaryKind::KeylessMlDsa(_))
    }
    fn check(&self, c: &Canary, proof: &[u8]) -> Result<bool> {
        let CanaryKind::KeylessMlDsa(alg) = c.kind else {
            return Ok(false);
        };
        let level = destroyed::ml_dsa_level(alg)?;
        let (msg, sig) = decode_exact(proof, |d: &mut Decoder<'_>| {
            Ok((d.get_bytes()?, d.get_bytes()?))
        })?;
        Ok(mldsa::verify_single(
            level,
            self.implementation,
            &c.public,
            msg,
            labels::CLAIM_CTX.as_bytes(),
            sig,
        ))
    }
}

/// Checks that `head` is certified, not in the future and at most `max_age_secs` old at `now`.
///
/// # Errors
///
/// Returns [`Error::NonCanonical`] otherwise.
pub fn check_head(
    head: &CheckpointHead,
    now: u64,
    max_age_secs: u64,
    certified: &dyn Fn(&CheckpointHead) -> bool,
) -> Result<()> {
    if !certified(head) {
        return Err(Error::NonCanonical(
            "the claim's checkpoint head is not a certified checkpoint",
        ));
    }
    if head.time > now {
        return Err(Error::NonCanonical(
            "the claim's checkpoint head is from the future",
        ));
    }
    if now - head.time > max_age_secs {
        return Err(Error::NonCanonical("the claim's checkpoint head is stale"));
    }
    Ok(())
}

/// Outcome of a verified claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// Canary the claim answered.
    pub canary_id: [u8; 64],
    /// What the claim speaks about.
    pub subject: Subject,
    /// Scope of the claim.
    pub scope: Scope,
    /// Rung of the canary relative to its subject ([`Canary::rung`]).
    pub rung: Rung,
    /// Number of distinct engine lineages that confirmed the proof.
    pub independent_engines: usize,
    /// Names of the engines that confirmed the proof.
    pub engines: Vec<String>,
    /// Names of the engines that rejected it. A non-empty list means the engines disagree.
    pub dissent: Vec<String>,
    /// Implementation concerned: the producer of a destroyed-randomness canary, or the engines
    /// that accepted a validation-scope forgery (joined by `+`).
    pub implementation: Option<String>,
    /// Kind of evidence of the canary.
    pub evidence: Evidence,
    /// Strongest action the verdict may trigger.
    pub ceiling: Action,
}

/// Verifies claims with a set of engines.
pub struct ClaimVerifier {
    engines: Vec<Box<dyn ClaimEngine>>,
}

impl Default for ClaimVerifier {
    fn default() -> Self {
        Self::standard()
    }
}

impl ClaimVerifier {
    /// Returns a verifier with the standard engines: two independent lineages for each curve
    /// (the curve crate and `num-bigint`), for each hash family (RustCrypto and libcrux) and for
    /// destroyed-randomness answers (`abri-core` and libcrux), a third for cipher canaries (the
    /// AEAD crate), both ML-DSA implementations for validation-scope canaries, and one for
    /// SLH-DSA (no second SLH-DSA implementation is in the locked dependency graph).
    pub fn standard() -> Self {
        Self {
            engines: vec![
                Box::new(CurveEngine::multiply()),
                Box::new(CurveEngine::bigint()),
                Box::new(HashEngine::primary()),
                Box::new(HashEngine::libcrux()),
                Box::new(SlhDsaEngine),
                Box::new(KemAnswerEngine::primary()),
                Box::new(KemAnswerEngine::libcrux()),
                Box::new(CipherEngine),
                Box::new(MlDsaVerifyEngine::rustcrypto()),
                Box::new(MlDsaVerifyEngine::libcrux()),
            ],
        }
    }

    /// Returns a verifier with exactly `engines`.
    pub fn with_engines(engines: Vec<Box<dyn ClaimEngine>>) -> Self {
        Self { engines }
    }

    /// Verifies `claim` against `canary`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NonCanonical`] when the canary fails validation or the claim names
    /// another canary, [`Error::VerificationFailed`] when no engine confirms the proof (a wrong
    /// answer), and the engines' error when the proof is malformed for every engine.
    pub fn verify(&self, canary: &Canary, claim: &Claim) -> Result<Verdict> {
        canary.validate()?;
        self.verify_trusted(canary, claim)
    }

    /// Verifies a claim bound to a certified checkpoint head. The head must be certified
    /// (`certified` says so, against the relying party's anchor), not from the future and at
    /// most `max_age_secs` older than `now`; only then are the engines run. Keyless claims
    /// reach a policy decision only through this entry point.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NonCanonical`] when the head is not certified, is in the future or is
    /// stale, and the errors of [`ClaimVerifier::verify`].
    pub fn verify_bound(
        &self,
        canary: &Canary,
        bound: &BoundClaim,
        now: u64,
        max_age_secs: u64,
        certified: &dyn Fn(&CheckpointHead) -> bool,
    ) -> Result<(Verdict, CheckpointHead)> {
        check_head(&bound.head, now, max_age_secs, certified)?;
        let verdict = self.verify(canary, &bound.claim)?;
        Ok((verdict, bound.head))
    }

    /// As [`ClaimVerifier::verify`], but trusts the canary without re-deriving it. Used by
    /// tests that plant a known answer.
    pub(crate) fn verify_trusted(&self, canary: &Canary, claim: &Claim) -> Result<Verdict> {
        if !ct_eq(&claim.canary_id, &canary.id()) {
            return Err(Error::NonCanonical("claim names another canary"));
        }
        let mut confirm = Vec::new();
        let mut lineages = BTreeSet::new();
        let mut dissent = Vec::new();
        let mut first_err = None;
        let mut applicable = 0usize;
        for e in self.engines.iter().filter(|e| e.applies(canary)) {
            applicable += 1;
            match e.check(canary, &claim.proof) {
                Ok(true) => {
                    confirm.push(e.name(canary));
                    lineages.insert(e.lineage(canary));
                }
                Ok(false) => dissent.push(e.name(canary)),
                Err(err) => {
                    first_err.get_or_insert(err);
                    dissent.push(e.name(canary));
                }
            }
        }
        if applicable == 0 {
            return Err(Error::Backend("no engine applies to this canary"));
        }
        if confirm.is_empty() {
            return Err(match first_err {
                Some(err) if dissent.len() == applicable => err,
                _ => Error::VerificationFailed,
            });
        }
        let rung = canary.rung();
        let evidence = match canary.kind {
            CanaryKind::KemDestroyed(_)
            | CanaryKind::SigDestroyed(_)
            | CanaryKind::CipherDestroyed(_) => Evidence::DestroyedRandomness,
            CanaryKind::KeylessMlDsa(_) => Evidence::Validation,
            _ => Evidence::Keyless,
        };
        let scope = match evidence {
            _ if rung != Rung::Deployed => Scope::Calibration,
            Evidence::DestroyedRandomness | Evidence::Validation => Scope::Implementation,
            Evidence::Keyless => Scope::Algorithm,
        };
        let agreed = lineages.len() >= 2 && dissent.is_empty();
        let ceiling = match (scope, evidence) {
            (Scope::Calibration, _) => Action::Watch,
            // The accepting engine is itself the evidence of its own fault; the other engine is
            // expected to dissent. A validation flaw Holds that implementation only.
            (_, Evidence::Validation) => Action::Hold,
            (Scope::Algorithm, _) if agreed => Action::Advisory,
            (Scope::Implementation, _) if agreed => Action::Hold,
            // One lineage, or engines that disagree: alarm only.
            _ => Action::Watch,
        };
        let implementation = match evidence {
            Evidence::Validation => Some(confirm.join("+")),
            _ => canary
                .implementation
                .as_ref()
                .map(|i| i.implementation.clone()),
        };
        Ok(Verdict {
            canary_id: canary.id(),
            subject: canary.subject(),
            scope,
            rung,
            independent_engines: if dissent.is_empty() || evidence == Evidence::Validation {
                lineages.len()
            } else {
                0
            },
            engines: confirm,
            dissent,
            implementation,
            evidence,
            ceiling,
        })
    }
}

/// Combined view of the verified claims about one subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    /// Subject assessed.
    pub subject: Subject,
    /// Combined scope.
    pub scope: Scope,
    /// Every engine that confirmed a claim.
    pub engines: BTreeSet<String>,
    /// Implementations whose KEM canaries fell.
    pub implementations: BTreeSet<String>,
    /// Number of verdicts combined.
    pub claims: usize,
    /// Strongest action the evidence supports.
    pub ceiling: Action,
}

/// Collects verdicts and combines them per subject.
///
/// If KEM canaries of two different implementations of the same algorithm both fall, the
/// failure is not specific to one implementation, so the scope becomes
/// [`Scope::Algorithm`] and the ceiling [`Action::Advisory`]. One implementation alone stays at
/// [`Action::Hold`].
#[derive(Debug, Default, Clone)]
pub struct ClaimBoard {
    verdicts: Vec<Verdict>,
}

impl ClaimBoard {
    /// Creates an empty board.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a verdict.
    pub fn record(&mut self, v: Verdict) {
        if !self.verdicts.contains(&v) {
            self.verdicts.push(v);
        }
    }

    /// Returns the recorded verdicts.
    pub fn verdicts(&self) -> &[Verdict] {
        &self.verdicts
    }

    /// Combines the verdicts about `subject`, or returns `None` when there are none.
    pub fn assess(&self, subject: &Subject) -> Option<Assessment> {
        let mine: Vec<&Verdict> = self
            .verdicts
            .iter()
            .filter(|v| &v.subject == subject)
            .collect();
        if mine.is_empty() {
            return None;
        }
        let engines: BTreeSet<String> = mine
            .iter()
            .flat_map(|v| v.engines.iter().cloned())
            .collect();
        let implementations: BTreeSet<String> = mine
            .iter()
            .filter_map(|v| v.implementation.clone())
            .collect();
        let mut scope = Scope::Calibration;
        let mut ceiling = Action::None;
        for v in &mine {
            scope = scope.max(v.scope);
            ceiling = ceiling.max(v.ceiling);
        }
        // Destroyed-randomness canaries of two implementations at the deployed width, each
        // confirmed by two independent lineages, point at the algorithm. Validation-scope
        // verdicts never escalate: they speak only about the engines that accepted.
        let fallen: BTreeSet<String> = mine
            .iter()
            .filter(|v| {
                v.scope == Scope::Implementation
                    && v.evidence == Evidence::DestroyedRandomness
                    && v.independent_engines >= 2
            })
            .filter_map(|v| v.implementation.clone())
            .collect();
        if fallen.len() >= 2 {
            scope = Scope::Algorithm;
            ceiling = Action::Advisory;
        }
        Some(Assessment {
            subject: *subject,
            scope,
            engines,
            implementations,
            claims: mine.len(),
            ceiling,
        })
    }

    /// Returns the subjects with at least one verdict, with their assessments.
    pub fn assess_all(&self) -> BTreeMap<Subject, Assessment> {
        self.verdicts
            .iter()
            .filter_map(|v| self.assess(&v.subject).map(|a| (v.subject, a)))
            .collect()
    }
}

/// Returns true for canary kinds that a KEM claim concerns.
pub fn is_kem_canary(c: &Canary) -> bool {
    matches!(c.kind, CanaryKind::KemDestroyed(a) if a.kind() == AlgKind::Kem)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hashes::HashFn;
    use crate::kem::build_with_answer;
    use abri_core::{AlgId, Group};
    use abri_strands::{strand, MlKemSet, RustCryptoMlKem};

    #[test]
    fn reduced_hash_claim_is_calibration_with_a_watch_ceiling() {
        let c = Canary::hash_target(HashFn::Sha256, 16, "cal").unwrap();
        let x = (0u32..)
            .map(|i| i.to_be_bytes())
            .find(|p| hashes::matches(HashFn::Sha256, 16, &c.public, p, false))
            .unwrap();
        let v = ClaimVerifier::standard()
            .verify(&c, &Claim::preimage(&c, &x))
            .unwrap();
        assert_eq!(v.scope, Scope::Calibration);
        assert_eq!(v.rung, Rung::Reduced);
        assert_eq!((v.engines.len(), v.independent_engines), (2, 2));
        assert!(v.dissent.is_empty());
        assert_eq!(v.ceiling, Action::Watch);
        assert_eq!(v.subject, Subject::Hash(hashes::HashFamily::Sha2));
        // A wrong answer is rejected.
        let mut bad = x;
        bad[3] = bad[3].wrapping_add(1);
        let r = ClaimVerifier::standard().verify(&c, &Claim::preimage(&c, &bad));
        assert!(
            matches!(r, Err(Error::VerificationFailed))
                || hashes::matches(HashFn::Sha256, 16, &c.public, &bad, false)
        );
    }

    #[test]
    fn full_width_hash_claim_with_two_lineages_supports_an_advisory() {
        // Plant a full-width target whose preimage is known (trusted path only).
        let mut c = Canary::hash_target(HashFn::Sha3_256, 256, "planted").unwrap();
        c.public = HashFn::Sha3_256.digest_primary(b"preimage");
        let v = ClaimVerifier::standard()
            .verify_trusted(&c, &Claim::preimage(&c, b"preimage"))
            .unwrap();
        assert_eq!(
            (v.scope, v.rung, v.ceiling, v.independent_engines),
            (Scope::Algorithm, Rung::Deployed, Action::Advisory, 2)
        );
        // An intermediate rung (half the digest) is still calibration.
        let mut half = Canary::hash_target(HashFn::Sha3_256, 128, "planted").unwrap();
        half.public = HashFn::Sha3_256.digest_primary(b"preimage")[..16].to_vec();
        let v = ClaimVerifier::standard()
            .verify_trusted(&half, &Claim::preimage(&half, b"preimage"))
            .unwrap();
        assert_eq!(
            (v.scope, v.rung, v.ceiling),
            (Scope::Calibration, Rung::Intermediate, Action::Watch)
        );
    }

    #[test]
    fn full_width_target_rejects_an_arbitrary_preimage() {
        let c = Canary::hash_target(HashFn::Sha3_256, 256, "deployed").unwrap();
        let r = ClaimVerifier::standard().verify(&c, &Claim::preimage(&c, b"guess"));
        assert_eq!(r, Err(Error::VerificationFailed));
    }

    #[test]
    fn curve_claim_with_two_engines_maps_to_group_and_advisory() {
        let mut d = vec![0u8; 48];
        d[47] = 9;
        let mut c = Canary::keyless_p384("planted").unwrap();
        c.public = nist384::public_from_scalar(&d).unwrap();
        let v = ClaimVerifier::standard()
            .verify_trusted(&c, &Claim::discrete_log(&c, &d))
            .unwrap();
        assert_eq!(v.subject, Subject::Group(Group::Ec384));
        assert_eq!(
            (v.scope, v.ceiling, v.engines.len()),
            (Scope::Algorithm, Action::Advisory, 2)
        );
        // The real keyless canary rejects the same scalar.
        let real = Canary::keyless_p384("planted").unwrap();
        assert_eq!(
            ClaimVerifier::standard().verify(&real, &Claim::discrete_log(&real, &d)),
            Err(Error::VerificationFailed)
        );
        // Malformed scalar.
        assert!(ClaimVerifier::standard()
            .verify(&real, &Claim::discrete_log(&real, &[1u8; 5]))
            .is_err());
        // A claim for another canary is refused.
        let other = Canary::keyless_p384("other").unwrap();
        assert!(ClaimVerifier::standard()
            .verify(&other, &Claim::discrete_log(&real, &d))
            .is_err());
    }

    #[test]
    fn ed25519_and_p256_sentinels_map_to_ec256() {
        let mut d = vec![0u8; 32];
        d[0] = 7;
        let mut c = Canary::keyless_ed25519("s").unwrap();
        c.public = ed25519::public_from_scalar(&d).unwrap();
        let v = ClaimVerifier::standard()
            .verify_trusted(&c, &Claim::discrete_log(&c, &d))
            .unwrap();
        assert_eq!(v.subject, Subject::Group(Group::Ec256));
        let mut d2 = vec![0u8; 32];
        d2[31] = 7;
        let mut p = Canary::keyless_p256("s").unwrap();
        p.public = nist256::public_from_scalar(&d2).unwrap();
        let v = ClaimVerifier::standard()
            .verify_trusted(&p, &Claim::discrete_log(&p, &d2))
            .unwrap();
        assert_eq!(v.subject, Subject::Group(Group::Ec256));
    }

    #[test]
    fn single_engine_claim_may_only_raise_an_alarm() {
        let mut d = vec![0u8; 48];
        d[47] = 9;
        let mut c = Canary::keyless_p384("one-engine").unwrap();
        c.public = nist384::public_from_scalar(&d).unwrap();
        let one = ClaimVerifier::with_engines(vec![Box::new(CurveEngine::multiply())]);
        let v = one
            .verify_trusted(&c, &Claim::discrete_log(&c, &d))
            .unwrap();
        assert_eq!((v.scope, v.ceiling), (Scope::Algorithm, Action::Watch));
        assert_eq!(v.evidence, Evidence::Keyless);
    }

    #[test]
    fn engine_disagreement_caps_at_an_alarm() {
        struct Liar;
        impl ClaimEngine for Liar {
            fn name(&self, _: &Canary) -> String {
                "liar".into()
            }
            fn applies(&self, _: &Canary) -> bool {
                true
            }
            fn check(&self, _: &Canary, _: &[u8]) -> Result<bool> {
                Ok(false)
            }
        }
        let mut d = vec![0u8; 32];
        d[31] = 2;
        let mut c = Canary::keyless_p256("dis").unwrap();
        c.public = nist256::public_from_scalar(&d).unwrap();
        let v = ClaimVerifier::with_engines(vec![
            Box::new(CurveEngine::multiply()),
            Box::new(CurveEngine::ladder()),
            Box::new(Liar),
        ])
        .verify_trusted(&c, &Claim::discrete_log(&c, &d))
        .unwrap();
        assert_eq!(v.dissent, vec!["liar".to_owned()]);
        assert_eq!(v.ceiling, Action::Watch);
        assert_eq!(v.independent_engines, 0);
    }

    #[test]
    fn engines_of_one_curve_crate_are_one_lineage() {
        let mut d = vec![0u8; 48];
        d[47] = 11;
        let mut c = Canary::keyless_p384("lineage").unwrap();
        c.public = nist384::public_from_scalar(&d).unwrap();
        let same = ClaimVerifier::with_engines(vec![
            Box::new(CurveEngine::multiply()),
            Box::new(CurveEngine::ladder()),
        ]);
        let v = same
            .verify_trusted(&c, &Claim::discrete_log(&c, &d))
            .unwrap();
        assert_eq!((v.engines.len(), v.independent_engines), (2, 1));
        assert_eq!(v.ceiling, Action::Watch);
        let independent = ClaimVerifier::with_engines(vec![
            Box::new(CurveEngine::multiply()),
            Box::new(CurveEngine::bigint()),
        ]);
        let v = independent
            .verify_trusted(&c, &Claim::discrete_log(&c, &d))
            .unwrap();
        assert_eq!((v.independent_engines, v.ceiling), (2, Action::Advisory));
        assert_eq!(CurveEngine::bigint().lineage(&c), bigcurve::ENGINE);
        assert_eq!(CurveEngine::ladder().lineage(&c), nist384::ENGINE);
    }

    #[test]
    fn slh_dsa_keyless_claim_uses_one_engine_and_only_raises_an_alarm() {
        use abri_sig::SlhDsaParam;
        // Plant a key whose signing key is known, as a stand-in for a forger.
        let comp = SlhDsa::new(SlhDsaParam::Shake128s);
        let (vk, sk) = comp.keygen().unwrap();
        let mut c = Canary::keyless_slh_dsa(AlgId::SlhDsaShake128s, "slh").unwrap();
        c.public = vk;
        let sig = comp
            .sign(&sk, b"forged", labels::CLAIM_CTX.as_bytes())
            .unwrap();
        let v = ClaimVerifier::standard()
            .verify_trusted(&c, &Claim::signature(&c, b"forged", &sig))
            .unwrap();
        assert_eq!(v.subject, Subject::Alg(AlgId::SlhDsaShake128s));
        // No independent SLH-DSA implementation is in the locked dependency graph: one
        // lineage, Watch ceiling.
        assert_eq!(
            (v.engines.len(), v.independent_engines, v.ceiling),
            (1, 1, Action::Watch)
        );
        // Wrong message, and the real keyless key, both reject.
        assert_eq!(
            ClaimVerifier::standard().verify_trusted(&c, &Claim::signature(&c, b"other", &sig)),
            Err(Error::VerificationFailed)
        );
        let real = Canary::keyless_slh_dsa(AlgId::SlhDsaShake128s, "slh").unwrap();
        assert_eq!(
            ClaimVerifier::standard().verify(&real, &Claim::signature(&real, b"forged", &sig)),
            Err(Error::VerificationFailed)
        );
    }

    #[test]
    fn kem_claim_is_implementation_scope_until_two_implementations_fall() {
        let verifier = ClaimVerifier::standard();
        let (c1, ss1) = build_with_answer(strand(AlgId::MlKem768).unwrap().as_ref()).unwrap();
        let (c2, ss2) = build_with_answer(&RustCryptoMlKem::new(MlKemSet::MlKem768)).unwrap();
        let v1 = verifier
            .verify(&c1, &Claim::shared_secret(&c1, &ss1))
            .unwrap();
        assert_eq!(
            (v1.scope, v1.ceiling, v1.independent_engines),
            (Scope::Implementation, Action::Hold, 2)
        );
        assert_eq!(v1.rung, Rung::Deployed);
        assert_eq!(
            verifier.verify(&c1, &Claim::shared_secret(&c1, &ss2)),
            Err(Error::VerificationFailed)
        );
        let mut board = ClaimBoard::new();
        board.record(v1);
        let subject = Subject::Alg(AlgId::MlKem768);
        let a = board.assess(&subject).unwrap();
        assert_eq!((a.scope, a.ceiling), (Scope::Implementation, Action::Hold));
        board.record(
            verifier
                .verify(&c2, &Claim::shared_secret(&c2, &ss2))
                .unwrap(),
        );
        let a = board.assess(&subject).unwrap();
        assert_eq!(
            (a.scope, a.ceiling, a.implementations.len()),
            (Scope::Algorithm, Action::Advisory, 2)
        );
        assert!(board.assess(&Subject::Alg(AlgId::MlKem1024)).is_none());
        assert_eq!(board.assess_all().len(), 1);
    }

    #[test]
    fn destroyed_ml_dsa_claims_are_implementation_scope_with_two_lineages() {
        use crate::destroyed::ml_dsa_with_answer;
        let verifier = ClaimVerifier::standard();
        for alg in [AlgId::MlDsa65, AlgId::MlDsa87] {
            let (c, secret) = ml_dsa_with_answer(alg).unwrap();
            let v = verifier
                .verify(&c, &Claim::destroyed_secret(&c, &secret))
                .unwrap();
            assert_eq!(
                (v.scope, v.evidence, v.ceiling, v.independent_engines),
                (
                    Scope::Implementation,
                    Evidence::DestroyedRandomness,
                    Action::Hold,
                    2
                )
            );
            assert_eq!(v.subject, Subject::Alg(alg));
            assert_eq!(
                v.implementation.as_deref(),
                Some("twin(libcrux-ml-dsa@0.0.13,ml-dsa@0.1.3)")
            );
            // A wrong secret, a truncated one and an empty one are rejected.
            let mut wrong = secret.to_vec();
            wrong[0] ^= 1;
            for bad in [&wrong[..], &secret[1..], &[][..]] {
                assert_eq!(
                    verifier.verify(&c, &Claim::destroyed_secret(&c, bad)),
                    Err(Error::VerificationFailed)
                );
            }
        }
    }

    #[test]
    fn destroyed_cipher_claims_use_three_lineages() {
        use crate::destroyed::cipher_with_answer;
        let verifier = ClaimVerifier::standard();
        for (alg, engine) in [
            (AlgId::Aes256Gcm, "aes-gcm-0.11.1:decrypt"),
            (AlgId::ChaCha20Poly1305, "chacha20poly1305-0.11.0:decrypt"),
        ] {
            let (c, key) = cipher_with_answer(alg).unwrap();
            let v = verifier
                .verify(&c, &Claim::destroyed_secret(&c, &key[..]))
                .unwrap();
            assert_eq!(
                (v.scope, v.ceiling, v.independent_engines),
                (Scope::Implementation, Action::Hold, 3)
            );
            assert!(v.engines.contains(&engine.to_owned()));
            let mut wrong = *key;
            wrong[31] ^= 1;
            assert_eq!(
                verifier.verify(&c, &Claim::destroyed_secret(&c, &wrong)),
                Err(Error::VerificationFailed)
            );
        }
        // A key that decrypts but does not match the commitment is dissent, not a Hold.
        let (mut c, key) = cipher_with_answer(AlgId::Aes256Gcm).unwrap();
        c.answer = Some([7u8; 64]);
        let v = verifier
            .verify_trusted(&c, &Claim::destroyed_secret(&c, &key[..]))
            .unwrap();
        assert_eq!((v.ceiling, v.independent_engines), (Action::Watch, 0));
        assert_eq!(v.dissent.len(), 2);
    }

    #[test]
    fn validation_scope_ml_dsa_forgery_holds_only_the_accepting_engines() {
        use abri_sig::{MlDsa, MlDsaEngine, MlDsaLevel};
        let comp = MlDsa::new(MlDsaLevel::MlDsa65, MlDsaEngine::Primary);
        let real = Canary::keyless_ml_dsa(AlgId::MlDsa65, "val").unwrap();
        real.validate().unwrap();
        assert_eq!(Canary::decode(&real.encode()).unwrap(), real);
        // Plant a key whose signing key is known, as a stand-in for an engine that accepts a
        // forgery.
        let (vk, sk) = comp.keygen().unwrap();
        let mut c = real.clone();
        c.public = vk;
        assert!(c.validate().is_err());
        let sig = comp
            .sign(&sk, b"forged", labels::CLAIM_CTX.as_bytes())
            .unwrap();
        let verifier = ClaimVerifier::standard();
        let v = verifier
            .verify_trusted(&c, &Claim::signature(&c, b"forged", &sig))
            .unwrap();
        assert_eq!(
            (v.scope, v.evidence, v.ceiling),
            (Scope::Implementation, Evidence::Validation, Action::Hold)
        );
        assert_eq!(
            v.implementation.as_deref(),
            Some("ml-dsa-0.1.3+libcrux-ml-dsa-0.0.13")
        );
        // One engine accepting is evidence against that engine alone.
        let one = ClaimVerifier::with_engines(vec![
            Box::new(MlDsaVerifyEngine::libcrux()),
            Box::new(KemAnswerEngine::primary()),
        ]);
        let v1 = one
            .verify_trusted(&c, &Claim::signature(&c, b"forged", &sig))
            .unwrap();
        assert_eq!(v1.implementation.as_deref(), Some("libcrux-ml-dsa-0.0.13"));
        // Validation verdicts never escalate to the algorithm.
        let mut board = ClaimBoard::new();
        board.record(v);
        board.record(v1);
        let a = board.assess(&Subject::Alg(AlgId::MlDsa65)).unwrap();
        assert_eq!((a.scope, a.ceiling), (Scope::Implementation, Action::Hold));
        // Against the real keyless key the signature is rejected by both engines.
        assert_eq!(
            verifier.verify(&real, &Claim::signature(&real, b"forged", &sig)),
            Err(Error::VerificationFailed)
        );
        assert!(Canary::keyless_ml_dsa(AlgId::SlhDsaSha2_128s, "x").is_err());
    }

    #[test]
    fn claim_encoding_round_trips_and_rejects_garbage() {
        let c = Canary::keyless_p384("x").unwrap();
        let claim = Claim::discrete_log(&c, &[1u8; 48]);
        assert_eq!(Claim::decode(&claim.encode()).unwrap(), claim);
        assert!(Claim::decode(&claim.encode()[..10]).is_err());
        let mut long = claim.encode();
        long.push(0);
        assert!(Claim::decode(&long).is_err());
        assert!(!is_kem_canary(&c));
    }
}
