// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The [`Engine`]: policy, clock and detector behind `seal`, `open`, `rewrap` and the detection
//! hook.
//!
//! ## Envelope format of the facade
//!
//! ```text
//! envelope = u8 version (2) || bytes(record) || bytes(content_signature)
//! ```
//!
//! `record` is the record envelope of `abri-envelope` (version 2). Its header carries the intent
//! name, the profile code, the signature flag and the signer key identifier, so all of them are
//! bound into every wrap: an envelope relabelled with another intent fails to unwrap.
//! `content_signature` is empty unless the envelope was sealed with [`Engine::seal_signed`];
//! then it is the sender's operational composite signature over
//! `digest2("ABRI-ENV-CONTENT-SIG-v3", [header_core, body_digest])`, and the header flag makes
//! its removal detectable.
//!
//! ## Streams of any size
//!
//! [`Engine::seal_stream`] seals from any [`std::io::Read`] to any [`std::io::Write`], chunk by
//! chunk, with memory that does not depend on the input size. The streamed envelope is
//! `u8 version (3) || streamed record` ([`abri_envelope::record::streamed`]): the head with the
//! wraps (and, when signed, a head signature) first, the STREAM chunks as frames, then a trailer
//! with one tag per wrap and the content signature. No streamed open releases plaintext before
//! every check has passed: [`Engine::open_stream_into`] stages it in a [`crate::FileSink`] or a
//! [`crate::MemorySink`] that is committed only after the trailer and the signatures verified,
//! and [`Engine::open_stream`] reads a seekable input twice (verify, then decrypt and write).
//! Both also open the byte envelope above.
//!
//! ## Opening
//!
//! The receiver states what it expects in an [`Expect`]: the intents it accepts (there is no
//! default that accepts every intent), the signers it requires, and whether a first-contact wrap
//! is acceptable. Every check that needs no key (length, structure, intent, signer, first
//! contact, the relationship named by the wrap and the distance to its epoch) runs before any
//! key operation. Every failure is reported as the one error [`Error::OpenFailed`]; the detailed
//! cause is passed only to the failure log hook ([`Engine::with_failure_log`]). A successful
//! open returns an [`Opened`] that tells the application which intent, mailbox, relationship
//! (with the peer label it was installed for), epoch, strands, profile and signer authenticated
//! the data.
//!
//! A wrap does not name its relationship: it carries a locator, a fresh nonce, keyed hint and
//! tag per wrap under the relationship root. The receiver computes the hint under every
//! relationship installed for the addressed mailbox (one AES-256 block and one SHA-256
//! compression each, with keys derived when the relationship is installed) and the tag only under
//! those whose hint matched, with no early exit, so the time spent does not show which
//! relationship matched. A forged locator costs no `dkdf` (measured in an optimized
//! build on one core at 0.28 ms for 4,096 relationships on one mailbox, 19 microseconds for 256),
//! bounded by [`Engine::with_max_relationship_search`].
//!
//! [`Opened::profile`] is derived from the strands of the verified wrap, never taken from the
//! sender: it is the highest profile whose primary strands (those the receiver's policy weaves)
//! and secret-strand rule the wrap meets. A header profile code above it fails the open. The
//! content signature, when present, is verified after the data key is unwrapped and before any
//! chunk is decrypted.
//!
//! Every strand and every ML-DSA operation runs on an engine whose implementation identity the
//! policy lets run (see Section 2.3 of the white paper): ML-KEM and ML-DSA move from the twin to a
//! single permitted engine, and an operation with no permitted engine fails.
//!
//! ## Signers, worst-case mode and the trust anchor
//!
//! A content signature is made either by an identity's operational composite
//! ([`Engine::seal_signed`]) or by an authority-composite key with a hash-based component
//! ([`Engine::seal_authority_signed`]). Once the policy is in worst-case authenticity mode (a
//! production lattice or elliptic-curve algorithm is Compromised), operational
//! signatures are neither made nor counted: a receiver's signer requirement is then met only by
//! an authority signer ([`Expect::signed_by_authority`]) or by the pairwise relationship secret
//! ([`Expect::authenticated_by_relationship`]). With a [`TrustAnchor`] configured
//! ([`Engine::with_trust_anchor`]), every bundle sealed to or accepted as a signer must be
//! certified in the anchor's certified key event log state, authority signers and re-wrap
//! targets must be active delegations, and [`Opened::anchor`] reports the checkpoint used.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use abri_core::{AlgId, Decoder, Encoder, ImplId, KemStrand, KeyPair, Zeroizing};
use abri_envelope::PadMode;
use abri_envelope::{
    parse, seal_with_digest, Denial, OpenContext, OpenRecipient, OpenSecret, ParsedRecord,
    ParsedWrap, PolicyView, Recipient, RecordInfo, SealParams, SecretRef, StrandDecaps,
    StrandEncaps, MAX_EPOCH_AHEAD,
};
use abri_policy::{
    Advisory, AdvisorySignature, AuthMode, Delta, Detector, DetectorConfig, EngineUse, Intent,
    IssuerKey, IssuerQuorum, Policy, PolicyError, Profile, QuorumVerifier, SafeAction,
    SealContext as PolicySealContext, Signal, Staleness, StrandRole,
};

use crate::anchor::{AnchorUse, DelegateScope, Succession, TrustAnchor};
use crate::authority::{AuthorityKey, AuthorityPublic};
use crate::epoch::max_behind;
use crate::error::{Error, Result};
use crate::guarantee::Guarantee;
use crate::identity::{unix_now, Identity, PeerBundle, MAX_RELATIONSHIPS};
use crate::preset::{default_policy, preset_policy, Preset, LOCAL_POLICY_VALIDITY_SECS};
use crate::select::{authority_engine, kem_engine, operational_engine};

/// Format version of the facade envelope.
pub const ENVELOPE_VERSION: u8 = 2;

/// Default largest envelope that [`Engine`] opens or re-wraps: 64 MiB.
pub const DEFAULT_MAX_ENVELOPE_LEN: usize = 64 * 1024 * 1024;

/// Format version byte of a streamed envelope (see [`Engine::seal_stream`]).
pub const STREAM_ENVELOPE_VERSION: u8 = 3;

/// Default largest distance, in seconds, by which a record's seal time may lie ahead of the
/// receiver's clock: 300 seconds. The seal time is asserted by the sender; an open refuses a
/// record sealed further in the future.
pub const DEFAULT_MAX_FUTURE_SKEW_SECS: u64 = 300;

/// Default largest plaintext, in bytes, that [`Engine::seal_stream`] and [`Engine::open_stream`]
/// process: 1 TiB. It bounds the time an input of unknown length can take, not memory.
pub const DEFAULT_MAX_STREAM_LEN: u64 = 1 << 40;

/// Default largest number of next-hop recipients that one [`Engine::rewrap`] call (and its
/// variants) wraps for: 8. A re-wrap multiplies one incoming record into this many wraps, so
/// the bound limits the fan-out of one ingress call.
pub const DEFAULT_MAX_REWRAP_RECIPIENTS: usize = 8;

mod streamio;
pub use streamio::{inspect_stream, StreamOpened, StreamOptions, StreamSealed, StreamSigner};

const CONTENT_SIG_CONTEXT: &[u8] = crate::labels::ENV_CONTENT_SIG.as_bytes();

pub(crate) fn pack(record: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut e = Encoder::with_capacity(1 + 4 + record.len() + 4 + signature.len());
    e.put_u8(ENVELOPE_VERSION)
        .put_bytes(record)
        .put_bytes(signature);
    e.finish()
}

/// The two parts of a facade envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unpacked<'a> {
    /// The record envelope of `abri-envelope`.
    pub record: &'a [u8],
    /// The content signature; empty when the envelope is not signed.
    pub signature: &'a [u8],
}

/// Splits an envelope into its record envelope and its content signature, without checking
/// anything else.
///
/// # Errors
///
/// Returns an error for a malformed envelope.
pub fn unpack(envelope: &[u8]) -> Result<Unpacked<'_>> {
    let mut d = Decoder::new(envelope);
    match d.get_u8()? {
        ENVELOPE_VERSION => {}
        STREAM_ENVELOPE_VERSION => {
            return Err(Error::Format(
                "a streamed envelope: open it with Engine::open_stream",
            ))
        }
        _ => return Err(Error::Format("unknown envelope version")),
    }
    let record = d.get_bytes()?;
    let signature = d.get_bytes()?;
    d.end()?;
    Ok(Unpacked { record, signature })
}

/// Returns the profile of a header profile code.
pub(crate) fn profile_from_code(code: u8) -> Option<Profile> {
    Profile::ALL.into_iter().find(|p| p.code() == code)
}

/// Returns the profile that the strands `algs` of a wrap meet under `policy`: the highest
/// profile whose secret-strand rule the wrap meets and whose every primary key-encapsulation
/// strand, among those the policy weaves for that profile (`Policy::woven_strands`: algorithm
/// state at most Watch and a permitted engine) and this build compiles, is among `algs`. A
/// sender under the same policy therefore meets the profile it sealed under. Returns `None` when
/// the wrap meets no profile.
pub(crate) fn derived_profile(
    policy: &Policy,
    algs: &[AlgId],
    first_contact: bool,
) -> Option<Profile> {
    let has_secret = crate::guarantee::wrap_has_secret(algs, first_contact);
    Profile::ALL.into_iter().rev().find(|p| {
        let spec = policy.profile(*p);
        if spec.require_secret && !has_secret {
            return false;
        }
        let woven = policy.woven_strands(*p, has_secret);
        spec.strands
            .iter()
            .filter(|s| s.role == StrandRole::Primary && s.alg != AlgId::SecretStrand)
            .filter(|s| woven.contains(&s.alg) && abri_strands::strand(s.alg).is_ok())
            .all(|s| algs.contains(&s.alg))
    })
}

/// Public description of an envelope, read without any key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeInfo {
    /// Intent name recorded in the header.
    pub intent: String,
    /// Profile recorded in the header, if the code is known.
    pub profile: Option<Profile>,
    /// True when the header announces a content signature.
    pub signed: bool,
    /// The record description: seal time, identifier, header fields and the wraps.
    pub record: RecordInfo,
    /// Total size of the envelope in bytes.
    pub len: usize,
}

/// Reads the public description of an envelope.
///
/// # Errors
///
/// Returns an error for a malformed envelope.
pub fn inspect(envelope: &[u8]) -> Result<EnvelopeInfo> {
    let u = unpack(envelope)?;
    let record = parse(u.record)?.info();
    Ok(EnvelopeInfo {
        intent: record.intent.clone(),
        profile: profile_from_code(record.profile),
        signed: record.flags & abri_envelope::FLAG_SIGNED != 0,
        record,
        len: envelope.len(),
    })
}

fn full_aad(intent: &str, aad: &[u8]) -> Vec<u8> {
    let mut e = Encoder::new();
    e.put_str(crate::labels::FACADE_AAD)
        .put_str(intent)
        .put_bytes(aad);
    e.finish()
}

/// The time source of an engine and of the sessions it creates.
#[derive(Clone)]
pub(crate) enum Clock {
    System,
    Fixed(Arc<AtomicU64>),
}

impl Clock {
    pub(crate) fn now(&self) -> Result<u64> {
        match self {
            Clock::System => unix_now(),
            Clock::Fixed(t) => Ok(t.load(Ordering::SeqCst)),
        }
    }
}

/// What a receiver expects of an envelope before it is opened.
///
/// There is no constructor that accepts every intent: the receiver names the intents it
/// accepts. First contact is refused unless [`Expect::allow_first_contact`] allows it, and
/// [`Expect::signed_by`] requires a content signature by one of the given peers.
#[derive(Clone)]
pub struct Expect {
    intents: Vec<String>,
    signers: Vec<PeerBundle>,
    authority_signers: Vec<AuthorityPublic>,
    relationships: Vec<[u8; 16]>,
    require_signer: bool,
    allow_first_contact: bool,
    record_store: Option<Arc<dyn crate::replay::RecordReplayStore>>,
    report_replay: bool,
}

impl core::fmt::Debug for Expect {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Expect")
            .field("intents", &self.intents)
            .field(
                "signers",
                &self
                    .signers
                    .iter()
                    .map(PeerBundle::fingerprint_hex)
                    .collect::<Vec<_>>(),
            )
            .field("authority_signers", &self.authority_signers)
            .field(
                "relationships",
                &self
                    .relationships
                    .iter()
                    .map(|r| crate::hex(r))
                    .collect::<Vec<_>>(),
            )
            .field("require_signer", &self.require_signer)
            .field("allow_first_contact", &self.allow_first_contact)
            .field("record_unseen", &self.record_store.is_some())
            .field("report_replay", &self.report_replay)
            .finish()
    }
}

impl Expect {
    /// Accepts the envelopes of the named intents only.
    pub fn intents(names: &[&str]) -> Self {
        Self {
            intents: names.iter().map(|n| (*n).to_string()).collect(),
            signers: Vec::new(),
            authority_signers: Vec::new(),
            relationships: Vec::new(),
            require_signer: false,
            allow_first_contact: false,
            record_store: None,
            report_replay: false,
        }
    }

    /// Accepts the envelopes of one intent only.
    pub fn intent(name: &str) -> Self {
        Self::intents(&[name])
    }

    /// Requires a content signature by one of `signers`, identified by their peer bundles
    /// (their attached secrets, if any, are not kept). [`Opened::signer`] then reports the
    /// fingerprint of the bundle that verified. In worst-case authenticity mode these
    /// operational signers no longer count; the requirement is then met only by
    /// [`Expect::signed_by_authority`] or [`Expect::authenticated_by_relationship`].
    pub fn signed_by(mut self, signers: &[PeerBundle]) -> Self {
        self.signers = signers.iter().map(PeerBundle::public_only).collect();
        self.require_signer = true;
        self
    }

    /// Requires (or also accepts) a content signature by one of the authority-composite keys
    /// `signers`, made with [`Engine::seal_authority_signed`]. Authority signatures carry a
    /// hash-based component and count in every authenticity mode. [`Opened::signer`] then
    /// reports the fingerprint of the authority key ([`AuthorityPublic::fingerprint`]).
    pub fn signed_by_authority(mut self, signers: &[AuthorityPublic]) -> Self {
        self.authority_signers = signers.to_vec();
        self.require_signer = true;
        self
    }

    /// Requires (or also accepts) the pairwise path: a wrap woven under the relationship secret
    /// of one of `relationships` (never first contact) authenticates the sender in place of a
    /// signature, as the white paper prescribes for worst-case mode. Each relationship has its own
    /// secret per sender, so the receiver names the relationships it shares with the senders it
    /// expects. [`Opened::pairwise`] then reports true.
    pub fn authenticated_by_relationship(mut self, relationships: &[[u8; 16]]) -> Self {
        self.relationships = relationships.to_vec();
        self.require_signer = true;
        self
    }

    /// Allows or refuses a first-contact wrap (one woven without a relationship secret, which
    /// anyone holding the receiver's public bundle can produce). Refused by default.
    pub fn allow_first_contact(mut self, allow: bool) -> Self {
        self.allow_first_contact = allow;
        self
    }

    /// Refuses a record whose identifier `store` has already seen, and records the identifier
    /// in `store` once the open has fully authenticated (see [`crate::replay`]). Intents marked
    /// `single_use` (the `payment-otp` intent of the payments preset) use the engine's record
    /// store ([`Engine::with_record_replay_store`]) when no store is given here.
    pub fn record_unseen(mut self, store: Arc<dyn crate::replay::RecordReplayStore>) -> Self {
        self.record_store = Some(store);
        self
    }

    /// Reports a replayed single-use record as [`Error::Replayed`] instead of the single
    /// [`Error::OpenFailed`]. The verdict is given only for a record that fully authenticates
    /// (key commitment, content signature and every chunk): before authentication a replayed
    /// identifier is not revealed, so an unauthenticated prober learns nothing about replay
    /// state. Off by default. Affects [`Engine::open`] and [`Engine::open_with`] only.
    #[must_use]
    pub fn report_replay(mut self, on: bool) -> Self {
        self.report_replay = on;
        self
    }

    /// Returns true when `intent` is accepted.
    pub fn accepts(&self, intent: &str) -> bool {
        self.intents.iter().any(|i| i == intent)
    }

    /// Returns the accepted intents.
    pub fn intent_names(&self) -> &[String] {
        &self.intents
    }

    /// Returns true when a first-contact wrap is acceptable.
    pub fn first_contact_allowed(&self) -> bool {
        self.allow_first_contact
    }

    /// Returns true when a content signature (or the pairwise path) is required.
    pub fn signer_required(&self) -> bool {
        self.require_signer
    }
}

/// The kind of key that made a content signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignerKind {
    /// An identity's operational composite (ML-DSA with ECDSA P-384).
    Operational,
    /// An authority composite (ML-DSA, SLH-DSA and ECDSA P-384).
    Authority,
}

/// The result of a successful open: the plaintext and what authenticated it.
pub struct Opened {
    /// The plaintext.
    pub plaintext: Zeroizing<Vec<u8>>,
    /// Intent name recorded in the authenticated header.
    pub intent: String,
    /// Profile that the strands of the verified wrap meet under the receiver's policy: the
    /// highest profile whose secret-strand rule they meet and whose every primary strand that
    /// this policy weaves is present; never the sender's claim. `None` when the strands
    /// meet no profile in that sense, which happens when the sender applied an advisory that
    /// this receiver has not: the open was then accepted on the receiver's floor for the
    /// intent ([`abri_policy::Policy::may_open`]) alone. Authorize on this field, not on
    /// [`Opened::claimed_profile`].
    pub profile: Option<Profile>,
    /// Profile code of the authenticated header: what the sender's policy planned (the lowest
    /// planned profile over its recipients). It may exceed [`Opened::profile`] under advisory
    /// skew; [`Opened::profile_diverges`] tells.
    pub claimed_profile: Profile,
    /// The receiver's mailbox (recipient identifier) that the wrap addressed.
    pub mailbox: Vec<u8>,
    /// Relationship identifier of the secret that authenticated the wrap, found through the
    /// wrap's locator; `None` at first contact.
    pub relationship: Option<[u8; 16]>,
    /// Peer label that the relationship was installed for ([`Identity::install_secret_for`]);
    /// `None` at first contact. Authorize on this label (or on the relationship), never on the
    /// recipient identifier.
    pub peer: Option<String>,
    /// Ratchet epoch of that secret, recovered from the locator (0 at first contact).
    pub epoch: u64,
    /// True when the wrap was woven without a relationship secret.
    pub first_contact: bool,
    /// The strands of the wrap, `SecretStrand` last when present.
    pub algs: Vec<AlgId>,
    /// Fingerprint of the peer bundle or authority key whose content signature verified; `None`
    /// when the envelope is unsigned, its signer was not among the expected signers, or it is an
    /// operational signer in worst-case mode.
    pub signer: Option<[u8; 64]>,
    /// The kind of key behind [`Opened::signer`].
    pub signer_kind: Option<SignerKind>,
    /// True when the wrap was woven under a relationship that the expectation names
    /// ([`Expect::authenticated_by_relationship`]): the pairwise path authenticated the sender.
    pub pairwise: bool,
    /// The trust anchor checkpoint the open was judged against; `None` when the engine has no
    /// trust anchor.
    pub anchor: Option<AnchorUse>,
    /// Seal time recorded in the authenticated header. It is asserted by the sender: it is
    /// authenticated as the sender's claim, not checked against any trusted clock. The open
    /// refuses a seal time more than [`Engine::max_future_skew`] ahead of the receiver's clock
    /// and checks the intent's secrecy horizon on the receiver's clock; do not compute expiries
    /// from it as if it were a trusted time.
    pub sealed_at: u64,
    /// Record identifier.
    pub record_id: [u8; 16],
    /// The number of cascade layers the body and wraps actually carry (2 or 3). The third
    /// layer is the Ascon-AEAD128 outer layer, present for Maximum-profile and `payment-otp`
    /// byte records only; streams always carry 2. The open has already refused a record below
    /// the floor its intent and derived profile require, so [`Opened::guarantee`] holds only
    /// together with this count.
    pub layers: u8,
}

impl Opened {
    /// The guarantee this record actually met, derived from what authenticated it: the wrap's
    /// strands and first-contact flag, as read on open. It agrees with the answer that
    /// [`Engine::seal_detailed`] gave the sender for the same record.
    pub fn guarantee(&self) -> Guarantee {
        Guarantee::derive(&self.algs, self.first_contact)
    }

    /// True when the header claims more than the strands meet under the receiver's policy:
    /// [`Opened::profile`] is `None` or below [`Opened::claimed_profile`]. The receiver
    /// may be behind the sender on an advisory, or the sender may overstate its profile; either
    /// way only [`Opened::profile`] counts.
    pub fn profile_diverges(&self) -> bool {
        self.profile.is_none_or(|p| self.claimed_profile > p)
    }
}

impl core::fmt::Debug for Opened {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Opened")
            .field("len", &self.plaintext.len())
            .field("intent", &self.intent)
            .field("profile", &self.profile)
            .field("claimed_profile", &self.claimed_profile)
            .field("mailbox", &String::from_utf8_lossy(&self.mailbox))
            .field("relationship", &self.relationship.map(|r| crate::hex(&r)))
            .field("peer", &self.peer)
            .field("epoch", &self.epoch)
            .field("first_contact", &self.first_contact)
            .field("algs", &self.algs)
            .field("signer", &self.signer.map(|s| crate::hex(&s[..16])))
            .field("signer_kind", &self.signer_kind)
            .field("pairwise", &self.pairwise)
            .field("anchor", &self.anchor.map(|a| a.checkpoint))
            .field("sealed_at", &self.sealed_at)
            .field("layers", &self.layers)
            .finish_non_exhaustive()
    }
}

type FailureLog = Box<dyn Fn(&Error) + Send + Sync>;

/// The engine: a policy, a clock and a detector.
///
/// All methods take `&self`, so one engine can serve many threads.
pub struct Engine {
    policy: RwLock<Policy>,
    anchor: RwLock<Option<TrustAnchor>>,
    detector: Mutex<Detector>,
    clock: Clock,
    max_envelope_len: AtomicUsize,
    max_stream_len: AtomicU64,
    pub(crate) key_store: RwLock<Option<Arc<dyn crate::keystore::KeyStore>>>,
    max_relationship_search: AtomicUsize,
    /// Validity of a locally managed policy, in seconds, used by renewals.
    policy_validity: u64,
    /// True when the engine renews its own local policy before it can go stale (engines made by
    /// [`Engine::new`], [`Engine::try_new`] and [`Engine::with_preset`], until a trust anchor is
    /// configured or [`Engine::expect_advisories`] is called).
    auto_renew: AtomicBool,
    failure_log: Option<FailureLog>,
    /// Largest distance, in seconds, by which a record's seal time may lie ahead of the
    /// receiver's clock.
    max_future_skew: AtomicU64,
    /// Monotonic reading override in seconds (`u64::MAX`: none), for tests and replays.
    mono_override: AtomicU64,
    /// The record replay store of single-use intents when the expectation names none.
    record_store: Arc<dyn crate::replay::RecordReplayStore>,
    /// The record replay store of the re-wrap path when the expectation names none. It is kept
    /// apart from `record_store` so that a re-wrap and a later open of the hop on one engine do
    /// not refuse each other (the record identifier survives a re-wrap).
    rewrap_store: Arc<dyn crate::replay::RecordReplayStore>,
    /// Largest number of next-hop recipients of one re-wrap.
    max_rewrap_recipients: AtomicUsize,
    /// Body padding override for every intent (`None` follows the per-intent table and the
    /// defaults), and the per-intent padding table.
    pad_override: RwLock<Option<PadMode>>,
    pad_intents: RwLock<HashMap<String, PadMode>>,
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for Engine {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Engine")
            .field("now", &self.now().ok())
            .field("max_envelope_len", &self.max_envelope_len())
            .field("max_relationship_search", &self.max_relationship_search())
            .finish_non_exhaustive()
    }
}

/// Policy view that connects the envelope hooks to the policy.
struct View<'a> {
    policy: &'a Policy,
    intent: &'a Intent,
    migration: bool,
}

impl PolicyView for View<'_> {
    fn check_open(&self, ctx: &OpenContext) -> core::result::Result<(), Denial> {
        #[cfg(feature = "mutants")]
        let gate = !abri_core::mutant::is(abri_core::mutant::Mutant::R3FirstContactGate);
        #[cfg(not(feature = "mutants"))]
        let gate = true;
        if gate && ctx.first_contact && !self.intent.first_contact {
            return Err(Denial::new(
                "first-contact wrap on an intent that forbids it",
            ));
        }
        self.policy
            .may_open(
                &self.intent.name,
                &ctx.algs,
                ctx.first_contact,
                self.migration,
            )
            .map(|_| ())
            .map_err(|e| Denial::new(e.to_string()))
    }
}

/// One next-hop recipient after planning: strands, mechanisms, the planned profile and its own
/// secret (root, epoch, secret pair).
struct Planned<'a> {
    peer: &'a PeerBundle,
    algs: Vec<AlgId>,
    boxes: Vec<Box<dyn KemStrand>>,
    profile: Profile,
    secret: Option<(KeyPair, u64, KeyPair)>,
    /// The independent pad secret of the recipient, with its pad epoch.
    pad: Option<(KeyPair, u64)>,
}

impl Planned<'_> {
    /// The guarantee of this recipient's wrap, from the strands and the first-contact flag that
    /// the envelope weaves for it: the key encapsulation strands, plus the secret strand and
    /// no first-contact flag exactly when the recipient has a relationship secret.
    fn guarantee(&self) -> Guarantee {
        let first_contact = self.secret.is_none();
        let mut woven = self.algs.clone();
        if !first_contact {
            woven.push(AlgId::SecretStrand);
        }
        Guarantee::derive(&woven, first_contact)
    }
}

/// The weakest guarantee over the wraps of a record.
fn weakest_guarantee(planned: &[Planned<'_>]) -> Guarantee {
    planned
        .iter()
        .map(Planned::guarantee)
        .fold(Guarantee::SecretStrand, Guarantee::weakest)
}

/// The checks of an open or re-wrap that need no key, and their results.
struct Located<'r> {
    parsed: ParsedRecord<'r>,
    signature: &'r [u8],
    intent: Intent,
    profile: Option<Profile>,
    claimed: Profile,
    wrap_index: usize,
    signer: Option<SignerRef>,
    pairwise: bool,
    found: Option<Found>,
}

/// The relationship that a wrap's locator resolved to, with its secret at the wrap's epoch.
struct Found {
    relationship: [u8; 16],
    peer: String,
    epoch: u64,
    root: KeyPair,
    key: KeyPair,
    /// The relationship secret at the wrap's pad epoch when that differs from `epoch` (a record
    /// carried through a re-wrap); `None` when the pad base is `key`.
    pad: Option<KeyPair>,
}

impl Located<'_> {
    fn open_secret(&self) -> Option<OpenSecret<'_>> {
        self.found.as_ref().map(|f| OpenSecret {
            root: &f.root,
            epoch: f.epoch,
            key: &f.key,
            pad: f.pad.as_ref(),
        })
    }
}

/// The expected signer that a signed header names.
enum SignerRef {
    Operational(Box<PeerBundle>),
    Authority(AuthorityPublic),
}

/// The key that makes a content signature at seal time.
#[derive(Clone, Copy)]
enum Sender<'a> {
    Operational(&'a Identity),
    Authority(&'a AuthorityKey),
}

impl Sender<'_> {
    fn signer_id(&self) -> [u8; 64] {
        match self {
            Sender::Operational(i) => i.signer_id(),
            Sender::Authority(k) => k.signer_id(),
        }
    }

    /// Signs on the ML-DSA engine that `policy` permits for sealing.
    fn sign(&self, policy: &Policy, digest: &[u8]) -> Result<Vec<u8>> {
        match self {
            Sender::Operational(i) => {
                let engine = operational_engine(policy, i.sig_alg(), EngineUse::Seal)?;
                i.sign_with_engine(engine, digest, CONTENT_SIG_CONTEXT)
            }
            Sender::Authority(k) => {
                let engine = authority_engine(policy, &k.public().algs(), EngineUse::Seal)?;
                k.sign_with_engine(engine, digest, CONTENT_SIG_CONTEXT)
            }
        }
    }
}

/// A record identifier to commit to a record replay store once an open has authenticated.
pub(crate) struct ReplayGuard {
    store: Arc<dyn crate::replay::RecordReplayStore>,
    id: [u8; 16],
    expires_at: u64,
    now: u64,
    /// The identifier was already seen and the expectation asked for a replay report: the
    /// refusal is deferred until the record has authenticated.
    already_seen: bool,
}

impl ReplayGuard {
    pub(crate) fn commit(&self) -> Result<()> {
        if self.already_seen {
            return Err(Error::Replayed);
        }
        self.store.commit(self.id, self.expires_at, self.now)
    }
}

impl<'r> Located<'r> {
    fn wrap(&self) -> &ParsedWrap<'r> {
        &self.parsed.wraps()[self.wrap_index]
    }
}

/// The mechanisms of a wrap's strands and the identity's `(encapsulation key, decapsulation key)`
/// for each.
type StrandKeys<'i> = (Vec<Box<dyn KemStrand>>, Vec<(&'i [u8], &'i [u8])>);

/// The identity's mechanisms and keys for the strands of a wrap, each mechanism on an engine
/// that `policy` permits for opening (or for migration).
fn strand_keys<'i>(
    policy: &Policy,
    identity: &'i Identity,
    wrap: &ParsedWrap<'_>,
    migration: bool,
) -> Result<StrandKeys<'i>> {
    let usage = if migration {
        EngineUse::Migration
    } else {
        EngineUse::Open
    };
    let mut boxes: Vec<Box<dyn KemStrand>> = Vec::new();
    let mut keys: Vec<(&[u8], &[u8])> = Vec::new();
    for alg in wrap.kem_algs() {
        keys.push(
            identity
                .strand_key(alg)
                .ok_or(Error::MissingIdentityKey(alg))?,
        );
        boxes.push(kem_engine(policy, alg, usage)?);
    }
    Ok((boxes, keys))
}

fn decaps<'a>(
    boxes: &'a [Box<dyn KemStrand>],
    keys: &'a [(&'a [u8], &'a [u8])],
) -> Vec<StrandDecaps<'a>> {
    boxes
        .iter()
        .zip(keys)
        .map(|(b, (ek, dk))| StrandDecaps {
            strand: &**b,
            dk,
            ek,
        })
        .collect()
}

/// The cascade layers of a record: the three-layer cascade (Ascon-AEAD128 as the outermost layer)
/// for the Maximum profile and for `payment-otp`, the two-layer cascade otherwise. The third layer
/// costs about three times the two-layer seal and open time at 1 MiB (measured at 1 MiB, see the
/// changelog), far above the 25 percent budget for every profile.
pub(crate) fn cascade_layers(profile: Profile, intent: &str) -> u8 {
    if profile == Profile::Maximum || intent == "payment-otp" {
        abri_envelope::cascade::LAYERS_THREE
    } else {
        abri_envelope::cascade::LAYERS_TWO
    }
}

fn encaps<'a>(planned: &'a [Planned<'a>]) -> Vec<Vec<StrandEncaps<'a>>> {
    planned
        .iter()
        .map(|sp| {
            sp.algs
                .iter()
                .zip(&sp.boxes)
                .map(|(alg, b)| StrandEncaps {
                    strand: &**b,
                    ek: sp.peer.key(*alg).expect("checked when planning"),
                })
                .collect()
        })
        .collect()
}

fn recipients<'a>(
    planned: &'a [Planned<'a>],
    encaps: &'a [Vec<StrandEncaps<'a>>],
) -> Vec<Recipient<'a>> {
    planned
        .iter()
        .zip(encaps)
        .map(|(sp, enc)| Recipient {
            id: sp.peer.id(),
            secret: sp.secret.as_ref().map(|(root, epoch, key)| SecretRef {
                root,
                epoch: *epoch,
                key,
                pad: sp
                    .pad
                    .as_ref()
                    .map(|(k, e)| abri_envelope::PadSecret { key: k, epoch: *e }),
            }),
            strands: enc,
        })
        .collect()
}

impl Engine {
    /// Creates an engine with the default policy (every preset and the generic intents) issued
    /// now, as a locally managed policy: no advisory chain, a validity of ten years, and
    /// automatic renewal. The engine renews the policy by itself whenever it is past its validity
    /// and no advisory has been applied, so a service that runs for months or years never stops
    /// sealing or re-wrapping because of the policy's age. Once an advisory is applied (the
    /// policy then follows the signed chain), a trust anchor is configured, or
    /// [`Engine::expect_advisories`] is called, the engine stops renewing: freshness then comes
    /// only from newer advisories. A self-renewing engine does not detect withheld advisories;
    /// an engine that is meant to follow advisories calls [`Engine::expect_advisories`]. See [`Engine::renew_default_policy`] to renew by hand and
    /// [`Engine::with_policy_validity`] to change the validity.
    ///
    /// When the system clock is unavailable, the policy is issued at time 0, so it is stale and
    /// strict intents refuse to seal; every operation that needs the time then fails with
    /// [`Error::Clock`]. Use [`Engine::try_new`] to see the clock error at construction.
    pub fn new() -> Self {
        Self::try_new().unwrap_or_else(|_| Self::with_policy(default_policy(0, 0)))
    }

    /// Like [`Engine::new`], and fails when the system clock is unavailable.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Clock`] when the clock is unavailable.
    pub fn try_new() -> Result<Self> {
        Ok(Self::local(default_policy(
            unix_now()?,
            LOCAL_POLICY_VALIDITY_SECS,
        )))
    }

    /// Creates an engine with the intents of one preset and the generic intents, as a locally
    /// managed policy like [`Engine::new`]. A clock failure is handled as in [`Engine::new`].
    pub fn with_preset(preset: Preset) -> Self {
        match unix_now() {
            Ok(now) => Self::local(preset_policy(preset, now, LOCAL_POLICY_VALIDITY_SECS)),
            Err(_) => Self::with_policy(preset_policy(preset, 0, 0)),
        }
    }

    fn local(policy: Policy) -> Self {
        let e = Self::with_policy(policy);
        e.auto_renew.store(true, Ordering::Relaxed);
        e
    }

    /// Declares that this engine follows signed advisories and must notice when they stop
    /// arriving: self-renewal of the local policy stops, and the policy's validity restarts now
    /// for `valid_secs` seconds (at least one day). If no advisory is applied within
    /// `valid_secs` plus the grace period, the policy is stale: strict intents refuse to seal and
    /// the others move to Maximum, as Section 3.13 of the white paper states for a withheld
    /// advisory. Set `valid_secs` to the issuers' advisory cadence. Configuring a trust anchor
    /// ([`Engine::set_trust_anchor`]) also stops self-renewal, but keeps the current validity.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Clock`] when the clock is unavailable, and
    /// [`PolicyError::NotRenewable`] when an advisory has already been applied (the policy then
    /// already follows the signed chain).
    pub fn expect_advisories(&self, valid_secs: u64) -> Result<()> {
        let now = self.now()?;
        self.auto_renew.store(false, Ordering::SeqCst);
        let mut policy = self.policy.write().unwrap_or_else(|e| e.into_inner());
        policy.renew_local(now, valid_secs.max(86_400))?;
        Ok(())
    }

    /// Returns true while the engine renews its own local policy (see [`Engine::new`]).
    pub fn renews_itself(&self) -> bool {
        self.auto_renew.load(Ordering::SeqCst)
    }

    /// Sets the validity of a locally managed policy to `secs` seconds and renews the policy
    /// now. The validity is also used by every later renewal. A value of 0 is raised to one day.
    /// For an engine built with [`Engine::with_policy`] this only sets the validity that
    /// [`Engine::renew_default_policy`] applies.
    pub fn with_policy_validity(mut self, secs: u64) -> Self {
        self.policy_validity = secs.max(86_400);
        let _ = self.renew_default_policy();
        self
    }

    /// Returns the validity, in seconds, that a renewal of the locally managed policy applies.
    pub fn policy_validity(&self) -> u64 {
        self.policy_validity
    }

    /// Returns the end of the policy's validity period in Unix seconds. The grace period
    /// follows it; past both, strict intents refuse to seal.
    pub fn policy_valid_until(&self) -> u64 {
        self.policy_read().valid_until()
    }

    /// Renews a locally managed policy: its validity restarts now and lasts
    /// [`Engine::policy_validity`] seconds. Local holds and raises are kept. A long-running
    /// service built with [`Engine::new`] never needs this (it renews itself); call it from a
    /// timer for an engine built with [`Engine::with_policy`], or to restart the period at a
    /// known time. Safe to call from any thread while the engine is in use.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Clock`] when the clock is unavailable, and
    /// [`PolicyError::NotRenewable`] when an advisory has been applied: a policy that follows the
    /// signed chain is renewed by a newer advisory ([`Engine::apply_advisory`]), never locally.
    pub fn renew_default_policy(&self) -> Result<()> {
        let now = self.now()?;
        let mut policy = self.policy.write().unwrap_or_else(|e| e.into_inner());
        policy.renew_local(now, self.policy_validity)?;
        Ok(())
    }

    /// Returns the policy for one operation at `now`, renewing a self-managed local policy first
    /// when it is no longer fresh.
    fn policy_current(&self, now: u64) -> std::sync::RwLockReadGuard<'_, Policy> {
        if self.auto_renew.load(Ordering::SeqCst) {
            let due = {
                let p = self.policy_read();
                p.seq() == 0 && p.staleness(now) != Staleness::Fresh
            };
            if due {
                let mut w = self.policy.write().unwrap_or_else(|e| e.into_inner());
                if w.seq() == 0 && w.staleness(now) != Staleness::Fresh {
                    let _ = w.renew_local(now, self.policy_validity);
                }
            }
        }
        self.policy_read()
    }

    /// Creates an engine around a given policy. The engine requires advisory issuers to sign
    /// with a hash-based component (`Policy::set_require_hash_based_issuers`), so advisories are
    /// accepted only from authority-composite issuers (a regression test covers it).
    pub fn with_policy(mut policy: Policy) -> Self {
        policy.set_require_hash_based_issuers(true);
        Self {
            policy: RwLock::new(policy),
            anchor: RwLock::new(None),
            detector: Mutex::new(Detector::new(DetectorConfig::default())),
            clock: Clock::System,
            max_envelope_len: AtomicUsize::new(DEFAULT_MAX_ENVELOPE_LEN),
            max_stream_len: AtomicU64::new(DEFAULT_MAX_STREAM_LEN),
            key_store: RwLock::new(None),
            max_relationship_search: AtomicUsize::new(MAX_RELATIONSHIPS),
            policy_validity: LOCAL_POLICY_VALIDITY_SECS,
            auto_renew: AtomicBool::new(false),
            failure_log: None,
            max_future_skew: AtomicU64::new(DEFAULT_MAX_FUTURE_SKEW_SECS),
            mono_override: AtomicU64::new(u64::MAX),
            record_store: Arc::new(crate::replay::MemoryRecordReplayStore::new()),
            rewrap_store: Arc::new(crate::replay::MemoryRecordReplayStore::new()),
            max_rewrap_recipients: AtomicUsize::new(DEFAULT_MAX_REWRAP_RECIPIENTS),
            pad_override: RwLock::new(None),
            pad_intents: RwLock::new(HashMap::new()),
        }
    }

    /// Sets the largest distance, in seconds, by which a record's seal time may lie ahead of
    /// this engine's clock (default [`DEFAULT_MAX_FUTURE_SKEW_SECS`]).
    pub fn with_max_future_skew(self, secs: u64) -> Self {
        self.max_future_skew.store(secs, Ordering::Relaxed);
        self.report_weak_settings();
        self
    }

    /// Returns the largest accepted future skew of a seal time, in seconds.
    pub fn max_future_skew(&self) -> u64 {
        self.max_future_skew.load(Ordering::Relaxed)
    }

    /// Sets the record replay store that single-use intents use when the expectation names
    /// none (default: an in-memory store of 2^20 identifiers). Use a
    /// [`crate::replay::FileRecordReplayStore`] or a shared store so that restarts and other
    /// workers keep refusing records already opened.
    pub fn with_record_replay_store(
        mut self,
        store: Arc<dyn crate::replay::RecordReplayStore>,
    ) -> Self {
        self.record_store = store;
        self
    }

    /// Sets the record replay store of the re-wrap path, used when the expectation of a
    /// [`Engine::rewrap`] call names none and the intent is single-use (default: an in-memory
    /// store of its own, apart from the open-path store of
    /// [`Engine::with_record_replay_store`]). Use a [`crate::replay::FileRecordReplayStore`] so
    /// that a restarted ingress keeps refusing a record it has already forwarded.
    pub fn with_rewrap_replay_store(
        mut self,
        store: Arc<dyn crate::replay::RecordReplayStore>,
    ) -> Self {
        self.rewrap_store = store;
        self
    }

    /// Sets the largest number of next-hop recipients of one re-wrap (default
    /// [`DEFAULT_MAX_REWRAP_RECIPIENTS`]). A value of 0 is raised to 1.
    pub fn with_max_rewrap_recipients(self, max: usize) -> Self {
        self.set_max_rewrap_recipients(max);
        self
    }

    /// Changes the re-wrap fan-out bound on a shared engine; it applies to operations that
    /// start afterwards.
    pub fn set_max_rewrap_recipients(&self, max: usize) {
        self.max_rewrap_recipients
            .store(max.max(1), Ordering::Relaxed);
    }

    /// Returns the largest number of next-hop recipients of one re-wrap.
    pub fn max_rewrap_recipients(&self) -> usize {
        self.max_rewrap_recipients.load(Ordering::Relaxed)
    }

    /// Fixes the clock at `now` (Unix seconds), for tests and replays. The policy freshness is
    /// not changed. Stream sessions created by this engine share the fixed clock.
    pub fn at(mut self, now: u64) -> Self {
        self.clock = Clock::Fixed(Arc::new(AtomicU64::new(now)));
        self
    }

    /// Moves a fixed clock to `now`. Has no effect on the system clock.
    pub fn set_time(&self, now: u64) {
        if let Clock::Fixed(t) = &self.clock {
            t.store(now, Ordering::SeqCst);
        }
    }

    /// Returns the current time in Unix seconds.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Clock`] when the system clock is unavailable.
    pub fn now(&self) -> Result<u64> {
        self.clock.now()
    }

    pub(crate) fn clock(&self) -> Clock {
        self.clock.clone()
    }

    /// Sets the largest envelope, in bytes, that the engine opens or re-wraps (default 64 MiB).
    /// Longer input is refused before it is parsed.
    ///
    /// The same limit applies to sealing: [`Engine::seal`] and the other `seal` methods return
    /// [`Error::TooLarge`] when the finished envelope would be longer, so every envelope that
    /// the engine produces is one that it opens. Raise the limit explicitly to seal larger
    /// payloads (it is also the memory bound of an open: about three copies of the envelope).
    pub fn with_max_envelope_len(self, max: usize) -> Self {
        self.set_max_envelope_len(max);
        self
    }

    /// Changes the envelope limit of [`Engine::with_max_envelope_len`] on a shared engine; it
    /// applies to operations that start afterwards.
    pub fn set_max_envelope_len(&self, max: usize) {
        self.max_envelope_len.store(max, Ordering::Relaxed);
        self.report_weak_settings();
    }

    /// Sets the body padding of byte envelopes for every intent: `None` follows the per-intent
    /// table ([`Engine::set_intent_padding`]) and then the defaults (fixed buckets of 4 KiB,
    /// 64 KiB, 1 MiB and 8 MiB for `payment-otp`, a 256-byte granule for every other intent),
    /// `Some(mode)` forces one mode for every intent. Padding hides the exact plaintext length;
    /// [`PadMode::None`] sends it in the clear. Streamed records are not padded.
    pub fn set_padding(&self, mode: Option<PadMode>) {
        *self.pad_override.write().unwrap_or_else(|e| e.into_inner()) = mode;
    }

    /// Sets the body padding of one intent (`None` removes the entry and restores the default of
    /// that intent). A global [`Engine::set_padding`] override wins over this table. Use
    /// [`PadMode::Buckets`] or [`PadMode::Pow2`] for an intent whose plaintext length is
    /// sensitive and [`PadMode::Granule`] with a small value for a size-constrained one.
    pub fn set_intent_padding(&self, intent: &str, mode: Option<PadMode>) {
        let mut t = self.pad_intents.write().unwrap_or_else(|e| e.into_inner());
        match mode {
            Some(m) => {
                t.insert(intent.to_string(), m);
            }
            None => {
                t.remove(intent);
            }
        }
    }

    /// Returns one line for every operator-weakenable bound of this engine that is weaker than its
    /// default: the pinned anchor bounds (see [`crate::bounds`]) and a padding override of
    /// [`PadMode::None`], global or for one intent. A service logs the lines at startup; an
    /// empty list means defaults.
    pub fn startup_report(&self) -> Vec<String> {
        let mut out = self
            .anchor_read()
            .as_ref()
            .map(|a| a.pin().startup_report())
            .unwrap_or_default();
        if *self.pad_override.read().unwrap_or_else(|e| e.into_inner()) == Some(PadMode::None) {
            out.push("weakened bound padding = none (default 256-byte granule)".to_string());
        }
        let t = self.pad_intents.read().unwrap_or_else(|e| e.into_inner());
        let mut names: Vec<&String> = t
            .iter()
            .filter(|(_, m)| **m == PadMode::None)
            .map(|(n, _)| n)
            .collect();
        names.sort();
        for n in names {
            out.push(format!("weakened bound padding = none for intent {n}"));
        }
        out
    }

    /// The body padding that applies to `intent`.
    fn pad_for(&self, intent: &str) -> PadMode {
        if let Some(m) = *self.pad_override.read().unwrap_or_else(|e| e.into_inner()) {
            return m;
        }
        if let Some(m) = self
            .pad_intents
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(intent)
        {
            return *m;
        }
        if intent == "payment-otp" {
            PadMode::Buckets
        } else {
            PadMode::default()
        }
    }

    /// Returns the largest envelope, in bytes, that the engine opens or re-wraps.
    pub fn max_envelope_len(&self) -> usize {
        self.max_envelope_len.load(Ordering::Relaxed)
    }

    /// Sets the largest plaintext, in bytes, that [`Engine::seal_stream`] and
    /// [`Engine::open_stream`] process (default [`DEFAULT_MAX_STREAM_LEN`], 1 TiB). A stream that
    /// would be longer fails with [`Error::StreamTooLarge`] when sealing and is refused when
    /// opening.
    pub fn with_max_stream_len(self, max: u64) -> Self {
        self.set_max_stream_len(max);
        self
    }

    /// Changes the stream limit of [`Engine::with_max_stream_len`] on a shared engine; it
    /// applies to operations that start afterwards.
    pub fn set_max_stream_len(&self, max: u64) {
        self.max_stream_len.store(max, Ordering::Relaxed);
        self.report_weak_settings();
    }

    /// Returns the largest plaintext, in bytes, of a streamed seal or open.
    pub fn max_stream_len(&self) -> u64 {
        self.max_stream_len.load(Ordering::Relaxed)
    }

    /// Sets the largest number of relationships installed for one mailbox that an open searches
    /// for the wrap's locator (default [`MAX_RELATIONSHIPS`], 4,096, so every relationship an
    /// identity can hold is searched; with the keyed hint a forged envelope costs about 0.28 ms
    /// at that bound, below a first-contact decapsulation). The search computes one hint per
    /// relationship of the addressed mailbox and one `dkdf` per hint that matches, and never
    /// stops early; a mailbox that holds more relationships than
    /// the bound fails every non-first-contact open (cause
    /// [`Error::UnknownRelationship`]), so lower the bound only together with the number of
    /// relationships per mailbox, for example by giving each group of senders its own alias.
    pub fn with_max_relationship_search(self, max: usize) -> Self {
        self.set_max_relationship_search(max);
        self
    }

    /// Changes the relationship search bound on a shared engine; it applies to operations that
    /// start afterwards.
    pub fn set_max_relationship_search(&self, max: usize) {
        self.max_relationship_search.store(max, Ordering::Relaxed);
        self.report_weak_settings();
    }

    /// Returns the largest number of relationships of one mailbox that an open searches.
    pub fn max_relationship_search(&self) -> usize {
        self.max_relationship_search.load(Ordering::Relaxed)
    }

    /// Installs a hook that receives the detailed cause of every opening failure, for a debug
    /// log. Callers still see only [`Error::OpenFailed`]; the hook must not forward the detail
    /// to the party that sent the envelope. The hook also receives one warning from opens that
    /// succeed: [`Error::ProfileMismatch`] when the header profile is above the profile that
    /// the strands meet under this engine's policy ([`Opened::profile_diverges`]).
    pub fn with_failure_log(mut self, log: impl Fn(&Error) + Send + Sync + 'static) -> Self {
        self.failure_log = Some(Box::new(log));
        // Settings made before the hook existed are reported now.
        self.report_weak_settings();
        self
    }

    /// Returns every operator setting of this engine that is weaker than its default, as
    /// [`Error::WeakSetting`] warnings: an envelope, stream or future-skew limit above its
    /// default, a relationship search bound above [`MAX_RELATIONSHIPS`], a trust anchor pin with
    /// a checkpoint validity above or a reserve delay below its default, and a policy intent
    /// that is weaker than the built-in intent of the same name (a lower profile, first contact
    /// where the built-in refuses it, non-strict, or without the signature or single-use rule).
    /// The same warnings go to the failure log hook whenever such a setting is made (and when
    /// the hook is attached). `MAX_WRAPS`, `MAX_EPOCH_AHEAD` and the chunk size cap are
    /// constants of the build and cannot be weakened at run time.
    pub fn weak_settings(&self) -> Vec<Error> {
        let mut out = Vec::new();
        if self.max_envelope_len() > DEFAULT_MAX_ENVELOPE_LEN {
            out.push(Error::WeakSetting("max_envelope_len above its default"));
        }
        if self.max_stream_len() > DEFAULT_MAX_STREAM_LEN {
            out.push(Error::WeakSetting("max_stream_len above its default"));
        }
        if self.max_relationship_search() > MAX_RELATIONSHIPS {
            out.push(Error::WeakSetting(
                "max_relationship_search above its default",
            ));
        }
        if self.max_future_skew() > DEFAULT_MAX_FUTURE_SKEW_SECS {
            out.push(Error::WeakSetting("max_future_skew above its default"));
        }
        if let Some(a) = self.anchor_read().as_ref() {
            let pin = a.pin();
            if pin.max_validity_secs() > crate::anchor::DEFAULT_MAX_VALIDITY_SECS {
                out.push(Error::WeakSetting(
                    "anchor pin: checkpoint validity bound above its default",
                ));
            }
            if pin.min_reserve_delay_secs() < crate::anchor::DEFAULT_MIN_RESERVE_DELAY_SECS {
                out.push(Error::WeakSetting(
                    "anchor pin: reserve delay bound below its default",
                ));
            }
        }
        let builtin = crate::preset::all_intents();
        let policy = self.policy_read();
        for b in &builtin {
            if let Some(it) = policy.intent(&b.name) {
                if it.profile < b.profile
                    || (it.first_contact && !b.first_contact)
                    || (!it.strict && b.strict)
                    || (!it.signed && b.signed)
                    || (!it.single_use && b.single_use)
                {
                    out.push(Error::WeakSetting(
                        "an intent is weaker than the built-in intent of the same name",
                    ));
                }
            }
        }
        out
    }

    fn report_weak_settings(&self) {
        if self.failure_log.is_some() {
            for w in self.weak_settings() {
                self.warn(w);
            }
        }
    }

    /// Reports a warning (an open that succeeded with a noteworthy condition, such as
    /// [`Error::ProfileMismatch`]) to the failure log hook.
    pub(crate) fn warn(&self, e: Error) {
        if let Some(log) = &self.failure_log {
            log(&e);
        }
    }

    /// Reports `e` to the failure log hook and returns the single external error.
    pub(crate) fn failed(&self, e: Error) -> Error {
        if let Some(log) = &self.failure_log {
            log(&e);
        }
        Error::OpenFailed
    }

    /// Like [`Engine::failed`] for a byte open: when `expect` asked for a replay report, an
    /// [`Error::Replayed`] passes through (still logged). Inside `open_inner` that variant is
    /// produced only after full authentication when the report is on (see
    /// [`Expect::report_replay`] and `open_checks`), so this is not a pre-authentication oracle.
    fn failed_open(&self, e: Error, expect: &Expect) -> Error {
        if expect.report_replay && e == Error::Replayed {
            if let Some(log) = &self.failure_log {
                log(&e);
            }
            return Error::Replayed;
        }
        self.failed(e)
    }

    fn policy_read(&self) -> std::sync::RwLockReadGuard<'_, Policy> {
        self.policy.read().unwrap_or_else(|e| e.into_inner())
    }

    fn anchor_read(&self) -> std::sync::RwLockReadGuard<'_, Option<TrustAnchor>> {
        self.anchor.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Configures a trust anchor (builder form). See [`Engine::set_trust_anchor`].
    ///
    /// # Errors
    ///
    /// See [`Engine::set_trust_anchor`].
    pub fn with_trust_anchor(self, anchor: TrustAnchor) -> Result<Self> {
        self.set_trust_anchor(anchor)?;
        Ok(self)
    }

    /// Configures (or replaces) the trust anchor: from now on bundles, signers, advisory issuers,
    /// record signers, archive stamp keys and re-wrap targets are resolved through its certified
    /// key event log state (see [`crate::anchor`]). The engine stops renewing its local policy
    /// by itself, so a withheld advisory makes the policy stale after its validity and grace
    /// period; call [`Engine::expect_advisories`] to set that validity to the advisory cadence.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Anchor`] when the lifeboat commitments of the anchor break the
    /// successor-key diversity rule under the current policy ([`Succession::Ineligible`]).
    pub fn set_trust_anchor(&self, mut anchor: TrustAnchor) -> Result<()> {
        if let Some(mono) = self.monotonic() {
            anchor.observe_time(mono);
        }
        if let Succession::Ineligible(why) = anchor.succession(&self.policy_read()) {
            return Err(Error::Anchor(why));
        }
        *self.anchor.write().unwrap_or_else(|e| e.into_inner()) = Some(anchor);
        self.report_weak_settings();
        // An anchored engine follows the certified issuers' advisories: a self-renewing local
        // policy would never go stale, so a withheld advisory would go unnoticed.
        self.auto_renew.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// Moves the trust anchor to a newer certified state of the same controller. When the
    /// generation changed (an escape took effect), the commitments that the escape published
    /// must meet the diversity rule against the current policy, including the refusal of a
    /// family on Watch while an eligible alternative exists
    /// ([`TrustAnchor::succession_after_escape`]). The anchor is unchanged on error.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Anchor`] when no anchor is configured, for another controller, a
    /// checkpoint that is not newer, or commitments that the rule refuses.
    pub fn advance_trust_anchor(&self, state: abri_kel::CertifiedState) -> Result<()> {
        self.advance_anchor_with(|a| a.advance(state))
    }

    /// Like [`Engine::advance_trust_anchor`], from the whole log: every certified checkpoint
    /// after the anchor's newest one enters the history, so archive stamps made at skipped
    /// checkpoints still verify ([`TrustAnchor::advance_with_entries`]).
    ///
    /// # Errors
    ///
    /// As for [`Engine::advance_trust_anchor`], and [`Error::Kel`] when an entry does not
    /// verify.
    pub fn advance_trust_anchor_with_entries(
        &self,
        scheme: Arc<dyn abri_kel::KelScheme>,
        entries: &[abri_kel::Entry],
    ) -> Result<()> {
        let now = self.now()?;
        self.advance_anchor_with(|a| a.advance_with_entries(scheme, entries, now))
    }

    /// Sets the monotonic clock reading in seconds that the engine compares certified time
    /// with, for tests and replays; `None` restores the default (the process monotonic clock
    /// on the system clock, no check on a fixed clock).
    pub fn set_monotonic(&self, secs: Option<u64>) {
        self.mono_override
            .store(secs.unwrap_or(u64::MAX), Ordering::SeqCst);
    }

    /// The monotonic reading used to check certified time, in seconds.
    fn monotonic(&self) -> Option<u64> {
        match self.mono_override.load(Ordering::SeqCst) {
            u64::MAX => match self.clock {
                Clock::System => {
                    static START: std::sync::OnceLock<std::time::Instant> =
                        std::sync::OnceLock::new();
                    Some(
                        START
                            .get_or_init(std::time::Instant::now)
                            .elapsed()
                            .as_secs(),
                    )
                }
                Clock::Fixed(_) => None,
            },
            m => Some(m),
        }
    }

    /// Clears a standing time anomaly of the trust anchor after an operator has investigated
    /// it, and sets the baseline at the newest checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Anchor`] when no anchor is configured and [`Error::Clock`] when no
    /// monotonic reading is available.
    pub fn clear_time_anomaly(&self) -> Result<()> {
        let mono = self.monotonic().ok_or(Error::Clock)?;
        self.anchor
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
            .ok_or(Error::Anchor("no trust anchor is configured"))?
            .clear_time_anomaly(mono);
        Ok(())
    }

    /// Applies a certified erratum: when the anchor's certified log withdraws the advisory
    /// with hash `advisory_hash` (a post-escape authority logged an erratum for it), rolls back
    /// the state changes that only that advisory caused ([`Policy::withdraw_advisory`]) and
    /// reports an [`Error::AdvisoryWithdrawn`] event to the failure log hook. The anchor must
    /// be fresh.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Anchor`] without an anchor, for a stale anchor or when the certified
    /// log holds no erratum for this advisory, and the policy error when no applied advisory has
    /// this hash; the policy is unchanged on error.
    pub fn apply_erratum(&self, advisory_hash: &[u8; 64]) -> Result<abri_policy::Withdrawal> {
        let now = self.now()?;
        let anchor = self.anchor_read();
        let a = anchor
            .as_ref()
            .ok_or(Error::Anchor("no trust anchor is configured"))?;
        a.require_fresh(now)?;
        if !a.is_advisory_withdrawn(advisory_hash) {
            return Err(Error::Anchor(
                "the certified log holds no erratum for this advisory",
            ));
        }
        let w = self
            .policy
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .withdraw_advisory(advisory_hash)?;
        self.warn(Error::AdvisoryWithdrawn {
            seq: w.seq,
            deltas: w.deltas,
            state_changed: w.state_changed,
        });
        Ok(w)
    }

    fn advance_anchor_with(
        &self,
        advance: impl FnOnce(&mut TrustAnchor) -> Result<()>,
    ) -> Result<()> {
        let policy = self.policy_read();
        let mut guard = self.anchor.write().unwrap_or_else(|e| e.into_inner());
        let current = guard
            .as_ref()
            .ok_or(Error::Anchor("no trust anchor is configured"))?;
        let mut next = current.clone();
        advance(&mut next)?;
        if let Some(mono) = self.monotonic() {
            if let Some(t) = next.observe_time(mono) {
                if current.time_anomaly().is_none() {
                    self.warn(Error::TimeAnomaly {
                        certified_secs: t.certified_secs,
                        monotonic_secs: t.monotonic_secs,
                        bound_secs: t.bound_secs,
                    });
                }
            }
        }
        let escaped = next.state().generation() != current.state().generation();
        let verdict = if escaped {
            next.succession_after_escape(&policy)
        } else {
            next.succession(&policy)
        };
        if let Succession::Ineligible(why) = verdict {
            return Err(Error::Anchor(why));
        }
        *guard = Some(next);
        Ok(())
    }

    /// Returns a copy of the trust anchor, if one is configured.
    pub fn trust_anchor(&self) -> Option<TrustAnchor> {
        self.anchor_read().clone()
    }

    /// Returns what the successor-key diversity rule says about the anchor's lifeboat
    /// commitments under the current policy, or `None` without an anchor.
    pub fn anchor_status(&self) -> Option<Succession> {
        let policy = self.policy_read();
        self.anchor_read().as_ref().map(|a| a.succession(&policy))
    }

    /// Returns the authenticity mode of the current policy.
    pub fn auth_mode(&self) -> AuthMode {
        self.policy_read().auth_mode()
    }

    /// Returns a copy of the current policy.
    pub fn policy(&self) -> Policy {
        self.policy_read().clone()
    }

    /// Returns the intent called `name`.
    pub fn intent(&self, name: &str) -> Option<Intent> {
        self.policy_read().intent(name).cloned()
    }

    /// Plans the wraps for `peers` under `intent`: freshness, the policy's strands (the secret
    /// strand mandatory for Default and Maximum), the keys, and each peer's
    /// own relationship secret at its own epoch.
    fn plan_peers<'p>(
        policy: &Policy,
        anchor: Option<&TrustAnchor>,
        intent: &str,
        now: u64,
        peers: &'p [PeerBundle],
    ) -> Result<Vec<Planned<'p>>> {
        if peers.is_empty() {
            return Err(Error::NoRecipient);
        }
        if let Some(a) = anchor {
            a.require_fresh(now)?;
        }
        let mut planned = Vec::with_capacity(peers.len());
        for peer in peers {
            if !peer.is_fresh(now) {
                return Err(Error::BundleExpired);
            }
            if let Some(a) = anchor {
                a.check_recipient(peer, now)?;
            }
            // A stale continuity intent moves to Maximum only for a recipient whose
            // bundle carries every Maximum strand key; otherwise it seals on its own profile,
            // and a missing key of that profile still refuses below.
            let maximum_keys = policy
                .woven_strands(Profile::Maximum, true)
                .iter()
                .all(|a| *a == AlgId::SecretStrand || peer.key(*a).is_some());
            let plan = policy.check_seal_with(
                intent,
                now,
                &PolicySealContext {
                    secret_strand: peer.has_secret(),
                },
                maximum_keys,
            )?;
            let algs: Vec<AlgId> = plan
                .strands
                .into_iter()
                .filter(|a| *a != AlgId::SecretStrand)
                .collect();
            let mut boxes = Vec::with_capacity(algs.len());
            for alg in &algs {
                if peer.key(*alg).is_none() {
                    return Err(Error::MissingKey(*alg));
                }
                boxes.push(kem_engine(policy, *alg, EngineUse::Seal)?);
            }
            let secret = peer
                .secret()
                .map(|s| (s.root().clone(), s.epoch(), s.pair().clone()));
            planned.push(Planned {
                peer,
                algs,
                boxes,
                profile: plan.profile,
                secret,
                pad: peer.pad().map(|p| (p.key().clone(), p.epoch())),
            });
        }
        Ok(planned)
    }

    /// Seals `data` to every peer under `intent`, with no extra authenticated data.
    ///
    /// For each peer the policy decides the strands: the secret strand is
    /// mandatory for Default and Maximum, a Hold keeps a strand woven, and standby strands join
    /// as soon as policy enables them. Each wrap carries an unlinkable locator (nonce, keyed
    /// hint, tag and sealed epoch) under the peer's relationship root, never the relationship
    /// identifier or the epoch in clear. The result is the facade envelope.
    ///
    /// # Errors
    ///
    /// Returns an error when the policy refuses (unknown intent, stale policy, horizon, floor,
    /// missing secret), when a bundle is expired or lacks a required key, when the clock is
    /// unavailable, or when a strand fails. With a trust anchor, also [`Error::Anchor`] when the
    /// anchor is stale or a bundle is not certified as a recipient bundle.
    pub fn seal(&self, intent: &str, peers: &[PeerBundle], data: &[u8]) -> Result<Vec<u8>> {
        self.seal_detailed(intent, peers, data)
            .map(|(envelope, _)| envelope)
    }

    /// Like [`Engine::seal`], and also reports the [`Guarantee`] of the record: whether every
    /// wrap carries a relationship secret ([`Guarantee::SecretStrand`]) or at least one rests on
    /// the public-key strands alone ([`Guarantee::PublicKeyOnly`]). The answer is computed from
    /// the strands and first-contact flag that the engine weaves for each recipient, not by
    /// reading the finished envelope, and a record sealed to several recipients reports its
    /// weakest wrap.
    ///
    /// # Errors
    ///
    /// See [`Engine::seal`].
    pub fn seal_detailed(
        &self,
        intent: &str,
        peers: &[PeerBundle],
        data: &[u8],
    ) -> Result<(Vec<u8>, Guarantee)> {
        self.seal_inner(intent, None, peers, data, &[])
    }

    /// Like [`Engine::seal`], with authenticated data that is not stored in the envelope and must
    /// be given again to open it (for example a table, column and row for a database field).
    ///
    /// # Errors
    ///
    /// See [`Engine::seal`].
    pub fn seal_with(
        &self,
        intent: &str,
        peers: &[PeerBundle],
        data: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        self.seal_inner(intent, None, peers, data, aad)
            .map(|(envelope, _)| envelope)
    }

    /// Like [`Engine::seal`], and adds the sender's operational composite signature over the
    /// content (Section 3.4): `digest2("ABRI-ENV-CONTENT-SIG-v3", [header_core, body_digest])`.
    /// The header names the sender's signer key identifier and sets the signature flag, so the
    /// signature can be neither stripped nor replaced. A receiver requires it with
    /// [`Expect::signed_by`]. Unlike a wrap woven under a shared relationship secret, the
    /// signature also convinces every co-recipient that the sender wrote the content.
    ///
    /// # Errors
    ///
    /// See [`Engine::seal`]; also returns an error when signing fails, and
    /// [`Error::OperationalRefused`] in worst-case authenticity mode.
    pub fn seal_signed(
        &self,
        intent: &str,
        sender: &Identity,
        peers: &[PeerBundle],
        data: &[u8],
    ) -> Result<Vec<u8>> {
        self.seal_inner(intent, Some(Sender::Operational(sender)), peers, data, &[])
            .map(|(envelope, _)| envelope)
    }

    /// Like [`Engine::seal_signed`], with an authority-composite content signature (ML-DSA,
    /// SLH-DSA and ECDSA P-384) instead of an operational one. It is accepted in every
    /// authenticity mode; a receiver requires it with [`Expect::signed_by_authority`].
    ///
    /// # Errors
    ///
    /// See [`Engine::seal`]; also returns an error when signing fails.
    pub fn seal_authority_signed(
        &self,
        intent: &str,
        sender: &AuthorityKey,
        peers: &[PeerBundle],
        data: &[u8],
    ) -> Result<Vec<u8>> {
        self.seal_inner(intent, Some(Sender::Authority(sender)), peers, data, &[])
            .map(|(envelope, _)| envelope)
    }

    /// Like [`Engine::seal_authority_signed`], with authenticated data as in
    /// [`Engine::seal_with`].
    ///
    /// # Errors
    ///
    /// See [`Engine::seal_authority_signed`].
    pub fn seal_authority_signed_with(
        &self,
        intent: &str,
        sender: &AuthorityKey,
        peers: &[PeerBundle],
        data: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        self.seal_inner(intent, Some(Sender::Authority(sender)), peers, data, aad)
            .map(|(envelope, _)| envelope)
    }

    /// Like [`Engine::seal_signed`], with authenticated data as in [`Engine::seal_with`].
    ///
    /// # Errors
    ///
    /// See [`Engine::seal_signed`].
    pub fn seal_signed_with(
        &self,
        intent: &str,
        sender: &Identity,
        peers: &[PeerBundle],
        data: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>> {
        self.seal_inner(intent, Some(Sender::Operational(sender)), peers, data, aad)
            .map(|(envelope, _)| envelope)
    }

    /// Like [`Engine::seal_with`], and also reports the [`Guarantee`] as for
    /// [`Engine::seal_detailed`].
    ///
    /// # Errors
    ///
    /// See [`Engine::seal`].
    pub fn seal_with_detailed(
        &self,
        intent: &str,
        peers: &[PeerBundle],
        data: &[u8],
        aad: &[u8],
    ) -> Result<(Vec<u8>, Guarantee)> {
        self.seal_inner(intent, None, peers, data, aad)
    }

    /// Like [`Engine::seal_signed_with`], and also reports the [`Guarantee`] as for
    /// [`Engine::seal_detailed`].
    ///
    /// # Errors
    ///
    /// See [`Engine::seal_signed`].
    pub fn seal_signed_with_detailed(
        &self,
        intent: &str,
        sender: &Identity,
        peers: &[PeerBundle],
        data: &[u8],
        aad: &[u8],
    ) -> Result<(Vec<u8>, Guarantee)> {
        self.seal_inner(intent, Some(Sender::Operational(sender)), peers, data, aad)
    }

    /// Like [`Engine::seal_authority_signed_with`], and also reports the [`Guarantee`] as for
    /// [`Engine::seal_detailed`].
    ///
    /// # Errors
    ///
    /// See [`Engine::seal_authority_signed`].
    pub fn seal_authority_signed_with_detailed(
        &self,
        intent: &str,
        sender: &AuthorityKey,
        peers: &[PeerBundle],
        data: &[u8],
        aad: &[u8],
    ) -> Result<(Vec<u8>, Guarantee)> {
        self.seal_inner(intent, Some(Sender::Authority(sender)), peers, data, aad)
    }

    fn seal_inner(
        &self,
        intent: &str,
        sender: Option<Sender<'_>>,
        peers: &[PeerBundle],
        data: &[u8],
        aad: &[u8],
    ) -> Result<(Vec<u8>, Guarantee)> {
        let now = self.now()?;
        let limit = self.max_envelope_len();
        // Fail early on payloads that cannot fit; the exact check follows the packing.
        if data.len() > limit {
            return Err(Error::TooLarge);
        }
        let policy = self.policy_current(now);
        if matches!(sender, Some(Sender::Operational(_)))
            && policy.auth_mode() == AuthMode::WorstCase
        {
            return Err(Error::OperationalRefused);
        }
        let it = policy
            .intent(intent)
            .ok_or_else(|| PolicyError::UnknownIntent(intent.to_string()))?;
        if it.signed && sender.is_none() {
            return Err(Error::SignatureRequired);
        }
        let anchor = self.anchor_read();
        let planned = Self::plan_peers(&policy, anchor.as_ref(), intent, now, peers)?;
        let guarantee = weakest_guarantee(&planned);
        // The header states the profile that every wrap meets: the lowest planned profile (each
        // receiver derives its own wrap's profile from the strands, and that is never lower).
        let header_profile = planned
            .iter()
            .map(|p| p.profile)
            .min()
            .unwrap_or(it.profile);
        let enc = encaps(&planned);
        let rs = recipients(&planned, &enc);
        let signer_id = sender.map(|s| s.signer_id());
        let aad = full_aad(intent, aad);
        let params = SealParams {
            sealed_at: now,
            aad: &aad,
            chunk_size: 0,
            intent,
            profile: header_profile.code(),
            sender: signer_id.as_ref().map_or(&[][..], |s| &s[..]),
            layers: cascade_layers(header_profile, intent),
            pad: self.pad_for(intent),
        };
        let view = View {
            policy: &policy,
            intent: it,
            migration: false,
        };
        let (record, digest) = seal_with_digest(data, &params, &rs, &view)?;
        let signature = match sender {
            Some(s) => s.sign(&policy, &digest)?,
            None => Vec::new(),
        };
        let envelope = pack(&record, &signature);
        if envelope.len() > limit {
            return Err(Error::TooLarge);
        }
        Ok((envelope, guarantee))
    }

    /// Opens an envelope with `identity`, with no extra authenticated data, provided it matches
    /// `expect`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OpenFailed`] for every failure: an envelope that is too long or
    /// malformed, an intent that `expect` does not accept, a missing required signer, a
    /// first-contact wrap that `expect` refuses, no wrap for the identity, an unknown
    /// relationship, an epoch already passed or more than 64 epochs ahead, a policy refusal, a
    /// missing key, an authentication or key commitment failure, or a bad content signature.
    /// The detailed cause goes to the failure log hook only.
    pub fn open(&self, identity: &Identity, envelope: &[u8], expect: &Expect) -> Result<Opened> {
        self.open_with(identity, envelope, &[], expect)
    }

    /// Like [`Engine::open`], with the authenticated data given to [`Engine::seal_with`].
    ///
    /// # Errors
    ///
    /// See [`Engine::open`].
    pub fn open_with(
        &self,
        identity: &Identity,
        envelope: &[u8],
        aad: &[u8],
        expect: &Expect,
    ) -> Result<Opened> {
        self.open_inner(identity, envelope, aad, expect, false)
            .map_err(|e| self.failed_open(e, expect))
    }

    /// Opens an envelope that uses a Compromised algorithm, for the migration orchestrator only.
    ///
    /// # Errors
    ///
    /// See [`Engine::open`].
    pub fn open_for_migration(
        &self,
        identity: &Identity,
        envelope: &[u8],
        aad: &[u8],
        expect: &Expect,
    ) -> Result<Opened> {
        self.open_inner(identity, envelope, aad, expect, true)
            .map_err(|e| self.failed(e))
    }

    /// Runs every check that needs no key, in order: length, structure, intent, the profile
    /// that the strands meet against the header code, signature presence and signer, the wrap
    /// addressed to the identity, first contact and the signer requirement where it can be
    /// decided without the relationship. See [`Engine::resolve`] for the rest.
    fn precheck<'r>(
        &self,
        policy: &Policy,
        anchor: Option<&TrustAnchor>,
        now: u64,
        identity: &Identity,
        envelope: &'r [u8],
        expect: &Expect,
    ) -> Result<Located<'r>> {
        if envelope.len() > self.max_envelope_len() {
            return Err(Error::TooLarge);
        }
        let u = unpack(envelope)?;
        let parsed = parse(u.record)?;
        self.precheck_parsed(
            policy,
            anchor,
            now,
            identity,
            parsed,
            u.signature,
            true,
            expect,
        )
    }

    /// The checks of [`Engine::precheck`] on a record that is already parsed. For a streamed
    /// record the signature is not known yet (`flag_check` is false): the trailer is checked
    /// against the header flag when it has been read.
    #[allow(clippy::too_many_arguments)]
    fn precheck_parsed<'r>(
        &self,
        policy: &Policy,
        anchor: Option<&TrustAnchor>,
        now: u64,
        identity: &Identity,
        parsed: ParsedRecord<'r>,
        signature: &'r [u8],
        flag_check: bool,
        expect: &Expect,
    ) -> Result<Located<'r>> {
        let intent_name = parsed.intent();
        if !expect.accepts(intent_name) {
            return Err(Error::NotExpected("intent"));
        }
        let intent = policy
            .intent(intent_name)
            .ok_or_else(|| PolicyError::UnknownIntent(intent_name.to_string()))?
            .clone();
        // The seal time is the sender's claim: refuse one too far in the future, and check the
        // intent's secrecy horizon on the receiver's clock.
        if parsed.sealed_at() > now.saturating_add(self.max_future_skew()) {
            return Err(Error::SealedInFuture);
        }
        if now.saturating_sub(parsed.sealed_at()) > intent.secrecy_secs {
            if intent.strict {
                return Err(Error::PastHorizon);
            }
            self.warn(Error::PastHorizon);
        }
        let claimed =
            profile_from_code(parsed.profile()).ok_or(Error::Format("unknown profile code"))?;
        if flag_check && parsed.signed() == signature.is_empty() {
            return Err(Error::Format(
                "the signature disagrees with the header flag",
            ));
        }
        let worst_case = policy.auth_mode() == AuthMode::WorstCase;
        let operational = if parsed.signed() {
            expect
                .signers
                .iter()
                .find(|b| b.signer_id()[..] == *parsed.sender())
        } else {
            None
        };
        let signer = if parsed.signed() {
            // In worst-case mode operational signatures never count.
            operational
                .filter(|_| !worst_case)
                .map(|b| SignerRef::Operational(Box::new(b.clone())))
                .or_else(|| {
                    expect
                        .authority_signers
                        .iter()
                        .find(|k| k.signer_id()[..] == *parsed.sender())
                        .cloned()
                        .map(SignerRef::Authority)
                })
        } else {
            None
        };
        let wrap_index = parsed
            .wraps()
            .iter()
            .position(|w| identity.owns(w.recipient_id()))
            .ok_or(abri_envelope::Error::NoWrap)?;
        let wrap = &parsed.wraps()[wrap_index];
        if wrap.first_contact() && !expect.allow_first_contact {
            return Err(Error::NotExpected("first contact"));
        }
        // The profile comes from the strands, never from the sender. A header code above
        // it is not refused: a sender that applied an advisory the receiver has not yet
        // weaves without a strand the receiver still expects. Acceptance is decided by the
        // receiver's floor for the intent (`Policy::may_open`, on the strands present); the
        // divergence is reported in `Opened` and to the failure log hook as a warning.
        let profile = derived_profile(policy, wrap.algs(), wrap.first_contact());
        // The receiver enforces the cascade depth that its policy requires for this intent and
        // the profile of the strands it holds: a sender-side downgrade (two layers where
        // payment-otp or a Maximum wrap needs three) is refused before any key work. A record
        // may carry more layers than required, never fewer. This holds for streams as well:
        // streams carry two layers by format and `seal_stream_with` refuses any seal that
        // needs three, so a two-layer stream of a three-layer intent or profile can only come
        // from an older or foreign sender, and it is refused here.
        if parsed.layers() < cascade_layers(profile.unwrap_or(claimed), intent_name) {
            return Err(Error::NotExpected("cascade layers"));
        }
        // The pairwise path needs a relationship the expectation names; without one, or at
        // first contact, a missing signer is decided here.
        if expect.require_signer
            && signer.is_none()
            && (wrap.first_contact() || expect.relationships.is_empty())
        {
            if worst_case && operational.is_some() {
                return Err(Error::OperationalRefused);
            }
            return Err(Error::NotExpected("signer"));
        }
        if let (Some(a), Some(sig)) = (anchor, &signer) {
            a.require_fresh(now)?;
            match sig {
                SignerRef::Operational(b) => a.check_signer(b, now)?,
                SignerRef::Authority(k) => a.require_delegate(k.key(), DelegateScope::Signer)?,
            }
        }
        Ok(Located {
            parsed,
            signature,
            intent,
            profile,
            claimed,
            wrap_index,
            signer,
            pairwise: false,
            found: None,
        })
    }

    /// Finds the relationship of a non-first-contact wrap through its locator: the keyed hint
    /// is computed under the hint key of every relationship installed for the addressed
    /// mailbox, all of them, and the tag is recomputed under the root of every relationship
    /// whose hint matched, with no early exit; then checks the distance to the recovered epoch
    /// before any ratchet step, ratchets the secret to it (at most 64 steps) and decides the
    /// pairwise path and the signer requirement.
    fn resolve(
        &self,
        identity: &Identity,
        loc: &mut Located<'_>,
        expect: &Expect,
        now: u64,
        carry: bool,
    ) -> Result<()> {
        let wrap = loc.wrap();
        if wrap.first_contact() {
            return Ok(());
        }
        let mailbox = wrap.recipient_id();
        let candidates: Vec<_> = identity.mailbox_secrets(mailbox).collect();
        if candidates.is_empty() {
            // The wrap was woven under a relationship secret and none is installed for this
            // mailbox: a distinct detail for the failure log (externally still OpenFailed).
            return Err(Error::NoSecret);
        }
        if candidates.len() > self.max_relationship_search() {
            return Err(Error::UnknownRelationship);
        }
        // The keyed hint of every relationship of the mailbox, all of them (one AES-256 block
        // and one SHA-256 compression each); the tag is recomputed only where the hint matched
        //, again for every match, so neither the cost nor its timing depends on
        // which relationship matched.
        let matched: Vec<bool> = candidates
            .iter()
            .map(|(_, _, hints)| {
                // Every hint period of the window is tested, with no early exit.
                hints
                    .iter()
                    .fold(false, |acc, h| wrap.hint_matches(h) | acc)
            })
            .collect();
        let mut hit = None;
        for ((peer, s, _), m) in candidates.iter().zip(matched) {
            if !m {
                continue;
            }
            let epoch = wrap.resolve(s.root());
            if hit.is_none() {
                hit = epoch.map(|e| (*peer, *s, e));
            }
        }
        let (peer, s, epoch) = hit.ok_or(Error::UnknownRelationship)?;
        let key = if epoch < s.epoch() {
            // An epoch behind the committed one opens only while the window holds it: inside
            // the last K epochs, or past them but within its transit deadline, and never more
            // than MAX_EPOCH_BEHIND behind.
            if s.epoch() - epoch > max_behind() {
                return Err(Error::EpochPassed);
            }
            s.retained_at(epoch, now)
                .cloned()
                .ok_or(Error::EpochPassed)?
        } else {
            if epoch - s.epoch() > MAX_EPOCH_AHEAD {
                return Err(Error::EpochTooFar);
            }
            s.at_epoch(epoch, mailbox)?
        };
        // The pad base: the secret at the wrap's pad epoch. It is the secret at the wrap's epoch
        // for a freshly sealed wrap; a record that was carried through a re-wrap names the epoch
        // of its original wrap, which the window must still hold. An independent pad secret is
        // found by its pad epoch among the pad secrets of the identity.
        let pad = match (wrap.pad_kind(), wrap.pad_epoch()) {
            // A re-wrap carries the masked payload and never needs the pad base.
            _ if carry => None,
            (abri_envelope::PAD_KIND_RELATIONSHIP, pe) if pe == epoch => None,
            (abri_envelope::PAD_KIND_RELATIONSHIP, pe) if pe < s.epoch() => Some(
                s.retained_at(pe, now)
                    .cloned()
                    .filter(|_| s.epoch() - pe <= max_behind())
                    .ok_or(Error::EpochPassed)?,
            ),
            (abri_envelope::PAD_KIND_RELATIONSHIP, pe) => {
                if pe - s.epoch() > MAX_EPOCH_AHEAD {
                    return Err(Error::EpochTooFar);
                }
                Some(s.at_epoch(pe, mailbox)?)
            }
            (abri_envelope::PAD_KIND_INDEPENDENT, pe) => Some(
                identity
                    .pad_secret(pe)
                    .map(|p| p.key().clone())
                    .ok_or(Error::NoSecret)?,
            ),
            _ => return Err(Error::NoSecret),
        };
        let found = Found {
            relationship: s.relationship(),
            peer: peer.to_string(),
            epoch,
            root: s.root().clone(),
            key,
            pad,
        };
        let pairwise = expect.relationships.contains(&found.relationship);
        if expect.require_signer && loc.signer.is_none() && !pairwise {
            return Err(Error::NotExpected("signer"));
        }
        loc.pairwise = pairwise;
        loc.found = Some(found);
        Ok(())
    }

    /// Every check of an open or re-wrap before the strands: [`Engine::precheck`] and
    /// [`Engine::resolve`].
    fn locate<'r>(
        &self,
        policy: &Policy,
        anchor: Option<&TrustAnchor>,
        now: u64,
        identity: &Identity,
        envelope: &'r [u8],
        expect: &Expect,
    ) -> Result<Located<'r>> {
        let mut loc = self.precheck(policy, anchor, now, identity, envelope, expect)?;
        self.resolve(identity, &mut loc, expect, now, false)?;
        Ok(loc)
    }

    /// Verifies the content signature when the header announces one and the signer is among
    /// the expected signers, on an ML-DSA engine that `policy` permits. Returns the fingerprint
    /// of the bundle or authority key that verified, with its kind.
    fn verify_content(
        policy: &Policy,
        loc: &Located<'_>,
    ) -> Result<Option<([u8; 64], SignerKind)>> {
        if !loc.parsed.signed() {
            return Ok(None);
        }
        let digest = loc.parsed.content_digest();
        Self::verify_signature(policy, loc, &digest, loc.signature)
    }

    /// Verifies `signature` over `digest` for the signer that the header names, as
    /// [`Engine::verify_content`] does for a byte envelope.
    fn verify_signature(
        policy: &Policy,
        loc: &Located<'_>,
        digest: &[u8; 64],
        signature: &[u8],
    ) -> Result<Option<([u8; 64], SignerKind)>> {
        match &loc.signer {
            Some(SignerRef::Operational(bundle)) => {
                let engine = operational_engine(policy, bundle.sig_alg(), EngineUse::Open)?;
                bundle.verify_with_engine(engine, digest, signature, CONTENT_SIG_CONTEXT)?;
                Ok(Some((bundle.fingerprint(), SignerKind::Operational)))
            }
            Some(SignerRef::Authority(key)) => {
                let engine = authority_engine(policy, &key.algs(), EngineUse::Open)?;
                key.verify_with_engine(engine, digest, signature, CONTENT_SIG_CONTEXT)?;
                Ok(Some((key.fingerprint(), SignerKind::Authority)))
            }
            None => Ok(None),
        }
    }

    /// The checks that apply to an open, before any key operation: an intent that requires a
    /// content signature needs an expectation that requires a signer and a signed header, and a
    /// single-use record (by the expectation or the intent) must not have been opened before.
    /// Returns the record replay store to commit to after the open has authenticated, with the
    /// expiry of the entry.
    fn open_checks(
        &self,
        loc: &Located<'_>,
        expect: &Expect,
        now: u64,
    ) -> Result<Option<ReplayGuard>> {
        self.ingress_checks(loc, expect, now, &self.record_store)
    }

    /// The signature and single-use checks shared by an open and a re-wrap. `fallback` is the
    /// store of a single-use intent when the expectation names none: the open-path store for
    /// an open, the separate re-wrap store for a re-wrap (the record identifier survives a
    /// re-wrap, so one store for both would make the open of a hop refuse itself).
    fn ingress_checks(
        &self,
        loc: &Located<'_>,
        expect: &Expect,
        now: u64,
        fallback: &Arc<dyn crate::replay::RecordReplayStore>,
    ) -> Result<Option<ReplayGuard>> {
        if loc.intent.signed
            && (!expect.require_signer || !loc.parsed.signed() || loc.signer.is_none())
        {
            return Err(Error::SignatureRequired);
        }
        let store = match (&expect.record_store, loc.intent.single_use) {
            (Some(s), _) => s.clone(),
            (None, true) => fallback.clone(),
            (None, false) => return Ok(None),
        };
        let id = loc.parsed.record_id();
        // A custom store must not be able to inject a pre-authentication `Replayed` from
        // `seen`; only the store's answer `true` is a replay verdict.
        let seen = store.seen(&id, now).map_err(|e| match e {
            Error::Replayed => Error::ReplayStore("seen returned a replay error"),
            other => other,
        })?;
        if seen && !expect.report_replay {
            return Err(Error::Replayed);
        }
        // Kept until the record can no longer be opened, and never less than the intent's own
        // lifetime from now: a non-strict intent accepts a record sealed long ago, so retention
        // must not collapse to the skew window when `sealed_at` is old. Effective expiry is
        // max(sealed_at, now) + secrecy_secs + max_future_skew. For a strict intent this may
        // lengthen retention by up to `secrecy_secs` (refusal outcomes are unchanged).
        let expires_at = loc
            .parsed
            .sealed_at()
            .saturating_add(loc.intent.secrecy_secs)
            .max(now.saturating_add(loc.intent.secrecy_secs))
            .saturating_add(self.max_future_skew());
        Ok(Some(ReplayGuard {
            store,
            id,
            expires_at,
            now,
            already_seen: seen,
        }))
    }

    fn open_inner(
        &self,
        identity: &Identity,
        envelope: &[u8],
        aad: &[u8],
        expect: &Expect,
        migration: bool,
    ) -> Result<Opened> {
        let now = self.now()?;
        let policy = self.policy_read();
        let anchor = self.anchor_read();
        let loc = self.locate(&policy, anchor.as_ref(), now, identity, envelope, expect)?;
        let guard = self.open_checks(&loc, expect, now)?;
        let wrap = loc.wrap();
        let (boxes, keys) = strand_keys(&policy, identity, wrap, migration)?;
        let strands = decaps(&boxes, &keys);
        let me = OpenRecipient {
            id: wrap.recipient_id(),
            secret: loc.open_secret(),
            strands: &strands,
        };
        let view = View {
            policy: &policy,
            intent: &loc.intent,
            migration,
        };
        // Section 3.4: unwrap and check the key commitment, verify the content signature, and
        // only then decrypt the chunks.
        let data = loc.parsed.unwrap(&me, now, &view)?;
        let signer = Self::verify_content(&policy, &loc)?;
        if loc.intent.signed && signer.is_none() {
            return Err(Error::SignatureRequired);
        }
        let plaintext = loc
            .parsed
            .decrypt(&data, &full_aad(loc.parsed.intent(), aad))?;
        // Fully authenticated: record the identifier (atomically) before releasing anything.
        if let Some(g) = guard {
            g.commit()?;
        }
        Ok(self.opened_from(&loc, signer, anchor.as_ref(), &policy, plaintext))
    }

    /// Builds the [`Opened`] of a verified open (byte or streamed) and reports a profile
    /// divergence as a warning.
    fn opened_from(
        &self,
        loc: &Located<'_>,
        signer: Option<([u8; 64], SignerKind)>,
        anchor: Option<&TrustAnchor>,
        policy: &Policy,
        plaintext: Zeroizing<Vec<u8>>,
    ) -> Opened {
        let wrap = loc.wrap();
        let found = loc.found.as_ref();
        if loc.profile.is_none_or(|p| loc.claimed > p) {
            self.warn(Error::ProfileMismatch);
        }
        Opened {
            signer_kind: signer.map(|(_, k)| k),
            pairwise: loc.pairwise,
            anchor: anchor.map(|a| a.usage(policy)),
            plaintext,
            intent: loc.parsed.intent().to_string(),
            profile: loc.profile,
            claimed_profile: loc.claimed,
            mailbox: wrap.recipient_id().to_vec(),
            relationship: found.map(|f| f.relationship),
            peer: found.map(|f| f.peer.clone()),
            epoch: found.map_or(0, |f| f.epoch),
            first_contact: wrap.first_contact(),
            algs: wrap.algs().to_vec(),
            signer: signer.map(|(f, _)| f),
            sealed_at: loc.parsed.sealed_at(),
            record_id: loc.parsed.record_id(),
            layers: loc.parsed.layers(),
        }
    }

    /// Re-wraps an envelope for the next hop: the payment switch pattern.
    ///
    /// `me` is the identity that the payer sealed to (the switch, inside its HSM boundary), and
    /// the envelope must match `expect` exactly as for [`Engine::open`]. The data key pair is
    /// unwrapped, checked against the key commitment, wrapped for `next` and dropped. The header,
    /// the data ciphertext and any content signature are copied byte for byte, so the payload is
    /// never decrypted and the record identifier stays the same; the new wraps bind the new
    /// recipient set. Each new wrap uses the next peer's own relationship secret at its own
    /// epoch, never the incoming epoch. The policy decides the strands of the new wraps under the
    /// intent of the envelope. Compromised algorithms are never opened here; the migration
    /// orchestrator uses [`Engine::migrate_rewrap`].
    ///
    /// This is Pattern B and it carries the masked payload `mu` (never the data key `D`), so the
    /// ingress never holds the pad key. It therefore works only for a record sealed under an
    /// independent pad secret (`PadSecret`) that the sender shares with the final recipient;
    /// a record masked under the relationship pad is refused with
    /// [`abri_envelope::Error::PadNotCarriable`] (use [`Engine::rewrap_remask`], which needs the
    /// pad base, or seal with an independent pad secret). A record sealed without a pad (first
    /// contact) carries `D` and is re-masked for each new recipient. The ingress cannot check the
    /// key commitment of a carried payload; the final recipient verifies it at open.
    ///
    /// # Errors
    ///
    /// Returns [`abri_envelope::Error::PadNotCarriable`] for a relationship pad,
    /// [`Error::OpenFailed`] when the envelope cannot be unwrapped by `me` under
    /// `expect` (the detail goes to the failure log hook), including when the intent requires a
    /// content signature that the expectation or the header lacks, and when a single-use record
    /// (by the intent, or any record when the expectation names a store) has been re-wrapped
    /// before (the store of the expectation, else [`Engine::with_rewrap_replay_store`]);
    /// [`Error::InvalidArgument`] when `next` holds more than
    /// [`Engine::max_rewrap_recipients`] bundles; and the planning error when the
    /// policy refuses the new wraps, a next bundle is expired or lacks a key.
    /// [`Error::NotExpected`] when a planned next wrap is below the profile of the inbound wrap
    /// (the profile its strands meet under this policy, or the header claim when they meet
    /// none), or, except in [`Engine::migrate_rewrap`], drops a key encapsulation strand that
    /// the inbound wrap carries. With a trust
    /// anchor, every next bundle must be certified as a recipient bundle and its fingerprint an
    /// active delegation of scope [`DelegateScope::Rewrap`] ([`Error::Anchor`] otherwise).
    pub fn rewrap(
        &self,
        me: &Identity,
        envelope: &[u8],
        expect: &Expect,
        next: &[PeerBundle],
    ) -> Result<Vec<u8>> {
        self.rewrap_inner(me, envelope, expect, next, false, false)
    }

    /// Like [`Engine::rewrap`], for the owner of the data: `me` holds the pad base of the
    /// envelope (its relationship secret at the sealed epoch, or the installed pad secret), so
    /// the data key pair is unmasked, checked against the key commitment and masked again under
    /// the pad of each new recipient, who need not share the pad of the old one. Use it to
    /// rotate your own key or move the data to another mailbox you control; a switch that
    /// forwards another party's data uses [`Engine::rewrap`] and never holds the data key.
    ///
    /// # Errors
    ///
    /// See [`Engine::rewrap`].
    pub fn rewrap_remask(
        &self,
        me: &Identity,
        envelope: &[u8],
        expect: &Expect,
        next: &[PeerBundle],
    ) -> Result<Vec<u8>> {
        self.rewrap_inner(me, envelope, expect, next, false, true)
    }

    /// Like [`Engine::rewrap`] (carries the masked payload and never holds the data key), but
    /// opens wraps whose strands are Compromised, for the migration orchestrator that moves data
    /// off a broken algorithm.
    ///
    /// A record masked under a relationship pad cannot be carried and is refused with
    /// [`abri_envelope::Error::PadNotCarriable`]; the orchestrator that is entitled to read the
    /// payload uses [`Engine::migrate_rewrap_remask`] instead.
    ///
    /// # Errors
    ///
    /// See [`Engine::rewrap`].
    pub fn migrate_rewrap(
        &self,
        me: &Identity,
        envelope: &[u8],
        expect: &Expect,
        next: &[PeerBundle],
    ) -> Result<Vec<u8>> {
        self.rewrap_inner(me, envelope, expect, next, true, false)
    }

    /// Like [`Engine::rewrap_remask`] (unmasks the data key under the pad base and masks it
    /// again, so the caller becomes a reader of the payload), but opens wraps whose strands are
    /// Compromised. Reserved for the migration orchestrator; call it only when the caller is
    /// entitled to read the payload.
    ///
    /// # Errors
    ///
    /// See [`Engine::rewrap`].
    pub fn migrate_rewrap_remask(
        &self,
        me: &Identity,
        envelope: &[u8],
        expect: &Expect,
        next: &[PeerBundle],
    ) -> Result<Vec<u8>> {
        self.rewrap_inner(me, envelope, expect, next, true, true)
    }

    fn rewrap_inner(
        &self,
        me: &Identity,
        envelope: &[u8],
        expect: &Expect,
        next: &[PeerBundle],
        migration: bool,
        remask: bool,
    ) -> Result<Vec<u8>> {
        if next.is_empty() {
            return Err(Error::NoRecipient);
        }
        // A pure argument error: refused before any parse or store read.
        if next.len() > self.max_rewrap_recipients() {
            return Err(Error::InvalidArgument(
                "too many next-hop recipients for one re-wrap",
            ));
        }
        let now = self.now()?;
        let policy = self.policy_current(now);
        let anchor = self.anchor_read();
        let mut loc = self
            .precheck(&policy, anchor.as_ref(), now, me, envelope, expect)
            .map_err(|e| self.failed(e))?;
        // A re-wrap is an ingress: the open-path signature and single-use checks apply, as the
        // doc of `rewrap` promises ("exactly as for `Engine::open`"). The typed reason goes to
        // the failure log hook; the caller sees `OpenFailed`. A single-use intent with no store
        // in the expectation uses the re-wrap store, never the open-path store.
        let guard = self
            .ingress_checks(&loc, expect, now, &self.rewrap_store)
            .map_err(|e| self.failed(e))?;
        // The next hop is planned before the relationship is looked up: a planning or
        // anchor error then depends only on the envelope's public intent and on `next`, never
        // on whether the incoming wrap names an installed relationship or a reachable epoch.
        if let Some(a) = anchor.as_ref() {
            for peer in next {
                a.require_delegate(&peer.fingerprint(), DelegateScope::Rewrap)?;
            }
        }
        // The outbound wraps must not be weaker than the inbound wrap. Two checks, both on public
        // data only (the header, the inbound wrap's strand list and `next`), before any
        // relationship lookup, so they add no oracle:
        // 1. Label floor: each planned profile is at least the profile the inbound strands meet
        //    under this policy, or the header claim when they meet none. A relay whose policy
        //    assigns the intent a lower profile is refused.
        // 2. Strand floor (not for migration): each planned recipient carries every key
        //    encapsulation strand of the inbound wrap. A relay whose policy redefines a profile
        //    with fewer strands derives the same label for both sides, so the label alone does
        //    not catch it. A migration re-wrap exists to drop a broken strand and is held to the
        //    label floor only.
        let inbound_floor = loc.profile.unwrap_or(loc.claimed);
        let inbound_algs: Vec<AlgId> = loc
            .wrap()
            .algs()
            .iter()
            .copied()
            .filter(|a| *a != AlgId::SecretStrand)
            .collect();
        let planned = Self::plan_peers(&policy, anchor.as_ref(), loc.parsed.intent(), now, next)?;
        for p in &planned {
            if p.profile < inbound_floor {
                return Err(Error::NotExpected("re-wrap below the inbound profile"));
            }
            if !migration && !inbound_algs.iter().all(|a| p.algs.contains(a)) {
                return Err(Error::NotExpected("re-wrap drops an inbound strand"));
            }
        }
        let enc = encaps(&planned);
        let rs = recipients(&planned, &enc);
        self.resolve(me, &mut loc, expect, now, !remask)
            .map_err(|e| self.failed(e))?;
        let wrap = loc.wrap();
        let (boxes, keys) =
            strand_keys(&policy, me, wrap, migration).map_err(|e| self.failed(e))?;
        let strands = decaps(&boxes, &keys);
        let open_me = OpenRecipient {
            id: wrap.recipient_id(),
            secret: loc.open_secret(),
            strands: &strands,
        };
        let view = View {
            policy: &policy,
            intent: &loc.intent,
            migration,
        };
        Self::verify_content(&policy, &loc).map_err(|e| self.failed(e))?;
        let record = if remask {
            loc.parsed.rewrap_remask(&open_me, &rs, now, &view)
        } else {
            loc.parsed.rewrap(&open_me, &rs, now, &view)
        }
        .map_err(|e| match e {
            // A relationship pad cannot be carried: the caller is the legitimate holder of the
            // wrap and gets the typed reason (after the policy checks of the unwrap).
            abri_envelope::Error::PadNotCarriable => {
                if let Some(log) = &self.failure_log {
                    log(&Error::Envelope(abri_envelope::Error::PadNotCarriable));
                }
                Error::Envelope(abri_envelope::Error::PadNotCarriable)
            }
            e => self.failed(e.into()),
        })?;
        let hop = pack(&record, loc.signature);
        if hop.len() > self.max_envelope_len() {
            return Err(Error::TooLarge);
        }
        // Committed only once the hop is complete and within bounds, so a refused hop does not
        // burn the identifier; a concurrent duplicate fails here with `Replayed` (atomic commit).
        if let Some(g) = guard {
            g.commit().map_err(|e| self.failed(e))?;
        }
        Ok(hop)
    }

    /// The detection hook: records a policy signal about one implementation and applies the safe
    /// actions it triggers (a Hold, enabling standby strands, a profile raise, an alarm).
    ///
    /// The detector can only emit [`SafeAction`] values, which cannot express Watch, Deprecated,
    /// Compromised, the release of a Hold or the removal of a strand. Those changes need a
    /// signed advisory.
    /// Returns the actions, so the caller can log or alert.
    ///
    /// # Errors
    ///
    /// Returns an error when an action names an unregistered implementation or the clock is
    /// unavailable.
    pub fn observe(&self, signal: Signal, id: &ImplId) -> Result<Vec<SafeAction>> {
        let now = self.now()?;
        let actions = self
            .detector
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .observe(now, signal, id);
        let mut policy = self.policy.write().unwrap_or_else(|e| e.into_inner());
        for a in &actions {
            policy.apply_safe(a)?;
        }
        Ok(actions)
    }

    /// Like [`Engine::observe`], for the first registered implementation of `alg`.
    ///
    /// # Errors
    ///
    /// Returns an error when `alg` is not registered.
    pub fn observe_alg(&self, signal: Signal, alg: AlgId) -> Result<Vec<SafeAction>> {
        let p = self.policy_read();
        let found = p
            .registry()
            .iter()
            .find(|(id, _)| id.alg == alg)
            .map(|(id, _)| id.clone());
        drop(p);
        let id = found.ok_or(PolicyError::UnknownImpl(alg))?;
        self.observe(signal, &id)
    }

    /// The response ladder of Section 3.12: turns a verified canary claim into
    /// detector evidence (`abri_policy::ClaimEvidence`), runs `Detector::observe_claim` and
    /// applies the safe actions. `verdict` must be the result of
    /// `abri_canary::ClaimVerifier::verify` for `canary`.
    ///
    /// The subject of the evidence follows the verdict: a destroyed-randomness claim names the
    /// implementation identity that made the canary; a validation-scope claim names the
    /// registered identity of each engine that accepted the forgery (engine name `crate-ver`
    /// for the identity `crate@ver`), never the algorithm; a keyless claim names every
    /// registered algorithm the canary guards. The detector acts (a Hold and the standby strands
    /// of the family) only for a claim at the deployed width confirmed by two independent
    /// engines whose verdict ceiling allows a Hold; anything else raises an alarm only.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when the verdict is of another canary, and an error when an
    /// action cannot be applied or the clock is unavailable.
    pub fn observe_canary_claim(
        &self,
        canary: &abri_canary::Canary,
        verdict: &abri_canary::Verdict,
    ) -> Result<Vec<SafeAction>> {
        self.observe_claim_inner(canary, verdict, false)
    }

    /// As [`Engine::observe_canary_claim`], for a claim bound to a recent certified checkpoint
    /// head ([`abri_canary::ClaimVerifier::verify_bound`]). A keyless claim at the deployed
    /// width acts (a Hold and standby strands) only through this method: a keyless canary has
    /// no secret holder, so a solved claim could otherwise be banked and fired at a chosen
    /// moment. The head must be a checkpoint in the anchor's history, not in the future and at
    /// most the pinned [`crate::AnchorPin::max_claim_head_age_secs`] old, and the anchor must be fresh.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Anchor`] without an anchor, for a stale anchor or for a head that is not
    /// certified, from the future or stale, and the errors of [`Engine::observe_canary_claim`].
    pub fn observe_bound_canary_claim(
        &self,
        canary: &abri_canary::Canary,
        verdict: &abri_canary::Verdict,
        head: &abri_canary::CheckpointHead,
    ) -> Result<Vec<SafeAction>> {
        let now = self.now()?;
        {
            let anchor = self.anchor_read();
            let a = anchor
                .as_ref()
                .ok_or(Error::Anchor("no trust anchor is configured"))?;
            a.require_fresh(now)?;
            abri_canary::check_head(head, now, a.pin().max_claim_head_age_secs(), &|h| {
                a.is_certified_head(h)
            })
            .map_err(|_| {
                Error::Anchor("the claim's checkpoint head is not a recent certified checkpoint")
            })?;
        }
        self.observe_claim_inner(canary, verdict, true)
    }

    fn observe_claim_inner(
        &self,
        canary: &abri_canary::Canary,
        verdict: &abri_canary::Verdict,
        bound: bool,
    ) -> Result<Vec<SafeAction>> {
        use abri_canary::{Action as Ceiling, Evidence, Rung, Scope, Subject};
        if verdict.canary_id != canary.id() {
            return Err(Error::Format("the verdict is of another canary"));
        }
        let now = self.now()?;
        // An unbound keyless claim raises an alarm only (no Hold, no standby strands).
        let unbound_keyless = verdict.evidence == Evidence::Keyless && !bound;
        let full_width = verdict.rung == Rung::Deployed
            && verdict.scope != Scope::Calibration
            && !unbound_keyless;
        let engines = if verdict.ceiling >= Ceiling::Hold && !unbound_keyless {
            verdict.independent_engines
        } else {
            0
        };
        let evidence: Vec<abri_policy::ClaimEvidence> = {
            let p = self.policy_read();
            let reg = p.registry();
            let claim = |alg, implementation, full_width| abri_policy::ClaimEvidence {
                alg,
                implementation,
                full_width,
                independent_engines: engines,
            };
            match (verdict.evidence, verdict.subject) {
                (Evidence::Validation, Subject::Alg(alg)) => {
                    let names = verdict.implementation.as_deref().unwrap_or_default();
                    names
                        .split('+')
                        .map(|name| {
                            let id = reg
                                .iter()
                                .map(|(id, _)| id)
                                .find(|id| {
                                    id.alg == alg && id.implementation.replace('@', "-") == name
                                })
                                .cloned();
                            // An engine the registry does not know raises an alarm only: a
                            // validation flaw never holds the algorithm.
                            let known = id.is_some();
                            claim(
                                alg,
                                id.or_else(|| Some(ImplId::new(alg, name, 0))),
                                known && full_width,
                            )
                        })
                        .collect()
                }
                (Evidence::DestroyedRandomness, Subject::Alg(alg)) => {
                    let id = canary
                        .implementation
                        .clone()
                        .filter(|id| reg.iter().any(|(r, _)| r == id));
                    let known = id.is_some();
                    vec![claim(
                        alg,
                        Some(id.unwrap_or_else(|| ImplId::new(alg, "unregistered", 0))),
                        known && full_width,
                    )]
                }
                _ => canary
                    .affected_algs()
                    .into_iter()
                    .filter(|a| reg.alg(*a).is_some())
                    .map(|a| claim(a, None, full_width))
                    .collect(),
            }
        };
        let mut out = Vec::new();
        for ev in &evidence {
            let actions = self
                .detector
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .observe_claim(now, ev);
            let mut policy = self.policy.write().unwrap_or_else(|e| e.into_inner());
            for a in &actions {
                policy.apply_safe(a)?;
            }
            out.extend(actions);
        }
        Ok(out)
    }

    /// Builds an unsigned advisory with the given deltas on top of the current policy.
    ///
    /// # Errors
    ///
    /// Returns an error when a delta does not apply or the clock is unavailable.
    pub fn build_advisory(&self, deltas: Vec<Delta>, valid_secs: u64) -> Result<Advisory> {
        let now = self.now()?;
        let policy = self.policy_read();
        let mut adv = Advisory {
            seq: policy.seq() + 1,
            prev_hash: policy.head(),
            policy_hash: [0u8; 64],
            issued_at: now,
            valid_secs,
            deltas,
            signatures: Vec::new(),
            witness: None,
        };
        adv.seal_policy_hash(&policy)?;
        Ok(adv)
    }

    /// Verifies and applies a signed advisory with any quorum verifier, atomically. The engine's
    /// policy requires hash-based issuer components, so only a verifier that declares them
    /// (`QuorumVerifier::signer_algs`) can succeed; [`Engine::apply_authority_advisory`] is the
    /// usual entry point.
    ///
    /// # Errors
    ///
    /// Returns the first failing check; the policy is unchanged on error. With a trust anchor
    /// this method always returns [`Error::Anchor`]: an anchored engine accepts advisories only
    /// from the issuers of the certified log, through [`Engine::apply_certified_advisory`].
    pub fn apply_advisory(&self, adv: &Advisory, quorum: &dyn QuorumVerifier) -> Result<()> {
        if self.anchor_read().is_some() {
            return Err(Error::Anchor(
                "an anchored engine applies advisories only from certified issuers",
            ));
        }
        let now = self.now()?;
        let mut policy = self.policy.write().unwrap_or_else(|e| e.into_inner());
        policy.apply_advisory(adv, quorum, now)?;
        Ok(())
    }

    /// Verifies and applies an advisory signed by authority-composite issuers on an
    /// engine without a trust anchor: member `i` is `issuers[i]`, and `threshold` valid
    /// signatures with a hash-based component are needed, with `2 * threshold > issuers.len()`
    /// so any two quorums share a member. The issuer set is the caller's configuration.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Anchor`] on an anchored engine (whose issuer set and threshold come from
    /// the certified log only: [`Engine::apply_certified_advisory`]), the quorum error
    /// (`PolicyError::WeakQuorum`, `PolicyError::InvalidIssuer`), and the first failing check
    /// of the advisory; the policy is unchanged on error.
    pub fn apply_authority_advisory(
        &self,
        adv: &Advisory,
        issuers: &[AuthorityPublic],
        threshold: usize,
    ) -> Result<()> {
        if self.anchor_read().is_some() {
            return Err(Error::Anchor(
                "an anchored engine takes its advisory issuers from the certified log",
            ));
        }
        let quorum = selected_quorum(&self.policy_read(), issuers, threshold)?;
        let now = self.now()?;
        let mut policy = self.policy.write().unwrap_or_else(|e| e.into_inner());
        policy.apply_advisory(adv, &quorum, now)?;
        Ok(())
    }

    /// Verifies and applies an advisory on an anchored engine. The
    /// quorum is the certified one: member `i` is the `i`-th active advisory-issuer delegation
    /// of the anchor's certified log, and the threshold is a strict majority of them
    /// ([`TrustAnchor::advisory_threshold`]). `keys` only supplies the public keys of those
    /// issuers (their suites); it must hold exactly the certified issuers. The anchor must be
    /// fresh, and the advisory must carry a witness reference to a certified checkpoint of the
    /// log, kept in the anchor's history, that covers the advisory head of its sequence number
    /// ([`TrustAnchor::check_advisory_witness`]), so issuers that sign two advisories with one
    /// number are caught.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Anchor`] without an anchor, for a stale anchor, for keys that are not
    /// exactly the certified issuers or an empty issuer set; `PolicyError::WitnessRequired` or
    /// `PolicyError::WitnessInvalid` for a missing or unverifiable witness reference; and the
    /// first failing check of the advisory. The policy is unchanged on error.
    pub fn apply_certified_advisory(&self, adv: &Advisory, keys: &[AuthorityPublic]) -> Result<()> {
        let now = self.now()?;
        let anchor = self.anchor_read();
        let a = anchor
            .as_ref()
            .ok_or(Error::Anchor("no trust anchor is configured"))?;
        a.require_fresh(now)?;
        let certified = a.advisory_issuers();
        if certified.is_empty() {
            return Err(Error::Anchor(
                "the certified log delegates no advisory issuer",
            ));
        }
        if keys.len() != certified.len() || keys.iter().any(|k| !a.is_advisory_issuer(k.key())) {
            return Err(Error::Anchor(
                "the issuer keys differ from the advisory issuers of the certified log",
            ));
        }
        let ordered = certified
            .iter()
            .map(|c| {
                keys.iter()
                    .find(|k| k.key() == *c)
                    .cloned()
                    .ok_or(Error::Anchor(
                        "the issuer keys differ from the advisory issuers of the certified log",
                    ))
            })
            .collect::<Result<Vec<_>>>()?;
        let inner = selected_quorum(&self.policy_read(), &ordered, a.advisory_threshold())?;
        if adv.witness.is_none() {
            return Err(PolicyError::WitnessRequired.into());
        }
        let quorum = AnchoredQuorum { inner, anchor: a };
        let mut policy = self.policy.write().unwrap_or_else(|e| e.into_inner());
        policy.apply_advisory(adv, &quorum, now)?;
        Ok(())
    }

    /// Signs an advisory with authority-composite keys as quorum members, `(i, key)` as member
    /// `i`, each on the ML-DSA engine that the policy selects.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoEngine`] when a key has no permitted engine, and signing errors.
    pub fn sign_advisory(
        &self,
        adv: &mut Advisory,
        signers: &[(u16, &AuthorityKey)],
    ) -> Result<()> {
        let msg = adv.signing_message();
        let policy = self.policy_read();
        adv.signatures = signers
            .iter()
            .map(|(i, key)| {
                let engine = authority_engine(&policy, &key.public().algs(), EngineUse::Seal)?;
                Ok(AdvisorySignature {
                    signer: *i,
                    bytes: key.sign_with_engine(engine, &msg, ADVISORY_CONTEXT)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(())
    }

    /// Exports the public bundle of `identity` (its primary identifier) valid for
    /// [`crate::identity::DEFAULT_BUNDLE_VALIDITY_SECS`] from the engine's time, as
    /// [`Engine::export_public_until`].
    ///
    /// # Errors
    ///
    /// As [`Engine::export_public_until`], and a clock error.
    pub fn export_public(&self, identity: &Identity) -> Result<PeerBundle> {
        let until = self
            .now()?
            .saturating_add(crate::identity::DEFAULT_BUNDLE_VALIDITY_SECS);
        self.export_public_until(identity, until)
    }

    /// Exports the public bundle of `identity` (its primary identifier) valid until
    /// `valid_until`, self-signed on the ML-DSA engine that the policy selects.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoEngine`] when no permitted engine may sign, and signing errors.
    pub fn export_public_until(&self, identity: &Identity, valid_until: u64) -> Result<PeerBundle> {
        self.export_public_as(identity, identity.id(), valid_until)
    }

    /// Exports the bundle of the mailbox `mailbox` of `identity` (its primary identifier or an
    /// alias), as [`Engine::export_public_until`].
    ///
    /// # Errors
    ///
    /// As [`Engine::export_public_until`], and [`Error::InvalidArgument`] for an unknown
    /// mailbox.
    pub fn export_public_as(
        &self,
        identity: &Identity,
        mailbox: &[u8],
        valid_until: u64,
    ) -> Result<PeerBundle> {
        let engine = self.operational_engine_for(identity.sig_alg(), EngineUse::Seal)?;
        identity.bundle_with_engine(mailbox, valid_until, engine)
    }

    /// Verifies the self-signature of `bundle` on the ML-DSA engine that the policy selects
    ///. Bundles decoded with [`PeerBundle::from_bytes`] were verified on the twin
    /// engine; a service that must honour implementation states calls this before relying on
    /// a bundle.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoEngine`] when no permitted engine may verify and
    /// [`Error::BadSignature`] when the signature does not verify.
    pub fn verify_bundle(&self, bundle: &PeerBundle) -> Result<()> {
        let engine = self.operational_engine_for(bundle.sig_alg(), EngineUse::Open)?;
        bundle.verify_self_with_engine(engine)
    }

    /// Verifies a key event log file and creates a trust anchor from it, with the log's
    /// authority composite on the ML-DSA engine that the policy selects; the
    /// checkpoints count as received now. See [`TrustAnchor::from_log_file`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoEngine`] when no permitted engine may verify, and the errors of
    /// [`TrustAnchor::from_entries`].
    pub fn trust_anchor_from_log_file(
        &self,
        bytes: &[u8],
        pin: &crate::anchor::AnchorPin,
    ) -> Result<TrustAnchor> {
        let (suite, entries) = crate::anchor::decode_log(bytes)?;
        let engine = self.authority_engine_for(&suite.components(), EngineUse::Open)?;
        TrustAnchor::from_entries(
            Arc::new(abri_sig::AuthorityComposite::with_engine(suite, engine)),
            &entries,
            self.now()?,
            pin,
        )
    }

    /// The ML-DSA engine of an operational composite under the current policy.
    pub(crate) fn operational_engine_for(
        &self,
        alg: abri_sig::OperationalAlg,
        usage: EngineUse,
    ) -> Result<abri_sig::MlDsaEngine> {
        operational_engine(&self.policy_read(), alg, usage)
    }

    /// The ML-DSA engine of an authority composite of `algs` under the current policy.
    pub(crate) fn authority_engine_for(
        &self,
        algs: &[AlgId],
        usage: EngineUse,
    ) -> Result<abri_sig::MlDsaEngine> {
        authority_engine(&self.policy_read(), algs, usage)
    }

    /// Returns the profile that `intent` seals under now.
    pub fn profile_of(&self, intent: &str) -> Option<Profile> {
        self.policy_read().intent(intent).map(|i| i.profile)
    }

    /// Returns the strands that a seal of `intent` would weave now, for a recipient with or
    /// without a relationship secret, in profile order (the secret strand included when used).
    ///
    /// # Errors
    ///
    /// Returns the policy refusal, if any, or a clock error.
    pub fn plan(&self, intent: &str, has_secret: bool) -> Result<Vec<AlgId>> {
        let now = self.now()?;
        let plan = self.policy_read().check_seal(
            intent,
            now,
            &PolicySealContext {
                secret_strand: has_secret,
            },
        )?;
        Ok(plan.strands)
    }
}

/// An advisory issuer verified on the ML-DSA engine that the engine's policy selects.
struct SelectedIssuer {
    key: AuthorityPublic,
    engine: abri_sig::MlDsaEngine,
}

impl IssuerKey for SelectedIssuer {
    fn algs(&self) -> Vec<AlgId> {
        self.key.algs()
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        self.key
            .verify_with_engine(self.engine, message, signature, ADVISORY_CONTEXT)
            .is_ok()
    }

    fn verifying_key(&self) -> Vec<u8> {
        self.key.key().to_vec()
    }
}

/// As [`authority_quorum`], with every issuer verified on the engine `policy` selects.
fn selected_quorum(
    policy: &Policy,
    issuers: &[AuthorityPublic],
    threshold: usize,
) -> Result<IssuerQuorum> {
    let keys = issuers
        .iter()
        .map(|k| {
            Ok(Box::new(SelectedIssuer {
                key: k.clone(),
                engine: authority_engine(policy, &k.algs(), EngineUse::Open)?,
            }) as Box<dyn IssuerKey + Send + Sync>)
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(IssuerQuorum::new(keys, threshold)?)
}

/// Signs an advisory with authority-composite keys as quorum members: `(i, key)` signs as
/// member `i`, on the twin ML-DSA engine (no policy; see [`Engine::sign_advisory`]). Every
/// signature carries a hash-based component.
///
/// # Errors
///
/// Returns an error when signing fails.
pub fn sign_advisory(adv: &mut Advisory, signers: &[(u16, &AuthorityKey)]) -> Result<()> {
    let msg = adv.signing_message();
    adv.signatures = signers
        .iter()
        .map(|(i, key)| {
            Ok(AdvisorySignature {
                signer: *i,
                bytes: key.sign(&msg, ADVISORY_CONTEXT)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(())
}

/// Signature context of advisory signatures.
pub const ADVISORY_CONTEXT: &[u8] = crate::labels::ADVISORY_SIG.as_bytes();

/// Builds the M-of-N quorum of authority-composite issuers (`abri_policy::IssuerQuorum`),
/// which requires `1 <= threshold <= N`, `2 * threshold > N` and a hash-based component in
/// every issuer key.
///
/// # Errors
///
/// Returns `PolicyError::WeakQuorum` or `PolicyError::InvalidIssuer`.
pub fn authority_quorum(issuers: &[AuthorityPublic], threshold: usize) -> Result<IssuerQuorum> {
    let keys: Vec<Box<dyn IssuerKey + Send + Sync>> = issuers
        .iter()
        .cloned()
        .map(|k| Box::new(k) as Box<dyn IssuerKey + Send + Sync>)
        .collect();
    Ok(IssuerQuorum::new(keys, threshold)?)
}

/// The certified advisory quorum of an anchor: signatures as in the inner quorum, witness
/// references checked against the anchor's certified log.
struct AnchoredQuorum<'a> {
    inner: IssuerQuorum,
    anchor: &'a TrustAnchor,
}

impl QuorumVerifier for AnchoredQuorum<'_> {
    fn signers(&self) -> usize {
        self.inner.signers()
    }

    fn threshold(&self) -> usize {
        self.inner.threshold()
    }

    fn verify_signer(&self, signer: u16, message: &[u8], signature: &[u8]) -> bool {
        self.inner.verify_signer(signer, message, signature)
    }

    fn signer_algs(&self, signer: u16) -> Option<Vec<AlgId>> {
        self.inner.signer_algs(signer)
    }

    fn check_witness(
        &self,
        advisory_hash: &[u8; 64],
        seq: u64,
        witness: &abri_policy::WitnessRef,
    ) -> bool {
        self.anchor
            .check_advisory_witness(advisory_hash, seq, witness)
    }
}
