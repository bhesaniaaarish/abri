// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The policy: registry, profiles, intents, standby enablement, freshness and the checks that
//! guard sealing and opening.
//!
//! The policy has two parts:
//!
//! * the **signed global policy**, changed only by advisories and covered by the policy hash
//!   ([`Policy::state_hash`]): the registry (states at both scopes, advisory Holds, risk
//!   acceptance, retirement), the profiles, the standby strands enabled by advisory, and the
//!   profile raises issued by advisory;
//! * the **local overlay**, never hashed: the intents configured locally, the grace period, and
//!   what local automation added (Holds, standby strands, profile raises). The overlay is
//!   deterministic and can only add protection: an intent's effective profile is the highest of
//!   its configured profile, the advisory raise and the automation raise; a strand is held when
//!   an advisory or automation holds it; a standby strand is enabled when either enabled it.
//!
//! Clients with different local intents therefore compute the same policy hash and accept the
//! same advisories.

use std::collections::{BTreeMap, BTreeSet};

use abri_core::{digest2, AlgId, AlgState, Encoder, Family, Group, ImplId};

use crate::advisory::Delta;
use crate::detector::SafeAction;
use crate::error::{PolicyError, Result};
use crate::intent::{parse_intents, valid_intent_name, Intent, FIRST_CONTACT_MAX_SECRECY_SECS};
use crate::labels;
use crate::profile::{Floor, Profile, ProfileSpec, StrandRole};
use crate::registry::{EngineUse, Registry};

/// Default grace period after the validity of the newest advisory: seven days.
pub const DEFAULT_GRACE_SECS: u64 = 7 * 86_400;

/// Version byte of the signed policy encoding hashed by [`Policy::state_hash`].
pub const POLICY_ENCODING_VERSION: u8 = 2;

/// Freshness of the policy at a given time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Staleness {
    /// Inside the validity period of the newest advisory.
    Fresh,
    /// Past validity but inside the grace period G.
    Grace,
    /// Past the grace period: strict intents halt, other intents move to Maximum, flagged.
    Stale,
}

/// How operational authenticity is provided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    /// Composite lattice and elliptic-curve signatures plus hash-based signatures for authority.
    Composite,
    /// A production lattice or elliptic-curve algorithm is Compromised: pairwise AEAD under the
    /// secret strand and SLH-DSA batch signatures.
    WorstCase,
}

/// Operational authenticity plan for a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationalAuth {
    /// Current mode.
    pub mode: AuthMode,
    /// Components of the composite signature; empty in worst-case mode.
    pub composite: Vec<AlgId>,
    /// Hash-based components that sign batches (always present).
    pub hash_based: Vec<AlgId>,
    /// True when messages are authenticated by the pairwise AEAD key under the secret strand.
    pub pairwise_aead: bool,
}

/// What the caller knows about the relationship when it seals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealContext {
    /// True when the relationship has a provisioned secret strand. False means first contact.
    pub secret_strand: bool,
}

/// Why a seal or open plan is flagged. A flagged envelope is queued for re-wrap when counted
/// diversity returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Flag {
    /// Held strands were counted because the floor could not be reached without them, so a Hold
    /// never stops traffic (Section 3.13).
    HeldCounted,
    /// A continuity (non-strict) intent sealed or opened below its floor, at its reduced floor.
    ReducedFloor,
    /// The policy is stale beyond the grace period and the intent is not strict: it seals on
    /// Maximum where the relationship allows it, and on its own profile otherwise.
    Stale,
    /// The data uses a Deprecated algorithm (or, inside migration, a Compromised one) and is
    /// queued for migration. Open plans only.
    Migrate,
}

/// Result of a successful seal check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealPlan {
    /// Intent name.
    pub intent: String,
    /// Profile in force (the effective profile of the intent, or Maximum after the grace period).
    pub profile: Profile,
    /// Strands to weave, in profile order.
    pub strands: Vec<AlgId>,
    /// Families that count toward the floor.
    pub counted_families: Vec<Family>,
    /// Groups that count toward the floor.
    pub counted_groups: Vec<Group>,
    /// True when the secret strand is part of the weave.
    pub secret_strand: bool,
    /// Freshness at the time of the check.
    pub staleness: Staleness,
    /// Authenticity mode at the time of the check.
    pub auth: AuthMode,
    /// True when `flags` is not empty: the envelope must carry the flag and is queued for
    /// re-wrap.
    pub flagged: bool,
    /// Reasons for the flag, sorted, without duplicates.
    pub flags: Vec<Flag>,
}

/// Result of a successful open check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenPlan {
    /// Intent name.
    pub intent: String,
    /// Effective profile of the intent, whose floor was applied.
    pub profile: Profile,
    /// Families of the wrap that count toward the floor.
    pub counted_families: Vec<Family>,
    /// Groups of the wrap that count toward the floor.
    pub counted_groups: Vec<Group>,
    /// Authenticity mode at the time of the check.
    pub auth: AuthMode,
    /// True when `flags` is not empty.
    pub flagged: bool,
    /// Reasons for the flag, sorted, without duplicates.
    pub flags: Vec<Flag>,
}

type Counted = (BTreeSet<Family>, BTreeSet<Group>);

/// The signed part of a policy at a point of its advisory chain, kept to replay the chain
/// without a withdrawn advisory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignedBase {
    pub(crate) registry: Registry,
    pub(crate) standby_enabled: BTreeSet<AlgId>,
    pub(crate) raises: BTreeMap<String, Profile>,
}

/// One advisory applied to a policy: its position in the chain and the deltas it carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Applied {
    pub(crate) seq: u64,
    pub(crate) hash: [u8; 64],
    pub(crate) deltas: Vec<Delta>,
    pub(crate) withdrawn: bool,
}

/// Largest number of applied advisories a policy keeps for [`Policy::withdraw_advisory`];
/// older ones are folded into the base and can no longer be withdrawn.
pub const MAX_WITHDRAWABLE: usize = 4096;
// The withdraw-miss error text in `withdraw_advisory` names this value.
const _: () = assert!(MAX_WITHDRAWABLE == 4096);

/// What [`Policy::withdraw_advisory`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Withdrawal {
    /// Sequence number of the withdrawn advisory.
    pub seq: u64,
    /// Hash of the withdrawn advisory.
    pub hash: [u8; 64],
    /// Number of deltas that the advisory carried.
    pub deltas: usize,
    /// True when the signed policy changed: some delta had a state that no other advisory
    /// produced.
    pub state_changed: bool,
    /// Deltas of later advisories that no longer applied once the withdrawn one was gone
    /// (their effect was built on it).
    pub dependent_deltas_skipped: usize,
}

/// The signed, forward-only algorithm policy with its local overlay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    pub(crate) registry: Registry,
    pub(crate) profiles: BTreeMap<Profile, ProfileSpec>,
    /// Standby strands enabled by advisory (signed).
    pub(crate) standby_enabled: BTreeSet<AlgId>,
    /// Profile raises issued by advisory, by intent name (signed).
    pub(crate) raises: BTreeMap<String, Profile>,
    /// Intents as configured locally.
    pub(crate) base_intents: BTreeMap<String, Intent>,
    /// Intents with their effective profiles (configured, advisory raise, automation raise).
    pub(crate) intents: BTreeMap<String, Intent>,
    /// Standby strands enabled by local automation.
    pub(crate) local_standby: BTreeSet<AlgId>,
    /// Profile raises made by local automation, by intent name.
    pub(crate) local_raises: BTreeMap<String, Profile>,
    pub(crate) grace_secs: u64,
    pub(crate) witness_required: bool,
    pub(crate) hash_based_issuers: bool,
    /// Freshness base: genesis or renewal time, raised (never lowered) by each applied
    /// advisory's issue time.
    pub(crate) issued_at: u64,
    /// Issue time of the last applied advisory; 0 while `seq == 0`. Chain monotonicity is
    /// checked against this value, not against `issued_at`.
    pub(crate) last_adv_issued_at: u64,
    pub(crate) valid_secs: u64,
    pub(crate) seq: u64,
    pub(crate) head: [u8; 64],
    /// The signed state before the first advisory in `ledger`.
    pub(crate) genesis: Option<Box<SignedBase>>,
    /// The advisories applied since `genesis`, oldest first.
    pub(crate) ledger: Vec<Applied>,
}

impl Policy {
    /// Creates the standard policy: [`Registry::standard`], the three standard profiles, no
    /// intents, and a genesis freshness of `valid_secs` from `issued_at`.
    pub fn standard(issued_at: u64, valid_secs: u64) -> Self {
        Self::from_parts(Registry::standard(), Vec::new(), issued_at, valid_secs)
    }

    /// Creates a policy from a registry and locally configured intents with the standard
    /// profiles.
    pub fn from_parts(
        registry: Registry,
        intents: Vec<Intent>,
        issued_at: u64,
        valid_secs: u64,
    ) -> Self {
        let mut p = Self {
            registry,
            profiles: Profile::ALL
                .iter()
                .map(|p| (*p, ProfileSpec::standard(*p)))
                .collect(),
            standby_enabled: BTreeSet::new(),
            raises: BTreeMap::new(),
            base_intents: intents.into_iter().map(|i| (i.name.clone(), i)).collect(),
            intents: BTreeMap::new(),
            local_standby: BTreeSet::new(),
            local_raises: BTreeMap::new(),
            grace_secs: DEFAULT_GRACE_SECS,
            witness_required: false,
            hash_based_issuers: false,
            issued_at,
            last_adv_issued_at: 0,
            valid_secs,
            seq: 0,
            head: [0u8; 64],
            genesis: None,
            ledger: Vec::new(),
        };
        p.refresh_intents();
        p
    }

    /// Replaces the locally configured intents with those in `toml_text`. Intents are local
    /// configuration: they are not part of the signed policy, and advisory and automation raises
    /// still apply to them by name.
    ///
    /// # Errors
    ///
    /// Returns the error of [`parse_intents`].
    pub fn load_intents_toml(&mut self, toml_text: &str) -> Result<()> {
        self.base_intents = parse_intents(toml_text)?
            .into_iter()
            .map(|i| (i.name.clone(), i))
            .collect();
        self.refresh_intents();
        Ok(())
    }

    fn refresh_intents(&mut self) {
        self.intents = self
            .base_intents
            .values()
            .map(|i| {
                let mut e = i.clone();
                for raise in [self.raises.get(&i.name), self.local_raises.get(&i.name)]
                    .into_iter()
                    .flatten()
                {
                    e.profile = e.profile.max(*raise);
                }
                (e.name.clone(), e)
            })
            .collect();
    }

    /// Sets the grace period G in seconds (local).
    pub fn set_grace(&mut self, secs: u64) {
        self.grace_secs = secs;
    }

    /// When `required` is true, every advisory must carry a witness reference that the quorum
    /// verifier confirms (local setting).
    pub fn set_witness_required(&mut self, required: bool) {
        self.witness_required = required;
    }

    /// When `required` is true, an advisory signature counts only when the quorum verifier
    /// declares its components and one of them is a hash-based algorithm that is not
    /// Compromised, as with authority composites (local setting). In worst-case mode this rule
    /// applies whatever the setting.
    pub fn set_require_hash_based_issuers(&mut self, required: bool) {
        self.hash_based_issuers = required;
    }

    /// Returns the registry.
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Returns the definition of `profile`.
    pub fn profile(&self, profile: Profile) -> &ProfileSpec {
        &self.profiles[&profile]
    }

    /// Returns the intent called `name`, with its effective profile.
    pub fn intent(&self, name: &str) -> Option<&Intent> {
        self.intents.get(name)
    }

    /// Iterates over the intents with their effective profiles, in name order.
    pub fn intents(&self) -> impl Iterator<Item = &Intent> {
        self.intents.values()
    }

    /// Returns the sequence number of the newest applied advisory (0 before the first).
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Returns the hash of the newest applied advisory (zeros before the first).
    pub fn head(&self) -> [u8; 64] {
        self.head
    }

    /// Returns true when `alg` is enabled as a standby strand, by advisory or by automation.
    pub fn standby_enabled(&self, alg: AlgId) -> bool {
        self.standby_enabled.contains(&alg) || self.local_standby.contains(&alg)
    }

    /// Returns the freshness at `now`.
    pub fn staleness(&self, now: u64) -> Staleness {
        let valid_until = self.issued_at.saturating_add(self.valid_secs);
        if now <= valid_until {
            Staleness::Fresh
        } else if now <= valid_until.saturating_add(self.grace_secs) {
            Staleness::Grace
        } else {
            Staleness::Stale
        }
    }

    /// Returns the end of the validity period in Unix seconds (the grace period follows it).
    pub fn valid_until(&self) -> u64 {
        self.issued_at.saturating_add(self.valid_secs)
    }

    /// Renews a locally managed policy: validity of `valid_secs` from `now`. Local holds, raises
    /// and intents are kept. A policy that has applied an advisory (sequence above 0) follows
    /// the signed advisory chain and refuses.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::NotRenewable`] when an advisory has been applied.
    pub fn renew_local(&mut self, now: u64, valid_secs: u64) -> Result<()> {
        if self.seq != 0 {
            return Err(PolicyError::NotRenewable);
        }
        self.issued_at = now;
        self.valid_secs = valid_secs;
        Ok(())
    }

    /// Returns the production algorithms of the policy: every strand, operational signature
    /// component and authority signature component of every profile (standby strands once
    /// enabled), never a 256-bit curve sentinel.
    pub fn production_algs(&self) -> BTreeSet<AlgId> {
        let mut out = BTreeSet::new();
        for spec in self.profiles.values() {
            for s in &spec.strands {
                if s.role != StrandRole::Standby || self.standby_enabled(s.alg) {
                    out.insert(s.alg);
                }
            }
            out.extend(spec.operational_sig.iter().copied());
            out.extend(spec.authority_sig.iter().copied());
        }
        out.retain(|a| a.group() != Group::Ec256);
        out
    }

    /// Returns the authenticity mode: worst-case once a production lattice or elliptic-curve
    /// algorithm is Compromised at algorithm scope. Sentinels and
    /// implementation-scope states never switch the mode. States never move backward, so the
    /// mode never returns to composite on its own.
    pub fn auth_mode(&self) -> AuthMode {
        let hit = self.production_algs().into_iter().any(|a| {
            matches!(a.family(), Family::Lattice | Family::EllipticCurve)
                && self.registry.alg_state(a) == Some(AlgState::Compromised)
        });
        if hit {
            AuthMode::WorstCase
        } else {
            AuthMode::Composite
        }
    }

    /// Returns the operational authenticity plan for `profile`.
    pub fn operational_auth(&self, profile: Profile) -> OperationalAuth {
        let spec = self.profile(profile);
        let hash_based: Vec<AlgId> = spec
            .authority_sig
            .iter()
            .copied()
            .filter(|a| a.family() == Family::HashBased)
            .collect();
        match self.auth_mode() {
            AuthMode::Composite => OperationalAuth {
                mode: AuthMode::Composite,
                composite: spec.operational_sig.clone(),
                hash_based,
                pairwise_aead: false,
            },
            AuthMode::WorstCase => OperationalAuth {
                mode: AuthMode::WorstCase,
                composite: Vec::new(),
                hash_based,
                pairwise_aead: true,
            },
        }
    }

    /// Returns true when the engine `id` may run for `usage` (implementation-scope states and
    /// retirement; see [`Registry::engine_allowed`]).
    pub fn engine_allowed(&self, id: &ImplId, usage: EngineUse) -> bool {
        self.registry.engine_allowed(id, usage)
    }

    fn is_woven(&self, alg: AlgId) -> bool {
        matches!(self.registry.alg_state(alg), Some(s) if s <= AlgState::Watch)
            && self.registry.has_engine(alg, EngineUse::Seal)
    }

    /// Returns the strands woven under `profile`.
    ///
    /// A strand is woven when its algorithm-scope state is at most Watch and an implementation
    /// identity may run it for sealing. Holds do not change the weave: a held strand stays woven,
    /// and a Hold never adds a Deprecated or Compromised strand. The Optional secret strand is
    /// woven only when `has_secret` is true; a Standby strand only once advisory or automation
    /// has enabled it.
    pub fn woven_strands(&self, profile: Profile, has_secret: bool) -> Vec<AlgId> {
        self.profile(profile)
            .strands
            .iter()
            .filter(|s| match s.role {
                StrandRole::Primary => self.is_woven(s.alg),
                StrandRole::Optional => has_secret && self.is_woven(s.alg),
                StrandRole::Standby => self.standby_enabled(s.alg) && self.is_woven(s.alg),
            })
            .map(|s| s.alg)
            .collect()
    }

    fn count(&self, strands: &[AlgId], with_held: bool) -> Counted {
        self.count_mode(strands, with_held, false)
    }

    /// As [`Policy::count`]; in migration mode a Deprecated or Compromised strand (one that an
    /// advisory moved out of the counted states) still counts, as it did when the record was
    /// sealed. Candidates, Watch strands and sentinels never count.
    fn count_mode(&self, strands: &[AlgId], with_held: bool, migration: bool) -> Counted {
        let mut fams = BTreeSet::new();
        let mut groups = BTreeSet::new();
        let counts = |a: AlgId| {
            self.registry.alg_counts(a)
                || (migration
                    && a.group() != Group::Ec256
                    && matches!(
                        self.registry.alg_state(a),
                        Some(AlgState::Deprecated | AlgState::Compromised)
                    ))
        };
        for a in strands
            .iter()
            .filter(|a| counts(**a) && (with_held || !self.registry.alg_held(**a)))
        {
            fams.insert(a.family());
            groups.insert(a.group());
        }
        (fams, groups)
    }

    /// Returns the families and groups that count toward the floor among `strands`: Active, or
    /// Watch under risk acceptance, and not held. Candidates and sentinels never count.
    pub fn counted(&self, strands: &[AlgId]) -> (BTreeSet<Family>, BTreeSet<Group>) {
        self.count(strands, false)
    }

    /// As [`Policy::counted`], but counts held strands too; this is what a wrap reaches when
    /// held strands count again to reach the floor.
    pub fn counted_with_holds(&self, strands: &[AlgId]) -> (BTreeSet<Family>, BTreeSet<Group>) {
        self.count(strands, true)
    }

    /// Applies the floor rules of Section 3.13 to `strands` and returns the counted set and the
    /// flags. Strict intents need `spec.floor`; continuity intents may fall back to
    /// `spec.reduced_floor`, flagged. Held strands count only when the floor cannot be reached
    /// without them, flagged, so Holds change flags and never acceptance.
    fn evaluate(
        &self,
        spec: &ProfileSpec,
        strict: bool,
        strands: &[AlgId],
        secret_needed: bool,
        migration: bool,
    ) -> Result<(Counted, Vec<Flag>)> {
        let unheld = self.count_mode(strands, false, migration);
        let all = self.count_mode(strands, true, migration);
        let meets = |c: &Counted, f: Floor| {
            c.0.len() >= f.families
                && c.1.len() >= f.groups
                && (!secret_needed || c.0.contains(&Family::Symmetric))
        };
        if meets(&unheld, spec.floor) {
            return Ok((unheld, Vec::new()));
        }
        if meets(&all, spec.floor) {
            return Ok((all, vec![Flag::HeldCounted]));
        }
        if !strict {
            if meets(&unheld, spec.reduced_floor) {
                return Ok((unheld, vec![Flag::ReducedFloor]));
            }
            if meets(&all, spec.reduced_floor) {
                return Ok((all, vec![Flag::HeldCounted, Flag::ReducedFloor]));
            }
        }
        if secret_needed && !all.0.contains(&Family::Symmetric) {
            return Err(PolicyError::SecretStrandRequired);
        }
        let need = if strict {
            spec.floor
        } else {
            spec.reduced_floor
        };
        Err(PolicyError::FloorNotMet {
            families: all.0.len(),
            groups: all.1.len(),
            need_families: need.families,
            need_groups: need.groups,
        })
    }

    /// Applies the secret-strand rules of the white paper to an intent under `profile`.
    fn check_secret_rules(
        &self,
        it: &Intent,
        profile: Profile,
        has_secret: bool,
        mode: AuthMode,
    ) -> Result<bool> {
        let spec = self.profile(profile);
        let secret_needed = spec.require_secret || mode == AuthMode::WorstCase;
        if !has_secret {
            if secret_needed {
                return Err(PolicyError::SecretStrandRequired);
            }
            #[cfg(feature = "mutants")]
            let gate = !abri_core::mutant::is(abri_core::mutant::Mutant::R3FirstContactGate);
            #[cfg(not(feature = "mutants"))]
            let gate = true;
            if gate
                && !(it.first_contact
                    && profile == Profile::Compact
                    && it.secrecy_secs <= FIRST_CONTACT_MAX_SECRECY_SECS)
            {
                return Err(PolicyError::FirstContactRestricted);
            }
        }
        Ok(secret_needed)
    }

    /// Checks whether `intent` may be sealed at `now` and returns the weave plan, assuming the
    /// recipient publishes Maximum keys (see [`Policy::check_seal_with`]).
    ///
    /// # Errors
    ///
    /// As for [`Policy::check_seal_with`].
    pub fn check_seal(&self, intent: &str, now: u64, ctx: &SealContext) -> Result<SealPlan> {
        self.check_seal_with(intent, now, ctx, true)
    }

    /// Checks whether `intent` may be sealed at `now` and returns the weave plan.
    ///
    /// Rules, in order: a strict intent halts once the policy is stale beyond the grace period,
    /// and a non-strict intent then moves to Maximum when the relationship has the secret strand
    /// and `maximum_keys` says the recipient published Maximum keys (flagged [`Flag::Stale`]
    /// either way); the secret-strand rules of the white paper; the profile horizon; the
    /// floor of the profile, which strict intents need in every authenticity mode and
    /// continuity intents may replace by the reduced floor (flagged). Held strands count only
    /// when the floor needs them (flagged).
    ///
    /// # Errors
    ///
    /// * [`PolicyError::UnknownIntent`] for an undefined intent;
    /// * [`PolicyError::StalePolicy`] for a strict intent past the grace period;
    /// * [`PolicyError::FirstContactRestricted`] or [`PolicyError::SecretStrandRequired`] when no
    ///   secret strand exists and the rules of the white paper do not allow sealing without it;
    /// * [`PolicyError::HorizonExceeded`] when seal time plus lifetime passes the horizon; the policy must raise the profile instead;
    /// * [`PolicyError::FloorNotMet`] when too few families or groups count.
    pub fn check_seal_with(
        &self,
        intent: &str,
        now: u64,
        ctx: &SealContext,
        maximum_keys: bool,
    ) -> Result<SealPlan> {
        let it = self
            .intents
            .get(intent)
            .ok_or_else(|| PolicyError::UnknownIntent(intent.to_string()))?;
        let staleness = self.staleness(now);
        let mut flags = Vec::new();
        let mut profile = it.profile;
        if staleness == Staleness::Stale {
            if it.strict {
                return Err(PolicyError::StalePolicy);
            }
            flags.push(Flag::Stale);
            if ctx.secret_strand && maximum_keys {
                profile = Profile::Maximum;
            }
        }
        let mode = self.auth_mode();
        let secret_needed = self.check_secret_rules(it, profile, ctx.secret_strand, mode)?;
        let spec = self.profile(profile);
        if now.saturating_add(it.secrecy_secs) > spec.horizon {
            return Err(PolicyError::HorizonExceeded {
                now,
                lifetime_secs: it.secrecy_secs,
                horizon: spec.horizon,
            });
        }
        let strands = self.woven_strands(profile, ctx.secret_strand);
        let ((fams, groups), more) =
            self.evaluate(spec, it.strict, &strands, secret_needed, false)?;
        flags.extend(more);
        flags.sort();
        flags.dedup();
        Ok(SealPlan {
            intent: it.name.clone(),
            profile,
            secret_strand: strands.contains(&AlgId::SecretStrand),
            strands,
            counted_families: fams.into_iter().collect(),
            counted_groups: groups.into_iter().collect(),
            staleness,
            auth: mode,
            flagged: !flags.is_empty(),
            flags,
        })
    }

    /// Checks whether a wrap of `intent` that uses `algs` may be opened, with the same rules as
    /// [`Policy::check_seal`] (open-time checks 1 to 3 of Section 3.4):
    ///
    /// 1. every algorithm is registered, a Compromised one opens only when `migration` is true,
    ///    and some implementation identity may run it ([`PolicyError::NoEngine`] otherwise);
    /// 2. outside migration, the secret-strand rules of the white paper: the secret strand is
    ///    mandatory for Default and Maximum and in worst-case mode, and a wrap without it (a
    ///    `first_contact` wrap) opens only for an intent that allows first contact;
    /// 3. outside migration, the counted families and groups of the wrap against the floor of the
    ///    intent's effective profile: strict intents refuse below the floor, continuity intents
    ///    open at the reduced floor, flagged; sentinels and Candidates never count, the secret
    ///    strand of a first-contact wrap does not count, and held strands count only when the
    ///    floor needs them, flagged.
    ///
    /// The staleness of the policy and the horizon do not block opening. A Deprecated
    /// algorithm opens flagged [`Flag::Migrate`].
    ///
    /// # Errors
    ///
    /// [`PolicyError::UnknownIntent`], [`PolicyError::UnknownImpl`],
    /// [`PolicyError::CompromisedAlgorithm`], [`PolicyError::NoEngine`],
    /// [`PolicyError::SecretStrandRequired`], [`PolicyError::FirstContactRestricted`] or
    /// [`PolicyError::FloorNotMet`].
    pub fn may_open(
        &self,
        intent: &str,
        algs: &[AlgId],
        first_contact: bool,
        migration: bool,
    ) -> Result<OpenPlan> {
        let it = self
            .intents
            .get(intent)
            .ok_or_else(|| PolicyError::UnknownIntent(intent.to_string()))?;
        self.may_open_algs(algs, migration)?;
        let has_secret = !first_contact && algs.contains(&AlgId::SecretStrand);
        let strands: Vec<AlgId> = algs
            .iter()
            .copied()
            .filter(|a| has_secret || *a != AlgId::SecretStrand)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mode = self.auth_mode();
        let mut flags = Vec::new();
        if algs
            .iter()
            .any(|a| matches!(self.registry.alg_state(*a), Some(s) if s >= AlgState::Deprecated))
        {
            flags.push(Flag::Migrate);
        }
        let spec = self.profile(it.profile);
        // Migration relaxes only the Compromised-algorithm check of `may_open_algs` (and counts
        // a strand that an advisory removed from the counted states as it counted at seal
        // time): the floor, the secret-strand rule and the first-contact rule still apply.
        let (fams, groups) = {
            let secret_needed = self.check_secret_rules(it, it.profile, has_secret, mode)?;
            let (counted, more) =
                self.evaluate(spec, it.strict, &strands, secret_needed, migration)?;
            flags.extend(more);
            counted
        };
        flags.sort();
        flags.dedup();
        Ok(OpenPlan {
            intent: it.name.clone(),
            profile: it.profile,
            counted_families: fams.into_iter().collect(),
            counted_groups: groups.into_iter().collect(),
            auth: mode,
            flagged: !flags.is_empty(),
            flags,
        })
    }

    /// Checks only open-time check 1 for `algs`: every algorithm is registered, a Compromised one
    /// opens only when `migration` is true, and an implementation identity may run each of them.
    /// [`Policy::may_open`] applies this check and the floor and secret-strand rules.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::UnknownImpl`] for an unregistered algorithm,
    /// [`PolicyError::CompromisedAlgorithm`] for a Compromised one outside migration and
    /// [`PolicyError::NoEngine`] when no identity may run it.
    pub fn may_open_algs(&self, algs: &[AlgId], migration: bool) -> Result<()> {
        let usage = if migration {
            EngineUse::Migration
        } else {
            EngineUse::Open
        };
        for a in algs {
            match self.registry.alg_state(*a) {
                None => return Err(PolicyError::UnknownImpl(*a)),
                Some(AlgState::Compromised) if !migration => {
                    return Err(PolicyError::CompromisedAlgorithm(*a))
                }
                Some(_) => {}
            }
            if !self.registry.has_engine(*a, usage) {
                return Err(PolicyError::NoEngine(*a));
            }
        }
        Ok(())
    }

    /// Applies one advisory delta to the signed policy. Used by [`Policy::apply_advisory`] and by
    /// the model check.
    pub(crate) fn apply_delta(&mut self, d: &Delta) -> Result<()> {
        match d {
            Delta::Register { id, state } => self.registry.register(id.clone(), *state),
            Delta::SetState { id, to } => self.registry.advance(id, *to).map(|_| ()),
            Delta::SetAlgState { alg, to } => self.registry.advance_alg(*alg, *to).map(|_| ()),
            Delta::PlaceHold { id } => self.registry.place_hold(id).map(|_| ()),
            Delta::ReleaseHold { id } => self.registry.release_hold(id).map(|_| ()),
            Delta::PlaceAlgHold { alg } => self.registry.place_alg_hold(*alg).map(|_| ()),
            Delta::ReleaseAlgHold { alg } => self.registry.release_alg_hold(*alg).map(|_| ()),
            Delta::AcceptRisk { id } => self.registry.accept_risk(id).map(|_| ()),
            Delta::Retire { id } => self.registry.retire(id).map(|_| ()),
            Delta::EnableStandby { alg } => {
                if !self.is_standby(*alg) || self.registry.alg_state(*alg).is_none() {
                    return Err(PolicyError::UnknownImpl(*alg));
                }
                self.standby_enabled.insert(*alg);
                Ok(())
            }
            Delta::RaiseProfile { intent, to } => {
                if !valid_intent_name(intent) {
                    return Err(PolicyError::Malformed("intent name"));
                }
                if let Some(cur) = self.raises.get(intent) {
                    if to < cur {
                        return Err(PolicyError::ProfileLowered {
                            from: *cur,
                            to: *to,
                        });
                    }
                }
                self.raises.insert(intent.clone(), *to);
                self.refresh_intents();
                Ok(())
            }
        }
    }

    fn signed_base(&self) -> SignedBase {
        SignedBase {
            registry: self.registry.clone(),
            standby_enabled: self.standby_enabled.clone(),
            raises: self.raises.clone(),
        }
    }

    /// Records `adv` as applied (called with the policy that results from it).
    pub(crate) fn record_applied(&mut self, before: &SignedBase, adv: &crate::advisory::Advisory) {
        if self.genesis.is_none() {
            self.genesis = Some(Box::new(before.clone()));
        }
        self.ledger.push(Applied {
            seq: adv.seq,
            hash: adv.hash(),
            deltas: adv.deltas.clone(),
            withdrawn: false,
        });
        if self.ledger.len() > MAX_WITHDRAWABLE {
            let old = self.ledger.remove(0);
            if let Some(g) = self.genesis.take() {
                let mut base = self.clone();
                base.registry = g.registry.clone();
                base.standby_enabled = g.standby_enabled.clone();
                base.raises = g.raises.clone();
                if !old.withdrawn {
                    for d in &old.deltas {
                        let _ = base.apply_delta(d);
                    }
                }
                self.genesis = Some(Box::new(base.signed_base()));
            }
        }
    }

    pub(crate) fn base_of(&self) -> SignedBase {
        self.signed_base()
    }

    /// Withdraws the advisory with hash `hash` after a certified erratum, and rolls back the
    /// state changes that only that advisory caused: the signed policy is rebuilt from its
    /// base by replaying every other advisory in order. A delta of a later advisory that
    /// depended on the withdrawn one and no longer applies is skipped and counted. The
    /// chain head and sequence stay (the advisory remains in the chain); the local overlay
    /// (local Holds, local standby strands and raises) is kept. A Compromised state that
    /// another advisory also set is kept.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::Malformed`] when no applied advisory has this hash (it was never
    /// applied here, or is older than [`MAX_WITHDRAWABLE`]) or it is already withdrawn; the
    /// policy is unchanged.
    pub fn withdraw_advisory(&mut self, hash: &[u8; 64]) -> Result<Withdrawal> {
        let idx = self
            .ledger
            .iter()
            .position(|a| abri_core::ct_eq(&a.hash, hash))
            .ok_or(PolicyError::Malformed(
                "no applied advisory has this hash (never applied here, or older than the most recent 4096 and folded into the base)",
            ))?;
        if self.ledger[idx].withdrawn {
            return Err(PolicyError::Malformed("the advisory is already withdrawn"));
        }
        let genesis = self
            .genesis
            .clone()
            .ok_or(PolicyError::Malformed(
                "no applied advisory has this hash (never applied here, or older than the most recent 4096 and folded into the base)",
            ))?;
        let mut next = self.clone();
        next.registry = genesis.registry.clone();
        next.standby_enabled = genesis.standby_enabled.clone();
        next.raises = genesis.raises.clone();
        let mut skipped = 0usize;
        for (i, a) in self.ledger.iter().enumerate() {
            if i == idx || a.withdrawn {
                continue;
            }
            for d in &a.deltas {
                if next.apply_delta(d).is_err() {
                    skipped += 1;
                }
            }
        }
        next.registry.merge_local_holds(&self.registry);
        next.refresh_intents();
        let w = Withdrawal {
            seq: self.ledger[idx].seq,
            hash: *hash,
            deltas: self.ledger[idx].deltas.len(),
            state_changed: next.state_hash() != self.state_hash(),
            dependent_deltas_skipped: skipped,
        };
        next.ledger[idx].withdrawn = true;
        next.ledger[idx].deltas.clear();
        *self = next;
        Ok(w)
    }

    fn is_standby(&self, alg: AlgId) -> bool {
        self.profiles.values().any(|p| {
            p.strands
                .iter()
                .any(|s| s.alg == alg && s.role == StrandRole::Standby)
        })
    }

    /// Applies a safe action emitted by local automation (the detector, telemetry or canary
    /// verifiers). Every action changes only the local overlay and adds protection or changes
    /// nothing: it places a Hold, enables standby strands or raises a profile; it never moves a
    /// state, never produces Compromised, never clears a Hold, never removes a strand and never
    /// lowers a profile or floor. A profile raise that would refuse a seal that is accepted now
    /// is refused.
    ///
    /// Returns `true` when the policy changed.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::UnknownImpl`] when the action names an unregistered implementation
    /// or algorithm, [`PolicyError::UnknownIntent`] for an unknown intent and
    /// [`PolicyError::AutomationRefused`] for an unsafe profile raise; the policy is unchanged.
    pub fn apply_safe(&mut self, action: &SafeAction) -> Result<bool> {
        match action {
            SafeAction::PlaceHold { id } => self.registry.place_local_hold(id),
            SafeAction::HoldAlgorithm { alg } => self.registry.place_local_alg_hold(*alg),
            SafeAction::EnableStandby { family } => {
                let algs: Vec<AlgId> = self
                    .profiles
                    .values()
                    .flat_map(|p| p.strands.iter())
                    .filter(|s| s.role == StrandRole::Standby && s.alg.family() == *family)
                    .map(|s| s.alg)
                    .filter(|a| self.registry.alg_state(*a).is_some())
                    .collect();
                let mut changed = false;
                for a in algs {
                    if !self.standby_enabled(a) {
                        changed |= self.local_standby.insert(a);
                    }
                }
                Ok(changed)
            }
            SafeAction::RaiseProfile { intent, to } => self.automation_raise(intent, *to),
            SafeAction::Alarm { .. } => Ok(false),
        }
    }

    fn automation_raise(&mut self, intent: &str, to: Profile) -> Result<bool> {
        let cur = self
            .intents
            .get(intent)
            .ok_or_else(|| PolicyError::UnknownIntent(intent.to_string()))?
            .profile;
        if to <= cur {
            return Ok(false);
        }
        let mut next = self.clone();
        next.local_raises.insert(intent.to_string(), to);
        next.refresh_intents();
        // Automation never turns an accepted seal into a refusal, and never moves a seal that
        // meets its floor down to the reduced floor. The horizon only grows with the profile, so
        // the check at the policy's own issue time covers every rule that the raise can change.
        for secret_strand in [true, false] {
            let ctx = SealContext { secret_strand };
            if next.seal_rank(intent, &ctx) < self.seal_rank(intent, &ctx) {
                return Err(PolicyError::AutomationRefused(
                    "raising the profile would refuse or weaken a seal that is accepted now",
                ));
            }
        }
        *self = next;
        Ok(true)
    }

    /// Ranks the seal outcome of `intent` at the policy's issue time: 0 refused, 1 accepted at
    /// the reduced floor, 2 accepted at the floor.
    fn seal_rank(&self, intent: &str, ctx: &SealContext) -> u8 {
        match self.check_seal(intent, self.issued_at, ctx) {
            Err(_) => 0,
            Ok(plan) if plan.flags.contains(&Flag::ReducedFloor) => 1,
            Ok(_) => 2,
        }
    }

    /// Returns the canonical encoding of the signed global policy: registry (without local
    /// Holds), standby strands enabled by advisory, profiles and advisory profile raises. Local
    /// intents, the grace period and everything automation added are not included.
    pub fn state_bytes(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_u8(POLICY_ENCODING_VERSION);
        self.registry.encode(&mut e);
        e.put_u32(self.standby_enabled.len() as u32);
        for a in &self.standby_enabled {
            e.put_u16(a.code());
        }
        e.put_u32(self.profiles.len() as u32);
        for spec in self.profiles.values() {
            spec.encode(&mut e);
        }
        e.put_u32(self.raises.len() as u32);
        for (name, p) in &self.raises {
            e.put_str(name).put_u8(p.code());
        }
        e.finish()
    }

    /// Returns the canonical encoding of the local overlay: configured intents, automation
    /// Holds, automation standby strands, automation raises and local settings.
    pub fn local_bytes(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_u32(self.base_intents.len() as u32);
        for it in self.base_intents.values() {
            e.put_str(&it.name)
                .put_u8(it.profile.code())
                .put_u64(it.secrecy_secs)
                .put_bool(it.strict)
                .put_bool(it.first_contact)
                .put_bool(it.signed)
                .put_bool(it.single_use);
        }
        self.registry.encode_local(&mut e);
        e.put_u32(self.local_standby.len() as u32);
        for a in &self.local_standby {
            e.put_u16(a.code());
        }
        e.put_u32(self.local_raises.len() as u32);
        for (name, p) in &self.local_raises {
            e.put_str(name).put_u8(p.code());
        }
        e.put_u64(self.grace_secs)
            .put_bool(self.witness_required)
            .put_bool(self.hash_based_issuers);
        e.finish()
    }

    /// Returns the policy state hash, `digest2(ABRI-POLICY-v1, [state_bytes])`, over the signed
    /// global policy only.
    pub fn state_hash(&self) -> [u8; 64] {
        digest2(labels::POLICY, &[&self.state_bytes()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::strand_ids;

    const T0: u64 = crate::profile::EPOCH_2026 + 100 * 86_400;
    const SECRET: SealContext = SealContext {
        secret_strand: true,
    };
    const NO_SECRET: SealContext = SealContext {
        secret_strand: false,
    };

    fn policy() -> Policy {
        let mut p = Policy::standard(T0, 30 * 86_400);
        p.load_intents_toml(
            "[[intent]]\nname='pay'\nprofile='default'\nsecrecy_years=10\n\
             [[intent]]\nname='pay-lax'\nprofile='default'\nsecrecy_years=10\nstrict=false\n\
             [[intent]]\nname='arch'\nprofile='maximum'\nsecrecy_years=40\n\
             [[intent]]\nname='hello'\nprofile='compact'\nsecrecy_days=30\nfirst_contact=true\n\
             [[intent]]\nname='hello-lax'\nprofile='compact'\nsecrecy_days=30\nfirst_contact=true\nstrict=false\n\
             [[intent]]\nname='short'\nprofile='compact'\nsecrecy_years=2\n\
             [[intent]]\nname='long'\nprofile='compact'\nsecrecy_years=6\n\
             [[intent]]\nname='too-long'\nprofile='default'\nsecrecy_years=30\n",
        )
        .unwrap();
        p
    }

    fn set(p: &mut Policy, alg: AlgId, s: AlgState) {
        p.registry.advance_alg(alg, s).unwrap();
    }

    fn hpke(alg: AlgId) -> ImplId {
        ImplId::new(alg, strand_ids::HPKE.0, strand_ids::HPKE.1)
    }

    #[test]
    fn floors_for_each_profile_with_standard_states() {
        let p = policy();
        // Default: ML-KEM and Frodo (Lattice), P-384 (EC), secret (Symmetric); HQC is Candidate.
        let plan = p.check_seal("pay", T0, &SECRET).unwrap();
        assert_eq!(plan.strands.len(), 5);
        assert!(
            plan.strands.contains(&AlgId::Hqc3),
            "Candidate is woven but not counted"
        );
        assert_eq!(
            plan.counted_families,
            vec![Family::Lattice, Family::EllipticCurve, Family::Symmetric]
        );
        assert!(plan.secret_strand && !plan.flagged);
        // Maximum: same families, four groups.
        let plan = p.check_seal("arch", T0, &SECRET).unwrap();
        assert_eq!(plan.profile, Profile::Maximum);
        assert_eq!(plan.counted_groups.len(), 4);
        // Compact without secret strand at first contact.
        let plan = p.check_seal("hello", T0, &NO_SECRET).unwrap();
        assert_eq!(plan.strands, vec![AlgId::MlKem768, AlgId::P384Ecdh]);
        assert!(!plan.secret_strand);
        // Compact with secret strand weaves it, and counts three families.
        let plan = p.check_seal("short", T0, &SECRET).unwrap();
        assert_eq!(plan.counted_families.len(), 3);
    }

    #[test]
    fn floor_shrinks_with_states_and_refuses() {
        let mut p = policy();
        set(&mut p, AlgId::P384Ecdh, AlgState::Watch);
        // Default needs 3 families; EC no longer counts.
        assert!(matches!(
            p.check_seal("pay", T0, &SECRET),
            Err(PolicyError::FloorNotMet { families: 2, .. })
        ));
        // A continuity intent seals at its reduced floor, flagged.
        let plan = p.check_seal("pay-lax", T0, &SECRET).unwrap();
        assert_eq!(plan.flags, vec![Flag::ReducedFloor]);
        // Explicit risk acceptance lets a Watch strand count again.
        p.registry.accept_risk(&hpke(AlgId::P384Ecdh)).unwrap();
        assert!(p.check_seal("pay", T0, &SECRET).is_ok());
        // HQC becoming Active adds a code-based family and a group.
        let mut q = policy();
        set(&mut q, AlgId::P384Ecdh, AlgState::Deprecated);
        assert!(q.check_seal("pay", T0, &SECRET).is_err());
        set(&mut q, AlgId::Hqc3, AlgState::Active);
        let plan = q.check_seal("pay", T0, &SECRET).unwrap();
        assert!(plan.counted_families.contains(&Family::CodeBased));
        assert!(
            !plan.strands.contains(&AlgId::P384Ecdh),
            "Deprecated strand leaves the weave"
        );
    }

    #[test]
    fn mceliece_standby_counts_only_when_enabled_and_accepted() {
        let mut p = policy();
        set(&mut p, AlgId::MlKem768, AlgState::Watch);
        set(&mut p, AlgId::FrodoKem976, AlgState::Watch);
        // Lattice gone: families Ec, Symmetric = 2 < 3.
        assert!(p.check_seal("pay", T0, &SECRET).is_err());
        let mc = ImplId::new(
            AlgId::McEliece6960119,
            strand_ids::MCELIECE.0,
            strand_ids::MCELIECE.1,
        );
        p.apply_delta(&Delta::EnableStandby {
            alg: AlgId::McEliece6960119,
        })
        .unwrap();
        assert!(
            p.check_seal("pay", T0, &SECRET).is_err(),
            "Watch without acceptance does not count"
        );
        p.apply_delta(&Delta::AcceptRisk { id: mc }).unwrap();
        let plan = p.check_seal("pay", T0, &SECRET).unwrap();
        assert!(plan.counted_families.contains(&Family::CodeBased));
        assert!(p
            .apply_delta(&Delta::EnableStandby {
                alg: AlgId::MlKem768
            })
            .is_err());
    }

    #[test]
    fn secret_strand_rules_decision_13() {
        let mut p = policy();
        assert_eq!(
            p.check_seal("pay", T0, &NO_SECRET),
            Err(PolicyError::SecretStrandRequired)
        );
        assert_eq!(
            p.check_seal("arch", T0, &NO_SECRET),
            Err(PolicyError::SecretStrandRequired)
        );
        assert_eq!(
            p.check_seal("short", T0, &NO_SECRET),
            Err(PolicyError::FirstContactRestricted)
        );
        assert!(p.check_seal("hello", T0, &NO_SECRET).is_ok());
        // A secret strand that no longer counts blocks Default even when supplied.
        set(&mut p, AlgId::SecretStrand, AlgState::Watch);
        assert_eq!(
            p.check_seal("pay", T0, &SECRET),
            Err(PolicyError::SecretStrandRequired)
        );
        assert_eq!(
            p.check_seal("nope", T0, &SECRET),
            Err(PolicyError::UnknownIntent("nope".into()))
        );
    }

    #[test]
    fn horizon_is_an_error_not_a_flag() {
        let p = policy();
        let h = p.profile(Profile::Default).horizon;
        assert!(
            matches!(p.check_seal("too-long", T0, &SECRET), Err(PolicyError::HorizonExceeded { horizon, .. }) if horizon == h)
        );
        // Compact horizon is 5 years from 2026: a 6-year intent fails, a 2-year intent passes.
        assert!(matches!(
            p.check_seal("long", T0, &SECRET),
            Err(PolicyError::HorizonExceeded { .. })
        ));
        assert!(p.check_seal("short", T0, &SECRET).is_ok());
        // Late in the horizon the 2-year intent fails too.
        let late = p.profile(Profile::Compact).horizon - 86_400;
        let mut fresh = p.clone();
        fresh.issued_at = late;
        assert!(matches!(
            fresh.check_seal("short", late, &SECRET),
            Err(PolicyError::HorizonExceeded { .. })
        ));
        // Raising the profile by advisory delta fixes it.
        let mut q = p.clone();
        q.apply_delta(&Delta::RaiseProfile {
            intent: "too-long".into(),
            to: Profile::Maximum,
        })
        .unwrap();
        assert!(q.check_seal("too-long", T0, &SECRET).is_ok());
        assert!(matches!(
            q.apply_delta(&Delta::RaiseProfile {
                intent: "too-long".into(),
                to: Profile::Compact
            }),
            Err(PolicyError::ProfileLowered { .. })
        ));
    }

    #[test]
    fn stale_policy_grace_then_strict_halt_and_maximum_for_the_rest() {
        let p = policy();
        let valid_until = T0 + 30 * 86_400;
        assert_eq!(p.staleness(valid_until), Staleness::Fresh);
        assert_eq!(p.staleness(valid_until + 1), Staleness::Grace);
        assert_eq!(
            p.staleness(valid_until + DEFAULT_GRACE_SECS),
            Staleness::Grace
        );
        assert_eq!(
            p.staleness(valid_until + DEFAULT_GRACE_SECS + 1),
            Staleness::Stale
        );
        let late = valid_until + DEFAULT_GRACE_SECS + 1;
        let grace = p.check_seal("pay", valid_until + 5, &SECRET).unwrap();
        assert_eq!(grace.staleness, Staleness::Grace);
        assert!(!grace.flagged);
        assert_eq!(
            p.check_seal("pay", late, &SECRET),
            Err(PolicyError::StalePolicy)
        );
        // After G, non-strict intents move to Maximum and are flagged (Section 3.13).
        let lax = p.check_seal("pay-lax", late, &SECRET).unwrap();
        assert_eq!(
            (lax.staleness, lax.profile, lax.flags.clone()),
            (Staleness::Stale, Profile::Maximum, vec![Flag::Stale])
        );
        assert!(lax.strands.contains(&AlgId::MlKem1024));
        // Without Maximum keys, or at first contact, the intent keeps its profile, flagged.
        let own = p.check_seal_with("pay-lax", late, &SECRET, false).unwrap();
        assert_eq!((own.profile, own.flagged), (Profile::Default, true));
        let fc = p.check_seal("hello-lax", late, &NO_SECRET).unwrap();
        assert_eq!(
            (fc.profile, fc.flags),
            (Profile::Compact, vec![Flag::Stale])
        );
    }

    #[test]
    fn held_strands_stay_woven_and_count_only_to_reach_the_floor() {
        let mut p = policy();
        // A Hold never adds a Deprecated strand to the weave.
        p.registry.place_local_hold(&hpke(AlgId::P384Ecdh)).unwrap();
        set(&mut p, AlgId::P384Ecdh, AlgState::Deprecated);
        assert!(!p
            .woven_strands(Profile::Default, true)
            .contains(&AlgId::P384Ecdh));
        // A held Active strand stays woven; it stops counting unless the floor needs it.
        let mut q = policy();
        q.registry.place_local_hold(&hpke(AlgId::P384Ecdh)).unwrap();
        let plan = q.check_seal("pay", T0, &SECRET).unwrap();
        assert!(plan.strands.contains(&AlgId::P384Ecdh));
        assert_eq!(plan.flags, vec![Flag::HeldCounted]);
        assert_eq!(plan.counted_families.len(), 3);
        // With HQC Active, the floor is met without the held strand: it does not count.
        set(&mut q, AlgId::Hqc3, AlgState::Active);
        let plan = q.check_seal("pay", T0, &SECRET).unwrap();
        assert!(!plan.flagged);
        assert!(!plan.counted_families.contains(&Family::EllipticCurve));
        assert!(plan.strands.contains(&AlgId::P384Ecdh));
    }

    #[test]
    fn worst_case_mode_keeps_floors_and_strict_intents_halt() {
        let mut p = policy();
        assert_eq!(p.auth_mode(), AuthMode::Composite);
        let c = p.operational_auth(Profile::Default);
        assert_eq!(c.composite, vec![AlgId::MlDsa65, AlgId::EcdsaP384]);
        assert!(!c.pairwise_aead && !c.hash_based.is_empty());
        for alg in [
            AlgId::MlKem768,
            AlgId::MlDsa65,
            AlgId::EcdsaP384,
            AlgId::P384Ecdh,
            AlgId::FrodoKem976,
        ] {
            set(&mut p, alg, AlgState::Compromised);
        }
        assert_eq!(p.auth_mode(), AuthMode::WorstCase);
        let w = p.operational_auth(Profile::Default);
        assert!(w.composite.is_empty() && w.pairwise_aead);
        assert!(w.hash_based.contains(&AlgId::SlhDsaSha2_128s));
        // Strict intents halt below their floor in every mode.
        assert!(matches!(
            p.check_seal("pay", T0, &SECRET),
            Err(PolicyError::FloorNotMet {
                families: 1,
                need_families: 3,
                ..
            })
        ));
        // Continuity intents seal at the reduced floor through the secret strand, flagged.
        let plan = p.check_seal("pay-lax", T0, &SECRET).unwrap();
        assert_eq!(plan.auth, AuthMode::WorstCase);
        assert_eq!(plan.counted_families, vec![Family::Symmetric]);
        assert_eq!(plan.flags, vec![Flag::ReducedFloor]);
        // Without the secret strand nothing seals, not even first contact.
        assert_eq!(
            p.check_seal("hello", T0, &NO_SECRET),
            Err(PolicyError::SecretStrandRequired)
        );
    }

    #[test]
    fn sentinels_and_unused_algorithms_never_switch_the_mode() {
        let mut p = policy();
        for alg in [AlgId::X25519, AlgId::Ed25519] {
            set(&mut p, alg, AlgState::Compromised);
        }
        assert_eq!(p.auth_mode(), AuthMode::Composite);
        // A standby strand counts toward the mode only once enabled.
        set(&mut p, AlgId::McEliece6960119, AlgState::Compromised);
        assert_eq!(p.auth_mode(), AuthMode::Composite);
        assert!(!p.production_algs().contains(&AlgId::X25519));
        assert!(p.production_algs().contains(&AlgId::MlDsa87));
    }

    #[test]
    fn opening_rules_match_sealing() {
        let mut p = policy();
        let default = [
            AlgId::MlKem768,
            AlgId::FrodoKem976,
            AlgId::Hqc3,
            AlgId::P384Ecdh,
            AlgId::SecretStrand,
        ];
        let plan = p.may_open("pay", &default, false, false).unwrap();
        assert!(!plan.flagged);
        // A Maximum wrap that carries only the secret strand or a sentinel does not open.
        for algs in [
            &[AlgId::SecretStrand][..],
            &[AlgId::X25519, AlgId::SecretStrand][..],
        ] {
            assert!(matches!(
                p.may_open("arch", algs, false, false),
                Err(PolicyError::FloorNotMet { .. })
            ));
        }
        // Default needs the secret strand; a first-contact wrap opens only for first-contact
        // intents, and its secret strand never counts.
        assert_eq!(
            p.may_open("pay", &default[..4], false, false),
            Err(PolicyError::SecretStrandRequired)
        );
        assert_eq!(
            p.may_open("pay", &default, true, false),
            Err(PolicyError::SecretStrandRequired)
        );
        assert_eq!(
            p.may_open("short", &[AlgId::MlKem768, AlgId::P384Ecdh], true, false),
            Err(PolicyError::FirstContactRestricted)
        );
        assert!(p
            .may_open("hello", &[AlgId::MlKem768, AlgId::P384Ecdh], true, false)
            .is_ok());
        // Deprecated opens flagged; Compromised opens only inside migration.
        set(&mut p, AlgId::Hqc3, AlgState::Deprecated);
        assert_eq!(
            p.may_open("pay", &default, false, false).unwrap().flags,
            vec![Flag::Migrate]
        );
        set(&mut p, AlgId::MlKem768, AlgState::Compromised);
        assert_eq!(
            p.may_open("pay", &default, false, false),
            Err(PolicyError::CompromisedAlgorithm(AlgId::MlKem768))
        );
        assert!(p.may_open("pay", &default, false, true).unwrap().flagged);
        assert!(p
            .may_open_algs(&[AlgId::MlKem768, AlgId::Aes256Gcm], true)
            .is_ok());
        let empty = Policy::from_parts(Registry::new(), vec![], 0, 0);
        assert!(matches!(
            empty.may_open_algs(&[AlgId::MlKem768], false),
            Err(PolicyError::UnknownImpl(_))
        ));
        assert!(matches!(
            p.may_open("nope", &default, false, false),
            Err(PolicyError::UnknownIntent(_))
        ));
    }

    #[test]
    fn signed_state_hash_ignores_the_local_overlay() {
        let mut p = policy();
        let h0 = p.state_hash();
        assert_eq!(h0, Policy::standard(0, 1).state_hash());
        // Local intents, grace, automation Holds, standby and raises do not change the hash.
        p.set_grace(1);
        p.apply_safe(&SafeAction::PlaceHold {
            id: hpke(AlgId::P384Ecdh),
        })
        .unwrap();
        p.apply_safe(&SafeAction::EnableStandby {
            family: Family::CodeBased,
        })
        .unwrap();
        p.apply_safe(&SafeAction::RaiseProfile {
            intent: "pay".into(),
            to: Profile::Maximum,
        })
        .unwrap();
        assert_eq!(p.intent("pay").unwrap().profile, Profile::Maximum);
        assert_eq!(h0, p.state_hash());
        let local = p.local_bytes();
        assert_ne!(local, policy().local_bytes());
        // Signed changes do.
        set(&mut p, AlgId::Hqc3, AlgState::Active);
        assert_ne!(h0, p.state_hash());
        let h1 = p.state_hash();
        p.registry.place_hold(&hpke(AlgId::P384Ecdh)).unwrap();
        assert_ne!(h1, p.state_hash());
    }

    #[test]
    fn advisory_raises_overlay_local_intents_by_name() {
        let mut p = policy();
        // A raise for an intent this client does not configure is kept and applies later.
        p.apply_delta(&Delta::RaiseProfile {
            intent: "later".into(),
            to: Profile::Maximum,
        })
        .unwrap();
        p.load_intents_toml("[[intent]]\nname='later'\nprofile='compact'\nsecrecy_years=1\n")
            .unwrap();
        assert_eq!(p.intent("later").unwrap().profile, Profile::Maximum);
        // A raise below the configured profile changes nothing.
        p.apply_delta(&Delta::RaiseProfile {
            intent: "other".into(),
            to: Profile::Compact,
        })
        .unwrap();
        assert!(p
            .apply_delta(&Delta::RaiseProfile {
                intent: "Bad Name".into(),
                to: Profile::Maximum,
            })
            .is_err());
    }
}
