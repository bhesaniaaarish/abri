// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Detector: telemetry counters that can emit only safe actions, under rate limits.
//!
//! Automation may place a reversible Hold, enable standby strands and raise a profile; it may
//! only raise an alarm otherwise. [`SafeAction`] has no variant that moves a state (to Watch,
//! Deprecated or Compromised), clears a Hold or removes a strand, so automation cannot express
//! those changes at all: they come only from signed advisories.
//!
//! A canary claim moves the detector only when it was verified at the full deployed width by two
//! independent engines ([`ClaimEvidence::accepted`]); an unverified presentation, a single-engine
//! verdict or a reduced-width calibration claim raises an alarm and nothing else.

use std::collections::{BTreeMap, VecDeque};

use abri_core::{AlgId, Family, ImplId};

use crate::profile::Profile;

/// Kind of telemetry signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Signal {
    /// The two engines of a twin strand disagreed.
    TwinDisagreement,
    /// A canary claim was presented. Through [`Detector::observe`] this only raises an alarm;
    /// verified claims go through [`Detector::observe_claim`].
    CanaryTriggered,
    /// A forged or impossible signature or decapsulation outcome was observed.
    ForgeryAttempt,
    /// A statistical anomaly in decapsulation failures.
    DecapsAnomaly,
}

/// An action that automation may take. Each adds protection or only raises an alarm, and each
/// changes only the local overlay of the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SafeAction {
    /// Place a Hold on an implementation identity: the strand stays woven and stops counting
    /// unless the floor needs it.
    PlaceHold {
        /// Implementation.
        id: ImplId,
    },
    /// Place a Hold on an algorithm, for a claim of algorithm scope.
    HoldAlgorithm {
        /// Algorithm.
        alg: AlgId,
    },
    /// Enable every standby strand of a family.
    EnableStandby {
        /// Family whose standby strands are enabled.
        family: Family,
    },
    /// Raise the profile of an intent. The policy refuses a raise that would turn an accepted
    /// seal into a refusal.
    RaiseProfile {
        /// Intent name.
        intent: String,
        /// Higher profile.
        to: Profile,
    },
    /// Alert the operator; changes nothing.
    Alarm {
        /// Algorithm concerned.
        alg: AlgId,
        /// Triggering signal.
        signal: Signal,
    },
}

/// What a canary claim verifier established, as input to [`Detector::observe_claim`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimEvidence {
    /// Algorithm the claim speaks about.
    pub alg: AlgId,
    /// Implementation identity for a claim of implementation scope (a destroyed-randomness
    /// canary of one implementation); `None` for a claim of algorithm scope.
    pub implementation: Option<ImplId>,
    /// True when the claim answered a canary at the full deployed width of the algorithm, not a
    /// reduced calibration rung.
    pub full_width: bool,
    /// Number of engines of independent lineage that confirmed the claim, with no dissent.
    pub independent_engines: usize,
}

impl ClaimEvidence {
    /// Returns true when the detector may act on the claim: full deployed width and at least two
    /// independent engines.
    pub fn accepted(&self) -> bool {
        self.full_width && self.independent_engines >= 2
    }
}

/// Detector thresholds and rate limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectorConfig {
    /// Counting window in seconds.
    pub window_secs: u64,
    /// Occurrences inside the window that trigger actions, per signal.
    pub thresholds: BTreeMap<Signal, u32>,
    /// Longest budget of triggers (all signals together) per window.
    pub max_triggers_per_window: usize,
    /// Seconds during which a triggered (subject, signal) pair stays quiet.
    pub cooldown_secs: u64,
}

impl Default for DetectorConfig {
    fn default() -> Self {
        Self {
            window_secs: 3600,
            thresholds: BTreeMap::from([
                (Signal::TwinDisagreement, 1),
                (Signal::CanaryTriggered, 1),
                (Signal::ForgeryAttempt, 3),
                (Signal::DecapsAnomaly, 20),
            ]),
            max_triggers_per_window: 8,
            cooldown_secs: 600,
        }
    }
}

const MAX_TRACKED_KEYS: usize = 4096;

/// Subject of a counter: one implementation identity or one algorithm.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Subject {
    Impl(ImplId),
    Alg(AlgId),
}

/// Telemetry-driven detector.
#[derive(Debug, Clone)]
pub struct Detector {
    cfg: DetectorConfig,
    counters: BTreeMap<(Subject, Signal), VecDeque<u64>>,
    quiet_until: BTreeMap<(Subject, Signal), u64>,
    triggers: VecDeque<u64>,
    suppressed: u64,
}

impl Detector {
    /// Creates a detector.
    pub fn new(cfg: DetectorConfig) -> Self {
        Self {
            cfg,
            counters: BTreeMap::new(),
            quiet_until: BTreeMap::new(),
            triggers: VecDeque::new(),
            suppressed: 0,
        }
    }

    /// Returns how many triggers were suppressed by a rate limit.
    pub fn suppressed(&self) -> u64 {
        self.suppressed
    }

    /// Counts one occurrence and returns true when the threshold is reached inside the window,
    /// the pair is not cooling down and the trigger budget allows it.
    fn trigger(&mut self, now: u64, subject: Subject, signal: Signal) -> bool {
        let key = (subject, signal);
        if self.quiet_until.get(&key).is_some_and(|t| now < *t) {
            return false;
        }
        if !self.counters.contains_key(&key) && self.counters.len() >= MAX_TRACKED_KEYS {
            self.suppressed += 1;
            return false;
        }
        let threshold = self
            .cfg
            .thresholds
            .get(&signal)
            .copied()
            .unwrap_or(u32::MAX)
            .max(1) as usize;
        let window = self.cfg.window_secs;
        let q = self.counters.entry(key.clone()).or_default();
        q.push_back(now);
        while q.front().is_some_and(|t| now.saturating_sub(*t) > window) {
            q.pop_front();
        }
        while q.len() > threshold {
            q.pop_front();
        }
        if q.len() < threshold {
            return false;
        }
        q.clear();
        while self
            .triggers
            .front()
            .is_some_and(|t| now.saturating_sub(*t) > window)
        {
            self.triggers.pop_front();
        }
        if self.triggers.len() >= self.cfg.max_triggers_per_window {
            self.suppressed += 1;
            return false;
        }
        self.triggers.push_back(now);
        self.quiet_until
            .insert(key, now.saturating_add(self.cfg.cooldown_secs));
        true
    }

    /// Records a telemetry signal about the implementation `id` at time `now` and returns the
    /// safe actions it triggers, if any: a twin disagreement or repeated forgery attempts hold the
    /// identity; a decapsulation anomaly and a canary presentation (unverified) only raise an
    /// alarm.
    pub fn observe(&mut self, now: u64, signal: Signal, id: &ImplId) -> Vec<SafeAction> {
        if !self.trigger(now, Subject::Impl(id.clone()), signal) {
            return Vec::new();
        }
        let alarm = SafeAction::Alarm {
            alg: id.alg,
            signal,
        };
        match signal {
            Signal::TwinDisagreement | Signal::ForgeryAttempt => {
                vec![SafeAction::PlaceHold { id: id.clone() }, alarm]
            }
            Signal::CanaryTriggered | Signal::DecapsAnomaly => vec![alarm],
        }
    }

    /// Records a verified canary claim at time `now`. When the evidence is accepted (full
    /// deployed width, two independent engines), the claim holds its subject (the implementation
    /// identity, or the algorithm for a claim of algorithm scope) and enables the standby strands
    /// of its family; otherwise it only raises an alarm.
    pub fn observe_claim(&mut self, now: u64, evidence: &ClaimEvidence) -> Vec<SafeAction> {
        let subject = match &evidence.implementation {
            Some(id) => Subject::Impl(id.clone()),
            None => Subject::Alg(evidence.alg),
        };
        if !self.trigger(now, subject, Signal::CanaryTriggered) {
            return Vec::new();
        }
        let alarm = SafeAction::Alarm {
            alg: evidence.alg,
            signal: Signal::CanaryTriggered,
        };
        if !evidence.accepted() {
            return vec![alarm];
        }
        let hold = match &evidence.implementation {
            Some(id) => SafeAction::PlaceHold { id: id.clone() },
            None => SafeAction::HoldAlgorithm { alg: evidence.alg },
        };
        vec![
            hold,
            SafeAction::EnableStandby {
                family: evidence.alg.family(),
            },
            alarm,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{Policy, SealContext};
    use crate::registry::strand_ids;
    use abri_core::AlgState;

    fn ml() -> ImplId {
        ImplId::new(
            AlgId::MlKem768,
            strand_ids::ML_KEM_LIBCRUX.0,
            strand_ids::ML_KEM_LIBCRUX.1,
        )
    }

    fn ec() -> ImplId {
        ImplId::new(AlgId::P384Ecdh, strand_ids::HPKE.0, strand_ids::HPKE.1)
    }

    #[test]
    fn threshold_window_and_cooldown() {
        let mut d = Detector::new(DetectorConfig::default());
        let id = ec();
        assert!(d.observe(0, Signal::ForgeryAttempt, &id).is_empty());
        assert!(d.observe(10, Signal::ForgeryAttempt, &id).is_empty());
        let acts = d.observe(20, Signal::ForgeryAttempt, &id);
        assert_eq!(acts[0], SafeAction::PlaceHold { id: id.clone() });
        // Quiet during the cooldown.
        assert!(d.observe(30, Signal::ForgeryAttempt, &id).is_empty());
        // Events outside the window do not add up.
        let mut d = Detector::new(DetectorConfig::default());
        d.observe(0, Signal::ForgeryAttempt, &id);
        d.observe(2000, Signal::ForgeryAttempt, &id);
        assert!(d.observe(4000, Signal::ForgeryAttempt, &id).is_empty());
    }

    #[test]
    fn rate_limit_caps_triggers() {
        let cfg = DetectorConfig {
            max_triggers_per_window: 2,
            cooldown_secs: 0,
            ..DetectorConfig::default()
        };
        let mut d = Detector::new(cfg);
        let id = ml();
        assert!(!d.observe(1, Signal::TwinDisagreement, &id).is_empty());
        assert!(!d.observe(2, Signal::TwinDisagreement, &id).is_empty());
        assert!(d.observe(3, Signal::TwinDisagreement, &id).is_empty());
        assert_eq!(d.suppressed(), 1);
        // After the window the budget renews.
        assert!(!d.observe(5000, Signal::TwinDisagreement, &id).is_empty());
    }

    #[test]
    fn canary_presentations_and_weak_claims_only_alarm() {
        let mut d = Detector::new(DetectorConfig {
            cooldown_secs: 0,
            ..DetectorConfig::default()
        });
        assert_eq!(
            d.observe(0, Signal::CanaryTriggered, &ec()),
            vec![SafeAction::Alarm {
                alg: AlgId::P384Ecdh,
                signal: Signal::CanaryTriggered
            }]
        );
        for (full_width, engines) in [(false, 2), (true, 1), (false, 1)] {
            let ev = ClaimEvidence {
                alg: AlgId::P384Ecdh,
                implementation: None,
                full_width,
                independent_engines: engines,
            };
            assert!(!ev.accepted());
            let acts = d.observe_claim(1, &ev);
            assert_eq!(acts.len(), 1);
            assert!(matches!(acts[0], SafeAction::Alarm { .. }));
        }
        let strong = ClaimEvidence {
            alg: AlgId::P384Ecdh,
            implementation: None,
            full_width: true,
            independent_engines: 2,
        };
        assert_eq!(
            d.observe_claim(2, &strong)[..2],
            [
                SafeAction::HoldAlgorithm {
                    alg: AlgId::P384Ecdh
                },
                SafeAction::EnableStandby {
                    family: Family::EllipticCurve
                }
            ]
        );
        let kem = ClaimEvidence {
            implementation: Some(ml()),
            alg: AlgId::MlKem768,
            ..strong
        };
        assert_eq!(
            d.observe_claim(3, &kem)[0],
            SafeAction::PlaceHold { id: ml() }
        );
    }

    #[test]
    fn actions_never_move_states_remove_strands_or_refuse_seals() {
        let mut p = Policy::standard(0, u64::MAX / 4);
        p.load_intents_toml(
            "[[intent]]\nname='pay'\nprofile='default'\nsecrecy_years=10\n\
             [[intent]]\nname='hello'\nprofile='compact'\nsecrecy_days=30\nfirst_contact=true\n",
        )
        .unwrap();
        let profiles = [Profile::Compact, Profile::Default, Profile::Maximum];
        let before_woven: Vec<_> = profiles.map(|pr| p.woven_strands(pr, true)).to_vec();
        let states: Vec<_> = p.registry().algs().map(|(a, e)| (*a, e.state)).collect();
        let mut d = Detector::new(DetectorConfig {
            cooldown_secs: 0,
            max_triggers_per_window: 1000,
            ..DetectorConfig::default()
        });
        let ids: Vec<ImplId> = p.registry().iter().map(|(i, _)| i.clone()).collect();
        let t = crate::profile::EPOCH_2026;
        for (n, id) in ids.iter().enumerate() {
            for sig in [
                Signal::TwinDisagreement,
                Signal::CanaryTriggered,
                Signal::ForgeryAttempt,
                Signal::DecapsAnomaly,
            ] {
                for k in 0..20 {
                    for a in d.observe(n as u64 * 100 + k, sig, id) {
                        p.apply_safe(&a).unwrap();
                    }
                }
            }
            let ev = ClaimEvidence {
                alg: id.alg,
                implementation: None,
                full_width: true,
                independent_engines: 2,
            };
            for a in d.observe_claim(n as u64 * 100 + 50, &ev) {
                p.apply_safe(&a).unwrap();
            }
        }
        let after: Vec<_> = p.registry().algs().map(|(a, e)| (*a, e.state)).collect();
        assert_eq!(states, after, "automation never moves a state");
        assert!(p.registry().alg_held(AlgId::P384Ecdh));
        for (pr, before) in profiles.iter().zip(before_woven) {
            let now = p.woven_strands(*pr, true);
            assert!(
                before.iter().all(|a| now.contains(a)),
                "automation removed a strand of {pr}"
            );
        }
        // Everything is held, yet nothing that sealed before is refused: held strands count
        // again, flagged.
        let plan = p
            .check_seal(
                "pay",
                t,
                &SealContext {
                    secret_strand: true,
                },
            )
            .unwrap();
        assert!(plan.flagged);
        assert!(p
            .check_seal(
                "hello",
                t,
                &SealContext {
                    secret_strand: false,
                },
            )
            .is_ok());
    }

    #[test]
    fn apply_safe_semantics() {
        let mut p = Policy::standard(0, 1000);
        p.load_intents_toml(
            "[[intent]]\nname='pay'\nprofile='default'\nsecrecy_years=10\n\
             [[intent]]\nname='hello'\nprofile='compact'\nsecrecy_days=30\nfirst_contact=true\n",
        )
        .unwrap();
        assert_eq!(p.apply_safe(&SafeAction::PlaceHold { id: ml() }), Ok(true));
        assert_eq!(p.apply_safe(&SafeAction::PlaceHold { id: ml() }), Ok(false));
        assert_eq!(
            p.registry().alg_state(AlgId::MlKem768),
            Some(AlgState::Active)
        );
        assert_eq!(
            p.apply_safe(&SafeAction::HoldAlgorithm {
                alg: AlgId::FrodoKem976
            }),
            Ok(true)
        );
        assert_eq!(
            p.apply_safe(&SafeAction::EnableStandby {
                family: Family::CodeBased
            }),
            Ok(true)
        );
        assert!(p.standby_enabled(AlgId::McEliece6960119));
        assert_eq!(
            p.apply_safe(&SafeAction::EnableStandby {
                family: Family::CodeBased
            }),
            Ok(false)
        );
        assert_eq!(
            p.apply_safe(&SafeAction::Alarm {
                alg: AlgId::Hqc3,
                signal: Signal::DecapsAnomaly
            }),
            Ok(false)
        );
        assert!(p
            .apply_safe(&SafeAction::PlaceHold {
                id: ImplId::new(AlgId::Hqc3, "zzz", 9)
            })
            .is_err());
        // Profiles are raised, never lowered; a raise that would refuse first contact is refused.
        assert_eq!(
            p.apply_safe(&SafeAction::RaiseProfile {
                intent: "pay".into(),
                to: Profile::Maximum
            }),
            Ok(true)
        );
        assert_eq!(
            p.apply_safe(&SafeAction::RaiseProfile {
                intent: "pay".into(),
                to: Profile::Compact
            }),
            Ok(false)
        );
        assert_eq!(p.intent("pay").unwrap().profile, Profile::Maximum);
        assert!(matches!(
            p.apply_safe(&SafeAction::RaiseProfile {
                intent: "hello".into(),
                to: Profile::Default
            }),
            Err(crate::error::PolicyError::AutomationRefused(_))
        ));
        assert_eq!(p.intent("hello").unwrap().profile, Profile::Compact);
    }
}
