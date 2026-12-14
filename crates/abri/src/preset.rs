// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Presets, default intents and the default policy.
//!
//! An intent is a named data class with a profile and a secrecy lifetime. A [`Preset`] is a set
//! of intents for one kind of system. [`default_intents`] adds the three generic intents
//! `compact`, `default` and `maximum`. The secret strand is mandatory for the Default and
//! Maximum profiles, so every intent of those profiles needs a relationship
//! secret before it can be sealed.

use abri_policy::profile::YEAR_SECS;
use abri_policy::{Intent, Policy, Profile, Registry};

const DAY: u64 = 86_400;

/// Static definition of one intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntentSpec {
    /// Intent name.
    pub name: &'static str,
    /// Profile.
    pub profile: Profile,
    /// Secrecy lifetime in days.
    pub secrecy_days: u64,
    /// True when the class may be sealed at first contact (Compact, at most one year).
    pub first_contact: bool,
    /// True when a content signature is mandatory for the class.
    pub signed: bool,
    /// True when each record of the class opens at most once per receiver.
    pub single_use: bool,
    /// What the intent is for.
    pub purpose: &'static str,
}

impl IntentSpec {
    /// Converts the definition to a policy intent. Every intent is strict: it halts when the
    /// policy is stale beyond the grace period.
    pub fn to_intent(&self) -> Intent {
        Intent {
            name: self.name.to_string(),
            profile: self.profile,
            secrecy_secs: self.secrecy_days * DAY,
            strict: true,
            first_contact: self.first_contact,
            signed: self.signed,
            single_use: self.single_use,
        }
    }
}

const fn years(y: u64) -> u64 {
    // Julian years rounded down to whole days; the policy converts back with its own constant.
    y * 365 + y / 4
}

/// The generic intents: `compact` (30 days, allowed at first contact), `default` (10 years) and
/// `maximum` (30 years).
pub const GENERIC: &[IntentSpec] = &[
    IntentSpec {
        name: "compact",
        profile: Profile::Compact,
        secrecy_days: 30,
        first_contact: true,
        signed: false,
        single_use: false,
        purpose: "short-lived data; the only class that may be sealed at first contact",
    },
    IntentSpec {
        name: "default",
        profile: Profile::Default,
        secrecy_days: years(10),
        first_contact: false,
        signed: false,
        single_use: false,
        purpose: "long-lived data; secret strand mandatory",
    },
    IntentSpec {
        name: "maximum",
        profile: Profile::Maximum,
        secrecy_days: years(30),
        first_contact: false,
        signed: false,
        single_use: false,
        purpose: "data with the longest confidentiality need; secret strand mandatory",
    },
];

const PAYMENTS: &[IntentSpec] = &[
    IntentSpec {
        name: "payment-otp",
        profile: Profile::Compact,
        secrecy_days: 1,
        first_contact: false,
        signed: true,
        single_use: true,
        purpose: "one-time password from a payer app to a beneficiary bank; useful for minutes; the secret strand and the data key mask are mandatory (no first contact)",
    },
    IntentSpec {
        name: "payment-notice",
        profile: Profile::Compact,
        secrecy_days: 1,
        first_contact: true,
        signed: false,
        single_use: false,
        purpose: "payment status notice (no credential); may be unsigned and opened repeatedly",
    },
    IntentSpec {
        name: "payment-instruction",
        profile: Profile::Default,
        secrecy_days: years(7),
        first_contact: false,
        signed: false,
        single_use: false,
        purpose: "payment instruction retained for audit; secret strand mandatory",
    },
];

const API_TRAFFIC: &[IntentSpec] = &[
    IntentSpec {
        name: "api-window",
        profile: Profile::Compact,
        secrecy_days: 90,
        first_contact: true,
        signed: false,
        single_use: false,
        purpose: "stream window for ordinary API traffic",
    },
    IntentSpec {
        name: "api-window-long",
        profile: Profile::Default,
        secrecy_days: years(5),
        first_contact: false,
        signed: false,
        single_use: false,
        purpose: "stream window for API traffic that must stay secret for years",
    },
];

const SECURE_STORAGE: &[IntentSpec] = &[
    IntentSpec {
        name: "pii-record",
        profile: Profile::Maximum,
        secrecy_days: years(30),
        first_contact: false,
        signed: false,
        single_use: false,
        purpose: "personal data at rest, one envelope per field",
    },
    IntentSpec {
        name: "storage-record",
        profile: Profile::Default,
        secrecy_days: years(10),
        first_contact: false,
        signed: false,
        single_use: false,
        purpose: "other confidential records at rest",
    },
];

const PASSWORDS: &[IntentSpec] = &[IntentSpec {
    name: "password-pepper",
    profile: Profile::Maximum,
    secrecy_days: years(30),
    first_contact: false,
    signed: false,
    single_use: false,
    purpose: "pepper of the password hashes; Argon2id, never encryption of passwords",
}];

const BACKUPS: &[IntentSpec] = &[
    IntentSpec {
        name: "backup-archive",
        profile: Profile::Maximum,
        secrecy_days: years(30),
        first_contact: false,
        signed: false,
        single_use: false,
        purpose: "long-term backup archive with an evidence record",
    },
    IntentSpec {
        name: "backup-incremental",
        profile: Profile::Default,
        secrecy_days: years(10),
        first_contact: false,
        signed: false,
        single_use: false,
        purpose: "short retention incremental backup",
    },
];

/// A set of intents for one kind of system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Preset {
    /// Payment messages between a payer app, a payment switch and a beneficiary bank.
    Payments,
    /// API request and response bodies in stream mode.
    ApiTraffic,
    /// Personal data at rest, field by field.
    SecureStorage,
    /// Password hashing with a protected pepper.
    Passwords,
    /// Backup archives with evidence records.
    Backups,
}

impl Preset {
    /// Every preset.
    pub const ALL: [Preset; 5] = [
        Preset::Payments,
        Preset::ApiTraffic,
        Preset::SecureStorage,
        Preset::Passwords,
        Preset::Backups,
    ];

    /// Returns the lower-case name.
    pub const fn name(self) -> &'static str {
        match self {
            Preset::Payments => "payments",
            Preset::ApiTraffic => "api-traffic",
            Preset::SecureStorage => "secure-storage",
            Preset::Passwords => "passwords",
            Preset::Backups => "backups",
        }
    }

    /// Returns the intents of the preset (without the generic intents).
    pub const fn intents(self) -> &'static [IntentSpec] {
        match self {
            Preset::Payments => PAYMENTS,
            Preset::ApiTraffic => API_TRAFFIC,
            Preset::SecureStorage => SECURE_STORAGE,
            Preset::Passwords => PASSWORDS,
            Preset::Backups => BACKUPS,
        }
    }
}

/// Returns the generic intents as policy intents.
pub fn default_intents() -> Vec<Intent> {
    GENERIC.iter().map(IntentSpec::to_intent).collect()
}

/// Returns the intents of every preset together with the generic intents.
pub fn all_intents() -> Vec<Intent> {
    let mut v = default_intents();
    for p in Preset::ALL {
        v.extend(p.intents().iter().map(IntentSpec::to_intent));
    }
    v
}

/// Returns the default policy: the standard registry, the standard profiles, the intents of every
/// preset and the generic intents. `issued_at` is Unix seconds and `valid_secs` is the freshness
/// period; a deployment refreshes the policy with signed advisories before it ends.
pub fn default_policy(issued_at: u64, valid_secs: u64) -> Policy {
    Policy::from_parts(Registry::standard(), all_intents(), issued_at, valid_secs)
}

/// Returns the default policy restricted to one preset plus the generic intents.
pub fn preset_policy(preset: Preset, issued_at: u64, valid_secs: u64) -> Policy {
    let mut intents = default_intents();
    intents.extend(preset.intents().iter().map(IntentSpec::to_intent));
    Policy::from_parts(Registry::standard(), intents, issued_at, valid_secs)
}

/// Freshness of a policy that follows signed advisories: 90 days. A deployment with an advisory
/// chain refreshes the policy with a newer advisory before this period (and the grace period)
/// ends.
pub const DEFAULT_POLICY_VALIDITY_SECS: u64 = 90 * DAY;

/// Validity of the locally managed policy of [`crate::Engine::new`]: ten years. The engine also
/// renews it by itself while no advisory has been applied (see [`crate::Engine::new`]).
pub const LOCAL_POLICY_VALIDITY_SECS: u64 = 3652 * DAY;

/// One Julian year in seconds, as the policy counts it.
pub const YEAR: u64 = YEAR_SECS;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_intent_is_valid_and_within_its_horizon() {
        let p = default_policy(1_800_000_000, DEFAULT_POLICY_VALIDITY_SECS);
        for i in all_intents() {
            let spec = p.profile(i.profile);
            assert!(
                1_800_000_000 + i.secrecy_secs <= spec.horizon,
                "{} passes the horizon",
                i.name
            );
            assert!(!i.first_contact || (i.profile == Profile::Compact && i.secrecy_secs <= YEAR));
            assert!(p.intent(&i.name).is_some());
        }
    }

    #[test]
    fn intent_names_are_unique_and_well_formed() {
        let mut names: Vec<_> = all_intents().into_iter().map(|i| i.name).collect();
        let n = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), n);
        for name in names {
            assert!(name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'));
        }
    }
}
