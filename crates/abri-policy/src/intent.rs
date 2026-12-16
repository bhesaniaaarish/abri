// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Intents: named data classes with a profile and a secrecy lifetime, loaded from TOML.
//!
//! ```toml
//! [[intent]]
//! name = "payments-record"
//! profile = "default"
//! secrecy_years = 10
//! strict = true          # optional, default true
//! first_contact = false  # optional, default false
//! signed = false         # optional, default false: a content signature is mandatory
//! single_use = false     # optional, default false: a record identifier opens once
//! ```

use std::collections::BTreeSet;

use serde::Deserialize;

use crate::error::{PolicyError, Result};
use crate::profile::{Profile, YEAR_SECS};

/// Longest secrecy lifetime that first contact may seal.
pub const FIRST_CONTACT_MAX_SECRECY_SECS: u64 = YEAR_SECS;

/// Longest accepted intent name in bytes.
pub const MAX_INTENT_NAME: usize = 64;

/// A named data class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intent {
    /// Unique name: lower-case ASCII letters, digits, `-`, `_` and `.`.
    pub name: String,
    /// Profile the data class seals under.
    pub profile: Profile,
    /// Seconds for which the data must stay secret.
    pub secrecy_secs: u64,
    /// When true (a strict intent), sealing halts below the floor in every mode and once the
    /// policy is stale beyond the grace period. When false (a continuity intent), sealing may
    /// continue at the reduced floor and, after the grace period, on Maximum, always flagged.
    pub strict: bool,
    /// When true, the class may be sealed at first contact, before a secret strand exists.
    pub first_contact: bool,
    /// When true, a content signature is mandatory: a seal without a signer is refused and an
    /// open that does not require a signer is refused.
    pub signed: bool,
    /// When true, every record of the class opens at most once per receiver: the open refuses a
    /// record identifier already seen (record replay store), within the secrecy lifetime.
    /// The store entry of an open at time `now` is kept until
    /// `max(sealed_at, now) + secrecy_secs + max_future_skew`. A strict intent refuses the record
    /// past its horizon, so single use is absolute for it. A non-strict intent still opens an old
    /// record (with a `PastHorizon` warning), so once the entry expires the record can be opened
    /// again: combine `single_use` with `strict: false` only where a time-bounded guarantee is
    /// acceptable.
    pub single_use: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    #[serde(default)]
    intent: Vec<RawIntent>,
}

fn yes() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIntent {
    name: String,
    profile: Profile,
    secrecy_years: Option<u64>,
    secrecy_days: Option<u64>,
    #[serde(default = "yes")]
    strict: bool,
    #[serde(default)]
    first_contact: bool,
    #[serde(default)]
    signed: bool,
    #[serde(default)]
    single_use: bool,
}

/// Returns true when `name` is a valid intent name: 1 to [`MAX_INTENT_NAME`] bytes of lower-case
/// ASCII letters, digits, `-`, `_` and `.`.
pub fn valid_intent_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_INTENT_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b))
}

fn bad(msg: impl Into<String>) -> PolicyError {
    PolicyError::InvalidIntent(msg.into())
}

/// Parses and validates intents from TOML text.
///
/// # Errors
///
/// Returns [`PolicyError::Toml`] for syntax or unknown fields and [`PolicyError::InvalidIntent`]
/// for a bad name, a duplicate name, a missing or doubled lifetime, a zero or excessive lifetime,
/// or a first-contact intent that is not Compact with a lifetime of at most one year.
pub fn parse_intents(text: &str) -> Result<Vec<Intent>> {
    let raw: RawFile =
        toml::from_str(text).map_err(|e| PolicyError::Toml(e.message().to_string()))?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for r in raw.intent {
        if !valid_intent_name(&r.name) {
            return Err(bad(
                "intent name must be 1 to 64 characters of a-z, 0-9, '-', '_' or '.'",
            ));
        }
        if !seen.insert(r.name.clone()) {
            return Err(bad(format!("intent {:?} is defined twice", r.name)));
        }
        let secrecy_secs = match (r.secrecy_years, r.secrecy_days) {
            (Some(y), None) if (1..=1000).contains(&y) => y * YEAR_SECS,
            (None, Some(d)) if (1..=365_000).contains(&d) => d * 86_400,
            (None, None) => {
                return Err(bad(format!("intent {:?} has no secrecy lifetime", r.name)))
            }
            (Some(_), Some(_)) => {
                return Err(bad(format!("intent {:?} sets years and days", r.name)))
            }
            _ => {
                return Err(bad(format!(
                    "intent {:?} has a lifetime out of range",
                    r.name
                )))
            }
        };
        if r.first_contact
            && (r.profile != Profile::Compact || secrecy_secs > FIRST_CONTACT_MAX_SECRECY_SECS)
        {
            return Err(bad(format!(
                "intent {:?}: first contact allows only Compact with a lifetime of at most one year",
                r.name
            )));
        }
        out.push(Intent {
            name: r.name,
            profile: r.profile,
            secrecy_secs,
            strict: r.strict,
            first_contact: r.first_contact,
            signed: r.signed,
            single_use: r.single_use,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_years_days_and_defaults() {
        let v = parse_intents(
            "[[intent]]\nname='a'\nprofile='default'\nsecrecy_years=10\n\
             [[intent]]\nname='b.c_d-1'\nprofile='compact'\nsecrecy_days=30\nstrict=false\nfirst_contact=true\n",
        )
        .unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].secrecy_secs, 10 * YEAR_SECS);
        assert!(v[0].strict && !v[0].first_contact);
        assert_eq!(v[1].secrecy_secs, 30 * 86_400);
        assert!(!v[1].strict && v[1].first_contact);
        assert!(parse_intents("").unwrap().is_empty());
    }

    #[test]
    fn rejects_invalid_files() {
        let cases = [
            "[[intent]]\nname='A'\nprofile='default'\nsecrecy_years=1",
            "[[intent]]\nname=''\nprofile='default'\nsecrecy_years=1",
            "[[intent]]\nname='a'\nprofile='default'",
            "[[intent]]\nname='a'\nprofile='default'\nsecrecy_years=1\nsecrecy_days=1",
            "[[intent]]\nname='a'\nprofile='default'\nsecrecy_years=0",
            "[[intent]]\nname='a'\nprofile='default'\nsecrecy_years=1001",
            "[[intent]]\nname='a'\nprofile='default'\nsecrecy_years=1\n[[intent]]\nname='a'\nprofile='default'\nsecrecy_years=1",
            "[[intent]]\nname='a'\nprofile='default'\nsecrecy_years=1\nfirst_contact=true",
            "[[intent]]\nname='a'\nprofile='compact'\nsecrecy_years=2\nfirst_contact=true",
            "[[intent]]\nname='a'\nprofile='bogus'\nsecrecy_years=2",
            "[[intent]]\nname='a'\nprofile='compact'\nsecrecy_years=2\nextra=1",
            "[[intent]",
        ];
        for c in cases {
            assert!(parse_intents(c).is_err(), "accepted: {c}");
        }
        assert!(matches!(
            parse_intents("[[intent]"),
            Err(PolicyError::Toml(_))
        ));
    }
}
