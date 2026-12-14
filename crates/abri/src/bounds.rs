// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The register of operator-adjustable bounds and their compiled ranges.
//!
//! Every bound that an operator can weaken has a default and a compiled range. A value outside
//! the range is a hard refusal when an anchor is pinned ([`crate::anchor::AnchorPin`] is checked
//! by every `TrustAnchor` constructor), and a value inside the range but weaker than the default
//! gets one line in the startup report ([`startup_report`]). The table below is mirrored by
//! `bounds.toml` at the root of the repository; `scripts/check_bounds.py` fails when the two
//! differ or when a fixed constant listed there no longer has the registered value.

use crate::anchor::AnchorPin;
use crate::error::{Error, Result};

/// One adjustable bound: its default and the compiled range an operator cannot leave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bound {
    /// Name of the bound, as in `bounds.toml`.
    pub name: &'static str,
    /// The default value.
    pub default: u64,
    /// Smallest accepted value.
    pub min: u64,
    /// Largest accepted value.
    pub max: u64,
    /// Whether a larger value is the weaker setting (otherwise a smaller one is).
    pub larger_is_weaker: bool,
}

// check_bounds.py parses the lines of this table: keep one bound per line.
/// The register of adjustable anchor bounds.
#[rustfmt::skip]
pub const ADJUSTABLE: [Bound; 5] = [
    Bound { name: "max_validity_secs", default: 86_400, min: 60, max: 604_800, larger_is_weaker: true },
    Bound { name: "min_reserve_delay_secs", default: 3_600, min: 60, max: 31_536_000, larger_is_weaker: false },
    Bound { name: "max_time_drift_secs", default: 900, min: 1, max: 3_600, larger_is_weaker: true },
    Bound { name: "max_claim_head_age_secs", default: 14_400, min: 60, max: 86_400, larger_is_weaker: true },
    Bound { name: "max_history", default: 65_536, min: 1, max: 16_777_216, larger_is_weaker: false },
];

/// Returns the register entry called `name`.
pub fn bound(name: &str) -> Option<&'static Bound> {
    ADJUSTABLE.iter().find(|b| b.name == name)
}

/// Checks `value` against the compiled range of `name`.
///
/// # Errors
///
/// Returns [`Error::Anchor`] when `value` is outside the range.
pub fn check(name: &str, value: u64) -> Result<()> {
    let b = bound(name).ok_or(Error::Anchor("unregistered bound"))?;
    if value < b.min || value > b.max {
        return Err(Error::Anchor(
            "a pinned bound is outside its compiled range",
        ));
    }
    Ok(())
}

/// Returns the pin's values by register name.
fn pin_values(pin: &AnchorPin) -> [(&'static str, u64); 5] {
    [
        ("max_validity_secs", pin.max_validity_secs()),
        ("min_reserve_delay_secs", pin.min_reserve_delay_secs()),
        ("max_time_drift_secs", pin.max_time_drift_secs()),
        ("max_claim_head_age_secs", pin.max_claim_head_age_secs()),
        ("max_history", pin.max_history() as u64),
    ]
}

/// Refuses a pin with any bound outside its compiled range.
///
/// # Errors
///
/// Returns [`Error::Anchor`] for the first bound out of range.
pub fn check_pin(pin: &AnchorPin) -> Result<()> {
    for (name, value) in pin_values(pin) {
        check(name, value)?;
    }
    Ok(())
}

/// One line per bound that is weaker than its default, and an empty list for a pin at defaults
/// (R56). A service writes the lines to its log at startup.
pub fn startup_report(pin: &AnchorPin) -> Vec<String> {
    let mut out = Vec::new();
    for (name, value) in pin_values(pin) {
        let Some(b) = bound(name) else { continue };
        let weaker = if b.larger_is_weaker {
            value > b.default
        } else {
            value < b.default
        };
        if weaker {
            out.push(format!(
                "weakened bound {name} = {value} (default {}, compiled range {} to {})",
                b.default, b.min, b.max
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_inside_their_ranges_and_report_nothing() {
        for b in ADJUSTABLE {
            assert!(b.min <= b.default && b.default <= b.max, "{}", b.name);
        }
        let pin = AnchorPin::new([1u8; 64]);
        assert!(check_pin(&pin).is_ok());
        assert!(startup_report(&pin).is_empty());
    }

    #[test]
    fn out_of_range_pins_are_refused_and_weakened_ones_reported() {
        let base = AnchorPin::new([1u8; 64]);
        assert!(check_pin(&base.clone().with_max_validity(10_000_000)).is_err());
        assert!(check_pin(&base.clone().with_min_reserve_delay(1)).is_err());
        assert!(check_pin(&base.clone().with_max_time_drift(100_000)).is_err());
        let weak = base
            .clone()
            .with_max_validity(172_800)
            .with_min_reserve_delay(900);
        assert!(check_pin(&weak).is_ok());
        let r = startup_report(&weak);
        assert_eq!(r.len(), 2, "{r:?}");
        assert!(r[0].contains("max_validity_secs") && r[1].contains("min_reserve_delay_secs"));
        // A stronger setting is not reported.
        assert!(startup_report(&base.with_max_validity(3_600)).is_empty());
    }
}
