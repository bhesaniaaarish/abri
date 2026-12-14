// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Sentinel ladder records.
//!
//! A ladder ties together canaries of one primitive at three strengths. A break of the
//! reduced or intermediate rung is an early warning (an alarm, so that an advisory can move the
//! family to Watch), and a break of the deployed rung is the real event. The record keeps only public data: the
//! identifiers of the rung canaries, their security levels and their status. A rung status
//! only moves forward, and the alert never exceeds the ceiling of the verdict that raised it.

use abri_core::enc::decode_exact;
use abri_core::{digest2, Encoder, Error, Result};

use crate::canary::Canary;
use crate::claim::{Action, Verdict};
use crate::hashes::HashFn;
use crate::labels;

/// Position of a rung on the ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Rung {
    /// Weakened instance, expected to fall first.
    Reduced,
    /// Instance between the reduced rung and the deployed parameters.
    Intermediate,
    /// Instance at the deployed parameters.
    Deployed,
}

impl Rung {
    const fn code(self) -> u8 {
        match self {
            Rung::Reduced => 1,
            Rung::Intermediate => 2,
            Rung::Deployed => 3,
        }
    }
    fn from_code(c: u8) -> Result<Self> {
        match c {
            1 => Ok(Rung::Reduced),
            2 => Ok(Rung::Intermediate),
            3 => Ok(Rung::Deployed),
            _ => Err(Error::NonCanonical("rung code")),
        }
    }
}

/// Status of a rung. The order is the forward order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RungStatus {
    /// No claim has been made.
    Unbroken,
    /// A claim has been received and not yet verified.
    Claimed,
    /// A claim has been verified.
    Verified,
}

impl RungStatus {
    const fn code(self) -> u8 {
        match self {
            RungStatus::Unbroken => 0,
            RungStatus::Claimed => 1,
            RungStatus::Verified => 2,
        }
    }
    fn from_code(c: u8) -> Result<Self> {
        match c {
            0 => Ok(RungStatus::Unbroken),
            1 => Ok(RungStatus::Claimed),
            2 => Ok(RungStatus::Verified),
            _ => Err(Error::NonCanonical("rung status code")),
        }
    }
}

/// One rung of a ladder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LadderRung {
    /// Position.
    pub rung: Rung,
    /// Identifier of the rung canary.
    pub canary_id: [u8; 64],
    /// Nominal security level of the rung in bits.
    pub security_bits: u16,
    /// Status of the rung.
    pub status: RungStatus,
    /// Ceiling of the verdict that verified the rung ([`Action::None`] until then).
    pub ceiling: Action,
}

fn action_code(a: Action) -> u8 {
    match a {
        Action::None => 0,
        Action::Watch => 1,
        Action::Hold => 2,
        Action::Advisory => 3,
    }
}

fn action_from(c: u8) -> Result<Action> {
    match c {
        0 => Ok(Action::None),
        1 => Ok(Action::Watch),
        2 => Ok(Action::Hold),
        3 => Ok(Action::Advisory),
        _ => Err(Error::NonCanonical("action code")),
    }
}

/// A sentinel ladder record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LadderRecord {
    /// Public name of the ladder.
    pub label: String,
    /// Time of issue, in seconds chosen by the caller.
    pub issued_at: u64,
    /// Rungs in ascending order of strength.
    pub rungs: Vec<LadderRung>,
}

impl LadderRecord {
    /// Builds a ladder from canaries given with their rung and security level.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NonCanonical`] unless the rungs are strictly ascending and the security
    /// levels are non-decreasing.
    pub fn new(label: &str, issued_at: u64, rungs: &[(Rung, &Canary, u16)]) -> Result<Self> {
        let rungs: Vec<LadderRung> = rungs
            .iter()
            .map(|(rung, c, bits)| LadderRung {
                rung: *rung,
                canary_id: c.id(),
                security_bits: *bits,
                status: RungStatus::Unbroken,
                ceiling: Action::None,
            })
            .collect();
        let rec = Self {
            label: label.to_owned(),
            issued_at,
            rungs,
        };
        rec.check()?;
        Ok(rec)
    }

    fn check(&self) -> Result<()> {
        if self.rungs.is_empty() || self.rungs.len() > 3 {
            return Err(Error::NonCanonical("ladder rung count"));
        }
        for w in self.rungs.windows(2) {
            if w[0].rung >= w[1].rung || w[0].security_bits > w[1].security_bits {
                return Err(Error::NonCanonical("ladder rungs out of order"));
            }
        }
        Ok(())
    }

    /// Builds the hash ladder of `hash`: reduced at 48 bits, intermediate at half the digest and
    /// deployed at the full digest, with the canaries that belong to it.
    ///
    /// # Errors
    ///
    /// Returns an error when a target cannot be derived.
    pub fn hash_ladder(hash: HashFn, label: &str, issued_at: u64) -> Result<(Self, Vec<Canary>)> {
        let full = (hash.digest_len() * 8) as u16;
        let canaries = vec![
            Canary::hash_target(hash, 48, &format!("{label}-reduced"))?,
            Canary::hash_target(hash, full / 2, &format!("{label}-intermediate"))?,
            Canary::hash_target(hash, full, &format!("{label}-deployed"))?,
        ];
        let rec = Self::new(
            label,
            issued_at,
            &[
                (Rung::Reduced, &canaries[0], 48),
                (Rung::Intermediate, &canaries[1], full / 2),
                (Rung::Deployed, &canaries[2], full),
            ],
        )?;
        Ok((rec, canaries))
    }

    /// Builds the elliptic curve ladder: the Ed25519 sentinel (about 126 bits) as reduced rung,
    /// the P-256 sentinel (128 bits) as intermediate rung, and the P-384 canary (192 bits) as
    /// deployed rung.
    ///
    /// # Errors
    ///
    /// Returns an error when a point cannot be derived.
    pub fn curve_ladder(label: &str, issued_at: u64) -> Result<(Self, Vec<Canary>)> {
        let canaries = vec![
            Canary::keyless_ed25519(&format!("{label}-reduced"))?,
            Canary::keyless_p256(&format!("{label}-intermediate"))?,
            Canary::keyless_p384(&format!("{label}-deployed"))?,
        ];
        let rec = Self::new(
            label,
            issued_at,
            &[
                (Rung::Reduced, &canaries[0], 126),
                (Rung::Intermediate, &canaries[1], 128),
                (Rung::Deployed, &canaries[2], 192),
            ],
        )?;
        Ok((rec, canaries))
    }

    /// Records that a claim against the canary `canary_id` has been received. Returns false
    /// when the canary is not on this ladder. A verified rung is never moved back.
    pub fn mark_claimed(&mut self, canary_id: &[u8; 64]) -> bool {
        match self.rungs.iter_mut().find(|r| &r.canary_id == canary_id) {
            Some(r) => {
                r.status = r.status.max(RungStatus::Claimed);
                true
            }
            None => false,
        }
    }

    /// Applies a verdict. Returns false when the verdict's canary is not on this ladder.
    pub fn apply_verdict(&mut self, v: &Verdict) -> bool {
        match self.rungs.iter_mut().find(|r| r.canary_id == v.canary_id) {
            Some(r) => {
                r.status = RungStatus::Verified;
                r.ceiling = r.ceiling.max(v.ceiling);
                true
            }
            None => false,
        }
    }

    /// Returns the strongest action the ladder supports: [`Action::Watch`] (an alarm only)
    /// when the reduced or intermediate rung fell, since a rung below the deployed width speaks
    /// for no deployed algorithm, and the verdict ceiling (Hold or Advisory) when the deployed
    /// rung fell. The alert never exceeds the ceiling of the verdict that verified the rung.
    pub fn alert(&self) -> Action {
        let mut out = Action::None;
        for r in self
            .rungs
            .iter()
            .filter(|r| r.status == RungStatus::Verified)
        {
            let cap = match r.rung {
                Rung::Reduced | Rung::Intermediate => Action::Watch,
                Rung::Deployed => Action::Advisory,
            };
            out = out.max(r.ceiling.min(cap));
        }
        out
    }

    /// Returns true when a stronger rung is verified while a weaker rung is not, which suggests
    /// a structural attack that does not scale down, a flawed canary, or a forged claim. The
    /// alert stands; the anomaly is for the reviewers.
    pub fn skipped_rungs(&self) -> bool {
        let mut weaker_open = false;
        for r in &self.rungs {
            if r.status != RungStatus::Verified {
                weaker_open = true;
            } else if weaker_open {
                return true;
            }
        }
        false
    }

    /// Returns the canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_str(&self.label)
            .put_u64(self.issued_at)
            .put_u8(self.rungs.len() as u8);
        for r in &self.rungs {
            e.put_u8(r.rung.code())
                .put_bytes(&r.canary_id)
                .put_u16(r.security_bits)
                .put_u8(r.status.code())
                .put_u8(action_code(r.ceiling));
        }
        e.finish()
    }

    /// Decodes and checks a record.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed encoding or an invalid ladder shape.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let rec = decode_exact(bytes, |d| {
            let label = d.get_str()?.to_owned();
            let issued_at = d.get_u64()?;
            let n = d.get_u8()?;
            let mut rungs = Vec::new();
            for _ in 0..n {
                let rung = Rung::from_code(d.get_u8()?)?;
                let id = d.get_bytes()?;
                let canary_id: [u8; 64] = id
                    .try_into()
                    .map_err(|_| Error::NonCanonical("canary id"))?;
                rungs.push(LadderRung {
                    rung,
                    canary_id,
                    security_bits: d.get_u16()?,
                    status: RungStatus::from_code(d.get_u8()?)?,
                    ceiling: action_from(d.get_u8()?)?,
                });
            }
            Ok(LadderRecord {
                label,
                issued_at,
                rungs,
            })
        })?;
        rec.check()?;
        Ok(rec)
    }

    /// Returns the 64-byte identifier of the record as issued, `digest2(LADDER, [label, rung
    /// canary ids])`; it does not change when statuses change.
    pub fn id(&self) -> [u8; 64] {
        let mut ids: Vec<u8> = Vec::new();
        for r in &self.rungs {
            ids.extend_from_slice(&r.canary_id);
        }
        digest2(
            labels::LADDER,
            &[self.label.as_bytes(), &self.issued_at.to_be_bytes(), &ids],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claim::{Claim, ClaimVerifier};

    fn brute(c: &Canary, bits: u16) -> Vec<u8> {
        let h = match c.kind {
            crate::canary::CanaryKind::HashTarget(h, _) => h,
            _ => unreachable!(),
        };
        (0u64..)
            .map(|i| i.to_be_bytes().to_vec())
            .find(|p| crate::hashes::matches(h, bits, &c.public, p, false))
            .unwrap()
    }

    #[test]
    fn hash_ladder_alerts_follow_the_rungs() {
        let (mut l, cs) = LadderRecord::hash_ladder(HashFn::Sha256, "sha256-ladder", 100).unwrap();
        assert_eq!(
            (
                l.rungs[0].security_bits,
                l.rungs[1].security_bits,
                l.rungs[2].security_bits
            ),
            (48, 128, 256)
        );
        assert_eq!(l.alert(), Action::None);
        // Plant a reduced canary at 16 bits to exercise the path quickly.
        let weak = Canary::hash_target(HashFn::Sha256, 16, "sha256-ladder-reduced").unwrap();
        let x = brute(&weak, 16);
        l.rungs[0].canary_id = weak.id();
        assert!(l.mark_claimed(&weak.id()));
        assert_eq!(l.alert(), Action::None);
        let v = ClaimVerifier::standard()
            .verify(&weak, &Claim::preimage(&weak, &x))
            .unwrap();
        assert!(l.apply_verdict(&v));
        assert_eq!(l.alert(), Action::Watch);
        assert!(!l.skipped_rungs());
        assert!(!l.mark_claimed(&cs[1].id()) || l.rungs[1].status == RungStatus::Claimed);
        assert!(!l.apply_verdict(&Verdict {
            canary_id: [9; 64],
            ..v.clone()
        }));
        // Status never moves back.
        l.mark_claimed(&weak.id());
        assert_eq!(l.rungs[0].status, RungStatus::Verified);
    }

    #[test]
    fn deployed_rung_alert_is_capped_by_the_verdict_ceiling() {
        let (mut l, cs) = LadderRecord::hash_ladder(HashFn::Sha3_256, "t", 1).unwrap();
        let mut v = Verdict {
            canary_id: cs[2].id(),
            subject: cs[2].subject(),
            scope: crate::claim::Scope::Algorithm,
            rung: Rung::Deployed,
            independent_engines: 1,
            engines: vec!["a".into()],
            dissent: vec![],
            implementation: None,
            evidence: crate::claim::Evidence::Keyless,
            ceiling: Action::Hold,
        };
        assert!(l.apply_verdict(&v));
        assert_eq!(l.alert(), Action::Hold);
        assert!(l.skipped_rungs());
        v.ceiling = Action::Advisory;
        l.apply_verdict(&v);
        assert_eq!(l.alert(), Action::Advisory);
        assert_eq!(l.rungs[2].ceiling, Action::Advisory);
    }

    #[test]
    fn curve_ladder_shape_encoding_and_validation() {
        let (l, cs) = LadderRecord::curve_ladder("ec", 5).unwrap();
        assert_eq!(cs.len(), 3);
        for c in &cs {
            c.validate().unwrap();
        }
        assert_eq!(LadderRecord::decode(&l.encode()).unwrap(), l);
        assert_eq!(l.id(), LadderRecord::decode(&l.encode()).unwrap().id());
        assert!(LadderRecord::decode(&l.encode()[..20]).is_err());
        let mut bad = l.clone();
        bad.rungs.swap(0, 2);
        assert!(LadderRecord::decode(&bad.encode()).is_err());
        assert!(LadderRecord::new("x", 0, &[]).is_err());
        let c = Canary::keyless_p384("a").unwrap();
        assert!(LadderRecord::new(
            "x",
            0,
            &[(Rung::Deployed, &c, 192), (Rung::Reduced, &c, 100)]
        )
        .is_err());
        assert!(LadderRecord::new(
            "x",
            0,
            &[(Rung::Reduced, &c, 192), (Rung::Deployed, &c, 100)]
        )
        .is_err());
    }
}
