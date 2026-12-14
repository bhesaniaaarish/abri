// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Profiles Compact, Default and Maximum, with their strands, standby strands, floors and horizons.

use std::fmt;

use abri_core::{AlgId, Encoder};
use serde::{Deserialize, Serialize};

/// Seconds in one Julian year, used for horizons and secrecy lifetimes.
pub const YEAR_SECS: u64 = 31_557_600;

/// Unix time of 2026-01-01T00:00:00Z, the reference epoch of the standard horizons.
pub const EPOCH_2026: u64 = 1_767_225_600;

/// Security profile of an intent, ordered by strength.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    /// ML-KEM-768 and P-384, for short-lived data.
    Compact,
    /// ML-KEM-768, FrodoKEM-976, HQC-3 (Candidate), P-384 and the secret strand.
    Default,
    /// ML-KEM-1024, FrodoKEM-1344, HQC-5 (Candidate), P-384 and the secret strand.
    Maximum,
}

impl Profile {
    /// Every profile, weakest first.
    pub const ALL: [Profile; 3] = [Profile::Compact, Profile::Default, Profile::Maximum];

    /// Returns the one-byte code used in canonical encodings.
    pub const fn code(self) -> u8 {
        match self {
            Profile::Compact => 1,
            Profile::Default => 2,
            Profile::Maximum => 3,
        }
    }

    /// Returns the lower-case name.
    pub const fn name(self) -> &'static str {
        match self {
            Profile::Compact => "compact",
            Profile::Default => "default",
            Profile::Maximum => "maximum",
        }
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Role of a strand inside a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrandRole {
    /// Woven whenever its state allows.
    Primary,
    /// Woven only when the relationship has it (the secret strand in Compact).
    Optional,
    /// Held ready in recipient bundles; woven only after policy enables it.
    Standby,
}

/// One strand of a profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrandSpec {
    /// Algorithm of the strand.
    pub alg: AlgId,
    /// Role in the profile.
    pub role: StrandRole,
}

/// Minimum number of counted families and counted groups (the secret strand counts as the Symmetric family).
///
/// The standard floors are per profile and do not change with the authenticity mode: Compact
/// 2 families and 2 groups, Default 3 and 3, Maximum 3 and 4; the reduced floor of continuity
/// intents is 1 and 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Floor {
    /// Distinct counted families.
    pub families: usize,
    /// Distinct counted groups.
    pub groups: usize,
}

/// Full definition of a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSpec {
    /// The profile described.
    pub profile: Profile,
    /// Key-establishment strands.
    pub strands: Vec<StrandSpec>,
    /// Floor over counted strands. Strict intents halt below it in every mode.
    pub floor: Floor,
    /// Reduced floor of continuity (non-strict) intents: below [`ProfileSpec::floor`] they may
    /// still seal at this floor, and the plan is flagged (Section 3.13, phi_red = 1).
    pub reduced_floor: Floor,
    /// Latest time, Unix seconds, that data sealed under this profile may need to stay secret.
    pub horizon: u64,
    /// True when the secret strand is mandatory (Default and Maximum).
    pub require_secret: bool,
    /// Components of the operational composite signature.
    pub operational_sig: Vec<AlgId>,
    /// Components of the authority composite signature (always includes SLH-DSA).
    pub authority_sig: Vec<AlgId>,
    /// Components of the escape signature (authority plus LMS).
    pub escape_sig: Vec<AlgId>,
}

impl ProfileSpec {
    /// Returns the standard definition of `profile`.
    pub fn standard(profile: Profile) -> Self {
        use AlgId::*;
        use StrandRole::*;
        let s = |alg, role| StrandSpec { alg, role };
        let (strands, floor, years, require_secret, op, hash) = match profile {
            Profile::Compact => (
                vec![
                    s(MlKem768, Primary),
                    s(P384Ecdh, Primary),
                    s(SecretStrand, Optional),
                    s(FrodoKem976, Standby),
                ],
                Floor {
                    families: 2,
                    groups: 2,
                },
                5,
                false,
                vec![MlDsa65, EcdsaP384],
                SlhDsaSha2_128s,
            ),
            Profile::Default => (
                vec![
                    s(MlKem768, Primary),
                    s(FrodoKem976, Primary),
                    s(Hqc3, Primary),
                    s(P384Ecdh, Primary),
                    s(SecretStrand, Primary),
                    s(McEliece6960119, Standby),
                ],
                Floor {
                    families: 3,
                    groups: 3,
                },
                20,
                true,
                vec![MlDsa65, EcdsaP384],
                SlhDsaSha2_128s,
            ),
            Profile::Maximum => (
                vec![
                    s(MlKem1024, Primary),
                    s(FrodoKem1344, Primary),
                    s(Hqc5, Primary),
                    s(P384Ecdh, Primary),
                    s(SecretStrand, Primary),
                    s(McEliece6960119, Standby),
                ],
                Floor {
                    families: 3,
                    groups: 4,
                },
                50,
                true,
                vec![MlDsa87, EcdsaP384],
                SlhDsaSha2_256s,
            ),
        };
        let mut authority_sig = op.clone();
        authority_sig.push(hash);
        let mut escape_sig = authority_sig.clone();
        escape_sig.push(LmsSha256M32H5);
        Self {
            profile,
            strands,
            floor,
            reduced_floor: Floor {
                families: 1,
                groups: 1,
            },
            horizon: EPOCH_2026 + years * YEAR_SECS,
            require_secret,
            operational_sig: op,
            authority_sig,
            escape_sig,
        }
    }

    pub(crate) fn encode(&self, enc: &mut Encoder) {
        enc.put_u8(self.profile.code());
        enc.put_u32(self.strands.len() as u32);
        for st in &self.strands {
            enc.put_u16(st.alg.code()).put_u8(match st.role {
                StrandRole::Primary => 1,
                StrandRole::Optional => 2,
                StrandRole::Standby => 3,
            });
        }
        enc.put_u32(self.floor.families as u32)
            .put_u32(self.floor.groups as u32)
            .put_u32(self.reduced_floor.families as u32)
            .put_u32(self.reduced_floor.groups as u32);
        enc.put_u64(self.horizon).put_bool(self.require_secret);
        for list in [&self.operational_sig, &self.authority_sig, &self.escape_sig] {
            enc.put_u32(list.len() as u32);
            for a in list.iter() {
                enc.put_u16(a.code());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_order_and_codes() {
        assert!(Profile::Compact < Profile::Default && Profile::Default < Profile::Maximum);
        for p in Profile::ALL {
            assert_eq!(p.to_string(), p.name());
        }
        assert_eq!(EPOCH_2026, 1_767_225_600);
    }

    #[test]
    fn standard_profiles_match_the_design() {
        let c = ProfileSpec::standard(Profile::Compact);
        let d = ProfileSpec::standard(Profile::Default);
        let m = ProfileSpec::standard(Profile::Maximum);
        assert!(!c.require_secret && d.require_secret && m.require_secret);
        assert!(c.horizon < d.horizon && d.horizon < m.horizon);
        assert!(d
            .strands
            .iter()
            .any(|s| s.alg == AlgId::Hqc3 && s.role == StrandRole::Primary));
        assert!(m.strands.iter().any(|s| s.alg == AlgId::MlKem1024));
        for p in [&c, &d, &m] {
            assert!(p
                .authority_sig
                .iter()
                .any(|a| a.family() == abri_core::Family::HashBased));
            assert!(p.escape_sig.contains(&AlgId::LmsSha256M32H5));
        }
        assert!(m.operational_sig.contains(&AlgId::MlDsa87));
        let floors: Vec<(usize, usize)> = [&c, &d, &m]
            .iter()
            .map(|p| (p.floor.families, p.floor.groups))
            .collect();
        assert_eq!(floors, vec![(2, 2), (3, 3), (3, 4)]);
        for p in [&c, &d, &m] {
            assert_eq!(
                p.reduced_floor,
                Floor {
                    families: 1,
                    groups: 1
                }
            );
        }
    }

    #[test]
    fn profile_serde_names() {
        #[derive(Deserialize)]
        struct W {
            p: Profile,
        }
        let w: W = toml::from_str("p = \"maximum\"").unwrap();
        assert_eq!(w.p, Profile::Maximum);
        assert!(toml::from_str::<W>("p = \"Maximum\"").is_err());
    }
}
