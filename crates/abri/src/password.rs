// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Password storage: Argon2id (RFC 9106) hashes with a pepper that the engine protects.
//!
//! Passwords are hashed, never encrypted: there is no function that returns a password. The
//! pepper is a random 32-byte value used as the Argon2 secret input (the `K` input of RFC 9106
//! Section 3.1). It is stored only as a record envelope sealed under the `password-pepper`
//! intent (Maximum profile, secret strand mandatory), so a stolen hash table without the
//! storage identity cannot be attacked offline.

use abri_core::{ct_eq, Zeroizing};
use argon2::{Algorithm, Argon2, Params, Version};

use crate::engine::{Engine, Expect};
use crate::error::{Error, Result};
use crate::identity::{Identity, PeerBundle};

/// Intent under which a pepper is sealed.
pub const PEPPER_INTENT: &str = "password-pepper";
const PEPPER_AAD: &[u8] = crate::labels::PEPPER_AAD.as_bytes();
const SALT_LEN: usize = 16;
const TAG_LEN: usize = 32;
// Sanity bounds of parameters that the application configures itself (trusted).
const MAX_MEMORY_KIB: u32 = 2 * 1024 * 1024;
const MAX_PASSES: u32 = 64;
const MAX_LANES: u32 = 64;
/// Largest memory cost in KiB accepted from untrusted input (identity files, and the absolute
/// bound of hash strings with parameters other than the store's own, which are further limited
/// to twice the store's own cost): 1 GiB.
pub const UNTRUSTED_MAX_MEMORY_KIB: u32 = 1024 * 1024;
/// Largest number of passes accepted from untrusted input.
pub const UNTRUSTED_MAX_PASSES: u32 = 10;
/// Largest number of lanes accepted from untrusted input.
pub const UNTRUSTED_MAX_LANES: u32 = 16;
/// Smallest memory cost in KiB of an identity file, and below which a password hash needs a
/// rehash: 64 MiB (the second recommended option of RFC 9106).
pub const MIN_MEMORY_KIB: u32 = 64 * 1024;
/// Smallest number of passes of an identity file (RFC 9106, second option).
pub const MIN_PASSES: u32 = 3;
/// Smallest number of lanes of an identity file (RFC 9106, second option).
pub const MIN_LANES: u32 = 4;

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordParams {
    /// Memory in KiB.
    pub m_cost: u32,
    /// Number of passes.
    pub t_cost: u32,
    /// Degree of parallelism (lanes).
    pub p_cost: u32,
}

impl PasswordParams {
    /// The second recommended option of RFC 9106 Section 4: 64 MiB, 3 passes, 4 lanes. This is
    /// the default, because the first option needs 2 GiB per hash.
    pub const fn rfc9106_second() -> Self {
        Self {
            m_cost: 64 * 1024,
            t_cost: 3,
            p_cost: 4,
        }
    }

    /// The first recommended option of RFC 9106 Section 4: 2 GiB, 1 pass, 4 lanes.
    pub const fn rfc9106_first() -> Self {
        Self {
            m_cost: 2 * 1024 * 1024,
            t_cost: 1,
            p_cost: 4,
        }
    }

    /// Small parameters (8 MiB, 1 pass, 1 lane) for tests and tools. Not for production: an
    /// identity file and a password store refuse them, and every hash made with them reports
    /// [`Verdict::needs_rehash`]. Still usable for `Identity::to_protected_bytes` round-trip
    /// tests that expect refusal, and for direct Argon2id calls in tests.
    pub const fn light() -> Self {
        Self {
            m_cost: 8 * 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }

    /// Checks parameters that the application configures itself against generous sanity bounds
    /// (2 GiB, 64 passes, 64 lanes).
    pub(crate) fn check_configured(&self) -> Result<()> {
        if self.m_cost > MAX_MEMORY_KIB || self.t_cost > MAX_PASSES || self.p_cost > MAX_LANES {
            return Err(Error::Parameters("above the configured maximum"));
        }
        Ok(())
    }

    /// Returns true when the parameters are within the caps for untrusted input: at most 1 GiB,
    /// 10 passes and 16 lanes.
    pub fn within_untrusted_caps(&self) -> bool {
        self.m_cost <= UNTRUSTED_MAX_MEMORY_KIB
            && self.t_cost <= UNTRUSTED_MAX_PASSES
            && self.p_cost <= UNTRUSTED_MAX_LANES
    }

    /// Returns true when the parameters are at least the second recommended option of RFC 9106:
    /// 64 MiB, 3 passes and 4 lanes.
    pub fn meets_minimum(&self) -> bool {
        self.m_cost >= MIN_MEMORY_KIB && self.t_cost >= MIN_PASSES && self.p_cost >= MIN_LANES
    }

    /// Checks parameters for a password store: within the configured sanity bounds and at
    /// least the RFC 9106 second recommended option (64 MiB, 3 passes, 4 lanes). Unlike
    /// [`Self::check_identity_file`] it does not apply the 1 GiB untrusted cap, so
    /// [`Self::rfc9106_first`] is accepted.
    pub(crate) fn check_store(&self) -> Result<()> {
        self.check_configured()?;
        if !self.meets_minimum() {
            return Err(Error::Parameters(
                "below 64 MiB, 3 passes or 4 lanes for a password store",
            ));
        }
        Ok(())
    }

    /// Checks the parameters of an identity file: within the untrusted caps and at least the
    /// minimum.
    pub(crate) fn check_identity_file(&self) -> Result<()> {
        if !self.within_untrusted_caps() {
            return Err(Error::Parameters(
                "above 1 GiB, 10 passes or 16 lanes for an identity file",
            ));
        }
        if !self.meets_minimum() {
            return Err(Error::Parameters(
                "below 64 MiB, 3 passes or 4 lanes for an identity file",
            ));
        }
        Ok(())
    }

    /// Builds the Argon2id context, with `secret` as the RFC 9106 secret input when given.
    pub(crate) fn argon2<'a>(&self, secret: Option<&'a [u8]>) -> Result<Argon2<'a>> {
        self.check_configured()?;
        let params = Params::new(self.m_cost, self.t_cost, self.p_cost, None)
            .map_err(|e| Error::PasswordHash(e.to_string()))?;
        match secret {
            Some(s) => Argon2::new_with_secret(s, Algorithm::Argon2id, Version::V0x13, params)
                .map_err(|e| Error::PasswordHash(e.to_string())),
            None => Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params)),
        }
    }
}

impl Default for PasswordParams {
    fn default() -> Self {
        Self::rfc9106_second()
    }
}

struct Pepper {
    id: u32,
    bytes: Zeroizing<[u8; 32]>,
}

/// Result of checking a password against a stored hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    /// True when the password is correct.
    pub matches: bool,
    /// True when the hash uses an older pepper, other parameters than the store, or parameters
    /// below 64 MiB, 3 passes and 4 lanes, so the caller should store a new hash after a
    /// successful login.
    pub needs_rehash: bool,
}

/// Argon2id password hashing with a protected pepper.
pub struct PasswordStore {
    params: PasswordParams,
    peppers: Vec<Pepper>,
}

impl core::fmt::Debug for PasswordStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PasswordStore")
            .field("params", &self.params)
            .field("peppers", &self.peppers.len())
            .finish()
    }
}

fn seal_pepper(engine: &Engine, protector: &PeerBundle, pepper: &Pepper) -> Result<Vec<u8>> {
    let mut plain = Zeroizing::new(Vec::with_capacity(36));
    plain.extend_from_slice(&pepper.id.to_be_bytes());
    plain.extend_from_slice(&pepper.bytes[..]);
    engine.seal_with(
        PEPPER_INTENT,
        std::slice::from_ref(protector),
        &plain,
        PEPPER_AAD,
    )
}

fn random_pepper(id: u32) -> Result<Pepper> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut bytes[..]).map_err(|_| abri_core::Error::Random)?;
    Ok(Pepper { id, bytes })
}

impl PasswordStore {
    /// Creates a store with a fresh pepper (identifier 1) and returns it with the sealed pepper,
    /// which the caller stores next to the hashes. `protector` is the bundle of the storage
    /// identity, with its relationship secret attached (the `password-pepper` intent is Maximum,
    /// so the secret strand is mandatory).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Parameters`] when `params` are below 64 MiB, 3 passes or 4 lanes, and
    /// an error when sealing is refused or randomness is unavailable.
    pub fn create(
        engine: &Engine,
        protector: &PeerBundle,
        params: PasswordParams,
    ) -> Result<(Self, Vec<u8>)> {
        params.check_store()?;
        let pepper = random_pepper(1)?;
        let sealed = seal_pepper(engine, protector, &pepper)?;
        Ok((
            Self {
                params,
                peppers: vec![pepper],
            },
            sealed,
        ))
    }

    /// Loads a store from its sealed peppers, oldest first. The last one is the current pepper.
    ///
    /// Every sealed pepper must be sealed under the `password-pepper` intent and woven under a
    /// relationship secret of `identity`: a first-contact envelope, which anyone holding the
    /// public bundle could produce with a pepper of their choice, is refused.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OpenFailed`] when a sealed pepper cannot be opened with `identity` under
    /// these conditions.
    pub fn load(
        engine: &Engine,
        identity: &Identity,
        sealed: &[&[u8]],
        params: PasswordParams,
    ) -> Result<Self> {
        params.check_store()?;
        if sealed.is_empty() {
            return Err(Error::InvalidArgument("no sealed pepper"));
        }
        let expect = Expect::intent(PEPPER_INTENT);
        let mut peppers: Vec<Pepper> = Vec::new();
        for s in sealed {
            let opened = engine.open_with(identity, s, PEPPER_AAD, &expect)?;
            if opened.first_contact || opened.intent != PEPPER_INTENT {
                return Err(Error::OpenFailed);
            }
            let plain = opened.plaintext;
            if plain.len() != 36 {
                return Err(Error::Format("pepper length"));
            }
            let id = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]);
            let mut bytes = Zeroizing::new([0u8; 32]);
            bytes.copy_from_slice(&plain[4..]);
            if peppers.iter().any(|p| p.id == id) {
                return Err(Error::Format("duplicate pepper identifier"));
            }
            peppers.push(Pepper { id, bytes });
        }
        Ok(Self { params, peppers })
    }

    /// Adds a new current pepper and returns its sealed form. Old hashes still verify, and
    /// [`Verdict::needs_rehash`] tells the caller to upgrade them at the next login.
    ///
    /// # Errors
    ///
    /// Returns an error when sealing is refused.
    pub fn rotate_pepper(&mut self, engine: &Engine, protector: &PeerBundle) -> Result<Vec<u8>> {
        let next = self
            .current()
            .id
            .checked_add(1)
            .ok_or(Error::InvalidArgument("pepper counter"))?;
        let pepper = random_pepper(next)?;
        let sealed = seal_pepper(engine, protector, &pepper)?;
        self.peppers.push(pepper);
        Ok(sealed)
    }

    fn current(&self) -> &Pepper {
        self.peppers.last().expect("a store always has a pepper")
    }

    /// Returns the cost parameters.
    pub fn params(&self) -> PasswordParams {
        self.params
    }

    /// Returns the identifier of the current pepper.
    pub fn pepper_id(&self) -> u32 {
        self.current().id
    }

    /// Hashes a password with a fresh 16-byte salt and returns the encoded hash
    /// `$argon2id$v=19$m=..,t=..,p=..,k=<pepper id>$<salt>$<tag>`.
    ///
    /// # Errors
    ///
    /// Returns an error when randomness or memory is unavailable.
    pub fn hash(&self, password: &[u8]) -> Result<String> {
        let mut salt = [0u8; SALT_LEN];
        getrandom::fill(&mut salt).map_err(|_| abri_core::Error::Random)?;
        let pepper = self.current();
        let tag = self.compute(password, &salt, pepper)?;
        Ok(format!(
            "$argon2id$v=19$m={},t={},p={},k={}${}${}",
            self.params.m_cost,
            self.params.t_cost,
            self.params.p_cost,
            pepper.id,
            b64(&salt),
            b64(&tag[..])
        ))
    }

    fn compute(
        &self,
        password: &[u8],
        salt: &[u8],
        pepper: &Pepper,
    ) -> Result<Zeroizing<[u8; TAG_LEN]>> {
        Self::compute_with(&self.params, password, salt, pepper)
    }

    fn compute_with(
        params: &PasswordParams,
        password: &[u8],
        salt: &[u8],
        pepper: &Pepper,
    ) -> Result<Zeroizing<[u8; TAG_LEN]>> {
        let ctx = params.argon2(Some(&pepper.bytes[..]))?;
        let mut tag = Zeroizing::new([0u8; TAG_LEN]);
        ctx.hash_password_into(password, salt, &mut tag[..])
            .map_err(|e| Error::PasswordHash(e.to_string()))?;
        Ok(tag)
    }

    /// Checks `password` against an encoded hash in constant time.
    ///
    /// A stored hash string is untrusted input: parameters other than the store's own are
    /// accepted only up to twice the store's own memory, passes and lanes (and never above
    /// 1 GiB, 10 passes and 16 lanes), so a crafted row costs at most a few times a normal
    /// verification (about 0.2 s and 64 MiB become at most about 1.5 s and 128 MiB with the
    /// default parameters) and cannot exhaust memory. Weaker parameters are accepted and report
    /// [`Verdict::needs_rehash`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::PasswordFormat`] for a malformed hash or an unknown pepper identifier,
    /// and [`Error::Parameters`] for parameters above twice the store's own or above the
    /// untrusted caps.
    pub fn verify(&self, password: &[u8], encoded: &str) -> Result<Verdict> {
        let parsed = Parsed::parse(encoded)?;
        if parsed.params != self.params && !self.accepts_foreign(&parsed.params) {
            return Err(Error::Parameters(
                "above twice the store's own cost, or above the caps for untrusted input",
            ));
        }
        let pepper = self
            .peppers
            .iter()
            .find(|p| p.id == parsed.pepper_id)
            .ok_or(Error::PasswordFormat)?;
        let tag = Self::compute_with(&parsed.params, password, &parsed.salt, pepper)?;
        Ok(Verdict {
            matches: ct_eq(&tag[..], &parsed.tag),
            needs_rehash: parsed.pepper_id != self.current().id
                || parsed.params != self.params
                || !parsed.params.meets_minimum(),
        })
    }
}

impl PasswordStore {
    /// True when foreign parameters cost at most twice the store's own in each dimension and are
    /// within the caps for untrusted input.
    fn accepts_foreign(&self, p: &PasswordParams) -> bool {
        p.within_untrusted_caps()
            && p.m_cost <= self.params.m_cost.saturating_mul(2)
            && p.t_cost <= self.params.t_cost.saturating_mul(2)
            && p.p_cost <= self.params.p_cost.saturating_mul(2)
    }
}

struct Parsed {
    params: PasswordParams,
    pepper_id: u32,
    salt: Vec<u8>,
    tag: Vec<u8>,
}

impl Parsed {
    fn parse(s: &str) -> Result<Self> {
        let mut it = s.split('$');
        let bad = || Error::PasswordFormat;
        if it.next() != Some("") || it.next() != Some("argon2id") || it.next() != Some("v=19") {
            return Err(bad());
        }
        let p = it.next().ok_or_else(bad)?;
        let salt = unb64(it.next().ok_or_else(bad)?).ok_or_else(bad)?;
        let tag = unb64(it.next().ok_or_else(bad)?).ok_or_else(bad)?;
        if it.next().is_some() || salt.len() != SALT_LEN || tag.len() != TAG_LEN {
            return Err(bad());
        }
        let (mut m, mut t, mut l, mut k) = (None, None, None, None);
        for field in p.split(',') {
            let (name, value) = field.split_once('=').ok_or_else(bad)?;
            let v: u32 = value.parse().map_err(|_| bad())?;
            let slot = match name {
                "m" => &mut m,
                "t" => &mut t,
                "p" => &mut l,
                "k" => &mut k,
                _ => return Err(bad()),
            };
            if slot.replace(v).is_some() {
                return Err(bad());
            }
        }
        let params = PasswordParams {
            m_cost: m.ok_or_else(bad)?,
            t_cost: t.ok_or_else(bad)?,
            p_cost: l.ok_or_else(bad)?,
        };
        params.check_configured().map_err(|_| bad())?;
        Ok(Self {
            params,
            pepper_id: k.ok_or_else(bad)?,
            salt,
            tag,
        })
    }
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(B64[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(B64[n as usize & 63] as char);
        }
    }
    out
}

fn unb64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0;
    for c in s.bytes() {
        let v = B64.iter().position(|b| *b == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // Reject non-canonical trailing bits.
    if acc != 0 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trip_and_rejects_noise() {
        for n in 0..40usize {
            let data: Vec<u8> = (0..n as u8)
                .map(|i| i.wrapping_mul(37).wrapping_add(5))
                .collect();
            assert_eq!(unb64(&b64(&data)).unwrap(), data);
        }
        assert!(unb64("!!").is_none());
        assert!(unb64("AB").is_none(), "non-canonical trailing bits");
    }

    #[test]
    fn rfc9106_parameters() {
        let p = PasswordParams::rfc9106_second();
        assert_eq!((p.m_cost, p.t_cost, p.p_cost), (65_536, 3, 4));
        let p = PasswordParams::rfc9106_first();
        assert_eq!((p.m_cost, p.t_cost, p.p_cost), (2_097_152, 1, 4));
    }

    /// Argon2id known-answer test of RFC 9106 Section 5.3 (secret value and associated data
    /// included): the crate computes the published tag.
    #[test]
    fn rfc9106_argon2id_known_answer() {
        use argon2::{AssociatedData, ParamsBuilder};
        let params = ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .data(AssociatedData::new(&[4u8; 12]).unwrap())
            .build()
            .unwrap();
        let secret = [3u8; 8];
        let ctx =
            Argon2::new_with_secret(&secret, Algorithm::Argon2id, Version::V0x13, params).unwrap();
        let mut tag = [0u8; 32];
        ctx.hash_password_into(&[1u8; 32], &[2u8; 16], &mut tag)
            .unwrap();
        let expected: [u8; 32] = [
            0x0d, 0x64, 0x0d, 0xf5, 0x8d, 0x78, 0x76, 0x6c, 0x08, 0xc0, 0x37, 0xa3, 0x4a, 0x8b,
            0x53, 0xc9, 0xd0, 0x1e, 0xf0, 0x45, 0x2d, 0x75, 0xb6, 0x5e, 0xb5, 0x25, 0x20, 0xe9,
            0x6b, 0x01, 0xe6, 0x59,
        ];
        assert_eq!(tag, expected);
    }

    #[test]
    fn pepper_and_salt_change_the_tag() {
        let params = PasswordParams::light();
        let pw = b"correct horse";
        let salt = [7u8; 16];
        let a = Pepper {
            id: 1,
            bytes: Zeroizing::new([1u8; 32]),
        };
        let b = Pepper {
            id: 1,
            bytes: Zeroizing::new([2u8; 32]),
        };
        let t1 = PasswordStore::compute_with(&params, pw, &salt, &a).unwrap();
        let t1b = PasswordStore::compute_with(&params, pw, &salt, &a).unwrap();
        let t2 = PasswordStore::compute_with(&params, pw, &salt, &b).unwrap();
        let t3 = PasswordStore::compute_with(&params, pw, &[8u8; 16], &a).unwrap();
        assert_eq!(*t1, *t1b);
        assert_ne!(*t1, *t2);
        assert_ne!(*t1, *t3);
    }

    #[test]
    fn untrusted_caps_minimum_and_identity_file_range() {
        let second = PasswordParams::rfc9106_second();
        assert!(second.within_untrusted_caps() && second.meets_minimum());
        assert!(second.check_identity_file().is_ok());
        let light = PasswordParams::light();
        assert!(light.within_untrusted_caps() && !light.meets_minimum());
        assert!(matches!(
            light.check_identity_file(),
            Err(Error::Parameters(_))
        ));
        let first = PasswordParams::rfc9106_first();
        assert!(!first.within_untrusted_caps());
        assert!(first.check_configured().is_ok());
        assert!(first.check_identity_file().is_err());
        for p in [
            PasswordParams {
                m_cost: UNTRUSTED_MAX_MEMORY_KIB + 1,
                t_cost: 3,
                p_cost: 4,
            },
            PasswordParams {
                m_cost: MIN_MEMORY_KIB,
                t_cost: UNTRUSTED_MAX_PASSES + 1,
                p_cost: 4,
            },
            PasswordParams {
                m_cost: MIN_MEMORY_KIB,
                t_cost: 3,
                p_cost: UNTRUSTED_MAX_LANES + 1,
            },
            PasswordParams {
                m_cost: MIN_MEMORY_KIB - 1,
                t_cost: 3,
                p_cost: 4,
            },
            PasswordParams {
                m_cost: MIN_MEMORY_KIB,
                t_cost: 2,
                p_cost: 4,
            },
            PasswordParams {
                m_cost: MIN_MEMORY_KIB,
                t_cost: 3,
                p_cost: 3,
            },
        ] {
            assert!(p.check_identity_file().is_err(), "{p:?}");
        }
    }

    #[test]
    fn verify_caps_untrusted_parameters_and_flags_weak_hashes() {
        let store = PasswordStore {
            params: PasswordParams::light(),
            peppers: vec![Pepper {
                id: 1,
                bytes: Zeroizing::new([5u8; 32]),
            }],
        };
        let h = store.hash(b"pw").unwrap();
        let v = store.verify(b"pw", &h).unwrap();
        assert!(
            v.matches && v.needs_rehash,
            "light parameters are below the minimum"
        );
        // A crafted string with 2 GiB (within the configured sanity bound) is refused before
        // any hashing, because it is not the store's own parameter set.
        let crafted = "$argon2id$v=19$m=2097152,t=1,p=4,k=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(matches!(
            store.verify(b"pw", crafted),
            Err(Error::Parameters(_))
        ));
        let crafted = "$argon2id$v=19$m=8192,t=11,p=1,k=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(matches!(
            store.verify(b"pw", crafted),
            Err(Error::Parameters(_))
        ));
    }

    #[test]
    fn a_crafted_row_costs_at_most_twice_the_store_s_own_parameters() {
        let store = PasswordStore {
            params: PasswordParams::rfc9106_second(),
            peppers: vec![Pepper {
                id: 1,
                bytes: Zeroizing::new([5u8; 32]),
            }],
        };
        let row = |m: u32, t: u32, p: u32| {
            format!("$argon2id$v=19$m={m},t={t},p={p},k=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        };
        // A costly row: 1 GiB, 10 passes, 16 lanes (8.5 s and 1 GiB) is refused
        // before any hashing, as are single dimensions above twice the store's own.
        for (m, t, p) in [
            (1_048_576, 10, 16),
            (1_048_576, 3, 4),
            (131_073, 3, 4),
            (65_536, 7, 4),
            (65_536, 3, 9),
        ] {
            assert!(
                matches!(
                    store.verify(b"pw", &row(m, t, p)),
                    Err(Error::Parameters(_))
                ),
                "{m} {t} {p}"
            );
        }
        // Up to twice the store's own cost is computed (and does not match the dummy tag).
        let v = store.verify(b"pw", &row(65_536, 6, 4)).unwrap();
        assert!(!v.matches && v.needs_rehash);
    }

    #[test]
    fn rejects_malformed_and_oversized_hashes() {
        for s in [
            "",
            "$argon2id$v=19$m=8,t=1,p=1,k=1$AAAA$AAAA",
            "$argon2i$v=19$m=8192,t=1,p=1,k=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$m=8192,t=1,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$m=4000000000,t=1,p=1,k=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(Parsed::parse(s).is_err(), "accepted {s}");
        }
    }
}
