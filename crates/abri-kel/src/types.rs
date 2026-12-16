// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Basic value types: lifeboat positions, chains and dual commitments, family lists,
//! controller identifiers, the witness set and its cadence, delegation and bundle kinds, all
//! with strict canonical encodings.

use abri_core::enc::{Decoder, Encoder};
use abri_core::{ct_eq, AlgId, AlgKind, Error as CoreError, Family};
use abri_sig::prehash::{sha3_512, sha512};

use crate::error::{KelError, Result};

/// Length of every dual digest in this crate (event, checkpoint and controller digests).
pub const DIGEST_LEN: usize = 64;

/// Length of a lifeboat commitment `C = SHA3-512(X) || SHA-512(X)`.
pub const COMMITMENT_LEN: usize = 128;

/// Length of the random salt inside a lifeboat encoding `X`.
pub const SALT_LEN: usize = 32;

/// Largest number of component algorithms in a family list.
pub const MAX_FAMILIES: usize = 8;

/// Largest number of witnesses in a witness set, and therefore the largest number of
/// cosignatures a checkpoint certificate can carry. Policy value: far above any practical
/// `3f + 1`; decoders refuse larger counts before reading the elements.
pub const MAX_WITNESSES: usize = 1024;

/// Clock tolerance of an honest witness: it cosigns only a time within this many seconds of
/// its own clock.
pub const CLOCK_TOLERANCE_SECS: u64 = 5;

/// Smallest reserve delay `D` accepted at inception, in certified checkpoints.
pub const MIN_RESERVE_DELAY: u32 = 2;

/// Default floor of the certified advisory-issuer set: an issuer revocation that would leave
/// fewer issuers in force than this waits out the reserve delay (and any escape cancels it).
pub const DEFAULT_ISSUER_FLOOR: usize = 3;

/// A lifeboat position. The derived order compares `generation` first, then `index`.
///
/// Positions are allocated deterministically (see [`escape_positions`]): the inception
/// publishes `(0, 0)` and `(0, 1)`; a primary escape at generation `g` publishes `(g + 1, 0)`
/// and `(g + 1, 1)`; a reserve escape at generation `g` publishes `(g + 1, 2)` and
/// `(g + 1, 3)`. Any other value is rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Position {
    /// Generation id: the number of escapes that had taken effect when the lifeboat was
    /// committed.
    pub generation: u32,
    /// Index within the generation (0 to 3).
    pub index: u32,
}

impl Position {
    /// Creates a position.
    pub const fn new(generation: u32, index: u32) -> Self {
        Self { generation, index }
    }

    pub(crate) fn encode(&self, e: &mut Encoder) {
        e.put_u32(self.generation).put_u32(self.index);
    }

    pub(crate) fn decode(d: &mut Decoder<'_>) -> core::result::Result<Self, CoreError> {
        Ok(Self {
            generation: d.get_u32()?,
            index: d.get_u32()?,
        })
    }
}

/// Positions of the primary and reserve lifeboats committed at inception.
pub const INCEPTION_POSITIONS: (Position, Position) = (Position::new(0, 0), Position::new(0, 1));

/// The positions that an escape through `chain` at `generation` must publish: the next
/// primary and the next reserve lifeboat. The result depends only on its arguments, so a
/// lifeboat ceremony can fix them long before the escape.
///
/// # Errors
///
/// [`KelError::Exhausted`] when `generation` is `u32::MAX`.
pub fn escape_positions(chain: Chain, generation: u32) -> Result<(Position, Position)> {
    let g = generation
        .checked_add(1)
        .ok_or(KelError::Exhausted("generation"))?;
    Ok(match chain {
        Chain::Primary => (Position::new(g, 0), Position::new(g, 1)),
        Chain::Reserve => (Position::new(g, 2), Position::new(g, 3)),
    })
}

/// The two lifeboat chains.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Chain {
    /// The primary chain: its escape takes effect at once.
    Primary,
    /// The reserve chain: its escape takes effect only after the reserve delay.
    Reserve,
}

impl Chain {
    /// Wire code.
    pub const fn code(self) -> u8 {
        match self {
            Chain::Primary => 1,
            Chain::Reserve => 2,
        }
    }

    pub(crate) fn from_code(c: u8) -> core::result::Result<Self, CoreError> {
        match c {
            1 => Ok(Chain::Primary),
            2 => Ok(Chain::Reserve),
            _ => Err(CoreError::NonCanonical("unknown lifeboat chain")),
        }
    }
}

/// A dual lifeboat commitment `C = SHA3-512(X) || SHA-512(X)`. Both halves are always
/// computed and compared, so finding a second preimage of `C` needs second preimages under
/// both SHA3-512 and SHA-512.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Commitment(pub [u8; COMMITMENT_LEN]);

impl Commitment {
    /// Commits to the lifeboat encoding `x`.
    pub fn of(x: &[u8]) -> Self {
        let mut c = [0u8; COMMITMENT_LEN];
        c[..64].copy_from_slice(&sha3_512(x));
        c[64..].copy_from_slice(&sha512(x));
        Self(c)
    }

    /// Returns true when `x` matches both halves (each compared in constant time; neither
    /// comparison short-circuits the other).
    pub fn matches(&self, x: &[u8]) -> bool {
        let other = Commitment::of(x);
        let sha3_ok = ct_eq(&other.0[..64], &self.0[..64]);
        let sha2_ok = ct_eq(&other.0[64..], &self.0[64..]);
        sha3_ok & sha2_ok
    }

    pub(crate) fn encode(&self, e: &mut Encoder) {
        e.put_bytes(&self.0);
    }

    pub(crate) fn decode(d: &mut Decoder<'_>) -> core::result::Result<Self, CoreError> {
        Ok(Self(d.get_array::<COMMITMENT_LEN>()?))
    }
}

impl core::fmt::Debug for Commitment {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Commitment(")?;
        for b in &self.0[..8] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "..)")
    }
}

/// The component algorithms of a successor authority key, in the scheme's encoding order.
pub type FamilyList = Vec<AlgId>;

/// Checks a family list: one to [`MAX_FAMILIES`] distinct signature algorithms, none of them
/// LMS (the LMS key is a separate field of the lifeboat), and at least one from the hash-based
/// family (the diversity rule).
///
/// # Errors
///
/// [`KelError::NotDiverse`] naming the rule that fails.
pub fn check_families(families: &[AlgId]) -> Result<()> {
    if families.is_empty() || families.len() > MAX_FAMILIES {
        return Err(KelError::NotDiverse(
            "family list must hold 1 to 8 algorithms",
        ));
    }
    for (i, a) in families.iter().enumerate() {
        if a.kind() != AlgKind::Signature || *a == AlgId::LmsSha256M32H5 {
            return Err(KelError::NotDiverse(
                "family list holds a non-signature algorithm or LMS",
            ));
        }
        if families[..i].contains(a) {
            return Err(KelError::NotDiverse("family list repeats an algorithm"));
        }
    }
    if !families.iter().any(|a| a.family() == Family::HashBased) {
        return Err(KelError::NotDiverse(
            "successor key has no hash-based component",
        ));
    }
    Ok(())
}

/// Writes a family list: a one-byte count and the two-byte algorithm codes.
///
/// # Panics
///
/// Panics when the list holds more than 255 algorithms; every list that a log accepts holds
/// at most [`MAX_FAMILIES`].
pub(crate) fn put_families(e: &mut Encoder, families: &[AlgId]) {
    e.put_u8(u8::try_from(families.len()).expect("a family list holds at most 255 algorithms"));
    for a in families {
        e.put_u16(a.code());
    }
}

pub(crate) fn get_families(d: &mut Decoder<'_>) -> core::result::Result<FamilyList, CoreError> {
    let n = usize::from(d.get_u8()?);
    if n > MAX_FAMILIES {
        return Err(CoreError::NonCanonical("family list too long"));
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(
            AlgId::from_code(d.get_u16()?)
                .ok_or(CoreError::NonCanonical("unknown algorithm code"))?,
        );
    }
    Ok(out)
}

/// A commitment published at a position, with the family list of the committed successor
/// key so that verifiers apply the diversity rule when the commitment is published.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LifeboatCommit {
    /// Where the lifeboat sits.
    pub position: Position,
    /// Component algorithms of the committed successor authority key.
    pub families: FamilyList,
    /// Commitment to the lifeboat encoding `X`.
    pub commitment: Commitment,
}

impl LifeboatCommit {
    /// Canonical encoding.
    ///
    /// # Panics
    ///
    /// Panics when the family list holds more than 255 algorithms (no accepted list does).
    pub fn encode_into(&self, e: &mut Encoder) {
        self.position.encode(e);
        put_families(e, &self.families);
        self.commitment.encode(e);
    }

    pub(crate) fn decode(d: &mut Decoder<'_>) -> core::result::Result<Self, CoreError> {
        Ok(Self {
            position: Position::decode(d)?,
            families: get_families(d)?,
            commitment: Commitment::decode(d)?,
        })
    }

    /// Length of the canonical encoding.
    pub fn encoded_len(&self) -> usize {
        let mut e = Encoder::new();
        self.encode_into(&mut e);
        e.len()
    }
}

/// Identifier of a controller: the dual digest of its inception event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ControllerId(pub [u8; DIGEST_LEN]);

impl ControllerId {
    /// The all-zero value carried by the inception event itself and by the lifeboats it
    /// commits (whose encodings precede the identifier; the identifier binds them instead,
    /// because it is the digest of the inception event that contains their commitments).
    pub const ZERO: ControllerId = ControllerId([0u8; DIGEST_LEN]);
}

/// What a delegation grants.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DelegationKind {
    /// A delegate key acting for the controller within a scope.
    Delegate,
    /// A key that may issue policy advisories.
    AdvisoryIssuer,
}

impl DelegationKind {
    pub(crate) fn code(self) -> u8 {
        match self {
            DelegationKind::Delegate => 1,
            DelegationKind::AdvisoryIssuer => 2,
        }
    }

    pub(crate) fn from_code(c: u8) -> core::result::Result<Self, CoreError> {
        match c {
            1 => Ok(DelegationKind::Delegate),
            2 => Ok(DelegationKind::AdvisoryIssuer),
            _ => Err(CoreError::NonCanonical("unknown delegation kind")),
        }
    }
}

/// What a certified bundle contains.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BundleKind {
    /// A recipient bundle: strand encapsulation keys (and standby keys) that senders seal to,
    /// with the recipient's operational verifying key.
    Recipient,
    /// A bundle of operational signing (verifying) keys only.
    Signing,
}

impl BundleKind {
    pub(crate) fn code(self) -> u8 {
        match self {
            BundleKind::Recipient => 1,
            BundleKind::Signing => 2,
        }
    }

    pub(crate) fn from_code(c: u8) -> core::result::Result<Self, CoreError> {
        match c {
            1 => Ok(BundleKind::Recipient),
            2 => Ok(BundleKind::Signing),
            _ => Err(CoreError::NonCanonical("unknown bundle kind")),
        }
    }
}

/// Witness cadence fixed at inception: the period `P` between consecutive certified
/// checkpoints and the validity `V` of every checkpoint, with `0 < P < V`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Cadence {
    /// Witness period `P` in seconds: an honest witness cosigns checkpoint `n + 1` only at
    /// least `P` after its cosignature of `n`, and verifiers reject a certified time less than
    /// `P` after the previous one.
    pub period_secs: u64,
    /// Checkpoint validity `V` in seconds: every checkpoint body carries exactly this value.
    pub validity_secs: u64,
}

impl Cadence {
    /// Checks `0 < P < V`.
    ///
    /// # Errors
    ///
    /// [`KelError::InvalidInception`] otherwise.
    pub fn validate(&self) -> Result<()> {
        if self.period_secs == 0 {
            return Err(KelError::InvalidInception(
                "witness period must be positive",
            ));
        }
        if self.validity_secs <= self.period_secs {
            return Err(KelError::InvalidInception(
                "checkpoint validity must exceed the witness period",
            ));
        }
        Ok(())
    }

    pub(crate) fn encode(&self, e: &mut Encoder) {
        e.put_u64(self.period_secs).put_u64(self.validity_secs);
    }

    pub(crate) fn decode(d: &mut Decoder<'_>) -> core::result::Result<Self, CoreError> {
        Ok(Self {
            period_secs: d.get_u64()?,
            validity_secs: d.get_u64()?,
        })
    }
}

/// The witness set of a controller: `W = 3f + 1` distinct verifying keys, certification by
/// `w = 2f + 1` cosignatures, and the permitted skew of cosigner clocks.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WitnessConfig {
    /// Number of faulty witnesses tolerated.
    pub f: u32,
    /// Largest permitted distance, in seconds, between a cosigner time and the median.
    pub max_skew_secs: u64,
    /// Verifying keys of the `3f + 1` witnesses, indexed from zero.
    pub keys: Vec<Vec<u8>>,
}

impl WitnessConfig {
    /// Number of witnesses `W = 3f + 1`.
    pub fn witness_count(&self) -> usize {
        self.keys.len()
    }

    /// Quorum `w = 2f + 1` (saturating, so that an unvalidated set cannot overflow).
    pub fn quorum(&self) -> usize {
        (self.f as usize).saturating_mul(2).saturating_add(1)
    }

    /// Checks that the set has exactly `3f + 1` non-empty, pairwise distinct keys.
    ///
    /// # Errors
    ///
    /// [`KelError::InvalidWitnessSet`] naming the rule that fails.
    pub fn validate(&self) -> Result<()> {
        if self.keys.len() > MAX_WITNESSES {
            return Err(KelError::InvalidWitnessSet("too many witnesses"));
        }
        let expected = 3usize
            .checked_mul(self.f as usize)
            .and_then(|v| v.checked_add(1))
            .ok_or(KelError::InvalidWitnessSet("f too large"))?;
        if self.keys.len() != expected {
            return Err(KelError::InvalidWitnessSet("witness count is not 3f + 1"));
        }
        if self.keys.iter().any(|k| k.is_empty()) {
            return Err(KelError::InvalidWitnessSet("empty witness key"));
        }
        let mut sorted: Vec<&Vec<u8>> = self.keys.iter().collect();
        sorted.sort();
        if sorted.windows(2).any(|w| w[0] == w[1]) {
            return Err(KelError::InvalidWitnessSet("duplicate witness key"));
        }
        Ok(())
    }

    pub(crate) fn encode(&self, e: &mut Encoder) {
        e.put_u32(self.f).put_u64(self.max_skew_secs);
        e.put_u32(u32::try_from(self.keys.len()).expect("witness count fits u32"));
        for k in &self.keys {
            e.put_bytes(k);
        }
    }

    pub(crate) fn decode(d: &mut Decoder<'_>) -> core::result::Result<Self, CoreError> {
        let f = d.get_u32()?;
        let max_skew_secs = d.get_u64()?;
        let n = d.get_u32()? as usize;
        if n > MAX_WITNESSES {
            return Err(CoreError::NonCanonical("witness list too long"));
        }
        let mut keys = Vec::with_capacity(n);
        for _ in 0..n {
            keys.push(d.get_bytes()?.to_vec());
        }
        Ok(Self {
            f,
            max_skew_secs,
            keys,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positions_order_by_generation_then_index() {
        let a = Position::new(0, 9);
        let b = Position::new(1, 0);
        let c = Position::new(1, 1);
        assert!(a < b && b < c);
        let mut v = vec![c, a, Position::new(0, 2), b];
        v.sort();
        assert_eq!(v, vec![Position::new(0, 2), a, b, c]);
        assert_eq!(a.max(b), b);
    }

    #[test]
    fn escape_positions_are_deterministic_and_checked() {
        assert_eq!(
            escape_positions(Chain::Primary, 0).unwrap(),
            (Position::new(1, 0), Position::new(1, 1))
        );
        assert_eq!(
            escape_positions(Chain::Reserve, 0).unwrap(),
            (Position::new(1, 2), Position::new(1, 3))
        );
        assert_eq!(
            escape_positions(Chain::Primary, u32::MAX - 1).unwrap().1,
            Position::new(u32::MAX, 1)
        );
        assert_eq!(
            escape_positions(Chain::Reserve, u32::MAX),
            Err(KelError::Exhausted("generation"))
        );
    }

    #[test]
    fn commitments_bind_both_halves() {
        let x = b"lifeboat encoding";
        let c = Commitment::of(x);
        assert_eq!(&c.0[..64], &abri_sig::prehash::sha3_512(x));
        assert_eq!(&c.0[64..], &abri_sig::prehash::sha512(x));
        assert!(c.matches(x));
        assert!(!c.matches(b"lifeboat encodinh"));
        // Either half alone is not enough.
        let mut only_sha3 = c;
        only_sha3.0[100] ^= 1;
        assert!(!only_sha3.matches(x));
        let mut only_sha2 = c;
        only_sha2.0[3] ^= 1;
        assert!(!only_sha2.matches(x));
        assert!(format!("{c:?}").starts_with("Commitment("));
    }

    #[test]
    fn family_lists_follow_the_diversity_rule() {
        use AlgId::*;
        assert!(check_families(&[MlDsa65, SlhDsaShake128s, EcdsaP384]).is_ok());
        assert!(check_families(&[SlhDsaSha2_128s]).is_ok());
        for bad in [
            vec![],
            vec![MlDsa65, EcdsaP384],
            vec![MlDsa65, LmsSha256M32H5],
            vec![MlKem768, SlhDsaSha2_128s],
            vec![SlhDsaSha2_128s, SlhDsaSha2_128s],
            vec![SlhDsaSha2_128s; 9],
        ] {
            assert!(
                matches!(check_families(&bad), Err(KelError::NotDiverse(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn commit_round_trip_and_strictness() {
        let lc = LifeboatCommit {
            position: Position::new(3, 1),
            families: vec![AlgId::MlDsa65, AlgId::SlhDsaShake128s, AlgId::EcdsaP384],
            commitment: Commitment::of(b"k"),
        };
        let mut e = Encoder::new();
        lc.encode_into(&mut e);
        let bytes = e.finish();
        assert_eq!(bytes.len(), 8 + 1 + 6 + 4 + 128);
        assert_eq!(lc.encoded_len(), bytes.len());
        let back = abri_core::enc::decode_exact(&bytes, LifeboatCommit::decode).unwrap();
        assert_eq!(back, lc);
        let mut bad = bytes.clone();
        bad[9] = 0xff; // unknown algorithm code
        assert!(abri_core::enc::decode_exact(&bad, LifeboatCommit::decode).is_err());
        let mut long = bytes.clone();
        long.push(0);
        assert!(abri_core::enc::decode_exact(&long, LifeboatCommit::decode).is_err());
        let mut many = bytes;
        many[8] = 9;
        assert!(abri_core::enc::decode_exact(&many, LifeboatCommit::decode).is_err());
    }

    #[test]
    fn cadence_rules() {
        let ok = Cadence {
            period_secs: 60,
            validity_secs: 3_600,
        };
        assert!(ok.validate().is_ok());
        for (p, v) in [(0, 10), (10, 10), (11, 10)] {
            let c = Cadence {
                period_secs: p,
                validity_secs: v,
            };
            assert!(c.validate().is_err(), "{p} {v}");
        }
    }

    #[test]
    fn witness_config_rules() {
        let mk = |f: u32, n: usize| WitnessConfig {
            f,
            max_skew_secs: 5,
            keys: (0..n).map(|i| vec![i as u8 + 1]).collect(),
        };
        assert!(mk(1, 4).validate().is_ok());
        assert_eq!(mk(1, 4).quorum(), 3);
        assert_eq!(mk(2, 7).quorum(), 5);
        assert!(mk(1, 3).validate().is_err());
        assert!(mk(1, 5).validate().is_err());
        let mut c = mk(0, 1);
        c.keys[0].clear();
        assert!(c.validate().is_err());
        // One party listed several times does not form a quorum.
        let mut dup = mk(1, 4);
        dup.keys[3] = dup.keys[0].clone();
        assert_eq!(
            dup.validate(),
            Err(KelError::InvalidWitnessSet("duplicate witness key"))
        );
        let c = mk(1, 4);
        let mut e = Encoder::new();
        c.encode(&mut e);
        let bytes = e.finish();
        assert_eq!(
            abri_core::enc::decode_exact(&bytes, WitnessConfig::decode).unwrap(),
            c
        );
    }

    #[test]
    fn witness_and_cosignature_counts_are_capped() {
        // Decoder: an oversize count is refused as non-canonical before any element is read.
        let mut e = Encoder::new();
        e.put_u32(0).put_u64(0).put_u32(u32::MAX);
        let bytes = e.finish();
        assert_eq!(
            abri_core::enc::decode_exact(&bytes, WitnessConfig::decode),
            Err(CoreError::NonCanonical("witness list too long"))
        );
        // Checkpoint decoder: an empty body field then an oversize cosignature count.
        let mut e = Encoder::new();
        e.put_bytes(&[])
            .put_u32(u32::try_from(MAX_WITNESSES + 1).unwrap());
        let bytes = e.finish();
        assert_eq!(
            crate::checkpoint::Certificate::decode(&bytes),
            Err(KelError::Core(CoreError::NonCanonical(
                "too many cosignatures"
            )))
        );
        // Validate: a set larger than the cap is refused even when it is 3f + 1.
        let f = u32::try_from(MAX_WITNESSES / 3 + 1).unwrap();
        let n = 3 * f as usize + 1;
        let big = WitnessConfig {
            f,
            max_skew_secs: 0,
            keys: (0..n).map(|i| (i as u64).to_be_bytes().to_vec()).collect(),
        };
        assert_eq!(
            big.validate(),
            Err(KelError::InvalidWitnessSet("too many witnesses"))
        );
    }
}
