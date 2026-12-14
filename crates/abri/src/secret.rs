// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The secret strand: the 512-bit relationship secret, its relationship identifier and its
//! dual-control provisioning.
//!
//! The secret strand is the symmetric family of the weave. It is never sent over
//! public-key transport. Each relationship (one sender and one recipient mailbox) has its own
//! secret and a random 16-byte relationship identifier that is created with the secret, travels
//! in every wrap sealed under it, and lets the recipient pick the right secret when several
//! senders address the same mailbox. The identifier is a local handle: wraps never carry it.
//!
//! Every secret also carries its relationship root `R = dkdf_pair(s_0, relationship,
//! "ABRI-REL-ROOT-v1")`, derived once from the secret when it is created and left unchanged by
//! the ratchet. `R` keys the unlinkable wrap locator (a fresh tag per wrap, from which the
//! receiver finds the relationship and its epoch) and the storage secret from which blind index
//! keys derive (`SecretStrand::storage_secret`), so advancing the epoch changes neither.
//!
//! The secret is provisioned by splitting it into two components that two custodians carry or
//! enter separately ([`SecretStrand::split`] and [`SecretStrand::join`]); both custodians compare
//! the key check value ([`SecretStrand::check_value`]), which covers the relationship
//! identifier, the root and the secret, before the secret is activated.

use abri_core::zeroize::Zeroize;
use abri_core::{ct_eq, dkdf, dkdf_pair, KeyPair, SecretEncoder, Zeroizing};
use abri_envelope::{Ratchet, MAX_EPOCH_AHEAD};

use crate::epoch::{EpochCommit, RatchetWindow, MAX_COMMIT_STEP};

use crate::error::{Error, Result};

/// Length of a relationship identifier in bytes.
pub const RELATIONSHIP_LEN: usize = 16;
/// Length of a key check value in bytes.
pub const CHECK_VALUE_LEN: usize = 8;
/// Length of the share of a component: the secret pair and the root, 64 bytes each.
const SHARE_LEN: usize = 128;
/// Length of an encoded [`SecretComponent`]: relationship identifier, epoch and share.
pub const COMPONENT_LEN: usize = RELATIONSHIP_LEN + 8 + SHARE_LEN;
/// Length of [`SecretStrand::to_secret_bytes`]: relationship identifier, epoch, secret pair and
/// root.
pub const SECRET_LEN: usize = RELATIONSHIP_LEN + 8 + 64 + 64;

/// A relationship secret pair with its epoch, relationship identifier and relationship root. It
/// zeroizes on drop and never prints its bytes.
#[derive(Clone)]
pub struct SecretStrand {
    pair: KeyPair,
    root: KeyPair,
    epoch: u64,
    relationship: [u8; RELATIONSHIP_LEN],
    window: RatchetWindow,
}

impl core::fmt::Debug for SecretStrand {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretStrand")
            .field("relationship", &crate::hex(&self.relationship))
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// One of the two components of a secret strand under dual control.
///
/// The share alone reveals nothing about the secret: the first share is uniformly random and the
/// second is `secret || root` XOR the first. The relationship identifier and the epoch are public and
/// travel with each share, so that [`SecretStrand::join`] can check that both components belong
/// to the same relationship and epoch.
#[derive(Clone)]
pub struct SecretComponent {
    relationship: [u8; RELATIONSHIP_LEN],
    epoch: u64,
    share: Zeroizing<[u8; SHARE_LEN]>,
}

impl core::fmt::Debug for SecretComponent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SecretComponent")
            .field("relationship", &crate::hex(&self.relationship))
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl SecretComponent {
    /// Builds a component from its parts, then zeroizes the argument's copy of the share.
    pub fn from_parts(
        relationship: [u8; RELATIONSHIP_LEN],
        epoch: u64,
        mut share: [u8; SHARE_LEN],
    ) -> Self {
        let out = Self {
            relationship,
            epoch,
            share: Zeroizing::new(share),
        };
        share.zeroize();
        out
    }

    /// Returns the relationship identifier.
    pub fn relationship(&self) -> [u8; RELATIONSHIP_LEN] {
        self.relationship
    }

    /// Returns the epoch of the secret that the component belongs to.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns the encoding `relationship (16) || epoch (8, big endian) || share (128)`, in a
    /// zeroizing buffer.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut e = SecretEncoder::with_capacity(COMPONENT_LEN);
        for b in self.relationship {
            e.put_u8(b);
        }
        e.put_u64(self.epoch);
        for b in self.share.iter() {
            e.put_u8(*b);
        }
        e.finish()
    }

    /// Decodes the output of [`SecretComponent::to_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when the input is not exactly 152 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != COMPONENT_LEN {
            return Err(Error::Format("component length"));
        }
        let mut relationship = [0u8; RELATIONSHIP_LEN];
        relationship.copy_from_slice(&bytes[..RELATIONSHIP_LEN]);
        let mut epoch = [0u8; 8];
        epoch.copy_from_slice(&bytes[RELATIONSHIP_LEN..RELATIONSHIP_LEN + 8]);
        let mut share = Zeroizing::new([0u8; SHARE_LEN]);
        share.copy_from_slice(&bytes[RELATIONSHIP_LEN + 8..]);
        Ok(Self {
            relationship,
            epoch: u64::from_be_bytes(epoch),
            share,
        })
    }
}

impl SecretStrand {
    /// Draws a fresh secret and a fresh relationship identifier at epoch 0 from the operating
    /// system, and derives its relationship root.
    ///
    /// # Errors
    ///
    /// Returns an error when operating system randomness is unavailable.
    pub fn generate() -> Result<Self> {
        let mut relationship = [0u8; RELATIONSHIP_LEN];
        getrandom::fill(&mut relationship).map_err(|_| abri_core::Error::Random)?;
        Ok(Self::from_parts(relationship, KeyPair::random()?, 0))
    }

    /// Builds a secret from its relationship identifier, key pair and epoch, taking `pair` as the
    /// provisioning point: the relationship root is derived from it,
    /// `R = dkdf_pair(pair, relationship, "ABRI-REL-ROOT-v1")`. Both sides of a relationship must
    /// build it from the same material at the same epoch (or exchange the encoding of
    /// [`SecretStrand::to_secret_bytes`] or components, which carry the root).
    pub fn from_parts(relationship: [u8; RELATIONSHIP_LEN], pair: KeyPair, epoch: u64) -> Self {
        let root = dkdf_pair(&pair, &relationship, crate::labels::REL_ROOT);
        Self {
            pair,
            root,
            epoch,
            relationship,
            window: RatchetWindow::default(),
        }
    }

    /// Builds a secret from all its parts, the root included (identity files).
    pub(crate) fn from_parts_with_root(
        relationship: [u8; RELATIONSHIP_LEN],
        pair: KeyPair,
        root: KeyPair,
        epoch: u64,
    ) -> Self {
        Self {
            pair,
            root,
            epoch,
            relationship,
            window: RatchetWindow::default(),
        }
    }

    /// Returns the relationship identifier.
    pub fn relationship(&self) -> [u8; RELATIONSHIP_LEN] {
        self.relationship
    }

    /// Returns the epoch of the secret.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns the 64-byte encoding `k || h`, in a zeroizing buffer.
    pub fn to_bytes(&self) -> Zeroizing<[u8; 64]> {
        self.pair.to_bytes()
    }

    /// Returns the key check value: the first 8 bytes of
    /// `dkdf(secret, relationship || root, "ABRI-SECRET-KCV-v1")`, with the root as its 64-byte
    /// encoding `k || h`. Both custodians and both sites compare it before the secret is
    /// activated, and it confirms the relationship identifier with the secret; it reveals
    /// nothing useful about the secret or the root while either derivation construction is a
    /// PRF. It changes with the epoch.
    pub fn check_value(&self) -> [u8; CHECK_VALUE_LEN] {
        let root = self.root.to_bytes();
        let mut input = Zeroizing::new([0u8; RELATIONSHIP_LEN + 64]);
        input[..RELATIONSHIP_LEN].copy_from_slice(&self.relationship);
        input[RELATIONSHIP_LEN..].copy_from_slice(&root[..]);
        let full = dkdf(&self.pair, &input[..], crate::labels::SECRET_KCV);
        let mut out = [0u8; CHECK_VALUE_LEN];
        out.copy_from_slice(&full[..CHECK_VALUE_LEN]);
        out
    }

    /// Returns the key check value as lower-case hexadecimal.
    pub fn check_value_hex(&self) -> String {
        crate::hex(&self.check_value())
    }

    pub(crate) fn pair(&self) -> &KeyPair {
        &self.pair
    }

    /// Returns the relationship root `R`, which keys the wrap locator.
    pub(crate) fn root(&self) -> &KeyPair {
        &self.root
    }

    /// Returns the epoch-independent storage secret `dkdf_pair(R, "", "ABRI-STORAGE-SECRET-v1")`,
    /// from which blind index keys derive ([`crate::fields::BlindIndexKey::for_column`]). It is
    /// the same at every epoch, so [`SecretStrand::advance`] never changes a blind index, and
    /// holding it does not let anyone derive any epoch secret.
    pub(crate) fn storage_secret(&self) -> KeyPair {
        dkdf_pair(&self.root, b"", crate::labels::STORAGE_SECRET)
    }

    /// Returns the secret of `target` epoch without changing this value.
    ///
    /// The ratchet is one way, so `target` must not be below the current epoch, and it moves at
    /// most `MAX_EPOCH_AHEAD` (64) epochs in one call; the distance is checked before any
    /// derivation. `context` is the recipient mailbox, so that both sides derive the same chain.
    ///
    /// # Errors
    ///
    /// Returns [`Error::EpochPassed`] when `target` is below the current epoch and
    /// [`Error::EpochTooFar`] when it is more than 64 epochs ahead.
    pub(crate) fn at_epoch(&self, target: u64, context: &[u8]) -> Result<KeyPair> {
        if target < self.epoch {
            return Err(Error::EpochPassed);
        }
        if target - self.epoch > MAX_EPOCH_AHEAD {
            return Err(Error::EpochTooFar);
        }
        if target == self.epoch {
            return Ok(self.pair.clone());
        }
        let mut r = Ratchet::new(self.pair.clone(), self.epoch);
        r.advance_to(target, context).map_err(|e| match e {
            abri_envelope::Error::EpochTooFar => Error::EpochTooFar,
            other => Error::Envelope(other),
        })?;
        Ok(r.secret().clone())
    }

    /// Sets how many earlier epochs this secret retains once epochs are committed
    /// ([`SecretStrand::commit_epoch`]), at most [`crate::MAX_EPOCH_BEHIND`], and the transit
    /// deadline in seconds after which an epoch outside that window is erased. Fewer retained
    /// epochs or a shorter deadline is a weaker setting.
    pub fn with_retention(mut self, keep: usize, transit_secs: u64) -> Self {
        self.window.configure(keep, transit_secs);
        self
    }

    /// Returns the secret of an earlier `epoch` that the window still holds at `now`.
    pub(crate) fn retained_at(&self, epoch: u64, now: u64) -> Option<&KeyPair> {
        self.window.get(epoch, self.epoch, now)
    }

    /// The window state that an identity file persists, so that a restart keeps the retained
    /// epochs and their transit deadlines.
    pub(crate) fn window_state(&self) -> crate::epoch::WindowState {
        self.window.export()
    }

    /// Restores a window persisted by [`SecretStrand::window_state`].
    pub(crate) fn with_window_state(mut self, state: crate::epoch::WindowState) -> Self {
        self.window = RatchetWindow::import(state);
        self
    }

    /// The earlier epochs currently retained, oldest first.
    pub fn retained_epochs(&self) -> Vec<u64> {
        self.window.epochs()
    }

    /// Commits the epoch of an envelope that has just opened, at local time `now`: the committed
    /// epoch advances toward `opened` by at most [`MAX_COMMIT_STEP`], at most once per
    /// [`crate::MIN_COMMIT_INTERVAL_SECS`], and every epoch that it leaves is retained for the
    /// window; an epoch is erased only when outside the window and past its transit deadline.
    ///
    /// # Errors
    ///
    /// Returns [`Error::EpochTooFar`] when `opened` is more than 64 epochs ahead.
    pub fn commit_epoch(&mut self, opened: u64, context: &[u8], now: u64) -> Result<EpochCommit> {
        if opened <= self.epoch {
            self.window.prune(self.epoch, now);
            return Ok(EpochCommit::Unchanged);
        }
        if opened - self.epoch > MAX_EPOCH_AHEAD {
            return Err(Error::EpochTooFar);
        }
        if !self.window.may_commit(now) {
            return Ok(EpochCommit::Deferred);
        }
        let from = self.epoch;
        let target = from + (opened - from).min(MAX_COMMIT_STEP);
        while self.epoch < target {
            let next = self.epoch + 1;
            let pair = self.at_epoch(next, context)?;
            let old = core::mem::replace(&mut self.pair, pair);
            self.window.push(self.epoch, old, now);
            self.epoch = next;
        }
        self.window.committed_at(now);
        self.window.prune(self.epoch, now);
        Ok(EpochCommit::Committed {
            from,
            to: self.epoch,
            behind: opened - self.epoch,
        })
    }

    /// Advances the secret by one epoch. The old secret is destroyed, so data sealed under it can
    /// no longer be opened with this value (re-wrap it first). `context` is the recipient
    /// mailbox.
    ///
    /// # Errors
    ///
    /// Returns an error when the epoch counter would overflow.
    pub fn advance(&mut self, context: &[u8]) -> Result<()> {
        let next = self
            .epoch
            .checked_add(1)
            .ok_or(Error::InvalidArgument("epoch overflow"))?;
        self.pair = self.at_epoch(next, context)?;
        self.epoch = next;
        // An operator step erases every retained epoch (Proposition 6).
        self.window.clear();
        Ok(())
    }

    /// Splits the secret into two components for dual control. Show [`SecretStrand::check_value`]
    /// to both custodians along with their components.
    ///
    /// # Errors
    ///
    /// Returns an error when operating system randomness is unavailable.
    pub fn split(&self) -> Result<(SecretComponent, SecretComponent)> {
        let mut mask = Zeroizing::new([0u8; SHARE_LEN]);
        getrandom::fill(&mut mask[..]).map_err(|_| abri_core::Error::Random)?;
        let pair = self.pair.to_bytes();
        let root = self.root.to_bytes();
        let mut second = Zeroizing::new([0u8; SHARE_LEN]);
        for i in 0..64 {
            second[i] = pair[i] ^ mask[i];
            second[64 + i] = root[i] ^ mask[64 + i];
        }
        Ok((
            SecretComponent {
                relationship: self.relationship,
                epoch: self.epoch,
                share: mask,
            },
            SecretComponent {
                relationship: self.relationship,
                epoch: self.epoch,
                share: second,
            },
        ))
    }

    /// Joins two components into the secret and checks the result against the key check value
    /// that was shown to the custodians when the secret was split.
    ///
    /// # Errors
    ///
    /// Returns [`Error::KeyCheckValue`] when the components name different relationships or
    /// epochs, or when the joined secret does not match `expected_check_value` (a mistyped or
    /// tampered component).
    pub fn join(
        a: &SecretComponent,
        b: &SecretComponent,
        expected_check_value: &[u8; CHECK_VALUE_LEN],
    ) -> Result<Self> {
        if a.relationship != b.relationship || a.epoch != b.epoch {
            return Err(Error::KeyCheckValue);
        }
        let mut pair = Zeroizing::new([0u8; 64]);
        let mut root = Zeroizing::new([0u8; 64]);
        for i in 0..64 {
            pair[i] = a.share[i] ^ b.share[i];
            root[i] = a.share[64 + i] ^ b.share[64 + i];
        }
        let joined = Self {
            pair: KeyPair::from_bytes(*pair),
            root: KeyPair::from_bytes(*root),
            epoch: a.epoch,
            relationship: a.relationship,
            window: RatchetWindow::default(),
        };
        if !ct_eq(&joined.check_value(), expected_check_value) {
            return Err(Error::KeyCheckValue);
        }
        Ok(joined)
    }

    /// Encodes the secret (the portable exchange format, which carries no retained-epoch window;
    /// a key store persists the window next to it, see [`crate::KeyStore`]): `relationship (16) || epoch (8, big endian) || k || h (64) || root
    /// (64)`, 152 bytes in a zeroizing buffer.
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut e = SecretEncoder::with_capacity(SECRET_LEN);
        for b in self.relationship {
            e.put_u8(b);
        }
        e.put_u64(self.epoch);
        for b in self.pair.to_bytes().iter() {
            e.put_u8(*b);
        }
        for b in self.root.to_bytes().iter() {
            e.put_u8(*b);
        }
        e.finish()
    }

    /// Decodes the output of [`SecretStrand::to_secret_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when the input is not exactly 152 bytes.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SECRET_LEN {
            return Err(Error::Format("secret length"));
        }
        let mut relationship = [0u8; RELATIONSHIP_LEN];
        relationship.copy_from_slice(&bytes[..RELATIONSHIP_LEN]);
        let mut epoch = [0u8; 8];
        epoch.copy_from_slice(&bytes[RELATIONSHIP_LEN..RELATIONSHIP_LEN + 8]);
        let mut pair = Zeroizing::new([0u8; 64]);
        pair.copy_from_slice(&bytes[RELATIONSHIP_LEN + 8..RELATIONSHIP_LEN + 8 + 64]);
        let mut root = Zeroizing::new([0u8; 64]);
        root.copy_from_slice(&bytes[RELATIONSHIP_LEN + 8 + 64..]);
        Ok(Self {
            pair: KeyPair::from_bytes(*pair),
            root: KeyPair::from_bytes(*root),
            epoch: u64::from_be_bytes(epoch),
            relationship,
            window: RatchetWindow::default(),
        })
    }
}

/// An independently provisioned pad secret (R2): the 512-bit secret from which the pad key of a
/// secret-masked data key derives, for a sender and the receivers that hold the same secret at
/// the same pad epoch. Unlike the relationship secret, it is never an input of any weave, so a
/// hop that re-wraps a record (and holds only the relationship secret of its own hop) cannot
/// unmask the data key, while the end recipient that shares the pad secret can, whatever
/// relationship the record reached it through. It zeroizes on drop and never prints its bytes.
///
/// The pad epoch names the secret: an identity holds at most one pad secret per epoch value, and
/// the wrap prefix carries the epoch, so a receiver picks the secret by it. Pad secrets are
/// provisioned out of band, with the same dual-control ceremony as relationship secrets.
#[derive(Clone)]
pub struct PadSecret {
    epoch: u64,
    key: KeyPair,
}

impl core::fmt::Debug for PadSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PadSecret")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl PadSecret {
    /// Draws a fresh pad secret from the operating system for the pad epoch `epoch`.
    ///
    /// # Errors
    ///
    /// Returns an error when operating system randomness is unavailable.
    pub fn generate(epoch: u64) -> Result<Self> {
        Ok(Self {
            epoch,
            key: KeyPair::random()?,
        })
    }

    /// Builds a pad secret from its epoch and key pair.
    pub fn from_parts(epoch: u64, key: KeyPair) -> Self {
        Self { epoch, key }
    }

    /// Returns the pad epoch, which names this secret.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(crate) fn key(&self) -> &KeyPair {
        &self.key
    }

    /// Encodes the pad secret: `epoch (8, big endian) || k || h (64)`, 72 bytes in a zeroizing
    /// buffer.
    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut e = SecretEncoder::with_capacity(72);
        e.put_u64(self.epoch);
        for b in self.key.to_bytes().iter() {
            e.put_u8(*b);
        }
        e.finish()
    }

    /// Decodes the output of [`PadSecret::to_secret_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Format`] when the input is not exactly 72 bytes.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 72 {
            return Err(Error::Format("pad secret length"));
        }
        let mut epoch = [0u8; 8];
        epoch.copy_from_slice(&bytes[..8]);
        let mut pair = Zeroizing::new([0u8; 64]);
        pair.copy_from_slice(&bytes[8..]);
        Ok(Self {
            epoch: u64::from_be_bytes(epoch),
            key: KeyPair::from_bytes(*pair),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_join_keep_the_relationship_and_check_the_value() {
        let s = SecretStrand::generate().unwrap();
        let kcv = s.check_value();
        let (a, b) = s.split().unwrap();
        assert_eq!(a.relationship(), s.relationship());
        assert_eq!(b.epoch(), 0);
        let j = SecretStrand::join(&a, &b, &kcv).unwrap();
        assert_eq!(&j.to_bytes()[..], &s.to_bytes()[..]);
        assert_eq!(j.relationship(), s.relationship());
        // A mistyped share, a wrong check value or components of different relationships fail.
        let mut raw = b.to_bytes();
        raw[30] ^= 1;
        let bad = SecretComponent::from_bytes(&raw).unwrap();
        assert_eq!(
            SecretStrand::join(&a, &bad, &kcv).unwrap_err(),
            Error::KeyCheckValue
        );
        assert_eq!(
            SecretStrand::join(&a, &b, &[0u8; 8]).unwrap_err(),
            Error::KeyCheckValue
        );
        let (c, _) = SecretStrand::generate().unwrap().split().unwrap();
        assert_eq!(
            SecretStrand::join(&a, &c, &kcv).unwrap_err(),
            Error::KeyCheckValue
        );
        let moved = SecretComponent::from_parts(a.relationship(), 1, [0u8; SHARE_LEN]);
        assert_eq!(
            SecretStrand::join(&moved, &b, &kcv).unwrap_err(),
            Error::KeyCheckValue
        );
        assert_eq!(
            SecretComponent::from_bytes(&a.to_bytes())
                .unwrap()
                .to_bytes()[..],
            a.to_bytes()[..]
        );
        assert!(SecretComponent::from_bytes(&[0u8; COMPONENT_LEN - 1]).is_err());
        // A tampered root share also fails the check value.
        let mut raw = b.to_bytes();
        raw[RELATIONSHIP_LEN + 8 + 100] ^= 1;
        let bad_root = SecretComponent::from_bytes(&raw).unwrap();
        assert_eq!(
            SecretStrand::join(&a, &bad_root, &kcv).unwrap_err(),
            Error::KeyCheckValue
        );
    }

    #[test]
    fn root_and_storage_secret_survive_the_ratchet() {
        let s = SecretStrand::generate().unwrap();
        let mut t = s.clone();
        t.advance(b"m").unwrap();
        assert_eq!(&t.root().to_bytes()[..], &s.root().to_bytes()[..]);
        assert_eq!(
            &t.storage_secret().to_bytes()[..],
            &s.storage_secret().to_bytes()[..]
        );
        assert_ne!(&t.storage_secret().to_bytes()[..], &s.pair().to_bytes()[..]);
        let back = SecretStrand::from_secret_bytes(&t.to_secret_bytes()).unwrap();
        assert_eq!(&back.root().to_bytes()[..], &s.root().to_bytes()[..]);
        assert_eq!(back.check_value(), t.check_value());
    }

    #[test]
    fn check_value_is_the_kcv_derivation_and_changes_with_the_secret() {
        let s = SecretStrand::generate().unwrap();
        let mut input = s.relationship().to_vec();
        input.extend_from_slice(&s.root().to_bytes()[..]);
        let full = dkdf(s.pair(), &input, crate::labels::SECRET_KCV);
        assert_eq!(s.check_value()[..], full[..8]);
        let mut t = s.clone();
        t.advance(b"m").unwrap();
        assert_ne!(t.check_value(), s.check_value());
        assert_eq!(s.check_value_hex().len(), 16);
    }

    #[test]
    fn epoch_distance_is_bounded_before_any_derivation() {
        let s = SecretStrand::from_parts([1; 16], KeyPair::random().unwrap(), 5);
        assert_eq!(s.at_epoch(4, b"m").unwrap_err(), Error::EpochPassed);
        assert_eq!(s.at_epoch(u64::MAX, b"m").unwrap_err(), Error::EpochTooFar);
        assert_eq!(s.at_epoch(5 + 65, b"m").unwrap_err(), Error::EpochTooFar);
        assert!(s.at_epoch(5 + 64, b"m").is_ok());
        assert_eq!(
            &s.at_epoch(5, b"m").unwrap().to_bytes()[..],
            &s.to_bytes()[..]
        );
    }

    #[test]
    fn secret_bytes_round_trip() {
        let s = SecretStrand::generate().unwrap();
        let back = SecretStrand::from_secret_bytes(&s.to_secret_bytes()).unwrap();
        assert_eq!(&back.to_bytes()[..], &s.to_bytes()[..]);
        assert_eq!(back.relationship(), s.relationship());
        assert!(SecretStrand::from_secret_bytes(&[0u8; SECRET_LEN - 1]).is_err());
        assert!(!format!("{s:?}").contains(&crate::hex(&s.to_bytes()[..8])));
    }
}
