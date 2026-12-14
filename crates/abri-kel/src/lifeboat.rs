// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The lifeboat ceremony.
//!
//! A lifeboat is a successor authority key (a key of the log's [`KelScheme`], with a
//! hash-based component) together with a one-time LMS key, both generated offline and
//! committed in the log as `C = SHA3-512(X) || SHA-512(X)`. The ceremony has two steps, both
//! performed by the custodians:
//!
//! 1. [`LifeboatKeys::generate`] draws the successor key, the LMS key and the salt and yields
//!    the commitment to publish (in the inception event, or as the next commitment of an
//!    escape lifeboat sealed earlier);
//! 2. [`LifeboatKeys::seal`], once the commitments that the escape will publish exist, signs
//!    the escape statement `S` with the LMS key exactly once and destroys the LMS key,
//!    yielding a sealed [`Lifeboat`].
//!
//! The LMS seed never leaves the ceremony object: no API exports it or rebuilds a signing key
//! from it. A sealed lifeboat holds only the successor signing key and public data (the
//! encoding `X`, the next commitments and the LMS signature), so an escape that loses a race
//! is simply signed again by the successor key, with the same LMS signature.

use abri_core::{KeyPair, Zeroizing};
use abri_sig::{LmsOneTimeKey, SignatureScheme};

use crate::error::{KelError, Result};
use crate::event::{escape_statement, EscapeBody, Event, EventBody, LifeboatReveal, SignedEvent};
use crate::labels;
use crate::scheme::KelScheme;
use crate::types::{
    check_families, escape_positions, Chain, ControllerId, LifeboatCommit, Position,
    INCEPTION_POSITIONS, SALT_LEN,
};

/// Checks that `position` is a slot that a lifeboat of `chain` can occupy and that the
/// controller binding matches: the inception lifeboats sit at `(0, 0)` and `(0, 1)` and carry
/// [`ControllerId::ZERO`]; every later lifeboat sits at index 0 or 2 (primary) or 1 or 3
/// (reserve) of a positive generation and carries the controller identifier.
pub(crate) fn check_slot(controller: ControllerId, chain: Chain, position: Position) -> Result<()> {
    let ok_index = match (position.generation, chain) {
        (0, Chain::Primary) => position == INCEPTION_POSITIONS.0,
        (0, Chain::Reserve) => position == INCEPTION_POSITIONS.1,
        (_, Chain::Primary) => position.index == 0 || position.index == 2,
        (_, Chain::Reserve) => position.index == 1 || position.index == 3,
    };
    if !ok_index {
        return Err(KelError::UnexpectedPosition);
    }
    if (position.generation == 0) != (controller == ControllerId::ZERO) {
        return Err(KelError::InvalidEvent(
            "lifeboat controller binding does not match its generation",
        ));
    }
    Ok(())
}

/// The keys of a lifeboat after the first step of its ceremony: generated and committed, not
/// yet sealed. Sealing empties the object: the LMS key is destroyed by its single signature
/// and the successor key moves into the sealed [`Lifeboat`].
pub struct LifeboatKeys {
    reveal: LifeboatReveal,
    successor_sk: Option<Zeroizing<Vec<u8>>>,
    lms: Option<LmsOneTimeKey>,
}

impl LifeboatKeys {
    /// First ceremony step: generates the successor key with `scheme`, a one-time LMS key and
    /// a 32-byte salt for the lifeboat of `chain` at `position`. `controller` is
    /// [`ControllerId::ZERO`] for the two inception lifeboats and the controller identifier
    /// otherwise.
    ///
    /// # Errors
    ///
    /// [`KelError::NotDiverse`] when the scheme has no hash-based component,
    /// [`KelError::UnexpectedPosition`] or [`KelError::InvalidEvent`] for a slot that no
    /// lifeboat can occupy, and primitive failures.
    pub fn generate(
        scheme: &dyn KelScheme,
        controller: ControllerId,
        chain: Chain,
        position: Position,
    ) -> Result<Self> {
        let families = scheme.components();
        check_families(&families)?;
        check_slot(controller, chain, position)?;
        let (successor, successor_sk) = scheme.keygen()?;
        let lms = LmsOneTimeKey::generate()?;
        let lms_key = lms.verifying_key()?;
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&KeyPair::random()?.k);
        Ok(Self {
            reveal: LifeboatReveal {
                controller,
                chain,
                position,
                families,
                successor,
                lms_key,
                salt,
            },
            successor_sk: Some(successor_sk),
            lms: Some(lms),
        })
    }

    /// The lifeboat encoding `X` that the escape will reveal.
    pub fn reveal(&self) -> &LifeboatReveal {
        &self.reveal
    }

    /// The commitment to publish: position, family list and `C`.
    pub fn commit(&self) -> LifeboatCommit {
        self.reveal.commit()
    }

    /// True once [`LifeboatKeys::seal`] has consumed the keys.
    pub fn is_sealed(&self) -> bool {
        self.lms.is_none()
    }

    /// Second ceremony step: signs the escape statement
    /// `S = enc(KEL_ESCAPE, controller, chain, generation, index, digest2(successor),
    /// next_primary, next_reserve)` with the one-time LMS key, which the signature destroys,
    /// and returns the sealed lifeboat.
    ///
    /// # Errors
    ///
    /// Fails without changing anything when the keys are already sealed, when `controller` is
    /// zero or differs from the binding in `X`, when the next positions are not the allocated
    /// ones, or when a next family list fails the diversity rule. Fails after the LMS key is
    /// destroyed only when the LMS backend fails.
    pub fn seal(
        &mut self,
        controller: ControllerId,
        next_primary: LifeboatCommit,
        next_reserve: LifeboatCommit,
    ) -> Result<Lifeboat> {
        if self.is_sealed() {
            return Err(KelError::InvalidEvent("lifeboat already sealed"));
        }
        let r = &self.reveal;
        if controller == ControllerId::ZERO
            || (r.controller != ControllerId::ZERO && r.controller != controller)
        {
            return Err(KelError::WrongController);
        }
        let (p, q) = escape_positions(r.chain, r.position.generation)?;
        if next_primary.position != p || next_reserve.position != q {
            return Err(KelError::UnexpectedPosition);
        }
        check_families(&next_primary.families)?;
        check_families(&next_reserve.families)?;
        let statement = escape_statement(controller, r, &next_primary, &next_reserve);
        let lms = self.lms.take().expect("checked: not sealed");
        let successor_sk = self.successor_sk.take().expect("present until sealed");
        let lms_signature = lms.sign_once(&statement, b"")?;
        Ok(Lifeboat {
            controller,
            reveal: self.reveal.clone(),
            next_primary,
            next_reserve,
            lms_signature,
            successor_sk,
        })
    }
}

impl core::fmt::Debug for LifeboatKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LifeboatKeys")
            .field("chain", &self.reveal.chain)
            .field("position", &self.reveal.position)
            .finish_non_exhaustive()
    }
}

/// A sealed lifeboat: the encoding `X`, the next commitments, the ceremony LMS signature over
/// the escape statement, and the successor signing key.
pub struct Lifeboat {
    controller: ControllerId,
    reveal: LifeboatReveal,
    next_primary: LifeboatCommit,
    next_reserve: LifeboatCommit,
    lms_signature: Vec<u8>,
    successor_sk: Zeroizing<Vec<u8>>,
}

impl Lifeboat {
    /// The controller the escape statement names.
    pub fn controller(&self) -> ControllerId {
        self.controller
    }

    /// The lifeboat encoding `X`.
    pub fn reveal(&self) -> &LifeboatReveal {
        &self.reveal
    }

    /// The published commitment of this lifeboat.
    pub fn commit(&self) -> LifeboatCommit {
        self.reveal.commit()
    }

    /// Chain of the lifeboat.
    pub fn chain(&self) -> Chain {
        self.reveal.chain
    }

    /// Position of the lifeboat.
    pub fn position(&self) -> Position {
        self.reveal.position
    }

    /// Verifying key of the successor authority key.
    pub fn successor(&self) -> &[u8] {
        &self.reveal.successor
    }

    /// The next primary commitment fixed at the ceremony.
    pub fn next_primary(&self) -> &LifeboatCommit {
        &self.next_primary
    }

    /// The next reserve commitment fixed at the ceremony.
    pub fn next_reserve(&self) -> &LifeboatCommit {
        &self.next_reserve
    }

    /// The ceremony LMS signature over the escape statement.
    pub fn lms_signature(&self) -> &[u8] {
        &self.lms_signature
    }

    /// The body of the escape event, fixed at the ceremony.
    pub fn escape_body(&self) -> EscapeBody {
        EscapeBody {
            reveal: self.reveal.clone(),
            next_primary: self.next_primary.clone(),
            next_reserve: self.next_reserve.clone(),
        }
    }

    /// The escape event body of the right kind for this lifeboat's chain.
    pub fn escape_event_body(&self) -> EventBody {
        match self.reveal.chain {
            Chain::Primary => EventBody::PrimaryEscape(self.escape_body()),
            Chain::Reserve => EventBody::ReserveEscape(self.escape_body()),
        }
    }

    /// Signs an escape event (built with [`crate::Kel::next_event`] around
    /// [`Lifeboat::escape_event_body`]) with the successor key over the event digest, and
    /// attaches the ceremony LMS signature unchanged. Call it again for a new event after a
    /// competing event won a race: only the successor key signs again.
    ///
    /// # Errors
    ///
    /// [`KelError::InvalidEvent`] when the event is not this lifeboat's escape for its
    /// controller, and signing failures.
    pub fn sign_escape(&self, scheme: &dyn SignatureScheme, event: Event) -> Result<SignedEvent> {
        if event.controller != self.controller || event.body != self.escape_event_body() {
            return Err(KelError::InvalidEvent("not the escape of this lifeboat"));
        }
        let signature = scheme.sign(
            &self.successor_sk,
            &event.digest(),
            labels::POSSESSION.as_bytes(),
        )?;
        Ok(SignedEvent {
            event,
            signature,
            escape_signature: self.lms_signature.clone(),
        })
    }

    /// The successor signing key, which becomes the authority key when the escape takes
    /// effect.
    pub fn successor_signing_key(&self) -> &Zeroizing<Vec<u8>> {
        &self.successor_sk
    }

    /// Consumes the lifeboat and returns the successor signing key.
    pub fn into_successor_key(self) -> Zeroizing<Vec<u8>> {
        self.successor_sk
    }
}

impl core::fmt::Debug for Lifeboat {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Lifeboat")
            .field("chain", &self.reveal.chain)
            .field("position", &self.reveal.position)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots_and_bindings() {
        let c = ControllerId([1; 64]);
        let z = ControllerId::ZERO;
        assert!(check_slot(z, Chain::Primary, Position::new(0, 0)).is_ok());
        assert!(check_slot(z, Chain::Reserve, Position::new(0, 1)).is_ok());
        assert!(check_slot(c, Chain::Primary, Position::new(3, 2)).is_ok());
        assert!(check_slot(c, Chain::Reserve, Position::new(3, 3)).is_ok());
        assert_eq!(
            check_slot(z, Chain::Primary, Position::new(0, 1)),
            Err(KelError::UnexpectedPosition)
        );
        assert_eq!(
            check_slot(c, Chain::Reserve, Position::new(2, 2)),
            Err(KelError::UnexpectedPosition)
        );
        assert_eq!(
            check_slot(c, Chain::Primary, Position::new(2, u32::MAX)),
            Err(KelError::UnexpectedPosition)
        );
        assert!(check_slot(c, Chain::Primary, Position::new(0, 0)).is_err());
        assert!(check_slot(z, Chain::Primary, Position::new(1, 0)).is_err());
    }
}
