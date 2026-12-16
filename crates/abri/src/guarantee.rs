// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! What protects a sealed record, stated in the terms of the project's headline claim.
//!
//! The headline property is conditional: confidentiality survives the collapse of every
//! public-key family only for a wrap that carries the pairwise relationship secret. A wrap
//! without it (a first-contact wrap) rests on the public-key strands alone. [`Guarantee`] names
//! the two cases so that the sender, who makes the choice, is told which one it got
//! ([`crate::Engine::seal_detailed`]) and the receiver can read it back
//! ([`crate::Opened::guarantee`]).

use abri_core::AlgId;

/// What protects a sealed record, stated in the terms the project's headline claim uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Guarantee {
    /// The wrap carries a relationship secret: confidentiality holds under the collapse of
    /// every public-key family, provided the secret and the surviving symmetric primitives hold
    /// (white paper, Theorem 1). The symmetric side is the cascade the record actually carries
    /// ([`crate::Opened::layers`]); the engine refuses on open any record below the cascade
    /// depth its intent and derived profile require, and refuses at seal any stream that would
    /// need three layers, so an accepted record always meets that floor.
    SecretStrand,
    /// The wrap carries no relationship secret (first contact, or a profile that does not
    /// require one). Confidentiality rests on the public-key strands alone.
    PublicKeyOnly,
}

/// True when a wrap with strands `algs` was woven under a relationship secret. This is the
/// single definition used by the profile derivation on open, by [`Guarantee::derive`] and by
/// the seal side, so the sender and the receiver cannot disagree.
pub(crate) fn wrap_has_secret(algs: &[AlgId], first_contact: bool) -> bool {
    !first_contact && algs.contains(&AlgId::SecretStrand)
}

impl Guarantee {
    /// Derives the guarantee of one wrap from its strands and its first-contact flag.
    ///
    /// The first-contact term documents the invariant that a first-contact wrap never carries
    /// the secret strand. It does not enforce it: the policy does, because it weaves the
    /// optional secret strand only when a secret exists and refuses a wrap without a secret
    /// unless the profile is Compact, the intent allows first contact and the secrecy horizon is
    /// short. A test pins that invariant for every profile.
    pub fn derive(algs: &[AlgId], first_contact: bool) -> Self {
        if wrap_has_secret(algs, first_contact) {
            Guarantee::SecretStrand
        } else {
            Guarantee::PublicKeyOnly
        }
    }

    /// Returns the weaker of two guarantees: [`Guarantee::PublicKeyOnly`] when either is. A
    /// record sealed to several recipients is as strong as its weakest wrap.
    #[must_use]
    pub fn weakest(self, other: Self) -> Self {
        if self == Guarantee::SecretStrand && other == Guarantee::SecretStrand {
            Guarantee::SecretStrand
        } else {
            Guarantee::PublicKeyOnly
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_follows_the_secret_strand_and_the_flag() {
        let kem = [AlgId::MlKem768, AlgId::P384Ecdh];
        let with = [AlgId::MlKem768, AlgId::P384Ecdh, AlgId::SecretStrand];
        assert_eq!(Guarantee::derive(&kem, true), Guarantee::PublicKeyOnly);
        assert_eq!(Guarantee::derive(&with, false), Guarantee::SecretStrand);
        // Never reached by a valid wrap; the flag term is the documented invariant.
        assert_eq!(Guarantee::derive(&with, true), Guarantee::PublicKeyOnly);
    }

    #[test]
    fn weakest_is_public_key_only_when_either_is() {
        use Guarantee::{PublicKeyOnly as P, SecretStrand as S};
        assert_eq!(S.weakest(S), S);
        assert_eq!(S.weakest(P), P);
        assert_eq!(P.weakest(S), P);
        assert_eq!(P.weakest(P), P);
    }
}
