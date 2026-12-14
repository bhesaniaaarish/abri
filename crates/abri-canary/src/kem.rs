// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Destroyed-randomness KEM canaries.
//!
//! Key generation and encapsulation run once with fresh operating system randomness. The seed,
//! the coins, the decapsulation key and the shared secret are zeroized before the function
//! returns. The canary keeps the encapsulation key, the ciphertext and the dual digest of the
//! shared secret, so only someone who breaks the mechanism (or its implementation) can produce
//! an answer that matches the digest.

use abri_core::{digest2, AlgId, AlgKind, Error, Family, Result, Zeroizing};
use abri_strands::{available, MlKemSet, RustCryptoMlKem, StrandExt};

use crate::canary::{Canary, CanaryKind};
use crate::labels;

/// Returns the digest that a canary keeps in place of its answer, `digest2(KEM_ANSWER, [alg
/// code, ek, ct, ss])`.
pub fn answer_digest(alg: AlgId, ek: &[u8], ct: &[u8], ss: &[u8]) -> [u8; 64] {
    digest2(labels::KEM_ANSWER, &[&alg.code().to_be_bytes(), ek, ct, ss])
}

fn random(n: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut v = Zeroizing::new(vec![0u8; n]);
    getrandom::fill(&mut v).map_err(|_| Error::Random)?;
    Ok(v)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Builds a canary and returns the answer too; the answer must be dropped by the caller.
pub(crate) fn build_with_answer(strand: &dyn StrandExt) -> Result<(Canary, Zeroizing<Vec<u8>>)> {
    let alg = strand.alg();
    if alg.kind() != AlgKind::Kem {
        return Err(Error::Unsupported(alg));
    }
    let seed = random(strand.keygen_seed_len())?;
    let coins = random(strand.encaps_coins_len())?;
    let tag = random(8)?;
    let (ek, dk) = strand.keygen_derand(&seed)?;
    let (ct, ss) = strand.encaps_derand(&ek, &coins)?;
    drop(dk);
    let answer = answer_digest(alg, &ek, &ct, &ss);
    let canary = Canary {
        kind: CanaryKind::KemDestroyed(alg),
        label: format!("kem-{}-{}", alg.name(), hex(&tag)),
        implementation: Some(strand.implementation()),
        public: ek,
        aux: ct,
        answer: Some(answer),
    };
    Ok((canary, ss))
}

/// Creates a destroyed-randomness canary on `strand`. Seed, coins, decapsulation key and shared
/// secret are zeroized before this function returns.
///
/// # Errors
///
/// Returns [`Error::Unsupported`] when the strand is not a KEM, [`Error::Random`] when the
/// operating system cannot supply randomness, and the strand's error otherwise.
pub fn destroyed_randomness(strand: &dyn StrandExt) -> Result<Canary> {
    let (canary, ss) = build_with_answer(strand)?;
    drop(ss);
    Ok(canary)
}

/// Creates the destroyed-randomness canaries of one family: one for every KEM strand of
/// `family` compiled into the build and, for the lattice family, a second ML-KEM canary on the
/// RustCrypto engine and an ML-DSA-65 and ML-DSA-87 canary; for the block-cipher family an
/// AES-256-GCM canary and for the stream-cipher family a ChaCha20-Poly1305 canary (see
/// [`crate::destroyed`]). Section 3.12 runs one family per ceremony, in two independent ceremonies
/// per family on separate hosts, so that one insider can hold at most one family; call this once
/// per ceremony, in its own process.
///
/// # Errors
///
/// Returns the first error raised by a strand.
pub fn family_ceremony(family: Family) -> Result<Vec<Canary>> {
    let mut out = Vec::new();
    for alg in available() {
        if alg.kind() == AlgKind::Kem && alg.family() == family {
            out.push(destroyed_randomness(abri_strands::strand(alg)?.as_ref())?);
        }
    }
    match family {
        Family::Lattice => {
            for set in [MlKemSet::MlKem768, MlKemSet::MlKem1024] {
                out.push(destroyed_randomness(&RustCryptoMlKem::new(set))?);
            }
            for alg in [AlgId::MlDsa65, AlgId::MlDsa87] {
                out.push(crate::destroyed::ml_dsa(alg)?);
            }
        }
        Family::BlockCipher => out.push(crate::destroyed::cipher(AlgId::Aes256Gcm)?),
        Family::StreamCipher => out.push(crate::destroyed::cipher(AlgId::ChaCha20Poly1305)?),
        _ => {}
    }
    Ok(out)
}

/// Creates one canary for every KEM strand compiled into the build, and a second ML-KEM canary
/// on the RustCrypto engine, so that an ML-KEM claim can be compared across implementations.
/// All of them come from this one process: use it for tests and drills, and
/// [`family_ceremony`] for production ceremonies.
///
/// # Errors
///
/// Returns the first error raised by a strand.
pub fn all_strands() -> Result<Vec<Canary>> {
    let mut out = Vec::new();
    for alg in available() {
        if alg.kind() == AlgKind::Kem {
            out.push(destroyed_randomness(abri_strands::strand(alg)?.as_ref())?);
        }
    }
    for set in [MlKemSet::MlKem768, MlKemSet::MlKem1024] {
        out.push(destroyed_randomness(&RustCryptoMlKem::new(set))?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use abri_strands::strand;

    #[test]
    fn canary_holds_only_public_data_and_a_digest() {
        let s = strand(AlgId::MlKem768).unwrap();
        let (c, ss) = build_with_answer(s.as_ref()).unwrap();
        c.validate().unwrap();
        assert_eq!(c.public.len(), 1184);
        assert_eq!(c.aux.len(), 1088);
        assert_eq!(
            c.answer,
            Some(answer_digest(AlgId::MlKem768, &c.public, &c.aux, &ss))
        );
        let enc = c.encode();
        assert!(
            !enc.windows(ss.len()).any(|w| w == &ss[..]),
            "answer must not appear"
        );
        assert_eq!(Canary::decode(&enc).unwrap(), c);
        assert!(c
            .implementation
            .as_ref()
            .unwrap()
            .implementation
            .contains("libcrux"));
    }

    #[test]
    fn two_canaries_differ() {
        let s = strand(AlgId::MlKem1024).unwrap();
        let a = destroyed_randomness(s.as_ref()).unwrap();
        let b = destroyed_randomness(s.as_ref()).unwrap();
        assert_ne!(a.public, b.public);
        assert_ne!(a.id(), b.id());
    }

    #[test]
    fn every_strand_has_a_canary_with_the_right_sizes() {
        let all = all_strands().unwrap();
        for alg in available() {
            if alg.kind() == AlgKind::Kem {
                assert!(
                    all.iter().any(|c| c.kind == CanaryKind::KemDestroyed(alg)),
                    "{alg} has no canary"
                );
            }
        }
        for c in &all {
            c.validate().unwrap();
            assert_eq!(Canary::decode(&c.encode()).unwrap(), c.clone());
        }
        let ml: Vec<_> = all
            .iter()
            .filter(|c| c.kind == CanaryKind::KemDestroyed(AlgId::MlKem768))
            .collect();
        assert_eq!(ml.len(), 2, "primary and RustCrypto twin");
        assert_ne!(ml[0].implementation, ml[1].implementation);
    }

    #[test]
    fn a_ceremony_covers_one_family_only() {
        let lattice = family_ceremony(Family::Lattice).unwrap();
        assert!(lattice.iter().all(|c| matches!(
            c.kind,
            CanaryKind::KemDestroyed(a) | CanaryKind::SigDestroyed(a) if a.family() == Family::Lattice
        )));
        assert_eq!(
            lattice
                .iter()
                .filter(|c| matches!(c.kind, CanaryKind::SigDestroyed(_)))
                .count(),
            2
        );
        let block = family_ceremony(Family::BlockCipher).unwrap();
        assert_eq!(block.len(), 1);
        assert_eq!(block[0].kind, CanaryKind::CipherDestroyed(AlgId::Aes256Gcm));
        let stream = family_ceremony(Family::StreamCipher).unwrap();
        assert_eq!(
            stream.iter().map(|c| c.kind).collect::<Vec<_>>(),
            vec![CanaryKind::CipherDestroyed(AlgId::ChaCha20Poly1305)]
        );
        assert_eq!(
            lattice
                .iter()
                .filter(|c| c.kind == CanaryKind::KemDestroyed(AlgId::MlKem768))
                .count(),
            2
        );
        let ec = family_ceremony(Family::EllipticCurve).unwrap();
        assert!(ec
            .iter()
            .any(|c| c.kind == CanaryKind::KemDestroyed(AlgId::P384Ecdh)));
        assert!(family_ceremony(Family::HashBased).unwrap().is_empty());
    }

    #[test]
    fn a_non_kem_is_refused() {
        assert!(strand(AlgId::MlDsa65).is_err());
    }
}
