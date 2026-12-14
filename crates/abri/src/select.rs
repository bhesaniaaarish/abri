// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Engine selection under implementation-scope states (Section 2.3).
//!
//! Every seal and open selects, per strand, an engine compiled into this build whose
//! implementation identity the policy lets run for the operation
//! (`abri_policy::Registry::engine_allowed`): a retired identity never runs, and a twin identity
//! runs only when both of its engines may. ML-KEM-768 and ML-KEM-1024 try the twin first, then
//! `libcrux-ml-kem` alone, then RustCrypto `ml-kem` alone; every other strand has one engine.
//! ML-DSA, the lattice component of operational and authority composites, tries the twin, then
//! RustCrypto `ml-dsa` alone, then `libcrux-ml-dsa` alone. The other components of a composite
//! (ECDSA P-384, SLH-DSA) have one engine each. When no compiled engine may run, the operation
//! fails with [`Error::NoEngine`]. Key generation and key-length checks are not operations on
//! data and use the default engines.

use abri_core::{AlgId, ImplId, KemStrand};
use abri_policy::registry::strand_ids;
use abri_policy::{EngineUse, Policy};
use abri_sig::{MlDsaEngine, OperationalAlg};
use abri_strands::{strand, twin_strand, LibcruxMlKem, MlKemSet, RustCryptoMlKem, StrandExt};

use crate::error::{Error, Result};

/// Identity of the compiled ECDSA P-384 engine.
const P384_ID: (&str, u32) = ("p384", 1);
/// Identity of the compiled SLH-DSA engine.
const SLH_DSA_ID: (&str, u32) = ("slh-dsa", 1);

/// Returns the compiled engines of the strand `alg`, in order of preference.
fn kem_candidates(alg: AlgId) -> Result<Vec<Box<dyn StrandExt>>> {
    Ok(match alg {
        AlgId::MlKem768 | AlgId::MlKem1024 => {
            let set = MlKemSet::from_alg(alg)?;
            vec![
                twin_strand(alg)?,
                Box::new(LibcruxMlKem::new(set)),
                Box::new(RustCryptoMlKem::new(set)),
            ]
        }
        other => vec![strand(other)?],
    })
}

/// Returns the first compiled engine of the strand `alg` whose implementation identity may run
/// for `usage` under `policy`.
///
/// # Errors
///
/// Returns [`Error::NoEngine`] when none may run, and the strand error for an algorithm that is
/// not a key encapsulation compiled into this build.
pub(crate) fn kem_engine(
    policy: &Policy,
    alg: AlgId,
    usage: EngineUse,
) -> Result<Box<dyn KemStrand>> {
    for engine in kem_candidates(alg)? {
        if policy.engine_allowed(&engine.implementation(), usage) {
            let boxed: Box<dyn KemStrand> = engine;
            return Ok(boxed);
        }
    }
    Err(Error::NoEngine(alg))
}

/// Returns the implementation identity of the ML-DSA engine `engine` for `alg`.
pub(crate) fn mldsa_id(alg: AlgId, engine: MlDsaEngine) -> ImplId {
    let (name, version) = match engine {
        MlDsaEngine::Twin => strand_ids::ML_DSA_TWIN,
        MlDsaEngine::Primary => strand_ids::ML_DSA_RUSTCRYPTO,
        MlDsaEngine::Secondary => strand_ids::ML_DSA_LIBCRUX,
    };
    ImplId::new(alg, name, version)
}

/// Returns the first ML-DSA engine for `alg` whose identity may run for `usage`.
///
/// # Errors
///
/// Returns [`Error::NoEngine`] when none may run.
pub(crate) fn mldsa_engine(policy: &Policy, alg: AlgId, usage: EngineUse) -> Result<MlDsaEngine> {
    [
        MlDsaEngine::Twin,
        MlDsaEngine::Primary,
        MlDsaEngine::Secondary,
    ]
    .into_iter()
    .find(|e| policy.engine_allowed(&mldsa_id(alg, *e), usage))
    .ok_or(Error::NoEngine(alg))
}

fn require(policy: &Policy, alg: AlgId, id: (&str, u32), usage: EngineUse) -> Result<()> {
    if policy.engine_allowed(&ImplId::new(alg, id.0, id.1), usage) {
        Ok(())
    } else {
        Err(Error::NoEngine(alg))
    }
}

/// Selects the ML-DSA engine of an operational composite and checks that its ECDSA P-384 engine
/// may run.
///
/// # Errors
///
/// Returns [`Error::NoEngine`] when a component has no permitted engine.
pub(crate) fn operational_engine(
    policy: &Policy,
    alg: OperationalAlg,
    usage: EngineUse,
) -> Result<MlDsaEngine> {
    let ml = match alg {
        OperationalAlg::MlDsa65EcdsaP384Sha512 => AlgId::MlDsa65,
        OperationalAlg::MlDsa87EcdsaP384Sha512 => AlgId::MlDsa87,
    };
    let engine = mldsa_engine(policy, ml, usage)?;
    require(policy, AlgId::EcdsaP384, P384_ID, usage)?;
    Ok(engine)
}

/// Selects the ML-DSA engine of an authority composite whose components are `algs` and checks
/// that its ECDSA P-384 and SLH-DSA engines may run.
///
/// # Errors
///
/// Returns [`Error::NoEngine`] when a component has no permitted engine.
pub(crate) fn authority_engine(
    policy: &Policy,
    algs: &[AlgId],
    usage: EngineUse,
) -> Result<MlDsaEngine> {
    let mut engine = MlDsaEngine::Twin;
    for alg in algs {
        match alg {
            AlgId::MlDsa65 | AlgId::MlDsa87 => engine = mldsa_engine(policy, *alg, usage)?,
            AlgId::EcdsaP384 => require(policy, *alg, P384_ID, usage)?,
            a if is_slh(*a) => require(policy, *a, SLH_DSA_ID, usage)?,
            _ => {}
        }
    }
    Ok(engine)
}

fn is_slh(alg: AlgId) -> bool {
    matches!(
        alg,
        AlgId::SlhDsaSha2_128s
            | AlgId::SlhDsaSha2_256s
            | AlgId::SlhDsaShake128s
            | AlgId::SlhDsaShake256s
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use abri_core::AlgState;
    use abri_policy::Registry;

    /// The default policy with the identities `ids` marked Compromised.
    fn policy_without(ids: &[(AlgId, (&str, u32))]) -> Policy {
        let mut r = Registry::standard();
        for (alg, (name, version)) in ids {
            r.advance(&ImplId::new(*alg, *name, *version), AlgState::Compromised)
                .unwrap();
        }
        Policy::from_parts(r, crate::preset::all_intents(), 0, 1 << 40)
    }

    fn selected(p: &Policy, alg: AlgId, usage: EngineUse) -> Option<String> {
        kem_candidates(alg)
            .unwrap()
            .into_iter()
            .map(|c| c.implementation())
            .find(|i| p.engine_allowed(i, usage))
            .map(|i| i.implementation)
    }

    #[test]
    fn ml_kem_moves_to_a_permitted_engine_and_fails_closed_without_one() {
        let p = policy_without(&[]);
        assert_eq!(
            selected(&p, AlgId::MlKem768, EngineUse::Seal).as_deref(),
            Some(strand_ids::ML_KEM_TWIN.0)
        );
        let p = policy_without(&[(AlgId::MlKem768, strand_ids::ML_KEM_LIBCRUX)]);
        assert_eq!(
            selected(&p, AlgId::MlKem768, EngineUse::Seal).as_deref(),
            Some(strand_ids::ML_KEM_RUSTCRYPTO.0)
        );
        assert!(kem_engine(&p, AlgId::MlKem768, EngineUse::Seal).is_ok());
        let p = policy_without(&[
            (AlgId::MlKem768, strand_ids::ML_KEM_LIBCRUX),
            (AlgId::MlKem768, strand_ids::ML_KEM_RUSTCRYPTO),
        ]);
        assert_eq!(
            kem_engine(&p, AlgId::MlKem768, EngineUse::Open).err(),
            Some(Error::NoEngine(AlgId::MlKem768))
        );
        // ML-KEM-1024 is unaffected, and a single-engine strand fails closed on its own.
        assert!(kem_engine(&p, AlgId::MlKem1024, EngineUse::Open).is_ok());
        let p = policy_without(&[(AlgId::P384Ecdh, strand_ids::HPKE)]);
        assert_eq!(
            kem_engine(&p, AlgId::P384Ecdh, EngineUse::Seal).err(),
            Some(Error::NoEngine(AlgId::P384Ecdh))
        );
    }

    #[test]
    fn ml_dsa_moves_to_a_permitted_engine_and_fails_closed_without_one() {
        let p = policy_without(&[]);
        assert_eq!(
            mldsa_engine(&p, AlgId::MlDsa65, EngineUse::Seal).unwrap(),
            MlDsaEngine::Twin
        );
        let p = policy_without(&[(AlgId::MlDsa65, strand_ids::ML_DSA_RUSTCRYPTO)]);
        assert_eq!(
            mldsa_engine(&p, AlgId::MlDsa65, EngineUse::Seal).unwrap(),
            MlDsaEngine::Secondary
        );
        let p = policy_without(&[(AlgId::MlDsa65, strand_ids::ML_DSA_LIBCRUX)]);
        assert_eq!(
            mldsa_engine(&p, AlgId::MlDsa65, EngineUse::Open).unwrap(),
            MlDsaEngine::Primary
        );
        let p = policy_without(&[
            (AlgId::MlDsa65, strand_ids::ML_DSA_LIBCRUX),
            (AlgId::MlDsa65, strand_ids::ML_DSA_RUSTCRYPTO),
        ]);
        assert_eq!(
            operational_engine(&p, OperationalAlg::MlDsa65EcdsaP384Sha512, EngineUse::Open)
                .unwrap_err(),
            Error::NoEngine(AlgId::MlDsa65)
        );
        assert_eq!(
            mldsa_engine(&p, AlgId::MlDsa87, EngineUse::Seal).unwrap(),
            MlDsaEngine::Twin
        );
        let p = policy_without(&[(AlgId::SlhDsaSha2_128s, SLH_DSA_ID)]);
        assert_eq!(
            authority_engine(
                &p,
                &[AlgId::MlDsa65, AlgId::EcdsaP384, AlgId::SlhDsaSha2_128s],
                EngineUse::Seal
            )
            .unwrap_err(),
            Error::NoEngine(AlgId::SlhDsaSha2_128s)
        );
    }
}
