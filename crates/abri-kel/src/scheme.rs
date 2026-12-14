// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The signature scheme of a log, with the component algorithms of its keys.
//!
//! A log verifies every authority, successor and witness signature with one scheme, in
//! practice [`abri_sig::AuthorityComposite`]. The scheme also reports the component
//! algorithms of its keys, so that the family list committed in a lifeboat can be checked
//! against the key that the escape installs, and the diversity rule (a hash-based component
//! in every successor key) can be enforced.

use abri_sig::{AuthorityComposite, SignatureScheme};

use crate::types::FamilyList;

/// A [`SignatureScheme`] that reports the component algorithms of its keys.
pub trait KelScheme: SignatureScheme {
    /// The component algorithms of every key of this scheme, in encoding order.
    fn components(&self) -> FamilyList;
}

/// True when `components` holds a post-quantum signature family (ML-DSA, SLH-DSA or LMS). A
/// witness cosignature under a scheme without one could be forged by a quantum attacker on
/// ECDSA alone, so the log refuses to count it toward a quorum (Q4).
pub fn has_post_quantum_component(components: &[abri_core::AlgId]) -> bool {
    use abri_core::AlgId::{
        LmsSha256M32H5, MlDsa65, MlDsa87, SlhDsaSha2_128s, SlhDsaSha2_256s, SlhDsaShake128s,
        SlhDsaShake256s,
    };
    components.iter().any(|a| {
        matches!(
            a,
            MlDsa65
                | MlDsa87
                | SlhDsaSha2_128s
                | SlhDsaSha2_256s
                | SlhDsaShake128s
                | SlhDsaShake256s
                | LmsSha256M32H5
        )
    })
}

impl KelScheme for AuthorityComposite {
    /// ML-DSA, SLH-DSA and ECDSA P-384 of the suite.
    fn components(&self) -> FamilyList {
        self.suite().components().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abri_core::{AlgId, Family};
    use abri_sig::AuthoritySuite;

    #[test]
    fn every_authority_suite_passes_the_diversity_rule() {
        for suite in AuthoritySuite::ALL {
            let c = AuthorityComposite::new(suite).components();
            assert_eq!(c.len(), 3);
            assert!(c.contains(&AlgId::EcdsaP384));
            assert!(c.iter().any(|a| a.family() == Family::HashBased));
            crate::types::check_families(&c).unwrap();
        }
    }
}
