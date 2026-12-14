// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Honey records: decoy rows that look like real ones and that nobody can open.
//!
//! A honey record is sealed to a throw-away identity whose private keys are dropped right after
//! the batch is planted, so the decoys are unrecoverable by anyone. The ledger stores only keyed
//! tags of the decoy rows. A read of a decoy row by the application is an alarm: no legitimate
//! query touches it. A thief who copies many rows touches decoys with probability
//! `1 - (1 - h/N)^m` for `h` decoys among `N` rows and `m` rows taken.

use std::collections::BTreeSet;

use abri_core::{dkdf, KeyPair};
use abri_policy::Profile;

use crate::engine::Engine;
use crate::error::Result;
use crate::fields::FieldRef;
use crate::identity::Identity;
use crate::secret::SecretStrand;

const HONEY_LABEL: &str = crate::labels::HONEY_TAG;

/// An alarm raised when a decoy row is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoneyAlert {
    /// Table of the decoy row.
    pub table: String,
    /// Column of the decoy row.
    pub column: String,
}

/// The ledger of decoy rows. It holds a key and keyed tags, never row keys.
pub struct HoneyLedger {
    key: KeyPair,
    tags: BTreeSet<[u8; 32]>,
}

impl core::fmt::Debug for HoneyLedger {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HoneyLedger")
            .field("decoys", &self.tags.len())
            .finish()
    }
}

impl HoneyLedger {
    /// Creates an empty ledger with a fresh tag key.
    ///
    /// # Errors
    ///
    /// Returns an error when randomness is unavailable.
    pub fn new() -> Result<Self> {
        Ok(Self {
            key: KeyPair::random()?,
            tags: BTreeSet::new(),
        })
    }

    fn tag(&self, field: &FieldRef<'_>) -> [u8; 32] {
        *dkdf(&self.key, &field.aad(), HONEY_LABEL)
    }

    /// Returns the number of decoy rows.
    pub fn len(&self) -> usize {
        self.tags.len()
    }

    /// Returns true when the ledger holds no decoy.
    pub fn is_empty(&self) -> bool {
        self.tags.is_empty()
    }

    /// Plants decoys: seals each `(field, value)` under `intent` to a throw-away identity, records
    /// the tag of the field and drops the identity. Returns the envelopes in order.
    ///
    /// # Errors
    ///
    /// Returns an error when key generation or sealing fails.
    pub fn plant(
        &mut self,
        engine: &Engine,
        intent: &str,
        decoys: &[(FieldRef<'_>, &[u8])],
    ) -> Result<Vec<Vec<u8>>> {
        let profile = engine.profile_of(intent).unwrap_or(Profile::Maximum);
        let throwaway = Identity::generate_for(b"decoy", &[profile])?;
        let bundle = throwaway
            .export_public_until(u64::MAX)?
            .with_secret(SecretStrand::generate()?);
        let mut out = Vec::with_capacity(decoys.len());
        for (field, value) in decoys {
            out.push(engine.seal_field(intent, std::slice::from_ref(&bundle), field, value)?);
            self.tags.insert(self.tag(field));
        }
        // The identity and the secret held by `bundle` are dropped here and zeroized.
        drop(throwaway);
        Ok(out)
    }

    /// Returns an alert when `field` is a decoy row. Call it on every read path.
    pub fn check(&self, field: &FieldRef<'_>) -> Option<HoneyAlert> {
        self.tags.contains(&self.tag(field)).then(|| HoneyAlert {
            table: field.table.to_string(),
            column: field.column.to_string(),
        })
    }
}

/// Probability that taking `taken` rows at random from `total` rows, `decoys` of which are
/// decoys, touches at least one decoy: `1 - (1 - h/N)^m` (sampling with replacement, a lower
/// bound for sampling without).
pub fn detection_probability(decoys: u64, total: u64, taken: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    let miss = 1.0 - (decoys.min(total) as f64) / (total as f64);
    1.0 - miss.powf(taken as f64)
}
