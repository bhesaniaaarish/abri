// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Registry of algorithms and of their implementation identities, with forward-only states at
//! two scopes and the Hold overlay.
//!
//! * **Algorithm scope** ([`AlgEntry`]): the state of the algorithm itself (for example ML-KEM-768
//!   after a structural break). It governs counting toward floors, weaving and opening.
//! * **Implementation scope** ([`Entry`]): the state of one implementation identity (an
//!   [`ImplId`]: algorithm, implementation name and version, as the strands report it). It only
//!   selects which engine may run ([`Registry::engine_allowed`]); an implementation fault never
//!   changes the algorithm state, and recovery from a faulty identity is a new identity, with the
//!   old one retired (`Registry::retire`).
//!
//! A Hold is a reversible overlay at either scope. A held strand stays woven but stops counting
//! toward floors unless it is needed to reach the floor (see `Policy::check_seal`). Holds placed by
//! a signed advisory belong to the signed policy; Holds placed by local automation live in the
//! local overlay and are never part of the policy hash. Both are cleared only by an advisory.

use std::collections::BTreeMap;

use abri_core::{AlgId, AlgState, Encoder, Group, ImplId};

use crate::error::{PolicyError, Result};

/// State record of one implementation identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// Implementation-scope lifecycle state; only ever moves forward. It selects whether this
    /// engine may run and never governs counting.
    pub state: AlgState,
    /// Hold placed by a signed advisory.
    pub hold: bool,
    /// Hold placed by local automation; part of the local overlay, not of the signed policy.
    pub local_hold: bool,
    /// Explicit risk acceptance recorded for this identity (counting uses the algorithm record).
    pub risk_accepted: bool,
    /// Withdrawn by advisory: the identity never runs again and cannot be registered again.
    pub retired: bool,
}

impl Entry {
    /// Returns true when an advisory or local automation holds this identity.
    pub fn is_held(&self) -> bool {
        self.hold || self.local_hold
    }
}

/// State record of one algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgEntry {
    /// Algorithm-scope lifecycle state; only ever moves forward. It governs counting and opening.
    pub state: AlgState,
    /// Hold placed by a signed advisory.
    pub hold: bool,
    /// Hold placed by local automation; part of the local overlay, not of the signed policy.
    pub local_hold: bool,
    /// Explicit risk acceptance: lets a Watch algorithm count toward a floor.
    pub risk_accepted: bool,
}

impl AlgEntry {
    /// Returns true when an advisory or local automation holds the algorithm.
    pub fn is_held(&self) -> bool {
        self.hold || self.local_hold
    }
}

/// What an engine is about to do, for [`Registry::engine_allowed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineUse {
    /// Sealing: the identity must be at most Watch.
    Seal,
    /// Opening outside migration: the identity must be at most Deprecated.
    Open,
    /// Opening inside the migration orchestrator: any state.
    Migration,
}

/// Implementation identities that `abri-strands` reports through `StrandExt::implementation`,
/// and the identities of the ML-DSA engines of `abri-sig`. The standard registry lists exactly
/// these, so implementation-scope states reach the engines that actually run: the facade selects
/// for every strand and every ML-DSA operation an engine whose identity may run.
pub mod strand_ids {
    /// Twin ML-KEM strand (`libcrux-ml-kem` and RustCrypto `ml-kem`, fail closed on disagreement).
    pub const ML_KEM_TWIN: (&str, u32) = ("twin(libcrux-ml-kem@0.0.13,ml-kem@0.3.7)", 1_000);
    /// Primary ML-KEM engine, `libcrux-ml-kem`.
    pub const ML_KEM_LIBCRUX: (&str, u32) = ("libcrux-ml-kem@0.0.13", 13);
    /// Second ML-KEM engine, RustCrypto `ml-kem`.
    pub const ML_KEM_RUSTCRYPTO: (&str, u32) = ("ml-kem@0.3.7", 3_007);
    /// Salted FrodoKEM.
    pub const FRODO: (&str, u32) = ("frodo-kem-rs@0.10.0", 10_000);
    /// HQC (Candidate).
    pub const HQC: (&str, u32) = ("hqc-kem@0.1.0-rc.2", 1_000);
    /// Classic McEliece (optional Watch strand).
    pub const MCELIECE: (&str, u32) = ("classic-mceliece-rust@3.1.0", 3_001_000);
    /// RFC 9180 DHKEM on P-384 and the X25519 sentinel.
    pub const HPKE: (&str, u32) = ("hpke@0.15.2", 15_002);
    /// Twin ML-DSA engine (`libcrux-ml-dsa` and RustCrypto `ml-dsa`, fail closed on
    /// disagreement).
    pub const ML_DSA_TWIN: (&str, u32) = ("twin(libcrux-ml-dsa@0.0.13,ml-dsa@0.1.3)", 1_000);
    /// RustCrypto `ml-dsa` alone.
    pub const ML_DSA_RUSTCRYPTO: (&str, u32) = ("ml-dsa@0.1.3", 1_003);
    /// Cryspen `libcrux-ml-dsa` alone.
    pub const ML_DSA_LIBCRUX: (&str, u32) = ("libcrux-ml-dsa@0.0.13", 13);
}

/// Returns the component engine names of a twin identity `twin(a,b)`, or nothing.
fn twin_components(name: &str) -> Vec<&str> {
    name.strip_prefix("twin(")
        .and_then(|rest| rest.strip_suffix(')'))
        .map(|inner| inner.split(',').map(str::trim).collect())
        .unwrap_or_default()
}

/// Registry of algorithms and implementation identities.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Registry {
    entries: BTreeMap<ImplId, Entry>,
    algs: BTreeMap<AlgId, AlgEntry>,
}

impl Registry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates the registry shipped with the library.
    ///
    /// Algorithm scope: HQC is Candidate; Classic McEliece and the X25519 and Ed25519 sentinels
    /// are Watch; everything else is Active. Implementation scope: every identity that the
    /// strands report (see [`strand_ids`]) and one identity for each signature, AEAD and the
    /// secret strand, all Active.
    pub fn standard() -> Self {
        use strand_ids::*;
        let mut r = Self::new();
        for alg in AlgId::ALL {
            let state = match alg {
                AlgId::Hqc3 | AlgId::Hqc5 => AlgState::Candidate,
                AlgId::McEliece6960119 | AlgId::X25519 | AlgId::Ed25519 => AlgState::Watch,
                _ => AlgState::Active,
            };
            r.register_alg(alg, state).expect("algorithms are unique");
        }
        let rows: &[(AlgId, (&str, u32))] = &[
            (AlgId::MlKem768, ML_KEM_TWIN),
            (AlgId::MlKem768, ML_KEM_LIBCRUX),
            (AlgId::MlKem768, ML_KEM_RUSTCRYPTO),
            (AlgId::MlKem1024, ML_KEM_TWIN),
            (AlgId::MlKem1024, ML_KEM_LIBCRUX),
            (AlgId::MlKem1024, ML_KEM_RUSTCRYPTO),
            (AlgId::FrodoKem976, FRODO),
            (AlgId::FrodoKem1344, FRODO),
            (AlgId::Hqc3, HQC),
            (AlgId::Hqc5, HQC),
            (AlgId::McEliece6960119, MCELIECE),
            (AlgId::P384Ecdh, HPKE),
            (AlgId::X25519, HPKE),
            (AlgId::SecretStrand, ("abri-secret", 1)),
            (AlgId::MlDsa65, ML_DSA_TWIN),
            (AlgId::MlDsa65, ML_DSA_RUSTCRYPTO),
            (AlgId::MlDsa65, ML_DSA_LIBCRUX),
            (AlgId::MlDsa87, ML_DSA_TWIN),
            (AlgId::MlDsa87, ML_DSA_RUSTCRYPTO),
            (AlgId::MlDsa87, ML_DSA_LIBCRUX),
            (AlgId::EcdsaP384, ("p384", 1)),
            (AlgId::Ed25519, ("abri-sentinel", 1)),
            (AlgId::SlhDsaSha2_128s, ("slh-dsa", 1)),
            (AlgId::SlhDsaSha2_256s, ("slh-dsa", 1)),
            (AlgId::SlhDsaShake128s, ("slh-dsa", 1)),
            (AlgId::SlhDsaShake256s, ("slh-dsa", 1)),
            (AlgId::LmsSha256M32H5, ("hbs-lms", 1)),
            (AlgId::Aes256Gcm, ("aes-gcm", 1)),
            (AlgId::ChaCha20Poly1305, ("chacha20poly1305", 1)),
        ];
        for (alg, (name, version)) in rows {
            r.register(ImplId::new(*alg, *name, *version), AlgState::Active)
                .expect("standard rows are unique");
        }
        r
    }

    /// Registers the algorithm `alg` in `state` without any implementation.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::AlreadyRegistered`] when the algorithm is already registered.
    pub fn register_alg(&mut self, alg: AlgId, state: AlgState) -> Result<()> {
        if self.algs.contains_key(&alg) {
            return Err(PolicyError::AlreadyRegistered(alg));
        }
        self.algs.insert(
            alg,
            AlgEntry {
                state,
                hold: false,
                local_hold: false,
                risk_accepted: false,
            },
        );
        Ok(())
    }

    /// Registers a new implementation identity in `state`. When its algorithm is not registered
    /// yet, the algorithm is registered in the same state; otherwise the algorithm state is left
    /// as it is, so a new identity never resets an algorithm-scope state.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::AlreadyRegistered`] when the identity exists, retired or not; a
    /// registration can never reset an existing state.
    pub fn register(&mut self, id: ImplId, state: AlgState) -> Result<()> {
        if self.entries.contains_key(&id) {
            return Err(PolicyError::AlreadyRegistered(id.alg));
        }
        if !self.algs.contains_key(&id.alg) {
            self.register_alg(id.alg, state)?;
        }
        self.entries.insert(
            id,
            Entry {
                state,
                hold: false,
                local_hold: false,
                risk_accepted: false,
                retired: false,
            },
        );
        Ok(())
    }

    /// Returns the record of the implementation identity `id`.
    pub fn get(&self, id: &ImplId) -> Option<&Entry> {
        self.entries.get(id)
    }

    /// Returns the algorithm-scope record of `alg`.
    pub fn alg(&self, alg: AlgId) -> Option<&AlgEntry> {
        self.algs.get(&alg)
    }

    /// Iterates over all implementation records in identity order.
    pub fn iter(&self) -> impl Iterator<Item = (&ImplId, &Entry)> {
        self.entries.iter()
    }

    /// Iterates over all algorithm records in algorithm order.
    pub fn algs(&self) -> impl Iterator<Item = (&AlgId, &AlgEntry)> {
        self.algs.iter()
    }

    /// Returns the number of registered implementation identities.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true when nothing is registered.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.algs.is_empty()
    }

    /// Copies the local Holds of `from` onto the identities and algorithms that both
    /// registries hold.
    pub(crate) fn merge_local_holds(&mut self, from: &Registry) {
        for (id, e) in &from.entries {
            if e.local_hold {
                if let Some(mine) = self.entries.get_mut(id) {
                    mine.local_hold = true;
                }
            }
        }
        for (alg, e) in &from.algs {
            if e.local_hold {
                if let Some(mine) = self.algs.get_mut(alg) {
                    mine.local_hold = true;
                }
            }
        }
    }

    fn entry_mut(&mut self, id: &ImplId) -> Result<&mut Entry> {
        self.entries
            .get_mut(id)
            .ok_or(PolicyError::UnknownImpl(id.alg))
    }

    fn alg_mut(&mut self, alg: AlgId) -> Result<&mut AlgEntry> {
        self.algs.get_mut(&alg).ok_or(PolicyError::UnknownImpl(alg))
    }

    /// Moves the implementation identity `id` forward to `to` (implementation scope). Equal
    /// states are a no-op that returns `false`. The algorithm state does not change.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::StateRegression`] when `to` is earlier than the current state and
    /// [`PolicyError::UnknownImpl`] when `id` is not registered.
    pub fn advance(&mut self, id: &ImplId, to: AlgState) -> Result<bool> {
        let e = self.entry_mut(id)?;
        if to < e.state {
            return Err(PolicyError::StateRegression {
                alg: id.alg,
                from: e.state,
                to,
            });
        }
        let changed = to != e.state;
        e.state = to;
        Ok(changed)
    }

    /// Moves the algorithm `alg` forward to `to` (algorithm scope). Equal states are a no-op that
    /// returns `false`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::StateRegression`] when `to` is earlier than the current state and
    /// [`PolicyError::UnknownImpl`] when `alg` is not registered.
    pub fn advance_alg(&mut self, alg: AlgId, to: AlgState) -> Result<bool> {
        let e = self.alg_mut(alg)?;
        if to < e.state {
            return Err(PolicyError::StateRegression {
                alg,
                from: e.state,
                to,
            });
        }
        let changed = to != e.state;
        e.state = to;
        Ok(changed)
    }

    /// Places an advisory Hold on `id`. Returns `true` when the Hold is new.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::UnknownImpl`] when `id` is not registered.
    pub fn place_hold(&mut self, id: &ImplId) -> Result<bool> {
        let e = self.entry_mut(id)?;
        let changed = !e.hold;
        e.hold = true;
        Ok(changed)
    }

    /// Places a local automation Hold on `id`. Returns `true` when the identity was not held.
    pub(crate) fn place_local_hold(&mut self, id: &ImplId) -> Result<bool> {
        let e = self.entry_mut(id)?;
        let changed = !e.is_held();
        e.local_hold = true;
        Ok(changed)
    }

    /// Releases both Holds on `id`. Only a signed advisory reaches this function.
    pub(crate) fn release_hold(&mut self, id: &ImplId) -> Result<bool> {
        let e = self.entry_mut(id)?;
        let changed = e.is_held();
        e.hold = false;
        e.local_hold = false;
        Ok(changed)
    }

    /// Places an advisory Hold on the algorithm `alg`. Returns `true` when the Hold is new.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::UnknownImpl`] when `alg` is not registered.
    pub fn place_alg_hold(&mut self, alg: AlgId) -> Result<bool> {
        let e = self.alg_mut(alg)?;
        let changed = !e.hold;
        e.hold = true;
        Ok(changed)
    }

    /// Places a local automation Hold on the algorithm `alg`.
    pub(crate) fn place_local_alg_hold(&mut self, alg: AlgId) -> Result<bool> {
        let e = self.alg_mut(alg)?;
        let changed = !e.is_held();
        e.local_hold = true;
        Ok(changed)
    }

    /// Releases both Holds on the algorithm `alg`. Only a signed advisory reaches this function.
    pub(crate) fn release_alg_hold(&mut self, alg: AlgId) -> Result<bool> {
        let e = self.alg_mut(alg)?;
        let changed = e.is_held();
        e.hold = false;
        e.local_hold = false;
        Ok(changed)
    }

    /// Records explicit risk acceptance for the algorithm of `id`.
    pub(crate) fn accept_risk(&mut self, id: &ImplId) -> Result<bool> {
        self.entry_mut(id)?.risk_accepted = true;
        let a = self.alg_mut(id.alg)?;
        let changed = !a.risk_accepted;
        a.risk_accepted = true;
        Ok(changed)
    }

    /// Retires the implementation identity `id`: it never runs again and cannot be registered
    /// again. Returns `true` when the identity was not retired before.
    pub(crate) fn retire(&mut self, id: &ImplId) -> Result<bool> {
        let e = self.entry_mut(id)?;
        let changed = !e.retired;
        e.retired = true;
        Ok(changed)
    }

    /// Returns the algorithm-scope state of `alg`, or `None` when it is not registered.
    ///
    /// Implementation-scope states do not enter this value: a faulty implementation selects
    /// another engine ([`Registry::engine_allowed`]) and never changes the algorithm state.
    pub fn alg_state(&self, alg: AlgId) -> Option<AlgState> {
        self.algs.get(&alg).map(|e| e.state)
    }

    /// Returns the implementation-scope state of `id`.
    pub fn impl_state(&self, id: &ImplId) -> Option<AlgState> {
        self.entries.get(id).map(|e| e.state)
    }

    /// Returns true when the engine `id` may run for `usage`: it is registered, not retired, and
    /// its implementation-scope state is at most Watch for sealing, at most Deprecated for
    /// opening, and anything inside the migration orchestrator.
    ///
    /// A twin identity, named `twin(a,b)` as the strands report it, runs both engines `a` and
    /// `b`, so it may run only when every registered identity of the same algorithm named `a` or
    /// `b` may run too: a fault recorded against one engine reaches the twin that contains it.
    pub fn engine_allowed(&self, id: &ImplId, usage: EngineUse) -> bool {
        let own = |e: &Entry| {
            !e.retired
                && match usage {
                    EngineUse::Seal => e.state <= AlgState::Watch,
                    EngineUse::Open => e.state <= AlgState::Deprecated,
                    EngineUse::Migration => true,
                }
        };
        match self.entries.get(id) {
            None => false,
            Some(e) if !own(e) => false,
            Some(_) => twin_components(&id.implementation).iter().all(|name| {
                self.entries
                    .iter()
                    .filter(|(other, _)| other.alg == id.alg && other.implementation == *name)
                    .all(|(_, e)| own(e))
            }),
        }
    }

    /// Returns the identities of `alg` that may run for `usage`.
    pub fn engines(&self, alg: AlgId, usage: EngineUse) -> Vec<&ImplId> {
        self.entries
            .keys()
            .filter(|id| id.alg == alg && self.engine_allowed(id, usage))
            .collect()
    }

    /// Returns true when at least one identity of `alg` may run for `usage`.
    pub fn has_engine(&self, alg: AlgId, usage: EngineUse) -> bool {
        self.entries
            .keys()
            .any(|id| id.alg == alg && self.engine_allowed(id, usage))
    }

    /// Returns true when the strand of `alg` is held: the algorithm is held, or an identity that
    /// may run it for sealing is held (a twin pair is only as trustworthy as its worst member).
    pub fn alg_held(&self, alg: AlgId) -> bool {
        self.algs.get(&alg).is_some_and(AlgEntry::is_held)
            || self.entries.iter().any(|(id, e)| {
                id.alg == alg && e.is_held() && self.engine_allowed(id, EngineUse::Seal)
            })
    }

    /// Returns true when `alg` counts toward floors when it is not held: its algorithm-scope
    /// state is Active, or Watch under explicit risk acceptance. Candidates never count, and the
    /// 256-bit curve sentinels (X25519, Ed25519) never count.
    pub fn alg_counts(&self, alg: AlgId) -> bool {
        if alg.group() == Group::Ec256 {
            return false;
        }
        match self.algs.get(&alg) {
            Some(e) => match e.state {
                AlgState::Active => true,
                AlgState::Watch => e.risk_accepted,
                _ => false,
            },
            None => false,
        }
    }

    /// Encodes the signed part of the registry: states, advisory Holds, risk acceptance and
    /// retirement. Local automation Holds are not included.
    pub(crate) fn encode(&self, enc: &mut Encoder) {
        enc.put_u32(u32::try_from(self.algs.len()).expect("registry size fits u32"));
        for (alg, e) in &self.algs {
            enc.put_u16(alg.code())
                .put_u8(e.state.code())
                .put_bool(e.hold)
                .put_bool(e.risk_accepted);
        }
        enc.put_u32(u32::try_from(self.entries.len()).expect("registry size fits u32"));
        for (id, e) in &self.entries {
            id.encode(enc);
            enc.put_u8(e.state.code())
                .put_bool(e.hold)
                .put_bool(e.risk_accepted)
                .put_bool(e.retired);
        }
    }

    /// Encodes the local automation Holds.
    pub(crate) fn encode_local(&self, enc: &mut Encoder) {
        let algs: Vec<&AlgId> = self
            .algs
            .iter()
            .filter(|(_, e)| e.local_hold)
            .map(|(a, _)| a)
            .collect();
        enc.put_u32(algs.len() as u32);
        for a in algs {
            enc.put_u16(a.code());
        }
        let ids: Vec<&ImplId> = self
            .entries
            .iter()
            .filter(|(_, e)| e.local_hold)
            .map(|(i, _)| i)
            .collect();
        enc.put_u32(ids.len() as u32);
        for i in ids {
            i.encode(enc);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(alg: AlgId, n: &str) -> ImplId {
        ImplId::new(alg, n, 1)
    }

    #[test]
    fn states_only_move_forward_at_both_scopes() {
        let mut r = Registry::new();
        let m = id(AlgId::MlKem768, "a");
        r.register(m.clone(), AlgState::Candidate).unwrap();
        for s in AlgState::ALL {
            assert!(r.advance(&m, s).is_ok());
            assert!(r.advance_alg(AlgId::MlKem768, s).is_ok());
        }
        for s in AlgState::ALL {
            if s != AlgState::Compromised {
                assert!(matches!(
                    r.advance(&m, s),
                    Err(PolicyError::StateRegression { .. })
                ));
                assert!(matches!(
                    r.advance_alg(AlgId::MlKem768, s),
                    Err(PolicyError::StateRegression { .. })
                ));
            }
        }
        assert_eq!(r.get(&m).unwrap().state, AlgState::Compromised);
        assert_eq!(r.advance(&m, AlgState::Compromised), Ok(false));
        assert!(matches!(
            r.advance_alg(AlgId::Hqc3, AlgState::Active),
            Err(PolicyError::UnknownImpl(AlgId::Hqc3))
        ));
    }

    #[test]
    fn registration_cannot_reset_state() {
        let mut r = Registry::new();
        let m = id(AlgId::MlKem768, "a");
        r.register(m.clone(), AlgState::Active).unwrap();
        r.advance(&m, AlgState::Watch).unwrap();
        r.advance_alg(AlgId::MlKem768, AlgState::Deprecated)
            .unwrap();
        assert!(matches!(
            r.register(m.clone(), AlgState::Active),
            Err(PolicyError::AlreadyRegistered(_))
        ));
        assert_eq!(r.get(&m).unwrap().state, AlgState::Watch);
        // A new identity of a known algorithm leaves the algorithm state alone.
        r.register(id(AlgId::MlKem768, "b"), AlgState::Active)
            .unwrap();
        assert_eq!(r.alg_state(AlgId::MlKem768), Some(AlgState::Deprecated));
        assert!(matches!(
            r.register_alg(AlgId::MlKem768, AlgState::Active),
            Err(PolicyError::AlreadyRegistered(_))
        ));
        // A retired identity cannot come back.
        r.retire(&m).unwrap();
        assert!(r.register(m, AlgState::Active).is_err());
        assert!(matches!(
            r.advance(&id(AlgId::Hqc3, "x"), AlgState::Active),
            Err(PolicyError::UnknownImpl(AlgId::Hqc3))
        ));
    }

    #[test]
    fn implementation_state_selects_engines_and_never_the_algorithm() {
        let mut r = Registry::new();
        let a = id(AlgId::MlKem768, "a");
        let b = id(AlgId::MlKem768, "b");
        r.register(a.clone(), AlgState::Active).unwrap();
        r.advance(&a, AlgState::Compromised).unwrap();
        assert_eq!(r.alg_state(AlgId::MlKem768), Some(AlgState::Active));
        assert!(!r.engine_allowed(&a, EngineUse::Seal));
        assert!(!r.engine_allowed(&a, EngineUse::Open));
        assert!(r.engine_allowed(&a, EngineUse::Migration));
        assert!(!r.has_engine(AlgId::MlKem768, EngineUse::Seal));
        r.register(b.clone(), AlgState::Active).unwrap();
        assert_eq!(r.engines(AlgId::MlKem768, EngineUse::Seal), vec![&b]);
        r.advance(&b, AlgState::Deprecated).unwrap();
        assert!(!r.engine_allowed(&b, EngineUse::Seal));
        assert!(r.engine_allowed(&b, EngineUse::Open));
        r.retire(&b).unwrap();
        assert!(!r.engine_allowed(&b, EngineUse::Migration));
        assert!(!r.engine_allowed(&id(AlgId::Hqc3, "x"), EngineUse::Migration));
    }

    #[test]
    fn a_fault_in_one_engine_reaches_the_twin_that_contains_it() {
        use strand_ids::*;
        let mut r = Registry::standard();
        let twin = ImplId::new(AlgId::MlKem768, ML_KEM_TWIN.0, ML_KEM_TWIN.1);
        let lib = ImplId::new(AlgId::MlKem768, ML_KEM_LIBCRUX.0, ML_KEM_LIBCRUX.1);
        let rc = ImplId::new(AlgId::MlKem768, ML_KEM_RUSTCRYPTO.0, ML_KEM_RUSTCRYPTO.1);
        assert!(r.engine_allowed(&twin, EngineUse::Seal));
        r.advance(&lib, AlgState::Compromised).unwrap();
        assert!(!r.engine_allowed(&twin, EngineUse::Seal));
        assert!(!r.engine_allowed(&twin, EngineUse::Open));
        assert!(r.engine_allowed(&twin, EngineUse::Migration));
        assert_eq!(r.engines(AlgId::MlKem768, EngineUse::Seal), vec![&rc]);
        // ML-KEM-1024 identities are separate.
        let twin1024 = ImplId::new(AlgId::MlKem1024, ML_KEM_TWIN.0, ML_KEM_TWIN.1);
        assert!(r.engine_allowed(&twin1024, EngineUse::Seal));
        assert_eq!(
            twin_components(ML_KEM_TWIN.0),
            vec![ML_KEM_LIBCRUX.0, ML_KEM_RUSTCRYPTO.0]
        );
        assert!(twin_components("hpke@0.15.2").is_empty());
    }

    #[test]
    fn holds_at_both_scopes() {
        let mut r = Registry::new();
        let a = id(AlgId::MlKem768, "a");
        let b = id(AlgId::MlKem768, "b");
        r.register(a.clone(), AlgState::Active).unwrap();
        r.register(b.clone(), AlgState::Active).unwrap();
        assert!(!r.alg_held(AlgId::MlKem768));
        assert_eq!(r.place_local_hold(&a), Ok(true));
        assert_eq!(r.place_local_hold(&a), Ok(false));
        assert!(r.alg_held(AlgId::MlKem768), "any runnable engine held");
        // A held identity that may not run for sealing does not hold the strand.
        r.advance(&a, AlgState::Deprecated).unwrap();
        assert!(!r.alg_held(AlgId::MlKem768));
        assert_eq!(r.place_hold(&b), Ok(true));
        assert!(r.alg_held(AlgId::MlKem768));
        assert_eq!(r.release_hold(&b), Ok(true));
        assert!(!r.alg_held(AlgId::MlKem768));
        assert_eq!(r.place_local_alg_hold(AlgId::MlKem768), Ok(true));
        assert!(r.alg_held(AlgId::MlKem768));
        assert_eq!(r.release_alg_hold(AlgId::MlKem768), Ok(true));
        assert!(!r.alg_held(AlgId::MlKem768));
        assert_eq!(r.place_alg_hold(AlgId::MlKem768), Ok(true));
        assert!(r.alg(AlgId::MlKem768).unwrap().is_held());
        assert_eq!(r.alg_state(AlgId::Hqc3), None);
    }

    #[test]
    fn counting_rule_risk_acceptance_and_sentinels() {
        let mut r = Registry::standard();
        assert!(r.alg_counts(AlgId::MlKem768));
        assert!(!r.alg_counts(AlgId::Hqc3), "Candidate never counts");
        assert!(
            !r.alg_counts(AlgId::McEliece6960119),
            "Watch counts only with acceptance"
        );
        let mc = ImplId::new(
            AlgId::McEliece6960119,
            strand_ids::MCELIECE.0,
            strand_ids::MCELIECE.1,
        );
        r.accept_risk(&mc).unwrap();
        assert!(r.alg_counts(AlgId::McEliece6960119));
        r.advance_alg(AlgId::McEliece6960119, AlgState::Deprecated)
            .unwrap();
        assert!(!r.alg_counts(AlgId::McEliece6960119));
        r.advance_alg(AlgId::Hqc3, AlgState::Active).unwrap();
        assert!(r.alg_counts(AlgId::Hqc3));
        // Sentinels never count, whatever their state.
        let x = ImplId::new(AlgId::X25519, strand_ids::HPKE.0, strand_ids::HPKE.1);
        r.accept_risk(&x).unwrap();
        assert!(!r.alg_counts(AlgId::X25519));
        assert!(!r.alg_counts(AlgId::Ed25519));
    }

    #[test]
    fn standard_registry_covers_every_algorithm() {
        let r = Registry::standard();
        for alg in AlgId::ALL {
            assert!(r.alg_state(alg).is_some(), "{alg} missing");
            assert!(r.has_engine(alg, EngineUse::Seal), "{alg} has no engine");
        }
    }

    #[test]
    fn local_holds_are_not_in_the_signed_encoding() {
        let mut r = Registry::standard();
        let enc = |r: &Registry| {
            let mut e = Encoder::new();
            r.encode(&mut e);
            e.finish()
        };
        let before = enc(&r);
        let x = ImplId::new(AlgId::P384Ecdh, strand_ids::HPKE.0, strand_ids::HPKE.1);
        r.place_local_hold(&x).unwrap();
        r.place_local_alg_hold(AlgId::FrodoKem976).unwrap();
        assert_eq!(before, enc(&r));
        r.place_hold(&x).unwrap();
        assert_ne!(before, enc(&r));
    }
}
