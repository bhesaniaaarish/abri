// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! TEST-ONLY mutation matrix switches (feature `mutants`).
//!
//! Each [`Mutant`] deletes one hardening requirement of the review series (R1, R3, R11, R12, R22,
//! R28) at run time. The red team in `abri-cli` runs its attack against the mutant, where it must
//! win, and against the real build, where it must lose. Nothing here exists without the feature,
//! no default feature enables it, and the feature cannot be compiled in a build without debug
//! assertions, so a release build can never contain a deleted requirement.

#[cfg(not(debug_assertions))]
compile_error!(
    "the `mutants` feature is test-only and cannot be enabled in a build without debug assertions"
);

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, MutexGuard};

/// One deleted requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Mutant {
    /// No mutant: the real build.
    None = 0,
    /// R1: the data key is not masked by the pad (`mu = D`).
    R1PadRemoved = 1,
    /// R3: an intent that forbids first contact (and so `no_pad`) accepts it.
    R3FirstContactGate = 2,
    /// R11: the recipient identifier is not bound into the wrap.
    R11RecipientBinding = 3,
    /// R12: neither the wrap count nor the recipient set is authenticated.
    R12WrapCount = 4,
    /// R22: no bound on how far behind the committed epoch a retained secret is served.
    R22EpochWindow = 5,
    /// R28: a pending reserve escape no longer freezes the authority key.
    R28PendingEscape = 6,
}

static ACTIVE: AtomicU8 = AtomicU8::new(0);
static GATE: Mutex<()> = Mutex::new(());

/// Selects the mutant that is in force (or [`Mutant::None`]). Hold [`serialize`] while it is set.
pub fn set(m: Mutant) {
    ACTIVE.store(m as u8, Ordering::SeqCst);
}

/// True when `m` is the mutant in force.
pub fn is(m: Mutant) -> bool {
    ACTIVE.load(Ordering::SeqCst) == m as u8
}

/// A lock that makes mutant runs exclusive inside one process.
pub fn serialize() -> MutexGuard<'static, ()> {
    GATE.lock().unwrap_or_else(|e| e.into_inner())
}
