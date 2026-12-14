// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The mutation matrix: for each deleted requirement the red team must win against the mutant and
//! lose against the real build.
//!
//! The mutants live behind the `mutants` feature of the library crates, which cannot be compiled
//! without debug assertions, so none of this exists in a release. Run with
//! `cargo test -p abri-cli --features mutants mutation_matrix`.

use abri_core::mutant::{self, Mutant};

use super::{judge, rows, Verdict};

/// (mutant, the row that deletes the requirement's protection, requirement)
const MATRIX: [(Mutant, &str, &str); 6] = [
    (Mutant::R1PadRemoved, "S06", "R1 pad removed: D = mu"),
    (
        Mutant::R3FirstContactGate,
        "F06",
        "R3 first contact and no_pad on payment-otp",
    ),
    (
        Mutant::R11RecipientBinding,
        "T10",
        "R11 recipient_id bound into the wrap",
    ),
    (
        Mutant::R12WrapCount,
        "T09",
        "R12 wrap_count and recipient set authenticated",
    ),
    (Mutant::R22EpochWindow, "F10", "R22 MAX_EPOCH_BEHIND"),
    (
        Mutant::R28PendingEscape,
        "K04",
        "R28 pending reserve escape freezes the key",
    ),
];

/// The ids of the rows whose verdict is not the expected one, with the attacker's result.
fn flipped() -> Vec<(String, bool)> {
    rows()
        .iter()
        .filter_map(|r| {
            let (v, _) = judge(r);
            match v {
                Verdict::Failed => Some((r.id.to_string(), true)),
                Verdict::Error(_) | Verdict::CannotWin => Some((r.id.to_string(), false)),
                _ => None,
            }
        })
        .collect()
}

#[test]
fn mutation_matrix() {
    let _gate = mutant::serialize();
    mutant::set(Mutant::None);
    let real = flipped();
    assert!(
        real.is_empty(),
        "the real build has unexpected rows: {real:?}"
    );
    for (m, id, what) in MATRIX {
        mutant::set(m);
        let bad = flipped();
        mutant::set(Mutant::None);
        println!("{what}: rows won by the attacker under the mutant: {bad:?}");
        assert!(
            bad.iter().any(|(x, won)| x == id && *won),
            "the red team did not win row {id} against the mutant of {what}: {bad:?}"
        );
        assert!(
            !bad.iter().any(|(_, won)| !*won),
            "a fixture failed under the mutant of {what}: {bad:?}"
        );
    }
}
