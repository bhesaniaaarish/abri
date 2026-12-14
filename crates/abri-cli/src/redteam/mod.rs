// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! `abri redteam`: a curated attack simulation that runs live against the real code.
//!
//! Every row is an attacker with a stated capability who tries to open, forge, downgrade or
//! replay on the real strands (ML-KEM, FrodoKEM, HQC, P-384 and the secret strand), the real
//! record and stream formats, the real engine and the real key event log. A row either has the
//! attacker lose (expected survival) or win (a documented break: the row proves that the test can
//! win, so a survival elsewhere is not an artefact of a broken fixture). Every attack function
//! carries its own positive control: the honest party succeeds on the same fixture.
//!
//! The command prints one table and exits non-zero when any expected survival fails, when any
//! break by design unexpectedly holds, or when a fixture itself fails.

use std::time::Instant;

use crate::args::Parsed;
use crate::error::{CliError, CliResult};

mod checks;
mod facade;
mod kel;
#[cfg(all(test, feature = "mutants"))]
mod mutants;
mod rec;
mod rig;

/// What the row expects the attacker to achieve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Want {
    /// The attacker must lose.
    Survives,
    /// The attacker must win: a documented limit, here to prove that the test can win.
    BrokenByDesign,
}

/// What one run of an attack found.
#[derive(Debug, Clone)]
pub(crate) struct Attempt {
    /// True when the attacker obtained what the row names (plaintext, a forgery, an acceptance).
    pub won: bool,
    /// A short count or note, shown beside the result.
    pub detail: String,
}

impl Attempt {
    pub(crate) fn new(won: bool, detail: impl Into<String>) -> Self {
        Self {
            won,
            detail: detail.into(),
        }
    }
}

/// The outcome type of an attack function: an error is a failed fixture, not a survival.
pub(crate) type Outcome = Result<Attempt, String>;

/// One row of the table.
pub(crate) struct Row {
    /// Stable identifier, the name used in `docs/ATTACKS-TESTED.md`.
    pub id: &'static str,
    /// The attack.
    pub attack: &'static str,
    /// What the attacker has.
    pub had: &'static str,
    /// What the design promises.
    pub expect: Want,
    /// The mechanism that stops the attack (or the reason that it cannot be stopped).
    pub mechanism: &'static str,
    /// The attack.
    pub run: fn() -> Outcome,
}

/// Every row, in table order.
pub(crate) fn rows() -> Vec<Row> {
    let mut v = Vec::new();
    v.extend(rec::rows());
    v.extend(facade::rows());
    v.extend(kel::rows());
    v.extend(checks::rows());
    v
}

/// The verdict of one row against its expectation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Expected survival, and the attacker lost.
    Survived,
    /// Expected break, and the attacker won.
    BrokenAsExpected,
    /// Expected survival, and the attacker won.
    Failed,
    /// Expected break, and the attacker lost: the test cannot win.
    CannotWin,
    /// The fixture failed.
    Error(String),
}

/// Runs one row, turning a panic into a fixture error.
pub(crate) fn judge(row: &Row) -> (Verdict, String) {
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(row.run))
        .unwrap_or_else(|_| Err("panic".to_string()));
    match out {
        Err(e) => (Verdict::Error(e), String::new()),
        Ok(a) => {
            let v = match (row.expect, a.won) {
                (Want::Survives, false) => Verdict::Survived,
                (Want::BrokenByDesign, true) => Verdict::BrokenAsExpected,
                (Want::Survives, true) => Verdict::Failed,
                (Want::BrokenByDesign, false) => Verdict::CannotWin,
            };
            (v, a.detail)
        }
    }
}

fn expect_text(e: Want) -> &'static str {
    match e {
        Want::Survives => "survives",
        Want::BrokenByDesign => "broken by design",
    }
}

fn result_text(v: &Verdict, detail: &str) -> String {
    let base = match v {
        Verdict::Survived => "SURVIVED".to_string(),
        Verdict::BrokenAsExpected => "BROKEN by design".to_string(),
        Verdict::Failed => "FAILED: the attacker won".to_string(),
        Verdict::CannotWin => "FAILED: the test cannot win".to_string(),
        Verdict::Error(e) => format!("FIXTURE ERROR: {e}"),
    };
    if detail.is_empty() {
        base
    } else {
        format!("{base} ({detail})")
    }
}

/// `abri redteam [--only <id>[,<id>...]]`.
pub(crate) fn run(mut args: Parsed) -> CliResult {
    let only: Option<Vec<String>> = args
        .opt("only")?
        .map(|s| s.split(',').map(str::to_string).collect());
    args.done()?;
    let start = Instant::now();
    let rows: Vec<Row> = rows()
        .into_iter()
        .filter(|r| only.as_ref().is_none_or(|o| o.iter().any(|x| x == r.id)))
        .collect();
    outln!("| id | attack | attacker had | expected | result | mechanism |");
    outln!("|---|---|---|---|---|---|");
    let (mut survived, mut broken, mut bad) = (0usize, 0usize, 0usize);
    for row in &rows {
        let (v, detail) = judge(row);
        match v {
            Verdict::Survived => survived += 1,
            Verdict::BrokenAsExpected => broken += 1,
            _ => bad += 1,
        }
        outln!(
            "| {} | {} | {} | {} | {} | {} |",
            row.id,
            row.attack,
            row.had,
            expect_text(row.expect),
            result_text(&v, &detail),
            row.mechanism
        );
    }
    outln!();
    outln!(
        "redteam: {} rows, {} survived, {} broken by design as documented, {} unexpected, {:.1} s",
        rows.len(),
        survived,
        broken,
        bad,
        start.elapsed().as_secs_f64()
    );
    if bad > 0 {
        return Err(CliError::Crypto(format!(
            "{bad} red team row(s) did not match their expectation"
        )));
    }
    Ok(())
}
