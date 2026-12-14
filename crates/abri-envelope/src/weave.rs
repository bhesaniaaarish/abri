// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The weave over `&dyn KemStrand` values, and the ratchet of the relationship secret.

use abri_core::{dkdf_pair, ek_digest, labels, weave, Encoder, KemStrand, KeyPair, Zeroizing};

use crate::error::{Error, Result};

/// One strand on the sender side: the mechanism and the recipient's encapsulation key.
#[derive(Clone, Copy)]
pub struct StrandEncaps<'a> {
    /// The mechanism.
    pub strand: &'a dyn KemStrand,
    /// The recipient's encapsulation key for this strand.
    pub ek: &'a [u8],
}

/// One strand on the recipient side.
#[derive(Clone, Copy)]
pub struct StrandDecaps<'a> {
    /// The mechanism.
    pub strand: &'a dyn KemStrand,
    /// The recipient's decapsulation key.
    pub dk: &'a [u8],
    /// The recipient's own encapsulation key, hashed into the weave.
    pub ek: &'a [u8],
}

/// The result of encapsulating to every strand: the ciphertexts and the weave key pair.
pub struct Woven {
    /// Weave key pair.
    pub key: KeyPair,
    /// Strand ciphertexts, in strand order.
    pub cts: Vec<Vec<u8>>,
}

/// Largest number of validated encapsulation keys the process remembers.
const KEY_CACHE_MAX: usize = 4096;

type KeyCache = std::sync::Mutex<std::collections::HashSet<(abri_core::AlgId, [u8; 64])>>;

fn key_cache() -> &'static KeyCache {
    static CACHE: std::sync::OnceLock<KeyCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// Validates an encapsulation key once per process: the structural check of a key that already
/// passed (same mechanism, same digest of the key) is skipped. Only successes are remembered, the
/// cache holds public data only, and it is cleared when it reaches [`KEY_CACHE_MAX`] entries.
fn check_key_cached(s: &StrandEncaps<'_>, ekd: &[u8; 64]) -> Result<()> {
    let id = (s.strand.alg(), *ekd);
    if let Ok(c) = key_cache().lock() {
        if c.contains(&id) {
            return Ok(());
        }
    }
    s.strand.check_ek(s.ek)?;
    if let Ok(mut c) = key_cache().lock() {
        if c.len() >= KEY_CACHE_MAX {
            c.clear();
        }
        c.insert(id);
    }
    Ok(())
}

fn encaps_one(s: &StrandEncaps<'_>, ekd: &[u8; 64]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    check_key_cached(s, ekd)?;
    if s.ek.len() != s.strand.ek_len() {
        return Err(abri_core::Error::InvalidLength {
            what: "encapsulation key",
            expected: s.strand.ek_len(),
            actual: s.ek.len(),
        }
        .into());
    }
    let (ct, ss) = s.strand.encaps(s.ek)?;
    if ct.len() != s.strand.ct_len() {
        return Err(Error::Format(
            "strand produced a ciphertext of the wrong length",
        ));
    }
    Ok((ct, ss))
}

/// Runs `f` over every index, on one thread per index when there is more than one, and returns
/// the results in index order. Each call draws its own randomness from the operating system, so
/// no generator is shared and the order of the results never depends on thread timing.
fn ordered_parallel<T: Send, F>(n: usize, parallel: bool, f: F) -> Vec<T>
where
    F: Fn(usize) -> T + Sync,
{
    if !parallel || n < 2 {
        return (0..n).map(f).collect();
    }
    let f = &f;
    std::thread::scope(|sc| {
        let handles: Vec<_> = (0..n).map(|i| sc.spawn(move || f(i))).collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    })
}

/// Encapsulates to every strand and weaves the results.
///
/// The strands run in parallel, one thread each, and the results are collected in strand order,
/// so the output is the one [`weave_encaps_sequential`] gives for the same randomness. Each strand
/// draws its own randomness; the first error in strand order is returned.
///
/// `secret` is the relationship secret pair, or [`KeyPair::zero`] at first contact.
/// `header_core` must be self-delimiting (the envelope passes a 64-byte digest).
///
/// # Errors
///
/// Returns an error when a key has the wrong length or a strand fails.
pub fn weave_encaps(
    secret: &KeyPair,
    header_core: &[u8],
    strands: &[StrandEncaps<'_>],
) -> Result<Woven> {
    weave_encaps_with(secret, header_core, strands, true)
}

/// The sequential path of [`weave_encaps`]: the reference its output is tested against.
///
/// # Errors
///
/// As [`weave_encaps`].
pub fn weave_encaps_sequential(
    secret: &KeyPair,
    header_core: &[u8],
    strands: &[StrandEncaps<'_>],
) -> Result<Woven> {
    weave_encaps_with(secret, header_core, strands, false)
}

fn weave_encaps_with(
    secret: &KeyPair,
    header_core: &[u8],
    strands: &[StrandEncaps<'_>],
    parallel: bool,
) -> Result<Woven> {
    let ekds: Vec<[u8; 64]> = strands.iter().map(|s| ek_digest(s.ek)).collect();
    let results = ordered_parallel(strands.len(), parallel, |i| {
        encaps_one(&strands[i], &ekds[i])
    });
    let mut sss: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(strands.len());
    let mut cts = Vec::with_capacity(strands.len());
    for r in results {
        let (ct, ss) = r?;
        cts.push(ct);
        sss.push(ss);
    }
    let parts: Vec<(&[u8], &[u8], &[u8; 64])> = sss
        .iter()
        .zip(&cts)
        .zip(&ekds)
        .map(|((ss, ct), ekd)| (ss.as_slice(), ct.as_slice(), ekd))
        .collect();
    Ok(Woven {
        key: weave(secret, header_core, &parts),
        cts,
    })
}

/// Decapsulates every strand and weaves the results; the counterpart of [`weave_encaps`].
///
/// # Errors
///
/// Returns an error when the counts or lengths differ or a strand fails.
pub fn weave_decaps(
    secret: &KeyPair,
    header_core: &[u8],
    strands: &[StrandDecaps<'_>],
    cts: &[&[u8]],
) -> Result<KeyPair> {
    if strands.len() != cts.len() {
        return Err(Error::InvalidArgument(
            "strand and ciphertext counts differ",
        ));
    }
    let results = ordered_parallel(strands.len(), true, |i| {
        let (s, ct) = (&strands[i], cts[i]);
        if ct.len() != s.strand.ct_len() {
            return Err(abri_core::Error::InvalidLength {
                what: "strand ciphertext",
                expected: s.strand.ct_len(),
                actual: ct.len(),
            });
        }
        s.strand.decaps(s.dk, ct)
    });
    let mut sss: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(strands.len());
    for r in results {
        sss.push(r?);
    }
    let ekds: Vec<[u8; 64]> = strands.iter().map(|s| ek_digest(s.ek)).collect();
    let parts: Vec<(&[u8], &[u8], &[u8; 64])> = sss
        .iter()
        .zip(cts)
        .zip(&ekds)
        .map(|((ss, ct), ekd)| (ss.as_slice(), *ct, ekd))
        .collect();
    Ok(weave(secret, header_core, &parts))
}

/// Returns the relationship secret of `next_epoch`:
/// `dkdf_pair(secret, be64(next_epoch) || lp(context), "ABRI-RATCHET-v3")`.
///
/// The step is one way: the new pair reveals nothing about the old one unless a derivation
/// primitive fails in both of its constructions.
pub fn ratchet_step(secret: &KeyPair, next_epoch: u64, context: &[u8]) -> KeyPair {
    let mut e = Encoder::new();
    e.put_u64(next_epoch).put_bytes(context);
    dkdf_pair(secret, e.as_bytes(), labels::RATCHET)
}

/// Largest number of epochs that [`Ratchet::advance_to`] moves in one call.
///
/// The epoch of a wrap is read before anything is authenticated, so an unbounded distance
/// would let a forged envelope pin a receiver in the ratchet loop (a regression test covers it). A
/// receiver that is more than 64 epochs behind its sender must be re-provisioned or advanced
/// in steps under operator control.
pub const MAX_EPOCH_AHEAD: u64 = 64;

/// The relationship secret and its epoch, advanced by the ratchet.
pub struct Ratchet {
    secret: KeyPair,
    epoch: u64,
}

impl Ratchet {
    /// Starts a ratchet at `epoch` with `secret`.
    pub fn new(secret: KeyPair, epoch: u64) -> Self {
        Self { secret, epoch }
    }

    /// Returns the current epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Returns the current secret pair.
    pub fn secret(&self) -> &KeyPair {
        &self.secret
    }

    /// Advances one epoch; the old secret is zeroized when it is replaced.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] when the epoch counter would overflow.
    pub fn advance(&mut self, context: &[u8]) -> Result<()> {
        let next = self
            .epoch
            .checked_add(1)
            .ok_or(Error::InvalidArgument("epoch overflow"))?;
        self.secret = ratchet_step(&self.secret, next, context);
        self.epoch = next;
        Ok(())
    }

    /// Advances to `target` epoch, one step at a time, with the same `context` at each step.
    ///
    /// The distance is checked before any derivation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] when `target` is below the current epoch and
    /// [`Error::EpochTooFar`] when it is more than [`MAX_EPOCH_AHEAD`] epochs ahead.
    pub fn advance_to(&mut self, target: u64, context: &[u8]) -> Result<()> {
        if target < self.epoch {
            return Err(Error::InvalidArgument("the ratchet cannot move backward"));
        }
        if target - self.epoch > MAX_EPOCH_AHEAD {
            return Err(Error::EpochTooFar);
        }
        while self.epoch < target {
            self.advance(context)?;
        }
        Ok(())
    }
}
