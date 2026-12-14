// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Honey records and the detection bound.
//!
//! A honey record is a decoy placed among real records. Its marker is 32 random bytes that
//! the caller writes into the decoy; the ledger keeps only the dual digest of the marker, so it
//! holds nothing that decrypts or forges anything. When a decrypted value shows up in a place
//! it should never be (a log, an export, a leaked dump), [`HoneyLedger::observe`] recognises it.
//!
//! If a thief reads `m` records chosen at random from `N` records of which `h` are honey, the
//! probability that at least one honey record is among them is at least `1 - (1 - h/N)^m`.

use std::collections::BTreeMap;

use abri_core::enc::decode_exact;
use abri_core::{digest2, Encoder, Error, Result, Zeroizing};

use crate::labels;

/// Length of a honey marker in bytes.
pub const MARKER_LEN: usize = 32;

/// Returns `1 - (1 - h/N)^m`, the detection bound: the chance that reading `m` records at
/// random (with replacement) touches at least one of `h` honey records among `n`.
///
/// The exact chance without replacement is never smaller, so the bound is conservative.
/// Returns 0 when `n` is 0 or `h` is 0, and 1 when `h >= n`.
pub fn detection_bound(h: u64, n: u64, m: u64) -> f64 {
    if n == 0 || h == 0 {
        return 0.0;
    }
    if h >= n {
        return if m == 0 { 0.0 } else { 1.0 };
    }
    let miss = 1.0 - (h as f64) / (n as f64);
    1.0 - miss.powf(m as f64)
}

/// Returns the exact detection chance for `m` distinct records drawn without replacement:
/// `1 - C(N-h, m) / C(N, m)`.
pub fn detection_exact(h: u64, n: u64, m: u64) -> f64 {
    if n == 0 || h == 0 || m == 0 {
        return 0.0;
    }
    if m > n - h.min(n) {
        return 1.0;
    }
    let mut miss = 1.0f64;
    for i in 0..m {
        miss *= ((n - h - i) as f64) / ((n - i) as f64);
    }
    1.0 - miss
}

/// Returns the smallest `m` for which [`detection_bound`] reaches `target` (a probability in
/// `(0, 1)`), or `None` when it never does (no honey records, or `target` outside the range).
pub fn records_needed(h: u64, n: u64, target: f64) -> Option<u64> {
    if n == 0 || h == 0 || !(target > 0.0 && target < 1.0) {
        return None;
    }
    if h >= n {
        return Some(1);
    }
    let miss = 1.0 - (h as f64) / (n as f64);
    let mut m = ((1.0 - target).ln() / miss.ln()).ceil().max(1.0) as u64;
    while detection_bound(h, n, m) < target {
        m += 1;
    }
    while m > 1 && detection_bound(h, n, m - 1) >= target {
        m -= 1;
    }
    Some(m)
}

/// Returns the smallest number of honey records `h` out of `n` for which a thief who reads `m`
/// records is detected with probability at least `target`, or `None` when `m` is 0 or `target`
/// is outside `(0, 1)`.
pub fn honey_needed(n: u64, m: u64, target: f64) -> Option<u64> {
    if n == 0 || m == 0 || !(target > 0.0 && target < 1.0) {
        return None;
    }
    let (mut lo, mut hi) = (1u64, n);
    if detection_bound(hi, n, m) < target {
        return None;
    }
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if detection_bound(mid, n, m) >= target {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    Some(lo)
}

/// Entry of the ledger for one honey record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoneyEntry {
    /// Where the decoy was placed (store, table or tenant name); public.
    pub location: String,
    /// Time of placement.
    pub planted_at: u64,
    /// Time of the first sighting, if any.
    pub tripped_at: Option<u64>,
}

/// A sighting of a honey marker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    /// Digest of the marker that was seen.
    pub marker_digest: [u8; 64],
    /// Where the decoy had been placed.
    pub location: String,
    /// Time of the sighting.
    pub at: u64,
}

/// Ledger of honey records: marker digests, locations and sightings, plus the count of all
/// records in the store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HoneyLedger {
    total_records: u64,
    entries: BTreeMap<[u8; 64], HoneyEntry>,
}

impl HoneyLedger {
    /// Creates an empty ledger for a store of `total_records` records (honey included).
    pub fn new(total_records: u64) -> Self {
        Self {
            total_records,
            entries: BTreeMap::new(),
        }
    }

    /// Sets the number of records in the store, honey included.
    pub fn set_total(&mut self, total_records: u64) {
        self.total_records = total_records;
    }

    /// Returns the number of records in the store.
    pub fn total(&self) -> u64 {
        self.total_records
    }

    /// Returns the number of honey records.
    pub fn honey_count(&self) -> u64 {
        self.entries.len() as u64
    }

    /// Returns the digest of a marker.
    pub fn marker_digest(marker: &[u8]) -> [u8; 64] {
        digest2(labels::HONEY, &[marker])
    }

    /// Plants a honey record at `location`: draws a random marker, stores its digest and
    /// returns the marker for the caller to write into the decoy. The ledger keeps no copy.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Random`] when operating system randomness is unavailable.
    pub fn plant(&mut self, location: &str, now: u64) -> Result<Zeroizing<Vec<u8>>> {
        let mut marker = Zeroizing::new(vec![0u8; MARKER_LEN]);
        getrandom::fill(&mut marker).map_err(|_| Error::Random)?;
        self.entries.insert(
            Self::marker_digest(&marker),
            HoneyEntry {
                location: location.to_owned(),
                planted_at: now,
                tripped_at: None,
            },
        );
        Ok(marker)
    }

    /// Checks `value`, a decrypted field or a value found in the wild, against the markers.
    /// Returns a [`Detection`] when it is a marker; the first sighting time is kept.
    pub fn observe(&mut self, value: &[u8], now: u64) -> Option<Detection> {
        let digest = Self::marker_digest(value);
        let entry = self.entries.get_mut(&digest)?;
        entry.tripped_at.get_or_insert(now);
        Some(Detection {
            marker_digest: digest,
            location: entry.location.clone(),
            at: now,
        })
    }

    /// Returns the entries that have been seen.
    pub fn tripped(&self) -> Vec<(&[u8; 64], &HoneyEntry)> {
        self.entries
            .iter()
            .filter(|(_, e)| e.tripped_at.is_some())
            .collect()
    }

    /// Returns the detection bound `1 - (1 - h/N)^m` for this ledger.
    pub fn bound(&self, m: u64) -> f64 {
        detection_bound(self.honey_count(), self.total_records, m)
    }

    /// Returns the number of records a thief must read before the bound reaches `target`.
    pub fn records_to_detect(&self, target: f64) -> Option<u64> {
        records_needed(self.honey_count(), self.total_records, target)
    }

    /// Returns the canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_u64(self.total_records)
            .put_u32(self.entries.len() as u32);
        for (d, en) in &self.entries {
            e.put_bytes(d).put_str(&en.location).put_u64(en.planted_at);
            match en.tripped_at {
                Some(t) => e.put_bool(true).put_u64(t),
                None => e.put_bool(false),
            };
        }
        e.finish()
    }

    /// Decodes a ledger.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed encoding, trailing bytes, a duplicate digest or more
    /// honey records than records.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let l = decode_exact(bytes, |d| {
            let total_records = d.get_u64()?;
            let n = d.get_u32()?;
            let mut entries = BTreeMap::new();
            for _ in 0..n {
                let id = d.get_bytes()?;
                let digest: [u8; 64] = id
                    .try_into()
                    .map_err(|_| Error::NonCanonical("marker digest"))?;
                let location = d.get_str()?.to_owned();
                let planted_at = d.get_u64()?;
                let tripped_at = if d.get_bool()? {
                    Some(d.get_u64()?)
                } else {
                    None
                };
                if entries
                    .insert(
                        digest,
                        HoneyEntry {
                            location,
                            planted_at,
                            tripped_at,
                        },
                    )
                    .is_some()
                {
                    return Err(Error::NonCanonical("duplicate honey digest"));
                }
            }
            Ok(HoneyLedger {
                total_records,
                entries,
            })
        })?;
        if l.honey_count() > l.total_records {
            return Err(Error::NonCanonical("more honey records than records"));
        }
        Ok(l)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bound_matches_the_formula() {
        assert!((detection_bound(10, 1000, 100) - (1.0 - 0.99f64.powi(100))).abs() < 1e-12);
        assert_eq!(detection_bound(0, 1000, 100), 0.0);
        assert_eq!(detection_bound(5, 1000, 0), 0.0);
        assert_eq!(detection_bound(1000, 1000, 1), 1.0);
        assert_eq!(detection_bound(5, 0, 1), 0.0);
        assert!(detection_bound(1, 100, 1) < detection_bound(1, 100, 2));
        assert!(detection_bound(1, 100, 10) < detection_bound(2, 100, 10));
    }

    #[test]
    fn bound_never_exceeds_the_exact_chance() {
        for (h, n, m) in [
            (1, 10, 3),
            (5, 100, 20),
            (10, 1000, 100),
            (3, 50, 49),
            (20, 40, 5),
        ] {
            let b = detection_bound(h, n, m);
            let e = detection_exact(h, n, m);
            assert!(b <= e + 1e-12, "{h} {n} {m}: {b} > {e}");
        }
        assert_eq!(detection_exact(3, 10, 8), 1.0);
        assert_eq!(detection_exact(0, 10, 8), 0.0);
        assert!((detection_exact(1, 10, 5) - 0.5).abs() < 1e-12);
    }

    #[test]
    fn sizing_functions_are_tight() {
        let m = records_needed(10, 1000, 0.95).unwrap();
        assert!(detection_bound(10, 1000, m) >= 0.95);
        assert!(detection_bound(10, 1000, m - 1) < 0.95);
        let h = honey_needed(10_000, 500, 0.99).unwrap();
        assert!(detection_bound(h, 10_000, 500) >= 0.99);
        assert!(detection_bound(h - 1, 10_000, 500) < 0.99);
        assert_eq!(records_needed(0, 10, 0.5), None);
        assert_eq!(records_needed(1, 10, 1.0), None);
        assert_eq!(honey_needed(10, 0, 0.5), None);
        assert_eq!(honey_needed(10, 1, 0.99), Some(10));
        assert_eq!(honey_needed(10, 1, 1.0), None);
    }

    #[test]
    fn ledger_keeps_only_digests_and_detects_markers() {
        let mut l = HoneyLedger::new(1000);
        let marker = l.plant("customers", 10).unwrap();
        let _ = l.plant("customers", 11).unwrap();
        assert_eq!(l.honey_count(), 2);
        let enc = l.encode();
        assert!(
            !enc.windows(MARKER_LEN).any(|w| w == &marker[..]),
            "ledger must not hold the marker"
        );
        assert!(l.observe(b"ordinary value", 20).is_none());
        let d = l.observe(&marker, 30).unwrap();
        assert_eq!((d.location.as_str(), d.at), ("customers", 30));
        l.observe(&marker, 40);
        assert_eq!(l.tripped().len(), 1);
        assert_eq!(l.tripped()[0].1.tripped_at, Some(30));
        let mut near = marker.to_vec();
        near[0] ^= 1;
        assert!(l.observe(&near, 50).is_none());
        assert!((l.bound(100) - detection_bound(2, 1000, 100)).abs() < 1e-15);
        assert!(l.records_to_detect(0.5).unwrap() > 1);
    }

    #[test]
    fn ledger_round_trips_and_rejects_garbage() {
        let mut l = HoneyLedger::new(50);
        let m = l.plant("a", 1).unwrap();
        l.observe(&m, 2);
        assert_eq!(HoneyLedger::decode(&l.encode()).unwrap(), l);
        assert!(HoneyLedger::decode(&l.encode()[..30]).is_err());
        let mut tiny = l.clone();
        tiny.set_total(0);
        assert!(HoneyLedger::decode(&tiny.encode()).is_err());
        let mut extra = l.encode();
        extra.push(1);
        assert!(HoneyLedger::decode(&extra).is_err());
    }
}
