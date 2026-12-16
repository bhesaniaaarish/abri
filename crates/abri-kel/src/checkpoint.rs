// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Witnessed checkpoints.
//!
//! A checkpoint body fixes the log head at a checkpoint number and carries the validity `V`
//! fixed at inception. Each of the `W = 3f + 1` witnesses cosigns the body together with a
//! time reading; the checkpoint is certified by `w = 2f + 1` valid cosignatures. The certified
//! time is the median of the cosigner times and every cosigner time must lie within the
//! permitted skew of that median.
//!
//! An honest [`Witness`] cosigns only a body that extends its own copy of the log (next
//! number, previous checkpoint digest, event count and head), carries exactly the validity
//! `V`, names a time within [`crate::types::CLOCK_TOLERANCE_SECS`] of its own clock, and comes
//! at least one witness period `P` after its own last cosignature (the cadence rule). A
//! witness that missed checkpoints cosigns again once `P` has passed, so a missed checkpoint
//! never removes it from the set. Verifiers independently reject a certified time less than
//! `P` after the previous certified time, so `D` checkpoints take at least `D * P` seconds of
//! certified time.
//!
//! Safety argument: an honest witness cosigns at most one body per (controller, number),
//! never a number below one it has cosigned, and only bodies that extend its verified copy of
//! the log ([`WitnessGuard`], [`Witness::cosign`]). Two quorums of size
//! `2f + 1` out of `3f + 1` intersect in at least `f + 1` witnesses, so at most `f` faulty
//! witnesses cannot make two conflicting bodies for one number both reach quorum. With at
//! most `f` faulty cosigners the median lies between two honest times.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use abri_core::enc::{decode_exact, Decoder, Encoder};
use abri_core::{digest2, Error as CoreError, Zeroizing};
use abri_sig::SignatureScheme;

use crate::error::{KelError, Result};
use crate::labels;
use crate::types::{
    Cadence, ControllerId, WitnessConfig, CLOCK_TOLERANCE_SECS, DIGEST_LEN, MAX_WITNESSES,
};

/// The content that witnesses cosign.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CheckpointBody {
    /// The controller.
    pub controller: ControllerId,
    /// Checkpoint number, starting at one.
    pub number: u64,
    /// Digest of the previous checkpoint body (all zero for number one).
    pub prev: [u8; DIGEST_LEN],
    /// Number of events covered.
    pub event_count: u64,
    /// Digest of the last covered event.
    pub head: [u8; DIGEST_LEN],
    /// Validity period in seconds, counted from the certified time; always the validity `V`
    /// fixed at inception.
    pub validity_secs: u64,
}

impl CheckpointBody {
    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_bytes(&self.controller.0)
            .put_u64(self.number)
            .put_bytes(&self.prev)
            .put_u64(self.event_count)
            .put_bytes(&self.head)
            .put_u64(self.validity_secs);
        e.finish()
    }

    fn decode_from(d: &mut Decoder<'_>) -> core::result::Result<Self, CoreError> {
        Ok(Self {
            controller: ControllerId(d.get_array::<DIGEST_LEN>()?),
            number: d.get_u64()?,
            prev: d.get_array::<DIGEST_LEN>()?,
            event_count: d.get_u64()?,
            head: d.get_array::<DIGEST_LEN>()?,
            validity_secs: d.get_u64()?,
        })
    }

    /// Strict decoding.
    ///
    /// # Errors
    ///
    /// Fails on truncation or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Ok(decode_exact(bytes, Self::decode_from)?)
    }

    /// The dual digest of the body.
    pub fn digest(&self) -> [u8; DIGEST_LEN] {
        digest2(labels::CHECKPOINT, &[&self.encode()])
    }
}

/// One witness's cosignature: its index, its clock reading and its signature.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Cosignature {
    /// Index into the witness set.
    pub witness: u32,
    /// The witness's clock reading, in seconds.
    pub time: u64,
    /// Signature over the cosigned message.
    pub signature: Vec<u8>,
}

/// The message a witness signs: body digest and its own time.
pub fn cosign_message(body_digest: &[u8; DIGEST_LEN], time: u64) -> Vec<u8> {
    let mut e = Encoder::new();
    e.put_bytes(body_digest).put_u64(time);
    e.finish()
}

/// Makes a cosignature without any consistency check. It is not the honest path: an honest
/// witness uses [`Witness::cosign`], which adds every check; this function exists to model
/// faulty witnesses in tests and for tools that apply the same checks themselves.
///
/// # Errors
///
/// Propagates signing failures.
pub fn sign_cosignature(
    scheme: &dyn SignatureScheme,
    sk: &[u8],
    index: u32,
    body: &CheckpointBody,
    time: u64,
) -> Result<Cosignature> {
    let signature = scheme.sign(
        sk,
        &cosign_message(&body.digest(), time),
        labels::COSIGN.as_bytes(),
    )?;
    Ok(Cosignature {
        witness: index,
        time,
        signature,
    })
}

/// What a verified certificate establishes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Certified {
    /// Checkpoint number.
    pub number: u64,
    /// Median of the cosigner times.
    pub time: u64,
    /// End of the validity period by the witnesses' clocks, `time + V`.
    pub valid_until: u64,
    /// Digest of the checkpoint body.
    pub digest: [u8; DIGEST_LEN],
    /// Skew bound of the witness set that certified it.
    pub max_skew_secs: u64,
}

/// A checkpoint body with its cosignatures, strictly increasing by witness index.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Certificate {
    /// The body.
    pub body: CheckpointBody,
    /// Cosignatures in strictly increasing witness order.
    pub cosignatures: Vec<Cosignature>,
}

impl Certificate {
    /// Collects cosignatures for a body, ordering them by witness index. Duplicates are
    /// rejected when the certificate is verified.
    pub fn assemble(body: CheckpointBody, mut cosignatures: Vec<Cosignature>) -> Self {
        cosignatures.sort_by_key(|c| c.witness);
        Self { body, cosignatures }
    }

    /// Verifies the certificate against a witness set.
    ///
    /// # Errors
    ///
    /// Fails when a witness is unknown or repeated, fewer than `2f + 1` cosignatures are
    /// present, a signature does not verify, or a cosigner time is further than the skew
    /// bound from the median.
    pub fn verify(&self, scheme: &dyn SignatureScheme, cfg: &WitnessConfig) -> Result<Certified> {
        let need = cfg.quorum();
        if self.cosignatures.len() < need {
            return Err(KelError::QuorumNotReached {
                have: self.cosignatures.len(),
                need,
            });
        }
        let digest = self.body.digest();
        let mut last: Option<u32> = None;
        for c in &self.cosignatures {
            if last.is_some_and(|l| c.witness <= l) {
                return Err(KelError::DuplicateWitness);
            }
            last = Some(c.witness);
            let key = cfg
                .keys
                .get(c.witness as usize)
                .ok_or(KelError::UnknownWitness(c.witness))?;
            scheme
                .verify(
                    key,
                    &cosign_message(&digest, c.time),
                    &c.signature,
                    labels::COSIGN.as_bytes(),
                )
                .map_err(|_| KelError::BadSignature("witness cosignature"))?;
        }
        let mut times: Vec<u64> = self.cosignatures.iter().map(|c| c.time).collect();
        times.sort_unstable();
        let median = times[(times.len() - 1) / 2];
        if times.iter().any(|t| t.abs_diff(median) > cfg.max_skew_secs) {
            return Err(KelError::SkewExceeded);
        }
        let valid_until = median
            .checked_add(self.body.validity_secs)
            .ok_or(KelError::TimeOverflow)?;
        Ok(Certified {
            number: self.body.number,
            time: median,
            valid_until,
            digest,
            max_skew_secs: cfg.max_skew_secs,
        })
    }

    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_bytes(&self.body.encode());
        e.put_u32(u32::try_from(self.cosignatures.len()).expect("cosignature count fits u32"));
        for c in &self.cosignatures {
            e.put_u32(c.witness).put_u64(c.time).put_bytes(&c.signature);
        }
        e.finish()
    }

    /// Strict decoding.
    ///
    /// # Errors
    ///
    /// Fails on truncation, trailing bytes or a malformed body.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let (body, cosignatures) = decode_exact(bytes, |d| {
            let body = d.get_bytes()?.to_vec();
            let n = d.get_u32()? as usize;
            if n > MAX_WITNESSES {
                return Err(CoreError::NonCanonical("too many cosignatures"));
            }
            let mut cs = Vec::with_capacity(n);
            for _ in 0..n {
                cs.push(Cosignature {
                    witness: d.get_u32()?,
                    time: d.get_u64()?,
                    signature: d.get_bytes()?.to_vec(),
                });
            }
            Ok((body, cs))
        })?;
        Ok(Self {
            body: CheckpointBody::decode(&body)?,
            cosignatures,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Last {
    number: u64,
    digest: [u8; DIGEST_LEN],
    event_count: u64,
    time: u64,
}

/// The consistency and cadence rule of an honest witness, free of any cryptography.
///
/// It admits a body only if it carries the validity `V`, and either is exactly the body
/// last admitted for its number, or, when the witness has cosigned for the controller before,
/// comes after the last admitted body (a larger
/// number; `prev` equal to its digest when the number is the next one; non-decreasing event
/// count) at a time, and with an own clock, at least `P` after that cosignature. Hence an
/// honest witness never signs two different bodies for one (controller, number), never moves
/// backward, and never cosigns twice within `P`.
///
/// A witness that was not in the quorum of some checkpoints (unreachable, slow, restarted)
/// cosigns again as soon as its clock is `P` after its last cosignature: the gap is allowed,
/// and [`Witness::cosign`] checks that the body extends the witness's verified copy of the
/// log, which includes the checkpoints it missed. Without that, one missed
/// checkpoint would remove a witness for good and silently lower the fault tolerance.
///
/// The guard must survive restarts: [`WitnessGuard::encode`] gives a durable encoding, and a
/// [`Witness`] built with [`Witness::with_store`] persists it before releasing each
/// cosignature.
///
/// The guard keeps only the last cosignature per controller: every number at or
/// below it is refused (the last one is admitted again only with the same body), so earlier
/// entries would never change a decision, and the durable guard stays one entry per controller.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WitnessGuard {
    last: BTreeMap<ControllerId, Last>,
}

impl WitnessGuard {
    /// Creates an empty guard.
    pub fn new() -> Self {
        Self::default()
    }

    /// Admits or refuses `body` to be cosigned with `time` when the witness's own clock reads
    /// `now`, recording it when admitted.
    ///
    /// # Errors
    ///
    /// [`KelError::WitnessConflict`] for a different body at the last signed number;
    /// [`KelError::WitnessRefused`] when the validity is not `V`, the number is below the last
    /// signed one, the body does not extend the last one, or the cadence rule fails.
    pub fn admit(
        &mut self,
        body: &CheckpointBody,
        time: u64,
        now: u64,
        cadence: Cadence,
    ) -> Result<()> {
        if body.validity_secs != cadence.validity_secs {
            return Err(KelError::WitnessRefused(
                "validity differs from the validity fixed at inception",
            ));
        }
        let digest = body.digest();
        if let Some(l) = self.last.get(&body.controller) {
            if body.number == l.number {
                return if l.digest == digest {
                    Ok(())
                } else {
                    Err(KelError::WitnessConflict)
                };
            }
            if body.number < l.number {
                return Err(KelError::WitnessRefused(
                    "checkpoint number is not after the last cosigned one",
                ));
            }
            if l.number.checked_add(1) == Some(body.number) && body.prev != l.digest {
                return Err(KelError::WitnessRefused(
                    "checkpoint does not chain to the last one",
                ));
            }
            if body.event_count < l.event_count {
                return Err(KelError::WitnessRefused("event count moved backward"));
            }
            let earliest = l
                .time
                .checked_add(cadence.period_secs)
                .ok_or(KelError::Exhausted("witness time"))?;
            if now < earliest || time < earliest {
                return Err(KelError::WitnessRefused(
                    "less than one witness period since the last cosignature",
                ));
            }
        }
        self.last.insert(
            body.controller,
            Last {
                number: body.number,
                digest,
                event_count: body.event_count,
                time,
            },
        );
        Ok(())
    }

    /// The number of the last checkpoint of `controller` that this guard admitted.
    pub fn last_number(&self, controller: ControllerId) -> Option<u64> {
        self.last.get(&controller).map(|l| l.number)
    }

    /// Durable encoding of the guard: the last cosignature per controller, in controller order.
    ///
    /// ```text
    /// u32 m || (controller[64] || u64 number || digest[64] || u64 event_count || u64 time)*
    /// ```
    ///
    /// # Panics
    ///
    /// Panics when the guard holds more than `u32::MAX` controllers.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_u32(u32::try_from(self.last.len()).expect("guard size fits u32"));
        for (c, l) in &self.last {
            e.put_bytes(&c.0)
                .put_u64(l.number)
                .put_bytes(&l.digest)
                .put_u64(l.event_count)
                .put_u64(l.time);
        }
        e.finish()
    }

    /// Strict decoding of [`WitnessGuard::encode`].
    ///
    /// # Errors
    ///
    /// Fails on truncation, trailing bytes or controllers out of canonical order.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let g = decode_exact(bytes, |d| {
            let mut g = WitnessGuard::new();
            let m = d.get_u32()?;
            let mut prev: Option<ControllerId> = None;
            for _ in 0..m {
                let c = ControllerId(d.get_array::<DIGEST_LEN>()?);
                if prev.is_some_and(|p| p >= c) {
                    return Err(CoreError::NonCanonical("guard entries out of order"));
                }
                prev = Some(c);
                let l = Last {
                    number: d.get_u64()?,
                    digest: d.get_array::<DIGEST_LEN>()?,
                    event_count: d.get_u64()?,
                    time: d.get_u64()?,
                };
                g.last.insert(c, l);
            }
            Ok(g)
        })?;
        Ok(g)
    }
}

/// Durable storage of a witness's [`WitnessGuard`], so that a restart cannot erase the record
/// of the checkpoint numbers it has signed.
pub trait GuardStore: Send + Sync {
    /// Returns the stored encoding, or `None` when nothing was stored yet.
    ///
    /// # Errors
    ///
    /// Fails when the storage cannot be read.
    fn load(&self) -> Result<Option<Vec<u8>>>;

    /// Stores `bytes` durably; it must not return before the bytes would survive a crash.
    ///
    /// # Errors
    ///
    /// Fails when the bytes could not be stored durably; the witness then refuses to cosign.
    fn persist(&self, bytes: &[u8]) -> Result<()>;
}

/// A [`GuardStore`] in one file, replaced atomically: the bytes are written to a temporary
/// file beside it, flushed to disk, and renamed over it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileGuardStore {
    path: std::path::PathBuf,
}

impl FileGuardStore {
    /// A store at `path`.
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl GuardStore for FileGuardStore {
    fn load(&self) -> Result<Option<Vec<u8>>> {
        match std::fs::read(&self.path) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(KelError::GuardStore(
                "the witness guard file cannot be read",
            )),
        }
    }

    fn persist(&self, bytes: &[u8]) -> Result<()> {
        use std::io::Write;
        let mut tmp = self.path.clone().into_os_string();
        tmp.push(".tmp");
        let tmp = std::path::PathBuf::from(tmp);
        let fail = |_| KelError::GuardStore("the witness guard could not be stored");
        let mut f = std::fs::File::create(&tmp).map_err(fail)?;
        f.write_all(bytes).map_err(fail)?;
        f.sync_all().map_err(fail)?;
        drop(f);
        std::fs::rename(&tmp, &self.path).map_err(fail)?;
        if let Some(dir) = self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            if let Ok(d) = std::fs::File::open(dir) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    }
}

/// A source of the current time in seconds, as read by a witness.
pub trait Clock: Send + Sync {
    /// The current time in seconds.
    fn now(&self) -> u64;
}

/// The operating system wall clock, in seconds since the Unix epoch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }
}

/// A clock set by hand, for simulations and tests.
#[derive(Debug, Default)]
pub struct ManualClock(AtomicU64);

impl ManualClock {
    /// Creates a clock reading `t`.
    pub fn new(t: u64) -> Self {
        Self(AtomicU64::new(t))
    }

    /// Sets the reading to `t`.
    pub fn set(&self, t: u64) {
        self.0.store(t, Ordering::SeqCst);
    }

    /// Advances the reading by `secs`, saturating.
    pub fn advance(&self, secs: u64) {
        let t = self.0.load(Ordering::SeqCst);
        self.0.store(t.saturating_add(secs), Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// An honest witness: a signing key, an index, its own clock, a [`WitnessGuard`] and,
/// in production, a [`GuardStore`] that keeps the guard across restarts.
pub struct Witness {
    index: u32,
    signing_key: Zeroizing<Vec<u8>>,
    guard: WitnessGuard,
    clock: Arc<dyn Clock>,
    store: Option<Arc<dyn GuardStore>>,
}

impl Witness {
    /// Creates a witness with the given index in the witness set, signing key and clock, whose
    /// guard lives in memory only. A deployed witness uses [`Witness::with_store`]: a guard
    /// lost in a restart could let it sign a second body for a number it already signed.
    pub fn new(index: u32, signing_key: Zeroizing<Vec<u8>>, clock: Arc<dyn Clock>) -> Self {
        Self {
            index,
            signing_key,
            guard: WitnessGuard::new(),
            clock,
            store: None,
        }
    }

    /// Creates a witness whose guard is loaded from `store` and persisted to it before every
    /// cosignature is released.
    ///
    /// # Errors
    ///
    /// Fails when the store cannot be read or holds a malformed guard.
    pub fn with_store(
        index: u32,
        signing_key: Zeroizing<Vec<u8>>,
        clock: Arc<dyn Clock>,
        store: Arc<dyn GuardStore>,
    ) -> Result<Self> {
        let guard = match store.load()? {
            Some(bytes) => WitnessGuard::decode(&bytes)?,
            None => WitnessGuard::new(),
        };
        Ok(Self {
            index,
            signing_key,
            guard,
            clock,
            store: Some(store),
        })
    }

    /// The guard of this witness, read only.
    pub fn guard(&self) -> &WitnessGuard {
        &self.guard
    }

    /// Index of this witness.
    pub fn index(&self) -> u32 {
        self.index
    }

    /// The honest cosigning path. Cosigns `body` with `time` only if the body is exactly the
    /// next checkpoint of `kel` (this witness's verified copy of the log, including any
    /// checkpoints this witness did not cosign: number, previous checkpoint digest, event count
    /// and head), carries the validity `V`, `time` lies within [`CLOCK_TOLERANCE_SECS`] of this
    /// witness's clock, and both `time` and the clock are at least `P` after this witness's
    /// last cosignature and after the last certified time of `kel`. With a store, the updated
    /// guard is persisted before the cosignature is made.
    ///
    /// # Errors
    ///
    /// Fails when any of these checks fails, the guard refuses the body, the guard cannot be
    /// persisted, or signing fails; the guard is unchanged on error.
    pub fn cosign(
        &mut self,
        scheme: &dyn SignatureScheme,
        kel: &crate::Kel,
        body: &CheckpointBody,
        time: u64,
    ) -> Result<Cosignature> {
        kel.check_body(body)?;
        let now = self.clock.now();
        if time.abs_diff(now) > CLOCK_TOLERANCE_SECS {
            return Err(KelError::WitnessRefused(
                "time differs from the witness clock",
            ));
        }
        let cadence = kel.tentative_state().cadence;
        if let Some(last) = kel.tentative_state().last_time {
            let earliest = last
                .checked_add(cadence.period_secs)
                .ok_or(KelError::Exhausted("certified time"))?;
            if now < earliest || time < earliest {
                return Err(KelError::WitnessRefused(
                    "less than one witness period since the last certified checkpoint",
                ));
            }
        }
        let mut next = self.guard.clone();
        next.admit(body, time, now, cadence)?;
        if let Some(store) = &self.store {
            store.persist(&next.encode())?;
        }
        self.guard = next;
        sign_cosignature(scheme, &self.signing_key, self.index, body, time)
    }
}

impl core::fmt::Debug for Witness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Witness")
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}
