// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Fixtures shared by the red team rows: real strands, record sealing, the attacker's open.

use std::ops::Range;
use std::sync::Mutex;

use abri_core::{AlgId, Error as CoreError, KemStrand, KeyPair, Zeroizing};
use abri_envelope::{
    parse, seal, AllowAll, OpenRecipient, OpenSecret, PadMode, PadSecret, Recipient, SealParams,
    SecretRef, StrandDecaps, StrandEncaps,
};
use abri_strands::{strand, StrandExt};

/// The recipient identifier of the record fixtures (16 bytes, so a relabel keeps the length).
pub(super) const ID: &[u8] = b"mailbox-alpha-01";
/// The identifier of a second mailbox that shares the key material of the first.
pub(super) const ID2: &[u8] = b"mailbox-bravo-02";
/// The seal time of the fixtures.
pub(super) const NOW: u64 = 1_800_000_000;
/// The caller's authenticated data.
pub(super) const AAD: &[u8] = b"abri-redteam";
/// The plaintext that an attacker must read to win.
pub(super) const PT: &[u8] = b"the plaintext that the attacker wants: do not reveal";

/// The strand set of Compact.
pub(super) const COMPACT: [AlgId; 2] = [AlgId::MlKem768, AlgId::P384Ecdh];
/// The strand set of Default (the secret strand is added by the wrap).
pub(super) const DEFAULT: [AlgId; 4] = [
    AlgId::MlKem768,
    AlgId::FrodoKem976,
    AlgId::Hqc3,
    AlgId::P384Ecdh,
];

/// How a wrap is keyed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Mode {
    /// Relationship secret, data key masked by an independent pad secret (pad kind 2).
    Independent,
    /// Relationship secret, data key masked by a pad derived from it (pad kind 1).
    Derived,
    /// No secret: first contact (pad kind 0, the `no_pad` flag).
    FirstContact,
}

/// The real strands of one recipient, with their keys.
pub(super) struct Rig {
    pub(super) boxes: Vec<Box<dyn StrandExt>>,
    pub(super) eks: Vec<Vec<u8>>,
    pub(super) dks: Vec<Zeroizing<Vec<u8>>>,
}

impl Rig {
    /// Generates a key pair on every strand of `algs`.
    pub(super) fn new(algs: &[AlgId]) -> Result<Self, String> {
        let mut r = Rig {
            boxes: Vec::new(),
            eks: Vec::new(),
            dks: Vec::new(),
        };
        for a in algs {
            let s = strand(*a).map_err(|e| format!("strand {a:?}: {e}"))?;
            let (ek, dk) = s.keygen().map_err(|e| format!("keygen {a:?}: {e}"))?;
            r.boxes.push(s);
            r.eks.push(ek);
            r.dks.push(dk);
        }
        Ok(r)
    }

    pub(super) fn len(&self) -> usize {
        self.boxes.len()
    }

    /// The sender's view.
    pub(super) fn enc(&self) -> Vec<StrandEncaps<'_>> {
        self.boxes
            .iter()
            .zip(&self.eks)
            .map(|(b, ek)| StrandEncaps {
                strand: &**b as &dyn KemStrand,
                ek,
            })
            .collect()
    }

    /// The holder of every decapsulation key.
    pub(super) fn real_dec(&self) -> Vec<StrandDecaps<'_>> {
        self.boxes
            .iter()
            .zip(self.eks.iter().zip(&self.dks))
            .map(|(b, (ek, dk))| StrandDecaps {
                strand: &**b as &dyn KemStrand,
                dk,
                ek,
            })
            .collect()
    }
}

/// A strand whose decapsulation returns a fixed shared secret: an attacker who has broken the
/// mechanism (or learned its output) for this record.
pub(super) struct Oracle {
    alg: AlgId,
    ek_len: usize,
    ct_len: usize,
    ss: Vec<u8>,
}

impl Oracle {
    pub(super) fn of(real: &dyn StrandExt, ss: Vec<u8>) -> Self {
        Oracle {
            alg: real.alg(),
            ek_len: real.ek_len(),
            ct_len: real.ct_len(),
            ss,
        }
    }
}

impl KemStrand for Oracle {
    fn alg(&self) -> AlgId {
        self.alg
    }
    fn keygen(&self) -> abri_core::Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        Err(CoreError::Random)
    }
    fn encaps(&self, _ek: &[u8]) -> abri_core::Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        Err(CoreError::Random)
    }
    fn decaps(&self, _dk: &[u8], _ct: &[u8]) -> abri_core::Result<Zeroizing<Vec<u8>>> {
        Ok(Zeroizing::new(self.ss.clone()))
    }
    fn ek_len(&self) -> usize {
        self.ek_len
    }
    fn ct_len(&self) -> usize {
        self.ct_len
    }
}

/// A strand that records the shared secret of an honest decapsulation.
struct Spy<'a> {
    inner: &'a dyn KemStrand,
    seen: Mutex<Option<Vec<u8>>>,
}

impl KemStrand for Spy<'_> {
    fn alg(&self) -> AlgId {
        self.inner.alg()
    }
    fn keygen(&self) -> abri_core::Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        self.inner.keygen()
    }
    fn encaps(&self, ek: &[u8]) -> abri_core::Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        self.inner.encaps(ek)
    }
    fn decaps(&self, dk: &[u8], ct: &[u8]) -> abri_core::Result<Zeroizing<Vec<u8>>> {
        let ss = self.inner.decaps(dk, ct)?;
        if let Ok(mut g) = self.seen.lock() {
            *g = Some(ss.to_vec());
        }
        Ok(ss)
    }
    fn ek_len(&self) -> usize {
        self.inner.ek_len()
    }
    fn ct_len(&self) -> usize {
        self.inner.ct_len()
    }
}

/// The secrets of one relationship.
pub(super) struct Secrets {
    pub(super) root: KeyPair,
    pub(super) key: KeyPair,
    pub(super) pad: KeyPair,
}

impl Secrets {
    pub(super) fn new() -> Result<Self, String> {
        Ok(Secrets {
            root: rand_pair()?,
            key: rand_pair()?,
            pad: rand_pair()?,
        })
    }
}

pub(super) fn rand_pair() -> Result<KeyPair, String> {
    KeyPair::random().map_err(|e| e.to_string())
}

pub(super) fn params(chunk_size: u32) -> SealParams<'static> {
    SealParams {
        sealed_at: NOW,
        aad: AAD,
        chunk_size,
        intent: "payment-notice",
        profile: 0,
        sender: &[],
        layers: 0,
        pad: PadMode::Chunk,
    }
}

/// Seals `pt` to the mailbox `id` under `mode`.
pub(super) fn seal_for(
    rig: &Rig,
    sec: &Secrets,
    id: &[u8],
    mode: Mode,
    pt: &[u8],
    chunk: u32,
) -> Result<Vec<u8>, String> {
    let enc = rig.enc();
    let secret = match mode {
        Mode::FirstContact => None,
        Mode::Derived => Some(SecretRef {
            root: &sec.root,
            epoch: 0,
            key: &sec.key,
            pad: None,
        }),
        Mode::Independent => Some(SecretRef {
            root: &sec.root,
            epoch: 0,
            key: &sec.key,
            pad: Some(PadSecret {
                key: &sec.pad,
                epoch: 0,
            }),
        }),
    };
    let r = [Recipient {
        id,
        secret,
        strands: &enc,
    }];
    seal(pt, &params(chunk), &r, &AllowAll).map_err(|e| format!("seal: {e}"))
}

/// Seals to two mailboxes that hold the same strand keys (first contact).
pub(super) fn seal_two_first_contact(
    rig: &Rig,
    ids: [&[u8]; 2],
    pt: &[u8],
) -> Result<Vec<u8>, String> {
    let enc = rig.enc();
    let r = [
        Recipient {
            id: ids[0],
            secret: None,
            strands: &enc,
        },
        Recipient {
            id: ids[1],
            secret: None,
            strands: &enc,
        },
    ];
    seal(pt, &params(1024), &r, &AllowAll).map_err(|e| format!("seal: {e}"))
}

/// The honest recipient's open: the control of every record row.
pub(super) fn honest_open(
    rec: &[u8],
    id: &[u8],
    rig: &Rig,
    sec: &Secrets,
    mode: Mode,
) -> Result<Vec<u8>, abri_envelope::Error> {
    let dec = rig.real_dec();
    let secret = OpenSecret {
        root: &sec.root,
        epoch: 0,
        key: &sec.key,
        pad: (mode == Mode::Independent).then_some(&sec.pad),
    };
    let me = OpenRecipient {
        id,
        secret: (mode != Mode::FirstContact).then_some(secret),
        strands: &dec,
    };
    parse(rec)?
        .open(AAD, &me, NOW, &AllowAll)
        .map(|z| z.to_vec())
}

/// Requires that the honest recipient reads `PT` from `rec`.
pub(super) fn control(
    rec: &[u8],
    id: &[u8],
    rig: &Rig,
    sec: &Secrets,
    mode: Mode,
) -> Result<(), String> {
    match honest_open(rec, id, rig, sec, mode) {
        Ok(p) if p == PT => Ok(()),
        Ok(_) => Err("the honest open returned other plaintext".into()),
        Err(e) => Err(format!("the honest open failed: {e}")),
    }
}

/// The shared secret of every strand of `rec`, as an honest recipient decapsulates it.
pub(super) fn leak(
    rec: &[u8],
    id: &[u8],
    rig: &Rig,
    sec: &Secrets,
    mode: Mode,
) -> Result<Vec<Vec<u8>>, String> {
    let spies: Vec<Spy<'_>> = rig
        .boxes
        .iter()
        .map(|b| Spy {
            inner: &**b as &dyn KemStrand,
            seen: Mutex::new(None),
        })
        .collect();
    let dec: Vec<StrandDecaps<'_>> = spies
        .iter()
        .zip(rig.eks.iter().zip(&rig.dks))
        .map(|(s, (ek, dk))| StrandDecaps {
            strand: s as &dyn KemStrand,
            dk,
            ek,
        })
        .collect();
    let secret = OpenSecret {
        root: &sec.root,
        epoch: 0,
        key: &sec.key,
        pad: (mode == Mode::Independent).then_some(&sec.pad),
    };
    let me = OpenRecipient {
        id,
        secret: (mode != Mode::FirstContact).then_some(secret),
        strands: &dec,
    };
    parse(rec)
        .and_then(|p| p.open(AAD, &me, NOW, &AllowAll))
        .map_err(|e| format!("leak open: {e}"))?;
    drop(dec);
    spies
        .into_iter()
        .map(|s| {
            s.seen
                .into_inner()
                .ok()
                .flatten()
                .ok_or_else(|| "a strand returned no secret".to_string())
        })
        .collect()
}

/// What the attacker holds of the record's cryptography.
pub(super) struct Hold<'a> {
    /// The shared secret of each strand that the attacker knows (the rest are guesses).
    pub ss: Vec<Option<&'a [u8]>>,
    /// The attacker holds every decapsulation key (and so every shared secret).
    pub dks: bool,
    /// The relationship secret pair, when held; otherwise zero and random pairs are tried.
    pub key: Option<&'a KeyPair>,
    /// The pad base passed to the unmasking: the independent pad secret when held, a random
    /// guess when not (`Some`), or `None` for a wrap whose pad derives from the relationship
    /// secret.
    pub pad: Option<&'a KeyPair>,
}

/// The attacker's best attempt at `rec`: the cryptographic part of an open with the supplied
/// strand outputs and secrets, without the locator gate. Returns true when the plaintext is read.
pub(super) fn attack(rec: &[u8], id: &[u8], rig: &Rig, hold: &Hold<'_>) -> Result<bool, String> {
    let zero = KeyPair::zero();
    let rnd = rand_pair()?;
    let guesses: Vec<&KeyPair> = match hold.key {
        Some(k) => vec![k],
        None => vec![&zero, &rnd],
    };
    // Oracles for the strands whose output is known, random outputs for the rest.
    let oracles: Vec<Option<Oracle>> = rig
        .boxes
        .iter()
        .enumerate()
        .map(|(i, b)| {
            if hold.dks {
                return Ok(None);
            }
            let ss = match hold.ss.get(i).copied().flatten() {
                Some(s) => s.to_vec(),
                None => rand_bytes(b.ss_len())?,
            };
            Ok(Some(Oracle::of(&**b, ss)))
        })
        .collect::<Result<_, String>>()?;
    let dec: Vec<StrandDecaps<'_>> = (0..rig.len())
        .map(|i| match &oracles[i] {
            Some(o) => StrandDecaps {
                strand: o as &dyn KemStrand,
                dk: &[],
                ek: &rig.eks[i],
            },
            None => StrandDecaps {
                strand: &*rig.boxes[i] as &dyn KemStrand,
                dk: &rig.dks[i],
                ek: &rig.eks[i],
            },
        })
        .collect();
    let parsed = parse(rec).map_err(|e| format!("parse: {e}"))?;
    let dummy_root = KeyPair::zero();
    for g in guesses {
        let secret = OpenSecret {
            root: &dummy_root,
            epoch: 0,
            key: g,
            pad: hold.pad,
        };
        if let Ok(data) = parsed.redteam_unwrap(id, &dec, 0, Some(&secret)) {
            if let Ok(pt) = parsed.decrypt(&data, AAD) {
                if pt[..] == *PT {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

/// `n` operating system random bytes.
pub(super) fn rand_bytes(n: usize) -> Result<Vec<u8>, String> {
    let mut v = Vec::with_capacity(n + 64);
    while v.len() < n {
        let p = rand_pair()?;
        v.extend_from_slice(&p.k);
        v.extend_from_slice(&p.h);
    }
    v.truncate(n);
    Ok(v)
}

/// Byte ranges of a byte record: `bytes(header) || u32 wrap_count || bytes(wrap)* || bytes(body)`.
pub(super) struct Layout {
    pub header: Range<usize>,
    pub count_at: usize,
    pub wraps: Vec<Range<usize>>,
    pub body: Range<usize>,
}

fn u32_at(b: &[u8], at: usize) -> Result<usize, String> {
    b.get(at..at + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as usize)
        .ok_or_else(|| "short record".to_string())
}

pub(super) fn layout(rec: &[u8]) -> Result<Layout, String> {
    let hl = u32_at(rec, 0)?;
    let header = 4..4 + hl;
    let count_at = header.end;
    let n = u32_at(rec, count_at)?;
    let mut at = count_at + 4;
    let mut wraps = Vec::new();
    for _ in 0..n {
        let l = u32_at(rec, at)?;
        wraps.push(at + 4..at + 4 + l);
        at += 4 + l;
    }
    let bl = u32_at(rec, at)?;
    let body = at + 4..at + 4 + bl;
    if body.end != rec.len() {
        return Err("record layout does not end at the body".into());
    }
    Ok(Layout {
        header,
        count_at,
        wraps,
        body,
    })
}

/// Replaces every occurrence of `from` by `to` (same length) and returns the number replaced.
pub(super) fn replace_all(buf: &mut [u8], from: &[u8], to: &[u8]) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i + from.len() <= buf.len() {
        if &buf[i..i + from.len()] == from {
            buf[i..i + from.len()].copy_from_slice(to);
            n += 1;
            i += from.len();
        } else {
            i += 1;
        }
    }
    n
}

/// A record with the body replaced by `body` (the length prefix follows).
pub(super) fn with_body(rec: &[u8], l: &Layout, body: &[u8]) -> Vec<u8> {
    let mut out = rec[..l.body.start - 4].to_vec();
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// The cleartext offset of the `layers` and `profile` bytes of an unsigned record header:
/// `... u8 profile || u8 layers || bytes(pt_commit = empty) || bytes(commit:64)`.
pub(super) fn profile_layers_at(l: &Layout) -> (usize, usize) {
    let end = l.header.end;
    let layers = end - (4 + 64) - 4 - 1;
    (layers - 1, layers)
}
