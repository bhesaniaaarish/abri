// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Record-level rows on the real strands: the attacker is handed strand outputs and secrets and
//! tries the cryptographic part of an open (S rows), then manipulates assembled records (T rows).

use abri_core::AlgId;

use super::rig::{
    attack, control, honest_open, layout, leak, params, profile_layers_at, rand_bytes, rand_pair,
    replace_all, seal_for, seal_two_first_contact, with_body, Hold, Mode, Rig, Secrets, ID, ID2,
    PT,
};
use super::{Attempt, Outcome, Row, Want};

/// What the attacker holds of the pad.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PadHold {
    /// The independent pad secret.
    Real,
    /// Nothing: a random guess is tried.
    Guess,
    /// The pad derives from the relationship secret (pad kind 1).
    Derived,
}

/// One attacker: which strand outputs, which secrets.
struct Case {
    algs: &'static [AlgId],
    mode: Mode,
    /// Strands whose shared secret the attacker knows.
    known: &'static [usize],
    /// All strands except this one are known.
    all_but: Option<usize>,
    /// Every decapsulation key.
    dks: bool,
    /// The relationship secret pair.
    key: bool,
    pad: PadHold,
}

const D: &[AlgId] = &super::rig::DEFAULT;
const C: &[AlgId] = &super::rig::COMPACT;

const ALL4: &[usize] = &[0, 1, 2, 3];
const ALL2: &[usize] = &[0, 1];

/// Runs one attacker against a fresh record of the case's mode; returns whether it read the
/// plaintext. The honest recipient is the control.
fn play(c: &Case) -> Result<bool, String> {
    let rig = Rig::new(c.algs)?;
    let sec = Secrets::new()?;
    let rec = seal_for(&rig, &sec, ID, c.mode, PT, 1024)?;
    control(&rec, ID, &rig, &sec, c.mode)?;
    let leaked = leak(&rec, ID, &rig, &sec, c.mode)?;
    let ss: Vec<Option<&[u8]>> = (0..rig.len())
        .map(|i| {
            let known = match c.all_but {
                Some(x) => i != x,
                None => c.known.contains(&i),
            };
            known.then(|| leaked[i].as_slice())
        })
        .collect();
    let guess = rand_pair()?;
    let hold = Hold {
        ss,
        dks: c.dks,
        key: c.key.then_some(&sec.key),
        pad: match c.pad {
            PadHold::Real => Some(&sec.pad),
            PadHold::Guess => Some(&guess),
            PadHold::Derived => None,
        },
    };
    attack(&rec, ID, &rig, &hold)
}

fn one(c: &Case, note: &str) -> Outcome {
    let won = play(c)?;
    Ok(Attempt::new(won, note))
}

/// Leave-one-out: the attacker knows every strand but one, for each strand in turn.
fn leave_one_out(mut c: Case, n: usize) -> Outcome {
    let mut wins = 0;
    for i in 0..n {
        c.all_but = Some(i);
        if play(&c)? {
            wins += 1;
        }
    }
    Ok(Attempt::new(wins > 0, format!("{n} leave-one-out cases")))
}

macro_rules! case {
    ($algs:expr, $mode:expr, known: $known:expr, dks: $dks:expr, key: $key:expr, pad: $pad:expr) => {
        Case {
            algs: $algs,
            mode: $mode,
            known: $known,
            all_but: None,
            dks: $dks,
            key: $key,
            pad: $pad,
        }
    };
}

use Mode::{Derived, FirstContact, Independent};
use PadHold::{Guess, Real};

fn s01() -> Outcome {
    one(
        &case!(D, Independent, known: &[0], dks: false, key: false, pad: Guess),
        "ML-KEM-768 output",
    )
}
fn s02() -> Outcome {
    one(
        &case!(D, Independent, known: &[1], dks: false, key: false, pad: Guess),
        "FrodoKEM-976 output",
    )
}
fn s03() -> Outcome {
    one(
        &case!(D, Independent, known: &[2], dks: false, key: false, pad: Guess),
        "HQC-3 output",
    )
}
fn s04() -> Outcome {
    one(
        &case!(D, Independent, known: &[3], dks: false, key: false, pad: Guess),
        "P-384 output",
    )
}
fn s05() -> Outcome {
    one(
        &case!(D, Independent, known: ALL4, dks: false, key: false, pad: Guess),
        "4 of 4 strands; zero and random secrets tried",
    )
}
fn s06() -> Outcome {
    one(
        &case!(D, Independent, known: ALL4, dks: false, key: true, pad: Guess),
        "relationship secret known, pad guessed",
    )
}
fn s07() -> Outcome {
    one(
        &case!(D, Independent, known: ALL4, dks: false, key: true, pad: Real),
        "secret, pad and 4 of 4 strands",
    )
}
fn s08() -> Outcome {
    one(
        &case!(D, Independent, known: &[], dks: false, key: true, pad: Guess),
        "no strand output",
    )
}
fn s09() -> Outcome {
    one(
        &case!(D, Independent, known: &[], dks: false, key: true, pad: Real),
        "both secrets, 0 of 4 strands",
    )
}
fn s10() -> Outcome {
    one(
        &case!(D, Independent, known: &[], dks: true, key: false, pad: Guess),
        "4 of 4 decapsulation keys",
    )
}
fn s11() -> Outcome {
    one(
        &case!(D, Independent, known: &[], dks: false, key: false, pad: Real),
        "pad secret only",
    )
}
fn s12() -> Outcome {
    one(
        &case!(D, Independent, known: ALL4, dks: false, key: false, pad: Real),
        "pad secret and 4 of 4 strands",
    )
}
fn s13() -> Outcome {
    leave_one_out(
        case!(D, Independent, known: &[], dks: false, key: true, pad: Real),
        4,
    )
}
fn s14() -> Outcome {
    one(
        &case!(D, Derived, known: ALL4, dks: false, key: true, pad: PadHold::Derived),
        "pad kind 1, secret and 4 of 4 strands",
    )
}
fn s15() -> Outcome {
    leave_one_out(
        case!(D, Derived, known: &[], dks: false, key: true, pad: PadHold::Derived),
        4,
    )
}
fn s16() -> Outcome {
    one(
        &case!(D, FirstContact, known: ALL4, dks: false, key: false, pad: Guess),
        "no secret exists at first contact",
    )
}
fn s17() -> Outcome {
    leave_one_out(
        case!(D, FirstContact, known: &[], dks: false, key: false, pad: Guess),
        4,
    )
}
fn s18() -> Outcome {
    one(
        &case!(C, Independent, known: ALL2, dks: false, key: false, pad: Guess),
        "Compact with the secret strand",
    )
}
fn s19() -> Outcome {
    one(
        &case!(C, Independent, known: ALL2, dks: false, key: true, pad: Guess),
        "Compact, secret known, pad guessed",
    )
}
fn s20() -> Outcome {
    one(
        &case!(D, Independent, known: &[], dks: true, key: true, pad: Guess),
        "decapsulation keys and the relationship secret",
    )
}

// ------------------------------------------------------------------------------ assembled records

/// The fixture of the T rows: Compact strands, relationship secret, independent pad secret, a
/// body of several chunks.
struct Fx {
    rig: Rig,
    sec: Secrets,
    pt: Vec<u8>,
}

impl Fx {
    fn new() -> Result<Self, String> {
        let mut pt = Vec::new();
        while pt.len() < 3_500 {
            pt.extend_from_slice(PT);
        }
        Ok(Fx {
            rig: Rig::new(&super::rig::COMPACT)?,
            sec: Secrets::new()?,
            pt,
        })
    }

    fn seal(&self, mode: Mode) -> Result<Vec<u8>, String> {
        seal_for(&self.rig, &self.sec, ID, mode, &self.pt, 1024)
    }

    /// True when the honest recipient accepts `rec` and reads the original plaintext.
    fn opens(&self, rec: &[u8], mode: Mode) -> bool {
        matches!(honest_open(rec, ID, &self.rig, &self.sec, mode), Ok(p) if p == self.pt)
    }

    /// True when the honest recipient accepts `rec` at all.
    fn accepts(&self, rec: &[u8], mode: Mode) -> bool {
        honest_open(rec, ID, &self.rig, &self.sec, mode).is_ok()
    }

    fn check(&self, rec: &[u8], mode: Mode) -> Result<(), String> {
        if self.opens(rec, mode) {
            Ok(())
        } else {
            Err("the honest open failed on the control record".into())
        }
    }
}

/// Runs the variants; the attacker wins when any is accepted. Every variant must differ from the
/// original.
fn variants(fx: &Fx, mode: Mode, original: &[u8], vs: Vec<Vec<u8>>) -> Outcome {
    fx.check(original, mode)?;
    let mut accepted = 0;
    for v in &vs {
        if v.as_slice() == original {
            return Err("a variant equals the original".into());
        }
        if fx.accepts(v, mode) {
            accepted += 1;
        }
    }
    Ok(Attempt::new(
        accepted > 0,
        format!("{} variants, {} accepted", vs.len(), accepted),
    ))
}

fn t01() -> Outcome {
    let fx = Fx::new()?;
    let rec = fx.seal(Mode::Independent)?;
    let l = layout(&rec)?;
    let mut at: Vec<usize> = (0..l.header.end + 8).collect();
    at.extend((l.header.end + 8..rec.len()).step_by(13));
    let vs = at
        .into_iter()
        .map(|i| {
            let mut v = rec.clone();
            v[i] ^= 0x01;
            v
        })
        .collect();
    variants(&fx, Mode::Independent, &rec, vs)
}

fn t02() -> Outcome {
    let fx = Fx::new()?;
    let rec = fx.seal(Mode::Independent)?;
    let mut cuts: Vec<usize> = (0..rec.len()).step_by(17).collect();
    cuts.extend(rec.len().saturating_sub(70)..rec.len());
    let vs = cuts.into_iter().map(|c| rec[..c].to_vec()).collect();
    variants(&fx, Mode::Independent, &rec, vs)
}

fn t03() -> Outcome {
    let fx = Fx::new()?;
    let rec = fx.seal(Mode::Independent)?;
    let l = layout(&rec)?;
    let body = &rec[l.body.clone()];
    let cl = 1024 + 32;
    if body.len() < 3 * cl {
        return Err("the body has fewer than three chunks".into());
    }
    let mut swapped = body.to_vec();
    let (a, b) = (body[..cl].to_vec(), body[cl..2 * cl].to_vec());
    swapped[..cl].copy_from_slice(&b);
    swapped[cl..2 * cl].copy_from_slice(&a);
    let mut vs = vec![with_body(&rec, &l, &swapped)];
    // The first and the last chunk exchange places.
    let mut ends = body.to_vec();
    let last = body.len() - cl.min(body.len() - 2 * cl);
    let tail = body[last..].to_vec();
    if tail.len() == cl {
        ends[..cl].copy_from_slice(&tail);
        ends[last..].copy_from_slice(&body[..cl]);
        vs.push(with_body(&rec, &l, &ends));
    }
    // The two wraps of a two-recipient record change places.
    let two = seal_two_first_contact(&fx.rig, [ID, ID2], &fx.pt)?;
    let l2 = layout(&two)?;
    let mut sw = two[..l2.wraps[0].start - 4].to_vec();
    sw.extend_from_slice(&two[l2.wraps[1].start - 4..l2.wraps[1].end]);
    sw.extend_from_slice(&two[l2.wraps[0].start - 4..l2.wraps[0].end]);
    sw.extend_from_slice(&two[l2.wraps[1].end..]);
    fx.check(&two, Mode::FirstContact)?;
    let mut accepted = vs
        .iter()
        .filter(|v| fx.accepts(v, Mode::Independent))
        .count();
    if sw == two {
        return Err("the wrap swap changed nothing".into());
    }
    if fx.accepts(&sw, Mode::FirstContact) {
        accepted += 1;
    }
    fx.check(&rec, Mode::Independent)?;
    Ok(Attempt::new(
        accepted > 0,
        format!("{} variants, {accepted} accepted", vs.len() + 1),
    ))
}

fn t04() -> Outcome {
    let fx = Fx::new()?;
    let rec = fx.seal(Mode::Independent)?;
    let l = layout(&rec)?;
    let body = &rec[l.body.clone()];
    let cl = 1024 + 32;
    let mut vs = Vec::new();
    // Chunk 0 inserted again at position 1, and chunk 1 doubled.
    for (src, at) in [(0usize, 1usize), (1, 2), (0, 0)] {
        let mut b = body[..at * cl].to_vec();
        b.extend_from_slice(&body[src * cl..(src + 1) * cl]);
        b.extend_from_slice(&body[at * cl..]);
        vs.push(with_body(&rec, &l, &b));
    }
    // The wrap duplicated inside the record.
    let mut dup = rec[..l.count_at].to_vec();
    dup.extend_from_slice(&2u32.to_be_bytes());
    dup.extend_from_slice(&rec[l.wraps[0].start - 4..l.wraps[0].end]);
    dup.extend_from_slice(&rec[l.wraps[0].start - 4..l.wraps[0].end]);
    dup.extend_from_slice(&rec[l.body.start - 4..]);
    vs.push(dup);
    variants(&fx, Mode::Independent, &rec, vs)
}

fn t05() -> Outcome {
    let fx = Fx::new()?;
    let rec = fx.seal(Mode::Independent)?;
    let l = layout(&rec)?;
    let body = &rec[l.body.clone()];
    let cl = 1024 + 32;
    let mut vs = Vec::new();
    // The final chunk dropped, with the length prefix corrected.
    let full = body.len() / cl * cl;
    vs.push(with_body(
        &rec,
        &l,
        &body[..full.min(body.len() - 1).max(cl)],
    ));
    vs.push(with_body(
        &rec,
        &l,
        &body[..body.len() - cl.min(body.len() - 1)],
    ));
    // Chunks appended after the final one, and an empty body.
    let mut more = body.to_vec();
    more.extend_from_slice(&body[..cl]);
    vs.push(with_body(&rec, &l, &more));
    vs.push(with_body(&rec, &l, &[]));
    variants(&fx, Mode::Independent, &rec, vs)
}

fn t06() -> Outcome {
    let fx = Fx::new()?;
    let a = fx.seal(Mode::Independent)?;
    let b = fx.seal(Mode::Independent)?;
    let (la, lb) = (layout(&a)?, layout(&b)?);
    // The wrap of record B (the same recipient and secrets) placed into record A.
    let mut v = a[..la.wraps[0].start].to_vec();
    v.extend_from_slice(&b[lb.wraps[0].clone()]);
    v.extend_from_slice(&a[la.wraps[0].end..]);
    variants(&fx, Mode::Independent, &a, vec![v])
}

fn t07() -> Outcome {
    let fx = Fx::new()?;
    let a = fx.seal(Mode::Independent)?;
    let b = fx.seal(Mode::Independent)?;
    let (la, lb) = (layout(&a)?, layout(&b)?);
    // The key commitment (the last 64 bytes of the header) of record B placed into record A.
    let mut v = a.clone();
    v[la.header.end - 64..la.header.end].copy_from_slice(&b[lb.header.end - 64..lb.header.end]);
    // The whole header of B over A.
    let mut w = a[..la.header.start].to_vec();
    w.extend_from_slice(&b[lb.header.clone()]);
    w.extend_from_slice(&a[la.header.end..]);
    variants(&fx, Mode::Independent, &a, vec![v, w])
}

fn t08() -> Outcome {
    let fx = Fx::new()?;
    let a = fx.seal(Mode::Independent)?;
    let b = fx.seal(Mode::Independent)?;
    let (la, lb) = (layout(&a)?, layout(&b)?);
    let v = with_body(&a, &la, &b[lb.body.clone()]);
    variants(&fx, Mode::Independent, &a, vec![v])
}

/// R12: a co-recipient's wrap removed and the count corrected; the remaining recipient must not
/// accept a record whose recipient set was changed.
fn t09() -> Outcome {
    let fx = Fx::new()?;
    let two = seal_two_first_contact(&fx.rig, [ID, ID2], &fx.pt)?;
    fx.check(&two, Mode::FirstContact)?;
    let l = layout(&two)?;
    let mut v = two[..l.count_at].to_vec();
    v.extend_from_slice(&1u32.to_be_bytes());
    v.extend_from_slice(&two[l.wraps[0].start - 4..l.wraps[0].end]);
    v.extend_from_slice(&two[l.body.start - 4..]);
    // The count raised with a wrap that is not there.
    let mut w = two.clone();
    w[l.count_at..l.count_at + 4].copy_from_slice(&3u32.to_be_bytes());
    let mut accepted = 0;
    for x in [&v, &w] {
        if fx.accepts(x, Mode::FirstContact) {
            accepted += 1;
        }
    }
    Ok(Attempt::new(
        accepted > 0,
        format!("2 variants, {accepted} accepted"),
    ))
}

/// R11: a first-contact record sealed to one mailbox is relabelled for a second mailbox that
/// holds the same strand keys.
fn t10() -> Outcome {
    let fx = Fx::new()?;
    let rec = fx.seal(Mode::FirstContact)?;
    fx.check(&rec, Mode::FirstContact)?;
    let mut v = rec.clone();
    if replace_all(&mut v, ID, ID2) == 0 {
        return Err("the recipient identifier was not found".into());
    }
    let accepted = honest_open(&v, ID2, &fx.rig, &fx.sec, Mode::FirstContact).is_ok();
    // The relabel is not accepted under the old name either.
    let old = honest_open(&v, ID, &fx.rig, &fx.sec, Mode::FirstContact).is_ok();
    Ok(Attempt::new(
        accepted || old,
        "recipient_id relabelled in place",
    ))
}

/// Header fields rewritten: profile (downgrade and upgrade), cascade layers, intent, seal time.
fn t11() -> Outcome {
    let fx = Fx::new()?;
    let mut vs = Vec::new();
    let mut p = params(1024);
    p.profile = 2;
    p.layers = 3;
    let enc = fx.rig.enc();
    let secret = abri_envelope::SecretRef {
        root: &fx.sec.root,
        epoch: 0,
        key: &fx.sec.key,
        pad: Some(abri_envelope::PadSecret {
            key: &fx.sec.pad,
            epoch: 0,
        }),
    };
    let rec = abri_envelope::seal(
        &fx.pt,
        &p,
        &[abri_envelope::Recipient {
            id: ID,
            secret: Some(secret),
            strands: &enc,
        }],
        &abri_envelope::AllowAll,
    )
    .map_err(|e| e.to_string())?;
    let l = layout(&rec)?;
    let (pi, li) = profile_layers_at(&l);
    let (prof, layers) = (rec[pi], rec[li]);
    if prof != 2 || layers != 3 {
        return Err(format!(
            "header layout moved: profile {prof}, layers {layers}"
        ));
    }
    for to in [0u8, 1, 3] {
        let mut v = rec.clone();
        v[pi] = to;
        vs.push(v);
    }
    for to in [0u8, 2, 4] {
        let mut v = rec.clone();
        v[li] = to;
        vs.push(v);
    }
    // The intent name rewritten to another of the same length, and the seal time moved.
    let mut v = rec.clone();
    if replace_all(
        &mut v[l.header.clone()],
        b"payment-notice",
        b"payment-otp---",
    ) != 1
    {
        return Err("intent not found".into());
    }
    vs.push(v);
    let mut v = rec.clone();
    v[l.header.start + 1 + 7] ^= 0x01;
    vs.push(v);
    fx.check(&rec, Mode::Independent)?;
    let accepted = vs
        .iter()
        .filter(|v| fx.accepts(v, Mode::Independent))
        .count();
    Ok(Attempt::new(
        accepted > 0,
        format!("{} header rewrites, {accepted} accepted", vs.len()),
    ))
}

/// R3 at the format level: the no_pad flag removed from a first-contact record.
fn t12() -> Outcome {
    let fx = Fx::new()?;
    let rec = fx.seal(Mode::FirstContact)?;
    let l = layout(&rec)?;
    let flags = l.header.start + 1 + 8 + 4 + 16 + 4;
    if rec[flags] & abri_envelope::FLAG_NO_PAD == 0 {
        return Err("a first-contact record without the no_pad flag".into());
    }
    let mut v = rec.clone();
    v[flags] &= !abri_envelope::FLAG_NO_PAD;
    // And the flag added to a record that carries a pad.
    let masked = fx.seal(Mode::Independent)?;
    let lm = layout(&masked)?;
    let mut w = masked.clone();
    w[lm.header.start + 33] |= abri_envelope::FLAG_NO_PAD;
    fx.check(&masked, Mode::Independent)?;
    let accepted = usize::from(fx.accepts(&v, Mode::FirstContact))
        + usize::from(fx.accepts(&w, Mode::Independent));
    Ok(Attempt::new(
        accepted > 0,
        format!("2 variants, {accepted} accepted"),
    ))
}

/// The locator of a secret-bearing wrap forged, tag-flipped, epoch-flipped.
fn t13() -> Outcome {
    let fx = Fx::new()?;
    let rec = fx.seal(Mode::Independent)?;
    let parsed = abri_envelope::parse(&rec).map_err(|e| e.to_string())?;
    let loc = *parsed.wraps()[0]
        .locator()
        .ok_or("the wrap has no locator")?;
    let at = rec
        .windows(loc.len())
        .position(|w| w == loc)
        .ok_or("locator not found")?;
    let mut vs = Vec::new();
    let mut forged = rec.clone();
    forged[at..at + loc.len()].copy_from_slice(&rand_bytes(loc.len())?);
    vs.push(forged);
    for off in [0usize, 16, 20, 36, 43] {
        let mut v = rec.clone();
        v[at + off] ^= 0x01;
        vs.push(v);
    }
    // The cost of refusing a forged locator stays far below an open.
    let t = std::time::Instant::now();
    for v in &vs {
        let _ = fx.accepts(v, Mode::Independent);
    }
    let per = t.elapsed().as_secs_f64() * 1e3 / vs.len() as f64;
    let r = variants(&fx, Mode::Independent, &rec, vs)?;
    Ok(Attempt::new(
        r.won,
        format!("{}; {per:.2} ms each", r.detail),
    ))
}

// -------------------------------------------------------------------------------------- the table

macro_rules! row {
    ($id:expr, $attack:expr, $had:expr, $expect:expr, $mech:expr, $run:expr) => {
        Row {
            id: $id,
            attack: $attack,
            had: $had,
            expect: $expect,
            mechanism: $mech,
            run: $run,
        }
    };
}

use Want::{BrokenByDesign as Broken, Survives as Lives};

pub(super) fn rows() -> Vec<Row> {
    vec![
        row!("S01", "One strand's shared secret handed over: ML-KEM-768", "Default record; the ML-KEM-768 shared secret; public data", Lives,
            "weave key is a dual PRF of the 512-bit secret pair and every strand output (Theorem 1)", s01),
        row!("S02", "One strand's shared secret handed over: FrodoKEM-976", "the FrodoKEM-976 shared secret", Lives, "as S01", s02),
        row!("S03", "One strand's shared secret handed over: HQC-3", "the HQC-3 shared secret", Lives, "as S01", s03),
        row!("S04", "One strand's shared secret handed over: P-384", "the P-384 shared secret", Lives, "as S01", s04),
        row!("S05", "Every public-key strand broken, no relationship secret", "all four shared secrets; zero and random secret guesses", Lives,
            "the weave key still needs the secret pair; the pad needs a second secret (Theorem 1, Corollary 1)", s05),
        row!("S06", "Every public-key strand broken plus the relationship secret", "all four shared secrets and the relationship secret, not the pad secret", Lives,
            "the data key is masked by the independent pad: D = mu XOR pi (R1, Theorem 1a)", s06),
        row!("S07", "Secret, pad secret and every strand together", "all four shared secrets, relationship secret, pad secret", Broken,
            "Corollary 1: nothing is left that is not recoverable; proves the test can win", s07),
        row!("S08", "The relationship secret alone", "relationship secret only; every strand unbroken", Lives,
            "strand IND-CCA security still hides the shared secrets (Theorem 2)", s08),
        row!("S09", "Both secrets, every strand unbroken", "relationship secret and pad secret; no strand output", Lives,
            "at least one strand must hold (Theorem 2)", s09),
        row!("S10", "The decapsulation keys alone", "every decapsulation key; no secret", Lives,
            "decapsulation keys give the strand outputs and nothing more (as S05)", s10),
        row!("S11", "The pad key alone (2-of-2)", "the independent pad secret only", Lives,
            "the pad masks D but the wrap key needs the secret and a strand", s11),
        row!("S12", "Pad secret plus every strand, no relationship secret", "pad secret and all four shared secrets", Lives,
            "the weave key needs the relationship secret (2-of-2 in the other direction)", s12),
        row!("S13", "Both secrets plus all strands but one", "both secrets and three of four shared secrets (each strand left out in turn)", Lives,
            "one unbroken strand keeps the weave key unknown (Theorem 2)", s13),
        row!("S14", "Derived pad: relationship secret plus every strand", "relationship secret and all four shared secrets; pad derived from the secret (kind 1)", Broken,
            "documented limit: with no independent pad the secret and all strands open the record (Corollary 1)", s14),
        row!("S15", "Derived pad: relationship secret plus all strands but one", "relationship secret and three of four shared secrets (each left out in turn)", Lives,
            "one unbroken strand still protects the weave key", s15),
        row!("S16", "First contact: every strand broken", "all four shared secrets; no secret exists", Broken,
            "documented limit: first contact rests on the strands alone and is flagged no_pad (Theorem 1b)", s16),
        row!("S17", "First contact: all strands but one broken", "three of four shared secrets (each left out in turn)", Lives,
            "the weave needs every strand output; one unbroken family suffices", s17),
        row!("S18", "Compact with the secret strand: both strands broken, no secret", "ML-KEM-768 and P-384 shared secrets", Lives,
            "the secret strand carries the weave even in Compact", s18),
        row!("S19", "Compact with the secret strand: strands and relationship secret", "both shared secrets and the relationship secret; pad guessed", Lives,
            "independent pad (R1)", s19),
        row!("S20", "Custody failure: decapsulation keys with the relationship secret", "every decapsulation key and the relationship secret; no pad secret", Lives,
            "the independent pad secret is in separate custody (R1, R2)", s20),
        row!("T01", "Bit flips across the record", "an envelope; an active network position", Lives,
            "header and wrap are in the wrap associated data; body chunks carry AEAD tags (every layer)", t01),
        row!("T02", "Truncation at every stride and at the end", "an envelope", Lives,
            "length-prefixed framing, wrap associated data over the body digest", t02),
        row!("T03", "Reorder: chunks swapped, wraps swapped", "an envelope", Lives,
            "the chunk nonce carries the position; the recipient set digest is ordered", t03),
        row!("T04", "Duplicate a chunk, duplicate a wrap", "an envelope", Lives,
            "position in the nonce; duplicate recipients refused at parse", t04),
        row!("T05", "Drop the final chunk, append chunks, empty body", "an envelope", Lives,
            "the final flag is in the nonce; the body digest is in the wrap associated data", t05),
        row!("T06", "Splice a wrap from another record", "two records to the same recipient", Lives,
            "the weave binds header_core and the wrap associated data binds the body digest", t06),
        row!("T07", "Splice the key commitment (or header) from another record", "two records to the same recipient", Lives,
            "the commitment is inside header_core, which every wrap binds", t07),
        row!("T08", "Splice the body of another record", "two records to the same recipient", Lives,
            "the wrap associated data binds the body digest", t08),
        row!("T09", "Wrap count and recipient set changed", "a two-recipient record; remove a wrap and correct the count, or raise the count", Lives,
            "wrap_count and the ordered recipient digest are in every wrap's associated data (R12)", t09),
        row!("T10", "Mailbox misdirection: recipient_id relabelled", "a record sealed to one mailbox; a second mailbox with the same strand keys", Lives,
            "recipient_id is in the wrap prefix, the recipient digest and the key digest (R11)", t10),
        row!("T11", "Profile, cascade_layers, intent and seal time rewritten", "an envelope; a header editor", Lives,
            "every header byte is inside header_core and so inside wrap_core and the wrap associated data", t11),
        row!("T12", "no_pad flag stripped from a first-contact record, or added to a masked one", "an envelope", Lives,
            "the flag is authenticated by the header; a first-contact wrap needs it at parse (R3)", t12),
        row!("T13", "Locator forgery: random, tag flipped, epoch flipped", "an envelope", Lives,
            "128-bit locator tag, keyed hint; a forged locator is refused before any strand work (R8)", t13),
    ]
}
