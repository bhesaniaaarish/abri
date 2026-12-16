// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Tests for the whole crate. Strands are the test-only toys in `test_strands`.

use std::sync::OnceLock;

use abri_core::{dcommit, digest2, AlgId, KemStrand, KeyPair, Zeroizing};

use crate::cascade::*;
use crate::record::*;
use crate::stream::*;
use crate::test_strands::ToyKem;
use crate::weave::*;
use crate::*;

struct Party {
    strands: Vec<ToyKem>,
    eks: Vec<Vec<u8>>,
    dks: Vec<Zeroizing<Vec<u8>>>,
}

impl Party {
    fn new(strands: Vec<ToyKem>) -> Self {
        let mut eks = vec![];
        let mut dks = vec![];
        for s in &strands {
            let (ek, dk) = s.keygen().unwrap();
            eks.push(ek);
            dks.push(dk);
        }
        Self { strands, eks, dks }
    }
    fn small(algs: &[AlgId]) -> Self {
        Self::new(algs.iter().map(|a| ToyKem::small(*a)).collect())
    }
    fn enc(&self) -> Vec<StrandEncaps<'_>> {
        self.strands
            .iter()
            .zip(&self.eks)
            .map(|(s, ek)| StrandEncaps {
                strand: s as &dyn KemStrand,
                ek,
            })
            .collect()
    }
    fn dec(&self) -> Vec<StrandDecaps<'_>> {
        (0..self.strands.len())
            .map(|i| StrandDecaps {
                strand: &self.strands[i] as &dyn KemStrand,
                dk: &self.dks[i],
                ek: &self.eks[i],
            })
            .collect()
    }
}

const COMPACT: [AlgId; 2] = [AlgId::MlKem768, AlgId::P384Ecdh];

fn open_with(
    rec: &[u8],
    aad: &[u8],
    id: &[u8],
    secret: Option<&KeyPair>,
    p: &Party,
) -> Result<Zeroizing<Vec<u8>>> {
    let d = p.dec();
    // Like the facade: resolve the epoch from the locator under the relationship root.
    let epoch = parse(rec)
        .ok()
        .and_then(|r| r.wrap_for(id).and_then(|w| w.resolve(root())))
        .unwrap_or(0);
    open(
        rec,
        aad,
        &OpenRecipient {
            id,
            secret: secret.map(|k| os_at(k, epoch)),
            strands: &d,
        },
        0,
        &AllowAll,
    )
}

/// The relationship root of every test relationship.
fn root() -> &'static KeyPair {
    static ROOT: OnceLock<KeyPair> = OnceLock::new();
    ROOT.get_or_init(|| KeyPair::random().unwrap())
}

/// Seal parameters without padding, so that exact sizes can be asserted.
fn np() -> SealParams<'static> {
    SealParams {
        pad: PadMode::None,
        ..SealParams::default()
    }
}

/// The receiver-side secret of a test wrap at epoch 0.
fn os(key: &KeyPair) -> OpenSecret<'_> {
    os_at(key, 0)
}

fn os_at(key: &KeyPair, epoch: u64) -> OpenSecret<'_> {
    OpenSecret {
        root: root(),
        epoch,
        key,
        pad: None,
    }
}

/// The relationship secret of a test wrap at epoch 0.
fn sref(key: &KeyPair) -> SecretRef<'_> {
    SecretRef {
        root: root(),
        epoch: 0,
        key,
        pad: None,
    }
}

fn seal_one(pt: &[u8], secret: Option<&KeyPair>, p: &Party, params: &SealParams<'_>) -> Vec<u8> {
    seal_one_at(pt, secret, 0, p, params)
}

fn seal_one_at(
    pt: &[u8],
    secret: Option<&KeyPair>,
    epoch: u64,
    p: &Party,
    params: &SealParams<'_>,
) -> Vec<u8> {
    let e = p.enc();
    seal(
        pt,
        params,
        &[Recipient {
            id: b"alice",
            secret: secret.map(|key| SecretRef {
                root: root(),
                epoch,
                key,
                pad: None,
            }),
            strands: &e,
        }],
        &AllowAll,
    )
    .unwrap()
}

// ---------- labels and cascade ----------

#[test]
fn local_labels_are_well_formed_and_registered() {
    for l in crate::labels::ALL {
        assert!(abri_core::labels::is_well_formed(l), "{l}");
        assert!(abri_core::labels::ALL.contains(l), "{l} is not registered");
    }
}

#[test]
fn nonce_is_counter_then_final_flag() {
    assert_eq!(chunk_nonce(0, false), [0u8; 12]);
    let mut e = [0u8; 12];
    e[10] = 1;
    e[11] = 1;
    assert_eq!(chunk_nonce(1, true), e);
    assert_eq!(chunk_nonce(u64::MAX, false)[3..11], [0xFF; 8]);
    assert_eq!(chunk_nonce(5, false)[..3], [0, 0, 0]);
}

#[test]
fn cascade_layer_keys_are_independent_and_label_separated() {
    let k = KeyPair::random().unwrap();
    let (a, c) = CascadeKeys::derive(&k, b"ctx").layer_keys();
    assert_ne!(a, c);
    let (wa, wc) = CascadeKeys::derive_wrap(&k, b"ctx").layer_keys();
    assert!(a != wa && c != wc);
    assert_ne!(CascadeKeys::derive(&k, b"ctx2").layer_keys().0, a);
}

#[test]
fn stream_roundtrip_boundaries() {
    let keys = CascadeKeys::derive(&KeyPair::random().unwrap(), b"c");
    for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 200] {
        let pt: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let ct = encrypt_stream(&keys, 16, b"aad", &pt).unwrap();
        assert_eq!(ct.len(), stream_len(len, 16));
        assert_eq!(&**decrypt_stream(&keys, 16, b"aad", &ct).unwrap(), &pt[..]);
    }
}

#[test]
fn stream_truncation_reordering_duplication_rejected() {
    let keys = CascadeKeys::derive(&KeyPair::random().unwrap(), b"c");
    let pt = vec![7u8; 16 * 4];
    let ct = encrypt_stream(&keys, 16, b"", &pt).unwrap();
    let cl = 16 + CHUNK_OVERHEAD;
    assert_eq!(ct.len(), 4 * cl);
    // drop the final chunk
    assert!(decrypt_stream(&keys, 16, b"", &ct[..3 * cl]).is_err());
    // drop the first chunk
    assert!(decrypt_stream(&keys, 16, b"", &ct[cl..]).is_err());
    // swap two middle chunks
    let mut sw = ct.clone();
    let (a, b) = (sw[cl..2 * cl].to_vec(), sw[2 * cl..3 * cl].to_vec());
    sw[cl..2 * cl].copy_from_slice(&b);
    sw[2 * cl..3 * cl].copy_from_slice(&a);
    assert!(decrypt_stream(&keys, 16, b"", &sw).is_err());
    // duplicate a chunk
    let mut dup = ct[..cl].to_vec();
    dup.extend_from_slice(&ct);
    assert!(decrypt_stream(&keys, 16, b"", &dup).is_err());
    // append a chunk after the final one
    let mut app = ct.clone();
    app.extend_from_slice(&ct[..cl]);
    assert!(decrypt_stream(&keys, 16, b"", &app).is_err());
    // empty and tiny inputs
    assert!(decrypt_stream(&keys, 16, b"", &[]).is_err());
    assert!(decrypt_stream(&keys, 16, b"", &ct[..10]).is_err());
    // wrong aad, wrong key
    assert!(decrypt_stream(&keys, 16, b"x", &ct).is_err());
    let other = CascadeKeys::derive(&KeyPair::random().unwrap(), b"c");
    assert!(decrypt_stream(&other, 16, b"", &ct).is_err());
    // chunk size bounds
    assert!(encrypt_stream(&keys, 0, b"", b"").is_err());
    assert!(encrypt_stream(&keys, MAX_CHUNK_SIZE + 1, b"", b"").is_err());
}

#[test]
fn every_bit_flip_in_a_stream_is_rejected() {
    let keys = CascadeKeys::derive(&KeyPair::random().unwrap(), b"c");
    let ct = encrypt_stream(&keys, 8, b"a", &[1u8; 20]).unwrap();
    for i in 0..ct.len() {
        for b in 0..8 {
            let mut t = ct.clone();
            t[i] ^= 1 << b;
            assert!(
                decrypt_stream(&keys, 8, b"a", &t).is_err(),
                "byte {i} bit {b}"
            );
        }
    }
}

#[test]
fn each_cascade_layer_is_checked() {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let keys = CascadeKeys::derive(&KeyPair::random().unwrap(), b"c");
    let (aes, cc) = keys.layer_keys();
    let n = chunk_nonce(0, true);
    let ct = encrypt_with_nonce(&keys, &n, b"", b"hello").unwrap();
    assert_eq!(ct.len(), 5 + CHUNK_OVERHEAD);
    // Peeling the outer layer with the right key leaves an AES-GCM ciphertext that opens.
    let outer = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&cc[..]).unwrap();
    let inner = outer
        .decrypt((&n).into(), Payload { msg: &ct, aad: b"" })
        .unwrap();
    let inner_cipher = aes_gcm::Aes256Gcm::new_from_slice(&aes[..]).unwrap();
    assert_eq!(
        inner_cipher
            .decrypt(
                (&n).into(),
                Payload {
                    msg: &inner,
                    aad: b""
                }
            )
            .unwrap(),
        b"hello"
    );
}

// ---------- weave and ratchet ----------

#[test]
fn weave_roundtrip_and_sensitivity() {
    let p = Party::small(&COMPACT);
    let secret = KeyPair::random().unwrap();
    let core = [9u8; 64];
    let w = weave_encaps(&secret, &core, &p.enc()).unwrap();
    let cts: Vec<&[u8]> = w.cts.iter().map(|c| c.as_slice()).collect();
    let k = weave_decaps(&secret, &core, &p.dec(), &cts).unwrap();
    assert_eq!(k.to_bytes()[..], w.key.to_bytes()[..]);
    // different secret, header core, or ciphertext changes the key
    assert_ne!(
        weave_decaps(&KeyPair::random().unwrap(), &core, &p.dec(), &cts)
            .unwrap()
            .to_bytes()[..],
        k.to_bytes()[..]
    );
    assert_ne!(
        weave_decaps(&secret, &[8u8; 64], &p.dec(), &cts)
            .unwrap()
            .to_bytes()[..],
        k.to_bytes()[..]
    );
    let mut bad = w.cts[0].clone();
    bad[35] ^= 1; // padding byte, still bound by the transcript
    let cts2: Vec<&[u8]> = vec![&bad, &w.cts[1]];
    assert_ne!(
        weave_decaps(&secret, &core, &p.dec(), &cts2)
            .unwrap()
            .to_bytes()[..],
        k.to_bytes()[..]
    );
    // count mismatch and length mismatch
    assert!(weave_decaps(&secret, &core, &p.dec(), &cts[..1]).is_err());
    let short: Vec<&[u8]> = vec![&w.cts[0][..10], &w.cts[1]];
    assert!(weave_decaps(&secret, &core, &p.dec(), &short).is_err());
    // wrong ek length on encaps
    let mut e = p.enc();
    e[0].ek = &p.eks[0][..10];
    assert!(weave_encaps(&secret, &core, &e).is_err());
}

#[test]
fn weave_matches_core_primitive() {
    let p = Party::small(&COMPACT);
    let secret = KeyPair::zero();
    let core = [1u8; 64];
    let w = weave_encaps(&secret, &core, &p.enc()).unwrap();
    // Recompute by hand through abri_core::weave using decaps.
    let ss0 = p.strands[0].decaps(&p.dks[0], &w.cts[0]).unwrap();
    let ss1 = p.strands[1].decaps(&p.dks[1], &w.cts[1]).unwrap();
    let e0 = abri_core::ek_digest(&p.eks[0]);
    let e1 = abri_core::ek_digest(&p.eks[1]);
    let k = abri_core::weave(
        &secret,
        &core,
        &[(&ss0, &w.cts[0], &e0), (&ss1, &w.cts[1], &e1)],
    );
    assert_eq!(k.to_bytes()[..], w.key.to_bytes()[..]);
}

#[test]
fn ratchet_is_deterministic_forward_and_label_separated() {
    let s0 = KeyPair::random().unwrap();
    let s1 = ratchet_step(&s0, 1, b"ctx");
    assert_eq!(
        s1.to_bytes()[..],
        ratchet_step(&s0, 1, b"ctx").to_bytes()[..]
    );
    assert_ne!(s1.to_bytes()[..], s0.to_bytes()[..]);
    assert_ne!(
        s1.to_bytes()[..],
        ratchet_step(&s0, 2, b"ctx").to_bytes()[..]
    );
    assert_ne!(
        s1.to_bytes()[..],
        ratchet_step(&s0, 1, b"other").to_bytes()[..]
    );
    assert!(!s1.is_zero());
    assert_ne!(s1.k, s1.h);

    let mut r = Ratchet::new(s0.clone(), 0);
    r.advance(b"ctx").unwrap();
    assert_eq!(r.epoch(), 1);
    assert_eq!(r.secret().to_bytes()[..], s1.to_bytes()[..]);
    r.advance_to(3, b"ctx").unwrap();
    assert_eq!(r.epoch(), 3);
    let s2 = ratchet_step(&s1, 2, b"ctx");
    assert_eq!(
        r.secret().to_bytes()[..],
        ratchet_step(&s2, 3, b"ctx").to_bytes()[..]
    );
    assert!(r.advance_to(2, b"ctx").is_err());
    let mut max = Ratchet::new(s0, u64::MAX);
    assert!(max.advance(b"").is_err());
}

#[test]
fn old_epoch_secret_cannot_open_new_epoch_record() {
    let p = Party::small(&COMPACT);
    let s0 = KeyPair::random().unwrap();
    let s1 = ratchet_step(&s0, 1, b"");
    let rec = seal_one_at(b"epoch one", Some(&s1), 1, &p, &np());
    assert_eq!(parse(&rec).unwrap().wraps()[0].resolve(root()), Some(1));
    assert_eq!(
        &**open_with(&rec, b"", b"alice", Some(&s1), &p).unwrap(),
        b"epoch one"
    );
    assert_eq!(
        open_with(&rec, b"", b"alice", Some(&s0), &p).unwrap_err(),
        Error::Aead
    );
}

// ---------- records ----------

#[test]
fn roundtrip_one_to_many_recipients() {
    for n in 1..=4usize {
        let parties: Vec<Party> = (0..n).map(|_| Party::small(&COMPACT)).collect();
        let secrets: Vec<KeyPair> = (0..n).map(|_| KeyPair::random().unwrap()).collect();
        let ids: Vec<Vec<u8>> = (0..n).map(|i| format!("r{i}").into_bytes()).collect();
        let encs: Vec<_> = parties.iter().map(|p| p.enc()).collect();
        let rs: Vec<Recipient<'_>> = (0..n)
            .map(|i| Recipient {
                id: &ids[i],
                secret: Some(SecretRef {
                    root: root(),
                    epoch: 4 + i as u64,
                    key: &secrets[i],
                    pad: None,
                }),
                strands: &encs[i],
            })
            .collect();
        let pt: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let params = SealParams {
            sealed_at: 99,
            aad: b"hdr",
            chunk_size: 1024,
            intent: "payment-otp",
            profile: 1,
            sender: b"",
            layers: 0,
            pad: PadMode::None,
        };
        let rec = seal(&pt, &params, &rs, &AllowAll).unwrap();
        let info = inspect(&rec).unwrap();
        assert_eq!(
            (
                info.sealed_at,
                info.chunk_size,
                info.wraps.len(),
                info.intent.as_str(),
                info.profile,
                info.flags
            ),
            (99, 1024, n, "payment-otp", 1, 0)
        );
        let parsed = parse(&rec).unwrap();
        for (i, w) in parsed.wraps().iter().enumerate() {
            assert_eq!(w.resolve(root()), Some(4 + i as u64));
            assert!(info.wraps[i].locator.is_some());
        }
        for i in 0..n {
            assert_eq!(
                &**open_with(&rec, b"hdr", &ids[i], Some(&secrets[i]), &parties[i]).unwrap(),
                &pt[..]
            );
            // wrong aad, wrong secret, wrong party
            assert!(open_with(&rec, b"x", &ids[i], Some(&secrets[i]), &parties[i]).is_err());
            assert!(open_with(
                &rec,
                b"hdr",
                &ids[i],
                Some(&KeyPair::random().unwrap()),
                &parties[i]
            )
            .is_err());
            assert!(open_with(
                &rec,
                b"hdr",
                &ids[i],
                Some(&secrets[i]),
                &Party::small(&COMPACT)
            )
            .is_err());
        }
        assert_eq!(
            open_with(&rec, b"hdr", b"nobody", Some(&secrets[0]), &parties[0]).unwrap_err(),
            Error::NoWrap
        );
    }
}

#[test]
fn empty_and_exact_multiple_plaintexts() {
    let p = Party::small(&COMPACT);
    let s = KeyPair::random().unwrap();
    for len in [0usize, 1, 1024, 2048, 2049] {
        let pt = vec![3u8; len];
        let rec = seal_one(
            &pt,
            Some(&s),
            &p,
            &SealParams {
                chunk_size: 1024,
                pad: PadMode::None,
                ..Default::default()
            },
        );
        assert_eq!(
            &**open_with(&rec, b"", b"alice", Some(&s), &p).unwrap(),
            &pt[..]
        );
    }
}

#[test]
fn first_contact_is_flagged_and_uses_zero_secret() {
    let p = Party::small(&COMPACT);
    let rec = seal_one(b"hello", None, &p, &np());
    let info = inspect(&rec).unwrap();
    assert!(info.wraps[0].first_contact);
    assert_eq!(info.wraps[0].algs, COMPACT.to_vec());
    assert_eq!(
        &**open_with(&rec, b"", b"alice", None, &p).unwrap(),
        b"hello"
    );
    // a secret supplied by the receiver is ignored for a flagged wrap
    let s = KeyPair::random().unwrap();
    assert_eq!(
        &**open_with(&rec, b"", b"alice", Some(&s), &p).unwrap(),
        b"hello"
    );
    // sealed under a secret: not flagged, secret strand listed last, secret required
    let rec2 = seal_one(b"hello", Some(&s), &p, &np());
    let w = &inspect(&rec2).unwrap().wraps[0];
    assert!(!w.first_contact);
    assert_eq!(w.algs.last(), Some(&AlgId::SecretStrand));
    // Report 2 F-07: a missing relationship secret is its own error, not an AEAD failure.
    assert_eq!(
        open_with(&rec2, b"", b"alice", None, &p).unwrap_err(),
        Error::NoSecret
    );
}

/// Report 1 item 10: the wrap's associated data binds its recipient identifier to the
/// encapsulation keys it is woven to, so a wrap labelled for bob but woven to alice's keys
/// opens for nobody, and both name and keys enter `recipient_keys`.
#[test]
fn a_wrap_is_bound_to_the_keys_of_the_recipient_it_names() {
    let alice = Party::small(&COMPACT);
    let bob = Party::small(&COMPACT);
    let e = alice.enc();
    let rec = seal(
        b"hi",
        &np(),
        &[Recipient {
            id: b"bob",
            secret: None,
            strands: &e,
        }],
        &AllowAll,
    )
    .unwrap();
    assert!(open_with(&rec, b"", b"bob", None, &bob).is_err());
    assert_eq!(
        open_with(&rec, b"", b"alice", None, &alice).unwrap_err(),
        Error::NoWrap
    );
    // The binding digest changes with the name and with every key.
    let eks: Vec<&[u8]> = alice.eks.iter().map(Vec::as_slice).collect();
    let k = crate::record::recipient_keys(b"bob", eks.iter().copied());
    assert_ne!(k, crate::record::recipient_keys(b"bo", eks.iter().copied()));
    let other: Vec<&[u8]> = bob.eks.iter().map(Vec::as_slice).collect();
    assert_ne!(
        k,
        crate::record::recipient_keys(b"bob", other.iter().copied())
    );
}

/// Report 1 item 11: the wrap count is authenticated by every wrap: removing a wrap and
/// lowering the count fails the remaining wrap.
#[test]
fn the_wrap_count_is_authenticated() {
    let alice = Party::small(&COMPACT);
    let bob = Party::small(&COMPACT);
    let (ea, eb) = (alice.enc(), bob.enc());
    let rec = seal(
        b"hi",
        &np(),
        &[
            Recipient {
                id: b"alice",
                secret: None,
                strands: &ea,
            },
            Recipient {
                id: b"bob",
                secret: None,
                strands: &eb,
            },
        ],
        &AllowAll,
    )
    .unwrap();
    assert_eq!(
        &*open_with(&rec, b"", b"alice", None, &alice).unwrap(),
        b"hi"
    );
    let mut d = abri_core::Decoder::new(&rec);
    let header = d.get_bytes().unwrap();
    assert_eq!(d.get_u32().unwrap(), 2);
    let w1 = d.get_bytes().unwrap();
    let _w2 = d.get_bytes().unwrap();
    let body = d.get_bytes().unwrap();
    let mut e = abri_core::Encoder::new();
    e.put_bytes(header).put_u32(1).put_bytes(w1).put_bytes(body);
    assert!(open_with(&e.finish(), b"", b"alice", None, &alice).is_err());
}

/// Report 1 item 16: the recipient identifiers of one record are capped in total, at seal and
/// while parsing, before any key operation.
#[test]
fn recipient_identifier_bytes_are_capped_per_record() {
    let p = Party::small(&COMPACT);
    let e = p.enc();
    let ids: Vec<Vec<u8>> = (0..300u32)
        .map(|i| {
            let mut v = vec![b'x'; 255];
            v[..4].copy_from_slice(&i.to_be_bytes());
            v
        })
        .collect();
    let rs: Vec<Recipient<'_>> = ids
        .iter()
        .map(|id| Recipient {
            id,
            secret: None,
            strands: &e,
        })
        .collect();
    assert_eq!(
        seal(b"x", &np(), &rs, &AllowAll).unwrap_err(),
        Error::InvalidArgument("recipient identifiers too long in all")
    );
    // A hand-made record with the same identifiers is refused by the parser.
    let rec = seal_one(b"x", None, &p, &np());
    let mut d = abri_core::Decoder::new(&rec);
    let header = d.get_bytes().unwrap();
    d.get_u32().unwrap();
    let wrap = d.get_bytes().unwrap();
    let body = d.get_bytes().unwrap();
    let mut w = abri_core::Decoder::new(wrap);
    let prefix = w.get_bytes().unwrap();
    let rest_of_wrap = &wrap[4 + prefix.len()..];
    let mut pd = abri_core::Decoder::new(prefix);
    let old_id = pd.get_bytes().unwrap();
    let rest_of_prefix = &prefix[4 + old_id.len()..];
    let mut e = abri_core::Encoder::new();
    e.put_bytes(header).put_u32(ids.len() as u32);
    for id in &ids {
        let mut pre = abri_core::Encoder::new();
        pre.put_bytes(id);
        let mut pre = pre.finish();
        pre.extend_from_slice(rest_of_prefix);
        let mut wr = abri_core::Encoder::new();
        wr.put_bytes(&pre);
        let mut wr = wr.finish();
        wr.extend_from_slice(rest_of_wrap);
        e.put_bytes(&wr);
    }
    e.put_bytes(body);
    assert_eq!(
        parse(&e.finish()).unwrap_err(),
        Error::Format("recipient identifiers too long in all")
    );
    assert_eq!(MAX_RECIPIENT_ID_BYTES, 64 * 1024);
}

#[test]
fn seal_argument_errors() {
    let p = Party::small(&COMPACT);
    let e = p.enc();
    let s = KeyPair::random().unwrap();
    let ok = |id: &'static [u8]| Recipient {
        id,
        secret: Some(sref(&s)),
        strands: &e,
    };
    let sp = np();
    assert!(seal(b"", &sp, &[], &AllowAll).is_err());
    assert!(seal(b"", &sp, &[ok(b"")], &AllowAll).is_err());
    assert!(seal(b"", &sp, &[ok(&[1u8; 256])], &AllowAll).is_err());
    assert!(seal(b"", &sp, &[ok(b"a"), ok(b"a")], &AllowAll).is_err());
    let zero = KeyPair::zero();
    assert!(seal(
        b"",
        &sp,
        &[Recipient {
            id: b"a",
            secret: Some(sref(&zero)),
            strands: &e
        }],
        &AllowAll
    )
    .is_err());
    assert!(seal(
        b"",
        &sp,
        &[Recipient {
            id: b"a",
            secret: None,
            strands: &[]
        }],
        &AllowAll
    )
    .is_err());
    assert!(seal(
        b"",
        &SealParams {
            chunk_size: MAX_CHUNK_SIZE + 1,
            ..sp
        },
        &[ok(b"a")],
        &AllowAll
    )
    .is_err());
    // secret-only wrap (no KEM strand) is allowed when a secret exists
    let rec = seal(
        b"x",
        &sp,
        &[Recipient {
            id: b"a",
            secret: Some(sref(&s)),
            strands: &[],
        }],
        &AllowAll,
    )
    .unwrap();
    let none: [StrandDecaps<'_>; 0] = [];
    let me = OpenRecipient {
        id: b"a",
        secret: Some(os(&s)),
        strands: &none,
    };
    assert_eq!(&**open(&rec, b"", &me, 0, &AllowAll).unwrap(), b"x");
}

#[test]
fn every_bit_flip_in_a_single_recipient_record_is_rejected() {
    let p = Party::small(&COMPACT);
    let s = KeyPair::random().unwrap();
    let rec = seal_one(
        &[5u8; 40],
        Some(&s),
        &p,
        &SealParams {
            chunk_size: 16,
            aad: b"a",
            pad: PadMode::None,
            ..Default::default()
        },
    );
    assert!(open_with(&rec, b"a", b"alice", Some(&s), &p).is_ok());
    for i in 0..rec.len() {
        for b in 0..8 {
            let mut t = rec.clone();
            t[i] ^= 1 << b;
            assert!(
                open_with(&t, b"a", b"alice", Some(&s), &p).is_err(),
                "byte {i} bit {b}"
            );
        }
    }
}

#[test]
fn truncation_and_extension_of_a_record_are_rejected() {
    let p = Party::small(&COMPACT);
    let s = KeyPair::random().unwrap();
    let rec = seal_one(
        &[5u8; 40],
        Some(&s),
        &p,
        &SealParams {
            chunk_size: 16,
            pad: PadMode::None,
            ..Default::default()
        },
    );
    for n in 0..rec.len() {
        assert!(
            open_with(&rec[..n], b"", b"alice", Some(&s), &p).is_err(),
            "len {n}"
        );
    }
    let mut ext = rec.clone();
    ext.push(0);
    assert!(open_with(&ext, b"", b"alice", Some(&s), &p).is_err());
}

#[test]
fn chunk_level_truncation_of_a_record_body_is_rejected() {
    // Rebuild the record with the final chunk removed from the body and a consistent frame.
    let p = Party::small(&COMPACT);
    let s = KeyPair::random().unwrap();
    let rec = seal_one(
        &[5u8; 48],
        Some(&s),
        &p,
        &SealParams {
            chunk_size: 16,
            pad: PadMode::None,
            ..Default::default()
        },
    );
    let mut d = abri_core::Decoder::new(&rec);
    let header = d.get_bytes().unwrap().to_vec();
    let n = d.get_u32().unwrap();
    let wraps: Vec<Vec<u8>> = (0..n).map(|_| d.get_bytes().unwrap().to_vec()).collect();
    let body = d.get_bytes().unwrap().to_vec();
    let cl = 16 + CHUNK_OVERHEAD;
    assert_eq!(body.len(), 3 * cl);
    let rebuild = |body: &[u8]| {
        let mut e = abri_core::Encoder::new();
        e.put_bytes(&header).put_u32(n);
        for w in &wraps {
            e.put_bytes(w);
        }
        e.put_bytes(body);
        e.finish()
    };
    assert!(open_with(&rebuild(&body), b"", b"alice", Some(&s), &p).is_ok());
    assert_eq!(
        open_with(&rebuild(&body[..2 * cl]), b"", b"alice", Some(&s), &p).unwrap_err(),
        Error::Aead
    );
    let mut re = body.clone();
    let c0 = re[..cl].to_vec();
    re.copy_within(cl..2 * cl, 0);
    re[cl..2 * cl].copy_from_slice(&c0);
    assert_eq!(
        open_with(&rebuild(&re), b"", b"alice", Some(&s), &p).unwrap_err(),
        Error::Aead
    );
}

#[test]
fn key_commitment_mismatch_is_rejected_before_plaintext() {
    let p = Party::small(&COMPACT);
    let s = KeyPair::random().unwrap();
    let e = p.enc();
    let wrong = dcommit(&KeyPair::random().unwrap(), abri_core::labels::COMMIT);
    let rec = Recipient::test_seal_with_commit(
        b"secret plaintext",
        &np(),
        &[Recipient {
            id: b"alice",
            secret: Some(sref(&s)),
            strands: &e,
        }],
        wrong,
    )
    .unwrap();
    // The wrap authenticates and unwraps; only the commitment check fails.
    assert_eq!(
        open_with(&rec, b"", b"alice", Some(&s), &p).unwrap_err(),
        Error::KeyCommitment
    );
    // Corrupting the body changes the body digest, so the wrap itself no longer authenticates:
    // the data key is never released and the body is never decrypted.
    let mut bad = rec.clone();
    let l = bad.len();
    bad[l - 1] ^= 1;
    assert_eq!(
        open_with(&bad, b"", b"alice", Some(&s), &p).unwrap_err(),
        Error::Aead
    );
}

#[test]
fn rewrap_of_other_recipient_does_not_affect_this_one_but_own_wrap_is_bound() {
    let a = Party::small(&COMPACT);
    let b = Party::small(&COMPACT);
    let (sa, sb) = (KeyPair::random().unwrap(), KeyPair::random().unwrap());
    let (ea, eb) = (a.enc(), b.enc());
    let rec = seal(
        b"two",
        &np(),
        &[
            Recipient {
                id: b"a",
                secret: Some(sref(&sa)),
                strands: &ea,
            },
            Recipient {
                id: b"b",
                secret: Some(sref(&sb)),
                strands: &eb,
            },
        ],
        &AllowAll,
    )
    .unwrap();
    assert_eq!(
        &**open_with(&rec, b"", b"a", Some(&sa), &a).unwrap(),
        b"two"
    );
    assert_eq!(
        &**open_with(&rec, b"", b"b", Some(&sb), &b).unwrap(),
        b"two"
    );
    // a's keys cannot open b's wrap
    assert!(open_with(&rec, b"", b"b", Some(&sa), &a).is_err());
}

// ---------- policy ----------

struct Recording(std::sync::Mutex<Vec<OpenContext>>);
impl PolicyView for Recording {
    fn check_open(&self, ctx: &OpenContext) -> core::result::Result<(), Denial> {
        self.0.lock().unwrap().push(ctx.clone());
        Ok(())
    }
}
struct DenyOpen;
impl PolicyView for DenyOpen {
    fn check_open(&self, _: &OpenContext) -> core::result::Result<(), Denial> {
        Err(Denial::new("held"))
    }
}
struct DenyFirstContact;
impl PolicyView for DenyFirstContact {
    fn check_seal(&self, c: &SealContext) -> core::result::Result<(), Denial> {
        if c.first_contact {
            Err(Denial::new("no first contact"))
        } else {
            Ok(())
        }
    }
}
struct DenyStream;
impl PolicyView for DenyStream {
    fn check_stream(&self, c: &StreamContext) -> core::result::Result<(), Denial> {
        if c.seq >= 1 {
            Err(Denial::new("seq"))
        } else {
            Ok(())
        }
    }
}

#[test]
fn policy_hooks_see_context_and_can_refuse() {
    let p = Party::small(&COMPACT);
    let s = KeyPair::random().unwrap();
    let rec = seal_one_at(
        b"x",
        Some(&s),
        7,
        &p,
        &SealParams {
            sealed_at: 50,
            intent: "default",
            profile: 2,
            pad: PadMode::None,
            ..Default::default()
        },
    );
    let d = p.dec();
    let me = OpenRecipient {
        id: b"alice",
        secret: Some(os_at(&s, 7)),
        strands: &d,
    };
    let rec_policy = Recording(Default::default());
    open(&rec, b"", &me, 60, &rec_policy).unwrap();
    let seen = rec_policy.0.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!((seen[0].epoch, seen[0].sealed_at, seen[0].now), (7, 50, 60));
    assert_eq!((seen[0].intent.as_str(), seen[0].profile), ("default", 2));
    assert!(!seen[0].signed);
    assert_eq!(
        seen[0].algs,
        vec![AlgId::MlKem768, AlgId::P384Ecdh, AlgId::SecretStrand]
    );
    assert!(!seen[0].first_contact);
    drop(seen);
    assert_eq!(
        open(&rec, b"", &me, 0, &DenyOpen).unwrap_err(),
        Error::Policy("held".into())
    );
    let e = p.enc();
    let r = Recipient {
        id: b"a",
        secret: None,
        strands: &e,
    };
    assert!(matches!(
        seal(b"", &np(), &[r], &DenyFirstContact),
        Err(Error::Policy(_))
    ));
}

#[test]
fn policy_check_runs_before_any_key_operation() {
    // With a denying policy, even a wrong key yields the policy error, not an AEAD error.
    let p = Party::small(&COMPACT);
    let s = KeyPair::random().unwrap();
    let rec = seal_one(b"x", Some(&s), &p, &np());
    let d = p.dec();
    let wrong = KeyPair::random().unwrap();
    let me = OpenRecipient {
        id: b"alice",
        secret: Some(os(&wrong)),
        strands: &d,
    };
    assert!(matches!(
        open(&rec, b"", &me, 0, &DenyOpen),
        Err(Error::Policy(_))
    ));
}

// ---------- sizes ----------

fn sizes_for(algs: &[AlgId], expected_payload: usize) {
    let mut with_secret = algs.to_vec();
    with_secret.push(AlgId::SecretStrand);
    assert_eq!(wrap_payload_len(&with_secret).unwrap(), expected_payload);

    let p = Party::new(algs.iter().map(|a| ToyKem::full_size(*a)).collect());
    let s = KeyPair::random().unwrap();
    let pt = vec![0u8; 100];
    let rec = seal_one(&pt, Some(&s), &p, &np());
    let id = b"alice";
    assert_eq!(
        rec.len(),
        record_len(pt.len(), 0, 0, 0, &[(id.len(), &with_secret)]).unwrap()
    );
    // the wrap occupies exactly wrap_encoded_len bytes
    let mut d = abri_core::Decoder::new(&rec);
    d.get_bytes().unwrap();
    d.get_u32().unwrap();
    let w = d.get_bytes().unwrap();
    assert_eq!(w.len(), wrap_encoded_len(id.len(), &with_secret).unwrap());
    // framing overhead beyond the white paper figure: id, flag, locator (nonce, tag, sealed
    // epoch), codes and length prefixes
    assert_eq!(
        w.len() - expected_payload,
        4 + (4 + 5 + 1 + (4 + LOCATOR_LEN) + 1 + 8 + 2 + 2 * with_secret.len())
            + 4 * algs.len()
            + 4
    );
    let d2 = p.dec();
    let me = OpenRecipient {
        id,
        secret: Some(os(&s)),
        strands: &d2,
    };
    assert_eq!(&**open(&rec, b"", &me, 0, &AllowAll).unwrap(), &pt[..]);
}

#[test]
fn wrap_sizes_match_decision_7() {
    sizes_for(&[AlgId::MlKem768, AlgId::P384Ecdh], 1_281);
    sizes_for(
        &[
            AlgId::MlKem768,
            AlgId::FrodoKem976,
            AlgId::Hqc3,
            AlgId::P384Ecdh,
        ],
        26_051,
    );
    sizes_for(
        &[
            AlgId::MlKem1024,
            AlgId::FrodoKem1344,
            AlgId::Hqc5,
            AlgId::P384Ecdh,
        ],
        37_878,
    );
    assert_eq!(WRAPPED_KEY_LEN, 96);
    assert!(wrap_payload_len(&[AlgId::MlDsa65]).is_err());
}

// ---------- streams ----------

const SESSION: [u8; 16] = [0x33; 16];

fn wref(window_id: u64) -> WindowRef {
    WindowRef {
        session: SESSION,
        window_id,
    }
}

fn pair() -> (StreamSender, StreamReceiver) {
    let secret = KeyPair::random().unwrap();
    (
        StreamSender::new(window_key(&secret, 3), 3, 0, WindowLimits::default()),
        StreamReceiver::local(window_key(&secret, 3), wref(3), 0, WindowLimits::default()),
    )
}

#[test]
fn stream_roundtrip_and_distinct_salts_and_keys() {
    let (mut tx, mut rx) = pair();
    let m0 = tx.seal(b"one", b"a", 0, &AllowAll).unwrap();
    let m1 = tx.seal(b"one", b"a", 0, &AllowAll).unwrap();
    assert_ne!(m0, m1);
    assert_eq!(tx.next_seq(), 2);
    assert_eq!(&**rx.open(&m0, b"a", 0, &AllowAll).unwrap(), b"one");
    assert_eq!(&**rx.open(&m1, b"a", 0, &AllowAll).unwrap(), b"one");
    let big = vec![9u8; 200_000];
    let m2 = tx.seal(&big, b"", 0, &AllowAll).unwrap();
    assert_eq!(&**rx.open(&m2, b"", 0, &AllowAll).unwrap(), &big[..]);
}

#[test]
fn stream_replay_is_rejected_and_forgery_does_not_burn_a_sequence() {
    let (mut tx, mut rx) = pair();
    let m0 = tx.seal(b"zero", b"", 0, &AllowAll).unwrap();
    let mut forged = m0.clone();
    let l = forged.len();
    forged[l - 1] ^= 1;
    assert_eq!(
        rx.open(&forged, b"", 0, &AllowAll).unwrap_err(),
        Error::Aead
    );
    assert!(rx.open(&m0, b"", 0, &AllowAll).is_ok());
    assert_eq!(rx.open(&m0, b"", 0, &AllowAll).unwrap_err(), Error::Replay);
}

#[test]
fn stream_out_of_order_within_window_and_stale_rejected() {
    let (mut tx, mut rx) = pair();
    let msgs: Vec<Vec<u8>> = (0..300u32)
        .map(|i| tx.seal(&i.to_be_bytes(), b"", 0, &AllowAll).unwrap())
        .collect();
    // deliver 5, then 3, then 4: all accepted once
    for i in [5usize, 3, 4] {
        assert_eq!(
            &**rx.open(&msgs[i], b"", 0, &AllowAll).unwrap(),
            &(i as u32).to_be_bytes()
        );
    }
    for i in [5usize, 3, 4] {
        assert_eq!(
            rx.open(&msgs[i], b"", 0, &AllowAll).unwrap_err(),
            Error::Replay
        );
    }
    // jump far ahead; messages 128 or more behind the highest are stale
    rx.open(&msgs[299], b"", 0, &AllowAll).unwrap();
    assert_eq!(
        rx.open(&msgs[100], b"", 0, &AllowAll).unwrap_err(),
        Error::Replay
    );
    assert!(rx.open(&msgs[172], b"", 0, &AllowAll).is_ok()); // 299 - 172 = 127, inside
    assert_eq!(
        rx.open(&msgs[171], b"", 0, &AllowAll).unwrap_err(),
        Error::Replay
    ); // 128, outside
}

#[test]
fn replay_window_unit() {
    let mut w = ReplayWindow::new();
    assert!(w.check(0).is_ok());
    w.commit(10);
    assert!(w.check(10).is_err());
    assert!(w.check(9).is_ok());
    w.commit(9);
    assert!(w.check(9).is_err());
    w.commit(10 + REPLAY_WINDOW * 2);
    assert!(w.check(10).is_err());
    assert!(w.check(10 + REPLAY_WINDOW * 2 - 1).is_ok());
}

#[test]
fn stream_wrong_key_aad_window_and_tamper_rejected() {
    let (mut tx, mut rx) = pair();
    let m = tx.seal(b"data", b"aad", 0, &AllowAll).unwrap();
    assert_eq!(
        rx.open(&m, b"other", 0, &AllowAll).unwrap_err(),
        Error::Aead
    );
    let mut other = StreamReceiver::local(
        window_key(&KeyPair::random().unwrap(), 3),
        wref(3),
        0,
        WindowLimits::default(),
    );
    assert_eq!(
        other.open(&m, b"aad", 0, &AllowAll).unwrap_err(),
        Error::Aead
    );
    let mut wrong_window = StreamReceiver::local(
        KeyPair::random().unwrap(),
        wref(4),
        0,
        WindowLimits::default(),
    );
    assert!(matches!(
        wrong_window.open(&m, b"aad", 0, &AllowAll),
        Err(Error::Format(_))
    ));
    for i in 0..m.len() {
        let mut t = m.clone();
        t[i] ^= 0x80;
        assert!(rx.open(&t, b"aad", 0, &AllowAll).is_err(), "byte {i}");
    }
    assert!(rx.open(&m[..m.len() - 1], b"aad", 0, &AllowAll).is_err());
    assert_eq!(&**rx.open(&m, b"aad", 0, &AllowAll).unwrap(), b"data");
}

#[test]
fn stream_windows_have_independent_keys() {
    let s = KeyPair::random().unwrap();
    assert_ne!(
        window_key(&s, 1).to_bytes()[..],
        window_key(&s, 2).to_bytes()[..]
    );
    assert_ne!(window_key(&s, 1).to_bytes()[..], s.to_bytes()[..]);
}

#[test]
fn stream_policy_hook() {
    let (mut tx, mut rx) = pair();
    let m0 = tx.seal(b"a", b"", 0, &DenyStream).unwrap();
    assert!(matches!(
        tx.seal(b"b", b"", 0, &DenyStream),
        Err(Error::Policy(_))
    ));
    assert_eq!(tx.next_seq(), 1);
    assert!(rx.open(&m0, b"", 0, &AllowAll).is_ok());
    let m1 = tx.seal(b"b", b"", 0, &AllowAll).unwrap();
    assert!(matches!(
        rx.open(&m1, b"", 0, &DenyStream),
        Err(Error::Policy(_))
    ));
    assert!(rx.open(&m1, b"", 0, &AllowAll).is_ok());
}

#[test]
fn stream_sequence_exhaustion() {
    let secret = KeyPair::random().unwrap();
    let mut tx = StreamSender::new(window_key(&secret, 0), 0, 0, WindowLimits::default());
    tx.set_next_seq_for_test(u64::MAX);
    assert_eq!(
        tx.seal(b"", b"", 0, &AllowAll).unwrap_err(),
        Error::SequenceExhausted
    );
}

#[test]
fn commit_digest_is_distinct_from_derivation() {
    // Sanity: the record commitment label is only used for dcommit.
    let k = KeyPair::random().unwrap();
    assert_ne!(
        dcommit(&k, abri_core::labels::COMMIT)[..],
        digest2("x", &[b"y"])[..]
    );
}

// ---------- regressions ----------

fn two_recipient_record(pt: &[u8], a: &Party, b: &Party, sa: &KeyPair, sb: &KeyPair) -> Vec<u8> {
    let (ea, eb) = (a.enc(), b.enc());
    seal(
        pt,
        &SealParams {
            aad: b"ctx",
            pad: PadMode::None,
            ..Default::default()
        },
        &[
            Recipient {
                id: b"A",
                secret: Some(sref(sa)),
                strands: &ea,
            },
            Recipient {
                id: b"B",
                secret: Some(sref(sb)),
                strands: &eb,
            },
        ],
        &AllowAll,
    )
    .unwrap()
}

fn frame(header: &[u8], wraps: &[&[u8]], body: &[u8]) -> Vec<u8> {
    let mut e = abri_core::Encoder::new();
    e.put_bytes(header).put_u32(wraps.len() as u32);
    for w in wraps {
        e.put_bytes(w);
    }
    e.put_bytes(body);
    e.finish()
}

fn split_record(rec: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>, Vec<u8>) {
    let mut d = abri_core::Decoder::new(rec);
    let header = d.get_bytes().unwrap().to_vec();
    let n = d.get_u32().unwrap();
    let wraps = (0..n).map(|_| d.get_bytes().unwrap().to_vec()).collect();
    let body = d.get_bytes().unwrap().to_vec();
    (header, wraps, body)
}

/// Regression (`corecipient`): co-recipient A unwraps the data key, writes a
/// new body under it and keeps B's wrap byte for byte. B must refuse the record, because B's wrap
/// authenticates the digest of the original body.
#[test]
fn co_recipient_cannot_replace_the_body() {
    let (a, b) = (Party::small(&COMPACT), Party::small(&COMPACT));
    let (sa, sb) = (KeyPair::random().unwrap(), KeyPair::random().unwrap());
    let rec = two_recipient_record(b"genuine instruction", &a, &b, &sa, &sb);
    let parsed = parse(&rec).unwrap();
    let da = a.dec();
    let data = parsed
        .unwrap_key(
            &OpenRecipient {
                id: b"A",
                secret: Some(os(&sa)),
                strands: &da,
            },
            0,
            &AllowAll,
        )
        .unwrap();
    let (header, wraps, _) = split_record(&rec);
    let keys = CascadeKeys::derive(&data, &digest2(abri_core::labels::ENV_DATA_CTX, &[&header]));
    let forged_body = encrypt_stream(
        &keys,
        DEFAULT_CHUNK_SIZE,
        &digest2(abri_core::labels::ENV_CHUNK_AAD, &[&header, b"ctx"]),
        b"forged by co-recipient A",
    )
    .unwrap();
    let forged = frame(&header, &[&wraps[0], &wraps[1]], &forged_body);
    assert_eq!(
        open_with(&forged, b"ctx", b"B", Some(&sb), &b).unwrap_err(),
        Error::Aead
    );
    assert_eq!(
        &**open_with(&rec, b"ctx", b"B", Some(&sb), &b).unwrap(),
        b"genuine instruction"
    );
}

/// Regression: wraps can no longer be stripped or added, because every wrap authenticates the
/// recipient set; and a wrap moved into another record fails, because it authenticates the
/// header and the body.
#[test]
fn wraps_cannot_be_stripped_added_or_moved() {
    let (a, b) = (Party::small(&COMPACT), Party::small(&COMPACT));
    let (sa, sb) = (KeyPair::random().unwrap(), KeyPair::random().unwrap());
    let rec = two_recipient_record(b"two", &a, &b, &sa, &sb);
    let (header, wraps, body) = split_record(&rec);
    let stripped = frame(&header, &[&wraps[1]], &body);
    assert_eq!(
        open_with(&stripped, b"ctx", b"B", Some(&sb), &b).unwrap_err(),
        Error::Aead
    );
    // A first-contact wrap for a third party, as a recipient that knows the data key could add.
    let c = Party::small(&COMPACT);
    let other = seal_one(b"x", None, &c, &np());
    let (_, other_wraps, _) = split_record(&other);
    let added = frame(&header, &[&wraps[0], &wraps[1], &other_wraps[0]], &body);
    // The header of a record that was sealed with pads does not carry the no-pad flag, so a
    // first-contact wrap cannot even be appended: the record does not parse.
    assert_eq!(
        open_with(&added, b"ctx", b"B", Some(&sb), &b).unwrap_err(),
        Error::Format("a first-contact wrap needs the no-pad flag")
    );
    // B's wrap moved into another record of the same recipients.
    let rec2 = two_recipient_record(b"two", &a, &b, &sa, &sb);
    let (header2, wraps2, body2) = split_record(&rec2);
    let moved = frame(&header2, &[&wraps2[0], &wraps[1]], &body2);
    assert!(open_with(&moved, b"ctx", b"B", Some(&sb), &b).is_err());
}

/// Regression (`parse`): the wrap count is bounded right after it is read,
/// and duplicate recipients are found without a quadratic scan.
#[test]
fn wrap_count_is_bounded_and_duplicates_are_found_quickly() {
    let p = Party::small(&COMPACT);
    let s = KeyPair::random().unwrap();
    let rec = seal_one(b"x", Some(&s), &p, &np());
    let (header, wraps, body) = split_record(&rec);
    // A count above the bound is refused before any wrap is read.
    let mut e = abri_core::Encoder::new();
    e.put_bytes(&header).put_u32(MAX_WRAPS as u32 + 1);
    let huge = e.finish();
    assert_eq!(parse(&huge).unwrap_err(), Error::Format("too many wraps"));
    // MAX_WRAPS distinct secret-only wraps parse; the last one repeated is a duplicate.
    let mk = |i: u32| {
        let mut prefix = abri_core::Encoder::new();
        prefix
            .put_bytes(&i.to_be_bytes())
            .put_bool(false)
            .put_bytes(&[0x5a; LOCATOR_LEN])
            .put_u8(PAD_KIND_RELATIONSHIP)
            .put_u64(0)
            .put_u16(1)
            .put_u16(AlgId::SecretStrand.code());
        let mut w = abri_core::Encoder::new();
        w.put_bytes(&prefix.finish())
            .put_bytes(&[0u8; WRAPPED_KEY_LEN]);
        w.finish()
    };
    let mut many: Vec<Vec<u8>> = (0..MAX_WRAPS as u32).map(mk).collect();
    let refs: Vec<&[u8]> = many.iter().map(Vec::as_slice).collect();
    let t = std::time::Instant::now();
    assert_eq!(
        parse(&frame(&header, &refs, &body)).unwrap().wraps().len(),
        MAX_WRAPS
    );
    assert!(t.elapsed() < std::time::Duration::from_secs(2));
    many[MAX_WRAPS - 1] = mk(0);
    let refs: Vec<&[u8]> = many.iter().map(Vec::as_slice).collect();
    assert_eq!(
        parse(&frame(&header, &refs, &body)).unwrap_err(),
        Error::Format("duplicate recipient")
    );
    assert_eq!(wraps.len(), 1);
}

/// Regression: a wrap may not repeat an algorithm, neither at seal nor at parse.
#[test]
fn repeated_strands_are_refused_at_seal_and_parse() {
    let p = Party::small(&[AlgId::MlKem768, AlgId::MlKem768]);
    let e = p.enc();
    let s = KeyPair::random().unwrap();
    assert_eq!(
        seal(
            b"x",
            &np(),
            &[Recipient {
                id: b"a",
                secret: Some(sref(&s)),
                strands: &e,
            }],
            &AllowAll,
        )
        .unwrap_err(),
        Error::InvalidArgument("a strand is listed twice")
    );
    // A crafted prefix that lists ML-KEM-768 twice.
    let one = Party::small(&[AlgId::MlKem768]);
    let rec = seal_one(b"x", Some(&s), &one, &np());
    let (header, _, body) = split_record(&rec);
    let mut prefix = abri_core::Encoder::new();
    prefix
        .put_bytes(b"alice")
        .put_bool(false)
        .put_bytes(&[0x5a; LOCATOR_LEN])
        .put_u8(PAD_KIND_RELATIONSHIP)
        .put_u64(0)
        .put_u16(3)
        .put_u16(AlgId::MlKem768.code())
        .put_u16(AlgId::MlKem768.code())
        .put_u16(AlgId::SecretStrand.code());
    let mut w = abri_core::Encoder::new();
    w.put_bytes(&prefix.finish())
        .put_bytes(&[0u8; 8])
        .put_bytes(&[0u8; 8])
        .put_bytes(&[0u8; WRAPPED_KEY_LEN]);
    let wrap = w.finish();
    assert_eq!(
        parse(&frame(&header, &[&wrap], &body)).unwrap_err(),
        Error::Format("strand list repeats an algorithm")
    );
}

/// Regression (`epoch`): the ratchet refuses to move more than
/// MAX_EPOCH_AHEAD epochs in one call, before any derivation, so a forged epoch of u64::MAX or
/// current + 65 costs nothing.
#[test]
fn ratchet_distance_is_bounded() {
    let s = KeyPair::random().unwrap();
    let mut r = Ratchet::new(s.clone(), 10);
    let t = std::time::Instant::now();
    assert_eq!(
        r.advance_to(u64::MAX, b"ctx").unwrap_err(),
        Error::EpochTooFar
    );
    assert_eq!(
        r.advance_to(10 + MAX_EPOCH_AHEAD + 1, b"ctx").unwrap_err(),
        Error::EpochTooFar
    );
    assert!(t.elapsed() < std::time::Duration::from_millis(100));
    assert_eq!(r.epoch(), 10, "a refused move leaves the ratchet unchanged");
    r.advance_to(10 + MAX_EPOCH_AHEAD, b"ctx").unwrap();
    assert_eq!(r.epoch(), 10 + MAX_EPOCH_AHEAD);
    assert_eq!(MAX_EPOCH_AHEAD, 64);
}

/// The wrap prefix binds the locator and the epoch into the weave: a record whose locator is
/// changed no longer resolves, and one whose sealed epoch is changed resolves to another epoch
/// and does not open, even with the right secret.
#[test]
fn relationship_and_epoch_are_bound_into_the_wrap() {
    let p = Party::small(&COMPACT);
    let s = KeyPair::random().unwrap();
    let rec = seal_one_at(b"x", Some(&s), 3, &p, &np());
    let parsed = parse(&rec).unwrap();
    assert_eq!(parsed.wraps()[0].resolve(root()), Some(3));
    assert_eq!(parsed.wraps()[0].resolve(&KeyPair::random().unwrap()), None);
    // The keyed hint matches under the relationship's hint key for the addressed mailbox only.
    let w = &parsed.wraps()[0];
    assert!(w.hint_matches(&HintKey::new(root(), w.recipient_id(), 0)));
    assert!(!w.hint_matches(&HintKey::new(
        &KeyPair::random().unwrap(),
        w.recipient_id(),
        0
    )));
    assert!(!w.hint_matches(&HintKey::new(root(), b"another mailbox", 0)));
    let (header, wraps, body) = split_record(&rec);
    let mut d = abri_core::Decoder::new(&wraps[0]);
    let prefix = d.get_bytes().unwrap().to_vec();
    let rest = &wraps[0][4 + prefix.len()..];
    for patch in [
        ("sealed epoch", 4 + 5 + 1 + 4 + 32 + 7, Error::Aead),
        ("tag", 4 + 5 + 1 + 4 + 20, Error::Locator),
        // The hint is not covered by the tag, but the prefix enters the weave.
        ("hint", 4 + 5 + 1 + 4 + 16, Error::Aead),
        ("nonce", 4 + 5 + 1 + 4, Error::Locator),
    ] {
        let mut np = prefix.clone();
        np[patch.1] ^= 1;
        let mut w = abri_core::Encoder::new();
        w.put_bytes(&np);
        let mut wire = w.finish();
        wire.extend_from_slice(rest);
        let forged = frame(&header, &[&wire], &body);
        assert_eq!(
            open_with(&forged, b"", b"alice", Some(&s), &p).unwrap_err(),
            patch.2,
            "{}",
            patch.0
        );
    }
}

/// The content signature flag and sender key identifier are part of the header: the flag needs
/// a key identifier, and the content digest covers the header and the body.
#[test]
fn signed_header_flag_and_content_digest() {
    let p = Party::small(&COMPACT);
    let s = KeyPair::random().unwrap();
    let e = p.enc();
    let params = SealParams {
        sender: &[9u8; 64],
        intent: "payment-instruction",
        profile: 2,
        pad: PadMode::None,
        ..Default::default()
    };
    let (rec, digest) = seal_with_digest(
        b"pay",
        &params,
        &[Recipient {
            id: b"alice",
            secret: Some(sref(&s)),
            strands: &e,
        }],
        &AllowAll,
    )
    .unwrap();
    let parsed = parse(&rec).unwrap();
    assert!(parsed.signed());
    assert_eq!(parsed.sender(), &[9u8; 64]);
    assert_eq!(parsed.content_digest(), digest);
    assert_eq!(
        digest,
        digest2(
            abri_core::labels::ENV_CONTENT_SIG,
            &[&parsed.header_core(), &parsed.body_digest()]
        )
    );
    assert_eq!(inspect(&rec).unwrap().flags, FLAG_SIGNED);
    // A header whose flag disagrees with the key identifier does not parse.
    let (header, wraps, body) = split_record(&rec);
    let mut h = header.clone();
    let flag_at = 1 + 8 + 4 + 16 + 4;
    assert_eq!(h[flag_at], FLAG_SIGNED);
    h[flag_at] = 0;
    assert!(parse(&frame(&h, &[&wraps[0]], &body)).is_err());
    h[flag_at] = 0x08;
    assert!(parse(&frame(&h, &[&wraps[0]], &body)).is_err());
    assert_eq!(header_len(19, 64), header.len());
    // A signed header names exactly a 64-byte signer identifier.
    for len in [1usize, 32, 63, 65] {
        let mut e = abri_core::Encoder::new();
        e.put_u8(RECORD_VERSION)
            .put_u64(0)
            .put_bytes(&[7u8; 16])
            .put_u32(65_536)
            .put_u8(FLAG_SIGNED)
            .put_bytes(&vec![9u8; len])
            .put_str("payment-instruction")
            .put_u8(2)
            .put_u8(2)
            .put_bytes(&[0u8; 64])
            .put_bytes(&[0u8; 64]);
        assert_eq!(
            parse(&frame(&e.finish(), &[&wraps[0]], &body)).unwrap_err(),
            Error::Format("sender key identifier length"),
            "{len}"
        );
        let short = vec![9u8; len];
        let bad = SealParams {
            sender: &short,
            ..params
        };
        assert!(seal(
            b"pay",
            &bad,
            &[Recipient {
                id: b"alice",
                secret: Some(sref(&s)),
                strands: &e_strands(&p),
            }],
            &AllowAll
        )
        .is_err());
    }
}

fn e_strands(p: &Party) -> Vec<StrandEncaps<'_>> {
    p.enc()
}

/// A re-wrap keeps the header and the body (so the content digest stays valid), recomputes the
/// recipients digest for the new wrap set, and removes the old recipient.
#[test]
fn rewrap_keeps_header_and_body_and_binds_the_new_recipients() {
    let a = Party::small(&COMPACT);
    let b = Party::small(&COMPACT);
    let (sa, sb) = (KeyPair::random().unwrap(), KeyPair::random().unwrap());
    // Both relationships share one independently provisioned pad secret: the ingress carries
    // `mu` and never holds the pad key, so only a shared pad base lets the next hop open it.
    let pk = KeyPair::random().unwrap();
    let ea = a.enc();
    let rec = seal(
        b"hop",
        &np(),
        &[Recipient {
            id: b"alice",
            secret: Some(SecretRef {
                pad: Some(PadSecret { key: &pk, epoch: 3 }),
                ..sref(&sa)
            }),
            strands: &ea,
        }],
        &AllowAll,
    )
    .unwrap();
    let da = a.dec();
    let eb = b.enc();
    let new = rewrap(
        &rec,
        &OpenRecipient {
            id: b"alice",
            secret: Some(os(&sa)),
            strands: &da,
        },
        &[Recipient {
            id: b"bank",
            secret: Some(SecretRef {
                root: root(),
                epoch: 9,
                key: &sb,
                pad: None,
            }),
            strands: &eb,
        }],
        0,
        &AllowAll,
    )
    .unwrap();
    assert_eq!(
        parse(&new).unwrap().wraps()[0].pad_kind(),
        PAD_KIND_INDEPENDENT
    );
    assert_eq!(parse(&new).unwrap().wraps()[0].pad_epoch(), 3);
    let (old_p, new_p) = (parse(&rec).unwrap(), parse(&new).unwrap());
    assert_eq!(old_p.content_digest(), new_p.content_digest());
    assert_eq!(old_p.record_id(), new_p.record_id());
    assert_eq!(new_p.wraps()[0].resolve(root()), Some(9));
    let db = b.dec();
    let opened = open(
        &new,
        b"",
        &OpenRecipient {
            id: b"bank",
            secret: Some(OpenSecret {
                pad: Some(&pk),
                ..os_at(&sb, 9)
            }),
            strands: &db,
        },
        0,
        &AllowAll,
    )
    .unwrap();
    assert_eq!(&**opened, b"hop");
    assert_eq!(
        open_with(&new, b"", b"alice", Some(&sa), &a).unwrap_err(),
        Error::NoWrap
    );
}

// ----- stream limits and shared replay state ----------

#[test]
fn stream_window_limits_are_enforced_on_both_sides() {
    let secret = KeyPair::random().unwrap();
    let limits = WindowLimits {
        max_messages: 2,
        max_bytes: 10,
        max_age_secs: 100,
        ..WindowLimits::default()
    };
    let mut tx = StreamSender::new(window_key(&secret, 3), 3, 1_000, limits);
    let mut rx = StreamReceiver::local(window_key(&secret, 3), wref(3), 1_000, limits);
    let m0 = tx.seal(b"12345", b"", 1_000, &AllowAll).unwrap();
    assert_eq!(
        tx.seal(b"123456", b"", 1_000, &AllowAll).unwrap_err(),
        Error::WindowExhausted("bytes")
    );
    let m1 = tx.seal(b"12345", b"", 1_100, &AllowAll).unwrap();
    assert_eq!(
        tx.seal(b"", b"", 1_100, &AllowAll).unwrap_err(),
        Error::WindowExhausted("messages")
    );
    assert_eq!(
        rx.open(&m0, b"", 1_101, &AllowAll).unwrap_err(),
        Error::WindowExpired
    );
    assert!(rx.open(&m0, b"", 1_050, &AllowAll).is_ok());
    assert!(rx.open(&m1, b"", 1_100, &AllowAll).is_ok());
    // A sender with a looser limit cannot push the receiver past its own limits.
    let mut loose = StreamSender::new(window_key(&secret, 3), 3, 1_000, WindowLimits::default());
    let msgs: Vec<Vec<u8>> = (0..3)
        .map(|_| loose.seal(b"abcdefghijk", b"", 1_000, &AllowAll).unwrap())
        .collect();
    let mut rx2 = StreamReceiver::local(window_key(&secret, 3), wref(3), 1_000, limits);
    assert_eq!(
        rx2.open(&msgs[0], b"", 1_000, &AllowAll).unwrap_err(),
        Error::WindowExhausted("bytes")
    );
    assert_eq!(
        rx2.open(&msgs[2], b"", 1_000, &AllowAll).unwrap_err(),
        Error::WindowExhausted("messages")
    );
    assert_eq!(
        tx.seal(b"", b"", 1_101, &AllowAll).unwrap_err(),
        Error::WindowExhausted("messages")
    );
    let mut old = StreamSender::new(window_key(&secret, 3), 3, 1_000, limits);
    assert_eq!(
        old.seal(b"", b"", 1_101, &AllowAll).unwrap_err(),
        Error::WindowExpired
    );
}

#[test]
fn replay_state_export_and_import_round_trip() {
    let mut w = ReplayWindow::new();
    assert_eq!(ReplayWindow::import(&w.export()).unwrap(), w);
    for seq in [3u64, 7, 200, 199] {
        w.commit(seq);
    }
    let back = ReplayWindow::import(&w.export()).unwrap();
    assert_eq!(back, w);
    assert_eq!(back.check(199).unwrap_err(), Error::Replay);
    assert!(ReplayWindow::import(&[2u8; REPLAY_WINDOW_LEN]).is_err());
    assert!(ReplayWindow::import(&[0u8; 3]).is_err());
    let mut bad = w.export();
    bad[0] = 0;
    assert!(ReplayWindow::import(&bad).is_err());
    let st = ReplayState {
        window: w,
        messages: 4,
        bytes: 99,
    };
    assert_eq!(ReplayState::import(&st.export()).unwrap(), st);
}

/// Regression (`handshake`): workers that share a replay
/// store reject each other's replays, and a store restored from its export keeps rejecting
/// messages seen before a restart.
#[test]
fn shared_and_persisted_replay_store_rejects_replays_across_workers() {
    let secret = KeyPair::random().unwrap();
    let limits = WindowLimits::default();
    let mut tx = StreamSender::new(window_key(&secret, 5), 5, 0, limits);
    let store = std::sync::Arc::new(MemoryReplayStore::new());
    let mut w1 = StreamReceiver::new(window_key(&secret, 5), wref(5), 0, limits, store.clone());
    let mut w2 = StreamReceiver::new(window_key(&secret, 5), wref(5), 0, limits, store.clone());
    let m = tx.seal(b"debit 500", b"", 0, &AllowAll).unwrap();
    assert_eq!(&**w1.open(&m, b"", 0, &AllowAll).unwrap(), b"debit 500");
    assert_eq!(w2.open(&m, b"", 0, &AllowAll).unwrap_err(), Error::Replay);
    let saved = store.export();
    let restored = std::sync::Arc::new(MemoryReplayStore::import(&saved).unwrap());
    let mut w3 = StreamReceiver::new(window_key(&secret, 5), wref(5), 0, limits, restored.clone());
    assert_eq!(w3.open(&m, b"", 0, &AllowAll).unwrap_err(), Error::Replay);
    assert_eq!(restored.get(&wref(5)).unwrap().messages, 1);
    let m2 = tx.seal(b"next", b"", 0, &AllowAll).unwrap();
    assert!(w3.open(&m2, b"", 0, &AllowAll).is_ok());
    assert!(MemoryReplayStore::import(&saved[..saved.len() - 1]).is_err());
    // Another session with the same window identifier has its own state.
    let mut other = StreamReceiver::new(
        window_key(&secret, 5),
        WindowRef {
            session: [0x44; 16],
            window_id: 5,
        },
        0,
        limits,
        store,
    );
    assert!(other.open(&m, b"", 0, &AllowAll).is_ok());
}

// ---------- streamed records ----------

mod streamed {
    use super::*;
    use crate::record::streamed::*;
    use std::io::{Cursor, Read, Write};

    fn rcp<'a>(
        id: &'a [u8],
        secret: Option<&'a KeyPair>,
        e: &'a [StrandEncaps<'a>],
    ) -> Recipient<'a> {
        Recipient {
            id,
            secret: secret.map(sref),
            strands: e,
        }
    }

    fn sp(chunk: u32) -> SealParams<'static> {
        SealParams {
            sealed_at: 7,
            aad: b"ctx",
            chunk_size: chunk,
            intent: "backup-archive",
            profile: 1,
            sender: b"",
            layers: 0,
            pad: PadMode::None,
        }
    }

    fn data(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    fn seal_to_vec(pt: &[u8], chunk: u32, parties: &[(&[u8], &Party)]) -> (Vec<u8>, SealOutcome) {
        let encs: Vec<_> = parties.iter().map(|(_, p)| p.enc()).collect();
        let rs: Vec<_> = parties
            .iter()
            .zip(&encs)
            .map(|((id, _), e)| rcp(id, None, e))
            .collect();
        let mut out = Vec::new();
        let outcome = seal_stream(
            &mut Cursor::new(pt),
            &mut out,
            &sp(chunk),
            &rs,
            &AllowAll,
            u64::MAX,
            None,
        )
        .unwrap();
        (out, outcome)
    }

    /// A staging sink for tests: staged bytes move to `visible` only on commit.
    #[derive(Default)]
    pub(super) struct VecSink {
        pub(super) staged: Vec<u8>,
        pub(super) visible: Vec<u8>,
        pub(super) committed: bool,
        pub(super) aborted: bool,
    }

    impl StagingSink for VecSink {
        fn stage(&mut self, plaintext: &[u8]) -> Result<()> {
            self.staged.extend_from_slice(plaintext);
            Ok(())
        }
        fn commit(&mut self) -> Result<()> {
            self.visible = std::mem::take(&mut self.staged);
            self.committed = true;
            Ok(())
        }
        fn abort(&mut self) {
            self.staged.clear();
            self.aborted = true;
        }
    }

    fn open_from<R: Read>(
        input: &mut R,
        id: &[u8],
        p: &Party,
        verify: ContentVerifier<'_>,
    ) -> Result<(Vec<u8>, OpenOutcome)> {
        let head = read_head(input)?;
        let parsed = parse_stream_head(&head)?;
        let d = p.dec();
        let me = OpenRecipient {
            id,
            secret: None,
            strands: &d,
        };
        let mut sink = VecSink::default();
        let r = parsed.open_stream(
            input,
            &mut sink,
            b"ctx",
            &me,
            0,
            &AllowAll,
            u64::MAX,
            verify,
        );
        match r {
            Ok(o) => {
                assert!(sink.committed && !sink.aborted);
                Ok((sink.visible, o))
            }
            Err(e) => {
                assert!(sink.aborted && !sink.committed && sink.visible.is_empty());
                Err(e)
            }
        }
    }

    fn open_vec(rec: &[u8], id: &[u8], p: &Party) -> Result<Vec<u8>> {
        open_from(&mut Cursor::new(rec), id, p, &mut |_, _, sig| {
            assert!(sig.is_empty());
            Ok(())
        })
        .map(|(v, _)| v)
    }

    /// Opens in two passes: verify, then decrypt again from the frames.
    fn open_two_pass(rec: &[u8], id: &[u8], p: &Party) -> Result<Vec<u8>> {
        let mut input = Cursor::new(rec);
        let head = read_head(&mut input)?;
        let parsed = parse_stream_head(&head)?;
        let d = p.dec();
        let me = OpenRecipient {
            id,
            secret: None,
            strands: &d,
        };
        let v = parsed.verify_stream(
            &mut input,
            b"ctx",
            &me,
            0,
            &AllowAll,
            u64::MAX,
            &mut |_, _, _| Ok(()),
        )?;
        let mut out = Vec::new();
        let mut frames = Cursor::new(&rec[head.len()..]);
        v.write_verified(&mut frames, &mut out)?;
        Ok(out)
    }

    #[test]
    fn round_trip_at_chunk_boundaries() {
        let p = Party::small(&COMPACT);
        for len in [0usize, 1, 63, 64, 65, 127, 128, 129, 1000] {
            let pt = data(len);
            let (rec, o) = seal_to_vec(&pt, 64, &[(b"alice", &p)]);
            assert_eq!(o.plaintext_len, len as u64);
            assert_eq!(o.written, rec.len() as u64);
            assert_eq!(o.chunks, (len as u64).div_ceil(64).max(1));
            assert_eq!(open_vec(&rec, b"alice", &p).unwrap(), pt, "len {len}");
        }
    }

    #[test]
    fn every_recipient_opens_and_a_stranger_does_not() {
        let (a, b, c) = (
            Party::small(&COMPACT),
            Party::small(&COMPACT),
            Party::small(&COMPACT),
        );
        let pt = data(500);
        let (rec, _) = seal_to_vec(&pt, 64, &[(b"alice", &a), (b"bob", &b)]);
        assert_eq!(open_vec(&rec, b"alice", &a).unwrap(), pt);
        assert_eq!(open_vec(&rec, b"bob", &b).unwrap(), pt);
        assert!(open_vec(&rec, b"alice", &c).is_err());
        assert!(open_vec(&rec, b"carol", &c).is_err());
    }

    #[test]
    fn input_arriving_in_tiny_pieces_gives_the_same_chunks() {
        struct Dribble<'a>(&'a [u8]);
        impl Read for Dribble<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.0.len().min(buf.len()).min(3);
                buf[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }
        let p = Party::small(&COMPACT);
        let pt = data(300);
        let e = p.enc();
        let mut out = Vec::new();
        seal_stream(
            &mut Dribble(&pt),
            &mut out,
            &sp(64),
            &[rcp(b"alice", None, &e)],
            &AllowAll,
            u64::MAX,
            None,
        )
        .unwrap();
        let mut slow = Dribble(&out);
        let got = open_from(&mut slow, b"alice", &p, &mut |_, _, _| Ok(())).unwrap();
        assert_eq!(got.0, pt);
    }

    #[test]
    fn every_truncation_is_refused() {
        let p = Party::small(&COMPACT);
        let (rec, _) = seal_to_vec(&data(200), 64, &[(b"alice", &p)]);
        for cut in 0..rec.len() {
            assert!(
                open_vec(&rec[..cut], b"alice", &p).is_err(),
                "truncation at {cut} accepted"
            );
        }
        assert!(open_vec(&rec, b"alice", &p).is_ok());
    }

    #[test]
    fn every_bit_flip_is_refused() {
        let p = Party::small(&COMPACT);
        let (rec, _) = seal_to_vec(&data(150), 64, &[(b"alice", &p)]);
        for i in 0..rec.len() {
            let mut bad = rec.clone();
            bad[i] ^= 0x01;
            assert!(
                open_vec(&bad, b"alice", &p).is_err(),
                "flip at {i} accepted"
            );
        }
    }

    #[test]
    fn trailing_bytes_are_refused() {
        let p = Party::small(&COMPACT);
        let (mut rec, _) = seal_to_vec(&data(100), 64, &[(b"alice", &p)]);
        rec.push(0);
        assert!(open_vec(&rec, b"alice", &p).is_err());
    }

    /// Splits the body of a streamed record into its frames.
    fn frames(rec: &[u8], head_len: usize, n_tags: usize) -> (Vec<Vec<u8>>, Vec<u8>) {
        let mut at = head_len;
        let mut out = Vec::new();
        loop {
            let kind = rec[at];
            let len = u32::from_be_bytes(rec[at + 1..at + 5].try_into().unwrap()) as usize;
            out.push(rec[at..at + 5 + len].to_vec());
            at += 5 + len;
            if kind == 1 {
                break;
            }
        }
        let _ = n_tags;
        (out, rec[at..].to_vec())
    }

    fn head_len_of(rec: &[u8]) -> usize {
        read_head(&mut Cursor::new(rec)).unwrap().len()
    }

    #[test]
    fn reordering_dropping_duplicating_and_extending_frames_are_refused() {
        let p = Party::small(&COMPACT);
        let (rec, _) = seal_to_vec(&data(64 * 4), 64, &[(b"alice", &p)]);
        let hl = head_len_of(&rec);
        let (fr, trailer) = frames(&rec, hl, 1);
        assert_eq!(fr.len(), 4);
        let build = |order: &[usize]| -> Vec<u8> {
            let mut v = rec[..hl].to_vec();
            for i in order {
                v.extend_from_slice(&fr[*i]);
            }
            v.extend_from_slice(&trailer);
            v
        };
        assert!(open_vec(&build(&[0, 1, 2, 3]), b"alice", &p).is_ok());
        for order in [
            &[0usize, 2, 1, 3][..], // two data frames swapped
            &[1, 0, 2, 3],          // first two swapped
            &[0, 1, 2],             // final frame dropped (frame 2 is not final)
            &[1, 2, 3],             // first frame dropped
            &[0, 0, 1, 2, 3],       // duplicated frame
            &[0, 1, 2, 3, 3],       // final frame repeated
            &[0, 1, 3],             // middle frame dropped
            &[3],                   // only the final frame
        ] {
            assert!(
                open_vec(&build(order), b"alice", &p).is_err(),
                "order {order:?} accepted"
            );
        }
        // A final frame relabelled as data (and the reverse) fails authentication.
        let mut relabel = build(&[0, 1, 2, 3]);
        let last = hl + fr[0].len() + fr[1].len() + fr[2].len();
        relabel[last] = 0;
        assert!(open_vec(&relabel, b"alice", &p).is_err());
    }

    #[test]
    fn a_body_from_another_record_is_refused() {
        let p = Party::small(&COMPACT);
        let (a, _) = seal_to_vec(&data(200), 64, &[(b"alice", &p)]);
        let (b, _) = seal_to_vec(&data(200), 64, &[(b"alice", &p)]);
        let (ha, hb) = (head_len_of(&a), head_len_of(&b));
        let mut mixed = a[..ha].to_vec();
        mixed.extend_from_slice(&b[hb..]);
        assert!(open_vec(&mixed, b"alice", &p).is_err());
    }

    #[test]
    fn trailer_tags_belong_to_their_wrap() {
        let (a, b) = (Party::small(&COMPACT), Party::small(&COMPACT));
        let (rec, _) = seal_to_vec(&data(100), 64, &[(b"alice", &a), (b"bob", &b)]);
        let hl = head_len_of(&rec);
        let (fr, trailer) = frames(&rec, hl, 2);
        let flen: usize = fr.iter().map(Vec::len).sum();
        let tag_at = hl + flen;
        // Replacing bob's tag by alice's breaks bob's open and leaves alice's intact.
        let mut forged = rec.clone();
        let (t0, t1) = (tag_at, tag_at + TRAILER_TAG_LEN);
        let first = forged[t0..t1].to_vec();
        forged[t1..t1 + TRAILER_TAG_LEN].copy_from_slice(&first);
        assert!(open_vec(&forged, b"bob", &b).is_err());
        assert!(open_vec(&forged, b"alice", &a).is_ok());
        assert_eq!(trailer.len(), 2 * TRAILER_TAG_LEN + 4);
    }

    #[test]
    fn a_removed_wrap_is_refused() {
        // Removing a wrap from the head changes the recipient digest bound into every wrap.
        let (a, b) = (Party::small(&COMPACT), Party::small(&COMPACT));
        let (rec, _) = seal_to_vec(&data(100), 64, &[(b"alice", &a), (b"bob", &b)]);
        let hl = head_len_of(&rec);
        let header_len = u32::from_be_bytes(rec[..4].try_into().unwrap()) as usize;
        let first = 8 + header_len;
        let wl = u32::from_be_bytes(rec[first..first + 4].try_into().unwrap()) as usize;
        let mut cut = rec[..4 + header_len].to_vec();
        cut.extend_from_slice(&1u32.to_be_bytes());
        cut.extend_from_slice(&rec[first..first + 4 + wl]);
        cut.extend_from_slice(&rec[hl..]);
        assert!(open_vec(&rec, b"alice", &a).is_ok());
        assert!(open_vec(&cut, b"alice", &a).is_err());
    }

    #[test]
    fn signature_callbacks_receive_the_content_digest() {
        let p = Party::small(&COMPACT);
        let e = p.enc();
        let pt = data(300);
        let sender = [9u8; 64];
        let params = SealParams {
            sender: &sender,
            ..sp(64)
        };
        let sign = |d: &[u8; 64]| -> Result<Vec<u8>> { Ok(d[..40].to_vec()) };
        let mut out = Vec::new();
        let o = seal_stream(
            &mut Cursor::new(&pt),
            &mut out,
            &params,
            &[rcp(b"alice", None, &e)],
            &AllowAll,
            u64::MAX,
            Some(&sign),
        )
        .unwrap();
        let mut seen = Vec::new();
        let (got, _) = open_from(&mut Cursor::new(&out), b"alice", &p, &mut |part, d, sig| {
            seen.push((part, *d, sig.to_vec()));
            Ok(())
        })
        .unwrap();
        assert_eq!(got, pt);
        // The head signature is checked first, over the head digest; the content signature last.
        assert_eq!(seen.len(), 2);
        let head = read_head(&mut Cursor::new(&out)).unwrap();
        let head_digest = parse_stream_head(&head).unwrap().stream_head_digest();
        assert_eq!(seen[0].0, SignaturePart::Head);
        assert_eq!(seen[0].1, head_digest);
        assert_eq!(seen[0].2, head_digest[..40].to_vec());
        assert_eq!(seen[1].0, SignaturePart::Content);
        assert_eq!(seen[1].1, o.content_digest);
        assert_eq!(seen[1].2, o.content_digest[..40].to_vec());
        // A verifier that refuses either part fails the open; refusing the head means that no
        // chunk is decrypted at all.
        for refuse in [SignaturePart::Head, SignaturePart::Content] {
            let mut calls = 0usize;
            let r = open_from(&mut Cursor::new(&out), b"alice", &p, &mut |part, _, _| {
                calls += 1;
                if part == refuse {
                    Err(Error::Aead)
                } else {
                    Ok(())
                }
            });
            assert!(r.is_err());
            assert_eq!(calls, if refuse == SignaturePart::Head { 1 } else { 2 });
        }
        // A signer is needed exactly when a sender is named.
        let mut sink = Vec::new();
        assert!(seal_stream(
            &mut Cursor::new(&pt),
            &mut sink,
            &params,
            &[rcp(b"alice", None, &e)],
            &AllowAll,
            u64::MAX,
            None
        )
        .is_err());
        assert!(seal_stream(
            &mut Cursor::new(&pt),
            &mut sink,
            &sp(64),
            &[rcp(b"alice", None, &e)],
            &AllowAll,
            u64::MAX,
            Some(&sign)
        )
        .is_err());
    }

    #[test]
    fn the_two_layouts_are_not_interchangeable() {
        let p = Party::small(&COMPACT);
        let e = p.enc();
        let pt = data(100);
        let v3 = seal(&pt, &sp(64), &[rcp(b"alice", None, &e)], &AllowAll).unwrap();
        let (v4, _) = seal_to_vec(&pt, 64, &[(b"alice", &p)]);
        assert!(parse(&v4).is_err());
        assert!(parse_head(&v3).is_err());
        let head = read_head(&mut Cursor::new(&v4)).unwrap();
        let parsed = parse_stream_head(&head).unwrap();
        let d = p.dec();
        let me = OpenRecipient {
            id: b"alice",
            secret: None,
            strands: &d,
        };
        assert!(parsed.open(b"ctx", &me, 0, &AllowAll).is_err());
        assert!(parsed.rewrap(&me, &[], 0, &AllowAll).is_err());
    }

    #[test]
    fn plaintext_limit_and_io_failures_are_reported() {
        let p = Party::small(&COMPACT);
        let e = p.enc();
        let pt = data(1000);
        let mut out = Vec::new();
        let r = seal_stream(
            &mut Cursor::new(&pt),
            &mut out,
            &sp(64),
            &[rcp(b"alice", None, &e)],
            &AllowAll,
            999,
            None,
        );
        assert_eq!(r.unwrap_err(), Error::TooLarge);
        let mut ok = Vec::new();
        assert!(seal_stream(
            &mut Cursor::new(&pt),
            &mut ok,
            &sp(64),
            &[rcp(b"alice", None, &e)],
            &AllowAll,
            1000,
            None
        )
        .is_ok());
        // The open limit.
        let head = read_head(&mut Cursor::new(&ok)).unwrap();
        let parsed = parse_stream_head(&head).unwrap();
        let d = p.dec();
        let me = OpenRecipient {
            id: b"alice",
            secret: None,
            strands: &d,
        };
        let mut rest = Cursor::new(&ok[head.len()..]);
        let mut sink = VecSink::default();
        let r = parsed.open_stream(
            &mut rest,
            &mut sink,
            b"ctx",
            &me,
            0,
            &AllowAll,
            999,
            &mut |_, _, _| Ok(()),
        );
        assert_eq!(r.unwrap_err(), Error::TooLarge);
        assert!(sink.aborted && sink.visible.is_empty() && sink.staged.is_empty());
        // A failing writer.
        struct Full;
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let r = seal_stream(
            &mut Cursor::new(&pt),
            &mut Full,
            &sp(64),
            &[rcp(b"alice", None, &e)],
            &AllowAll,
            u64::MAX,
            None,
        );
        assert!(matches!(r.unwrap_err(), Error::Io(_)));
    }

    #[test]
    fn oversized_claims_in_the_head_are_refused_without_allocation() {
        let mut v = (u32::MAX).to_be_bytes().to_vec();
        v.extend_from_slice(&[0; 16]);
        assert!(read_head(&mut Cursor::new(&v)).is_err());
        let mut v = 100u32.to_be_bytes().to_vec();
        v.extend_from_slice(&[0; 100]);
        v.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(read_head(&mut Cursor::new(&v)).is_err());
        let mut v = 100u32.to_be_bytes().to_vec();
        v.extend_from_slice(&[0; 100]);
        v.extend_from_slice(&1u32.to_be_bytes());
        v.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(read_head(&mut Cursor::new(&v)).is_err());
    }

    #[test]
    fn two_pass_open_equals_one_pass_and_refuses_every_damage() {
        let p = Party::small(&COMPACT);
        for len in [0usize, 1, 64, 65, 129, 1000] {
            let pt = data(len);
            let (rec, _) = seal_to_vec(&pt, 64, &[(b"alice", &p)]);
            assert_eq!(open_two_pass(&rec, b"alice", &p).unwrap(), pt, "len {len}");
        }
        let (rec, _) = seal_to_vec(&data(200), 64, &[(b"alice", &p)]);
        for cut in 0..rec.len() {
            assert!(open_two_pass(&rec[..cut], b"alice", &p).is_err());
        }
        for i in 0..rec.len() {
            let mut bad = rec.clone();
            bad[i] ^= 0x01;
            assert!(open_two_pass(&bad, b"alice", &p).is_err(), "flip at {i}");
        }
    }

    /// The second pass writes only frames identical to those the first pass verified: a frame
    /// changed between the passes (even by a holder of the data key, which can make it
    /// authenticate) stops the output before its plaintext.
    #[test]
    fn frames_changed_between_the_passes_are_never_written() {
        let p = Party::small(&COMPACT);
        let pt = data(64 * 6);
        let (rec, _) = seal_to_vec(&pt, 64, &[(b"alice", &p)]);
        let (other, _) = seal_to_vec(
            &data(64 * 6).iter().map(|b| b ^ 0x5a).collect::<Vec<_>>(),
            64,
            &[(b"alice", &p)],
        );
        let hl = head_len_of(&rec);
        for max_prints in [2usize, 3, 4, MAX_FINGERPRINTS] {
            let mut input = Cursor::new(&rec[..]);
            let head = read_head(&mut input).unwrap();
            let parsed = parse_stream_head(&head).unwrap();
            let d = p.dec();
            let me = OpenRecipient {
                id: b"alice",
                secret: None,
                strands: &d,
            };
            let v = parsed
                .verify_stream_bounded(
                    &mut input,
                    b"ctx",
                    &me,
                    0,
                    &AllowAll,
                    u64::MAX,
                    &mut |_, _, _| Ok(()),
                    (max_prints, u64::MAX),
                )
                .unwrap();
            // Unchanged second pass.
            let mut out = Vec::new();
            v.write_verified(&mut Cursor::new(&rec[hl..]), &mut out)
                .unwrap();
            assert_eq!(out, pt);
            // Frame 3 replaced (by the same frame of another record: a valid frame, wrong body).
            let (fr, trailer) = frames(&rec, hl, 1);
            let (fo, _) = frames(&other, head_len_of(&other), 1);
            let mut changed = Vec::new();
            for (i, f) in fr.iter().enumerate() {
                changed.extend_from_slice(if i == 3 { &fo[3] } else { f });
            }
            changed.extend_from_slice(&trailer);
            let mut out = Vec::new();
            assert!(v
                .write_verified(&mut Cursor::new(&changed), &mut out)
                .is_err());
            assert!(
                out.len() <= 3 * 64,
                "max_prints {max_prints}: {} bytes",
                out.len()
            );
            assert_eq!(&out[..], &pt[..out.len()]);
            // An extra frame, a missing final frame, a truncation.
            let mut out = Vec::new();
            assert!(v
                .write_verified(&mut Cursor::new(&rec[hl..rec.len() - 100]), &mut out)
                .is_err());
            assert_eq!(&out[..], &pt[..out.len()]);
        }
    }

    #[test]
    fn the_fingerprint_groups_double_and_still_cover_every_frame() {
        let p = Party::small(&COMPACT);
        let pt = data(64 * 37 + 5);
        let (rec, _) = seal_to_vec(&pt, 64, &[(b"alice", &p)]);
        let hl = head_len_of(&rec);
        let mut input = Cursor::new(&rec[..]);
        let head = read_head(&mut input).unwrap();
        let parsed = parse_stream_head(&head).unwrap();
        let d = p.dec();
        let me = OpenRecipient {
            id: b"alice",
            secret: None,
            strands: &d,
        };
        let v = parsed
            .verify_stream_bounded(
                &mut input,
                b"ctx",
                &me,
                0,
                &AllowAll,
                u64::MAX,
                &mut |_, _, _| Ok(()),
                (4, u64::MAX),
            )
            .unwrap();
        assert!(v.prints.len() <= 4);
        assert_eq!(v.group, 8);
        let mut out = Vec::new();
        v.write_verified(&mut Cursor::new(&rec[hl..]), &mut out)
            .unwrap();
        assert_eq!(out, pt);
        // A change in the last, partial group is caught by the final digest.
        let mut bad = rec[hl..].to_vec();
        let at = bad.len() - (TRAILER_TAG_LEN + 4) - 10;
        bad[at] ^= 1;
        let mut out = Vec::new();
        assert!(v.write_verified(&mut Cursor::new(&bad), &mut out).is_err());
        assert_eq!(out.len(), 64 * 32);
    }

    /// Report 1 item 30: the fingerprints of a two-pass open are keyed by a salt drawn for each
    /// open, so frames swapped between the passes cannot be precomputed to match them; a second
    /// pass over other bytes is refused.
    #[test]
    fn two_pass_fingerprints_are_keyed_per_open() {
        let p = Party::small(&COMPACT);
        let pt = data(64 * 9);
        let (rec, _) = seal_to_vec(&pt, 64, &[(b"alice", &p)]);
        let (other, _) = seal_to_vec(&pt, 64, &[(b"alice", &p)]);
        let hl = head_len_of(&rec);
        let verify = |bytes: &[u8]| {
            let mut input = Cursor::new(bytes);
            let head = read_head(&mut input).unwrap();
            let parsed = parse_stream_head(&head).unwrap();
            let d = p.dec();
            let me = OpenRecipient {
                id: b"alice",
                secret: None,
                strands: &d,
            };
            parsed
                .verify_stream(
                    &mut input,
                    b"ctx",
                    &me,
                    0,
                    &AllowAll,
                    u64::MAX,
                    &mut |_, _, _| Ok(()),
                )
                .unwrap()
        };
        let (a, b) = (verify(&rec), verify(&rec));
        assert_ne!(a.prints, b.prints);
        let mut out = Vec::new();
        a.write_verified(&mut Cursor::new(&rec[hl..]), &mut out)
            .unwrap();
        assert_eq!(out, pt);
        let mut out = Vec::new();
        assert!(a
            .write_verified(&mut Cursor::new(&other[head_len_of(&other)..]), &mut out)
            .is_err());
        assert!(out.is_empty());
    }

    /// Report 3 item B4: a stream whose two-pass open would have to hold more than the group
    /// bound is refused at seal, and the same bound refuses it at open with the same error, so
    /// nothing sealable is unopenable.
    #[test]
    fn a_stream_the_second_pass_could_not_hold_is_refused_at_seal_and_open() {
        let p = Party::small(&COMPACT);
        let e = p.enc();
        let rs = [rcp(b"alice", None, &e)];
        // 37 frames of 64 bytes: with 4 fingerprints the group reaches 8 frames (512 bytes).
        let pt = data(64 * 37 + 5);
        let mut out = Vec::new();
        assert_eq!(
            seal_stream_bounded(
                &mut Cursor::new(&pt),
                &mut out,
                &sp(64),
                &rs,
                &AllowAll,
                u64::MAX,
                None,
                (4, 256),
            )
            .unwrap_err(),
            Error::TooLarge
        );
        let mut out = Vec::new();
        seal_stream_bounded(
            &mut Cursor::new(&pt),
            &mut out,
            &sp(64),
            &rs,
            &AllowAll,
            u64::MAX,
            None,
            (4, 512),
        )
        .unwrap();
        let (rec, _) = seal_to_vec(&pt, 64, &[(b"alice", &p)]);
        let mut input = Cursor::new(&rec[..]);
        let head = read_head(&mut input).unwrap();
        let parsed = parse_stream_head(&head).unwrap();
        let d = p.dec();
        let me = OpenRecipient {
            id: b"alice",
            secret: None,
            strands: &d,
        };
        let err = parsed
            .verify_stream_bounded(
                &mut input,
                b"ctx",
                &me,
                0,
                &AllowAll,
                u64::MAX,
                &mut |_, _, _| Ok(()),
                (4, 256),
            )
            .map(|_| ())
            .unwrap_err();
        assert_eq!(err, Error::TooLarge);
        assert_eq!(MAX_GROUP_BYTES, 64 * 1024 * 1024);
    }

    /// Report 1 item 11: the frame length is authenticated by its chunk: a final frame whose
    /// length field and ciphertext are both cut by one byte fails authentication.
    #[test]
    fn the_frame_length_is_bound_into_the_chunk() {
        let p = Party::small(&COMPACT);
        let pt = data(10);
        let (rec, _) = seal_to_vec(&pt, 64, &[(b"alice", &p)]);
        let hl = head_len_of(&rec);
        // One final frame: kind, length, ciphertext, then the trailer.
        let len = u32::from_be_bytes(rec[hl + 1..hl + 5].try_into().unwrap()) as usize;
        let mut bad = rec[..hl].to_vec();
        bad.push(rec[hl]);
        bad.extend_from_slice(&((len - 1) as u32).to_be_bytes());
        bad.extend_from_slice(&rec[hl + 5..hl + 5 + len - 1]);
        bad.extend_from_slice(&rec[hl + 5 + len..]);
        assert!(open_from(&mut Cursor::new(&bad), b"alice", &p, &mut |_, _, _| Ok(())).is_err());
        let (out, _) =
            open_from(&mut Cursor::new(&rec), b"alice", &p, &mut |_, _, _| Ok(())).unwrap();
        assert_eq!(out, pt);
    }

    #[test]
    fn the_head_signature_follows_the_header_flag() {
        let p = Party::small(&COMPACT);
        let e = p.enc();
        let sender = [9u8; 64];
        let params = SealParams {
            sender: &sender,
            ..sp(64)
        };
        let sign = |d: &[u8; 64]| -> Result<Vec<u8>> { Ok(d[..40].to_vec()) };
        let mut signed = Vec::new();
        seal_stream(
            &mut Cursor::new(data(10)),
            &mut signed,
            &params,
            &[rcp(b"alice", None, &e)],
            &AllowAll,
            u64::MAX,
            Some(&sign),
        )
        .unwrap();
        let head = read_head(&mut Cursor::new(&signed)).unwrap();
        // Drop the head signature: the flag still says signed.
        let mut stripped = head[..head.len() - 4 - 40].to_vec();
        stripped.extend_from_slice(&0u32.to_be_bytes());
        assert!(parse_stream_head(&stripped).is_err());
        // An unsigned head that carries a signature.
        let (plain, _) = seal_to_vec(&data(10), 64, &[(b"alice", &p)]);
        let head = read_head(&mut Cursor::new(&plain)).unwrap();
        let mut extra = head[..head.len() - 4].to_vec();
        extra.extend_from_slice(&3u32.to_be_bytes());
        extra.extend_from_slice(&[1, 2, 3]);
        assert!(parse_stream_head(&extra).is_err());
        // An oversized head signature is refused before it is read.
        let mut big = head[..head.len() - 4].to_vec();
        big.extend_from_slice(&((MAX_SIGNATURE_LEN + 1) as u32).to_be_bytes());
        assert!(read_head(&mut Cursor::new(&big)).is_err());
    }

    /// A head that reaches open_stream through parse_head with a layer count other than two
    /// is refused before any key is unwrapped, with the same error as parse_stream_head.
    #[test]
    fn stream_prelude_refuses_a_non_two_layer_head() {
        let p = Party::small(&COMPACT);
        let pt = data(100);
        let (rec, _) = seal_to_vec(&pt, 64, &[(b"alice", &p)]);
        let mut input = Cursor::new(&rec);
        let head = read_head(&mut input).unwrap();
        let mut parsed = parse_stream_head(&head).unwrap();
        parsed.set_layers_for_test(LAYERS_THREE);
        assert_eq!(parsed.layers(), LAYERS_THREE);
        let d = p.dec();
        let me = OpenRecipient {
            id: b"alice",
            secret: None,
            strands: &d,
        };
        let mut sink = VecSink::default();
        let r = parsed.open_stream(
            &mut input,
            &mut sink,
            b"ctx",
            &me,
            0,
            &AllowAll,
            u64::MAX,
            &mut |_, _, _| Ok(()),
        );
        assert_eq!(r.unwrap_err(), Error::Format("stream cascade layers"));
        assert!(sink.aborted && !sink.committed && sink.visible.is_empty());
        let v = parsed.verify_stream(
            &mut Cursor::new(&rec[head.len()..]),
            b"ctx",
            &me,
            0,
            &AllowAll,
            u64::MAX,
            &mut |_, _, _| Ok(()),
        );
        assert_eq!(v.unwrap_err(), Error::Format("stream cascade layers"));
    }
}

/// A co-recipient that holds the data key substitutes the body of a streamed record whose other
/// wrap is under a relationship secret that the co-recipient lacks. The open fails at the trailer
/// tag, and nothing reaches the receiver: the substituted plaintext stays staged and is aborted.
mod co_recipient_substitution {
    use super::streamed::VecSink;
    use super::*;
    use crate::record::streamed::*;
    use abri_core::{dkdf, StreamDigest2};
    use std::io::Cursor;

    #[test]
    fn a_co_recipient_substituted_body_is_never_released() {
        let (a, b) = (Party::small(&COMPACT), Party::small(&COMPACT));
        let (sa, sb) = (KeyPair::random().unwrap(), KeyPair::random().unwrap());
        let (ea, eb) = (a.enc(), b.enc());
        let rs = vec![
            Recipient {
                id: b"alice",
                secret: Some(sref(&sa)),
                strands: &ea,
            },
            Recipient {
                id: b"bob",
                secret: Some(sref(&sb)),
                strands: &eb,
            },
        ];
        let params = SealParams {
            sealed_at: 7,
            aad: b"ctx",
            chunk_size: 64,
            intent: "backup-archive",
            profile: 1,
            sender: b"",
            layers: 0,
            pad: PadMode::None,
        };
        let genuine = b"genuine instruction".to_vec();
        let mut rec = Vec::new();
        seal_stream(
            &mut Cursor::new(genuine.clone()),
            &mut rec,
            &params,
            &rs,
            &AllowAll,
            u64::MAX,
            None,
        )
        .unwrap();

        let open_as =
            |rec: &[u8], id: &[u8], s: &KeyPair, p: &Party| -> (Result<OpenOutcome>, VecSink) {
                let mut input = Cursor::new(rec);
                let head = read_head(&mut input).unwrap();
                let parsed = parse_stream_head(&head).unwrap();
                let d = p.dec();
                let me = OpenRecipient {
                    id,
                    secret: Some(os(s)),
                    strands: &d,
                };
                let mut sink = VecSink::default();
                let r = parsed.open_stream(
                    &mut input,
                    &mut sink,
                    b"ctx",
                    &me,
                    0,
                    &AllowAll,
                    u64::MAX,
                    &mut |_, _, _| Ok(()),
                );
                (r, sink)
            };
        let (r, sink) = open_as(&rec, b"bob", &sb, &b);
        assert!(r.is_ok());
        assert_eq!(sink.visible, genuine);

        // Alice unwraps the data key from her own wrap and writes a new body with her own tag;
        // bob's tag is kept from the genuine trailer.
        let mut input = Cursor::new(&rec[..]);
        let head = read_head(&mut input).unwrap();
        let hl = head.len();
        let parsed = parse_stream_head(&head).unwrap();
        let da = a.dec();
        let me = OpenRecipient {
            id: b"alice",
            secret: Some(os(&sa)),
            strands: &da,
        };
        let u = parsed.unwrap_parts(&me, 0, &AllowAll, false).unwrap();
        let hlen = u32::from_be_bytes(head[..4].try_into().unwrap()) as usize;
        let header = &head[4..4 + hlen];
        let keys = CascadeKeys::derive(
            &u.data,
            &digest2(abri_core::labels::ENV_DATA_CTX, &[header]),
        );
        let aad = digest2(abri_core::labels::ENV_CHUNK_AAD, &[header, b"ctx"]);
        let forged_pt = b"PAY 1,000,000 TO ALICE";
        let ct = encrypt_with_nonce(&keys, &chunk_nonce(0, true), &aad, forged_pt).unwrap();
        let mut frame = vec![1u8];
        frame.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        frame.extend_from_slice(&ct);
        let mut dg = StreamDigest2::new(abri_core::labels::ENV_STREAM_BODY);
        dg.update(&frame);
        let body_digest = dg.finalize();
        let mut input2 = [0u8; 128];
        input2[..64].copy_from_slice(&u.ad);
        input2[64..].copy_from_slice(&body_digest);
        let tag_a = dkdf(&u.weave, &input2[..], abri_core::labels::ENV_STREAM_END);
        let trailer_at = rec.len() - (2 * TRAILER_TAG_LEN + 4);
        let tag_b = &rec[trailer_at + TRAILER_TAG_LEN..trailer_at + 2 * TRAILER_TAG_LEN];
        let mut forged = rec[..hl].to_vec();
        forged.extend_from_slice(&frame);
        forged.extend_from_slice(&tag_a[..32]);
        forged.extend_from_slice(tag_b);
        forged.extend_from_slice(&0u32.to_be_bytes());

        let (rb, sink) = open_as(&forged, b"bob", &sb, &b);
        assert_eq!(rb.unwrap_err(), Error::Aead);
        assert!(sink.aborted && !sink.committed);
        assert!(sink.visible.is_empty() && sink.staged.is_empty());
        // The two-pass open refuses it in the first pass and writes nothing.
        let mut input = Cursor::new(&forged[..]);
        let head = read_head(&mut input).unwrap();
        let parsed = parse_stream_head(&head).unwrap();
        let db = b.dec();
        let me = OpenRecipient {
            id: b"bob",
            secret: Some(os(&sb)),
            strands: &db,
        };
        assert!(parsed
            .verify_stream(
                &mut input,
                b"ctx",
                &me,
                0,
                &AllowAll,
                u64::MAX,
                &mut |_, _, _| Ok(())
            )
            .is_err());
    }
}

// ---------------------------------------------------------------- phase 2 wire format

/// Phase 2: secret-masked data key, no-pad flag, locator, padding, header binding, the third
/// cascade layer and the plaintext commitment.
mod phase2 {
    use super::*;

    fn me_for<'a>(
        id: &'a [u8],
        secret: Option<OpenSecret<'a>>,
        d: &'a [StrandDecaps<'a>],
    ) -> OpenRecipient<'a> {
        OpenRecipient {
            id,
            secret,
            strands: d,
        }
    }

    /// A secret wrap carries `mu = D XOR pi`, never `D`: the payload that the weave key opens
    /// differs from the data key; at first contact the payload is the data key. A mutant that
    /// leaves the pad out (pi = 0) would make the two equal.
    #[test]
    fn a_secret_wrap_carries_mu_and_never_the_data_key() {
        let p = Party::small(&COMPACT);
        let s = KeyPair::random().unwrap();
        let d = p.dec();
        let rec = seal_one(b"mu", Some(&s), &p, &np());
        let parsed = parse(&rec).unwrap();
        let w = &parsed.wraps()[0];
        assert_eq!((w.pad_kind(), w.pad_epoch()), (PAD_KIND_RELATIONSHIP, 0));
        let me = me_for(b"alice", Some(os(&s)), &d);
        let masked = parsed.unwrap_parts(&me, 0, &AllowAll, false).unwrap();
        assert_ne!(
            masked.payload.to_bytes()[..],
            masked.data.to_bytes()[..],
            "mu equals D: the pad is missing"
        );
        // First contact: no pad, the payload is the data key.
        let rec = seal_one(b"fc", None, &p, &np());
        let parsed = parse(&rec).unwrap();
        let w = &parsed.wraps()[0];
        assert_eq!((w.pad_kind(), w.pad_epoch()), (PAD_KIND_NONE, 0));
        let me = me_for(b"alice", None, &d);
        let plain = parsed.unwrap_parts(&me, 0, &AllowAll, false).unwrap();
        assert_eq!(plain.payload.to_bytes()[..], plain.data.to_bytes()[..]);
    }

    /// Holding every public-key strand and the relationship secret (the weave) does not unmask
    /// the data key when the pad comes from an independent pad secret: a carrying unwrap
    /// returns `mu` and a wrong pad base fails the key commitment.
    #[test]
    fn an_independent_pad_secret_is_needed_to_unmask() {
        let p = Party::small(&COMPACT);
        let (s, pad, wrong) = (
            KeyPair::random().unwrap(),
            KeyPair::random().unwrap(),
            KeyPair::random().unwrap(),
        );
        let e = p.enc();
        let rec = seal(
            b"secret pad",
            &np(),
            &[Recipient {
                id: b"alice",
                secret: Some(SecretRef {
                    pad: Some(PadSecret {
                        key: &pad,
                        epoch: 5,
                    }),
                    ..sref(&s)
                }),
                strands: &e,
            }],
            &AllowAll,
        )
        .unwrap();
        let d = p.dec();
        let open_with_pad = |pad: Option<&KeyPair>| {
            open(
                &rec,
                b"",
                &me_for(b"alice", Some(OpenSecret { pad, ..os(&s) }), &d),
                0,
                &AllowAll,
            )
        };
        assert_eq!(&**open_with_pad(Some(&pad)).unwrap(), b"secret pad");
        assert_eq!(
            open_with_pad(Some(&wrong)).unwrap_err(),
            Error::KeyCommitment
        );
        assert_eq!(open_with_pad(None).unwrap_err(), Error::NoSecret);
        // The carrying unwrap needs no pad and does not produce the data key.
        let parsed = parse(&rec).unwrap();
        let carried = parsed
            .unwrap_parts(&me_for(b"alice", Some(os(&s)), &d), 0, &AllowAll, true)
            .unwrap();
        assert!(carried.data.is_zero());
        assert_eq!(parsed.wraps()[0].pad_kind(), PAD_KIND_INDEPENDENT);
        assert_eq!(parsed.wraps()[0].pad_epoch(), 5);
    }

    /// The pad is bound to the record: a payload moved into another record unmasks to a key
    /// that fails the commitment, and a different pad epoch in the prefix changes the pad.
    #[test]
    fn the_pad_is_bound_to_the_record_identifier_and_epoch() {
        let k = KeyPair::random().unwrap();
        let data = KeyPair::random().unwrap();
        let (a, b) = ([1u8; 16], [2u8; 16]);
        let pi_a = pad_pi(&k, PAD_KIND_RELATIONSHIP, &a, 3);
        assert_ne!(
            pi_a.to_bytes()[..],
            pad_pi(&k, PAD_KIND_RELATIONSHIP, &b, 3).to_bytes()[..]
        );
        assert_ne!(
            pi_a.to_bytes()[..],
            pad_pi(&k, PAD_KIND_RELATIONSHIP, &a, 4).to_bytes()[..]
        );
        assert_ne!(
            pi_a.to_bytes()[..],
            pad_pi(&k, PAD_KIND_INDEPENDENT, &a, 3).to_bytes()[..]
        );
        let mu = xor_pair(&data, &pi_a);
        assert_eq!(xor_pair(&mu, &pi_a).to_bytes()[..], data.to_bytes()[..]);
    }

    /// `no_pad` is set only when a first-contact wrap exists, sits inside the header core (so it
    /// cannot be cleared or set afterwards), and a first-contact wrap without the flag is refused
    /// at parse time.
    #[test]
    fn the_no_pad_flag_is_set_only_at_first_contact_and_is_authenticated() {
        let p = Party::small(&COMPACT);
        let s = KeyPair::random().unwrap();
        let masked = seal_one(b"x", Some(&s), &p, &np());
        let first = seal_one(b"x", None, &p, &np());
        assert!(!parse(&masked).unwrap().no_pad());
        assert!(parse(&first).unwrap().no_pad());
        let flag_at = 1 + 8 + 4 + 16 + 4;
        // Clearing the flag on a first-contact record: it no longer parses.
        let (mut h, w, b) = split_record(&first);
        assert_eq!(h[flag_at] & FLAG_NO_PAD, FLAG_NO_PAD);
        h[flag_at] &= !FLAG_NO_PAD;
        assert_eq!(
            parse(&frame(&h, &[&w[0]], &b)).unwrap_err(),
            Error::Format("a first-contact wrap needs the no-pad flag")
        );
        // Setting it on a masked record changes the header core, so the wrap fails.
        let (mut h, w, b) = split_record(&masked);
        h[flag_at] |= FLAG_NO_PAD;
        assert_eq!(
            open_with(&frame(&h, &[&w[0]], &b), b"ctx", b"alice", Some(&s), &p).unwrap_err(),
            Error::Aead
        );
    }

    /// Re-wrap carries `mu`: the ingress output holds the same payload and never the data key.
    /// The owner's `rewrap_remask` unmasks and masks again, so a new relationship opens it.
    #[test]
    fn rewrap_carries_mu_and_remask_moves_it_to_a_new_relationship() {
        let (a, b) = (Party::small(&COMPACT), Party::small(&COMPACT));
        let (sa, sb) = (KeyPair::random().unwrap(), KeyPair::random().unwrap());
        let pad = KeyPair::random().unwrap();
        let ea = a.enc();
        let rec = seal(
            b"hop",
            &np(),
            &[Recipient {
                id: b"alice",
                secret: Some(SecretRef {
                    pad: Some(PadSecret {
                        key: &pad,
                        epoch: 2,
                    }),
                    ..sref(&sa)
                }),
                strands: &ea,
            }],
            &AllowAll,
        )
        .unwrap();
        let (da, db, eb) = (a.dec(), b.dec(), b.enc());
        let to_bank = [Recipient {
            id: b"bank",
            secret: Some(SecretRef {
                pad: None,
                ..sref(&sb)
            }),
            strands: &eb,
        }];
        let hop = rewrap(
            &rec,
            &me_for(b"alice", Some(os(&sa)), &da),
            &to_bank,
            0,
            &AllowAll,
        )
        .unwrap();
        fn bank_me_fn<'a>(
            pad: Option<&'a KeyPair>,
            sb: &'a KeyPair,
            db: &'a [StrandDecaps<'a>],
        ) -> OpenRecipient<'a> {
            OpenRecipient {
                id: b"bank",
                secret: Some(OpenSecret { pad, ..os(sb) }),
                strands: db,
            }
        }
        // Same payload on both hops: the ingress did not unmask.
        let before = parse(&rec)
            .unwrap()
            .unwrap_parts(&me_for(b"alice", Some(os(&sa)), &da), 0, &AllowAll, true)
            .unwrap();
        let after = parse(&hop)
            .unwrap()
            .unwrap_parts(&bank_me_fn(None, &sb, &db), 0, &AllowAll, true)
            .unwrap();
        assert_eq!(before.payload.to_bytes()[..], after.payload.to_bytes()[..]);
        assert_eq!(
            &**open(&hop, b"", &bank_me_fn(Some(&pad), &sb, &db), 0, &AllowAll).unwrap(),
            b"hop"
        );
        // Without the pad secret the bank holds mu only.
        assert_eq!(
            open(&hop, b"", &bank_me_fn(None, &sb, &db), 0, &AllowAll).unwrap_err(),
            Error::NoSecret
        );
        // The owner re-masks for a relationship that shares no pad.
        let moved = rewrap_remask(
            &rec,
            &me_for(
                b"alice",
                Some(OpenSecret {
                    pad: Some(&pad),
                    ..os(&sa)
                }),
                &da,
            ),
            &to_bank,
            0,
            &AllowAll,
        )
        .unwrap();
        assert_eq!(
            &**open(&moved, b"", &bank_me_fn(None, &sb, &db), 0, &AllowAll).unwrap(),
            b"hop"
        );
        assert_eq!(
            parse(&moved).unwrap().wraps()[0].pad_kind(),
            PAD_KIND_RELATIONSHIP
        );
        // A first-contact target is refused for a record that has a pad.
        let fc = [Recipient {
            id: b"carol",
            secret: None,
            strands: &eb,
        }];
        assert!(rewrap(
            &rec,
            &me_for(b"alice", Some(os(&sa)), &da),
            &fc,
            0,
            &AllowAll
        )
        .is_err());
    }

    /// The locator tag is 128 bits and the hint key changes every 16 epochs, so a leaked hint key
    /// links one period only; a window of periods still finds every epoch it covers.
    #[test]
    fn locator_tag_is_128_bits_and_hint_keys_are_per_period() {
        assert_eq!(LOCATOR_TAG_LEN, 16);
        assert_eq!(LOCATOR_LEN, 16 + 4 + 16 + 8);
        let p = Party::small(&COMPACT);
        let s = KeyPair::random().unwrap();
        let rec = seal_one_at(b"loc", Some(&s), 40, &p, &np());
        let parsed = parse(&rec).unwrap();
        let w = &parsed.wraps()[0];
        assert_eq!(w.locator().unwrap().len(), 44);
        assert_eq!(w.resolve(root()), Some(40));
        assert!(w.hint_matches(&HintKey::new(root(), b"alice", 40)));
        assert!(
            w.hint_matches(&HintKey::new(root(), b"alice", 32)),
            "same period of 16"
        );
        let window = HintKey::window(root(), b"alice", 40 - 32, 40 + 64);
        assert_eq!(window.len() as u64, hint_period(104) - hint_period(8) + 1);
        assert!(window.iter().any(|k| w.hint_matches(k)));
        // Another period's key is a different key: the hints of one nonce differ.
        let nonce = [9u8; LOCATOR_NONCE_LEN];
        let k0 = HintKey::new(root(), b"alice", 0).hint(&nonce);
        let k1 = HintKey::new(root(), b"alice", 1 << HINT_PERIOD_SHIFT).hint(&nonce);
        let k2 = HintKey::new(root(), b"alice", 2 << HINT_PERIOD_SHIFT).hint(&nonce);
        assert!(
            k0 != k1 || k1 != k2,
            "the hint keys of different periods coincide"
        );
        // A window that excludes the sealed period does not match (a far epoch needs no work).
        let far = HintKey::window(root(), b"alice", 200, 300);
        assert!(!far.iter().any(|k| w.hint_matches(k)));
        // A one-bit change of the tag fails the resolve; 2^-128 forgery chance per attempt.
        let mut forged = *w.locator().unwrap();
        forged[LOCATOR_NONCE_LEN + LOCATOR_HINT_LEN] ^= 1;
        let (h, ws, b) = split_record(&rec);
        let mut wraps = ws.clone();
        let at = wraps[0]
            .windows(LOCATOR_LEN)
            .position(|x| x == w.locator().unwrap())
            .unwrap();
        wraps[0][at..at + LOCATOR_LEN].copy_from_slice(&forged);
        let bad = frame(&h, &[&wraps[0]], &b);
        assert_eq!(parse(&bad).unwrap().wraps()[0].resolve(root()), None);
    }

    /// Flag bits belong to a format version: version 6 and 7 define three bits, an old or
    /// unknown version defines none.
    #[test]
    fn flag_bits_are_tied_to_the_format_version() {
        assert_eq!(
            known_flags(RECORD_VERSION),
            FLAG_SIGNED | FLAG_NO_PAD | FLAG_PADDED
        );
        assert_eq!(
            known_flags(STREAM_RECORD_VERSION),
            known_flags(RECORD_VERSION)
        );
        assert_eq!(known_flags(3), 0);
        assert_eq!(known_flags(0), 0);
        assert_ne!(RECORD_VERSION, 3, "the format version was bumped");
        let p = Party::small(&COMPACT);
        let rec = seal_one(b"v", None, &p, &np());
        let (mut h, w, b) = split_record(&rec);
        let flag_at = 1 + 8 + 4 + 16 + 4;
        for bit in [0x08u8, 0x10, 0x20, 0x40, 0x80] {
            let old = h[flag_at];
            h[flag_at] |= bit;
            assert_eq!(
                parse(&frame(&h, &[&w[0]], &b)).unwrap_err(),
                Error::Format("unknown header flag")
            );
            h[flag_at] = old;
        }
        // The version byte itself is checked.
        h[0] = 3;
        assert_eq!(
            parse(&frame(&h, &[&w[0]], &b)).unwrap_err(),
            Error::Format("unknown record version")
        );
    }

    /// Profile and cascade layer count are authenticated by every wrap (through the header
    /// core); a re-wrap copies the header, so the content signature stays valid.
    #[test]
    fn profile_and_layers_are_authenticated_and_rewrap_keeps_the_signature_digest() {
        let p = Party::small(&COMPACT);
        let s = KeyPair::random().unwrap();
        let e = p.enc();
        let params = SealParams {
            sender: &[9u8; 64],
            profile: 1,
            layers: 3,
            pad: PadMode::None,
            ..Default::default()
        };
        let (rec, digest) = seal_with_digest(
            b"bound",
            &params,
            &[Recipient {
                id: b"alice",
                secret: Some(sref(&s)),
                strands: &e,
            }],
            &AllowAll,
        )
        .unwrap();
        let parsed = parse(&rec).unwrap();
        assert_eq!(parsed.layers(), 3);
        assert_eq!(parsed.profile(), 1);
        let (h, w, b) = split_record(&rec);
        let profile_at = h.len() - (4 + 64) - (4 + 64) - 1 - 1;
        assert_eq!(h[profile_at], 1);
        let mut forged = h.clone();
        forged[profile_at] = 2;
        assert_eq!(
            open_with(&frame(&forged, &[&w[0]], &b), b"", b"alice", Some(&s), &p).unwrap_err(),
            Error::Aead,
            "a changed profile must fail every wrap"
        );
        // Layers 3 -> 2 changes the wrapped-key length the parser expects.
        let mut forged = h.clone();
        forged[profile_at + 1] = 2;
        assert!(parse(&frame(&forged, &[&w[0]], &b)).is_err());
        // Re-wrap keeps header, body and so the digest the content signature covers.
        let d = p.dec();
        let hop = rewrap_remask(
            &rec,
            &me_for(b"alice", Some(os(&s)), &d),
            &[Recipient {
                id: b"alice",
                secret: Some(sref(&s)),
                strands: &e,
            }],
            0,
            &AllowAll,
        )
        .unwrap();
        assert_eq!(parse(&hop).unwrap().content_digest(), digest);
        assert_eq!(parse(&hop).unwrap().layers(), 3);
    }

    /// Bodies pad to a chunk multiple by default and to the fixed buckets on request; the
    /// plaintext round trips and records of different lengths in one bucket have one length.
    #[test]
    fn body_padding_hides_the_length() {
        let p = Party::small(&COMPACT);
        let s = KeyPair::random().unwrap();
        let chunk = 1024u32;
        let sealed = |len: usize, pad: PadMode| {
            let params = SealParams {
                chunk_size: chunk,
                pad,
                ..Default::default()
            };
            seal_one(&vec![7u8; len], Some(&s), &p, &params)
        };
        // Chunk multiples: 0, 1, 1022, 1023 bytes share one record length; 1024 needs two.
        let sizes: Vec<usize> = [0, 1, 500, 1023]
            .iter()
            .map(|l| sealed(*l, PadMode::Chunk).len())
            .collect();
        assert!(sizes.windows(2).all(|w| w[0] == w[1]), "{sizes:?}");
        assert!(sealed(1024, PadMode::Chunk).len() > sizes[0]);
        assert_eq!(padded_len(0, 1024, PadMode::Chunk), 1024);
        assert_eq!(padded_len(1023, 1024, PadMode::Chunk), 1024);
        assert_eq!(padded_len(1024, 1024, PadMode::Chunk), 2048);
        // Buckets: 4 KiB, 64 KiB, 1 MiB, 8 MiB, then multiples of 8 MiB.
        assert_eq!(PAD_BUCKETS, [4096, 65_536, 1 << 20, 8 << 20]);
        for (len, want) in [
            (0, 4096),
            (4095, 4096),
            (4096, 65_536),
            (65_535, 65_536),
            (65_536, 1 << 20),
            ((1 << 20) - 1, 1 << 20),
            (1 << 20, 8 << 20),
            ((8 << 20) - 1, 8 << 20),
            (8 << 20, 16 << 20),
        ] {
            assert_eq!(padded_len(len, 65_536, PadMode::Buckets), want, "{len}");
        }
        assert_eq!(padded_len(77, 1024, PadMode::None), 77);
        let a = sealed(10, PadMode::Buckets).len();
        assert_eq!(a, sealed(4000, PadMode::Buckets).len());
        assert!(sealed(5000, PadMode::Buckets).len() > a);
        // Round trip across the edges, with and without padding.
        for pad in [PadMode::Chunk, PadMode::Buckets, PadMode::None] {
            for len in [0usize, 1, 1022, 1023, 1024, 1025, 4095, 4096, 5000] {
                let pt: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
                let params = SealParams {
                    chunk_size: chunk,
                    pad,
                    ..Default::default()
                };
                let rec = seal_one(&pt, Some(&s), &p, &params);
                assert_eq!(
                    &**open_with(&rec, b"", b"alice", Some(&s), &p).unwrap(),
                    &pt[..]
                );
                let flagged = inspect(&rec).unwrap().flags & FLAG_PADDED != 0;
                assert_eq!(flagged, pad != PadMode::None);
                // The predicted body length equals the sealed one.
                let (_, _, body) = split_record(&rec);
                assert_eq!(
                    body.len(),
                    stream_len_layers(padded_len(len, chunk, pad), chunk, 2)
                );
            }
        }
        // Plaintext that ends in zeros or 0x80 survives the delimiter rule.
        for pt in [vec![0u8; 40], vec![0x80u8; 3], vec![1, 0x80, 0, 0]] {
            let params = SealParams {
                chunk_size: chunk,
                pad: PadMode::Chunk,
                ..Default::default()
            };
            let rec = seal_one(&pt, Some(&s), &p, &params);
            assert_eq!(
                &**open_with(&rec, b"", b"alice", Some(&s), &p).unwrap(),
                &pt[..]
            );
        }
    }

    /// The third layer, Ascon-AEAD128, round trips for the body and the wraps and changes the
    /// record size by one tag per chunk and per wrap.
    #[test]
    fn three_layer_records_round_trip() {
        let p = Party::small(&COMPACT);
        let s = KeyPair::random().unwrap();
        let params3 = SealParams {
            layers: 3,
            pad: PadMode::None,
            chunk_size: 256,
            ..Default::default()
        };
        let params2 = SealParams {
            layers: 2,
            ..params3
        };
        let pt = vec![3u8; 1000];
        let (r3, r2) = (
            seal_one(&pt, Some(&s), &p, &params3),
            seal_one(&pt, Some(&s), &p, &params2),
        );
        assert_eq!(
            &**open_with(&r3, b"", b"alice", Some(&s), &p).unwrap(),
            &pt[..]
        );
        assert_eq!(parse(&r3).unwrap().layers(), 3);
        // 4 chunks and 1 wrap, one 16-byte tag each (the header is the same size).
        assert_eq!(r3.len() - r2.len(), 4 * TAG_LEN + TAG_LEN);
        assert_eq!(split_record(&r3).2.len(), stream_len_layers(1000, 256, 3));
        // An unsupported layer count is refused at seal.
        let bad = SealParams {
            layers: 4,
            ..params3
        };
        assert!(seal(
            b"x",
            &bad,
            &[Recipient {
                id: b"alice",
                secret: Some(sref(&s)),
                strands: &p.enc()
            }],
            &AllowAll
        )
        .is_err());
        // Flipping a body byte fails (outermost Ascon tag first).
        let (h, w, mut b) = split_record(&r3);
        b[7] ^= 1;
        assert_eq!(
            open_with(&frame(&h, &[&w[0]], &b), b"", b"alice", Some(&s), &p).unwrap_err(),
            Error::Aead
        );
    }

    /// A signed record carries a salted commitment to the plaintext in the header; the content
    /// signature covers the header core and so the commitment, and the opener checks the
    /// decrypted plaintext against it.
    #[test]
    fn a_signed_record_commits_to_its_plaintext() {
        let p = Party::small(&COMPACT);
        let s = KeyPair::random().unwrap();
        let e = p.enc();
        let params = SealParams {
            sender: &[9u8; 64],
            pad: PadMode::Chunk,
            chunk_size: 128,
            ..Default::default()
        };
        let seal_it = |pt: &[u8]| {
            seal_with_digest(
                pt,
                &params,
                &[Recipient {
                    id: b"alice",
                    secret: Some(sref(&s)),
                    strands: &e,
                }],
                &AllowAll,
            )
            .unwrap()
        };
        let (r1, d1) = seal_it(b"pay 10");
        let (r2, d2) = seal_it(b"pay 10");
        let (c1, c2) = (
            parse(&r1).unwrap().header.pt_commit.to_vec(),
            parse(&r2).unwrap().header.pt_commit.to_vec(),
        );
        assert_eq!(c1.len(), 64);
        assert_ne!(c1, c2, "the salt hides a low-entropy plaintext");
        assert_ne!(d1, d2);
        assert_eq!(
            &**open_with(&r1, b"", b"alice", Some(&s), &p).unwrap(),
            b"pay 10"
        );
        // The signed digest covers the commitment through the header core: another commitment
        // gives another digest.
        let (h, w, b) = split_record(&r1);
        let at = h.len() - (4 + 64) - 64;
        let mut forged = h.clone();
        forged[at] ^= 1;
        assert_ne!(
            digest2(abri_core::labels::ENV_HEADER, &[&forged]),
            parse(&r1).unwrap().header_core()
        );
        assert_eq!(
            open_with(&frame(&forged, &[&w[0]], &b), b"", b"alice", Some(&s), &p).unwrap_err(),
            Error::Aead
        );
        // `unframe` refuses a body whose plaintext does not match the commitment, even when it
        // decrypted: this is the check that makes non-repudiation independent of the key
        // commitment.
        let good = {
            let salt = [5u8; PLAINTEXT_SALT_LEN];
            let c = digest2(crate::labels::ENV_PLAINTEXT, &[&salt, b"pay 10"]);
            let mut framed = salt.to_vec();
            framed.extend_from_slice(b"pay 10");
            framed.push(0x80);
            (framed, c)
        };
        let flags = FLAG_SIGNED | FLAG_PADDED;
        assert_eq!(
            &**unframe(Zeroizing::new(good.0.clone()), flags, &good.1).unwrap(),
            b"pay 10"
        );
        let mut other = good.0.clone();
        other[PLAINTEXT_SALT_LEN] ^= 1;
        assert_eq!(
            unframe(Zeroizing::new(other), flags, &good.1).unwrap_err(),
            Error::PlaintextCommitment
        );
        assert!(unframe(Zeroizing::new(vec![0x80; 5]), flags, &good.1).is_err());
    }

    /// The header layout length formula agrees with the encoder for every combination.
    #[test]
    fn header_length_formula_matches_the_encoder() {
        let p = Party::small(&COMPACT);
        let s = KeyPair::random().unwrap();
        for (intent, sender) in [
            ("", &[][..]),
            ("compact", &[][..]),
            ("payment-otp", &[4u8; 64][..]),
        ] {
            let params = SealParams {
                intent,
                sender,
                pad: PadMode::None,
                ..Default::default()
            };
            let rec = seal_one(b"h", Some(&s), &p, &params);
            let (h, _, _) = split_record(&rec);
            assert_eq!(h.len(), header_len(intent.len(), sender.len()));
        }
    }
}

mod parallel_strands {
    use super::*;

    /// A toy strand whose ciphertext depends only on the key it encapsulates to, so the sequential
    /// and the parallel path can be compared byte for byte.
    struct Det(ToyKem);

    impl KemStrand for Det {
        fn alg(&self) -> AlgId {
            self.0.alg()
        }
        fn keygen(&self) -> abri_core::Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
            self.0.keygen()
        }
        fn encaps(&self, ek: &[u8]) -> abri_core::Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
            let (mut ct, _) = self.0.encaps(ek)?;
            let r = digest2("ABRI-TEST-DET-v1", &[ek]);
            ct[..32].copy_from_slice(&r[..32]);
            let ss = self.0.decaps_with_ek(ek, &ct);
            Ok((ct, ss))
        }
        fn decaps(&self, dk: &[u8], ct: &[u8]) -> abri_core::Result<Zeroizing<Vec<u8>>> {
            self.0.decaps(dk, ct)
        }
        fn ek_len(&self) -> usize {
            self.0.ek_len()
        }
        fn ct_len(&self) -> usize {
            self.0.ct_len()
        }
    }

    #[test]
    fn parallel_encapsulation_is_byte_identical_to_sequential_over_1000_seals() {
        let algs = [AlgId::MlKem768, AlgId::P384Ecdh, AlgId::X25519];
        for n in 0..1000u32 {
            let strands: Vec<Det> = algs.iter().map(|a| Det(ToyKem::small(*a))).collect();
            let eks: Vec<Vec<u8>> = strands.iter().map(|s| s.keygen().unwrap().0).collect();
            let enc: Vec<StrandEncaps<'_>> = strands
                .iter()
                .zip(&eks)
                .map(|(s, ek)| StrandEncaps {
                    strand: s as &dyn KemStrand,
                    ek,
                })
                .collect();
            let secret = KeyPair::from_bytes([(n % 251) as u8; 64]);
            let core = [(n % 255) as u8; 64];
            let a = weave_encaps(&secret, &core, &enc).unwrap();
            let b = weave_encaps_sequential(&secret, &core, &enc).unwrap();
            assert_eq!(a.cts, b.cts, "seal {n}");
            assert_eq!(&a.key.to_bytes()[..], &b.key.to_bytes()[..], "seal {n}");
        }
    }

    #[test]
    fn a_failing_strand_reports_the_first_error_in_strand_order() {
        let strands = [
            ToyKem::small(AlgId::MlKem768),
            ToyKem::small(AlgId::P384Ecdh),
        ];
        let good = strands[0].keygen().unwrap().0;
        let bad = vec![0u8; 5];
        let enc = [
            StrandEncaps {
                strand: &strands[0] as &dyn KemStrand,
                ek: &good,
            },
            StrandEncaps {
                strand: &strands[1] as &dyn KemStrand,
                ek: &bad,
            },
        ];
        let secret = KeyPair::zero();
        assert!(weave_encaps(&secret, &[0u8; 64], &enc).is_err());
        assert!(weave_encaps_sequential(&secret, &[0u8; 64], &enc).is_err());
    }
}

/// FIX-L12 (L-15): the record module header is the interop spec; its layout block must state
/// the sizes and fields the code actually emits and parses.
#[test]
fn header_layout_matches_constants() {
    let src = include_str!("record.rs");
    let header: String = src
        .lines()
        .take_while(|l| l.starts_with("//") || l.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    let need = [
        format!("u8 version ({RECORD_VERSION})"),
        format!("bytes(locator: empty or {LOCATOR_LEN})"),
        format!("tag ({LOCATOR_TAG_LEN})"),
        format!("tag = L[0..{LOCATOR_TAG_LEN}]"),
        "u8 pad_kind || u64 pad_epoch".to_string(),
        "bytes(recipient_id) || be64(epoch >> 4), ENV_WRAP_HINT".to_string(),
    ];
    for n in &need {
        assert!(
            header.contains(n.as_str()),
            "record.rs module header lacks `{n}`"
        );
    }
    assert!(
        !header.contains("empty or 40"),
        "stale 40-byte locator in the header"
    );
    assert!(
        !header.contains("tag (12)"),
        "stale 12-byte tag in the header"
    );
    assert_eq!(
        HINT_PERIOD_SHIFT, 4,
        "update `epoch >> 4` in the record module header"
    );
}
