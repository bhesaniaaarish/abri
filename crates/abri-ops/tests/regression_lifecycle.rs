// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Regression tests of the lifecycle: records checked against signer-asserted times, hash-tree
//! renewal on digest2, and signature malleability in chain links. Each test replays an attack
//! and checks that it fails.

use abri_ops::evidence::{ArchiveTimestamp, StampKind};
use abri_ops::{
    labels, Archiver, ErasureRecord, HashScheme, KeyRing, MigrationKind, MigrationRecord, Signer,
    VerifyKey,
};
use abri_sig::batch::TreeHash;
use abri_sig::{ComponentScheme, MlDsa, SignatureScheme};

static MLDSA: MlDsa = MlDsa::ML_DSA_65;
static MLDSA87: MlDsa = MlDsa::ML_DSA_87;

/// A forger who breaks an expired key and backdates a fresh stamp is refused, because the
/// newest stamp's key must be valid at the current time.
#[test]
fn b08_backdated_evidence_under_an_expired_key_is_refused() {
    let scheme = ComponentScheme(&MLDSA);
    let (vk_a, sk_a) = scheme.keygen().unwrap();
    let forger = Archiver::new(Signer {
        key_id: b"A",
        scheme: &scheme,
        sk: &sk_a,
    });
    let forged = forger
        .archive(HashScheme::DualV1, &[b"forged contract"], 999)
        .unwrap();
    let mut ring = KeyRing::new();
    ring.add(VerifyKey {
        key_id: b"A",
        scheme: &scheme,
        vk: &vk_a,
        valid_until: 1_000,
    })
    .unwrap();
    // Years later the verifier still keeps A for genuine renewed chains.
    let years_later = 1_000 + 5 * 31_557_600;
    assert!(forged[0]
        .verify(Some(b"forged contract"), &ring, years_later)
        .is_err());
    // While A was valid, the same evidence verified; a stamp from the future never does.
    forged[0]
        .verify(Some(b"forged contract"), &ring, 999)
        .unwrap();
    assert!(forged[0]
        .verify(Some(b"forged contract"), &ring, 998)
        .is_err());
}

/// Genuine evidence stays verifiable when it was renewed in time.
#[test]
fn b08_renewed_evidence_verifies_after_the_old_key_expired() {
    let s1 = ComponentScheme(&MLDSA);
    let s2 = ComponentScheme(&MLDSA87);
    let (vk1, sk1) = s1.keygen().unwrap();
    let (vk2, sk2) = s2.keygen().unwrap();
    let mut ring = KeyRing::new();
    ring.add(VerifyKey {
        key_id: b"old",
        scheme: &s1,
        vk: &vk1,
        valid_until: 1_000,
    })
    .unwrap();
    ring.add(VerifyKey {
        key_id: b"new",
        scheme: &s2,
        vk: &vk2,
        valid_until: 100_000,
    })
    .unwrap();
    let a1 = Archiver::new(Signer {
        key_id: b"old",
        scheme: &s1,
        sk: &sk1,
    });
    let a2 = Archiver::new(Signer {
        key_id: b"new",
        scheme: &s2,
        sk: &sk2,
    });
    let recs = a1.archive(HashScheme::DualV1, &[b"contract"], 100).unwrap();
    let renewed = a2.renew_timestamp(&recs, 990).unwrap();
    renewed[0].verify(Some(b"contract"), &ring, 50_000).unwrap();
    assert!(recs[0].verify(Some(b"contract"), &ring, 50_000).is_err());
    assert!(renewed[0]
        .verify(Some(b"contract"), &ring, 100_001)
        .is_err());
}

/// Migration and erasure records are verified at the current time, never at their own
/// signer-asserted time.
#[test]
fn b08_backdated_migration_and_erasure_records_are_refused() {
    let scheme = ComponentScheme(&MLDSA);
    let (vk, sk) = scheme.keygen().unwrap();
    let signer = Signer {
        key_id: b"A",
        scheme: &scheme,
        sk: &sk,
    };
    let mut ring = KeyRing::new();
    ring.add(VerifyKey {
        key_id: b"A",
        scheme: &scheme,
        vk: &vk,
        valid_until: 1_000,
    })
    .unwrap();
    let mut m = MigrationRecord {
        kind: MigrationKind::Reencrypt,
        old_id: [1; 16],
        new_id: [2; 16],
        old_digest: [3; 64],
        new_digest: [4; 64],
        issued_at: 999,
        reason: 0,
        key_id: b"A".to_vec(),
        signature: Vec::new(),
    };
    m.signature = scheme
        .sign(&sk, &m.body(), labels::OPS_MIGRATION.as_bytes())
        .unwrap();
    m.verify(&ring, 999).unwrap();
    assert!(
        m.verify(&ring, 5_000).is_err(),
        "backdated migration record"
    );
    assert!(m.verify(&ring, 998).is_err(), "issued in the future");
    let mut e = ErasureRecord {
        subject_id: b"cust".to_vec(),
        key_fingerprint: [5; 64],
        erased_at: 999,
        reason: 1,
        unrecoverable: vec![[6; 16]],
        still_readable: vec![],
        key_id: Vec::new(),
        signature: Vec::new(),
    };
    e.sign(&signer).unwrap();
    e.verify(&ring, 999).unwrap();
    assert!(e.verify(&ring, 5_000).is_err(), "backdated erasure record");
}

/// A hash-tree renewal moves leaves, nodes, the root statement and the chain link to the
/// 512-bit dual hash.
#[test]
fn b19_hash_tree_renewal_moves_the_whole_tree() {
    let scheme = ComponentScheme(&MLDSA);
    let (vk, sk) = scheme.keygen().unwrap();
    let mut ring = KeyRing::new();
    ring.add(VerifyKey {
        key_id: b"k",
        scheme: &scheme,
        vk: &vk,
        valid_until: u64::MAX,
    })
    .unwrap();
    let a = Archiver::new(Signer {
        key_id: b"k",
        scheme: &scheme,
        sk: &sk,
    });
    let objs: [&[u8]; 3] = [b"one", b"two", b"three"];
    let recs = a.archive(HashScheme::DualV1, &objs, 10).unwrap();
    let recs = a
        .renew_hash_tree(&recs, &objs, HashScheme::DualPrehashV2, 20)
        .unwrap();
    for (r, o) in recs.iter().zip(objs) {
        let s: &ArchiveTimestamp = &r.stamps[1];
        assert_eq!(s.kind, StampKind::HashTreeRenewal);
        assert_eq!(s.proof.proof.hash, TreeHash::Dual512);
        assert_eq!(s.root.len(), 128);
        assert!(s.proof.proof.path.iter().all(|n| n.len() == 128));
        assert_eq!(s.link_hash().len(), 128);
        assert_eq!(
            s.statement(),
            TreeHash::Dual512.root_statement(&s.root, s.proof.proof.size)
        );
        assert_eq!(r.stamps[0].link_hash().len(), 64);
        r.verify(Some(o), &ring, 30).unwrap();
        // A stamp whose tree does not follow its scheme is refused.
        let mut mixed = r.clone();
        mixed.stamps[1].scheme = HashScheme::DualV1;
        assert!(mixed.verify(Some(o), &ring, 30).is_err());
    }
    // A timestamp renewal keeps the scheme of the stamps it renews.
    let again = a.renew_timestamp(&recs, 25).unwrap();
    assert_eq!(again[0].stamps[2].scheme, HashScheme::DualPrehashV2);
    again[0].verify(Some(objs[0]), &ring, 30).unwrap();
}

/// A different valid signature over the same statement (as ECDSA malleability gives) does
/// not break the links of later stamps.
#[test]
fn b24_links_cover_the_statement_not_the_signature_bytes() {
    let s1 = ComponentScheme(&MLDSA);
    let (vk, sk) = s1.keygen().unwrap();
    let mut ring = KeyRing::new();
    ring.add(VerifyKey {
        key_id: b"k",
        scheme: &s1,
        vk: &vk,
        valid_until: u64::MAX,
    })
    .unwrap();
    let a = Archiver::new(Signer {
        key_id: b"k",
        scheme: &s1,
        sk: &sk,
    });
    let recs = a.archive(HashScheme::DualV1, &[b"data"], 10).unwrap();
    let recs = a.renew_timestamp(&recs, 20).unwrap();
    let mut r = recs[0].clone();
    let first = &r.stamps[0];
    let ctx = {
        let mut c = labels::OPS_EV_STAMP.as_bytes().to_vec();
        c.extend_from_slice(&first.issued_at.to_be_bytes());
        c
    };
    // Hedged ML-DSA signing gives a second, different, valid signature over the statement.
    let resigned = s1.sign(&sk, &first.statement(), &ctx).unwrap();
    assert_ne!(resigned, first.proof.root_signature);
    let before = first.link_hash();
    r.stamps[0].proof.root_signature = resigned;
    assert_eq!(r.stamps[0].link_hash(), before);
    r.verify(Some(b"data"), &ring, 30).unwrap();
}
