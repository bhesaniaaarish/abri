// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Integration tests for `abri-ops`. Strands are the insecure size-faithful test strands from
//! `abri-strands`; signatures are real (ML-DSA-65, ML-DSA-87, ECDSA P-384).

use abri_core::{AlgId, Decoder, KemStrand, KeyPair, SigComponent, Zeroizing};
use abri_envelope::{
    inspect, open, seal, AllowAll, OpenRecipient, OpenSecret, Recipient, SealParams, SecretRef,
    StrandDecaps, StrandEncaps,
};
use abri_ops::*;
use abri_policy::Intent;
use abri_sig::{ComponentScheme, MlDsa, MlDsaEngine, MlDsaLevel};
use abri_strands::testing::TestStrand;

/// The policy intent of the records that `params` seals (`storage-record`, not single-use).
fn storage_intent() -> Intent {
    Intent {
        name: "storage-record".to_string(),
        profile: abri_policy::Profile::Default,
        secrecy_secs: 10 * 365 * 86_400,
        strict: true,
        first_contact: false,
        signed: false,
        single_use: false,
    }
}

struct Party {
    strands: Vec<TestStrand>,
    eks: Vec<Vec<u8>>,
    dks: Vec<Zeroizing<Vec<u8>>>,
}

impl Party {
    fn new(algs: &[AlgId]) -> Self {
        let strands: Vec<TestStrand> = algs
            .iter()
            .map(|a| TestStrand::with_sizes(*a, 64, 48, 32).unwrap())
            .collect();
        let mut eks = vec![];
        let mut dks = vec![];
        for s in &strands {
            let (ek, dk) = s.keygen().unwrap();
            eks.push(ek);
            dks.push(dk);
        }
        Self { strands, eks, dks }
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
const WIDE: [AlgId; 3] = [AlgId::MlKem1024, AlgId::FrodoKem976, AlgId::P384Ecdh];

fn params(sealed_at: u64) -> SealParams<'static> {
    SealParams {
        sealed_at,
        aad: b"ctx",
        chunk_size: 64,
        intent: "storage-record",
        profile: 2,
        sender: b"",
        layers: 0,
        pad: abri_envelope::PadMode::None,
    }
}

/// The relationship root of every test relationship.
fn root() -> &'static KeyPair {
    static ROOT: std::sync::OnceLock<KeyPair> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| KeyPair::random().unwrap())
}

/// The relationship secret of a test wrap, at epoch 1.
fn sref(key: &KeyPair) -> SecretRef<'_> {
    SecretRef {
        root: root(),
        epoch: 1,
        key,
        pad: None,
    }
}

/// The receiver side of the same relationship secret, at epoch 1.
fn os(key: &KeyPair) -> OpenSecret<'_> {
    OpenSecret {
        root: root(),
        epoch: 1,
        key,
        pad: None,
    }
}

fn seal_to(pt: &[u8], id: &[u8], p: &Party, secret: Option<&KeyPair>, at: u64) -> Vec<u8> {
    let e = p.enc();
    seal(
        pt,
        &params(at),
        &[Recipient {
            id,
            secret: secret.map(sref),
            strands: &e,
        }],
        &AllowAll,
    )
    .unwrap()
}

fn open_as(
    rec: &[u8],
    aad: &[u8],
    id: &[u8],
    secret: Option<&KeyPair>,
    p: &Party,
) -> abri_envelope::Result<Zeroizing<Vec<u8>>> {
    let d = p.dec();
    open(
        rec,
        aad,
        &OpenRecipient {
            id,
            secret: secret.map(os),
            strands: &d,
        },
        0,
        &AllowAll,
    )
}

/// Splits a record into (header, wraps, body) by its documented layout.
fn parts(rec: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>, Vec<u8>) {
    let mut d = Decoder::new(rec);
    let h = d.get_bytes().unwrap().to_vec();
    let n = d.get_u32().unwrap();
    let wraps = (0..n).map(|_| d.get_bytes().unwrap().to_vec()).collect();
    let body = d.get_bytes().unwrap().to_vec();
    d.end().unwrap();
    (h, wraps, body)
}

struct Auth {
    key_id: Vec<u8>,
    vk: Vec<u8>,
    sk: Zeroizing<Vec<u8>>,
}

fn auth(id: &str, comp: &dyn SigComponent) -> Auth {
    let (vk, sk) = comp.keygen().unwrap();
    Auth {
        key_id: id.as_bytes().to_vec(),
        vk,
        sk,
    }
}

fn plaintext(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + 3) as u8).collect()
}

#[test]
fn labels_are_well_formed_and_registered() {
    for l in abri_ops::labels::ALL {
        assert!(abri_core::labels::is_well_formed(l), "{l}");
        assert!(abri_core::labels::ALL.contains(l), "{l} is not registered");
    }
}

// ---------- re-wrap ----------

#[test]
fn rewrap_keeps_plaintext_and_changes_only_wraps() {
    let alice = Party::new(&COMPACT);
    let bob = Party::new(&WIDE);
    let secret = KeyPair::random().unwrap();
    let pt = plaintext(500); // eight chunks of 64 bytes
    let old = seal_to(&pt, b"alice", &alice, Some(&secret), 100);

    let d = alice.dec();
    let me = OpenRecipient {
        id: b"alice",
        secret: Some(os(&secret)),
        strands: &d,
    };
    let e = bob.enc();
    let new_secret = KeyPair::random().unwrap();
    // The owner holds the pad of the old record, so the key moves to a new relationship.
    let r = rewrap_remask(
        &old,
        &me,
        &[Recipient {
            id: b"bob",
            secret: Some(sref(&new_secret)),
            strands: &e,
        }],
        200,
        &AllowAll,
    )
    .unwrap();

    let (h0, w0, b0) = parts(&old);
    let (h1, w1, b1) = parts(&r.record);
    assert_eq!(h0, h1, "header unchanged");
    assert_eq!(b0, b1, "data ciphertext unchanged");
    assert_ne!(w0, w1, "wraps changed");
    assert_eq!(r.old_id, r.new_id);
    assert_ne!(r.old_digest, r.new_digest);
    assert_eq!(r.new_digest, envelope_digest(&r.record));

    let info = inspect(&r.record).unwrap();
    assert_eq!(info.wraps.len(), 1);
    assert_eq!(info.wraps[0].recipient_id, b"bob");
    assert_eq!(
        info.wraps[0].algs,
        vec![
            AlgId::MlKem1024,
            AlgId::FrodoKem976,
            AlgId::P384Ecdh,
            AlgId::SecretStrand
        ]
    );

    assert_eq!(
        &*open_as(&r.record, b"ctx", b"bob", Some(&new_secret), &bob).unwrap(),
        &pt[..]
    );
    // The old recipient has no wrap in the new record, and the old record still opens for it.
    assert!(matches!(
        open_as(&r.record, b"ctx", b"alice", Some(&secret), &alice),
        Err(abri_envelope::Error::NoWrap)
    ));
    assert_eq!(
        &*open_as(&old, b"ctx", b"alice", Some(&secret), &alice).unwrap(),
        &pt[..]
    );
    // Wrong associated data still fails: the body is bound as before.
    assert!(open_as(&r.record, b"other", b"bob", Some(&new_secret), &bob).is_err());
}

#[test]
fn rewrap_to_several_recipients_and_first_contact() {
    let alice = Party::new(&COMPACT);
    let bob = Party::new(&COMPACT);
    let carol = Party::new(&WIDE);
    let secret = KeyPair::random().unwrap();
    let pt = plaintext(130);
    let old = seal_to(&pt, b"alice", &alice, Some(&secret), 5);
    let d = alice.dec();
    let me = OpenRecipient {
        id: b"alice",
        secret: Some(os(&secret)),
        strands: &d,
    };
    let (eb, ec) = (bob.enc(), carol.enc());
    let bs = KeyPair::random().unwrap();
    // A record sealed with a pad cannot gain a first-contact wrap: its header says that every
    // wrap is masked.
    assert!(rewrap_remask(
        &old,
        &me,
        &[Recipient {
            id: b"carol",
            secret: None,
            strands: &ec,
        }],
        6,
        &AllowAll,
    )
    .is_err());
    // A first-contact record (the no-pad flag is set) can be re-wrapped to a mix.
    let first = seal_to(&pt, b"alice", &alice, None, 5);
    let me_fc = OpenRecipient {
        id: b"alice",
        secret: None,
        strands: &d,
    };
    let r = rewrap(
        &first,
        &me_fc,
        &[
            Recipient {
                id: b"bob",
                secret: Some(sref(&bs)),
                strands: &eb,
            },
            Recipient {
                id: b"carol",
                secret: None,
                strands: &ec,
            },
        ],
        6,
        &AllowAll,
    )
    .unwrap();
    assert_eq!(
        &*open_as(&r.record, b"ctx", b"bob", Some(&bs), &bob).unwrap(),
        &pt[..]
    );
    assert_eq!(
        &*open_as(&r.record, b"ctx", b"carol", None, &carol).unwrap(),
        &pt[..]
    );
    assert!(inspect(&r.record).unwrap().wraps[1].first_contact);
    assert!(inspect(&r.record).unwrap().flags & abri_envelope::FLAG_NO_PAD != 0);
}

#[test]
fn rewrap_rejects_wrong_keys_and_bad_arguments() {
    let alice = Party::new(&COMPACT);
    let mallory = Party::new(&COMPACT);
    let bob = Party::new(&COMPACT);
    let secret = KeyPair::random().unwrap();
    let old = seal_to(&plaintext(40), b"alice", &alice, Some(&secret), 1);
    let eb = bob.enc();
    let next = [Recipient {
        id: b"bob",
        secret: None,
        strands: &eb,
    }];

    // Wrong strand keys.
    let dm = mallory.dec();
    let me = OpenRecipient {
        id: b"alice",
        secret: Some(os(&secret)),
        strands: &dm,
    };
    assert!(rewrap(&old, &me, &next, 2, &AllowAll).is_err());
    // Wrong relationship secret.
    let da = alice.dec();
    let other = KeyPair::random().unwrap();
    let me = OpenRecipient {
        id: b"alice",
        secret: Some(os(&other)),
        strands: &da,
    };
    assert!(rewrap(&old, &me, &next, 2, &AllowAll).is_err());
    // No wrap for this id.
    let me = OpenRecipient {
        id: b"zed",
        secret: Some(os(&secret)),
        strands: &da,
    };
    assert!(matches!(
        rewrap(&old, &me, &next, 2, &AllowAll),
        Err(Error::Envelope(abri_envelope::Error::NoWrap))
    ));
    // No new recipient, duplicate recipient, zero secret.
    let me = OpenRecipient {
        id: b"alice",
        secret: Some(os(&secret)),
        strands: &da,
    };
    assert!(rewrap(&old, &me, &[], 2, &AllowAll).is_err());
    assert!(rewrap(
        &old,
        &me,
        &[
            Recipient {
                id: b"b",
                secret: None,
                strands: &eb
            },
            Recipient {
                id: b"b",
                secret: None,
                strands: &eb
            }
        ],
        2,
        &AllowAll
    )
    .is_err());
    let zero = KeyPair::zero();
    assert!(rewrap(
        &old,
        &me,
        &[Recipient {
            id: b"b",
            secret: Some(sref(&zero)),
            strands: &eb
        }],
        2,
        &AllowAll
    )
    .is_err());
    // Truncated record.
    assert!(rewrap(&old[..old.len() - 1], &me, &next, 2, &AllowAll).is_err());
}

#[test]
fn rewrap_runs_policy_hooks() {
    struct Deny;
    impl abri_envelope::PolicyView for Deny {
        fn check_seal(
            &self,
            _: &abri_envelope::SealContext,
        ) -> std::result::Result<(), abri_envelope::Denial> {
            Err(abri_envelope::Denial::new("no new wraps"))
        }
    }
    let alice = Party::new(&COMPACT);
    let bob = Party::new(&COMPACT);
    let secret = KeyPair::random().unwrap();
    let old = seal_to(&plaintext(10), b"alice", &alice, Some(&secret), 1);
    let da = alice.dec();
    let me = OpenRecipient {
        id: b"alice",
        secret: None,
        strands: &da,
    };
    let eb = bob.enc();
    let r = rewrap(
        &old,
        &me,
        &[Recipient {
            id: b"bob",
            secret: None,
            strands: &eb,
        }],
        2,
        &Deny,
    );
    assert!(matches!(
        r,
        Err(Error::Envelope(abri_envelope::Error::Policy(_)))
    ));
}

#[test]
fn hop_by_hop_switch_pattern() {
    // Payer seals to the switch; the switch re-wraps the data key to the bank; the payload is
    // never decrypted at the switch (it only holds the wrap keys, and the body is copied).
    let payer_secret = KeyPair::random().unwrap();
    let switch = Party::new(&COMPACT);
    let bank = Party::new(&COMPACT);
    let otp = b"482913";
    // The payer and the bank share a pad secret; the switch re-wraps `mu` and never holds it.
    let pad = KeyPair::random().unwrap();
    let es = switch.enc();
    let sealed = seal(
        otp,
        &params(10),
        &[Recipient {
            id: b"switch",
            secret: Some(SecretRef {
                pad: Some(abri_envelope::PadSecret {
                    key: &pad,
                    epoch: 8,
                }),
                ..sref(&payer_secret)
            }),
            strands: &es,
        }],
        &AllowAll,
    )
    .unwrap();

    let ds = switch.dec();
    let hop = HopRewrapper::new(
        OpenRecipient {
            id: b"switch",
            secret: Some(os(&payer_secret)),
            strands: &ds,
        },
        &AllowAll,
    );
    let eb = bank.enc();
    let bank_secret = KeyPair::random().unwrap();
    let out = hop
        .forward(
            &sealed,
            &[Recipient {
                id: b"bank",
                secret: Some(sref(&bank_secret)),
                strands: &eb,
            }],
            11,
        )
        .unwrap();
    assert_eq!(parts(&sealed).2, parts(&out.record).2);
    let db0 = bank.dec();
    let open_bank = |rec: &[u8]| {
        open(
            rec,
            b"ctx",
            &OpenRecipient {
                id: b"bank",
                secret: Some(OpenSecret {
                    pad: Some(&pad),
                    ..os(&bank_secret)
                }),
                strands: &db0,
            },
            0,
            &AllowAll,
        )
    };
    assert_eq!(&**open_bank(&out.record).unwrap(), otp);
    // Without the pad secret the bank cannot unmask the key.
    assert!(open_as(&out.record, b"ctx", b"bank", Some(&bank_secret), &bank).is_err());
    // The switch cannot open its own output (no wrap addressed to it).
    assert!(open_as(&out.record, b"ctx", b"switch", Some(&payer_secret), &switch).is_err());
    // A second hop works on the output.
    let bank2 = Party::new(&COMPACT);
    let db = bank.dec();
    let hop2 = HopRewrapper::new(
        OpenRecipient {
            id: b"bank",
            secret: Some(os(&bank_secret)),
            strands: &db,
        },
        &AllowAll,
    );
    let e2 = bank2.enc();
    let bank2_secret = KeyPair::random().unwrap();
    let out2 = hop2
        .forward(
            &out.record,
            &[Recipient {
                id: b"bank2",
                secret: Some(sref(&bank2_secret)),
                strands: &e2,
            }],
            12,
        )
        .unwrap();
    let d2 = bank2.dec();
    let opened2 = open(
        &out2.record,
        b"ctx",
        &OpenRecipient {
            id: b"bank2",
            secret: Some(OpenSecret {
                pad: Some(&pad),
                ..os(&bank2_secret)
            }),
            strands: &d2,
        },
        0,
        &AllowAll,
    )
    .unwrap();
    assert_eq!(&**opened2, otp);
}

#[test]
fn reencrypt_changes_data_key_and_body() {
    let alice = Party::new(&COMPACT);
    let bob = Party::new(&WIDE);
    let secret = KeyPair::random().unwrap();
    let pt = plaintext(300);
    let old = seal_to(&pt, b"alice", &alice, Some(&secret), 1);
    let da = alice.dec();
    let me = OpenRecipient {
        id: b"alice",
        secret: Some(os(&secret)),
        strands: &da,
    };
    let eb = bob.enc();
    let r = reencrypt(
        &old,
        b"ctx",
        &me,
        2,
        &SealParams {
            sealed_at: 2,
            aad: b"new-ctx",
            chunk_size: 128,
            ..params(2)
        },
        &[Recipient {
            id: b"bob",
            secret: None,
            strands: &eb,
        }],
        &AllowAll,
        &storage_intent(),
    )
    .unwrap();
    assert_ne!(r.old_id, r.new_id);
    assert_ne!(parts(&old).2, parts(&r.record).2);
    assert_eq!(
        &*open_as(&r.record, b"new-ctx", b"bob", None, &bob).unwrap(),
        &pt[..]
    );
    assert!(open_as(&r.record, b"ctx", b"bob", None, &bob).is_err());
}

// ---------- migration records ----------

fn rewrap_pair() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let alice = Party::new(&COMPACT);
    let bob = Party::new(&COMPACT);
    let secret = KeyPair::random().unwrap();
    let _ = secret;
    let old = seal_to(&plaintext(90), b"alice", &alice, None, 1);
    let da = alice.dec();
    let me = OpenRecipient {
        id: b"alice",
        secret: None,
        strands: &da,
    };
    let eb = bob.enc();
    let r1 = rewrap(
        &old,
        &me,
        &[Recipient {
            id: b"bob",
            secret: None,
            strands: &eb,
        }],
        2,
        &AllowAll,
    )
    .unwrap();
    // Second hop: bob re-wraps again to carol.
    let carol = Party::new(&COMPACT);
    let db = bob.dec();
    let me2 = OpenRecipient {
        id: b"bob",
        secret: None,
        strands: &db,
    };
    let ec = carol.enc();
    let r2 = rewrap(
        &r1.record,
        &me2,
        &[Recipient {
            id: b"carol",
            secret: None,
            strands: &ec,
        }],
        3,
        &AllowAll,
    )
    .unwrap();
    (old, r1.record, r2.record)
}

#[test]
fn migration_record_verifies_and_fails_on_tamper() {
    let (old, mid, _) = rewrap_pair();
    let ml = MlDsa::ML_DSA_65;
    let scheme = ComponentScheme(&ml);
    let a = auth("authority-1", &ml);
    let signer = Signer {
        key_id: &a.key_id,
        scheme: &scheme,
        sk: &a.sk,
    };
    let mut ring = KeyRing::new();
    ring.add(VerifyKey {
        key_id: &a.key_id,
        scheme: &scheme,
        vk: &a.vk,
        valid_until: u64::MAX,
    })
    .unwrap();

    let rec = MigrationRecord::issue(MigrationKind::Rewrap, &old, &mid, 50, 7, &signer).unwrap();
    rec.verify(&ring, 100).unwrap();
    rec.verify_envelopes(&ring, &old, &mid, 100).unwrap();
    assert_eq!(rec.old_digest, envelope_digest(&old));
    assert_eq!(rec.new_digest, envelope_digest(&mid));
    assert_eq!(MigrationRecord::decode(&rec.encode()).unwrap(), rec);

    // Wrong envelopes.
    assert!(rec.verify_envelopes(&ring, &mid, &old, 100).is_err());
    let mut tampered_env = mid.clone();
    let n = tampered_env.len();
    tampered_env[n - 1] ^= 1;
    assert!(rec
        .verify_envelopes(&ring, &old, &tampered_env, 100)
        .is_err());

    // Tamper every signed field.
    let mut t = rec.clone();
    t.old_digest[0] ^= 1;
    assert!(t.verify(&ring, 100).is_err());
    let mut t = rec.clone();
    t.new_digest[63] ^= 1;
    assert!(t.verify(&ring, 100).is_err());
    let mut t = rec.clone();
    t.old_id[0] ^= 1;
    assert!(t.verify(&ring, 100).is_err());
    let mut t = rec.clone();
    t.new_id[0] ^= 1;
    assert!(t.verify(&ring, 100).is_err());
    let mut t = rec.clone();
    t.issued_at += 1;
    assert!(t.verify(&ring, 100).is_err());
    let mut t = rec.clone();
    t.reason ^= 1;
    assert!(t.verify(&ring, 100).is_err());
    let mut t = rec.clone();
    t.kind = MigrationKind::Reencrypt;
    assert!(t.verify(&ring, 100).is_err());
    let mut t = rec.clone();
    t.signature[0] ^= 1;
    assert!(t.verify(&ring, 100).is_err());
    // Unknown key, expired key, truncated encoding.
    let mut t = rec.clone();
    t.key_id = b"other".to_vec();
    assert!(matches!(t.verify(&ring, 100), Err(Error::UnknownKey)));
    let mut short = KeyRing::new();
    short
        .add(VerifyKey {
            key_id: &a.key_id,
            scheme: &scheme,
            vk: &a.vk,
            valid_until: 10,
        })
        .unwrap();
    assert!(rec.verify(&short, 100).is_err());
    assert!(MigrationRecord::decode(&rec.encode()[..20]).is_err());
    // A rewrap must keep the id; a reencrypt must change it.
    assert!(MigrationRecord::issue(MigrationKind::Reencrypt, &old, &mid, 50, 7, &signer).is_err());
}

#[test]
fn migration_chain_links_digests() {
    let (old, mid, last) = rewrap_pair();
    let ml = MlDsa::ML_DSA_65;
    let scheme = ComponentScheme(&ml);
    let a = auth("authority-1", &ml);
    let signer = Signer {
        key_id: &a.key_id,
        scheme: &scheme,
        sk: &a.sk,
    };
    let mut ring = KeyRing::new();
    ring.add(VerifyKey {
        key_id: &a.key_id,
        scheme: &scheme,
        vk: &a.vk,
        valid_until: u64::MAX,
    })
    .unwrap();
    let r1 = MigrationRecord::issue(MigrationKind::Rewrap, &old, &mid, 10, 1, &signer).unwrap();
    let r2 = MigrationRecord::issue(MigrationKind::Rewrap, &mid, &last, 20, 1, &signer).unwrap();
    verify_chain(&[r1.clone(), r2.clone()], &ring, 100).unwrap();
    assert!(
        verify_chain(&[r2.clone(), r1.clone()], &ring, 100).is_err(),
        "out of order"
    );
    assert!(verify_chain(&[], &ring, 100).is_err());
    let skip = MigrationRecord::issue(MigrationKind::Rewrap, &old, &last, 30, 1, &signer).unwrap();
    assert!(
        verify_chain(&[r1, skip], &ring, 100).is_err(),
        "broken link"
    );
}

// ---------- census ----------

#[test]
fn census_tracks_profile_lifetime_and_exposure() {
    let p = Party::new(&COMPACT);
    let q = Party::new(&WIDE);
    let s = KeyPair::random().unwrap();
    let a = seal_to(&plaintext(10), b"a", &p, Some(&s), 1_000);
    let b = seal_to(&plaintext(10), b"b", &q, None, 2_000);
    let mut ledger = Ledger::new();
    let ia = ledger.register(&a, Profile::Compact, 100).unwrap();
    let ib = ledger.register(&b, Profile::Maximum, 10_000).unwrap();
    assert!(matches!(
        ledger.register(&a, Profile::Compact, 1),
        Err(Error::DuplicateEnvelope)
    ));
    assert_eq!(ledger.len(), 2);
    let ea = ledger.get(&ia).unwrap();
    assert_eq!(
        (
            ea.sealed_at,
            ea.profile,
            ea.secrecy_lifetime,
            ea.secret_until()
        ),
        (1_000, Profile::Compact, 100, 1_100)
    );
    assert_eq!(ea.digest, envelope_digest(&a));
    assert!(ea.algs.contains(&AlgId::SecretStrand));
    assert!(!ledger.get(&ib).unwrap().algs.contains(&AlgId::SecretStrand));

    // Everything on the P-384 strand is exposed; only b outlives the year 5_000.
    let broken = |alg: AlgId| alg == AlgId::P384Ecdh;
    assert_eq!(ledger.exposed_to(&broken).len(), 2);
    assert_eq!(
        ledger.exposed_to(&broken)[0].id,
        ib,
        "longest requirement first"
    );
    assert_eq!(ledger.outliving(5_000).len(), 1);
    assert_eq!(ledger.needing_migration(&broken, 5_000).len(), 1);
    assert!(ledger
        .needing_migration(&|alg| alg == AlgId::Hqc3, 0)
        .is_empty());

    // Encoding round trip and digest changes with content.
    let enc = ledger.encode();
    let back = Ledger::decode(&enc).unwrap();
    assert_eq!(back, ledger);
    assert_eq!(back.digest(), ledger.digest());
    assert!(Ledger::decode(&enc[..enc.len() - 1]).is_err());
    let mut trailing = enc.clone();
    trailing.push(0);
    assert!(Ledger::decode(&trailing).is_err());
    let mut other = ledger.clone();
    other
        .record_reencrypt(
            &ia,
            &seal_to(&plaintext(3), b"a", &p, Some(&s), 1_050),
            Profile::Default,
        )
        .unwrap();
    assert_ne!(other.digest(), ledger.digest());
}

#[test]
fn census_follows_rewrap_and_reencrypt() {
    let alice = Party::new(&COMPACT);
    let bob = Party::new(&WIDE);
    let secret = KeyPair::random().unwrap();
    let _ = secret;
    let old = seal_to(&plaintext(50), b"alice", &alice, None, 100);
    let mut ledger = Ledger::new();
    let id = ledger.register(&old, Profile::Default, 1_000).unwrap();

    let da = alice.dec();
    let me = OpenRecipient {
        id: b"alice",
        secret: Some(os(&secret)),
        strands: &da,
    };
    let eb = bob.enc();
    let r = rewrap(
        &old,
        &me,
        &[Recipient {
            id: b"bob",
            secret: None,
            strands: &eb,
        }],
        200,
        &AllowAll,
    )
    .unwrap();
    ledger.record_rewrap(&r.record).unwrap();
    let e = ledger.get(&id).unwrap();
    assert_eq!(
        (e.generation, e.digest, e.recipients.clone()),
        (1, r.new_digest, vec![b"bob".to_vec()])
    );
    assert!(e.algs.contains(&AlgId::FrodoKem976));

    let db = bob.dec();
    let me2 = OpenRecipient {
        id: b"bob",
        secret: None,
        strands: &db,
    };
    let carol = Party::new(&COMPACT);
    let ec = carol.enc();
    let re = reencrypt(
        &r.record,
        b"ctx",
        &me2,
        300,
        &SealParams {
            sealed_at: 300,
            ..params(300)
        },
        &[Recipient {
            id: b"carol",
            secret: None,
            strands: &ec,
        }],
        &AllowAll,
        &storage_intent(),
    )
    .unwrap();
    let new_id = ledger
        .record_reencrypt(&id, &re.record, Profile::Maximum)
        .unwrap();
    assert_eq!(ledger.get(&id).unwrap().status, Status::Superseded);
    assert_eq!(ledger.get(&id).unwrap().successor, Some(new_id));
    let ne = ledger.get(&new_id).unwrap();
    assert_eq!(ne.profile, Profile::Maximum);
    assert_eq!(ne.secret_until(), 1_100, "the old deadline carries over");
    assert_eq!(ledger.live().count(), 1);
    assert!(
        ledger.record_rewrap(&r.record).is_err(),
        "superseded entries cannot be re-wrapped"
    );
}

// ---------- evidence ----------

#[test]
fn evidence_proofs_verify_after_renewal() {
    let objs: Vec<Vec<u8>> = (0..5)
        .map(|i| format!("backup archive {i}").into_bytes())
        .collect();
    let refs: Vec<&[u8]> = objs.iter().map(Vec::as_slice).collect();

    let m65 = MlDsa::ML_DSA_65;
    let m87 = MlDsa::ML_DSA_87;
    let p384 = MlDsa::new(MlDsaLevel::MlDsa65, MlDsaEngine::Twin);
    let (s1, s2, s3) = (
        ComponentScheme(&m65),
        ComponentScheme(&m87),
        ComponentScheme(&p384),
    );
    let (k1, k2, k3) = (auth("k1", &m65), auth("k2", &m87), auth("k3", &p384));
    let mut ring = KeyRing::new();
    ring.add(VerifyKey {
        key_id: &k1.key_id,
        scheme: &s1,
        vk: &k1.vk,
        valid_until: 1_000,
    })
    .unwrap();
    ring.add(VerifyKey {
        key_id: &k2.key_id,
        scheme: &s2,
        vk: &k2.vk,
        valid_until: 2_000,
    })
    .unwrap();
    ring.add(VerifyKey {
        key_id: &k3.key_id,
        scheme: &s3,
        vk: &k3.vk,
        valid_until: u64::MAX,
    })
    .unwrap();
    assert!(ring
        .add(VerifyKey {
            key_id: &k3.key_id,
            scheme: &s3,
            vk: &k3.vk,
            valid_until: 1
        })
        .is_err());

    let a1 = Archiver::new(Signer {
        key_id: &k1.key_id,
        scheme: &s1,
        sk: &k1.sk,
    });
    let a2 = Archiver::new(Signer {
        key_id: &k2.key_id,
        scheme: &s2,
        sk: &k2.sk,
    });
    let a3 = Archiver::new(Signer {
        key_id: &k3.key_id,
        scheme: &s3,
        sk: &k3.sk,
    });

    // Initial stamps.
    let recs = a1.archive(HashScheme::DualV1, &refs, 100).unwrap();
    assert_eq!(recs.len(), 5);
    for (r, o) in recs.iter().zip(&refs) {
        r.verify(Some(o), &ring, 500).unwrap();
        r.verify(None, &ring, 500).unwrap();
        // Not renewed: once k1 has expired the chain no longer verifies.
        assert!(r.verify(Some(o), &ring, 1_001).is_err());
    }
    // Timestamp renewal under a stronger key, before k1 expires.
    let recs = a2.renew_timestamp(&recs, 900).unwrap();
    for (r, o) in recs.iter().zip(&refs) {
        assert_eq!(r.stamps.len(), 2);
        assert_eq!(r.stamps[1].kind, StampKind::TimestampRenewal);
        r.verify(Some(o), &ring, 1_200).unwrap();
        r.verify(None, &ring, 1_200).unwrap();
    }
    // Hash-tree renewal under a new hash scheme and a third key, before k2 expires.
    let recs = a3
        .renew_hash_tree(&recs, &refs, HashScheme::DualPrehashV2, 1_500)
        .unwrap();
    for (r, o) in recs.iter().zip(&refs) {
        assert_eq!(r.stamps.len(), 3);
        assert_eq!(r.stamps[2].scheme, HashScheme::DualPrehashV2);
        r.verify(Some(o), &ring, 3_000).unwrap();
        assert!(matches!(
            r.verify(None, &ring, 3_000),
            Err(Error::DataRequired)
        ));
        // Encoding round trip keeps the proof valid.
        let back = EvidenceRecord::decode(&r.encode()).unwrap();
        assert_eq!(&back, r);
        back.verify(Some(o), &ring, 3_000).unwrap();
    }

    // Wrong data object, swapped data object.
    assert!(recs[0].verify(Some(refs[1]), &ring, 3_000).is_err());
    assert!(recs[0].verify(Some(b"forged"), &ring, 3_000).is_err());
    // Another record's stamp does not fit.
    let mut franken = recs[0].clone();
    franken.stamps[1] = recs[1].stamps[1].clone();
    assert!(franken.verify(Some(refs[0]), &ring, 3_000).is_err());
    // Drop a stamp from the middle: the link breaks.
    let mut gap = recs[0].clone();
    gap.stamps.remove(1);
    assert!(gap.verify(Some(refs[0]), &ring, 3_000).is_err());
    // Corrupt the encoding at several positions.
    let enc = recs[2].encode();
    let mut rejected = 0;
    for pos in (0..enc.len()).step_by(97) {
        let mut t = enc.clone();
        t[pos] ^= 0x01;
        match EvidenceRecord::decode(&t) {
            Ok(r) => {
                if r.verify(Some(refs[2]), &ring, 3_000).is_err() {
                    rejected += 1;
                }
            }
            Err(_) => rejected += 1,
        }
    }
    assert!(rejected > 0);
    // Key ring without the first key.
    let mut partial = KeyRing::new();
    partial
        .add(VerifyKey {
            key_id: &k2.key_id,
            scheme: &s2,
            vk: &k2.vk,
            valid_until: 2_000,
        })
        .unwrap();
    partial
        .add(VerifyKey {
            key_id: &k3.key_id,
            scheme: &s3,
            vk: &k3.vk,
            valid_until: u64::MAX,
        })
        .unwrap();
    assert!(matches!(
        recs[0].verify(Some(refs[0]), &partial, 3_000),
        Err(Error::UnknownKey)
    ));
}

#[test]
fn evidence_renewal_must_come_before_key_expiry() {
    let m65 = MlDsa::ML_DSA_65;
    let m87 = MlDsa::ML_DSA_87;
    let (s1, s2) = (ComponentScheme(&m65), ComponentScheme(&m87));
    let (k1, k2) = (auth("k1", &m65), auth("k2", &m87));
    let mut ring = KeyRing::new();
    ring.add(VerifyKey {
        key_id: &k1.key_id,
        scheme: &s1,
        vk: &k1.vk,
        valid_until: 1_000,
    })
    .unwrap();
    ring.add(VerifyKey {
        key_id: &k2.key_id,
        scheme: &s2,
        vk: &k2.vk,
        valid_until: u64::MAX,
    })
    .unwrap();
    let a1 = Archiver::new(Signer {
        key_id: &k1.key_id,
        scheme: &s1,
        sk: &k1.sk,
    });
    let a2 = Archiver::new(Signer {
        key_id: &k2.key_id,
        scheme: &s2,
        sk: &k2.sk,
    });
    let data: &[u8] = b"ledger snapshot";

    let recs = a1.archive(HashScheme::DualV1, &[data], 100).unwrap();
    let late = a2.renew_timestamp(&recs, 1_001).unwrap();
    assert!(
        late[0].verify(Some(data), &ring, 2_000).is_err(),
        "renewal after the previous key expired"
    );
    let early = a2.renew_timestamp(&recs, 1_000).unwrap();
    early[0].verify(Some(data), &ring, 2_000).unwrap();
    // A stamp issued after its own key expired.
    let stale = a1.archive(HashScheme::DualV1, &[data], 1_001).unwrap();
    assert!(stale[0].verify(Some(data), &ring, 2_000).is_err());
    // Time must not run backwards.
    let back = a2.renew_timestamp(&recs, 50).unwrap();
    assert!(back[0].verify(Some(data), &ring, 2_000).is_err());
    // Hash-tree renewal checks the data object up front.
    assert!(a2
        .renew_hash_tree(&recs, &[b"other"], HashScheme::DualPrehashV2, 200)
        .is_err());
    assert!(a2
        .renew_hash_tree(&recs, &[], HashScheme::DualPrehashV2, 200)
        .is_err());
    assert!(a1.archive(HashScheme::DualV1, &[], 1).is_err());
}

#[test]
fn evidence_can_anchor_a_census_ledger() {
    let m65 = MlDsa::ML_DSA_65;
    let s = ComponentScheme(&m65);
    let k = auth("k", &m65);
    let mut ring = KeyRing::new();
    ring.add(VerifyKey {
        key_id: &k.key_id,
        scheme: &s,
        vk: &k.vk,
        valid_until: u64::MAX,
    })
    .unwrap();
    let p = Party::new(&COMPACT);
    let sec = KeyPair::random().unwrap();
    let rec = seal_to(&plaintext(8), b"a", &p, Some(&sec), 1);
    let mut ledger = Ledger::new();
    ledger.register(&rec, Profile::Default, 10).unwrap();
    let snapshot = ledger.encode();
    let ev = Archiver::new(Signer {
        key_id: &k.key_id,
        scheme: &s,
        sk: &k.sk,
    })
    .archive(HashScheme::DualV1, &[&snapshot], 5)
    .unwrap();
    ev[0].verify(Some(&snapshot), &ring, 10).unwrap();
    ledger.erase_recipient(b"a");
    assert!(ev[0].verify(Some(&ledger.encode()), &ring, 10).is_err());
}

// ---------- crypto-shredding ----------

#[test]
fn shredding_destroys_keys_and_records_the_erasure() {
    let cust = Party::new(&COMPACT);
    let secret = KeyPair::random().unwrap();
    let pt = plaintext(70);
    let r1 = seal_to(&pt, b"cust-1", &cust, Some(&secret), 10);
    let r2 = seal_to(&plaintext(30), b"cust-1", &cust, Some(&secret), 11);
    // A record readable by two subjects.
    let other = Party::new(&COMPACT);
    let (ec, eo) = (cust.enc(), other.enc());
    let shared = seal(
        &plaintext(20),
        &params(12),
        &[
            Recipient {
                id: b"cust-1",
                secret: Some(sref(&secret)),
                strands: &ec,
            },
            Recipient {
                id: b"cust-2",
                secret: None,
                strands: &eo,
            },
        ],
        &AllowAll,
    )
    .unwrap();

    let mut ledger = Ledger::new();
    let i1 = ledger.register(&r1, Profile::Maximum, 1_000).unwrap();
    let i2 = ledger.register(&r2, Profile::Maximum, 1_000).unwrap();
    let i3 = ledger.register(&shared, Profile::Maximum, 1_000).unwrap();

    let mut keys = SubjectKeys::new(b"cust-1");
    for i in 0..cust.strands.len() {
        keys.add_strand(
            cust.strands[i].alg(),
            cust.eks[i].clone(),
            cust.dks[i].clone(),
        );
    }
    keys.set_secret(secret.clone());
    let fp = keys.fingerprint();
    assert_eq!(keys.strands().len(), 2);
    assert!(keys.secret().is_some());
    assert!(!keys.is_destroyed());
    // Before shredding the data opens.
    assert_eq!(
        &*open_as(&r1, b"ctx", b"cust-1", Some(&secret), &cust).unwrap(),
        &pt[..]
    );

    let mut rec = shred(keys, &mut ledger, 500, 3).unwrap();
    assert!(rec.names(&fp));
    assert_eq!(rec.subject_id, b"cust-1");
    let mut gone = rec.unrecoverable.clone();
    gone.sort();
    let mut expect = vec![i1, i2];
    expect.sort();
    assert_eq!(gone, expect);
    assert_eq!(rec.still_readable, vec![i3]);
    assert_eq!(ledger.get(&i1).unwrap().status, Status::Erased);
    assert_eq!(ledger.get(&i3).unwrap().status, Status::Live);
    assert_eq!(
        ledger.get(&i3).unwrap().recipients,
        vec![b"cust-2".to_vec()]
    );
    assert_eq!(ledger.get(&i3).unwrap().erased, vec![b"cust-1".to_vec()]);
    assert_eq!(
        &*open_as(&shared, b"ctx", b"cust-2", None, &other).unwrap(),
        &plaintext(20)[..]
    );

    // The record is unsigned until the authority signs it.
    let m65 = MlDsa::ML_DSA_65;
    let s = ComponentScheme(&m65);
    let k = auth("auth", &m65);
    let mut ring = KeyRing::new();
    ring.add(VerifyKey {
        key_id: &k.key_id,
        scheme: &s,
        vk: &k.vk,
        valid_until: u64::MAX,
    })
    .unwrap();
    assert!(rec.verify(&ring, 1_000).is_err());
    rec.sign(&Signer {
        key_id: &k.key_id,
        scheme: &s,
        sk: &k.sk,
    })
    .unwrap();
    rec.verify(&ring, 1_000).unwrap();
    assert_eq!(ErasureRecord::decode(&rec.encode()).unwrap(), rec);
    let mut t = rec.clone();
    t.unrecoverable.pop();
    assert!(t.verify(&ring, 1_000).is_err());
    let mut t = rec.clone();
    t.erased_at += 1;
    assert!(t.verify(&ring, 1_000).is_err());
    let mut t = rec.clone();
    t.key_fingerprint[0] ^= 1;
    assert!(t.verify(&ring, 1_000).is_err());
    assert!(ErasureRecord::decode(&rec.encode()[..30]).is_err());
}

#[test]
fn destroy_zeroes_private_keys_and_keeps_the_fingerprint() {
    let p = Party::new(&COMPACT);
    let mut keys = SubjectKeys::new(b"dev-9");
    for i in 0..p.strands.len() {
        keys.add_strand(p.strands[i].alg(), p.eks[i].clone(), p.dks[i].clone());
    }
    keys.set_secret(KeyPair::random().unwrap());
    let fp = keys.fingerprint();
    keys.destroy();
    assert!(keys.is_destroyed());
    assert!(keys.secret().is_none());
    assert!(keys
        .strands()
        .iter()
        .all(|(_, ek, dk)| dk.is_empty() && !ek.is_empty()));
    // The fingerprint covers only public data and whether a secret existed.
    let mut again = SubjectKeys::new(b"dev-9");
    for i in 0..p.strands.len() {
        again.add_strand(p.strands[i].alg(), p.eks[i].clone(), p.dks[i].clone());
    }
    again.set_secret(KeyPair::random().unwrap());
    assert_eq!(again.fingerprint(), fp);
    // A destroyed key set cannot be shredded again.
    let mut ledger = Ledger::new();
    assert!(shred(keys, &mut ledger, 1, 0).is_err());
}

#[test]
fn reencrypt_refuses_a_single_use_intent() {
    let alice = Party::new(&COMPACT);
    let bob = Party::new(&WIDE);
    let secret = KeyPair::random().unwrap();
    let pt = plaintext(40);
    // A record of a single-use class. At envelope level under `AllowAll` the intent is a string,
    // so it seals without the preset's signer rule.
    let ea = alice.enc();
    let old = seal(
        &pt,
        &SealParams {
            intent: "payment-otp",
            ..params(1)
        },
        &[Recipient {
            id: b"alice",
            secret: Some(sref(&secret)),
            strands: &ea,
        }],
        &AllowAll,
    )
    .unwrap();
    let otp = Intent {
        name: "payment-otp".to_string(),
        profile: abri_policy::Profile::Compact,
        secrecy_secs: 86_400,
        strict: true,
        first_contact: false,
        signed: true,
        single_use: true,
    };
    let da = alice.dec();
    let me = OpenRecipient {
        id: b"alice",
        secret: Some(os(&secret)),
        strands: &da,
    };
    let eb = bob.enc();
    let to_bob = [Recipient {
        id: b"bob",
        secret: None,
        strands: &eb,
    }];

    // 1. Re-encrypting a single-use record is refused and names rewrap.
    let err = reencrypt(&old, b"ctx", &me, 2, &params(2), &to_bob, &AllowAll, &otp).unwrap_err();
    match err {
        Error::InvalidArgument(m) => assert!(m.contains("rewrap"), "{m}"),
        other => panic!("expected InvalidArgument, got {other:?}"),
    }

    // 2. Naming a different, non-single-use intent for the same record is refused too.
    let err = reencrypt(
        &old,
        b"ctx",
        &me,
        2,
        &params(2),
        &to_bob,
        &AllowAll,
        &storage_intent(),
    )
    .unwrap_err();
    assert!(matches!(err, Error::InvalidArgument(_)), "{err:?}");

    // 3. The re-wrap path moves the same record and keeps its identifier. The record carries
    //    the alice relationship pad, so the owner's re-wrap (`rewrap_remask`, the variant that
    //    `rewrap_keeps_plaintext_and_changes_only_wraps` uses for a `seal_to` record) masks the
    //    key again for a new bob relationship. Plain `rewrap` keeps the header the same way.
    let new_secret = KeyPair::random().unwrap();
    let r = rewrap_remask(
        &old,
        &me,
        &[Recipient {
            id: b"bob",
            secret: Some(sref(&new_secret)),
            strands: &eb,
        }],
        3,
        &AllowAll,
    )
    .unwrap();
    assert_eq!(r.old_id, r.new_id);
    assert_eq!(
        &*open_as(&r.record, b"ctx", b"bob", Some(&new_secret), &bob).unwrap(),
        &pt[..]
    );
}

#[test]
fn reencrypt_of_a_signed_record_requires_a_declared_hop() {
    let alice = Party::new(&COMPACT);
    let bob = Party::new(&WIDE);
    let secret = KeyPair::random().unwrap();
    let pt = plaintext(200);
    let ea = alice.enc();
    let payer = [7u8; 64];
    // A signed inbound record: a 64-byte sender sets FLAG_SIGNED (seal checks shape only).
    let inbound = seal(
        &pt,
        &SealParams {
            sender: &payer,
            ..params(1)
        },
        &[Recipient {
            id: b"alice",
            secret: Some(sref(&secret)),
            strands: &ea,
        }],
        &AllowAll,
    )
    .unwrap();
    assert_ne!(
        inspect(&inbound).unwrap().flags & abri_envelope::FLAG_SIGNED,
        0
    );
    let other = seal_to(&pt, b"alice", &alice, Some(&secret), 1);

    let mut hop = b"abri-relay:".to_vec();
    hop.extend_from_slice(&envelope_digest(&inbound));
    hop.push(b':');
    hop.extend_from_slice(&payer);
    let mut wrong_digest = b"abri-relay:".to_vec();
    wrong_digest.extend_from_slice(&envelope_digest(&other));
    wrong_digest.push(b':');
    wrong_digest.extend_from_slice(&payer);

    let da = alice.dec();
    let me = OpenRecipient {
        id: b"alice",
        secret: Some(os(&secret)),
        strands: &da,
    };
    let eb = bob.enc();
    let to_bob = [Recipient {
        id: b"bob",
        secret: None,
        strands: &eb,
    }];
    let refused = |p: &SealParams<'_>| {
        matches!(
            reencrypt(
                &inbound,
                b"ctx",
                &me,
                2,
                p,
                &to_bob,
                &AllowAll,
                &storage_intent()
            ),
            Err(abri_ops::Error::InvalidArgument(_))
        )
    };

    // No declared hop.
    assert!(refused(&SealParams {
        aad: b"new-ctx",
        ..params(2)
    }));
    // Bare prefix only.
    assert!(refused(&SealParams {
        aad: b"abri-relay:",
        ..params(2)
    }));
    // Declared hop of a different record.
    assert!(refused(&SealParams {
        aad: &wrong_digest,
        ..params(2)
    }));
    // Exact hop, but the intent is re-badged.
    assert!(refused(&SealParams {
        aad: &hop,
        intent: "payment-notice",
        ..params(2)
    }));
    // Exact hop, but the cascade is lowered (inbound 3 layers).
    let inbound3 = seal(
        &pt,
        &SealParams {
            sender: &payer,
            layers: 3,
            ..params(1)
        },
        &[Recipient {
            id: b"alice",
            secret: Some(sref(&secret)),
            strands: &ea,
        }],
        &AllowAll,
    )
    .unwrap();
    let mut hop3 = b"abri-relay:".to_vec();
    hop3.extend_from_slice(&envelope_digest(&inbound3));
    hop3.push(b':');
    hop3.extend_from_slice(&payer);
    assert!(matches!(
        reencrypt(
            &inbound3,
            b"ctx",
            &me,
            2,
            &SealParams {
                aad: &hop3,
                layers: 2,
                ..params(2)
            },
            &to_bob,
            &AllowAll,
            &storage_intent()
        ),
        Err(abri_ops::Error::InvalidArgument(_))
    ));
    // Exact hop, but the relay names the payer as signer of the outbound record.
    assert!(refused(&SealParams {
        aad: &hop,
        sender: &payer,
        ..params(2)
    }));

    // Exact hop with relay context appended: accepted, and the record opens only under it.
    let mut declared = hop.clone();
    declared.extend_from_slice(b"|switch-ctx");
    let r = reencrypt(
        &inbound,
        b"ctx",
        &me,
        2,
        &SealParams {
            aad: &declared,
            ..params(2)
        },
        &to_bob,
        &AllowAll,
        &storage_intent(),
    )
    .unwrap();
    assert_eq!(
        inspect(&r.record).unwrap().flags & abri_envelope::FLAG_SIGNED,
        0
    );
    assert_eq!(
        &*open_as(&r.record, &declared, b"bob", None, &bob).unwrap(),
        &pt[..]
    );
    assert!(open_as(&r.record, b"new-ctx", b"bob", None, &bob).is_err());
}

#[test]
fn reencrypt_past_the_deadline_is_refused() {
    let q = Party::new(&WIDE);
    let mut ledger = Ledger::new();
    let id = ledger
        .register(
            &seal_to(&plaintext(4), b"a", &q, None, 1_000),
            Profile::Compact,
            100,
        )
        .unwrap();
    assert_eq!(ledger.get(&id).unwrap().secret_until(), 1_100);

    // Sealed exactly at the deadline: refused, and the old entry is untouched.
    let at_deadline = seal_to(&plaintext(4), b"a2", &q, None, 1_100);
    assert!(matches!(
        ledger.record_reencrypt(&id, &at_deadline, Profile::Default),
        Err(Error::InvalidArgument(_))
    ));
    // Sealed well past the deadline: refused as well.
    let late = seal_to(&plaintext(4), b"a3", &q, None, 5_000);
    assert!(matches!(
        ledger.record_reencrypt(&id, &late, Profile::Default),
        Err(Error::InvalidArgument(_))
    ));
    let old = ledger.get(&id).unwrap();
    assert_eq!(old.status, Status::Live, "old entry untouched on refusal");
    assert_eq!(old.successor, None);
    assert_eq!(ledger.len(), 1, "nothing registered on refusal");

    // Before the deadline: accepted, and the absolute deadline carries over exactly.
    let ok = seal_to(&plaintext(4), b"a4", &q, None, 1_050);
    let nid = ledger.record_reencrypt(&id, &ok, Profile::Default).unwrap();
    let ne = ledger.get(&nid).unwrap();
    assert_eq!(ne.secrecy_lifetime, 50);
    assert_eq!(ne.secret_until(), 1_100);
    assert_eq!(ledger.get(&id).unwrap().status, Status::Superseded);
}

/// L-12: re-wrapping a partially shredded envelope keeps the erasure on record, also after
/// an encode and decode round trip.
#[test]
fn rewrap_keeps_crypto_shred_evidence() {
    let a = Party::new(&COMPACT);
    let b = Party::new(&COMPACT);
    let c = Party::new(&WIDE);
    let (ea, eb) = (a.enc(), b.enc());
    let shared = seal(
        &plaintext(20),
        &params(12),
        &[
            Recipient {
                id: b"cust-1",
                secret: None,
                strands: &ea,
            },
            Recipient {
                id: b"cust-2",
                secret: None,
                strands: &eb,
            },
        ],
        &AllowAll,
    )
    .unwrap();
    let mut ledger = Ledger::new();
    let id = ledger.register(&shared, Profile::Default, 1_000).unwrap();
    let (gone, readable) = ledger.erase_recipient(b"cust-1");
    assert!(gone.is_empty());
    assert_eq!(readable, vec![id]);

    let db = b.dec();
    let me = OpenRecipient {
        id: b"cust-2",
        secret: None,
        strands: &db,
    };
    let ec = c.enc();
    let r = rewrap(
        &shared,
        &me,
        &[Recipient {
            id: b"cust-3",
            secret: None,
            strands: &ec,
        }],
        200,
        &AllowAll,
    )
    .unwrap();
    ledger.record_rewrap(&r.record).unwrap();
    let e = ledger.get(&id).unwrap();
    assert_eq!(e.generation, 1);
    assert_eq!(e.recipients, vec![b"cust-3".to_vec()]);
    assert_eq!(e.erased, vec![b"cust-1".to_vec()]);
    let back = Ledger::decode(&ledger.encode()).unwrap();
    assert_eq!(back.get(&id).unwrap().erased, vec![b"cust-1".to_vec()]);
}
