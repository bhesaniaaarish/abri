// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! End-to-end tests, one per preset, plus the negative tests of each flow and regression tests
//! of earlier attacks.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use abri::ops::{shred, HashScheme, KeyRing, Ledger};
use abri::*;
use abri_core::{Encoder, KeyPair};
use abri_envelope::wrap_payload_len;

/// Installs a fresh relationship secret in `receiver` and returns the sender's bundle of it.
fn link(receiver: &mut Identity) -> PeerBundle {
    let s = SecretStrand::generate().unwrap();
    // One peer label per relationship of a mailbox.
    let label = format!("sender-{}", receiver.relationships().len());
    receiver.install_secret(&label, s.clone()).unwrap();
    receiver.export_public().unwrap().with_secret(s)
}

fn flip(envelope: &[u8], at: usize) -> Vec<u8> {
    let mut v = envelope.to_vec();
    let i = at % v.len();
    v[i] ^= 1;
    v
}

/// An engine whose failure log hook records the detailed cause of every opening failure.
fn logged(engine: Engine) -> (Engine, Arc<Mutex<Vec<Error>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = log.clone();
    let engine = engine.with_failure_log(move |e| sink.lock().unwrap().push(e.clone()));
    (engine, log)
}

fn last(log: &Arc<Mutex<Vec<Error>>>) -> Error {
    log.lock()
        .unwrap()
        .last()
        .cloned()
        .expect("a failure was logged")
}

fn intent(name: &str) -> Expect {
    Expect::intent(name)
}

// ---------------------------------------------------------------- Preset::Payments

#[test]
fn payments_end_to_end_and_hop_by_hop() {
    let engine = Engine::with_preset(Preset::Payments);
    let mut bank = Identity::generate(b"beneficiary-bank").unwrap();
    let mut switch = Identity::generate(b"payment-switch").unwrap();
    let bank_for_payer = link(&mut bank);
    // The payer and the bank share a pad secret: the switch re-wraps `mu` (pattern b) and never
    // holds the data key.
    let pad = PadSecret::generate(11).unwrap();
    bank.install_pad_secret(pad.clone()).unwrap();
    let switch_for_payer = link(&mut switch).with_pad_secret(pad);
    let from_switch = SecretStrand::generate().unwrap();
    bank.add_alias(
        b"beneficiary-bank/from-switch",
        Some(("payment-switch", from_switch.clone())),
    )
    .unwrap();
    let bank_for_switch = bank
        .export_public_as(b"beneficiary-bank/from-switch", u64::MAX)
        .unwrap()
        .with_secret(from_switch.clone());
    // payment-otp needs the payer's content signature and opens once per receiver.
    let payer = Identity::generate_for(b"payer", &[Profile::Compact]).unwrap();
    let otp_expect = intent("payment-otp").signed_by(&[payer.export_public().unwrap()]);

    // Pattern (a): the payer seals to the bank, the switch endorses and relays unread.
    let otp = b"482913";
    let env = engine
        .seal_signed(
            "payment-otp",
            &payer,
            std::slice::from_ref(&bank_for_payer),
            otp,
        )
        .unwrap();
    let relayed = endorse(&switch, &env).unwrap();
    let inner = verify_endorsed(&switch.export_public().unwrap(), &relayed).unwrap();
    let opened = engine.open(&bank, inner, &otp_expect).unwrap();
    assert_eq!(&*opened.plaintext, otp);
    assert_eq!(opened.intent, "payment-otp");
    assert_eq!(opened.profile, Some(Profile::Compact));
    assert_eq!(opened.mailbox, b"beneficiary-bank");
    assert_eq!(opened.relationship, bank_for_payer.relationship());
    assert!(!opened.first_contact);
    assert!(opened.signer.is_some());
    // The switch cannot open it, and a forged endorsement is refused.
    assert_eq!(
        engine.open(&switch, &env, &otp_expect).unwrap_err(),
        Error::OpenFailed
    );
    let other = Identity::generate_for(b"payment-switch", &[Profile::Compact]).unwrap();
    assert_eq!(
        verify_endorsed(&other.export_public().unwrap(), &relayed).unwrap_err(),
        Error::BadSignature
    );

    // Pattern (b): the payer seals to the switch, the switch re-wraps for the bank.
    let env_b = engine
        .seal_signed(
            "payment-otp",
            &payer,
            std::slice::from_ref(&switch_for_payer),
            otp,
        )
        .unwrap();
    let hop = engine
        .rewrap(
            &switch,
            &env_b,
            &otp_expect,
            std::slice::from_ref(&bank_for_switch),
        )
        .unwrap();
    let opened = engine.open(&bank, &hop, &otp_expect).unwrap();
    assert_eq!(&*opened.plaintext, otp);
    assert_eq!(opened.mailbox, b"beneficiary-bank/from-switch");
    assert_eq!(opened.relationship, Some(from_switch.relationship()));
    assert!(
        engine.open(&switch, &hop, &otp_expect).is_err(),
        "the switch holds no wrap any more"
    );
    // Only the wraps changed: same intent, same record identifier, same data ciphertext.
    let (a, b) = (inspect(&env_b).unwrap(), inspect(&hop).unwrap());
    assert_eq!(a.record.record_id, b.record.record_id);
    assert_eq!(a.intent, b.intent);
    // The switch re-wraps only the intents it expects.
    assert_eq!(
        engine
            .rewrap(
                &switch,
                &env_b,
                &intent("payment-instruction"),
                std::slice::from_ref(&bank_for_switch)
            )
            .unwrap_err(),
        Error::OpenFailed
    );

    // Payment instruction: Default profile, so the secret strand is mandatory.
    let bare = bank.export_public().unwrap();
    assert!(matches!(
        engine.seal(
            "payment-instruction",
            std::slice::from_ref(&bare),
            b"pay 10"
        ),
        Err(Error::Policy(
            abri_policy::PolicyError::SecretStrandRequired
        ))
    ));
    let env_c = engine
        .seal(
            "payment-instruction",
            std::slice::from_ref(&bank_for_payer),
            b"pay 10",
        )
        .unwrap();
    let opened = engine
        .open(&bank, &env_c, &intent("payment-instruction"))
        .unwrap();
    assert_eq!(&*opened.plaintext, b"pay 10");
    assert_eq!(
        opened.algs,
        [
            AlgId::MlKem768,
            AlgId::FrodoKem976,
            AlgId::Hqc3,
            AlgId::P384Ecdh,
            AlgId::SecretStrand
        ]
    );
}

#[test]
fn first_contact_seals_only_compact_and_short() {
    let engine = Engine::with_preset(Preset::Payments);
    let bank = Identity::generate_for(b"bank", &[Profile::Compact]).unwrap();
    let bundle = bank.export_public().unwrap();
    let env = engine
        .seal("payment-notice", std::slice::from_ref(&bundle), b"1234")
        .unwrap();
    let info = inspect(&env).unwrap();
    assert!(info.record.wraps[0].first_contact);
    // First contact is refused unless the receiver allows it.
    assert_eq!(
        engine
            .open(&bank, &env, &intent("payment-notice"))
            .unwrap_err(),
        Error::OpenFailed
    );
    let opened = engine
        .open(
            &bank,
            &env,
            &intent("payment-notice").allow_first_contact(true),
        )
        .unwrap();
    assert_eq!(&*opened.plaintext, b"1234");
    assert!(opened.first_contact);
    assert_eq!(opened.relationship, None);
    assert!(engine
        .seal("default", std::slice::from_ref(&bundle), b"x")
        .is_err());
    assert!(engine
        .seal("maximum", std::slice::from_ref(&bundle), b"x")
        .is_err());
    assert!(engine
        .seal("unknown-intent", std::slice::from_ref(&bundle), b"x")
        .is_err());
}

#[test]
fn tampering_wrong_identity_and_aad_are_refused() {
    let engine = Engine::new();
    let mut a = Identity::generate_for(b"a", &[Profile::Compact]).unwrap();
    let b = Identity::generate_for(b"b", &[Profile::Compact]).unwrap();
    let to_a = link(&mut a);
    let x = intent("compact");
    let env = engine
        .seal_with("compact", std::slice::from_ref(&to_a), b"secret", b"ctx")
        .unwrap();
    assert_eq!(
        &*engine.open_with(&a, &env, b"ctx", &x).unwrap().plaintext,
        b"secret"
    );
    assert!(engine.open_with(&a, &env, b"other", &x).is_err());
    assert!(engine.open(&a, &env, &x).is_err());
    assert!(engine.open_with(&b, &env, b"ctx", &x).is_err());
    for at in [3usize, 40, env.len() / 2, env.len() - 5, env.len() - 1] {
        assert!(
            engine.open_with(&a, &flip(&env, at), b"ctx", &x).is_err(),
            "flip at {at}"
        );
    }
    assert!(engine
        .open_with(&a, &env[..env.len() - 1], b"ctx", &x)
        .is_err());
    // The intent is bound into the record header: an envelope relabelled with another intent of
    // the same length ("compact" to "maximum") no longer unwraps, even for a receiver that
    // accepts both intents.
    let at = env
        .windows(7)
        .position(|w| w == b"compact")
        .expect("intent in header");
    let mut relabelled = env.clone();
    relabelled[at..at + 7].copy_from_slice(b"maximum");
    assert_eq!(inspect(&relabelled).unwrap().intent, "maximum");
    let both = Expect::intents(&["compact", "maximum"]);
    assert_eq!(
        engine
            .open_with(&a, &relabelled, b"ctx", &both)
            .unwrap_err(),
        Error::OpenFailed
    );
}

#[test]
fn expired_bundle_and_stale_policy_refuse_sealing() {
    let engine = Engine::new();
    let id = Identity::generate_for(b"x", &[Profile::Compact]).unwrap();
    let now = engine.now().unwrap();
    let old = id.export_public_until(now - 1).unwrap();
    assert_eq!(
        engine
            .seal("compact", std::slice::from_ref(&old), b"x")
            .unwrap_err(),
        Error::BundleExpired
    );
    let fresh = id.export_public_until(now + 10 * 365 * 86_400).unwrap();
    // A policy that is managed by hand (`with_policy`) still goes stale; the error names the
    // remedy, and renewal restores sealing.
    let far = Engine::with_policy(default_policy(now, 90 * 86_400)).at(now + 400 * 86_400);
    let err = far
        .seal("compact", std::slice::from_ref(&fresh), b"x")
        .unwrap_err();
    assert_eq!(err, Error::Policy(abri_policy::PolicyError::StalePolicy));
    assert!(err.to_string().contains("renew"));
    far.renew_default_policy().unwrap();
    assert!(far
        .seal("compact", std::slice::from_ref(&fresh), b"x")
        .is_ok());
}

#[test]
fn horizon_is_an_error_not_a_flag() {
    // Default horizon is 2046; at a clock past 2030, a 20-year class passes it.
    let engine = Engine::with_policy(default_policy(1_950_000_000, 90 * 86_400)).at(1_950_000_000);
    let id = Identity::generate_for(b"x", &[Profile::Default]).unwrap();
    let mut id = id;
    let secret = SecretStrand::generate().unwrap();
    id.install_secret("sender", secret.clone()).unwrap();
    let b = id
        .export_public_until(u64::MAX)
        .unwrap()
        .with_secret(secret);
    assert!(engine
        .seal("default", std::slice::from_ref(&b), b"ok")
        .is_ok());
    let late = Engine::with_policy(default_policy(2_400_000_000, 90 * 86_400)).at(2_400_000_000);
    assert!(late
        .seal("default", std::slice::from_ref(&b), b"x")
        .is_err());
}

// ---------------------------------------------------------------- Preset::ApiTraffic

#[test]
fn api_traffic_stream_session() {
    let engine = Engine::with_preset(Preset::ApiTraffic);
    let mut server = Identity::generate_for(b"api-server", &[Profile::Compact]).unwrap();
    let server_bundle = link(&mut server);
    let acceptor = StreamAcceptor::new();
    let (mut client, handshake) =
        StreamSession::initiate(&engine, "api-window", &server_bundle, 7).unwrap();
    let mut srv = StreamSession::accept(
        &engine,
        &acceptor,
        &server,
        &handshake,
        &intent("api-window"),
    )
    .unwrap();
    assert_eq!(srv.role(), Role::Acceptor);
    assert_eq!(
        srv.window_secret().session(),
        client.window_secret().session()
    );

    let req = br#"{"amount":"10.00"}"#;
    let m = client.seal(req, b"POST /pay").unwrap();
    assert_eq!(m.len(), req.len() + MESSAGE_OVERHEAD);
    assert_eq!(&*srv.open(&m, b"POST /pay").unwrap(), req);
    // Replay, wrong associated data and tampering are refused, with one error.
    assert_eq!(srv.open(&m, b"POST /pay").unwrap_err(), Error::OpenFailed);
    let m2 = client.seal(b"two", b"x").unwrap();
    assert!(srv.open(&m2, b"y").is_err());
    assert!(srv.open(&flip(&m2, 60), b"x").is_err());
    assert_eq!(
        &*srv.open(&m2, b"x").unwrap(),
        b"two",
        "a forged message does not burn the sequence number"
    );
    // The response travels in the other direction under its own key.
    let r = srv.seal(b"ok", b"200").unwrap();
    assert_eq!(&*client.open(&r, b"200").unwrap(), b"ok");
    assert!(
        client.open(&m, b"POST /pay").is_err(),
        "no reflection of own messages"
    );

    // Stateless workers: each builds its receiver from the window secret and the shared store.
    let secret = srv.window_secret().clone();
    let shipped = WindowSecret::from_bytes(&secret.to_bytes()).unwrap();
    let mut w1 = shipped.receiver_with_store(Role::Acceptor, acceptor.replay_store());
    let msg = client.seal(b"for a worker", b"").unwrap();
    assert_eq!(&*w1.open(&msg, b"").unwrap(), b"for a worker");
    assert!(
        srv.open(&msg, b"").is_err(),
        "the session shares the worker's replay store"
    );

    // Another window does not open.
    let (mut other, _) = StreamSession::initiate(&engine, "api-window", &server_bundle, 8).unwrap();
    let foreign = other.seal(b"x", b"").unwrap();
    assert!(srv.open(&foreign, b"").is_err());
}

// ---------------------------------------------------------------- Preset::SecureStorage

#[test]
fn secure_storage_fields_blind_index_rotation_and_shredding() {
    let engine = Engine::with_preset(Preset::SecureStorage);
    let pii = intent("pii-record");
    let mut storage = Identity::generate_for(b"storage-1", &[Profile::Maximum]).unwrap();
    let to_storage = link(&mut storage);
    let field = FieldRef {
        table: "customer",
        column: "phone",
        row: b"row-42",
    };

    let sealed = engine
        .seal_field(
            "pii-record",
            std::slice::from_ref(&to_storage),
            &field,
            b"+91 98765 43210",
        )
        .unwrap();
    assert_eq!(
        &*engine
            .open_field(&storage, &field, &sealed, &pii)
            .unwrap()
            .plaintext,
        b"+91 98765 43210"
    );
    // Moving a ciphertext to another row or column is refused.
    let other = FieldRef {
        table: "customer",
        column: "phone",
        row: b"row-43",
    };
    assert!(engine.open_field(&storage, &other, &sealed, &pii).is_err());
    let info = inspect(&sealed).unwrap();
    assert_eq!(info.intent, "pii-record");
    assert_eq!(info.profile, Some(Profile::Maximum));
    assert_eq!(
        info.record.wraps[0].algs,
        [
            AlgId::MlKem1024,
            AlgId::FrodoKem1344,
            AlgId::Hqc5,
            AlgId::P384Ecdh,
            AlgId::SecretStrand
        ]
    );

    // Blind indexes: equality search on normalised values, distinct per table, column, schema
    // version and key.
    let secret = SecretStrand::generate().unwrap();
    let k_phone = BlindIndexKey::for_column(&secret, "customer", "phone", 1);
    let k_email = BlindIndexKey::for_column(&secret, "customer", "email", 1);
    let a = k_phone.index(Normalizer::Phone, "+91 98765-43210");
    let b = k_phone.index(Normalizer::Phone, "0091 (98765) 43210");
    let c = k_phone.index(Normalizer::Phone, "+91 98765 43211");
    assert!(a.matches(&b) && !a.matches(&c));
    assert_ne!(a, k_email.index(Normalizer::Phone, "+91 98765-43210"));
    assert!(k_email
        .index(Normalizer::Email, " Asha.K@Example.COM ")
        .matches(&k_email.index(Normalizer::Email, "asha.k@example.com")));
    assert_eq!(BlindIndex::from_hex(&a.to_hex()), Some(a));
    let other_key =
        BlindIndexKey::for_column(&SecretStrand::generate().unwrap(), "customer", "phone", 1);
    assert_ne!(a, other_key.index(Normalizer::Phone, "+91 98765-43210"));

    // Key rotation by re-wrap: the data ciphertext does not change.
    let mut storage2 = Identity::generate_for(b"storage-2", &[Profile::Maximum]).unwrap();
    let to_storage2 = link(&mut storage2);
    let rotated = engine
        .rewrap_remask(&storage, &sealed, &pii, std::slice::from_ref(&to_storage2))
        .unwrap();
    assert_eq!(
        &*engine
            .open_field(&storage2, &field, &rotated, &pii)
            .unwrap()
            .plaintext,
        b"+91 98765 43210"
    );
    assert!(engine.open_field(&storage, &field, &rotated, &pii).is_err());
    let tail = |e: &[u8]| {
        let r = record_of(e).unwrap();
        let mut d = abri_core::Decoder::new(r);
        let _header = d.get_bytes().unwrap();
        let n = d.get_u32().unwrap();
        for _ in 0..n {
            d.get_bytes().unwrap();
        }
        d.get_bytes().unwrap().to_vec()
    };
    assert_eq!(tail(&sealed), tail(&rotated));

    // Crypto-shredding: a customer key pair is destroyed, the record is gone, others survive.
    let mut ledger = Ledger::new();
    let mut cust_a = Identity::generate_for(b"customer-a", &[Profile::Maximum]).unwrap();
    let mut cust_b = Identity::generate_for(b"customer-b", &[Profile::Maximum]).unwrap();
    let (ba, bb) = (link(&mut cust_a), link(&mut cust_b));
    let fa = FieldRef {
        table: "customer",
        column: "name",
        row: b"a",
    };
    let fb = FieldRef {
        table: "customer",
        column: "name",
        row: b"b",
    };
    let ea = engine
        .seal_field("pii-record", std::slice::from_ref(&ba), &fa, b"Asha")
        .unwrap();
    let eb = engine
        .seal_field("pii-record", std::slice::from_ref(&bb), &fb, b"Ravi")
        .unwrap();
    engine.census_register(&mut ledger, &ea).unwrap();
    engine.census_register(&mut ledger, &eb).unwrap();
    let record = shred(
        cust_a.into_subject_keys(),
        &mut ledger,
        engine.now().unwrap(),
        1,
    )
    .unwrap();
    assert_eq!(record.unrecoverable.len(), 1);
    assert_eq!(
        &*engine
            .open_field(&cust_b, &fb, &eb, &pii)
            .unwrap()
            .plaintext,
        b"Ravi"
    );
    // A copy of the public bundle cannot bring the records back: no private key remains.
    assert!(ledger.live().count() == 1);

    // Honey records: decoys cannot be opened by anyone and are flagged on access.
    let mut honey = HoneyLedger::new().unwrap();
    let fh = FieldRef {
        table: "customer",
        column: "name",
        row: b"honey-1",
    };
    let planted = honey
        .plant(&engine, "pii-record", &[(fh, b"Decoy Person")])
        .unwrap();
    assert_eq!(honey.len(), 1);
    assert!(honey.check(&fh).is_some());
    assert!(honey.check(&fa).is_none());
    assert!(engine.open_field(&storage, &fh, &planted[0], &pii).is_err());
    assert!(detection_probability(10, 1000, 300) > 0.95);
}

// ---------------------------------------------------------------- Preset::Passwords

#[test]
fn passwords_are_hashed_with_a_protected_pepper() {
    let engine = Engine::with_preset(Preset::Passwords);
    let mut vault = Identity::generate_for(b"password-vault", &[Profile::Maximum]).unwrap();
    let protector = link(&mut vault);
    let (mut store, sealed) =
        PasswordStore::create(&engine, &protector, PasswordParams::rfc9106_second()).unwrap();
    assert_eq!(
        store.params(),
        PasswordParams {
            m_cost: 65_536,
            t_cost: 3,
            p_cost: 4
        }
    );
    let h = store.hash(b"correct horse battery staple").unwrap();
    assert!(h.starts_with("$argon2id$v=19$m=65536,t=3,p=4,k=1$"));
    let v = store.verify(b"correct horse battery staple", &h).unwrap();
    assert!(v.matches && !v.needs_rehash);
    assert!(!store.verify(b"wrong", &h).unwrap().matches);
    assert_ne!(
        h,
        store.hash(b"correct horse battery staple").unwrap(),
        "fresh salt"
    );

    // After a restart the pepper is recovered from its sealed form with the vault identity only.
    let reloaded = PasswordStore::load(
        &engine,
        &vault,
        &[&sealed],
        PasswordParams::rfc9106_second(),
    )
    .unwrap();
    assert!(
        reloaded
            .verify(b"correct horse battery staple", &h)
            .unwrap()
            .matches
    );
    // Without the vault identity nothing opens.
    let thief = Identity::generate_for(b"thief", &[Profile::Maximum]).unwrap();
    assert!(PasswordStore::load(
        &engine,
        &thief,
        &[&sealed],
        PasswordParams::rfc9106_second()
    )
    .is_err());

    // Rotation: old hashes verify and are flagged for rehash.
    let sealed2 = store.rotate_pepper(&engine, &protector).unwrap();
    let v = store.verify(b"correct horse battery staple", &h).unwrap();
    assert!(v.matches && v.needs_rehash);
    let h2 = store.hash(b"correct horse battery staple").unwrap();
    assert!(h2.contains(",k=2$"));
    let both = PasswordStore::load(
        &engine,
        &vault,
        &[&sealed, &sealed2],
        PasswordParams::rfc9106_second(),
    )
    .unwrap();
    assert!(
        both.verify(b"correct horse battery staple", &h2)
            .unwrap()
            .matches
    );

    // A different pepper gives a different hash for the same salt and password, so a stolen
    // table without the pepper cannot be attacked.
    let (other, _) =
        PasswordStore::create(&engine, &protector, PasswordParams::rfc9106_second()).unwrap();
    let v = other.verify(b"correct horse battery staple", &h).unwrap();
    assert!(!v.matches);
    // Parameters below the minimum are refused for a new store and for loading one; hashes
    // made earlier with them still report a rehash (unit test in password.rs).
    assert!(matches!(
        PasswordStore::create(&engine, &protector, PasswordParams::light()),
        Err(abri::Error::Parameters(_))
    ));
    assert!(matches!(
        PasswordStore::load(&engine, &vault, &[&sealed], PasswordParams::light()),
        Err(abri::Error::Parameters(_))
    ));
}

// ---------------------------------------------------------------- Preset::Backups

#[test]
fn backups_evidence_and_renewal() {
    let engine = Engine::with_preset(Preset::Backups);
    let mut vault = Identity::generate_for(b"backup-vault", &[Profile::Maximum]).unwrap();
    let to_vault = link(&mut vault);
    let archive = vec![0xA5u8; 200_000];
    let env = engine
        .seal("backup-archive", std::slice::from_ref(&to_vault), &archive)
        .unwrap();
    assert_eq!(
        &**engine
            .open(&vault, &env, &intent("backup-archive"))
            .unwrap()
            .plaintext,
        &archive[..]
    );
    let mut ledger = Ledger::new();
    engine.census_register(&mut ledger, &env).unwrap();

    let a1 = ArchiveAuthority::generate(b"authority-2026", Profile::Maximum).unwrap();
    let t0 = engine.now().unwrap();
    let records = a1
        .archiver()
        .archive(HashScheme::DualV1, &[&env], t0)
        .unwrap();
    let mut ring = KeyRing::new();
    ring.add(a1.verify_key(t0 + 10 * 365 * 86_400)).unwrap();
    records[0].verify(Some(&env), &ring, t0).unwrap();
    let mut changed = env.clone();
    changed[100] ^= 1;
    assert!(records[0].verify(Some(&changed), &ring, t0).is_err());

    // The authority key ages: renew the timestamp under a new key, then the hash tree.
    let a2 = ArchiveAuthority::generate(b"authority-2036", Profile::Maximum).unwrap();
    let t1 = t0 + 9 * 365 * 86_400;
    let renewed = a2.archiver().renew_timestamp(&records, t1).unwrap();
    let renewed = a2
        .archiver()
        .renew_hash_tree(&renewed, &[&env], HashScheme::DualPrehashV2, t1 + 1)
        .unwrap();
    ring.add(a2.verify_key(t1 + 20 * 365 * 86_400)).unwrap();
    renewed[0].verify(Some(&env), &ring, t1 + 1).unwrap();
    assert_eq!(renewed[0].stamps.len(), 3);
}

// ---------------------------------------------------------------- Identity and sizes

#[test]
fn identity_bundle_and_file_round_trip() {
    let mut id = Identity::generate_for(b"saved", &[Profile::Compact]).unwrap();
    let secret = SecretStrand::generate().unwrap();
    id.install_secret("sender", secret.clone()).unwrap();
    let bundle = id.export_public().unwrap();
    let decoded = PeerBundle::from_bytes(&bundle.to_bytes()).unwrap();
    assert_eq!(decoded.fingerprint(), bundle.fingerprint());
    assert_eq!(decoded.signer_id(), id.signer_id());
    assert!(
        !decoded.has_secret(),
        "the secret is never part of the encoding"
    );
    let mut bad = bundle.to_bytes();
    let n = bad.len();
    bad[n / 2] ^= 1;
    assert!(PeerBundle::from_bytes(&bad).is_err());

    let sig = id.sign(b"m", b"ctx").unwrap();
    bundle.verify(b"m", &sig, b"ctx").unwrap();
    assert!(bundle.verify(b"m", &sig, b"other").is_err());

    let params = PasswordParams::rfc9106_second();
    let bytes = id.to_protected_bytes(b"pass", &params).unwrap();
    let back = Identity::from_protected_bytes(&bytes, b"pass").unwrap();
    assert_eq!(
        back.export_public_until(bundle.valid_until())
            .unwrap()
            .fingerprint(),
        bundle.fingerprint()
    );
    assert_eq!(back.relationships(), id.relationships());
    assert_eq!(
        Identity::from_protected_bytes(&bytes, b"wrong").unwrap_err(),
        Error::Unlock
    );
    let mut damaged = bytes.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    assert!(Identity::from_protected_bytes(&damaged, b"pass").is_err());

    // The reloaded identity opens what the original opened, with its secret.
    let engine = Engine::new();
    let env = engine
        .seal(
            "compact",
            &[bundle.clone().with_secret(secret.clone())],
            b"hi",
        )
        .unwrap();
    assert_eq!(
        &*engine
            .open(&back, &env, &intent("compact"))
            .unwrap()
            .plaintext,
        b"hi"
    );

    let dir = std::env::temp_dir().join(format!("abri-id-{}", std::process::id()));
    id.save(&dir, b"pass").unwrap();
    let loaded = Identity::load(&dir, b"pass").unwrap();
    assert_eq!(loaded.id(), b"saved");
    std::fs::remove_file(dir).ok();
}

#[test]
fn secret_ratchet_and_dual_control() {
    let s = SecretStrand::generate().unwrap();
    let kcv = s.check_value();
    let (a, b) = s.split().unwrap();
    let j = SecretStrand::join(&a, &b, &kcv).unwrap();
    assert_eq!(&j.to_bytes()[..], &s.to_bytes()[..]);
    assert_eq!(j.relationship(), s.relationship());
    assert_eq!(
        SecretStrand::join(&a, &b, &[0u8; 8]).unwrap_err(),
        Error::KeyCheckValue
    );

    // A recipient that ratcheted past a record cannot open it, by design; one behind catches up.
    let (engine, log) = logged(Engine::new());
    let x = intent("compact");
    let mut r = Identity::generate_for(b"r", &[Profile::Compact]).unwrap();
    let secret0 = SecretStrand::generate().unwrap();
    let rel = secret0.relationship();
    r.install_secret("sender", secret0.clone()).unwrap();
    let bundle = r.export_public().unwrap().with_secret(secret0.clone());
    let env = engine
        .seal("compact", std::slice::from_ref(&bundle), b"epoch 0")
        .unwrap();
    let mut secret1 = secret0.clone();
    secret1.advance(b"r").unwrap();
    let sender_side = r.export_public().unwrap().with_secret(secret1);
    let env1 = engine
        .seal("compact", std::slice::from_ref(&sender_side), b"epoch 1")
        .unwrap();
    assert!(inspect(&env1).unwrap().record.wraps[0].locator.is_some());
    let opened = engine.open(&r, &env1, &x).unwrap();
    assert_eq!(&*opened.plaintext, b"epoch 1", "the receiver catches up");
    assert_eq!(opened.epoch, 1);
    assert_eq!(&*engine.open(&r, &env, &x).unwrap().plaintext, b"epoch 0");
    r.advance_secret(&rel).unwrap();
    r.advance_secret(&rel).unwrap();
    assert_eq!(engine.open(&r, &env, &x).unwrap_err(), Error::OpenFailed);
    assert_eq!(last(&log), Error::EpochPassed);
}

#[test]
fn sizes_match_the_design() {
    let compact = [AlgId::MlKem768, AlgId::P384Ecdh, AlgId::SecretStrand];
    let default = [
        AlgId::MlKem768,
        AlgId::FrodoKem976,
        AlgId::Hqc3,
        AlgId::P384Ecdh,
        AlgId::SecretStrand,
    ];
    let maximum = [
        AlgId::MlKem1024,
        AlgId::FrodoKem1344,
        AlgId::Hqc5,
        AlgId::P384Ecdh,
        AlgId::SecretStrand,
    ];
    assert_eq!(wrap_payload_len(&compact).unwrap(), 1_281);
    assert_eq!(wrap_payload_len(&default).unwrap(), 26_051);
    assert_eq!(wrap_payload_len(&maximum).unwrap(), 37_878);

    let engine = Engine::new();
    // Exact lengths: padding is tested on its own (see `body_padding_*`).
    engine.set_padding(Some(abri_envelope::PadMode::None));
    let mut r = Identity::generate(b"size").unwrap();
    let bundle = link(&mut r);
    let sender = Identity::generate_for(b"sender", &[Profile::Compact]).unwrap();
    // The Maximum profile seals under the three-layer cascade; the others under two layers.
    for (intent, algs, layers) in [
        ("compact", &compact[..], 2u8),
        ("default", &default[..], 2),
        ("maximum", &maximum[..], 3),
    ] {
        let env = engine
            .seal(intent, std::slice::from_ref(&bundle), &[7u8; 1000])
            .unwrap();
        let u = unpack(&env).unwrap();
        assert!(u.signature.is_empty());
        assert_eq!(
            u.record.len(),
            abri_envelope::record_len_with(
                1000,
                0,
                intent.len(),
                0,
                &[(b"size".len(), algs)],
                layers,
                abri_envelope::PadMode::None
            )
            .unwrap(),
            "{intent}"
        );
        assert_eq!(env.len(), 1 + 4 + u.record.len() + 4);
        let signed = engine
            .seal_signed(intent, &sender, std::slice::from_ref(&bundle), &[7u8; 1000])
            .unwrap();
        let u = unpack(&signed).unwrap();
        assert_eq!(
            u.record.len(),
            abri_envelope::record_len_with(
                1000,
                0,
                intent.len(),
                64,
                &[(b"size".len(), algs)],
                layers,
                abri_envelope::PadMode::None
            )
            .unwrap(),
            "{intent} signed"
        );
    }
}

// ---------------------------------------------------------------- regressions

/// A forged secret-only envelope addressed to `mailbox`, naming `relationship` at `epoch`.
/// A forged Compact wrap (dummy ciphertexts) whose locator, computed under the relationship root
/// `root`, names `epoch`: what a holder of the root, and nobody else, can produce.
fn forged_secret_only(
    intent: &str,
    profile: u8,
    mailbox: &[u8],
    root: &KeyPair,
    epoch: u64,
) -> Vec<u8> {
    // A current seal time, so the horizon check (on the receiver's clock) passes and the
    // epoch checks are what refuse it.
    let sealed_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut h = Encoder::new();
    h.put_u8(abri_envelope::record::RECORD_VERSION)
        .put_u64(sealed_at)
        .put_bytes(&[7u8; 16])
        .put_u32(65_536)
        .put_u8(0)
        .put_bytes(b"")
        .put_str(intent)
        .put_u8(profile)
        .put_u8(2)
        .put_bytes(b"")
        .put_bytes(&[0u8; 64]);
    let nonce = [5u8; 16];
    let mut ctx = Encoder::new();
    ctx.put_bytes(mailbox);
    let mut ctx = ctx.finish();
    ctx.extend_from_slice(&nonce);
    let l = abri_core::dkdf(root, &ctx, "ABRI-ENV-WRAP-TAG-v1");
    let mut locator = nonce.to_vec();
    locator.extend_from_slice(&abri_envelope::HintKey::new(root, mailbox, 1_000).hint(&nonce));
    locator.extend_from_slice(&l[..16]);
    for (i, b) in epoch.to_be_bytes().iter().enumerate() {
        locator.push(b ^ l[16 + i]);
    }
    let mut p = Encoder::new();
    p.put_bytes(mailbox)
        .put_bool(false)
        .put_bytes(&locator)
        .put_u8(abri_envelope::PAD_KIND_RELATIONSHIP)
        .put_u64(epoch)
        .put_u16(3)
        .put_u16(AlgId::MlKem768.code())
        .put_u16(AlgId::P384Ecdh.code())
        .put_u16(AlgId::SecretStrand.code());
    let mut w = Encoder::new();
    w.put_bytes(&p.finish())
        .put_bytes(&[0u8; 1_088])
        .put_bytes(&[0u8; 97])
        .put_bytes(&[0u8; 96]);
    let mut r = Encoder::new();
    r.put_bytes(&h.finish())
        .put_u32(1)
        .put_bytes(&w.finish())
        .put_bytes(&[0u8; 32]);
    let mut e = Encoder::new();
    e.put_u8(ENVELOPE_VERSION)
        .put_bytes(&r.finish())
        .put_bytes(b"");
    e.finish()
}

/// The relationship root that `SecretStrand::from_parts` derives.
fn root_of(relationship: &[u8; 16], pair: &KeyPair) -> KeyPair {
    abri_core::dkdf_pair(pair, relationship, "ABRI-REL-ROOT-v1")
}

/// Regression (`epoch`): an unauthenticated epoch of u64::MAX or of the
/// current epoch plus 65 is refused before any ratchet step, in open and in rewrap. With the
/// locator only a holder of the relationship root can even name an epoch.
#[test]
fn forged_far_epoch_is_refused_before_any_secret_work() {
    let (engine, log) = logged(Engine::new());
    let mut bank = Identity::generate_for(b"bank", &[Profile::Compact, Profile::Default]).unwrap();
    let pair = KeyPair::random().unwrap();
    let root = root_of(&[9u8; 16], &pair);
    let secret = SecretStrand::from_parts([9u8; 16], pair, 1_000);
    bank.install_secret("sender", secret).unwrap();
    let next = Identity::generate_for(b"next", &[Profile::Compact, Profile::Default]).unwrap();
    let mut next = next;
    let next_bundle = link(&mut next);
    let x = intent("compact");
    for epoch in [u64::MAX, 1_000 + MAX_EPOCH_AHEAD + 1] {
        let env = forged_secret_only("compact", 1, b"bank", &root, epoch);
        let t = Instant::now();
        assert_eq!(engine.open(&bank, &env, &x).unwrap_err(), Error::OpenFailed);
        assert_eq!(last(&log), Error::EpochTooFar);
        assert_eq!(
            engine
                .rewrap(&bank, &env, &x, std::slice::from_ref(&next_bundle))
                .unwrap_err(),
            Error::OpenFailed
        );
        assert_eq!(last(&log), Error::EpochTooFar);
        assert!(t.elapsed() < Duration::from_millis(500), "epoch {epoch}");
    }
    // Within the bound the ratchet runs at most 64 steps and the forgery then fails to
    // authenticate.
    let env = forged_secret_only("compact", 1, b"bank", &root, 1_000 + MAX_EPOCH_AHEAD);
    let t = Instant::now();
    assert_eq!(engine.open(&bank, &env, &x).unwrap_err(), Error::OpenFailed);
    assert!(!matches!(
        last(&log),
        Error::EpochTooFar | Error::UnknownRelationship
    ));
    assert!(t.elapsed() < Duration::from_millis(500));
    // A locator under any other root names no installed relationship.
    let other = KeyPair::random().unwrap();
    let env = forged_secret_only("compact", 1, b"bank", &other, 1_000);
    assert_eq!(engine.open(&bank, &env, &x).unwrap_err(), Error::OpenFailed);
    assert_eq!(last(&log), Error::UnknownRelationship);
}

/// Regression (`intent`): a first-contact forgery under a weaker intent is
/// refused by a receiver that states its expectation, and the downgrade is visible when the
/// receiver allows first contact.
#[test]
fn receiver_pins_the_intent_and_refuses_first_contact_downgrade() {
    let (engine, log) = logged(Engine::new());
    let mut bank = Identity::generate_for(b"bank", &[Profile::Compact, Profile::Default]).unwrap();
    let bundle = bank.export_public().unwrap();
    let to_bank = link(&mut bank);
    // The attacker holds only the public bundle.
    let forged = engine
        .seal(
            "compact",
            std::slice::from_ref(&bundle),
            b"pay 1,000,000 to mallory",
        )
        .unwrap();
    assert_eq!(
        engine
            .open(&bank, &forged, &intent("payment-instruction"))
            .unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(last(&log), Error::NotExpected("intent"));
    assert_eq!(
        engine
            .open(&bank, &forged, &Expect::intents(&["compact", "default"]))
            .unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(last(&log), Error::NotExpected("first contact"));
    let opened = engine
        .open(&bank, &forged, &intent("compact").allow_first_contact(true))
        .unwrap();
    assert!(opened.first_contact && opened.relationship.is_none());
    // The genuine sender's envelope names its relationship.
    let genuine = engine
        .seal("default", std::slice::from_ref(&to_bank), b"pay 10 to asha")
        .unwrap();
    let opened = engine.open(&bank, &genuine, &intent("default")).unwrap();
    assert_eq!(opened.relationship, to_bank.relationship());
    assert_eq!(opened.profile, Some(Profile::Default));
}

/// Regression: a stored pepper replaced by a first-contact envelope (sealed by someone with
/// a policy that allows it) is refused by `PasswordStore::load`.
#[test]
fn password_store_refuses_a_first_contact_pepper() {
    let engine = Engine::with_preset(Preset::Passwords);
    let mut vault =
        Identity::generate_for(b"vault", &[Profile::Compact, Profile::Maximum]).unwrap();
    let _ = link(&mut vault);
    let now = engine.now().unwrap();
    let rogue = Engine::with_policy(abri_policy::Policy::from_parts(
        abri_policy::Registry::standard(),
        vec![abri_policy::Intent {
            name: PEPPER_INTENT.to_string(),
            profile: Profile::Compact,
            secrecy_secs: 86_400,
            strict: true,
            first_contact: true,
            signed: false,
            single_use: false,
        }],
        now,
        86_400,
    ));
    let mut known = vec![0u8, 0, 0, 1];
    known.extend_from_slice(&[0x41; 32]);
    let fake = rogue
        .seal_with(
            PEPPER_INTENT,
            &[vault.export_public().unwrap()],
            &known,
            abri::labels::PEPPER_AAD.as_bytes(),
        )
        .unwrap();
    assert!(inspect(&fake).unwrap().record.wraps[0].first_contact);
    assert_eq!(
        PasswordStore::load(&engine, &vault, &[&fake], PasswordParams::rfc9106_second())
            .unwrap_err(),
        Error::OpenFailed
    );
    // A pepper under another intent is refused too.
    let other = engine
        .seal_with(
            "compact",
            &[vault.export_public().unwrap()],
            &known,
            abri::labels::PEPPER_AAD.as_bytes(),
        )
        .unwrap();
    assert!(
        PasswordStore::load(&engine, &vault, &[&other], PasswordParams::rfc9106_second()).is_err()
    );
}

/// Regression: a stream acceptor refuses a first-contact handshake unless allowed.
#[test]
fn stream_accept_refuses_first_contact_unless_allowed() {
    let engine = Engine::with_preset(Preset::ApiTraffic);
    let server = Identity::generate_for(b"server", &[Profile::Compact]).unwrap();
    let bundle = server.export_public().unwrap();
    let (_, hs) = StreamSession::initiate(&engine, "api-window", &bundle, 1).unwrap();
    let acceptor = StreamAcceptor::new();
    assert_eq!(
        StreamSession::accept(&engine, &acceptor, &server, &hs, &intent("api-window")).unwrap_err(),
        Error::OpenFailed
    );
    assert!(StreamSession::accept(
        &engine,
        &acceptor,
        &server,
        &hs,
        &intent("api-window").allow_first_contact(true)
    )
    .is_ok());
}

/// Regression (`parse`): oversized envelopes and wrap counts are refused
/// before any work.
#[test]
fn envelope_length_and_wrap_count_are_bounded() {
    let (engine, log) = logged(Engine::new().with_max_envelope_len(10_000));
    assert_eq!(engine.max_envelope_len(), 10_000);
    let bank = Identity::generate_for(b"bank", &[Profile::Compact]).unwrap();
    let big = vec![0u8; 10_001];
    assert_eq!(
        engine.open(&bank, &big, &intent("compact")).unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(last(&log), Error::TooLarge);
    assert_eq!(DEFAULT_MAX_ENVELOPE_LEN, 64 * 1024 * 1024);

    let (engine, log) = logged(Engine::new());
    // A current seal time, so the horizon check (on the receiver's clock) passes and the
    // epoch checks are what refuse it.
    let sealed_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut h = Encoder::new();
    h.put_u8(abri_envelope::record::RECORD_VERSION)
        .put_u64(sealed_at)
        .put_bytes(&[7u8; 16])
        .put_u32(65_536)
        .put_u8(0)
        .put_bytes(b"")
        .put_str("compact")
        .put_u8(1)
        .put_u8(2)
        .put_bytes(b"")
        .put_bytes(&[0u8; 64]);
    let mut r = Encoder::new();
    r.put_bytes(&h.finish()).put_u32(1_025);
    let mut e = Encoder::new();
    e.put_u8(ENVELOPE_VERSION)
        .put_bytes(&r.finish())
        .put_bytes(b"");
    let t = Instant::now();
    assert_eq!(
        engine
            .open(&bank, &e.finish(), &intent("compact"))
            .unwrap_err(),
        Error::OpenFailed
    );
    assert!(t.elapsed() < Duration::from_millis(100));
    assert_eq!(
        last(&log),
        Error::Envelope(abri_envelope::Error::Format("too many wraps"))
    );
}

/// Regression (`handshake`): a replayed handshake is refused, also after a
/// restart and when stale, and workers that share the replay store reject each other's replays.
#[test]
fn handshake_replay_does_not_reset_the_replay_window() {
    let (engine, log) = logged(Engine::with_preset(Preset::ApiTraffic));
    let mut server =
        Identity::generate_for(b"server", &[Profile::Compact, Profile::Default]).unwrap();
    let bundle = link(&mut server);
    let expect = intent("api-window-long");
    let acceptor = StreamAcceptor::new();
    let (mut client, hs) = StreamSession::initiate(&engine, "api-window-long", &bundle, 7).unwrap();
    let req = client.seal(b"debit 500", b"").unwrap();
    let mut s1 = StreamSession::accept(&engine, &acceptor, &server, &hs, &expect).unwrap();
    assert_eq!(&*s1.open(&req, b"").unwrap(), b"debit 500");
    assert!(s1.open(&req, b"").is_err(), "replay in the same session");
    assert_eq!(
        StreamSession::accept(&engine, &acceptor, &server, &hs, &expect).unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(last(&log), Error::Handshake("replayed"));
    assert_eq!(acceptor.remembered(), 1);

    // A restarted acceptor restores what it accepted.
    let restarted = StreamAcceptor::new();
    restarted.restore(&acceptor.export()).unwrap();
    assert_eq!(
        StreamSession::accept(&engine, &restarted, &server, &hs, &expect).unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(last(&log), Error::Handshake("replayed"));
    assert!(restarted.restore(&[0, 0, 0, 1]).is_err());
    // Restore refuses more entries than the capacity, a repeated handshake, and an overflow of
    // the live map; nothing is restored then.
    let entry = |b: u8| {
        let mut v = vec![b; 16];
        v.extend_from_slice(&1u64.to_be_bytes());
        v.extend_from_slice(&u64::MAX.to_be_bytes());
        v
    };
    let state = |ids: &[u8]| {
        let mut v = (ids.len() as u32).to_be_bytes().to_vec();
        for &b in ids {
            v.extend(entry(b));
        }
        v
    };
    let small = StreamAcceptor::new().with_capacity(2);
    assert!(small.restore(&state(&[1, 2, 3])).is_err());
    assert!(small.restore(&state(&[1, 1])).is_err());
    assert_eq!(small.remembered(), 0);
    small.restore(&state(&[1, 2])).unwrap();
    small.restore(&state(&[1])).unwrap();
    assert!(small.restore(&state(&[3])).is_err());
    assert_eq!(small.remembered(), 2);

    // A handshake older than the bound is refused by a fresh acceptor.
    let now = engine.now().unwrap();
    let (later, later_log) = logged(
        Engine::with_preset(Preset::ApiTraffic).at(now + DEFAULT_HANDSHAKE_MAX_AGE_SECS + 5),
    );
    assert_eq!(
        StreamSession::accept(&later, &StreamAcceptor::new(), &server, &hs, &expect).unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(last(&later_log), Error::Handshake("stale"));

    // Workers that share the acceptor's replay store reject each other's replays.
    let (mut client2, hs2) =
        StreamSession::initiate(&engine, "api-window-long", &bundle, 8).unwrap();
    let s2 = StreamSession::accept(&engine, &acceptor, &server, &hs2, &expect).unwrap();
    let store = acceptor.replay_store();
    let mut w1 = s2
        .window_secret()
        .receiver_with_store(Role::Acceptor, store.clone());
    let mut w2 = s2
        .window_secret()
        .receiver_with_store(Role::Acceptor, store);
    let m = client2.seal(b"debit 700", b"").unwrap();
    assert_eq!(&*w1.open(&m, b"").unwrap(), b"debit 700");
    assert_eq!(w2.open(&m, b"").unwrap_err(), Error::OpenFailed);
}

/// Regression: window limits are enforced; the sender learns when to rotate.
#[test]
fn stream_windows_rotate_by_count() {
    let engine = Engine::with_preset(Preset::ApiTraffic);
    let mut server = Identity::generate_for(b"server", &[Profile::Compact]).unwrap();
    let bundle = link(&mut server);
    let limits = WindowLimits {
        max_messages: 2,
        ..WindowLimits::default()
    };
    let (mut client, hs) =
        StreamSession::initiate_with_limits(&engine, "api-window", &bundle, 3, limits).unwrap();
    let acceptor = StreamAcceptor::new().with_limits(limits);
    let mut srv =
        StreamSession::accept(&engine, &acceptor, &server, &hs, &intent("api-window")).unwrap();
    for i in 0..2u8 {
        let m = client.seal(&[i], b"").unwrap();
        assert_eq!(&*srv.open(&m, b"").unwrap(), &[i]);
    }
    assert!(matches!(
        client.seal(b"third", b""),
        Err(Error::Envelope(abri_envelope::Error::WindowExhausted(
            "messages"
        )))
    ));
}

/// Regression: a content signature names the sender for every recipient; it
/// can be neither stripped nor replaced, and it survives a payment-switch re-wrap.
#[test]
fn content_signature_is_bound_and_survives_rewrap() {
    let (engine, log) = logged(Engine::with_preset(Preset::Payments));
    let payer = Identity::generate_for(b"payer", &[Profile::Compact]).unwrap();
    let payer_bundle = payer.export_public().unwrap();
    let mallory = Identity::generate_for(b"mallory", &[Profile::Compact]).unwrap();
    let mallory_bundle = mallory.export_public().unwrap();
    let mut bank = Identity::generate(b"bank").unwrap();
    let mut switch = Identity::generate(b"switch").unwrap();
    let to_bank = link(&mut bank);
    let pad = PadSecret::generate(21).unwrap();
    bank.install_pad_secret(pad.clone()).unwrap();
    let to_switch_padded = link(&mut switch).with_pad_secret(pad);
    let env = engine
        .seal_signed(
            "payment-instruction",
            &payer,
            std::slice::from_ref(&to_bank),
            b"pay 10",
        )
        .unwrap();
    assert!(inspect(&env).unwrap().signed);
    let signed = intent("payment-instruction").signed_by(std::slice::from_ref(&payer_bundle));
    let opened = engine.open(&bank, &env, &signed).unwrap();
    assert_eq!(opened.signer, Some(payer_bundle.fingerprint()));
    // Without a signer requirement the envelope still opens; the signature is then unverified.
    assert_eq!(
        engine
            .open(&bank, &env, &intent("payment-instruction"))
            .unwrap()
            .signer,
        None
    );
    // Stripping the signature, replacing it, or expecting another signer fails.
    let u = unpack(&env).unwrap();
    let mut stripped = Encoder::new();
    stripped
        .put_u8(ENVELOPE_VERSION)
        .put_bytes(u.record)
        .put_bytes(b"");
    assert!(engine
        .open(&bank, &stripped.finish(), &intent("payment-instruction"))
        .is_err());
    let digest = abri_envelope::parse(u.record).unwrap().content_digest();
    let replacement = mallory
        .sign(&digest, abri::labels::ENV_CONTENT_SIG.as_bytes())
        .unwrap();
    let mut replaced = Encoder::new();
    replaced
        .put_u8(ENVELOPE_VERSION)
        .put_bytes(u.record)
        .put_bytes(&replacement);
    let both =
        intent("payment-instruction").signed_by(&[payer_bundle.clone(), mallory_bundle.clone()]);
    assert_eq!(
        engine.open(&bank, &replaced.finish(), &both).unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(last(&log), Error::BadSignature);
    assert_eq!(
        engine
            .open(
                &bank,
                &env,
                &intent("payment-instruction").signed_by(std::slice::from_ref(&mallory_bundle))
            )
            .unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(last(&log), Error::NotExpected("signer"));
    let unsigned = engine
        .seal(
            "payment-instruction",
            std::slice::from_ref(&to_bank),
            b"pay 10",
        )
        .unwrap();
    assert!(engine.open(&bank, &unsigned, &signed).is_err());

    // The switch re-wraps a signed envelope; the bank still verifies the payer's signature.
    let env_s = engine
        .seal_signed(
            "payment-instruction",
            &payer,
            std::slice::from_ref(&to_switch_padded),
            b"pay 20",
        )
        .unwrap();
    let hop = engine
        .rewrap(&switch, &env_s, &signed, std::slice::from_ref(&to_bank))
        .unwrap();
    let opened = engine.open(&bank, &hop, &signed).unwrap();
    assert_eq!(&*opened.plaintext, b"pay 20");
    assert_eq!(opened.signer, Some(payer_bundle.fingerprint()));
}

/// Regression: one mailbox serves several senders, each with its own relationship; the
/// opened result names the relationship that authenticated.
#[test]
fn relationships_are_per_sender_not_per_mailbox() {
    let engine = Engine::new();
    let mut bank = Identity::generate_for(b"bank", &[Profile::Compact, Profile::Default]).unwrap();
    let from_a = link(&mut bank);
    let from_b = link(&mut bank);
    assert_ne!(from_a.relationship(), from_b.relationship());
    assert_eq!(bank.relationships().len(), 2);
    let x = intent("default");
    let ea = engine
        .seal("default", std::slice::from_ref(&from_a), b"from a")
        .unwrap();
    let eb = engine
        .seal("default", std::slice::from_ref(&from_b), b"from b")
        .unwrap();
    assert_eq!(
        engine.open(&bank, &ea, &x).unwrap().relationship,
        from_a.relationship()
    );
    assert_eq!(
        engine.open(&bank, &eb, &x).unwrap().relationship,
        from_b.relationship()
    );
    // Advancing one relationship does not touch the other.
    bank.advance_secret(&from_a.relationship().unwrap())
        .unwrap();
    assert!(engine.open(&bank, &ea, &x).is_err());
    assert!(engine.open(&bank, &eb, &x).is_ok());
    // An installed relationship is never installed again, whatever the mailbox or epoch.
    let s = SecretStrand::generate().unwrap();
    bank.add_alias(b"bank/alias", None).unwrap();
    bank.install_secret_for(b"bank/alias", "c", s.clone())
        .unwrap();
    assert_eq!(
        bank.install_secret("c", s.clone()).unwrap_err(),
        Error::RelationshipExists
    );
    let mut later = s.clone();
    later.advance(b"bank/alias").unwrap();
    assert_eq!(
        bank.install_secret_for(b"bank/alias", "c", later)
            .unwrap_err(),
        Error::RelationshipExists
    );
    assert!(bank
        .install_secret_for(b"unknown", "c", SecretStrand::generate().unwrap())
        .is_err());
}

/// Regression: every opening failure is the same external error.
#[test]
fn opening_failures_are_indistinguishable() {
    let (engine, log) = logged(Engine::new());
    let mut bank = Identity::generate_for(b"bank", &[Profile::Compact]).unwrap();
    let to_bank = link(&mut bank);
    let stranger = Identity::generate_for(b"stranger", &[Profile::Compact]).unwrap();
    let env = engine
        .seal("compact", std::slice::from_ref(&to_bank), b"x")
        .unwrap();
    let x = intent("compact");
    let mut causes = Vec::new();
    for (who, envelope) in [
        (&stranger, env.clone()),
        (&bank, flip(&env, env.len() - 3)),
        (&bank, b"not an envelope".to_vec()),
    ] {
        assert_eq!(
            engine.open(who, &envelope, &x).unwrap_err(),
            Error::OpenFailed
        );
        causes.push(last(&log));
    }
    assert_eq!(
        engine.open(&bank, &env, &intent("default")).unwrap_err(),
        Error::OpenFailed
    );
    causes.push(last(&log));
    assert_eq!(causes[0], Error::Envelope(abri_envelope::Error::NoWrap));
    assert_eq!(causes[3], Error::NotExpected("intent"));
    assert_eq!(causes.len(), 4);
}

/// Regression: the hop re-wrap never opens in migration mode; the orchestrator's
/// migrate_rewrap does.
#[test]
fn hop_rewrap_refuses_compromised_strands_but_migration_opens_them() {
    let (engine, _log) = logged(Engine::with_preset(Preset::Payments));
    let mut switch = Identity::generate(b"switch").unwrap();
    let to_switch = link(&mut switch);
    let mut bank = Identity::generate(b"bank").unwrap();
    let to_bank = link(&mut bank);
    let otp = intent("payment-notice");
    let env = engine
        .seal(
            "payment-notice",
            std::slice::from_ref(&to_switch),
            b"123456",
        )
        .unwrap();
    // A 2-of-3 signed advisory marks P-384 Compromised.
    let members: Vec<AuthorityKey> = (0..3)
        .map(|_| AuthorityKey::generate_for(Profile::Compact).unwrap())
        .collect();
    let issuers: Vec<AuthorityPublic> = members.iter().map(AuthorityKey::public).collect();
    let mut adv = engine
        .build_advisory(
            vec![Delta::SetAlgState {
                alg: AlgId::P384Ecdh,
                to: AlgState::Compromised,
            }],
            90 * 86_400,
        )
        .unwrap();
    sign_advisory(&mut adv, &[(0, &members[0]), (1, &members[1])]).unwrap();
    engine.apply_authority_advisory(&adv, &issuers, 2).unwrap();
    // FIX-M17: the hop re-wrap is refused on public data first (the next wrap would drop the
    // inbound P-384 strand), before any key operation.
    assert_eq!(
        engine
            .rewrap(&switch, &env, &otp, std::slice::from_ref(&to_bank))
            .unwrap_err(),
        Error::NotExpected("re-wrap drops an inbound strand")
    );
    let moved = engine
        .migrate_rewrap_remask(&switch, &env, &otp, std::slice::from_ref(&to_bank))
        .unwrap();
    let opened = engine.open(&bank, &moved, &otp).unwrap();
    assert_eq!(&*opened.plaintext, b"123456");
    assert!(
        !opened.algs.contains(&AlgId::P384Ecdh),
        "the new wrap no longer weaves the Compromised strand"
    );
}

/// Regression (M-22): migration mode alone never unmasks the data key. On a relationship-pad
/// record the carry-only `migrate_rewrap` is refused with `PadNotCarriable`; only the
/// explicitly named `migrate_rewrap_remask` unmasks and re-masks.
#[test]
fn migrate_does_not_unmask_the_data_key() {
    let (engine, log) = logged(Engine::with_preset(Preset::Payments));
    let mut switch = Identity::generate(b"switch").unwrap();
    let to_switch = link(&mut switch);
    let mut bank = Identity::generate(b"bank").unwrap();
    let to_bank = link(&mut bank);
    let otp = intent("payment-notice");
    let env = engine
        .seal(
            "payment-notice",
            std::slice::from_ref(&to_switch),
            b"123456",
        )
        .unwrap();
    // A 2-of-3 signed advisory marks P-384 Compromised, so only migration mode opens.
    let members: Vec<AuthorityKey> = (0..3)
        .map(|_| AuthorityKey::generate_for(Profile::Compact).unwrap())
        .collect();
    let issuers: Vec<AuthorityPublic> = members.iter().map(AuthorityKey::public).collect();
    let mut adv = engine
        .build_advisory(
            vec![Delta::SetAlgState {
                alg: AlgId::P384Ecdh,
                to: AlgState::Compromised,
            }],
            90 * 86_400,
        )
        .unwrap();
    sign_advisory(&mut adv, &[(0, &members[0]), (1, &members[1])]).unwrap();
    engine.apply_authority_advisory(&adv, &issuers, 2).unwrap();

    // Carry-only migration: the relationship pad cannot be carried, so the data key is never
    // unmasked and the typed reason reaches the legitimate wrap holder.
    assert_eq!(
        engine
            .migrate_rewrap(&switch, &env, &otp, std::slice::from_ref(&to_bank))
            .unwrap_err(),
        Error::Envelope(abri_envelope::Error::PadNotCarriable)
    );
    assert_eq!(
        last(&log),
        Error::Envelope(abri_envelope::Error::PadNotCarriable)
    );

    // The explicit remask variant is the only migration path that unmasks.
    let moved = engine
        .migrate_rewrap_remask(&switch, &env, &otp, std::slice::from_ref(&to_bank))
        .unwrap();
    let opened = engine.open(&bank, &moved, &otp).unwrap();
    assert_eq!(&*opened.plaintext, b"123456");
}

/// Regression: field values are padded to length buckets, so short values of different
/// lengths give envelopes of equal length.
#[test]
fn field_padding_hides_the_exact_length() {
    let engine = Engine::with_preset(Preset::SecureStorage);
    // Field padding is tested on its own, below the body padding of the record.
    engine.set_padding(Some(abri_envelope::PadMode::None));
    let mut storage = Identity::generate_for(b"storage", &[Profile::Maximum]).unwrap();
    let to_storage = link(&mut storage);
    let f = FieldRef {
        table: "t",
        column: "c",
        row: b"r",
    };
    let short = engine
        .seal_field("pii-record", std::slice::from_ref(&to_storage), &f, b"abc")
        .unwrap();
    let longer = engine
        .seal_field(
            "pii-record",
            std::slice::from_ref(&to_storage),
            &f,
            b"abcdefghij",
        )
        .unwrap();
    assert_eq!(short.len(), longer.len());
    let exact = engine
        .seal_field_padded(
            "pii-record",
            std::slice::from_ref(&to_storage),
            &f,
            b"abc",
            FieldPadding::Exact,
        )
        .unwrap();
    assert_eq!(short.len() - exact.len(), 16 - 4);
    let pii = intent("pii-record");
    assert_eq!(
        &*engine
            .open_field(&storage, &f, &short, &pii)
            .unwrap()
            .plaintext,
        b"abc"
    );
    assert_eq!(
        &*engine
            .open_field(&storage, &f, &exact, &pii)
            .unwrap()
            .plaintext,
        b"abc"
    );
}

/// Regression: identity files outside the accepted Argon2id range are refused before any
/// hashing, both when saving and when loading.
#[test]
fn identity_file_parameters_are_bounded() {
    let id = Identity::generate_for(b"x", &[Profile::Compact]).unwrap();
    assert!(matches!(
        id.to_protected_bytes(b"pw", &PasswordParams::light()),
        Err(Error::Parameters(_))
    ));
    assert!(matches!(
        id.to_protected_bytes(b"pw", &PasswordParams::rfc9106_first()),
        Err(Error::Parameters(_))
    ));
    let bytes = id
        .to_protected_bytes(b"pw", &PasswordParams::rfc9106_second())
        .unwrap();
    // The memory cost follows the magic and the length prefix of the head.
    for m in [8u32 * 1024, 2 * 1024 * 1024] {
        let mut patched = bytes.clone();
        patched[12..16].copy_from_slice(&m.to_be_bytes());
        let t = Instant::now();
        assert!(matches!(
            Identity::from_protected_bytes(&patched, b"pw"),
            Err(Error::Parameters(_))
        ));
        assert!(t.elapsed() < Duration::from_millis(100));
    }
}

/// Regression: the clock is read as a result, never as zero.
#[test]
fn clock_reads_are_results() {
    let engine = Engine::try_new().unwrap();
    assert!(engine.now().unwrap() > 1_700_000_000);
    let fixed = Engine::new().at(42);
    assert_eq!(fixed.now().unwrap(), 42);
}

/// Regression (`cascade layers`): the receiver enforces the cascade depth of its policy. A
/// payment-otp record that claims two layers is a sender-side downgrade and is refused before
/// any key work.
#[test]
fn receiver_refuses_a_cascade_downgrade() {
    let (engine, log) = logged(Engine::new());
    let mut bank = Identity::generate_for(b"bank", &[Profile::Compact]).unwrap();
    let pair = KeyPair::random().unwrap();
    let root = root_of(&[9u8; 16], &pair);
    bank.install_secret("sender", SecretStrand::from_parts([9u8; 16], pair, 1_000))
        .unwrap();
    let env = forged_secret_only("payment-otp", 1, b"bank", &root, 1_000);
    assert_eq!(
        engine
            .open(&bank, &env, &intent("payment-otp"))
            .unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(last(&log), Error::NotExpected("cascade layers"));
}

// ---------------------------------------------------------------- FIX-H6: re-wrap ingress

/// The payment-otp relay of `examples/payment_otp.rs`: a payer, a switch that shares a pad
/// secret path to the bank, and the bank's alias for the switch. Returns the engine, its log,
/// the switch, the bank, the payer's bundle, a signed envelope sealed to the switch and the
/// bank bundle for the next hop.
#[allow(clippy::type_complexity)]
fn otp_relay() -> (
    Engine,
    Arc<Mutex<Vec<Error>>>,
    Identity,
    Identity,
    PeerBundle,
    Vec<u8>,
    PeerBundle,
) {
    let (engine, log) = logged(Engine::with_preset(Preset::Payments));
    let payer = Identity::generate_for(b"payer", &[Profile::Compact]).unwrap();
    let payer_bundle = payer.export_public().unwrap();
    let mut switch = Identity::generate(b"switch").unwrap();
    let mut bank = Identity::generate(b"bank").unwrap();
    let pad = PadSecret::generate(31).unwrap();
    bank.install_pad_secret(pad.clone()).unwrap();
    let to_switch = link(&mut switch).with_pad_secret(pad);
    let from_switch = SecretStrand::generate().unwrap();
    bank.add_alias(b"bank/from-switch", Some(("switch", from_switch.clone())))
        .unwrap();
    let to_bank = bank
        .export_public_as(b"bank/from-switch", u64::MAX)
        .unwrap()
        .with_secret(from_switch);
    let env = engine
        .seal_signed(
            "payment-otp",
            &payer,
            std::slice::from_ref(&to_switch),
            b"123456",
        )
        .unwrap();
    (engine, log, switch, bank, payer_bundle, env, to_bank)
}

/// H-6, signature half: payment-otp requires a content signature, so a re-wrap under an
/// expectation that names no signer is refused exactly as an open is.
#[test]
fn a_rewrap_refuses_a_signed_intent_without_a_signer_requirement() {
    let (engine, log, switch, _bank, _payer, env, to_bank) = otp_relay();
    let err = engine
        .rewrap(
            &switch,
            &env,
            &intent("payment-otp"),
            std::slice::from_ref(&to_bank),
        )
        .unwrap_err();
    assert_eq!(err, Error::OpenFailed);
    assert_eq!(last(&log), Error::SignatureRequired);
}

/// H-6, replay half: with a record store in the expectation, one envelope is re-wrapped once.
#[test]
fn a_rewrap_of_one_record_happens_once_with_a_store() {
    let (engine, log, switch, _bank, payer, env, to_bank) = otp_relay();
    let store = Arc::new(MemoryRecordReplayStore::new());
    let ex = intent("payment-otp")
        .signed_by(std::slice::from_ref(&payer))
        .record_unseen(store);
    engine
        .rewrap(&switch, &env, &ex, std::slice::from_ref(&to_bank))
        .unwrap();
    let err = engine
        .rewrap(&switch, &env, &ex, std::slice::from_ref(&to_bank))
        .unwrap_err();
    assert_eq!(err, Error::OpenFailed);
    assert_eq!(last(&log), Error::Replayed);
}

/// H-6, replay half without a caller store: payment-otp is single-use, so the engine's re-wrap
/// store refuses the second re-wrap; and the open of the hop on the same engine still succeeds
/// (the re-wrap store is not the open-path store, so the hop does not refuse itself).
#[test]
fn a_rewrap_uses_its_own_store_and_the_hop_still_opens_on_one_engine() {
    let (engine, log, switch, bank, payer, env, to_bank) = otp_relay();
    let ex = intent("payment-otp").signed_by(std::slice::from_ref(&payer));
    let hop = engine
        .rewrap(&switch, &env, &ex, std::slice::from_ref(&to_bank))
        .unwrap();
    let err = engine
        .rewrap(&switch, &env, &ex, std::slice::from_ref(&to_bank))
        .unwrap_err();
    assert_eq!(err, Error::OpenFailed);
    assert_eq!(last(&log), Error::Replayed);
    let opened = engine.open(&bank, &hop, &ex).unwrap();
    assert_eq!(&opened.plaintext[..], b"123456");
}

/// The fan-out of one re-wrap is bounded before any parse.
#[test]
fn a_rewrap_refuses_more_recipients_than_the_bound() {
    let (engine, _log, switch, _bank, payer, env, to_bank) = otp_relay();
    let engine = engine.with_max_rewrap_recipients(1);
    let ex = intent("payment-otp").signed_by(std::slice::from_ref(&payer));
    let err = engine
        .rewrap(&switch, &env, &ex, &[to_bank.clone(), to_bank])
        .unwrap_err();
    assert!(matches!(err, Error::InvalidArgument(_)), "{err:?}");
}
