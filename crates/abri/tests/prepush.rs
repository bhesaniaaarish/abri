// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Regression tests of the pre-push verification: hop-by-hop re-wrap for every pad kind and
//! profile, key rotation, the retained-epoch window in a key store, rollback detection and the
//! body padding policy.

use abri::{
    inspect, Engine, Error, Expect, Identity, KeyStore, MemoryKeyStore, PadMode, PadSecret,
    PeerBundle, Profile, SecretStrand,
};

/// A bundle that reaches `receiver` through a fresh relationship secret.
fn link(receiver: &mut Identity) -> PeerBundle {
    let s = SecretStrand::generate().unwrap();
    let label = format!("sender-{}", receiver.relationships().len());
    receiver.install_secret(&label, s.clone()).unwrap();
    receiver.export_public().unwrap().with_secret(s)
}

fn is_pad_not_carriable(e: &Error) -> bool {
    matches!(e, Error::Envelope(abri_envelope::Error::PadNotCarriable))
}

/// The ingress re-wrap (`rewrap`) opens at the final recipient for an independent pad secret
/// under every profile; a relationship pad is refused with a typed error and re-masking opens.
#[test]
fn rewrap_then_open_for_every_pad_kind_and_profile() {
    let engine = Engine::new();
    for p in Profile::ALL {
        let intent = p.name();
        let mut switch = Identity::generate_for(b"switch", &[p]).unwrap();
        let mut bank = Identity::generate_for(b"bank", &[p]).unwrap();
        let ex = Expect::intent(intent);
        let data = b"carried through the ingress".to_vec();

        // Pad kind 2: the sender and the bank share a pad secret; the switch never holds it.
        let pad = PadSecret::generate(5).unwrap();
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
            .seal(intent, std::slice::from_ref(&to_switch), &data)
            .unwrap();
        assert_eq!(inspect(&env).unwrap().record.wraps[0].pad_kind, 2);
        let hop = engine
            .rewrap(&switch, &env, &ex, std::slice::from_ref(&to_bank))
            .unwrap();
        let opened = engine.open(&bank, &hop, &ex).unwrap();
        assert_eq!(opened.plaintext[..], data[..], "{intent} independent pad");

        // Pad kind 1: derived from the sender-switch relationship, so the bank cannot compute
        // it. The ingress refuses with a typed error; the owner re-masks instead.
        let mut owner = Identity::generate_for(b"owner", &[p]).unwrap();
        let mut next = Identity::generate_for(b"next", &[p]).unwrap();
        let to_owner = link(&mut owner);
        let to_next = link(&mut next);
        let env = engine
            .seal(intent, std::slice::from_ref(&to_owner), &data)
            .unwrap();
        assert_eq!(inspect(&env).unwrap().record.wraps[0].pad_kind, 1);
        let err = engine
            .rewrap(&owner, &env, &ex, std::slice::from_ref(&to_next))
            .unwrap_err();
        assert!(is_pad_not_carriable(&err), "{intent}: {err:?}");
        let remasked = engine
            .rewrap_remask(&owner, &env, &ex, std::slice::from_ref(&to_next))
            .unwrap();
        let opened = engine.open(&next, &remasked, &ex).unwrap();
        assert_eq!(opened.plaintext[..], data[..], "{intent} relationship pad");
    }
}

/// Pad kind 0 (first contact, Compact only): the data key is carried and masked for the next
/// recipient, who opens it.
#[test]
fn rewrap_of_a_first_contact_record_opens() {
    let engine = Engine::new();
    let switch = Identity::generate_for(b"switch", &[Profile::Compact]).unwrap();
    let mut bank = Identity::generate_for(b"bank", &[Profile::Compact]).unwrap();
    let to_bank = link(&mut bank);
    let env = engine
        .seal("compact", &[switch.export_public().unwrap()], b"hello")
        .unwrap();
    assert_eq!(inspect(&env).unwrap().record.wraps[0].pad_kind, 0);
    let ex = Expect::intent("compact").allow_first_contact(true);
    let hop = engine
        .rewrap(&switch, &env, &ex, std::slice::from_ref(&to_bank))
        .unwrap();
    let opened = engine
        .open(
            &bank,
            &hop,
            &Expect::intent("compact").allow_first_contact(true),
        )
        .unwrap();
    assert_eq!(opened.plaintext[..], b"hello"[..]);
}

/// The documented key rotation (re-wrap the old store to the new one) keeps the data.
#[test]
fn documented_key_rotation_preserves_data() {
    let engine = Engine::with_preset(abri::Preset::SecureStorage);
    let mut old = Identity::generate_for(b"store-old", &[Profile::Maximum]).unwrap();
    let mut new = Identity::generate_for(b"store-new", &[Profile::Maximum]).unwrap();
    let to_old = link(&mut old);
    let to_new = link(&mut new);
    let ex = Expect::intent("pii-record");
    let env = engine
        .seal("pii-record", std::slice::from_ref(&to_old), b"row")
        .unwrap();
    let rotated = engine
        .rewrap_remask(&old, &env, &ex, std::slice::from_ref(&to_new))
        .unwrap();
    drop(old);
    let opened = engine.open(&new, &rotated, &ex).unwrap();
    assert_eq!(opened.plaintext[..], b"row"[..]);
}

/// A key store keeps the retained-epoch window, not only the current epoch.
#[test]
fn key_store_persists_the_retained_epoch_window() {
    let mut s = SecretStrand::generate().unwrap();
    s.commit_epoch(1, b"mailbox", 1_000).unwrap();
    s.commit_epoch(2, b"mailbox", 1_000 + 7 * 24 * 3600)
        .unwrap();
    let before = s.retained_epochs();
    assert!(!before.is_empty());
    let store = MemoryKeyStore::new();
    store.put_secret("owner", "peer", &s).unwrap();
    let back = store.get_secret("owner", &s.relationship()).unwrap();
    assert_eq!(back.peer, "peer");
    assert_eq!(back.secret.epoch(), s.epoch());
    assert_eq!(back.secret.retained_epochs(), before);
}

/// An older copy of the identity file is detected against an external checkpoint.
#[test]
fn identity_rollback_is_detected_against_a_checkpoint() {
    let mut id = Identity::generate(b"bank").unwrap();
    let s = SecretStrand::generate().unwrap();
    id.install_secret("sender", s.clone()).unwrap();
    let old_copy = id.to_secret_bytes();
    id.advance_secret(&s.relationship()).unwrap();
    let checkpoint = id.epoch_checkpoint();
    assert!(id.check_not_rolled_back(&checkpoint).is_ok());
    let restored = Identity::from_secret_bytes(&old_copy).unwrap();
    assert_eq!(
        restored.check_not_rolled_back(&checkpoint).unwrap_err(),
        Error::Rollback
    );
}

/// A relationship removed on purpose is not reported as a rollback.
#[test]
fn rollback_check_skips_removed_relationships() {
    let mut id = Identity::generate(b"bank").unwrap();
    let a = SecretStrand::generate().unwrap();
    let b = SecretStrand::generate().unwrap();
    id.install_secret("a", a.clone()).unwrap();
    id.install_secret("b", b).unwrap();
    let checkpoint = id.epoch_checkpoint();
    assert!(id.remove_secret(&a.relationship()));
    assert!(id.check_not_rolled_back(&checkpoint).is_ok());
    let never_installed = vec![([7u8; 16], 1u64)];
    assert_eq!(
        id.check_not_rolled_back(&never_installed).unwrap_err(),
        Error::Rollback
    );
}

/// The default padding is a small granule; payment-otp keeps its buckets; every intent can be
/// configured.
#[test]
fn padding_default_is_small_and_configurable_per_intent() {
    let engine = Engine::new();
    let mut bank = Identity::generate_for(b"bank", &[Profile::Compact]).unwrap();
    let to_bank = link(&mut bank);
    let data = vec![0x5au8; 1024];
    let size = |e: &Engine| {
        e.seal("compact", std::slice::from_ref(&to_bank), &data)
            .unwrap()
            .len()
    };
    let small = size(&engine);
    assert!(small < 4_000, "a 1 KiB record stays small: {small}");
    // Within one granule the length does not change; across a granule it does.
    let a = engine
        .seal("compact", std::slice::from_ref(&to_bank), &data[..900])
        .unwrap()
        .len();
    let b = engine
        .seal("compact", std::slice::from_ref(&to_bank), &data[..1000])
        .unwrap()
        .len();
    assert_eq!(a, b);
    engine.set_intent_padding("compact", Some(PadMode::Chunk));
    assert!(size(&engine) > 60_000);
    engine.set_intent_padding("compact", Some(PadMode::Pow2));
    let p2 = size(&engine);
    assert!(p2 > small && p2 < 8_000, "{p2}");
    engine.set_intent_padding("compact", None);
    assert_eq!(size(&engine), small);
    // The global override wins over the per-intent table.
    engine.set_intent_padding("compact", Some(PadMode::Chunk));
    engine.set_padding(Some(PadMode::None));
    assert!(size(&engine) < small);
    assert!(engine
        .startup_report()
        .iter()
        .any(|l| l.contains("padding = none")));
    engine.set_padding(None);
    // payment-otp keeps its fixed buckets by default.
    let bk = abri_envelope::padded_len(1024, 65_536, PadMode::Buckets);
    assert_eq!(bk, 4096);
    assert_eq!(
        abri_envelope::padded_len(1, 65_536, PadMode::Granule(256)),
        256
    );
    assert_eq!(abri_envelope::padded_len(1, 65_536, PadMode::Pow2), 1024);
    assert_eq!(abri_envelope::padded_len(1500, 65_536, PadMode::Pow2), 2048);
}
