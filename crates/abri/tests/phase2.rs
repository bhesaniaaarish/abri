// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Phase 2 wire-format tests at the facade: pad secrets, padding defaults, payment-otp, the
//! three-layer cascade by profile and persisted retained epochs.

use abri::*;
use abri_envelope::PadMode;

fn link(receiver: &mut Identity) -> PeerBundle {
    let s = SecretStrand::generate().unwrap();
    let label = format!("sender-{}", receiver.relationships().len());
    receiver.install_secret(&label, s.clone()).unwrap();
    receiver.export_public().unwrap().with_secret(s)
}

fn record_of_env(env: &[u8]) -> abri_envelope::RecordInfo {
    inspect(env).unwrap().record
}

#[test]
fn payment_otp_refuses_first_contact_and_no_pad() {
    let engine = Engine::with_preset(Preset::Payments);
    let payer = Identity::generate_for(b"payer", &[Profile::Compact]).unwrap();
    let bank = Identity::generate_for(b"bank", &[Profile::Compact]).unwrap();
    // A first-contact seal (no pad) is refused for payment-otp.
    assert!(engine
        .seal_signed(
            "payment-otp",
            &payer,
            &[bank.export_public().unwrap()],
            b"123456"
        )
        .is_err());
    let mut bank = bank;
    let to_bank = link(&mut bank);
    let env = engine
        .seal_signed(
            "payment-otp",
            &payer,
            std::slice::from_ref(&to_bank),
            b"123456",
        )
        .unwrap();
    let info = record_of_env(&env);
    assert_eq!(info.flags & abri_envelope::FLAG_NO_PAD, 0);
    assert_eq!(info.layers, 3, "payment-otp seals under three layers");
    assert_eq!(info.wraps[0].pad_kind, abri_envelope::PAD_KIND_RELATIONSHIP);
}

#[test]
fn padding_defaults_granule_and_buckets_for_payment_otp() {
    let engine = Engine::with_preset(Preset::Payments);
    let mut bank = Identity::generate_for(b"bank", &[Profile::Compact, Profile::Default]).unwrap();
    let to_bank = link(&mut bank);
    let payer = Identity::generate_for(b"payer", &[Profile::Compact]).unwrap();
    let a = engine
        .seal_signed("payment-otp", &payer, std::slice::from_ref(&to_bank), b"1")
        .unwrap();
    let b = engine
        .seal_signed(
            "payment-otp",
            &payer,
            std::slice::from_ref(&to_bank),
            &[7u8; 3000],
        )
        .unwrap();
    // The ECDSA part of the signature varies by a byte; the record itself is fixed.
    assert_eq!(
        unpack(&a).unwrap().record.len(),
        unpack(&b).unwrap().record.len(),
        "one 4 KiB bucket"
    );
    let c = engine
        .seal_signed(
            "payment-otp",
            &payer,
            std::slice::from_ref(&to_bank),
            &[7u8; 5000],
        )
        .unwrap();
    assert!(c.len() > a.len() + 50_000, "next bucket is 64 KiB");
    // Other intents pad to a 256-byte granule by default, so a short value stays short.
    let x = engine
        .seal("payment-instruction", std::slice::from_ref(&to_bank), b"a")
        .unwrap();
    let y = engine
        .seal(
            "payment-instruction",
            std::slice::from_ref(&to_bank),
            &[1u8; 100],
        )
        .unwrap();
    assert_eq!(x.len(), y.len());
    let big = engine
        .seal(
            "payment-instruction",
            std::slice::from_ref(&to_bank),
            &[1u8; 1_000],
        )
        .unwrap();
    assert_eq!(big.len(), x.len() + 768);
    // Padding can be turned off.
    engine.set_padding(Some(PadMode::None));
    let z = engine
        .seal("payment-instruction", std::slice::from_ref(&to_bank), b"a")
        .unwrap();
    assert!(z.len() < x.len());
}

#[test]
fn maximum_profile_uses_the_third_layer_and_default_does_not() {
    let engine = Engine::with_preset(Preset::SecureStorage);
    let mut r = Identity::generate(b"store").unwrap();
    let to = link(&mut r);
    let max = engine
        .seal("maximum", std::slice::from_ref(&to), b"m")
        .unwrap();
    let def = engine
        .seal("default", std::slice::from_ref(&to), b"d")
        .unwrap();
    assert_eq!(record_of_env(&max).layers, 3);
    assert_eq!(record_of_env(&def).layers, 2);
    let ex = Expect::intent("maximum");
    assert_eq!(&*engine.open(&r, &max, &ex).unwrap().plaintext, b"m");
}

#[test]
fn retained_epochs_and_pad_secrets_survive_a_restart() {
    let mut r = Identity::generate_for(b"r", &[Profile::Compact]).unwrap();
    let s = SecretStrand::generate().unwrap();
    r.install_secret("p", s.clone()).unwrap();
    let rel = s.relationship();
    r.commit_epoch(&rel, 0, 0).ok();
    let mut sender = s.clone();
    sender.advance(b"r").unwrap();
    let mut recv = r.secret(&rel).unwrap().clone();
    recv.commit_epoch(1, b"r", 1_000).unwrap();
    assert_eq!(recv.retained_epochs(), vec![0]);
    r.replace_secret_for(b"r", "p", recv.clone(), &s.check_value())
        .ok();
    r.install_pad_secret(PadSecret::generate(9).unwrap())
        .unwrap();
    assert!(r
        .install_pad_secret(PadSecret::generate(9).unwrap())
        .is_err());
    let bytes = r.to_secret_bytes();
    let back = Identity::from_secret_bytes(&bytes).unwrap();
    let kept = back.secret(&rel).unwrap();
    assert_eq!(kept.epoch(), r.secret(&rel).unwrap().epoch());
    assert_eq!(
        kept.retained_epochs(),
        r.secret(&rel).unwrap().retained_epochs()
    );
    assert_eq!(back.to_secret_bytes().len(), bytes.len());
}

#[test]
fn rewrap_remask_moves_a_record_to_another_mailbox_of_the_owner() {
    let engine = Engine::with_preset(Preset::SecureStorage);
    let mut a = Identity::generate_for(b"a", &[Profile::Maximum]).unwrap();
    let mut b = Identity::generate_for(b"b", &[Profile::Maximum]).unwrap();
    let to_a = link(&mut a);
    let to_b = link(&mut b);
    let env = engine
        .seal("storage-record", std::slice::from_ref(&to_a), b"row")
        .unwrap_or_else(|_| {
            engine
                .seal("maximum", std::slice::from_ref(&to_a), b"row")
                .unwrap()
        });
    let intent = record_of_env(&env).intent;
    let ex = Expect::intent(&intent);
    // The ingress rewrap carries mu, and a relationship pad is not computable by another
    // recipient, so it is refused with a typed error rather than returning an unopenable record.
    let err = engine
        .rewrap(&a, &env, &ex, std::slice::from_ref(&to_b))
        .unwrap_err();
    assert_eq!(
        err,
        abri::Error::Envelope(abri_envelope::Error::PadNotCarriable)
    );
    let moved = engine
        .rewrap_remask(&a, &env, &ex, std::slice::from_ref(&to_b))
        .unwrap();
    assert_eq!(&*engine.open(&b, &moved, &ex).unwrap().plaintext, b"row");
}
