// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! A payer app sends a one-time password to the beneficiary bank through a payment switch.
//!
//! Pattern (a), end to end: the payer app seals to the bank, and the switch relays the sealed
//! envelope unread and adds its own signature (an endorsement, a nested envelope).
//!
//! Pattern (b), hop by hop: the payer app seals to the switch, and the switch re-wraps only the
//! data key for the bank inside its HSM boundary. The payload is never decrypted at the switch.
//!
//! The `payment-otp` intent requires the payer's content signature (a seal without a signer is
//! refused, and so is an open that does not require one) and is single use: each record opens
//! once per receiver, through the engine's record replay store.
//!
//! The beneficiary bank may be the payer's own bank in many networks. The code is the same.
//!
//! Run with `cargo run --release --example payment_otp -p abri`.

use std::sync::Arc;

use abri::{
    inspect, unpack, Engine, Expect, Identity, MemoryRecordReplayStore, PadSecret, Profile, Role,
    SecretStrand, StreamAcceptor, StreamSession,
};

fn main() -> abri::Result<()> {
    println!("== payment_otp ==");
    let engine = Engine::new();

    println!("1. Each party generates an identity (keys for every strand, a signing key).");
    let mut bank =
        Identity::generate_for(b"beneficiary-bank", &[Profile::Compact, Profile::Default])?;
    let mut switch =
        Identity::generate_for(b"payment-switch", &[Profile::Compact, Profile::Default])?;
    let payer = Identity::generate_for(b"payer-app", &[Profile::Compact])?;

    println!("2. Provision the secret strand under dual control (two custodians, two components).");
    let payer_bank_secret = SecretStrand::generate()?;
    let (part_a, part_b) = payer_bank_secret.split()?;
    // Both custodians receive the key check value and compare it before activation.
    let kcv = payer_bank_secret.check_value();
    println!(
        "   key check value shown to both custodians: {}",
        payer_bank_secret.check_value_hex()
    );
    let joined = SecretStrand::join(&part_a, &part_b, &kcv)?;
    assert_eq!(&joined.to_bytes()[..], &payer_bank_secret.to_bytes()[..]);
    bank.install_secret("payer-app", joined.clone())?;
    let bank_for_payer = bank.export_public()?.with_secret(joined);

    let payer_switch_secret = SecretStrand::generate()?;
    switch.install_secret("payer-app", payer_switch_secret.clone())?;
    // Pattern (b) carries the masked payload, so the pad must be computable by the final
    // recipient: the payer and the bank share an independent pad secret, and the switch never
    // holds it. (A pad derived from the payer-switch relationship would be unopenable at the
    // bank, and the engine refuses to carry such a record.)
    let pad = PadSecret::generate(1)?;
    bank.install_pad_secret(pad.clone())?;
    let switch_for_payer = switch
        .export_public()?
        .with_secret(payer_switch_secret)
        .with_pad_secret(pad);

    let switch_bank_secret = SecretStrand::generate()?;
    bank.add_alias(
        b"beneficiary-bank/from-switch",
        Some(("payment-switch", switch_bank_secret.clone())),
    )?;
    let bank_for_switch = bank
        .export_public_as(b"beneficiary-bank/from-switch", u64::MAX)?
        .with_secret(switch_bank_secret);

    // Every receiver states what it expects: the intent, the payer's signature (mandatory for
    // payment-otp), and no first contact.
    let expect = Expect::intent("payment-otp").signed_by(&[payer.export_public()?]);
    let otp = b"482913";
    println!("\n-- Pattern (a): end to end, the switch relays unread --");
    println!(
        "   An unsigned OTP is refused at seal: {}",
        engine
            .seal("payment-otp", std::slice::from_ref(&bank_for_payer), otp)
            .is_err()
    );
    let sealed = engine.seal_signed(
        "payment-otp",
        &payer,
        std::slice::from_ref(&bank_for_payer),
        otp,
    )?;
    let info = inspect(&sealed)?;
    println!(
        "3. Payer app sealed {} bytes of OTP into {} bytes (intent {:?}, wrap algorithms {:?}).",
        otp.len(),
        sealed.len(),
        info.intent,
        info.record.wraps[0]
            .algs
            .iter()
            .map(|a| a.name())
            .collect::<Vec<_>>()
    );
    let relayed = engine.endorse(&switch, &sealed)?;
    println!(
        "4. Switch added its signature ({} bytes in total) without opening the envelope.",
        relayed.len()
    );
    assert!(engine.open(&switch, &sealed, &expect).is_err());
    println!("   The switch cannot open it (no wrap addressed to it).");
    // The engine applies the policy: operational endorsements are refused in worst-case mode.
    let inner = engine.verify_endorsed(&switch.export_public()?, &relayed)?;
    let opened = engine.open(&bank, inner, &expect)?;
    println!(
        "5. Bank verified the switch signature and opened the OTP: {} (mailbox {:?}, relationship epoch {})",
        String::from_utf8_lossy(&opened.plaintext),
        String::from_utf8_lossy(&opened.mailbox),
        opened.epoch
    );

    println!("\n-- Pattern (b): hop by hop, the switch re-wraps only the data key --");
    let sealed_b = engine.seal_signed(
        "payment-otp",
        &payer,
        std::slice::from_ref(&switch_for_payer),
        otp,
    )?;
    println!(
        "6. Payer app sealed to the switch: {} bytes.",
        sealed_b.len()
    );
    let hop = engine.rewrap(
        &switch,
        &sealed_b,
        &expect,
        std::slice::from_ref(&bank_for_switch),
    )?;
    println!(
        "7. Switch re-wrapped for the bank: {} bytes. The OTP was not decrypted.",
        hop.len()
    );
    let (a, b) = (inspect(&sealed_b)?, inspect(&hop)?);
    assert_eq!(a.record.record_id, b.record.record_id);
    println!("   Same record identifier and same data ciphertext; only the wraps changed.");
    // A bank with several workers or restarts shares a persisted store
    // (abri::FileRecordReplayStore); this one names its own store explicitly.
    let store = Arc::new(MemoryRecordReplayStore::new());
    let at_bank_once = expect.clone().record_unseen(store);
    let opened = engine.open(&bank, &hop, &at_bank_once)?;
    println!(
        "8. Bank opened the OTP: {} (mailbox {:?}); the payer's signature verified after the re-wrap: {}",
        String::from_utf8_lossy(&opened.plaintext),
        String::from_utf8_lossy(&opened.mailbox),
        opened.signer.is_some()
    );

    println!("\n-- Replay protection --");
    println!(
        "9. Record mode: a replay of the same envelope is refused by the record replay store: {}.",
        engine.open(&bank, &hop, &at_bank_once).is_err()
    );
    println!(
        "   The default store of the engine does the same for payment-otp: {}.",
        engine.open(&bank, inner, &expect).is_err()
    );
    let record = unpack(&hop)?.record;
    println!(
        "   (The identifier is inside the authenticated header, {} bytes of record.)",
        record.len()
    );

    println!("10. Stream mode: the switch reports the result to the bank over a session with sequence numbers.");
    let (mut to_bank, hello) = StreamSession::initiate(&engine, "api-window", &bank_for_payer, 1)?;
    let acceptor = StreamAcceptor::new();
    let api = Expect::intent("api-window");
    let mut at_bank = StreamSession::accept(&engine, &acceptor, &bank, &hello, &api)?;
    println!(
        "    the recorded handshake replayed is refused: {}",
        StreamSession::accept(&engine, &acceptor, &bank, &hello, &api).is_err()
    );
    assert_eq!(at_bank.role(), Role::Acceptor);
    let status = to_bank.seal(b"otp-delivered", b"status")?;
    println!(
        "    message 0 accepted: {}",
        at_bank.open(&status, b"status").is_ok()
    );
    println!(
        "    replayed message 0 accepted: {}",
        at_bank.open(&status, b"status").is_ok()
    );

    println!("\n-- First contact --");
    let new_bank = Identity::generate_for(b"new-bank", &[Profile::Compact])?;
    println!(
        "11. The payment-otp intent refuses first contact at seal: {}.",
        engine
            .seal_signed("payment-otp", &payer, &[new_bank.export_public()?], otp)
            .is_err()
    );
    // A status notice carries no credential, so its intent allows first contact (Compact only).
    let notice_expect = Expect::intent("payment-notice");
    let first = engine.seal(
        "payment-notice",
        &[new_bank.export_public()?],
        b"otp delivered",
    )?;
    println!(
        "    A payment-notice may be sealed without a secret strand: {} bytes, first contact = {}.",
        first.len(),
        inspect(&first)?.record.wraps[0].first_contact
    );
    println!(
        "    The new bank must allow first contact explicitly to open it: refused by default = {}, allowed = {}",
        engine.open(&new_bank, &first, &notice_expect).is_err(),
        engine
            .open(
                &new_bank,
                &first,
                &notice_expect.clone().allow_first_contact(true)
            )
            .is_ok()
    );
    println!(
        "    Default and Maximum are refused: {}",
        engine
            .seal("default", &[new_bank.export_public()?], otp)
            .unwrap_err()
    );
    println!("done");
    Ok(())
}
