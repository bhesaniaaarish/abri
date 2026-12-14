// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Storing personal data: field-level sealing under a storage identity (record mode, Maximum
//! profile, secret strand mandatory), blind indexes for equality search, retrieval by intent, key
//! rotation by re-wrap, crypto-shredding and honey records.
//!
//! Run with `cargo run --release --example pii_storage -p abri`.

use abri::ops::{shred, Ledger};
use abri::{
    detection_probability, inspect, BlindIndex, BlindIndexKey, Engine, Expect, FieldRef,
    HoneyLedger, Identity, Normalizer, PeerBundle, Preset, Profile, SecretStrand,
};

/// One database row: plaintext key and blind indexes, sealed fields.
struct Row {
    id: Vec<u8>,
    intent: String,
    phone_index: BlindIndex,
    email_index: BlindIndex,
    name: Vec<u8>,
    phone: Vec<u8>,
    email: Vec<u8>,
}

fn link(identity: &mut Identity) -> abri::Result<(PeerBundle, SecretStrand)> {
    let secret = SecretStrand::generate()?;
    identity.install_secret("pii-writer", secret.clone())?;
    Ok((
        identity.export_public()?.with_secret(secret.clone()),
        secret,
    ))
}

fn main() -> abri::Result<()> {
    println!("== pii_storage ==");
    let engine = Engine::with_preset(Preset::SecureStorage);

    println!(
        "1. A storage identity (Maximum profile) and its storage secret, held in the key service."
    );
    let mut storage = Identity::generate_for(b"customer-store", &[Profile::Maximum])?;
    let (to_storage, storage_secret) = link(&mut storage)?;
    // Blind index keys are per table, column and schema version, so equal values in two tables
    // do not link.
    let phone_key = BlindIndexKey::for_column(&storage_secret, "customer", "phone", 1);
    let email_key = BlindIndexKey::for_column(&storage_secret, "customer", "email", 1);
    // The reader accepts only personal-data records, never first contact.
    let pii = Expect::intent("pii-record");

    println!(
        "2. Insert rows: every field is its own envelope, bound to its table, column and row."
    );
    let customers = [
        (
            "c-001",
            "Asha Kulkarni",
            "+91 98765 43210",
            "Asha.K@example.com",
        ),
        (
            "c-002",
            "Ravi Menon",
            "+91 91234 56789",
            "ravi.menon@example.com",
        ),
        (
            "c-003",
            "Meera Shah",
            "+91 99887 76655",
            "meera@example.com",
        ),
    ];
    let mut table: Vec<Row> = Vec::new();
    for (id, name, phone, email) in customers {
        let seal = |column: &str, value: &str| {
            let f = FieldRef {
                table: "customer",
                column,
                row: id.as_bytes(),
            };
            engine.seal_field(
                "pii-record",
                std::slice::from_ref(&to_storage),
                &f,
                value.as_bytes(),
            )
        };
        table.push(Row {
            id: id.as_bytes().to_vec(),
            intent: "pii-record".into(),
            phone_index: phone_key.index(Normalizer::Phone, phone),
            email_index: email_key.index(Normalizer::Email, email),
            name: seal("name", name)?,
            phone: seal("phone", phone)?,
            email: seal("email", email)?,
        });
    }
    let info = inspect(&table[0].phone)?;
    println!(
        "   one phone field: {} bytes sealed (padded to a 16-byte bucket); algorithms {:?}",
        table[0].phone.len(),
        info.record.wraps[0]
            .algs
            .iter()
            .map(|a| a.name())
            .collect::<Vec<_>>()
    );

    println!("3. Search by phone without decrypting any row: compare blind indexes.");
    let wanted = phone_key.index(Normalizer::Phone, "0091 91234-56789");
    let hit = table
        .iter()
        .find(|r| r.phone_index.matches(&wanted))
        .expect("row found");
    println!(
        "   index {} matches row {}",
        &wanted.to_hex()[..16],
        String::from_utf8_lossy(&hit.id)
    );
    let f = |column| FieldRef {
        table: "customer",
        column,
        row: &hit.id,
    };
    let name = engine.open_field(&storage, &f("name"), &hit.name, &pii)?;
    println!(
        "   retrieved name: {} (intent {}, relationship epoch {})",
        String::from_utf8_lossy(&name.plaintext),
        name.intent,
        name.epoch
    );
    let swap = engine.open_field(
        &storage,
        &FieldRef {
            table: "customer",
            column: "name",
            row: b"c-001",
        },
        &hit.name,
        &pii,
    );
    println!(
        "   the same ciphertext under another row is refused: {}",
        swap.is_err()
    );

    println!("4. Retrieval by intent: records carry their intent, so a class can be selected and checked.");
    let by_intent = table.iter().filter(|r| r.intent == "pii-record").count();
    println!("   rows under intent pii-record: {by_intent}; the intent is also bound into every ciphertext.");
    let _ = &table[0].email_index;
    let _ = &table[0].email;

    println!(
        "5. Key rotation by re-wrap: a new storage identity takes over; the data is not touched."
    );
    let mut storage2 = Identity::generate_for(b"customer-store-2", &[Profile::Maximum])?;
    let (to_storage2, _) = link(&mut storage2)?;
    let rotated = engine.rewrap(
        &storage,
        &hit.phone,
        &pii,
        std::slice::from_ref(&to_storage2),
    )?;
    let f_phone = f("phone");
    println!(
        "   old key opens the rotated record: {}; new key opens it: {}",
        engine
            .open_field(&storage, &f_phone, &rotated, &pii)
            .is_ok(),
        engine
            .open_field(&storage2, &f_phone, &rotated, &pii)
            .is_ok()
    );

    println!("6. Crypto-shredding: each customer has a key pair; destroying it makes the records unrecoverable.");
    let mut ledger = Ledger::new();
    let mut cust_a = Identity::generate_for(b"customer-a", &[Profile::Maximum])?;
    let mut cust_b = Identity::generate_for(b"customer-b", &[Profile::Maximum])?;
    let (to_a, _) = link(&mut cust_a)?;
    let (to_b, _) = link(&mut cust_b)?;
    let fa = FieldRef {
        table: "customer",
        column: "address",
        row: b"c-001",
    };
    let fb = FieldRef {
        table: "customer",
        column: "address",
        row: b"c-002",
    };
    let ea = engine.seal_field(
        "pii-record",
        std::slice::from_ref(&to_a),
        &fa,
        b"12 Hill Road, Mumbai",
    )?;
    let eb = engine.seal_field(
        "pii-record",
        std::slice::from_ref(&to_b),
        &fb,
        b"4 Lake View, Pune",
    )?;
    engine.census_register(&mut ledger, &ea)?;
    engine.census_register(&mut ledger, &eb)?;
    let erasure = shred(cust_a.into_subject_keys(), &mut ledger, engine.now()?, 1)?;
    println!(
        "   erasure record: {} envelope(s) unrecoverable; customer-b still opens: {}",
        erasure.unrecoverable.len(),
        engine.open_field(&cust_b, &fb, &eb, &pii).is_ok()
    );

    println!("7. Honey records: decoy rows sealed to a throw-away identity whose keys are dropped at once.");
    let mut honey = HoneyLedger::new()?;
    let decoy_fields: Vec<FieldRef<'_>> = (0..5)
        .map(|_| FieldRef {
            table: "customer",
            column: "name",
            row: b"c-decoy",
        })
        .collect();
    let _ = decoy_fields;
    let rows: Vec<Vec<u8>> = (0..5).map(|i| format!("c-9{i:02}").into_bytes()).collect();
    let decoys: Vec<(FieldRef<'_>, &[u8])> = rows
        .iter()
        .map(|r| {
            (
                FieldRef {
                    table: "customer",
                    column: "name",
                    row: r,
                },
                b"Decoy Person".as_slice(),
            )
        })
        .collect();
    let planted = honey.plant(&engine, "pii-record", &decoys)?;
    println!(
        "   planted {} decoys ({} bytes each).",
        planted.len(),
        planted[0].len()
    );
    let probe = FieldRef {
        table: "customer",
        column: "name",
        row: &rows[2],
    };
    println!(
        "   a read of a decoy row raises an alert: {:?}",
        honey.check(&probe).map(|a| a.table)
    );
    println!(
        "   a read of a real row raises none: {}",
        honey.check(&f("name")).is_none()
    );
    println!(
        "   a thief who copies 300 of 10,000 rows holding 100 decoys is caught with probability {:.3}",
        detection_probability(100, 10_000, 300)
    );
    println!("done");
    Ok(())
}
