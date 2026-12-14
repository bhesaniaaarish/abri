// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! A backup archive: Maximum profile, a census entry, an evidence tree over the sealed archive and
//! a renewal record when the signing algorithms age. The engine stamps and verifies evidence at
//! its current time; with a trust anchor (`Engine::with_trust_anchor`) it stamps at the certified
//! time of the newest checkpoint and accepts only stamps whose time a certified checkpoint covers.
//!
//! Run with `cargo run --release --example backup_archive -p abri`.

use abri::ops::{HashScheme, KeyRing, Ledger};
use abri::{
    envelope_digest, ArchiveAuthority, Engine, Expect, Identity, Preset, Profile, SecretStrand,
};

const YEAR: u64 = 365 * 86_400;

fn main() -> abri::Result<()> {
    println!("== backup_archive ==");
    let engine = Engine::with_preset(Preset::Backups);

    println!("1. The backup vault identity and its secret strand (Maximum profile).");
    let mut vault = Identity::generate_for(b"backup-vault", &[Profile::Maximum])?;
    let secret = SecretStrand::generate()?;
    vault.install_secret("backup-writer", secret.clone())?;
    let to_vault = vault.export_public()?.with_secret(secret);

    println!("2. Seal a 4 MiB archive (intent backup-archive, 30 years of secrecy).");
    let archive: Vec<u8> = (0..4 * 1024 * 1024u32)
        .map(|i| (i * 31 % 251) as u8)
        .collect();
    let envelope = engine.seal("backup-archive", std::slice::from_ref(&to_vault), &archive)?;
    println!(
        "   {} bytes sealed into {} bytes ({} bytes of wrap and framing for the whole archive)",
        archive.len(),
        envelope.len(),
        envelope.len() - archive.len() - (archive.len() / 65_536) * 32
    );

    println!("3. Register in the census ledger: profile and secrecy lifetime are recorded for later migration.");
    let mut ledger = Ledger::new();
    let id = engine.census_register(&mut ledger, &envelope)?;
    let entry = ledger.get(&id).expect("registered");
    println!(
        "   entry: profile {:?}, secret until {}",
        entry.profile,
        entry.secret_until()
    );

    println!("4. Evidence record over the sealed archive (the plaintext is never read).");
    let authority1 = ArchiveAuthority::generate(b"authority-2026", Profile::Maximum)?;
    let t0 = engine.now()?;
    let mut records = engine.archive(&authority1, HashScheme::DualV1, &[&envelope])?;
    let mut ring = KeyRing::new();
    ring.add(authority1.verify_key(t0 + 10 * YEAR))?;
    engine.verify_evidence(&records[0], Some(&envelope), &ring)?;
    println!(
        "   digest {}...; evidence verifies: true",
        &hex(&envelope_digest(&envelope))[..16]
    );
    let mut changed = envelope.clone();
    changed[1000] ^= 1;
    println!(
        "   a changed archive does not match the evidence: {}",
        engine
            .verify_evidence(&records[0], Some(&changed), &ring)
            .is_err()
    );

    println!("5. Nine years later the signing algorithms age: renew the timestamp under a new authority key.");
    let authority2 = ArchiveAuthority::generate(b"authority-2035", Profile::Maximum)?;
    let t1 = t0 + 9 * YEAR;
    let initial = records.clone();
    records = authority2.archiver().renew_timestamp(&records, t1)?;
    println!("   stamps in the chain: {}", records[0].stamps.len());

    println!("6. When the hash functions age, renew the hash tree: the data is hashed under a new scheme and linked to the old stamp.");
    records = authority2.archiver().renew_hash_tree(
        &records,
        &[&envelope],
        HashScheme::DualPrehashV2,
        t1 + 60,
    )?;
    ring.add(authority2.verify_key(t1 + 20 * YEAR))?;
    let later = Engine::with_preset(Preset::Backups).at(t1 + 60);
    later.verify_evidence(&records[0], Some(&envelope), &ring)?;
    let year_ten = Engine::with_preset(Preset::Backups).at(t0 + 10 * YEAR + 1);
    println!(
        "   in year ten the first key has expired: unrenewed evidence verifies: {}, renewed: {}",
        year_ten
            .verify_evidence(&initial[0], Some(&envelope), &ring)
            .is_ok(),
        year_ten
            .verify_evidence(&records[0], Some(&envelope), &ring)
            .is_ok()
    );
    println!(
        "   stamps in the chain: {}; the whole chain verifies: true",
        records[0].stamps.len()
    );

    println!("7. Restore: the vault opens the archive.");
    // The vault states what it expects: only backup archives, never first contact.
    let restored = engine.open(&vault, &envelope, &Expect::intent("backup-archive"))?;
    println!(
        "   restored {} bytes, identical: {}; relationship epoch {}",
        restored.plaintext.len(),
        restored.plaintext[..] == archive[..],
        restored.epoch
    );
    println!("done");
    Ok(())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
