// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Password storage: Argon2id (RFC 9106) hashes with a server-side pepper held under the weave.
//! Passwords are hashed, never encrypted: nothing here can return a password.
//!
//! Run with `cargo run --release --example password_storage -p abri`.

use abri::{Engine, Identity, PasswordParams, PasswordStore, Preset, Profile, SecretStrand};

fn main() -> abri::Result<()> {
    println!("== password_storage ==");
    let engine = Engine::with_preset(Preset::Passwords);

    println!("1. The vault identity protects the pepper (intent password-pepper: Maximum, secret strand mandatory).");
    let mut vault = Identity::generate_for(b"password-vault", &[Profile::Maximum])?;
    let secret = SecretStrand::generate()?;
    vault.install_secret("password-vault", secret.clone())?;
    let protector = vault.export_public()?.with_secret(secret);

    println!(
        "2. Create the store: a random 32-byte pepper is sealed; only the sealed form is stored."
    );
    let params = PasswordParams::rfc9106_second();
    let (mut store, sealed_pepper) = PasswordStore::create(&engine, &protector, params)?;
    println!(
        "   Argon2id m={} KiB, t={}, p={} (RFC 9106 second recommended option); sealed pepper: {} bytes",
        params.m_cost,
        params.t_cost,
        params.p_cost,
        sealed_pepper.len()
    );

    println!("3. Register a user: hash the password with a fresh salt and the pepper.");
    let stored = store.hash(b"correct horse battery staple")?;
    println!("   stored value: {stored}");

    println!("4. Log in.");
    let ok = store.verify(b"correct horse battery staple", &stored)?;
    let bad = store.verify(b"Tr0ub4dor&3", &stored)?;
    println!(
        "   right password: {}; wrong password: {}",
        ok.matches, bad.matches
    );

    println!("5. Restart: the pepper is recovered from the sealed form with the vault identity.");
    let reloaded = PasswordStore::load(&engine, &vault, &[&sealed_pepper], params)?;
    println!(
        "   hash still verifies: {}",
        reloaded
            .verify(b"correct horse battery staple", &stored)?
            .matches
    );
    let thief = Identity::generate_for(b"thief", &[Profile::Maximum])?;
    println!(
        "   an attacker with the database and the sealed pepper but no vault identity cannot load it: {}",
        PasswordStore::load(&engine, &thief, &[&sealed_pepper], params).is_err()
    );

    println!(
        "6. Rotate the pepper: old hashes verify and are flagged for a rehash at the next login."
    );
    let sealed_new = store.rotate_pepper(&engine, &protector)?;
    let v = store.verify(b"correct horse battery staple", &stored)?;
    println!(
        "   matches: {}; needs rehash: {}; new sealed pepper: {} bytes",
        v.matches,
        v.needs_rehash,
        sealed_new.len()
    );
    let upgraded = store.hash(b"correct horse battery staple")?;
    println!(
        "   upgraded value uses pepper {}: {}",
        store.pepper_id(),
        &upgraded[..44]
    );
    println!("done");
    Ok(())
}
