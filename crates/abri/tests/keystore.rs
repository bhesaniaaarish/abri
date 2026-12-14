// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The key store trait: the in-memory and file implementations, secrets kept apart from the
//! identity, and the engine's `*_stored` methods.

use std::sync::Arc;

use abri::{
    load_with_secrets, valid_name, Engine, Error, Expect, FileKeyStore, Identity, KeyStore,
    MemoryKeyStore, Profile, SecretStrand,
};

fn exercise(store: &dyn KeyStore) {
    let mut vault = Identity::generate_for(b"vault", &[Profile::Maximum]).unwrap();
    let secret = SecretStrand::generate().unwrap();
    let rel = secret.relationship();
    vault.install_secret("writer", secret.clone()).unwrap();

    assert!(store.list_identities().unwrap().is_empty());
    store.put_identity("vault", &vault).unwrap();
    let bundle = vault.export_public().unwrap();
    store.put_peer("vault", &bundle).unwrap();
    store.put_secret("vault", "writer", &secret).unwrap();
    assert_eq!(store.list_identities().unwrap(), ["vault"]);
    assert_eq!(store.list_peers().unwrap(), ["vault"]);
    assert_eq!(store.list_secrets("vault").unwrap(), [rel]);

    let back = store.get_identity("vault").unwrap();
    assert_eq!(back.id(), vault.id());
    assert_eq!(back.relationships().len(), 1);
    assert_eq!(
        store.get_peer("vault").unwrap().fingerprint(),
        bundle.fingerprint()
    );
    let rec = store.get_secret("vault", &rel).unwrap();
    assert_eq!(rec.peer, "writer");
    assert_eq!(rec.secret.relationship(), rel);

    assert_eq!(store.get_identity("nobody").unwrap_err(), Error::NoSecret);
    assert_eq!(store.get_peer("nobody").unwrap_err(), Error::NoSecret);
    for bad in ["", ".hidden", "a/b", "..", "x y", &"n".repeat(129)] {
        assert!(!valid_name(bad));
        assert!(matches!(
            store.put_identity(bad, &vault),
            Err(Error::InvalidArgument(_))
        ));
    }

    assert!(store.delete_secret("vault", &rel).unwrap());
    assert!(!store.delete_secret("vault", &rel).unwrap());
    assert!(store.delete_peer("vault").unwrap());
    assert!(store.delete_identity("vault").unwrap());
    assert!(!store.delete_identity("vault").unwrap());
    assert!(store.list_identities().unwrap().is_empty());
}

fn scratch(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("abri-ks-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[test]
fn memory_store_round_trip() {
    exercise(&MemoryKeyStore::new());
}

#[test]
fn file_store_round_trip_plain_and_protected() {
    let d = scratch("plain");
    exercise(&FileKeyStore::new(&d));
    let d2 = scratch("prot");
    exercise(
        &FileKeyStore::new(&d2)
            .with_passphrase(b"correct horse")
            .unwrap(),
    );
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&d2);
}

#[test]
fn file_store_protects_identities_and_files_are_private() {
    let d = scratch("perm");
    let id = Identity::generate_for(b"a", &[Profile::Compact]).unwrap();
    let store = FileKeyStore::new(&d).with_passphrase(b"pw-one").unwrap();
    store.put_identity("a", &id).unwrap();
    let raw = std::fs::read(d.join("identities/a.id")).unwrap();
    assert!(raw.starts_with(b"ABRIID01"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&d.join("identities/a.id")), 0o600);
        assert_eq!(mode(&d.join("identities")), 0o700);
        assert_eq!(mode(&d), 0o700);
    }
    // Wrong pass phrase, and a store without a pass phrase, cannot read it.
    let wrong = FileKeyStore::new(&d).with_passphrase(b"pw-two").unwrap();
    assert_eq!(wrong.get_identity("a").unwrap_err(), Error::Unlock);
    assert_eq!(
        FileKeyStore::new(&d).get_identity("a").unwrap_err(),
        Error::Unlock
    );
    assert!(FileKeyStore::new(&d).with_passphrase(b"").is_err());
    assert!(store.get_identity("a").is_ok());
    // No temporary files are left behind.
    assert_eq!(std::fs::read_dir(d.join("identities")).unwrap().count(), 1);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn secrets_kept_apart_are_installed_on_load() {
    let store = MemoryKeyStore::new();
    let vault = Identity::generate_for(b"vault", &[Profile::Maximum]).unwrap();
    store.put_identity("vault", &vault).unwrap();
    let secret = SecretStrand::generate().unwrap();
    store.put_secret("vault", "writer", &secret).unwrap();
    let loaded = load_with_secrets(&store, "vault").unwrap();
    let infos = loaded.relationships();
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0].peer, "writer");
    // A second load is idempotent.
    store.put_identity("vault", &loaded).unwrap();
    assert_eq!(
        load_with_secrets(&store, "vault")
            .unwrap()
            .relationships()
            .len(),
        1
    );
}

#[test]
fn engine_seals_and_opens_through_the_store() {
    let store: Arc<dyn KeyStore> = Arc::new(MemoryKeyStore::new());
    let engine = Engine::new().with_key_store(store.clone());
    assert!(Engine::new()
        .seal_stored("compact", &["bob"], b"x")
        .is_err());

    let bob = Identity::generate_for(b"bob", &[Profile::Compact]).unwrap();
    store.put_identity("bob", &bob).unwrap();
    store
        .put_peer("bob", &bob.export_public().unwrap())
        .unwrap();

    let expect = Expect::intent("compact").allow_first_contact(true);
    let env = engine
        .seal_stored("compact", &["bob"], b"through the store")
        .unwrap();
    let o = engine.open_stored("bob", &env, &expect).unwrap();
    assert_eq!(&**o.plaintext, b"through the store");

    let mut sealed = Vec::new();
    engine
        .seal_stream_stored(
            "compact",
            &["bob"],
            &b"streamed through the store"[..],
            &mut sealed,
            &abri::StreamOptions::new(),
        )
        .unwrap();
    let mut out = Vec::new();
    engine
        .open_stream_stored(
            "bob",
            std::io::Cursor::new(&sealed[..]),
            &mut out,
            &[],
            &expect,
        )
        .unwrap();
    assert_eq!(out, b"streamed through the store");

    assert_eq!(
        engine
            .seal_stored("compact", &["nobody"], b"x")
            .unwrap_err(),
        Error::NoSecret
    );
}

/// Concurrent writes of one name from several threads of one process all succeed (they used to
/// fail for all but one writer).
#[test]
fn concurrent_puts_of_one_name_all_succeed() {
    let d = scratch("threads");
    let store = Arc::new(FileKeyStore::new(&d));
    let id = Arc::new(Identity::generate(b"bank").unwrap());
    let mut fails = 0;
    for _ in 0..50 {
        let hs: Vec<_> = (0..4)
            .map(|_| {
                let (s, i) = (store.clone(), id.clone());
                std::thread::spawn(move || s.put_identity("bank", &i))
            })
            .collect();
        for h in hs {
            if h.join().unwrap().is_err() {
                fails += 1;
            }
        }
    }
    assert_eq!(fails, 0);
    assert_eq!(store.get_identity("bank").unwrap().id(), id.id());
    // Only the identity remains in its directory.
    assert_eq!(std::fs::read_dir(d.join("identities")).unwrap().count(), 1);
    let _ = std::fs::remove_dir_all(&d);
}

/// An existing directory that others can enter is refused, never chmodded.
#[cfg(unix)]
#[test]
fn an_open_existing_directory_is_refused_and_left_unchanged() {
    use std::os::unix::fs::PermissionsExt;
    let d = scratch("shared");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    let id = Identity::generate(b"p").unwrap();
    let store = FileKeyStore::new(&d);
    assert!(matches!(
        store.put_peer("p", &id.export_public().unwrap()),
        Err(Error::InvalidArgument(_))
    ));
    let mode = std::fs::metadata(&d).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o755);
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0);
    // Closed to others, it is used.
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    store.put_peer("p", &id.export_public().unwrap()).unwrap();
    // A file in place of the directory is refused too.
    let f = scratch("file");
    std::fs::write(&f, b"x").unwrap();
    assert!(FileKeyStore::new(&f)
        .put_peer("p", &id.export_public().unwrap())
        .is_err());
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_file(&f);
}

/// A ratchet step persisted through the store never leaves the earlier epoch in it: a secret
/// held in two places at different epochs is reduced to the newer one by `load_with_secrets`.
#[test]
fn ratchet_persistence_keeps_no_earlier_epoch() {
    for protected in [false, true] {
        let d = scratch(if protected { "ratchet-p" } else { "ratchet" });
        let store = if protected {
            FileKeyStore::new(&d).with_passphrase(b"pw").unwrap()
        } else {
            FileKeyStore::new(&d)
        };
        let mut vault = Identity::generate_for(b"vault", &[Profile::Maximum]).unwrap();
        let secret = SecretStrand::generate().unwrap();
        let rel = secret.relationship();
        vault.install_secret("writer", secret.clone()).unwrap();
        store.put_identity("vault", &vault).unwrap();

        // The store's copy is ahead: the identity entry must lose its epoch-0 copy.
        vault.advance_secret(&rel).unwrap();
        let advanced = vault.secret(&rel).unwrap().clone();
        store.put_secret("vault", "writer", &advanced).unwrap();
        assert_eq!(
            store
                .get_identity("vault")
                .unwrap()
                .relationship(&rel)
                .unwrap()
                .epoch,
            0
        );
        let loaded = load_with_secrets(&store, "vault").unwrap();
        assert_eq!(loaded.relationship(&rel).unwrap().epoch, 1);
        assert!(store
            .get_identity("vault")
            .unwrap()
            .relationship(&rel)
            .is_none());
        assert_eq!(store.get_secret("vault", &rel).unwrap().secret.epoch(), 1);

        // The identity's copy is ahead: the store's stale secret is deleted.
        let mut id2 = Identity::generate_for(b"vault2", &[Profile::Maximum]).unwrap();
        let s2 = SecretStrand::generate().unwrap();
        let r2 = s2.relationship();
        id2.install_secret("writer", s2.clone()).unwrap();
        store.put_secret("vault2", "writer", &s2).unwrap();
        id2.advance_secret(&r2).unwrap();
        store.put_identity("vault2", &id2).unwrap();
        let loaded = load_with_secrets(&store, "vault2").unwrap();
        assert_eq!(loaded.relationship(&r2).unwrap().epoch, 1);
        assert!(matches!(
            store.get_secret("vault2", &r2),
            Err(Error::NoSecret)
        ));
        let _ = std::fs::remove_dir_all(&d);
    }
}
