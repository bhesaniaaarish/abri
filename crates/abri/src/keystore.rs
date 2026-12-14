// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Key storage behind a trait: [`KeyStore`] holds identities, relationship secrets and peer
//! bundles under names, with a file-based implementation ([`FileKeyStore`]) and an in-memory one
//! ([`MemoryKeyStore`]).
//!
//! ## Integrating an HSM or a cloud key service
//!
//! The trait moves whole values, not primitives, because the engine needs the key bytes of an
//! identity in process memory to decapsulate and sign (the post-quantum strands are not available
//! inside today's HSMs). A hardware module or a cloud key service therefore plays the role of the
//! *custodian of the stored bytes*, in one of two ways:
//!
//! * **Envelope encryption (recommended).** Implement [`KeyStore`] over any blob store (object
//!   storage, a database row). In `put_identity` encrypt [`Identity::to_secret_bytes`] with a
//!   key that never leaves the module or service (an AES-256 key in the HSM, a cloud KMS key,
//!   called through PKCS#11 or the provider's SDK), and in `get_identity` decrypt it. Do the same
//!   for secrets. The wrapping key is then the only long-term secret outside the process, access
//!   to it is audited and revocable by the module's or service's own policy, and a stolen blob
//!   is useless. Fetch the identity once per process (or per session), keep the [`Identity`] for
//!   the life of the process and let it drop (it zeroizes) on shutdown.
//! * **Sealed to a stored key.** Keep only a pass phrase or a wrapping key in the module and use
//!   [`Identity::to_protected_bytes`] (Argon2id) as the stored form, as [`FileKeyStore`] does.
//!
//! Implementations must be safe to call from many threads, must return [`Error::Io`] with a
//! fixed description for a failing back end and [`Error::NoSecret`]-style fixed errors for a
//! missing name (never include key bytes or paths of other tenants in an error), and should make
//! `put_*` atomic (write then rename, a conditional write or a transaction). Names are validated
//! by [`valid_name`] before they reach the back end.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use abri_core::Zeroizing;

use crate::engine::{Engine, Expect, StreamOpened, StreamOptions, StreamSealed};
use crate::error::{Error, Result};
use crate::identity::{Identity, PeerBundle};
use crate::password::PasswordParams;
use crate::secret::{SecretStrand, RELATIONSHIP_LEN};

/// Longest name accepted by [`valid_name`].
pub const MAX_NAME_LEN: usize = 128;

/// Returns true for a name that is safe in every back end: 1 to 128 characters of ASCII letters,
/// digits, `.`, `_` and `-`, not starting with a dot.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn check_name(name: &str) -> Result<()> {
    if valid_name(name) {
        Ok(())
    } else {
        Err(Error::InvalidArgument(
            "a key store name is 1 to 128 letters, digits, dot, underscore or hyphen",
        ))
    }
}

/// A relationship secret as stored: the peer label it was installed for and the secret.
pub struct StoredSecret {
    /// Peer label ([`Identity::install_secret`]).
    pub peer: String,
    /// The secret, at the epoch it was stored.
    pub secret: SecretStrand,
}

impl StoredSecret {
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let secret = self.secret.to_secret_bytes();
        let mut v = Zeroizing::new(Vec::with_capacity(secret.len() + self.peer.len() + 8));
        v.extend_from_slice(&(self.peer.len() as u32).to_be_bytes());
        v.extend_from_slice(self.peer.as_bytes());
        v.extend_from_slice(&secret);
        // The retained-epoch window follows the 152-byte secret (the portable exchange format
        // carries none), so a restore through a key store keeps the epochs of the last window:
        // keep || transit || last commit (u64::MAX: none) || count || (epoch, pair, superseded)*.
        let w = self.secret.window_state();
        v.extend_from_slice(&w.keep.to_be_bytes());
        v.extend_from_slice(&w.transit_secs.to_be_bytes());
        v.extend_from_slice(&w.last_commit_at.to_be_bytes());
        v.extend_from_slice(&(w.retained.len() as u32).to_be_bytes());
        for (epoch, pair, superseded_at) in &w.retained {
            v.extend_from_slice(&epoch.to_be_bytes());
            v.extend_from_slice(&pair.to_bytes()[..]);
            v.extend_from_slice(&superseded_at.to_be_bytes());
        }
        v
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let len_bytes: [u8; 4] = bytes
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .ok_or(Error::Format("stored secret"))?;
        let n = u32::from_be_bytes(len_bytes) as usize;
        let peer = bytes
            .get(4..4usize.saturating_add(n))
            .and_then(|b| std::str::from_utf8(b).ok())
            .ok_or(Error::Format("stored secret"))?
            .to_string();
        let rest = &bytes[4 + n..];
        if rest.len() < crate::secret::SECRET_LEN {
            return Err(Error::Format("stored secret"));
        }
        let (head, tail) = rest.split_at(crate::secret::SECRET_LEN);
        let secret = SecretStrand::from_secret_bytes(head)?;
        // A record without a trailer (written before the window was stored) restores the
        // current epoch only.
        if tail.is_empty() {
            return Ok(Self { peer, secret });
        }
        let u64_at = |at: usize| -> Result<u64> {
            tail.get(at..at + 8)
                .and_then(|b| b.try_into().ok())
                .map(u64::from_be_bytes)
                .ok_or(Error::Format("stored secret window"))
        };
        let keep = u64_at(0)?;
        let transit_secs = u64_at(8)?;
        let last_commit_at = u64_at(16)?;
        let nr = tail
            .get(24..28)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_be_bytes)
            .ok_or(Error::Format("stored secret window"))? as usize;
        let epoch = secret.epoch();
        if nr as u64 > crate::epoch::MAX_EPOCH_BEHIND
            || keep > crate::epoch::MAX_EPOCH_BEHIND
            || tail.len() != 28 + nr * (8 + 64 + 8)
        {
            return Err(Error::Format("stored secret window"));
        }
        let mut retained = Vec::with_capacity(nr);
        let mut seen = std::collections::BTreeSet::new();
        for i in 0..nr {
            let at = 28 + i * 80;
            let re = u64_at(at)?;
            if re >= epoch || epoch - re > crate::epoch::MAX_EPOCH_BEHIND || !seen.insert(re) {
                return Err(Error::Format("stored secret window"));
            }
            let mut a = Zeroizing::new([0u8; 64]);
            a.copy_from_slice(&tail[at + 8..at + 72]);
            retained.push((re, abri_core::KeyPair::from_bytes(*a), u64_at(at + 72)?));
        }
        Ok(Self {
            peer,
            secret: secret.with_window_state(crate::epoch::WindowState {
                keep,
                transit_secs,
                last_commit_at,
                retained,
            }),
        })
    }
}

/// Storage of identities, relationship secrets and peer bundles under names.
///
/// See the [module documentation](self) for implementing it over an HSM or a cloud key service.
/// All methods take `&self`; implementations use interior synchronization.
pub trait KeyStore: Send + Sync {
    /// Stores (or replaces) the identity `name`, with the relationship secrets installed in it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] for an invalid name and [`Error::Io`] when the back end
    /// fails.
    fn put_identity(&self, name: &str, identity: &Identity) -> Result<()>;
    /// Loads the identity `name`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoSecret`] when it does not exist, [`Error::Unlock`] when it cannot be
    /// decrypted and [`Error::Io`] when the back end fails.
    fn get_identity(&self, name: &str) -> Result<Identity>;
    /// Deletes the identity `name`; returns false when it did not exist.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when the back end fails.
    fn delete_identity(&self, name: &str) -> Result<bool>;
    /// Lists the identity names, sorted.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when the back end fails.
    fn list_identities(&self) -> Result<Vec<String>>;

    /// Stores (or replaces) the public bundle of the peer `name`.
    ///
    /// # Errors
    ///
    /// As [`KeyStore::put_identity`].
    fn put_peer(&self, name: &str, bundle: &PeerBundle) -> Result<()>;
    /// Loads the public bundle of the peer `name`.
    ///
    /// # Errors
    ///
    /// As [`KeyStore::get_identity`] (without unlocking).
    fn get_peer(&self, name: &str) -> Result<PeerBundle>;
    /// Deletes the peer `name`; returns false when it did not exist.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when the back end fails.
    fn delete_peer(&self, name: &str) -> Result<bool>;
    /// Lists the peer names, sorted.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when the back end fails.
    fn list_peers(&self) -> Result<Vec<String>>;

    /// Stores (or replaces) a relationship secret of the identity `owner`, keyed by the
    /// secret's relationship identifier. Use it to keep secrets apart from identity files (for
    /// example in a module that holds only secrets).
    ///
    /// Persisting a ratchet step ([`Identity::advance_secret`]) must not leave the earlier epoch
    /// behind: keep each relationship in one place and rewrite that place. For a relationship
    /// stored here, call `put_secret` with the advanced secret (the earlier record is replaced);
    /// for one inside the identity entry, call [`KeyStore::put_identity`]. [`load_with_secrets`]
    /// removes a copy that another place has superseded.
    ///
    /// # Errors
    ///
    /// As [`KeyStore::put_identity`].
    fn put_secret(&self, owner: &str, peer: &str, secret: &SecretStrand) -> Result<()>;
    /// Loads the relationship secret `relationship` of the identity `owner`.
    ///
    /// # Errors
    ///
    /// As [`KeyStore::get_identity`].
    fn get_secret(
        &self,
        owner: &str,
        relationship: &[u8; RELATIONSHIP_LEN],
    ) -> Result<StoredSecret>;
    /// Deletes a relationship secret; returns false when it did not exist.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when the back end fails.
    fn delete_secret(&self, owner: &str, relationship: &[u8; RELATIONSHIP_LEN]) -> Result<bool>;
    /// Lists the relationship identifiers stored for `owner`, sorted.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] when the back end fails.
    fn list_secrets(&self, owner: &str) -> Result<Vec<[u8; RELATIONSHIP_LEN]>>;
}

fn hex16(r: &[u8; RELATIONSHIP_LEN]) -> String {
    crate::hex(r)
}

fn unhex16(s: &str) -> Option<[u8; RELATIONSHIP_LEN]> {
    let v = crate::unhex(s)?;
    <[u8; RELATIONSHIP_LEN]>::try_from(v.as_slice()).ok()
}

/// A key store in memory, for tests and short-lived processes. Values are kept as their encoded
/// bytes; the secret ones are zeroized when removed or dropped.
#[derive(Default)]
pub struct MemoryKeyStore {
    inner: Mutex<MemoryState>,
}

#[derive(Default)]
struct MemoryState {
    identities: BTreeMap<String, Zeroizing<Vec<u8>>>,
    peers: BTreeMap<String, Vec<u8>>,
    secrets: BTreeMap<(String, [u8; RELATIONSHIP_LEN]), Zeroizing<Vec<u8>>>,
}

impl MemoryKeyStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, MemoryState> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl KeyStore for MemoryKeyStore {
    fn put_identity(&self, name: &str, identity: &Identity) -> Result<()> {
        check_name(name)?;
        self.state()
            .identities
            .insert(name.to_string(), identity.to_secret_bytes());
        Ok(())
    }
    fn get_identity(&self, name: &str) -> Result<Identity> {
        check_name(name)?;
        let st = self.state();
        let bytes = st.identities.get(name).ok_or(Error::NoSecret)?;
        Identity::from_secret_bytes(bytes)
    }
    fn delete_identity(&self, name: &str) -> Result<bool> {
        check_name(name)?;
        Ok(self.state().identities.remove(name).is_some())
    }
    fn list_identities(&self) -> Result<Vec<String>> {
        Ok(self.state().identities.keys().cloned().collect())
    }
    fn put_peer(&self, name: &str, bundle: &PeerBundle) -> Result<()> {
        check_name(name)?;
        self.state()
            .peers
            .insert(name.to_string(), bundle.to_bytes());
        Ok(())
    }
    fn get_peer(&self, name: &str) -> Result<PeerBundle> {
        check_name(name)?;
        let st = self.state();
        PeerBundle::from_bytes(st.peers.get(name).ok_or(Error::NoSecret)?)
    }
    fn delete_peer(&self, name: &str) -> Result<bool> {
        check_name(name)?;
        Ok(self.state().peers.remove(name).is_some())
    }
    fn list_peers(&self) -> Result<Vec<String>> {
        Ok(self.state().peers.keys().cloned().collect())
    }
    fn put_secret(&self, owner: &str, peer: &str, secret: &SecretStrand) -> Result<()> {
        check_name(owner)?;
        let rec = StoredSecret {
            peer: peer.to_string(),
            secret: secret.clone(),
        };
        self.state()
            .secrets
            .insert((owner.to_string(), secret.relationship()), rec.encode());
        Ok(())
    }
    fn get_secret(
        &self,
        owner: &str,
        relationship: &[u8; RELATIONSHIP_LEN],
    ) -> Result<StoredSecret> {
        check_name(owner)?;
        let st = self.state();
        let b = st
            .secrets
            .get(&(owner.to_string(), *relationship))
            .ok_or(Error::NoSecret)?;
        StoredSecret::decode(b)
    }
    fn delete_secret(&self, owner: &str, relationship: &[u8; RELATIONSHIP_LEN]) -> Result<bool> {
        check_name(owner)?;
        Ok(self
            .state()
            .secrets
            .remove(&(owner.to_string(), *relationship))
            .is_some())
    }
    fn list_secrets(&self, owner: &str) -> Result<Vec<[u8; RELATIONSHIP_LEN]>> {
        check_name(owner)?;
        Ok(self
            .state()
            .secrets
            .keys()
            .filter(|(o, _)| o == owner)
            .map(|(_, r)| *r)
            .collect())
    }
}

/// A key store in a directory, using the atomic private writes of [`crate::fsio`]:
///
/// ```text
/// dir/identities/NAME.id        identity file (pass phrase protected when a pass phrase is set)
/// dir/peers/NAME.pub            public bundle
/// dir/secrets/OWNER/HEX.sec     relationship secret (peer label and secret, mode 0600)
/// ```
///
/// With [`FileKeyStore::with_passphrase`] identities are stored in the Argon2id protected form
/// of [`Identity::to_protected_bytes`] and only that form is read back; without it they are
/// stored as plain secret bytes and rely on file permissions (mode 0600 inside a mode 0700
/// directory on Unix). Relationship secrets are stored as plain secret bytes in both cases;
/// protect the directory with disk encryption, or implement [`KeyStore`] over a key service.
///
/// Directories are created with mode 0700. An existing store directory is used only when it is
/// a directory owned by this user and closed to group and others (no bit of 0o077); anything
/// else is refused with [`Error::InvalidArgument`] and never changed.
pub struct FileKeyStore {
    dir: PathBuf,
    passphrase: Option<Zeroizing<Vec<u8>>>,
    /// Set once the store directory has been checked (or created) by this value.
    checked: std::sync::OnceLock<()>,
}

impl FileKeyStore {
    /// Opens a store in `dir` (created on first write) without pass phrase protection.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            passphrase: None,
            checked: std::sync::OnceLock::new(),
        }
    }

    /// Protects identities with `passphrase` (Argon2id; must not be empty).
    ///
    /// # Errors
    ///
    /// Returns [`Error::Parameters`] for an empty pass phrase.
    pub fn with_passphrase(mut self, passphrase: &[u8]) -> Result<Self> {
        if passphrase.is_empty() {
            return Err(Error::Parameters("the pass phrase is empty"));
        }
        self.passphrase = Some(Zeroizing::new(passphrase.to_vec()));
        Ok(self)
    }

    /// Returns the directory of the store.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn sub(&self, kind: &str) -> PathBuf {
        self.dir.join(kind)
    }

    /// Creates `path` (and missing parents) with mode 0700, or checks an existing directory:
    /// it must be a directory (not a link) closed to group and others. Nothing is ever chmodded.
    fn ensure_dir(path: &Path) -> Result<()> {
        let io = |e: std::io::Error| Error::Io(e.kind().to_string());
        match std::fs::symlink_metadata(path) {
            Ok(m) => {
                if !m.is_dir() {
                    return Err(Error::InvalidArgument(
                        "a key store path is not a directory",
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if m.permissions().mode() & 0o077 != 0 {
                        return Err(Error::InvalidArgument(
                            "a key store directory is open to group or others (mode 0700 is required)",
                        ));
                    }
                }
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut b = std::fs::DirBuilder::new();
                b.recursive(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    b.mode(0o700);
                }
                b.create(path).map_err(io)
            }
            Err(e) => Err(io(e)),
        }
    }

    /// Checks (once per store value) that the store directory belongs to this user: a probe
    /// file created in it must have the directory's owner. A directory of another user could
    /// have its entries replaced by that user even when the files are not readable to it.
    fn ensure_root(&self) -> Result<()> {
        if self.checked.get().is_some() {
            return Ok(());
        }
        Self::ensure_dir(&self.dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let io = |e: std::io::Error| Error::Io(e.kind().to_string());
            let probe = crate::fsio::TempRegistration::new(crate::fsio::temporary_sibling(
                &self.dir.join("probe"),
                "owner",
            ));
            let f = crate::fsio::create_private(probe.path()).map_err(io)?;
            let mine = f.metadata().map_err(io)?.uid();
            drop(f);
            probe.remove();
            let owner = std::fs::symlink_metadata(&self.dir).map_err(io)?.uid();
            if owner != mine {
                return Err(Error::InvalidArgument(
                    "the key store directory belongs to another user",
                ));
            }
        }
        let _ = self.checked.set(());
        Ok(())
    }

    fn write(&self, kind: &str, file: &str, bytes: &[u8]) -> Result<()> {
        self.ensure_root()?;
        let d = self.sub(kind);
        Self::ensure_dir(&d)?;
        crate::fsio::write_private_atomic(d.join(file), bytes)
    }

    fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
        match std::fs::read(path) {
            Ok(b) => Ok(Zeroizing::new(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Error::NoSecret),
            Err(e) => Err(Error::Io(e.kind().to_string())),
        }
    }

    fn remove(path: &Path) -> Result<bool> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(Error::Io(e.kind().to_string())),
        }
    }

    fn names(dir: &Path, suffix: &str) -> Result<Vec<String>> {
        let rd = match std::fs::read_dir(dir) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::Io(e.kind().to_string())),
        };
        let mut out = Vec::new();
        for entry in rd {
            let entry = entry.map_err(|e| Error::Io(e.kind().to_string()))?;
            if let Some(n) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.strip_suffix(suffix))
            {
                if !n.is_empty() {
                    out.push(n.to_string());
                }
            }
        }
        out.sort();
        Ok(out)
    }
}

impl KeyStore for FileKeyStore {
    fn put_identity(&self, name: &str, identity: &Identity) -> Result<()> {
        check_name(name)?;
        let bytes = match &self.passphrase {
            Some(p) => Zeroizing::new(identity.to_protected_bytes(p, &PasswordParams::default())?),
            None => identity.to_secret_bytes(),
        };
        self.write("identities", &format!("{name}.id"), &bytes)
    }
    fn get_identity(&self, name: &str) -> Result<Identity> {
        check_name(name)?;
        let bytes = Self::read(&self.sub("identities").join(format!("{name}.id")))?;
        match &self.passphrase {
            Some(p) => Identity::from_protected_bytes(&bytes, p),
            None if bytes.starts_with(b"ABRIID01") => Err(Error::Unlock),
            None => Identity::from_secret_bytes(&bytes),
        }
    }
    fn delete_identity(&self, name: &str) -> Result<bool> {
        check_name(name)?;
        Self::remove(&self.sub("identities").join(format!("{name}.id")))
    }
    fn list_identities(&self) -> Result<Vec<String>> {
        Self::names(&self.sub("identities"), ".id")
    }
    fn put_peer(&self, name: &str, bundle: &PeerBundle) -> Result<()> {
        check_name(name)?;
        self.write("peers", &format!("{name}.pub"), &bundle.to_bytes())
    }
    fn get_peer(&self, name: &str) -> Result<PeerBundle> {
        check_name(name)?;
        PeerBundle::from_bytes(&Self::read(&self.sub("peers").join(format!("{name}.pub")))?)
    }
    fn delete_peer(&self, name: &str) -> Result<bool> {
        check_name(name)?;
        Self::remove(&self.sub("peers").join(format!("{name}.pub")))
    }
    fn list_peers(&self) -> Result<Vec<String>> {
        Self::names(&self.sub("peers"), ".pub")
    }
    fn put_secret(&self, owner: &str, peer: &str, secret: &SecretStrand) -> Result<()> {
        check_name(owner)?;
        let rec = StoredSecret {
            peer: peer.to_string(),
            secret: secret.clone(),
        };
        self.ensure_root()?;
        let sd = self.sub("secrets");
        Self::ensure_dir(&sd)?;
        let od = sd.join(owner);
        Self::ensure_dir(&od)?;
        crate::fsio::write_private_atomic(
            od.join(format!("{}.sec", hex16(&secret.relationship()))),
            &rec.encode(),
        )
    }
    fn get_secret(
        &self,
        owner: &str,
        relationship: &[u8; RELATIONSHIP_LEN],
    ) -> Result<StoredSecret> {
        check_name(owner)?;
        let b = Self::read(
            &self
                .sub("secrets")
                .join(owner)
                .join(format!("{}.sec", hex16(relationship))),
        )?;
        StoredSecret::decode(&b)
    }
    fn delete_secret(&self, owner: &str, relationship: &[u8; RELATIONSHIP_LEN]) -> Result<bool> {
        check_name(owner)?;
        Self::remove(
            &self
                .sub("secrets")
                .join(owner)
                .join(format!("{}.sec", hex16(relationship))),
        )
    }
    fn list_secrets(&self, owner: &str) -> Result<Vec<[u8; RELATIONSHIP_LEN]>> {
        check_name(owner)?;
        Ok(Self::names(&self.sub("secrets").join(owner), ".sec")?
            .iter()
            .filter_map(|n| unhex16(n))
            .collect())
    }
}

/// Loads the identity `name` from `store` and installs every relationship secret that the store
/// holds for it and the identity does not yet have.
///
/// A ratchet step must not leave the earlier epoch anywhere (Proposition 6 of the white paper
/// requires its erasure), so this function also repairs the store when one relationship is
/// held in two places at different epochs: when the store's secret is ahead, the relationship
/// is removed from the identity entry (rewritten with [`KeyStore::put_identity`]) and the
/// store's copy is installed; when the identity's copy is ahead, the store's stale secret is
/// deleted. Copies at the same epoch are left as they are.
///
/// # Errors
///
/// Returns the errors of [`KeyStore::get_identity`], [`KeyStore::list_secrets`],
/// [`KeyStore::get_secret`], [`KeyStore::put_identity`] and [`KeyStore::delete_secret`].
pub fn load_with_secrets(store: &dyn KeyStore, name: &str) -> Result<Identity> {
    let mut id = store.get_identity(name)?;
    let mut install = Vec::new();
    let mut superseded = false;
    for r in store.list_secrets(name)? {
        let held = id.relationship(&r).map(|i| i.epoch);
        let rec = store.get_secret(name, &r)?;
        match held {
            None => install.push(rec),
            Some(e) if rec.secret.epoch() > e => {
                id.remove_secret(&r);
                superseded = true;
                install.push(rec);
            }
            Some(e) if rec.secret.epoch() < e => {
                store.delete_secret(name, &r)?;
            }
            Some(_) => {}
        }
    }
    if superseded {
        // The identity entry no longer holds the earlier epochs.
        store.put_identity(name, &id)?;
    }
    for rec in install {
        id.install_secret(&rec.peer, rec.secret)?;
    }
    Ok(id)
}

impl Engine {
    /// Gives the engine a key store (builder form). See [`Engine::set_key_store`].
    pub fn with_key_store(self, store: Arc<dyn KeyStore>) -> Self {
        self.set_key_store(store);
        self
    }

    /// Gives the engine a key store, used by the `*_stored` methods. The engine itself holds no
    /// key; the store does.
    pub fn set_key_store(&self, store: Arc<dyn KeyStore>) {
        *self.key_store.write().unwrap_or_else(|e| e.into_inner()) = Some(store);
    }

    /// Returns the engine's key store, if any.
    pub fn key_store(&self) -> Option<Arc<dyn KeyStore>> {
        self.key_store
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn store(&self) -> Result<Arc<dyn KeyStore>> {
        self.key_store()
            .ok_or(Error::InvalidArgument("the engine has no key store"))
    }

    fn stored_peers(store: &dyn KeyStore, names: &[&str]) -> Result<Vec<PeerBundle>> {
        names.iter().map(|n| store.get_peer(n)).collect()
    }

    /// Seals `data` to the peers stored under `peer_names` (see [`Engine::seal`]).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] when the engine has no key store, the store's errors
    /// for a missing peer, and the errors of [`Engine::seal`].
    pub fn seal_stored(&self, intent: &str, peer_names: &[&str], data: &[u8]) -> Result<Vec<u8>> {
        let store = self.store()?;
        self.seal(intent, &Self::stored_peers(&*store, peer_names)?, data)
    }

    /// Opens `envelope` with the identity stored under `identity_name` (with the relationship
    /// secrets the store holds for it, [`load_with_secrets`]); see [`Engine::open`].
    ///
    /// # Errors
    ///
    /// The store's errors for a missing or locked identity, and the errors of [`Engine::open`].
    pub fn open_stored(
        &self,
        identity_name: &str,
        envelope: &[u8],
        expect: &Expect,
    ) -> Result<crate::engine::Opened> {
        let store = self.store()?;
        let id = load_with_secrets(&*store, identity_name)?;
        self.open(&id, envelope, expect)
    }

    /// Streaming seal to stored peers; see [`Engine::seal_stream_with`].
    ///
    /// # Errors
    ///
    /// As [`Engine::seal_stored`] and [`Engine::seal_stream`].
    pub fn seal_stream_stored(
        &self,
        intent: &str,
        peer_names: &[&str],
        input: impl std::io::Read,
        output: impl std::io::Write,
        options: &StreamOptions<'_>,
    ) -> Result<StreamSealed> {
        let store = self.store()?;
        let peers = Self::stored_peers(&*store, peer_names)?;
        self.seal_stream_with(intent, &peers, input, output, options)
    }

    /// Two-pass streaming open of a seekable input with a stored identity; see
    /// [`Engine::open_stream_with`].
    ///
    /// # Errors
    ///
    /// As [`Engine::open_stored`] and [`Engine::open_stream`].
    pub fn open_stream_stored(
        &self,
        identity_name: &str,
        input: impl std::io::Read + std::io::Seek,
        output: impl std::io::Write,
        aad: &[u8],
        expect: &Expect,
    ) -> Result<StreamOpened> {
        let store = self.store()?;
        let id = load_with_secrets(&*store, identity_name)?;
        self.open_stream_with(&id, input, output, aad, expect)
    }

    /// One-pass streaming open into a sink with a stored identity; see
    /// [`Engine::open_stream_into`].
    ///
    /// # Errors
    ///
    /// As [`Engine::open_stored`] and [`Engine::open_stream_into`].
    pub fn open_stream_stored_into<S: crate::sink::OpenSink>(
        &self,
        identity_name: &str,
        input: impl std::io::Read,
        sink: &mut S,
        aad: &[u8],
        expect: &Expect,
    ) -> Result<StreamOpened> {
        let store = self.store()?;
        let id = load_with_secrets(&*store, identity_name)?;
        self.open_stream_into(&id, input, sink, aad, expect)
    }
}
