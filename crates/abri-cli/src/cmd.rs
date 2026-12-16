// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The commands of the tool, except `selftest` and `bench`.

use abri::{
    all_intents, inspect, AnchorPin, AuthorityKey, AuthorityPublic, DelegateScope, Engine, Expect,
    Identity, PasswordParams, PasswordStore, PeerBundle, Profile, SecretStrand, Succession,
    TrustAnchor,
};
use abri_core::Zeroizing;
use abri_envelope::wrap_encoded_len;
use abri_policy::StrandRole;

use crate::args::Parsed;
use crate::error::{crypto, from_open, from_seal, usage, CliError, CliResult};
use crate::formats::{
    attach, decode_check_value, decode_component, decode_secret, encode_component, encode_secret,
    load_peer,
};
use crate::util::{
    file_len, hex, not_an_envelope, now, open_classified, open_reader, read_input,
    read_input_limited, read_limited_from, read_secret_input, thousands, unhex, utc, write_file,
    write_output, EnvelopeKind, Staged,
};

const DAY: u64 = 86_400;

/// Parses a comma-separated list of profile names.
fn parse_profiles(text: &str) -> CliResult<Vec<Profile>> {
    let mut out: Vec<Profile> = Vec::new();
    for part in text.split(',') {
        let p = match part.trim().to_ascii_lowercase().as_str() {
            "compact" => Profile::Compact,
            "default" => Profile::Default,
            "maximum" => Profile::Maximum,
            other => {
                return Err(usage(format!(
                    "unknown profile {other:?}; use compact, default or maximum"
                )))
            }
        };
        if !out.contains(&p) {
            out.push(p);
        }
    }
    Ok(out)
}

fn read_passphrase(path: &str) -> CliResult<Zeroizing<Vec<u8>>> {
    let mut bytes = read_secret_input(path)?;
    while bytes.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
        bytes.pop();
    }
    if bytes.is_empty() {
        return Err(usage("the pass phrase file is empty"));
    }
    Ok(bytes)
}

fn load_identity(path: &str, passphrase_file: Option<&str>) -> CliResult<Identity> {
    let bytes = read_secret_input(path)?;
    if bytes.starts_with(b"ABRIID01") {
        let pf = passphrase_file.ok_or_else(|| {
            usage(format!(
                "{path} is protected by a pass phrase; give --passphrase-file"
            ))
        })?;
        let pass = read_passphrase(pf)?;
        Identity::from_protected_bytes(&bytes, &pass).map_err(|e| from_open("identity file", e))
    } else {
        Identity::from_secret_bytes(&bytes).map_err(|e| from_open("identity file", e))
    }
}

fn store_identity(
    id: &Identity,
    path: &str,
    passphrase_file: Option<&str>,
    overwrite: bool,
) -> CliResult {
    match passphrase_file {
        Some(pf) => {
            let pass = read_passphrase(pf)?;
            let bytes = id
                .to_protected_bytes(&pass, &PasswordParams::default())
                .map_err(|e| crypto("protecting the identity file", e))?;
            write_file(path, &bytes, true, overwrite)
        }
        None => write_file(path, &id.to_secret_bytes(), true, overwrite),
    }
}

/// Tag of an unprotected authority key file (shared with the C API).
const AUTHORITY_KEY_TAG: &[u8; 8] = b"ABRIAUK1";
/// Tag of an authority public key file (shared with the C API).
const AUTHORITY_PUBLIC_TAG: &[u8; 8] = b"ABRIAUP1";

fn load_authority_key(path: &str, passphrase_file: Option<&str>) -> CliResult<AuthorityKey> {
    let bytes = read_secret_input(path)?;
    if bytes.starts_with(b"ABRIAK01") {
        let pf = passphrase_file.ok_or_else(|| {
            usage(format!(
                "{path} is protected by a pass phrase; give --passphrase-file"
            ))
        })?;
        let pass = read_passphrase(pf)?;
        AuthorityKey::from_protected_bytes(&bytes, &pass)
            .map_err(|e| from_open("authority key file", e))
    } else {
        let raw = bytes
            .strip_prefix(&AUTHORITY_KEY_TAG[..])
            .ok_or_else(|| usage(format!("{path} is not an authority key file")))?;
        AuthorityKey::from_secret_bytes(raw).map_err(|e| from_open("authority key file", e))
    }
}

fn encode_authority_public(key: &AuthorityPublic) -> Vec<u8> {
    let mut v = AUTHORITY_PUBLIC_TAG.to_vec();
    v.extend_from_slice(&key.to_bytes());
    v
}

fn load_authority_public(path: &str) -> CliResult<AuthorityPublic> {
    let bytes = read_input(path)?;
    let raw = bytes
        .strip_prefix(&AUTHORITY_PUBLIC_TAG[..])
        .ok_or_else(|| usage(format!("{path} is not an authority public key file")))?;
    AuthorityPublic::from_bytes(raw).map_err(|e| from_open("authority public key", e))
}

/// Loads the key event log file of `--anchor`, verified now against the relying party's pin, on
/// the ML-DSA engine that `engine`'s policy selects.
fn load_anchor(engine: &Engine, path: &str, pin: &AnchorPin) -> CliResult<TrustAnchor> {
    let bytes = read_input(path)?;
    engine
        .trust_anchor_from_log_file(&bytes, pin)
        .map_err(|e| from_open("key event log", e))
}

/// Parses 64 bytes given as 128 hexadecimal digits.
fn digest_arg(flag: &str, text: &str) -> CliResult<[u8; 64]> {
    unhex(text.trim())
        .and_then(|v| <[u8; 64]>::try_from(&v[..]).ok())
        .ok_or_else(|| usage(format!("--{flag} needs 128 hexadecimal digits")))
}

fn secs_arg(flag: &str, text: Option<String>) -> CliResult<Option<u64>> {
    text.map(|t| {
        t.trim()
            .parse::<u64>()
            .map_err(|_| usage(format!("--{flag} needs a number of seconds")))
    })
    .transpose()
}

/// The pin of a log: `--<prefix>controller` (required), and the
/// optional `--<prefix>inception`, `--<prefix>max-validity` and `--<prefix>min-delay`.
fn pin_args(p: &mut Parsed, prefix: &str) -> CliResult<Option<AnchorPin>> {
    let flag = |name: &str| format!("{prefix}{name}");
    let controller = p.opt(&flag("controller"))?;
    let inception = p.opt(&flag("inception"))?;
    let max_validity = secs_arg(&flag("max-validity"), p.opt(&flag("max-validity"))?)?;
    let min_delay = secs_arg(&flag("min-delay"), p.opt(&flag("min-delay"))?)?;
    let Some(controller) = controller else {
        if inception.is_some() || max_validity.is_some() || min_delay.is_some() {
            return Err(usage(format!(
                "--{} is required with the pin options",
                flag("controller")
            )));
        }
        return Ok(None);
    };
    let mut pin = AnchorPin::new(digest_arg(&flag("controller"), &controller)?);
    if let Some(i) = inception {
        pin = pin.with_inception(digest_arg(&flag("inception"), &i)?);
    }
    if let Some(v) = max_validity {
        pin = pin.with_max_validity(v);
    }
    if let Some(d) = min_delay {
        pin = pin.with_min_reserve_delay(d);
    }
    Ok(Some(pin))
}

/// `--anchor <log>` with its pin: `--anchor-controller <hex>` is mandatory, so a substituted
/// log of another controller is refused.
fn anchor_args(p: &mut Parsed) -> CliResult<Option<(String, AnchorPin)>> {
    let path = p.opt("anchor")?;
    let pin = pin_args(p, "anchor-")?;
    match (path, pin) {
        (Some(path), Some(pin)) => Ok(Some((path, pin))),
        (None, None) => Ok(None),
        (Some(_), None) => Err(usage(
            "--anchor needs --anchor-controller <128 hex digits>, the controller identifier \
             obtained out of band",
        )),
        (None, Some(_)) => Err(usage("--anchor-controller needs --anchor <log>")),
    }
}

/// The engine of `seal`, `open` and `rewrap`: the default policy and, with `--anchor`, the trust
/// anchor of the given key event log under the relying party's pin.
fn engine_for(anchor: Option<&(String, AnchorPin)>, max_envelope: usize) -> CliResult<Engine> {
    let engine = Engine::try_new()
        .map_err(|e| crypto("clock", e))?
        .with_max_envelope_len(max_envelope);
    match anchor {
        Some((path, pin)) => {
            let anchor = load_anchor(&engine, path, pin)?;
            engine
                .with_trust_anchor(anchor)
                .map_err(|e| from_seal("trust anchor", e))
        }
        None => Ok(engine),
    }
}

/// Reads `--replay-store <file>` and `--create-replay-store`: the durable record replay store
/// that a single-use intent needs. Without one, a record identifier is remembered only for the
/// life of the process and the same record opens again under a new invocation. A store file
/// that does not exist is refused unless `--create-replay-store` is given, so a mistyped or
/// deleted store never starts empty without the operator asking for it.
fn replay_store_arg(
    p: &mut Parsed,
    id: &abri::Identity,
) -> CliResult<Option<std::sync::Arc<dyn abri::RecordReplayStore>>> {
    let create = p.flag("create-replay-store");
    match p.opt("replay-store")? {
        None if create => Err(usage("--create-replay-store needs --replay-store <file>")),
        None => Ok(None),
        Some(path) => {
            // Open the store before any key work: a store that cannot be read, is missing
            // without --create-replay-store, fails its tag or was rolled back stops the open;
            // it is never downgraded to a per-process store.
            let opts = abri::StoreOptions {
                missing: if create {
                    abri::MissingStore::Create
                } else {
                    abri::MissingStore::Refuse
                },
                ..abri::StoreOptions::default()
            };
            let store = abri::FileRecordReplayStore::open_for_identity_with(&path, id, opts)
                .map_err(|e| {
                    if !create && e == abri::Error::ReplayStore("record store file missing") {
                        usage(format!(
                            "replay store {path} does not exist; give --create-replay-store to \
                             start a new one (a new store forgets every record opened before)"
                        ))
                    } else {
                        crypto("replay store", e)
                    }
                })?;
            let store: std::sync::Arc<dyn abri::RecordReplayStore> = std::sync::Arc::new(store);
            Ok(Some(store))
        }
    }
}

/// Reads `--max-envelope-mib <n>`: the largest envelope, in MiB, that the command seals, opens
/// or re-wraps (default 64). The same limit applies to sealing, so what `seal` writes, `open`
/// accepts with the same flag.
fn max_envelope(p: &mut Parsed) -> CliResult<usize> {
    match p.opt("max-envelope-mib")? {
        None => Ok(abri::DEFAULT_MAX_ENVELOPE_LEN),
        Some(t) => {
            let mib: usize = t
                .parse()
                .ok()
                .filter(|m| (1..=4096).contains(m))
                .ok_or_else(|| usage("--max-envelope-mib takes a whole number from 1 to 4096"))?;
            Ok(mib * 1024 * 1024)
        }
    }
}

/// Opens the key store named by `--key-store <dir>` (pass phrase from `--store-passphrase-file`).
fn key_store_arg(p: &mut Parsed) -> CliResult<Option<abri::FileKeyStore>> {
    let Some(dir) = p.opt("key-store")? else {
        return Ok(None);
    };
    let store = abri::FileKeyStore::new(dir);
    match p.opt("store-passphrase-file")? {
        Some(f) => {
            let pass = read_passphrase(&f)?;
            Ok(Some(
                store
                    .with_passphrase(&pass)
                    .map_err(|e| crypto("key store", e))?,
            ))
        }
        None => Ok(Some(store)),
    }
}

fn load_peers(paths: &[String]) -> CliResult<Vec<PeerBundle>> {
    load_peers_named(paths, &[], None)
}

/// The recipients of a seal: bundle files (`--to`) and bundles in the key store (`--to-name`).
fn load_peers_named(
    paths: &[String],
    names: &[String],
    store: Option<&abri::FileKeyStore>,
) -> CliResult<Vec<PeerBundle>> {
    if paths.is_empty() && names.is_empty() {
        return Err(usage(
            "at least one --to <peer.pub> (or --to-name <name> with --key-store) is required",
        ));
    }
    let mut out = paths
        .iter()
        .map(|p| {
            let bytes = read_secret_input(p)?;
            load_peer(&bytes)
        })
        .collect::<CliResult<Vec<_>>>()?;
    if !names.is_empty() {
        let store = store.ok_or_else(|| usage("--to-name needs --key-store <dir>"))?;
        for n in names {
            out.push(
                abri::KeyStore::get_peer(store, n)
                    .map_err(|e| from_open(&format!("key store peer {n:?}"), e))?,
            );
        }
    }
    Ok(out)
}

/// The identity of an open or re-wrap: `--id <file>` or `--id-name <name>` with `--key-store`.
fn identity_arg(p: &mut Parsed, store: Option<&abri::FileKeyStore>) -> CliResult<Identity> {
    let pf = p.opt("passphrase-file")?;
    match (p.opt("id")?, p.opt("id-name")?) {
        (Some(path), None) => load_identity(&path, pf.as_deref()),
        (None, Some(name)) => {
            let store = store.ok_or_else(|| usage("--id-name needs --key-store <dir>"))?;
            abri::load_with_secrets(store, &name)
                .map_err(|e| from_open(&format!("key store identity {name:?}"), e))
        }
        _ => Err(usage("give --id <file> or --id-name <name>, not both")),
    }
}

/// Reads `--max-stream-gib <n>`: the largest plaintext, in GiB, of a streamed seal or open
/// (default 1024).
fn max_stream(p: &mut Parsed) -> CliResult<u64> {
    match p.opt("max-stream-gib")? {
        None => Ok(abri::DEFAULT_MAX_STREAM_LEN),
        Some(t) => {
            let gib: u64 = t
                .parse()
                .ok()
                .filter(|g| (1..=1_048_576).contains(g))
                .ok_or_else(|| usage("--max-stream-gib takes a whole number from 1 to 1048576"))?;
            Ok(gib << 30)
        }
    }
}

/// Prints an informational line to standard error when standard output carries data, and to
/// standard output otherwise.
fn info(data_on_stdout: bool, msg: &str) {
    if data_on_stdout {
        eprintln!("{msg}");
    } else {
        outln!("{msg}");
    }
}

fn valid_name(name: &str) -> CliResult {
    if name.is_empty()
        || name.len() > 255
        || name.starts_with('.')
        || name.contains(['/', '\\', '\0'])
    {
        return Err(usage(
            "--name must be 1 to 255 characters without path separators and not start with a dot",
        ));
    }
    Ok(())
}

fn parse_days(p: &mut Parsed) -> CliResult<u64> {
    match p.opt("valid-days")? {
        None => Ok(365),
        Some(t) => t
            .parse::<u64>()
            .ok()
            .filter(|d| (1..=36_500).contains(d))
            .ok_or_else(|| usage("--valid-days must be a number from 1 to 36500")),
    }
}

/// `abri keygen`.
pub fn keygen(mut p: Parsed) -> CliResult {
    let profiles = parse_profiles(&p.req("profile")?)?;
    let out = p.req("out")?;
    let name = p.opt("name")?.unwrap_or_else(|| "abri".to_string());
    let force = p.flag("force");
    let pf = p.opt("passphrase-file")?;
    let days = parse_days(&mut p)?;
    p.done()?;
    valid_name(&name)?;
    std::fs::create_dir_all(&out).map_err(|e| CliError::Io(format!("{out}: {}", e.kind())))?;
    let id_path = format!("{}/{name}.id", out.trim_end_matches('/'));
    let pub_path = format!("{}/{name}.pub", out.trim_end_matches('/'));
    if !force {
        for path in [&id_path, &pub_path] {
            if std::path::Path::new(path).exists() {
                return Err(usage(format!("{path} exists; use --force to overwrite it")));
            }
        }
    }
    let id = Identity::generate_for(name.as_bytes(), &profiles)
        .map_err(|e| from_seal("key generation", e))?;
    let bundle = Engine::new()
        .export_public_until(&id, now()? + days * DAY)
        .map_err(|e| from_seal("exporting the public bundle", e))?;
    store_identity(&id, &id_path, pf.as_deref(), force)?;
    if let Err(e) = write_file(&pub_path, &bundle.to_bytes(), false, force) {
        // Without --force the identity file was created by this call (publication refuses an
        // existing name), so removing it leaves the directory as it was.
        if !force {
            let _ = std::fs::remove_file(&id_path);
        }
        return Err(e);
    }
    let names: Vec<&str> = profiles.iter().map(|p| p.name()).collect();
    outln!("wrote {id_path} (secret, mode 0600)");
    outln!("wrote {pub_path} (public bundle, valid {days} days)");
    outln!("profiles: {}", names.join(", "));
    outln!("fingerprint: {}", bundle.fingerprint_hex());
    Ok(())
}

/// `abri export`.
pub fn export(mut p: Parsed) -> CliResult {
    let id_path = p.req("id")?;
    let out = p.req("out")?;
    let alias = p.opt("alias")?;
    let pf = p.opt("passphrase-file")?;
    let days = parse_days(&mut p)?;
    p.done()?;
    let id = load_identity(&id_path, pf.as_deref())?;
    let until = now()? + days * DAY;
    let engine = Engine::new();
    let bundle = match &alias {
        Some(a) => engine.export_public_as(&id, a.as_bytes(), until),
        None => engine.export_public_until(&id, until),
    }
    .map_err(|e| from_seal("exporting the public bundle", e))?;
    write_output(&out, &bundle.to_bytes(), false)?;
    info(
        out == "-",
        &format!("fingerprint: {}", bundle.fingerprint_hex()),
    );
    Ok(())
}

/// `abri secret ...`.
pub fn secret(mut args: Vec<String>) -> CliResult {
    if args.is_empty() {
        return Err(usage(
            "secret needs a subcommand: new, split, join, attach or install",
        ));
    }
    let sub = args.remove(0);
    let mut p = Parsed::parse(&args, &["force", "replace"])?;
    match sub.as_str() {
        "new" => {
            let out = p.req("out")?;
            let force = p.flag("force");
            p.done()?;
            let s = SecretStrand::generate().map_err(|e| from_seal("secret generation", e))?;
            write_file(&out, encode_secret(&s).as_bytes(), true, force)?;
            outln!("wrote {out} (relationship secret, epoch 0, mode 0600)");
            outln!("relationship: {}", hex(&s.relationship()));
            outln!("check value: {}", s.check_value_hex());
            Ok(())
        }
        "split" => {
            let input = p.req("in")?;
            let out_a = p.req("out-a")?;
            let out_b = p.req("out-b")?;
            let force = p.flag("force");
            p.done()?;
            let s = decode_secret(&read_secret_input(&input)?)?;
            let (a, b) = s
                .split()
                .map_err(|e| from_seal("splitting the secret", e))?;
            write_file(&out_a, encode_component(&a).as_bytes(), true, force)?;
            write_file(&out_b, encode_component(&b).as_bytes(), true, force)?;
            outln!("wrote {out_a} and {out_b}: give each to a different custodian");
            outln!(
                "relationship: {}, epoch {} (carried by both components)",
                hex(&s.relationship()),
                s.epoch()
            );
            outln!("check value: {}", s.check_value_hex());
            outln!("give the check value to both custodians; `secret join --kcv` verifies it");
            Ok(())
        }
        "join" => {
            let a = p.req("a")?;
            let b = p.req("b")?;
            let out = p.req("out")?;
            let kcv = decode_check_value(&p.req("kcv")?)?;
            let force = p.flag("force");
            p.done()?;
            let ca = decode_component(&read_secret_input(&a)?)?;
            let cb = decode_component(&read_secret_input(&b)?)?;
            let s = SecretStrand::join(&ca, &cb, &kcv).map_err(|e| {
                crypto(
                    "joining the components (wrong component, relationship or check value)",
                    e,
                )
            })?;
            write_file(&out, encode_secret(&s).as_bytes(), true, force)?;
            outln!(
                "wrote {out} (relationship secret, epoch {}, mode 0600); check value verified",
                s.epoch()
            );
            Ok(())
        }
        "attach" => {
            let pub_path = p.req("pub")?;
            let secret_path = p.req("secret")?;
            let out = p.req("out")?;
            let force = p.flag("force");
            p.done()?;
            let bundle = PeerBundle::from_bytes(&read_input(&pub_path)?)
                .map_err(|e| from_open("public bundle", e))?;
            let s = decode_secret(&read_secret_input(&secret_path)?)?;
            write_file(&out, &attach(&bundle, &s), true, force)?;
            outln!(
                "wrote {out} (peer {} with its secret, mode 0600)",
                bundle.fingerprint_hex()
            );
            Ok(())
        }
        "install" => {
            let id_path = p.req("id")?;
            let secret_path = p.req("secret")?;
            let peer = p.req("peer")?;
            let alias = p.opt("alias")?;
            let replace = p.flag("replace");
            let old_kcv = p.opt("old-kcv")?;
            let pf = p.opt("passphrase-file")?;
            p.done()?;
            let old_kcv =
                match (replace, old_kcv) {
                    (true, Some(k)) => Some(decode_check_value(&k)?),
                    (true, None) => return Err(usage(
                        "--replace needs --old-kcv <hex>, the check value of the installed secret",
                    )),
                    (false, Some(_)) => return Err(usage("--old-kcv is used only with --replace")),
                    (false, None) => None,
                };
            let mut id = load_identity(&id_path, pf.as_deref())?;
            let s = decode_secret(&read_secret_input(&secret_path)?)?;
            let epoch = s.epoch();
            let rel = hex(&s.relationship());
            let mailbox = alias
                .clone()
                .map_or_else(|| id.id().to_vec(), String::into_bytes);
            match (&old_kcv, &alias) {
                (Some(kcv), _) => id
                    .replace_secret_for(&mailbox, &peer, s, kcv)
                    .map_err(|e| from_seal("replacing the secret", e))?,
                (None, Some(a)) if !id.owns(a.as_bytes()) => id
                    .add_alias(a.as_bytes(), Some((peer.as_str(), s)))
                    .map_err(|e| from_seal("registering the alias", e))?,
                (None, _) => id
                    .install_secret_for(&mailbox, &peer, s)
                    .map_err(|e| from_seal("installing the secret", e))?,
            }
            store_identity(&id, &id_path, pf.as_deref(), true)?;
            let verb = if old_kcv.is_some() {
                "replaced"
            } else {
                "installed"
            };
            match alias {
                Some(a) => outln!(
                    "{verb} the secret of relationship {rel} (epoch {epoch}, peer {peer:?}) for \
                     alias {a:?} in {id_path}"
                ),
                None => outln!(
                    "{verb} the secret of relationship {rel} (epoch {epoch}, peer {peer:?}) in \
                     {id_path}"
                ),
            }
            Ok(())
        }
        other => Err(usage(format!("unknown secret subcommand {other:?}"))),
    }
}

/// `abri seal`.
pub fn seal(mut p: Parsed) -> CliResult {
    let store = key_store_arg(&mut p)?;
    let peers = load_peers_named(&p.all("to"), &p.all("to-name"), store.as_ref())?;
    let intent = p.req("intent")?;
    let input = p.req("in")?;
    let out = p.req("out")?;
    let aad = p.opt("aad")?.unwrap_or_default();
    let sign_with = p.opt("sign")?;
    let sign_authority = p.opt("sign-authority")?;
    let pf = p.opt("passphrase-file")?;
    let anchor = anchor_args(&mut p)?;
    let max = max_envelope(&mut p)?;
    let max_stream = max_stream(&mut p)?;
    let force_stream = p.flag("stream");
    p.done()?;
    if sign_with.is_some() && sign_authority.is_some() {
        return Err(usage("give --sign or --sign-authority, not both"));
    }
    let signer = match &sign_with {
        Some(path) => Some(load_identity(path, pf.as_deref())?),
        None => None,
    };
    let authority = match &sign_authority {
        Some(path) => Some(load_authority_key(path, pf.as_deref())?),
        None => None,
    };
    let engine = engine_for(anchor.as_ref(), max)?;
    engine.set_max_stream_len(max_stream);
    // A file above the envelope limit, or --stream, is sealed as a stream: the file is read in
    // chunks and the output is written in chunks, so memory does not depend on its size.
    if force_stream || file_len(&input).is_some_and(|n| n > max as u64) {
        let mut options = abri::StreamOptions::new().with_aad(aad.as_bytes());
        if let Some(s) = &signer {
            options = options.signed_by(s);
        }
        if let Some(k) = &authority {
            options = options.authority_signed_by(k);
        }
        let reader = open_reader(&input)?;
        let sealed = if out == "-" {
            let stdout = std::io::stdout();
            engine
                .seal_stream_with(&intent, &peers, reader, stdout.lock(), &options)
                .map_err(|e| from_seal("seal", e))?
        } else {
            let mut staged = Staged::create(&out, false, true)?;
            let sealed = engine
                .seal_stream_with(&intent, &peers, reader, &mut staged, &options)
                .map_err(|e| from_seal("seal", e))?;
            staged.commit()?;
            sealed
        };
        info(
            out == "-",
            &format!(
                "sealed {} bytes into {} bytes as a stream of {} chunks (intent {intent}, {} recipient(s){})",
                thousands(sealed.plaintext_len as usize),
                thousands(sealed.written as usize),
                thousands(sealed.chunks as usize),
                peers.len(),
                if signer.is_some() || authority.is_some() { ", signed" } else { "" }
            ),
        );
        warn_public_key_only(sealed.guarantee);
        return Ok(());
    }
    let data = Zeroizing::new(read_input_limited(&input, max as u64).map_err(|e| match e {
        CliError::Io(m) if m.contains("larger than the limit") && input == "-" => CliError::Io(
            format!("{m}; standard input of unknown size needs --stream"),
        ),
        other => other,
    })?);
    let (env, guarantee) = match (&signer, &authority) {
        (Some(s), _) => engine.seal_signed_with_detailed(&intent, s, &peers, &data, aad.as_bytes()),
        (None, Some(k)) => {
            engine.seal_authority_signed_with_detailed(&intent, k, &peers, &data, aad.as_bytes())
        }
        (None, None) => engine.seal_with_detailed(&intent, &peers, &data, aad.as_bytes()),
    }
    .map_err(|e| from_seal("seal", e))?;
    write_output(&out, &env, false)?;
    info(
        out == "-",
        &format!(
            "sealed {} bytes into {} bytes (intent {intent}, {} recipient(s){})",
            thousands(data.len()),
            thousands(env.len()),
            peers.len(),
            if signer.is_some() {
                ", signed"
            } else if authority.is_some() {
                ", signed by an authority key"
            } else {
                ""
            }
        ),
    );
    warn_public_key_only(guarantee);
    Ok(())
}

/// Warns on standard error when a sealed record carries no relationship secret. The success line
/// on standard output is not touched: scripts parse it.
fn warn_public_key_only(guarantee: abri::Guarantee) {
    if guarantee == abri::Guarantee::PublicKeyOnly {
        warnln!(
            "warning: this record carries no relationship secret: it is protected by the \
             public-key strands alone. Provision a secret strand (abri secret new) to survive \
             the collapse of every public-key family."
        );
    }
}

/// Builds the expectation of `open` and `rewrap`: `--intent` (at least one), optional
/// `--signer` bundles, `--authority-signer` keys, `--relationship` identifiers (the pairwise
/// path) and `--allow-first-contact`.
fn expectation(p: &mut Parsed) -> CliResult<Expect> {
    let intents = p.all("intent");
    if intents.is_empty() {
        return Err(usage(
            "at least one --intent <name> is required: the receiver states what it expects",
        ));
    }
    let names: Vec<&str> = intents.iter().map(String::as_str).collect();
    let mut expect = Expect::intents(&names).allow_first_contact(p.flag("allow-first-contact"));
    let signers = p.all("signer");
    if !signers.is_empty() {
        let bundles = signers
            .iter()
            .map(|path| {
                PeerBundle::from_bytes(&read_input(path)?)
                    .map_err(|e| from_open("signer bundle", e))
            })
            .collect::<CliResult<Vec<_>>>()?;
        expect = expect.signed_by(&bundles);
    }
    let authorities = p.all("authority-signer");
    if !authorities.is_empty() {
        let keys = authorities
            .iter()
            .map(|path| load_authority_public(path))
            .collect::<CliResult<Vec<_>>>()?;
        expect = expect.signed_by_authority(&keys);
    }
    let relationships = p.all("relationship");
    if !relationships.is_empty() {
        let ids = relationships
            .iter()
            .map(|h| {
                unhex(h)
                    .and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
                    .ok_or_else(|| usage("--relationship takes 32 hexadecimal digits"))
            })
            .collect::<CliResult<Vec<_>>>()?;
        expect = expect.authenticated_by_relationship(&ids);
    }
    Ok(expect)
}

/// `abri open`.
pub fn open(mut p: Parsed) -> CliResult {
    let store = key_store_arg(&mut p)?;
    let id = identity_arg(&mut p, store.as_ref())?;
    let input = p.req("in")?;
    let out = p.req("out")?;
    let aad = p.opt("aad")?.unwrap_or_default();
    let anchor = anchor_args(&mut p)?;
    let max = max_envelope(&mut p)?;
    let max_stream = max_stream(&mut p)?;
    let replay = replay_store_arg(&mut p, &id)?;
    let expect = expectation(&mut p)?;
    p.done()?;
    let engine = engine_for(anchor.as_ref(), max)?;
    let durable = replay.is_some();
    let engine = match replay {
        Some(s) => engine.with_record_replay_store(s),
        None => engine,
    };
    // A single-use intent is only single-use if its identifiers outlive the process. Refuse
    // before any input is read rather than fall back to the in-memory store.
    if !durable
        && expect
            .intent_names()
            .iter()
            .filter_map(|n| engine.intent(n))
            .any(|i| i.single_use)
    {
        return Err(usage(
            "open refused: a single-use intent needs --replay-store <file>; without a durable \
             store the same record would open again in a new process",
        ));
    }
    engine.set_max_stream_len(max_stream);
    // A regular file is opened once and classified by its fixed bytes (outer version and inner
    // header version). A byte envelope keeps the size check before any read; a streamed one is
    // streamed from the same open file; a file of neither layout is refused before any key
    // work. Standard input and pipes are not peeked (a peek would consume them) and go through
    // the streaming open, which also accepts the byte layout.
    let classified = open_classified(&input)?;
    let (opened, len) = if let Some(c) = classified {
        match c.kind {
            EnvelopeKind::Neither => return Err(not_an_envelope(&input)),
            EnvelopeKind::Bytes => {
                let env = read_limited_from(c.file, &input, max as u64)?;
                let opened = engine
                    .open_with(&id, &env, aad.as_bytes(), &expect)
                    .map_err(|e| from_open("open failed", e))?;
                write_output(&out, &opened.plaintext, true)?;
                let len = opened.plaintext.len();
                (opened, len)
            }
            EnvelopeKind::Stream => {
                let reader = std::io::BufReader::with_capacity(1 << 20, c.file);
                if out != "-" {
                    // The plaintext is staged in a file without a name beside the target and
                    // appears under the target only after every check of the stream has passed.
                    let o = engine
                        .open_stream_to_file(&id, reader, &out, aad.as_bytes(), &expect)
                        .map_err(|e| from_open("open failed", e))?;
                    (o.opened, o.plaintext_len as usize)
                } else {
                    // Standard output cannot be taken back: the file is read twice (verify
                    // everything, then decrypt again and write only what was verified).
                    let stdout = std::io::stdout();
                    let o = engine
                        .open_stream_with(&id, reader, stdout.lock(), aad.as_bytes(), &expect)
                        .map_err(|e| from_open("open failed", e))?;
                    (o.opened, o.plaintext_len as usize)
                }
            }
        }
    } else if out != "-" {
        // Standard input or a pipe, to a file: staged beside the target as above.
        let o = engine
            .open_stream_to_file(&id, open_reader(&input)?, &out, aad.as_bytes(), &expect)
            .map_err(|e| from_open("open failed", e))?;
        (o.opened, o.plaintext_len as usize)
    } else {
        // A pipe cannot be read twice: the plaintext waits in memory, within the envelope
        // limit, until the stream has been verified.
        let mut sink = abri::MemorySink::new(max);
        let o = engine
            .open_stream_into(
                &id,
                open_reader(&input)?,
                &mut sink,
                aad.as_bytes(),
                &expect,
            )
            .map_err(|e| match e {
                abri::Error::BufferLimit => CliError::Io(format!(
                    "open refused: the plaintext is longer than the memory limit of {} bytes, and \
                     standard input cannot be read twice to verify it before writing to standard \
                     output; give --out <file>, give the envelope as --in <file>, or raise \
                     --max-envelope-mib (nothing was written)",
                    thousands(max)
                )),
                other => from_open("open failed", other),
            })?;
        let plaintext = sink
            .into_plaintext()
            .ok_or_else(|| CliError::Io("open failed: nothing verified".to_string()))?;
        write_output("-", &plaintext, true)?;
        (o.opened, o.plaintext_len as usize)
    };
    let from = match (&opened.relationship, opened.first_contact) {
        (_, true) => "first contact".to_string(),
        (Some(r), false) => format!(
            "relationship {} (peer {:?}) epoch {}",
            hex(r),
            opened.peer.as_deref().unwrap_or(""),
            opened.epoch
        ),
        (None, false) => "unknown".to_string(),
    };
    let mut signer = opened
        .signer
        .map(|s| {
            let kind = match opened.signer_kind {
                Some(abri::SignerKind::Authority) => "authority key ",
                _ => "",
            };
            format!(", signed by {kind}{}", hex(&s[..16]))
        })
        .unwrap_or_default();
    if opened.pairwise {
        signer.push_str(", authenticated by the relationship secret");
    }
    if let Some(a) = opened.anchor {
        signer.push_str(&format!(
            ", trust anchor checkpoint {}{}",
            a.checkpoint,
            if a.flagged {
                " (succession flagged)"
            } else {
                ""
            }
        ));
    }
    info(
        out == "-",
        &format!(
            "opened {} bytes (intent {}, mailbox {:?}, {from}{signer})",
            thousands(len),
            opened.intent,
            String::from_utf8_lossy(&opened.mailbox)
        ),
    );
    Ok(())
}

/// `abri rewrap`.
pub fn rewrap(mut p: Parsed) -> CliResult {
    let id = load_identity(&p.req("id")?, p.opt("passphrase-file")?.as_deref())?;
    let next = load_peers(&p.all("to"))?;
    let input = p.req("in")?;
    let out = p.req("out")?;
    let migrate = p.flag("migrate");
    let remask = p.flag("remask");
    let anchor = anchor_args(&mut p)?;
    let max = max_envelope(&mut p)?;
    let mut expect = expectation(&mut p)?;
    // The replay half of the ingress checks across invocations: each `abri rewrap` is a new
    // process, so a record is refused a second time only through a durable store (the same
    // keyed store options as `open`).
    if let Some(store) = replay_store_arg(&mut p, &id)? {
        expect = expect.record_unseen(store);
    }
    p.done()?;
    let streamed = || {
        usage(
            "a streamed envelope cannot be re-wrapped (its trailer tags cover the whole body): \
             open it and seal it again, or seal relay traffic without --stream",
        )
    };
    let env = match open_classified(&input)? {
        Some(c) if c.kind == EnvelopeKind::Stream => return Err(streamed()),
        Some(c) => read_limited_from(c.file, &input, max as u64)?,
        None => read_input_limited(&input, max as u64)?,
    };
    if env.first() == Some(&abri::STREAM_ENVELOPE_VERSION) {
        return Err(streamed());
    }
    let engine = engine_for(anchor.as_ref(), max)?;
    let hop = match (migrate, remask) {
        (false, false) => engine.rewrap(&id, &env, &expect, &next),
        (true, false) => engine.migrate_rewrap(&id, &env, &expect, &next),
        (false, true) => engine.rewrap_remask(&id, &env, &expect, &next),
        (true, true) => engine.migrate_rewrap_remask(&id, &env, &expect, &next),
    }
    .map_err(|e| from_open("rewrap failed", e))?;
    write_output(&out, &hop, false)?;
    info(
        out == "-",
        &format!(
            "re-wrapped the data key for {} recipient(s); payload untouched ({} bytes)",
            next.len(),
            thousands(hop.len())
        ),
    );
    Ok(())
}

/// `abri inspect`.
pub fn inspect_cmd(mut p: Parsed) -> CliResult {
    let path = p
        .positional()
        .ok_or_else(|| usage("inspect needs an envelope file (or - for standard input)"))?;
    let max = max_envelope(&mut p)?;
    p.done()?;
    let classified = open_classified(&path)?;
    let streamed = matches!(&classified, Some(c) if c.kind == EnvelopeKind::Stream);
    let (info, total) = match classified {
        Some(c) if c.kind == EnvelopeKind::Neither => return Err(not_an_envelope(&path)),
        Some(c) if c.kind == EnvelopeKind::Stream => {
            // Only the head (header and wraps) is read, so any size of file is inspected at once.
            let total = usize::try_from(c.len).unwrap_or(usize::MAX);
            let info = abri::inspect_stream(std::io::BufReader::with_capacity(1 << 20, c.file))
                .map_err(|e| from_open("not an Abri envelope", e))?;
            (info, total)
        }
        Some(c) => {
            let bytes = read_limited_from(c.file, &path, max as u64)?;
            let info = inspect(&bytes).map_err(|e| from_open("not an Abri envelope", e))?;
            let total = info.len;
            (info, total)
        }
        None => {
            let bytes = read_input_limited(&path, max as u64)?;
            let info = inspect(&bytes).map_err(|e| from_open("not an Abri envelope", e))?;
            let total = info.len;
            (info, total)
        }
    };
    let engine = Engine::new();
    outln!(
        "envelope: {} bytes, format version {}{}",
        thousands(total),
        if streamed {
            abri::STREAM_ENVELOPE_VERSION
        } else {
            abri::ENVELOPE_VERSION
        },
        if streamed { " (streamed)" } else { "" }
    );
    outln!("intent: {}", info.intent);
    match engine.intent(&info.intent) {
        Some(i) => outln!(
            "profile: {} (secrecy lifetime {} days, first contact {})",
            i.profile.name(),
            i.secrecy_secs / DAY,
            if i.first_contact {
                "allowed"
            } else {
                "refused"
            }
        ),
        None => outln!("profile: unknown intent (not in the default policy)"),
    }
    let r = &info.record;
    outln!("record id: {}", hex(&r.record_id));
    outln!("sealed at: {} (unix {})", utc(r.sealed_at), r.sealed_at);
    if info.signed {
        outln!(
            "content signature: present (signer key {})",
            hex(&r.sender[..16.min(r.sender.len())])
        );
    } else {
        outln!("content signature: none");
    }
    outln!("chunk size: {} bytes", thousands(r.chunk_size as usize));
    outln!("recipients: {}", r.wraps.len());
    let mut wrap_total = 0usize;
    for (i, w) in r.wraps.iter().enumerate() {
        let size = wrap_encoded_len(w.recipient_id.len(), &w.algs).unwrap_or(0);
        wrap_total += size;
        let algs: Vec<&str> = w.algs.iter().map(|a| a.name()).collect();
        let keyed = match w.locator {
            Some(loc) => format!(
                "secret strand keyed (locator tag {}; relationship and epoch hidden)",
                hex(&loc[16..32])
            ),
            None => "first contact (no secret strand)".to_string(),
        };
        outln!(
            "  wrap {}: recipient {:?}, {} bytes, {keyed}, strands: {}",
            i + 1,
            String::from_utf8_lossy(&w.recipient_id),
            thousands(size),
            algs.join(", ")
        );
    }
    outln!(
        "sizes: wraps {} bytes, header and payload {} bytes",
        thousands(wrap_total),
        thousands(total.saturating_sub(wrap_total))
    );
    Ok(())
}

/// `abri sign`.
pub fn sign(mut p: Parsed) -> CliResult {
    let id = load_identity(&p.req("id")?, p.opt("passphrase-file")?.as_deref())?;
    let input = p.req("in")?;
    let out = p.req("out")?;
    let ctx = p.opt("context")?.unwrap_or_default();
    p.done()?;
    let msg = read_input(&input)?;
    let sig = id
        .sign(&msg, ctx.as_bytes())
        .map_err(|e| from_open("sign failed", e))?;
    write_output(&out, &sig, false)?;
    info(
        out == "-",
        &format!(
            "signed {} bytes: operational composite signature of {} bytes",
            thousands(msg.len()),
            thousands(sig.len())
        ),
    );
    Ok(())
}

/// `abri verify`.
pub fn verify(mut p: Parsed) -> CliResult {
    let signer = {
        let path = p.req("pub")?;
        PeerBundle::from_bytes(&read_input(&path)?).map_err(|e| from_open("public bundle", e))?
    };
    let input = p.req("in")?;
    let sig_path = p.req("sig")?;
    let ctx = p.opt("context")?.unwrap_or_default();
    p.done()?;
    let msg = read_input(&input)?;
    let sig = read_input(&sig_path)?;
    signer
        .verify(&msg, &sig, ctx.as_bytes())
        .map_err(|e| from_open("verification failed", e))?;
    outln!(
        "signature valid (signer {:?}, fingerprint {})",
        String::from_utf8_lossy(signer.id()),
        signer.fingerprint_hex()
    );
    Ok(())
}

/// `abri authority keygen|export`.
pub fn authority(mut args: Vec<String>) -> CliResult {
    if args.is_empty() {
        return Err(usage("authority needs a subcommand: keygen or export"));
    }
    let sub = args.remove(0);
    match sub.as_str() {
        "keygen" => {
            let mut p = Parsed::parse(&args, &["force"])?;
            let profiles = parse_profiles(&p.req("profile")?)?;
            if profiles.len() != 1 {
                return Err(usage("authority keygen takes exactly one profile"));
            }
            let dir = p.req("out")?;
            let name = p.opt("name")?.unwrap_or_else(|| "authority".to_string());
            let force = p.flag("force");
            let pf = p.opt("passphrase-file")?;
            p.done()?;
            valid_name(&name)?;
            let key = AuthorityKey::generate_for(profiles[0])
                .map_err(|e| crypto("authority key generation", e))?;
            let base = std::path::Path::new(&dir);
            let key_path = base.join(format!("{name}.ak"));
            let pub_path = base.join(format!("{name}.apub"));
            let key_path = key_path.to_string_lossy().into_owned();
            let pub_path = pub_path.to_string_lossy().into_owned();
            match pf {
                Some(pf) => {
                    let pass = read_passphrase(&pf)?;
                    let bytes = key
                        .to_protected_bytes(&pass, &PasswordParams::default())
                        .map_err(|e| crypto("protecting the authority key file", e))?;
                    write_file(&key_path, &bytes, true, force)?;
                }
                None => {
                    let mut bytes = Zeroizing::new(AUTHORITY_KEY_TAG.to_vec());
                    bytes.extend_from_slice(&key.to_secret_bytes());
                    write_file(&key_path, &bytes, true, force)?;
                }
            }
            write_file(
                &pub_path,
                &encode_authority_public(&key.public()),
                false,
                force,
            )?;
            outln!(
                "wrote {key_path} (secret) and {pub_path}: authority composite {:?}, fingerprint {}",
                key.suite(),
                hex(&key.public().fingerprint()[..16])
            );
            outln!(
                "delegate its verifying key in the key event log ({} bytes) to use it with --anchor",
                key.verifying_key().len()
            );
            Ok(())
        }
        "export" => {
            let mut p = Parsed::parse(&args, &[])?;
            let key = load_authority_key(&p.req("key")?, p.opt("passphrase-file")?.as_deref())?;
            let out = p.req("out")?;
            p.done()?;
            write_output(&out, &encode_authority_public(&key.public()), false)?;
            info(
                out == "-",
                &format!(
                    "wrote the public key, fingerprint {}",
                    hex(&key.public().fingerprint()[..16])
                ),
            );
            Ok(())
        }
        other => Err(usage(format!("unknown authority subcommand {other:?}"))),
    }
}

/// `abri anchor show --log <f>`.
pub fn anchor(mut args: Vec<String>) -> CliResult {
    if args.first().map(String::as_str) != Some("show") {
        return Err(usage("anchor needs the subcommand show"));
    }
    args.remove(0);
    let mut p = Parsed::parse(&args, &[])?;
    let path = p.req("log")?;
    let pin = pin_args(&mut p, "")?;
    p.done()?;
    // Without --controller the log is shown against its own controller, for the relying party
    // to compare with the identifier it obtained out of band; seal, open and rewrap always pin.
    let pinned = pin.is_some();
    let pin = match pin {
        Some(pin) => pin,
        None => {
            let bytes = read_input(&path)?;
            let (_, entries) =
                abri::decode_log(&bytes).map_err(|e| from_open("key event log", e))?;
            let Some(abri::kel::Entry::Event(first)) = entries.first() else {
                return Err(crypto(
                    "key event log",
                    "the log must start with an inception",
                ));
            };
            AnchorPin::new(first.event.controller_id().0)
        }
    };
    let engine = Engine::try_new().map_err(|e| crypto("clock", e))?;
    let a = load_anchor(&engine, &path, &pin)?;
    let t = now()?;
    let st = a.state();
    outln!(
        "controller      {}{}",
        hex(&a.controller()),
        if pinned {
            " (pinned)"
        } else {
            " (not pinned: compare with the identifier obtained out of band)"
        }
    );
    outln!("inception       {}", hex(&st.inception_digest()));
    outln!(
        "cadence         P {} s, V {} s, D {} checkpoints",
        st.cadence().period_secs,
        st.cadence().validity_secs,
        st.reserve_delay()
    );
    outln!("generation      {}", st.generation());
    outln!(
        "checkpoint      {} at {} ({} checkpoints in the history)",
        a.checkpoint().number,
        utc(a.checkpoint().time),
        a.history().len()
    );
    outln!(
        "fresh           {}",
        if a.is_fresh(t) {
            "yes"
        } else {
            "no (stale: refresh the log)"
        }
    );
    let bundles = st.state().bundles.iter().filter(|b| b.active).count();
    outln!("bundles         {bundles} certified");
    for scope in DelegateScope::ALL {
        let n = st
            .active_delegations(abri::kel::DelegationKind::Delegate)
            .iter()
            .filter(|d| d.scope == scope.label().as_bytes())
            .count();
        outln!("delegations     {n} {scope:?}");
    }
    let issuers = st
        .active_delegations(abri::kel::DelegationKind::AdvisoryIssuer)
        .len();
    let in_force = st.advisory_issuers_in_force().len();
    outln!(
        "issuers         {issuers} advisory issuers ({in_force} in force, {} waiting out the delay)",
        issuers - in_force
    );
    let status = match a.succession(&engine.policy()) {
        Succession::Eligible => "eligible".to_string(),
        Succession::Flagged(algs) => format!(
            "flagged: {} (a routine escape is due)",
            algs.iter().map(|x| x.name()).collect::<Vec<_>>().join(", ")
        ),
        Succession::Ineligible(why) => format!("refused: {why}"),
    };
    outln!("succession      {status}");
    Ok(())
}

fn read_password() -> CliResult<Zeroizing<Vec<u8>>> {
    let mut pw = read_secret_input("-")?;
    if pw.last() == Some(&b'\n') {
        pw.pop();
        if pw.last() == Some(&b'\r') {
            pw.pop();
        }
    }
    if pw.is_empty() {
        return Err(usage("the password on standard input is empty"));
    }
    Ok(pw)
}

fn password_params(p: &mut Parsed) -> CliResult<PasswordParams> {
    match p.opt("params")?.as_deref() {
        None | Some("default") => Ok(PasswordParams::default()),
        Some("first") => Ok(PasswordParams::rfc9106_first()),
        Some(other) => Err(usage(format!(
            "unknown --params {other:?}; use default or first (light is below the minimum)"
        ))),
    }
}

/// Loads the password store, creating the sealed pepper file when it is the only one named and
/// does not exist yet.
fn open_store(
    id: &mut Identity,
    secret: &SecretStrand,
    pepper_paths: &[String],
    params: PasswordParams,
) -> CliResult<PasswordStore> {
    if pepper_paths.is_empty() {
        return Err(usage("--pepper <file> is required"));
    }
    match id.relationship(&secret.relationship()) {
        Some(info) if info.check_value == secret.check_value() => {}
        Some(_) => {
            return Err(usage(
                "the identity holds another secret under this relationship identifier",
            ))
        }
        None => id
            .install_secret("password-pepper", secret.clone())
            .map_err(|e| from_seal("installing the secret", e))?,
    }
    let engine = Engine::new();
    if pepper_paths.len() == 1 && !std::path::Path::new(&pepper_paths[0]).exists() {
        let protector = engine
            .export_public(id)
            .map_err(|e| from_seal("exporting the protector", e))?
            .with_secret(secret.clone());
        let (store, sealed) = PasswordStore::create(&engine, &protector, params)
            .map_err(|e| from_seal("creating the password store", e))?;
        write_file(&pepper_paths[0], &sealed, false, false)?;
        eprintln!("created sealed pepper {}", pepper_paths[0]);
        return Ok(store);
    }
    let sealed: Vec<Vec<u8>> = pepper_paths
        .iter()
        .map(|p| read_input(p))
        .collect::<CliResult<_>>()?;
    let refs: Vec<&[u8]> = sealed.iter().map(Vec::as_slice).collect();
    PasswordStore::load(&engine, id, &refs, params).map_err(|e| from_open("loading the pepper", e))
}

/// `abri password hash|verify`.
pub fn password(mut args: Vec<String>) -> CliResult {
    if args.is_empty() {
        return Err(usage("password needs a subcommand: hash or verify"));
    }
    let sub = args.remove(0);
    let mut p = Parsed::parse(&args, &[])?;
    let id_path = p.req("id")?;
    let secret_path = p.req("secret")?;
    let peppers = p.all("pepper");
    let pf = p.opt("passphrase-file")?;
    let params = password_params(&mut p)?;
    match sub.as_str() {
        "hash" => {
            p.done()?;
            let mut id = load_identity(&id_path, pf.as_deref())?;
            let secret = decode_secret(&read_secret_input(&secret_path)?)?;
            let pw = read_password()?;
            let store = open_store(&mut id, &secret, &peppers, params)?;
            let hash = store.hash(&pw).map_err(|e| from_seal("password hash", e))?;
            outln!("{hash}");
            Ok(())
        }
        "verify" => {
            let hash = match (p.opt("hash")?, p.opt("hash-file")?) {
                (Some(h), None) => h,
                (None, Some(f)) => String::from_utf8_lossy(&read_input(&f)?).trim().to_string(),
                _ => return Err(usage("give exactly one of --hash or --hash-file")),
            };
            p.done()?;
            let mut id = load_identity(&id_path, pf.as_deref())?;
            let secret = decode_secret(&read_secret_input(&secret_path)?)?;
            let pw = read_password()?;
            let store = open_store(&mut id, &secret, &peppers, params)?;
            let verdict = store
                .verify(&pw, &hash)
                .map_err(|e| from_open("password verify", e))?;
            if verdict.matches {
                if verdict.needs_rehash {
                    outln!("match (rehash recommended: old pepper or weaker parameters)");
                } else {
                    outln!("match");
                }
                Ok(())
            } else {
                Err(CliError::Crypto("password does not match".to_string()))
            }
        }
        other => Err(usage(format!("unknown password subcommand {other:?}"))),
    }
}

fn years_text(secs: u64) -> String {
    let days = secs / DAY;
    if days < 365 {
        format!("{days} days")
    } else {
        format!("{:.1} years", secs as f64 / 31_557_600.0)
    }
}

/// `abri policy show`.
pub fn policy(mut args: Vec<String>) -> CliResult {
    if args.is_empty() {
        return Err(usage("policy needs a subcommand: show"));
    }
    let sub = args.remove(0);
    if sub != "show" {
        return Err(usage(format!("unknown policy subcommand {sub:?}")));
    }
    Parsed::parse(&args, &[])?.done()?;
    let engine = Engine::new();
    let policy = engine.policy();
    let t = now()?;
    outln!(
        "policy: sequence {}, head {}, {:?} at {}",
        policy.seq(),
        hex(&policy.head()[..8]),
        policy.staleness(t),
        utc(t)
    );
    outln!(
        "valid until: {} (a locally managed policy: the engine renews it before it goes stale)",
        utc(engine.policy_valid_until())
    );
    outln!("authenticity mode: {:?}", policy.auth_mode());
    for profile in Profile::ALL {
        let spec = policy.profile(profile);
        outln!();
        outln!("profile {}", profile.name());
        outln!("  horizon: {}", utc(spec.horizon));
        outln!(
            "  floor: {} families and {} groups of counted strands",
            spec.floor.families,
            spec.floor.groups
        );
        outln!(
            "  secret strand: {}",
            if spec.require_secret {
                "mandatory"
            } else {
                "optional (first contact allowed)"
            }
        );
        outln!("  strands:");
        for s in &spec.strands {
            let role = match s.role {
                StrandRole::Primary => "primary",
                StrandRole::Optional => "optional",
                StrandRole::Standby => "standby",
            };
            let state = policy
                .registry()
                .alg_state(s.alg)
                .map_or_else(|| "unregistered".to_string(), |st| st.to_string());
            let mut notes: Vec<&str> = Vec::new();
            if policy.registry().alg_counts(s.alg) {
                notes.push("counted");
            }
            if policy.registry().alg_held(s.alg) {
                notes.push("held");
            }
            if s.role == StrandRole::Standby {
                notes.push(if policy.standby_enabled(s.alg) {
                    "enabled"
                } else {
                    "not enabled"
                });
            }
            outln!(
                "    {:<28} {:<9} {:<10} {}",
                s.alg.name(),
                role,
                state,
                notes.join(", ")
            );
        }
        let names = |v: &[abri::AlgId]| v.iter().map(|a| a.name()).collect::<Vec<_>>().join(" + ");
        outln!("  operational signature: {}", names(&spec.operational_sig));
        outln!("  authority signature: {}", names(&spec.authority_sig));
        outln!("  escape signature: {}", names(&spec.escape_sig));
        let woven = policy.woven_strands(profile, true);
        let (fam, grp) = policy.counted(&woven);
        outln!(
            "  counted now (with the secret strand): {} families, {} groups",
            fam.len(),
            grp.len()
        );
    }
    outln!();
    outln!("registry (implementation, version, state):");
    for (id, entry) in policy.registry().iter() {
        outln!(
            "  {:<28} {:<26} v{:<3} {:<11}{}{}",
            id.alg.name(),
            id.implementation,
            id.version,
            entry.state.to_string(),
            if entry.hold { " hold" } else { "" },
            if entry.risk_accepted {
                " risk-accepted"
            } else {
                ""
            }
        );
    }
    Ok(())
}

/// `abri intents`.
pub fn intents(p: Parsed) -> CliResult {
    p.done()?;
    let purposes: Vec<(&str, &str)> = abri::preset::GENERIC
        .iter()
        .chain(abri::Preset::ALL.iter().flat_map(|p| p.intents().iter()))
        .map(|s| (s.name, s.purpose))
        .collect();
    outln!(
        "{:<22} {:<8} {:<12} {:<14} purpose",
        "intent",
        "profile",
        "secrecy",
        "first contact"
    );
    for i in all_intents() {
        let purpose = purposes
            .iter()
            .find(|(n, _)| *n == i.name)
            .map_or("", |(_, p)| *p);
        outln!(
            "{:<22} {:<8} {:<12} {:<14} {}",
            i.name,
            i.profile.name(),
            years_text(i.secrecy_secs),
            if i.first_contact {
                "allowed"
            } else {
                "refused"
            },
            purpose
        );
    }
    Ok(())
}

/// `abri keystore put-identity|put-peer|list|delete`: maintains a key store directory
/// ([`abri::FileKeyStore`]) that `seal --to-name` and `open --id-name` read.
pub fn keystore(mut args: Vec<String>) -> CliResult {
    if args.is_empty() {
        return Err(usage(
            "keystore needs a subcommand: put-identity, put-peer, list or delete",
        ));
    }
    let sub = args.remove(0);
    let mut p = Parsed::parse(&args, &["unprotected"])?;
    let dir = p.req("dir")?;
    let store = abri::FileKeyStore::new(dir);
    let store_passphrase = p.opt("store-passphrase-file")?;
    let protected = store_passphrase.is_some();
    let store = match store_passphrase {
        Some(f) => store
            .with_passphrase(&read_passphrase(&f)?)
            .map_err(|e| crypto("key store", e))?,
        None => store,
    };
    let fail = |what: &str, e: abri::Error| from_open(what, e);
    match sub.as_str() {
        "put-identity" => {
            let name = p.req("name")?;
            let id = load_identity(&p.req("id")?, p.opt("passphrase-file")?.as_deref())?;
            let unprotected = p.flag("unprotected");
            p.done()?;
            if !protected && !unprotected {
                return Err(usage(
                    "put-identity stores the secret keys: give --store-passphrase-file to protect \
                     them with a pass phrase, or --unprotected to store them as plain secret bytes \
                     that rely on file permissions only",
                ));
            }
            abri::KeyStore::put_identity(&store, &name, &id).map_err(|e| fail("key store", e))?;
            outln!(
                "stored identity {name:?} ({} relationship(s))",
                id.relationships().len()
            );
        }
        "put-peer" => {
            let name = p.req("name")?;
            let bundle = load_peer(&read_secret_input(&p.req("pub")?)?)?;
            p.done()?;
            abri::KeyStore::put_peer(&store, &name, &bundle).map_err(|e| fail("key store", e))?;
            outln!(
                "stored peer {name:?} (fingerprint {})",
                bundle.fingerprint_hex()
            );
        }
        "list" => {
            p.done()?;
            for n in abri::KeyStore::list_identities(&store).map_err(|e| fail("key store", e))? {
                outln!("identity {n}");
            }
            for n in abri::KeyStore::list_peers(&store).map_err(|e| fail("key store", e))? {
                outln!("peer {n}");
            }
        }
        "delete" => {
            let kind = p.req("kind")?;
            let name = p.req("name")?;
            p.done()?;
            let gone = match kind.as_str() {
                "identity" => abri::KeyStore::delete_identity(&store, &name),
                "peer" => abri::KeyStore::delete_peer(&store, &name),
                _ => return Err(usage("--kind is identity or peer")),
            }
            .map_err(|e| fail("key store", e))?;
            outln!("{}", if gone { "deleted" } else { "nothing to delete" });
        }
        other => return Err(usage(format!("unknown keystore subcommand {other:?}"))),
    }
    Ok(())
}
