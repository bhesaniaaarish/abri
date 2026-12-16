// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Integration tests of the `abri` binary.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("abri-cli-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }
    fn p(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_abri"));
    c.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    // Standard input is written from a thread so that a large input cannot deadlock against a
    // full output pipe.
    let mut si = child.stdin.take().unwrap();
    let data = stdin.map(<[u8]>::to_vec);
    let writer = std::thread::spawn(move || {
        if let Some(d) = data {
            let _ = si.write_all(&d);
        }
    });
    let out = child.wait_with_output().unwrap();
    writer.join().unwrap();
    out
}

fn ok(args: &[&str]) -> String {
    let o = run(args, None);
    assert!(
        o.status.success(),
        "{args:?} failed: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn code(args: &[&str]) -> i32 {
    run(args, None).status.code().unwrap()
}

fn keygen(t: &Tmp, profile: &str, name: &str) {
    ok(&[
        "keygen",
        "--profile",
        profile,
        "--out",
        &t.0.to_string_lossy(),
        "--name",
        name,
    ]);
}

/// Creates a secret, installs it in `name.id` and returns the path of the attached bundle.
fn provision(t: &Tmp, name: &str, secret: &str) -> String {
    let s = t.p(secret);
    if !Path::new(&s).exists() {
        ok(&["secret", "new", "--out", &s]);
    }
    ok(&[
        "secret",
        "install",
        "--id",
        &t.p(&format!("{name}.id")),
        "--secret",
        &s,
        "--peer",
        "sender",
    ]);
    let att = t.p(&format!("{name}.att"));
    ok(&[
        "secret",
        "attach",
        "--pub",
        &t.p(&format!("{name}.pub")),
        "--secret",
        &s,
        "--out",
        &att,
    ]);
    att
}

#[test]
fn keygen_writes_files_and_refuses_overwrite() {
    let t = Tmp::new("keygen");
    keygen(&t, "compact", "alice");
    let id = t.p("alice.id");
    assert!(Path::new(&id).exists() && Path::new(&t.p("alice.pub")).exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&id).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let dir = t.0.to_string_lossy().into_owned();
    assert_eq!(
        code(&[
            "keygen",
            "--profile",
            "compact",
            "--out",
            &dir,
            "--name",
            "alice"
        ]),
        1
    );
    ok(&[
        "keygen",
        "--profile",
        "compact",
        "--out",
        &dir,
        "--name",
        "alice",
        "--force",
    ]);
    assert_eq!(code(&["keygen", "--profile", "bogus", "--out", &dir]), 1);
    assert_eq!(code(&["keygen", "--out", &dir]), 1);
    assert_eq!(code(&["nonsense"]), 1);
    assert_eq!(code(&[]), 1);
}

#[test]
fn seal_open_round_trip_every_profile() {
    let t = Tmp::new("roundtrip");
    let data: Vec<u8> = (0..3000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(t.p("data"), &data).unwrap();
    for profile in ["compact", "default", "maximum"] {
        let name = format!("bob-{profile}");
        keygen(&t, profile, &name);
        let att = provision(&t, &name, &format!("{name}.secret"));
        let env = t.p(&format!("{name}.env"));
        let out = t.p(&format!("{name}.out"));
        ok(&[
            "seal",
            "--to",
            &att,
            "--intent",
            profile,
            "--in",
            &t.p("data"),
            "--out",
            &env,
        ]);
        ok(&[
            "open",
            "--id",
            &t.p(&format!("{name}.id")),
            "--intent",
            profile,
            "--in",
            &env,
            "--out",
            &out,
        ]);
        assert_eq!(std::fs::read(&out).unwrap(), data, "{profile}");
        // The receiver names the intents it expects; another intent is refused.
        assert_eq!(
            code(&[
                "open",
                "--id",
                &t.p(&format!("{name}.id")),
                "--intent",
                "payment-notice",
                "--in",
                &env,
                "--out",
                &t.p("wrong-intent")
            ]),
            2
        );
        assert_eq!(
            code(&[
                "open",
                "--id",
                &t.p(&format!("{name}.id")),
                "--in",
                &env,
                "--out",
                &t.p("no-intent")
            ]),
            1
        );
        // Default and Maximum need the secret strand: the plain bundle is refused (usage).
        if profile != "compact" {
            let plain = t.p(&format!("{name}.pub"));
            assert_eq!(
                code(&[
                    "seal",
                    "--to",
                    &plain,
                    "--intent",
                    profile,
                    "--in",
                    &t.p("data"),
                    "--out",
                    &t.p("x")
                ]),
                1
            );
        }
    }
    // Compact works at first contact with a plain bundle, through stdin and stdout.
    let plain = t.p("bob-compact.pub");
    let sealed = run(
        &[
            "seal", "--to", &plain, "--intent", "compact", "--in", "-", "--out", "-",
        ],
        Some(b"hello"),
    );
    assert!(sealed.status.success());
    std::fs::write(t.p("hello.env"), &sealed.stdout).unwrap();
    // First contact is refused unless the receiver allows it.
    assert_eq!(
        code(&[
            "open",
            "--id",
            &t.p("bob-compact.id"),
            "--intent",
            "compact",
            "--in",
            &t.p("hello.env"),
            "--out",
            "-",
        ]),
        2
    );
    let opened = ok(&[
        "open",
        "--id",
        &t.p("bob-compact.id"),
        "--intent",
        "compact",
        "--allow-first-contact",
        "--in",
        &t.p("hello.env"),
        "--out",
        "-",
    ]);
    assert_eq!(opened, "hello");
    // Associated data must match.
    ok(&[
        "seal",
        "--to",
        &plain,
        "--intent",
        "compact",
        "--in",
        &t.p("data"),
        "--out",
        &t.p("aad.env"),
        "--aad",
        "row-1",
    ]);
    assert_eq!(
        code(&[
            "open",
            "--id",
            &t.p("bob-compact.id"),
            "--intent",
            "compact",
            "--allow-first-contact",
            "--in",
            &t.p("aad.env"),
            "--out",
            &t.p("o"),
            "--aad",
            "row-2"
        ]),
        2
    );
    ok(&[
        "open",
        "--id",
        &t.p("bob-compact.id"),
        "--intent",
        "compact",
        "--allow-first-contact",
        "--in",
        &t.p("aad.env"),
        "--out",
        &t.p("o"),
        "--aad",
        "row-1",
    ]);
}

#[test]
fn rewrap_through_a_switch() {
    let t = Tmp::new("rewrap");
    keygen(&t, "compact", "switch");
    keygen(&t, "compact", "bank");
    let data = b"482913";
    std::fs::write(t.p("otp"), data).unwrap();
    ok(&[
        "seal",
        "--to",
        &t.p("switch.pub"),
        "--intent",
        "payment-notice",
        "--in",
        &t.p("otp"),
        "--out",
        &t.p("hop1"),
    ]);
    // The bank cannot open the first hop.
    assert_eq!(
        code(&[
            "open",
            "--intent",
            "payment-notice",
            "--allow-first-contact",
            "--id",
            &t.p("bank.id"),
            "--in",
            &t.p("hop1"),
            "--out",
            &t.p("x")
        ]),
        2
    );
    ok(&[
        "rewrap",
        "--intent",
        "payment-notice",
        "--allow-first-contact",
        "--id",
        &t.p("switch.id"),
        "--to",
        &t.p("bank.pub"),
        "--in",
        &t.p("hop1"),
        "--out",
        &t.p("hop2"),
    ]);
    ok(&[
        "open",
        "--intent",
        "payment-notice",
        "--allow-first-contact",
        "--id",
        &t.p("bank.id"),
        "--in",
        &t.p("hop2"),
        "--out",
        &t.p("otp.out"),
    ]);
    assert_eq!(std::fs::read(t.p("otp.out")).unwrap(), data);
    // The switch cannot open the second hop, and a stranger cannot re-wrap.
    assert_eq!(
        code(&[
            "open",
            "--intent",
            "payment-notice",
            "--allow-first-contact",
            "--id",
            &t.p("switch.id"),
            "--in",
            &t.p("hop2"),
            "--out",
            &t.p("x")
        ]),
        2
    );
    assert_eq!(
        code(&[
            "rewrap",
            "--intent",
            "payment-notice",
            "--allow-first-contact",
            "--id",
            &t.p("bank.id"),
            "--to",
            &t.p("bank.pub"),
            "--in",
            &t.p("hop1"),
            "--out",
            &t.p("x")
        ]),
        2
    );
}

#[test]
fn tamper_detection_exits_two() {
    let t = Tmp::new("tamper");
    keygen(&t, "compact", "carol");
    std::fs::write(t.p("data"), vec![7u8; 500]).unwrap();
    ok(&[
        "seal",
        "--to",
        &t.p("carol.pub"),
        "--intent",
        "compact",
        "--in",
        &t.p("data"),
        "--out",
        &t.p("env"),
    ]);
    let env = std::fs::read(t.p("env")).unwrap();
    for pos in [
        0,
        3,
        20,
        env.len() / 3,
        env.len() / 2,
        env.len() - 20,
        env.len() - 1,
    ] {
        let mut bad = env.clone();
        bad[pos] ^= 0x01;
        std::fs::write(t.p("bad"), &bad).unwrap();
        let o = run(
            &[
                "open",
                "--intent",
                "compact",
                "--allow-first-contact",
                "--id",
                &t.p("carol.id"),
                "--in",
                &t.p("bad"),
                "--out",
                &t.p("bad.out"),
            ],
            None,
        );
        assert_eq!(o.status.code(), Some(2), "flip at {pos}");
        assert!(
            !Path::new(&t.p("bad.out")).exists(),
            "no plaintext written at {pos}"
        );
    }
    assert_eq!(
        code(&[
            "open",
            "--intent",
            "compact",
            "--id",
            &t.p("carol.id"),
            "--in",
            &t.p("missing"),
            "--out",
            &t.p("o")
        ]),
        3
    );
}

#[test]
fn password_hash_and_verify() {
    let t = Tmp::new("password");
    keygen(&t, "maximum", "vault");
    let s = t.p("vault.secret");
    ok(&["secret", "new", "--out", &s]);
    let common = [
        "--id",
        &t.p("vault.id"),
        "--secret",
        &s,
        "--pepper",
        &t.p("pepper"),
        "--params",
        "default",
    ];
    let mut hash_args = vec!["password", "hash"];
    hash_args.extend(common);
    let o = run(&hash_args, Some(b"correct horse\n"));
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let hash = String::from_utf8(o.stdout).unwrap().trim().to_string();
    assert!(hash.starts_with("$argon2id$v=19$"));
    assert!(!hash.contains("correct horse"));
    let mut verify_args = vec!["password", "verify"];
    verify_args.extend(common);
    verify_args.extend(["--hash", &hash]);
    assert!(run(&verify_args, Some(b"correct horse\n")).status.success());
    assert_eq!(
        run(&verify_args, Some(b"wrong horse\n")).status.code(),
        Some(2)
    );
    // The password never travels through argv: an empty stdin is a usage error.
    assert_eq!(run(&verify_args, Some(b"")).status.code(), Some(1));
}

#[test]
fn inspect_policy_and_intents() {
    let t = Tmp::new("inspect");
    keygen(&t, "default", "dave");
    let att = provision(&t, "dave", "dave.secret");
    std::fs::write(t.p("data"), vec![1u8; 100]).unwrap();
    ok(&[
        "seal",
        "--to",
        &att,
        "--intent",
        "payment-instruction",
        "--in",
        &t.p("data"),
        "--out",
        &t.p("env"),
    ]);
    let text = ok(&["inspect", &t.p("env")]);
    assert!(text.contains("intent: payment-instruction"), "{text}");
    assert!(text.contains("profile: default"), "{text}");
    assert!(
        text.contains("ML-KEM-768") && text.contains("secret"),
        "{text}"
    );
    assert!(text.contains("recipient \"dave\""), "{text}");
    assert!(
        text.contains("locator tag") && text.contains("relationship and epoch hidden"),
        "{text}"
    );
    assert!(text.contains("content signature: none"), "{text}");
    assert_eq!(code(&["inspect", &t.p("data")]), 2);
    let pol = ok(&["policy", "show"]);
    assert!(
        pol.contains("profile maximum") && pol.contains("floor:") && pol.contains("Candidate"),
        "{pol}"
    );
    let intents = ok(&["intents"]);
    assert!(
        intents.contains("payment-notice") && intents.contains("pii-record"),
        "{intents}"
    );
}

#[test]
fn sign_and_verify() {
    let t = Tmp::new("sign");
    keygen(&t, "compact", "erin");
    std::fs::write(t.p("msg"), b"pay 100").unwrap();
    ok(&[
        "sign",
        "--id",
        &t.p("erin.id"),
        "--in",
        &t.p("msg"),
        "--out",
        &t.p("sig"),
    ]);
    assert!(ok(&[
        "verify",
        "--pub",
        &t.p("erin.pub"),
        "--in",
        &t.p("msg"),
        "--sig",
        &t.p("sig")
    ])
    .contains("valid"));
    std::fs::write(t.p("msg2"), b"pay 900").unwrap();
    assert_eq!(
        code(&[
            "verify",
            "--pub",
            &t.p("erin.pub"),
            "--in",
            &t.p("msg2"),
            "--sig",
            &t.p("sig")
        ]),
        2
    );
    assert_eq!(
        code(&[
            "verify",
            "--pub",
            &t.p("erin.pub"),
            "--in",
            &t.p("msg"),
            "--sig",
            &t.p("sig"),
            "--context",
            "x"
        ]),
        2
    );
}

#[test]
fn secret_split_join_and_protected_identity() {
    let t = Tmp::new("secret");
    let created = ok(&["secret", "new", "--out", &t.p("s")]);
    let split = ok(&[
        "secret",
        "split",
        "--in",
        &t.p("s"),
        "--out-a",
        &t.p("a"),
        "--out-b",
        &t.p("b"),
    ]);
    let kcv = split
        .lines()
        .find_map(|l| l.strip_prefix("check value: "))
        .expect("the check value is shown")
        .to_string();
    assert!(created.contains(&format!("check value: {kcv}")));
    assert_eq!(
        code(&[
            "secret",
            "join",
            "--a",
            &t.p("a"),
            "--b",
            &t.p("b"),
            "--kcv",
            "0000000000000000",
            "--out",
            &t.p("s3"),
        ]),
        2
    );
    assert_eq!(
        code(&[
            "secret",
            "join",
            "--a",
            &t.p("a"),
            "--b",
            &t.p("b"),
            "--out",
            &t.p("s3"),
        ]),
        1
    );
    ok(&[
        "secret",
        "join",
        "--a",
        &t.p("a"),
        "--b",
        &t.p("b"),
        "--kcv",
        &kcv,
        "--out",
        &t.p("s2"),
    ]);
    assert_eq!(
        std::fs::read(t.p("s")).unwrap(),
        std::fs::read(t.p("s2")).unwrap()
    );
    assert_eq!(code(&["secret", "new", "--out", &t.p("s")]), 1);
    std::fs::write(t.p("pass"), "a long pass phrase\n").unwrap();
    ok(&[
        "keygen",
        "--profile",
        "compact",
        "--out",
        &t.0.to_string_lossy(),
        "--name",
        "frank",
        "--passphrase-file",
        &t.p("pass"),
    ]);
    std::fs::write(t.p("data"), b"x").unwrap();
    ok(&[
        "seal",
        "--to",
        &t.p("frank.pub"),
        "--intent",
        "compact",
        "--in",
        &t.p("data"),
        "--out",
        &t.p("env"),
    ]);
    assert_eq!(
        code(&[
            "open",
            "--intent",
            "compact",
            "--allow-first-contact",
            "--id",
            &t.p("frank.id"),
            "--in",
            &t.p("env"),
            "--out",
            &t.p("o")
        ]),
        1
    );
    ok(&[
        "open",
        "--intent",
        "compact",
        "--allow-first-contact",
        "--id",
        &t.p("frank.id"),
        "--passphrase-file",
        &t.p("pass"),
        "--in",
        &t.p("env"),
        "--out",
        &t.p("o"),
    ]);
    std::fs::write(t.p("badpass"), "wrong\n").unwrap();
    assert_eq!(
        code(&[
            "open",
            "--intent",
            "compact",
            "--allow-first-contact",
            "--id",
            &t.p("frank.id"),
            "--passphrase-file",
            &t.p("badpass"),
            "--in",
            &t.p("env"),
            "--out",
            &t.p("o")
        ]),
        2
    );
}

#[test]
fn signed_seal_and_required_signer() {
    let t = Tmp::new("signed");
    keygen(&t, "default", "gina");
    keygen(&t, "compact", "payer");
    keygen(&t, "compact", "other");
    let att = provision(&t, "gina", "gina.secret");
    std::fs::write(t.p("data"), b"pay 10").unwrap();
    ok(&[
        "seal",
        "--to",
        &att,
        "--intent",
        "payment-instruction",
        "--sign",
        &t.p("payer.id"),
        "--in",
        &t.p("data"),
        "--out",
        &t.p("env"),
    ]);
    assert!(ok(&["inspect", &t.p("env")]).contains("content signature: present"));
    let opened = run(
        &[
            "open",
            "--id",
            &t.p("gina.id"),
            "--intent",
            "payment-instruction",
            "--signer",
            &t.p("payer.pub"),
            "--in",
            &t.p("env"),
            "--out",
            &t.p("out"),
        ],
        None,
    );
    assert!(opened.status.success());
    assert!(String::from_utf8_lossy(&opened.stdout).contains("signed by"));
    assert_eq!(std::fs::read(t.p("out")).unwrap(), b"pay 10");
    assert_eq!(
        code(&[
            "open",
            "--id",
            &t.p("gina.id"),
            "--intent",
            "payment-instruction",
            "--signer",
            &t.p("other.pub"),
            "--in",
            &t.p("env"),
            "--out",
            &t.p("out2"),
        ]),
        2
    );
}

#[test]
fn bench_prints_one_table() {
    let out = ok(&["bench", "--iterations", "1"]);
    let lines: Vec<&str> = out.lines().filter(|l| !l.is_empty()).collect();
    assert!(lines[0].starts_with("bench: CPU "), "{}", lines[0]);
    assert!(lines[0].contains("build profile"));
    assert_eq!(
        lines[1],
        "| Operation | Profile | Size (bytes) | Median time |"
    );
    assert_eq!(out.matches("| Operation |").count(), 1);
    for needle in [
        "identity keygen",
        "seal 1 KiB",
        "open 1 KiB",
        "rewrap",
        "stream message seal",
        "stream message open",
        "operational sign",
        "operational verify",
        "authority sign",
        "authority verify",
        "Argon2id",
    ] {
        assert!(out.contains(needle), "missing {needle}");
    }
    assert!(out.contains("ML-DSA-65 with P-384") && out.contains("ML-DSA-87 with P-384"));
    assert_eq!(code(&["bench", "--iterations", "0"]), 1);
}

#[test]
fn selftest_passes() {
    let o = run(&["selftest"], None);
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(
        o.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(
        text.contains("0 failed") && !text.contains("FAIL"),
        "{text}"
    );
}

#[test]
fn help_and_version() {
    assert!(ok(&["help"]).contains("exit codes"));
    assert!(ok(&["--version"]).starts_with("abri "));
}

#[test]
fn authority_signed_seal_and_pairwise_path() {
    let t = Tmp::new("authority");
    keygen(&t, "compact", "bank");
    let att = provision(&t, "bank", "bank.secret");
    let dir = t.0.to_string_lossy().into_owned();
    let out = ok(&[
        "authority",
        "keygen",
        "--profile",
        "compact",
        "--out",
        &dir,
        "--name",
        "officer",
    ]);
    assert!(out.contains("officer.ak") && out.contains("fingerprint"));
    ok(&[
        "authority",
        "keygen",
        "--profile",
        "compact",
        "--out",
        &dir,
        "--name",
        "other",
    ]);
    // Exporting the public key again gives the same file.
    ok(&[
        "authority",
        "export",
        "--key",
        &t.p("officer.ak"),
        "--out",
        &t.p("again.apub"),
    ]);
    assert_eq!(
        std::fs::read(t.p("again.apub")).unwrap(),
        std::fs::read(t.p("officer.apub")).unwrap()
    );
    std::fs::write(t.p("data"), b"482913").unwrap();
    let seal = |extra: &[&str], out: &str| {
        let mut args = vec![
            "seal",
            "--to",
            &att,
            "--intent",
            "payment-notice",
            "--in",
            "",
            "--out",
            out,
        ];
        let data = t.p("data");
        args[6] = &data;
        args.extend_from_slice(extra);
        ok(&args)
    };
    let printed = seal(&["--sign-authority", &t.p("officer.ak")], &t.p("env"));
    assert!(printed.contains("signed by an authority key"));
    let open = |extra: &[&str]| {
        let env = t.p("env");
        let outp = t.p("out");
        let id = t.p("bank.id");
        let mut args = vec![
            "open",
            "--id",
            &id,
            "--intent",
            "payment-notice",
            "--in",
            &env,
            "--out",
            &outp,
        ];
        args.extend_from_slice(extra);
        run(&args, None)
    };
    let o = open(&["--authority-signer", &t.p("officer.apub")]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stdout).contains("signed by authority key"));
    assert_eq!(std::fs::read(t.p("out")).unwrap(), b"482913");
    assert_eq!(
        open(&["--authority-signer", &t.p("other.apub")])
            .status
            .code(),
        Some(2)
    );
    // A public bundle is not an authority public key.
    assert_eq!(
        open(&["--authority-signer", &t.p("bank.pub")])
            .status
            .code(),
        Some(1)
    );
    // A protected authority key needs its pass phrase.
    std::fs::write(t.p("pass"), b"correct horse\n").unwrap();
    ok(&[
        "authority",
        "keygen",
        "--profile",
        "compact",
        "--out",
        &dir,
        "--name",
        "locked",
        "--passphrase-file",
        &t.p("pass"),
    ]);
    let locked = |extra: &[&str]| {
        let mut args = vec![
            "seal",
            "--to",
            &att,
            "--intent",
            "payment-notice",
            "--in",
            "",
            "--out",
            "",
            "--sign-authority",
            "",
        ];
        let (data, outp, key) = (t.p("data"), t.p("locked.env"), t.p("locked.ak"));
        args[6] = &data;
        args[8] = &outp;
        args[10] = &key;
        args.extend_from_slice(extra);
        run(&args, None).status.code()
    };
    assert_eq!(locked(&[]), Some(1));
    assert_eq!(locked(&["--passphrase-file", &t.p("pass")]), Some(0));
    std::fs::write(t.p("wrong"), b"wrong\n").unwrap();
    assert_eq!(locked(&["--passphrase-file", &t.p("wrong")]), Some(2));
    // Both kinds of signature at once are refused.
    let both = run(
        &[
            "seal",
            "--to",
            &att,
            "--intent",
            "payment-notice",
            "--in",
            &t.p("data"),
            "--out",
            &t.p("x"),
            "--sign",
            &t.p("bank.id"),
            "--sign-authority",
            &t.p("officer.ak"),
        ],
        None,
    );
    assert_eq!(both.status.code(), Some(1));

    // The pairwise path: the relationship named in the wrap authenticates the sender.
    seal(&[], &t.p("env"));
    let first = open(&[]);
    let stdout = String::from_utf8_lossy(&first.stdout).into_owned();
    let rel = stdout
        .split("relationship ")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .expect("relationship printed")
        .to_string();
    let o = open(&["--relationship", &rel]);
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stdout).contains("authenticated by the relationship secret"));
    assert_eq!(
        open(&["--relationship", "00000000000000000000000000000000"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(open(&["--relationship", "zz"]).status.code(), Some(1));
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Writes a key event log signed with the authority composite that certifies the bundles in
/// `pubs` as recipient bundles, with one checkpoint certified now.
fn write_log(path: &str, pubs: &[&str]) -> String {
    use abri::kel::*;
    use abri_sig::{AuthorityComposite, AuthoritySuite};
    use std::sync::Arc;
    let suite = AuthoritySuite::MlDsa65P384Sha2_128s;
    let scheme: Arc<dyn KelScheme> = Arc::new(AuthorityComposite::new(suite));
    let t = unix_now();
    let (auth_pk, auth_sk) = scheme.keygen().unwrap();
    let k = |chain, pos| {
        LifeboatKeys::generate(scheme.as_ref(), ControllerId::ZERO, chain, pos).unwrap()
    };
    let (wk, wsk) = scheme.keygen().unwrap();
    let inc = Inception {
        authority: auth_pk,
        primary: k(Chain::Primary, INCEPTION_POSITIONS.0).commit(),
        reserve: k(Chain::Reserve, INCEPTION_POSITIONS.1).commit(),
        witnesses: WitnessConfig {
            f: 0,
            max_skew_secs: 10,
            keys: vec![wk],
        },
        // D * P = 3600 s and V = 3600 s: inside the default relying-party bounds.
        cadence: Cadence {
            period_secs: 1_800,
            validity_secs: 3_600,
        },
        reserve_delay: 2,
    };
    let ev = Event {
        controller: ControllerId::ZERO,
        seq: 0,
        prev: [0; 64],
        body: EventBody::Inception(inc),
    };
    let signed = SignedEvent::sign_authority(scheme.as_ref(), &auth_sk, ev).unwrap();
    let mut kel = Kel::incept(scheme.clone(), signed).unwrap();
    for p in pubs {
        let bundle = abri::PeerBundle::from_bytes(&std::fs::read(p).unwrap()).unwrap();
        let ev = kel.next_event(EventBody::BundleCertification {
            fingerprint: bundle.fingerprint(),
            kind: BundleKind::Recipient,
            valid_until: t + 86_400,
        });
        kel.append_event(SignedEvent::sign_authority(scheme.as_ref(), &auth_sk, ev).unwrap())
            .unwrap();
    }
    let mut witness = Witness::new(0, wsk, Arc::new(ManualClock::new(t)));
    let body = kel.next_checkpoint_body();
    let sig = witness.cosign(scheme.as_ref(), &kel, &body, t).unwrap();
    kel.append_checkpoint(Certificate::assemble(body, vec![sig]), t)
        .unwrap();
    std::fs::write(path, abri::encode_log(suite, kel.entries())).unwrap();
    kel.controller()
        .0
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn trust_anchor_from_a_key_event_log() {
    let t = Tmp::new("anchor");
    keygen(&t, "compact", "bank");
    keygen(&t, "compact", "stranger");
    let att = provision(&t, "bank", "bank.secret");
    let stranger = provision(&t, "stranger", "stranger.secret");
    let controller = write_log(&t.p("org.kel"), &[&t.p("bank.pub")]);
    let shown = ok(&["anchor", "show", "--log", &t.p("org.kel")]);
    assert!(shown.contains(&controller), "{shown}");
    assert!(shown.contains("not pinned"), "{shown}");
    let pinned = ok(&[
        "anchor",
        "show",
        "--log",
        &t.p("org.kel"),
        "--controller",
        &controller,
    ]);
    assert!(pinned.contains("(pinned)"), "{pinned}");
    assert!(shown.contains("generation      0"), "{shown}");
    assert!(shown.contains("bundles         1 certified"));
    assert!(shown.contains("fresh           yes"));
    assert!(shown.contains("succession      eligible"));
    std::fs::write(t.p("data"), b"1").unwrap();
    let sealed = run(
        &[
            "seal",
            "--to",
            &att,
            "--intent",
            "payment-notice",
            "--in",
            &t.p("data"),
            "--out",
            &t.p("env"),
            "--anchor",
            &t.p("org.kel"),
            "--anchor-controller",
            &controller,
        ],
        None,
    );
    assert!(
        sealed.status.success(),
        "{}",
        String::from_utf8_lossy(&sealed.stderr)
    );
    let opened = ok(&[
        "open",
        "--id",
        &t.p("bank.id"),
        "--intent",
        "payment-notice",
        "--in",
        &t.p("env"),
        "--out",
        &t.p("out"),
        "--anchor",
        &t.p("org.kel"),
        "--anchor-controller",
        &controller,
    ]);
    assert!(opened.contains("trust anchor checkpoint 1"), "{opened}");
    // An uncertified peer is refused before any cryptography (usage error, exit 1).
    let refused = run(
        &[
            "seal",
            "--to",
            &stranger,
            "--intent",
            "payment-notice",
            "--in",
            &t.p("data"),
            "--out",
            &t.p("env2"),
            "--anchor",
            &t.p("org.kel"),
            "--anchor-controller",
            &controller,
        ],
        None,
    );
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("trust anchor"));
    // A damaged log is refused (cryptographic failure, exit 2).
    let mut log = std::fs::read(t.p("org.kel")).unwrap();
    let n = log.len();
    log[n - 30] ^= 1;
    std::fs::write(t.p("bad.kel"), &log).unwrap();
    assert_eq!(code(&["anchor", "show", "--log", &t.p("bad.kel")]), 2);
    assert_eq!(code(&["anchor", "list"]), 1);
    // --anchor without the pinned controller is a usage error, and a log of
    // another controller (a substituted file) is refused.
    let (data, env3) = (t.p("data"), t.p("env3"));
    let seal_with = |extra: &[&str]| {
        let mut a = vec![
            "seal",
            "--to",
            &att,
            "--intent",
            "payment-notice",
            "--in",
            &data,
            "--out",
            &env3,
        ];
        a.extend_from_slice(extra);
        code(&a)
    };
    let org = t.p("org.kel");
    assert_eq!(seal_with(&["--anchor", &org]), 1);
    let other = write_log(&t.p("other.kel"), &[&t.p("bank.pub")]);
    let rogue = t.p("other.kel");
    assert_eq!(
        seal_with(&["--anchor", &rogue, "--anchor-controller", &controller]),
        2
    );
    assert_eq!(
        seal_with(&["--anchor", &rogue, "--anchor-controller", &other]),
        0
    );
    // Bounds tighter than the log's cadence refuse it.
    assert_eq!(
        seal_with(&[
            "--anchor",
            &org,
            "--anchor-controller",
            &controller,
            "--anchor-min-delay",
            "7200"
        ]),
        2
    );
    assert_eq!(
        seal_with(&["--anchor", &org, "--anchor-controller", "abcd"]),
        1
    );
}

/// `secret install` refuses a relationship that is already installed; `--replace`
/// needs the installed secret's check value and the label it was installed for.
#[test]
fn secret_install_refuses_an_installed_relationship() {
    let t = Tmp::new("install-twice");
    keygen(&t, "compact", "bank");
    let s = t.p("s");
    let out = ok(&["secret", "new", "--out", &s]);
    let kcv = out
        .split("check value: ")
        .nth(1)
        .and_then(|v| v.split_whitespace().next())
        .expect("check value printed")
        .to_string();
    let id = t.p("bank.id");
    let install = |extra: &[&str]| {
        let mut args = vec!["secret", "install", "--id", &id, "--secret", &s];
        args.extend_from_slice(extra);
        code(&args)
    };
    assert_eq!(install(&["--peer", "payer-a"]), 0);
    assert_ne!(
        install(&["--peer", "payer-a"]),
        0,
        "a second install is refused"
    );
    assert_ne!(install(&["--peer", "payer-b"]), 0);
    assert_eq!(install(&["--peer", "payer-a", "--replace"]), 1);
    assert_eq!(install(&["--peer", "payer-a", "--old-kcv", &kcv]), 1);
    assert_ne!(
        install(&[
            "--peer",
            "payer-a",
            "--replace",
            "--old-kcv",
            "0000000000000000"
        ]),
        0
    );
    assert_ne!(
        install(&["--peer", "payer-b", "--replace", "--old-kcv", &kcv]),
        0,
        "the label is bound to the relationship"
    );
    assert_eq!(
        install(&["--peer", "payer-a", "--replace", "--old-kcv", &kcv]),
        0
    );
    assert_eq!(code(&["secret", "install", "--id", &id, "--secret", &s]), 1);
}

// ------------------------------------------------------------------ limits, pipes, renewal

/// The size limit is one setting for seal, open and rewrap, and an oversized
/// input is refused with the cause before it is read.
#[test]
fn max_envelope_flag_is_consistent_between_seal_open_and_inspect() {
    let t = Tmp::new("limit");
    keygen(&t, "compact", "bob");
    let pubf = t.p("bob.pub");
    let idf = t.p("bob.id");
    let data = t.p("data.bin");
    std::fs::write(&data, vec![7u8; 3 * 1024 * 1024]).unwrap();
    let env = t.p("data.env");
    // 3 MiB data with a 1 MiB limit: seal switches to the streamed layout instead of refusing.
    let o = run(
        &[
            "seal",
            "--to",
            &pubf,
            "--intent",
            "compact",
            "--in",
            &data,
            "--out",
            &env,
            "--max-envelope-mib",
            "1",
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{:?}", o.stderr);
    assert_eq!(std::fs::read(&env).unwrap()[0], 3);
    // Raised limit: sealed, and the default limit opens it as well (3 MiB < 64 MiB).
    ok(&[
        "seal",
        "--to",
        &pubf,
        "--intent",
        "compact",
        "--in",
        &data,
        "--out",
        &env,
        "--max-envelope-mib",
        "4",
    ]);
    let out = t.p("out.bin");
    ok(&[
        "open",
        "--id",
        &idf,
        "--intent",
        "compact",
        "--allow-first-contact",
        "--in",
        &env,
        "--out",
        &out,
    ]);
    assert_eq!(std::fs::read(&out).unwrap().len(), 3 * 1024 * 1024);
    // The envelope is refused by a smaller limit before it is read, with the cause.
    let o = run(
        &[
            "open",
            "--id",
            &idf,
            "--intent",
            "compact",
            "--allow-first-contact",
            "--in",
            &env,
            "--out",
            &t.p("o2"),
            "--max-envelope-mib",
            "1",
        ],
        None,
    );
    assert_eq!(o.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--max-envelope-mib"));
    assert_eq!(code(&["inspect", &env, "--max-envelope-mib", "1"]), 3);
    ok(&["inspect", &env]);
    // Bad values are usage errors.
    for bad in ["0", "5000", "x"] {
        assert_eq!(
            code(&["inspect", &env, "--max-envelope-mib", bad]),
            1,
            "{bad}"
        );
    }
}

/// Print-only commands end quietly on a closed pipe.
#[test]
fn closed_pipe_is_exit_3_without_a_panic() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_abri"))
        .args(["intents"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let o = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!err.contains("panicked"), "{err}");
    assert!(
        matches!(o.status.code(), Some(0) | Some(3)),
        "{:?}",
        o.status
    );
}

#[test]
fn policy_show_reports_the_validity() {
    let out = ok(&["policy", "show"]);
    assert!(out.contains("valid until:"), "{out}");
}

// ---------- streaming seal and open, key store ----------

fn pseudo(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i * 2654435761usize) >> 13) as u8)
        .collect()
}

#[test]
fn files_above_the_envelope_limit_stream_and_open() {
    let t = Tmp::new("stream");
    keygen(&t, "compact", "bob");
    let data = pseudo(3 * 1024 * 1024 + 123);
    std::fs::write(t.p("big.bin"), &data).unwrap();
    let pubf = t.p("bob.pub");
    // With a 1 MiB limit the byte path refuses; a file above the limit streams by itself.
    let out = ok(&[
        "seal",
        "--to",
        &pubf,
        "--intent",
        "compact",
        "--in",
        &t.p("big.bin"),
        "--out",
        &t.p("big.env"),
        "--max-envelope-mib",
        "1",
    ]);
    assert!(out.contains("as a stream of"), "{out}");
    assert_eq!(std::fs::read(t.p("big.env")).unwrap()[0], 3);
    // Opening needs no size flag: a streamed envelope is not read into memory.
    let out = ok(&[
        "open",
        "--id",
        &t.p("bob.id"),
        "--intent",
        "compact",
        "--allow-first-contact",
        "--in",
        &t.p("big.env"),
        "--out",
        &t.p("big.out"),
        "--max-envelope-mib",
        "1",
    ]);
    assert!(out.contains("opened 3,145,851 bytes"), "{out}");
    assert_eq!(std::fs::read(t.p("big.out")).unwrap(), data);
    // inspect reads the head only.
    let out = ok(&["inspect", &t.p("big.env")]);
    assert!(
        out.contains("(streamed)") && out.contains("intent: compact"),
        "{out}"
    );
    // A byte envelope still works through the same open command and inspect.
    ok(&[
        "seal",
        "--to",
        &pubf,
        "--intent",
        "compact",
        "--in",
        &t.p("big.bin"),
        "--out",
        &t.p("b.env"),
    ]);
    assert_eq!(std::fs::read(t.p("b.env")).unwrap()[0], 2);
    ok(&[
        "open",
        "--id",
        &t.p("bob.id"),
        "--intent",
        "compact",
        "--allow-first-contact",
        "--in",
        &t.p("b.env"),
        "--out",
        &t.p("b.out"),
    ]);
    assert_eq!(std::fs::read(t.p("b.out")).unwrap(), data);
}

#[test]
fn forced_stream_from_standard_input_and_to_standard_output() {
    let t = Tmp::new("stdin");
    keygen(&t, "compact", "bob");
    let data = pseudo(200_000);
    let sealed = run(
        &[
            "seal",
            "--to",
            &t.p("bob.pub"),
            "--intent",
            "compact",
            "--in",
            "-",
            "--out",
            "-",
            "--stream",
        ],
        Some(&data),
    );
    assert!(sealed.status.success());
    assert_eq!(sealed.stdout[0], 3);
    let opened = run(
        &[
            "open",
            "--id",
            &t.p("bob.id"),
            "--intent",
            "compact",
            "--allow-first-contact",
            "--in",
            "-",
            "--out",
            "-",
        ],
        Some(&sealed.stdout),
    );
    assert!(
        opened.status.success(),
        "{}",
        String::from_utf8_lossy(&opened.stderr)
    );
    assert_eq!(opened.stdout, data);
}

#[test]
fn a_damaged_stream_leaves_no_output_file() {
    let t = Tmp::new("damage");
    keygen(&t, "compact", "bob");
    std::fs::write(t.p("d.bin"), pseudo(300_000)).unwrap();
    ok(&[
        "seal",
        "--to",
        &t.p("bob.pub"),
        "--intent",
        "compact",
        "--in",
        &t.p("d.bin"),
        "--out",
        &t.p("d.env"),
        "--stream",
    ]);
    let mut env = std::fs::read(t.p("d.env")).unwrap();
    let n = env.len();
    env.truncate(n - 10);
    std::fs::write(t.p("cut.env"), &env).unwrap();
    let args = [
        "open",
        "--id",
        &t.p("bob.id"),
        "--intent",
        "compact",
        "--allow-first-contact",
        "--in",
        &t.p("cut.env"),
        "--out",
        &t.p("cut.out"),
    ];
    assert_eq!(code(&args), 2);
    assert!(!Path::new(&t.p("cut.out")).exists());
    // No temporary file is left either.
    let leftovers: Vec<_> = std::fs::read_dir(&t.0)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".abri-"))
        .collect();
    assert!(leftovers.is_empty());
}

#[test]
fn the_stream_limit_is_a_flag() {
    let t = Tmp::new("limit");
    keygen(&t, "compact", "bob");
    std::fs::write(t.p("l.bin"), pseudo(10_000)).unwrap();
    ok(&[
        "seal",
        "--to",
        &t.p("bob.pub"),
        "--intent",
        "compact",
        "--in",
        &t.p("l.bin"),
        "--out",
        &t.p("l.env"),
        "--stream",
    ]);
    assert_eq!(
        code(&[
            "seal",
            "--to",
            &t.p("bob.pub"),
            "--intent",
            "compact",
            "--in",
            &t.p("l.bin"),
            "--out",
            &t.p("x.env"),
            "--stream",
            "--max-stream-gib",
            "0"
        ]),
        1
    );
}

#[test]
fn key_store_directory_serves_seal_and_open() {
    let t = Tmp::new("ks");
    keygen(&t, "compact", "bob");
    let dir = t.p("store");
    // Storing secret keys needs an explicit choice: a store pass phrase or --unprotected.
    assert_eq!(
        code(&[
            "keystore",
            "put-identity",
            "--dir",
            &dir,
            "--name",
            "bob",
            "--id",
            &t.p("bob.id"),
        ]),
        1
    );
    ok(&[
        "keystore",
        "put-identity",
        "--dir",
        &dir,
        "--name",
        "bob",
        "--id",
        &t.p("bob.id"),
        "--unprotected",
    ]);
    ok(&[
        "keystore",
        "put-peer",
        "--dir",
        &dir,
        "--name",
        "bob",
        "--pub",
        &t.p("bob.pub"),
    ]);
    let listing = ok(&["keystore", "list", "--dir", &dir]);
    assert!(
        listing.contains("identity bob") && listing.contains("peer bob"),
        "{listing}"
    );
    std::fs::write(t.p("m.txt"), b"from the store").unwrap();
    ok(&[
        "seal",
        "--key-store",
        &dir,
        "--to-name",
        "bob",
        "--intent",
        "compact",
        "--in",
        &t.p("m.txt"),
        "--out",
        &t.p("m.env"),
    ]);
    ok(&[
        "open",
        "--key-store",
        &dir,
        "--id-name",
        "bob",
        "--intent",
        "compact",
        "--allow-first-contact",
        "--in",
        &t.p("m.env"),
        "--out",
        &t.p("m.out"),
    ]);
    assert_eq!(std::fs::read(t.p("m.out")).unwrap(), b"from the store");
    // Both --id and --id-name, or a missing name, are usage errors.
    assert_eq!(
        code(&[
            "open",
            "--key-store",
            &dir,
            "--id-name",
            "nobody",
            "--intent",
            "compact",
            "--in",
            &t.p("m.env"),
            "--out",
            &t.p("z")
        ]),
        2
    );
    assert_eq!(
        code(&[
            "open",
            "--intent",
            "compact",
            "--in",
            &t.p("m.env"),
            "--out",
            &t.p("z")
        ]),
        1
    );
    assert!(
        ok(&["keystore", "delete", "--dir", &dir, "--kind", "peer", "--name", "bob"])
            .contains("deleted")
    );
}

// ---------- nothing unverified is released ----------

/// Seals `data` as a signed stream from `payer` to `bank` and returns the envelope.
fn signed_stream(t: &Tmp, data: &[u8]) -> Vec<u8> {
    std::fs::write(t.p("s.bin"), data).unwrap();
    ok(&[
        "seal",
        "--to",
        &t.p("bank.pub"),
        "--intent",
        "payment-notice",
        "--in",
        &t.p("s.bin"),
        "--out",
        &t.p("s.env"),
        "--stream",
        "--sign",
        &t.p("payer.id"),
    ]);
    std::fs::read(t.p("s.env")).unwrap()
}

fn open_signed_args<'a>(t: &'a Tmp, input: &'a str, out: &'a str) -> Vec<String> {
    [
        "open",
        "--id",
        &t.p("bank.id"),
        "--intent",
        "payment-notice",
        "--allow-first-contact",
        "--signer",
        &t.p("payer.pub"),
        "--in",
        input,
        "--out",
        out,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// A signed stream with its trailer cut, opened to standard output: from a file (read twice)
/// and from standard input (buffered), the next process of the pipeline receives nothing.
#[test]
fn a_stream_that_does_not_verify_puts_nothing_on_standard_output() {
    let t = Tmp::new("stdout-cut");
    keygen(&t, "compact", "bank");
    keygen(&t, "compact", "payer");
    let data = pseudo(3_000_000);
    let env = signed_stream(&t, &data);
    std::fs::write(t.p("cut.env"), &env[..env.len() - 100]).unwrap();
    let from_file = open_signed_args(&t, &t.p("cut.env"), "-");
    let args: Vec<&str> = from_file.iter().map(String::as_str).collect();
    let o = run(&args, None);
    assert_eq!(o.status.code(), Some(2));
    assert!(o.stdout.is_empty(), "{} bytes released", o.stdout.len());
    let from_stdin = open_signed_args(&t, "-", "-");
    let args: Vec<&str> = from_stdin.iter().map(String::as_str).collect();
    let o = run(&args, Some(&env[..env.len() - 100]));
    assert_eq!(o.status.code(), Some(2));
    assert!(o.stdout.is_empty());
    // The genuine stream reaches standard output by both paths.
    let ok_file = open_signed_args(&t, &t.p("s.env"), "-");
    let args: Vec<&str> = ok_file.iter().map(String::as_str).collect();
    let o = run(&args, None);
    assert!(o.status.success());
    assert_eq!(o.stdout, data);
    let ok_stdin = open_signed_args(&t, "-", "-");
    let args: Vec<&str> = ok_stdin.iter().map(String::as_str).collect();
    let o = run(&args, Some(&env));
    assert!(o.status.success());
    assert_eq!(o.stdout, data);
    // From standard input beyond the memory limit: refused, nothing written, exit 3.
    let mut limited: Vec<&str> = args.clone();
    limited.extend_from_slice(&["--max-envelope-mib", "1"]);
    let o = run(&limited, Some(&env));
    assert_eq!(o.status.code(), Some(3));
    assert!(o.stdout.is_empty());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("nothing was written"), "{err}");
}

#[cfg(unix)]
fn names_in(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[cfg(unix)]
fn signal(pid: u32, sig: &str) {
    let st = Command::new("kill")
        .args([sig, &pid.to_string()])
        .status()
        .unwrap();
    assert!(st.success());
}

/// SIGTERM during a streamed open into a file and SIGINT during a streamed seal leave nothing
/// beside the target: the open stages without a name, the seal's temporary file is removed by
/// the termination handler.
#[cfg(unix)]
#[test]
fn termination_leaves_no_temporary_file() {
    use std::os::unix::process::ExitStatusExt;
    let t = Tmp::new("signals");
    keygen(&t, "compact", "bank");
    keygen(&t, "compact", "payer");
    let data = pseudo(2_000_000);
    let env = signed_stream(&t, &data);
    let before = names_in(&t.0);

    // Open from a pipe that delivers half of the envelope and then stalls.
    let args = open_signed_args(&t, "-", &t.p("plain.out"));
    let mut child = Command::new(env!("CARGO_BIN_EXE_abri"))
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut si = child.stdin.take().unwrap();
    si.write_all(&env[..env.len() / 2]).unwrap();
    si.flush().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(400));
    signal(child.id(), "-TERM");
    let st = child.wait().unwrap();
    drop(si);
    assert_eq!(st.signal(), Some(15), "{st:?}");
    assert_eq!(names_in(&t.0), before);

    // Seal from a stalled pipe: its temporary file exists, then SIGINT removes it.
    let mut child = Command::new(env!("CARGO_BIN_EXE_abri"))
        .args([
            "seal",
            "--to",
            &t.p("bank.pub"),
            "--intent",
            "payment-notice",
            "--in",
            "-",
            "--out",
            &t.p("x.env"),
            "--stream",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut si = child.stdin.take().unwrap();
    si.write_all(&data[..1_000_000]).unwrap();
    si.flush().unwrap();
    let mut seen = false;
    for _ in 0..50 {
        std::thread::sleep(std::time::Duration::from_millis(40));
        if names_in(&t.0).iter().any(|n| n.contains(".abri-tmp-")) {
            seen = true;
            break;
        }
    }
    assert!(seen, "no temporary file while sealing");
    signal(child.id(), "-INT");
    let st = child.wait().unwrap();
    drop(si);
    assert_eq!(st.signal(), Some(2), "{st:?}");
    assert_eq!(names_in(&t.0), before);
}

/// A streamed envelope is refused by `rewrap` with the reason, from the first byte, whatever its
/// size and the envelope limit.
#[test]
fn rewrap_refuses_a_streamed_envelope_with_the_reason() {
    let t = Tmp::new("rewrap-stream");
    keygen(&t, "compact", "bank");
    keygen(&t, "compact", "payer");
    signed_stream(&t, &pseudo(2_000_000));
    for input in [t.p("s.env"), "-".to_string()] {
        let stdin = std::fs::read(t.p("s.env")).unwrap();
        let o = run(
            &[
                "rewrap",
                "--id",
                &t.p("bank.id"),
                "--intent",
                "payment-notice",
                "--allow-first-contact",
                "--to",
                &t.p("payer.pub"),
                "--in",
                &input,
                "--out",
                &t.p("hop.env"),
                "--max-envelope-mib",
                if input == "-" { "8" } else { "1" },
            ],
            Some(&stdin),
        );
        assert_eq!(o.status.code(), Some(1));
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("cannot be re-wrapped"), "{err}");
    }
}

/// The warning that a record carries no relationship secret goes to standard error; the success
/// line on standard output is the same with and without it.
const NO_SECRET_WARNING: &str = "warning: this record carries no relationship secret";

#[test]
fn seal_without_a_secret_warns_on_stderr_and_keeps_the_success_line() {
    let t = Tmp::new("warn-no-secret");
    keygen(&t, "compact", "bob");
    std::fs::write(t.p("data"), b"hello").unwrap();
    let o = run(
        &[
            "seal",
            "--to",
            &t.p("bob.pub"),
            "--intent",
            "compact",
            "--in",
            &t.p("data"),
            "--out",
            &t.p("bob.env"),
        ],
        None,
    );
    assert!(o.status.success());
    let stdout = String::from_utf8_lossy(&o.stdout);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(stdout.starts_with("sealed 5 bytes into "));
    assert!(stdout.contains("(intent compact, 1 recipient(s))"));
    assert!(!stdout.contains("warning"), "stdout: {stdout}");
    assert!(stderr.contains(NO_SECRET_WARNING), "stderr: {stderr}");
    assert!(stderr.contains("abri secret new"), "stderr: {stderr}");
}

#[test]
fn seal_without_a_secret_to_stdout_keeps_the_envelope_clean() {
    let t = Tmp::new("warn-stdout");
    keygen(&t, "compact", "bob");
    let o = run(
        &[
            "seal",
            "--to",
            &t.p("bob.pub"),
            "--intent",
            "compact",
            "--in",
            "-",
            "--out",
            "-",
        ],
        Some(b"hello"),
    );
    assert!(o.status.success());
    assert!(!o.stdout.windows(7).any(|w| w == b"warning"));
    assert!(String::from_utf8_lossy(&o.stderr).contains(NO_SECRET_WARNING));
}

#[test]
fn a_streamed_seal_without_a_secret_warns_too() {
    let t = Tmp::new("warn-stream");
    keygen(&t, "compact", "bob");
    std::fs::write(t.p("data"), vec![7u8; 5000]).unwrap();
    let o = run(
        &[
            "seal",
            "--to",
            &t.p("bob.pub"),
            "--intent",
            "compact",
            "--in",
            &t.p("data"),
            "--out",
            &t.p("bob.env"),
            "--stream",
        ],
        None,
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stdout).contains("as a stream of"));
    assert!(String::from_utf8_lossy(&o.stderr).contains(NO_SECRET_WARNING));
}

#[test]
fn seal_with_a_secret_prints_no_warning() {
    let t = Tmp::new("warn-secret");
    std::fs::write(t.p("data"), b"hello").unwrap();
    for profile in ["compact", "default"] {
        let name = format!("bob-{profile}");
        keygen(&t, profile, &name);
        let att = provision(&t, &name, &format!("{name}.secret"));
        let o = run(
            &[
                "seal",
                "--to",
                &att,
                "--intent",
                profile,
                "--in",
                &t.p("data"),
                "--out",
                &t.p(&format!("{name}.env")),
            ],
            None,
        );
        assert!(o.status.success());
        assert!(String::from_utf8_lossy(&o.stdout).starts_with("sealed 5 bytes into "));
        assert!(
            o.stderr.is_empty(),
            "{profile}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

// ---------- single-use records need a durable replay store ----------

/// Seals one `payment-otp` record from `payer` to `bank` (signed, on the secret strand, as the
/// preset requires) and returns the envelope path.
fn single_use_record(t: &Tmp) -> String {
    keygen(t, "compact", "bank");
    keygen(t, "compact", "payer");
    let att = provision(t, "bank", "bank.secret");
    std::fs::write(t.p("otp"), b"492817").unwrap();
    ok(&[
        "seal",
        "--to",
        &att,
        "--intent",
        "payment-otp",
        "--sign",
        &t.p("payer.id"),
        "--in",
        &t.p("otp"),
        "--out",
        &t.p("otp.env"),
    ]);
    t.p("otp.env")
}

fn open_otp(t: &Tmp, env: &str, out: &str, extra: &[&str]) -> std::process::Output {
    let id = t.p("bank.id");
    let signer = t.p("payer.pub");
    let mut args = vec![
        "open",
        "--id",
        id.as_str(),
        "--intent",
        "payment-otp",
        "--signer",
        signer.as_str(),
        "--in",
        env,
        "--out",
        out,
    ];
    args.extend_from_slice(extra);
    run(&args, None)
}

#[test]
fn a_single_use_record_needs_a_durable_store_and_opens_once_across_processes() {
    let t = Tmp::new("single-use");
    let env = single_use_record(&t);
    let store = t.p("replay.store");

    // 1. No store: refused before any input is read, the flag is named, nothing is written.
    let out0 = t.p("out0");
    let r = open_otp(&t, &env, &out0, &[]);
    assert!(
        !r.status.success(),
        "a single-use record opened without a durable store"
    );
    assert!(String::from_utf8_lossy(&r.stderr).contains("--replay-store"));
    assert!(!Path::new(&out0).exists());

    // 2. A store that does not exist is refused unless its creation is asked for.
    let r = open_otp(&t, &env, &out0, &["--replay-store", &store]);
    assert!(!r.status.success());
    assert!(String::from_utf8_lossy(&r.stderr).contains("--create-replay-store"));
    assert!(!Path::new(&out0).exists());

    // 3. The first process opens the record and creates the store.
    let out1 = t.p("out1");
    let r = open_otp(
        &t,
        &env,
        &out1,
        &["--replay-store", &store, "--create-replay-store"],
    );
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    assert_eq!(std::fs::read(&out1).unwrap(), b"492817");

    // 4. A second, independent process refuses it and writes nothing.
    let out2 = t.p("out2");
    let r = open_otp(&t, &env, &out2, &["--replay-store", &store]);
    assert!(
        !r.status.success(),
        "the record opened twice across processes"
    );
    assert!(!Path::new(&out2).exists());

    // 5. A malformed store stops the open; it is never replaced by an in-memory one.
    let bad = t.p("bad.store");
    std::fs::write(&bad, b"not a store").unwrap();
    let out3 = t.p("out3");
    let r = open_otp(&t, &env, &out3, &["--replay-store", &bad]);
    assert!(!r.status.success());
    assert!(!Path::new(&out3).exists());
}

/// Two processes started together on one fresh record and one store: at most one opens it
/// (with FIX-M3, the second commit re-reads the store under its lock and is refused).
#[test]
fn concurrent_processes_open_a_single_use_record_at_most_once() {
    let t = Tmp::new("single-use-race");
    let env = single_use_record(&t);
    let store = t.p("race.store");
    std::fs::write(&store, [1u8, 0, 0, 0, 0]).unwrap(); // version 1, no identifier
    let spawn = |out: String| {
        let (env, store, id, signer) =
            (env.clone(), store.clone(), t.p("bank.id"), t.p("payer.pub"));
        std::thread::spawn(move || {
            Command::new(env!("CARGO_BIN_EXE_abri"))
                .args([
                    "open",
                    "--id",
                    id.as_str(),
                    "--intent",
                    "payment-otp",
                    "--signer",
                    signer.as_str(),
                    "--in",
                    env.as_str(),
                    "--out",
                    out.as_str(),
                    "--replay-store",
                    store.as_str(),
                ])
                .stdin(Stdio::null())
                .output()
                .unwrap()
        })
    };
    let a = spawn(t.p("ra"));
    let b = spawn(t.p("rb"));
    let opened = [a.join().unwrap(), b.join().unwrap()]
        .iter()
        .filter(|o| o.status.success())
        .count();
    assert!(opened <= 1, "one record opened {opened} times");
}

#[test]
fn a_file_is_classified_by_its_fixed_bytes_not_its_first_byte() {
    let t = Tmp::new("classify");
    keygen(&t, "compact", "bob");
    // Byte 0 says "byte envelope" (version 2) but byte 9, where the inner header version of a
    // byte envelope sits, is not RECORD_VERSION. The file is above the 1 MiB limit.
    let mut forged = vec![0u8; 2 * 1024 * 1024];
    forged[0] = 2;
    forged[9] = 0xff;
    std::fs::write(t.p("forged.env"), &forged).unwrap();
    let o = run(
        &[
            "open",
            "--id",
            &t.p("bob.id"),
            "--intent",
            "compact",
            "--allow-first-contact",
            "--in",
            &t.p("forged.env"),
            "--out",
            &t.p("forged.out"),
            "--max-envelope-mib",
            "1",
        ],
        None,
    );
    let err = String::from_utf8_lossy(&o.stderr);
    // Refused as not an envelope (exit 2), not routed by its first byte into a size refusal.
    assert_eq!(o.status.code(), Some(2), "{err}");
    assert!(
        err.contains("match neither the byte layout nor the streamed layout"),
        "{err}"
    );
    assert!(!err.contains("--max-envelope-mib"), "{err}");
    assert!(!std::path::Path::new(&t.p("forged.out")).exists());
    // Byte 0 says "streamed" (version 3) but byte 5 is not STREAM_RECORD_VERSION.
    let mut forged = vec![0u8; 64];
    forged[0] = 3;
    forged[5] = 0xff;
    std::fs::write(t.p("forged3.env"), &forged).unwrap();
    let o = run(&["inspect", &t.p("forged3.env")], None);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(2), "{err}");
    assert!(
        err.contains("match neither the byte layout nor the streamed layout"),
        "{err}"
    );
    // A file too short to carry either layout is refused the same way.
    std::fs::write(t.p("short.env"), [2u8, 0, 0]).unwrap();
    assert_eq!(code(&["inspect", &t.p("short.env")]), 2);
}
