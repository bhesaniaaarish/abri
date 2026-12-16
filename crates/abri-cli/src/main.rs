// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! `abri`: command-line tool of Abri.
//!
//! Exit codes: 0 success, 1 usage, 2 cryptographic failure (open or verify failed), 3 I/O. Errors
//! go to standard error without stack traces or secret material. The tool makes no network call.
//!
//! Part of Abri by Aarish Bhesania: encryption that survives quantum and AI attacks.

#![forbid(unsafe_code)]

/// Prints a line to standard output; a closed pipe ends the program quietly with exit code 3.
macro_rules! outln {
    () => { $crate::util::out_text(format_args!("\n")) };
    ($($arg:tt)*) => { $crate::util::out_text(format_args!("{}\n", format_args!($($arg)*))) };
}

/// Prints to standard output without a newline, with the same closed pipe handling.
macro_rules! outp {
    ($($arg:tt)*) => { $crate::util::out_text(format_args!($($arg)*)) };
}

/// Prints a line to standard error; a closed standard error is ignored.
macro_rules! warnln {
    ($($arg:tt)*) => { $crate::util::warn_text(format_args!("{}\n", format_args!($($arg)*))) };
}

mod args;
mod bench;
mod cmd;
mod error;
mod formats;
mod redteam;
mod selftest;
mod util;

use std::process::ExitCode;

use args::Parsed;
use error::{usage, CliResult};

const HELP: &str = "\
abri: encryption that survives quantum and AI attacks (Abri by Aarish Bhesania)
protects data so that it stays confidential and authentic even if algorithms break

usage: abri <command> [options]

keys
  keygen --profile compact|default|maximum[,...] --out <dir> [--name <n>] [--force]
         [--valid-days <n>] [--passphrase-file <f>]
                                   write <n>.id (secret, mode 0600) and <n>.pub
  export --id <f> --out <pub|-> [--alias <a>] [--valid-days <n>]
                                   write the public bundle of an identity or alias
secret strand (mandatory for the default and maximum profiles)
  secret new --out <f>             generate a relationship secret and its identifier
  secret split --in <f> --out-a <f> --out-b <f>
                                   split into two dual-control components; print the
                                   check value for both custodians
  secret join --a <f> --b <f> --kcv <hex> --out <f>
                                   join two components and verify the check value
  secret attach --pub <f> --secret <f> --out <f>
                                   attach the secret to a peer bundle (sender side)
  secret install --id <f> --secret <f> --peer <label> [--alias <a>]
                 [--replace --old-kcv <hex>]
                                   install the secret in an identity (recipient side), bound
                                   to the peer label; an installed relationship is refused
                                   unless --replace gives the installed secret's check value
authority keys (ML-DSA, SLH-DSA and ECDSA P-384; valid in worst-case mode)
  authority keygen --profile compact|default|maximum --out <dir> [--name <n>] [--force]
                   [--passphrase-file <f>]
                                   write <n>.ak (secret, mode 0600) and <n>.apub
  authority export --key <f> --out <apub|-> [--passphrase-file <f>]
trust anchor (a certified key event log file, magic ABRIKEL1)
  anchor show --log <f> [--controller <hex> [--inception <hex>] [--max-validity <s>]
              [--min-delay <s>]]
                                   controller, inception, cadence, checkpoint, freshness,
                                   certified bundles, delegations and the lifeboat diversity
                                   status; with --controller the log must match the pin
  every --anchor <log> needs --anchor-controller <128 hex digits> (the controller identifier
  obtained out of band) and takes --anchor-inception <hex>, --anchor-max-validity <s>
  (default 86400) and --anchor-min-delay <s> (smallest D * P, default 3600)
records (every envelope command takes --max-envelope-mib <n>, default 64: the limit applies to
        sealing and to opening, so raise it on both sides to handle larger data)
        a single-use intent (payment-otp) opens only with --replay-store <file>: the store
        makes a record open at most once across processes and restarts (keep it on a local
        file system with its <file>.lock sidecar, and back it up with the identity); a store
        that does not exist yet needs --create-replay-store
  seal --to <peer> [--to ...] --intent <name> --in <file|-> --out <file|-> [--aad <text>]
       [--sign <sender.id> | --sign-authority <key.ak>] [--anchor <log>]
       [--max-envelope-mib <n>] [--stream] [--max-stream-gib <n>]
       [--key-store <dir> [--store-passphrase-file <f>] --to-name <name> ...]
                                   add a content signature; with --anchor every peer
                                   bundle must be certified in the log; a file above the
                                   envelope limit, or --stream, is sealed chunk by chunk in
                                   constant memory (the output is written to a temporary file
                                   and renamed on success); --to-name takes peer bundles from
                                   a key store
  open (--id <f> | --key-store <dir> [--store-passphrase-file <f>] --id-name <name>)
       [--max-stream-gib <n>] --intent <name> [--intent ...] --in <file|-> --out <file|-> [--aad <text>]
       [--signer <peer.pub> ...] [--authority-signer <key.apub> ...]
       [--relationship <hex> ...] [--allow-first-contact] [--anchor <log>]
       [--max-envelope-mib <n>] [--replay-store <file> [--create-replay-store]]
                                   open only the expected intents (and signers, or the
                                   pairwise path of the named relationships); nothing is
                                   released before the whole envelope is verified: --out <file>
                                   appears only then, --out - reads a file input twice
                                   (verify, then write) and buffers standard input within
                                   the envelope limit (a longer stream is refused)
  keystore put-identity|put-peer|list|delete  --dir <d> [--store-passphrase-file <f>] ...
                                   keep identities and peer bundles in a key store directory
                                   (put-identity --name <n> --id <f> [--passphrase-file <f>]
                                   and --store-passphrase-file <f> or --unprotected,
                                   put-peer --name <n> --pub <f>, list, delete --kind identity|peer
                                   --name <n>)
  rewrap --id <switch.id> --intent <name> [--intent ...] --to <next peer> --in <file|->
         --out <file|-> [--signer ...] [--authority-signer ...] [--relationship ...]
         [--allow-first-contact] [--migrate] [--remask] [--anchor <log>]
         [--max-envelope-mib <n>] [--replay-store <file> [--create-replay-store]]
                                   re-wrap only the data key (payment relay hop); without
                                   --remask a relationship-padded record is refused (it
                                   cannot be carried); --remask unmasks the data key under
                                   the pad base, so this identity becomes a reader of the
                                   payload; --migrate opens Compromised strands
                                   (orchestrator only) and does not unmask unless --remask
                                   is also given
  inspect <envelope|-> [--max-envelope-mib <n>]
                                   header, intent, profile, strands and sizes (a streamed
                                   envelope is read by its head only)
signatures (operational composite: ML-DSA with ECDSA P-384)
  sign --id <f> --in <file|-> --out <sig|-> [--context <text>]
  verify --pub <f> --in <file|-> --sig <f> [--context <text>]
passwords (Argon2id with a sealed pepper; the password is read from standard input)
  password hash   --id <f> --secret <f> --pepper <f> [--params default|first]
  password verify --id <f> --secret <f> --pepper <f> (--hash <s> | --hash-file <f>)
policy
  policy show                      states, floors and profiles
  intents                          the built-in intents
checks
  selftest                         known-answer and canary checks of every public crate
  bench [--iterations <n>]         timings as one markdown table
  redteam [--only <id>[,<id>...]]  live attack simulation on the real code: one table of attacks,
                                   what the attacker had, and the result; exits 2 when any row
                                   differs from its expectation

exit codes: 0 success, 1 usage, 2 cryptographic failure, 3 input or output error
";

fn run(args: &[String]) -> CliResult {
    let Some(cmd) = args.first() else {
        return Err(usage("no command given"));
    };
    let rest = args[1..].to_vec();
    match cmd.as_str() {
        "help" | "--help" | "-h" => {
            outp!("{HELP}");
            Ok(())
        }
        "version" | "--version" | "-V" => {
            outln!("abri {} (Abri by Aarish Bhesania: encryption that survives quantum and AI attacks)", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "keygen" => cmd::keygen(Parsed::parse(&rest, &["force"])?),
        "export" => cmd::export(Parsed::parse(&rest, &[])?),
        "secret" => cmd::secret(rest),
        "authority" => cmd::authority(rest),
        "anchor" => cmd::anchor(rest),
        "seal" => cmd::seal(Parsed::parse(&rest, &["stream"])?),
        "keystore" => cmd::keystore(rest),
        "open" => cmd::open(Parsed::parse(
            &rest,
            &["allow-first-contact", "create-replay-store"],
        )?),
        "rewrap" => cmd::rewrap(Parsed::parse(
            &rest,
            &[
                "allow-first-contact",
                "migrate",
                "remask",
                "create-replay-store",
            ],
        )?),
        "inspect" => cmd::inspect_cmd(Parsed::parse(&rest, &[])?),
        "sign" => cmd::sign(Parsed::parse(&rest, &[])?),
        "verify" => cmd::verify(Parsed::parse(&rest, &[])?),
        "password" => cmd::password(rest),
        "policy" => cmd::policy(rest),
        "intents" => cmd::intents(Parsed::parse(&rest, &[])?),
        "selftest" => selftest::run(Parsed::parse(&rest, &[])?),
        "bench" => bench::run(Parsed::parse(&rest, &[])?),
        "redteam" => redteam::run(Parsed::parse(&rest, &[])?),
        other => Err(usage(format!("unknown command {other:?}"))),
    }
}

fn main() -> ExitCode {
    // Before any other thread starts: SIGINT, SIGTERM and SIGHUP remove every temporary file
    // this process created before it ends, and a verified streamed open is linked into place
    // instead of copied (Linux).
    if let Err(e) = abri_ffi::os::remove_temporary_files_on_termination() {
        eprintln!("abri: cannot install the termination handler: {}", e.kind());
        return ExitCode::from(error::EXIT_IO);
    }
    abri_ffi::os::install_linker();
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("abri: {e}");
            if e.code() == error::EXIT_USAGE {
                eprintln!("run 'abri help' for the list of commands");
            }
            ExitCode::from(e.code())
        }
    }
}
