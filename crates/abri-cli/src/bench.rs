// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! `abri bench`: one line naming the machine, then one markdown table of medians.

use std::time::{Duration, Instant};

use abri::{
    Engine, Expect, Identity, PadSecret, PasswordParams, PasswordStore, PeerBundle, Profile, Role,
    SecretStrand, StreamAcceptor, StreamSession, MESSAGE_OVERHEAD,
};
use abri_envelope::{record_len_with, wrap_encoded_len_layers, PadMode};
use abri_sig::{AuthorityComposite, AuthoritySuite};

use crate::args::Parsed;
use crate::error::{crypto, usage, CliResult};
use crate::util::thousands;

/// Operations slower than this run at most [`SLOW_RUNS`] times.
const SLOW: Duration = Duration::from_secs(1);
const SLOW_RUNS: usize = 3;
const DEFAULT_ITERATIONS: usize = 20;

struct Row {
    operation: String,
    profile: String,
    size: usize,
    median: Duration,
}

fn median(samples: &mut [Duration]) -> Duration {
    samples.sort();
    let n = samples.len();
    if !n.is_multiple_of(2) {
        samples[n / 2]
    } else {
        (samples[n / 2 - 1] + samples[n / 2]) / 2
    }
}

/// Runs `f` up to `iterations` times (3 times when the first run takes longer than a second)
/// and returns the median. `f` receives the index of the run.
fn measure(iterations: usize, mut f: impl FnMut(usize) -> CliResult) -> CliResult<Duration> {
    let mut samples = Vec::with_capacity(iterations);
    let mut runs = iterations;
    let mut i = 0;
    while i < runs {
        let t = Instant::now();
        f(i)?;
        let d = t.elapsed();
        samples.push(d);
        if i == 0 && d >= SLOW {
            runs = runs.min(SLOW_RUNS);
        }
        i += 1;
    }
    Ok(median(&mut samples))
}

fn fmt_duration(d: Duration) -> String {
    let ns = d.as_nanos();
    if ns < 1_000 {
        format!("{ns} ns")
    } else if ns < 1_000_000 {
        format!("{:.2} us", ns as f64 / 1e3)
    } else if ns < 1_000_000_000 {
        format!("{:.2} ms", ns as f64 / 1e6)
    } else {
        format!("{:.2} s", ns as f64 / 1e9)
    }
}

fn cpu_name() -> String {
    std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|t| {
            t.lines()
                .find(|l| l.starts_with("model name") || l.starts_with("Hardware"))
                .and_then(|l| l.split_once(':'))
                .map(|(_, v)| v.trim().to_string())
        })
        .unwrap_or_else(|| format!("unknown CPU ({})", std::env::consts::ARCH))
}

fn os_name() -> String {
    let pretty = std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("PRETTY_NAME="))
                .map(|v| v.trim_matches('"').to_string())
        });
    match pretty {
        Some(p) => format!("{p} ({} {})", std::env::consts::OS, std::env::consts::ARCH),
        None => format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
    }
}

fn profile_title(p: Profile) -> &'static str {
    match p {
        Profile::Compact => "Compact",
        Profile::Default => "Default",
        Profile::Maximum => "Maximum",
    }
}

fn intent_of(p: Profile) -> &'static str {
    p.name()
}

fn fail<T>(what: &str, e: impl std::fmt::Display) -> CliResult<T> {
    Err(crypto(what, e))
}

/// A recipient with a relationship secret installed, and its bundle with the secret attached.
fn party(id: &[u8], profile: Profile) -> CliResult<(Identity, PeerBundle)> {
    let mut identity =
        Identity::generate_for(id, &[profile]).or_else(|e| fail("key generation", e))?;
    let secret = SecretStrand::generate().or_else(|e| fail("secret generation", e))?;
    identity
        .install_secret("bench-sender", secret.clone())
        .or_else(|e| fail("installing the secret", e))?;
    let bundle = identity
        .export_public()
        .or_else(|e| fail("export", e))?
        .with_secret(secret);
    Ok((identity, bundle))
}

fn bench_keygen(rows: &mut Vec<Row>, n: usize) -> CliResult {
    for p in Profile::ALL {
        let mut size = 0;
        let median = measure(n, |_| {
            let id = Identity::generate_for(b"bench", &[p]).or_else(|e| fail("keygen", e))?;
            size = id
                .export_public()
                .or_else(|e| fail("export", e))?
                .to_bytes()
                .len();
            Ok(())
        })?;
        rows.push(Row {
            operation: "identity keygen (public bundle size)".into(),
            profile: profile_title(p).into(),
            size,
            median,
        });
    }
    Ok(())
}

/// The real encoded size of the first wrap and of the record (without the signature frame), as
/// the code computes them, checked against the sealed envelope: a stale figure cannot be printed.
fn real_sizes(
    envelope: &[u8],
    info: &abri::EnvelopeInfo,
    plaintext_len: usize,
) -> CliResult<(usize, usize)> {
    let r = &info.record;
    let recipients: Vec<(usize, &[abri::AlgId])> = r
        .wraps
        .iter()
        .map(|w| (w.recipient_id.len(), w.algs.as_slice()))
        .collect();
    let wrap = wrap_encoded_len_layers(recipients[0].0, recipients[0].1, r.layers)
        .or_else(|e| fail("wrap size", e))?;
    let record = abri::unpack(envelope)
        .or_else(|e| fail("unpack", e))?
        .record
        .len();
    let expected = record_len_with(
        plaintext_len,
        r.chunk_size,
        r.intent.len(),
        r.sender.len(),
        &recipients,
        r.layers,
        PadMode::default(),
    )
    .or_else(|e| fail("record size", e))?;
    if expected != record {
        return fail(
            "record size",
            "computed size differs from the sealed record",
        );
    }
    Ok((wrap, record))
}

fn bench_records(rows: &mut Vec<Row>, n: usize) -> CliResult {
    let engine = Engine::new();
    let data = vec![0x5au8; 1024];
    for p in Profile::ALL {
        let (identity, bundle) = party(b"bench-recipient", p)?;
        let intent = intent_of(p);
        let mut envelope = Vec::new();
        let seal = measure(n, |_| {
            envelope = engine
                .seal(intent, std::slice::from_ref(&bundle), &data)
                .or_else(|e| fail("seal", e))?;
            Ok(())
        })?;
        let info = abri::inspect(&envelope).or_else(|e| fail("inspect", e))?;
        let (wrap, record) = real_sizes(&envelope, &info, data.len())?;
        let label = format!(
            "(wrap {} B, record {} B)",
            thousands(wrap),
            thousands(record)
        );
        rows.push(Row {
            operation: format!("seal 1 KiB {label}"),
            profile: profile_title(p).into(),
            size: envelope.len(),
            median: seal,
        });
        let expect = Expect::intent(intent);
        let open = measure(n, |_| {
            let opened = engine
                .open(&identity, &envelope, &expect)
                .or_else(|e| fail("open", e))?;
            if opened.plaintext[..] != data[..] {
                return fail("open", "plaintext differs");
            }
            Ok(())
        })?;
        rows.push(Row {
            operation: format!("open 1 KiB {label}"),
            profile: profile_title(p).into(),
            size: envelope.len(),
            median: open,
        });
    }
    Ok(())
}

fn bench_rewrap(rows: &mut Vec<Row>, n: usize) -> CliResult {
    let engine = Engine::new();
    let data = vec![0x5au8; 1024];
    for (p, intent) in [
        (Profile::Compact, "payment-notice"),
        (Profile::Default, "payment-instruction"),
    ] {
        let (switch, switch_bundle) = party(b"bench-switch", p)?;
        let (mut bank, bank_bundle) = party(b"bench-bank", p)?;
        // A hop-by-hop re-wrap carries the masked payload, so the pad is an independent secret
        // that the sender shares with the bank and the switch never holds.
        let pad = PadSecret::generate(1).or_else(|e| fail("pad secret", e))?;
        bank.install_pad_secret(pad.clone())
            .or_else(|e| fail("installing the pad secret", e))?;
        let switch_bundle = switch_bundle.with_pad_secret(pad);
        let sealed = engine
            .seal(intent, std::slice::from_ref(&switch_bundle), &data)
            .or_else(|e| fail("seal", e))?;
        let mut hop = Vec::new();
        let expect = Expect::intent(intent);
        let median = measure(n, |_| {
            hop = engine
                .rewrap(
                    &switch,
                    &sealed,
                    &expect,
                    std::slice::from_ref(&bank_bundle),
                )
                .or_else(|e| fail("rewrap", e))?;
            Ok(())
        })?;
        // The re-wrapped record must open at the bank: a size row for an unopenable record is
        // never printed.
        engine
            .open(&bank, &hop, &expect)
            .or_else(|e| fail("opening the re-wrapped record", e))?;
        rows.push(Row {
            operation: format!("rewrap data key, payload untouched ({intent})"),
            profile: profile_title(p).into(),
            size: hop.len(),
            median,
        });
    }
    Ok(())
}

fn bench_stream(rows: &mut Vec<Row>, n: usize) -> CliResult {
    let engine = Engine::new();
    let bob = Identity::generate_for(b"bench-api", &[Profile::Compact])
        .or_else(|e| fail("key generation", e))?;
    let peer = bob.export_public().or_else(|e| fail("export", e))?;
    let (mut client, handshake) = StreamSession::initiate(&engine, "api-window", &peer, 1)
        .or_else(|e| fail("initiate", e))?;
    let acceptor = StreamAcceptor::new();
    let expect = Expect::intent("api-window").allow_first_contact(true);
    let mut server = StreamSession::accept(&engine, &acceptor, &bob, &handshake, &expect)
        .or_else(|e| fail("accept", e))?;
    if client.role() != Role::Initiator {
        return fail("stream", "unexpected role");
    }
    let body = vec![0x5au8; 1024];
    let mut messages: Vec<Vec<u8>> = Vec::new();
    let seal = measure(n, |_| {
        messages.push(
            client
                .seal(&body, b"bench")
                .or_else(|e| fail("stream seal", e))?,
        );
        Ok(())
    })?;
    let size = messages[0].len();
    let overhead = size - body.len();
    if overhead != MESSAGE_OVERHEAD {
        return fail(
            "stream",
            "per-message overhead differs from the documented value",
        );
    }
    rows.push(Row {
        operation: format!("stream message seal 1 KiB (overhead {overhead} B)"),
        profile: "Compact".into(),
        size,
        median: seal,
    });
    let open = measure(n, |i| {
        let plain = server
            .open(&messages[i], b"bench")
            .or_else(|e| fail("stream open", e))?;
        if plain[..] != body[..] {
            return fail("stream open", "plaintext differs");
        }
        Ok(())
    })?;
    rows.push(Row {
        operation: format!("stream message open 1 KiB (overhead {overhead} B)"),
        profile: "Compact".into(),
        size,
        median: open,
    });
    Ok(())
}

fn bench_signatures(rows: &mut Vec<Row>, n: usize) -> CliResult {
    let msg = vec![0xa5u8; 1024];
    for (p, name) in [
        (Profile::Compact, "ML-DSA-65 with P-384"),
        (Profile::Maximum, "ML-DSA-87 with P-384"),
    ] {
        let id = Identity::generate_for(b"bench-signer", &[p]).or_else(|e| fail("keygen", e))?;
        let bundle = id.export_public().or_else(|e| fail("export", e))?;
        let mut sig = Vec::new();
        let sign = measure(n, |_| {
            sig = id.sign(&msg, b"").or_else(|e| fail("sign", e))?;
            Ok(())
        })?;
        rows.push(Row {
            operation: "operational sign 1 KiB (signature size)".into(),
            profile: name.into(),
            size: sig.len(),
            median: sign,
        });
        let verify = measure(n, |_| {
            bundle
                .verify(&msg, &sig, b"")
                .or_else(|e| fail("verify", e))
        })?;
        rows.push(Row {
            operation: "operational verify 1 KiB (signature size)".into(),
            profile: name.into(),
            size: sig.len(),
            median: verify,
        });
    }
    for (suite, name) in [
        (
            AuthoritySuite::MlDsa65P384Sha2_128s,
            "ML-DSA-65, P-384, SLH-DSA-128s",
        ),
        (
            AuthoritySuite::MlDsa87P384Sha2_256s,
            "ML-DSA-87, P-384, SLH-DSA-256s",
        ),
    ] {
        let auth = AuthorityComposite::new(suite);
        let (pk, sk) = auth.keygen().or_else(|e| fail("authority keygen", e))?;
        let mut sig = Vec::new();
        let sign = measure(n, |_| {
            sig = auth
                .sign(&sk, &msg, b"")
                .or_else(|e| fail("authority sign", e))?;
            Ok(())
        })?;
        rows.push(Row {
            operation: "authority sign 1 KiB (signature size)".into(),
            profile: name.into(),
            size: sig.len(),
            median: sign,
        });
        let verify = measure(n, |_| {
            auth.verify(&pk, &msg, &sig, b"")
                .or_else(|e| fail("authority verify", e))
        })?;
        rows.push(Row {
            operation: "authority verify 1 KiB (signature size)".into(),
            profile: name.into(),
            size: sig.len(),
            median: verify,
        });
    }
    Ok(())
}

fn bench_password(rows: &mut Vec<Row>, n: usize) -> CliResult {
    let engine = Engine::new();
    let (_vault, protector) = party(b"bench-vault", Profile::Maximum)?;
    let params = PasswordParams::default();
    let (store, _sealed) = PasswordStore::create(&engine, &protector, params)
        .or_else(|e| fail("password store", e))?;
    let mut encoded = String::new();
    let median = measure(n, |_| {
        encoded = store
            .hash(b"benchmark password")
            .or_else(|e| fail("password hash", e))?;
        Ok(())
    })?;
    rows.push(Row {
        operation: format!(
            "Argon2id hash, default parameters (m={} MiB, t={}, p={}); size is the encoded hash",
            params.m_cost / 1024,
            params.t_cost,
            params.p_cost
        ),
        profile: "Maximum pepper".into(),
        size: encoded.len(),
        median,
    });
    Ok(())
}

/// `abri bench`.
pub fn run(mut p: Parsed) -> CliResult {
    let n = match p.opt("iterations")? {
        None => DEFAULT_ITERATIONS,
        Some(t) => t
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=100_000).contains(n))
            .ok_or_else(|| usage("--iterations must be a number from 1 to 100000"))?,
    };
    p.done()?;
    let build = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    outln!(
        "bench: CPU {} | OS {} | build profile {} | median of {} runs (3 for operations slower than 1 s)",
        cpu_name(),
        os_name(),
        build,
        n
    );
    let mut rows = Vec::new();
    bench_keygen(&mut rows, n)?;
    bench_records(&mut rows, n)?;
    bench_rewrap(&mut rows, n)?;
    bench_stream(&mut rows, n)?;
    bench_signatures(&mut rows, n)?;
    bench_password(&mut rows, n)?;
    outln!();
    outln!("| Operation | Profile | Size (bytes) | Median time |");
    outln!("|---|---|---:|---:|");
    for r in &rows {
        outln!(
            "| {} | {} | {} | {} |",
            r.operation,
            r.profile,
            thousands(r.size),
            fmt_duration(r.median)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn median_and_formatting() {
        let mut v = vec![
            Duration::from_millis(3),
            Duration::from_millis(1),
            Duration::from_millis(2),
        ];
        assert_eq!(median(&mut v), Duration::from_millis(2));
        let mut w = vec![Duration::from_millis(1), Duration::from_millis(3)];
        assert_eq!(median(&mut w), Duration::from_millis(2));
        assert_eq!(fmt_duration(Duration::from_nanos(500)), "500 ns");
        assert_eq!(fmt_duration(Duration::from_micros(1500)), "1.50 ms");
        assert_eq!(fmt_duration(Duration::from_millis(2500)), "2.50 s");
    }

    #[test]
    fn slow_operations_run_three_times() {
        let mut runs = 0;
        measure(20, |_| {
            runs += 1;
            std::thread::sleep(Duration::from_millis(1100));
            Ok(())
        })
        .unwrap();
        assert_eq!(runs, SLOW_RUNS);
    }
}
