// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! API request and response bodies in stream mode: one weave per window, a small fixed cost per
//! request, and stateless workers.
//!
//! Run with `cargo run --release --example api_payloads -p abri`.

use std::time::Instant;

use abri::{
    Engine, Expect, Identity, Preset, Profile, Role, SecretStrand, StreamAcceptor, StreamSession,
    MESSAGE_OVERHEAD,
};

fn main() -> abri::Result<()> {
    println!("== api_payloads ==");
    let engine = Engine::with_preset(Preset::ApiTraffic);
    let mut server = Identity::generate_for(b"api-gateway", &[Profile::Compact, Profile::Default])?;
    let secret = SecretStrand::generate()?;
    server.install_secret("api-client", secret.clone())?;
    let server_bundle = server.export_public()?.with_secret(secret);

    println!(
        "1. The client opens a window: one weave (intent api-window, Compact) seals a window seed."
    );
    let (mut client, handshake) =
        StreamSession::initiate(&engine, "api-window", &server_bundle, 20_261_210)?;
    println!(
        "   handshake envelope: {} bytes (once per window)",
        handshake.len()
    );
    // The gateway accepts each handshake once, refuses handshakes older than five minutes, and
    // accepts only the api-window intent from a provisioned client (no first contact).
    let acceptor = StreamAcceptor::new();
    let expect = Expect::intent("api-window");
    let mut gateway = StreamSession::accept(&engine, &acceptor, &server, &handshake, &expect)?;
    println!(
        "   the same handshake replayed is refused: {}",
        StreamSession::accept(&engine, &acceptor, &server, &handshake, &expect).is_err()
    );

    println!("2. A request and a response, each in its own direction with its own keys.");
    let request = br#"{"payer":"app-17","amount":"250.00","currency":"INR"}"#;
    let m = client.seal(request, b"POST /v1/payments")?;
    println!(
        "   request {} bytes -> message {} bytes (fixed cost {} bytes: framing, sequence number, 128-bit salt, two tags)",
        request.len(),
        m.len(),
        MESSAGE_OVERHEAD
    );
    assert_eq!(&*gateway.open(&m, b"POST /v1/payments")?, request);
    let response = gateway.seal(br#"{"status":"accepted"}"#, b"201")?;
    println!(
        "   response opened by the client: {}",
        String::from_utf8_lossy(&client.open(&response, b"201")?)
    );
    println!(
        "   replay of the request refused: {}",
        gateway.open(&m, b"POST /v1/payments").is_err()
    );

    println!("3. Stateless workers: each builds its receiver from the window secret and the shared replay store.");
    let window = gateway.window_secret().clone();
    let store = acceptor.replay_store();
    const WORKERS: usize = 4;
    const PER_WORKER: usize = 512;
    let mut batches: Vec<Vec<Vec<u8>>> = vec![Vec::new(); WORKERS];
    let start = Instant::now();
    for i in 0..WORKERS * PER_WORKER {
        let body = format!("{{\"seq\":{i},\"amount\":\"{}.00\"}}", 10 + i % 90);
        batches[i % WORKERS].push(client.seal(body.as_bytes(), b"POST /v1/payments")?);
    }
    let sealed_in = start.elapsed();
    // The shared replay store keeps a sliding window of 128 sequence numbers, so workers that
    // share one window must not drift more than 128 messages apart: the load balancer hands out
    // messages in rounds (here 16 per worker per round).
    const ROUND: usize = 16;
    let mut receivers: Vec<_> = (0..WORKERS)
        .map(|_| window.receiver_with_store(Role::Acceptor, store.clone()))
        .collect();
    let start = Instant::now();
    let mut opened = 0usize;
    for round in 0..PER_WORKER / ROUND {
        opened += std::thread::scope(|s| {
            let handles: Vec<_> = receivers
                .iter_mut()
                .zip(&batches)
                .map(|(rx, batch)| {
                    let chunk = &batch[round * ROUND..(round + 1) * ROUND];
                    s.spawn(move || {
                        chunk
                            .iter()
                            .filter(|m| rx.open(m, b"POST /v1/payments").is_ok())
                            .count()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .sum::<usize>()
        });
    }
    println!(
        "   {} requests sealed in {:?}; {} opened by {} workers in {:?}",
        WORKERS * PER_WORKER,
        sealed_in,
        opened,
        WORKERS,
        start.elapsed()
    );
    assert_eq!(opened, WORKERS * PER_WORKER);
    let mut late = window.receiver_with_store(Role::Acceptor, store.clone());
    println!(
        "   a message replayed to another worker is refused: {}",
        late.open(&batches[0][0], b"POST /v1/payments").is_err()
    );
    println!("done");
    Ok(())
}
