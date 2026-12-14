// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! The controller's tooling for a trust anchor: writes a certified key event log file that the
//! command line tool reads with `--anchor` (docs/CLI.md, session 4).
//!
//! The log is incepted with an authority composite (ML-DSA-65, ECDSA P-384 and SLH-DSA), one
//! honest witness and a cadence that fits the default bounds of a relying party. Every bundle
//! given with `--recipient` is certified as a recipient bundle, every bundle given with
//! `--rewrap` is also delegated as a re-wrap target, and one checkpoint is certified now. The
//! controller identifier is printed: the relying party obtains it out of band and passes it as
//! `--anchor-controller`.
//!
//! The authority and witness keys are generated in memory and discarded when the program ends:
//! this is a demonstration controller. A real controller keeps them (see the white paper,
//! Section 3) and appends later events and checkpoints to the same log.
//!
//! Run with `cargo run --release -p abri --example trust_anchor -- org.kel --recipient bank.pub
//! [--rewrap switch.pub]`.

use std::sync::Arc;

use abri::kel::{
    BundleKind, Cadence, Certificate, Chain, ControllerId, DelegationKind, Event, EventBody,
    Inception, Kel, KelScheme, LifeboatKeys, ManualClock, SignedEvent, Witness, WitnessConfig,
    INCEPTION_POSITIONS,
};
use abri::{encode_log, DelegateScope, PeerBundle};
use abri_sig::{AuthorityComposite, AuthoritySuite};

fn usage() -> ! {
    eprintln!(
        "usage: trust_anchor <out.kel> [--recipient <peer.pub> ...] [--rewrap <peer.pub> ...]"
    );
    std::process::exit(1);
}

fn bundle(path: &str) -> PeerBundle {
    let bytes = std::fs::read(path).unwrap_or_else(|e| {
        eprintln!("trust_anchor: {path}: {}", e.kind());
        std::process::exit(3);
    });
    PeerBundle::from_bytes(&bytes).unwrap_or_else(|e| {
        eprintln!("trust_anchor: {path}: {e}");
        std::process::exit(2);
    })
}

fn main() -> abri::Result<()> {
    let mut args = std::env::args().skip(1);
    let Some(out) = args.next() else { usage() };
    let (mut recipients, mut rewraps) = (Vec::new(), Vec::new());
    while let Some(flag) = args.next() {
        let Some(path) = args.next() else { usage() };
        match flag.as_str() {
            "--recipient" => recipients.push(bundle(&path)),
            "--rewrap" => rewraps.push(bundle(&path)),
            _ => usage(),
        }
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| abri::Error::Clock)?;

    let suite = AuthoritySuite::MlDsa65P384Sha2_128s;
    let scheme: Arc<dyn KelScheme> = Arc::new(AuthorityComposite::new(suite));
    let (authority_key, authority_sk) = scheme.keygen()?;
    let lifeboat = |chain, position| {
        LifeboatKeys::generate(scheme.as_ref(), ControllerId::ZERO, chain, position)
    };
    let (witness_key, witness_sk) = scheme.keygen()?;
    let inception = Inception {
        authority: authority_key,
        primary: lifeboat(Chain::Primary, INCEPTION_POSITIONS.0)?.commit(),
        reserve: lifeboat(Chain::Reserve, INCEPTION_POSITIONS.1)?.commit(),
        witnesses: WitnessConfig {
            f: 0,
            max_skew_secs: 10,
            keys: vec![witness_key],
        },
        // D * P = 3600 s and V = 3600 s: inside the default bounds of a relying party.
        cadence: Cadence {
            period_secs: 1_800,
            validity_secs: 3_600,
        },
        reserve_delay: 2,
    };
    let event = Event {
        controller: ControllerId::ZERO,
        seq: 0,
        prev: [0; 64],
        body: EventBody::Inception(inception),
    };
    let signed = SignedEvent::sign_authority(scheme.as_ref(), &authority_sk, event)?;
    let mut kel = Kel::incept(scheme.clone(), signed)?;
    let append = |kel: &mut Kel, body: EventBody| -> abri::Result<()> {
        let ev = kel.next_event(body);
        kel.append_event(SignedEvent::sign_authority(
            scheme.as_ref(),
            &authority_sk,
            ev,
        )?)?;
        Ok(())
    };
    for b in recipients.iter().chain(&rewraps) {
        append(
            &mut kel,
            EventBody::BundleCertification {
                fingerprint: b.fingerprint(),
                kind: BundleKind::Recipient,
                valid_until: now + 86_400,
            },
        )?;
    }
    for b in &rewraps {
        append(
            &mut kel,
            EventBody::Delegation {
                kind: DelegationKind::Delegate,
                key: b.fingerprint().to_vec(),
                scope: DelegateScope::Rewrap.label().as_bytes().to_vec(),
            },
        )?;
    }
    let mut witness = Witness::new(0, witness_sk, Arc::new(ManualClock::new(now)));
    let body = kel.next_checkpoint_body();
    let signature = witness.cosign(scheme.as_ref(), &kel, &body, now)?;
    kel.append_checkpoint(Certificate::assemble(body, vec![signature]), now)?;
    std::fs::write(&out, encode_log(suite, kel.entries()))
        .map_err(|e| abri::Error::Io(e.kind().to_string()))?;
    let controller: String = kel
        .controller()
        .0
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    println!(
        "wrote {out}: {} recipient bundle(s), {} re-wrap delegation(s)",
        recipients.len() + rewraps.len(),
        rewraps.len()
    );
    println!("controller: {controller}");
    Ok(())
}
