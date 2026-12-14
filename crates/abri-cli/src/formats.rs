// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Text and binary formats of the files that the tool exchanges.
//!
//! * Secret file: one line of 176 hexadecimal digits: the relationship identifier (16 bytes), the
//!   epoch (8 bytes, big endian) and the 64-byte relationship secret pair.
//! * Component file: one line of 176 hexadecimal digits, one of the two dual-control components:
//!   the relationship identifier (16 bytes), the epoch (8 bytes) and the 64-byte share. The
//!   relationship identifier and the epoch are public; the share is secret.
//! * Attached bundle: the 8-byte tag `ABRIATT2` followed by a canonical encoding of the peer
//!   bundle and the secret (relationship identifier, epoch and pair), so that a sender holds the
//!   peer and its secret in one file. The facade keeps the secret out of `PeerBundle::to_bytes`
//!   on purpose; an attached bundle is secret material and is written with mode 0600.

use abri::secret::SecretComponent;
use abri::{PeerBundle, SecretStrand};
use abri_core::{Decoder, Zeroizing};

use crate::error::{usage, CliError, CliResult};
use crate::util::{hex, unhex};

/// Tag at the start of an attached bundle file.
pub const ATTACHED_TAG: &[u8; 8] = b"ABRIATT2";

fn trimmed(bytes: &[u8]) -> CliResult<Zeroizing<String>> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| usage("secret file is not text"))?
        .trim();
    Ok(Zeroizing::new(text.to_string()))
}

/// Encodes a secret strand as a secret file (text with a final newline).
pub fn encode_secret(s: &SecretStrand) -> Zeroizing<String> {
    let mut text = Zeroizing::new(hex(&s.to_secret_bytes()));
    text.push('\n');
    text
}

/// Decodes a secret file.
pub fn decode_secret(bytes: &[u8]) -> CliResult<SecretStrand> {
    let text = trimmed(bytes)?;
    let raw = unhex(&text).ok_or_else(|| usage("secret file is not hexadecimal"))?;
    SecretStrand::from_secret_bytes(&raw).map_err(|_| {
        usage("secret file must hold 152 bytes (relationship identifier, epoch, secret and root)")
    })
}

/// Encodes a dual-control component as a component file.
pub fn encode_component(c: &SecretComponent) -> Zeroizing<String> {
    let mut text = Zeroizing::new(hex(&c.to_bytes()));
    text.push('\n');
    text
}

/// Decodes a component file.
pub fn decode_component(bytes: &[u8]) -> CliResult<SecretComponent> {
    let text = trimmed(bytes)?;
    let raw = unhex(&text).ok_or_else(|| usage("component file is not hexadecimal"))?;
    SecretComponent::from_bytes(&raw).map_err(|_| {
        usage("component file must hold 152 bytes (relationship identifier, epoch and share)")
    })
}

/// Parses a key check value given as 16 hexadecimal digits.
pub fn decode_check_value(text: &str) -> CliResult<[u8; abri::CHECK_VALUE_LEN]> {
    unhex(text.trim())
        .and_then(|v| <[u8; abri::CHECK_VALUE_LEN]>::try_from(&v[..]).ok())
        .ok_or_else(|| usage("--kcv must be 16 hexadecimal digits"))
}

/// Builds an attached bundle: the peer bundle together with the secret strand.
pub fn attach(bundle: &PeerBundle, secret: &SecretStrand) -> Zeroizing<Vec<u8>> {
    let public = bundle.to_bytes();
    let secret = secret.to_secret_bytes();
    let mut e = abri_core::SecretEncoder::with_capacity(8 + 4 + public.len() + 4 + secret.len());
    for b in ATTACHED_TAG {
        e.put_u8(*b);
    }
    e.put_bytes(&public).put_bytes(&secret);
    e.finish()
}

fn bad(msg: &str) -> CliError {
    CliError::Crypto(format!("peer file: {msg}"))
}

/// Loads a peer from a plain bundle file or from an attached bundle file.
pub fn load_peer(bytes: &[u8]) -> CliResult<PeerBundle> {
    if let Some(rest) = bytes.strip_prefix(&ATTACHED_TAG[..]) {
        let mut d = Decoder::new(rest);
        let bundle = d
            .get_bytes()
            .map_err(|_| bad("truncated attached bundle"))?;
        let raw = d
            .get_bytes()
            .map_err(|_| bad("truncated attached bundle"))?;
        d.end().map_err(|_| bad("trailing bytes"))?;
        let secret = SecretStrand::from_secret_bytes(raw).map_err(|_| bad("secret length"))?;
        let bundle = PeerBundle::from_bytes(bundle).map_err(|e| bad(&e.to_string()))?;
        Ok(bundle.with_secret(secret))
    } else {
        PeerBundle::from_bytes(bytes).map_err(|e| bad(&e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_and_component_files_round_trip() {
        let s = SecretStrand::generate().unwrap();
        let text = encode_secret(&s);
        let back = decode_secret(text.as_bytes()).unwrap();
        assert_eq!(&back.to_bytes()[..], &s.to_bytes()[..]);
        assert_eq!(back.epoch(), 0);
        let (a, b) = s.split().unwrap();
        let a2 = decode_component(encode_component(&a).as_bytes()).unwrap();
        let b2 = decode_component(encode_component(&b).as_bytes()).unwrap();
        let kcv = decode_check_value(&s.check_value_hex()).unwrap();
        let joined = SecretStrand::join(&a2, &b2, &kcv).unwrap();
        assert_eq!(&joined.to_bytes()[..], &s.to_bytes()[..]);
        assert_eq!(joined.relationship(), back.relationship());
        assert!(decode_check_value("00").is_err());
        assert!(decode_secret(b"zz").is_err());
        assert!(decode_secret(b"00").is_err());
        assert!(decode_component(b"00").is_err());
    }

    #[test]
    fn attached_bundle_round_trip_and_rejects_truncation() {
        let id = abri::Identity::generate_for(b"peer", &[abri::Profile::Compact]).unwrap();
        let bundle = id.export_public().unwrap();
        let secret = SecretStrand::generate().unwrap();
        let file = attach(&bundle, &secret);
        let peer = load_peer(&file).unwrap();
        assert!(peer.has_secret());
        assert_eq!(peer.fingerprint(), bundle.fingerprint());
        assert!(!load_peer(&bundle.to_bytes()).unwrap().has_secret());
        assert!(load_peer(&file[..file.len() - 1]).is_err());
        assert!(load_peer(&file[..20]).is_err());
    }
}
