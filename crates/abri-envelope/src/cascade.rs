// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Cascade AEAD: AES-256-GCM inside ChaCha20-Poly1305, and optionally inside a third outermost
//! layer, Ascon-AEAD128 (NIST SP 800-232).
//!
//! Every layer has its own key, derived under its own label, and its own 16-byte tag. A message
//! opens only when every layer's tag verifies, so integrity (INT-CTXT) of the cascade holds
//! whenever any one layer is INT-CTXT secure under its independent key: a reduction to the secure
//! layer simulates the other layers with keys that it chooses itself.
//!
//! The layer count (2 or 3) is part of the record header and so of every wrap's associated
//! data; it cannot be changed without invalidating the wraps and the content signature.
use abri_core::{dkdf, labels, KeyPair, Zeroizing};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use ascon_aead::AsconAead128;
use chacha20poly1305::ChaCha20Poly1305;

use crate::error::{Error, Result};

/// Length of an AEAD tag in bytes.
pub const TAG_LEN: usize = 16;
/// Default plaintext chunk size: 64 KiB.
pub const DEFAULT_CHUNK_SIZE: u32 = 64 * 1024;
/// Largest chunk size accepted when opening: 16 MiB.
pub const MAX_CHUNK_SIZE: u32 = 16 * 1024 * 1024;
/// Per-chunk ciphertext expansion of the two-layer cascade: one tag per layer.
pub const CHUNK_OVERHEAD: usize = 2 * TAG_LEN;
/// Number of layers of the two-layer cascade.
pub const LAYERS_TWO: u8 = 2;
/// Number of layers of the three-layer cascade (AES-256-GCM, ChaCha20-Poly1305, Ascon-AEAD128).
pub const LAYERS_THREE: u8 = 3;

/// Per-chunk ciphertext expansion of a cascade with `layers` layers.
pub const fn overhead(layers: u8) -> usize {
    layers as usize * TAG_LEN
}

/// The independent layer keys of the cascade.
pub struct CascadeKeys {
    aes: Zeroizing<[u8; 32]>,
    chacha: Zeroizing<[u8; 32]>,
    ascon: Option<Zeroizing<[u8; 16]>>,
}

fn ascon_key(key: &KeyPair, context: &[u8], label: &str) -> Zeroizing<[u8; 16]> {
    let full = dkdf(key, context, label);
    let mut k = Zeroizing::new([0u8; 16]);
    k.copy_from_slice(&full[..16]);
    k
}

/// The 16-byte Ascon nonce of a 12-byte cascade nonce: the nonce, then four zero bytes.
fn ascon_nonce(nonce: &[u8; 12]) -> ascon_aead::AsconAead128Nonce {
    let mut n = [0u8; 16];
    n[..12].copy_from_slice(nonce);
    n.into()
}

/// Accepts only the supported cascade layer counts.
fn check_layers(layers: u8) -> Result<()> {
    if layers == LAYERS_TWO || layers == LAYERS_THREE {
        Ok(())
    } else {
        Err(Error::InvalidArgument("cascade layer count"))
    }
}

impl CascadeKeys {
    /// Derives the layer keys from `key` under distinct labels: `labels::DATA_AES` for the
    /// inner layer and `labels::DATA_CHACHA` for the outer layer, with `context` as input.
    pub fn derive(key: &KeyPair, context: &[u8]) -> Self {
        Self::derive_layers(key, context, LAYERS_TWO)
    }

    /// Like [`CascadeKeys::derive`] with `layers` layers; the third layer key comes from
    /// `labels::DATA_ASCON`. A count below [`LAYERS_THREE`] gives two layers and a count above
    /// it gives three; use [`CascadeKeys::try_derive_layers`] to refuse unsupported counts.
    pub fn derive_layers(key: &KeyPair, context: &[u8], layers: u8) -> Self {
        Self {
            aes: dkdf(key, context, labels::DATA_AES),
            chacha: dkdf(key, context, labels::DATA_CHACHA),
            ascon: (layers >= LAYERS_THREE).then(|| ascon_key(key, context, labels::DATA_ASCON)),
        }
    }

    /// The number of layers of these keys.
    pub fn layers(&self) -> u8 {
        if self.ascon.is_some() {
            LAYERS_THREE
        } else {
            LAYERS_TWO
        }
    }

    /// Derives the layer keys of a key wrap, under `labels::WRAP_AES` and `labels::WRAP_CHACHA`.
    pub fn derive_wrap(key: &KeyPair, context: &[u8]) -> Self {
        Self::derive_wrap_layers(key, context, LAYERS_TWO)
    }

    /// Like [`CascadeKeys::derive_wrap`] with `layers` layers. A count below [`LAYERS_THREE`]
    /// gives two layers and a count above it gives three; use
    /// [`CascadeKeys::try_derive_wrap_layers`] to refuse unsupported counts.
    pub fn derive_wrap_layers(key: &KeyPair, context: &[u8], layers: u8) -> Self {
        Self {
            aes: dkdf(key, context, labels::WRAP_AES),
            chacha: dkdf(key, context, labels::WRAP_CHACHA),
            ascon: (layers >= LAYERS_THREE).then(|| ascon_key(key, context, labels::WRAP_ASCON)),
        }
    }

    /// Like [`CascadeKeys::derive_layers`], but refuses a layer count other than
    /// [`LAYERS_TWO`] or [`LAYERS_THREE`] instead of treating it as one of them.
    pub fn try_derive_layers(key: &KeyPair, context: &[u8], layers: u8) -> Result<Self> {
        check_layers(layers)?;
        Ok(Self::derive_layers(key, context, layers))
    }

    /// Like [`CascadeKeys::derive_wrap_layers`], but refuses a layer count other than
    /// [`LAYERS_TWO`] or [`LAYERS_THREE`] instead of treating it as one of them.
    pub fn try_derive_wrap_layers(key: &KeyPair, context: &[u8], layers: u8) -> Result<Self> {
        check_layers(layers)?;
        Ok(Self::derive_wrap_layers(key, context, layers))
    }

    /// The attacker's view of the cascade (feature `redteam`, used only by `abri redteam`): these
    /// keys with the key of layer `layer` (0 inner AES-256-GCM, 1 ChaCha20-Poly1305, 2 Ascon)
    /// taken from `other`, as an attacker holds when it knows every layer key but one.
    #[cfg(feature = "redteam")]
    pub fn with_layer_from(&self, layer: u8, other: &CascadeKeys) -> CascadeKeys {
        let mut m = CascadeKeys {
            aes: self.aes.clone(),
            chacha: self.chacha.clone(),
            ascon: self.ascon.clone(),
        };
        match layer {
            0 => m.aes = other.aes.clone(),
            1 => m.chacha = other.chacha.clone(),
            _ => m.ascon = other.ascon.clone().or(m.ascon),
        }
        m
    }

    /// Returns copies of both layer keys, for tests that prove the layers are independent.
    #[cfg(test)]
    pub(crate) fn layer_keys(&self) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        (self.aes.clone(), self.chacha.clone())
    }
}

/// Returns the STREAM nonce: an 11-byte big-endian chunk counter followed by the final flag.
pub fn chunk_nonce(counter: u64, is_final: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[3..11].copy_from_slice(&counter.to_be_bytes());
    n[11] = u8::from(is_final);
    n
}

/// Encrypts one chunk (or one wrapped key) with the cascade under an explicit nonce.
///
/// # Errors
///
/// Returns [`Error::Aead`] when a layer fails.
pub fn encrypt_with_nonce(
    keys: &CascadeKeys,
    nonce: &[u8; 12],
    aad: &[u8],
    pt: &[u8],
) -> Result<Vec<u8>> {
    let aes = Aes256Gcm::new_from_slice(&keys.aes[..]).map_err(|_| Error::Aead)?;
    let inner = aes
        .encrypt(nonce.into(), Payload { msg: pt, aad })
        .map_err(|_| Error::Aead)?;
    let cc = ChaCha20Poly1305::new_from_slice(&keys.chacha[..]).map_err(|_| Error::Aead)?;
    let mid = cc
        .encrypt(nonce.into(), Payload { msg: &inner, aad })
        .map_err(|_| Error::Aead)?;
    match &keys.ascon {
        None => Ok(mid),
        Some(k) => {
            let a = AsconAead128::new_from_slice(&k[..]).map_err(|_| Error::Aead)?;
            a.encrypt(&ascon_nonce(nonce), Payload { msg: &mid, aad })
                .map_err(|_| Error::Aead)
        }
    }
}

/// Decrypts one cascade ciphertext under an explicit nonce.
///
/// # Errors
///
/// Returns [`Error::Aead`] when either layer fails to authenticate.
pub fn decrypt_with_nonce(
    keys: &CascadeKeys,
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let outer: Zeroizing<Vec<u8>>;
    let ct = match &keys.ascon {
        None => ct,
        Some(k) => {
            let a = AsconAead128::new_from_slice(&k[..]).map_err(|_| Error::Aead)?;
            outer = Zeroizing::new(
                a.decrypt(&ascon_nonce(nonce), Payload { msg: ct, aad })
                    .map_err(|_| Error::Aead)?,
            );
            &outer[..]
        }
    };
    let cc = ChaCha20Poly1305::new_from_slice(&keys.chacha[..]).map_err(|_| Error::Aead)?;
    let inner = Zeroizing::new(
        cc.decrypt(nonce.into(), Payload { msg: ct, aad })
            .map_err(|_| Error::Aead)?,
    );
    let aes = Aes256Gcm::new_from_slice(&keys.aes[..]).map_err(|_| Error::Aead)?;
    let pt = aes
        .decrypt(nonce.into(), Payload { msg: &inner, aad })
        .map_err(|_| Error::Aead)?;
    Ok(Zeroizing::new(pt))
}

/// Encrypts `pt` as a STREAM of chunks of `chunk_size` bytes; the last chunk carries the final
/// flag. An empty plaintext yields one empty final chunk.
///
/// # Errors
///
/// Returns [`Error::Format`] for a zero or oversized chunk size.
pub fn encrypt_stream(
    keys: &CascadeKeys,
    chunk_size: u32,
    aad: &[u8],
    pt: &[u8],
) -> Result<Vec<u8>> {
    check_chunk_size(chunk_size)?;
    let cs = chunk_size as usize;
    let mut out = Vec::with_capacity(stream_len_layers(pt.len(), chunk_size, keys.layers()));
    let n = pt.len().div_ceil(cs).max(1);
    for i in 0..n {
        let part = &pt[(i * cs).min(pt.len())..((i + 1) * cs).min(pt.len())];
        out.extend(encrypt_with_nonce(
            keys,
            &chunk_nonce(i as u64, i + 1 == n),
            aad,
            part,
        )?);
    }
    Ok(out)
}

/// Decrypts a STREAM produced by [`encrypt_stream`]. Nothing is returned unless every chunk
/// authenticates, the order is intact and the stream ends with the final chunk.
///
/// # Errors
///
/// Returns [`Error::Format`] for a malformed length and [`Error::Aead`] for any failure.
pub fn decrypt_stream(
    keys: &CascadeKeys,
    chunk_size: u32,
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    check_chunk_size(chunk_size)?;
    let oh = overhead(keys.layers());
    let full = chunk_size as usize + oh;
    if ct.len() < oh {
        return Err(Error::Format("stream shorter than one chunk"));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(ct.len()));
    let mut rest = ct;
    let mut i = 0u64;
    loop {
        let is_final = rest.len() <= full;
        let take = if is_final { rest.len() } else { full };
        if take < oh {
            return Err(Error::Format("truncated chunk"));
        }
        let pt = decrypt_with_nonce(keys, &chunk_nonce(i, is_final), aad, &rest[..take])?;
        out.extend_from_slice(&pt);
        rest = &rest[take..];
        if is_final {
            return Ok(out);
        }
        i += 1;
    }
}

/// Returns the STREAM ciphertext length for `pt_len` bytes of plaintext under the two-layer
/// cascade.
pub fn stream_len(pt_len: usize, chunk_size: u32) -> usize {
    stream_len_layers(pt_len, chunk_size, LAYERS_TWO)
}

/// Returns the STREAM ciphertext length for `pt_len` bytes of plaintext under `layers` layers.
pub fn stream_len_layers(pt_len: usize, chunk_size: u32, layers: u8) -> usize {
    let cs = (chunk_size as usize).max(1);
    pt_len + pt_len.div_ceil(cs).max(1) * overhead(layers)
}

fn check_chunk_size(chunk_size: u32) -> Result<()> {
    if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
        return Err(Error::Format("chunk size out of range"));
    }
    Ok(())
}

#[cfg(test)]
mod layer_tests {
    use super::*;

    fn keys(layers: u8) -> CascadeKeys {
        CascadeKeys::derive_layers(&KeyPair::from_bytes([7u8; 64]), b"ctx", layers)
    }

    /// INT-CTXT from any layer: replacing the key of any single layer makes decryption fail, so
    /// a forger must break every layer, and a layer that stays secure suffices.
    #[test]
    fn any_single_layer_key_protects_integrity() {
        let k = keys(LAYERS_THREE);
        let ct = encrypt_with_nonce(&k, &[1u8; 12], b"ad", b"payload").unwrap();
        assert_eq!(ct.len(), 7 + 3 * TAG_LEN);
        assert_eq!(
            &**decrypt_with_nonce(&k, &[1u8; 12], b"ad", &ct).unwrap(),
            b"payload"
        );
        let other =
            CascadeKeys::derive_layers(&KeyPair::from_bytes([8u8; 64]), b"ctx", LAYERS_THREE);
        for layer in 0..3 {
            let mut mixed = keys(LAYERS_THREE);
            match layer {
                0 => mixed.aes = other.aes.clone(),
                1 => mixed.chacha = other.chacha.clone(),
                _ => mixed.ascon = other.ascon.clone(),
            }
            assert!(
                decrypt_with_nonce(&mixed, &[1u8; 12], b"ad", &ct).is_err(),
                "layer {layer}"
            );
        }
        // Wrong aad, wrong nonce, and a two-layer reader of a three-layer ciphertext all fail.
        assert!(decrypt_with_nonce(&k, &[1u8; 12], b"xx", &ct).is_err());
        assert!(decrypt_with_nonce(&k, &[2u8; 12], b"ad", &ct).is_err());
        assert!(decrypt_with_nonce(&keys(LAYERS_TWO), &[1u8; 12], b"ad", &ct).is_err());
        // The three keys are distinct.
        assert_ne!(&k.aes[..16], &k.ascon.as_ref().unwrap()[..]);
        assert_ne!(&k.chacha[..16], &k.ascon.as_ref().unwrap()[..]);
    }

    /// Benchmark of the three-layer overhead at 1 MiB (run with `--ignored --nocapture`).
    #[test]
    #[ignore = "benchmark"]
    fn cascade_overhead_at_one_mib() {
        let pt = vec![0x5au8; 1 << 20];
        let time = |layers: u8| {
            let k = keys(layers);
            let mut best = f64::MAX;
            for _ in 0..15 {
                let t = std::time::Instant::now();
                let ct = encrypt_stream(&k, DEFAULT_CHUNK_SIZE, b"aad", &pt).unwrap();
                let back = decrypt_stream(&k, DEFAULT_CHUNK_SIZE, b"aad", &ct).unwrap();
                assert_eq!(back.len(), pt.len());
                best = best.min(t.elapsed().as_secs_f64());
            }
            best
        };
        let (two, three) = (time(LAYERS_TWO), time(LAYERS_THREE));
        println!(
            "cascade 1 MiB seal+open: two layers {:.2} ms, three layers {:.2} ms, overhead {:.1} %",
            two * 1e3,
            three * 1e3,
            (three / two - 1.0) * 100.0
        );
    }
}

#[cfg(test)]
mod layer_count_tests {
    use super::*;

    #[test]
    fn unsupported_layer_counts_are_refused() {
        let key = KeyPair::zero();
        for bad in [0u8, 1, 4, 255] {
            assert!(CascadeKeys::try_derive_layers(&key, b"c", bad).is_err());
            assert!(CascadeKeys::try_derive_wrap_layers(&key, b"c", bad).is_err());
        }
        assert_eq!(
            CascadeKeys::try_derive_layers(&key, b"c", LAYERS_TWO)
                .unwrap()
                .layers(),
            LAYERS_TWO
        );
        assert_eq!(
            CascadeKeys::try_derive_wrap_layers(&key, b"c", LAYERS_THREE)
                .unwrap()
                .layers(),
            LAYERS_THREE
        );
    }
}
