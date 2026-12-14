// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Classic McEliece-6960119, an optional Watch strand behind the `mceliece` feature, which is
//! off by default.
//!
//! Policy may count the strand only under an explicit risk-acceptance flag. The public key is
//! 1,047,319 bytes, so it is published once per recipient key and enters the weave as a cached
//! digest; each wrap carries only the 194-byte ciphertext. Key generation is slow and works in
//! large heap buffers. The deterministic variants expand their 32-byte seed or coins with
//! SHAKE256 into the randomness that the implementation draws, because encapsulation draws a
//! data-dependent amount of it.

use abri_core::alg::{MCELIECE_6960119_CT_LEN, MCELIECE_6960119_EK_LEN, MCELIECE_SS_LEN};
use abri_core::{AlgId, Error, ImplId, Result, Zeroizing};
use classic_mceliece_rust::{
    decapsulate_boxed, encapsulate_boxed, keypair_boxed, Ciphertext, PublicKey, SecretKey,
    CRYPTO_BYTES, CRYPTO_CIPHERTEXTBYTES, CRYPTO_PUBLICKEYBYTES, CRYPTO_SECRETKEYBYTES,
};

use crate::util::{check_len, XofRng};
use crate::StrandExt;

/// Classic McEliece-6960119 decapsulation key length.
pub const MCELIECE_6960119_DK_LEN: usize = 13_948;

/// Length of the seed and of the coins of the deterministic variants.
pub const MCELIECE_SEED_LEN: usize = 32;

const _: () = assert!(CRYPTO_PUBLICKEYBYTES == MCELIECE_6960119_EK_LEN);
const _: () = assert!(CRYPTO_CIPHERTEXTBYTES == MCELIECE_6960119_CT_LEN);
const _: () = assert!(CRYPTO_SECRETKEYBYTES == MCELIECE_6960119_DK_LEN);
const _: () = assert!(CRYPTO_BYTES == MCELIECE_SS_LEN);

/// Classic McEliece-6960119 on `classic-mceliece-rust`, an optional Watch strand.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct McEliece6960119;

impl McEliece6960119 {
    fn alg_id(&self) -> AlgId {
        AlgId::McEliece6960119
    }

    fn ek_size(&self) -> usize {
        MCELIECE_6960119_EK_LEN
    }

    fn ct_size(&self) -> usize {
        MCELIECE_6960119_CT_LEN
    }

    /// Checks the length: every matrix of the right size is a systematic-form public key.
    fn check_ek_inner(&self, ek: &[u8]) -> Result<()> {
        check_len(
            "Classic McEliece encapsulation key",
            MCELIECE_6960119_EK_LEN,
            ek.len(),
        )
    }

    fn decaps_inner(&self, dk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        check_len(
            "Classic McEliece decapsulation key",
            MCELIECE_6960119_DK_LEN,
            dk.len(),
        )?;
        check_len(
            "Classic McEliece ciphertext",
            MCELIECE_6960119_CT_LEN,
            ct.len(),
        )?;
        let sk: Box<[u8; CRYPTO_SECRETKEYBYTES]> = dk
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .map_err(|_| Error::InvalidSecretKey)?;
        let sk = SecretKey::from(sk);
        let ct: [u8; CRYPTO_CIPHERTEXTBYTES] =
            ct.try_into().map_err(|_| Error::InvalidCiphertext)?;
        let ss = decapsulate_boxed(&Ciphertext::from(ct), &sk);
        Ok(Zeroizing::new(ss.as_array().to_vec()))
    }
}

impl_kem_strand!(McEliece6960119);

impl StrandExt for McEliece6960119 {
    fn implementation(&self) -> ImplId {
        ImplId::new(
            AlgId::McEliece6960119,
            "classic-mceliece-rust@3.1.0",
            3_001_000,
        )
    }

    fn dk_len(&self) -> usize {
        MCELIECE_6960119_DK_LEN
    }

    fn ss_len(&self) -> usize {
        MCELIECE_SS_LEN
    }

    fn keygen_seed_len(&self) -> usize {
        MCELIECE_SEED_LEN
    }

    fn encaps_coins_len(&self) -> usize {
        MCELIECE_SEED_LEN
    }

    fn keygen_derand(&self, seed: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        check_len(
            "Classic McEliece key generation seed",
            MCELIECE_SEED_LEN,
            seed.len(),
        )?;
        let mut rng = XofRng::new(seed);
        let (pk, sk) = keypair_boxed(&mut rng);
        Ok((
            pk.as_array().to_vec(),
            Zeroizing::new(sk.as_array().to_vec()),
        ))
    }

    fn encaps_derand(&self, ek: &[u8], coins: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        check_len(
            "Classic McEliece encapsulation key",
            MCELIECE_6960119_EK_LEN,
            ek.len(),
        )?;
        check_len(
            "Classic McEliece encapsulation randomness",
            MCELIECE_SEED_LEN,
            coins.len(),
        )?;
        let pk: Box<[u8; CRYPTO_PUBLICKEYBYTES]> = ek
            .to_vec()
            .into_boxed_slice()
            .try_into()
            .map_err(|_| Error::InvalidPublicKey)?;
        let pk = PublicKey::from(pk);
        let mut rng = XofRng::new(coins);
        let (ct, ss) = encapsulate_boxed(&pk, &mut rng);
        Ok((
            ct.as_array().to_vec(),
            Zeroizing::new(ss.as_array().to_vec()),
        ))
    }
}
