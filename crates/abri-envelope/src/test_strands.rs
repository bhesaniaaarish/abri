// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! TEST-ONLY toy key encapsulation strands. They offer no security and exist so that this crate
//! can be tested without depending on `abri-strands`. The whole module is `#[cfg(test)]`.

use abri_core::{digest2, AlgId, Error, KemStrand, Result, Zeroizing};

/// Toy strand: `dk` is random, `ek = digest2(dk)` padded, `ct = r` padded, `ss = H(ek, r)`.
pub(crate) struct ToyKem {
    alg: AlgId,
    ek_len: usize,
    ct_len: usize,
}

impl ToyKem {
    /// Uses the real sizes of `alg`, so size accounting can be tested.
    pub(crate) fn full_size(alg: AlgId) -> Self {
        Self {
            alg,
            ek_len: alg.public_key_len().unwrap(),
            ct_len: alg.ciphertext_len().unwrap(),
        }
    }

    /// Uses small fixed sizes so that exhaustive bit-flip tests stay fast.
    pub(crate) fn small(alg: AlgId) -> Self {
        Self {
            alg,
            ek_len: 64,
            ct_len: 40,
        }
    }

    fn ek_from_dk(&self, dk: &[u8]) -> Vec<u8> {
        let mut ek = digest2("ABRI-TEST-TOY-EK-v1", &[dk]).to_vec();
        ek.resize(self.ek_len, 0);
        ek
    }

    /// Shared secret of an encapsulation to `ek` with ciphertext `ct`.
    pub(crate) fn decaps_with_ek(&self, ek: &[u8], ct: &[u8]) -> Zeroizing<Vec<u8>> {
        self.ss(ek, ct)
    }

    fn ss(&self, ek: &[u8], ct: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(digest2("ABRI-TEST-TOY-SS-v1", &[&ek[..64], &ct[..32]])[..32].to_vec())
    }
}

impl KemStrand for ToyKem {
    fn alg(&self) -> AlgId {
        self.alg
    }
    fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let mut dk = vec![0u8; 32];
        getrandom::fill(&mut dk).map_err(|_| Error::Random)?;
        Ok((self.ek_from_dk(&dk), Zeroizing::new(dk)))
    }
    fn encaps(&self, ek: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        if ek.len() != self.ek_len {
            return Err(Error::InvalidLength {
                what: "encapsulation key",
                expected: self.ek_len,
                actual: ek.len(),
            });
        }
        let mut ct = vec![0u8; self.ct_len];
        getrandom::fill(&mut ct[..32]).map_err(|_| Error::Random)?;
        let ss = self.ss(ek, &ct);
        Ok((ct, ss))
    }
    fn decaps(&self, dk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if ct.len() != self.ct_len {
            return Err(Error::InvalidCiphertext);
        }
        Ok(self.ss(&self.ek_from_dk(dk), ct))
    }
    fn ek_len(&self) -> usize {
        self.ek_len
    }
    fn ct_len(&self) -> usize {
        self.ct_len
    }
}
