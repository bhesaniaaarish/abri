// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Shared helpers: operating system randomness, length checks and randomness adapters for the
//! engines that take a random number generator instead of explicit coins.

use abri_core::{Error, Result, Zeroizing};

use crate::StrandExt;

/// Implements [`abri_core::KemStrand`] for a strand type through its [`crate::StrandExt`]
/// implementation and the inherent methods `alg_id`, `ek_size`, `ct_size`, `check_ek_inner` and
/// `decaps_inner`.
macro_rules! impl_kem_strand {
    ($t:ty) => {
        impl ::abri_core::KemStrand for $t {
            fn alg(&self) -> ::abri_core::AlgId {
                self.alg_id()
            }

            fn keygen(&self) -> ::abri_core::Result<(Vec<u8>, ::abri_core::Zeroizing<Vec<u8>>)> {
                $crate::util::keygen_os(self)
            }

            fn encaps(
                &self,
                ek: &[u8],
            ) -> ::abri_core::Result<(Vec<u8>, ::abri_core::Zeroizing<Vec<u8>>)> {
                $crate::util::encaps_os(self, ek)
            }

            fn decaps(
                &self,
                dk: &[u8],
                ct: &[u8],
            ) -> ::abri_core::Result<::abri_core::Zeroizing<Vec<u8>>> {
                self.decaps_inner(dk, ct)
            }

            fn ek_len(&self) -> usize {
                self.ek_size()
            }

            fn check_ek(&self, ek: &[u8]) -> ::abri_core::Result<()> {
                self.check_ek_inner(ek)
            }

            fn ct_len(&self) -> usize {
                self.ct_size()
            }
        }
    };
}

/// Returns `len` bytes from the operating system random number generator.
pub(crate) fn os_random(len: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(vec![0u8; len]);
    getrandom::fill(&mut out).map_err(|_| Error::Random)?;
    Ok(out)
}

/// Checks that an input of `actual` bytes has the `expected` length.
pub(crate) fn check_len(what: &'static str, expected: usize, actual: usize) -> Result<()> {
    if expected == actual {
        Ok(())
    } else {
        Err(Error::InvalidLength {
            what,
            expected,
            actual,
        })
    }
}

/// Key generation with a seed from the operating system.
pub(crate) fn keygen_os<S: StrandExt + ?Sized>(
    strand: &S,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let seed = os_random(strand.keygen_seed_len())?;
    strand.keygen_derand(&seed)
}

/// Encapsulation with coins from the operating system.
pub(crate) fn encaps_os<S: StrandExt + ?Sized>(
    strand: &S,
    ek: &[u8],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    let coins = os_random(strand.encaps_coins_len())?;
    strand.encaps_derand(ek, &coins)
}

/// Random number generator that replays a fixed byte string.
///
/// It drives the `hpke` crate's encapsulation with coins chosen by the strand. A read past the
/// end yields zeros and is recorded instead of failing, and [`FixedRng::finish`] reports both an
/// overrun and unread bytes, so the caller discards any output that the coins did not fully
/// determine.
pub(crate) struct FixedRng<'a> {
    bytes: &'a [u8],
    used: usize,
    overrun: bool,
}

impl<'a> FixedRng<'a> {
    /// Creates a generator that replays `bytes`.
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            used: 0,
            overrun: false,
        }
    }

    fn fill(&mut self, dst: &mut [u8]) {
        let available = self.bytes.len() - self.used;
        if dst.len() > available {
            self.overrun = true;
            self.used = self.bytes.len();
            dst.fill(0);
        } else {
            dst.copy_from_slice(&self.bytes[self.used..self.used + dst.len()]);
            self.used += dst.len();
        }
    }

    /// Returns an error unless every byte was read exactly once and no read ran past the end.
    pub(crate) fn finish(self) -> Result<()> {
        if self.overrun || self.used != self.bytes.len() {
            Err(Error::Backend(
                "strand consumed an unexpected amount of randomness",
            ))
        } else {
            Ok(())
        }
    }
}

impl rand_core::TryRng for FixedRng<'_> {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.fill(&mut buf);
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.fill(&mut buf);
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Self::Error> {
        self.fill(dst);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for FixedRng<'_> {}

/// Random number generator that expands a seed with SHAKE256, for the Classic McEliece engine,
/// which draws a data-dependent amount of randomness during encapsulation.
#[cfg(feature = "mceliece")]
pub(crate) struct XofRng(shake::Shake256Reader);

#[cfg(feature = "mceliece")]
impl XofRng {
    /// Creates a generator whose output is SHAKE256 of `seed`.
    pub(crate) fn new(seed: &[u8]) -> Self {
        use shake::{ExtendableOutput, Update};
        let mut xof = shake::Shake256::default();
        xof.update(seed);
        Self(xof.finalize_xof())
    }
}

#[cfg(feature = "mceliece")]
impl rand_core_06::RngCore for XofRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.fill_bytes(&mut buf);
        u32::from_le_bytes(buf)
    }

    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.fill_bytes(&mut buf);
        u64::from_le_bytes(buf)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        use shake::XofReader;
        self.0.read(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> core::result::Result<(), rand_core_06::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

#[cfg(feature = "mceliece")]
impl rand_core_06::CryptoRng for XofRng {}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::TryRng;

    #[test]
    fn fixed_rng_replays_bytes_and_requires_exact_consumption() {
        let bytes: Vec<u8> = (0u8..12).collect();
        let mut rng = FixedRng::new(&bytes);
        let mut a = [0u8; 4];
        rng.try_fill_bytes(&mut a).unwrap();
        assert_eq!(a, [0, 1, 2, 3]);
        assert_eq!(
            rng.try_next_u32().unwrap(),
            u32::from_le_bytes([4, 5, 6, 7])
        );
        let mut b = [0u8; 4];
        rng.try_fill_bytes(&mut b).unwrap();
        assert_eq!(b, [8, 9, 10, 11]);
        assert_eq!(rng.finish(), Ok(()));

        let mut short = FixedRng::new(&bytes);
        let mut c = [0u8; 8];
        short.try_fill_bytes(&mut c).unwrap();
        assert!(short.finish().is_err(), "unread bytes must be reported");

        let mut over = FixedRng::new(&bytes);
        let mut d = [0xAAu8; 16];
        over.try_fill_bytes(&mut d).unwrap();
        assert_eq!(d, [0u8; 16], "an overrun yields zeros, never partial coins");
        assert!(over.finish().is_err(), "an overrun must be reported");
    }

    #[test]
    fn os_random_and_length_checks() {
        let a = os_random(32).unwrap();
        let b = os_random(32).unwrap();
        assert_eq!(a.len(), 32);
        assert_ne!(*a, *b);
        assert!(os_random(0).unwrap().is_empty());
        assert_eq!(check_len("x", 3, 3), Ok(()));
        assert_eq!(
            check_len("x", 3, 2),
            Err(Error::InvalidLength {
                what: "x",
                expected: 3,
                actual: 2
            })
        );
    }

    #[cfg(feature = "mceliece")]
    #[test]
    fn xof_rng_is_deterministic_per_seed() {
        use rand_core_06::RngCore;
        let mut a = XofRng::new(b"seed");
        let mut b = XofRng::new(b"seed");
        let mut c = XofRng::new(b"other");
        assert_eq!(a.next_u64(), b.next_u64());
        assert_ne!(a.next_u64(), c.next_u64());
    }
}
