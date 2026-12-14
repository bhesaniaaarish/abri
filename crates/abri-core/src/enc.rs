// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Canonical encoding.
//!
//! Every structure that is hashed, signed or committed is first written with [`Encoder`]:
//! fields in a fixed order, integers in big-endian byte order, booleans as one byte (0 or 1),
//! and byte strings and UTF-8 strings with a 4-byte big-endian length prefix. [`Decoder`]
//! reads the same layout strictly: a short input, a length prefix that runs past the end,
//! a boolean other than 0 or 1, invalid UTF-8 and trailing bytes are all errors, so every
//! accepted input has exactly one encoding. Serde output is never hashed or signed.
//!
//! Each single-field getter of [`Decoder`] leaves the read position unchanged when it fails.
//! After a failed multi-field decode the decoder should be discarded.

use core::fmt;

use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Returns the 4-byte big-endian length prefix for a field of `len` bytes.
///
/// # Panics
///
/// Panics if `len` exceeds `u32::MAX`.
pub(crate) fn len_prefix(len: usize) -> [u8; 4] {
    match u32::try_from(len) {
        Ok(n) => n.to_be_bytes(),
        Err(_) => panic!("field of {len} bytes exceeds the 32-bit length prefix"),
    }
}

/// Writes fields in canonical form.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    /// Creates an empty encoder.
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Creates an empty encoder with room for `capacity` bytes.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// Appends one byte.
    pub fn put_u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    /// Appends a `u16` in big-endian byte order.
    pub fn put_u16(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Appends a `u32` in big-endian byte order.
    pub fn put_u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Appends a `u64` in big-endian byte order.
    pub fn put_u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Appends a boolean as one byte: 0 for false, 1 for true.
    pub fn put_bool(&mut self, v: bool) -> &mut Self {
        self.put_u8(u8::from(v))
    }

    /// Appends a byte string preceded by its length as a 4-byte big-endian integer.
    ///
    /// # Panics
    ///
    /// Panics if `v` is longer than `u32::MAX` bytes.
    pub fn put_bytes(&mut self, v: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(&len_prefix(v.len()));
        self.buf.extend_from_slice(v);
        self
    }

    /// Appends a UTF-8 string as a length-prefixed byte string.
    ///
    /// # Panics
    ///
    /// Panics if `v` is longer than `u32::MAX` bytes.
    pub fn put_str(&mut self, v: &str) -> &mut Self {
        self.put_bytes(v.as_bytes())
    }

    /// Returns the number of bytes written so far.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns true when nothing has been written.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Returns the bytes written so far.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Consumes the encoder and returns the encoding.
    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

impl fmt::Debug for Encoder {
    /// Shows only the length, because the buffer may hold secret fields.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Encoder")
            .field("len", &self.buf.len())
            .finish_non_exhaustive()
    }
}

/// Writes secret fields in the canonical form of [`Encoder`] into a zeroizing buffer.
///
/// The buffer is a [`Zeroizing`] vector, so it is wiped when dropped, and it never leaves an
/// unwiped copy behind: when a write needs more room, the encoder moves the bytes into a larger
/// zeroizing vector and the old one is wiped. Size the encoder up front with
/// [`SecretEncoder::with_capacity`] to avoid any move.
pub struct SecretEncoder {
    buf: Zeroizing<Vec<u8>>,
}

impl SecretEncoder {
    /// Creates an empty encoder with room for `capacity` bytes.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Zeroizing::new(Vec::with_capacity(capacity)),
        }
    }

    fn reserve(&mut self, extra: usize) {
        let needed = self.buf.len() + extra;
        if needed > self.buf.capacity() {
            let mut bigger = Vec::with_capacity(needed.max(2 * self.buf.capacity()));
            bigger.extend_from_slice(&self.buf);
            // The old vector is replaced and wiped on drop by its `Zeroizing` wrapper.
            self.buf = Zeroizing::new(bigger);
        }
    }

    fn put_raw(&mut self, v: &[u8]) -> &mut Self {
        self.reserve(v.len());
        self.buf.extend_from_slice(v);
        self
    }

    /// Appends one byte.
    pub fn put_u8(&mut self, v: u8) -> &mut Self {
        self.put_raw(&[v])
    }

    /// Appends a `u16` in big-endian byte order.
    pub fn put_u16(&mut self, v: u16) -> &mut Self {
        self.put_raw(&v.to_be_bytes())
    }

    /// Appends a `u32` in big-endian byte order.
    pub fn put_u32(&mut self, v: u32) -> &mut Self {
        self.put_raw(&v.to_be_bytes())
    }

    /// Appends a `u64` in big-endian byte order.
    pub fn put_u64(&mut self, v: u64) -> &mut Self {
        self.put_raw(&v.to_be_bytes())
    }

    /// Appends a boolean as one byte: 0 for false, 1 for true.
    pub fn put_bool(&mut self, v: bool) -> &mut Self {
        self.put_u8(u8::from(v))
    }

    /// Appends a byte string preceded by its length as a 4-byte big-endian integer.
    ///
    /// # Panics
    ///
    /// Panics if `v` is longer than `u32::MAX` bytes.
    pub fn put_bytes(&mut self, v: &[u8]) -> &mut Self {
        self.reserve(4 + v.len());
        self.put_raw(&len_prefix(v.len()));
        self.put_raw(v)
    }

    /// Returns the number of bytes written so far.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns true when nothing has been written.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Consumes the encoder and returns the encoding in its zeroizing buffer.
    pub fn finish(self) -> Zeroizing<Vec<u8>> {
        self.buf
    }
}

impl fmt::Debug for SecretEncoder {
    /// Shows only the length.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretEncoder")
            .field("len", &self.buf.len())
            .finish_non_exhaustive()
    }
}

/// Reads fields written by [`Encoder`], strictly.
#[derive(Clone)]
pub struct Decoder<'a> {
    rest: &'a [u8],
}

impl<'a> Decoder<'a> {
    /// Creates a decoder over `input`.
    pub fn new(input: &'a [u8]) -> Self {
        Self { rest: input }
    }

    /// Runs `read` on a copy of the decoder and commits the new position only on success.
    fn atomic<T>(&mut self, read: impl FnOnce(&mut Decoder<'a>) -> Result<T>) -> Result<T> {
        let mut probe = self.clone();
        let value = read(&mut probe)?;
        *self = probe;
        Ok(value)
    }

    /// Takes the next `n` bytes.
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.rest.len() {
            return Err(Error::Truncated {
                needed: n,
                remaining: self.rest.len(),
            });
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    /// Takes the next `N` bytes as an array.
    fn take_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    /// Reads one byte.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] when the input is exhausted.
    pub fn get_u8(&mut self) -> Result<u8> {
        self.take_array::<1>().map(|b| b[0])
    }

    /// Reads a big-endian `u16`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] when fewer than 2 bytes remain.
    pub fn get_u16(&mut self) -> Result<u16> {
        self.take_array().map(u16::from_be_bytes)
    }

    /// Reads a big-endian `u32`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] when fewer than 4 bytes remain.
    pub fn get_u32(&mut self) -> Result<u32> {
        self.take_array().map(u32::from_be_bytes)
    }

    /// Reads a big-endian `u64`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] when fewer than 8 bytes remain.
    pub fn get_u64(&mut self) -> Result<u64> {
        self.take_array().map(u64::from_be_bytes)
    }

    /// Reads a boolean, accepting only the bytes 0 and 1.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] when the input is exhausted and
    /// [`Error::NonCanonical`] for any other byte value.
    pub fn get_bool(&mut self) -> Result<bool> {
        self.atomic(|d| match d.get_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::NonCanonical("boolean other than 0 or 1")),
        })
    }

    /// Reads a length-prefixed byte string and returns it as a slice of the input.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] when the prefix or the string runs past the end.
    pub fn get_bytes(&mut self) -> Result<&'a [u8]> {
        self.atomic(|d| {
            let len = d.get_u32()?;
            let len = usize::try_from(len).map_err(|_| Error::Truncated {
                needed: usize::MAX,
                remaining: d.rest.len(),
            })?;
            d.take(len)
        })
    }

    /// Reads a length-prefixed byte string whose length must be exactly `N`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] for a short input and [`Error::InvalidLength`] when the
    /// declared length differs from `N`.
    pub fn get_array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.atomic(|d| {
            let v = d.get_bytes()?;
            if v.len() != N {
                return Err(Error::InvalidLength {
                    what: "fixed-length field",
                    expected: N,
                    actual: v.len(),
                });
            }
            let mut out = [0u8; N];
            out.copy_from_slice(v);
            Ok(out)
        })
    }

    /// Reads a length-prefixed UTF-8 string.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Truncated`] for a short input and [`Error::NonCanonical`] when the
    /// bytes are not valid UTF-8.
    pub fn get_str(&mut self) -> Result<&'a str> {
        self.atomic(|d| {
            core::str::from_utf8(d.get_bytes()?)
                .map_err(|_| Error::NonCanonical("string is not valid UTF-8"))
        })
    }

    /// Returns the number of bytes not yet read.
    pub fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Returns true when every byte has been read.
    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Confirms that every byte has been read.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TrailingBytes`] when bytes remain.
    pub fn end(&self) -> Result<()> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(Error::TrailingBytes(self.rest.len()))
        }
    }
}

impl fmt::Debug for Decoder<'_> {
    /// Shows only the number of unread bytes, because the input may hold secret fields.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decoder")
            .field("remaining", &self.rest.len())
            .finish_non_exhaustive()
    }
}

/// Decodes all of `input` with `read`, then rejects any trailing bytes.
///
/// # Errors
///
/// Returns the first error raised by `read`, or [`Error::TrailingBytes`] when `read`
/// leaves bytes unread.
pub fn decode_exact<'a, T>(
    input: &'a [u8],
    read: impl FnOnce(&mut Decoder<'a>) -> Result<T>,
) -> Result<T> {
    let mut d = Decoder::new(input);
    let value = read(&mut d)?;
    d.end()?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_encoder_matches_encoder_and_grows_safely() {
        let mut e = Encoder::new();
        e.put_u8(1)
            .put_u16(2)
            .put_u32(3)
            .put_u64(4)
            .put_bool(true)
            .put_bytes(b"secret");
        // A capacity that is too small forces moves into larger zeroizing buffers.
        let mut z = SecretEncoder::with_capacity(3);
        z.put_u8(1)
            .put_u16(2)
            .put_u32(3)
            .put_u64(4)
            .put_bool(true)
            .put_bytes(b"secret");
        assert_eq!(z.len(), e.len());
        assert!(!z.is_empty());
        assert!(format!("{z:?}").contains("len"));
        assert_eq!(&z.finish()[..], &e.finish()[..]);
        let exact = SecretEncoder::with_capacity(10);
        assert!(exact.is_empty());
    }

    fn sample() -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_u8(0xAB)
            .put_u16(0x0102)
            .put_u32(0x0304_0506)
            .put_u64(0x0708_090A_0B0C_0D0E)
            .put_bool(true)
            .put_bool(false)
            .put_bytes(b"abc")
            .put_bytes(b"")
            .put_str("label");
        e.finish()
    }

    fn decode_sample(bytes: &[u8]) -> Result<()> {
        decode_exact(bytes, |d| {
            d.get_u8()?;
            d.get_u16()?;
            d.get_u32()?;
            d.get_u64()?;
            d.get_bool()?;
            d.get_bool()?;
            d.get_bytes()?;
            d.get_bytes()?;
            d.get_str()?;
            Ok(())
        })
    }

    #[test]
    fn layout_is_big_endian_with_length_prefixes() {
        let expected: Vec<u8> = [
            &[0xAB][..],
            &[0x01, 0x02],
            &[0x03, 0x04, 0x05, 0x06],
            &[0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E],
            &[1, 0],
            &[0, 0, 0, 3, b'a', b'b', b'c'],
            &[0, 0, 0, 0],
            &[0, 0, 0, 5, b'l', b'a', b'b', b'e', b'l'],
        ]
        .concat();
        assert_eq!(sample(), expected);
    }

    #[test]
    fn round_trip_of_every_field_type() {
        let bytes = sample();
        let mut d = Decoder::new(&bytes);
        assert_eq!(d.get_u8(), Ok(0xAB));
        assert_eq!(d.get_u16(), Ok(0x0102));
        assert_eq!(d.get_u32(), Ok(0x0304_0506));
        assert_eq!(d.get_u64(), Ok(0x0708_090A_0B0C_0D0E));
        assert_eq!(d.get_bool(), Ok(true));
        assert_eq!(d.get_bool(), Ok(false));
        assert_eq!(d.get_bytes(), Ok(&b"abc"[..]));
        assert_eq!(d.get_bytes(), Ok(&b""[..]));
        assert_eq!(d.get_str(), Ok("label"));
        assert!(d.is_empty());
        assert_eq!(d.remaining(), 0);
        assert_eq!(d.end(), Ok(()));
        assert_eq!(decode_sample(&bytes), Ok(()));
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut bytes = sample();
        bytes.push(0);
        assert_eq!(decode_sample(&bytes), Err(Error::TrailingBytes(1)));
        assert_eq!(
            decode_exact(&[1u8, 2], |d| d.get_u8()),
            Err(Error::TrailingBytes(1))
        );
        assert_eq!(decode_exact(&[1u8], |d| d.get_u8()), Ok(1));
        assert_eq!(Decoder::new(&[0u8; 3]).end(), Err(Error::TrailingBytes(3)));
    }

    #[test]
    fn rejects_short_input() {
        assert_eq!(
            Decoder::new(&[]).get_u8(),
            Err(Error::Truncated {
                needed: 1,
                remaining: 0
            })
        );
        assert_eq!(
            Decoder::new(&[1]).get_u16(),
            Err(Error::Truncated {
                needed: 2,
                remaining: 1
            })
        );
        assert_eq!(
            Decoder::new(&[1, 2, 3]).get_u32(),
            Err(Error::Truncated {
                needed: 4,
                remaining: 3
            })
        );
        assert_eq!(
            Decoder::new(&[0; 7]).get_u64(),
            Err(Error::Truncated {
                needed: 8,
                remaining: 7
            })
        );
        assert_eq!(
            Decoder::new(&[0, 0, 0]).get_bytes(),
            Err(Error::Truncated {
                needed: 4,
                remaining: 3
            })
        );
        assert_eq!(
            Decoder::new(&[0, 0, 0, 5, 1, 2]).get_bytes(),
            Err(Error::Truncated {
                needed: 5,
                remaining: 2
            })
        );
        assert_eq!(
            Decoder::new(&[0xFF, 0xFF, 0xFF, 0xFF]).get_bytes(),
            Err(Error::Truncated {
                needed: 0xFFFF_FFFF,
                remaining: 0
            })
        );
        let bytes = sample();
        for cut in 0..bytes.len() {
            assert!(
                decode_sample(&bytes[..cut]).is_err(),
                "prefix of {cut} bytes accepted"
            );
        }
    }

    #[test]
    fn rejects_non_canonical_booleans() {
        for v in 2..=u8::MAX {
            assert_eq!(
                Decoder::new(&[v]).get_bool(),
                Err(Error::NonCanonical("boolean other than 0 or 1"))
            );
        }
    }

    #[test]
    fn rejects_invalid_utf8() {
        let mut e = Encoder::new();
        e.put_bytes(&[0xC3, 0x28]);
        let bytes = e.finish();
        assert_eq!(
            Decoder::new(&bytes).get_str(),
            Err(Error::NonCanonical("string is not valid UTF-8"))
        );
    }

    #[test]
    fn fixed_length_fields_check_their_length() {
        let mut e = Encoder::new();
        e.put_bytes(&[9u8; 32]).put_bytes(&[1u8; 31]);
        let bytes = e.finish();
        let mut d = Decoder::new(&bytes);
        assert_eq!(d.get_array::<32>(), Ok([9u8; 32]));
        assert_eq!(
            d.get_array::<32>(),
            Err(Error::InvalidLength {
                what: "fixed-length field",
                expected: 32,
                actual: 31
            })
        );
        assert_eq!(d.get_array::<31>(), Ok([1u8; 31]));
        assert_eq!(d.end(), Ok(()));
    }

    #[test]
    fn failed_reads_leave_the_position_unchanged() {
        let bytes = [0u8, 0, 0, 9, 1, 2, 3];
        let mut d = Decoder::new(&bytes);
        assert!(d.get_bytes().is_err());
        assert!(d.get_array::<9>().is_err());
        assert!(d.get_u64().is_err());
        assert_eq!(d.remaining(), bytes.len());
        assert_eq!(d.get_u32(), Ok(9));

        let bytes = [7u8, 1];
        let mut d = Decoder::new(&bytes);
        assert!(d.get_bool().is_err());
        assert_eq!(d.get_u8(), Ok(7));
        assert_eq!(d.get_bool(), Ok(true));
    }

    #[test]
    fn encoder_reports_its_length_and_hides_contents_in_debug() {
        let mut e = Encoder::with_capacity(16);
        assert!(e.is_empty());
        e.put_u32(7).put_bytes(b"secret");
        assert_eq!(e.len(), 14);
        assert_eq!(
            e.as_bytes(),
            &[0, 0, 0, 7, 0, 0, 0, 6, b's', b'e', b'c', b'r', b'e', b't']
        );
        assert_eq!(format!("{e:?}"), "Encoder { len: 14, .. }");
        let bytes = e.clone().finish();
        assert_eq!(
            format!("{:?}", Decoder::new(&bytes)),
            "Decoder { remaining: 14, .. }"
        );
        assert_eq!(Encoder::new(), Encoder::default());
    }
}
