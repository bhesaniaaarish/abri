// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Field-level sealing and blind indexes for personal data.
//!
//! Every field is its own envelope, bound to its table, column and row by authenticated data, so
//! a ciphertext cannot be moved to another field. By default the value is padded to a length
//! bucket before sealing (16, 32, 64 or 128 bytes, then multiples of 256), so the envelope
//! reveals only the bucket, not the exact length; [`Engine::open_field`] removes the padding.
//!
//! A blind index is a keyed digest of the normalised value: it supports equality search without
//! revealing the value, and it is useless without its key. The key is derived per table, column
//! and schema version, so equal values in two tables or two schema versions do not link. It
//! derives from the epoch-independent storage secret of a relationship
//! (`SecretStrand::storage_secret`, crate-private: only [`BlindIndexKey::for_column`] reads it), so advancing the relationship epoch, which forward
//! secrecy requires, never changes an index.
//!
//! Rotating index keys is a separate, deliberate operation: increment `schema_version` (or move
//! to a new relationship), compute the new index of every row from its opened value, write it
//! beside the old one, switch lookups to the new column, then drop the old index. Advancing the
//! epoch alone rotates no index key, and an index key reveals nothing about any epoch secret. An
//! index may be truncated to trade false positives for less linkability (see
//! [`BlindIndexKey::truncated`]). Normalisation lower-cases ASCII letters only; it applies no
//! Unicode normalisation, so applications that index non-ASCII text must normalise it (for
//! example NFKC with case folding) before calling [`BlindIndexKey::index`].

use abri_core::{ct_eq, dkdf, dkdf_pair, lp, Encoder, KeyPair, Zeroizing};

use crate::engine::{Engine, Expect, Opened};
use crate::error::{Error, Result};
use crate::identity::{Identity, PeerBundle};
use crate::secret::SecretStrand;

/// Label of the per-column blind index key.
pub const BLIND_KEY_LABEL: &str = crate::labels::BLIND_KEY;
/// Label of the blind index digest.
pub const BLIND_INDEX_LABEL: &str = crate::labels::BLIND_INDEX;
/// Shortest truncated blind index, in bytes.
pub const MIN_INDEX_LEN: usize = 8;
/// Full blind index length, in bytes.
pub const INDEX_LEN: usize = 32;
/// Byte that ends a field value before its padding.
const PAD_MARKER: u8 = 0x80;

/// Identifies one field of one row, for authenticated data.
#[derive(Debug, Clone, Copy)]
pub struct FieldRef<'a> {
    /// Table name.
    pub table: &'a str,
    /// Column name.
    pub column: &'a str,
    /// Row key.
    pub row: &'a [u8],
}

impl FieldRef<'_> {
    /// Returns the canonical authenticated data of the field.
    pub fn aad(&self) -> Vec<u8> {
        let mut v = lp(self.table.as_bytes());
        v.extend_from_slice(&lp(self.column.as_bytes()));
        v.extend_from_slice(&lp(self.row));
        v
    }
}

/// How a field value is padded before sealing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FieldPadding {
    /// Pads to the smallest bucket of 16, 32, 64 or 128 bytes, then to a multiple of 256 bytes
    /// (the default).
    #[default]
    Buckets,
    /// Adds only the one-byte end marker, so the envelope reveals the exact length.
    Exact,
}

/// Returns the padded length of a value of `len` bytes: the value, one marker byte and zero
/// bytes up to the bucket.
pub fn padded_len(len: usize, padding: FieldPadding) -> usize {
    let min = len + 1;
    match padding {
        FieldPadding::Exact => min,
        FieldPadding::Buckets => match min {
            0..=16 => 16,
            17..=32 => 32,
            33..=64 => 64,
            65..=128 => 128,
            n => n.div_ceil(256) * 256,
        },
    }
}

/// Pads `value` as `value || 0x80 || 0x00*` to [`padded_len`].
fn pad(value: &[u8], padding: FieldPadding) -> Zeroizing<Vec<u8>> {
    let n = padded_len(value.len(), padding);
    let mut out = Zeroizing::new(Vec::with_capacity(n));
    out.extend_from_slice(value);
    out.push(PAD_MARKER);
    out.resize(n, 0);
    out
}

/// Removes the padding of [`pad`] in place.
fn unpad(padded: &mut Zeroizing<Vec<u8>>) -> Result<()> {
    let end = padded
        .iter()
        .rposition(|b| *b != 0)
        .ok_or(Error::Format("field padding"))?;
    if padded[end] != PAD_MARKER {
        return Err(Error::Format("field padding"));
    }
    padded.truncate(end);
    Ok(())
}

impl Engine {
    /// Seals one field value under `intent` to `peers`, bound to `field`, padded to a length
    /// bucket ([`FieldPadding::Buckets`]).
    ///
    /// # Errors
    ///
    /// See [`Engine::seal`].
    pub fn seal_field(
        &self,
        intent: &str,
        peers: &[PeerBundle],
        field: &FieldRef<'_>,
        value: &[u8],
    ) -> Result<Vec<u8>> {
        self.seal_field_padded(intent, peers, field, value, FieldPadding::Buckets)
    }

    /// Like [`Engine::seal_field`], with an explicit padding choice.
    ///
    /// # Errors
    ///
    /// See [`Engine::seal`].
    pub fn seal_field_padded(
        &self,
        intent: &str,
        peers: &[PeerBundle],
        field: &FieldRef<'_>,
        value: &[u8],
        padding: FieldPadding,
    ) -> Result<Vec<u8>> {
        self.seal_with(intent, peers, &pad(value, padding), &field.aad())
    }

    /// Opens one field value and removes its padding. The envelope must belong to `field` and
    /// match `expect`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OpenFailed`] when the envelope cannot be opened (see
    /// [`Engine::open`]), and [`Error::Format`] when the opened value carries no valid padding.
    pub fn open_field(
        &self,
        identity: &Identity,
        field: &FieldRef<'_>,
        envelope: &[u8],
        expect: &Expect,
    ) -> Result<Opened> {
        let mut opened = self.open_with(identity, envelope, &field.aad(), expect)?;
        unpad(&mut opened.plaintext)?;
        Ok(opened)
    }
}

/// The columns of an opened record: each name with its value.
pub type RecordColumns = Vec<(String, Zeroizing<Vec<u8>>)>;

/// Largest number of columns in one sealed record.
pub const MAX_RECORD_COLUMNS: usize = 1_024;

/// Returns the canonical authenticated data of a whole record: the field form with an empty
/// column name, which [`Engine::seal_record_fields`] reserves for records.
fn record_aad(table: &str, row: &[u8]) -> Vec<u8> {
    FieldRef {
        table,
        column: "",
        row,
    }
    .aad()
}

impl Engine {
    /// Seals all sensitive columns of one row in a single envelope: one wrap for the whole row
    /// instead of one per field. The columns are bound to `table` and `row`, in the order given,
    /// and the encoded record is padded to a length bucket like one field. Use it when the
    /// columns are read together; use [`Engine::seal_field`] for columns that are read or
    /// rotated independently.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Parameters`] for an empty or repeated column name, more than
    /// [`MAX_RECORD_COLUMNS`] columns or a record that does not fit in 4 GiB, and the errors of
    /// [`Engine::seal`] otherwise.
    pub fn seal_record_fields(
        &self,
        intent: &str,
        peers: &[PeerBundle],
        table: &str,
        row: &[u8],
        columns: &[(&str, &[u8])],
    ) -> Result<Vec<u8>> {
        if columns.len() > MAX_RECORD_COLUMNS {
            return Err(Error::Parameters("too many columns in a record"));
        }
        let mut body = Zeroizing::new(Vec::new());
        body.extend_from_slice(&(columns.len() as u32).to_be_bytes());
        for (i, (name, value)) in columns.iter().enumerate() {
            if name.is_empty() || columns[..i].iter().any(|(n, _)| n == name) {
                return Err(Error::Parameters("empty or repeated column name"));
            }
            let value_len =
                u32::try_from(value.len()).map_err(|_| Error::Parameters("column too long"))?;
            body.extend_from_slice(&lp(name.as_bytes()));
            body.extend_from_slice(&value_len.to_be_bytes());
            body.extend_from_slice(value);
        }
        self.seal_with(
            intent,
            peers,
            &pad(&body, FieldPadding::Buckets),
            &record_aad(table, row),
        )
    }

    /// Opens a record sealed by [`Engine::seal_record_fields`] and returns the opened envelope data
    /// together with its columns in the order they were sealed.
    ///
    /// # Errors
    ///
    /// Returns [`Error::OpenFailed`] when the envelope cannot be opened (see [`Engine::open`])
    /// and [`Error::Format`] when the opened record is malformed.
    pub fn open_record_fields(
        &self,
        identity: &Identity,
        table: &str,
        row: &[u8],
        envelope: &[u8],
        expect: &Expect,
    ) -> Result<(Opened, RecordColumns)> {
        let mut opened = self.open_with(identity, envelope, &record_aad(table, row), expect)?;
        unpad(&mut opened.plaintext)?;
        let columns = parse_record(&opened.plaintext)?;
        Ok((opened, columns))
    }
}

/// Parses the record encoding of [`Engine::seal_record_fields`].
fn parse_record(body: &[u8]) -> Result<RecordColumns> {
    const BAD: Error = Error::Format("record encoding");
    let count = body.get(..4).ok_or(BAD)?;
    let count = u32::from_be_bytes([count[0], count[1], count[2], count[3]]) as usize;
    if count > MAX_RECORD_COLUMNS {
        return Err(BAD);
    }
    let mut rest = &body[4..];
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let n = rest.get(..4).ok_or(BAD)?;
        let n = u32::from_be_bytes([n[0], n[1], n[2], n[3]]) as usize;
        let name = rest.get(4..4 + n).ok_or(BAD)?;
        let name = String::from_utf8(name.to_vec()).map_err(|_| BAD)?;
        let after = &rest[4 + n..];
        let len = after.get(..4).ok_or(BAD)?;
        let len = u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
        let value = after.get(4..4 + len).ok_or(BAD)?;
        out.push((name, Zeroizing::new(value.to_vec())));
        rest = &after[4 + len..];
    }
    if !rest.is_empty() {
        return Err(BAD);
    }
    Ok(out)
}

/// How a value is normalised before it is indexed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Normalizer {
    /// A telephone number: keeps digits and a leading plus sign; a leading `00` becomes `+`.
    /// Spaces, hyphens, dots and brackets are dropped.
    Phone,
    /// An e-mail address: surrounding space removed and ASCII letters lower-cased.
    Email,
    /// Any text: surrounding space removed, inner runs of white space collapsed to one space and
    /// ASCII letters lower-cased.
    Text,
}

impl Normalizer {
    fn name(self) -> &'static str {
        match self {
            Normalizer::Phone => "phone",
            Normalizer::Email => "email",
            Normalizer::Text => "text",
        }
    }

    /// Returns the normalised form of `value`. Only ASCII letters are case folded.
    pub fn normalize(self, value: &str) -> String {
        match self {
            Normalizer::Phone => {
                let mut out = String::new();
                for (i, c) in value.trim().chars().enumerate() {
                    if c.is_ascii_digit() || (c == '+' && i == 0) {
                        out.push(c);
                    }
                }
                if let Some(rest) = out.strip_prefix("00") {
                    out = format!("+{rest}");
                }
                out
            }
            Normalizer::Email => value.trim().to_ascii_lowercase(),
            Normalizer::Text => value
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_ascii_lowercase(),
        }
    }
}

/// A blind index value: a keyed digest of 32 bytes, or a truncation of it to 8 to 32 bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BlindIndex {
    bytes: [u8; INDEX_LEN],
    len: u8,
}

impl core::fmt::Debug for BlindIndex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "BlindIndex({})", self.to_hex())
    }
}

impl BlindIndex {
    /// Returns the index bytes (32, or fewer when truncated).
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// Returns lower-case hexadecimal, for a database column.
    pub fn to_hex(&self) -> String {
        crate::hex(self.as_bytes())
    }

    /// Parses the hexadecimal form (8 to 64 hexadecimal digits).
    pub fn from_hex(s: &str) -> Option<Self> {
        let b = crate::unhex(s)?;
        if b.len() < MIN_INDEX_LEN || b.len() > INDEX_LEN {
            return None;
        }
        let mut bytes = [0u8; INDEX_LEN];
        bytes[..b.len()].copy_from_slice(&b);
        Some(Self {
            bytes,
            len: b.len() as u8,
        })
    }

    /// Compares two indexes in constant time; indexes of different lengths never match.
    pub fn matches(&self, other: &BlindIndex) -> bool {
        ct_eq(self.as_bytes(), other.as_bytes())
    }
}

/// The key of one indexed column. Keep it with the storage identity, never in the database.
pub struct BlindIndexKey {
    pair: KeyPair,
    len: usize,
}

impl core::fmt::Debug for BlindIndexKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BlindIndexKey")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl BlindIndexKey {
    /// Derives the key of one column from the storage secret `S = dkdf_pair(R, "",
    /// "ABRI-STORAGE-SECRET-v1")` of `secret`, where `R` is the relationship root:
    /// `dkdf_pair(S, bytes(table) || bytes(column) || u32 schema_version,
    /// "ABRI-BLIND-KEY-v1")`. Each table, column and schema version gets an unrelated key, so
    /// equal values in `customers.email` and `employees.email` give unrelated indexes. The key
    /// is the same at every epoch of `secret`. Change `schema_version` to re-key a column (the
    /// index must then be rebuilt, see the module documentation).
    pub fn for_column(
        secret: &SecretStrand,
        table: &str,
        column: &str,
        schema_version: u32,
    ) -> Self {
        let mut e = Encoder::with_capacity(4 + table.len() + 4 + column.len() + 4);
        e.put_str(table).put_str(column).put_u32(schema_version);
        Self {
            pair: dkdf_pair(&secret.storage_secret(), e.as_bytes(), BLIND_KEY_LABEL),
            len: INDEX_LEN,
        }
    }

    /// Truncates every index this key computes to `len` bytes (8 to 32).
    ///
    /// Truncation deliberately adds false positives, so an index value no longer singles out
    /// one row: for a column of `N` distinct values, a lookup of one value matches each other
    /// value with probability `2^(-8 len)`, so it returns about `(N - 1) / 2^(8 len)` false
    /// candidates, which the application discards after opening them. For example, 8 bytes and 10^9
    /// values give about 5.4e-11. The untruncated 32-byte index has no practical false positive.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] when `len` is outside 8 to 32.
    pub fn truncated(mut self, len: usize) -> Result<Self> {
        if !(MIN_INDEX_LEN..=INDEX_LEN).contains(&len) {
            return Err(Error::InvalidArgument(
                "blind index length must be 8 to 32 bytes",
            ));
        }
        self.len = len;
        Ok(self)
    }

    /// Returns the expected number of false candidates of one lookup in a column of
    /// `distinct_values` values: `(distinct_values - 1) / 2^(8 len)`.
    pub fn expected_false_positives(&self, distinct_values: u64) -> f64 {
        (distinct_values.saturating_sub(1) as f64) / 2f64.powi(8 * self.len as i32)
    }

    /// Computes the index of `value` after normalisation: `dkdf(key, lp(normalizer) ||
    /// normalised value, "ABRI-BLIND-INDEX-v1")`, truncated to the key's length.
    pub fn index(&self, normalizer: Normalizer, value: &str) -> BlindIndex {
        let mut input = Zeroizing::new(lp(normalizer.name().as_bytes()));
        input.extend_from_slice(normalizer.normalize(value).as_bytes());
        let full = dkdf(&self.pair, &input, BLIND_INDEX_LABEL);
        let mut bytes = [0u8; INDEX_LEN];
        bytes[..self.len].copy_from_slice(&full[..self.len]);
        BlindIndex {
            bytes,
            len: self.len as u8,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_buckets_and_round_trip() {
        for (len, bucket) in [
            (0usize, 16usize),
            (15, 16),
            (16, 32),
            (31, 32),
            (63, 64),
            (64, 128),
            (127, 128),
            (128, 256),
            (255, 256),
            (256, 512),
            (1000, 1024),
        ] {
            assert_eq!(padded_len(len, FieldPadding::Buckets), bucket, "{len}");
            let value: Vec<u8> = (0..len).map(|i| (i % 255) as u8).collect();
            let mut p = pad(&value, FieldPadding::Buckets);
            assert_eq!(p.len(), bucket);
            unpad(&mut p).unwrap();
            assert_eq!(&p[..], &value[..]);
        }
        assert_eq!(padded_len(20, FieldPadding::Exact), 21);
        let mut zeros = Zeroizing::new(vec![0u8; 16]);
        assert!(unpad(&mut zeros).is_err());
        let mut no_marker = Zeroizing::new(vec![1u8, 0, 0]);
        assert!(unpad(&mut no_marker).is_err());
        // A value that ends in zero bytes keeps them.
        let mut p = pad(&[7, 0, 0], FieldPadding::Buckets);
        unpad(&mut p).unwrap();
        assert_eq!(&p[..], &[7, 0, 0]);
    }

    /// Blind index keys come from the epoch-independent storage secret, so advancing the
    /// relationship epoch keeps every index, and an index key is not the epoch secret's.
    #[test]
    fn blind_keys_survive_an_epoch_advance() {
        let s = SecretStrand::generate().unwrap();
        let before = BlindIndexKey::for_column(&s, "customers", "email", 1)
            .index(Normalizer::Email, "asha@example.com");
        let mut t = s.clone();
        for _ in 0..3 {
            t.advance(b"vault").unwrap();
        }
        let after = BlindIndexKey::for_column(&t, "customers", "email", 1)
            .index(Normalizer::Email, "asha@example.com");
        assert!(before.matches(&after));
        let epoch_keyed = dkdf_pair(t.pair(), b"", BLIND_KEY_LABEL);
        assert_ne!(
            &epoch_keyed.to_bytes()[..],
            &BlindIndexKey::for_column(&t, "", "", 0).pair.to_bytes()[..]
        );
    }

    #[test]
    fn blind_keys_separate_tables_columns_and_versions_and_truncate() {
        let s = SecretStrand::generate().unwrap();
        let a = BlindIndexKey::for_column(&s, "customers", "email", 1);
        let b = BlindIndexKey::for_column(&s, "employees", "email", 1);
        let c = BlindIndexKey::for_column(&s, "customers", "email", 2);
        let v = "asha@example.com";
        let ia = a.index(Normalizer::Email, v);
        assert!(!ia.matches(&b.index(Normalizer::Email, v)));
        assert!(!ia.matches(&c.index(Normalizer::Email, v)));
        assert!(ia.matches(
            &BlindIndexKey::for_column(&s, "customers", "email", 1).index(Normalizer::Email, v)
        ));
        let t = BlindIndexKey::for_column(&s, "customers", "email", 1)
            .truncated(8)
            .unwrap();
        let it = t.index(Normalizer::Email, v);
        assert_eq!(it.as_bytes(), &ia.as_bytes()[..8]);
        assert!(!it.matches(&ia), "different lengths never match");
        assert_eq!(BlindIndex::from_hex(&it.to_hex()), Some(it));
        assert!(BlindIndex::from_hex("001122").is_none());
        assert!(BlindIndex::from_hex(&"00".repeat(33)).is_none());
        assert!(
            BlindIndex::from_hex("00112233aa").is_none(),
            "5 bytes is below the minimum"
        );
        assert!(BlindIndex::from_hex("00112233aabbccdd").is_some());
        assert!(BlindIndexKey::for_column(&s, "t", "c", 1)
            .truncated(7)
            .is_err());
        assert!(BlindIndexKey::for_column(&s, "t", "c", 1)
            .truncated(33)
            .is_err());
        let fp = BlindIndexKey::for_column(&s, "t", "c", 1)
            .truncated(8)
            .unwrap()
            .expected_false_positives(10_000_001);
        assert!(fp < 1e-12);
        assert_eq!(t.expected_false_positives(0), 0.0);
    }
}
