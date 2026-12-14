// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Dual-hash evidence trees with renewal, following the pattern of RFC 4998 (Evidence Record
//! Syntax) with an authority signature in place of an external time-stamp authority.
//!
//! * An **archive timestamp** is a batch signature (`abri_sig::batch`) over a dual-hash Merkle
//!   tree: the authority signs the root statement under a context that carries the issue time,
//!   and each data object holds the inclusion proof of its leaf.
//! * An **evidence record** is the chain of archive timestamps of one data object.
//! * **Timestamp renewal** (RFC 4998 Section 5.2) is done before the signature algorithm of the
//!   newest stamp weakens: a new tree is built over the dual-hash of the previous stamp, and the
//!   new stamp is signed with a stronger key. The chain then proves that the data existed when
//!   the first stamp was valid.
//! * **Hash-tree renewal** (Section 5.1) is done before a hash scheme weakens: the data object is
//!   hashed again under a new [`HashScheme`] together with the hash of the previous stamp, so
//!   the new tree needs the data object but covers the old chain.
//!
//! Every stamp uses its own hash scheme throughout: the data leaf, the tree nodes, the signed root
//! statement and the chain link that the next stamp covers ([`HashScheme::tree_hash`]). The link
//! covers the stamp fields, the object's inclusion proof and the signed root statement, never the
//! signature bytes, so a
//! malleated signature (high-S ECDSA, for example) cannot break later links.
//!
//! Verification takes the current time and walks the chain: every proof must rebuild the stored
//! root, every root signature must verify under a key in the ring, no stamp may be issued after
//! its key's `valid_until` or after the current time, issue times must not decrease, every stamp
//! but the newest must have been renewed before its key's `valid_until`, and the newest stamp's
//! key must still be valid at the current time (RFC 4998). A forger who breaks an expired key and
//! backdates a fresh stamp under it is therefore refused.
//!
//! Issue times are asserted by the signer; binding them to an external time source (a witnessed
//! checkpoint or a time-stamp authority) is the caller's responsibility.

use abri_core::{ct_eq, digest2, Decoder, Encoder};
use abri_sig::batch::{SignedTree, TreeHash, TreeSignature};
use abri_sig::dual_prehash;

use crate::authority::{KeyRing, Signer};
use crate::error::{Error, Result};
use crate::labels;

/// Format version 2: stamps carry their root, and links cover the root statement.
const VERSION: u8 = 2;

/// Hash scheme that turns a data object into a tree leaf message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashScheme {
    /// `digest2` (SHA3-256 and SHA-512/256) under the label [`labels::OPS_EV_DATA`], 64 bytes.
    DualV1 = 1,
    /// `SHA-512(M) || SHA3-512(M)`, 128 bytes: a different pair of hash functions with larger
    /// outputs, used as the target of a hash-tree renewal.
    DualPrehashV2 = 2,
}

impl HashScheme {
    fn from_code(c: u8) -> Result<Self> {
        match c {
            1 => Ok(HashScheme::DualV1),
            2 => Ok(HashScheme::DualPrehashV2),
            _ => Err(Error::Format("unknown hash scheme")),
        }
    }

    /// Returns the tree construction of stamps under this scheme: nodes, root statement and
    /// chain link all follow the scheme.
    pub const fn tree_hash(self) -> TreeHash {
        match self {
            HashScheme::DualV1 => TreeHash::Digest2,
            HashScheme::DualPrehashV2 => TreeHash::Dual512,
        }
    }

    /// Returns the leaf message of a data object under this scheme.
    pub fn data_leaf(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashScheme::DualV1 => digest2(labels::OPS_EV_DATA, &[data]).to_vec(),
            HashScheme::DualPrehashV2 => dual_prehash(data).to_vec(),
        }
    }

    /// Combines a data leaf and the hash of the previous stamp, for a hash-tree renewal.
    fn combine(self, data_leaf: &[u8], link: &[u8]) -> Vec<u8> {
        match self {
            HashScheme::DualV1 => digest2(labels::OPS_EV_RENEW, &[data_leaf, link]).to_vec(),
            HashScheme::DualPrehashV2 => {
                let mut m = Encoder::new();
                m.put_bytes(data_leaf).put_bytes(link);
                dual_prehash(m.as_bytes()).to_vec()
            }
        }
    }
}

/// Kind of an archive timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StampKind {
    /// First stamp over the data object.
    Initial = 0,
    /// Renewal over the hash of the previous stamp.
    TimestampRenewal = 1,
    /// Renewal over the data object under a new hash scheme, linked to the previous stamp.
    HashTreeRenewal = 2,
}

impl StampKind {
    fn from_code(c: u8) -> Result<Self> {
        match c {
            0 => Ok(StampKind::Initial),
            1 => Ok(StampKind::TimestampRenewal),
            2 => Ok(StampKind::HashTreeRenewal),
            _ => Err(Error::Format("unknown stamp kind")),
        }
    }
}

/// One archive timestamp: the signed root of a tree and the proof of one leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveTimestamp {
    /// Kind of stamp.
    pub kind: StampKind,
    /// Hash scheme of the leaf message.
    pub scheme: HashScheme,
    /// Issue time in seconds, bound into the signature context.
    pub issued_at: u64,
    /// Identifier of the authority key that signed the root.
    pub key_id: Vec<u8>,
    /// Root of the tree, whose statement the authority signed.
    pub root: Vec<u8>,
    /// Root signature and inclusion proof, in a tree of the scheme's construction.
    pub proof: TreeSignature,
}

impl ArchiveTimestamp {
    fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_u8(self.kind as u8)
            .put_u8(self.scheme as u8)
            .put_u64(self.issued_at)
            .put_bytes(&self.key_id)
            .put_bytes(&self.root)
            .put_bytes(&self.proof.encode());
        e.finish()
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        let s = Self {
            kind: StampKind::from_code(d.get_u8()?)?,
            scheme: HashScheme::from_code(d.get_u8()?)?,
            issued_at: d.get_u64()?,
            key_id: d.get_bytes()?.to_vec(),
            root: d.get_bytes()?.to_vec(),
            proof: TreeSignature::decode(d.get_bytes()?)?,
        };
        d.end()?;
        s.check_shape()?;
        Ok(s)
    }

    fn check_shape(&self) -> Result<()> {
        let hash = self.scheme.tree_hash();
        if self.proof.proof.hash != hash || self.root.len() != hash.node_len() {
            return Err(Error::Format("stamp tree does not match its hash scheme"));
        }
        Ok(())
    }

    /// Returns the signed root statement of this stamp.
    pub fn statement(&self) -> Vec<u8> {
        self.scheme
            .tree_hash()
            .root_statement(&self.root, self.proof.proof.size)
    }

    /// Hash of this stamp, linked into the next one (the chain hash of RFC 4998), under the
    /// stamp's own hash scheme. It covers kind, scheme, issue time, key, the inclusion proof of
    /// this object (index, size and path) and the signed root statement, and not the signature
    /// bytes.
    pub fn link_hash(&self) -> Vec<u8> {
        self.scheme.tree_hash().hash(
            labels::OPS_EV_LINK_STMT,
            &[
                &[self.kind as u8, self.scheme as u8],
                &self.issued_at.to_be_bytes(),
                &self.key_id,
                &self.proof.proof.encode(),
                &self.statement(),
            ],
        )
    }
}

fn stamp_ctx(issued_at: u64) -> Vec<u8> {
    let mut c = labels::OPS_EV_STAMP.as_bytes().to_vec();
    c.extend_from_slice(&issued_at.to_be_bytes());
    c
}

/// The evidence of one data object: its initial leaf and the chain of archive timestamps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRecord {
    /// Leaf message of the data object under the first stamp's scheme.
    pub item: Vec<u8>,
    /// The chain of stamps, oldest first.
    pub stamps: Vec<ArchiveTimestamp>,
}

impl EvidenceRecord {
    /// Returns the canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.put_u8(VERSION)
            .put_bytes(&self.item)
            .put_u32(self.stamps.len() as u32);
        for s in &self.stamps {
            e.put_bytes(&s.encode());
        }
        e.finish()
    }

    /// Decodes a record.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed or non-canonical encoding.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        if d.get_u8()? != VERSION {
            return Err(Error::Format("unknown evidence version"));
        }
        let item = d.get_bytes()?.to_vec();
        let n = d.get_u32()? as usize;
        let mut stamps = Vec::new();
        for _ in 0..n {
            stamps.push(ArchiveTimestamp::decode(d.get_bytes()?)?);
        }
        d.end()?;
        Ok(Self { item, stamps })
    }

    /// Returns the newest stamp.
    pub fn latest(&self) -> Option<&ArchiveTimestamp> {
        self.stamps.last()
    }

    /// Verifies the whole chain at the current time `now` (Unix seconds).
    ///
    /// `data` is the data object. It is required when the chain contains a hash-tree renewal,
    /// and when given it is also checked against the initial leaf.
    ///
    /// # Errors
    ///
    /// Returns an error when a proof, a signature, a link or a time rule fails: a stamp issued
    /// after its key's `valid_until` or after `now`, a renewal after the previous key's
    /// `valid_until`, or a newest stamp whose key is no longer valid at `now`.
    pub fn verify(&self, data: Option<&[u8]>, ring: &KeyRing<'_>, now: u64) -> Result<()> {
        let first = self
            .stamps
            .first()
            .ok_or(Error::Verification("empty evidence chain"))?;
        if first.kind != StampKind::Initial {
            return Err(Error::Verification(
                "chain does not start with an initial stamp",
            ));
        }
        if let Some(data) = data {
            if self.item != first.scheme.data_leaf(data) {
                return Err(Error::Verification(
                    "data object does not match the evidence",
                ));
            }
        }
        for (i, s) in self.stamps.iter().enumerate() {
            s.check_shape()?;
            let key = ring.get(&s.key_id).ok_or(Error::UnknownKey)?;
            if s.issued_at > key.valid_until {
                return Err(Error::Verification("stamp issued after its key expired"));
            }
            if s.issued_at > now {
                return Err(Error::Verification("stamp issued in the future"));
            }
            let msg = if i == 0 {
                self.item.clone()
            } else {
                let prev = &self.stamps[i - 1];
                if s.kind == StampKind::Initial {
                    return Err(Error::Verification("initial stamp inside the chain"));
                }
                if s.issued_at < prev.issued_at {
                    return Err(Error::Verification("chain runs backwards in time"));
                }
                let prev_key = ring.get(&prev.key_id).ok_or(Error::UnknownKey)?;
                if s.issued_at > prev_key.valid_until {
                    return Err(Error::Verification(
                        "renewal came after the previous key expired",
                    ));
                }
                let link = prev.link_hash();
                match s.kind {
                    StampKind::TimestampRenewal => link.to_vec(),
                    StampKind::HashTreeRenewal => {
                        let data = data.ok_or(Error::DataRequired)?;
                        s.scheme.combine(&s.scheme.data_leaf(data), &link)
                    }
                    StampKind::Initial => unreachable!(),
                }
            };
            let root = s
                .proof
                .proof
                .root_for(&msg)
                .map_err(|_| Error::Verification("archive timestamp proof does not fit"))?;
            if !ct_eq(&root, &s.root) {
                return Err(Error::Verification("archive timestamp root differs"));
            }
            key.scheme
                .verify(
                    key.vk,
                    &s.statement(),
                    &s.proof.root_signature,
                    &stamp_ctx(s.issued_at),
                )
                .map_err(|_| Error::Verification("archive timestamp does not verify"))?;
        }
        let last = self.stamps.last().expect("checked non-empty");
        let key = ring.get(&last.key_id).ok_or(Error::UnknownKey)?;
        if now > key.valid_until {
            return Err(Error::Verification(
                "the newest stamp's key has expired: the evidence was not renewed in time",
            ));
        }
        Ok(())
    }
}

/// Creates and renews evidence records under one authority key.
pub struct Archiver<'a> {
    signer: Signer<'a>,
}

impl<'a> Archiver<'a> {
    /// Creates an archiver that signs with `signer`.
    pub fn new(signer: Signer<'a>) -> Self {
        Self { signer }
    }

    fn stamp(
        &self,
        kind: StampKind,
        scheme: HashScheme,
        messages: &[Vec<u8>],
        issued_at: u64,
    ) -> Result<Vec<ArchiveTimestamp>> {
        if messages.is_empty() {
            return Err(Error::InvalidArgument("no data object"));
        }
        let refs: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
        let batch = SignedTree::sign(
            scheme.tree_hash(),
            self.signer.scheme,
            self.signer.sk,
            &refs,
            &stamp_ctx(issued_at),
        )?;
        let root = batch.tree().root();
        (0..messages.len())
            .map(|i| {
                Ok(ArchiveTimestamp {
                    kind,
                    scheme,
                    issued_at,
                    key_id: self.signer.key_id.to_vec(),
                    root: root.clone(),
                    proof: batch.item(i)?,
                })
            })
            .collect()
    }

    /// Archives data objects: one tree over all of them, one signature, one record each.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty batch or a signing failure.
    pub fn archive(
        &self,
        scheme: HashScheme,
        objects: &[&[u8]],
        issued_at: u64,
    ) -> Result<Vec<EvidenceRecord>> {
        let items: Vec<Vec<u8>> = objects.iter().map(|o| scheme.data_leaf(o)).collect();
        let stamps = self.stamp(StampKind::Initial, scheme, &items, issued_at)?;
        Ok(items
            .into_iter()
            .zip(stamps)
            .map(|(item, s)| EvidenceRecord {
                item,
                stamps: vec![s],
            })
            .collect())
    }

    /// Timestamp renewal: appends a stamp over the hash of each record's newest stamp, all in
    /// one new tree of the same hash scheme, signed under this archiver's (stronger) key. The
    /// records' newest stamps must share a hash scheme.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty batch, an empty record or a signing failure.
    pub fn renew_timestamp(
        &self,
        records: &[EvidenceRecord],
        issued_at: u64,
    ) -> Result<Vec<EvidenceRecord>> {
        let mut links = Vec::with_capacity(records.len());
        let mut scheme = None;
        for r in records {
            let last = r
                .latest()
                .ok_or(Error::InvalidArgument("empty evidence record"))?;
            if scheme.is_some_and(|s| s != last.scheme) {
                return Err(Error::InvalidArgument(
                    "records of one timestamp renewal must share a hash scheme",
                ));
            }
            scheme = Some(last.scheme);
            links.push(last.link_hash());
        }
        let scheme = scheme.ok_or(Error::InvalidArgument("no data object"))?;
        let stamps = self.stamp(StampKind::TimestampRenewal, scheme, &links, issued_at)?;
        Ok(records
            .iter()
            .zip(stamps)
            .map(|(r, s)| {
                let mut r = r.clone();
                r.stamps.push(s);
                r
            })
            .collect())
    }

    /// Hash-tree renewal: appends a stamp over the data object hashed under `new_scheme` and
    /// combined with the hash of the newest stamp. `objects[i]` is the data object of
    /// `records[i]` and is checked against the record first.
    ///
    /// # Errors
    ///
    /// Returns an error when the counts differ, a data object does not match its record, or
    /// signing fails.
    pub fn renew_hash_tree(
        &self,
        records: &[EvidenceRecord],
        objects: &[&[u8]],
        new_scheme: HashScheme,
        issued_at: u64,
    ) -> Result<Vec<EvidenceRecord>> {
        if records.len() != objects.len() {
            return Err(Error::InvalidArgument("record and object counts differ"));
        }
        let mut msgs = Vec::with_capacity(records.len());
        for (r, o) in records.iter().zip(objects) {
            let first = r
                .stamps
                .first()
                .ok_or(Error::InvalidArgument("empty evidence record"))?;
            if r.item != first.scheme.data_leaf(o) {
                return Err(Error::Verification(
                    "data object does not match the evidence",
                ));
            }
            let last = r
                .latest()
                .ok_or(Error::InvalidArgument("empty evidence record"))?;
            msgs.push(new_scheme.combine(&new_scheme.data_leaf(o), &last.link_hash()));
        }
        let stamps = self.stamp(StampKind::HashTreeRenewal, new_scheme, &msgs, issued_at)?;
        Ok(records
            .iter()
            .zip(stamps)
            .map(|(r, s)| {
                let mut r = r.clone();
                r.stamps.push(s);
                r
            })
            .collect())
    }
}
