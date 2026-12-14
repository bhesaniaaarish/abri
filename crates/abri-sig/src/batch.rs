// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Batch signatures over a dual-hash Merkle tree.
//!
//! One signature covers a batch of messages and each message travels with an inclusion proof.
//! Leaves and nodes use the 64-byte dual digest [`abri_core::digest2`] (SHA3-256 and SHA-512/256
//! of the same input), so the tree binds while either hash function is collision resistant:
//!
//! * `leaf = digest2("ABRI-BATCH-LEAF-v1", [message])`;
//! * `node = digest2("ABRI-BATCH-NODE-v1", [left, right])`.
//!
//! The tree has the shape of the RFC 9162 Merkle tree hash for any number of leaves (the left
//! subtree holds the largest power of two below the size), and inclusion proofs and their
//! verification follow RFC 9162 Sections 2.1.3.1 and 2.1.3.2 with the dual digests in place of
//! SHA-256. The signer signs the root statement `enc("ABRI-BATCH-ROOT-v1", size, root)` with any
//! [`SignatureScheme`]: the RFC 10073 operational composite normally, SLH-DSA after a lattice or
//! elliptic-curve compromise. As in RFC 9162, the root does not encode the tree
//! size and a proof can also fit a larger tree, so the size is part of the signed statement and
//! [`BatchSignature::verify`] checks the root signature over the size the proof claims. A proof
//! for 1,024 messages carries ten 64-byte siblings, 640 bytes, plus 12 bytes of encoding.
//!
//! [`HashTree`], [`SignedTree`] and [`TreeSignature`] build the same tree under a chosen
//! [`TreeHash`], so that hash-tree renewal (RFC 4998 Section 5.1) moves leaves, nodes and the
//! signed root statement to the 512-bit dual hash `SHA-512 || SHA3-512` ([`TreeHash::Dual512`]).

use abri_core::enc::decode_exact;
use abri_core::{digest2, Encoder, Error, Result};

use crate::labels;
use crate::scheme::SignatureScheme;

/// Length of a tree node.
pub const NODE_LEN: usize = 64;

/// A tree node: a dual digest.
pub type Node = [u8; NODE_LEN];

/// Returns the leaf of `message`.
pub fn leaf_hash(message: &[u8]) -> Node {
    digest2(labels::BATCH_LEAF, &[message])
}

/// Returns the parent of two nodes.
pub fn node_hash(left: &Node, right: &Node) -> Node {
    digest2(labels::BATCH_NODE, &[left, right])
}

/// Returns the signed root statement `enc("ABRI-BATCH-ROOT-v1", size, root)`.
pub fn root_statement(root: &Node, size: u32) -> Vec<u8> {
    let mut e = Encoder::with_capacity(4 + labels::BATCH_ROOT.len() + 4 + 4 + NODE_LEN);
    e.put_str(labels::BATCH_ROOT).put_u32(size).put_bytes(root);
    e.finish()
}

/// Returns the number of siblings on the inclusion path of leaf `index` in a tree of `size`
/// leaves.
pub fn path_len(index: u32, size: u32) -> usize {
    let (mut i, mut n, mut count) = (u64::from(index), u64::from(size), 0usize);
    while n > 1 {
        if (i ^ 1) < n {
            count += 1;
        }
        i /= 2;
        n = n.div_ceil(2);
    }
    count
}

/// A Merkle tree over a batch of messages, kept level by level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchTree {
    levels: Vec<Vec<Node>>,
}

impl BatchTree {
    /// Builds the tree over `messages`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] for an empty batch or one larger than `u32::MAX`.
    pub fn new(messages: &[&[u8]]) -> Result<Self> {
        Self::from_leaves(messages.iter().map(|m| leaf_hash(m)).collect())
    }

    /// Builds the tree over precomputed leaves.
    ///
    /// # Errors
    ///
    /// As for [`BatchTree::new`].
    pub fn from_leaves(leaves: Vec<Node>) -> Result<Self> {
        if leaves.is_empty() {
            return Err(Error::InvalidLength {
                what: "batch",
                expected: 1,
                actual: 0,
            });
        }
        if u32::try_from(leaves.len()).is_err() {
            return Err(Error::InvalidLength {
                what: "batch",
                expected: u32::MAX as usize,
                actual: leaves.len(),
            });
        }
        let mut levels = vec![leaves];
        while let Some(last) = levels.last().filter(|level| level.len() > 1) {
            // Pair nodes left to right and carry an unpaired last node up unchanged; this gives
            // exactly the RFC 9162 tree.
            let next = last
                .chunks(2)
                .map(|pair| {
                    if pair.len() == 2 {
                        node_hash(&pair[0], &pair[1])
                    } else {
                        pair[0]
                    }
                })
                .collect();
            levels.push(next);
        }
        Ok(Self { levels })
    }

    /// Returns the number of messages.
    pub fn len(&self) -> usize {
        self.levels[0].len()
    }

    /// Returns false: a tree always holds at least one message.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Returns the root.
    pub fn root(&self) -> Node {
        self.levels[self.levels.len() - 1][0]
    }

    /// Returns the inclusion proof of message `index` (RFC 9162 Section 2.1.3.1).
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] when `index` is outside the batch.
    pub fn proof(&self, index: usize) -> Result<BatchProof> {
        if index >= self.len() {
            return Err(Error::InvalidLength {
                what: "batch index",
                expected: self.len(),
                actual: index,
            });
        }
        let mut path = Vec::new();
        let mut i = index;
        for level in &self.levels[..self.levels.len() - 1] {
            if let Some(sibling) = level.get(i ^ 1) {
                path.push(*sibling);
            }
            i /= 2;
        }
        Ok(BatchProof {
            index: index as u32,
            size: self.len() as u32,
            path,
        })
    }
}

/// An inclusion proof: leaf position, tree size and the sibling path from the leaf upward.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchProof {
    /// Position of the message in the batch.
    pub index: u32,
    /// Number of messages in the batch.
    pub size: u32,
    /// Sibling nodes from the leaf level upward.
    pub path: Vec<Node>,
}

impl BatchProof {
    /// Recomputes the root for `message` (RFC 9162 Section 2.1.3.2).
    ///
    /// # Errors
    ///
    /// Returns [`Error::VerificationFailed`] when the proof does not fit its position.
    pub fn root_for(&self, message: &[u8]) -> Result<Node> {
        self.root_for_leaf(&leaf_hash(message))
    }

    /// Recomputes the root for a precomputed leaf.
    ///
    /// # Errors
    ///
    /// As for [`BatchProof::root_for`].
    pub fn root_for_leaf(&self, leaf: &Node) -> Result<Node> {
        if self.index >= self.size {
            return Err(Error::VerificationFailed);
        }
        let (mut fnode, mut snode) = (self.index, self.size - 1);
        let mut r = *leaf;
        for p in &self.path {
            if snode == 0 {
                return Err(Error::VerificationFailed);
            }
            if fnode & 1 == 1 || fnode == snode {
                r = node_hash(p, &r);
                while fnode & 1 == 0 && fnode != 0 {
                    fnode >>= 1;
                    snode >>= 1;
                }
            } else {
                r = node_hash(&r, p);
            }
            fnode >>= 1;
            snode >>= 1;
        }
        if snode != 0 {
            return Err(Error::VerificationFailed);
        }
        Ok(r)
    }

    /// Returns true when the proof places `message` under `root`.
    pub fn verify(&self, root: &Node, message: &[u8]) -> bool {
        matches!(self.root_for(message), Ok(r) if r == *root)
    }

    /// Returns the canonical encoding: `u32 index || u32 size || lp(path)`.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::with_capacity(12 + NODE_LEN * self.path.len());
        e.put_u32(self.index)
            .put_u32(self.size)
            .put_bytes(&self.path.concat());
        e.finish()
    }

    /// Decodes the encoding written by [`BatchProof::encode`], strictly.
    ///
    /// # Errors
    ///
    /// Returns a decoding error for a truncated input or trailing bytes, and
    /// [`Error::NonCanonical`] when the position or the path length is inconsistent.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_exact(bytes, |d| {
            let index = d.get_u32()?;
            let size = d.get_u32()?;
            let flat = d.get_bytes()?;
            if index >= size {
                return Err(Error::NonCanonical("batch index outside the tree"));
            }
            if !flat.len().is_multiple_of(NODE_LEN)
                || flat.len() / NODE_LEN != path_len(index, size)
            {
                return Err(Error::NonCanonical(
                    "batch proof length does not match its position",
                ));
            }
            let path = flat
                .chunks_exact(NODE_LEN)
                .map(|c| {
                    let mut node = [0u8; NODE_LEN];
                    node.copy_from_slice(c);
                    node
                })
                .collect();
            Ok(Self { index, size, path })
        })
    }
}

/// A signed batch: the tree and one signature over its root statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBatch {
    tree: BatchTree,
    root_signature: Vec<u8>,
}

impl SignedBatch {
    /// Builds the tree over `messages` and signs its root statement with `scheme`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] for an empty batch and the scheme's error when signing
    /// fails.
    pub fn sign(
        scheme: &dyn SignatureScheme,
        sk: &[u8],
        messages: &[&[u8]],
        ctx: &[u8],
    ) -> Result<Self> {
        let tree = BatchTree::new(messages)?;
        let statement = root_statement(&tree.root(), tree.len() as u32);
        let root_signature = scheme.sign(sk, &statement, ctx)?;
        Ok(Self {
            tree,
            root_signature,
        })
    }

    /// Returns the tree.
    pub fn tree(&self) -> &BatchTree {
        &self.tree
    }

    /// Returns the signature over the root statement.
    pub fn root_signature(&self) -> &[u8] {
        &self.root_signature
    }

    /// Returns the batch signature of message `index`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] when `index` is outside the batch.
    pub fn item(&self, index: usize) -> Result<BatchSignature> {
        Ok(BatchSignature {
            root_signature: self.root_signature.clone(),
            proof: self.tree.proof(index)?,
        })
    }
}

/// The signature of one message of a batch: the root signature and the inclusion proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchSignature {
    /// Signature over the root statement.
    pub root_signature: Vec<u8>,
    /// Inclusion proof of the message.
    pub proof: BatchProof,
}

impl BatchSignature {
    /// Verifies that `message` is in a batch whose root statement `scheme` verifies under `vk`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::VerificationFailed`] when the proof or the root signature fails.
    pub fn verify(
        &self,
        scheme: &dyn SignatureScheme,
        vk: &[u8],
        message: &[u8],
        ctx: &[u8],
    ) -> Result<()> {
        let root = self.proof.root_for(message)?;
        scheme.verify(
            vk,
            &root_statement(&root, self.proof.size),
            &self.root_signature,
            ctx,
        )
    }

    /// Returns the canonical encoding: `lp(root signature) || lp(proof)`.
    pub fn encode(&self) -> Vec<u8> {
        let proof = self.proof.encode();
        let mut e = Encoder::with_capacity(8 + self.root_signature.len() + proof.len());
        e.put_bytes(&self.root_signature).put_bytes(&proof);
        e.finish()
    }

    /// Decodes the encoding written by [`BatchSignature::encode`], strictly.
    ///
    /// # Errors
    ///
    /// As for [`BatchProof::decode`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_exact(bytes, |d| {
            let root_signature = d.get_bytes()?.to_vec();
            let proof = BatchProof::decode(d.get_bytes()?)?;
            Ok(Self {
                root_signature,
                proof,
            })
        })
    }
}

/// Hash construction of a batch tree, so that a renewal can move the whole tree (leaves, nodes
/// and the signed root statement) to another hash construction (RFC 4998 Section 5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TreeHash {
    /// 64-byte nodes: `digest2` (SHA3-256 and SHA-512/256), the construction of [`BatchTree`].
    Digest2,
    /// 128-byte nodes: `SHA-512(x) || SHA3-512(x)` over the same length-prefixed input, with the
    /// labels [`abri_core::labels::BATCH_LEAF_D512`], `BATCH_NODE_D512` and `BATCH_ROOT_D512`.
    /// It binds while either SHA-512 or SHA3-512 is collision resistant, at 256 bits.
    Dual512,
}

impl TreeHash {
    /// Returns the one-byte code used in encodings.
    pub const fn code(self) -> u8 {
        match self {
            TreeHash::Digest2 => 1,
            TreeHash::Dual512 => 2,
        }
    }

    /// Returns the construction with `code`.
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(TreeHash::Digest2),
            2 => Some(TreeHash::Dual512),
            _ => None,
        }
    }

    /// Returns the node length in bytes.
    pub const fn node_len(self) -> usize {
        match self {
            TreeHash::Digest2 => NODE_LEN,
            TreeHash::Dual512 => crate::prehash::DUAL_PREHASH_LEN,
        }
    }

    /// Hashes `parts` under `label` with this construction: `digest2(label, parts)`, or
    /// `SHA-512(x) || SHA3-512(x)` with `x = lp(label) || lp(part_1) || ...`.
    pub fn hash(self, label: &str, parts: &[&[u8]]) -> Vec<u8> {
        match self {
            TreeHash::Digest2 => digest2(label, parts).to_vec(),
            TreeHash::Dual512 => {
                let mut x = abri_core::lp(label.as_bytes());
                for p in parts {
                    x.extend_from_slice(&abri_core::lp(p));
                }
                crate::prehash::dual_prehash(&x).to_vec()
            }
        }
    }

    /// Returns the leaf of `message`.
    pub fn leaf(self, message: &[u8]) -> Vec<u8> {
        match self {
            TreeHash::Digest2 => leaf_hash(message).to_vec(),
            TreeHash::Dual512 => self.hash(abri_core::labels::BATCH_LEAF_D512, &[message]),
        }
    }

    /// Returns the parent of two nodes.
    pub fn node(self, left: &[u8], right: &[u8]) -> Vec<u8> {
        match self {
            TreeHash::Digest2 => digest2(labels::BATCH_NODE, &[left, right]).to_vec(),
            TreeHash::Dual512 => self.hash(abri_core::labels::BATCH_NODE_D512, &[left, right]),
        }
    }

    /// Returns the signed root statement `enc(label, size, root)`, with the root label of this
    /// construction.
    pub fn root_statement(self, root: &[u8], size: u32) -> Vec<u8> {
        let label = match self {
            TreeHash::Digest2 => labels::BATCH_ROOT,
            TreeHash::Dual512 => abri_core::labels::BATCH_ROOT_D512,
        };
        let mut e = Encoder::with_capacity(4 + label.len() + 8 + root.len());
        e.put_str(label).put_u32(size).put_bytes(root);
        e.finish()
    }
}

/// A Merkle tree over a batch of messages under a chosen [`TreeHash`], with the shape of
/// [`BatchTree`] (RFC 9162).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashTree {
    hash: TreeHash,
    levels: Vec<Vec<Vec<u8>>>,
}

impl HashTree {
    /// Builds the tree over `messages`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] for an empty batch or one larger than `u32::MAX`.
    pub fn new(hash: TreeHash, messages: &[&[u8]]) -> Result<Self> {
        if messages.is_empty() || u32::try_from(messages.len()).is_err() {
            return Err(Error::InvalidLength {
                what: "batch",
                expected: 1,
                actual: messages.len(),
            });
        }
        let mut levels = vec![messages.iter().map(|m| hash.leaf(m)).collect::<Vec<_>>()];
        while let Some(last) = levels.last().filter(|level| level.len() > 1) {
            let next = last
                .chunks(2)
                .map(|pair| {
                    if pair.len() == 2 {
                        hash.node(&pair[0], &pair[1])
                    } else {
                        pair[0].clone()
                    }
                })
                .collect();
            levels.push(next);
        }
        Ok(Self { hash, levels })
    }

    /// Returns the hash construction.
    pub fn hash(&self) -> TreeHash {
        self.hash
    }

    /// Returns the number of messages.
    pub fn len(&self) -> usize {
        self.levels[0].len()
    }

    /// Returns false: a tree always holds at least one message.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Returns the root.
    pub fn root(&self) -> Vec<u8> {
        self.levels[self.levels.len() - 1][0].clone()
    }

    /// Returns the inclusion proof of message `index`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] when `index` is outside the batch.
    pub fn proof(&self, index: usize) -> Result<TreeProof> {
        if index >= self.len() {
            return Err(Error::InvalidLength {
                what: "batch index",
                expected: self.len(),
                actual: index,
            });
        }
        let mut path = Vec::new();
        let mut i = index;
        for level in &self.levels[..self.levels.len() - 1] {
            if let Some(sibling) = level.get(i ^ 1) {
                path.push(sibling.clone());
            }
            i /= 2;
        }
        Ok(TreeProof {
            hash: self.hash,
            index: index as u32,
            size: self.len() as u32,
            path,
        })
    }
}

/// An inclusion proof in a [`HashTree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeProof {
    /// Hash construction of the tree.
    pub hash: TreeHash,
    /// Position of the message in the batch.
    pub index: u32,
    /// Number of messages in the batch.
    pub size: u32,
    /// Sibling nodes from the leaf level upward.
    pub path: Vec<Vec<u8>>,
}

impl TreeProof {
    /// Recomputes the root for `message` (RFC 9162 Section 2.1.3.2).
    ///
    /// # Errors
    ///
    /// Returns [`Error::VerificationFailed`] when the proof does not fit its position or a node
    /// has the wrong length.
    pub fn root_for(&self, message: &[u8]) -> Result<Vec<u8>> {
        if self.index >= self.size || self.path.iter().any(|n| n.len() != self.hash.node_len()) {
            return Err(Error::VerificationFailed);
        }
        let (mut fnode, mut snode) = (self.index, self.size - 1);
        let mut r = self.hash.leaf(message);
        for p in &self.path {
            if snode == 0 {
                return Err(Error::VerificationFailed);
            }
            if fnode & 1 == 1 || fnode == snode {
                r = self.hash.node(p, &r);
                while fnode & 1 == 0 && fnode != 0 {
                    fnode >>= 1;
                    snode >>= 1;
                }
            } else {
                r = self.hash.node(&r, p);
            }
            fnode >>= 1;
            snode >>= 1;
        }
        if snode != 0 {
            return Err(Error::VerificationFailed);
        }
        Ok(r)
    }

    /// Returns the canonical encoding: `u8 hash || u32 index || u32 size || lp(path)`.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::with_capacity(13 + self.hash.node_len() * self.path.len());
        e.put_u8(self.hash.code())
            .put_u32(self.index)
            .put_u32(self.size)
            .put_bytes(&self.path.concat());
        e.finish()
    }

    /// Decodes the encoding written by [`TreeProof::encode`], strictly.
    ///
    /// # Errors
    ///
    /// Returns a decoding error for truncated input or trailing bytes and
    /// [`Error::NonCanonical`] for an unknown construction or an inconsistent path.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_exact(bytes, |d| {
            let hash =
                TreeHash::from_code(d.get_u8()?).ok_or(Error::NonCanonical("unknown tree hash"))?;
            let index = d.get_u32()?;
            let size = d.get_u32()?;
            let flat = d.get_bytes()?;
            if index >= size {
                return Err(Error::NonCanonical("batch index outside the tree"));
            }
            let n = hash.node_len();
            if !flat.len().is_multiple_of(n) || flat.len() / n != path_len(index, size) {
                return Err(Error::NonCanonical(
                    "batch proof length does not match its position",
                ));
            }
            let path = flat.chunks_exact(n).map(<[u8]>::to_vec).collect();
            Ok(Self {
                hash,
                index,
                size,
                path,
            })
        })
    }
}

/// A [`HashTree`] and one signature over its root statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTree {
    tree: HashTree,
    root_signature: Vec<u8>,
}

impl SignedTree {
    /// Builds the tree over `messages` with `hash` and signs its root statement.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] for an empty batch and the scheme's error when signing
    /// fails.
    pub fn sign(
        hash: TreeHash,
        scheme: &dyn SignatureScheme,
        sk: &[u8],
        messages: &[&[u8]],
        ctx: &[u8],
    ) -> Result<Self> {
        let tree = HashTree::new(hash, messages)?;
        let statement = hash.root_statement(&tree.root(), tree.len() as u32);
        let root_signature = scheme.sign(sk, &statement, ctx)?;
        Ok(Self {
            tree,
            root_signature,
        })
    }

    /// Returns the tree.
    pub fn tree(&self) -> &HashTree {
        &self.tree
    }

    /// Returns the signature of message `index`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidLength`] when `index` is outside the batch.
    pub fn item(&self, index: usize) -> Result<TreeSignature> {
        Ok(TreeSignature {
            root_signature: self.root_signature.clone(),
            proof: self.tree.proof(index)?,
        })
    }
}

/// The signature of one message of a [`SignedTree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeSignature {
    /// Signature over the root statement.
    pub root_signature: Vec<u8>,
    /// Inclusion proof of the message.
    pub proof: TreeProof,
}

impl TreeSignature {
    /// Returns the root statement that the root signature covers for `message`, or an error
    /// when the proof does not fit.
    ///
    /// # Errors
    ///
    /// As for [`TreeProof::root_for`].
    pub fn statement_for(&self, message: &[u8]) -> Result<Vec<u8>> {
        let root = self.proof.root_for(message)?;
        Ok(self.proof.hash.root_statement(&root, self.proof.size))
    }

    /// Verifies that `message` is in a batch whose root statement `scheme` verifies under `vk`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::VerificationFailed`] when the proof or the root signature fails.
    pub fn verify(
        &self,
        scheme: &dyn SignatureScheme,
        vk: &[u8],
        message: &[u8],
        ctx: &[u8],
    ) -> Result<()> {
        scheme.verify(vk, &self.statement_for(message)?, &self.root_signature, ctx)
    }

    /// Returns the canonical encoding: `lp(root signature) || lp(proof)`.
    pub fn encode(&self) -> Vec<u8> {
        let proof = self.proof.encode();
        let mut e = Encoder::with_capacity(8 + self.root_signature.len() + proof.len());
        e.put_bytes(&self.root_signature).put_bytes(&proof);
        e.finish()
    }

    /// Decodes the encoding written by [`TreeSignature::encode`], strictly.
    ///
    /// # Errors
    ///
    /// As for [`TreeProof::decode`].
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        decode_exact(bytes, |d| {
            let root_signature = d.get_bytes()?.to_vec();
            let proof = TreeProof::decode(d.get_bytes()?)?;
            Ok(Self {
                root_signature,
                proof,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Independent recursive RFC 9162 Merkle tree hash, used as a reference.
    fn mth(leaves: &[Node]) -> Node {
        if leaves.len() == 1 {
            return leaves[0];
        }
        let k = 1usize << (usize::BITS - 1 - (leaves.len() - 1).leading_zeros());
        node_hash(&mth(&leaves[..k]), &mth(&leaves[k..]))
    }

    fn messages(n: usize) -> Vec<Vec<u8>> {
        (0..n)
            .map(|i| format!("message {i}").into_bytes())
            .collect()
    }

    #[test]
    fn trees_match_rfc9162_and_every_proof_verifies() {
        for n in 1..=40usize {
            let msgs = messages(n);
            let refs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
            let tree = BatchTree::new(&refs).unwrap();
            let leaves: Vec<Node> = refs.iter().map(|m| leaf_hash(m)).collect();
            assert_eq!(tree.root(), mth(&leaves), "n = {n}");
            assert_eq!(tree.len(), n);
            assert!(!tree.is_empty());
            for (i, m) in refs.iter().enumerate() {
                let proof = tree.proof(i).unwrap();
                assert_eq!(proof.path.len(), path_len(i as u32, n as u32));
                assert!(proof.verify(&tree.root(), m));
                assert_eq!(BatchProof::decode(&proof.encode()).unwrap(), proof);
                assert!(!proof.verify(&tree.root(), b"other"));
                for j in 0..proof.path.len() {
                    let mut bad = proof.clone();
                    bad.path[j][7] ^= 1;
                    assert!(!bad.verify(&tree.root(), m));
                }
                if n > 1 {
                    let mut moved = proof.clone();
                    moved.index = ((i + 1) % n) as u32;
                    assert!(!moved.verify(&tree.root(), m));
                    // The root does not encode the size, so a proof may also fit a larger tree;
                    // the signed root statement binds the size and rejects it.
                    let mut resized = proof.clone();
                    resized.size += 1;
                    if let Ok(r) = resized.root_for(m) {
                        assert_ne!(
                            root_statement(&r, resized.size),
                            root_statement(&tree.root(), n as u32)
                        );
                    }
                }
            }
            assert!(tree.proof(n).is_err());
        }
    }

    #[test]
    fn sizes_and_strict_encoding() {
        let msgs = messages(1024);
        let refs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
        let tree = BatchTree::new(&refs).unwrap();
        let proof = tree.proof(517).unwrap();
        assert_eq!(proof.path.len() * NODE_LEN, 640);
        let enc = proof.encode();
        assert_eq!(enc.len(), 652);
        let mut trailing = enc.clone();
        trailing.push(0);
        assert!(BatchProof::decode(&trailing).is_err());
        assert!(BatchProof::decode(&enc[..enc.len() - 1]).is_err());
        let mut short_path = proof.clone();
        short_path.path.pop();
        assert!(matches!(
            BatchProof::decode(&short_path.encode()),
            Err(Error::NonCanonical(_))
        ));
        let mut outside = proof;
        outside.index = 1024;
        assert!(matches!(
            BatchProof::decode(&outside.encode()),
            Err(Error::NonCanonical(_))
        ));
        assert!(BatchTree::new(&[]).is_err());
        assert_eq!(path_len(0, 1), 0);
        assert_eq!(path_len(4, 5), 1);
    }

    #[test]
    fn leaves_nodes_and_statements_are_separated() {
        let a = leaf_hash(b"x");
        assert_ne!(a, digest2(labels::BATCH_NODE, &[b"x"]));
        assert_ne!(node_hash(&a, &a), leaf_hash(&[a, a].concat()));
        assert_ne!(root_statement(&a, 1), root_statement(&a, 2));
    }

    #[test]
    fn hash_trees_follow_their_construction() {
        for n in [1usize, 2, 3, 7, 16, 33] {
            let msgs = messages(n);
            let refs: Vec<&[u8]> = msgs.iter().map(Vec::as_slice).collect();
            let classic = BatchTree::new(&refs).unwrap();
            let d2 = HashTree::new(TreeHash::Digest2, &refs).unwrap();
            assert_eq!(
                d2.root(),
                classic.root().to_vec(),
                "Digest2 equals BatchTree"
            );
            let big = HashTree::new(TreeHash::Dual512, &refs).unwrap();
            assert_eq!(big.root().len(), 128);
            assert_ne!(big.root()[..64], d2.root()[..]);
            for (i, m) in refs.iter().enumerate() {
                for t in [&d2, &big] {
                    let p = t.proof(i).unwrap();
                    assert_eq!(p.root_for(m).unwrap(), t.root());
                    assert_eq!(TreeProof::decode(&p.encode()).unwrap(), p);
                    assert!(p.root_for(b"other").unwrap() != t.root());
                    if !p.path.is_empty() {
                        let mut bad = p.clone();
                        bad.path[0][3] ^= 1;
                        assert_ne!(bad.root_for(m).unwrap(), t.root());
                        let mut short = p.clone();
                        short.path[0].pop();
                        assert!(short.root_for(m).is_err());
                    }
                }
            }
        }
        let a = TreeHash::Dual512.leaf(b"x");
        assert_ne!(
            a,
            TreeHash::Dual512.hash(abri_core::labels::BATCH_NODE_D512, &[b"x"])
        );
        assert_ne!(
            TreeHash::Digest2.root_statement(&[0; 64], 1),
            TreeHash::Dual512.root_statement(&[0; 64], 1)
        );
        assert_eq!(TreeHash::from_code(3), None);
        let mut enc = HashTree::new(TreeHash::Dual512, &[b"a", b"b"])
            .unwrap()
            .proof(0)
            .unwrap()
            .encode();
        enc[0] = 1;
        assert!(
            TreeProof::decode(&enc).is_err(),
            "node length bound to the construction"
        );
    }
}
