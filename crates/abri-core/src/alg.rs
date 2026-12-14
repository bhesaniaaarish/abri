// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Algorithm identities, families, construction groups, lifecycle states and sizes.
//!
//! [`AlgId`] codes are stable wire values: a code is never reassigned, and a retired algorithm
//! keeps its code. The high byte of a code gives its kind (`0x01` key-establishment strands,
//! `0x02` signature components, `0x03` AEAD ciphers), and code 0 is never assigned.
//!
//! Policy floors count [`Family`] values after collapsing [`Group`] values, so two parameter
//! sets of one construction (ML-KEM-768 and ML-KEM-1024) never count twice, and two groups of
//! one family (ML-KEM and FrodoKEM) count once as [`Family::Lattice`]. The pre-shared secret
//! strand is a counted family of its own, [`Family::Symmetric`].
//!
//! The size constants follow the published standards and the crates the strands use; each
//! size method returns `None` when the identity alone does not fix the size.

use core::fmt;

use serde::{Deserialize, Serialize};

use crate::enc::{Decoder, Encoder};
use crate::error::{Error, Result};

/// ML-KEM-768 encapsulation key length (FIPS 203).
pub const ML_KEM_768_EK_LEN: usize = 1_184;
/// ML-KEM-768 ciphertext length (FIPS 203).
pub const ML_KEM_768_CT_LEN: usize = 1_088;
/// ML-KEM-1024 encapsulation key length (FIPS 203).
pub const ML_KEM_1024_EK_LEN: usize = 1_568;
/// ML-KEM-1024 ciphertext length (FIPS 203).
pub const ML_KEM_1024_CT_LEN: usize = 1_568;
/// ML-KEM shared secret length (FIPS 203).
pub const ML_KEM_SS_LEN: usize = 32;
/// FrodoKEM-976 public key length.
pub const FRODO_KEM_976_EK_LEN: usize = 15_632;
/// FrodoKEM-976 ciphertext length in the salted form, including its 48-byte salt.
pub const FRODO_KEM_976_CT_LEN: usize = 15_792;
/// FrodoKEM-976 shared secret length.
pub const FRODO_KEM_976_SS_LEN: usize = 24;
/// FrodoKEM-1344 public key length.
pub const FRODO_KEM_1344_EK_LEN: usize = 21_520;
/// FrodoKEM-1344 ciphertext length in the salted form, including its 64-byte salt.
pub const FRODO_KEM_1344_CT_LEN: usize = 21_696;
/// FrodoKEM-1344 shared secret length.
pub const FRODO_KEM_1344_SS_LEN: usize = 32;
/// HQC-3 public key length (2025 parameters, as in the `hqc-kem` crate).
pub const HQC_3_EK_LEN: usize = 4_514;
/// HQC-3 ciphertext length.
pub const HQC_3_CT_LEN: usize = 8_978;
/// HQC-5 public key length (2025 parameters, as in the `hqc-kem` crate).
pub const HQC_5_EK_LEN: usize = 7_237;
/// HQC-5 ciphertext length.
pub const HQC_5_CT_LEN: usize = 14_421;
/// HQC shared secret length (2025 parameters).
pub const HQC_SS_LEN: usize = 32;
/// Classic McEliece-6960119 public key length.
pub const MCELIECE_6960119_EK_LEN: usize = 1_047_319;
/// Classic McEliece-6960119 ciphertext length.
pub const MCELIECE_6960119_CT_LEN: usize = 194;
/// Classic McEliece shared secret length.
pub const MCELIECE_SS_LEN: usize = 32;
/// DHKEM(P-384, HKDF-SHA384) public key length, an uncompressed SEC1 point (RFC 9180).
pub const P384_DHKEM_EK_LEN: usize = 97;
/// DHKEM(P-384, HKDF-SHA384) encapsulated key length, an uncompressed SEC1 point.
pub const P384_DHKEM_ENC_LEN: usize = 97;
/// DHKEM(P-384, HKDF-SHA384) shared secret length.
pub const P384_DHKEM_SS_LEN: usize = 48;
/// X25519 public key, ciphertext and shared secret length.
pub const X25519_LEN: usize = 32;
/// Length of the pre-shared secret strand: one 512-bit key pair.
pub const SECRET_STRAND_KEY_LEN: usize = 64;
/// ML-DSA-65 verifying key length (FIPS 204).
pub const ML_DSA_65_VK_LEN: usize = 1_952;
/// ML-DSA-65 signature length (FIPS 204).
pub const ML_DSA_65_SIG_LEN: usize = 3_309;
/// ML-DSA-87 verifying key length (FIPS 204).
pub const ML_DSA_87_VK_LEN: usize = 2_592;
/// ML-DSA-87 signature length (FIPS 204).
pub const ML_DSA_87_SIG_LEN: usize = 4_627;
/// ECDSA P-384 verifying key length, an uncompressed SEC1 point.
pub const ECDSA_P384_VK_LEN: usize = 97;
/// ECDSA P-384 signature length as the fixed-size pair `r || s`.
pub const ECDSA_P384_SIG_RAW_LEN: usize = 96;
/// Largest DER-encoded ECDSA P-384 signature, the form used inside RFC 10073 composites.
pub const ECDSA_P384_SIG_DER_MAX_LEN: usize = 104;
/// Ed25519 verifying key length.
pub const ED25519_VK_LEN: usize = 32;
/// Ed25519 signature length.
pub const ED25519_SIG_LEN: usize = 64;
/// SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s verifying key length (FIPS 205).
pub const SLH_DSA_128S_VK_LEN: usize = 32;
/// SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s signature length (FIPS 205).
pub const SLH_DSA_128S_SIG_LEN: usize = 7_856;
/// SLH-DSA-SHA2-256s and SLH-DSA-SHAKE-256s verifying key length (FIPS 205).
pub const SLH_DSA_256S_VK_LEN: usize = 64;
/// SLH-DSA-SHA2-256s and SLH-DSA-SHAKE-256s signature length (FIPS 205).
pub const SLH_DSA_256S_SIG_LEN: usize = 29_792;
/// AES-256-GCM and ChaCha20-Poly1305 key length.
pub const AEAD_KEY_LEN: usize = 32;
/// AES-256-GCM and ChaCha20-Poly1305 nonce length.
pub const AEAD_NONCE_LEN: usize = 12;
/// AES-256-GCM and ChaCha20-Poly1305 tag length.
pub const AEAD_TAG_LEN: usize = 16;
/// Wrapped data key pair: 64 bytes plus one tag from each cascade layer.
pub const WRAPPED_KEY_PAIR_LEN: usize = SECRET_STRAND_KEY_LEN + 2 * AEAD_TAG_LEN;

/// Broad class of hardness assumption or primitive design.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Family {
    /// Lattice problems: Module-LWE and unstructured LWE.
    Lattice,
    /// Decoding problems for error-correcting codes.
    CodeBased,
    /// Elliptic-curve discrete logarithms.
    EllipticCurve,
    /// Security of hash functions alone.
    HashBased,
    /// Block cipher designs: AES.
    BlockCipher,
    /// Stream cipher designs: ChaCha20.
    StreamCipher,
    /// The pre-shared symmetric secret strand, a counted family of its own.
    Symmetric,
}

impl Family {
    /// Every family, in declaration order.
    pub const ALL: [Family; 7] = [
        Family::Lattice,
        Family::CodeBased,
        Family::EllipticCurve,
        Family::HashBased,
        Family::BlockCipher,
        Family::StreamCipher,
        Family::Symmetric,
    ];
}

/// Construction group inside a family; constructions in one group can fall together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Group {
    /// Module lattices: ML-KEM and ML-DSA.
    ModuleLattice,
    /// Unstructured LWE: FrodoKEM.
    UnstructuredLwe,
    /// Quasi-cyclic codes: HQC.
    QuasiCyclicCode,
    /// Binary Goppa codes: Classic McEliece.
    GoppaCode,
    /// Curves near 256 bits: the X25519 and Ed25519 sentinels.
    Ec256,
    /// Curves at 384 bits: P-384.
    Ec384,
    /// Stateless hash-based signatures: SLH-DSA.
    Sphincs,
    /// Stateful hash-based signatures: LMS.
    Lms,
    /// The AES block cipher.
    Aes,
    /// The ChaCha20 stream cipher.
    ChaCha,
    /// The pre-shared symmetric secret strand.
    PreShared,
}

impl Group {
    /// Every group, in declaration order.
    pub const ALL: [Group; 11] = [
        Group::ModuleLattice,
        Group::UnstructuredLwe,
        Group::QuasiCyclicCode,
        Group::GoppaCode,
        Group::Ec256,
        Group::Ec384,
        Group::Sphincs,
        Group::Lms,
        Group::Aes,
        Group::ChaCha,
        Group::PreShared,
    ];

    /// Returns the family that contains this group.
    pub const fn family(self) -> Family {
        match self {
            Group::ModuleLattice | Group::UnstructuredLwe => Family::Lattice,
            Group::QuasiCyclicCode | Group::GoppaCode => Family::CodeBased,
            Group::Ec256 | Group::Ec384 => Family::EllipticCurve,
            Group::Sphincs | Group::Lms => Family::HashBased,
            Group::Aes => Family::BlockCipher,
            Group::ChaCha => Family::StreamCipher,
            Group::PreShared => Family::Symmetric,
        }
    }
}

/// Kind of primitive an algorithm provides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AlgKind {
    /// Public-key key encapsulation, used as a weave strand.
    Kem,
    /// Pre-shared symmetric key, used as the secret strand of the weave.
    PreSharedKey,
    /// Signature component.
    Signature,
    /// Authenticated encryption with associated data.
    Aead,
}

/// Lifecycle state of an algorithm or implementation.
///
/// States only move forward, and the derived ordering follows that forward order:
/// `Candidate < Active < Watch < Deprecated < Compromised`. A Hold is a reversible overlay kept
/// by the policy and is not a state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AlgState {
    /// Woven in ahead of standardization; protects but never counts toward a floor.
    Candidate,
    /// Standardized and trusted; counts toward floors.
    Active,
    /// Suspect; stays in use but does not count toward floors.
    Watch,
    /// Retired; existing data opens and is queued for migration.
    Deprecated,
    /// Broken; data opens only inside the migration orchestrator.
    Compromised,
}

impl AlgState {
    /// Every state, in forward order.
    pub const ALL: [AlgState; 5] = [
        AlgState::Candidate,
        AlgState::Active,
        AlgState::Watch,
        AlgState::Deprecated,
        AlgState::Compromised,
    ];

    /// Returns the stable one-byte code; codes increase in forward order and 0 is unassigned.
    pub const fn code(self) -> u8 {
        match self {
            AlgState::Candidate => 1,
            AlgState::Active => 2,
            AlgState::Watch => 3,
            AlgState::Deprecated => 4,
            AlgState::Compromised => 5,
        }
    }

    /// Returns the state with code `code`, or `None` when the code is not assigned.
    pub const fn from_code(code: u8) -> Option<AlgState> {
        match code {
            1 => Some(AlgState::Candidate),
            2 => Some(AlgState::Active),
            3 => Some(AlgState::Watch),
            4 => Some(AlgState::Deprecated),
            5 => Some(AlgState::Compromised),
            _ => None,
        }
    }

    /// Returns the state name, which is also its serde representation.
    pub const fn name(self) -> &'static str {
        match self {
            AlgState::Candidate => "Candidate",
            AlgState::Active => "Active",
            AlgState::Watch => "Watch",
            AlgState::Deprecated => "Deprecated",
            AlgState::Compromised => "Compromised",
        }
    }
}

impl fmt::Display for AlgState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Declares [`AlgId`] together with its code, name, kind and group from one table.
macro_rules! alg_ids {
    ($( $(#[$meta:meta])* $variant:ident = $code:literal, $name:literal, $kind:ident, $group:ident; )+) => {
        /// Stable identity of an algorithm.
        ///
        /// The canonical binary encoding is [`AlgId::code`] as a big-endian `u16`; the serde
        /// representation is the canonical name returned by [`AlgId::name`].
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        pub enum AlgId {
            $(
                $(#[$meta])*
                #[serde(rename = $name)]
                $variant,
            )+
        }

        impl AlgId {
            /// Number of algorithm identities.
            pub const COUNT: usize = [$($code),+].len();

            /// Every algorithm identity, in declaration order.
            pub const ALL: [AlgId; AlgId::COUNT] = [$(AlgId::$variant),+];

            /// Returns the stable 16-bit wire code.
            pub const fn code(self) -> u16 {
                match self {
                    $(AlgId::$variant => $code,)+
                }
            }

            /// Returns the identity with wire code `code`, or `None` when the code is not
            /// assigned.
            pub const fn from_code(code: u16) -> Option<AlgId> {
                match code {
                    $($code => Some(AlgId::$variant),)+
                    _ => None,
                }
            }

            /// Returns the canonical name, which is also the serde representation.
            pub const fn name(self) -> &'static str {
                match self {
                    $(AlgId::$variant => $name,)+
                }
            }

            /// Returns the identity with canonical name `name`, or `None` when no identity has
            /// that name.
            pub fn from_name(name: &str) -> Option<AlgId> {
                match name {
                    $($name => Some(AlgId::$variant),)+
                    _ => None,
                }
            }

            /// Returns the kind of primitive.
            pub const fn kind(self) -> AlgKind {
                match self {
                    $(AlgId::$variant => AlgKind::$kind,)+
                }
            }

            /// Returns the construction group.
            pub const fn group(self) -> Group {
                match self {
                    $(AlgId::$variant => Group::$group,)+
                }
            }
        }
    };
}

alg_ids! {
    /// ML-KEM-768 (FIPS 203), the Module-LWE strand of Compact and Default.
    MlKem768 = 0x0101, "ML-KEM-768", Kem, ModuleLattice;
    /// ML-KEM-1024 (FIPS 203), the Module-LWE strand of Maximum.
    MlKem1024 = 0x0102, "ML-KEM-1024", Kem, ModuleLattice;
    /// FrodoKEM-976 in its salted form, the unstructured LWE strand of Default.
    FrodoKem976 = 0x0111, "FrodoKEM-976", Kem, UnstructuredLwe;
    /// FrodoKEM-1344 in its salted form, the unstructured LWE strand of Maximum.
    FrodoKem1344 = 0x0112, "FrodoKEM-1344", Kem, UnstructuredLwe;
    /// HQC-3, a Candidate code-based strand of Default.
    Hqc3 = 0x0121, "HQC-3", Kem, QuasiCyclicCode;
    /// HQC-5, a Candidate code-based strand of Maximum.
    Hqc5 = 0x0122, "HQC-5", Kem, QuasiCyclicCode;
    /// Classic McEliece-6960119, an optional Watch strand behind the `mceliece` feature.
    McEliece6960119 = 0x0131, "Classic-McEliece-6960119", Kem, GoppaCode;
    /// RFC 9180 DHKEM(P-384, HKDF-SHA384), the elliptic-curve strand.
    P384Ecdh = 0x0141, "DHKEM-P384-HKDF-SHA384", Kem, Ec384;
    /// X25519, kept only as a reduced-size sentinel.
    X25519 = 0x0142, "X25519", Kem, Ec256;
    /// The pre-shared 512-bit secret strand, a [`crate::dual::KeyPair`] that keys the weave
    /// and counts as a family of its own.
    SecretStrand = 0x0151, "Secret-Strand", PreSharedKey, PreShared;
    /// ML-DSA-65 (FIPS 204).
    MlDsa65 = 0x0201, "ML-DSA-65", Signature, ModuleLattice;
    /// ML-DSA-87 (FIPS 204).
    MlDsa87 = 0x0202, "ML-DSA-87", Signature, ModuleLattice;
    /// ECDSA over P-384.
    EcdsaP384 = 0x0211, "ECDSA-P384", Signature, Ec384;
    /// Ed25519, kept only as a reduced-size sentinel.
    Ed25519 = 0x0212, "Ed25519", Signature, Ec256;
    /// SLH-DSA-SHA2-128s (FIPS 205).
    SlhDsaSha2_128s = 0x0221, "SLH-DSA-SHA2-128s", Signature, Sphincs;
    /// SLH-DSA-SHA2-256s (FIPS 205).
    SlhDsaSha2_256s = 0x0222, "SLH-DSA-SHA2-256s", Signature, Sphincs;
    /// SLH-DSA-SHAKE-128s (FIPS 205).
    SlhDsaShake128s = 0x0223, "SLH-DSA-SHAKE-128s", Signature, Sphincs;
    /// SLH-DSA-SHAKE-256s (FIPS 205).
    SlhDsaShake256s = 0x0224, "SLH-DSA-SHAKE-256s", Signature, Sphincs;
    /// LMS with SHA-256, m = 32 and tree height 5 (RFC 8554), used for one escape signature.
    LmsSha256M32H5 = 0x0231, "LMS-SHA256-M32-H5", Signature, Lms;
    /// AES-256-GCM, the inner layer of the cascade AEAD.
    Aes256Gcm = 0x0301, "AES-256-GCM", Aead, Aes;
    /// ChaCha20-Poly1305 (RFC 8439), the outer layer of the cascade AEAD.
    ChaCha20Poly1305 = 0x0302, "ChaCha20-Poly1305", Aead, ChaCha;
}

impl AlgId {
    /// Returns the family, after collapsing the group.
    pub const fn family(self) -> Family {
        self.group().family()
    }

    /// Returns the public (encapsulation or verifying) key length when the identity fixes it.
    pub const fn public_key_len(self) -> Option<usize> {
        match self {
            AlgId::MlKem768 => Some(ML_KEM_768_EK_LEN),
            AlgId::MlKem1024 => Some(ML_KEM_1024_EK_LEN),
            AlgId::FrodoKem976 => Some(FRODO_KEM_976_EK_LEN),
            AlgId::FrodoKem1344 => Some(FRODO_KEM_1344_EK_LEN),
            AlgId::Hqc3 => Some(HQC_3_EK_LEN),
            AlgId::Hqc5 => Some(HQC_5_EK_LEN),
            AlgId::McEliece6960119 => Some(MCELIECE_6960119_EK_LEN),
            AlgId::P384Ecdh => Some(P384_DHKEM_EK_LEN),
            AlgId::X25519 => Some(X25519_LEN),
            AlgId::MlDsa65 => Some(ML_DSA_65_VK_LEN),
            AlgId::MlDsa87 => Some(ML_DSA_87_VK_LEN),
            AlgId::EcdsaP384 => Some(ECDSA_P384_VK_LEN),
            AlgId::Ed25519 => Some(ED25519_VK_LEN),
            AlgId::SlhDsaSha2_128s | AlgId::SlhDsaShake128s => Some(SLH_DSA_128S_VK_LEN),
            AlgId::SlhDsaSha2_256s | AlgId::SlhDsaShake256s => Some(SLH_DSA_256S_VK_LEN),
            AlgId::SecretStrand
            | AlgId::LmsSha256M32H5
            | AlgId::Aes256Gcm
            | AlgId::ChaCha20Poly1305 => None,
        }
    }

    /// Returns the number of bytes a strand adds to a wrap: the KEM ciphertext, or zero for
    /// the secret strand. Returns `None` for algorithms that are not strands.
    pub const fn ciphertext_len(self) -> Option<usize> {
        match self {
            AlgId::MlKem768 => Some(ML_KEM_768_CT_LEN),
            AlgId::MlKem1024 => Some(ML_KEM_1024_CT_LEN),
            AlgId::FrodoKem976 => Some(FRODO_KEM_976_CT_LEN),
            AlgId::FrodoKem1344 => Some(FRODO_KEM_1344_CT_LEN),
            AlgId::Hqc3 => Some(HQC_3_CT_LEN),
            AlgId::Hqc5 => Some(HQC_5_CT_LEN),
            AlgId::McEliece6960119 => Some(MCELIECE_6960119_CT_LEN),
            AlgId::P384Ecdh => Some(P384_DHKEM_ENC_LEN),
            AlgId::X25519 => Some(X25519_LEN),
            AlgId::SecretStrand => Some(0),
            AlgId::MlDsa65
            | AlgId::MlDsa87
            | AlgId::EcdsaP384
            | AlgId::Ed25519
            | AlgId::SlhDsaSha2_128s
            | AlgId::SlhDsaSha2_256s
            | AlgId::SlhDsaShake128s
            | AlgId::SlhDsaShake256s
            | AlgId::LmsSha256M32H5
            | AlgId::Aes256Gcm
            | AlgId::ChaCha20Poly1305 => None,
        }
    }

    /// Returns the KEM shared secret length, or `None` for algorithms that are not KEMs.
    pub const fn shared_secret_len(self) -> Option<usize> {
        match self {
            AlgId::MlKem768 | AlgId::MlKem1024 => Some(ML_KEM_SS_LEN),
            AlgId::FrodoKem976 => Some(FRODO_KEM_976_SS_LEN),
            AlgId::FrodoKem1344 => Some(FRODO_KEM_1344_SS_LEN),
            AlgId::Hqc3 | AlgId::Hqc5 => Some(HQC_SS_LEN),
            AlgId::McEliece6960119 => Some(MCELIECE_SS_LEN),
            AlgId::P384Ecdh => Some(P384_DHKEM_SS_LEN),
            AlgId::X25519 => Some(X25519_LEN),
            AlgId::SecretStrand
            | AlgId::MlDsa65
            | AlgId::MlDsa87
            | AlgId::EcdsaP384
            | AlgId::Ed25519
            | AlgId::SlhDsaSha2_128s
            | AlgId::SlhDsaSha2_256s
            | AlgId::SlhDsaShake128s
            | AlgId::SlhDsaShake256s
            | AlgId::LmsSha256M32H5
            | AlgId::Aes256Gcm
            | AlgId::ChaCha20Poly1305 => None,
        }
    }

    /// Returns the signature length when the identity fixes it.
    ///
    /// ECDSA P-384 returns `None` because its DER form varies (see
    /// [`ECDSA_P384_SIG_DER_MAX_LEN`]), and LMS returns `None` because its length depends on the
    /// one-time signature parameter chosen by the implementation.
    pub const fn signature_len(self) -> Option<usize> {
        match self {
            AlgId::MlDsa65 => Some(ML_DSA_65_SIG_LEN),
            AlgId::MlDsa87 => Some(ML_DSA_87_SIG_LEN),
            AlgId::Ed25519 => Some(ED25519_SIG_LEN),
            AlgId::SlhDsaSha2_128s | AlgId::SlhDsaShake128s => Some(SLH_DSA_128S_SIG_LEN),
            AlgId::SlhDsaSha2_256s | AlgId::SlhDsaShake256s => Some(SLH_DSA_256S_SIG_LEN),
            AlgId::EcdsaP384
            | AlgId::LmsSha256M32H5
            | AlgId::MlKem768
            | AlgId::MlKem1024
            | AlgId::FrodoKem976
            | AlgId::FrodoKem1344
            | AlgId::Hqc3
            | AlgId::Hqc5
            | AlgId::McEliece6960119
            | AlgId::P384Ecdh
            | AlgId::X25519
            | AlgId::SecretStrand
            | AlgId::Aes256Gcm
            | AlgId::ChaCha20Poly1305 => None,
        }
    }
}

impl fmt::Display for AlgId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Identity of one implementation of an algorithm, the unit to which policy assigns states.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ImplId {
    /// Algorithm implemented.
    pub alg: AlgId,
    /// Name of the implementation, for example the crate that provides it.
    pub implementation: String,
    /// Version of the implementation, as assigned by policy.
    pub version: u32,
}

impl ImplId {
    /// Creates an implementation identity.
    pub fn new(alg: AlgId, implementation: impl Into<String>, version: u32) -> Self {
        Self {
            alg,
            implementation: implementation.into(),
            version,
        }
    }

    /// Writes the canonical encoding: algorithm code, implementation name, version.
    ///
    /// # Panics
    ///
    /// Panics if the implementation name is longer than `u32::MAX` bytes.
    pub fn encode(&self, enc: &mut Encoder) {
        enc.put_u16(self.alg.code())
            .put_str(&self.implementation)
            .put_u32(self.version);
    }

    /// Reads the canonical encoding written by [`ImplId::encode`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownAlgorithm`] for an unassigned code, and the decoder's error for
    /// a short or non-canonical input. After an error the decoder should be discarded.
    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self> {
        let code = dec.get_u16()?;
        let alg = AlgId::from_code(code).ok_or(Error::UnknownAlgorithm(code))?;
        let implementation = dec.get_str()?.to_owned();
        let version = dec.get_u32()?;
        Ok(Self {
            alg,
            implementation,
            version,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enc::decode_exact;
    use serde::de::{value::Error as ValueError, IntoDeserializer};
    use std::collections::BTreeSet;

    #[test]
    fn code_round_trip_for_every_variant() {
        let mut codes = BTreeSet::new();
        for alg in AlgId::ALL {
            assert_eq!(AlgId::from_code(alg.code()), Some(alg), "{alg}");
            assert!(codes.insert(alg.code()), "{alg} reuses a code");
            assert_ne!(alg.code(), 0);
        }
        let assigned = (0..=u16::MAX)
            .filter(|c| AlgId::from_code(*c).is_some())
            .count();
        assert_eq!(assigned, AlgId::ALL.len());
        assert_eq!(AlgId::COUNT, 21);
        assert_eq!(AlgId::from_code(0), None);
        assert_eq!(AlgId::from_code(0x0103), None);
    }

    #[test]
    fn codes_are_stable_wire_values() {
        use AlgId::*;
        let expected: [(AlgId, u16); 21] = [
            (MlKem768, 0x0101),
            (MlKem1024, 0x0102),
            (FrodoKem976, 0x0111),
            (FrodoKem1344, 0x0112),
            (Hqc3, 0x0121),
            (Hqc5, 0x0122),
            (McEliece6960119, 0x0131),
            (P384Ecdh, 0x0141),
            (X25519, 0x0142),
            (SecretStrand, 0x0151),
            (MlDsa65, 0x0201),
            (MlDsa87, 0x0202),
            (EcdsaP384, 0x0211),
            (Ed25519, 0x0212),
            (SlhDsaSha2_128s, 0x0221),
            (SlhDsaSha2_256s, 0x0222),
            (SlhDsaShake128s, 0x0223),
            (SlhDsaShake256s, 0x0224),
            (LmsSha256M32H5, 0x0231),
            (Aes256Gcm, 0x0301),
            (ChaCha20Poly1305, 0x0302),
        ];
        for (alg, code) in expected {
            assert_eq!(alg.code(), code, "{alg}");
        }
    }

    #[test]
    fn name_round_trip_display_and_serde() {
        let mut names = BTreeSet::new();
        for alg in AlgId::ALL {
            assert_eq!(AlgId::from_name(alg.name()), Some(alg));
            assert_eq!(alg.to_string(), alg.name());
            assert!(names.insert(alg.name()), "{alg} reuses a name");
            let de: serde::de::value::StrDeserializer<'_, ValueError> =
                alg.name().into_deserializer();
            assert_eq!(AlgId::deserialize(de).expect("canonical name"), alg);
        }
        assert_eq!(AlgId::from_name("ML-KEM-512"), None);
        let de: serde::de::value::StrDeserializer<'_, ValueError> = "MlKem768".into_deserializer();
        assert!(AlgId::deserialize(de).is_err());
        for state in AlgState::ALL {
            let de: serde::de::value::StrDeserializer<'_, ValueError> =
                state.name().into_deserializer();
            assert_eq!(AlgState::deserialize(de).expect("state name"), state);
            assert_eq!(state.to_string(), state.name());
        }
    }

    #[test]
    fn kinds_follow_the_code_ranges() {
        for alg in AlgId::ALL {
            let expected = match alg.code() >> 8 {
                0x01 if alg == AlgId::SecretStrand => AlgKind::PreSharedKey,
                0x01 => AlgKind::Kem,
                0x02 => AlgKind::Signature,
                0x03 => AlgKind::Aead,
                _ => panic!("{alg} has a code outside every range"),
            };
            assert_eq!(alg.kind(), expected, "{alg}");
        }
    }

    #[test]
    fn families_and_groups() {
        use AlgId::*;
        let expected = [
            (MlKem768, Family::Lattice, Group::ModuleLattice),
            (MlKem1024, Family::Lattice, Group::ModuleLattice),
            (FrodoKem976, Family::Lattice, Group::UnstructuredLwe),
            (FrodoKem1344, Family::Lattice, Group::UnstructuredLwe),
            (Hqc3, Family::CodeBased, Group::QuasiCyclicCode),
            (Hqc5, Family::CodeBased, Group::QuasiCyclicCode),
            (McEliece6960119, Family::CodeBased, Group::GoppaCode),
            (P384Ecdh, Family::EllipticCurve, Group::Ec384),
            (X25519, Family::EllipticCurve, Group::Ec256),
            (SecretStrand, Family::Symmetric, Group::PreShared),
            (MlDsa65, Family::Lattice, Group::ModuleLattice),
            (MlDsa87, Family::Lattice, Group::ModuleLattice),
            (EcdsaP384, Family::EllipticCurve, Group::Ec384),
            (Ed25519, Family::EllipticCurve, Group::Ec256),
            (SlhDsaSha2_128s, Family::HashBased, Group::Sphincs),
            (SlhDsaSha2_256s, Family::HashBased, Group::Sphincs),
            (SlhDsaShake128s, Family::HashBased, Group::Sphincs),
            (SlhDsaShake256s, Family::HashBased, Group::Sphincs),
            (LmsSha256M32H5, Family::HashBased, Group::Lms),
            (Aes256Gcm, Family::BlockCipher, Group::Aes),
            (ChaCha20Poly1305, Family::StreamCipher, Group::ChaCha),
        ];
        assert_eq!(expected.len(), AlgId::COUNT);
        for (alg, family, group) in expected {
            assert_eq!(alg.group(), group, "{alg}");
            assert_eq!(alg.family(), family, "{alg}");
        }
        for group in Group::ALL {
            assert!(
                AlgId::ALL.iter().any(|a| a.group() == group),
                "{group:?} is unused"
            );
        }
        for family in Family::ALL {
            assert!(
                Group::ALL.iter().any(|g| g.family() == family),
                "{family:?} has no group"
            );
        }
    }

    #[test]
    fn wrap_sizes_match_decision_7() {
        use AlgId::*;
        let wrap = |strands: &[AlgId]| -> usize {
            strands
                .iter()
                .map(|a| a.ciphertext_len().expect("strand"))
                .sum::<usize>()
                + WRAPPED_KEY_PAIR_LEN
        };
        assert_eq!(WRAPPED_KEY_PAIR_LEN, 96);
        assert_eq!(wrap(&[MlKem768, P384Ecdh, SecretStrand]), 1_281);
        assert_eq!(
            wrap(&[MlKem768, FrodoKem976, Hqc3, P384Ecdh, SecretStrand]),
            26_051
        );
        assert_eq!(
            wrap(&[MlKem1024, FrodoKem1344, Hqc5, P384Ecdh, SecretStrand]),
            37_878
        );
    }

    #[test]
    fn sizes_match_the_published_parameter_sets() {
        use AlgId::*;
        assert_eq!(MlKem768.public_key_len(), Some(1_184));
        assert_eq!(MlKem768.ciphertext_len(), Some(1_088));
        assert_eq!(MlKem1024.ciphertext_len(), Some(1_568));
        assert_eq!(P384Ecdh.ciphertext_len(), Some(97));
        assert_eq!(P384Ecdh.shared_secret_len(), Some(48));
        assert_eq!(FrodoKem976.shared_secret_len(), Some(24));
        assert_eq!(McEliece6960119.ciphertext_len(), Some(194));
        assert_eq!(MlDsa65.signature_len(), Some(3_309));
        assert_eq!(SlhDsaSha2_128s.signature_len(), Some(7_856));
        assert_eq!(SlhDsaShake256s.signature_len(), Some(29_792));
        assert_eq!(EcdsaP384.signature_len(), None);
        // The brief's composite sizes: operational at most 3,413 bytes, authority 11,269 bytes.
        assert_eq!(ML_DSA_65_SIG_LEN + ECDSA_P384_SIG_DER_MAX_LEN, 3_413);
        assert_eq!(
            ML_DSA_65_SIG_LEN + ECDSA_P384_SIG_DER_MAX_LEN + SLH_DSA_128S_SIG_LEN,
            11_269
        );
        assert_eq!(SECRET_STRAND_KEY_LEN, crate::dual::PAIR_LEN);
    }

    #[test]
    fn size_methods_fit_each_kind() {
        for alg in AlgId::ALL {
            match alg.kind() {
                AlgKind::Kem => {
                    assert!(alg.public_key_len().is_some(), "{alg}");
                    assert!(alg.ciphertext_len().is_some(), "{alg}");
                    assert!(alg.shared_secret_len().is_some(), "{alg}");
                    assert_eq!(alg.signature_len(), None, "{alg}");
                }
                AlgKind::PreSharedKey => {
                    assert_eq!(alg.public_key_len(), None);
                    assert_eq!(alg.ciphertext_len(), Some(0));
                    assert_eq!(alg.shared_secret_len(), None);
                    assert_eq!(alg.signature_len(), None);
                }
                AlgKind::Signature => {
                    assert_eq!(alg.ciphertext_len(), None, "{alg}");
                    assert_eq!(alg.shared_secret_len(), None, "{alg}");
                }
                AlgKind::Aead => {
                    assert_eq!(alg.public_key_len(), None, "{alg}");
                    assert_eq!(alg.ciphertext_len(), None, "{alg}");
                    assert_eq!(alg.signature_len(), None, "{alg}");
                }
            }
        }
    }

    #[test]
    fn states_order_forward_and_round_trip() {
        use AlgState::*;
        assert!(
            Candidate < Active && Active < Watch && Watch < Deprecated && Deprecated < Compromised
        );
        let mut sorted = AlgState::ALL;
        sorted.sort();
        assert_eq!(sorted, AlgState::ALL);
        for pair in AlgState::ALL.windows(2) {
            assert!(pair[0].code() < pair[1].code());
        }
        for state in AlgState::ALL {
            assert_eq!(AlgState::from_code(state.code()), Some(state));
        }
        assert_eq!(AlgState::from_code(0), None);
        assert_eq!(AlgState::from_code(6), None);
    }

    #[test]
    fn impl_id_round_trips_through_the_canonical_encoding() {
        let id = ImplId::new(AlgId::MlKem768, "libcrux-ml-kem", 7);
        let mut e = Encoder::new();
        id.encode(&mut e);
        let bytes = e.finish();
        let expected = [
            &[0x01, 0x01][..],
            &[0, 0, 0, 14],
            b"libcrux-ml-kem",
            &[0, 0, 0, 7],
        ]
        .concat();
        assert_eq!(bytes, expected);
        assert_eq!(decode_exact(&bytes, ImplId::decode), Ok(id));

        let mut extra = bytes.clone();
        extra.push(0);
        assert_eq!(
            decode_exact(&extra, ImplId::decode),
            Err(Error::TrailingBytes(1))
        );
        let mut unknown = bytes.clone();
        unknown[0] = 0x7F;
        assert_eq!(
            decode_exact(&unknown, ImplId::decode),
            Err(Error::UnknownAlgorithm(0x7F01))
        );
        for cut in 0..bytes.len() {
            assert!(decode_exact(&bytes[..cut], ImplId::decode).is_err());
        }
    }
}
