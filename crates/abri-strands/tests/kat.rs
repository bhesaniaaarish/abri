// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Known-answer tests against published vectors.
//!
//! * ML-KEM: the C2SP CCTV accumulated procedure for final FIPS 203 (100 iterations), with the
//!   digests published in the RustCrypto `ml-kem` 0.3.7 test suite, run on both engines and on
//!   the twin strand.
//! * FrodoKEM-976 and FrodoKEM-1344, salted, AES: cases 0 and 1 of the official reference
//!   implementation's KAT files (PQCrypto-LWEKE commit 7a4e7219, `FrodoKEM/KAT`), regenerated
//!   with the NIST AES-256 CTR_DRBG. Public keys, secret keys and ciphertexts are compared by
//!   SHA-256 digest of the published values; shared secrets are compared in full.
//! * HQC-3 and HQC-5: cases 0 and 1 of the official KAT files shipped with `hqc-kem`, regenerated
//!   with the reference KAT generator (SHAKE256 of the seed and a zero byte).
//! * DHKEM(X25519, HKDF-SHA256): RFC 9180 Appendix A.1 and a second base-mode vector from the
//!   CFRG test vector file. RFC 9180 publishes no DHKEM(P-384) vectors; that strand is
//!   cross-checked against an independent implementation in `dhkem_ref.rs`.

mod common;

use abri_core::KemStrand;
use abri_strands::{
    FrodoKem, FrodoSet, LibcruxMlKem, MlKemSet, RustCryptoMlKem, StrandExt, TwinMlKem, X25519DhKem,
};
use common::{hex, sha256, NistDrbg};
#[cfg(feature = "hqc")]
use shake::Shake256;
use shake::{ExtendableOutput, Shake128, Update, XofReader};

const ML_KEM_768_ACCUMULATED_100: &str =
    "8d65b902f28edc683cebee2872962fd165a4d197c9e24ec74caa4470270df0b7";
const ML_KEM_1024_ACCUMULATED_100: &str =
    "c3ffe9ebecfa479c142656cbfbc6417efa05b77e994fe538eef4daed166363df";

/// Runs the C2SP CCTV accumulated test: one SHAKE128 stream supplies the inputs and a second one
/// absorbs every output, including the implicit rejection value for a random ciphertext.
fn accumulated(
    strand: &dyn StrandExt,
    expand: &dyn Fn(&[u8]) -> Vec<u8>,
    iterations: usize,
) -> Vec<u8> {
    let mut rng = Shake128::default().finalize_xof();
    let mut acc = Shake128::default();
    for _ in 0..iterations {
        let mut seed = [0u8; 64];
        rng.read(&mut seed);
        let (ek, dk) = strand.keygen_derand(&seed).unwrap();
        acc.update(&ek);
        acc.update(&expand(&dk));
        let mut m = [0u8; 32];
        rng.read(&mut m);
        let (ct, k) = strand.encaps_derand(&ek, &m).unwrap();
        assert_eq!(*strand.decaps(&dk, &ct).unwrap(), *k);
        acc.update(&ct);
        acc.update(&k);
        let mut random_ct = vec![0u8; strand.ct_len()];
        rng.read(&mut random_ct);
        acc.update(&strand.decaps(&dk, &random_ct).unwrap());
    }
    let mut digest = [0u8; 32];
    acc.finalize_xof().read(&mut digest);
    digest.to_vec()
}

#[test]
fn ml_kem_768_accumulated_on_libcrux() {
    let s = LibcruxMlKem::new(MlKemSet::MlKem768);
    let digest = accumulated(&s, &|dk| s.expand_dk(dk).unwrap().to_vec(), 100);
    assert_eq!(digest, hex(ML_KEM_768_ACCUMULATED_100));
}

#[test]
fn ml_kem_768_accumulated_on_rustcrypto() {
    let s = RustCryptoMlKem::new(MlKemSet::MlKem768);
    let digest = accumulated(&s, &|dk| s.expand_dk(dk).unwrap().to_vec(), 100);
    assert_eq!(digest, hex(ML_KEM_768_ACCUMULATED_100));
}

#[test]
fn ml_kem_768_accumulated_on_twin() {
    let s = TwinMlKem::new(MlKemSet::MlKem768);
    let digest = accumulated(&s, &|dk| s.expand_dk(dk).unwrap().to_vec(), 100);
    assert_eq!(digest, hex(ML_KEM_768_ACCUMULATED_100));
}

#[test]
fn ml_kem_1024_accumulated_on_libcrux() {
    let s = LibcruxMlKem::new(MlKemSet::MlKem1024);
    let digest = accumulated(&s, &|dk| s.expand_dk(dk).unwrap().to_vec(), 100);
    assert_eq!(digest, hex(ML_KEM_1024_ACCUMULATED_100));
}

#[test]
fn ml_kem_1024_accumulated_on_rustcrypto() {
    let s = RustCryptoMlKem::new(MlKemSet::MlKem1024);
    let digest = accumulated(&s, &|dk| s.expand_dk(dk).unwrap().to_vec(), 100);
    assert_eq!(digest, hex(ML_KEM_1024_ACCUMULATED_100));
}

#[test]
fn ml_kem_1024_accumulated_on_twin() {
    let s = TwinMlKem::new(MlKemSet::MlKem1024);
    let digest = accumulated(&s, &|dk| s.expand_dk(dk).unwrap().to_vec(), 100);
    assert_eq!(digest, hex(ML_KEM_1024_ACCUMULATED_100));
}

/// One case of a NIST-format KAT file: the DRBG seed, SHA-256 digests of the published public
/// key, secret key and ciphertext, and the published shared secret.
struct Vector {
    seed: &'static str,
    pk: &'static str,
    sk: &'static str,
    ct: &'static str,
    ss: &'static str,
}

fn check_outputs(s: &dyn StrandExt, v: &Vector, ek: &[u8], dk: &[u8], ct: &[u8], ss: &[u8]) {
    assert_eq!(sha256(ek), hex(v.pk), "{} public key", s.alg());
    assert_eq!(sha256(dk), hex(v.sk), "{} secret key", s.alg());
    assert_eq!(sha256(ct), hex(v.ct), "{} ciphertext", s.alg());
    assert_eq!(ss, hex(v.ss).as_slice(), "{} shared secret", s.alg());
    assert_eq!(
        *s.decaps(dk, ct).unwrap(),
        hex(v.ss),
        "{} decapsulation",
        s.alg()
    );
}

/// Reproduces a FrodoKEM KAT case: `randombytes` supplies `s || seedSE || z` to key generation
/// and `mu || salt` to encapsulation, one call each.
fn frodo_case(set: FrodoSet, v: &Vector) {
    let s = FrodoKem::new(set);
    let mut drbg = NistDrbg::new(&hex(v.seed));
    let (ek, dk) = s.keygen_derand(&drbg.bytes(s.keygen_seed_len())).unwrap();
    let (ct, ss) = s
        .encaps_derand(&ek, &drbg.bytes(s.encaps_coins_len()))
        .unwrap();
    check_outputs(&s, v, &ek, &dk, &ct, &ss);
}

#[test]
fn frodokem_976_aes_salted_kat() {
    frodo_case(
        FrodoSet::FrodoKem976,
        &Vector {
            seed: "061550234d158c5ec95595fe04ef7a25767f2e24cc2bc479d09d86dc9abcfde7056a8c266f9ef97ed08541dbd2e1ffa1",
            pk: "477d38490e9cf967dd038af6b934d075127c0d05159de04fc937b6165b3df21d",
            sk: "016ebc6e61cdcf75acf217e37bc92cb5577f61d14f2c838bd1a2675a4d3426e8",
            ct: "641fa30089d397828ca9d1c0f2807bebe870a3bdc7dc5ba8866c543ebf47bc98",
            ss: "d9388d1b0f97c5db5f9b4a7e99427cfe90e3e10c5c569d02",
        },
    );
    frodo_case(
        FrodoSet::FrodoKem976,
        &Vector {
            seed: "d81c4d8d734fcbfbeade3d3f8a039faa2a2c9957e835ad55b22e75bf57bb556ac81adde6aeeb4a5a875c3bfcadfa958f",
            pk: "e962c6ec950b14fd5b4739e422207e84f35d856a084ba22ed39e9e4c68e8ec67",
            sk: "2cbfa91a8cdc57405d9150c7f13a2695301ffb335d383dbd2ac03d3a00a9a4e5",
            ct: "af3731a85637dc2ac11e6641cd3f7b4c24c681b542897e8366e14353c3c9a2f4",
            ss: "b21b6ea682420df2278018c85504711467a6e2ca36438869",
        },
    );
}

#[test]
fn frodokem_1344_aes_salted_kat() {
    frodo_case(
        FrodoSet::FrodoKem1344,
        &Vector {
            seed: "061550234d158c5ec95595fe04ef7a25767f2e24cc2bc479d09d86dc9abcfde7056a8c266f9ef97ed08541dbd2e1ffa1",
            pk: "e283bfd59bcca4da5380bca9e43c0dfcc3b3b2b4d3f3a02c642e0d439203ee81",
            sk: "ee4a3360945b718fb10474e9c664e2c39bd77dfd6bfeba733c10d26950f462ce",
            ct: "4a377dba12e378eb9a82320281c9e86108d831b2debae1e19cc5195fe86d7320",
            ss: "376955161273fc667f3feae5ec98681820dbd759971bb0a2d2bec4510f557e83",
        },
    );
    frodo_case(
        FrodoSet::FrodoKem1344,
        &Vector {
            seed: "d81c4d8d734fcbfbeade3d3f8a039faa2a2c9957e835ad55b22e75bf57bb556ac81adde6aeeb4a5a875c3bfcadfa958f",
            pk: "14732075b4590b9334fe5718973938959a2a4c3fc5031e4065bc55062a3b970a",
            sk: "c1e7f99963f98e653ccc79e73fd355c25d6dc93230e304555872e532cb109b7b",
            ct: "d509e7e9c95d610ae213ef7fc8b6f6e4e82ce52805ccbe8eb876e62872317b9d",
            ss: "0cf8924412eded85a8bce13953517164ab02c975d38a38fea4a13b504ff49ba1",
        },
    );
}

/// Reproduces an HQC KAT case: the reference generator reads the key generation seed and then
/// `m` and the salt from SHAKE256 of the case seed followed by a zero byte.
#[cfg(feature = "hqc")]
fn hqc_case(set: abri_strands::HqcSet, v: &Vector) {
    let s = abri_strands::Hqc::new(set);
    let mut xof = Shake256::default();
    xof.update(&hex(v.seed));
    xof.update(&[0u8]);
    let mut prng = xof.finalize_xof();
    let mut seed = vec![0u8; s.keygen_seed_len()];
    prng.read(&mut seed);
    let (ek, dk) = s.keygen_derand(&seed).unwrap();
    let mut coins = vec![0u8; s.encaps_coins_len()];
    prng.read(&mut coins);
    let (ct, ss) = s.encaps_derand(&ek, &coins).unwrap();
    check_outputs(&s, v, &ek, &dk, &ct, &ss);
}

#[cfg(feature = "hqc")]
#[test]
fn hqc_3_kat() {
    hqc_case(
        abri_strands::HqcSet::Hqc3,
        &Vector {
            seed: "9ef877fddbe8891c6e4e79eaf022e563defaca6b152161b9a423e8fe96a403e774b2d352cf74c934069c9de74757f505",
            pk: "9886db25b41bd5d82d94a57bd9053325aa66de520eeb204c375c6b4f2a45ce0a",
            sk: "a76ea51c0bab761f02dc9cab0595b9631201d038077977d719a09dd43805e502",
            ct: "acbf56e6658de5dfdf7aea5f7231f6d55dab5f2e129311683c5319334542d08f",
            ss: "5e5aea663e602462fe4750392b7aab8fab4c0d76546b8e2aba6e8a8c254e34bd",
        },
    );
    hqc_case(
        abri_strands::HqcSet::Hqc3,
        &Vector {
            seed: "aaf9baf4ae72c4c9b48efd574140a7bc837d57c773b47a547a56bd45578c1d9b98150f639a680625acd3dd6214575fb3",
            pk: "0e881bd157dd3c0aa7abc5a369ddb53878f6d5921012368ba35ade57db1475b6",
            sk: "3b754af048cc98fcebd9b3ae4e246b9727ad159675f2e044aac7a96e90deb7f9",
            ct: "9eb2bc3115646ac2c381503349bbda1c98c134fb4a1d4a2c3b7db14b9a5634ac",
            ss: "164a2cd323aea8a4e248b4f3975dfc82228f0e8b8327bedfd5670410d395faea",
        },
    );
}

#[cfg(feature = "hqc")]
#[test]
fn hqc_5_kat() {
    hqc_case(
        abri_strands::HqcSet::Hqc5,
        &Vector {
            seed: "9ef877fddbe8891c6e4e79eaf022e563defaca6b152161b9a423e8fe96a403e774b2d352cf74c934069c9de74757f505",
            pk: "06652b24ee6cc6717defc73fc2aa16ebafb53e9b1db73c700f82ba38d9f57ea9",
            sk: "101c30deb9023d671a80bcf63676419c6e0ce1a982ef6eb1b9481d91453c644d",
            ct: "07ed53ae6977885ead0182afd94d787ef5bee8092b21479baf3813fdd5f76464",
            ss: "79b1d284daa69112fea8323f7d4c60bd3c862cd500661adcf335c60b92b6abaf",
        },
    );
    hqc_case(
        abri_strands::HqcSet::Hqc5,
        &Vector {
            seed: "aaf9baf4ae72c4c9b48efd574140a7bc837d57c773b47a547a56bd45578c1d9b98150f639a680625acd3dd6214575fb3",
            pk: "58fb38e7d70eeae8723459b07bcc7cd8429e7fb5ea21f97b924b59d1a131218e",
            sk: "f704c382782088bd3f531d9b0feefe16e3768f0ff7bb6c3b70d61f752dd89ca6",
            ct: "7378a8fe93f65bae0ad0f1842f55aa31daf1052ec5b73dba00cf9b01c57daaa6",
            ss: "a9bcf7a10d96a3d3430980ac02923475dd8416119344f6487773964f0d674cd9",
        },
    );
}

/// A base-mode DHKEM vector: both input keying materials, the derived keys, `enc` and the KEM
/// shared secret.
pub struct DhVector {
    pub ikm_r: &'static str,
    pub ikm_e: &'static str,
    pub sk_rm: &'static str,
    pub pk_rm: &'static str,
    pub sk_em: &'static str,
    pub pk_em: &'static str,
    pub enc: &'static str,
    pub ss: &'static str,
}

/// RFC 9180 Appendix A.1.1 and the CFRG vector for X25519 with HKDF-SHA256 and ChaCha20-Poly1305.
pub const X25519_VECTORS: [DhVector; 2] = [
    DhVector {
        ikm_r: "6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037",
        ikm_e: "7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234",
        sk_rm: "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
        pk_rm: "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
        sk_em: "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
        pk_em: "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
        enc: "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
        ss: "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc",
    },
    DhVector {
        ikm_r: "dac33b0e9db1b59dbbea58d59a14e7b5896e9bdf98fad6891e99d1686492b9ee",
        ikm_e: "2cd7c601cefb3d42a62b04b7a9041494c06c7843818e0ce28a8f704ae7ab20f9",
        sk_rm: "497b4502664cfea5d5af0b39934dac72242a74f8480451e1aee7d6a53320333d",
        pk_rm: "430f4b9859665145a6b1ba274024487bd66f03a2dd577d7753c68d7d7d00c00c",
        sk_em: "179d4b53b6365c45b600c4163b61d95cbc2f4d9e36f1695558dce265ab8bab11",
        pk_em: "6c93e09869df3402d7bf231bf540fadd35cd56be14f97178f0954db94b7fc256",
        enc: "6c93e09869df3402d7bf231bf540fadd35cd56be14f97178f0954db94b7fc256",
        ss: "3101c54c3a4f87439eaac080699ed9bbcc726ffe44e860c0424ccb7e3e2ead7b",
    },
];

#[test]
fn x25519_dhkem_rfc9180_vectors() {
    let s = X25519DhKem;
    for v in &X25519_VECTORS {
        // The published skRm and skEm are unclamped, while RFC 9180 Section 7.1.2 requires
        // SerializePrivateKey to clamp, so the private keys are compared after clamping.
        let (pk_r, sk_r) = s.keygen_derand(&hex(v.ikm_r)).unwrap();
        assert_eq!(pk_r, hex(v.pk_rm));
        assert_eq!(*sk_r, common::clamp25519(&hex(v.sk_rm)));
        let (pk_e, sk_e) = s.keygen_derand(&hex(v.ikm_e)).unwrap();
        assert_eq!(pk_e, hex(v.pk_em));
        assert_eq!(*sk_e, common::clamp25519(&hex(v.sk_em)));
        assert_eq!(
            *s.decaps(&hex(v.sk_rm), &hex(v.enc)).unwrap(),
            hex(v.ss),
            "unclamped key input"
        );
        let (enc, ss) = s.encaps_derand(&pk_r, &hex(v.ikm_e)).unwrap();
        assert_eq!(enc, hex(v.enc));
        assert_eq!(*ss, hex(v.ss));
        assert_eq!(*s.decaps(&sk_r, &enc).unwrap(), hex(v.ss));
    }
}
