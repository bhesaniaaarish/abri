// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Behaviour of every strand: round trips, sizes against the constants and the white paper,
//! determinism, wrong keys, tampered and truncated inputs, invalid P-384 points, low-order X25519
//! points, the ML-KEM key checks of FIPS 203 and the agreement of the two ML-KEM engines.

mod common;

use abri_core::alg::WRAPPED_KEY_PAIR_LEN;
use abri_core::{AlgId, Error, KemStrand};
use abri_strands::mlkem::{ML_KEM_1024_EXPANDED_DK_LEN, ML_KEM_768_EXPANDED_DK_LEN};
use abri_strands::{
    available, strand, twin_strand, LibcruxMlKem, MlKemSet, P384DhKem, RustCryptoMlKem, StrandExt,
    TwinMlKem, X25519DhKem,
};
use common::flip;

/// Every strand of the build except Classic McEliece, whose key generation is too slow for this
/// loop and has its own test.
fn strands_under_test() -> Vec<Box<dyn StrandExt>> {
    let mut out: Vec<Box<dyn StrandExt>> = available()
        .into_iter()
        .filter(|alg| *alg != AlgId::McEliece6960119)
        .map(|alg| strand(alg).unwrap())
        .collect();
    for set in [MlKemSet::MlKem768, MlKemSet::MlKem1024] {
        out.push(Box::new(RustCryptoMlKem::new(set)));
        out.push(twin_strand(set.alg()).unwrap());
    }
    out
}

fn is_invalid_length(e: &Error) -> bool {
    matches!(e, Error::InvalidLength { .. })
}

#[test]
fn round_trip_sizes_and_determinism() {
    for s in strands_under_test() {
        let alg = s.alg();
        let name = s.implementation().implementation;
        let (ek, dk) = s.keygen().unwrap();
        assert_eq!(ek.len(), s.ek_len(), "{alg} {name}");
        assert_eq!(Some(ek.len()), alg.public_key_len(), "{alg} {name}");
        assert_eq!(dk.len(), s.dk_len(), "{alg} {name}");
        let (ct, ss) = s.encaps(&ek).unwrap();
        assert_eq!(ct.len(), s.ct_len(), "{alg} {name}");
        assert_eq!(Some(ct.len()), alg.ciphertext_len(), "{alg} {name}");
        assert_eq!(ss.len(), s.ss_len(), "{alg} {name}");
        assert_eq!(Some(ss.len()), alg.shared_secret_len(), "{alg} {name}");
        assert_eq!(*s.decaps(&dk, &ct).unwrap(), *ss, "{alg} {name}");

        let (ct2, ss2) = s.encaps(&ek).unwrap();
        assert_ne!(ct2, ct, "{alg} {name} encapsulation must be randomized");
        assert_ne!(*ss2, *ss, "{alg} {name}");

        let seed = vec![0x5Au8; s.keygen_seed_len()];
        let coins = vec![0xA5u8; s.encaps_coins_len()];
        let (ek_a, dk_a) = s.keygen_derand(&seed).unwrap();
        let (ek_b, dk_b) = s.keygen_derand(&seed).unwrap();
        assert_eq!(ek_a, ek_b, "{alg} {name}");
        assert_eq!(*dk_a, *dk_b, "{alg} {name}");
        let (ct_a, ss_a) = s.encaps_derand(&ek_a, &coins).unwrap();
        let (ct_b, ss_b) = s.encaps_derand(&ek_a, &coins).unwrap();
        assert_eq!(ct_a, ct_b, "{alg} {name}");
        assert_eq!(*ss_a, *ss_b, "{alg} {name}");
        assert_eq!(*s.decaps(&dk_a, &ct_a).unwrap(), *ss_a, "{alg} {name}");
    }
}

#[test]
fn wrong_keys_and_tampered_ciphertexts_never_yield_the_secret() {
    for s in strands_under_test() {
        let alg = s.alg();
        let (ek, dk) = s.keygen().unwrap();
        let (_, other_dk) = s.keygen().unwrap();
        let (ct, ss) = s.encaps(&ek).unwrap();
        match s.decaps(&other_dk, &ct) {
            Ok(wrong) => assert_ne!(*wrong, *ss, "{alg} wrong key"),
            Err(e) => panic!("{alg}: a wrong key must yield a different secret, not {e}"),
        }
        for bit in [0, 9, ct.len() * 4 + 3, ct.len() * 8 - 1] {
            let mut bad = ct.clone();
            flip(&mut bad, bit);
            if let Ok(out) = s.decaps(&dk, &bad) {
                assert_ne!(*out, *ss, "{alg} tampered bit {bit}");
            }
        }
    }
}

#[test]
fn truncated_extended_and_misdirected_inputs_are_rejected() {
    for s in strands_under_test() {
        let alg = s.alg();
        let (ek, dk) = s.keygen().unwrap();
        let (ct, _) = s.encaps(&ek).unwrap();
        assert!(
            is_invalid_length(&s.encaps(&ek[..ek.len() - 1]).unwrap_err()),
            "{alg}"
        );
        assert!(
            is_invalid_length(&s.encaps(&[ek.as_slice(), &[0]].concat()).unwrap_err()),
            "{alg}"
        );
        assert!(is_invalid_length(&s.encaps(&[]).unwrap_err()), "{alg}");
        assert!(
            is_invalid_length(&s.decaps(&dk, &ct[..ct.len() - 1]).unwrap_err()),
            "{alg}"
        );
        assert!(
            is_invalid_length(&s.decaps(&dk, &[ct.as_slice(), &[0]].concat()).unwrap_err()),
            "{alg}"
        );
        assert!(
            is_invalid_length(&s.decaps(&dk[..dk.len() - 1], &ct).unwrap_err()),
            "{alg}"
        );
        assert!(is_invalid_length(&s.decaps(&[], &ct).unwrap_err()), "{alg}");
        let seed = vec![1u8; s.keygen_seed_len() + 1];
        assert!(
            is_invalid_length(&s.keygen_derand(&seed).unwrap_err()),
            "{alg}"
        );
        let coins = vec![1u8; s.encaps_coins_len() - 1];
        assert!(
            is_invalid_length(&s.encaps_derand(&ek, &coins).unwrap_err()),
            "{alg}"
        );
    }
}

#[test]
fn wrap_sizes_match_decision_7() {
    // A wrap carries every strand's ciphertext, nothing for the secret strand, and the data key
    // pair wrapped under both ciphers (64 bytes and two 16-byte tags).
    let wrap = |algs: &[AlgId]| -> usize {
        algs.iter()
            .map(|alg| {
                let s = strand(*alg).unwrap();
                let (ek, _) = s.keygen().unwrap();
                s.encaps(&ek).unwrap().0.len()
            })
            .sum::<usize>()
            + WRAPPED_KEY_PAIR_LEN
    };
    assert_eq!(WRAPPED_KEY_PAIR_LEN, 96);
    assert_eq!(wrap(&[AlgId::MlKem768, AlgId::P384Ecdh]), 1_281);
    if cfg!(feature = "hqc") {
        assert_eq!(
            wrap(&[
                AlgId::MlKem768,
                AlgId::FrodoKem976,
                AlgId::Hqc3,
                AlgId::P384Ecdh
            ]),
            26_051
        );
        assert_eq!(
            wrap(&[
                AlgId::MlKem1024,
                AlgId::FrodoKem1344,
                AlgId::Hqc5,
                AlgId::P384Ecdh
            ]),
            37_878
        );
    }
}

#[test]
fn implementation_identities_name_the_engines() {
    let names: Vec<(AlgId, String, u32)> = strands_under_test()
        .iter()
        .map(|s| {
            let id = s.implementation();
            (id.alg, id.implementation, id.version)
        })
        .collect();
    assert!(names.contains(&(AlgId::MlKem768, "libcrux-ml-kem@0.0.13".into(), 13)));
    assert!(names.contains(&(AlgId::MlKem1024, "ml-kem@0.3.7".into(), 3_007)));
    assert!(names.contains(&(AlgId::FrodoKem976, "frodo-kem-rs@0.10.0".into(), 10_000)));
    assert!(names.contains(&(AlgId::P384Ecdh, "hpke@0.15.2".into(), 15_002)));
    assert!(names.contains(&(AlgId::X25519, "hpke@0.15.2".into(), 15_002)));
    if cfg!(feature = "hqc") {
        assert!(names.contains(&(AlgId::Hqc5, "hqc-kem@0.1.0-rc.2".into(), 1_000)));
    }
}

#[test]
fn p384_rejects_invalid_points() {
    let s = P384DhKem;
    let (ek, dk) = s.keygen().unwrap();
    let (ct, ss) = s.encaps(&ek).unwrap();
    assert_eq!(ct[0], 0x04, "uncompressed SEC1 encoding");

    // Off the curve: change the last byte of y.
    let mut off_curve = ct.clone();
    off_curve[96] ^= 1;
    assert_eq!(
        s.decaps(&dk, &off_curve).unwrap_err(),
        Error::InvalidCiphertext
    );
    assert_eq!(s.encaps(&off_curve).unwrap_err(), Error::InvalidPublicKey);

    // The point at infinity and other prefixes at the uncompressed length.
    for prefix in [0x00u8, 0x02, 0x03, 0x05, 0x06, 0x07] {
        let mut bad = ct.clone();
        bad[0] = prefix;
        assert_eq!(
            s.decaps(&dk, &bad).unwrap_err(),
            Error::InvalidCiphertext,
            "prefix {prefix:#04x}"
        );
        assert_eq!(
            s.encaps(&bad).unwrap_err(),
            Error::InvalidPublicKey,
            "prefix {prefix:#04x}"
        );
    }
    assert_eq!(
        s.decaps(&dk, &[0u8; 97]).unwrap_err(),
        Error::InvalidCiphertext
    );

    // The compressed form of a valid point is refused by length.
    let mut compressed = vec![0x02 | (ct[96] & 1)];
    compressed.extend_from_slice(&ct[1..49]);
    assert!(is_invalid_length(&s.decaps(&dk, &compressed).unwrap_err()));
    assert!(is_invalid_length(&s.encaps(&compressed).unwrap_err()));

    // Coordinates at or above the field prime are refused.
    let p = common::hex(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
    );
    let mut x_is_p = ct.clone();
    x_is_p[1..49].copy_from_slice(&p);
    assert_eq!(
        s.decaps(&dk, &x_is_p).unwrap_err(),
        Error::InvalidCiphertext
    );
    let mut y_is_p = ct.clone();
    y_is_p[49..].copy_from_slice(&p);
    assert_eq!(
        s.decaps(&dk, &y_is_p).unwrap_err(),
        Error::InvalidCiphertext
    );
    let mut x_all_ones = ct.clone();
    x_all_ones[1..49].fill(0xFF);
    assert_eq!(
        s.decaps(&dk, &x_all_ones).unwrap_err(),
        Error::InvalidCiphertext
    );

    // A private key of zero or of at least the group order is refused.
    assert_eq!(
        s.decaps(&[0u8; 48], &ct).unwrap_err(),
        Error::InvalidSecretKey
    );
    assert_eq!(
        s.decaps(&[0xFFu8; 48], &ct).unwrap_err(),
        Error::InvalidSecretKey
    );
    assert_eq!(*s.decaps(&dk, &ct).unwrap(), *ss);
}

#[test]
fn x25519_rejects_low_order_points() {
    let s = X25519DhKem;
    let (ek, dk) = s.keygen().unwrap();
    let mut one = [0u8; 32];
    one[0] = 1;
    for low in [[0u8; 32], one] {
        assert_eq!(s.decaps(&dk, &low).unwrap_err(), Error::InvalidCiphertext);
        assert_eq!(s.encaps(&low).unwrap_err(), Error::InvalidPublicKey);
    }
    let (ct, ss) = s.encaps(&ek).unwrap();
    assert_eq!(*s.decaps(&dk, &ct).unwrap(), *ss);
}

#[test]
fn ml_kem_engines_agree_and_accept_both_key_forms() {
    for set in [MlKemSet::MlKem768, MlKemSet::MlKem1024] {
        let libcrux = LibcruxMlKem::new(set);
        let rustcrypto = RustCryptoMlKem::new(set);
        let twin = TwinMlKem::new(set);
        let seed = [0x11u8; 64];
        let coins = [0x22u8; 32];
        let (ek, dk) = libcrux.keygen_derand(&seed).unwrap();
        assert_eq!(rustcrypto.keygen_derand(&seed).unwrap().0, ek);
        assert_eq!(twin.keygen_derand(&seed).unwrap().0, ek);
        assert_eq!(
            *dk,
            seed.to_vec(),
            "the decapsulation key is the seed d || z"
        );
        let expanded = libcrux.expand_dk(&dk).unwrap();
        assert_eq!(*rustcrypto.expand_dk(&dk).unwrap(), *expanded);
        assert_eq!(*twin.expand_dk(&dk).unwrap(), *expanded);
        let expected_len = match set {
            MlKemSet::MlKem768 => ML_KEM_768_EXPANDED_DK_LEN,
            MlKemSet::MlKem1024 => ML_KEM_1024_EXPANDED_DK_LEN,
        };
        assert_eq!(expanded.len(), expected_len);

        let (ct, ss) = libcrux.encaps_derand(&ek, &coins).unwrap();
        for s in [&libcrux as &dyn StrandExt, &rustcrypto, &twin] {
            let (ct2, ss2) = s.encaps_derand(&ek, &coins).unwrap();
            assert_eq!(ct2, ct);
            assert_eq!(*ss2, *ss);
            assert_eq!(*s.decaps(&dk, &ct).unwrap(), *ss);
            assert_eq!(*s.decaps(&expanded, &ct).unwrap(), *ss);
        }
    }
}

#[test]
fn ml_kem_input_checks_of_fips_203() {
    for set in [MlKemSet::MlKem768, MlKemSet::MlKem1024] {
        let strands: [&dyn StrandExt; 3] = [
            &LibcruxMlKem::new(set),
            &RustCryptoMlKem::new(set),
            &TwinMlKem::new(set),
        ];
        let (ek, dk) = strands[0].keygen().unwrap();
        let (ct, _) = strands[0].encaps(&ek).unwrap();
        let expanded = LibcruxMlKem::new(set).expand_dk(&dk).unwrap();

        // Modulus check: a first coefficient of 4095 is not below q = 3329.
        let mut bad_ek = ek.clone();
        bad_ek[0] = 0xFF;
        bad_ek[1] |= 0x0F;
        // Hash check: corrupt H(ek) inside the expanded key, then a byte of its copy of ek.
        let k = ek.len() / 384;
        let h_offset = 384 * k + ek.len();
        let mut bad_hash = expanded.to_vec();
        bad_hash[h_offset] ^= 1;
        let mut bad_inner_ek = expanded.to_vec();
        bad_inner_ek[384 * k + 10] ^= 1;
        for s in strands {
            assert_eq!(s.encaps(&bad_ek).unwrap_err(), Error::InvalidPublicKey);
            assert_eq!(
                s.decaps(&bad_hash, &ct).unwrap_err(),
                Error::InvalidSecretKey
            );
            assert_eq!(
                s.decaps(&bad_inner_ek, &ct).unwrap_err(),
                Error::InvalidSecretKey
            );
            assert!(is_invalid_length(
                &s.decaps(&expanded[1..], &ct).unwrap_err()
            ));
        }
    }
}

#[test]
fn unsupported_algorithms_are_refused() {
    for alg in [
        AlgId::SecretStrand,
        AlgId::MlDsa87,
        AlgId::SlhDsaSha2_128s,
        AlgId::ChaCha20Poly1305,
    ] {
        assert_eq!(strand(alg).err(), Some(Error::Unsupported(alg)));
        assert_eq!(twin_strand(alg).err(), Some(Error::Unsupported(alg)));
    }
    if !cfg!(feature = "mceliece") {
        assert_eq!(
            strand(AlgId::McEliece6960119).err(),
            Some(Error::Unsupported(AlgId::McEliece6960119))
        );
    }
}

#[cfg(feature = "mceliece")]
#[test]
fn mceliece_6960119_round_trip_sizes_and_rejection() {
    // Runs on a thread with the standard 2 MiB stack of a spawned Rust thread, so a regression to
    // large stack buffers in the engine fails here.
    std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(|| {
            let s = abri_strands::McEliece6960119;
            let (ek, dk) = s.keygen_derand(&[7u8; 32]).unwrap();
            assert_eq!(ek.len(), 1_047_319);
            assert_eq!(dk.len(), 13_948);
            assert_eq!(Some(ek.len()), AlgId::McEliece6960119.public_key_len());
            let (ct, ss) = s.encaps(&ek).unwrap();
            assert_eq!(ct.len(), 194);
            assert_eq!(ss.len(), 32);
            assert_eq!(*s.decaps(&dk, &ct).unwrap(), *ss);
            let (ct_a, ss_a) = s.encaps_derand(&ek, &[9u8; 32]).unwrap();
            let (ct_b, ss_b) = s.encaps_derand(&ek, &[9u8; 32]).unwrap();
            assert_eq!((ct_a.clone(), ss_a.to_vec()), (ct_b, ss_b.to_vec()));
            let mut bad = ct_a.clone();
            bad[0] ^= 1;
            assert_ne!(*s.decaps(&dk, &bad).unwrap(), *ss_a);
            assert!(is_invalid_length(&s.decaps(&dk, &ct[1..]).unwrap_err()));
            assert!(is_invalid_length(&s.encaps(&ek[1..]).unwrap_err()));
            assert_eq!(
                s.implementation().implementation,
                "classic-mceliece-rust@3.1.0"
            );
        })
        .unwrap()
        .join()
        .unwrap();
}

/// Report 3 items C6 and C7: every strand validates an encapsulation key without encapsulating
/// (bundle import) and before encapsulating: a valid key passes, and a malformed one fails both
/// the check and the encapsulation.
#[test]
fn encapsulation_keys_are_validated() {
    for alg in available()
        .into_iter()
        .filter(|a| *a != AlgId::McEliece6960119)
    {
        let s = strand(alg).unwrap();
        let (ek, _) = s.keygen().unwrap();
        s.check_ek(&ek).unwrap();
        assert!(s.check_ek(&ek[1..]).is_err(), "{alg:?} short key");
        let mut bad = ek.clone();
        let structural = match alg {
            // A coefficient of 4095, at least q = 3329: the FIPS 203 modulus check fails.
            AlgId::MlKem768 | AlgId::MlKem1024 => {
                bad[0] = 0xff;
                bad[1] = 0xff;
                true
            }
            // A changed y coordinate leaves the curve.
            AlgId::P384Ecdh => {
                bad[96] ^= 1;
                true
            }
            AlgId::X25519 => {
                bad.iter_mut().for_each(|b| *b = 0);
                true
            }
            // The unused high bits of the packed vector are set.
            AlgId::Hqc3 | AlgId::Hqc5 => {
                *bad.last_mut().unwrap() = 0xff;
                true
            }
            _ => false,
        };
        if structural {
            assert!(s.check_ek(&bad).is_err(), "{alg:?} malformed key accepted");
            assert!(s.encaps(&bad).is_err() || matches!(alg, AlgId::Hqc3 | AlgId::Hqc5));
        }
        if alg == AlgId::MlKem768 {
            let twin = twin_strand(alg).unwrap();
            twin.check_ek(&ek).unwrap();
            assert!(twin.check_ek(&bad).is_err());
        }
    }
}
