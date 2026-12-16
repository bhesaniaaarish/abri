// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Tests that call the extern functions the way a C caller does.

use std::ffi::{c_char, c_int, CStr};
use std::ptr;

use abri_ffi::*;

const EMPTY: abri_buffer = abri_buffer {
    ptr: ptr::null_mut(),
    len: 0,
};

fn is_bad(rc: c_int) -> bool {
    rc == ABRI_ERR_FORMAT || rc == ABRI_ERR_CRYPTO
}

fn msg() -> String {
    // SAFETY: the library returns a valid NUL-terminated string.
    unsafe { CStr::from_ptr(abri_last_error_message()) }
        .to_string_lossy()
        .into_owned()
}

fn take(b: &mut abri_buffer) -> Vec<u8> {
    let v = if b.ptr.is_null() {
        Vec::new()
    } else {
        // SAFETY: the buffer was filled by the library and is not freed yet.
        unsafe { std::slice::from_raw_parts(b.ptr, b.len) }.to_vec()
    };
    // SAFETY: the buffer came from the library.
    unsafe { abri_buffer_free(b) };
    assert!(b.ptr.is_null() && b.len == 0);
    v
}

fn engine() -> *mut abri_engine {
    let mut e = ptr::null_mut();
    // SAFETY: valid out pointer.
    assert_eq!(unsafe { abri_engine_new(&mut e) }, ABRI_OK);
    e
}

fn identity(profile: c_int, id: &[u8]) -> *mut abri_identity {
    let mut h = ptr::null_mut();
    // SAFETY: valid pointers and lengths.
    assert_eq!(
        unsafe { abri_identity_generate(profile, id.as_ptr(), id.len(), &mut h) },
        ABRI_OK
    );
    h
}

/// One engine with the default policy for the calls that only need one, created once.
fn test_engine() -> *const abri_engine {
    static E: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *E.get_or_init(|| engine() as usize) as *const abri_engine
}

fn public(h: *const abri_identity) -> Vec<u8> {
    let mut b = EMPTY;
    // SAFETY: valid handle and buffer.
    assert_eq!(
        unsafe { abri_identity_public(test_engine(), h, &mut b) },
        ABRI_OK
    );
    take(&mut b)
}

fn new_secret() -> Vec<u8> {
    let mut b = EMPTY;
    // SAFETY: valid buffer.
    assert_eq!(unsafe { abri_secret_generate(&mut b) }, ABRI_OK);
    take(&mut b)
}

fn attach(bundle: &[u8], secret: &[u8]) -> Vec<u8> {
    let mut b = EMPTY;
    // SAFETY: valid pointers and lengths.
    let rc = unsafe {
        abri_peer_attach_secret(
            bundle.as_ptr(),
            bundle.len(),
            secret.as_ptr(),
            secret.len(),
            &mut b,
        )
    };
    assert_eq!(rc, ABRI_OK, "{}", msg());
    take(&mut b)
}

fn seal(
    e: *const abri_engine,
    peer: &[u8],
    intent: &str,
    data: &[u8],
    aad: &[u8],
) -> (c_int, Vec<u8>) {
    let slice = abri_slice {
        ptr: peer.as_ptr(),
        len: peer.len(),
    };
    let intent = std::ffi::CString::new(intent).unwrap();
    let mut out = EMPTY;
    // SAFETY: valid pointers and lengths.
    let rc = unsafe {
        abri_seal(
            e,
            &slice,
            1,
            intent.as_ptr(),
            data.as_ptr(),
            data.len(),
            aad.as_ptr(),
            aad.len(),
            &mut out,
        )
    };
    (rc, take(&mut out))
}

fn open(
    e: *const abri_engine,
    id: *const abri_identity,
    env: &[u8],
    aad: &[u8],
    intents: &str,
    flags: c_int,
) -> (c_int, Vec<u8>) {
    let intents = std::ffi::CString::new(intents).unwrap();
    let mut out = EMPTY;
    // SAFETY: valid pointers and lengths.
    let rc = unsafe {
        abri_open(
            e,
            id,
            env.as_ptr(),
            env.len(),
            aad.as_ptr(),
            aad.len(),
            intents.as_ptr(),
            flags,
            &mut out,
        )
    };
    (rc, take(&mut out))
}

#[test]
fn version_and_empty_error() {
    // SAFETY: static string.
    let v = unsafe { CStr::from_ptr(abri_version()) }.to_str().unwrap();
    assert_eq!(v, env!("CARGO_PKG_VERSION"));
    let e = engine();
    assert_eq!(msg(), "");
    // SAFETY: handle from the library.
    unsafe { abri_engine_free(e) };
}

#[test]
fn round_trip_every_profile_with_tamper_rejection() {
    let e = engine();
    for (profile, intent, name) in [
        (ABRI_PROFILE_COMPACT, "compact", "bank-c"),
        (ABRI_PROFILE_DEFAULT, "default", "bank-d"),
        (ABRI_PROFILE_MAXIMUM, "maximum", "bank-m"),
    ] {
        let id = identity(profile, name.as_bytes());
        let secret = new_secret();
        assert_eq!(secret.len(), ABRI_SECRET_LEN);
        // SAFETY: valid handle and secret bytes.
        assert_eq!(
            unsafe {
                abri_identity_install_secret(
                    id,
                    c"peer".as_ptr(),
                    secret.as_ptr(),
                    secret.len(),
                    0,
                    ptr::null(),
                    0,
                )
            },
            ABRI_OK
        );
        let peer = attach(&public(id), &secret);
        let data: Vec<u8> = (0..2500u32).map(|i| (i % 253) as u8).collect();
        let (rc, env) = seal(e, &peer, intent, &data, b"row-9");
        assert_eq!(rc, ABRI_OK, "{}", msg());
        let (rc, plain) = open(e, id, &env, b"row-9", intent, 0);
        assert_eq!(rc, ABRI_OK, "{}", msg());
        assert_eq!(plain, data);
        // The receiver accepts only the intents it names; a list may name several.
        assert_eq!(
            open(e, id, &env, b"row-9", "payment-notice", 0).0,
            ABRI_ERR_CRYPTO
        );
        assert_eq!(
            open(
                e,
                id,
                &env,
                b"row-9",
                &format!("payment-notice, {intent}"),
                0
            )
            .1,
            data
        );
        assert_eq!(open(e, id, &env, b"row-9", " , ", 0).0, ABRI_ERR_ARGUMENT);
        assert_eq!(open(e, id, &env, b"row-9", intent, 4).0, ABRI_ERR_ARGUMENT);
        // Wrong associated data and flipped bytes are refused.
        assert!(open(e, id, &env, b"row-8", intent, 0).0 < 0);
        for pos in [
            0,
            4,
            env.len() / 3,
            env.len() / 2,
            env.len() - 30,
            env.len() - 1,
        ] {
            let mut bad = env.clone();
            bad[pos] ^= 1;
            let (rc, out) = open(e, id, &bad, b"row-9", intent, 0);
            assert!(rc < 0 && out.is_empty(), "{intent} flip at {pos}");
            assert!(
                [ABRI_ERR_CRYPTO, ABRI_ERR_FORMAT, ABRI_ERR_POLICY].contains(&rc),
                "{rc}"
            );
        }
        // Identity bytes round trip: a restored identity opens the same envelope.
        let mut sb = EMPTY;
        // SAFETY: valid handle and buffer.
        assert_eq!(unsafe { abri_identity_to_bytes(id, &mut sb) }, ABRI_OK);
        let saved = take(&mut sb);
        let mut back = ptr::null_mut();
        // SAFETY: valid bytes and slot.
        assert_eq!(
            unsafe { abri_identity_from_bytes(saved.as_ptr(), saved.len(), &mut back) },
            ABRI_OK
        );
        assert_eq!(open(e, back, &env, b"row-9", intent, 0).1, data);
        // SAFETY: handles from the library, freed once.
        unsafe {
            abri_identity_free(back);
            abri_identity_free(id);
        }
    }
    // SAFETY: handle from the library.
    unsafe { abri_engine_free(e) };
}

#[test]
fn secret_strand_is_mandatory_and_policy_errors_are_reported() {
    let e = engine();
    let id = identity(ABRI_PROFILE_DEFAULT, b"bank");
    let (rc, out) = seal(e, &public(id), "default", b"x", b"");
    assert_eq!(rc, ABRI_ERR_POLICY);
    assert!(out.is_empty());
    assert!(!msg().is_empty());
    let (rc, _) = seal(e, &public(id), "no-such-intent", b"x", b"");
    assert_eq!(rc, ABRI_ERR_POLICY);
    // SAFETY: handles from the library.
    unsafe {
        abri_identity_free(id);
        abri_engine_free(e);
    }
}

#[test]
fn rewrap_through_a_switch() {
    let e = engine();
    let switch = identity(ABRI_PROFILE_COMPACT, b"switch");
    let bank = identity(ABRI_PROFILE_COMPACT, b"bank");
    let (rc, hop1) = seal(e, &public(switch), "payment-notice", b"482913", b"");
    assert_eq!(rc, ABRI_OK, "{}", msg());
    let fc = ABRI_OPEN_ALLOW_FIRST_CONTACT;
    assert!(open(e, bank, &hop1, b"", "payment-notice", fc).0 < 0);
    let next = public(bank);
    let slice = abri_slice {
        ptr: next.as_ptr(),
        len: next.len(),
    };
    let intent = c"payment-notice";
    let mut out = EMPTY;
    // First contact must be allowed explicitly, also for a re-wrap.
    // SAFETY: valid pointers and lengths.
    let rc = unsafe {
        abri_rewrap(
            e,
            switch,
            hop1.as_ptr(),
            hop1.len(),
            intent.as_ptr(),
            0,
            &slice,
            1,
            &mut out,
        )
    };
    assert_eq!(rc, ABRI_ERR_CRYPTO);
    // SAFETY: valid pointers and lengths.
    let rc = unsafe {
        abri_rewrap(
            e,
            switch,
            hop1.as_ptr(),
            hop1.len(),
            intent.as_ptr(),
            fc,
            &slice,
            1,
            &mut out,
        )
    };
    assert_eq!(rc, ABRI_OK, "{}", msg());
    let hop2 = take(&mut out);
    assert_eq!(open(e, bank, &hop2, b"", "payment-notice", fc).1, b"482913");
    assert!(open(e, bank, &hop2, b"", "payment-notice", 0).0 < 0);
    assert!(open(e, switch, &hop2, b"", "payment-notice", fc).0 < 0);
    // SAFETY: handles from the library.
    unsafe {
        abri_identity_free(switch);
        abri_identity_free(bank);
        abri_engine_free(e);
    }
}

#[test]
fn password_store_round_trip() {
    let e = engine();
    let vault = identity(ABRI_PROFILE_MAXIMUM, b"vault");
    let secret = new_secret();
    // SAFETY: valid handle and secret.
    assert_eq!(
        unsafe {
            abri_identity_install_secret(
                vault,
                c"peer".as_ptr(),
                secret.as_ptr(),
                secret.len(),
                0,
                ptr::null(),
                0,
            )
        },
        ABRI_OK
    );
    let protector = attach(&public(vault), &secret);
    let mut store = ptr::null_mut();
    let mut sealed = EMPTY;
    // SAFETY: valid pointers.
    let rc = unsafe {
        abri_password_store_create(
            e,
            protector.as_ptr(),
            protector.len(),
            ABRI_PASSWORD_DEFAULT,
            &mut store,
            &mut sealed,
        )
    };
    assert_eq!(rc, ABRI_OK, "{}", msg());
    // Light parameters are refused for a new store.
    let mut weak = ptr::null_mut();
    let mut weak_sealed = EMPTY;
    // SAFETY: valid pointers.
    let rc = unsafe {
        abri_password_store_create(
            e,
            protector.as_ptr(),
            protector.len(),
            ABRI_PASSWORD_LIGHT,
            &mut weak,
            &mut weak_sealed,
        )
    };
    assert!(rc < 0 && weak.is_null());
    let sealed = take(&mut sealed);
    let pw = b"correct horse";
    let mut hb = EMPTY;
    // SAFETY: valid pointers.
    assert_eq!(
        unsafe { abri_password_hash(store, pw.as_ptr(), pw.len(), &mut hb) },
        ABRI_OK
    );
    let hash = take(&mut hb);
    assert!(hash.starts_with(b"$argon2id$"));
    let check = |s: *const abri_password_store, pw: &[u8]| {
        let (mut m, mut r) = (-1, -1);
        // SAFETY: valid pointers.
        let rc = unsafe {
            abri_password_verify(
                s,
                pw.as_ptr(),
                pw.len(),
                hash.as_ptr(),
                hash.len(),
                &mut m,
                &mut r,
            )
        };
        assert_eq!(rc, ABRI_OK, "{}", msg());
        // Default parameters meet the minimum: no rehash requested.
        assert_eq!(r, 0);
        m
    };
    assert_eq!(check(store, pw), 1);
    assert_eq!(check(store, b"wrong horse"), 0);
    let mut again = ptr::null_mut();
    // SAFETY: valid pointers.
    let rc = unsafe {
        abri_password_store_load(
            e,
            vault,
            sealed.as_ptr(),
            sealed.len(),
            ABRI_PASSWORD_DEFAULT,
            &mut again,
        )
    };
    assert_eq!(rc, ABRI_OK, "{}", msg());
    assert_eq!(check(again, pw), 1);
    let thief = identity(ABRI_PROFILE_MAXIMUM, b"thief");
    let mut none = ptr::null_mut();
    // SAFETY: valid pointers.
    let rc = unsafe {
        abri_password_store_load(
            e,
            thief,
            sealed.as_ptr(),
            sealed.len(),
            ABRI_PASSWORD_DEFAULT,
            &mut none,
        )
    };
    assert!(rc < 0 && none.is_null());
    // SAFETY: handles from the library, freed once.
    unsafe {
        abri_password_store_free(store);
        abri_password_store_free(again);
        abri_password_store_free(ptr::null_mut());
        abri_identity_free(thief);
        abri_identity_free(vault);
        abri_engine_free(e);
    }
}

#[test]
fn null_pointers_and_bad_lengths() {
    let e = engine();
    let id = identity(ABRI_PROFILE_COMPACT, b"bank");
    let pubb = public(id);
    let peer = abri_slice {
        ptr: pubb.as_ptr(),
        len: pubb.len(),
    };
    let intent = c"compact";
    let mut out = EMPTY;
    // SAFETY (whole block): every call passes null or short inputs on purpose; the library checks.
    unsafe {
        assert_eq!(abri_engine_new(ptr::null_mut()), ABRI_ERR_NULL);
        assert!(!msg().is_empty());
        assert_eq!(
            abri_identity_generate(0, ptr::null(), 4, &mut ptr::null_mut()),
            ABRI_ERR_NULL
        );
        assert_eq!(
            abri_identity_generate(0, b"x".as_ptr(), 0, &mut ptr::null_mut()),
            ABRI_ERR_ARGUMENT
        );
        assert_eq!(
            abri_identity_generate(9, b"x".as_ptr(), 1, &mut ptr::null_mut()),
            ABRI_ERR_ARGUMENT
        );
        assert_eq!(
            abri_identity_generate(0, b"x".as_ptr(), usize::MAX, &mut ptr::null_mut()),
            ABRI_ERR_LENGTH
        );
        assert_eq!(
            abri_identity_generate(0, b"x".as_ptr(), 1, ptr::null_mut()),
            ABRI_ERR_NULL
        );
        assert_eq!(
            abri_identity_public(test_engine(), ptr::null(), &mut out),
            ABRI_ERR_NULL
        );
        assert_eq!(
            abri_identity_public(test_engine(), id, ptr::null_mut()),
            ABRI_ERR_NULL
        );
        assert_eq!(abri_secret_generate(ptr::null_mut()), ABRI_ERR_NULL);
        assert_eq!(
            abri_identity_install_secret(
                ptr::null_mut(),
                c"p".as_ptr(),
                b"x".as_ptr(),
                1,
                0,
                ptr::null(),
                0
            ),
            ABRI_ERR_NULL
        );
        assert_eq!(
            abri_identity_install_secret(
                id,
                c"p".as_ptr(),
                b"short".as_ptr(),
                5,
                0,
                ptr::null(),
                0
            ),
            ABRI_ERR_FORMAT
        );
        assert_eq!(
            abri_identity_from_bytes(b"short".as_ptr(), 5, &mut ptr::null_mut()),
            ABRI_ERR_FORMAT
        );
        assert_eq!(
            abri_identity_from_bytes(ptr::null(), 0, &mut ptr::null_mut()),
            ABRI_ERR_NULL
        );
        // abri_seal
        let seal = |engine, peers, count, intent: *const c_char, pt: *const u8, ptl, out| {
            abri_seal(engine, peers, count, intent, pt, ptl, ptr::null(), 0, out)
        };
        assert_eq!(
            seal(
                ptr::null(),
                &peer,
                1,
                intent.as_ptr(),
                b"a".as_ptr(),
                1,
                &mut out
            ),
            ABRI_ERR_NULL
        );
        assert_eq!(
            seal(
                e,
                ptr::null(),
                1,
                intent.as_ptr(),
                b"a".as_ptr(),
                1,
                &mut out
            ),
            ABRI_ERR_NULL
        );
        assert_eq!(
            seal(e, &peer, 0, intent.as_ptr(), b"a".as_ptr(), 1, &mut out),
            ABRI_ERR_ARGUMENT
        );
        assert_eq!(
            seal(e, &peer, 5000, intent.as_ptr(), b"a".as_ptr(), 1, &mut out),
            ABRI_ERR_LENGTH
        );
        assert_eq!(
            seal(e, &peer, 1, ptr::null(), b"a".as_ptr(), 1, &mut out),
            ABRI_ERR_NULL
        );
        assert_eq!(
            seal(e, &peer, 1, intent.as_ptr(), ptr::null(), 1, &mut out),
            ABRI_ERR_NULL
        );
        assert_eq!(
            seal(
                e,
                &peer,
                1,
                intent.as_ptr(),
                b"a".as_ptr(),
                1,
                ptr::null_mut()
            ),
            ABRI_ERR_NULL
        );
        let bad_peer = abri_slice {
            ptr: pubb.as_ptr(),
            len: pubb.len() - 1,
        };
        assert!(is_bad(seal(
            e,
            &bad_peer,
            1,
            intent.as_ptr(),
            b"a".as_ptr(),
            1,
            &mut out
        )));
        let null_peer = abri_slice {
            ptr: ptr::null(),
            len: 5,
        };
        assert_eq!(
            seal(
                e,
                &null_peer,
                1,
                intent.as_ptr(),
                b"a".as_ptr(),
                1,
                &mut out
            ),
            ABRI_ERR_NULL
        );
        // An empty plaintext with a null pointer is allowed.
        assert_eq!(
            seal(e, &peer, 1, intent.as_ptr(), ptr::null(), 0, &mut out),
            ABRI_OK
        );
        let env = take(&mut out);
        // abri_open: short, empty and null inputs.
        assert!(is_bad(abri_open(
            e,
            id,
            env.as_ptr(),
            env.len() - 1,
            ptr::null(),
            0,
            intent.as_ptr(),
            1,
            &mut out
        )));
        assert!(is_bad(abri_open(
            e,
            id,
            env.as_ptr(),
            0,
            ptr::null(),
            0,
            intent.as_ptr(),
            1,
            &mut out
        )));
        assert_eq!(
            abri_open(
                e,
                id,
                ptr::null(),
                10,
                ptr::null(),
                0,
                intent.as_ptr(),
                1,
                &mut out
            ),
            ABRI_ERR_NULL
        );
        assert!(is_bad(abri_open(
            e,
            id,
            env.as_ptr(),
            1,
            ptr::null(),
            0,
            intent.as_ptr(),
            1,
            &mut out
        )));
        assert_eq!(
            abri_open(
                e,
                id,
                env.as_ptr(),
                env.len(),
                ptr::null(),
                3,
                intent.as_ptr(),
                1,
                &mut out
            ),
            ABRI_ERR_NULL
        );
        assert_eq!(
            abri_open(
                e,
                id,
                env.as_ptr(),
                env.len(),
                ptr::null(),
                0,
                ptr::null(),
                1,
                &mut out
            ),
            ABRI_ERR_NULL
        );
        assert!(out.ptr.is_null() && out.len == 0);
        assert_eq!(
            abri_open(
                e,
                id,
                env.as_ptr(),
                env.len(),
                ptr::null(),
                0,
                intent.as_ptr(),
                1,
                &mut out
            ),
            ABRI_OK
        );
        assert_eq!(take(&mut out), Vec::<u8>::new());
        // Password functions.
        assert_eq!(
            abri_password_hash(ptr::null(), b"x".as_ptr(), 1, &mut out),
            ABRI_ERR_NULL
        );
        assert_eq!(
            abri_password_verify(
                ptr::null(),
                b"x".as_ptr(),
                1,
                b"h".as_ptr(),
                1,
                &mut 0,
                ptr::null_mut()
            ),
            ABRI_ERR_NULL
        );
        assert_eq!(
            abri_password_verify(
                ptr::null(),
                b"x".as_ptr(),
                1,
                b"h".as_ptr(),
                1,
                ptr::null_mut(),
                ptr::null_mut()
            ),
            ABRI_ERR_NULL
        );
        // Freeing null is harmless; so is freeing an empty buffer twice.
        abri_buffer_free(ptr::null_mut());
        abri_identity_free(ptr::null_mut());
        abri_engine_free(ptr::null_mut());
        abri_buffer_free(&mut out);
        abri_buffer_free(&mut out);
        abri_identity_free(id);
        abri_engine_free(e);
    }
}

#[test]
fn buffers_are_zeroized_and_layout_matches_c() {
    assert_eq!(
        std::mem::size_of::<abri_buffer>(),
        2 * std::mem::size_of::<usize>()
    );
    assert_eq!(
        std::mem::size_of::<abri_slice>(),
        2 * std::mem::size_of::<usize>()
    );
    let mut b = EMPTY;
    // SAFETY: valid buffer.
    assert_eq!(unsafe { abri_secret_generate(&mut b) }, ABRI_OK);
    assert_eq!(b.len, 152);
    // SAFETY: the buffer is filled and live; freeing resets it.
    unsafe { abri_buffer_free(&mut b) };
    assert!(b.ptr.is_null() && b.len == 0);
}

fn source(path: &str) -> String {
    std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).unwrap()
}

#[test]
fn header_matches_the_library() {
    let header = source("include/abri.h");
    let lib = source("src/lib.rs");
    // Every function in the header is exported by the library, and the other way round.
    let mut declared = Vec::new();
    for line in header.lines() {
        let l = line.trim_start();
        if l.starts_with("/*") || l.starts_with('*') || l.starts_with('#') {
            continue;
        }
        if let Some(i) = l.find("abri_") {
            let rest = &l[i..];
            if let Some(end) = rest.find('(') {
                let name = &rest[..end];
                if name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && !l.contains("typedef")
                {
                    declared.push(name.to_string());
                }
            }
        }
    }
    assert!(declared.len() >= 32, "{declared:?}");
    for name in &declared {
        assert!(
            lib.contains(&format!("fn {name}(")),
            "{name} is not exported"
        );
    }
    let exported = lib.matches("#[no_mangle]").count();
    assert_eq!(
        declared.len(),
        exported,
        "header and library differ: {declared:?}"
    );
    // Status codes and constants agree.
    for (name, value) in [
        ("ABRI_OK", ABRI_OK),
        ("ABRI_ERR_NULL", ABRI_ERR_NULL),
        ("ABRI_ERR_LENGTH", ABRI_ERR_LENGTH),
        ("ABRI_ERR_ARGUMENT", ABRI_ERR_ARGUMENT),
        ("ABRI_ERR_FORMAT", ABRI_ERR_FORMAT),
        ("ABRI_ERR_CRYPTO", ABRI_ERR_CRYPTO),
        ("ABRI_ERR_POLICY", ABRI_ERR_POLICY),
        ("ABRI_ERR_PANIC", ABRI_ERR_PANIC),
        ("ABRI_ERR_INTERNAL", ABRI_ERR_INTERNAL),
        ("ABRI_ERR_IO", ABRI_ERR_IO),
        ("ABRI_ERR_BUFFER", ABRI_ERR_BUFFER),
        ("ABRI_ERR_REPLAY", ABRI_ERR_REPLAY),
        ("ABRI_OPEN_REPORT_REPLAY", ABRI_OPEN_REPORT_REPLAY),
        ("ABRI_ERR_ROLLBACK", ABRI_ERR_ROLLBACK),
        ("ABRI_PROFILE_COMPACT", ABRI_PROFILE_COMPACT),
        ("ABRI_PROFILE_DEFAULT", ABRI_PROFILE_DEFAULT),
        ("ABRI_PROFILE_MAXIMUM", ABRI_PROFILE_MAXIMUM),
        ("ABRI_PASSWORD_DEFAULT", ABRI_PASSWORD_DEFAULT),
        ("ABRI_PASSWORD_LIGHT", ABRI_PASSWORD_LIGHT),
        (
            "ABRI_OPEN_ALLOW_FIRST_CONTACT",
            ABRI_OPEN_ALLOW_FIRST_CONTACT,
        ),
        ("ABRI_SECRET_LEN", ABRI_SECRET_LEN as c_int),
        ("ABRI_CHECK_VALUE_LEN", ABRI_CHECK_VALUE_LEN as c_int),
        ("ABRI_INSTALL_REPLACE", ABRI_INSTALL_REPLACE),
        ("ABRI_OPENED_TEXT_LEN", ABRI_OPENED_TEXT_LEN as c_int),
        (
            "ABRI_SIGNER_FINGERPRINT_LEN",
            ABRI_SIGNER_FINGERPRINT_LEN as c_int,
        ),
    ] {
        let line = header
            .lines()
            .find(|l| l.starts_with(&format!("#define {name} ")))
            .unwrap_or_else(|| panic!("{name} missing in the header"));
        let v: i32 = line
            .rsplit(' ')
            .next()
            .unwrap()
            .trim_matches(|c| c == '(' || c == ')')
            .parse()
            .unwrap();
        assert_eq!(v, value, "{name}");
    }
    assert!(header.contains("#ifndef ABRI_H") && header.contains("extern \"C\""));
}

#[test]
fn files_have_license_header_and_no_dashes() {
    for path in [
        "src/lib.rs",
        "include/abri.h",
        "examples/c/seal_open.c",
        "tests/ffi.rs",
        "tests/c_example.rs",
    ] {
        let text = source(path);
        let first: Vec<&str> = text.lines().take(2).collect();
        assert!(
            first[0].contains("SPDX-License-Identifier: Apache-2.0"),
            "{path}"
        );
        assert!(
            first[1].contains("Copyright 2026 Aarish Bhesania"),
            "{path}"
        );
        assert!(
            !text.contains('\u{2014}') && !text.contains('\u{2013}'),
            "{path}"
        );
    }
}

fn slices(items: &[&[u8]]) -> Vec<abri_slice> {
    items
        .iter()
        .map(|b| abri_slice {
            ptr: b.as_ptr(),
            len: b.len(),
        })
        .collect()
}

fn seal_signed(
    e: *const abri_engine,
    sender: *const abri_identity,
    peer: &[u8],
    intent: &str,
    data: &[u8],
) -> (c_int, Vec<u8>) {
    let peers = slices(&[peer]);
    let intent = std::ffi::CString::new(intent).unwrap();
    let mut out = EMPTY;
    // SAFETY: valid pointers and lengths.
    let rc = unsafe {
        abri_seal_signed(
            e,
            sender,
            peers.as_ptr(),
            1,
            intent.as_ptr(),
            data.as_ptr(),
            data.len(),
            ptr::null(),
            0,
            &mut out,
        )
    };
    (rc, take(&mut out))
}

fn open_signed(
    e: *const abri_engine,
    id: *const abri_identity,
    env: &[u8],
    intents: &str,
    signers: &[&[u8]],
) -> (c_int, Vec<u8>, Vec<u8>) {
    let list = slices(signers);
    let intents = std::ffi::CString::new(intents).unwrap();
    let mut out = EMPTY;
    let mut signer = EMPTY;
    // SAFETY: valid pointers and lengths; an empty list passes a dangling but unused pointer.
    let rc = unsafe {
        abri_open_signed(
            e,
            id,
            env.as_ptr(),
            env.len(),
            ptr::null(),
            0,
            intents.as_ptr(),
            0,
            if list.is_empty() {
                ptr::null()
            } else {
                list.as_ptr()
            },
            list.len(),
            &mut out,
            &mut signer,
        )
    };
    (rc, take(&mut out), take(&mut signer))
}

fn authority_key(profile: c_int) -> Vec<u8> {
    let mut b = EMPTY;
    // SAFETY: valid buffer.
    let rc = unsafe { abri_authority_generate(profile, &mut b) };
    assert_eq!(rc, ABRI_OK, "{}", msg());
    take(&mut b)
}

fn authority_public(key: &[u8]) -> (c_int, Vec<u8>) {
    let mut b = EMPTY;
    // SAFETY: valid pointers and lengths.
    let rc = unsafe { abri_authority_public(key.as_ptr(), key.len(), &mut b) };
    (rc, take(&mut b))
}

/// A Compact recipient with a relationship secret, and the sender's attached bundle of it.
fn linked(id: &[u8]) -> (*mut abri_identity, Vec<u8>) {
    let h = identity(ABRI_PROFILE_COMPACT, id);
    let secret = new_secret();
    // SAFETY: valid handle, pointer and length.
    assert_eq!(
        unsafe {
            abri_identity_install_secret(
                h,
                c"peer".as_ptr(),
                secret.as_ptr(),
                secret.len(),
                0,
                ptr::null(),
                0,
            )
        },
        ABRI_OK
    );
    let peer = attach(&public(h), &secret);
    (h, peer)
}

#[test]
fn signed_seal_and_signer_checked_open() {
    let e = engine();
    let (bank, peer) = linked(b"bank");
    let payer = identity(ABRI_PROFILE_COMPACT, b"payer");
    let payer_bundle = public(payer);
    let other = identity(ABRI_PROFILE_COMPACT, b"other");
    let other_bundle = public(other);

    let (rc, env) = seal_signed(e, payer, &peer, "payment-notice", b"123456");
    assert_eq!(rc, ABRI_OK, "{}", msg());
    let (rc, pt, fp) = open_signed(
        e,
        bank,
        &env,
        "payment-notice",
        &[&other_bundle, &payer_bundle],
    );
    assert_eq!(rc, ABRI_OK, "{}", msg());
    assert_eq!(pt, b"123456");
    assert_eq!(fp.len(), ABRI_SIGNER_FINGERPRINT_LEN);
    // The signer is checked: another signer, or an unsigned envelope, is refused.
    let (rc, pt, fp) = open_signed(e, bank, &env, "payment-notice", &[&other_bundle]);
    assert_eq!(rc, ABRI_ERR_CRYPTO);
    assert!(pt.is_empty() && fp.is_empty());
    let (rc, unsigned) = seal(e, &peer, "payment-notice", b"1", b"");
    assert_eq!(rc, ABRI_OK);
    let (rc, _, _) = open_signed(e, bank, &unsigned, "payment-notice", &[&payer_bundle]);
    assert_eq!(rc, ABRI_ERR_CRYPTO);
    // A tampered signed envelope is refused.
    let mut bad = env.clone();
    let n = bad.len();
    bad[n - 20] ^= 1;
    let (rc, _, _) = open_signed(e, bank, &bad, "payment-notice", &[&payer_bundle]);
    assert!(is_bad(rc));
    // Argument errors keep their codes.
    let (rc, _, _) = open_signed(e, bank, &env, "payment-notice", &[]);
    assert_eq!(rc, ABRI_ERR_ARGUMENT);
    let (rc, _, _) = open_signed(e, bank, &env, "payment-notice", &[b"garbage"]);
    assert!(is_bad(rc));
    let (rc, _) = seal_signed(e, ptr::null(), &peer, "payment-notice", b"1");
    assert_eq!(rc, ABRI_ERR_NULL);
    // SAFETY: handles from the library, freed once.
    unsafe {
        abri_identity_free(bank);
        abri_identity_free(payer);
        abri_identity_free(other);
        abri_engine_free(e);
    }
}

#[test]
fn authority_keys_sign_seals_and_endorsements() {
    let e = engine();
    let (bank, peer) = linked(b"bank");
    let key = authority_key(ABRI_PROFILE_COMPACT);
    assert_eq!(&key[..8], b"ABRIAUK1");
    let (rc, public_key) = authority_public(&key);
    assert_eq!(rc, ABRI_OK);
    assert_eq!(&public_key[..8], b"ABRIAUP1");
    let other_public = authority_public(&authority_key(ABRI_PROFILE_COMPACT)).1;

    let peers = slices(&[&peer]);
    let intent = std::ffi::CString::new("payment-notice").unwrap();
    let mut out = EMPTY;
    // SAFETY: valid pointers and lengths.
    let rc = unsafe {
        abri_seal_authority_signed(
            e,
            key.as_ptr(),
            key.len(),
            peers.as_ptr(),
            1,
            intent.as_ptr(),
            b"9".as_ptr(),
            1,
            ptr::null(),
            0,
            &mut out,
        )
    };
    assert_eq!(rc, ABRI_OK, "{}", msg());
    let env = take(&mut out);
    let (rc, pt, fp) = open_signed(e, bank, &env, "payment-notice", &[&public_key]);
    assert_eq!(rc, ABRI_OK, "{}", msg());
    assert_eq!((pt.as_slice(), fp.len()), (&b"9"[..], 64));
    let (rc, _, _) = open_signed(e, bank, &env, "payment-notice", &[&other_public]);
    assert_eq!(rc, ABRI_ERR_CRYPTO);

    // Endorsements: authority and operational, each checked against its signer.
    let switch = identity(ABRI_PROFILE_COMPACT, b"switch");
    let switch_bundle = public(switch);
    let verify = |signer: &[u8], endorsed: &[u8]| {
        let mut out = EMPTY;
        // SAFETY: valid pointers and lengths.
        let rc = unsafe {
            abri_verify_endorsed(
                e,
                signer.as_ptr(),
                signer.len(),
                endorsed.as_ptr(),
                endorsed.len(),
                &mut out,
            )
        };
        (rc, take(&mut out))
    };
    let mut out = EMPTY;
    // SAFETY: valid pointers and lengths.
    let rc = unsafe {
        abri_endorse_authority(
            test_engine(),
            key.as_ptr(),
            key.len(),
            env.as_ptr(),
            env.len(),
            &mut out,
        )
    };
    assert_eq!(rc, ABRI_OK);
    let by_authority = take(&mut out);
    assert_eq!(verify(&public_key, &by_authority), (ABRI_OK, env.clone()));
    assert_eq!(verify(&other_public, &by_authority).0, ABRI_ERR_CRYPTO);
    // SAFETY: valid pointers and lengths.
    let rc = unsafe { abri_endorse(test_engine(), switch, env.as_ptr(), env.len(), &mut out) };
    assert_eq!(rc, ABRI_OK);
    let by_switch = take(&mut out);
    assert_eq!(verify(&switch_bundle, &by_switch), (ABRI_OK, env.clone()));
    let mut tampered = by_switch.clone();
    let n = tampered.len();
    tampered[n - 5] ^= 1;
    assert!(is_bad(verify(&switch_bundle, &tampered).0));
    assert!(is_bad(verify(&public_key, &by_switch).0));

    // Malformed keys and arguments.
    assert_eq!(authority_public(b"ABRIAUK1short").0, ABRI_ERR_FORMAT);
    assert_eq!(authority_public(&key[8..]).0, ABRI_ERR_FORMAT);
    let mut b = EMPTY;
    // SAFETY: valid buffer.
    assert_eq!(
        unsafe { abri_authority_generate(7, &mut b) },
        ABRI_ERR_ARGUMENT
    );
    assert!(b.ptr.is_null());
    // SAFETY: handles from the library, freed once.
    unsafe {
        abri_identity_free(bank);
        abri_identity_free(switch);
        abri_engine_free(e);
    }
}

/// Through the C ABI: a second install under an installed relationship identifier
/// is refused; a replacement needs the flag and the installed secret's check value.
#[test]
fn install_refuses_an_installed_relationship_and_replaces_only_with_its_check_value() {
    let id = identity(ABRI_PROFILE_COMPACT, b"bank");
    let secret = new_secret();
    // SAFETY: valid handle, label and secret for every call below.
    unsafe {
        assert_eq!(
            abri_identity_install_secret(
                id,
                c"payer-a".as_ptr(),
                secret.as_ptr(),
                secret.len(),
                0,
                ptr::null(),
                0
            ),
            ABRI_OK
        );
        assert_eq!(
            abri_identity_install_secret(
                id,
                c"payer-b".as_ptr(),
                secret.as_ptr(),
                secret.len(),
                0,
                ptr::null(),
                0
            ),
            ABRI_ERR_POLICY,
            "{}",
            msg()
        );
        let mut kcv = [0u8; ABRI_CHECK_VALUE_LEN];
        assert_eq!(
            abri_secret_check_value(secret.as_ptr(), secret.len(), kcv.as_mut_ptr(), kcv.len()),
            ABRI_OK
        );
        let wrong = [0u8; ABRI_CHECK_VALUE_LEN];
        assert_eq!(
            abri_identity_install_secret(
                id,
                c"payer-a".as_ptr(),
                secret.as_ptr(),
                secret.len(),
                ABRI_INSTALL_REPLACE,
                wrong.as_ptr(),
                wrong.len()
            ),
            ABRI_ERR_CRYPTO
        );
        // The label is bound to the relationship: another label is refused even with the value.
        assert_eq!(
            abri_identity_install_secret(
                id,
                c"payer-b".as_ptr(),
                secret.as_ptr(),
                secret.len(),
                ABRI_INSTALL_REPLACE,
                kcv.as_ptr(),
                kcv.len()
            ),
            ABRI_ERR_ARGUMENT
        );
        assert_eq!(
            abri_identity_install_secret(
                id,
                c"payer-a".as_ptr(),
                secret.as_ptr(),
                secret.len(),
                ABRI_INSTALL_REPLACE,
                kcv.as_ptr(),
                kcv.len()
            ),
            ABRI_OK
        );
        assert_eq!(
            abri_identity_install_secret(
                id,
                c"payer-a".as_ptr(),
                secret.as_ptr(),
                secret.len(),
                0,
                kcv.as_ptr(),
                kcv.len()
            ),
            ABRI_ERR_ARGUMENT
        );
        abri_identity_free(id);
    }
}

fn c_text(field: &[c_char]) -> String {
    // SAFETY: the library writes a NUL-terminated string into the field.
    unsafe { CStr::from_ptr(field.as_ptr()) }
        .to_string_lossy()
        .into_owned()
}

/// abri_open_ex reports the opened context, so a C receiver that allows first
/// contact tells it from relationship-authenticated data and knows which relationship it was.
#[test]
fn open_ex_reports_first_contact_relationship_peer_and_intent() {
    let engine = engine();
    let bank = identity(ABRI_PROFILE_COMPACT, b"bank");
    let secret = new_secret();
    // SAFETY: valid handles, strings and buffers for every call below.
    unsafe {
        assert_eq!(
            abri_identity_install_secret(
                bank,
                c"payer-app".as_ptr(),
                secret.as_ptr(),
                secret.len(),
                0,
                ptr::null(),
                0
            ),
            ABRI_OK
        );
        let plain_pub = public(bank);
        let attached = attach(&plain_pub, &secret);
        for (peer, provisioned) in [(&attached, true), (&plain_pub, false)] {
            let peers = [abri_slice {
                ptr: peer.as_ptr(),
                len: peer.len(),
            }];
            let mut env = EMPTY;
            assert_eq!(
                abri_seal(
                    engine,
                    peers.as_ptr(),
                    1,
                    c"payment-notice".as_ptr(),
                    b"482913".as_ptr(),
                    6,
                    ptr::null(),
                    0,
                    &mut env
                ),
                ABRI_OK,
                "{}",
                msg()
            );
            let env = take(&mut env);
            let mut out = EMPTY;
            let mut opened = std::mem::MaybeUninit::<abri_opened>::uninit();
            let rc = abri_open_ex(
                engine,
                bank,
                env.as_ptr(),
                env.len(),
                ptr::null(),
                0,
                c"payment-notice,compact".as_ptr(),
                ABRI_OPEN_ALLOW_FIRST_CONTACT,
                &mut out,
                opened.as_mut_ptr(),
            );
            assert_eq!(rc, ABRI_OK, "{}", msg());
            let o = opened.assume_init();
            assert_eq!(take(&mut out), b"482913");
            assert_eq!(c_text(&o.intent), "payment-notice");
            assert_eq!(o.profile, ABRI_PROFILE_COMPACT);
            assert_eq!(o.claimed_profile, ABRI_PROFILE_COMPACT);
            assert_eq!(o.has_signer, 0);
            assert_eq!(o.anchored, 0);
            if provisioned {
                assert_eq!((o.first_contact, o.has_relationship), (0, 1));
                assert_eq!(o.relationship[..], secret[..16]);
                assert_eq!(c_text(&o.peer), "payer-app");
            } else {
                assert_eq!((o.first_contact, o.has_relationship), (1, 0));
                assert_eq!(c_text(&o.peer), "");
                assert_eq!(o.relationship, [0u8; 16]);
            }
            // Without the flag, the first-contact envelope fails and the context stays zeroed.
            let mut opened = std::mem::MaybeUninit::<abri_opened>::uninit();
            let rc = abri_open_ex(
                engine,
                bank,
                env.as_ptr(),
                env.len(),
                ptr::null(),
                0,
                c"payment-notice".as_ptr(),
                0,
                &mut out,
                opened.as_mut_ptr(),
            );
            if provisioned {
                assert_eq!(rc, ABRI_OK);
                take(&mut out);
            } else {
                assert_eq!(rc, ABRI_ERR_CRYPTO);
                let o = opened.assume_init();
                assert_eq!((o.first_contact, o.epoch, o.intent[0]), (0, 0, 0));
                assert!(out.ptr.is_null());
            }
        }
        let mut out = EMPTY;
        assert_eq!(
            abri_open_ex(
                engine,
                bank,
                b"x".as_ptr(),
                1,
                ptr::null(),
                0,
                c"compact".as_ptr(),
                0,
                &mut out,
                ptr::null_mut()
            ),
            ABRI_ERR_NULL
        );
        abri_identity_free(bank);
        abri_engine_free(engine);
    }
}

// ------------------------------------------------------------------ limits, renewal, formats

#[test]
fn engine_limit_renewal_and_clear_size_errors() {
    let e = engine();
    let id = identity(ABRI_PROFILE_COMPACT, b"limits");
    let bundle = public(id);
    // SAFETY: valid handle and pointers throughout.
    unsafe {
        assert_eq!(abri_engine_set_max_envelope(e, 0), ABRI_ERR_LENGTH);
        assert_eq!(abri_engine_set_max_envelope(e, 5_000), ABRI_OK);
        let (rc, env) = seal(e, &bundle, "compact", &vec![1u8; 6_000], b"");
        assert_eq!(rc, ABRI_ERR_LENGTH);
        assert!(env.is_empty());
        assert!(msg().contains("raise the limit"), "{}", msg());
        assert_eq!(abri_engine_set_max_envelope(e, 1 << 20), ABRI_OK);
        let (rc, env) = seal(e, &bundle, "compact", &vec![1u8; 6_000], b"");
        assert_eq!(rc, ABRI_OK, "{}", msg());
        // A smaller limit makes open refuse with a clear length error, not the uniform one.
        assert_eq!(abri_engine_set_max_envelope(e, 5_000), ABRI_OK);
        let (rc, _) = open(e, id, &env, b"", "compact", ABRI_OPEN_ALLOW_FIRST_CONTACT);
        assert_eq!(rc, ABRI_ERR_LENGTH);
        assert!(msg().contains("abri_engine_set_max_envelope"), "{}", msg());
        assert_eq!(abri_engine_set_max_relationship_search(e, 10), ABRI_OK);
        // Renewal and validity.
        assert_eq!(abri_engine_renew(e), ABRI_OK);
        let mut until = 0u64;
        assert_eq!(abri_engine_policy_valid_until(e, &mut until), ABRI_OK);
        assert!(until > 1_800_000_000);
        assert_eq!(abri_engine_renew(ptr::null()), ABRI_ERR_NULL);
        let mut e2 = ptr::null_mut();
        assert_eq!(abri_engine_new_with_validity(30 * 86_400, &mut e2), ABRI_OK);
        let mut until2 = 0u64;
        assert_eq!(abri_engine_policy_valid_until(e2, &mut until2), ABRI_OK);
        assert!(until2 < until);
        abri_engine_free(e2);
        abri_engine_free(e);
        abri_identity_free(id);
    }
}

#[test]
fn malformed_bundle_is_a_format_error() {
    let e = engine();
    let (rc, _) = seal(e, &[1, 2, 3], "compact", b"x", b"");
    assert_eq!(rc, ABRI_ERR_FORMAT, "{}", msg());
    // SAFETY: valid handle.
    unsafe { abri_engine_free(e) };
}

#[test]
fn protected_identity_round_trip() {
    let id = identity(ABRI_PROFILE_COMPACT, b"protected");
    let pass = b"correct horse battery staple";
    let mut b = EMPTY;
    // SAFETY: valid pointers and handles throughout.
    unsafe {
        assert_eq!(
            abri_identity_to_protected_bytes(id, pass.as_ptr(), 0, &mut b),
            ABRI_ERR_ARGUMENT
        );
        assert_eq!(
            abri_identity_to_protected_bytes(id, pass.as_ptr(), pass.len(), &mut b),
            ABRI_OK,
            "{}",
            msg()
        );
        let file = take(&mut b);
        let mut back = ptr::null_mut();
        assert_eq!(
            abri_identity_from_protected_bytes(
                file.as_ptr(),
                file.len(),
                b"wrong".as_ptr(),
                5,
                &mut back
            ),
            ABRI_ERR_CRYPTO
        );
        assert!(back.is_null());
        assert_eq!(
            abri_identity_from_protected_bytes(
                file.as_ptr(),
                file.len(),
                pass.as_ptr(),
                pass.len(),
                &mut back
            ),
            ABRI_OK,
            "{}",
            msg()
        );
        let (mut a, mut b2) = (EMPTY, EMPTY);
        assert_eq!(abri_identity_to_bytes(back, &mut a), ABRI_OK);
        assert_eq!(abri_identity_to_bytes(id, &mut b2), ABRI_OK);
        assert!(take(&mut a) == take(&mut b2), "restored identity differs");
        abri_identity_free(back);
        abri_identity_free(id);
    }
}

#[test]
fn stream_session_round_trip_replay_and_callback_store() {
    let e = engine();
    let server = identity(ABRI_PROFILE_COMPACT, b"stream-server");
    let bundle = public(server);
    let intent = std::ffi::CString::new("api-window").unwrap();
    let intents = intent.clone();
    let mut acceptor = ptr::null_mut();
    let mut client = ptr::null_mut();
    let mut hs = EMPTY;
    // SAFETY: valid pointers and handles throughout.
    unsafe {
        assert_eq!(abri_acceptor_new(&mut acceptor), ABRI_OK);
        let rc = abri_stream_initiate(
            e,
            bundle.as_ptr(),
            bundle.len(),
            intent.as_ptr(),
            7,
            &mut client,
            &mut hs,
        );
        assert_eq!(rc, ABRI_OK, "{}", msg());
        let handshake = take(&mut hs);
        let mut srv = ptr::null_mut();
        let accept = |srv: &mut *mut abri_stream| {
            abri_stream_accept(
                e,
                acceptor,
                server,
                handshake.as_ptr(),
                handshake.len(),
                intents.as_ptr(),
                ABRI_OPEN_ALLOW_FIRST_CONTACT,
                srv,
            )
        };
        assert_eq!(accept(&mut srv), ABRI_OK, "{}", msg());
        // A second acceptance of the same handshake is refused.
        let mut again = ptr::null_mut();
        assert_eq!(accept(&mut again), ABRI_ERR_CRYPTO);
        assert!(again.is_null());
        let mut m = EMPTY;
        let body = b"GET /balance";
        assert_eq!(
            abri_stream_seal(client, body.as_ptr(), body.len(), ptr::null(), 0, &mut m),
            ABRI_OK,
            "{}",
            msg()
        );
        let msg1 = take(&mut m);
        let mut out = EMPTY;
        assert_eq!(
            abri_stream_open(srv, msg1.as_ptr(), msg1.len(), ptr::null(), 0, &mut out),
            ABRI_OK,
            "{}",
            msg()
        );
        assert_eq!(take(&mut out), body);
        // Replay of the same message.
        assert_eq!(
            abri_stream_open(srv, msg1.as_ptr(), msg1.len(), ptr::null(), 0, &mut out),
            ABRI_ERR_CRYPTO
        );
        assert_eq!(
            abri_stream_open(
                ptr::null_mut(),
                msg1.as_ptr(),
                msg1.len(),
                ptr::null(),
                0,
                &mut out
            ),
            ABRI_ERR_NULL
        );
        abri_stream_free(srv);
        abri_stream_free(client);
        abri_acceptor_free(acceptor);
        abri_identity_free(server);
        abri_engine_free(e);
    }
}

use std::sync::atomic::{AtomicU64, Ordering};

static COMMITS: AtomicU64 = AtomicU64::new(0);

unsafe extern "C" fn cb_check(_: *mut std::ffi::c_void, _: u64, _: *const u8, _: u64) -> c_int {
    0
}

unsafe extern "C" fn cb_commit(
    user: *mut std::ffi::c_void,
    _: u64,
    _: *const u8,
    seq: u64,
    _: u64,
) -> c_int {
    // A tiny external store: refuse a second commit of the same sequence number.
    let seen = user.cast::<AtomicU64>();
    // SAFETY: `user` points to a live AtomicU64 owned by the test.
    let prev = unsafe { &*seen }.fetch_or(1 << seq, Ordering::SeqCst);
    COMMITS.fetch_add(1, Ordering::SeqCst);
    c_int::from(prev & (1 << seq) != 0)
}

#[test]
fn stream_acceptor_with_caller_replay_store() {
    let e = engine();
    let server = identity(ABRI_PROFILE_COMPACT, b"cb-server");
    let bundle = public(server);
    let intent = std::ffi::CString::new("api-window").unwrap();
    let state = Box::new(AtomicU64::new(0));
    let cb = abri_replay_callbacks {
        check: Some(cb_check),
        commit: Some(cb_commit),
        user: (&*state as *const AtomicU64).cast_mut().cast(),
    };
    let mut acceptor = ptr::null_mut();
    let (mut client, mut srv) = (ptr::null_mut(), ptr::null_mut());
    let mut hs = EMPTY;
    // SAFETY: valid pointers and handles; `state` outlives the acceptor.
    unsafe {
        assert_eq!(abri_acceptor_new_with_store(&cb, &mut acceptor), ABRI_OK);
        assert_eq!(
            abri_acceptor_new_with_store(ptr::null(), &mut acceptor),
            ABRI_ERR_NULL
        );
        acceptor = ptr::null_mut();
        assert_eq!(abri_acceptor_new_with_store(&cb, &mut acceptor), ABRI_OK);
        assert_eq!(
            abri_stream_initiate(
                e,
                bundle.as_ptr(),
                bundle.len(),
                intent.as_ptr(),
                1,
                &mut client,
                &mut hs
            ),
            ABRI_OK
        );
        let handshake = take(&mut hs);
        assert_eq!(
            abri_stream_accept(
                e,
                acceptor,
                server,
                handshake.as_ptr(),
                handshake.len(),
                intent.as_ptr(),
                ABRI_OPEN_ALLOW_FIRST_CONTACT,
                &mut srv
            ),
            ABRI_OK,
            "{}",
            msg()
        );
        let mut m = EMPTY;
        assert_eq!(
            abri_stream_seal(client, b"x".as_ptr(), 1, ptr::null(), 0, &mut m),
            ABRI_OK
        );
        let message = take(&mut m);
        let mut out = EMPTY;
        assert_eq!(
            abri_stream_open(
                srv,
                message.as_ptr(),
                message.len(),
                ptr::null(),
                0,
                &mut out
            ),
            ABRI_OK,
            "{}",
            msg()
        );
        let _ = take(&mut out);
        assert!(COMMITS.load(Ordering::SeqCst) >= 1);
        abri_stream_free(srv);
        abri_stream_free(client);
        abri_acceptor_free(acceptor);
        abri_identity_free(server);
        abri_engine_free(e);
    }
}

// ---------- streaming entry points ----------

struct Feed {
    data: Vec<u8>,
    at: usize,
    fail_at: Option<usize>,
}

unsafe extern "C" fn read_cb(user: *mut std::ffi::c_void, buf: *mut u8, cap: usize) -> i64 {
    // SAFETY: `user` is a `Feed` that outlives the call; `buf` has `cap` writable bytes.
    let f = unsafe { &mut *(user as *mut Feed) };
    if f.fail_at.is_some_and(|n| f.at >= n) {
        return -1;
    }
    let n = (f.data.len() - f.at).min(cap).min(40_000);
    unsafe { ptr::copy_nonoverlapping(f.data.as_ptr().add(f.at), buf, n) };
    f.at += n;
    n as i64
}

struct Sink {
    data: Vec<u8>,
    fail: bool,
}

unsafe extern "C" fn write_cb(user: *mut std::ffi::c_void, buf: *const u8, len: usize) -> c_int {
    // SAFETY: `user` is a `Sink` that outlives the call; `buf` has `len` readable bytes.
    let s = unsafe { &mut *(user as *mut Sink) };
    if s.fail {
        return 1;
    }
    s.data
        .extend_from_slice(unsafe { std::slice::from_raw_parts(buf, len) });
    0
}

#[test]
fn callback_streams_round_trip_and_report_failures() {
    let e = test_engine();
    let id = identity(ABRI_PROFILE_COMPACT, b"stream-box");
    let pubb = public(id);
    let peers = [abri_slice {
        ptr: pubb.as_ptr(),
        len: pubb.len(),
    }];
    let data: Vec<u8> = (0..400_000u32).map(|i| (i * 7 % 251) as u8).collect();
    let mut feed = Feed {
        data: data.clone(),
        at: 0,
        fail_at: None,
    };
    let mut sink = Sink {
        data: Vec::new(),
        fail: false,
    };
    let (mut plain, mut written) = (0u64, 0u64);
    // SAFETY: valid handles, slices and callbacks.
    let rc = unsafe {
        abri_seal_stream(
            e,
            peers.as_ptr(),
            1,
            c"compact".as_ptr(),
            b"ctx".as_ptr(),
            3,
            Some(read_cb),
            &mut feed as *mut Feed as *mut _,
            Some(write_cb),
            &mut sink as *mut Sink as *mut _,
            &mut plain,
            &mut written,
        )
    };
    assert_eq!(rc, ABRI_OK, "{}", msg());
    assert_eq!((plain, written), (400_000, sink.data.len() as u64));
    assert_eq!(sink.data[0], 3);
    let env = sink.data;

    let open = |env: &[u8], aad: &[u8], fail_write: bool| {
        let mut feed = Feed {
            data: env.to_vec(),
            at: 0,
            fail_at: None,
        };
        let mut sink = Sink {
            data: Vec::new(),
            fail: fail_write,
        };
        let mut opened = std::mem::MaybeUninit::<abri_opened>::uninit();
        let mut len = 0u64;
        // SAFETY: valid handles and callbacks.
        let rc = unsafe {
            abri_open_stream(
                e,
                id,
                aad.as_ptr(),
                aad.len(),
                c"compact".as_ptr(),
                ABRI_OPEN_ALLOW_FIRST_CONTACT,
                Some(read_cb),
                &mut feed as *mut Feed as *mut _,
                Some(write_cb),
                &mut sink as *mut Sink as *mut _,
                opened.as_mut_ptr(),
                &mut len,
            )
        };
        (rc, sink.data, len, unsafe { opened.assume_init() })
    };
    let (rc, out, len, o) = open(&env, b"ctx", false);
    assert_eq!(rc, ABRI_OK, "{}", msg());
    assert_eq!((out, len), (data, 400_000));
    assert_eq!(c_text(&o.intent), "compact");
    assert_eq!(o.first_contact, 1);
    // Wrong authenticated data, truncation and a failing writer.
    assert_eq!(open(&env, b"other", false).0, ABRI_ERR_CRYPTO);
    assert_eq!(
        open(&env[..env.len() - 5], b"ctx", false).0,
        ABRI_ERR_CRYPTO
    );
    let (rc, _, _, o) = open(&env, b"ctx", true);
    assert_eq!(rc, ABRI_ERR_IO);
    assert_eq!(o.intent[0], 0);
    // A failing reader.
    let mut feed = Feed {
        data: vec![1; 100_000],
        at: 0,
        fail_at: Some(50_000),
    };
    let mut sink = Sink {
        data: Vec::new(),
        fail: false,
    };
    // SAFETY: as above.
    let rc = unsafe {
        abri_seal_stream(
            e,
            peers.as_ptr(),
            1,
            c"compact".as_ptr(),
            ptr::null(),
            0,
            Some(read_cb),
            &mut feed as *mut Feed as *mut _,
            Some(write_cb),
            &mut sink as *mut Sink as *mut _,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    assert_eq!(rc, ABRI_ERR_IO);
    // Missing callbacks and the limit.
    // SAFETY: as above.
    unsafe {
        assert_eq!(
            abri_seal_stream(
                e,
                peers.as_ptr(),
                1,
                c"compact".as_ptr(),
                ptr::null(),
                0,
                None,
                ptr::null_mut(),
                None,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut()
            ),
            ABRI_ERR_NULL
        );
        let limited = engine();
        assert_eq!(abri_engine_set_max_stream(limited, 0), ABRI_ERR_LENGTH);
        assert_eq!(abri_engine_set_max_stream(limited, 1000), ABRI_OK);
        let mut feed = Feed {
            data: vec![1; 1001],
            at: 0,
            fail_at: None,
        };
        let mut sink = Sink {
            data: Vec::new(),
            fail: false,
        };
        assert_eq!(
            abri_seal_stream(
                limited,
                peers.as_ptr(),
                1,
                c"compact".as_ptr(),
                ptr::null(),
                0,
                Some(read_cb),
                &mut feed as *mut Feed as *mut _,
                Some(write_cb),
                &mut sink as *mut Sink as *mut _,
                ptr::null_mut(),
                ptr::null_mut()
            ),
            ABRI_ERR_LENGTH
        );
        abri_engine_free(limited);
        abri_identity_free(id);
    }
}

#[cfg(unix)]
#[test]
fn file_descriptor_streams_round_trip() {
    use std::os::fd::AsRawFd;
    let e = test_engine();
    let id = identity(ABRI_PROFILE_COMPACT, b"fd-box");
    let pubb = public(id);
    let peers = [abri_slice {
        ptr: pubb.as_ptr(),
        len: pubb.len(),
    }];
    let dir = std::env::temp_dir().join(format!("abri-ffi-fd-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let data: Vec<u8> = (0..700_000u32).map(|i| (i % 253) as u8).collect();
    std::fs::write(dir.join("in"), &data).unwrap();
    let (fin, fout) = (
        std::fs::File::open(dir.join("in")).unwrap(),
        std::fs::File::create(dir.join("env")).unwrap(),
    );
    let (mut plain, mut written) = (0u64, 0u64);
    // SAFETY: valid handles and open descriptors.
    let rc = unsafe {
        abri_seal_fd(
            e,
            peers.as_ptr(),
            1,
            c"compact".as_ptr(),
            ptr::null(),
            0,
            fin.as_raw_fd(),
            fout.as_raw_fd(),
            &mut plain,
            &mut written,
        )
    };
    assert_eq!(rc, ABRI_OK, "{}", msg());
    assert_eq!(plain, 700_000);
    assert_eq!(std::fs::metadata(dir.join("env")).unwrap().len(), written);
    let (fin, fout) = (
        std::fs::File::open(dir.join("env")).unwrap(),
        std::fs::File::create(dir.join("out")).unwrap(),
    );
    let mut opened = std::mem::MaybeUninit::<abri_opened>::uninit();
    let mut len = 0u64;
    // SAFETY: as above.
    let rc = unsafe {
        abri_open_fd(
            e,
            id,
            ptr::null(),
            0,
            c"compact".as_ptr(),
            ABRI_OPEN_ALLOW_FIRST_CONTACT,
            fin.as_raw_fd(),
            fout.as_raw_fd(),
            opened.as_mut_ptr(),
            &mut len,
        )
    };
    assert_eq!(rc, ABRI_OK, "{}", msg());
    assert_eq!(len, 700_000);
    assert_eq!(std::fs::read(dir.join("out")).unwrap(), data);
    // A bad descriptor is an argument error.
    // SAFETY: as above.
    let rc = unsafe {
        abri_seal_fd(
            e,
            peers.as_ptr(),
            1,
            c"compact".as_ptr(),
            ptr::null(),
            0,
            -1,
            fout.as_raw_fd(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    assert_eq!(rc, ABRI_ERR_ARGUMENT);
    // SAFETY: the handle came from the library.
    unsafe { abri_identity_free(id) };
    let _ = std::fs::remove_dir_all(&dir);
}

fn engine_with_store(owner: *const abri_identity, path: &std::path::Path) -> *mut abri_engine {
    let p = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    let mut e = ptr::null_mut();
    // SAFETY: valid NUL-terminated path and out pointer.
    let rc = unsafe { abri_engine_new_with_record_store(owner, p.as_ptr(), 0, &mut e) };
    assert_eq!(rc, ABRI_OK, "{}", msg());
    e
}

#[test]
fn c_api_single_use_needs_a_durable_store_and_opens_once_across_engines() {
    let dir = std::env::temp_dir().join(format!("abri-ffi-h1-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let store = dir.join("replay.store");

    let plain = engine();
    let (bank, peer) = linked(b"bank");
    let payer = identity(ABRI_PROFILE_COMPACT, b"payer");
    let payer_bundle = public(payer);
    let (rc, env) = seal_signed(plain, payer, &peer, "payment-otp", b"492817");
    assert_eq!(rc, ABRI_OK, "{}", msg());

    // 1. An engine without a durable store refuses a single-use intent and releases nothing.
    let (rc, pt, _) = open_signed(plain, bank, &env, "payment-otp", &[&payer_bundle]);
    assert_eq!(
        rc, ABRI_ERR_POLICY,
        "a single-use record opened on an in-memory store"
    );
    assert!(pt.is_empty());

    // 2. The first engine on the store opens it once.
    let first = engine_with_store(bank, &store);
    let (rc, pt, _) = open_signed(first, bank, &env, "payment-otp", &[&payer_bundle]);
    assert_eq!(rc, ABRI_OK, "{}", msg());
    assert_eq!(pt, b"492817");

    // 3. A second engine on the same file (as a restarted or parallel worker) refuses it.
    let second = engine_with_store(bank, &store);
    let (rc, pt, _) = open_signed(second, bank, &env, "payment-otp", &[&payer_bundle]);
    // The library reports a refused replay as a failed open on this path; FIX-M12 adds a
    // distinct opt-in status.
    assert_ne!(rc, ABRI_OK, "the record opened twice across engines");
    assert!(pt.is_empty());

    // SAFETY: handles from this test, freed once.
    unsafe {
        abri_engine_free(first);
        abri_engine_free(second);
        abri_engine_free(plain);
        abri_identity_free(bank);
        abri_identity_free(payer);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Opens with `abri_open_signed` and explicit flags (the `open_signed` helper passes 0).
fn open_signed_flags(
    e: *const abri_engine,
    id: *const abri_identity,
    env: &[u8],
    intents: &str,
    flags: c_int,
    signers: &[&[u8]],
) -> (c_int, Vec<u8>) {
    let list = slices(signers);
    let intents = std::ffi::CString::new(intents).unwrap();
    let mut out = EMPTY;
    let mut signer = EMPTY;
    // SAFETY: valid pointers and lengths; the signer list is not empty.
    let rc = unsafe {
        abri_open_signed(
            e,
            id,
            env.as_ptr(),
            env.len(),
            ptr::null(),
            0,
            intents.as_ptr(),
            flags,
            list.as_ptr(),
            list.len(),
            &mut out,
            &mut signer,
        )
    };
    let _ = take(&mut signer);
    (rc, take(&mut out))
}

#[test]
fn replayed_single_use_record_has_a_distinct_opt_in_status() {
    assert_ne!(ABRI_ERR_REPLAY, ABRI_ERR_INTERNAL);
    assert_ne!(ABRI_ERR_REPLAY, ABRI_ERR_IO);
    assert_ne!(ABRI_ERR_REPLAY, ABRI_ERR_CRYPTO);
    let (bank, peer) = linked(b"bank-replay");
    // payment-otp is single-use, so its records open only on an engine with a durable store
    // (FIX-H1).
    let dir = std::env::temp_dir().join(format!("abri-ffi-m12-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let e = engine_with_store(bank, &dir.join("replay.store"));
    let payer = identity(ABRI_PROFILE_COMPACT, b"payer-replay");
    let payer_bundle = public(payer);

    // payment-otp is signed and single-use (preset.rs:91-96).
    let (rc, env) = seal_signed(e, payer, &peer, "payment-otp", b"123456");
    assert_eq!(rc, ABRI_OK, "{}", msg());

    // Without the flag nothing changes: first open succeeds, the replay is ABRI_ERR_CRYPTO.
    let (rc, pt) = open_signed_flags(e, bank, &env, "payment-otp", 0, &[&payer_bundle]);
    assert_eq!(rc, ABRI_OK, "{}", msg());
    assert_eq!(pt, b"123456");
    let (rc, pt) = open_signed_flags(e, bank, &env, "payment-otp", 0, &[&payer_bundle]);
    assert_eq!(rc, ABRI_ERR_CRYPTO, "{}", msg());
    assert!(pt.is_empty());

    // With the flag, the authenticated replay is ABRI_ERR_REPLAY and releases nothing.
    let flags = ABRI_OPEN_REPORT_REPLAY;
    let (rc, pt) = open_signed_flags(e, bank, &env, "payment-otp", flags, &[&payer_bundle]);
    assert_eq!(rc, ABRI_ERR_REPLAY, "{}", msg());
    assert!(pt.is_empty());

    // A tampered copy of the same record (same record identifier, broken last chunk) does not
    // authenticate, so it must not reveal the replay state even with the flag.
    let mut forged = env.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    let (rc, pt) = open_signed_flags(e, bank, &forged, "payment-otp", flags, &[&payer_bundle]);
    assert_eq!(rc, ABRI_ERR_CRYPTO, "{}", msg());
    assert!(pt.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}
