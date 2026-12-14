// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Aarish Bhesania

//! Multi-column record sealing: one envelope per row.

use abri::{Engine, Error, Expect, Identity, Profile};

fn setup() -> (Engine, Identity, abri::PeerBundle) {
    let id = Identity::generate_for(b"rec", &[Profile::Compact]).unwrap();
    let b = id.export_public_until(u64::MAX).unwrap();
    (Engine::new(), id, b)
}

#[test]
fn a_record_round_trips_and_keeps_column_order() {
    let (engine, id, b) = setup();
    let expect = Expect::intent("compact").allow_first_contact(true);
    let env = engine
        .seal_record_fields(
            "compact",
            std::slice::from_ref(&b),
            "customers",
            b"row-7",
            &[
                ("name", b"Asha"),
                ("phone", b"+911234567890"),
                ("empty", b""),
            ],
        )
        .unwrap();
    let (_, cols) = engine
        .open_record_fields(&id, "customers", b"row-7", &env, &expect)
        .unwrap();
    assert_eq!(cols.len(), 3);
    assert_eq!(cols[0].0, "name");
    assert_eq!(cols[0].1[..], *b"Asha");
    assert_eq!(cols[1].1[..], *b"+911234567890");
    assert!(cols[2].1.is_empty());
}

#[test]
fn a_record_is_bound_to_its_table_and_row() {
    let (engine, id, b) = setup();
    let expect = Expect::intent("compact").allow_first_contact(true);
    let env = engine
        .seal_record_fields(
            "compact",
            std::slice::from_ref(&b),
            "t",
            b"1",
            &[("a", b"x")],
        )
        .unwrap();
    for (t, r) in [("u", &b"1"[..]), ("t", &b"2"[..])] {
        assert_eq!(
            engine
                .open_record_fields(&id, t, r, &env, &expect)
                .unwrap_err(),
            Error::OpenFailed
        );
    }
}

#[test]
fn bad_column_lists_are_refused() {
    let (engine, _id, b) = setup();
    let p = std::slice::from_ref(&b);
    assert!(matches!(
        engine.seal_record_fields("compact", p, "t", b"1", &[("", b"x")]),
        Err(Error::Parameters(_))
    ));
    assert!(matches!(
        engine.seal_record_fields("compact", p, "t", b"1", &[("a", b"x"), ("a", b"y")]),
        Err(Error::Parameters(_))
    ));
}
