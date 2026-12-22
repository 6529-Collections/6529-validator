//! The tests' JSON reader, `common::exact`: every integer of more than 15
//! digits outside a string becomes a string, its sign with it, so serde
//! never reads one through an f64. the reference's vectors hold
//! integers past 2^64 and below -2^63 (7.5's foldWalk, `ZPaidMore`).

mod common;

use serde_json::Value as Json;

fn read(text: &str) -> Json {
    serde_json::from_str(&common::exact(text)).unwrap()
}

#[test]
fn a_negative_past_i64_keeps_its_sign() {
    let v = read(r#"{"ZPaidMore": -97818254683367592437, "small": -42}"#);
    assert_eq!(v["ZPaidMore"], Json::from("-97818254683367592437"));
    assert_eq!(v["small"], Json::from(-42));
}

#[test]
fn a_positive_past_u64_becomes_a_string() {
    let v = read(r#"[1126924500000000000000000, 18446744073709551616, 7]"#);
    assert_eq!(v[0], Json::from("1126924500000000000000000"));
    assert_eq!(v[1], Json::from("18446744073709551616"));
    assert_eq!(v[2], Json::from(7));
    assert_eq!(common::int(&v[0]), 1_126_924_500_000_000_000_000_000);
}

#[test]
fn a_minus_that_starts_no_number_stays() {
    // Outside a string, a '-' before no digit is copied as it is; inside a
    // string nothing changes, digits and signs alike.
    assert_eq!(common::exact("[-, - 1]"), "[-, - 1]");
    let v = read(r#"{"label": "a-1234567890123456789", "e": -1.5e3}"#);
    assert_eq!(v["label"], Json::from("a-1234567890123456789"));
    // A number still, by its value: a workspace build unifies serde_json's
    // features, and tdh-b's `arbitrary_precision` keeps the number's text
    // (-1.5e3), so it differs from Json::from(-1500.0) by representation.
    assert!(v["e"].is_number(), "{:?}", v["e"]);
    assert_eq!(v["e"].as_f64(), Some(-1500.0));
}
