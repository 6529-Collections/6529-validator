//! 7.4's closed form (CHAIN-SPEC 7.4,
//! `settle.vest_days`), held two ways:
//! - bit-exact to the reference: every case of vector `vestClosed` gives
//!   the reference's release, what is left and the products taken, and
//!   its daily figures are the daily walk's; its `discriminating` cases
//!   and raw ratios (`closedRatio`, `settle.closed_ratio`'s R) too, which
//!   tell the closed form from five variants the 119 cases do not: F of
//!   2^127 or 2^129, the walk from the bottom bit up, and a ceiling in the
//!   squaring or the multiplication;
//! - to the daily walk only within 7.4's bound, by the reference's own
//!   check: `daily_left - 1 <= closed_left <= daily_left + min(j - 1, d)`
//!   away from the `vestDust` crossings, forward at most `(vestDust + d) x
//!   (d - 1) / d` kept, reverse at most `(vestDust + 1) x (d - 1) / d` paid
//!   early. The vector's cases, and random ones over the launch values and
//!   small [S] values, all pass it; each case is the kind the vector says;
//! - to the Lean model: its closed-form vectors, the same cases with the
//!   Lean model's own outputs (`the_lean_closed_form_vectors`).

mod common;

use chain_econ::vesting::{closed_ratio, VestDays, Vesting};
use chain_econ::SUPPLY_CAP;
use common::*;
use proptest::prelude::*;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// The spec's vectors, chain-tx's pinned copy (the release).
fn vectors() -> Value {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&exact(&std::fs::read_to_string(path).unwrap())).unwrap()
}

/// One case against the reference, bit-exact, and against the daily walk
/// by 7.4's check, of the kind the vector names.
fn one_case(v: &Vesting, c: &Value) -> &'static str {
    let (u, j) = (int(&c["u"]), int(&c["days"]) as u32);
    let at = format!("u {u} over {j} days");
    let got = v.vest_days(u, j);
    assert_eq!(
        (got.released, got.left, u128::from(got.products)),
        (int(&c["released"]), int(&c["left"]), int(&c["products"])),
        "{at}"
    );
    let (dr, dl) = daily(v, u, j);
    assert_eq!((dr, dl), (int(&c["dailyReleased"]), int(&c["dailyLeft"])), "{at}: daily");
    if j == 1 {
        assert_eq!((got.released, got.left), (dr, dl), "{at}");
    }
    let (ok, kind) = check(v, &got, dl, j);
    assert!(ok, "{at}: 7.4's bound");
    assert_eq!(c["kind"].as_str(), Some(kind), "{at}");
    kind
}

/// `j` daily steps, the reference's `_vested`: released and left.
fn daily(v: &Vesting, u: u128, j: u32) -> (u128, u128) {
    let mut left = u;
    for _ in 0..j {
        left -= v.release(left);
    }
    (u - left, left)
}

/// The reference's check of one case (`vest_closed_vectors`' `check`):
/// whether it holds, and its kind.
fn check(v: &Vesting, c: &VestDays, daily_left: u128, j: u32) -> (bool, &'static str) {
    let (d, dust) = (v.divisor(), v.dust());
    let left = c.left;
    if daily_left == 0 && left > 0 {
        (left <= (dust + d) * (d - 1) / d, "crossing")
    } else if left == 0 && daily_left > 0 {
        (daily_left <= (dust + 1) * (d - 1) / d, "reverseCrossing")
    } else {
        let lo = daily_left.saturating_sub(1);
        (lo <= left && left <= daily_left + u128::from(j - 1).min(d), "steps")
    }
}

#[test]
fn the_closed_forms_vector() {
    let x = vectors()["7"]["vestClosed"].clone();
    assert_eq!(x["fixedPoint"], "2^128");
    let launch = Vesting::new(int(&x["vestDivisor"]) as u16, int(&x["vestDust"])).unwrap();
    assert_eq!(launch, Vesting::V1);
    let cases = x["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 119);
    let mut kinds = std::collections::BTreeMap::new();
    for c in cases {
        let v = match c.get("vestDivisor") {
            Some(d) => Vesting::new(int(d) as u16, int(&c["vestDust"])).unwrap(),
            None => launch,
        };
        *kinds.entry(one_case(&v, c)).or_insert(0) += 1;
    }
    assert_eq!(kinds, [("crossing", 1), ("reverseCrossing", 1), ("steps", 117)].into());
    // The two crossings 7.4 names: u = 1,408,527,625,815,023,127 over 32
    // days at the launch values, and u = 27 over 4 days at vestDivisor 3
    // and vestDust 7, where the daily steps keep 5.
    let fwd = launch.vest_days(1_408_527_625_815_023_127, 32);
    assert!(fwd.left > 0 && daily(&launch, 1_408_527_625_815_023_127, 32).1 == 0);
    let small = Vesting::new(3, 7).unwrap();
    assert_eq!((small.vest_days(27, 4).left, daily(&small, 27, 4).1), (0, 5));
}

/// draft A's discriminating cases, bit-exact to the reference and within
/// 7.4's bound, and the raw ratios R = closed_ratio(91, n) with their
/// products, for n = 7, 63, 255, 1,023 and 4,095.
#[test]
fn the_discriminating_cases_and_raw_ratios() {
    let x = vectors()["7"]["vestClosed"].clone();
    let cases = x["discriminating"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for c in cases {
        assert_eq!(one_case(&Vesting::V1, c), "steps");
    }
    let ratios = x["closedRatio"].as_array().unwrap();
    assert_eq!(ratios.len(), 5);
    for c in ratios {
        let (d, n) = (int(&c["d"]), int(&c["n"]) as u32);
        assert_eq!(closed_ratio(d, n), (int(&c["R"]), int(&c["products"]) as u32), "d {d}, n {n}");
    }
}

/// Each of the seven mutations is caught by the cases the vector names, as
/// the reference computes them: the first two by one of the 119, the
/// other five by the discriminating cases alone. For those five, the
/// mutated left differs from the reference's, which is this crate's, and
/// every raw ratio moves, while none of the 119 does (`casesAboveChanged`
/// 0).
#[test]
fn each_mutation_is_caught_by_its_cases() {
    let x = vectors()["7"]["vestClosed"].clone();
    let launch = Vesting::V1;
    let ms = x["mutations"].as_array().unwrap();
    assert_eq!(ms.len(), 7);
    let discriminating: Vec<(u128, u128)> =
        x["discriminating"].as_array().unwrap().iter().map(|c| (int(&c["u"]), int(&c["days"]))).collect();
    let ns: Vec<u128> = x["closedRatio"].as_array().unwrap().iter().map(|c| int(&c["n"])).collect();
    for m in ms {
        let name = m["name"].as_str().unwrap();
        match &m["caughtBy"] {
            Value::Array(by) => {
                assert!(!by.is_empty(), "{name}");
                for c in by {
                    let (u, j) = (int(&c["u"]), int(&c["days"]));
                    assert!(discriminating.contains(&(u, j)), "{name}: a discriminating case");
                    let mine = launch.vest_days(u, j as u32).left;
                    assert_eq!(mine, int(&c["referenceLeft"]), "{name}: u {u} over {j} days");
                    assert_ne!(mine, int(&c["left"]), "{name}: the mutation's left");
                }
                let moved: Vec<u128> = m["ratiosMoved"].as_array().unwrap().iter().map(int).collect();
                assert_eq!(moved, ns, "{name}: every raw ratio moves");
                assert_eq!(int(&m["casesAboveChanged"]), 0, "{name}: none of the 119");
            }
            c => {
                let (u, j) = (int(&c["u"]), int(&c["days"]) as u32);
                let right = launch.vest_days(u, j);
                assert_ne!((right.released, right.left), (int(&c["released"]), int(&c["left"])), "{name}");
            }
        }
    }
}

/// The Lean lane's closed-form vectors: `vectors/sm/closed_form/
/// closed_form.json` from the reference (one commit on
/// draft C), copied byte for byte to `vectors/lean/closed_form.json`.
/// Machine `closed_form`, version 1: the vector's 119 cases, its four
/// discriminating ones and its five raw ratios, each with the Lean model's
/// own outputs, which its #guards tie to vestClosed.
/// Not under the repository's `vectors/sm`, which CI rewrites from the
/// Lean models. To move to a newer commit, copy the file again and update
/// the hash.
const LEAN_CLOSED_FORM: &str = "2573993d0be0acceecc7bc2536e15ef7b366632d40ff125a9cd00388124a6c97";

/// Every case of the Lean lane's closed-form vectors through this crate's
/// code, every `expect` field compared. A ratio is `closed_ratio`'s R and
/// products. A release is `vest_days`' released, left and products, and
/// `j` of the crate's daily steps (`daily`). The crate has no function for
/// the case's side and whether 7.4's bound holds: those two come from
/// `check`, the reference's check of 7.4's bound, over the crate's figures.
/// The Lean model calls the reverse crossing `reverse`.
#[test]
fn the_lean_closed_form_vectors() {
    let path = format!("{}/vectors/lean/closed_form.json", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(path).unwrap();
    let sha: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(sha, LEAN_CLOSED_FORM, "vectors/lean/closed_form.json is the Lean lane's file, byte for byte");
    let x: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(x["format"], "6529-sm-vectors/1");
    assert_eq!(x["machine"], "closed_form");
    assert_eq!(x["version"], 1);
    assert_eq!(x.as_object().unwrap().len(), 4, "format, machine, version and cases only");
    let cases = x["cases"].as_array().unwrap();
    let ids: Vec<&str> = cases.iter().map(|c| c["id"].as_str().unwrap()).collect();
    let want: Vec<String> = (0..119)
        .map(|i| format!("cases/{i}"))
        .chain((0..4).map(|i| format!("discriminating/{i}")))
        .chain([7, 63, 255, 1_023, 4_095].map(|n| format!("closedRatio/{n}")))
        .collect();
    assert_eq!(ids, want, "the 128 ids in order");
    fn fields(v: &Value) -> BTreeSet<&str> {
        v.as_object().unwrap().keys().map(String::as_str).collect()
    }
    let mut sides = BTreeMap::new();
    let mut ratios = 0;
    for c in cases {
        let (id, input, e) = (c["id"].as_str().unwrap(), &c["input"], &c["expect"]);
        match c["kind"].as_str().unwrap() {
            "ratio" => {
                assert_eq!(fields(e), ["R", "products"].into(), "{id}: expect");
                let (d, n) = (int(&input["vestDivisor"]), u32::try_from(int(&input["n"])).unwrap());
                assert_eq!(closed_ratio(d, n), (int(&e["R"]), u32::try_from(int(&e["products"])).unwrap()), "{id}");
                ratios += 1;
            }
            "release" => {
                let compared = ["released", "left", "products", "dailyReleased", "dailyLeft", "side", "holds"];
                assert_eq!(fields(e), compared.into(), "{id}: expect");
                let d = u16::try_from(int(&input["vestDivisor"])).unwrap();
                let v = Vesting::new(d, int(&input["vestDust"])).unwrap();
                let (u, j) = (int(&input["u"]), u32::try_from(int(&input["days"])).unwrap());
                let got = v.vest_days(u, j);
                let (dr, dl) = daily(&v, u, j);
                let (holds, side) = check(&v, &got, dl, j);
                let side = if side == "reverseCrossing" { "reverse" } else { side };
                assert_eq!(
                    (got.released, got.left, u128::from(got.products), dr, dl, side, holds),
                    (
                        int(&e["released"]),
                        int(&e["left"]),
                        int(&e["products"]),
                        int(&e["dailyReleased"]),
                        int(&e["dailyLeft"]),
                        e["side"].as_str().unwrap(),
                        e["holds"].as_bool().unwrap()
                    ),
                    "{id}: released, left, products, daily released, daily left, side, holds"
                );
                *sides.entry(side).or_insert(0) += 1;
            }
            k => panic!("{id}: kind {k}"),
        }
    }
    assert_eq!(sides, [("crossing", 1), ("reverse", 1), ("steps", 121)].into());
    assert_eq!(ratios, 5);
}

#[test]
fn the_ratios_products_are_fixed_by_the_days() {
    // (bit length of n) - 1 squarings and (ones in n) - 1 multiplications:
    // at most 22 below 4,096 days and 62 below 2^32 (7.4).
    for n in [1u32, 2, 3, 4, 7, 8, 9, 255, 256, 4_095, 4_096, u32::MAX] {
        let want = (32 - n.leading_zeros() - 1) + (n.count_ones() - 1);
        assert_eq!(closed_ratio(91, n).1, want, "{n}");
    }
    assert_eq!(closed_ratio(91, 4_095).1, 22);
    assert_eq!(closed_ratio(91, u32::MAX).1, 62);
    // r = floor(2^128 x 90 / 91): 91 r <= 90 x 2^128 < 91 (r + 1). With
    // 2^128 = M + 1: 91 r = 90 M + 90 - e for the remainder e in 1..=91.
    let (r, _) = closed_ratio(91, 1);
    assert_eq!(r, u128::MAX - u128::MAX / 91);
    assert_eq!(closed_ratio(1, 5).0, 0, "d 1: nothing stays");
    // A run of j >= 2 days takes products, a single day or dust none.
    assert_eq!(Vesting::V1.vest_days(5 * C, 1).products, 0);
    assert_eq!(Vesting::V1.vest_days(C, 9).products, 0, "at vestDust, the daily step only");
    assert_eq!(Vesting::V1.vest_days(C + 1, 9).products, 3, "n 8: three squarings");
    assert_eq!(Vesting::V1.vest_days(7, 0), VestDays { released: 0, left: 7, products: 0 });
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_000))]

    /// 7.4's bound against the daily walk, at the launch values: every u
    /// to the supply cap, runs of 1 to 4,096 days, and the long runs a
    /// rejoin settles. The closed form never pays more than the daily
    /// walk would have by more than the bound, nor less.
    #[test]
    fn the_bound_at_the_launch_values(u in 1u128..=SUPPLY_CAP, j in 1u32..=4_096) {
        let v = Vesting::V1;
        let got = v.vest_days(u, j);
        let (dr, dl) = daily(&v, u, j);
        let (ok, kind) = check(&v, &got, dl, j);
        prop_assert!(ok, "u {} over {} days: {:?} against daily {} / {}, {}", u, j, got, dr, dl, kind);
        prop_assert_eq!(got.released + got.left, u);
        prop_assert!(kind != "reverseCrossing", "not at the launch values (7.4)");
    }

    /// The same at small [S] values, where the reverse crossing occurs.
    #[test]
    fn the_bound_at_small_values(d in 2u16..=40, dust in 1u128..=50, u in 1u128..=100_000, j in 1u32..=300) {
        let v = Vesting::new(d, dust).unwrap();
        let got = v.vest_days(u, j);
        let (_, dl) = daily(&v, u, j);
        let (ok, kind) = check(&v, &got, dl, j);
        prop_assert!(ok, "d {} dust {} u {} j {}: {:?} against daily left {}, {}", d, dust, u, j, got, dl, kind);
    }
}
