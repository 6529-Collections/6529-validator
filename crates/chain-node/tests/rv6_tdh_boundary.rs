//! The TDH boundary's chain side (P26 6.0, P61 1.14), from the
//! spec-reference lane's `rv6.tdhBoundary` (the reference
//! draft A, in chain-tx's `vectors/spec/rv6-vectors.json`): each day's
//! consolidation source as this node's `membership::Days` gives it, from
//! the switch (day C, tdhDay, B_T) and the membership kept for each day:
//! - days up to tdhDay: the events up to the day's own cutoff, tdh-v1.4;
//! - day C: the events up to B_T, tdh-v1.5;
//! - a day with a record: the chain's membership, every principal's wallets
//!   (one-wallet identities included), tdh-v1.5;
//! - a day after C before the first record (the slow import): day C's.
//!
//! And the day's pair and actor lists as the chain roots them: day C's pairs
//! are tdhDay's and its actors none; a day with a record lists neither.

use chain_exec::tdh::{actors_root, pairs_root};
use chain_node::membership::{Days, Keeper, Kept, Switch};
use serde_json::Value as Json;
use tdh_core::consolidation::Source;
use tdh_core::types::Address;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/rv6-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn n(v: &Json) -> u64 {
    v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).unwrap_or_else(|| panic!("not a number: {v}"))
}

fn fixed<const N: usize>(v: &Json) -> [u8; N] {
    let s = v.as_str().unwrap_or_else(|| panic!("not hex: {v}"));
    let s = s.strip_prefix("0x").unwrap_or(s);
    let b: Vec<u8> = (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
    b.try_into().unwrap_or_else(|_| panic!("{v} is not {N} bytes"))
}

fn membership_of(c: &Json) -> Vec<Vec<[u8; 20]>> {
    c["membership"].as_array().unwrap().iter().map(|id| id.as_array().unwrap().iter().map(fixed).collect()).collect()
}

/// The source a day's `consolidation` member names.
fn source_of(c: &Json) -> Source {
    if c.is_null() {
        Source::Events
    } else if let Some(f) = c.get("through") {
        Source::EventsThrough(n(f))
    } else {
        Source::Membership(membership_of(c).into_iter().map(|id| id.into_iter().map(Address).collect()).collect())
    }
}

/// A keeper holding what the engine keeps at each day's first block: the
/// record's membership, or "no record" for a day after C without one.
fn keeper_of(days: &Json, day_c: u32, name: &str) -> Keeper {
    let dir = std::env::temp_dir().join(format!("chain-node-rv6-tdh-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let k = Keeper::new(dir);
    for d in days.as_array().unwrap() {
        let day = n(&d["day"]) as u32;
        let rec = &d["membershipDay"];
        if !rec.is_null() {
            let kept = Kept::Recorded {
                height: n(&rec["height"]),
                head: fixed(&rec["head"]),
                changes: n(&rec["changes"]),
                wallets: n(&rec["wallets"]) as u32,
                identities: membership_of(&d["consolidation"]),
            };
            k.put(day, &kept).unwrap();
        } else if day > day_c {
            k.put(day, &Kept::NoRecord).unwrap();
        }
    }
    k
}

/// Each day's source, rule version and lists.
fn check_days(days: &Json, switch: Switch, name: &str) -> usize {
    let d = Days::new(Some(switch), keeper_of(days, switch.day_c, name));
    let mut checked = 0;
    for day in days.as_array().unwrap() {
        let n_day = n(&day["day"]) as u32;
        let got = d.source_of(n_day).unwrap_or_else(|e| panic!("{name}: day {n_day}: {e}"));
        assert_eq!(got, source_of(&day["consolidation"]), "{name}: day {n_day}'s source");
        assert_eq!(got.rule_version(), day["ruleVersion"].as_str().unwrap(), "{name}: day {n_day}'s rule version");
        if let Some(pairs) = day.get("pairs") {
            let pairs: Vec<([u8; 20], [u8; 20])> =
                pairs.as_array().unwrap().iter().map(|p| (fixed(&p["lo"]), fixed(&p["hi"]))).collect();
            assert_eq!(pairs_root(&pairs), fixed::<32>(&day["pairsRoot"]), "{name}: day {n_day}'s pairsRoot");
            let actors = day["actors"].as_array().unwrap();
            assert!(actors.is_empty(), "{name}: day {n_day}: no actor from day C on");
            assert_eq!(actors_root(&[]), fixed::<32>(&day["actorsRoot"]), "{name}: day {n_day}'s actorsRoot");
            if matches!(got, Source::Membership(_)) {
                assert!(pairs.is_empty(), "{name}: day {n_day}: a day with a record lists no pair");
            }
        }
        checked += 1;
    }
    checked
}

#[test]
fn each_days_source_and_lists_are_the_references() {
    let v = vectors();
    let t = &v["rv6"]["tdhBoundary"];
    let switch =
        Switch { day_c: n(&t["dayC"]) as u32, tdh_day: n(&t["tdhDay"]) as u32, freeze_block: n(&t["freezeBlock"]) };
    assert!(check_days(&t["days"], switch, "days") >= 5, "tdhDay - 1 through C + 2");
    assert!(check_days(&t["slowImport"]["days"], switch, "slow") >= 2, "the slow import's days");
}
