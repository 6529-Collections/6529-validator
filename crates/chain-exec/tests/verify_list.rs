//! `consensus::roster::verify_list` (CHAIN-SPEC 8.1),
//! the node's check of a roster list from outside a block it executed,
//! against its Roster record. The spec's lists pass against their records:
//! the genesis roster, ffgLog's days, and anchorActivity's fixes, which
//! hold first-day entries. Then each check is proven on its own, with a
//! list or a record that breaks it alone and its own error: the order, a
//! pubkey not its keyId's, the LT-sum top and W, the keys and accounts
//! counts, F and X against W - F, and the rosterRoot over the record's
//! fields. Where a record's field is changed, the rosterRoot is made over
//! the changed fields, so only the check of that field can refuse it.

mod common;

use chain_exec::consensus::roster::{root, top_of, verify_kept, verify_list, Snapshot};
use chain_exec::consensus::RosterEntry;
use chain_exec::typed::Roster;
use chain_exec::ExecError;
use chain_tx::hash::{unhex, unhex32, B32};
use serde_json::Value as Json;

const N0: u32 = 20_769;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&common::exact(&std::fs::read_to_string(path).unwrap())).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn n(v: &Json) -> u64 {
    common::int(v) as u64
}

fn entries(v: &Json) -> Vec<RosterEntry> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|e| RosterEntry {
            key_id: b32(&e["keyId"]),
            pubkey: unhex(e["pubkey"].as_str().unwrap()).unwrap().try_into().unwrap(),
            account: b32(&e["account"]),
            weight: n(&e["weight"]),
            first: e.get("first").is_some_and(|f| n(f) == 1),
            active: e.get("active").is_some_and(|f| n(f) == 1),
        })
        .collect()
}

fn record(r: &Json) -> Roster {
    Roster {
        roster_root: b32(&r["rosterRoot"]),
        top: b32(&r["top"]),
        keys: n(&r["keys"]) as u32,
        accounts: n(&r["accounts"]) as u32,
        w: n(&r["W"]),
        x: n(&r["X"]),
        f: r.get("F").map_or(0, n),
        flags: n(&r["flags"]) as u8,
    }
}

/// The spec's lists with their records and days.
fn lists(v: &Json) -> Vec<(u32, Roster, Vec<RosterEntry>)> {
    let g = &v["8"]["genesis"]["roster"];
    let mut out = vec![(N0, record(&g["record"]), entries(&g["entries"]))];
    for (d, r) in v["8"]["ffgLog"]["rosters"].as_object().unwrap() {
        out.push((d.parse().unwrap(), record(&r["record"]), entries(&r["entries"])));
    }
    for f in v["8"]["anchorActivity"]["fixes"].as_array().unwrap() {
        out.push((n(&f["day"]) as u32, record(&f["record"]), entries(&f["entries"])));
    }
    out
}

/// `r` with its rosterRoot made over its own fields.
fn rooted(day: u32, r: Roster) -> Roster {
    Roster { roster_root: root(day, r.keys, &r.top, r.w, r.x, r.f), ..r }
}

fn refused(why: &'static str) -> Result<(), ExecError> {
    Err(ExecError::Invariant(why))
}

const ORDER: &str = "a roster list not ascending by keyId";
const PUBKEY: &str = "a roster entry whose keyId is not its pubkey's";
const TOP: &str = "a roster list whose LT-sum top or W is not its record's";
const COUNTS: &str = "a roster list whose keys or accounts are not its record's";
const BOTH: &str = "a roster entry both first-day and active";
const F: &str = "a roster list whose F is not its record's";
const X: &str = "a roster list whose X is not its active entries' weight";
const ROOT: &str = "a Roster record whose rosterRoot is not over its fields";

#[test]
fn the_spec_lists_pass() {
    let v = vectors();
    let cases = lists(&v);
    assert!(cases.len() >= 5);
    assert!(cases.iter().any(|c| c.2.iter().any(|e| e.first)), "a list with first-day entries");
    for (d, r, l) in &cases {
        assert_eq!(verify_list(*d, r, l), Ok(()), "day {d}");
        assert_eq!(rooted(*d, r.clone()), *r, "day {d}: its root is over its fields");
    }
}

#[test]
fn each_check_refuses_on_its_own() {
    let v = vectors();
    let cases = lists(&v);
    // A list with first-day entries, active ones and two distinct weights,
    // and accounts of more than one key.
    let (d, r, l) = cases
        .iter()
        .find(|c| c.2.iter().any(|e| e.first) && c.2.iter().any(|e| e.active))
        .cloned()
        .expect("a list with first-day and active entries");
    let check = |r: &Roster, l: &[RosterEntry]| verify_list(d, r, l);
    // The order: two entries swapped.
    let mut x = l.clone();
    x.swap(0, 1);
    assert_eq!(check(&r, &x), refused(ORDER), "swapped entries");
    // A pubkey not its keyId's, and a keyId not its pubkey's.
    let mut x = l.clone();
    x[0].pubkey = l[1].pubkey;
    assert_eq!(check(&r, &x), refused(PUBKEY), "another pubkey");
    let mut x = l.clone();
    x[0].key_id[31] ^= 1;
    assert_eq!(check(&r, &x), refused(PUBKEY), "another keyId");
    // The leaves: weights swapped, another account, another first-day flag;
    // each moves the LT-sum top.
    let (i, j) = (0..l.len())
        .flat_map(|i| (i + 1..l.len()).map(move |j| (i, j)))
        .find(|(i, j)| l[*i].weight != l[*j].weight)
        .unwrap();
    let mut x = l.clone();
    (x[i].weight, x[j].weight) = (l[j].weight, l[i].weight);
    assert_eq!(check(&r, &x), refused(TOP), "swapped weights");
    let mut x = l.clone();
    x[0].account[31] ^= 1;
    assert_eq!(check(&r, &x), refused(TOP), "another account");
    let mut x = l.clone();
    x[0].first = !x[0].first;
    assert_eq!(check(&r, &x), refused(TOP), "another first-day flag");
    let mut x = l.clone();
    x[0].active = !x[0].active;
    assert_eq!(check(&r, &x), refused(TOP), "another active flag");
    // W one above the list's, its root made over it.
    assert_eq!(check(&rooted(d, Roster { w: r.w + 1, ..r.clone() }), &l), refused(TOP), "another W");
    // The counts: keys one more, its root made over it; accounts one more,
    // which the root does not bind.
    assert_eq!(check(&rooted(d, Roster { keys: r.keys + 1, ..r.clone() }), &l), refused(COUNTS), "keys");
    assert_eq!(check(&Roster { accounts: r.accounts + 1, ..r.clone() }, &l), refused(COUNTS), "accounts");
    assert_eq!(check(&Roster { accounts: r.accounts - 1, ..r.clone() }, &l), refused(COUNTS), "accounts less one");
    // fix8c: F one off the first-day entries' sum and X one off the active
    // entries', each with its root made over it; X at W - F is refused
    // too unless every other entry is active.
    assert_eq!(check(&rooted(d, Roster { f: r.f + 1, ..r.clone() }), &l), refused(F), "F one more");
    assert_eq!(check(&rooted(d, Roster { f: r.f - 1, ..r.clone() }), &l), refused(F), "F one less");
    assert_eq!(check(&rooted(d, Roster { x: r.x + 1, ..r.clone() }), &l), refused(X), "X one more");
    assert_eq!(check(&rooted(d, Roster { x: r.x - 1, ..r.clone() }), &l), refused(X), "X one less");
    if r.x != r.w - r.f {
        assert_eq!(check(&rooted(d, Roster { x: r.w - r.f, ..r.clone() }), &l), refused(X), "X at W - F");
    }
    // A first-day entry marked active, its leaves' top in the record.
    let k = l.iter().position(|e| e.first).unwrap();
    let mut x = l.clone();
    x[k].active = true;
    let leaves: Vec<(B32, u64)> = x.iter().map(chain_exec::consensus::roster::leaf).collect();
    let (top, _) = chain_exec::consensus::roster::sum_top(&leaves).unwrap();
    assert_eq!(check(&rooted(d, Roster { top, ..r.clone() }), &x), refused(BOTH), "first-day and active");
    // The root: another root, and another day's root. X changed under the
    // old root is refused by the active entries' sum, which comes first.
    assert_eq!(check(&Roster { roster_root: [1; 32], ..r.clone() }, &l), refused(ROOT), "another rosterRoot");
    assert_eq!(verify_list(d + 1, &r, &l), refused(ROOT), "another day's root");
    if r.x > 0 {
        assert_eq!(check(&Roster { x: r.x - 1, ..r.clone() }, &l), refused(X), "X under the old root");
    }
}

/// Rule version 19: a list kept past its Roster record, while a NETWORK
/// proposal names it, is proved at a restart against what the proposal
/// keeps (`verify_kept`): its day, its top, its keys, W - F and X, and the
/// root it is kept under. The spec's lists pass; each part changed alone,
/// or another root, is refused.
#[test]
fn a_kept_list_is_proved_by_its_snapshot() {
    let v = vectors();
    for (d, r, l) in lists(&v) {
        let s = Snapshot { day: d, top: r.top, keys: r.keys, total: r.w - r.f, active: r.x };
        assert_eq!(verify_kept(&r.roster_root, &s, &l), Ok(()), "day {d}");
        assert_eq!(top_of(&l), Ok(r.top), "day {d}: its top");
        let kept = |s: Snapshot| verify_kept(&r.roster_root, &s, &l);
        assert_eq!(kept(Snapshot { day: d + 1, ..s }), refused(ROOT), "day {d}: another day");
        assert_eq!(kept(Snapshot { top: [1; 32], ..s }), refused(TOP), "day {d}: another top");
        assert_eq!(kept(Snapshot { keys: s.keys + 1, ..s }), refused(COUNTS), "day {d}: another keys");
        assert_eq!(kept(Snapshot { total: s.total - 1, ..s }), refused(F), "day {d}: another W - F");
        assert_eq!(kept(Snapshot { active: s.active + 1, ..s }), refused(X), "day {d}: another X");
        assert_eq!(verify_kept(&[2; 32], &s, &l), refused(ROOT), "day {d}: another root");
        assert_eq!(
            kept(Snapshot { total: r.w + 1, ..s }),
            refused("a kept roster list whose W is below its snapshot's W - F"),
            "day {d}: W - F above W"
        );
    }
}
