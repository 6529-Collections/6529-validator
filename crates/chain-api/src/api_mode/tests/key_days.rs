//! `GET /v1/identities/{p}/validators/days` and
//! `/v1/wallets/{W}/validators/days`: each of an identity's validator keys
//! with the days it signed and missed, from the node's record of the
//! chain's award marks; the days a read gives, by default and as asked,
//! and its bounds; the days the record doesn't hold; 404 `no_identity` on
//! both routes and `not_found` only for a path no route has; and 503 while
//! the node's chain or record isn't read.

use std::collections::BTreeSet;
use std::sync::RwLock;

use chain_exec::typed::{BlsKey, KeyAuth, KeyAuthAt, ValidatorAuth};
use chain_node::read::days::{DayKeys, DaysRead, KeyDaysRead};
use chain_node::read::{ChainRead, Point};
use chain_node::store::index::Index;

use super::*;

fn key_id(n: u8) -> B32 {
    let mut k = [0x6b; 32];
    k[31] = n;
    k
}

/// Account `a`'s applied authorization naming `list` in KeyAuthAt order,
/// each `(id, status)`: the id's last byte is every byte of its public key,
/// so its code is that byte four times.
fn authorize(s: &mut State, a: &B32, w: [u8; 20], list: &[(u8, u8)]) {
    let named = list.iter().filter(|k| k.1 == KeyAuth::NAMED).count() as u8;
    let va =
        ValidatorAuth { wallet: w, keys: named, listed: list.len() as u8, weight: 100, ..ValidatorAuth::default() };
    typed::put(s, &keys::validator_auth(a), &va).unwrap();
    for (i, (id, status)) in list.iter().enumerate() {
        let k = key_id(*id);
        typed::put(s, &keys::key_auth_at(a, i as u8), &KeyAuthAt { key_id: k }).unwrap();
        let share = if *status == KeyAuth::NAMED { 10_000 } else { 0 };
        let ka =
            KeyAuth { account: *a, pubkey: BlsKey([*id; 48]), share, status: *status, changed_day: 1, index: i as u8 };
        typed::put(s, &keys::key_auth(&k), &ka).unwrap();
    }
}

/// Identity 1's keys: wallet 1's 0x1a (named) and 0x1b (dropped), none of
/// wallet 2's, and its own account's 0x3a. Identity 2 has none.
fn with_keys() -> State {
    let mut s = state();
    let (n, d) = (KeyAuth::NAMED, KeyAuth::DROPPED);
    authorize(&mut s, &address_word(&wallet(1)), wallet(1), &[(0x1a, n), (0x1b, d)]);
    authorize(&mut s, &pid(1), [0; 20], &[(0x3a, n)]);
    s
}

/// A day as the record keeps it: its list's keys, and those that signed.
fn day(d: u32, listed: &[u8], signed: &[u8]) -> Arc<DayKeys> {
    let mut ids: Vec<u8> = listed.to_vec();
    ids.sort_unstable();
    let mut bits = vec![0u8; ids.len().div_ceil(8)];
    for (i, id) in ids.iter().enumerate() {
        if signed.contains(id) {
            bits[i / 8] |= 1 << (i % 8);
        }
    }
    let listed = ids.into_iter().map(key_id).collect();
    Arc::new(DayKeys { day: d, closed_by: [d as u8; 32], closed_at: u64::from(d), listed, signed: bits })
}

/// Days 100, 101, 103 and 104 held, 102 not: 0x1b off 103's list, and
/// another identity's key 0x99 on 104's.
fn record() -> KeyDaysRead {
    let days = vec![
        day(100, &[0x1a, 0x1b, 0x3a], &[0x1a, 0x3a]),
        day(101, &[0x1a, 0x1b, 0x3a], &[0x1a]),
        day(103, &[0x1a, 0x3a], &[0x3a]),
        day(104, &[0x1a, 0x1b, 0x3a, 0x99], &[0x1a, 0x1b, 0x3a, 0x99]),
    ];
    KeyDaysRead { days }
}

fn point(height: u64) -> Point {
    Point { root: [height as u8; 32], slot: height, height, time_ms: T0 + height * 30_000 }
}

/// The node's read with `days`, the finalized state's TDH day 106.
fn chain_read(days: DaysRead) -> Arc<ChainRead> {
    Arc::new(ChainRead {
        head: point(6),
        finalized: point(5),
        finalized_epoch: 0,
        finalized_tdh_day: 106,
        safe: point(5),
        safe_epoch: 0,
        above_final: BTreeSet::new(),
        base_fees: Vec::new(),
        schedule: Arc::new(schedule()),
        own: Arc::new(Vec::new()),
        accounts: Vec::new(),
        day: None,
        state_records: 0,
        index: Arc::new(RwLock::new(Index::in_memory())),
        at_ms: T0 + 6 * 30_000,
        days: Arc::new(days),
    })
}

/// A driver whose read is `read` (none before the node's first read).
fn driver_of(read: Option<Arc<ChainRead>>) -> Driver {
    let relay: RelayFn = Arc::new(|_, _| false);
    let holds: HoldsFn = Arc::new(|_, _| false);
    Driver { relay, holds, read: Arc::new(move || read.clone()) }
}

fn read_of(keys: KeyDaysRead) -> Option<Arc<ChainRead>> {
    Some(chain_read(DaysRead { keys: Arc::new(keys), ..DaysRead::default() }))
}

fn hub_with(name: &str, s: &State, keys: KeyDaysRead) -> Arc<Hub> {
    let hub = hub(name);
    hub.set_views(views_of(s, None));
    hub.set_driver(driver_of(read_of(keys)));
    hub
}

fn path(p: &B32, query: &str) -> String {
    format!("/v1/identities/{}/validators/days{query}", h32(p))
}

fn code(hub: &Hub, path: &str) -> (u16, J) {
    let r = get(hub, path);
    (r.status, r.json()["error"]["code"].clone())
}

/// Every key of the identity in `/validators`' order, its wallet or its
/// account, with the days of the range held it signed and missed; the
/// days held, the first to the last, and the gaps between. The same from
/// each of its wallets.
#[test]
fn an_identitys_keys_with_the_days_they_signed_and_missed() {
    let hub = hub_with("key-days", &with_keys(), record());
    let p = pid(1);
    let j = ok(&hub, &path(&p, "?from=100&to=104"));
    fn row(id: u8, status: &str, signed: &[u32], missed: &[u32]) -> J {
        json!({
            "keyId": h32(&key_id(id)),
            "code": format!("{id:02x}{id:02x}{id:02x}{id:02x}"),
            "status": status,
            "listed": signed.len() + missed.len(),
            "signed": signed,
            "missed": missed,
        })
    }
    let mut k1a = row(0x1a, "named", &[100, 101, 104], &[103]);
    let mut k1b = row(0x1b, "dropped", &[104], &[100, 101]);
    let mut k3a = row(0x3a, "named", &[100, 103, 104], &[101]);
    k1a["wallet"] = json!(h(&wallet(1)));
    k1b["wallet"] = json!(h(&wallet(1)));
    k3a["account"] = json!(h32(&p));
    let want = json!({
        "principalId": h32(&p),
        "from": 100,
        "to": 104,
        "held": { "from": 100, "to": 104 },
        "gaps": [102],
        "keys": [k1a, k1b, k3a],
    });
    assert_eq!(j["data"], want);
    // A range inside the record: its days alone.
    let d = ok(&hub, &path(&p, "?from=101&to=103"))["data"].clone();
    assert_eq!((d["held"].clone(), d["gaps"].clone()), (json!({ "from": 101, "to": 103 }), json!([102])));
    let k = &d["keys"];
    assert_eq!((k[0]["signed"].clone(), k[0]["missed"].clone()), (json!([101]), json!([103])));
    assert_eq!((k[1]["listed"].clone(), k[1]["missed"].clone()), (json!(1), json!([101])), "0x1b off 103's list");
    // By either wallet: the same answer.
    for w in [wallet(1), wallet(2)] {
        let by = ok(&hub, &format!("/v1/wallets/{}/validators/days?from=100&to=104", h(&w)));
        assert_eq!(by["data"], want);
    }
}

/// Without `from` and `to`: the 41 days to the newest held. `to` alone:
/// the 41 days to it. `from` alone: 64 days from it, at most to the
/// newest, and at least the day itself. The record's days outside a range
/// count in no key's lists.
#[test]
fn the_days_a_read_gives_by_default_and_as_asked() {
    let hub = hub_with("key-days-range", &with_keys(), record());
    let p = pid(1);
    let range = |q: &str| {
        let d = ok(&hub, &path(&p, q))["data"].clone();
        (d["from"].clone(), d["to"].clone(), d["held"].clone(), d["keys"][0]["listed"].clone())
    };
    let all = json!({ "from": 100, "to": 104 });
    assert_eq!(range(""), (json!(64), json!(104), all.clone(), json!(4)));
    assert_eq!(range("?to=101"), (json!(61), json!(101), json!({ "from": 100, "to": 101 }), json!(2)));
    assert_eq!(range("?from=103"), (json!(103), json!(104), json!({ "from": 103, "to": 104 }), json!(2)));
    assert_eq!(range("?from=200"), (json!(200), json!(200), J::Null, json!(0)));
    assert_eq!(range("?from=&to="), (json!(64), json!(104), all, json!(4)), "empty values: the defaults");
    // At most 64 days a read; the 64th day's read answers.
    assert_eq!(range("?from=41&to=104").3, json!(4));
    let d = ok(&hub, &path(&p, "?from=40"))["data"].clone();
    assert_eq!((d["from"].clone(), d["to"].clone()), (json!(40), json!(103)), "64 days from 40");
}

/// More than 64 days, `from` after `to`, a value that isn't a day number,
/// or a read pinned to a height: 400. No such identity on either route:
/// 404 `no_identity`. A path below the route: `not_found`, a gateway
/// without the route's answer.
#[test]
fn the_reads_refusals() {
    let hub = hub_with("key-days-refusals", &with_keys(), record());
    let p = pid(1);
    let bad = (400, json!("bad_request"));
    // The finalized height itself: the days don't follow a pin.
    assert_eq!(code(&hub, &path(&p, "?height=10")), bad, "pinned");
    let wallet_path = |q: &str| format!("/v1/wallets/{}/validators/days{q}", h(&wallet(1)));
    assert_eq!(code(&hub, &wallet_path("?height=10")), bad, "pinned, by a wallet");
    assert_eq!(get(&hub, &wallet_path("")).status, 200);
    assert_eq!(code(&hub, &path(&p, "?from=40&to=104")), bad, "65 days");
    assert_eq!(code(&hub, &path(&p, "?from=104&to=103")), bad, "from after to");
    assert_eq!(code(&hub, &path(&p, "?from=x")), bad);
    assert_eq!(code(&hub, &path(&p, "?to=-1")), bad);
    assert_eq!(code(&hub, &path(&p, "?to=4294967296")), bad, "past a u32");
    assert_eq!(get(&hub, "/v1/identities/0x12/validators/days").status, 400);
    assert_eq!(get(&hub, "/v1/wallets/0x12/validators/days").status, 400);
    let no_identity = (404, json!("no_identity"));
    assert_eq!(code(&hub, &path(&[0xEE; 32], "")), no_identity);
    let by_wallet = format!("/v1/wallets/{}/validators/days", h(&wallet(9)));
    assert_eq!(code(&hub, &by_wallet), no_identity, "a wallet in no identity");
    let not_found = (404, json!("not_found"));
    assert_eq!(code(&hub, &format!("{}/x", path(&p, ""))), not_found);
    assert_eq!(code(&hub, &format!("/v1/wallets/{}/validators/days/x", h(&wallet(1)))), not_found);
    // No such identity is 404 before the node's chain is asked.
    let bare = super::hub("key-days-no-driver-404");
    assert_eq!(code(&bare, &path(&[0xEE; 32], "")), no_identity);
}

/// An identity with no validator keys: no rows. A record with no day held:
/// every key's lists empty, `held` null, and the default range ends the
/// day before the finalized state's TDH day, the newest it could hold.
#[test]
fn no_keys_and_no_days_held() {
    let hub = hub_with("key-days-empty", &with_keys(), record());
    let d = ok(&hub, &path(&pid(2), ""))["data"].clone();
    assert_eq!(d["keys"], json!([]));
    assert_eq!(d["held"], json!({ "from": 100, "to": 104 }), "the days held still said");
    let hub = hub_with("key-days-none-held", &with_keys(), KeyDaysRead::default());
    let d = ok(&hub, &path(&pid(1), ""))["data"].clone();
    assert_eq!((d["from"].clone(), d["to"].clone()), (json!(65), json!(105)));
    assert_eq!((d["held"].clone(), d["gaps"].clone()), (J::Null, json!([])));
    assert_eq!(d["keys"].as_array().map(Vec::len), Some(3));
    for k in d["keys"].as_array().unwrap() {
        assert_eq!((k["listed"].clone(), k["signed"].clone(), k["missed"].clone()), (json!(0), json!([]), json!([])));
    }
}

/// 503, never an empty answer, while the node's chain isn't running, its
/// first read hasn't come, or it is still reading its record with no day
/// held; a record being read again that holds days answers.
#[test]
fn unavailable_until_the_nodes_record_is_read() {
    let s = with_keys();
    let p = pid(1);
    let unavailable = (503, json!("unavailable"));
    let hub = hub("key-days-503");
    hub.set_views(views_of(&s, None));
    assert_eq!(code(&hub, &path(&p, "")), unavailable, "no driver");
    hub.set_driver(driver_of(None));
    assert_eq!(code(&hub, &path(&p, "")), unavailable, "no read yet");
    let building =
        |keys: KeyDaysRead| Some(chain_read(DaysRead { building: true, keys: Arc::new(keys), ..DaysRead::default() }));
    hub.set_driver(driver_of(building(KeyDaysRead::default())));
    assert_eq!(code(&hub, &path(&p, "")), unavailable, "still reading, no day held");
    hub.set_driver(driver_of(building(record())));
    assert_eq!(ok(&hub, &path(&p, ""))["data"]["held"], json!({ "from": 100, "to": 104 }));
}
