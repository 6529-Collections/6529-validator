//! `GET /v1/validators/days/{day}`: the chain's list of validators for a
//! day, as the read's state holds its Roster record and the read tap copied
//! its list: the record's counts; rows by keyId, each with its account's
//! wallet and identity; paging and its limits; a KEPT day; an empty list;
//! 404 `no_day` for a day the read holds no record of, and `not_found` only
//! for a path no route has (what a node without the route answers); 503 for
//! a list not copied yet; the tap's copy and prune; the head's next day;
//! and a node's identity route answering as API mode.
//!
//! Every handle, wallet and figure here is made up.

use std::collections::BTreeSet;

use chain_exec::consensus::RosterEntry;
use chain_exec::typed::Roster;
use chain_node::read::RosterRead;

use super::super::taps::publish_with_lists;
use super::*;

/// The test's day.
const D: u32 = 20_800;

/// The days the read's state holds: D-1, D, D+1 (KEPT) and D+2 (1,005
/// keys).
const DAYS: [u32; 4] = [D - 1, D, D + 1, D + 2];

fn key_id(n: u16) -> B32 {
    let mut k = [0x4b; 32];
    k[30..].copy_from_slice(&n.to_be_bytes());
    k
}

/// Key `n`'s entry: its public key ends c0de and `n`, so its code is
/// `c0de` and `n` in four hex digits.
fn entry(n: u16, account: B32, weight: u64, first: bool, active: bool) -> RosterEntry {
    let mut pubkey = [0u8; 48];
    pubkey[44..46].copy_from_slice(&[0xc0, 0xde]);
    pubkey[46..].copy_from_slice(&n.to_be_bytes());
    RosterEntry { key_id: key_id(n), pubkey, account, weight, first, active }
}

/// Day `d`'s list, ascending by keyId. D's: identity A's wallet 1 with two
/// keys, identity B's own account, and wallet 7, bound to no identity and
/// on its first day. D-1's: the first three. D+1 is KEPT, so its list is
/// D's again. D+2's: 1,005 keys of wallet 9.
fn list_of(d: u32) -> Vec<RosterEntry> {
    let day = vec![
        entry(1, address_word(&wallet(1)), 400, false, true),
        entry(2, pid(2), 300, false, true),
        entry(3, address_word(&wallet(1)), 200, false, true),
        entry(4, address_word(&wallet(7)), 100, true, false),
    ];
    if d == D - 1 {
        day[..3].to_vec()
    } else if d == D + 2 {
        (1..=1_005).map(|n| entry(n, address_word(&wallet(9)), 1, false, true)).collect()
    } else {
        day
    }
}

fn root_of(d: u32) -> B32 {
    [0x30 + (d + 1 - D) as u8; 32]
}

/// Day `d`'s Roster record: its list's counts and weight, KEPT and
/// CAP_INACTIVE on D+1.
fn rec(d: u32) -> Roster {
    let l = list_of(d);
    let accounts = l.iter().map(|e| e.account).collect::<BTreeSet<_>>().len() as u32;
    let w: u64 = l.iter().map(|e| e.weight).sum();
    let flags = if d == D + 1 { Roster::KEPT | Roster::CAP_INACTIVE } else { 0 };
    Roster { roster_root: root_of(d), keys: l.len() as u32, accounts, w, x: w, f: 0, flags, ..Roster::default() }
}

/// `state()` holding the Roster records of `days`.
fn held_state(days: &[u32]) -> State {
    let mut s = state();
    for &d in days {
        typed::put(&mut s, &keys::roster(d), &rec(d)).unwrap();
    }
    s
}

/// A node's store of lists, each under its day and root.
struct Lists(Vec<(u32, B32, Vec<RosterEntry>)>);

impl RosterRead for Lists {
    fn list(&self, day: u32, root: &B32) -> Option<&[RosterEntry]> {
        self.0.iter().find(|(d, r, _)| *d == day && r == root).map(|(_, _, l)| l.as_slice())
    }
}

fn store_of(days: &[u32]) -> Lists {
    Lists(days.iter().map(|&d| (d, root_of(d), list_of(d))).collect())
}

/// A hub whose read tap published `s` (head and finalized) over `lists`.
fn hub_over(name: &str, s: &State, lists: &Lists) -> Arc<Hub> {
    let hub = Hub::open(&dir(name)).unwrap();
    publish_with_lists(&hub, &held_lists(), lists, views_of(s, None));
    hub
}

fn world_hub(name: &str) -> Arc<Hub> {
    hub_over(name, &held_state(&DAYS), &store_of(&DAYS))
}

fn path(day: u32, q: &str) -> String {
    format!("/v1/validators/days/{day}{q}")
}

/// A refusal's status and code.
fn refused(hub: &Hub, p: &str) -> (u16, J) {
    let r = get(hub, p);
    (r.status, r.json()["error"]["code"].clone())
}

fn key_ids(rows: &J) -> Vec<String> {
    rows.as_array().unwrap().iter().map(|r| r["keyId"].as_str().unwrap().to_string()).collect()
}

/// Every page of day `day`'s rows at `limit`, following `next`: the keyIds
/// given and each page's row count. Each page's `next` must be its last
/// row's keyId and past the cursor it was asked after, so a walk always
/// ends; past 1,010 pages it fails.
fn walk(hub: &Hub, day: u32, limit: usize) -> (Vec<String>, Vec<usize>) {
    let (mut seen, mut pages, mut after) = (Vec::new(), Vec::new(), None::<String>);
    loop {
        assert!(pages.len() < 1_010, "day {day} at limit {limit}: a walk that doesn't end");
        let q = match &after {
            Some(a) => format!("?limit={limit}&after={a}"),
            None => format!("?limit={limit}"),
        };
        let j = ok(hub, &path(day, &q));
        let ids = key_ids(&j["data"]["rows"]);
        pages.push(ids.len());
        let Some(n) = j["next"].as_str().map(str::to_string) else {
            seen.extend(ids);
            return (seen, pages);
        };
        assert_eq!(Some(&n), ids.last(), "next is the page's last row");
        assert!(after.as_ref().is_none_or(|a| n > *a), "next {n} after {after:?}: the cursor must move on");
        seen.extend(ids);
        after = Some(n);
    }
}

/// The record's fields, then each key ascending by keyId with its code,
/// account and weight; a wallet's account gives its wallet and the
/// identity it is bound to, an identity's own account the identity
/// itself, a wallet bound to none no identity.
#[test]
fn a_days_list_gives_its_record_and_each_key_with_its_wallet_and_identity() {
    let hub = world_hub("vdays-found");
    let j = ok(&hub, &path(D, ""));
    let d = &j["data"];
    assert_eq!((d["day"].clone(), d["rosterRoot"].clone()), (json!(D), json!(h32(&root_of(D)))));
    assert_eq!((d["keys"].clone(), d["accounts"].clone(), d["weight"].clone()), (json!(4), json!(3), json!("1000")));
    assert_eq!((d["flags"].clone(), d["kept"].clone()), (json!(0), json!(false)));
    assert_eq!(j["next"], J::Null, "one page holds it all");
    assert_eq!(key_ids(&d["rows"]), (1..=4).map(|n| h32(&key_id(n))).collect::<Vec<_>>());
    let rows = d["rows"].as_array().unwrap();
    assert_eq!(
        rows[0],
        json!({
            "keyId": h32(&key_id(1)),
            "code": "c0de0001",
            "account": h32(&address_word(&wallet(1))),
            "wallet": h(&wallet(1)),
            "principalId": h32(&pid(1)),
            "weight": "400",
            "first": false,
            "active": true,
        })
    );
    // B's own account: no wallet; the account is the identity.
    assert_eq!((rows[1]["wallet"].clone(), rows[1]["principalId"].clone()), (J::Null, json!(h32(&pid(2)))));
    assert_eq!(rows[1]["account"], json!(h32(&pid(2))));
    // A's second key, on the same wallet.
    assert_eq!(rows[2]["wallet"], json!(h(&wallet(1))));
    assert_eq!(rows[2]["principalId"], json!(h32(&pid(1))));
    // Wallet 7 is bound to no identity, on its first day and not active.
    assert_eq!((rows[3]["wallet"].clone(), rows[3]["principalId"].clone()), (json!(h(&wallet(7))), J::Null));
    assert_eq!((rows[3]["first"].clone(), rows[3]["active"].clone()), (json!(true), json!(false)));
}

/// Pages by keyId give every row once, in order: `after` is the last
/// keyId given, `next` null on the last page. `limit` is kept between 1
/// and 1,000: 0 gives one row, 5,000 gives 1,000.
#[test]
fn rows_page_by_key_id_each_once_and_a_limit_is_kept_between_1_and_1000() {
    let hub = world_hub("vdays-pages");
    let all: Vec<String> = (1..=4).map(|n| h32(&key_id(n))).collect();
    assert_eq!(walk(&hub, D, 1), (all.clone(), vec![1, 1, 1, 1]));
    assert_eq!(walk(&hub, D, 3), (all.clone(), vec![3, 1]));
    assert_eq!(walk(&hub, D, 4), (all, vec![4]));
    let (big, pages) = walk(&hub, D + 2, 5_000);
    assert_eq!(pages, vec![1_000, 5], "at most 1,000 a page");
    assert_eq!(big, (1..=1_005).map(|n| h32(&key_id(n))).collect::<Vec<_>>());
    let j = ok(&hub, &path(D, "?limit=0"));
    assert_eq!((key_ids(&j["data"]["rows"]).len(), j["next"].clone()), (1, json!(h32(&key_id(1)))), "at least one");
    // A cursor below every key starts at the first; one above them all
    // gives no row and no next page.
    let low = ok(&hub, &path(D, &format!("?after={}", h32(&[0; 32]))));
    assert_eq!(key_ids(&low["data"]["rows"]).len(), 4);
    let high = ok(&hub, &path(D, &format!("?after={}", h32(&[0xff; 32]))));
    assert_eq!((key_ids(&high["data"]["rows"]).len(), high["next"].clone()), (0, J::Null));
}

/// A profile can find a single key at the height it read the identity.
#[test]
fn a_roster_lookup_at_a_pinned_height_starts_after_the_previous_key() {
    let hub = world_hub("vdays-pinned");
    let first = ok(&hub, &path(D, ""));
    let height = first["read"]["height"].as_u64().unwrap();
    let after = h32(&key_id(2));
    let row = ok(&hub, &path(D, &format!("?height={height}&after={after}&limit=1")));
    assert_eq!(row["read"]["height"], height);
    assert_eq!(key_ids(&row["data"]["rows"]), vec![h32(&key_id(3))]);
    assert_eq!(row["next"], h32(&key_id(3)));
}

/// A page cut by the hub's byte budget ends at the last row that fits, and
/// its `next` is that row's keyId: a walk gives every key once, in order,
/// over more pages than the count alone needs.
#[test]
fn a_page_cut_by_bytes_goes_on_after_its_last_row() {
    let hub = world_hub("vdays-bytes");
    hub.set_page_bytes(1_024);
    let (seen, pages) = walk(&hub, D, 1_000);
    assert_eq!(seen, (1..=4).map(|n| h32(&key_id(n))).collect::<Vec<_>>());
    assert!(pages.len() > 1, "four rows of about 300 bytes don't fit 1 KiB: {pages:?}");
}

/// A day the read's state holds no Roster record of (dropped, not fixed
/// yet, or never) is 404 `no_day`, naming the days it holds, never a 200
/// with no rows; `not_found` is only for a path no route has, which is
/// what a node without this route answers for every day; a day, cursor or
/// limit that isn't one is 400.
#[test]
fn a_day_the_read_holds_no_record_of_is_no_day_and_not_found_is_only_for_no_route() {
    let hub = world_hub("vdays-absent");
    for d in [D - 2, D + 3, 0, u32::MAX] {
        assert_eq!(refused(&hub, &path(d, "")), (404, json!("no_day")), "day {d}");
    }
    let msg = get(&hub, &path(D - 2, "")).json()["error"]["message"].as_str().unwrap().to_string();
    assert!(msg.contains(&format!("it holds days {} to {}", D - 1, D + 2)), "{msg}");
    let none = hub_over("vdays-none", &state(), &store_of(&DAYS));
    let msg = get(&none, &path(D, "")).json()["error"]["message"].as_str().unwrap().to_string();
    assert!(msg.contains("it holds none"), "{msg}");
    let not_found = (404, json!("not_found"));
    assert_eq!(refused(&hub, &format!("{}/x", path(D, ""))), not_found);
    assert_eq!(refused(&hub, "/v1/validators/days"), not_found);
    assert_eq!(refused(&hub, "/v1/validators"), not_found);
    let bad = (400, json!("bad_request"));
    assert_eq!(refused(&hub, "/v1/validators/days/yesterday"), bad);
    assert_eq!(refused(&hub, &path(D, "?after=0x12")), bad);
    assert_eq!(refused(&hub, &path(D, "?limit=many")), bad);
}

/// A day whose record the read holds but whose list the node's store
/// didn't give the tap is 503, to ask again; the next pass copies it once
/// the store holds it.
#[test]
fn a_held_record_whose_list_isnt_copied_is_503_until_a_pass_copies_it() {
    let s = held_state(&DAYS);
    let mut lists = store_of(&DAYS);
    lists.0.retain(|(d, _, _)| *d != D);
    let hub = hub_over("vdays-uncopied", &s, &lists);
    assert_eq!(refused(&hub, &path(D, "")), (503, json!("unavailable")));
    assert_eq!(get(&hub, &path(D - 1, "")).status, 200, "the other days are there");
    publish_with_lists(&hub, &held_lists(), &store_of(&DAYS), views_of(&s, None));
    assert_eq!(get(&hub, &path(D, "")).status, 200);
}

/// A KEPT day (the fix left no key) gives the day before's list, each
/// key's first-day and active flags with it, under its own root, with
/// `kept` and the record's flags.
#[test]
fn a_kept_day_gives_the_day_befores_list_with_kept_set() {
    let hub = world_hub("vdays-kept");
    let kept = ok(&hub, &path(D + 1, ""))["data"].clone();
    let before = ok(&hub, &path(D, ""))["data"].clone();
    let flags = Roster::KEPT | Roster::CAP_INACTIVE;
    assert_eq!((kept["flags"].clone(), kept["kept"].clone()), (json!(flags), json!(true)));
    assert_eq!(kept["rows"], before["rows"]);
    assert_eq!(kept["rosterRoot"], json!(h32(&root_of(D + 1))));
}

/// A held record whose list is empty answers its record and no rows.
#[test]
fn a_day_with_an_empty_list_answers_its_record_and_no_rows() {
    let mut s = state();
    let empty = Roster { roster_root: [0x77; 32], ..Roster::default() };
    typed::put(&mut s, &keys::roster(D), &empty).unwrap();
    let hub = hub_over("vdays-empty", &s, &Lists(vec![(D, [0x77; 32], Vec::new())]));
    let j = ok(&hub, &path(D, ""));
    assert_eq!((j["data"]["keys"].clone(), j["data"]["rows"].clone()), (json!(0), json!([])));
    assert_eq!(j["next"], J::Null);
}

/// The read tap copies each list its views' states name once, and only
/// those; a list the next views name stays (the prune runs after the
/// views are held); once a later list is copied, a list no held view
/// names any more goes.
#[test]
fn the_read_tap_copies_each_list_once_and_drops_those_no_held_view_names() {
    let hub = Hub::open(&dir("vdays-tap")).unwrap();
    let lists = store_of(&[D - 1, D, D + 1, D + 2, D + 3, D + 4]);
    publish_with_lists(&hub, &held_lists(), &lists, views_of(&held_state(&DAYS), None));
    let first = hub.roster_list(D, &root_of(D)).expect("copied");
    assert!(hub.roster_list(D + 3, &root_of(D + 3)).is_none(), "a list no state names isn't copied");
    publish_with_lists(&hub, &held_lists(), &lists, views_of(&held_state(&DAYS), None));
    assert!(Arc::ptr_eq(&first, &hub.roster_list(D, &root_of(D)).unwrap()), "copied once");
    // The next fix: D+3 fixed, D-1 dropped from the state.
    let next = held_state(&[D, D + 1, D + 2, D + 3]);
    for _ in 0..RECENT_VIEWS {
        publish_with_lists(&hub, &held_lists(), &lists, views_of(&next, None));
    }
    assert!(hub.roster_list(D + 3, &root_of(D + 3)).is_some(), "the new day's stays");
    assert_eq!(get(&hub, &path(D + 3, "")).status, 200);
    assert_eq!(refused(&hub, &path(D - 1, "")), (404, json!("no_day")), "no view's state holds D-1");
    // The fix after: D+4 copied, and D-1's list, which no held view names, goes.
    let after = held_state(&[D + 1, D + 2, D + 3, D + 4]);
    publish_with_lists(&hub, &held_lists(), &lists, views_of(&after, None));
    assert!(hub.roster_list(D - 1, &root_of(D - 1)).is_none(), "no held view names it");
    assert!(hub.roster_list(D, &root_of(D)).is_some(), "older views still name D");
    assert!(hub.roster_list(D + 4, &root_of(D + 4)).is_some());
}

/// A day's record is fixed the day before, so the head's state holds the
/// next day's before the finalized one does: `at=head` reads it, the
/// default finalized read answers `no_day`. A node's own hub answers the
/// route at `/api/v1/chain/id/` as API mode does.
#[test]
fn the_head_holds_the_next_day_first_and_a_node_answers_as_api_mode() {
    let fin = held_state(&[D - 1, D]);
    let head = held_state(&[D - 1, D, D + 1]);
    let lists = store_of(&DAYS);
    let views = || {
        let mut v = views_of(&fin, None);
        v.head.state = head.fork();
        v
    };
    let api = Hub::open(&dir("vdays-head")).unwrap();
    publish_with_lists(&api, &held_lists(), &lists, views());
    assert_eq!(refused(&api, &path(D + 1, "")), (404, json!("no_day")));
    assert_eq!(ok(&api, &path(D + 1, "?at=head"))["data"]["kept"], json!(true));
    let local = Hub::local();
    publish_with_lists(&local, &held_lists(), &lists, views());
    for (day, query) in [(D, vec![]), (D + 1, vec![("at".to_string(), "head".to_string())]), (D + 1, vec![])] {
        let route = format!("validators/days/{day}");
        let mine = crate::identity_answer(&local, "GET", &route, &query, b"");
        let req = Request { method: "GET".into(), path: format!("/v1/{route}"), query, ..Request::default() };
        let theirs = routes::handle(&api, &req, &limits());
        assert_eq!(mine.status, theirs.status, "{route}");
        let (m, t): (J, J) = (serde_json::from_slice(&mine.body).unwrap(), theirs.json());
        assert_eq!((&m["data"], &m["next"], &m["error"]), (&t["data"], &t["next"], &t["error"]), "{route}");
    }
}
