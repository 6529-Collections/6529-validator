//! `GET /v1/identities/{p}/tdh`: an identity's TDH on a TDH day, by the
//! level's cap over the wallets bound to it at the read, and on the day
//! before, with the change; the refusals; pinned reads; the hub copying
//! the day before and keeping three days; and a node's identity route
//! answering as API mode.

use super::*;

/// The day before `state()`'s TDH day.
const BEFORE: u32 = TDH_DAY - 1;

/// A cluster of one wallet holding `tdh`.
fn lone(w: [u8; 20], tdh: u64) -> TdhLeaf {
    TdhLeaf { wallet: w, cid: chain_exec::tdh::lone_cid(&w), identity_tdh: tdh, wallet_tdh: tdh, wallet_count: 1 }
}

/// Day 2's wallet list: A's wallet 1 shares a cluster of 900 with wallet
/// 9, which isn't A's; A's wallet 2 is a cluster of its own; B's wallet 3
/// has 12.
fn leaves_before() -> Vec<TdhLeaf> {
    let split = [0x22; 32];
    vec![
        TdhLeaf { wallet: wallet(1), cid: split, identity_tdh: 900, wallet_tdh: 600, wallet_count: 2 },
        lone(wallet(2), 1_000),
        lone(wallet(3), 12),
        TdhLeaf { wallet: wallet(9), cid: split, identity_tdh: 900, wallet_tdh: 400, wallet_count: 2 },
    ]
}

/// The engine's lists: day 2's and `state()`'s day 3.
fn lists() -> HeldLists {
    let mut all = held_lists();
    all.insert(BEFORE, leaves_before(), Vec::new()).unwrap();
    all
}

/// `s` with day `day`'s TdhDay record, by `all`'s roots, and that day the
/// one execution reads when `current`.
fn on_day(s: &State, all: &HeldLists, day: u32, current: bool) -> State {
    let mut s = s.fork();
    let roots = all.roots(day).unwrap();
    let (wallet_root, wallet_count, changes_root) = (roots.wallet_root, roots.wallet_count, roots.changes_root);
    let record = TdhDay { wallet_root, wallet_count, changes_root, ..TdhDay::default() };
    typed::put(&mut s, &keys::tdh_day(day), &record).unwrap();
    if current {
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: day }).unwrap();
    }
    s
}

/// `state()`, reading day 3, with day 2's TdhDay record too.
fn two_days() -> State {
    on_day(&state(), &lists(), BEFORE, false)
}

/// A hub over `s` holding the lists of `days`.
fn hub_holding(name: &str, s: &State, days: &[u32]) -> Arc<Hub> {
    let hub = Hub::open(&dir(name)).unwrap();
    hub.set_views(views_of(s, None));
    let all = lists();
    for day in days {
        hub.add_tdh(TdhHeld::of(&all, *day).unwrap());
    }
    hub
}

fn path(p: &B32, q: &str) -> String {
    format!("/v1/identities/{}/tdh{q}", h32(p))
}

fn tdh(hub: &Hub, p: &B32, q: &str) -> J {
    ok(hub, &path(p, q))["data"].clone()
}

/// A read's (tdh, previousTdh, change).
fn figures(j: &J) -> (J, J, J) {
    (j["tdh"].clone(), j["previousTdh"].clone(), j["change"].clone())
}

/// A refusal's (status, code).
fn refusal(hub: &Hub, path: &str) -> (u16, J) {
    let r = get(hub, path);
    (r.status, r.json()["error"]["code"].clone())
}

/// A's TDH on day 3 is its whole cluster's 3,000, the level's figure; on
/// day 2 it was 1,540: wallet 1's cluster holds wallet 9, not A's, so it
/// counts min(600, 900 x 600 / 1,000) = 540, and wallet 2 its own 1,000.
/// B's fell from 12 to 0; C is on neither list.
#[test]
fn the_days_tdh_and_its_change() {
    let hub = hub_holding("tdh-change", &two_days(), &[BEFORE, TDH_DAY]);
    let a = pid(1);
    assert_eq!(
        tdh(&hub, &a, ""),
        json!({
            "principalId": h32(&a),
            "day": 3,
            "tdh": "3000",
            "previousDay": 2,
            "previousTdh": "1540",
            "change": "1460",
        })
    );
    assert_eq!(ok(&hub, &format!("/v1/levels/{}", h32(&a)))["data"]["tdh"], json!("3000"));
    assert_eq!(ok(&hub, &format!("/v1/level/{}", h32(&a)))["data"]["tdh"], json!("3000"));
    assert_eq!(figures(&tdh(&hub, &pid(2), "")), (json!("0"), json!("12"), json!("-12")), "B's fell");
    assert_eq!(figures(&tdh(&hub, &pid(3), "")), (json!("0"), json!("0"), json!("0")), "C on neither");
}

/// `?day=` reads that day and the one before it: day 2 alone, as the state
/// holds no TdhDay record of day 1; empty is the read's day.
#[test]
fn a_day_asked() {
    let hub = hub_holding("tdh-day", &two_days(), &[BEFORE, TDH_DAY]);
    let a = pid(1);
    let j = tdh(&hub, &a, "?day=2");
    assert_eq!((j["day"].clone(), j["previousDay"].clone()), (json!(2), J::Null));
    assert_eq!(figures(&j), (json!("1540"), J::Null, J::Null));
    assert_eq!(figures(&tdh(&hub, &a, "?day=3")), (json!("3000"), json!("1540"), json!("1460")));
    assert_eq!(tdh(&hub, &a, "?day=")["day"], json!(3));
}

/// The day before is null where this node holds no lists of it, and asked
/// for, 404; a day the state holds no TdhDay record of is 404; the day the
/// state reads, with no lists copied yet, is 503; a day that isn't a
/// number is 400.
#[test]
fn days_not_held() {
    let s = two_days();
    let hub = hub_holding("tdh-held", &s, &[TDH_DAY]);
    let a = pid(1);
    let j = tdh(&hub, &a, "");
    assert_eq!((j["day"].clone(), j["previousDay"].clone()), (json!(3), J::Null));
    assert_eq!(figures(&j), (json!("3000"), J::Null, J::Null));
    assert_eq!(refusal(&hub, &path(&a, "?day=2")), (404, json!("not_found")));
    let words = get(&hub, &path(&a, "?day=2")).json()["error"]["message"].clone();
    assert!(words.as_str().unwrap().contains("the current and previous day"), "{words}");
    assert_eq!(refusal(&hub, &path(&a, "?day=1")), (404, json!("not_found")));
    assert_eq!(refusal(&hub, &path(&a, "?day=4")), (404, json!("not_found")));
    assert_eq!(refusal(&hub, &path(&a, "?day=x")), (400, json!("bad_request")));
    let bare = hub_holding("tdh-bare", &s, &[]);
    assert_eq!(refusal(&bare, &path(&a, "")), (503, json!("unavailable")));
}

/// No such identity is 404 `no_identity`, never `not_found`, which a
/// gateway without the route gives; a path below it is `not_found`; a
/// malformed id is 400.
#[test]
fn no_identity_and_not_found() {
    let hub = hub("tdh-refusals");
    assert_eq!(refusal(&hub, &path(&[0xEE; 32], "")), (404, json!("no_identity")));
    assert_eq!(refusal(&hub, &format!("{}/x", path(&pid(1), ""))), (404, json!("not_found")));
    assert_eq!(get(&hub, "/v1/identities/0x12/tdh").status, 400);
}

/// Before the first TDH day: day null and TDH 0, as the level reads it.
#[test]
fn before_the_first_day() {
    let mut s = state();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 0 }).unwrap();
    let hub = hub_holding("tdh-none", &s, &[]);
    let p = pid(1);
    assert_eq!(
        tdh(&hub, &p, ""),
        json!({
            "principalId": h32(&p),
            "day": null,
            "tdh": "0",
            "previousDay": null,
            "previousTdh": null,
            "change": null,
        })
    );
    let mut explained = tdh(&hub, &p, "?breakdown=true");
    let parts = explained.as_object_mut().unwrap().remove("breakdown").unwrap();
    assert_eq!(explained, tdh(&hub, &p, ""));
    assert_eq!(
        parts,
        json!({
            "walletRoot":null, "tokenRoot":null, "wallets":[h(&wallet(1)), h(&wallet(2))], "parts":[],
        })
    );
}

/// `?height=` takes the views that held the height: before day 3 was
/// applied, the read's day is 2, and day 3 isn't there.
#[test]
fn a_pinned_read_takes_the_day_its_views_read() {
    let all = lists();
    let mut then = on_day(&state(), &all, BEFORE, true);
    chain_state::state::StateWrite::delete(&mut then, &keys::tdh_day(TDH_DAY)).unwrap();
    let hub = hub_holding("tdh-pinned", &then, &[BEFORE, TDH_DAY]);
    let mut v = views_of(&two_days(), None);
    v.finalized.at.height = 20;
    v.head.at.height = 22;
    hub.set_views(v);
    let a = pid(1);
    let j = tdh(&hub, &a, "?height=10");
    assert_eq!((j["day"].clone(), figures(&j)), (json!(2), (json!("1540"), J::Null, J::Null)));
    assert_eq!(figures(&tdh(&hub, &a, "")), (json!("3000"), json!("1540"), json!("1460")));
    assert_eq!(refusal(&hub, &path(&a, "?height=10&day=3")), (404, json!("not_found")));
}

/// The read tap's copy (`taps::copy_tdh`): the day a state reads and the
/// day before, each once; at the day's turn, with the head a day ahead,
/// the hub holds three days, and by copies alone a fourth drops the oldest
/// (`TDH_LISTS_KEPT`). A day before that the state no longer holds, or
/// holds under another root, is not copied.
#[test]
fn the_hub_copies_the_day_before() {
    use super::super::taps::copy_tdh;
    let mut all = lists();
    for day in [TDH_DAY + 1, TDH_DAY + 2] {
        all.insert(day, leaves(), Vec::new()).unwrap();
    }
    let root = |day: u32| all.roots(day).unwrap().wallet_root;
    let holds = |hub: &Hub| (BEFORE..=TDH_DAY + 2).filter(|d| hub.holds_tdh(*d, &root(*d))).collect::<Vec<_>>();
    let s3 = two_days();
    let hub = Hub::local();
    copy_tdh(&hub, &all, &s3);
    assert_eq!(holds(&hub), vec![2, 3]);
    let first = hub.tdh(TDH_DAY, &root(TDH_DAY)).unwrap();
    copy_tdh(&hub, &all, &s3);
    assert!(Arc::ptr_eq(&first, &hub.tdh(TDH_DAY, &root(TDH_DAY)).unwrap()), "copied once");
    // The turn: finalized on day 3, the head on day 4.
    let s4 = on_day(&s3, &all, TDH_DAY + 1, true);
    copy_tdh(&hub, &all, &s3);
    copy_tdh(&hub, &all, &s4);
    assert_eq!(holds(&hub), vec![2, 3, 4]);
    // The next turn: finalized on day 4, the head on day 5.
    let s5 = on_day(&s4, &all, TDH_DAY + 2, true);
    copy_tdh(&hub, &all, &s4);
    copy_tdh(&hub, &all, &s5);
    assert_eq!(holds(&hub), vec![3, 4, 5]);
    // Day 2's record gone, or under another root: day 3 alone.
    let fresh = Hub::local();
    copy_tdh(&fresh, &all, &state());
    assert_eq!(holds(&fresh), vec![3]);
    let mut other = two_days();
    let mut record: TdhDay = typed::get(&other, &keys::tdh_day(BEFORE)).unwrap();
    record.wallet_root = [0xdd; 32];
    typed::put(&mut other, &keys::tdh_day(BEFORE), &record).unwrap();
    let forked = Hub::local();
    copy_tdh(&forked, &all, &other);
    assert_eq!(holds(&forked), vec![3]);
}

/// A pass's copy, publish and prune (`taps::publish_with_tdh`): from the
/// day's turn the hub holds three days while a held view's state reads
/// the oldest; once the last such view leaves, that day's lists go. All
/// along, a read whose own state doesn't read the oldest day gets its
/// wallet, cluster and token lists refused as its TdhDay record is, though
/// the hub still holds them.
#[test]
fn the_day_before_the_day_before_goes_with_its_last_view() {
    use super::super::taps::publish_with_tdh;
    let mut all = lists();
    all.insert(TDH_DAY + 1, leaves(), Vec::new()).unwrap();
    let root = |day: u32| all.roots(day).unwrap().wallet_root;
    let holds = |hub: &Hub| (BEFORE..=TDH_DAY + 1).filter(|d| hub.holds_tdh(*d, &root(*d))).collect::<Vec<_>>();
    let views = |finalized: &State, head: &State| {
        let mut v = views_of(finalized, None);
        v.head.state = head.fork();
        v
    };
    // Day 3's state reads 3 and 2; day 4's reads 4 and 3, and has dropped
    // TdhDay[2] as the chain does once day 4 applies.
    let s3 = two_days();
    let mut s4 = on_day(&s3, &all, TDH_DAY + 1, true);
    chain_state::state::StateWrite::delete(&mut s4, &keys::tdh_day(BEFORE)).unwrap();
    let hub = Hub::open(&dir("tdh-prune")).unwrap();
    // A read's status and error.
    let answer = |path: &str| {
        let r = get(&hub, path);
        (r.status, r.json()["error"].clone())
    };
    let kinds = ["wallets", "identities", "tokens"];
    publish_with_tdh(&hub, &all, views(&s3, &s3));
    assert_eq!(holds(&hub), vec![2, 3]);
    // The turn: the head reads day 4, the finalized state still day 3.
    publish_with_tdh(&hub, &all, views(&s3, &s4));
    assert_eq!(holds(&hub), vec![2, 3, 4]);
    let gone = answer("/v1/tdh/days/2?at=head");
    assert_eq!((gone.0, gone.1["code"].clone()), (404, json!("not_found")));
    for list in kinds {
        assert_eq!(answer(&format!("/v1/tdh/days/2/{list}?at=head")), gone, "{list}");
    }
    assert_eq!(get(&hub, "/v1/tdh/days/2/wallets").status, 200, "the finalized state reads day 2");
    assert_eq!(ok(&hub, "/v1/tdh/days/2")["data"]["listsHeld"], json!(true));
    // Finality reaches day 4; the views that read day 2 are still held.
    publish_with_tdh(&hub, &all, views(&s4, &s4));
    assert_eq!(holds(&hub), vec![2, 3, 4]);
    let gone = answer("/v1/tdh/days/2");
    assert_eq!((gone.0, gone.1["code"].clone()), (404, json!("not_found")));
    for list in kinds {
        for at in ["", "?at=head"] {
            assert_eq!(answer(&format!("/v1/tdh/days/2/{list}{at}")), gone, "{list}{at}");
        }
    }
    for _ in 0..RECENT_VIEWS {
        publish_with_tdh(&hub, &all, views(&s4, &s4));
    }
    assert_eq!(holds(&hub), vec![3, 4]);
    for list in kinds {
        assert_eq!(answer(&format!("/v1/tdh/days/2/{list}")), gone, "{list}");
    }
    assert_eq!(get(&hub, "/v1/tdh/days/3/wallets").status, 200);
    assert_eq!(ok(&hub, "/v1/tdh/days/3")["data"]["listsHeld"], json!(true));
}

/// The read takes a day's lists only under the root its state names: lists
/// of day 2 under another root give no day before, and no day 2 lists; of
/// the read's own day, 503 until the right ones are copied.
#[test]
fn lists_under_another_root_are_not_read() {
    let mut s = two_days();
    let mut record: TdhDay = typed::get(&s, &keys::tdh_day(BEFORE)).unwrap();
    record.wallet_root = [0xdd; 32];
    typed::put(&mut s, &keys::tdh_day(BEFORE), &record).unwrap();
    let hub = hub_holding("tdh-root", &s, &[BEFORE, TDH_DAY]);
    let j = tdh(&hub, &pid(1), "");
    assert_eq!((j["previousDay"].clone(), figures(&j)), (J::Null, (json!("3000"), J::Null, J::Null)));
    assert_eq!(refusal(&hub, "/v1/tdh/days/2/wallets"), (404, json!("not_found")));
    assert_eq!(ok(&hub, "/v1/tdh/days/2")["data"]["listsHeld"], json!(false));
    let mut record: TdhDay = typed::get(&s, &keys::tdh_day(TDH_DAY)).unwrap();
    record.wallet_root = [0xee; 32];
    typed::put(&mut s, &keys::tdh_day(TDH_DAY), &record).unwrap();
    hub.set_views(views_of(&s, None));
    assert_eq!(refusal(&hub, &path(&pid(1), "")), (503, json!("unavailable")));
}

fn info() -> crate::ChainInfo {
    crate::ChainInfo {
        state: node_api::chain::ChainState::Live,
        reason: None,
        off_detail: None,
        proposes: true,
        proposes_why: None,
        network_id: Some(NID),
        registry_domain: [0x77; 32],
        start_day: None,
        start_ms: Some(T0),
        currency: node_api::chain::Currency {
            symbol: "$fake6529".into(),
            asset_id: "0x00".into(),
            decimals: 18,
            test: true,
        },
        switch: None,
        catch_up: None,
        schedule: None,
        sync: None,
        refetch: None,
        own_turns: Vec::new(),
        own_turns_day: None,
        tdh_days: None,
    }
}

/// A node's `/api/v1/chain/id/` routes (`ChainApi::identity_route` over
/// its own hub) answer the TDH route byte for byte as API mode does over
/// the same state, a day asked and the refusal included.
#[test]
fn a_nodes_identity_route_answers_the_tdh_as_api_mode_does() {
    use node_api::chain::ChainApi;
    let s = two_days();
    let local = Hub::local();
    local.set_views(views_of(&s, None));
    let all = lists();
    for day in [BEFORE, TDH_DAY] {
        local.add_tdh(TdhHeld::of(&all, day).unwrap());
    }
    let own = local.clone();
    let hub_fn: crate::HubFn = Arc::new(move || Some(own.clone()));
    let node = crate::EngineChainApi::new(Arc::new(|| None), Arc::new(info)).with_identity(hub_fn);
    let api = hub_holding("tdh-node", &s, &[BEFORE, TDH_DAY]);
    let q = |k: &str, v: &str| vec![(k.to_string(), v.to_string())];
    for (route, query, status) in [
        (format!("identities/{}/tdh", h32(&pid(1))), vec![], 200),
        (format!("identities/{}/tdh", h32(&pid(1))), q("day", "2"), 200),
        (format!("identities/{}/tdh", h32(&pid(1))), q("breakdown", "true"), 200),
        (format!("identities/{}/tdh", h32(&[0xEE; 32])), vec![], 404),
    ] {
        let mine = node.identity_route("GET", &route, &query, b"");
        let req = Request { method: "GET".into(), path: format!("/v1/{route}"), query, ..Request::default() };
        let theirs = routes::handle(&api, &req, &limits());
        assert_eq!(mine.status, status, "{route}: {}", String::from_utf8_lossy(&mine.body));
        assert_eq!(mine.body, theirs.body, "{route}");
    }
}

/// Not a check: one TDH day's lists at the live gateway's counts (11,203
/// wallets in 10,251 clusters), their size by `size_of` times the counts,
/// and the time to copy one day off an engine holding three such days.
/// Run by hand: `cargo test -p chain-api --lib -- --ignored --nocapture
/// tdh_day_size`.
#[test]
#[ignore = "a measure: it prints"]
fn tdh_day_size() {
    const WALLETS: usize = 11_203;
    const CLUSTERS: usize = 10_251;
    let paired = 2 * (WALLETS - CLUSTERS);
    let mut leaves = Vec::with_capacity(WALLETS);
    for i in 0..WALLETS {
        let mut w = [0u8; 20];
        w[12..].copy_from_slice(&(i as u64 + 1).to_be_bytes());
        let tdh = 1_000 + i as u64;
        leaves.push(if i < paired {
            let mut cid = [0u8; 32];
            cid[24..].copy_from_slice(&((i / 2) as u64 + 1).to_be_bytes());
            TdhLeaf { wallet: w, cid, identity_tdh: 2 * tdh, wallet_tdh: tdh, wallet_count: 2 }
        } else {
            lone(w, tdh)
        });
    }
    let mut all = HeldLists::new();
    for day in 1..=3 {
        all.insert(day, leaves.clone(), Vec::new()).unwrap();
    }
    let start = std::time::Instant::now();
    let held = TdhHeld::of(&all, 3).unwrap();
    let copy = start.elapsed();
    let start = std::time::Instant::now();
    let rows = held.identities();
    let built = start.elapsed();
    let leaf = std::mem::size_of::<TdhLeaf>();
    let list = WALLETS * leaf;
    let clusters = list + CLUSTERS * (std::mem::size_of::<B32>() + std::mem::size_of::<Vec<TdhLeaf>>());
    let ids: usize = rows.iter().map(|r| std::mem::size_of_val(r) + r.wallets.capacity() * 20).sum();
    println!("tdh_day_size: {WALLETS} wallets, {} clusters, a leaf {leaf} B", rows.len());
    println!("tdh_day_size: the list {list} B, by cluster {clusters} B, a day {} B", list + clusters);
    println!("tdh_day_size: the identity rows {ids} B, built in {built:?}");
    println!("tdh_day_size: one day copied off three in {copy:?}");
    assert_eq!(rows.len(), CLUSTERS);
}

#[test]
fn the_breakdown_reconciles_even_after_wallet_moves_and_without_local_scores() {
    let hub = hub_holding("tdh-parts", &two_days(), &[BEFORE, TDH_DAY]);
    for p in [pid(1), pid(2), pid(3)] {
        for day in [BEFORE, TDH_DAY] {
            let q = format!("?day={day}");
            let plain = tdh(&hub, &p, &q);
            let mut detailed = tdh(&hub, &p, &format!("{q}&breakdown=true"));
            let parts = detailed.as_object_mut().unwrap().remove("breakdown").unwrap();
            let sum: u128 = parts["parts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|item| item["creditedTdh"].as_str().unwrap().parse::<u128>().unwrap())
                .sum();
            assert_eq!(plain["tdh"], sum.to_string());
            assert_eq!(plain, detailed);
        }
    }
    let before = tdh(&hub, &pid(1), "?day=2&breakdown=true");
    let parts = before["breakdown"]["parts"].as_array().unwrap();
    assert_eq!(parts.len(), 2);
    let a = parts.iter().find(|p| p["kind"] == "split").unwrap();
    assert_eq!(a["clusterTdh"], "900");
    assert_eq!(a["split"], json!({"ownWalletTdh":"600", "allWalletTdh":"1000", "flooredShare":"540"}));
    assert_eq!(a["creditedTdh"], "540");
    assert_eq!(a["members"][0]["bound"], true);
    assert_eq!(a["members"][1]["bound"], false);
    assert_eq!(a["figures"], J::Null);
    let now = tdh(&hub, &pid(1), "?breakdown=true");
    assert_eq!(now["breakdown"]["parts"].as_array().unwrap().len(), 1);
    assert_eq!(now["breakdown"]["parts"][0]["kind"], "whole");
    assert_eq!(now["change"], "1460");
    let lost = tdh(&hub, &pid(2), "?breakdown=true");
    assert_eq!(lost["breakdown"]["parts"][0]["kind"], "missing");
    assert_eq!(lost["change"], "-12");
    assert_eq!(refusal(&hub, &path(&pid(1), "?breakdown=unknown")).0, 400);
}

#[test]
fn same_total_different_bound_wallets_use_the_inputs_at_each_read() {
    let mut all = HeldLists::new();
    let mut entries = leaves_before();
    // Split credit 540 plus the second wallet's 1,000 equals the
    // independent wallet's whole 1,540. Equal totals cannot identify a group.
    entries.push(lone(wallet(10), 1540));
    all.insert(BEFORE, entries, vec![]).unwrap();
    let state = on_day(&state(), &all, BEFORE, true);
    let hub = Hub::open(&dir("tdh-same-total")).unwrap();
    hub.set_views(views_of(&state, None));
    hub.add_tdh(TdhHeld::of(&all, BEFORE).unwrap());
    let one = tdh(&hub, &pid(1), "?breakdown=true");
    let mut moved = state.fork();
    identity(&mut moved, &pid(1), &[wallet(10)], "tester_one");
    hub.set_views(views_of(&moved, None));
    let two = tdh(&hub, &pid(1), "?breakdown=true");
    assert_eq!(one["tdh"], "1540");
    assert_eq!(two["tdh"], one["tdh"]);
    assert_eq!(one["breakdown"]["parts"].as_array().unwrap().len(), 2);
    assert_eq!(two["breakdown"]["parts"].as_array().unwrap().len(), 1);
    assert_eq!(two["breakdown"]["wallets"], json!([h(&wallet(10))]));
    assert_eq!(two["breakdown"]["parts"][0]["creditedTdh"], "1540");
}
