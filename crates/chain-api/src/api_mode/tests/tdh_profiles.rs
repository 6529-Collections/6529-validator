//! Daily profile reads are independent of the latest bindings and of a
//! node's rolling cache of live views. Every continuation pins the source.

use super::*;
use chain_node::engine::daily::details::fixture_with_roots;
use chain_node::engine::daily::profiles::{Profile as DailyProfile, Snapshot, Source};

const LIST: &str = "/v1/tdh/days/3/profiles";

fn profile(n: u8) -> String {
    format!("{LIST}/{}", h32(&pid(n)))
}

fn cards(n: u8) -> String {
    format!("{}/cards", profile(n))
}

fn row(i: u8, wallets: Vec<[u8; 20]>, tdh: u128, previous_tdh: Option<u128>) -> DailyProfile {
    DailyProfile {
        id: pid(i),
        handle: if i == 1 { "first".into() } else { String::new() },
        kind: Principal::PERSON,
        status: Principal::ACTIVE,
        wallets,
        tdh,
        previous_tdh,
        change: previous_tdh.map(|t| tdh as i128 - t as i128),
    }
}

fn snapshot() -> Snapshot {
    // The same holdings on both days. A and B have changed their bindings
    // between snapshots. The third principal is new.
    let mut lists = held_lists();
    lists.insert(2, leaves(), Vec::new()).unwrap();
    let source = |day, height| Source {
        network_id: NID,
        day,
        root: [height as u8; 32],
        app_state_root: [0x88; 32],
        registration_root: [0x99; 32],
        height,
        slot: height,
        time_ms: schedule().slot_start_ms(height).unwrap(),
        roots: lists.roots(day).unwrap(),
        token_root: ZERO32,
    };
    let current = source(TDH_DAY, 8);
    let details = fixture_with_roots(wallet(1), wallet(2), [0x11; 32], current.roots.wallet_root, current.token_root);
    Snapshot {
        source: current,
        previous: Some(source(2, 4)),
        lists: Arc::new(lists),
        details: Some(Arc::new(details)),
        rows: vec![
            row(1, vec![wallet(1), wallet(2)], 3_000, Some(50)),
            row(2, vec![wallet(3)], 0, Some(3_000)),
            row(3, vec![], 0, None),
        ],
    }
}

fn install(hub: &Hub, captured: Snapshot) {
    let s = Arc::new(captured);
    hub.set_profiles(Arc::new(move |day| (day == TDH_DAY).then(|| s.clone())));
}

fn refusal(hub: &Hub, path: &str, status: u16, code: &str) {
    let r = get(hub, path);
    assert_eq!(r.status, status, "{path}: {}", r.json());
    assert_eq!(r.json()["error"]["code"], code, "{path}");
    assert!(r.json().get("data").is_none());
}

#[test]
fn pages_include_every_principal_and_hold_the_same_finalized_post_state() {
    let hub = hub("daily-pages");
    install(&hub, snapshot());
    let first = ok(&hub, &format!("{LIST}?limit=1&at=finalized"));
    assert_eq!(first["read"]["height"], 8);
    assert_eq!(first["read"]["root"], h32(&[8; 32]));
    assert_eq!(first["read"]["at"], "finalized");
    assert_eq!(first["read"]["finalizedHeight"], 10);
    assert_eq!(first["data"]["count"], 3);
    assert_eq!(first["data"]["source"]["network"], h32(&NID));
    assert_eq!(first["data"]["source"]["walletRoot"], h32(&snapshot().source.roots.wallet_root));
    assert_eq!(first["data"]["source"]["tokenRoot"], h32(&ZERO32));
    assert_eq!(first["data"]["source"]["appStateRoot"], h32(&[0x88; 32]));
    assert_eq!(first["data"]["source"]["registrationRoot"], h32(&[0x99; 32]));
    assert_eq!(
        first["data"]["rows"][0],
        json!({
            "principalId":h32(&pid(1)), "handle":"first", "kind":"person", "status":"active", "tdh":"3000",
        })
    );
    let mut v = views_of(&state(), None);
    v.finalized.at.height = 11;
    hub.set_views(v);
    assert!(hub.views_at(8).is_none());
    let after = first["next"].as_str().unwrap();
    let key = first["data"]["snapshot"].as_str().unwrap();
    let last = ok(&hub, &format!("{LIST}?after={after}&height=8&root={}&snapshot={key}", h32(&[8; 32])));
    assert_eq!(last["read"]["height"], 8);
    assert_eq!(last["read"]["finalizedHeight"], 11);
    assert_eq!(last["data"]["source"], first["data"]["source"]);
    assert_eq!(last["data"]["snapshot"], key);
    assert_eq!(last["next"], J::Null);
    for i in [0, 1] {
        let r = &last["data"]["rows"][i];
        assert_eq!(r["principalId"], h32(&pid(i as u8 + 2)));
        assert_eq!(r["tdh"], "0");
        assert!(r["handle"].is_null());
    }
    let mut swapped = snapshot();
    swapped.source.registration_root = [0xaf; 32];
    install(&hub, swapped);
    refusal(&hub, &format!("{LIST}?after={after}"), 409, "snapshot_mismatch");
    refusal(&hub, &format!("{}?snapshot={key}", profile(1)), 409, "snapshot_mismatch");
}

#[test]
fn retained_application_blocks_must_agree_on_both_state_roots() {
    let hub = hub("daily-retained");
    let mut s = snapshot();
    let view = views_of(&state(), None);
    let at = view.finalized.at;
    s.source.height = at.height;
    s.source.slot = at.slot;
    s.source.time_ms = at.time_ms;
    s.source.root = at.root;
    (s.source.app_state_root, s.source.registration_root) = view.finalized.state.roots();
    s.rows[0] = row(1, vec![wallet(1), wallet(2)], 3_000, Some(0));
    let expected = s.source;
    install(&hub, s);
    let r = ok(&hub, &profile(1));
    assert_eq!(r["data"]["previousTdh"], "0");
    assert_eq!(r["data"]["change"], "3000");
    for advance in [false, true] {
        if advance {
            let mut next = views_of(&state(), None);
            next.finalized.at.height += 1;
            next.finalized.at.slot += 1;
            hub.set_views(next);
            assert!(hub.views_at(at.height).unwrap().1);
        }
        for app in [false, true] {
            let mut s = snapshot();
            s.source = expected;
            if app {
                s.source.app_state_root[0] ^= 1;
            } else {
                s.source.registration_root[0] ^= 1;
            }
            install(&hub, s);
            refusal(&hub, LIST, 503, "snapshot_unavailable");
        }
    }
}

#[test]
fn page_cut_by_bytes_resumes_at_the_last_returned_row() {
    let hub = hub("daily-budget");
    let mut s = snapshot();
    s.rows = (1..=25).map(|i| row(i, vec![], 0, None)).collect();
    install(&hub, s);
    hub.set_page_bytes(1024);
    let mut next = Some(LIST.to_string());
    let mut ids = Vec::new();
    let mut pages = 0;
    while let Some(path) = next {
        let j = ok(&hub, &path);
        let rows = j["data"]["rows"].as_array().unwrap();
        assert!(!rows.is_empty() && rows.len() < 25);
        ids.extend(rows.iter().map(|r| r["principalId"].clone()));
        next = j["next"].as_str().map(|cursor| format!("{LIST}?after={cursor}"));
        pages += 1;
        assert!(pages <= 25);
    }
    assert!(pages > 1);
    assert_eq!(ids, (1..=25).map(|i| json!(h32(&pid(i)))).collect::<Vec<_>>());
}

#[test]
fn prior_binding_changes_and_rates_are_distinct_and_missing_history_is_never_zero() {
    let hub = hub("daily-detail");
    install(&hub, snapshot());
    let j = ok(&hub, &profile(1));
    let a = &j["data"];
    assert_eq!(a["tdh"], "3000");
    assert_eq!(a["wallets"], json!([h(&wallet(1)), h(&wallet(2))]));
    assert_eq!(a["parts"][0]["kind"], "whole");
    assert_eq!(a["parts"][0]["figures"]["boost"]["multiplierCents"], "100");
    assert_eq!(a["parts"][0]["creditedTdh"], "3000");
    assert_eq!(a["base"], "3000");
    assert_eq!(a["bonusTdh"], "0");
    assert_eq!(a["roundingCents"], "0");
    assert_eq!(a["rateE4"], "24600");
    assert_eq!(a["previousSource"]["height"], 4);
    assert_eq!(a["previousTdh"], "50");
    assert_eq!(a["change"], "2950");
    let b = ok(&hub, &profile(2));
    assert_eq!(b["data"]["parts"][0]["kind"], "missing");
    assert_eq!(b["data"]["change"], "-3000");
    assert_eq!(b["data"]["rateE4"], "0");
    let c = ok(&hub, &profile(3));
    assert_eq!(c["data"]["previousDay"], 2);
    assert_eq!(c["data"]["previousTdh"], J::Null);
    assert_eq!(c["data"]["change"], J::Null);
    let mut cold = snapshot();
    cold.previous = None;
    for row in &mut cold.rows {
        row.previous_tdh = None;
        row.change = None;
    }
    install(&hub, cold);
    let a = ok(&hub, &profile(1));
    assert_eq!(a["data"]["tdh"], "3000");
    for field in ["previousSource", "previousDay", "previousTdh", "change"] {
        assert_eq!(a["data"].get(field), Some(&J::Null));
    }
}

#[test]
fn no_live_fallback_for_missing_snapshots_wrong_lists_and_unfinalized_captures() {
    let hub = hub("daily-refuse");
    assert_eq!(ok(&hub, &format!("/v1/identities/{}/tdh", h32(&pid(1))))["data"]["tdh"], "3000");
    for path in [LIST.to_string(), profile(1), cards(1)] {
        refusal(&hub, &path, 503, "snapshot_unavailable");
    }
    for change in 0..7 {
        let mut s = snapshot();
        match change {
            0 => s.source.network_id = [0xee; 32],
            1 => s.source.day = 4,
            2 => s.source.height = 12,
            3 => s.source.height = 10, // same height, different finalized block
            4 => s.source.roots.wallet_root = [1; 32],
            5 => s.previous.as_mut().unwrap().day = 1,
            _ => s.lists = Arc::new(HeldLists::new()),
        }
        install(&hub, s);
        refusal(&hub, LIST, 503, "snapshot_unavailable");
    }
    install(&hub, snapshot());
    for suffix in ["?at=head", "?height=8&at=head", "?height=8&height=9", "?limit=x", "?after=0", "?typo=2"] {
        refusal(&hub, &format!("{LIST}{suffix}"), 400, "bad_request");
    }
    refusal(&hub, &format!("{LIST}?height=10"), 409, "snapshot_mismatch");
    refusal(&hub, &format!("{LIST}?root={}", h32(&[7; 32])), 409, "snapshot_mismatch");
    refusal(&hub, &profile(9), 404, "no_identity");
    refusal(&hub, &format!("{LIST}/0x12"), 400, "bad_request");
    refusal(&hub, &format!("{LIST}/a/b/c"), 404, "not_found");
    refusal(&hub, "/v1/tdh/days/x/profiles", 400, "bad_request");
    refusal(&hub, "/v1/tdh/days/2/profiles", 503, "snapshot_unavailable");
    let mut bad = snapshot();
    bad.rows[0].tdh += 1;
    install(&hub, bad);
    for path in [profile(1), cards(1)] {
        refusal(&hub, &path, 503, "snapshot_unavailable");
    }
}

#[test]
fn a_split_has_its_original_group_and_exact_credit_but_no_card_allocation() {
    let hub = hub("daily-split");
    let mut s = snapshot();
    s.rows[0] = row(1, vec![wallet(1)], 1_000, Some(50));
    install(&hub, s);
    let j = ok(&hub, &profile(1));
    let d = &j["data"];
    assert_eq!(d["parts"][0]["kind"], "split");
    assert_eq!(d["parts"][0]["split"]["flooredShare"], "1000");
    assert_eq!(d["parts"][0]["figures"]["tdh"], "3000");
    assert_eq!(d["parts"][0]["members"][1]["bound"], false);
    assert_eq!(d["tdh"], "1000");
    assert_eq!(d["change"], "950");
    assert_eq!(d["figuresUnavailable"], "split_cluster");
    for field in ["base", "bonusTdh", "roundingCents", "rateE4"] {
        assert_eq!(d.get(field), Some(&J::Null));
    }
    refusal(&hub, &cards(1), 422, "split_cluster");
    refusal(&hub, &format!("{}?cards={}:1", cards(1), h(&wallet(0x33))), 422, "split_cluster");
}

#[test]
fn cold_or_unmatched_calculations_cannot_substitute_for_snapshot_figures() {
    let hub = hub("daily-cold");
    let f = snapshot().details.unwrap();
    hub.set_details(Arc::new(move |_, _, _| Some(f.clone())));
    for change in 0..4 {
        let mut s = snapshot();
        let root = s.source.roots.wallet_root;
        s.details = match change {
            0 => None,
            1 => Some(Arc::new(fixture_with_roots(wallet(1), wallet(2), [0x11; 32], root, [7; 32]))),
            2 => Some(Arc::new(fixture_with_roots(wallet(1), wallet(2), [0x11; 32], [8; 32], ZERO32))),
            _ => Some(Arc::new(fixture_with_roots(wallet(1), wallet(3), [0x11; 32], root, ZERO32))),
        };
        install(&hub, s);
        let j = ok(&hub, &profile(1));
        assert_eq!(j["data"]["tdh"], "3000");
        assert_eq!(j["data"]["parts"][0]["creditedTdh"], "3000");
        assert_eq!(j["data"]["parts"][0]["figures"], J::Null);
        assert_eq!(j["data"]["figuresUnavailable"], "missing_details");
        assert_eq!(j["data"]["rateE4"], J::Null);
        refusal(&hub, &cards(1), 503, "missing_details");
        let zero = ok(&hub, &cards(2));
        assert_eq!(zero["data"]["rows"], json!([]));
        assert_eq!(zero["data"]["selectedTdh"], "0");
    }
}

#[test]
fn cards_use_one_anchored_allocation_before_selection_and_pagination() {
    let hub = hub("daily-cards");
    install(&hub, snapshot());
    let c = cards(1);
    let address = h(&wallet(0x33));
    let first = ok(&hub, &format!("{c}?cards={address}:2,{address}:1,{address}:1&limit=1"));
    let a = &first["data"];
    assert_eq!(a["tdh"], "3000");
    assert_eq!(a["rateE4"], "24600");
    assert_eq!(a["count"], 2);
    assert_eq!(a["selectedTdh"], "3000");
    assert_eq!(
        a["rows"],
        json!([{
            "contract": address, "tokenId": "1", "creditedTdh": "1500", "rateE4": "12300",
        }])
    );
    let after = first["next"].as_str().unwrap();
    let last = ok(&hub, &format!("{c}?cards={address}:1,{address}:2&after={after}"));
    assert_eq!(first["data"]["snapshot"], last["data"]["snapshot"]);
    assert_eq!(last["data"]["rows"][0]["tokenId"], "2");
    assert_eq!(last["next"], J::Null);
    let other = h(&wallet(0x34));
    let id = h32(&chain_tx::hash::uint_word(1));
    let selected = ok(&hub, &format!("{c}?cards={address}:1,{other}:1,{address}:{id}"));
    assert_eq!(selected["data"]["tdh"], "3000");
    assert_eq!(selected["data"]["selectedTdh"], "1500");
    assert_eq!(selected["data"]["rateE4"], "24600");
    assert_eq!(selected["data"]["selectedRateE4"], "12300");
    assert_eq!(selected["data"]["rows"], a["rows"]);
    let absent = ok(&hub, &format!("{c}?cards={other}:1"));
    assert_eq!(absent["data"]["selectedTdh"], "0");
    assert_eq!(absent["data"]["rows"], json!([]));
    for path in [
        format!("{c}?cards={address}:1&after={after}"),
        format!("{}?cards={address}:1,{address}:2&after={after}", cards(2)),
        format!("{LIST}?after={after}"),
    ] {
        refusal(&hub, &path, 409, "snapshot_mismatch");
    }
    install(&hub, {
        let mut s = snapshot();
        s.source.app_state_root = [42; 32];
        s
    });
    refusal(&hub, &format!("{c}?cards={address}:1,{address}:2&after={after}"), 409, "snapshot_mismatch");
}

#[test]
fn card_filters_enforce_numeric_width_shape_and_input_count_even_for_duplicates() {
    let hub = hub("daily-filter");
    install(&hub, snapshot());
    let c = cards(1);
    let a = h(&wallet(0x33));
    const MAX: &str = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    const OVER: &str = "115792089237316195423570985008687907853269984665640564039457584007913129639936";
    let valid = ok(&hub, &format!("{c}?cards={a}:{MAX},{a}:0,{a}:1"));
    assert_eq!(valid["data"]["selectedTdh"], "1500");
    let hundred = vec![format!("{a}:1"); 100].join(",");
    assert_eq!(ok(&hub, &format!("{c}?cards={hundred}"))["data"]["count"], 1);
    for bad in ["", "-1", "001", "1.1", "1e2", "0x1", "1,", OVER] {
        refusal(&hub, &format!("{c}?cards={a}:{bad}"), 400, "bad_request");
    }
    for bad in ["".to_string(), "0x00:1".into(), format!("{}:1", h(&[0; 20])), format!("{hundred},{a}:1")] {
        refusal(&hub, &format!("{c}?cards={bad}"), 400, "bad_request");
    }
    refusal(&hub, &format!("{c}?cards={a}:1&cards={a}:2"), 400, "bad_request");
    refusal(&hub, &format!("{}?cards={a}:1", profile(1)), 400, "bad_request");
}
