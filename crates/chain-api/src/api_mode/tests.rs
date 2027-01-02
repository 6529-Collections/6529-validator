//! API mode's routes over a state built here: each route's answer, its
//! paging and its refusals; the feed and the day memberships; proofs;
//! drafts and submits; and the listener under many concurrent reads.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;

use chain_exec::delegations::{self, DelegationKey};
use chain_exec::ratings::lists::{ALL, NIC, REP};
use chain_exec::tdh::{HeldLists, TdhLeaf};
use chain_exec::typed::{
    self, Category, Delegation, Handle, IdentityImport, LegacyId, MembershipDay, MembershipLog, Meta, Principal,
    Profile, Rating, RatingTotal, TdhDay,
};
use chain_state::keys;
use chain_state::records;
use chain_state::{State, StateCommitment, StateProof, TreeProof};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::rules::Rules;
use chain_tx::schedule::{Entry, Schedule};
use chain_tx::testing::Wallet;
use node_api::hex::{h, h32};
use serde_json::{json, Value as J};

use super::feed::{FeedBlock, FeedMsg, HeadBlock};
use super::http::{Limits, Request, Response};
use super::*;

#[cfg(feature = "test-clock")]
mod action_clock;
mod ai;
mod ai_channels;
mod ai_models;
mod approvals;
mod batch;
mod champion_keys;
mod champions;
mod channel_rules;
mod claim_fee;
mod created_ms;
mod curations;
mod entry0;
mod feed_families;
mod fit;
mod group_routes;
mod handles;
mod holds_bound;
mod identity_groups;
mod identity_tdh;
mod key_days;
mod mixed05;
mod passkeys;
mod policy;
mod policy_by_member;
mod preset;
mod private_groups;
mod proposal_actions;
mod ptdh_classes;
mod session_keys;
mod sponsored;
mod tdh_profiles;
mod tx_status;
mod txs;
mod validator_days;
mod validators;
mod wallet_actions;
mod wallet_record;
mod wallets;
mod waves;

const NID: B32 = [0x42; 32];
const T0: u64 = 1_800_000_000_000;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("api-mode-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn wallet(n: u8) -> [u8; 20] {
    [n; 20]
}

fn pid(n: u8) -> B32 {
    let mut p = [0u8; 32];
    p[0] = 0xa0;
    p[31] = n;
    p
}

fn schedule() -> Schedule {
    Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID)
        .map_rule_sets(|r| r.clone().into_row6_preview())
}

/// An identity `p` with `wallets`, the first its anchor, and a handle.
fn identity(s: &mut State, p: &B32, wallets: &[[u8; 20]], handle: &str) {
    let pr = Principal {
        kind: Principal::PERSON,
        status: Principal::ACTIVE,
        created_height: 3,
        anchor: wallets[0],
        handle: handle.into(),
        wallets: wallets.len() as u8,
        ..Principal::default()
    };
    typed::put(s, &keys::principal(p), &pr).unwrap();
    for (i, w) in wallets.iter().enumerate() {
        chain_exec::membership::write_binding_blind(s, p, w, 7, i as u8, 3).unwrap();
    }
    if !handle.is_empty() {
        let hd = Handle { principal_id: *p, status: Handle::CLAIMED, since: 3, reserved_until: 0 };
        typed::put(s, &keys::handle(handle), &hd).unwrap();
    }
}

fn rating(s: &mut State, rater: &B32, matter: u8, target: &B32, category: &B32, value: i64) {
    typed::put(
        s,
        &keys::rating(rater, matter, 1, target, category),
        &Rating { value, updated_height: 4, via_grant: ZERO32, index: 0 },
    )
    .unwrap();
    records::write(s, &keys::rating_by_target(1, target, matter, category, rater), vec![]).unwrap();
}

fn deleg(scope: u8, holder: B32, delegate: [u8; 20], use_case: u16) -> (DelegationKey, Delegation) {
    let k =
        DelegationKey { scope, holder, collection: [0x88; 20], delegate, use_case, all_tokens: 1, token_id: ZERO32 };
    let d = Delegation {
        expiry: u64::MAX,
        source: Delegation::IMPORTED,
        set_height: 2,
        eth_block: 100,
        log_index: 1,
        set_by: wallet(1),
    };
    (k, d)
}

const TDH_DAY: u32 = 3;

fn leaves() -> Vec<TdhLeaf> {
    let c = [0x11; 32];
    vec![
        TdhLeaf { wallet: wallet(1), cid: c, identity_tdh: 3_000, wallet_tdh: 1_000, wallet_count: 2 },
        TdhLeaf { wallet: wallet(2), cid: c, identity_tdh: 3_000, wallet_tdh: 2_000, wallet_count: 2 },
        TdhLeaf {
            wallet: wallet(9),
            cid: chain_exec::tdh::lone_cid(&wallet(9)),
            identity_tdh: 50,
            wallet_tdh: 50,
            wallet_count: 1,
        },
    ]
}

fn held_lists() -> HeldLists {
    let mut h = HeldLists::new();
    h.insert(TDH_DAY, leaves(), Vec::new()).unwrap();
    h
}

/// Three identities: A (two wallets, a handle, a profile, ratings, a
/// legacy ID and a primary set by a 997 delegation), B and C; two
/// delegations; the membership log; TDH day 3.
fn state() -> State {
    let mut s = State::new();
    let (a, b, c) = (pid(1), pid(2), pid(3));
    identity(&mut s, &a, &[wallet(1), wallet(2)], "tester_one");
    identity(&mut s, &b, &[wallet(3)], "tester_two");
    identity(&mut s, &c, &[wallet(4)], "");
    typed::put(&mut s, &keys::profile(&a), &Profile { version: 2, doc_cid: vec![1, 2, 3], updated_height: 4 }).unwrap();
    typed::put(&mut s, &keys::legacy_id(LegacyId::PROFILE, &[7; 16]), &LegacyId { object_id: a, reservation: None })
        .unwrap();
    let cat = chain_tx::ids::category_id("Builder");
    typed::put(&mut s, &keys::category(&cat), &Category { name: "Builder".into(), created_height: 1 }).unwrap();
    rating(&mut s, &b, REP, &a, &cat, 500);
    rating(&mut s, &c, NIC, &a, &ZERO32, -20);
    typed::put(&mut s, &keys::rating_total(1, &a, REP, &cat), &RatingTotal { sum: 500, raters: 1 }).unwrap();
    typed::put(&mut s, &keys::rating_total(1, &a, REP, &ALL), &RatingTotal { sum: 500, raters: 1 }).unwrap();
    typed::put(&mut s, &keys::rating_total(1, &a, NIC, &ZERO32), &RatingTotal { sum: -20, raters: 1 }).unwrap();
    // A's identity-scope 997 names its second wallet: its primary.
    let (k, d) = deleg(1, a, wallet(2), 997);
    delegations::write_new(&mut s, &k, &d).unwrap();
    let (k, d) = deleg(2, address_word(&wallet(1)), wallet(9), 2);
    delegations::write_new(&mut s, &k, &d).unwrap();
    typed::put(&mut s, &keys::membership_log(), &MembershipLog { head: [5; 32], changes: 4, wallets: 4 }).unwrap();
    typed::put(
        &mut s,
        &keys::identity_import(),
        &IdentityImport { file_hash: [6; 32], count: 10, next: 10, start_ms: T0, done_height: 2 },
    )
    .unwrap();
    let roots = held_lists().roots(TDH_DAY).unwrap();
    let day = TdhDay {
        cutoff_number: 21_000_000,
        wallet_root: roots.wallet_root,
        wallet_count: roots.wallet_count,
        identity_count: 2,
        total_tdh: 3_050,
        changes_root: roots.changes_root,
        ..TdhDay::default()
    };
    typed::put(&mut s, &keys::tdh_day(TDH_DAY), &day).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: TDH_DAY }).unwrap();
    s
}

/// Heights are slots here, each at its slot's start.
fn views_of(s: &State, binding: Option<Binding>) -> Views {
    views_with(s, binding, schedule())
}

/// [`views_of`] under schedule `sched`.
fn views_with(s: &State, binding: Option<Binding>, sched: Schedule) -> Views {
    let point = |height: u64| Point {
        height,
        slot: height,
        root: [height as u8; 32],
        time_ms: sched.slot_start_ms(height).expect("a slot's start"),
    };
    let head = point(12);
    Views {
        head: Side { state: s.fork(), at: head, binding: None },
        finalized: Side { state: s.fork(), at: point(10), binding },
        above: Vec::new(),
        schedule: Arc::new(sched.clone()),
        network_id: NID,
        made_ms: head.time_ms,
    }
}

fn hub(name: &str) -> Arc<Hub> {
    let hub = Hub::open(&dir(name)).unwrap();
    hub.set_views(views_of(&state(), None));
    hub.add_tdh(TdhHeld::of(&held_lists(), TDH_DAY).unwrap());
    hub
}

fn limits() -> Limits {
    Limits::of(&Config::new("127.0.0.1:0".parse().unwrap(), PathBuf::new()))
}

fn get(hub: &Hub, path: &str) -> Response {
    routes::handle(hub, &Request::get(path), &limits())
}

#[test]
fn public_api_has_no_finalized_record_route() {
    let hub = hub("local-checkpoint");
    for path in [
        "/v1/finalized-record",
        "/v1/chain/finalized-record",
        "/api/v1/chain/finalized-record",
        "/v1/evidence-blocks",
        "/v1/chain/evidence-blocks",
        "/api/v1/chain/evidence-blocks",
    ] {
        assert_eq!(get(&hub, path).status, 404, "{path}");
    }
}

fn ok(hub: &Hub, path: &str) -> J {
    let r = get(hub, path);
    assert_eq!(r.status, 200, "{path}: {}", String::from_utf8_lossy(&r.body));
    r.json()
}

/// Rule version 12 (chain-exec's `validator_seat`): the identity
/// read's `validatorSeat`, null with none named, else the named wallet and
/// the height it was set, for the validator page and its "change
/// computers" flow.
#[test]
fn an_identity_read_shows_its_validator_seat() {
    let hub = hub("validator-seat");
    let a = pid(1);
    let path = format!("/v1/identities/{}", h32(&a));
    assert_eq!(ok(&hub, &path)["data"]["validatorSeat"], J::Null);
    let mut s = state();
    let seat = chain_exec::typed::ValidatorSeat { account: address_word(&wallet(2)), set_height: 6 };
    typed::put(&mut s, &keys::validator_seat(&a), &seat).unwrap();
    hub.set_views(views_of(&s, None));
    assert_eq!(ok(&hub, &path)["data"]["validatorSeat"], json!({ "account": h(&wallet(2)), "setHeight": 6 }));
}

#[test]
fn an_identity_reads_by_id_handle_wallet_and_legacy_id_with_its_level() {
    let hub = hub("identity");
    let a = pid(1);
    let by_id = ok(&hub, &format!("/v1/identities/{}", h32(&a)));
    let d = &by_id["data"];
    assert_eq!(d["principalId"], h32(&a));
    assert_eq!(d["handle"], "tester_one");
    assert_eq!(d["wallets"], json!([h(&wallet(1)), h(&wallet(2))]));
    assert_eq!(d["anchor"], h(&wallet(1)));
    assert_eq!(d["primary"], h(&wallet(2)), "the 997 record's delegate, bound to A");
    assert_eq!(d["primarySource"], "delegation");
    assert_eq!(d["profile"], json!({ "docCid": "0x010203", "version": 2, "updatedHeight": 4 }));
    assert_eq!(d["rep"], json!({ "total": "500", "raters": 1 }));
    assert_eq!(d["nic"], json!({ "total": "-20", "raters": 1 }));
    assert!(d.get("xtdh").is_none(), "no xTDH on the identity: XtdhStanding is never written");
    // REP 500 + the cluster's 3,000 = 3,500: level 8 (3,000).
    assert_eq!(d["level"]["raw"], "3500");
    assert_eq!(d["level"].get("xtdh"), None);
    assert_eq!(d["level"]["level"], 8);
    assert_eq!(d["level"]["tdhDay"], TDH_DAY);
    assert_eq!(d["legacyId"], "07070707-0707-0707-0707-070707070707", "the imported 6529.io profile id");
    // Every answer is stamped: finalized by default.
    assert_eq!(by_id["read"]["at"], "finalized");
    assert_eq!((by_id["read"]["height"].clone(), by_id["read"]["headHeight"].clone()), (json!(10), json!(12)));
    for path in [
        "/v1/identities/by-handle/Tester_One".to_string(),
        format!("/v1/identities/by-wallet/{}", h(&wallet(2))),
        "/v1/identities/by-legacy/07070707-0707-0707-0707-070707070707".to_string(),
    ] {
        assert_eq!(ok(&hub, &path)["data"], *d, "{path}");
    }
    let head = ok(&hub, &format!("/v1/identities/{}?at=head", h32(&a)));
    assert_eq!(head["read"]["at"], "head");
    assert_eq!(head["read"]["height"], 12);
    // Unknown: 404 with the read's stamp; bad input: 400.
    let r = get(&hub, "/v1/identities/by-wallet/0x0000000000000000000000000000000000000077");
    assert_eq!((r.status, r.json()["error"]["code"].clone()), (404, json!("not_found")));
    assert_eq!(r.json()["read"]["height"], 10);
    assert_eq!(get(&hub, "/v1/identities/0x12").status, 400);
    assert_eq!(get(&hub, "/v1/identities/by-wallet/abc").status, 400);
    assert_eq!(get(&hub, &format!("/v1/identities/{}?at=later", h32(&a))).status, 400);
}

/// `/v1/identities/{p}/control`: under a rule set without the identity
/// control rule it decides nothing, and still shows each wallet's standing
/// and that no change waits; an unknown principal is 404.
#[test]
fn an_identitys_control_read() {
    let hub = hub("identity-control");
    let a = pid(1);
    let d = ok(&hub, &format!("/v1/identities/{}/control", h32(&a)))["data"].clone();
    assert_eq!(d["principalId"], h32(&a));
    assert_eq!((d["controlRule"].clone(), d["decides"].clone()), (json!(false), json!(false)));
    let ws = d["wallets"].as_array().unwrap();
    assert_eq!(ws.len(), 2);
    assert!(ws.iter().all(|w| ["senior", "probation", "junior"].contains(&w["standing"].as_str().unwrap())));
    assert_eq!(d["pending"], json!([]));
    assert_eq!(d["atOnceSigners"], json!(d["seniors"].as_u64().unwrap() / 2 + 1));
    // With no senior wallet, every one joined by one wallet and on
    // probation, no count applies a change: atOnceSigners is null.
    let mut s = state();
    for w in chain_exec::bindings::bound_wallets(&s, &a).unwrap() {
        let b = chain_exec::bindings::binding_of(&s, &w).unwrap().unwrap();
        let joined = chain_exec::typed::AddressBinding { via: 8, bound_cycle: u32::MAX / 2, ..b };
        typed::put(&mut s, &keys::address_binding(&w), &joined).unwrap();
    }
    hub.set_views(views_of(&s, None));
    let d = ok(&hub, &format!("/v1/identities/{}/control", h32(&a)))["data"].clone();
    assert!(d["wallets"].as_array().unwrap().iter().all(|w| w["standing"] == "probation"));
    assert_eq!((d["seniors"].clone(), d["atOnceSigners"].clone()), (json!(0), J::Null));
    assert_eq!(d["lapsed"], json!([]));
    // A change that lapsed when it came due: listed with its reason in
    // words, its code and when, until p's next control change.
    let mut s = state();
    let id = [0x5c; 32];
    let lapsed = chain_exec::typed::ControlChange {
        principal_id: a,
        kind: chain_tx::envelope::CHANGE_JOIN,
        proposer: [0x31; 20],
        wallet: [0x32; 20],
        due_ms: 9_000,
        policy: None,
        cosigners: vec![],
        status: chain_exec::typed::ControlChange::LAPSED,
        reason: chain_exec::control::lapse::WALLET_RULE,
        lapsed_ms: 9_500,
        signer_key: [0x31; 20],
        path: chain_exec::typed::ControlChange::PATH_IDENTITY,
        flags: 0,
        delegate_seqs: Vec::new(),
    };
    typed::put(&mut s, &keys::control_change(&id), &lapsed).unwrap();
    let list = chain_exec::typed::ControlPending { changes: vec![], proposers: vec![], lapsed: vec![id] };
    typed::put(&mut s, &keys::control_pending(&a), &list).unwrap();
    hub.set_views(views_of(&s, None));
    let d = ok(&hub, &format!("/v1/identities/{}/control", h32(&a)))["data"].clone();
    assert_eq!(d["pending"], json!([]));
    assert_eq!(
        d["lapsed"],
        json!([{ "changeId": h32(&id), "kind": "join", "proposer": h(&[0x31; 20]), "wallet": h(&[0x32; 20]),
                 "policyMembers": null, "dueMs": 9_000, "lapsedMs": 9_500, "reason": "wallet rule not met",
                 "reasonCode": 10 }])
    );
    let r = get(&hub, &format!("/v1/identities/{}/control", h32(&[0x77; 32])));
    assert_eq!(r.status, 404);
    assert_eq!(get(&hub, "/v1/identities/0x12/control").status, 400);
}

/// D192: an identity's profile statements, each slot that holds one, slot
/// ascending, with who set it (`setBy`: `wallet` or `device`); an identity
/// with none has an empty list, and no identity is a 404.
#[test]
fn an_identitys_profile_statements_slot_by_slot() {
    use chain_exec::typed::Statement;
    use chain_tx::statements::statement_id;
    let mut s = state();
    let a = pid(1);
    let put = |s: &mut State, slot: u8, st: Statement| {
        typed::put(s, &keys::statement(&a, &statement_id(&a, slot)), &st).unwrap();
    };
    let by = |t, version, h, set_by| Statement { statement_type: t, version, content_hash: h, set_by };
    put(&mut s, 7, by(0x8001, 1, [0xc2; 32], Statement::BY_WALLET));
    put(&mut s, 2, by(0x0001, 3, [0xc1; 32], Statement::BY_SESSION_KEY));
    let hub = Hub::open(&dir("statements")).unwrap();
    hub.set_views(views_of(&s, None));
    hub.add_tdh(TdhHeld::of(&held_lists(), TDH_DAY).unwrap());
    let d = ok(&hub, &format!("/v1/identities/{}/statements", h32(&a)))["data"].clone();
    assert_eq!(
        d,
        json!({
            "principalId": h32(&a),
            "slots": 64,
            "statements": [
                {
                    "slot": 2, "type": 1, "walletOnly": false, "version": 3, "contentHash": h32(&[0xc1; 32]),
                    "setBy": "device",
                },
                {
                    "slot": 7, "type": 0x8001, "walletOnly": true, "version": 1, "contentHash": h32(&[0xc2; 32]),
                    "setBy": "wallet",
                },
            ],
        })
    );
    let none = ok(&hub, &format!("/v1/identities/{}/statements", h32(&pid(2))))["data"].clone();
    assert_eq!(none["statements"], json!([]));
    assert_eq!(get(&hub, &format!("/v1/identities/{}/statements", h32(&pid(9)))).status, 404);
    assert_eq!(get(&hub, "/v1/identities/0x12/statements").status, 400);
}

#[test]
fn identities_page_by_principal_id() {
    let hub = hub("identities");
    let p1 = ok(&hub, "/v1/identities?limit=2");
    let rows = p1["data"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        (rows[0]["principalId"].clone(), rows[1]["principalId"].clone()),
        (json!(h32(&pid(1))), json!(h32(&pid(2))))
    );
    let next = p1["next"].as_str().unwrap().to_string();
    let p2 = ok(&hub, &format!("/v1/identities?limit=2&after={next}"));
    let rows = p2["data"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["principalId"], h32(&pid(3)));
    assert_eq!(rows[0]["handle"], J::Null);
    assert_eq!(p2["next"], J::Null);
}

#[test]
fn a_handle_is_free_claimed_reserved_or_invalid() {
    let hub = hub("handles");
    let mut s = state();
    let reserved =
        |until: u64| Handle { principal_id: ZERO32, status: Handle::RESERVED, since: 1, reserved_until: until };
    typed::put(&mut s, &keys::handle("kept_name"), &reserved(u64::MAX)).unwrap();
    typed::put(&mut s, &keys::handle("old_name"), &reserved(T0)).unwrap();
    hub.set_views(views_of(&s, None));
    let st = |n: &str| ok(&hub, &format!("/v1/handles/{n}"))["data"].clone();
    assert_eq!((st("free_name")["available"].clone(), st("free_name")["status"].clone()), (json!(true), json!("free")));
    let claimed = st("tester_one");
    assert_eq!((claimed["available"].clone(), claimed["principalId"].clone()), (json!(false), json!(h32(&pid(1)))));
    assert_eq!(st("kept_name")["available"], false);
    assert_eq!(st("old_name")["available"], true, "its reservation ended before the read's block time");
    assert_eq!(st("ab")["status"], "invalid");
    assert_eq!(st("Has-Dash")["valid"], false);
}

#[test]
fn membership_reads_the_log_the_wallets_and_a_wallets_identity() {
    let hub = hub("membership");
    let m = ok(&hub, "/v1/membership")["data"].clone();
    assert_eq!(m["log"], json!({ "head": h32(&[5; 32]), "changes": 4, "wallets": 4 }));
    assert_eq!(m["import"]["completed"], true);
    let page = ok(&hub, "/v1/membership/wallets?limit=3");
    assert_eq!(page["data"].as_array().unwrap().len(), 3);
    let next = page["next"].as_str().unwrap().to_string();
    assert_eq!(next, h(&wallet(3)));
    let rest = ok(&hub, &format!("/v1/membership/wallets?after={next}"));
    assert_eq!(rest["data"], json!([{ "wallet": h(&wallet(4)), "principalId": h32(&pid(3)), "via": 7 }]));
    let w = ok(&hub, &format!("/v1/membership/wallets/{}", h(&wallet(2))))["data"].clone();
    assert_eq!(
        (w["principalId"].clone(), w["wallets"].clone()),
        (json!(h32(&pid(1))), json!([h(&wallet(1)), h(&wallet(2))]))
    );
    let none = ok(&hub, &format!("/v1/membership/wallets/{}", h(&wallet(9))))["data"].clone();
    assert_eq!(none["principalId"], J::Null);
}

#[test]
fn delegations_read_by_holder_delegate_collection_use_case_and_wallet() {
    let hub = hub("delegations");
    let a = pid(1);
    let by_id = ok(&hub, &format!("/v1/delegations/by-holder/{}", h32(&a)));
    let rows = by_id["data"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0]["scope"].clone(), rows[0]["useCase"].clone(), rows[0]["delegate"].clone()),
        (json!("identity"), json!(997), json!(h(&wallet(2))))
    );
    assert_eq!((rows[0]["source"].clone(), rows[0]["expired"].clone()), (json!("imported"), json!(false)));
    let by_wallet = ok(&hub, &format!("/v1/delegations/by-holder/{}", h(&wallet(1))));
    assert_eq!(by_wallet["data"][0]["holder"], h(&wallet(1)));
    assert_eq!(
        ok(&hub, &format!("/v1/delegations/by-delegate/{}", h(&wallet(9))))["data"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        ok(&hub, &format!("/v1/delegations/by-collection/{}", h(&[0x88; 20])))["data"].as_array().unwrap().len(),
        2
    );
    let uc = ok(&hub, "/v1/delegations/by-use-case/997");
    assert_eq!(uc["data"].as_array().unwrap().len(), 1);
    assert_eq!(
        ok(&hub, "/v1/delegations/by-use-case/2?collection=0x0000000000000000000000000000000000000001")["data"],
        json!([])
    );
    // A wallet's records and its identity's, in that order.
    let of = ok(&hub, &format!("/v1/delegations/of-wallet/{}", h(&wallet(1))))["data"].clone();
    assert_eq!((of[0]["scope"].clone(), of[1]["scope"].clone()), (json!("wallet"), json!("identity")));
    assert_eq!((of[0]["records"].as_array().unwrap().len(), of[1]["records"].as_array().unwrap().len()), (1, 1));
    // Paging: one at a time.
    let p1 = ok(&hub, &format!("/v1/delegations/by-collection/{}?limit=1", h(&[0x88; 20])));
    let next = p1["next"].as_str().unwrap().to_string();
    let p2 = ok(&hub, &format!("/v1/delegations/by-collection/{}?limit=1&after={next}", h(&[0x88; 20])));
    assert_ne!(p1["data"], p2["data"]);
    assert_eq!(get(&hub, "/v1/delegations/by-use-case/x").status, 400);
}

#[test]
fn ratings_read_by_target_and_rater_with_totals_by_category() {
    let hub = hub("ratings");
    let a = pid(1);
    let got = ok(&hub, &format!("/v1/ratings/by-target/{}", h32(&a)))["data"].clone();
    assert_eq!(got.as_array().unwrap().len(), 2);
    assert_eq!((got[0]["matter"].clone(), got[0]["value"].clone()), (json!("rep"), json!(500)));
    assert_eq!(got[0]["category"]["name"], "Builder");
    assert_eq!((got[1]["matter"].clone(), got[1]["value"].clone()), (json!("nic"), json!(-20)));
    let rep_only = ok(&hub, &format!("/v1/ratings/by-target/{}?matter=rep", h32(&a)))["data"].clone();
    assert_eq!(rep_only.as_array().unwrap().len(), 1);
    let given = ok(&hub, &format!("/v1/ratings/by-rater/{}", h32(&pid(2))))["data"].clone();
    assert_eq!((given[0]["target"].clone(), given[0]["value"].clone()), (json!(h32(&a)), json!(500)));
    let totals = ok(&hub, &format!("/v1/ratings/totals/{}", h32(&a)))["data"].clone();
    let names: Vec<J> = totals.as_array().unwrap().iter().map(|t| t["category"]["name"].clone()).collect();
    assert!(names.contains(&json!("ALL")) && names.contains(&json!("Builder")), "{names:?}");
    assert_eq!(get(&hub, &format!("/v1/ratings/by-target/{}?matter=cic", h32(&a))).status, 400);
}

#[test]
fn tdh_reads_the_latest_day_and_its_lists_in_chunks() {
    let hub = hub("tdh");
    let day = ok(&hub, "/v1/tdh")["data"].clone();
    assert_eq!(
        (day["day"].clone(), day["listsHeld"].clone(), day["walletCount"].clone()),
        (json!(3), json!(true), json!(3))
    );
    assert_eq!(day["cutoff"]["number"], 21_000_000);
    let w1 = ok(&hub, "/v1/tdh/days/3/wallets?limit=2");
    assert_eq!(w1["data"]["rows"].as_array().unwrap().len(), 2);
    let next = w1["next"].as_str().unwrap().to_string();
    let w2 = ok(&hub, &format!("/v1/tdh/days/3/wallets?after={next}"));
    assert_eq!(w2["data"]["rows"][0]["wallet"], h(&wallet(9)));
    assert_eq!(w2["next"], J::Null);
    // The wallet list's root: the reader rebuilds it from the rows.
    let rows: Vec<TdhLeaf> = leaves();
    assert_eq!(w1["data"]["walletRoot"], h32(&chain_exec::tdh::wallet_root(&rows)));
    let ids = ok(&hub, "/v1/tdh/days/3/identities")["data"].clone();
    assert_eq!(ids["identityCount"], 2);
    let one = ok(&hub, &format!("/v1/tdh/wallets/{}", h(&wallet(2))))["data"].clone();
    assert_eq!((one["cluster"].as_array().unwrap().len(), one["principalId"].clone()), (2, json!(h32(&pid(1)))));
    assert_eq!(get(&hub, "/v1/tdh/days/2/wallets").status, 404);
}

/// The read's TDH day whose lists the read tap hasn't copied off the
/// engine yet: its list routes answer 503 (ask again), never 404, as the
/// level ranking does; an older day this node doesn't keep stays 404, and
/// so does a state with no TDH day.
#[test]
fn the_reads_tdh_day_not_copied_yet_is_unavailable_not_absent() {
    let hub = Hub::open(&dir("tdh-not-copied")).unwrap();
    hub.set_views(views_of(&state(), None));
    let wallet_route = format!("/v1/tdh/wallets/{}", h(&wallet(2)));
    let lists = ["/v1/tdh/days/3/wallets", "/v1/tdh/days/3/identities", "/v1/tdh/days/3/tokens"];
    for path in lists.into_iter().chain([wallet_route.as_str()]) {
        let r = get(&hub, path);
        assert_eq!((r.status, r.json()["error"]["code"].clone()), (503, json!("unavailable")), "{path}");
        assert!(r.json()["error"]["message"].as_str().unwrap().contains("hasn't copied"), "{path}");
    }
    assert_eq!(get(&hub, "/v1/tdh/days/2/wallets").status, 404, "not the read's day");
    assert_eq!(get(&hub, "/v1/tdh/days/2/tokens").status, 404, "not the read's day");
    // Once copied, read.
    hub.add_tdh(TdhHeld::of(&held_lists(), TDH_DAY).unwrap());
    assert_eq!(get(&hub, "/v1/tdh/days/3/wallets").status, 200);
    assert_eq!(get(&hub, &wallet_route).status, 200);
    // A state with no TDH day: nothing to copy.
    let bare = Hub::open(&dir("tdh-none")).unwrap();
    bare.set_views(views_of(&State::new(), None));
    let r = get(&bare, &wallet_route);
    assert_eq!((r.status, r.json()["error"]["code"].clone()), (404, json!("not_found")), "{}", r.json());
}

#[test]
fn a_record_and_its_proof_verify_against_the_state_and_block_roots() {
    let s = state();
    let (app, reg) = s.roots();
    let fields = StateCommitment {
        network_id: NID,
        height: 10,
        app_state_root: app,
        registration_root: reg,
        ..StateCommitment::default()
    };
    let binding = Binding { header_version: 1, header_fields_hash: [9; 32], fields: fields.clone() };
    let block_root = StateProof {
        header_version: 1,
        header_fields_hash: [9; 32],
        fields,
        proof: s.prove(&keys::principal(&pid(1))).unwrap(),
    }
    .block_root();
    let hub = hub("proof");
    let mut v = views_of(&s, Some(binding));
    v.finalized.at.root = block_root;
    hub.set_views(v);
    let key = keys::principal(&pid(1));
    let rec = ok(&hub, &format!("/v1/state/{}", h(&key)))["data"].clone();
    assert_eq!((rec["name"].clone(), rec["valueFields"]["handle"].clone()), (json!("Principal"), json!("tester_one")));
    let p = ok(&hub, &format!("/v1/proof/{}", h(&key)))["data"].clone();
    assert_eq!(p["member"], true);
    let tp = TreeProof::decode(&chain_tx::hash::unhex(p["treeProof"].as_str().unwrap()).unwrap()).unwrap();
    tp.verify(&app).unwrap();
    let sp = StateProof::decode(&chain_tx::hash::unhex(p["stateProof"].as_str().unwrap()).unwrap()).unwrap();
    sp.verify(&block_root).unwrap();
    // Absent: proved absent.
    let absent = keys::principal(&pid(99));
    let p = ok(&hub, &format!("/v1/proof/{}", h(&absent)))["data"].clone();
    assert_eq!(p["member"], false);
    let tp = TreeProof::decode(&chain_tx::hash::unhex(p["treeProof"].as_str().unwrap()).unwrap()).unwrap();
    tp.verify(&app).unwrap();
    assert_eq!(tp.value, None);
    assert_eq!(get(&hub, "/v1/proof/0x01").status, 400);
}

fn block(height: u64, entries: Vec<(Vec<u8>, Option<Vec<u8>>)>) -> FeedMsg {
    FeedMsg::Block(FeedBlock {
        height,
        slot: height,
        root: [height as u8; 32],
        time_ms: T0 + height,
        entries,
        mixed: false,
        writers: Vec::new(),
    })
}

fn put_entry<R: typed::Record>(k: Vec<u8>, r: &R) -> (Vec<u8>, Option<Vec<u8>>) {
    let v = records::encode_value(R::FAMILY, r.to_fields()).unwrap();
    (k, Some(v))
}

#[test]
fn the_feed_follows_finalized_blocks_and_saves_each_days_membership() {
    let d = dir("feed");
    let hub = Hub::open(&d).unwrap();
    hub.set_views(views_of(&state(), None));
    let s = state();
    hub.feed.apply(FeedMsg::Start { state: Box::new(s.fork()), height: 5 });
    assert_eq!(hub.feed.members_now(), Some((5, 4)));
    // Block 6 binds wallet 5 to C; block 7 is empty; block 8 writes
    // MembershipDay[21] for its parent 7, then unbinds wallet 4.
    let bind = put_entry(
        keys::address_binding(&wallet(5)),
        &typed::AddressBinding { principal_id: pid(3), via: 8, cid: ZERO32, bound_cycle: 0, index: 1 },
    );
    hub.feed.apply(block(6, vec![bind]));
    hub.feed.apply(block(7, vec![]));
    let rec = MembershipDay { height: 7, head: [8; 32], changes: 5, wallets: 5 };
    hub.feed
        .apply(block(8, vec![(keys::address_binding(&wallet(4)), None), put_entry(keys::membership_day(21), &rec)]));
    assert_eq!(hub.feed.ranges(), vec![(6, 8)]);
    let day = hub.feed.day(21).expect("day 21 saved");
    assert_eq!(day.record, rec);
    assert_eq!(day.members.len(), 5, "as block 7 left it: wallet 4 still bound");
    assert!(day.members.contains(&(wallet(4), pid(3))) && day.members.contains(&(wallet(5), pid(3))));
    // The routes: the feed's blocks with records, decoded; the day's list.
    let mut v = views_of(&state(), None);
    v.finalized.at.height = 8;
    hub.set_views(v);
    let f = ok(&hub, "/v1/feed?from=6");
    let blocks = f["data"]["blocks"].as_array().unwrap();
    assert_eq!(blocks.iter().map(|b| b["height"].clone()).collect::<Vec<_>>(), vec![json!(6), json!(8)]);
    assert_eq!(blocks[0]["records"][0]["name"], "AddressBinding");
    assert_eq!(blocks[0]["records"][0]["valueFields"]["principalId"], h32(&pid(3)));
    assert_eq!(blocks[1]["records"][0]["valueFields"], J::Null, "a delete");
    assert_eq!((f["data"]["through"].clone(), f["next"].clone()), (json!(8), json!("9")));
    // A family filter keeps the blocks with a record of those families.
    let only = ok(&hub, "/v1/feed?from=6&families=0x0118");
    let kept = only["data"]["blocks"].as_array().unwrap();
    assert_eq!((kept.len(), kept[0]["height"].clone()), (1, json!(8)));
    assert_eq!(kept[0]["records"][0]["name"], "MembershipDay");
    assert_eq!(only["data"]["through"], 8, "every height still covered");
    let by_name = ok(&hub, "/v1/feed?from=6&families=membership");
    assert_eq!(by_name["data"]["blocks"].as_array().unwrap().len(), 2, "both blocks wrote a binding");
    assert_eq!(ok(&hub, "/v1/feed?from=6&families=ratings")["data"]["blocks"], json!([]));
    assert_eq!(get(&hub, "/v1/feed?from=6&families=nothing").status, 400);
    let page = ok(&hub, "/v1/feed?from=6&limit=1");
    assert_eq!((page["data"]["blocks"].as_array().unwrap().len(), page["next"].clone()), (1, json!("7")));
    let later = ok(&hub, "/v1/feed?from=9");
    assert_eq!(later["data"]["blocks"], json!([]));
    let gone = get(&hub, "/v1/feed?from=2");
    assert_eq!(gone.status, 410, "before the feed's first height");
    let days = ok(&hub, "/v1/membership/days/21/wallets?limit=2");
    assert_eq!(days["data"]["record"]["height"], 7);
    assert_eq!(days["data"]["wallets"].as_array().unwrap().len(), 2);
    assert_eq!(get(&hub, "/v1/membership/days/20/wallets").status, 404);
    // A gap: block 10 after 8, and the membership is unknown until the
    // next start.
    hub.feed.apply(FeedMsg::Gap { height: 9 });
    hub.feed.apply(block(10, vec![]));
    assert_eq!(hub.feed.ranges(), vec![(6, 8), (10, 10)]);
    assert_eq!(hub.feed.members_now(), None);
    // A restart keeps what the log holds.
    drop(hub);
    let again = Hub::open(&d).unwrap();
    assert_eq!(again.feed.ranges(), vec![(6, 8), (10, 10)]);
    assert_eq!(again.feed.read(6, 10).unwrap().blocks.len(), 2);
    assert_eq!(again.feed.days(), vec![21]);
}

/// A block above the finalized one, `root` on the branch from `parent`.
fn head_block(height: u64, root: u8, parent: B32, entries: Vec<(Vec<u8>, Option<Vec<u8>>)>) -> Arc<HeadBlock> {
    Arc::new(HeadBlock {
        block: FeedBlock {
            height,
            slot: height,
            root: [root; 32],
            time_ms: T0 + height,
            entries,
            mixed: false,
            writers: Vec::new(),
        },
        parent,
    })
}

/// Views finalized at `fin`, root `fin_root`, with `above` over it, the
/// head the last of them.
fn head_views(fin: u64, fin_root: B32, above: Vec<Arc<HeadBlock>>) -> Views {
    let mut v = views_of(&state(), None);
    v.finalized.at.height = fin;
    v.finalized.at.root = fin_root;
    v.head.at = v.finalized.at;
    if let Some(top) = above.last() {
        v.head.at.height = top.block.height;
        v.head.at.root = top.block.root;
    }
    v.above = above;
    v
}

fn heights(j: &J) -> Vec<u64> {
    j["data"]["blocks"].as_array().unwrap().iter().map(|b| b["height"].as_u64().unwrap()).collect()
}

/// A feed finalized through 8 (blocks 6 and 8 wrote a binding, 7 nothing),
/// and blocks 9 to 11 above it: 9 and 11 bind a wallet, 10 writes nothing.
fn head_feed_hub(name: &str) -> Arc<Hub> {
    let hub = Hub::open(&dir(name)).unwrap();
    hub.feed.apply(FeedMsg::Start { state: Box::new(state().fork()), height: 5 });
    let bind = |w: u8| {
        put_entry(
            keys::address_binding(&wallet(w)),
            &typed::AddressBinding { principal_id: pid(3), via: 8, cid: ZERO32, bound_cycle: 0, index: 1 },
        )
    };
    hub.feed.apply(block(6, vec![bind(5)]));
    hub.feed.apply(block(7, vec![]));
    hub.feed.apply(block(8, vec![bind(6)]));
    let above = vec![
        head_block(9, 0x09, [8; 32], vec![bind(7)]),
        head_block(10, 0x0a, [0x09; 32], vec![]),
        head_block(11, 0x0b, [0x0a; 32], vec![bind(8)]),
    ];
    hub.set_views(head_views(8, [8; 32], above));
    hub
}

/// `/v1/feed?at=head`: the finalized blocks as before, `final: true`,
/// then every block above finalized on the head's branch, `final: false`
/// with its parent's root, an empty one too.
#[test]
fn the_head_feed_gives_the_blocks_above_finalized_after_the_finalized_ones() {
    let hub = head_feed_hub("head-feed");
    let f = ok(&hub, "/v1/feed?from=6&at=head");
    assert_eq!(f["read"]["at"], "head");
    assert_eq!((f["read"]["height"].clone(), f["read"]["finalizedHeight"].clone()), (json!(11), json!(8)));
    assert_eq!(heights(&f), vec![6, 8, 9, 10, 11]);
    let blocks = f["data"]["blocks"].as_array().unwrap();
    let finals: Vec<J> = blocks.iter().map(|b| b["final"].clone()).collect();
    assert_eq!(finals, vec![json!(true), json!(true), json!(false), json!(false), json!(false)]);
    assert_eq!(f["data"]["finalized"], json!({ "height": 8, "root": h32(&[8; 32]) }));
    // the branch from the finalized block's root to the head
    assert_eq!(blocks[2]["parentRoot"], f["data"]["finalized"]["root"]);
    assert_eq!(blocks[3]["parentRoot"], blocks[2]["root"]);
    assert_eq!(blocks[4]["parentRoot"], blocks[3]["root"]);
    assert_eq!(blocks[3]["records"], json!([]), "an empty block above finalized is listed");
    assert_eq!(blocks[2]["records"][0]["name"], "AddressBinding");
    assert_eq!(blocks[2]["records"][0]["valueFields"]["principalId"], h32(&pid(3)));
    assert!(blocks[0].get("parentRoot").is_none(), "a finalized block as before");
    // the whole branch, and next at finalized + 1
    assert_eq!(f["data"]["head"], json!({ "height": 11, "root": h32(&[0x0b; 32]) }));
    assert_eq!((f["data"]["through"].clone(), f["next"].clone()), (json!(11), json!("9")));
    // the head part alone, from a height above finalized
    assert_eq!(heights(&ok(&hub, "/v1/feed?from=9&at=head")), vec![9, 10, 11]);
    assert_eq!(heights(&ok(&hub, "/v1/feed?from=10&at=head")), vec![10, 11]);
    let past = ok(&hub, "/v1/feed?from=12&at=head");
    assert_eq!((heights(&past), past["next"].clone()), (Vec::<u64>::new(), json!("9")));
    // `limit` counts both parts
    let page = ok(&hub, "/v1/feed?from=6&at=head&limit=3");
    assert_eq!(heights(&page), vec![6, 8, 9]);
    assert_eq!((page["data"]["through"].clone(), page["next"].clone()), (json!(9), json!("9")));
    assert!(page["data"].get("head").is_none(), "cut by limit");
    // a family filter: finalized blocks without its records left out as
    // before; every block above finalized still listed
    let ratings = ok(&hub, "/v1/feed?from=6&at=head&families=ratings");
    assert_eq!(heights(&ratings), vec![9, 10, 11]);
    assert!(ratings["data"]["blocks"].as_array().unwrap().iter().all(|b| b["records"] == json!([])));
}

/// Old callers: no `at`, or `at=finalized`, answer exactly as before the
/// head feed: the finalized blocks alone, with no `final` and no
/// `finalized`; the head's blocks never.
#[test]
fn the_finalized_feed_is_unchanged_for_old_callers() {
    let hub = head_feed_hub("head-feed-old");
    let plain = ok(&hub, "/v1/feed?from=6");
    assert_eq!(plain["data"], ok(&hub, "/v1/feed?from=6&at=finalized")["data"]);
    assert_eq!(heights(&plain), vec![6, 8]);
    assert_eq!((plain["data"]["through"].clone(), plain["next"].clone()), (json!(8), json!("9")));
    assert!(plain["data"].get("finalized").is_none());
    let b6 = &plain["data"]["blocks"][0];
    assert!(b6.get("final").is_none() && b6.get("parentRoot").is_none());
    let mut keys_now: Vec<String> = b6.as_object().unwrap().keys().cloned().collect();
    keys_now.sort();
    assert_eq!(keys_now, ["complete", "height", "import", "records", "recordsFrom", "root", "slot", "time"]);
    assert_eq!(heights(&ok(&hub, "/v1/feed?from=9")), Vec::<u64>::new(), "nothing above finalized");
    // the head's answer gives the same finalized block, and says it is final
    let head = ok(&hub, "/v1/feed?from=6&at=head");
    let mut want = b6.clone();
    want["final"] = json!(true);
    assert_eq!(head["data"]["blocks"][0], want);
}

/// A read pinned to a head's height (`?height=N`) reads at the head, but
/// the blocks above finalized come only with `at=head` asked: without it,
/// or with `at=finalized`, the finalized feed as before; with it, the head
/// feed of the views that hold N.
#[test]
fn a_pinned_feed_read_gives_the_blocks_above_finalized_only_with_at_head() {
    let hub = head_feed_hub("head-feed-pinned");
    let plain = ok(&hub, "/v1/feed?from=6");
    for q in ["/v1/feed?from=6&height=11", "/v1/feed?from=6&height=11&at=finalized"] {
        let f = ok(&hub, q);
        assert_eq!(f["read"]["height"], 11, "{q}: pinned to the head's height");
        assert_eq!((f["data"].clone(), f["next"].clone()), (plain["data"].clone(), plain["next"].clone()), "{q}");
    }
    let pinned = ok(&hub, "/v1/feed?from=6&height=11&at=head");
    assert_eq!(heights(&pinned), vec![6, 8, 9, 10, 11]);
    assert_eq!(pinned["data"], ok(&hub, "/v1/feed?from=6&at=head")["data"]);
}

fn finals(j: &J) -> Vec<bool> {
    j["data"]["blocks"].as_array().unwrap().iter().map(|b| b["final"].as_bool().unwrap()).collect()
}

/// A record of `n` raw bytes (no record's encoding): its JSON is about
/// twice that, its value in hex.
fn raw_entry(w: u8, n: usize) -> (Vec<u8>, Option<Vec<u8>>) {
    (keys::address_binding(&wallet(w)), Some(vec![7u8; n]))
}

/// The head part starts only after every finalized height asked: a page
/// cut by `limit` inside the finalized part gives no block above
/// finalized, and goes on inside the finalized range.
#[test]
fn the_head_feed_never_skips_a_finalized_height_cut_by_limit() {
    let hub = head_feed_hub("head-feed-limit");
    let f = ok(&hub, "/v1/feed?from=6&at=head&limit=1");
    assert_eq!(heights(&f), vec![6]);
    assert_eq!((f["data"]["through"].clone(), f["next"].clone()), (json!(6), json!("7")));
    let g = ok(&hub, "/v1/feed?from=7&at=head&limit=1");
    assert_eq!((heights(&g), finals(&g)), (vec![8], vec![true]));
    assert_eq!((g["data"]["through"].clone(), g["next"].clone()), (json!(8), json!("9")));
}

/// The same for a page cut by its byte budget.
#[test]
fn the_head_feed_never_skips_a_finalized_height_cut_by_bytes() {
    let hub = Hub::open(&dir("head-feed-bytes-big")).unwrap();
    hub.feed.apply(FeedMsg::Start { state: Box::new(state().fork()), height: 5 });
    hub.feed.apply(block(6, vec![raw_entry(5, 3_000)]));
    hub.feed.apply(block(7, vec![]));
    hub.feed.apply(block(8, vec![raw_entry(6, 3_000)]));
    hub.set_views(head_views(8, [8; 32], vec![head_block(9, 0x09, [8; 32], vec![raw_entry(7, 3_000)])]));
    hub.set_page_bytes(8_000);
    let f = ok(&hub, "/v1/feed?from=6&at=head");
    assert_eq!((heights(&f), finals(&f)), (vec![6], vec![true]), "block 8 doesn't fit after 6");
    assert_eq!((f["data"]["through"].clone(), f["next"].clone()), (json!(7), json!("8")));
}

/// The feed's log written on its own thread can be behind the views'
/// finalized height: the answer gives what the log holds, and nothing
/// above finalized, so no height is skipped.
#[test]
fn a_feed_log_behind_the_finalized_height_gives_no_blocks_above_it() {
    let hub = head_feed_hub("head-feed-behind");
    hub.set_views(head_views(
        10,
        [10; 32],
        vec![head_block(11, 0x11, [10; 32], vec![]), head_block(12, 0x12, [0x11; 32], vec![])],
    ));
    let f = ok(&hub, "/v1/feed?from=6&at=head");
    assert_eq!((heights(&f), finals(&f)), (vec![6, 8], vec![true, true]));
    assert_eq!((f["data"]["through"].clone(), f["next"].clone()), (json!(8), json!("9")));
}

/// The log can be ahead of the views' finalized height: a height above it
/// is given once, from the views' branch, `final: false`.
#[test]
fn a_feed_log_ahead_of_the_finalized_height_gives_each_height_once() {
    let hub = head_feed_hub("head-feed-ahead");
    hub.feed.apply(block(9, vec![raw_entry(7, 8)]));
    hub.feed.apply(block(10, vec![raw_entry(9, 8)]));
    let f = ok(&hub, "/v1/feed?from=6&at=head");
    assert_eq!(heights(&f), vec![6, 8, 9, 10, 11], "no height twice");
    assert_eq!(finals(&f), vec![true, true, false, false, false]);
}

/// `data.head`, the whole branch: only on an uncut page from finalized + 1
/// or below that reaches the head, and `next` then finalized + 1, so the
/// reader sees each block above finalized again until it is final.
#[test]
fn the_head_feed_says_when_it_gives_the_whole_branch() {
    let hub = head_feed_hub("head-feed-whole");
    let mark = json!({ "height": 11, "root": h32(&[0x0b; 32]) });
    for q in ["/v1/feed?from=6&at=head", "/v1/feed?from=9&at=head"] {
        let f = ok(&hub, q);
        assert_eq!((f["data"]["head"].clone(), f["next"].clone()), (mark.clone(), json!("9")), "{q}");
    }
    // cut by limit above finalized: not the whole branch; next still 9
    let cut = ok(&hub, "/v1/feed?from=9&at=head&limit=2");
    assert_eq!(heights(&cut), vec![9, 10]);
    assert!(cut["data"].get("head").is_none());
    assert_eq!((cut["data"]["through"].clone(), cut["next"].clone()), (json!(10), json!("9")));
    // from above finalized + 1: not the whole branch
    let high = ok(&hub, "/v1/feed?from=10&at=head");
    assert_eq!(heights(&high), vec![10, 11]);
    assert!(high["data"].get("head").is_none());
    assert_eq!(high["next"], "9");
    // the feed's log behind the finalized height: not the whole branch
    hub.set_views(head_views(10, [10; 32], vec![head_block(11, 0x11, [10; 32], vec![])]));
    let behind = ok(&hub, "/v1/feed?from=6&at=head");
    assert!(behind["data"].get("head").is_none());
    assert_eq!(behind["next"], "9", "inside the finalized range");
    // old callers: no marker, next as before
    let plain = ok(&hub, "/v1/feed?from=6");
    assert!(plain["data"].get("head").is_none());
    assert_eq!(plain["next"], "9");
    // a head at the finalized block: an empty branch, whole
    hub.set_views(head_views(8, [8; 32], Vec::new()));
    let none = ok(&hub, "/v1/feed?from=9&at=head");
    assert_eq!(heights(&none), Vec::<u64>::new());
    assert_eq!(none["data"]["head"], json!({ "height": 8, "root": h32(&[8; 32]) }));
}

/// Exactly HEAD_BLOCKS above finalized: the whole branch. Past it (the
/// views keep the first HEAD_BLOCKS above finalized; finality stalled): the
/// finalized blocks first, then those HEAD_BLOCKS, no `data.head`, and
/// `next` finalized + 1, however far the head is.
#[test]
fn the_head_feed_at_the_cap_and_past_it() {
    let hub = head_feed_hub("head-feed-cap");
    let n = HEAD_BLOCKS as u64;
    let chain = || -> Vec<Arc<HeadBlock>> {
        (9..9 + n).map(|h| head_block(h, h as u8, [(h - 1) as u8; 32], Vec::new())).collect()
    };
    hub.set_views(head_views(8, [8; 32], chain()));
    let f = ok(&hub, "/v1/feed?from=6&at=head&limit=1000");
    assert_eq!(heights(&f).len(), 2 + HEAD_BLOCKS);
    assert_eq!((f["data"]["through"].clone(), f["next"].clone()), (json!(8 + n), json!("9")));
    assert_eq!(f["data"]["head"], json!({ "height": 8 + n, "root": h32(&[(8 + n) as u8; 32]) }));
    for head in [9 + n, 300] {
        let mut v = head_views(8, [8; 32], chain());
        v.head.at.height = head;
        v.head.at.root = [0xee; 32];
        hub.set_views(v);
        let g = ok(&hub, "/v1/feed?from=6&at=head&limit=1000");
        let hs = heights(&g);
        assert_eq!((hs[0], hs[1], hs.len()), (6, 8, 2 + HEAD_BLOCKS), "head {head}: the finalized blocks first");
        assert_eq!((g["data"]["through"].clone(), g["next"].clone()), (json!(8 + n), json!("9")));
        assert!(g["data"].get("head").is_none(), "head {head}: not the whole branch");
        assert_eq!(g["read"]["headHeight"], head);
    }
}

/// The page's bytes cut inside a block above finalized: the block says
/// `complete: false`, the answer has no `data.head`, and `next` is
/// finalized + 1, never a cursor inside a block a reorg can replace. When
/// the blocks above finalized don't fit a page at all, no answer has
/// `data.head`; a page they fit gives it.
#[test]
fn the_head_feed_cut_by_bytes_above_finalized_resumes_at_finalized_plus_one() {
    let hub = head_feed_hub("head-feed-cut-above");
    let big = |w: u8| raw_entry(w, 3_000);
    hub.set_views(head_views(
        8,
        [8; 32],
        vec![
            head_block(9, 0x09, [8; 32], vec![big(1), big(2), big(3)]),
            head_block(10, 0x0a, [0x09; 32], vec![big(4)]),
        ],
    ));
    hub.set_page_bytes(8_000);
    let f = ok(&hub, "/v1/feed?from=9&at=head");
    assert_eq!(heights(&f), vec![9]);
    let b9 = &f["data"]["blocks"][0];
    assert_eq!((b9["complete"].clone(), b9["records"].as_array().unwrap().len()), (json!(false), 1));
    assert!(f["data"].get("head").is_none(), "not the whole branch");
    assert_eq!((f["data"]["through"].clone(), f["next"].clone()), (json!(8), json!("9")));
    // asked again from finalized + 1, the same: the branch never fits
    assert_eq!(ok(&hub, "/v1/feed?from=9&at=head")["data"], f["data"]);
    // a page the branch fits: the whole branch
    hub.set_page_bytes(1 << 20);
    let g = ok(&hub, "/v1/feed?from=9&at=head");
    assert_eq!(heights(&g), vec![9, 10]);
    assert_eq!(g["data"]["head"], json!({ "height": 10, "root": h32(&[0x0a; 32]) }));
    assert_eq!(g["next"], "9");
}

/// A frozen snapshot's views hold no block above finalized: its head is
/// its finalized block, so `at=head` gives the finalized feed, its branch
/// empty and whole.
#[test]
fn a_frozen_snapshot_holds_no_blocks_above_finalized() {
    let hub = head_feed_hub("head-feed-frozen");
    hub.freeze();
    hub.set_views(head_views(8, [8; 32], vec![head_block(9, 0x09, [8; 32], vec![])]));
    let v = hub.views().unwrap();
    assert!(v.above.is_empty());
    assert_eq!(v.head.at, v.finalized.at);
    let f = ok(&hub, "/v1/feed?from=6&at=head");
    assert_eq!(heights(&f), vec![6, 8]);
    assert_eq!(f["data"]["head"], json!({ "height": 8, "root": h32(&[8; 32]) }));
}

/// A reorg above finalized: the next answer gives the new branch, and the
/// replaced blocks' roots are in it no more.
#[test]
fn the_head_feed_follows_a_reorg_above_finalized() {
    let hub = head_feed_hub("head-feed-reorg");
    let before = ok(&hub, "/v1/feed?from=9&at=head");
    assert_eq!(before["data"]["blocks"][0]["root"], h32(&[0x09; 32]));
    // block 9 replaced by 0x99, and 10 by 0x9a on it; no 11 on this branch yet
    hub.set_views(head_views(
        8,
        [8; 32],
        vec![head_block(9, 0x99, [8; 32], vec![]), head_block(10, 0x9a, [0x99; 32], vec![])],
    ));
    let after = ok(&hub, "/v1/feed?from=9&at=head");
    let roots: Vec<J> = after["data"]["blocks"].as_array().unwrap().iter().map(|b| b["root"].clone()).collect();
    assert_eq!(roots, vec![json!(h32(&[0x99; 32])), json!(h32(&[0x9a; 32]))]);
    for gone in [0x09u8, 0x0a, 0x0b] {
        assert!(!roots.contains(&json!(h32(&[gone; 32]))), "{gone:#x} left the chain");
    }
    assert_eq!(after["data"]["blocks"][0]["parentRoot"], after["data"]["finalized"]["root"]);
    assert_eq!(after["data"]["through"], 10);
    // finality moves to 9: a finalized block now, with the root the head
    // feed gave it
    hub.feed.apply(FeedMsg::Block(FeedBlock {
        height: 9,
        slot: 9,
        root: [0x99; 32],
        time_ms: T0 + 9,
        entries: Vec::new(),
        mixed: false,
        writers: Vec::new(),
    }));
    hub.set_views(head_views(9, [0x99; 32], vec![head_block(10, 0x9a, [0x99; 32], vec![])]));
    let fin = ok(&hub, "/v1/feed?from=9&at=head");
    assert_eq!(fin["data"]["finalized"], json!({ "height": 9, "root": h32(&[0x99; 32]) }));
    assert_eq!(heights(&fin), vec![10], "block 9 wrote nothing: a finalized block with no record is left out");
    assert_eq!(fin["data"]["blocks"][0]["parentRoot"], json!(h32(&[0x99; 32])));
}

#[test]
fn the_family_table_and_the_status_answer_without_state() {
    let h = Hub::open(&dir("families")).unwrap();
    let f = ok(&h, "/v1/feed/families")["data"].clone();
    let fams = f["families"].as_array().unwrap();
    assert!(fams.iter().any(|x| x["name"] == "Delegation" && x["family"] == "0x0120"));
    assert!(fams.iter().any(|x| x["name"] == "MembershipDay"));
    let st = get(&h, "/v1/status");
    assert_eq!((st.status, st.json()["data"]["ready"].clone()), (503, json!(false)), "503 until ready");
    assert_eq!(get(&h, "/v1/identities").status, 503, "no state yet");
}

#[test]
fn cors_is_open_for_get_and_answers_are_bounded() {
    let hub = hub("cors");
    let r = get(&hub, "/v1/membership");
    assert!(r.headers.contains(&("Access-Control-Allow-Origin".into(), "*".into())));
    assert!(r.headers.iter().any(|(k, v)| k == "X-Chain-Finalized-Height" && v == "10"));
    let pre = routes::handle(
        &hub,
        &Request { method: "OPTIONS".into(), path: "/v1/draft".into(), ..Request::default() },
        &limits(),
    );
    assert_eq!(pre.status, 204);
    assert!(pre.headers.contains(&("Access-Control-Allow-Methods".into(), "GET, HEAD, OPTIONS".into())));
    let small = Limits { max_response: 200, ..limits() };
    assert_eq!(routes::handle(&hub, &Request::get("/v1/identities"), &small).status, 413);
    assert_eq!(get(&hub, "/v2/identities").status, 404);
    let put = routes::handle(
        &hub,
        &Request { method: "PUT".into(), path: "/v1/identities".into(), ..Request::default() },
        &limits(),
    );
    assert_eq!(put.status, 405);
    assert!(refuse_keys(true).is_err() && refuse_keys(false).is_ok());
}

/// A driver whose pool takes every relayed copy, and holds one txId.
fn driver(held: B32) -> Driver {
    let relay: RelayFn = Arc::new(|bytes, reply| {
        let tx = chain_tx::envelope::SignedTx::decode(&bytes).unwrap();
        reply(Some(Ok(chain_node::shell::Added { tx_id: tx.tx_id().unwrap(), eligible_ms: T0 })));
        true
    });
    let holds: HoldsFn = Arc::new(move |ids, reply| {
        reply(ids.iter().map(|i| *i == held).collect());
        true
    });
    Driver { relay, holds, read: Arc::new(|| None) }
}

fn post(hub: &Hub, path: &str, body: &J) -> Response {
    routes::handle(hub, &Request::post(path, &serde_json::to_vec(body).unwrap()), &limits())
}

/// A driver whose relay does `how` with the reply, and counts the calls in
/// `calls`: whether the command was queued is `how`'s answer.
fn relaying(
    calls: Arc<std::sync::atomic::AtomicUsize>,
    how: impl Fn(Vec<u8>, chain_node::read::ports::OwnReply) -> bool + Send + Sync + 'static,
) -> Driver {
    let relay: RelayFn = Arc::new(move |bytes, reply| {
        calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        how(bytes, reply)
    });
    let holds: HoldsFn = Arc::new(|ids, reply| {
        reply(vec![false; ids.len()]);
        true
    });
    Driver { relay, holds, read: Arc::new(|| None) }
}

/// The submit contract the screens rely on (node-api chain's doc): 503 only
/// when nothing was relayed; once the pool may have taken the transaction,
/// 200, 422 or 504, never 503.
#[test]
fn submit_answers_503_only_before_anything_is_relayed() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    // A frozen snapshot takes no transaction: 503 "frozen", before
    // anything else.
    let frozen = Hub::local();
    frozen.freeze();
    let r = post(&frozen, "/v1/submit", &json!({}));
    assert_eq!((r.status, r.json()["error"]["code"].clone()), (503, json!("frozen")));
    // No chain state yet: 503.
    let bare = Hub::local();
    assert_eq!(post(&bare, "/v1/submit", &json!({})).status, 503);
    // A signed IDENTITY_CREATE over a hub with state.
    let hub = hub("submit-503");
    let w = Wallet::from_seed(b"api mode submit 503");
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "IDENTITY_CREATE",
            "signer": h(&w.address()),
            "body": { "handle": "five_o_three", "profileDocCid": "0x" },
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let signed =
        json!({ "unsigned": d["unsigned"], "signatures": [{ "role": 0, "keyType": 1, "sig": h(&w.sign(&tx_id)) }] });
    // No driver: 503, nothing relayed.
    assert_eq!(post(&hub, "/v1/submit", &signed).status, 503);
    // No rule set at the head's next slot (a schedule whose entry 0 comes
    // later): precheck's 503, nothing relayed.
    let early = Hub::local();
    let mut v = views_of(&state(), None);
    v.schedule = Arc::new(Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 1_000, T0)], NID));
    early.set_views(v);
    let r = post(&early, "/v1/submit", &signed);
    assert_eq!(r.status, 503, "{}", r.json());
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("no rule set"), "{}", r.json());
    let calls = Arc::new(AtomicUsize::new(0));
    let status = |how: Driver| {
        hub.set_driver(how);
        post(&hub, "/v1/submit", &signed)
    };
    // The driver's inbox full: the relay not queued, 503.
    let r = status(relaying(calls.clone(), |_, _| false));
    assert_eq!(r.status, 503, "{}", r.json());
    // Queued, and the driver runs no pool: it holds nothing, 503.
    let r = status(relaying(calls.clone(), |_, reply| {
        reply(None);
        true
    }));
    assert_eq!(r.status, 503, "{}", r.json());
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("no pool"));
    // Queued and taken: 200.
    let r = status(relaying(calls.clone(), |bytes, reply| {
        let tx = chain_tx::envelope::SignedTx::decode(&bytes).unwrap();
        reply(Some(Ok(chain_node::shell::Added { tx_id: tx.tx_id().unwrap(), eligible_ms: T0 })));
        true
    }));
    assert_eq!(r.status, 200, "{}", r.json());
    // Queued and refused by the pool, nothing kept: 422.
    let r = status(relaying(calls.clone(), |_, reply| {
        let reject = chain_tx::codes::Reject::new(chain_tx::codes::PENDING_CAP);
        reply(Some(Err(chain_node::shell::Refused { reject, words: "" })));
        true
    }));
    assert_eq!(r.status, 422, "{}", r.json());
    // Queued with no answer (the command dropped its reply, as a caught
    // panic does): the pool may hold it, 504, never 503.
    let r = status(relaying(calls.clone(), |_, reply| {
        drop(reply);
        true
    }));
    assert_eq!(r.status, 504, "{}", r.json());
    // Queued, and the pool's answer comes after the wait (a busy driver):
    // 504, the timeout's, never 503. The reply is held, not dropped.
    let held: Arc<std::sync::Mutex<Vec<chain_node::read::ports::OwnReply>>> = Arc::default();
    let keep = held.clone();
    hub.set_driver(relaying(calls.clone(), move |_, reply| {
        keep.lock().unwrap().push(reply);
        true
    }));
    let body = serde_json::to_vec(&signed).unwrap();
    let e = super::draft::submit_within(&hub, &body, std::time::Duration::from_millis(50)).unwrap_err();
    assert_eq!((e.status, e.code), (504, "timeout"));
    assert_eq!(held.lock().unwrap().len(), 1, "the reply still waits in the driver");
    assert_eq!(calls.load(Ordering::SeqCst), 6, "each driver's relay asked once");
    // Every refusal the pool can give is 422, never 503.
    for (code, name) in chain_tx::codes::REGISTRY {
        let e = super::draft::reject_error(chain_tx::codes::Reject::new(code), "");
        assert_eq!(e.status, 422, "{name}");
    }
}

#[test]
fn a_draft_signed_by_its_wallet_submits_as_a_relayed_copy() {
    let hub = hub("draft");
    let w = Wallet::from_seed(b"api mode joiner-free create");
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "IDENTITY_CREATE",
            "signer": h(&w.address()),
            "body": { "handle": "new_tester", "profileDocCid": "0x" },
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    assert_eq!(d["typedData"]["primaryType"], "IdentityCreate");
    assert_eq!(d["envelope"]["header"]["principal"], h32(&ZERO32));
    assert_eq!(d["envelope"]["header"]["nonce"], "0");
    assert_eq!(d["signatures"].as_array().unwrap().len(), 1);
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let sig = w.sign(&tx_id);
    // No driver yet: the checks pass, the pool can't be reached.
    let signed = json!({ "unsigned": d["unsigned"], "signatures": [{ "role": 0, "keyType": 1, "sig": h(&sig) }] });
    assert_eq!(post(&hub, "/v1/submit", &signed).status, 503);
    // A pool that can't take it now: 503 in the shared words a held
    // transaction's scheduler reads to send it again.
    let relay: RelayFn = Arc::new(|_, _| false);
    let holds: HoldsFn = Arc::new(|_, _| false);
    hub.set_driver(Driver { relay, holds, read: Arc::new(|| None) });
    let r = post(&hub, "/v1/submit", &signed);
    assert_eq!((r.status, r.json()["error"]["message"].clone()), (503, json!(node_api::chain::POOL_BUSY)));
    hub.set_driver(driver(tx_id));
    let r = post(&hub, "/v1/submit", &signed);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(
        (r.json()["data"]["txId"].clone(), r.json()["data"]["accepted"].clone()),
        (d["txId"].clone(), json!(true))
    );
    let st = ok(&hub, &format!("/v1/tx/{}", d["txId"].as_str().unwrap()));
    assert_eq!(st["data"]["status"], "pending");
    // Another txId: this driver has no chain read yet, so the node can't
    // say it isn't there (tests/tx_status.rs has each answer).
    assert_eq!(get(&hub, &format!("/v1/tx/{}", h32(&[1; 32]))).status, 503);
    // Another wallet's signature: refused here (0x0201), never relayed.
    let other = Wallet::from_seed(b"api mode someone else");
    let forged = json!({ "unsigned": d["unsigned"], "signatures": [{ "role": 0, "keyType": 1, "sig": h(&other.sign(&tx_id)) }] });
    let r = post(&hub, "/v1/submit", &forged);
    assert_eq!(r.status, 422);
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("BAD_SIGNATURE"), "{}", r.json());
    // An operation the head's rule version doesn't run, and a bad body.
    let r = post(
        &hub,
        "/v1/draft",
        &json!({ "opType": "IDENTITY_KEEP", "signer": h(&w.address()), "principal": h32(&pid(1)), "body": {} }),
    );
    assert_eq!(r.status, 422, "{}", r.json());
    let r = post(
        &hub,
        "/v1/draft",
        &json!({ "opType": "IDENTITY_CREATE", "signer": h(&w.address()), "body": { "handle": 5 } }),
    );
    assert_eq!(r.status, 400);
}

#[test]
fn a_join_draft_asks_both_wallets_and_submits_with_both_signatures() {
    let hub = hub("join");
    hub.set_driver(driver(ZERO32));
    let anchor = Wallet::from_seed(b"api mode join anchor");
    let joiner = Wallet::from_seed(b"api mode join joiner");
    let mut s = state();
    identity(&mut s, &pid(7), &[anchor.address()], "");
    hub.set_views(views_of(&s, None));
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "0x010f",
            "principal": h32(&pid(7)),
            "signer": h(&anchor.address()),
            "body": { "wallet": h(&joiner.address()) },
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let sigs = d["signatures"].as_array().unwrap();
    assert_eq!(
        (sigs.len(), sigs[1]["role"].clone(), sigs[1]["signer"].clone()),
        (2, json!(4), json!(h(&joiner.address())))
    );
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let body = json!({
        "unsigned": d["unsigned"],
        "signatures": [
            { "role": 0, "keyType": 1, "sig": h(&anchor.sign(&tx_id)) },
            { "role": 4, "keyType": 1, "sig": h(&joiner.sign(&tx_id)) },
        ],
    });
    let r = post(&hub, "/v1/submit", &body);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    // The joiner's signature by another wallet: 0x0201 naming entry 2.
    let wrong = json!({
        "unsigned": d["unsigned"],
        "signatures": [
            { "role": 0, "keyType": 1, "sig": h(&anchor.sign(&tx_id)) },
            { "role": 4, "keyType": 1, "sig": h(&anchor.sign(&tx_id)) },
        ],
    });
    assert_eq!(post(&hub, "/v1/submit", &wrong).status, 422);
    let ops = ok(&hub, "/v1/ops")["data"].clone();
    assert!(ops["ops"].as_array().unwrap().iter().any(|o| o["name"] == "DELEGATION_SET"));
    // The chain's rejoin wait, so a client says the chain's wait.
    let rules = schedule().rules_at(13).unwrap().clone();
    assert!(rules.native_membership());
    assert_eq!(ops["rejoinWaitMs"], json!(rules.rejoin_wait_ms));
    // No created assets in this rule set, so no create fee.
    assert!(!rules.assets());
    assert_eq!(ops["assetCreateFee"], J::Null);
}

/// GET /v1/ops gives two caps a client states before anyone signs, as the
/// rule set in force for the head's next slot sets them: the most wallets
/// one identity holds (maxWalletsPerIdentity, 0x0613) and the most
/// validator keys one account's authorization lists
/// (maxValidatorKeysPerAccount, 0x0405). Another rule set's values come
/// through as it sets them; a rule set with no identities (rule version 1)
/// gives no wallet cap, and its validator key cap all the same.
#[test]
fn ops_give_the_rules_caps_on_wallets_and_validator_keys() {
    let hub = hub("ops-caps");
    let ops = ok(&hub, "/v1/ops")["data"].clone();
    let rules = schedule().rules_at(13).unwrap().clone();
    assert!(rules.identities());
    assert_eq!(
        (ops["maxWalletsPerIdentity"].clone(), ops["maxValidatorKeysPerAccount"].clone()),
        (json!(rules.max_wallets_per_identity), json!(rules.max_validator_keys_per_account))
    );
    let sched = schedule().map_rule_sets(|r| {
        let mut r = r.clone();
        r.max_wallets_per_identity = 4;
        r.max_validator_keys_per_account = 8;
        r
    });
    let ops = draft::ops_json(&views_with(&state(), None, sched)).unwrap();
    assert_eq!((ops["maxWalletsPerIdentity"].clone(), ops["maxValidatorKeysPerAccount"].clone()), (json!(4), json!(8)));
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID);
    let rules = sched.rules_at(13).unwrap().clone();
    assert!(!rules.identities(), "rule version 1 has no identities");
    let ops = draft::ops_json(&views_with(&state(), None, sched)).unwrap();
    assert_eq!(
        (ops["maxWalletsPerIdentity"].clone(), ops["maxValidatorKeysPerAccount"].clone()),
        (J::Null, json!(rules.max_validator_keys_per_account))
    );
}

/// P61, identity merges (rule version 10): a merge under way into an
/// identity shows on it, the identity it ends, the units its reserve still
/// covers and what one is worth, and the wallet that put the reserve down;
/// an identity no merge goes into shows none.
#[test]
fn an_identity_shows_the_merge_into_it_under_way() {
    let hub = hub("merging");
    let mut s = state();
    let work = typed::MergeWorkKeyed {
        from: pid(3),
        into: pid(1),
        day: TDH_DAY,
        stage: 4,
        matter: 1,
        next: 0,
        due_place: 0,
        merge_id: [0x13; 32],
        unit_fee: 400_000_000_000_000,
        units_paid: 72,
        reserve_payer: wallet(1),
        reserve_asset: chain_tx::ids::asset_fake6529(),
    };
    typed::put(&mut s, &keys::merge_work_of(&pid(1)), &work).unwrap();
    hub.set_views(views_of(&s, None));
    let d = ok(&hub, &format!("/v1/identities/{}?at=head", h32(&pid(1))))["data"].clone();
    assert_eq!(
        d["merge"],
        json!({ "from": h32(&pid(3)), "unitsLeft": "72", "unitFee": "400000000000000", "payer": h(&wallet(1)) })
    );
    let other = ok(&hub, &format!("/v1/identities/{}?at=head", h32(&pid(2))))["data"].clone();
    assert_eq!(other["merge"], J::Null);
}

/// P61, identity merges (rule version 10): a merge's draft lists the
/// principal's other wallets as role 2 and every wallet of the identity
/// merged as role 5, each ascending by address, with a stand-in signature
/// each for the size and the work; the client's default `maxWork` adds the
/// start's state to step 9's bound. Signed by all four, the submit's steps 5
/// and 8 pass.
#[test]
fn a_merge_draft_lists_both_sides_and_submits_with_every_signature() {
    let hub = hub("merge");
    hub.set_driver(driver(ZERO32));
    let entry0 = Wallet::from_seed(b"api mode merge entry 0");
    let mut mine = [Wallet::from_seed(b"api mode merge p two")];
    let mut theirs = [Wallet::from_seed(b"api mode merge q one"), Wallet::from_seed(b"api mode merge q two")];
    mine.sort_by_key(|w| w.address());
    theirs.sort_by_key(|w| w.address());
    let mut s = state();
    identity(&mut s, &pid(7), &[entry0.address(), mine[0].address()], "");
    identity(&mut s, &pid(8), &[theirs[1].address(), theirs[0].address()], "");
    let mut views = views_of(&s, None);
    let opened = (*views.schedule).clone().map_rule_sets(|r| {
        let mut r = r.clone();
        let mut d = chain_tx::versions::Definition::of(&r);
        chain_tx::merges::open(&mut d);
        r.define(&d);
        r.max_merged_aliases = 8;
        r
    });
    views.schedule = Arc::new(opened);
    hub.set_views(views);
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "0x0113",
            "principal": h32(&pid(7)),
            "signer": h(&entry0.address()),
            "body": { "from": h32(&pid(8)), "keepHandle": 0, "maxUnits": 2 },
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let rows: Vec<(J, J)> =
        d["signatures"].as_array().unwrap().iter().map(|x| (x["role"].clone(), x["signer"].clone())).collect();
    assert_eq!(
        rows,
        vec![
            (json!(0), json!(h(&entry0.address()))),
            (json!(2), json!(h(&mine[0].address()))),
            (json!(5), json!(h(&theirs[0].address()))),
            (json!(5), json!(h(&theirs[1].address()))),
        ]
    );
    // The bound with four entries and two units, and the start's state for
    // two wallets moved and three entries after entry 0, below the default.
    let rules = (*hub.views().unwrap().schedule).rules_at(13).unwrap().clone();
    let op = chain_tx::ops::Op::IdentityMerge(chain_tx::merges::IdentityMerge {
        from: pid(8),
        keep_handle: 0,
        max_units: 2,
    });
    let sig = |role| chain_tx::header::SigEntry { role, key_type: 1, sig: vec![0; 65], proof: vec![] };
    let list = [sig(0), sig(2), sig(5), sig(5)];
    let bound = chain_tx::work::admission_bound(&op, &list, &rules, false).unwrap();
    let state_ru = chain_tx::merges::start_state_bytes(2, 3) * u64::from(rules.state_ru_per_byte);
    let max_work: u64 = d["fee"]["maxWork"].as_str().unwrap().parse().unwrap();
    assert_eq!(max_work, (bound + state_ru + super::draft::DRAFT_WORK_MARGIN).min(rules.max_tx_work));
    // The reserve the start puts down, for the app to show before any
    // wallet signs: neither side rates and q made no grant, so U is q's
    // GRANT counter (1 when absent) and the 72 fixed units; one unit is
    // 25,000 RU at the floor's base fee (no driver reading here), and
    // entry 0's wallet pays.
    let fees = chain_node::read::fee_rules_of(&rules).unwrap();
    let ru = fees.resources().iter().find(|(_, r)| r.kind == chain_econ::fees::KIND_RU).unwrap().1.min_base_fee;
    let unit_fee = ru * 25_000;
    assert_eq!(
        d["merge"],
        json!({ "units": "73", "unitFee": unit_fee.to_string(), "reserve": (73 * unit_fee).to_string(),
                "payer": h(&entry0.address()), "maxUnits": 2 })
    );
    // maxUnits "max": the draft fills in the most units this list leaves
    // room for within maxTxWork (`chain_tx::merges::units_that_fit`), all 48
    // for four entries of keyType 1, and its maxWork is that draft's.
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "0x0113",
            "principal": h32(&pid(7)),
            "signer": h(&entry0.address()),
            "body": { "from": h32(&pid(8)), "keepHandle": 0, "maxUnits": "max" },
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let most = r.json()["data"].clone();
    let p65 =
        if rules.ptdh() { chain_tx::merges::START_BYTES_P65_HOLDER * u64::from(rules.state_ru_per_byte) } else { 0 };
    let o = chain_tx::merges::IdentityMerge { from: pid(8), keep_handle: 0, max_units: 0 };
    let units =
        chain_tx::merges::units_that_fit(&o, &list, &rules, false, &chain_tx::work::Stored::default(), state_ru + p65);
    assert_eq!(units, Some(48));
    assert_eq!(most["merge"]["maxUnits"], json!(48));
    let at_48 = chain_tx::ops::Op::IdentityMerge(chain_tx::merges::IdentityMerge { max_units: 48, ..o });
    let bound_48 = chain_tx::work::admission_bound(&at_48, &list, &rules, false).unwrap() + state_ru + p65;
    let max_work: u64 = most["fee"]["maxWork"].as_str().unwrap().parse().unwrap();
    assert_eq!(max_work, (bound_48 + super::draft::DRAFT_WORK_MARGIN).min(rules.max_tx_work));
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let entry = |role: u8, w: &Wallet| json!({ "role": role, "keyType": 1, "sig": h(&w.sign(&tx_id)) });
    let body = json!({
        "unsigned": d["unsigned"],
        "signatures": [entry(0, &entry0), entry(2, &mine[0]), entry(5, &theirs[0]), entry(5, &theirs[1])],
    });
    let r = post(&hub, "/v1/submit", &body);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    // q's two out of order: step 8 refuses it here, never relayed.
    let swapped = json!({
        "unsigned": d["unsigned"],
        "signatures": [entry(0, &entry0), entry(2, &mine[0]), entry(5, &theirs[1]), entry(5, &theirs[0])],
    });
    assert_eq!(post(&hub, "/v1/submit", &swapped).status, 422);
}

/// A merge's side under an identity policy signs by its POLICY rule's
/// minimal set, which the caller names (`cosigners` beside the signer for
/// p, `mergeSources` for q); the draft checks it as step 9 does, and
/// refuses a list for a side with no policy, where every wallet signs.
#[test]
fn a_merge_draft_takes_a_policy_sides_minimal_set_from_the_caller() {
    use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
    let hub = hub("merge-policy");
    hub.set_driver(driver(ZERO32));
    let entry0 = Wallet::from_seed(b"api mode merge policy entry 0");
    let p_two = Wallet::from_seed(b"api mode merge policy p two");
    let mut theirs =
        [Wallet::from_seed(b"api mode merge policy q one"), Wallet::from_seed(b"api mode merge policy q two")];
    theirs.sort_by_key(|w| w.address());
    let mut s = state();
    identity(&mut s, &pid(7), &[entry0.address(), p_two.address()], "");
    identity(&mut s, &pid(8), &[theirs[0].address(), theirs[1].address()], "");
    // A policy of one member for MONEY and POLICY: p's is entry 0, q's its
    // first wallet.
    let one = |w: [u8; 20]| {
        let member = PolicyMember { kind: 1, id: address_word(&w) };
        let node = vec![PolicyNode::new(1, vec![], vec![0])];
        chain_exec::typed::AccountPolicy {
            policy: Policy::from_rules(vec![member], vec![(1, node.clone()), (2, node)]),
            pending: None,
            seq: 0,
        }
    };
    chain_exec::policy::put(&mut s, &pid(7), &one(entry0.address())).unwrap();
    chain_exec::policy::put(&mut s, &pid(8), &one(theirs[0].address())).unwrap();
    let mut views = views_of(&s, None);
    let opened = (*views.schedule).clone().map_rule_sets(|r| {
        let mut r = r.clone();
        let mut d = chain_tx::versions::Definition::of(&r);
        chain_tx::multisig::open(&mut d);
        chain_tx::merges::open(&mut d);
        r.define(&d);
        r.max_merged_aliases = 8;
        r
    });
    views.schedule = Arc::new(opened);
    hub.set_views(views);
    assert!((*hub.views().unwrap().schedule).rules_at(13).unwrap().identity_policies());
    let draft = |extra: J| {
        let mut req = json!({
            "opType": "0x0113",
            "principal": h32(&pid(7)),
            "signer": h(&entry0.address()),
            "body": { "from": h32(&pid(8)), "keepHandle": 0, "maxUnits": 2 },
        });
        for (k, v) in extra.as_object().unwrap() {
            req[k] = v.clone();
        }
        post(&hub, "/v1/draft", &req)
    };
    // No list for a side under a policy: refused, the field named.
    let r = draft(json!({}));
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.body));
    assert!(String::from_utf8_lossy(&r.body).contains("cosigners"));
    // p's minimal set is entry 0 alone; q's its first wallet.
    let r = draft(json!({ "cosigners": [], "mergeSources": [h(&theirs[0].address())] }));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    let rows: Vec<(J, J)> =
        d["signatures"].as_array().unwrap().iter().map(|x| (x["role"].clone(), x["signer"].clone())).collect();
    assert_eq!(rows, vec![(json!(0), json!(h(&entry0.address()))), (json!(5), json!(h(&theirs[0].address())))]);
    // More than the rule needs, a wallet no policy names, or another
    // identity's wallet: refused as step 9 would refuse them.
    for sources in [
        json!([h(&theirs[0].address()), h(&theirs[1].address())]),
        json!([h(&theirs[1].address())]),
        json!([h(&p_two.address())]),
    ] {
        let r = draft(json!({ "cosigners": [], "mergeSources": sources }));
        assert_eq!(r.status, 400, "{sources}: {}", String::from_utf8_lossy(&r.body));
    }
    let r = draft(json!({ "cosigners": [h(&p_two.address())], "mergeSources": [h(&theirs[0].address())] }));
    assert_eq!(r.status, 400, "p_two is no member of p's policy");
    // Without q's policy, every wallet of q signs and a list is refused.
    let mut s2 = s.fork();
    chain_state::records::remove(&mut s2, &keys::account_policy(&pid(8))).unwrap();
    let mut views = views_of(&s2, None);
    views.schedule = hub.views().unwrap().schedule.clone();
    hub.set_views(views);
    let r = draft(json!({ "cosigners": [], "mergeSources": [h(&theirs[0].address())] }));
    assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.body));
    let r = draft(json!({ "cosigners": [] }));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let n = r.json()["data"]["signatures"].as_array().unwrap().len();
    assert_eq!(n, 3, "entry 0 and both of q's wallets");
}

/// The seat cases' world: p (pid 7) holds entry 0 alone and no policy; q
/// (pid 8) fifteen wallets, ascending, and the AccountPolicy `q_policy`
/// makes for them.
fn merge_seat_world(
    q_policy: impl FnOnce(&[[u8; 20]]) -> chain_exec::typed::AccountPolicy,
) -> (State, Wallet, Vec<[u8; 20]>) {
    let entry0 = Wallet::from_seed(b"api mode merge seat entry 0");
    let mut qs: Vec<[u8; 20]> =
        (0..15).map(|i| Wallet::from_seed(format!("api mode merge seat q {i}").as_bytes()).address()).collect();
    qs.sort_unstable();
    let mut s = state();
    identity(&mut s, &pid(7), &[entry0.address()], "");
    identity(&mut s, &pid(8), &qs, "");
    chain_exec::policy::put(&mut s, &pid(8), &q_policy(&qs)).unwrap();
    (s, entry0, qs)
}

/// q's policy over its fifteen wallets: MONEY and POLICY "k of the fifteen"
/// (AT_LEAST k). With `padded`, RECOVERY and class 4 padded with ANY nodes
/// over the fifteen to 1,990 bytes, 93 nodes, and the same again as a
/// change not yet due, so the record is near its 4,022-byte bound.
fn q_policy(qs: &[[u8; 20]], k: u8, padded: bool) -> chain_exec::typed::AccountPolicy {
    use chain_exec::typed::{AccountPolicy, PendingPolicy};
    use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
    let all: Vec<u8> = (0..15).collect();
    let leaves = || (0..15u8).map(|i| PolicyNode::new(1, vec![], vec![i])).collect::<Vec<_>>();
    let k_of = || {
        let mut n = leaves();
        n.push(PolicyNode::new(4, all.clone(), vec![k]));
        n
    };
    let pad = |p: u8| {
        let mut n = leaves();
        n.extend((0..p).map(|_| PolicyNode::new(3, all.clone(), vec![])));
        n.push(PolicyNode::new(2, (15..15 + p).collect(), vec![]));
        n
    };
    let members: Vec<PolicyMember> = qs.iter().map(|a| PolicyMember { kind: 1, id: address_word(a) }).collect();
    let mut rules = vec![(1, k_of()), (2, k_of())];
    if padded {
        rules.extend([(3, pad(16)), (4, pad(13))]);
    }
    let policy = Policy::from_rules(members, rules);
    let pending = padded.then(|| PendingPolicy { kind: 1, policy: policy.clone(), applies_at_ms: u64::MAX });
    AccountPolicy { policy, pending, seq: 0 }
}

/// A draft of q's merge into p over `s` (`name` the hub's folder), signed
/// by entry 0 with `sources` as q's side, each of keyType 1, at `max_units`,
/// under the control row's rule set (rule version 11's) over the pTDH row
/// with identity policies, passkeys, wallet rules and the merges; with
/// `seat`, the validator seat's over it. The rule set and the draft.
fn merge_seat_draft(
    name: &str,
    s: &State,
    seat: bool,
    entry0: &Wallet,
    sources: &[[u8; 20]],
    max_units: J,
) -> (Rules, J) {
    let hub = hub(name);
    hub.set_driver(driver(ZERO32));
    let mut views = views_of(s, None);
    let opened = (*views.schedule).clone().map_rule_sets(|r| {
        let mut r = r.clone().into_control_preview(0);
        let mut d = chain_tx::versions::Definition::of(&r);
        chain_tx::passkeys::open(&mut d);
        chain_tx::wallet_rules::open(&mut d);
        chain_tx::merges::open(&mut d);
        r.define(&d);
        r.max_merged_aliases = 8;
        if seat {
            r.with_seat()
        } else {
            r
        }
    });
    views.schedule = Arc::new(opened);
    hub.set_views(views);
    let rules = (*hub.views().unwrap().schedule).rules_at(13).unwrap().clone();
    assert!(rules.identity_policies() && rules.ptdh() && rules.wallet_policies(), "the rule set");
    assert_eq!(rules.validator_seat(), seat);
    let sources: Vec<J> = sources.iter().map(|a| json!({ "signer": h(a), "keyType": 1 })).collect();
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "0x0113",
            "principal": h32(&pid(7)),
            "signer": h(&entry0.address()),
            "body": { "from": h32(&pid(8)), "keepHandle": 0, "maxUnits": max_units },
            "mergeSources": sources,
        }),
    );
    assert_eq!(r.status, 200, "{name}: {}", String::from_utf8_lossy(&r.body));
    (rules, r.json()["data"].clone())
}

/// A draft's default maxWork, from its `fee`.
fn max_work_of(d: &J) -> u64 {
    d["fee"]["maxWork"].as_str().unwrap().parse().unwrap()
}

/// Rule version 12's validator seat in a merge draft's "max" (P61 at
/// the reference, "Identity validator seat: rule version 12", "When
/// the seat goes"): the start reads q's seat once for each wallet it
/// moves, at the read price (chain-exec's `merges::start`), which step 9's
/// bound doesn't count, so the draft adds those reads to what the client
/// adds. Sixteen entries of keyType 1, p with no policy and q with fifteen
/// wallets, all of which sign, and a policy record near its largest, under
/// identity policies, P65's row and wallet rules: without the seat 48
/// units fit, as before; with it 15 x 3,700 = 55,500 RU more leave room for
/// 47.
#[test]
fn a_merge_drafts_max_leaves_room_for_the_seats_reads() {
    use chain_tx::header::SigEntry;
    let (s, entry0, qs) = merge_seat_world(|qs| q_policy(qs, 15, true));
    let v = chain_exec::tx::policy_read_bytes(&s, &pid(8)).unwrap().unwrap() as u64;
    assert_eq!(v, 4_002, "q's AccountPolicy value");
    let (off_rules, off) = merge_seat_draft("merge-seat-max-off", &s, false, &entry0, &qs, json!("max"));
    let (on_rules, on) = merge_seat_draft("merge-seat-max-on", &s, true, &entry0, &qs, json!("max"));
    for d in [&off, &on] {
        let sigs = d["signatures"].as_array().unwrap();
        assert_eq!(sigs.len(), 16, "entry 0 and q's fifteen");
        assert!(sigs.iter().all(|x| x["keyType"] == json!(1)), "keyType 1 throughout");
    }
    assert_eq!(off["merge"]["maxUnits"], json!(48), "no seat: 48, as before");
    assert_eq!(on["merge"]["maxUnits"], json!(47), "the seat's fifteen reads: 47");
    // The figures: what the draft adds to step 9's bound (the start's state
    // with p's PtdhHolder, q's policy read and its record new under p), and
    // under the seat its reads.
    let rpb = u64::from(on_rules.state_ru_per_byte);
    let extra = (chain_tx::merges::start_state_bytes(15, 15) + chain_tx::merges::START_BYTES_P65_HOLDER) * rpb
        + chain_tx::work::POLICY_READ_MAX
        + (v + 2 + 32 + 64) * rpb;
    let seat = super::draft::seat_reads(&on_rules, 15);
    assert_eq!((seat, super::draft::seat_reads(&off_rules, 15)), (55_500, 0));
    let sig = |role| SigEntry { role, key_type: 1, sig: vec![0; 65], proof: vec![] };
    let list: Vec<SigEntry> = std::iter::once(sig(0)).chain((0..15).map(|_| sig(5))).collect();
    let o = chain_tx::merges::IdentityMerge { from: pid(8), keep_handle: 0, max_units: 0 };
    let stored = chain_tx::work::Stored::default();
    let fit = |r: &Rules, x: u64| chain_tx::merges::units_that_fit(&o, &list, r, false, &stored, x);
    assert_eq!(fit(&off_rules, extra), Some(48));
    assert_eq!(fit(&on_rules, extra), Some(48), "step 9's bound alone still fits 48 under the seat");
    assert_eq!(fit(&on_rules, extra + seat), Some(47));
    // At 48 the seat's reads pass maxTxWork; at 47 they fit.
    let at = |u: u16| {
        let op = chain_tx::ops::Op::IdentityMerge(chain_tx::merges::IdentityMerge { max_units: u, ..o });
        chain_tx::work::admission_bound(&op, &list, &on_rules, false).unwrap() + extra + seat
    };
    assert!(at(48) > on_rules.max_tx_work && at(47) <= on_rules.max_tx_work, "{} and {}", at(48), at(47));
}

/// From the row that counts the seat's reads in step 9's bound (rule
/// version 14, `seat_admission::merge_extra`), a merge draft adds none of
/// its own: the bound has them, 55,500 RU for fifteen wallets, and the
/// draft's "max" and default maxWork would count them twice.
#[test]
fn a_merge_draft_adds_no_seat_reads_where_the_bound_counts_them() {
    let (s, entry0, qs) = merge_seat_world(|qs| q_policy(qs, 15, true));
    let (on_rules, _) = merge_seat_draft("merge-seat-flag", &s, true, &entry0, &qs, json!("max"));
    let mut flagged = on_rules.clone();
    let mut d = chain_tx::versions::Definition::of(&flagged);
    chain_tx::seat_admission::open(&mut d);
    flagged.define(&d);
    assert!(flagged.seat_unbind_admission() && !on_rules.seat_unbind_admission());
    let reads = |r: &Rules| super::draft::seat_reads(r, 15);
    assert_eq!((reads(&on_rules), reads(&flagged)), (55_500, 0));
    assert_eq!(chain_tx::seat_admission::merge_extra(&flagged), 55_500, "the bound's own");
}

/// The same merge at an explicit maxUnits of 0, whose default maxWork is
/// below maxTxWork with the seat and without it: under the seat it is the
/// one without plus the seat's fifteen reads, 55,500 RU.
#[test]
fn a_merge_drafts_default_max_work_counts_the_seats_reads() {
    let (s, entry0, qs) = merge_seat_world(|qs| q_policy(qs, 15, true));
    let work = |seat: bool| {
        let name = if seat { "merge-seat-work-on" } else { "merge-seat-work-off" };
        let (r, d) = merge_seat_draft(name, &s, seat, &entry0, &qs, json!(0));
        assert_eq!(d["merge"]["maxUnits"], json!(0));
        let w = max_work_of(&d);
        assert!(w < r.max_tx_work, "{name}: {w}, below maxTxWork");
        w
    };
    let (on, off) = (work(true), work(false));
    assert_eq!(on - off, 55_500, "on {on}, off {off}");
}

/// The start's state counts every wallet the start moves (P61 in
/// draft A, "The start's state"; chain-exec's `merges::start` moves every
/// wallet bound to q), not the wallets that sign for q: under q's identity policy "any 1 of
/// the fifteen" one wallet signs for q and fifteen move. The default
/// maxWork at maxUnits 0 is the bound plus the start's state for fifteen
/// moved and one entry after entry 0, with p's PtdhHolder, q's policy read
/// and its record new under p. Counted for the one signer, it would be
/// fourteen wallets' state short, 14 x 547 bytes = 382,900 RU at 50, more
/// than the draft's margin.
#[test]
fn a_merge_drafts_start_state_counts_every_wallet_moved() {
    use chain_tx::header::SigEntry;
    let (s, entry0, qs) = merge_seat_world(|qs| q_policy(qs, 1, false));
    let (r, d) = merge_seat_draft("merge-moved", &s, false, &entry0, &qs[..1], json!(0));
    assert_eq!(d["signatures"].as_array().unwrap().len(), 2, "entry 0 and one of q's");
    let v = chain_exec::tx::policy_read_bytes(&s, &pid(8)).unwrap().unwrap() as u64;
    let rpb = u64::from(r.state_ru_per_byte);
    let state = |moved: u64| {
        (chain_tx::merges::start_state_bytes(moved, 1) + chain_tx::merges::START_BYTES_P65_HOLDER) * rpb
            + chain_tx::work::POLICY_READ_MAX
            + (v + 2 + 32 + 64) * rpb
    };
    let short = state(15) - state(1);
    assert_eq!(short, 14 * chain_tx::merges::START_BYTES_PER_WALLET * rpb);
    assert!(short > super::draft::DRAFT_WORK_MARGIN, "{short}");
    let sig = |role| SigEntry { role, key_type: 1, sig: vec![0; 65], proof: vec![] };
    let o = chain_tx::merges::IdentityMerge { from: pid(8), keep_handle: 0, max_units: 0 };
    let bound = chain_tx::work::admission_bound(&chain_tx::ops::Op::IdentityMerge(o), &[sig(0), sig(5)], &r, false);
    assert_eq!(max_work_of(&d), bound.unwrap() + state(15) + super::draft::DRAFT_WORK_MARGIN);
}

/// The identity read gives a person's identity policy in force, for the
/// merge screen: its members' wallets and its POLICY rule as a tree from
/// the root; null for an identity with none.
#[test]
fn the_identity_read_gives_a_persons_policy_in_force_as_a_tree() {
    use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
    let hub = hub("identity-policy");
    hub.set_driver(driver(ZERO32));
    let w = [wallet(31), wallet(32), wallet(33)];
    let mut s = state();
    identity(&mut s, &pid(7), &w, "");
    identity(&mut s, &pid(8), &[wallet(34)], "");
    let members: Vec<PolicyMember> = w.iter().map(|a| PolicyMember { kind: 1, id: address_word(a) }).collect();
    // MONEY: any one member. POLICY: two of the first member and either of
    // the other two (nodes 0 to 2 the members, 3 ANY of 1 and 2, 4 AT_LEAST
    // 2 of 0 and 3).
    let m = |i: u8| PolicyNode::new(1, vec![], vec![i]);
    let money = vec![m(0), m(1), m(2), PolicyNode::new(3, vec![0, 1, 2], vec![])];
    let rule = vec![m(0), m(1), m(2), PolicyNode::new(3, vec![1, 2], vec![]), PolicyNode::new(4, vec![0, 3], vec![2])];
    let rec = chain_exec::typed::AccountPolicy {
        policy: Policy::from_rules(members, vec![(1, money), (2, rule)]),
        pending: None,
        seq: 4,
    };
    chain_exec::policy::put(&mut s, &pid(7), &rec).unwrap();
    hub.set_views(views_of(&s, None));
    let d = ok(&hub, &format!("/v1/identities/{}", h32(&pid(7))))["data"].clone();
    let wj = |a: &[u8; 20]| json!({ "wallet": h(a) });
    assert_eq!(
        d["policy"],
        json!({
            "seq": 4,
            "members": [h(&w[0]), h(&w[1]), h(&w[2])],
            "signs": { "atLeast": 2, "of": [wj(&w[0]), { "any": [wj(&w[1]), wj(&w[2])] }] },
        })
    );
    assert_eq!(ok(&hub, &format!("/v1/identities/{}", h32(&pid(8))))["data"]["policy"], J::Null, "no policy");
}

// ------------------------------------------------------------ the listener

fn http_get(addr: SocketAddr, path: &str) -> (u16, Vec<u8>) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    let status = std::str::from_utf8(&out[9..12]).unwrap().parse().unwrap();
    let body = out.windows(4).position(|w| w == b"\r\n\r\n").map(|i| out[i + 4..].to_vec()).unwrap_or_default();
    (status, body)
}

#[test]
fn the_listener_answers_many_concurrent_reads() {
    let hub = hub("load");
    let cfg = Config::new("127.0.0.1:0".parse().unwrap(), dir("load-cfg"));
    let server = start(&cfg, hub.clone()).unwrap();
    let addr = server.addr();
    let (status, body) = http_get(addr, &format!("/v1/identities/{}", h32(&pid(1))));
    assert_eq!(status, 200);
    let one: J = serde_json::from_slice(&body).unwrap();
    assert_eq!(one["data"]["handle"], "tester_one");
    let threads: Vec<_> = (0..48)
        .map(|t| {
            std::thread::spawn(move || {
                let mut statuses = Vec::new();
                for i in 0..40 {
                    let path = match (t + i) % 4 {
                        0 => format!("/v1/identities/{}", h32(&pid(1))),
                        1 => "/v1/identities?limit=3".to_string(),
                        2 => format!("/v1/delegations/by-collection/{}", h(&[0x88; 20])),
                        _ => "/v1/tdh/days/3/wallets".to_string(),
                    };
                    statuses.push(http_get(addr, &path).0);
                }
                statuses
            })
        })
        .collect();
    let mut n = 0;
    for t in threads {
        for s in t.join().unwrap() {
            assert_eq!(s, 200);
            n += 1;
        }
    }
    assert_eq!(n, 48 * 40);
    // A body over the limit: 413 before the routes.
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(b"POST /v1/submit HTTP/1.1\r\nContent-Length: 999999999\r\n\r\n").unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    assert_eq!(&out[9..12], b"413");
    drop(server);
}

#[test]
fn many_wallets_and_a_level_read_at_once() {
    let hub = hub("bulk");
    let q = format!("/v1/identities/by-wallets?wallets={},{}", h(&wallet(2)), h(&wallet(9)));
    let d = ok(&hub, &q)["data"].clone();
    assert_eq!(d[h(&wallet(2))]["principalId"], h32(&pid(1)));
    assert_eq!(d[h(&wallet(9))], J::Null);
    let many: Vec<String> = (0..101).map(|i| h(&[i as u8; 20])).collect();
    assert_eq!(get(&hub, &format!("/v1/identities/by-wallets?wallets={}", many.join(","))).status, 400);
    let lv = ok(&hub, &format!("/v1/levels/{}", h32(&pid(1))))["data"].clone();
    assert_eq!((lv["level"].clone(), lv["raw"].clone()), (json!(8), json!("3500")));
    assert_eq!(get(&hub, &format!("/v1/levels/{}", h32(&pid(99)))).status, 404);
}

#[test]
fn a_read_pinned_to_a_height_takes_the_views_that_held_it() {
    let hub = hub("pinned");
    // A later pass: B's handle is gone and finality moved to 20.
    let mut s = state();
    chain_state::state::StateWrite::delete(&mut s, &keys::handle("tester_two")).unwrap();
    let mut v = views_of(&s, None);
    v.finalized.at.height = 20;
    v.head.at.height = 22;
    hub.set_views(v);
    let now = ok(&hub, "/v1/handles/tester_two");
    assert_eq!((now["data"]["available"].clone(), now["read"]["height"].clone()), (json!(true), json!(20)));
    let then = get(&hub, "/v1/handles/tester_two?height=10");
    assert_eq!(then.status, 200);
    let j = then.json();
    assert_eq!((j["data"]["status"].clone(), j["read"]["height"].clone()), (json!("claimed"), json!(10)));
    assert_eq!(j["read"]["finalizedHeight"], 20, "the node's heights now");
    assert!(then.headers.contains(&("Cache-Control".into(), "public, max-age=3600".into())));
    let head = ok(&hub, "/v1/handles/tester_two?height=22");
    assert_eq!(head["read"]["at"], "head");
    let gone = get(&hub, "/v1/handles/tester_two?height=3");
    assert_eq!((gone.status, gone.json()["error"]["code"].clone()), (409, json!("height_gone")));
    assert_eq!(get(&hub, "/v1/status").json()["data"]["pinnable"], json!({ "from": 10, "to": 20 }));
}

#[test]
fn handles_search_by_prefix_and_identities_rank_by_level() {
    let hub = hub("prefix");
    let all = ok(&hub, "/v1/handles?prefix=Tester");
    let names: Vec<J> = all["data"].as_array().unwrap().iter().map(|r| r["handle"].clone()).collect();
    assert_eq!(names, vec![json!("tester_one"), json!("tester_two")]);
    // Shorter first: Handle's key is its length, then its bytes.
    let mut s = state();
    let hd = Handle { principal_id: pid(3), status: Handle::CLAIMED, since: 3, reserved_until: 0 };
    typed::put(&mut s, &keys::handle("tester"), &hd).unwrap();
    let longer = Handle { principal_id: ZERO32, status: Handle::RESERVED, since: 3, reserved_until: u64::MAX };
    typed::put(&mut s, &keys::handle("tester_three_x"), &longer).unwrap();
    hub.set_views(views_of(&s, None));
    let all = ok(&hub, "/v1/handles?prefix=tester");
    let names: Vec<J> = all["data"].as_array().unwrap().iter().map(|r| r["handle"].clone()).collect();
    assert_eq!(names, vec![json!("tester"), json!("tester_one"), json!("tester_two"), json!("tester_three_x")]);
    assert_eq!(all["data"][3]["status"], "reserved");
    let p = ok(&hub, "/v1/handles?prefix=tester&limit=2");
    assert_eq!(p["next"], "tester_one");
    let rest = ok(&hub, "/v1/handles?prefix=tester&after=tester_one");
    let names: Vec<J> = rest["data"].as_array().unwrap().iter().map(|r| r["handle"].clone()).collect();
    assert_eq!(names, vec![json!("tester_two"), json!("tester_three_x")]);
    hub.set_views(views_of(&state(), None));
    assert_eq!(ok(&hub, "/v1/handles?prefix=tester_t")["data"].as_array().unwrap().len(), 1);
    let p1 = ok(&hub, "/v1/handles?prefix=tester&limit=1");
    assert_eq!(p1["next"], "tester_one");
    let p2 = ok(&hub, "/v1/handles?prefix=tester&limit=1&after=tester_one");
    assert_eq!(p2["data"][0]["handle"], "tester_two");
    let ids = ok(&hub, "/v1/identities/by-handle-prefix/test")["data"].clone();
    assert_eq!(
        (ids[0]["principalId"].clone(), ids[1]["principalId"].clone()),
        (json!(h32(&pid(1))), json!(h32(&pid(2))))
    );
    assert_eq!(ok(&hub, "/v1/handles?prefix=nobody")["data"], json!([]));
    // By level: A (3,500) first, then B and C (0) by principal id.
    let r1 = ok(&hub, "/v1/identities/by-level?limit=2");
    let rows = r1["data"]["rows"].as_array().unwrap();
    assert_eq!((r1["data"]["count"].clone(), r1["data"]["rankedAt"].clone()), (json!(3), json!(10)));
    assert_eq!(
        (rows[0]["rank"].clone(), rows[0]["level"].clone(), rows[0]["raw"].clone()),
        (json!(1), json!(8), json!("3500"))
    );
    assert_eq!(rows[0]["identity"]["principalId"], h32(&pid(1)));
    assert_eq!(rows[1]["identity"]["principalId"], h32(&pid(2)));
    let next = r1["next"].as_str().unwrap().to_string();
    assert_eq!(next, format!("0_{}", h32(&pid(2))));
    let r2 = ok(&hub, &format!("/v1/identities/by-level?limit=2&after={next}"));
    let rows = r2["data"]["rows"].as_array().unwrap();
    assert_eq!((rows.len(), rows[0]["rank"].clone()), (1, json!(3)));
    assert_eq!(rows[0]["identity"]["principalId"], h32(&pid(3)));
    assert_eq!(r2["next"], J::Null);
    assert_eq!(get(&hub, "/v1/identities/by-level?at=head").status, 400);
}

#[test]
fn status_is_503_until_the_driver_passes_with_a_recent_head() {
    let hub = hub("ready");
    assert_eq!(get(&hub, "/v1/status").status, 503, "no pass seen");
    let head = hub.views().unwrap().head.at.slot;
    hub.passed(head + 1);
    let st = get(&hub, "/v1/status");
    assert_eq!((st.status, st.json()["data"]["lagSlots"].clone()), (200, json!(1)));
    hub.passed(head + READY_SLOTS + 1);
    let st = get(&hub, "/v1/status");
    assert_eq!(st.status, 503, "a head more than 15 slots behind");
    assert!(st.json()["data"]["notReady"].as_str().unwrap().contains("behind"));
}

/// A node's own hub ([`Hub::local`]), for the local API's identity routes
/// on a node without API mode: no files and no feed, the latest views
/// only, and every identity route answered byte for byte as API mode's
/// hub answers it over the same state.
#[test]
fn a_nodes_own_hub_answers_the_identity_routes_as_api_mode_does() {
    let empty = Hub::local();
    let r = crate::identity_answer(&empty, "GET", "ops", &[], b"");
    assert_eq!(r.status, 503, "no state read yet: the screen asks again");
    let local = Hub::local();
    for _ in 0..5 {
        local.set_views(views_of(&state(), None));
    }
    assert_eq!(local.views.read().unwrap().len(), LOCAL_VIEWS);
    local.add_tdh(TdhHeld::of(&held_lists(), TDH_DAY).unwrap());
    let api = hub("local-vs-api");
    let (a, q) = (pid(1), |k: &str, v: &str| vec![(k.to_string(), v.to_string())]);
    for (route, query) in [
        (format!("identities/by-wallet/{}", h(&wallet(2))), vec![]),
        (format!("identities/{}", h32(&a)), q("at", "head")),
        (format!("levels/{}", h32(&a)), vec![]),
        (format!("ratings/totals/{}", h32(&a)), vec![]),
        (format!("delegations/by-holder/{}", h32(&a)), q("live", "1")),
        (format!("delegations/of-wallet/{}", h(&wallet(1))), vec![]),
        ("handles/tester_one".to_string(), vec![]),
        ("ops".to_string(), vec![]),
    ] {
        let mine = crate::identity_answer(&local, "GET", &route, &query, b"");
        let req = Request { method: "GET".into(), path: format!("/v1/{route}"), query, ..Request::default() };
        let theirs = routes::handle(&api, &req, &limits());
        assert_eq!(mine.status, 200, "{route}: {}", String::from_utf8_lossy(&mine.body));
        assert_eq!(mine.body, theirs.body, "{route}");
    }
    let m: J = serde_json::from_slice(&crate::identity_answer(&local, "GET", "membership", &[], b"").body).unwrap();
    assert_eq!(m["data"]["import"]["completed"], true);
    assert_eq!(m["data"]["daysSaved"], json!([]), "the local hub saves no day");
    let none = crate::identity_answer(&local, "GET", "membership/days/3/wallets", &[], b"");
    assert_eq!(none.status, 404);
    // A draft over the node's own hub is API mode's draft: a wallet's
    // removal of itself.
    let body = json!({
        "opType": "IDENTITY_REMOVE",
        "principal": h32(&a),
        "signer": h(&wallet(1)),
        "body": { "wallet": h(&wallet(1)) },
    });
    let mine = crate::identity_answer(&local, "POST", "draft", &[], &serde_json::to_vec(&body).unwrap());
    assert_eq!(mine.status, 200, "{}", String::from_utf8_lossy(&mine.body));
    assert_eq!(mine.body, post(&api, "/v1/draft", &body).body);
    // Its submit relays through the driver the node gives it.
    let d: J = serde_json::from_slice(&mine.body).unwrap();
    let w = Wallet::from_seed(b"local hub remover");
    let create = json!({ "opType": "IDENTITY_CREATE", "signer": h(&w.address()), "body": { "handle": "local_tester", "profileDocCid": "0x" } });
    let c: J = serde_json::from_slice(
        &crate::identity_answer(&local, "POST", "draft", &[], &serde_json::to_vec(&create).unwrap()).body,
    )
    .unwrap();
    let tx_id = chain_tx::hash::unhex32(c["data"]["txId"].as_str().unwrap()).unwrap();
    let signed = json!({ "unsigned": c["data"]["unsigned"], "signatures": [{ "role": 0, "keyType": 1, "sig": h(&w.sign(&tx_id)) }] });
    let bytes = serde_json::to_vec(&signed).unwrap();
    assert_eq!(crate::identity_answer(&local, "POST", "submit", &[], &bytes).status, 503, "no driver yet");
    local.set_driver(driver(tx_id));
    let r = crate::identity_answer(&local, "POST", "submit", &[], &bytes);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(d["data"]["opName"], "IDENTITY_REMOVE");
    let st: J =
        serde_json::from_slice(&crate::identity_answer(&local, "GET", &format!("tx/{}", h32(&tx_id)), &[], b"").body)
            .unwrap();
    assert_eq!(st["data"]["status"], "pending");
}

/// The COVERED records of the feed's log at `path`, in file order.
fn covered_in(path: &std::path::Path) -> Vec<(u64, u64)> {
    let bytes = std::fs::read(path).unwrap_or_default();
    let (mut out, mut at) = (Vec::new(), 0usize);
    while at + 13 <= bytes.len() {
        let len = u32::from_be_bytes(bytes[at + 9..at + 13].try_into().unwrap()) as usize;
        let Some(p) = bytes.get(at + 13..at + 13 + len) else { break };
        if bytes[at] == 2 && len == 16 {
            out.push((u64::from_be_bytes(p[..8].try_into().unwrap()), u64::from_be_bytes(p[8..].try_into().unwrap())));
        }
        at += 13 + len;
    }
    out
}

/// `f` true within 5 s.
fn within_5s(mut f: impl FnMut() -> bool) -> bool {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < end {
        if f() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    f()
}

/// The writer writes the open range each time its queue is empty, not
/// only every 64 empty blocks: three empty blocks are on disk while the
/// feed is still open, so a process that ends without dropping it loses
/// no height it held.
#[test]
fn the_feed_writes_its_open_range_whenever_its_queue_empties() {
    let d = dir("feed-idle");
    let hub = Hub::open(&d).unwrap();
    for height in 1..=3 {
        hub.feed.push(block(height, Vec::new()));
    }
    let log = d.join("feed.log");
    assert!(within_5s(|| covered_in(&log).last() == Some(&(1, 3))), "{:?}", covered_in(&log));
    assert_eq!(hub.feed.ranges(), vec![(1, 3)]);
}

/// A drop waits for the writer: every block sent before it is in the log
/// when the drop returns, the empty ones after the last record covered,
/// and the feed opened again holds them all, in one range.
#[test]
fn a_dropped_feed_writes_every_block_sent_before_the_drop() {
    let d = dir("feed-drain");
    let hub = Hub::open(&d).unwrap();
    let bind = |n: u8| {
        put_entry(
            keys::address_binding(&wallet(n)),
            &typed::AddressBinding { principal_id: pid(n), via: 8, cid: ZERO32, bound_cycle: 0, index: 1 },
        )
    };
    for height in 1..=2_010u64 {
        let entries = if height % 400 == 0 { vec![bind((height / 400) as u8)] } else { Vec::new() };
        hub.feed.push(block(height, entries));
    }
    drop(hub);
    assert_eq!(covered_in(&d.join("feed.log")).last(), Some(&(1, 2_010)), "written by the time the drop returns");
    let again = Hub::open(&d).unwrap();
    assert_eq!(again.feed.ranges(), vec![(1, 2_010)]);
    let page = again.feed.read(1, 100).unwrap();
    let heights: Vec<u64> = page.blocks.iter().map(|b| b.height).collect();
    assert_eq!(heights, [400, 800, 1_200, 1_600, 2_000]);
}

/// The off feed of a node's own hub holds nothing and writes nothing.
#[test]
fn the_off_feed_reads_empty_and_makes_no_file() {
    let f = feed::Feed::off();
    assert_eq!(f.days(), Vec::<u32>::new());
    assert!(f.day(3).is_none());
    let page = f.read(1, 10).unwrap();
    assert!(page.blocks.is_empty());
    f.push(FeedMsg::Gap { height: 4 });
    assert!(f.read(1, 10).unwrap().blocks.is_empty());
}

#[test]
fn a_tdh_days_token_rows_page_in_token_root_order_when_the_node_kept_them() {
    use chain_node::engine::daily::days::{token_root, TokenRow};
    let row = |c: u8, t: u8, id: u128, tdh: u64| {
        let mut token_id = [0u8; 32];
        token_id[16..].copy_from_slice(&id.to_be_bytes());
        TokenRow { cid: [c; 32], contract: [t; 20], token_id, token_tdh: tdh }
    };
    let rows = vec![row(0x11, 0x33, 1, 500), row(0x11, 0x33, 7, 2_500), row(0x22, 0x33, 1, 50)];
    let hub = hub("tokens");
    // The day's TdhDay names the rows' root and count.
    let mut s = state();
    let mut day: TdhDay = typed::get(&s, &keys::tdh_day(TDH_DAY)).unwrap();
    day.token_root = token_root(&rows);
    day.token_count = 3;
    typed::put(&mut s, &keys::tdh_day(TDH_DAY), &day).unwrap();
    hub.set_views(views_of(&s, None));
    // No source: a validator's node, or a day not derived here.
    let none = get(&hub, "/v1/tdh/days/3/tokens");
    assert_eq!(none.status, 404);
    assert!(none.json()["error"]["message"].as_str().unwrap().contains("API mode"));
    let held = rows.clone();
    hub.set_tokens(Arc::new(move |d, r, c| (d == TDH_DAY && *r == token_root(&held) && c == 3).then(|| held.clone())));
    let p1 = ok(&hub, "/v1/tdh/days/3/tokens?limit=2");
    let d1 = &p1["data"];
    assert_eq!((d1["tokenCount"].clone(), d1["tokenRoot"].clone()), (json!(3), json!(h32(&token_root(&rows)))));
    assert_eq!(
        d1["rows"][0],
        json!({ "cid": h32(&[0x11; 32]), "contract": h(&[0x33; 20]), "tokenId": "1", "tokenTdh": "500" })
    );
    assert_eq!(d1["rows"][1]["tokenId"], "7");
    let next = p1["next"].as_str().unwrap().to_string();
    let p2 = ok(&hub, &format!("/v1/tdh/days/3/tokens?after={next}"));
    assert_eq!(p2["data"]["rows"].as_array().unwrap().len(), 1);
    assert_eq!(p2["data"]["rows"][0]["cid"], h32(&[0x22; 32]));
    assert_eq!(p2["next"], J::Null);
    // A day whose lists this node doesn't hold: 404, as /wallets.
    assert_eq!(get(&hub, "/v1/tdh/days/2/tokens").status, 404);
    assert_eq!(reads::token_id_text(&[0xff; 32]), h(&[0xff; 32]), "past 128 bits: hex");
}

/// I4, I6: the feed marks the import's writes and keeps each wallet's
/// binding changes; the membership answer names the import's first height.
#[test]
fn the_feed_marks_the_imports_writes_and_keeps_each_wallets_bindings() {
    let d = dir("import-marks");
    let hub = Hub::open(&d).unwrap();
    hub.set_views(views_of(&state(), None));
    hub.feed.apply(FeedMsg::Start { state: Box::new(state().fork()), height: 5 });
    let run =
        |next: u64, done: u64| IdentityImport { file_hash: [6; 32], count: 10, next, start_ms: T0, done_height: done };
    let bind = |w: u8, p: u8| {
        put_entry(
            keys::address_binding(&wallet(w)),
            &typed::AddressBinding { principal_id: pid(p), via: 7, cid: ZERO32, bound_cycle: 0, index: 0 },
        )
    };
    let scan = put_entry(keys::binding_scan(), &typed::BindingScan { scan_day: 3, ..typed::BindingScan::default() });
    let profile =
        |v: u32| put_entry(keys::profile(&pid(5)), &Profile { version: v, doc_cid: vec![9], updated_height: 7 });
    // Block 6: an import block; block 7 completes it with a transaction.
    hub.feed.apply(block(6, vec![bind(5, 5), scan, put_entry(keys::identity_import(), &run(4, 0))]));
    let mut b7 = FeedBlock {
        height: 7,
        slot: 7,
        root: [7; 32],
        time_ms: T0 + 7,
        entries: vec![profile(1), put_entry(keys::identity_import(), &run(10, 7))],
        mixed: true,
        writers: Vec::new(),
    };
    hub.feed.apply(FeedMsg::Block(b7.clone()));
    // Block 8: the wallet moves to another identity, after the import.
    hub.feed.apply(block(8, vec![bind(5, 6)]));
    let mut v = views_of(&state(), None);
    v.finalized.at.height = 8;
    hub.set_views(v);
    let f = ok(&hub, "/v1/feed?from=6");
    let blocks = f["data"]["blocks"].as_array().unwrap();
    let marks = |i: usize| -> Vec<J> {
        blocks[i]["records"].as_array().unwrap().iter().map(|r| r["byImport"].clone()).collect()
    };
    // Block 6 in key order: AddressBinding (0x0102), BindingScan (0x010D),
    // IdentityImport (0x0115); the binding step's cursor is no import write.
    assert_eq!(marks(0), vec![json!(true), json!(false), json!(true)]);
    assert_eq!(blocks[0]["import"]["completedHere"], false);
    assert_eq!(marks(1), vec![J::Null, J::Null], "the completing block, with a transaction: can't tell");
    assert_eq!(blocks[1]["import"]["completedHere"], true);
    assert_eq!(marks(2), vec![json!(false)]);
    assert_eq!(blocks[2]["import"], J::Null);
    // The same completing block with no transaction: every write the import's.
    b7.mixed = false;
    assert_eq!(feed::import_writes(&b7), vec![Some(true), Some(true)]);
    // The wallet's history, and the import's first height.
    let hist = ok(&hub, &format!("/v1/membership/wallets/{}/history", h(&wallet(5))));
    assert_eq!(
        hist["data"]["changes"],
        json!([{ "height": 6, "principalId": h32(&pid(5)) }, { "height": 8, "principalId": h32(&pid(6)) }])
    );
    assert_eq!(hub.feed.import_start(), Some(6));
    assert_eq!(ok(&hub, "/v1/membership")["data"]["import"]["startHeight"], 6);
    let w = ok(&hub, &format!("/v1/membership/wallets/{}", h(&wallet(1))))["data"].clone();
    assert_eq!(w["firstBoundHeight"], 3, "the height its number was given");
    // A restart rebuilds both from the log.
    drop(hub);
    let again = Hub::open(&d).unwrap();
    assert_eq!(again.feed.wallet_history(&wallet(5)).len(), 2);
    assert_eq!(again.feed.import_start(), Some(6));
}

/// I4b: a principal's entry in the identities file the chain imports.
#[test]
fn an_imported_identitys_file_entry_reads_by_its_principal() {
    use chain_tx::identities::{Header, IdentitiesFile, IdentityEntry};
    let hub = hub("imported");
    assert_eq!(get(&hub, &format!("/v1/identities/{}/imported", h32(&pid(1)))).status, 404, "no file here");
    let entry = IdentityEntry {
        legacy_id: [7; 16],
        handle: "tester_one".into(),
        wallets: vec![wallet(1), wallet(2)],
        primary: wallet(1),
        profile_doc_cid: vec![1, 2, 3],
        xtdh: 1_234,
    };
    let file = IdentitiesFile { header: Header::default(), identities: vec![entry], ..IdentitiesFile::default() }
        .with_counts();
    let plan = chain_exec::import::ImportPlan::new([6; 32], file);
    let p = plan.principal(0);
    hub.set_plan(&plan);
    let e = ok(&hub, &format!("/v1/identities/{}/imported", h32(&p)))["data"].clone();
    assert_eq!(e["legacyId"], "07070707-0707-0707-0707-070707070707");
    assert_eq!((e["profileDocCid"].clone(), e["handle"].clone()), (json!("0x010203"), json!("tester_one")));
    assert_eq!(e["wallets"], json!([h(&wallet(1)), h(&wallet(2))]));
    // The file's old column, kept only for its layout, is not shown.
    assert!(e.get("xtdh").is_none(), "{e}");
    assert_eq!(get(&hub, &format!("/v1/identities/{}/imported", h32(&pid(9)))).status, 404);
}

/// I17: each feed record names its last writer in its block: the
/// transaction, or the step of system work; a block's two writes of one
/// key show the final value with the last writer.
#[test]
fn each_feed_record_names_its_last_writer() {
    let d = dir("writers");
    let hub = Hub::open(&d).unwrap();
    let cat = chain_tx::ids::category_id("Builder");
    let rating = |v: i64| {
        put_entry(
            keys::rating(&pid(2), REP, 1, &pid(1), &cat),
            &Rating { value: v, updated_height: 9, via_grant: ZERO32, index: 0 },
        )
    };
    let total = put_entry(keys::rating_total(1, &pid(1), REP, &cat), &RatingTotal { sum: 40, raters: 1 });
    let day = put_entry(keys::membership_day(21), &MembershipDay { height: 8, head: [8; 32], changes: 5, wallets: 5 });
    // Block 9: a RATING_SET then the scan wrote the rating (its final
    // value, the transaction last); the scan alone wrote the total; slot
    // processing wrote the day's membership record.
    let tx = [0xaa; 32];
    let b = FeedBlock {
        height: 9,
        slot: 9,
        root: [9; 32],
        time_ms: T0 + 9,
        entries: vec![day.clone(), rating(40), total.clone()],
        mixed: true,
        writers: vec![None, Some((tx, chain_tx::ops::code::RATING_SET)), None],
    };
    hub.feed.apply(FeedMsg::Start { state: Box::new(state().fork()), height: 8 });
    hub.feed.apply(FeedMsg::Block(b));
    // Block 10 recorded with no writers (an older feed): null.
    hub.feed.apply(block(10, vec![total]));
    let mut v = views_of(&state(), None);
    v.finalized.at.height = 10;
    hub.set_views(v);
    let f = ok(&hub, "/v1/feed?from=9");
    let blocks = f["data"]["blocks"].as_array().unwrap();
    let recs = blocks[0]["records"].as_array().unwrap();
    assert_eq!(recs[0]["writer"], json!({ "kind": "system", "step": "MEMBERSHIP_DAY" }));
    assert_eq!(
        recs[1]["writer"],
        json!({ "kind": "tx", "txId": h32(&tx), "opType": chain_tx::ops::code::RATING_SET, "opName": "RATING_SET" })
    );
    assert_eq!(recs[1]["valueFields"]["value"], "40", "the block's final value");
    assert_eq!(recs[2]["writer"], json!({ "kind": "system", "step": "RATING_SCAN" }));
    assert_eq!(blocks[1]["records"][0]["writer"], J::Null);
    // The writers survive a restart's read of the log.
    drop(hub);
    let again = Hub::open(&d).unwrap();
    let page = again.feed.read(9, 10).unwrap();
    assert_eq!(page.blocks[0].writers, vec![None, Some((tx, chain_tx::ops::code::RATING_SET)), None]);
    assert!(page.blocks[1].writers.is_empty());
}

/// The draft's default maxWork, step 9's bound plus DRAFT_WORK_MARGIN,
/// covers what every transaction of the reference's rule-version-6 logs
/// used (the devnet's 0x1009s came from a default of the bound alone). The
/// default is also the floor for a caller's own maxWork:
/// `a_draft_refuses_a_max_work_below_the_default_or_above_the_most`.
#[test]
fn the_default_max_work_covers_every_row_6_transaction_of_the_reference_logs() {
    let path = format!("{}/../chain-tx/vectors/spec/rv6-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: J = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let rules = Rules::v1(NID).into_row6_preview();
    let mut steps = Vec::new();
    fn walk<'a>(j: &'a J, out: &mut Vec<&'a J>) {
        match j {
            J::Object(m) => {
                if m.get("kind") == Some(&json!("transaction")) && m.contains_key("ruUsed") {
                    out.push(j);
                }
                m.values().for_each(|x| walk(x, out));
            }
            J::Array(a) => a.iter().for_each(|x| walk(x, out)),
            _ => {}
        }
    }
    walk(&v["rv6"], &mut steps);
    let (mut checked, mut same) = (0, 0);
    for st in steps {
        let bytes = chain_tx::hash::unhex(st["signedTx"].as_str().unwrap()).unwrap();
        let tx = chain_tx::envelope::SignedTx::decode(&bytes).unwrap();
        let Some(op) = chain_tx::ops::Op::from_value(tx.op_type, &tx.body) else { continue };
        let Some(bound) = chain_tx::work::admission_bound(&op, &tx.signatures, &rules, false) else { continue };
        let default = bound + draft::DRAFT_WORK_MARGIN;
        let used = st["ruUsed"].as_u64().unwrap();
        assert!(used <= default, "0x{:04x}: ruUsed {used} past the default {default}: {}", tx.op_type, st["step"]);
        same += usize::from(st["maxWork"].as_u64() == Some(default));
        checked += 1;
    }
    assert!(checked >= 40, "the logs' transactions: {checked}");
    eprintln!("{checked} transactions covered; {same} signed with exactly the default");
    // And a draft gives that default.
    let hub = hub("max-work");
    let w = Wallet::from_seed(b"api mode max work");
    let d = post(
        &hub,
        "/v1/draft",
        &json!({ "opType": "IDENTITY_CREATE", "signer": h(&w.address()), "body": { "handle": "work_tester", "profileDocCid": "0x" } }),
    );
    let d = d.json()["data"].clone();
    let mut whole = chain_tx::hash::unhex(d["unsigned"].as_str().unwrap()).unwrap();
    chain_tx::header::encode_signatures(&[], &mut whole);
    let tx = chain_tx::envelope::SignedTx::decode(&whole).unwrap();
    let op = chain_tx::ops::Op::from_value(tx.op_type, &tx.body).unwrap();
    let sig = chain_tx::header::SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: Vec::new() };
    let rules = schedule().rules_at(13).unwrap().clone();
    let bound = chain_tx::work::admission_bound(&op, &[sig], &rules, false).unwrap();
    assert_eq!(tx.header.max_work, bound + draft::DRAFT_WORK_MARGIN);
}

/// The default is also the floor: a caller's own maxWork is kept as given
/// from the default (step 9's bound plus DRAFT_WORK_MARGIN) up to the rule
/// set's maxTxWork, and refused (400) below or above, in plain words. For
/// a wallet's IDENTITY_CREATE, an IDENTITY_JOIN with its two signatures,
/// and a session key's PROFILE_REPLACE, each at its own default.
#[test]
fn a_draft_refuses_a_max_work_below_the_default_or_above_the_most() {
    let hub = hub("max-work-floor");
    let w = Wallet::from_seed(b"api mode max work floor");
    let most = schedule().rules_at(13).unwrap().max_tx_work;
    let ask = |req: &J, max_work: Option<u64>| {
        let mut req = req.clone();
        if let Some(m) = max_work {
            req["maxWork"] = json!(m);
        }
        post(&hub, "/v1/draft", &req)
    };
    let max_work_of = |r: &Response| -> u64 {
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        r.json()["data"]["envelope"]["header"]["maxWork"].as_str().unwrap().parse().unwrap()
    };
    let message = |r: &Response| -> String {
        assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&r.body));
        r.json()["error"]["message"].as_str().unwrap().to_string()
    };
    let cid = format!("0x01551220{}", "07".repeat(32));
    let cases = [
        (
            "a wallet's IDENTITY_CREATE",
            json!({ "opType": "IDENTITY_CREATE", "signer": h(&w.address()), "body": { "handle": "floor_tester", "profileDocCid": "0x" } }),
        ),
        (
            "IDENTITY_JOIN, two signatures",
            json!({ "opType": "IDENTITY_JOIN", "principal": h32(&pid(1)), "signer": h(&wallet(1)), "body": { "wallet": h(&[0x55; 20]) } }),
        ),
        (
            "a session key's PROFILE_REPLACE",
            json!({ "opType": "PROFILE_REPLACE", "principal": h32(&pid(1)), "keyType": 2, "keyId": h32(&[0x66; 32]), "authRef": h32(&[0x67; 32]), "body": { "expectedVersion": 2, "docCid": cid } }),
        ),
    ];
    let mut defaults = Vec::new();
    for (what, req) in &cases {
        let least = max_work_of(&ask(req, None));
        defaults.push(least);
        assert_eq!(max_work_of(&ask(req, Some(least))), least, "{what}: the default itself");
        let more = least + 250_000;
        assert!(more <= most, "{what}: a larger maxWork within maxTxWork");
        assert_eq!(max_work_of(&ask(req, Some(more))), more, "{what}: kept as given");
        assert_eq!(max_work_of(&ask(req, Some(most))), most, "{what}: maxTxWork itself");
        for low in [least - 1, least - draft::DRAFT_WORK_MARGIN, 0] {
            let m = message(&ask(req, Some(low)));
            assert_eq!(
                m,
                format!(
                    "maxWork {low} is too low: this transaction needs at least {least}. Leave maxWork out to get \
                     {least}. Only the work it uses is charged."
                ),
                "{what}"
            );
        }
        let high = most + 1;
        assert_eq!(
            message(&ask(req, Some(high))),
            format!(
                "maxWork {high} is too high: a transaction may reserve at most {most}. Leave maxWork out to get \
                 {least}."
            ),
            "{what}"
        );
    }
    // Each operation's own default: the join's second signature and the
    // session key's Ed25519 one price differently from a wallet's create.
    assert!(defaults[0] != defaults[1] && defaults[1] != defaults[2], "{defaults:?}");
    // Through the hub, a rule set whose maxTxWork lies between a
    // transaction's bound and its bound plus the margin: the default is
    // capped at maxTxWork, since the transaction is valid; one below the
    // bound refuses the draft ([`draft::least_max_work`]).
    let bound = defaults[0] - draft::DRAFT_WORK_MARGIN;
    let at = |max_tx_work: u64| {
        let hub = Hub::open(&dir(&format!("max-work-cap-{max_tx_work}"))).unwrap();
        let mut v = views_of(&state(), None);
        v.schedule = Arc::new(schedule().map_rule_sets(|r| {
            let mut r = r.clone();
            r.max_tx_work = max_tx_work;
            r
        }));
        hub.set_views(v);
        hub
    };
    let create = &cases[0].1;
    let with = |m: u64| {
        let mut req = create.clone();
        req["maxWork"] = json!(m);
        req
    };
    let cap = bound + 1_000;
    let tight = at(cap);
    assert_eq!(max_work_of(&post(&tight, "/v1/draft", create)), cap, "the default capped at maxTxWork");
    assert_eq!(max_work_of(&post(&tight, "/v1/draft", &with(cap))), cap);
    let low = cap - 1;
    assert_eq!(
        message(&post(&tight, "/v1/draft", &with(low))),
        format!(
            "maxWork {low} is too low: this transaction needs at least {cap}. Leave maxWork out to get {cap}. \
             Only the work it uses is charged."
        )
    );
    let below = bound - 1;
    assert_eq!(
        message(&post(&at(below), "/v1/draft", create)),
        format!(
            "This transaction needs at least {bound}, more than the {below} a transaction may reserve, so it \
             can't be drafted."
        )
    );
}

/// The least maxWork stops at maxTxWork; a bound past maxTxWork can't
/// be drafted. 5,723,328 is the worst legitimate bound (MIN_MAX_TX_WORK's
/// PROPOSAL_APPROVE), which plus the margin passes a 5,800,000 maxTxWork.
#[test]
fn the_least_max_work_stops_at_max_tx_work() {
    let m = draft::DRAFT_WORK_MARGIN;
    assert_eq!(draft::least_max_work(163_100, 6_000_000), Ok(163_100 + m));
    assert_eq!(draft::least_max_work(6_000_000 - m, 6_000_000), Ok(6_000_000));
    assert_eq!(draft::least_max_work(5_723_328, 5_800_000), Ok(5_800_000));
    assert_eq!(draft::least_max_work(5_800_000, 5_800_000), Ok(5_800_000));
    let e = draft::least_max_work(5_800_001, 5_800_000).unwrap_err();
    assert_eq!((e.status, e.code), (400, "bad_request"));
    assert_eq!(
        e.message,
        "This transaction needs at least 5800001, more than the 5800000 a transaction may reserve, so it can't \
         be drafted."
    );
}

/// The most bytes a transaction's envelope writes (5.4, 1.10): a first
/// Nonce record (70 + 12 bytes and the leaf's 64) and a first Receivable
/// (22 + 4 + 64) for each wallet that signs, role 0's and a joiner's or
/// co-signer's. Step 9's bound counts 236, a Nonce and one Receivable.
fn envelope_most(a: &chain_tx::envelope::Admitted) -> u64 {
    const NONCE_BYTES: u64 = 70 + 12 + 64;
    const RECEIVABLE_BYTES: u64 = 22 + 4 + 64;
    NONCE_BYTES + RECEIVABLE_BYTES * a.tx.signatures.iter().filter(|s| s.key_type == 1).count() as u64
}

/// One drafted transaction run end to end, for the worst-case test below.
struct Worst {
    hub: Arc<Hub>,
    held: HeldLists,
    rules: Rules,
    /// The views a draft reads, of the state as it stands: `views_of`'s,
    /// or another rule set's (the AI row's, tests/ai.rs).
    views: fn(&State) -> Views,
    /// Each run: its operation, ruUsed, step 9's bound, the handler's new
    /// state bytes, and how far above the bound it would run with every
    /// envelope record new ([`envelope_most`]): the rv6.worstCases'
    /// `aboveBound`, below zero where the bound has room to spare.
    rows: Vec<(String, u64, u64, u64, i64)>,
}

impl Worst {
    /// Drafts `req` at the head of `s` (`views_of`), signs each entry the
    /// draft names with its wallet in `ws`, runs steps 1 to 8 with the
    /// signatures checked (`admit_signed_at`) and step 9 at the head's
    /// time, on the views' schedule's epoch clock as a block's frame reads
    /// it, and applies the writes. It must pass at the draft's maxWork,
    /// step 9's bound plus DRAFT_WORK_MARGIN.
    fn run(&mut self, s: &mut State, what: &str, req: J, ws: &[&Wallet]) -> chain_tx::envelope::Admitted {
        use chain_exec::params::{Block, Env, Params};
        let views = (self.views)(s);
        let epochs = chain_exec::EpochClock::of(&views.schedule).expect("a schedule with an entry");
        self.hub.set_views(views);
        let r = post(&self.hub, "/v1/draft", &req);
        assert_eq!(r.status, 200, "{what}: {}", String::from_utf8_lossy(&r.body));
        let d = r.json()["data"].clone();
        let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
        let sigs: Vec<chain_tx::header::SigEntry> = d["signatures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                let who = e["signer"].as_str().unwrap();
                let w = ws.iter().find(|w| h(&w.address()) == who).unwrap_or_else(|| panic!("{what}: no wallet {who}"));
                chain_tx::header::SigEntry {
                    role: e["role"].as_u64().unwrap() as u8,
                    key_type: 1,
                    sig: w.sign(&tx_id).to_vec(),
                    proof: Vec::new(),
                }
            })
            .collect();
        let mut whole = chain_tx::hash::unhex(d["unsigned"].as_str().unwrap()).unwrap();
        chain_tx::header::encode_signatures(&sigs, &mut whole);
        let block = Block { height: 13, time_ms: schedule().slot_start_ms(12).unwrap() + 1_000 };
        let (a, signers) = chain_exec::tx::admit_signed_at(&*s, &whole, &self.rules, &block, &chain_tx::sig::Native)
            .unwrap_or_else(|f| panic!("{what}: steps 1 to 8: {f:?}"));
        let bound = chain_tx::work::admission_bound(&a.op, &a.tx.signatures, &self.rules, false).unwrap();
        assert_eq!(a.tx.header.max_work, bound + draft::DRAFT_WORK_MARGIN, "{what}: the draft's maxWork");
        let params = Params { epochs, ..Params::new(self.rules.clone()) };
        let env = Env { block, params: &params, tdh: &self.held, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        let e = match chain_exec::tx::execute_signed(&*s, &env, &a, &signers.cosigners).unwrap() {
            chain_exec::TxOutcome::Executed(e) => e,
            chain_exec::TxOutcome::Inadmissible(r) => panic!("{what}: step 9 refused it: {r:?}"),
        };
        assert_eq!(
            (e.code, e.detail),
            (0, 0),
            "{what}: ruUsed {} of maxWork {} (bound {bound}), {} handler bytes",
            e.ru_used,
            a.tx.header.max_work,
            e.handler_bytes
        );
        // What it wrote, for a comparison with the reference's worst cases:
        // each key's family, key and value bytes, and its part of the new
        // state (5.4: size now less size before, leaf overhead counted).
        let writes: Vec<String> = e
            .diff
            .iter()
            .map(|(k, v)| {
                let was = chain_tx::work::record_size(k, chain_state::StateView::get(&*s, k).unwrap().as_deref());
                let now = chain_tx::work::record_size(k, v.as_deref());
                let fam = u16::from_be_bytes([k[0], k[1]]);
                format!("{fam:04x} {}+{} new {}", k.len(), v.as_ref().map_or(0, Vec::len), now.saturating_sub(was))
            })
            .collect();
        eprintln!(
            "{what}\n  body {}\n  opWork {} (admission {}), sigWork and envelope in the bound; envelope bytes {}, handler bytes {}\n  writes: {}",
            req["body"],
            e.op_work,
            chain_tx::work::admission_op_work(&a.op, &self.rules).unwrap(),
            e.envelope_bytes,
            e.handler_bytes,
            writes.join("; ")
        );
        s.apply(&e.diff).unwrap();
        let rate = i64::from(self.rules.state_ru_per_byte);
        let unwritten = envelope_most(&a) as i64 - e.envelope_bytes as i64;
        let above = e.ru_used as i64 - bound as i64 + rate * unwritten;
        self.rows.push((what.to_string(), e.ru_used, bound, e.handler_bytes, above));
        a
    }
}

/// Every operation rule version 6 opens, each at its worst: the most new
/// state a transaction of it can write here (the longest handle, CID and
/// category name; a first record in each family it writes, first number
/// counters included; a grant at the rule set's own maxima; a rater at
/// maxWalletsPerIdentity), drafted with the default maxWork, signed,
/// admitted and executed. Each passes, so no draft fails 0x1009 in its
/// handler (P61 5.4's client guidance, the margin CAPABILITY_GRANT sets).
#[test]
fn the_default_max_work_covers_each_row_6_operation_at_its_worst() {
    use chain_exec::typed::{Balance, TdhDay};
    use chain_state::keys::HolderKind;
    use chain_tx::ids::{self, kind};
    let rules = schedule().rules_at(12).unwrap().clone();
    let cur = rules.currency_asset;
    let mut x = Worst {
        hub: Hub::open(&dir("worst-case")).unwrap(),
        held: held_lists(),
        rules: rules.clone(),
        views: |s| views_of(s, None),
        rows: Vec::new(),
    };
    let mut s = state();
    let head_ms = schedule().slot_start_ms(12).unwrap();
    let longest = |c: char| std::iter::repeat_n(c, chain_tx::text::HANDLE_MAX).collect::<String>();
    // A CID at its longest: CIDv1, a two-byte codec, sha2-256.
    let mut cid = vec![0x01, 0x81, 0x01, 0x12, 0x20];
    cid.extend([7u8; 32]);
    let principal = |a: &chain_tx::envelope::Admitted| ids::object_id(&a.tx_id, 0, kind::PRINCIPAL);
    let by = |p: &B32, w: &Wallet, op: &str, body: J| json!({ "opType": op, "principal": h32(p), "signer": h(&w.address()), "body": body });

    // IDENTITY_CREATE with the longest handle and CID; another with a
    // short handle and none, for the first profile and a handle change.
    let anchor = Wallet::from_seed(b"worst anchor");
    let a = x.run(
        &mut s,
        "IDENTITY_CREATE, 15-byte handle and 37-byte CID",
        json!({ "opType": "IDENTITY_CREATE", "signer": h(&anchor.address()), "body": { "handle": longest('a'), "profileDocCid": h(&cid) } }),
        &[&anchor],
    );
    let p1 = principal(&a);
    let other = Wallet::from_seed(b"worst other");
    let a = x.run(
        &mut s,
        "IDENTITY_CREATE, a 3-byte handle",
        json!({ "opType": "IDENTITY_CREATE", "signer": h(&other.address()), "body": { "handle": "bbb", "profileDocCid": "0x" } }),
        &[&other],
    );
    let p2 = principal(&a);
    // The profile and the handle change run on this state, whose queue is
    // still empty: HANDLE_CLAIM's cooldown is the queue's first item.
    let mut fresh = s.fork();
    // CAPABILITY_GRANT at the rule set's maxima: p1's first (its first
    // SESSION_KEY and GRANT counters and numbers), its GRANT_END the queue's
    // first item (the queue's and its bucket's first records), an Ed25519
    // key, every operation a grant may list, every scope and budget kind it
    // allows; then its revocation.
    let key = chain_tx::testing::SessionKey::from_seed(b"worst session key");
    let mut ops: Vec<u16> = rules.grant_ops.clone();
    ops.sort_unstable();
    let scopes: Vec<J> = if rules.grant_scopes {
        (1..=8u8).map(|i| json!({ "objectKind": ids::kind::SCOPE_KINDS[0], "objectId": h32(&[i; 32]) })).collect()
    } else {
        Vec::new()
    };
    let mut kinds = rules.budget_kinds.clone();
    kinds.sort_unstable();
    let budgets: Vec<J> = kinds
        .iter()
        .map(|k| {
            let asset =
                if matches!(*k, chain_tx::ops::budget::REP | chain_tx::ops::budget::NIC) { ZERO32 } else { cur };
            json!({ "kind": k, "assetId": h32(&asset), "limit": "1000000000000" })
        })
        .collect();
    let body = json!({
        "granteeKind": 1, "grantee": h32(&key.key_id()), "granteeKeyType": 2, "granteePublicKey": h(&key.public_key()),
        "ops": ops, "flags": 0, "scopes": scopes, "budgets": budgets,
        "notBefore": 0, "expiresAt": head_ms + 30 * 86_400_000, "acceptMode": 1,
    });
    let a = x.run(
        &mut s,
        "CAPABILITY_GRANT, the rule set's maxima",
        by(&p1, &anchor, "CAPABILITY_GRANT", body),
        &[&anchor],
    );
    let grant = ids::object_id(&a.tx_id, 0, kind::CAPABILITY);
    let body = json!({ "grantId": h32(&grant), "expectedVersion": 1 });
    x.run(&mut s, "CAPABILITY_REVOKE", by(&p1, &anchor, "CAPABILITY_REVOKE", body), &[&anchor]);

    x.run(
        &mut fresh,
        "PROFILE_REPLACE, a first profile",
        by(&p2, &other, "PROFILE_REPLACE", json!({ "expectedVersion": 0, "docCid": h(&cid) })),
        &[&other],
    );
    x.run(
        &mut fresh,
        "HANDLE_CLAIM, 3 bytes to 15",
        by(&p2, &other, "HANDLE_CLAIM", json!({ "handle": longest('c'), "expectedCurrent": "bbb" })),
        &[&other],
    );

    // IDENTITY_JOIN up to maxWalletsPerIdentity; a join and a removal.
    for i in 1..rules.max_wallets_per_identity {
        let j = Wallet::from_seed(format!("worst joiner {i}").as_bytes());
        let body = json!({ "wallet": h(&j.address()) });
        x.run(&mut s, "IDENTITY_JOIN", by(&p1, &anchor, "IDENTITY_JOIN", body), &[&anchor, &j]);
    }
    let k = Wallet::from_seed(b"worst leaver");
    let body = json!({ "wallet": h(&k.address()) });
    x.run(&mut s, "IDENTITY_JOIN", by(&p2, &other, "IDENTITY_JOIN", body.clone()), &[&other, &k]);
    x.run(&mut s, "IDENTITY_REMOVE", by(&p2, &k, "IDENTITY_REMOVE", body), &[&k]);

    // NONCE_SKIP into a lane never used.
    let body = json!({ "keyId": h32(&address_word(&anchor.address())), "lane": 9, "newNext": 1u64 << 20 });
    x.run(&mut s, "NONCE_SKIP, a new lane", by(&p1, &anchor, "NONCE_SKIP", body), &[&anchor]);

    // RATING_SET by a rater at maxWalletsPerIdentity, of a new category
    // with the longest name: its first rating, the target's first total.
    // Its cap (5.5) is its TDH: the day's list gains the anchor's wallet,
    // a cluster of its own.
    let a1 = anchor.address();
    let mut list = leaves();
    let big = 1_000_000_000;
    list.push(TdhLeaf {
        wallet: a1,
        cid: chain_exec::tdh::lone_cid(&a1),
        identity_tdh: big,
        wallet_tdh: big,
        wallet_count: 1,
    });
    list.sort_by_key(|l| l.wallet);
    let d = x.held.insert_lists(TDH_DAY, chain_exec::tdh::Lists { leaves: list, ..Default::default() }).unwrap();
    let mut day = typed::get::<TdhDay, _>(&s, &keys::tdh_day(TDH_DAY)).unwrap();
    (day.wallet_root, day.wallet_count) = (d.wallet_root, d.wallet_count);
    typed::put(&mut s, &keys::tdh_day(TDH_DAY), &day).unwrap();
    let name = format!("W{}", "x".repeat(chain_tx::text::CATEGORY_MAX - 1));
    let body = json!({
        "matter": 1, "targetKind": 1, "target": h32(&p2), "category": h32(&ids::category_id(&name)),
        "categoryName": name, "value": 1000, "priorVersion": 0,
    });
    x.run(&mut s, "RATING_SET, a new 100-byte category", by(&p1, &anchor, "RATING_SET", body), &[&anchor]);

    // DELEGATION_SET of one token, its three records new; its revocation.
    let deleg = json!({ "collection": h(&[0xc0; 20]), "delegate": h(&[0xd0; 20]), "useCase": 3, "allTokens": 0, "tokenId": h32(&[0xff; 32]) });
    let mut set = deleg.clone();
    set["expiry"] = json!(0);
    x.run(&mut s, "DELEGATION_SET, one token", by(&p1, &anchor, "DELEGATION_SET", set), &[&anchor]);
    let mut revoke = deleg;
    revoke["scope"] = json!(1);
    revoke["holder"] = json!(h32(&p1));
    x.run(&mut s, "DELEGATION_REVOKE", by(&p1, &anchor, "DELEGATION_REVOKE", revoke), &[&anchor]);

    // BALANCE_TRANSFER to a new address and to a principal with no
    // balance: each a first Balance record.
    typed::put(&mut s, &keys::balance(HolderKind::Principal, &p1, &cur), &Balance { amount: 1_000_000 }).unwrap();
    let transfer = |kind: u8, to: B32| json!({ "assetId": h32(&cur), "amount": "1", "recipientKind": kind, "recipient": h32(&to) });
    let body = transfer(2, address_word(&[0xe0; 20]));
    x.run(&mut s, "BALANCE_TRANSFER, a new address", by(&p1, &anchor, "BALANCE_TRANSFER", body), &[&anchor]);
    let body = transfer(1, p2);
    x.run(&mut s, "BALANCE_TRANSFER, a principal's first", by(&p1, &anchor, "BALANCE_TRANSFER", body), &[&anchor]);

    // The award pair, an address account's alone under rule version 6:
    // AWARD_DELIVERY_SET's first record (CLAIM), and its switch to AUTO
    // with a claimable, which lists the account; AWARD_CLAIM of a claimable
    // to an address with no balance yet.
    let zero = |w: &Wallet, op: &str, body: J| json!({ "opType": op, "signer": h(&w.address()), "body": body });
    let lone = Wallet::from_seed(b"worst address account");
    let body = json!({ "mode": 2 });
    x.run(&mut s, "AWARD_DELIVERY_SET, a first record", zero(&lone, "AWARD_DELIVERY_SET", body), &[&lone]);
    let claimable = chain_econ::delivery::Delivery { mode: chain_econ::delivery::CLAIM, claimable: 5_000 };
    let listed = Wallet::from_seed(b"worst listed account");
    chain_exec::delivery::put(&mut s, &address_word(&listed.address()), &cur, &claimable).unwrap();
    let body = json!({ "mode": 1 });
    x.run(&mut s, "AWARD_DELIVERY_SET, AUTO with a claimable", zero(&listed, "AWARD_DELIVERY_SET", body), &[&listed]);
    // AWARD_CLAIM of a whole claimable (amount 0) to an address with no
    // Balance record, on a state with no ADDRESS number yet (its counter
    // new): the reference's case at maxCredits 1, and at maxCredits 0,
    // which an address account may sign (it makes no credit), whose bound
    // is the lower.
    for (what, max_credits, seed) in [
        ("AWARD_CLAIM, the whole claimable", 1, b"worst claimer one".as_slice()),
        ("AWARD_CLAIM at maxCredits 0", 0, b"worst claimer two".as_slice()),
    ] {
        let mut t = fresh.fork();
        let w = Wallet::from_seed(seed);
        chain_exec::delivery::put(&mut t, &address_word(&w.address()), &cur, &claimable).unwrap();
        let body = json!({ "amount": "0", "maxCredits": max_credits });
        x.run(&mut t, what, zero(&w, "AWARD_CLAIM", body), &[&w]);
    }

    // IDENTITY_REMOVE of the anchor of maxWalletsPerIdentity wallets, by
    // itself (a wallet removes only itself): the anchor moves over the rest.
    let body = json!({ "wallet": h(&anchor.address()) });
    x.run(&mut s, "IDENTITY_REMOVE of the anchor", by(&p1, &anchor, "IDENTITY_REMOVE", body), &[&anchor]);

    // Every operation row 6 opens ran; the most any used over the bound.
    let names: std::collections::BTreeSet<&str> =
        x.rows.iter().map(|r| r.0.split([',', ' ']).next().unwrap()).collect();
    for op in [
        "IDENTITY_CREATE",
        "PROFILE_REPLACE",
        "HANDLE_CLAIM",
        "NONCE_SKIP",
        "CAPABILITY_GRANT",
        "CAPABILITY_REVOKE",
        "RATING_SET",
        "IDENTITY_JOIN",
        "IDENTITY_REMOVE",
        "DELEGATION_SET",
        "DELEGATION_REVOKE",
        "BALANCE_TRANSFER",
        "AWARD_DELIVERY_SET",
        "AWARD_CLAIM",
    ] {
        assert!(names.contains(op), "{op} ran: {names:?}");
    }
    // How far above its bound each case runs at worst, as the reference's
    // rv6.worstCases (the reference) gives it: its
    // 16 cases in 15 rows, since its two RATING_SET cases (RatingScan
    // present, 85,100; absent, 89,650) are one row here, the larger.
    let mut worst = i64::MIN;
    for (what, ru, bound, bytes, above) in &x.rows {
        worst = worst.max(*above);
        eprintln!("{what}: ruUsed {ru}, bound {bound}, handler bytes {bytes}, above the bound {above}");
    }
    let above = |what: &str| x.rows.iter().filter(|r| r.0.starts_with(what)).map(|r| r.4).max().unwrap();
    for (what, reference) in [
        ("IDENTITY_CREATE", 84_850),
        ("IDENTITY_JOIN", 39_850),
        ("IDENTITY_REMOVE", 6_500),
        ("RATING_SET", 89_650),
        ("CAPABILITY_GRANT", 88_700),
        ("CAPABILITY_REVOKE", 14_200),
        ("PROFILE_REPLACE", 7_750),
        ("HANDLE_CLAIM", 23_400),
        ("NONCE_SKIP", 7_300),
        ("DELEGATION_SET", 29_150),
        ("DELEGATION_REVOKE", 0),
        ("BALANCE_TRANSFER", 0),
        ("AWARD_DELIVERY_SET", 32_250),
        ("AWARD_CLAIM, the whole", -20_460),
        ("AWARD_CLAIM at maxCredits 0", 9_420),
    ] {
        assert_eq!(above(what), reference, "{what}: above its bound, as the reference's worst case");
    }
    eprintln!("the most above its bound: {worst} of the default's {}", draft::DRAFT_WORK_MARGIN);
    assert!(worst <= draft::DRAFT_WORK_MARGIN as i64);
}

/// A list answer's rows: `data` itself, or its `rows`.
fn rows_of(j: &J) -> Vec<J> {
    let d = &j["data"];
    d.as_array().or_else(|| d["rows"].as_array()).cloned().unwrap_or_else(|| panic!("no rows: {j}"))
}

/// Every row of a list read page by page through its cursors, and the
/// number of pages.
fn paged(hub: &Hub, path: &str) -> (Vec<J>, usize) {
    let (mut out, mut pages, mut after) = (Vec::new(), 0, None::<String>);
    loop {
        let sep = if path.contains('?') { '&' } else { '?' };
        let url = after.as_ref().map_or_else(|| path.to_string(), |a| format!("{path}{sep}after={a}"));
        let j = ok(hub, &url);
        out.extend(rows_of(&j));
        pages += 1;
        match j["next"].as_str() {
            Some(n) => after = Some(n.to_string()),
            None => return (out, pages),
        }
        assert!(pages < 1_000, "{path}: no end");
    }
}

/// The identity lead's ask of 22 Nov: a list's page ends short by bytes as
/// well as by count, with the cursor after its last row, so no answer
/// passes the 8 MiB limit; read on from that cursor, the pages give every
/// row once, in order.
#[test]
fn list_pages_end_short_by_bytes_and_resume_at_their_cursor() {
    // `fit`: rows up to the budget, at least one, and the last one's cursor.
    let rows: reads::Rows = (0..10).map(|i| (json!({ "n": i, "pad": "x".repeat(90) }), format!("c{i}"))).collect();
    let one = routes::json_len(&rows[0].0) + 1;
    let (kept, next) = routes::fit(rows.clone(), Some("end".into()), 3 * one);
    assert_eq!((kept.len(), next.as_deref()), (3, Some("c2")));
    let (kept, next) = routes::fit(rows.clone(), Some("end".into()), 10);
    assert_eq!((kept.len(), next.as_deref()), (1, Some("c0")), "one row even past the budget");
    let (kept, next) = routes::fit(rows, None, 1 << 20);
    assert_eq!((kept.len(), next), (10, None));
    // Sixty more identities, each rating identity 1.
    let mut s = state();
    let cat = chain_tx::ids::category_id("Builder");
    for i in 0..60u8 {
        identity(&mut s, &pid(10 + i), &[wallet(10 + i)], &format!("bulk_{i:03}"));
        rating(&mut s, &pid(10 + i), REP, &pid(1), &cat, i64::from(i) + 1);
    }
    let hub = hub("page-bytes");
    hub.set_views(views_of(&s, None));
    let lists = [
        "/v1/identities?limit=500",
        "/v1/identities/by-handle-prefix/bulk_?limit=100",
        "/v1/identities/by-level?limit=500",
        "/v1/handles?limit=1000",
        "/v1/membership/wallets?limit=10000",
        &format!("/v1/ratings/by-target/{}?limit=1000", h32(&pid(1))),
        &format!("/v1/tdh/days/{TDH_DAY}/wallets?limit=5000"),
    ];
    for path in lists {
        let whole = rows_of(&ok(&hub, path));
        hub.set_page_bytes(2_048);
        let (rows, pages) = paged(&hub, path);
        hub.set_page_bytes(PAGE_BYTES);
        assert_eq!(rows, whole, "{path}: the pages give the whole list");
        if whole.len() > 20 {
            assert!(pages > 2, "{path}: {} rows in {pages} pages", whole.len());
        }
    }
}

/// The feed at the import's sizes: blocks of importRecordsPerBlock (8,192)
/// records, each identity's Principal, binding, handle and profile, as the
/// rehearsal's 86 import blocks wrote 434,721 records. Every page answers
/// (none passes the 8 MiB limit), a page ends before a block or inside one
/// (`next` is then `height:index`), and the pages give every record once,
/// in order, with a family filter too.
#[test]
fn feed_pages_of_import_blocks_stay_under_the_answer_limit() {
    let d = dir("feed-bytes");
    let hub = Hub::open(&d).unwrap();
    let s = state();
    hub.set_views(views_of(&s, None));
    hub.feed.apply(FeedMsg::Start { state: Box::new(s.fork()), height: 5 });
    let mut cid = vec![0x01, 0x81, 0x01, 0x12, 0x20];
    cid.extend([7u8; 32]);
    let mut want = Vec::new();
    let mut n = 0u32;
    for height in 6..=8u64 {
        let mut entries = Vec::with_capacity(8_192);
        while entries.len() < 8_192 {
            let (mut p, mut w) = ([0xeeu8; 32], [0xeeu8; 20]);
            p[..4].copy_from_slice(&n.to_be_bytes());
            w[..4].copy_from_slice(&n.to_be_bytes());
            let handle = format!("h{n:014}");
            let pr = Principal {
                kind: Principal::PERSON,
                status: Principal::ACTIVE,
                created_height: height,
                anchor: w,
                handle: handle.clone(),
                wallets: 1,
                ..Principal::default()
            };
            entries.push(put_entry(keys::principal(&p), &pr));
            let ab = typed::AddressBinding { principal_id: p, via: 4, cid: ZERO32, bound_cycle: 0, index: 0 };
            entries.push(put_entry(keys::address_binding(&w), &ab));
            let hd = Handle { principal_id: p, status: Handle::CLAIMED, since: T0, reserved_until: 0 };
            entries.push(put_entry(keys::handle(&handle), &hd));
            let pf = Profile { version: 1, doc_cid: cid.clone(), updated_height: height };
            entries.push(put_entry(keys::profile(&p), &pf));
            n += 1;
        }
        want.extend(entries.iter().map(|(k, _)| h(k)));
        hub.feed.apply(block(height, entries));
    }
    let mut v = views_of(&s, None);
    v.finalized.at.height = 8;
    hub.set_views(v);
    let limit = limits().max_response;
    // Every record key the pages give from height 6, the pages, the
    // largest answer and whether a page ended inside a block.
    let read = |q: &str| {
        let (mut keys, mut pages, mut most, mut inside) = (Vec::new(), 0, 0, false);
        let mut from = "6".to_string();
        loop {
            let r = get(&hub, &format!("/v1/feed?from={from}{q}"));
            assert_eq!(r.status, 200, "from {from}: {}", String::from_utf8_lossy(&r.body[..r.body.len().min(300)]));
            most = most.max(r.body.len());
            let j = r.json();
            for b in j["data"]["blocks"].as_array().unwrap() {
                keys.extend(b["records"].as_array().unwrap().iter().map(|x| x["key"].as_str().unwrap().to_string()));
            }
            pages += 1;
            if j["data"]["through"] == 8 {
                return (keys, pages, most, inside);
            }
            from = j["next"].as_str().unwrap().to_string();
            inside |= from.contains(':');
            assert!(pages < 2_000, "no end");
        }
    };
    let (keys, pages, most, _) = read("");
    eprintln!("3 blocks of 8,192 records: {pages} pages, the largest {most} bytes");
    assert!(keys == want && pages >= 2 && most <= limit, "{} of {} records, {pages} pages", keys.len(), want.len());
    // A filter on bindings alone.
    let fam = keys::family::ADDRESS_BINDING;
    let (keys, _, most, _) = read(&format!("&families=0x{fam:04x}"));
    let bindings: Vec<String> = want.iter().filter(|k| k.starts_with(&format!("0x{fam:04x}"))).cloned().collect();
    assert!(keys == bindings && most <= limit);
    // Small pages end inside blocks and resume there.
    hub.set_page_bytes(256 * 1024);
    let (keys, pages, most, inside) = read("");
    assert!(keys == want && inside && most <= 300 * 1024, "{} of {}, {pages} pages", keys.len(), want.len());
    let (keys, _, _, _) = read(&format!("&families=0x{fam:04x}"));
    assert_eq!(keys, bindings);
    assert_eq!(get(&hub, "/v1/feed?from=7:x").status, 400);
}

/// `founder`: the wallet that made the identity, IDENTITY_CREATE's signer
/// (BOUND_ADDRESS number 1), the same after the anchor moves and the
/// handle changes; for an imported identity, the file's primary.
#[test]
fn an_identitys_founder_stays_when_its_anchor_and_handle_change() {
    use chain_tx::identities::{Header, IdentitiesFile, IdentityEntry};
    let mut s = state();
    let hub = hub("founder");
    let read = |hub: &Hub, p: &B32| ok(hub, &format!("/v1/identities/{}", h32(p)))["data"].clone();
    assert_eq!(read(&hub, &pid(1))["founder"], h(&wallet(1)));
    let mut pr: Principal = typed::get(&s, &keys::principal(&pid(1))).unwrap();
    pr.anchor = wallet(2);
    pr.handle = "renamed_one".into();
    typed::put(&mut s, &keys::principal(&pid(1)), &pr).unwrap();
    hub.set_views(views_of(&s, None));
    let id = read(&hub, &pid(1));
    assert_eq!((id["anchor"].clone(), id["founder"].clone()), (json!(h(&wallet(2))), json!(h(&wallet(1)))));
    // An identity with no numbered wallet has none.
    let mut bare = Principal { kind: Principal::PERSON, status: Principal::ACTIVE, ..Principal::default() };
    bare.anchor = wallet(40);
    typed::put(&mut s, &keys::principal(&pid(40)), &bare).unwrap();
    // An imported identity: the file's primary, its anchor at the import,
    // though its first-numbered wallet is another.
    let entry = IdentityEntry {
        legacy_id: [0; 16],
        handle: String::new(),
        wallets: vec![wallet(50), wallet(51)],
        primary: wallet(51),
        profile_doc_cid: Vec::new(),
        xtdh: 0,
    };
    let file = IdentitiesFile { header: Header::default(), identities: vec![entry], ..IdentitiesFile::default() }
        .with_counts();
    let plan = chain_exec::import::ImportPlan::new([6; 32], file);
    let p = plan.principal(0);
    identity(&mut s, &p, &[wallet(50), wallet(51)], "");
    hub.set_plan(&plan);
    hub.set_views(views_of(&s, None));
    assert_eq!(read(&hub, &pid(40))["founder"], J::Null);
    assert_eq!(read(&hub, &p)["founder"], h(&wallet(51)));
}

/// P61 1.14's one delegate (`/v1/delegations/airdrop/`): a wallet bound to
/// an identity answers over the identity's records, every bound wallet's
/// and its own, in the spec's order; the identity answers the same.
#[test]
fn the_airdrop_delegate_reads_an_identitys_records_in_the_spec_order() {
    let mut s = state();
    let col = [0xc0; 20];
    // Wallet 2's use case 3 for every collection, imported; identity 1's
    // use case 1 for the collection, set on the chain.
    let (k, d) = deleg(2, address_word(&wallet(2)), wallet(20), 3);
    delegations::write_new(&mut s, &k, &d).unwrap();
    let (k, mut d) = deleg(1, pid(1), wallet(21), 1);
    let k = DelegationKey { collection: col, ..k };
    (d.source, d.set_height) = (Delegation::SET, 5);
    delegations::write_new(&mut s, &k, &d).unwrap();
    let hub = hub("airdrop");
    hub.set_views(views_of(&s, None));
    let path = |who: String, c: Option<[u8; 20]>| {
        format!("/v1/delegations/airdrop/{who}{}", c.map_or(String::new(), |c| format!("?collection={}", h(&c))))
    };
    let a = ok(&hub, &path(h(&wallet(1)), Some(col)))["data"].clone();
    assert_eq!((a["principalId"].clone(), a["delegate"].clone()), (json!(h32(&pid(1))), json!(h(&wallet(20)))));
    assert_eq!(a["record"]["useCase"], 3, "use case 3 for every collection before 1 for the collection");
    assert_eq!(ok(&hub, &path(h32(&pid(1)), Some(col)))["data"]["delegate"], h(&wallet(20)));
    // Without use case 3, use case 1 for the collection.
    delegations::remove(&mut s, &deleg(2, address_word(&wallet(2)), wallet(20), 3).0).unwrap();
    hub.set_views(views_of(&s, None));
    assert_eq!(ok(&hub, &path(h(&wallet(2)), Some(col)))["data"]["delegate"], h(&wallet(21)));
    assert_eq!(ok(&hub, &path(h(&wallet(2)), None))["data"]["delegate"], J::Null, "every collection alone");
    // A wallet bound to no identity reads its own records: none here.
    let lone = ok(&hub, &path(h(&wallet(30)), None))["data"].clone();
    assert_eq!((lone["principalId"].clone(), lone["delegate"].clone()), (J::Null, J::Null));
    assert_eq!(get(&hub, &path(h32(&pid(77)), None)).status, 404);
}

/// The same answer for an identity with a policy (the safety audit's
/// E29): its own records alone, a bound wallet's newer use case 3 record
/// and one in an earlier tier left out, for the identity and for each of
/// its wallets; with no policy, as before.
#[test]
fn the_airdrop_delegate_of_an_identity_with_a_policy_reads_its_own_records() {
    use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode};
    let mut s = state();
    let col = [0xc0; 20];
    // Wallet 2's use case 3 for every collection, set on the chain at 9;
    // identity 1's own use case 3 for every collection, set at 5.
    let (k, mut d) = deleg(2, address_word(&wallet(2)), wallet(20), 3);
    (d.source, d.set_height) = (Delegation::SET, 9);
    delegations::write_new(&mut s, &k, &d).unwrap();
    let (k, mut d) = deleg(1, pid(1), wallet(21), 3);
    (d.source, d.set_height) = (Delegation::SET, 5);
    delegations::write_new(&mut s, &k, &d).unwrap();
    let hub = hub("airdrop-policy");
    let path = |who: String| format!("/v1/delegations/airdrop/{who}?collection={}", h(&col));
    hub.set_views(views_of(&s, None));
    assert_eq!(ok(&hub, &path(h32(&pid(1))))["data"]["delegate"], h(&wallet(20)), "no policy: the newer record");
    assert_eq!(ok(&hub, &path(h32(&pid(1))))["data"]["identityRecordsOnly"], false);
    // Wallet 2's use case 3 for the collection, older: an earlier tier.
    let (k, mut d) = deleg(2, address_word(&wallet(2)), wallet(22), 3);
    let k = DelegationKey { collection: col, ..k };
    (d.source, d.set_height) = (Delegation::SET, 1);
    delegations::write_new(&mut s, &k, &d).unwrap();
    hub.set_views(views_of(&s, None));
    assert_eq!(ok(&hub, &path(h32(&pid(1))))["data"]["delegate"], h(&wallet(22)), "no policy: the earlier tier");
    let m0 = PolicyNode::new(node::MEMBER, vec![], vec![0]);
    let policy = Policy::from_rules(
        vec![PolicyMember { kind: 1, id: address_word(&wallet(1)) }],
        vec![(class::MONEY, vec![m0.clone()]), (class::POLICY, vec![m0])],
    );
    chain_exec::policy::put(&mut s, &pid(1), &chain_exec::typed::AccountPolicy { policy, pending: None, seq: 0 })
        .unwrap();
    hub.set_views(views_of(&s, None));
    for who in [h32(&pid(1)), h(&wallet(1)), h(&wallet(2))] {
        let a = ok(&hub, &path(who.clone()))["data"].clone();
        assert_eq!(a["delegate"], h(&wallet(21)), "{who}: the identity's own record");
        assert_eq!(a["record"]["scope"], json!("identity"), "{who}");
        assert_eq!(a["identityRecordsOnly"], true, "{who}");
        if who == h32(&pid(1)) {
            println!("airdrop, an identity with a policy:\n{}", serde_json::to_string_pretty(&a).unwrap());
        }
    }
    // A wallet bound to no identity answers from its own records.
    assert_eq!(ok(&hub, &path(h(&wallet(30))))["data"]["identityRecordsOnly"], false);
}

/// Every identity read says whether the identity has a policy, in force or
/// pending (`hasPolicy`, the airdrop answer's own test).
#[test]
fn an_identity_read_says_whether_it_has_a_policy() {
    use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode};
    let mut s = state();
    let hub = hub("has-policy");
    let q = format!("/v1/identities/by-wallets?wallets={},{}", h(&wallet(1)), h(&wallet(3)));
    hub.set_views(views_of(&s, None));
    let d = ok(&hub, &q)["data"].clone();
    assert_eq!(d[h(&wallet(1))]["hasPolicy"], false);
    assert_eq!(d[h(&wallet(3))]["hasPolicy"], false);
    let m0 = PolicyNode::new(node::MEMBER, vec![], vec![0]);
    let policy = Policy::from_rules(
        vec![PolicyMember { kind: 1, id: address_word(&wallet(1)) }],
        vec![(class::MONEY, vec![m0.clone()]), (class::POLICY, vec![m0])],
    );
    chain_exec::policy::put(&mut s, &pid(1), &chain_exec::typed::AccountPolicy { policy, pending: None, seq: 0 })
        .unwrap();
    hub.set_views(views_of(&s, None));
    let d = ok(&hub, &q)["data"].clone();
    assert_eq!(d[h(&wallet(1))]["principalId"], h32(&pid(1)));
    assert_eq!(d[h(&wallet(1))]["hasPolicy"], true, "P1 has a policy");
    assert_ne!(d[h(&wallet(3))]["principalId"], h32(&pid(1)));
    assert_eq!(d[h(&wallet(3))]["hasPolicy"], false, "another identity has none");
    // The shapes, for a mirror's reader (shown with --nocapture).
    println!("by-wallets, one identity with a policy and one without:\n{}", serde_json::to_string_pretty(&d).unwrap());
    assert_eq!(ok(&hub, &format!("/v1/identities/{}", h32(&pid(1))))["data"]["hasPolicy"], true);
}

/// `/v1/delegations/of-wallet/` lists records, not an answer. Each record's
/// `counted` is false where E29's reader rule leaves it out (a bound
/// wallet's own record of use case 1, 2 or 3 while its identity has a
/// policy) and true otherwise; other reader rules stand as written (a
/// wallet's own 997 record never sets the primary address, which reads the
/// identity's 997 records alone). The identity's entry says whether it has
/// a policy.
#[test]
fn of_wallet_says_which_records_count() {
    use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode};
    let mut s = state();
    // Wallet 1's own records: use case 2 (the base state's), 3 and 4.
    for u in [3, 4] {
        let (k, d) = deleg(2, address_word(&wallet(1)), wallet(10 + u as u8), u);
        delegations::write_new(&mut s, &k, &d).unwrap();
    }
    let hub = hub("of-wallet-flags");
    let q = format!("/v1/delegations/of-wallet/{}", h(&wallet(1)));
    let counted = |d: &J, scope: usize| -> Vec<(u64, bool)> {
        let rs = d[scope]["records"].as_array().unwrap();
        rs.iter().map(|r| (r["useCase"].as_u64().unwrap(), r["counted"].as_bool().unwrap())).collect()
    };
    hub.set_views(views_of(&s, None));
    let d = ok(&hub, &q)["data"].clone();
    assert_eq!((d[0]["scope"].clone(), d[1]["scope"].clone()), (json!("wallet"), json!("identity")));
    assert_eq!(counted(&d, 0), vec![(2, true), (3, true), (4, true)], "no policy: every record counts");
    assert_eq!(counted(&d, 1), vec![(997, true)]);
    assert_eq!(d[1]["hasPolicy"], false);
    assert!(d[0].get("hasPolicy").is_none() && d[0].get("counted").is_none());
    let m0 = PolicyNode::new(node::MEMBER, vec![], vec![0]);
    let policy = Policy::from_rules(
        vec![PolicyMember { kind: 1, id: address_word(&wallet(1)) }],
        vec![(class::MONEY, vec![m0.clone()]), (class::POLICY, vec![m0])],
    );
    chain_exec::policy::put(&mut s, &pid(1), &chain_exec::typed::AccountPolicy { policy, pending: None, seq: 0 })
        .unwrap();
    hub.set_views(views_of(&s, None));
    let d = ok(&hub, &q)["data"].clone();
    assert_eq!(counted(&d, 0), vec![(2, false), (3, false), (4, true)], "a policy: 1, 2 and 3 don't count");
    assert_eq!(counted(&d, 1), vec![(997, true)], "the identity's own count");
    assert_eq!(d[1]["hasPolicy"], true);
    // A wallet bound to no identity: its entry alone, every record counted.
    let lone = ok(&hub, &format!("/v1/delegations/of-wallet/{}", h(&wallet(30))))["data"].clone();
    assert_eq!(lone.as_array().unwrap().len(), 1);
    println!("of-wallet, a wallet of an identity with a policy:\n{}", serde_json::to_string_pretty(&d).unwrap());
}

/// A draft's window fits the rule set (1.5's rule 9): `expiresAt -
/// notBefore` at most maxValidityMs, a day at rule version 6, with
/// `notBefore` before `expiresAt`. With the head at now, the default
/// window starts EARLY_MS before now, so the longest `validForMs` is a day
/// less that; past it, or past a day between a caller's own `notBefore`
/// and `expiresAt`, the draft is refused (400) in plain words naming the
/// most allowed. The default `validForMs` depends on the rule set alone.
#[test]
fn a_drafts_window_fits_the_rule_sets_longest_validity() {
    let (now, day) = (T0 + 7 * 86_400_000, 86_400_000);
    let early = draft::EARLY_MS;
    assert_eq!(draft::window(now, now, 0, None, None, None, day), Ok((now - early, now + draft::VALID_MS)));
    let longest = day - early;
    assert_eq!(longest, 86_340_000);
    assert_eq!(draft::window(now, now, 0, None, Some(longest), None, day), Ok((now - early, now + longest)));
    assert_eq!(draft::window(now, now, 0, None, Some(82_800_000), None, day), Ok((now - early, now + 82_800_000)));
    let e = draft::window(now, now, 0, None, Some(longest + 1), None, day).unwrap_err();
    assert_eq!((e.status, e.code), (400, "bad_request"));
    assert_eq!(
        e.message,
        format!(
            "validForMs {} is too long: a transaction may be valid for at most {day} ms, and a draft's window \
             starts {early} ms before now, so validForMs may be at most {longest}. Leave validForMs out to get {}.",
            longest + 1,
            draft::VALID_MS
        )
    );
    // A caller's own window: a day exactly, then a millisecond more; and an
    // end not after the start.
    assert_eq!(draft::window(now, now, 0, Some(now), None, Some(now + day), day), Ok((now, now + day)));
    let e = draft::window(now, now, 0, Some(now), None, Some(now + day + 1), day).unwrap_err();
    assert_eq!(
        e.message,
        format!(
            "The window from notBefore {now} to expiresAt {} is {} ms, longer than the {day} ms a transaction \
             may be valid: expiresAt may be at most {}.",
            now + day + 1,
            day + 1,
            now + day
        )
    );
    let e = draft::window(now, now, 0, Some(now), None, Some(now), day).unwrap_err();
    assert_eq!(e.message, format!("expiresAt {now} is not after notBefore {now}."));
    // A notBefore a day back, nothing else: the default hour stays an hour,
    // so the window passes a day and is refused, never drafted already
    // expired; every window from that notBefore has closed, so the text
    // asks for a later notBefore.
    let back = now - day;
    let e = draft::window(now, now, 0, Some(back), None, None, day).unwrap_err();
    assert_eq!(
        e.message,
        format!(
            "The window from notBefore {back} to expiresAt {} is {} ms, longer than the {day} ms a transaction \
             may be valid, and every window from that notBefore has closed: give a notBefore after {back}, or \
             leave it out.",
            now + draft::VALID_MS,
            day + draft::VALID_MS
        )
    );
    // A notBefore an hour back, still open: the text names the latest end.
    let hour_back = now - 3_600_000;
    let e = draft::window(now, now, 0, Some(hour_back), Some(day), None, day).unwrap_err();
    assert!(e.message.ends_with(&format!("expiresAt may be at most {}.", hour_back + day)), "{}", e.message);
    // A window a day long that has already closed is refused, not drafted
    // to be refused EXPIRED; so is a validForMs of 0.
    let e = draft::window(now, now, 0, Some(back), None, Some(now), day).unwrap_err();
    assert_eq!(
        e.message,
        format!("expiresAt {now} is already past. Leave notBefore and expiresAt out, or give a later expiresAt.")
    );
    let e = draft::window(now, now, 0, None, Some(0), None, day).unwrap_err();
    assert_eq!(
        e.message,
        format!("validForMs 0 ends the window at {now}, already past. Give a longer validForMs, or leave it out.")
    );
    // A notBefore two hours ahead, no expiresAt: the default end is before
    // it, and the text says what the caller sent.
    let ahead = now + 7_200_000;
    let e = draft::window(now, now, 0, Some(ahead), None, None, day).unwrap_err();
    assert_eq!(
        e.message,
        format!(
            "notBefore {ahead} is not before the draft's expiresAt {} (now plus validForMs {}). Give expiresAt \
             too.",
            now + draft::VALID_MS,
            draft::VALID_MS
        )
    );
    // A rule set shorter than the default hour: the default fits it.
    let short = 1_800_000;
    assert_eq!(draft::window(now, now, 0, None, None, None, short), Ok((now - early, now + short - early)));
}

/// The default window under a head behind the node's clock (a gap of
/// missing blocks): `notBefore` never after the head's slot start, so the
/// head's next slot is inside it; never more than maxValidityMs before
/// `expiresAt`, so rule 9 never refuses it; unchanged with the head at most
/// EARLY_MS behind; and a caller's own `notBefore` as given, the bound
/// never applied to it.
#[test]
fn a_default_window_starts_no_later_than_the_head() {
    let (now, day) = (T0 + 7 * 86_400_000, 86_400_000);
    let (early, hour) = (draft::EARLY_MS, draft::VALID_MS);
    // Five 30-second slots behind: from the head's slot start.
    let head = now - 150_000;
    assert_eq!(draft::window(now, head, 0, None, None, None, day), Ok((head, now + hour)));
    // Behind by EARLY_MS exactly, or less: EARLY_MS before now, as before;
    // a millisecond more, and the head's slot start.
    assert_eq!(draft::window(now, now - early, 0, None, None, None, day), Ok((now - early, now + hour)));
    assert_eq!(draft::window(now, now - 1, 0, None, None, None, day), Ok((now - early, now + hour)));
    assert_eq!(draft::window(now, now - early - 1, 0, None, None, None, day), Ok((now - early - 1, now + hour)));
    // A caller's own expiresAt with the default notBefore: from the head.
    let two = now + 2 * hour;
    assert_eq!(draft::window(now, head, 0, None, None, Some(two), day), Ok((head, two)));
    // Behind by more than maxValidityMs: rule 9's earliest, a day exactly.
    let far = now - 2 * day;
    assert_eq!(draft::window(now, far, 0, None, None, None, day), Ok((now + hour - day, now + hour)));
    assert_eq!(draft::window(now, far, 0, None, Some(3 * hour), None, day), Ok((now + 3 * hour - day, now + 3 * hour)));
    // The longest validForMs leaves no room before EARLY_MS: as before;
    // one past it is still refused.
    let longest = day - early;
    assert_eq!(draft::window(now, head, 0, None, Some(longest), None, day), Ok((now - early, now + longest)));
    assert_eq!(draft::window(now, far, 0, None, Some(longest + 1), None, day).unwrap_err().status, 400);
    // A caller's own notBefore, after the head's slot start or before rule
    // 9's earliest, is never moved: kept, or refused as before.
    assert_eq!(draft::window(now, head, 0, Some(now), None, None, day), Ok((now, now + hour)));
    let back = now - day;
    let e = draft::window(now, far, 0, Some(back), None, None, day).unwrap_err();
    assert!(e.message.contains(&format!("from notBefore {back}")), "{}", e.message);
}

/// A draft made while the head is five slots behind the node's clock (a
/// gap of missing blocks): signed, its submit's check at the head's next
/// slot takes it, where a default window from EARLY_MS before now would be
/// refused NOT_YET_VALID (0x0302). With the head more than a day behind,
/// the draft passes rule 9 and the same check refuses it NOT_YET_VALID, as
/// before, never VALIDITY_TOO_LONG (0x0304).
#[test]
fn a_draft_under_a_lagging_head_passes_the_submits_check() {
    let hub = hub("lagging-head");
    let w = Wallet::from_seed(b"api mode lagging head");
    let draft_at = |lag: u64| {
        let mut v = views_of(&state(), None);
        v.made_ms = v.head.at.time_ms + lag;
        hub.set_views(v);
        let body = json!({
            "opType": "IDENTITY_CREATE",
            "signer": h(&w.address()),
            "body": { "handle": "lagging_one", "profileDocCid": "0x" },
        });
        let r = post(&hub, "/v1/draft", &body);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let d = r.json()["data"].clone();
        let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
        let mut whole = chain_tx::hash::unhex(d["unsigned"].as_str().unwrap()).unwrap();
        chain_tx::header::encode_signatures(&[w.entry(&tx_id)], &mut whole);
        let views = hub.views().unwrap();
        let tx = chain_tx::envelope::SignedTx::decode(&whole).unwrap();
        (views, whole, tx.header.not_before, tx.header.expires_at)
    };
    let (views, whole, start, end) = draft_at(150_000);
    let tau = views.schedule.slot_start_ms(views.head.at.slot + 1).unwrap();
    let now = views.made_ms;
    assert!(tau < now - draft::EARLY_MS, "a window from EARLY_MS before now would start after the next slot");
    assert_eq!((start, end), (views.head.at.time_ms, now + draft::VALID_MS));
    let admitted = draft::precheck(&views, &whole);
    assert!(admitted.is_ok(), "{:?}", admitted.err().map(|e| e.message));
    // More than a day behind: rule 9 passes (a day exactly), the window's
    // check at the next slot refuses it, as it does today.
    let day = views.schedule.rules_at(13).unwrap().max_validity_ms;
    let (views, whole, start, end) = draft_at(2 * day);
    assert_eq!(end - start, day);
    let e = draft::precheck(&views, &whole).unwrap_err();
    assert!(e.message.starts_with("0x0302 NOT_YET_VALID"), "{}", e.message);
}

/// The default start with an operation's floor: a session key's grant
/// whose body notBefore is 0 never lives past maxSessionLifetimeMs from it
/// where a start EARLY_MS before now kept it in, at any lag of the head;
/// only such a grant has a floor.
#[test]
fn a_grants_floor_keeps_its_lifetime_at_any_lag() {
    use chain_tx::ops::{CapabilityGrant, Op, GRANTEE_KEY, GRANTEE_PRINCIPAL};
    let (now, early, day) = (1_800_000_000_000u64, draft::EARLY_MS, 86_400_000u64);
    let life = 365 * day;
    let before = now - early;
    let end = now + draft::VALID_MS;
    for lag in [0, 1, early, early + 1, 150_000, 7_200_000, 2 * day] {
        let head = now - lag;
        for expires in [now + 30 * day, before + life - 150_000, before + life - 1, before + life, before + life + 1] {
            let start = draft::default_not_before(now, head, end, day, expires - life);
            assert!(start <= before, "lag {lag}: never after EARLY_MS before now");
            assert_eq!(start == before, lag <= early || expires >= before + life, "lag {lag}, expiresAt {expires}");
            if expires - before <= life {
                assert!(expires - start <= life, "lag {lag}, expiresAt {expires}: outlives its lifetime");
            }
        }
    }
    let grant = CapabilityGrant {
        grantee_kind: GRANTEE_KEY,
        grantee: [1; 32],
        grantee_key_type: 2,
        grantee_public_key: vec![2; 32],
        ops: vec![0x0102],
        flags: 0,
        scopes: Vec::new(),
        budgets: Vec::new(),
        not_before: 0,
        expires_at: now + 30 * day,
        accept_mode: 1,
    };
    let floor = |g: &CapabilityGrant| draft::grant_floor(Some(&Op::CapabilityGrant(g.clone())), life);
    assert_eq!(floor(&grant), now + 30 * day - life);
    assert_eq!(floor(&CapabilityGrant { not_before: now, ..grant.clone() }), 0, "its own start");
    assert_eq!(floor(&CapabilityGrant { grantee_kind: GRANTEE_PRINCIPAL, ..grant.clone() }), 0, "a proxy");
    assert_eq!(draft::grant_floor(None, life), 0);
}

/// A session key's CAPABILITY_GRANT drafted while the head is 150 seconds
/// behind the node's clock. With its body notBefore 0 the chain measures
/// its lifetime from the header's notBefore: one ending 30 days on starts
/// at the head and passes the submit's checks; one ending at the longest a
/// start EARLY_MS before now allowed keeps that start, so admission still
/// takes its lifetime (field 10) and only the next slot is too early
/// (0x0302), as before. One with its own notBefore, as the validator CLI
/// drafts it, lives the full lifetime from that and starts at the head.
#[test]
fn a_session_grant_under_a_lagging_head_never_outlives_its_lifetime() {
    let hub = hub("grant-lagging-head");
    let w = Wallet::from_seed(b"api mode grant lag");
    let key = chain_tx::testing::SessionKey::from_seed(b"api mode grant lag key");
    let mut s = state();
    identity(&mut s, &pid(9), &[w.address()], "");
    let mut v = views_of(&s, None);
    let head = v.head.at.time_ms;
    let now = head + 150_000;
    v.made_ms = now;
    hub.set_views(v);
    let views = hub.views().unwrap();
    let rules = schedule().rules_at(13).unwrap().clone();
    let life = rules.max_session_lifetime_ms;
    let draft_of = |not_before: u64, expires_at: u64| {
        let body = json!({
            "opType": "CAPABILITY_GRANT",
            "principal": h32(&pid(9)),
            "signer": h(&w.address()),
            "body": {
                "granteeKind": 1, "grantee": h32(&key.key_id()), "granteeKeyType": 2,
                "granteePublicKey": h(&key.public_key()), "ops": [0x0102], "flags": 0, "scopes": [],
                "budgets": [{ "kind": 4, "assetId": h32(&rules.currency_asset), "limit": "1000000" }],
                "notBefore": not_before, "expiresAt": expires_at, "acceptMode": 1,
            },
        });
        let r = post(&hub, "/v1/draft", &body);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let d = r.json()["data"].clone();
        let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
        let mut whole = chain_tx::hash::unhex(d["unsigned"].as_str().unwrap()).unwrap();
        chain_tx::header::encode_signatures(&[w.entry(&tx_id)], &mut whole);
        let start = chain_tx::envelope::SignedTx::decode(&whole).unwrap().header.not_before;
        (whole, start)
    };
    let (whole, start) = draft_of(0, now + 30 * 86_400_000);
    assert_eq!(start, head);
    let admitted = draft::precheck(&views, &whole);
    assert!(admitted.is_ok(), "{:?}", admitted.err().map(|e| e.message));
    let (whole, start) = draft_of(0, now - draft::EARLY_MS + life);
    assert_eq!(start, now - draft::EARLY_MS);
    assert!(chain_tx::envelope::admit(&whole, &rules).is_ok(), "its lifetime, from the header's notBefore");
    let e = draft::precheck(&views, &whole).unwrap_err();
    assert!(e.message.starts_with("0x0302 NOT_YET_VALID"), "{}", e.message);
    let (whole, start) = draft_of(now, now + life);
    assert_eq!(start, head);
    let admitted = draft::precheck(&views, &whole);
    assert!(admitted.is_ok(), "{:?}", admitted.err().map(|e| e.message));
}

/// Under the identity control rule an identity with no policy removes
/// another wallet by its senior wallets, at once or after a wait, so the
/// draft of such a removal is made, alone or with co-signers, and its
/// work bound counts the rule's reads; a co-signer on a wallet leaving is
/// refused at admission, not here.
#[test]
fn a_draft_of_a_removal_of_another_wallet_under_the_control_rule() {
    let hub = hub("remove-control");
    let a = Wallet::from_seed(b"api mode control a");
    let b = Wallet::from_seed(b"api mode control b");
    let c = Wallet::from_seed(b"api mode control c");
    let mut s = state();
    identity(&mut s, &pid(9), &[a.address(), b.address(), c.address()], "");
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID)
        .map_rule_sets(|r| r.clone().into_control_preview(T0));
    let mut v = views_of(&s, None);
    v.schedule = Arc::new(sched);
    hub.set_views(v);
    let remove = |cosigners: Vec<String>| {
        post(
            &hub,
            "/v1/draft",
            &json!({
                "opType": "IDENTITY_REMOVE",
                "principal": h32(&pid(9)),
                "signer": h(&a.address()),
                "cosigners": cosigners,
                "body": { "wallet": h(&c.address()) },
            }),
        )
    };
    let alone = remove(vec![]);
    assert_eq!(alone.status, 200, "{}", String::from_utf8_lossy(&alone.body));
    let with_b = remove(vec![h(&b.address())]);
    assert_eq!(with_b.status, 200, "{}", String::from_utf8_lossy(&with_b.body));
    let work = |r: &Response| {
        let mut whole = chain_tx::hash::unhex(r.json()["data"]["unsigned"].as_str().unwrap()).unwrap();
        chain_tx::header::encode_signatures(&[], &mut whole);
        chain_tx::envelope::SignedTx::decode(&whole).unwrap().header.max_work
    };
    assert!(work(&with_b) > work(&alone), "a co-signer's signature and reads");
    // The bound counts the control rule's reads: above the shared accounts
    // row's for the same removal.
    let op = chain_tx::ops::Op::IdentityRemove(chain_tx::ops::IdentityRemove { wallet: c.address() });
    let sig = chain_tx::header::SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: Vec::new() };
    let ctl = Rules::v1(NID).into_control_preview(T0);
    let bound = chain_tx::work::admission_bound(&op, std::slice::from_ref(&sig), &ctl, false).unwrap();
    assert_eq!(work(&alone), bound + draft::DRAFT_WORK_MARGIN);
    // The control read lists the three wallets, and no change waits.
    let d = ok(&hub, &format!("/v1/identities/{}/control", h32(&pid(9))))["data"].clone();
    assert_eq!((d["controlRule"].clone(), d["decides"].clone()), (json!(true), json!(true)));
    assert_eq!(d["wallets"].as_array().unwrap().len(), 3);
    assert_eq!(d["pending"], json!([]));
}

/// A wallet removes only itself (1.14): a draft of IDENTITY_REMOVE naming
/// another wallet of the identity is refused 0x2112 REMOVE_NOT_SELF in
/// plain words, so no client gets one to sign, whichever wallet asks; the
/// signing wallet's own removal is drafted. A session key's is drafted
/// too, and its submit is refused 0x020D WALLET_ONLY_OP at admission.
#[test]
fn a_draft_of_a_removal_takes_out_only_the_signing_wallet() {
    let hub = hub("remove-self");
    let a = Wallet::from_seed(b"api mode remove self a");
    let b = Wallet::from_seed(b"api mode remove self b");
    let mut s = state();
    identity(&mut s, &pid(8), &[a.address(), b.address()], "");
    hub.set_views(views_of(&s, None));
    let remove = |signer: &Wallet, gone: &Wallet| {
        post(
            &hub,
            "/v1/draft",
            &json!({
                "opType": "IDENTITY_REMOVE",
                "principal": h32(&pid(8)),
                "signer": h(&signer.address()),
                "body": { "wallet": h(&gone.address()) },
            }),
        )
    };
    for (signer, gone) in [(&a, &b), (&b, &a)] {
        let r = remove(signer, gone);
        assert_eq!(r.status, 422, "{}", String::from_utf8_lossy(&r.body));
        let e = r.json()["error"].clone();
        assert_eq!(e["code"], "inadmissible");
        let m = e["message"].as_str().unwrap();
        assert!(m.starts_with("0x2112 REMOVE_NOT_SELF, detail "), "{m}");
        assert!(m.ends_with(&format!(": {}", draft::REMOVE_NOT_SELF_WORDS)), "{m}");
    }
    for w in [&a, &b] {
        let r = remove(w, w);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        assert_eq!(r.json()["data"]["opName"], "IDENTITY_REMOVE");
    }
    // A shared account's draft takes the account's namespace's nonce, (S,
    // 0, lane), whoever signs first (P61 1.9): not entry 0's keyId's.
    let shared: B32 = [0x5a; 32];
    let mut s2 = state();
    identity(&mut s2, &pid(8), &[a.address(), b.address()], "");
    let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(&mut s2, &keys::principal(&shared), &sp).unwrap();
    typed::put(&mut s2, &keys::nonce(&shared, &ZERO32, 0), &chain_exec::typed::Nonce { next: 3 }).unwrap();
    hub.set_views(views_of(&s2, None));
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "BALANCE_TRANSFER",
            "principal": h32(&shared),
            "signer": h(&a.address()),
            "body": { "assetId": h32(&chain_tx::ids::asset_fake6529()), "amount": "1", "recipientKind": 2,
                      "recipient": h32(&address_word(&b.address())), "memo": null },
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["data"]["envelope"]["header"]["nonce"], "3", "the account's namespace");
    hub.set_views(views_of(&s, None));
    // Co-signers on a rule set that takes none (`max_cosigners` 0, before
    // the shared accounts row): refused at the draft.
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "IDENTITY_REMOVE",
            "principal": h32(&pid(8)),
            "signer": h(&a.address()),
            "cosigners": [h(&b.address())],
            "body": { "wallet": h(&a.address()) },
        }),
    );
    assert_ne!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(r.json()["error"]["message"].as_str().unwrap().contains("cosigners: at most 0"), "{:?}", r.json());
    let by_key = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "IDENTITY_REMOVE",
            "principal": h32(&pid(8)),
            "keyType": 2,
            "keyId": h32(&[7; 32]),
            "authRef": h32(&[8; 32]),
            "body": { "wallet": h(&b.address()) },
        }),
    );
    // A session key's draft is made, with no 0x2112: the draft has no wallet
    // to compare. Its submit is refused at admission, 0x020D WALLET_ONLY_OP,
    // before any fee, whatever it signs.
    let said = String::from_utf8_lossy(&by_key.body).into_owned();
    assert_eq!(by_key.status, 200, "{said}");
    let d = by_key.json()["data"].clone();
    assert_eq!((d["opName"].clone(), d["envelope"]["header"]["keyType"].clone()), (json!("IDENTITY_REMOVE"), json!(2)));
    let signed =
        json!({ "unsigned": d["unsigned"], "signatures": [{ "role": 0, "keyType": 2, "sig": h(&[0u8; 64]) }] });
    let r = post(&hub, "/v1/submit", &signed);
    assert_eq!(r.status, 422, "{}", String::from_utf8_lossy(&r.body));
    let e = r.json()["error"].clone();
    assert_eq!(e["code"], "inadmissible");
    assert!(e["message"].as_str().unwrap().starts_with("0x020D WALLET_ONLY_OP, detail "), "{e}");
}

/// A two-wallet IDENTITY_JOIN, its window as long as a draft allows (a day
/// less EARLY_MS of validForMs) and the validator CLI's 23 hours: drafted,
/// signed by both wallets and admitted (steps 1 to 8: the window, rule 9
/// and both signatures checked) at the window's first and last
/// milliseconds, and refused EXPIRED at its end; a millisecond longer is
/// refused at the draft. Such joins drafted with 24 hours were refused
/// VALIDITY_TOO_LONG at admission before the draft fitted its window.
#[test]
fn a_two_wallet_join_at_the_longest_window_is_admitted() {
    let hub = hub("join-window");
    let anchor = Wallet::from_seed(b"api mode window anchor");
    let joiner = Wallet::from_seed(b"api mode window joiner");
    let mut s = state();
    identity(&mut s, &pid(8), &[anchor.address()], "");
    hub.set_views(views_of(&s, None));
    let rules = schedule().rules_at(13).unwrap().clone();
    let longest = rules.max_validity_ms - draft::EARLY_MS;
    assert_eq!(longest, 86_340_000);
    assert_eq!(ok(&hub, "/v1/ops")["data"]["maxValidityMs"], json!(rules.max_validity_ms));
    let join = |valid: u64| {
        post(
            &hub,
            "/v1/draft",
            &json!({
                "opType": "IDENTITY_JOIN",
                "principal": h32(&pid(8)),
                "signer": h(&anchor.address()),
                "body": { "wallet": h(&joiner.address()) },
                "validForMs": valid,
            }),
        )
    };
    let admit = |whole: &[u8], tau: u64| {
        let block = chain_exec::params::Block { height: 13, time_ms: tau };
        chain_exec::tx::admit_signed_at(&s, whole, &rules, &block, &chain_tx::sig::Native).map(|_| ())
    };
    for valid in [longest, 82_800_000] {
        let r = join(valid);
        assert_eq!(r.status, 200, "validForMs {valid}: {}", String::from_utf8_lossy(&r.body));
        let d = r.json()["data"].clone();
        let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
        let sigs = [anchor.entry(&tx_id), chain_tx::header::SigEntry { role: 4, ..joiner.entry(&tx_id) }];
        let mut whole = chain_tx::hash::unhex(d["unsigned"].as_str().unwrap()).unwrap();
        chain_tx::header::encode_signatures(&sigs, &mut whole);
        let tx = chain_tx::envelope::SignedTx::decode(&whole).unwrap();
        let (start, end) = (tx.header.not_before, tx.header.expires_at);
        assert_eq!(end - start, valid + draft::EARLY_MS, "validForMs {valid}");
        for tau in [start, end - 1] {
            let admitted = admit(&whole, tau);
            assert!(admitted.is_ok(), "validForMs {valid} at {tau}: {admitted:?}");
        }
        match admit(&whole, end) {
            Err(chain_exec::Fail::Rule(r)) => assert_eq!(r.code, chain_tx::codes::EXPIRED, "at expiresAt"),
            other => panic!("validForMs {valid} at its end: {other:?}"),
        }
    }
    let r = join(longest + 1);
    assert_eq!(r.status, 400);
    assert!(r.json()["error"]["message"].as_str().unwrap().contains(&format!("at most {longest}")));
}

/// A frozen snapshot (`Hub::freeze`, `Config::frozen`) for a recording:
/// `/v1/status` is 200 and ready though the head lags the wall clock, says
/// `frozen` with the snapshot's block, the head reads the finalized block,
/// every answer carries X-6529-Frozen, nothing past the snapshot is
/// offered, and no transaction is taken. Its status leaves out the
/// process's counters of requests and transactions, before its views as
/// after, so the copy answers it with the same bytes however many requests
/// came before (a recording's replay check). A live hub has none of it, and
/// keeps its counters.
#[test]
fn a_frozen_snapshot_says_so_on_every_answer_and_takes_no_transaction() {
    let frozen_limits = |h: u64| {
        let mut c = Config::new("127.0.0.1:0".parse().unwrap(), PathBuf::new());
        c.frozen = Some(h);
        Limits::of(&c)
    };
    let hub = Hub::local();
    hub.freeze();
    // Before its views: not ready, no counters, and still no transaction.
    let early = routes::handle(&hub, &Request::get("/v1/status"), &limits());
    assert_eq!((early.status, early.json()["data"]["notReady"].clone()), (503, json!("no chain state read yet")));
    assert!(early.json()["data"].get("requests").is_none(), "{}", String::from_utf8_lossy(&early.body));
    let submit = routes::handle(&hub, &Request::post("/v1/submit", b"{}"), &limits());
    assert_eq!((submit.status, submit.json()["error"]["code"].clone()), (503, json!("frozen")));
    // The views of a node whose head (12) is above its finalized block
    // (10): frozen, the head is pinned to the finalized one.
    hub.set_views(views_of(&state(), None));
    let height = hub.frozen().unwrap();
    assert_eq!(height, 10);
    let lim = frozen_limits(height);
    let ask = |path: &str| routes::handle(&hub, &Request::get(path), &lim);
    let header = |r: &Response| r.headers.iter().find(|(k, _)| k == FROZEN_HEADER).map(|(_, v)| v.clone());
    // No driver has passed and none will: ready all the same.
    let st = ask("/v1/status");
    assert_eq!(st.status, 200, "{}", String::from_utf8_lossy(&st.body));
    let d = st.json()["data"].clone();
    assert_eq!((d["ready"].clone(), d["frozen"].clone(), d["lagSlots"].clone()), (json!(true), json!(true), json!(0)));
    for counter in ["requests", "submitted", "relayed"] {
        assert!(d.get(counter).is_none(), "a frozen status has no {counter}");
    }
    let first = String::from_utf8_lossy(&st.body).into_owned();
    let v = hub.views().unwrap();
    assert_eq!(
        d["snapshot"],
        json!({
            "height": 10,
            "root": h32(&v.finalized.at.root),
            "appStateRoot": h32(&v.finalized.state.roots().0),
            "slot": v.finalized.at.slot,
            "time": v.finalized.at.time_ms,
        })
    );
    assert_eq!((d["head"]["height"].clone(), d["finalized"]["height"].clone()), (json!(10), json!(10)));
    assert_eq!(header(&st).as_deref(), Some("10"));
    // Other routes, an error and a head read carry it too.
    let id = ask(&format!("/v1/identities/{}?at=head", h32(&pid(1))));
    assert_eq!((id.status, id.json()["read"]["height"].clone()), (200, json!(10)));
    assert_eq!(header(&id).as_deref(), Some("10"));
    let missing = ask("/v1/nothing");
    assert_eq!((missing.status, header(&missing).as_deref()), (404, Some("10")));
    // Nothing past the snapshot: a pinned read past it is refused, and the
    // feed past it answers its empty page.
    let past = ask(&format!("/v1/identities/{}?height=11", h32(&pid(1))));
    assert_eq!((past.status, header(&past).as_deref()), (409, Some("10")));
    assert!(past.json()["error"]["message"].as_str().unwrap().contains("holds the finalized heights 10 to 10"));
    let feed = ask("/v1/feed?from=11");
    assert_eq!(
        (feed.status, feed.json()["data"]["blocks"].clone(), header(&feed).as_deref()),
        (200, json!([]), Some("10"))
    );
    // No transaction: a submit is refused, a draft still answers.
    let w = Wallet::from_seed(b"api mode frozen");
    let submit = routes::handle(&hub, &Request::post("/v1/submit", b"{}"), &lim);
    assert_eq!(submit.status, 503);
    assert_eq!(
        submit.json()["error"]["message"],
        "This node serves a frozen snapshot for recordings and accepts no transactions."
    );
    assert_eq!(header(&submit).as_deref(), Some("10"));
    let body = json!({ "opType": "IDENTITY_CREATE", "signer": h(&w.address()), "body": { "handle": "frozen_one", "profileDocCid": "0x" } });
    let draft = routes::handle(&hub, &Request::post("/v1/draft", &serde_json::to_vec(&body).unwrap()), &lim);
    assert_eq!((draft.status, header(&draft).as_deref()), (200, Some("10")));
    // After those requests, the same status, byte for byte.
    let again = ask("/v1/status");
    assert_eq!((again.status, String::from_utf8_lossy(&again.body).into_owned()), (200, first));
    // A live hub: 503 until its driver passes, no frozen field, no header,
    // and its counters: this process's requests so far, each status one.
    let live = hub_with_views();
    let st = routes::handle(&live, &Request::get("/v1/status"), &limits());
    assert_eq!(st.status, 503);
    assert!(st.json()["data"].get("frozen").is_none() && st.json()["data"].get("snapshot").is_none());
    assert_eq!(header(&st), None);
    let d = st.json()["data"].clone();
    assert_eq!((d["requests"].clone(), d["submitted"].clone(), d["relayed"].clone()), (json!(1), json!(0), json!(0)));
    let again = routes::handle(&live, &Request::get("/v1/status"), &limits());
    assert_eq!(again.json()["data"]["requests"], json!(2));
    assert_eq!(live.frozen(), None);
    assert_eq!(live.views().unwrap().head.at.height, 12, "a live hub's head is its own");
}

fn hub_with_views() -> Arc<Hub> {
    let hub = Hub::local();
    hub.set_views(views_of(&state(), None));
    hub
}

// ---------------------------------------------------- pTDH (P65 14, 16)

/// A's two grants over `state()`: g1, 1,000 of A's TDH to B under wave
/// W's key, ACTIVE, with B's In; g2, a NIC grant of 10 to the unbound
/// wallet 9. Decision D in W on TDH credit.
fn ptdh_state() -> (State, [B32; 4]) {
    use chain_exec::ptdh::{holder, key, status, GrantScope};
    use chain_exec::typed::{Decision, PtdhGrant, PtdhGrantAt, PtdhHolder, PtdhIn, PtdhOut, PtdhScope};
    let mut s = state();
    let (a, b) = (pid(1), pid(2));
    let (w, d, g1, g2) = ([0x57; 32], [0x5d; 32], [0x61; 32], [0x62; 32]);
    let s1 = GrantScope { waves: vec![w], ..GrantScope::default() };
    let s2 = GrantScope { flags: chain_exec::ptdh::scope::NIC, ..GrantScope::default() };
    let w9 = address_word(&wallet(9));
    for (sc, g, kind, to, amount, i) in
        [(&s1, g1, holder::PRINCIPAL, b, 1_000, 0), (&s2, g2, holder::ADDRESS, w9, 10, 1)]
    {
        typed::put(&mut s, &keys::ptdh_scope(&sc.scope_id()), &PtdhScope { refs: 1, scope: sc.clone() }).unwrap();
        let gr = PtdhGrant {
            grantor: a,
            grantee_kind: kind,
            grantee: to,
            scope_id: sc.scope_id(),
            amount,
            status: status::ACTIVE,
            settle_day: if i == 0 { TDH_DAY } else { 0 },
            list_index: i,
            ..PtdhGrant::default()
        };
        typed::put(&mut s, &keys::ptdh_grant(&g), &gr).unwrap();
        typed::put(&mut s, &keys::ptdh_grant_at(&a, i), &PtdhGrantAt { grant_id: g }).unwrap();
        records::write(&mut s, &keys::ptdh_by_grantee(kind, &to, &g), vec![]).unwrap();
    }
    let ha = PtdhHolder { grants_out: 2, narrow_keys: 1, out_nic: 10, dec_peak: 1_000, ..PtdhHolder::default() };
    typed::put(&mut s, &keys::ptdh_holder(holder::PRINCIPAL, &a), &ha).unwrap();
    typed::put(&mut s, &keys::ptdh_out(&a, key::WAVE, &w), &PtdhOut { amount: 1_000, grants: 1, ..PtdhOut::default() })
        .unwrap();
    typed::put(&mut s, &keys::ptdh_holder(holder::PRINCIPAL, &b), &PtdhHolder { in_keys: 1, ..PtdhHolder::default() })
        .unwrap();
    typed::put(&mut s, &keys::ptdh_in(holder::PRINCIPAL, &b, key::WAVE, &w), &PtdhIn { amount: 1_000, grants: 1 })
        .unwrap();
    let mut dec = Decision { wave_id: w, ..Decision::default() };
    dec.config.credit_source = 1;
    typed::put(&mut s, &keys::decision(&d), &dec).unwrap();
    (s, [w, d, g1, g2])
}

fn ptdh_hub(name: &str, s: &State, ptdh_row: bool) -> Arc<Hub> {
    let hub = Hub::open(&dir(name)).unwrap();
    let mut v = views_of(s, None);
    if ptdh_row {
        v.schedule = Arc::new(schedule().map_rule_sets(|r| r.clone().into_ptdh_preview()));
    }
    hub.set_views(v);
    hub.add_tdh(TdhHeld::of(&held_lists(), TDH_DAY).unwrap());
    hub
}

#[test]
fn ptdh_grants_read_by_id_grantor_and_grantee_with_their_scope() {
    let (s, [w, _, g1, g2]) = ptdh_state();
    let hub = ptdh_hub("ptdh-grants", &s, true);
    let (a, b) = (pid(1), pid(2));
    let one = ok(&hub, &format!("/v1/ptdh/grants/{}", h32(&g1)))["data"].clone();
    assert_eq!(
        (one["grantor"].clone(), one["grantee"].clone(), one["status"].clone(), one["amount"].clone()),
        (
            json!(h32(&a)),
            json!({ "kind": "identity", "principalId": h32(&b), "wallet": null }),
            json!("active"),
            json!("1000")
        )
    );
    let sc = &one["scope"];
    assert_eq!(
        (sc["waves"].clone(), sc["unlimited"].clone(), sc["nic"].clone()),
        (json!([h32(&w)]), json!(false), json!(false))
    );
    assert_eq!(sc["families"], json!({ "rep": false, "nic": false, "waveRep": false, "decisions": true }));
    assert_eq!(
        (one["settleDay"].clone(), one["endDay"].clone(), one["index"].clone()),
        (json!(TDH_DAY), json!(0), json!(0))
    );
    // By grantor, PtdhGrantAt's order, paged by index.
    let all = ok(&hub, &format!("/v1/ptdh/grants/by-grantor/{}", h32(&a)));
    let ids = |j: &J| j["data"].as_array().unwrap().iter().map(|r| r["grantId"].clone()).collect::<Vec<_>>();
    assert_eq!((ids(&all), all["next"].clone()), (vec![json!(h32(&g1)), json!(h32(&g2))], J::Null));
    let first = ok(&hub, &format!("/v1/ptdh/grants/by-grantor/{}?limit=1", h32(&a)));
    assert_eq!((ids(&first), first["next"].clone()), (vec![json!(h32(&g1))], json!("0")));
    let second = ok(&hub, &format!("/v1/ptdh/grants/by-grantor/{}?limit=1&after=0", h32(&a)));
    assert_eq!((ids(&second), second["next"].clone()), (vec![json!(h32(&g2))], J::Null));
    // By grantee: an identity, and a plain wallet by its address.
    assert_eq!(ids(&ok(&hub, &format!("/v1/ptdh/grants/by-grantee/{}", h32(&b)))), vec![json!(h32(&g1))]);
    let by_wallet = ok(&hub, &format!("/v1/ptdh/grants/by-grantee/{}", h(&wallet(9))));
    assert_eq!(ids(&by_wallet), vec![json!(h32(&g2))]);
    let g2j = &by_wallet["data"][0];
    assert_eq!(g2j["grantee"], json!({ "kind": "wallet", "principalId": null, "wallet": h(&wallet(9)) }));
    assert_eq!(
        (g2j["scope"]["nic"].clone(), g2j["scope"]["families"]["decisions"].clone(), g2j["settleDay"].clone()),
        (json!(true), json!(false), json!(0))
    );
    assert!(ok(&hub, &format!("/v1/ptdh/grants/by-grantee/{}", h32(&pid(3))))["data"].as_array().unwrap().is_empty());
    // Summaries.
    let ha = ok(&hub, &format!("/v1/ptdh/holders/{}", h32(&a)))["data"].clone();
    assert_eq!((ha["gave"]["grants"].clone(), ha["gave"]["nic"].clone()), (json!(2), json!("10")));
    assert_eq!(ok(&hub, &format!("/v1/ptdh/holders/{}", h32(&b)))["data"]["holds"]["inKeys"], json!(1));
    // Refusals.
    assert_eq!(get(&hub, &format!("/v1/ptdh/grants/{}", h32(&[0x99; 32]))).status, 404);
    assert_eq!(get(&hub, "/v1/ptdh/grants/by-grantee/0x12").status, 400);
}

#[test]
fn a_voters_ptdh_credit_reads_own_out_and_in() {
    let (s, [_, d, _, _]) = ptdh_state();
    let hub = ptdh_hub("ptdh-credit", &s, true);
    let (a, b) = (pid(1), pid(2));
    // A: T 3,000, its WAVE grant out, so 2,000.
    let ca = ok(&hub, &format!("/v1/ptdh/credit/{}/{}", h32(&d), h32(&a)))["data"].clone();
    assert_eq!(
        (ca["ptdh"].clone(), ca["own"].clone(), ca["out"]["wave"].clone(), ca["out"]["total"].clone()),
        (json!(true), json!("3000"), json!("1000"), json!("1000"))
    );
    assert_eq!(
        (ca["credit"].clone(), ca["voteWeight"].clone(), ca["factor"].clone()),
        (json!("2000"), json!("2000"), json!(10_000))
    );
    // B: no TDH of its own, A's grant in.
    let cb = ok(&hub, &format!("/v1/ptdh/credit/{}/{}", h32(&d), h32(&b)))["data"].clone();
    assert_eq!(
        (cb["own"].clone(), cb["in"]["wave"].clone(), cb["in"]["total"].clone(), cb["credit"].clone()),
        (json!("0"), json!("1000"), json!("1000"), json!("1000"))
    );
    assert_eq!(cb["in"]["wallets"], json!([]));
    // Before the pTDH row the credit is cap(p) alone.
    let before = ptdh_hub("ptdh-credit-row6", &s, false);
    let c6 = ok(&before, &format!("/v1/ptdh/credit/{}/{}", h32(&d), h32(&a)))["data"].clone();
    assert_eq!((c6["ptdh"].clone(), c6["credit"].clone()), (json!(false), json!("3000")));
    assert_eq!(get(&hub, &format!("/v1/ptdh/credit/{}/{}", h32(&[0x98; 32]), h32(&a))).status, 404);
}

/// The state with $fake6529 (ASSET number 1) and a created asset (number
/// 2) that wallet 1 holds beside its $fake6529; with `switched`, $6529 has
/// number 3, so the created asset was made before the switch.
fn asset_state(switched: bool) -> (State, B32) {
    let mut s = state();
    let (fake, made) = (chain_tx::ids::asset_fake6529(), [0xa7; 32]);
    let (fake_asset, made_asset) = (
        typed::Asset {
            kind: 1,
            decimals: 18,
            cap: 0,
            issued: 70,
            burned: 0,
            controller: ZERO32,
            symbol: "fake6529".into(),
        },
        typed::Asset {
            kind: 2,
            decimals: 18,
            cap: 1_000,
            issued: 100,
            burned: 5,
            controller: pid(1),
            symbol: "MEME".into(),
        },
    );
    typed::put(&mut s, &keys::asset(&fake), &fake_asset).unwrap();
    typed::put(&mut s, &keys::asset(&made), &made_asset).unwrap();
    let meta =
        typed::AssetMeta { creator: pid(1), pending_controller: ZERO32, created_ms: T0, metadata_cid: vec![1, 2, 3] };
    typed::put(&mut s, &keys::asset_meta(&made), &meta).unwrap();
    let asset = chain_exec::numbers::kind::ASSET;
    chain_exec::numbers::assign(&mut s, asset, &ZERO32, &fake, 1).unwrap();
    chain_exec::numbers::assign(&mut s, asset, &ZERO32, &made, 2).unwrap();
    if switched {
        chain_exec::numbers::assign(&mut s, asset, &ZERO32, &chain_tx::ids::asset_6529(), 3).unwrap();
    }
    let w = address_word(&wallet(1));
    for (id, amount) in [(fake, 70), (made, 95)] {
        typed::put(&mut s, &keys::balance(keys::HolderKind::Address, &w, &id), &typed::Balance { amount }).unwrap();
    }
    (s, made)
}

fn asset_hub(switched: bool) -> (Arc<Hub>, B32) {
    let (s, made) = asset_state(switched);
    let hub = Hub::local();
    hub.set_views(views_of(&s, None));
    (hub, made)
}

#[test]
fn an_asset_reads_its_record_its_supply_and_its_number() {
    let (hub, made) = asset_hub(false);
    let a = ok(&hub, &format!("/v1/assets/{}", h32(&made)))["data"].clone();
    assert_eq!(
        a,
        json!({
            "assetId": h32(&made), "kind": 2, "kindName": "created", "symbol": "MEME", "decimals": 18,
            "cap": "1000", "issued": "100", "burned": "5", "supply": "95",
            "controller": h32(&pid(1)), "creator": h32(&pid(1)), "createdMs": T0, "metadataCid": h(&[1, 2, 3]),
            "number": 2, "testAsset": false,
        })
    );
    let f = ok(&hub, &format!("/v1/assets/{}", h32(&chain_tx::ids::asset_fake6529())))["data"].clone();
    assert_eq!(
        (
            f["kindName"].clone(),
            f["controller"].clone(),
            f["creator"].clone(),
            f["metadataCid"].clone(),
            f["number"].clone()
        ),
        (json!("currency"), J::Null, J::Null, J::Null, json!(1))
    );
    // After the switch to $6529 the asset made before it is a test asset.
    let (hub, made) = asset_hub(true);
    assert_eq!(ok(&hub, &format!("/v1/assets/{}", h32(&made)))["data"]["testAsset"], true);
    assert_eq!(get(&hub, &format!("/v1/assets/{}", h32(&[0x77; 32]))).status, 404);
    assert_eq!(get(&hub, "/v1/assets/0x12").status, 400);
}

#[test]
fn a_wallets_assets_page_by_asset_id() {
    let (hub, made) = asset_hub(false);
    let fake = chain_tx::ids::asset_fake6529();
    let (first, second) = if fake < made { (fake, made) } else { (made, fake) };
    let path = format!("/v1/assets/by-wallet/{}", h(&wallet(1)));
    let all = ok(&hub, &path)["data"].clone();
    let ids: Vec<&str> = all.as_array().unwrap().iter().map(|r| r["assetId"].as_str().unwrap()).collect();
    assert_eq!(ids, [h32(&first), h32(&second)]);
    let m = all.as_array().unwrap().iter().find(|r| r["assetId"] == json!(h32(&made))).unwrap();
    assert_eq!(
        m,
        &json!({ "assetId": h32(&made), "amount": "95", "kind": 2, "kindName": "created", "symbol": "MEME",
                 "decimals": 18 })
    );
    let page = ok(&hub, &format!("{path}?limit=1"));
    assert_eq!(page["data"].as_array().unwrap().len(), 1);
    let next = page["next"].as_str().unwrap().to_string();
    assert_eq!(next, h32(&first));
    let rest = ok(&hub, &format!("{path}?after={next}"))["data"].clone();
    assert_eq!(rest.as_array().unwrap().len(), 1);
    assert_eq!(rest[0]["assetId"], json!(h32(&second)));
    assert_eq!(ok(&hub, &format!("/v1/assets/by-wallet/{}", h(&wallet(9))))["data"], json!([]));
    assert_eq!(get(&hub, "/v1/assets/by-wallet/abc").status, 400);
}

/// Rule version 12's NFT reads: a work with its splits and classes, what
/// one wallet holds a page at a time, a wallet's numbered units of one
/// class, and one numbered unit.
#[test]
fn works_holdings_and_units() {
    use chain_tx::nft_ops::{numbering, recipient, resale_base, split, Share};
    let hub = hub("works");
    let mut s = state();
    let cur = schedule().rules_at(10).unwrap().currency_asset;
    let (w, old) = ([0x71; 32], [0x72; 32]);
    let me = address_word(&wallet(1));
    let work = |birth: B32| typed::Work {
        maker: address_word(&wallet(9)),
        birth_currency: birth,
        status: typed::Work::OPEN,
        creators: vec![address_word(&wallet(9))],
        class_count: 2,
        ..typed::Work::default()
    };
    typed::put(&mut s, &keys::work(&w), &work(cur)).unwrap();
    typed::put(&mut s, &keys::work(&old), &work([0xee; 32])).unwrap();
    let share = Share { recipient_kind: recipient::ADDRESS, recipient: address_word(&wallet(9)), bps: 10_000 };
    typed::put(&mut s, &keys::split(&w, split::PRIMARY), &typed::Split { shares: vec![share] }).unwrap();
    let pooled = typed::NftClass {
        numbering: numbering::NONE,
        cap: 10,
        minted: 6,
        resale: typed::Resale { base: resale_base::PRICE, rate_bps: 500, ..typed::Resale::default() },
        ..typed::NftClass::default()
    };
    typed::put(&mut s, &keys::nft_class(&w, 1), &pooled).unwrap();
    let numbered = typed::NftClass { numbering: numbering::AT_MINT, cap: 3, minted: 2, ..typed::NftClass::default() };
    typed::put(&mut s, &keys::nft_class(&w, 2), &numbered).unwrap();
    let holding = |q: u64, l: u64| typed::Holding { quantity: q, locked: l, ..typed::Holding::default() };
    typed::put(&mut s, &keys::holding(&w, 1, &me), &holding(3, 1)).unwrap();
    typed::put(&mut s, &keys::holding(&w, 2, &me), &holding(1, 1)).unwrap();
    typed::put(&mut s, &keys::holding(&w, 1, &address_word(&wallet(2))), &holding(2, 0)).unwrap();
    // kept at quantity 0 for an open receipt: not listed
    typed::put(&mut s, &keys::holding(&old, 1, &me), &holding(0, 0)).unwrap();
    let unit = |holder: B32, lock: B32| typed::Unit {
        holder,
        status: typed::Unit::HELD,
        flags: if lock == ZERO32 { 0 } else { 1 << 2 },
        lock_ref: lock,
        ..typed::Unit::default()
    };
    typed::put(&mut s, &keys::unit(&w, 2, 7), &unit(me, [0x11; 32])).unwrap();
    typed::put(&mut s, &keys::unit(&w, 2, 8), &unit(address_word(&wallet(2)), ZERO32)).unwrap();
    hub.set_views(views_of(&s, None));

    let one = ok(&hub, &format!("/v1/works/{}", h32(&w)))["data"].clone();
    assert_eq!((one["status"].clone(), one["retired"].clone()), (json!("OPEN"), json!(false)));
    assert_eq!(one["maker"], h(&wallet(9)));
    // what a listing of its pooled units signs (rule version 14's market)
    let wb = chain_exec::handlers::market::work_bind(&w, &work(cur));
    assert_eq!(one["bind"], h32(&wb));
    assert_eq!(one["primarySplit"], json!([{ "recipient": h(&wallet(9)), "bps": 10_000 }]));
    assert_eq!(one["resaleSplit"], json!([]));
    let classes = one["classes"].as_array().unwrap();
    assert_eq!(classes.len(), 2);
    assert_eq!((classes[0]["numbering"].clone(), classes[0]["minted"].clone()), (json!("POOLED"), json!("6")));
    assert_eq!(
        (classes[0]["resale"]["base"].clone(), classes[0]["resale"]["rateBps"].clone()),
        (json!("PRICE"), json!(500))
    );
    assert_eq!((classes[1]["numbering"].clone(), classes[1]["resale"].clone()), (json!("NUMBERED"), J::Null));
    let class_id = chain_tx::ids::derived_id(&w, 2, keys::family::NFT_CLASS);
    assert_eq!(classes[1]["classId"], h32(&class_id));
    // born under another currency than the one in force
    assert_eq!(ok(&hub, &format!("/v1/works/{}", h32(&old)))["data"]["retired"], true);
    assert_eq!(get(&hub, &format!("/v1/works/{}", h32(&[0x73; 32]))).status, 404);

    let held = ok(&hub, &format!("/v1/holdings/by-wallet/{}", h(&wallet(1))))["data"].clone();
    assert_eq!((held["count"].clone(), held["more"].clone(), held["next"].clone()), (json!(2), json!(false), J::Null));
    assert_eq!(
        (held["holdings"][0]["quantity"].clone(), held["holdings"][0]["locked"].clone()),
        (json!("3"), json!("1"))
    );
    assert_eq!(
        (held["holdings"][0]["numbered"].clone(), held["holdings"][1]["numbered"].clone()),
        (json!(false), json!(true))
    );
    // A page of one, and the rest from its cursor.
    let first = ok(&hub, &format!("/v1/holdings/by-wallet/{}?limit=1", h(&wallet(1))))["data"].clone();
    assert_eq!((first["count"].clone(), first["more"].clone()), (json!(1), json!(true)));
    let rest = ok(&hub, &format!("/v1/holdings/by-wallet/{}?after={}", h(&wallet(1)), first["next"].as_str().unwrap()))
        ["data"]
        .clone();
    assert_eq!((rest["count"].clone(), rest["holdings"][0]["classIndex"].clone()), (json!(1), json!(2)));
    let held = ok(&hub, &format!("/v1/units/by-wallet/{}/{}/2", h(&wallet(1)), h32(&w)))["data"].clone();
    assert_eq!((held["count"].clone(), held["next"].clone()), (json!(1), J::Null));
    let units = held["units"].as_array().unwrap();
    assert_eq!(units.len(), 1);
    assert_eq!((units[0]["serial"].clone(), units[0]["status"].clone()), (json!("7"), json!("HELD")));
    assert_eq!(units[0]["lockRef"], h32(&[0x11; 32]));
    assert_eq!(units[0]["unitId"], h32(&chain_tx::ids::derived_id(&class_id, 7, keys::family::UNIT)));
    let ub = chain_exec::handlers::market::unit_bind(&wb, 2, 7, &unit(me, [0x11; 32]));
    assert_eq!(units[0]["bind"], h32(&ub));
    // Another wallet's unit is read past, not listed; a serial cursor.
    let other = ok(&hub, &format!("/v1/units/by-wallet/{}/{}/2?limit=1", h(&wallet(2)), h32(&w)))["data"].clone();
    assert_eq!((other["count"].clone(), other["units"][0]["serial"].clone()), (json!(1), json!("8")));
    let after = ok(&hub, &format!("/v1/units/by-wallet/{}/{}/2?after=7", h(&wallet(2)), h32(&w)))["data"].clone();
    assert_eq!(after["count"], 1);
    assert_eq!(get(&hub, &format!("/v1/units/by-wallet/{}/{}/2?after=x", h(&wallet(2)), h32(&w))).status, 400);

    let u = ok(&hub, &format!("/v1/units/{}/2/8", h32(&w)))["data"].clone();
    assert_eq!((u["holder"].clone(), u["lockRef"].clone()), (json!(h(&wallet(2))), J::Null));
    assert_eq!(get(&hub, &format!("/v1/units/{}/2/9", h32(&w))).status, 404);
    assert_eq!(get(&hub, &format!("/v1/units/{}/x/1", h32(&w))).status, 400);
}

/// Rule version 18's content changes in the NFT reads: a PROPOSE work's
/// mode in force before and after its freeze's time, its latest version
/// and each offered one, its EDIT power's endings with each creator's
/// standing one, and the version a unit and a wallet's pooled units show.
#[test]
fn a_proposed_works_mode_versions_and_endings() {
    use chain_tx::nft_ops::{holder, mutability, numbering, power, rule};
    let hub = hub("content");
    let mut s = state();
    let cur = schedule().rules_at(10).unwrap().currency_asset;
    // The finalized read's block time.
    let t = schedule().slot_start_ms(10).unwrap();
    let (w, me, them) = ([0x71; 32], address_word(&wallet(1)), address_word(&wallet(2)));
    let creators = vec![address_word(&wallet(9)), address_word(&wallet(8))];
    let work = |next_ms: u64| typed::Work {
        maker: creators[0],
        birth_currency: cur,
        status: typed::Work::OPEN,
        creators: creators.clone(),
        class_count: 2,
        mutability: mutability::PROPOSE,
        next_mutability: if next_ms == 0 { 0 } else { mutability::FROZEN },
        next_mutability_ms: next_ms,
        mode_act_by: if next_ms == 0 { ZERO32 } else { creators[0] },
        mode_act_wallet: if next_ms == 0 { ZERO32 } else { me },
        ..typed::Work::default()
    };
    typed::put(&mut s, &keys::work(&w), &work(t + 1)).unwrap();
    let edit = typed::Power {
        power: power::EDIT,
        holder: holder::CREATOR,
        rule: rule::PRIMARY,
        ends_ms: t + 5,
        act_by: creators[0],
        act_wallet: me,
        standing_ends_ms: t + 3,
        ..typed::Power::default()
    };
    let mint = typed::Power { power: power::MINT, holder: holder::CREATOR, rule: rule::PRIMARY, ..Default::default() };
    typed::put(&mut s, &keys::covenant(&w), &typed::Covenant { delay_days: 7, powers: vec![mint, edit] }).unwrap();
    let standing = typed::Standing { ends_ms: t + 3, act_wallet: them };
    typed::put(&mut s, &keys::standing(&w, power::EDIT, 1), &standing).unwrap();
    typed::put(&mut s, &keys::care(&w), &typed::Care { offers: 2, ..typed::Care::default() }).unwrap();
    let version = |n: u8, cid: Vec<u8>| typed::ContentVersion {
        manifest_hash: [n; 32],
        content_root: [n + 0x10; 32],
        content_cid: cid,
        note_hash: if n == 2 { [0x5e; 32] } else { ZERO32 },
        offered_by: creators[0],
        offered_ms: t - 10 * u64::from(n),
    };
    let cid = [&[0x01, 0x55, 0x12, 0x20][..], &[0xc1; 32]].concat();
    typed::put(&mut s, &keys::content_version(&w, 2), &version(2, cid.clone())).unwrap();
    typed::put(&mut s, &keys::content_version(&w, 3), &version(3, vec![])).unwrap();
    let class = |n: u8| typed::NftClass { numbering: n, cap: 10, minted: 1, ..typed::NftClass::default() };
    typed::put(&mut s, &keys::nft_class(&w, 1), &class(numbering::NONE)).unwrap();
    typed::put(&mut s, &keys::nft_class(&w, 2), &class(numbering::AT_MINT)).unwrap();
    let holding = typed::Holding { quantity: 2, ..typed::Holding::default() };
    typed::put(&mut s, &keys::holding(&w, 1, &me), &holding).unwrap();
    typed::put(&mut s, &keys::holding(&w, 1, &them), &holding).unwrap();
    typed::put(&mut s, &keys::holding(&w, 2, &me), &typed::Holding { quantity: 1, ..holding }).unwrap();
    typed::put(&mut s, &keys::holding_version(&w, 1, &me), &typed::HoldingVersion { version: 3 }).unwrap();
    let unit = typed::Unit { holder: me, status: typed::Unit::HELD, content_version: 2, ..typed::Unit::default() };
    typed::put(&mut s, &keys::unit(&w, 2, 1), &unit).unwrap();
    typed::put(&mut s, &keys::unit(&w, 2, 2), &typed::Unit { content_version: 0, holder: them, ..unit }).unwrap();
    hub.set_views(views_of(&s, None));

    let one = ok(&hub, &format!("/v1/works/{}", h32(&w)))["data"].clone();
    // The freeze's time is after the read's: still PROPOSE, the freeze
    // pending.
    assert_eq!((one["mutability"].clone(), one["modeInForce"].clone()), (json!("PROPOSE"), json!("PROPOSE")));
    let want = json!({ "to": "FROZEN", "atMs": t + 1, "pending": true, "by": h(&wallet(9)), "wallet": h(&wallet(1)) });
    assert_eq!(one["modeChange"], want);
    assert_eq!(one["latestVersion"], 3);
    let versions = json!([
        { "version": 2, "manifestHash": h32(&[2; 32]), "contentRoot": h32(&[0x12; 32]), "contentCid": h(&cid),
          "noteHash": h32(&[0x5e; 32]), "offeredBy": h(&wallet(9)), "offeredMs": t - 20 },
        { "version": 3, "manifestHash": h32(&[3; 32]), "contentRoot": h32(&[0x13; 32]), "contentCid": null,
          "noteHash": null, "offeredBy": h(&wallet(9)), "offeredMs": t - 30 },
    ]);
    assert_eq!(one["versions"], versions);
    let powers = one["powers"].as_array().unwrap();
    assert_eq!(
        powers[0],
        json!({ "power": "MINT", "holder": "CREATOR", "rule": "PRIMARY", "endsMs": 0, "endedBy": null,
                "endedFrom": null, "standingEndsMs": 0, "standing": [] })
    );
    assert_eq!(
        powers[1],
        json!({ "power": "EDIT", "holder": "CREATOR", "rule": "PRIMARY", "endsMs": t + 5,
                "endedBy": h(&wallet(9)), "endedFrom": h(&wallet(1)), "standingEndsMs": t + 3,
                "standing": [ { "creator": 1, "endsMs": t + 3, "wallet": h(&wallet(2)) } ] })
    );
    // From the freeze's time the mode in force is FROZEN, and nothing was
    // written; a work with no freeze and no offer: null, and version 1.
    typed::put(&mut s, &keys::work(&w), &work(t)).unwrap();
    hub.set_views(views_of(&s, None));
    let one = ok(&hub, &format!("/v1/works/{}", h32(&w)))["data"].clone();
    assert_eq!((one["mutability"].clone(), one["modeInForce"].clone()), (json!("PROPOSE"), json!("FROZEN")));
    assert_eq!(one["modeChange"]["pending"], false);
    typed::put(&mut s, &keys::work(&w), &work(0)).unwrap();
    records::remove(&mut s, &keys::care(&w)).unwrap();
    hub.set_views(views_of(&s, None));
    let one = ok(&hub, &format!("/v1/works/{}", h32(&w)))["data"].clone();
    assert_eq!((one["modeChange"].clone(), one["latestVersion"].clone()), (J::Null, json!(1)));
    assert_eq!(one["versions"], json!([]));

    // A wallet's pooled units show its HoldingVersion, 1 without one; a
    // numbered class's row none, each unit its own, 0 read as 1.
    let held = ok(&hub, &format!("/v1/holdings/by-wallet/{}", h(&wallet(1))))["data"].clone();
    let shown: Vec<J> = held["holdings"].as_array().unwrap().iter().map(|r| r["contentVersion"].clone()).collect();
    assert_eq!(shown, [json!(3), J::Null]);
    let theirs = ok(&hub, &format!("/v1/holdings/by-wallet/{}", h(&wallet(2))))["data"].clone();
    assert_eq!(theirs["holdings"][0]["contentVersion"], 1);
    assert_eq!(ok(&hub, &format!("/v1/units/{}/2/1", h32(&w)))["data"]["contentVersion"], 2);
    assert_eq!(ok(&hub, &format!("/v1/units/{}/2/2", h32(&w)))["data"]["contentVersion"], 1);
}

/// A collection; the works and collections of an identity, a draft's
/// creator among them; a work's covenant, rights and floor; units held for
/// a wallet that never signed, by either side and by ID; and the 6529
/// NFT's terms in GET /v1/ops, null where the rule set has no 6529 NFT.
#[test]
fn collections_works_of_an_identity_and_receipts() {
    use chain_tx::nft_ops::{holder, power, rule, tier, Rights};
    let hub = hub("receipts");
    let mut s = state();
    let cur = schedule().rules_at(10).unwrap().currency_asset;
    let (maker, other) = (pid(1), pid(2));
    let (col, w, draft, theirs) = ([0x61; 32], [0x71; 32], [0x72; 32], [0x73; 32]);
    let c = typed::Collection {
        controller: maker,
        creator: maker,
        birth_currency: cur,
        born_ms: T0,
        work_count: 1,
        conservation_tier: tier::CONSERVATION_WAIVED,
        bans: vec![typed::Ban { power: power::ROYALTY, ..typed::Ban::default() }],
        ..typed::Collection::default()
    };
    typed::put(&mut s, &keys::collection(&col), &c).unwrap();
    let work = |m: B32, status: u8, creators: Vec<B32>| typed::Work {
        collection_id: col,
        maker: m,
        birth_currency: cur,
        status,
        expires_ms: T0 + 7 * 86_400_000,
        creators,
        class_count: 0,
        conservation_tier: tier::UNDECLARED,
        floor: (1 << 4) | (1 << 8),
        rights: Rights { basis: 4, grants: 0x5555_5555, ..Rights::default() },
        ..typed::Work::default()
    };
    typed::put(&mut s, &keys::work(&w), &work(maker, typed::Work::OPEN, vec![maker])).unwrap();
    // a draft that names `maker` as its second creator
    typed::put(&mut s, &keys::work(&draft), &work(other, typed::Work::DRAFT, vec![other, maker])).unwrap();
    typed::put(&mut s, &keys::work(&theirs), &work(other, typed::Work::OPEN, vec![other])).unwrap();
    let mint =
        typed::Power { power: power::MINT, holder: holder::CREATOR, rule: rule::PRIMARY, ..typed::Power::default() };
    typed::put(&mut s, &keys::covenant(&w), &typed::Covenant { delay_days: 2, powers: vec![mint] }).unwrap();
    let (me, fresh) = (address_word(&wallet(1)), address_word(&wallet(5)));
    let receipt = |sender: B32, to: B32, serial: u64, q: u64| typed::Receipt {
        sender,
        recipient: to,
        work_id: w,
        class_index: 1,
        serial,
        quantity: q,
        origin: typed::Receipt::TRANSFER,
        expires_ms: T0 + 30 * 86_400_000,
        ..typed::Receipt::default()
    };
    let (r1, r2) = ([0x81; 32], [0x82; 32]);
    typed::put(&mut s, &keys::receipt(&r1), &receipt(me, fresh, 0, 3)).unwrap();
    typed::put(&mut s, &keys::receipt(&r2), &receipt(address_word(&wallet(2)), fresh, 4, 1)).unwrap();
    hub.set_views(views_of(&s, None));

    let one = ok(&hub, &format!("/v1/collections/{}", h32(&col)))["data"].clone();
    assert_eq!((one["controller"].clone(), one["workCount"].clone()), (json!(h32(&maker)), json!("1")));
    assert_eq!(
        (one["conservationTier"].clone(), one["bans"].clone()),
        (json!("CONSERVATION_WAIVED"), json!(["ROYALTY"]))
    );
    assert_eq!((one["retired"].clone(), one["metadataCid"].clone()), (json!(false), J::Null));
    assert_eq!(get(&hub, &format!("/v1/collections/{}", h32(&[0x62; 32]))).status, 404);

    let wk = ok(&hub, &format!("/v1/works/{}", h32(&w)))["data"].clone();
    assert_eq!((wk["floor"].clone(), wk["delayDays"].clone()), (json!(0x110), json!(2)));
    // Rule version 18's endings beside each power: none here.
    let mint = json!({ "power": "MINT", "holder": "CREATOR", "rule": "PRIMARY", "endsMs": 0, "endedBy": null,
                       "endedFrom": null, "standingEndsMs": 0, "standing": [] });
    assert_eq!(wk["powers"], json!([mint]));
    assert_eq!(
        (wk["rights"]["basis"].clone(), wk["rights"]["grants"].clone()),
        (json!("PUBLIC_DOMAIN"), json!(0x5555_5555u32))
    );
    assert_eq!((wk["rights"]["licensor"].clone(), wk["reEditionOf"].clone()), (J::Null, J::Null));
    assert_eq!(wk["expiresMs"], json!(T0 + 7 * 86_400_000));
    // no covenant: no powers
    assert_eq!(ok(&hub, &format!("/v1/works/{}", h32(&draft)))["data"]["powers"], json!([]));

    let mine = ok(&hub, &format!("/v1/works/by-identity/{}", h32(&maker)))["data"].clone();
    assert_eq!((mine["count"].clone(), mine["more"].clone()), (json!(2), json!(false)));
    let ids: Vec<J> = mine["works"].as_array().unwrap().iter().map(|r| r["workId"].clone()).collect();
    assert_eq!(ids, vec![json!(h32(&w)), json!(h32(&draft))]);
    assert_eq!(mine["works"][1]["status"], "DRAFT");
    let page = ok(&hub, &format!("/v1/works/by-identity/{}?limit=1", h32(&maker)))["data"].clone();
    assert_eq!((page["count"].clone(), page["more"].clone()), (json!(1), json!(true)));
    let rest = ok(&hub, &format!("/v1/works/by-identity/{}?after={}", h32(&maker), page["next"].as_str().unwrap()))
        ["data"]
        .clone();
    assert_eq!(rest["works"][0]["workId"], h32(&draft));
    let cols = ok(&hub, &format!("/v1/collections/by-identity/{}", h32(&maker)))["data"].clone();
    assert_eq!((cols["count"].clone(), cols["collections"][0]["collectionId"].clone()), (json!(1), json!(h32(&col))));
    assert_eq!(ok(&hub, &format!("/v1/collections/by-identity/{}", h32(&other)))["data"]["count"], 0);

    let waiting = ok(&hub, &format!("/v1/receipts/by-recipient/{}", h(&wallet(5))))["data"].clone();
    assert_eq!(waiting["count"], 2);
    assert_eq!(
        (waiting["receipts"][0]["receiptId"].clone(), waiting["receipts"][0]["quantity"].clone()),
        (json!(h32(&r1)), json!("3"))
    );
    assert_eq!(
        (waiting["receipts"][1]["serial"].clone(), waiting["receipts"][1]["origin"].clone()),
        (json!("4"), json!("TRANSFER"))
    );
    let sent = ok(&hub, &format!("/v1/receipts/by-sender/{}", h(&wallet(1))))["data"].clone();
    assert_eq!((sent["count"].clone(), sent["receipts"][0]["recipient"].clone()), (json!(1), json!(h(&wallet(5)))));
    assert_eq!(ok(&hub, &format!("/v1/receipts/by-sender/{}", h(&wallet(5))))["data"]["count"], 0);
    let r = ok(&hub, &format!("/v1/receipts/{}", h32(&r2)))["data"].clone();
    assert_eq!((r["sender"].clone(), r["expiresMs"].clone()), (json!(h(&wallet(2))), json!(T0 + 30 * 86_400_000)));
    assert_eq!(get(&hub, &format!("/v1/receipts/{}", h32(&[0x83; 32]))).status, 404);
    assert_eq!(get(&hub, "/v1/receipts/by-recipient/0x12").status, 400);

    // GET /v1/ops: null without the 6529 NFT, its terms with it
    assert_eq!(ok(&hub, "/v1/ops")["data"]["nft"], J::Null);
    let mut v = views_of(&s, None);
    v.schedule = Arc::new(schedule().map_rule_sets(|_| Rules::nft_held_preview(NID)));
    let ops = draft::ops_json(&v).unwrap();
    let rules = Rules::nft_held_preview(NID);
    assert_eq!(ops["nft"]["workCreateFee"], json!(rules.work_create_fee.to_string()));
    assert_eq!(ops["nft"]["receiptExpiryMs"], json!(rules.receipt_expiry_ms));
    assert_eq!(
        (ops["nft"]["heldSends"].clone(), ops["nft"]["maxReceiptsPerRecipient"].clone()),
        (json!(true), json!(64))
    );
}

/// The asset screens' drafts as the node builds them (`POST /v1/draft`)
/// at a rule set with created assets, for the page's own check: the typed
/// data, the txId and the fee a wallet would get, in
/// crates/node-ui/tools/asset-drafts.json, which tools/assets12.test.mjs
/// checks with checkAssetDraft against the bodies the page itself builds.
/// So the page's table of types is tied to chain-tx's schema and to how
/// this node writes each value. `ASSET_DRAFTS_WRITE=1` writes the file;
/// otherwise it must be what the node builds now.
#[test]
fn the_asset_screens_drafts_are_the_nodes() {
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID)
        .map_rule_sets(|_| Rules::assets_preview(NID));
    let views = views_with(&state(), None, sched);
    let made = h32(&[0xa7; 32]);
    let e18 = |n: u128| (n * 1_000_000_000_000_000_000).to_string();
    let asks = [
        json!({ "opType": "ASSET_CREATE", "principal": h32(&pid(1)), "signer": h(&wallet(1)),
                "body": { "symbol": "MEME", "decimals": 18, "cap": e18(1_000), "supplyMode": 2,
                          "initialSupply": e18(100), "metadataCid": "0x" } }),
        json!({ "opType": "ASSET_CREATE", "principal": h32(&pid(1)), "signer": h(&wallet(1)),
                "body": { "symbol": "Z9", "decimals": 0, "cap": "21", "supplyMode": 1,
                          "initialSupply": "21", "metadataCid": "0x" } }),
        json!({ "opType": "ASSET_MINT", "principal": h32(&pid(1)), "signer": h(&wallet(1)),
                "body": { "assetId": made, "amount": e18(5), "recipientKind": 2,
                          "recipient": h32(&address_word(&wallet(2))) } }),
        json!({ "opType": "ASSET_BURN", "principal": null, "signer": h(&wallet(1)),
                "body": { "assetId": made, "amount": e18(1) } }),
        json!({ "opType": "BALANCE_TRANSFER", "principal": null, "signer": h(&wallet(1)),
                "body": { "assetId": made, "amount": e18(10), "recipientKind": 2,
                          "recipient": h32(&address_word(&wallet(3))), "memo": h32(&ZERO32) } }),
    ];
    let drafts: Vec<J> = asks
        .iter()
        .map(|a| {
            let d = draft::build_draft(&views, a.as_object().unwrap(), None)
                .unwrap_or_else(|e| panic!("{}: {e:?}", a["opType"]));
            json!({ "request": a, "draft": d })
        })
        .collect();
    let now = views.made_ms.max(views.head.at.time_ms);
    let got = json!({ "now": now, "networkId": h32(&NID), "drafts": drafts });
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../node-ui/tools/asset-drafts.json");
    let text = format!("{}\n", serde_json::to_string_pretty(&got).unwrap());
    if std::env::var_os("ASSET_DRAFTS_WRITE").is_some() {
        std::fs::write(&path, &text).unwrap();
    }
    let kept = std::fs::read_to_string(&path).unwrap_or_default().replace("\r\n", "\n");
    assert_eq!(
        kept, text,
        "crates/node-ui/tools/asset-drafts.json is not what the node drafts; ASSET_DRAFTS_WRITE=1 writes it"
    );
}

/// The 6529 NFT screens' drafts as the node builds them (`POST /v1/draft`)
/// at a rule set with the 6529 NFT and its held sends, one of each of the
/// eight operations, for the page's own check: the typed data with its
/// nested structs and lists, the txId and the fee, in
/// crates/node-ui/tools/nft-drafts.json, which tools/nft12.test.mjs checks
/// with checkNftDraft against the bodies nft.js itself builds.
/// `NFT_DRAFTS_WRITE=1` writes the file; otherwise it must be what the
/// node builds now.
#[test]
fn the_nft_screens_drafts_are_the_nodes() {
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID)
        .map_rule_sets(|_| Rules::nft_held_preview(NID));
    let views = views_with(&state(), None, sched);
    let (w1, w2) = (h(&wallet(1)), h(&wallet(2)));
    let word = |n: u8| h32(&address_word(&wallet(n)));
    let x32 = |b: u8| h32(&[b; 32]);
    let work = x32(0xc3);
    let cid = format!("0x01551220{}", "c1".repeat(32));
    let share = |n: u8, bps: u32| json!({ "recipientKind": 2, "recipient": word(n), "bps": bps });
    let first = |power: u32| json!({ "power": power, "holder": 1, "rule": 1 });
    let id = |p: B32| json!(h32(&p));
    let asks = [
        json!({ "opType": "COLLECTION_CREATE", "principal": id(pid(1)), "signer": w1,
                "body": { "conservationTier": 3, "delayDays": 0, "bans": [], "metadataCid": "0x" } }),
        json!({ "opType": "WORK_CREATE", "principal": id(pid(1)), "signer": w1,
                "body": { "collectionId": x32(0), "hasController": 0, "creators": [id(pid(1)), id(pid(2))],
                          "contentRoot": x32(0xc0), "manifestHash": x32(0xc2), "contentCid": cid,
                          "storageGrade": 1, "mutability": 1, "conservationTier": 3, "floor": 0,
                          "rights": { "basis": 4, "licensor": x32(0), "fromMs": "0", "toMs": "0",
                                      "instrument": x32(0), "grants": 0x5555_5555u32, "widenMask": 0 },
                          "powers": [first(1), first(2)], "delayDays": 0,
                          "primarySplit": [share(1, 9_000), share(2, 1_000)], "resaleSplit": [share(1, 10_000)],
                          "noExport": 0, "reEditionOf": x32(0) } }),
        json!({ "opType": "CLASS_ADD", "principal": id(pid(1)), "signer": w1,
                "body": { "workId": work, "role": 7, "variation": 1, "supplyRule": 1, "cap": "100", "startMs": "0",
                          "endMs": "0", "decisionId": x32(0), "unitsPerAward": "0", "numbering": 2, "binding": 1,
                          "saleHandler": 0, "price": "0", "giftRule": 1, "giftFee": "0", "saleFloor": "0",
                          "resale": { "base": 1, "rateBps": 500, "priceRateBps": 0, "minPerSale": "0",
                                      "maxPerSale": "0", "termEndMs": "0" },
                          "perMintMax": 0 } }),
        json!({ "opType": "CREATOR_ACCEPT", "principal": id(pid(1)), "signer": w1,
                "body": { "workId": work, "manifestHash": x32(0xc2), "classCount": 1, "floor": 0x110, "accept": 1 } }),
        json!({ "opType": "NFT_MINT", "principal": id(pid(1)), "signer": w1,
                "body": { "workId": work, "classIndex": 1,
                          "mints": [ { "recipientKind": 2, "recipient": word(2), "quantity": "3" },
                                     { "recipientKind": 2, "recipient": word(3), "quantity": "1" } ],
                          "pay": "0", "resultTime": "0", "awardIndex": 0 } }),
        json!({ "opType": "NFT_TRANSFER", "principal": null, "signer": w1,
                "body": { "workId": work, "classIndex": 1, "serial": "4", "quantity": "1", "recipientKind": 2,
                          "recipient": word(3), "asReceipt": 0, "fee": "0" } }),
        json!({ "opType": "NFT_BURN", "principal": null, "signer": w1,
                "body": { "workId": work, "classIndex": 1, "serial": "0", "quantity": "2" } }),
        json!({ "opType": "RECEIPT_ACCEPT", "principal": null, "signer": w2,
                "body": { "receiptId": x32(0xd1), "fee": "0" } }),
    ];
    let drafts: Vec<J> = asks
        .iter()
        .map(|a| {
            let d = draft::build_draft(&views, a.as_object().unwrap(), None)
                .unwrap_or_else(|e| panic!("{}: {e:?}", a["opType"]));
            json!({ "request": a, "draft": d })
        })
        .collect();
    let now = views.made_ms.max(views.head.at.time_ms);
    let got = json!({ "now": now, "networkId": h32(&NID), "drafts": drafts });
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../node-ui/tools/nft-drafts.json");
    let text = format!("{}\n", serde_json::to_string_pretty(&got).unwrap());
    if std::env::var_os("NFT_DRAFTS_WRITE").is_some() {
        std::fs::write(&path, &text).unwrap();
    }
    let kept = std::fs::read_to_string(&path).unwrap_or_default().replace("\r\n", "\n");
    assert_eq!(
        kept, text,
        "crates/node-ui/tools/nft-drafts.json is not what the node drafts; NFT_DRAFTS_WRITE=1 writes it"
    );
}

/// Rule version 18's content changes as the node drafts them
/// (`POST /v1/draft`) at a rule set with the 6529 NFT, its held sends and
/// its content changes: an offer and a lock (CONTENT_SET), giving up
/// offering new versions (POWER_RENOUNCE), an undo from the identity's
/// other wallet (POWER_CANCEL), and a take for counted units and for a
/// numbered unit (CONTENT_ACCEPT). They are kept in
/// src/api_mode/tests/content_drafts.json, the node's own drafts that a
/// wallet's screens can check theirs against.
/// `CONTENT_DRAFTS_WRITE=1` writes the file; otherwise it must be what the
/// node builds now.
#[test]
fn the_content_changes_drafts_are_the_nodes() {
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID)
        .map_rule_sets(|_| chain_tx::content::opened(Rules::nft_held_preview(NID)));
    let views = views_with(&state(), None, sched);
    let (w1, w2) = (h(&wallet(1)), h(&wallet(2)));
    let x32 = |b: u8| h32(&[b; 32]);
    let (work, zero) = (x32(0xc3), x32(0));
    let cid = format!("0x01551220{}", "c1".repeat(32));
    let id = |p: B32| json!(h32(&p));
    let asks = [
        json!({ "opType": "CONTENT_SET", "principal": id(pid(1)), "signer": w1,
                "body": { "workId": work, "act": 1, "manifestHash": x32(0xc4), "contentRoot": x32(0xc5),
                          "contentCid": cid, "noteHash": x32(0xc6) } }),
        json!({ "opType": "CONTENT_SET", "principal": id(pid(1)), "signer": w1,
                "body": { "workId": work, "act": 2, "manifestHash": zero, "contentRoot": zero, "contentCid": "0x",
                          "noteHash": zero } }),
        json!({ "opType": "POWER_RENOUNCE", "principal": id(pid(1)), "signer": w1,
                "body": { "objectKind": 1, "objectId": work, "power": 4, "creator": 255 } }),
        json!({ "opType": "POWER_CANCEL", "principal": id(pid(1)), "signer": w2,
                "body": { "objectKind": 1, "objectId": work, "slot": 1, "index": 4, "creator": 255 } }),
        json!({ "opType": "CONTENT_ACCEPT", "principal": null, "signer": w2,
                "body": { "workId": work, "classIndex": 1, "serial": "0", "version": 2 } }),
        json!({ "opType": "CONTENT_ACCEPT", "principal": null, "signer": w2,
                "body": { "workId": work, "classIndex": 2, "serial": "4", "version": 3 } }),
    ];
    let drafts: Vec<J> = asks
        .iter()
        .map(|a| {
            let d = draft::build_draft(&views, a.as_object().unwrap(), None)
                .unwrap_or_else(|e| panic!("{}: {e:?}", a["opType"]));
            json!({ "request": a, "draft": d })
        })
        .collect();
    let now = views.made_ms.max(views.head.at.time_ms);
    let got = json!({ "now": now, "networkId": h32(&NID), "drafts": drafts });
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/api_mode/tests/content_drafts.json");
    let text = format!("{}\n", serde_json::to_string_pretty(&got).unwrap());
    if std::env::var_os("CONTENT_DRAFTS_WRITE").is_some() {
        std::fs::write(&path, &text).unwrap();
    }
    let kept = std::fs::read_to_string(&path).unwrap_or_default().replace("\r\n", "\n");
    assert_eq!(kept, text, "content_drafts.json is not what the node drafts; CONTENT_DRAFTS_WRITE=1 writes it");
}

/// Rule version 14's market: a wallet's open orders, a work's, and one
/// order, each with its price at the read's block time.
#[test]
fn orders_by_maker_by_work_and_one() {
    let hub = hub("orders");
    let mut s = state();
    // The finalized read's block time.
    let t = schedule().slot_start_ms(10).unwrap();
    let order = |maker: u8, work: u8, price: u128, end: u128| typed::Order {
        maker: address_word(&wallet(maker)),
        side: 1,
        work_id: [work; 32],
        class_index: 1,
        quantity: 5,
        filled: 2,
        unit_price: price,
        end_unit_price: end,
        pay_asset: [0xa5; 32],
        start_ms: t - 1_000,
        expires_ms: t + 9_000,
        bind: [1; 32],
        ..typed::Order::default()
    };
    typed::put(&mut s, &keys::order(&[0x11; 32]), &order(1, 0x71, 100, 100)).unwrap();
    typed::put(&mut s, &keys::order(&[0x12; 32]), &order(2, 0x71, 300, 100)).unwrap();
    typed::put(&mut s, &keys::order(&[0x13; 32]), &order(1, 0x72, 50, 50)).unwrap();
    hub.set_views(views_of(&s, None));
    let mine = ok(&hub, &format!("/v1/orders/by-maker/{}", h(&wallet(1))))["data"].clone();
    assert_eq!((mine["count"].clone(), mine["more"].clone()), (json!(2), json!(false)));
    let ids: Vec<J> = mine["orders"].as_array().unwrap().iter().map(|o| o["order"].clone()).collect();
    assert_eq!(ids, vec![json!(h32(&[0x11; 32])), json!(h32(&[0x13; 32]))]);
    let one = &mine["orders"][0];
    assert_eq!(one["maker"], h(&wallet(1)));
    assert_eq!((one["left"].clone(), one["priceNow"].clone()), (json!("3"), json!("100")));
    let work = ok(&hub, &format!("/v1/orders/by-work/{}", h32(&[0x71; 32])))["data"].clone();
    assert_eq!(work["count"], 2);
    // A falling price at the read's block time: 300 to 100 over 10 s, 1 s in.
    let falling = ok(&hub, &format!("/v1/orders/{}", h32(&[0x12; 32])))["data"].clone();
    assert_eq!(falling["priceNow"], "280");
    assert_eq!(get(&hub, &format!("/v1/orders/{}", h32(&[0x19; 32]))).status, 404);
    let capped = ok(&hub, &format!("/v1/orders/by-maker/{}?limit=1", h(&wallet(1))))["data"].clone();
    assert_eq!((capped["count"].clone(), capped["more"].clone()), (json!(1), json!(true)));
    // The rest from where the page stopped, the last order it read (0x12,
    // another maker's): the one order after it.
    assert_eq!(capped["next"], h32(&[0x12; 32]));
    let rest =
        ok(&hub, &format!("/v1/orders/by-maker/{}?limit=1&after={}", h(&wallet(1)), h32(&[0x12; 32])))["data"].clone();
    assert_eq!((rest["count"].clone(), rest["next"].clone()), (json!(1), J::Null));
    assert_eq!(rest["orders"][0]["order"], h32(&[0x13; 32]));
    assert_eq!(get(&hub, "/v1/orders/by-maker/0x12").status, 400);
}

/// The hub keeps each held fill's outcome once per block, and gives the
/// one of the block asked for.
#[test]
fn the_hub_keeps_fill_outcomes_by_block() {
    use chain_exec::handlers::market::FillOutcome;
    let hub = Hub::local();
    let f = FillOutcome { tx_id: [1; 32], buyer: [2; 32], units: 3, price: 5, back: 7, ..FillOutcome::default() };
    hub.add_fills(&[0xa1; 32], 10, std::slice::from_ref(&f));
    hub.add_fills(&[0xa1; 32], 10, std::slice::from_ref(&f));
    let other = FillOutcome { units: 0, back: 22, ..f.clone() };
    hub.add_fills(&[0xb2; 32], 10, std::slice::from_ref(&other));
    assert_eq!(hub.fill_outcome(&[1; 32], &[0xa1; 32]), Some(f));
    assert_eq!(hub.fill_outcome(&[1; 32], &[0xb2; 32]), Some(other));
    assert_eq!(hub.fill_outcome(&[1; 32], &[0xc3; 32]), None);
    assert_eq!(hub.fill_outcome(&[9; 32], &[0xa1; 32]), None);
}

/// The market screens' drafts as the node builds them (`POST /v1/draft`)
/// at a rule set with the 6529 NFT market, each as market.js asks for it
/// (principal null, an hour's validity, a wallet's own change): a listing
/// of a numbered unit, a falling listing of pooled units for one wallet,
/// a bid and a cancel of two listings. The typed data with its structs and
/// lists, the txId and the fee go into crates/node-ui/tools/market-drafts.json,
/// which tools/market14.test.mjs checks with checkMarketDraft against the
/// bodies market.js itself builds. So the page's table of types is tied to
/// chain-tx's schema and to how this node writes each value.
/// `MARKET_DRAFTS_WRITE=1` writes the file; otherwise it must be what the
/// node builds now.
#[test]
fn the_market_screens_drafts_are_the_nodes() {
    let mut views = views_of(&state(), None);
    views.schedule = Arc::new(schedule().map_rule_sets(|_| Rules::market_preview(NID)));
    let cur = h32(&Rules::market_preview(NID).currency_asset);
    let e18 = |n: u128| (n * 1_000_000_000_000_000_000).to_string();
    let x32 = |b: u8| h32(&[b; 32]);
    let no_fee = json!({ "recipient": x32(0), "bps": 0, "flat": "0" });
    let ends = (T0 + 30 * 86_400_000).to_string();
    let ask = |op: &str, body: J| json!({ "opType": op, "principal": null, "signer": h(&wallet(1)), "body": body, "validForMs": 3_600_000 });
    // a numbered unit at a fixed price; pooled units falling in price, for one
    // wallet; a bid; a cancel of two listings
    let one = json!({ "side": 1, "workId": x32(0xc3), "classIndex": 2, "serial": "7", "quantity": "1",
        "unitPrice": e18(3), "endUnitPrice": e18(3), "payAsset": cur, "startMs": "0", "expiresMs": ends,
        "taker": x32(0), "makerFee": no_fee, "bind": x32(0xb1), "minKeep": "0" });
    let pooled = json!({ "side": 1, "workId": x32(0xc3), "classIndex": 1, "serial": "0", "quantity": "3",
        "unitPrice": e18(2), "endUnitPrice": e18(1), "payAsset": cur, "startMs": "0", "expiresMs": ends,
        "taker": h32(&address_word(&wallet(2))), "makerFee": no_fee, "bind": x32(0xb2), "minKeep": "0" });
    let fill = json!({ "orderRef": x32(0x93), "quantity": "2", "serial": "0", "limit": e18(5), "takerFee": no_fee,
        "signed": "0x", "coSigs": [] });
    let cancel = json!({ "orders": [
        { "form": 1, "ref": x32(0x93), "startMs": "0", "expiresMs": "0" },
        { "form": 1, "ref": x32(0x96), "startMs": "0", "expiresMs": "0" } ] });
    let asks =
        [ask("ORDER_CREATE", one), ask("ORDER_CREATE", pooled), ask("ORDER_FILL", fill), ask("ORDER_CANCEL", cancel)];
    let drafts: Vec<J> = asks
        .iter()
        .map(|a| {
            let d = draft::build_draft(&views, a.as_object().unwrap(), None)
                .unwrap_or_else(|e| panic!("{}: {e:?}", a["opType"]));
            json!({ "request": a, "draft": d })
        })
        .collect();
    let now = views.made_ms.max(views.head.at.time_ms);
    let got = json!({ "now": now, "networkId": h32(&NID), "drafts": drafts });
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../node-ui/tools/market-drafts.json");
    let text = format!("{}\n", serde_json::to_string_pretty(&got).unwrap());
    if std::env::var_os("MARKET_DRAFTS_WRITE").is_some() {
        std::fs::write(&path, &text).unwrap();
    }
    let kept = std::fs::read_to_string(&path).unwrap_or_default().replace("\r\n", "\n");
    assert_eq!(
        kept, text,
        "crates/node-ui/tools/market-drafts.json is not what the node drafts; MARKET_DRAFTS_WRITE=1 writes it"
    );
}

/// Step 1 for a draft (P61 1.31, `draft::check_op`): at deliveryOpen 1 the
/// section's rule set drafts all four of the decision export and the
/// delivery jobs; at 0 it refuses DECISION_EXPORT and DELIVERY_JOB_FUND,
/// 422 naming deliveryOpen, and still drafts the claim and the settle; a
/// rule set that runs none of them says it doesn't run them.
#[test]
fn a_draft_reads_delivery_open() {
    use chain_tx::delivery::{self, OPS, STARTS};
    use chain_tx::rules::EthStart;
    let start = EthStart { number: 1, hash: [0x5a; 32], timestamp: 1 };
    let mut r = delivery::opened(Rules::bridge_preview([1; 32], start));
    let check = |r: &Rules, c: u16| draft::check_op(r, c, 1).map_err(|e| (e.status, e.code, e.message));
    for c in OPS {
        assert_eq!(check(&r, c), Ok(()), "0x{c:04X}");
    }
    r.delivery_open = 0;
    for c in OPS {
        if STARTS.contains(&c) {
            let message = format!(
                "deliveryOpen is 0: rule version {} starts no export and no delivery job (operation 0x{c:04x})",
                r.version
            );
            assert_eq!(check(&r, c), Err((422, "not_admitted", message)), "0x{c:04X}");
        } else {
            assert_eq!(check(&r, c), Ok(()), "0x{c:04X}");
        }
    }
    let message = "rule version 1 doesn't run operation 0x0d09 version 1".to_string();
    assert_eq!(check(&Rules::v1([1; 32]), OPS[0]), Err((422, "not_admitted", message)));
}

/// Step 1 for a draft of APPROVAL_PROVE (`draft::check_op`, P61 "6529
/// Approvals v2 on Ethereum"): the table's row 18 runs it, and its entry
/// gives approvalsContract zero, so step 1 refuses it (`approvals::runs`)
/// and the draft is 422 `not_admitted`, naming the gate. With the
/// contract's address it drafts; at rule version 17 it isn't run.
#[test]
fn a_draft_reads_the_approvals_gate() {
    use chain_tx::approvals::{self as ap, APPROVALS_CONTRACT, APPROVAL_PROVE};
    let row = |last: u32| {
        let mut r = Rules::v1([1; 32]);
        for v in 1..=last {
            r.version = v;
            r.define(chain_tx::versions::definition(v).expect("a row of the table"));
            if let Some(p) = chain_tx::versions::entry_params(v) {
                assert!(r.apply_params(&p).is_ok(), "rule version {v}'s entry");
            }
        }
        r
    };
    let check = |r: &Rules| draft::check_op(r, APPROVAL_PROVE, 1).map_err(|e| (e.status, e.code, e.message));
    let r18 = row(ap::RULE_VERSION);
    assert_eq!(r18.version, 18);
    assert!(r18.accepts_op(APPROVAL_PROVE, 1) && !ap::gate_open(&r18), "row 18 runs it, the gate shut");
    let message = "approvalsContract is zero: rule version 18 takes no APPROVAL_PROVE (operation 0x0128)".to_string();
    assert_eq!(check(&r18), Err((422, "not_admitted", message)));
    assert_eq!(check(&Rules { approvals_contract: APPROVALS_CONTRACT, ..r18 }), Ok(()));
    let message = "rule version 17 doesn't run operation 0x0128 version 1".to_string();
    assert_eq!(check(&row(17)), Err((422, "not_admitted", message)));
}

#[test]
fn tdh_details_require_scope_and_keep_cutoff_groups_separate() {
    let hub = hub("details");
    let s = state();
    let applied: TdhDay = typed::get(&s, &keys::tdh_day(TDH_DAY)).unwrap();
    hub.set_views(views_of(&s, None));
    let path = format!("/v1/tdh/days/3/details/{}", h(&wallet(1)));
    let single = format!("{path}?scope=wallet");
    let group = format!("{path}?scope=cluster");
    assert_eq!(get(&hub, &path).status, 400);
    assert_eq!(get(&hub, &format!("{path}?scope=profile")).status, 400);
    assert_eq!(get(&hub, &single).status, 404);
    let held = Arc::new(chain_node::engine::daily::details::fixture_with_roots(
        wallet(1),
        wallet(2),
        [0x11; 32],
        applied.wallet_root,
        applied.token_root,
    ));
    hub.set_details(Arc::new(move |day, w, t| {
        (day == TDH_DAY && *w == applied.wallet_root && *t == applied.token_root).then(|| held.clone())
    }));
    let wallet_data = ok(&hub, &single)["data"].clone();
    assert_eq!(wallet_data["figures"]["tdh"], "1000");
    assert_eq!(wallet_data["figures"]["wallets"], json!([h(&wallet(1))]));
    let profile = ok(&hub, &format!("/v1/identities/{}/tdh?breakdown=true", h32(&pid(1))));
    let part = &profile["data"]["breakdown"]["parts"][0];
    assert_eq!(part["kind"], "whole");
    assert_eq!(part["creditedTdh"], "3000");
    assert_eq!(part["figures"]["tdh"], "3000");
    assert_eq!(part["figures"]["rateE4"], "24600");
    let page = ok(&hub, &format!("{group}&limit=1"));
    assert_eq!(page, ok(&hub, &format!("{group}&limit=0")));
    assert_eq!(ok(&hub, &group), ok(&hub, &format!("{group}&limit=101")));
    let d = &page["data"];
    assert_eq!(d["scope"], "cluster");
    assert_eq!(d["figures"]["wallets"], json!([h(&wallet(1)), h(&wallet(2))]));
    assert_eq!(d["figures"]["tdh"], "3000");
    assert_eq!(d["figures"]["rateE4"], "24600");
    assert_eq!(d["figures"]["boost"]["multiplierCents"], "100");
    assert_eq!(d["rows"][0]["rateE4"], "12300");
    assert_eq!(d["rows"][0]["tokenId"], "1");
    assert_eq!(page["next"], "1");
    let last = ok(&hub, &format!("{group}&after=1"));
    assert_eq!(last["data"]["rows"][0]["tokenId"], "2");
    assert_eq!(last["next"], J::Null);
    assert_eq!(get(&hub, &format!("{group}&after=3")).status, 400);
    assert_eq!(get(&hub, &format!("{group}&after=-1")).status, 400);
    assert_eq!(get(&hub, &group.replace("/3/", "/2/")).status, 404);
    assert_eq!(get(&hub, &group.replace(&h(&wallet(1)), &h(&wallet(7)))).status, 404);
}
