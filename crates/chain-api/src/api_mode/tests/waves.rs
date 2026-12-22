//! Rule version 7's routes over a state built here with imported (LEGACY)
//! and native records: waves and the relays' rights, groups and their
//! stored lists, roles, decisions and their live leaderboard, entries,
//! votes, results, pauses, polls, wave REP, legacy ids, the import's
//! cursor; the chain tag, block times, the feed's families; and drafts of
//! row-7 operations under the row-7 preview rule set.

use chain_exec::decisions::{entry_status, phase, status, RANK};
use chain_exec::typed::{
    Decision, DecisionEntryAt, DecisionPolicy, Entry, EntryHistory, Group, GroupDef, Moderation, Pause, PauseAt, Poll,
    PollBallot, PollCount, ResultRecord, RoleGrant, Vote, VoteAt, VoterBudget, Wave, WavePolicy, WavesImport, Winner,
};
use chain_tx::ids::{kind as object_kind, legacy_object_id};
use chain_tx::wave_ops::{group, origin, role, wave, Clause, DecisionConfig, GroupRef, Member};

use super::*;

const HOUR: u64 = 3_600_000;
const U_GROUP: [u8; 16] = [0x21; 16];
const U_WAVE: [u8; 16] = [0x31; 16];
const U_DECISION: [u8; 16] = [0x41; 16];
const U_ENTRY: [u8; 16] = [0x51; 16];

fn g1() -> B32 {
    legacy_object_id(&U_GROUP, object_kind::GROUP)
}
fn g2() -> B32 {
    [0x62; 32]
}
fn w1() -> B32 {
    legacy_object_id(&U_WAVE, object_kind::WAVE)
}
fn w2() -> B32 {
    [0x72; 32]
}
fn d1() -> B32 {
    legacy_object_id(&U_DECISION, object_kind::DECISION)
}
fn e1() -> B32 {
    legacy_object_id(&U_ENTRY, object_kind::ENTRY)
}
fn e2() -> B32 {
    [0x82; 32]
}
fn e3() -> B32 {
    [0x83; 32]
}
fn p1() -> B32 {
    [0x91; 32]
}

/// The read's block time: the finalized point's (slot 10).
fn tau() -> u64 {
    schedule().slot_start_ms(10).unwrap()
}

fn gref(g: B32, version: u32) -> GroupRef {
    GroupRef { group_id: g, version }
}

fn legacy(s: &mut State, kind: u8, uuid: &[u8; 16], id: &B32) {
    typed::put(s, &keys::legacy_id(kind, uuid), &LegacyId { object_id: *id, reservation: None }).unwrap();
}

/// `state()`'s identities A (TDH 3,000), B and C, plus D (wallet 5), and:
/// - G1, imported: A TDH clause of at least 1,000 (A only);
/// - G2, native: version 1 lists A inline; version 2 stores B and C's
///   wallet (LIST_ONLY);
/// - W1, imported, public, posting by G1, administered by G2, controller
///   A; B a moderator, D an ADMIN grant that expired; wave REP from B;
/// - W2, native, CLOSED, members-only (G2 at version 1), controller B;
/// - D1 in W1, imported, a counted RANK decision with a one-hour time
///   lock: E1 (A's, 100 since two hours) and E2 (B's, 300 since half an
///   hour) ACTIVE, E3 (C's) a past winner; votes from A and B; a pause;
///   a result;
/// - P1, a poll in W1 with one ballot.
fn waves_state() -> State {
    let mut s = state();
    let (a, b, c, d) = (pid(1), pid(2), pid(3), pid(4));
    identity(&mut s, &d, &[wallet(5)], "");
    let t = tau();
    typed::put(
        &mut s,
        &keys::waves_import(),
        &WavesImport { file_hash: [9; 32], count: 20, next: 20, start_ms: T0, done_height: 5 },
    )
    .unwrap();
    // Groups.
    let tdh = Clause { metric: group::TDH, category: ZERO32, rater: ZERO32, min: 1_000, max: 1_000_000_000 };
    typed::put(
        &mut s,
        &keys::group(&g1()),
        &Group { version: 1, controller: a, visibility: group::PUBLIC, active_from: T0, origin: origin::LEGACY },
    )
    .unwrap();
    typed::put(
        &mut s,
        &keys::group_def(&g1(), 1),
        &GroupDef {
            predicate_mode: group::ALL_CLAUSES,
            clauses: vec![tdh],
            activation_height: 5,
            ..GroupDef::default()
        },
    )
    .unwrap();
    legacy(&mut s, 2, &U_GROUP, &g1());
    typed::put(
        &mut s,
        &keys::group(&g2()),
        &Group { version: 2, controller: b, visibility: group::PUBLIC, active_from: T0, origin: origin::NATIVE },
    )
    .unwrap();
    typed::put(
        &mut s,
        &keys::group_def(&g2(), 1),
        &GroupDef {
            predicate_mode: group::LIST_ONLY,
            includes: vec![Member { kind: group::PRINCIPAL, value: a }],
            activation_height: 6,
            ..GroupDef::default()
        },
    )
    .unwrap();
    typed::put(
        &mut s,
        &keys::group_def(&g2(), 2),
        &GroupDef { predicate_mode: group::LIST_ONLY, stored_includes: 2, activation_height: 7, ..GroupDef::default() },
    )
    .unwrap();
    records::write(&mut s, &keys::group_member(&g2(), 2, group::INCLUDE, group::PRINCIPAL, &b), vec![]).unwrap();
    let c_wallet = address_word(&wallet(4));
    records::write(&mut s, &keys::group_member(&g2(), 2, group::INCLUDE, group::ADDRESS, &c_wallet), vec![]).unwrap();
    // Waves.
    typed::put(
        &mut s,
        &keys::wave(&w1()),
        &Wave {
            version: 1,
            controller: a,
            wave_type: wave::CHAT,
            status: wave::OPEN,
            read_group: GroupRef::default(),
            post_group: gref(g1(), 0),
            admin_group: gref(g2(), 0),
            policy_version: 1,
            policy_hash: [0x55; 32],
            metadata_cid: vec![1, 0x55, 0x12, 0x20],
            decisions: 1,
            origin: origin::LEGACY,
        },
    )
    .unwrap();
    typed::put(
        &mut s,
        &keys::wave_policy(&w1(), 1),
        &WavePolicy {
            read_group: GroupRef::default(),
            post_group: gref(g1(), 0),
            admin_group: gref(g2(), 0),
            activation_height: 5,
        },
    )
    .unwrap();
    legacy(&mut s, 3, &U_WAVE, &w1());
    chain_exec::numbers::assign(&mut s, chain_exec::numbers::kind::WAVE, &ZERO32, &w1(), 5).unwrap();
    typed::put(
        &mut s,
        &keys::wave(&w2()),
        &Wave {
            version: 2,
            controller: b,
            wave_type: wave::CHAT,
            status: wave::CLOSED,
            read_group: gref(g2(), 1),
            post_group: gref(g2(), 1),
            admin_group: GroupRef::default(),
            policy_version: 1,
            origin: origin::NATIVE,
            ..Wave::default()
        },
    )
    .unwrap();
    chain_exec::numbers::assign(&mut s, chain_exec::numbers::kind::WAVE, &ZERO32, &w2(), 8).unwrap();
    typed::put(
        &mut s,
        &keys::role_grant(&w1(), role::MODERATOR, &b),
        &RoleGrant { version: 1, granted_by: a, expires_at: 0 },
    )
    .unwrap();
    typed::put(
        &mut s,
        &keys::role_grant(&w1(), role::ADMIN, &d),
        &RoleGrant { version: 1, granted_by: a, expires_at: 1 },
    )
    .unwrap();
    typed::put(
        &mut s,
        &keys::moderation(&w1(), &e3()),
        &Moderation {
            action: wave::DISQUALIFY,
            version: 1,
            policy_version: 1,
            until: 0,
            decided_by: b,
            reason_hash: [0x77; 32],
        },
    )
    .unwrap();
    // Wave REP: B rates W1 40 in "Builder".
    let cat = chain_tx::ids::category_id("Builder");
    typed::put(
        &mut s,
        &keys::rating(&b, 3, 2, &w1(), &cat),
        &chain_exec::typed::Rating { value: 40, updated_height: 8, via_grant: ZERO32, index: 0 },
    )
    .unwrap();
    records::write(&mut s, &keys::rating_by_target(2, &w1(), 3, &cat, &b), vec![]).unwrap();
    typed::put(&mut s, &keys::rating_total(2, &w1(), 3, &cat), &RatingTotal { sum: 40, raters: 1 }).unwrap();
    typed::put(&mut s, &keys::rating_total(2, &w1(), 3, &ALL), &RatingTotal { sum: 40, raters: 1 }).unwrap();
    // The decision.
    let config = DecisionConfig {
        kind: RANK,
        credit_source: 1,
        credit_scope: 1,
        credit_mode: 1,
        max_vote: 1_000_000,
        first_result: T0 + 1,
        time_lock: HOUR,
        winners_per_result: 1,
        max_entries_per_author: 3,
        ballots: 1,
        ..DecisionConfig::default()
    };
    typed::put(
        &mut s,
        &keys::decision(&d1()),
        &Decision {
            wave_id: w1(),
            config_version: 1,
            status: status::PUBLISHED,
            origin: origin::LEGACY,
            submit_group: GroupRef::default(),
            vote_group: GroupRef::default(),
            config: config.clone(),
            next_occurrence: 2,
            next_result_time: t + 24 * HOUR,
            phase: phase::OPEN,
            active_entries: 2,
            pause_seq: 1,
            live_pauses: 1,
            ..Decision::default()
        },
    )
    .unwrap();
    typed::put(
        &mut s,
        &keys::decision_policy(&d1(), 1),
        &DecisionPolicy {
            metadata_cid: vec![1, 0x55, 0x12, 0x21],
            config,
            activation_height: 5,
            ..DecisionPolicy::default()
        },
    )
    .unwrap();
    legacy(&mut s, 4, &U_DECISION, &d1());
    typed::put(
        &mut s,
        &keys::pause(&d1(), 1),
        &Pause { start: t + HOUR, end: t + 2 * HOUR, reason: 1, version: 1, status: 1 },
    )
    .unwrap();
    typed::put(&mut s, &keys::pause_at(&d1(), 0), &PauseAt { pause_id: 1, start: t + HOUR, end: t + 2 * HOUR })
        .unwrap();
    // Entries: E1 at 100 from two hours ago, E2 at 300 from half an hour.
    let entry = |author: B32, total: i128, since: u64, list_index: u32, st: u8| Entry {
        decision_id: d1(),
        author,
        version: 1,
        origin: origin::NATIVE,
        manifest_hash: [0x44; 32],
        status: st,
        total,
        integral: 0,
        t_last: since,
        last_increase_time: since,
        last_increase_height: 7,
        history_first: 0,
        history_next: 1,
        list_index,
        created_ms: T0,
        ..Entry::default()
    };
    typed::put(&mut s, &keys::entry(&e1()), &entry(a, 100, t - 2 * HOUR, 0, entry_status::ACTIVE)).unwrap();
    typed::put(&mut s, &keys::entry(&e2()), &entry(b, 300, t - HOUR / 2, 1, entry_status::ACTIVE)).unwrap();
    typed::put(&mut s, &keys::entry(&e3()), &Entry { rank: 1, ..entry(c, 0, T0, 0, entry_status::WINNER) }).unwrap();
    legacy(&mut s, 5, &U_ENTRY, &e1());
    for (e, total, since) in [(e1(), 100, t - 2 * HOUR), (e2(), 300, t - HOUR / 2), (e3(), 0, T0)] {
        typed::put(&mut s, &keys::entry_history(&e, 0), &EntryHistory { t: since, total_after: total, integral_at: 0 })
            .unwrap();
    }
    typed::put(&mut s, &keys::decision_entry_at(&d1(), 0), &DecisionEntryAt { entry_id: e1() }).unwrap();
    typed::put(&mut s, &keys::decision_entry_at(&d1(), 1), &DecisionEntryAt { entry_id: e2() }).unwrap();
    // Votes: A 200 on E2; B 100 on E1 and 100 on E2.
    let vote = |v: i64, index: u32| Vote { value: v, updated_height: 7, index };
    typed::put(&mut s, &keys::vote(&a, &d1(), &e2()), &vote(200, 0)).unwrap();
    typed::put(&mut s, &keys::vote(&b, &d1(), &e1()), &vote(100, 0)).unwrap();
    typed::put(&mut s, &keys::vote(&b, &d1(), &e2()), &vote(100, 1)).unwrap();
    typed::put(&mut s, &keys::vote_at(&a, &d1(), 0), &VoteAt { entry_id: e2() }).unwrap();
    typed::put(&mut s, &keys::vote_at(&b, &d1(), 0), &VoteAt { entry_id: e1() }).unwrap();
    typed::put(&mut s, &keys::vote_at(&b, &d1(), 1), &VoteAt { entry_id: e2() }).unwrap();
    let budget = |spent: u64, n: u32, i: u32| VoterBudget {
        spent,
        active_votes: n,
        walked_height: 7,
        scan_index: i,
        peak: spent,
    };
    typed::put(&mut s, &keys::voter_budget(&a, &d1()), &budget(200, 1, 0)).unwrap();
    typed::put(&mut s, &keys::voter_budget(&b, &d1()), &budget(200, 2, 1)).unwrap();
    // A past result: E3 won.
    typed::put(
        &mut s,
        &keys::result(&d1(), T0 + 1),
        &ResultRecord {
            occurrence: 1,
            status: 2,
            winners: vec![Winner { entry_id: e3(), rank: 1, score: 77, ..Winner::default() }],
            outcome_hash: [0x66; 32],
            settled_height: 4,
            stage: 3,
            origin: origin::LEGACY,
            ..ResultRecord::default()
        },
    )
    .unwrap();
    // A poll in W1: options 0 and 2 chosen once.
    typed::put(
        &mut s,
        &keys::poll(&p1()),
        &Poll {
            wave_id: w1(),
            options_hash: [0x99; 32],
            option_count: 3,
            max_choices: 2,
            close_time: t + HOUR,
            snapshot_day: TDH_DAY,
            status: 1,
            ballots: 1,
            tallies: vec![1, 0, 1],
            origin: origin::NATIVE,
            ..Poll::default()
        },
    )
    .unwrap();
    typed::put(&mut s, &keys::poll_ballot(&p1(), &[0x11; 32]), &PollBallot { selection: 0b101, version: 1 }).unwrap();
    typed::put(&mut s, &keys::poll_count(&w1()), &PollCount { open: 1 }).unwrap();
    s
}

fn waves_hub(name: &str) -> Arc<Hub> {
    let hub = Hub::open(&dir(name)).unwrap();
    hub.set_views(views_of(&waves_state(), None));
    hub.add_tdh(TdhHeld::of(&held_lists(), TDH_DAY).unwrap());
    hub
}

fn uuid(u: &[u8; 16]) -> String {
    reads::uuid_text(u)
}

#[test]
fn a_wave_reads_by_id_legacy_id_and_number_and_the_relays_rights_follow_its_groups() {
    let hub = waves_hub("waves-rights");
    let w = ok(&hub, &format!("/v1/waves/{}", h32(&w1())));
    let d = &w["data"];
    assert_eq!((d["status"].clone(), d["readGroup"]["groupId"].clone()), (json!("open"), json!(h32(&ZERO32))));
    assert_eq!(
        (d["postGroup"]["groupId"].clone(), d["adminGroup"]["groupId"].clone()),
        (json!(h32(&g1())), json!(h32(&g2())))
    );
    assert_eq!(
        (d["legacyId"].clone(), d["number"].clone(), d["origin"].clone()),
        (json!(uuid(&U_WAVE)), json!(1), json!("legacy"))
    );
    assert_eq!(
        (d["membersOnly"].clone(), d["openPolls"].clone(), d["decisions"].clone()),
        (json!(false), json!(1), json!(1))
    );
    assert_eq!(ok(&hub, &format!("/v1/waves/by-legacy/{}", uuid(&U_WAVE)))["data"], *d);
    assert_eq!(ok(&hub, "/v1/waves/by-number/1")["data"], *d);
    assert_eq!(ok(&hub, &format!("/v1/waves/{}?height=10", h32(&w1())))["read"]["height"], 10);
    let w2j = ok(&hub, &format!("/v1/waves/{}", h32(&w2())))["data"].clone();
    assert_eq!(
        (w2j["status"].clone(), w2j["membersOnly"].clone(), w2j["number"].clone()),
        (json!("closed"), json!(true), json!(2))
    );
    assert_eq!(get(&hub, &format!("/v1/waves/{}", h32(&[0x7f; 32]))).status, 404);
    assert_eq!(get(&hub, "/v1/waves/0x12").status, 400);
    // The list pages by wave id.
    let p = ok(&hub, "/v1/waves?limit=1");
    let first = p["data"][0]["waveId"].as_str().unwrap().to_string();
    let next = p["next"].as_str().unwrap().to_string();
    assert_eq!(next, first);
    let rest = ok(&hub, &format!("/v1/waves?after={next}"));
    assert_eq!((rest["data"].as_array().unwrap().len(), rest["next"].clone()), (1, J::Null));

    let rights = |w: B32, p: B32| ok(&hub, &format!("/v1/waves/{}/rights/{}", h32(&w), h32(&p)))["data"].clone();
    // A: TDH 3,000 passes G1's clause; the controller manages.
    let r = rights(w1(), pid(1));
    assert_eq!((r["canRead"].clone(), r["canPost"].clone()), (json!(true), json!(true)));
    assert_eq!((r["isManager"].clone(), r["manages"].clone()), (json!(true), json!("controller")));
    // B: no TDH, so no posting; manages through G2's stored list.
    let r = rights(w1(), pid(2));
    assert_eq!((r["canRead"].clone(), r["canPost"].clone()), (json!(true), json!(false)));
    assert_eq!((r["manages"].clone(), r["isModerator"].clone()), (json!("admin_group"), json!(true)));
    // C: in G2 by its wallet's ADDRESS record.
    assert_eq!(rights(w1(), pid(3))["manages"], "admin_group");
    // D: an expired ADMIN grant manages nothing.
    let r = rights(w1(), pid(4));
    assert_eq!(
        (r["isManager"].clone(), r["isModerator"].clone(), r["canPost"].clone()),
        (json!(false), json!(false), json!(false))
    );
    // W2: members-only by G2 at version 1 (A inline), CLOSED.
    let r = rights(w2(), pid(1));
    assert_eq!(
        (r["canRead"].clone(), r["canPost"].clone(), r["waveOpen"].clone()),
        (json!(true), json!(false), json!(false))
    );
    assert_eq!(rights(w2(), pid(2))["canRead"], false, "B is in version 2's list, not version 1's");
    assert_eq!(get(&hub, &format!("/v1/waves/{}/rights/{}", h32(&w1()), h32(&pid(9)))).status, 404);
    assert_eq!(get(&hub, &format!("/v1/waves/{}/rights/{}", h32(&[0x7f; 32]), h32(&pid(1)))).status, 404);
    // Without the read's TDH day copied, a TDH clause can't be read.
    let bare = Hub::open(&dir("waves-rights-bare")).unwrap();
    bare.set_views(views_of(&waves_state(), None));
    let r = get(&bare, &format!("/v1/waves/{}/rights/{}", h32(&w1()), h32(&pid(1))));
    assert_eq!((r.status, r.json()["error"]["code"].clone()), (503, json!("unavailable")));
}

/// An admin group that would include every identity (ALL_CLAUSES, no
/// clause) gives no one manager rights, its listed members neither: the
/// relays' rights read as the chain's isManager does.
#[test]
fn an_admin_group_that_admits_everyone_gives_no_manager_rights() {
    let mut s = waves_state();
    let g3 = [0x63; 32];
    typed::put(
        &mut s,
        &keys::group(&g3),
        &Group { version: 1, controller: pid(1), visibility: group::PUBLIC, active_from: T0, origin: origin::NATIVE },
    )
    .unwrap();
    let includes = vec![Member { kind: group::PRINCIPAL, value: pid(2) }];
    let def = GroupDef { predicate_mode: group::ALL_CLAUSES, includes, activation_height: 6, ..GroupDef::default() };
    typed::put(&mut s, &keys::group_def(&g3, 1), &def).unwrap();
    let w: Wave = typed::get(&s, &keys::wave(&w1())).unwrap();
    typed::put(&mut s, &keys::wave(&w1()), &Wave { admin_group: gref(g3, 0), ..w }).unwrap();
    let hub = Hub::open(&dir("waves-rights-everyone")).unwrap();
    hub.set_views(views_of(&s, None));
    hub.add_tdh(TdhHeld::of(&held_lists(), TDH_DAY).unwrap());
    let rights = |p: B32| ok(&hub, &format!("/v1/waves/{}/rights/{}", h32(&w1()), h32(&p)))["data"].clone();
    // B is listed and a moderator by grant: no manager.
    let r = rights(pid(2));
    assert_eq!(
        (r["isManager"].clone(), r["manages"].clone(), r["isModerator"].clone()),
        (json!(false), J::Null, json!(true))
    );
    assert_eq!(rights(pid(3))["isManager"], false, "C, in no list");
    assert_eq!(rights(pid(1))["manages"], "controller");
}

#[test]
fn status_names_the_chain_tag_and_blocks_give_their_times() {
    let hub = waves_hub("waves-status");
    assert_eq!(get(&hub, "/v1/status").json()["data"]["chainTag"], J::Null);
    hub.set_chain_tag([0xab; 8]);
    assert_eq!(get(&hub, "/v1/status").json()["data"]["chainTag"], "abababababababab");
    hub.add_block(10, 10, [0x10; 32]);
    hub.add_block(9, 9, [0x09; 32]);
    let b = ok(&hub, "/v1/blocks/10")["data"].clone();
    assert_eq!(b, json!({ "height": 10, "slot": 10, "time": tau(), "root": h32(&[0x10; 32]) }));
    assert_eq!(ok(&hub, "/v1/blocks/9")["data"]["root"], h32(&[0x09; 32]), "each height its own block's root");
    assert_eq!(get(&hub, "/v1/blocks/8").status, 404, "not seen");
    hub.add_block(11, 11, [0x11; 32]);
    assert_eq!(get(&hub, "/v1/blocks/11").status, 404, "above the read's finalized height");
}

#[test]
fn groups_read_with_their_versions_stored_lists_and_membership() {
    let hub = waves_hub("waves-groups");
    let g = ok(&hub, &format!("/v1/groups/{}", h32(&g2())))["data"].clone();
    assert_eq!(
        (g["version"].clone(), g["origin"].clone(), g["legacyId"].clone()),
        (json!(2), json!("native"), J::Null)
    );
    assert_eq!(
        (g["definition"]["predicateMode"].clone(), g["definition"]["storedIncludes"].clone()),
        (json!("list_only"), json!(2))
    );
    let vs = ok(&hub, &format!("/v1/groups/{}/versions", h32(&g2())))["data"].clone();
    assert_eq!(vs.as_array().unwrap().len(), 2);
    assert_eq!(vs[0]["includes"], json!([{ "kind": "principal", "value": h32(&pid(1)) }]));
    let m = ok(&hub, &format!("/v1/groups/{}/members", h32(&g2())))["data"].clone();
    assert_eq!(m["version"], 2);
    assert_eq!(
        m["members"],
        json!([
            { "kind": "principal", "value": h32(&pid(2)), "list": "include" },
            { "kind": "address", "value": h(&wallet(4)), "list": "include" },
        ])
    );
    let p = ok(&hub, &format!("/v1/groups/{}/members?limit=1", h32(&g2())));
    let more = ok(&hub, &format!("/v1/groups/{}/members?after={}", h32(&g2()), p["next"].as_str().unwrap()));
    assert_eq!(more["data"]["members"][0]["kind"], "address");
    let is = |g: B32, p: B32, q: &str| {
        ok(&hub, &format!("/v1/groups/{}/members/{}{q}", h32(&g), h32(&p)))["data"]["member"].clone()
    };
    assert_eq!(is(g2(), pid(2), ""), true);
    assert_eq!(is(g2(), pid(1), ""), false);
    assert_eq!(is(g2(), pid(1), "?version=1"), true);
    assert_eq!(is(g1(), pid(1), ""), true);
    assert_eq!(is(g1(), pid(3), ""), false);
    let g1j = ok(&hub, &format!("/v1/groups/by-legacy/{}", uuid(&U_GROUP)))["data"].clone();
    assert_eq!((g1j["groupId"].clone(), g1j["legacyId"].clone()), (json!(h32(&g1())), json!(uuid(&U_GROUP))));
    assert_eq!(g1j["definition"]["clauses"][0]["metric"], "tdh");
    assert_eq!(g1j["definition"]["clauses"][0]["min"], "1000");
    assert_eq!(ok(&hub, "/v1/groups")["data"].as_array().unwrap().len(), 2);
}

#[test]
fn a_waves_roles_policies_moderation_and_rep_read_by_range() {
    let hub = waves_hub("waves-roles");
    let roles = ok(&hub, &format!("/v1/waves/{}/roles", h32(&w1())))["data"].clone();
    let rows = roles.as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        (rows[0]["role"].clone(), rows[0]["principalId"].clone(), rows[0]["live"].clone()),
        (json!("admin"), json!(h32(&pid(4))), json!(false))
    );
    assert_eq!((rows[1]["role"].clone(), rows[1]["live"].clone()), (json!("moderator"), json!(true)));
    assert_eq!(
        ok(&hub, &format!("/v1/waves/{}/roles?role=moderator", h32(&w1())))["data"].as_array().unwrap().len(),
        1
    );
    let pol = ok(&hub, &format!("/v1/waves/{}/policies", h32(&w1())))["data"].clone();
    assert_eq!((pol[0]["version"].clone(), pol[0]["postGroup"]["groupId"].clone()), (json!(1), json!(h32(&g1()))));
    let m = ok(&hub, &format!("/v1/waves/{}/moderation", h32(&w1())))["data"].clone();
    assert_eq!((m[0]["subjectId"].clone(), m[0]["action"].clone()), (json!(h32(&e3())), json!("disqualify")));
    // Wave REP: the category's total and ALL's; B's rating.
    let rep = ok(&hub, &format!("/v1/waves/{}/rep", h32(&w1())))["data"].clone();
    assert_eq!(rep.as_array().unwrap().len(), 2);
    assert_eq!((rep[0]["category"]["name"].clone(), rep[0]["total"].clone()), (json!("Builder"), json!("40")));
    assert_eq!(rep[1]["category"]["name"], "ALL");
    let ratings = ok(&hub, &format!("/v1/waves/{}/rep/ratings", h32(&w1())))["data"].clone();
    assert_eq!((ratings[0]["rater"].clone(), ratings[0]["value"].clone()), (json!(h32(&pid(2))), json!(40)));
    let by = ok(&hub, &format!("/v1/waves/rep/by-rater/{}", h32(&pid(2))))["data"].clone();
    assert_eq!(by[0]["waveId"], h32(&w1()));
    let via = ok(&hub, &format!("/v1/ratings/by-rater/{}?matter=wave", h32(&pid(2))))["data"].clone();
    assert_eq!((via[0]["matter"].clone(), via[0]["targetKind"].clone()), (json!("wave"), json!(2)));
    // The import's cursor and the legacy ids.
    let imp = ok(&hub, "/v1/waves/import")["data"].clone();
    assert_eq!((imp["completed"].clone(), imp["count"].clone()), (json!(true), json!(20)));
    let l = ok(&hub, &format!("/v1/legacy/wave/{}", uuid(&U_WAVE)))["data"].clone();
    assert_eq!(l["objectId"], h32(&w1()));
    assert_eq!(ok(&hub, &format!("/v1/legacy/3/{}", uuid(&U_WAVE)))["data"], l);
    assert_eq!(get(&hub, &format!("/v1/legacy/wave/{}", uuid(&[0x01; 16]))).status, 404);
    assert_eq!(get(&hub, &format!("/v1/legacy/badge/{}", uuid(&U_WAVE))).status, 400);
}

/// An identity's wave REP (`/v1/waves/rep/by-rater/{p}`, which lending TDH
/// sums on the local API): at most 500 rows a page whatever the limit asks
/// (MAX_PAGE), and the cursor to the rest.
#[test]
fn a_raters_wave_rep_comes_500_rows_a_page() {
    let mut s = waves_state();
    let rater = pid(9);
    let cat = chain_tx::ids::category_id("Builder");
    for i in 0..501u32 {
        let mut wave = [0x5d; 32];
        wave[28..].copy_from_slice(&i.to_be_bytes());
        typed::put(
            &mut s,
            &keys::rating(&rater, 3, 2, &wave, &cat),
            &chain_exec::typed::Rating { value: 1, updated_height: 8, via_grant: ZERO32, index: 0 },
        )
        .unwrap();
    }
    let hub = Hub::open(&dir("waves-rep-page")).unwrap();
    hub.set_views(views_of(&s, None));
    let path = format!("/v1/waves/rep/by-rater/{}", h32(&rater));
    let first = ok(&hub, &format!("{path}?limit=10000"));
    assert_eq!(first["data"].as_array().unwrap().len(), crate::api_mode::waves::MAX_PAGE);
    let next = first["next"].as_str().expect("a cursor to the rest").to_string();
    let rest = ok(&hub, &format!("{path}?limit=10000&after={next}"));
    assert_eq!((rest["data"].as_array().unwrap().len(), rest["next"].clone()), (1, J::Null));
    assert_eq!(ok(&hub, &format!("{path}?limit=3"))["data"].as_array().unwrap().len(), 3);
}

#[test]
fn a_decision_reads_with_its_entries_votes_results_pauses_and_live_leaderboard() {
    let hub = waves_hub("waves-decisions");
    let d = ok(&hub, &format!("/v1/decisions/{}", h32(&d1())))["data"].clone();
    assert_eq!(
        (d["status"].clone(), d["kind"].clone(), d["due"].clone(), d["counted"].clone()),
        (json!("published"), json!("rank"), json!(false), json!(true))
    );
    assert_eq!((d["legacyId"].clone(), d["waveId"].clone()), (json!(uuid(&U_DECISION)), json!(h32(&w1()))));
    assert_eq!((d["config"]["timeLock"].clone(), d["config"]["kind"].clone()), (json!("3600000"), json!(1)));
    assert_eq!(d["metadataCid"], "0x01551221");
    assert_eq!(ok(&hub, &format!("/v1/decisions/by-legacy/{}", uuid(&U_DECISION)))["data"], d);
    let in_wave = ok(&hub, &format!("/v1/waves/{}/decisions", h32(&w1())))["data"].clone();
    assert_eq!(in_wave[0]["decisionId"], h32(&d1()));
    // The live board: E2 scores 300 x half an hour over the hour's lock,
    // 150; E1 100 over the whole hour.
    let b = ok(&hub, &format!("/v1/decisions/{}/leaderboard", h32(&d1())))["data"].clone();
    assert_eq!(
        (b["by"].clone(), b["scoredAt"].clone(), b["count"].clone()),
        (json!("time_weighted_score"), json!(tau()), json!(2))
    );
    let rows = b["rows"].as_array().unwrap();
    assert_eq!(
        (rows[0]["entryId"].clone(), rows[0]["score"].clone(), rows[0]["rank"].clone()),
        (json!(h32(&e2())), json!("150"), json!(1))
    );
    assert_eq!(
        (rows[1]["entryId"].clone(), rows[1]["score"].clone(), rows[1]["total"].clone()),
        (json!(h32(&e1())), json!("100"), json!("100"))
    );
    assert_eq!(rows[1]["legacyId"], uuid(&U_ENTRY));
    // Entries: ACTIVE in list order; all of them by id.
    let active = ok(&hub, &format!("/v1/decisions/{}/entries?status=active&limit=1", h32(&d1())));
    assert_eq!((active["data"][0]["entryId"].clone(), active["next"].clone()), (json!(h32(&e1())), json!("1")));
    let active2 = ok(&hub, &format!("/v1/decisions/{}/entries?status=active&after=1", h32(&d1())));
    assert_eq!((active2["data"][0]["entryId"].clone(), active2["next"].clone()), (json!(h32(&e2())), J::Null));
    let all = ok(&hub, &format!("/v1/decisions/{}/entries", h32(&d1())))["data"].clone();
    let mut want = vec![h32(&e1()), h32(&e2()), h32(&e3())];
    want.sort();
    assert_eq!(
        all.as_array().unwrap().iter().map(|e| e["entryId"].as_str().unwrap().to_string()).collect::<Vec<_>>(),
        want
    );
    let e = ok(&hub, &format!("/v1/entries/{}", h32(&e2())))["data"].clone();
    assert_eq!(
        (e["score"].clone(), e["status"].clone(), e["author"].clone()),
        (json!("150"), json!("active"), json!(h32(&pid(2))))
    );
    assert_eq!(ok(&hub, &format!("/v1/entries/{}", h32(&e3())))["data"]["score"], J::Null);
    assert_eq!(ok(&hub, &format!("/v1/entries/by-legacy/{}", uuid(&U_ENTRY)))["data"]["entryId"], h32(&e1()));
    assert_eq!(ok(&hub, &format!("/v1/entries/by-author/{}", h32(&pid(3))))["data"][0]["entryId"], h32(&e3()));
    let hist = ok(&hub, &format!("/v1/entries/{}/history", h32(&e1())))["data"].clone();
    assert_eq!((hist[0]["seq"].clone(), hist[0]["totalAfter"].clone()), (json!(0), json!("100")));
    // Votes: an entry's voters ascending; a voter's votes.
    let v = ok(&hub, &format!("/v1/entries/{}/votes", h32(&e2())))["data"].clone();
    assert_eq!(
        v.as_array().unwrap().iter().map(|r| (r["voter"].clone(), r["value"].clone())).collect::<Vec<_>>(),
        vec![(json!(h32(&pid(1))), json!("200")), (json!(h32(&pid(2))), json!("100"))]
    );
    let by = ok(&hub, &format!("/v1/votes/by-voter/{}", h32(&pid(2))))["data"].clone();
    assert_eq!(by.as_array().unwrap().len(), 2);
    let byd = ok(&hub, &format!("/v1/votes/by-voter/{}?decision={}", h32(&pid(2)), h32(&d1())))["data"].clone();
    assert_eq!(byd, by);
    let voter = ok(&hub, &format!("/v1/decisions/{}/voters/{}", h32(&d1()), h32(&pid(2))))["data"].clone();
    assert_eq!((voter["budget"]["activeVotes"].clone(), voter["budget"]["spent"].clone()), (json!(2), json!("200")));
    assert_eq!(
        voter["votes"].as_array().unwrap().iter().map(|r| r["entryId"].clone()).collect::<Vec<_>>(),
        vec![json!(h32(&e1())), json!(h32(&e2()))],
        "VoteAt's order"
    );
    // Results, pauses, settlement.
    let res = ok(&hub, &format!("/v1/decisions/{}/results", h32(&d1())))["data"].clone();
    assert_eq!(
        (res[0]["status"].clone(), res[0]["stage"].clone(), res[0]["winners"][0]["entryId"].clone()),
        (json!("decided"), json!("final"), json!(h32(&e3())))
    );
    assert_eq!(ok(&hub, &format!("/v1/decisions/{}/results/{}", h32(&d1()), T0 + 1))["data"], res[0]);
    let pauses = ok(&hub, &format!("/v1/decisions/{}/pauses", h32(&d1())))["data"].clone();
    assert_eq!((pauses["livePauses"].clone(), pauses["pauses"][0]["live"].clone()), (json!(1), json!(true)));
    let st = ok(&hub, &format!("/v1/decisions/{}/settlement", h32(&d1())))["data"].clone();
    assert_eq!((st["due"].clone(), st["draft"].clone(), st["occurrence"].clone()), (json!(false), J::Null, json!(2)));
    let due = ok(&hub, "/v1/decisions/due")["data"].clone();
    assert_eq!((due["count"].clone(), due["at"].clone()), (json!(0), json!(tau())));
    let up = ok(&hub, "/v1/decisions/upcoming")["data"].clone();
    assert_eq!((up["count"].clone(), up["decisions"][0]["decisionId"].clone()), (json!(1), json!(h32(&d1()))));
    assert_eq!(ok(&hub, &format!("/v1/decisions/upcoming?until={}", tau()))["data"]["count"], 0);
    let pol = ok(&hub, &format!("/v1/decisions/{}/policies", h32(&d1())))["data"].clone();
    assert_eq!(pol[0]["config"]["timeLock"], "3600000");
}

#[test]
fn a_due_decision_offers_its_settlement_draft() {
    let hub = Hub::open(&dir("waves-due")).unwrap();
    let mut s = waves_state();
    let mut d: Decision = typed::get(&s, &keys::decision(&d1())).unwrap();
    d.next_result_time = tau() - HOUR;
    typed::put(&mut s, &keys::decision(&d1()), &d).unwrap();
    hub.set_views(views7(&s));
    hub.add_tdh(TdhHeld::of(&held_lists(), TDH_DAY).unwrap());
    let due = ok(&hub, "/v1/decisions/due")["data"].clone();
    assert_eq!(due["count"], 1);
    let st = &due["decisions"][0];
    assert_eq!((st["due"].clone(), st["resultTime"].clone()), (json!(true), json!(tau() - HOUR)));
    let fit = st["maxEntriesPerRequest"].as_u64().unwrap();
    assert!(fit >= 1, "{st}");
    assert_eq!(
        st["draft"],
        json!({
            "opType": "SETTLEMENT_REQUEST",
            "principal": null,
            "body": { "decisionId": h32(&d1()), "occurrence": 2, "maxEntries": fit },
        })
    );
    // The board is the count's: scored at the result time, an hour ago.
    let b = ok(&hub, &format!("/v1/decisions/{}/leaderboard", h32(&d1())))["data"].clone();
    assert_eq!(b["scoredAt"], tau() - HOUR);
    // E1 at 100 over the whole hour before D: 100. E2's history starts
    // after D: 0 at D, as the count reads it.
    assert_eq!(b["rows"][0]["entryId"], h32(&e1()));
    assert_eq!(b["rows"][0]["score"], "100");
    assert_eq!((b["rows"][1]["entryId"].clone(), b["rows"][1]["score"].clone()), (json!(h32(&e2())), json!("0")));
}

/// An entry its author replaced (SUBMISSION_EDIT, D248, rule version 17)
/// reads as "edited", with no live score, as a WITHDRAWN one reads with
/// none.
#[test]
fn an_edited_entry_reads_edited_with_no_score() {
    let mut s = waves_state();
    let old: Entry = typed::get(&s, &keys::entry(&e3())).unwrap();
    for (st, word) in [(entry_status::WITHDRAWN, "withdrawn"), (entry_status::EDITED, "edited")] {
        typed::put(&mut s, &keys::entry(&e3()), &Entry { status: st, rank: 0, ..old.clone() }).unwrap();
        let hub = Hub::open(&dir(&format!("edited-entry-{word}"))).unwrap();
        hub.set_views(views_of(&s, None));
        hub.add_tdh(TdhHeld::of(&held_lists(), TDH_DAY).unwrap());
        let e = ok(&hub, &format!("/v1/entries/{}", h32(&e3())))["data"].clone();
        assert_eq!((e["status"].clone(), e["score"].clone()), (json!(word), J::Null), "{word}");
    }
}

#[test]
fn polls_read_with_their_ballots() {
    let hub = waves_hub("waves-polls");
    let p = ok(&hub, &format!("/v1/polls/{}", h32(&p1())))["data"].clone();
    assert_eq!(
        (p["status"].clone(), p["tallies"].clone(), p["result"].clone()),
        (json!("open"), json!([1, 0, 1]), J::Null)
    );
    let b = ok(&hub, &format!("/v1/polls/{}/ballots", h32(&p1())))["data"].clone();
    assert_eq!((b[0]["choices"].clone(), b[0]["selection"].clone()), (json!([0, 2]), json!(5)));
    assert_eq!(ok(&hub, &format!("/v1/waves/{}/polls", h32(&w1())))["data"][0]["pollId"], h32(&p1()));
    assert_eq!(ok(&hub, &format!("/v1/waves/{}/polls", h32(&w2())))["data"], json!([]));
}

#[test]
fn the_feed_carries_every_row_7_family() {
    for f in [0x0401, 0x0402, 0x0403, 0x0404, 0x0501, 0x0502, 0x0506, 0x050B, 0x0601, 0x0607, 0x060A, 0x0614, 0x070A] {
        assert!(super::super::feed::in_feed(f), "0x{f:04x}");
    }
    assert!(!super::super::feed::in_feed(0x0901));
    assert!(!super::super::feed::in_feed(0x0003));
}

/// The views of `s` under the row-7 preview rule set.
fn views7(s: &State) -> Views {
    let sched = Schedule::new(vec![chain_tx::schedule::Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID)
        .map_rule_sets(|r| r.clone().into_row7_preview());
    let mut v = views_of(s, None);
    v.schedule = Arc::new(sched);
    v
}

#[test]
fn row_7_operations_draft_with_the_stored_bound_and_a_settlement_request_submits() {
    let hub = Hub::open(&dir("waves-draft")).unwrap();
    hub.set_views(views7(&waves_state()));
    hub.add_tdh(TdhHeld::of(&held_lists(), TDH_DAY).unwrap());
    hub.set_driver(driver(ZERO32));
    // A session key's VOTE_SET: maxWork follows A's one stored vote, far
    // below the bound for a voter's most.
    let vote = json!({
        "opType": "VOTE_SET",
        "principal": h32(&pid(1)),
        "keyType": 2,
        "keyId": h32(&[0x5a; 32]),
        "authRef": h32(&[0x5b; 32]),
        "body": {
            "decisionId": h32(&d1()), "expectedConfigVersion": 1, "entryId": h32(&e1()),
            "amount": "50", "priorVoteVersion": "0", "budgetScope": 1,
        },
    });
    let r = post(&hub, "/v1/draft", &vote);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    assert_eq!(d["typedData"]["primaryType"], "VoteSet");
    let max_work: u64 = d["fee"]["maxWork"].as_str().unwrap().parse().unwrap();
    let rules = Rules::v1(NID).into_row7_preview();
    let op = chain_tx::ops::Op::from_value(
        chain_tx::ops::code::VOTE_SET,
        &super::super::json::from_json(
            chain_tx::schema::registry(),
            &chain_tx::schema::Ty::Struct("VoteSetBody"),
            &vote["body"],
        )
        .unwrap(),
    )
    .unwrap();
    let sigs = [chain_tx::header::SigEntry { role: 0, key_type: 2, sig: vec![0; 64], proof: Vec::new() }];
    let most = chain_tx::work::admission_bound(&op, &sigs, &rules, false).unwrap();
    let nine = chain_tx::work::Stored { active_votes: 1 + super::super::draft::STORED_VOTES_MARGIN, live_pauses: 1 };
    // The draft's default maxWork is step 9's bound plus the client margin
    // (P61 5.4's guidance, the identity API's `DRAFT_WORK_MARGIN`).
    let bound = chain_tx::work::admission_bound_stored(&op, &sigs, &rules, false, &nine).unwrap();
    assert_eq!(max_work, bound + super::super::draft::DRAFT_WORK_MARGIN);
    assert!(bound < most, "{bound} < {most}");
    // SETTLEMENT_REQUEST from a wallet's address account (principal zero),
    // as 6529.io's backend sends it: drafted, signed, relayed.
    let w = Wallet::from_seed(b"api mode settlement sender");
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "SETTLEMENT_REQUEST",
            "signer": h(&w.address()),
            "body": { "decisionId": h32(&d1()), "occurrence": 2, "maxEntries": 4 },
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let d = r.json()["data"].clone();
    assert_eq!(
        (d["typedData"]["primaryType"].clone(), d["envelope"]["header"]["principal"].clone()),
        (json!("SettlementRequest"), json!(h32(&ZERO32)))
    );
    let tx_id = chain_tx::hash::unhex32(d["txId"].as_str().unwrap()).unwrap();
    let signed =
        json!({ "unsigned": d["unsigned"], "signatures": [{ "role": 0, "keyType": 1, "sig": h(&w.sign(&tx_id)) }] });
    let r = post(&hub, "/v1/submit", &signed);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    // The helper says how many entries a request may count.
    let st = ok(&hub, &format!("/v1/decisions/{}/settlement", h32(&d1())))["data"].clone();
    let fit = st["maxEntriesPerRequest"].as_u64().unwrap();
    assert!((1..=1_024).contains(&fit), "{fit}");
    // GROUP_CREATE, wallet-signed by A.
    let a_wallet = wallet(1);
    let r = post(
        &hub,
        "/v1/draft",
        &json!({
            "opType": "GROUP_CREATE",
            "principal": h32(&pid(1)),
            "signer": h(&a_wallet),
            "body": {
                "controller": null, "visibility": 1, "defHash": null, "predicateMode": 1,
                "clauses": [], "includes": [{ "kind": 1, "value": h32(&pid(2)) }], "excludes": [],
            },
        }),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["data"]["typedData"]["primaryType"], "GroupCreate");
}

#[test]
fn the_feed_and_the_record_routes_decode_row_7_records() {
    let hub = Hub::open(&dir("waves-feed")).unwrap();
    let s = waves_state();
    hub.set_views(views_of(&s, None));
    hub.feed.apply(FeedMsg::Start { state: Box::new(s.fork()), height: 5 });
    let w: Wave = typed::get(&s, &keys::wave(&w1())).unwrap();
    let d: Decision = typed::get(&s, &keys::decision(&d1())).unwrap();
    let v: Vote = typed::get(&s, &keys::vote(&pid(1), &d1(), &e2())).unwrap();
    hub.feed.apply(super::block(
        6,
        vec![
            super::put_entry(keys::wave(&w1()), &w),
            super::put_entry(keys::decision(&d1()), &d),
            super::put_entry(keys::vote(&pid(1), &d1(), &e2()), &v),
        ],
    ));
    let mut views = views_of(&s, None);
    views.finalized.at.height = 6;
    hub.set_views(views);
    let f = ok(&hub, "/v1/feed?from=6&families=0x0501,0x0601");
    let recs = f["data"]["blocks"][0]["records"].as_array().unwrap().clone();
    assert_eq!(recs.iter().map(|r| r["name"].clone()).collect::<Vec<_>>(), vec![json!("Wave"), json!("Decision")]);
    assert_eq!(recs[0]["valueFields"]["postGroup"]["groupId"], h32(&g1()));
    assert_eq!(recs[1]["valueFields"]["config"]["timeLock"], "3600000");
    let all = ok(&hub, "/v1/feed?from=6");
    assert_eq!(all["data"]["blocks"][0]["records"].as_array().unwrap().len(), 3, "the vote too");
    let st = ok(&hub, &format!("/v1/state/{}", h(&keys::entry(&e1()))))["data"].clone();
    assert_eq!((st["name"].clone(), st["valueFields"]["author"].clone()), (json!("Entry"), json!(h32(&pid(1)))));
}

/// P61 6.3 from rule version 7: a draft names who pays its fee by step 9's
/// own rule (`chain_exec::fees::wallet_payer`): A's identity while its
/// leftover covers the whole reservation, else the signing wallet, or for
/// a session key A's anchor; at principal zero the signing wallet. Rule
/// version 6's identity pays its own, short or not.
#[test]
fn a_draft_names_its_fee_payer() {
    use chain_state::keys::HolderKind;
    let cid = format!("0x01551220{}", "07".repeat(32));
    let body = json!({ "expectedVersion": 2, "docCid": cid });
    let by_wallet_2 =
        json!({ "opType": "PROFILE_REPLACE", "principal": h32(&pid(1)), "signer": h(&wallet(2)), "body": body });
    let by_key = json!({
        "opType": "PROFILE_REPLACE", "principal": h32(&pid(1)), "keyType": 2,
        "keyId": h32(&[0x66; 32]), "authRef": h32(&[0x67; 32]), "body": body,
    });
    let cur = chain_tx::ids::asset_fake6529();
    let to = address_word(&[0xe0; 20]);
    let send = json!({ "assetId": h32(&cur), "amount": "1", "recipientKind": 2, "recipient": h32(&to) });
    let by_address = json!({ "opType": "BALANCE_TRANSFER", "signer": h(&wallet(3)), "body": send });
    let payer = |hub: &Hub, req: &J| {
        let r = post(hub, "/v1/draft", req);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        r.json()["data"]["feePayer"].clone()
    };
    let identity = json!({ "kind": "identity", "account": h32(&pid(1)) });
    let wallet_of = |a: [u8; 20]| json!({ "kind": "wallet", "account": h(&a) });
    // A's leftover is nothing: wallet 2 pays its own transaction, the
    // anchor (wallet 1) a session key's; an address account its own.
    let short = Hub::open(&dir("fee-payer-short")).unwrap();
    short.set_views(views7(&state()));
    assert_eq!(payer(&short, &by_wallet_2), wallet_of(wallet(2)));
    assert_eq!(payer(&short, &by_key), wallet_of(wallet(1)));
    assert_eq!(payer(&short, &by_address), wallet_of(wallet(3)));
    // A holding 100: the identity, whoever signs.
    let mut s = state();
    chain_exec::money::credit(&mut s, HolderKind::Principal, &pid(1), &cur, 100 * 10u128.pow(18)).unwrap();
    let rich = Hub::open(&dir("fee-payer-rich")).unwrap();
    rich.set_views(views7(&s));
    assert_eq!(payer(&rich, &by_wallet_2), identity);
    assert_eq!(payer(&rich, &by_key), identity);
    assert_eq!(payer(&rich, &by_address), wallet_of(wallet(3)));
    // Rule version 6: the identity, though it holds nothing.
    let six = hub("fee-payer-six");
    assert_eq!(payer(&six, &by_wallet_2), identity);
    assert_eq!(payer(&six, &by_key), identity);
    // Null where no balance pays: an award claim (its claimable); and a
    // session key at principal zero, which the draft still makes. An
    // address account's AWARD_DELIVERY_SET is its wallet's.
    let zero = |op: &str, body: J| json!({ "opType": op, "signer": h(&wallet(3)), "body": body });
    assert_eq!(payer(&short, &zero("AWARD_CLAIM", json!({ "amount": "0", "maxCredits": 1 }))), J::Null);
    assert_eq!(payer(&short, &zero("AWARD_DELIVERY_SET", json!({ "mode": 2 }))), wallet_of(wallet(3)));
    let mut key_at_zero = by_key.clone();
    key_at_zero.as_object_mut().unwrap().remove("principal");
    assert_eq!(payer(&short, &key_at_zero), J::Null);
}

/// Rule version 7 takes no transfer into an identity (P61 1.15, 6.3): its
/// draft is refused 0x010A naming field 3, before anything is signed, from
/// an identity and from an address account. Rule version 6 drafts it.
#[test]
fn a_draft_of_a_transfer_into_an_identity_is_refused_from_rule_version_7() {
    let cur = chain_tx::ids::asset_fake6529();
    let into = json!({ "assetId": h32(&cur), "amount": "1", "recipientKind": 1, "recipient": h32(&pid(2)) });
    let from_a =
        json!({ "opType": "BALANCE_TRANSFER", "principal": h32(&pid(1)), "signer": h(&wallet(1)), "body": into });
    let from_address = json!({ "opType": "BALANCE_TRANSFER", "signer": h(&wallet(3)), "body": into });
    let seven = Hub::open(&dir("into-identity-seven")).unwrap();
    seven.set_views(views7(&state()));
    for req in [&from_a, &from_address] {
        let r = post(&seven, "/v1/draft", req);
        assert_eq!(r.status, 422, "{}", String::from_utf8_lossy(&r.body));
        let m = r.json()["error"]["message"].as_str().unwrap().to_string();
        assert!(m.starts_with("0x010A") && m.contains("detail 196608"), "{m}");
        assert!(m.ends_with(super::super::draft::NO_TRANSFER_INTO_IDENTITY_WORDS), "{m}");
        assert!(m.ends_with("Identities don't hold money; send to one of its wallets."), "the ruled words: {m}");
    }
    let six = hub("into-identity-six");
    for req in [&from_a, &from_address] {
        let r = post(&six, "/v1/draft", req);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    }
}

/// Rule version 7's tip rule for a session key (P61 6.3): its draft with a
/// tip that A's anchor wallet would pay is refused, 0x0305 naming header
/// field 15, before anything is signed. A wallet signer may tip, and so may
/// the key once A's own balance pays.
#[test]
fn a_session_keys_draft_cannot_tip_from_the_anchor() {
    use chain_state::keys::HolderKind;
    let cid = format!("0x01551220{}", "07".repeat(32));
    let body = json!({ "expectedVersion": 2, "docCid": cid });
    let by_key = json!({
        "opType": "PROFILE_REPLACE", "principal": h32(&pid(1)), "keyType": 2,
        "keyId": h32(&[0x66; 32]), "authRef": h32(&[0x67; 32]), "body": body, "tipPerRu": "1000000000",
    });
    let mut by_wallet_2 = by_key.clone();
    let o = by_wallet_2.as_object_mut().unwrap();
    for k in ["keyType", "keyId", "authRef"] {
        o.remove(k);
    }
    o.insert("signer".into(), json!(h(&wallet(2))));
    let short = Hub::open(&dir("tip-short")).unwrap();
    short.set_views(views7(&state()));
    let r = post(&short, "/v1/draft", &by_key);
    assert_eq!(r.status, 422, "{}", String::from_utf8_lossy(&r.body));
    let m = r.json()["error"]["message"].as_str().unwrap().to_string();
    assert!(m.starts_with("0x0305") && m.contains("detail 17760256"), "{m}");
    assert!(m.ends_with(super::super::draft::NO_SESSION_KEY_TIP_WORDS), "{m}");
    let ok = |hub: &Hub, req: &J| {
        let r = post(hub, "/v1/draft", req);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    };
    ok(&short, &by_wallet_2);
    let mut no_tip = by_key.clone();
    no_tip["tipPerRu"] = json!("0");
    ok(&short, &no_tip);
    let mut s = state();
    let cur = chain_tx::ids::asset_fake6529();
    chain_exec::money::credit(&mut s, HolderKind::Principal, &pid(1), &cur, 100 * 10u128.pow(18)).unwrap();
    let rich = Hub::open(&dir("tip-rich")).unwrap();
    rich.set_views(views7(&s));
    ok(&rich, &by_key);
}

/// The views of `s` under row 9's preview rule set: rule version 7's waves
/// and rule version 9's wallet rules and passkeys.
fn views9(s: &State) -> Views {
    let sched = Schedule::new(vec![chain_tx::schedule::Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID)
        .map_rule_sets(|r| r.clone().into_row9_preview());
    let mut v = views_of(s, None);
    v.schedule = Arc::new(sched);
    v
}

/// "Any one of `ids`" for every class: a wallet's rules, of wallet members.
fn any_one_of(ids: &[[u8; 20]]) -> chain_tx::wallet_rules::WalletPolicy {
    use chain_tx::shared::{class, PolicyMember, PolicyNode, MEMBER_WALLET};
    let n = ids.len() as u8;
    let rule = || {
        let mut nodes: Vec<PolicyNode> = (0..n).map(|i| PolicyNode::new(1, vec![], vec![i])).collect();
        nodes.push(PolicyNode::new(4, (0..n).collect(), vec![1]));
        nodes
    };
    let members = ids.iter().map(|a| PolicyMember { kind: MEMBER_WALLET, id: address_word(a) }).collect();
    let classes = [class::MONEY, class::POLICY, class::RECOVERY, class::EVERYDAY];
    chain_tx::wallet_rules::WalletPolicy::from_rules(
        members,
        classes.iter().map(|c| (*c, rule())).collect(),
        100 * 10u128.pow(18),
        7,
    )
}

/// The due list's maxEntriesPerRequest sizes a SETTLEMENT_REQUEST for a
/// wallet with no rules signing with keyType 1. From a wallet with rules
/// (rule version 9) the same request is over maxTxWork: the draft adds the
/// rules' read, and a passkey its proof, so it is refused, and fewer
/// entries draft. The Waves screen sizes its request for its own signer
/// from that refusal (node-ui assets/settle.js).
#[test]
fn a_wallet_with_rules_settles_fewer_entries_than_the_due_list_offers() {
    use chain_exec::wallet::{self as wallet_state, WalletRecord};
    use chain_tx::testing::Passkey;
    let hub = Hub::open(&dir("waves-settle-fit")).unwrap();
    let mut s = waves_state();
    let mut d: Decision = typed::get(&s, &keys::decision(&d1())).unwrap();
    d.next_result_time = tau() - HOUR;
    d.live_pauses = 0;
    d.active_entries = 516;
    typed::put(&mut s, &keys::decision(&d1()), &d).unwrap();
    // W's rules: its passkey or a MetaMask key, either alone.
    let phone = Passkey::new(b"api mode settle fit phone", "localhost");
    let mm = wallet(8);
    let w = phone.address();
    wallet_state::put(&mut s, &w, &WalletRecord::first(any_one_of(&[phone.address(), mm])), false).unwrap();
    hub.set_views(views9(&s));
    hub.add_tdh(TdhHeld::of(&held_lists(), TDH_DAY).unwrap());
    let due = ok(&hub, "/v1/decisions/due?at=head")["data"].clone();
    assert_eq!(due["count"], 1, "{due}");
    let fit = due["decisions"][0]["maxEntriesPerRequest"].as_u64().unwrap();
    let draft = |signer: &[u8; 20], kt: u8, member: Option<[u8; 20]>, n: u64| {
        let mut req = json!({
            "opType": "SETTLEMENT_REQUEST",
            "keyType": kt,
            "signer": h(signer),
            "body": { "decisionId": h32(&d1()), "occurrence": 2, "maxEntries": n },
        });
        if kt == 6 {
            // the page's proof size for a passkey of rpId localhost
            req["proofBytes"] = json!(224);
        }
        if let Some(m) = member {
            req["member"] = json!(h(&m));
        }
        post(&hub, "/v1/draft", &req)
    };
    let refused_for_work = |status: u16, body: &J| {
        status == 400 && body["error"]["message"].as_str().is_some_and(|m| m.contains("a transaction may reserve"))
    };
    // A wallet with no rules: the offered size drafts.
    let plain = wallet(9);
    let r = draft(&plain, 1, None, fit);
    assert_eq!(r.status, 200, "fit {fit}: {}", String::from_utf8_lossy(&r.body));
    // W by its passkey: the offered size is refused for its work, and the
    // most that drafts is fewer, at least half of it.
    let most = |kt: u8, member: Option<[u8; 20]>| (1..=fit).rev().find(|n| draft(&w, kt, member, *n).status == 200);
    let r = draft(&w, 6, None, fit);
    assert!(refused_for_work(r.status, &r.json()), "fit {fit}: {}", String::from_utf8_lossy(&r.body));
    let n = most(6, None).expect("one entry drafts");
    assert!(n < fit && n >= fit / 2, "a passkey: {n} of {fit}");
    // W by its MetaMask key: the rules' read alone puts the offered size
    // over too (28 offered, 27 drafts, at the preview's prices).
    let r = draft(&w, 1, Some(mm), fit);
    assert!(refused_for_work(r.status, &r.json()), "fit {fit}: {}", String::from_utf8_lossy(&r.body));
    let m = most(1, Some(mm)).expect("one entry drafts");
    assert!(m < fit && m >= fit / 2, "MetaMask: {m} of {fit}");
    eprintln!("settle fit: a plain wallet {fit}; a wallet with rules by its passkey {n}, by MetaMask {m}");
}
