//! `GET /v1/identities/{p}/groups`: the groups an identity is a member
//! of, by the chain's own isMember from its side, a page of groups walked
//! at a time; `how` from `Reader::included`; 404 `no_identity` for no such
//! identity; 503 without the read's TDH lists; pinned reads; and a node's
//! identity route answering as API mode.

use chain_exec::typed::{Group, GroupDef};
use chain_tx::wave_ops::{group, origin, Clause, Member};

use super::*;

fn gid(n: u8) -> B32 {
    [n; 32]
}

/// Group `id` at version 1 with definition `d`, controller B.
fn put_group(s: &mut State, id: B32, d: GroupDef) {
    let (visibility, origin) = (group::PUBLIC, origin::NATIVE);
    let g = Group { version: 1, controller: pid(2), visibility, active_from: T0, origin };
    typed::put(s, &keys::group(&id), &g).unwrap();
    typed::put(s, &keys::group_def(&id, 1), &d).unwrap();
}

fn list_only(includes: Vec<Member>) -> GroupDef {
    GroupDef { predicate_mode: group::LIST_ONLY, includes, ..GroupDef::default() }
}

fn clauses(clauses: Vec<Clause>) -> GroupDef {
    GroupDef { predicate_mode: group::ALL_CLAUSES, clauses, ..GroupDef::default() }
}

/// A TDH clause of at least `min` (A has 3,000).
fn tdh_at_least(min: i64) -> Clause {
    Clause { metric: group::TDH, category: ZERO32, rater: ZERO32, min, max: 1_000_000_000 }
}

fn principal(p: B32) -> Member {
    Member { kind: group::PRINCIPAL, value: p }
}

fn address(w: [u8; 20]) -> Member {
    Member { kind: group::ADDRESS, value: address_word(&w) }
}

/// A GroupMember record of group `id`'s version 1 include list.
fn stored_include(s: &mut State, id: &B32, m: Member) {
    records::write(s, &keys::group_member(id, 1, group::INCLUDE, m.kind, &m.value), vec![]).unwrap();
}

/// A GroupMember record of group `id`'s version 1 exclude list.
fn stored_exclude(s: &mut State, id: &B32, m: Member) {
    records::write(s, &keys::group_member(id, 1, group::EXCLUDE, m.kind, &m.value), vec![]).unwrap();
}

fn path(p: &B32, q: &str) -> String {
    format!("/v1/identities/{}/groups{q}", h32(p))
}

fn row(n: u8, how: &str) -> (String, String) {
    (h32(&gid(n)), how.to_string())
}

/// No rows.
fn none() -> Vec<(String, String)> {
    Vec::new()
}

/// A page's rows as (groupId, how), and its `next`.
fn page(hub: &Hub, p: &B32, q: &str) -> (Vec<(String, String)>, J) {
    let j = ok(hub, &path(p, q));
    let rows = j["data"]["groups"].as_array().unwrap().iter();
    let rows = rows.map(|r| (r["groupId"].as_str().unwrap().to_string(), r["how"].as_str().unwrap().to_string()));
    (rows.collect(), j["next"].clone())
}

/// `state()` with `groups` put, read by a hub holding the TDH lists.
fn hub_with(name: &str, s: &State) -> Arc<Hub> {
    let hub = hub(name);
    hub.set_views(views_of(s, None));
    hub
}

/// A member by an inline include of its principal or of a wallet's
/// address, by a stored include of a wallet's address, and by the
/// clauses (TDH, and REP from one rater); a group naming it that it also
/// meets answers `include`, as isMember tests the include list first. A
/// group naming someone else is left out.
#[test]
fn a_member_by_include_and_by_criteria() {
    let mut s = state();
    let a = pid(1);
    let cat = chain_tx::ids::category_id("Builder");
    put_group(&mut s, gid(0x10), list_only(vec![principal(a)]));
    put_group(&mut s, gid(0x11), list_only(vec![address(wallet(2))]));
    put_group(&mut s, gid(0x12), GroupDef { stored_includes: 1, ..list_only(vec![]) });
    stored_include(&mut s, &gid(0x12), address(wallet(2)));
    put_group(&mut s, gid(0x13), clauses(vec![tdh_at_least(1_000)]));
    let rep = Clause { metric: group::REP, category: cat, rater: pid(2), min: 500, max: 500 };
    put_group(&mut s, gid(0x14), clauses(vec![rep]));
    put_group(&mut s, gid(0x15), list_only(vec![principal(pid(3))]));
    put_group(&mut s, gid(0x16), GroupDef { includes: vec![principal(a)], ..clauses(vec![tdh_at_least(1_000)]) });
    let imported = LegacyId { object_id: gid(0x10), reservation: None };
    typed::put(&mut s, &keys::legacy_id(2, &[0x2a; 16]), &imported).unwrap();
    let hub = hub_with("groups-how", &s);
    let (rows, next) = page(&hub, &a, "");
    let want = [(0x10, "include"), (0x11, "include"), (0x12, "include"), (0x13, "criteria"), (0x14, "criteria")];
    let mut want: Vec<_> = want.iter().map(|(n, how)| row(*n, how)).collect();
    want.push(row(0x16, "include"));
    assert_eq!(rows, want);
    assert_eq!(next, J::Null);
    let d = ok(&hub, &path(&a, ""))["data"].clone();
    assert_eq!((d["principalId"].clone(), d["active"].clone()), (json!(h32(&a)), json!(true)));
    assert_eq!(
        d["groups"][0],
        json!({
            "groupId": h32(&gid(0x10)),
            "legacyId": reads::uuid_text(&[0x2a; 16]),
            "version": 1,
            "controller": h32(&pid(2)),
            "member": true,
            "how": "include",
        })
    );
    assert_eq!(d["groups"][1]["legacyId"], J::Null, "a native group has none");
    // C: the group naming it alone.
    assert_eq!(page(&hub, &pid(3), "").0, vec![row(0x15, "include")]);
}

/// A group whose exclude list, inline or stored, names the identity is
/// left out, whether its include list names it too or it meets the
/// clauses.
#[test]
fn an_exclude_list_leaves_a_group_out() {
    let mut s = state();
    let a = pid(1);
    let both = GroupDef { includes: vec![principal(a)], excludes: vec![address(wallet(1))], ..list_only(vec![]) };
    put_group(&mut s, gid(0x20), both);
    put_group(&mut s, gid(0x21), GroupDef { excludes: vec![principal(a)], ..clauses(vec![tdh_at_least(1_000)]) });
    put_group(&mut s, gid(0x22), clauses(vec![tdh_at_least(1_000)]));
    // Stored lists: the exclude record wins over the include record.
    put_group(&mut s, gid(0x23), GroupDef { stored_includes: 1, stored_excludes: 1, ..list_only(vec![]) });
    stored_include(&mut s, &gid(0x23), principal(a));
    stored_exclude(&mut s, &gid(0x23), principal(a));
    put_group(&mut s, gid(0x24), GroupDef { stored_includes: 1, ..list_only(vec![]) });
    stored_include(&mut s, &gid(0x24), principal(a));
    let hub = hub_with("groups-exclude", &s);
    assert_eq!(page(&hub, &a, ""), (vec![row(0x22, "criteria"), row(0x24, "include")], J::Null));
}

/// A group it isn't a member of is left out: a list naming another, a
/// LEVEL clause above its level, a TDH clause above its TDH.
#[test]
fn a_group_it_doesnt_meet_is_absent() {
    let mut s = state();
    put_group(&mut s, gid(0x30), list_only(vec![principal(pid(2))]));
    let level = Clause { metric: group::LEVEL, category: ZERO32, rater: ZERO32, min: 90, max: 100 };
    put_group(&mut s, gid(0x31), clauses(vec![level]));
    put_group(&mut s, gid(0x32), clauses(vec![tdh_at_least(3_001)]));
    let hub = hub_with("groups-absent", &s);
    assert_eq!(page(&hub, &pid(1), ""), (none(), J::Null));
    assert_eq!(page(&hub, &pid(2), "").0, vec![row(0x30, "include")]);
}

/// `limit` counts groups walked, not rows: a page can hold fewer rows
/// than its limit, or none, with `next` (the last group walked) set while
/// groups remain, and null at the end.
#[test]
fn pages_walk_groups_not_rows() {
    let mut s = state();
    let (a, b) = (pid(1), pid(2));
    put_group(&mut s, gid(0x40), list_only(vec![principal(a)]));
    put_group(&mut s, gid(0x41), list_only(vec![principal(b)]));
    put_group(&mut s, gid(0x42), list_only(vec![principal(b)]));
    put_group(&mut s, gid(0x43), list_only(vec![principal(a)]));
    let hub = hub_with("groups-pages", &s);
    let after = |n: u8| format!("after={}", h32(&gid(n)));
    assert_eq!(page(&hub, &a, "?limit=2"), (vec![row(0x40, "include")], json!(h32(&gid(0x41)))));
    assert_eq!(page(&hub, &a, &format!("?limit=1&{}", after(0x41))), (none(), json!(h32(&gid(0x42)))));
    assert_eq!(page(&hub, &a, &format!("?limit=2&{}", after(0x42))), (vec![row(0x43, "include")], J::Null));
    assert_eq!(page(&hub, &a, &format!("?limit=1&{}", after(0x42))), (vec![row(0x43, "include")], J::Null));
    assert_eq!(page(&hub, &a, &format!("?{}", after(0x43))), (none(), J::Null));
    let (rows, next) = page(&hub, &a, "");
    assert_eq!((rows.len(), next), (2, J::Null));
}

/// 500 groups a page, the default and the most: a `limit` above it walks
/// 500 too, `next` the 500th; the page after it holds the 501st, `next`
/// null.
#[test]
fn a_page_walks_at_most_500_groups() {
    let mut s = state();
    let a = pid(1);
    let id = |i: u16| {
        let mut g = [0x90; 32];
        g[30..].copy_from_slice(&i.to_be_bytes());
        g
    };
    for i in 1..=501 {
        put_group(&mut s, id(i), list_only(vec![principal(a)]));
    }
    let hub = hub_with("groups-most", &s);
    for q in ["?limit=1000", ""] {
        let (rows, next) = page(&hub, &a, q);
        assert_eq!(rows.len(), 500, "{q}");
        assert_eq!((rows[0].0.clone(), rows[499].0.clone()), (h32(&id(1)), h32(&id(500))), "{q}");
        assert_eq!(next, json!(h32(&id(500))), "{q}");
    }
    let last = page(&hub, &a, &format!("?after={}", h32(&id(500))));
    assert_eq!(last, (vec![(h32(&id(501)), "include".to_string())], J::Null));
}

/// An identity that isn't an ACTIVE person is a member of none, as the
/// members route answers it.
#[test]
fn an_inactive_identity_has_no_groups() {
    let mut s = state();
    let c = pid(3);
    put_group(&mut s, gid(0x50), list_only(vec![principal(c)]));
    let pr: Principal = typed::get(&s, &keys::principal(&c)).unwrap();
    typed::put(&mut s, &keys::principal(&c), &Principal { status: Principal::MERGED, ..pr }).unwrap();
    let hub = hub_with("groups-inactive", &s);
    let j = ok(&hub, &path(&c, ""));
    assert_eq!(j["data"], json!({ "principalId": h32(&c), "active": false, "groups": [] }));
    assert_eq!(j["next"], J::Null);
}

/// No such identity is 404 `no_identity`, never `not_found`, which a
/// gateway without the route gives; a path below it is `not_found`; a
/// malformed id or cursor is 400.
#[test]
fn no_identity_and_not_found() {
    let hub = hub("groups-refusals");
    let code = |path: &str| {
        let r = get(&hub, path);
        (r.status, r.json()["error"]["code"].clone())
    };
    assert_eq!(code(&path(&[0xEE; 32], "")), (404, json!("no_identity")));
    assert_eq!(code(&format!("{}/x", path(&pid(1), ""))), (404, json!("not_found")));
    assert_eq!(get(&hub, "/v1/identities/0x12/groups").status, 400);
    assert_eq!(get(&hub, &path(&pid(1), "?after=0x12")).status, 400);
}

/// A clause that reads the TDH day, on a node that hasn't copied that
/// day's lists, is 503 `unavailable`, as the members route answers.
#[test]
fn no_tdh_lists_is_503() {
    let mut s = state();
    put_group(&mut s, gid(0x60), clauses(vec![tdh_at_least(1_000)]));
    let bare = Hub::open(&dir("groups-bare")).unwrap();
    bare.set_views(views_of(&s, None));
    let r = get(&bare, &path(&pid(1), ""));
    assert_eq!((r.status, r.json()["error"]["code"].clone()), (503, json!("unavailable")));
}

/// `?height=` takes the views that held the height: before a stored
/// include was written, the group isn't there.
#[test]
fn a_pinned_read_takes_the_views_that_held_the_height() {
    let mut then = state();
    let a = pid(1);
    put_group(&mut then, gid(0x70), GroupDef { stored_includes: 1, ..list_only(vec![]) });
    let hub = hub_with("groups-pinned", &then);
    let mut s = then.fork();
    stored_include(&mut s, &gid(0x70), principal(a));
    let mut v = views_of(&s, None);
    v.finalized.at.height = 20;
    v.head.at.height = 22;
    hub.set_views(v);
    assert_eq!(page(&hub, &a, "").0, vec![row(0x70, "include")]);
    assert_eq!(page(&hub, &a, "?height=10").0, none());
    assert_eq!(page(&hub, &a, "?at=head").0, vec![row(0x70, "include")]);
    let height = |q: &str| ok(&hub, &path(&a, q))["read"]["height"].clone();
    assert_eq!((height(""), height("?height=10"), height("?at=head")), (json!(20), json!(10), json!(22)));
    let gone = get(&hub, &path(&a, "?height=3"));
    assert_eq!((gone.status, gone.json()["error"]["code"].clone()), (409, json!("height_gone")));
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
/// its own hub) answer the groups route byte for byte as API mode does
/// over the same state, a page and the refusal included.
#[test]
fn a_nodes_identity_route_answers_the_groups_as_api_mode_does() {
    use node_api::chain::ChainApi;
    let mut s = state();
    put_group(&mut s, gid(0x80), list_only(vec![principal(pid(1))]));
    put_group(&mut s, gid(0x81), clauses(vec![tdh_at_least(1_000)]));
    let local = Hub::local();
    local.set_views(views_of(&s, None));
    local.add_tdh(TdhHeld::of(&held_lists(), TDH_DAY).unwrap());
    let own = local.clone();
    let hub_fn: crate::HubFn = Arc::new(move || Some(own.clone()));
    let node = crate::EngineChainApi::new(Arc::new(|| None), Arc::new(info)).with_identity(hub_fn);
    let api = hub_with("groups-node", &s);
    let q = |k: &str, v: &str| vec![(k.to_string(), v.to_string())];
    for (route, query, status) in [
        (format!("identities/{}/groups", h32(&pid(1))), vec![], 200),
        (format!("identities/{}/groups", h32(&pid(1))), q("limit", "1"), 200),
        (format!("identities/{}/groups", h32(&[0xEE; 32])), vec![], 404),
    ] {
        let mine = node.identity_route("GET", &route, &query, b"");
        let req = Request { method: "GET".into(), path: format!("/v1/{route}"), query, ..Request::default() };
        let theirs = routes::handle(&api, &req, &limits());
        assert_eq!(mine.status, status, "{route}: {}", String::from_utf8_lossy(&mine.body));
        assert_eq!(mine.body, theirs.body, "{route}");
    }
}
