//! P61 "Curation"'s reads over a state built here: a wave's curations in
//! the order apps show them (by `orderKey`, then by `curationId`) and in
//! pages, one curation, its entries in their order (by `orderKey`, then by
//! the entry's id) with each entry's status now and, for an edited one,
//! the entry that replaced it, who may curate or manage it, and the feed's
//! two families. A cursor either list no longer holds fails 400; an item
//! the block's index holds with no record fails 500.

use chain_exec::typed::{Curation, CurationEntry, Decision, Entry, EntryEditedTo, Group, GroupDef, RoleGrant, Wave};
use chain_tx::curation::status;
use chain_tx::wave_ops::{decision, entry, group, origin, role, wave, GroupRef, Member};

use super::*;
use crate::api_mode::waves::independent::Snapshot;

#[cfg(feature = "test-clock")]
mod history;

const W: B32 = [0x71; 32];
const G: B32 = [0x61; 32];
const D: B32 = [0x81; 32];
/// Three curations of W: Q1 last by its key, Q2 and Q3 sharing a key, so
/// by their ids.
const Q1: B32 = [0x31; 32];
const Q2: B32 = [0x33; 32];
const Q3: B32 = [0x32; 32];
/// Q1's entries: E1 and E2 share a key, so by their ids; E3 first.
const E1: B32 = [0x92; 32];
const E2: B32 = [0x91; 32];
const E3: B32 = [0x93; 32];

fn key(n: u8) -> [u8; 16] {
    let mut k = [0; 16];
    k[0] = n;
    k
}

/// B's group curates; A controls the wave; C holds a CURATOR grant of it.
fn curation_state() -> State {
    let mut s = state();
    let (a, b, c) = (pid(1), pid(2), pid(3));
    let g = Group { version: 1, controller: a, visibility: group::PUBLIC, active_from: T0, origin: origin::NATIVE };
    typed::put(&mut s, &keys::group(&G), &g).unwrap();
    let def = GroupDef {
        predicate_mode: group::LIST_ONLY,
        includes: vec![Member { kind: group::PRINCIPAL, value: b }],
        activation_height: 1,
        ..GroupDef::default()
    };
    typed::put(&mut s, &keys::group_def(&G, 1), &def).unwrap();
    let w = Wave {
        version: 1,
        controller: a,
        wave_type: wave::CHAT,
        status: wave::OPEN,
        policy_version: 1,
        decisions: 1,
        origin: origin::NATIVE,
        ..Wave::default()
    };
    typed::put(&mut s, &keys::wave(&W), &w).unwrap();
    let d = Decision { wave_id: W, status: decision::PUBLISHED, ..Decision::default() };
    typed::put(&mut s, &keys::decision(&D), &d).unwrap();
    for (e, st) in [(E1, entry::ACTIVE), (E2, entry::WITHDRAWN)] {
        let r = Entry { decision_id: D, author: b, version: 1, origin: origin::NATIVE, status: st, ..Entry::default() };
        typed::put(&mut s, &keys::entry(&e), &r).unwrap();
    }
    let cid = [&[0x01, 0x55, 0x12, 0x20][..], &[0xc1; 32]].concat();
    for (q, k, st) in [(Q1, key(0x80), status::OPEN), (Q2, key(0x40), status::OPEN), (Q3, key(0x40), status::CLOSED)] {
        let r = Curation {
            wave_id: W,
            version: 1,
            curators: GroupRef { group_id: G, version: 0 },
            metadata_cid: cid.clone(),
            order_key: k,
            status: st,
            entry_count: if q == Q1 { 3 } else { 0 },
            origin: origin::NATIVE,
        };
        typed::put(&mut s, &keys::curation(&q), &r).unwrap();
    }
    for (e, k, v) in [(E1, key(0x20), 2), (E2, key(0x20), 1), (E3, key(0x10), 1)] {
        typed::put(&mut s, &keys::curation_entry(&Q1, &e), &CurationEntry { order_key: k, version: v }).unwrap();
    }
    let grant = RoleGrant { version: 1, granted_by: a, expires_at: 0 };
    typed::put(&mut s, &keys::role_grant(&W, role::CURATOR, &c), &grant).unwrap();
    s
}

fn curation_hub(name: &str) -> Arc<Hub> {
    hub_of(name, &curation_state())
}

fn hub_of(name: &str, s: &State) -> Arc<Hub> {
    let hub = Hub::open(&dir(name)).unwrap();
    hub.set_views(views_of(s, None));
    hub.add_tdh(TdhHeld::of(&held_lists(), TDH_DAY).unwrap());
    hub
}

fn ids(page: &J, field: &str) -> Vec<String> {
    page["data"].as_array().unwrap().iter().map(|r| r[field].as_str().unwrap().to_string()).collect()
}

#[test]
fn a_waves_curations_read_in_their_order_and_in_pages() {
    let hub = curation_hub("curations-order");
    let all = ok(&hub, &format!("/v1/waves/{}/curations", h32(&W)));
    assert_eq!(ids(&all, "curationId"), [h32(&Q3), h32(&Q2), h32(&Q1)]);
    let first = ok(&hub, &format!("/v1/waves/{}/curations?limit=2", h32(&W)));
    assert_eq!(ids(&first, "curationId"), [h32(&Q3), h32(&Q2)]);
    let after = first["next"].as_str().unwrap().to_string();
    assert_eq!(after, h32(&Q2));
    let rest = ok(&hub, &format!("/v1/waves/{}/curations?limit=2&after={after}", h32(&W)));
    assert_eq!(ids(&rest, "curationId"), [h32(&Q1)]);
    assert_eq!(rest["next"], J::Null);
    assert_eq!(ok(&hub, &format!("/v1/waves/{}/curations", h32(&[0x7f; 32])))["data"], json!([]));
    // An `after` the list doesn't hold fails, so a client starts again.
    let stale = get(&hub, &format!("/v1/waves/{}/curations?after={}", h32(&W), h32(&[0x34; 32])));
    assert_eq!((stale.status, stale.json()["error"]["message"].clone()), (400, json!("after: not in this list")));
}

#[test]
fn a_curation_reads_with_its_entries_in_order() {
    let hub = curation_hub("curations-one");
    let q = ok(&hub, &format!("/v1/curations/{}", h32(&Q1)))["data"].clone();
    assert_eq!(
        q,
        json!({
            "curationId": h32(&Q1),
            "waveId": h32(&W),
            "version": 1,
            "curators": { "groupId": h32(&G), "version": 0 },
            "metadataCid": h(&[&[0x01, 0x55, 0x12, 0x20][..], &[0xc1; 32]].concat()),
            "orderKey": h(&key(0x80)),
            "status": "open",
            "entryCount": 3,
            "origin": "native",
        })
    );
    assert_eq!(ok(&hub, &format!("/v1/curations/{}", h32(&Q3)))["data"]["status"], "closed");
    let e = ok(&hub, &format!("/v1/curations/{}/entries", h32(&Q1)));
    assert_eq!(ids(&e, "entryId"), [h32(&E3), h32(&E2), h32(&E1)]);
    let rows = e["data"].as_array().unwrap();
    // E3 has no Entry record here; E2 left ACTIVE after it was added.
    assert_eq!(
        (rows[0]["entryStatus"].clone(), rows[1]["entryStatus"].clone(), rows[2]["entryStatus"].clone()),
        (J::Null, json!("withdrawn"), json!("active"))
    );
    assert_eq!((rows[2]["orderKey"].clone(), rows[2]["version"].clone()), (json!(h(&key(0x20))), json!(2)));
    let page = ok(&hub, &format!("/v1/curations/{}/entries?limit=1&after={}", h32(&Q1), h32(&E3)));
    assert_eq!((ids(&page, "entryId"), page["next"].clone()), (vec![h32(&E2)], json!(h32(&E2))));
    // An item a removal took out, as a cursor, fails rather than reading as
    // the list's end.
    let stale = get(&hub, &format!("/v1/curations/{}/entries?limit=1&after={}", h32(&Q1), h32(&[0x94; 32])));
    assert_eq!((stale.status, stale.json()["error"]["message"].clone()), (400, json!("after: not in this list")));
    assert_eq!(ok(&hub, &format!("/v1/curations/{}/entries", h32(&Q2)))["data"], json!([]));
    assert_eq!(get(&hub, &format!("/v1/curations/{}", h32(&[0x7f; 32]))).status, 404);
    assert_eq!(get(&hub, &format!("/v1/curations/{}/entries", h32(&[0x7f; 32]))).status, 404);
    assert_eq!(get(&hub, "/v1/curations/0x12").status, 400);
}

/// An item whose submission its author edited (rule version 17's EDITED)
/// names the entry that replaced it, from EntryEditedTo; every other
/// item's `editedTo` is null.
#[test]
fn an_edited_item_names_the_entry_that_replaced_it() {
    let mut s = curation_state();
    let e4: B32 = [0x94; 32];
    let r = Entry {
        decision_id: D,
        author: pid(2),
        version: 1,
        origin: origin::NATIVE,
        status: entry::EDITED,
        ..Entry::default()
    };
    typed::put(&mut s, &keys::entry(&E3), &r).unwrap();
    typed::put(&mut s, &keys::entry_edited_to(&E3), &EntryEditedTo { next: e4 }).unwrap();
    let hub = hub_of("curations-edited", &s);
    let e = ok(&hub, &format!("/v1/curations/{}/entries", h32(&Q1)));
    let rows = e["data"].as_array().unwrap();
    let pick = |r: &J| (r["entryId"].clone(), r["entryStatus"].clone(), r["editedTo"].clone());
    assert_eq!(rows.len(), 3);
    assert_eq!(pick(&rows[0]), (json!(h32(&E3)), json!("edited"), json!(h32(&e4))));
    assert_eq!(pick(&rows[1]), (json!(h32(&E2)), json!("withdrawn"), J::Null));
    assert_eq!(pick(&rows[2]), (json!(h32(&E1)), json!("active"), J::Null));
}

/// The block's index is built from the CurationEntry records, so an item
/// it holds with no record is a broken index: the read fails 500 rather
/// than return a short page that still has a `next`.
#[test]
fn an_item_with_no_record_fails_the_read() {
    let hub = curation_hub("curations-no-record");
    let path = format!("/v1/curations/{}/entries?limit=2", h32(&Q1));
    assert_eq!(ids(&ok(&hub, &path), "entryId"), [h32(&E3), h32(&E2)]);
    // The same block, so the same index, over a state without E2's record.
    let mut s = curation_state();
    records::remove(&mut s, &keys::curation_entry(&Q1, &E2)).unwrap();
    hub.set_views(views_of(&s, None));
    let r = get(&hub, &path);
    let msg = json!("the index holds a curation item with no CurationEntry record");
    assert_eq!((r.status, r.json()["error"]["message"].clone()), (500, msg));
}

#[test]
fn who_may_curate_and_who_may_manage() {
    let hub = curation_hub("curations-rights");
    let rights = |q: &B32, p: &B32| ok(&hub, &format!("/v1/curations/{}/rights/{}", h32(q), h32(p)))["data"].clone();
    let pick =
        |r: &J| (r["isCurator"].clone(), r["isManager"].clone(), r["canSetEntries"].clone(), r["canReplace"].clone());
    // B by the group, C by the CURATOR grant; A, the controller, manages
    // but does not curate.
    let (t, f) = (json!(true), json!(false));
    assert_eq!(pick(&rights(&Q1, &pid(2))), (t.clone(), f.clone(), t.clone(), f.clone()));
    assert_eq!(pick(&rights(&Q1, &pid(3))), (t.clone(), f.clone(), t.clone(), f.clone()));
    assert_eq!(pick(&rights(&Q1, &pid(1))), (f.clone(), t.clone(), f.clone(), t.clone()));
    // A closed curation takes no operation.
    let closed = rights(&Q3, &pid(2));
    assert_eq!((closed["open"].clone(), pick(&closed)), (f.clone(), (t.clone(), f.clone(), f.clone(), f.clone())));
    assert_eq!(get(&hub, &format!("/v1/curations/{}/rights/{}", h32(&Q1), h32(&pid(9)))).status, 404);
}

#[test]
fn the_feed_carries_the_curation_families() {
    for f in [keys::family::CURATION, keys::family::CURATION_ENTRY] {
        assert!(super::super::feed::in_feed(f), "0x{f:04x}");
    }
}

// These small unit fixtures use a single synthetic clock for their
// timestamps. The integration test uses ordinary schedule entries.
fn post_views(s: &State, binding: Option<Binding>, network: B32) -> Views {
    let mut views = views_of(s, binding);
    views.network_id = network;
    views.schedule = Arc::new(schedule().map_rule_sets(|_| Rules::rule19_preview(network)));
    views
}

fn public_posts_state() -> State {
    let mut s = curation_state();
    for (id, k) in [(E2, key(0x20)), (E1, key(0x08))] {
        typed::put(&mut s, &keys::curation_post(&Q1, &id), &typed::CurationPost { order_key: k, version: 3 }).unwrap();
    }
    s
}

#[test]
fn mixed_pages_keep_the_root_and_distinguish_identical_ids() {
    let mut s = public_posts_state();
    let hub = hub_of("mixed-membership", &s);
    hub.set_views(post_views(&s, None, NID));
    let path = format!("/v1/curations/{}/items", h32(&Q1));
    let read = format!("{path}?at=head&limit=3");
    let first = ok(&hub, &read);
    assert_eq!(first["read"]["at"], "head");
    assert_eq!(first["data"]["proofs"], J::Null);
    assert_eq!(first["data"]["entries"][0]["entryId"], h32(&E3));
    assert_eq!(first["data"]["entries"][1]["entryId"], h32(&E2));
    assert_eq!(first["data"]["posts"][0]["postId"], h32(&E1));
    assert_eq!(first["data"]["posts"].as_array().unwrap().len(), 1);
    assert_eq!(first["data"]["postCount"], 2);
    let cursor = first["next"].as_str().unwrap();
    let next = format!("{read}&after={cursor}");
    let last = ok(&hub, &next);
    assert_eq!(last["data"]["posts"][0]["postId"], h32(&E2));
    assert_eq!(last["data"]["entries"][0]["entryId"], h32(&E1));
    assert!(last["next"].is_null());
    assert_eq!(get(&hub, &format!("{path}?after={cursor}")).status, 409);
    assert_eq!(get(&hub, &format!("{path}?height=12")).status, 409);
    assert_eq!(get(&hub, &format!("{path}?height=10&at=head&proof=1")).status, 400);
    assert_eq!(get(&hub, &format!("{path}?height=1&proof=1")).status, 409);
    assert_eq!(get(&hub, &format!("{path}?limit=0")).status, 400);
    assert_eq!(get(&hub, &format!("{path}?at=head&proof=1")).status, 400);
    assert_eq!(get(&hub, &format!("{path}?proof=1")).status, 503);
    let rights = format!("/v1/curations/{}/rights/{}", h32(&Q1), h32(&pid(3)));
    assert_eq!(ok(&hub, &format!("{rights}?at=head"))["data"]["isCurator"], true);
    let mut changed = post_views(&s, None, NID);
    records::remove(&mut s, &keys::role_grant(&W, role::CURATOR, &pid(3))).unwrap();
    records::remove(&mut s, &keys::curation_post(&Q1, &E1)).unwrap();
    let mut w: Wave = typed::get(&s, &keys::wave(&W)).unwrap();
    w.read_group = GroupRef { group_id: G, version: 0 };
    typed::put(&mut s, &keys::wave(&W), &w).unwrap();
    changed.head.state = s;
    changed.head.at.root = [0xbb; 32];
    hub.set_views(changed);
    assert_eq!(get(&hub, &next).status, 409);
    let head = ok(&hub, &read);
    assert_eq!(head["data"]["wave"]["membersOnly"], true);
    assert_eq!(head["data"]["postCount"], 1);
    assert_eq!(ok(&hub, &format!("{rights}?at=head"))["data"]["isCurator"], false);
    assert_eq!(ok(&hub, &rights)["data"]["isCurator"], true);
    assert_eq!(ok(&hub, &path)["data"]["postCount"], 2);
}

#[test]
fn finalized_pages_prove_the_wave_list_and_each_reference() {
    let s = public_posts_state();
    let (app, reg) = s.roots();
    let fields = StateCommitment {
        network_id: NID,
        height: 10,
        native_time: schedule().slot_start_ms(10).unwrap(),
        rule_version: 19,
        app_state_root: app,
        registration_root: reg,
        ..StateCommitment::default()
    };
    let binding = Binding { header_version: 1, header_fields_hash: [9; 32], fields: fields.clone() };
    let root =
        StateProof { header_version: 1, header_fields_hash: [9; 32], fields, proof: s.prove(&keys::wave(&W)).unwrap() }
            .block_root();
    let hub = hub_of("mixed-proofs", &s);
    let mut views = post_views(&s, Some(binding.clone()), NID);
    views.finalized.at.root = root;
    hub.set_views(views);
    let path = format!("/v1/curations/{}/items?at=finalized&proof=1", h32(&Q1));
    let page = ok(&hub, &path);
    assert_eq!(page["read"]["root"], h32(&root));
    assert_eq!(page["data"]["ruleVersion"], 19);
    let pinned = ok(&hub, &format!("{path}&height=10&limit=1"));
    assert_eq!(pinned["data"]["proofs"].as_array().unwrap().len(), 3);
    let after = pinned["next"].as_str().unwrap();
    let next = ok(&hub, &format!("{path}&height=10&limit=1&after={after}"));
    assert_eq!(next["data"]["entries"][0]["entryId"], h32(&E3));
    assert_eq!(get(&hub, &format!("/v1/curations/{}/items?after={after}", h32(&Q1))).status, 409);
    let proofs = page["data"]["proofs"].as_array().unwrap();
    let keys = [
        keys::wave(&W),
        keys::curation(&Q1),
        keys::curation_post(&Q1, &E1),
        keys::curation_entry(&Q1, &E3),
        keys::curation_entry(&Q1, &E2),
        keys::curation_post(&Q1, &E2),
        keys::curation_entry(&Q1, &E1),
    ];
    assert_eq!(proofs.len(), keys.len());
    for (p, k) in proofs.iter().zip(keys) {
        let bytes = chain_tx::hash::unhex(p["stateProof"].as_str().unwrap()).unwrap();
        let sp = StateProof::decode(&bytes).unwrap();
        sp.verify(&root).unwrap();
        assert!(sp.verify(&[0; 32]).is_err());
        assert_eq!(p["key"], h(&k));
        assert_eq!(sp.proof.state_key, k);
        assert!(sp.proof.value.is_some());
    }
    hub.set_views(post_views(&s, Some(binding), NID));
    assert_eq!(get(&hub, &path).status, 503);
}

#[test]
fn public_post_proof_fixture() {
    let w = [0x11; 32];
    let q = [0x22; 32];
    let post = chain_tx::hash::unhex32("0x25ad7825cdfdb38f6e28a761c4f9306996233b4445eeb0003eebd40acc5f39bf").unwrap();
    let mut s = State::new();
    let wave = Wave {
        version: 1,
        controller: [0x33; 32],
        wave_type: wave::CHAT,
        status: wave::OPEN,
        policy_version: 1,
        origin: origin::NATIVE,
        ..Wave::default()
    };
    let cid =
        chain_tx::hash::unhex("0x01551220728c616f7b8e8a46563a3f7ca6dac2ebc60664ef7822a595278351ee664f2f1d").unwrap();
    let list = Curation {
        wave_id: w,
        version: 1,
        curators: GroupRef { group_id: G, version: 0 },
        metadata_cid: cid,
        order_key: key(0x40),
        status: status::OPEN,
        entry_count: 1,
        origin: origin::NATIVE,
    };
    typed::put(&mut s, &keys::wave(&w), &wave).unwrap();
    typed::put(&mut s, &keys::curation(&q), &list).unwrap();
    typed::put(&mut s, &keys::curation_entry(&q, &post), &typed::CurationEntry { order_key: key(0x20), version: 1 })
        .unwrap();
    typed::put(&mut s, &keys::curation_post(&q, &post), &typed::CurationPost { order_key: key(0x20), version: 1 })
        .unwrap();
    let (app, reg) = s.roots();
    let fields = StateCommitment {
        network_id: [0x19; 32],
        height: 10,
        native_time: schedule().slot_start_ms(10).unwrap(),
        rule_version: 19,
        app_state_root: app,
        registration_root: reg,
        ..StateCommitment::default()
    };
    let binding = Binding { header_version: 1, header_fields_hash: [9; 32], fields: fields.clone() };
    let root =
        StateProof { header_version: 1, header_fields_hash: [9; 32], fields, proof: s.prove(&keys::wave(&w)).unwrap() }
            .block_root();
    let hub = Hub::open(&dir("public-proofs")).unwrap();
    let mut views = post_views(&s, Some(binding), [0x19; 32]);
    views.finalized.at.root = root;
    let trusted =
        chain_tx::hash::unhex32("0x88ef96f8598a2f96954a9c969dddab4364bc990342bf44ee9cedf2f15d3b490d").unwrap();
    let local = Snapshot::bind(&views.finalized, [0x19; 32], trusted).unwrap();
    let scope = local.scope(&w, &q).unwrap();
    println!("MIXED_SCOPE={scope}");
    assert_eq!(
        scope,
        json!({"network":h32(&[0x19;32]),"root":h32(&trusted),"height":10,"time":1800000300000_u64,
        "curationId":h32(&q),"postCount":1})
    );
    assert!(local.posting_rights(&w, &pid(2), &wallet(3), &held_lists()).is_err());
    hub.set_views(views);
    let path = format!("/v1/curations/{}/items?at=finalized&proof=1", h32(&q));
    let page = ok(&hub, &path);
    assert_eq!(page["read"]["root"], "0x88ef96f8598a2f96954a9c969dddab4364bc990342bf44ee9cedf2f15d3b490d");
    assert_eq!(page["data"]["entries"][0]["entryId"], h32(&post));
    assert_eq!(page["data"]["posts"][0]["postId"], h32(&post));
    // A valid curation proof supplies no historical permission to post.
    // This view has neither a role grant nor an admission record.
    let absent = keys::role_grant(&w, role::CURATOR, &pid(3));
    let read = ok(&hub, &format!("/v1/proof/{}?height=10", h(&absent)));
    assert_eq!(read["read"]["at"], "finalized");
    assert_eq!(read["data"]["member"], false);
    let bytes = chain_tx::hash::unhex(read["data"]["stateProof"].as_str().unwrap()).unwrap();
    let sp = StateProof::decode(&bytes).unwrap();
    sp.verify(&root).unwrap();
    assert_eq!(sp.proof.state_key, absent);
    assert!(sp.proof.value.is_none());
    assert_eq!(get(&hub, &format!("/v1/proof/{}?height=9", h(&absent))).status, 409);
    assert_eq!(page["read"]["root"], h32(&root));
}

fn complete_side(s: &State) -> Side {
    let (app, reg) = s.roots();
    let fields = StateCommitment {
        network_id: NID,
        height: 10,
        native_time: schedule().slot_start_ms(10).unwrap(),
        rule_version: 19,
        app_state_root: app,
        registration_root: reg,
        ..StateCommitment::default()
    };
    let binding = Binding { header_version: 1, header_fields_hash: [9; 32], fields: fields.clone() };
    let mut side = views_of(s, Some(binding)).finalized;
    side.at.root =
        StateProof { header_version: 1, header_fields_hash: [9; 32], fields, proof: s.prove(&keys::wave(&W)).unwrap() }
            .block_root();
    side
}

#[test]
fn only_a_complete_replay_can_supply_the_post_count() {
    let s = public_posts_state();
    let mut side = complete_side(&s);
    let root = side.at.root;
    let snap = Snapshot::bind(&side, NID, root).unwrap();
    assert_eq!(snap.scope(&W, &Q1).unwrap()["postCount"], 2);
    assert_eq!(snap.scope(&W, &Q2).unwrap()["postCount"], 0);
    assert!(snap.scope(&G, &Q1).is_err());
    assert!(Snapshot::bind(&side, G, root).is_err());
    assert!(Snapshot::bind(&side, NID, Q1).is_err());
    // All offered pages can have valid proofs while the last post is missing.
    let kept = [
        keys::curation(&Q1),
        keys::wave(&W),
        keys::curation_post(&Q1, &E1),
        keys::curation_entry(&Q1, &E1),
        keys::curation_entry(&Q1, &E2),
        keys::curation_entry(&Q1, &E3),
    ];
    let partial = s.witness(&kept.iter().cloned().collect());
    assert_eq!(partial.roots(), s.roots());
    for k in kept {
        let offered = partial.prove(&k).unwrap();
        assert!(offered.value.is_some());
        offered.verify(&s.roots().0).unwrap();
    }
    side.state = partial;
    assert!(Snapshot::bind(&side, NID, root).is_err());
    side.state = s;
    records::remove(&mut side.state, &keys::curation_post(&Q1, &E2)).unwrap();
    assert!(Snapshot::bind(&side, NID, root).is_err());
}

#[test]
fn historical_posting_rights_depend_on_the_state_at_the_pinned_block() {
    let mut s = public_posts_state();
    let mut w: Wave = typed::get(&s, &keys::wave(&W)).unwrap();
    w.post_group = GroupRef { group_id: G, version: 0 };
    typed::put(&mut s, &keys::wave(&W), &w).unwrap();
    let earlier = complete_side(&s);
    let snapshot = Snapshot::bind(&earlier, NID, earlier.at.root).unwrap();
    let b = snapshot.posting_rights(&W, &pid(2), &wallet(3), &held_lists()).unwrap();
    assert!(b.wallet_bound && b.active && b.wave_open && b.wave_public && b.in_post_group);
    let a = snapshot.posting_rights(&W, &pid(1), &wallet(3), &held_lists()).unwrap();
    assert!(!a.wallet_bound && !a.in_post_group);
    records::remove(&mut s, &keys::address_binding(&wallet(3))).unwrap();
    w.read_group = w.post_group;
    typed::put(&mut s, &keys::wave(&W), &w).unwrap();
    let changed = complete_side(&s);
    assert!(Snapshot::bind(&changed, NID, earlier.at.root).is_err());
    let now = Snapshot::bind(&changed, NID, changed.at.root).unwrap();
    let after = now.posting_rights(&W, &pid(2), &wallet(3), &held_lists()).unwrap();
    assert!(!after.wallet_bound && !after.wave_public);
    assert_eq!(snapshot.posting_rights(&W, &pid(2), &wallet(3), &held_lists()).unwrap(), b);
}
