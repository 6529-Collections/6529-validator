//! Rule version 8's handle limits on the API's side (P61): a draft refuses
//! a HANDLE_CLAIM the handler would refuse, and an IDENTITY_CREATE with a
//! handle, before anything is signed, in plain words; the identity view's
//! `handleClaim` says whether the identity may claim now. Under the handle
//! limits over row 7 (`Rules::into_handles_preview`, as P61's rv8 vectors
//! run them) and rule version 7's.

use chain_exec::typed::HandleClaimAt;

use super::*;

/// The views of `s` under rule version 8's handle limits over row 7.
fn views8(s: &State) -> Views {
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID)
        .map_rule_sets(|r| r.clone().into_handles_preview());
    let mut v = views_of(s, None);
    v.schedule = Arc::new(sched);
    v
}

/// `views8` with the identity extras' `open` over its definition
/// (`identity_extras::test_definition`): E7's take-back.
fn views_extras(s: &State) -> Views {
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|r| {
        let mut r = r.clone().into_handles_preview();
        r.define(&chain_tx::identity_extras::test_definition());
        r
    });
    let mut v = views_of(s, None);
    v.schedule = Arc::new(sched);
    v
}

fn views7(s: &State) -> Views {
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID)
        .map_rule_sets(|r| r.clone().into_row7_preview());
    let mut v = views_of(s, None);
    v.schedule = Arc::new(sched);
    v
}

fn hub_on(name: &str, views: Views) -> Arc<Hub> {
    let hub = Hub::open(&dir(name)).unwrap();
    hub.set_views(views);
    hub.add_tdh(TdhHeld::of(&held_lists(), TDH_DAY).unwrap());
    hub
}

/// A's HANDLE_CLAIM of `handle`, signed by its wallet 1.
fn claim(handle: &str) -> J {
    json!({
        "opType": "HANDLE_CLAIM", "principal": h32(&pid(1)), "signer": h(&wallet(1)),
        "body": { "handle": handle, "expectedCurrent": "tester_one" },
    })
}

/// The refusal's status and message.
fn refused(hub: &Hub, req: &J) -> (u16, String) {
    let r = post(hub, "/v1/draft", req);
    (r.status, r.json()["error"]["message"].as_str().unwrap_or("").to_string())
}

#[test]
fn a_draft_refuses_what_rule_version_8s_handler_would() {
    // A's wallets were imported (seasoned) and its cluster holds 3,000 TDH:
    // a 5-byte name drafts, and the draft says nothing of the TDH.
    let hub = hub_on("rv8-draft", views8(&state()));
    let r = post(&hub, "/v1/draft", &claim("alice"));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["data"]["handleClaimTdh"], J::Null);
    // A 4-byte name: 0x2130, field 1.
    let (status, m) = refused(&hub, &claim("ally"));
    assert_eq!(status, 422);
    assert!(m.starts_with("0x2130 HANDLE_TOO_SHORT") && m.ends_with("Short handles open later."), "{m}");
    // C, wallet 4, holds no TDH: 0x2132.
    let c = json!({
        "opType": "HANDLE_CLAIM", "principal": h32(&pid(3)), "signer": h(&wallet(4)),
        "body": { "handle": "carol", "expectedCurrent": "" },
    });
    let (status, m) = refused(&hub, &c);
    assert_eq!(status, 422);
    assert!(
        m.starts_with("0x2132 HANDLE_TDH_LOW") && m.ends_with("Handles need 1,000 TDH from wallets held 30 days."),
        "{m}"
    );
    // A claimed a moment ago: 0x2131.
    let mut s = state();
    let just = HandleClaimAt { last_claim_ms: T0 + 1 };
    chain_exec::typed::put(&mut s, &keys::handle_claim_at(&pid(1)), &just).unwrap();
    let hub = hub_on("rv8-draft-wait", views8(&s));
    let (status, m) = refused(&hub, &claim("alice"));
    assert_eq!(status, 422);
    assert!(m.starts_with("0x2131 HANDLE_CLAIM_WAIT") && m.ends_with("One handle change per 30 days."), "{m}");
    // IDENTITY_CREATE with a handle: 0x010D, field 2.
    let w = Wallet::from_seed(b"api mode rv8 creator");
    let create = json!({
        "opType": "IDENTITY_CREATE", "signer": h(&w.address()),
        "body": { "handle": "dave_1", "profileDocCid": "0x" },
    });
    let (status, m) = refused(&hub, &create);
    assert_eq!(status, 422);
    assert!(m.starts_with("0x010D") && m.ends_with(super::super::draft::CREATE_NO_HANDLE_WORDS), "{m}");
}

#[test]
fn a_draft_checks_in_the_handlers_order() {
    // P40's check 2 before (a): a taken 3-byte name is 0x2103, not 0x2130.
    let mut s = state();
    let taken = chain_exec::typed::Handle {
        principal_id: pid(3),
        status: chain_exec::typed::Handle::CLAIMED,
        since: 1,
        reserved_until: 0,
    };
    chain_exec::typed::put(&mut s, &keys::handle("abc"), &taken).unwrap();
    let hub = hub_on("rv8-draft-order", views8(&s));
    let (status, m) = refused(&hub, &claim("abc"));
    assert_eq!(status, 422);
    assert!(m.starts_with("0x2103"), "{m}");
    // Check 1 too: a stale expectedCurrent is 0x1001 before (a).
    let stale = json!({
        "opType": "HANDLE_CLAIM", "principal": h32(&pid(1)), "signer": h(&wallet(1)),
        "body": { "handle": "abd", "expectedCurrent": "someone_else" },
    });
    let (status, m) = refused(&hub, &stale);
    assert_eq!(status, 422);
    assert!(m.starts_with("0x1001"), "{m}");
    // Step 6's alphabet check before the handle rule: "T8" is 0x010B.
    let w = Wallet::from_seed(b"api mode rv8 creator order");
    let create = json!({
        "opType": "IDENTITY_CREATE", "signer": h(&w.address()),
        "body": { "handle": "T8", "profileDocCid": "0x" },
    });
    let (status, m) = refused(&hub, &create);
    assert_eq!(status, 422);
    assert!(m.starts_with("0x010B"), "{m}");
    // Step 6 before the handler for a claim too: "ABC" is 0x010B field 1,
    // not 0x2130; a handle equal to expectedCurrent is 0x010D field 2, not
    // 0x2103.
    let (status, m) = refused(&hub, &claim("ABC"));
    assert_eq!(status, 422);
    assert!(m.starts_with("0x010B") && m.contains("detail 65536"), "{m}");
    let same = json!({
        "opType": "HANDLE_CLAIM", "principal": h32(&pid(1)), "signer": h(&wallet(1)),
        "body": { "handle": "tester_one", "expectedCurrent": "tester_one" },
    });
    let (status, m) = refused(&hub, &same);
    assert_eq!(status, 422);
    assert!(m.starts_with("0x010D") && m.contains("detail 131072"), "{m}");
    assert!(!m.ends_with(super::super::draft::CREATE_NO_HANDLE_WORDS), "{m}");
    // A create's legacyId refusal is field 1, not the handle's rule: no
    // handle words.
    let legacy = json!({
        "opType": "IDENTITY_CREATE", "signer": h(&w.address()),
        "body": { "legacyId": "0x0102030405060708090a0b0c0d0e0f10", "handle": "dave_1", "profileDocCid": "0x" },
    });
    let (status, m) = refused(&hub, &legacy);
    assert_eq!(status, 422);
    assert!(m.starts_with("0x010D") && m.contains("detail 65536"), "{m}");
    assert!(!m.ends_with(super::super::draft::CREATE_NO_HANDLE_WORDS), "{m}");
}

#[test]
fn a_claim_drafted_after_its_wait_starts_no_earlier_than_the_wait_ends() {
    // A claimed 30 days ago, less the draft's default lead: the wait ends
    // a moment before the node's time, after the default notBefore (a
    // minute before it), so the draft's notBefore is the wait's end and no
    // block before it takes the claim.
    let now = views8(&state()).made_ms;
    let mut s = state();
    let last = now - 2_592_000_000 - 10_000;
    chain_exec::typed::put(&mut s, &keys::handle_claim_at(&pid(1)), &HandleClaimAt { last_claim_ms: last }).unwrap();
    let hub = hub_on("rv8-draft-not-before", views8(&s));
    let r = post(&hub, "/v1/draft", &claim("alice"));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let nb: u64 = r.json()["data"]["envelope"]["header"]["notBefore"].as_str().unwrap().parse().unwrap();
    assert_eq!(nb, last + 2_592_000_000);
    // With no HandleClaimAt the default stands, a minute before now.
    let hub = hub_on("rv8-draft-not-before-none", views8(&state()));
    let r = post(&hub, "/v1/draft", &claim("alice"));
    let nb: u64 = r.json()["data"]["envelope"]["header"]["notBefore"].as_str().unwrap().parse().unwrap();
    assert_eq!(nb, now - super::super::draft::EARLY_MS);
}

#[test]
fn a_take_back_drafts_past_the_limits_under_the_identity_extras() {
    // "ally", a 4-byte name, held for A (E7) for a day more; A claimed a
    // moment ago, so it is in its wait.
    let now = views8(&state()).made_ms;
    let mut s = state();
    let held = chain_exec::typed::Handle {
        principal_id: pid(1),
        status: chain_exec::typed::Handle::RESERVED,
        since: T0,
        reserved_until: now + 86_400_000,
    };
    chain_exec::typed::put(&mut s, &keys::handle("ally"), &held).unwrap();
    let right = chain_exec::typed::HandleTakeBack { handle: "ally".into() };
    chain_exec::typed::put(&mut s, &keys::handle_take_back(&pid(1)), &right).unwrap();
    chain_exec::typed::put(&mut s, &keys::handle_claim_at(&pid(1)), &HandleClaimAt { last_claim_ms: now }).unwrap();
    // Under the identity extras A takes it back: neither (a) nor (b)
    // refuses it, and its notBefore is the default, not the wait's end.
    let hub = hub_on("extras-take-back", views_extras(&s));
    let r = post(&hub, "/v1/draft", &claim("ally"));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let nb: u64 = r.json()["data"]["envelope"]["header"]["notBefore"].as_str().unwrap().parse().unwrap();
    assert_eq!(nb, now - super::super::draft::EARLY_MS);
    // Another name A claims is still in the wait: 0x2131.
    let (status, m) = refused(&hub, &claim("alice"));
    assert_eq!(status, 422);
    assert!(m.starts_with("0x2131 HANDLE_CLAIM_WAIT"), "{m}");
    // Under rule version 8 alone the name is reserved: 0x2104.
    let hub = hub_on("extras-take-back-rv8", views8(&s));
    let (status, m) = refused(&hub, &claim("ally"));
    assert_eq!(status, 422);
    assert!(m.starts_with("0x2104"), "{m}");
}

#[test]
fn a_draft_without_the_tdh_lists_leaves_the_tdh_to_the_transaction() {
    // The views read TDH day 3, but this node holds no lists for it: the
    // claim drafts and says the TDH is checked when it runs.
    let hub = Hub::open(&dir("rv8-draft-no-lists")).unwrap();
    hub.set_views(views8(&state()));
    let r = post(&hub, "/v1/draft", &claim("alice"));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(r.json()["data"]["handleClaimTdh"], super::super::draft::TDH_AT_SUBMIT_WORDS);
}

#[test]
fn rule_version_7_drafts_all_three() {
    let hub = hub_on("rv7-draft-handles", views7(&state()));
    assert_eq!(post(&hub, "/v1/draft", &claim("ally")).status, 200);
    let w = Wallet::from_seed(b"api mode rv7 creator");
    let create = json!({
        "opType": "IDENTITY_CREATE", "signer": h(&w.address()),
        "body": { "handle": "dave_1", "profileDocCid": "0x" },
    });
    assert_eq!(post(&hub, "/v1/draft", &create).status, 200);
}

#[test]
fn a_handle_read_for_an_identity_says_whether_it_may_claim_it() {
    let hub = hub_on("rv8-handle-for", views8(&state()));
    let a = h32(&pid(1));
    let free = ok(&hub, &format!("/v1/handles/alice?at=head&for={a}"))["data"].clone();
    assert_eq!((free["available"].clone(), free["claimable"].clone()), (json!(true), json!(true)));
    assert_eq!(free["handleClaim"]["reason"], J::Null);
    // A short name is free but held back: not claimable, reason "short".
    let short = ok(&hub, &format!("/v1/handles/ally?at=head&for={a}"))["data"].clone();
    assert_eq!((short["available"].clone(), short["claimable"].clone()), (json!(true), json!(false)));
    assert_eq!(short["handleClaim"]["reason"], "short");
    // Without `for`, the answer is as before.
    let plain = ok(&hub, "/v1/handles/ally?at=head")["data"].clone();
    assert!(plain.get("claimable").is_none() && plain.get("handleClaim").is_none());
}

/// `GET /v1/handle-rules`: the rule set's handle limits, with no
/// identity, for sign-up's name step; `null` before rule version 8.
#[test]
fn the_handle_rules_read_gives_the_next_slots_limits() {
    let read = |hub: &Hub| ok(hub, "/v1/handle-rules?at=head")["data"].clone();
    // Rule version 7: no limits.
    assert!(read(&hub_on("rv7-handle-rules", views7(&state()))).is_null());
    // Row 8's entry values, under $fake6529: names of 3 and 4 bytes wait.
    assert_eq!(
        read(&hub_on("rv8-handle-rules", views8(&state()))),
        json!({ "minTdh": "1000", "seasonDays": 30, "claimWaitDays": 30, "shortNamesOpen": false, "minLength": 5 })
    );
    // Another rule set, its own values: a wait of 7 days and a millisecond
    // reads 8 days; under $6529 short names are open.
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID).map_rule_sets(|r| {
        let mut r = r.clone().into_handles_preview();
        r.handle_min_tdh = 2_500;
        r.handle_season_days = 90;
        r.handle_claim_wait_ms = 7 * 86_400_000 + 1;
        r.currency_asset = chain_tx::ids::asset_6529();
        r
    });
    let mut v = views_of(&state(), None);
    v.schedule = Arc::new(sched);
    assert_eq!(
        read(&hub_on("rv8-handle-rules-other", v)),
        json!({ "minTdh": "2500", "seasonDays": 90, "claimWaitDays": 8, "shortNamesOpen": true, "minLength": 3 })
    );
}

#[test]
fn the_identity_view_says_whether_it_may_claim() {
    let at_head =
        |hub: &Hub, p: &B32| ok(hub, &format!("/v1/identities/{}?at=head", h32(p)))["data"]["handleClaim"].clone();
    // Row 8: A's seasoned 3,000 clears 1,000; C holds none.
    let hub = hub_on("rv8-view", views8(&state()));
    assert_eq!(
        at_head(&hub, &pid(1)),
        json!({ "eligible": true, "seasonedTdh": "3000", "minTdh": "1000", "nextClaimAt": null, "shortNamesOpen": false, "reason": null })
    );
    let c = at_head(&hub, &pid(3));
    assert_eq!(
        (c["eligible"].clone(), c["reason"].clone(), c["seasonedTdh"].clone()),
        (json!(false), json!("tdh"), json!("0"))
    );
    // A in its wait: not eligible until lastClaimMs + 30 days.
    let mut s = state();
    let last = T0 + 1;
    chain_exec::typed::put(&mut s, &keys::handle_claim_at(&pid(1)), &HandleClaimAt { last_claim_ms: last }).unwrap();
    let hub = hub_on("rv8-view-wait", views8(&s));
    let a = at_head(&hub, &pid(1));
    assert_eq!((a["eligible"].clone(), a["reason"].clone()), (json!(false), json!("wait")));
    assert_eq!(a["nextClaimAt"], json!(last + 2_592_000_000));
    // No lists for the read's TDH day: the TDH is checked when it runs.
    let hub = Hub::open(&dir("rv8-view-no-lists")).unwrap();
    hub.set_views(views8(&state()));
    let a = at_head(&hub, &pid(1));
    assert_eq!(
        (a["eligible"].clone(), a["reason"].clone(), a["seasonedTdh"].clone()),
        (json!(true), json!("tdh_unchecked"), J::Null)
    );
    // Rule version 7: every claim open, no minimum.
    let hub = hub_on("rv7-view", views7(&state()));
    assert_eq!(
        at_head(&hub, &pid(1)),
        json!({ "eligible": true, "seasonedTdh": null, "minTdh": null, "nextClaimAt": null, "shortNamesOpen": true, "reason": null })
    );
}

#[test]
fn the_identity_view_names_a_live_take_back() {
    let view = |s: &State, name: &str| {
        let hub = hub_on(name, views_extras(s));
        ok(&hub, &format!("/v1/identities/{}?at=head", h32(&pid(1))))["data"].clone()
    };
    // No take-back record: no `takeBack`.
    assert!(view(&state(), "take-back-none").get("takeBack").is_none());
    // "ally", given up by A and held for it for a day more, which its
    // record names: the name A may take back, and until when.
    let now = views8(&state()).made_ms;
    let mut s = state();
    let until = now + 86_400_000;
    let held = chain_exec::typed::Handle {
        principal_id: pid(1),
        status: chain_exec::typed::Handle::RESERVED,
        since: T0,
        reserved_until: until,
    };
    chain_exec::typed::put(&mut s, &keys::handle("ally"), &held).unwrap();
    let right = chain_exec::typed::HandleTakeBack { handle: "ally".into() };
    chain_exec::typed::put(&mut s, &keys::handle_take_back(&pid(1)), &right).unwrap();
    assert_eq!(view(&s, "take-back-live")["takeBack"], json!({ "handle": "ally", "reservedUntil": until }));
    // The reservation over, or held for no one: no `takeBack`.
    let mut over = s.fork();
    let ended = chain_exec::typed::Handle { reserved_until: 0, ..held.clone() };
    chain_exec::typed::put(&mut over, &keys::handle("ally"), &ended).unwrap();
    assert!(view(&over, "take-back-over").get("takeBack").is_none());
    let mut public = s.fork();
    let anyones = chain_exec::typed::Handle { principal_id: [0; 32], ..held };
    chain_exec::typed::put(&mut public, &keys::handle("ally"), &anyones).unwrap();
    assert!(view(&public, "take-back-public").get("takeBack").is_none());
}

/// The reads of a RESERVED handle (P61 1.14's readers under the identity
/// extras): its holder shows only while the holder's HandleTakeBack names
/// the handle and the reservation has not ended; any other RESERVED
/// handle, whatever its holder, reads as reserved for anyone
/// (`principalId` null), a lagging one whose cooldown item has not run
/// included, in the handle's own read and in the prefix list alike.
#[test]
fn a_reserved_handle_shows_its_holder_only_while_its_take_back_names_it() {
    use chain_exec::typed::HandleTakeBack;
    let now = views8(&state()).made_ms;
    let held = Handle { principal_id: pid(1), status: Handle::RESERVED, since: T0, reserved_until: now + 86_400_000 };
    let shown = |s: &State, name: &str| {
        let hub = hub_on(name, views_extras(s));
        let one = ok(&hub, "/v1/handles/ally")["data"]["principalId"].clone();
        let rows = ok(&hub, "/v1/handles?prefix=all")["data"].clone();
        let row = rows.as_array().unwrap().iter().find(|r| r["handle"] == "ally").unwrap()["principalId"].clone();
        assert_eq!(one, row, "{name}: both reads agree");
        one
    };
    let mut s = state();
    chain_exec::typed::put(&mut s, &keys::handle("ally"), &held).unwrap();
    // No take-back record: reserved for anyone.
    assert_eq!(shown(&s, "reserved-no-right"), J::Null);
    // A's take-back names another handle: still anyone's.
    let other = HandleTakeBack { handle: "alicia".into() };
    chain_exec::typed::put(&mut s, &keys::handle_take_back(&pid(1)), &other).unwrap();
    assert_eq!(shown(&s, "reserved-other-right"), J::Null);
    // It names this one: A's, to take back.
    let right = HandleTakeBack { handle: "ally".into() };
    chain_exec::typed::put(&mut s, &keys::handle_take_back(&pid(1)), &right).unwrap();
    assert_eq!(shown(&s, "reserved-right"), json!(h32(&pid(1))));
    // The same, its reservation ended before the read while the item
    // lags: anyone's.
    let ended = Handle { reserved_until: T0, ..held };
    chain_exec::typed::put(&mut s, &keys::handle("ally"), &ended).unwrap();
    assert_eq!(shown(&s, "reserved-ended"), J::Null);
}
