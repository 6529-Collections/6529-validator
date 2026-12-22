//! Founder-run champions (rule version 17) in API mode: `/v1/level/{p}`
//! in the read envelope, `/v1/champions`, the identity read's `champion`,
//! `championFounder` and `mergedFrom`, and a champion's records in a
//! record's JSON.

use super::*;
use chain_exec::typed::{Champion, ChampionAt, ChampionScan};
use chain_state::state::StateView;
use chain_tx::champions::{PRINCIPAL_CHAMPION, PRINCIPAL_FOUNDER};

/// The level read, stamped as every read: the level by the chain's own
/// functions, `champion` null for a principal that isn't one; 404 for no
/// identity, 400 for a bad id; `?at=head` read at the head.
#[test]
fn a_level_read_in_the_envelope() {
    let hub = hub("level");
    let a = pid(1);
    let path = format!("/v1/level/{}", h32(&a));
    let r = ok(&hub, &path);
    assert_eq!(r["read"]["at"], "finalized");
    assert_eq!((r["read"]["height"].clone(), r["read"]["headHeight"].clone()), (json!(10), json!(12)));
    let d = &r["data"];
    assert_eq!(d["principalId"], h32(&a));
    // REP 500 and the cluster's 3,000: a score of 3,500, level 8.
    assert_eq!((d["rep"].clone(), d["tdh"].clone(), d["score"].clone()), (json!("500"), json!("3000"), json!("3500")));
    assert_eq!((d["level"].clone(), d["tdhDay"].clone()), (json!(8), json!(TDH_DAY)));
    assert_eq!(d["champion"], J::Null);
    let head = ok(&hub, &format!("{path}?at=head"));
    assert_eq!((head["read"]["at"].clone(), head["read"]["height"].clone()), (json!("head"), json!(12)));
    assert_eq!(head["data"], *d);
    let r = get(&hub, &format!("/v1/level/{}", h32(&[0x99; 32])));
    assert_eq!((r.status, r.json()["error"]["code"].clone()), (404, json!("not_found")));
    assert_eq!(r.json()["read"]["at"], "finalized");
    assert_eq!(get(&hub, "/v1/level/0x12").status, 400);
    assert_eq!(get(&hub, &format!("{path}?at=later")).status, 400);
}

/// A's identity marked a champion: its Champion as step 9 reads it at the
/// read's time, the identity read's `champion` true, and its Principal at
/// schemaVersion 2 with its flags and its wallet's Receivable at
/// schemaVersion 2 naming it in a record's JSON, where every version 1
/// record reads as before.
#[test]
fn a_champions_level_identity_and_records() {
    let hub = hub("champion");
    let a = pid(1);
    let mut s = state();
    let pr: Principal = typed::get(&s, &keys::principal(&a)).unwrap();
    typed::put(&mut s, &keys::principal(&a), &Principal { flags: 1, ..pr }).unwrap();
    let t = views_of(&s, None).finalized.at.time_ms;
    let day = chain_tx::champions::utc_day(t);
    let rec = Champion {
        founder: pid(2),
        charter_hash: [1; 32],
        daily_out_cap: 50,
        out_day: day,
        out_today: 10,
        paused: 1,
        frozen_since_ms: 1,
        clear_at_ms: t + 1,
    };
    typed::put(&mut s, &keys::champion(&a), &rec).unwrap();
    chain_exec::champions::prove(&mut s, &wallet(1)).unwrap();
    chain_exec::champions::mark_wallet(&mut s, &wallet(1)).unwrap();
    hub.set_views(views_of(&s, None));
    let d = ok(&hub, &format!("/v1/level/{}", h32(&a)))["data"].clone();
    let want = json!({
        "frozen": true,
        "frozenSinceMs": 1,
        "clearAtMs": t + 1,
        "paused": true,
        "dailyOutCap": "50",
        "outDay": day,
        "outToday": "10",
        "capLeftToday": "40",
    });
    assert_eq!(d["champion"], want);
    assert_eq!(d["level"], 8, "its level as any identity's");
    assert_eq!(ok(&hub, &format!("/v1/identities/{}", h32(&a)))["data"]["champion"], json!(true));
    assert_eq!(ok(&hub, &format!("/v1/identities/{}", h32(&pid(2))))["data"]["champion"], json!(false));
    // A record's JSON.
    let pk = keys::principal(&a);
    let j = super::super::json::record_json(&pk, s.get(&pk).unwrap().as_deref());
    assert_eq!(j["schemaVersion"], 2);
    assert_eq!(
        (j["valueFields"]["flags"].clone(), j["valueFields"]["handle"].clone()),
        (json!(1), json!("tester_one"))
    );
    let rk = keys::receivable(&wallet(1));
    let j = super::super::json::record_json(&rk, s.get(&rk).unwrap().as_deref());
    assert_eq!((j["schemaVersion"].clone(), j["valueFields"].clone()), (json!(2), json!({ "flags": 1 })));
    let bk = keys::principal(&pid(2));
    let j = super::super::json::record_json(&bk, s.get(&bk).unwrap().as_deref());
    assert!(j.get("schemaVersion").is_none(), "version 1: as before");
    assert_eq!(j["valueFields"]["handle"], "tester_two");
    assert!(j["valueFields"].get("flags").is_none());
    let other = keys::receivable(&wallet(3));
    chain_exec::champions::prove(&mut s, &wallet(3)).unwrap();
    let j = super::super::json::record_json(&other, s.get(&other).unwrap().as_deref());
    assert!(j.get("schemaVersion").is_none());
    assert_eq!(j["valueFields"], json!({}), "a version 1 Receivable, a presence record");
}

/// Marks `p` a champion founded by `founder`, the `i`-th made: its
/// Principal's CHAMPION bit, its Champion, `ChampionAt[i]`, and the
/// ChampionScan count `i + 1`.
fn make_champion(s: &mut State, i: u32, p: &B32, founder: &B32, paused: u8) {
    let pr: Principal = typed::get(&*s, &keys::principal(p)).unwrap();
    typed::put(s, &keys::principal(p), &Principal { flags: pr.flags | PRINCIPAL_CHAMPION, ..pr }).unwrap();
    let rec = Champion {
        founder: *founder,
        charter_hash: [i as u8 + 1; 32],
        daily_out_cap: 50,
        out_day: 0,
        out_today: 0,
        paused,
        frozen_since_ms: 0,
        clear_at_ms: 0,
    };
    typed::put(s, &keys::champion(p), &rec).unwrap();
    typed::put(s, &keys::champion_at(i), &ChampionAt { champion: *p }).unwrap();
    let scan = ChampionScan { count: i + 1, scan_day: 0, next: 0, finished_day: 0 };
    typed::put(s, &keys::champion_scan(), &scan).unwrap();
}

/// Sets the FOUNDER bit on `p`'s Principal.
fn make_founder(s: &mut State, p: &B32) {
    let pr: Principal = typed::get(&*s, &keys::principal(p)).unwrap();
    typed::put(s, &keys::principal(p), &Principal { flags: pr.flags | PRINCIPAL_FOUNDER, ..pr }).unwrap();
}

/// `/v1/champions`: empty before any champion; then every champion in the
/// order made, paged by its index; `?founder=` one founder's; 400 for a bad
/// cursor, founder or limit. A champion that founds another reads both
/// flags; a founder alone reads `championFounder` and no `champion`; the
/// identities p took in read in `mergedFrom`.
#[test]
fn the_champions_list_and_the_identitys_flags() {
    let hub = hub("champions-list");
    let r = ok(&hub, "/v1/champions");
    assert_eq!((r["data"].clone(), r["next"].clone()), (json!([]), J::Null), "no ChampionScan: none");
    assert_eq!(r["read"]["at"], "finalized");
    let (a, b, c) = (pid(1), pid(2), pid(3));
    let mut s = state();
    // C founds A; A founds B, so A is both.
    make_champion(&mut s, 0, &a, &c, 0);
    make_founder(&mut s, &c);
    make_champion(&mut s, 1, &b, &a, 1);
    make_founder(&mut s, &a);
    let pr: Principal = typed::get(&s, &keys::principal(&c)).unwrap();
    typed::put(&mut s, &keys::principal(&c), &Principal { merged_from: vec![[0x77; 32]], ..pr }).unwrap();
    hub.set_views(views_of(&s, None));

    let all = ok(&hub, "/v1/champions");
    assert_eq!(all["next"], J::Null);
    let rows = all["data"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let r0 = &rows[0];
    assert_eq!(
        (r0["index"].clone(), r0["champion"].clone(), r0["founder"].clone()),
        (json!(0), json!(h32(&a)), json!(h32(&c)))
    );
    assert_eq!(
        (r0["charterHash"].clone(), r0["dailyOutCap"].clone(), r0["paused"].clone()),
        (json!(h32(&[1; 32])), json!("50"), json!(false))
    );
    assert_eq!(r0["identity"]["handle"], "tester_one");
    assert_eq!(
        (r0["identity"]["champion"].clone(), r0["identity"]["championFounder"].clone()),
        (json!(true), json!(true))
    );
    assert_eq!(r0["level"]["level"], 8, "the level read's level");
    assert_eq!(r0["level"]["champion"]["capLeftToday"], "50");
    let r1 = &rows[1];
    assert_eq!(
        (r1["index"].clone(), r1["champion"].clone(), r1["founder"].clone()),
        (json!(1), json!(h32(&b)), json!(h32(&a)))
    );
    assert_eq!((r1["paused"].clone(), r1["identity"]["handle"].clone()), (json!(true), json!("tester_two")));

    // Paged: the cursor is the last row's index.
    let p = ok(&hub, "/v1/champions?limit=1");
    assert_eq!((p["data"].as_array().unwrap().len(), p["data"][0]["champion"].clone()), (1, json!(h32(&a))));
    assert_eq!(p["next"], "0");
    let rest = ok(&hub, "/v1/champions?after=0");
    assert_eq!((rest["data"].as_array().unwrap().len(), rest["next"].clone()), (1, J::Null));
    assert_eq!(rest["data"][0]["champion"], h32(&b));
    let past = ok(&hub, "/v1/champions?after=1");
    assert_eq!((past["data"].clone(), past["next"].clone()), (json!([]), J::Null));
    assert_eq!(ok(&hub, "/v1/champions?after=4294967295")["data"], json!([]));

    // One founder's.
    let of = |f: &B32| ok(&hub, &format!("/v1/champions?founder={}", h32(f)));
    let by_c = of(&c);
    assert_eq!((by_c["data"].as_array().unwrap().len(), by_c["data"][0]["champion"].clone()), (1, json!(h32(&a))));
    let by_a = of(&a);
    assert_eq!((by_a["data"].as_array().unwrap().len(), by_a["data"][0]["champion"].clone()), (1, json!(h32(&b))));
    assert_eq!((of(&b)["data"].clone(), of(&b)["next"].clone()), (json!([]), J::Null));
    let first = ok(&hub, &format!("/v1/champions?founder={}&limit=1", h32(&a)));
    assert_eq!((first["data"][0]["champion"].clone(), first["next"].clone()), (json!(h32(&b)), J::Null));

    // Bad input.
    for bad in ["after=x", "after=-1", "founder=0x12", "limit=x"] {
        let r = get(&hub, &format!("/v1/champions?{bad}"));
        assert_eq!((r.status, r.json()["error"]["code"].clone()), (400, json!("bad_request")), "{bad}");
    }

    // The identity read's flags and mergedFrom.
    let id = |p: &B32| ok(&hub, &format!("/v1/identities/{}", h32(p)))["data"].clone();
    let (ja, jb, jc) = (id(&a), id(&b), id(&c));
    assert_eq!((ja["champion"].clone(), ja["championFounder"].clone()), (json!(true), json!(true)));
    assert_eq!((jb["champion"].clone(), jb["championFounder"].clone()), (json!(true), json!(false)));
    assert_eq!((jc["champion"].clone(), jc["championFounder"].clone()), (json!(false), json!(true)));
    assert_eq!(jc["mergedFrom"], json!([h32(&[0x77; 32])]));
    assert_eq!((ja["mergedFrom"].clone(), jb["mergedFrom"].clone()), (json!([]), json!([])));
}
