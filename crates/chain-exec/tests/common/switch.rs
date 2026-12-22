//! 3.6's switch step and deletion blocks against the vectors' (spec_switch
//! and the currency switch log in spec_awards).

#![allow(dead_code)]

use chain_exec::switch::{Deleted, Switched};
use chain_tx::hash::{unhex32, B32};
use serde_json::Value as Json;

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn n(v: &Json) -> u64 {
    crate::common::int(v) as u64
}

fn hex(b: &[u8]) -> String {
    chain_tx::hash::hex(b)
}

/// The switch step: its work, the FeeShares it deletes, what it burns,
/// fromDay and the cursor it writes.
pub fn step_eq(got: &Switched, want: &Json, at: &str) {
    assert_eq!(got.work, n(&want["work"]), "{at}: the step's work");
    let shares: Vec<u64> = want["sharesDeleted"].as_array().unwrap().iter().map(n).collect();
    assert_eq!(got.shares_deleted, shares, "{at}: the FeeShares deleted");
    assert_eq!(got.burned, crate::common::int(&want["burned"]), "{at}: burned");
    assert_eq!(u64::from(got.from_day), n(&want["fromDay"]), "{at}: fromDay");
    cursor_eq(&got.cursor, &want["cursor"], at);
}

/// The CurrencySwitch cursor: its position and its bounds.
pub fn cursor_eq(c: &chain_econ::switch::Cursor, w: &Json, at: &str) {
    assert_eq!(
        (c.retired, c.day, c.phase, c.next, c.sub, c.sub_end, c.subject),
        (
            b32(&w["retired"]),
            n(&w["day"]) as u32,
            n(&w["phase"]) as u8,
            n(&w["next"]),
            n(&w["sub"]),
            n(&w["subEnd"]),
            b32(&w["subject"])
        ),
        "{at}: the cursor's position"
    );
    assert_eq!(
        (c.from_day, c.accounts, c.principals, c.addresses, c.queue_from, c.queue_to, c.off_accounts),
        (
            n(&w["fromDay"]) as u32,
            n(&w["accounts"]) as u32,
            n(&w["principals"]),
            n(&w["addresses"]),
            n(&w["queueFrom"]),
            n(&w["queueTo"]),
            n(&w["offAccounts"]) as u32
        ),
        "{at}: the cursor's bounds"
    );
}

/// A unit as the reference reports it, the fields each phase gives.
pub fn unit_json(u: &chain_econ::switch::Unit) -> Json {
    use chain_econ::switch::Action::*;
    let mut o = serde_json::Map::new();
    let mut put = |k: &str, v: Json| {
        o.insert(k.into(), v);
    };
    match u.action {
        EmptyDay { day } => {
            put("phase", "AWARD_DAYS".into());
            put("position", day.into());
            put("closed", true.into());
        }
        KeyIndex { day, index, key, closes_day } => {
            put("phase", "AWARD_DAYS".into());
            put("position", day.into());
            put("index", index.into());
            put("keyId", key.map_or(Json::Null, |k| Json::String(hex(&k))));
            if closes_day {
                put("closed", true.into());
            }
        }
        Bucket { account, index, key } => {
            put("phase", "BUCKETS".into());
            put("account", hex(&account).into());
            put("index", index.into());
            put("keyId", hex(&key).into());
            if u.closes {
                put("closed", true.into());
            }
        }
        Number { kind, number, id } => {
            put("phase", (if kind == chain_econ::switch::H_PRINCIPAL { "PRINCIPALS" } else { "ADDRESSES" }).into());
            put("position", number.into());
            put("id", hex(&id).into());
        }
        EmptyQueueBucket { bucket } => {
            put("phase", "PENDING".into());
            put("position", bucket.into());
            put("closed", true.into());
        }
        QueueItem { bucket, seq, delete_pending } => {
            put("phase", "PENDING".into());
            put("position", bucket.into());
            put("seq", seq.into());
            if let Some(id) = delete_pending {
                put("pendingId", hex(&id).into());
            }
            if u.closes {
                put("closed", true.into());
            }
        }
        // From rule version 18: a DELIVERY_JOB_END item in phase 5, and an
        // outbox index in phase 7, whose every unit closes its position.
        DeliveryJobEnd { bucket, seq, .. } => {
            put("phase", "PENDING".into());
            put("position", bucket.into());
            put("seq", seq.into());
            if u.closes {
                put("closed", true.into());
            }
        }
        Jobs { index } => {
            put("phase", "JOBS".into());
            put("position", index.into());
            put("closed", true.into());
        }
        // From rule version 19, phase 6's one position, 0: its opening with
        // no number to visit, or an ASSET number, a pool's share naming its
        // pool.
        NoAssetNumbers => {
            put("phase", "POOLS".into());
            put("position", 0.into());
            put("closed", true.into());
        }
        AssetNumber { number, asset, pool } => {
            put("phase", "POOLS".into());
            put("position", 0.into());
            put("number", number.into());
            put("assetId", hex(&asset).into());
            if let Some(p) = pool {
                put("pool", hex(&p).into());
            }
            if u.closes {
                put("closed", true.into());
            }
        }
    }
    put("work", u.work.into());
    Json::Object(o)
}

/// The vector's unit with what the replays compare: every field but a
/// BUCKETS unit's position (the account names it) and a deleted credit's
/// amount (the block's burn sums it).
pub fn unit_want(w: &Json) -> Json {
    let mut o = w.as_object().unwrap().clone();
    if o["phase"] == "BUCKETS" {
        o.remove("position");
    }
    o.remove("deleted");
    for k in ["position", "index", "seq", "work", "number"] {
        if let Some(x) = o.get(k).cloned() {
            o.insert(k.into(), Json::from(n(&x)));
        }
    }
    for k in ["keyId", "account", "id", "pendingId", "assetId", "pool"] {
        if let Some(Json::String(x)) = o.get(k).cloned() {
            o.insert(k.into(), Json::String(x.to_lowercase()));
        }
    }
    Json::Object(o)
}

/// A block of the deletion: its units, work, burn and whether it finished.
pub fn block_eq(got: &Deleted, want: &Json, at: &str) {
    let units: Vec<Json> = got.units.iter().map(unit_json).collect();
    let w: Vec<Json> = want["units"].as_array().unwrap().iter().map(unit_want).collect();
    assert_eq!(units, w, "{at}: the units");
    assert_eq!(
        (got.work, got.burned, got.finished),
        (n(&want["work"]), crate::common::int(&want["burned"]), want["finished"].as_bool().unwrap()),
        "{at}: the block"
    );
}
