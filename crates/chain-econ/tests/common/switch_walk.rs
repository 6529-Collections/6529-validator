//! The deletion's walk (CHAIN-SPEC 3.6) against a vector's blocks, shared
//! by `spec_switch`, over a vector's records, and `spec_settle`, over a
//! log replay's model: block by block within each block's budget, unit by
//! unit from the cursor each ran at, every unit's phase, position, reads
//! and price, the amount each block deletes and the cursor after it.

use chain_econ::switch::{self, block_at, work::Prices, Action, Cursor, Unit, View, B32};
use chain_tx::hash::{unhex32, Abi};
use serde_json::Value;

/// What a unit's deleted amount reads, besides a `View`: the retired
/// asset and its Balance records.
pub trait Balances: View {
    /// The retired asset's id, $fake6529's.
    fn retired(&self) -> B32;
    /// `Balance[(kind, holder, asset)]`, 0 for no record.
    fn balance(&self, kind: u8, holder: &B32, asset: &B32) -> u128;
}

fn b32(v: &Value) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

/// The holder of a bucket's balances (7.3): the account for its own
/// bucket, `H("6529.KeyBucket.v1", account, key)` for a key's.
pub fn bucket_holder(account: &B32, key: &B32) -> B32 {
    if *key == [0; 32] {
        *account
    } else {
        Abi::tagged("6529.KeyBucket.v1").bytes32(account).bytes32(key).hash()
    }
}

/// A CurrencySwitch record as the vectors give it.
pub fn cursor_of(j: &Value) -> Cursor {
    Cursor {
        retired: b32(&j["retired"]),
        day: n(&j["day"]) as u32,
        phase: n(&j["phase"]) as u8,
        next: n(&j["next"]),
        sub: n(&j["sub"]),
        sub_end: n(&j["subEnd"]),
        subject: b32(&j["subject"]),
        from_day: n(&j["fromDay"]) as u32,
        accounts: n(&j["accounts"]) as u32,
        principals: n(&j["principals"]),
        addresses: n(&j["addresses"]),
        queue_from: n(&j["queueFrom"]),
        queue_to: n(&j["queueTo"]),
        off_accounts: n(&j["offAccounts"]) as u32,
        // SwitchJobs' bound, beside CurrencySwitch from rule version 18: no
        // vector here has an outbox.
        jobs_to: 0,
        // Not a field of the record either: these vectors' rule sets run no
        // pools.
        pools: false,
    }
}

pub const PHASES: [&str; 5] = ["AWARD_DAYS", "BUCKETS", "PRINCIPALS", "ADDRESSES", "PENDING"];

/// A unit as the vectors write it, from the cursor it ran at, and the
/// amount it deletes.
pub fn unit_json<R: Balances>(c: &Cursor, u: &Unit, r: &R) -> (Value, u128) {
    let retired = r.retired();
    let hex = |b: &B32| Value::String(chain_tx::hash::hex(b));
    let mut j = serde_json::json!({ "phase": PHASES[usize::from(c.phase) - 1], "position": c.next });
    let mut burned = 0;
    match u.action {
        Action::EmptyDay { .. } | Action::EmptyQueueBucket { .. } => {}
        Action::KeyIndex { index, key, .. } => {
            j["index"] = index.into();
            j["keyId"] = key.as_ref().map_or(Value::Null, hex);
        }
        Action::Bucket { account, index, key } => {
            j["account"] = hex(&account);
            j["index"] = index.into();
            j["keyId"] = hex(&key);
            let holder = bucket_holder(&account, &key);
            burned =
                r.balance(switch::H_UNVESTED, &holder, &retired) + r.balance(switch::H_FEE_ACCRUAL, &holder, &retired);
        }
        Action::Number { kind, id, .. } => {
            j["id"] = hex(&id);
            burned = r.balance(kind, &id, &retired) + r.balance(switch::H_CLAIMABLE, &id, &retired);
        }
        Action::QueueItem { seq, delete_pending, .. } => {
            j["seq"] = seq.into();
            if let Some(pid) = delete_pending {
                let held = r.balance(switch::H_PENDING, &pid, &retired);
                j["pendingId"] = hex(&pid);
                j["deleted"] = serde_json::to_value(held).unwrap();
                burned = held;
            }
        }
        Action::DeliveryJobEnd { .. } | Action::Jobs { .. } => panic!("a delivery job's unit: no vector here has one"),
        Action::NoAssetNumbers | Action::AssetNumber { .. } => panic!("phase 6: no vector here runs pools"),
    }
    // A number's unit closes its position always, and the vectors mark
    // no number's.
    if u.closes && !matches!(u.action, Action::Number { .. }) {
        j["closed"] = true.into();
    }
    j["work"] = u.work.into();
    (j, burned)
}

/// The vector's unit with its integers as JSON numbers, `deleted` exact.
fn normal(u: &Value) -> Value {
    let mut u = u.clone();
    if let Some(d) = u.get("deleted") {
        u["deleted"] = serde_json::to_value(super::int(d)).unwrap();
    }
    u
}

/// What `walk` ran: the amount it deleted, every unit in order, and the
/// cursor after the last block, `None` once the deletion finished.
pub struct Walked {
    pub burned: u128,
    pub units: Vec<Unit>,
    pub cursor: Option<Cursor>,
}

/// Runs the deletion from `c` block by block against the vector's blocks,
/// each under its budget and chunk count (the rule set's when it names
/// none), every block reading `r`, at the vector's rule set's prices `p`
/// (rule version 1's for v1Switch, rule set L's for the [L] vectors).
pub fn walk<R: Balances>(
    name: &str,
    r: &R,
    mut c: Cursor,
    blocks: &[Value],
    budget: u64,
    chunk: u64,
    p: &Prices,
) -> Walked {
    let mut out = Walked { burned: 0, units: Vec::new(), cursor: Some(c) };
    for (i, b) in blocks.iter().enumerate() {
        let at = format!("{name}: block {i}");
        let given = |k: &str| b.get(k).filter(|v| !v.is_null());
        let (budget, chunk) = (given("budget").map_or(budget, n), given("systemChunkItems").map_or(chunk, n));
        let got = block_at(c, r, budget, chunk, p).unwrap();
        let want: Vec<&Value> = b["units"].as_array().unwrap().iter().collect();
        assert_eq!(got.units.len(), want.len(), "{at}: units");
        // Unit by unit, from the cursor each ran at.
        let (mut at_c, mut burned) = (Some(c), 0);
        for (u, w) in got.units.iter().zip(&want) {
            let here = at_c.unwrap();
            let (u2, next) = here.unit_at(r, p);
            assert_eq!(&u2, u, "{at}");
            let (j, x) = unit_json(&here, u, r);
            assert_eq!(j, normal(w), "{at}");
            burned += x;
            at_c = next;
        }
        assert_eq!(at_c, got.cursor, "{at}: the cursor after");
        assert_eq!(got.work, n(&b["work"]), "{at}: work");
        assert_eq!(burned, super::int(&b["burned"]), "{at}: burned");
        assert_eq!(got.cursor.is_none(), b["finished"].as_bool().unwrap(), "{at}: finished");
        if let Some(cur) = b.get("cursor").filter(|c| !c.is_null()) {
            assert_eq!(got.cursor, Some(cursor_of(cur)), "{at}");
        }
        out.burned += burned;
        out.units.extend(got.units);
        out.cursor = got.cursor;
        match got.cursor {
            Some(next) => c = next,
            None => assert_eq!(i + 1, blocks.len(), "{at}: the last block"),
        }
    }
    out
}
