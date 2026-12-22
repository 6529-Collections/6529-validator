//! The chain API's JSON against the contract the page is built on, one
//! sample per route: each sample decodes into its type and encodes back
//! to the same JSON, field for field, with nulls kept. Hex values are full
//! length here, as the node sends them.

use node_api::chain::*;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};

const H32: &str = "0x5c1e00000000000000000000000000000000000000000000000000000000e2e2";
const ADDR: &str = "0x7b2c00000000000000000000000000000000009d10";
const KEY: &str = "0x8a1b0000000000000000000000000000000000000000000000000000000000000000000000000000000000009f3a2c71";

/// Decodes `v` as `T`, encodes it again, and checks the two JSONs are equal.
fn round_trip<T: Serialize + DeserializeOwned>(v: Value) -> T {
    let t: T = serde_json::from_value(v.clone()).unwrap_or_else(|e| panic!("{e}: {v:#}"));
    assert_eq!(serde_json::to_value(&t).unwrap(), v);
    t
}

#[test]
fn chain_view() {
    let v = json!({
        "state": "live", "reason": null, "rule_version": 1,
        "network_id": H32, "registry_domain": H32,
        "proposes": true, "proposes_why": null,
        "start_day": 20774, "start_date": "2026-11-17", "start_time": 1795345200000_u64,
        "head": { "height": 4710, "slot": 4721, "time": 1795390230000_u64, "root": H32 },
        "finalized": { "height": 4694, "slot": 4704, "time": 1795389720000_u64, "root": H32, "epoch": 588, "tdh_day": 20776 },
        "safe": { "height": 4702, "slot": 4712, "time": 1795389960000_u64, "root": H32, "epoch": 589 },
        "catch_up": null, "slot_ms": 30000, "epoch_slots": 8, "final_after_ms": 600000, "safe_after_ms": 360000,
        "currency": { "symbol": "$fake6529", "asset_id": H32, "decimals": 18, "test": true },
        "switch": null,
        "rules": { "vest_divisor": 91, "vest_dust": "1000000000000000000", "vest_rule": 1 },
        "fees": {
            "base": [
                { "resource": 1, "kind": "bytes", "per_unit": "160000000000000" },
                { "resource": 2, "kind": "ru", "per_unit": "1600000000000" }
            ],
            "transfer_estimate": "283840000000000000",
            "transfer_max_work": 143200,
            "transfer_most": "354800000000000000"
        },
        "state_records": 41_870_212_u64,
        "pending": [
            { "rule_version": 2, "day": 20778, "date": "2026-11-21", "slot": 4800, "time": 1795219200000_u64 }
        ],
        "sync": { "rested_peers": 0, "refused_requests": 41 },
        "own_turns": [
            { "slot": 4712, "epoch": 589, "key": "8a1b0000", "outcome": "missed", "block": null,
              "why": "no block, it was too late to send by the slot's send time" },
            { "slot": 4720, "epoch": 590, "key": "8a1b0000", "outcome": "made", "block": "5c1e0000", "why": null },
            { "slot": 4723, "epoch": 590, "key": "8a1b0000", "outcome": "to_come", "block": null, "why": null }
        ],
        "hide_block_turns_upload": 100_661_760_u64,
        "refetch": {
            "why": "off_long",
            "words": "Your validator was off for more than 6 days, so it is fetching the chain again.",
            "since": 1795389000000_u64
        },
        "tdh_days": { "from_ms": 1794945600000_u64, "follows": true, "missing": null }
    });
    let c: ChainView = round_trip(v.clone());
    assert_eq!(c.state, ChainState::Live);
    // An empty genesis slot: no first day yet, and the page names none.
    let mut empty = v.clone();
    for k in ["network_id", "start_day", "start_date", "start_time", "head", "finalized", "safe", "state_records"] {
        empty[k] = Value::Null;
    }
    empty["state"] = json!("before_start");
    let e: ChainView = round_trip(empty);
    assert_eq!((e.network_id, e.start_day, e.state), (None, None, ChainState::BeforeStart));
    assert_eq!(c.fees.transfer_most, Amount(354_800_000_000_000_000));
    assert_eq!(c.state_records, Some(41_870_212));
    // A page built before the count came still reads the view: a missing
    // count is null, as before the chain starts.
    let mut old = serde_json::to_value(&c).unwrap();
    old.as_object_mut().unwrap().remove("state_records");
    assert_eq!(serde_json::from_value::<ChainView>(old).unwrap().state_records, None);
    // A node before rc.18 names no rule change coming: it reads as none.
    assert_eq!(c.pending[0].rule_version, 2);
    let mut old = serde_json::to_value(&c).unwrap();
    old.as_object_mut().unwrap().remove("pending");
    assert!(serde_json::from_value::<ChainView>(old).unwrap().pending.is_empty());
    // Nor its sync's counts: they read as null.
    assert_eq!(c.sync.map(|s| s.refused_requests), Some(41));
    let mut old = serde_json::to_value(&c).unwrap();
    old.as_object_mut().unwrap().remove("sync");
    assert_eq!(serde_json::from_value::<ChainView>(old).unwrap().sync, None);
    // Nor does it name its own turns: they read as none.
    assert_eq!(c.own_turns[1].outcome, TurnOutcome::Made);
    let mut old = serde_json::to_value(&c).unwrap();
    old.as_object_mut().unwrap().remove("own_turns");
    assert!(serde_json::from_value::<ChainView>(old).unwrap().own_turns.is_empty());
    // An answer from before rc.18 has no upload figure for hiding which
    // blocks are this computer's: it reads as 0, and the page shows its
    // own (rule version 1's).
    let mut old = serde_json::to_value(&c).unwrap();
    old.as_object_mut().unwrap().remove("hide_block_turns_upload");
    assert_eq!(serde_json::from_value::<ChainView>(old).unwrap().hide_block_turns_upload, 0);
    assert_eq!(hide_block_turns_upload(16_384, 30_000), 100_661_760, "34 cells of 514 bytes, 2 copies, 2,880 slots");
    assert_eq!(hide_block_turns_upload(16_380, 30_000), 33 * 514 * 2 * 2_880, "a frame yamux doesn't cut");
    assert_eq!(hide_block_turns_upload(16_384, 0), 0);
    // The chain fetched again from the release's checkpoint: its words are
    // Refetch's. An answer from before rc.20 has no refetch: null.
    assert_eq!(
        c.refetch.as_ref().map(|r| (r.why, r.words.as_str())),
        Some((Refetch::OffLong, Refetch::OffLong.words()))
    );
    let mut old = serde_json::to_value(&c).unwrap();
    old.as_object_mut().unwrap().remove("refetch");
    assert!(serde_json::from_value::<ChainView>(old).unwrap().refetch.is_none());
    // The chain's switch to TDH days (rc.21): when, and whether this
    // computer follows; an answer from before rc.21 has none: null.
    assert_eq!(c.tdh_days, Some(TdhDays { from_ms: Some(1_794_945_600_000), follows: Some(true), missing: None }));
    let mut before = serde_json::to_value(&c).unwrap();
    before.as_object_mut().unwrap().remove("tdh_days");
    assert!(serde_json::from_value::<ChainView>(before).unwrap().tdh_days.is_none());
    // The safe block (rc.26): between the final block and the head, safe
    // one epoch before final. An answer from before rc.26 has neither: null
    // and 0.
    let safe = c.safe.as_ref().expect("a safe block");
    let (head, fin) = (c.head.as_ref().unwrap(), c.finalized.as_ref().unwrap());
    assert!(fin.height <= safe.height && safe.height <= head.height && fin.epoch <= safe.epoch);
    assert_eq!(c.final_after_ms - c.safe_after_ms, c.slot_ms * c.epoch_slots, "one epoch");
    let mut before = serde_json::to_value(&c).unwrap();
    before.as_object_mut().unwrap().remove("safe");
    before.as_object_mut().unwrap().remove("safe_after_ms");
    let before: ChainView = serde_json::from_value(before).unwrap();
    assert_eq!((before.safe, before.safe_after_ms), (None, 0));
    // rc.16 and rc.17's answer at home over Tor still reads, though no
    // node gives it since rc.18 (a home over Tor makes blocks).
    let mut older = v.clone();
    older["proposes"] = json!(false);
    older["proposes_why"] = json!("tor_no_padding");
    round_trip::<ChainView>(older);

    // The other states and reasons, and the optional parts filled in.
    let mut v = serde_json::to_value(&c).unwrap();
    v["state"] = json!("stopped");
    v["reason"] = json!("release_too_old");
    v["catch_up"] = json!({ "have": 1200, "target": 4710, "seconds_left": 95 });
    v["switch"] = json!({ "day": 20819, "date": "2027-01-01", "to_symbol": "$6529" });
    round_trip::<ChainView>(v.clone());
    for (state, reason) in [("off", "error"), ("off", "config")] {
        v["state"] = json!(state);
        v["reason"] = json!(reason);
        round_trip::<ChainView>(v.clone());
    }
    for state in ["before_start", "catching_up", "no_peers", "stalled"] {
        v["state"] = json!(state);
        round_trip::<ChainView>(v.clone());
    }
}

#[test]
fn awards_and_days() {
    let a = json!({
        "account": ADDR, "kind": "address", "role": "signer",
        "spendable": "26850213400000000000000", "vesting": "1214330112000000000000000",
        "next_payout": { "day": 20781, "date": "2026-11-24", "time": 1795478460000_u64, "amount": "13344287000000000000000",
                         "first_day": 20780, "last_day": 20780, "expected": false },
        "roster": { "on": true, "since_day": 20775, "last_vote_day": 20780, "left_day": null, "rejoined_day": null },
        "today": { "day": 20780, "date": "2026-11-23", "blocks": 31, "votes": 248,
                   "estimate": "9831220000000000000000", "settles_at": 1795478460000_u64 },
        "totals": { "earned": "1308660000000000000000000", "released": "94329888000000000000000",
                    "fees_earned": "412000000000000000", "received": "0", "sent": "67500000000000000000000",
                    "fees_paid": "852000000000000000", "forfeited": "0" },
        "totals_from_day": null,
        "incident": { "day": 20779, "date": "2026-11-22", "kind": "double_vote", "evidence_height": 4580, "key": "9f3a2c71" },
        "as_of": { "height": 4710, "time": 1795430430000_u64, "final": false },
        "keys": [ { "code": "9f3a2c71", "name": "Mac mini", "share": "1.0000" } ]
    });
    // Under vestRule 1 there's no projection: the key is left out, as before
    // rc.18, and an answer without it reads as none.
    assert_eq!(round_trip::<AwardsView>(a.clone()).projection, None);
    // Under vestRule 2, the node's schedule of what is vesting.
    let mut linear = a.clone();
    linear["projection"] =
        json!({ "from_day": 20780, "released": ["13344287000000000000000", "26553219000000000000000"] });
    let p = round_trip::<AwardsView>(linear).projection.expect("a projection");
    assert_eq!((p.from_day, p.released[1]), (20780, Amount(26_553_219_000_000_000_000_000)));
    // after a rebuild: the ledger complete from a later day
    let mut rebuilt = a.clone();
    rebuilt["totals_from_day"] = json!(20777);
    assert_eq!(round_trip::<AwardsView>(rebuilt).totals_from_day, Some(20777));

    let d = json!({
        "account": ADDR,
        "days": [ {
            "day": 20779, "date": "2026-11-22", "currency": "$fake6529",
            "award": { "total": "13482840000000000000000", "blocks_part": "6612000000000000000000",
                       "votes_part": "6870840000000000000000" },
            "blocks": 42, "released": "13194360000000000000000", "fees": "31000000000000000",
            "forfeited": "0", "credit_fees": "0", "vesting_after": "1214330112000000000000000",
            "settled_height": 4612, "final": true, "off_ms": 0, "paid_day": 20780
        } ]
    });
    let days: AwardDays = round_trip(d.clone());
    assert!(days.days[0].final_);
    assert_eq!(days.days[0].paid_day, Some(20780));
    assert_eq!(days.days[0].off_ms, Some(0), "ran all day, by the node's record");
    // a day the node's record of running doesn't cover whole: unknown, not 0
    let mut unknown = d.clone();
    unknown["days"][0]["off_ms"] = Value::Null;
    let unknown = round_trip::<AwardDays>(unknown);
    assert_eq!(unknown.days[0].off_ms, None);
    // a day whose blocks a rebuild read from bytes, with no proposer
    let mut no_blocks = d.clone();
    no_blocks["days"][0]["blocks"] = Value::Null;
    assert_eq!(round_trip::<AwardDays>(no_blocks).days[0].blocks, None);

    // Off the roster the payout is the best-effort walk's estimate and
    // holds several days. An account off the roster makes no blocks or
    // votes.
    let mut off = a.clone();
    off["next_payout"] = json!({ "day": 20787, "date": "2026-11-30", "time": 1795996860000_u64,
                                 "amount": "92180000000000000000000", "first_day": 20780, "last_day": 20786,
                                 "expected": true });
    off["today"] = json!({ "day": 20780, "date": "2026-11-23", "blocks": 0, "votes": 0,
                           "estimate": "0", "settles_at": 1795478460000_u64 });
    // A last vote on day 20771 before the fix's time of day: the lease
    // ends on 20778, and the fix on that day leaves it off from 20779.
    off["roster"] =
        json!({ "on": false, "since_day": null, "last_vote_day": 20771, "left_day": 20779, "rejoined_day": null });
    round_trip::<AwardsView>(off);
    // Back on the roster after a rejoin: the next settle there pays the
    // days pending since the account left, as one payout.
    let mut back = a.clone();
    back["next_payout"] = json!({ "day": 20790, "date": "2026-12-03", "time": 1796256060000_u64,
                                  "amount": "40270000000000000000000", "first_day": 20787, "last_day": 20789,
                                  "expected": false });
    back["roster"] =
        json!({ "on": true, "since_day": 20789, "last_vote_day": 20789, "left_day": null, "rejoined_day": null });
    back["today"] = json!({ "day": 20789, "date": "2026-12-02", "blocks": 4, "votes": 31,
                            "estimate": "1206000000000000000000", "settles_at": 1796256060000_u64 });
    back["as_of"] = json!({ "height": 6150, "time": 1796208030000_u64, "final": false });
    round_trip::<AwardsView>(back);
    let mut none = a.clone();
    none["next_payout"] = Value::Null;
    round_trip::<AwardsView>(none);

    // A day no block paid (its release and fees were 0) writes `paid_day`
    // as null; it is never left out.
    let mut zero = d.clone();
    zero["days"][0]["paid_day"] = Value::Null;
    let days: AwardDays = round_trip(zero);
    assert_eq!(days.days[0].paid_day, None);
}

#[test]
fn transfers_and_address() {
    let list = json!({
        "transfers": [ {
            "id": H32, "dir": "out", "counterparty": ADDR, "amount": "25000000000000000000000",
            "fee": "283840000000000000", "max_fee": "354800000000000000", "state": "in_block",
            "height": 4709, "time": 1795390200000_u64, "final_time": null,
            "final_eta": 1795390800000_u64, "safe": true, "error": null, "result_recorded": true,
            "held": { "until": 1797982200000_u64, "state": "waiting", "at": null }
        }, {
            "id": H32, "dir": "out", "counterparty": ADDR, "amount": "1",
            "fee": null, "max_fee": "354800000000000000", "state": "refused",
            "height": null, "time": 1795390200000_u64, "final_time": null, "final_eta": null, "safe": false,
            "error": { "code": "0x1007", "detail": 0, "words": "You don't have enough $fake6529 to send this." },
            "result_recorded": true, "held": null
        } ],
        "more": false
    });
    let l = round_trip::<TransferList>(list);
    assert_eq!(l.transfers[0].held.map(|h| h.state), Some(HeldState::Waiting));
    for state in ["waiting_for_block", "final", "failed", "expired", "replaced"] {
        let t = json!({
            "id": H32, "dir": "in", "counterparty": ADDR, "amount": "5", "fee": "1", "max_fee": "2",
            "state": state, "height": 1, "time": 1, "final_time": 2, "final_eta": null,
            "safe": state == "final", "error": null,
            "result_recorded": true, "held": null
        });
        round_trip::<Transfer>(t);
    }
    // A held credit claimed or returned, and a state a later release adds.
    for (state, at) in [("claimed", json!(1795400000000_u64)), ("returned", json!(1797982230000_u64))] {
        let held = json!({ "until": 1797982200000_u64, "state": state, "at": at });
        round_trip::<Held>(held);
    }
    let later: Held = serde_json::from_value(json!({ "until": 1, "state": "refunded", "at": null })).unwrap();
    assert_eq!(later.state, HeldState::Unknown);
    // A row rebuilt from stored blocks: final, its result and fee not
    // recorded. The field is required.
    let rebuilt = json!({
        "id": H32, "dir": "out", "counterparty": ADDR, "amount": "5", "fee": null, "max_fee": "2",
        "state": "final", "height": 1, "time": 1, "final_time": null, "final_eta": null, "safe": true, "error": null,
        "result_recorded": false, "held": null
    });
    assert!(!round_trip::<Transfer>(rebuilt.clone()).result_recorded);
    // A row from a node before held transfers says nothing of them.
    let mut before = rebuilt.clone();
    before.as_object_mut().unwrap().remove("held");
    assert_eq!(serde_json::from_value::<Transfer>(before).unwrap().held, None);
    // A row from before rc.26 says nothing of safe: it reads as not safe.
    let mut old = rebuilt.clone();
    old.as_object_mut().unwrap().remove("safe");
    assert!(!serde_json::from_value::<Transfer>(old).unwrap().safe);
    let mut missing = rebuilt;
    missing.as_object_mut().unwrap().remove("result_recorded");
    assert!(serde_json::from_value::<Transfer>(missing).is_err(), "always present");
    round_trip::<AddressView>(json!({ "address": ADDR, "own": false, "last_sent": 1795303800000_u64, "signed": true }));
    round_trip::<AddressView>(json!({ "address": ADDR, "own": true, "last_sent": null, "signed": false }));
}

#[test]
fn drafts_and_submissions() {
    round_trip::<TransferDraftRequest>(json!({ "to": ADDR, "amount": "25000000000000000000000" }));
    round_trip::<TransferDraft>(json!({
        "draft_id": "d-01JC9R6K",
        "typed_data": { "domain": { "name": "6529 Network", "version": "1", "salt": H32 }, "primaryType": "BalanceTransfer" },
        "tx_id": H32,
        "fee": { "estimate": "283840000000000000", "most": "354800000000000000" },
        "expires": 1795393800000_u64,
        "replaces": null,
        "duplicate_of": null
    }));
    // A payment that takes the nonce of an earlier one the pool let go.
    let replacing = json!({
        "draft_id": "d-01JC9R6L",
        "typed_data": { "primaryType": "BalanceTransfer" },
        "tx_id": H32,
        "fee": { "estimate": "1", "most": "2" },
        "expires": 1795393800000_u64,
        "replaces": { "tx_id": H32, "to": ADDR, "amount": "5000000000000000000000" },
        "duplicate_of": null
    });
    assert_eq!(
        round_trip::<TransferDraft>(replacing.clone()).replaces.map(|r| r.amount.0),
        Some(5_000_000_000_000_000_000_000)
    );
    let mut missing = replacing;
    missing.as_object_mut().unwrap().remove("replaces");
    assert!(serde_json::from_value::<TransferDraft>(missing).is_err(), "always present");
    // The same transfer still waiting on another nonce.
    let twice = json!({
        "draft_id": "d-01JC9R6M",
        "typed_data": { "primaryType": "BalanceTransfer" },
        "tx_id": H32,
        "fee": { "estimate": "1", "most": "2" },
        "expires": 1795393800000_u64,
        "replaces": null,
        "duplicate_of": { "tx_id": H32, "to": ADDR, "amount": "5" }
    });
    assert_eq!(round_trip::<TransferDraft>(twice.clone()).duplicate_of.map(|d| d.amount.0), Some(5));
    let mut missing = twice;
    missing.as_object_mut().unwrap().remove("duplicate_of");
    assert!(serde_json::from_value::<TransferDraft>(missing).is_err(), "duplicate_of always present");
    round_trip::<SignedDraft>(json!({ "draft_id": "d-01JC9R6K", "signature": "0x00" }));
    round_trip::<Submitted>(json!({ "id": H32 }));
    round_trip::<Refusal>(json!({ "code": "draft_expired", "detail": 0, "words": "This draft has expired." }));
    round_trip::<Refusal>(json!({ "code": "0x0415", "detail": 16_973_824, "words": "..." }));
}

#[test]
fn authorization() {
    round_trip::<AuthorizationView>(json!({
        "wallet": ADDR, "state": "in_roster", "auth_version": 1795300000000_u64,
        "tdh": { "day": 20779, "date": "2026-11-22", "wallet_tdh": "1843211", "counted": "1997882" },
        "other_wallets": [ { "wallet": ADDR, "wallet_tdh": "402118", "counted": "435861", "state": "none" } ],
        "keys": [ { "code": "9f3a2c71", "pubkey": KEY, "name": "Mac mini", "share": 10000, "status": "named",
            "seated": true } ],
        "joins_day": 20775, "full_weight_day": 20776, "first_spendable_day": 20777, "cut_time": null,
        "id": H32, "height": 4580, "left_day": null, "left_out": null, "seated_keys": [], "named_from_day": null,
        "named_seat": null, "named_left_out": null
    }));
    // A key change: the new key named and not seated yet, from tomorrow;
    // today's roster still seats the old key, which the authorization no
    // longer lists.
    let changed: AuthorizationView = round_trip(json!({
        "wallet": ADDR, "state": "in_roster", "auth_version": 1795400000000_u64,
        "tdh": { "day": 20779, "date": "2026-11-22", "wallet_tdh": "1843211", "counted": "1997882" },
        "other_wallets": [],
        "keys": [ { "code": "4c1b77e0", "pubkey": KEY, "name": null, "share": 10000, "status": "named",
            "seated": false } ],
        "joins_day": 20775, "full_weight_day": 20776, "first_spendable_day": 20777, "cut_time": null,
        "id": H32, "height": 4580, "left_day": null, "left_out": null,
        "seated_keys": [ { "code": "9f3a2c71", "pubkey": KEY } ], "named_from_day": 20781,
        "named_seat": "pending", "named_left_out": null
    }));
    assert_eq!((changed.keys[0].seated, changed.named_from_day), (Some(false), Some(20_781)));
    assert_eq!(changed.named_seat, Some(NamedSeat::Pending));
    // A fix after it left the new key out: which one, and no day.
    let left: AuthorizationView = round_trip(json!({
        "wallet": ADDR, "state": "in_roster", "auth_version": 1795400000000_u64,
        "tdh": { "day": 20779, "date": "2026-11-22", "wallet_tdh": "1843211", "counted": "1997882" },
        "other_wallets": [],
        "keys": [ { "code": "4c1b77e0", "pubkey": KEY, "name": null, "share": 10000, "status": "named",
            "seated": false } ],
        "joins_day": 20775, "full_weight_day": 20776, "first_spendable_day": 20777, "cut_time": null,
        "id": H32, "height": 4580, "left_day": null, "left_out": null,
        "seated_keys": [ { "code": "9f3a2c71", "pubkey": KEY } ], "named_from_day": null,
        "named_seat": "left_out", "named_left_out": [ { "code": "4c1b77e0", "pubkey": KEY } ]
    }));
    assert_eq!((left.named_seat, left.named_left_out.map(|k| k.len())), (Some(NamedSeat::LeftOut), Some(1)));
    // A state a later release adds reads as unknown.
    let later: NamedSeat = serde_json::from_value(json!("seated_by_magic")).unwrap();
    assert_eq!(later, NamedSeat::Unknown);
    // A node before rc.28 sends none of the three: each reads as null.
    let old: AuthorizationView = serde_json::from_value(json!({
        "wallet": ADDR, "state": "in_roster", "auth_version": 1,
        "tdh": { "day": 20779, "date": "2026-11-22", "wallet_tdh": null, "counted": "1997882" },
        "other_wallets": [],
        "keys": [ { "code": "9f3a2c71", "pubkey": KEY, "name": null, "share": 10000, "status": "named" } ],
        "joins_day": 20775, "full_weight_day": 20776, "first_spendable_day": 20777, "cut_time": null,
        "id": H32, "height": 4580, "left_day": null, "left_out": null
    }))
    .unwrap();
    assert_eq!((old.keys[0].seated, old.seated_keys, old.named_from_day), (None, None, None));
    assert_eq!((old.named_seat, old.named_left_out), (None, None));
    // a wallet the genesis left out of the first roster, and why
    for reason in [
        "zero_weight",
        "no_leaf",
        "no_grant",
        "no_key",
        "pooled_key",
        "stale",
        "tie",
        "void",
        "invalid",
        "not_on_daily_roster",
    ] {
        round_trip::<AuthorizationView>(json!({
            "wallet": ADDR, "state": "none", "auth_version": null,
            "tdh": { "day": 20779, "date": "2026-11-22", "wallet_tdh": "0", "counted": "0" },
            "other_wallets": [], "keys": [],
            "joins_day": null, "full_weight_day": null, "first_spendable_day": null, "cut_time": null,
            "id": null, "height": null, "left_day": null, "left_out": { "reason": reason, "tdh_day": 20768 },
            "seated_keys": null, "named_from_day": null, "named_seat": null, "named_left_out": null
        }));
    }
    // a reason from a later genesis reads as Other, never an error
    let later: LeftOut = serde_json::from_value(json!({ "reason": "some_later_reason", "tdh_day": 20768 })).unwrap();
    assert_eq!(later.reason, LeftOutReason::Other);
    // Collected for the first roster: on it from the chain's first day,
    // with full weight there (no account is first-day at T0).
    round_trip::<AuthorizationView>(json!({
        "wallet": ADDR, "state": "collected", "auth_version": 1795300000000_u64,
        "tdh": { "day": 20770, "date": "2026-11-13", "wallet_tdh": "1843211", "counted": "1843211" },
        "other_wallets": [],
        "keys": [ { "code": "9f3a2c71", "pubkey": KEY, "name": "Mac mini", "share": 10000, "status": "named",
            "seated": null } ],
        "joins_day": 20774, "full_weight_day": 20774, "first_spendable_day": 20776, "cut_time": 1795309200000_u64,
        "id": null, "height": null, "left_day": null, "left_out": null, "seated_keys": null, "named_from_day": null,
        "named_seat": null, "named_left_out": null
    }));
    round_trip::<ChainMe>(json!({ "keys": [ { "code": "9f3a2c71", "pubkey": KEY, "wallet": ADDR } ], "wallet": ADDR }));
    round_trip::<ChainMe>(json!({ "keys": [ { "code": "9f3a2c71", "pubkey": KEY, "wallet": null } ], "wallet": null }));
    // `counted` is required beside `wallet_tdh`, for this wallet and each
    // other one.
    let mut no_counted = json!({ "day": 20779, "date": "2026-11-22", "wallet_tdh": "1843211" });
    assert!(serde_json::from_value::<WalletTdh>(no_counted.clone()).is_err());
    no_counted["counted"] = json!("1843211");
    round_trip::<WalletTdh>(no_counted);
    // not known yet: null, never a stand-in figure
    let unknown: WalletTdh =
        round_trip(json!({ "day": 20779, "date": "2026-11-22", "wallet_tdh": null, "counted": null }));
    assert_eq!((unknown.wallet_tdh, unknown.counted), (None, None));
    assert!(
        serde_json::from_value::<WalletTdh>(json!({ "day": 20779, "date": "2026-11-22", "counted": null })).is_err(),
        "wallet_tdh left out, not null"
    );
    assert!(
        serde_json::from_value::<OtherWallet>(json!({ "wallet": ADDR, "wallet_tdh": "1", "state": "none" })).is_err()
    );
    for state in ["collected", "sent", "in_block", "left_roster", "left", "superseded"] {
        round_trip::<AuthorizationSubmitted>(json!({ "id": H32, "state": state }));
    }
    round_trip::<AuthorizationDraftRequest>(json!({ "wallet": ADDR }));
    round_trip::<AuthorizationDraft>(json!({
        "draft_id": "a-01JC9T2M",
        "typed_data": { "primaryType": "ValidatorAuthorization" },
        "auth_version": 1795390200000_u64,
        "keys": [
            { "code": "9f3a2c71", "pubkey": KEY, "name": "Mac mini", "share": 10000, "new": true },
            { "code": "1c07e9b4", "pubkey": KEY, "name": null, "share": 10000, "new": false }
        ],
        "expires": 1795393800000_u64
    }));
}

/// The network awards routes (API-READ.md): the list of days, one day's
/// keys ranked, and its blocks. A settled day, a day inside a lumped walk,
/// a day from before blocks and votes were recorded, and the open day.
#[test]
fn network_awards() {
    let paid = json!({
        "award": { "total": "79000000000000000000", "blocks_part": "40000000000000000000", "votes_part": "39000000000000000000" },
        "parts": { "proposer_issued": "40000000000000000000", "voter_issued": "39000000000000000000",
                   "proposer_returned": "0", "voter_returned": "0" },
        "released": "3000000000000000000", "fees": "0", "forfeited": "0", "credit_fees": "0",
        "unvested": "79000000000000000000"
    });
    let days = json!({
        "first_day": 20770, "head_day": 20772,
        "days": [
            { "day": 20772, "date": "2026-11-15", "currency": "$fake6529", "state": "open", "final": false,
              "slots": 2880, "blocks": 1210, "paid": null, "paid_for": null, "paid_with": [],
              "earners": null, "settle": null,
              "recorded": { "awards": "all", "blocks": "all", "votes": "all" } },
            { "day": 20771, "date": "2026-11-14", "currency": "$fake6529", "state": "settled", "final": false,
              "slots": 2880, "blocks": 2650, "paid": paid.clone(),
              "paid_for": { "first_day": 20771, "last_day": 20771 }, "paid_with": [],
              "earners": { "accounts": 189, "keys": 212 },
              "settle": { "first_height": 3648, "last_height": 3650, "final": true },
              "recorded": { "awards": "all", "blocks": "part", "votes": "part" } },
            { "day": 20770, "date": "2026-11-13", "currency": "$fake6529", "state": "settled", "final": true,
              "slots": 1440, "blocks": 990, "paid": paid.clone(),
              "paid_for": { "first_day": null, "last_day": 20770 }, "paid_with": [],
              "earners": { "accounts": 189, "keys": 212 },
              "settle": { "first_height": 998, "last_height": 1000, "final": true },
              "recorded": { "awards": "all", "blocks": "none", "votes": "none" } }
        ],
        "next_to": null,
        "as_of": { "height": 5080, "time": 1794744000000_u64, "final": false }
    });
    let d: NetworkDays = round_trip(days);
    assert_eq!((d.days[0].state, d.days[2].recorded.votes), (DayState::Open, Coverage::None));
    assert_eq!(d.days[2].paid_for.unwrap().first_day, None, "recorded before the first day was kept");

    let key = |rank: u32, id: Option<&str>, code: Option<&str>, counts: bool, paid: Value| {
        let n = |v: u64| if counts { json!(v) } else { Value::Null };
        json!({
            "rank": rank, "key_id": id, "key_code": code, "account": ADDR,
            "blocks": n(41), "votes": n(360), "votes_zero_weight": n(0),
            "vote_weight": if counts { json!("7937129520") } else { Value::Null },
            "paid": paid, "paid_for": { "first_day": 20771, "last_day": 20771 }
        })
    };
    let day = json!({
        "day": 20771, "date": "2026-11-14", "currency": "$fake6529", "state": "settled", "final": true,
        "slots": 2880, "blocks": 2650,
        "votes": { "count": 80112, "weight": "190810000000", "zero_weight": 3 },
        "paid": paid.clone(), "paid_for": { "first_day": 20771, "last_day": 20771 }, "paid_with": [],
        "earners": { "accounts": 189, "keys": 212 },
        "settle": { "first_height": 3648, "last_height": 3650, "final": true },
        "recorded": { "awards": "all", "blocks": "all", "votes": "all" },
        "keys": [
            key(1, Some(H32), Some("9f3a2c71"), true, paid.clone()),
            // an account's own bucket: no key, no blocks or votes, its release
            key(213, None, None, false, paid.clone())
        ],
        "total_keys": 213, "next_after": null,
        "as_of": { "height": 5080, "time": 1794744000000_u64, "final": false }
    });
    let one: NetworkDay = round_trip(day.clone());
    assert_eq!((one.keys[1].key_id.as_ref(), one.keys[1].blocks), (None, None));
    // A day inside a lumped walk: paid on its last day, which it names.
    let mut inside = day.clone();
    inside["paid"] = Value::Null;
    inside["paid_for"] = Value::Null;
    inside["earners"] = Value::Null;
    inside["settle"] = Value::Null;
    inside["paid_with"] = json!([20773]);
    inside["keys"] = json!([key(1, Some(H32), Some("9f3a2c71"), true, Value::Null)]);
    inside["keys"][0]["paid_for"] = Value::Null;
    assert_eq!(round_trip::<NetworkDay>(inside).paid_with, vec![20773]);
    // A day from before the turns were recorded: no votes, counts null.
    let mut before = day.clone();
    before["votes"] = Value::Null;
    before["recorded"] = json!({ "awards": "all", "blocks": "none", "votes": "none" });
    before["keys"] = json!([key(1, Some(H32), None, false, paid.clone())]);
    assert_eq!(round_trip::<NetworkDay>(before).keys[0].votes, None);
    // A state or a mark a later release adds reads as unknown.
    let mut later = day;
    later["state"] = json!("stopped_by_the_switch");
    later["recorded"]["votes"] = json!("checked");
    let later: NetworkDay = serde_json::from_value(later).unwrap();
    assert_eq!((later.state, later.recorded.votes), (DayState::Unknown, Coverage::Unknown));

    let blocks = json!({
        "day": 20771, "date": "2026-11-14", "slots": 2880, "blocks": 2650,
        "recorded": "all", "not_recorded": 0,
        "rows": [
            { "slot": 1501, "time": 1794616230000_u64, "height": 1031, "root": H32, "final": true, "safe": true,
              "proposer": { "key_id": H32, "key_code": "9f3a2c71", "account": ADDR, "backup": false },
              "votes": [
                  { "slot": 1500, "key_id": H32, "key_code": "9f3a2c71", "account": ADDR, "w": "22047582" },
                  { "slot": 1500, "key_id": H32, "key_code": null, "account": ADDR, "w": "0" }
              ] }
        ],
        "next_after_slot": 1501,
        "as_of": { "height": 5080, "time": 1794744000000_u64, "final": false }
    });
    let b: NetworkBlocks = round_trip(blocks.clone());
    assert_eq!((b.rows[0].votes.len(), b.rows[0].votes[1].w), (2, Amount(0)));
    // Safe and not final yet (rc.26); a row from before rc.26 reads as not
    // safe.
    let mut safe = blocks.clone();
    safe["rows"][0]["final"] = json!(false);
    assert!(round_trip::<NetworkBlocks>(safe.clone()).rows[0].safe);
    safe["rows"][0].as_object_mut().unwrap().remove("safe");
    assert!(!serde_json::from_value::<NetworkBlocks>(safe).unwrap().rows[0].safe);
    // A node whose index doesn't hold the day whole: no count to compare.
    let mut unknown = blocks;
    unknown["blocks"] = Value::Null;
    unknown["not_recorded"] = Value::Null;
    unknown["recorded"] = json!("part");
    assert_eq!(round_trip::<NetworkBlocks>(unknown).not_recorded, None);
}

// ------------------------------------------------- the block explorer

const ROOT: &str = "0x9f3a00000000000000000000000000000000000000000000000000000000c271";
const TXID: &str = "0x7c1e00000000000000000000000000000000000000000000000000000000a3f0";
const ID_ACCOUNT: &str = "0x5eed0000000000000000000000000000000000000000000000000000000009bc";

fn as_of() -> Value {
    json!({ "height": 13437, "time": 1795390320000_u64, "final": false })
}

/// `GET /chain/roster` (rc.26): the head day's roster, its counts and its
/// keys heaviest first, weights as digit strings.
#[test]
fn chain_roster() {
    let v = json!({
        "day": 20780, "date": "2026-11-23", "state": "live", "held": true,
        "accounts": 2, "validators": 3, "w": "1000", "active": 2, "active_accounts": 1,
        "keys": [
            { "key_id": H32, "key_code": "9f3a2c71", "account": ADDR, "weight": "600", "active": true, "first": false },
            { "key_id": ROOT, "key_code": "9f3ac271", "account": ADDR, "weight": "300", "active": true, "first": false },
            { "key_id": TXID, "key_code": "7c1ea3f0", "account": ID_ACCOUNT, "weight": "100", "active": false, "first": true }
        ],
        "as_of": as_of()
    });
    let r: ChainRoster = round_trip(v);
    assert_eq!((r.state, r.validators, r.keys.len(), r.w), (ChainState::Live, 3, 3, Amount(1000)));
    let catching: ChainRoster = serde_json::from_value(json!({
        "day": 20779, "date": "2026-11-22", "state": "catching_up", "held": false,
        "accounts": 0, "validators": 0, "w": "0", "active": 0, "active_accounts": 0, "keys": [], "as_of": as_of()
    }))
    .unwrap();
    assert_eq!(catching.state, ChainState::CatchingUp);
}

/// `GET /chain/find`: each kind of match, tagged by `kind`; a kind a later
/// release adds reads as unknown.
#[test]
fn explorer_find() {
    let v = json!({
        "q": "0x5eed",
        "matches": [
            { "kind": "account", "account": ADDR, "own": false, "validator": true, "keys": 2 },
            { "kind": "account", "account": ID_ACCOUNT, "own": false, "validator": false, "keys": null },
            { "kind": "tx", "id": TXID, "height": 12904, "state": "final" },
            { "kind": "tx", "id": TXID, "height": null, "state": "waiting_for_block" },
            { "kind": "block", "height": 11876, "root": ROOT, "on_chain": false, "state": "off_chain" },
            { "kind": "block", "height": 13430, "root": ROOT, "on_chain": true, "state": "safe" },
            { "kind": "block", "height": 13436, "root": ROOT, "on_chain": true, "state": "not_final" },
            { "kind": "key", "key_id": H32, "key_code": "9f3a2c71", "account": null, "own": true },
            { "kind": "day", "day": 20777, "date": "2026-11-20" }
        ],
        "as_of": as_of()
    });
    let f: Find = round_trip(v);
    assert_eq!(f.matches.len(), 9);
    assert!(matches!(f.matches[5], FindMatch::Block { state: BlockState::Safe, .. }));
    // A state a later release adds reads as unknown, as `safe` does to a
    // release before rc.26.
    assert_eq!(serde_json::from_value::<BlockState>(json!("justified")).unwrap(), BlockState::Unknown);
    let later: FindMatch = serde_json::from_value(json!({ "kind": "name", "name": "x" })).unwrap();
    assert_eq!(later, FindMatch::Unknown);
}

/// `GET /chain/block/{height|root}`: a final block with a transaction, its
/// votes and the slots around it; a block off the chain from before the
/// day logs, its votes not recorded and its proposer's account from the
/// head's state; and the anchor, with no parent and no proposer.
#[test]
fn explorer_block() {
    let tx = json!({
        "id": TXID, "kind": "transfer", "from": ADDR, "to": ADDR, "amount": "750000000000000000000",
        "asset": { "id": H32, "symbol": "$fake6529" }, "fee": "220100000000000000",
        "max_fee": "354800000000000000", "computation": 145300, "nonce": 7,
        "result": { "ok": true, "code": "0x0000", "detail": 0, "words": "The amount moved." },
        "state": "final",
        "block": { "height": 13412, "root": ROOT, "time": 1795389720000_u64, "position": 0, "of": 1,
                   "final": true, "safe": true },
        "final_time": 1795390230000_u64, "final_eta": null, "own": "in"
    });
    let v = json!({
        "height": 13412, "root": ROOT, "slot": 14021, "time": 1795389720000_u64,
        "day": 20777, "date": "2026-11-20", "currency": "$fake6529", "state": "final", "final_time": 1795390230000_u64,
        "parent": { "height": 13411, "root": H32 }, "next": { "height": 13413, "root": H32 },
        "proposer": { "key_id": H32, "key_code": "9f3a2c71", "account": ADDR, "own": true, "recorded": true, "backup": false },
        "roots": { "state": H32, "body": H32, "results": H32 },
        "rule_version": 1, "body_bytes": 3936,
        "resources": [
            { "resource": 1, "kind": "bytes", "used": 3936, "per_unit": "160000000000000" },
            { "resource": 2, "kind": "ru", "used": 147780, "per_unit": "1600000000000" },
            { "resource": 9, "kind": null, "used": 1, "per_unit": "0" }
        ],
        "fees": "220100000000000000",
        "transactions": [tx],
        "votes": [
            { "slot": 14020, "height": 13411, "key_id": H32, "key_code": "1f4e8b20", "account": ADDR,
              "w": "18000000", "own": true },
            { "slot": 14020, "height": 13411, "key_id": H32, "key_code": null, "account": ADDR,
              "w": "0", "own": false },
            { "slot": 0, "height": null, "key_id": H32, "key_code": null, "account": ADDR, "w": "0", "own": false }
        ],
        "votes_recorded": "part",
        "around": [
            { "slot": 14020, "height": 13411, "root": H32, "final": true, "safe": true, "own": false },
            { "slot": 14021, "height": 13412, "root": ROOT, "final": true, "safe": true, "own": true },
            { "slot": 14022, "height": null, "root": null, "final": true, "safe": true, "own": false }
        ],
        "chain_block": null,
        "as_of": as_of()
    });
    let b: ChainBlock = round_trip(v);
    assert_eq!((b.state, b.transactions[0].own), (BlockState::Final, Some(Direction::In)));
    let off = json!({
        "height": 210, "root": ROOT, "slot": 214, "time": 1795351620000_u64,
        "day": 20777, "date": "2026-11-20", "currency": "$fake6529", "state": "off_chain", "final_time": null,
        "parent": { "height": 209, "root": H32 }, "next": null,
        "proposer": { "key_id": H32, "key_code": "9f3a2c71", "account": ADDR, "own": false, "recorded": false, "backup": false },
        "roots": { "state": H32, "body": H32, "results": H32 },
        "rule_version": 1, "body_bytes": 220, "resources": [], "fees": null,
        "transactions": [], "votes": null, "votes_recorded": "none", "around": null,
        "chain_block": { "height": 210, "root": H32 },
        "as_of": as_of()
    });
    let o: ChainBlock = round_trip(off);
    assert_eq!((o.state, o.votes, o.proposer.map(|p| p.recorded)), (BlockState::OffChain, None, Some(false)));
    let mut anchor = serde_json::to_value(&b).unwrap();
    anchor["parent"] = Value::Null;
    anchor["proposer"] = Value::Null;
    assert!(round_trip::<ChainBlock>(anchor).proposer.is_none());
    // A block whose SYSTEM section holds items lists them under `system`,
    // each kind a word, the Ethereum head attestation's signers as roster
    // indexes; a block without any leaves the field out (above), and an
    // older node's block reads with none.
    let mut sys = serde_json::to_value(&b).unwrap();
    assert!(sys.get("system").is_none(), "no items: no field");
    sys["system"] = json!([
        { "kind": "eth_head_attestation",
          "block": { "number": "4480", "hash": H32, "state_root": H32, "receipts_root": H32,
                     "timestamp_s": 1796860000_u64 },
          "events_root": H32, "round": 20797, "source": "verified", "signers": [0, 2, 3] },
        { "kind": "unknown" }
    ]);
    let s: ChainBlock = round_trip(sys);
    assert_eq!(s.system.iter().map(|i| i.kind.as_str()).collect::<Vec<_>>(), ["eth_head_attestation", "unknown"]);
    assert_eq!(s.system[0].fields["signers"], json!([0, 2, 3]));
}

/// `GET /chain/tx/{id}`: the row and `as_of` beside it, failed; a
/// transaction of another kind, its result not recorded; one this computer
/// sent that no block holds yet.
#[test]
fn explorer_tx() {
    let v = json!({
        "id": TXID, "kind": "transfer", "from": ADDR, "to": ADDR, "amount": "2500000000000000000000",
        "asset": { "id": H32, "symbol": "$fake6529" }, "fee": "220100000000000000",
        "max_fee": "500000000000000000", "computation": 145300, "nonce": 7,
        "result": { "ok": false, "code": "0x1007", "detail": 0,
                    "words": "When its block ran this transfer, the balance no longer covered it." },
        "state": "failed",
        "block": { "height": 13398, "root": ROOT, "time": 1795389300000_u64, "position": 0, "of": 2,
                   "final": true, "safe": true },
        "final_time": 1795389750000_u64, "final_eta": null, "own": "out",
        "op": { "type": "balance_transfer", "recipient": ADDR, "recipient_kind": "address",
                "amount": "2500000000000000000000", "asset": H32, "memo": null },
        "signers": [ { "role": "signer", "key_type": 1, "key_id": H32, "wallet": ADDR, "session_key": null,
                       "grant": null } ],
        "held": null,
        "as_of": as_of()
    });
    let t: TxView = round_trip(v);
    assert_eq!((t.tx.state, t.as_of.height), (TransferState::Failed, 13437));
    assert_eq!(t.op.map(|o| o.kind).as_deref(), Some("balance_transfer"));
    // Another kind: its operation's fields beside its type, a session key
    // under a grant, and a co-signer the header doesn't name.
    let other = json!({
        "id": TXID, "kind": "0x0103", "from": ID_ACCOUNT, "to": null, "amount": null, "asset": null,
        "fee": null, "max_fee": "500000000000000000", "computation": null, "nonce": 0, "result": null,
        "state": "final",
        "block": { "height": 40, "root": ROOT, "time": 1795350000000_u64, "position": 3, "of": 4,
                   "final": true, "safe": true },
        "final_time": null, "final_eta": null, "own": null,
        "op": { "type": "handle_claim", "handle": "holder4", "previous": null },
        "signers": [
            { "role": "signer", "key_type": 2, "key_id": H32, "wallet": null, "session_key": H32, "grant": ROOT },
            { "role": "cosigner", "key_type": 1, "key_id": null, "wallet": null, "session_key": null, "grant": null }
        ],
        "held": null,
        "as_of": as_of()
    });
    let o: TxView = round_trip(other);
    assert_eq!(o.tx.result, None, "not recorded");
    assert_eq!(o.op.as_ref().and_then(|o| o.fields.get("handle")), Some(&json!("holder4")));
    assert_eq!(
        o.signers.map(|s| s.iter().map(|s| s.role).collect::<Vec<_>>()),
        Some(vec![SignerRole::Signer, SignerRole::Cosigner])
    );
    let waiting = json!({
        "id": TXID, "kind": "transfer", "from": ADDR, "to": ADDR, "amount": "1", "asset": { "id": H32, "symbol": null },
        "fee": null, "max_fee": "2", "computation": null, "nonce": 8, "result": null, "state": "waiting_for_block",
        "block": null, "final_time": null, "final_eta": null, "own": "out", "op": null, "signers": null,
        "held": { "until": 1797982200000_u64, "state": "returned", "at": 1797982230000_u64 },
        "as_of": as_of()
    });
    assert!(round_trip::<TxView>(waiting.clone()).tx.block.is_none());
    // An older node sends none of them: each reads as null.
    let mut old = waiting;
    let o = old.as_object_mut().unwrap();
    o.remove("op");
    o.remove("signers");
    o.remove("held");
    let t: TxView = serde_json::from_value(old).unwrap();
    assert_eq!((t.op, t.signers, t.held), (None, None, None));
    // A role a later release adds reads as unknown.
    let s: TxSigner = serde_json::from_value(json!({ "role": "witness", "key_type": 1, "key_id": null,
        "wallet": null, "session_key": null, "grant": null }))
    .unwrap();
    assert_eq!(s.role, SignerRole::Unknown);
    // A provider's serving keys (the AI row): the key list's fields, its
    // form among them.
    let grant = json!({
        "id": TXID, "kind": "0x1009", "from": ADDR, "to": null, "amount": null, "asset": null,
        "fee": "5600000000000000", "max_fee": "12000000000000000", "computation": 156700, "nonce": 2,
        "result": { "ok": true, "code": "0x0000", "detail": 0, "words": "It went through." },
        "state": "final",
        "block": { "height": 13398, "root": ROOT, "time": 1795389300000_u64, "position": 1, "of": 2,
                   "final": true, "safe": true },
        "final_time": 1795389750000_u64, "final_eta": null, "own": null,
        "op": { "type": "serving_grant", "form": "own", "provider": ADDR, "number": "3", "keys": [H32],
                "key_proofs": [], "key_count": 1, "post_before": 1795475700000_u64, "post_before_s": 1795475700_u64 },
        "signers": [ { "role": "signer", "key_type": 1, "key_id": H32, "wallet": ADDR, "session_key": null,
                       "grant": null } ],
        "held": null,
        "as_of": as_of()
    });
    let g: TxView = round_trip(grant);
    let op = g.op.expect("the key list's fields");
    assert_eq!((op.kind.as_str(), &op.fields["form"]), ("serving_grant", &json!("own")));
    assert_eq!(op.fields["key_count"], json!(1));
}

/// `GET /chain/account/{account}/txs`: the explorer's rows, transfers and
/// other kinds together, newest first; whether the page is whole, and
/// below what height received ratings may be missing. An older node sends
/// neither: not whole, and no height.
#[test]
fn explorer_account_txs() {
    let v = json!({
        "transactions": [ {
            "id": TXID, "kind": "0x0701", "from": ID_ACCOUNT, "to": null, "amount": null, "asset": null,
            "fee": "1000", "max_fee": "500000000000000000", "computation": 2000, "nonce": 3,
            "result": { "ok": true, "code": "0x0000", "detail": 0, "words": "It went through." },
            "state": "in_block",
            "block": { "height": 41, "root": ROOT, "time": 1795350030000_u64, "position": 0, "of": 1,
                       "final": false, "safe": true },
            "final_time": null, "final_eta": 1795350630000_u64, "own": null
        } ],
        "more": false,
        "complete": false,
        "ratings_received_from": 61820,
        "returns": [ { "kind": "held_return", "tx_id": TXID, "amount": "1000000000000000000", "recipient": ADDR,
                       "at": 1797982230000_u64, "height": 86400 } ],
        "as_of": as_of()
    });
    let l: TxList = round_trip(v.clone());
    assert_eq!((l.transactions.len(), l.more, l.returns.len()), (1, false, 1));
    assert_eq!((l.complete, l.ratings_received_from), (false, Some(61820)));
    // An older node sends no returns: an empty list.
    let mut old = v;
    for k in ["returns", "complete", "ratings_received_from"] {
        old.as_object_mut().unwrap().remove(k);
    }
    let old = serde_json::from_value::<TxList>(old).unwrap();
    assert!(old.returns.is_empty());
    assert_eq!((old.complete, old.ratings_received_from), (false, None));
}

/// `GET /chain/account/{account}`: a validator with two keys, a day not
/// paid yet, a lumped day, a day before the ledger, and a fault; and an
/// identity with no validator part.
#[test]
fn explorer_account() {
    let v = json!({
        "account": ADDR, "kind": "address", "own": true, "currency": "$fake6529",
        "available": "1437060000000000000000", "vesting": "11902610000000000000000", "holdings": null,
        "validator": {
            "authorized": true, "on_list": true, "since_day": 20770, "since_date": "2026-11-13",
            "days": [ { "day": 20776, "date": "2026-11-19", "on": true }, { "day": 20777, "date": "2026-11-20", "on": true } ]
        },
        "keys": [
            { "key_id": H32, "key_code": "1a2b3c4d", "named": true, "share": 6000, "weight": "18000000",
              "blocks": 13, "votes": 182, "own": true, "name": "Mac mini" },
            { "key_id": H32, "key_code": null, "named": false, "share": 0, "weight": "0",
              "blocks": 0, "votes": 0, "own": false, "name": null }
        ],
        "days": [
            { "day": 20777, "date": "2026-11-20", "currency": "$fake6529", "blocks": 21, "award": null,
              "released": null, "paid_for": null, "awards_recorded": true },
            { "day": 20776, "date": "2026-11-19", "currency": "$fake6529", "blocks": 38,
              "award": { "total": "2590320000000000000000", "blocks_part": "1201400000000000000000",
                         "votes_part": "1388920000000000000000" },
              "released": "28430000000000000000", "paid_for": { "first_day": 20774, "last_day": 20776 },
              "awards_recorded": true },
            { "day": 20770, "date": "2026-11-13", "currency": "$fake6529", "blocks": null, "award": null,
              "released": null, "paid_for": null, "awards_recorded": false }
        ],
        "totals": { "earned": "12840110000000000000000", "blocks": 211, "from_day": 20771, "from_date": "2026-11-14" },
        "faults": [ { "evidence_height": 9001, "day": 20775, "date": "2026-11-18", "kind": "double_vote", "key": null } ],
        "as_of": as_of()
    });
    let a: ChainAccount = round_trip(v.clone());
    assert_eq!((a.kind, a.keys.len(), a.days[2].awards_recorded), (AccountKind::Address, 2, false));
    let mut plain = v;
    plain["validator"] = Value::Null;
    plain["totals"] = json!({ "earned": "0", "blocks": 0, "from_day": null, "from_date": null });
    plain["keys"] = json!([]);
    plain["faults"] = json!([]);
    plain["kind"] = json!("identity");
    plain["account"] = json!(ID_ACCOUNT);
    // An identity's holdings (P61 6.3): its leftover and its wallets'.
    plain["holdings"] = json!({
        "total": "7000000000000000000", "identity": "2000000000000000000",
        "wallets": [ { "address": ADDR, "amount": "5000000000000000000" }, { "address": ADDR, "amount": "0" } ]
    });
    let id = round_trip::<ChainAccount>(plain.clone());
    assert!(id.validator.is_none());
    let held = id.holdings.expect("an identity's holdings");
    let coins = |n: u128| Amount(n * 10u128.pow(18));
    assert_eq!((held.total, held.identity, held.wallets.len()), (coins(7), coins(2), 2));
    // From a node before the field: no holdings.
    plain.as_object_mut().unwrap().remove("holdings");
    let old: ChainAccount = serde_json::from_value(plain).unwrap();
    assert_eq!(old.holdings, None);
}

/// `GET /chain/account/{account}/transfers`: `/transfers`' rows, from the
/// account's side.
#[test]
fn explorer_account_transfers() {
    let v = json!({
        "transfers": [ {
            "id": TXID, "dir": "in", "counterparty": ADDR, "amount": "4000000000000000000000",
            "fee": "220100000000000000", "max_fee": "354800000000000000", "state": "final",
            "height": 5302, "time": 1795350000000_u64, "final_time": null, "final_eta": null, "safe": true,
            "error": null, "result_recorded": true,
            "held": { "until": 1797942000000_u64, "state": "claimed", "at": 1795360000000_u64 }
        } ],
        "more": true
    });
    assert!(round_trip::<TransferList>(v).more);
}

/// An amount is a decimal string of digits and nothing else: a JSON
/// number, a sign, a space, a point or an empty string is refused, and so
/// is a value above 2^128 - 1. 2^128 - 1 itself round-trips.
#[test]
fn amounts_are_digit_strings() {
    for bad in [json!(5), json!("+1"), json!("-1"), json!(" 1"), json!("1.0"), json!(""), json!("1e3")] {
        assert!(serde_json::from_value::<Amount>(bad.clone()).is_err(), "{bad}");
    }
    let max = u128::MAX.to_string();
    assert!(serde_json::from_value::<Amount>(json!(format!("{max}0"))).is_err());
    assert_eq!(serde_json::from_value::<Amount>(json!(max)).unwrap(), Amount(u128::MAX));
    assert_eq!(serde_json::to_value(Amount(u128::MAX)).unwrap(), json!(u128::MAX.to_string()));
}

/// An unknown state is refused, so a node and a page that disagree on a
/// state's name fail loudly rather than show the wrong screen.
#[test]
fn unknown_names_are_refused() {
    assert!(serde_json::from_value::<ChainState>(json!("running")).is_err());
    assert!(serde_json::from_value::<TransferState>(json!("pending")).is_err());
    assert!(serde_json::from_value::<AuthorizationState>(json!("waiting")).is_err());
}

/// The fee limit is 2.25 times CHAIN-SPEC 6.3's worst case at the current
/// base fees, never the estimate, and at least the estimate. At the
/// samples' base fees the worst is 342 bytes at 1.6e14 plus 143,200 RU at
/// 1.6e12, 0.28384, so the limit is 0.63864. After the read re-price the
/// two differ: the estimate about 0.277, the worst 0.3411, the limit about
/// 0.767. It rounds down, is never below the worst, and saturates. It lasts
/// six full blocks in a row, each raising the worst by at most an eighth,
/// and not seven.
#[test]
fn the_fee_limit_lasts_six_full_blocks() {
    let worst = |bytes_fee: u128, ru_fee: u128, max_work: u128| Amount(342 * bytes_fee + max_work * ru_fee);
    let now = worst(160_000_000_000_000, 1_600_000_000_000, 143_200);
    assert_eq!(now, Amount(283_840_000_000_000_000));
    assert_eq!(transfer_most(now), Amount(638_640_000_000_000_000));
    // After the re-price: an estimate below the worst, the limit 2.25 x the worst.
    let (estimate, worst_after) = (Amount(277_000_000_000_000_000), Amount(341_100_000_000_000_000));
    assert_eq!(transfer_most(worst_after), Amount(767_475_000_000_000_000));
    assert!(transfer_most(worst_after) >= estimate);
    assert_ne!(transfer_most(worst_after), transfer_most(estimate), "the worst, never the estimate");
    for w in [0u128, 1, 3, 7, 283_840_000_000_000_000, u128::MAX / 4] {
        let most = transfer_most(Amount(w)).0;
        assert!(most >= w, "never below the worst");
        assert_eq!(most, 2 * w + w / 4, "2.25 x, rounded down");
    }
    assert_eq!(transfer_most(Amount(u128::MAX / 2)), Amount(u128::MAX), "saturating");
    assert_eq!(transfer_most(Amount(u128::MAX)), Amount(u128::MAX), "saturating");
    // Six rises of an eighth stay under it, seven don't.
    let rise = |w: u128, n: u32| (0..n).fold(w, |w, _| w + w / 8);
    assert!(rise(now.0, 6) <= transfer_most(now).0);
    assert!(rise(now.0, 7) > transfer_most(now).0);
    // The samples: the view's limit and the draft's are the one figure.
    let view: Fees = serde_json::from_value(json!({
        "base": [], "transfer_estimate": "283840000000000000", "transfer_max_work": 143200,
        "transfer_most": "638640000000000000"
    }))
    .unwrap();
    let draft: DraftFee =
        serde_json::from_value(json!({ "estimate": "283840000000000000", "most": "638640000000000000" })).unwrap();
    assert_eq!(view.transfer_most, transfer_most(now));
    assert_eq!(draft.most, view.transfer_most);
    assert!(view.transfer_most >= view.transfer_estimate);
}

/// The prove route's request in its three forms, `"head"` among them, and
/// an answer: an account with two slots at a held block, one STATE step.
#[test]
fn eth_prove() {
    let account = round_trip::<EthProveRequest>(json!({
        "signer": ADDR, "principal": null, "nonce": null, "nonce_lane": 0,
        "block": 21000000, "prove": { "account": ADDR }
    }));
    assert_eq!(account.block, EthBlockRef::Number(21_000_000));
    assert!(matches!(account.prove, EthProveWhat::Account { slots: None, .. }));
    let slots = round_trip::<EthProveRequest>(json!({
        "signer": ADDR, "principal": H32, "nonce": 7, "nonce_lane": 0,
        "block": "head", "prove": { "account": ADDR, "slots": [H32, H32] }
    }));
    assert_eq!(slots.block, EthBlockRef::Head);
    let log = round_trip::<EthProveRequest>(json!({
        "signer": ADDR, "principal": null, "nonce": null, "nonce_lane": 0,
        "block": 21000000, "prove": { "tx": H32, "log": 0 }
    }));
    assert!(matches!(log.prove, EthProveWhat::Log { log: 0, .. }));
    assert!(serde_json::from_value::<EthBlockRef>(json!("latest")).is_err(), "a number or \"head\"");
    round_trip::<EthProve>(json!({
        "block": { "number": 21000000, "hash": H32, "timestamp": 1734000000, "held": true, "state_oldest": 20991000 },
        "reach": { "via": "held", "from": 21000000 },
        "steps": [{
            "n": 1, "op": "EXTERNAL_INPUT_SUBMIT", "op_type": "0x0d02",
            "summary": "Proves the account at Ethereum block 21,000,000: four nodes from the state root",
            "body": { "trie": 1, "number": "21000000", "account": ADDR, "key": H32, "skip": 0, "nodes": ["0x00"],
                      "logPos": 0, "line": 0, "last": 0 },
            "fee": "283840000000000000",
            "draft": { "txId": H32, "unsigned": "0x00" }
        }],
        "fee_total": "283840000000000000",
        "records": [{ "family": "EthAccount", "key": H32, "after_step": 1 }],
        "valid_until": 1795393800000_u64,
        "nonce_window": 16,
        "account": { "address": ADDR, "exists": true, "nonce": 1, "balance": "0", "code_hash": H32, "code": null },
        "slots": [{ "slot": H32, "value": H32 }, { "slot": H32, "value": H32 }],
        "event": { "tx_hash": H32, "tx_index": 4, "log_index": 1, "address": ADDR, "topics": [H32, H32] },
        "held": [{ "family": "EthSlot", "key": H32, "expires_ms": 1795400000000_u64 }]
    }));
    // A receipt's log: no account or slots in the answer.
    let mut bare = json!({
        "block": { "number": 1, "hash": H32, "timestamp": 1, "held": false, "state_oldest": 0 },
        "reach": { "via": "child", "from": 3 },
        "steps": [], "fee_total": "0", "records": [], "valid_until": 1, "nonce_window": 16, "held": []
    });
    round_trip::<EthProve>(bare.clone());
    bare["block"].as_object_mut().unwrap().remove("timestamp");
    assert!(serde_json::from_value::<EthProve>(bare).is_err(), "the block's timestamp is always there");
}
