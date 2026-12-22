//! The Lean lane's rule version 1 ledger cases (the reference,
//! `vectors/sm/ledger/v1.json`, kind `v1`, its model `Ledger.V1` with step
//! 6 the gate's at P61 the reference), copied byte for byte to
//! `vectors/lean/v1.json`, its SHA-256 pinned here (`LEAN_V1`). Not under
//! the repository's `vectors/sm`, which CI rewrites. All 28 replay here,
//! independently of their runner, from this crate's and chain-tx's rules:
//! - `tx`: a BALANCE_TRANSFER of an address account (CHAIN-SPEC 1.3): step
//!   6 by chain-tx's `Rules::v1`; fee coverage, the reservation and the
//!   charge by `fees` (6.3), the payer `Balance[ADDRESS a]`; the handler's
//!   0x2901 and 0x1007; the direct credit; the base to FEE_POOL and the
//!   tip to the proposer key's bucket, or FEE_POOL when no authorization
//!   names the key (6.4). Each op's `charge` is checked against 6.3's;
//! - REWARD_AND_FEE_SETTLE with its first chunk and SETTLE_CHUNK: the
//!   shares fixed when the settle is due (`settle::settle_due`), then the
//!   walk unit by unit, each on the balances the unit before left (7.5):
//!   a bucket's day (`Vesting::settle_account`) paid to its account's
//!   address, or its fold into the bucket `foldTo` names, which settles it
//!   the same day when the walk has not reached it and holds it until the
//!   next settle when it has;
//! - `blockEnd`: the common ledger's (7.3).
//!
//! Each difference with the file is listed (`DIFFERS`) with the side
//! CHAIN-SPEC's text supports.
//!
//! The file is stale: `vectors/lean/v1.json` is the reference
//! draft A's, from before move 4. The Lean lane's current file
//! (draft B, unchanged) is on the range walk, with ops and
//! records this replay does not run; chain-exec replays it, and this copy
//! retires then.

mod common;

use std::collections::BTreeMap;

use chain_econ::fees::{FeeRules, Payer, TxTerms};
use chain_econ::settle::{check_walk, settle_due, Bucket, Day, Key};
use chain_econ::vesting::{DayInput, Vesting};
use chain_tx::codes;
use chain_tx::hash::{unhex, ZERO32};
use chain_tx::ops::{self, Op};
use chain_tx::{Rules, TxHeader};
use common::{canonical, dec, in_any_order, Ledger, ADDRESS, FEE_ACCRUAL, FEE_POOL, FORFEIT_POOL, SYSTEM, UNVESTED};
use serde_json::{json, Value};

/// The SHA-256 of `v1.json` (blob
/// draft D). To move to a newer commit,
/// copy the file again and update this and the list below.
const LEAN_V1: &str = "bd991d31ebcfebbe0289276cf46383b2e066f197b4d0ea8f35090e48ce52225b";

fn file() -> Value {
    use sha2::{Digest, Sha256};
    let path = format!("{}/vectors/lean/v1.json", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(path).unwrap();
    let sha: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(sha, LEAN_V1, "vectors/lean/v1.json is the Lean lane's file, byte for byte");
    serde_json::from_slice(&bytes).unwrap()
}

fn hex(v: &Value) -> String {
    v.as_str().unwrap_or_else(|| panic!("not hex: {v}")).to_string()
}

fn b32(v: &Value) -> [u8; 32] {
    unhex(v.as_str().unwrap()).unwrap().try_into().unwrap()
}

const ZERO: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";

/// One unit of a settle under way: its bucket, its account, where it
/// folds, and its shares fixed when the settle became due.
#[derive(Clone, Debug)]
struct Unit {
    bucket: String,
    account: String,
    fold_to: Option<String>,
    issuance: u128,
    returned: u128,
}

#[derive(Clone, Debug)]
struct Run {
    cycle: u32,
    left: Vec<Unit>,
}

/// The replay's state: the common ledger's records, and the settle under
/// way.
#[derive(Clone)]
struct V1 {
    l: Ledger,
    run: Option<Run>,
}

impl V1 {
    /// REWARD_AND_FEE_SETTLE: due, then its first `chunk` units. Refused,
    /// with nothing changed, in the format's order: SettleUnderWay; bucket
    /// by bucket RewardToKind (a `rewardTo` other than its account's own
    /// address) and IncidentStep; UnsettledAccount; InvalidShare; WalkOrder;
    /// FoldTarget (an own bucket that folds); `settle_due`'s NotAscending,
    /// UnknownBucket,
    /// NothingToSettle and WeightsAboveTotal; CycleOrder; then the chunk's.
    fn settle(&mut self, body: &Value) -> Result<(), String> {
        if self.run.is_some() {
            return Err("SettleUnderWay".into());
        }
        let cycle = body["cycle"].as_u64().unwrap() as u32;
        let listed: Vec<&Value> = body["buckets"].as_array().unwrap().iter().collect();
        for b in &listed {
            let rt = &b["rewardTo"];
            if rt["holderKind"].as_u64() != Some(u64::from(ADDRESS)) || hex(&rt["holder"]) != hex(&b["account"]) {
                return Err("RewardToKind".into());
            }
            if b["incident"].as_u64() != Some(0) {
                return Err("IncidentStep".into());
            }
        }
        let ids: Vec<String> = listed.iter().map(|b| hex(&b["holder"])).collect();
        for (kind, holder) in self.l.balances.keys() {
            if matches!(*kind, UNVESTED | FEE_ACCRUAL) && !ids.contains(holder) {
                return Err("UnsettledAccount".into());
            }
        }
        let bps = body["proposerShareBps"].as_u64().unwrap();
        if bps > 10_000 {
            return Err("InvalidShare".into());
        }
        let buckets: Vec<Bucket<String>> = listed
            .iter()
            .map(|b| {
                let id = hex(&b["holder"]);
                let key = hex(&b["validatorKeyId"]);
                Bucket {
                    id: id.clone(),
                    account: hex(&b["account"]),
                    key_id: (key != ZERO).then_some(key),
                    last_day: b["lastDay"].as_u64().unwrap() as u32,
                    unvested: self.l.get(UNVESTED, &id),
                    fees: self.l.get(FEE_ACCRUAL, &id),
                    incident: None,
                    // Rule version 1's folds are this replay's own (below):
                    // one may land in a bucket the settle does not list.
                    fold_to: None,
                    reaches: None,
                }
            })
            .collect();
        check_walk(&buckets).map_err(|e| format!("{e:?}"))?;
        let fold_to: BTreeMap<String, String> =
            listed.iter().filter_map(|b| b.get("foldTo").map(|t| (hex(&b["holder"]), hex(t)))).collect();
        // A fold may land in a bucket this settle does not list: one of an
        // account the walk has passed, which holds it until the next
        // settle lists it.
        for from in fold_to.keys() {
            if buckets.iter().any(|b| b.id == *from && b.key_id.is_none()) {
                return Err("FoldTarget".into());
            }
        }
        let keys: Vec<Key<String, String>> = body["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| Key {
                id: hex(&k["keyId"]),
                bucket: hex(&k["bucket"]),
                proposer_weight: dec(&k["proposerWeight"]),
                voter_weight: dec(&k["voterWeight"]),
            })
            .collect();
        let day = Day {
            cycle,
            issuance: dec(&body["issuance"]),
            issued_total: self.l.issued,
            forfeit_pool: self.l.get(SYSTEM, FORFEIT_POOL),
            proposer_share_bps: bps as u16,
            proposer_total: dec(&body["proposerTotal"]),
            voter_total: dec(&body["voterTotal"]),
            buckets: &buckets,
            keys: &keys,
            vesting: Vesting::V1,
        };
        let due = settle_due(&day).map_err(|e| format!("{e:?}"))?;
        if self.l.next_cycle != 0 && cycle != self.l.next_cycle {
            return Err("CycleOrder".into());
        }
        let left = due
            .left
            .iter()
            .map(|s| Unit {
                bucket: s.bucket.clone(),
                account: s.account.clone(),
                // Rule version 1 has no link, so 7.5 folds a key bucket into
                // its account's own bucket (the draft rules
                // lines 47426-47435), whatever bucket the file's foldTo names
                // (`DIFFERS`).
                fold_to: fold_to.get(&s.bucket).map(|_| s.account.clone()),
                issuance: s.issuance,
                returned: s.returned,
            })
            .collect();
        let mut next = self.clone();
        next.l.next_cycle = cycle + 1;
        next.run = Some(Run { cycle, left });
        // The settle always gives its first chunk; a refused one refuses
        // the settle whole.
        let k = body["chunk"].as_u64().expect("REWARD_AND_FEE_SETTLE always carries chunk") as usize;
        next.chunk(k)?;
        *self = next;
        Ok(())
    }

    /// SETTLE_CHUNK: the next `k` units, each on the balances the one
    /// before left. Refused, with nothing changed: NoSettleUnderWay,
    /// EmptyChunk, then ChunkUnbacked (P does not hold the chunk's shares
    /// of Q, or its issuance passes the cap).
    fn chunk(&mut self, k: usize) -> Result<(), String> {
        let Some(run) = self.run.clone() else { return Err("NoSettleUnderWay".into()) };
        if k == 0 {
            return Err("EmptyChunk".into());
        }
        let units = &run.left[..k.min(run.left.len())];
        let issued: u128 = units.iter().map(|u| u.issuance).sum();
        let returned: u128 = units.iter().map(|u| u.returned).sum();
        let pool = self.l.get(SYSTEM, FORFEIT_POOL);
        if returned > pool || self.l.issued + issued > chain_econ::SUPPLY_CAP {
            return Err("ChunkUnbacked".into());
        }
        for u in units {
            let (unvested, fees) = (self.l.get(UNVESTED, &u.bucket), self.l.get(FEE_ACCRUAL, &u.bucket));
            if let Some(to) = &u.fold_to {
                // 7.5's fold: what moves settles with the bucket it moves
                // to, today if the walk has not passed it, else at the next
                // settle. It writes no record.
                self.l.set(UNVESTED, &u.bucket, 0);
                self.l.set(FEE_ACCRUAL, &u.bucket, 0);
                self.l.credit(UNVESTED, to, unvested);
                self.l.credit(FEE_ACCRUAL, to, fees);
                continue;
            }
            let award = u.issuance + u.returned;
            let r = Vesting::V1.settle_account(run.cycle, unvested, DayInput { award, fees, incident: None }).unwrap();
            self.l.set(UNVESTED, &u.bucket, r.unvested);
            self.l.set(FEE_ACCRUAL, &u.bucket, 0);
            // rewardTo is the account's own address (rule version 1 has no
            // routes): the release and the fees go there.
            self.l.credit(ADDRESS, &u.account, r.released + r.fees);
            self.l.daily.insert((run.cycle, u.bucket.clone()), r);
        }
        self.l.set(SYSTEM, FORFEIT_POOL, pool - returned);
        self.l.issued += issued;
        let rest = run.left[units.len()..].to_vec();
        self.run = (!rest.is_empty()).then_some(Run { left: rest, ..run });
        Ok(())
    }

    /// A BALANCE_TRANSFER of rule version 1 (1.3, 6.3): its receipt, and
    /// whether its `charge` is 6.3's.
    fn tx(&mut self, op: &Value, block: &Value, index: usize) -> (Value, bool) {
        let h = &op["header"];
        let payer = hex(&h["keyId"]);
        let body = &op["body"];
        let n64 = |v: &Value| -> u64 { v.as_str().unwrap().parse().unwrap() };
        let header = TxHeader {
            principal: b32(&h["principal"]),
            key_type: h["keyType"].as_u64().unwrap() as u8,
            key_id: b32(&h["keyId"]),
            auth_ref: b32(&h["authRef"]),
            fee_mode: h["feeMode"].as_u64().unwrap() as u8,
            max_fee: dec(&h["maxFee"]),
            max_work: n64(&h["maxWork"]),
            tip_per_ru: dec(&h["tipPerRU"]),
            ..TxHeader::default()
        };
        let transfer = ops::BalanceTransfer {
            asset_id: b32(&body["assetId"]),
            amount: dec(&body["amount"]),
            recipient_kind: body["recipientKind"].as_u64().unwrap() as u8,
            recipient: b32(&body["recipient"]),
            memo: if body["memo"].is_null() { ZERO32 } else { b32(&body["memo"]) },
        };
        let receipt = |status: &str, code: u16, detail: u32, fee: u128| json!({ "txIndex": index, "status": status, "code": code, "detail": detail, "feeCharged": fee.to_string() });
        // 6.3's terms, against the op's `charge`.
        let fees: Vec<(u8, u128)> = block["baseFees"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| (f["resource"].as_u64().unwrap() as u8, dec(&f["baseFee"])))
            .collect();
        let terms = TxTerms::new(n64(&op["txBytes"]), header.max_work, header.max_fee, header.tip_per_ru);
        // Rule version 1's transfer at principal zero: its address pays and
        // takes the refund back, as chain-exec's payer for it.
        let f = FeeRules::v1().fee(&fees, terms, Payer::AddressAccount, self.l.get(ADDRESS, &payer), None).unwrap();
        let ru = n64(&op["ruUsed"]);
        let at = f.charge(ru, 0);
        let c = &op["charge"];
        let charge_ok = at
            .as_ref()
            .is_ok_and(|x| (dec(&c["reserve"]), dec(&c["base"]), dec(&c["tip"])) == (f.reserve(), x.base, x.tip));
        // Step 6, chain-tx's rule version 1.
        let rules = Rules::v1(chain_tx::ids::NETWORK_ID_VALIDATOR_2);
        if let Err(r) = Op::BalanceTransfer(transfer.clone()).check(&header, &rules) {
            return (receipt("inadmissible", r.code, r.detail, 0), charge_ok);
        }
        if let Err(r) = f.cover(None) {
            return (receipt("inadmissible", r.code, r.detail, 0), charge_ok);
        }
        // The reservation leaves the payer; the handler sees the rest.
        let reserve = f.reserve();
        let left = self.l.get(ADDRESS, &payer) - reserve;
        self.l.set(ADDRESS, &payer, left);
        let recipient = hex(&body["recipient"]);
        let (code, detail) = if recipient == payer {
            (codes::SELF_TRANSFER, 4 << 16)
        } else if transfer.amount > left {
            (codes::INSUFFICIENT_BALANCE, 2 << 16)
        } else {
            self.l.set(ADDRESS, &payer, left - transfer.amount);
            self.l.credit(ADDRESS, &recipient, transfer.amount);
            (0, 0)
        };
        let x = f.charge(ru, code).unwrap();
        self.l.credit(SYSTEM, FEE_POOL, x.base);
        let proposer = hex(&block["proposer"]);
        if proposer == ZERO {
            self.l.credit(SYSTEM, FEE_POOL, x.tip);
        } else {
            self.l.credit(FEE_ACCRUAL, &proposer, x.tip);
        }
        self.l.credit(ADDRESS, &payer, x.refund);
        let status = if code == 0 { "ok" } else { "failed" };
        (receipt(status, code, detail, x.charge), charge_ok)
    }

    fn json(&self) -> Value {
        let mut v = self.l.to_json();
        v["SettleUnderWay"] = match &self.run {
            None => json!([]),
            Some(r) => json!([{ "cycle": r.cycle, "buckets": r.left.iter().map(|u| &u.bucket).collect::<Vec<_>>() }]),
        };
        v
    }
}

/// A case's replay: its post, its receipts, its one refusal, and the ops
/// whose `charge` is not 6.3's.
fn replay(c: &Value) -> (Value, Vec<Value>, Vec<String>, Vec<usize>) {
    let mut s = V1 { l: Ledger::from_json(&c["pre"]), run: None };
    let (mut receipts, mut refused, mut charges) = (Vec::new(), Vec::new(), Vec::new());
    for (i, op) in c["ops"].as_array().unwrap().iter().enumerate() {
        let before = s.clone();
        let r = match op["op"].as_str().unwrap() {
            "tx" => {
                let block = op.get("block").unwrap_or(&c["block"]);
                let (receipt, charge_ok) = s.tx(op, block, i);
                receipts.push(receipt);
                if !charge_ok {
                    charges.push(i);
                }
                Ok(())
            }
            "blockEnd" => s.l.apply(op),
            "system" => match op["body"]["type"].as_str().unwrap() {
                "REWARD_AND_FEE_SETTLE" => s.settle(&op["body"]),
                "SETTLE_CHUNK" => s.chunk(op["body"]["buckets"].as_u64().unwrap() as usize),
                t => panic!("{t}"),
            },
            o => panic!("op {o}"),
        };
        if let Err(e) = r {
            s = before;
            refused.push(e);
        }
    }
    (s.json(), receipts, refused, charges)
}

/// The cases that differ, and the side CHAIN-SPEC's text supports. Each
/// folds key 3's bucket, which moved from account 1 to account 2, into
/// its bucket under account 2: rule version 1 has no link, so 7.5 at
/// the reference (lines 47426-47435, vector `foldTheft`) folds it into
/// account 1's own bucket, as this replay does. The spec's side.
/// (v1/transfer/to-principal, which differed, is refused at
/// step 6 since draft A: 1.3, rule 3, 0x010A, field 3, nothing charged,
/// as chain-tx refuses it, and step-6's memo is 0x010D, field 5.)
const DIFFERS: [(&str, &str); 3] = [
    (
        "v1/settle/fold-ahead",
        "the pre-move-4 file; the fold to the namer was removed upstream (the draft folds within the account)",
    ),
    (
        "v1/settle/fold-behind",
        "the pre-move-4 file; the fold to the namer was removed upstream (the draft folds within the account)",
    ),
    (
        "v1/run/two-days",
        "the pre-move-4 file; the fold to the namer was removed upstream (the draft folds within the account)",
    ),
];

#[test]
fn the_lean_lanes_rule_version_1_ledger() {
    let v = file();
    assert_eq!(v["format"], "6529-ledger-vectors/1");
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 28);
    let mut differ = Vec::new();
    // ledger.py's replay of the same cases, done apart: each result's
    // SHA-256 in reference/replayed.json, which replay.rs keeps current.
    let py: Value = serde_json::from_str(
        &std::fs::read_to_string(format!("{}/reference/replayed.json", env!("CARGO_MANIFEST_DIR"))).unwrap(),
    )
    .unwrap();
    assert_eq!(py["leanV1"].as_object().map(|m| m.len()), Some(28));
    for c in cases {
        let id = c["id"].as_str().unwrap();
        assert_eq!(c["kind"], "v1", "{id}");
        let (post, receipts, refused, charges) = replay(c);
        let ours = json!({
            "post": in_any_order(&post), "receipts": receipts, "refused": refused, "charges": charges.is_empty(),
        });
        use sha2::{Digest, Sha256};
        let sha: String = Sha256::digest(canonical(&ours).as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(py["leanV1"][id].as_str(), Some(sha.as_str()), "{id}: Rust and ledger.py agree");
        let want_refused: Vec<String> =
            c["expect"]["refused"].as_str().map(|r| vec![r.to_string()]).unwrap_or_default();
        let want_receipts = c.get("receipts").and_then(Value::as_array).cloned().unwrap_or_default();
        let ok = in_any_order(&post) == in_any_order(&c["post"])
            && receipts == want_receipts
            && refused == want_refused
            && charges.is_empty();
        if !ok {
            eprintln!("{id}: refused {refused:?} (want {want_refused:?}), charges off at {charges:?}");
            eprintln!("  receipts ours {receipts:?}\n  theirs {want_receipts:?}");
            if in_any_order(&post) != in_any_order(&c["post"]) {
                eprintln!("  post ours {}\n  theirs {}", in_any_order(&post), in_any_order(&c["post"]));
            }
            differ.push(id);
        }
    }
    assert_eq!(differ, DIFFERS.map(|d| d.0).to_vec());
}
