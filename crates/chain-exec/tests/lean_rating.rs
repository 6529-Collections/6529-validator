//! Replays the Lean rating model's vectors (copies of the Lean lane's
//! `vectors/sm/ledger/rating.json` and `ratingScan.json` at the Lean
//! models' draft A, 169 and 64 cases, format
//! `6529-ledger-vectors/1`; `ratings.md` beside them says how the cases
//! were chosen) through this crate: RATING_SET from its signed form, and
//! the daily rating scan (CHAIN-SPEC 5.5, 5.6).
//! The copies live in this crate's `vectors/lean/`, not in the repository's
//! `vectors/sm/`, which holds only what this tree's Lean models write (CI
//! regenerates it and compares). Once the Lean lane's ledger models land
//! here, these tests read `vectors/sm/ledger/` and the copies go.
//!
//! - Each RATING_SET goes through chain-tx's `admit` (steps 1-6) and
//!   `tx::execute` (steps 9 and 10), signed by the rater's wallet or a
//!   session key under its grant. The vectors carry no signatures, so
//!   step 8 is left out.
//! - A `RATING_SCAN` op is a block's share of the scan, `ratings::scan::step`
//!   within its budget; its RU is `expect.scanWork`'s.
//! - The day's lists: `TdhWallet` and `TdhIdentity` at
//!   `Meta.tdhCycleCurrent`, each wallet with its cluster's identity TDH
//!   and wallet count, answered whatever the root (`Day`); `TdhDay` of that
//!   day is in state so execution finds the day.
//! - The model's bindings bind through `bindings::bind`, so each rater's
//!   BoundAt list, which the cap reads, holds them, and its `wallets`
//!   counts them.
//! - The model's statuses are the chain's: 1 ACTIVE, 2 HELD,
//!   3 MERGING and 4 MERGED, the last two with their `mergedInto`.
//! - A receipt's detail is compared where the model gives one.
//! - The lists behind the records, rebuilt as `ratings.md` says: each
//!   Rating's `RatingAt` and `RatingByTarget`, each RaterBudget's `RaterAt`,
//!   and a placeholder `RatingAt` at each index below `count` no rating
//!   holds.
//! - Compared after the ops, each whole: the receipts, every family `post`
//!   names, the scan's RU, and each executed RATING_SET's opWork
//!   (`expect.ratingSetWork`, draft A): its `ruUsed` less sigWork and its
//!   new state bytes.
//!
//! Known differences, where this crate follows CHAIN-SPEC and the model
//! once did not. At draft A none occurs: the model agrees on all four,
//! and the replay keeps them so a later copy that brings one back is
//! counted, not failed. A transaction that reaches one and whose
//! receipt differs is set to the model's outcome where this crate can
//! write it: refused by the model, nothing is written; failed by the
//! model, its envelope alone (`tx::execute_with` and a handler that fails
//! with the model's code). The rest of the case is then compared as any
//! other: the later receipts, the scan's RU and every family. Where the
//! model takes a transaction this crate refuses, the case has diverged:
//! it is counted, and its later differences allowed. Any other difference
//! fails the test.
//! - A merged principal signs: 5.7's step 9 refuses it with 0x210C (its
//!   wallets moved at the merge's start); the model takes it.
//! - A rating of a merged principal: 5.7 lets one shrink and refuses a
//!   new or larger one with 0x210C; the model refuses every one as an
//!   inactive target, 0x100F.
//! - A REP rating of a wave: rule version 1 has no waves, and step 6
//!   refuses it with 0x010D (5.5); the model takes it.
//! - Check 5's ceiling: RATING_SET keeps a rater's `spent` within 2^59
//!   (5.5), so a merged `spent` stays below 2^63; the model
//!   allows 2^63 - 1.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use chain_exec::bindings;
use chain_exec::ratings::{cap, scan};
use chain_exec::tdh::{Actor, DayLists, TdhInputs, TdhLeaf};
use chain_exec::typed::{
    self, AddressBinding, BindingScan, Capability, Category, GrantBudget, MergeWork, Meta, Principal, RaterAt,
    RaterBudget, Rating, RatingAt, RatingReduce, RatingScan, RatingTotal, SessionKey, TdhDay,
};
use chain_exec::{tx, Block, Env, ExecError, Fail, Params, TxOutcome};
use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateScan, StateView};
use chain_state::{Overlay, State};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{hex, unhex, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_SIGNER};
use chain_tx::ops::{Op, RatingSet};
use chain_tx::rules::Rules;
use serde_json::{json, Value as Json};

const NETWORK: B32 = [0x65; 32];

fn s(v: &Json) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(s(v)).unwrap()
}

fn b32(v: &Json) -> B32 {
    bytes(v).try_into().unwrap()
}

fn b32_or_zero(v: &Json) -> B32 {
    if v.is_null() {
        ZERO32
    } else {
        b32(v)
    }
}

fn addr(v: &Json) -> [u8; 20] {
    bytes(v).try_into().unwrap()
}

fn u64_of(v: &Json) -> u64 {
    v.as_u64().unwrap_or_else(|| s(v).parse().unwrap())
}

fn u128_of(v: &Json) -> u128 {
    v.as_u64().map(u128::from).unwrap_or_else(|| s(v).parse().unwrap())
}

fn i128_of(v: &Json) -> i128 {
    v.as_i64().map(i128::from).unwrap_or_else(|| s(v).parse().unwrap())
}

fn list<'a>(v: &'a Json, name: &str) -> Vec<&'a Json> {
    v.get(name).and_then(Json::as_array).map(|a| a.iter().collect()).unwrap_or_default()
}

/// The day's lists, answered whatever the root.
struct Day {
    leaves: RefCell<Vec<TdhLeaf>>,
}

impl TdhInputs for Day {
    fn leaf(&self, _: &DayLists, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        Ok(self.leaves.borrow().iter().find(|l| l.wallet == *a).copied())
    }

    fn cluster(&self, _: &DayLists, cid: &B32) -> Result<Vec<TdhLeaf>, ExecError> {
        Ok(self.leaves.borrow().iter().filter(|l| l.cid == *cid).copied().collect())
    }

    fn change(&self, _: &DayLists, _: u32) -> Result<[u8; 20], ExecError> {
        Err(ExecError::Input("no change list"))
    }

    fn paired(&self, _: &DayLists, _: &[u8; 20], _: &[u8; 20]) -> Result<bool, ExecError> {
        Err(ExecError::Input("no pair list"))
    }

    fn actor(&self, _: &DayLists, _: &[u8; 20]) -> Result<Option<Actor>, ExecError> {
        Err(ExecError::Input("no actor list"))
    }

    fn leaf_under(&self, _: u32, _: &B32, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        Ok(self.leaves.borrow().iter().find(|l| l.wallet == *a).copied())
    }
}

struct Run {
    state: State,
    day: Day,
    time: u64,
    /// The principals the model has as merged.
    merged: BTreeSet<B32>,
    /// The last executed RATING_SET's opWork (5.4): its `ruUsed` less
    /// sigWork and the new state bytes it wrote.
    op_work: Option<u64>,
}

impl Run {
    fn put<R: typed::Record>(&mut self, k: &[u8], v: &R) {
        typed::put(&mut self.state, k, v).unwrap();
    }

    fn new(pre: &Json) -> Run {
        let meta = &pre["Meta"];
        let n = u64_of(&meta["tdhCycleCurrent"]) as u32;
        let mut leaves = vec![];
        let ident: BTreeMap<B32, u64> = list(pre, "TdhIdentity")
            .iter()
            .filter(|r| u64_of(&r["cycleDay"]) as u32 == n)
            .map(|r| (b32(&r["cid"]), u64_of(&r["identityTDH"])))
            .collect();
        let wallets: Vec<&Json> =
            list(pre, "TdhWallet").into_iter().filter(|r| u64_of(&r["cycleDay"]) as u32 == n).collect();
        for w in &wallets {
            let cid = b32(&w["cid"]);
            let count = wallets.iter().filter(|x| b32(&x["cid"]) == cid).count();
            leaves.push(TdhLeaf {
                wallet: addr(&w["address"]),
                cid,
                identity_tdh: ident.get(&cid).copied().unwrap_or(0),
                wallet_tdh: u64_of(&w["walletTDH"]),
                // draft C: the model gives each leaf's walletCount; above 16
                // the leaf reads as a cluster of its own (5.2).
                wallet_count: {
                    let given = u64_of(&w["walletCount"]) as usize;
                    assert!(given >= count, "a cluster's walletCount below the wallets it lists");
                    given.min(255) as u8
                },
            });
        }
        let mut r = Run {
            state: State::new(),
            day: Day { leaves: RefCell::new(leaves) },
            time: u64_of(&meta["timeMs"]),
            merged: BTreeSet::new(),
            op_work: None,
        };
        r.put(&keys::meta(), &Meta { tdh_cycle_current: n });
        if n != 0 {
            r.put(&keys::tdh_day(n), &TdhDay { wallet_count: 1, ..TdhDay::default() });
        }
        for p in list(pre, "Principal") {
            let id = b32(&p["principal"]);
            // draft D: the chain's statuses, MERGING and MERGED with their
            // `mergedInto`.
            let (status, into) = match u64_of(&p["status"]) {
                1 => (Principal::ACTIVE, ZERO32),
                2 => (Principal::HELD, ZERO32),
                3 => (Principal::MERGING, b32_or_zero(&p["mergedInto"])),
                4 => {
                    r.merged.insert(id);
                    (Principal::MERGED, b32_or_zero(&p["mergedInto"]))
                }
                other => panic!("a principal status the replay doesn't know: {other}"),
            };
            let kind = p.get("kind").map_or(Principal::PERSON, |k| u64_of(k) as u8);
            // draft C: a principal's mergedFrom.
            let merged_from =
                p.get("mergedFrom").and_then(Json::as_array).map_or(vec![], |l| l.iter().map(b32).collect());
            r.put(
                &keys::principal(&id),
                &Principal { kind, status, merged_into: into, merged_from, ..Principal::default() },
            );
        }
        // draft C: a merge under way, MERGE_WORK's record.
        for m in list(pre, "MergeWork") {
            let mw = MergeWork {
                from: b32(&m["from"]),
                into: b32(&m["into"]),
                day: u64_of(&m["day"]) as u32,
                stage: u64_of(&m["stage"]) as u8,
                matter: u64_of(&m["matter"]) as u8,
                next: u64_of(&m["next"]),
            };
            r.put(&keys::merge_work(), &mw);
        }
        for b in list(pre, "AddressBinding") {
            let (a, p) = (addr(&b["address"]), b32(&b["principalId"]));
            if !records::exists(&r.state, &keys::principal(&p)).unwrap() {
                r.put(&keys::principal(&p), &Principal { kind: 1, status: 1, ..Principal::default() });
            }
            let cid = r.day.leaves.borrow().iter().find(|l| l.wallet == a).map_or(ZERO32, |l| l.cid);
            bindings::bind(&mut r.state, &p, &a, AddressBinding::CLUSTER, cid, 0, 1, &chain_tx::ids::asset_fake6529())
                .unwrap();
        }
        // draft C: a principal's wallet count as the model gives it, for
        // wallets it binds with no AddressBinding record in the case.
        for p in list(pre, "Principal") {
            if let Some(n) = p.get("wallets") {
                let k = keys::principal(&b32(&p["principal"]));
                let pr = typed::get::<Principal, _>(&r.state, &k).unwrap();
                r.put(&k, &Principal { wallets: u64_of(n) as u8, ..pr });
            }
        }
        for k in list(pre, "SessionKey") {
            let sk = SessionKey {
                key_type: u64_of(&k["keyType"]) as u8,
                grant_id: b32(&k["grantId"]),
                status: u64_of(&k["status"]) as u8,
                ..SessionKey::default()
            };
            r.put(&keys::session_key(&b32(&k["principal"]), &b32(&k["keyId"])), &sk);
        }
        for g in list(pre, "Capability") {
            let c = Capability {
                version: 1,
                grantor: b32(&g["grantor"]),
                grantee_kind: u64_of(&g["granteeKind"]) as u8,
                grantee: b32(&g["grantee"]),
                ops: g["ops"].as_array().unwrap().iter().map(|o| u64_of(o) as u16).collect(),
                budgets: g["budgets"].as_array().unwrap().iter().map(budget_of).collect(),
                expires_at: u64::MAX,
                accept_mode: 1,
                status: u64_of(&g["status"]) as u8,
                ..Capability::default()
            };
            r.put(&keys::capability(&b32(&g["grantId"])), &c);
        }
        for c in list(pre, "Category") {
            let cat = Category { name: s(&c["name"]).to_string(), created_height: u64_of(&c["createdHeight"]) };
            r.put(&keys::category(&b32(&c["categoryId"])), &cat);
        }
        let mut held: BTreeMap<(B32, u8), BTreeSet<u32>> = BTreeMap::new();
        for x in list(pre, "Rating") {
            let (rater, matter, tk, target, cat) = (
                b32(&x["rater"]),
                u64_of(&x["matter"]) as u8,
                u64_of(&x["targetKind"]) as u8,
                b32(&x["target"]),
                b32(&x["category"]),
            );
            let index = u64_of(&x["index"]) as u32;
            let rating = Rating {
                value: i128_of(&x["value"]) as i64,
                updated_height: u64_of(&x["updatedHeight"]),
                via_grant: b32_or_zero(&x["viaGrant"]),
                index,
            };
            r.put(&keys::rating(&rater, matter, tk, &target, &cat), &rating);
            r.put(&keys::rating_at(&rater, matter, index), &RatingAt { target_kind: tk, target, category: cat });
            records::write(&mut r.state, &keys::rating_by_target(tk, &target, matter, &cat, &rater), vec![]).unwrap();
            held.entry((rater, matter)).or_default().insert(index);
        }
        for b in list(pre, "RaterBudget") {
            let (rater, matter) = (b32(&b["rater"]), u64_of(&b["matter"]) as u8);
            let rb = RaterBudget {
                spent: u64_of(&b["spent"]),
                count: u64_of(&b["count"]) as u32,
                rater_index: u64_of(&b["raterIndex"]) as u32,
            };
            r.put(&keys::rater_budget(&rater, matter), &rb);
            r.put(&keys::rater_at(matter, rb.rater_index), &RaterAt { rater });
            // A placeholder at each index no rating holds.
            let real = held.get(&(rater, matter)).cloned().unwrap_or_default();
            for i in (0..rb.count).filter(|i| !real.contains(i)) {
                let mut category = ZERO32;
                category[28..].copy_from_slice(&i.to_be_bytes());
                r.put(&keys::rating_at(&rater, matter, i), &RatingAt { target_kind: 0, target: ZERO32, category });
            }
        }
        for t in list(pre, "RatingTotal") {
            let k = keys::rating_total(
                u64_of(&t["targetKind"]) as u8,
                &b32(&t["target"]),
                u64_of(&t["matter"]) as u8,
                &b32(&t["category"]),
            );
            r.put(&k, &RatingTotal { sum: i128_of(&t["sum"]), raters: u64_of(&t["raters"]) });
        }
        // With no RatingScan in `pre`, the rater lists are as long as the
        // budgets that name them.
        if list(pre, "RatingScan").is_empty() {
            let len = |m: u64| {
                list(pre, "RaterBudget")
                    .iter()
                    .filter(|b| u64_of(&b["matter"]) == m)
                    .map(|b| u64_of(&b["raterIndex"]) as u32 + 1)
                    .max()
                    .unwrap_or(0)
            };
            r.put(&keys::rating_scan(), &RatingScan { raters1: len(1), raters2: len(2), ..RatingScan::default() });
        }
        for x in list(pre, "RatingScan") {
            let sc = RatingScan {
                raters1: u64_of(&x["raters1"]) as u32,
                raters2: u64_of(&x["raters2"]) as u32,
                scan_day: u64_of(&x["scanDay"]) as u32,
                scan_matter: u64_of(&x["scanMatter"]) as u8,
                scan_next: u64_of(&x["scanNext"]) as u32,
                finished_day: u64_of(&x["finishedDay"]) as u32,
            };
            r.put(&keys::rating_scan(), &sc);
        }
        for x in list(pre, "RatingReduce") {
            let red = RatingReduce {
                rater: b32(&x["rater"]),
                matter: u64_of(&x["matter"]) as u8,
                next: u64_of(&x["next"]) as u32,
                num: u64_of(&x["num"]),
                den: u64_of(&x["den"]),
            };
            r.put(&keys::rating_reduce(), &red);
        }
        for x in list(pre, "BindingScan") {
            r.put(
                &keys::binding_scan(),
                &BindingScan { finished_day: u64_of(&x["finishedDay"]) as u32, ..BindingScan::default() },
            );
        }
        r
    }

    /// A RATING_SET from its signed form: its receipt.
    /// One RATING_SET: its receipt. With `fail`, the handler fails with
    /// that code instead of running, so only the envelope is written.
    fn tx(&mut self, op: &Json, height: u64) -> Json {
        self.tx_as(op, height, None)
    }

    fn tx_as(&mut self, op: &Json, height: u64, fail: Option<u16>) -> Json {
        self.op_work = None;
        let receipt = |status: &str, code: u16, detail: u32| json!({"status": status, "code": code, "detail": detail, "feeCharged": "0"});
        let (hd, b) = (&op["header"], &op["body"]);
        assert_eq!(b["type"], "RATING_SET");
        let body = RatingSet {
            matter: u64_of(&b["matter"]) as u8,
            target_kind: u64_of(&b["targetKind"]) as u8,
            target: b32(&b["target"]),
            category: b32(&b["category"]),
            category_name: s(&b["categoryName"]).to_string(),
            value: i128_of(&b["value"]) as i64,
            prior_version: u64_of(&b["priorVersion"]),
        };
        let key_type = u64_of(&hd["keyType"]) as u8;
        let h = TxHeader {
            rule_version: 1,
            principal: b32(&hd["principal"]),
            key_type,
            key_id: b32(&hd["keyId"]),
            auth_ref: b32(&hd["authRef"]),
            nonce_lane: u64_of(&hd["nonceLane"]) as u32,
            nonce: u64_of(&hd["nonce"]),
            not_before: self.time,
            expires_at: self.time + 1,
            fee_mode: u64_of(&hd["feeMode"]) as u8,
            max_fee: s(&hd["maxFee"]).parse().unwrap(),
            max_work: 1_000_000,
            tip_per_ru: s(&hd["tipPerRU"]).parse().unwrap(),
            ..TxHeader::default()
        };
        let sig = if key_type == 2 { vec![1; 64] } else { [&[0u8; 31][..], &[1], &[0; 31], &[1], &[27]].concat() };
        let op = Op::RatingSet(body);
        let t = SignedTx {
            network_id: NETWORK,
            header: h,
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: vec![SigEntry { role: ROLE_SIGNER, key_type, sig, proof: vec![] }],
        };
        let Ok(wire) = t.encode() else { return receipt("inadmissible", chain_tx::codes::FIELD_BOUND, 0) };
        let a = match chain_tx::admit(&wire, &Rules::with_later_ops(NETWORK)) {
            Ok(a) => a,
            Err(r) => return receipt("inadmissible", r.code, r.detail),
        };
        let params = Params::new(chain_tx::rules::Rules::with_later_ops(NETWORK));
        let env = Env {
            block: Block { height, time_ms: self.time },
            params: &params,
            tdh: &self.day,
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
        };
        let out = match fail {
            None => tx::execute(&self.state, &env, &a),
            Some(code) => {
                let work = chain_exec::work::base_op_work_in(a.op.code(), &params.rules).unwrap();
                tx::execute_with(&self.state, &env, &a, work, |_, _| {
                    Err(Fail::Rule(chain_tx::codes::Reject::new(code)))
                })
            }
        };
        match out {
            Ok(TxOutcome::Inadmissible(r)) => receipt("inadmissible", r.code, r.detail),
            Ok(TxOutcome::Executed(e)) => {
                let sig = chain_exec::work::signatures_work(&a.tx.signatures).unwrap();
                let bytes = chain_exec::work::new_state_bytes(&self.state, &e.diff).unwrap();
                self.op_work = Some(e.ru_used - sig - u64::from(params.state_ru_per_byte) * bytes);
                self.state.apply(&e.diff).unwrap();
                receipt(if e.code == 0 { "ok" } else { "failed" }, e.code, e.detail)
            }
            // A block that stops is no receipt: the case differs.
            Err(e) => json!({"stops": e.to_string()}),
        }
    }

    /// Whether a RATING_SET would take its rater's spent past check 5's
    /// ceiling, 2^59.
    fn past_ceiling(&self, op: &Json) -> bool {
        let (hd, b) = (&op["header"], &op["body"]);
        let rater = b32(&hd["principal"]);
        let matter = u64_of(&b["matter"]) as u8;
        let spent = typed::get::<RaterBudget, _>(&self.state, &keys::rater_budget(&rater, matter)).unwrap().spent;
        u128::from(spent) + i128_of(&b["value"]).unsigned_abs() > chain_exec::handlers::rating::SPENT_MAX
    }

    /// A block's share of the scan: the RU it used.
    fn scan(&mut self, budget: u64) -> u64 {
        let day = typed::get::<Meta, _>(&self.state, &keys::meta()).unwrap().tdh_cycle_current;
        let inputs = &self.day;
        let mut cap_of = |v: &dyn StateView, p: &B32| cap::cap(v, inputs, p);
        let mut o = Overlay::new(&self.state);
        let used = scan::step(&mut o, day, budget, &mut cap_of).unwrap();
        let d = o.into_diff();
        self.state.apply(&d).unwrap();
        used
    }

    fn family(&self, id: u16) -> Vec<Vec<u8>> {
        self.state.range(&id.to_be_bytes(), None, usize::MAX).unwrap().into_iter().map(|(k, _)| k).collect()
    }

    /// A family as the model writes it.
    fn records(&self, name: &str) -> BTreeSet<String> {
        let b = |k: &[u8], at: usize| -> B32 { k[at..at + 32].try_into().unwrap() };
        let out: Vec<Json> = match name {
            "Rating" => self
                .family(keys::family::RATING)
                .iter()
                .map(|k| {
                    let x = typed::get::<Rating, _>(&self.state, k).unwrap();
                    json!({"rater": hex(&b(k, 2)), "matter": k[34], "targetKind": k[35], "target": hex(&b(k, 36)),
                           "category": hex(&b(k, 68)), "value": x.value.to_string(),
                           "updatedHeight": x.updated_height.to_string(),
                           "viaGrant": if x.via_grant == ZERO32 { Json::Null } else { json!(hex(&x.via_grant)) },
                           "index": x.index})
                })
                .collect(),
            "RaterBudget" => self
                .family(keys::family::RATER_BUDGET)
                .iter()
                .map(|k| {
                    let x = typed::get::<RaterBudget, _>(&self.state, k).unwrap();
                    json!({"rater": hex(&b(k, 2)), "matter": k[34], "spent": x.spent.to_string(), "count": x.count,
                           "raterIndex": x.rater_index})
                })
                .collect(),
            "RatingTotal" => self
                .family(keys::family::RATING_TOTAL)
                .iter()
                .map(|k| {
                    let x = typed::get::<RatingTotal, _>(&self.state, k).unwrap();
                    json!({"targetKind": k[2], "target": hex(&b(k, 3)), "matter": k[35], "category": hex(&b(k, 36)),
                           "sum": x.sum.to_string(), "raters": x.raters.to_string()})
                })
                .collect(),
            "Category" => self
                .family(keys::family::CATEGORY)
                .iter()
                .map(|k| {
                    let x = typed::get::<Category, _>(&self.state, k).unwrap();
                    json!({"categoryId": hex(&b(k, 2)), "name": x.name, "createdHeight": x.created_height.to_string()})
                })
                .collect(),
            "Capability" => self
                .family(keys::family::CAPABILITY)
                .iter()
                .map(|k| {
                    let x = typed::get::<Capability, _>(&self.state, k).unwrap();
                    json!({"grantId": hex(&b(k, 2)), "grantor": hex(&x.grantor), "granteeKind": x.grantee_kind,
                           "grantee": hex(&x.grantee), "ops": x.ops, "status": x.status,
                           "budgets": x.budgets.iter().map(|g| json!({"kind": g.kind, "assetId": hex(&g.asset_id),
                               "limit": g.limit.to_string(), "spent": g.spent.to_string()})).collect::<Vec<_>>()})
                })
                .collect(),
            "Principal" => self
                .family(keys::family::PRINCIPAL)
                .iter()
                .map(|k| {
                    let p = typed::get::<Principal, _>(&self.state, k).unwrap();
                    let into = (p.merged_into != ZERO32).then(|| hex(&p.merged_into));
                    let mut r = json!({"principal": hex(&b(k, 2)), "kind": p.kind, "status": p.status,
                                       "mergedInto": into, "wallets": p.wallets});
                    if !p.merged_from.is_empty() {
                        r["mergedFrom"] = json!(p.merged_from.iter().map(|x| hex(x)).collect::<Vec<_>>());
                    }
                    r
                })
                .collect(),
            "MergeWork" => self
                .family(keys::family::MERGE_WORK)
                .iter()
                .map(|k| {
                    let m = typed::get::<MergeWork, _>(&self.state, k).unwrap();
                    json!({"from": hex(&m.from), "into": hex(&m.into), "day": m.day, "stage": m.stage,
                           "matter": m.matter, "next": m.next})
                })
                .collect(),
            "RatingScan" => self
                .family(keys::family::RATING_SCAN)
                .iter()
                .map(|k| {
                    let x = typed::get::<RatingScan, _>(&self.state, k).unwrap();
                    json!({"raters1": x.raters1, "raters2": x.raters2, "scanDay": x.scan_day, "scanMatter": x.scan_matter,
                           "scanNext": x.scan_next, "finishedDay": x.finished_day})
                })
                .collect(),
            "RatingReduce" => self
                .family(keys::family::RATING_REDUCE)
                .iter()
                .map(|k| {
                    let x = typed::get::<RatingReduce, _>(&self.state, k).unwrap();
                    json!({"rater": hex(&x.rater), "matter": x.matter, "next": x.next, "num": x.num.to_string(),
                           "den": x.den.to_string()})
                })
                .collect(),
            other => panic!("a family the replay doesn't read: {other}"),
        };
        out.iter().map(|r| r.to_string()).collect()
    }
}

fn budget_of(g: &Json) -> GrantBudget {
    GrantBudget {
        kind: u64_of(&g["kind"]) as u8,
        asset_id: b32(&g["assetId"]),
        limit: u128_of(&g["limit"]),
        spent: u128_of(&g["spent"]),
    }
}

/// The model's records of a family, as this replay writes them.
fn theirs(v: &Json) -> BTreeSet<String> {
    v.as_array().unwrap().iter().map(|r| r.to_string()).collect()
}

const MERGED_TARGET: &str = "a rating of a merged principal: 0x210C or a shrink (CHAIN-SPEC 5.7), the model's 0x100F";
const MERGED_RATER: &str = "a merged principal signs: 0x210C at step 9 (CHAIN-SPEC 5.7), the model takes it";
const WAVE_TARGET: &str =
    "a REP rating of a wave: step 6 refuses it under rule version 1, 0x010D (CHAIN-SPEC 5.5), the model takes it";
const SPENT_CEILING: &str =
    "check 5's ceiling: a rater's spent stays within 2^59 (CHAIN-SPEC 5.5), the model's 2^63 - 1";

/// What a case came to.
#[derive(Debug)]
enum Verdict {
    /// Every receipt, the scan's RU and every family agree.
    Same,
    /// A transaction reached a known difference, its receipt set to the
    /// model's outcome, and the rest of the case agrees.
    Aligned(&'static str),
    /// The model took a transaction this crate refuses at a known
    /// difference: the case is not compared past it.
    Diverged(&'static str),
    /// Anything else.
    Differs(Vec<String>),
}

/// One case's verdict.
fn run_case(case: &Json) -> Verdict {
    let id = s(&case["id"]);
    let mut run = Run::new(&case["pre"]);
    // The known difference a transaction reaches, judged before the ops.
    let reaches = |o: &Json| -> Option<&'static str> {
        if run.merged.contains(&b32(&o["header"]["principal"])) {
            Some(MERGED_RATER)
        } else if o["body"]["targetKind"] == 2 && o["body"]["matter"] == 1 {
            Some(WAVE_TARGET)
        } else {
            run.merged.contains(&b32(&o["body"]["target"])).then_some(MERGED_TARGET)
        }
    };
    let ops = case["ops"].as_array().unwrap();
    let kinds: Vec<Option<&'static str>> =
        ops.iter().map(|o| if o["op"] == "tx" { reaches(o) } else { None }).collect();
    let want: Vec<Json> = case["receipts"].as_array().unwrap().to_vec();
    let theirs_at = |i: usize| want.iter().find(|r| u64_of(&r["txIndex"]) as usize == i).cloned();
    let mut diffs = vec![];
    let (mut receipts, mut work, mut set_work, mut merge_work) = (vec![], vec![], vec![], vec![]);
    let (mut aligned, mut diverged) = (None, None);
    for (i, op) in ops.iter().enumerate() {
        let height = op.get("block").and_then(|b| b.get("height")).map_or(1, u64_of);
        match (s(&op["op"]), op["body"]["type"].as_str()) {
            ("tx", _) => {
                let before = run.state.copy_full();
                let mut r = run.tx(op, height);
                r["txIndex"] = json!(i);
                if let Some(w) = run.op_work {
                    set_work.push(json!({"txIndex": i, "opWork": w}));
                }
                // The model gives a receipt's detail where its handler
                // fails: compared where it does.
                if theirs_at(i).is_some_and(|t| t.get("detail").is_none()) {
                    r.as_object_mut().unwrap().remove("detail");
                }
                // Check 5's ceiling of 2^59: the model takes a rating
                // this crate refuses, so the case diverges.
                if let (None, Some(t), None) = (kinds[i], theirs_at(i), diverged) {
                    if r["code"] == chain_tx::codes::OVER_RATING_BUDGET && t["status"] == "ok" && run.past_ceiling(op) {
                        diverged = Some(SPENT_CEILING);
                    }
                }
                // A known difference: set the transaction to the model's
                // outcome where this crate can write it.
                if let (Some(k), Some(t), None) = (kinds[i], theirs_at(i), diverged) {
                    if r != t {
                        match (t["status"].as_str(), r["status"].as_str()) {
                            (Some("inadmissible"), _) => {
                                run.state = before;
                                aligned = Some(k);
                                r = t;
                            }
                            (Some("failed"), Some("ok" | "failed")) => {
                                run.state = before;
                                run.tx_as(op, height, Some(u64_of(&t["code"]) as u16));
                                aligned = Some(k);
                                r = t;
                            }
                            _ => diverged = Some(k),
                        }
                    }
                }
                receipts.push(r);
            }
            // draft C: one unit or free step of MERGE_WORK (5.7), its RU,
            // or that it waits for a reduction.
            ("system", Some("MERGE_WORK")) => {
                let mw = typed::get::<MergeWork, _>(&run.state, &keys::merge_work()).unwrap();
                assert_eq!(
                    (u64::from(mw.stage), mw.from),
                    (u64_of(&op["body"]["stage"]), b32(&op["body"]["from"])),
                    "{id}"
                );
                let height = op.get("block").and_then(|b| b.get("height")).map_or(1, u64_of);
                let mut o = Overlay::new(&run.state);
                let cooldown = Params::with_later_ops().handle_cooldown_ms;
                let got = bindings::merge::unit(
                    &mut o,
                    mw,
                    run.time,
                    height,
                    cooldown,
                    &chain_tx::ids::asset_fake6529(),
                    false,
                )
                .unwrap();
                let d = o.into_diff();
                run.state.apply(&d).unwrap();
                merge_work.push(match got {
                    Some((ru, _)) => json!({"txIndex": i, "used": ru.to_string()}),
                    None => json!({"txIndex": i, "waits": true}),
                });
            }
            ("system", Some("RATING_SCAN")) => {
                let used = run.scan(u64_of(&op["body"]["budget"]));
                work.push(json!({"txIndex": i, "used": used.to_string()}));
            }
            other => panic!("{id}: an op the replay doesn't run: {other:?}"),
        }
    }
    if receipts != want {
        diffs.push(format!("receipts: mine {}, theirs {}", json!(receipts), json!(want)));
    }
    // draft A: each executed RATING_SET's opWork, to the failure for one
    // that fails.
    if let Some(w) = case.get("expect").and_then(|e| e.get("ratingSetWork")) {
        if json!(set_work) != *w {
            diffs.push(format!("ratingSetWork: mine {}, theirs {w}", json!(set_work)));
        }
    }
    if let Some(w) = case.get("expect").and_then(|e| e.get("mergeWork")) {
        if json!(merge_work) != *w {
            diffs.push(format!("mergeWork: mine {}, theirs {w}", json!(merge_work)));
        }
    }
    if let Some(w) = case.get("expect").and_then(|e| e.get("scanWork")) {
        if json!(work) != *w {
            diffs.push(format!("scanWork: mine {}, theirs {w}", json!(work)));
        }
    }
    for (name, records) in case["post"].as_object().unwrap() {
        let (mine, them) = (run.records(name), theirs(records));
        if mine != them {
            let only = |a: &BTreeSet<String>, b: &BTreeSet<String>| a.difference(b).cloned().collect::<Vec<_>>();
            diffs.push(format!("{name}: mine only {:?}, theirs only {:?}", only(&mine, &them), only(&them, &mine)));
        }
    }
    match (diverged, aligned, diffs.is_empty()) {
        (Some(k), _, _) => Verdict::Diverged(k),
        (None, Some(k), true) => Verdict::Aligned(k),
        (None, None, true) => Verdict::Same,
        (None, _, false) => Verdict::Differs(diffs),
    }
}

/// A file's cases: how many agree whole, and by known difference the ones
/// aligned at it (compared whole past it) and the ones that diverge.
type Tally = (usize, BTreeMap<&'static str, usize>, BTreeMap<&'static str, usize>);

fn replay(file: &str, kind: &str) -> Tally {
    let path = format!("{}/vectors/lean/{file}", env!("CARGO_MANIFEST_DIR"));
    let v: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!((v["format"].as_str(), v["ruleVersion"].as_u64()), (Some("6529-ledger-vectors/1"), Some(1)));
    let (mut compared, mut aligned, mut diverged) = (0, BTreeMap::new(), BTreeMap::new());
    let mut unexplained = vec![];
    for case in v["cases"].as_array().unwrap() {
        let id = s(&case["id"]).to_string();
        assert_eq!(case["kind"], kind, "{id}");
        match run_case(case) {
            Verdict::Same => compared += 1,
            Verdict::Aligned(k) => *aligned.entry(k).or_insert(0) += 1,
            Verdict::Diverged(k) => *diverged.entry(k).or_insert(0) += 1,
            Verdict::Differs(diffs) => unexplained.extend(diffs.into_iter().map(|d| format!("{id}: {d}"))),
        }
    }
    assert!(unexplained.is_empty(), "{} differences:\n{}", unexplained.len(), unexplained.join("\n"));
    eprintln!("{file}: {compared} agree whole; aligned at a known difference {aligned:?}; diverged {diverged:?}");
    (compared, aligned, diverged)
}

#[test]
fn the_lean_rating_cases() {
    let (compared, aligned, diverged) = replay("rating.json", "rating");
    let n = |m: &BTreeMap<&str, usize>, k| m.get(k).copied().unwrap_or(0);
    assert_eq!(compared, 174);
    assert_eq!(
        [WAVE_TARGET, MERGED_RATER, MERGED_TARGET, SPENT_CEILING].map(|k| (n(&aligned, k), n(&diverged, k))),
        RATING_KNOWN,
        "aligned {aligned:?}, diverged {diverged:?}"
    );
}

#[test]
fn the_lean_rating_scan_cases() {
    let (compared, aligned, diverged) = replay("ratingScan.json", "ratingScan");
    let n = |m: &BTreeMap<&str, usize>, k| m.get(k).copied().unwrap_or(0);
    assert_eq!(compared, 74);
    assert_eq!(
        [WAVE_TARGET, MERGED_RATER, MERGED_TARGET, SPENT_CEILING].map(|k| (n(&aligned, k), n(&diverged, k))),
        SCAN_KNOWN,
        "aligned {aligned:?}, diverged {diverged:?}"
    );
}

/// By known difference (a wave, a merged rater, a merged target, check
/// 5's ceiling): the cases aligned at it and compared whole past it, and
/// the ones that diverge. At draft A the model agrees on all four.
const RATING_KNOWN: [(usize, usize); 4] = [(0, 0), (0, 0), (0, 0), (0, 0)];
const SCAN_KNOWN: [(usize, usize); 4] = [(0, 0), (0, 0), (0, 0), (0, 0)];

#[test]
fn a_session_key_rating_needs_its_grant() {
    // The replay's signer for a session key: its own SessionKey and grant,
    // as `pre` gives them, not one the replay makes up. Without the grant
    // step 9 refuses it.
    let pre = json!({
        "Meta": {"timeMs": "1767225600000", "tdhCycleCurrent": 0},
        "Principal": [{"principal": hex(&[1; 32]), "status": 1, "mergedInto": null, "wallets": 0}],
        "SessionKey": [{"principal": hex(&[1; 32]), "keyId": hex(&[0x5a; 32]), "keyType": 2, "grantId": hex(&[9; 32]), "status": 1}],
    });
    let mut run = Run::new(&pre);
    let op = json!({
        "header": {"principal": hex(&[1; 32]), "keyType": 2, "keyId": hex(&[0x5a; 32]), "authRef": hex(&[9; 32]),
                   "nonceLane": 1, "nonce": "0", "feeMode": 3, "maxFee": "0", "tipPerRU": "0"},
        "body": {"type": "RATING_SET", "matter": 2, "targetKind": 1, "target": hex(&[2; 32]), "category": hex(&ZERO32),
                 "categoryName": "", "value": "5", "priorVersion": "0"},
    });
    let r = run.tx(&op, 1);
    assert_eq!(
        (r["status"].as_str(), r["code"].as_u64()),
        (Some("inadmissible"), Some(u64::from(chain_tx::codes::GRANT_INACTIVE)))
    );
}
