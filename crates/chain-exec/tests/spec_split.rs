//! CHAIN-SPEC 5.7's split rule (`vectors.json` section "5", `splitRule`),
//! as chain-tx pins the spec's vectors: every vector replayed from its
//! starting records, event by event.
//!
//! - A block runs the queue's KEEP_DUE items, the binding step, MERGE_WORK
//!   and, where the vector has it, the rating scan, each within what the
//!   steps before it left of the block's budget; then the day it applies,
//!   if any, from the lists it carries. Each step's RU, what it noted, the
//!   BindingScan after it and the app root are the vector's.
//! - A transaction runs step 9's signer resolution with 5.7's checks
//!   (`signer::resolve_signed`), then IDENTITY_KEEP's or IDENTITY_LEAVE's
//!   handler. Its verdict, its payer and the app root are the vector's. A
//!   KEEP or LEAVE with a tip (draft A, vector 27) passes those checks and
//!   then meets chain-tx's tip rule, `NO_TIP_OPS`: 0x0213, header field 15.
//!   One with a `maxWork` (draft B, vector 29) meets step 9's work bound,
//!   `tx::admission_bound`: below it, 0x1009; at it, the handler's RU,
//!   the envelope's 236 state bytes included, is the bound.
//! - At draft A an unbinding reduces an identity's policy (1.9): the
//!   events of vectors 25 and 26 check the record and, where they list
//!   them, step 9's verdicts on p's signers (`policy::check_signers`).
//! - The vector's other events are the reference's direct calls (a
//!   credit, a REP total, a rating lowered in place, the lag checks); each
//!   runs here the same way.
//! - After the last event, each principal's status, anchor, bound wallets,
//!   Hold, Keep and Left records, `mergedInto` and balance, and every
//!   binding are the vector's.
//!
//! The vectors' queue runs KEEP_DUE items alone and stops at any other
//! kind, as the reference's harness does, each in 4.4's order: the item
//! runs, then leaves the queue (vector 23's KEEP_DUE that waits a day
//! while the step lags queues itself again first).

mod common;

use std::collections::BTreeMap;

use chain_exec::bindings::{
    self, held, merge, step, Detail, KeepDue, MergeCheck, MergeLimit, MergeRead, MergeUnit, Moved, Note, Outcome,
};
use chain_exec::daily::{self, ApplyContext, TdhDailyApply};
use chain_exec::handlers::{self, Cx};
use chain_exec::meter::{Meter, Metered};
use chain_exec::ratings::{cap, scan, RatingKey};
use chain_exec::tdh::{self, Actor, HeldLists, Lists, TdhLeaf};
use chain_exec::typed::{self, Handle, Hold, Left, MergeWork, Principal, RaterBudget, RatingReduce, RatingScan};
use chain_exec::{money, policy, signer, tx as exec_tx, work, Block, Env, ExecError, Fail, Params};
use chain_state::keys::{self, HolderKind};
use chain_state::queue::{self, EXPIRY, KEEP_DUE};
use chain_state::state::{Diff, StateView, StateWrite};
use chain_state::{records, Overlay, Recorder, State};
use chain_tx::hash::{address_word, hex, keccak256, unhex, unhex32, B32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{code, BalanceTransfer, Op, ProfileReplace, RatingSet};
use serde_json::{json, Value as Json};

/// The activation day of the vectors' schedule (SC.ACTIVATION_DAY_V2).
const ACT: u32 = 20_769;
const APPLY_MS: u64 = 7_200_000;
/// The reference's fee reservation for a transaction.
const FEE_DUE: u128 = 1_000_000_000_000_000;

fn split() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let all: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    all["5"]["splitRule"].clone()
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn addr(v: &Json) -> [u8; 20] {
    bytes(v).try_into().unwrap()
}

fn u(v: &Json) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a number: {v}"))
}

/// One vector's world.
struct World {
    s: State,
    held: HeldLists,
    params: Params,
    names: BTreeMap<Vec<u8>, String>,
    principals: BTreeMap<String, B32>,
    wallets: BTreeMap<String, [u8; 20]>,
    /// Whether its blocks run the rating scan.
    scan: bool,
    /// The first day a block applied.
    first: Option<u32>,
    /// The time of the last block or transaction.
    now: u64,
    /// The last block's height.
    height: u64,
    /// The handle the last merge step 7 reserved.
    handle: Option<String>,
    /// The RU MERGE_WORK used in the last block.
    merge_ru: u64,
    /// Each block's RU by step, in order.
    rus: Vec<Json>,
}

impl World {
    fn new(v: &Json) -> World {
        let mut s = State::new();
        for r in v["initialRecords"].as_array().unwrap() {
            s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
        }
        assert_eq!(s.roots().0, b32(&v["initialAppStateRoot"]), "the starting records");
        let mut params = Params { activation_day: ACT, ..Params::with_later_ops() };
        for (rule, value) in v["rules"].as_object().unwrap() {
            match rule.as_str() {
                "maxWalletsPerIdentity" => params.rules.max_wallets_per_identity = u(value) as u8,
                "maxRatingsPerRater" => params.rules.max_ratings_per_rater = u(value) as u32,
                "keepWaitMs" => params.rules.keep_wait_ms = u(value),
                // Vector 45: step 6's bound on RATING_SET's value, which
                // this replay's direct handler calls don't run.
                "maxVoteAbs" => {}
                // Vector 29: the LEAVE bound is 630 bytes whatever
                // maxSharedMembers is, and no step these vectors run
                // reads it.
                "maxSharedMembers" => {}
                other => panic!("a rule value this replay doesn't set: {other}"),
            }
        }
        let mut names = BTreeMap::new();
        let mut wallets = BTreeMap::new();
        for (k, a) in v["wallets"].as_object().unwrap() {
            let w = addr(a);
            // Wallets sort as their letters, then vector 29's sixteen as
            // hex digits (vectors_split.W).
            let first = match "ABCDETX".find(k.as_str()) {
                Some(i) => 0x10 * (i as u8 + 1),
                None => 0x80 + "0123456789abcdef".find(k.as_str()).unwrap() as u8,
            };
            let want = [&[first][..], &keccak256(format!("P61 split wallet {k}").as_bytes())[..19]].concat();
            assert_eq!(w.to_vec(), want, "wallet {k}");
            names.insert(w.to_vec(), k.clone());
            wallets.insert(k.clone(), w);
        }
        let mut principals = BTreeMap::new();
        for (k, p) in v["principals"].as_object().unwrap() {
            let p = b32(p);
            assert_eq!(p, keccak256(format!("P61 split principal {k}").as_bytes()), "principal {k}");
            names.insert(p.to_vec(), k.clone());
            principals.insert(k.clone(), p);
        }
        // The merge vectors' other names.
        let mut name = |label: &str, n: &str| {
            names.insert(keccak256(label.as_bytes()).to_vec(), n.to_string());
        };
        name("P61 split target X", "X(target)");
        name("P61 split rater R", "R");
        name("P61 split category", "category");
        name("P61 split alias of q", "a1");
        name("P61 split grant of q", "grant");
        name("P61 split session key of q", "sessionKey");
        for i in 0..16 {
            name(&format!("P61 split target Y{i}"), &format!("Y{i}"));
            name(&format!("P61 split target V{i}"), &format!("V{i}"));
        }
        // Vector 37's.
        name("P61 split alias of p", "a0");
        name("P61 split revoked grant of q", "g1 (REVOKED)");
        name("P61 split ended grant of q", "g2 (deleted)");
        World {
            s,
            held: HeldLists::new(),
            params,
            names,
            principals,
            wallets,
            scan: false,
            first: None,
            now: 0,
            height: 0,
            handle: None,
            merge_ru: 0,
            rus: Vec::new(),
        }
    }

    fn nm(&self, b: &[u8]) -> Json {
        match self.names.get(b) {
            Some(n) => json!(n),
            None => json!(hex(b)),
        }
    }

    fn nms(&self, xs: &[[u8; 20]]) -> Json {
        json!(xs.iter().map(|x| self.nm(x)).collect::<Vec<_>>())
    }

    fn p(&self, name: &str) -> B32 {
        self.principals[name]
    }

    fn root(&self) -> B32 {
        self.s.roots().0
    }

    /// A note as the reference's notes print it.
    fn note_json(&self, n: &Note) -> Json {
        match n {
            Note::PassStart(d) => json!({"pass": d, "start": true}),
            Note::PassEnd(d) => json!({"pass": d, "end": true}),
            Note::Rule(r) => {
                let outcome = match r.outcome {
                    Outcome::Held => "held",
                    Outcome::StaysHeld => "stays held",
                    Outcome::Rule1 => "rule 1",
                    Outcome::Rule2a => "rule 2a",
                    Outcome::Rule2b => "rule 2b",
                };
                let mut j = json!({
                    "principal": self.nm(&r.principal), "day": r.day, "statusBefore": r.status_before,
                    "outcome": outcome, "seniors": self.nms(&r.seniors), "against": r.seniors.len(),
                    "proofs": r.proofs, "ru": r.ru,
                });
                if let Some(t) = &r.target {
                    j["target"] = self.nms(t);
                    j["unbound"] = self.nms(&r.unbound);
                    j["bound"] = self.nms(&r.bound);
                }
                if let Some((a, b)) = r.tests {
                    j["tests"] = json!({"a": a, "b": b});
                }
                match &r.merge {
                    None => {}
                    Some(MergeCheck::Skipped) => j["mergeCheck"] = json!({"skipped": "a merge is under way"}),
                    Some(MergeCheck::Read { read, found, left_deleted }) => {
                        let read: Vec<Json> = read
                            .iter()
                            .map(|(y, what)| match what {
                                MergeRead::Chosen => json!({"principal": self.nm(y), "chosen": true}),
                                MergeRead::NotActive => json!({"principal": self.nm(y), "passed": "not ACTIVE"}),
                                MergeRead::Marked => json!({"principal": self.nm(y), "passed": "marked"}),
                                MergeRead::OutsideSet => {
                                    json!({"principal": self.nm(y), "passed": "a wallet outside the set"})
                                }
                            })
                            .collect();
                        let mut mj = json!({"read": read});
                        if let Some(m) = found {
                            mj["into"] = self.nm(&m.into);
                            mj["from"] = self.nm(&m.from);
                            match m.refused {
                                Some(MergeLimit::Wallets) => mj["refused"] = json!("wallets"),
                                Some(MergeLimit::Aliases) => mj["refused"] = json!("aliases"),
                                None => {}
                            }
                        }
                        if !left_deleted.is_empty() {
                            mj["leftDeleted"] = self.nms(left_deleted);
                        }
                        j["mergeCheck"] = mj;
                    }
                }
                j
            }
            Note::KeepDue { principal, day, outcome } => {
                let counts = |c: &Vec<(Vec<[u8; 20]>, u64)>| {
                    json!(c.iter().map(|(m, n)| json!([self.nms(m), n])).collect::<Vec<_>>())
                };
                let p = self.nm(principal);
                match outcome {
                    KeepDue::Nothing => json!({"keepDue": p, "outcome": "nothing"}),
                    KeepDue::WaitsADay => json!({"keepDue": p, "outcome": "waits a day"}),
                    KeepDue::Kept { counts: c, target, unbound, bound } => json!({
                        "keepDue": p, "day": day, "counts": counts(c), "outcome": "kept",
                        "target": self.nms(target), "unbound": self.nms(unbound), "bound": self.nms(bound),
                    }),
                    KeepDue::Contested { counts: c } => {
                        json!({"keepDue": p, "day": day, "counts": counts(c), "outcome": "contested"})
                    }
                    KeepDue::NoneQualifies { counts: c } => {
                        json!({"keepDue": p, "day": day, "counts": counts(c), "outcome": "no cluster qualifies"})
                    }
                    KeepDue::PolicyNotMet { counts: c, target } => json!({
                        "keepDue": p, "day": day, "counts": counts(c), "target": self.nms(target),
                        "policy": "its POLICY rule is not met", "outcome": "the round ends, p stays HELD",
                    }),
                }
            }
            Note::Merge(m) => match m {
                MergeUnit::Balance(a) => json!({"stage": 2, "moved": u64::try_from(*a).unwrap()}),
                MergeUnit::Grant { grant, revoked: false } => json!({"stage": 3, "grant": self.nm(grant)}),
                MergeUnit::Grant { grant, revoked: true } => json!({"stage": 3, "revoked": self.nm(grant)}),
                MergeUnit::Routes => json!({"stage": 3, "routes": "deleted", "policy": "deleted"}),
                MergeUnit::Rating { matter, what } => {
                    let w = match what {
                        Moved::Deleted => "deleted",
                        Moved::Moved => "moved",
                        Moved::Added => "added",
                    };
                    json!({"stage": 4, "matter": matter, "rating": w})
                }
                MergeUnit::OwnRating { matter, index, deleted: Some(t) } => {
                    json!({"stage": 5, "matter": matter, "index": index, "deleted": self.nm(t)})
                }
                MergeUnit::OwnRating { matter, index, deleted: None } => {
                    json!({"stage": 5, "matter": matter, "index": index})
                }
                MergeUnit::EmptyWalk { matter } => {
                    json!({"stage": 5, "matter": matter, "walk": "p has no rating: moves on, free"})
                }
                MergeUnit::MergedFrom(a) => {
                    json!({"stage": 5, "mergedFrom": a.iter().map(|x| self.nm(x)).collect::<Vec<_>>()})
                }
                MergeUnit::PtdhGrant { index, ended } => json!({"stage": 3, "ptdhGrantAt": index, "ended": ended}),
                MergeUnit::Statement { slot, deleted } => json!({"stage": 7, "slot": slot, "deleted": deleted}),
                MergeUnit::Handle(h) => json!({"stage": 7, "handle": h}),
                MergeUnit::Closed { aliases } => json!({"stage": 8, "aliasesRewritten": aliases}),
            },
            Note::MergeWaits => json!({"merge": "waits for a reduction"}),
        }
    }

    fn scan_json(&self) -> Json {
        let b = typed::get::<typed::BindingScan, _>(&self.s, &keys::binding_scan()).unwrap();
        json!({
            "scanDay": b.scan_day, "phase": b.phase, "next": b.next, "finishedDay": b.finished_day,
            "walletRoot": hex(&b.wallet_root), "walletCount": b.wallet_count,
            "changesRoot": hex(&b.changes_root), "changesCount": b.changes_count,
            "pairsRoot": hex(&b.pairs_root), "pairsCount": b.pairs_count,
            "actorsRoot": hex(&b.actors_root), "actorsCount": b.actors_count,
        })
    }

    /// The queue's KEEP_DUE items due at `now`, in 4.4's order: each runs,
    /// then leaves the queue. The first always runs; another only within
    /// `budget`. Stops at an item of another kind.
    fn queue(&mut self, height: u64, now: u64, budget: u64, notes: &mut Vec<Json>) -> u64 {
        let (mut used, mut ran) = (0u64, false);
        let cost = held::keep_due_work();
        loop {
            let h = queue::head(&self.s, EXPIRY).unwrap();
            // Peek without moving the head, as the reference's harness does.
            let (mut b, mut seq) = (h.bucket, h.seq);
            let mut found = None;
            while h.pending > 0 && (b + 1) * 86_400_000 <= now {
                if seq < queue::bucket_count(&self.s, EXPIRY, b).unwrap() {
                    found = Some(queue::item(&self.s, EXPIRY, b, seq).unwrap());
                    break;
                }
                b += 1;
                seq = 0;
            }
            let Some(it) = found else { break };
            if it.kind != KEEP_DUE {
                notes.push(json!({"queue": format!("stops at 0x{:04X}, outside 5.7", it.kind)}));
                break;
            }
            if ran && used + cost > budget {
                break;
            }
            let (bucket, sq, item) = queue::next_due(&mut self.s, EXPIRY, now).unwrap().unwrap();
            assert_eq!(item, it);
            used += cost;
            ran = true;
            let mut out = Vec::new();
            let env = Env {
                block: Block { height, time_ms: now },
                params: &self.params,
                tdh: &self.held,
                entry_ordinal: &chain_exec::EntryOrdinal::new(),
            };
            let mut o = Overlay::new(&self.s);
            // 4.4: the item runs, then leaves the queue.
            held::keep_due(&mut o, &item, &env, &mut out, Detail::Full).unwrap();
            queue::take(&mut o, EXPIRY, bucket, sq).unwrap();
            let d = o.into_diff();
            // The block's own run notes less (Detail::Spec) and does the same.
            let mut spec = Overlay::new(&self.s);
            held::keep_due(&mut spec, &item, &env, &mut Vec::new(), Detail::Spec).unwrap();
            queue::take(&mut spec, EXPIRY, bucket, sq).unwrap();
            assert_eq!(spec.into_diff(), d, "KEEP_DUE under Detail::Spec");
            self.s.apply(&d).unwrap();
            notes.extend(out.iter().map(|n| self.note_json(n)));
        }
        used
    }

    /// One block event.
    fn block(&mut self, e: &Json, at: &str) {
        let (height, now, budget) = (u(&e["block"]), u(&e["timeMs"]), u(&e["budget"]));
        self.now = now;
        self.height = height;
        let mut notes: Vec<Json> = Vec::new();
        let q = self.queue(height, now, budget, &mut notes);
        let mut left = budget.saturating_sub(q);
        let mut out = Vec::new();
        let b = {
            let mut o = Overlay::new(&self.s);
            let used = step::step(
                &mut o,
                &self.held,
                &self.params,
                left,
                Block { height, time_ms: now },
                &mut out,
                Detail::Full,
            )
            .unwrap();
            let d = o.into_diff();
            // The block's own run notes less (Detail::Spec): the same
            // writes and RU, and only the notes it keeps.
            let mut spec = Overlay::new(&self.s);
            let mut fewer = Vec::new();
            let spec_used = step::step(
                &mut spec,
                &self.held,
                &self.params,
                left,
                Block { height, time_ms: now },
                &mut fewer,
                Detail::Spec,
            )
            .unwrap();
            assert_eq!((spec_used, spec.into_diff()), (used, d.clone()), "the binding step under Detail::Spec");
            assert!(fewer.len() <= out.len(), "Detail::Spec notes no more");
            self.s.apply(&d).unwrap();
            used
        };
        left = left.saturating_sub(b);
        let m = {
            let mut o = Overlay::new(&self.s);
            let used = merge::step(
                &mut o,
                left,
                budget / 2,
                chain_exec::prices::Prices::of(&self.params.rules).binding().min_room(),
                now,
                height,
                self.params.handle_cooldown_ms,
                &mut out,
                &chain_tx::ids::asset_fake6529(),
                self.params.rules.validator_seat(),
            )
            .unwrap();
            let d = o.into_diff();
            self.s.apply(&d).unwrap();
            used
        };
        notes.extend(out.iter().map(|n| self.note_json(n)));
        for n in &out {
            if let Note::Merge(MergeUnit::Handle(h)) = n {
                self.handle = Some(h.clone());
            }
        }
        self.merge_ru = m;
        let mut ru = json!({"queue": q, "binding": b, "merge": m});
        if self.scan {
            left = left.saturating_sub(m);
            let cur = typed::get::<typed::Meta, _>(&self.s, &keys::meta()).unwrap().tdh_cycle_current;
            let held = &self.held;
            let mut cap_of = |v: &dyn StateView, r: &B32| -> Result<u128, ExecError> {
                if records::exists(v, &keys::principal(r))? {
                    cap::cap(v, held, r)
                } else {
                    Ok((1u128 << 63) - 1)
                }
            };
            let mut o = Overlay::new(&self.s);
            let used = scan::step(&mut o, cur, left, &mut cap_of).unwrap();
            let d = o.into_diff();
            self.s.apply(&d).unwrap();
            ru["ratingScan"] = json!(used);
            assert_eq!(self.rating_scan_json(), e["ratingScan"], "{at}: RatingScan");
            assert_eq!(self.reduce_json(), e["ratingReduce"], "{at}: RatingReduce");
        }
        assert_eq!(ru, e["ru"], "{at}: the steps' RU");
        self.rus.push(ru);
        assert_eq!(json!(notes), e["notes"], "{at}: notes");
        if let Some(a) = e.get("apply") {
            self.apply(a, now, at);
        }
        assert_eq!(self.scan_json(), e["bindingScan"], "{at}: BindingScan");
        self.check_root(e, at);
    }

    fn check_root(&self, e: &Json, at: &str) {
        assert_eq!(self.root(), b32(&e["appStateRoot"]), "{at}: app root");
    }

    fn rating_scan_json(&self) -> Json {
        let k = keys::rating_scan();
        if !records::exists(&self.s, &k).unwrap() {
            return Json::Null;
        }
        let r = typed::get::<RatingScan, _>(&self.s, &k).unwrap();
        json!({"raters1": r.raters1, "raters2": r.raters2, "scanDay": r.scan_day, "scanMatter": r.scan_matter,
               "scanNext": r.scan_next, "finishedDay": r.finished_day})
    }

    fn reduce_json(&self) -> Json {
        let k = keys::rating_reduce();
        if !records::exists(&self.s, &k).unwrap() {
            return Json::Null;
        }
        let r = typed::get::<RatingReduce, _>(&self.s, &k).unwrap();
        json!({"rater": self.nm(&r.rater), "matter": r.matter, "next": r.next, "num": r.num, "den": r.den})
    }

    /// A day the block applies, from the lists the event carries.
    fn apply(&mut self, a: &Json, now: u64, at: &str) {
        let n = u(&a["day"]) as u32;
        self.first.get_or_insert(n);
        let leaves: Vec<TdhLeaf> = a["leaves"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| TdhLeaf {
                wallet: addr(&l["address"]),
                cid: b32(&l["cid"]),
                identity_tdh: u(&l["identityTDH"]),
                wallet_tdh: u(&l["walletTDH"]),
                wallet_count: u(&l["walletCount"]) as u8,
            })
            .collect();
        let pairs = a["pairs"].as_array().unwrap().iter().map(|p| (addr(&p[0]), addr(&p[1]))).collect();
        let list = |j: &Json| j.as_array().unwrap().iter().map(addr).collect::<Vec<_>>();
        let actors = a["actors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| Actor {
                wallet: addr(&x["address"]),
                registrations: u(&x["registrations"]) as u32,
                registered_to: list(&x["registeredTo"]),
                revoked_from: list(&x["revokedFrom"]),
            })
            .collect::<Vec<_>>();
        let changes = list(&a["changes"]);
        // The change list is the leaves' moves and the day's actors.
        let prev = self.held.leaves(n - 1).map(<[TdhLeaf]>::to_vec);
        if let Some(prev) = prev {
            let mine = tdh::changes(&prev, &leaves, &actors.iter().map(|x| x.wallet).collect::<Vec<_>>());
            assert_eq!(mine, changes, "{at}: day {n}'s change list");
        }
        let lists = Lists { leaves, changes, pairs, actors };
        let roots = self.held.insert_lists(n, lists).unwrap();
        let r = &a["roots"];
        let want = |f: &str| r[f].clone();
        assert_eq!(json!(hex(&roots.wallet_root)), want("walletRoot"), "{at}");
        assert_eq!(json!(hex(&roots.changes_root)), want("changesRoot"), "{at}");
        assert_eq!(json!(hex(&roots.pairs_root)), want("pairsRoot"), "{at}");
        assert_eq!(json!(hex(&roots.actors_root)), want("actorsRoot"), "{at}");
        let item = bytes(&a["systemItem"]);
        let h = TdhDailyApply::decode_item(&item).unwrap();
        assert_eq!(
            (h.cycle_day, h.wallet_root, h.changes_root, h.pairs_root, h.actors_root),
            (n, roots.wallet_root, roots.changes_root, roots.pairs_root, roots.actors_root)
        );
        let params = Params {
            rules: chain_tx::rules::Rules {
                network_id: [0x52; 32],
                tdh_apply_from_ms: APPLY_MS as u32,
                ..self.params.rules.clone()
            },
            ..self.params.clone()
        };
        let cx = ApplyContext { params: &params, time_ms: now };
        daily::apply(&mut self.s, &item, &cx).unwrap();
    }

    /// A transaction event: step 9, then KEEP's or LEAVE's handler.
    fn tx(&mut self, e: &Json, at: &str) {
        let op_code = u16::from_str_radix(e["tx"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let p = self.p(e["principal"].as_str().unwrap());
        let signer = e["signer"].as_str().unwrap();
        // draft B (vector 4): a session key's transaction meets the same
        // identity checks; it names a key and a grant p never made, which
        // step 9 would refuse later, after them.
        let session = signer == "a session key";
        let w = if session { [0x5e; 20] } else { self.wallets[signer] };
        let now = u(&e["timeMs"]);
        self.now = now;
        let op = match op_code {
            code::IDENTITY_KEEP => Op::IdentityKeep,
            code::IDENTITY_LEAVE => Op::IdentityLeave,
            code::PROFILE_REPLACE => Op::ProfileReplace(ProfileReplace { expected_version: 0, doc_cid: vec![] }),
            code::BALANCE_TRANSFER => Op::BalanceTransfer(BalanceTransfer {
                asset_id: chain_tx::ids::asset_fake6529(),
                amount: 1,
                recipient_kind: 2,
                recipient: address_word(&w),
                memo: [0; 32],
            }),
            other => panic!("{at}: an operation the vectors don't send: 0x{other:04X}"),
        };
        let h = if session {
            let key_id = keccak256(b"P61 split session key");
            TxHeader { principal: p, key_type: 2, key_id, auth_ref: [0x6c; 32], ..TxHeader::default() }
        } else {
            TxHeader { principal: p, key_type: 1, key_id: address_word(&w), ..TxHeader::default() }
        };
        let tip = e.get("tipPerRU").map_or(0, u);
        // draft B (vector 29): step 9's work bound, last of its checks.
        let short =
            e.get("maxWork").is_some_and(|m| u(m) < common::work_bound(&self.s, &h.principal, &op, 1, &self.params));
        // Step 9 on a witness of what it read gives the same verdict, and
        // without a record it read it stops the block.
        let verdict = |v: &dyn StateView| match signer::resolve_signed(v, &common::admitted(&h, &op), now, &[]) {
            Ok(_) => Some(Ok(())),
            Err(Fail::Rule(r)) => Some(Err(r)),
            Err(Fail::Stop(_)) => None,
        };
        let rec = Recorder::new(&self.s);
        let did = verdict(&rec).unwrap_or_else(|| panic!("{at}: step 9 stops the block"));
        let read = rec.keys();
        assert_eq!(verdict(&self.s.witness(&read)), Some(did), "{at}: its witness");
        common::leave_one_out(&self.s, &read, &read, &did, at, |wit| verdict(wit));
        let detail = |r: &chain_tx::codes::Reject| (json!(format!("0x{:04X}", r.code)), json!(r.detail));
        match signer::resolve_signed(&self.s, &common::admitted(&h, &op), now, &[]) {
            // draft A (5.7, vector 27): KEEP and LEAVE carry no tip. Step 9's
            // identity checks and signer resolution pass; the tip rule,
            // chain-tx's (`NO_TIP_OPS`), then refuses it, once.
            Ok(_) if tip != 0 => {
                assert!(chain_tx::envelope::NO_TIP_OPS.contains(&op_code), "{at}");
                let r = chain_tx::codes::Reject::header(chain_tx::codes::TIP_NEEDS_MONEY, 15);
                assert_eq!(
                    (json!(format!("0x{:04X}", r.code)), json!(r.detail)),
                    (e["result"].clone(), e["detail"].clone())
                );
            }
            Ok(_) if short => {
                let r = chain_tx::codes::Reject::header(chain_tx::codes::WORK_EXHAUSTED, 14);
                assert_eq!(detail(&r), (e["result"].clone(), e["detail"].clone()), "{at}");
            }
            Ok(sg) => {
                assert_eq!((&e["result"], &e["detail"]), (&json!("admitted"), &json!(0)), "{at}");
                let payer = match held::payer(&self.s, &p, op_code, FEE_DUE, &chain_tx::ids::asset_fake6529()).unwrap()
                {
                    held::Payer::Principal => "principal",
                    held::Payer::None => "none",
                };
                assert_eq!(e["payer"], payer, "{at}: payer");
                if matches!(op, Op::IdentityKeep | Op::IdentityLeave) {
                    // The handler under 5.4's meter, as the vectors count it:
                    // one secp256k1 signature, and the envelope's state
                    // where the event names it.
                    let ends = typed::get::<Hold, _>(&self.s, &keys::hold(&p)).unwrap().keep_ends_ms;
                    // Step 9's policy read comes first on the meter (5.4).
                    let policy =
                        exec_tx::policy_read_bytes(&self.s, &p).unwrap().map_or(0, chain_exec::work::policy_read);
                    let (op_work, bytes) = self.handler(&h, &sg, &op, now).unwrap();
                    let op_work = op_work + policy;
                    let envelope = e.get("envelopeStateBytes").map_or(0, u);
                    let ru_used = op_work + 90_000 + 50 * (bytes + envelope);
                    if let Some(m) = e.get("maxWork") {
                        assert!(ru_used <= u(m), "{at}: the handler stays within maxWork");
                    }
                    let got = json!({"opWork": op_work, "stateBytes": bytes, "ruUsed": ru_used});
                    let want = json!({"opWork": e["opWork"], "stateBytes": e["stateBytes"], "ruUsed": e["ruUsed"]});
                    assert_eq!(got, want, "{at}: the meter");
                    let handler = if op_code == code::IDENTITY_KEEP {
                        let now_ends = typed::get::<Hold, _>(&self.s, &keys::hold(&p)).unwrap().keep_ends_ms;
                        json!({"round": if ends == 0 { "started" } else { "under way" }, "keepEndsMs": now_ends})
                    } else {
                        let anchor = typed::get::<Principal, _>(&self.s, &keys::principal(&p)).unwrap().anchor;
                        json!({"left": self.nm(&w), "anchor": self.nm(&anchor)})
                    };
                    assert_eq!(handler, e["handler"], "{at}: the handler");
                }
            }
            Err(Fail::Rule(r)) => assert_eq!(detail(&r), (e["result"].clone(), e["detail"].clone()), "{at}"),
            Err(Fail::Stop(err)) => panic!("{at}: the block stops: {err}"),
        }
        self.check_root(e, at);
    }

    /// An operation's handler under 5.4's meter, from its admission
    /// opWork: its opWork and state bytes. A refusal leaves the state as
    /// it was.
    fn handler(&mut self, h: &TxHeader, sg: &signer::Signer, op: &Op, now: u64) -> Result<(u64, u64), Fail> {
        self.handler_as(h, sg, op, now, &[0; 32])
    }

    /// `handler` as transaction `tx_id`.
    fn handler_as(
        &mut self,
        h: &TxHeader,
        sg: &signer::Signer,
        op: &Op,
        now: u64,
        tx_id: &B32,
    ) -> Result<(u64, u64), Fail> {
        let block = Block { height: self.height, time_ms: now };
        let run = |view: &dyn StateView| -> Result<(u64, u64, Diff), Fail> {
            let meter = Meter::new(u64::MAX, 90_000, 50);
            let cx = Cx {
                header: h,
                tx_id,
                signer: sg,
                block: &block,
                params: &self.params,
                tdh: &self.held,
                rosters: &chain_exec::consensus::NoRosters,
                meter: &meter,
                fee: None,
                entry_ordinal: &chain_exec::EntryOrdinal::new(),
                cosigners: &[],
                signer_key: None,
                signed: &[],
            };
            let mut o = Overlay::new(view);
            meter.add(work::base_op_work_in(op.code(), &self.params.rules).unwrap()).unwrap();
            handlers::run(&mut Metered::new(&mut o, view, &meter), &cx, op)?;
            Ok((meter.op_work(), meter.state_bytes(), o.into_diff()))
        };
        // On a witness of what it read and wrote, the same; without a
        // record it read, it stops the block.
        let rec = Recorder::new(&self.s);
        let did = run(&rec);
        let read = rec.keys();
        let mut touched = read.clone();
        if let Ok((_, _, d)) = &did {
            touched.extend(d.keys().cloned());
        }
        let stops = |r: Result<(u64, u64, Diff), Fail>| match r {
            Err(Fail::Stop(_)) => None,
            other => Some(other),
        };
        assert_eq!(stops(run(&self.s.witness(&touched))), Some(did.clone()), "the handler on its witness");
        common::leave_one_out(&self.s, &read, &touched, &did, "the handler", |wit| stops(run(wit)));
        let (op_work, bytes, d) = did?;
        self.s.apply(&d).unwrap();
        Ok((op_work, bytes))
    }

    /// Vector 43: IDENTITY_CREATE by B from its cluster {A, B, C, D} with
    /// maxWalletsPerIdentity 3. The vector names no day event: its day is
    /// the World's first, made as the reference's `IS.Day` makes one
    /// (each wallet's TDH 1,000 plus its address's first byte, the pairs
    /// within the cluster), checked against the TdhDay record the vector
    /// starts from. The reference's World runs it one slot after its first
    /// time, at height 2.
    fn create_of_four(&mut self, e: &Json, at: &str) {
        self.first_day(&["A", "B", "C", "D"], true, at);
        let tx_id = b32(&e["txId"]);
        let b = self.wallets["B"];
        let op = Op::IdentityCreate(chain_tx::ops::IdentityCreate {
            legacy_id: [0; 16],
            handle: String::new(),
            profile_doc_cid: vec![],
        });
        let h = TxHeader { key_type: 1, key_id: address_word(&b), ..TxHeader::default() };
        let sg = signer::Signer::PreIdentity { address: b };
        let (op_work, bytes) = self.handler_as(&h, &sg, &op, self.now, &tx_id).unwrap();
        let p = chain_tx::ids::object_id(&tx_id, 0, chain_tx::ids::kind::PRINCIPAL);
        assert_eq!(json!(hex(&p)), e["principal"], "{at}");
        self.names.insert(p.to_vec(), "p".into());
        let at_list = bindings::bound_wallets(&self.s, &p).unwrap();
        assert_eq!(self.nms(&at_list), e["boundAt"], "{at}");
        assert!(bindings::binding_of(&self.s, &self.wallets["D"]).unwrap().is_none(), "{at}: D stays unbound");
        let got = json!({"opWork": op_work, "stateBytes": bytes, "ruUsed": op_work + 90_000 + 50 * bytes});
        assert_eq!(got, json!({"opWork": e["opWork"], "stateBytes": e["stateBytes"], "ruUsed": e["ruUsed"]}), "{at}");
        // The admission opWork counts a claimable move for each wallet it
        // may bind (1.13); none of these three moves one.
        let admission = chain_exec::work::admission_op_work(&op, &self.params).unwrap();
        assert_eq!(admission, op_work + 3 * chain_tx::work::CLAIMABLE_MOVE, "{at}: the admission opWork");
    }

    /// The World's first day, made as the reference's `IS.Day` makes one:
    /// the wallets `names` one cluster, each wallet's TDH 1,000 plus its
    /// address's first byte, and with `pairs` the pairs within the cluster;
    /// checked against the TdhDay record the vector starts from. The
    /// reference's World runs its first transaction one slot after its
    /// first time, at height 2.
    fn first_day(&mut self, names: &[&str], pairs_too: bool, at: &str) {
        let n = typed::get::<typed::Meta, _>(&self.s, &keys::meta()).unwrap().tdh_cycle_current;
        let ws: Vec<[u8; 20]> = names.iter().map(|x| self.wallets[*x]).collect();
        let cid = {
            let (head, count) = (chain_tx::hash::uint_word(64), chain_tx::hash::uint_word(ws.len() as u128));
            let words: Vec<B32> = ws.iter().map(address_word).collect();
            let t = chain_tx::hash::tag("6529.TdhIdentity.v1");
            let mut parts: Vec<&[u8]> = vec![&t, &head, &count];
            parts.extend(words.iter().map(|w| &w[..]));
            chain_tx::hash::keccak256_parts(&parts)
        };
        let total: u64 = ws.iter().map(|w| 1_000 + u64::from(w[0])).sum();
        let leaves: Vec<TdhLeaf> = ws
            .iter()
            .map(|w| TdhLeaf {
                wallet: *w,
                cid,
                identity_tdh: total,
                wallet_tdh: 1_000 + u64::from(w[0]),
                wallet_count: ws.len() as u8,
            })
            .collect();
        let mut pairs = vec![];
        for (i, x) in ws.iter().enumerate().filter(|_| pairs_too) {
            for y in &ws[i + 1..] {
                pairs.push((*x.min(y), *x.max(y)));
            }
        }
        pairs.sort();
        let roots = self.held.insert_lists(n, Lists { leaves, changes: vec![], pairs, actors: vec![] }).unwrap();
        let day = typed::get::<typed::TdhDay, _>(&self.s, &keys::tdh_day(n)).unwrap();
        assert_eq!((roots.wallet_root, roots.pairs_root), (day.wallet_root, day.pairs_root), "{at}: the day's lists");
        self.params.activation_day = n;
        self.height = 2;
        self.now = u64::from(n) * 86_400_000 + APPLY_MS + 30_000;
    }

    /// p's RaterBudget of REP as the vectors print it.
    fn p_rep(&self) -> Json {
        let rb = typed::get::<RaterBudget, _>(&self.s, &keys::rater_budget(&self.p("p"), 1)).unwrap();
        json!({"spent": rb.spent as u64, "count": rb.count, "raterIndex": rb.rater_index})
    }

    fn status(&self, name: &str) -> u8 {
        typed::get::<Principal, _>(&self.s, &keys::principal(&self.p(name))).unwrap().status
    }

    /// One of the reference's direct calls.
    fn event(&mut self, e: &Json, at: &str) {
        let what = e["event"].as_str().unwrap();
        let cat = keccak256(b"P61 split category");
        match what {
            w if w.starts_with("p's new rating of Z, moved from q's") => {
                // 5.7 step 4: a rating p doesn't have moves with q's value
                // and updatedHeight and no viaGrant.
                let k = RatingKey {
                    rater: self.p("p"),
                    matter: 1,
                    target_kind: 1,
                    target: keccak256(b"P61 split target Z"),
                    category: cat,
                };
                let r = typed::get::<typed::Rating, _>(&self.s, &k.rating()).unwrap();
                let got = json!({"value": r.value, "updatedHeight": r.updated_height, "viaGrant": hex(&r.via_grant),
                                 "index": r.index});
                assert_eq!(got, e["rating"], "{at}");
            }
            "{A, T} qualifies with 1 of 2, but A alone does not meet the POLICY rule ALL [A, B], so B stays bound, the policy stays, and the round ends with p HELD"
            | "a second round ends the same way" => {
                // draft C: KEEP_DUE unbinds no wallet the policy names
                // unless the KEEP senders meet the POLICY rule.
                let p = self.p("p");
                let pr = typed::get::<Principal, _>(&self.s, &keys::principal(&p)).unwrap();
                assert_eq!(pr.status, Principal::HELD, "{at}");
                assert_eq!(bindings::bound_wallets(&self.s, &p).unwrap(), vec![self.wallets["A"], self.wallets["B"]]);
                assert_eq!(typed::get::<Hold, _>(&self.s, &keys::hold(&p)).unwrap().keep_ends_ms, 0, "{at}");
                assert!(records::exists(&self.s, &keys::account_policy(&p)).unwrap(), "{at}");
            }
            "B and C, the KEEP senders counted for {B, C}, meet the POLICY rule (2 of A, B and C), so A is unbound and the policy becomes ALL [B, C], seq 1" => {
                let p = self.p("p");
                let pr = typed::get::<Principal, _>(&self.s, &keys::principal(&p)).unwrap();
                assert_eq!(pr.status, Principal::ACTIVE, "{at}");
                self.policy_is(at, "BC", 1);
            }
            "{A, B, D} qualifies with 2 of 4. It would unbind C, which only the pending RECOVERY names, so the check runs: A and B do not meet the POLICY rule in force, ALL [A, B, D]. C stays bound, the policy and its pending change stay, and the round ends with p HELD" => {
                let p = self.p("p");
                assert_eq!(typed::get::<Principal, _>(&self.s, &keys::principal(&p)).unwrap().status, Principal::HELD);
                assert!(bindings::bound_wallets(&self.s, &p).unwrap().contains(&self.wallets["C"]), "{at}");
                let rec = policy::record(&self.s, &p).unwrap().unwrap();
                assert!(rec.pending.is_some(), "{at}: the pending RECOVERY stays");
            }
            "a second round with A, B and D: they meet ALL [A, B, D], so C is unbound; only the pending change names C, so the pending change is deleted and the policy in force stays (1.9)" => {
                let p = self.p("p");
                assert_eq!(typed::get::<Principal, _>(&self.s, &keys::principal(&p)).unwrap().status, Principal::ACTIVE);
                assert!(!bindings::bound_wallets(&self.s, &p).unwrap().contains(&self.wallets["C"]), "{at}");
                self.policy_is(at, "ABD", 1);
            }
            "the principal is credited 1 $fake6529" | "the principal, with no policy, is credited 1 $fake6529" => {
                let p = self.p("p");
                money::credit(&mut self.s, HolderKind::Principal, &p, &chain_tx::ids::asset_fake6529(), 1_000_000_000_000_000_000).unwrap();
            }
            "p's REP total in the category, across mergedFrom" => {
                let ((t, _), _) = merge::total(&self.s, 1, &self.p("p"), 1, &cat).unwrap();
                assert_eq!(json!(t as i64), e["total"], "{at}");
            }
            "RATING_SET by R of q to +40: passes" => {
                let k = RatingKey {
                    rater: keccak256(b"P61 split rater R"),
                    matter: 1,
                    target_kind: 1,
                    target: self.p("q"),
                    category: cat,
                };
                let r = typed::get::<typed::Rating, _>(&self.s, &k.rating()).unwrap();
                assert!(merge::lowers(r.value, 40));
                chain_exec::ratings::lists::set(&mut self.s, &k, 40, r.updated_height, &r.via_grant).unwrap();
                let ((t, _), _) = merge::total(&self.s, 1, &self.p("p"), 1, &cat).unwrap();
                assert_eq!(json!(t as i64), e["total"], "{at}");
            }
            "RATING_SET by R of q to +60: fails 0x210C" => assert!(!merge::lowers(40, 60)),
            "RATING_SET by p while MergeWork names it: 0x2705" => {
                assert!(scan::merging(&self.s, &self.p("p")).unwrap());
                assert!(records::exists(&self.s, &keys::merge_work()).unwrap());
            }
            "IDENTITY_CREATE while the step lags: 0x020A" => {
                let r = held::create_gate(&self.s, ACT);
                assert_eq!(r, Err(Fail::Rule(chain_tx::codes::Reject::new(0x020A))), "{at}");
            }
            "the rating scan does not start before the binding step has finished the day" => {
                let cur = typed::get::<typed::Meta, _>(&self.s, &keys::meta()).unwrap().tdh_cycle_current;
                let mut zero = |_: &dyn StateView, _: &B32| -> Result<u128, ExecError> { Ok(0) };
                let mut o = Overlay::new(&self.s);
                assert_eq!(scan::step(&mut o, cur, 10_000, &mut zero), Ok(0));
                assert!(!records::exists(&o, &keys::rating_scan()).unwrap(), "{at}: no RatingScan");
            }
            w if w.starts_with("day ") && w.ends_with(" applied") => {
                // The TdhDay records from the day before the first applied
                // to this one.
                let d: u32 = w[4..w.len() - 8].parse().unwrap();
                let first = self.first.expect("a day applied");
                let held_days: Vec<u32> =
                    (first - 1..=d).filter(|x| records::exists(&self.s, &keys::tdh_day(*x)).unwrap()).collect();
                let want: Vec<u32> = e["tdhDays"].as_array().unwrap().iter().map(|x| u(x) as u32).collect();
                assert_eq!(held_days, want, "{at}: TdhDay records");
                assert_eq!(json!(step::lags(&self.s, ACT).unwrap()), e["lags"], "{at}: lags");
            }
            "p's policy is unchanged and q's policy and FeeSpend are deleted; C, bound to p but not a member, \
             cannot sign p's transfer (0x0205) and alone signs p's PROFILE_REPLACE" => {
                let (p, q) = (self.p("p"), self.p("q"));
                assert!(records::exists(&self.s, &keys::account_policy(&p)).unwrap(), "{at}");
                assert!(!records::exists(&self.s, &keys::account_policy(&q)).unwrap(), "{at}");
                assert!(!records::exists(&self.s, &keys::fee_spend(&q)).unwrap(), "{at}");
                let c = self.wallets["C"];
                let code = |op: u16| json!(format!("0x{:04X}", common::signer_code(&self.s, &p, op, &[c], 0)));
                assert_eq!(code(0x0901), e["transferByC"], "{at}");
                assert_eq!(code(0x0102), e["profileReplaceByC"], "{at}");
            }
            "the weekly check passed over the shared account; a transfer from it is admitted" => {
                // The shared account: the one SHARED principal.
                let shared: Vec<(Vec<u8>, Principal)> = self
                    .s
                    .entries()
                    .unwrap()
                    .iter()
                    .filter(|(k, _)| keys::family_of(k) == Some(keys::family::PRINCIPAL))
                    .map(|(k, _)| (k.clone(), typed::get::<Principal, _>(&self.s, k).unwrap()))
                    .filter(|(_, pr)| pr.kind == Principal::SHARED)
                    .collect();
                let [(k, pr)] = &shared[..] else { panic!("{at}: one shared account") };
                assert_eq!(pr.status, Principal::ACTIVE, "{at}");
                assert!(!records::exists(&self.s, &keys::hold(&k[2..].try_into().unwrap())).unwrap(), "{at}");
                assert_eq!(held::gate(&self.s, pr, 0x0901), Ok(()), "{at}");
            }
            // draft A (1.9): an unbinding reduces the policy to ALL over its
            // members still bound, or deletes only the pending change that
            // names the wallet.
            "C was unbound, so p's policy becomes ALL [A, B] for MONEY and POLICY, seq 1" => {
                self.policy_is(at, "AB", 1);
                self.signers(e, at);
            }
            "only the pending WEAKENING named C, not yet due; C was unbound, so the WEAKENING is deleted and ALL [A, B] stays in force, seq 0" => {
                self.policy_is(at, "AB", 0);
            }
            "the same WEAKENING, due before C is unbound, is the policy in force and names C: the write moves it in (seq 1) and makes it ALL [A, B] (seq 2)" => {
                self.policy_is(at, "AB", 2);
            }
            "B left with IDENTITY_LEAVE, so p's policy becomes ALL [A, C], seq 1" => self.policy_is(at, "AC", 1),
            "p's policy needs A and B; C, bound to p but not a member, is a hot wallet a thief holds" => {
                self.signers(e, at);
            }
            "B was unbound, so the policy becomes MEMBER A, seq 1: the thief's C alone still cannot move p's balance, and A alone can" => {
                self.policy_is(at, "A", 1);
                self.signers(e, at);
            }
            "no wallet is bound to p; its anchor keeps its last value, B, an address no longer bound to it" => {
                // 5.7 effect 4: with no wallet bound, the anchor
                // keeps its last value.
                let pr = typed::get::<Principal, _>(&self.s, &keys::principal(&self.p("p"))).unwrap();
                assert_eq!((pr.wallets, pr.anchor), (0, self.wallets["B"]), "{at}");
                assert!(bindings::binding_of(&self.s, &pr.anchor).unwrap().is_none(), "{at}");
            }
            // draft D's events.
            "BALANCE_TRANSFER by p of 1 $fake6529 to q, which is MERGING: 0x100F, detail field 4, the recipient" => {
                let (p, q) = (self.p("p"), self.p("q"));
                let w = bindings::bound_wallets(&self.s, &p).unwrap()[0];
                let op = Op::BalanceTransfer(BalanceTransfer {
                    asset_id: chain_tx::ids::asset_fake6529(),
                    amount: 1_000_000_000_000_000_000,
                    recipient_kind: 1,
                    recipient: q,
                    memo: [0; 32],
                });
                let h = TxHeader { principal: p, key_type: 1, key_id: address_word(&w), ..TxHeader::default() };
                let sg = signer::Signer::Wallet { address: w };
                let got = match self.handler(&h, &sg, &op, self.now) {
                    Ok(_) => (0, 0),
                    Err(Fail::Rule(r)) => (r.code, r.detail),
                    Err(Fail::Stop(err)) => panic!("{at}: {err}"),
                };
                assert_eq!((json!(format!("0x{:04X}", got.0)), json!(got.1)), (e["code"].clone(), e["detail"].clone()));
            }
            w if w.starts_with("q merged into p. C and D kept boundCycle 0") => {
                // Vector 40: the moved wallets keep their boundCycle.
                let p = self.p("p");
                let mut got = serde_json::Map::new();
                for x in ["A", "C", "D"] {
                    let b = bindings::binding_of(&self.s, &self.wallets[x]).unwrap().unwrap();
                    assert_eq!(b.principal_id, p, "{at}");
                    got.insert(x.to_string(), json!(b.bound_cycle));
                }
                assert_eq!(Json::Object(got), e["boundCycle"], "{at}");
                let code = common::signer_code(&self.s, &p, 0x0901, &[self.wallets["A"]], self.now);
                assert_eq!(json!(format!("0x{code:04X}")), e["transferByA"], "{at}");
                self.policy_is(at, "CD", 0);
            }
            w if w.starts_with("A revoked C and D and linked a fresh T. p's senior wallets are A, C and D") => {
                let p = self.p("p");
                assert_eq!(self.status("p"), Principal::ACTIVE, "{at}");
                let mut ws = bindings::bound_wallets(&self.s, &p).unwrap();
                ws.sort();
                assert_eq!(ws, vec![self.wallets["C"], self.wallets["D"]], "{at}");
                self.policy_is(at, "CD", 0);
                assert_eq!(money::balance(&self.s, HolderKind::Principal, &p, &chain_tx::ids::asset_fake6529()).unwrap(), 7_000_000_000_000_000_000);
            }
            w if w.starts_with("IDENTITY_CREATE signed by B, whose cluster is {A, B, C, D}") => self.create_of_four(e, at),
            w if w.starts_with("q's +70 of X joined p's +60") || w.starts_with("RATING_SET by p of X to 90") => {
                // Vector 45: a merged rating past maxVoteAbs, then lowered.
                let k = RatingKey {
                    rater: self.p("p"),
                    matter: 1,
                    target_kind: 1,
                    target: keccak256(b"P61 split target X"),
                    category: cat,
                };
                if w.starts_with("RATING_SET") {
                    let r = typed::get::<typed::Rating, _>(&self.s, &k.rating()).unwrap();
                    let op = Op::RatingSet(RatingSet {
                        matter: 1,
                        target_kind: 1,
                        target: k.target,
                        category: cat,
                        category_name: String::new(),
                        value: 90,
                        prior_version: r.updated_height,
                    });
                    let a = bindings::bound_wallets(&self.s, &k.rater).unwrap()[0];
                    let h = TxHeader { principal: k.rater, key_type: 1, key_id: address_word(&a), ..TxHeader::default() };
                    let sg = signer::Signer::Wallet { address: a };
                    let code = match self.handler(&h, &sg, &op, self.now) {
                        Ok(_) => 0,
                        Err(Fail::Rule(r)) => r.code,
                        Err(Fail::Stop(err)) => panic!("{at}: {err}"),
                    };
                    assert_eq!(json!(format!("0x{code:04X}")), e["code"], "{at}");
                }
                let r = typed::get::<typed::Rating, _>(&self.s, &k.rating()).unwrap();
                let got = json!({"value": r.value, "updatedHeight": r.updated_height, "viaGrant": hex(&r.via_grant),
                                 "index": r.index});
                assert_eq!(got, e["rating"], "{at}");
            }
            // draft B's identityPolicy.keepDue: KEEP_DUE reads the policy
            // in force at the block's time.
            w if w.starts_with("round 1, before the change is due: {B, C, D} qualifies with 2 of 4") => {
                let p = self.p("p");
                assert_eq!(self.status("p"), Principal::HELD, "{at}");
                assert!(bindings::bound_wallets(&self.s, &p).unwrap().contains(&self.wallets["A"]), "{at}");
                let rec = policy::record(&self.s, &p).unwrap().unwrap();
                assert_eq!(json!(rec.pending.unwrap().applies_at_ms), e["policyDueAtMs"], "{at}");
            }
            w if w.starts_with("round 2, after the change is due: the policy in force is ALL [B, C, D], seq 1") => {
                let p = self.p("p");
                assert_eq!(self.status("p"), Principal::ACTIVE, "{at}");
                assert!(!bindings::bound_wallets(&self.s, &p).unwrap().contains(&self.wallets["A"]), "{at}");
                // No write moved the due change in.
                let rec = policy::record(&self.s, &p).unwrap().unwrap();
                assert_eq!((rec.seq, rec.pending.is_some()), (0, true), "{at}");
                self.signers(e, at);
            }
            // draft B's identityPolicy.mergePending: at a merge's step 1, q's
            // policy in force becomes p's, seq 0, with no pending change.
            "q's pending change not yet due: p gets q's stored policy, ALL [C, D], and the change goes"
            | "q's pending change already due, so in force: p gets ANY [C, D]" => {
                self.policy_is(at, "CD", 0);
                self.signers(e, at);
            }
            // draft B's events.
            w if w.starts_with("step 7: q's handle is RESERVED, holder zero") => {
                let h = self.handle.clone().expect("a handle step 7 reserved");
                let rec = typed::get::<Handle, _>(&self.s, &keys::handle(&h)).unwrap();
                let got = json!({"principalId": hex(&rec.principal_id), "status": rec.status, "since": rec.since,
                                 "reservedUntil": rec.reserved_until});
                assert_eq!(got, e["handle"], "{at}");
            }
            w if w.starts_with("step 1 has run and q is MERGING: q's policy, ALL [C, D], is p's policy in force, seq 0") => {
                // 1.9 at a merge's step 1: p had no policy, so q's policy in
                // force became p's, seq 0.
                assert_eq!(self.status("q"), Principal::MERGING, "{at}");
                self.policy_is(at, "CD", 0);
                self.signers(e, at);
            }
            "q is MERGED: p keeps the policy, and q's AccountPolicy and FeeSpend are deleted with its routes" => {
                let q = self.p("q");
                assert_eq!(self.status("q"), Principal::MERGED, "{at}");
                self.policy_is(at, "CD", 0);
                assert!(!records::exists(&self.s, &keys::account_policy(&q)).unwrap(), "{at}");
                assert!(!records::exists(&self.s, &keys::fee_spend(&q)).unwrap(), "{at}");
            }
            w if w.starts_with("NIC: q's -10 of X joined p's +5 (now -5)") => {
                let k = RatingKey {
                    rater: self.p("p"),
                    matter: 2,
                    target_kind: 1,
                    target: keccak256(b"P61 split target X"),
                    category: [0; 32],
                };
                let r = typed::get::<typed::Rating, _>(&self.s, &k.rating()).unwrap();
                let got = json!({"value": r.value, "updatedHeight": r.updated_height, "viaGrant": hex(&r.via_grant),
                                 "index": r.index});
                assert_eq!(got, e["pNicOfX"], "{at}");
            }
            "p's policy names A alone; B is bound and no member" => {
                self.policy_is(at, "A", 0);
                self.signers(e, at);
            }
            "A, the policy's last member bound to p, was unbound, so AccountPolicy is deleted: any one bound wallet signs again, B included" => {
                assert!(!records::exists(&self.s, &keys::account_policy(&self.p("p"))).unwrap(), "{at}");
                self.signers(e, at);
            }
            "one visit unbound A and then B, in address order: A's unbinding made the policy ALL [B, C] (seq 1), and B's made it MEMBER C (seq 2)" => {
                self.policy_is(at, "C", 2);
                self.signers(e, at);
            }
            w if w.starts_with("the least maxWork step 9 admits for one secp256k1 signature") => {
                // draft E: p's policy read counted at its CE maximum, as p
                // holds an AccountPolicy.
                let p = self.p("p");
                let bound = |op: &Op| common::work_bound(&self.s, &p, op, 1, &self.params);
                let got = json!({
                    "keep": bound(&Op::IdentityKeep), "leave": bound(&Op::IdentityLeave),
                    "keepHandlerBytes": work::handler_bound_bytes(&Op::IdentityKeep),
                    "leaveHandlerBytes": work::handler_bound_bytes(&Op::IdentityLeave),
                });
                let want = json!({"keep": e["keep"], "leave": e["leave"], "keepHandlerBytes": e["keepHandlerBytes"],
                                  "leaveHandlerBytes": e["leaveHandlerBytes"]});
                assert_eq!(got, want, "{at}");
            }
            "A's pairs with B and C lapse with no event, so no address changes: the pass visits no one and p stays HELD" => {
                assert_eq!(self.status("p"), Principal::HELD, "{at}");
            }
            "{B} qualified with 1 of 2 and p is ACTIVE; the target set does not hold A, so A's Left record stays" => {
                assert_eq!(self.status("p"), Principal::ACTIVE, "{at}");
                assert!(records::exists(&self.s, &keys::left(&self.p("p"), &self.wallets["A"])).unwrap(), "{at}");
            }
            "A and B link again: rule 1 makes p ACTIVE and deletes Hold and B's Keep record; the round's KEEP_DUE stays queued" => {
                let p = self.p("p");
                assert_eq!(self.status("p"), Principal::ACTIVE, "{at}");
                assert!(!records::exists(&self.s, &keys::hold(&p)).unwrap(), "{at}");
                assert!(!records::exists(&self.s, &keys::keep(&p, &self.wallets["B"])).unwrap(), "{at}");
                let h = queue::head(&self.s, EXPIRY).unwrap();
                assert_eq!(h.pending, 1, "{at}");
                // The one item left: the first from the head on.
                let (mut b, mut seq) = (h.bucket, h.seq);
                while seq >= queue::bucket_count(&self.s, EXPIRY, b).unwrap() {
                    (b, seq) = (b + 1, 0);
                }
                assert_eq!(queue::item(&self.s, EXPIRY, b, seq).unwrap().kind, KEEP_DUE, "{at}");
            }
            w if w.starts_with("p is HELD again with a new Hold, and B's KEEP starts a new round") => {
                let ends = typed::get::<Hold, _>(&self.s, &keys::hold(&self.p("p"))).unwrap().keep_ends_ms;
                assert_eq!(self.status("p"), Principal::HELD, "{at}");
                assert_eq!(json!(ends), e["keepEndsMs"], "{at}");
                assert_ne!(json!(ends), e["firstDue"], "{at}");
            }
            w if w.starts_with("step 5's first REP unit waited ") || w.starts_with("step 3 read g1, REVOKED") => {
                assert_eq!(self.p_rep(), e["pRep"], "{at}");
            }
            w if w.starts_with("RATING_SET by p of ") => {
                // Vector 37: p, past maxRatingsPerRater after the merge,
                // rates a new target (V) or lowers one to 0 (W1, W2).
                let rest = &w["RATING_SET by p of ".len()..];
                let (target, value) = rest.split_once(" to ").unwrap();
                let op = Op::RatingSet(RatingSet {
                    matter: 1,
                    target_kind: 1,
                    target: keccak256(format!("P61 split target {target}").as_bytes()),
                    category: cat,
                    category_name: String::new(),
                    value: value.parse().unwrap(),
                    prior_version: if target == "V" { 0 } else { 1 },
                });
                let a = self.wallets["A"];
                let h = TxHeader { principal: self.p("p"), key_type: 1, key_id: address_word(&a), ..TxHeader::default() };
                let now = self.now;
                let sg = match signer::resolve_signed(&self.s, &common::admitted(&h, &op), now, &[]) {
                    Ok(sg) => sg,
                    Err(_) => panic!("{at}: p's wallet A signs"),
                };
                let code = match self.handler(&h, &sg, &op, now) {
                    Ok(_) => 0,
                    Err(Fail::Rule(r)) => r.code,
                    Err(Fail::Stop(err)) => panic!("{at}: {err}"),
                };
                assert_eq!(json!(format!("0x{code:04X}")), e["code"], "{at}");
                assert_eq!(json!(self.p_rep()["count"]), e["pRepCount"], "{at}");
            }
            "a one-link attack: p is HELD, and its policy over A, B and C stays, since no wallet was unbound" => {
                let p = self.p("p");
                assert_eq!(typed::get::<Principal, _>(&self.s, &keys::principal(&p)).unwrap().status, Principal::HELD);
                assert!(records::exists(&self.s, &keys::account_policy(&p)).unwrap(), "{at}");
            }
            w if w.starts_with("while q is MERGING, the chain credits") || w.starts_with("q is MERGED and step 8 set a1") => {
                // draft F, vector 20's second: a credit the chain makes to q,
                // or to a1 whose mergedInto is q, goes to where q merges,
                // two steps at most (`merge::credit_holder`).
                let a1 = keccak256(b"P61 split alias of q");
                let mut o = Overlay::new(&self.s);
                for (field, who) in [("creditToQ", self.p("q")), ("creditToA1", a1)] {
                    if let Some(want) = e.get(field) {
                        let to = merge::credit_holder(&o, &who).unwrap();
                        assert_eq!(&self.nm(&to), want, "{at}: {field}");
                        money::credit(&mut o, HolderKind::Principal, &to, &chain_tx::ids::asset_fake6529(), 1_000_000_000_000_000_000).unwrap();
                    }
                }
                let d = o.into_diff();
                self.s.apply(&d).unwrap();
                let p = money::balance(&self.s, HolderKind::Principal, &self.p("p"), &chain_tx::ids::asset_fake6529()).unwrap();
                assert_eq!(json!(p), e["pBalance"], "{at}: p's balance");
            }
            w if w.starts_with("each block's MERGE_WORK stops once it has used half") => {
                // Vector 46: the last blocks' RU by step, MERGE_WORK past
                // half its budget by its last unit only, the scan after it.
                let want = e["ru"].as_array().unwrap();
                let got = &self.rus[self.rus.len() - want.len()..];
                assert_eq!(got, &want[..], "{at}");
            }
            w if w.starts_with("MERGE_WORK has used ") => {
                // draft F: once MERGE_WORK has used half the system budget
                // its block runs no more units; its last unit passed that
                // half, and the next waits for the next block.
                assert_eq!(json!(self.merge_ru), e["merge"], "{at}");
                let mw = typed::get::<MergeWork, _>(&self.s, &keys::merge_work()).unwrap();
                assert!(records::exists(&self.s, &keys::merge_work()).unwrap(), "{at}: MergeWork waits");
                assert_eq!(mw.stage, 8, "{at}: at step 8");
            }
            w if w.starts_with("IDENTITY_CREATE signed by A, whose leaf's cluster has 17 wallets")
                || w.starts_with("The same with a cluster of 16, which reads as a cluster") =>
            {
                // "5".largeCluster (draft E, 5.2): A's IDENTITY_CREATE as
                // transaction txId; the wallets it binds, the new
                // principal's cap, and the handler's work.
                const HEX: &str = "0123456789abcdef";
                let n = if w.contains("cluster of 16") { 15 } else { 16 };
                let names: Vec<String> = std::iter::once("A".to_string())
                    .chain(HEX.chars().take(n).map(|c| c.to_string()))
                    .collect();
                // The reference's `_create_one`: the cluster, no pairs.
                self.first_day(&names.iter().map(String::as_str).collect::<Vec<_>>(), false, at);
                let a = self.wallets["A"];
                let h = TxHeader { principal: [0; 32], key_type: 1, key_id: address_word(&a), ..TxHeader::default() };
                let op = Op::IdentityCreate(chain_tx::ops::IdentityCreate {
                    legacy_id: [0; 16],
                    handle: String::new(),
                    profile_doc_cid: vec![],
                });
                let (tx_id, now) = (b32(&e["txId"]), self.now);
                let sg = signer::Signer::PreIdentity { address: a };
                let (op_work, bytes) = self.handler_as(&h, &sg, &op, now, &tx_id).unwrap();
                let p = b32(&e["principal"]);
                assert_eq!(chain_tx::ids::object_id(&tx_id, 0, chain_tx::ids::kind::PRINCIPAL), p, "{at}");
                let mut bound: Vec<String> = self
                    .wallets
                    .iter()
                    .filter(|(_, w)| bindings::binding_of(&self.s, w).unwrap().map(|b| b.principal_id) == Some(p))
                    .map(|(n, _)| n.clone())
                    .collect();
                let mut want: Vec<String> =
                    e["boundAt"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
                bound.sort();
                want.sort();
                assert_eq!(bound, want, "{at}: the wallets it binds");
                let cap = chain_exec::ratings::cap::cap(&self.s, &self.held, &p).unwrap();
                assert_eq!(Some(cap), e["cap"].as_u64().map(u128::from), "{at}: the cap");
                let got = json!({"opWork": op_work, "stateBytes": bytes, "ruUsed": op_work + 90_000 + 50 * bytes});
                let want = json!({"opWork": e["opWork"], "stateBytes": e["stateBytes"], "ruUsed": e["ruUsed"]});
                assert_eq!(got, want, "{at}: the meter");
                self.names.insert(p.to_vec(), "p".into());
            }
            other => panic!("{at}: an event this replay doesn't know: {other}"),
        }
        self.check_root(e, at);
    }

    /// p's policy record: its members by name, in order, `seq`, and no
    /// pending change.
    fn policy_is(&self, at: &str, members: &str, seq: u64) {
        let rec = policy::record(&self.s, &self.p("p")).unwrap().unwrap_or_else(|| panic!("{at}: no policy"));
        let names: Vec<Json> =
            rec.policy.members.iter().map(|m| self.nm(&chain_tx::hash::word_address(&m.id).unwrap())).collect();
        let want: Vec<Json> = members.chars().map(|c| json!(c.to_string())).collect();
        assert_eq!((names, rec.seq, rec.pending.is_none()), (want, seq, true), "{at}");
    }

    /// The event's step-9 checks of p's signers: for each operation and
    /// set of wallets, the code `policy::check_signers` gives.
    fn signers(&self, e: &Json, at: &str) {
        let p = self.p("p");
        let checks = e["signers"].as_array().unwrap();
        assert!(!checks.is_empty(), "{at}");
        for c in checks {
            let op = u16::from_str_radix(c["opType"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
            let ws: Vec<[u8; 20]> =
                c["signers"].as_str().unwrap().chars().map(|x| self.wallets[&x.to_string()]).collect();
            let got = common::signer_code(&self.s, &p, op, &ws, self.now);
            assert_eq!(json!(format!("0x{got:04X}")), c["expect"], "{at}: {c}");
        }
    }

    /// The vector's "after".
    fn after(&self, want: &Json, at: &str) {
        let statuses = ["", "ACTIVE", "HELD", "MERGING", "MERGED"];
        for (name, p) in &self.principals {
            let pr = typed::get::<Principal, _>(&self.s, &keys::principal(p)).unwrap();
            let hk = keys::hold(p);
            let hold = if records::exists(&self.s, &hk).unwrap() {
                let h = typed::get::<Hold, _>(&self.s, &hk).unwrap();
                json!({"heldDay": h.held_day, "seniorAtHold": h.senior_at_hold, "keepEndsMs": h.keep_ends_ms,
                       "contested": h.contested, "seniors": h.seniors.iter().map(|x| hex(x)).collect::<Vec<_>>()})
            } else {
                Json::Null
            };
            let mut keep = Vec::new();
            let mut left = serde_json::Map::new();
            for (c, w) in &self.wallets {
                if records::exists(&self.s, &keys::keep(p, w)).unwrap() {
                    keep.push(c.clone());
                }
                let lk = keys::left(p, w);
                if records::exists(&self.s, &lk).unwrap() {
                    left.insert(c.clone(), json!(typed::get::<Left, _>(&self.s, &lk).unwrap().day));
                }
            }
            keep.sort_by_key(|c| self.wallets[c]);
            let got = json!({
                "status": statuses[usize::from(pr.status)],
                "anchor": self.nm(&pr.anchor),
                "wallets": self.nms(&bindings::bound_wallets(&self.s, p).unwrap()),
                "hold": hold,
                "keep": keep,
                "left": left,
                "mergedInto": self.nm(&pr.merged_into),
                "balance": u64::try_from(money::balance(&self.s, HolderKind::Principal, p, &chain_tx::ids::asset_fake6529()).unwrap()).unwrap(),
            });
            let w = want[name].clone();
            assert_eq!(got, w, "{at}: principal {name} after");
        }
        let mut bindings_got = serde_json::Map::new();
        for (c, w) in &self.wallets {
            if let Some(b) = bindings::binding_of(&self.s, w).unwrap() {
                bindings_got.insert(
                    c.clone(),
                    json!({"principalId": self.nm(&b.principal_id), "via": b.via, "cid": hex(&b.cid),
                           "boundCycle": b.bound_cycle, "index": b.index}),
                );
            }
        }
        assert_eq!(Json::Object(bindings_got), want["bindings"], "{at}: bindings after");
    }
}

/// Replays one vector, returning its events' count.
fn replay(v: &Json) -> usize {
    let at = format!("vector {} ({})", v["n"], v["name"].as_str().unwrap());
    let mut w = World::new(v);
    // The slow merge vector's blocks run the rating scan.
    w.scan = v["events"].as_array().unwrap().iter().any(|e| e["ru"].get("ratingScan").is_some());
    let events = v["events"].as_array().unwrap();
    for (i, e) in events.iter().enumerate() {
        let here = format!("{at}, event {i}");
        if e.get("block").is_some() {
            w.block(e, &here);
        } else if e.get("tx").is_some() {
            w.tx(e, &here);
        } else {
            w.event(e, &here);
        }
    }
    w.after(&v["after"], &at);
    events.len()
}

#[test]
fn the_split_rule_vectors() {
    let sr = split();
    let vs = sr["vectors"].as_array().unwrap();
    assert_eq!(vs.len(), 69, "5.7's 46 cases in 69 vectors");
    let mut events = 0;
    for v in vs {
        events += replay(v);
    }
    assert_eq!(events, 477);
}

#[test]
fn a_cluster_above_16_wallets_reads_as_its_own() {
    // draft E (5.2): a leaf whose cluster has more than 16 wallets reads as
    // a cluster of its own, {w}, at IDENTITY_CREATE and in the binding
    // step; one of 16 reads whole. "5".largeCluster, in the split rule's
    // format.
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let all: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let lc = &all["5"]["largeCluster"];
    assert_eq!(lc["clusterMax"].as_u64(), Some(u64::from(chain_exec::tdh::CLUSTER_MAX)));
    let vs: Vec<&Json> = ["create", "rule"].iter().flat_map(|k| lc[*k].as_array().unwrap()).collect();
    assert_eq!(vs.len(), 4);
    let events: usize = vs.into_iter().map(replay).sum();
    assert_eq!(events, 11);
}

#[test]
fn the_identity_policy_vectors() {
    // draft B: 1.9's identityPolicy.keepDue and mergePending, in the split
    // rule's format.
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let all: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let ip = &all["1"]["shared"]["identityPolicy"];
    let merges = ip["mergePending"].as_array().unwrap();
    assert_eq!(merges.len(), 2);
    let mut events = replay(&ip["keepDue"]);
    for v in merges {
        events += replay(v);
    }
    assert_eq!(events, 10 + 2 * 3);
}

#[test]
fn the_work_table() {
    // 5.7's "Cost", as the vectors print it: rule set L's, whose [L]
    // vectors these are (`prices::Prices::table`, rule set L's), and the
    // compute prices of both rule sets (`bindings::cost`).
    use bindings::cost;
    let w = &split()["work"];
    let l = chain_exec::prices::Prices::table(chain_tx::rules::RuleSetKind::L).binding();
    assert_eq!(u(&w["changedAddress"]), l.changed());
    assert_eq!(u(&w["walletRead"]), l.wallet());
    assert_eq!(u(&w["principal"]), l.principal());
    assert_eq!(u(&w["proof"]), cost::PROOF);
    assert_eq!(u(&w["record"]), cost::RECORD);
    assert_eq!(u(&w["weeklyNumber"]), l.number());
    assert_eq!(u(&w["mergeStart"]), cost::MERGE);
    assert_eq!(u(&w["minRoom"]), l.min_room());
    assert_eq!(u(&w["keepDue"]), held::keep_due_work());
    // draft B names a binding's, an unbinding's, the anchor's and a merge
    // move's: each a record's.
    for k in ["binding", "unbinding", "anchor", "mergeMove"] {
        assert_eq!(u(&w[k]), cost::RECORD, "{k}");
    }
    // draft D: another principal the merge check reads, and MERGE_WORK's
    // table by step.
    assert_eq!(u(&w["mergeCheckRead"]), cost::MERGE_READ);
    use bindings::merge::work as mw;
    let m = &w["mergeWork"];
    for (k, want) in [
        ("step2Balance", mw::BALANCE),
        ("step3GrantRead", mw::GRANT_READ),
        ("step3GrantRevoke", mw::GRANT_REVOKE),
        ("step3RoutesAndPolicy", mw::ROUTES),
        ("step4Rating", mw::RATING),
        ("step5RatingRead", mw::RATING_READ),
        ("step5RatingDeleted", mw::RATING),
        ("step5MergedFrom", mw::ALIASES),
        ("step7Handle", mw::HANDLE),
        ("step8", mw::CLOSE),
        ("step8PerAlias", cost::RECORD),
    ] {
        assert_eq!(u(&m[k]), want, "mergeWork.{k}");
    }
    assert_eq!(m.as_object().unwrap().len(), 11, "every step's entry");
}
