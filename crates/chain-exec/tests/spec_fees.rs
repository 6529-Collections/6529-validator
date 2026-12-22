//! CHAIN-SPEC section 6 through execution (`vectors.json` "6", draft A).
//!
//! Signed transactions over one app tree, each through steps 1 to 10 with
//! section 6's fee step (`tx::admit_signed_at`, then `tx::execute_charged`).
//! For each step: its terms and verdict; the handler's outcome and
//! `ruUsed`; whether it counts against the daily allowance; the charge's
//! parts and where the refund goes; every record it writes (the vector's
//! `changes`, the fee's writes included); and the balances and the app
//! state root after it. The sum of all balances never changes. Each step
//! runs on full state and on a witness of what it touched, and without a
//! record it read it stops the block (`common::leave_one_out`). The steps
//! come from:
//! - `feeLog`: nineteen transactions, each in a block of its own. After
//!   the log, a block's end opens its FeeShare with all of FEE_POOL, which
//!   `FeeShares.unassigned` kept pace with through every charge
//!   (`fees::shares_at_block_end`).
//! - `mixedBlock`: three transactions in one block, then its end: field 13
//!   from their item lengths and `ruUsed`, and FeeMarket after.
//! - `keepLeaveDue`: a KEEP or LEAVE due its fee only when its payer holds
//!   `len x b1 + bound x b2`, each on a fresh tree.
//! - `coverageOrder`: the fee coverage checks that fail on their own, and
//!   the first, which step 9 returns.
//!
//! The fresh trees of `keepLeaveDue` and `coverageOrder` are the log's,
//! with the reference's default balances (P 20, R 5, the others 0) and the
//! case's: the vectors give their roots after, not their records.
//!
//! The TDH day: the log's TdhDay record names a made-up wallet root, and
//! the reference hands IDENTITY_CREATE the day's lists, {E, E2} and {K, B}
//! as its `IS.Day` makes them. The replay answers from those lists, as
//! `spec_handlers.rs` does.
//!
//! Then the end of a block (6.2): the base fees read from FeeMarket under
//! the block's rule set (`fees::base_fees_of`), and the records
//! `fees::end_of_block` writes and deletes with its field 13, over the six
//! rule changes and the block of three transactions. The arithmetic alone
//! is chain-econ's to replay (its `spec_fees.rs`).
//!
//! The file writes amounts past 2^64 as JSON numbers, so the text's long
//! integers are read as strings first (`common::exact`).

mod common;

use std::collections::{BTreeMap, BTreeSet};

use chain_econ::awards::{epoch_v1, VoteWindow, INCLUSION_EPOCHS_V1};
use chain_econ::fees::{encode_resource_uses, FeeResource};
use chain_exec::fees::{self, BlockFees, Fee, FeeRules, FeeStep, RefundTo, ResourceUse};
use chain_exec::tdh::{Actor, DayLists, TdhInputs, TdhLeaf};
use chain_exec::{money, tx, typed, Block, Env, ExecError, Fail, Params, TxOutcome};
use chain_state::keys::{self, family, HolderKind};
use chain_state::state::{StateView, StateWrite};
use chain_state::{Overlay, Recorder, State};
use chain_tx::envelope::{admit, Admitted};
use chain_tx::hash::{address_word, hex, keccak256, unhex, unhex32, B32};
use chain_tx::ids::{self, kind};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use common::int;
use serde_json::Value as Json;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&common::exact(&std::fs::read_to_string(&path).unwrap())).unwrap()
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn code(v: &Json) -> u16 {
    u16::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// The activation day of the vectors' schedule (SC.ACTIVATION_DAY_V2).
const ACT: u32 = 20_769;
const ONE: u128 = 1_000_000_000_000_000_000;

fn wallet(x: &str) -> [u8; 20] {
    Wallet::from_seed(format!("P61 fee wallet {x}").as_bytes()).address()
}

fn principal(x: &str) -> B32 {
    match x {
        "SA" => keccak256(b"P61 fee shared account SA"),
        x => keccak256(format!("P61 fee principal {x}").as_bytes()),
    }
}

/// Step 9's terms, whether the transaction counts against its account's
/// daily allowance, and the outcome.
type Ran = (Option<Fee>, bool, TxOutcome);

/// The reference's `IS.Day(N, clusters)`: each wallet's TDH 1,000 plus its
/// address's first byte. Answered from the lists alone, whatever root the
/// day's record names.
struct Day {
    leaves: Vec<TdhLeaf>,
}

impl Day {
    fn of(clusters: &[&[[u8; 20]]]) -> Day {
        let mut leaves = Vec::new();
        for c in clusters {
            let mut ws = c.to_vec();
            ws.sort();
            let (head, count) = (chain_tx::hash::uint_word(64), chain_tx::hash::uint_word(ws.len() as u128));
            let words: Vec<B32> = ws.iter().map(address_word).collect();
            let t = chain_tx::hash::tag("6529.TdhIdentity.v1");
            let mut parts: Vec<&[u8]> = vec![&t, &head, &count];
            parts.extend(words.iter().map(|w| &w[..]));
            let cid = chain_tx::hash::keccak256_parts(&parts);
            let total: u64 = ws.iter().map(|w| 1_000 + u64::from(w[0])).sum();
            leaves.extend(ws.iter().map(|w| TdhLeaf {
                wallet: *w,
                cid,
                identity_tdh: total,
                wallet_tdh: 1_000 + u64::from(w[0]),
                wallet_count: ws.len() as u8,
            }));
        }
        leaves.sort_by_key(|l| l.wallet);
        Day { leaves }
    }
}

impl TdhInputs for Day {
    fn leaf(&self, _: &DayLists, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        Ok(self.leaves.iter().find(|l| l.wallet == *a).copied())
    }

    fn cluster(&self, _: &DayLists, cid: &B32) -> Result<Vec<TdhLeaf>, ExecError> {
        Ok(self.leaves.iter().filter(|l| l.cid == *cid).copied().collect())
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

    fn leaf_under(&self, _: u32, _: &B32, _: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        // The proposal's lists, the reference's `{TDH_ROOT: {}}`, are empty.
        Ok(None)
    }
}

/// Every Balance record: (holder kind, amount), sorted.
fn balances(s: &State) -> Vec<(u8, u128)> {
    let mut out: Vec<(u8, u128)> = s
        .entries()
        .unwrap()
        .into_iter()
        .filter(|(k, _)| keys::family_of(k) == Some(family::BALANCE))
        .map(|(k, _)| (k[2], typed::get::<typed::Balance, _>(s, &k).unwrap().amount))
        .collect();
    out.sort();
    out
}

fn total(s: &State) -> u128 {
    balances(s).iter().map(|b| b.1).sum()
}

type Change = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);

/// The records that differ between `before` and `after`, by key.
fn changes(before: &State, after: &State) -> Vec<Change> {
    let b: BTreeMap<Vec<u8>, Vec<u8>> = before.entries().unwrap().into_iter().collect();
    let a: BTreeMap<Vec<u8>, Vec<u8>> = after.entries().unwrap().into_iter().collect();
    let ks: BTreeSet<&Vec<u8>> = b.keys().chain(a.keys()).collect();
    ks.into_iter()
        .filter_map(|k| {
            let (x, y) = (b.get(k).cloned(), a.get(k).cloned());
            (x != y).then(|| (k.clone(), x, y))
        })
        .collect()
}

fn listed_changes(v: &Json) -> Vec<Change> {
    let opt = |x: &Json| x.as_str().map(|_| bytes(x));
    let mut out: Vec<Change> =
        v.as_array().unwrap().iter().map(|c| (bytes(&c["stateKey"]), opt(&c["before"]), opt(&c["after"]))).collect();
    out.sort();
    out
}

/// What a fee log's step did.
#[derive(Debug, PartialEq, Eq)]
enum Done {
    Refused,
    Charged { counted: bool },
}

/// What every step of the vectors shares: one block, the proposer key's
/// bucket and the day.
struct Log {
    network: B32,
    block: Block,
    params: Params,
    day: Day,
    fee_rules: FeeRules,
    bucket: (B32, B32),
}

impl Log {
    fn new(v: &Json) -> Log {
        let six = &v["6"];
        let log = &six["feeLog"];
        let network = b32(&v["1"]["network"]["validator2"]["networkId"]);
        let block = Block { height: int(&log["height"]) as u64, time_ms: int(&log["blockTimeMs"]) as u64 };
        let pb = &six["proposerBucket"];
        let bucket = (b32(&pb["account"]), b32(&pb["keyId"]));
        assert_eq!(money::key_bucket(&bucket.0, &bucket.1), b32(&pb["holder"]));
        Log {
            network,
            block,
            params: Params::with_later_ops_at(network, ACT),
            day: Day::of(&[&[wallet("E"), wallet("E2")], &[wallet("K"), wallet("B")]]),
            fee_rules: FeeRules::v1(),
            bucket,
        }
    }

    /// The log's starting tree.
    fn tree(&self, v: &Json) -> State {
        let log = &v["6"]["feeLog"];
        let mut s = State::new();
        for r in log["initialRecords"].as_array().unwrap() {
            s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
        }
        assert_eq!(s.roots().0, b32(&log["initialAppStateRoot"]));
        let day = typed::get::<typed::Meta, _>(&s, &keys::meta()).unwrap().tdh_cycle_current;
        assert_eq!((u64::from(day), day), (self.block.time_ms / 86_400_000, ACT));
        s
    }

    /// The log's tree with the reference's default principal balances, P
    /// 20 and R 5 $fake6529 and the others none, and `bal` over them.
    fn fresh(&self, v: &Json, bal: &[(&str, u128)]) -> State {
        let mut s = self.tree(v);
        let mut amounts = vec![("P", 20 * ONE), ("R", 5 * ONE), ("T", 0), ("U", 0), ("X", 0)];
        for (who, amount) in bal {
            amounts.retain(|x| x.0 != *who);
            amounts.push((who, *amount));
        }
        for (who, amount) in amounts {
            let k = keys::balance(HolderKind::Principal, &principal(who), &ids::asset_fake6529());
            typed::put(&mut s, &k, &typed::Balance { amount }).unwrap();
        }
        s
    }

    /// Steps 1 to 10 of `raw` on `view` at the block's fees `fees`.
    fn run(&self, view: &dyn StateView, raw: &[u8], fees: &BlockFees<'_>) -> Result<Ran, ExecError> {
        let rules = Rules::with_later_ops(self.network);
        let (a, signers) = match tx::admit_signed_at(view, raw, &rules, &self.block, &Native) {
            Ok(x) => x,
            Err(Fail::Rule(r)) => return Ok((None, false, TxOutcome::Inadmissible(r))),
            Err(Fail::Stop(e)) => return Err(e),
        };
        let env = Env {
            block: self.block,
            params: &self.params,
            tdh: &self.day,
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
        };
        let fee = FeeStep::new(fees, signers.fee_allowance, &rules);
        let out = tx::execute_charged(view, &env, &a, &signers.cosigners, &fee)?;
        Ok((fee.terms(), signers.fee_allowance, out))
    }

    fn fees(&self, st: &Json) -> BlockFees<'_> {
        let base_fees: Vec<(u8, u128)> =
            st["baseFees"].as_array().unwrap().iter().enumerate().map(|(i, f)| (i as u8 + 1, int(f))).collect();
        BlockFees {
            fee_rules: &self.fee_rules,
            base_fees,
            ru_so_far: st.get("ruSoFar").map_or(0, int) as u64,
            proposer: self.bucket,
        }
    }

    fn admitted(&self, st: &Json) -> (Vec<u8>, Admitted) {
        let raw = bytes(&st["signedTx"]);
        if let Some(n) = st.get("txBytes") {
            assert_eq!(raw.len() as u128, int(n));
        }
        let a = admit(&raw, &Rules::with_later_ops(self.network)).unwrap();
        assert_eq!(a.tx.tx_id().unwrap(), b32(&st["txId"]));
        (raw, a)
    }

    /// Fee coverage's terms against the step's, and, for a KEEP or LEAVE,
    /// its work bound and `dueAt`.
    fn terms(&self, s: &State, at: &str, st: &Json, a: &Admitted, terms: &Fee) {
        assert_eq!(
            (terms.worst(), terms.reserve(), terms.due(), terms.payer_balance()),
            (int(&st["worst"]), int(&st["reserve"]), st["feeDue"].as_bool().unwrap(), int(&st["payerBalance"])),
            "{at}: the terms"
        );
        if let Some(bound) = st.get("workBound") {
            let has_policy = tx::policy_read_bytes(s, &a.tx.header.principal).unwrap().is_some();
            let least = chain_exec::work::admission_bound(&a.op, &a.tx.signatures, &self.params, has_policy);
            assert_eq!(least.map(u128::from), Some(int(bound)), "{at}");
            assert_eq!(terms.due_at(), Some(int(&st["dueAt"])), "{at}: dueAt");
        }
    }

    /// One step on `s`, which it leaves as the step does.
    fn step(&self, s: &mut State, st: &Json) -> Done {
        let at = st.get("step").or(st.get("name")).and_then(Json::as_str).unwrap().to_string();
        let at = at.as_str();
        let (raw, a) = self.admitted(st);
        let h = &a.tx.header;
        let fees = self.fees(st);
        let total0 = total(s);
        let rec = Recorder::new(&*s);
        let ran = self.run(&rec, &raw, &fees).unwrap();
        let read = rec.keys();
        let mut touched = read.clone();
        let terms = ran.0.unwrap_or_else(|| panic!("{at}: no fee terms: {:?}", ran.2));
        self.terms(s, at, st, &a, &terms);
        let root_after = b32(&st["appStateRoot"]);
        let before = s.copy_full();
        let done = match &ran.2 {
            TxOutcome::Inadmissible(r) => {
                assert_ne!(r.code, 0, "{at}");
                assert_eq!((r.code, u128::from(r.detail)), (code(&st["code"]), int(&st["detail"])), "{at}");
                assert_eq!(s.roots().0, root_after, "{at}: nothing is written or paid");
                Done::Refused
            }
            TxOutcome::Executed(e) => {
                assert_eq!((code(&st["code"]), int(&st["detail"])), (0, 0), "{at}");
                let handler = (code(&st["handlerCode"]), st.get("handlerDetail").map_or(0, int));
                assert_eq!((e.code, u128::from(e.detail)), handler, "{at}: the handler");
                assert_eq!(u128::from(e.ru_used), int(&st["ruUsed"]), "{at}: ruUsed");
                // The meter's opWork, which the log shows unless the meter
                // stopped (0x1009).
                if let Some(w) = st.get("opWork") {
                    assert_eq!(u128::from(e.op_work), int(w), "{at}: opWork");
                }
                assert_eq!(ran.1, st["countedInAllowance"].as_bool().unwrap(), "{at}: counted");
                let c = e.fee.expect("a charge");
                assert_eq!(
                    (c.base, c.tip_room, c.tip, c.charge, c.refund),
                    (int(&st["base"]), int(&st["tipRoom"]), int(&st["tip"]), int(&st["feePaid"]), int(&st["refund"])),
                    "{at}: the charge"
                );
                assert_eq!(c, terms.charge(e.ru_used, e.code).unwrap(), "{at}");
                // Where the refund goes: 6.3's holder, which for a claim
                // the state before it decides.
                let signer = chain_tx::hash::word_address(&h.key_id).unwrap_or_default();
                let to = match terms.payer().refund_to(e.code == 0) {
                    RefundTo::Principal => ("principal", h.principal),
                    RefundTo::NewPrincipal => ("principal", ids::object_id(&a.tx_id, 0, kind::PRINCIPAL)),
                    RefundTo::Address => ("address", h.key_id),
                    RefundTo::Claimable => ("claimable", chain_exec::delivery::account_of(h)),
                    RefundTo::ClaimHolder => match money::bound_to(&before, &signer).unwrap() {
                        Some(p) => ("principal", p),
                        None => ("address", h.key_id),
                    },
                };
                match st["refundTo"].as_array() {
                    None => assert_eq!(c.refund, 0, "{at}"),
                    Some(t) => {
                        let named = t[1].as_str().unwrap();
                        let holder = match (t[0].as_str().unwrap(), named) {
                            (_, n) if n.starts_with("0x") => b32(&t[1]),
                            ("principal", n) => principal(n),
                            (_, n) => address_word(&wallet(n)),
                        };
                        assert_eq!((t[0].as_str().unwrap(), holder), to, "{at}: the refund's holder");
                    }
                }
                touched.extend(e.diff.keys().cloned());
                s.apply(&e.diff).unwrap();
                assert_eq!(changes(&before, s), listed_changes(&st["changes"]), "{at}: what it writes");
                assert_eq!(s.roots().0, root_after, "{at}: the app state root");
                assert_eq!(total(s), total0, "{at}: nothing made or lost");
                let mut listed: Vec<(u8, u128)> = st["balances"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|b| (int(&b["holderKind"]) as u8, int(&b["amount"])))
                    .collect();
                listed.sort();
                assert_eq!(balances(s), listed, "{at}: the balances");
                Done::Charged { counted: ran.1 }
            }
        };
        // A witness of what it touched gives the same, and the same roots
        // after; without a record it read, it stops.
        let (app, reg) = before.roots();
        let mut wit = State::decode_witness(&before.witness(&touched).encode_witness(), &app, &reg).unwrap();
        assert_eq!(self.run(&wit, &raw, &fees).unwrap(), ran, "{at}: witness");
        if let TxOutcome::Executed(e) = &ran.2 {
            wit.apply(&e.diff).unwrap();
            assert_eq!(wit.roots(), s.roots(), "{at}: the witness's roots after");
        }
        common::leave_one_out(&before, &read, &touched, &ran, at, |x| self.run(x, &raw, &fees).ok());
        done
    }
}

#[test]
fn the_fee_log_runs_through_execution() {
    let v = vectors();
    let six = &v["6"];
    assert_eq!(hex(&fees::fee_pool()), six["feePool"].as_str().unwrap());
    let w = Log::new(&v);
    let mut s = w.tree(&v);
    let steps = six["feeLog"]["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 19);
    let opworks = steps.iter().filter(|st| st.get("opWork").is_some()).count();
    assert_eq!(opworks, 14, "the executed steps the meter did not stop");
    let done: Vec<Done> = steps.iter().map(|st| w.step(&mut s, st)).collect();
    let refused = done.iter().filter(|d| **d == Done::Refused).count();
    let counted = done.iter().filter(|d| **d == Done::Charged { counted: true }).count();
    assert_eq!((refused, counted), (5, 1));

    // Then a block's end: FeeShares.unassigned kept pace with FEE_POOL
    // through every charge, so the block's FeeShare opens with all of it.
    let pool = money::balance(&s, HolderKind::System, &fees::fee_pool(), &chain_tx::ids::asset_fake6529()).unwrap();
    assert!(pool > 0);
    let window = VoteWindow { inclusion_epochs: INCLUSION_EPOCHS_V1, epoch: &epoch_v1 };
    let mut o = Overlay::new(&s);
    assert_eq!(
        fees::shares_at_block_end(&mut o, window, w.block.height, 1, &[], &chain_tx::ids::asset_fake6529()),
        Ok(Ok(vec![]))
    );
    let d = o.into_diff();
    s.apply(&d).unwrap();
    let share = typed::get::<typed::FeeShare, _>(&s, &keys::fee_share(w.block.height)).unwrap();
    assert_eq!((share.amount, share.paid), (pool, 0));
    assert_eq!(typed::get::<typed::FeeShares, _>(&s, &keys::fee_shares()).unwrap().unassigned, 0);
}

#[test]
fn a_mixed_block_and_its_end() {
    // A transfer that pays, one whose handler fails (0x1007) and a LEAVE
    // due no fee, in one block; then its end, field 13 from their item
    // lengths and ruUsed.
    let v = vectors();
    let x = &v["6"]["mixedBlock"];
    let w = Log::new(&v);
    let mut s = State::new();
    for r in x["initialRecords"].as_array().unwrap() {
        s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
    }
    assert_eq!(s.roots().0, b32(&x["initialAppStateRoot"]));
    let steps = x["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 3);
    let mut ru = 0;
    for st in steps {
        assert_eq!(st.get("ruSoFar").map(int), Some(ru), "the block's RU before it");
        assert!(matches!(w.step(&mut s, st), Done::Charged { .. }));
        ru += int(&st["ruUsed"]);
    }
    let len: u128 = x["txItemLengths"].as_array().unwrap().iter().map(int).sum();
    let ru_used: u128 = x["txRuUsed"].as_array().unwrap().iter().map(int).sum();
    assert_eq!(ru_used, ru);
    let used = w.fee_rules.block_use(&[(6, len as u64)], ru_used as u64);
    assert_eq!(used.iter().map(|(id, n)| (*id, u128::from(*n))).collect::<Vec<_>>(), by_id(&x["used"]));
    let base = fees::base_fees_of(&s, &w.fee_rules).unwrap();
    assert_eq!(base, by_id(&x["baseFees"]));
    let parent: Vec<u8> = w.fee_rules.resources().iter().map(|r| r.0).collect();
    let mut o = Overlay::new(&s);
    let f13 = fees::end_of_block(&mut o, &w.fee_rules, &parent, &base, &used, 1).unwrap();
    let d = o.into_diff();
    s.apply(&d).unwrap();
    assert_eq!(f13, field_13(&x["field13"]));
    assert_eq!(encode_resource_uses(&f13), bytes(&x["field13Ce"]));
    assert_eq!(fee_market(&s), records(&x["feeMarketAfter"]));
    assert_eq!(s.roots().0, b32(&x["appStateRoot"]));
}

#[test]
fn keep_and_leave_are_due_their_fee_by_the_work_bound() {
    // 6.3: due only when the payer holds len x b1 + bound x b2, whatever
    // maxWork says; each on a fresh tree with U's balance set.
    let v = vectors();
    let w = Log::new(&v);
    let cases = v["6"]["keepLeaveDue"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    // draft B's last two: U holds an AccountPolicy over N and O, MONEY and
    // POLICY each [N, O, ALL(N, O)], so the bound adds the policy read at
    // its CE maximum (5.4) and dueAt rises by 48,264 x b2.
    use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
    let rule = || {
        vec![
            PolicyNode::new(1, vec![], vec![0]),
            PolicyNode::new(1, vec![], vec![1]),
            PolicyNode::new(2, vec![0, 1], vec![]),
        ]
    };
    let members = ["N", "O"].iter().map(|x| PolicyMember { kind: 1, id: address_word(&wallet(x)) }).collect();
    let policy = Policy::from_rules(members, vec![(1, rule()), (2, rule())]);
    let mut done = Vec::new();
    for st in cases {
        let mut s = w.fresh(&v, &[("U", int(&st["payerBalance"]))]);
        if let Some(n) = st.get("policyReadBytes") {
            let rec = typed::AccountPolicy { policy: policy.clone(), pending: None, seq: 0 };
            typed::put(&mut s, &keys::account_policy(&principal("U")), &rec).unwrap();
            let len = tx::policy_read_bytes(&s, &principal("U")).unwrap();
            assert_eq!(len.map(|l| l as u64), n.as_u64(), "the policy record's value");
        }
        done.push(w.step(&mut s, st));
    }
    let free = || Done::Charged { counted: false };
    assert_eq!(done, [free(), free(), Done::Refused, free(), free(), free()]);
    let due: Vec<bool> = cases.iter().map(|c| c["feeDue"].as_bool().unwrap()).collect();
    assert_eq!(due, [true, false, true, false, true, false]);
}

#[test]
fn fee_coverage_runs_its_checks_in_order() {
    // 6.3's checks 2 to 4: each that fails on its own, and step 9 returns
    // the first.
    let v = vectors();
    let w = Log::new(&v);
    let cases = v["6"]["coverageOrder"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for c in cases {
        let at = c["name"].as_str().unwrap();
        let p = int(&c["payerBalance"]);
        let bal: Vec<(&str, u128)> = if c["signer"] == "S" { vec![("P", p)] } else { vec![] };
        let s = w.fresh(&v, &bal);
        let (raw, a) = w.admitted(c);
        let fees = w.fees(c);
        let (terms, _, out) = w.run(&s, &raw, &fees).unwrap();
        let terms = terms.unwrap_or_else(|| panic!("{at}: no terms"));
        w.terms(&s, at, c, &a, &terms);
        let left =
            a.tx.header
                .is_session_key()
                .then(|| fees::fee_budget_left(&s, &a.tx.header.auth_ref, &chain_tx::ids::asset_fake6529()).unwrap());
        assert_eq!(left, (!c["budgetLeft"].is_null()).then(|| int(&c["budgetLeft"])), "{at}: the FEE budget left");
        let faults: Vec<Json> = terms
            .coverage_faults(left)
            .iter()
            .map(|(n, r)| serde_json::json!({"check": n, "code": format!("0x{:04X}", r.code), "detail": r.detail}))
            .collect();
        assert_eq!(serde_json::json!(faults), c["failingChecks"], "{at}");
        let got = match out {
            TxOutcome::Inadmissible(r) => (r.code, r.detail),
            TxOutcome::Executed(_) => (0, 0),
        };
        assert_eq!((got.0, u128::from(got.1)), (code(&c["code"]), int(&c["detail"])), "{at}");
    }
}

fn resource(j: &Json) -> FeeResource {
    FeeResource {
        kind: int(&j["kind"]) as u8,
        section_id: int(&j["sectionId"]) as u16,
        target_per_slot: int(&j["targetPerSlot"]) as u64,
        max_per_block: int(&j["maxPerBlock"]) as u64,
        min_base_fee: int(&j["minBaseFee"]),
        change_denominator: int(&j["changeDenominator"]) as u16,
    }
}

/// A rule set's fee resources, `{"id": FeeResource}`.
fn rules(j: &Json) -> FeeRules {
    let mut rs: Vec<(u8, FeeResource)> =
        j.as_object().unwrap().iter().map(|(id, r)| (id.parse().unwrap(), resource(r))).collect();
    rs.sort_by_key(|r| r.0);
    FeeRules::new(rs).unwrap()
}

/// `{"id": n}` as `(id, n)` ascending.
fn by_id(j: &Json) -> Vec<(u8, u128)> {
    let mut out: Vec<(u8, u128)> = j.as_object().unwrap().iter().map(|(id, n)| (id.parse().unwrap(), int(n))).collect();
    out.sort_by_key(|x| x.0);
    out
}

fn field_13(j: &Json) -> Vec<ResourceUse> {
    j.as_array()
        .unwrap()
        .iter()
        .map(|e| ResourceUse {
            resource: int(&e["resource"]) as u8,
            used: int(&e["used"]) as u64,
            base_fee: int(&e["baseFee"]),
        })
        .collect()
}

/// FeeMarket records as `(stateKey, valueBytes)`, sorted.
fn records(j: &Json) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out: Vec<(Vec<u8>, Vec<u8>)> =
        j.as_array().unwrap().iter().map(|r| (bytes(&r["stateKey"]), bytes(&r["valueBytes"]))).collect();
    out.sort();
    out
}

/// The FeeMarket records `s` holds.
fn fee_market(s: &State) -> Vec<(Vec<u8>, Vec<u8>)> {
    s.entries().unwrap().into_iter().filter(|(k, _)| keys::family_of(k) == Some(family::FEE_MARKET)).collect()
}

/// One block's end over FeeMarket records `before`: the base fees it ran
/// at, read from the records under `rules`; field 13 and the records
/// `fees::end_of_block` leaves, on full state and on a witness.
fn end_of_block(
    at: &str,
    rules: &FeeRules,
    before: &Json,
    used: &[(u8, u64)],
    gap: u64,
) -> (Vec<(u8, u128)>, Vec<ResourceUse>, State) {
    let mut s = State::new();
    for (k, val) in records(before) {
        s.set(&k, val).unwrap();
    }
    let parent: Vec<u8> = records(before).iter().map(|(k, _)| k[2]).collect();
    let step = |view: &dyn StateView| -> Result<_, ExecError> {
        let base = fees::base_fees_of(view, rules)?;
        let mut o = Overlay::new(view);
        let f13 = fees::end_of_block(&mut o, rules, &parent, &base, used, gap)?;
        Ok((base, f13, o.into_diff()))
    };
    let rec = Recorder::new(&s);
    let did = step(&rec).unwrap();
    let mut touched = rec.keys();
    touched.extend(did.2.keys().cloned());
    let (app, reg) = s.roots();
    let mut wit = State::decode_witness(&s.witness(&touched).encode_witness(), &app, &reg).unwrap();
    assert_eq!(step(&wit).unwrap(), did, "{at}: witness");
    common::leave_one_out(&s, &rec.keys(), &touched, &did, at, |x| step(x).ok());
    s.apply(&did.2).unwrap();
    wit.apply(&did.2).unwrap();
    assert_eq!(wit.roots(), s.roots(), "{at}: the witness's roots after");
    (did.0, did.1, s)
}

/// Six blocks across rule changes: a raised floor; a lowered floor, which
/// lowers no fee by itself; a changed changeDenominator; a resource added
/// and one dropped (its FeeMarket record deleted), each at the first block
/// of a rule version that registers resource 3 or no longer does; and a
/// lowered maximum two slots after the parent.
#[test]
fn rule_changes_end_their_blocks() {
    let v = vectors();
    let cases = v["6"]["ruleChanges"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    for c in cases {
        let at = c["name"].as_str().unwrap();
        let rules = rules(&c["feeResources"]);
        let f13 = field_13(&c["field13"]);
        let used: Vec<(u8, u64)> = f13.iter().map(|u| (u.resource, u.used)).collect();
        let gap = int(&c["slotsSinceParent"]) as u64;
        let (base, got, after) = end_of_block(at, &rules, &c["feeMarketBefore"], &used, gap);
        assert_eq!(base, by_id(&c["baseFees"]), "{at}: the block's base fees");
        assert_eq!(got, f13, "{at}: field 13");
        assert_eq!(encode_resource_uses(&got), bytes(&c["field13Ce"]), "{at}");
        assert_eq!(fee_market(&after), records(&c["feeMarketAfter"]), "{at}: FeeMarket after");
        assert_eq!(fees::base_fees_of(&after, &rules).unwrap(), by_id(&c["nextBaseFees"]), "{at}: the next block's");
    }
}

/// A block of three transactions one slot after its parent: its use from
/// the items' lengths and their `ruUsed` (6.1), field 13 and FeeMarket
/// after.
#[test]
fn a_block_of_three_ends() {
    let v = vectors();
    let x = &v["6"]["field13"];
    let rules = FeeRules::v1();
    let len: u128 = x["txItemLengths"].as_array().unwrap().iter().map(int).sum();
    let ru: u128 = x["txRuUsed"].as_array().unwrap().iter().map(int).sum();
    let used = rules.block_use(&[(6, len as u64)], ru as u64);
    assert_eq!(used.iter().map(|(id, n)| (*id, u128::from(*n))).collect::<Vec<_>>(), by_id(&x["used"]));
    let (base, f13, after) = end_of_block("field13", &rules, &x["feeMarketBefore"], &used, 1);
    assert_eq!(base, by_id(&x["baseFees"]));
    assert_eq!(f13, field_13(&x["field13"]));
    assert_eq!(encode_resource_uses(&f13), bytes(&x["field13Ce"]));
    assert_eq!(fee_market(&after), records(&x["feeMarketAfter"]));
}

#[test]
fn a_block_with_no_fee_market_runs_at_the_floors() {
    // Before any block has ended, FeeMarket holds nothing: the first
    // block's base fees are the floors.
    let rules = FeeRules::v1();
    assert_eq!(fees::base_fees_of(&State::new(), &rules).unwrap(), rules.first_base_fees());
}
