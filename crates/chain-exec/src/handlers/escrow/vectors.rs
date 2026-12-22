//! `vectors-escrow.json` (P61 "Escrow: rule version 11", the reference's
//! `vectors_escrow.py` from `escrow.py` at the reference
//! draft A; the fixture manifest) replayed through this crate's step 6 and
//! handlers: each step's code and detail, a transaction's opWork, an
//! item's case and price, and the balances, escrows and burned totals
//! after it. A "set" step replaces the Decision, Result and Entry records
//! with its lists, so a decision it leaves out is deleted.
//! `escrowWhoPays`'s steps carry a fee: step 8's signer rule for a shared
//! account first (chain-tx's `envelope::resolve`, 0x0205), then a payer
//! chosen by rule version 7's one-payer rule as step 9 chooses it
//! (`fees::wallet_payer`); its reservation leaves the payer before the
//! handler and its charge stays whatever the handler does. The model keeps
//! no state tree, so no root is compared. Template 2's logs and steps run
//! where `PRIZE` says this crate has template 2.

use chain_state::keys::{self, HolderKind};
use chain_state::queue::{self, Item};
use chain_state::records;
use chain_state::state::StateScan;
use chain_state::{Overlay, State};
use chain_tx::envelope::{Account, Admitted, SignedTx};
use chain_tx::escrow::{EscrowCancel, EscrowCreate, EscrowFund, EscrowPayout, EscrowRefund, EscrowRelease};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader};
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use serde_json::Value;

use crate::error::Fail;
use crate::handlers::testkit::{NO_ORDINAL, NO_TDH};
use crate::handlers::Cx;
use crate::meter::Meter;
use crate::money;
use crate::params::{Block, Env, Params};
use crate::signer::Signer;
use crate::typed::{self, Asset, Balance, Decision, Entry, Escrow, Principal, ResultRecord, Winner};

/// Whether this crate runs template 2, DECISION_PRIZE.
const PRIZE: bool = true;

fn file() -> Value {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-escrow.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    chain_tx::hash::unhex(v.as_str().unwrap()).unwrap()
}

fn b32(v: &Value) -> B32 {
    bytes(v).try_into().unwrap()
}

fn a20(v: &Value) -> [u8; 20] {
    bytes(v).try_into().unwrap()
}

/// A number, or a decimal string past 2^53.
fn n(v: &Value) -> u128 {
    match v {
        Value::String(s) => s.parse().unwrap(),
        v => u128::from(v.as_u64().unwrap()),
    }
}

fn rules_of(log: &Value) -> Rules {
    let r = &log["rules"];
    // Rule version 7's rule set and price table, which escrow's row keeps.
    let prize = PRIZE && r["escrowPrize"].as_bool().unwrap();
    let mut x = chain_tx::escrow::opened(Rules::row7_preview([0; 32]), prize);
    x.currency_asset = b32(&r["currencyAsset"]);
    x.max_amount = n(&r["maxAmount"]);
    x.max_escrow_ms = n(&r["maxEscrowMs"]) as u64;
    x.escrow_settle_margin_ms = n(&r["escrowSettleMarginMs"]) as u64;
    x.escrow_end_retries = n(&r["escrowEndRetries"]) as u8;
    x
}

/// A "set" step: the Decision, Result and Entry records become its lists,
/// those it leaves out deleted, and its principals are written.
fn set_records(s: &mut State, v: &Value) {
    for family in [keys::family::DECISION, keys::family::RESULT, keys::family::ENTRY] {
        for (k, _) in s.range(&family.to_be_bytes(), None, usize::MAX).unwrap() {
            records::remove(s, &k).unwrap();
        }
    }
    put_records(s, v);
}

/// The Principal, Decision, Result and Entry records a step lists.
fn put_records(s: &mut State, v: &Value) {
    for p in v["principals"].as_array().into_iter().flatten() {
        let pr = Principal {
            kind: n(&p["kind"]) as u8,
            status: n(&p["status"]) as u8,
            anchor: a20(&p["anchor"]),
            wallets: 1,
            ..Principal::default()
        };
        typed::put(s, &keys::principal(&b32(&p["id"])), &pr).unwrap();
    }
    for d in v["decisions"].as_array().into_iter().flatten() {
        let config = chain_tx::wave_ops::DecisionConfig {
            kind: n(&d["kind"]) as u8,
            first_result: n(&d["firstResult"]) as u64,
            ..Default::default()
        };
        let rec = Decision {
            config,
            status: n(&d["status"]) as u8,
            phase: n(&d["phase"]) as u8,
            next_result_time: n(&d["nextResultTime"]) as u64,
            ..Decision::default()
        };
        typed::put(s, &keys::decision(&b32(&d["id"])), &rec).unwrap();
    }
    for r in v["results"].as_array().into_iter().flatten() {
        let settled = n(&r["settledHeight"]) as u64;
        let winners = r["winners"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| Winner { entry_id: b32(&w["entryId"]), rank: n(&w["rank"]) as u8, ..Winner::default() })
            .collect();
        let rec = ResultRecord {
            status: n(&r["status"]) as u8,
            settled_height: settled,
            stage: if settled != 0 { 3 } else { 1 },
            winners,
            ..ResultRecord::default()
        };
        typed::put(s, &keys::result(&b32(&r["id"]), n(&r["d"]) as u64), &rec).unwrap();
    }
    for e in v["entries"].as_array().into_iter().flatten() {
        let rec = Entry { author: b32(&e["author"]), status: 2, ..Entry::default() };
        typed::put(s, &keys::entry(&b32(&e["id"])), &rec).unwrap();
    }
}

/// The log's starting state, and the currency's Asset record, which a burn
/// adds to.
fn pre(log: &Value, cur: &B32) -> State {
    let mut s = State::new();
    let p = &log["pre"];
    let mut issued = 0u128;
    for b in p["balances"].as_array().unwrap() {
        let kind = HolderKind::from_u8(n(&b["holderKind"]) as u8).unwrap();
        money::credit(&mut s, kind, &b32(&b["holder"]), &b32(&b["asset"]), n(&b["amount"])).unwrap();
        issued += n(&b["amount"]);
    }
    let asset = Asset { kind: 1, decimals: 18, issued, ..Asset::default() };
    typed::put(&mut s, &keys::asset(cur), &asset).unwrap();
    put_records(&mut s, p);
    s
}

fn payouts(v: &Value) -> Vec<EscrowPayout> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| EscrowPayout { rank: n(&x["rank"]) as u8, payee: a20(&x["payee"]), amount: n(&x["amount"]) })
        .collect()
}

fn op_of(op_type: u16, b: &Value) -> Op {
    let id = || b32(&b["escrowId"]);
    match op_type {
        0x0B01 => Op::EscrowCreate(Box::new(EscrowCreate {
            template: n(&b["template"]) as u16,
            asset_id: b32(&b["assetId"]),
            target: n(&b["target"]),
            initial_amount: n(&b["initialAmount"]),
            controller_kind: n(&b["controllerKind"]) as u8,
            controller: b32(&b["controller"]),
            decision_id: b32(&b["decisionId"]),
            result_time: n(&b["resultTime"]) as u64,
            deadline: n(&b["deadline"]) as u64,
            refund_to: a20(&b["refundTo"]),
            payouts: payouts(&b["payouts"]),
        })),
        0x0B02 => Op::EscrowFund(EscrowFund { escrow_id: id(), amount: n(&b["amount"]) }),
        0x0B03 => Op::EscrowRelease(EscrowRelease { escrow_id: id() }),
        0x0B04 => Op::EscrowRefund(EscrowRefund { escrow_id: id() }),
        0x0B05 => Op::EscrowCancel(EscrowCancel { escrow_id: id() }),
        c => panic!("0x{c:04X}"),
    }
}

/// A transaction's (code, detail, opWork): step 6, which charges nothing,
/// then the handler on a copy kept only when it succeeds; a failed
/// handler's opWork is what it metered to the failure.
fn run_tx(s: &mut State, step: &Value, params: &Params, at: &str) -> (u16, u32, Option<u64>) {
    let op_type = n(&step["opType"]) as u16;
    let op = op_of(op_type, &step["body"]);
    let a = a20(&step["signer"]["address"]);
    let p = b32(&step["signer"]["principal"]);
    let header = TxHeader {
        principal: p,
        key_type: 1,
        key_id: address_word(&a),
        not_before: n(&step["header"]["notBefore"]) as u64,
        ..TxHeader::default()
    };
    if let Err(r) = op.check(&header, &params.rules) {
        return (r.code, r.detail, None);
    }
    let signer = if p == ZERO32 { Signer::PreIdentity { address: a } } else { Signer::Wallet { address: a } };
    let block = Block { height: n(&step["block"]["height"]) as u64, time_ms: n(&step["block"]["timeMs"]) as u64 };
    let tx_id = b32(&step["txId"]);
    let meter = Meter::new(u64::MAX, 0, 0);
    meter.add(crate::work::base_op_work_in(op_type, &params.rules).unwrap()).unwrap();
    let cx = Cx {
        header: &header,
        tx_id: &tx_id,
        signer: &signer,
        block: &block,
        params,
        tdh: &NO_TDH,
        rosters: &crate::consensus::NoRosters,
        meter: &meter,
        fee: None,
        entry_ordinal: &NO_ORDINAL,
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    let mut o = Overlay::new(&*s);
    match crate::handlers::run(&mut o, &cx, &op) {
        Ok(()) => {
            let d = o.into_diff();
            s.apply(&d).unwrap();
            (0, 0, Some(meter.op_work()))
        }
        Err(Fail::Rule(r)) => (r.code, r.detail, Some(meter.op_work())),
        Err(Fail::Stop(e)) => panic!("{at}: the block stops: {e:?}"),
    }
}

/// A step with a fee (`escrowWhoPays`): step 6 first, then 6.3's payer as
/// step 9 chooses it, which must hold the step's `reserve` (0x0305, detail
/// 0, inadmissible); then the reservation leaves it, the handler runs on
/// what is left, and the step's `charge` stays while the rest returns to
/// the payer. Returns the code, the detail, the opWork and the payer.
fn run_paid(s: &mut State, step: &Value, params: &Params, at: &str) -> (u16, u32, Option<u64>, Option<(u8, B32)>) {
    let op_type = n(&step["opType"]) as u16;
    let op = op_of(op_type, &step["body"]);
    let a = a20(&step["signer"]["address"]);
    let p = b32(&step["signer"]["principal"]);
    let header = TxHeader { principal: p, key_type: 1, key_id: address_word(&a), ..TxHeader::default() };
    if let Err(r) = op.check(&TxHeader { not_before: n(&step["header"]["notBefore"]) as u64, ..header }, &params.rules)
    {
        return (r.code, r.detail, None, None);
    }
    // Step 8's signer rule (1.9): a shared account signs its own five
    // operations only, so an escrow operation naming one fails there, free.
    if p != ZERO32 && typed::get::<Principal, _>(&*s, &keys::principal(&p)).unwrap().kind == Principal::SHARED {
        let entry = SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] };
        let tx = SignedTx {
            network_id: [0; 32],
            header,
            op_type,
            op_version: 1,
            body: op.to_value(),
            signatures: vec![entry],
        };
        let a = Admitted { tx, op, tx_id: b32(&step["txId"]), size: 0 };
        let policy = chain_tx::shared::Policy { version: 1, members: vec![], nodes: vec![] };
        match chain_tx::envelope::resolve(&a, &[], Account::Shared(&policy)) {
            Err(r) => return (r.code, r.detail, None, None),
            Ok(_) => panic!("{at}: a shared account's escrow operation passed step 8"),
        }
    }
    let (reserve, charge) = (n(&step["fee"]["reserve"]), n(&step["fee"]["charge"]));
    let cur = params.currency_asset;
    let payer = match p {
        ZERO32 => (HolderKind::Address, address_word(&a)),
        _ => {
            let held = money::balance(&*s, HolderKind::Principal, &p, &cur).unwrap();
            match crate::fees::wallet_payer(&*s, &params.rules, &header, &op, held, reserve, 0, &|| None).unwrap() {
                Some(w) => (HolderKind::Address, address_word(&w)),
                None => (HolderKind::Principal, p),
            }
        }
    };
    if money::balance(&*s, payer.0, &payer.1, &cur).unwrap() < reserve {
        return (chain_tx::codes::FEE_UNCOVERED, 0, None, None);
    }
    money::debit(s, payer.0, &payer.1, &cur, reserve).unwrap();
    let (code, detail, work) = run_tx(s, step, params, at);
    money::credit(s, payer.0, &payer.1, &cur, reserve - charge).unwrap();
    (code, detail, work, Some((payer.0 as u8, payer.1)))
}

/// An ESCROW_END step: its price, and the case `end` ran at its block.
fn run_item(s: &mut State, step: &Value, params: &Params) -> (u64, u8) {
    let it = Item {
        kind: queue::ESCROW_END,
        due_time: n(&step["dueTime"]) as u64,
        object_ref: b32(&step["escrowId"]),
        data: vec![n(&step["class"]) as u8],
    };
    let block = Block { height: n(&step["block"]["height"]) as u64, time_ms: n(&step["block"]["timeMs"]) as u64 };
    let env = Env { block, params, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL };
    assert!(it.due_time <= block.time_ms, "an item runs once due");
    let mut o = Overlay::new(&*s);
    let case = crate::handlers::escrow::end(&mut o, &it, &env).unwrap();
    let d = o.into_diff();
    s.apply(&d).unwrap();
    (crate::items::item_cost_at(&it, &crate::prices::Prices::of(&params.rules).items()), case)
}

/// Whether the queue holds an ESCROW_END for `id` due at `due`.
fn queued(s: &State, id: &B32, due: u64) -> bool {
    let bucket = due / queue::BUCKET_MS;
    let count = queue::bucket_count(s, queue::EXPIRY, bucket).unwrap();
    (0..count).any(|seq| {
        records::exists(s, &keys::queue_item(queue::EXPIRY, bucket, seq)).unwrap() && {
            let it = queue::item(s, queue::EXPIRY, bucket, seq).unwrap();
            it.kind == queue::ESCROW_END && it.object_ref == *id && it.due_time == due
        }
    })
}

/// The balances, escrows and burned totals after a step.
fn check_after(s: &State, after: &Value, at: &str) {
    let mut want: Vec<(u8, B32, B32, u128)> = after["balances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| (n(&b["holderKind"]) as u8, b32(&b["holder"]), b32(&b["asset"]), n(&b["amount"])))
        .collect();
    want.sort();
    let mut got: Vec<(u8, B32, B32, u128)> = s
        .range(&keys::family::BALANCE.to_be_bytes(), None, usize::MAX)
        .unwrap()
        .iter()
        .map(|(k, _)| {
            let amount = typed::get::<Balance, _>(s, k).unwrap().amount;
            (k[2], k[3..35].try_into().unwrap(), k[35..67].try_into().unwrap(), amount)
        })
        .collect();
    got.sort();
    assert_eq!(got, want, "{at}: balances");
    let want_escrows = after["escrows"].as_array().unwrap();
    let held = s.range(&keys::family::ESCROW.to_be_bytes(), None, usize::MAX).unwrap().len();
    assert_eq!(held, want_escrows.len(), "{at}: escrows");
    for w in want_escrows {
        let e = typed::get::<Escrow, _>(s, &keys::escrow(&b32(&w["id"]))).unwrap();
        let want = Escrow {
            template: n(&w["template"]) as u16,
            funder: a20(&w["funder"]),
            controller_kind: n(&w["controllerKind"]) as u8,
            controller: b32(&w["controller"]),
            asset_id: b32(&w["assetId"]),
            target: n(&w["target"]),
            funded: n(&w["funded"]),
            status: n(&w["status"]) as u8,
            decision_id: b32(&w["decisionId"]),
            result_time: n(&w["resultTime"]) as u64,
            deadline: n(&w["deadline"]) as u64,
            refund_to: a20(&w["refundTo"]),
            end_runs: n(&w["endRuns"]) as u8,
            payouts: payouts(&w["payouts"]),
        };
        assert_eq!(e, want, "{at}: escrow");
    }
    for b in after["burned"].as_array().unwrap() {
        let asset = typed::get::<Asset, _>(s, &keys::asset(&b32(&b["asset"]))).unwrap();
        assert_eq!(asset.burned, n(&b["amount"]), "{at}: burned");
    }
}

#[test]
fn the_reference_vectors() {
    let v = file();
    let prices = &v["prices"];
    let w1 = Rules::row7_preview([0; 32]);
    assert_eq!(n(&prices["credit"]) as u64, chain_tx::work::escrow::credit(w1.prices()));
    assert_eq!(n(&prices["read"]) as u64, chain_tx::work::escrow::read(w1.prices()));
    assert_eq!(n(&prices["start"]) as u64, chain_tx::work::escrow::END_START);
    assert_eq!(n(&prices["endClass2"]) as u64, chain_tx::work::escrow::END_CLASS_2);
    assert_eq!(n(&prices["prizeItems"]) as u64, chain_tx::work::escrow::prize_items(7));
    let (mut logs, mut steps) = (0, 0);
    for log in v["logs"].as_array().unwrap() {
        let name = log["name"].as_str().unwrap();
        if log["template2"].as_bool().unwrap() && !PRIZE {
            continue;
        }
        let mut rules = rules_of(log);
        let mut s = pre(log, &rules.currency_asset.clone());
        for (i, step) in log["steps"].as_array().unwrap().iter().enumerate() {
            let at = format!("{name} step {i} ({})", step["label"].as_str().unwrap_or(""));
            if step["template2"].as_bool() == Some(true) && !PRIZE {
                continue;
            }
            let params = Params::new(rules.clone());
            match step["kind"].as_str().unwrap() {
                "tx" => {
                    let (code, detail, work) = run_tx(&mut s, step, &params, &at);
                    let e = &step["expect"];
                    assert_eq!((code, detail), (n(&e["code"]) as u16, n(&e["detail"]) as u32), "{at}");
                    assert_eq!(work, e.get("opWork").map(|w| n(w) as u64), "{at}: opWork");
                    check_after(&s, &step["after"], &at);
                }
                "paid" => {
                    let (code, detail, work, paid_by) = run_paid(&mut s, step, &params, &at);
                    let e = &step["expect"];
                    assert_eq!((code, detail), (n(&e["code"]) as u16, n(&e["detail"]) as u32), "{at}");
                    assert_eq!(work, e.get("opWork").and_then(|w| w.as_u64()), "{at}: opWork");
                    let want = e.get("paidBy").map(|b| (n(&b["holderKind"]) as u8, b32(&b["holder"])));
                    assert_eq!(paid_by, want, "{at}: who pays");
                    check_after(&s, &step["after"], &at);
                }
                "item" => {
                    let (price, case) = run_item(&mut s, step, &params);
                    assert_eq!(price, n(&step["expect"]["price"]) as u64, "{at}: price");
                    assert_eq!(u128::from(case), n(&step["expect"]["case"]), "{at}: case");
                    if n(&step["expect"]["case"]) == 5 {
                        // A day after its due time, or the block's time when
                        // later: the next day bucket.
                        let next = n(&step["dueTime"]) as u64 + 86_400_000;
                        let due = next.max(n(&step["block"]["timeMs"]) as u64);
                        assert!(queued(&s, &b32(&step["escrowId"]), due), "{at}: postponed");
                    }
                    check_after(&s, &step["after"], &at);
                }
                "set" => set_records(&mut s, step),
                "rules" => rules.currency_asset = b32(&step["currencyAsset"]),
                k => panic!("{at}: step kind {k}"),
            }
            steps += 1;
        }
        logs += 1;
    }
    assert_eq!((logs, steps), if PRIZE { (13, 155) } else { (6, 86) });
}
