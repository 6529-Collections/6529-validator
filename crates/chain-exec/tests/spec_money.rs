//! CHAIN-SPEC 1.10 and 1.11's vectors (`vectors.json` section "1":
//! `pending`, `payout` and `moreTx`), as chain-tx pins them in
//! `vectors/spec/chain-spec-vectors.json`.
//!
//! - `pending`: a log of credits from principal P, each through this
//!   crate's BALANCE_TRANSFER handler and through `money::credit_address`
//!   (the two must write the same), with its outcome and the app root
//!   after it; a claim through PENDING_CLAIM's step 9 and handler; and the
//!   expiry bucket's run of the queue, which returns every unclaimed item.
//! - `moreTx`: the signed PENDING_CLAIM, run from admission on the log's
//!   state once the address holds two items; the signed PAYOUT_SET, on the
//!   payout vectors' state.
//! - `payout`: PAYOUT_SET's refusals, the records two routes write, a
//!   PAYOUT_SET over a route that is due but not yet promoted, and the
//!   settles: the split of 10^19 + 7 and its four settles, and the logs
//!   (statusLog, budgetLog, dayLog, readLog, sharedRecipient, emptyRoute),
//!   each settle step through `settle::pay_principal` (`pay_buckets`).
//!
//! Each step of the pending and payout logs is one block, with its
//! `timeMs` and `height`; the height numbers what a step binds or
//! proves. The signed transactions run at `tau`, the claim transaction's
//! `notBefore` plus a minute.

use chain_exec::handlers::{payout, pending, transfer, Cx};
use chain_exec::meter::{Meter, Metered, UNMETERED};
use chain_exec::money::{self, Credited};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AddressBinding, PayoutRoute, Pending, PendingCount};
use chain_exec::{bindings, items, settle, tx, Block, Env, Fail, Params, Signer, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::state::{Diff, StateWrite};
use chain_state::{records, Overlay, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::admit;
use chain_tx::hash::{address_word, hex, keccak256, unhex, unhex32, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids;
use chain_tx::ops::{BalanceTransfer, PayoutRecipient, PayoutSet, PendingClaim, RECIPIENT_ADDRESS};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use serde_json::{json, Value as Json};
use std::collections::BTreeMap;

const DAY: u64 = 86_400_000;

fn section_1() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let all: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    all["1"].clone()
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

fn label(s: &str) -> B32 {
    keccak256(s.as_bytes())
}

fn label_address(s: &str) -> [u8; 20] {
    label(s)[..20].try_into().unwrap()
}

fn load(records: &Json) -> State {
    let mut s = State::new();
    for r in records.as_array().unwrap() {
        s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
    }
    s
}

fn network(v: &Json) -> B32 {
    b32(&v["network"]["validator2"]["networkId"])
}

/// The time the vectors' credits are made: the claim transaction's
/// `notBefore` plus 60,000 ms.
fn tau(v: &Json) -> u64 {
    let a = admit(&bytes(&v["moreTx"]["PENDING_CLAIM"]["signedTx"]), &Rules::with_later_ops(network(v))).unwrap();
    a.tx.header.not_before + 60_000
}

fn p() -> B32 {
    label("P61 multisig principal P")
}

fn q() -> B32 {
    label("P61 multisig principal Q")
}

/// A wallet of P signs; the header names P.
fn wallet_cx<'a>(
    h: &'a TxHeader,
    w: &'a Signer,
    block: &'a Block,
    params: &'a Params,
    tdh: &'a HeldLists,
    meter: &'a Meter,
) -> Cx<'a> {
    static ORDINAL: chain_exec::EntryOrdinal = chain_exec::EntryOrdinal::new();
    Cx {
        header: h,
        tx_id: &[0x7d; 32],
        signer: w,
        block,
        params,
        tdh,
        rosters: &chain_exec::consensus::NoRosters,
        meter,
        fee: None,
        entry_ordinal: &ORDINAL,
        cosigners: &[],
        signer_key: None,
        signed: &[],
    }
}

thread_local! {
    /// The last handler's meter, as the pending log shows it: its opWork
    /// and its new state bytes, 0 after a failure.
    static LAST: std::cell::Cell<Option<(u64, u64)>> = const { std::cell::Cell::new(None) };
}

/// 5.4's meter as the vectors count it, one secp256k1 signature and no
/// envelope state, with the operation's opWork added as it starts.
fn vector_meter(op_type: u16) -> Meter {
    let m = Meter::new(u64::MAX, 90_000, 50);
    m.add(chain_exec::work::base_op_work_in(op_type, &chain_tx::rules::Rules::with_later_ops([0; 32])).unwrap())
        .unwrap();
    m
}

/// One credit from `sender`: through BALANCE_TRANSFER's handler and
/// through `money::credit_address`, which must write the same. Returns the
/// outcome as the vectors write it, and the writes.
fn send_from(
    s: &State,
    sender: B32,
    to: [u8; 20],
    amount: u128,
    block: &Block,
    params: &Params,
) -> (Json, chain_state::state::Diff) {
    let tdh = HeldLists::new();
    let h = TxHeader { principal: sender, key_type: 1, key_id: address_word(&[0xaa; 20]), ..TxHeader::default() };
    let w = Signer::Wallet { address: [0xaa; 20] };
    let body = BalanceTransfer {
        asset_id: ids::asset_fake6529(),
        amount,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&to),
        memo: ZERO32,
    };
    let mut by_handler = Overlay::new(s);
    let m = vector_meter(chain_tx::ops::code::BALANCE_TRANSFER);
    let handled = transfer::transfer(
        &mut Metered::new(&mut by_handler, s, &m),
        &wallet_cx(&h, &w, block, params, &tdh, &m),
        &body,
    );
    LAST.set(Some((m.op_work(), if handled.is_ok() { m.state_bytes() } else { 0 })));
    let mut direct = Overlay::new(s);
    let credited = money::credit_address(&mut direct, &to, amount, &sender, block, params);
    let out = match credited {
        Ok(c) => {
            money::debit(&mut direct, HolderKind::Principal, &sender, &chain_tx::ids::asset_fake6529(), amount)
                .unwrap();
            let pends = matches!(c, Credited::Pending(_));
            assert_eq!(handled, Ok(()));
            assert_eq!(m.op_work(), 13_200 + if pends { 5_000 } else { 0 }, "5,000 for a credit that pends");
            assert_eq!(by_handler.diff(), direct.diff(), "the handler writes what the credit and debit write");
            match c {
                Credited::Principal(id) => json!({"to": "principal", "id": hex(&id)}),
                Credited::Address => json!({"to": "address", "id": hex(&to)}),
                Credited::Pending(id) => json!({"to": "pending", "id": hex(&id)}),
            }
        }
        Err(Fail::Rule(r)) => {
            assert_eq!(handled, Err(Fail::Rule(r)));
            json!({"refused": format!("0x{:04X}", r.code)})
        }
        Err(e) => panic!("{e:?}"),
    };
    (out, direct.into_diff())
}

/// A credit from P, applied; a pending credit's id joins `ids`.
fn credit(s: &mut State, ids: &mut Vec<B32>, to: [u8; 20], x: u128, block: &Block, params: &Params) -> Json {
    credit_from(s, ids, p(), to, x, block, params)
}

/// `credit` from `sender`.
fn credit_from(
    s: &mut State,
    ids: &mut Vec<B32>,
    sender: B32,
    to: [u8; 20],
    x: u128,
    block: &Block,
    params: &Params,
) -> Json {
    let (out, diff) = send_from(s, sender, to, x, block, params);
    s.apply(&diff).unwrap();
    if out["to"] == "pending" {
        ids.push(b32(&out["id"]));
    }
    out
}

/// The pending log's steps, replayed until `stop` steps have run (all of
/// them for `None`). Returns the state.
fn replay_pending(stop: Option<usize>) -> State {
    let v = section_1();
    let pv = &v["pending"];
    let log = pv["log"].as_array().unwrap();
    let mut s = load(&log[0]["initialRecords"]);
    let a = |k: &str| addr(&pv["addresses"][k]);
    let (unproven, proven, contract, e_wallet) = (a("unproven"), a("proven"), a("contract"), a("E"));
    let g_wallet = a("G");
    assert_eq!(g_wallet, label_address("P61 a cluster wallet that never signs"));
    assert_eq!(proven, label_address("P61 proven address"));
    let loose = Params::new(chain_tx::rules::Rules {
        min_pending_amount: 1,
        ..chain_tx::rules::Rules::with_later_ops([0; 32])
    });
    let tight =
        Params { rules: chain_tx::rules::Rules { max_pending_per_sender: 3, ..loose.rules.clone() }, ..loose.clone() };
    let dust = Params::new(chain_tx::rules::Rules {
        min_pending_amount: 10,
        ..chain_tx::rules::Rules::with_later_ops([0; 32])
    });
    let mut ids: Vec<B32> = vec![];
    for (i, e) in log[1..].iter().enumerate() {
        if stop == Some(i) {
            return s;
        }
        let step = e["step"].as_str().unwrap();
        let block = step_block(e);
        LAST.set(None);
        let got = match i {
            0 => credit(&mut s, &mut ids, label_address("P61 a wallet bound to Q"), 1, &block, &loose),
            1 => credit(&mut s, &mut ids, proven, 2, &block, &loose),
            2 => credit(&mut s, &mut ids, unproven, 3, &block, &loose),
            3 => credit(&mut s, &mut ids, unproven, 4, &block, &loose),
            4 => {
                let claimed = claim(&mut s, unproven, ids[0], &block).unwrap();
                json!({"claimed": u64::try_from(claimed).unwrap()})
            }
            5 => credit(&mut s, &mut ids, unproven, 5, &block, &loose),
            6 => credit(&mut s, &mut ids, contract, 6, &block, &loose),
            7 => {
                let r = claim(&mut s, unproven, ids[2], &block).unwrap_err();
                assert_eq!(r, Reject::field(codes::NOT_PENDING_RECIPIENT, 1, 1));
                json!({"refused": format!("0x{:04X}", r.code)})
            }
            8 => credit(&mut s, &mut ids, label_address("P61 another unproven"), 7, &block, &tight),
            9 => credit(&mut s, &mut ids, label_address("P61 a fourth unproven"), 8, &block, &tight),
            10 => credit(&mut s, &mut ids, label_address("P61 a dust target"), 9, &block, &dust),
            11 => {
                let one = Params {
                    rules: chain_tx::rules::Rules { max_pending_per_recipient: 1, ..loose.rules.clone() },
                    ..loose.clone()
                };
                credit(&mut s, &mut ids, contract, 10, &block, &one)
            }
            12 => credit(&mut s, &mut ids, e_wallet, 11, &block, &loose),
            13 => {
                let mut o = Overlay::new(&s);
                bindings::bind(
                    &mut o,
                    &q(),
                    &e_wallet,
                    AddressBinding::CLUSTER,
                    ZERO32,
                    0,
                    block.height,
                    &chain_tx::ids::asset_fake6529(),
                )
                .unwrap();
                let d = o.into_diff();
                s.apply(&d).unwrap();
                json!({"boundTo": hex(&q())})
            }
            // draft B: Q HELD, its claims refused, then ACTIVE again.
            14 | 17 => {
                let held = i == 14;
                let pr = typed::get::<typed::Principal, _>(&s, &keys::principal(&q())).unwrap();
                let status = if held { typed::Principal::HELD } else { typed::Principal::ACTIVE };
                typed::put(&mut s, &keys::principal(&q()), &typed::Principal { status, ..pr }).unwrap();
                if held {
                    let mut seniors =
                        vec![label_address("P61 multisig Q's anchor"), label_address("P61 a wallet bound to Q")];
                    seniors.sort();
                    let day = u32::try_from(block.time_ms / DAY).unwrap();
                    let hold = typed::Hold { held_day: day, senior_at_hold: 2, seniors, ..typed::Hold::default() };
                    typed::put(&mut s, &keys::hold(&q()), &hold).unwrap();
                } else {
                    records::remove(&mut s, &keys::hold(&q())).unwrap();
                }
                json!({"status": if held { "HELD" } else { "ACTIVE" }})
            }
            15 => {
                // Step 9's identity checks come first: Q is HELD.
                let h =
                    TxHeader { principal: q(), key_type: 1, key_id: address_word(&e_wallet), ..TxHeader::default() };
                let op = chain_tx::ops::Op::PendingClaim(PendingClaim { pending_ids: vec![ids[4]] });
                let pr = typed::get::<typed::Principal, _>(&s, &keys::principal(&q())).unwrap();
                let Err(Fail::Rule(r)) = chain_exec::signer::identity_checks(&s, &h, &op, &pr, block.time_ms) else {
                    panic!("{step}: refused")
                };
                assert_eq!(r.code, codes::IDENTITY_HELD);
                json!({"refused": format!("0x{:04X}", r.code)})
            }
            16 => {
                // 1.10's step 9: principal zero on a bound address, so
                // while Q is HELD no claim of E's passes.
                let r = claim(&mut s, e_wallet, ids[4], &block).unwrap_err();
                assert_eq!(r.code, codes::ADDRESS_BOUND);
                json!({"refused": format!("0x{:04X}", r.code)})
            }
            18 => {
                let had = money::balance(&s, HolderKind::Principal, &q(), &chain_tx::ids::asset_fake6529()).unwrap();
                let claimed = claim_for(&mut s, e_wallet, ids[4], &block, q()).unwrap();
                assert_eq!(
                    money::balance(&s, HolderKind::Principal, &q(), &chain_tx::ids::asset_fake6529()).unwrap(),
                    had + claimed,
                    "{step}"
                );
                json!({"claimed": u64::try_from(claimed).unwrap(), "holder": hex(&q())})
            }
            // draft B: wallet G, a contract in Q's cluster that never
            // signs. Binding proves nothing, so once unbound a credit to it
            // pends.
            19 => {
                let mut o = Overlay::new(&s);
                bindings::bind(
                    &mut o,
                    &q(),
                    &g_wallet,
                    AddressBinding::CLUSTER,
                    ZERO32,
                    0,
                    block.height,
                    &chain_tx::ids::asset_fake6529(),
                )
                .unwrap();
                let d = o.into_diff();
                s.apply(&d).unwrap();
                assert!(!records::exists(&s, &keys::receivable(&g_wallet)).unwrap(), "{step}");
                json!({"boundTo": hex(&q()), "receivable": false})
            }
            20 => credit(&mut s, &mut ids, g_wallet, 13, &block, &loose),
            21 => {
                let mut o = Overlay::new(&s);
                bindings::unbind(&mut o, &q(), &g_wallet, block.time_ms, &chain_exec::tdh::HeldLists::new()).unwrap();
                let d = o.into_diff();
                s.apply(&d).unwrap();
                json!({"unbound": true})
            }
            22 => credit(&mut s, &mut ids, g_wallet, 14, &block, &loose),
            23 => credit_from(&mut s, &mut ids, q(), label_address("P61 Q's unproven"), 12, &block, &loose),
            24 => {
                // 5.7's merge of Q into P, run to its end.
                let mut o = Overlay::new(&s);
                let day = u32::try_from(block.time_ms / DAY).unwrap();
                bindings::rule::start_merge(&mut o, &p(), &q(), day, block, &chain_tx::ids::asset_fake6529()).unwrap();
                for _ in 0..64 {
                    if !records::exists(&o, &keys::merge_work()).unwrap() {
                        break;
                    }
                    let mut notes = vec![];
                    bindings::merge::step(
                        &mut o,
                        1_000_000_000,
                        1_000_000_000,
                        chain_exec::prices::Prices::table(chain_tx::rules::RuleSetKind::L).binding().min_room(),
                        block.time_ms,
                        block.height,
                        loose.handle_cooldown_ms,
                        &mut notes,
                        &chain_tx::ids::asset_fake6529(),
                        false,
                    )
                    .unwrap();
                }
                assert!(!records::exists(&o, &keys::merge_work()).unwrap(), "the merge ended");
                let d = o.into_diff();
                s.apply(&d).unwrap();
                let pr = typed::get::<typed::Principal, _>(&s, &keys::principal(&q())).unwrap();
                json!({"status": pr.status, "mergedInto": hex(&pr.merged_into)})
            }
            25 => {
                // The second credit, claimed in a block at its expiresMs:
                // 0x2903 (the spec lane's ruling of 2026-11-08), and nothing
                // changes.
                let expires = typed::get::<Pending, _>(&s, &keys::pending(&ids[1])).unwrap().expires_ms;
                assert_eq!(block.time_ms, expires, "{step}");
                let r = claim(&mut s, unproven, ids[1], &block).unwrap_err();
                assert_eq!(r, Reject::field(codes::NOT_PENDING_RECIPIENT, 1, 1));
                let before = Block { time_ms: expires - 1, ..block };
                assert!(claim(&mut s.copy_full(), unproven, ids[1], &before).is_ok(), "a millisecond before");
                LAST.set(None);
                json!({"refused": format!("0x{:04X}", r.code)})
            }
            26 => {
                // The expiry day's bucket ends: the queue returns every
                // item still open, Q's and G's to P, which Q merged into.
                let had = money::balance(&s, HolderKind::Principal, &p(), &chain_tx::ids::asset_fake6529()).unwrap();
                let mut o = Overlay::new(&s);
                let run = items::run_queue(
                    &mut o,
                    &chain_exec::Env {
                        block,
                        params: &Params::with_later_ops(),
                        tdh: &HeldLists::new(),
                        entry_ordinal: &chain_exec::EntryOrdinal::new(),
                    },
                    16,
                    u64::MAX,
                )
                .unwrap();
                let d = o.into_diff();
                s.apply(&d).unwrap();
                let ran: Vec<Json> = run.ran.iter().map(|(b, q)| json!({"bucket": b, "seq": q})).collect();
                assert_eq!(Json::from(ran), e["ran"], "{step}");
                let returned: u128 =
                    e["returned"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as u128).sum();
                assert_eq!(
                    money::balance(&s, HolderKind::Principal, &p(), &chain_tx::ids::asset_fake6529()).unwrap(),
                    had + returned,
                    "{step}"
                );
                let left = s
                    .entries()
                    .unwrap()
                    .iter()
                    .filter(|(k, _)| keys::family_of(k) == Some(keys::family::PENDING))
                    .count();
                assert_eq!(left as u64, e["pendingLeft"].as_u64().unwrap());
                assert_eq!(s.roots().0, b32(&e["appStateRoot"]), "{step}");
                continue;
            }
            _ => panic!("a step the replay doesn't know: {step}"),
        };
        assert_eq!(got, e["result"], "{step}");
        // 5.4's meter: a step whose handler ran shows its opWork,
        // its new state bytes and ruUsed.
        match (LAST.get(), e.get("opWork")) {
            (Some((op, bytes)), Some(w)) => {
                assert_eq!(Some(op), w.as_u64(), "{step}: opWork");
                assert_eq!(Some(bytes), e["stateBytes"].as_u64(), "{step}: state bytes");
                assert_eq!(Some(op + 90_000 + 50 * bytes), e["ruUsed"].as_u64(), "{step}: ruUsed");
            }
            (None, None) => {}
            other => panic!("{step}: a meter the log doesn't show, or the other way round: {other:?}"),
        }
        assert_eq!(s.roots().0, b32(&e["appStateRoot"]), "{step}");
        assert_eq!(s.len().0, e["n"].as_u64().unwrap(), "{step}");
    }
    assert_eq!(stop, None, "the log has fewer steps");
    s
}

/// A log step's block: its `timeMs` and `height`.
fn step_block(e: &Json) -> Block {
    Block { height: e["height"].as_u64().unwrap(), time_ms: e["timeMs"].as_u64().unwrap() }
}

/// A claim by `a` of one item in `block`, signed for principal zero: step
/// 9's check, then the handler. Returns what the address gained.
fn claim(s: &mut State, a: [u8; 20], id: B32, block: &Block) -> Result<u128, Reject> {
    let had = money::balance(&*s, HolderKind::Address, &address_word(&a), &chain_tx::ids::asset_fake6529()).unwrap();
    claim_for(s, a, id, block, ZERO32)?;
    Ok(money::balance(&*s, HolderKind::Address, &address_word(&a), &chain_tx::ids::asset_fake6529()).unwrap() - had)
}

/// A claim by `a` of one item in `block` signed for `principal` (zero for
/// an address's own); returns the amount claimed.
fn claim_for(s: &mut State, a: [u8; 20], id: B32, block: &Block, principal: B32) -> Result<u128, Reject> {
    claim_ids(s, a, &[id], block, principal)
}

/// `claim_for` of the items `ids`.
fn claim_ids(s: &mut State, a: [u8; 20], ids: &[B32], block: &Block, principal: B32) -> Result<u128, Reject> {
    let h = TxHeader { principal, key_type: 1, key_id: address_word(&a), ..TxHeader::default() };
    let body = PendingClaim { pending_ids: ids.to_vec() };
    match pending::admit(&*s, &h, &body, block.time_ms, &chain_tx::ids::asset_fake6529()) {
        Ok(()) => {}
        Err(Fail::Rule(r)) => return Err(r),
        Err(e) => panic!("{e:?}"),
    }
    let mut amount = 0u128;
    for id in ids {
        amount += money::balance(&*s, HolderKind::Pending, id, &chain_tx::ids::asset_fake6529()).unwrap();
    }
    // The envelope's Receivable for the signer, before the handler (1.10).
    records::write(&mut *s, &keys::receivable(&a), vec![]).unwrap();
    let (block, params, tdh) = (*block, Params::with_later_ops(), HeldLists::new());
    let m = vector_meter(chain_tx::ops::code::PENDING_CLAIM);
    let signer = if principal == ZERO32 { Signer::PreIdentity { address: a } } else { Signer::Wallet { address: a } };
    let cx = Cx {
        header: &h,
        tx_id: &[0x7e; 32],
        signer: &signer,
        block: &block,
        params: &params,
        tdh: &tdh,
        rosters: &chain_exec::consensus::NoRosters,
        meter: &m,
        fee: None,
        entry_ordinal: &chain_exec::EntryOrdinal::new(),
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    let mut o = Overlay::new(&*s);
    pending::claim(&mut Metered::new(&mut o, &*s, &m), &cx, &body).unwrap();
    LAST.set(Some((m.op_work(), m.state_bytes())));
    let d = o.into_diff();
    s.apply(&d).unwrap();
    Ok(amount)
}

#[test]
fn the_pending_log() {
    replay_pending(None);
}

#[test]
fn the_signed_claim_from_admission_on() {
    // The log's state once the address that never signed holds two items:
    // the claim transaction names both.
    let v = section_1();
    let s = replay_pending(Some(4));
    let unproven = addr(&v["pending"]["addresses"]["unproven"]);
    let raw = bytes(&v["moreTx"]["PENDING_CLAIM"]["signedTx"]);
    let block = Block { height: 2, time_ms: tau(&v) };
    let mut a = tx::admit_at(&s, &raw, &Rules::with_later_ops(network(&v)), &block, &Native).unwrap();
    assert_eq!(a.tx_id, b32(&v["moreTx"]["PENDING_CLAIM"]["txId"]));
    // 1.8's transaction carries maxWork 100,000, below step 9's bound at
    // draft D's prices (90,000 RU a signature, 50 a byte): it runs here
    // with room, its signature already checked.
    a.tx.header.max_work = 1_000_000;
    let chain_tx::ops::Op::PendingClaim(body) = &a.op else { panic!("a claim") };
    assert_eq!(body.pending_ids.len(), 2);
    let params = Params::with_later_ops();
    let out = tx::execute(
        &s,
        &Env { block, params: &params, tdh: &HeldLists::new(), entry_ordinal: &chain_exec::EntryOrdinal::new() },
        &a,
    )
    .unwrap();
    let TxOutcome::Executed(e) = out else { panic!("{out:?}") };
    assert_eq!(e.code, 0);
    // opWork 10,300 + 2 x 6,000, one secp256k1 signature, and the bytes.
    let bytes_new = chain_exec::work::new_state_bytes(&s, &e.diff).unwrap();
    assert_eq!(e.ru_used, 10_300 + 12_000 + 90_000 + 50 * bytes_new);
    let mut after = s.copy_full();
    after.apply(&e.diff).unwrap();
    let w = address_word(&unproven);
    assert_eq!(money::balance(&after, HolderKind::Address, &w, &chain_tx::ids::asset_fake6529()), Ok(3 + 4));
    assert!(money::proven(&after, &unproven).unwrap());
    for id in &body.pending_ids {
        assert!(!records::exists(&after, &keys::pending(id)).unwrap());
    }
    // The proven address of step 2 has ADDRESS number 1; this one is 2.
    let n = chain_exec::numbers::number_of(&after, chain_exec::numbers::kind::ADDRESS, &ZERO32, &w).unwrap();
    assert_eq!(n, Some(2));
    let c = typed::get::<PendingCount, _>(&after, &keys::pending_count(PendingCount::SENDER, &p())).unwrap();
    assert_eq!(c, PendingCount { open: 0, next_seq: 2 });
    assert!(!records::exists(&after, &keys::pending_count(PendingCount::RECIPIENT, &w)).unwrap());
    // Its nonce is used: principal zero's namespace of the address.
    assert_eq!(chain_exec::nonce::expected(&after, &ZERO32, &w, 0), Ok(1));
    // Again: both items are gone, so step 9 refuses it, and a nonce of 0
    // no longer fits either; the refusal writes nothing.
    let again = tx::execute(
        &after,
        &Env { block, params: &params, tdh: &HeldLists::new(), entry_ordinal: &chain_exec::EntryOrdinal::new() },
        &a,
    )
    .unwrap();
    assert!(matches!(again, TxOutcome::Inadmissible(_)));
}

#[test]
fn a_claims_admission_bound_holds_its_handlers_worst_state() {
    // CHAIN-SPEC 1.10 and 5.4: PENDING_CLAIM's bound adds the handler's
    // worst state, the holder's first Balance record and a first ADDRESS
    // number's three records (vector "5".claimAdmission).
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let all: Json = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let ca = &all["5"]["claimAdmission"];
    let params = Params::with_later_ops();
    let worst = chain_exec::work::CLAIM_HANDLER_STATE_BYTES;
    assert_eq!(worst, ca["handlerWorstBytes"].as_u64().unwrap());
    let ru_per_byte = u64::from(params.state_ru_per_byte);
    assert_eq!(worst * ru_per_byte, ca["handlerWorstRu"].as_u64().unwrap());
    let empty = State::new();
    let mut o = Overlay::new(&empty);
    let w = address_word(&[0xd0; 20]);
    let bk = keys::balance(HolderKind::Address, &w, &ids::asset_fake6529());
    typed::put(&mut o, &bk, &typed::Balance { amount: u128::MAX }).unwrap();
    chain_exec::numbers::assign(&mut o, chain_exec::numbers::kind::ADDRESS, &ZERO32, &w, u64::MAX).unwrap();
    assert_eq!(chain_exec::work::new_state_bytes(&empty, o.diff()).unwrap(), worst, "those four records");
    // One item, one secp256k1 signature, no policy: 10,300 + 6,000 +
    // 90,000 + 50 x (236 + 564).
    let one = chain_tx::ops::Op::PendingClaim(PendingClaim { pending_ids: vec![[1; 32]] });
    let sig = chain_tx::header::SigEntry { role: 0, key_type: 1, sig: vec![], proof: vec![] };
    let bound = chain_exec::work::admission_bound(&one, &[sig], &params, false).unwrap();
    let most = chain_exec::work::admission_op_work(&one, &params).unwrap();
    assert_eq!(bound, most + 90_000 + ru_per_byte * (tx::ENVELOPE_STATE_BYTES + worst));
    assert_eq!(bound, ca["minMaxWorkOneItemSecp"].as_u64().unwrap());
    // The log's claim of two items: one RU under its bound is
    // inadmissible, 0x1009; at the bound it runs.
    let v = section_1();
    let s = replay_pending(Some(4));
    let raw = bytes(&v["moreTx"]["PENDING_CLAIM"]["signedTx"]);
    let block = Block { height: 2, time_ms: tau(&v) };
    let mut a = tx::admit_at(&s, &raw, &Rules::with_later_ops(network(&v)), &block, &Native).unwrap();
    let two = 10_300 + 2 * 6_000 + 90_000 + ru_per_byte * (tx::ENVELOPE_STATE_BYTES + worst);
    let env = Env { block, params: &params, tdh: &HeldLists::new(), entry_ordinal: &chain_exec::EntryOrdinal::new() };
    a.tx.header.max_work = two - 1;
    let over = TxOutcome::Inadmissible(Reject::header(codes::WORK_EXHAUSTED, 14));
    assert_eq!(tx::execute(&s, &env, &a).unwrap(), over);
    a.tx.header.max_work = two;
    let TxOutcome::Executed(e) = tx::execute(&s, &env, &a).unwrap() else { panic!("admitted at its bound") };
    assert_eq!(e.code, codes::OK);
}

#[test]
fn step_9_refuses_a_claim_past_its_expiry_or_by_a_bound_address() {
    let v = section_1();
    let s = replay_pending(Some(4));
    let raw = bytes(&v["moreTx"]["PENDING_CLAIM"]["signedTx"]);
    let params = Params::with_later_ops();
    let at = |time_ms| Block { height: 2, time_ms };
    // The transaction's window has passed by then, so step 9 is run
    // without steps 7 and 8: the header's window is chain-tx's.
    let mut a = admit(&raw, &Rules::with_later_ops(network(&v))).unwrap();
    // 1.8's transaction carries maxWork 100,000, below step 9's bound at
    // draft D's prices (90,000 RU a signature, 50 a byte): it runs here
    // with room, its signature already checked.
    a.tx.header.max_work = 1_000_000;
    // The first of its items to expire, and its place in the body's set.
    let chain_tx::ops::Op::PendingClaim(body) = &a.op else { panic!("a claim") };
    let (expires, item) = body
        .pending_ids
        .iter()
        .enumerate()
        .map(|(i, id)| (typed::get::<Pending, _>(&s, &keys::pending(id)).unwrap().expires_ms, i as u32 + 1))
        .min()
        .unwrap();
    let run = |s: &State, t| {
        tx::execute(
            s,
            &Env {
                block: at(t),
                params: &params,
                tdh: &HeldLists::new(),
                entry_ordinal: &chain_exec::EntryOrdinal::new(),
            },
            &a,
        )
        .unwrap()
    };
    assert!(matches!(run(&s, expires - 1), TxOutcome::Executed(_)));
    assert_eq!(run(&s, expires), TxOutcome::Inadmissible(Reject::field(codes::NOT_PENDING_RECIPIENT, 1, item)));
    // Once the address is bound, principal zero can't claim for it.
    let mut bound = s.copy_full();
    let unproven = addr(&v["pending"]["addresses"]["unproven"]);
    let b = typed::AddressBinding { principal_id: p(), via: 1, ..Default::default() };
    typed::put(&mut bound, &keys::address_binding(&unproven), &b).unwrap();
    assert_eq!(run(&bound, tau(&v)), TxOutcome::Inadmissible(Reject::header(codes::ADDRESS_BOUND, 2)));
}

fn recipients(v: &Json) -> Vec<PayoutRecipient> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|r| PayoutRecipient {
            kind: r["kind"].as_u64().unwrap() as u8,
            id: b32(&r["id"]),
            bps: r["bps"].as_u64().unwrap() as u16,
        })
        .collect()
}

fn payout_body(b: &Json) -> PayoutSet {
    PayoutSet { validator_key_id: b32(&b["validatorKeyId"]), recipients: recipients(&b["recipients"]) }
}

/// PAYOUT_SET by `who`'s wallet at `block`; `own` is the account's keys.
fn set_route(s: &mut dyn StateWrite, who: B32, block: &Block, body: &PayoutSet, own: &[B32]) -> Result<(), Fail> {
    let (params, tdh) = (Params::with_later_ops(), HeldLists::new());
    let h = TxHeader { principal: who, key_type: 1, key_id: address_word(&[0xaa; 20]), ..TxHeader::default() };
    let w = Signer::Wallet { address: [0xaa; 20] };
    let cx = wallet_cx(&h, &w, block, &params, &tdh, &UNMETERED);
    payout::set_with(s, &cx, body, |k| Ok(own.contains(k)))
}

#[test]
fn the_payout_vectors() {
    let v = section_1();
    let pv = &v["payout"];
    let s0 = load(&pv["initialRecords"]);
    let block = Block { height: 1, time_ms: tau(&v) };
    let day = pv["routes"]["setOnDay"].as_u64().unwrap() as u32;
    assert_eq!(block.cycle_day(), Some(day));
    let (p, q, k) = (p(), label("P61 multisig principal Q"), b32(&pv["routes"]["K"]));
    let p_route = recipients(&pv["routes"]["P key K"]);
    let q_route = recipients(&pv["routes"]["Q"]);

    // The two routes' records: P's key K route and Q's default route, set
    // on the same day over the state without them.
    let mut bare = State::new();
    for (key, val) in s0.entries().unwrap() {
        if keys::family_of(&key) != Some(keys::family::PAYOUT_ROUTE) {
            bare.set(&key, val).unwrap();
        }
    }
    let mut o = Overlay::new(&bare);
    set_route(&mut o, p, &block, &PayoutSet { validator_key_id: k, recipients: p_route.clone() }, &[k]).unwrap();
    set_route(&mut o, q, &block, &PayoutSet { validator_key_id: ZERO32, recipients: q_route }, &[]).unwrap();
    let d = o.into_diff();
    bare.apply(&d).unwrap();
    assert_eq!(bare.roots(), s0.roots());

    // The refusals, on that state, with no key the account's.
    let want_detail = |name: &str, code: u16| match code {
        codes::PAYOUT_KEY_NOT_OWN => Reject::field(code, 1, 0),
        _ => {
            assert!(name.contains("itself") || name.contains("exist"), "{name}");
            Reject::field(code, 2, 1)
        }
    };
    for c in pv["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let code = u16::from_str_radix(c["expect"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let mut o = Overlay::new(&s0);
        let r = set_route(&mut o, p, &block, &payout_body(&c["body"]), &[]);
        assert_eq!(r, Err(Fail::Rule(want_detail(name, code))), "{name}");
    }
    // A cycle: Q's default route names P, so P's default route can't name
    // Q (the first recipient, by kind then id).
    let cyc = &pv["cycleRefused"];
    let mut o = Overlay::new(&s0);
    let body = PayoutSet { validator_key_id: ZERO32, recipients: recipients(&cyc["route"]) };
    assert_eq!(cyc["expect"], "0x2904");
    assert_eq!(set_route(&mut o, p, &block, &body, &[]), Err(Fail::Rule(Reject::field(codes::PAYOUT_CYCLE, 2, 1))));
    // A key route needs the key: without it, 0x2905.
    let body = PayoutSet { validator_key_id: k, recipients: p_route };
    assert_eq!(set_route(&mut o, p, &block, &body, &[]), Err(Fail::field(codes::PAYOUT_KEY_NOT_OWN, 1)));

    // A PAYOUT_SET over a route due but not yet promoted.
    let due = &pv["payoutSetOverDueRoute"];
    let (first, second) = (due["firstSetDay"].as_u64().unwrap(), due["secondSetDay"].as_u64().unwrap());
    let r1 = PayoutRecipient { kind: RECIPIENT_ADDRESS, id: address_word(&addr(&pv["addresses"]["R1"])), bps: 10_000 };
    let r2 = PayoutRecipient { kind: RECIPIENT_ADDRESS, id: address_word(&addr(&pv["addresses"]["R2"])), bps: 10_000 };
    let mut o = Overlay::new(&s0);
    let on = |d: u64| Block { height: 1, time_ms: d * DAY + (block.time_ms % DAY) };
    set_route(&mut o, p, &on(first), &PayoutSet { validator_key_id: ZERO32, recipients: vec![r1] }, &[]).unwrap();
    set_route(&mut o, p, &on(second), &PayoutSet { validator_key_id: ZERO32, recipients: vec![r2] }, &[]).unwrap();
    let got = typed::get::<PayoutRoute, _>(&o, &keys::payout_route(&p, &ZERO32)).unwrap();
    let want = PayoutRoute {
        current: recipients(&due["record"]["current"]),
        next: recipients(&due["record"]["next"]),
        next_from_day: due["record"]["nextFromDay"].as_u64().unwrap() as u32,
    };
    assert_eq!(got, want);
}

/// Day N of the payout vectors, T0's: the logs' settles name their cycle
/// from it ("the settle of cycle N + 2").
const N: u32 = 20_769;

/// An amount the vectors give as a number or a decimal string.
fn amount(v: &Json) -> u128 {
    v.as_u64().map(u128::from).unwrap_or_else(|| v.as_str().unwrap().parse().unwrap())
}

/// A settle of `who`'s buckets, each `(keyId, amount)` in the walk's order,
/// through `settle::pay_principal` in `block` at the settle of `cycle`,
/// the buckets sharing the account's maxPayoutCredits (7.5). 1.11's
/// vectors predate 7.5's credit fee and the day's bound: the settle runs
/// with payoutCreditFee 0, as the reference's `_settle` does, and the
/// day's credits never bind. `rules` names the values a step changes
/// (maxPayoutCredits, maxPendingPerSender). Returns the account's credits
/// left.
fn pay_buckets(s: &mut State, who: B32, buckets: &[(B32, u128)], cycle: u32, block: Block, rules: &Json) -> u16 {
    let mut r = Rules::with_later_ops([0; 32]);
    r.payout_credit_fee = 0;
    if let Some(x) = rules.get("maxPayoutCredits") {
        r.max_payout_credits = x.as_u64().unwrap() as _;
    }
    if let Some(x) = rules.get("maxPendingPerSender") {
        r.max_pending_per_sender = x.as_u64().unwrap() as _;
    }
    let params = Params::new(r);
    let sr = params.settle_rules().unwrap();
    let at = settle::At { block, params: &params, rules: &sr };
    let mut credits = chain_econ::daily::Credits { account: sr.max_payout_credits, day: u32::MAX };
    let mut o = Overlay::new(&*s);
    for (k, x) in buckets {
        settle::pay_principal(&mut o, &at, &who, k, *x, cycle, &mut credits).unwrap();
    }
    let d = o.into_diff();
    s.apply(&d).unwrap();
    credits.account
}

/// The vectors' credits (`to`, `id`, `amount`) against what each holder
/// gained from `before` to `after`: an account's Balance, an address's,
/// or a pending item's.
fn check_credits(before: &State, after: &State, credits: &Json, at: &str) {
    let mut want: BTreeMap<(u8, B32), u128> = BTreeMap::new();
    for c in credits.as_array().unwrap() {
        let id = bytes(&c["id"]);
        let holder = match c["to"].as_str().unwrap() {
            "account" => (HolderKind::Principal as u8, id.try_into().unwrap()),
            "address" => (HolderKind::Address as u8, address_word(&id.try_into().unwrap())),
            "pending" => (HolderKind::Pending as u8, id.try_into().unwrap()),
            other => panic!("{at}: a credit to {other}"),
        };
        *want.entry(holder).or_default() += amount(&c["amount"]);
    }
    for ((kind, h), x) in want {
        let kind = HolderKind::from_u8(kind).unwrap();
        let gained = money::balance(after, kind, &h, &chain_tx::ids::asset_fake6529()).unwrap()
            - money::balance(before, kind, &h, &chain_tx::ids::asset_fake6529()).unwrap();
        assert_eq!(gained, x, "{at}: {kind:?} {}", hex(&h));
    }
}

/// The cycle a log's settle step names: "cycle N" or "cycle N + k".
fn cycle_of(step: &str) -> u32 {
    let rest = &step[step.find("cycle N").expect(step) + "cycle N".len()..];
    match rest.strip_prefix(" + ") {
        Some(r) => N + r.split(|c: char| !c.is_ascii_digit()).next().unwrap().parse::<u32>().unwrap(),
        None => N,
    }
}

/// A logged settle step of `who`: its buckets and amounts are the log's
/// (each bucket's credits add up to its amount, with no fee), and its
/// credits, credits left, root and record count are compared.
fn settle_step(s: &mut State, e: &Json, who: B32) {
    let step = e["step"].as_str().unwrap();
    assert!(step.contains("settle"), "{step}");
    let res = &e["result"];
    let buckets: Vec<(B32, u128)> = res["buckets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| (b32(&b["bucket"]), b["credits"].as_array().unwrap().iter().map(|c| amount(&c["amount"])).sum()))
        .collect();
    let before = s.copy_full();
    let left = pay_buckets(s, who, &buckets, cycle_of(step), step_block(e), &e["rules"]);
    let all: Vec<Json> =
        res["buckets"].as_array().unwrap().iter().flat_map(|b| b["credits"].as_array().unwrap().clone()).collect();
    check_credits(&before, s, &json!(all), step);
    assert_eq!(u64::from(left), res["creditsLeft"].as_u64().unwrap(), "{step}: credits left");
    assert_eq!(s.roots().0, b32(&e["appStateRoot"]), "{step}");
    assert_eq!(s.len().0, e["n"].as_u64().unwrap(), "{step}: records");
}

#[test]
fn the_payout_vectors_settles() {
    // P's key K route (R1 50%, Q 30%, the unproven U 20%) and Q's default
    // route (R2 60%, P 40%), set on day N, over the payout vectors' state:
    // 10^19 + 7 from K's bucket, settled four times in turn (1.11).
    let v = section_1();
    let pv = &v["payout"];
    let mut s = load(&pv["initialRecords"]);
    let (p, k, x) = (p(), b32(&pv["routes"]["K"]), amount(&pv["split"]["amount"]));
    assert_eq!(x, 10u128.pow(19) + 7);
    let (tau, slot) = (tau(&v), u64::from(Rules::with_later_ops([0; 32]).slot_ms));
    let day = pv["routes"]["setOnDay"].as_u64().unwrap() as u32;
    let no = json!({});
    // Day N's settle: the route set that day is not in force, so P itself.
    let before = s.copy_full();
    let left = pay_buckets(&mut s, p, &[(k, x)], day, Block { height: 2, time_ms: tau }, &no);
    check_credits(&before, &s, &pv["settleOnSetDay"], "settleOnSetDay");
    assert_eq!(left, 1_024);
    // Day N + 1's: K's route, Q expanded by its route, U's part pending,
    // and the parts that reach P (Q's 40%) in P's own credit last.
    let before = s.copy_full();
    let left = pay_buckets(&mut s, p, &[(k, x)], day + 1, Block { height: 3, time_ms: tau + DAY }, &no);
    let nd = &pv["settleNextDay"];
    check_credits(&before, &s, &nd["credits"], "settleNextDay");
    assert_eq!(u64::from(left), nd["creditsLeft"].as_u64().unwrap());
    assert_eq!(s.roots().0, b32(&nd["appStateRoot"]));
    // Two credits, then one: Q's expansion takes both, or Q is paid
    // directly with the one; the rest goes to P.
    for (name, n, h) in [("settleWithTwoCredits", 2u16, 4u64), ("settleWithOneCredit", 1, 5)] {
        let before = s.copy_full();
        let rules = json!({"maxPayoutCredits": n});
        let block = Block { height: h, time_ms: tau + DAY + (h - 3) * slot };
        let left = pay_buckets(&mut s, p, &[(k, x)], day + 1, block, &rules);
        check_credits(&before, &s, &pv[name]["credits"], name);
        assert_eq!(left, 0, "{name}");
    }
}

#[test]
fn the_budget_log() {
    // 1.11 (budgetLog): the walk's bucket order sharing the account's
    // credits, a part of 0, an ADDRESS part that pends, meets the pending
    // bound or is below minPendingAmount, and Q expanded or not by the
    // credit left.
    let v = section_1();
    let bl = &v["payout"]["budgetLog"];
    let log = bl["log"].as_array().unwrap();
    let mut s = load(&log[0]["initialRecords"]);
    let next = |e: &Json| recipients(&e["result"]["record"]["next"]);
    let mut settles = 0;
    for e in &log[1..] {
        let step = e["step"].as_str().unwrap();
        if step.starts_with("settle") {
            settle_step(&mut s, e, p());
            settles += 1;
        } else if step.starts_with("PAYOUT_SET by Q") {
            set_step(&mut s, e, q(), next(e));
        } else {
            assert!(step.starts_with("PAYOUT_SET by P"), "{step}");
            set_step(&mut s, e, p(), next(e));
        }
    }
    assert_eq!(settles, 7);
}

#[test]
fn the_read_log() {
    // 1.11 (readLog): a settle reads a route, and promotes its due `next`,
    // only for an ACTIVE account: p's own, and a level-one q's default
    // route for a part that has a credit left. HELD H is paid directly and
    // MERGING M's part goes to G, neither route read; a bucket of 0 reads
    // nothing. Every route was set the day before, so each one left unread
    // keeps its due `next`, which the root shows.
    let v = section_1();
    let rl = &v["payout"]["readLog"];
    let log = rl["log"].as_array().unwrap();
    let mut s = load(&log[0]["initialRecords"]);
    let pr = |n: &str| b32(&rl["principals"][n]);
    for (e, who) in log[1..].iter().zip(["P", "H", "M", "Q", "Q"]) {
        settle_step(&mut s, e, pr(who));
    }
    assert_eq!(log.len(), 6);
}

#[test]
fn the_signed_payout_set() {
    // P's wallet A sets P's default route to one address, on the payout
    // vectors' state.
    let v = section_1();
    let s0 = load(&v["payout"]["initialRecords"]);
    let raw = bytes(&v["moreTx"]["PAYOUT_SET"]["signedTx"]);
    let block = Block { height: 2, time_ms: tau(&v) };
    let mut a = tx::admit_at(&s0, &raw, &Rules::with_later_ops(network(&v)), &block, &Native).unwrap();
    assert_eq!(a.tx_id, b32(&v["moreTx"]["PAYOUT_SET"]["txId"]));
    // 1.8's transaction carries maxWork 100,000, below step 9's bound at
    // draft D's prices (90,000 RU a signature, 50 a byte): it runs here
    // with room, its signature already checked.
    a.tx.header.max_work = 1_000_000;
    let params = Params::with_later_ops();
    let TxOutcome::Executed(e) = tx::execute(
        &s0,
        &Env { block, params: &params, tdh: &HeldLists::new(), entry_ordinal: &chain_exec::EntryOrdinal::new() },
        &a,
    )
    .unwrap() else {
        panic!("executed")
    };
    assert_eq!(e.code, 0);
    let bytes_new = chain_exec::work::new_state_bytes(&s0, &e.diff).unwrap();
    assert_eq!(e.ru_used, 12_800 + 90_000 + 50 * bytes_new);
    let mut after = s0.copy_full();
    after.apply(&e.diff).unwrap();
    let chain_tx::ops::Op::PayoutSet(body) = &a.op else { panic!("PAYOUT_SET") };
    let got = typed::get::<PayoutRoute, _>(&after, &keys::payout_route(&a.tx.header.principal, &ZERO32)).unwrap();
    let day = block.cycle_day().unwrap();
    assert_eq!(got, PayoutRoute { current: vec![], next: body.recipients.clone(), next_from_day: day + 1 });
}

#[test]
fn every_pending_item_is_in_the_queue_and_counted() {
    // After the log's credits and before the expiry run: each open item
    // has its PENDING_EXPIRE, and the counts match the open items.
    let s = replay_pending(Some(11));
    let entries = s.entries().unwrap();
    let open: Vec<(B32, Pending)> = entries
        .iter()
        .filter(|(k, _)| keys::family_of(k) == Some(keys::family::PENDING))
        .map(|(k, _)| {
            let id: B32 = k[2..].try_into().unwrap();
            (id, typed::get::<Pending, _>(&s, &keys::pending(&id)).unwrap())
        })
        .collect();
    assert_eq!(open.len(), 3);
    let queued: Vec<B32> = entries
        .iter()
        .filter(|(k, _)| keys::family_of(k) == Some(keys::family::QUEUE_ITEM))
        .map(|(k, _)| {
            let it = chain_state::queue::item(
                &s,
                k[2],
                u64::from_be_bytes(k[3..11].try_into().unwrap()),
                u64::from_be_bytes(k[11..19].try_into().unwrap()),
            )
            .unwrap();
            assert_eq!(it.kind, items::PENDING_EXPIRE);
            it.object_ref
        })
        .collect();
    for (id, pen) in &open {
        assert!(queued.contains(id));
        assert!(money::balance(&s, HolderKind::Pending, id, &chain_tx::ids::asset_fake6529()).unwrap() > 0);
        assert_eq!(pen.sender, p());
    }
    let sender = typed::get::<PendingCount, _>(&s, &keys::pending_count(PendingCount::SENDER, &p())).unwrap();
    assert_eq!(sender, PendingCount { open: 3, next_seq: 4 });
}

/// PAYOUT_SET of P's default route to `rs` by `who` at `block`, metered as
/// the vectors count it: its result, and its opWork and new state bytes.
fn metered_set(s: &State, who: B32, block: &Block, rs: Vec<PayoutRecipient>) -> (Result<Diff, Reject>, (u64, u64)) {
    let (params, tdh) = (Params::with_later_ops(), HeldLists::new());
    let h = TxHeader { principal: who, key_type: 1, key_id: address_word(&[0xaa; 20]), ..TxHeader::default() };
    let w = Signer::Wallet { address: [0xaa; 20] };
    let m = vector_meter(chain_tx::ops::code::PAYOUT_SET);
    let cx = wallet_cx(&h, &w, block, &params, &tdh, &m);
    let mut o = Overlay::new(s);
    let body = PayoutSet { validator_key_id: ZERO32, recipients: rs };
    match payout::set_with(&mut Metered::new(&mut o, s, &m), &cx, &body, |_| Ok(false)) {
        Ok(()) => (Ok(o.into_diff()), (m.op_work(), m.state_bytes())),
        Err(Fail::Rule(r)) => (Err(r), (m.op_work(), 0)),
        Err(e) => panic!("{e:?}"),
    }
}

/// `metered_set` of key `key`'s route, a key P owns, to `rs`.
fn metered_key_set(
    s: &State,
    who: B32,
    block: &Block,
    key: B32,
    rs: Vec<PayoutRecipient>,
) -> (Result<Diff, Reject>, (u64, u64)) {
    let (params, tdh) = (Params::with_later_ops(), HeldLists::new());
    let h = TxHeader { principal: who, key_type: 1, key_id: address_word(&[0xaa; 20]), ..TxHeader::default() };
    let w = Signer::Wallet { address: [0xaa; 20] };
    let m = vector_meter(chain_tx::ops::code::PAYOUT_SET);
    let cx = wallet_cx(&h, &w, block, &params, &tdh, &m);
    let mut o = Overlay::new(s);
    let body = PayoutSet { validator_key_id: key, recipients: rs };
    match payout::set_with(&mut Metered::new(&mut o, s, &m), &cx, &body, |k| Ok(*k == key)) {
        Ok(()) => (Ok(o.into_diff()), (m.op_work(), m.state_bytes())),
        Err(Fail::Rule(r)) => (Err(r), (m.op_work(), 0)),
        Err(e) => panic!("{e:?}"),
    }
}

/// A route record as the vectors print one.
fn route_json(r: &PayoutRoute) -> Json {
    let list = |l: &[PayoutRecipient]| {
        json!(l.iter().map(|x| json!({"kind": x.kind, "id": hex(&x.id), "bps": x.bps})).collect::<Vec<_>>())
    };
    json!({"current": list(&r.current), "next": list(&r.next), "nextFromDay": r.next_from_day})
}

#[test]
fn the_empty_route_log() {
    // 1.11 (draft B's emptyRoute): PAYOUT_SET of a key's route with an
    // empty list is accepted, and `next` is empty from the next day on.
    // Every step runs, the settles by `pay_buckets`.
    let v = section_1();
    let er = &v["payout"]["emptyRoute"];
    let log = er["log"].as_array().unwrap();
    let mut s = load(&log[0]["initialRecords"]);
    let key = b32(&er["keys"]["K"]);
    let rec_of = |s: &State, k: B32| typed::get::<PayoutRoute, _>(s, &keys::payout_route(&p(), &k)).unwrap();
    for (i, k) in [(1, ZERO32), (2, key)] {
        let e = &log[i];
        let step = e["step"].as_str().unwrap();
        assert!(step.starts_with("PAYOUT_SET by P of"), "{step}");
        let block = step_block(e);
        let (got, (op, bytes)) = metered_key_set(&s, p(), &block, k, recipients(&e["result"]["record"]["next"]));
        s.apply(&got.unwrap()).unwrap();
        assert_eq!(route_json(&rec_of(&s, k)), e["result"]["record"], "{step}");
        assert_eq!((Some(op), Some(bytes)), (e["opWork"].as_u64(), e["stateBytes"].as_u64()), "{step}");
        assert_eq!(s.roots().0, b32(&e["appStateRoot"]), "{step}");
    }
    // The settle of N + 1: K's own route pays R2, and both routes are read
    // and promoted.
    settle_step(&mut s, &log[3], p());
    let routes = &log[3]["result"]["routes"];
    assert_eq!(route_json(&rec_of(&s, ZERO32)), routes["default"]);
    assert_eq!(route_json(&rec_of(&s, key)), routes["K"]);
    let e = &log[4];
    assert!(e["step"].as_str().unwrap().starts_with("PAYOUT_SET by P of key K with an empty list"));
    let (got, (op, bytes)) = metered_key_set(&s, p(), &step_block(e), key, vec![]);
    s.apply(&got.unwrap()).unwrap();
    assert_eq!(route_json(&rec_of(&s, key)), e["result"]["record"]);
    assert_eq!((Some(op), Some(bytes)), (e["opWork"].as_u64(), e["stateBytes"].as_u64()));
    assert_eq!(Some(op + 90_000 + 50 * bytes), e["ruUsed"].as_u64());
    // The settle of N + 2: K's route in force is empty, so its bucket
    // follows the default route to R1.
    settle_step(&mut s, &log[5], p());
}

#[test]
fn the_claim_bound_log() {
    // 1.10 and 5.4 (draft B's claimBound): a claim of sixteen items, the
    // most one claim takes, by an address that never signed: its handler
    // adds 564 bytes, its worst state, under step 9's bound.
    let v = section_1();
    let cb = &v["pending"]["claimBound"];
    let log = cb["log"].as_array().unwrap();
    let mut s = load(&log[0]["initialRecords"]);
    let a: [u8; 20] = bytes(&cb["address"]).try_into().unwrap();
    assert_eq!(a, label_address("P61 an address with sixteen pending credits"));
    let e = &log[1];
    let block = step_block(e);
    let mut ids = vec![];
    for _ in 0..16 {
        let out = credit(&mut s, &mut ids, a, 10u128.pow(18), &block, &Params::with_later_ops());
        assert_eq!(out["to"], "pending");
    }
    ids.sort();
    let want: Vec<B32> = e["result"]["pendingIds"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(ids, want);
    assert_eq!(s.roots().0, b32(&e["appStateRoot"]));
    let e = &log[2];
    let op = chain_tx::ops::Op::PendingClaim(PendingClaim { pending_ids: ids.clone() });
    let sig = chain_tx::header::SigEntry { role: 0, key_type: 1, sig: vec![], proof: vec![] };
    let bound = chain_exec::work::admission_bound(&op, &[sig], &Params::with_later_ops(), false).unwrap();
    assert_eq!((Some(bound), Some(bound)), (e["admissionBound"].as_u64(), cb["admissionBound"].as_u64()));
    LAST.set(None);
    let claimed = claim_ids(&mut s, a, &ids, &step_block(e), ZERO32).unwrap();
    assert_eq!(json!({"claimed": claimed as u64}), e["result"]);
    let (op_work, bytes) = LAST.get().unwrap();
    assert_eq!((Some(op_work), Some(bytes)), (e["opWork"].as_u64(), e["stateBytes"].as_u64()));
    assert_eq!(bytes, chain_exec::work::CLAIM_HANDLER_STATE_BYTES);
    assert_eq!(Some(op_work + 90_000 + 50 * bytes), e["ruUsed"].as_u64());
    assert!(op_work + 90_000 + 50 * (bytes + tx::ENVELOPE_STATE_BYTES) <= bound);
    assert_eq!(s.roots().0, b32(&e["appStateRoot"]));
    assert_eq!(s.len().0, e["n"].as_u64().unwrap());
}

/// One logged PAYOUT_SET step: its result, its meter, the root and the
/// record count are the log's.
fn set_step(s: &mut State, e: &Json, who: B32, rs: Vec<PayoutRecipient>) {
    let step = e["step"].as_str().unwrap();
    let block = step_block(e);
    assert_eq!(block.cycle_day().map(u64::from), e["cycleDay"].as_u64(), "{step}: the cycle day the step names");
    let (got, (op, bytes)) = metered_set(s, who, &block, rs);
    match got {
        Ok(d) => {
            s.apply(&d).unwrap();
            assert!(e["result"]["record"].is_object(), "{step}");
        }
        Err(r) => assert_eq!(json!(format!("0x{:04X}", r.code)), e["result"]["refused"], "{step}"),
    }
    assert_eq!(Some(op), e["opWork"].as_u64(), "{step}: opWork");
    assert_eq!(Some(bytes), e["stateBytes"].as_u64(), "{step}: state bytes");
    assert_eq!(Some(op + 90_000 + 50 * bytes), e["ruUsed"].as_u64(), "{step}: ruUsed");
    assert_eq!(s.roots().0, b32(&e["appStateRoot"]), "{step}");
    assert_eq!(s.len().0, e["n"].as_u64().unwrap(), "{step}");
}

#[test]
fn the_payout_logs_set_steps() {
    // 1.11 and 5.4: the statusLog, dayLog and sharedRecipient
    // logs, each PAYOUT_SET metered,
    // 12,800 RU at the start and 8,000 per ACCOUNT recipient before its
    // checks. The statusLog's merges run here as 5.7's MERGE_WORK.
    let v = section_1();
    let pv = &v["payout"];
    let sl = &pv["statusLog"];
    let log = sl["log"].as_array().unwrap();
    let mut s = load(&log[0]["initialRecords"]);
    let pr = |n: &str| b32(&sl["principals"][n]);
    let (q, m, n, g) = (label("P61 multisig principal Q"), pr("M"), pr("N"), pr("G"));
    let next = |e: &Json| recipients(&e["result"]["record"]["next"]);
    let account = |id: B32| vec![PayoutRecipient { kind: 1, id, bps: 10_000 }];
    let (e1, e2) = (&log[1], &log[2]);
    assert!(e1["step"].as_str().unwrap().starts_with("PAYOUT_SET by Q naming R2, HELD H, M and N"));
    set_step(&mut s, e1, q, next(e1));
    assert!(e2["step"].as_str().unwrap().starts_with("PAYOUT_SET by P naming Q, HELD H and M"));
    set_step(&mut s, e2, p(), next(e2));
    // N merges into M, run to its end; then M starts merging into G. Each
    // in its step's block.
    let day = log[1]["cycleDay"].as_u64().unwrap() as u32;
    let b3 = step_block(&log[3]);
    let mut o = Overlay::new(&s);
    bindings::rule::start_merge(&mut o, &m, &n, day, b3, &chain_tx::ids::asset_fake6529()).unwrap();
    while records::exists(&o, &keys::merge_work()).unwrap() {
        let cooldown = Params::with_later_ops().handle_cooldown_ms;
        bindings::merge::step(
            &mut o,
            1_000_000_000,
            1_000_000_000,
            chain_exec::prices::Prices::table(chain_tx::rules::RuleSetKind::L).binding().min_room(),
            b3.time_ms,
            b3.height,
            cooldown,
            &mut vec![],
            &chain_tx::ids::asset_fake6529(),
            false,
        )
        .unwrap();
    }
    let d = o.into_diff();
    s.apply(&d).unwrap();
    assert_eq!(s.roots().0, b32(&log[3]["appStateRoot"]), "{}", log[3]["step"]);
    let mut o = Overlay::new(&s);
    bindings::rule::start_merge(&mut o, &g, &m, day, step_block(&log[4]), &chain_tx::ids::asset_fake6529()).unwrap();
    let d = o.into_diff();
    s.apply(&d).unwrap();
    assert_eq!(s.roots().0, b32(&log[4]["appStateRoot"]), "{}", log[4]["step"]);
    assert!(log[5]["step"].as_str().unwrap().starts_with("PAYOUT_SET by P naming MERGED N"));
    set_step(&mut s, &log[5], p(), account(n));
    assert!(log[6]["step"].as_str().unwrap().starts_with("PAYOUT_SET by P naming MERGING M"));
    set_step(&mut s, &log[6], p(), account(m));
    // The settles: P's own bucket, Q expanded (R2, HELD H paid, M and N
    // to G) beside HELD H paid directly and MERGING M to G, no inactive
    // account's route read or promoted; then H's, M's and N's own buckets.
    for (e, who) in log[7..].iter().zip([p(), pr("H"), m, n]) {
        settle_step(&mut s, e, who);
    }
    assert_eq!(log.len(), 11);

    let dl = &pv["dayLog"];
    let log = dl["log"].as_array().unwrap();
    let mut s = load(&log[0]["initialRecords"]);
    for e in &log[1..] {
        let step = e["step"].as_str().unwrap();
        if step.contains("settle of cycle") && !step.starts_with("PAYOUT_SET") {
            settle_step(&mut s, e, p());
            continue;
        }
        assert!(step.starts_with("PAYOUT_SET"), "{step}");
        // A settle's progress the step names (`settledThrough`): the
        // late-settle rule reads it from SettleCursor (1.11, 7.5), here on
        // a copy, since the log's state has no settle of its own.
        if let Some(done) = e.get("settledThrough").and_then(Json::as_u64) {
            let mut o = Overlay::new(&s);
            let cur = typed::SettleCursorRecord { finished_day: done as u32, ..Default::default() };
            typed::put(&mut o, &keys::settle_cursor(), &cur).unwrap();
            // The rule reads the body's key alone.
            let body = PayoutSet { validator_key_id: ZERO32, recipients: vec![] };
            let late = payout::late_settle(&o, &p(), &body, step_block(e).time_ms);
            if e["result"]["refused"] == "0x020A" {
                assert_eq!(late, Err(Fail::Rule(Reject::new(codes::PRINCIPAL_RECONCILING))), "{step}");
                assert_eq!(s.roots().0, b32(&e["appStateRoot"]), "{step}");
                continue;
            }
            assert_eq!(late, Ok(()), "{step}");
        }
        set_step(&mut s, e, p(), next(e));
    }
    assert_eq!(log.len(), 10);

    // draft A: an ACCOUNT recipient may be a shared account, which is
    // ACTIVE and has no route, so PAYOUT_SET accepts it.
    let sr = &pv["sharedRecipient"];
    let log = sr["log"].as_array().unwrap();
    let mut s = load(&log[0]["initialRecords"]);
    let e = &log[1];
    assert!(e["step"].as_str().unwrap().starts_with("PAYOUT_SET by P naming shared account S"), "{}", e["step"]);
    let shared = typed::get::<typed::Principal, _>(&s, &keys::principal(&b32(&sr["account"]))).unwrap();
    assert_eq!((shared.kind, shared.status), (typed::Principal::SHARED, typed::Principal::ACTIVE));
    set_step(&mut s, e, p(), next(e));
    settle_step(&mut s, &log[2], p());
    assert_eq!(log.len(), 3);
}

#[test]
fn the_envelope_writes() {
    // 1.9, 1.10, 5.4 (draft D's envelopeWrites): a shared account's 2-of-3
    // transfer, A signing and B co-signing, writes next = 1 at (S, 0, lane
    // 0) alone: A and B, as members, are proven already, and a proven
    // signer's Receivable is not written again: 146. A first claim by an address that never
    // signed, principal zero, writes its Nonce record and its Receivable:
    // 236, the envelope's worst state.
    let ew = &section_1()["shared"]["envelopeWrites"];
    let wallets = &section_1()["shared"]["wallets"];
    let w = |x: &str| -> [u8; 20] { bytes(&wallets[x]).try_into().unwrap() };
    for (case, principal, shared) in [("coSigned", b32(&ew["account"]), true), ("firstClaim", ZERO32, false)] {
        let c = &ew[case];
        let signer = c["signer"].as_str().unwrap();
        let co: Vec<[u8; 20]> = c["coSigners"].as_array().unwrap().iter().map(|x| w(x.as_str().unwrap())).collect();
        // The records the case says existed before.
        let mut before = State::new();
        if shared {
            let pr = typed::Principal { kind: 2, status: 1, ..typed::Principal::default() };
            typed::put(&mut before, &keys::principal(&principal), &pr).unwrap();
            // The members who sign are proven.
            for a in std::iter::once(w(signer)).chain(co.iter().copied()) {
                records::write(&mut before, &keys::receivable(&a), vec![]).unwrap();
            }
        }
        for x in c["writes"].as_array().unwrap().iter().filter(|x| x["existedBefore"] == true) {
            before.set(&bytes(&x["stateKey"]), bytes(&x["valueBytes"])).unwrap();
        }
        let h = TxHeader { principal, key_type: 1, key_id: address_word(&w(signer)), ..TxHeader::default() };
        let nonce_key = if shared { ZERO32 } else { h.key_id };
        assert_eq!(hex(&nonce_key), c["nonceKeyId"].as_str().unwrap(), "{case}");
        let mut o = Overlay::new(&before);
        tx::envelope_writes(&mut o, &h, &[], &nonce_key, &co).unwrap();
        let got: Vec<Json> = o
            .diff()
            .iter()
            .map(|(k, v)| {
                json!({"stateKey": hex(k), "valueBytes": hex(v.as_ref().unwrap()),
                                 "existedBefore": records::exists(&before, k).unwrap()})
            })
            .collect();
        assert_eq!(json!(got), c["writes"], "{case}");
        let bytes = chain_exec::work::new_state_bytes(&before, o.diff()).unwrap();
        assert_eq!(Some(bytes), c["stateBytes"].as_u64(), "{case}");
    }
    // draft B: a keyType-1 session key of P signs its first transaction.
    // The envelope writes its Nonce and sets lane 0 in lanesUsed, and no
    // Receivable: a session key's signature proves no wallet (1.10).
    let c = &ew["sessionKey"];
    let (key_id, grant) = (b32(&c["keyId"]), b32(&c["grantId"]));
    let address: [u8; 20] = bytes(&c["address"]).try_into().unwrap();
    assert_eq!(key_id, address_word(&address));
    let principal = b32(&c["principal"]);
    let writes = c["writes"].as_array().unwrap();
    // Before: the key's record with no lane used yet.
    let after_key = &writes[0];
    assert_eq!(after_key["existedBefore"], true);
    let k = bytes(&after_key["stateKey"]);
    assert_eq!(k, keys::session_key(&principal, &key_id));
    let mut before = State::new();
    before.set(&k, bytes(&after_key["valueBytes"])).unwrap();
    let sk = typed::get::<typed::SessionKey, _>(&before, &k).unwrap();
    assert_eq!((sk.key_type, sk.grant_id, sk.lanes_used & 1), (1, grant, 1));
    typed::put(&mut before, &k, &typed::SessionKey { lanes_used: sk.lanes_used & !1, ..sk }).unwrap();
    let h = TxHeader { principal, key_type: 1, key_id, auth_ref: grant, ..TxHeader::default() };
    assert_eq!(hex(&key_id), c["nonceKeyId"].as_str().unwrap());
    let mut o = Overlay::new(&before);
    tx::envelope_writes(&mut o, &h, &[], &key_id, &[]).unwrap();
    let got: Vec<Json> = o
        .diff()
        .iter()
        .map(|(k, v)| {
            json!({"stateKey": hex(k), "valueBytes": hex(v.as_ref().unwrap()),
                   "existedBefore": records::exists(&before, k).unwrap()})
        })
        .collect();
    assert_eq!(json!(got), c["writes"], "sessionKey");
    assert_eq!(c["receivableWritten"], false);
    assert!(!records::exists(&o, &keys::receivable(&address)).unwrap());
    assert_eq!(Some(chain_exec::work::new_state_bytes(&before, o.diff()).unwrap()), c["stateBytes"].as_u64());
    assert_eq!(ew["worstStateBytes"].as_u64(), Some(tx::ENVELOPE_STATE_BYTES));
    assert_eq!(ew["admissionStateRu"].as_u64(), Some(50 * tx::ENVELOPE_STATE_BYTES));
}
