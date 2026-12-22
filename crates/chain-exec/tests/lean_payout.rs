//! Replays the Lean payout model's vectors (a copy of the Lean lane's
//! `vectors/sm/ledger/payout.json`, format `6529-ledger-vectors/1`, 133
//! cases, the Lean models' draft A, which follows P61 in
//! draft B; this crate follows draft C, and no case differs between them) through this
//! crate: every case whose ops are transactions and clock moves, each
//! transaction through chain-tx's `admit` and `check_window` (steps 1-7)
//! and `tx::execute_with` (steps 9 and 10) with PAYOUT_SET's handler.
//!
//! - The vectors carry no signatures: a transaction counts as signed by its
//!   keyId, so step 8 is left out.
//! - A case that gives its `maxWork` counts the handler's work
//!   and no envelope state: the replay writes the signer's Nonce record
//!   first and signs one nonce above, so the envelope adds no bytes.
//! - `ValidatorKey` is the model's stand-in for the keys an account's
//!   authorization names (section 8); the replay gives PAYOUT_SET those
//!   keys through `payout::set_with`.
//! - Each family `post` names is compared whole: PayoutRoute, Balance,
//!   Receivable, Pending and Principal's status and `mergedInto`. Receipts
//!   are compared one by one, the detail included.
//! - `expect.payoutSetWork`: each executed PAYOUT_SET's work as
//!   the model counts it, the handler's alone: its opWork, its new state
//!   bytes without the envelope's, and the `ruUsed` they make with one
//!   secp256k1 signature; out of work, `maxWork`.
//! - The model prices, as this crate does: work is
//!   compared as it is. A tx op's `policyBytes` is the model's stand-in for
//!   an AccountPolicy it carries no record of: its 12 RU a byte are added
//!   to the replay's opWork, and a case whose maxWork sits at the bound
//!   with that policy is skipped and counted (`POLICY_BY_SIZE`).
//!
//! A PAYOUT_SET over a due `next` while the settle of `nextFromDay - 1`
//! is unfinished, with the settle's progress given (the op's
//! `settledThrough`), which section 7 will record: 1.11 refuses it 0x020A
//! at step 9 (`payout::lag_check`). Step 9's 0x1009 names header field 14,
//! maxWork, in both; the handler's own 0x1009 has detail 0.
//!
//! The settle's payout by route, the model's `system` ops PAYOUT and
//! PAYOUT_ACCOUNT, runs through `settle::pay_principal` (`Run::system`):
//! each bucket's amount leaves its `source`, and the buckets in order
//! share the op's `creditsLeft`, at the op's `creditFee` (0 when absent),
//! and the day's credits never bind. CLAIM_PAYOUT is AWARD_CLAIM's payout
//! (1.13): step 9's count of its credits (`settle::claim_count`), refused
//! 0x2907 above `maxCredits` with nothing paid, then the amount out of the
//! account's CLAIMABLE balance by `settle::pay_claim`. `expect.payoutWork`
//! and `expect.claimCount` are compared whole, a refusal's detail field 2.
//! A claim carries its `claimed` amount and its `reserve`: step 9 counts on
//! the claimed amount, stopping once the count passes `maxCredits` as both
//! sides do, and the rest, claimed less the reservation, is paid out of
//! the account's CLAIMABLE balance. A settle's own bucket may carry its
//! account's `claimable`, also out of that balance, paid with its amount as
//! one. The vectors are a copy of the reference
//! draft I's (sha256 2e20cf2c..., 133
//! cases, the kind-27 claimable re-pin to P61 -v1). Its pending ids
//! are its own, given in turn (`pendingIds`); the replay's, which 1.10
//! derives from the sender's count, are named by them in the order they
//! are made (`Run::named`), and the pre's open items are counted for each
//! sender and recipient as 1.10 counts them. `expect.credits` is compared
//! by what each credited holder gained, and `expect.creditsLeft` whole.

use std::collections::{BTreeMap, BTreeSet};

use chain_exec::handlers::payout;
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AddressBinding, Balance, PayoutRoute, Pending, PendingCount, Principal};
use chain_exec::{money, settle, tx, work, Block, Env, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::records;
use chain_state::state::StateScan;
use chain_state::State;
use chain_tx::codes;
use chain_tx::envelope::{check_window, SCHEMA_SIGNED_TX, SCHEMA_VERSION};
use chain_tx::hash::{hex, unhex, B32};
use chain_tx::header::{encode_signatures, SigEntry, TxHeader};
use chain_tx::ops::{code, Op, PayoutRecipient};
use chain_tx::rules::Rules;
use serde_json::{json, Value as Json};

const NETWORK: B32 = [0x65; 32];

/// The copy's SHA-256: the reference's
/// `vectors/sm/ledger/payout.json`, byte for byte.
const PAYOUT_SHA256: &str = "2e20cf2c1c552bca63ebecec0c206fc4bf25c1dcde1bbc29a3e90b30bf2b2d17";

/// Where a claim and an own bucket's claimable are paid from (1.13 since
/// draft J, the model since draft I): the account's own Balance of holder
/// kind 27, CLAIMABLE. No CLAIM_POOL.
fn claim_source(o: &mut chain_state::Overlay<'_, State>, account: &B32, x: u128) {
    money::debit(o, HolderKind::Claimable, account, &chain_tx::ids::asset_fake6529(), x).unwrap();
}

fn s(v: &Json) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(s(v)).unwrap()
}

fn b32(v: &Json) -> B32 {
    bytes(v).try_into().unwrap()
}

fn addr(v: &Json) -> [u8; 20] {
    bytes(v).try_into().unwrap()
}

fn u64_of(v: &Json) -> u64 {
    v.as_u64().unwrap_or_else(|| s(v).parse().unwrap())
}

fn recipients(v: &Json) -> Vec<PayoutRecipient> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|r| PayoutRecipient { kind: u64_of(&r["kind"]) as u8, id: b32(&r["id"]), bps: u64_of(&r["bps"]) as u16 })
        .collect()
}

fn recipients_json(rs: &[PayoutRecipient]) -> Json {
    rs.iter().map(|r| json!({"kind": r.kind, "id": hex(&r.id), "bps": r.bps})).collect()
}

/// A family's records as the vectors list them, in a canonical order.
fn canonical(v: &Json) -> BTreeSet<String> {
    v.as_array().unwrap().iter().map(|r| r.to_string()).collect()
}

struct Run {
    state: State,
    time: u64,
    /// The keys each account's authorization names.
    own: BTreeMap<B32, BTreeSet<B32>>,
    /// The last executed PAYOUT_SET's work as the model counts it, the
    /// handler's alone: (opWork, its new state bytes).
    work: Option<(u64, u64)>,
    /// The model's name for each pending item the replay made.
    named: BTreeMap<B32, B32>,
}

impl Run {
    fn new(pre: &Json) -> Run {
        let mut st = State::new();
        for p in pre["Principal"].as_array().unwrap() {
            let merged_into = p.get("mergedInto").map_or([0; 32], b32);
            // A shared account's record names its kind.
            let r = Principal {
                kind: p.get("kind").map_or(Principal::PERSON, |k| u64_of(k) as u8),
                status: u64_of(&p["status"]) as u8,
                merged_into,
                ..Principal::default()
            };
            typed::put(&mut st, &keys::principal(&b32(&p["principal"])), &r).unwrap();
        }
        for b in pre["AddressBinding"].as_array().unwrap() {
            let r = AddressBinding {
                principal_id: b32(&b["principalId"]),
                via: AddressBinding::ANCHOR,
                ..Default::default()
            };
            typed::put(&mut st, &keys::address_binding(&addr(&b["address"])), &r).unwrap();
        }
        for r in pre["Receivable"].as_array().unwrap() {
            records::write(&mut st, &keys::receivable(&addr(&r["address"])), vec![]).unwrap();
        }
        for b in pre["Balance"].as_array().unwrap() {
            let kind = HolderKind::from_u8(u64_of(&b["holderKind"]) as u8).unwrap();
            let k = keys::balance(kind, &b32(&b["holder"]), &b32(&b["asset"]));
            typed::put(&mut st, &k, &Balance { amount: s(&b["amount"]).parse().unwrap() }).unwrap();
        }
        let mut counts: BTreeMap<(u8, B32), u32> = BTreeMap::new();
        for p in pre["Pending"].as_array().unwrap() {
            let r = Pending {
                recipient: addr(&p["recipient"]),
                sender: b32(&p["sender"]),
                expires_ms: u64_of(&p["expiresMs"]),
            };
            typed::put(&mut st, &keys::pending(&b32(&p["pendingId"])), &r).unwrap();
            *counts.entry((PendingCount::SENDER, r.sender)).or_default() += 1;
            *counts.entry((PendingCount::RECIPIENT, chain_tx::hash::address_word(&r.recipient))).or_default() += 1;
        }
        // 1.10's counts beside the open items: each sender's open and next
        // sequence, each recipient's open.
        for ((side, party), n) in counts {
            let next_seq = if side == PendingCount::SENDER { u64::from(n) } else { 0 };
            typed::put(&mut st, &keys::pending_count(side, &party), &PendingCount { open: n, next_seq }).unwrap();
        }
        for r in pre["PayoutRoute"].as_array().unwrap() {
            let route = PayoutRoute {
                current: recipients(&r["current"]),
                next: recipients(&r["next"]),
                next_from_day: u64_of(&r["nextFromDay"]) as u32,
            };
            typed::put(&mut st, &keys::payout_route(&b32(&r["principal"]), &b32(&r["validatorKeyId"])), &route)
                .unwrap();
        }
        let mut own: BTreeMap<B32, BTreeSet<B32>> = BTreeMap::new();
        for k in pre["ValidatorKey"].as_array().unwrap() {
            own.entry(b32(&k["principal"])).or_default().insert(b32(&k["keyId"]));
        }
        Run { state: st, time: u64_of(&pre["Meta"]["timeMs"]), own, work: None, named: BTreeMap::new() }
    }

    fn header(&self, h: &Json) -> TxHeader {
        TxHeader {
            rule_version: 1,
            principal: b32(&h["principal"]),
            key_type: u64_of(&h["keyType"]) as u8,
            key_id: b32(&h["keyId"]),
            auth_ref: b32(&h["authRef"]),
            nonce_lane: u64_of(&h["nonceLane"]) as u32,
            nonce: u64_of(&h["nonce"]),
            not_before: self.time,
            expires_at: self.time + 1,
            fee_mode: u64_of(&h["feeMode"]) as u8,
            max_fee: s(&h["maxFee"]).parse().unwrap(),
            // draft D: a case may give its maxWork.
            max_work: h.get("maxWork").map_or(1_000_000, u64_of),
            tip_per_ru: s(&h["tipPerRU"]).parse().unwrap(),
            ..TxHeader::default()
        }
    }

    /// The signed transaction's bytes, its body written by hand so a body
    /// step 6 refuses reaches the decoder as the case has it. The
    /// signature is a canonical placeholder.
    fn wire(&self, h: &TxHeader, body: &Json) -> Vec<u8> {
        assert_eq!(s(&body["type"]), "PAYOUT_SET");
        let mut b = b32(&body["validatorKeyId"]).to_vec();
        let rs = body["recipients"].as_array().unwrap();
        b.extend_from_slice(&(rs.len() as u32).to_be_bytes());
        for r in rs {
            b.push(u64_of(&r["kind"]) as u8);
            b.extend_from_slice(&bytes(&r["id"]));
            b.extend_from_slice(&(u64_of(&r["bps"]) as u16).to_be_bytes());
        }
        let mut out = Vec::new();
        out.extend_from_slice(&SCHEMA_SIGNED_TX.to_be_bytes());
        out.extend_from_slice(&SCHEMA_VERSION.to_be_bytes());
        out.extend_from_slice(&NETWORK);
        h.encode(&mut out);
        out.extend_from_slice(&code::PAYOUT_SET.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&b);
        let sig = [&[0u8; 64][..], &[27]].concat();
        encode_signatures(&[SigEntry { role: 0, key_type: h.key_type, sig, proof: vec![] }], &mut out);
        out
    }

    fn tx(&mut self, header: &Json, body: &Json) -> Json {
        let receipt = |status: &str, code: u16, detail: u32| json!({"status": status, "code": code, "detail": detail, "feeCharged": "0"});
        // The model's settle is never late but where an op gives its
        // progress (`late_settle`): every day before the block's has
        // settled, as SettleCursor's finishedDay says (1.11, 7.5).
        let yesterday = (self.time / 86_400_000) as u32 - 1;
        let cur = chain_exec::typed::SettleCursorRecord { finished_day: yesterday, ..Default::default() };
        typed::put(&mut self.state, &keys::settle_cursor(), &cur).unwrap();
        let mut h = self.header(header);
        if header.get("maxWork").is_some() {
            // draft D: a case that gives its maxWork counts the handler's
            // work alone, and no envelope state. The replay gives the
            // signer's namespace a Nonce record first, one above the
            // case's nonce, and signs with that one, so the envelope's
            // write adds no bytes.
            h.nonce += 1;
            let k = keys::nonce(&h.principal, &h.key_id, h.nonce_lane);
            typed::put(&mut self.state, &k, &typed::Nonce { next: h.nonce }).unwrap();
        }
        self.work = None;
        let bytes = self.wire(&h, body);
        let a = match chain_tx::admit(&bytes, &Rules::with_later_ops(NETWORK))
            .and_then(|a| check_window(&a.tx.header, self.time).map(|_| a))
        {
            Ok(a) => a,
            Err(r) => return receipt("inadmissible", r.code, r.detail),
        };
        let Op::PayoutSet(o) = &a.op else { panic!("PAYOUT_SET") };
        let params = Params::with_later_ops();
        let env = Env {
            block: Block { height: 1, time_ms: self.time },
            params: &params,
            tdh: &HeldLists::new(),
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
        };
        let own = self.own.get(&h.principal).cloned().unwrap_or_default();
        let out = tx::execute_with(
            &self.state,
            &env,
            &a,
            work::base_op_work_in(a.op.code(), &params.rules).unwrap(),
            |s, cx| payout::set_with(s, cx, o, |k| Ok(own.contains(k))),
        );
        match out.unwrap() {
            TxOutcome::Inadmissible(r) => receipt("inadmissible", r.code, r.detail),
            TxOutcome::Executed(e) => {
                // The model counts the handler's work alone: opWork from
                // ruUsed less sigWork and every new byte, and the bytes
                // less the envelope's (the signer's Nonce and Receivable).
                let total = work::new_state_bytes(&self.state, &e.diff).unwrap();
                let address = chain_tx::hash::word_address(&h.key_id).unwrap();
                let envelope_keys = [keys::nonce(&h.principal, &h.key_id, h.nonce_lane), keys::receivable(&address)];
                let envelope: chain_state::state::Diff = e
                    .diff
                    .iter()
                    .filter(|(k, _)| envelope_keys.contains(k))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                let env_bytes = work::new_state_bytes(&self.state, &envelope).unwrap();
                let sig = chain_exec::work::signatures_work(&a.tx.signatures).unwrap();
                let op_work = e.ru_used - sig - u64::from(params.state_ru_per_byte) * total;
                self.work = Some((op_work, total - env_bytes));
                self.state.apply(&e.diff).unwrap();
                receipt(if e.code == 0 { "ok" } else { "failed" }, e.code, e.detail)
            }
        }
    }

    /// Step 9's late-settle rule for a PAYOUT_SET the model gives the
    /// settle's progress (`settledThrough`), which section 7 will record:
    /// `payout::lag_check` at the block's cycle day. Its refusal, if any.
    fn late_settle(&self, op: &Json) -> Option<Json> {
        let done = op.get("settledThrough").map(|d| u64_of(d) as u32)?;
        let p = b32(&op["header"]["principal"]);
        let key = b32(&op["body"]["validatorKeyId"]);
        let day = (self.time / 86_400_000) as u32;
        match payout::lag_check(&self.state, &p, &key, day, Some(done)) {
            Ok(_) => None,
            Err(chain_exec::Fail::Rule(r)) => {
                Some(json!({"status": "inadmissible", "code": r.code, "detail": r.detail, "feeCharged": "0"}))
            }
            Err(chain_exec::Fail::Stop(e)) => panic!("the block stops: {e}"),
        }
    }

    /// The model's PAYOUT or PAYOUT_ACCOUNT op: each bucket's amount
    /// leaves its source and goes out by `settle::pay_principal` at the
    /// op's cycle, in a block at the model's time, the buckets sharing the
    /// op's `creditsLeft`. Returns the credits left. The pending items it
    /// makes take the op's `pendingIds` in turn.
    fn system(&mut self, i: usize, body: &Json, out: &mut Outs) {
        let account = b32(&body["account"]);
        let mut rules = Rules::with_later_ops(NETWORK);
        rules.payout_credit_fee = body.get("creditFee").map_or(0, |f| s(f).parse().unwrap());
        let params = Params::new(rules);
        let sr = params.settle_rules().unwrap();
        let at = settle::At { block: Block { height: 1, time_ms: self.time }, params: &params, rules: &sr };
        let cycle = u64_of(&body["cycle"]) as u32;
        let seq_key = keys::pending_count(PendingCount::SENDER, &account);
        let seq0 = typed::get::<PendingCount, _>(&self.state, &seq_key).unwrap().next_seq;
        let mut o = chain_state::Overlay::new(&self.state);
        let debit = |o: &mut chain_state::Overlay<'_, State>, b: &Json, x: u128| {
            let src = &b["source"];
            let kind = HolderKind::from_u8(u64_of(&src["holderKind"]) as u8).unwrap();
            money::debit(o, kind, &b32(&src["holder"]), &chain_tx::ids::asset_fake6529(), x).unwrap();
        };
        let left = match s(&body["type"]) {
            "CLAIM_PAYOUT" => {
                // draft A: step 9 counts the claimed amount, stopping once
                // the count passes maxCredits as the chain does; the rest,
                // claimed less the reservation, is paid out of the
                // account's CLAIMABLE balance.
                let claimed: u128 = s(&body["claimed"]).parse().unwrap();
                let reserve: u128 = s(&body["reserve"]).parse().unwrap();
                let max = u64_of(&body["maxCredits"]) as u16;
                let counted = settle::claim_count(&o, &account, claimed, cycle, &sr, max).unwrap();
                let full = settle::claim_count(&o, &account, claimed, cycle, &sr, u16::MAX).unwrap();
                assert_eq!(counted > u32::from(max), full > u32::from(max), "the stop changes no verdict");
                out.stopped += usize::from(counted != full);
                if counted > u32::from(max) {
                    let detail = codes::Reject::field(codes::CLAIM_CREDITS_EXCEEDED, 2, 0).detail;
                    out.counts.push(json!({"txIndex": i, "counted": counted, "code": codes::CLAIM_CREDITS_EXCEEDED,
                                           "detail": detail}));
                    return;
                }
                out.counts.push(json!({"txIndex": i, "counted": counted}));
                let x = claimed - reserve;
                claim_source(&mut o, &account, x);
                let mut credits = chain_econ::daily::Credits { account: max.min(sr.max_payout_credits), day: u32::MAX };
                let work = settle::pay_claim(&mut o, &at, &account, x, cycle, &mut credits).unwrap();
                out.works.push(json!({"txIndex": i, "work": work}));
                credits.account
            }
            kind => {
                let left = u64_of(&body["creditsLeft"]) as u16;
                let mut credits = chain_econ::daily::Credits { account: left, day: u32::MAX };
                let buckets: Vec<Json> = match kind {
                    "PAYOUT" => vec![body.clone()],
                    "PAYOUT_ACCOUNT" => body["buckets"].as_array().unwrap().clone(),
                    other => panic!("a system op the replay doesn't run: {other}"),
                };
                // 7.5's walk: the key buckets, then the own bucket last, no
                // key twice.
                let ks: Vec<B32> = buckets.iter().map(|b| b32(&b["validatorKeyId"])).collect();
                let own_last = ks.iter().position(|k| *k == [0; 32]).is_none_or(|p| p + 1 == ks.len());
                assert!(own_last && ks.iter().collect::<BTreeSet<_>>().len() == ks.len(), "a walk 7.5 never makes");
                for b in &buckets {
                    let x: u128 = s(&b["amount"]).parse().unwrap();
                    debit(&mut o, b, x);
                    let k = b32(&b["validatorKeyId"]);
                    // draft A: the own bucket's claimable, out of the
                    // account's CLAIMABLE balance, paid with its amount as
                    // one (1.13).
                    let owed: u128 = b.get("claimable").map_or(0, |c| s(c).parse().unwrap());
                    assert!(owed == 0 || k == [0; 32], "a key bucket with claimable");
                    if owed != 0 {
                        claim_source(&mut o, &account, owed);
                    }
                    let work = settle::pay_principal(&mut o, &at, &account, &k, x + owed, cycle, &mut credits).unwrap();
                    out.works.push(if kind == "PAYOUT" {
                        json!({"txIndex": i, "work": work})
                    } else {
                        json!({"txIndex": i, "bucket": hex(&k), "work": work})
                    });
                }
                credits.account
            }
        };
        let d = o.into_diff();
        self.state.apply(&d).unwrap();
        out.lefts.push(json!({"txIndex": i, "left": left}));
        let next = typed::get::<PendingCount, _>(&self.state, &seq_key).unwrap().next_seq;
        let names = body["pendingIds"].as_array().unwrap();
        for (j, seq) in (seq0..next).enumerate() {
            self.named.insert(chain_tx::ids::pending_id(&account, seq), b32(&names[j]));
        }
    }

    /// The replay's id for an item the model names `id`.
    fn ours(&self, id: &B32) -> B32 {
        self.named.iter().find(|(_, theirs)| *theirs == id).map_or(*id, |(o, _)| *o)
    }

    /// The model's name for the replay's item `id`.
    fn theirs(&self, id: &[u8]) -> String {
        let id: B32 = id.try_into().unwrap();
        hex(self.named.get(&id).unwrap_or(&id))
    }

    /// Each credit the model lists for op `i` against what its holder
    /// gained over the op.
    fn check_credits(&self, before: &State, credits: &Json, i: usize, id: &str) {
        let mut want: BTreeMap<(u8, B32), u128> = BTreeMap::new();
        for c in credits.as_array().unwrap().iter().filter(|c| c["txIndex"] == json!(i)) {
            let who = bytes(&c["id"]);
            let holder = match s(&c["to"]) {
                // An address bound to a principal credits it: "principal".
                "account" | "principal" => (HolderKind::Principal, who.try_into().unwrap()),
                "address" => (HolderKind::Address, chain_tx::hash::address_word(&who.try_into().unwrap())),
                "pending" => (HolderKind::Pending, self.ours(&who.try_into().unwrap())),
                other => panic!("{id}: a credit to {other}"),
            };
            *want.entry((holder.0 as u8, holder.1)).or_default() += s(&c["amount"]).parse::<u128>().unwrap();
        }
        for ((kind, h), x) in want {
            let kind = HolderKind::from_u8(kind).unwrap();
            let gained = money::balance(&self.state, kind, &h, &chain_tx::ids::asset_fake6529()).unwrap()
                - money::balance(before, kind, &h, &chain_tx::ids::asset_fake6529()).unwrap();
            assert_eq!(gained, x, "{id}: op {i}'s credit to {kind:?} {}", hex(&h));
        }
    }

    fn family(&self, id: u16) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.state.range(&id.to_be_bytes(), None, usize::MAX).unwrap()
    }

    /// The replay's records of a family, as the vectors write them.
    fn records(&self, name: &str) -> BTreeSet<String> {
        let fam = |id| self.family(id).into_iter().map(|(k, _)| k);
        let out: Vec<Json> = match name {
            "PayoutRoute" => fam(keys::family::PAYOUT_ROUTE)
                .map(|k| {
                    let r = typed::get::<PayoutRoute, _>(&self.state, &k).unwrap();
                    json!({"principal": hex(&k[2..34]), "validatorKeyId": hex(&k[34..66]),
                           "current": recipients_json(&r.current), "next": recipients_json(&r.next),
                           "nextFromDay": r.next_from_day})
                })
                .collect(),
            "Balance" => fam(keys::family::BALANCE)
                .map(|k| {
                    let b = typed::get::<Balance, _>(&self.state, &k).unwrap();
                    let holder =
                        if k[2] == HolderKind::Pending as u8 { self.theirs(&k[3..35]) } else { hex(&k[3..35]) };
                    json!({"holderKind": k[2], "holder": holder, "asset": hex(&k[35..67]),
                           "amount": b.amount.to_string()})
                })
                .collect(),
            "Receivable" => fam(keys::family::RECEIVABLE).map(|k| json!({"address": hex(&k[2..22])})).collect(),
            "Pending" => fam(keys::family::PENDING)
                .map(|k| {
                    let p = typed::get::<Pending, _>(&self.state, &k).unwrap();
                    json!({"pendingId": self.theirs(&k[2..34]), "recipient": hex(&p.recipient),
                           "sender": hex(&p.sender), "expiresMs": p.expires_ms.to_string()})
                })
                .collect(),
            "Principal" => fam(keys::family::PRINCIPAL)
                .map(|k| {
                    // `mergedInto`, as the model writes it, only once set.
                    let p = typed::get::<Principal, _>(&self.state, &k).unwrap();
                    let mut r = json!({"principal": hex(&k[2..34]), "status": p.status});
                    if p.kind != Principal::PERSON {
                        r["kind"] = json!(p.kind);
                    }
                    if p.merged_into != [0; 32] {
                        r["mergedInto"] = json!(hex(&p.merged_into));
                    }
                    r
                })
                .collect(),
            _ => return BTreeSet::new(),
        };
        out.iter().map(|r| r.to_string()).collect()
    }
}

/// What a case's system ops give, in order.
#[derive(Default)]
struct Outs {
    lefts: Vec<Json>,
    works: Vec<Json>,
    counts: Vec<Json>,
    /// Claims whose count stops before the route's end, below the full
    /// count (draft L's stop, which the model makes too since draft A).
    stopped: usize,
}

/// Why a case is skipped, if it is.
fn skip_reason(case: &Json) -> Option<&'static str> {
    let ops = case["ops"].as_array().unwrap();
    // set/policy-below-admission: step 9's bound with a policy, 48,264 RU
    // more, which a policy given by its size alone cannot make here.
    if ops.iter().any(|o| o.get("policyBytes").is_some() && o["header"].get("maxWork").is_some()) {
        let below = case["receipts"].as_array().unwrap().iter().any(|r| r["code"] == codes::WORK_EXHAUSTED);
        if below {
            return Some(POLICY_BY_SIZE);
        }
    }
    None
}

/// A known gap of this replay, not of either side: the model gives a
/// principal's AccountPolicy by its size alone (`policyBytes`), so step
/// 9's bound with a policy, which needs a record, is not reached here.
const POLICY_BY_SIZE: &str = "a policy the model gives by its size alone";

/// The cases whose PAYOUT_SET the late-settle rule refuses.
fn late_settle_cases(case: &Json) -> bool {
    let ops = case["ops"].as_array().unwrap();
    let mut time = u64_of(&case["pre"]["Meta"]["timeMs"]);
    for o in ops {
        match s(&o["op"]) {
            "clock" => time = time.max(u64_of(&o["timeMs"])),
            "tx" => {
                let Some(done) = o.get("settledThrough").map(u64_of) else { continue };
                let day = time / 86_400_000;
                let late = case["pre"]["PayoutRoute"].as_array().unwrap().iter().any(|r| {
                    let from = u64_of(&r["nextFromDay"]);
                    s(&r["principal"]) == s(&o["header"]["principal"]) && from != 0 && from <= day && done < from - 1
                });
                if late {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

#[test]
fn the_lean_payout_cases() {
    use sha2::Digest;
    let path = format!("{}/vectors/lean/payout.json", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(&path).unwrap();
    let sum = sha2::Sha256::digest(&bytes);
    assert_eq!(
        chain_tx::hash::hex(&sum).trim_start_matches("0x"),
        PAYOUT_SHA256,
        "the Lean lane's file, byte for byte"
    );
    let v: Json = serde_json::from_slice(&bytes).unwrap();
    assert_eq!((v["format"].as_str(), v["ruleVersion"].as_u64()), (Some("6529-ledger-vectors/1"), Some(1)));
    let (mut replayed, mut skipped): (usize, BTreeMap<&str, usize>) = (0, BTreeMap::new());
    let (mut late, mut settled, mut stopped) = (0, 0, 0);
    let mut compared = BTreeSet::new();
    for case in v["cases"].as_array().unwrap() {
        let id = s(&case["id"]);
        assert_eq!(case["kind"], "payout", "{id}");
        if let Some(why) = skip_reason(case) {
            *skipped.entry(why).or_default() += 1;
            continue;
        }
        late += usize::from(late_settle_cases(case));
        let mut run = Run::new(&case["pre"]);
        let (mut receipts, mut set_work, mut outs) = (vec![], vec![], Outs::default());
        for (i, op) in case["ops"].as_array().unwrap().iter().enumerate() {
            match s(&op["op"]) {
                "tx" => {
                    run.work = None;
                    let mut r = match run.late_settle(op) {
                        Some(refused) => refused,
                        None => run.tx(&op["header"], &op["body"]),
                    };
                    r["txIndex"] = json!(i);
                    match run.work {
                        // Out of work (0x1009): maxWork is charged.
                        Some(_) if r["code"] == codes::WORK_EXHAUSTED => {
                            set_work.push(json!({"txIndex": i, "ruUsed": u64_of(&op["header"]["maxWork"])}));
                        }
                        Some((op_work, bytes)) => {
                            // The model's policy, by its size alone: its read.
                            let read = op.get("policyBytes").map_or(0, u64_of) * chain_tx::work::POLICY_READ_PER_BYTE;
                            let op_work = op_work + read;
                            set_work.push(json!({"txIndex": i, "opWork": op_work,
                                "stateBytes": bytes, "ruUsed": op_work + 90_000 + 50 * bytes}))
                        }
                        None => {}
                    }
                    receipts.push(r);
                }
                "clock" => run.time = run.time.max(u64_of(&op["timeMs"])),
                "system" => {
                    let before = run.state.copy_full();
                    run.system(i, &op["body"], &mut outs);
                    run.check_credits(&before, &case["expect"]["credits"], i, id);
                }
                other => panic!("{id}: an op the replay doesn't run: {other}"),
            }
        }
        let want: Vec<Json> = case["receipts"].as_array().unwrap().to_vec();
        let got: Vec<Json> = receipts
            .iter()
            .map(|r| {
                json!({"txIndex": r["txIndex"], "status": r["status"], "code": r["code"], "detail": r["detail"],
                       "feeCharged": r["feeCharged"]})
            })
            .collect();
        assert_eq!(got, want, "{id}: receipts");
        if let Some(w) = case["expect"].get("creditsLeft") {
            assert_eq!(json!(outs.lefts), *w, "{id}: creditsLeft");
        }
        stopped += outs.stopped;
        for (name, got) in [("payoutWork", &outs.works), ("claimCount", &outs.counts)] {
            if let Some(w) = case["expect"].get(name) {
                assert_eq!(json!(got), *w, "{id}: {name}");
                compared.insert(name.to_string());
            }
        }
        settled += usize::from(case["ops"].as_array().unwrap().iter().any(|o| o["op"] == "system"));
        // draft E: each PAYOUT_SET's work, where the case gives it.
        if let Some(w) = case["expect"].get("payoutSetWork") {
            assert_eq!(json!(set_work), *w, "{id}: payoutSetWork");
            compared.insert("payoutSetWork".to_string());
        }
        for (name, records) in case["post"].as_object().unwrap() {
            if matches!(name.as_str(), "PayoutRoute" | "Balance" | "Receivable" | "Pending" | "Principal") {
                assert_eq!(run.records(name), canonical(records), "{id}: {name}");
                compared.insert(name.clone());
            }
        }
        replayed += 1;
    }
    // Every set, refusal, step-6, split and settle case runs, the four a
    // late settle refuses among them.
    eprintln!(
        "the Lean payout cases: {replayed} replayed, {settled} with the settle, {late} refused by a late settle; \
         skipped: {skipped:?}"
    );
    assert_eq!((replayed, settled, late), (132, 86, 5), "replayed");
    // draft A's claim/count-stops: the count stops past maxCredits with a
    // route still to read, the model's count and the chain's both stopped.
    eprintln!("  claims whose count stopped: {stopped}");
    assert!(stopped >= 1, "claim/count-stops runs the stop");
    assert_eq!(skipped.get(POLICY_BY_SIZE), Some(&1), "skipped: {skipped:?}");
    assert_eq!(skipped.len(), 1, "skipped: {skipped:?}");
    assert!(compared.contains("payoutWork") && compared.contains("claimCount"));
    assert!(compared.contains("PayoutRoute") && compared.contains("Balance") && compared.contains("payoutSetWork"));
}
