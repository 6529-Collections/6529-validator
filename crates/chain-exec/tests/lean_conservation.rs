//! Replays the Lean conservation model's vectors that run without section
//! 7: a copy of the Lean lane's `vectors/sm/ledger/conservation.json` at
//! the reference (sha256
//! 46355d1c..., 330 cases: conservation option (a), the kind-27 claimable
//! re-pin to P61 -v1, and review L1), format `6529-ledger-vectors/1`, in
//! this crate's `vectors/lean/` (`lean_ledger.rs` says why it is a copy).
//! 1.13's AwardDelivery is loaded and compared. Since that re-pin the model
//! holds the claimable as the chain does since draft A, the account's
//! Balance[CLAIMABLE] (holder kind 27), with an AwardDelivery record of its
//! mode alone and no CLAIM_POOL, so the replay reads and writes that form
//! as it is, and every replay checks that no CLAIM_POOL balance is left.
//! The model's BIND and UNBIND bodies run as 5.7's binding and unbinding.
//!
//! The model charges section 6's fee since conservation option (a), at
//! draft B: each transaction op gives its block's base fees and proposer,
//! its stored length `txBytes`, the `ruUsed` it charges, the `charge`
//! (base and tip) and, when the refund goes elsewhere than the payer,
//! `refundTo`. The cases compared here are those that run no
//! REWARD_AND_FEE_SETTLE or SETTLE_CHUNK, which are section 7's.
//! - A transaction that sets maxFee or a tip runs through section 6's fee
//!   step (`tx::execute_charged`) on the model's terms: its block's base
//!   fees and proposer (the tip to the bucket of the proposer's
//!   `PROPOSER_KEY`), its header's maxWork, maxFee and tipPerRU, and
//!   `txBytes` as the stored length, so coverage, the reserve before the
//!   handler and the charge after it are the chain's own over the model's
//!   inputs, and the fee terms it prices are checked equal to the model's.
//!   A refusal at fee coverage is the chain's, with the model's code and
//!   detail.
//! - The model's maxWork and `ruUsed` are its own figures, below the
//!   chain's work for IDENTITY_CREATE (step 9's work bound), for a
//!   transfer that opens a pending item, and for some claims. Such a
//!   transaction fails 0x1009, which the model never gives; it runs again
//!   at rule version 1's most work, maxFee raised to the worst there, and
//!   its payer credited the reserve's growth first, so the handler sees
//!   the balance the model's reserve leaves (a claim's payer, the amount
//!   it claims, is credited nothing: it pays the chain's reserve and gets
//!   back the rest of it). `RERUNS` names each one, by case and op; one
//!   it does not name, or one it names that no longer needs it, is a
//!   difference.
//! - The chain's charge is tied to its own metered work: it must be
//!   `Fee::charge` at the chain's `ruUsed` and code under the terms it
//!   priced. How the chain meters is `spec_fees`'s, not this replay's.
//! - Against the model: `Fee::charge` on the model's terms at the model's
//!   `ruUsed` and the handler's code, its base and tip against `charge`
//!   and its total against the receipt's `feeCharged`. The replay then
//!   moves the base, tip and refund from the chain's charge to that one,
//!   at FEE_POOL (and `FeeShares.unassigned`), the proposer's bucket and
//!   the refund's holder, and every flow's holder is compared: the tip's
//!   bucket and FEE_POOL through the families read back, and the refund's
//!   holder, the one 6.3's rule names for the payer and the outcome
//!   (`Payer::refund_to`), against the op's `refundTo`, or the payer's own
//!   holder when it gives none.
//! - A stop in `tx::execute` or `tx::execute_charged` (an invariant, such
//!   as a tip to a bucket the chain refuses) is a difference of its case,
//!   named, and the case goes on.
//! - A stand-in handler (`stub`) has no seam under the fee step:
//!   `tx::execute_with` takes no FeeStep, so a case whose stub executes
//!   under a fee is passed over, counted. A test seam that takes one (an
//!   `execute_with_charged`) would let them replay, next round.
//! - A transaction with maxFee 0 and no tip is the model's free one. It
//!   runs through steps 9 and 10 with no fee step (`tx::execute`), since
//!   section 6 would refuse it at fee coverage (0x0305, header field 13).
//!
//! As in `lean_ledger.rs`, the vectors carry no signatures: a transaction
//! counts as signed by its keyId, so step 8 is left out, and a `stub` body
//! is PROFILE_REPLACE with a stand-in handler that returns its
//! `handlerCode` (`tx::execute_with`). The model names each new principal
//! (`newPrincipalId`) and each pending item a transfer opens
//! (`pendingId`), and the replay maps the chain's to them, in headers,
//! bodies and the state it reads back.
//!
//! What the replay adds, since the model leaves it out:
//! - each principal with a record (the case's `Principal` family, one
//!   record for each, `mergedInto` null unless it has merged) is an
//!   ACTIVE identity, and one with `mergedInto` is MERGED, listed in its
//!   target's `mergedFrom`;
//! - each binding goes through `bindings::bind`, the first of a principal
//!   as its anchor;
//! - an address's balance is an unbound address's credit
//!   (`money::credit_unbound`), so it holds its ADDRESS number;
//! - a pending item has its counts;
//! - the day `Meta` names holds each IDENTITY_CREATE's `cluster` as one
//!   consolidation, its `TdhDay` record the lists' roots, and is the
//!   chain's activation day, so the binding step has not lagged.
//!
//! The model's system bodies:
//! - PENDING_EXPIRE runs CHAIN-SPEC 5.8's item at the case's time. The
//!   model refuses one not yet due (NotDue); the chain's queue never hands
//!   it out early, and run anyway it writes nothing.
//! - MERGE {from, into} runs 5.7's merge: its start, then MERGE_WORK in
//!   turns until `from` is MERGED.
//! - The BIND, UNBIND and MERGE the model refuses (AlreadyBound, NotBound,
//!   MergeSelf, NoBinding, Merged) are guards on its own stand-ins for
//!   5.7's binding step, whose rule never asks for them: such a case is
//!   counted, and its post must equal its pre.
//!
//! A `blockEnd` {slot, totalWeight, votes} is the fee recipients' end of
//! that block (`fees::shares_at_block_end`), each vote's `holder` its
//! key's bucket, under rule version 1's window: 8 slots an epoch, and
//! `voteInclusionEpochs` 2. The model lists the live FeeShares without
//! their links and leaves FeeShares out: the replay links them by slot and
//! sets `unassigned` to what FEE_POOL holds past what they owe. A block end
//! the model refuses writes nothing: a vote outside its window, votes not
//! strictly ascending, or more weight than the slot's committees' make the
//! block invalid; a slot not after the newest share's stops the block, and
//! so does a slot weight past 2^64 - 1, which the model refuses
//! (`SlotWeight`): section 8 never gives one, a W_s being at most its
//! roster's W, a uint64.
//!
//! Compared: each receipt whole, its status, code and detail; Balance,
//! AddressBinding, Receivable, Pending, Principal and FeeShare, each family
//! whole; and the sum of every balance against IssuedTotal, which no case
//! changes. At draft B the model and the chain agree on every case
//! replayed, each charge at the model's `ruUsed` and each flow's holder
//! among them. The one known difference
//! of draft C (`VOTE_ORDER`): the model refused a block end whose votes
//! were not strictly ascending, which the reference takes in block
//! order. It is closed, 0 cases, and still counted.
//!
//! Passed over, each reason's count pinned: a case with a reward and fee
//! settle (section 7, which `spec_awards` replays from the spec's logs),
//! and a case whose stand-in handler executes under a fee.

use std::collections::BTreeMap;

use chain_econ::awards::{epoch_v1, VoteWindow, INCLUSION_EPOCHS_V1};
use chain_exec::bindings::{self, merge, rule};
use chain_exec::fees::{self, BlockFees, FeeRules, FeeStep, Payer, TxTerms, Vote};
use chain_exec::tdh::{HeldLists, Lists, TdhLeaf};
use chain_exec::typed::{self, AddressBinding, FeeShare, FeeShares, Meta, Pending, PendingCount, Principal};
use chain_exec::{items, money, tx, work, Block, Env, ExecError, Fail, Params, TxOutcome};
use chain_state::keys::{self, family, HolderKind};
use chain_state::records;
use chain_state::State;
use chain_tx::codes::Reject;
use chain_tx::envelope::{check_window, SCHEMA_SIGNED_TX, SCHEMA_VERSION};
use chain_tx::hash::{address_word, word_address, B32, ZERO32};
use chain_tx::header::{encode_signatures, SigEntry, TxHeader};
use chain_tx::ids;
use chain_tx::ops::code;
use chain_tx::rules::Rules;
use serde_json::{json, Value as Json};

const NETWORK: B32 = [0x65; 32];

/// The key whose bucket a block's tips go to (6.4): the model names the
/// proposer alone, a FEE_ACCRUAL holder, so the replay gives each proposer
/// this key and reads its bucket back as the model's holder.
const PROPOSER_KEY: B32 = [0x6b; 32];

/// The Lean model's CLAIM_POOL, `SystemAccount("CLAIM_POOL")`, which 1.13
/// no longer has: the replay translates it to and from the
/// accounts' claimable balances.
fn claim_pool() -> B32 {
    chain_exec::fees::system_account("CLAIM_POOL")
}

/// The copy's SHA-256: the reference's
/// `vectors/sm/ledger/conservation.json`, byte for byte.
const CONSERVATION_SHA256: &str = "46355d1c318f5b4f9129f95f2eca82e2d0001886f4a010687ecf2f8d540a3011";

fn load() -> Json {
    use sha2::Digest;
    let path = format!("{}/vectors/lean/conservation.json", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(&path).unwrap();
    let sum = sha2::Sha256::digest(&bytes);
    assert_eq!(
        chain_tx::hash::hex(&sum).trim_start_matches("0x"),
        CONSERVATION_SHA256,
        "the Lean lane's file, byte for byte"
    );
    let v: Json = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["format"], "6529-ledger-vectors/1");
    assert_eq!(v["ruleVersion"], 1);
    v
}

fn s(v: &Json) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn hex_bytes(v: &Json) -> Vec<u8> {
    chain_tx::hash::unhex(s(v)).unwrap()
}

fn b32(v: &Json) -> B32 {
    hex_bytes(v).try_into().unwrap()
}

fn addr(v: &Json) -> [u8; 20] {
    hex_bytes(v).try_into().unwrap()
}

fn u64_of(v: &Json) -> u64 {
    v.as_u64().unwrap_or_else(|| s(v).parse().unwrap())
}

fn u128_of(v: &Json) -> u128 {
    s(v).parse().unwrap()
}

fn hex(b: &[u8]) -> Json {
    Json::String(chain_tx::hash::hex(b))
}

fn list<'a>(j: &'a Json, name: &str) -> Vec<&'a Json> {
    j.get(name).and_then(Json::as_array).map(|a| a.iter().collect()).unwrap_or_default()
}

/// The transactions that run again at rule version 1's most work, by case
/// and op index, each with its operation: 18 IDENTITY_CREATE, 11 transfers
/// that open a pending item and 2 PENDING_CLAIM. The model's maxWork
/// (150,000) and `ruUsed` are its own figures, below the chain's work for
/// these: step 9's work bound for IDENTITY_CREATE and the claims, the
/// metered work for the transfers. Each fails 0x1009 at the model's
/// maxWork, which the model never gives, so the replay runs it again
/// (`Run::charged_tx`). All are rule set L's: rule version 1 refuses
/// IDENTITY_CREATE and PENDING_CLAIM at step 1 (0x0107) and a transfer
/// from a principal (0x020C), and has no pending credit, so none is a
/// difference of the chain at its cut. The Lean lead takes the rerun until
/// the model's owner fixes the figures in the next train. A transaction
/// past the model's maxWork that is not here fails the test, and so does
/// one here that no longer needs the rerun.
const RERUNS: &[(&str, usize)] = &[
    ("award/create-moves-claimable", 0),        // IDENTITY_CREATE
    ("binding/unbind-unproven-pends", 0),       // IDENTITY_CREATE
    ("create/cluster-bound", 0),                // IDENTITY_CREATE
    ("create/cluster-member-empty", 0),         // IDENTITY_CREATE
    ("create/fails-before-tdh", 0),             // IDENTITY_CREATE
    ("create/fails-before-tdh-and-bound", 0),   // IDENTITY_CREATE
    ("create/fee-takes-all", 0),                // IDENTITY_CREATE
    ("create/signer-not-first", 0),             // IDENTITY_CREATE
    ("create/signer-only", 0),                  // IDENTITY_CREATE
    ("create/sweep", 0),                        // IDENTITY_CREATE
    ("create/then-transfer", 0),                // IDENTITY_CREATE
    ("create/then-transfer-to-bound", 0),       // IDENTITY_CREATE
    ("fee/claim-refund-to-principal", 0),       // IDENTITY_CREATE
    ("fee/create-failed-refund-to-address", 0), // IDENTITY_CREATE
    ("fee/create-refund-to-principal", 0),      // IDENTITY_CREATE
    ("pending/claim-by-bound-principal", 0),    // IDENTITY_CREATE
    ("pending/claim-fee-not-from-balance", 0),  // IDENTITY_CREATE
    ("pending/create-proves", 0),               // IDENTITY_CREATE
    ("binding/bind-merge-unbind", 3),           // a transfer that opens a pending item
    ("binding/unbind-unproven-pends", 2),       // a transfer that opens a pending item
    ("create/fails-before-tdh", 2),             // a transfer that opens a pending item
    ("pending/at-minimum", 0),                  // a transfer that opens a pending item
    ("pending/claim-both", 0),                  // a transfer that opens a pending item
    ("pending/clock-never-back", 1),            // a transfer that opens a pending item
    ("pending/recipient-below-bound", 0),       // a transfer that opens a pending item
    ("pending/sender-below-bound", 0),          // a transfer that opens a pending item
    ("pending/transfer-then-expire", 0),        // a transfer that opens a pending item
    ("pending/two-then-claim-then-credit", 0),  // a transfer that opens a pending item
    ("transfer/to-unproven-address", 0),        // a transfer that opens a pending item
    ("pending/claim-both", 2),                  // PENDING_CLAIM
    ("pending/claim-sixteen", 0),               // PENDING_CLAIM
];

/// Why a case is not compared here, or `None`.
fn passed_over(case: &Json) -> Option<&'static str> {
    let ops = case["ops"].as_array().unwrap();
    if ops
        .iter()
        .any(|o| o["op"] == "system" && matches!(s(&o["body"]["type"]), "REWARD_AND_FEE_SETTLE" | "SETTLE_CHUNK"))
    {
        return Some(SECTION_7);
    }
    // A stand-in handler that executes under a fee: `tx::execute_with`
    // takes no FeeStep, and the fee step runs the real handler. A test seam
    // that takes one (`execute_with_charged`) would let these replay.
    let fee_paid = |i: usize| {
        case["receipts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| u64_of(&r["txIndex"]) == i as u64 && u128_of(&r["feeCharged"]) != 0)
    };
    if ops.iter().enumerate().any(|(i, o)| o["op"] == "tx" && o["body"]["type"] == "stub" && fee_paid(i)) {
        return Some(STUB_UNDER_FEE);
    }
    None
}

/// Passed over: a case with a reward and fee settle.
const SECTION_7: &str = "a reward and fee settle (section 7)";
/// Passed over: a case whose stand-in handler executes under a fee.
const STUB_UNDER_FEE: &str = "a stand-in handler under a fee: tx::execute_with takes no FeeStep, \
                              and a test seam that does (execute_with_charged) would replay it, next round";

struct Run {
    state: State,
    time: u64,
    height: u64,
    rules: Rules,
    params: Params,
    tdh: HeldLists,
    /// Each principal IDENTITY_CREATE made and each pending item a
    /// transfer opened: (ours, the model's).
    alias: Vec<(B32, B32)>,
    /// The transactions executed under a fee, their charge and refundTo
    /// compared, and those refused at fee coverage or before (`tx`).
    charged: usize,
    fee_refused: usize,
    /// What the fee step's comparisons found (`tx`).
    fee_diffs: Vec<String>,
    /// The op `run_case` runs, its index in the case.
    op: usize,
    /// The case's ops `RERUNS` names, and those run again at rule version
    /// 1's most work, their chain work past the model's maxWork
    /// (`charged_tx`).
    listed: Vec<usize>,
    reran: Vec<usize>,
    /// Each block proposer the ops name: the model's FEE_ACCRUAL holder and
    /// the chain's bucket of that account's `PROPOSER_KEY` (`proposer_bucket`).
    proposers: Vec<B32>,
    /// Block ends the model refuses for votes not strictly ascending, which
    /// draft D takes in block order (`VOTE_ORDER`).
    vote_order: usize,
}

impl Run {
    fn new(case: &Json) -> Run {
        let pre = &case["pre"];
        let mut r = Run {
            state: State::new(),
            time: pre.get("Meta").map_or(0, |m| u64_of(&m["timeMs"])),
            height: 1,
            rules: Rules::with_later_ops(NETWORK),
            params: Params::new(chain_tx::rules::Rules::with_later_ops(NETWORK)),
            tdh: HeldLists::new(),
            alias: Vec::new(),
            charged: 0,
            fee_refused: 0,
            fee_diffs: Vec::new(),
            op: 0,
            listed: RERUNS.iter().filter(|(c, _)| *c == s(&case["id"])).map(|(_, i)| *i).collect(),
            reran: Vec::new(),
            proposers: case["ops"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|o| o.get("block").and_then(|b| b.get("proposer")).map(b32))
                .collect(),
            vote_order: 0,
        };
        r.load(pre, case["ops"].as_array().unwrap());
        r
    }

    fn put<R: typed::Record>(&mut self, key: &[u8], v: &R) {
        typed::put(&mut self.state, key, v).unwrap();
    }

    fn principal(&self, p: &B32) -> Principal {
        typed::get::<Principal, _>(&self.state, &keys::principal(p)).unwrap()
    }

    /// The chain's FEE_ACCRUAL holder for a model holder: a block
    /// proposer's is its key's bucket (`PROPOSER_KEY`), where the chain
    /// credits a tip (6.4); any other is itself.
    fn ours_accrual(&self, theirs: &B32) -> B32 {
        if self.proposers.contains(theirs) {
            chain_exec::awards::holder(theirs, &PROPOSER_KEY)
        } else {
            *theirs
        }
    }

    /// The model's FEE_ACCRUAL holder for the chain's (`ours_accrual`).
    fn theirs_accrual(&self, ours: &B32) -> B32 {
        self.proposers.iter().copied().find(|p| chain_exec::awards::holder(p, &PROPOSER_KEY) == *ours).unwrap_or(*ours)
    }

    fn load(&mut self, pre: &Json, ops: &[Json]) {
        self.load_shares(pre);
        let Some(meta) = pre.get("Meta") else { return self.load_balances(pre) };
        // The day: each IDENTITY_CREATE's cluster as one consolidation.
        let n = u64_of(&meta["tdhCycleCurrent"]) as u32;
        let mut leaves = Vec::new();
        for op in ops {
            if let Some(c) = op.get("cluster").and_then(Json::as_array) {
                let mut ws: Vec<[u8; 20]> = c.iter().map(addr).collect();
                ws.sort();
                let cid = cluster_id(&ws);
                let total = ws.len() as u64;
                leaves.extend(ws.iter().map(|w| TdhLeaf {
                    wallet: *w,
                    cid,
                    identity_tdh: total,
                    wallet_tdh: 1,
                    wallet_count: ws.len() as u8,
                }));
            }
        }
        leaves.sort_by_key(|l| l.wallet);
        leaves.dedup_by_key(|l| l.wallet);
        let roots = self.tdh.insert_lists(n, Lists { leaves, ..Lists::default() }).unwrap();
        self.put(&keys::tdh_day(n), &roots.tdh_day());
        self.put(&keys::meta(), &Meta { tdh_cycle_current: n });
        self.params.activation_day = n;

        // Every principal with a record is an ACTIVE identity, one with
        // `mergedInto` MERGED.
        for x in list(pre, "Principal") {
            self.put(
                &keys::principal(&b32(&x["principal"])),
                &Principal { kind: Principal::PERSON, status: Principal::ACTIVE, ..Default::default() },
            );
        }
        for x in list(pre, "Principal") {
            if x["mergedInto"].is_null() {
                continue;
            }
            let (p, into) = (b32(&x["principal"]), b32(&x["mergedInto"]));
            self.put(
                &keys::principal(&p),
                &Principal { status: Principal::MERGED, merged_into: into, ..self.principal(&p) },
            );
            let t = self.principal(&into);
            let mut from = t.merged_from.clone();
            from.push(p);
            self.put(&keys::principal(&into), &Principal { merged_from: from, ..t });
        }
        // Bindings, the first of each principal its anchor.
        for b in list(pre, "AddressBinding") {
            let (w, p) = (addr(&b["address"]), b32(&b["principalId"]));
            let first = self.principal(&p).wallets == 0;
            let via = if first { AddressBinding::ANCHOR } else { AddressBinding::CLUSTER };
            let cid = self.tdh.leaves(n).unwrap_or_default().iter().find(|l| l.wallet == w).map_or(ZERO32, |l| l.cid);
            bindings::bind(&mut self.state, &p, &w, via, cid, 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
            if first {
                self.put(&keys::principal(&p), &Principal { anchor: w, ..self.principal(&p) });
            }
        }
        for x in list(pre, "Receivable") {
            records::write(&mut self.state, &keys::receivable(&addr(&x["address"])), vec![]).unwrap();
        }
        self.load_balances(pre);
        for x in list(pre, "Pending") {
            let (id, to, from) = (b32(&x["pendingId"]), addr(&x["recipient"]), b32(&x["sender"]));
            self.put(
                &keys::pending(&id),
                &Pending { recipient: to, sender: from, expires_ms: u64_of(&x["expiresMs"]) },
            );
            for k in [
                keys::pending_count(PendingCount::SENDER, &from),
                keys::pending_count(PendingCount::RECIPIENT, &address_word(&to)),
            ] {
                let c = typed::get::<PendingCount, _>(&self.state, &k).unwrap();
                self.put(&k, &PendingCount { open: c.open + 1, next_seq: c.next_seq + 1 });
            }
        }
    }

    fn load_balances(&mut self, pre: &Json) {
        // 1.13 (draft A; the model since draft B): an AwardDelivery record
        // holds the mode alone, CLAIM's, and the claimable is the account's
        // Balance[27, account, currency], loaded with the other balances.
        // No CLAIM_POOL.
        for d in list(pre, "AwardDelivery") {
            let a = b32(&d["account"]);
            assert!(d.get("claimable").is_none(), "an AwardDelivery with a claimable: the earlier model");
            let mode = u64_of(&d["mode"]) as u8;
            if mode == chain_econ::delivery::CLAIM {
                self.put(&keys::award_delivery(&a), &typed::AwardDelivery { mode });
            }
        }
        for b in list(pre, "Balance") {
            assert_eq!(b32(&b["asset"]), ids::asset_fake6529());
            let (kind, holder, amount) = (u64_of(&b["holderKind"]) as u8, b32(&b["holder"]), u128_of(&b["amount"]));
            assert!(
                (kind, holder) != (HolderKind::System as u8, claim_pool()),
                "a CLAIM_POOL balance: the earlier model"
            );
            match HolderKind::from_u8(kind).unwrap() {
                HolderKind::Address => money::credit_unbound(
                    &mut self.state,
                    &word_address(&holder).unwrap(),
                    &chain_tx::ids::asset_fake6529(),
                    amount,
                    1,
                )
                .unwrap(),
                HolderKind::FeeAccrual => {
                    let ours = self.ours_accrual(&holder);
                    money::credit(
                        &mut self.state,
                        HolderKind::FeeAccrual,
                        &ours,
                        &chain_tx::ids::asset_fake6529(),
                        amount,
                    )
                    .unwrap()
                }
                k => money::credit(&mut self.state, k, &holder, &chain_tx::ids::asset_fake6529(), amount).unwrap(),
            }
        }
        // FeeShares: the part of FEE_POOL the live shares do not owe.
        let pool = money::balance(&self.state, HolderKind::System, &fees::fee_pool(), &chain_tx::ids::asset_fake6529())
            .unwrap();
        if pool != 0 || records::exists(&self.state, &keys::fee_shares()).unwrap() {
            let head = typed::get::<FeeShares, _>(&self.state, &keys::fee_shares()).unwrap();
            let owed: u128 = list(pre, "FeeShare").iter().map(|f| u128_of(&f["amount"]) - u128_of(&f["paid"])).sum();
            self.put(&keys::fee_shares(), &FeeShares { unassigned: pool - owed, ..head });
        }
    }

    /// The model's live FeeShares, linked by slot.
    fn load_shares(&mut self, pre: &Json) {
        let mut shares: Vec<(u64, FeeShare)> = list(pre, "FeeShare")
            .iter()
            .map(|f| {
                let r = FeeShare {
                    amount: u128_of(&f["amount"]),
                    total_weight: u128_of(&f["totalWeight"]),
                    paid: u128_of(&f["paid"]),
                    next_slot: 0,
                };
                (u64_of(&f["slot"]), r)
            })
            .collect();
        if shares.is_empty() {
            return;
        }
        shares.sort_by_key(|x| x.0);
        for i in 0..shares.len() {
            let next_slot = shares.get(i + 1).map_or(0, |x| x.0);
            let (at, r) = &shares[i];
            self.put(&keys::fee_share(*at), &FeeShare { next_slot, ..*r });
        }
        let (oldest_slot, newest_slot) = (shares[0].0, shares[shares.len() - 1].0);
        self.put(&keys::fee_shares(), &FeeShares { oldest_slot, newest_slot, unassigned: 0 });
    }

    /// A block end; `refused` the model's reason when it refuses it.
    fn block_end(&mut self, op: &Json, refused: Option<&str>) {
        let votes: Vec<Vote> = op["votes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| Vote {
                slot: u64_of(&v["slot"]),
                key_id: b32(&v["keyId"]),
                bucket: b32(&v["holder"]),
                weight: u128_of(&v["weight"]),
            })
            .collect();
        let window = VoteWindow { inclusion_epochs: INCLUSION_EPOCHS_V1, epoch: &epoch_v1 };
        let (slot, weight) = (u64_of(&op["slot"]), u128_of(&op["totalWeight"]));
        // draft E: a vote with holder 0 is a key no authorization names
        // (7.2): checked with the others, paid nothing, its part kept in its
        // share, as `awards::block_end` takes account zero's votes.
        let named: Vec<Vote> = votes.iter().copied().filter(|v| v.bucket != [0; 32]).collect();
        let out = if named.len() < votes.len() {
            let mut copy = chain_state::Overlay::new(&self.state);
            match fees::shares_at_block_end(&mut copy, window, slot, weight, &votes, &chain_tx::ids::asset_fake6529()) {
                Ok(Ok(_)) => None,
                other => Some(other),
            }
        } else {
            None
        };
        let mut o = chain_state::Overlay::new(&self.state);
        let out = match out {
            Some(refused) => refused,
            None => fees::shares_at_block_end(&mut o, window, slot, weight, &named, &chain_tx::ids::asset_fake6529()),
        };
        match (out, refused) {
            (Ok(Ok(_)), None) => {
                let d = o.into_diff();
                self.state.apply(&d).unwrap();
            }
            // VOTE_ORDER: the chain takes the votes, the model refuses them
            // and writes nothing. The case is counted, and the chain's
            // writes are left out so the rest of it compares.
            (Ok(Ok(_)), Some("NotAscending")) => self.vote_order += 1,
            // Both refuse the block: the model for the order, the chain for
            // its own reason (a key that votes twice, a vote outside its
            // window), which the model checks after the order.
            (Ok(Err(_)), Some("NotAscending")) => self.vote_order += 1,
            (Ok(Err(e)), Some(why)) => assert_eq!(format!("{e:?}"), why, "an invalid block"),
            (Err(ExecError::Invariant(_)), Some("SlotOrder")) => {}
            // A slot's W_s past 2^64 - 1: the model refuses the block, and
            // the chain stops it, since section 8 never gives more (a W_s
            // is at most its roster's W, a uint64, 7.2): a broken input,
            // not an invalid block.
            (Err(ExecError::Invariant("a slot's committee weight above 2^64 - 1")), Some("SlotWeight")) => {}
            (other, why) => panic!("a block end: {other:?}, the model {why:?}"),
        }
    }

    fn theirs(&self, p: &B32) -> B32 {
        self.alias.iter().find(|(o, _)| o == p).map_or(*p, |(_, t)| *t)
    }

    fn ours(&self, p: &B32) -> B32 {
        self.alias.iter().find(|(_, t)| t == p).map_or(*p, |(o, _)| *o)
    }

    fn header(&self, h: &Json) -> TxHeader {
        TxHeader {
            rule_version: 1,
            // A principal IDENTITY_CREATE made earlier in the case, by ours.
            principal: self.ours(&b32(&h["principal"])),
            key_type: u64_of(&h["keyType"]) as u8,
            key_id: b32(&h["keyId"]),
            auth_ref: b32(&h["authRef"]),
            nonce_lane: u64_of(&h["nonceLane"]) as u32,
            nonce: u64_of(&h["nonce"]),
            not_before: self.time,
            expires_at: self.time + 1,
            fee_mode: u64_of(&h["feeMode"]) as u8,
            max_fee: u128_of(&h["maxFee"]),
            max_work: self.rules.max_tx_work,
            tip_per_ru: u128_of(&h["tipPerRU"]),
            ..TxHeader::default()
        }
    }

    /// The signed transaction's bytes, its body written by hand so a body
    /// the schema refuses reaches the decoder as the model's case has it.
    /// The signature is a canonical placeholder: the vectors carry none.
    fn wire(&self, h: &TxHeader, body: &Json) -> Vec<u8> {
        let mut b = Vec::new();
        let string = |b: &mut Vec<u8>, x: &str| {
            b.extend_from_slice(&(x.len() as u32).to_be_bytes());
            b.extend_from_slice(x.as_bytes());
        };
        let op_type = match s(&body["type"]) {
            "stub" => {
                b.extend_from_slice(&0u32.to_be_bytes());
                let cid = [&[0x01, 0x55, 0x12, 0x20][..], &[0x11; 32]].concat();
                b.extend_from_slice(&(cid.len() as u32).to_be_bytes());
                b.extend_from_slice(&cid);
                code::PROFILE_REPLACE
            }
            "BALANCE_TRANSFER" => {
                b.extend_from_slice(&b32(&body["assetId"]));
                b.extend_from_slice(&u128_of(&body["amount"]).to_be_bytes());
                let kind = u64_of(&body["recipientKind"]) as u8;
                b.push(kind);
                let to = b32(&body["recipient"]);
                b.extend_from_slice(&if kind == HolderKind::Principal as u8 { self.ours(&to) } else { to });
                match body["memo"].as_str() {
                    None => b.push(0),
                    Some(_) => {
                        b.push(1);
                        b.extend_from_slice(&b32(&body["memo"]));
                    }
                }
                code::BALANCE_TRANSFER
            }
            "PENDING_CLAIM" => {
                let ids = body["pendingIds"].as_array().unwrap();
                b.extend_from_slice(&(ids.len() as u32).to_be_bytes());
                for id in ids {
                    b.extend_from_slice(&self.ours(&b32(id)));
                }
                code::PENDING_CLAIM
            }
            "IDENTITY_CREATE" => {
                match body["legacyId"].as_str() {
                    None => b.push(0),
                    Some(_) => {
                        b.push(1);
                        b.extend_from_slice(&hex_bytes(&body["legacyId"]));
                    }
                }
                string(&mut b, s(&body["handle"]));
                let cid = hex_bytes(&body["profileDocCid"]);
                b.extend_from_slice(&(cid.len() as u32).to_be_bytes());
                b.extend_from_slice(&cid);
                code::IDENTITY_CREATE
            }
            // 1.13: AwardDeliverySetBody(uint8 mode) and
            // AwardClaimBody(uint128 amount, uint16 maxCredits).
            "AWARD_DELIVERY_SET" => {
                b.push(u64_of(&body["mode"]) as u8);
                code::AWARD_DELIVERY_SET
            }
            "AWARD_CLAIM" => {
                b.extend_from_slice(&u128_of(&body["amount"]).to_be_bytes());
                b.extend_from_slice(&(u64_of(&body["maxCredits"]) as u16).to_be_bytes());
                code::AWARD_CLAIM
            }
            other => panic!("no body for {other}"),
        };
        let mut out = Vec::new();
        out.extend_from_slice(&SCHEMA_SIGNED_TX.to_be_bytes());
        out.extend_from_slice(&SCHEMA_VERSION.to_be_bytes());
        out.extend_from_slice(&NETWORK);
        h.encode(&mut out);
        out.extend_from_slice(&op_type.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&b);
        let sig = [&[0u8; 64][..], &[27]].concat();
        encode_signatures(&[SigEntry { role: 0, key_type: h.key_type, sig, proof: vec![] }], &mut out);
        out
    }

    fn tx(&mut self, op: &Json) -> Json {
        let (header, body) = (&op["header"], &op["body"]);
        let h = self.header(header);
        if h.max_fee > 0 || h.tip_per_ru > 0 {
            return self.charged_tx(op, h);
        }
        let block = Block { height: self.height, time_ms: self.time };
        let env = Env { block, params: &self.params, tdh: &self.tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        let bytes = self.wire(&h, body);
        let a =
            match chain_tx::admit(&bytes, &self.rules).and_then(|a| check_window(&a.tx.header, self.time).map(|_| a)) {
                Ok(a) => a,
                Err(r) => return receipt("inadmissible", r.code, r.detail, 0),
            };
        let out = if body["type"] == "stub" {
            let handler_code = u64_of(&body["handlerCode"]) as u16;
            let op_work = work::base_op_work_in(a.op.code(), &self.rules).unwrap();
            tx::execute_with(&self.state, &env, &a, op_work, |_, _| match handler_code {
                0 => Ok(()),
                c => Err(Fail::Rule(Reject::new(c))),
            })
        } else {
            tx::execute(&self.state, &env, &a)
        };
        let out = match out {
            Ok(out) => out,
            Err(err) => return self.stopped(&err),
        };
        match out {
            TxOutcome::Inadmissible(r) => receipt("inadmissible", r.code, r.detail, 0),
            TxOutcome::Executed(e) => {
                assert_eq!(e.fee, None, "a free transaction pays no fee");
                self.apply(op, &a, &e);
                receipt(if e.code == 0 { "ok" } else { "failed" }, e.code, e.detail, 0)
            }
        }
    }

    /// A transaction that sets maxFee or a tip, through section 6's fee
    /// step on the model's terms: its block's base fees and proposer (the
    /// tip to `PROPOSER_KEY`'s bucket), its header's maxWork, maxFee and
    /// tipPerRU, and `txBytes` as the stored length. When the chain's work
    /// passes the model's maxWork (0x1009, which the model never gives) it
    /// runs once more at rule version 1's most work, maxFee raised to the
    /// worst there, and the payer credited the reserve's growth first, so
    /// it holds what the model's reserve leaves it (`RERUNS`).
    fn charged_tx(&mut self, op: &Json, mut h: TxHeader) -> Json {
        let body = &op["body"];
        let block = Block { height: self.height, time_ms: self.time };
        let fee_rules = FeeRules::v1();
        let base_fees: Vec<(u8, u128)> = op["block"]["baseFees"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| (u64_of(&b["resource"]) as u8, u128_of(&b["baseFee"])))
            .collect();
        let proposer = b32(&op["block"]["proposer"]);
        let block_fees = BlockFees {
            fee_rules: &fee_rules,
            base_fees: base_fees.clone(),
            ru_so_far: 0,
            proposer: (proposer, PROPOSER_KEY),
        };
        let len = u64_of(&op["txBytes"]);
        h.max_work = u64_of(&op["header"]["maxWork"]);
        let model = TxTerms::new(len, h.max_work, h.max_fee, h.tip_per_ru);
        let cur = ids::asset_fake6529();
        // The payer's holder and what it was credited ahead of a raised
        // reserve: none for a claim, whose payer is the amount it claims.
        let mut ahead: Option<(HolderKind, B32, u128)> = None;
        let mut again = false;
        let (a, out, terms) = loop {
            let bytes = self.wire(&h, body);
            let admitted =
                chain_tx::admit(&bytes, &self.rules).and_then(|a| check_window(&a.tx.header, self.time).map(|_| a));
            let mut a = match admitted {
                Ok(a) => a,
                Err(r) => {
                    self.take_back(ahead);
                    self.fee_refused += 1;
                    return receipt("inadmissible", r.code, r.detail, 0);
                }
            };
            a.size = usize::try_from(len).unwrap();
            let fee = FeeStep::new(&block_fees, false, &self.rules);
            let env =
                Env { block, params: &self.params, tdh: &self.tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
            let out = match tx::execute_charged(&self.state, &env, &a, &[], &fee) {
                Ok(out) => out,
                Err(err) => {
                    self.take_back(ahead);
                    return self.stopped(&err);
                }
            };
            let code = match &out {
                TxOutcome::Inadmissible(r) => r.code,
                TxOutcome::Executed(e) => e.code,
            };
            if code != chain_tx::codes::WORK_EXHAUSTED || again {
                break (a, out, fee.terms());
            }
            let (b1, b2) = fee_rules.txs_base_fees(&base_fees).unwrap();
            h.max_work = self.rules.max_tx_work;
            h.max_fee = h.max_fee.max(u128::from(len) * b1 + u128::from(h.max_work) * b2);
            let (payer, held) = fees::payer_of(&self.state, &a, &cur).unwrap();
            let reserve = |t: TxTerms| fee_rules.fee(&base_fees, t, payer, held, None).unwrap().reserve();
            let more = reserve(TxTerms::new(len, h.max_work, h.max_fee, h.tip_per_ru)) - reserve(model);
            let holder = match payer {
                Payer::Principal => Some((HolderKind::Principal, h.principal)),
                Payer::Address | Payer::AddressAccount => Some((HolderKind::Address, h.key_id)),
                Payer::ClaimedAmount | Payer::ClaimedTotal => None,
            };
            if let Some((kind, x)) = holder {
                money::credit(&mut self.state, kind, &x, &cur, more).unwrap();
                ahead = Some((kind, x, more));
            }
            again = true;
            if !self.listed.contains(&self.op) {
                self.fee_diffs.push(format!(
                    "op {} ({}): 0x1009 at the model's maxWork, and RERUNS does not name it",
                    self.op,
                    s(&body["type"])
                ));
            }
            self.reran.push(self.op);
        };
        let e = match out {
            TxOutcome::Inadmissible(r) => {
                self.take_back(ahead);
                self.fee_refused += 1;
                return receipt("inadmissible", r.code, r.detail, 0);
            }
            TxOutcome::Executed(e) => e,
        };
        let chain = terms.expect("fee terms after fee coverage");
        // The model's own terms, which are the chain's when the header is
        // the model's.
        let held = chain.payer_balance() - ahead.map_or(0, |x| x.2);
        let theirs_fee = fee_rules.fee(&base_fees, model, chain.payer(), held, None).unwrap();
        if !again && chain != theirs_fee {
            self.fee_diffs.push(format!("fee terms: mine {chain:?}, the model's {theirs_fee:?}"));
        }
        // The payer and its holder as step 9 read them, before the
        // transaction's writes.
        let payer_holder = self.payer_holder(&a);
        self.apply(op, &a, &e);
        let mine = e.fee.expect("a charge for a transaction executed under a fee");
        // The chain's charge for its own metered work, under the terms it
        // priced, before `recharge` moves every flow to the model's.
        match chain.charge(e.ru_used, e.code) {
            Ok(own) if own == mine => {}
            own => self.fee_diffs.push(format!(
                "charge: the chain's {mine:?}, Fee::charge at its own ruUsed {} and code {:#06x} {own:?}",
                e.ru_used, e.code
            )),
        }
        let want = theirs_fee.charge(u64_of(&op["ruUsed"]), e.code).unwrap();
        let theirs = (u128_of(&op["charge"]["base"]), u128_of(&op["charge"]["tip"]));
        if (want.base, want.tip) != theirs {
            self.fee_diffs.push(format!("charge: mine {:?}, theirs {theirs:?}", (want.base, want.tip)));
        }
        // The refund: what is left of the model's reserve for a payer
        // credited the growth ahead; of the chain's for a claim, whose
        // payer paid it from the amount it claims.
        let refund = chain.reserve() - ahead.map_or(0, |x| x.2) - want.charge;
        let dest = self.refund_dest(&a, chain.payer().refund_to(e.code == 0));
        self.recharge(&mine, &chain_econ::fees::Charge { refund, ..want }, proposer, dest);
        let to = (dest.0 as u8, self.model_holder(dest));
        let theirs_to = match op.get("refundTo") {
            Some(t) => Some((u64_of(&t["holderKind"]) as u8, b32(&t["holder"]))),
            None => payer_holder,
        };
        if Some(to) != theirs_to {
            let show =
                |t: Option<(u8, B32)>| t.map_or("none".into(), |(k, x)| format!("{k} {}", chain_tx::hash::hex(&x)));
            self.fee_diffs.push(format!("refundTo: mine {}, theirs {}", show(Some(to)), show(theirs_to)));
        }
        self.charged += 1;
        receipt(if e.code == 0 { "ok" } else { "failed" }, e.code, e.detail, want.charge)
    }

    /// A stop in execution (`ExecError`): a difference of the case, named,
    /// and a receipt that differs from any the model writes.
    fn stopped(&mut self, err: &ExecError) -> Json {
        self.fee_diffs.push(format!("op {}: execution stopped: {err:?}", self.op));
        json!({"stopped": format!("{err:?}")})
    }

    /// Takes back what a refused transaction's payer was credited ahead
    /// of a raised reserve (`charged_tx`).
    fn take_back(&mut self, ahead: Option<(HolderKind, B32, u128)>) {
        if let Some((kind, x, more)) = ahead {
            money::debit(&mut self.state, kind, &x, &ids::asset_fake6529(), more).unwrap();
        }
    }

    /// Applies an executed transaction's writes, and maps the principal
    /// and the pending item it made to the model's ids (`newPrincipalId`,
    /// `pendingId`). The model names a transfer's pending item even when
    /// it opens none.
    fn apply(&mut self, op: &Json, a: &chain_tx::envelope::Admitted, e: &chain_exec::tx::Executed) {
        let before = self.pending_ids();
        self.state.apply(&e.diff).unwrap();
        if let (Some(theirs), 0) = (op.get("newPrincipalId"), e.code) {
            self.alias.push((ids::object_id(&a.tx_id, 0, ids::kind::PRINCIPAL), b32(theirs)));
        }
        if let Some(theirs) = op.get("pendingId") {
            let new: Vec<B32> = self.pending_ids().into_iter().filter(|p| !before.contains(p)).collect();
            if let [ours] = new[..] {
                self.alias.push((ours, b32(theirs)));
            }
        }
    }

    fn pending_ids(&self) -> Vec<B32> {
        self.state
            .entries()
            .unwrap()
            .into_iter()
            .filter(|(k, _)| keys::family_of(k) == Some(family::PENDING))
            .map(|(k, _)| k[2..34].try_into().unwrap())
            .collect()
    }

    /// A holder by the model's id: a principal's, and a claimable's
    /// account, through the principals IDENTITY_CREATE made.
    fn model_holder(&self, (kind, holder): (HolderKind, B32)) -> B32 {
        match kind {
            HolderKind::Principal | HolderKind::Claimable => self.theirs(&holder),
            _ => holder,
        }
    }

    /// The holder 6.3's refund rule names (`Payer::refund_to`), in the
    /// chain's ids, as `fees::pay` credits it.
    fn refund_dest(&self, a: &chain_tx::envelope::Admitted, to: chain_econ::fees::RefundTo) -> (HolderKind, B32) {
        use chain_econ::fees::RefundTo;
        let h = &a.tx.header;
        let signer = word_address(&h.key_id).expect("a wallet signer");
        match to {
            RefundTo::ClaimHolder => match money::bound_to(&self.state, &signer).unwrap() {
                Some(p) => (HolderKind::Principal, p),
                None => (HolderKind::Address, address_word(&signer)),
            },
            RefundTo::NewPrincipal => (HolderKind::Principal, ids::object_id(&a.tx_id, 0, ids::kind::PRINCIPAL)),
            RefundTo::Address => (HolderKind::Address, address_word(&signer)),
            RefundTo::Claimable => (HolderKind::Claimable, chain_exec::delivery::account_of(h)),
            RefundTo::Principal => (HolderKind::Principal, h.principal),
        }
    }

    /// The payer's own holder, where a refund the op gives no `refundTo`
    /// for goes: `None` for a claim's claimed total, which has none.
    fn payer_holder(&self, a: &chain_tx::envelope::Admitted) -> Option<(u8, B32)> {
        let h = &a.tx.header;
        let (payer, _) = fees::payer_of(&self.state, a, &ids::asset_fake6529()).unwrap();
        let signer = word_address(&h.key_id).expect("a wallet signer");
        match payer {
            Payer::Principal => Some((HolderKind::Principal as u8, self.theirs(&h.principal))),
            Payer::Address | Payer::AddressAccount => Some((HolderKind::Address as u8, address_word(&signer))),
            Payer::ClaimedAmount => {
                Some((HolderKind::Claimable as u8, self.theirs(&chain_exec::delivery::account_of(h))))
            }
            Payer::ClaimedTotal => None,
        }
    }

    /// The fee step's flows moved from the metered charge `mine` to the
    /// model's `want`: the base at FEE_POOL and `FeeShares.unassigned`, the
    /// tip at the proposer's own bucket, the refund at the holder 6.3's
    /// rule names.
    fn recharge(
        &mut self,
        mine: &chain_econ::fees::Charge,
        want: &chain_econ::fees::Charge,
        proposer: B32,
        dest: (HolderKind, B32),
    ) {
        let cur = ids::asset_fake6529();
        let s = &mut self.state;
        if want.base > mine.base {
            fees::pool_add(s, &cur, want.base - mine.base).unwrap();
        } else if mine.base > want.base {
            let d = mine.base - want.base;
            money::debit(s, HolderKind::System, &fees::fee_pool(), &cur, d).unwrap();
            let k = keys::fee_shares();
            let shares = typed::get::<FeeShares, _>(&*s, &k).unwrap();
            typed::put(s, &k, &FeeShares { unassigned: shares.unassigned - d, ..shares }).unwrap();
        }
        let day = (self.time / chain_tx::rules::DAY_MS) as u32;
        if want.tip > mine.tip {
            chain_exec::awards::credit_tip(s, &proposer, &PROPOSER_KEY, &cur, want.tip - mine.tip, day).unwrap();
        } else if mine.tip > want.tip {
            let holder = chain_exec::awards::holder(&proposer, &PROPOSER_KEY);
            money::debit(s, HolderKind::FeeAccrual, &holder, &cur, mine.tip - want.tip).unwrap();
        }
        if want.refund > mine.refund {
            money::credit(s, dest.0, &dest.1, &cur, want.refund - mine.refund).unwrap();
        } else if mine.refund > want.refund {
            // The holder 6.3's rule names took the metered refund, so it
            // holds what the model's leaves out, unless the refund went
            // elsewhere.
            if money::debit(s, dest.0, &dest.1, &cur, mine.refund - want.refund).is_err() {
                let (kind, x) = (dest.0 as u8, chain_tx::hash::hex(&dest.1));
                self.fee_diffs.push(format!("refund: {kind} {x} holds less than the metered refund past the model's"));
            }
        }
    }
    /// A system body the model does not refuse.
    fn system(&mut self, body: &Json) {
        match s(&body["type"]) {
            "PENDING_EXPIRE" => {
                let id = self.ours(&b32(&body["pendingId"]));
                let k = keys::pending(&id);
                let due = typed::get::<Pending, _>(&self.state, &k).unwrap().expires_ms;
                items::run_item(
                    &mut self.state,
                    &items::pending_expire(&id, due),
                    self.time,
                    &chain_tx::ids::asset_fake6529(),
                )
                .unwrap();
            }
            "MERGE" => {
                let (from, into) = (b32(&body["from"]), b32(&body["into"]));
                let n = typed::get::<Meta, _>(&self.state, &keys::meta()).unwrap().tdh_cycle_current;
                let block = Block { height: self.height, time_ms: self.time };
                rule::start_merge(&mut self.state, &into, &from, n, block, &chain_tx::ids::asset_fake6529()).unwrap();
                let cooldown = self.params.handle_cooldown_ms;
                for _ in 0..64 {
                    if !records::exists(&self.state, &keys::merge_work()).unwrap() {
                        break;
                    }
                    let mut notes = Vec::new();
                    merge::step(
                        &mut self.state,
                        1_000_000,
                        1_000_000,
                        chain_exec::prices::Prices::table(chain_tx::rules::RuleSetKind::L).binding().min_room(),
                        self.time,
                        self.height,
                        cooldown,
                        &mut notes,
                        &chain_tx::ids::asset_fake6529(),
                        false,
                    )
                    .unwrap();
                }
                assert!(!records::exists(&self.state, &keys::merge_work()).unwrap(), "the merge ends");
                assert_eq!(self.principal(&from).status, Principal::MERGED);
            }
            // draft F: the binding step's effects as the model stands them
            // in: a binding moves the address's balance and its claimable
            // to the principal (5.7, 1.13); an unbinding moves nothing.
            "BIND" => {
                let (w, p): ([u8; 20], B32) =
                    (hex_bytes(&body["address"]).try_into().unwrap(), b32(&body["principal"]));
                let n = typed::get::<Meta, _>(&self.state, &keys::meta()).unwrap().tdh_cycle_current;
                chain_exec::bindings::bind(
                    &mut self.state,
                    &p,
                    &w,
                    AddressBinding::CLUSTER,
                    ZERO32,
                    n,
                    self.height,
                    &chain_tx::ids::asset_fake6529(),
                )
                .unwrap();
            }
            "UNBIND" => {
                let w: [u8; 20] = hex_bytes(&body["address"]).try_into().unwrap();
                // A binding an earlier op of the case was to make and the
                // replay's did not: a difference, already counted there.
                let Some(b) = chain_exec::bindings::binding_of(&self.state, &w).unwrap() else {
                    self.fee_diffs.push(format!("UNBIND of {}: no binding", chain_tx::hash::hex(&w)));
                    return;
                };
                chain_exec::bindings::unbind(&mut self.state, &b.principal_id, &w, self.time, &self.tdh).unwrap();
            }
            other => panic!("no runner for {other}"),
        }
    }

    fn family(&self, name: &str) -> Json {
        let entries =
            |f: u16| self.state.entries().unwrap().into_iter().filter(move |(k, _)| keys::family_of(k) == Some(f));
        let mut out: Vec<Json> = Vec::new();
        match name {
            "Balance" => {
                // Every balance as it is, the claimables (holder kind 27)
                // among them, a principal's by the model's id.
                for (k, _) in entries(family::BALANCE) {
                    let holder: B32 = k[3..35].try_into().unwrap();
                    let amount = typed::get::<typed::Balance, _>(&self.state, &k).unwrap().amount;
                    let holder = match k[2] {
                        1 | 15 | 27 => self.theirs(&holder),
                        4 => self.theirs_accrual(&holder),
                        _ => holder,
                    };
                    out.push(json!({
                        "holderKind": k[2],
                        "holder": hex(&holder),
                        "asset": hex(&k[35..67]),
                        "amount": amount.to_string(),
                    }));
                }
            }
            "AddressBinding" => {
                for (k, _) in entries(family::ADDRESS_BINDING) {
                    let b = typed::get::<AddressBinding, _>(&self.state, &k).unwrap();
                    out.push(json!({"address": hex(&k[2..22]), "principalId": hex(&self.theirs(&b.principal_id))}));
                }
            }
            "Receivable" => {
                for (k, _) in entries(family::RECEIVABLE) {
                    out.push(json!({"address": hex(&k[2..22])}));
                }
            }
            "Pending" => {
                for (k, _) in entries(family::PENDING) {
                    let p = typed::get::<Pending, _>(&self.state, &k).unwrap();
                    out.push(json!({
                        "pendingId": hex(&self.theirs(&k[2..34].try_into().unwrap())),
                        "recipient": hex(&p.recipient),
                        "sender": hex(&self.theirs(&p.sender)),
                        "expiresMs": p.expires_ms.to_string(),
                    }));
                }
            }
            "Principal" => {
                for (k, _) in entries(family::PRINCIPAL) {
                    let p: B32 = k[2..34].try_into().unwrap();
                    let pr = self.principal(&p);
                    let into = (pr.merged_into != ZERO32).then(|| hex(&self.theirs(&pr.merged_into)));
                    out.push(json!({"principal": hex(&self.theirs(&p)), "mergedInto": into}));
                }
            }
            "FeeShare" => {
                for (k, _) in entries(family::FEE_SHARE) {
                    let f = typed::get::<FeeShare, _>(&self.state, &k).unwrap();
                    out.push(json!({
                        "slot": u64::from_be_bytes(k[2..10].try_into().unwrap()).to_string(),
                        "amount": f.amount.to_string(),
                        "totalWeight": f.total_weight.to_string(),
                        "paid": f.paid.to_string(),
                    }));
                }
            }
            "AwardDelivery" => {
                // Each record, its mode alone (1.13).
                for (k, _) in entries(family::AWARD_DELIVERY) {
                    let a = <B32>::try_from(&k[2..34]).unwrap();
                    let d = typed::get::<typed::AwardDelivery, _>(&self.state, &k).unwrap();
                    out.push(json!({"account": hex(&self.theirs(&a)), "mode": d.mode}));
                }
            }
            "DailyRecord" => {}
            other => panic!("no reader for {other}"),
        }
        sorted(out)
    }

    /// 1.13: no CLAIM_POOL balance; the claimables are each
    /// account's own Balance (27), counted in conservation as any.
    fn no_claim_pool(&self) -> bool {
        money::balance(&self.state, HolderKind::System, &claim_pool(), &ids::asset_fake6529()).unwrap() == 0
    }

    fn total(&self) -> u128 {
        self.state
            .entries()
            .unwrap()
            .iter()
            .filter(|(k, _)| keys::family_of(k) == Some(family::BALANCE))
            .map(|(k, _)| typed::get::<typed::Balance, _>(&self.state, k).unwrap().amount)
            .sum()
    }
}

/// P28 2.4's cid: `H("6529.TdhIdentity.v1", wallets ascending)`.
fn cluster_id(ws: &[[u8; 20]]) -> B32 {
    let (head, count) = (chain_tx::hash::uint_word(64), chain_tx::hash::uint_word(ws.len() as u128));
    let words: Vec<B32> = ws.iter().map(address_word).collect();
    let t = chain_tx::hash::tag("6529.TdhIdentity.v1");
    let mut parts: Vec<&[u8]> = vec![&t, &head, &count];
    parts.extend(words.iter().map(|w| &w[..]));
    chain_tx::hash::keccak256_parts(&parts)
}

/// A receipt as the model writes it, its `txIndex` added by `run_case`.
fn receipt(status: &str, code: u16, detail: u32, fee: u128) -> Json {
    json!({"status": status, "code": code, "detail": detail, "feeCharged": fee.to_string()})
}

fn sorted(mut v: Vec<Json>) -> Json {
    v.sort_by_key(|x| x.to_string());
    Json::Array(v)
}

/// A known difference the Lean lane has closed: the model
/// refused a block whose votes were not strictly ascending (NotAscending);
/// the reference's block end takes them in block order and refuses only
/// a key voting twice for one slot (chain-econ's `VoteTwice`), which the
/// model now does too. Still counted, so a later copy that brings it back
/// shows.
const VOTE_ORDER_CASES: usize = 0;
const VOTE_ORDER: &str = "votes out of order: the model refuses them, the draft takes them in block order";

/// A case's differences (the fee step's among them), whether the model
/// refuses it, its transactions under a fee (executed, refused at or
/// before fee coverage, and run again at rule version 1's most work), and
/// its block ends with votes out of order.
fn run_case(case: &Json) -> (Vec<String>, bool, [usize; 3], usize) {
    let id = s(&case["id"]);
    let mut r = Run::new(case);
    let issued: u128 = list(&case["pre"], "IssuedTotal").iter().map(|t| u128_of(&t["total"])).sum();
    assert_eq!(r.total(), issued, "{id}: the balances the replay starts from");
    let refused = case.get("expect").and_then(|e| e.get("refused")).is_some();
    let mut receipts = Vec::new();
    for (i, op) in case["ops"].as_array().unwrap().iter().enumerate() {
        match s(&op["op"]) {
            "tx" => {
                r.op = i;
                let mut rc = r.tx(op);
                rc["txIndex"] = json!(i);
                receipts.push(rc);
            }
            // The model's guards on its binding stand-ins.
            "system" if refused && op["body"]["type"] != "PENDING_EXPIRE" => {}
            "system" => r.system(&op["body"]),
            "clock" => r.time = r.time.max(u64_of(&op["timeMs"])),
            "blockEnd" => r.block_end(op, case["expect"].get("refused").and_then(Json::as_str)),
            other => panic!("{id}: op {other}"),
        }
    }
    let mut diffs = Vec::new();
    let theirs = case["receipts"].as_array().unwrap();
    assert_eq!(theirs.len(), receipts.len(), "{id}: receipts");
    for (mine, theirs) in receipts.iter().zip(theirs) {
        // draft G: every receipt gives its detail.
        assert!(theirs["detail"].is_u64(), "{id}: a receipt's detail");
        if mine != theirs {
            diffs.push(format!("receipt: mine {mine}, theirs {theirs}"));
        }
    }
    let post = case["post"].as_object().unwrap();
    for (name, theirs) in post {
        match name.as_str() {
            "Meta" => continue,
            "IssuedTotal" => {
                assert_eq!(theirs, &case["pre"]["IssuedTotal"], "{id}: the model's IssuedTotal");
                let issued: u128 = theirs.as_array().unwrap().iter().map(|t| u128_of(&t["total"])).sum();
                if r.total() != issued {
                    diffs.push(format!("the sum of balances {} against IssuedTotal {issued}", r.total()));
                }
                continue;
            }
            _ => {}
        }
        let mine = r.family(name);
        let theirs = sorted(theirs.as_array().unwrap().clone());
        if mine != theirs {
            diffs.push(format!("{name}: mine {mine}, theirs {theirs}"));
        }
    }
    if !r.no_claim_pool() {
        diffs.push("a CLAIM_POOL balance, which 1.13 no longer has".into());
    }
    diffs.append(&mut r.fee_diffs);
    for i in r.listed.iter().filter(|i| !r.reran.contains(i)) {
        diffs.push(format!("op {i}: RERUNS names it, and it no longer needs the rerun"));
    }
    (diffs, refused, [r.charged, r.fee_refused, r.reran.len()], r.vote_order)
}

#[test]
fn the_conservation_vectors_without_section_7() {
    let v = load();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 330);
    let mut passed: BTreeMap<&'static str, usize> = BTreeMap::new();
    let (mut replayed, mut guards, mut fee_step, mut free, mut block_ends) = (0, 0, 0, 0, 0);
    let (mut charged, mut fee_refused, mut raised, mut vote_order) = (0, 0, 0, 0);
    let mut unexplained = Vec::new();
    // Each case RERUNS names is one replayed here.
    let mut named: Vec<&str> = RERUNS.iter().map(|(c, _)| *c).collect();
    for case in cases {
        named.retain(|c| *c != s(&case["id"]) || passed_over(case).is_some());
        if let Some(why) = passed_over(case) {
            *passed.entry(why).or_default() += 1;
            continue;
        }
        let ops = case["ops"].as_array().unwrap();
        let txs: Vec<&Json> = ops.iter().filter(|o| o["op"] == "tx").collect();
        if ops.iter().any(|o| o["op"] == "blockEnd") {
            block_ends += 1;
        } else if txs.iter().any(|o| u128_of(&o["header"]["maxFee"]) > 0 || u128_of(&o["header"]["tipPerRU"]) > 0) {
            fee_step += 1;
        } else {
            free += 1;
        }
        let (diffs, refused, [c, f, n], order) = run_case(case);
        vote_order += usize::from(order > 0);
        charged += c;
        fee_refused += f;
        raised += n;
        if refused {
            // A guard on the model's stand-in: nothing changes.
            assert_eq!(case["pre"], case["post"], "{}: a refused system body", case["id"]);
            if ops.iter().any(|o| o["op"] == "system" && o["body"]["type"] != "PENDING_EXPIRE") {
                guards += 1;
            }
        }
        replayed += 1;
        unexplained.extend(diffs.into_iter().map(|d| format!("{}: {d}", case["id"])));
    }
    println!(
        "conservation.json: {} cases, {replayed} replayed ({fee_step} through the fee step, {free} free, {block_ends} block ends)",
        cases.len()
    );
    println!("  of them, {guards} the model's guards on its binding stand-ins");
    println!(
        "  {charged} transactions executed under section 6's fee, the chain's charge tied to its own metered \
         work, and Fee::charge at the model's ruUsed and every flow's holder compared; \
         {fee_refused} refused at fee coverage or before"
    );
    println!("  {raised} of them run again at rule version 1's most work, their work past the model's maxWork");
    for (why, n) in &passed {
        println!("  passed over {n}: {why}");
    }
    assert!(unexplained.is_empty(), "{} differences:\n{}", unexplained.len(), unexplained.join("\n"));
    assert!(named.is_empty(), "RERUNS names cases not replayed here: {named:?}");
    assert_eq!((replayed, fee_step, free, block_ends, guards), (178, 123, 18, 37, 10));
    let pinned = BTreeMap::from([(SECTION_7, 135), (STUB_UNDER_FEE, 17)]);
    assert_eq!(passed, pinned, "the cases passed over, by reason");
    assert_eq!((charged, fee_refused), (100, 40), "the transactions under a fee: executed, refused");
    assert_eq!(raised, RERUNS.len(), "the transactions run again at more work, each named");
    println!("  known difference in {vote_order} cases: {VOTE_ORDER}");
    assert_eq!(vote_order, VOTE_ORDER_CASES, "{VOTE_ORDER}");
}
