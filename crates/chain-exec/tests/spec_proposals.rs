//! CHAIN-SPEC 1.12's proposal vectors (`vectors.json` section "1",
//! `shared.proposal`: the `tdh`, `rep`, `limits`, `aliases`, `fallback`,
//! `action` and `tdhSum` logs and the `policyChanged`, `ruleVersion2` and
//! `creatorAcrossPolicies` branches), as chain-tx pins
//! them, replayed through this crate's handlers and queue items with the
//! app root after every step, and 5.4's meter where a step shows it. Each
//! step is a block with its `timeMs` and `height`, and a branch
//! goes on from its branch point's block. The limits log's POLICY_CANCELs
//! are signed by two members who meet the POLICY rule: step 9, then the
//! handler on the meter with both signatures.
//!
//! The reference builds each step from labels: a principal is
//! `keccak256("P61 proposal principal " + label)`, a wallet's secret
//! `keccak256("P61 proposal wallet " + label)`, an account
//! `keccak256("P61 proposal account " + name)`, and the transactions'
//! ids from their own labels. Approvals are signed here with chain-tx's
//! test wallets over the digest the handler rebuilds; their wallets are
//! the vector's. The few records the reference writes between steps (a
//! binding moved, a shared account added, a scan finished) are written
//! here the same way. Calls the reference makes outside a transaction
//! (POLICY_CANCEL's kind 3, PROPOSAL_END and PROPOSAL_PURGE run on their
//! own) call the same functions.

mod common;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

use chain_exec::handlers::{proposal, Cx};
use chain_exec::meter::{Meter, Metered};
use chain_exec::policy;
use chain_exec::tdh::{DayLists, TdhInputs, TdhLeaf};
use chain_exec::typed::{self, AccountPolicy, AddressBinding, Balance, Proposal, RatingScan, TdhDay};
use chain_exec::{bindings, items};
use chain_exec::{Block, ExecError, Fail, Params, Signer};
use chain_state::keys::{self, HolderKind};
use chain_state::queue::Item;
use chain_state::state::{Diff, StateView, StateWrite};
use chain_state::{records, Overlay, Recorder, State};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{address_word, hex, keccak256, unhex, unhex32, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids;
use chain_tx::ops::{BalanceTransfer, ProposalApprove, ProposalCreate, ProposalExecute, RepRead};
use chain_tx::schema::{registry, Reader, Ty};
use chain_tx::shared::{self, Policy, PolicyMember, PolicyNode};
use chain_tx::testing::Wallet;
use serde_json::{json, Value as Json};

const DAY: u64 = 86_400_000;
/// The reference's NOW: the moreTx transactions' `notBefore` plus a
/// minute, and its day.
const NOW: u64 = 1_794_445_260_000;
const DAY_N: u32 = 20_769;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn label(prefix: &str, l: &str) -> B32 {
    keccak256(format!("{prefix}{l}").as_bytes())
}

fn pid_of(l: &str) -> B32 {
    label("P61 proposal principal ", l)
}

fn account(name: &str) -> B32 {
    label("P61 proposal account ", name)
}

fn wallet(l: &str) -> Wallet {
    Wallet::from_seed(format!("P61 proposal wallet {l}").as_bytes())
}

fn category(name: &str) -> B32 {
    ids::category_id(name)
}

/// The vectors' BALANCE_TRANSFER body to D's address.
fn transfer_to(d: &[u8; 20], amount: u128) -> BalanceTransfer {
    BalanceTransfer {
        asset_id: ids::asset_fake6529(),
        amount,
        recipient_kind: 2,
        recipient: address_word(d),
        memo: ZERO32,
    }
}

fn body(acct: B32, expires_at: u64, d: &[u8; 20], amount: u128) -> ProposalCreate {
    ProposalCreate { account: acct, expires_at, op_type: 0x0901, action: transfer_to(d, amount) }
}

/// A Proposal as the vectors print it.
fn proposal_json(p: &Proposal) -> Json {
    let a = &p.action;
    json!({
        "account": hex(&p.account), "nonMemberCreator": hex(&p.non_member_creator),
        "ruleVersion": p.rule_version, "opType": p.op_type,
        "action": {"assetId": hex(&a.asset_id), "amount": a.amount as u64, "recipientKind": a.recipient_kind,
                   "recipient": hex(&a.recipient), "memo": hex(&a.memo)},
        "policyHash": hex(&p.policy_hash), "snapshotDay": p.snapshot_day, "walletRoot": hex(&p.wallet_root),
        "snapshotTotal": p.snapshot_total, "createdMs": p.created_ms, "expiresMs": p.expires_ms,
        "queuedMs": p.queued_ms, "status": p.status, "memberBits": p.member_bits,
        "sums": p.sums.iter().map(|s| json!({"sum": s.sum as u64, "count": s.count})).collect::<Vec<_>>(),
        "approvals": p.approvals,
    })
}

fn refused(f: Fail) -> Json {
    match f {
        Fail::Rule(r) => json!({"refused": format!("0x{:04X}", r.code), "detail": r.detail}),
        Fail::Stop(e) => panic!("the block stops: {e}"),
    }
}

/// One scenario's state, its TDH day, and the rule values its steps use.
struct Run {
    s: State,
    held: OneDay,
    params: Params,
    wallets: BTreeMap<String, [u8; 20]>,
    log: Vec<Json>,
    at: usize,
    /// The step's meter (5.4), as the vectors count it: one secp256k1
    /// signature, no envelope state, and the step's `maxWork`, none when
    /// it shows none. A fresh one for each run of a step, its full state's
    /// and its witnesses', leaked: a test's few thousand stay small.
    meter: Cell<&'static Meter>,
    /// Step 9's policy read for the step's principal, the first opWork on
    /// its meter (5.4): 12 RU a byte of the `policyReadBytes` the event
    /// gives, 0 where it gives none.
    policy_ru: Cell<u64>,
    /// The step's block: each step is one, with its `timeMs` and
    /// `height`, and steps that share a height are transactions of one
    /// block.
    block: Block,
}

/// The vectors' meter: one secp256k1 signature's sigWork, and
/// stateRuPerByte.
const SIG_WORK: u64 = 90_000;
const RU_PER_BYTE: u64 = 50;

impl Run {
    fn new(sc: &Json, network_id: B32, log: &Json, leaves: Vec<TdhLeaf>) -> Run {
        let mut s = State::new();
        for r in log[0]["initialRecords"].as_array().unwrap() {
            s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
        }
        assert_eq!(s.roots().0, b32(&log[0]["appStateRoot"]));
        let held = OneDay::new(leaves);
        let day = typed::get::<TdhDay, _>(&s, &keys::tdh_day(DAY_N)).unwrap();
        assert_eq!(held.root, day.wallet_root, "the day's wallet list");
        let mut wallets = BTreeMap::new();
        for (l, a) in sc["wallets"].as_object().unwrap() {
            let a: [u8; 20] = bytes(a).try_into().unwrap();
            assert_eq!(wallet(l).address(), a, "{l}'s wallet");
            wallets.insert(l.clone(), a);
        }
        let params = Params::new(chain_tx::rules::Rules::with_later_ops(network_id));
        Run {
            s,
            held,
            params,
            wallets,
            log: log.as_array().unwrap()[1..].to_vec(),
            at: 0,
            meter: Cell::new(Box::leak(Box::new(Meter::unlimited()))),
            policy_ru: Cell::new(0),
            block: Block { height: 1, time_ms: NOW },
        }
    }

    fn a(&self, l: &str) -> [u8; 20] {
        self.wallets[l]
    }

    /// The next step, in its own block (`timeMs`, `height`). First the
    /// records it sets outside the handlers (a merge, a day's scan:
    /// `setRecords`); then `f` runs in an overlay,
    /// its writes metered (5.4), and they stay on success. The result, the
    /// root and the record count must be the vector's, and the Proposal it
    /// shows. A step that shows the meter shows `maxWork` and `ruUsed` on
    /// 0x1009, and otherwise its opWork, the handler's new state bytes (0
    /// after a failure) and `ruUsed`.
    fn step(&mut self, name: &str, f: impl Fn(&mut dyn StateWrite, &Run) -> Result<Json, Fail>) -> Json {
        let e = self.log[self.at].clone();
        self.at += 1;
        let step = e["step"].as_str().unwrap();
        assert!(step.starts_with(name), "step {}: {step:?}, not {name:?}", self.at);
        let block = Block { height: e["height"].as_u64().unwrap(), time_ms: e["timeMs"].as_u64().unwrap() };
        assert!(block.time_ms >= self.block.time_ms, "{step}: time only goes forward");
        self.block = block;
        for r in e.get("setRecords").and_then(Json::as_array).into_iter().flatten() {
            let k = bytes(&r["stateKey"]);
            match r["valueBytes"].as_str() {
                Some(v) => self.s.set(&k, unhex(v).unwrap()).unwrap(),
                None => self.s.delete(&k).unwrap(),
            }
        }
        let max = e.get("maxWork").map_or(u64::MAX, |m| m.as_u64().unwrap());
        // One signature, or a signature for each signer the step names.
        let sigs = e.get("signers").and_then(Json::as_array).map_or(1, |a| a.len() as u64);
        // The step on a witness of what it read and wrote does the same;
        // without a record it read, it stops the block, never does
        // something else (`common::leave_one_out`).
        let bytes = e.get("policyReadBytes").and_then(Json::as_u64).unwrap_or(0);
        self.policy_ru.set(chain_exec::work::policy_read(bytes as usize));
        self.held.read.borrow_mut().clear();
        let rec = Recorder::new(&self.s);
        let did = self.exec(&rec, &f, max, sigs).unwrap_or_else(|err| panic!("{step}: the block stops: {err}"));
        let read = rec.keys();
        let mut touched = read.clone();
        touched.extend(did.1.keys().cloned());
        assert_eq!(self.exec(&self.s.witness(&touched), &f, max, sigs).ok(), Some(did.clone()), "{step}: its witness");
        common::leave_one_out(&self.s, &read, &touched, &did, step, |wit| self.exec(wit, &f, max, sigs).ok());
        // On full state, the meter the checks below read.
        let (got, d) = self.exec(&self.s, &f, max, sigs).unwrap();
        assert_eq!((&got, &d), (&did.0, &did.1), "{step}: full state again");
        // Every day's lists the step read are a day the state before it
        // reads (`tdh::days_read`): PROPOSAL_CREATE's current day, and
        // APPROVE's snapshot under the proposal's wallet root.
        let held = chain_exec::tdh::days_read(&self.s).unwrap();
        for r in self.held.read.borrow().iter() {
            assert!(held.contains(r), "{step}: day {} read under a root days_read leaves out", r.0);
        }
        let passed = got.get("refused").is_none();
        self.s.apply(&d).unwrap();
        // 1.12's results, every one: a refusal as the vector prints it; a
        // success that `f` describes, as the vector does; and any other
        // success where the vector shows one.
        if got.is_null() {
            assert!(e["result"].get("refused").is_none(), "{step}: passes, where the vector refuses: {}", e["result"]);
        } else {
            assert_eq!(got, e["result"], "{step}");
        }
        if let Some(q) = e["result"].get("queuedMs") {
            let p = self.proposals();
            assert!(p.iter().any(|x| &x["queuedMs"] == q), "{step}: a proposal queued at {q}");
        }
        if let Some(ru) = e.get("ruUsed") {
            let ru = ru.as_u64().unwrap();
            if self.meter.get().out_of_work() {
                assert_eq!((ru, e["maxWork"].as_u64()), (max, Some(max)), "{step}: maxWork charged");
            } else {
                let (op, bytes) = (self.meter.get().op_work(), if passed { self.meter.get().state_bytes() } else { 0 });
                assert_eq!(e["opWork"].as_u64(), Some(op), "{step}: opWork");
                assert_eq!(e["stateBytes"].as_u64(), Some(bytes), "{step}: state bytes");
                assert_eq!(ru, op + SIG_WORK * sigs + RU_PER_BYTE * bytes, "{step}: ruUsed");
            }
        }
        assert_eq!(self.s.roots().0, b32(&e["appStateRoot"]), "{step}");
        assert_eq!(self.s.len().0, e["n"].as_u64().unwrap(), "{step}");
        // A proposal shown as null is one the step deleted.
        if let Some(want) = e.get("proposal").filter(|w| !w.is_null()) {
            let stored = self.proposals();
            assert!(stored.contains(want), "{step}: the proposal shown is stored as shown: {want}\n{stored:?}");
        }
        e
    }

    /// Every stored proposal, as the vectors print one.
    fn proposals(&self) -> Vec<Json> {
        self.s
            .entries()
            .unwrap()
            .iter()
            .filter(|(k, _)| keys::family_of(k) == Some(keys::family::PROPOSAL))
            .map(|(k, _)| proposal_json(&typed::get::<Proposal, _>(&self.s, k).unwrap()))
            .collect()
    }

    /// `f` on `view` in an overlay under a fresh meter of `maxWork` `max`
    /// and `sigs` signatures: what it gave, a refusal as the vectors print
    /// one, and its writes; or the error that stops the block. The first
    /// addition past `maxWork` ends the handler, whatever it did after,
    /// its writes undone (5.4).
    fn exec(
        &self,
        view: &dyn StateView,
        f: &impl Fn(&mut dyn StateWrite, &Run) -> Result<Json, Fail>,
        max: u64,
        sigs: u64,
    ) -> Result<(Json, Diff), ExecError> {
        self.meter.set(Box::leak(Box::new(Meter::new(max, SIG_WORK * sigs, RU_PER_BYTE))));
        let mut o = Overlay::new(view);
        let out = match self.meter.get().add(self.policy_ru.get()) {
            Ok(()) => f(&mut Metered::new(&mut o, view, self.meter.get()), self),
            Err(e) => Err(e),
        };
        let refusal = |r: Reject| json!({"refused": format!("0x{:04X}", r.code), "detail": r.detail});
        match out {
            _ if self.meter.get().out_of_work() => Ok((refusal(Reject::new(codes::WORK_EXHAUSTED)), Diff::new())),
            Ok(r) => Ok((r, o.into_diff())),
            Err(Fail::Rule(r)) => Ok((refusal(r), Diff::new())),
            Err(Fail::Stop(e)) => Err(e),
        }
    }

    fn cx<'a>(
        &'a self,
        h: &'a TxHeader,
        signer: &'a Signer,
        tx_id: &'a B32,
        block: &'a Block,
        params: &'a Params,
    ) -> Cx<'a> {
        static ORDINAL: chain_exec::EntryOrdinal = chain_exec::EntryOrdinal::new();
        Cx {
            header: h,
            tx_id,
            signer,
            block,
            params,
            tdh: &self.held,
            rosters: &chain_exec::consensus::NoRosters,
            meter: self.meter.get(),
            fee: None,
            entry_ordinal: &ORDINAL,
            cosigners: &[],
            signer_key: None,
            signed: &[],
        }
    }
}

/// The vectors' one TDH day, answered under its wallet root alone: their
/// TdhDay record carries no change list (`changesRoot` zero), which
/// `HeldLists` would refuse.
struct OneDay {
    leaves: Vec<TdhLeaf>,
    root: B32,
    /// Each (day, wallet root) read, for `tdh::days_read`.
    read: RefCell<BTreeSet<(u32, B32)>>,
}

impl OneDay {
    fn new(leaves: Vec<TdhLeaf>) -> OneDay {
        OneDay { root: chain_exec::tdh::wallet_root(&leaves), leaves, read: RefCell::default() }
    }

    fn get(&self, root: &B32, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        if *root != self.root {
            return Err(ExecError::Input("another wallet root"));
        }
        Ok(self.leaves.iter().find(|l| l.wallet == *a).copied())
    }
}

impl TdhInputs for OneDay {
    fn leaf(&self, day: &DayLists, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        self.read.borrow_mut().insert((day.day, day.wallet_root));
        self.get(&day.wallet_root, a)
    }

    fn cluster(&self, day: &DayLists, cid: &B32) -> Result<Vec<TdhLeaf>, ExecError> {
        self.read.borrow_mut().insert((day.day, day.wallet_root));
        self.get(&day.wallet_root, &[0; 20])?;
        Ok(self.leaves.iter().filter(|l| l.cid == *cid).copied().collect())
    }

    fn change(&self, _: &DayLists, _: u32) -> Result<[u8; 20], ExecError> {
        Err(ExecError::Input("no change list"))
    }

    fn paired(&self, _: &DayLists, _: &[u8; 20], _: &[u8; 20]) -> Result<bool, ExecError> {
        Err(ExecError::Input("no pair list"))
    }

    fn actor(&self, _: &DayLists, _: &[u8; 20]) -> Result<Option<chain_exec::tdh::Actor>, ExecError> {
        Err(ExecError::Input("no actor list"))
    }

    fn leaf_under(&self, day: u32, wallet_root: &B32, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        assert_eq!(day, DAY_N);
        self.read.borrow_mut().insert((day, *wallet_root));
        self.get(wallet_root, a)
    }
}

fn header(p: B32, w: &[u8; 20]) -> TxHeader {
    TxHeader { principal: p, key_type: 1, key_id: address_word(w), ..TxHeader::default() }
}

/// PROPOSAL_CREATE by principal `who`'s wallet, as transaction `tx_id`, in
/// the step's block.
fn create(
    o: &mut dyn StateWrite,
    r: &Run,
    who: &str,
    tx_id: B32,
    b: &ProposalCreate,
    params: &Params,
) -> Result<Json, Fail> {
    let (h, w) = (header(pid_of(who), &r.a(who)), Signer::Wallet { address: r.a(who) });
    let block = r.block;
    r.meter.get().add(20_000)?;
    proposal::create(o, &r.cx(&h, &w, &tx_id, &block, params), b)?;
    Ok(json!(hex(&ids::object_id(&tx_id, 0, ids::kind::PROPOSAL))))
}

/// A change to a batch's signatures.
type Mutate = dyn Fn(&mut Vec<Vec<u8>>);

/// PROPOSAL_APPROVE of `id` with approvals signed by `labels`, in the
/// step's block; `mutate` changes the signatures first.
fn approve(o: &mut dyn StateWrite, r: &Run, id: &B32, labels: &[&str], mutate: Option<&Mutate>) -> Result<Json, Fail> {
    // The batch signs the proposal's terms, as the handler reads them.
    let p = typed::get::<Proposal, _>(&*o, &keys::proposal(id))?;
    let terms =
        ProposalCreate { account: p.account, expires_at: p.expires_ms, op_type: p.op_type, action: p.action.clone() };
    let digest = shared::approve_digest(&r.params.network_id, id, &terms);
    let mut sigs: Vec<Vec<u8>> = labels.iter().map(|l| wallet(l).sign(&digest).to_vec()).collect();
    if let Some(m) = mutate {
        m(&mut sigs);
    }
    let submitter = r.a(labels[0]);
    let (h, w, tx) = (header(pid_of("submitter"), &submitter), Signer::Wallet { address: submitter }, [0x5b; 32]);
    let block = r.block;
    r.meter.get().add(5_000)?;
    proposal::approve(
        o,
        &r.cx(&h, &w, &tx, &block, &r.params),
        &ProposalApprove { proposal_id: *id, approvals: sigs },
    )?;
    Ok(Json::Null)
}

/// PROPOSAL_EXECUTE of `id` in the step's block, reading `listed[n]` for
/// node n.
fn execute(o: &mut dyn StateWrite, r: &Run, id: &B32, listed: &[&[u32]], params: &Params) -> Result<Json, Fail> {
    let reads = listed
        .iter()
        .enumerate()
        .flat_map(|(n, l)| l.iter().map(move |&i| RepRead { node: n as u8, approver: i }))
        .collect();
    let submitter = [0x5c; 20];
    let (h, w, tx) = (header(pid_of("submitter"), &submitter), Signer::Wallet { address: submitter }, [0x5d; 32]);
    let block = r.block;
    r.meter.get().add(15_000)?;
    proposal::execute(o, &r.cx(&h, &w, &tx, &block, params), &ProposalExecute { proposal_id: *id, rep_reads: reads })?;
    Ok(Json::Null)
}

/// One cluster of single wallets, each its own cid, as the reference's
/// `day_list` makes them.
fn lone_leaves(wallets: &[([u8; 20], u64)]) -> Vec<TdhLeaf> {
    let mut v: Vec<TdhLeaf> = wallets
        .iter()
        .map(|&(w, t)| TdhLeaf {
            wallet: w,
            cid: proposal::lone_cluster(&w),
            identity_tdh: t,
            wallet_tdh: t,
            wallet_count: 1,
        })
        .collect();
    v.sort_by_key(|l| l.wallet);
    v
}

fn decode_policy(ce: &Json) -> Policy {
    let b = bytes(ce);
    let v = registry().decode(&Ty::Struct("Policy"), &mut Reader::new(&b)).unwrap();
    Policy::from_value(&v).unwrap()
}

fn network(v: &Json) -> B32 {
    b32(&v["1"]["network"]["validator2"]["networkId"])
}

#[test]
fn the_tdh_log_and_the_policy_change_branch() {
    let v = vectors();
    let sc = &v["1"]["shared"]["proposal"]["tdh"];
    let leaves: Vec<TdhLeaf> = sc["dayList"]["leaves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| TdhLeaf {
            wallet: bytes(&l["wallet"]).try_into().unwrap(),
            cid: b32(&l["cid"]),
            identity_tdh: l["identityTDH"].as_u64().unwrap(),
            wallet_tdh: l["walletTDH"].as_u64().unwrap(),
            wallet_count: l["walletCount"].as_u64().unwrap() as u8,
        })
        .collect();
    let mut r = Run::new(sc, network(&v), &sc["log"], leaves);
    let sid = account("S1");
    assert_eq!(sid, b32(&sc["account"]));
    let d = r.a("D");
    let b = body(sid, NOW + 14 * DAY, &d, 10u128.pow(19));
    let tx = keccak256(b"P61 PROPOSAL_CREATE of S1");
    assert_eq!(tx, b32(&sc["createTxId"]));
    let id = ids::object_id(&tx, 0, ids::kind::PROPOSAL);
    let p0 = r.params.clone();
    r.step("PROPOSAL_CREATE by member A", |o, r| create(o, r, "A", tx, &b, &p0));
    // The digest the approvals sign.
    let p = typed::get::<Proposal, _>(&r.s, &keys::proposal(&id)).unwrap();
    let terms =
        ProposalCreate { account: p.account, expires_at: p.expires_ms, op_type: p.op_type, action: p.action.clone() };
    assert_eq!(shared::approve_digest(&r.params.network_id, &id, &terms), b32(&sc["approvalDigest"]));
    r.step("APPROVE, a batch", |o, r| approve(o, r, &id, &["whale", "h1a", "h2"], None));
    assert!(r.held.read.borrow().contains(&(DAY_N, r.held.root)), "APPROVE read its snapshot's day");
    r.step("APPROVE by h1b", |o, r| approve(o, r, &id, &["h1b"], None));
    move_binding(&mut r, "h1b", "P9");
    r.step("h1b moves to principal P9", |o, r| approve(o, r, &id, &["h1b"], None));
    move_binding(&mut r, "x", "P1");
    r.step("x joins P1", |o, r| approve(o, r, &id, &["x"], None));
    r.step("APPROVE by member A", |o, r| approve(o, r, &id, &["A", "C"], None));
    // 1.12: a member approving again adds nothing and is no error.
    let mut o = Overlay::new(&r.s);
    assert_eq!(approve(&mut o, &r, &id, &["A"], None), Ok(Json::Null));
    let mut again = r.s.copy_full();
    again.apply(&o.into_diff()).unwrap();
    assert_eq!(again.roots(), r.s.roots(), "a second approval by A changes nothing");
    let (branch, branch_block) = (r.s.copy_full(), r.block);
    r.step("APPROVE by u", |o, r| approve(o, r, &id, &["u"], None));
    let last_byte = |s: &mut Vec<Vec<u8>>| s[1][64] = 0x1d;
    r.step("APPROVE whose second entry", |o, r| approve(o, r, &id, &["h3", "h4"], Some(&last_byte)));
    r.step("EXECUTE: 15,300", |o, r| execute(o, r, &id, &[], &p0));
    r.step("APPROVE by h3", |o, r| approve(o, r, &id, &["h3", "h4", "h5"], None));
    r.step("EXECUTE: the rule holds but for DELAY", |o, r| execute(o, r, &id, &[], &p0));
    r.step("EXECUTE a millisecond before", |o, r| execute(o, r, &id, &[], &p0));
    r.step("EXECUTE at queuedMs + 48 hours", |o, r| execute(o, r, &id, &[], &p0));
    r.step("APPROVE after execution", |o, r| approve(o, r, &id, &["B"], None));
    let due = NOW + 14 * DAY;
    let end = Item { kind: proposal::PROPOSAL_END, due_time: due, object_ref: id, data: vec![] };
    r.step("PROPOSAL_END at expiresMs", |o, r| {
        proposal::end(o, &end, r.block.time_ms).map_err(Fail::Stop)?;
        Ok(Json::Null)
    });
    let purge = Item { kind: proposal::PROPOSAL_PURGE, due_time: due, object_ref: id, data: vec![7] };
    r.step("PROPOSAL_PURGE: the 7 approvers", |o, r| {
        proposal::purge(o, &purge, r.block.time_ms).map_err(Fail::Stop)?;
        Ok(Json::Null)
    });
    assert_eq!(r.at, r.log.len());

    // The branch: a POLICY_SET that applies at once closes the proposal.
    let pol = decode_policy(&sc["policyCe"]);
    assert_eq!(policy::hash(&policy::InForce { policy: pol.clone(), seq: 0 }).unwrap(), b32(&sc["policyHash"]));
    let mut stronger = pol.clone();
    // POLICY's AT_LEAST, its fourth node, from 2 to 3.
    let at = stronger.nodes.iter().enumerate().filter(|(_, n)| n.class == 2).nth(3).unwrap().0;
    stronger.nodes[at].arg = vec![3];
    assert!(policy::strengthening(&pol, &stronger).strengthens);
    // It goes on from its branch point's block.
    let mut b2 =
        Run { s: branch, log: sc["policyChanged"].as_array().unwrap().clone(), at: 0, block: branch_block, ..r };
    policy::put(&mut b2.s, &sid, &AccountPolicy { policy: stronger.clone(), pending: None, seq: 1 }).unwrap();
    let h3 = |o: &mut dyn StateWrite, r: &Run| approve(o, r, &id, &["h3"], None);
    b2.step("after a POLICY_SET that applies at once", |o, r| h3(o, r));
    b2.step("and EXECUTE", |o, r| execute(o, r, &id, &[], &p0));
    let back = NOW + 2 * DAY;
    let waiting =
        Some(typed::PendingPolicy { kind: typed::PendingPolicy::WEAKENING, policy: pol, applies_at_ms: back });
    policy::put(&mut b2.s, &sid, &AccountPolicy { policy: stronger, pending: waiting, seq: 1 }).unwrap();
    b2.step("a weakening POLICY_SET back", |o, r| h3(o, r));
    let t2 = keccak256(b"P61 PROPOSAL_CREATE of S1 under seq 2");
    let one = Params { rules: chain_tx::rules::Rules { max_open_proposals: 1, ..p0.rules.clone() }, ..p0.clone() };
    let b3 = ProposalCreate { expires_at: back + DAY, ..b };
    b2.step("a new PROPOSAL_CREATE under seq 2", |o, r| create(o, r, "A", t2, &b3, &one));
    assert_eq!(b2.at, b2.log.len());
}

/// The reference's unbind and bind at day N (CHAIN-SPEC 5.7): the wallet
/// leaves its principal for `to`, with the cid of its leaf.
fn move_binding(r: &mut Run, wl: &str, to: &str) {
    let a = r.a(wl);
    let old = typed::get::<AddressBinding, _>(&r.s, &keys::address_binding(&a)).unwrap();
    bindings::unbind(&mut r.s, &old.principal_id, &a, r.block.time_ms, &chain_exec::tdh::HeldLists::new()).unwrap();
    let cid = r.held.get(&r.held.root, &a).unwrap().map_or(ZERO32, |l| l.cid);
    bindings::bind(&mut r.s, &pid_of(to), &a, 1, cid, DAY_N, 1, &chain_tx::ids::asset_fake6529()).unwrap();
}

/// The reference's `World.shared`: a shared account with this policy.
fn add_shared(s: &mut State, sid: &B32, pol: &Policy) {
    let pr = typed::Principal { kind: 2, status: 1, created_height: 1, ..typed::Principal::default() };
    typed::put(s, &keys::principal(sid), &pr).unwrap();
    policy::put(s, sid, &AccountPolicy { policy: pol.clone(), pending: None, seq: 0 }).unwrap();
    for a in policy::members(pol) {
        records::write(s, &keys::receivable(&a), vec![]).unwrap();
    }
}

fn node(op: u8, arg: Vec<u8>) -> PolicyNode {
    PolicyNode::new(op, vec![], arg)
}

/// The scenarios' policy: these members, this MONEY rule, and POLICY 2 of
/// the first three.
fn policy_of(members: &[[u8; 20]], money: Vec<PolicyNode>) -> Policy {
    let m = |i: u8| node(1, vec![i]);
    let members = members.iter().map(|a| PolicyMember { kind: 1, id: address_word(a) }).collect();
    let two = vec![m(0), m(1), m(2), PolicyNode::new(4, vec![0, 1, 2], vec![2])];
    Policy::from_rules(members, vec![(1, money), (2, two)])
}

#[test]
fn the_rep_log() {
    let v = vectors();
    let sc = &v["1"]["shared"]["proposal"]["rep"];
    let a_wallet = wallet("A").address();
    let mut r = Run::new(sc, network(&v), &sc["log"], lone_leaves(&[(a_wallet, 10)]));
    let (sid, d) = (account("S2"), r.a("D"));
    assert_eq!(sid, b32(&sc["account"]));
    let b = body(sid, NOW + 14 * DAY, &d, 5 * 10u128.pow(18));
    let p0 = r.params.clone();
    r.step("PROPOSAL_CREATE by Z1", |o, r| create(o, r, "Z1", keccak256(b"P61 PROPOSAL_CREATE by Z1"), &b, &p0));
    let tx = keccak256(b"P61 PROPOSAL_CREATE by R1");
    let id = ids::object_id(&tx, 0, ids::kind::PROPOSAL);
    r.step("PROPOSAL_CREATE by R1", |o, r| create(o, r, "R1", tx, &b, &p0));
    r.step("a second PROPOSAL_CREATE by R1", |o, r| create(o, r, "R1", keccak256(b"P61 R1 again"), &b, &p0));
    // Account S5, whose MONEY rule is REP_COUNT (200, 2 approvers, from 2
    // raters) alone.
    let s5 = account("S5");
    let cat = category("Example Category");
    let rep_count = node(20, [&cat[..], &200u64.to_be_bytes(), &2u32.to_be_bytes(), &2u32.to_be_bytes()].concat());
    let members = [r.a("A"), r.a("B"), r.a("C")];
    add_shared(&mut r.s, &s5, &policy_of(&members, vec![rep_count]));
    let b5 = ProposalCreate { account: s5, ..b.clone() };
    r.step("on account S5", |o, r| create(o, r, "R2", keccak256(b"P61 S5 R2"), &b5, &p0));
    r.step("R3 (250 REP from 2 raters) may", |o, r| create(o, r, "R3", keccak256(b"P61 S5 R3"), &b5, &p0));
    let order = ["R1", "R2", "R3", "R4", "R5", "R6", "Z1", "Z2"];
    r.step("APPROVE, a batch of eight", |o, r| approve(o, r, &id, &order, None));
    let reads: [&[u32]; 2] = [&[0, 1, 2, 5], &[0, 2]];
    r.step("EXECUTE before the day's rating scan", |o, r| execute(o, r, &id, &reads, &p0));
    let mut sc_rec = typed::get::<RatingScan, _>(&r.s, &keys::rating_scan()).unwrap();
    sc_rec.finished_day = DAY_N;
    typed::put(&mut r.s, &keys::rating_scan(), &sc_rec).unwrap();
    let mid = typed::BindingScan { scan_day: DAY_N, phase: 1, next: 3, finished_day: DAY_N - 1, ..Default::default() };
    typed::put(&mut r.s, &keys::binding_scan(), &mid).unwrap();
    r.step("EXECUTE once the rating scan has finished", |o, r| execute(o, r, &id, &reads, &p0));
    let done = typed::BindingScan { finished_day: DAY_N, ..Default::default() };
    typed::put(&mut r.s, &keys::binding_scan(), &done).unwrap();
    r.step("EXECUTE listing R1, R2 and R3", |o, r| execute(o, r, &id, &[&[0, 1, 2], &[0, 2]], &p0));
    r.step("EXECUTE listing R2 and R6", |o, r| execute(o, r, &id, &[&[0, 1, 2, 5], &[1, 5]], &p0));
    r.step("EXECUTE listing approver 8", |o, r| execute(o, r, &id, &[&[0, 8]], &p0));
    r.step("EXECUTE reading approver 0 for node 2", |o, r| execute(o, r, &id, &[&[], &[], &[0]], &p0));
    r.step("EXECUTE listing R1, R2, R3 and R6", |o, r| execute(o, r, &id, &reads, &p0));
    assert_eq!(r.at, r.log.len());
    // The transfer reached D's proven address.
    let bal =
        typed::get::<Balance, _>(&r.s, &keys::balance(HolderKind::Address, &address_word(&d), &ids::asset_fake6529()));
    assert_eq!(bal.unwrap().amount, 5 * 10u128.pow(18));
}

/// R1's REP total split between R1 and an alias merged into it
/// (CHAIN-SPEC 5.7): R1 keeps 10 from one rater, the alias holds 890 from
/// two. Read alone, R1's 10 meets neither of S2's REP nodes.
fn split_r1(r: &mut Run) {
    let cat = category("Example Category");
    let alias = keccak256(b"P61 an alias merged into R1");
    let total = |sum: i128, raters: u64| typed::RatingTotal { sum, raters };
    let put = |s: &mut State, who: &B32, t: typed::RatingTotal| {
        typed::put(s, &keys::rating_total(1, who, 1, &cat), &t).unwrap();
    };
    put(&mut r.s, &pid_of("R1"), total(10, 1));
    put(&mut r.s, &alias, total(890, 2));
    let pk = keys::principal(&pid_of("R1"));
    let pr = typed::get::<typed::Principal, _>(&r.s, &pk).unwrap();
    typed::put(&mut r.s, &pk, &typed::Principal { merged_from: vec![alias], ..pr }).unwrap();
}

#[test]
fn an_alias_merged_in_counts_toward_rep_at_3000_a_read() {
    // CHAIN-SPEC 1.12, 5.4 and 5.7: a read of p's REP total sums p's own
    // and each mergedFrom entry's. PROPOSAL_CREATE by a creator that is
    // not a member adds 3,000 per entry per REP node of the rule, read or
    // not; PROPOSAL_EXECUTE adds 3,000 per read, then at check 4 3,000 per
    // entry of each read's approver, failed or not.
    let v = vectors();
    let sc = &v["1"]["shared"]["proposal"]["rep"];
    let mut r = Run::new(sc, network(&v), &sc["log"], lone_leaves(&[(wallet("A").address(), 10)]));
    let (sid, d) = (account("S2"), r.a("D"));
    let b = body(sid, NOW + 14 * DAY, &d, 5 * 10u128.pow(18));
    split_r1(&mut r);
    let p0 = r.params.clone();
    let block = r.block;
    let create = |r: &Run, s: &mut dyn StateWrite, who: &str, tx: B32, m: &Meter| {
        let (h, w) = (header(pid_of(who), &r.a(who)), Signer::Wallet { address: r.a(who) });
        proposal::create(s, &Cx { meter: m, ..r.cx(&h, &w, &tx, &block, &p0) }, &b)
    };
    // R1's create: eligible by REP_SUM's floor on 900 summed; one entry
    // behind it, two REP nodes in the rule.
    let tx = keccak256(b"P61 PROPOSAL_CREATE by R1");
    let id = ids::object_id(&tx, 0, ids::kind::PROPOSAL);
    let mut o = Overlay::new(&r.s);
    let m = Meter::unlimited();
    assert_eq!(create(&r, &mut o, "R1", tx, &m), Ok(()));
    // The account's policy read at check 1 (5.4), then the aliases.
    let read = chain_exec::tx::policy_read_bytes(&r.s, &sid).unwrap().map_or(0, chain_exec::work::policy_read);
    assert!(read > 0);
    assert_eq!(m.op_work(), read + 2 * 3_000);
    let d1 = o.into_diff();
    r.s.apply(&d1).unwrap();
    // Z1, with an alias of its own that holds no REP: the same charge,
    // and it fails 0x220B.
    let zk = keys::principal(&pid_of("Z1"));
    let z = typed::get::<typed::Principal, _>(&r.s, &zk).unwrap();
    let alias = keccak256(b"P61 an alias merged into Z1");
    let mut o = Overlay::new(&r.s);
    typed::put(&mut o, &zk, &typed::Principal { merged_from: vec![alias], ..z }).unwrap();
    let m = Meter::unlimited();
    let z1 = create(&r, &mut o, "Z1", keccak256(b"P61 PROPOSAL_CREATE by Z1"), &m);
    assert_eq!(z1, Err(Fail::field(codes::CREATOR_NOT_ELIGIBLE, 0)));
    assert_eq!(m.op_work(), read + 2 * 3_000);
    // A member's create adds nothing for its aliases.
    let ak = keys::principal(&pid_of("A"));
    let a = typed::get::<typed::Principal, _>(&r.s, &ak).unwrap();
    let mut o = Overlay::new(&r.s);
    typed::put(&mut o, &ak, &typed::Principal { merged_from: vec![alias, [7; 32]], ..a }).unwrap();
    let m = Meter::unlimited();
    assert_eq!(create(&r, &mut o, "A", keccak256(b"P61 PROPOSAL_CREATE by A"), &m), Ok(()));
    assert_eq!(m.op_work(), read, "a member: the policy read alone");
    // The batch of eight, the day settled, then the executor's reads: 3,000
    // each, R1's (approver 0) for both REP nodes 2 x 3,000 more, and the
    // transfer's 13,200.
    let order = ["R1", "R2", "R3", "R4", "R5", "R6", "Z1", "Z2"];
    let mut o = Overlay::new(&r.s);
    approve(&mut o, &r, &id, &order, None).unwrap();
    let d2 = o.into_diff();
    r.s.apply(&d2).unwrap();
    let mut sc_rec = typed::get::<RatingScan, _>(&r.s, &keys::rating_scan()).unwrap();
    sc_rec.finished_day = DAY_N;
    typed::put(&mut r.s, &keys::rating_scan(), &sc_rec).unwrap();
    typed::put(&mut r.s, &keys::binding_scan(), &typed::BindingScan { finished_day: DAY_N, ..Default::default() })
        .unwrap();
    let reads = |listed: &[&[u32]]| -> Vec<RepRead> {
        listed
            .iter()
            .enumerate()
            .flat_map(|(n, l)| l.iter().map(move |&i| RepRead { node: n as u8, approver: i }))
            .collect()
    };
    let submitter = [0x5c; 20];
    let (h, w, t) = (header(pid_of("submitter"), &submitter), Signer::Wallet { address: submitter }, [0x5d; 32]);
    let ex = |s: &mut dyn StateWrite, listed: &[&[u32]], m: &Meter| {
        let o = ProposalExecute { proposal_id: id, rep_reads: reads(listed) };
        proposal::execute(s, &Cx { meter: m, ..r.cx(&h, &w, &t, &block, &p0) }, &o)
    };
    // Without R1's alias the rule fails: REP_SUM 680 of 1,000. A rule not
    // met still pays for the reads.
    let mut o = Overlay::new(&r.s);
    let m = Meter::unlimited();
    assert_eq!(ex(&mut o, &[&[0, 1, 2], &[0, 2]], &m), Err(Fail::field(codes::RULE_NOT_MET, 0)));
    assert_eq!(m.op_work(), read + 5 * 3_000 + 2 * 3_000, "R1 read twice, one entry each time");
    let mut o = Overlay::new(&r.s);
    let m = Meter::unlimited();
    assert_eq!(ex(&mut o, &[&[0, 1, 2, 5], &[0, 2]], &m), Ok(()));
    assert_eq!(m.op_work(), read + 6 * 3_000 + 2 * 3_000 + 13_200);
    assert_eq!(typed::get::<Proposal, _>(&o, &keys::proposal(&id)).unwrap().status, Proposal::EXECUTED);
}

#[test]
fn the_limits_log() {
    let v = vectors();
    let sc = &v["1"]["shared"]["proposal"]["limits"];
    let mut ws: Vec<([u8; 20], u64)> =
        vec![(wallet("A").address(), 10), (wallet("N1").address(), 10), (wallet("N2").address(), 10)];
    ws.extend((0..20).map(|i| (wallet(&format!("z{i:02}")).address(), 1)));
    let mut r = Run::new(sc, network(&v), &sc["log"], lone_leaves(&ws));
    let (sid, direct, d) = (account("S3"), account("direct"), r.a("D"));
    assert_eq!((sid, direct), (b32(&sc["account"]), b32(&sc["directAccount"])));
    let p0 = r.params.clone();
    let tight = Params { rules: chain_tx::rules::Rules { max_open_proposals: 2, ..p0.rules.clone() }, ..p0.clone() };
    let bd = |acct: B32, exp: u64| body(acct, exp, &d, 10u128.pow(19));
    let tx = |l: &str| label("P61 limits ", l);
    let pid = |l: &str| ids::object_id(&tx(l), 0, ids::kind::PROPOSAL);
    let max = p0.max_proposal_ms;
    // Its setRecords put Meta.tdhCycleCurrent at 0, and the next step's
    // put it back.
    r.step("PROPOSAL_CREATE while no TDH day has been applied", |o, r| {
        create(o, r, "A", tx("no day"), &bd(sid, NOW + 14 * DAY), &tight)
    });
    // Expiries the reference sets from the step's own time.
    type Expiry = fn(u64, u64) -> u64;
    let cases: [(&str, B32, Expiry); 5] = [
        ("on an account that does not exist: 0x1002", keccak256(b"nobody"), |_, _| NOW + 14 * DAY),
        ("on an account whose MONEY rule is direct mode: 0x220A", direct, |_, _| NOW + 14 * DAY),
        // draft B: its setRecords give identity N2 a policy, which is
        // direct mode only.
        (
            "on identity N2, which holds a policy: an identity's policy is direct mode only, so 0x220A",
            pid_of("N2"),
            |_, _| NOW + 14 * DAY,
        ),
        ("expiring at the block's time: 0x100E", sid, |t, _| t),
        ("expiring a millisecond past maxProposalMs: 0x1006", sid, |t, max| t + max + 1),
    ];
    for (name, acct, exp) in cases {
        let name = format!("PROPOSAL_CREATE {name}");
        r.step(&name, |o, r| create(o, r, "A", tx(&name[16..]), &bd(acct, exp(r.block.time_ms, max)), &tight));
    }
    r.step("PROPOSAL_CREATE by member A, expiring at maxProposalMs", |o, r| {
        create(o, r, "A", tx("first"), &bd(sid, r.block.time_ms + max), &tight)
    });
    r.step("a second one by A", |o, r| create(o, r, "A", tx("second"), &bd(sid, NOW + 14 * DAY), &tight));
    // 1.12's CREATE checks run in order: each probe fails two of them, and
    // the earlier decides. Two proposals are open now, the most `tight`
    // allows, and D, no member, holds no TDH.
    let no_day = |o: &mut dyn StateWrite| typed::put(o, &keys::meta(), &typed::Meta { tdh_cycle_current: 0 }).unwrap();
    let as_is = |_: &mut dyn StateWrite| {};
    let at = r.block.time_ms;
    type Probe<'a> = (&'a str, &'a dyn Fn(&mut dyn StateWrite), &'a str, ProposalCreate, Reject);
    let probes: [Probe<'_>; 5] = [
        ("1 before 3", &as_is, "A", bd(keccak256(b"nobody"), at), Reject::field(codes::NOT_FOUND, 1, 0)),
        ("2 before 3", &as_is, "A", bd(direct, at + max + 1), Reject::field(codes::NOT_PROPOSAL_MODE, 1, 0)),
        ("3 before 4", &no_day, "A", bd(sid, at), Reject::field(codes::EXPIRED_AT_EXECUTION, 2, 0)),
        ("4 before 5", &no_day, "D", bd(sid, NOW + 14 * DAY), Reject::new(codes::TDH_NOT_APPLIED)),
        ("5 before 6", &as_is, "D", bd(sid, NOW + 14 * DAY), Reject::new(codes::CREATOR_NOT_ELIGIBLE)),
    ];
    for (why, set, who, b, want) in probes {
        let mut o = Overlay::new(&r.s);
        set(&mut o);
        assert_eq!(create(&mut o, &r, who, tx("probe"), &b, &tight), Err(Fail::Rule(want)), "{why}");
    }
    // Rule set L reads the account's policy without first checking for a
    // shared account. An address account whose key holds its wallet's own
    // rules (schemaVersion 2): rule set L stops on it, as before; under the
    // rule of failing closed (rule version 11's flag, set on rule set L
    // here) it has no policy in force there, so CREATE fails 0x1002 at
    // check 1. Rule set L has no wallet rules, so the record is planted for
    // this probe.
    {
        use chain_exec::wallet::{self, WalletRecord};
        use chain_tx::wallet_rules::WalletPolicy;
        let w = [0x77; 20];
        let mut o = Overlay::new(&r.s);
        let one = || vec![PolicyNode::new(1, vec![], vec![0])];
        let members = vec![PolicyMember { kind: 1, id: address_word(&w) }];
        wallet::put(
            &mut o,
            &w,
            &WalletRecord::first(WalletPolicy::from_rules(members, vec![(1, one()), (2, one())], 0, 7)),
            false,
        )
        .unwrap();
        let b = bd(address_word(&w), NOW + 14 * DAY);
        let got = create(&mut o, &r, "A", tx("probe"), &b, &tight);
        assert!(matches!(got, Err(Fail::Stop(_))), "rule set L, as before: {got:?}");
        let closed = Params { rules: tight.rules.clone().with_fail_closed(), ..tight.clone() };
        assert_eq!(
            create(&mut o, &r, "A", tx("probe"), &b, &closed),
            Err(Fail::Rule(Reject::field(codes::NOT_FOUND, 1, 0)))
        );
    }
    r.step("a third with maxOpenProposals 2", |o, r| create(o, r, "A", tx("third"), &bd(sid, NOW + 14 * DAY), &tight));
    // POLICY_CANCEL kind 3, signed by members A and B, who meet the
    // POLICY rule of both accounts: step 9, then the handler at its base
    // opWork, 10,700.
    let cancel = |o: &mut dyn StateWrite, r: &Run, acct: B32, id: B32| -> Result<Json, Fail> {
        let pr = typed::get::<typed::Principal, _>(&*o, &keys::principal(&acct))?;
        let signers = [r.a("A"), r.a("B")];
        // chain-tx's signer check over what execution reads of the account.
        let key_id = chain_tx::hash::address_word(&signers[0]);
        let h = chain_tx::header::TxHeader { principal: acct, key_type: 1, key_id, ..Default::default() };
        let mut a = common::admitted(&h, &chain_tx::ops::Op::IdentityKeep);
        a.tx.op_type = 0x010B;
        chain_exec::signer::with_account(&*o, &acct, &pr, r.block.time_ms, |account| {
            chain_tx::envelope::resolve(&a, &signers[1..], account)
        })?;
        r.meter.get().add(10_700)?;
        proposal::cancel(o, &acct, &id)?;
        Ok(json!({"cancelled": hex(&id)}))
    };
    r.step("POLICY_CANCEL kind 3 of the second", |o, r| cancel(o, r, sid, pid("second")));
    // 1.12: a CANCELLED proposal takes no approval and no execution
    // (0x2208, field 1); EXECUTE's check 2 comes before its reads, so a
    // read past the approvers is never reached.
    let closed = Err(Fail::Rule(Reject::field(codes::PROPOSAL_CLOSED, 1, 0)));
    let p2 = pid("second");
    let mut o = Overlay::new(&r.s);
    assert_eq!(approve(&mut o, &r, &p2, &["A"], None), closed, "APPROVE of a CANCELLED proposal");
    assert_eq!(execute(&mut o, &r, &p2, &[&[99]], &p0), closed, "EXECUTE: check 2 before check 3");
    r.step("the third again, now under the limit", |o, r| {
        create(o, r, "A", tx("third"), &bd(sid, NOW + 14 * DAY), &tight)
    });
    r.step("POLICY_CANCEL kind 3 by another account", |o, r| cancel(o, r, direct, pid("third")));
    let p3 = pid("third");
    r.step("APPROVE of the third by member A", |o, r| approve(o, r, &p3, &["A"], None));
    r.step("EXECUTE of the third: the account holds no", |o, r| execute(o, r, &p3, &[], &p0));
    // The branch: the same EXECUTE in the next block at rule version 2.
    let main = std::mem::replace(&mut r.log, sc["ruleVersion2"].as_array().unwrap().clone());
    let (at, s, block) = (std::mem::replace(&mut r.at, 0), r.s.copy_full(), r.block);
    let v2 = Params { rules: chain_tx::rules::Rules { version: 2, ..p0.rules.clone() }, ..p0.clone() };
    r.step("EXECUTE of the third in a block of rule version 2", |o, r| execute(o, r, &p3, &[], &v2));
    assert_eq!(r.at, r.log.len());
    (r.log, r.at, r.s, r.block) = (main, at, s, block);
    r.step("PROPOSAL_CREATE by N1", |o, r| create(o, r, "N1", tx("N1 first"), &bd(sid, NOW + DAY), &p0));
    r.step("N1 again: 0x2207", |o, r| create(o, r, "N1", tx("N1 second"), &bd(sid, NOW + 2 * DAY), &p0));
    creator_across_policies(&mut r, &sc["creatorAcrossPolicies"], sid, pid("N1 first"), &bd);
    r.step("POLICY_CANCEL kind 3 of N1's proposal", |o, r| cancel(o, r, sid, pid("N1 first")));
    r.step("N1 again after the cancel", |o, r| create(o, r, "N1", tx("N1 second"), &bd(sid, NOW + 2 * DAY), &p0));
    let queue = |o: &mut dyn StateWrite, r: &Run, budget: u64| -> Result<Json, Fail> {
        let env = chain_exec::Env {
            block: r.block,
            params: &Params::with_later_ops(),
            tdh: &chain_exec::tdh::HeldLists::new(),
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
        };
        let run = items::run_queue(o, &env, 1_024, budget).map_err(Fail::Stop)?;
        Ok(json!(run.ran.iter().map(|(b, s)| json!([b, s])).collect::<Vec<_>>()))
    };
    let ran = |e: &Json| {
        json!(e["result"].as_array().unwrap().iter().map(|x| json!([x["bucket"], x["seq"]])).collect::<Vec<_>>())
    };
    let day1_end = ((NOW + DAY) / DAY + 1) * DAY;
    let e = r.log[r.at].clone();
    assert_eq!(e["timeMs"].as_u64(), Some(day1_end));
    let want = ran(&e);
    r.step("the queue at the end of N1's proposal's day", |o, r| {
        queue(o, r, 250_000).map(|g| {
            assert_eq!(g, want);
            Json::Null
        })
    });
    r.step("N1 creates again", |o, r| create(o, r, "N1", tx("N1 second"), &bd(sid, NOW + 2 * DAY), &p0));
    let s4 = account("S4");
    let s3_policy = policy::record(&r.s, &sid).unwrap().unwrap().policy;
    add_shared(&mut r.s, &s4, &s3_policy);
    r.step("on account S4 with maxOpenProposals 2", |o, r| {
        create(o, r, "N1", tx("S4 N1"), &bd(s4, NOW + 2 * DAY), &tight)
    });
    r.step("N2, not a member either", |o, r| create(o, r, "N2", tx("S4 N2"), &bd(s4, NOW + 2 * DAY), &tight));
    r.step("member A takes the other slot", |o, r| create(o, r, "A", tx("S4 A"), &bd(s4, NOW + 2 * DAY), &tight));
    let p1 = pid("first");
    let zs: Vec<String> = (0..20).map(|i| format!("z{i:02}")).collect();
    let zl: Vec<&str> = zs.iter().map(String::as_str).collect();
    r.step("APPROVE of the first by 20 identities", |o, r| approve(o, r, &p1, &zl, None));
    // Time only goes forward: the third's expiry comes after the first
    // days' steps.
    let e3 = typed::get::<Proposal, _>(&r.s, &keys::proposal(&p3)).unwrap().expires_ms;
    assert_eq!(r.log[r.at]["timeMs"].as_u64(), Some(e3 - 1));
    r.step("EXECUTE of the third a millisecond before", |o, r| execute(o, r, &p3, &[], &p0));
    r.step("EXECUTE of the third at expiresMs", |o, r| execute(o, r, &p3, &[], &p0));
    r.step("APPROVE of the third at expiresMs", |o, r| approve(o, r, &p3, &["A"], None));
    assert_eq!(r.block.time_ms, e3, "two transactions of one block");
    // A cancel takes no time check (1.12): past expiresMs it passes.
    r.step("POLICY_CANCEL kind 3 of the third in a block an hour past its expiresMs", |o, r| cancel(o, r, sid, p3));
    r.step("POLICY_CANCEL kind 3 of the second, already cancelled", |o, r| cancel(o, r, sid, pid("second")));
    let end_all = (typed::get::<Proposal, _>(&r.s, &keys::proposal(&p1)).unwrap().expires_ms / DAY + 1) * DAY;
    assert_eq!(r.log[r.at]["timeMs"].as_u64(), Some(end_all));
    for blk in 1..=3 {
        let e = r.log[r.at].clone();
        let want = ran(&e);
        r.step(&format!("the queue's run in block {blk}"), |o, r| {
            queue(o, r, 60_000).map(|g| {
                assert_eq!(g, want);
                Json::Null
            })
        });
        if blk == 1 {
            // 1.12: an ENDED proposal, its approvers still being purged,
            // takes no approval and no execution (0x2208, field 1).
            assert_eq!(typed::get::<Proposal, _>(&r.s, &keys::proposal(&p1)).unwrap().status, Proposal::ENDED);
            let closed = Err(Fail::Rule(Reject::field(codes::PROPOSAL_CLOSED, 1, 0)));
            let mut o = Overlay::new(&r.s);
            assert_eq!(approve(&mut o, &r, &p1, &["A"], None), closed, "APPROVE of an ENDED proposal");
            assert_eq!(execute(&mut o, &r, &p1, &[], &p0), closed, "EXECUTE of an ENDED proposal");
        }
    }
    // PROPOSAL_CREATE, APPROVE and EXECUTE whose principal is the shared
    // account S3: step 9 refuses each.
    let h = header(sid, &r.a("A"));
    let ops = [
        chain_tx::ops::Op::ProposalCreate(bd(sid, NOW + DAY)),
        chain_tx::ops::Op::ProposalApprove(ProposalApprove { proposal_id: p1, approvals: vec![] }),
        chain_tx::ops::Op::ProposalExecute(ProposalExecute { proposal_id: p1, rep_reads: vec![] }),
    ];
    for op in ops {
        let e = r.log[r.at].clone();
        assert_eq!(e["opType"].as_u64(), Some(u64::from(op.code())), "{}", e["step"]);
        let t = e["timeMs"].as_u64().unwrap();
        let got = chain_exec::signer::resolve(&r.s, &common::admitted(&h, &op), t).unwrap_err();
        assert_eq!(refused(got), e["result"], "{}", e["step"]);
        assert_eq!(r.s.roots().0, b32(&e["appStateRoot"]));
        r.at += 1;
    }
    assert_eq!(r.at, r.log.len());
}

/// The limits log's branch after N1's second try: a POLICY_SET
/// that applies at once (seq 1, its setRecords) gives S3 a new
/// `policyHash`, whose counts start from zero, while N1's own count is the
/// same under every policy: N1 gets 0x2207 until its proposal's
/// PROPOSAL_END runs, and member A creates. The counts shown are S3's
/// under seq 0 and seq 1, the non-members' under seq 0, and N1's.
fn creator_across_policies(r: &mut Run, log: &Json, sid: B32, n1: B32, bd: &dyn Fn(B32, u64) -> ProposalCreate) {
    let main = std::mem::replace(&mut r.log, log.as_array().unwrap().clone());
    let (at, s, block) = (std::mem::replace(&mut r.at, 0), r.s.copy_full(), r.block);
    let p0 = r.params.clone();
    let seq0 = policy::record(&r.s, &sid).unwrap().unwrap().policy;
    let tx = |l: &str| label("P61 creator across policies ", l);
    // The counts it shows, read as the handlers read them: a record a
    // witness lacks stops the block.
    let open = |o: &dyn StateWrite, ph: &B32, party: &B32| -> Result<u8, Fail> {
        Ok(typed::get::<typed::ProposalCount, _>(o, &keys::proposal_count(&sid, ph, party))?.open)
    };
    let counts = |o: &dyn StateWrite| -> Result<Json, Fail> {
        let ph0 = shared::policy_hash(&seq0, 0).unwrap();
        let seq1 = policy::record(o, &sid)?.expect("seq 1's record");
        assert_eq!(seq1.seq, 1);
        let ph1 = shared::policy_hash(&seq1.policy, 1).unwrap();
        Ok(json!({"seq0": open(o, &ph0, &ZERO32)?, "seq0NonMembers": open(o, &ph0, &[0xff; 32])?,
               "seq1": open(o, &ph1, &ZERO32)?, "N1": open(o, &ZERO32, &pid_of("N1"))?}))
    };
    let made = |id: &str| json!(hex(&ids::object_id(&tx(id), 0, ids::kind::PROPOSAL)));
    r.step("N1 after a POLICY_SET that applies at once (seq 1)", |o, r| {
        create(o, r, "N1", tx("N1 under seq 1"), &bd(sid, NOW + 2 * DAY), &p0)
    });
    r.step("member A creates under seq 1", |o, r| {
        create(o, r, "A", tx("A under seq 1"), &bd(sid, NOW + 2 * DAY), &p0)?;
        Ok(json!({"result": made("A under seq 1"), "counts": counts(&*o)?}))
    });
    // PROPOSAL_END of N1's proposal, called on its own at the end of its
    // expiry day: OPEN under seq 0, it ends, and N1's count and seq 0's two
    // counts fall.
    let due = typed::get::<Proposal, _>(&r.s, &keys::proposal(&n1)).unwrap().expires_ms;
    assert_eq!(r.log[r.at]["timeMs"].as_u64(), Some((due / DAY + 1) * DAY));
    r.step("PROPOSAL_END of N1's proposal, OPEN under seq 0", |o, r| {
        let it = Item { kind: proposal::PROPOSAL_END, due_time: due, object_ref: n1, data: vec![] };
        let k = keys::proposal(&n1);
        let before = typed::get::<Proposal, _>(&*o, &k)?.status;
        proposal::end(o, &it, r.block.time_ms).map_err(Fail::Stop)?;
        let gone = !records::exists(&*o, &k).map_err(|e| Fail::Stop(e.into()))?;
        let ended = matches!(before, Proposal::OPEN | Proposal::CANCELLED);
        let result = json!({"acted": true, "ended": ended, "proposalDeleted": gone});
        Ok(json!({"result": result, "counts": counts(&*o)?}))
    });
    r.step("N1 creates under seq 1", |o, r| {
        create(o, r, "N1", tx("N1 under seq 1"), &bd(sid, NOW + 3 * DAY), &p0)?;
        Ok(json!({"result": made("N1 under seq 1"), "counts": counts(&*o)?}))
    });
    assert_eq!(r.at, r.log.len());
    (r.log, r.at, r.s, r.block) = (main, at, s, block);
}

/// A bad approval: the first one with r = 0.
fn r_zero(sigs: &mut Vec<Vec<u8>>) {
    let mut bad = sigs[0].clone();
    bad[..32].fill(0);
    sigs.push(bad);
}

#[test]
fn the_aliases_log() {
    // 5.4's meter on the alias charges: where it stops at check 5, at the
    // writes, at an APPROVE entry's records and at check 4, and what a
    // step that passes or fails otherwise is charged.
    let v = vectors();
    let sc = &v["1"]["shared"]["proposal"]["aliases"];
    let mut r = Run::new(sc, network(&v), &sc["log"], lone_leaves(&[(wallet("A").address(), 10)]));
    let (sid, d) = (account("S7"), r.a("D"));
    assert_eq!(sid, b32(&sc["account"]));
    let b = body(sid, NOW + 14 * DAY, &d, 5 * 10u128.pow(18));
    let p0 = r.params.clone();
    let tx = keccak256(b"P61 PROPOSAL_CREATE by P");
    let id = ids::object_id(&tx, 0, ids::kind::PROPOSAL);
    let tx_a = keccak256(b"P61 PROPOSAL_CREATE by A on S7");
    let id_a = ids::object_id(&tx_a, 0, ids::kind::PROPOSAL);
    assert_eq!((id, id_a), (b32(&sc["proposalId"]), b32(&sc["proposalOfA"])));
    for name in [
        "PROPOSAL_CREATE by P, not a member, whose mergedFrom names M, on the meter with maxWork 119,575",
        "the same with maxWork 178,625",
        "the same with maxWork 178,626",
    ] {
        r.step(name, |o, r| create(o, r, "P", tx, &b, &p0));
    }
    r.step("PROPOSAL_CREATE by member A, whose mergedFrom names M2", |o, r| create(o, r, "A", tx_a, &b, &p0));
    r.step("APPROVE by P, Q and S", |o, r| approve(o, r, &id, &["P", "Q", "S"], None));
    r.step("APPROVE of A's proposal by P, Q and S, then an entry whose r", |o, r| {
        approve(o, r, &id_a, &["P", "Q", "S"], Some(&r_zero))
    });
    r.step("the same with maxWork 1,000,000", |o, r| approve(o, r, &id_a, &["P", "Q", "S"], Some(&r_zero)));
    r.step("EXECUTE reading P and Q for REP_SUM", |o, r| execute(o, r, &id, &[&[0, 1]], &p0));
    r.step("Q merges into P (5.7)", |o, r| execute(o, r, &id, &[&[0, 1]], &p0));
    r.step("Q becomes MERGED (5.7 step 8)", |o, r| execute(o, r, &id, &[&[0, 1]], &p0));
    r.step("Z, whose mergedFrom names 8 principals", |o, r| approve(o, r, &id, &["Z"], None));
    r.step("EXECUTE reading Z on the meter with maxWork 135,575", |o, r| execute(o, r, &id, &[&[3]], &p0));
    r.step("the same with maxWork 135,576", |o, r| execute(o, r, &id, &[&[3]], &p0));
    // Z MERGING: its REP counts through the principal it merges into, so
    // its read sums nothing, and check 4 adds nothing for its 8 entries.
    let zk = keys::principal(&pid_of("Z"));
    let z = typed::get::<typed::Principal, _>(&r.s, &zk).unwrap();
    let mut o = Overlay::new(&r.s);
    let merging = typed::Principal { status: typed::Principal::MERGING, merged_into: pid_of("P"), ..z };
    typed::put(&mut o, &zk, &merging).unwrap();
    r.meter.set(Box::leak(Box::new(Meter::unlimited())));
    let got = execute(&mut o, &r, &id, &[&[3]], &p0);
    assert_eq!(got.map_err(refused), Err(json!({"refused": "0x220D", "detail": 0})));
    // 15,000, the account's 298-byte policy read at the policyHash check
    // (3,576), then the one REP read.
    assert_eq!(r.meter.get().op_work(), 15_000 + 3_576 + 3_000, "the read alone");
    r.step("EXECUTE reading P and S", |o, r| execute(o, r, &id, &[&[0, 2]], &p0));
    assert_eq!(r.at, r.log.len());
    assert_eq!(typed::get::<Proposal, _>(&r.s, &keys::proposal(&id)).unwrap().status, Proposal::EXECUTED);
}

#[test]
fn the_fallback_log() {
    // ANY [REP_COUNT, ALL [MEMBER 0, AFTER t]]: with no read the day's
    // scan holds nothing up; a transfer to a HELD principal credits it,
    // to a MERGING or MERGED one fails 0x100F.
    let v = vectors();
    let sc = &v["1"]["shared"]["proposal"]["fallback"];
    let mut r = Run::new(sc, network(&v), &sc["log"], lone_leaves(&[(wallet("A").address(), 10)]));
    let sid = account("S8");
    assert_eq!(sid, b32(&sc["account"]));
    let t = NOW + 7 * DAY;
    assert_eq!(sc["afterMs"].as_u64(), Some(t));
    let p0 = r.params.clone();
    let mut pids = BTreeMap::new();
    for (x, what) in [("H", "HELD"), ("G", "MERGING"), ("X", "MERGED")] {
        let tx = keccak256(format!("P61 fallback transfer to {x}").as_bytes());
        let id = ids::object_id(&tx, 0, ids::kind::PROPOSAL);
        assert_eq!(id, b32(&sc["proposals"][x]));
        let b = ProposalCreate {
            account: sid,
            expires_at: NOW + 14 * DAY,
            op_type: 0x0901,
            action: BalanceTransfer {
                asset_id: ids::asset_fake6529(),
                amount: 5 * 10u128.pow(18),
                recipient_kind: 1,
                recipient: pid_of(x),
                memo: ZERO32,
            },
        };
        let name = format!("PROPOSAL_CREATE by member A of a transfer to principal {x}, which is {what}");
        r.step(&name, |o, r| create(o, r, "A", tx, &b, &p0));
        r.step("APPROVE by member A", |o, r| approve(o, r, &id, &["A"], None));
        pids.insert(x, id);
    }
    let h = pids["H"];
    r.step("EXECUTE of the transfer to H a millisecond before t", |o, r| execute(o, r, &h, &[], &p0));
    r.step("the same reading A for REP_COUNT", |o, r| execute(o, r, &h, &[&[0]], &p0));
    r.step("EXECUTE at t with no read", |o, r| execute(o, r, &h, &[], &p0));
    r.step("EXECUTE at t of the transfer to G", |o, r| execute(o, r, &pids["G"], &[], &p0));
    r.step("EXECUTE at t of the transfer to X", |o, r| execute(o, r, &pids["X"], &[], &p0));
    assert_eq!(r.at, r.log.len());
    let bal =
        typed::get::<Balance, _>(&r.s, &keys::balance(HolderKind::Principal, &pid_of("H"), &ids::asset_fake6529()));
    assert_eq!(bal.unwrap().amount, 5 * 10u128.pow(18), "H, HELD, credited");
}

#[test]
fn the_action_log() {
    // The action's own paths (5.5, 1.10): a credit that pends adds 5,000;
    // 0x2906 and 0x2902 carry no detail and leave the proposal OPEN; and
    // a pending action that passes maxWork at its writes.
    let v = vectors();
    let sc = &v["1"]["shared"]["proposal"]["action"];
    let leaves = lone_leaves(&[(wallet("A").address(), 10), (wallet("H").address(), 40)]);
    let mut r = Run::new(sc, network(&v), &sc["log"], leaves);
    let sid = account("S9");
    assert_eq!(sid, b32(&sc["account"]));
    // draft B: principal H, bound to wallet H, is HELD.
    let h = pid_of("H");
    assert_eq!(h, b32(&sc["heldApprover"]));
    assert_eq!(typed::get::<typed::Principal, _>(&r.s, &keys::principal(&h)).unwrap().status, typed::Principal::HELD);
    let p0 = r.params.clone();
    let tight =
        Params { rules: chain_tx::rules::Rules { max_pending_per_recipient: 1, ..p0.rules.clone() }, ..p0.clone() };
    let mut pids = BTreeMap::new();
    for (x, to, amount) in [
        ("pends", "U1", 5 * 10u128.pow(18)),
        ("small", "U2", 10u128.pow(18) - 1),
        ("bound", "U1", 5 * 10u128.pow(18)),
        ("meter", "U3", 5 * 10u128.pow(18)),
    ] {
        let tx = keccak256(format!("P61 action proposal {x}").as_bytes());
        let id = ids::object_id(&tx, 0, ids::kind::PROPOSAL);
        assert_eq!(id, b32(&sc["proposals"][x]));
        let b = body(sid, NOW + 14 * DAY, &r.a(to), amount);
        r.step("PROPOSAL_CREATE by member A", |o, r| create(o, r, "A", tx, &b, &p0));
        r.step("APPROVE by member A", |o, r| approve(o, r, &id, &["A"], None));
        pids.insert(x, id);
    }
    // HELD bars H's own transactions; an approval is none, so H's wallet
    // counts as any bound wallet's, with H's cluster and its 40 TDH.
    r.step("APPROVE of the transfer to U1 by H's wallet", |o, r| approve(o, r, &pids["pends"], &["H"], None));
    let ap = typed::get::<Proposal, _>(&r.s, &keys::proposal(&pids["pends"])).unwrap();
    assert_eq!(ap.approvals, 2, "H's approval counted");
    r.step("EXECUTE of the transfer to U1: the credit pends", |o, r| execute(o, r, &pids["pends"], &[], &p0));
    r.step("EXECUTE of the transfer to U2, below minPendingAmount", |o, r| execute(o, r, &pids["small"], &[], &p0));
    r.step("EXECUTE of the second transfer to U1", |o, r| execute(o, r, &pids["bound"], &[], &tight));
    r.step("EXECUTE of the transfer to U3 on the meter with maxWork 153,757", |o, r| {
        execute(o, r, &pids["meter"], &[], &p0)
    });
    for x in ["small", "bound", "meter"] {
        assert_eq!(typed::get::<Proposal, _>(&r.s, &keys::proposal(&pids[x])).unwrap().status, Proposal::OPEN, "{x}");
    }
    // draft B: at the end of the pending credit's expiry day the queue
    // runs the four PROPOSAL_ENDs and their purges, then PENDING_EXPIRE,
    // which returns the 5 $fake6529 to S9.
    let e = r.log[r.at].clone();
    let want: Vec<Json> =
        e["result"]["ran"].as_array().unwrap().iter().map(|x| json!([x["bucket"], x["seq"], x["kind"]])).collect();
    let want_ru = e["result"]["ru"].clone();
    // 5 x 10^19 passes 2^64: read from the vectors' text with every long
    // integer a string (`common::exact`), so it compares exactly, with
    // serde_json's arbitrary_precision on or off.
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let exact: Json = serde_json::from_str(&common::exact(&std::fs::read_to_string(&path).unwrap())).unwrap();
    let want_balance =
        common::int(&exact["1"]["shared"]["proposal"]["action"]["log"][r.at + 1]["result"]["accountBalance"]);
    r.step("the queue at the end of the pending credit's expiry day", |o, r| {
        let env = chain_exec::Env {
            block: r.block,
            params: &Params::with_later_ops(),
            tdh: &chain_exec::tdh::HeldLists::new(),
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
        };
        let mut kinds = Vec::new();
        let mut peek = Overlay::new(&*o);
        let due = |peek: &mut Overlay<'_, dyn StateWrite>| {
            chain_state::queue::next_due(peek, chain_state::queue::EXPIRY, r.block.time_ms)
                .map_err(|e| Fail::Stop(e.into()))
        };
        while let Some((b, sq, it)) = due(&mut peek)? {
            kinds.push(json!([b, sq, format!("0x{:04X}", it.kind)]));
            chain_state::queue::take(&mut peek, chain_state::queue::EXPIRY, b, sq).map_err(|e| Fail::Stop(e.into()))?;
            items::run_item_at(&mut peek, &it, &env).map_err(Fail::Stop)?;
        }
        drop(peek);
        let run = items::run_queue(o, &env, 1_024, 250_000).map_err(Fail::Stop)?;
        let ran: Vec<Json> = run.ran.iter().map(|(b, s)| json!([b, s])).collect();
        assert_eq!(ran, kinds.iter().map(|k| json!([k[0], k[1]])).collect::<Vec<_>>());
        assert_eq!(kinds, want);
        assert_eq!(json!(run.work), want_ru);
        let balance = chain_exec::money::balance(&*o, HolderKind::Principal, &sid, &chain_tx::ids::asset_fake6529())
            .map_err(Fail::Stop)?;
        assert_eq!(balance, want_balance);
        Ok(Json::Null)
    });
    assert_eq!(r.at, r.log.len());
}

#[test]
fn the_tdh_sum_log() {
    // draft B (1.12): TDH_SUM's evaluation, a TDH_SHARE whose cap rounds
    // to 0, and a DELAY of 0 hours, over a TDH day of 9,000. MONEY is ANY
    // [ALL [TDH_SUM (5,000, each approver up to 3,000, floor 100), DELAY
    // 0], TDH_SHARE (1 bp, capBps 1, floor 0)]: TDH_SHARE's cap is
    // floor(9,000 x 1 / 10,000) = 0, so each approver adds 0 to its sum and
    // one to its count, and it never holds; DELAY 0 holds from the block
    // that sets queuedMs.
    let v = vectors();
    let sc = &v["1"]["shared"]["proposal"]["tdhSum"];
    let leaves: Vec<TdhLeaf> = sc["dayList"]["leaves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| TdhLeaf {
            wallet: bytes(&l["wallet"]).try_into().unwrap(),
            cid: b32(&l["cid"]),
            identity_tdh: l["identityTDH"].as_u64().unwrap(),
            wallet_tdh: l["walletTDH"].as_u64().unwrap(),
            wallet_count: l["walletCount"].as_u64().unwrap() as u8,
        })
        .collect();
    assert_eq!(leaves.iter().map(|l| l.wallet_tdh).sum::<u64>(), sc["dayList"]["totalTDH"].as_u64().unwrap());
    let mut r = Run::new(sc, network(&v), &sc["log"], leaves);
    let sid = account("S8");
    assert_eq!(sid, b32(&sc["account"]));
    let b = body(sid, NOW + 14 * DAY, &r.a("D"), 5 * 10u128.pow(18));
    let tx = keccak256(b"P61 PROPOSAL_CREATE of S8");
    let id = ids::object_id(&tx, 0, ids::kind::PROPOSAL);
    assert_eq!(id, b32(&sc["proposalId"]));
    let p0 = r.params.clone();
    r.step("PROPOSAL_CREATE by member A's wallet, 14 days", |o, r| create(o, r, "A", tx, &b, &p0));
    r.step("APPROVE by t1 (3,000 TDH)", |o, r| approve(o, r, &id, &["t1"], None));
    r.step("APPROVE by t3 (50 TDH)", |o, r| approve(o, r, &id, &["t3"], None));
    r.step("EXECUTE: TDH_SUM has 3,000 of 5,000", |o, r| execute(o, r, &id, &[], &p0));
    r.step("APPROVE by t2 (4,000 TDH, capped at 3,000)", |o, r| approve(o, r, &id, &["t2"], None));
    r.step("EXECUTE: TDH_SUM holds, and the rule holds but for DELAY", |o, r| execute(o, r, &id, &[], &p0));
    let queued = r.block;
    r.step("EXECUTE again in the same block", |o, r| execute(o, r, &id, &[], &p0));
    assert_eq!(r.block, queued, "two transactions of one block");
    assert_eq!(r.at, r.log.len());
    let p = typed::get::<Proposal, _>(&r.s, &keys::proposal(&id)).unwrap();
    assert_eq!((p.status, p.queued_ms), (Proposal::EXECUTED, queued.time_ms));
    let sums: Vec<(u128, u32)> = p.sums.iter().map(|x| (x.sum, x.count)).collect();
    assert_eq!(sums, vec![(6_000, 2), (0, 3)]);
}
