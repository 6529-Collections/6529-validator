//! `vectors-sponsor.json` (P61 1.34, "Fee sponsors", the reference's
//! `vectors_sponsor.py` from `sponsor.py`;
//! the fixture manifest) replayed through this crate, rule version 11's five
//! logs and rule version 12's `sponsorWalletRules`:
//! - FEE_SPONSOR_SET and FEE_SPONSOR_REVOKE through step 1's decoding (a
//!   set out of order), step 5's header rules (a session key's 0x020D),
//!   step 6 and their handlers; SPONSOR_END through the queue's item run;
//! - each fee step's transaction as signed bytes through
//!   `tx::admit_signed_at` (steps 1 to 8: chain-tx's step 5, the sponsor's
//!   approval at step 8, the signer checks) and `tx::execute_charged_with`
//!   (steps 9 and 10 as a block runs them: sponsor resolution, fee
//!   coverage, the work bound, the envelope's writes, the reservations and
//!   the charge), with the model's abstract operation in place of the
//!   operation's: its handler, and its admission opWork and worst new
//!   state in the work bound. Step 8's verifier reads each signer's address
//!   from its signature, since the model names signers, not keys.
//!
//! A log's rules name its rule version (11 when none); from rule version
//! 12, by the log's rules or a later "rules" step, the replay's rule set
//! refuses a mode-2 sponsor with rules (`Rules::with_mode2_no_rules`), and
//! the AccountPolicy records a log starts with are written as their bytes
//! stand, each at its address word (`accountPolicies`), whether or not they
//! decode. A fee step that gives step 9's work bound has it checked as the
//! chain's own: admitted at that maxWork, 0x1009 naming maxWork one below;
//! one that gives `sponsorWork` has its bound and charged figures checked.
//!
//! What the model leaves to the chain, the replay gives it: the imports
//! done; each wallet that signs for an identity bound to it, and a shared
//! account's policy naming the wallets that sign for it; a session key's
//! record and grant; each signer's nonce. The model prices a
//! transaction of its step's `len` bytes, so that is the admitted size, and
//! it prices no Nonce record and no entry-0 Receivable, so the replay
//! writes each before its signer's first transaction: the envelope's new
//! state is then the sponsor's alone, as the model counts it. The model's
//! handler costs its step's `ru` in all, its writes included, and moves
//! money from the signing wallet only.
//!
//! After each step: the balances of kinds 1, 2 and 5, FEE_POOL, the tips'
//! FeeAccrual, every balance of the currency summed against its Asset's
//! issued less burned, the allowances, the SponsorUse records, the FEE
//! budgets, the sponsors' Receivables and the burned totals. The file's
//! EIP-712 types and its SponsorApproval digest are checked against
//! chain-tx's schema. The model keeps no state tree, so no root is compared.

use std::collections::{BTreeMap, BTreeSet};

use chain_state::keys::{self, HolderKind};
use chain_state::queue::Item;
use chain_state::records;
use chain_state::state::{StateScan, StateWrite};
use chain_state::{Overlay, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{check_header, Admitted, SignedTx};
use chain_tx::hash::{address_word, word_address, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_JOINER, ROLE_SIGNER, ROLE_SPONSOR};
use chain_tx::ops::{
    code, AwardClaim, BalanceTransfer, IdentityCreate, IdentityJoin, Op, PendingClaim, ProfileReplace, RatingSet,
    GRANTEE_KEY, MATTER_NIC, RECIPIENT_ADDRESS, TARGET_PRINCIPAL,
};
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::sig::{Ed25519Batch, SigError, Verifier};
use chain_tx::sponsor::{FeeSponsorRevoke, FeeSponsorSet};
use chain_tx::wave_ops::Member;
use serde_json::Value;

use crate::error::Fail;
use crate::fees::{self, BlockFees, FeeRules, FeeStep, Sponsor};
use crate::handlers::testkit::{NO_ORDINAL, NO_TDH};
use crate::handlers::Cx;
use crate::meter::Meter;
use crate::money;
use crate::nonce;
use crate::params::{Block, Env, Params};
use crate::signer::Signer;
use crate::typed::{
    self, AccountPolicy, AddressBinding, Asset, Balance, BoundAt, Capability, GrantBudget, IdentityImport, Principal,
    SessionKey, SponsorAllowance, SponsorUse, WavesImport,
};
use crate::TxOutcome;

/// The transfer recipient the model's handler pays: `vectors_sponsor.X`.
const X: [u8; 20] = [0x77; 20];

/// The wallet an IDENTITY_JOIN here joins, which signs its JOINER entry.
const JOINER: [u8; 20] = [3; 20];

fn file() -> Value {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-sponsor.json", env!("CARGO_MANIFEST_DIR"));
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
    // Rule version 7's rule set and price table, which the fee sponsors'
    // row keeps; both modes.
    let mut x = chain_tx::sponsor::opened(Rules::row7_preview([0; 32]), true);
    x.currency_asset = b32(&r["currencyAsset"]);
    x.max_sponsor_ms = n(&r["maxSponsorMs"]) as u64;
    x.sponsor_fail_strikes = n(&r["sponsorFailStrikes"]) as u8;
    at_rule_version(x, r.get("ruleVersion").map_or(11, n) as u32)
}

/// `r` at rule version `v` of the fee sponsors' vectors: 11's as it is;
/// from 12, refusing a mode-2 sponsor with rules (P61 1.34, the network
/// draft A).
fn at_rule_version(r: Rules, v: u32) -> Rules {
    match v {
        11 => r,
        12 => r.with_mode2_no_rules(),
        v => panic!("rule version {v}: not in the fee sponsors' vectors"),
    }
}

/// The replay's step 8: a secp256k1 signature here carries its signer's
/// address in `r`'s last 20 bytes, and recovering it reads them back.
struct ByAddress;

impl Verifier for ByAddress {
    fn recover_secp256k1(&self, _: &B32, sig: &[u8; 65]) -> Result<[u8; 20], SigError> {
        Ok(sig[12..32].try_into().unwrap())
    }

    fn verify_ed25519(&self, _: &[u8; 32], _: &[u8], _: &[u8; 64]) -> Result<(), SigError> {
        Err(SigError::Invalid)
    }

    fn verify_ed25519_batch(&self, _: &Ed25519Batch) -> bool {
        false
    }
}

/// A signature that `ByAddress` recovers as `a`: r holds the address, s is
/// 1, and v is 27, or 29 when it is not to be canonical (0x0202).
fn signature_of(a: &[u8; 20], canonical: bool) -> Vec<u8> {
    [&[0u8; 12][..], a, &[0; 31], &[1], &[if canonical { 27 } else { 29 }]].concat()
}

/// The principals a step lists; a record already written keeps its count
/// of wallets.
fn put_principals(s: &mut State, v: &Value) {
    for p in v["principals"].as_array().into_iter().flatten() {
        let k = keys::principal(&b32(&p["id"]));
        let existing = records::exists(&*s, &k).unwrap();
        let wallets = if existing { typed::get::<Principal, _>(&*s, &k).unwrap().wallets } else { 1 };
        let pr = Principal {
            kind: n(&p["kind"]) as u8,
            status: n(&p["status"]) as u8,
            anchor: a20(&p["anchor"]),
            wallets,
            ..Principal::default()
        };
        typed::put(s, &k, &pr).unwrap();
    }
}

fn put_grants(s: &mut State, v: &Value, cur: &B32) {
    for g in v["grants"].as_array().into_iter().flatten() {
        let budget = GrantBudget { kind: 4, asset_id: *cur, limit: n(&g["limit"]), spent: n(&g["spent"]) };
        let cap = Capability { budgets: vec![budget], ..Capability::default() };
        typed::put(s, &keys::capability(&b32(&g["id"])), &cap).unwrap();
    }
}

/// Every Balance of holder kind 1, 2 or 5 replaced by `v`'s list: the
/// state a "set" step gives. The currency's Asset then counts as issued
/// what the balances and the burned total hold, so the sum's check holds
/// across it.
fn put_balances(s: &mut State, v: &Value, cur: &B32) {
    for (k, _) in s.range(&keys::family::BALANCE.to_be_bytes(), None, usize::MAX).unwrap() {
        if matches!(k[2], 1 | 2 | 5) {
            records::remove(s, &k).unwrap();
        }
    }
    for b in v["balances"].as_array().unwrap() {
        let kind = HolderKind::from_u8(n(&b["holderKind"]) as u8).unwrap();
        money::credit(s, kind, &b32(&b["holder"]), &b32(&b["asset"]), n(&b["amount"])).unwrap();
    }
    let mut asset = typed::get::<Asset, _>(&*s, &keys::asset(cur)).unwrap();
    asset.issued = held(s, cur) + asset.burned;
    typed::put(s, &keys::asset(cur), &asset).unwrap();
}

/// Every balance of `asset`, of any holder kind.
fn held(s: &State, asset: &B32) -> u128 {
    s.range(&keys::family::BALANCE.to_be_bytes(), None, usize::MAX)
        .unwrap()
        .iter()
        .filter(|(k, _)| k[35..67] == asset[..])
        .map(|(k, _)| typed::get::<Balance, _>(s, k).unwrap().amount)
        .sum()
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
    put_principals(&mut s, p);
    put_grants(&mut s, p, cur);
    // AccountPolicy records as their bytes stand, at each address word,
    // whether or not they decode: only whether one exists is read.
    for a in p["accountPolicies"].as_array().into_iter().flatten() {
        s.set(&keys::account_policy(&b32(&a["address"])), bytes(&a["value"])).unwrap();
    }
    ready(&mut s, log);
    s
}

/// What the model leaves to the chain for its transactions (the module's
/// doc): the imports done; the wallets that sign for an identity bound to
/// it, or for a shared account named by its policy, whose MONEY rule one
/// of them meets; each session key's record and its grant's terms.
fn ready(s: &mut State, log: &Value) {
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(s, &keys::identity_import(), &done).unwrap();
    let waves = WavesImport { file_hash: [2; 32], count: 4, next: 4, start_ms: 0, done_height: 3 };
    typed::put(s, &keys::waves_import(), &waves).unwrap();
    let mut signs: BTreeMap<B32, Vec<[u8; 20]>> = BTreeMap::new();
    let mut grants: BTreeMap<B32, (B32, B32, Vec<u16>)> = BTreeMap::new();
    let cur = rules_of(log).currency_asset;
    for step in log["steps"].as_array().unwrap().iter().filter(|x| x["kind"] == "fee") {
        let t = &step["tx"];
        let (p, key_id, auth) = (b32(&t["principal"]), b32(&t["keyId"]), b32(&t["authRef"]));
        let Some(w) = word_address(&key_id) else { continue };
        if p == ZERO32 {
            continue;
        }
        if auth == ZERO32 {
            let ws = signs.entry(p).or_default();
            if !ws.contains(&w) {
                ws.push(w);
            }
        } else {
            let op = op_of(n(&t["opType"]) as u16, &t["handler"], &cur).code();
            let g = grants.entry(auth).or_insert((p, key_id, vec![]));
            if !g.2.contains(&op) {
                g.2.push(op);
            }
        }
    }
    for (p, ws) in &signs {
        let k = keys::principal(p);
        let mut pr = typed::get::<Principal, _>(&*s, &k).unwrap();
        if pr.kind == Principal::SHARED {
            let members = ws.iter().map(|w| PolicyMember { kind: MEMBER_WALLET, id: address_word(w) }).collect();
            let money_rule = PolicyNode { class: class::MONEY, op: node::MEMBER, inputs: vec![], arg: vec![0] };
            let policy = Policy { version: 1, members, nodes: vec![money_rule] };
            typed::put(s, &keys::account_policy(p), &AccountPolicy { policy, pending: None, seq: 0 }).unwrap();
            continue;
        }
        for (i, w) in ws.iter().enumerate() {
            let bd = AddressBinding { principal_id: *p, via: 7, index: i as u8, ..Default::default() };
            typed::put(s, &keys::address_binding(w), &bd).unwrap();
            typed::put(s, &keys::bound_at(p, i as u8), &BoundAt { address: *w }).unwrap();
        }
        pr.wallets = ws.len() as u8;
        typed::put(s, &k, &pr).unwrap();
    }
    for (g, (p, key_id, ops)) in grants {
        let k = keys::capability(&g);
        let cap = typed::get::<Capability, _>(&*s, &k).unwrap();
        let cap = Capability {
            grantor: p,
            grantee_kind: GRANTEE_KEY,
            grantee: key_id,
            ops,
            status: Capability::ACTIVE,
            not_before: 0,
            expires_at: u64::MAX,
            ..cap
        };
        typed::put(s, &k, &cap).unwrap();
        let sk = SessionKey { key_type: 1, grant_id: g, status: SessionKey::ACTIVE, ..SessionKey::default() };
        typed::put(s, &keys::session_key(&p, &key_id), &sk).unwrap();
    }
}

fn set_body(b: &Value) -> FeeSponsorSet {
    FeeSponsorSet {
        beneficiaries: b["beneficiaries"]
            .as_array()
            .unwrap()
            .iter()
            // A body's member is {kind, value}; a record's, the model's
            // pair [kind, value].
            .map(|m| match m.as_array() {
                Some(pair) => Member { kind: n(&pair[0]) as u8, value: b32(&pair[1]) },
                None => Member { kind: n(&m["kind"]) as u8, value: b32(&m["value"]) },
            })
            .collect(),
        ops: b["ops"].as_array().unwrap().iter().map(|c| n(c) as u16).collect(),
        per_action_cap: n(&b["perActionCap"]),
        per_beneficiary_cap: n(&b["perBeneficiaryCap"]),
        total_cap: n(&b["totalCap"]),
        per_beneficiary_day_cap: n(&b["perBeneficiaryDayCap"]),
        per_beneficiary_day_fail_cap: n(&b["perBeneficiaryDayFailCap"]),
        flags: n(&b["flags"]) as u8,
        expires_at: n(&b["expiresAt"]) as u64,
    }
}

fn block_of(step: &Value) -> Block {
    Block { height: n(&step["block"]["height"]) as u64, time_ms: n(&step["block"]["timeMs"]) as u64 }
}

/// FEE_SPONSOR_SET or FEE_SPONSOR_REVOKE: (code, detail, opWork), opWork
/// `None` for a refusal at step 1, 5 or 6; the handler on a copy kept only
/// when it succeeds.
fn run_op(s: &mut State, step: &Value, params: &Params, at: &str) -> (u16, u32, Option<u64>) {
    let op_type = n(&step["opType"]) as u16;
    let op = match op_type {
        code::FEE_SPONSOR_SET => Op::FeeSponsorSet(Box::new(set_body(&step["body"]))),
        _ => Op::FeeSponsorRevoke(FeeSponsorRevoke { allowance_id: b32(&step["body"]["allowanceId"]) }),
    };
    let a = a20(&step["signer"]["address"]);
    let p = b32(&step["signer"]["principal"]);
    let not_before = n(&step["header"]["notBefore"]) as u64;
    let header = TxHeader {
        rule_version: 1,
        principal: p,
        key_type: 1,
        key_id: address_word(&a),
        auth_ref: b32(&step["signer"]["authRef"]),
        not_before,
        expires_at: not_before + 60_000,
        fee_mode: 3,
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    // Step 1: the body as the wire carries it, its sets in order.
    let wire = SignedTx {
        network_id: [0; 32],
        header,
        op_type,
        op_version: 1,
        body: op.to_value(),
        signatures: vec![SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }],
    };
    // The encoder will not write a set out of order, which is what step 1
    // refuses to read (0x010C, no detail); any body it writes is decoded.
    match wire.encode() {
        Err(e) if e.0 == "set not strictly ascending" => return (codes::UNSORTED_SET, 0, None),
        Err(e) => panic!("{at}: {e:?}"),
        Ok(bytes) => {
            if let Err(r) = SignedTx::decode(&bytes) {
                return (r.code, r.detail, None);
            }
        }
    }
    // Step 5: both are wallet-only, so a session key fails 0x020D.
    if let Err(r) = check_header(&wire, &params.rules) {
        return (r.code, r.detail, None);
    }
    let header = wire.header;
    if let Err(r) = op.check(&header, &params.rules) {
        return (r.code, r.detail, None);
    }
    let signer = if p == ZERO32 { Signer::PreIdentity { address: a } } else { Signer::Wallet { address: a } };
    let block = block_of(step);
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

/// An operation of the step's opType that passes step 6, for the
/// envelope's rules: the model's handler runs in place of its own. 0x0B01
/// (escrow, which this branch doesn't define) stands as IDENTITY_CREATE: an
/// operation that takes principal zero and that no allowance here lists.
/// IDENTITY_JOIN's joining wallet is wallet 3, `JOINER`.
fn op_of(op_type: u16, handler: &Value, cur: &B32) -> Op {
    match op_type {
        code::BALANCE_TRANSFER => Op::BalanceTransfer(BalanceTransfer {
            asset_id: *cur,
            amount: handler.get("send").map_or(1, n),
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: address_word(&handler.get("to").map_or(X, a20)),
            memo: ZERO32,
        }),
        code::RATING_SET => Op::RatingSet(RatingSet {
            matter: MATTER_NIC,
            target_kind: TARGET_PRINCIPAL,
            target: [1; 32],
            category: ZERO32,
            category_name: String::new(),
            value: 1,
            prior_version: 0,
        }),
        code::PROFILE_REPLACE => Op::ProfileReplace(ProfileReplace {
            expected_version: 0,
            doc_cid: [&[1, 0x55, 0x12, 0x20][..], &[7; 32]].concat(),
        }),
        code::PENDING_CLAIM => Op::PendingClaim(PendingClaim { pending_ids: vec![[1; 32]] }),
        code::AWARD_CLAIM => Op::AwardClaim(AwardClaim { amount: 0, max_credits: 1 }),
        code::IDENTITY_JOIN => Op::IdentityJoin(IdentityJoin { wallet: JOINER }),
        code::IDENTITY_CREATE | 0x0B01 => {
            Op::IdentityCreate(IdentityCreate { legacy_id: [0; 16], handle: String::new(), profile_doc_cid: vec![] })
        }
        c => panic!("0x{c:04X}"),
    }
}

/// An admitted transaction's fee: 6.3's terms, ruUsed, the charge, the
/// tip and the holder that paid, (holder kind, holder).
#[derive(Debug, PartialEq, Eq)]
struct Paid {
    worst: u128,
    reserve: u128,
    ru_used: u64,
    charge: u128,
    tip: u128,
    by: (u8, B32),
}

/// What a fee step's transaction gave: its code and detail, and for an
/// admitted one its fee.
struct FeeOut {
    code: u16,
    detail: u32,
    paid: Option<Paid>,
}

fn refused(r: Reject) -> FeeOut {
    FeeOut { code: r.code, detail: r.detail, paid: None }
}

/// Before an admitted transaction runs, what the model does not price: a
/// wallet's entry-0 Receivable and an IDENTITY_JOIN's joining wallet's,
/// each written when absent and kept, to leave it out of the comparison.
/// (The Nonce record is `run_fee`'s, before the header.)
fn seed(s: &mut State, a: &Admitted, seeded: &mut BTreeSet<[u8; 20]>) {
    let h = &a.tx.header;
    let mut proven = Vec::new();
    if h.key_type == 1 && h.auth_ref == ZERO32 {
        proven.push(word_address(&h.key_id).unwrap());
    }
    if let Op::IdentityJoin(j) = &a.op {
        proven.push(j.wallet);
    }
    for w in proven {
        if !records::exists(&*s, &keys::receivable(&w)).unwrap() {
            records::write(s, &keys::receivable(&w), vec![]).unwrap();
            seeded.insert(w);
        }
    }
}

/// A transaction in fee mode 1, 2 or 3 from its signed bytes to its charge,
/// as a block runs it.
fn run_fee(s: &mut State, step: &Value, rules: &Rules, seeded: &mut BTreeSet<[u8; 20]>, at: &str) -> FeeOut {
    let t = &step["tx"];
    let block = block_of(step);
    let cur = rules.currency_asset;
    let mode = n(&t["feeMode"]) as u8;
    let sponsor_ref = if t["sponsorRef"].is_null() { ZERO32 } else { b32(&t["sponsorRef"]) };
    let (p, key_id) = (b32(&t["principal"]), b32(&t["keyId"]));
    let shared =
        p != ZERO32 && typed::get::<Principal, _>(&*s, &keys::principal(&p)).unwrap().kind == Principal::SHARED;
    let namespace_key = if shared { ZERO32 } else { key_id };
    // The model prices no Nonce record: the signer's namespace has one
    // before its first transaction, which then takes nonce 1 (a record at
    // next 0 is no record, 4.1).
    if !records::exists(&*s, &keys::nonce(&p, &namespace_key, 0)).unwrap() {
        nonce::set_next(s, &p, &namespace_key, 0, 1).unwrap();
    }
    let header = TxHeader {
        rule_version: 1,
        principal: p,
        key_type: n(&t["keyType"]) as u8,
        key_id,
        auth_ref: b32(&t["authRef"]),
        nonce: nonce::expected(&*s, &p, &namespace_key, 0).unwrap(),
        not_before: block.time_ms - 1_000,
        expires_at: block.time_ms + 60_000,
        fee_mode: mode,
        sponsor_ref,
        max_fee: n(&t["maxFee"]),
        max_work: n(&t["maxWork"]) as u64,
        tip_per_ru: n(&t["tipPerRU"]),
        ..TxHeader::default()
    };
    let handler = &t["handler"];
    let op = op_of(n(&t["opType"]) as u16, handler, &cur);
    // Each entry signed by the address the model names: entry 0 by keyId's,
    // the sponsor's by the address its approval recovers to.
    let entry0 = word_address(&key_id).unwrap_or([0x98; 20]);
    let approver = if t["sponsorSigner"].is_null() { [0x97; 20] } else { a20(&t["sponsorSigner"]) };
    let canonical = t["sponsorSigCanonical"].as_bool().unwrap_or(true);
    let signatures: Vec<SigEntry> = t["signatures"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let role = n(&e[0]) as u8;
            let mut sig = match role {
                ROLE_SIGNER => signature_of(&entry0, true),
                ROLE_SPONSOR => signature_of(&approver, canonical),
                ROLE_JOINER => signature_of(&JOINER, true),
                _ => signature_of(&[0x99; 20], true),
            };
            sig.resize(n(&e[2]) as usize, 0);
            SigEntry { role, key_type: n(&e[1]) as u8, sig, proof: vec![] }
        })
        .collect();
    let tx =
        SignedTx { network_id: [0; 32], header, op_type: op.code(), op_version: 1, body: op.to_value(), signatures };
    let raw = tx.encode().unwrap();
    // Steps 1 to 8.
    let (mut a, signers) = match crate::tx::admit_signed_at(&*s, &raw, rules, &block, &ByAddress) {
        Ok(x) => x,
        Err(Fail::Rule(r)) => return refused(r),
        Err(Fail::Stop(e)) => panic!("{at}: stopped at admission: {e:?}"),
    };
    // The model prices a transaction of `len` bytes.
    a.size = n(&t["len"]) as usize;
    seed(s, &a, seeded);
    // Steps 9 and 10, the model's handler in the operation's place: it sends
    // from the signing wallet, or fails as the step says, and costs `ru` in
    // all beyond `sponsorWork`.
    let fee_rules = FeeRules::v1();
    let base_fees = vec![(1, n(&step["block"]["b1"])), (2, n(&step["block"]["b2"]))];
    let fees = BlockFees { fee_rules: &fee_rules, base_fees, ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let fs = FeeStep::new(&fees, signers.fee_allowance, rules);
    let params = Params::new(rules.clone());
    let env = Env { block, params: &params, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL };
    let target = n(&handler["ru"]) as u64 + fees::sponsor::work(mode, rules);
    let per_byte = u64::from(rules.state_ru_per_byte);
    let from = a.tx.header.key_id;
    let model_op = (n(&t["admissionOpWork"]) as u64, n(&t["handlerState"]) as u64);
    let out = crate::tx::execute_charged_with(&*s, &env, &a, &signers.cosigners, &fs, 0, model_op, |w, cx| {
        let mut fail = handler.get("fail").map(|c| Reject { code: n(c) as u16, detail: n(&handler["detail"]) as u32 });
        if let (None, Some(amount)) = (fail, handler.get("send").map(n)) {
            if money::balance(&*w, HolderKind::Address, &from, &cur)? < amount {
                fail = Some(Reject::new(codes::INSUFFICIENT_BALANCE));
            } else {
                money::debit(w, HolderKind::Address, &from, &cur, amount)?;
                money::credit_unbound(w, &handler.get("to").map_or(X, a20), &cur, amount, cx.block.height)?;
            }
        }
        let spent = cx.meter.op_work() + cx.meter.handler_bytes() * per_byte;
        cx.meter.add(target.saturating_sub(spent))?;
        match fail {
            Some(r) => Err(Fail::Rule(r)),
            None => Ok(()),
        }
    })
    .unwrap();
    let e = match out {
        TxOutcome::Inadmissible(r) => return refused(r),
        TxOutcome::Executed(e) => e,
    };
    s.apply(&e.diff).unwrap();
    let terms = fs.terms().unwrap();
    let c = e.fee.unwrap();
    assert_eq!(c.ru_used, e.ru_used, "{at}: the charge's ruUsed");
    // Who paid, as `pay` recorded it (`sponsor_paid`); where no sponsor
    // did, the second payer.
    let paid_by = match (fs.sponsor_paid(), fs.sponsor().unwrap()) {
        (Some(Sponsor::Address(sp)), _) => (2, address_word(&sp)),
        (Some(Sponsor::Allowance { id, .. }), _) => (5, id),
        (None, Sponsor::Allowance { second: Some((k, h)), .. }) if e.code != 0 => (k as u8, h),
        (None, sp) => panic!("{at}: no payer recorded for {sp:?}"),
    };
    let (worst, reserve) = (terms.worst(), terms.reserve());
    let paid = Paid { worst, reserve, ru_used: e.ru_used, charge: c.charge, tip: c.tip, by: paid_by };
    FeeOut { code: e.code, detail: e.detail, paid: Some(paid) }
}

/// A SPONSOR_END step: its price, and the item run at its block.
fn run_item(s: &mut State, step: &Value, params: &Params) -> u64 {
    let it = Item {
        kind: chain_state::queue::SPONSOR_END,
        due_time: n(&step["dueTime"]) as u64,
        object_ref: b32(&step["allowanceId"]),
        data: vec![],
    };
    let env = Env { block: block_of(step), params, tdh: &NO_TDH, entry_ordinal: &NO_ORDINAL };
    let mut o = Overlay::new(&*s);
    crate::items::run_item_at(&mut o, &it, &env).unwrap();
    let d = o.into_diff();
    s.apply(&d).unwrap();
    crate::items::item_cost_at(&it, &crate::prices::Prices::of(&params.rules).items())
}

/// The state after a step, as the module's doc lists it, in the currency
/// `cur` the log began with.
fn check_after(s: &State, after: &Value, cur: &B32, seeded: &BTreeSet<[u8; 20]>, at: &str) {
    let mut want: Vec<(u8, B32, B32, u128)> = after["balances"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| (n(&b["holderKind"]) as u8, b32(&b["holder"]), b32(&b["asset"]), n(&b["amount"])))
        .collect();
    want.sort();
    let all = s.range(&keys::family::BALANCE.to_be_bytes(), None, usize::MAX).unwrap();
    let amount = |k: &[u8]| typed::get::<Balance, _>(s, k).unwrap().amount;
    let mut got: Vec<(u8, B32, B32, u128)> = all
        .iter()
        .filter(|(k, _)| matches!(k[2], 1 | 2 | 5))
        .map(|(k, _)| (k[2], k[3..35].try_into().unwrap(), k[35..67].try_into().unwrap(), amount(k)))
        .collect();
    got.sort();
    assert_eq!(got, want, "{at}: balances");
    // FEE_POOL's and the tips' FeeAccrual, in any asset, as the model adds
    // them up.
    let sum_of = |kind: HolderKind, holder: Option<B32>| -> u128 {
        all.iter()
            .filter(|(k, _)| k[2] == kind as u8 && holder.is_none_or(|h| k[3..35] == h[..]))
            .map(|(k, _)| amount(k))
            .sum()
    };
    assert_eq!(sum_of(HolderKind::System, Some(fees::fee_pool())), n(&after["feePool"]), "{at}: FEE_POOL");
    assert_eq!(sum_of(HolderKind::FeeAccrual, None), n(&after["tips"]), "{at}: the tips");
    // Every balance of the currency, of any holder kind, is what was issued
    // less what was burned.
    let asset = typed::get::<Asset, _>(s, &keys::asset(cur)).unwrap();
    assert_eq!(held(s, cur) + asset.burned, asset.issued, "{at}: the sum of balances");
    let want_al = after["allowances"].as_array().unwrap();
    let count = s.range(&keys::family::SPONSOR_ALLOWANCE.to_be_bytes(), None, usize::MAX).unwrap().len();
    assert_eq!(count, want_al.len(), "{at}: allowances");
    for w in want_al {
        let al = typed::get::<SponsorAllowance, _>(s, &keys::sponsor_allowance(&b32(&w["id"]))).unwrap();
        let body = set_body(w);
        assert_eq!(
            (al.sponsor, al.asset_id, al.beneficiaries, al.ops, al.flags, al.expires_at),
            (a20(&w["sponsor"]), b32(&w["assetId"]), body.beneficiaries, body.ops, body.flags, body.expires_at),
            "{at}: allowance"
        );
    }
    let want_uses = after["uses"].as_array().unwrap();
    let uses = s.range(&keys::family::SPONSOR_USE.to_be_bytes(), None, usize::MAX).unwrap().len();
    assert_eq!(uses, want_uses.len(), "{at}: SponsorUse records");
    for w in want_uses {
        let k = keys::sponsor_use(&b32(&w["allowanceId"]), n(&w["slot"]) as u8);
        let u = typed::get::<SponsorUse, _>(s, &k).unwrap();
        let want = SponsorUse {
            spent: n(&w["spent"]),
            day: n(&w["day"]) as u32,
            day_spent: n(&w["daySpent"]),
            day_failures: n(&w["dayFailures"]) as u8,
            day_fail_spent: n(&w["dayFailSpent"]),
        };
        assert_eq!(u, want, "{at}: SponsorUse");
    }
    for g in after["grants"].as_array().unwrap() {
        let cap = typed::get::<Capability, _>(s, &keys::capability(&b32(&g["id"]))).unwrap();
        assert_eq!(cap.budgets[0].spent, n(&g["spent"]), "{at}: FEE budget");
    }
    // The sponsors' Receivables: those the envelope wrote, the replay's own
    // for entry 0 left out.
    let mut proven: Vec<B32> = s
        .range(&keys::family::RECEIVABLE.to_be_bytes(), None, usize::MAX)
        .unwrap()
        .iter()
        .map(|(k, _)| <[u8; 20]>::try_from(&k[k.len() - 20..]).unwrap())
        .filter(|w| !seeded.contains(w))
        .map(|w| address_word(&w))
        .collect();
    proven.sort();
    let want_proven: Vec<B32> = after["receivable"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(proven, want_proven, "{at}: Receivable");
    for b in after["burned"].as_array().unwrap() {
        let asset = typed::get::<Asset, _>(s, &keys::asset(&b32(&b["asset"]))).unwrap();
        assert_eq!(asset.burned, n(&b["amount"]), "{at}: burned");
    }
}

/// The file's EIP-712 types, rule version 11's bodies in place of P40's,
/// and its SponsorApproval digest, against chain-tx's schema.
fn check_eip712(v: &Value) {
    let reg = chain_tx::schema::registry();
    let bodies = ["FeeSponsorSet", "FeeSponsorSetBody", "FeeSponsorRevoke", "FeeSponsorRevokeBody", "Member"];
    for name in bodies.into_iter().chain(["SponsorApproval"]) {
        let t = &v[name];
        assert_eq!(reg.encode_type(name), t["encodeType"].as_str().unwrap(), "{name}: encodeType");
        assert_eq!(reg.type_hash(name), b32(&t["typeHash"]), "{name}: typeHash");
    }
    let x = &v["approval"];
    let (nid, tx_id, max_fee) = (b32(&x["networkId"]), b32(&x["txId"]), n(&x["maxFee"]));
    assert_eq!(chain_tx::envelope::domain_separator(&nid), b32(&x["domainSeparator"]));
    assert_eq!(chain_tx::sponsor::approval_digest(&nid, &tx_id, max_fee), b32(&x["digest"]));
}

#[test]
fn the_reference_vectors() {
    let v = file();
    check_eip712(&v["eip712"]);
    let prices = &v["prices"];
    let w1 = Rules::row7_preview([0; 32]);
    let p = w1.prices();
    use chain_tx::work::sponsor as price;
    assert_eq!(n(&prices["set"]) as u64, price::SET);
    assert_eq!(n(&prices["revoke"]) as u64, price::REVOKE);
    assert_eq!(n(&prices["read"]) as u64, price::read(p));
    assert_eq!(n(&prices["credit"]) as u64, price::credit(p));
    assert_eq!(n(&prices["sponsorEnd"]) as u64, price::SPONSOR_END);
    assert_eq!(n(&prices["sponsorWork1"]) as u64, price::sponsor_work(1, p));
    assert_eq!(n(&prices["sponsorWork2"]) as u64, price::sponsor_work(2, p));
    assert_eq!(n(&prices["sponsorState1"]) as u64, price::sponsor_state(1));
    assert_eq!(n(&prices["sponsorState2"]) as u64, price::sponsor_state(2));
    let (mut logs, mut steps) = (0, 0);
    for log in v["logs"].as_array().unwrap() {
        let name = log["name"].as_str().unwrap();
        let mut rules = rules_of(log);
        let cur0 = rules.currency_asset;
        let mut s = pre(log, &cur0);
        let mut seeded = BTreeSet::new();
        for (i, step) in log["steps"].as_array().unwrap().iter().enumerate() {
            let at = format!("{name} step {i} ({})", step["label"].as_str().unwrap_or(""));
            let params = Params::new(rules.clone());
            let e = &step["expect"];
            match step["kind"].as_str().unwrap() {
                "op" => {
                    let (code, detail, work) = run_op(&mut s, step, &params, &at);
                    assert_eq!((code, detail), (n(&e["code"]) as u16, n(&e["detail"]) as u32), "{at}");
                    assert_eq!(work, e.get("opWork").map(|w| n(w) as u64), "{at}: opWork");
                    if let Some(adm) = e.get("admissionOpWork") {
                        let op = Op::FeeSponsorSet(Box::new(set_body(&step["body"])));
                        assert_eq!(price::admission(&op, p), Some(n(adm) as u64), "{at}: admission");
                    }
                    check_after(&s, &step["after"], &cur0, &seeded, &at);
                }
                "fee" => {
                    if let Some(bound) = e.get("bound").map(|b| n(b) as u64) {
                        // Step 9's work bound, the chain's own: admitted at
                        // that maxWork, 0x1009 naming maxWork one below.
                        let short = Reject::header(codes::WORK_EXHAUSTED, 14);
                        let fits = (n(&e["code"]) as u16, n(&e["detail"]) as u32);
                        for (max_work, want) in [(bound, fits), (bound - 1, (short.code, short.detail))] {
                            let mut probe = step.clone();
                            probe["tx"]["maxWork"] = Value::from(max_work);
                            let out = run_fee(&mut s.copy_full(), &probe, &rules, &mut seeded.clone(), &at);
                            assert_eq!((out.code, out.detail), want, "{at}: maxWork {max_work}");
                        }
                    }
                    if let Some(w) = e.get("sponsorWork") {
                        let mode = n(&step["tx"]["feeMode"]) as u8;
                        let state = price::sponsor_state(mode) * u64::from(rules.state_ru_per_byte);
                        let got = (fees::sponsor::bound(mode, &rules) - state, fees::sponsor::work(mode, &rules));
                        assert_eq!(got, (n(&w["bound"]) as u64, n(&w["charged"]) as u64), "{at}: sponsorWork");
                    }
                    let out = run_fee(&mut s, step, &rules, &mut seeded, &at);
                    assert_eq!((out.code, out.detail), (n(&e["code"]) as u16, n(&e["detail"]) as u32), "{at}");
                    let want = e.get("charge").map(|c| Paid {
                        worst: n(&e["worst"]),
                        reserve: n(&e["reserve"]),
                        ru_used: n(&e["ruUsed"]) as u64,
                        charge: n(c),
                        tip: n(&e["tip"]),
                        by: (n(&e["paidBy"]["holderKind"]) as u8, b32(&e["paidBy"]["holder"])),
                    });
                    assert_eq!(out.paid, want, "{at}: the fee");
                    check_after(&s, &step["after"], &cur0, &seeded, &at);
                }
                "item" => {
                    let price = run_item(&mut s, step, &params);
                    assert_eq!(price, n(&e["price"]) as u64, "{at}: price");
                    check_after(&s, &step["after"], &cur0, &seeded, &at);
                }
                "set" => {
                    put_principals(&mut s, step);
                    put_balances(&mut s, step, &cur0);
                }
                "rules" => {
                    if let Some(c) = step.get("currencyAsset") {
                        rules.currency_asset = b32(c);
                    }
                    if let Some(v) = step.get("ruleVersion") {
                        rules = at_rule_version(rules, n(v) as u32);
                    }
                }
                k => panic!("{at}: step kind {k}"),
            }
            steps += 1;
        }
        logs += 1;
    }
    assert_eq!((logs, steps), (6, 124));
}
