//! Replays the Lean multisig model's vectors (a copy of the Lean lane's
//! `vectors/sm/ledger/multisig.json`, format `6529-ledger-vectors/1`, 207
//! cases, from the Lean models' draft A) through
//! this crate: shared accounts and an identity's policy in direct mode
//! (CHAIN-SPEC 1.9), SHARED_CREATE, POLICY_SET, RECOVERY_START,
//! POLICY_CANCEL, NONCE_SKIP, BALANCE_TRANSFER, PAYOUT_SET and an operation
//! of no policy class, tips and the daily fee allowance, and 5.7's
//! unbindings and merges as system ops. The copies live in this crate's
//! `vectors/lean/`, not in the repository's `vectors/sm/`, which holds only
//! what this tree's Lean models write (CI regenerates it and compares).
//! Once the Lean lane's ledger models land here, these tests read
//! `vectors/sm/ledger/` and the copies go.
//!
//! - Each transaction goes through `tx::admit_signed_at` (steps 1-8,
//!   chain-tx's signer checks with the tip rule and the allowance's flag)
//!   and `tx::execute_signed` (steps 9 and 10), or `tx::execute_charged`
//!   when the model gives the fee step's `charge`. The vectors carry the
//!   signers' addresses, not signatures, so each signature carries its
//!   signer's address and the replay's verifier recovers it from there.
//! - A `stub` body, an operation of no policy class whose handler
//!   succeeds, is PROFILE_REPLACE at the principal's profile version.
//! - The model names each new account (`newPrincipalId`); the chain
//!   derives it from the transaction's ID. The replay maps one to the
//!   other.
//! - The model keeps no Balance records: every principal holds enough
//!   $fake6529. Its bindings are bound here as 5.7 binds a wallet.
//! - System ops: KEY_END unbinds a wallet (`bindings::unbind`), and MERGE
//!   runs 5.7's merge of `from` into `into` to its end, the `wallets` it
//!   moves being `from`'s bound wallets.
//! - Compared after the ops, each whole: the receipts (the detail where
//!   the model gives one, and the fee charged), `Principal` (kind and
//!   status), `AccountPolicy` (a due change stays pending until the
//!   record's next write, on both sides), `FeeSpend`, `Receivable`,
//!   `AddressBinding` and `Nonce`.
//!
//! Known differences, where this crate follows CHAIN-SPEC and the model
//! once did not. A case's ops note the first they meet, and it explains
//! the case only if the case then differs; the model agrees on
//! all five and every case compares whole, the details it now gives
//! included:
//! - RECOVERY_START while a WEAKENING waits, not yet due, fails 0x2211
//!   (draft B); the model replaces the WEAKENING;
//! - co-signers on an operation no rule governs, under a policy: the
//!   signers are held to MONEY; the model refuses them 0x010F;
//! - an unbinding of a wallet the policy or its pending change names: the
//!   policy is reduced to ALL over its members still bound, or only the
//!   pending change is deleted; the model deletes the policy, as
//!   draft E did;
//! - the daily fee allowance admits a counted transaction while the day's
//!   spent is below it, its `worst()` not compared; the model
//!   refuses one whose `worst()` passes what is left;
//! - POLICY_CANCEL kind 3 naming no proposal of the account fails 0x1002
//!   naming field 2, `proposalId` (1.12, 5.5); the model names field 1.
//!
//! Skipped and counted: a SHARED_CREATE naming an account that is zero or
//! already exists, which the chain, deriving the id, can't reach.

use std::collections::{BTreeMap, BTreeSet};

use chain_exec::tdh::HeldLists;
use chain_exec::typed::{
    self, AccountPolicy, AddressBinding, Balance, FeeSpend, Nonce, PendingPolicy, Principal, Profile,
};
use chain_exec::{bindings, policy, tx, Block, Env, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::records;
use chain_state::state::StateScan;
use chain_state::State;
use chain_tx::codes;
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{hex, unhex, word_address, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER, ROLE_SIGNER};
use chain_tx::ids;
use chain_tx::ops::{BalanceTransfer, NonceSkip, Op, PayoutRecipient, PayoutSet, PolicyCancel, ProfileReplace};
use chain_tx::rules::Rules;
use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
use chain_tx::sig::{Ed25519Batch, SigError, Verifier};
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

fn addr(v: &Json) -> [u8; 20] {
    bytes(v).try_into().unwrap()
}

fn u64_of(v: &Json) -> u64 {
    v.as_u64().unwrap_or_else(|| s(v).parse().unwrap())
}

/// A policy in P61's flat form, as the model writes it: `{version,
/// members, nodes}`, each node tagged with its class.
fn policy_of(v: &Json) -> Policy {
    let members = v["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| PolicyMember { kind: u64_of(&m["kind"]) as u8, id: b32(&m["id"]) })
        .collect();
    let nodes = v["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| PolicyNode {
            class: u64_of(&n["class"]) as u8,
            op: u64_of(&n["op"]) as u8,
            inputs: n["inputs"].as_array().unwrap().iter().map(|i| u64_of(i) as u8).collect(),
            arg: bytes(&n["arg"]),
        })
        .collect();
    Policy { version: u64_of(&v["version"]) as u8, members, nodes }
}

/// A policy as the model writes one.
fn policy_json(p: &Policy) -> Json {
    json!({
        "version": p.version,
        "members": p.members.iter().map(|m| json!({"kind": m.kind, "id": hex(&m.id)})).collect::<Vec<_>>(),
        "nodes": p.nodes.iter().map(|n| json!({"class": n.class, "op": n.op, "inputs": n.inputs, "arg": hex(&n.arg)})).collect::<Vec<_>>(),
    })
}

/// An AccountPolicy record as the model writes one.
fn record_json(principal: &B32, r: &AccountPolicy) -> Json {
    json!({
        "principal": hex(principal),
        "policy": policy_json(&r.policy),
        "pending": r.pending.as_ref().map(|p| json!({"kind": p.kind, "policy": policy_json(&p.policy), "appliesAtMs": p.applies_at_ms.to_string()})),
        "seq": r.seq.to_string(),
    })
}

fn record_of(v: &Json) -> AccountPolicy {
    let pending = match &v["pending"] {
        Json::Null => None,
        p => Some(PendingPolicy {
            kind: u64_of(&p["kind"]) as u8,
            policy: policy_of(&p["policy"]),
            applies_at_ms: u64_of(&p["appliesAtMs"]),
        }),
    };
    AccountPolicy { policy: policy_of(&v["policy"]), pending, seq: u64_of(&v["seq"]) }
}

struct Run {
    state: State,
    time: u64,
    /// The model's account ids and the chain's.
    alias: Vec<(B32, B32)>,
    /// The principals a transfer names that the model keeps no record of,
    /// which the replay adds as ACTIVE identities and leaves out of the
    /// comparison.
    added: BTreeSet<B32>,
    /// The first known difference a case's ops met: it explains the case
    /// only if the case differs.
    gap: Option<&'static str>,
}

/// What a case came to.
enum Verdict {
    Compared,
    Known(&'static str),
    Differs(String),
}

const PLENTY: u128 = 1_000_000 * 1_000_000_000_000_000_000;
const CO_SIGNED: &str =
    "a co-signed operation no rule governs, under a policy: held to MONEY (CHAIN-SPEC), the model's 0x010F";
const UNBIND: &str =
    "an unbinding of a wallet the policy names: reduced to ALL (CHAIN-SPEC), the model deletes the policy";
const WORST: &str =
    "the fee allowance admits while spent is below it (CHAIN-SPEC); the model compares worst() with what is left";
const CANCEL_3: &str = "POLICY_CANCEL kind 3 of no proposal of the account: 0x1002 naming field 2, proposalId (CHAIN-SPEC 1.12); the model's field 1";
const WEAKENING: &str =
    "RECOVERY_START while a WEAKENING waits, not yet due: 0x2211 (CHAIN-SPEC 1.9); the model replaces the WEAKENING";

/// A transaction under the model's flat charge in place of section 6's
/// (the vectors' `charge`, from before section 6): steps 9 and 10 with no
/// fee step, then 1.9's daily allowance, the last part of step 9 these
/// cases reach, and the charge to FeeSpend.
fn execute_stub(
    view: &dyn chain_state::state::StateView,
    env: &Env<'_>,
    a: &chain_tx::envelope::Admitted,
    cosigners: &[[u8; 20]],
    counts: bool,
    charge: u128,
    rules: &Rules,
) -> Result<TxOutcome, chain_exec::ExecError> {
    let out = tx::execute_signed(view, env, a, cosigners)?;
    let TxOutcome::Executed(e) = out else { return Ok(out) };
    let p = a.tx.header.principal;
    match chain_exec::fees::check(view, &p, counts, rules, env.block.time_ms) {
        Ok(()) => {}
        Err(Fail::Rule(r)) => return Ok(TxOutcome::Inadmissible(r)),
        Err(Fail::Stop(err)) => return Err(err),
    }
    let mut o = chain_state::Overlay::new(view);
    o.absorb(e.diff);
    chain_exec::fees::spend(&mut o, &p, counts, charge, env.block.time_ms)?;
    Ok(TxOutcome::Executed(chain_exec::Executed { diff: o.into_diff(), ..e }))
}

/// The replay's step 8: a secp256k1 signature here carries its signer's
/// address in `r`'s last 20 bytes, and recovering it reads them back. The
/// vectors name signers, not keys.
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
/// 1 and v 27.
fn signature_of(a: &[u8; 20]) -> Vec<u8> {
    [&[0u8; 12][..], a, &[0; 31], &[1], &[27]].concat()
}

impl Run {
    fn ours(&self, id: &B32) -> B32 {
        self.alias.iter().find(|(m, _)| m == id).map_or(*id, |(_, c)| *c)
    }

    fn theirs(&self, id: &B32) -> B32 {
        self.alias.iter().find(|(_, c)| c == id).map_or(*id, |(m, _)| *m)
    }

    fn new(pre: &Json) -> Run {
        let mut st = State::new();
        for r in pre["Principal"].as_array().unwrap() {
            let p = b32(&r["principal"]);
            let pr = Principal {
                kind: u64_of(&r["kind"]) as u8,
                status: u64_of(&r["status"]) as u8,
                ..Principal::default()
            };
            typed::put(&mut st, &keys::principal(&p), &pr).unwrap();
            let bk = keys::balance(HolderKind::Principal, &p, &ids::asset_fake6529());
            typed::put(&mut st, &bk, &Balance { amount: PLENTY }).unwrap();
        }
        // Each binding as 5.7 binds a wallet, so an unbinding and a merge
        // find the principal's BoundAt list.
        for b in pre["AddressBinding"].as_array().unwrap() {
            let p = b32(&b["principalId"]);
            bindings::bind(
                &mut st,
                &p,
                &addr(&b["address"]),
                AddressBinding::ANCHOR,
                ZERO32,
                0,
                1,
                &chain_tx::ids::asset_fake6529(),
            )
            .unwrap();
        }
        for f in pre["FeeSpend"].as_array().unwrap() {
            let rec = FeeSpend { day: u64_of(&f["day"]) as u32, spent: s(&f["spent"]).parse().unwrap() };
            typed::put(&mut st, &keys::fee_spend(&b32(&f["principal"])), &rec).unwrap();
        }
        for r in pre["Receivable"].as_array().unwrap() {
            records::write(&mut st, &keys::receivable(&addr(&r["address"])), vec![]).unwrap();
        }
        for n in pre["Nonce"].as_array().unwrap() {
            let k = keys::nonce(&b32(&n["principal"]), &b32(&n["keyId"]), u64_of(&n["lane"]) as u32);
            typed::put(&mut st, &k, &Nonce { next: u64_of(&n["next"]) }).unwrap();
        }
        for r in pre["AccountPolicy"].as_array().unwrap() {
            policy::put(&mut st, &b32(&r["principal"]), &record_of(r)).unwrap();
        }
        Run { state: st, time: u64_of(&pre["Meta"]["timeMs"]), alias: vec![], added: BTreeSet::new(), gap: None }
    }

    fn op(&self, b: &Json, principal: &B32) -> Op {
        match s(&b["type"]) {
            "BALANCE_TRANSFER" => Op::BalanceTransfer(BalanceTransfer {
                asset_id: b32(&b["assetId"]),
                amount: s(&b["amount"]).parse().unwrap(),
                recipient_kind: u64_of(&b["recipientKind"]) as u8,
                recipient: self.ours(&b32(&b["recipient"])),
                memo: b32(&b["memo"]),
            }),
            "POLICY_SET" => Op::PolicySet(policy_of(&b["policy"])),
            "RECOVERY_START" => Op::RecoveryStart(policy_of(&b["policy"])),
            "SHARED_CREATE" => Op::SharedCreate(policy_of(&b["policy"])),
            "POLICY_CANCEL" => {
                Op::PolicyCancel(PolicyCancel { kind: u64_of(&b["kind"]) as u8, proposal_id: b32(&b["proposalId"]) })
            }
            "NONCE_SKIP" => Op::NonceSkip(NonceSkip {
                key_id: b32(&b["keyId"]),
                lane: u64_of(&b["lane"]) as u32,
                new_next: u64_of(&b["newNext"]),
            }),
            "PAYOUT_SET" => Op::PayoutSet(PayoutSet {
                validator_key_id: b32(&b["validatorKeyId"]),
                recipients: b["recipients"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| PayoutRecipient {
                        kind: u64_of(&r["kind"]) as u8,
                        id: self.ours(&b32(&r["id"])),
                        bps: u64_of(&r["bps"]) as u16,
                    })
                    .collect(),
            }),
            "stub" => {
                // A new document each time, so the replace always passes.
                let version = typed::get::<Profile, _>(&self.state, &keys::profile(principal)).unwrap().version;
                let cid = [&[0x01, 0x55, 0x12, 0x20][..], &[version as u8 + 1; 32]].concat();
                Op::ProfileReplace(ProfileReplace { expected_version: version, doc_cid: cid })
            }
            // 1.13.
            "AWARD_DELIVERY_SET" => {
                Op::AwardDeliverySet(chain_tx::ops::AwardDeliverySet { mode: u64_of(&b["mode"]) as u8 })
            }
            "AWARD_CLAIM" => Op::AwardClaim(chain_tx::ops::AwardClaim {
                amount: s(&b["amount"]).parse().unwrap(),
                max_credits: u64_of(&b["maxCredits"]) as u16,
            }),
            other => panic!("no body for {other}"),
        }
    }

    /// One transaction: its receipt, or the known difference it reaches.
    fn tx(&mut self, op_json: &Json) -> Result<Json, &'static str> {
        let receipt = |status: &str, code: u16, detail: u32, fee: u128| json!({"status": status, "code": code, "detail": detail, "feeCharged": fee.to_string()});
        let refused = |r: chain_tx::codes::Reject| receipt("inadmissible", r.code, r.detail, 0);
        let hd = &op_json["header"];
        let principal = self.ours(&b32(&hd["principal"]));
        let op = self.op(&op_json["body"], &principal);
        // A transfer's recipient principal: the model keeps balances apart
        // (the conservation model's), so it may name one with no record.
        if let Op::BalanceTransfer(t) = &op {
            let k = keys::principal(&t.recipient);
            if t.recipient_kind == 1 && !records::exists(&self.state, &k).unwrap() {
                let person = Principal { kind: Principal::PERSON, status: Principal::ACTIVE, ..Principal::default() };
                typed::put(&mut self.state, &k, &person).unwrap();
                self.added.insert(t.recipient);
            }
        }
        let signers: Vec<[u8; 20]> = op_json["signers"].as_array().unwrap().iter().map(addr).collect();
        if signers.len() > 1
            && policy::governed_class(op.code()).is_none()
            && policy::in_force(&self.state, &principal, self.time).unwrap().is_some()
        {
            self.gap.get_or_insert(CO_SIGNED);
        }
        let h = TxHeader {
            rule_version: 1,
            principal,
            key_type: u64_of(&hd["keyType"]) as u8,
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
        let entry = |role, a: &[u8; 20]| SigEntry { role, key_type: 1, sig: signature_of(a), proof: vec![] };
        let mut sigs = vec![entry(ROLE_SIGNER, &signers[0])];
        sigs.extend(signers[1..].iter().map(|a| entry(ROLE_COSIGNER, a)));
        let tx = SignedTx {
            network_id: NETWORK,
            header: h,
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: sigs,
        };
        let Ok(wire) = tx.encode() else { return Ok(refused(chain_tx::codes::Reject::new(codes::FIELD_BOUND))) };
        let rules = Rules::with_later_ops(NETWORK);
        let block = Block { height: 1, time_ms: self.time };
        let (a, signed) = match tx::admit_signed_at(&self.state, &wire, &rules, &block, &ByAddress) {
            Ok(x) => x,
            Err(Fail::Rule(r)) => return Ok(refused(r)),
            Err(Fail::Stop(e)) => panic!("the block stops: {e}"),
        };
        let params = Params::new(chain_tx::rules::Rules::with_later_ops(NETWORK));
        let env =
            Env { block, params: &params, tdh: &HeldLists::new(), entry_ordinal: &chain_exec::EntryOrdinal::new() };
        let charge = op_json.get("charge").map(|c| s(c).parse::<u128>().unwrap());
        // The model still holds a counted transaction's worst() to what is
        // left of the allowance.
        if let (Some(worst), true) = (op_json.get("worst"), signed.fee_allowance) {
            let spent = chain_exec::fees::spent_today(&self.state, &principal, self.time).unwrap();
            let allowance = rules.policy_fee_per_day;
            if spent < allowance && spent + s(worst).parse::<u128>().unwrap() > allowance {
                self.gap.get_or_insert(WORST);
            }
        }
        let out = match charge {
            None => tx::execute_signed(&self.state, &env, &a, &signed.cosigners),
            Some(charge) => {
                execute_stub(&self.state, &env, &a, &signed.cosigners, signed.fee_allowance, charge, &rules)
            }
        };
        match out.unwrap() {
            TxOutcome::Inadmissible(r) => Ok(refused(r)),
            TxOutcome::Executed(e) => {
                if e.code == codes::WEAKENING_PENDING {
                    self.gap.get_or_insert(WEAKENING);
                }
                if let (Op::PolicyCancel(c), codes::NOT_FOUND) = (&a.op, e.code) {
                    if c.kind == chain_tx::ops::CANCEL_PROPOSAL && e.detail == 2 << 16 {
                        self.gap.get_or_insert(CANCEL_3);
                    }
                }
                self.state.apply(&e.diff).unwrap();
                if let (Op::SharedCreate(_), 0) = (&a.op, e.code) {
                    let id = ids::object_id(&a.tx_id, 0, ids::kind::PRINCIPAL);
                    self.alias.push((b32(&op_json["newPrincipalId"]), id));
                    let bk = keys::balance(HolderKind::Principal, &id, &ids::asset_fake6529());
                    typed::put(&mut self.state, &bk, &Balance { amount: PLENTY }).unwrap();
                }
                let status = if e.code == 0 { "ok" } else { "failed" };
                Ok(receipt(status, e.code, e.detail, charge.unwrap_or(0)))
            }
        }
    }

    /// A system op: KEY_END unbinds a wallet (5.7), and MERGE runs 5.7's
    /// merge of `from` into `principal` to its end. An unbinding the model
    /// takes as deleting the policy, where this crate reduces it, is a
    /// known difference.
    fn system(&mut self, b: &Json) -> Result<(), &'static str> {
        // draft F: MERGE names `into` and `from`; KEY_END its principal.
        let p = self.ours(&b32(if b["type"] == "MERGE" { &b["into"] } else { &b["principal"] }));
        match s(&b["type"]) {
            "KEY_END" => {
                let w = word_address(&b32(&b["keyId"])).unwrap();
                let named = |r: &AccountPolicy| {
                    let names = |pol: &Policy| pol.members.iter().any(|m| word_address(&m.id) == Some(w));
                    names(&r.policy) || r.pending.as_ref().is_some_and(|c| names(&c.policy))
                };
                let had = policy::record(&self.state, &p).unwrap();
                bindings::unbind(&mut self.state, &p, &w, self.time, &chain_exec::tdh::HeldLists::new()).unwrap();
                let kept = policy::record(&self.state, &p).unwrap().is_some();
                if had.as_ref().is_some_and(named) && kept {
                    self.gap.get_or_insert(UNBIND);
                }
            }
            "MERGE" => {
                let q = self.ours(&b32(&b["from"]));
                // The wallets the model moves are q's bound wallets.
                // draft A lists all of from's wallets, in no set order.
                let mut moved: Vec<[u8; 20]> = b["wallets"].as_array().unwrap().iter().map(addr).collect();
                let mut bound = bindings::bound_wallets(&self.state, &q).unwrap();
                moved.sort();
                bound.sort();
                assert_eq!(bound, moved, "MERGE's wallets");
                let day = (self.time / 86_400_000) as u32;
                let block = Block { height: 1, time_ms: self.time };
                bindings::rule::start_merge(&mut self.state, &p, &q, day, block, &chain_tx::ids::asset_fake6529())
                    .unwrap();
                while records::exists(&self.state, &keys::merge_work()).unwrap() {
                    let cooldown = Params::with_later_ops().handle_cooldown_ms;
                    bindings::merge::step(
                        &mut self.state,
                        u64::MAX,
                        u64::MAX,
                        chain_exec::prices::Prices::table(chain_tx::rules::RuleSetKind::L).binding().min_room(),
                        self.time,
                        1,
                        cooldown,
                        &mut vec![],
                        &chain_tx::ids::asset_fake6529(),
                        false,
                    )
                    .unwrap();
                }
            }
            other => panic!("a system op the replay doesn't run: {other}"),
        }
        Ok(())
    }

    fn family(&self, id: u16) -> Vec<Vec<u8>> {
        self.state.range(&id.to_be_bytes(), None, usize::MAX).unwrap().into_iter().map(|(k, _)| k).collect()
    }

    fn records(&self, name: &str) -> BTreeSet<String> {
        let out: Vec<Json> = match name {
            "AccountPolicy" => self
                .family(keys::family::ACCOUNT_POLICY)
                .iter()
                .map(|k| {
                    let a: B32 = k[2..34].try_into().unwrap();
                    record_json(&self.theirs(&a), &typed::get::<AccountPolicy, _>(&self.state, k).unwrap())
                })
                .collect(),
            "Principal" => self
                .family(keys::family::PRINCIPAL)
                .iter()
                .filter(|k| !self.added.contains(&k[2..34]))
                .map(|k| {
                    let p: B32 = k[2..34].try_into().unwrap();
                    let pr = typed::get::<Principal, _>(&self.state, k).unwrap();
                    json!({"principal": hex(&self.theirs(&p)), "kind": pr.kind, "status": pr.status})
                })
                .collect(),
            "Nonce" => self
                .family(keys::family::NONCE)
                .iter()
                .map(|k| {
                    let n = typed::get::<Nonce, _>(&self.state, k).unwrap();
                    let p: B32 = k[2..34].try_into().unwrap();
                    json!({"principal": hex(&self.theirs(&p)), "keyId": hex(&k[34..66]),
                           "lane": u32::from_be_bytes(k[66..70].try_into().unwrap()), "next": n.next.to_string()})
                })
                .collect(),
            "Receivable" => {
                self.family(keys::family::RECEIVABLE).iter().map(|k| json!({"address": hex(&k[2..22])})).collect()
            }
            "FeeSpend" => self
                .family(keys::family::FEE_SPEND)
                .iter()
                .map(|k| {
                    let f = typed::get::<FeeSpend, _>(&self.state, k).unwrap();
                    let p: B32 = k[2..34].try_into().unwrap();
                    json!({"principal": hex(&self.theirs(&p)), "day": f.day, "spent": f.spent.to_string()})
                })
                .collect(),
            "AddressBinding" => self
                .family(keys::family::ADDRESS_BINDING)
                .iter()
                .map(|k| {
                    let b = typed::get::<AddressBinding, _>(&self.state, k).unwrap();
                    json!({"address": hex(&k[2..22]), "principalId": hex(&b.principal_id)})
                })
                .collect(),
            other => panic!("a family the replay doesn't read: {other}"),
        };
        out.iter().map(|r| r.to_string()).collect()
    }
}

/// The model's records of a family.
fn theirs(v: &Json) -> BTreeSet<String> {
    v.as_array().unwrap().iter().map(|r| r.to_string()).collect()
}

/// Why a case is skipped, if it is.
fn skip_reason(case: &Json) -> Option<&'static str> {
    let named: BTreeSet<String> =
        case["pre"]["Principal"].as_array().unwrap().iter().map(|r| s(&r["principal"]).to_string()).collect();
    let mut made = BTreeSet::new();
    // Only an admitted SHARED_CREATE makes its account: a refused one's
    // newPrincipalId names nothing.
    let ok = |i: usize| case["receipts"].as_array().unwrap().iter().any(|r| r["txIndex"] == i && r["status"] == "ok");
    for (i, op) in case["ops"].as_array().unwrap().iter().enumerate() {
        if op["body"]["type"] == "SHARED_CREATE" && ok(i) {
            let id = s(&op["newPrincipalId"]).to_string();
            if b32(&op["newPrincipalId"]) == ZERO32 || named.contains(&id) || !made.insert(id) {
                return Some("a SHARED_CREATE naming an account that is zero or exists");
            }
        }
    }
    None
}

fn run_case(case: &Json) -> Verdict {
    let id = s(&case["id"]);
    let mut run = Run::new(&case["pre"]);
    let mut receipts = vec![];
    for (i, op) in case["ops"].as_array().unwrap().iter().enumerate() {
        match s(&op["op"]) {
            "tx" => match run.tx(op) {
                Ok(mut r) => {
                    r["txIndex"] = json!(i);
                    receipts.push(r);
                }
                Err(known) => return Verdict::Known(known),
            },
            "clock" => run.time = run.time.max(u64_of(&op["timeMs"])),
            "system" => {
                if let Err(known) = run.system(&op["body"]) {
                    return Verdict::Known(known);
                }
            }
            other => panic!("{id}: an op the replay doesn't run: {other}"),
        }
    }
    let want: Vec<Json> = case["receipts"].as_array().unwrap().to_vec();
    // The model gives a receipt's detail for some codes only: compared
    // where it does.
    for (mine, theirs) in receipts.iter_mut().zip(&want) {
        if theirs.get("detail").is_none() {
            mine.as_object_mut().unwrap().remove("detail");
        }
    }
    // A known difference explains a case only where the case differs:
    // one the model has since closed compares whole.
    let differs = |d: String| match run.gap {
        Some(known) => Verdict::Known(known),
        None => Verdict::Differs(d),
    };
    if receipts != want {
        return differs(format!("{id}: receipts: mine {}, theirs {}", json!(receipts), json!(want)));
    }
    for (name, records) in case["post"].as_object().unwrap() {
        if name == "Meta" {
            continue;
        }
        let (mine, them) = (run.records(name), theirs(records));
        if mine != them {
            let only = |a: &BTreeSet<String>, b: &BTreeSet<String>| a.difference(b).cloned().collect::<Vec<_>>();
            return differs(format!(
                "{id}: {name}: mine only {:?}, theirs only {:?}",
                only(&mine, &them),
                only(&them, &mine)
            ));
        }
    }
    Verdict::Compared
}

#[test]
fn the_lean_multisig_cases() {
    let path = format!("{}/vectors/lean/multisig.json", env!("CARGO_MANIFEST_DIR"));
    let v: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!((v["format"].as_str(), v["ruleVersion"].as_u64()), (Some("6529-ledger-vectors/1"), Some(1)));
    let mut compared = vec![];
    let mut differs = vec![];
    let mut out: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for case in v["cases"].as_array().unwrap() {
        let id = s(&case["id"]).to_string();
        assert_eq!(case["kind"], "multisig", "{id}");
        if let Some(why) = skip_reason(case) {
            out.entry(why).or_default().push(id);
            continue;
        }
        match run_case(case) {
            Verdict::Compared => compared.push(id),
            Verdict::Known(why) => out.entry(why).or_default().push(id),
            Verdict::Differs(d) => differs.push(d),
        }
    }
    assert!(
        differs.is_empty(),
        "{} cases differ:
{}",
        differs.len(),
        differs.join(
            "
"
        )
    );
    eprintln!("the Lean multisig cases: {} compared; the rest: {out:?}", compared.len());
    // draft G (P61 draft H): every case compares whole, no known
    // difference left and none skipped.
    assert_eq!(compared.len(), 216, "the rest: {out:?}");
    assert!(out.is_empty(), "{out:?}");
    // The known differences stay named, so a later copy that brings one
    // back is counted rather than failed.
    let _ = [CANCEL_3, WORST, CO_SIGNED, UNBIND, WEAKENING];
}
