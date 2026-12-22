//! The stateful vectors of P61's "Private groups", at the rule version that
//! opens them, 18 (`vectors-private-groups.json`, the reference's
//! `vectors_private_groups.py`; the fixture manifest pins the copy in chain-tx's
//! `vectors/spec`), replayed through the validator's own code.
//! The stateless vectors are chain-tx's `tests/private_groups_vectors.rs`.
//!
//! - `log`: every case in order on one state from `start`, each from where
//!   the one before left it:
//!   - a key-epoch case (its signed bytes) through admission and execution
//!     as a block runs them (`tx::admit_signed_at`, `tx::execute_charged`
//!     with section 6's fee step at the vectors' base fees and slot),
//!     comparing its code and detail, and when admitted its reservation,
//!     source, opWork, new state, `ruUsed`, charge and refund, and every
//!     record it changed;
//!   - a wallet's case as the reference runs it: step 6 (`Op::check`) and
//!     the handler (`handlers::run`) for its signing wallet, comparing its
//!     code and detail, its opWork (the base and what the handler metered,
//!     1.15's membership reads among it), its new state and its changes;
//!   - a `setup` entry, and WAVE_CLOSE, whose body the log does not carry,
//!     by their changes.
//! - `worstPrices`: the two heaviest wallet operations, each on its own
//!   state with the TDH day its caps read, their opWork, new state and
//!   `ruUsed` at their most, and with every other part at its most under
//!   3.2's floor.
//! - `championPayer`: "No champion" on the log's starting state: a
//!   champion's CREATE, RESTART and PAYER_SET at a non-zero cap refused, and
//!   the group's commit refused at step 9 once its payer is a champion.
//! - the section's 18 refusal codes, 0x2510 to 0x2521: one test each, on
//!   the cases of `log` the vectors refuse with it (`REFUSALS`), from one
//!   run of `log` (`log_outcomes`); and the older codes the section refuses
//!   with, 0x0109, 0x010D and 0x1004, the same way (`OLDER_CODES`).
//!
//! The key-epoch bytes carry rule version 18 (`pg::RULE_VERSION`), which no
//! row of this crate's table holds yet: steps 1 to 8 run under the
//! vectors' rule set at version 18 (`Rules::version` is read by step 4
//! alone there), and steps 9 and 10 under the same rule set as the table's
//! rows give it. `blockFull`'s block RU before it is the reference's, which
//! the case does not carry (`ru_so_far`).

use std::collections::BTreeMap;

use chain_state::records;
use chain_state::state::{Diff, StateView, StateWrite};
use chain_state::{keys, Overlay, State};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{address_word, unhex, unhex32, B32};
use chain_tx::header::TxHeader;
use chain_tx::ids;
use chain_tx::ops::Op;
use chain_tx::private_groups as pg;
use chain_tx::rules::Rules;
use chain_tx::schema::{registry, Reader};
use chain_tx::sig::Native;
use serde_json::Value as Json;

use super::testkit::NO_ORDINAL;
use super::{run, Cx};
use crate::error::Fail;
use crate::fees::{BlockFees, FeeRules, FeeStep};
use crate::meter::Meter;
use crate::params::{Block, Env, Params};
use crate::signer::Signer;
use crate::tdh::{HeldLists, TdhInputs, TdhLeaf};
use crate::tx::{self, TxOutcome};
use crate::typed::{self, Meta, Principal, TdhDay};
use crate::work;

/// The block height the cases run at; nothing reads it.
const HEIGHT: u64 = 2_000;
/// The TDH day the worst cases' leaves are held for; the vectors name none.
const DAY: u32 = 9;

fn file() -> &'static Json {
    static FILE: std::sync::OnceLock<Json> = std::sync::OnceLock::new();
    FILE.get_or_init(|| {
        let path = format!("{}/../chain-tx/vectors/spec/vectors-private-groups.json", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    })
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

fn u(j: &Json) -> u64 {
    j.as_u64().unwrap_or_else(|| panic!("not a u64: {j}"))
}

/// A number the vectors may give past u64.
fn u128_of(j: &Json) -> u128 {
    j.as_u64().map(u128::from).or_else(|| j.as_str().and_then(|x| x.parse().ok())).unwrap_or_else(|| panic!("{j}"))
}

fn bytes(j: &Json) -> Vec<u8> {
    unhex(s(j)).unwrap_or_else(|| panic!("not hex: {j}"))
}

fn b32(j: &Json) -> B32 {
    unhex32(s(j)).unwrap_or_else(|| panic!("not 32 bytes: {j}"))
}

fn address(j: &Json) -> [u8; 20] {
    bytes(j).try_into().unwrap_or_else(|_| panic!("not 20 bytes: {j}"))
}

/// A result `[code, detail]`.
fn result(j: &Json) -> Result<(), Reject> {
    match (u(&j[0]) as u16, u(&j[1]) as u32) {
        (0, _) => Ok(()),
        (code, detail) => Err(Reject { code, detail }),
    }
}

/// The vectors' rule set: the pTDH row's values with rule version 9's
/// passkey wallets, the messaging devices and private groups
/// (`pg::preview`), on the network's network, in the currency `currency`.
fn rules(currency: &B32) -> Rules {
    let mut r = pg::preview(ids::NETWORK_ID_CHAIN_1);
    r.currency_asset = *currency;
    r
}

/// The fee resources of `rules`, as the fee step reads them (6.2).
fn fee_rules_of(rules: &Rules) -> FeeRules {
    let resources = rules
        .fee_resources
        .iter()
        .map(|(id, r)| {
            let res = chain_econ::fees::FeeResource {
                kind: r.kind,
                section_id: r.section_id,
                target_per_slot: r.target_per_slot,
                max_per_block: r.max_per_block,
                min_base_fee: r.min_base_fee,
                change_denominator: r.change_denominator,
            };
            (*id, res)
        })
        .collect();
    FeeRules::new(resources).unwrap()
}

/// A decoded body of `op`.
fn body(op: u16, j: &Json) -> Op {
    let raw = bytes(j);
    let name = format!("{}Body", registry().primary_type(op, 1).unwrap());
    let mut r = Reader::new(&raw);
    let v = registry().decode_body(&name, &mut r).unwrap();
    r.finish().unwrap();
    Op::from_value(op, &v).unwrap()
}

/// An operation's code by its name in the vectors.
fn op_named(name: &str) -> u16 {
    registry().ops().iter().find(|o| o.name == name).map(|o| o.code).unwrap_or_else(|| panic!("{name}"))
}

/// A changed record as the vectors give it: key, value before, after.
type Change = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);

fn changes_of(j: &Json) -> Vec<Change> {
    let opt = |x: &Json| if x.is_null() { None } else { Some(bytes(x)) };
    let mut out: Vec<Change> = j
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let key = bytes(&c[1]);
            let fam = keys::family_of(&key).and_then(|f| records::family(f).ok()).map(|d| d.name);
            assert_eq!(fam, Some(s(&c[0])), "the family of {}", s(&c[1]));
            (key, opt(&c[2]), opt(&c[3]))
        })
        .collect();
    out.sort();
    out
}

/// One state, its clock and its block's base fees, and the TDH day its
/// caps read.
struct World {
    s: State,
    t0: u64,
    slot_ms: u64,
    base_fees: Vec<(u8, u128)>,
    lists: HeldLists,
}

impl World {
    fn new(start: &Json, t0: u64, slot_ms: u64, base_fees: Vec<(u8, u128)>) -> World {
        let mut state = State::new();
        for r in start.as_array().unwrap() {
            let key = bytes(&r[1]);
            let fam = records::family(keys::family_of(&key).unwrap()).unwrap();
            assert_eq!(fam.name, s(&r[0]), "{}", s(&r[1]));
            state.set(&key, bytes(&r[2])).unwrap();
        }
        World { s: state, t0, slot_ms, base_fees, lists: HeldLists::new() }
    }

    /// Holds `leaves` for `DAY`, with `Meta` and `TdhDay` naming them, so
    /// `cap(p)` reads them.
    fn hold(&mut self, leaves: &Json) {
        let leaves: Vec<TdhLeaf> = leaves
            .as_array()
            .unwrap()
            .iter()
            .map(|l| TdhLeaf {
                wallet: address(&l[0]),
                cid: b32(&l[1]),
                wallet_tdh: u(&l[2]),
                identity_tdh: u(&l[3]),
                wallet_count: u(&l[4]) as u8,
            })
            .collect();
        let n = leaves.len() as u32;
        let (wallet_root, changes_root) = self.lists.insert(DAY, leaves, vec![]).unwrap();
        typed::put(&mut self.s, &keys::meta(), &Meta { tdh_cycle_current: DAY }).unwrap();
        let day = TdhDay { wallet_root, wallet_count: n, changes_root, ..TdhDay::default() };
        typed::put(&mut self.s, &keys::tdh_day(DAY), &day).unwrap();
    }

    fn block(&self, slot: u64) -> Block {
        Block { height: HEIGHT, time_ms: self.t0 + slot * self.slot_ms }
    }

    /// The writes of `diff` that change a record, against this state.
    fn changed(&self, diff: &Diff) -> Vec<Change> {
        let mut out: Vec<Change> = diff
            .iter()
            .filter_map(|(k, after)| {
                let before = self.s.get(k).unwrap();
                (before != *after).then(|| (k.clone(), before, after.clone()))
            })
            .collect();
        out.sort();
        out
    }

    /// Applies a case's changes as given: a `setup` entry, or an operation
    /// whose body the vectors do not carry.
    fn apply(&mut self, case: &Json) {
        for (key, _, after) in changes_of(&case["changes"]) {
            match after {
                Some(v) => self.s.set(&key, v).unwrap(),
                None => self.s.delete(&key).unwrap(),
            }
        }
    }

    /// A key-epoch case: steps 1 to 10 as a block runs them.
    fn epoch(&mut self, case: &Json) -> Result<(), String> {
        let name = s(&case["name"]);
        let cur = case.get("currencyAsset").map_or_else(ids::asset_fake6529, b32);
        let r = rules(&cur);
        let opening = Rules { version: pg::RULE_VERSION, ..r.clone() };
        let slot = u(&case["slot"]);
        let block = self.block(slot);
        let raw = bytes(&case["tx"]);
        let fee_rules = fee_rules_of(&r);
        let params = Params::new(r.clone());
        let env = Env { block, params: &params, tdh: &self.lists, entry_ordinal: &NO_ORDINAL };
        let (got, executed, step_fee) = match tx::admit_signed_at(&self.s, &raw, &opening, &block, &Native) {
            Err(Fail::Rule(e)) => (Err(e), None, None),
            Err(Fail::Stop(e)) => return Err(format!("{name}: steps 1 to 8 stopped: {e}")),
            Ok((a, signers)) => {
                if a.tx_id != b32(&case["txId"]) {
                    return Err(format!("{name}: the txId"));
                }
                let ru_so_far = ru_so_far(name, &r, a.tx.header.max_work);
                let fees = BlockFees {
                    fee_rules: &fee_rules,
                    base_fees: self.base_fees.clone(),
                    ru_so_far,
                    proposer: ([0xb0; 32], [0xb1; 32]),
                };
                let step =
                    FeeStep::new(&fees, signers.fee_allowance, &r).at_slot(pg::RefSlots::uniform(slot, self.slot_ms));
                match tx::execute_charged(&self.s, &env, &a, &signers.cosigners, &step) {
                    Err(e) => return Err(format!("{name}: execution stopped: {e}")),
                    Ok(TxOutcome::Inadmissible(e)) => (Err(e), None, None),
                    Ok(TxOutcome::Executed(e)) => {
                        let got = match e.code {
                            0 => Ok(()),
                            c => Err(Reject { code: c, detail: e.detail }),
                        };
                        (got, Some(e), step.terms())
                    }
                }
            }
        };
        let want = result(&case["result"]);
        if got != want {
            return Err(format!("{name}: {got:?}, the vectors {want:?}"));
        }
        let diff = executed.as_ref().map(|e| e.diff.clone()).unwrap_or_default();
        let (ours, theirs) = (self.changed(&diff), changes_of(&case["changes"]));
        if ours != theirs {
            return Err(format!("{name}: {} records changed, the vectors {}: {ours:02x?}", ours.len(), theirs.len()));
        }
        match (case.get("fee"), &executed) {
            (None, None) => {}
            (Some(f), Some(e)) => {
                let c = e.fee.ok_or(format!("{name}: no charge"))?;
                let reserve = step_fee.map(|t| t.reserve());
                let ours = (reserve, e.op_work, e.handler_bytes, c.ru_used, c.charge, c.refund);
                let theirs = (
                    Some(u128_of(&f["reserve"])),
                    u(&f["opWork"]),
                    u(&f["newStateBytes"]),
                    u(&f["ruUsed"]),
                    u128_of(&f["charge"]),
                    u128_of(&f["refund"]),
                );
                if ours != theirs {
                    return Err(format!("{name}: the fee {ours:?}, the vectors {theirs:?}"));
                }
                // The source: the one Balance of a principal or an address
                // the transaction changed.
                let kind = u(&f["source"][0]) as u8;
                let holder = b32(&f["source"][1]);
                let k = keys::balance(holder_kind(kind)?, &holder, &r.currency_asset);
                if !diff.iter().any(|(key, _)| *key == k) {
                    return Err(format!("{name}: the source's balance did not move"));
                }
            }
            (f, _) => return Err(format!("{name}: the fee {f:?}, executed {}", executed.is_some())),
        }
        self.s.apply(&diff).unwrap();
        Ok(())
    }

    /// A wallet's case: step 6 and the handler, for its signing wallet.
    fn wallet(&mut self, case: &Json) -> Result<(), String> {
        let name = s(&case["name"]);
        let op = body(op_named(s(&case["op"])), &case["body"]);
        let p = b32(&case["principal"]);
        let wallet = match case.get("wallet") {
            Some(w) => address(w),
            None => typed::get::<Principal, _>(&self.s, &keys::principal(&p)).unwrap().anchor,
        };
        let cur = case.get("currencyAsset").map_or_else(ids::asset_fake6529, b32);
        let r = rules(&cur);
        let params = Params::new(r.clone());
        let slot = u(&case["slot"]);
        let block = self.block(slot);
        let h = TxHeader { principal: p, key_type: 1, key_id: address_word(&wallet), ..TxHeader::default() };
        let signer = Signer::Wallet { address: wallet };
        let id = b32(&case["txId"]);
        let fee_rules = fee_rules_of(&r);
        let fees = BlockFees {
            fee_rules: &fee_rules,
            base_fees: self.base_fees.clone(),
            ru_so_far: 0,
            proposer: ([0xb0; 32], [0xb1; 32]),
        };
        let step = FeeStep::new(&fees, false, &r).at_slot(pg::RefSlots::uniform(slot, self.slot_ms));
        let meter = Meter::unlimited();
        let cx = Cx {
            header: &h,
            tx_id: &id,
            signer: &signer,
            block: &block,
            params: &params,
            tdh: &self.lists as &dyn TdhInputs,
            rosters: &crate::consensus::NoRosters,
            meter: &meter,
            fee: Some(&step),
            entry_ordinal: &NO_ORDINAL,
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let mut o = Overlay::new(&self.s);
        let got = match op.check(&h, &r) {
            Err(e) => Err(e),
            Ok(()) => match run(&mut o, &cx, &op) {
                Ok(()) => Ok(()),
                Err(Fail::Rule(e)) => Err(e),
                Err(Fail::Stop(e)) => return Err(format!("{name}: the handler stopped: {e}")),
            },
        };
        let want = result(&case["result"]);
        if got != want {
            return Err(format!("{name}: {got:?}, the vectors {want:?}"));
        }
        let op_work = work::base_op_work_in(op.code(), &r).unwrap() + meter.op_work();
        if op_work != u(&case["opWork"]) {
            return Err(format!("{name}: opWork {op_work}, the vectors {}", case["opWork"]));
        }
        let diff = if got.is_ok() { o.into_diff() } else { Diff::new() };
        let (ours, theirs) = (self.changed(&diff), changes_of(&case["changes"]));
        if ours != theirs {
            return Err(format!("{name}: {} records changed, the vectors {}: {ours:02x?}", ours.len(), theirs.len()));
        }
        let nsb = work::new_state_bytes(&self.s, &diff).unwrap();
        if nsb != u(&case["newStateBytes"]) {
            return Err(format!("{name}: newStateBytes {nsb}, the vectors {}", case["newStateBytes"]));
        }
        if let Some(most) = case.get("ruUsedAtMost") {
            // 5.4: opWork, a wallet's most signature, a passkey wallet's
            // (keyType 5 or 6, 1.29), and the envelope's state and the
            // effects' at stateRuPerByte.
            let sig = chain_tx::work::WEBAUTHN_SIG_WORK
                .max(chain_tx::work::P256_SIG_WORK)
                .max(chain_tx::work::SECP256K1_SIG_WORK);
            let ru = op_work + sig + (work::ENVELOPE_STATE_BYTES + nsb) * u64::from(r.state_ru_per_byte);
            if ru != u(most) {
                return Err(format!("{name}: ruUsed at most {ru}, the vectors {most}"));
            }
        }
        self.s.apply(&diff).unwrap();
        Ok(())
    }
}

/// HolderKind's number in the vectors' `source`.
fn holder_kind(kind: u8) -> Result<keys::HolderKind, String> {
    match kind {
        1 => Ok(keys::HolderKind::Principal),
        2 => Ok(keys::HolderKind::Address),
        k => Err(format!("a source of holder kind {k}")),
    }
}

/// The block's RU before a key-epoch case: the reference's
/// `20,000,000 - lo + 1` for `blockFull`, one past what the block holds
/// with this transaction's `maxWork`; 0 for every other.
fn ru_so_far(name: &str, r: &Rules, max_work: u64) -> u64 {
    match name {
        "blockFull" => {
            let most = fee_rules_of(r)
                .resources()
                .iter()
                .find(|(_, res)| {
                    (res.kind, res.section_id) == (chain_econ::fees::KIND_RU, chain_econ::fees::SECTION_TXS)
                })
                .map_or(0, |(_, res)| res.max_per_block);
            most - max_work + 1
        }
        _ => 0,
    }
}

/// `log`, every case in order on one state.
#[test]
fn log() {
    let v = &file()["log"];
    let base_fees = vec![(1, u128_of(&v["b1"])), (2, u128_of(&v["b2"]))];
    let mut w = World::new(&v["start"], u(&v["t0"]), u(&v["slotMs"]), base_fees);
    let cases = v["cases"].as_array().unwrap();
    let mut failed = Vec::new();
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    for c in cases {
        let r = if c.get("setup").is_some() {
            *kinds.entry("setup").or_default() += 1;
            w.apply(c);
            Ok(())
        } else if c.get("tx").is_some() {
            *kinds.entry("epoch").or_default() += 1;
            w.epoch(c)
        } else if c.get("body").is_some() {
            *kinds.entry("wallet").or_default() += 1;
            w.wallet(c)
        } else {
            // WAVE_CLOSE: 1.15's handler, its body not in the log.
            assert_eq!(s(&c["op"]), "WAVE_CLOSE", "{}", c["name"]);
            *kinds.entry("other").or_default() += 1;
            w.apply(c);
            Ok(())
        };
        if let Err(e) = r {
            failed.push(e);
        }
    }
    assert!(failed.is_empty(), "{} of {} cases differ:\n{}", failed.len(), cases.len(), failed.join("\n"));
    let want = BTreeMap::from([("epoch", 113), ("other", 1), ("setup", 12), ("wallet", 57)]);
    assert_eq!(kinds, want);
}

/// `passkeyWallets`' cases, in order on the log's starting state: two
/// passkey wallets bound, each wallet's operation signed by one (its
/// signature and txId are chain-tx's `private_groups_vectors::passkey_wallets`) and
/// run by its handler, CREATE recording it as `payerWallet`, and the
/// group's commits paid from it.
#[test]
fn passkey_wallets() {
    let v = file();
    let log = &v["log"];
    let base_fees = vec![(1, u128_of(&log["b1"])), (2, u128_of(&log["b2"]))];
    let mut w = World::new(&log["start"], u(&log["t0"]), u(&log["slotMs"]), base_fees);
    let cases = v["passkeyWallets"]["cases"].as_array().unwrap();
    let mut failed = Vec::new();
    for c in cases {
        let r = if c.get("setup").is_some() {
            w.apply(c);
            Ok(())
        } else if c.get("tx").is_some() {
            w.epoch(c)
        } else {
            w.wallet(c)
        };
        if let Err(e) = r {
            failed.push(e);
        }
    }
    assert!(failed.is_empty(), "{} of {} cases differ:\n{}", failed.len(), cases.len(), failed.join("\n"));
    assert_eq!(cases.len(), 9);
}

/// The paying wallet's policy read past its bound: walletReserve's state
/// after its first commit, the wallet's AccountPolicy record grown to one
/// byte past the largest version 2 value (4,021 bytes, 48,252 RU), and the
/// locked-wallet commit's bytes: refused 0x1009 naming header field 14,
/// free, nothing written. At 4,020 bytes the read is the bound itself.
#[test]
fn a_paying_wallets_policy_past_its_bound_is_refused_free() {
    assert_eq!(chain_tx::work::policy_read(4_020), chain_tx::wallet_rules::WALLET_POLICY_READ_MAX);
    let v = file();
    let log = &v["log"];
    let wr = &v["walletReserve"];
    let base_fees = vec![(1, u128_of(&log["b1"])), (2, u128_of(&log["b2"]))];
    let mut w = World::new(&wr["start"], u(&log["t0"]), u(&log["slotMs"]), base_fees);
    let cases = wr["cases"].as_array().unwrap();
    let at = |name: &str| cases.iter().position(|c| s(&c["name"]) == name).unwrap();
    for c in &cases[..=at("commitPolicyWalletPays")] {
        let r = if c.get("setup").is_some() {
            w.apply(c);
            Ok(())
        } else if c.get("tx").is_some() {
            w.epoch(c)
        } else {
            w.wallet(c)
        };
        assert_eq!(r, Ok(()), "{}", c["name"]);
    }
    let key = crate::wallet::key(&address(&wr["payingWallet"]));
    let mut grown = w.s.get(&key).unwrap().expect("the paying wallet's policy");
    grown.resize(4_021, 0);
    w.s.set(&key, grown).unwrap();
    let mut case = cases[at("commitLockedWalletPays")].clone();
    case["result"] = serde_json::json!([chain_tx::codes::WORK_EXHAUSTED, 0x010E_0000]);
    case["changes"] = serde_json::json!([]);
    case.as_object_mut().unwrap().remove("fee");
    assert_eq!(w.epoch(&case), Ok(()));
}

/// `worstPrices`: the two heaviest, each on its own state: their opWork,
/// new state and `ruUsed` with one passkey entry; with 15 passkey
/// co-signers and both policy reads; and with every other part at its most
/// (`ruUsedFromRuleVersion17`: the signing wallet's Receivable check, each
/// co-signer a role-8 entry naming a wallet with rules, a tip's MoneySpend,
/// a mode-1 sponsor's part, and REPAIR's co-signing test, REPAIR being
/// EVERYDAY) at 50 and 51 RU a byte, each under 3.2's floor on `maxTxWork`
/// there (`cosign::floor`, 5,990,000 at both).
#[test]
fn worst_prices() {
    let v = file();
    let log = &v["log"];
    let wp = &v["worstPrices"];
    let base_fees = vec![(1, u128_of(&log["b1"])), (2, u128_of(&log["b2"]))];
    // 1.29's co-signers: 15 more passkey entries at their signature and
    // their AddressBinding and Receivable reads, p's AccountPolicy read at
    // its CE maximum and W's at its largest version 2 value.
    let c = &wp["cosigned"];
    let co = u(&c["coSigners"]);
    let per_cosigner = u(&c["sigWorkEach"]) + u(&c["readsEach"]);
    let policies = u(&c["policyReadP"]) + u(&c["policyReadW"]);
    let cosigned = |ru: u64| ru + co * per_cosigner + policies;
    // The other parts: a role-8 co-signer's Receivable check and wallet
    // record in place of its 7,400; the signing wallet's Receivable check,
    // the MoneySpend and the sponsor's part, each with its bytes.
    let other = &wp["otherParts"];
    let receivable = u(&other["receivableCheck"]);
    let role8 = receivable + u(&other["role8WalletRecord"]) - u(&c["readsEach"]);
    let flat = receivable + u(&other["moneySpend"][0]) + u(&other["sponsorMode1"][0]);
    let per_byte = u(&other["moneySpend"][1]) + u(&other["sponsorMode1"][1]);
    for (name, everyday) in [("repair", true), ("restart", false)] {
        let x = &wp[name];
        let mut w = World::new(&x["start"], u(&log["t0"]), u(&log["slotMs"]), base_fees.clone());
        w.hold(&x["leaves"]);
        assert_eq!(w.wallet(&x["case"]), Ok(()), "{name}");
        let ru = u(&x["case"]["ruUsedAtMost"]);
        assert_eq!(cosigned(ru), u(&x["case"]["ruUsedCosigned"]), "{name} co-signed");
        // The case with one passkey entry at k RU a byte, then co-signed,
        // then every other part.
        let state_bytes = work::ENVELOPE_STATE_BYTES + u(&x["case"]["newStateBytes"]);
        let one = |k: u64| u(&x["case"]["opWork"]) + chain_tx::work::WEBAUTHN_SIG_WORK + state_bytes * k;
        assert_eq!(one(50), ru, "{name}");
        let cosign_test = if everyday { u(&other["everydayTest"]) } else { 0 };
        for rate in [50u32, 51] {
            let k = u64::from(rate);
            let most = u(&x["case"]["ruUsedFromRuleVersion17"][format!("stateRuPerByte{rate}").as_str()]);
            assert_eq!(cosigned(one(k)) + flat + co * role8 + per_byte * k + cosign_test, most, "{name} at {rate}");
            assert!(most < chain_tx::cosign::floor(rate), "{name} at {rate}");
        }
    }
    let read = rules(&ids::asset_fake6529()).prices().read();
    assert_eq!(
        (u(&c["coSigners"]), u(&c["sigWorkEach"]), u(&c["readsEach"]), u(&c["policyReadP"]), u(&c["policyReadW"])),
        (
            u64::from(chain_tx::header::MAX_SIGNATURES) - 1,
            chain_tx::work::WEBAUTHN_SIG_WORK,
            2 * read,
            chain_tx::work::POLICY_READ_MAX,
            chain_tx::wallet_rules::WALLET_POLICY_READ_MAX,
        )
    );
    // The parts this crate prices: the Receivable check and the MoneySpend
    // read at the read price, the wallet's record at its largest, a
    // MoneySpend's state bytes and a SponsorUse record's.
    let priced = (
        receivable,
        u(&other["moneySpend"][0]),
        u(&other["role8WalletRecord"]),
        u(&other["moneySpend"][1]),
        u(&other["sponsorMode1"][1]),
    );
    let ours = (
        read,
        read,
        chain_tx::wallet_rules::WALLET_POLICY_READ_MAX,
        chain_tx::holds::MONEY_SPEND_STATE_BYTES,
        chain_tx::work::sponsor::USE_RECORD,
    );
    assert_eq!(priced, ours);
    assert_eq!(u(&wp["maxTxWorkFloor"]), chain_tx::cosign::FLOOR_FLAT);
}

/// `walletReserve`, on a state of its own: a group whose payerWallet holds
/// 1.29's default personal wallet's policy pays its commits from it, locked
/// or not, while it keeps `everydayReserve` after the reservation, the
/// policy read whole at 12 RU a byte in each commit's opWork; a charge that
/// would cross the reserve is refused, free (0x0217, header field 13); a
/// paying wallet with no policy keeps none; and the backup's stop (its
/// handler) leaves the group no cap. Each stop's `safetyStop` is step 9's
/// reading (`private_groups::safety_stop`): the first before the stop
/// runs, free; the others after it, counted. Their signers' verdicts
/// replay through `wallet_rules::judge` (chain-tx's
/// `private_groups_stops`), and the three run through admission and the
/// fee step in tests/private_groups_wallet_stop.rs.
#[test]
fn wallet_reserve() {
    let v = file();
    let log = &v["log"];
    let wr = &v["walletReserve"];
    assert_eq!(rules(&ids::asset_fake6529()).everyday_reserve, u128_of(&wr["everydayReserve"]));
    let base_fees = vec![(1, u128_of(&log["b1"])), (2, u128_of(&log["b2"]))];
    let mut w = World::new(&wr["start"], u(&log["t0"]), u(&log["slotMs"]), base_fees);
    let cases = wr["cases"].as_array().unwrap();
    let stops = wr["stops"].as_array().unwrap();
    let payer = b32(&cases[0]["principal"]);
    let stop_is_free = |w: &World, stop: &Json| -> Result<(), String> {
        let name = s(&stop["name"]);
        let op = body(chain_tx::ops::code::PRIVATE_GROUP_PAYER_SET, &stop["body"]);
        let free = crate::private_groups::safety_stop(&w.s, &payer, &op).map_err(|e| format!("{name}: {e}"))?;
        let checked = stop["allowancesChecked"].as_array().unwrap();
        if Some(free) != stop["safetyStop"].as_bool() || checked.is_empty() != free {
            return Err(format!("{name}: safety stop {free}, the vectors {}", stop["safetyStop"]));
        }
        Ok(())
    };
    let mut failed = Vec::new();
    for c in cases {
        if s(&c["name"]) == "stopByBackup" {
            if let Err(e) = stop_is_free(&w, &stops[0]) {
                failed.push(e);
            }
        }
        let r = if c.get("setup").is_some() {
            w.apply(c);
            Ok(())
        } else if c.get("tx").is_some() {
            w.epoch(c)
        } else {
            w.wallet(c)
        };
        if let Err(e) = r {
            failed.push(e);
        }
    }
    for stop in &stops[1..] {
        if let Err(e) = stop_is_free(&w, stop) {
            failed.push(e);
        }
    }
    assert!(failed.is_empty(), "{} of {} cases differ:\n{}", failed.len(), cases.len(), failed.join("\n"));
    assert_eq!((cases.len(), stops.len()), (15, 3));
}

/// `championPayer`, "No champion", in order on the log's starting state: an
/// identity with one wallet creates a group on its wave and pays for its
/// first commit; then it becomes a champion (its Principal's and its
/// wallet's Receivable's flags), and its CREATE on a second wave, its
/// RESTART and its PAYER_SET at a non-zero cap are each refused 0x3153,
/// detail 0, changing nothing. The group's next commit is refused the same
/// at step 9 (the epoch key's entry through admission and
/// `tx::execute_charged`), free. Its stop at cap 0 runs, a manager takes
/// over as payer, and the commit runs, paid by the manager's wallet.
#[test]
fn champion_payer() {
    let v = file();
    let log = &v["log"];
    let base_fees = vec![(1, u128_of(&log["b1"])), (2, u128_of(&log["b2"]))];
    let mut w = World::new(&log["start"], u(&log["t0"]), u(&log["slotMs"]), base_fees);
    let cases = v["championPayer"].as_array().unwrap();
    let mut failed = Vec::new();
    for c in cases {
        let r = if c.get("setup").is_some() {
            w.apply(c);
            Ok(())
        } else if c.get("tx").is_some() {
            w.epoch(c)
        } else {
            w.wallet(c)
        };
        if let Err(e) = r {
            failed.push(e);
        }
    }
    assert!(failed.is_empty(), "{} of {} cases differ:\n{}", failed.len(), cases.len(), failed.join("\n"));
    let refused: Vec<&str> = cases
        .iter()
        .filter(|c| c.get("result").map(result) == Some(Err(Reject::new(codes::CHAMPION_WALLET))))
        .map(|c| s(&c["name"]))
        .collect();
    assert_eq!(refused, ["createByChampion", "restartByChampion", "payerSetByChampion", "commitPayerChampion"]);
    assert_eq!(cases.len(), 11);
}

// ------------------------------------------------ the section's refusals

/// Every case of `log` the vectors refuse with one of the section's 18
/// codes, 0x2510 to 0x2521, by code, each with its exact code and detail:
/// a body field, header field 2 (the principal: a key-epoch envelope's
/// group), or none.
static REFUSALS: [(&str, Reject); 45] = [
    ("groupAbsent", Reject::header(codes::PRIVATE_GROUP_ABSENT, 2)),
    ("joinerGroupAbsent", Reject::field(codes::PRIVATE_GROUP_ABSENT, 1, 0)),
    ("commitOnRestarted", Reject::header(codes::PRIVATE_GROUP_RESTARTED, 2)),
    ("joinerGroupRestarted", Reject::field(codes::PRIVATE_GROUP_RESTARTED, 1, 0)),
    ("createAfterRestart", Reject::field(codes::WAVE_HAS_GROUP, 1, 0)),
    ("createSecond", Reject::field(codes::WAVE_HAS_GROUP, 1, 0)),
    ("bodyGNotPrincipal", Reject::field(codes::EPOCH_MISMATCH, 1, 0)),
    ("bodyNNotNonce", Reject::field(codes::EPOCH_MISMATCH, 2, 0)),
    ("joinerNNotEpoch", Reject::field(codes::EPOCH_MISMATCH, 2, 0)),
    ("joinerRefSlotStale", Reject::field(codes::REF_SLOT_STALE, 3, 0)),
    ("refSlotGoesBack", Reject::field(codes::REF_SLOT_STALE, 3, 0)),
    ("refSlotNotBelow", Reject::field(codes::REF_SLOT_STALE, 3, 0)),
    ("refSlotTooOld", Reject::field(codes::REF_SLOT_STALE, 3, 0)),
    ("commitWindowFull", Reject::new(codes::COMMIT_WINDOW_FULL)),
    ("commitWindowFull12", Reject::new(codes::COMMIT_WINDOW_FULL)),
    ("commitWindowFull24", Reject::new(codes::COMMIT_WINDOW_FULL)),
    ("joinerWindowFull", Reject::new(codes::COMMIT_WINDOW_FULL)),
    ("repairerWaitsForWindow", Reject::new(codes::COMMIT_WINDOW_FULL)),
    ("proposalIndex8", Reject::field(codes::PROPOSAL_INDEX, 3, 0)),
    ("proposalReplay", Reject::field(codes::PROPOSAL_INDEX, 3, 0)),
    ("proposalSkipsIndex", Reject::field(codes::PROPOSAL_INDEX, 3, 0)),
    ("repairAbsentRecord", Reject::field(codes::REPAIR_TARGET, 2, 0)),
    ("repairFinalRecord", Reject::field(codes::REPAIR_TARGET, 2, 0)),
    ("repairByStranger", Reject::field(codes::REPAIR_NOT_ALLOWED, 1, 0)),
    ("repairInviteByReader", Reject::field(codes::REPAIR_NOT_ALLOWED, 1, 0)),
    ("repairZeroReadGroup", Reject::field(codes::REPAIR_NOT_ALLOWED, 1, 0)),
    ("joinerHourlyMark", Reject::new(codes::GROUP_RATE)),
    ("repairHourlyMark", Reject::new(codes::GROUP_RATE)),
    ("restartSuccessorTooSoon", Reject::new(codes::GROUP_RATE)),
    ("joinerWhileRepairing", Reject::field(codes::KEY_SOURCE, 1, 0)),
    ("repairNoRepairer", Reject::field(codes::KEY_SOURCE, 2, 0)),
    ("repairSameEpochDuringExclusive", Reject::field(codes::KEY_SOURCE, 2, 0)),
    ("commitAfterPayerStops", Reject::new(codes::GROUP_DAY_CAP)),
    ("commitPastCap", Reject::new(codes::GROUP_DAY_CAP)),
    ("proposalPastHalfCap", Reject::new(codes::GROUP_DAY_CAP)),
    ("commitPayerWalletRemoved", Reject::new(codes::GROUP_PAYER_INACTIVE)),
    ("payerInactive", Reject::new(codes::GROUP_PAYER_INACTIVE)),
    ("capAssetMismatch", Reject::new(codes::GROUP_CAP_ASSET)),
    ("commitAfterSwitch", Reject::new(codes::GROUP_CAP_ASSET)),
    ("joinerInviteGroup", Reject::field(codes::GROUP_NOT_PUBLIC, 1, 0)),
    ("joinerNotReader", Reject::field(codes::JOINER_NOT_READER, 1, 0)),
    ("joinerZeroReadGroup", Reject::field(codes::JOINER_NOT_READER, 1, 0)),
    ("repairAboveEpoch", Reject::field(codes::REWIND_TOO_DEEP, 2, 0)),
    ("repairTooDeep", Reject::field(codes::REWIND_TOO_DEEP, 2, 0)),
    ("commitAfterPayEnd", Reject::new(codes::GROUP_PAY_ENDED)),
];

/// `log` run once, every case in order on one state as the `log` test runs
/// them, each case's outcome by its name: `Ok` when the validator's run of
/// it matches the vectors' (`World::epoch`, `World::wallet`), else how it
/// differs. The refusal tests read it.
fn log_outcomes() -> &'static BTreeMap<String, Result<(), String>> {
    static OUTCOMES: std::sync::OnceLock<BTreeMap<String, Result<(), String>>> = std::sync::OnceLock::new();
    OUTCOMES.get_or_init(|| {
        let v = &file()["log"];
        let base_fees = vec![(1, u128_of(&v["b1"])), (2, u128_of(&v["b2"]))];
        let mut w = World::new(&v["start"], u(&v["t0"]), u(&v["slotMs"]), base_fees);
        let mut out = BTreeMap::new();
        for c in v["cases"].as_array().unwrap() {
            let r = if c.get("setup").is_some() {
                w.apply(c);
                Ok(())
            } else if c.get("tx").is_some() {
                w.epoch(c)
            } else if c.get("body").is_some() {
                w.wallet(c)
            } else {
                w.apply(c);
                Ok(())
            };
            out.insert(s(&c["name"]).to_string(), r);
        }
        out
    })
}

/// Every case of `log` the vectors refuse with one of the older codes the
/// section uses, each with its body field: 0x0109 FIELD_BOUND, a
/// `payUntilMs` not after the block's time or more than 365 days on
/// (CREATE's field 8, RESTART's 10, PAYER_SET's 3); 0x010D FIELD_RULE, a
/// manager's PAYER_SET at cap 0 (field 2) and, at step 6, a small-order
/// `nextKey` (KEY_EPOCH_COMMIT's field 6); and 0x1004
/// NOT_AUTHORIZED_FOR_OBJECT (field 1), a CREATE by one not the wave's
/// controller, a RESTART by a reader and a PAYER_SET by one neither the
/// payer nor a manager.
static OLDER_CODES: [(&str, Reject); 10] = [
    ("createUntilNotAfterNow", Reject::field(codes::FIELD_BOUND, 8, 0)),
    ("createUntilTooFar", Reject::field(codes::FIELD_BOUND, 8, 0)),
    ("payerSetUntilNotAfterNow", Reject::field(codes::FIELD_BOUND, 3, 0)),
    ("payerSetUntilTooFar", Reject::field(codes::FIELD_BOUND, 3, 0)),
    ("restartUntilTooFar", Reject::field(codes::FIELD_BOUND, 10, 0)),
    ("payerSetManagerZero", Reject::field(codes::FIELD_RULE, 2, 0)),
    ("smallOrderNextKey", Reject::field(codes::FIELD_RULE, 6, 0)),
    ("createNotController", Reject::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1, 0)),
    ("payerSetByStranger", Reject::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1, 0)),
    ("restartByReader", Reject::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1, 0)),
];

/// The cases `REFUSALS` lists with `code`: `refused_in`.
fn refused(code: u16) {
    refused_in(&REFUSALS, code);
}

/// The cases `table` lists with `code`, at least one: the vectors refuse
/// each with that exact code and its detail, and the validator, running
/// `log` up to it, refuses it the same way.
fn refused_in(table: &[(&str, Reject)], code: u16) {
    let mine: Vec<&(&str, Reject)> = table.iter().filter(|(_, r)| r.code == code).collect();
    assert!(!mine.is_empty(), "no case of 0x{code:04X}");
    let cases = file()["log"]["cases"].as_array().unwrap();
    for (name, want) in mine {
        let case = cases.iter().find(|c| s(&c["name"]) == *name).unwrap_or_else(|| panic!("no case {name}"));
        assert_eq!(result(&case["result"]), Err(*want), "{name}: the vectors");
        assert_eq!(log_outcomes().get(*name), Some(&Ok(())), "{name}: the validator");
    }
}

/// `REFUSALS` is every case of `log` the vectors refuse with one of the
/// section's codes, each once: 45 cases, each of the 18 codes with at
/// least one.
#[test]
fn the_refusals_are_every_case_of_the_log_with_a_group_code() {
    let group_code = |code: u16| (codes::PRIVATE_GROUP_ABSENT..=codes::GROUP_PAY_ENDED).contains(&code);
    let mut logged = Vec::new();
    for c in file()["log"]["cases"].as_array().unwrap() {
        let Some(Err(e)) = c.get("result").map(result) else { continue };
        if group_code(e.code) {
            logged.push((s(&c["name"]), e));
        }
    }
    let mut listed = REFUSALS.to_vec();
    listed.sort_by_key(|(name, _)| *name);
    logged.sort_by_key(|(name, _)| *name);
    assert_eq!(listed, logged);
    assert_eq!((listed.len(), codes::GROUP_PAY_ENDED - codes::PRIVATE_GROUP_ABSENT + 1), (45, 18));
    for code in codes::PRIVATE_GROUP_ABSENT..=codes::GROUP_PAY_ENDED {
        assert!(listed.iter().any(|(_, r)| r.code == code), "no case of 0x{code:04X}");
    }
}

/// 0x2510 PRIVATE_GROUP_ABSENT: no PrivateGroup record for a key-epoch
/// envelope's group (header field 2) or for a wallet operation's `g` (body
/// field 1).
#[test]
fn refuses_private_group_absent() {
    refused(codes::PRIVATE_GROUP_ABSENT);
}

/// 0x2511 PRIVATE_GROUP_RESTARTED: the group no longer ACTIVE, for a
/// key-epoch envelope (header field 2) or a wallet operation (body field 1).
#[test]
fn refuses_private_group_restarted() {
    refused(codes::PRIVATE_GROUP_RESTARTED);
}

/// 0x2512 WAVE_HAS_GROUP: PRIVATE_GROUP_CREATE for a wave that has a group
/// (body field 1).
#[test]
fn refuses_wave_has_group() {
    refused(codes::WAVE_HAS_GROUP);
}

/// 0x2513 EPOCH_MISMATCH: the epoch key's operation with `g` not its
/// principal (body field 1) or `n` not its nonce (body field 2); a joiner's
/// commit with `n` not the epoch (body field 2).
#[test]
fn refuses_epoch_mismatch() {
    refused(codes::EPOCH_MISMATCH);
}

/// 0x2514 REF_SLOT_STALE: `refSlot` not below the block's slot, past
/// REF_MAX_AGE, or below epoch n's (body field 3), for the epoch key's
/// commit and a joiner's.
#[test]
fn refuses_ref_slot_stale() {
    refused(codes::REF_SLOT_STALE);
}

/// 0x2515 COMMIT_WINDOW_FULL: after the window's roll, the window full, for
/// the epoch key's commit and a joiner's (no field).
#[test]
fn refuses_commit_window_full() {
    refused(codes::COMMIT_WINDOW_FULL);
}

/// 0x2516 PROPOSAL_INDEX: KEY_EPOCH_PROPOSAL's `index` not epoch n's
/// proposal count, or not below 8 (body field 3).
#[test]
fn refuses_proposal_index() {
    refused(codes::PROPOSAL_INDEX);
}

/// 0x2517 REPAIR_TARGET: a repair below the epoch whose records m and
/// m + 1 are not both present, or whose record m + 1 is not PENDING or is
/// FINAL (body field 2).
#[test]
fn refuses_repair_target() {
    refused(codes::REPAIR_TARGET);
}

/// 0x2518 REPAIR_NOT_ALLOWED: a repair by p who is no manager and not, in a
/// RULE group with a non-zero read group, a member of it (body field 1).
#[test]
fn refuses_repair_not_allowed() {
    refused(codes::REPAIR_NOT_ALLOWED);
}

/// 0x2519 GROUP_RATE: a joiner's commit or a repair within W_FINAL of p's
/// last (its GroupMark), or a restart before `createdMs + T_EXCL` (no
/// field).
#[test]
fn refuses_group_rate() {
    refused(codes::GROUP_RATE);
}

/// 0x251A KEY_SOURCE: a joiner's commit while the key's source is not
/// EXPORTER (body field 1); a repair at the epoch while the source is not
/// REPAIR or `exclusiveUntilMs` has not passed (body field 2).
#[test]
fn refuses_key_source() {
    refused(codes::KEY_SOURCE);
}

/// 0x251B GROUP_DAY_CAP: the day's spend after its roll and the
/// reservation past the day cap, the whole cap for a commit and half of it
/// for a proposal (no field).
#[test]
fn refuses_group_day_cap() {
    refused(codes::GROUP_DAY_CAP);
}

/// 0x251C GROUP_PAYER_INACTIVE: the payer not an ACTIVE person, or
/// `payerWallet` no longer its wallet (no field).
#[test]
fn refuses_group_payer_inactive() {
    refused(codes::GROUP_PAYER_INACTIVE);
}

/// 0x251D GROUP_CAP_ASSET: the group's cap in another currency than the one
/// in force (no field).
#[test]
fn refuses_group_cap_asset() {
    refused(codes::GROUP_CAP_ASSET);
}

/// 0x251E GROUP_NOT_PUBLIC: a joiner's commit to a group that is not a
/// RULE, PUBLIC one (body field 1).
#[test]
fn refuses_group_not_public() {
    refused(codes::GROUP_NOT_PUBLIC);
}

/// 0x251F JOINER_NOT_READER: a joiner's commit where the wave's read group
/// is zero or p is no member of it (body field 1).
#[test]
fn refuses_joiner_not_reader() {
    refused(codes::JOINER_NOT_READER);
}

/// 0x2520 REWIND_TOO_DEEP: a repair to an m above the epoch or more than
/// REWIND_MAX (24) below it (body field 2).
#[test]
fn refuses_rewind_too_deep() {
    refused(codes::REWIND_TOO_DEEP);
}

/// 0x2521 GROUP_PAY_ENDED: the block's time at or past the group's
/// `payUntilMs` (no field).
#[test]
fn refuses_group_pay_ended() {
    refused(codes::GROUP_PAY_ENDED);
}

// ------------------------------------------------ the older codes

/// `OLDER_CODES` is every case of `log` the vectors refuse with 0x0109,
/// 0x010D or 0x1004, each once: 10 cases, each code with at least one.
#[test]
fn the_older_codes_are_every_case_of_the_log_with_one() {
    let older = [codes::FIELD_BOUND, codes::FIELD_RULE, codes::NOT_AUTHORIZED_FOR_OBJECT];
    let mut logged = Vec::new();
    for c in file()["log"]["cases"].as_array().unwrap() {
        let Some(Err(e)) = c.get("result").map(result) else { continue };
        if older.contains(&e.code) {
            logged.push((s(&c["name"]), e));
        }
    }
    let mut listed = OLDER_CODES.to_vec();
    listed.sort_by_key(|(name, _)| *name);
    logged.sort_by_key(|(name, _)| *name);
    assert_eq!(listed, logged);
    assert_eq!(listed.len(), 10);
    for code in older {
        assert!(listed.iter().any(|(_, r)| r.code == code), "no case of 0x{code:04X}");
    }
}

/// 0x0109 FIELD_BOUND: a `payUntilMs` not after the block's time or more
/// than 365 days on, in CREATE's handler (body field 8), RESTART's (10)
/// and PAYER_SET's (3).
#[test]
fn refuses_field_bound() {
    refused_in(&OLDER_CODES, codes::FIELD_BOUND);
}

/// 0x010D FIELD_RULE: a manager's PAYER_SET at cap 0, in its handler (body
/// field 2); and a small-order `nextKey` at step 6 (body field 6).
#[test]
fn refuses_field_rule() {
    refused_in(&OLDER_CODES, codes::FIELD_RULE);
}

/// 0x1004 NOT_AUTHORIZED_FOR_OBJECT (body field 1), in the handlers: a
/// CREATE by one not the wave's controller, a RESTART by one not a manager
/// and a PAYER_SET by one neither the payer nor a manager.
#[test]
fn refuses_not_authorized_for_object() {
    refused_in(&OLDER_CODES, codes::NOT_AUTHORIZED_FOR_OBJECT);
}
