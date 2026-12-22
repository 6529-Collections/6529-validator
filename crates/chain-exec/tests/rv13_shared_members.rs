//! Rule version 13's two rules on a shared account's member wallets, from
//! the signed bytes on, the block's rule set deciding whatever rule version
//! a header names. A is a plain wallet; W the default wallet of the passkey
//! P, the code B and the contact R.
//!
//! The helper rule (P61 1.36): a member wallet's contact counts for no
//! member. On S, ALL [A, W] for money, its rules and recovery, A starts
//! S's recovery with R for W:
//! - under rule version 12's rule set R counts for W, whose RECOVERY
//!   (B or R) it meets, and the recovery is admitted;
//! - the same bytes, their header naming rule version 12, are refused at
//!   step 9 in a block whose rule set is rule version 13's, 0x0205 naming
//!   R's entry, and free: admission refuses them, and taken under rule
//!   version 12 they run as inadmissible, nothing written;
//! - B in R's place counts for W under both.
//!
//! The shared cancel rule (P61 1.5, 1.29 and 1.36, `shared_cancels`): a
//! POLICY_CANCEL that counts a member through its STOP rule needs a change
//! of its kind waiting in the account's record, and a kind 4 cancel, of a
//! control change a shared account never holds, is refused. The
//! `sharedCancels` cases of the reference's `vectors-passkeys.json` (made
//! by `vectors_passkeys.py` from `passkeys.py`'s `shared_cancel`, at
//! the reference, the file's sha256 e838254a...da8fd31575), replayed
//! at rule versions 12 and 13 on an account whose POLICY rule the signers
//! meet: step 9's verdict, the handler's, the detail, whether the fee was
//! taken, who paid it (the account, or its member W when the account can't
//! cover it) and whether it counted against W's own allowance. The vendored
//! `vectors-passkeys.json` carries the group from row 15's pin (the network
//! draft A), unchanged at the pin; its bytes are here too
//! (`SHARED_CANCELS`), and a test holds the two equal.
//! Beside them, a member counted through a co-signer rather than at entry
//! 0.

use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
use chain_exec::tdh::{HeldLists, Lists};
use chain_exec::typed::{
    self, AccountPolicy, IdentityImport, Meta, PendingPolicy, Principal, Proposal, ProposalCount, TdhDay,
};
use chain_exec::wallet::{self, WalletRecord};
use chain_exec::{policy, tx, Block, EntryOrdinal, Env, Executed, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::{records, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{BalanceTransfer, Op, PolicyCancel, CANCEL_CONTROL, CANCEL_PROPOSAL, RECIPIENT_ADDRESS};
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::versions;
use chain_tx::wallet_rules::WalletPolicy;
use serde_json::{json, Value as Json};

const NETWORK: B32 = [0x7d; 32];
const S: B32 = [0x5b; 32];
/// The vectors' shared account: ANY [A, W] for money, its rules and
/// recovery, so W alone (by B, its STOP) or A alone meets its POLICY rule.
const SV: B32 = [0x5e; 32];
/// The proposal a kind 3 cancel names.
const PROPOSAL: B32 = [3; 32];
const T0: u64 = 1_800_000_000_000;
const DAY_MS: u64 = 86_400_000;
const ONE: u128 = 1_000_000_000_000_000_000;

/// `vectors-passkeys.json`'s `sharedCancels`, one
/// case a line.
const SHARED_CANCELS: &str = r#"[
 {"id": "kind 1, S's WEAKENING waits", "principal": "S", "kind": 1, "t": 1764720000000, "signers": "W's B (STOP)", "pending": {"kind": "WEAKENING", "appliesAtMs": 1764892800000}, "proposalOpen": false, "accountPays": true, "ruleVersion12": {"expect": "admitted", "handler": null, "detail": null, "charged": true, "paidBy": "S", "countedForW": false}, "ruleVersion13": {"expect": "admitted", "handler": null, "detail": null, "charged": true, "paidBy": "S", "countedForW": false}},
 {"id": "kind 1, nothing waits", "principal": "S", "kind": 1, "t": 1764720000000, "signers": "W's B (STOP)", "pending": null, "proposalOpen": false, "accountPays": true, "ruleVersion12": {"expect": "admitted", "handler": "0x1002", "detail": "0x00010000", "charged": true, "paidBy": "S", "countedForW": false}, "ruleVersion13": {"expect": "0x1002", "handler": null, "detail": "0x00010000", "charged": false, "paidBy": null, "countedForW": false}},
 {"id": "kind 2, S's RECOVERY waits", "principal": "S", "kind": 2, "t": 1764720000000, "signers": "W's B (STOP)", "pending": {"kind": "RECOVERY", "appliesAtMs": 1767312000000}, "proposalOpen": false, "accountPays": true, "ruleVersion12": {"expect": "admitted", "handler": null, "detail": null, "charged": true, "paidBy": "S", "countedForW": false}, "ruleVersion13": {"expect": "admitted", "handler": null, "detail": null, "charged": true, "paidBy": "S", "countedForW": false}},
 {"id": "kind 2, nothing waits", "principal": "S", "kind": 2, "t": 1764720000000, "signers": "W's B (STOP)", "pending": null, "proposalOpen": false, "accountPays": true, "ruleVersion12": {"expect": "admitted", "handler": "0x1002", "detail": "0x00010000", "charged": true, "paidBy": "S", "countedForW": false}, "ruleVersion13": {"expect": "0x1002", "handler": null, "detail": "0x00010000", "charged": false, "paidBy": null, "countedForW": false}},
 {"id": "kind 1, a RECOVERY waits: not its kind", "principal": "S", "kind": 1, "t": 1764720000000, "signers": "W's B (STOP)", "pending": {"kind": "RECOVERY", "appliesAtMs": 1767312000000}, "proposalOpen": false, "accountPays": true, "ruleVersion12": {"expect": "admitted", "handler": "0x1002", "detail": "0x00010000", "charged": true, "paidBy": "S", "countedForW": false}, "ruleVersion13": {"expect": "0x1002", "handler": null, "detail": "0x00010000", "charged": false, "paidBy": null, "countedForW": false}},
 {"id": "kind 2, S's RECOVERY came due at t: in force, nothing waits", "principal": "S", "kind": 2, "t": 1764720000000, "signers": "W's B (STOP)", "pending": {"kind": "RECOVERY", "appliesAtMs": 1764720000000}, "proposalOpen": false, "accountPays": true, "ruleVersion12": {"expect": "admitted", "handler": "0x1002", "detail": "0x00010000", "charged": true, "paidBy": "S", "countedForW": false}, "ruleVersion13": {"expect": "0x1002", "handler": null, "detail": "0x00010000", "charged": false, "paidBy": null, "countedForW": false}},
 {"id": "kind 1, nothing waits, S can't cover the fee: W pays", "principal": "S", "kind": 1, "t": 1764720000000, "signers": "W's B (STOP)", "pending": null, "proposalOpen": false, "accountPays": false, "ruleVersion12": {"expect": "admitted", "handler": "0x1002", "detail": "0x00010000", "charged": true, "paidBy": "W", "countedForW": false}, "ruleVersion13": {"expect": "0x1002", "handler": null, "detail": "0x00010000", "charged": false, "paidBy": null, "countedForW": false}},
 {"id": "kind 3, no open proposal of S's, S pays", "principal": "S", "kind": 3, "t": 1764720000000, "signers": "W's B (STOP)", "pending": null, "proposalOpen": false, "accountPays": true, "ruleVersion12": {"expect": "admitted", "handler": "0x1002", "detail": "0x00020000", "charged": true, "paidBy": "S", "countedForW": false}, "ruleVersion13": {"expect": "admitted", "handler": "0x1002", "detail": "0x00020000", "charged": true, "paidBy": "S", "countedForW": false}},
 {"id": "kind 3, no open proposal of S's, W pays", "principal": "S", "kind": 3, "t": 1764720000000, "signers": "W's B (STOP)", "pending": null, "proposalOpen": false, "accountPays": false, "ruleVersion12": {"expect": "admitted", "handler": "0x1002", "detail": "0x00020000", "charged": true, "paidBy": "W", "countedForW": false}, "ruleVersion13": {"expect": "admitted", "handler": "0x1002", "detail": "0x00020000", "charged": true, "paidBy": "W", "countedForW": true}},
 {"id": "kind 3, S's proposal open, W pays", "principal": "S", "kind": 3, "t": 1764720000000, "signers": "W's B (STOP)", "pending": null, "proposalOpen": true, "accountPays": false, "ruleVersion12": {"expect": "admitted", "handler": null, "detail": null, "charged": true, "paidBy": "W", "countedForW": false}, "ruleVersion13": {"expect": "admitted", "handler": null, "detail": null, "charged": true, "paidBy": "W", "countedForW": true}},
 {"id": "kind 1, nothing waits, only members with no wallet policy sign: 1.9's handler check", "principal": "S", "kind": 1, "t": 1764720000000, "signers": "members with no wallet policy", "pending": null, "proposalOpen": false, "accountPays": true, "ruleVersion12": {"expect": "admitted", "handler": "0x1002", "detail": "0x00010000", "charged": true, "paidBy": "S", "countedForW": false}, "ruleVersion13": {"expect": "admitted", "handler": "0x1002", "detail": "0x00010000", "charged": true, "paidBy": "S", "countedForW": false}},
 {"id": "W's soloStop member alone, S's RECOVERY waits: W misses STOP", "principal": "S", "kind": 2, "t": 1764720000000, "signers": "W's soloStop member P", "pending": {"kind": "RECOVERY", "appliesAtMs": 1767312000000}, "proposalOpen": false, "accountPays": true, "ruleVersion12": {"expect": "0x0212", "handler": null, "detail": "0x02000000", "charged": false, "paidBy": null, "countedForW": false}, "ruleVersion13": {"expect": "0x0212", "handler": null, "detail": "0x02000000", "charged": false, "paidBy": null, "countedForW": false}},
 {"id": "kind 1, nothing waits, its header naming rule version 12: as the block's rule version says", "principal": "S", "kind": 1, "t": 1764720000000, "signers": "W's B (STOP)", "pending": null, "proposalOpen": false, "accountPays": true, "headerRuleVersion": 12, "ruleVersion12": {"expect": "admitted", "handler": "0x1002", "detail": "0x00010000", "charged": true, "paidBy": "S", "countedForW": false}, "ruleVersion13": {"expect": "0x1002", "handler": null, "detail": "0x00010000", "charged": false, "paidBy": null, "countedForW": false}},
 {"id": "kind 4, a control change S never holds, S pays", "principal": "S", "kind": 4, "t": 1764720000000, "signers": "W's B (STOP)", "pending": null, "proposalOpen": false, "accountPays": true, "ruleVersion12": {"expect": "admitted", "handler": "0x1002", "detail": "0x00020000", "charged": true, "paidBy": "S", "countedForW": false}, "ruleVersion13": {"expect": "0x1002", "handler": null, "detail": "0x00020000", "charged": false, "paidBy": null, "countedForW": false}},
 {"id": "kind 4, a control change S never holds, W pays", "principal": "S", "kind": 4, "t": 1764720000000, "signers": "W's B (STOP)", "pending": null, "proposalOpen": false, "accountPays": false, "ruleVersion12": {"expect": "admitted", "handler": "0x1002", "detail": "0x00020000", "charged": true, "paidBy": "W", "countedForW": false}, "ruleVersion13": {"expect": "0x1002", "handler": null, "detail": "0x00020000", "charged": false, "paidBy": null, "countedForW": false}},
 {"id": "kind 4, only members with no wallet policy sign", "principal": "S", "kind": 4, "t": 1764720000000, "signers": "members with no wallet policy", "pending": null, "proposalOpen": false, "accountPays": true, "ruleVersion12": {"expect": "admitted", "handler": "0x1002", "detail": "0x00020000", "charged": true, "paidBy": "S", "countedForW": false}, "ruleVersion13": {"expect": "0x1002", "handler": null, "detail": "0x00020000", "charged": false, "paidBy": null, "countedForW": false}}
]"#;

fn wallet(name: &str) -> Wallet {
    Wallet::from_seed(format!("rv13 helper members wallet {name}").as_bytes())
}
fn a() -> Wallet {
    wallet("A")
}
fn w() -> Wallet {
    wallet("W")
}
fn p() -> Wallet {
    wallet("P")
}
fn code() -> Wallet {
    wallet("B")
}
fn r() -> Wallet {
    wallet("R")
}

fn cur() -> B32 {
    chain_tx::ids::asset_fake6529()
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}

fn key(kind: u8, x: &Wallet) -> PolicyMember {
    PolicyMember { kind, id: x.key_id() }
}

/// S's policy: MONEY, POLICY and RECOVERY each ALL [A, W].
fn s_policy() -> Policy {
    a_and_w(node::ALL)
}

/// MONEY, POLICY and RECOVERY each `op` [A, W].
fn a_and_w(op: u8) -> Policy {
    let both = || vec![m(0), m(1), PolicyNode::new(op, vec![0, 1], vec![])];
    Policy::from_rules(
        vec![key(MEMBER_WALLET, &a()), key(MEMBER_WALLET, &w())],
        vec![(class::MONEY, both()), (class::POLICY, both()), (class::RECOVERY, both())],
    )
}

/// W's own rules, the default wallet's: EVERYDAY P; MONEY ALL [P, B];
/// POLICY ALL [P, ANY [B, R]]; RECOVERY ANY [B, R]; STOP ANY [B, ALL [P,
/// R]]; R a HELPER.
fn w_policy() -> WalletPolicy {
    let all = |of: &[u8]| PolicyNode::new(node::ALL, of.to_vec(), vec![]);
    let any = |of: &[u8]| PolicyNode::new(node::ANY, of.to_vec(), vec![]);
    WalletPolicy::from_rules(
        vec![key(MEMBER_WALLET, &p()), key(MEMBER_WALLET, &code()), key(MEMBER_HELPER, &r())],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), m(2), any(&[1, 2]), all(&[0, 3])]),
            (class::RECOVERY, vec![m(1), m(2), any(&[0, 1])]),
            (class::EVERYDAY, vec![m(0)]),
            (class::STOP, vec![m(1), m(0), m(2), all(&[1, 2]), any(&[0, 3])]),
        ],
        100 * ONE,
        7,
    )
}

/// Rule version 12's rule set from the table: row 7's rule set raised to
/// rule version 12, with rule version 12's definition
/// (`versions::definition(12)`, row 12's) and the params of rows 8 to 11's
/// entries, as the entries raising to them put them in force; rule version
/// 12's keys are the registry's. A member wallet's own rules count there
/// (`Rules::shared_signers_by_wallet_rules`).
fn twelve() -> Rules {
    let mut r = Rules { version: 12, ..Rules::row7_preview(NETWORK) };
    r.define(versions::definition(12).expect("the table's rule version 12"));
    for row in 8..=11 {
        r.apply_params(&versions::entry_params(row).expect("a row's entry")).expect("the row's entry applies");
    }
    assert!(r.shared_signers_by_wallet_rules() && !r.helpers_never_count_for_members());
    r
}

/// Rule version 13's: the table's row 13 (`versions::definition(13)`),
/// whose define sets the helper rule (`member_helpers::open`) and the
/// shared cancel rule (`shared_cancels::open`), at rule version 13, with
/// `twelve`'s values.
fn thirteen() -> Rules {
    let mut r = Rules { version: 13, ..Rules::row7_preview(NETWORK) };
    r.define(versions::definition(13).expect("the table's rule version 13"));
    for row in 8..=11 {
        r.apply_params(&versions::entry_params(row).expect("a row's entry")).expect("the row's entry applies");
    }
    assert!(r.shared_signers_by_wallet_rules() && r.helpers_never_count_for_members());
    assert!(r.shared_cancels_need_waiting() && !twelve().shared_cancels_need_waiting());
    r
}

/// Both imports done and the day of `t` applied with an empty wallet list;
/// A's address and W's 50 coins each, W under `w_policy`, every key
/// proven. No shared account yet (`account`).
fn world_at(t: u64) -> (State, HeldLists) {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    for x in [a(), w(), p(), code(), r()] {
        records::write(&mut s, &keys::receivable(&x.address()), vec![]).unwrap();
    }
    wallet::put(&mut s, &w().address(), &WalletRecord::first(w_policy()), false).unwrap();
    for x in [a(), w()] {
        chain_exec::money::credit(&mut s, HolderKind::Address, &x.key_id(), &cur(), 50 * ONE).unwrap();
    }
    let day = u32::try_from(t / DAY_MS).unwrap();
    let mut held = HeldLists::new();
    let lists = held.insert_lists(day, Lists::default()).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: day }).unwrap();
    let td = TdhDay { wallet_root: lists.wallet_root, ..TdhDay::default() };
    typed::put(&mut s, &keys::tdh_day(day), &td).unwrap();
    (s, held)
}

/// Shared account `id` under `pol`, holding `coins`, with `pending`
/// waiting in its record.
fn account(s: &mut State, id: B32, pol: Policy, coins: u128, pending: Option<PendingPolicy>) {
    let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(s, &keys::principal(&id), &sp).unwrap();
    policy::put(s, &id, &AccountPolicy { policy: pol, pending, seq: 0 }).unwrap();
    if coins > 0 {
        chain_exec::money::credit(s, HolderKind::Principal, &id, &cur(), coins).unwrap();
    }
}

/// `world_at`'s at T0, with S under `s_policy` holding 100 coins and
/// nothing waiting.
fn world() -> (State, HeldLists) {
    let (mut s, held) = world_at(T0);
    account(&mut s, S, s_policy(), 100 * ONE, None);
    (s, held)
}

/// S's RECOVERY_START to its own policy, its header naming rule version
/// 12: A signs entry 0 (keyId A), `co` co-signs.
fn start(co: &Wallet) -> Vec<u8> {
    let op = Op::RecoveryStart(s_policy());
    signed(&Signing { p: S, op: &op, key_id: &a(), by: &a(), co: &[co], header: 12, t: T0 })
}

/// A transaction to sign: `op` for `p`, keyId `key_id`'s, entry 0 signed by
/// `by` (a key of `key_id`'s wallet policy when it holds one), `co`
/// co-signing, its header naming rule version `header`, valid from `t`
/// for a minute.
struct Signing<'a> {
    p: B32,
    op: &'a Op,
    key_id: &'a Wallet,
    by: &'a Wallet,
    co: &'a [&'a Wallet],
    header: u32,
    t: u64,
}

fn signed(x: &Signing<'_>) -> Vec<u8> {
    let header = TxHeader {
        rule_version: x.header,
        principal: x.p,
        key_type: 1,
        key_id: x.key_id.key_id(),
        nonce: 0,
        not_before: x.t,
        expires_at: x.t + 60_000,
        fee_mode: 3,
        max_fee: 20 * ONE,
        max_work: 3_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: NETWORK,
        header,
        op_type: x.op.code(),
        op_version: 1,
        body: x.op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    let mut co = x.co.to_vec();
    co.sort_by_key(|c| c.address());
    tx.signatures = std::iter::once(x.by.entry(&id)).chain(co.iter().map(|c| c.cosigner_entry(&id))).collect();
    tx.encode().unwrap()
}

/// The helper rule's block, at T0.
fn block() -> Block {
    Block { height: 9, time_ms: T0 + 1_000 }
}

/// Steps 1 to 8 and step 9's signer check under `rules`, as admission runs
/// them in `blk`: the refusal, if any.
fn admitted(s: &State, rules: &Rules, bytes: &[u8], blk: &Block) -> Result<(), Reject> {
    match tx::admit_signed_at(s, bytes, rules, blk, &Native) {
        Ok(_) => Ok(()),
        Err(Fail::Rule(r)) => Err(r),
        Err(Fail::Stop(e)) => panic!("{e}"),
    }
}

/// Admitted under `admit`, then steps 9 and 10 with section 6's fee step in
/// block `blk` whose rule set is `run`: what ran, or the refusal of a
/// transaction step 9 doesn't admit, which is free.
fn charged(
    s: &State,
    held: &HeldLists,
    admit: &Rules,
    run: &Rules,
    bytes: &[u8],
    blk: &Block,
) -> Result<Executed, Reject> {
    charged_paid(s, held, admit, run, bytes, blk).0
}

/// `charged`, with the member wallet the fee step charged in place of a
/// short account, if any: `None` when the fee step charged no member, the
/// transaction refused before it included.
fn charged_paid(
    s: &State,
    held: &HeldLists,
    admit: &Rules,
    run: &Rules,
    bytes: &[u8],
    blk: &Block,
) -> (Result<Executed, Reject>, Option<[u8; 20]>) {
    let (adm, signers) = match tx::admit_signed_at(s, bytes, admit, blk, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(r)) => return (Err(r), None),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let fee_rules = FeeRules::v1();
    let base = vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)];
    let fees = BlockFees { fee_rules: &fee_rules, base_fees: base, ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let step = FeeStep::new(&fees, signers.fee_allowance, run);
    let params = Params::new(run.clone());
    let env = Env { block: *blk, params: &params, tdh: held, entry_ordinal: &EntryOrdinal::new() };
    let out = match tx::execute_charged(s, &env, &adm, &signers.cosigners, &step).unwrap() {
        TxOutcome::Executed(e) => Ok(e),
        TxOutcome::Inadmissible(r) => Err(r),
    };
    (out, step.wallet())
}

#[test]
fn a_contact_counts_for_its_member_only_in_a_block_before_rule_version_13() {
    let (s, held) = world();
    let (twelve, thirteen) = (twelve(), thirteen());
    let at_r = Reject::signatures(codes::KEY_NOT_BOUND, 2);
    let with_r = start(&r());
    let blk = block();
    // Rule version 12's block: R counts for W, and the recovery runs.
    assert_eq!(admitted(&s, &twelve, &with_r, &blk), Ok(()), "R for W at 12");
    let ran = charged(&s, &held, &twelve, &twelve, &with_r, &blk).map(|e| e.code);
    assert_eq!(ran, Ok(0), "R for W at 12 starts it");
    // Rule version 13's block decides, whatever the header names: refused
    // at step 9, by admission and by the block that took it under 12.
    assert_eq!(admitted(&s, &thirteen, &with_r, &blk), Err(at_r), "R for W at 13");
    let ran = charged(&s, &held, &twelve, &thirteen, &with_r, &blk).map(|e| e.code);
    assert_eq!(ran, Err(at_r), "taken at 12, run at 13");
    // W's own B counts at both.
    let with_b = start(&code());
    for (rules, at) in [(&twelve, 12), (&thirteen, 13)] {
        assert_eq!(admitted(&s, rules, &with_b, &blk), Ok(()), "B for W, rule version {at}");
        let ran = charged(&s, &held, rules, rules, &with_b, &blk).map(|e| e.code);
        assert_eq!(ran, Ok(0), "B for W starts it, rule version {at}");
    }
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("a string: {j}"))
}

fn flag(j: &Json) -> bool {
    j.as_bool().unwrap_or_else(|| panic!("a bool: {j}"))
}

fn number(j: &Json) -> u64 {
    j.as_u64().unwrap_or_else(|| panic!("a number: {j}"))
}

/// The case's world at its time `t`: SV holding 100 coins, or none where
/// it can't cover the fee, with the case's change waiting and, where the
/// case says so, an open proposal of SV's (`PROPOSAL`); W's soloStop
/// member P where P signs alone.
fn case_world(case: &Json) -> (State, HeldLists) {
    let (mut st, held) = world_at(number(&case["t"]));
    let pol = a_and_w(node::ANY);
    let pending = match &case["pending"] {
        Json::Null => None,
        c => {
            let kind = match s(&c["kind"]) {
                "WEAKENING" => PendingPolicy::WEAKENING,
                "RECOVERY" => PendingPolicy::RECOVERY,
                other => panic!("a change kind the group doesn't use: {other}"),
            };
            Some(PendingPolicy { kind, policy: pol.clone(), applies_at_ms: number(&c["appliesAtMs"]) })
        }
    };
    let coins = if flag(&case["accountPays"]) { 100 * ONE } else { 0 };
    account(&mut st, SV, pol, coins, pending);
    if flag(&case["proposalOpen"]) {
        let policy_hash = [7; 32];
        let action = BalanceTransfer {
            asset_id: cur(),
            amount: ONE,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: a().key_id(),
            memo: ZERO32,
        };
        let open = Proposal {
            account: SV,
            non_member_creator: ZERO32,
            rule_version: 12,
            op_type: 0x0901,
            action,
            policy_hash,
            snapshot_day: 0,
            wallet_root: ZERO32,
            snapshot_total: 0,
            created_ms: number(&case["t"]),
            expires_ms: number(&case["t"]) + 10 * DAY_MS,
            queued_ms: 0,
            status: Proposal::OPEN,
            member_bits: 0,
            sums: vec![],
            approvals: 0,
        };
        typed::put(&mut st, &keys::proposal(&PROPOSAL), &open).unwrap();
        typed::put(&mut st, &keys::proposal_count(&SV, &policy_hash, &ZERO32), &ProposalCount { open: 1 }).unwrap();
    }
    if s(&case["signers"]) == "W's soloStop member P" {
        wallet::put(&mut st, &w().address(), &WalletRecord::first(w_policy().with_solo_stop(0)), false).unwrap();
    }
    (st, held)
}

/// The case's cancel, its header naming `header`, of the proposal or
/// control change `PROPOSAL` for kinds 3 and 4: keyId and entry 0 by
/// the case's signers, W's B or W's soloStop member P for W (keyId W), or A
/// alone, a member with no wallet policy (keyId A).
fn case_cancel(case: &Json, header: u32) -> Vec<u8> {
    let kind = u8::try_from(number(&case["kind"])).unwrap();
    let proposal_id = if matches!(kind, CANCEL_PROPOSAL | CANCEL_CONTROL) { PROPOSAL } else { ZERO32 };
    let op = Op::PolicyCancel(PolicyCancel { kind, proposal_id });
    let (key_id, by) = match s(&case["signers"]) {
        "W's B (STOP)" => (w(), code()),
        "W's soloStop member P" => (w(), p()),
        "members with no wallet policy" => (a(), a()),
        other => panic!("signers the group doesn't use: {other}"),
    };
    signed(&Signing { p: SV, op: &op, key_id: &key_id, by: &by, co: &[], header, t: number(&case["t"]) })
}

/// What a case's cancel did under `rules`, in the vectors' fields: step
/// 9's verdict, the handler's refusal and the detail, whether the fee was
/// taken, from whom (SV's balance or W's address, by which fell), and
/// whether it counted against W's own allowance (W's FeeSpend written).
fn outcome(st: &State, held: &HeldLists, rules: &Rules, bytes: &[u8], blk: &Block) -> Json {
    let hex = |code: u16| Json::from(format!("0x{code:04X}"));
    let detail = |d: u32| Json::from(format!("0x{d:08X}"));
    match charged(st, held, rules, rules, bytes, blk) {
        Err(r) => json!({ "expect": hex(r.code), "handler": null, "detail": detail(r.detail),
                          "charged": false, "paidBy": null, "countedForW": false }),
        Ok(e) => {
            let mut after = st.fork();
            after.apply(&e.diff).unwrap();
            let held_by =
                |x: &State, kind: HolderKind, id: &B32| chain_exec::money::balance(x, kind, id, &cur()).unwrap();
            let fell = |kind: HolderKind, id: &B32| held_by(&after, kind, id) < held_by(st, kind, id);
            let paid_by = match (fell(HolderKind::Principal, &SV), fell(HolderKind::Address, &w().key_id())) {
                (true, false) => "S",
                (false, true) => "W",
                other => panic!("the fee came from {other:?} (SV, W)"),
            };
            let spend = |x: &State| chain_state::state::StateView::get(x, &keys::fee_spend(&w().key_id())).unwrap();
            assert_eq!(spend(st), None, "W's FeeSpend before");
            let (handler, d) = match e.code {
                0 => (Json::Null, Json::Null),
                c => (hex(c), detail(e.detail)),
            };
            json!({ "expect": "admitted", "handler": handler, "detail": d, "charged": true,
                    "paidBy": paid_by, "countedForW": spend(&after).is_some() })
        }
    }
}

/// Each `sharedCancels` case in a block of rule version 12 and of 13, its
/// header naming the block's rule version or the case's
/// `headerRuleVersion`. A case that names 12 in a rule version 13 block
/// reads as the others do: the block's rule set decides. S's empty cancel through W's STOP is admitted and
/// charged (to S, or uncounted to W) at 12 and refused 0x1002 naming field
/// 1, free, at 13; a cancel that finds its kind waiting runs at both; kind
/// 3 runs at both, counted against W from 13 when W pays; a cancel only A
/// signs keeps the handler's check; W's soloStop member alone is short of
/// W's STOP at both (0x0212); a kind 4 cancel, by W's B with S or W paying
/// or by A alone, is admitted and its handler's to refuse at 12, and
/// refused 0x1002 naming field 2, free, at 13.
#[test]
fn each_shared_cancel_case_is_admitted_charged_and_paid_as_its_vector_says() {
    let group: Json = serde_json::from_str(SHARED_CANCELS).unwrap();
    let cases = group.as_array().unwrap();
    assert_eq!(cases.len(), 16, "the group's cases");
    let fields = [
        "id",
        "principal",
        "kind",
        "t",
        "signers",
        "pending",
        "proposalOpen",
        "accountPays",
        "headerRuleVersion",
        "ruleVersion12",
        "ruleVersion13",
    ];
    let (twelve, thirteen) = (twelve(), thirteen());
    for case in cases {
        let id = s(&case["id"]);
        let unknown: Vec<&String> =
            case.as_object().unwrap().keys().filter(|k| !fields.contains(&k.as_str())).collect();
        assert!(unknown.is_empty(), "{id}: fields the replay doesn't read: {unknown:?}");
        assert_eq!(s(&case["principal"]), "S", "{id}");
        let blk = Block { height: 9, time_ms: number(&case["t"]) };
        for (rules, rule_version) in [(&twelve, 12u32), (&thirteen, 13)] {
            // The block's own rule version (12 for both rule sets here, as
            // `thirteen` keeps it), or the case's.
            let header = case["headerRuleVersion"].as_u64().map_or(rules.version, |v| u32::try_from(v).unwrap());
            let (st, held) = case_world(case);
            let got = outcome(&st, &held, rules, &case_cancel(case, header), &blk);
            assert_eq!(got, case[format!("ruleVersion{rule_version}").as_str()], "{id}, rule version {rule_version}");
        }
        // One rule version 12 admits and 13 refuses, taken under 12 and run
        // in a block of 13: refused the same at execution's step 9, before
        // the fee step, so no member is charged and nothing is written.
        let (at12, at13) = (&case["ruleVersion12"], &case["ruleVersion13"]);
        if s(&at12["expect"]) == "admitted" && s(&at13["expect"]) != "admitted" {
            let (st, held) = case_world(case);
            let header = case["headerRuleVersion"].as_u64().map_or(twelve.version, |v| u32::try_from(v).unwrap());
            let code = u16::try_from(hex_number(s(&at13["expect"]))).unwrap();
            let refused = Reject { code, detail: hex_number(s(&at13["detail"])) };
            let (out, paid) = charged_paid(&st, &held, &twelve, &thirteen, &case_cancel(case, header), &blk);
            assert_eq!((out.map(|e| e.code), paid), (Err(refused), None), "{id}: taken at 12, run at 13");
        }
    }
}

fn hex_number(t: &str) -> u32 {
    u32::from_str_radix(t.trim_start_matches("0x"), 16).unwrap_or_else(|_| panic!("a hex number: {t}"))
}

/// The record's change kinds a cancel finds are the record's own numbers:
/// chain-tx's `shared_cancels::WAITING_WEAKENING` and `WAITING_RECOVERY`,
/// which step 9 reads, are the handler's `PendingPolicy` kinds.
#[test]
fn the_cancel_rule_reads_the_records_own_change_kinds() {
    use chain_tx::shared_cancels::{WAITING_RECOVERY, WAITING_WEAKENING};
    assert_eq!((WAITING_WEAKENING, WAITING_RECOVERY), (PendingPolicy::WEAKENING, PendingPolicy::RECOVERY));
}

/// Where the vendored `vectors-passkeys.json` carries `sharedCancels`, it
/// is this replay's literal: a re-pin that changes the group fails here
/// until the literal follows it.
#[test]
fn the_vendored_vectors_hold_the_replayed_group_or_none() {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-passkeys.json", env!("CARGO_MANIFEST_DIR"));
    let file: Json = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    if let Some(group) = file.get("sharedCancels") {
        assert_eq!(group, &serde_json::from_str::<Json>(SHARED_CANCELS).unwrap(), "the vendored group");
    }
}

/// A member counted through a co-signer: on S, ALL [A, W], A signs entry
/// 0 (keyId A) and W's B co-signs, counting W through its STOP. A cancel
/// of S's recovery with nothing waiting is admitted at 12 and charged to
/// S, its handler refusing it (0x1002 naming field 1); at 13 step 9
/// refuses it, 0x1002 naming field 1, by admission and by a block of 13
/// that took it under 12, no member charged.
#[test]
fn a_cancel_whose_member_counts_through_a_co_signer_needs_its_kind_waiting_from_rule_version_13() {
    let (s, held) = world();
    let (twelve, thirteen) = (twelve(), thirteen());
    let nothing = Reject::field(codes::NOT_FOUND, 1, 0);
    let op = Op::PolicyCancel(PolicyCancel { kind: chain_tx::ops::CANCEL_RECOVERY, proposal_id: ZERO32 });
    let co_signed = signed(&Signing { p: S, op: &op, key_id: &a(), by: &a(), co: &[&code()], header: 12, t: T0 });
    let blk = block();
    assert_eq!(admitted(&s, &twelve, &co_signed, &blk), Ok(()), "admitted at 12");
    let ran = charged(&s, &held, &twelve, &twelve, &co_signed, &blk).expect("admitted at 12");
    assert_eq!((ran.code, ran.detail), (nothing.code, nothing.detail), "charged at 12, its handler refusing");
    assert_eq!(admitted(&s, &thirteen, &co_signed, &blk), Err(nothing), "refused at 13");
    let (out, paid) = charged_paid(&s, &held, &twelve, &thirteen, &co_signed, &blk);
    assert_eq!((out.map(|e| e.code), paid), (Err(nothing), None), "taken at 12, run at 13");
}
