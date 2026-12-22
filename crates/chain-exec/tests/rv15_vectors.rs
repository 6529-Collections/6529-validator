//! The spec's vectors for shared account rule changes by proposal and
//! member approvals (P61, "Shared account rule changes by proposal, and
//! member approvals: rule version 15", proposed): chain-tx's copy of
//! vectors-proposal-actions.json, made by the reference's
//! vectors_proposal_actions.py over proposals.py, replayed through this
//! crate from signed bytes with section 6's fee step.
//!
//! **What is replayed.** Each log is a list of steps over one world: a
//! transaction (its wallet, keys, principal, lane and body, its action
//! named by `actionHash`), its verdict (the stage that refused it, step 9
//! free or the handler charged; code and detail; whether the charge counts
//! against the wallet's daily fee allowance), and the records after it.
//! The world is the reference builder's (`world()` and each log's setup),
//! rebuilt here. A step the file carries no transaction for (the class
//! log's creates, S's kind 3 cancel, the contacts' RECOVERY_START) is
//! rebuilt from the builder's call, and a note's change outside the
//! transactions (`setRecords`) is made in state as the builder makes it.
//! The `classes` rows, `marks.canonicalOrder`, `step6`, `terms` and `forms`
//! cases run as their builder makes them.
//!
//! **The mapping.** The reference names wallets and keys by 20 bytes of one
//! repeated byte (0x0a0a.. a wallet, 0x1a1a.. its phone, 0x2a2a.. its
//! backup, 0x3a3a.. its contact); a chain needs keys that sign. Each byte
//! maps to a deterministic test key: a phone (0x1n, and 0x4a, a new phone)
//! to a passkey, a backup (0x2n, and 0x77 and 0x78, the shared keys) to a
//! raw P-256 key, anything else to an Ethereum key, whose address a plain
//! wallet signs as. Every policy, action and expectation is rebuilt over
//! the mapped addresses; an action is found by the hash its reference form
//! (over the reference's addresses) has in the file. A proposal's id comes
//! from its create's txId.
//! - Rule versions: the row's preview (`Rules::proposal_actions_preview`)
//!   stands at rule version 15, the table's rows through it, with
//!   proposalFormsFromRuleVersion 15; the vectors' 15 is that version and
//!   their 14 the one below. The vectors' rule version 14 world is the
//!   table's rows through 14 (`before_the_row`), and their rule version 12
//!   and 13 worlds (`helpers`) the table's rows through 12 and through 13
//!   (`rules_through`). Rule version 12's payment wait cap (1.12,
//!   `Rules::delay_cap`) holds in all four.
//! - Fees: the reference's fees, balances and daily allowance are abstract
//!   (a fee of 10, everydayReserve 100, an allowance of 30). Before each
//!   transaction its wallet's state is set from the reference's records
//!   before it: an allowance the reference has spent is spent (FeeSpend at
//!   policyFeePerDay), else unspent; a balance from which a counted fee
//!   would leave less than the reserve is set to the transaction's worst fee
//!   and half of everydayReserve (covered, but a counted charge breaches the
//!   reserve), else 1,000 coins; and every wallet is locked or not as the
//!   step's records have it. Balances, `spent`, `payer`, the snapshot and
//!   the counts' keys (which hash the reference's policies) are not
//!   compared; every verdict, S's pending change and `seq`, every wallet's
//!   mark and the proposal's status, bits, marks, approvals, queuedMs,
//!   class, creator, held keys and ProposalAction are.
//! - A transaction at a principal p: the reference leaves out who may sign
//!   for p and who pays; here its wallet is bound to p and p holds coins,
//!   and `counted` is compared at principal zero only. A payment's creator
//!   at p that the reference binds to nothing is unbound after its create,
//!   so its later approvals add no approver, as the reference's. The forms' opVersion
//!   1 EXECUTE and APPROVE, which need a principal, are signed at p by a
//!   bound wallet where the reference signs them at principal zero.
//! - The switch to $6529 (`actionInForce`, and `actionInForceUses` from
//!   its start): the reference changes only the currency in force; here
//!   each holder of $fake6529 (the wallets, p and S) also gets as much
//!   $6529 (`World::switch_to_6529`), since fees are charged in the
//!   currency in force. Those logs' payments name $fake6529 and $6529 by
//!   their own asset IDs.
//!
//! **Records that don't read as made.** The reference's world flags a
//! record `unreadable` (it no longer decodes) or gives its length,
//! `recordBytes`; its records then show a member's mark as "unreadable" or
//! "over 4,020 bytes". Here an unreadable record is its value with the last
//! byte gone, and a length is a value of exactly that many bytes that still
//! decodes, its waiting change of rules (one that never comes due) made as
//! long as it takes (`World::record_as`); the record as made comes back
//! when it reads again. A record a transaction writes in the meantime is
//! the record as made from then on. While S's record can't be read, S's
//! `seq` and pending change are compared from the record as made. A failed
//! execution's `memberReadsCharged` is checked through its opWork: the
//! same transaction judged with the lowest set bit's record unreadable is
//! charged no member's read, and the difference is the listed members'
//! reads at their prices.
//!
//! **Logs not yet in the copy** (`AWAITED`, none now): a log of a later
//! spec text whose replay is written before the copy that holds it waits
//! there; it runs once the file holds it, and
//! `the_awaited_logs_are_not_in_the_file` fails then until the log leaves
//! `AWAITED`.
//!
//! **Left out, each with its reason** (`SKIPPED`): the `types` and `prices`
//! sections, `phoneAlone`, rule version 17's `phoneWithdraw`, `role8` and
//! `takeBack`, and the forms case "approve1 signed for 15 under 16".

use std::collections::{BTreeMap, BTreeSet};

use chain_exec::fees::{BlockFees, FeeRules, FeeStep, Payer, TxTerms};
use chain_exec::handlers::proposal::{self as v1, PROPOSAL_END, PROPOSAL_PURGE};
use chain_exec::handlers::proposal_actions as pa_exec;
use chain_exec::tdh::{HeldLists, Lists};
use chain_exec::typed::{
    self, AccountPolicy, ApprovalKeys, FeeSpend, IdentityImport, Meta, PendingPolicy, Principal, Proposal, Proposal2,
    StoredProposal, TdhDay,
};
use chain_exec::wallet::{self, WalletPending, WalletRecord};
use chain_exec::{membership, money, nonce, policy, tx, Block, EntryOrdinal, Env, Executed, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::queue::Item;
use chain_state::state::{Entries, StateError, StateView, StateWrite};
use chain_state::{records, State};
use chain_tx::codes::Reject;
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, unhex, unhex32, word_address, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER};
use chain_tx::ids;
use chain_tx::ops::{BalanceTransfer, Op, PolicyCancel, ProposalApprove, ProposalCreate, ProposalExecute};
use chain_tx::proposal_actions::{
    self as pa, Action, Pair, ProposalApprove3, ProposalCreate2, ProposalExecute3, ACT_APPROVE, ACT_WITHDRAW,
};
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::testing::{P256Wallet, Passkey, Wallet};
use chain_tx::wallet_rules::{self as wr, EscrowRead, Lock, WalletOp, WalletPolicy};
use serde_json::Value as Json;

const NET: B32 = [0x7a; 32];
const ONE: u128 = 1_000_000_000_000_000_000;
const DAY_MS: u64 = 86_400_000;
/// The reference's T0 and abstract fee figures.
const T0: u64 = 1_796_000_000_000;
const REF_FEE: u64 = 10;
const REF_RESERVE: u64 = 100;
const REF_FEE_PER_DAY: u64 = 30;
const WORK: u64 = 6_000_000;
const MAX_FEE: u128 = 20 * ONE;
const S_ID: B32 = [0x5a; 32];
const S2_ID: B32 = [0x5b; 32];
const P_ID: B32 = [0xb1; 32];

/// What this file leaves out, each with its reason.
const SKIPPED: [(&str, &str); 5] = [
    ("types, prices", "chain-tx's tests/proposal_actions_vectors.rs replays them"),
    ("phoneAlone", "rule version 17's phone-alone approval is not in this row"),
    ("phoneWithdraw, role8, takeBack", "rule version 17's sections, not in this row"),
    ("forms: approve1 signed for 15 under 16", "the preview has one rule version, so no 16 above the gate"),
    ("counts' keys, snapshots, balances, payer", "they hash or name the reference's abstract figures"),
];

/// Logs of a later spec text that this copy doesn't hold yet (the
/// module's doc): none.
const AWAITED: [&str; 0] = [];

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-proposal-actions.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

// ------------------------------------------------------------ keys

#[derive(Clone)]
enum Key {
    Eth(Wallet),
    Raw(P256Wallet),
    Pass(Passkey),
}

impl Key {
    fn address(&self) -> [u8; 20] {
        match self {
            Key::Eth(k) => k.address(),
            Key::Raw(k) => k.address(),
            Key::Pass(k) => k.address(),
        }
    }
    fn key_type(&self) -> u8 {
        match self {
            Key::Eth(_) => 1,
            Key::Raw(_) => 5,
            Key::Pass(_) => 6,
        }
    }
    fn entry(&self, id: &B32, role: u8) -> SigEntry {
        let e = match self {
            Key::Eth(k) => k.entry(id),
            Key::Raw(k) => k.entry(id),
            Key::Pass(k) => k.entry(id),
        };
        SigEntry { role, ..e }
    }
    fn eth(&self) -> &Wallet {
        match self {
            Key::Eth(k) => k,
            _ => panic!("not an Ethereum key"),
        }
    }
}

/// The test key a reference byte maps to (the module's doc).
fn key(n: u8) -> Key {
    let seed = format!("rv15 vectors key {n:02x}");
    match n {
        0x4a => Key::Pass(Passkey::new(seed.as_bytes(), "6529.io")),
        0x77 | 0x78 => Key::Raw(P256Wallet::from_seed(seed.as_bytes())),
        _ if n >> 4 == 1 => Key::Pass(Passkey::new(seed.as_bytes(), "6529.io")),
        _ if n >> 4 == 2 => Key::Raw(P256Wallet::from_seed(seed.as_bytes())),
        _ => Key::Eth(Wallet::from_seed(seed.as_bytes())),
    }
}

fn real(n: u8) -> [u8; 20] {
    key(n).address()
}

fn real_word(n: u8) -> B32 {
    address_word(&real(n))
}

fn ref_word(n: u8) -> B32 {
    address_word(&[n; 20])
}

/// A reference address's byte, from its hex.
fn n_of(hex: &str) -> u8 {
    let b = unhex(hex).unwrap();
    assert!(b.len() == 20 && b.iter().all(|x| *x == b[0]), "{hex}");
    b[0]
}

fn b32_of(hex: &str) -> B32 {
    unhex32(hex).unwrap()
}

fn hex_of(v: &Json) -> Option<u32> {
    v.as_str().map(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).unwrap())
}

/// A reference address's hex, as the file keys its wallets.
fn ref_hex(n: u8) -> String {
    format!("0x{}", [n; 20].iter().map(|x| format!("{x:02x}")).collect::<String>())
}

/// The reference's `pid_of(n)`, for a proposal no create made.
fn pid_of(n: u8) -> B32 {
    let mut id = [0; 32];
    id[0] = 0xd0;
    id[1] = n;
    id
}

// ------------------------------------------------------------ the reference's policies

/// The address word of a reference byte: the reference's own, or the
/// mapped key's.
type Wd<'a> = &'a dyn Fn(u8) -> B32;

fn mapped() -> Wd<'static> {
    &real_word
}

const WA: u8 = 0x0a;
const WB: u8 = 0x0b;
const WC: u8 = 0x0c;
const WD: u8 = 0x0d;
const SHARED_KEY: u8 = 0x77;

fn nd(op: u8, inputs: &[u8], arg: Vec<u8>) -> PolicyNode {
    PolicyNode::new(op, inputs.to_vec(), arg)
}
fn member(i: u8) -> PolicyNode {
    nd(node::MEMBER, &[], vec![i])
}
fn all(inputs: &[u8]) -> PolicyNode {
    nd(node::ALL, inputs, vec![])
}
fn any(inputs: &[u8]) -> PolicyNode {
    nd(node::ANY, inputs, vec![])
}
/// `at_least(k, n)`: n members, then AT_LEAST k over them.
fn at_least(k: u8, n: u8) -> Vec<PolicyNode> {
    let mut v: Vec<PolicyNode> = (0..n).map(member).collect();
    v.push(nd(node::AT_LEAST, &(0..n).collect::<Vec<_>>(), vec![k]));
    v
}
fn delay0() -> PolicyNode {
    nd(node::DELAY, &[], vec![0; 4])
}

fn members_of(n: u8) -> Vec<u8> {
    match n {
        3 => vec![WA, WB, WC],
        _ => vec![WA, WB, WC, WD],
    }
}

fn policy_over(ws: &[u8], rules: Vec<(u8, Vec<PolicyNode>)>, wd: Wd<'_>) -> Policy {
    Policy::from_rules(ws.iter().map(|a| PolicyMember { kind: MEMBER_WALLET, id: wd(*a) }).collect(), rules)
}

/// `shared_policy(n, money_k, policy_k, recovery_k, rep=rep)`: MONEY
/// money_k with a DELAY of 0 (and with `rep`, or a REP_COUNT node).
fn shared_policy(n: u8, money_k: u8, policy_k: u8, recovery_k: u8, rep: bool, wd: Wd<'_>) -> Policy {
    let mut money = at_least(money_k, n);
    money.extend([delay0(), all(&[n, n + 1])]);
    if rep {
        let mut arg = vec![0x11; 32];
        arg.extend(1u64.to_be_bytes());
        arg.extend(1u32.to_be_bytes());
        arg.extend(0u32.to_be_bytes());
        money.extend([nd(node::REP_COUNT, &[], arg), any(&[n + 2, n + 3])]);
    }
    policy_over(
        &members_of(n),
        vec![(class::MONEY, money), (class::POLICY, at_least(policy_k, n)), (class::RECOVERY, at_least(recovery_k, n))],
        wd,
    )
}

fn new_policy(wd: Wd<'_>) -> Policy {
    let mut money = at_least(2, 3);
    money.extend([delay0(), all(&[3, 4])]);
    policy_over(
        &[WA, WB, WC],
        vec![(class::MONEY, money), (class::POLICY, at_least(1, 3)), (class::RECOVERY, at_least(1, 3))],
        wd,
    )
}

fn recovery_policy(wd: Wd<'_>) -> Policy {
    policy_over(
        &[WA, WB],
        vec![(class::MONEY, at_least(1, 2)), (class::POLICY, at_least(1, 2)), (class::RECOVERY, at_least(1, 2))],
        wd,
    )
}

fn stronger_policy(wd: Wd<'_>) -> Policy {
    let mut money = at_least(2, 3);
    money.extend([delay0(), all(&[3, 4])]);
    policy_over(
        &[WA, WB, WC],
        vec![(class::MONEY, money), (class::POLICY, at_least(3, 3)), (class::RECOVERY, at_least(3, 3))],
        wd,
    )
}

/// The builder's `rep_count(k)`: a REP_COUNT of category 0x11.., k raters.
fn rep_count(k: u32) -> PolicyNode {
    let mut arg = vec![0x11; 32];
    arg.extend(1u64.to_be_bytes());
    arg.extend(k.to_be_bytes());
    arg.extend(0u32.to_be_bytes());
    nd(node::REP_COUNT, &[], arg)
}

/// The builder's `rep_sum(least, cap_bps)`: a REP_SUM of category 0x11..
/// of at least `least`, each rater capped at `cap_bps`.
fn rep_sum(least: u64, cap_bps: u16) -> PolicyNode {
    let mut arg = vec![0x11; 32];
    arg.extend(least.to_be_bytes());
    arg.extend(cap_bps.to_be_bytes());
    arg.extend(0u64.to_be_bytes());
    nd(node::REP_SUM, &[], arg)
}

/// A policy over A, B and C whose MONEY rule is two of three followed by
/// `extra`, POLICY and RECOVERY two of three.
fn money_with(extra: Vec<PolicyNode>, wd: Wd<'_>) -> Policy {
    let mut money = at_least(2, 3);
    money.extend(extra);
    policy_over(
        &[WA, WB, WC],
        vec![(class::MONEY, money), (class::POLICY, at_least(2, 3)), (class::RECOVERY, at_least(2, 3))],
        wd,
    )
}

/// `rep_pol` (and `one100`) of `executions.lowerMaxRepReads`: MONEY two of
/// three or a REP_COUNT whose k is 100 (100 reads), POLICY and RECOVERY two
/// of three.
fn rep100_policy(wd: Wd<'_>) -> Policy {
    money_with(vec![rep_count(100), any(&[3, 4])], wd)
}

/// `two60` of `executions.lowerMaxRepReads`: MONEY two of three or either
/// of two REP_COUNTs whose k is 60 (120 reads between them).
fn two60_policy(wd: Wd<'_>) -> Policy {
    money_with(vec![rep_count(60), rep_count(60), any(&[3, 4, 5])], wd)
}

/// `sum102` of `executions.lowerMaxRepReads`: MONEY two of three or a
/// REP_SUM of at least 10,000 capped at 0.99% a rater (102 reads).
fn sum102_policy(wd: Wd<'_>) -> Policy {
    money_with(vec![rep_sum(10_000, 99), any(&[3, 4])], wd)
}

/// The builder's `waits(hours)` of `step6`: MONEY two of three that waits
/// `hours` once met (a DELAY under ALL).
fn waits(hours: u32, wd: Wd<'_>) -> Policy {
    money_with(vec![nd(node::DELAY, &[], hours.to_be_bytes().to_vec()), all(&[3, 4])], wd)
}

fn unproven_policy(wd: Wd<'_>) -> Policy {
    policy_over(
        &[WA, WB, WC, 0x6f],
        vec![(class::MONEY, at_least(2, 4)), (class::POLICY, at_least(2, 4)), (class::RECOVERY, at_least(2, 4))],
        wd,
    )
}

/// `default_wallet(p, b, r, recovery_needs_helper)`: EVERYDAY P; MONEY ALL
/// [P, B]; POLICY ALL [P, ANY [B, R]]; RECOVERY ANY [B, R] (ALL with
/// `needs_helper`); STOP ANY [B, ALL [P, R]]. Without R: MONEY, POLICY and
/// STOP ALL [P, B], RECOVERY B.
fn default_wallet(p: u8, b: u8, r: Option<u8>, needs_helper: bool, wd: Wd<'_>) -> WalletPolicy {
    let mk = |kind, a: u8| PolicyMember { kind, id: wd(a) };
    let both = || vec![member(0), member(1), all(&[0, 1])];
    let Some(r) = r else {
        return WalletPolicy::from_rules(
            vec![mk(MEMBER_WALLET, p), mk(MEMBER_WALLET, b)],
            vec![
                (class::MONEY, both()),
                (class::POLICY, both()),
                (class::RECOVERY, vec![member(1)]),
                (class::EVERYDAY, vec![member(0)]),
                (class::STOP, both()),
            ],
            50 * ONE,
            7,
        );
    };
    let rec = if needs_helper { all(&[0, 1]) } else { any(&[0, 1]) };
    WalletPolicy::from_rules(
        vec![mk(MEMBER_WALLET, p), mk(MEMBER_WALLET, b), mk(MEMBER_HELPER, r)],
        vec![
            (class::MONEY, both()),
            (class::POLICY, vec![member(0), member(1), member(2), any(&[1, 2]), all(&[0, 3])]),
            (class::RECOVERY, vec![member(1), member(2), rec]),
            (class::EVERYDAY, vec![member(0)]),
            (class::STOP, vec![member(1), member(0), member(2), all(&[1, 2]), any(&[0, 3])]),
        ],
        50 * ONE,
        7,
    )
}

/// `make_policy2` over plain WALLET members.
fn wallet_policy(members: &[u8], rules: Vec<(u8, Vec<PolicyNode>)>) -> WalletPolicy {
    let ms = members.iter().map(|a| PolicyMember { kind: MEMBER_WALLET, id: real_word(*a) }).collect();
    WalletPolicy::from_rules(ms, rules, 50 * ONE, 7)
}

/// The reference's keys of each wallet: phone, backup, contact.
fn keys_of(a: u8) -> (u8, u8, Option<u8>) {
    match a {
        WA => (0x1a, 0x2a, Some(0x3a)),
        WB => (0x1b, 0x2b, Some(0x3b)),
        WC => (0x1c, 0x2c, Some(0x3c)),
        _ => (0x1d, 0x2d, None),
    }
}

fn cancel_body(kind: u8) -> Action {
    Action::PolicyCancel(PolicyCancel { kind, proposal_id: ZERO32 })
}

/// The reference's `transfer_body()`: 250 of `asset` to the ADDRESS 0x99.
fn transfer_body(asset: B32, wd: Wd<'_>) -> BalanceTransfer {
    BalanceTransfer { asset_id: asset, amount: 250, recipient_kind: 2, recipient: wd(0x99), memo: ZERO32 }
}

fn transfer(asset: B32, wd: Wd<'_>) -> Action {
    Action::Transfer(transfer_body(asset, wd))
}

/// The reference's created asset, `bytes([0xA6]) * 32`.
const MADE: B32 = [0xa6; 32];

/// Every action the logs this file replays carry: its reference form's
/// hash, and the action over the mapped addresses.
fn actions(currency: B32) -> Vec<(B32, Action)> {
    let (r, m): (Wd<'_>, Wd<'_>) = (&ref_word, mapped());
    let policies: [fn(Wd<'_>) -> Policy; 7] =
        [new_policy, recovery_policy, stronger_policy, unproven_policy, rep100_policy, two60_policy, sum102_policy];
    let mut out = Vec::new();
    for f in policies {
        out.push((Action::PolicySet(f(r)).hash().unwrap(), Action::PolicySet(f(m))));
        out.push((Action::RecoveryStart(f(r)).hash().unwrap(), Action::RecoveryStart(f(m))));
    }
    for k in [1, 2] {
        out.push((cancel_body(k).hash().unwrap(), cancel_body(k)));
    }
    out.push((transfer([0xa5; 32], r).hash().unwrap(), transfer(currency, m)));
    // The payment log's approvals of a created asset's transfer.
    out.push((transfer(MADE, r).hash().unwrap(), transfer(MADE, m)));
    // The in-force logs' payments, by their own asset IDs: 250 $fake6529,
    // 250 $6529, and the other action of 150 $6529.
    for (asset, amount) in [(ids::asset_fake6529(), 250), (ids::asset_6529(), 250), (ids::asset_6529(), 150)] {
        let [at_ref, at_mapped] =
            [r, m].map(|wd| Action::Transfer(BalanceTransfer { amount, ..transfer_body(asset, wd) }));
        out.push((at_ref.hash().unwrap(), at_mapped));
    }
    out
}

// ------------------------------------------------------------ the chain

fn rv15() -> Rules {
    Rules::proposal_actions_preview(NET)
}

/// The table's rows before proposal actions' row, their entries applied:
/// the vectors' rule version 14.
fn before_the_row() -> Rules {
    rules_through(pa::RULE_VERSION - 1)
}

/// The table's rows through rule version `last`, their entries applied.
fn rules_through(last: u32) -> Rules {
    let mut r = Rules::v1(NET);
    for v in 1..=last {
        r.version = v;
        r.define(chain_tx::versions::definition(v).unwrap());
        if let Some(p) = chain_tx::versions::entry_params(v) {
            r.apply_params(&p).unwrap();
        }
    }
    r
}

/// What steps 1 to 10 made of a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Out {
    /// Executed: code, detail, and whether it counts against the fee
    /// allowance.
    Ran(u16, u32, bool),
    Refused(Reject),
}

/// A transaction: its operation, wallet W (reference byte), keys (entry 0
/// first), lane, principal and the vectors' rule version it is signed for.
#[derive(Clone)]
struct Tx {
    op: Op,
    w: u8,
    keys: Vec<u8>,
    lane: u32,
    principal: B32,
    rv: u32,
    tip: u128,
}

fn tx(op: Op, w: u8, keys: &[u8]) -> Tx {
    Tx { op, w, keys: keys.to_vec(), lane: 0, principal: ZERO32, rv: 15, tip: 0 }
}

struct World {
    s: State,
    rules: Rules,
    held: HeldLists,
    now: u64,
    /// The reference's proposal number (its id's second byte) to its id.
    pids: BTreeMap<u8, B32>,
    actions: Vec<(B32, Action)>,
    /// The records that don't stand as made (`record_as`): each as made,
    /// and the value written in its place.
    made: BTreeMap<Vec<u8>, (Vec<u8>, Vec<u8>)>,
    /// The opWork of the last transaction executed.
    last_op_work: u64,
}

/// How a record stands, as the reference's world flags it (the module's
/// doc).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stands {
    /// As made.
    Reads,
    /// `unreadable`: it no longer decodes.
    Unreadable,
    /// `recordBytes`: a value of this many bytes that still decodes.
    Bytes(usize),
}

/// A view holding one value, at every key.
struct OneValue<'a>(&'a [u8]);

impl StateView for OneValue<'_> {
    fn get(&self, _: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        Ok(Some(self.0.to_vec()))
    }
    fn range_counted(&self, _: &[u8], _: u64) -> Result<Entries, StateError> {
        Ok(Vec::new())
    }
}

/// `nodes` more nodes of argument lengths making a value `encode` of
/// exactly `n` bytes: each node's own bytes, then one more per argument
/// byte, up to the CE maximum of 64.
fn padded_to(n: usize, encode: &dyn Fn(Vec<PolicyNode>) -> Vec<u8>) -> Vec<u8> {
    let pad = |len: usize| PolicyNode { class: class::RECOVERY, op: node::MEMBER, inputs: vec![], arg: vec![0; len] };
    let bare = encode(vec![]).len();
    let per_node = encode(vec![pad(0)]).len() - bare;
    let k = (n - bare).div_ceil(per_node + 64);
    let mut left = n - bare - k * per_node;
    let nodes = (0..k)
        .map(|_| {
            let a = left.min(64);
            left -= a;
            pad(a)
        })
        .collect();
    let bytes = encode(nodes);
    assert_eq!(bytes.len(), n, "a record of {n} bytes");
    bytes
}

/// A record as made, `made`, at `key` as a value of exactly `n` bytes that
/// still decodes: S's with its waiting change's policy lengthened (one
/// that never comes due added where none waits), a wallet's with a waiting
/// change that never comes due. The policy in force and `seq` stay.
fn decoding_at(key: &[u8], made: &[u8], n: usize) -> Vec<u8> {
    if key == keys::account_policy(&S_ID).as_slice() {
        let rec = policy::record(&OneValue(made), &S_ID).unwrap().unwrap();
        let bytes = padded_to(n, &|nodes| {
            let mut r = rec.clone();
            let waiting = r.pending.get_or_insert_with(|| PendingPolicy {
                kind: PendingPolicy::WEAKENING,
                policy: rec.policy.clone(),
                applies_at_ms: u64::MAX,
            });
            waiting.policy.nodes.extend(nodes);
            let mut scratch = State::new();
            policy::put(&mut scratch, &S_ID, &r).unwrap();
            scratch.get(&keys::account_policy(&S_ID)).unwrap().unwrap()
        });
        let back = policy::record(&OneValue(&bytes), &S_ID).unwrap().unwrap();
        assert_eq!((back.policy, back.seq), (rec.policy, rec.seq), "S's record decodes as made");
        return bytes;
    }
    let (_, f) = records::decode_value_in(keys::family::ACCOUNT_POLICY, made).unwrap();
    let rec = WalletRecord::from_fields(&f).unwrap();
    let bytes = padded_to(n, &|nodes| {
        let waiting = WalletPolicy {
            policy: Policy { version: 2, members: vec![], nodes },
            daily_limit: 0,
            recovery_delay_days: 2,
            solo_stop: wr::SOLO_STOP_NONE,
        };
        let pending = WalletPending { kind: PendingPolicy::WEAKENING, policy: waiting, applies_at_ms: u64::MAX };
        let long = WalletRecord { pending: Some(pending), ..rec.clone() };
        records::encode_value_in(keys::family::ACCOUNT_POLICY, wallet::SCHEMA_VERSION, long.to_fields()).unwrap()
    });
    let back = wallet::record(&OneValue(&bytes), &[0; 20]).unwrap().unwrap();
    assert_eq!((back.policy, back.seq), (rec.policy, rec.seq), "the wallet's record decodes as made");
    bytes
}

/// A world's shape: `n` members, the plain wallets, S's policy (the
/// default `shared_policy(n, 2, 2, 2)` when `None`) and the rule set.
struct Spec {
    n: u8,
    plain: Vec<u8>,
    s_policy: Option<Policy>,
    rules: Rules,
}

fn spec() -> Spec {
    Spec { n: 3, plain: vec![WC], s_policy: None, rules: rv15() }
}

fn put_shared(s: &mut State, id: &B32, pol: Policy, seq: u64, pending: Option<PendingPolicy>) {
    let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(s, &keys::principal(id), &sp).unwrap();
    policy::put(s, id, &AccountPolicy { policy: pol, pending, seq }).unwrap();
}

impl World {
    /// The reference's `world()`: the members' wallets and WD, each with the
    /// default rules but `plain`'s, each with 1,000 coins; the wallets and
    /// 0x60 to 0x63 proven; S of the members holding 5,000 coins; a TDH
    /// day applied.
    fn new(sp: Spec) -> World {
        let mut s = State::new();
        let rules = sp.rules;
        let done = IdentityImport { file_hash: [1; 32], count: 0, next: 0, start_ms: 0, done_height: 2 };
        typed::put(&mut s, &keys::identity_import(), &done).unwrap();
        let cur = rules.currency_asset;
        let mut wallets = members_of(sp.n);
        if !wallets.contains(&WD) {
            wallets.push(WD);
        }
        for &a in &wallets {
            let (p, b, r) = keys_of(a);
            if !sp.plain.contains(&a) {
                let rec = WalletRecord::first(default_wallet(p, b, r, false, mapped()));
                wallet::put(&mut s, &real(a), &rec, false).unwrap();
            }
            for x in [Some(a), Some(p), Some(b), r].into_iter().flatten() {
                records::write(&mut s, &keys::receivable(&real(x)), vec![]).unwrap();
            }
            money::credit(&mut s, HolderKind::Address, &real_word(a), &cur, 1_000 * ONE).unwrap();
        }
        for x in 0x60..0x64u8 {
            records::write(&mut s, &keys::receivable(&real(x)), vec![]).unwrap();
        }
        let s_pol = sp.s_policy.unwrap_or_else(|| shared_policy(sp.n, 2, 2, 2, false, mapped()));
        put_shared(&mut s, &S_ID, s_pol, 0, None);
        money::credit(&mut s, HolderKind::Principal, &S_ID, &cur, 5_000 * ONE).unwrap();
        let day = u32::try_from(T0 / DAY_MS).unwrap();
        let mut held = HeldLists::new();
        let lists = held.insert_lists(day, Lists::default()).unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: day }).unwrap();
        let td = TdhDay { wallet_root: lists.wallet_root, ..TdhDay::default() };
        typed::put(&mut s, &keys::tdh_day(day), &td).unwrap();
        World {
            s,
            rules,
            held,
            now: T0,
            pids: BTreeMap::new(),
            actions: actions(cur),
            made: BTreeMap::new(),
            last_op_work: 0,
        }
    }

    /// Wallet `a` bound to identity p (a PERSON holding 1,000 coins), made
    /// on first use.
    fn bind_p(&mut self, a: u8) {
        if !records::exists(&self.s, &keys::principal(&P_ID)).unwrap() {
            let pr = Principal {
                kind: Principal::PERSON,
                status: Principal::ACTIVE,
                anchor: real(a),
                ..Principal::default()
            };
            typed::put(&mut self.s, &keys::principal(&P_ID), &pr).unwrap();
            let cur = self.rules.currency_asset;
            money::credit(&mut self.s, HolderKind::Principal, &P_ID, &cur, 1_000 * ONE).unwrap();
        }
        membership::bind(&mut self.s, &P_ID, &real(a), membership::VIA_JOINED, 0, 1, self.rules.ptdh()).unwrap();
    }

    /// A proposal id of the file: the id its create made, or the id itself
    /// for one no create made.
    fn real_pid(&self, hex: &str) -> B32 {
        let b = b32_of(hex);
        assert_eq!(b[0], 0xd0, "{hex}");
        self.pids.get(&b[1]).copied().unwrap_or(b)
    }

    fn action(&self, hash: &str) -> Action {
        let h = b32_of(hash);
        let found = self.actions.iter().find(|(x, _)| *x == h);
        found.map(|(_, a)| a.clone()).unwrap_or_else(|| panic!("no action hashes to {hash}"))
    }

    fn bytes(&self, x: &Tx) -> Vec<u8> {
        let shared = x.principal == S_ID || x.principal == S2_ID;
        let w = real(x.w);
        let ns_key = if shared { ZERO32 } else { address_word(&w) };
        let n = nonce::expected(&self.s, &x.principal, &ns_key, x.lane).unwrap();
        let v = self.rules.version;
        let header = TxHeader {
            rule_version: if x.rv == 14 { v - 1 } else { v },
            principal: x.principal,
            key_type: key(x.keys[0]).key_type(),
            key_id: address_word(&w),
            nonce_lane: x.lane,
            nonce: n,
            not_before: self.now - 1_000,
            expires_at: self.now + 60_000,
            fee_mode: 3,
            max_fee: MAX_FEE,
            max_work: WORK,
            tip_per_ru: x.tip,
            ..TxHeader::default()
        };
        let mut st = SignedTx {
            network_id: NET,
            header,
            op_type: x.op.code(),
            op_version: x.op.version(),
            body: x.op.to_value(),
            signatures: vec![],
        };
        let id = st.tx_id().unwrap();
        let mut cos: Vec<Key> = x.keys[1..].iter().map(|n| key(*n)).collect();
        cos.sort_by_key(Key::address);
        st.signatures = std::iter::once(key(x.keys[0]).entry(&id, 0))
            .chain(cos.iter().map(|k| k.entry(&id, ROLE_COSIGNER)))
            .collect();
        st.encode().unwrap()
    }

    /// The worst fee of `bytes` at `WORK`, as fee coverage reserves it.
    fn worst(&self, bytes: &[u8]) -> u128 {
        let base = [(1, 160_000_000_000_000), (2, 1_600_000_000_000)];
        let terms = TxTerms::new(bytes.len() as u64, WORK, MAX_FEE, 0);
        FeeRules::v1().fee(&base, terms, Payer::Address, u128::MAX, None).unwrap().worst()
    }

    /// Steps 1 to 10 with section 6's fee step; an executed one's writes
    /// applied. The outcome and the txId.
    fn go_bytes(&mut self, bytes: &[u8]) -> (Out, B32) {
        let (out, tx_id, e) = self.judge_bytes(bytes);
        if let Some(e) = e {
            self.last_op_work = e.op_work;
            self.s.apply(&e.diff).unwrap();
        }
        (out, tx_id)
    }

    /// `go_bytes` over the state as it stands, nothing applied: the outcome,
    /// the txId, and an executed one's record.
    fn judge_bytes(&self, bytes: &[u8]) -> (Out, B32, Option<Executed>) {
        let block = Block { height: 9, time_ms: self.now };
        let (a, signers) = match tx::admit_signed_at(&self.s, bytes, &self.rules, &block, &Native) {
            Ok(v) => v,
            Err(Fail::Rule(r)) => return (Out::Refused(r), ZERO32, None),
            Err(Fail::Stop(e)) => panic!("{e}"),
        };
        let fee_rules = FeeRules::v1();
        let fees = BlockFees {
            fee_rules: &fee_rules,
            base_fees: vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)],
            ru_so_far: 0,
            proposer: ([0xb0; 32], [0xb1; 32]),
        };
        let step = FeeStep::new(&fees, signers.fee_allowance, &self.rules);
        let params = Params::new(self.rules.clone());
        let env = Env { block, params: &params, tdh: &self.held, entry_ordinal: &EntryOrdinal::new() };
        match tx::execute_charged(&self.s, &env, &a, &signers.cosigners, &step).unwrap() {
            TxOutcome::Executed(e) => {
                assert!(e.ru_used <= WORK, "ruUsed {} past maxWork", e.ru_used);
                // No rule version 15 proposal handler fails with an
                // admission code (1.9): those are step 9's, never charged.
                let proposal = matches!(
                    a.tx.op_type,
                    chain_tx::ops::code::PROPOSAL_CREATE
                        | chain_tx::ops::code::PROPOSAL_APPROVE
                        | chain_tx::ops::code::PROPOSAL_EXECUTE
                );
                let admission = e.code != 0 && chain_tx::codes::is_inadmissible_for(a.tx.op_type, e.code);
                assert!(
                    !(self.rules.proposal_actions() && proposal && admission),
                    "{:#06x}: a handler's admission code",
                    e.code
                );
                (Out::Ran(e.code, e.detail, signers.fee_allowance), a.tx_id, Some(e))
            }
            TxOutcome::Inadmissible(r) => (Out::Refused(r), a.tx_id, None),
        }
    }

    /// The record at `key` made to stand `how` (the module's doc), from the
    /// record as made, which is kept while it doesn't stand as made: the
    /// record a transaction has written since, if one has.
    fn record_as(&mut self, key: &[u8], how: Stands) {
        let now = self.s.get(key).unwrap().expect("a record to change");
        let made = match self.made.remove(key) {
            Some((made, written)) if written == now => made,
            _ => now,
        };
        let value = match how {
            Stands::Reads => {
                self.s.set(key, made).unwrap();
                return;
            }
            Stands::Unreadable => made[..made.len() - 1].to_vec(),
            Stands::Bytes(n) => decoding_at(key, &made, n),
        };
        self.s.set(key, value.clone()).unwrap();
        self.made.insert(key.to_vec(), (made, value));
    }

    /// What `bytes`, an execution of `id` failing at its marks, is charged
    /// before them: the same transaction judged, nothing applied, with the
    /// lowest set bit's member record unreadable, so no member's read is
    /// charged.
    fn charged_before_the_marks(&mut self, id: &B32, bytes: &[u8]) -> u64 {
        let k = self.member_key(id, self.proposal2(id).member_bits.trailing_zeros() as usize);
        let was = self.s.get(&k).unwrap();
        // Cut short: a value of the family that doesn't decode.
        let whole = was.clone().unwrap_or_else(|| {
            let rec = WalletRecord::first(default_wallet(0x1d, 0x2d, None, false, mapped()));
            records::encode_value_in(keys::family::ACCOUNT_POLICY, wallet::SCHEMA_VERSION, rec.to_fields()).unwrap()
        });
        self.s.set(&k, whole[..whole.len() - 1].to_vec()).unwrap();
        let (out, _, e) = self.judge_bytes(bytes);
        match was {
            Some(v) => self.s.set(&k, v).unwrap(),
            None => self.s.delete(&k).unwrap(),
        }
        assert!(matches!(out, Out::Ran(0x1002, 0, _)), "the lowest set bit's record unreadable: {out:?}");
        e.unwrap().op_work
    }

    /// Member `i`'s wallet record key, of S's policy in force.
    fn member_key(&self, id: &B32, i: usize) -> Vec<u8> {
        let p = self.proposal2(id);
        let pol = policy::in_force(&self.s, &p.account, self.now).unwrap().unwrap();
        wallet::key(&pa_exec::member_address(&pol.policy, i).unwrap())
    }

    /// The price of a mark check's read of member `i`'s record as it stands
    /// (5.4): absent at the absent price, else 12 RU a byte.
    fn member_read_price(&self, id: &B32, i: usize) -> u64 {
        match self.s.get(&self.member_key(id, i)).unwrap() {
            None => self.rules.prices().absent(),
            Some(v) => chain_tx::work::policy_read(v.len()),
        }
    }

    fn go(&mut self, x: &Tx) -> (Out, B32) {
        let bytes = self.bytes(x);
        self.go_bytes(&bytes)
    }

    /// Steps 1 to 9 alone, for bytes no handler should see.
    fn admit(&self, bytes: &[u8]) -> Out {
        let block = Block { height: 9, time_ms: self.now };
        match tx::admit_signed_at(&self.s, bytes, &self.rules, &block, &Native) {
            Ok(_) => Out::Ran(0, 0, false),
            Err(Fail::Rule(r)) => Out::Refused(r),
            Err(Fail::Stop(e)) => panic!("{e}"),
        }
    }

    /// Wallet `a`'s balance and allowance before its transaction `bytes`,
    /// from the reference's records before it (`prev`).
    fn sync_wallet(&mut self, a: u8, prev: Option<&Json>, bytes: &[u8]) {
        let w = real(a);
        let cur = self.rules.currency_asset;
        let word = address_word(&w);
        let have = money::balance(&self.s, HolderKind::Address, &word, &cur).unwrap();
        let has_record = wallet::record(&self.s, &w).unwrap().is_some();
        let num = |k: &str| prev.and_then(|p| p[k].as_u64());
        let (spent, balance) = (num("spent").unwrap_or(0), num("balance").unwrap_or(1_000));
        let want = if has_record && balance < REF_FEE + REF_RESERVE {
            self.worst(bytes) + self.rules.everyday_reserve / 2
        } else {
            1_000 * ONE
        };
        if want > have {
            money::credit(&mut self.s, HolderKind::Address, &word, &cur, want - have).unwrap();
        } else if have > want {
            money::debit(&mut self.s, HolderKind::Address, &word, &cur, have - want).unwrap();
        }
        if has_record {
            let day = u32::try_from(self.now / DAY_MS).unwrap();
            let spent = if spent >= REF_FEE_PER_DAY { self.rules.policy_fee_per_day } else { 0 };
            typed::put(&mut self.s, &keys::fee_spend(&word), &FeeSpend { day, spent }).unwrap();
        }
    }

    /// Every wallet with rules locked or not as a step's records have it.
    fn sync_locks(&mut self, wallets: &Json) {
        let Some(ws) = wallets.as_object() else { return };
        for (hex, x) in ws {
            let w = real(n_of(hex));
            // A record that can't be read stands as the log made it.
            let value = self.s.get(&wallet::key(&w)).unwrap();
            if value.is_some_and(|v| wallet::refusal(&v).is_some()) {
                continue;
            }
            let Some(mut rec) = wallet::record(&self.s, &w).unwrap() else { continue };
            let locked = x["locked"].as_bool() == Some(true);
            if rec.locks.lock.is_some() == locked {
                continue;
            }
            let locker = rec.policy.policy.members.first().and_then(|m| word_address(&m.id)).unwrap();
            rec.locks.lock = locked.then_some(Lock {
                locker,
                confirmed: true,
                since_ms: self.now - 1,
                lapse_at_ms: self.now + DAY_MS,
            });
            wallet::put(&mut self.s, &w, &rec, false).unwrap();
        }
    }

    fn s_record(&self) -> AccountPolicy {
        policy::record(&self.s, &S_ID).unwrap().unwrap()
    }

    fn set_pending(&mut self, kind: u8, to: Policy, applies_at_ms: u64) {
        let mut rec = self.s_record();
        rec.pending = Some(PendingPolicy { kind, policy: to, applies_at_ms });
        policy::put(&mut self.s, &S_ID, &rec).unwrap();
    }

    /// A world's wallet `a` with rules `pol` from the start (the builder's
    /// `w["wallets"][a]["policy"] = ...`): seq 0.
    fn put_wallet(&mut self, a: u8, pol: WalletPolicy) {
        wallet::put(&mut self.s, &real(a), &WalletRecord::first(pol), false).unwrap();
    }

    /// `w_set_policy`: wallet `a`'s rules replaced at once, its seq rising
    /// (a first policy for a plain wallet).
    fn set_wallet(&mut self, a: u8, pol: WalletPolicy) {
        let w = real(a);
        let rec = match wallet::record(&self.s, &w).unwrap() {
            Some(mut r) => {
                r.policy = pol;
                r.pending = None;
                r.seq += 1;
                r
            }
            None => WalletRecord::first(pol),
        };
        wallet::put(&mut self.s, &w, &rec, false).unwrap();
    }

    /// The vectors script's `w["wallets"][a]["policy"] = ...` within a log: wallet
    /// `a`'s rules replaced, its `seq`, and so its mark, kept.
    fn rules_as(&mut self, a: u8, pol: WalletPolicy) {
        let mut rec = wallet::record(&self.s, &real(a)).unwrap().unwrap();
        rec.policy = pol;
        wallet::put(&mut self.s, &real(a), &rec, false).unwrap();
    }

    /// Wallet `a` no longer bound to p: the reference's wallet that creates
    /// at p but is bound to nothing, after its create.
    fn unbind_p(&mut self, a: u8) {
        membership::unbind(&mut self.s, &P_ID, &real(a), &self.rules).unwrap();
    }

    /// The switch to $6529: $6529 the currency in force, and each holder of
    /// $fake6529 here (the wallets, p and S) holding as much $6529, since
    /// fees are charged in the currency in force and the reference leaves
    /// balances out (the module's doc).
    fn switch_to_6529(&mut self) {
        let (fake, six) = (ids::asset_fake6529(), ids::asset_6529());
        assert_eq!(self.rules.currency_asset, fake, "the switch is from $fake6529");
        let wallets = [WA, WB, WC, WD].map(|a| (HolderKind::Address, real_word(a)));
        for (kind, id) in wallets.into_iter().chain([(HolderKind::Principal, P_ID), (HolderKind::Principal, S_ID)]) {
            let held = money::balance(&self.s, kind, &id, &fake).unwrap();
            if held > 0 {
                money::credit(&mut self.s, kind, &id, &six, held).unwrap();
            }
        }
        self.rules.currency_asset = six;
    }

    fn proposal(&self, id: &B32) -> Option<StoredProposal> {
        pa_exec::read(&self.s, id).unwrap()
    }

    fn proposal2(&self, id: &B32) -> Proposal2 {
        match self.proposal(id) {
            Some(StoredProposal::V2(p)) => p,
            other => panic!("no schemaVersion 2 proposal: {other:?}"),
        }
    }

    /// A create the builder makes: wallet `a` with `keys`, S's `action`, at
    /// `principal`, expiring 14 days on; its id recorded as number `n`.
    fn create(&mut self, n: u8, a: u8, keys: &[u8], action: Action, principal: B32) -> (Out, B32) {
        let x = create_tx(self, a, keys, action, principal);
        let (got, tx_id) = self.go(&x);
        let id = ids::object_id(&tx_id, 0, ids::kind::PROPOSAL);
        if matches!(got, Out::Ran(0, 0, _)) {
            self.pids.insert(n, id);
        }
        (got, id)
    }
}

fn create_tx(w: &World, a: u8, keys: &[u8], action: Action, principal: B32) -> Tx {
    let op = Op::ProposalCreate2(Box::new(ProposalCreate2 {
        account: S_ID,
        expires_at: w.now + 14 * DAY_MS,
        action,
        creator_indices: vec![],
    }));
    Tx { principal, ..tx(op, a, keys) }
}

/// `x`'s bytes with the pair of its body (a CREATE's or an APPROVE's
/// fields 3 and 4) set to `pair`: the fixed-width fields before it found in
/// the bytes, so step 1 reads the new pair.
fn with_pair(w: &World, x: &Tx, pair: Pair) -> Vec<u8> {
    let mut bytes = w.bytes(x);
    let (head, old) = match &x.op {
        Op::ProposalCreate2(o) => ([&o.account[..], &o.expires_at.to_be_bytes()[..]].concat(), o.action.pair()),
        Op::ProposalApprove3(o) => ([&o.proposal_id[..], &o.account[..]].concat(), o.action.pair()),
        _ => panic!("not a variant form"),
    };
    let at = bytes.windows(head.len()).position(|h| h == &head[..]).unwrap() + head.len();
    let was = [old.0.to_be_bytes(), old.1.to_be_bytes()].concat();
    assert_eq!(&bytes[at..at + 4], &was[..]);
    bytes[at..at + 2].copy_from_slice(&pair.0.to_be_bytes());
    bytes[at + 2..at + 4].copy_from_slice(&pair.1.to_be_bytes());
    bytes
}

/// `x`'s bytes with the envelope's `opVersion` set to `v`.
fn with_op_version(w: &World, x: &Tx, v: u16) -> Vec<u8> {
    let mut bytes = w.bytes(x);
    let mut h = Vec::new();
    SignedTx::decode(&bytes).unwrap().header.encode(&mut h);
    let at = bytes.windows(32).position(|n| n == &NET[..]).unwrap() + 32 + h.len();
    assert_eq!(&bytes[at..at + 2], &x.op.code().to_be_bytes()[..]);
    bytes[at + 2..at + 4].copy_from_slice(&v.to_be_bytes());
    bytes
}

// ------------------------------------------------------------ steps

/// A transaction from the file's `tx`.
fn tx_of(w: &World, t: &Json) -> Tx {
    let b = &t["body"];
    let u = |k: &str| b[k].as_u64().unwrap();
    let pid = || w.real_pid(b["proposalId"].as_str().unwrap());
    let op = if b.get("act").is_some() {
        Op::ProposalApprove3(Box::new(ProposalApprove3 {
            proposal_id: pid(),
            account: b32_of(b["account"].as_str().unwrap()),
            action: w.action(b["actionHash"].as_str().unwrap()),
            expires_at: u("expiresAt"),
            act: u("act") as u8,
        }))
    } else if b.get("expiresAt").is_some() {
        Op::ProposalCreate2(Box::new(ProposalCreate2 {
            account: b32_of(b["account"].as_str().unwrap()),
            expires_at: u("expiresAt"),
            action: w.action(b["actionHash"].as_str().unwrap()),
            creator_indices: vec![],
        }))
    } else if t["opVersion"].as_u64() == Some(1) {
        Op::ProposalExecute(ProposalExecute { proposal_id: pid(), rep_reads: vec![] })
    } else {
        assert_eq!(t["opVersion"].as_u64(), Some(3));
        Op::ProposalExecute3(ProposalExecute3 {
            proposal_id: pid(),
            op_type: u("opType") as u16,
            op_version: u("opVersion") as u16,
        })
    };
    // An opVersion 1 EXECUTE needs a principal: p, where the reference signs
    // at principal zero (the module's doc).
    let principal = match (&op, b32_of(t["principal"].as_str().unwrap())) {
        (Op::ProposalExecute(_), ZERO32) => P_ID,
        (_, p) => p,
    };
    Tx {
        op,
        w: n_of(t["wallet"].as_str().unwrap()),
        keys: t["keys"].as_array().unwrap().iter().map(|k| n_of(k.as_str().unwrap())).collect(),
        lane: t["lane"].as_u64().unwrap() as u32,
        principal,
        rv: t["ruleVersion"].as_u64().map_or(15, |v| v as u32),
        tip: u128::from(t["tip"].as_u64().unwrap_or(0)),
    }
}

/// A verdict as the file has it: `stage` null for a success; a refusal at
/// a step or the handler's failure with its code and, where given, detail.
/// `counted` is compared where `check_counted`.
fn check_verdict(what: &str, got: Out, v: &Json, check_counted: bool) {
    let code = hex_of(&v["code"]).map(|c| c as u16);
    let detail = hex_of(&v["detail"]);
    match (v["stage"].as_str(), got) {
        (None, Out::Ran(0, 0, c)) | (Some("handler"), Out::Ran(_, _, c)) => {
            if let Out::Ran(gc, gd, _) = got {
                assert_eq!(gc, code.unwrap_or(0), "{what}: {got:?}, want {v}");
                if let Some(d) = detail {
                    assert_eq!(gd, d, "{what}: {got:?}, want {v}");
                }
            }
            if let (true, Some(want)) = (check_counted, v["counted"].as_bool()) {
                assert_eq!(c, want, "{what}: counted, want {v}");
            }
        }
        (Some(stage), Out::Refused(r)) if stage != "handler" => {
            assert_eq!(Some(r.code), code, "{what}: {got:?}, want {v}");
            if let Some(d) = detail {
                assert_eq!(r.detail, d, "{what}: {got:?}, want {v}");
            }
        }
        _ => panic!("{what}: got {got:?}, want {v}"),
    }
}

/// The records after a step this crate holds (the module's doc).
fn check_after(w: &World, what: &str, after: &Json, pid: Option<B32>) {
    let s_now = w.s.get(&keys::account_policy(&S_ID)).unwrap().unwrap();
    let s = match w.made.get(&keys::account_policy(&S_ID)) {
        Some((made, _)) if policy::refusal(&s_now).is_some() => {
            policy::record(&OneValue(made), &S_ID).unwrap().unwrap()
        }
        _ => w.s_record(),
    };
    let want_kind = after["S"]["pending"]["kind"].as_u64();
    assert_eq!(s.pending.as_ref().map(|p| u64::from(p.kind)), want_kind, "{what}: S's pending");
    assert_eq!(Some(s.seq), after["S"]["seq"].as_u64(), "{what}: S's seq");
    for (hex, x) in after["wallets"].as_object().unwrap() {
        let a = real(n_of(hex));
        let mark = pa_exec::mark_of(&w.s, &a, w.now);
        let Some(how) = x["mark"].as_str() else {
            assert_eq!(mark.ok(), x["mark"].as_u64(), "{what}: the mark of {hex}");
            continue;
        };
        // A record that can't be read: a mark check refuses it 0x0219.
        let refused = Err(Fail::Rule(chain_tx::wallet_record::unreadable()));
        assert_eq!(mark, refused, "{what}: the mark of {hex}, {how}");
        let len = w.s.get(&wallet::key(&a)).unwrap().map_or(0, |v| v.len()) as u64;
        let long = len > chain_tx::wallet_record::WALLET_POLICY_VALUE_MAX_BYTES;
        match how {
            "unreadable" => assert!(!long, "{what}: {hex}'s record, {len} bytes"),
            "over 4,020 bytes" => assert!(long, "{what}: {hex}'s record, {len} bytes"),
            other => panic!("{what}: a mark {other}"),
        }
    }
    let (Some(id), Some(want)) = (pid, after.get("proposal")) else { return };
    if want.is_null() {
        assert!(w.proposal(&id).is_none(), "{what}: no proposal");
        return;
    }
    let p = w.proposal2(&id);
    let n = |k: &str| want[k].as_u64().unwrap();
    assert_eq!(u64::from(p.status), n("status"), "{what}: status");
    assert_eq!(u64::from(p.member_bits), n("memberBits"), "{what}: memberBits");
    let marks: Vec<(u64, u64)> =
        want["marks"].as_array().unwrap().iter().map(|m| (m[0].as_u64().unwrap(), m[1].as_u64().unwrap())).collect();
    let got: Vec<(u64, u64)> = p.marks.iter().map(|m| (u64::from(m.member), m.mark)).collect();
    assert_eq!(got, marks, "{what}: marks");
    assert_eq!(u64::from(p.approvals), n("approvals"), "{what}: approvals");
    assert_eq!(p.queued_ms, n("queuedMs"), "{what}: queuedMs");
    assert_eq!(u64::from(p.class), n("class"), "{what}: class");
    let c = b32_of(want["creator"].as_str().unwrap());
    let creator = if c != ZERO32 && c[..12] == [0; 12] { real_word(c[12]) } else { c };
    assert_eq!(p.creator, creator, "{what}: creator");
    let has_action = records::exists(&w.s, &keys::proposal_action(&id)).unwrap();
    assert_eq!(Some(has_action), want["hasAction"].as_bool(), "{what}: ProposalAction");
    let held = want["approvalKeys"].as_object().unwrap();
    for i in 0..16u8 {
        let k = keys::approval_keys(&id, i);
        match held.get(&i.to_string()) {
            Some(ks) => {
                let want: BTreeSet<[u8; 20]> =
                    ks.as_array().unwrap().iter().map(|k| real(n_of(k.as_str().unwrap()))).collect();
                let got: ApprovalKeys = typed::get(&w.s, &k).unwrap();
                assert_eq!(got.keys.iter().copied().collect::<BTreeSet<_>>(), want, "{what}: member {i}'s held keys");
            }
            None => assert!(!records::exists(&w.s, &k).unwrap(), "{what}: member {i} holds no keys"),
        }
    }
}

/// The proposal number a create makes: the first later step naming a
/// number no create has taken, with the create's opType; else the lowest
/// number not taken.
fn create_number(steps: &[Json], from: usize, taken: &BTreeSet<u8>, op_type: u16) -> u8 {
    let named = steps[from + 1..].iter().find_map(|s| {
        let b = &s["tx"]["body"];
        let n = b32_of(b.get("proposalId")?.as_str()?)[1];
        (b["opType"].as_u64() == Some(u64::from(op_type)) && !taken.contains(&n)).then_some(n)
    });
    named.or_else(|| (1..=u8::MAX).find(|n| !taken.contains(n))).unwrap()
}

type Other<'a> = &'a mut dyn FnMut(&mut World, &Json) -> Option<B32>;
type AfterTx<'a> = &'a mut dyn FnMut(&mut World, usize);

/// Replays a log: each step with a transaction runs through the chain, its
/// wallet synced from the records before it; each other step goes to
/// `other`, which makes it and returns the proposal its records show.
/// `after_tx` runs after step i's transaction, before its records are
/// compared (a builder's change between the two). Returns the steps with
/// transactions and the others.
fn replay(w: &mut World, log: &Json, other: Other<'_>, after_tx: AfterTx<'_>) -> (usize, usize) {
    let id = log["id"].as_str().unwrap();
    let steps = log["steps"].as_array().unwrap();
    let mut taken = BTreeSet::new();
    let mut prev = Json::Null;
    let (mut txs, mut notes) = (0, 0);
    for (i, step) in steps.iter().enumerate() {
        let what = format!("{id}[{i}] {}", step["step"].as_str().unwrap());
        let after = &step["after"];
        w.now = w.now.max(after["now"].as_u64().unwrap());
        w.sync_locks(&after["wallets"]);
        let pid = match step.get("tx") {
            Some(t) => {
                let x = tx_of(w, t);
                let bytes = w.bytes(&x);
                w.sync_wallet(x.w, prev["wallets"].get(ref_hex(x.w)), &bytes);
                // A failed execution's member reads charged: its opWork
                // with none charged, and their prices (the module's doc).
                let charged = step["verdict"].get("memberReadsCharged").map(|list| {
                    let id = match &x.op {
                        Op::ProposalExecute3(o) => o.proposal_id,
                        Op::ProposalExecute(o) => o.proposal_id,
                        other => panic!("{what}: member reads of {other:?}"),
                    };
                    let reads: u64 = list
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|i| w.member_read_price(&id, i.as_u64().unwrap() as usize))
                        .sum();
                    w.charged_before_the_marks(&id, &bytes) + reads
                });
                let (got, tx_id) = w.go_bytes(&bytes);
                check_verdict(&what, got, &step["verdict"], x.principal == ZERO32);
                if let Some(want) = charged {
                    assert_eq!(w.last_op_work, want, "{what}: the member reads charged");
                }
                after_tx(w, i);
                txs += 1;
                match &x.op {
                    Op::ProposalCreate2(o) => matches!(got, Out::Ran(0, 0, _)).then(|| {
                        let real = ids::object_id(&tx_id, 0, ids::kind::PROPOSAL);
                        let n = create_number(steps, i, &taken, o.action.pair().0);
                        taken.insert(n);
                        w.pids.insert(n, real);
                        real
                    }),
                    Op::ProposalApprove3(o) => Some(o.proposal_id),
                    Op::ProposalExecute3(o) => Some(o.proposal_id),
                    Op::ProposalExecute(o) => Some(o.proposal_id),
                    _ => None,
                }
            }
            None => {
                notes += 1;
                other(w, step)
            }
        };
        check_after(w, &what, after, pid);
        prev = after.clone();
    }
    eprintln!("{id}: {txs} transactions and {notes} other steps replayed");
    (txs, notes)
}

fn log<'a>(logs: &'a Json, id: &str) -> &'a Json {
    let logs = logs.get("logs").unwrap_or(logs);
    logs.as_array().unwrap().iter().find(|l| l["id"] == id).unwrap_or_else(|| panic!("no log {id}"))
}

/// `log`, or `None` for a log on `AWAITED` the copy doesn't hold.
fn held_log<'a>(logs: &'a Json, id: &str) -> Option<&'a Json> {
    let found = logs.as_array().unwrap().iter().find(|l| l["id"] == id);
    assert!(found.is_some() || AWAITED.contains(&id), "no log {id}");
    found
}

fn no_other(_: &mut World, step: &Json) -> Option<B32> {
    panic!("no handler for {}", step["step"]);
}

fn nothing_after(_: &mut World, _: usize) {}

/// A step's name.
fn named(step: &Json) -> &str {
    step["step"].as_str().unwrap()
}

// ------------------------------------------------------------ what is left out

#[test]
fn the_left_out_cases_are_the_files() {
    let v = vectors();
    assert_eq!(SKIPPED.len(), 5);
    assert_eq!(v["phoneAlone"].as_array().unwrap().len(), 4);
    for section in ["phoneWithdraw", "role8", "takeBack"] {
        assert!(!v[section].is_null(), "{section}");
    }
    assert_eq!(v["helpers"].as_array().unwrap().len(), 6, "each of the six replays");
    assert!(v["forms"].as_array().unwrap().iter().any(|c| c["id"] == "approve1 signed for 15 under 16"));
    // The tip's refusal names header field 15, tipPerRU (1.9), as the
    // chain gives it.
    let tip = log(&v["principal"], "principal")["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["step"] == "with a tip: needs p's MONEY")
        .unwrap()
        .clone();
    assert_eq!(
        (&tip["verdict"]["code"], &tip["verdict"]["detail"]),
        (&Json::from("0x0213"), &Json::from("0x010F0000"))
    );
}

#[test]
fn every_action_is_found_by_its_hash() {
    // The reference's actions over its own addresses hash as the file has
    // them, so the rebuilt policies are the reference's.
    let v = vectors();
    let w = World::new(spec());
    let mut seen = BTreeSet::new();
    let mut see = |t: &Json| {
        if let Some(h) = t["body"]["actionHash"].as_str() {
            let _ = w.action(h);
            seen.insert(h.to_string());
        }
    };
    for sec in ["classes", "safety", "helpers", "heldKeys", "marks", "close", "changedPolicy", "executions", "counts"] {
        let logs = v[sec].get("logs").unwrap_or(&v[sec]);
        for l in logs.as_array().unwrap() {
            for s in l["steps"].as_array().unwrap() {
                see(&s["tx"]);
            }
        }
    }
    for s in v["principal"][0]["steps"].as_array().unwrap() {
        see(&s["tx"]);
    }
    for c in v["terms"].as_array().unwrap().iter().chain(v["forms"].as_array().unwrap()) {
        see(&c["tx"]);
    }
    assert_eq!(seen.len(), 15, "{seen:?}");
}

// ------------------------------------------------------------ classes

/// The class a wallet's rules give an operation, as step 9 reads it.
fn class_of(op: Option<WalletOp>) -> u64 {
    u64::from(match op.unwrap() {
        WalletOp::Everyday => class::EVERYDAY,
        WalletOp::Payment { .. } | WalletOp::Money | WalletOp::Unlock => class::MONEY,
        WalletOp::Recovery => class::RECOVERY,
        WalletOp::Stop => class::STOP,
        WalletOp::Policy | WalletOp::Lock | WalletOp::Revoke => class::POLICY,
        WalletOp::Approve { class } => class,
    })
}

#[test]
fn class_rows() {
    let v = vectors();
    let rows = v["classes"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 8);
    let (r15, r14) = (rv15(), before_the_row());
    let cur = r15.currency_asset;
    let m = mapped();
    let in_rules = |op: &Op, r: &Rules| class_of(wr::wallet_op_in(op, T0, r, EscrowRead::NotRead));
    for row in rows {
        let got = if let Some(p) = row.get("pair") {
            let pair = (p[0].as_u64().unwrap() as u16, p[1].as_u64().unwrap() as u16);
            let action = match pair {
                pa::PAIR_TRANSFER => transfer(cur, m),
                pa::PAIR_POLICY_SET => Action::PolicySet(new_policy(m)),
                pa::PAIR_RECOVERY_START => Action::RecoveryStart(new_policy(m)),
                _ => cancel_body(2),
            };
            assert_eq!(action.pair(), pair);
            u64::from(pa::approval_class(&action, T0, &cur).unwrap())
        } else {
            let exec1 = Op::ProposalExecute(ProposalExecute { proposal_id: [1; 32], rep_reads: vec![] });
            match (row["op"].as_str().unwrap(), row["ruleVersion"].as_u64()) {
                ("PROPOSAL_EXECUTE", Some(14)) => in_rules(&exec1, &r14),
                ("PROPOSAL_EXECUTE", Some(15)) => {
                    let (op_type, op_version) = pa::PAIR_POLICY_SET;
                    let exec3 = Op::ProposalExecute3(ProposalExecute3 { proposal_id: [1; 32], op_type, op_version });
                    assert_eq!(in_rules(&exec1, &r15), in_rules(&exec3, &r15));
                    in_rules(&exec3, &r15)
                }
                ("PROPOSAL_APPROVE opVersion 1", None) => {
                    in_rules(&Op::ProposalApprove(ProposalApprove { proposal_id: [1; 32], approvals: vec![] }), &r15)
                }
                ("PROPOSAL_CREATE", None) => {
                    let c2 = ProposalCreate2 {
                        account: S_ID,
                        expires_at: T0 + DAY_MS,
                        action: cancel_body(2),
                        creator_indices: vec![],
                    };
                    in_rules(&Op::ProposalCreate2(Box::new(c2)), &r15)
                }
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(Some(got), row["class"].as_u64(), "{row}");
    }
}

#[test]
fn classes() {
    let v = vectors();
    let m = mapped();
    let mut money = at_least(2, 4);
    money.extend([delay0(), all(&[4, 5])]);
    let s_pol = policy_over(
        &[WA, WB, WC, WD],
        vec![(class::MONEY, money), (class::POLICY, at_least(2, 4)), (class::RECOVERY, at_least(2, 4))],
        m,
    );
    let mut w = World::new(Spec { n: 4, s_policy: Some(s_pol), ..spec() });
    w.put_wallet(WD, default_wallet(0x1d, 0x2d, Some(0x3d), true, m));
    w.bind_p(WC);
    let cur = w.rules.currency_asset;
    // The builder's creators of each pair, in the log's order.
    let mut creators = [
        (WC, vec![WC], transfer(cur, m), P_ID),
        (WC, vec![WC], Action::PolicySet(new_policy(m)), ZERO32),
        (WA, vec![0x1a, 0x2a], Action::RecoveryStart(new_policy(m)), ZERO32),
        (WB, vec![0x1b, 0x2b], cancel_body(2), ZERO32),
    ]
    .into_iter()
    .enumerate();
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        let (i, (a, keys, action, p)) = creators.next().unwrap();
        assert!(named(step).contains(&format!("(0x{:04X}, 1)", action.pair().0)), "{}", named(step));
        let (got, id) = w.create(i as u8 + 1, a, &keys, action, p);
        check_verdict(named(step), got, &step["verdict"], false);
        if p == P_ID {
            w.unbind_p(a);
        }
        Some(id)
    };
    assert_eq!(replay(&mut w, &v["classes"]["logs"][0], &mut other, &mut nothing_after), (16, 4));
}

// ------------------------------------------------------------ safety

#[test]
fn safety_allowance_spent() {
    let v = vectors();
    let mut w = World::new(spec());
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        assert_eq!(named(step), "S has a recovery pending");
        w.set_pending(PendingPolicy::RECOVERY, new_policy(mapped()), T0 + 30 * DAY_MS);
        None
    };
    assert_eq!(replay(&mut w, log(&v["safety"], "allowanceSpent"), &mut other, &mut nothing_after), (14, 1));
}

fn pending_recovery() -> World {
    let mut w = World::new(spec());
    w.set_pending(PendingPolicy::RECOVERY, new_policy(mapped()), T0 + 30 * DAY_MS);
    w
}

#[test]
fn safety_drained() {
    let v = vectors();
    let mut w = pending_recovery();
    w.bind_p(WC);
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        match named(step) {
            "A drained to everydayReserve" => None,
            "S's POLICY rule cancels the POLICY_SET (kind 3)" => {
                // S's POLICY_CANCEL of kind 3 in direct mode: B with its
                // STOP key and C.
                let id = w.pids[&2];
                let op = Op::PolicyCancel(PolicyCancel { kind: 3, proposal_id: id });
                let (got, _) = w.go(&Tx { principal: S_ID, ..tx(op, WB, &[0x2b, WC]) });
                check_verdict(named(step), got, &step["verdict"], false);
                Some(id)
            }
            s => panic!("{s}"),
        }
    };
    assert_eq!(replay(&mut w, log(&v["safety"], "drained"), &mut other, &mut nothing_after), (13, 2));
}

#[test]
fn safety_fence_drain_approve_again() {
    let v = vectors();
    let mut w = pending_recovery();
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        match named(step) {
            "A fences its stolen phone: its policy's seq rises" => {
                w.set_wallet(WA, default_wallet(0x4a, 0x2a, Some(0x3a), false, mapped()))
            }
            "the thief had drained A to everydayReserve" => {}
            s => panic!("{s}"),
        }
        w.pids.get(&1).copied()
    };
    assert_eq!(replay(&mut w, log(&v["safety"], "fenceDrainApproveAgain"), &mut other, &mut nothing_after), (4, 2));
}

#[test]
fn safety_cancel_nothing_pending() {
    let v = vectors();
    let mut w = World::new(spec());
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        let m = mapped();
        match named(step) {
            "A drained to everydayReserve; nothing pending on S" => return None,
            "a WEAKENING is pending, of the other kind" => {
                w.set_pending(PendingPolicy::WEAKENING, new_policy(m), w.now + 2 * DAY_MS)
            }
            "a RECOVERY starts in direct mode" => {
                w.set_pending(PendingPolicy::RECOVERY, new_policy(m), w.now + 30 * DAY_MS)
            }
            "the recovery falls due before the cancel runs" => {
                w.set_pending(PendingPolicy::RECOVERY, new_policy(m), w.now)
            }
            s => panic!("{s}"),
        }
        w.pids.get(&1).copied()
    };
    assert_eq!(replay(&mut w, log(&v["safety"], "cancelNothingPending"), &mut other, &mut nothing_after), (4, 4));
}

// ------------------------------------------------------------ helpers

/// The `helpers` logs' world at `rules`: S of A, B and C, each class two
/// of the three, A and B wallets with the default rules (a phone, a backup
/// and a contact), C plain.
fn helpers_world(rules: Rules) -> World {
    let pol = policy_over(
        &[WA, WB, WC],
        vec![(class::MONEY, at_least(2, 3)), (class::POLICY, at_least(2, 3)), (class::RECOVERY, at_least(2, 3))],
        mapped(),
    );
    World::new(Spec { s_policy: Some(pol), rules, ..spec() })
}

/// The contacts' logs' first step: A's and B's contacts, keys no other
/// member's rules name, sign S's RECOVERY_START in direct mode.
fn contacts_start(w: &mut World, step: &Json) -> Option<B32> {
    assert_eq!(named(step), "RECOVERY_START signed by R_A and R_B");
    let x = Tx { principal: S_ID, ..tx(Op::RecoveryStart(new_policy(mapped())), WA, &[0x3a, 0x3b]) };
    let (got, _) = w.go(&x);
    check_verdict(named(step), got, &step["verdict"], false);
    None
}

#[test]
fn helpers_contacts_under_12_then_a_cancel_under_15() {
    let v = vectors();
    let mut w = helpers_world(rules_through(12));
    assert_eq!(w.rules.version, 12);
    // Rule version 12: A's and B's contacts start S's recovery in direct
    // mode.
    let l = log(&v["helpers"], "contactsUnder12");
    assert_eq!(replay(&mut w, l, &mut contacts_start, &mut nothing_after), (0, 1));
    // Rule version 15 comes in five days on: a cancel proposal stops it.
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        assert_eq!(named(step), "rule version 15 comes in");
        w.rules = rv15();
        None
    };
    assert_eq!(replay(&mut w, log(&v["helpers"], "cancelUnderFifteen"), &mut other, &mut nothing_after), (4, 1));
}

/// Rule version 13's helper rule (P61 1.36, "A contact counts for no
/// member wallet"): the contacts' RECOVERY_START that rule version 12 runs
/// is refused 0x0205 at the first contact's entry, free.
#[test]
fn helpers_contacts_under_13() {
    let v = vectors();
    let mut w = helpers_world(rules_through(13));
    assert_eq!(w.rules.version, 13);
    assert!(w.rules.helpers_never_count_for_members());
    let l = log(&v["helpers"], "contactsUnder13");
    assert_eq!(replay(&mut w, l, &mut contacts_start, &mut nothing_after), (0, 1));
    assert_eq!(w.s_record().pending, None);
}

/// The recovery A's and B's contacts started under rule version 12 is
/// stopped five days on, under 13, by S's direct POLICY_CANCEL that S's
/// POLICY rule meets. A's phone and contact with C are refused 0x0205 at
/// the contact's entry: it no longer counts on A's STOP (1.36). A's backup
/// and C cancel it; the same cancel again, with nothing waiting, is
/// refused at step 9, 0x1002 naming field 1, free (1.36's shared cancel
/// rule).
#[test]
fn helpers_contacts_under_12_then_a_cancel_under_13() {
    let v = vectors();
    let mut w = helpers_world(rules_through(12));
    assert_eq!(w.rules.version, 12);
    let l = log(&v["helpers"], "contactsUnder12");
    assert_eq!(replay(&mut w, l, &mut contacts_start, &mut nothing_after), (0, 1));
    let cancel = Op::PolicyCancel(PolicyCancel { kind: 2, proposal_id: ZERO32 });
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        let keys: &[u8] = match named(step) {
            "rule version 13 comes in" => {
                w.rules = rules_through(13);
                assert_eq!(w.rules.version, 13);
                assert!(w.rules.helpers_never_count_for_members() && w.rules.shared_cancels_need_waiting());
                return None;
            }
            "A's phone signs with C and A's contact as co-signers: R_A counts for no member" => &[0x1a, WC, 0x3a],
            "A's backup and C sign the cancel: the recovery is cancelled"
            | "the same cancel with nothing waiting: refused at step 9" => &[0x2a, WC],
            name => panic!("no handler for {name}"),
        };
        // The vector lists the co-signers in key-address order, as the chain
        // takes them (`World::bytes`); the mapped keys keep that order, so
        // each entry, and the detail that names it, is the vector's.
        let in_order = keys[1..].windows(2).all(|p| key(p[0]).address() < key(p[1]).address());
        assert!(in_order, "{}: the co-signers' order", named(step));
        let x = Tx { principal: S_ID, ..tx(cancel.clone(), WA, keys) };
        let (got, _) = w.go(&x);
        check_verdict(named(step), got, &step["verdict"], false);
        None
    };
    let l = log(&v["helpers"], "cancelUnderThirteen");
    assert_eq!(replay(&mut w, l, &mut other, &mut nothing_after), (0, 4));
    assert_eq!(w.s_record().pending, None, "the recovery cancelled");
}

/// 1.36's reads in a shared account's own transaction, at rule versions 12
/// and 13 alike: S's direct POLICY_CANCEL, signed by A's backup and C,
/// reads each member's wallet record strictly at step 9, in the policy's
/// order. A's (member 0) that can't be read refuses it 0x0219 first,
/// though B's (member 1) is 4,021 bytes; then B's refuses it 0x1009,
/// header field 14; at 4,020 bytes the cancel runs. C, a plain member,
/// signs as entry 0 (keyId), so step 8 reads no wallet record of A's and
/// A's is first read in the members' walk.
fn direct_member_record(rule_version: u32, id: &str) {
    let v = vectors();
    let mut w = helpers_world(rules_through(rule_version));
    assert_eq!(w.rules.version, rule_version);
    let cancel = Op::PolicyCancel(PolicyCancel { kind: 2, proposal_id: ZERO32 });
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        match named(step) {
            "a recovery waits; A's record (member 0) no longer decodes and B's (member 1) is 4,021 bytes \
             (test states)" => {
                w.set_pending(PendingPolicy::RECOVERY, new_policy(mapped()), T0 + 30 * DAY_MS);
                w.record_as(&wkey(WA), Stands::Unreadable);
                w.record_as(&wkey(WB), Stands::Bytes(4_021));
            }
            "A's record reads again" => w.record_as(&wkey(WA), Stands::Reads),
            "B's record is 4,020 bytes" => w.record_as(&wkey(WB), Stands::Bytes(4_020)),
            name => {
                let x = Tx { principal: S_ID, ..tx(cancel.clone(), WC, &[WC, 0x2a]) };
                let (got, _) = w.go(&x);
                check_verdict(name, got, &step["verdict"], false);
            }
        }
        None
    };
    assert_eq!(replay(&mut w, log(&v["helpers"], id), &mut other, &mut nothing_after), (0, 6));
    assert_eq!(w.s_record().pending, None, "the recovery cancelled");
}

#[test]
fn helpers_direct_member_record_under_12() {
    direct_member_record(12, "directMemberRecordUnder12");
}

#[test]
fn helpers_direct_member_record_under_13() {
    direct_member_record(13, "directMemberRecord");
}

// ------------------------------------------------------------ held keys

#[test]
fn held_keys_naming_attack() {
    let v = vectors();
    let m = mapped();
    let s_pol = policy_over(
        &[WA, WB, WC, WD],
        vec![(class::MONEY, at_least(2, 4)), (class::POLICY, at_least(3, 4)), (class::RECOVERY, at_least(1, 4))],
        m,
    );
    let mut w = World::new(Spec { n: 4, plain: vec![], s_policy: Some(s_pol), rules: rv15() });
    let one = || vec![member(0)];
    let d = wallet_policy(
        &[0x1d, 0x2a, 0x2b, 0x2c],
        vec![(class::MONEY, one()), (class::POLICY, one()), (class::STOP, one())],
    );
    w.put_wallet(WD, d);
    w.set_pending(PendingPolicy::RECOVERY, new_policy(m), T0 + 30 * DAY_MS);
    assert_eq!(replay(&mut w, log(&v["heldKeys"], "namingAttack"), &mut no_other, &mut nothing_after), (5, 0));
}

#[test]
fn held_keys_double_use() {
    let v = vectors();
    let m = mapped();
    let mut w = World::new(spec());
    for (a, p, r) in [(WA, 0x1a, 0x3a), (WB, 0x1b, 0x3b)] {
        w.put_wallet(a, default_wallet(p, SHARED_KEY, Some(r), false, m));
    }
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        assert_eq!(named(step), "B fences the shared key: its approval stops counting");
        w.set_wallet(WB, default_wallet(0x1b, 0x78, None, false, mapped()));
        w.pids.get(&1).copied()
    };
    // The builder makes S's recovery pending after C's create, before its
    // record.
    let mut after_tx = |w: &mut World, i: usize| {
        if i == 0 {
            w.set_pending(PendingPolicy::RECOVERY, new_policy(mapped()), T0 + 30 * DAY_MS);
        }
    };
    assert_eq!(replay(&mut w, log(&v["heldKeys"], "doubleUse"), &mut other, &mut after_tx), (7, 1));
}

#[test]
fn held_keys_plain_addresses() {
    let v = vectors();
    let mut w = World::new(spec());
    let both = || vec![member(0), member(1), all(&[0, 1])];
    let b = wallet_policy(
        &[0x1b, WC],
        vec![(class::MONEY, both()), (class::POLICY, both()), (class::STOP, vec![member(1)])],
    );
    w.put_wallet(WB, b);
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        assert_eq!(named(step), "C sets a first policy: its mark is now 1");
        w.set_wallet(WC, default_wallet(0x1c, 0x2c, Some(0x3c), false, mapped()));
        w.pids.get(&1).copied()
    };
    assert_eq!(replay(&mut w, log(&v["heldKeys"], "plainAddresses"), &mut other, &mut nothing_after), (3, 1));
}

/// The awaited logs aren't in the copied file: once a copy brings one, its
/// replay below runs, and it leaves `AWAITED`.
#[test]
fn the_awaited_logs_are_not_in_the_file() {
    let v = vectors();
    for id in AWAITED {
        let held = v["heldKeys"].as_array().unwrap().iter().any(|l| l["id"] == id);
        assert!(!held, "{id} is in the file: take it off AWAITED");
    }
}

/// The record of wallet `a`'s key.
fn wkey(a: u8) -> Vec<u8> {
    wallet::key(&real(a))
}

/// B's rules naming C's address, as the reference's B in the plain address
/// logs: MONEY and POLICY both, STOP C.
fn b_names_c() -> WalletPolicy {
    let both = || vec![member(0), member(1), all(&[0, 1])];
    wallet_policy(&[0x1b, WC], vec![(class::MONEY, both()), (class::POLICY, both()), (class::STOP, vec![member(1)])])
}

/// A and B with the default wallet over the shared key, C plain (`plain`)
/// or with its own; the vectors script makes S's recovery pending after C's
/// create, before its records (`after_tx` at step 0).
fn shared_key_world(plain: bool) -> World {
    let m = mapped();
    let mut w = World::new(Spec { plain: if plain { vec![WC] } else { vec![] }, ..spec() });
    for (a, p, r) in [(WA, 0x1a, 0x3a), (WB, 0x1b, 0x3b)] {
        w.put_wallet(a, default_wallet(p, SHARED_KEY, Some(r), false, m));
    }
    w
}

fn recovery_after_create(w: &mut World, i: usize) {
    if i == 0 {
        w.set_pending(PendingPolicy::RECOVERY, new_policy(mapped()), T0 + 30 * DAY_MS);
    }
}

/// Rule 2 before rule 3: B's approval with the shared key, which A holds,
/// and plain C's address is refused 0x0205 at entry 1 by rule 2, though A's
/// record, which rule 3 would read for the shared key, can't be read.
#[test]
fn held_keys_rule_two_first() {
    let v = vectors();
    let m = mapped();
    let mut w = World::new(spec());
    w.put_wallet(WA, default_wallet(0x1a, SHARED_KEY, Some(0x3a), false, m));
    let both = || vec![member(0), member(1), all(&[0, 1])];
    let stop = vec![member(1), member(2), all(&[0, 1])];
    let b = wallet_policy(
        &[0x1b, WC, SHARED_KEY],
        vec![(class::MONEY, both()), (class::POLICY, both()), (class::STOP, stop)],
    );
    w.put_wallet(WB, b);
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        assert_eq!(named(step), "A's record no longer decodes (a test state)");
        w.record_as(&wkey(WA), Stands::Unreadable);
        latest(w, &[1])
    };
    let l = log(&v["heldKeys"], "ruleTwoFirst");
    assert_eq!(replay(&mut w, l, &mut other, &mut recovery_after_create), (3, 1));
}

/// The proposal of the highest number made among `ns`.
fn latest(w: &World, ns: &[u8]) -> Option<B32> {
    ns.iter().rev().find_map(|n| w.pids.get(n).copied())
}

#[test]
fn held_keys_unreadable_member_record() {
    let v = vectors();
    let Some(l) = held_log(&v["heldKeys"], "unreadableMemberRecord") else { return };
    let mut w = shared_key_world(true);
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        match named(step) {
            "B's record no longer decodes as schemaVersion 2 (a test state)" => {
                w.record_as(&wkey(WB), Stands::Unreadable)
            }
            "B's record reads again" => w.record_as(&wkey(WB), Stands::Reads),
            "C sets a first policy, B's names C's address, a recovery waits, and C's record no longer decodes (a \
             test state)" => {
                w.set_wallet(WC, default_wallet(0x1c, 0x2c, Some(0x3c), false, mapped()));
                w.rules_as(WB, b_names_c());
                w.set_pending(PendingPolicy::RECOVERY, new_policy(mapped()), w.now + 30 * DAY_MS);
                w.record_as(&wkey(WC), Stands::Unreadable);
                return None;
            }
            "C's record reads again" => w.record_as(&wkey(WC), Stands::Reads),
            other => panic!("no handler for {other}"),
        }
        latest(w, &[1, 2])
    };
    assert_eq!(replay(&mut w, l, &mut other, &mut recovery_after_create), (9, 4));
}

#[test]
fn held_keys_oversize_member_record() {
    let v = vectors();
    let Some(l) = held_log(&v["heldKeys"], "oversizeMemberRecord") else { return };
    let mut w = shared_key_world(false);
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        let name = named(step);
        match name {
            "B's record is 4,021 bytes (a test state)" => w.record_as(&wkey(WB), Stands::Bytes(4_021)),
            "B's record is 4,020 bytes" => w.record_as(&wkey(WB), Stands::Bytes(4_020)),
            "C's record is 4,021 bytes (a test state)" => w.record_as(&wkey(WC), Stands::Bytes(4_021)),
            "C's record is 4,020 bytes" => w.record_as(&wkey(WC), Stands::Bytes(4_020)),
            "B's policy names C's address, a recovery waits, and C's record is 4,021 bytes (a test state)" => {
                w.rules_as(WB, b_names_c());
                w.set_pending(PendingPolicy::RECOVERY, new_policy(mapped()), w.now + 30 * DAY_MS);
                w.record_as(&wkey(WC), Stands::Bytes(4_021));
                return None;
            }
            "a second world: A and B with the default wallet, C plain, S's payments wait 0 hours" => {
                *w = World::new(spec());
                w.bind_p(WC);
                return None;
            }
            other => panic!("no handler for {other}"),
        }
        latest(w, &[1, 2, 3])
    };
    assert_eq!(replay(&mut w, l, &mut other, &mut recovery_after_create), (15, 9));
}

#[test]
fn held_keys_rule_three_order() {
    let v = vectors();
    let Some(l) = held_log(&v["heldKeys"], "ruleThreeOrder") else { return };
    let m = mapped();
    let (k1, k2, k3) = (0x7a, 0x7b, 0x7c);
    let mut w = World::new(Spec { plain: vec![], ..spec() });
    w.put_wallet(WA, default_wallet(0x1a, k2, Some(0x3a), false, m));
    w.put_wallet(WB, default_wallet(0x1b, k1, Some(0x3b), false, m));
    let both = || vec![member(0), member(1), all(&[0, 1])];
    let stop = vec![member(0), member(1), member(2), all(&[0, 1]), any(&[3, 2])];
    let c = wallet_policy(&[k1, k2, k3], vec![(class::MONEY, both()), (class::POLICY, both()), (class::STOP, stop)]);
    w.put_wallet(WC, c);
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        match named(step) {
            "A's record is 4,021 bytes (a test state)" => w.record_as(&wkey(WA), Stands::Bytes(4_021)),
            "A's record is 4,020 bytes" => w.record_as(&wkey(WA), Stands::Bytes(4_020)),
            "A's record no longer decodes (a test state)" => w.record_as(&wkey(WA), Stands::Unreadable),
            other => panic!("no handler for {other}"),
        }
        latest(w, &[1])
    };
    assert_eq!(replay(&mut w, l, &mut other, &mut recovery_after_create), (6, 3));
}

#[test]
fn held_keys_unreadable_shared_record() {
    let v = vectors();
    let Some(l) = held_log(&v["heldKeys"], "unreadableSharedRecord") else { return };
    let mut w = shared_key_world(true);
    w.bind_p(WC);
    let s_key = keys::account_policy(&S_ID);
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        let one = latest(w, &[1]);
        match named(step) {
            "S's record no longer decodes as schemaVersion 1 (a test state)"
            | "S's record no longer decodes (a test state)" => w.record_as(&s_key, Stands::Unreadable),
            "S's record decodes but is 4,023 bytes (a test state)" => w.record_as(&s_key, Stands::Bytes(4_023)),
            "S's record is 4,022 bytes" => w.record_as(&s_key, Stands::Bytes(4_022)),
            "C's bearer approval at opVersion 1" => {
                // The reference's step carries no transaction: C's bearer
                // approval of 1, signed at p (the module's doc).
                let id = one.unwrap();
                let p = w.proposal2(&id);
                let digest =
                    pa::bearer_digest(&NET, &id, &S_ID, pa::PAIR_POLICY_CANCEL, &p.action_hash, p.expires_ms).unwrap();
                let approvals = vec![key(WC).eth().sign(&digest).to_vec()];
                let op = Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals });
                let got = w.go(&Tx { principal: P_ID, ..tx(op, WC, &[WC]) }).0;
                check_verdict(named(step), got, &step["verdict"], false);
            }
            other => panic!("no handler for {other}"),
        }
        one
    };
    assert_eq!(replay(&mut w, l, &mut other, &mut recovery_after_create), (14, 5));
}

// ------------------------------------------------------------ terms

#[test]
fn terms() {
    let v = vectors();
    let m = mapped();
    let mut w = World::new(spec());
    // The builder's creates: C's cancel (1), A's POLICY_SET (2).
    assert!(matches!(w.create(1, WC, &[WC], cancel_body(2), ZERO32).0, Out::Ran(0, 0, _)));
    assert!(matches!(w.create(2, WA, &[0x1a, 0x2a], Action::PolicySet(new_policy(m)), ZERO32).0, Out::Ran(0, 0, _)));
    let rec = w.s_record();
    put_shared(&mut w.s, &S2_ID, rec.policy, rec.seq, rec.pending);
    let cases = v["terms"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let got = if id == "opVersion" {
            // A second opVersion of the cancel's pair, which no type has at
            // 15 (so the file gives no actionHash): the cancel's approval
            // with its pair's opVersion set to 2.
            let b = &c["tx"]["body"];
            assert_eq!((b["opType"].as_u64(), b["opVersion"].as_u64()), (Some(0x010B), Some(2)));
            let o = ProposalApprove3 {
                proposal_id: w.real_pid(b["proposalId"].as_str().unwrap()),
                account: b32_of(b["account"].as_str().unwrap()),
                action: cancel_body(2),
                expires_at: b["expiresAt"].as_u64().unwrap(),
                act: ACT_APPROVE,
            };
            let x = tx(Op::ProposalApprove3(Box::new(o)), WC, &[WC]);
            w.admit(&with_pair(&w, &x, (0x010B, 2)))
        } else {
            w.go(&tx_of(&w, &c["tx"])).0
        };
        check_verdict(&format!("terms {id}"), got, &c["expect"], false);
    }
}

// ------------------------------------------------------------ marks, close

#[test]
fn marks() {
    let v = vectors();
    let mut w = World::new(Spec { plain: vec![], ..spec() });
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        let m = mapped();
        match named(step) {
            "A fences a key: its approval stops counting" => {
                w.set_wallet(WA, default_wallet(0x4a, 0x2a, Some(0x3a), false, m));
            }
            "B's weakening falls due: its mark changes with no write" => {
                // The builder's weakening (`at_once=False`), due now.
                let b = real(WB);
                let mut rec = wallet::record(&w.s, &b).unwrap().unwrap();
                let to = default_wallet(0x1b, 0x2b, None, false, m);
                rec.pending = Some(WalletPending { kind: PendingPolicy::WEAKENING, policy: to, applies_at_ms: w.now });
                wallet::put(&mut w.s, &b, &rec, false).unwrap();
            }
            s => panic!("{s}"),
        }
        w.pids.get(&1).copied()
    };
    assert_eq!(replay(&mut w, &v["marks"]["logs"][0], &mut other, &mut nothing_after), (6, 2));
}

#[test]
fn marks_canonical_order() {
    // Each order of three members' approvals leaves their marks in member
    // order, and the first's withdrawal removes its entry alone. The file's
    // mark values are the reference's own; the members are compared.
    let v = vectors();
    let rows = v["marks"]["canonicalOrder"].as_array().unwrap();
    assert_eq!(rows.len(), 6);
    let m = mapped();
    let ws = [(WA, [0x1a, 0x2a]), (WB, [0x1b, 0x2b]), (WC, [0x1c, 0x2c])];
    let members = |ms: &Json| -> Vec<u64> { ms.as_array().unwrap().iter().map(|x| x[0].as_u64().unwrap()).collect() };
    for row in rows {
        let mut w = World::new(Spec { plain: vec![], ..spec() });
        let (got, id) = w.create(1, WC, &[0x1c, 0x2c], Action::PolicySet(new_policy(m)), ZERO32);
        assert!(matches!(got, Out::Ran(0, 0, _)));
        let p = w.proposal2(&id);
        let approve = |act: u8| {
            Op::ProposalApprove3(Box::new(ProposalApprove3 {
                proposal_id: id,
                account: S_ID,
                action: Action::PolicySet(new_policy(m)),
                expires_at: p.expires_ms,
                act,
            }))
        };
        for i in members(&row["inserts"]) {
            let (a, ks) = ws[i as usize];
            assert!(matches!(w.go(&tx(approve(ACT_APPROVE), a, &ks)).0, Out::Ran(0, 0, _)), "{row}");
        }
        let marked = |w: &World| -> Vec<u64> { w.proposal2(&id).marks.iter().map(|x| u64::from(x.member)).collect() };
        assert_eq!(marked(&w), members(&row["marks"]), "{row}");
        let (a, ks) = ws[row["thenZero"].as_u64().unwrap() as usize];
        assert!(matches!(w.go(&tx(approve(ACT_WITHDRAW), a, &ks)).0, Out::Ran(0, 0, _)), "{row}");
        assert_eq!(marked(&w), members(&row["after"]), "{row}");
    }
}

#[test]
fn close() {
    let v = vectors();
    let mut w = World::new(spec());
    assert_eq!(replay(&mut w, &v["close"][0], &mut no_other, &mut nothing_after), (7, 0));
}

#[test]
fn changed_policy() {
    let v = vectors();
    let m = mapped();
    let mut w = World::new(Spec { plain: vec![], ..spec() });
    for (a, p) in [(WA, 0x1a), (WB, 0x1b)] {
        w.put_wallet(a, default_wallet(p, SHARED_KEY, None, false, m));
    }
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        match named(step) {
            "S's policy changes (seq rises)" => {
                let mut rec = w.s_record();
                rec.seq += 1;
                policy::put(&mut w.s, &S_ID, &rec).unwrap();
                w.pids.get(&1).copied()
            }
            "its expiresMs passes; its PROPOSAL_END has not run" => w.pids.get(&2).copied(),
            s if s.starts_with("another shared account S2") => {
                let rec = w.s_record();
                put_shared(&mut w.s, &S2_ID, rec.policy, rec.seq, rec.pending);
                None
            }
            s => panic!("{s}"),
        }
    };
    assert_eq!(replay(&mut w, &v["changedPolicy"][0], &mut other, &mut nothing_after), (9, 3));
}

// ------------------------------------------------------------ executions

#[test]
fn executions_each_pair() {
    let v = vectors();
    let mut w = World::new(spec());
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        assert_eq!(named(step), "a RECOVERY starts in direct mode");
        w.set_pending(PendingPolicy::RECOVERY, recovery_policy(mapped()), T0 + 30 * DAY_MS);
        w.pids.get(&1).copied()
    };
    assert_eq!(replay(&mut w, log(&v["executions"], "eachPair"), &mut other, &mut nothing_after), (17, 1));
}

#[test]
fn executions_replaced_recovery() {
    let v = vectors();
    let mut w = World::new(spec());
    w.set_pending(PendingPolicy::RECOVERY, recovery_policy(mapped()), T0 + 30 * DAY_MS);
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        assert_eq!(named(step), "a new RECOVERY_START replaces the first");
        w.set_pending(PendingPolicy::RECOVERY, new_policy(mapped()), w.now + 30 * DAY_MS);
        w.pids.get(&1).copied()
    };
    assert_eq!(replay(&mut w, log(&v["executions"], "replacedRecovery"), &mut other, &mut nothing_after), (4, 1));
}

#[test]
fn executions_action_checks() {
    let v = vectors();
    let mut w = World::new(spec());
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        match named(step) {
            "a rule version lowers maxSharedMembers to 3" => {
                w.rules.max_shared_members = 3;
                // The builder proves 0x6f with this note.
                records::write(&mut w.s, &keys::receivable(&real(0x6f)), vec![]).unwrap();
            }
            "the bound is raised again" => w.rules.max_shared_members = 16,
            s => panic!("{s}"),
        }
        w.pids.get(&1).copied()
    };
    assert_eq!(replay(&mut w, log(&v["executions"], "actionChecks"), &mut other, &mut nothing_after), (14, 2));
}

/// A POLICY_SET whose MONEY rule needs 100 REP reads, executed after
/// maxRepReads fell to 50: the handler's step 2 refuses it 0x2D09, no
/// detail, charged, and leaves it OPEN; executed once the bound is back.
/// Then at a bound of 100: two REP_COUNTs of k 60 under ANY are refused, the
/// reads of a rule's REP nodes summed; a REP_COUNT of k 100 executes, the
/// bound holding at equality, and replaces the weakening the first left
/// pending; and a REP_SUM whose cap needs 102 reads is refused.
#[test]
fn executions_lower_max_rep_reads() {
    let v = vectors();
    let mut w = World::new(spec());
    // Each note's proposal, in order: the builder's `L.note(.., n, ..)`.
    let mut of_note = [1u8, 1, 2, 4, 4].into_iter();
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        match named(step) {
            "a rule version lowers maxRepReads to 50" => w.rules.max_rep_reads = 50,
            "a later rule version raises it back" | "a later rule version raises maxRepReads to 256" => {
                w.rules.max_rep_reads = 256
            }
            "a rule version lowers maxRepReads to 100" => w.rules.max_rep_reads = 100,
            s => panic!("{s}"),
        }
        w.pids.get(&of_note.next().unwrap()).copied()
    };
    let lg = log(&v["executions"], "lowerMaxRepReads");
    assert_eq!(replay(&mut w, lg, &mut other, &mut nothing_after), (17, 5));
    // The k 100 policy replaced the pending weakening, at its appliesAtMs.
    let pending = w.s_record().pending.unwrap();
    assert_eq!((pending.kind, pending.policy), (PendingPolicy::WEAKENING, rep100_policy(mapped())));
    let steps = lg["steps"].as_array().unwrap();
    assert_eq!(Some(pending.applies_at_ms), steps[6]["after"]["S"]["pending"]["appliesAtMs"].as_u64());
    // The reads each carried MONEY rule needs, as the handler's step 2
    // sums them.
    let reads = |p: Policy| -> u64 {
        let money = p.rules().into_iter().find(|r| r.class == class::MONEY).unwrap();
        money.nodes.iter().map(chain_tx::shared::rep_need).sum()
    };
    let m = mapped();
    assert_eq!([reads(rep100_policy(m)), reads(two60_policy(m)), reads(sum102_policy(m))], [100, 120, 102]);
}

#[test]
fn executions_payment() {
    let v = vectors();
    let s_pol = shared_policy(3, 2, 2, 2, true, mapped());
    let mut w = World::new(Spec { s_policy: Some(s_pol), ..spec() });
    w.bind_p(WC);
    let cur = w.rules.currency_asset;
    let before = money::balance(&w.s, HolderKind::Principal, &S_ID, &cur).unwrap();
    // C creates at p, then is bound to nothing, as the reference's C. B's
    // two approvals of a created asset's transfer follow: at p step 6
    // refuses it, free; at principal zero step 6 admits it and the handler
    // refuses it 0x220C naming field 5, charged.
    let mut after_tx = |w: &mut World, i: usize| {
        if i == 0 {
            w.unbind_p(WC);
        }
    };
    assert_eq!(replay(&mut w, log(&v["executions"], "payment"), &mut no_other, &mut after_tx), (7, 0));
    let after = money::balance(&w.s, HolderKind::Principal, &S_ID, &cur).unwrap();
    assert_eq!(before - after, 250, "S paid the 250");
}

/// A payment of $fake6529 made before the switch to $6529, and one of 250
/// $6529 under a maxAmount lowered to 200: while its action fails
/// BALANCE_TRANSFER's step-6 rules in force each takes no execution, and
/// no approval that names another action (0x2208, field 1, charged), a
/// check made before S's record is read; an approval that names the
/// failing action itself is refused at step 6, free (0x010D, field 5).
/// The second is executed once maxAmount lets it pass again. C creates at
/// p for each and is bound to nothing between, as the reference's C (the
/// module's doc).
#[test]
fn executions_action_in_force() {
    let v = vectors();
    let mut w = World::new(spec());
    w.bind_p(WC);
    let cap = w.rules.max_amount;
    assert_eq!(cap, 21 * 10u128.pow(27), "the reference's maxAmount");
    let s_key = keys::account_policy(&S_ID);
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        let n = match named(step) {
            "the switch to $6529: the currency in force is $6529" => {
                w.switch_to_6529();
                1
            }
            "a definition lowers maxAmount to 200" => {
                w.rules.max_amount = 200;
                2
            }
            "S's record no longer decodes (a test state)" => {
                w.record_as(&s_key, Stands::Unreadable);
                2
            }
            "maxAmount back at 2.1e28" => {
                w.rules.max_amount = cap;
                2
            }
            "S's record reads again" => {
                w.record_as(&s_key, Stands::Reads);
                2
            }
            s => panic!("{s}"),
        };
        w.pids.get(&n).copied()
    };
    // C's creates are steps 0 and 6.
    let mut after_tx = |w: &mut World, i: usize| match i {
        0 | 6 => w.unbind_p(WC),
        5 => w.bind_p(WC),
        _ => {}
    };
    let lg = log(&v["executions"], "actionInForce");
    assert_eq!(replay(&mut w, lg, &mut other, &mut after_tx), (15, 5));
    // S paid the 250 in $6529, and nothing in $fake6529 since the switch.
    let held = |asset: &B32| money::balance(&w.s, HolderKind::Principal, &S_ID, asset).unwrap();
    assert_eq!(held(&ids::asset_fake6529()) - held(&ids::asset_6529()), 250);
}

/// The action check where `executions_action_in_force` doesn't reach it,
/// while the payment's stored action fails a lowered maxAmount: step 9's
/// own takes (rules 2 and 3), C's bearer approval at opVersion 1 and C's
/// execution at opVersion 1; then step 9's rule 3 once the action passes.
/// $6529 is the currency from the start. C stays bound to p, where it
/// signs both opVersion 1 forms (the module's doc).
#[test]
fn executions_action_in_force_uses() {
    let v = vectors();
    let mut w = shared_key_world(true);
    w.bind_p(WC);
    w.switch_to_6529();
    let cap = w.rules.max_amount;
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        let one = w.pids.get(&1).copied();
        match named(step) {
            "a definition lowers maxAmount to 200" => w.rules.max_amount = 200,
            "maxAmount back at 2.1e28" => w.rules.max_amount = cap,
            "C's bearer approval at opVersion 1: closed" => {
                // The reference's step carries no transaction: C's bearer
                // approval of 1, signed at p, over a payment's terms as its
                // PROPOSAL_CREATE at opVersion 1 gives them.
                let id = one.unwrap();
                let p = w.proposal2(&id);
                let Some(Action::Transfer(action)) = Action::decode(pa::PAIR_TRANSFER, &p.action) else {
                    panic!("proposal 1 is a payment");
                };
                let terms = ProposalCreate { account: S_ID, expires_at: p.expires_ms, op_type: p.op_type, action };
                let digest = chain_tx::shared::approve_digest(&NET, &id, &terms);
                let approvals = vec![key(WC).eth().sign(&digest).to_vec()];
                let op = Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals });
                let got = w.go(&Tx { principal: P_ID, ..tx(op, WC, &[WC]) }).0;
                check_verdict(named(step), got, &step["verdict"], false);
            }
            s => panic!("{s}"),
        }
        one
    };
    let lg = log(&v["executions"], "actionInForceUses");
    assert_eq!(replay(&mut w, lg, &mut other, &mut nothing_after), (5, 3));
}

// ------------------------------------------------------------ counts

#[test]
fn counts() {
    let v = vectors();
    let mut w = World::new(spec());
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        let (one, two) = (w.pids[&1], w.pids[&2]);
        let item = |kind, id: B32, due, data: Vec<u8>| Item { kind, due_time: due, object_ref: id, data };
        match named(step) {
            "END of the unapproved one deletes it and its action" => {
                let due = w.proposal2(&one).expires_ms;
                w.now = due;
                v1::end(&mut w.s, &item(PROPOSAL_END, one, due, vec![]), due).unwrap();
                assert!(!records::exists(&w.s, &keys::proposal_action(&one)).unwrap());
                Some(one)
            }
            "END of the approved one queues PURGE of 2 units" => {
                let due = w.proposal2(&two).expires_ms;
                v1::end(&mut w.s, &item(PROPOSAL_END, two, due, vec![]), w.now).unwrap();
                let p = w.proposal2(&two);
                assert_eq!((p.status, p.approvals as usize + p.marks.len()), (Proposal::ENDED, 2));
                Some(two)
            }
            "PURGE deletes the ApprovalKeys, the Proposal and its action" => {
                let due = w.proposal2(&two).expires_ms;
                v1::purge(&mut w.s, &item(PROPOSAL_PURGE, two, due, vec![2]), w.now).unwrap();
                assert!(!records::exists(&w.s, &keys::proposal_action(&two)).unwrap());
                Some(two)
            }
            s => panic!("{s}"),
        }
    };
    assert_eq!(replay(&mut w, &v["counts"][0], &mut other, &mut nothing_after), (6, 3));
}

// ------------------------------------------------------------ principal

#[test]
fn principal() {
    let v = vectors();
    let mut w = World::new(spec());
    // A bound to p, which holds a policy (the reference's `policy: True`)
    // over another wallet of p's: A is no member of it.
    w.bind_p(WA);
    w.bind_p(0x62);
    let one = || vec![member(0)];
    let p_pol = policy_over(&[0x62], vec![(class::MONEY, one()), (class::POLICY, one())], mapped());
    policy::put(&mut w.s, &P_ID, &AccountPolicy { policy: p_pol, pending: None, seq: 0 }).unwrap();
    let mut other = |w: &mut World, step: &Json| -> Option<B32> {
        assert_eq!(named(step), "p is HELD");
        let k = keys::principal(&P_ID);
        let mut pr: Principal = typed::get(&w.s, &k).unwrap();
        pr.status = Principal::HELD;
        typed::put(&mut w.s, &k, &pr).unwrap();
        w.bind_p(WB);
        w.pids.get(&1).copied()
    };
    let lg = v["principal"][0].clone();
    assert_eq!(replay(&mut w, &lg, &mut other, &mut nothing_after), (8, 1));
}

// ------------------------------------------------------------ forms

#[test]
fn forms() {
    let v = vectors();
    let m = mapped();
    let cases = v["forms"].as_array().unwrap();
    assert_eq!(cases.len(), 14);
    let expect = |id: &str| cases.iter().find(|c| c["id"] == id).unwrap_or_else(|| panic!("{id}"))["expect"].clone();
    let mut run = BTreeSet::new();
    let mut check = |id: &str, got: Out| {
        check_verdict(id, got, &expect(id), false);
        run.insert(id.to_string());
    };
    // The builder's world: C's POLICY_SET (1).
    let world = || {
        let mut w = World::new(spec());
        w.bind_p(WC);
        w.bind_p(WA);
        let (got, id) = w.create(1, WC, &[WC], Action::PolicySet(new_policy(mapped())), ZERO32);
        assert!(matches!(got, Out::Ran(0, 0, _)));
        (w, id)
    };
    let (mut w, one) = world();
    let p1 = w.proposal2(&one);
    let ap = |id: B32, act: u8| {
        Op::ProposalApprove3(Box::new(ProposalApprove3 {
            proposal_id: id,
            account: S_ID,
            action: Action::PolicySet(new_policy(m)),
            expires_at: p1.expires_ms,
            act,
        }))
    };
    // Approved by C and A.
    assert!(matches!(w.go(&tx(ap(one, ACT_APPROVE), WC, &[WC])).0, Out::Ran(0, 0, _)));
    assert!(matches!(w.go(&tx(ap(one, ACT_APPROVE), WA, &[0x1a, 0x2a])).0, Out::Ran(0, 0, _)));
    // CREATE opVersion 1, APPROVE and EXECUTE opVersion 2: step 1, 0x0107.
    let at_p = |op: Op, by: u8, keys: &[u8], rv: u32| Tx { principal: P_ID, rv, ..tx(op, by, keys) };
    let pay = BalanceTransfer {
        asset_id: w.rules.currency_asset,
        amount: 1,
        recipient_kind: 2,
        recipient: m(0x99),
        memo: ZERO32,
    };
    let c1 =
        Op::ProposalCreate(ProposalCreate { account: S_ID, expires_at: w.now + DAY_MS, op_type: 0x0901, action: pay });
    check("closed 0108 v1", w.admit(&w.bytes(&at_p(c1, WC, &[WC], 15))));
    let a1 = Op::ProposalApprove(ProposalApprove { proposal_id: one, approvals: vec![vec![0; 65]] });
    check("closed 0109 v2", w.admit(&with_op_version(&w, &at_p(a1, WC, &[WC], 15), 2)));
    let e1 = |id: B32| Op::ProposalExecute(ProposalExecute { proposal_id: id, rep_reads: vec![] });
    check("closed 010C v2", w.admit(&with_op_version(&w, &at_p(e1(one), WC, &[WC], 15), 2)));
    // EXECUTE opVersion 1 of a rule change; opVersion 3 naming another pair.
    check("execute1RuleChange", w.go(&at_p(e1(one), WC, &[WC], 15)).0);
    let e3 = |id: B32, pair: Pair| {
        tx(Op::ProposalExecute3(ProposalExecute3 { proposal_id: id, op_type: pair.0, op_version: pair.1 }), WC, &[WC])
    };
    check("execute3OtherPair", w.go(&e3(one, pa::PAIR_RECOVERY_START)).0);
    // A schemaVersion 1 copy of 1 (number 5): closed to both forms.
    let five = pid_of(5);
    let v1rec = Proposal {
        account: S_ID,
        status: Proposal::OPEN,
        expires_ms: p1.expires_ms,
        policy_hash: p1.policy_hash,
        ..Proposal::default()
    };
    typed::put(&mut w.s, &keys::proposal(&five), &v1rec).unwrap();
    check("execute3SchemaVersion1", w.go(&e3(five, pa::PAIR_POLICY_SET)).0);
    check("schemaVersion1Closed", w.go(&at_p(e1(five), WC, &[WC], 15)).0);
    // The gate on opVersion 1's bearer approvals, each in a world of its
    // own, as the builder's: C's create alone.
    let bearer = |w: &World, id: B32, signers: &[u8]| {
        let p = w.proposal2(&id);
        let digest = pa::bearer_digest(&NET, &id, &S_ID, pa::PAIR_POLICY_SET, &p.action_hash, p.expires_ms).unwrap();
        let approvals = signers.iter().map(|n| key(*n).eth().sign(&digest).to_vec()).collect();
        Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals })
    };
    for (rv, case) in [(14, "approve1 signed for 14 under 15"), (15, "approve1 signed for 15 under 15")] {
        let (mut w2, id2) = world();
        let op = bearer(&w2, id2, &[WC]);
        check(case, w2.go(&at_p(op, WC, &[WC], rv)).0);
    }
    let (mut w3, id3) = world();
    let op = bearer(&w3, id3, &[WC, WA]);
    check("bearerFromWalletWithRules", w3.go(&at_p(op, WC, &[WC], 15)).0);
    // EXECUTE opVersion 1 signed below the gate: step 9, header field 1;
    // with a key W's rules don't name, the signer check first.
    check("execute1SignedFor14Under15", w.go(&at_p(e1(one), WC, &[WC], 14)).0);
    check("signersBeforeTheGate", w.go(&at_p(e1(one), WA, &[0x99], 14)).0);
    // APPROVE opVersion 3 of the schemaVersion 1 record.
    check("approve3SchemaVersion1", w.go(&tx(ap(five, ACT_APPROVE), WC, &[WC])).0);
    assert_eq!(run.len(), 13, "{run:?}");
    assert!(!run.contains("approve1 signed for 15 under 16"));
}

// ------------------------------------------------------------ step 6

#[test]
fn step6() {
    let v = vectors();
    let m = mapped();
    let mut w = World::new(spec());
    assert!(w.rules.delay_cap(), "the row's preview runs rule version 12's payment wait cap");
    w.bind_p(WC);
    let cur = w.rules.currency_asset;
    let pol = shared_policy(3, 2, 2, 2, false, m);
    let bad = policy_over(&[WA], vec![(class::POLICY, at_least(1, 1))], m);
    let run: Vec<PolicyNode> = (0..16).map(member).chain((0..16).map(|_| all(&(0..16).collect::<Vec<_>>()))).collect();
    let over = Policy::from_rules(
        (0x60..0x70u8).map(|a| PolicyMember { kind: MEMBER_WALLET, id: m(a) }).collect(),
        vec![(class::MONEY, run.clone()), (class::POLICY, run.clone()), (class::RECOVERY, run)],
    );
    assert!(over.encode().unwrap().len() > 2_000);
    let pay = transfer(cur, m);
    let create = |action: Action, principal: B32, ci: Vec<u32>| {
        let o = ProposalCreate2 { account: S_ID, expires_at: T0 + DAY_MS, action, creator_indices: ci };
        Tx { principal, ..tx(Op::ProposalCreate2(Box::new(o)), WC, &[WC]) }
    };
    let approve = |action: Action, act: u8, pid: B32| {
        let o = ProposalApprove3 { proposal_id: pid, account: S_ID, action, expires_at: T0 + DAY_MS, act };
        tx(Op::ProposalApprove3(Box::new(o)), WC, &[WC])
    };
    let execute = |pair: Pair| {
        let o = ProposalExecute3 { proposal_id: pid_of(1), op_type: pair.0, op_version: pair.1 };
        tx(Op::ProposalExecute3(o), WC, &[WC])
    };
    let cancel3 = |pid| Action::PolicyCancel(PolicyCancel { kind: 3, proposal_id: pid });
    let set = || Action::PolicySet(pol.clone());
    let p1 = pid_of(1);
    let cases = [
        ("create.policySet", w.bytes(&create(set(), ZERO32, vec![]))),
        ("create.recoveryStart", w.bytes(&create(Action::RecoveryStart(pol.clone()), ZERO32, vec![]))),
        ("create.cancelKind2", w.bytes(&create(cancel_body(2), ZERO32, vec![]))),
        ("create.cancelKind1", w.bytes(&create(cancel_body(1), ZERO32, vec![]))),
        ("create.transferAtPrincipalZero", w.bytes(&create(pay.clone(), ZERO32, vec![]))),
        ("create.transferAtP", w.bytes(&create(pay.clone(), P_ID, vec![]))),
        ("create.badPolicy", w.bytes(&create(Action::PolicySet(bad), ZERO32, vec![]))),
        ("create.cancelKind0", w.bytes(&create(cancel_body(0), ZERO32, vec![]))),
        ("create.cancelKind3", w.bytes(&create(cancel3(pid_of(9)), ZERO32, vec![]))),
        ("create.cancelKind4", w.bytes(&create(cancel_body(4), ZERO32, vec![]))),
        ("create.creatorIndices", w.bytes(&create(set(), ZERO32, vec![1]))),
        ("create.noType", with_pair(&w, &create(cancel_body(2), ZERO32, vec![]), (0x0D03, 1))),
        ("create.policyOver2000Bytes", w.bytes(&create(Action::PolicySet(over.clone()), ZERO32, vec![]))),
        ("approve.policyOver2000Bytes", w.bytes(&approve(Action::PolicySet(over), 1, p1))),
        ("approve.policySet", w.bytes(&approve(set(), 1, p1))),
        ("approve.cancel", w.bytes(&approve(cancel_body(2), 1, p1))),
        ("approve.transfer", w.bytes(&approve(pay, 1, p1))),
        ("approve.act0", w.bytes(&approve(set(), 0, p1))),
        ("approve.act4", w.bytes(&approve(set(), 4, p1))),
        ("approve.idZero", w.bytes(&approve(set(), 1, ZERO32))),
        ("approve.noType", with_pair(&w, &approve(cancel_body(2), 1, p1), (0x0D04, 1))),
        ("approve.cancelKind3", w.bytes(&approve(cancel3(pid_of(2)), 1, p1))),
        // Rule version 12's payment wait cap on a carried policy (1.12): a
        // DELAY of 336 hours passes, 337 fails 0x010D naming field 5.
        ("create.delay336Hours", w.bytes(&create(Action::PolicySet(waits(336, m)), ZERO32, vec![]))),
        ("create.delay337Hours", w.bytes(&create(Action::PolicySet(waits(337, m)), ZERO32, vec![]))),
        ("create.recoveryDelay337Hours", w.bytes(&create(Action::RecoveryStart(waits(337, m)), ZERO32, vec![]))),
        ("approve.delay336Hours", w.bytes(&approve(Action::PolicySet(waits(336, m)), 1, p1))),
        ("approve.delay337Hours", w.bytes(&approve(Action::PolicySet(waits(337, m)), 1, p1))),
        ("execute.listed", w.bytes(&execute(pa::PAIR_RECOVERY_START))),
        ("execute.ethereumPair", w.bytes(&execute((0x0D03, 1)))),
    ];
    // The cases the reference runs through step 6 alone, each `Op::check`
    // under its rule set at its principal: BALANCE_TRANSFER's asset rule
    // and its other rules on an approval's and a create's action (a
    // created asset at principal zero to an address, the currency only at
    // a principal), one maxAmount for a transfer and for an action, and
    // opVersion 1's CREATE refusing a memo, field 4, except under rule set
    // L. $fake6529 is the preview's currency, so its case runs where the
    // currency is $6529, as after the switch.
    let r15 = w.rules.clone();
    assert_eq!(r15.max_amount, 21 * 10u128.pow(27), "the reference's maxAmount");
    let mut switched = r15.clone();
    switched.currency_asset = ids::asset_6529();
    let mut low = r15.clone();
    low.max_amount = 200;
    let (rule_set_l, later) = (Rules::with_later_ops(NET), rules_through(11));
    let at = |principal: B32| TxHeader { principal, ..TxHeader::default() };
    let body = |asset: B32| transfer_body(asset, m);
    let approve_op = |t: BalanceTransfer| {
        let action = Action::Transfer(t);
        let o = ProposalApprove3 { proposal_id: p1, account: S_ID, action, expires_at: T0 + DAY_MS, act: ACT_APPROVE };
        Op::ProposalApprove3(Box::new(o))
    };
    let create_op = |t: BalanceTransfer| {
        let action = Action::Transfer(t);
        let o = ProposalCreate2 { account: S_ID, expires_at: T0 + DAY_MS, action, creator_indices: vec![] };
        Op::ProposalCreate2(Box::new(o))
    };
    let create1 = |action: BalanceTransfer| {
        let op_type = chain_tx::ops::code::BALANCE_TRANSFER;
        Op::ProposalCreate(ProposalCreate { account: S_ID, expires_at: T0 + DAY_MS, op_type, action })
    };
    let made = body(MADE);
    let mut checked: Vec<(String, Result<(), Reject>)> = vec![
        ("approve.createdAssetAtZero".into(), approve_op(made.clone()).check(&at(ZERO32), &r15)),
        ("approve.createdAssetAtP".into(), approve_op(made.clone()).check(&at(P_ID), &r15)),
        (
            "approve.createdAssetToPrincipal".into(),
            approve_op(BalanceTransfer { recipient_kind: 1, recipient: P_ID, ..made.clone() }).check(&at(ZERO32), &r15),
        ),
        (
            "approve.fake6529AtZero".into(),
            approve_op(BalanceTransfer { asset_id: ids::asset_fake6529(), ..made.clone() })
                .check(&at(ZERO32), &switched),
        ),
        (
            "approve.assetZero".into(),
            approve_op(BalanceTransfer { asset_id: ZERO32, ..made.clone() }).check(&at(ZERO32), &r15),
        ),
        ("create.createdAssetAtP".into(), create_op(made).check(&at(P_ID), &r15)),
    ];
    // BALANCE_TRANSFER's other step-6 rules, each 0x010D naming field 5 at
    // an approval at principal zero and at a create at p.
    let faults = [
        ("AmountZero", BalanceTransfer { amount: 0, ..body(cur) }),
        ("AmountOverMax", BalanceTransfer { amount: 21 * 10u128.pow(27) + 1, ..body(cur) }),
        ("RecipientKind0", BalanceTransfer { recipient_kind: 0, ..body(cur) }),
        ("RecipientKind3", BalanceTransfer { recipient_kind: 3, ..body(cur) }),
        ("RecipientZero", BalanceTransfer { recipient: ZERO32, ..body(cur) }),
        ("RecipientZeroPrincipal", BalanceTransfer { recipient_kind: 1, recipient: ZERO32, ..body(cur) }),
        ("AddressNotWord", BalanceTransfer { recipient: [0x11; 32], ..body(cur) }),
        ("Memo", BalanceTransfer { memo: [0x01; 32], ..body(cur) }),
    ];
    for (name, t) in faults {
        checked.push((format!("approve.transfer{name}"), approve_op(t.clone()).check(&at(ZERO32), &r15)));
        checked.push((format!("create.transfer{name}AtP"), create_op(t).check(&at(P_ID), &r15)));
    }
    let most = BalanceTransfer { amount: 21 * 10u128.pow(27), ..body(cur) };
    checked.push(("approve.transferAmountMax".into(), approve_op(most).check(&at(ZERO32), &r15)));
    // One cap: under a maxAmount of 200 a transfer of 250 fails 0x0109
    // naming field 2 and an approval naming it 0x010D naming field 5; 200
    // passes both.
    for amount in [250, 200] {
        let t = BalanceTransfer { amount, ..body(cur) };
        let transfer = Op::BalanceTransfer(t.clone()).check(&at(ZERO32), &low);
        checked.push((format!("transfer.amount{amount}UnderMaxAmount200"), transfer));
        checked.push((format!("approve.transfer{amount}UnderMaxAmount200"), approve_op(t).check(&at(ZERO32), &low)));
    }
    // A memo: rule set L takes one; every rule set from rule version 1
    // refuses it, rule version 11's as the preview's.
    let memo = BalanceTransfer { memo: [0x01; 32], ..body(cur) };
    checked.push(("create1.memo".into(), create1(memo.clone()).check(&at(ZERO32), &r15)));
    checked.push(("create1.memoUnderL".into(), create1(memo.clone()).check(&at(ZERO32), &rule_set_l)));
    checked.push(("approve.transferMemoFrom11".into(), approve_op(memo.clone()).check(&at(ZERO32), &later)));
    checked.push(("create1.memoFrom11".into(), create1(memo).check(&at(ZERO32), &later)));
    let all_cases = v["step6"].as_array().unwrap();
    let named: BTreeSet<&str> = cases.iter().map(|c| c.0).chain(checked.iter().map(|c| c.0.as_str())).collect();
    assert_eq!((cases.len() + checked.len(), named.len()), (all_cases.len(), all_cases.len()));
    for (id, got) in &checked {
        let want = &all_cases.iter().find(|c| c["id"] == id.as_str()).unwrap_or_else(|| panic!("{id}"))["expect"];
        match (hex_of(&want["code"]), got) {
            (None, Ok(())) => {}
            (Some(code), Err(r)) => {
                assert_eq!((u32::from(r.code), r.detail), (code, hex_of(&want["detail"]).unwrap()), "{id}")
            }
            _ => panic!("{id}: got {got:?}, want {want}"),
        }
    }
    for (id, bytes) in cases {
        let want = &all_cases.iter().find(|c| c["id"] == id).unwrap_or_else(|| panic!("{id}"))["expect"];
        let got = w.admit(&bytes);
        match (hex_of(&want["code"]), got) {
            (None, Out::Ran(..)) => {}
            (Some(code), Out::Refused(r)) => {
                assert_eq!((u32::from(r.code), r.detail), (code, hex_of(&want["detail"]).unwrap()), "{id}")
            }
            _ => panic!("{id}: got {got:?}, want {want}"),
        }
    }
}
