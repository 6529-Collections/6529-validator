//! P61 "Shared account rule changes by proposal, and member approvals: rule
//! version 15", its "From rule version 17" part, from
//! signed bytes to state with section 6's fee step, under rule version 15's
//! preview with delayed large payments and co-signing ("Co-signing through
//! a wallet's own rules: rule version 17") opened over it at its own rule
//! version (`chain_tx::holds::open`, `chain_tx::cosign::opened`), as the
//! table's row 17 opens both over row 16:
//! - role-8 groups on a member approval at principal zero: a rule change
//!   and a payment, each group approving as its wallet's own approval
//!   would (bit, mark, ApprovalKeys, weight pair), its keys proven as a
//!   co-signer's are (role8Approve);
//! - a group for a member that took its approval back, and over a
//!   take-back entry {j, 0} already in `marks`: one entry for the member,
//!   written through `put_mark` (role8AfterTakeBack);
//! - role 8 on any act but APPROVE refused 0x010F at step 5, before step
//!   6's 0x010D at field 7, on a rule change and on W's WITHDRAW of a
//!   payment; at a principal role 8 keeps co-signing's meaning (role8Act);
//! - a named wallet that is no member, W's own, a plain member, a helper's
//!   key or a foreign key (role8Named); a group's rule not met, or met
//!   not minimally (role8Rule);
//! - one key twice across groups, a key another member holds (0x2217), and
//!   the held keys as stored before the transaction: two members approving
//!   in one transaction refused for each other's stored keys (role8Keys);
//! - a named member's record that can't be read (0x0219, free), and one of
//!   exactly 4,020 bytes read and priced in full (role8Records);
//! - S's record that can't be read: no group checked, the handler failing
//!   0x1002 charged, a phone alone 0x0212 free (role8SUnreadable);
//! - a phone alone approving a payment of the currency: the 0x80 flag on
//!   its mark and CoSpend counting the amount; each of its four conditions
//!   failing 0x0212 naming the signature list, free; a lock after the
//!   approval stopping it counting at execution and an unlock bringing it
//!   back; a group's phone, and a group's CoSpend full; the phone after a
//!   take-back (phoneAloneAfterTakeBack);
//! - a phone alone's WITHDRAW of a payment approval: admitted, refused while
//!   W is locked, and taking no CoSpend: 800 approved at a 1,000 limit,
//!   then taken back, nothing given back; where one member alone meets S's
//!   MONEY rule, refused 0x0212 and its MONEY's WITHDRAW admitted;
//! - condition 3 over a change waiting in S's record too: an easing that
//!   lets one member alone pay refusing a phone alone 0x0212, free, one that
//!   still needs two admitting it, the meter counting both rules'
//!   evaluations; with no record for S, 0x0212, free;
//! - a CLOSE or a rule change by a phone alone refused 0x0212, as at 15;
//! - at an identity principal after co-signing's check: one key, one member
//!   (0x2217 for a co-signer's key another member holds) and the safety
//!   approval, paid by the identity and counted against no allowance, its
//!   own or W's, the counted members meeting its MONEY rule; a plain W's
//!   co-signers approving nothing of their own; W's WITHDRAW with a
//!   co-signer of the identity's at step 9's bound, W's CoSpend read and
//!   the test counted once;
//! - at an identity principal, W's phone alone with nothing else in the
//!   list off co-signing's path: admitted, flagged, CoSpend counted; with
//!   fifteen role-8 entries, or a plain member's own address as its
//!   co-signer, on that path, a member approval MONEY's: 0x0212, free;
//! - the bound: the held keys at one group, their term's most, with a W
//!   that is no member; fifteen groups of one phone each with W's phone,
//!   sixteen entries all phone-alone: step 9's bound exactly, the work used
//!   exactly, within the bound on it, and one RU short of that work run out
//!   with nothing of the approval kept; a seventeenth entry refused at
//!   decoding; each role-8 entry its Receivable check, 3,700, and
//!   condition 3's test, 14 RU an evaluation, at most 448; an APPROVE
//!   naming a created asset's transfer at step 9's bound, with no CoSpend
//!   read and no test, refused by the handler, charged;
//! - the rule set before 17: role 8 on a member approval refused at step 5,
//!   a phone alone 0x0212, as at 15;
//! - groups in S's member order where it differs from their address order
//!   (0x2217 naming the earlier member's entry, ApprovalAt in member order),
//!   on a proposal that takes no approvals, and rule 3's reads priced once
//!   across W and a group; a recovery, or a change adding a member who
//!   meets S's MONEY rule alone, waiting: a phone alone 0x0212;
//! - take-backs from rule version 17 (the draft rules, lines 24512-24518,
//!   :24777-24782, :24799-24806): a member's WITHDRAW
//!   leaving its take-back entry {i, 0}, approved or not, one entry however
//!   often, none for a wallet that is no member; a bearer approval for that
//!   member refused 0x220C, field 2 and its entry, charged as rule version
//!   10's refusal at the same entry, on a rule change and a payment; the
//!   canonical order in all 18 cases; an APPROVE rewriting or removing the
//!   entry; END and PURGE counting it as a unit; before 17, none written;
//!   a payment in another asset never made, and one in $fake6529 after the
//!   switch refused at step 6, free, with no take-back entry; a phone's
//!   WITHDRAW naming a created asset's transfer at step 9's bound, refused
//!   by the handler, charged; a bearer approval at principal zero refused
//!   0x020C, since it needs a PERSON principal (takeBack);
//! - a take-back's fee figures (the draft rules in
//!   draft A): the least take-back, at least 124,916 RU before S's
//!   policy read, 138,016 as the meter charges it, its END and PURGE,
//!   57,400, and the basis points they give;
//! - a payment's bearer entry refused behind one that counts: nothing of
//!   the earlier entry kept, no bit, no ApprovalAt and no Approval record
//!   (the draft rules);
//! - a WITHDRAW of a payment whose action no longer passes: with the
//!   stored action in its body refused at step 6, free; with another that
//!   passes, refused at the handler's step 1, 0x2208, charged
//!   (the draft rules).

use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
use chain_exec::handlers::proposal_actions as pa_exec;
use chain_exec::tdh::{HeldLists, Lists};
use chain_exec::typed::{
    self, AccountPolicy, ApprovalKeys, CoSpend, FeeSpend, IdentityImport, MemberMark, Meta, PendingPolicy, Principal,
    Proposal, Proposal2, StoredProposal, TdhDay,
};
use chain_exec::wallet::{self, WalletPending, WalletRecord};
use chain_exec::{items, membership, money, nonce, policy, tx, Block, EntryOrdinal, Env, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind, APPROVER_CLUSTER, APPROVER_PRINCIPAL};
use chain_state::state::{Entries, StateError, StateView, StateWrite};
use chain_state::{records, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER};
use chain_tx::ids;
use chain_tx::member_groups as mg;
use chain_tx::ops::{BalanceTransfer, Op, PolicyCancel, ProposalApprove, CANCEL_RECOVERY, RECIPIENT_ADDRESS};
use chain_tx::proposal_actions::{
    self as pa, Action, ProposalApprove3, ProposalCreate2, ProposalExecute3, ACT_APPROVE, ACT_CLOSE, ACT_WITHDRAW,
    PHONE_ALONE_FLAG,
};
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::sig::Native;
use chain_tx::testing::{P256Wallet, Passkey, Wallet};
use chain_tx::wallet_rules::{Lock, WalletPolicy, SOLO_STOP_NONE, WALLET_POLICY_READ_MAX};

const NET: B32 = [0x7d; 32];
const S: B32 = [0x5d; 32];
const X: B32 = [0xa3; 32];
const T0: u64 = 1_800_000_000_000;
const DAY_MS: u64 = 86_400_000;
const DAY: u32 = 20_833;
const ONE: u128 = 1_000_000_000_000_000_000;
const TO: [u8; 20] = [0x5e; 20];
const WORK: u64 = 6_000_000;

/// The bound on a member approval's work from rule version 17, at 50 RU a
/// byte: W's phone as entry 0, W's own key, and fifteen groups of one
/// passkey each, a payment, all sixteen phone-alone, each term at its
/// most. The reference prints it: `approve17("payment", entry0_own=True)`,
/// proposals.py. A bound, not the work an approval
/// uses ("Every figure is a bound", the draft rules in
/// draft B): its terms at their most are never all met at once.
const ROLE8_WORST: u64 = 4_127_782;

/// Step 9's bound for that approval, which counts no handler state (5.4,
/// as at rule version 15). The reference prints it:
/// `approve17_bound("payment", entry0_own=True)`, proposals.py in
/// draft C.
const ROLE8_LEAST: u64 = 3_566_182;

/// What that approval uses in `role8_worst_world`, term by term at the
/// spec's prices (the draft rules), its opWork first:
/// - W's record, 4,020 bytes at 12 RU a byte, 48,240 (:24044, :32583);
/// - step 9's held-key reads: the Proposal, 3,700, and S's policy, 12 RU a
///   byte of its 1,189 (:23713-23716): no member has approved, so no
///   ApprovalKeys is read, and every member's record is W's or a group's;
/// - each group's record, 4,020 bytes, 15 x 48,240 (:27358-27362); each
///   role-8 entry's Receivable check, 15 x 3,700 (:27363-27364, :27389);
///   each phone's CoSpend read, 16 x 3,700 (:27370-27371);
/// - condition 3's test on S's MONEY rule (:24026-24027), no change
///   waiting: each of the 16 members alone, none meeting it, 16
///   evaluations at 14 RU (:27072-27078, :27369);
/// - APPROVE's base 30,700, its entry less the recovery 16,800 and the
///   hashing 226, then S's policy read again in the handler (:24054);
/// - each group's pair reads, 15 x 16,800 (:24128).
///
/// Then 16 passkeys at 135,000 (:24045), and the new state at 50 RU a byte
/// (:32558): the first Nonce, 146 (:22193); 16 ApprovalKeys of one key,
/// 127 each (:24121); W's Approval pair and ApprovalAt, 440, W alone
/// being bound (:24180); 16 CoSpend records, 126 each (:27651); 16 marks
/// entries, 9 each (:24176). Entry 0 is W's own key, so the envelope's
/// Receivable check of entry 0 adds nothing (:32707-32714).
const ROLE8_WORLD_OP_WORK: u64 = 1_218_726;
const ROLE8_WORLD_RU: u64 = 3_617_626;

/// S's AccountPolicy value over sixteen members (CE, 4.1): its header 4,
/// `version` 1, the members' count 4 and 16 x 33, the nodes' count 4 and
/// their 639 bytes (MONEY 233, POLICY 203, RECOVERY 203; a node 10 and its
/// inputs and argument), `pending` absent 1 and `seq` 8.
const S_POLICY_BYTES: u64 = 4 + 1 + 4 + 16 * 33 + 4 + 639 + 1 + 8;
const S_POLICY_READ: u64 = 12 * S_POLICY_BYTES;
const ROLE8_STEP9_READS: u64 = 48_240 + 3_700 + S_POLICY_READ + 15 * 48_240 + 15 * 3_700 + 16 * 3_700 + 16 * 14;
const ROLE8_HANDLER_WORK: u64 = 30_700 + 16_800 + 226 + S_POLICY_READ + 15 * 16_800;
const ROLE8_WORLD_STATE: u64 = 146 + 16 * 127 + 440 + 16 * 126 + 16 * 9;

const _: () = assert!(S_POLICY_BYTES == 1_189);
const _: () = assert!(ROLE8_WORLD_OP_WORK == ROLE8_STEP9_READS + ROLE8_HANDLER_WORK);
const _: () = assert!(ROLE8_WORLD_RU == ROLE8_WORLD_OP_WORK + 16 * 135_000 + 50 * ROLE8_WORLD_STATE);
const _: () = assert!(ROLE8_LEAST < ROLE8_WORLD_RU && ROLE8_WORLD_RU < ROLE8_WORST);

/// Step 9's bound for `role8_bound_at_one_group`'s approval, which counts
/// no handler state. The reference prints it as the second figure of
/// `approve17_shape("payment", groups=((SIG56, SIG56),), entry0_own=True,
/// w_member=False, w_cosigners=(SIG56,))`, proposals.py in
/// draft C.
const ROLE8_ONE_GROUP_LEAST: u64 = 1_618_482;

/// Step 9's bound for `phone_alone_withdraw_bound`'s WITHDRAW: W's phone
/// alone at principal zero, no group, entry 0 W's own key, no tip. The
/// reference prints it as the second figure of `approve17_shape("payment",
/// groups=(), entry0_own=True, act=ACT_WITHDRAW)`, proposals.py at
/// the reference: a WITHDRAW's bound counts W's CoSpend read and the
/// test, since its phone path may run (the draft rules lines 25282-25289 and
/// 25295-25300).
const PHONE_WITHDRAW_LEAST: u64 = 1_126_242;

/// Step 9's bound for `a_principal_s_withdraw_bound`'s WITHDRAW at identity
/// X: entry 0 W's own phone, W's recovery code through role 2, the phone of
/// O, X's co-signer, through role 8, a payment, no tip. The reference prints
/// it as the second figure of `approve17_shape("payment", principal_p=True,
/// groups=((SIG56,),), entry0_own=True, w_cosigners=(SIG56,),
/// act=ACT_WITHDRAW)`, proposals.py. At a principal
/// only W can count through EVERYDAY, so it counts W's CoSpend read and the
/// test once, never the co-signer's.
const A_PRINCIPAL_S_WITHDRAW_LEAST: u64 = 1_503_846;

/// Step 9's bound for `take_back_of_a_created_asset_s_transfer_bound`'s
/// WITHDRAW: W's phone at principal zero, a passkey that is not W's own key,
/// no group, no tip, its body naming a created asset's transfer. The
/// reference prints it as the second figure of `approve17_shape("payment",
/// groups=(), act=ACT_WITHDRAW, currency=False)`, proposals.py in
/// draft D, and vectors-proposal-actions.json there holds it as
/// `prices.role8Worst.takeBackCreatedAssetAtZero`. A WITHDRAW counts W's
/// CoSpend read and the test on any asset, since a phone may take back on
/// any asset (the draft rules lines 25282-25285 and 25291-25296 in
/// draft E): 3,700 and 448 over the same transfer's APPROVE, 1,125,794.
const TAKE_BACK_CREATED_ASSET_LEAST: u64 = 1_129_942;

/// Step 9's bound for `approve_of_a_created_asset_s_transfer_bound`'s
/// APPROVE: W's own phone at principal zero, alone meeting W's MONEY rule,
/// no group, no tip, its body naming a created asset's transfer. The
/// reference prints it as the second figure of `approve17_shape("payment",
/// groups=(), entry0_own=True, act=ACT_APPROVE, currency=False)`,
/// proposals.py: an approval of a created asset's
/// transfer counts no CoSpend and no test (the draft rules),
/// 3,700 and 448 under the same approval of the
/// currency, 1,126,242.
const APPROVE_CREATED_ASSET_LEAST: u64 = 1_122_094;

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
    /// A WALLET_COSIGNER entry (role 8) for wallet `w`.
    fn entry8(&self, id: &B32, w: &[u8; 20]) -> SigEntry {
        match self {
            Key::Eth(k) => k.wallet_cosigner_entry(id, w, &NET),
            Key::Raw(k) => k.wallet_cosigner_entry(id, w, &NET),
            Key::Pass(k) => k.wallet_cosigner_entry(id, w, &NET),
        }
    }
}

fn eth(name: &str) -> Key {
    Key::Eth(Wallet::from_seed(format!("rv17 member approvals key {name}").as_bytes()))
}

/// A passkey-born member wallet at its phone's address, with the default
/// wallet rules over its phone P, its recovery code B and its contact R.
#[derive(Clone)]
struct Member {
    p: Key,
    b: Key,
    r: Key,
}

impl Member {
    fn w(&self) -> [u8; 20] {
        self.p.address()
    }
    fn ruled(&self) -> Ruled {
        Ruled {
            w: self.w(),
            pol: default_policy(&self.p, &self.b, &self.r),
            keys: vec![self.p.clone(), self.b.clone(), self.r.clone()],
        }
    }
}

fn member(i: usize) -> Member {
    Member {
        p: Key::Pass(Passkey::new(format!("rv17 phone {i}").as_bytes(), "6529.io")),
        b: Key::Raw(P256Wallet::from_seed(format!("rv17 recovery code {i}").as_bytes())),
        r: Key::Eth(Wallet::from_seed(format!("rv17 contact {i}").as_bytes())),
    }
}

/// A wallet with rules: its address, its policy and its keys.
#[derive(Clone)]
struct Ruled {
    w: [u8; 20],
    pol: WalletPolicy,
    keys: Vec<Key>,
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}
fn all(inputs: &[u8]) -> PolicyNode {
    PolicyNode::new(node::ALL, inputs.to_vec(), vec![])
}
fn any(inputs: &[u8]) -> PolicyNode {
    PolicyNode::new(node::ANY, inputs.to_vec(), vec![])
}
fn at_least(n: u8, k: u8) -> PolicyNode {
    PolicyNode::new(node::AT_LEAST, (0..n).collect(), vec![k])
}

/// The default wallet (1.29): MONEY ALL [P, B]; POLICY P with B or R;
/// RECOVERY ANY [B, R]; EVERYDAY P; STOP B, or P with R; 100 a day.
fn default_policy(p: &Key, b: &Key, r: &Key) -> WalletPolicy {
    let mk = |k: &Key, kind| PolicyMember { kind, id: address_word(&k.address()) };
    WalletPolicy::from_rules(
        vec![mk(p, MEMBER_WALLET), mk(b, MEMBER_WALLET), mk(r, MEMBER_HELPER)],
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

/// A wallet whose MONEY and POLICY rules are any two of `ks`, all WALLET
/// members.
fn two_of(ks: &[&Key]) -> WalletPolicy {
    let n = ks.len() as u8;
    let members = ks.iter().map(|k| PolicyMember { kind: MEMBER_WALLET, id: address_word(&k.address()) }).collect();
    let rule: Vec<PolicyNode> = (0..n).map(m).chain(std::iter::once(at_least(n, 2))).collect();
    WalletPolicy::from_rules(members, vec![(class::MONEY, rule.clone()), (class::POLICY, rule)], 100 * ONE, 7)
}

/// S's policy over `ws`: MONEY `money` members once T0 has passed (a time
/// node, so a proposal-mode rule), POLICY `k` of them, RECOVERY two.
fn s_rules(ws: &[[u8; 20]], money: u8, k: u8) -> Policy {
    let n = ws.len() as u8;
    let members = ws.iter().map(|w| PolicyMember { kind: MEMBER_WALLET, id: address_word(w) }).collect();
    let mut money_rule: Vec<PolicyNode> = (0..n).map(m).collect();
    money_rule.push(at_least(n, money));
    money_rule.push(PolicyNode::new(node::AFTER, vec![], (T0 - DAY_MS).to_be_bytes().to_vec()));
    money_rule.push(all(&[n, n + 1]));
    let rule = |k: u8| -> Vec<PolicyNode> { (0..n).map(m).chain(std::iter::once(at_least(n, k))).collect() };
    Policy::from_rules(members, vec![(class::MONEY, money_rule), (class::POLICY, rule(k)), (class::RECOVERY, rule(2))])
}

/// S's policy over `ws` with MONEY two members, POLICY `k`.
fn s_policy(ws: &[[u8; 20]], k: u8) -> Policy {
    s_rules(ws, 2, k)
}

fn cur(r: &Rules) -> B32 {
    r.currency_asset
}

/// Rule version 15's rule set, the table's rows through rule version 15
/// (`Rules::proposal_actions_preview`): the rule set before 17.
fn rv15() -> Rules {
    Rules::proposal_actions_preview(NET)
}

/// Rule version 15's rule set with rule version 17's delayed large payments
/// open (`holds::open`), as rule version 17's definition opens PAYMENT_HOLD
/// and every later rule version's carries it over (the draft rules),
/// then co-signing, which rule version 17 opens
/// too, opened over them: member approvals' groups and the phone alone with
/// it. `rv15()` stays at rule version 15.
fn rv17() -> Rules {
    let mut r = rv15();
    let mut d = chain_tx::versions::Definition::of(&r);
    chain_tx::holds::open(&mut d);
    r.define(&d);
    let at = r.version;
    let r = chain_tx::cosign::opened(r, at);
    assert!(r.wallet_cosign_open() && r.payments_held());
    r
}

/// What step 9 and the handler made of a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Out {
    /// Executed: code, detail, and whether the charge counts against the
    /// fee allowance.
    Ran(u16, u32, bool),
    Refused(Reject),
}

fn siglist() -> Reject {
    Reject::signatures(codes::SIGNER_THRESHOLD, 0)
}
fn list(item: u32) -> Reject {
    Reject::signatures(codes::SIGNATURE_LIST, item)
}
fn not_bound(item: u32) -> Reject {
    Reject::signatures(codes::KEY_NOT_BOUND, item)
}
fn in_use(item: u32) -> Reject {
    Reject::signatures(codes::KEY_IN_USE, item)
}
fn unreadable() -> Reject {
    chain_tx::wallet_record::unreadable()
}

/// A transaction to build: the operation, its wallet W (the header's
/// `keyId`), entry 0's key, its co-signers, its role-8 entries (wallet,
/// key), principal, the rule version it is signed for, `maxWork` and
/// `tipPerRu`.
#[derive(Clone)]
struct Tx {
    op: Op,
    w: [u8; 20],
    by: Key,
    cos: Vec<Key>,
    g8: Vec<([u8; 20], Key)>,
    principal: B32,
    rv: u32,
    max_work: u64,
    tip: u128,
}

/// `rv` 0 signs for the rule version in force; `maxWork` 6,000,000 and
/// `maxFee` 20 coins; no tip (`tip` sets one).
fn tx(op: Op, w: [u8; 20], by: &Key) -> Tx {
    Tx { op, w, by: by.clone(), cos: vec![], g8: vec![], principal: ZERO32, rv: 0, max_work: WORK, tip: 0 }
}

impl Tx {
    fn co(mut self, k: &Key) -> Tx {
        self.cos.push(k.clone());
        self
    }
    /// A role-8 entry for wallet `w` signed by `k`.
    fn g8(mut self, w: [u8; 20], k: &Key) -> Tx {
        self.g8.push((w, k.clone()));
        self
    }
    /// A group: member `x`'s wallet, signed by `keys`.
    fn group(mut self, x: &Member, keys: &[&Key]) -> Tx {
        for k in keys {
            self.g8.push((x.w(), (*k).clone()));
        }
        self
    }
    fn principal(mut self, p: B32) -> Tx {
        self.principal = p;
        self
    }
    fn max_work(mut self, max_work: u64) -> Tx {
        self.max_work = max_work;
        self
    }
    fn tip(mut self, tip_per_ru: u128) -> Tx {
        self.tip = tip_per_ru;
        self
    }
    /// The item naming co-signer `k`: entry 0 is item 1, the co-signers
    /// follow in ascending address order.
    fn co_item(&self, k: &Key) -> u32 {
        let mut a: Vec<[u8; 20]> = self.cos.iter().map(Key::address).collect();
        a.sort_unstable();
        2 + a.iter().position(|x| *x == k.address()).unwrap() as u32
    }
    /// The item naming the role-8 entry of wallet `w` and key `k`: after
    /// the co-signers, ascending by (wallet, key address).
    fn item8(&self, w: &[u8; 20], k: &Key) -> u32 {
        let mut a: Vec<([u8; 20], [u8; 20])> = self.g8.iter().map(|(w, k)| (*w, k.address())).collect();
        a.sort_unstable();
        2 + self.cos.len() as u32 + a.iter().position(|e| *e == (*w, k.address())).unwrap() as u32
    }
}

struct Chain {
    s: State,
    rules: Rules,
    held: HeldLists,
    /// The default members, in S's policy's order.
    ms: Vec<Member>,
    /// The last executed transaction's meter.
    last: Meter,
}

/// What the meter counted for an executed transaction (5.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Meter {
    ru: u64,
    op_work: u64,
}

impl Chain {
    /// S of the `ms` members, each with the default rules, then the `plain`
    /// wallets, S's POLICY rule `k` of them.
    fn new(rules: Rules, ms: Vec<Member>, plain: &[Wallet], k: u8) -> Chain {
        Chain::with(rules, ms, plain, |ws| s_policy(ws, k))
    }

    /// `new` with S's policy over its members' addresses from `s_pol`.
    fn with(rules: Rules, ms: Vec<Member>, plain: &[Wallet], s_pol: impl FnOnce(&[[u8; 20]]) -> Policy) -> Chain {
        let ruled: Vec<Ruled> = ms.iter().map(Member::ruled).collect();
        let mut c = Chain::build(rules, &ruled, plain, s_pol);
        c.ms = ms;
        c
    }

    /// S of the `ruled` wallets, then the `plain` ones, its policy from
    /// `s_pol`; S holds 100, each member 1,000; the identity import done;
    /// TDH day DAY applied.
    fn build(rules: Rules, ruled: &[Ruled], plain: &[Wallet], s_pol: impl FnOnce(&[[u8; 20]]) -> Policy) -> Chain {
        let mut s = State::new();
        let done = IdentityImport { file_hash: [1; 32], count: 0, next: 0, start_ms: 0, done_height: 2 };
        typed::put(&mut s, &keys::identity_import(), &done).unwrap();
        let cur = cur(&rules);
        for x in ruled {
            wallet::put(&mut s, &x.w, &WalletRecord::first(x.pol.clone()), false).unwrap();
            for k in &x.keys {
                records::write(&mut s, &keys::receivable(&k.address()), vec![]).unwrap();
            }
            money::credit(&mut s, HolderKind::Address, &address_word(&x.w), &cur, 1_000 * ONE).unwrap();
        }
        for w in plain {
            records::write(&mut s, &keys::receivable(&w.address()), vec![]).unwrap();
            money::credit(&mut s, HolderKind::Address, &w.key_id(), &cur, 1_000 * ONE).unwrap();
        }
        let mut ws: Vec<[u8; 20]> = ruled.iter().map(|x| x.w).collect();
        ws.extend(plain.iter().map(Wallet::address));
        let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&S), &sp).unwrap();
        policy::put(&mut s, &S, &AccountPolicy { policy: s_pol(&ws), pending: None, seq: 0 }).unwrap();
        money::credit(&mut s, HolderKind::Principal, &S, &cur, 100 * ONE).unwrap();
        let mut held = HeldLists::new();
        let lists = held.insert_lists(DAY, Lists::default()).unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: DAY }).unwrap();
        let td = TdhDay { wallet_root: lists.wallet_root, ..TdhDay::default() };
        typed::put(&mut s, &keys::tdh_day(DAY), &td).unwrap();
        Chain { s, rules, held, ms: Vec::new(), last: Meter::default() }
    }

    fn bytes(&self, x: &Tx, t: u64) -> (Vec<u8>, B32) {
        let n = nonce::expected(&self.s, &x.principal, &address_word(&x.w), 0).unwrap();
        let header = TxHeader {
            rule_version: if x.rv == 0 { self.rules.version } else { x.rv },
            principal: x.principal,
            key_type: x.by.key_type(),
            key_id: address_word(&x.w),
            nonce: n,
            not_before: t - 1_000,
            expires_at: t + 60_000,
            fee_mode: 3,
            max_fee: 20 * ONE,
            max_work: x.max_work,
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
        let mut cos = x.cos.clone();
        cos.sort_by_key(Key::address);
        let mut g8 = x.g8.clone();
        g8.sort_by_key(|(w, k)| (*w, k.address()));
        st.signatures = std::iter::once(x.by.entry(&id, 0))
            .chain(cos.iter().map(|k| k.entry(&id, ROLE_COSIGNER)))
            .chain(g8.iter().map(|(w, k)| k.entry8(&id, w)))
            .collect();
        (st.encode().unwrap(), id)
    }

    /// Steps 1 to 10 at block time `t` with section 6's fee step; an
    /// executed one's writes applied. The outcome and the txId.
    fn go(&mut self, x: &Tx, t: u64) -> (Out, B32) {
        let (bytes, id) = self.bytes(x, t);
        let block = Block { height: 9, time_ms: t };
        let (a, signers) = match tx::admit_signed_at(&self.s, &bytes, &self.rules, &block, &Native) {
            Ok(v) => v,
            Err(Fail::Rule(r)) => return (Out::Refused(r), id),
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
                assert!(e.ru_used <= x.max_work, "ruUsed {} past maxWork", e.ru_used);
                assert!(!admission_code(&self.rules, &a, e.code), "{:#06x}: a handler's admission code", e.code);
                self.last = Meter { ru: e.ru_used, op_work: e.op_work };
                self.s.apply(&e.diff).unwrap();
                (Out::Ran(e.code, e.detail, signers.fee_allowance), id)
            }
            TxOutcome::Inadmissible(r) => (Out::Refused(r), id),
        }
    }

    fn ok(&mut self, x: &Tx, t: u64) -> B32 {
        match self.go(x, t) {
            (Out::Ran(0, 0, _), id) => id,
            (other, _) => panic!("not a success: {other:?}"),
        }
    }

    fn run(&mut self, x: &Tx, t: u64) -> Out {
        self.go(x, t).0
    }

    fn proposal(&self, id: &B32) -> Proposal2 {
        match pa_exec::read(&self.s, id).unwrap() {
            Some(StoredProposal::V2(p)) => p,
            other => panic!("no schemaVersion 2 proposal: {other:?}"),
        }
    }

    fn s_balance(&self) -> u128 {
        money::balance(&self.s, HolderKind::Principal, &S, &cur(&self.rules)).unwrap()
    }

    /// Member `w`'s mark now: 1 plus its policy's `seq`.
    fn mark(&self, w: &[u8; 20]) -> u64 {
        pa_exec::mark_of(&self.s, w, T0).unwrap()
    }

    /// `ApprovalKeys[id, j]`'s keys.
    fn held(&self, id: &B32, j: u8) -> Vec<[u8; 20]> {
        typed::get::<ApprovalKeys, _>(&self.s, &keys::approval_keys(id, j)).unwrap().keys
    }

    /// `CoSpend[w]`'s amount as stored.
    fn co_spend(&self, w: &[u8; 20]) -> u128 {
        chain_exec::cosign::co_spend(&self.s, w).unwrap().used
    }

    fn put_co_spend(&mut self, w: &[u8; 20], used: u128, at_ms: u64) {
        typed::put(&mut self.s, &keys::co_spend(&address_word(w)), &CoSpend { used, at_ms }).unwrap();
    }

    /// Member `x`'s wallet locked from `t`, a day long.
    fn lock(&mut self, x: &Member, t: u64) {
        let mut rec = wallet::record(&self.s, &x.w()).unwrap().unwrap();
        let lock = Lock { locker: x.b.address(), confirmed: true, since_ms: t - 1, lapse_at_ms: t + DAY_MS };
        rec.locks.lock = Some(lock);
        wallet::put(&mut self.s, &x.w(), &rec, false).unwrap();
    }

    fn unlock(&mut self, x: &Member) {
        let mut rec = wallet::record(&self.s, &x.w()).unwrap().unwrap();
        rec.locks.lock = None;
        wallet::put(&mut self.s, &x.w(), &rec, false).unwrap();
    }

    /// A wallet with rules that is no member of S, funded.
    fn put_ruled(&mut self, x: &Ruled) {
        wallet::put(&mut self.s, &x.w, &WalletRecord::first(x.pol.clone()), false).unwrap();
        for k in &x.keys {
            records::write(&mut self.s, &keys::receivable(&k.address()), vec![]).unwrap();
        }
        let cur = cur(&self.rules);
        money::credit(&mut self.s, HolderKind::Address, &address_word(&x.w), &cur, 1_000 * ONE).unwrap();
    }

    /// The expiry queue's run once the bucket `at` falls in has passed.
    fn queue_after(&mut self, at: u64) -> items::QueueRun {
        let after = (at / chain_state::queue::BUCKET_MS + 1) * chain_state::queue::BUCKET_MS;
        let params = Params::new(self.rules.clone());
        let env = Env {
            block: Block { height: 99, time_ms: after },
            params: &params,
            tdh: &self.held,
            entry_ordinal: &EntryOrdinal::new(),
        };
        let mut s = std::mem::take(&mut self.s);
        let ran = items::run_queue(&mut s, &env, 64, 1_000_000).unwrap();
        self.s = s;
        ran
    }
}

/// Whether `code`, executing `a` under `rules`, is an admission code from a
/// proposal handler: none may be.
fn admission_code(rules: &Rules, a: &chain_tx::envelope::Admitted, code: u16) -> bool {
    use chain_tx::ops::code as op;
    rules.proposal_actions()
        && matches!(a.tx.op_type, op::PROPOSAL_CREATE | op::PROPOSAL_APPROVE | op::PROPOSAL_EXECUTE)
        && code != 0
        && codes::is_inadmissible_for(a.tx.op_type, code)
}

/// Identity X with `w` its one wallet, bound, no policy.
fn bind_x(c: &mut Chain, w: &[u8; 20]) {
    bind_to(c, &X, w);
}

/// Identity `p`, a PERSON, with `w` its one wallet, bound, no policy.
fn bind_to(c: &mut Chain, p: &B32, w: &[u8; 20]) {
    membership::bind(&mut c.s, p, w, membership::VIA_JOINED, 0, 1, c.rules.ptdh()).unwrap();
    let pr = Principal { kind: 1, status: 1, anchor: *w, ..Principal::default() };
    typed::put(&mut c.s, &keys::principal(p), &pr).unwrap();
}

/// Identity X whose policy names `w` and the plain wallet `a`, every class
/// ALL [w, a], both bound; X holds 100 coins.
fn x_with_policy(c: &mut Chain, w: &[u8; 20], a: &Wallet) {
    for x in [*w, a.address()] {
        membership::bind(&mut c.s, &X, &x, membership::VIA_JOINED, 0, 1, c.rules.ptdh()).unwrap();
    }
    let pr = Principal { kind: 1, status: 1, anchor: a.address(), ..Principal::default() };
    typed::put(&mut c.s, &keys::principal(&X), &pr).unwrap();
    records::write(&mut c.s, &keys::receivable(&a.address()), vec![]).unwrap();
    let cur = cur(&c.rules);
    money::credit(&mut c.s, HolderKind::Address, &a.key_id(), &cur, 1_000 * ONE).unwrap();
    let members = vec![
        PolicyMember { kind: MEMBER_WALLET, id: address_word(w) },
        PolicyMember { kind: MEMBER_WALLET, id: a.key_id() },
    ];
    let both = vec![m(0), m(1), all(&[0, 1])];
    let pol = Policy::from_rules(members, vec![(class::MONEY, both.clone()), (class::POLICY, both)]);
    policy::put(&mut c.s, &X, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    money::credit(&mut c.s, HolderKind::Principal, &X, &cur, 100 * ONE).unwrap();
}

/// Identity X whose policy names `ws`, MONEY and POLICY any two of them,
/// `ws[0]` bound to it; X holds 100 coins.
fn x_of(c: &mut Chain, ws: &[[u8; 20]]) {
    bind_x(c, &ws[0]);
    let n = ws.len() as u8;
    let members = ws.iter().map(|w| PolicyMember { kind: MEMBER_WALLET, id: address_word(w) }).collect();
    let rule: Vec<PolicyNode> = (0..n).map(m).chain(std::iter::once(at_least(n, 2))).collect();
    let pol = Policy::from_rules(members, vec![(class::MONEY, rule.clone()), (class::POLICY, rule)]);
    policy::put(&mut c.s, &X, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    money::credit(&mut c.s, HolderKind::Principal, &X, &cur(&c.rules), 100 * ONE).unwrap();
}

/// Member `o`'s wallet with rules whose phone alone meets its MONEY rule:
/// MONEY P; POLICY P with B.
fn phone_pays(o: &Member) -> Ruled {
    let mk = |k: &Key| PolicyMember { kind: MEMBER_WALLET, id: address_word(&k.address()) };
    let pol = WalletPolicy::from_rules(
        vec![mk(&o.p), mk(&o.b)],
        vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(0), m(1), all(&[0, 1])])],
        100 * ONE,
        7,
    );
    Ruled { w: o.w(), pol, keys: vec![o.p.clone(), o.b.clone()] }
}

/// Member `j`'s wallet bound to an identity of its own, so a payment
/// approval writes its Approval pair.
fn bind_member(c: &mut Chain, j: usize) -> B32 {
    let w = c.ms[j].w();
    let p: B32 = [0xc0 + j as u8; 32];
    membership::bind(&mut c.s, &p, &w, membership::VIA_JOINED, 0, 1, c.rules.ptdh()).unwrap();
    let pr = Principal { kind: 1, status: 1, anchor: w, ..Principal::default() };
    typed::put(&mut c.s, &keys::principal(&p), &pr).unwrap();
    p
}

/// A proposal's id from its CREATE's txId.
fn pid(tx_id: &B32) -> B32 {
    ids::object_id(tx_id, 0, ids::kind::PROPOSAL)
}

fn create(account: B32, expires_at: u64, action: Action) -> Op {
    Op::ProposalCreate2(Box::new(ProposalCreate2 { account, expires_at, action, creator_indices: vec![] }))
}

fn approve(id: B32, expires_at: u64, action: Action, act: u8) -> Op {
    Op::ProposalApprove3(Box::new(ProposalApprove3 { proposal_id: id, account: S, action, expires_at, act }))
}

fn execute(id: B32, pair: (u16, u16)) -> Op {
    Op::ProposalExecute3(ProposalExecute3 { proposal_id: id, op_type: pair.0, op_version: pair.1 })
}

fn cancel_recovery() -> Action {
    Action::PolicyCancel(PolicyCancel { kind: CANCEL_RECOVERY, proposal_id: ZERO32 })
}

/// A payment of `amount` of the currency to TO.
fn pay(r: &Rules, amount: u128) -> Action {
    Action::Transfer(BalanceTransfer {
        asset_id: cur(r),
        amount,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: ZERO32,
    })
}

/// `marks` as (member byte, mark) pairs.
fn marks(p: &Proposal2) -> Vec<(u8, u64)> {
    p.marks.iter().map(|m| (m.member, m.mark)).collect()
}

fn sorted(mut v: Vec<[u8; 20]>) -> Vec<[u8; 20]> {
    v.sort_unstable();
    v
}

/// A recovery waiting in S's record.
fn pending_recovery(c: &mut Chain, to: Policy, t: u64) {
    let mut rec = policy::record(&c.s, &S).unwrap().unwrap();
    let applies_at_ms = t + c.rules.recovery_delay_ms;
    rec.pending = Some(PendingPolicy { kind: PendingPolicy::RECOVERY, policy: to, applies_at_ms });
    policy::put(&mut c.s, &S, &rec).unwrap();
}

/// S of `n` default members under `rules`, POLICY `k` of them; member 0
/// creates a rule change (POLICY one of them) at principal zero with its
/// phone and recovery code; then, when `waits`, a recovery waits.
fn rule_world_in(rules: Rules, n: usize, k: u8, waits: bool) -> (Chain, B32, u64, Action) {
    let mut c = Chain::new(rules, (0..n).map(member).collect(), &[], k);
    let ws: Vec<[u8; 20]> = c.ms.iter().map(Member::w).collect();
    let new = Action::PolicySet(s_policy(&ws, 1));
    let exp = T0 + 10 * DAY_MS;
    let m0 = c.ms[0].clone();
    let id = pid(&c.ok(&tx(create(S, exp, new.clone()), m0.w(), &m0.p).co(&m0.b), T0));
    if waits {
        pending_recovery(&mut c, s_policy(&ws[..1], 1), T0);
    }
    (c, id, exp, new)
}

fn rule_world(n: usize, k: u8) -> (Chain, B32, u64, Action) {
    rule_world_in(rv17(), n, k, false)
}

/// S of `n` default members and Z, a plain member and X's wallet, which
/// creates a payment of `amount` at principal X; S's POLICY rule two, its
/// MONEY two members; then, when `waits`, a recovery waits.
fn pay_world_in(rules: Rules, n: usize, amount: u128, waits: bool) -> (Chain, Wallet, B32, u64, Action) {
    let z = Wallet::from_seed(b"rv17 member approvals plain Z");
    let mut c = Chain::new(rules, (0..n).map(member).collect(), std::slice::from_ref(&z), 2);
    bind_x(&mut c, &z.address());
    let action = pay(&c.rules, amount);
    let exp = T0 + 10 * DAY_MS;
    let zk = Key::Eth(z.clone());
    let id = pid(&c.ok(&tx(create(S, exp, action.clone()), z.address(), &zk).principal(X), T0));
    if waits {
        let w0 = c.ms[0].w();
        pending_recovery(&mut c, s_policy(&[w0], 1), T0);
    }
    (c, z, id, exp, action)
}

fn pay_world(n: usize, amount: u128) -> (Chain, Wallet, B32, u64, Action) {
    pay_world_in(rv17(), n, amount, false)
}

// ------------------------------------------------------------ groups

#[test]
fn role8_approve_a_rule_change() {
    let (mut c, id, exp, new) = rule_world(4, 3);
    let ms = c.ms.clone();
    // Member 2's recovery code has never signed: proven through the group,
    // as a co-signer's key is, its Receivable written.
    records::remove(&mut c.s, &keys::receivable(&ms[2].b.address())).unwrap();
    // Member 1 approves with its POLICY rule, carrying groups for members
    // 2 and 3, each signing with its phone and its recovery code.
    let x = tx(approve(id, exp, new.clone(), ACT_APPROVE), ms[1].w(), &ms[1].p)
        .co(&ms[1].b)
        .group(&ms[2], &[&ms[2].p, &ms[2].b])
        .group(&ms[3], &[&ms[3].p, &ms[3].b]);
    c.ok(&x, T0 + 1_000);
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, 0b1110);
    let want: Vec<(u8, u64)> = (1..4u8).map(|j| (j, c.mark(&ms[usize::from(j)].w()))).collect();
    assert_eq!(marks(&p), want, "each group's mark, unflagged, in member order");
    for (j, x) in ms.iter().enumerate().skip(1) {
        assert_eq!(c.held(&id, j as u8), sorted(vec![x.p.address(), x.b.address()]), "member {j}'s keys alone");
    }
    assert!(records::exists(&c.s, &keys::receivable(&ms[2].b.address())).unwrap(), "proven as a co-signer's");
    // Three of four: S's POLICY rule met; member 0's phone executes.
    c.ok(&tx(execute(id, pa::PAIR_POLICY_SET), ms[0].w(), &ms[0].p), T0 + 2_000);
    assert_eq!(c.proposal(&id).status, Proposal::EXECUTED);
}

#[test]
fn role8_approve_a_payment() {
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let ms = c.ms.clone();
    let ids: Vec<B32> = (0..3).map(|j| bind_member(&mut c, j)).collect();
    // Member 0 with its MONEY rule, member 1's group with its own.
    let x = tx(approve(id, exp, action.clone(), ACT_APPROVE), ms[0].w(), &ms[0].p)
        .co(&ms[0].b)
        .group(&ms[1], &[&ms[1].p, &ms[1].b]);
    c.ok(&x, T0 + 1_000);
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, 0b11);
    assert_eq!(p.approvals, 2, "a weight pair for each wallet");
    for pj in &ids[..2] {
        assert!(records::exists(&c.s, &keys::approval(&id, APPROVER_PRINCIPAL, pj)).unwrap());
    }
    assert_eq!(marks(&p), vec![(0, c.mark(&ms[0].w())), (1, c.mark(&ms[1].w()))]);
    assert_eq!((c.co_spend(&ms[0].w()), c.co_spend(&ms[1].w())), (0, 0), "MONEY counts no CoSpend");
    // Member 2's phone executes: S pays.
    let before = c.s_balance();
    c.ok(&tx(execute(id, pa::PAIR_TRANSFER), ms[2].w(), &ms[2].p), T0 + 2_000);
    assert_eq!(before - c.s_balance(), 25 * ONE);
    assert_eq!(c.proposal(&id).status, Proposal::EXECUTED);
}

/// j takes its approval back, leaving its take-back entry {j, 0}, then k's
/// approval carries a group for j: j's bit set again, one `marks` entry for
/// j with its mark, its ApprovalKeys written.
#[test]
fn role8_after_take_back() {
    let (mut c, id, exp, new) = rule_world(4, 3);
    let ms = c.ms.clone();
    let (j, k) = (2usize, 1usize);
    let by = |x: &Member, act| tx(approve(id, exp, new.clone(), act), x.w(), &x.p).co(&x.b);
    c.ok(&by(&ms[j], ACT_APPROVE), T0 + 1_000);
    c.ok(&by(&ms[j], ACT_WITHDRAW), T0 + 2_000);
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, 0);
    assert_eq!(marks(&p), vec![(j as u8, 0)], "the take-back leaves j's take-back entry");
    assert!(!records::exists(&c.s, &keys::approval_keys(&id, j as u8)).unwrap());
    c.ok(&by(&ms[k], ACT_APPROVE).group(&ms[j], &[&ms[j].p, &ms[j].b]), T0 + 3_000);
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, (1 << j) | (1 << k));
    assert_eq!(marks(&p), vec![(k as u8, c.mark(&ms[k].w())), (j as u8, c.mark(&ms[j].w()))]);
    assert_eq!(c.held(&id, j as u8), sorted(vec![ms[j].p.address(), ms[j].b.address()]));
}

/// The same over a take-back entry {j, 0} already in `marks`, as a later
/// take-back writes it: the group's entry replaces it.
#[test]
fn role8_after_take_back_over_its_entry() {
    let (mut c, id, exp, new) = rule_world(4, 3);
    let ms = c.ms.clone();
    let (j, k) = (2u8, 1usize);
    let mut p = c.proposal(&id);
    p.marks.push(MemberMark { member: j, mark: 0 });
    pa_exec::put(&mut c.s, &id, &p).unwrap();
    let x = tx(approve(id, exp, new.clone(), ACT_APPROVE), ms[k].w(), &ms[k].p)
        .co(&ms[k].b)
        .group(&ms[usize::from(j)], &[&ms[usize::from(j)].p, &ms[usize::from(j)].b]);
    c.ok(&x, T0 + 1_000);
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, (1 << j) | (1 << k));
    let jw = ms[usize::from(j)].w();
    assert_eq!(marks(&p), vec![(k as u8, c.mark(&ms[k].w())), (j, c.mark(&jw))], "one entry for j");
}

/// A group rides on an APPROVE alone: with a role-8 entry any other act,
/// WITHDRAW, CLOSE, 0 or 4, fails 0x010F naming the first role-8 entry at
/// step 5, before step 6's 0x010D at field 7, which a bad act without one
/// still gets. At a principal role 8 is co-signing's, and step 5 takes it
/// on a WITHDRAW.
#[test]
fn role8_act() {
    let (mut c, id, exp, new) = rule_world(4, 3);
    let ms = c.ms.clone();
    let with8 = |act| {
        tx(approve(id, exp, new.clone(), act), ms[1].w(), &ms[1].p).co(&ms[1].b).group(&ms[2], &[&ms[2].p, &ms[2].b])
    };
    let first8 = with8(ACT_APPROVE).item8(&ms[2].w(), &ms[2].p).min(with8(ACT_APPROVE).item8(&ms[2].w(), &ms[2].b));
    assert_eq!(first8, 3);
    for act in [ACT_WITHDRAW, ACT_CLOSE, 0, 4] {
        assert_eq!(c.run(&with8(act), T0 + 1_000), Out::Refused(list(first8)), "act {act}");
    }
    for act in [0, 4] {
        let x = tx(approve(id, exp, new.clone(), act), ms[1].w(), &ms[1].p).co(&ms[1].b);
        assert_eq!(c.run(&x, T0 + 1_000), Out::Refused(Reject::field(codes::FIELD_RULE, 7, 0)), "act {act}");
    }
    let (bytes, _) = c.bytes(&with8(ACT_WITHDRAW).principal(X), T0 + 1_000);
    assert!(chain_tx::envelope::admit(&bytes, &c.rules).is_ok(), "co-signing's role 8 at a principal");
    // The APPROVE itself is admitted.
    c.ok(&with8(ACT_APPROVE), T0 + 1_000);
}

/// A group on W's WITHDRAW of a payment at principal zero fails 0x010F at
/// step 5 naming the first role-8 entry, as on a rule change (`role8_act`):
/// a group never rides a take-back (the draft rules lines 25156-25159 at
/// the reference; the reference's `role8_step5`, proposals.py at that
/// commit, refuses this list so).
/// Nothing is written: W's approval and its entry stay.
#[test]
fn role8_withdraw_of_a_payment_at_principal_zero() {
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let ms = c.ms.clone();
    let by = |act| tx(approve(id, exp, action.clone(), act), ms[0].w(), &ms[0].p).co(&ms[0].b);
    c.ok(&by(ACT_APPROVE), T0 + 1_000);
    let was = c.proposal(&id);
    let x = by(ACT_WITHDRAW).group(&ms[1], &[&ms[1].p]);
    assert_eq!(x.item8(&ms[1].w(), &ms[1].p), 3, "after W's two keys");
    assert_eq!(c.run(&x, T0 + 2_000), Out::Refused(list(3)));
    assert_eq!(c.proposal(&id), was);
}

/// Each role-8 entry in list order: a wallet that is no member of S, or W's
/// own, 0x010F naming the entry; a plain member, no wallet policy, 0x010F;
/// a helper's key or another wallet's key, 0x0205.
#[test]
fn role8_named() {
    let plain = Wallet::from_seed(b"rv17 member approvals plain member");
    let mut c = Chain::new(rv17(), (0..3).map(member).collect(), std::slice::from_ref(&plain), 2);
    let ms = c.ms.clone();
    let ws: Vec<[u8; 20]> = c.ms.iter().map(Member::w).collect();
    let new = Action::PolicySet(s_policy(&ws, 1));
    let exp = T0 + 10 * DAY_MS;
    let id = pid(&c.ok(&tx(create(S, exp, new.clone()), ms[0].w(), &ms[0].p).co(&ms[0].b), T0));
    let outsider = member(9);
    c.put_ruled(&outsider.ruled());
    let w = ms[1].clone();
    let base = || tx(approve(id, exp, new.clone(), ACT_APPROVE), w.w(), &w.p).co(&w.b);
    let t = T0 + 1_000;
    // A wallet with rules that is no member of S.
    let x = base().group(&outsider, &[&outsider.p, &outsider.b]);
    assert_eq!(c.run(&x, t), Out::Refused(list(3)));
    // W's own wallet, through its contact.
    let x = base().g8(w.w(), &w.r);
    assert_eq!(c.run(&x, t), Out::Refused(list(3)));
    // A plain member: no wallet policy.
    let pk = Key::Eth(plain.clone());
    let x = base().g8(plain.address(), &pk);
    assert_eq!(c.run(&x, t), Out::Refused(list(3)));
    // Member 2's contact, a HELPER, and member 0's phone, no key of member 2.
    for k in [&ms[2].r, &ms[0].p] {
        let x = base().g8(ms[2].w(), &ms[2].p).g8(ms[2].w(), k);
        assert_eq!(c.run(&x, t), Out::Refused(not_bound(x.item8(&ms[2].w(), k))));
    }
    // Member 2's phone and recovery code: admitted.
    c.ok(&base().group(&ms[2], &[&ms[2].p, &ms[2].b]), t);
    assert_eq!(c.proposal(&id).member_bits, 0b110);
}

/// Each group by its wallet's rule for the approval's class, by the
/// minimal-set rule: on S's recovery cancel (STOP), a phone alone doesn't
/// meet it, and the phone beside the recovery code meets it not minimally,
/// each 0x0212 naming the signature list; the recovery code alone counts.
#[test]
fn role8_rule() {
    let z = Wallet::from_seed(b"rv17 member approvals cancel creator");
    let zk = Key::Eth(z.clone());
    let mut c = Chain::new(rv17(), (0..3).map(member).collect(), std::slice::from_ref(&z), 2);
    let w0 = c.ms[0].w();
    pending_recovery(&mut c, s_policy(&[w0], 1), T0);
    let exp = T0 + 20 * DAY_MS;
    let id = pid(&c.ok(&tx(create(S, exp, cancel_recovery()), z.address(), &zk), T0 + 1));
    let ms = c.ms.clone();
    let by_w = || tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), ms[0].w(), &ms[0].b);
    let t = T0 + 2;
    assert_eq!(c.run(&by_w().group(&ms[1], &[&ms[1].p]), t), Out::Refused(siglist()));
    assert_eq!(c.run(&by_w().group(&ms[1], &[&ms[1].p, &ms[1].b]), t), Out::Refused(siglist()));
    assert!(matches!(c.run(&by_w().group(&ms[1], &[&ms[1].b]), t), Out::Ran(0, 0, _)));
    assert_eq!(c.proposal(&id).member_bits, 0b11);
    // A payment: a group whose recovery code alone meets neither MONEY nor
    // EVERYDAY.
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let ms = c.ms.clone();
    let x = tx(approve(id, exp, action, ACT_APPROVE), ms[0].w(), &ms[0].p).co(&ms[0].b).group(&ms[1], &[&ms[1].b]);
    assert_eq!(c.run(&x, T0 + 1_000), Out::Refused(siglist()));
}

/// One key signs once in the transaction: K, the recovery code U and V
/// share, in both groups is 0x010F naming the later entry. A key another
/// member holds: U approved with K, so V's group with it is 0x2217 at its
/// entry.
#[test]
fn role8_keys_one_key_once_and_held() {
    let k = member(5).b;
    let mut u = member(1);
    u.b = k.clone();
    let mut v = member(2);
    v.b = k.clone();
    let (w, m3) = (member(0), member(3));
    let mut c = Chain::new(rv17(), vec![w.clone(), u.clone(), v.clone(), m3.clone()], &[], 3);
    let ws: Vec<[u8; 20]> = c.ms.iter().map(Member::w).collect();
    let new = Action::PolicySet(s_policy(&ws, 1));
    let exp = T0 + 10 * DAY_MS;
    let id = pid(&c.ok(&tx(create(S, exp, new.clone()), m3.w(), &m3.p).co(&m3.b), T0));
    let by_w = || tx(approve(id, exp, new.clone(), ACT_APPROVE), w.w(), &w.p).co(&w.b);
    let t = T0 + 1_000;
    let twice = by_w().group(&u, &[&u.p, &k]).group(&v, &[&v.p, &k]);
    let later = twice.item8(&u.w(), &k).max(twice.item8(&v.w(), &k));
    assert_eq!(c.run(&twice, t), Out::Refused(list(later)));
    // U approves with its phone and K: U holds K.
    c.ok(&tx(approve(id, exp, new.clone(), ACT_APPROVE), u.w(), &u.p).co(&k), t);
    let held = by_w().group(&v, &[&v.p, &k]);
    assert_eq!(c.run(&held, t + 1), Out::Refused(in_use(held.item8(&v.w(), &k))));
    // U takes its approval back: K is free, and V's group counts.
    c.ok(&tx(approve(id, exp, new.clone(), ACT_WITHDRAW), u.w(), &u.p).co(&k), t + 2);
    c.ok(&held, t + 3);
    assert_eq!(c.proposal(&id).member_bits, 0b101);
}

/// One key, one member reads each other member's ApprovalKeys as stored
/// before the transaction. U (keys a, c, d) holds a and c; V (keys b, d,
/// c, e) holds b and d. V offering c, which U holds, beside U's group
/// offering d, which V holds, is 0x2217 at V's c, though each rewrites its
/// own keys in the same transaction; V clear of U's keys with U's group
/// offering d is 0x2217 at the group's d; each with keys only it holds is
/// admitted, and each then holds its new keys.
#[test]
fn role8_keys_as_stored_before_the_transaction() {
    let [a, b, cc, d, e] = ["a", "b", "c", "d", "e"].map(eth);
    let u = Ruled {
        w: Wallet::from_seed(b"rv17 member approvals wallet U").address(),
        pol: two_of(&[&a, &cc, &d]),
        keys: vec![a.clone(), cc.clone(), d.clone()],
    };
    let v = Ruled {
        w: Wallet::from_seed(b"rv17 member approvals wallet V").address(),
        pol: two_of(&[&b, &d, &cc, &e]),
        keys: vec![b.clone(), d.clone(), cc.clone(), e.clone()],
    };
    let m2 = member(2);
    let mut c = Chain::build(rv17(), &[u.clone(), v.clone(), m2.ruled()], &[], |ws| s_policy(ws, 2));
    let ws = [u.w, v.w, m2.w()];
    let new = Action::PolicySet(s_policy(&ws, 1));
    let exp = T0 + 10 * DAY_MS;
    let id = pid(&c.ok(&tx(create(S, exp, new.clone()), m2.w(), &m2.p).co(&m2.b), T0));
    let ap = |w: [u8; 20], by: &Key, co: &Key| tx(approve(id, exp, new.clone(), ACT_APPROVE), w, by).co(co);
    c.ok(&ap(u.w, &a, &cc), T0 + 1_000);
    c.ok(&ap(v.w, &b, &d), T0 + 2_000);
    let t = T0 + 3_000;
    let x1 = ap(v.w, &b, &cc).g8(u.w, &a).g8(u.w, &d);
    assert_eq!(c.run(&x1, t), Out::Refused(in_use(x1.co_item(&cc))), "W first: V's c, which U holds");
    let x2 = ap(v.w, &b, &e).g8(u.w, &a).g8(u.w, &d);
    assert_eq!(c.run(&x2, t), Out::Refused(in_use(x2.item8(&u.w, &d))), "U's d, which V holds");
    c.ok(&ap(v.w, &b, &e).g8(u.w, &a).g8(u.w, &cc), t);
    assert_eq!(c.held(&id, 0), sorted(vec![a.address(), cc.address()]));
    assert_eq!(c.held(&id, 1), sorted(vec![b.address(), e.address()]));
    assert_eq!(c.proposal(&id).member_bits, 0b11);
}

/// S's member order where it differs from its wallets' address order: A,
/// member 1, has the higher address and B, member 2, the lower, so B's
/// role-8 entries come first in the list. H1 holds A's recovery code KA
/// and H2 B's, KB: W's approval with both groups is 0x2217 at A's KA, the
/// earlier member's entry, though B's KB comes first in the list. Once H1
/// and H2 take theirs back, W's approval with A's group and B's phone
/// alone counts in member order: A's ApprovalAt, then B's, though a phone
/// alone's group is gathered before the others (role8Keys).
#[test]
fn role8_groups_in_member_order() {
    let (ka, kb) = (member(6).b, member(7).b);
    let (mut a, mut b) = (member(1), member(2));
    if a.w() < b.w() {
        std::mem::swap(&mut a, &mut b);
    }
    a.b = ka.clone();
    b.b = kb.clone();
    let (mut h1, mut h2) = (member(3), member(4));
    h1.b = ka.clone();
    h2.b = kb.clone();
    let w = member(0);
    let z = Wallet::from_seed(b"rv17 member approvals plain Z");
    let ms = vec![w.clone(), a.clone(), b.clone(), h1.clone(), h2.clone()];
    let mut c = Chain::new(rv17(), ms, std::slice::from_ref(&z), 2);
    bind_x(&mut c, &z.address());
    let action = pay(&c.rules, 25 * ONE);
    let exp = T0 + 10 * DAY_MS;
    let zk = Key::Eth(z.clone());
    let id = pid(&c.ok(&tx(create(S, exp, action.clone()), z.address(), &zk).principal(X), T0));
    let (pa1, pb2) = (bind_member(&mut c, 1), bind_member(&mut c, 2));
    let by = |x: &Member, act| tx(approve(id, exp, action.clone(), act), x.w(), &x.p).co(&x.b);
    c.ok(&by(&h1, ACT_APPROVE), T0 + 1_000);
    c.ok(&by(&h2, ACT_APPROVE), T0 + 1_001);
    let x = by(&w, ACT_APPROVE).group(&a, &[&a.p, &ka]).group(&b, &[&b.p, &kb]);
    let (at_a, at_b) = (x.item8(&a.w(), &ka), x.item8(&b.w(), &kb));
    assert!(at_b < at_a, "B's entries first in the list");
    assert_eq!(c.run(&x, T0 + 2_000), Out::Refused(in_use(at_a)), "A's, the earlier member's");
    c.ok(&by(&h1, ACT_WITHDRAW), T0 + 3_000);
    c.ok(&by(&h2, ACT_WITHDRAW), T0 + 3_001);
    c.ok(&by(&w, ACT_APPROVE).group(&a, &[&a.p, &ka]).group(&b, &[&b.p]), T0 + 4_000);
    let p = c.proposal(&id);
    assert_eq!((p.member_bits, p.approvals), (0b111, 2));
    assert_eq!(c.co_spend(&b.w()), 25 * ONE, "B's phone alone");
    let at = |i: u32| typed::get::<typed::ApprovalAt, _>(&c.s, &keys::approval_at(&id, i)).unwrap().principal_id;
    assert_eq!((at(0), at(1)), (pa1, pb2), "A's ApprovalAt first, in member order");
}

/// Groups on a proposal that takes no approvals, here a rule change its
/// creator closed: a group that fails its wallet's rule is 0x0212 naming
/// the signature list, free; one that meets it reaches the handler, which
/// fails it 0x2208, field 1, charged (role8Rule).
#[test]
fn role8_on_a_proposal_that_takes_no_approvals() {
    let (mut c, id, exp, new) = rule_world(4, 3);
    let ms = c.ms.clone();
    let by = |x: &Member, act| tx(approve(id, exp, new.clone(), act), x.w(), &x.p).co(&x.b);
    c.ok(&by(&ms[0], ACT_CLOSE), T0 + 1_000);
    assert_eq!(c.proposal(&id).status, Proposal::CANCELLED);
    let fails = by(&ms[1], ACT_APPROVE).group(&ms[2], &[&ms[2].p]);
    assert_eq!(c.run(&fails, T0 + 2_000), Out::Refused(siglist()));
    let meets = by(&ms[1], ACT_APPROVE).group(&ms[2], &[&ms[2].p, &ms[2].b]);
    let out = c.run(&meets, T0 + 3_000);
    assert!(matches!(out, Out::Ran(codes::PROPOSAL_CLOSED, 0x0001_0000, _)), "{out:?}");
}

/// S of W, G, member 2 and M, POLICY three of them. M's rules are any two
/// of its phone, KW and KG; W's recovery code is KW, and G's is KG when
/// `listed`, else a key M's rules don't name. Member 2 creates a rule
/// change; M approves it with KW and KG, then its rules change, voiding
/// its mark. With it, W's approval with KW and G's group, not yet sent.
fn read_once_world(listed: bool) -> (Chain, B32, Tx) {
    let (kw, kg) = (member(6).b, member(7).b);
    let (mut w, mut g, m2, m) = (member(0), member(1), member(2), member(3));
    w.b = kw.clone();
    g.b = if listed { kg.clone() } else { member(8).b };
    let mr = Ruled { w: m.w(), pol: two_of(&[&m.p, &kw, &kg]), keys: vec![m.p.clone(), kw.clone(), kg.clone()] };
    let mut c = Chain::build(rv17(), &[w.ruled(), g.ruled(), m2.ruled(), mr], &[], |ws| s_policy(ws, 3));
    c.ms = vec![w.clone(), g.clone(), m2.clone(), m.clone()];
    let ws: Vec<[u8; 20]> = c.ms.iter().map(Member::w).collect();
    let new = Action::PolicySet(s_policy(&ws, 1));
    let exp = T0 + 10 * DAY_MS;
    let id = pid(&c.ok(&tx(create(S, exp, new.clone()), m2.w(), &m2.p).co(&m2.b), T0));
    c.ok(&tx(approve(id, exp, new.clone(), ACT_APPROVE), m.w(), &kw).co(&kg), T0 + 1_000);
    assert_eq!(c.held(&id, 3), sorted(vec![kw.address(), kg.address()]));
    let mut rec = wallet::record(&c.s, &m.w()).unwrap().unwrap();
    rec.seq += 1;
    wallet::put(&mut c.s, &m.w(), &rec, false).unwrap();
    assert_ne!(c.mark(&m.w()), marks(&c.proposal(&id))[0].1, "M's mark voided");
    let x = tx(approve(id, exp, new, ACT_APPROVE), w.w(), &w.p).co(&kw).group(&g, &[&g.p, &g.b]);
    (c, id, x)
}

/// Rule 3's reads, each priced once in the step: M's ApprovalKeys lists
/// KW, W's key, and KG, and M's mark no longer holds. W's approval with
/// G's group reads M's record for W's KW, priced; G's group, whose KG M
/// lists too, reads it again unpriced, so the work used equals that of the
/// same approval where G's key is one M doesn't list (role8Keys).
#[test]
fn role8_reads_priced_once() {
    let (mut c, id, x) = read_once_world(true);
    c.ok(&x, T0 + 2_000);
    let (mut other, _, y) = read_once_world(false);
    other.ok(&y, T0 + 2_000);
    assert_eq!(c.proposal(&id).member_bits, 0b1011, "W and G count, M's bit kept");
    assert_eq!(c.last.op_work, other.last.op_work, "M's record priced once, for W's KW");
}

/// Rule 3's ApprovalKeys reads, each once in the step (`held`): member 1,
/// W, approves a rule change with its POLICY keys, carrying member 2's
/// group with its own, after members 3 to 5 have approved, and in a chain
/// made alike with no approval before. W's walk and the group's both meet
/// the three stored approvals, none listing their keys, so no record is
/// read; each ApprovalKeys is read and priced once, the opWork rising by
/// `held_key_reads(s, [(False, None)] * 3)` less `held_key_reads(s, [])`,
/// 11,100, proposals.py, where a read a walk would
/// be 22,200 (the draft rules lines 25189-25193 and 25419-25425 in
/// draft E).
#[test]
fn role8_approval_keys_read_once() {
    let run = |before: &[usize]| {
        let (mut c, id, exp, new) = rule_world(6, 6);
        let ms = c.ms.clone();
        for &j in before {
            let x = &ms[j];
            c.ok(&tx(approve(id, exp, new.clone(), ACT_APPROVE), x.w(), &x.p).co(&x.b), T0 + 1_000);
        }
        let x = tx(approve(id, exp, new, ACT_APPROVE), ms[1].w(), &ms[1].p)
            .co(&ms[1].b)
            .group(&ms[2], &[&ms[2].p, &ms[2].b]);
        c.ok(&x, T0 + 2_000);
        (c.proposal(&id).member_bits, c.last)
    };
    let (bits, none) = run(&[]);
    let (bits_after, three) = run(&[3, 4, 5]);
    assert_eq!((bits, bits_after), (0b110, 0b11_1110));
    assert_eq!(three.op_work - none.op_work, 3 * 3_700, "one ApprovalKeys read a holder, for W and the group");
}

// ------------------------------------------------------------ records step 9 can't read

type Spoil = fn(&[u8]) -> Vec<u8>;

/// Wallet `w`'s record replaced by `bad` of its bytes; the bytes it had.
fn spoil(c: &mut Chain, w: &[u8; 20], bad: Spoil) -> Vec<u8> {
    let k = wallet::key(w);
    let whole = c.s.get(&k).unwrap().unwrap();
    c.s.set(&k, bad(&whole)).unwrap();
    whole
}

fn restore(c: &mut Chain, w: &[u8; 20], whole: Vec<u8>) {
    c.s.set(&wallet::key(w), whole).unwrap();
}

fn cut_short(v: &[u8]) -> Vec<u8> {
    v[..v.len() - 1].to_vec()
}

/// Wallet record bytes `v` as a value of exactly `n` bytes that still
/// decodes as the wallet's record: a waiting change of rules that never
/// comes due, its nodes' arguments as long as it takes. Its `seq`, so its
/// mark, and its rules in force stay its own.
fn decodes_at(v: &[u8], n: usize) -> Vec<u8> {
    let (_, f) = records::decode_value_in(keys::family::ACCOUNT_POLICY, v).unwrap();
    let rec = WalletRecord::from_fields(&f).unwrap();
    let with = |args: &[usize]| {
        let nodes = args
            .iter()
            .map(|&len| PolicyNode { class: class::MONEY, op: node::MEMBER, inputs: vec![], arg: vec![0; len] })
            .collect();
        let policy = WalletPolicy {
            policy: Policy { version: 2, members: vec![], nodes },
            daily_limit: 0,
            recovery_delay_days: 2,
            solo_stop: SOLO_STOP_NONE,
        };
        let pending = WalletPending { kind: PendingPolicy::WEAKENING, policy, applies_at_ms: u64::MAX };
        let long = WalletRecord { pending: Some(pending), ..rec.clone() };
        records::encode_value_in(keys::family::ACCOUNT_POLICY, wallet::SCHEMA_VERSION, long.to_fields()).unwrap()
    };
    let bare = with(&[]).len();
    let per_node = with(&[0]).len() - bare;
    let k = (n - bare).div_ceil(per_node + 64);
    let mut left = n - bare - k * per_node;
    let args: Vec<usize> = (0..k)
        .map(|_| {
            let a = left.min(64);
            left -= a;
            a
        })
        .collect();
    let bytes = with(&args);
    assert_eq!(bytes.len(), n, "a record of {n} bytes");
    assert_eq!(wallet::record(&OneValue(&bytes), &[0; 20]).unwrap().map(|r| r.seq), Some(rec.seq), "it decodes");
    bytes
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

fn past_the_bound(v: &[u8]) -> Vec<u8> {
    decodes_at(v, 4_021)
}

fn at_4_096(v: &[u8]) -> Vec<u8> {
    decodes_at(v, 4_096)
}

/// The ways a member's record can't be read: cut short, and past 4,020
/// bytes though it decodes, at 4,021 and at 4,096.
const SPOILS: [Spoil; 3] = [cut_short, past_the_bound, at_4_096];

/// S's record bytes `v` as a value of exactly `n` bytes that still decodes
/// as S's AccountPolicy: its waiting recovery's policy given nodes, as long
/// as it takes, its policy in force and `seq` unchanged.
fn s_decodes_at(v: &[u8], n: usize) -> Vec<u8> {
    let rec = policy::record(&OneValue(v), &S).unwrap().unwrap();
    let with = |args: &[usize]| {
        let mut r = rec.clone();
        let pending = r.pending.as_mut().expect("a waiting recovery");
        pending.policy.nodes.extend(args.iter().map(|&len| PolicyNode {
            class: class::RECOVERY,
            op: node::MEMBER,
            inputs: vec![],
            arg: vec![0; len],
        }));
        let mut scratch = State::new();
        policy::put(&mut scratch, &S, &r).unwrap();
        scratch.get(&keys::account_policy(&S)).unwrap().unwrap()
    };
    let bare = with(&[]).len();
    let per_node = with(&[0]).len() - bare;
    let k = (n - bare).div_ceil(per_node + 64);
    let mut left = n - bare - k * per_node;
    let args: Vec<usize> = (0..k)
        .map(|_| {
            let a = left.min(64);
            left -= a;
            a
        })
        .collect();
    let bytes = with(&args);
    assert_eq!(bytes.len(), n, "S's record of {n} bytes");
    bytes
}

fn s_past_the_bound(v: &[u8]) -> Vec<u8> {
    s_decodes_at(v, 4_023)
}

fn s_at_4_096(v: &[u8]) -> Vec<u8> {
    s_decodes_at(v, 4_096)
}

/// The ways S's record can't be read: cut short, and past 4,022 bytes.
const S_SPOILS: [Spoil; 3] = [cut_short, s_past_the_bound, s_at_4_096];

fn spoil_s(c: &mut Chain, bad: Spoil) -> Vec<u8> {
    let k = keys::account_policy(&S);
    let whole = c.s.get(&k).unwrap().unwrap();
    c.s.set(&k, bad(&whole)).unwrap();
    whole
}

/// A group's member record that can't be read, cut short or past 4,020
/// bytes, refuses the approval 0x0219, no detail, free; one of exactly
/// 4,020 bytes is read and priced in full, 12 RU a byte.
#[test]
fn role8_records() {
    let (mut c, id, exp, new) = rule_world(3, 2);
    let ms = c.ms.clone();
    let x = tx(approve(id, exp, new.clone(), ACT_APPROVE), ms[0].w(), &ms[0].p)
        .co(&ms[0].b)
        .group(&ms[1], &[&ms[1].p, &ms[1].b]);
    for bad in SPOILS {
        let whole = spoil(&mut c, &ms[1].w(), bad);
        assert_eq!(c.run(&x, T0 + 1_000), Out::Refused(unreadable()), "free, at step 9");
        restore(&mut c, &ms[1].w(), whole);
    }
    let measure = |at_bound: bool| {
        let (mut c, id, exp, new) = rule_world(3, 2);
        let ms = c.ms.clone();
        if at_bound {
            spoil(&mut c, &ms[1].w(), |b| decodes_at(b, 4_020));
        }
        let len = c.s.get(&wallet::key(&ms[1].w())).unwrap().unwrap().len() as u64;
        let x = tx(approve(id, exp, new, ACT_APPROVE), ms[0].w(), &ms[0].p)
            .co(&ms[0].b)
            .group(&ms[1], &[&ms[1].p, &ms[1].b]);
        c.ok(&x, T0 + 1_000);
        assert_eq!(c.proposal(&id).member_bits, 0b11);
        (c.last.op_work, len)
    };
    let (normal, len) = measure(false);
    let (edge, edge_len) = measure(true);
    assert_eq!(edge_len, 4_020);
    assert_eq!(edge - normal, 12 * (4_020 - len), "the group's record read in full at the bound");
    assert_eq!(12 * 4_020, WALLET_POLICY_READ_MAX);
}

/// S's record that can't be read: no group is checked or approves, a group
/// naming no member included, and the handler fails the approval 0x1002,
/// charged; a phone alone's payment approval fails 0x0212 naming the
/// signature list, free.
#[test]
fn role8_s_unreadable() {
    for bad in S_SPOILS {
        let (mut c, id, exp, new) = rule_world_in(rv17(), 3, 2, true);
        let ms = c.ms.clone();
        let outsider = member(9);
        c.put_ruled(&outsider.ruled());
        spoil_s(&mut c, bad);
        let base = || tx(approve(id, exp, new.clone(), ACT_APPROVE), ms[0].w(), &ms[0].p).co(&ms[0].b);
        let p = c.proposal(&id);
        let ran = c.run(&base().group(&ms[1], &[&ms[1].p, &ms[1].b]), T0 + 1_000);
        assert!(matches!(ran, Out::Ran(0x1002, 0, _)), "{ran:?}");
        let ran = c.run(&base().group(&outsider, &[&outsider.p, &outsider.b]), T0 + 2_000);
        assert!(matches!(ran, Out::Ran(0x1002, 0, _)), "no member checked: {ran:?}");
        assert_eq!(c.proposal(&id), p, "nothing approved");
        let (mut c, _, id, exp, action) = pay_world_in(rv17(), 3, 25 * ONE, true);
        let w = c.ms[0].clone();
        spoil_s(&mut c, bad);
        let phone = tx(approve(id, exp, action, ACT_APPROVE), w.w(), &w.p);
        assert_eq!(c.run(&phone, T0 + 1_000), Out::Refused(siglist()));
        assert_eq!(c.co_spend(&w.w()), 0);
    }
}

// ------------------------------------------------------------ the phone alone

#[test]
fn phone_alone_approves_a_payment() {
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let ms = c.ms.clone();
    let w = &ms[0];
    c.ok(&tx(approve(id, exp, action.clone(), ACT_APPROVE), w.w(), &w.p), T0 + 1_000);
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, 1);
    assert_eq!(marks(&p), vec![(PHONE_ALONE_FLAG, c.mark(&w.w()))], "member 0's entry, flagged");
    assert_eq!(c.held(&id, 0), vec![w.p.address()]);
    assert_eq!(c.co_spend(&w.w()), 25 * ONE, "CoSpend counts it at approval");
    c.ok(&tx(approve(id, exp, action.clone(), ACT_APPROVE), ms[1].w(), &ms[1].p).co(&ms[1].b), T0 + 2_000);
    let before = c.s_balance();
    c.ok(&tx(execute(id, pa::PAIR_TRANSFER), ms[2].w(), &ms[2].p), T0 + 3_000);
    assert_eq!(before - c.s_balance(), 25 * ONE);
}

/// Each of the four conditions failing: 0x0212 naming the signature list,
/// free. 1, W's recovery code alone meets neither EVERYDAY nor MONEY; 2, W
/// locked; 3, S's MONEY rule met by one member; 4, the amount past what is
/// left of W's daily limit in CoSpend. A payment of another asset takes no
/// phone path.
#[test]
fn phone_alone_conditions() {
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let w = c.ms[0].clone();
    let by = |k: &Key| tx(approve(id, exp, action.clone(), ACT_APPROVE), w.w(), k);
    let t = T0 + 1_000;
    assert_eq!(c.run(&by(&w.b), t), Out::Refused(siglist()), "1");
    c.lock(&w, t);
    assert_eq!(c.run(&by(&w.p), t), Out::Refused(siglist()), "2");
    c.unlock(&w);
    c.put_co_spend(&w.w(), 76 * ONE, t);
    assert_eq!(c.run(&by(&w.p), t), Out::Refused(siglist()), "4: 76 and 25 past 100");
    assert_eq!(c.co_spend(&w.w()), 76 * ONE);
    c.put_co_spend(&w.w(), 75 * ONE, t);
    c.ok(&by(&w.p), t);
    assert_eq!(c.co_spend(&w.w()), 100 * ONE, "75 and 25: exactly the limit");
    // 3: S's MONEY rule met by any one member.
    let z = Wallet::from_seed(b"rv17 member approvals plain Z");
    let mut c = Chain::with(rv17(), (0..3).map(member).collect(), std::slice::from_ref(&z), |ws| s_rules(ws, 1, 2));
    bind_x(&mut c, &z.address());
    let action = pay(&c.rules, 25 * ONE);
    let zk = Key::Eth(z.clone());
    let id = pid(&c.ok(&tx(create(S, exp, action.clone()), z.address(), &zk).principal(X), T0));
    let w = c.ms[0].clone();
    let phone = tx(approve(id, exp, action.clone(), ACT_APPROVE), w.w(), &w.p);
    assert_eq!(c.run(&phone, t), Out::Refused(siglist()), "3");
    c.ok(&tx(approve(id, exp, action, ACT_APPROVE), w.w(), &w.p).co(&w.b), t);
    // Another asset: only the currency's payment.
    let rules = rv17();
    let pol = default_policy(&w.p, &w.b, &w.r);
    let other = Action::Transfer(BalanceTransfer {
        asset_id: [0x33; 32],
        amount: ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: ZERO32,
    });
    let o = |action| ProposalApprove3 { proposal_id: [1; 32], account: S, action, expires_at: exp, act: ACT_APPROVE };
    let ps = [w.p.address()];
    assert_eq!(mg::group_rule(&pol, false, class::MONEY, &ps, &o(pay(&rules, ONE)), &rules), Some(true));
    assert_eq!(mg::group_rule(&pol, false, class::MONEY, &ps, &o(other), &rules), None);
    assert_eq!(mg::group_rule(&pol, true, class::MONEY, &ps, &o(pay(&rules, ONE)), &rules), None, "locked");
}

/// A lock after the approval stops the flagged bit counting at execution;
/// an unlock brings it back.
#[test]
fn phone_alone_lock_and_unlock_at_execution() {
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let ms = c.ms.clone();
    c.ok(&tx(approve(id, exp, action.clone(), ACT_APPROVE), ms[0].w(), &ms[0].p), T0 + 1_000);
    c.ok(&tx(approve(id, exp, action.clone(), ACT_APPROVE), ms[1].w(), &ms[1].p).co(&ms[1].b), T0 + 2_000);
    let ex = tx(execute(id, pa::PAIR_TRANSFER), ms[2].w(), &ms[2].p);
    let before = c.s_balance();
    c.lock(&ms[0], T0 + 3_000);
    assert!(matches!(c.run(&ex, T0 + 3_000), Out::Ran(codes::RULE_NOT_MET, 0, _)), "member 0 locked");
    assert_eq!((c.s_balance(), c.proposal(&id).status), (before, Proposal::OPEN));
    c.unlock(&ms[0]);
    c.ok(&ex, T0 + 4_000);
    assert_eq!(before - c.s_balance(), 25 * ONE);
}

/// A phone alone's WITHDRAW of its payment approval: refused while W is
/// locked, 0x0212; admitted once unlocked, the take-back clearing its bit
/// and keys and writing its take-back entry {0, 0}, the top bit clear,
/// CoSpend untouched (phoneWithdraw; takeBack's phone-alone approval taken
/// back).
#[test]
fn phone_alone_withdraw() {
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let w = c.ms[0].clone();
    let phone = |act| tx(approve(id, exp, action.clone(), act), w.w(), &w.p);
    c.ok(&phone(ACT_APPROVE), T0 + 1_000);
    c.lock(&w, T0 + 2_000);
    assert_eq!(c.run(&phone(ACT_WITHDRAW), T0 + 2_000), Out::Refused(siglist()));
    c.unlock(&w);
    c.ok(&phone(ACT_WITHDRAW), T0 + 3_000);
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, 0);
    assert_eq!(marks(&p), vec![(0, 0)], "its take-back entry, the flag clear");
    assert!(!records::exists(&c.s, &keys::approval_keys(&id, 0)).unwrap());
    assert_eq!(c.co_spend(&w.w()), 25 * ONE, "nothing given back");
}

/// W's daily limit 1,000: its phone approves 800; its phone's WITHDRAW is
/// admitted though another 800 would pass the limit, its take-back entry
/// written, CoSpend neither checked nor counted, nothing given back;
/// approving 800 again by phone is then 0x0212, and its MONEY approves.
#[test]
fn phone_alone_withdraw_takes_no_co_spend() {
    let (mut c, _, id, exp, action) = pay_world(3, 800 * ONE);
    let w = c.ms[0].clone();
    let mut rec = wallet::record(&c.s, &w.w()).unwrap().unwrap();
    rec.policy.daily_limit = 1_000 * ONE;
    wallet::put(&mut c.s, &w.w(), &rec, false).unwrap();
    let phone = |act| tx(approve(id, exp, action.clone(), act), w.w(), &w.p);
    c.ok(&phone(ACT_APPROVE), T0 + 1_000);
    assert_eq!(c.co_spend(&w.w()), 800 * ONE);
    c.ok(&phone(ACT_WITHDRAW), T0 + 2_000);
    assert_eq!(c.co_spend(&w.w()), 800 * ONE);
    assert_eq!(marks(&c.proposal(&id)), vec![(0, 0)]);
    assert_eq!(c.run(&phone(ACT_APPROVE), T0 + 3_000), Out::Refused(siglist()));
    c.ok(&tx(approve(id, exp, action.clone(), ACT_APPROVE), w.w(), &w.p).co(&w.b), T0 + 4_000);
    assert_eq!(c.co_spend(&w.w()), 800 * ONE);
    assert_eq!(marks(&c.proposal(&id)), vec![(0, c.mark(&w.w()))], "MONEY's entry, unflagged");
}

/// The phone's WITHDRAW reads no CoSpend, in the meter too: W approves by
/// phone, then takes back by phone alone, and in a chain made alike with
/// its MONEY keys, its recovery code a role-2 co-signer. The MONEY keys'
/// opWork is the phone's with the co-signer's reads, 7,400, and without
/// condition 3's test, S's four members each alone at 14 RU: 7,344, from
/// `COSIGNER_READS` and `always_two` over S's MONEY rule, four evaluations
/// at cosign.py's `EVAL_RU`, proposals.py. A
/// CoSpend read on the phone's would make it 3,644 (the draft rules lines
/// 25290-25295).
#[test]
fn phone_alone_withdraw_reads_no_co_spend() {
    let run = |phone: bool| {
        let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
        let w = c.ms[0].clone();
        c.ok(&tx(approve(id, exp, action.clone(), ACT_APPROVE), w.w(), &w.p), T0 + 1_000);
        let back = tx(approve(id, exp, action, ACT_WITHDRAW), w.w(), &w.p);
        c.ok(&if phone { back } else { back.co(&w.b) }, T0 + 2_000);
        assert_eq!(marks(&c.proposal(&id)), vec![(0, 0)]);
        assert_eq!(c.co_spend(&w.w()), 25 * ONE, "nothing given back");
        c.last
    };
    let (money, phone) = (run(false), run(true));
    assert_eq!(money.op_work - phone.op_work, 7_400 - 4 * 14, "the co-signer's reads less the test");
}

/// The phone after a take-back: approve, take back, leaving its take-back
/// entry and CoSpend as it was, approve again, one flagged entry and
/// CoSpend twice the amount less the bucket's refill between the two; over
/// a take-back entry {j, 0} already in `marks`, W's phone and a group's
/// phone each write one flagged entry, CoSpend counting each.
#[test]
fn phone_alone_after_take_back() {
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let w = c.ms[0].clone();
    let phone = |act| tx(approve(id, exp, action.clone(), act), w.w(), &w.p);
    c.ok(&phone(ACT_APPROVE), T0 + 1_000);
    c.ok(&phone(ACT_WITHDRAW), T0 + 2_000);
    assert_eq!(marks(&c.proposal(&id)), vec![(0, 0)]);
    assert_eq!(c.co_spend(&w.w()), 25 * ONE, "the take-back gives nothing back");
    c.ok(&phone(ACT_APPROVE), T0 + 3_000);
    assert_eq!(marks(&c.proposal(&id)), vec![(PHONE_ALONE_FLAG, c.mark(&w.w()))]);
    // The bucket refilled at W's 100 a day over the 2,000 ms between the
    // two: the reference's cosign.co_spend(100 * ONE, (25 * ONE, T0 +
    // 1_000), T0 + 3_000, 25 * ONE).
    assert_eq!(c.co_spend(&w.w()), 49_997_685_185_185_185_186);
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let ms = c.ms.clone();
    let mut p = c.proposal(&id);
    p.marks = vec![MemberMark { member: 0, mark: 0 }, MemberMark { member: 2, mark: 0 }];
    pa_exec::put(&mut c.s, &id, &p).unwrap();
    c.ok(&tx(approve(id, exp, action.clone(), ACT_APPROVE), ms[0].w(), &ms[0].p), T0 + 1_000);
    let m0 = (PHONE_ALONE_FLAG, c.mark(&ms[0].w()));
    assert_eq!(marks(&c.proposal(&id)), vec![m0, (2, 0)]);
    let x = tx(approve(id, exp, action.clone(), ACT_APPROVE), ms[1].w(), &ms[1].p).co(&ms[1].b);
    c.ok(&x.group(&ms[2], &[&ms[2].p]), T0 + 2_000);
    let p = c.proposal(&id);
    let want = vec![m0, (1, c.mark(&ms[1].w())), (2 | PHONE_ALONE_FLAG, c.mark(&ms[2].w()))];
    assert_eq!(marks(&p), want);
    assert_eq!(p.member_bits, 0b111);
    assert_eq!((c.co_spend(&ms[0].w()), c.co_spend(&ms[1].w()), c.co_spend(&ms[2].w())), (25 * ONE, 0, 25 * ONE));
}

/// A group's phone alone: its wallet locked, 0x0212; the amount past what
/// is left of its CoSpend, 0x0212, nothing counted; the amount exactly what
/// is left, flagged, its CoSpend spent in full and W's untouched. A group's
/// phone alone on anything but a payment of the currency, a rule change
/// here, is 0x0212.
#[test]
fn phone_alone_groups() {
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let ms = c.ms.clone();
    let x = tx(approve(id, exp, action.clone(), ACT_APPROVE), ms[0].w(), &ms[0].p).co(&ms[0].b);
    let x = x.group(&ms[1], &[&ms[1].p]);
    let t = T0 + 1_000;
    c.lock(&ms[1], t);
    assert_eq!(c.run(&x, t), Out::Refused(siglist()), "locked");
    c.unlock(&ms[1]);
    c.put_co_spend(&ms[1].w(), 76 * ONE, t);
    assert_eq!(c.run(&x, t), Out::Refused(siglist()), "76 and 25 past 100");
    assert_eq!(c.co_spend(&ms[1].w()), 76 * ONE);
    c.put_co_spend(&ms[1].w(), 75 * ONE, t);
    c.ok(&x, t);
    let p = c.proposal(&id);
    assert_eq!(marks(&p), vec![(0, c.mark(&ms[0].w())), (1 | PHONE_ALONE_FLAG, c.mark(&ms[1].w()))]);
    assert_eq!((c.co_spend(&ms[0].w()), c.co_spend(&ms[1].w())), (0, 100 * ONE), "spent in full");
    let (mut c, id, exp, new) = rule_world(3, 2);
    let ms = c.ms.clone();
    let x = tx(approve(id, exp, new, ACT_APPROVE), ms[1].w(), &ms[1].p).co(&ms[1].b);
    assert_eq!(c.run(&x.group(&ms[2], &[&ms[2].p]), T0 + 1_000), Out::Refused(siglist()), "a rule change");
    assert_eq!(c.co_spend(&ms[2].w()), 0);
}

/// A group's phone alone on a transfer of another asset, which is MONEY
/// and no payment of the currency: 0x0212 at step 9, free, nothing
/// counted. The group with its phone and recovery code meets MONEY, and
/// neither CoSpend counts the amount. No CREATE makes such a proposal: step
/// 6 refuses another asset's transfer at a principal (0x010D, field 5) and
/// any transfer at principal zero (0x020C), so the payment's record is
/// stored with that action; the APPROVE, at principal zero, passes step 6
/// (the draft rules lines 24716-24727 and 25270-25277).
#[test]
fn phone_alone_groups_other_asset() {
    let (mut c, _, id, exp, _) = pay_world(3, 25 * ONE);
    let other: B32 = [0x33; 32];
    assert_ne!(other, cur(&c.rules));
    let action = Action::Transfer(BalanceTransfer {
        asset_id: other,
        amount: ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: ZERO32,
    });
    let mut p = c.proposal(&id);
    p.action_hash = action.hash().unwrap();
    p.action = action.encode().unwrap();
    pa_exec::put(&mut c.s, &id, &p).unwrap();
    let ms = c.ms.clone();
    let x = || tx(approve(id, exp, action.clone(), ACT_APPROVE), ms[0].w(), &ms[0].p).co(&ms[0].b);
    let t = T0 + 1_000;
    assert_eq!(c.run(&x().group(&ms[1], &[&ms[1].p]), t), Out::Refused(siglist()));
    assert_eq!((c.co_spend(&ms[0].w()), c.co_spend(&ms[1].w())), (0, 0));
    c.ok(&x().group(&ms[1], &[&ms[1].p, &ms[1].b]), t);
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, 0b011);
    assert_eq!(marks(&p), vec![(0, c.mark(&ms[0].w())), (1, c.mark(&ms[1].w()))]);
    assert_eq!((c.co_spend(&ms[0].w()), c.co_spend(&ms[1].w())), (0, 0));
}

/// A CLOSE by a phone alone, on a payment pair, and a rule change approved
/// by a phone alone: neither takes the phone path, 0x0212 as at 15. The
/// same CLOSE with W's MONEY reaches the handler, which refuses a CLOSE of
/// a payment 0x220C, field 7, charged (phoneWithdraw).
#[test]
fn phone_alone_close_and_rule_change() {
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let w = c.ms[0].clone();
    c.ok(&tx(approve(id, exp, action.clone(), ACT_APPROVE), w.w(), &w.p), T0 + 1_000);
    let close = tx(approve(id, exp, action, ACT_CLOSE), w.w(), &w.p);
    assert_eq!(c.run(&close, T0 + 2_000), Out::Refused(siglist()));
    let by_money = c.run(&close.co(&w.b), T0 + 3_000);
    assert!(matches!(by_money, Out::Ran(codes::PROPOSAL_APPROVAL_INVALID, 0x0007_0000, _)), "{by_money:?}");
    let (mut c, id, exp, new) = rule_world(3, 2);
    let w = c.ms[1].clone();
    assert_eq!(c.run(&tx(approve(id, exp, new, ACT_APPROVE), w.w(), &w.p), T0 + 1_000), Out::Refused(siglist()));
}

/// A change waiting in S's record is condition 3's too: an easing that
/// lets one member alone pay refuses a phone alone's approval, 0x0212
/// naming the signature list, free, nothing counted. A change that still
/// needs two lets it in, the meter counting the pending rule's
/// evaluations, one a member at 14 RU, beside S's longer record, read
/// once at step 9 and once in the handler.
#[test]
fn phone_alone_with_a_change_waiting() {
    let waiting = |money: u8| {
        let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
        let ws: Vec<[u8; 20]> = c.ms.iter().map(Member::w).collect();
        let mut rec = policy::record(&c.s, &S).unwrap().unwrap();
        let (kind, applies_at_ms) = (PendingPolicy::WEAKENING, T0 + 7 * DAY_MS);
        rec.pending = Some(PendingPolicy { kind, policy: s_rules(&ws, money, 1), applies_at_ms });
        policy::put(&mut c.s, &S, &rec).unwrap();
        (c, id, exp, action)
    };
    let t = T0 + 1_000;
    let (mut c, id, exp, action) = waiting(1);
    let w = c.ms[0].clone();
    assert_eq!(c.run(&tx(approve(id, exp, action, ACT_APPROVE), w.w(), &w.p), t), Out::Refused(siglist()));
    assert_eq!((c.proposal(&id).member_bits, c.co_spend(&w.w())), (0, 0));
    let (mut plain, _, id, exp, action) = pay_world(3, 25 * ONE);
    plain.ok(&tx(approve(id, exp, action, ACT_APPROVE), w.w(), &w.p), t);
    let (mut c, id, exp, action) = waiting(2);
    c.ok(&tx(approve(id, exp, action, ACT_APPROVE), w.w(), &w.p), t);
    assert_eq!(marks(&c.proposal(&id)), vec![(PHONE_ALONE_FLAG, c.mark(&w.w()))]);
    assert_eq!(c.co_spend(&w.w()), 25 * ONE);
    let size = |c: &Chain| tx::policy_read_bytes(&c.s, &S).unwrap().unwrap() as u64;
    let grown = size(&c) - size(&plain);
    assert_eq!(c.last.op_work - plain.last.op_work, 3 * 14 + 2 * 12 * grown, "three members alone, S read twice");
}

/// S with no AccountPolicy record at all: no rule of S needs two members,
/// so a phone alone's payment approval fails condition 3, 0x0212 naming
/// the signature list, free, nothing counted.
#[test]
fn phone_alone_with_no_record_for_s() {
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let w = c.ms[0].clone();
    records::remove(&mut c.s, &keys::account_policy(&S)).unwrap();
    let phone = tx(approve(id, exp, action, ACT_APPROVE), w.w(), &w.p);
    assert_eq!(c.run(&phone, T0 + 1_000), Out::Refused(siglist()));
    assert_eq!(c.co_spend(&w.w()), 0);
}

/// A phone alone's WITHDRAW runs condition 3 too: where one member alone
/// meets S's MONEY rule, 0x0212 naming the signature list, free, the
/// approval kept; W's MONEY rule takes it back.
#[test]
fn phone_alone_withdraw_where_one_member_meets_s_money() {
    let z = Wallet::from_seed(b"rv17 member approvals plain Z");
    let mut c = Chain::with(rv17(), (0..3).map(member).collect(), std::slice::from_ref(&z), |ws| s_rules(ws, 1, 2));
    bind_x(&mut c, &z.address());
    let action = pay(&c.rules, 25 * ONE);
    let exp = T0 + 10 * DAY_MS;
    let zk = Key::Eth(z.clone());
    let id = pid(&c.ok(&tx(create(S, exp, action.clone()), z.address(), &zk).principal(X), T0));
    let w = c.ms[0].clone();
    let by = |act| tx(approve(id, exp, action.clone(), act), w.w(), &w.p);
    c.ok(&by(ACT_APPROVE).co(&w.b), T0 + 1_000);
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, 0b001);
    assert_eq!(c.run(&by(ACT_WITHDRAW), T0 + 2_000), Out::Refused(siglist()));
    assert_eq!(c.proposal(&id), p, "the approval kept");
    c.ok(&by(ACT_WITHDRAW).co(&w.b), T0 + 3_000);
    assert_eq!(c.proposal(&id).member_bits, 0);
}

/// S with a change waiting whose MONEY rule one member meets alone: a
/// recovery, or a change adding a fourth member who meets it alone. Each
/// refuses a phone alone's approval 0x0212 naming the signature list, free,
/// nothing counted (phoneAlone).
#[test]
fn phone_alone_with_a_recovery_or_a_new_member_waiting() {
    for recovery in [true, false] {
        let (mut c, z, id, exp, action) = pay_world(3, 25 * ONE);
        let ws: Vec<[u8; 20]> = c.ms.iter().map(Member::w).chain(std::iter::once(z.address())).collect();
        let (kind, to) = if recovery {
            (PendingPolicy::RECOVERY, s_rules(&ws, 1, 1))
        } else {
            (PendingPolicy::WEAKENING, with_one_alone(&ws, member(3).w()))
        };
        let mut rec = policy::record(&c.s, &S).unwrap().unwrap();
        rec.pending = Some(PendingPolicy { kind, policy: to, applies_at_ms: T0 + 7 * DAY_MS });
        policy::put(&mut c.s, &S, &rec).unwrap();
        let w = c.ms[0].clone();
        let phone = tx(approve(id, exp, action, ACT_APPROVE), w.w(), &w.p);
        assert_eq!(c.run(&phone, T0 + 1_000), Out::Refused(siglist()), "recovery {recovery}");
        assert_eq!((c.proposal(&id).member_bits, c.co_spend(&w.w())), (0, 0));
    }
}

/// S's policy over `ws` and `new`: MONEY two of `ws`, or `new` alone;
/// POLICY and RECOVERY two of all.
fn with_one_alone(ws: &[[u8; 20]], new: [u8; 20]) -> Policy {
    let n = ws.len() as u8;
    let all_ws = ws.iter().chain(std::iter::once(&new));
    let members = all_ws.map(|w| PolicyMember { kind: MEMBER_WALLET, id: address_word(w) }).collect();
    let money: Vec<PolicyNode> = (0..=n).map(m).chain([at_least(n, 2), any(&[n + 1, n])]).collect();
    let two: Vec<PolicyNode> = (0..=n).map(m).chain(std::iter::once(at_least(n + 1, 2))).collect();
    Policy::from_rules(members, vec![(class::MONEY, money), (class::POLICY, two.clone()), (class::RECOVERY, two)])
}

// ------------------------------------------------------------ take-backs

/// Y1's and Y2's identities in `take_back_world`.
const YP: [B32; 2] = [[0xd1; 32], [0xd2; 32]];

/// S of three default members and Y1 and Y2, plain members 3 and 4, its
/// POLICY rule three; member 0 creates a rule change at principal zero. Y1
/// and Y2 are each the one wallet of its identity in `YP`, a PERSON, and
/// send their opVersion 1 approvals at it, since PROPOSAL_APPROVE at
/// opVersion 1 needs a PERSON principal (the draft rules lines 2519-2522 at
/// the reference).
fn take_back_world(rules: Rules) -> (Chain, B32, u64, Action, [Wallet; 2]) {
    let y = |n: &str| Wallet::from_seed(format!("rv17 member approvals plain {n}").as_bytes());
    let ys = [y("Y1"), y("Y2")];
    let mut c = Chain::new(rules, (0..3).map(member).collect(), &ys, 3);
    for (p, w) in YP.iter().zip(&ys) {
        bind_to(&mut c, p, &w.address());
    }
    let ws: Vec<[u8; 20]> = c.ms.iter().map(Member::w).chain(ys.iter().map(Wallet::address)).collect();
    let new = Action::PolicySet(s_policy(&ws, 1));
    let exp = T0 + 10 * DAY_MS;
    let m0 = c.ms[0].clone();
    let id = pid(&c.ok(&tx(create(S, exp, new.clone()), m0.w(), &m0.p).co(&m0.b), T0));
    (c, id, exp, new, ys)
}

/// PROPOSAL_APPROVE at opVersion 1 of proposal `id`: each of `signers`'
/// bearer approval in order, over a rule change's `Approve<X>` or a
/// payment's 1.12 digest.
fn bearer(c: &Chain, id: B32, signers: &[&Wallet]) -> Op {
    let p = c.proposal(&id);
    let digest = if p.pair() == pa::PAIR_TRANSFER {
        let action = match Action::decode(pa::PAIR_TRANSFER, &p.action) {
            Some(Action::Transfer(t)) => t,
            _ => panic!("a payment's action"),
        };
        let (account, expires_at, op_type) = (p.account, p.expires_ms, p.op_type);
        let terms = chain_tx::ops::ProposalCreate { account, expires_at, op_type, action };
        chain_tx::shared::approve_digest(&NET, &id, &terms)
    } else {
        pa::bearer_digest(&NET, &id, &S, p.pair(), &p.action_hash, p.expires_ms).unwrap()
    };
    let approvals = signers.iter().map(|w| w.sign(&digest).to_vec()).collect();
    Op::ProposalApprove(ProposalApprove { proposal_id: id, approvals })
}

/// Whether `out` is an opVersion 1 approval's handler refusal 0x220C, field
/// 2 and entry `entry`, charged.
fn bearer_refused(out: &Out, entry: u32) -> bool {
    matches!(out, Out::Ran(codes::PROPOSAL_APPROVAL_INVALID, d, _) if *d == codes::detail(2, entry))
}

/// A bearer approval, PROPOSAL_APPROVE at opVersion 1, needs a PERSON
/// principal (the draft rules), and
/// from rule version 15 principal zero takes PROPOSAL_APPROVE at opVersion
/// 3, not at opVersion 1: under rule versions 15 and 17 a plain wallet's
/// bearer approval at principal zero is refused 0x020C, header field 2,
/// before its handler, whether the wallet is bound or not, and nothing is
/// written; at Y2's identity the same approval counts.
#[test]
fn a_bearer_approval_at_principal_zero() {
    let e = Wallet::from_seed(b"rv17 member approvals plain E");
    let ek = Key::Eth(e.clone());
    for rules in [rv15(), rv17()] {
        let (mut c, id, _, _, ys) = take_back_world(rules);
        let p = c.proposal(&id);
        let y2 = Key::Eth(ys[1].clone());
        let signed = bearer(&c, id, &[&ys[1]]);
        let zero = Out::Refused(Reject::header(codes::PRE_IDENTITY_OP, 2));
        assert_eq!(c.run(&tx(signed.clone(), ys[1].address(), &y2), T0 + 1_000), zero, "Y2, bound");
        assert_eq!(c.run(&tx(signed.clone(), e.address(), &ek), T0 + 1_000), zero, "E, bound to nothing");
        assert_eq!(c.proposal(&id), p, "nothing written");
        c.ok(&tx(signed, ys[1].address(), &y2).principal(YP[1]), T0 + 2_000);
        assert_eq!(c.proposal(&id).member_bits, 1 << 4, "at Y2's identity it counts");
    }
}

/// From rule version 17 a member's WITHDRAW leaves its take-back entry {i,
/// 0}, its bit clear and no ApprovalKeys: after its approval, and with no
/// approval before; a second WITHDRAW leaves the one entry; a plain
/// member's leaves one too; a WITHDRAW by a wallet with rules that is no
/// member changes nothing (takeBack).
#[test]
fn take_back_written() {
    let (mut c, id, exp, new, ys) = take_back_world(rv17());
    let ms = c.ms.clone();
    let by = |x: &Member, act| tx(approve(id, exp, new.clone(), act), x.w(), &x.p).co(&x.b);
    c.ok(&by(&ms[1], ACT_APPROVE), T0 + 1_000);
    c.ok(&by(&ms[1], ACT_WITHDRAW), T0 + 2_000);
    let p = c.proposal(&id);
    assert_eq!((p.member_bits, marks(&p)), (0, vec![(1, 0)]));
    assert!(!records::exists(&c.s, &keys::approval_keys(&id, 1)).unwrap());
    c.ok(&by(&ms[2], ACT_WITHDRAW), T0 + 3_000);
    c.ok(&by(&ms[1], ACT_WITHDRAW), T0 + 4_000);
    let y2 = Key::Eth(ys[1].clone());
    c.ok(&tx(approve(id, exp, new.clone(), ACT_WITHDRAW), ys[1].address(), &y2), T0 + 5_000);
    let p = c.proposal(&id);
    assert_eq!((p.member_bits, marks(&p)), (0, vec![(1, 0), (2, 0), (4, 0)]));
    let n = member(5);
    c.put_ruled(&n.ruled());
    c.ok(&by(&n, ACT_WITHDRAW), T0 + 6_000);
    assert_eq!(c.proposal(&id), p, "no member: nothing changes");
}

/// While Y2's take-back entry stands, its opVersion 1 approval fails
/// 0x220C, field 2 and its entry, at entry 2 after Y1's, which would count,
/// and at entry 1 alone, nothing written. At entry 2 it is charged as rule
/// version 10's refusal of R, a wallet with a record, at the same entry in
/// the same world; Y1's alone then counts (takeBack).
#[test]
fn take_back_refuses_the_bearer() {
    let r = Wallet::from_seed(b"rv17 member approvals ruled R");
    let rk = Key::Eth(r.clone());
    let world = || {
        let (mut c, id, exp, new, ys) = take_back_world(rv17());
        c.put_ruled(&Ruled { w: r.address(), pol: two_of(&[&rk, &eth("R2")]), keys: vec![rk.clone(), eth("R2")] });
        let y2 = Key::Eth(ys[1].clone());
        c.ok(&tx(approve(id, exp, new, ACT_WITHDRAW), ys[1].address(), &y2), T0 + 1_000);
        (c, id, ys)
    };
    let (mut c, id, ys) = world();
    let (mut ruled, _, _) = world();
    let p = c.proposal(&id);
    let y1 = Key::Eth(ys[0].clone());
    let second = c.run(&tx(bearer(&c, id, &[&ys[0], &ys[1]]), ys[0].address(), &y1).principal(YP[0]), T0 + 2_000);
    assert!(bearer_refused(&second, 2), "{second:?}");
    assert_eq!(c.proposal(&id), p, "nothing written: no bit for Y1 or Y2");
    let tenth = ruled.run(&tx(bearer(&ruled, id, &[&ys[0], &r]), ys[0].address(), &y1).principal(YP[0]), T0 + 2_000);
    assert_eq!(tenth, second, "rule version 10's refusal at the same entry");
    assert_eq!(ruled.last, c.last, "charged the same");
    let alone = c.run(&tx(bearer(&c, id, &[&ys[1]]), ys[0].address(), &y1).principal(YP[0]), T0 + 3_000);
    assert!(bearer_refused(&alone, 1), "{alone:?}");
    assert_eq!(c.proposal(&id), p);
    c.ok(&tx(bearer(&c, id, &[&ys[0]]), ys[0].address(), &y1).principal(YP[0]), T0 + 4_000);
    assert_eq!(c.proposal(&id).member_bits, 1 << 3, "Y1's counts");
}

/// A member that never approved takes back first: its take-back entry
/// stands, and its bearer approval, signed before and sent after, is
/// refused (takeBack).
#[test]
fn take_back_before_approving() {
    let (mut c, id, exp, new, ys) = take_back_world(rv17());
    let signed_before = bearer(&c, id, &[&ys[1]]);
    let y2 = Key::Eth(ys[1].clone());
    c.ok(&tx(approve(id, exp, new, ACT_WITHDRAW), ys[1].address(), &y2), T0 + 1_000);
    let p = c.proposal(&id);
    assert_eq!((p.member_bits, marks(&p)), (0, vec![(4, 0)]));
    let out = c.run(&tx(signed_before, ys[1].address(), &y2).principal(YP[1]), T0 + 2_000);
    assert!(bearer_refused(&out, 1), "{out:?}");
    assert_eq!(c.proposal(&id), p);
}

/// `marks` stays in canonical order with a take-back entry and two real
/// entries inserted in every order, the take-back below, between and above
/// the others: 18 cases, ascending by member index, one entry a member
/// (takeBack).
#[test]
fn take_back_canonical_order() {
    const ORDERS: [[usize; 3]; 6] = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
    for back in 0..3u8 {
        for order in ORDERS {
            let (mut c, id, exp, new) = rule_world(3, 3);
            let ms = c.ms.clone();
            for (n, i) in order.into_iter().enumerate() {
                let act = if i == usize::from(back) { ACT_WITHDRAW } else { ACT_APPROVE };
                let x = &ms[i];
                c.ok(&tx(approve(id, exp, new.clone(), act), x.w(), &x.p).co(&x.b), T0 + 1_000 * (n as u64 + 1));
            }
            let mark = |i: u8| if i == back { 0 } else { c.mark(&ms[usize::from(i)].w()) };
            let want: Vec<(u8, u64)> = (0..3u8).map(|i| (i, mark(i))).collect();
            assert_eq!(marks(&c.proposal(&id)), want, "take-back {back}, order {order:?}");
        }
    }
}

/// A take-back entry rewritten by its member's APPROVE with a record, to
/// its mark, and removed by a plain member's APPROVE, which has none: the
/// plain member's bearer approval then counts. A plain member's APPROVE
/// with no take-back leaves no entry (takeBack).
#[test]
fn take_back_rewritten_or_removed() {
    let (mut c, id, exp, new, ys) = take_back_world(rv17());
    let ms = c.ms.clone();
    let by = |x: &Member, act| tx(approve(id, exp, new.clone(), act), x.w(), &x.p).co(&x.b);
    let (y1, y2) = (Key::Eth(ys[0].clone()), Key::Eth(ys[1].clone()));
    let plain = |w: &Wallet, k: &Key, act| tx(approve(id, exp, new.clone(), act), w.address(), k);
    c.ok(&plain(&ys[0], &y1, ACT_APPROVE), T0 + 1_000);
    assert!(c.proposal(&id).marks.is_empty(), "a plain member's APPROVE leaves no entry");
    c.ok(&by(&ms[1], ACT_WITHDRAW), T0 + 2_000);
    c.ok(&plain(&ys[1], &y2, ACT_WITHDRAW), T0 + 3_000);
    assert_eq!(marks(&c.proposal(&id)), vec![(1, 0), (4, 0)]);
    c.ok(&by(&ms[1], ACT_APPROVE), T0 + 4_000);
    c.ok(&plain(&ys[1], &y2, ACT_APPROVE), T0 + 5_000);
    let p = c.proposal(&id);
    assert_eq!(marks(&p), vec![(1, c.mark(&ms[1].w()))], "1's rewritten, 4's removed");
    assert_eq!(p.member_bits, 0b11010);
    c.ok(&tx(bearer(&c, id, &[&ys[1]]), ys[1].address(), &y2).principal(YP[1]), T0 + 6_000);
    assert_eq!(c.proposal(&id).member_bits, 0b11010, "Y2's bearer approval counts");
}

/// A payment's bearer approval is refused the same way: Z, a plain member,
/// takes back, and its opVersion 1 approval over 1.12's digest fails 0x220C,
/// field 2 and its entry, nothing written (takeBack).
#[test]
fn take_back_refuses_a_payment_bearer() {
    let (mut c, z, id, exp, action) = pay_world(3, 25 * ONE);
    let zk = Key::Eth(z.clone());
    c.ok(&tx(approve(id, exp, action, ACT_WITHDRAW), z.address(), &zk).principal(X), T0 + 1_000);
    let p = c.proposal(&id);
    assert_eq!((p.member_bits, marks(&p)), (0, vec![(3, 0)]));
    let out = c.run(&tx(bearer(&c, id, &[&z]), z.address(), &zk).principal(X), T0 + 2_000);
    assert!(bearer_refused(&out, 1), "{out:?}");
    assert_eq!(c.proposal(&id), p);
}

/// A refused entry keeps nothing of the entries before it: such a
/// transaction "sets no bit, adds no weight and writes nothing"
/// (the draft rules). On a payment, Y's
/// bearer approval, Y a plain member bound to its own identity, would
/// count with its weight: its bit, its Approval pair and its ApprovalAt.
/// Behind it Z's, Z having taken back, fails 0x220C naming field 2 and
/// entry 2, charged, and none of Y's is kept: no bit, no ApprovalAt(id, 0),
/// no Approval record under Y's principal or its cluster. In the same
/// world Y's alone counts, with all three stored (takeBack).
#[test]
fn take_back_refuses_a_payment_bearer_behind_a_counting_entry() {
    let z = Wallet::from_seed(b"rv17 member approvals plain Z");
    let y = Wallet::from_seed(b"rv17 member approvals plain Y");
    let zk = Key::Eth(z.clone());
    let world = || {
        let mut c = Chain::new(rv17(), (0..3).map(member).collect(), &[z.clone(), y.clone()], 2);
        bind_x(&mut c, &z.address());
        bind_to(&mut c, &YP[0], &y.address());
        let action = pay(&c.rules, 25 * ONE);
        let exp = T0 + 10 * DAY_MS;
        let id = pid(&c.ok(&tx(create(S, exp, action.clone()), z.address(), &zk).principal(X), T0));
        c.ok(&tx(approve(id, exp, action, ACT_WITHDRAW), z.address(), &zk).principal(X), T0 + 1_000);
        (c, id)
    };
    let (mut c, id) = world();
    let p = c.proposal(&id);
    assert_eq!((p.member_bits, p.approvals, marks(&p)), (0, 0, vec![(3, 0)]));
    let two = c.run(&tx(bearer(&c, id, &[&y, &z]), z.address(), &zk).principal(X), T0 + 2_000);
    let want = Reject::field(codes::PROPOSAL_APPROVAL_INVALID, 2, 2);
    assert!(matches!(two, Out::Ran(code, detail, _) if code == want.code && detail == want.detail), "{two:?}");
    assert_eq!(c.proposal(&id), p, "no bit, no weight");
    let at0 = keys::approval_at(&id, 0);
    assert!(!records::exists(&c.s, &at0).unwrap(), "no ApprovalAt");
    let (mut alone, same) = world();
    assert_eq!(same, id);
    alone.ok(&tx(bearer(&alone, id, &[&y]), z.address(), &zk).principal(X), T0 + 2_000);
    let q = alone.proposal(&id);
    assert_eq!((q.member_bits, q.approvals), (1 << 4, 1), "Y's alone counts");
    let at = typed::get::<typed::ApprovalAt, _>(&alone.s, &at0).unwrap();
    assert_eq!(at.principal_id, YP[0]);
    let pk = keys::approval(&id, APPROVER_PRINCIPAL, &at.principal_id);
    let ck = keys::approval(&id, APPROVER_CLUSTER, &at.cluster);
    for k in [pk, ck] {
        assert!(records::exists(&alone.s, &k).unwrap(), "stored where Y's alone counts");
        assert!(!records::exists(&c.s, &k).unwrap(), "none where entry 2 is refused");
    }
}

/// PROPOSAL_END counts each take-back entry as a unit: past its expiry a
/// proposal with take-back entries {0, 0} and {2, 0} and member 1's entry
/// ends, and one PROPOSAL_PURGE of three units deletes it, its
/// ProposalAction and member 1's ApprovalKeys (takeBack).
#[test]
fn take_back_end_and_purge() {
    let (mut c, id, exp, new) = rule_world(3, 3);
    let ms = c.ms.clone();
    let by = |x: &Member, act| tx(approve(id, exp, new.clone(), act), x.w(), &x.p).co(&x.b);
    c.ok(&by(&ms[1], ACT_APPROVE), T0 + 1_000);
    c.ok(&by(&ms[0], ACT_WITHDRAW), T0 + 2_000);
    c.ok(&by(&ms[2], ACT_WITHDRAW), T0 + 3_000);
    let p = c.proposal(&id);
    assert_eq!((p.approvals, marks(&p)), (0, vec![(0, 0), (1, c.mark(&ms[1].w())), (2, 0)]));
    let first = c.queue_after(exp);
    let second = c.queue_after(exp + DAY_MS);
    assert_eq!(first.ran.len() + second.ran.len(), 2, "END, then one PURGE of three units");
    assert!(pa_exec::read(&c.s, &id).unwrap().is_none());
    assert!(!records::exists(&c.s, &keys::proposal_action(&id)).unwrap());
    assert!(!records::exists(&c.s, &keys::approval_keys(&id, 1)).unwrap());
}

/// The fee figures of a take-back (the draft rules in
/// draft A). Y2, a plain member signing with its one keyType 1 key at
/// principal zero, takes back on S's recovery cancel. The section's least
/// take-back is at least 124,916 RU before S's policy read (90,000, the
/// handler's 30,700, 66 for hashing a cancel, 3,700 and its entry's 9
/// bytes at 50; :24384-24387). The meter charges 138,016: APPROVE
/// opVersion 3's own work is 47,500, 1.36's base 30,700 and its entry less
/// the recovery, 16,800 (:24213), of which the floor counts 3,700. Its
/// APPROVE before wrote its Nonce. With no approval left, PROPOSAL_END and
/// one PROPOSAL_PURGE of the one unit come to 57,400. Against the
/// section's creates, a cancel's 241,316 and 1.36's measured payment
/// create, 250,626, and the least payment approval, 170,000
/// (:24372-24377), the floor gives its basis points: 1,567, and 1,200 with
/// 16 take-backs, on a rule change; 1,528 on a payment, and 1,723 for 8
/// approvals and one take-back, under the 1,758 of 9 approvals
/// (:24403-24404); each under 2,000. A take-back above the floor gives
/// fewer.
#[test]
fn take_back_fee_figures() {
    const CANCEL_CREATE: u64 = 241_316;
    const PAYMENT_CREATE: u64 = 250_626;
    const PAYMENT_APPROVAL: u64 = 170_000;
    const LEAST: u64 = 124_916;
    let y = |n: &str| Wallet::from_seed(format!("rv17 member approvals plain {n}").as_bytes());
    let ys = [y("Y1"), y("Y2")];
    let mut c = Chain::new(rv17(), (0..3).map(member).collect(), &ys, 3);
    let w0 = c.ms[0].w();
    pending_recovery(&mut c, s_policy(&[w0], 1), T0);
    let exp = T0 + 10 * DAY_MS;
    let m0 = c.ms[0].clone();
    let id = pid(&c.ok(&tx(create(S, exp, cancel_recovery()), m0.w(), &m0.p).co(&m0.b), T0));
    let y2 = Key::Eth(ys[1].clone());
    let by_y2 = |act| tx(approve(id, exp, cancel_recovery(), act), ys[1].address(), &y2);
    c.ok(&by_y2(ACT_APPROVE), T0 + 1_000);
    c.ok(&by_y2(ACT_WITHDRAW), T0 + 2_000);
    let p = c.proposal(&id);
    assert_eq!((p.member_bits, p.approvals, marks(&p)), (0, 0, vec![(4, 0)]));
    let s_read = chain_exec::work::policy_read(tx::policy_read_bytes(&c.s, &S).unwrap().unwrap());
    let least = c.last.ru - s_read;
    println!("rv17 take-back: ruUsed {}, S's policy read {s_read}", c.last.ru);
    assert_eq!(LEAST, 90_000 + 30_700 + 66 + 3_700 + 9 * 50);
    assert!(least >= LEAST, "the section's floor");
    assert_eq!(least, 90_000 + 30_700 + 16_800 + 66 + 9 * 50, "as the meter charges it");
    assert_eq!(least, 138_016);
    let pr = c.rules.prices();
    let items = |n: u64, purges: u64| pr.proposal_end() + purges * pr.purge_base() + n * pr.purge_per_approver();
    let first = c.queue_after(exp);
    let second = c.queue_after(exp + DAY_MS);
    assert_eq!((first.ran.len() + second.ran.len(), first.work + second.work), (2, items(1, 1)), "END, one PURGE");
    assert_eq!(items(1, 1), 57_400);
    assert!(pa_exec::read(&c.s, &id).unwrap().is_none());
    let bps = |work: u64, user: u64| work * 10_000 / user;
    let figures = [
        bps(items(1, 1), CANCEL_CREATE + LEAST),
        bps(items(16, 1), CANCEL_CREATE + 16 * LEAST),
        bps(items(1, 1), PAYMENT_CREATE + LEAST),
        bps(items(17, 2), PAYMENT_CREATE + 8 * PAYMENT_APPROVAL + LEAST),
        bps(items(18, 2), PAYMENT_CREATE + 9 * PAYMENT_APPROVAL),
    ];
    println!("rv17 take-back basis points: {figures:?}");
    assert_eq!(figures, [1_567, 1_200, 1_528, 1_723, 1_758]);
    assert!(figures.iter().all(|f| *f < 2_000), "1.36's 2,000 on the first chain");
}

/// The least payment approval by a wallet-rules member ("Shared account
/// rule changes by proposal, and member approvals: rule version 15", "The
/// system budget", the draft rules). W
/// signs at principal zero with one keyType 1 key, its own, so entry 0
/// has no Receivable check, under rules whose MONEY that key meets alone,
/// and W is bound to an identity. Before the policy and record reads its
/// user work is 170,226: 90,000 for the signature; 47,500, the handler
/// with its own Proposal read; 226 for hashing the payment; 3,700 for step
/// 9's Proposal read; and 576 bytes at 50 (the same section's "rule
/// version 17 rows, summed", :25408-25411), its ApprovalKeys of one key
/// (127), its mark (9) and, W bound, its Approval pair and ApprovalAt
/// (440, its records table, :25546). The meter reads S's policy twice, at
/// step 9 and in the handler's take, and W's record once, at step 8; W has
/// no EVERYDAY rule, so step 8 reads no class. W has signed at principal
/// zero before, so its Nonce is in place: a wallet's first transaction
/// would add the Nonce record's 146 bytes, 7,300 ("6529 AI providers
/// under wallet policies: rule version 12", :23239-23241).
#[test]
fn the_least_payment_approval_by_a_wallet_rules_member() {
    let e = Key::Eth(Wallet::from_seed(b"rv17 member approvals W's own E"));
    let o = Member { p: e.clone(), ..member(0) };
    let z = Wallet::from_seed(b"rv17 member approvals plain Z");
    let ruled = [phone_pays(&o), member(1).ruled(), member(2).ruled()];
    let mut c = Chain::build(rv17(), &ruled, std::slice::from_ref(&z), |ws| s_policy(ws, 2));
    bind_x(&mut c, &z.address());
    let (w, wp): ([u8; 20], B32) = (o.w(), [0xc7; 32]);
    bind_to(&mut c, &wp, &w);
    nonce::set_next(&mut c.s, &ZERO32, &address_word(&w), 0, 1).unwrap();
    let action = pay(&c.rules, 25 * ONE);
    let exp = T0 + 10 * DAY_MS;
    let zk = Key::Eth(z.clone());
    let id = pid(&c.ok(&tx(create(S, exp, action.clone()), z.address(), &zk).principal(X), T0));
    c.ok(&tx(approve(id, exp, action, ACT_APPROVE), w, &e), T0 + 1_000);
    let p = c.proposal(&id);
    assert_eq!((p.member_bits, p.approvals), (1, 1));
    assert!(records::exists(&c.s, &keys::approval(&id, APPROVER_PRINCIPAL, &wp)).unwrap(), "W's Approval pair");
    let s_read = chain_exec::work::policy_read(tx::policy_read_bytes(&c.s, &S).unwrap().unwrap());
    let w_read = chain_exec::work::policy_read(wallet::record_bytes(&c.s, &w).unwrap().unwrap());
    assert_eq!(c.last.op_work, 47_500 + 226 + 3_700 + 2 * s_read + w_read);
    let least = c.last.ru - 2 * s_read - w_read;
    assert_eq!(least, 90_000 + 47_500 + 226 + 3_700 + 576 * 50);
    assert_eq!(least, 170_226);
}

/// The rule set before 17: rule version 15's, co-signing shut. Row 16
/// changes nothing, so this is the rule set below 17 here, the gate
/// `Rules::wallet_cosign_open`. A wallet-rules member's WITHDRAW
/// removes its entry and writes none; a plain member's WITHDRAW of its
/// bearer approval writes none either, and its bearer approval then counts
/// again (takeBack).
#[test]
fn take_back_before_17() {
    let (mut c, id, exp, new, ys) = take_back_world(rv15());
    let ms = c.ms.clone();
    let by = |x: &Member, act| tx(approve(id, exp, new.clone(), act), x.w(), &x.p).co(&x.b);
    c.ok(&by(&ms[1], ACT_APPROVE), T0 + 1_000);
    assert_eq!(marks(&c.proposal(&id)), vec![(1, c.mark(&ms[1].w()))]);
    c.ok(&by(&ms[1], ACT_WITHDRAW), T0 + 2_000);
    let y2 = Key::Eth(ys[1].clone());
    c.ok(&tx(bearer(&c, id, &[&ys[1]]), ys[1].address(), &y2).principal(YP[1]), T0 + 3_000);
    assert_eq!(c.proposal(&id).member_bits, 1 << 4);
    c.ok(&tx(approve(id, exp, new.clone(), ACT_WITHDRAW), ys[1].address(), &y2), T0 + 4_000);
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, 0);
    assert!(p.marks.is_empty(), "no take-back entry before 17");
    c.ok(&tx(bearer(&c, id, &[&ys[1]]), ys[1].address(), &y2).principal(YP[1]), T0 + 5_000);
    assert_eq!(c.proposal(&id).member_bits, 1 << 4, "the bearer approval counts again");
}

/// No payment proposal carries an asset other than the currency in force
/// when it is made: CREATE refuses a created asset's transfer at a
/// principal, 0x010D naming field 5, and any transfer at principal zero,
/// 0x020C naming header field 2 (the draft rules lines 7288-7299,
/// 24550-24553 and 24723-24724; the reference's
/// `step6.proposal_create2` at that commit). One made in $fake6529 can
/// still be open after the switch to $6529 (the draft rules lines
/// 39889-39891). W's WITHDRAW of it, with its MONEY
/// keys or its phone alone, then fails 0x010D naming field 5 at step 6,
/// free (the draft rules lines 7294-7295 and 24716-24721 in
/// draft E; the reference's `step6.proposal_approve3` at that commit), so
/// it never comes to step 9's bound, and no take-back entry is written. The
/// switch is the next rule version with $6529 as the currency, as
/// rv10_proposals.rs has it.
#[test]
fn take_back_of_a_payment_in_another_asset() {
    let (mut c, z, id, exp, action) = pay_world(3, 25 * ONE);
    let created = Action::Transfer(BalanceTransfer {
        asset_id: [0x33; 32],
        amount: ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: ZERO32,
    });
    let zk = Key::Eth(z.clone());
    let at_x = tx(create(S, exp, created.clone()), z.address(), &zk).principal(X);
    assert_eq!(c.run(&at_x, T0 + 1), Out::Refused(Reject::field(codes::FIELD_RULE, 5, 0)));
    let at_zero = tx(create(S, exp, created), z.address(), &zk);
    assert_eq!(c.run(&at_zero, T0 + 2), Out::Refused(Reject::header(codes::PRE_IDENTITY_OP, 2)));
    let w = c.ms[0].clone();
    c.ok(&tx(approve(id, exp, action.clone(), ACT_APPROVE), w.w(), &w.p).co(&w.b), T0 + 1_000);
    let was = c.proposal(&id);
    c.rules.version += 1;
    c.rules.currency_asset = ids::asset_6529();
    money::credit(&mut c.s, HolderKind::Address, &address_word(&w.w()), &ids::asset_6529(), 50 * ONE).unwrap();
    let back = tx(approve(id, exp, action, ACT_WITHDRAW), w.w(), &w.p);
    for (x, what) in [(back.clone().co(&w.b), "MONEY keys"), (back, "the phone alone")] {
        assert_eq!(c.run(&x, T0 + 2_000), Out::Refused(Reject::field(codes::FIELD_RULE, 5, 0)), "{what}");
    }
    assert_eq!(c.proposal(&id), was, "no take-back entry");
}

/// A WITHDRAW meets 1.36's check of a payment's stored action at the
/// handler's step 1, at the transaction's principal under the rules in
/// force (the draft rules, lines 23661-23668 and :23790-23795 in
/// draft A). W approves a payment made in $fake6529; then the switch
/// to $6529. W's WITHDRAW whose body carries the stored action fails step
/// 6 first, 0x010D naming field 5, free. One whose body names the same
/// transfer in $6529 passes step 6 and fails at step 1, 0x2208 naming
/// field 1, charged, before step 2 would refuse its terms (0x220C, field
/// 5). Neither writes a take-back entry. Under a definition at that rule
/// version whose currency is still $fake6529 the stored action passes:
/// W's WITHDRAW is admitted and writes {0, 0}, since `open_now` reads the
/// rules in force each time.
#[test]
fn take_back_of_a_payment_whose_action_no_longer_passes() {
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let w = c.ms[0].clone();
    c.ok(&tx(approve(id, exp, action.clone(), ACT_APPROVE), w.w(), &w.p).co(&w.b), T0 + 1_000);
    let was = c.proposal(&id);
    assert_eq!(marks(&was), vec![(0, c.mark(&w.w()))]);
    let (base, fake) = (c.rules.clone(), cur(&c.rules));
    let later = |currency: B32| {
        let mut x = base.clone();
        x.version += 1;
        x.currency_asset = currency;
        x
    };
    c.rules = later(ids::asset_6529());
    let ws = address_word(&w.w());
    money::credit(&mut c.s, HolderKind::Address, &ws, &ids::asset_6529(), 50 * ONE).unwrap();
    let held = |c: &Chain| money::balance(&c.s, HolderKind::Address, &ws, &ids::asset_6529()).unwrap();
    let back = |a: Action| tx(approve(id, exp, a, ACT_WITHDRAW), w.w(), &w.p).co(&w.b);
    let stored = c.run(&back(action.clone()), T0 + 2_000);
    assert_eq!(stored, Out::Refused(Reject::field(codes::FIELD_RULE, 5, 0)), "the stored action: step 6");
    assert_eq!(held(&c), 50 * ONE, "free");
    let in_6529 = pay(&c.rules, 25 * ONE);
    let other = c.run(&back(in_6529), T0 + 3_000);
    let want = Reject::field(codes::PROPOSAL_CLOSED, 1, 0);
    assert!(matches!(other, Out::Ran(code, detail, _) if code == want.code && detail == want.detail), "{other:?}");
    assert!(held(&c) < 50 * ONE, "charged");
    assert_eq!(c.proposal(&id), was, "no take-back entry");
    c.rules = later(fake);
    c.ok(&back(action), T0 + 4_000);
    let p = c.proposal(&id);
    assert_eq!((p.member_bits, marks(&p)), (0, vec![(0, 0)]));
}

/// The rule set before 17: role 8 on a member approval is an entry of a
/// role the operation doesn't take, 0x010F naming it; a phone alone's
/// payment approval 0x0212.
#[test]
fn before_17_as_at_15() {
    let (mut c, id, exp, new) = rule_world_in(rv15(), 3, 2, false);
    let ms = c.ms.clone();
    let x = tx(approve(id, exp, new, ACT_APPROVE), ms[0].w(), &ms[0].p).co(&ms[0].b).group(&ms[1], &[&ms[1].p]);
    assert_eq!(c.run(&x, T0 + 1_000), Out::Refused(list(3)));
    let (mut c, _, id, exp, action) = pay_world_in(rv15(), 3, 25 * ONE, false);
    let w = c.ms[0].clone();
    assert_eq!(c.run(&tx(approve(id, exp, action, ACT_APPROVE), w.w(), &w.p), T0 + 1_000), Out::Refused(siglist()));
}

// ------------------------------------------------------------ at a principal

/// At identity X, whose policy names W and the plain wallet A, W's
/// approval through co-signing's check, A co-signing: one key, one member
/// still holds W's keys, entry 0's and the co-signers'. U holds K, W's
/// recovery code too, so W's approval with K is 0x2217 at K's entry; once U
/// takes its approval back, W's counts, its keys P, K and A. W's WITHDRAW
/// at X with A co-signing is admitted: W's take-back entry written, U's as
/// it was, A, no member, writing none.
#[test]
fn a_principal_s_co_signer_held_key() {
    let w = member(0);
    let mut u = member(1);
    u.b = w.b.clone();
    let a = Wallet::from_seed(b"rv17 member approvals A of X");
    let mut c = Chain::new(rv17(), vec![w.clone(), u.clone(), member(2)], &[], 2);
    x_with_policy(&mut c, &w.w(), &a);
    let ms = c.ms.clone();
    let ws: Vec<[u8; 20]> = ms.iter().map(Member::w).collect();
    let new = Action::PolicySet(s_policy(&ws, 1));
    let exp = T0 + 10 * DAY_MS;
    let id = pid(&c.ok(&tx(create(S, exp, new.clone()), ms[2].w(), &ms[2].p).co(&ms[2].b), T0));
    c.ok(&tx(approve(id, exp, new.clone(), ACT_APPROVE), u.w(), &u.p).co(&u.b), T0 + 1_000);
    let ak = Key::Eth(a.clone());
    let at_x = tx(approve(id, exp, new.clone(), ACT_APPROVE), w.w(), &w.p).co(&w.b).co(&ak).principal(X);
    assert_eq!(c.run(&at_x, T0 + 2_000), Out::Refused(in_use(at_x.co_item(&w.b))));
    c.ok(&tx(approve(id, exp, new.clone(), ACT_WITHDRAW), u.w(), &u.p).co(&u.b), T0 + 3_000);
    c.ok(&at_x, T0 + 4_000);
    assert_eq!(c.proposal(&id).member_bits, 0b001);
    assert_eq!(c.held(&id, 0), sorted(vec![w.p.address(), w.b.address(), a.address()]));
    assert_eq!(marks(&c.proposal(&id)), vec![(0, c.mark(&w.w())), (1, 0)]);
    c.ok(&tx(approve(id, exp, new, ACT_WITHDRAW), w.w(), &w.p).co(&w.b).co(&ak).principal(X), T0 + 5_000);
    let p = c.proposal(&id);
    assert_eq!((p.member_bits, marks(&p)), (0, vec![(0, 0), (1, 0)]));
    assert!(!records::exists(&c.s, &keys::approval_keys(&id, 0)).unwrap());
}

/// W's safety approval at identity X, through co-signing's check: S's
/// recovery waits, W approves its cancel with its recovery code (its STOP
/// rule), A co-signing. The fee is X's and counts against no allowance. The
/// counted members, W through its STOP rule and A, meet X's MONEY rule ALL
/// [W, A]: co-signing's item 9 leaves such a transaction uncounted
/// (the draft rules; 1.9's allowance,
/// :1307-1310). Item 6 needs them to meet it here: no rule of X's governs
/// an approval, so it is checked as MONEY (:26997-27000). And a safety
/// transaction is never starved (1.29, :13654-13655). X's FeeSpend and W's,
/// spent, are untouched.
#[test]
fn a_principal_s_safety_approval_uncounted_where_x_s_money_rule_is_met() {
    let w = member(0);
    let a = Wallet::from_seed(b"rv17 member approvals A of X");
    let mut c = Chain::new(rv17(), vec![w.clone(), member(1), member(2)], &[], 2);
    x_with_policy(&mut c, &w.w(), &a);
    pending_recovery(&mut c, s_policy(&[w.w()], 1), T0);
    let ms = c.ms.clone();
    let exp = T0 + 20 * DAY_MS;
    let id = pid(&c.ok(&tx(create(S, exp, cancel_recovery()), ms[2].w(), &ms[2].p).co(&ms[2].b), T0 + 1));
    let t = T0 + 2;
    let day = u32::try_from(t / DAY_MS).unwrap();
    let spent = FeeSpend { day, spent: c.rules.policy_fee_per_day };
    let w_key = keys::fee_spend(&address_word(&w.w()));
    typed::put(&mut c.s, &w_key, &spent).unwrap();
    let x_before = typed::get::<FeeSpend, _>(&c.s, &keys::fee_spend(&X)).unwrap();
    let ak = Key::Eth(a.clone());
    let at_x = tx(approve(id, exp, cancel_recovery(), ACT_APPROVE), w.w(), &w.b).co(&ak).principal(X);
    assert!(matches!(c.run(&at_x, t), Out::Ran(0, 0, false)), "uncounted");
    assert_eq!(c.proposal(&id).member_bits, 0b001);
    assert_eq!(typed::get::<FeeSpend, _>(&c.s, &keys::fee_spend(&X)).unwrap(), x_before, "X's untouched");
    assert_eq!(typed::get::<FeeSpend, _>(&c.s, &w_key).unwrap(), spent, "W's untouched");
}

/// A plain W at identity X, A co-signing: W's approval counts for W
/// alone, A, also a member of S, approving nothing.
#[test]
fn a_principal_s_plain_wallet_approves_for_itself() {
    let wp = Wallet::from_seed(b"rv17 member approvals plain W");
    let a = Wallet::from_seed(b"rv17 member approvals A of X");
    let mut c = Chain::new(rv17(), vec![member(0), member(1)], &[wp.clone(), a.clone()], 2);
    x_with_policy(&mut c, &wp.address(), &a);
    let ms = c.ms.clone();
    let ws = [ms[0].w(), ms[1].w(), wp.address(), a.address()];
    let new = Action::PolicySet(s_policy(&ws, 1));
    let exp = T0 + 10 * DAY_MS;
    let id = pid(&c.ok(&tx(create(S, exp, new.clone()), ms[0].w(), &ms[0].p).co(&ms[0].b), T0));
    let at_x = tx(approve(id, exp, new, ACT_APPROVE), wp.address(), &Key::Eth(wp.clone()))
        .co(&Key::Eth(a.clone()))
        .principal(X);
    c.ok(&at_x, T0 + 1_000);
    assert_eq!(c.proposal(&id).member_bits, 0b0100, "W's bit alone");
}

/// At identity X, whose policy names W and the plain wallet A: W's phone
/// alone with nothing else in the list is off co-signing's path, so W's
/// own check finds the phone path as at principal zero: admitted, its
/// entry flagged, CoSpend counting the amount.
#[test]
fn a_principal_s_phone_alone_off_co_signing_s_path() {
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let w = c.ms[0].clone();
    let a = Wallet::from_seed(b"rv17 member approvals A of X");
    x_with_policy(&mut c, &w.w(), &a);
    c.ok(&tx(approve(id, exp, action, ACT_APPROVE), w.w(), &w.p).principal(X), T0 + 1_000);
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, 0b001);
    assert_eq!(marks(&p), vec![(PHONE_ALONE_FLAG, c.mark(&w.w()))], "W's entry, flagged");
    assert_eq!(c.co_spend(&w.w()), 25 * ONE);
}

/// At identity X, whose policy names W and 15 wallets with rules that each
/// pay by phone alone, its MONEY rule any two: W's phone with a role-8 entry
/// for each of the 15 is on co-signing's path, where a member approval is
/// MONEY's for W too (`cosign::class_of`). W's phone alone doesn't meet W's
/// MONEY rule, so 0x0212 naming the signature list, though the 15 meet X's
/// rule; refused, nothing charged or counted.
#[test]
fn a_principal_s_phone_alone_with_role8_entries_refused() {
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let w = c.ms[0].clone();
    let os: Vec<Member> = (20..35).map(member).collect();
    for o in &os {
        c.put_ruled(&phone_pays(o));
    }
    let ws: Vec<[u8; 20]> = std::iter::once(w.w()).chain(os.iter().map(Member::w)).collect();
    x_of(&mut c, &ws);
    let mut x = tx(approve(id, exp, action, ACT_APPROVE), w.w(), &w.p).principal(X);
    for o in &os {
        x = x.group(o, &[&o.p]);
    }
    assert_eq!(c.run(&x, T0 + 1_000), Out::Refused(siglist()));
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, 0);
    assert!(p.marks.is_empty());
    assert_eq!(c.co_spend(&w.w()), 0);
}

/// At identity X, whose policy names W and the plain wallet A, every class
/// ALL [W, A]: W's phone with A's own address as its one role-2 co-signer is
/// on co-signing's path, a member approval MONEY's for W: 0x0212 naming the
/// signature list, though A signs; refused, nothing charged or counted.
#[test]
fn a_principal_s_phone_alone_with_a_plain_member_refused() {
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let w = c.ms[0].clone();
    let a = Wallet::from_seed(b"rv17 member approvals A of X");
    x_with_policy(&mut c, &w.w(), &a);
    let x = tx(approve(id, exp, action, ACT_APPROVE), w.w(), &w.p).co(&Key::Eth(a)).principal(X);
    assert_eq!(c.run(&x, T0 + 1_000), Out::Refused(siglist()));
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, 0);
    assert!(p.marks.is_empty());
    assert_eq!(c.co_spend(&w.w()), 0);
}

/// W's WITHDRAW at identity X, whose MONEY rule is any two of W and O, a
/// wallet with rules that is no member of S: W's phone and recovery code,
/// and O's phone through role 8 as X's co-signer, on co-signing's path. W
/// approves that way first. Step 9's bound is `A_PRINCIPAL_S_WITHDRAW_LEAST`:
/// admitted at it, and one RU under it 0x1009 naming header field 14, free.
/// W's take-back entry is written; O, no member, writes nothing.
#[test]
fn a_principal_s_withdraw_bound() {
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let w = c.ms[0].clone();
    let o = member(20);
    c.put_ruled(&phone_pays(&o));
    x_of(&mut c, &[w.w(), o.w()]);
    let x = |act, max_work| {
        tx(approve(id, exp, action.clone(), act), w.w(), &w.p)
            .co(&w.b)
            .group(&o, &[&o.p])
            .principal(X)
            .max_work(max_work)
    };
    c.ok(&x(ACT_APPROVE, WORK), T0 + 1_000);
    assert_eq!(marks(&c.proposal(&id)), vec![(0, c.mark(&w.w()))]);
    let t = T0 + 2_000;
    let short = x(ACT_WITHDRAW, A_PRINCIPAL_S_WITHDRAW_LEAST - 1);
    assert_eq!(c.run(&short, t), Out::Refused(Reject::header(codes::WORK_EXHAUSTED, 14)));
    c.ok(&x(ACT_WITHDRAW, A_PRINCIPAL_S_WITHDRAW_LEAST), t);
    assert!(c.last.ru <= A_PRINCIPAL_S_WITHDRAW_LEAST);
    let p = c.proposal(&id);
    assert_eq!((p.member_bits, marks(&p)), (0, vec![(0, 0)]));
}

/// W's phone P2, a key of W's that is not W's own: W at its first phone's
/// address signs with it, as after a phone change.
fn second_phone() -> Key {
    Key::Pass(Passkey::new(b"rv17 phone 0, its second", "6529.io"))
}

/// Member 0's wallet W at its first phone's address, with the default
/// rules over `phone`, its recovery code and its contact.
fn w_with_phone(phone: &Key) -> Ruled {
    let first = member(0);
    let keys = vec![phone.clone(), first.b.clone(), first.r.clone()];
    Ruled { w: first.w(), pol: default_policy(phone, &first.b, &first.r), keys }
}

/// `a_principal_s_withdraw_bound`'s world with W's rules over `phone`:
/// W, O and X, and S's payment proposal.
fn principal_world(phone: &Key) -> (Chain, Member, B32, u64, Action) {
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    c.put_ruled(&w_with_phone(phone));
    let (w, o) = (c.ms[0].w(), member(20));
    c.put_ruled(&phone_pays(&o));
    x_of(&mut c, &[w, o.w()]);
    (c, o, id, exp, action)
}

/// From rule version 17 entry 0's Receivable check costs 3,700 when entry
/// 0's key is not W's own, in opWork as the meter starts and in step 9's
/// bound (the draft rules, lines 13538-13557 and :28433-28437 in
/// draft E), at identity X on co-signing's path too: W's APPROVE and
/// WITHDRAW of `a_principal_s_withdraw_bound`, signed with W's phone P2,
/// each cost 3,700 more opWork than with W's own phone, and the WITHDRAW's
/// bound is `A_PRINCIPAL_S_WITHDRAW_LEAST` + 3,700: admitted at it, and one
/// RU under it 0x1009 naming header field 14, free. With W's own phone
/// nothing is added.
#[test]
fn entry_0_s_check_at_an_identity_on_co_signing_s_path() {
    let mut work = Vec::new();
    for (phone, extra) in [(member(0).p, 0), (second_phone(), 3_700)] {
        let (mut c, o, id, exp, action) = principal_world(&phone);
        let w = c.ms[0].clone();
        assert_eq!(phone.address() != w.w(), extra > 0, "W's own key only without the extra");
        let x = |act, max_work| {
            tx(approve(id, exp, action.clone(), act), w.w(), &phone)
                .co(&w.b)
                .group(&o, &[&o.p])
                .principal(X)
                .max_work(max_work)
        };
        c.ok(&x(ACT_APPROVE, WORK), T0 + 1_000);
        let approve_work = c.last.op_work;
        let least = A_PRINCIPAL_S_WITHDRAW_LEAST + extra;
        let t = T0 + 2_000;
        assert_eq!(c.run(&x(ACT_WITHDRAW, least - 1), t), Out::Refused(Reject::header(codes::WORK_EXHAUSTED, 14)));
        c.ok(&x(ACT_WITHDRAW, least), t);
        assert!(c.last.ru <= least);
        assert_eq!(marks(&c.proposal(&id)), vec![(0, 0)]);
        work.push((approve_work, c.last.op_work));
    }
    assert_eq!(work[1].0 - work[0].0, 3_700, "the APPROVE's");
    assert_eq!(work[1].1 - work[0].1, 3_700, "the WITHDRAW's");
}

/// A shared account's transaction counts entry 0's Receivable check once
/// (the draft rules): S's payment of
/// one coin, signed by W and member 1's group on co-signing's path, costs
/// 3,700 more opWork with W's phone P2 at entry 0 than with W's own phone,
/// not 7,400.
#[test]
fn a_shared_account_s_entry_0_check_counts_once() {
    let mut work = Vec::new();
    for phone in [member(0).p, second_phone()] {
        let (first, m1) = (member(0), member(1));
        let ruled = [w_with_phone(&phone), m1.ruled(), member(2).ruled()];
        let mut c = Chain::build(rv17(), &ruled, &[], s_direct);
        let pays = Op::BalanceTransfer(BalanceTransfer {
            asset_id: cur(&c.rules),
            amount: ONE,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: address_word(&TO),
            memo: ZERO32,
        });
        c.ok(&tx(pays, first.w(), &phone).co(&first.b).group(&m1, &[&m1.p, &m1.b]).principal(S), T0 + 1_000);
        work.push(c.last.op_work);
    }
    assert_eq!(work[1] - work[0], 3_700);
}

// ------------------------------------------------------------ the bound

/// The bound's rows before step 9's reads (5.4): chain-tx's admission bound
/// at principal zero, which holds no AccountPolicy.
fn bound_rows(c: &Chain, adm: &chain_tx::envelope::Admitted) -> u64 {
    let has_policy = tx::policy_read_bytes(&c.s, &ZERO32).unwrap().is_some();
    let stored = chain_tx::work::Stored::default();
    let (op, sigs, header) = (&adm.op, &adm.tx.signatures, Some(&adm.tx.header));
    chain_tx::work::admission_bound_by(op, sigs, &c.rules, has_policy, &stored, header).unwrap()
}

/// Step 9's bound for a member approval of W, which has rules and is no
/// member of S, with one group of two keys on a payment, `ROLE8_ONE_GROUP_
/// LEAST`: the held keys at one group, `held_keys_term_max` (834,764: 15
/// records besides the group's), the group's record and pair, each of its
/// keys' Receivable check, 3,700 (the draft rules, lines 27363-27364, :27389 at
/// the reference), two phones' CoSpend reads (W and the group) and
/// the test once at its most, 448, whoever turns out phone-alone
/// (:27369, :27390-27394), beside W's record. Admitted at the bound,
/// refused one RU under it.
#[test]
fn role8_bound_at_one_group() {
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let ms = c.ms.clone();
    let w = member(7);
    c.put_ruled(&w.ruled());
    let x = |max_work| {
        tx(approve(id, exp, action.clone(), ACT_APPROVE), w.w(), &w.p)
            .co(&w.b)
            .group(&ms[0], &[&ms[0].p, &ms[0].b])
            .max_work(max_work)
    };
    let t = T0 + 1_000;
    let (bytes, _) = c.bytes(&x(WORK), t);
    let adm = chain_tx::envelope::admit(&bytes, &c.rules).unwrap();
    let rows = bound_rows(&c, &adm);
    let Op::ProposalApprove3(o) = &adm.op else { panic!("an approval") };
    let role8 = [(ms[0].w(), ms[0].p.address()), (ms[0].w(), ms[0].b.address())];
    let groups = mg::bound(o, &role8, &c.rules, true);
    assert_eq!(groups, 48_240 + 16_800 + 2 * 3_700 + 2 * 3_700 + 448);
    let prices = c.rules.prices();
    assert_eq!(mg::held_keys_worst(1, prices), mg::held_keys_term_max(prices));
    let class_read = wallet::class_reads(&c.s, &c.rules, &adm.op, &w.w(), t).unwrap() * 3_700;
    let least = rows + mg::held_keys_term_max(prices) + groups + WALLET_POLICY_READ_MAX + class_read;
    assert_eq!(least, ROLE8_ONE_GROUP_LEAST);
    assert_eq!(c.run(&x(least - 1), t), Out::Refused(Reject::header(codes::WORK_EXHAUSTED, 14)));
    c.ok(&x(least), t);
    assert!(c.last.ru <= least);
    assert_eq!(c.proposal(&id).member_bits, 0b001, "the group's bit; W is no member");
}

/// Step 9's bound for W's phone alone taking back its payment approval at
/// principal zero, `PHONE_WITHDRAW_LEAST`: the held keys with no group,
/// `proposal_actions::HELD_KEYS_WORST`, then W's CoSpend read, 3,700, and
/// the test once at its most, 448, though the phone's WITHDRAW neither
/// checks nor counts CoSpend (the draft rules in
/// draft E), beside W's record. Admitted at the bound, refused one RU
/// under it; CoSpend as the approval left it.
#[test]
fn phone_alone_withdraw_bound() {
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let w = c.ms[0].clone();
    let phone = |act| tx(approve(id, exp, action.clone(), act), w.w(), &w.p);
    c.ok(&phone(ACT_APPROVE), T0 + 1_000);
    let t = T0 + 2_000;
    let (bytes, _) = c.bytes(&phone(ACT_WITHDRAW), t);
    let adm = chain_tx::envelope::admit(&bytes, &c.rules).unwrap();
    let rows = bound_rows(&c, &adm);
    let Op::ProposalApprove3(o) = &adm.op else { panic!("an approval") };
    let phone_terms = mg::bound(o, &[], &c.rules, true);
    assert_eq!(phone_terms, 3_700 + 448);
    let class_read = wallet::class_reads(&c.s, &c.rules, &adm.op, &w.w(), t).unwrap() * 3_700;
    let least = rows + pa::HELD_KEYS_WORST + phone_terms + WALLET_POLICY_READ_MAX + class_read;
    assert_eq!(least, PHONE_WITHDRAW_LEAST);
    let short = phone(ACT_WITHDRAW).max_work(PHONE_WITHDRAW_LEAST - 1);
    assert_eq!(c.run(&short, t), Out::Refused(Reject::header(codes::WORK_EXHAUSTED, 14)));
    c.ok(&phone(ACT_WITHDRAW).max_work(PHONE_WITHDRAW_LEAST), t);
    assert!(c.last.ru <= PHONE_WITHDRAW_LEAST);
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, 0);
    assert_eq!(c.co_spend(&w.w()), 25 * ONE, "nothing given back");
}

/// Step 9's bound for W's phone taking back, at principal zero, an approval
/// whose body names a created asset's transfer,
/// `TAKE_BACK_CREATED_ASSET_LEAST`. W sits at its first phone's address, as
/// after a phone change, and signs with its phone P2, so entry 0 is not W's
/// own key and its Receivable check counts. The phone path takes a WITHDRAW
/// on any asset, so step 9 admits it at the bound, and the handler refuses
/// it, 0x220C naming field 5, charged: no proposal carries another asset.
/// One RU under the bound, 0x1009 naming header field 14, free. The
/// proposal is unchanged.
#[test]
fn take_back_of_a_created_asset_s_transfer_bound() {
    let first = member(0);
    let p2 = Key::Pass(Passkey::new(b"rv17 phone 0, its second", "6529.io"));
    let w = Ruled {
        w: first.w(),
        pol: default_policy(&p2, &first.b, &first.r),
        keys: vec![p2.clone(), first.b.clone(), first.r.clone()],
    };
    assert_ne!(p2.address(), w.w, "not W's own key");
    let z = Wallet::from_seed(b"rv17 member approvals plain Z");
    let ruled = [w.clone(), member(1).ruled(), member(2).ruled()];
    let mut c = Chain::build(rv17(), &ruled, std::slice::from_ref(&z), |ws| s_policy(ws, 2));
    bind_x(&mut c, &z.address());
    let exp = T0 + 10 * DAY_MS;
    let zk = Key::Eth(z.clone());
    let id = pid(&c.ok(&tx(create(S, exp, pay(&c.rules, 25 * ONE)), z.address(), &zk).principal(X), T0));
    let created = Action::Transfer(BalanceTransfer {
        asset_id: [0x33; 32],
        amount: ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: ZERO32,
    });
    let x = |max_work| tx(approve(id, exp, created.clone(), ACT_WITHDRAW), w.w, &p2).max_work(max_work);
    let was = c.proposal(&id);
    let t = T0 + 1_000;
    let short = x(TAKE_BACK_CREATED_ASSET_LEAST - 1);
    assert_eq!(c.run(&short, t), Out::Refused(Reject::header(codes::WORK_EXHAUSTED, 14)));
    let out = c.run(&x(TAKE_BACK_CREATED_ASSET_LEAST), t);
    assert!(matches!(out, Out::Ran(codes::PROPOSAL_APPROVAL_INVALID, 0x0005_0000, _)), "{out:?}");
    assert!(c.last.ru <= TAKE_BACK_CREATED_ASSET_LEAST);
    assert_eq!(c.proposal(&id), was);
}

/// Step 9's bound for W's approval, at principal zero, of a payment
/// proposal of S whose body names a created asset's transfer,
/// `APPROVE_CREATED_ASSET_LEAST`. W's phone alone meets its MONEY rule, so
/// the approval is no phone alone's, and on another asset step 9 counts
/// neither CoSpend nor the test. Admitted at the bound, the handler
/// refuses it, 0x220C naming field 5, charged: no proposal carries another
/// asset. One RU under the bound, 0x1009 naming header field 14, free. The
/// proposal is unchanged.
#[test]
fn approve_of_a_created_asset_s_transfer_bound() {
    let (mut c, _, id, exp, _) = pay_world(3, 25 * ONE);
    let w = c.ms[0].clone();
    c.put_ruled(&phone_pays(&w));
    let created = Action::Transfer(BalanceTransfer {
        asset_id: [0x33; 32],
        amount: ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: ZERO32,
    });
    let x = |max_work| tx(approve(id, exp, created.clone(), ACT_APPROVE), w.w(), &w.p).max_work(max_work);
    let was = c.proposal(&id);
    let t = T0 + 1_000;
    let short = x(APPROVE_CREATED_ASSET_LEAST - 1);
    assert_eq!(c.run(&short, t), Out::Refused(Reject::header(codes::WORK_EXHAUSTED, 14)));
    let out = c.run(&x(APPROVE_CREATED_ASSET_LEAST), t);
    assert!(matches!(out, Out::Ran(codes::PROPOSAL_APPROVAL_INVALID, 0x0005_0000, _)), "{out:?}");
    assert!(c.last.ru <= APPROVE_CREATED_ASSET_LEAST);
    assert_eq!(c.proposal(&id), was);
}

/// Step 9's bound for W's approval, at principal zero, of the created
/// asset's transfer `take_back_of_a_created_asset_s_transfer_bound` takes
/// back, in its world, signed with W's phone P2, not W's own key:
/// 1,125,794 (the draft rules),
/// `APPROVE_CREATED_ASSET_LEAST` and entry 0's Receivable check, 3,700.
/// Under W's default rules, MONEY ALL [P2, B], P2 alone fails 0x0212
/// naming the signature list, free: on a created asset W's class stays
/// MONEY (:24163-24170). Under rules whose MONEY P2 meets alone the
/// approval is admitted at the bound, and the handler refuses it, 0x220C
/// naming field 5, charged: no proposal carries another asset. One RU
/// under the bound, 0x1009 naming header field 14, free. The proposal is
/// unchanged.
#[test]
fn approve_of_a_created_asset_s_transfer_with_a_second_phone_bound() {
    const LEAST: u64 = 1_125_794;
    assert_eq!(LEAST, APPROVE_CREATED_ASSET_LEAST + 3_700);
    let (first, p2) = (member(0), second_phone());
    assert_ne!(p2.address(), first.w(), "not W's own key");
    let z = Wallet::from_seed(b"rv17 member approvals plain Z");
    let world = |w: Ruled| {
        let ruled = [w, member(1).ruled(), member(2).ruled()];
        let mut c = Chain::build(rv17(), &ruled, std::slice::from_ref(&z), |ws| s_policy(ws, 2));
        bind_x(&mut c, &z.address());
        let exp = T0 + 10 * DAY_MS;
        let zk = Key::Eth(z.clone());
        let id = pid(&c.ok(&tx(create(S, exp, pay(&c.rules, 25 * ONE)), z.address(), &zk).principal(X), T0));
        (c, id, exp)
    };
    let created = Action::Transfer(BalanceTransfer {
        asset_id: [0x33; 32],
        amount: ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: ZERO32,
    });
    let x = |id, exp, max_work| tx(approve(id, exp, created.clone(), ACT_APPROVE), first.w(), &p2).max_work(max_work);
    let t = T0 + 1_000;
    let (mut c, id, exp) = world(w_with_phone(&p2));
    assert_eq!(c.run(&x(id, exp, WORK), t), Out::Refused(siglist()), "MONEY ALL [P2, B]");
    let mk = |k: &Key| PolicyMember { kind: MEMBER_WALLET, id: address_word(&k.address()) };
    let pol = WalletPolicy::from_rules(
        vec![mk(&p2), mk(&first.b)],
        vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(0), m(1), all(&[0, 1])])],
        100 * ONE,
        7,
    );
    let (mut c, id, exp) = world(Ruled { w: first.w(), pol, keys: vec![p2.clone(), first.b.clone()] });
    let was = c.proposal(&id);
    assert_eq!(c.run(&x(id, exp, LEAST - 1), t), Out::Refused(Reject::header(codes::WORK_EXHAUSTED, 14)));
    let out = c.run(&x(id, exp, LEAST), t);
    assert!(matches!(out, Out::Ran(codes::PROPOSAL_APPROVAL_INVALID, 0x0005_0000, _)), "{out:?}");
    assert!(c.last.ru <= LEAST);
    assert_eq!(c.proposal(&id), was);
}

/// Step 9's bound for W's tipped approval, at principal zero, of S's
/// payment of the currency, signed with W's MONEY keys: its phone P as
/// entry 0, W's own key, and its recovery code B through role 2,
/// 1,279,842. That is the same approval by W's phone meeting MONEY alone,
/// 1,126,242 (`APPROVE_CREATED_ASSET_LEAST` with the currency's CoSpend
/// read and the test, 3,700 and 448); B's `sigWork` and a co-signer's
/// reads, 135,000 and 7,400 (the draft rules in
/// draft A); and W's tip under MONEY, its MoneySpend read, 3,700, and
/// its 150 bytes, 7,500 at 50, in step 9's bound too (:24279-24284), since
/// W's rules have an EVERYDAY rule and the tip's charge falls on W. The
/// reference prints it as the second figure of `approve17_shape("payment",
/// groups=(), entry0_own=True, w_cosigners=(SIG56,), tip=True)`,
/// proposals.py there. Untipped, the bound is 11,200 less. Each is
/// admitted at its bound and executes, W's bit set; one RU under, 0x1009
/// naming header field 14, free. W's phone alone meets W's EVERYDAY rule
/// and not its MONEY rule, so it carries no tip: 0x0213 naming header
/// field 15, free, nothing counted (:26850-26851); untipped it approves,
/// its CoSpend counting the amount.
#[test]
fn tipped_approval_with_money_keys_bound() {
    const LEAST: u64 = 1_279_842;
    const TIP: u64 = 3_700 + 150 * 50;
    assert_eq!(LEAST, APPROVE_CREATED_ASSET_LEAST + 3_700 + 448 + 135_000 + 7_400 + TIP);
    let t = T0 + 1_000;
    for (tip, least) in [(1, LEAST), (0, LEAST - TIP)] {
        let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
        let w = c.ms[0].clone();
        let x = |max_work| {
            tx(approve(id, exp, action.clone(), ACT_APPROVE), w.w(), &w.p).co(&w.b).tip(tip).max_work(max_work)
        };
        let short = c.run(&x(least - 1), t);
        assert_eq!(short, Out::Refused(Reject::header(codes::WORK_EXHAUSTED, 14)), "tip {tip}");
        c.ok(&x(least), t);
        assert!(c.last.ru <= least);
        assert_eq!(c.proposal(&id).member_bits, 0b001);
    }
    let (mut c, _, id, exp, action) = pay_world(3, 25 * ONE);
    let w = c.ms[0].clone();
    let phone = tx(approve(id, exp, action, ACT_APPROVE), w.w(), &w.p);
    assert_eq!(c.run(&phone.clone().tip(1), t), Out::Refused(Reject::header(codes::TIP_NEEDS_MONEY, 15)));
    assert_eq!(c.co_spend(&w.w()), 0);
    c.ok(&phone, t);
    assert_eq!(c.co_spend(&w.w()), 25 * ONE, "untipped, the phone alone counts");
}

/// The worst member approval's world: S of sixteen default members, W
/// (member 0) alone bound, to X, which creates a payment of one coin;
/// then every member's record at 4,020 bytes. The chain, its members, the
/// proposal and the approval at `maxWork`: member 0's phone as entry 0, W's
/// own key, and each other member's phone as a group, sixteen entries, all
/// phone-alone.
fn role8_worst_world() -> (Chain, Vec<Member>, impl Fn(u64) -> Tx) {
    let mut c = Chain::new(rv17(), (0..16).map(member).collect(), &[], 2);
    let ms = c.ms.clone();
    bind_x(&mut c, &ms[0].w());
    let action = pay(&c.rules, ONE);
    let exp = T0 + 10 * DAY_MS;
    let id = pid(&c.ok(&tx(create(S, exp, action.clone()), ms[0].w(), &ms[0].p).co(&ms[0].b).principal(X), T0));
    for x in &ms {
        spoil(&mut c, &x.w(), |b| decodes_at(b, 4_020));
    }
    let (w, groups) = (ms[0].clone(), ms[1..].to_vec());
    let x = move |max_work| {
        let mut x = tx(approve(id, exp, action.clone(), ACT_APPROVE), w.w(), &w.p).max_work(max_work);
        for g in &groups {
            x = x.group(g, &[&g.p]);
        }
        x
    };
    (c, ms, x)
}

/// The proposal's id that `role8_worst_world`'s approval names.
fn approved_id(x: &Tx) -> B32 {
    match &x.op {
        Op::ProposalApprove3(o) => o.proposal_id,
        _ => panic!("an approval"),
    }
}

/// The worst member approval (`role8_worst_world`). Step 9's bound is
/// exactly `ROLE8_LEAST`, each role-8 entry at its Receivable check and
/// the test once at 448 (the draft rules),
/// refused one RU under it, 0x1009 naming header field 14, free; within
/// `maxTxWork` the bound on its work, `ROLE8_WORST`. Run at that bound:
/// every bit set, every entry flagged, each CoSpend counting the amount,
/// the work used exactly `ROLE8_WORLD_RU`, within `ROLE8_WORST`. A
/// seventeenth entry fails at decoding, 0x010F naming the list.
#[test]
fn role8_worst_at_fifteen_groups() {
    let (mut c, ms, x) = role8_worst_world();
    let id = approved_id(&x(WORK));
    let t = T0 + 1_000;
    let (bytes, _) = c.bytes(&x(WORK), t);
    let adm = chain_tx::envelope::admit(&bytes, &c.rules).unwrap();
    assert_eq!(adm.tx.signatures.len(), 16);
    let rows = bound_rows(&c, &adm);
    assert_eq!(rows, (30_700 + 16_800 + 226 + 48_264) + 16 * 135_000 + 236 * 50);
    let Op::ProposalApprove3(o) = &adm.op else { panic!("an approval") };
    let role8: Vec<([u8; 20], [u8; 20])> = ms[1..].iter().map(|g| (g.w(), g.p.address())).collect();
    let groups = mg::bound(o, &role8, &c.rules, true);
    assert_eq!(groups, 15 * (48_240 + 16_800) + 15 * 3_700 + 16 * 3_700 + 448);
    assert_eq!(mg::held_keys_worst(15, c.rules.prices()), 159_404);
    let class_read = wallet::class_reads(&c.s, &c.rules, &adm.op, &ms[0].w(), t).unwrap() * 3_700;
    let least = rows + mg::held_keys_worst(15, c.rules.prices()) + groups + WALLET_POLICY_READ_MAX + class_read;
    assert_eq!(least, ROLE8_LEAST);
    assert!(ROLE8_WORST <= c.rules.max_tx_work, "the bound on the work, {ROLE8_WORST}, within maxTxWork");
    assert_eq!(c.run(&x(least - 1), t), Out::Refused(Reject::header(codes::WORK_EXHAUSTED, 14)));
    c.ok(&x(ROLE8_WORST), t);
    let p = c.proposal(&id);
    assert_eq!(p.member_bits, 0xffff);
    assert_eq!(p.marks.len(), 16);
    assert!(p.marks.iter().all(|m| m.member & PHONE_ALONE_FLAG != 0), "every entry flagged");
    for g in &ms {
        assert_eq!(c.co_spend(&g.w()), ONE);
    }
    assert_eq!(c.last.op_work, ROLE8_WORLD_OP_WORK);
    assert_eq!(c.last.ru, ROLE8_WORLD_RU);
    // A seventeenth entry: the sixteenth again.
    let mut st = SignedTx::decode(&bytes).unwrap();
    st.signatures.push(st.signatures[15].clone());
    let seventeen = st.encode().unwrap();
    assert_eq!(chain_tx::envelope::admit(&seventeen, &c.rules).err(), Some(list(0)));
}

/// The same world as `role8_worst_at_fifteen_groups`, its approval at one
/// RU less than the work it uses, `ROLE8_WORLD_RU - 1`, above step 9's
/// bound: admitted, and the meter runs out ("Running out", 5.4,
/// the draft rules). 0x1009 with no detail,
/// `maxWork` charged in full, and the handler's writes undone: no bit, no
/// marks entry, no ApprovalKeys and no CoSpend changed.
#[test]
fn role8_worst_one_ru_short_runs_out() {
    let (mut c, ms, x) = role8_worst_world();
    let id = approved_id(&x(WORK));
    let t = T0 + 1_000;
    let short = ROLE8_WORLD_RU - 1;
    assert!(ROLE8_LEAST <= short, "admitted: step 9's bound {ROLE8_LEAST} within {short}");
    let before = c.proposal(&id);
    let held: Vec<Vec<[u8; 20]>> = (0..16).map(|j| c.held(&id, j)).collect();
    let spent: Vec<u128> = ms.iter().map(|g| c.co_spend(&g.w())).collect();
    assert!(matches!(c.run(&x(short), t), Out::Ran(codes::WORK_EXHAUSTED, 0, _)));
    assert_eq!(c.last.ru, short, "maxWork charged in full");
    let after = c.proposal(&id);
    assert_eq!((after.member_bits, marks(&after)), (before.member_bits, marks(&before)));
    assert_eq!((0..16).map(|j| c.held(&id, j)).collect::<Vec<_>>(), held);
    assert_eq!(ms.iter().map(|g| c.co_spend(&g.w())).collect::<Vec<_>>(), spent);
}

/// No time or weight node: direct mode reads them false (the draft rules, lines 1595-1597, :27219-27221).
fn s_direct(ws: &[[u8; 20]]) -> Policy {
    let n = ws.len() as u8;
    let members = ws.iter().map(|w| PolicyMember { kind: MEMBER_WALLET, id: address_word(w) }).collect();
    let rule: Vec<PolicyNode> = (0..n).map(m).chain(std::iter::once(at_least(n, 2))).collect();
    Policy::from_rules(members, vec![(class::MONEY, rule.clone()), (class::POLICY, rule)])
}
