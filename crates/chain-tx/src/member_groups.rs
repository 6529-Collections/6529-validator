//! Rule version 17's member approvals (P61 "Shared account rule changes by
//! proposal, and member approvals: rule version 15", its "From rule version
//! 17" part, as of the reference): role-8 groups on a member approval,
//! and a phone alone approving a payment. Both open with co-signing
//! (`Rules::wallet_cosign_open`, P61 "Co-signing through a wallet's own
//! rules: rule version 17"), so no flag of their own.
//!
//! - **Groups.** At principal zero a PROPOSAL_APPROVE at opVersion 3 may
//!   carry WALLET_COSIGNER entries (role 8) after entry 0's keys (`open`):
//!   the entries naming one wallet are its group. Step 5 takes them on an
//!   APPROVE alone (`check_act`). Step 8 is co-signing's: each key over its
//!   wallet's message, a key once in the whole list, (wallet, key address)
//!   strictly ascending. Step 9 (chain-exec's `handlers::proposal_actions`)
//!   holds each entry to a member of S's policy in force other than W, whose
//!   record it can read, with a wallet policy, the key a WALLET key of it
//!   (`wallet_key`); then each group to its wallet's rule for the
//!   approval's class by the minimal-set rule (`group_rule`); then rules 2
//!   and 3 for each approving member, and the phone-alone conditions. A
//!   group approves as if its wallet had sent its own approval: bit, mark,
//!   ApprovalKeys and, on a payment, the weight pair. At a principal, role
//!   8 keeps co-signing's meaning (`cosign::role8_open`).
//! - **A phone alone.** A member approval of a payment of the currency
//!   whose signers meet the wallet's EVERYDAY rule and not its MONEY rule,
//!   by the minimal-set rule (`phone_alone`), is admitted only while the
//!   wallet isn't locked, S's MONEY rule always needs two members
//!   (`always_two`), and the amount fits the wallet's CoSpend
//!   (`cosign::co_spend`, at the wallet's own `dailyLimit`); else 0x0212
//!   naming the signature list. Its `marks` entry carries
//!   `PHONE_ALONE_FLAG` and CoSpend counts the amount. A WITHDRAW of a
//!   payment pair whose signers meet EVERYDAY takes the first three
//!   conditions alone (`phone_withdraw`): CoSpend is neither checked nor
//!   counted, and it writes the take-back entry as any WITHDRAW does.
//! - **Prices** (5.4, the section's table): each group its wallet's
//!   record, each of its keys its Receivable check at the read price (a
//!   role-8 entry's price everywhere), and for a payment the pair's reads;
//!   one key, one member at most `held_keys_worst`; a phone-alone member
//!   CoSpend's read and its write; condition 3's test, 14 RU an evaluation
//!   made, at most 448 (`bound`).

use crate::codes::{self, Reject};
use crate::cosign;
use crate::envelope::SignedTx;
use crate::hash::{B32, ZERO32};
use crate::header::{TxHeader, ROLE_WALLET_COSIGNER};
use crate::ops::code;
use crate::passkeys::{KEY_TYPE_P256, KEY_TYPE_WEBAUTHN};
use crate::proposal_actions::{self as pa, Action, ProposalApprove3};
use crate::rules::Rules;
use crate::schema::Value;
use crate::shared::{self, class, Policy, MEMBER_WALLET};
use crate::wallet_rules::WalletPolicy;
use crate::work::Prices;

/// PROPOSAL_APPROVE's opVersion that takes groups.
pub const APPROVE_VERSION: u16 = pa::APPROVE_VERSION;

/// Whether role 8 is open on a transaction as groups (step 5): a
/// PROPOSAL_APPROVE at opVersion 3 at principal zero, entry 0 a wallet
/// signer (keyType 1, 5 or 6, no session key), under a rule set that opens
/// co-signing.
pub fn open(op_type: u16, op_version: u16, h: &TxHeader, rules: &Rules) -> bool {
    rules.wallet_cosign_open()
        && op_type == code::PROPOSAL_APPROVE
        && op_version == APPROVE_VERSION
        && h.principal == ZERO32
        && !h.is_session_key()
        && matches!(h.key_type, 1 | KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN)
}

/// Step 5's last rule for groups (`open`): they ride on an APPROVE alone.
/// With a role-8 entry, an act other than 1 fails 0x010F naming the first
/// role-8 entry, before step 6 reads the act (0x010D, field 7). The act is
/// the body's field 7, as step 1 decoded it: the body is the struct of the
/// variant form's seven fields (`SignedTx::decode_admitted`,
/// `Registry::decode_body`), read as `Op::from_value` reads it.
pub fn check_act(tx: &SignedTx) -> Result<(), Reject> {
    let Some(e) = tx.signatures.iter().position(|s| s.role == ROLE_WALLET_COSIGNER) else { return Ok(()) };
    let act = tx.body.as_struct().and_then(|f| f.get(6)).and_then(Value::as_uint);
    match act == Some(u128::from(pa::ACT_APPROVE)) {
        true => Ok(()),
        false => Err(Reject::signatures(codes::SIGNATURE_LIST, cosign::item(e))),
    }
}

/// Whether the approved action is a payment of the currency: the one
/// action a phone alone may approve.
pub fn pays_currency(o: &ProposalApprove3, currency: &B32) -> bool {
    matches!(&o.action, Action::Transfer(t) if t.asset_id == *currency)
}

/// Whether `set`, members of a wallet's policy `pol` that signed, approve
/// as a phone alone (conditions 1 and the pair; the class step): an
/// APPROVE of a payment of the currency, signers meeting the wallet's
/// EVERYDAY rule and not its MONEY rule, each by the minimal-set rule, under
/// a rule set that opens co-signing. The lock (condition 2) is the
/// caller's.
pub fn phone_alone(pol: &WalletPolicy, set: u16, o: &ProposalApprove3, rules: &Rules) -> bool {
    rules.wallet_cosign_open()
        && o.act == pa::ACT_APPROVE
        && pays_currency(o, &rules.currency_asset)
        && !pol.meets_minimal(class::MONEY, set)
        && pol.meets_minimal(class::EVERYDAY, set)
}

/// Whether W's signers take back W's approval of a payment pair as a phone
/// alone: a WITHDRAW of the transfer pair, signers meeting EVERYDAY and
/// not MONEY by the minimal-set rule, under a rule set that opens
/// co-signing. Conditions 2 and 3 hold it as they hold `phone_alone`;
/// CoSpend is neither checked nor counted.
pub fn phone_withdraw(pol: &WalletPolicy, set: u16, o: &ProposalApprove3, rules: &Rules) -> bool {
    rules.wallet_cosign_open()
        && o.act == pa::ACT_WITHDRAW
        && o.action.pair() == pa::PAIR_TRANSFER
        && !pol.meets_minimal(class::MONEY, set)
        && pol.meets_minimal(class::EVERYDAY, set)
}

/// Condition 3: S's MONEY rule always needs two members, rule version 17's
/// test with its time and weight nodes taken as true: no member alone
/// meets it, in `settled`, the policy in force, and, while a change waits,
/// in `pending` too, so a waiting easing ends a phone alone's approvals at
/// once (condition 3, lines 25245-25254).
/// Co-signing's own test reads those nodes false (lines 28881-28889 and
/// 28894-28897 there); this one, for member approvals, takes them as true.
/// Each member alone in turn, never the empty set: a rule's nodes only add
/// members, so were the empty set to meet it, every member alone would
/// too, and a policy has a member (1.9). A policy with no MONEY rule never
/// needs two, so no phone alone approves for it. With the evaluations
/// made, each 14 RU at the subset rate, as co-signing prices them: the
/// policy in force first, stopping at the first member that meets a rule,
/// so at most 16 a rule and 32 in all.
pub fn always_two(settled: &Policy, pending: Option<&Policy>) -> (bool, u32) {
    let mut made = 0u32;
    for s in std::iter::once(settled).chain(pending) {
        let Some(rule) = s.rule(class::MONEY) else { return (false, made) };
        let weights = (0..rule.nodes.len()).map(|i| (i, true)).collect();
        let ctx = shared::Context { now_ms: u64::MAX, queued_ms: 1, weights };
        for i in 0..s.members.len().min(16) {
            made += 1;
            if shared::evaluate_except_delay(rule.nodes, 1 << i, Some(&ctx)) {
                return (false, made);
            }
        }
    }
    (true, made)
}

/// Condition 3's test at its most in step 9's bound (the draft rules, line 27369,
/// :27390-27392): 448, the co-signing test's
/// figure at the subset rate, 14 RU an evaluation.
pub fn test_most(rules: &Rules) -> u64 {
    cosign::EVALUATIONS_MOST.saturating_mul(rules.prices().subset())
}

/// Item (iv) for a role-8 entry: its key a WALLET member of the named
/// wallet's settled policy, else 0x0205 naming the entry. A HELPER signs no
/// approval (`wallet_rules::HELPER_OPS`).
pub fn wallet_key(pol: &WalletPolicy, key: &[u8; 20]) -> bool {
    pol.member(key).is_some_and(|(i, kind)| i < 16 && kind == MEMBER_WALLET)
}

/// role8Rule for one group: its keys `keys` (each a WALLET member of the
/// wallet's settled policy `pol`, `wallet_key`) against the wallet's rule
/// for the approval's class `c` (`proposal_actions::approval_class`), by
/// the minimal-set rule, as W's own approval is held (1.29's
/// `Path::Approve`). `Some(false)` when the rule is met,
/// `Some(true)` when the group approves as a phone alone (`phone_alone`,
/// the wallet not `locked`), `None` otherwise: 0x0212 naming the signature
/// list. A key the rule doesn't need makes the set non-minimal, `None`.
pub fn group_rule(
    pol: &WalletPolicy,
    locked: bool,
    c: u8,
    keys: &[[u8; 20]],
    o: &ProposalApprove3,
    rules: &Rules,
) -> Option<bool> {
    let set = pol.set_of(keys);
    if c != class::EVERYDAY && crate::envelope::member_minimal(pol, c, set, locked) {
        return Some(false);
    }
    (c == class::MONEY && phone_alone(pol, set, o, rules) && !locked).then_some(true)
}

/// The distinct wallets of a member approval's role-8 entries, `role8`
/// as step 8 verified them (wallet, key address), in list order: its
/// groups. Step 8 has put the pairs in ascending order.
pub fn group_wallets(role8: &[cosign::WalletKey]) -> Vec<[u8; 20]> {
    let mut out: Vec<[u8; 20]> = Vec::new();
    for (w, _) in role8 {
        if !out.contains(w) {
            out.push(*w);
        }
    }
    out
}

// ---------------------------------------------------------------- prices

/// A group's payment reads at the rule set's prices `p`: the weight pair's
/// binding, leaf and two Approval checks for its wallet, each a read, and
/// 2,000 of compute, as 1.12's entry has them, the APPROVE row's entry
/// less the recovery: 16,800 at the read price of 3,700
/// (the draft rules).
pub const fn group_payment_reads(p: &Prices) -> u64 {
    4 * p.read() + 2_000
}

/// One key, one member at its worst with `groups` groups (5.4), at most
/// 15, at the rule set's prices `p`: role-8 entries count toward 1.1's 16
/// entries, entry 0 among them. With no group,
/// `proposal_actions::HELD_KEYS_WORST`: the Proposal, S's policy, the 15
/// other members' ApprovalKeys and records. With groups each approving
/// member is checked against every other member's stored keys, W's among
/// them, so each of S's 16 members' ApprovalKeys may be read, and the
/// record of each member no group's read has priced, a member W's own
/// read at step 8 hasn't either when W is not a member: at the read price
/// of 3,700, 3,700 + 48,264 + 16 x 3,700 + (16 - groups) x 48,240.
pub const fn held_keys_worst(groups: usize, p: &Prices) -> u64 {
    if groups == 0 {
        return pa::HELD_KEYS_WORST;
    }
    let g = if groups > 15 { 15 } else { groups as u64 };
    let read = p.read();
    read + crate::work::POLICY_READ_MAX + 16 * read + (16 - g) * pa::MARK_CHECK_MAX
}

/// The held-key term's bound over every number of groups at `p`, met at
/// one group: the most rules 2 and 3 can read for any member approval. Not
/// the worst approval, which each group raises by far more than it saves
/// here, so it peaks at 15 groups.
pub const fn held_keys_term_max(p: &Prices) -> u64 {
    held_keys_worst(1, p)
}

/// Extra work for the Rule 17 parts of a member approval in step 9
/// (section 5.4). The bound already includes `held_keys_worst`.
/// - for each group (`role8`, its entries at principal zero, none at a
///   principal) its wallet's record, 48,240, and for a payment its pair's
///   reads;
/// - for each of its keys the Receivable check, 3,700, a role-8 entry's
///   price wherever it signs (`sigWork` is `work::signatures_work`'s;
///   :23982-23987, :26811-26812, :26875-26880, :27169, :27358-27364,
///   :27389);
/// - for an APPROVE of a payment of the currency, each member that may
///   approve as a phone alone (W with a wallet record, and each group) its
///   CoSpend read, whoever turns out to be phone-alone ("at its most",
///   :27390-27394); and on W's WITHDRAW of a payment pair W's CoSpend read,
///   as on every payment approval, though the phone's WITHDRAW neither
///   checks nor counts CoSpend (the draft rules in
///   draft A);
/// - condition 3's test once at its most, 448 (`test_most`, :27369,
///   :27390-27392), wherever step 9 may run it: on that payment for any of
///   those members, and on W's WITHDRAW of a payment pair, whose phone path
///   runs it too (`phone_withdraw`).
///
/// CoSpend's write is state, metered as the handler writes it. 0 where
/// groups and the phone are closed.
pub fn bound(o: &ProposalApprove3, role8: &[cosign::WalletKey], rules: &Rules, w_has_record: bool) -> u64 {
    if !rules.wallet_cosign_open() {
        return 0;
    }
    let p = rules.prices();
    let groups = group_wallets(role8).len() as u64;
    let keys = role8.len() as u64;
    let pay = matches!(o.action, Action::Transfer(_)) && o.act == pa::ACT_APPROVE;
    let per_group = crate::wallet_rules::WALLET_POLICY_READ_MAX + if pay { group_payment_reads(p) } else { 0 };
    let phones = match pays_currency(o, &rules.currency_asset) && o.act == pa::ACT_APPROVE {
        true => groups + u64::from(w_has_record),
        false => 0,
    };
    let takes_back = w_has_record && o.act == pa::ACT_WITHDRAW && o.action.pair() == pa::PAIR_TRANSFER;
    let back_read = if takes_back { p.read() } else { 0 };
    let test = if phones > 0 || takes_back { test_most(rules) } else { 0 };
    groups
        .saturating_mul(per_group)
        .saturating_add(keys.saturating_mul(p.read()))
        .saturating_add(phones.saturating_mul(p.read()))
        .saturating_add(back_read)
        .saturating_add(test)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::{node, PolicyNode};

    fn member(i: u8) -> PolicyNode {
        PolicyNode { class: class::MONEY, op: node::MEMBER, inputs: vec![], arg: vec![i] }
    }

    fn policy(nodes: Vec<PolicyNode>) -> Policy {
        let members = (0..3u8).map(|i| shared::PolicyMember { kind: MEMBER_WALLET, id: [i + 1; 32] }).collect();
        Policy { version: 1, members, nodes }
    }

    fn all_of(inputs: Vec<u8>) -> PolicyNode {
        PolicyNode { class: class::MONEY, op: node::ALL, inputs, arg: vec![] }
    }

    fn delay() -> PolicyNode {
        PolicyNode { class: class::MONEY, op: node::DELAY, inputs: vec![], arg: vec![0; 4] }
    }

    /// Each with the evaluations made, over three members: each member
    /// alone up to the first that meets the rule, never the empty set.
    #[test]
    fn two_members_with_time_and_weight_taken_as_true() {
        let two = || policy(vec![member(0), member(1), all_of(vec![0, 1])]);
        assert_eq!(always_two(&two(), None), (true, 3));
        // A delay beside one member: taken as true, member 0 alone meets it.
        assert_eq!(always_two(&policy(vec![member(0), delay(), all_of(vec![0, 1])]), None), (false, 1));
        // ANY [ALL [0, 1], a TDH weight node]: the weight taken as true, so
        // member 0 alone meets it.
        let tdh = PolicyNode { class: class::MONEY, op: node::TDH_SUM, inputs: vec![], arg: vec![0; 18] };
        let any = PolicyNode { class: class::MONEY, op: node::ANY, inputs: vec![2, 3], arg: vec![] };
        assert_eq!(always_two(&policy(vec![member(0), member(1), all_of(vec![0, 1]), tdh, any]), None), (false, 1));
        // One member alone, the third: every member tried; no MONEY rule at
        // all, none.
        assert_eq!(always_two(&policy(vec![member(2)]), None), (false, 3));
        assert_eq!(always_two(&policy(vec![]), None), (false, 0));
        // A rule the empty set would meet, a delay alone taken as true:
        // member 0 alone meets it too, at the first evaluation.
        assert_eq!(always_two(&policy(vec![delay()]), None), (false, 1));
    }

    /// A change waiting in S's record counts too: after the policy in
    /// force, its MONEY rule on each member alone, stopping at the first
    /// that meets it, so a waiting easing ends the phone's approvals at
    /// once; at most 16 a rule.
    #[test]
    fn a_pending_policy_needs_two_as_well() {
        let two = || policy(vec![member(0), member(1), all_of(vec![0, 1])]);
        let easing = policy(vec![member(1)]);
        assert_eq!(always_two(&two(), Some(&easing)), (false, 3 + 2), "member 1 alone meets the pending rule");
        assert_eq!(always_two(&two(), Some(&two())), (true, 3 + 3));
        assert_eq!(always_two(&easing, Some(&two())), (false, 2), "the policy in force first, the pending unread");
        assert_eq!(always_two(&two(), Some(&policy(vec![]))), (false, 3), "a pending policy with no MONEY rule");
        let sixteen = |nodes: Vec<PolicyNode>| {
            let members = (0..16u8).map(|i| shared::PolicyMember { kind: MEMBER_WALLET, id: [i + 1; 32] }).collect();
            Policy { version: 1, members, nodes }
        };
        let wide = || sixteen(vec![member(0), member(1), all_of(vec![0, 1])]);
        assert_eq!(always_two(&wide(), Some(&wide())), (true, 32), "the most, 32 evaluations, 448 RU");
    }

    fn rv17() -> Rules {
        let r = Rules::proposal_actions_preview([0x7d; 32]);
        let at = r.version;
        cosign::opened(r, at)
    }

    fn approval(action: Action, act: u8) -> ProposalApprove3 {
        ProposalApprove3 { proposal_id: [1; 32], account: [2; 32], action, expires_at: 0, act }
    }

    fn transfer(asset_id: B32) -> Action {
        Action::Transfer(crate::ops::BalanceTransfer {
            asset_id,
            amount: 1,
            recipient_kind: crate::ops::RECIPIENT_ADDRESS,
            recipient: [0x5e; 32],
            memo: ZERO32,
        })
    }

    /// The bound's rule version 17 terms: a role-8 entry at the read price,
    /// never a co-signer's 7,400; CoSpend for W with a record and each group
    /// on a payment of the currency, whoever turns out phone-alone, and for
    /// W on its WITHDRAW of a payment pair; the test once at 448 wherever
    /// step 9 may run it.
    #[test]
    fn bound_prices_a_role8_entry_at_a_read_and_the_test_once() {
        let r = rv17();
        assert_eq!(test_most(&r), 448);
        let (g1, g2) = ([0x11; 20], [0x12; 20]);
        let role8 = [(g1, [0x21; 20]), (g1, [0x22; 20]), (g2, [0x23; 20])];
        let pay = approval(transfer(r.currency_asset), pa::ACT_APPROVE);
        assert_eq!(bound(&pay, &role8, &r, true), 2 * (48_240 + 16_800) + 3 * 3_700 + 3 * 3_700 + 448);
        assert_eq!(bound(&pay, &role8, &r, false), 2 * (48_240 + 16_800) + 3 * 3_700 + 2 * 3_700 + 448);
        assert_eq!(bound(&pay, &[], &r, true), 3_700 + 448, "W's phone alone");
        assert_eq!(bound(&pay, &[], &r, false), 0, "no member may be phone-alone");
        // Another asset: no phone path, so no CoSpend and no test.
        let other_asset: B32 = [0x33; 32];
        assert_ne!(other_asset, r.currency_asset);
        let other = approval(transfer(other_asset), pa::ACT_APPROVE);
        assert_eq!(bound(&other, &role8, &r, true), 2 * (48_240 + 16_800) + 3 * 3_700);
        // W's WITHDRAW of a payment pair: CoSpend's read and the test, as on
        // every payment approval, though the handler leaves CoSpend as it is.
        let back = approval(transfer(r.currency_asset), pa::ACT_WITHDRAW);
        assert_eq!(bound(&back, &[], &r, true), 3_700 + 448);
        assert_eq!(bound(&back, &[], &r, false), 0);
        // A rule change: the groups and their keys alone.
        let rule = approval(Action::PolicySet(policy(vec![member(0)])), pa::ACT_APPROVE);
        assert_eq!(bound(&rule, &role8, &r, true), 2 * 48_240 + 3 * 3_700);
        // Closed before 17.
        assert_eq!(bound(&pay, &role8, &Rules::proposal_actions_preview([0x7d; 32]), true), 0);
    }

    #[test]
    fn held_keys_at_their_worst_by_groups() {
        let p = rv17().prices();
        assert_eq!(held_keys_worst(0, p), pa::HELD_KEYS_WORST);
        assert_eq!(held_keys_worst(0, p), 831_064);
        assert_eq!(held_keys_worst(1, p), 3_700 + 48_264 + 16 * 3_700 + 15 * 48_240);
        assert_eq!(held_keys_worst(15, p), 3_700 + 48_264 + 16 * 3_700 + 48_240);
        assert_eq!(held_keys_worst(15, p), 159_404);
        assert_eq!(held_keys_worst(16, p), held_keys_worst(15, p));
        assert!((0..=16).all(|g| held_keys_worst(g, p) <= held_keys_term_max(p)), "met at one group");
        assert_eq!(held_keys_term_max(p), 834_764);
    }
}
