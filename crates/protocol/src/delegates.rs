//! A contract wallet's delegate for a cycle, as the 6529 chain states it
//! (P53 §5.2; proposed with P61 rule version 19, "A contract wallet's
//! delegate").
//!
//! A contract wallet has no key. On the 6529 chain it appoints a delegate,
//! and the delegate signs the wallet's grant as a Grant of schemaVersion 2
//! ([`crate::messages::DelegateGrant`]). Such a grant is valid for cycle N
//! only when its signer is the wallet's delegate, and the term it names
//! the record's, in one state of the chain: the one after the block that
//! `MembershipDay[N]` names. The node reads what that block left, never the
//! chain's latest state, since the chain can write the record again in day
//! N's first blocks.
//!
//! [`DelegateView`] is the chain's side of that test: for an account, the
//! record `WalletDelegate[account]` (its delegate and `seq`), whether that
//! delegate's own Receivable has APPROVAL_SIGNER, and the three settings
//! the test reads (the rule version, `ethInputFrozen` and whether
//! `approvalsContract` is set), as they stood in one state. A node that
//! holds no such state for N, and cannot check one against a proof, counts
//! no delegate's grant for N (P53 §5.2, §6.6). [`NoChain`] is that node:
//! nothing is a delegate, so every Grant of schemaVersion 2 is ignored,
//! which is P53's rule for a network that carries no chain.
//!
//! [`delegate_test`] makes the test on one state's facts, and
//! [`NotDelegate`] says which part failed.

use keys::Address;
use std::fmt;

/// `WalletDelegate[account]`: the wallet's delegate and the number of its
/// term.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DelegateRecord {
    /// The delegate's address; zero once the wallet ended the delegation
    /// or the delegate renounced.
    pub delegate: Address,
    /// The record's `seq`: every write of the record raises it by one, and
    /// so ends one term and starts the next.
    pub seq: u64,
}

/// What the delegate test reads of one state of the 6529 chain, for one
/// account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DelegateFacts {
    /// The rule version the state's rule set runs.
    pub rule_version: u32,
    /// `ethInputFrozen` is not 0.
    pub eth_input_frozen: bool,
    /// `approvalsContract` is not the zero address.
    pub approvals_contract_set: bool,
    /// `WalletDelegate[account]`, when the state holds one.
    pub record: Option<DelegateRecord>,
    /// The record's delegate's own Receivable has APPROVAL_SIGNER: it
    /// signs by approval, so it has no key to sign a grant with.
    pub delegate_signs_by_approval: bool,
}

/// The state of the 6529 chain a delegate test reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ChainState {
    /// For cycle N, the state after the block that `MembershipDay[N]`
    /// names: the chain's last block before `t_N`.
    Cycle(u32),
    /// The latest final state of the chain the node holds. Gossip reads it
    /// beside the cycles whose window is open (P53 §7.3); resolution never
    /// does.
    LatestFinal,
}

/// The chain's side of the delegate test, "the delegate view for day N".
pub trait DelegateView {
    /// What the test reads of `at` for `account`; `None` when the node holds
    /// no such state, which is when no account has a delegate there.
    fn facts(&self, at: ChainState, account: &Address) -> Option<DelegateFacts>;
}

/// A node that carries no 6529 chain: no account has a delegate for any
/// cycle.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoChain;

impl DelegateView for NoChain {
    fn facts(&self, _at: ChainState, _account: &Address) -> Option<DelegateFacts> {
        None
    }
}

/// The first rule version that runs wallet delegates (P61 rule version
/// 19). In a state that runs an earlier one, no account has a delegate.
pub const DELEGATE_RULE_VERSION: u32 = 19;

/// Why a signer is not an account's delegate in a state, or the term a
/// grant names not the record's (P53 §5.2). The first failing part, in the
/// order [`delegate_test`] makes them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotDelegate {
    /// The node holds no such state, so no account has a delegate there.
    NoState,
    /// The state's rule set runs this rule version, before 19.
    RuleVersion(u32),
    /// The chain's Ethereum input is frozen.
    InputFrozen,
    /// `approvalsContract` is zero.
    NoApprovalsContract,
    /// The state holds no record for the account, or its delegate is the
    /// zero address: the wallet ended the delegation, or the delegate
    /// renounced.
    NoDelegate,
    /// The signer is not the record's delegate.
    OtherSigner,
    /// The delegate's own Receivable has APPROVAL_SIGNER.
    SignsByApproval,
    /// The grant names another term than the record's `seq`, which is this.
    OtherTerm(u64),
}

impl fmt::Display for NotDelegate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NotDelegate::NoState => f.write_str("no state of the 6529 chain for the cycle"),
            NotDelegate::RuleVersion(v) => write!(f, "the chain runs rule version {v}, before delegates"),
            NotDelegate::InputFrozen => f.write_str("the chain's Ethereum input is frozen"),
            NotDelegate::NoApprovalsContract => f.write_str("approvalsContract is zero"),
            NotDelegate::NoDelegate => f.write_str("the account has no delegate"),
            NotDelegate::OtherSigner => f.write_str("the signer is not the account's delegate"),
            NotDelegate::SignsByApproval => f.write_str("the delegate signs by approval"),
            NotDelegate::OtherTerm(seq) => write!(f, "the grant names another term than the record's seq {seq}"),
        }
    }
}

impl std::error::Error for NotDelegate {}

/// P53 §5.2's delegate test in one state: `signer` is the account's
/// delegate there, and `delegate_seq` the record's `seq`. It passes when
/// all of these hold in `facts`:
/// - the rule set runs rule version 19 or later;
/// - `ethInputFrozen` is 0, and `approvalsContract` is not zero;
/// - the record's delegate is not the zero address, and is `signer`;
/// - the delegate's own Receivable has no APPROVAL_SIGNER;
/// - `delegate_seq` is the record's `seq`.
///
/// With no state (`None`), no account has a delegate.
///
/// The chain admits a delegate's grant by the same tests, but the two
/// differ in three things, on purpose (P53 §5.2, "The chain's rule for the
/// signer is the same"). Keep them; they are not bugs:
/// - on the chain, the keys an applied item named stay named when the
///   delegate changes; here the grant stops counting at the next cycle;
/// - the chain ranks an item against the `authVersion` that last applied
///   for the account; here only grants valid for the cycle are ranked
///   ([`crate::grants`]);
/// - from rule version 19 the chain takes no item whose `authVersion` is
///   more than 2^32 above the one it holds; here there is no such top.
pub fn delegate_test(facts: Option<DelegateFacts>, signer: &Address, delegate_seq: u64) -> Result<(), NotDelegate> {
    let f = facts.ok_or(NotDelegate::NoState)?;
    if f.rule_version < DELEGATE_RULE_VERSION {
        return Err(NotDelegate::RuleVersion(f.rule_version));
    }
    if f.eth_input_frozen {
        return Err(NotDelegate::InputFrozen);
    }
    if !f.approvals_contract_set {
        return Err(NotDelegate::NoApprovalsContract);
    }
    let record = match f.record {
        Some(r) if r.delegate != Address([0; 20]) => r,
        _ => return Err(NotDelegate::NoDelegate),
    };
    if record.delegate != *signer {
        return Err(NotDelegate::OtherSigner);
    }
    if f.delegate_signs_by_approval {
        return Err(NotDelegate::SignsByApproval);
    }
    if delegate_seq != record.seq {
        return Err(NotDelegate::OtherTerm(record.seq));
    }
    Ok(())
}

/// The delegate test for `account` in each of `states` in turn: the first
/// state it passes in, or, when it passes in none, why it fails in the
/// first ([`NotDelegate::NoState`] for no state at all).
pub fn delegate_test_in(
    view: &dyn DelegateView,
    states: &[ChainState],
    account: &Address,
    signer: &Address,
    delegate_seq: u64,
) -> Result<ChainState, NotDelegate> {
    let mut first = None;
    for at in states {
        match delegate_test(view.facts(*at, account), signer, delegate_seq) {
            Ok(()) => return Ok(*at),
            Err(e) => first = first.or(Some(e)),
        }
    }
    Err(first.unwrap_or(NotDelegate::NoState))
}
