//! Shared account rule changes by proposal, and member approvals (P61,
//! "Shared account rule changes by proposal, and member approvals: rule
//! version 15", proposed): what the row puts in a rule version's definition
//! (`open`), its key and entry, the bodies of its three forms and their
//! step-1 and step-6 rules, and its prices.
//!
//! - **Operations.** PROPOSAL_CREATE (0x0108) at opVersion 2, the
//!   catalogue's N3.9 form; PROPOSAL_APPROVE (0x0109) at opVersion 3, a
//!   member's approval signed by its own wallet; and PROPOSAL_EXECUTE
//!   (0x010C) at opVersion 3, which names its pair. PROPOSAL_CREATE at
//!   opVersion 1 retires (0x0107 at step 1). opVersion 2 of APPROVE and
//!   EXECUTE, N3.9's NETWORK forms, stays closed until the row that opens
//!   NETWORK.
//! - **Pairs.** A proposal's action is one of four (opType, opVersion)
//!   pairs, all for shared accounts: a BALANCE_TRANSFER (0x0901, 1), as
//!   N3.9 has it, and the three rule changes, POLICY_SET (0x0105, 1),
//!   RECOVERY_START (0x0106, 1) and POLICY_CANCEL of kind 1 or 2 (0x010B,
//!   1). A pair with no type has no body to decode: step 1 refuses it,
//!   0x010A naming field 3.
//! - **Variant bodies.** CREATE opVersion 2 and APPROVE opVersion 3 carry
//!   the action inline; the pair in their fields 3 and 4 selects the
//!   struct field 5 decodes as, and each pair has its own primary type
//!   (`ProposalCreate2PolicySet`, `ProposalApprove3Transfer` and so on), so
//!   a device shows the action's fields and never a bare hash
//!   (`envelope::SignedTx::primary_type`).
//! - **Gate key.** proposalFormsFromRuleVersion (0x0649, uint32): a
//!   PROPOSAL_APPROVE or PROPOSAL_EXECUTE at opVersion 1 signed for a lower
//!   rule version fails 0x2215 at step 9, free (1.5's exception, as held
//!   transfers have theirs). A rule set that doesn't register it gates
//!   nothing.
//! - **Gate.** The definition's flag (`Definition::proposal_actions`, read
//!   through `Rules::proposal_actions`). Rule set L never runs it, and no
//!   row before `RULE_VERSION` sets it: the row that opens it calls `open`
//!   from its `define`, and takes `KEYS` in its `keys_added` with
//!   `entry_params` as its entry.
//! - **Helpers.** The row counts a shared account's members by rule
//!   version 13's helper rule and copies none of its own (P61 1.36, "A
//!   contact counts for no member wallet",
//!   the draft rules; the section's "Helpers on S's
//!   operations"). Its rule set holds that rule from row 13's
//!   `member_helpers::open` (`Rules::helpers_never_count_for_members`), so
//!   in S's direct operations a member's contact counts for no member
//!   wallet (`envelope::shared_key_members`), and in proposal mode a
//!   contact signs no approval: PROPOSAL_APPROVE is none of a helper's four
//!   operations (`wallet_rules::HELPER_OPS`), 0x0205 at its entry, free.
//!   The tests hold the table to it: a row that opens proposal actions
//!   without the helper rule is a fault.
//! - **Spec.** P61's section as of the reference, the commit whose
//!   reference made `vectors/spec/vectors-proposal-actions.json`
//!   (the fixture manifest), which chain-exec's `tests/rv15_vectors.rs`
//!   replays.

use crate::codes::{self, Reject};
use crate::hash::{B32, ZERO32};
use crate::header::TxHeader;
use crate::ops::{code, BalanceTransfer, Op, PolicyCancel, CANCEL_RECOVERY, CANCEL_WEAKENING};
use crate::params::{key_type, Param};
use crate::rules::Rules;
use crate::schema::{registry, EncodeError, Reader, Ty, Value};
use crate::shared::{class, Policy};
use crate::versions::Definition;

/// The rule version whose row opens proposal actions: a guard the tests
/// hold the table to, not a rule; no rule reads it.
pub const RULE_VERSION: u32 = 15;

/// PROPOSAL_CREATE's opVersion for the pairs (N3.9).
pub const CREATE_VERSION: u16 = 2;
/// PROPOSAL_APPROVE's opVersion of a member approval.
pub const APPROVE_VERSION: u16 = 3;
/// PROPOSAL_EXECUTE's opVersion that names its pair.
pub const EXECUTE_VERSION: u16 = 3;

/// The forms the row opens, in the order `open` adds them.
pub const OPS: [(u16, u16); 3] = [
    (code::PROPOSAL_CREATE, CREATE_VERSION),
    (code::PROPOSAL_APPROVE, APPROVE_VERSION),
    (code::PROPOSAL_EXECUTE, EXECUTE_VERSION),
];

/// The form the row retires: PROPOSAL_CREATE at opVersion 1 (N3.9).
pub const RETIRED: (u16, u16) = (code::PROPOSAL_CREATE, 1);

/// An action's (opType, opVersion).
pub type Pair = (u16, u16);

pub const PAIR_TRANSFER: Pair = (code::BALANCE_TRANSFER, 1);
pub const PAIR_POLICY_SET: Pair = (code::POLICY_SET, 1);
pub const PAIR_RECOVERY_START: Pair = (code::RECOVERY_START, 1);
pub const PAIR_POLICY_CANCEL: Pair = (code::POLICY_CANCEL, 1);

/// The pairs the row lists, all for shared accounts, each with the name
/// part of its types (`ProposalCreate2<X>`, `ProposalApprove3<X>`).
pub const PAIRS: [(Pair, &str); 4] = [
    (PAIR_TRANSFER, "Transfer"),
    (PAIR_POLICY_SET, "PolicySet"),
    (PAIR_RECOVERY_START, "RecoveryStart"),
    (PAIR_POLICY_CANCEL, "PolicyCancel"),
];

/// The three rule changes.
pub const RULE_CHANGE_PAIRS: [Pair; 3] = [PAIR_POLICY_SET, PAIR_RECOVERY_START, PAIR_POLICY_CANCEL];

/// A listed pair's type name part, `None` for a pair the row doesn't list.
pub fn pair_name(pair: Pair) -> Option<&'static str> {
    PAIRS.iter().find(|(p, _)| *p == pair).map(|(_, n)| *n)
}

/// Whether `pair` is one of the three rule changes.
pub fn is_rule_change(pair: Pair) -> bool {
    RULE_CHANGE_PAIRS.contains(&pair)
}

/// The Proposal record's `class` for a listed pair (N3.9, amended): 1 for
/// a payment, 2 for POLICY_SET and POLICY_CANCEL, 3 for RECOVERY_START.
pub fn record_class(pair: Pair) -> Option<u8> {
    match pair {
        PAIR_TRANSFER => Some(class::MONEY),
        PAIR_POLICY_SET | PAIR_POLICY_CANCEL => Some(class::POLICY),
        PAIR_RECOVERY_START => Some(class::RECOVERY),
        _ => None,
    }
}

/// The class of S's rule that must hold at execution (the pairs' table):
/// MONEY for a payment, POLICY for POLICY_SET and POLICY_CANCEL (a shared
/// account's version 1 policy has no STOP class), RECOVERY for
/// RECOVERY_START.
pub fn shared_rule_class(pair: Pair) -> Option<u8> {
    record_class(pair)
}

/// An approval's `act`.
pub const ACT_APPROVE: u8 = 1;
pub const ACT_WITHDRAW: u8 = 2;
pub const ACT_CLOSE: u8 = 3;

/// `marks`' flag bit, the member byte's top bit: rule version 17's
/// phone-alone approval. 0 until that row; member indices are below 16.
pub const PHONE_ALONE_FLAG: u8 = 0x80;

/// `marks`' second flag bit, bit 6 of the member byte (rule version 19, a
/// contract wallet's delegate). It is set in the entry a contract wallet's
/// own approval writes, whose mark is the block its approval was proven
/// at. It is 0 in every other entry, a take-back entry among them, and
/// never set beside `PHONE_ALONE_FLAG`.
pub const BY_APPROVAL_FLAG: u8 = 0x40;

/// A `marks` entry's member index: its member byte without the two flags.
pub fn member_of(member: u8) -> u8 {
    member & !(PHONE_ALONE_FLAG | BY_APPROVAL_FLAG)
}

/// `marks`' CE bound: one entry for each member at most.
pub const MAX_MARKS: u32 = 16;

/// ApprovalKeys' CE bound: entry 0 and its 15 role-2 co-signers.
pub const MAX_APPROVAL_KEYS: u32 = 16;

/// The CE bound of a Proposal's `action` (N3.9).
pub const MAX_RECORD_ACTION_BYTES: u32 = 512;

/// ProposalAction's CE bound: a policy's 2,000 bytes (1.9's limit for
/// version 1) and its CE's length prefixes.
pub const MAX_ACTION_BYTES: u32 = 2_000;

/// proposalFormsFromRuleVersion (0x0649, uint32, [15]): the gate key.
pub use crate::params::PROPOSAL_FORMS_FROM_RULE_VERSION;

/// The keys the row registers: its gate key alone.
pub const KEYS: [u16; 1] = [PROPOSAL_FORMS_FROM_RULE_VERSION];

/// The row's entry params (3.3): proposalFormsFromRuleVersion at the row's
/// own rule version, 15.
pub fn entry_params() -> Vec<Param> {
    entry_params_at(RULE_VERSION)
}

/// The entry params with proposalFormsFromRuleVersion `v`, at its key's CE
/// width. A row that moves to another rule version sets its own.
pub fn entry_params_at(v: u32) -> Vec<Param> {
    let w = key_type(PROPOSAL_FORMS_FROM_RULE_VERSION).map_or(4, |t| t.width());
    let b = u128::from(v).to_be_bytes();
    vec![(PROPOSAL_FORMS_FROM_RULE_VERSION, b[16 - w..].to_vec())]
}

/// 3.2's rules the row brings: on the key, where `has` says the rule set
/// registers it, from 1 to the entry's own rule version, as for
/// heldFromRuleVersion; and where the definition runs the row, `maxTxWork`
/// at least the worst PROPOSAL_EXECUTE at opVersion 3 at the rule set's
/// `stateRuPerByte` (`worst_execute`: 3,889,776 + 4,356 x stateRuPerByte
/// at rule version 6's prices).
pub fn key_faults(r: &Rules, has: &dyn Fn(u16) -> bool) -> Vec<&'static str> {
    let mut bad = Vec::new();
    if r.proposal_actions() && r.max_tx_work < worst_execute(r) {
        bad.push("maxTxWork at least the worst PROPOSAL_EXECUTE opVersion 3 at stateRuPerByte (proposal actions)");
    }
    if has(PROPOSAL_FORMS_FROM_RULE_VERSION) && r.proposal_forms_from_rule_version == 0 {
        bad.push("proposalFormsFromRuleVersion from 1 to 2^32 - 1 (proposal actions)");
    }
    if has(PROPOSAL_FORMS_FROM_RULE_VERSION) && r.proposal_forms_from_rule_version > r.version {
        bad.push("proposalFormsFromRuleVersion at most the entry's rule version (proposal actions)");
    }
    bad
}

/// Puts the row into `d`: the three forms, wallet-only (their codes are
/// already), PROPOSAL_CREATE at opVersion 1 retired, and the flag. Opening
/// it twice changes nothing.
pub fn open(d: &mut Definition) {
    for (c, v) in OPS {
        if !d.ops.contains(&(c, v)) {
            d.ops.push((c, v));
        }
        if !d.wallet_only_ops.contains(&c) {
            d.wallet_only_ops.push(c);
        }
    }
    d.ops.retain(|p| *p != RETIRED);
    d.proposal_actions = true;
}

// ------------------------------------------------------------ the action

/// A proposal's action: one of the listed pairs' bodies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Transfer(BalanceTransfer),
    PolicySet(Policy),
    RecoveryStart(Policy),
    PolicyCancel(PolicyCancel),
}

impl Action {
    /// Its pair.
    pub fn pair(&self) -> Pair {
        match self {
            Action::Transfer(_) => PAIR_TRANSFER,
            Action::PolicySet(_) => PAIR_POLICY_SET,
            Action::RecoveryStart(_) => PAIR_RECOVERY_START,
            Action::PolicyCancel(_) => PAIR_POLICY_CANCEL,
        }
    }

    /// The struct a listed pair's action decodes as: its operation's body.
    pub fn body_struct(pair: Pair) -> Option<&'static str> {
        Some(match pair {
            PAIR_TRANSFER => "BalanceTransferBody",
            PAIR_POLICY_SET => "PolicySetBody",
            PAIR_RECOVERY_START => "RecoveryStartBody",
            PAIR_POLICY_CANCEL => "PolicyCancelBody",
            _ => return None,
        })
    }

    /// The operation the action runs as.
    pub fn op(&self) -> Op {
        match self {
            Action::Transfer(t) => Op::BalanceTransfer(t.clone()),
            Action::PolicySet(p) => Op::PolicySet(p.clone()),
            Action::RecoveryStart(p) => Op::RecoveryStart(p.clone()),
            Action::PolicyCancel(c) => Op::PolicyCancel(c.clone()),
        }
    }

    /// The action of a listed pair from its body's value, `None` for a pair
    /// the row doesn't list or a value of the wrong shape.
    pub fn from_value(pair: Pair, v: &Value) -> Option<Action> {
        Action::body_struct(pair)?;
        Some(match Op::from_value(pair.0, v)? {
            Op::BalanceTransfer(t) if pair == PAIR_TRANSFER => Action::Transfer(t),
            Op::PolicySet(p) if pair == PAIR_POLICY_SET => Action::PolicySet(p),
            Op::RecoveryStart(p) if pair == PAIR_RECOVERY_START => Action::RecoveryStart(p),
            Op::PolicyCancel(c) if pair == PAIR_POLICY_CANCEL => Action::PolicyCancel(c),
            _ => return None,
        })
    }

    /// The body's value.
    pub fn to_value(&self) -> Value {
        self.op().to_value()
    }

    /// `actionHash`: `hashStruct` of the body as carried (P28 7.6).
    pub fn hash(&self) -> Result<B32, EncodeError> {
        let name = Action::body_struct(self.pair()).ok_or_else(|| EncodeError("an unlisted pair".into()))?;
        registry().hash_struct(name, &self.to_value())
    }

    /// The body's CE: a Proposal's `action` for a cancel or a payment, and
    /// ProposalAction's for a policy.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        let name = Action::body_struct(self.pair()).ok_or_else(|| EncodeError("an unlisted pair".into()))?;
        registry().encode_vec(&Ty::Struct(name), &self.to_value())
    }

    /// The action of `pair` from its CE, exactly; `None` for anything else.
    pub fn decode(pair: Pair, bytes: &[u8]) -> Option<Action> {
        let name = Action::body_struct(pair)?;
        let mut r = Reader::new(bytes);
        let v = registry().decode(&Ty::Struct(name), &mut r).ok()?;
        r.finish().ok()?;
        Action::from_value(pair, &v)
    }

    /// Step 6 of the carried action: its operation's step-6 rules in force,
    /// every fault 0x010D naming field 5. A policy by 1.9's limits for
    /// version 1 and 1.12's (`Policy::check`: `maxSharedMembers`, 2,000
    /// bytes, its rules' nodes, each rule's REP reads within `maxRepReads`,
    /// and from rule version 12 the payment wait cap, a DELAY of at most
    /// `delay_cap::MAX_PROPOSAL_DELAY_HOURS`, as POLICY_SET's own step 6
    /// reads it); a cancel of kind 1 or 2 with `proposalId` zero; a
    /// transfer by BALANCE_TRANSFER's rules.
    pub fn check(&self, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
        let bad = Reject::field(codes::FIELD_RULE, 5, 0);
        match self {
            Action::PolicySet(p) | Action::RecoveryStart(p) => p.check(rules).map_err(|_| bad),
            Action::PolicyCancel(c) => {
                if !matches!(c.kind, CANCEL_WEAKENING | CANCEL_RECOVERY) || c.proposal_id != ZERO32 {
                    return Err(bad);
                }
                Ok(())
            }
            Action::Transfer(t) => Op::BalanceTransfer(t.clone()).check(h, rules).map_err(|_| bad),
        }
    }

    /// The policy of a POLICY_SET or RECOVERY_START.
    pub fn policy(&self) -> Option<&Policy> {
        match self {
            Action::PolicySet(p) | Action::RecoveryStart(p) => Some(p),
            _ => None,
        }
    }
}

/// The pair a variant body names, from its fields 3 and 4 (CREATE opVersion
/// 2 and APPROVE opVersion 3 both carry `opType` and `opVersion` there).
fn pair_in(f: &[Value]) -> Option<Pair> {
    let t = u16::try_from(f.get(2)?.as_uint()?).ok()?;
    let v = u16::try_from(f.get(3)?.as_uint()?).ok()?;
    Some((t, v))
}

fn b32_of(v: &Value) -> Option<B32> {
    v.as_b32()
}

fn u64_of(v: &Value) -> Option<u64> {
    u64::try_from(v.as_uint()?).ok()
}

// ------------------------------------------------------------ the forms

/// PROPOSAL_CREATE at opVersion 2 (N3.9, amended for rule version 15):
/// `(account, expiresAt, opType, opVersion, action, creatorIndices)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalCreate2 {
    pub account: B32,
    pub expires_at: u64,
    pub action: Action,
    /// NETWORK's: empty for a shared account (0x010D, field 6).
    pub creator_indices: Vec<u32>,
}

impl ProposalCreate2 {
    pub fn from_fields(f: &[Value]) -> Option<ProposalCreate2> {
        if f.len() != 6 {
            return None;
        }
        let pair = pair_in(f)?;
        Some(ProposalCreate2 {
            account: b32_of(f.first()?)?,
            expires_at: u64_of(f.get(1)?)?,
            action: Action::from_value(pair, f.get(4)?)?,
            creator_indices: f
                .get(5)?
                .as_list()?
                .iter()
                .map(|x| u32::try_from(x.as_uint()?).ok())
                .collect::<Option<_>>()?,
        })
    }

    pub fn fields(&self) -> Vec<Value> {
        let (t, v) = self.action.pair();
        vec![
            Value::b32(&self.account),
            Value::Uint(self.expires_at.into()),
            Value::Uint(t.into()),
            Value::Uint(v.into()),
            self.action.to_value(),
            Value::List(self.creator_indices.iter().map(|i| Value::Uint((*i).into())).collect()),
        ]
    }

    /// Step 6, in field order: `account` non-zero (field 1); principal zero
    /// only for the three rule changes, else 0x020C naming header field 2;
    /// the action by its operation's rules (field 5); `creatorIndices`
    /// empty (field 6). Step 1 has refused a pair the row doesn't list.
    pub fn check(&self, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
        if self.account == ZERO32 {
            return Err(Reject::field(codes::FIELD_RULE, 1, 0));
        }
        if rules.network() && self.account == crate::network::account() {
            return Err(Reject::field(codes::FIELD_RULE, 3, 0));
        }
        if h.principal == ZERO32 && !is_rule_change(self.action.pair()) {
            return Err(Reject::header(codes::PRE_IDENTITY_OP, 2));
        }
        self.action.check(h, rules)?;
        if !self.creator_indices.is_empty() {
            return Err(Reject::field(codes::FIELD_RULE, 6, 0));
        }
        Ok(())
    }
}

/// PROPOSAL_APPROVE at opVersion 3, a member approval: `(proposalId,
/// account, opType, opVersion, action, expiresAt, act)`, signed by the
/// approving wallet under its own wallet rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalApprove3 {
    pub proposal_id: B32,
    pub account: B32,
    pub action: Action,
    pub expires_at: u64,
    /// `ACT_APPROVE`, `ACT_WITHDRAW` or `ACT_CLOSE`.
    pub act: u8,
}

impl ProposalApprove3 {
    pub fn from_fields(f: &[Value]) -> Option<ProposalApprove3> {
        if f.len() != 7 {
            return None;
        }
        let pair = pair_in(f)?;
        Some(ProposalApprove3 {
            proposal_id: b32_of(f.first()?)?,
            account: b32_of(f.get(1)?)?,
            action: Action::from_value(pair, f.get(4)?)?,
            expires_at: u64_of(f.get(5)?)?,
            act: u8::try_from(f.get(6)?.as_uint()?).ok()?,
        })
    }

    pub fn fields(&self) -> Vec<Value> {
        let (t, v) = self.action.pair();
        vec![
            Value::b32(&self.proposal_id),
            Value::b32(&self.account),
            Value::Uint(t.into()),
            Value::Uint(v.into()),
            self.action.to_value(),
            Value::Uint(self.expires_at.into()),
            Value::Uint(self.act.into()),
        ]
    }

    /// Step 6: `proposalId` and `account` non-zero (fields 1 and 2); the
    /// action by its operation's rules (field 5); `act` 1 to 3 (field 7).
    pub fn check(&self, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
        if self.proposal_id == ZERO32 {
            return Err(Reject::field(codes::FIELD_RULE, 1, 0));
        }
        if self.account == ZERO32 {
            return Err(Reject::field(codes::FIELD_RULE, 2, 0));
        }
        self.action.check(h, rules)?;
        if !matches!(self.act, ACT_APPROVE | ACT_WITHDRAW | ACT_CLOSE) {
            return Err(Reject::field(codes::FIELD_RULE, 7, 0));
        }
        Ok(())
    }
}

/// PROPOSAL_EXECUTE at opVersion 3: `(proposalId, opType, opVersion)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProposalExecute3 {
    pub proposal_id: B32,
    pub op_type: u16,
    pub op_version: u16,
}

impl ProposalExecute3 {
    pub fn from_fields(f: &[Value]) -> Option<ProposalExecute3> {
        if f.len() != 3 {
            return None;
        }
        Some(ProposalExecute3 {
            proposal_id: b32_of(f.first()?)?,
            op_type: u16::try_from(f.get(1)?.as_uint()?).ok()?,
            op_version: u16::try_from(f.get(2)?.as_uint()?).ok()?,
        })
    }

    pub fn fields(&self) -> Vec<Value> {
        vec![Value::b32(&self.proposal_id), Value::Uint(self.op_type.into()), Value::Uint(self.op_version.into())]
    }

    /// The pair it names.
    pub fn pair(&self) -> Pair {
        (self.op_type, self.op_version)
    }

    /// Step 6: `proposalId` non-zero (field 1); the pair one the row lists
    /// for shared accounts, else 0x2215 APPROVAL_FORM naming field 2 (an
    /// Ethereum pair waits for its part to name an admission figure).
    pub fn check(&self) -> Result<(), Reject> {
        if self.proposal_id == ZERO32 {
            return Err(Reject::field(codes::FIELD_RULE, 1, 0));
        }
        if pair_name(self.pair()).is_none() {
            return Err(Reject::field(codes::APPROVAL_FORM, 2, 0));
        }
        Ok(())
    }
}

// ------------------------------------------------------------ EIP-712

/// The struct names the row's types add to the registry, with their
/// fields: for each pair its create type and body and its member approval
/// and body; for each rule change its bearer approval digest; and
/// PROPOSAL_EXECUTE opVersion 3's type and body. `set<uint32>` maps to
/// `uint32[]`.
pub fn structs() -> Vec<(&'static str, Vec<(&'static str, Ty)>)> {
    let st = Ty::Struct;
    let header = || ("header", st("TxHeader"));
    let mut out: Vec<(&'static str, Vec<(&'static str, Ty)>)> = Vec::new();
    for (pair, _) in PAIRS {
        let (create, create_body, approve, approve_body, bearer) = names(pair);
        let Some(action) = Action::body_struct(pair) else { continue };
        out.push((
            create_body,
            vec![
                ("account", Ty::BytesN(32)),
                ("expiresAt", Ty::Uint(64)),
                ("opType", Ty::Uint(16)),
                ("opVersion", Ty::Uint(16)),
                ("action", st(action)),
                ("creatorIndices", Ty::Set(Box::new(Ty::Uint(32)), 64)),
            ],
        ));
        out.push((create, vec![header(), ("body", st(create_body))]));
        out.push((
            approve_body,
            vec![
                ("proposalId", Ty::BytesN(32)),
                ("account", Ty::BytesN(32)),
                ("opType", Ty::Uint(16)),
                ("opVersion", Ty::Uint(16)),
                ("action", st(action)),
                ("expiresAt", Ty::Uint(64)),
                ("act", Ty::Uint(8)),
            ],
        ));
        out.push((approve, vec![header(), ("body", st(approve_body))]));
        if let Some(b) = bearer {
            out.push((
                b,
                vec![
                    ("proposalId", Ty::BytesN(32)),
                    ("account", Ty::BytesN(32)),
                    ("opType", Ty::Uint(16)),
                    ("opVersion", Ty::Uint(16)),
                    ("action", st(action)),
                    ("expiresAt", Ty::Uint(64)),
                ],
            ));
        }
    }
    out.push((
        "ProposalExecute3Body",
        vec![("proposalId", Ty::BytesN(32)), ("opType", Ty::Uint(16)), ("opVersion", Ty::Uint(16))],
    ));
    out.push(("ProposalExecute3", vec![header(), ("body", st("ProposalExecute3Body"))]));
    out
}

/// A listed pair's type names: its create type and body, its member
/// approval and body, and for a rule change its bearer approval digest
/// (the transfer's is 1.12's `ApproveProposal`).
pub fn names(pair: Pair) -> (&'static str, &'static str, &'static str, &'static str, Option<&'static str>) {
    match pair {
        PAIR_POLICY_SET => (
            "ProposalCreate2PolicySet",
            "ProposalCreate2PolicySetBody",
            "ProposalApprove3PolicySet",
            "ProposalApprove3PolicySetBody",
            Some("ApprovePolicySet"),
        ),
        PAIR_RECOVERY_START => (
            "ProposalCreate2RecoveryStart",
            "ProposalCreate2RecoveryStartBody",
            "ProposalApprove3RecoveryStart",
            "ProposalApprove3RecoveryStartBody",
            Some("ApproveRecoveryStart"),
        ),
        PAIR_POLICY_CANCEL => (
            "ProposalCreate2PolicyCancel",
            "ProposalCreate2PolicyCancelBody",
            "ProposalApprove3PolicyCancel",
            "ProposalApprove3PolicyCancelBody",
            Some("ApprovePolicyCancel"),
        ),
        _ => (
            "ProposalCreate2Transfer",
            "ProposalCreate2TransferBody",
            "ProposalApprove3Transfer",
            "ProposalApprove3TransferBody",
            None,
        ),
    }
}

/// The primary type of a variant form's pair: PROPOSAL_CREATE opVersion 2's
/// create types and PROPOSAL_APPROVE opVersion 3's member approvals. `None`
/// for a pair the row doesn't list, which has no type (step 1, 0x010A
/// naming field 3), and for any other form.
pub fn variant_primary(op_type: u16, op_version: u16, pair: Pair) -> Option<&'static str> {
    if (op_type, op_version) == (code::PROPOSAL_CREATE, CREATE_VERSION) {
        if let Some(a) = crate::network::names(pair) {
            return Some(a.create);
        }
    }
    pair_name(pair)?;
    let (create, _, approve, _, _) = names(pair);
    match (op_type, op_version) {
        (code::PROPOSAL_CREATE, CREATE_VERSION) => Some(create),
        (code::PROPOSAL_APPROVE, APPROVE_VERSION) => Some(approve),
        _ => None,
    }
}

/// Whether (opType, opVersion) is one of the two variant forms, whose pair
/// in fields 3 and 4 selects the struct field 5 decodes as.
pub fn is_variant_form(op_type: u16, op_version: u16) -> bool {
    matches!((op_type, op_version), (code::PROPOSAL_CREATE, CREATE_VERSION) | (code::PROPOSAL_APPROVE, APPROVE_VERSION))
}

/// The byte offset of a variant form's `opType` in its body's CE: after
/// CREATE's `account` and `expiresAt` (40), after APPROVE's `proposalId`
/// and `account` (64). Both are fixed-width, so step 1 reads the pair
/// before it decodes the body.
pub fn pair_offset(op_type: u16) -> usize {
    if op_type == code::PROPOSAL_CREATE {
        40
    } else {
        64
    }
}

/// The bearer approval's digest of a rule change (N3.9, "What an approver
/// signs"): `keccak256(0x1901 || domainSeparator || hashStruct(Approve<X>))`,
/// rebuilt from the record with its `actionHash` in place of the action's
/// hashStruct, so a node reads no ProposalAction for it. `None` for the
/// transfer, whose digest is 1.12's `ApproveProposal`.
pub fn bearer_digest(
    network_id: &B32,
    proposal_id: &B32,
    account: &B32,
    pair: Pair,
    action_hash: &B32,
    expires_at: u64,
) -> Option<B32> {
    let (_, _, _, _, bearer) = names(pair);
    let name = bearer.filter(|_| is_rule_change(pair))?;
    let word = |x: u128| {
        let mut w = [0u8; 32];
        w[16..].copy_from_slice(&x.to_be_bytes());
        w
    };
    let mut words = Vec::with_capacity(32 * 7);
    words.extend_from_slice(&registry().type_hash(name));
    words.extend_from_slice(proposal_id);
    words.extend_from_slice(account);
    words.extend_from_slice(&word(pair.0.into()));
    words.extend_from_slice(&word(pair.1.into()));
    words.extend_from_slice(action_hash);
    words.extend_from_slice(&word(expires_at.into()));
    let msg = crate::hash::keccak256(&words);
    Some(crate::hash::keccak256_parts(&[b"\x19\x01", &crate::envelope::domain_separator(network_id), &msg]))
}

// ------------------------------------------------------------ classes

/// The class W's own rule must meet to approve `action` at opVersion 3,
/// and to withdraw or close its approval (1.29's class table, rule version
/// 15's rows): the class W's own table gives the action when W co-signs it
/// in a shared account's direct transaction (`envelope::wallet_class`), so
/// the two paths read one table. MONEY for a payment of S's money, never
/// EVERYDAY; POLICY for S's POLICY_SET; RECOVERY for S's RECOVERY_START;
/// STOP for S's POLICY_CANCEL (POLICY without a STOP rule). `None` where
/// the table gives none, which step 9 refuses (0x0212, detail 0).
pub fn approval_class(action: &Action, t_ms: u64, currency: &B32) -> Option<u8> {
    crate::envelope::wallet_class(&action.op(), t_ms, currency)
}

// ------------------------------------------------------------ prices

/// The worst PROPOSAL_EXECUTE at opVersion 3 under `rules` (5.4, 3.2): a
/// POLICY_SET of 16 new members with three plain rules, every member's mark
/// checked and a 2,000-byte action, sent by one secp256k1 key for an
/// identity with a policy: step 9's bound at the rule set's prices, with
/// S's new AccountPolicy record at its most. `u64::MAX` when the rule set
/// prices no such transaction, so no floor is met.
pub fn worst_execute(rules: &Rules) -> u64 {
    let sig = [crate::header::SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }];
    let x = Op::ProposalExecute3(ProposalExecute3 { proposal_id: [1; 32], op_type: PAIR_POLICY_SET.0, op_version: 1 });
    crate::work::admission_bound(&x, &sig, rules, true).unwrap_or(u64::MAX)
}

/// What hashing the carried action costs (N3.9's figure for hashed bytes,
/// 2 RU a byte of its CE): a payment at its CE's most, 113 bytes with a
/// memo, so 226 whatever it carries, as the section prices it; a cancel's
/// 33 bytes, 66; a policy's own bytes, at most 2,000 (1.9 :1396-1397; step
/// 6 field 5), so at most 4,000.
pub fn hashing(action: &Action) -> u64 {
    match action {
        Action::Transfer(_) => HASH_PER_BYTE * TRANSFER_BODY_MAX_BYTES,
        _ => action.encode().map_or(u64::MAX, |b| HASH_PER_BYTE.saturating_mul(b.len() as u64)),
    }
}

/// BalanceTransferBody's CE at its most, with a memo: 113 bytes.
pub const TRANSFER_BODY_MAX_BYTES: u64 = 113;

/// N3.9's figure for hashed bytes: 2 RU a byte of the carried action.
pub const HASH_PER_BYTE: u64 = 2;

/// Step 9's held-key reads at their worst (the one-key-one-member rule):
/// the Proposal, S's policy, and 15 other members' ApprovalKeys and
/// records, 3,700 + 48,264 + 15 x (3,700 + 48,240). Admission adds it when
/// step 9 finds a wallet record for W; the meter charges the reads made.
pub const HELD_KEYS_WORST: u64 = 831_064;

/// A mark check at execution at its worst: a member's wallet record at its
/// CE maximum, 12 RU a byte.
pub const MARK_CHECK_MAX: u64 = 48_240;

/// Every member's mark check, which EXECUTE's admission counts since the
/// body doesn't show the bits: 16 x 48,240.
pub const MARK_CHECKS_MAX: u64 = 16 * MARK_CHECK_MAX;

/// ProposalAction's read at its worst: 2,008 bytes at 12 RU a byte.
pub const ACTION_READ_MAX: u64 = 24_096;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{Rules, FIRST_CHAIN_SWITCH_RULE_VERSION};

    /// Rule version 7's row, which never sets it, with `proposal_actions`
    /// set: its digest, the same on every branch that writes a flag as its
    /// name's length and its name (`Definition::digest`).
    const ROW7_PROPOSAL_ACTIONS: &str = "0x32b1366a7f01d2abeb215369ad0f58939bdfd8468bc4efbade7d370a357061dc";

    #[test]
    fn proposal_actions_open_at_the_specs_rule_version() {
        // A deliberate second copy: P61 puts the row at rule version 15.
        // Change it only with the spec, never to move the guards past a row
        // composed without the flag.
        assert_eq!(RULE_VERSION, 15);
    }

    #[test]
    fn open_adds_the_forms_retires_create_1_and_sets_the_flag() {
        let b = Definition::of(&Rules::proposals_preview([1; 32]));
        assert!(!b.proposal_actions && b.runs(code::PROPOSAL_CREATE, 1));
        let mut d = b.clone();
        open(&mut d);
        assert!(d.proposal_actions);
        for (c, v) in OPS {
            assert!(d.runs(c, v) && !b.runs(c, v), "0x{c:04X} opVersion {v}");
            assert!(d.wallet_only_ops.contains(&c));
        }
        assert!(!d.runs(code::PROPOSAL_CREATE, 1), "opVersion 1 retires");
        assert!(d.runs(code::PROPOSAL_APPROVE, 1) && d.runs(code::PROPOSAL_EXECUTE, 1), "opVersions 1 keep running");
        assert!(
            !d.runs(code::PROPOSAL_APPROVE, 2) && !d.runs(code::PROPOSAL_EXECUTE, 2),
            "NETWORK's forms stay closed"
        );
        let mut ops = b.ops.clone();
        ops.retain(|p| *p != RETIRED);
        ops.extend(OPS);
        assert_eq!(
            Definition { proposal_actions: false, ops: ops.clone(), ..d.clone() },
            Definition { ops, ..b.clone() }
        );
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        assert_ne!(d.digest(), b.digest());
        assert!(!Definition::later().proposal_actions, "rule set L");
    }

    #[test]
    fn no_row_before_the_specs_sets_the_flag() {
        // The table's rows, row 15 the first that sets it, and the switch
        // after them, which keeps the last row's definition (3.6): with rows
        // 13 to 17 it is 18. Rule set L never sets it (the test above).
        for v in 1..=FIRST_CHAIN_SWITCH_RULE_VERSION {
            let d = crate::versions::definition(v).unwrap();
            assert_eq!(d.proposal_actions, v >= RULE_VERSION, "rule version {v}");
        }
    }

    /// The row stands over rule version 13's helper rule and copies none:
    /// the preview, over row 15, holds it; `open` neither sets nor clears
    /// it.
    #[test]
    fn the_row_stands_over_rule_version_13s_helper_rule() {
        let r = Rules::proposal_actions_preview([1; 32]);
        assert!(r.proposal_actions() && r.helpers_never_count_for_members());
        let row13 = crate::versions::definition(crate::member_helpers::RULE_VERSION).unwrap();
        assert!(row13.helpers_never_count);
        let mut over = row13.clone();
        open(&mut over);
        assert!(over.helpers_never_count);
        let mut bare = crate::versions::definition(12).unwrap().clone();
        open(&mut bare);
        assert!(!bare.helpers_never_count, "no copy of the rule");
    }

    #[test]
    fn the_flag_writes_its_name_into_the_digest() {
        let row7 = crate::versions::definition(7).unwrap();
        let set = Definition { proposal_actions: true, ..row7.clone() };
        assert_eq!(crate::hash::hex(&set.digest()), ROW7_PROPOSAL_ACTIONS);
    }

    #[test]
    fn the_entry_sets_the_gate_at_the_rows_rule_version() {
        let p = entry_params();
        assert_eq!(p, vec![(PROPOSAL_FORMS_FROM_RULE_VERSION, 15u32.to_be_bytes().to_vec())]);
        assert_eq!(entry_params_at(17), vec![(PROPOSAL_FORMS_FROM_RULE_VERSION, 17u32.to_be_bytes().to_vec())]);
        let r = Rules::proposal_actions_preview([1; 32]);
        assert_eq!(r.proposal_forms_from_rule_version, r.version, "the preview's row stands at row 15");
        assert_eq!(r.version, RULE_VERSION);
        assert!(r.proposal_actions() && r.native_membership() && r.waves());
        let has = |k: u16| k == PROPOSAL_FORMS_FROM_RULE_VERSION;
        assert_eq!(key_faults(&r, &has), Vec::<&str>::new());
        let zero = Rules { proposal_forms_from_rule_version: 0, ..r.clone() };
        assert_eq!(key_faults(&zero, &has), ["proposalFormsFromRuleVersion from 1 to 2^32 - 1 (proposal actions)"]);
        let ahead = Rules { proposal_forms_from_rule_version: r.version + 1, ..r.clone() };
        assert_eq!(
            key_faults(&ahead, &has),
            ["proposalFormsFromRuleVersion at most the entry's rule version (proposal actions)"]
        );
        assert_eq!(key_faults(&zero, &|_| false), Vec::<&str>::new(), "a rule set without the key");
    }

    #[test]
    fn the_pairs_and_their_classes() {
        assert_eq!(PAIRS.map(|(p, _)| p), [(0x0901, 1), (0x0105, 1), (0x0106, 1), (0x010B, 1)]);
        assert_eq!(PAIRS.map(|(p, _)| record_class(p)), [Some(1), Some(2), Some(3), Some(2)]);
        assert_eq!(record_class((0x0D03, 1)), None);
        assert!(RULE_CHANGE_PAIRS.iter().all(|p| is_rule_change(*p)) && !is_rule_change(PAIR_TRANSFER));
        // Type lookup is schedule independent. Verify the actual wire gate
        // on the shared-account preview, the last historical row and the
        // combined devnet with NETWORK proposals enabled.
        use crate::{
            codes::{self, Reject},
            envelope::SignedTx,
            header::TxHeader,
            network,
            ops::Op,
        };
        let current = Rules::rule19_devnet([1; 32]);
        let mut previous = current.clone();
        previous.version = 18;
        previous.define(crate::versions::definition(18).unwrap());
        for (code, name, body) in [
            (
                0x0D03,
                "ProposalCreate2EthCall",
                Value::Struct(vec![
                    Value::Bytes(vec![1; 20]),
                    Value::Bytes(vec![2; 20]),
                    Value::Bytes(vec![3; 20]),
                    Value::b32(&[4; 32]),
                    Value::Uint(0),
                    Value::Uint(0),
                    Value::Uint(30000),
                    Value::b32(&crate::hash::keccak256(&[])),
                    Value::Bytes(vec![]),
                    Value::Uint(0),
                    Value::Uint(604800),
                    Value::Uint(86400),
                    Value::Uint(0),
                ]),
            ),
            (0x0D04, "ProposalCreate2EthVoid", Value::Struct(vec![Value::Uint(7), Value::b32(&[8; 32])])),
        ] {
            let pair = (code, 1);
            assert_eq!(variant_primary(code::PROPOSAL_CREATE, 2, pair), Some(name));
            assert_eq!(variant_primary(code::PROPOSAL_CREATE, 2, (code, 2)), None);
            assert_eq!(record_class(pair), None);
            let create = Op::NetworkCreate(network::NetworkCreate {
                account: network::account(),
                expires_at: 12345,
                action: network::NetworkAction { pair, body },
                creator_indices: vec![1],
            });
            let tx = SignedTx {
                network_id: current.network_id,
                header: TxHeader::default(),
                op_type: create.code(),
                op_version: create.version(),
                body: create.to_value(),
                signatures: vec![],
            };
            let wire = tx.encode().unwrap();
            for old in [&Rules::proposal_actions_preview([1; 32]), &previous] {
                assert_eq!(SignedTx::decode_admitted(&wire, old), Err(Reject::field(codes::BAD_ENUM, 3, 0)));
            }
            assert_eq!(SignedTx::decode_admitted(&wire, &current).unwrap(), tx);
        }
        assert_eq!(variant_primary(code::PROPOSAL_APPROVE, 3, PAIR_POLICY_SET), Some("ProposalApprove3PolicySet"));
        assert_eq!(variant_primary(code::PROPOSAL_APPROVE, 1, PAIR_POLICY_SET), None);
    }

    #[test]
    fn the_actions_round_trip() {
        let cancel = Action::PolicyCancel(PolicyCancel { kind: 2, proposal_id: ZERO32 });
        let ce = cancel.encode().unwrap();
        assert_eq!(ce.len(), 33, "PolicyCancelBody's CE");
        assert_eq!(Action::decode(PAIR_POLICY_CANCEL, &ce), Some(cancel.clone()));
        assert_eq!(Action::decode(PAIR_POLICY_SET, &ce), None);
        assert_eq!(Action::decode((0x0D03, 1), &ce), None);
        let t = Action::Transfer(BalanceTransfer {
            asset_id: [5; 32],
            amount: 250,
            recipient_kind: 2,
            recipient: [6; 32],
            memo: ZERO32,
        });
        let ce = t.encode().unwrap();
        assert_eq!(ce.len(), 82, "BalanceTransferBody's CE with no memo");
        assert_eq!(hashing(&t), 226, "priced at its most, 113 bytes");
        assert_eq!(hashing(&cancel), 66);
        assert_eq!(Action::decode(PAIR_TRANSFER, &ce), Some(t.clone()));
        assert_eq!(t.hash().unwrap(), registry().hash_struct("BalanceTransferBody", &t.to_value()).unwrap());
    }

    #[test]
    fn step_6_of_the_forms() {
        let r = Rules::proposal_actions_preview([1; 32]);
        let h = TxHeader { principal: ZERO32, ..TxHeader::default() };
        let cancel = |kind, id| Action::PolicyCancel(PolicyCancel { kind, proposal_id: id });
        let create = |account, action| ProposalCreate2 { account, expires_at: 9, action, creator_indices: vec![] };
        assert_eq!(create([2; 32], cancel(2, ZERO32)).check(&h, &r), Ok(()));
        assert_eq!(create(ZERO32, cancel(2, ZERO32)).check(&h, &r), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
        for k in [0, 3, 4] {
            assert_eq!(
                create([2; 32], cancel(k, ZERO32)).check(&h, &r),
                Err(Reject::field(codes::FIELD_RULE, 5, 0)),
                "kind {k}"
            );
        }
        assert_eq!(create([2; 32], cancel(1, [7; 32])).check(&h, &r), Err(Reject::field(codes::FIELD_RULE, 5, 0)));
        let mut with_index = create([2; 32], cancel(1, ZERO32));
        with_index.creator_indices = vec![1];
        assert_eq!(with_index.check(&h, &r), Err(Reject::field(codes::FIELD_RULE, 6, 0)));
        // The transfer pair at principal zero: 0x020C, header field 2.
        let t = Action::Transfer(BalanceTransfer {
            asset_id: r.currency_asset,
            amount: 10,
            recipient_kind: crate::ops::RECIPIENT_ADDRESS,
            recipient: crate::hash::address_word(&[6; 20]),
            memo: ZERO32,
        });
        assert_eq!(create([2; 32], t.clone()).check(&h, &r), Err(Reject::header(codes::PRE_IDENTITY_OP, 2)));
        let at_p = TxHeader { principal: [3; 32], ..TxHeader::default() };
        assert_eq!(create([2; 32], t.clone()).check(&at_p, &r), Ok(()));
        let approve = |act| ProposalApprove3 {
            proposal_id: [1; 32],
            account: [2; 32],
            action: cancel(2, ZERO32),
            expires_at: 9,
            act,
        };
        assert_eq!(approve(1).check(&h, &r), Ok(()));
        for act in [0, 4] {
            assert_eq!(approve(act).check(&h, &r), Err(Reject::field(codes::FIELD_RULE, 7, 0)), "act {act}");
        }
        let x = |id, t, v| ProposalExecute3 { proposal_id: id, op_type: t, op_version: v };
        assert_eq!(x([1; 32], 0x010B, 1).check(), Ok(()));
        assert_eq!(x(ZERO32, 0x010B, 1).check(), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
        assert_eq!(x([1; 32], 0x0D03, 1).check(), Err(Reject::field(codes::APPROVAL_FORM, 2, 0)));
    }

    #[test]
    fn a_carried_policy_waits_at_most_the_cap() {
        // 1.12's payment wait cap, from rule version 12, whose row the
        // preview stands on: a carried POLICY_SET or RECOVERY_START whose
        // DELAY waits 337 hours fails step 6 at create and at approval,
        // 0x010D naming field 5, as POLICY_SET's own step 6 refuses it; 336
        // hours passes. The same policies pass where the cap doesn't run.
        use crate::delay_cap::MAX_PROPOSAL_DELAY_HOURS as CAP;
        use crate::shared::{node, PolicyMember, PolicyNode};
        let r = Rules::proposal_actions_preview([1; 32]);
        assert!(r.delay_cap(), "the preview's row 15 runs the cap");
        let uncapped = Rules { delay_cap: false, ..r.clone() };
        let h = TxHeader { principal: ZERO32, ..TxHeader::default() };
        let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
        let two_of_three = || vec![m(0), m(1), m(2), PolicyNode::new(node::AT_LEAST, vec![0, 1, 2], vec![2])];
        let waits = |hours: u32| {
            let delay = PolicyNode::new(node::DELAY, vec![], hours.to_be_bytes().to_vec());
            let mut money = two_of_three();
            money.extend([delay, PolicyNode::new(node::ALL, vec![3, 4], vec![])]);
            let member = |a: u8| PolicyMember { kind: 1, id: crate::hash::address_word(&[a; 20]) };
            let rs = vec![(class::MONEY, money), (class::POLICY, two_of_three()), (class::RECOVERY, two_of_three())];
            Policy::from_rules(vec![member(1), member(2), member(3)], rs)
        };
        let (p, s) = ([1; 32], [2; 32]);
        let create = |action| ProposalCreate2 { account: s, expires_at: 9, action, creator_indices: vec![] };
        let approve = |action| ProposalApprove3 { proposal_id: p, account: s, action, expires_at: 9, act: 1 };
        let bad = Err(Reject::field(codes::FIELD_RULE, 5, 0));
        for make in [Action::PolicySet as fn(Policy) -> Action, Action::RecoveryStart] {
            for (hours, want) in [(CAP, Ok(())), (CAP + 1, bad)] {
                let (c, a) = (create(make(waits(hours))), approve(make(waits(hours))));
                assert_eq!(c.check(&h, &r), want, "create, {hours} hours");
                assert_eq!(a.check(&h, &r), want, "approve, {hours} hours");
                assert_eq!(c.check(&h, &uncapped), Ok(()), "create without the cap, {hours} hours");
                assert_eq!(a.check(&h, &uncapped), Ok(()), "approve without the cap, {hours} hours");
            }
        }
    }
}
