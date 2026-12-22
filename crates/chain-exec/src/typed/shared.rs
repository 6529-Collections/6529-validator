//! An account's policy and a shared account's proposals (CHAIN-SPEC 1.9,
//! 1.12).
//!
//! The policy's own shape is chain-tx's (`shared::Policy`); these records
//! carry it through its schema value only, so a change of that shape stays
//! in chain-tx.

use chain_state::keys::family as fam;
use chain_tx::hash::B32;
use chain_tx::ops::BalanceTransfer;
use chain_tx::schema::Value;
use chain_tx::shared::Policy;

use super::{record, FieldValue, Fields, Record};

/// A policy change waiting until `applies_at_ms`, or, with bit 7 of its
/// `kind`, until its POLICY_DUE item has run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingPolicy {
    /// WEAKENING or RECOVERY, from rule version 19 with bit 7
    /// BY_CONTRACT_WALLET when a contract wallet's approval or delegate
    /// signed it.
    pub kind: u8,
    pub policy: Policy,
    pub applies_at_ms: u64,
}

impl PendingPolicy {
    /// The kinds of a change that waits.
    pub const WEAKENING: u8 = 1;
    pub const RECOVERY: u8 = 2;
    /// Bit 7 of `kind` (rule version 19, proposed, P61 "A policy's
    /// waiting change"): a contract wallet's approval or delegate signed
    /// the change, so it waits for its POLICY_DUE item, which clears the
    /// bit or lapses the change (`policy::due`). The record's
    /// `schemaVersion` stays.
    pub const BY_CONTRACT_WALLET: u8 = 0x80;

    /// Whether a record holds `kind`: WEAKENING or RECOVERY, with or
    /// without bit 7, so 0x01, 0x02, 0x81 or 0x82. A record with any other
    /// kind doesn't decode, under every rule version (rule version 12's
    /// strict reading refuses it). 0 is no change.
    pub fn kind_decodes(kind: u8) -> bool {
        matches!(Self::base(kind), Self::WEAKENING | Self::RECOVERY)
    }

    /// The kinds rule set `rules` reads, as the policyChange vectors'
    /// forms give them: WEAKENING and RECOVERY, and with bit 7 from rule
    /// version 19 (`Rules::wallet_delegates`). The record's reader takes
    /// bit 7 under every rule version (`kind_decodes`) and needn't ask the
    /// rule version: only a rule-19 writer sets the bit, so no state holds
    /// it before rule version 19.
    pub fn kind_reads(kind: u8, rules: &chain_tx::rules::Rules) -> bool {
        Self::kind_decodes(kind) && (!Self::flagged(kind) || rules.wallet_delegates())
    }

    /// `kind` without bit 7: WEAKENING or RECOVERY.
    pub fn base(kind: u8) -> u8 {
        kind & !Self::BY_CONTRACT_WALLET
    }

    /// Whether `kind` has bit 7.
    pub fn flagged(kind: u8) -> bool {
        kind & Self::BY_CONTRACT_WALLET != 0
    }

    /// Whether a change of `kind` due at `applies_at_ms` still waits at
    /// `t_ms`: one with bit 7 whatever the time, until its item has run;
    /// any other until `applies_at_ms`. 1.9's lazy rule takes a change
    /// that no longer waits as the policy in force.
    pub fn waits(kind: u8, applies_at_ms: u64, t_ms: u64) -> bool {
        Self::flagged(kind) || applies_at_ms > t_ms
    }

    /// Whether this change still waits at `t_ms` (`waits`).
    pub fn waits_at(&self, t_ms: u64) -> bool {
        Self::waits(self.kind, self.applies_at_ms, t_ms)
    }

    /// Whether this change is of `kind`, WEAKENING or RECOVERY, bit 7
    /// aside.
    pub fn is(&self, kind: u8) -> bool {
        Self::base(self.kind) == kind
    }
}

/// `AccountPolicy[account]` (0x0109): a shared account's policy, or an
/// identity's optional one; the change waiting on it; and `seq`, the
/// number of the policy in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountPolicy {
    pub policy: Policy,
    pub pending: Option<PendingPolicy>,
    pub seq: u64,
}

/// A policy's zero: version 0 and two empty lists, the same in every form
/// of Policy.
fn zero_policy() -> Value {
    Value::Struct(vec![Value::Uint(0), Value::List(vec![]), Value::List(vec![])])
}

impl Record for AccountPolicy {
    const FAMILY: u16 = fam::ACCOUNT_POLICY;
    const FIELDS: &'static [&'static str] = &["policy", "pending", "seq"];

    fn from_fields(f: &[Value]) -> Option<AccountPolicy> {
        let mut r = Fields::new(f);
        let policy = Policy::from_value(r.raw()?)?;
        let mut p = Fields::new(r.raw()?.as_struct()?);
        let kind: u8 = p.next()?;
        let pending_policy = p.raw()?;
        let applies_at_ms: u64 = p.next()?;
        p.done()?;
        // An absent optional holds its zero (P28 §7.6): kind 0. Any kind
        // but the four a writer writes doesn't decode.
        let pending = match kind {
            0 => None,
            _ if !PendingPolicy::kind_decodes(kind) => return None,
            _ => Some(PendingPolicy { kind, policy: Policy::from_value(pending_policy)?, applies_at_ms }),
        };
        let seq = r.next()?;
        r.done().map(|_| AccountPolicy { policy, pending, seq })
    }

    fn to_fields(&self) -> Vec<Value> {
        let pending = match &self.pending {
            None => Value::Struct(vec![Value::Uint(0), zero_policy(), Value::Uint(0)]),
            Some(p) => Value::Struct(vec![p.kind.to_value(), p.policy.to_value(), p.applies_at_ms.to_value()]),
        };
        vec![self.policy.to_value(), pending, self.seq.to_value()]
    }
}

/// One TDH node's running sums over a proposal's approvers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WeightSum {
    pub sum: u128,
    pub count: u32,
}

/// `Proposal[proposalId]` (0x010B).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub account: B32,
    /// The creator's principal when it is not a member; zero for a
    /// member's proposal.
    pub non_member_creator: B32,
    pub rule_version: u32,
    pub op_type: u16,
    pub action: BalanceTransfer,
    pub policy_hash: B32,
    pub snapshot_day: u32,
    pub wallet_root: B32,
    pub snapshot_total: u64,
    pub created_ms: u64,
    pub expires_ms: u64,
    pub queued_ms: u64,
    pub status: u8,
    pub member_bits: u16,
    /// One per TDH node of the MONEY rule, in node order.
    pub sums: Vec<WeightSum>,
    pub approvals: u32,
}

impl Proposal {
    /// A proposal's status.
    pub const OPEN: u8 = 1;
    pub const EXECUTED: u8 = 2;
    pub const CANCELLED: u8 = 3;
    pub const ENDED: u8 = 4;
}

impl Default for Proposal {
    fn default() -> Proposal {
        Proposal {
            account: [0; 32],
            non_member_creator: [0; 32],
            rule_version: 0,
            op_type: 0,
            action: BalanceTransfer {
                asset_id: [0; 32],
                amount: 0,
                recipient_kind: 0,
                recipient: [0; 32],
                memo: [0; 32],
            },
            policy_hash: [0; 32],
            snapshot_day: 0,
            wallet_root: [0; 32],
            snapshot_total: 0,
            created_ms: 0,
            expires_ms: 0,
            queued_ms: 0,
            status: 0,
            member_bits: 0,
            sums: vec![],
            approvals: 0,
        }
    }
}

impl Record for Proposal {
    const FAMILY: u16 = fam::PROPOSAL;
    const FIELDS: &'static [&'static str] = &[
        "account",
        "nonMemberCreator",
        "ruleVersion",
        "opType",
        "action",
        "policyHash",
        "snapshotDay",
        "walletRoot",
        "snapshotTotal",
        "createdMs",
        "expiresMs",
        "queuedMs",
        "status",
        "memberBits",
        "sums",
        "approvals",
    ];

    fn from_fields(f: &[Value]) -> Option<Proposal> {
        let mut r = Fields::new(f);
        let account = r.next()?;
        let non_member_creator = r.next()?;
        let rule_version = r.next()?;
        let op_type = r.next()?;
        let mut a = Fields::new(r.raw()?.as_struct()?);
        let action = BalanceTransfer {
            asset_id: a.next()?,
            amount: a.next()?,
            recipient_kind: a.next()?,
            recipient: a.next()?,
            memo: a.next()?,
        };
        a.done()?;
        let p = Proposal {
            account,
            non_member_creator,
            rule_version,
            op_type,
            action,
            policy_hash: r.next()?,
            snapshot_day: r.next()?,
            wallet_root: r.next()?,
            snapshot_total: r.next()?,
            created_ms: r.next()?,
            expires_ms: r.next()?,
            queued_ms: r.next()?,
            status: r.next()?,
            member_bits: r.next()?,
            sums: r
                .raw()?
                .as_list()?
                .iter()
                .map(|v| {
                    let mut w = Fields::new(v.as_struct()?);
                    let s = WeightSum { sum: w.next()?, count: w.next()? };
                    w.done().map(|_| s)
                })
                .collect::<Option<_>>()?,
            approvals: r.next()?,
        };
        r.done().map(|_| p)
    }

    fn to_fields(&self) -> Vec<Value> {
        let a = &self.action;
        vec![
            self.account.to_value(),
            self.non_member_creator.to_value(),
            self.rule_version.to_value(),
            self.op_type.to_value(),
            Value::Struct(vec![
                a.asset_id.to_value(),
                a.amount.to_value(),
                a.recipient_kind.to_value(),
                a.recipient.to_value(),
                a.memo.to_value(),
            ]),
            self.policy_hash.to_value(),
            self.snapshot_day.to_value(),
            self.wallet_root.to_value(),
            self.snapshot_total.to_value(),
            self.created_ms.to_value(),
            self.expires_ms.to_value(),
            self.queued_ms.to_value(),
            self.status.to_value(),
            self.member_bits.to_value(),
            Value::List(self.sums.iter().map(|s| Value::Struct(vec![s.sum.to_value(), s.count.to_value()])).collect()),
            self.approvals.to_value(),
        ]
    }
}

/// One approving member's mark (rule version 15, proposed): its index in
/// the shared account's policy, the top bit rule version 17's phone-alone
/// flag, and 1 plus the `seq` of its wallet's policy in force when it
/// approved; from rule version 17 a member that took its approval back has
/// its take-back entry, mark 0, the top bit clear.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemberMark {
    pub member: u8,
    pub mark: u64,
}

/// `Proposal[proposalId]` (0x010B) at `schemaVersion` 2 (rule version 15,
/// proposed): the catalogue's N3.9 record, with `marks` last. `creator` is
/// a rule-change proposal's creating member's address word, 1.12's
/// `nonMemberCreator` for a payment's. `action` is a cancel's or a
/// payment's body CE, empty for a POLICY_SET or RECOVERY_START, whose body
/// is in ProposalAction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Proposal2 {
    pub account: B32,
    pub creator: B32,
    pub rule_version: u32,
    pub op_type: u16,
    pub op_version: u16,
    pub action_hash: B32,
    pub action: Vec<u8>,
    pub class: u8,
    pub policy_hash: B32,
    pub snapshot_day: u32,
    pub snapshot_root: B32,
    pub snapshot_total: u64,
    pub snapshot_keys: u32,
    pub created_ms: u64,
    pub expires_ms: u64,
    pub queued_ms: u64,
    pub status: u8,
    pub member_bits: u16,
    pub sums: Vec<WeightSum>,
    pub approvals: u32,
    pub snapshot_active: u64,
    /// Strictly ascending by member index, each mark non-zero but a
    /// take-back entry's (rule version 17), which is 0.
    pub marks: Vec<MemberMark>,
}

impl Proposal2 {
    /// The value fields of `ProposalValue2`.
    pub fn to_fields(&self) -> Vec<Value> {
        let sums = self.sums.iter().map(|s| Value::Struct(vec![s.sum.to_value(), s.count.to_value()]));
        let marks = self.marks.iter().map(|m| Value::Struct(vec![m.member.to_value(), m.mark.to_value()]));
        vec![
            self.account.to_value(),
            self.creator.to_value(),
            self.rule_version.to_value(),
            self.op_type.to_value(),
            self.op_version.to_value(),
            self.action_hash.to_value(),
            Value::Bytes(self.action.clone()),
            self.class.to_value(),
            self.policy_hash.to_value(),
            self.snapshot_day.to_value(),
            self.snapshot_root.to_value(),
            self.snapshot_total.to_value(),
            self.snapshot_keys.to_value(),
            self.created_ms.to_value(),
            self.expires_ms.to_value(),
            self.queued_ms.to_value(),
            self.status.to_value(),
            self.member_bits.to_value(),
            Value::List(sums.collect()),
            self.approvals.to_value(),
            self.snapshot_active.to_value(),
            Value::List(marks.collect()),
        ]
    }

    /// The record from its value fields; `None` when they don't fit.
    pub fn from_fields(f: &[Value]) -> Option<Proposal2> {
        let mut r = Fields::new(f);
        let p = Proposal2 {
            account: r.next()?,
            creator: r.next()?,
            rule_version: r.next()?,
            op_type: r.next()?,
            op_version: r.next()?,
            action_hash: r.next()?,
            action: r.raw()?.as_bytes()?.to_vec(),
            class: r.next()?,
            policy_hash: r.next()?,
            snapshot_day: r.next()?,
            snapshot_root: r.next()?,
            snapshot_total: r.next()?,
            snapshot_keys: r.next()?,
            created_ms: r.next()?,
            expires_ms: r.next()?,
            queued_ms: r.next()?,
            status: r.next()?,
            member_bits: r.next()?,
            sums: r
                .raw()?
                .as_list()?
                .iter()
                .map(|v| {
                    let mut w = Fields::new(v.as_struct()?);
                    let s = WeightSum { sum: w.next()?, count: w.next()? };
                    w.done().map(|_| s)
                })
                .collect::<Option<_>>()?,
            approvals: r.next()?,
            snapshot_active: r.next()?,
            marks: r
                .raw()?
                .as_list()?
                .iter()
                .map(|v| {
                    let mut w = Fields::new(v.as_struct()?);
                    let m = MemberMark { member: w.next()?, mark: w.next()? };
                    w.done().map(|_| m)
                })
                .collect::<Option<_>>()?,
        };
        r.done().map(|_| p)
    }

    /// The pair its action is of.
    pub fn pair(&self) -> (u16, u16) {
        (self.op_type, self.op_version)
    }
}

/// A Proposal as stored: rule version 10's `schemaVersion` 1, or the
/// catalogue's N3.9 `schemaVersion` 2 from rule version 15 (proposed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoredProposal {
    V1(Proposal),
    V2(Proposal2),
}

impl StoredProposal {
    /// Its status.
    pub fn status(&self) -> u8 {
        match self {
            StoredProposal::V1(p) => p.status,
            StoredProposal::V2(p) => p.status,
        }
    }

    /// Its snapshot day and root, which an OPEN one holds (`tdh::days_read`).
    pub fn snapshot(&self) -> (u32, B32) {
        match self {
            StoredProposal::V1(p) => (p.snapshot_day, p.wallet_root),
            StoredProposal::V2(p) => (p.snapshot_day, p.snapshot_root),
        }
    }
}

record! {
    /// `ProposalAction[proposalId]` (0x013A, rule version 15, proposed): a
    /// POLICY_SET or RECOVERY_START proposal's action, its body's CE.
    ProposalActionRecord = fam::PROPOSAL_ACTION;
    action: Vec<u8> = "action",
}

record! {
    /// `ApprovalKeys[proposalId, member]` (0x013B, rule version 15,
    /// proposed): the key addresses a member's approval signed with,
    /// ascending, which it holds while it counts.
    ApprovalKeys = fam::APPROVAL_KEYS;
    keys: Vec<[u8; 20]> = "keys",
}

record! {
    /// `ApprovalAt[proposalId, i]` (0x010E): a proposal's i-th approver,
    /// its principal and its snapshot-day cluster.
    ApprovalAt = fam::APPROVAL_AT;
    principal_id: B32 = "principalId",
    cluster: B32 = "cluster",
}

record! {
    /// `ProposalCount[account, policyHash, party]` (0x010F): open
    /// proposals.
    ProposalCount = fam::PROPOSAL_COUNT;
    open: u8 = "open",
}

record! {
    /// `NetworkVotes[proposalId]` (0x013D, rule version 19): the roster
    /// indices a NETWORK proposal has counted, bit i % 8 of byte floor(i /
    /// 8) for index i, `ceil(snapshotKeys / 8)` bytes. The create writes it
    /// with every bit clear, which is stored; its PROPOSAL_END deletes it.
    NetworkVotes = fam::NETWORK_VOTES;
    bits: Vec<u8> = "bits",
}

record! {
    /// `MainStage` (0x0F06, rule version 19): the decision a NETWORK
    /// proposal's MAIN_STAGE_SET named; absent, and zero, while none is.
    MainStage = fam::MAIN_STAGE;
    decision_id: B32 = "decisionId",
}

record! {
    /// `FeeSpend[account]` (0x0130): what an account with a policy was
    /// charged on cycle day `day` for transactions whose signers do not
    /// meet MONEY (CHAIN-SPEC 1.9).
    FeeSpend = fam::FEE_SPEND;
    day: u32 = "day",
    spent: u128 = "spent",
}

/// `ControlChange[changeId]` (0x011D, the identity control rule): a
/// control change of identity `principal_id` that waits until `due_ms`,
/// proposed by wallet `proposer` with co-signers `cosigners`. `kind` is
/// chain-tx's `CHANGE_JOIN`, `CHANGE_REMOVE` or `CHANGE_FIRST_POLICY`;
/// `wallet` the joiner or the wallet to remove, zero for a first policy;
/// `policy` a first policy's. `status` is PENDING while it waits; LAPSED
/// once it came due and was no longer valid, with `reason` why (chain-exec
/// `control::lapse`) and `lapsed_ms` when; 0 and 0 while PENDING.
/// `signer_key` is entry 0's key address as step 8 proved it, and `path`
/// how p's signers were counted: IDENTITY, entry 0 and its co-signers as
/// p's wallets; WALLET, entry 0 a wallet with a wallet policy, p's one
/// signer, its co-signers its policy's keys.
/// From rule version 19 (proposed, a contract wallet's delegate), a change
/// that a contract wallet signed is written at schemaVersion 2 with its
/// `flags`: chain-tx's `wallet_delegates::BY_CONTRACT_WALLET` and
/// `BY_DELEGATE`. Under `BY_DELEGATE`, `delegate_seqs` holds a term number
/// for each signer (`signer_wallets`). Every other change is version 1,
/// its `flags` 0 and its list empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlChange {
    pub principal_id: B32,
    pub kind: u8,
    pub proposer: [u8; 20],
    pub wallet: [u8; 20],
    pub due_ms: u64,
    pub policy: Option<Policy>,
    pub cosigners: Vec<[u8; 20]>,
    pub status: u8,
    pub reason: u8,
    pub lapsed_ms: u64,
    pub signer_key: [u8; 20],
    pub path: u8,
    pub flags: u8,
    pub delegate_seqs: Vec<u64>,
}

impl ControlChange {
    /// p's signers were entry 0 and its co-signers, each p's wallet.
    pub const PATH_IDENTITY: u8 = 1;
    /// Entry 0 was a wallet with a wallet policy, p's one signer; its
    /// co-signers were its policy's keys, which step 9 judged.
    pub const PATH_WALLET: u8 = 2;
    /// A change that waits.
    pub const PENDING: u8 = 1;
    /// A change that came due and lapsed, kept with its reason until p's
    /// next control change.
    pub const LAPSED: u8 = 2;
    /// The schemaVersion of a change with `flags` (rule version 19).
    pub const FLAGGED_VERSION: u16 = 2;

    /// The wallets of the change's signers, in the order its
    /// `delegate_seqs` numbers them: `proposer`, a join's `wallet`, then
    /// `cosigners`.
    pub fn signer_wallets(&self) -> Vec<[u8; 20]> {
        let joiner = (self.kind == chain_tx::envelope::CHANGE_JOIN).then_some(self.wallet);
        std::iter::once(self.proposer).chain(joiner).chain(self.cosigners.iter().copied()).collect()
    }
}

impl Record for ControlChange {
    const FAMILY: u16 = fam::CONTROL_CHANGE;
    const FIELDS: &'static [&'static str] = &[
        "principalId",
        "kind",
        "proposer",
        "wallet",
        "dueMs",
        "policy",
        "cosigners",
        "status",
        "reason",
        "lapsedMs",
        "signerKey",
        "path",
    ];
    const LATER: bool = true;

    fn from_fields(f: &[Value]) -> Option<ControlChange> {
        let mut r = Fields::new(f);
        let principal_id = r.next()?;
        let kind: u8 = r.next()?;
        let proposer = r.next()?;
        let wallet = r.next()?;
        let due_ms = r.next()?;
        let raw = r.raw()?;
        let cosigners = r.next()?;
        let status = r.next()?;
        let reason = r.next()?;
        let lapsed_ms = r.next()?;
        let signer_key = r.next()?;
        let path = r.next()?;
        r.done()?;
        // An absent optional holds its zero (P28 §7.6); only a first
        // policy's change holds one.
        let policy = match kind {
            chain_tx::envelope::CHANGE_FIRST_POLICY => Some(Policy::from_value(raw)?),
            _ => None,
        };
        Some(ControlChange {
            principal_id,
            kind,
            proposer,
            wallet,
            due_ms,
            policy,
            cosigners,
            status,
            reason,
            lapsed_ms,
            signer_key,
            path,
            flags: 0,
            delegate_seqs: Vec::new(),
        })
    }

    fn to_fields(&self) -> Vec<Value> {
        let policy = self.policy.as_ref().map_or_else(zero_policy, |p| p.to_value());
        vec![
            self.principal_id.to_value(),
            self.kind.to_value(),
            self.proposer.to_value(),
            self.wallet.to_value(),
            self.due_ms.to_value(),
            policy,
            self.cosigners.to_value(),
            self.status.to_value(),
            self.reason.to_value(),
            self.lapsed_ms.to_value(),
            self.signer_key.to_value(),
            self.path.to_value(),
        ]
    }

    /// Version 2 only for `flags` that aren't 0.
    fn later(&self) -> Option<(u16, Vec<Value>)> {
        (self.flags != 0).then(|| {
            let mut f = self.to_fields();
            f.push(self.flags.to_value());
            f.push(self.delegate_seqs.to_value());
            (ControlChange::FLAGGED_VERSION, f)
        })
    }

    /// Version 2 carries `flags` that aren't 0 and its term numbers, well
    /// formed for the change's signers (chain-tx's
    /// `wallet_delegates::control_value_formed`). Any other doesn't fit:
    /// it is malformed.
    fn from_later(version: u16, f: &[Value]) -> Option<ControlChange> {
        let (seqs, rest) = f.split_last().filter(|_| version == ControlChange::FLAGGED_VERSION)?;
        let (flags, head) = rest.split_last()?;
        let mut v = ControlChange::from_fields(head)?;
        v.flags = u8::from_value(flags)?;
        v.delegate_seqs = Vec::<u64>::from_value(seqs)?;
        let signers = chain_tx::wallet_delegates::control_signers(v.kind, v.cosigners.len());
        chain_tx::wallet_delegates::control_value_formed(v.flags, &v.delegate_seqs, signers).then_some(v)
    }
}

record! {
    /// `ControlPending[principalId]` (0x011E, the identity control rule):
    /// an identity's pending control changes, oldest first, and the wallet
    /// that proposed each, `proposers[i]` of `changes[i]`; and its lapsed
    /// changes, kept with their reasons until its next control change.
    /// Absent when none waits and none is kept.
    ControlPending = fam::CONTROL_PENDING;
    changes: Vec<B32> = "changes",
    proposers: Vec<[u8; 20]> = "proposers",
    lapsed: Vec<B32> = "lapsed",
}

impl ControlPending {
    /// The changes `proposer` proposed that still wait.
    pub fn by(&self, proposer: &[u8; 20]) -> usize {
        self.proposers.iter().filter(|p| *p == proposer).count()
    }
}

record! {
    /// `EverydaySpend[ADDRESS w]` (0x0131, rule version 9, proposed, DESIGN
    /// B4): an address account's EVERYDAY bucket as its last EVERYDAY
    /// payment left it (chain-tx's `wallet_rules::Bucket`).
    EverydaySpend = chain_state::keys::EVERYDAY_SPEND_FAMILY;
    used: u128 = "used",
    at_ms: u64 = "atMs",
}

record! {
    /// `CoSpend[ADDRESS w]` (0x0139, rule version 17, P61
    /// "Co-signing through a wallet's own rules"): what member wallet w's
    /// phone alone approved of its shared accounts' and identities' money,
    /// as the last such transfer left it (chain-tx's `wallet_rules::Bucket`,
    /// `cosign::co_spend`).
    CoSpend = chain_state::keys::CO_SPEND_FAMILY;
    used: u128 = "used",
    at_ms: u64 = "atMs",
}

/// One term of a waiting change (`PendingTerms::terms`): a delegate's
/// contract wallet and the `seq` of its WalletDelegate record as admission
/// read it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PendingTerm {
    pub wallet: [u8; 20],
    pub seq: u64,
}

impl FieldValue for PendingTerm {
    fn from_value(v: &Value) -> Option<PendingTerm> {
        let [wallet, seq] = v.as_struct()? else { return None };
        Some(PendingTerm { wallet: <[u8; 20]>::from_value(wallet)?, seq: u64::from_value(seq)? })
    }

    fn to_value(&self) -> Value {
        Value::Struct(vec![self.wallet.to_value(), self.seq.to_value()])
    }
}

/// PendingTerms' `terms`, at most `PendingTerms::MAX_TERMS`.
impl FieldValue for Vec<PendingTerm> {
    fn from_value(v: &Value) -> Option<Vec<PendingTerm>> {
        v.as_list()?.iter().map(PendingTerm::from_value).collect()
    }

    fn to_value(&self) -> Value {
        Value::List(self.iter().map(FieldValue::to_value).collect())
    }
}

/// `PendingTerms[account]` (0x0138, rule version 19, proposed, P61 "A
/// policy's waiting change"): the terms of the account's waiting change
/// whose `kind` has bit 7, as the spec's text gives the record:
///
/// ```text
/// PendingTerms[account] = (uint64 appliesAtMs, uint8 flags,
///                          list<(address wallet, uint64 seq)> terms,
///                          uint8 status, uint8 reason, uint64 lapsedMs)
/// ```
///
/// `flags` is 1.40's, BY_CONTRACT_WALLET and BY_DELEGATE (chain-tx's
/// `wallet_delegates`); `terms` one pair for each delegate that signed;
/// `status` PENDING while the change waits, LAPSED once it lapsed, with
/// `reason` 13 or 12 (`control::lapse`) and `lapsed_ms` the block time it
/// lapsed at, both 0 while PENDING. The value is 27 + 28 x n bytes with
/// n terms: its 4-byte header, `appliesAtMs`, `flags`, the list's 4,
/// 28 a term, `status`, `reason` and `lapsedMs`.
///
/// A value that isn't well formed (`well_formed`) doesn't decode, so a
/// typed read of it stops the block. The all-zero value reads as no
/// record, as for every family, and is never stored.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PendingTerms {
    pub applies_at_ms: u64,
    pub flags: u8,
    pub terms: Vec<PendingTerm>,
    pub status: u8,
    pub reason: u8,
    pub lapsed_ms: u64,
}

impl PendingTerms {
    /// The change waits for its item.
    pub const PENDING: u8 = 1;
    /// The change lapsed when its item ran.
    pub const LAPSED: u8 = 2;
    /// The most terms: one for each of the 16 entries a list holds at most.
    pub const MAX_TERMS: usize = 16;

    /// The spec's well-formed record: `flags` has bit 0, has bit 1
    /// exactly when `terms` is not empty, and has no other bit; at most 16
    /// terms, no wallet twice and each `seq` 1 or more; PENDING with
    /// `reason` and `lapsed_ms` 0, or LAPSED with `lapsed_ms` above 0 and
    /// `reason` 12, or 13 where bit 1 is set.
    pub fn well_formed(&self) -> bool {
        use crate::control::lapse::{SIGNERS_WAIT, TERM_ENDED};
        use chain_tx::wallet_delegates::{BY_CONTRACT_WALLET, BY_DELEGATE};
        let by_delegate = !self.terms.is_empty();
        let flags = BY_CONTRACT_WALLET | if by_delegate { BY_DELEGATE } else { 0 };
        let once = self.terms.iter().enumerate().all(|(i, t)| self.terms[..i].iter().all(|u| u.wallet != t.wallet));
        let status = match self.status {
            Self::PENDING => self.reason == 0 && self.lapsed_ms == 0,
            Self::LAPSED => {
                self.lapsed_ms > 0 && (self.reason == SIGNERS_WAIT || (self.reason == TERM_ENDED && by_delegate))
            }
            _ => false,
        };
        self.flags == flags
            && self.terms.len() <= Self::MAX_TERMS
            && once
            && self.terms.iter().all(|t| t.seq >= 1)
            && status
    }
}

impl Record for PendingTerms {
    const FAMILY: u16 = chain_state::keys::PENDING_TERMS_FAMILY;
    const FIELDS: &'static [&'static str] = &["appliesAtMs", "flags", "terms", "status", "reason", "lapsedMs"];

    fn from_fields(f: &[Value]) -> Option<PendingTerms> {
        let mut r = Fields::new(f);
        let v = PendingTerms {
            applies_at_ms: r.next()?,
            flags: r.next()?,
            terms: r.next()?,
            status: r.next()?,
            reason: r.next()?,
            lapsed_ms: r.next()?,
        };
        r.done()?;
        (v == PendingTerms::default() || v.well_formed()).then_some(v)
    }

    fn to_fields(&self) -> Vec<Value> {
        vec![
            self.applies_at_ms.to_value(),
            self.flags.to_value(),
            self.terms.to_value(),
            self.status.to_value(),
            self.reason.to_value(),
            self.lapsed_ms.to_value(),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;
    use chain_tx::shared::{PolicyMember, PolicyNode};

    fn policy(k: u8) -> Policy {
        let m = |i: u8| PolicyNode::new(1, vec![], vec![i]);
        let members = vec![PolicyMember { kind: 1, id: chain_tx::hash::address_word(&[k; 20]) }];
        Policy::from_rules(members, vec![(1, vec![m(0)]), (2, vec![m(0)])])
    }

    #[test]
    fn every_struct_matches_its_family() {
        check(ApprovalAt { principal_id: [1; 32], cluster: [2; 32] });
        check(ProposalCount { open: 3 });
        check(NetworkVotes { bits: vec![0, 5, 0] });
        check(MainStage { decision_id: [6; 32] });
        check(FeeSpend { day: 4, spent: 5 });
        check(ControlPending {
            changes: vec![[1; 32], [2; 32]],
            proposers: vec![[3; 20], [3; 20]],
            lapsed: vec![[7; 32]],
        });
        for (kind, pol) in [(1, None), (2, None), (3, Some(policy(4)))] {
            let c = ControlChange {
                principal_id: [1; 32],
                kind,
                proposer: [2; 20],
                wallet: [5; 20],
                due_ms: 6,
                policy: pol,
                cosigners: vec![[8; 20], [9; 20]],
                status: ControlChange::LAPSED,
                reason: 4,
                lapsed_ms: 7,
                signer_key: [6; 20],
                path: ControlChange::PATH_WALLET,
                flags: 0,
                delegate_seqs: Vec::new(),
            };
            let f = c.to_fields();
            assert!(chain_state::records::encode_value(fam::CONTROL_CHANGE, f.clone()).is_ok());
            assert_eq!(ControlChange::from_fields(&f), Some(c));
        }
        // The sizes chain-tx's CONTROL_CHANGE_STATE_BYTES counts: a change
        // with no policy and 15 co-signers, 421 bytes, whether PENDING or
        // LAPSED; a new ControlPending holding one, 68.
        for (status, reason, lapsed_ms) in [(ControlChange::PENDING, 0, 0), (ControlChange::LAPSED, 10, u64::MAX)] {
            let c = ControlChange {
                principal_id: [1; 32],
                kind: 2,
                proposer: [2; 20],
                wallet: [5; 20],
                due_ms: u64::MAX,
                policy: None,
                cosigners: vec![[8; 20]; 15],
                status,
                reason,
                lapsed_ms,
                signer_key: [9; 20],
                path: ControlChange::PATH_IDENTITY,
                flags: 0,
                delegate_seqs: Vec::new(),
            };
            let v = chain_state::records::encode_value(fam::CONTROL_CHANGE, c.to_fields()).unwrap();
            assert_eq!(v.len(), 421);
            // Rule version 19: flagged, its flags byte and the empty list's
            // 4 bytes more, 426; with a number for each of 16 signers, 8
            // bytes each, 554.
            let flagged = ControlChange { flags: 1, ..c.clone() };
            let most = ControlChange { flags: 3, delegate_seqs: vec![2; 16], ..c };
            for (c, len) in [(flagged, 426), (most, 554)] {
                let (version, f) = c.later().expect("version 2");
                let v = chain_state::records::encode_value_in(fam::CONTROL_CHANGE, version, f).unwrap();
                assert_eq!(v.len(), len);
                assert_eq!(crate::typed::from_value::<ControlChange>(&v).unwrap(), c);
            }
        }
        let one = ControlPending { changes: vec![[1; 32]], proposers: vec![[3; 20]], lapsed: vec![] };
        assert_eq!(chain_state::records::encode_value(fam::CONTROL_PENDING, one.to_fields()).unwrap().len(), 68);
        check(EverydaySpend { used: 6, at_ms: 7 });
        check(CoSpend { used: 8, at_ms: 9 });
        let p = Proposal {
            account: [1; 32],
            non_member_creator: [2; 32],
            rule_version: 1,
            op_type: 0x0901,
            action: BalanceTransfer {
                asset_id: [3; 32],
                amount: 9,
                recipient_kind: 2,
                recipient: [4; 32],
                memo: [0; 32],
            },
            policy_hash: [5; 32],
            snapshot_day: 6,
            wallet_root: [7; 32],
            snapshot_total: 8,
            created_ms: 9,
            expires_ms: 10,
            queued_ms: 11,
            status: Proposal::OPEN,
            member_bits: 0b101,
            sums: vec![WeightSum { sum: 12, count: 1 }],
            approvals: 2,
        };
        check(p);
    }

    #[test]
    fn a_policy_record_with_and_without_a_change_waiting() {
        let names: Vec<_> =
            chain_state::records::family(fam::ACCOUNT_POLICY).unwrap().value_fields().iter().map(|(n, _)| *n).collect();
        assert_eq!(AccountPolicy::FIELDS, names.as_slice());
        for pending in
            [None, Some(PendingPolicy { kind: PendingPolicy::WEAKENING, policy: policy(2), applies_at_ms: 5 })]
        {
            let r = AccountPolicy { policy: policy(1), pending, seq: 4 };
            let f = r.to_fields();
            assert!(chain_state::records::encode_value(fam::ACCOUNT_POLICY, f.clone()).is_ok());
            assert_eq!(AccountPolicy::from_fields(&f), Some(r));
        }
    }
}
