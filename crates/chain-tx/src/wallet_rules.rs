//! Rules on any wallet (rule version 9, Thu 3 Dec, proposed: DESIGN B4 and
//! B5; the reference, "Passkeys and native
//! wallets"): Policy version 2 on an ADDRESS account, the class table of
//! a wallet's operations, the EVERYDAY bucket, the lock, the recovery delay
//! and its starters, and step 9's judgement of who signed for a wallet W
//! with a policy. What is here needs no state: chain-exec reads
//! `AccountPolicy[ADDRESS W]`, `EverydaySpend[W]`, W's balance and the
//! Receivables, and hands them in.
//!
//! - **Policy version 2** (`WalletPolicy`): 1.9's members and flat rules,
//!   members of kind 1 WALLET (any key type's key address) or 3 HELPER
//!   (kinds 2 and 4 wait for rule version 10), classes 1 MONEY to 5 STOP,
//!   direct mode only, a `dailyLimit` below 2^96 and a `recoveryDelayDays`
//!   from 2 to 30. No helper in a MONEY or EVERYDAY rule, and the POLICY
//!   rule satisfiable by non-helpers alone (`WalletPolicy::check`, step 6,
//!   0x010D detail 0).
//! - **Operations.** POLICY_SET and RECOVERY_START at opVersion 2
//!   (`Op::PolicySet2`, `Op::RecoveryStart2`, the latter with a signed
//!   `starters` bitmask over the policy in force's member indexes), and
//!   WALLET_LOCK (0x0140, `Op::WalletLock`), each with principal zero and
//!   `keyId` W. POLICY_CANCEL keeps opVersion 1 and with principal zero
//!   acts on W's record.
//! - **Who signs** (`judge`): every role-0 and role-2 signer a member
//!   (0x0205); a HELPER only on POLICY_SET, RECOVERY_START, POLICY_CANCEL
//!   and WALLET_LOCK (0x0205); the class from the table (`wallet_op`); the
//!   lock (0x0216) and the bucket (0x0217) for EVERYDAY; the minimal-set
//!   rule (0x0212); lanes 8 to 15 only for signers that meet POLICY,
//!   RECOVERY or STOP (0x0212, header field 6); the tip rule (0x0213); and
//!   whether the daily fee allowance counts the transaction.
//! - **The lock** (`LockRecord`): any one member locks at once, lapsing
//!   after 7 days unless signers meeting MONEY confirmed it; a lapsed
//!   locker waits 7 days on `lockCooldown`; UNLOCK needs MONEY; a lock or
//!   unlock that changes nothing is LOCK_REFUSED (0x0218).
//!
//! The Rule 9 registry assigns operation 0x0140, signature role 6
//! NEW_SIGNER, family 0x0131 EverydaySpend, schedule key 0x0690
//! everydayReserve, and codes 0x0216, 0x0217, 0x0218 and 0x2212, which
//! codes.rs lists.

use crate::codes::{self, Reject};
use crate::envelope::Admitted;
use crate::hash::{word_address, B32};
use crate::header::{TxHeader, ROLE_COSIGNER, ROLE_SIGNER};
use crate::market_ops;
use crate::ops::{budget, code, use_case, CapabilityGrant, Op};
use crate::params::{key_type, Param, KEYS_WALLET_RULES};
use crate::rules::Rules;
use crate::schema::{registry, EncodeError, Ty, Value};
use crate::shared::{
    self, class, node, Limits, Policy, PolicyFault, PolicyNode, MAX_POLICY_BYTES, MEMBER_HELPER, MEMBER_WALLET,
};
use crate::versions::Definition;

/// WALLET_LOCK's opType (spec lane A).
pub const WALLET_LOCK: u16 = 0x0140;
/// The opVersion of POLICY_SET and RECOVERY_START that carries Policy
/// version 2.
pub const OP_VERSION_2: u16 = 2;
/// Policy version 2.
pub const POLICY_VERSION_2: u8 = 2;
/// Signature role 6 NEW_SIGNER (spec lane A; role 5 is F2/F3's
/// MERGE_SOURCE): a new member's key proving
/// itself on a POLICY_SET or RECOVERY_START.
pub const ROLE_NEW_SIGNER: u8 = 6;

/// The wallet rules' result codes, codes.rs's (the registry's rows for
/// rule version 9): 0x0216, 0x0217 and 0x0218 step 9's, 0x2212 the
/// handlers'.
pub use crate::codes::{LOCK_REFUSED, OVER_DAILY_LIMIT, POLICY_ON_MEMBER, WALLET_LOCKED};

/// WALLET_LOCK's actions.
pub const LOCK: u8 = 1;
pub const UNLOCK: u8 = 2;

/// A day, in ms.
pub const DAY_MS: u64 = 86_400_000;
/// An unconfirmed lock lapses this long after it is set.
pub const LOCK_LAPSE_MS: u64 = 7 * DAY_MS;
/// A locker whose lock lapsed waits this long before it locks again.
pub const LOCK_COOLDOWN_MS: u64 = 7 * DAY_MS;
/// `recoveryDelayDays`' bounds (step 6).
pub const MIN_RECOVERY_DELAY_DAYS: u16 = 2;
pub const MAX_RECOVERY_DELAY_DAYS: u16 = 30;
/// `dailyLimit` stays below 2^96, so `dailyLimit x elapsed` fits a u128.
pub const DAILY_LIMIT_BOUND: u128 = 1 << 96;
/// `everydayReserve`'s entry value (key 0x0690, `ENTRY`; step 9 reads the
/// rule set's, `Rules::everyday_reserve`): what an EVERYDAY payment leaves
/// in W after it and its fee, 1 of the currency, so a phone thief cannot
/// empty the wallet below what the backup's LOCK, RECOVERY_START and
/// POLICY_CANCEL cost.
pub const EVERYDAY_RESERVE: u128 = 1_000_000_000_000_000_000;
/// everydayReserve's bound in a valid rule set (the safety audit): from 1
/// base unit to 100 of the currency. 0 would let a phone thief empty the
/// wallet; much more would leave a wallet that cannot pay a daily fee.
pub const EVERYDAY_RESERVE_MAX: u128 = 100 * EVERYDAY_RESERVE;

/// Whether `v` is a valid everydayReserve: 1 to `EVERYDAY_RESERVE_MAX`.
pub const fn everyday_reserve_valid(v: u128) -> bool {
    v >= 1 && v <= EVERYDAY_RESERVE_MAX
}
/// The default bounds of an EVERYDAY CAPABILITY_GRANT (B4's class table):
/// its operations, a FEE budget of at most 10 of the currency [proposed],
/// and an end within 90 days of its start.
pub const EVERYDAY_GRANT_OPS: [u16; 4] =
    [code::PROFILE_REPLACE, code::RATING_SET, code::VOTE_SET, code::POLL_BALLOT_SET];
pub const EVERYDAY_GRANT_FEE_MAX: u128 = 10 * EVERYDAY_RESERVE;
pub const EVERYDAY_GRANT_MS: u64 = 90 * DAY_MS;
/// `lockCooldown`'s CE bound: one entry per member at most.
pub const MAX_LOCK_COOLDOWN: u32 = 16;
/// A Policy version 2's CE bytes, the spec's 1,750 (DESIGN B4, draft 3),
/// `soloStop` included. AccountPolicy's `schemaVersion` 2 value holds a
/// policy in force, a pending one, the lock, `lockCooldown` and
/// `lastSoloStopMs`: 4 + P + (1 + 1 + P + 8) + 8 + (1 + 20 + 1 + 8 + 8) +
/// (4 + 16 x 28) + 8 = 2P + 520 bytes, at most 4,020, within 4.1's 4,096.
pub const MAX_POLICY2_BYTES: usize = 1_750;
/// AccountPolicy's `schemaVersion` 2 value at its largest, and step 9's
/// read of it at 12 RU a byte (`work::POLICY_READ_PER_BYTE`), 48,240.
pub const WALLET_POLICY_VALUE_MAX_BYTES: u64 = 4_020;
pub const WALLET_POLICY_READ_MAX: u64 = crate::work::POLICY_READ_PER_BYTE * WALLET_POLICY_VALUE_MAX_BYTES;
/// `soloStop`'s value for none.
pub const SOLO_STOP_NONE: u8 = 255;
/// How often the `soloStop` member may stop a recovery alone (safety row
/// E13): once in 30 days.
pub const SOLO_STOP_EVERY_MS: u64 = 30 * DAY_MS;
/// The envelope's worst state for one NEW_SIGNER entry: its Receivable.
pub const NEW_SIGNER_STATE_BYTES: u64 = 90;

/// The operations a HELPER may sign (B4): the four that touch the rules.
pub const HELPER_OPS: [u16; 4] = [code::POLICY_SET, code::RECOVERY_START, code::POLICY_CANCEL, WALLET_LOCK];

/// Policy version 2's limits as 1.9's check reads them: version 2, members
/// of kind WALLET or HELPER (ACCOUNT and HELPER_ACCOUNT wait for rule
/// version 10), classes 1 to 5.
const LIMITS_V2: Limits = Limits {
    version: POLICY_VERSION_2,
    kinds: &[MEMBER_WALLET, MEMBER_HELPER],
    classes: &[class::MONEY, class::POLICY, class::RECOVERY, class::EVERYDAY, class::STOP],
};

/// `Policy v2 = (uint8 version (2), list<PolicyMember> members, list<PolicyNode>
/// nodes, uint128 dailyLimit, uint16 recoveryDelayDays, uint8 soloStop)`:
/// 1.9's policy and its three new fields. `policy.version` is 2.
/// `soloStop` (safety row E13) is a non-helper member's index that may stop
/// a pending RECOVERY alone, at most once in 30 days, or 255 for none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletPolicy {
    pub policy: Policy,
    pub daily_limit: u128,
    pub recovery_delay_days: u16,
    pub solo_stop: u8,
}

/// Why a Policy version 2 breaks its limits (step 6, 0x010D detail 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalletFault {
    /// One of 1.9's limits, under version 2's kinds and classes.
    Policy(PolicyFault),
    /// A node other than MEMBER, ALL, ANY and AT_LEAST: a wallet acts in
    /// direct mode only.
    NotDirect,
    /// `dailyLimit` of 2^96 or more.
    DailyLimit,
    /// `recoveryDelayDays` outside 2 to 30.
    RecoveryDelay,
    /// A MEMBER node of a MONEY or EVERYDAY rule names a HELPER.
    HelperInMoney,
    /// The POLICY rule cannot be met without a HELPER.
    PolicyNeedsHelper,
    /// `soloStop` neither 255 nor a non-helper member's index.
    SoloStop,
    /// Over `MAX_POLICY2_BYTES` CE bytes.
    Size,
}

fn uint(v: &Value) -> Option<u128> {
    v.as_uint()
}

impl WalletPolicy {
    /// A version-2 policy of these members and rules (`Policy::from_rules`'s
    /// order), with its daily limit and recovery delay, and no `soloStop`.
    pub fn from_rules(
        members: Vec<shared::PolicyMember>,
        rules: Vec<(u8, Vec<PolicyNode>)>,
        daily_limit: u128,
        recovery_delay_days: u16,
    ) -> WalletPolicy {
        let mut policy = Policy::from_rules(members, rules);
        policy.version = POLICY_VERSION_2;
        WalletPolicy { policy, daily_limit, recovery_delay_days, solo_stop: SOLO_STOP_NONE }
    }

    /// The policy with member `i` as its `soloStop` (255: none).
    pub fn with_solo_stop(self, i: u8) -> WalletPolicy {
        WalletPolicy { solo_stop: i, ..self }
    }

    /// The six fields as schema values: POLICY_SET's opVersion 2 body.
    pub fn fields(&self) -> Vec<Value> {
        let mut f = self.policy.fields();
        f.push(Value::Uint(self.daily_limit));
        f.push(Value::Uint(self.recovery_delay_days.into()));
        f.push(Value::Uint(self.solo_stop.into()));
        f
    }

    /// The `soloStop` member's key address and kind, if there is one.
    pub fn solo_member(&self) -> Option<([u8; 20], u8)> {
        let m = self.policy.members.get(usize::from(self.solo_stop))?;
        word_address(&m.id).map(|a| (a, m.kind))
    }

    /// The `Policy2` struct value.
    pub fn to_value(&self) -> Value {
        Value::Struct(self.fields())
    }

    /// A policy from at least its six fields' values; any further field
    /// is the caller's (RECOVERY_START's `starters`).
    pub fn from_fields(f: &[Value]) -> Option<WalletPolicy> {
        if f.len() < 6 {
            return None;
        }
        Some(WalletPolicy {
            policy: Policy::from_fields(&f[..3])?,
            daily_limit: uint(&f[3])?,
            recovery_delay_days: uint(&f[4])?.try_into().ok()?,
            solo_stop: uint(&f[5])?.try_into().ok()?,
        })
    }

    pub fn from_value(v: &Value) -> Option<WalletPolicy> {
        let f = v.as_struct()?;
        (f.len() == 6).then_some(())?;
        WalletPolicy::from_fields(f)
    }

    /// CE of the `Policy2` struct.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        registry().encode_vec(&Ty::Struct("Policy2"), &self.to_value())
    }

    /// Step 6's limits (B4): 1.9's under version 2's kinds and classes,
    /// direct mode, `dailyLimit` below 2^96, `recoveryDelayDays` from 2 to
    /// 30, no HELPER in a MONEY or EVERYDAY rule, the POLICY rule met by
    /// the non-helper members together, and at most `MAX_POLICY2_BYTES`.
    /// EVERYDAY and STOP are optional, as RECOVERY is.
    pub fn check(&self, rules: &Rules) -> Result<(), WalletFault> {
        self.policy.check_limits(rules, &LIMITS_V2).map_err(WalletFault::Policy)?;
        let direct = |n: &PolicyNode| matches!(n.op, node::MEMBER | node::ALL | node::ANY | node::AT_LEAST);
        if !self.policy.nodes.iter().all(direct) {
            return Err(WalletFault::NotDirect);
        }
        if self.daily_limit >= DAILY_LIMIT_BOUND {
            return Err(WalletFault::DailyLimit);
        }
        if !(MIN_RECOVERY_DELAY_DAYS..=MAX_RECOVERY_DELAY_DAYS).contains(&self.recovery_delay_days) {
            return Err(WalletFault::RecoveryDelay);
        }
        for n in &self.policy.nodes {
            let names_helper = n.op == node::MEMBER && n.arg.first().is_some_and(|&k| self.is_helper(usize::from(k)));
            if names_helper && matches!(n.class, class::MONEY | class::EVERYDAY) {
                return Err(WalletFault::HelperInMoney);
            }
        }
        if !self.meets(class::POLICY, self.non_helpers()) {
            return Err(WalletFault::PolicyNeedsHelper);
        }
        let solo = usize::from(self.solo_stop);
        if self.solo_stop != SOLO_STOP_NONE && (solo >= self.policy.members.len() || self.is_helper(solo)) {
            return Err(WalletFault::SoloStop);
        }
        match self.encode() {
            Ok(b) if b.len() <= MAX_POLICY2_BYTES && b.len() <= MAX_POLICY_BYTES => Ok(()),
            _ => Err(WalletFault::Size),
        }
    }

    /// Whether member `i` is a HELPER.
    pub fn is_helper(&self, i: usize) -> bool {
        self.policy.members.get(i).is_some_and(|m| m.kind == MEMBER_HELPER)
    }

    /// The set of every non-helper member, bit i for member i.
    pub fn non_helpers(&self) -> u16 {
        (0..self.policy.members.len().min(16)).filter(|&i| !self.is_helper(i)).fold(0, |s, i| s | 1 << i)
    }

    /// The set of every HELPER member.
    pub fn helpers(&self) -> u16 {
        (0..self.policy.members.len().min(16)).filter(|&i| self.is_helper(i)).fold(0, |s, i| s | 1 << i)
    }

    /// The index of the member at key address `a`, of either kind.
    pub fn member_index(&self, a: &[u8; 20]) -> Option<usize> {
        self.policy.member_index(a)
    }

    /// The member at key address `a` and its kind.
    pub fn member(&self, a: &[u8; 20]) -> Option<(usize, u8)> {
        self.member_index(a).map(|i| (i, self.policy.members[i].kind))
    }

    /// A class's rule, if the policy has one.
    pub fn rule(&self, class: u8) -> Option<&[PolicyNode]> {
        self.policy.rule(class).map(|r| r.nodes)
    }

    /// The class that stops a waiting change: STOP when the policy has a
    /// STOP rule, else POLICY (1.9).
    pub fn stop_class(&self) -> u8 {
        if self.rule(class::STOP).is_some() {
            class::STOP
        } else {
            class::POLICY
        }
    }

    /// Whether the members of `set` meet a class's rule as it stands; false
    /// for a class with no rule.
    pub fn meets(&self, class: u8, set: u16) -> bool {
        self.rule(class).is_some_and(|r| shared::evaluate(r, set, None))
    }

    /// Whether they meet it by the minimal-set rule (1.9).
    pub fn meets_minimal(&self, class: u8, set: u16) -> bool {
        self.rule(class).is_some_and(|r| shared::minimal_set_ok(r, set))
    }

    /// The members of `signers` as a set, ignoring any signer that is no
    /// member: what "does this wallet's participation meet its rule"
    /// counts (`rule_met`).
    pub fn set_of(&self, signers: &[[u8; 20]]) -> u16 {
        signers.iter().filter_map(|a| self.member_index(a)).filter(|&k| k < 16).fold(0, |s, k| s | 1 << k)
    }

    /// Whether member `i` is named by a MEMBER node of a class's rule.
    pub fn names(&self, class: u8, i: usize) -> bool {
        self.rule(class).is_some_and(|r| r.iter().any(|n| n.op == node::MEMBER && n.arg.first() == Some(&(i as u8))))
    }

    /// The shared function every caller that asks "does this wallet's
    /// participation meet its rule for this class" uses (B5): rule #3
    /// (F5), IDENTITY_MERGE's entries and, from rule version 10, ACCOUNT
    /// members. `signers` are key addresses that signed; those that are no
    /// members count for nothing. EVERYDAY is met by signers meeting MONEY,
    /// or EVERYDAY while the wallet is not `locked`; STOP by the STOP rule,
    /// or POLICY without one; any other class by its own rule. Evaluated as
    /// the rule stands, not by the minimal-set rule: a caller that needs a
    /// minimal set checks it over the whole transaction.
    pub fn rule_met(&self, class: u8, signers: &[[u8; 20]], locked: bool) -> bool {
        let set = self.set_of(signers);
        match class {
            class::EVERYDAY => self.meets(class::MONEY, set) || (!locked && self.meets(class::EVERYDAY, set)),
            class::STOP => self.meets(self.stop_class(), set),
            c => self.meets(c, set),
        }
    }
}

/// RECOVERY_START at opVersion 2: the new policy, and `starters`, the
/// members of the policy in force who start it, bit i for member i. The
/// body is signed, so a relay cannot drop a starter's signature to change
/// the delay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryStart2 {
    pub policy: WalletPolicy,
    pub starters: u16,
}

impl RecoveryStart2 {
    pub fn fields(&self) -> Vec<Value> {
        let mut f = self.policy.fields();
        f.push(Value::Uint(self.starters.into()));
        f
    }

    pub fn from_fields(f: &[Value]) -> Option<RecoveryStart2> {
        (f.len() == 7).then_some(())?;
        Some(RecoveryStart2 { policy: WalletPolicy::from_fields(&f[..6])?, starters: uint(&f[6])?.try_into().ok()? })
    }
}

/// WALLET_LOCK's body: 1 LOCK, 2 UNLOCK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalletLock {
    pub action: u8,
}

/// The step-6 rules of the row's bodies (`Op::check`): principal zero for
/// every one (else 0x020C naming header field 2); a policy within Policy
/// version 2's limits (0x010D, detail 0); `starters` not empty (0x010D,
/// field 6); a lock's action 1 or 2 (0x010A, field 1).
pub fn check_op(op: &Op, h: &TxHeader, rules: &Rules) -> Result<(), Reject> {
    let zero = || {
        if h.principal == crate::hash::ZERO32 {
            Ok(())
        } else {
            Err(Reject::header(codes::PRE_IDENTITY_OP, 2))
        }
    };
    match op {
        Op::PolicySet2(p) => {
            zero()?;
            p.check(rules).map_err(|_| Reject::new(codes::FIELD_RULE))
        }
        Op::RecoveryStart2(r) => {
            zero()?;
            r.policy.check(rules).map_err(|_| Reject::new(codes::FIELD_RULE))?;
            if r.starters == 0 {
                return Err(Reject::field(codes::FIELD_RULE, 6, 0));
            }
            Ok(())
        }
        Op::WalletLock(l) => {
            zero()?;
            if !matches!(l.action, LOCK | UNLOCK) {
                return Err(Reject::field(codes::BAD_ENUM, 1, 0));
            }
            Ok(())
        }
        // POLICY_SET and RECOVERY_START at opVersion 1 stay an identity's
        // or a shared account's: principal zero is opVersion 2's. Before
        // the row, step 5 refuses principal zero for both already.
        Op::PolicySet(_) | Op::RecoveryStart(_) if h.principal == crate::hash::ZERO32 && rules.wallet_policies() => {
            Err(Reject::header(codes::PRE_IDENTITY_OP, 2))
        }
        _ => Ok(()),
    }
}

// ------------------------------------------------------------ the classes

/// What an operation of a wallet with a policy needs (B4's class table),
/// from the operation and its body. A currency payment's class follows
/// its signers: EVERYDAY within the bucket when they meet EVERYDAY alone,
/// MONEY when they meet MONEY.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalletOp {
    /// An everyday operation: EVERYDAY, or MONEY.
    Everyday,
    /// A payment of `amount` of the currency out of W: BALANCE_TRANSFER,
    /// from rule version 11 ESCROW_CREATE's `initialAmount` and
    /// ESCROW_FUND's `amount`, and from rule version 18 BATCH_TRANSFER's
    /// outputs' sum. EVERYDAY within the bucket, or MONEY for any
    /// amount. `field` is the body field that carries the amount, counted
    /// from 1 (BALANCE_TRANSFER's 2), which a payment over the bucket or
    /// the reserve names (0x0217, `payment_within`).
    Payment {
        amount: u128,
        field: u32,
    },
    Money,
    Policy,
    Recovery,
    /// POLICY_CANCEL: STOP, or POLICY without a STOP rule.
    Stop,
    /// WALLET_LOCK with LOCK: any one member alone, or signers meeting
    /// MONEY, which confirm it.
    Lock,
    /// WALLET_LOCK with UNLOCK: MONEY.
    Unlock,
    /// CAPABILITY_REVOKE and DELEGATION_REVOKE, from rule version 10 the
    /// identity extras' DELEGATION_MANAGER_REVOKE and DELEGATION_RENOUNCE,
    /// which take DELEGATION_REVOKE's class, from rule version 11
    /// FEE_SPONSOR_REVOKE, with messaging devices MLS_DEVICE_REMOVE, and
    /// with private groups PRIVATE_GROUP_PAYER_SET at cap 0, which only
    /// narrows a standing permission to spend: any one non-helper member,
    /// locked or not, or signers meeting MONEY.
    Revoke,
    /// PROPOSAL_APPROVE at opVersion 3 (rule version 15, proposed), a member
    /// approval of a shared account's proposal: W's rule for `class`, the
    /// class W's own table gives the approved action when W co-signs it in
    /// direct mode (`proposal_actions::approval_class`, which reads
    /// `envelope::wallet_class`, the co-sign path's): MONEY for a payment of
    /// S's money, never W's EVERYDAY bucket; POLICY for S's POLICY_SET;
    /// RECOVERY for S's RECOVERY_START, by the rule's minimal set, never
    /// W's own recovery's starters; STOP for S's POLICY_CANCEL, or POLICY
    /// without a STOP rule, with no solo stop. By the minimal-set rule
    /// (`envelope::member_minimal`); the lock bars none of these classes.
    /// WITHDRAW and CLOSE take the same class.
    Approve {
        class: u8,
    },
}

/// The rule-version-7 operations of groups, waves and decisions, which a
/// wallet's EVERYDAY rule governs (B4); rule version 12's model list
/// (6529 AI's part A): listing a model and withdrawing a listing move no
/// money, so the phone alone signs them under a default policy. Step 1
/// refuses the list's two under a rule set that doesn't run them, so they
/// reach this table only from rule version 12. Rule version 17's
/// SUBMISSION_EDIT is EVERYDAY as the submission it replaces (P61,
/// "Submission edits: rule version 17"). Row 17 opens it. And rule version
/// 18's KEY_EPOCH_COMMIT in its joiner form and KEY_EPOCH_REPAIR ("Private
/// groups", "Who signs under a policy": a reader joining and a member
/// repairing a group, no money moved). Curation operations, including the proposed
/// public post reference, arrange items and move no money. Step 1
/// refuses each until a rule set opens it.
const EVERYDAY_OPS: [u16; 33] = [
    code::PROFILE_REPLACE,
    code::RATING_SET,
    code::PENDING_CLAIM,
    code::GROUP_CREATE,
    code::GROUP_REPLACE,
    code::ROLE_GRANT,
    code::ROLE_REVOKE,
    code::WAVE_CREATE,
    code::WAVE_POLICY_REPLACE,
    code::WAVE_CLOSE,
    code::MODERATION_DECIDE,
    code::WAVE_PAUSE_SET,
    code::WAVE_PAUSE_REMOVE,
    code::DECISION_OPEN,
    code::SUBMISSION_CREATE,
    code::SUBMISSION_WITHDRAW,
    code::VOTE_SET,
    code::POLL_CREATE,
    code::POLL_BALLOT_SET,
    code::SETTLEMENT_REQUEST,
    code::VOTE_RELEASE,
    code::DECISION_CREATE,
    code::DECISION_ARCHIVE,
    code::MODEL_REGISTER,
    code::MODEL_WITHDRAW,
    code::SUBMISSION_EDIT,
    code::CURATION_CREATE,
    code::CURATION_REPLACE,
    code::CURATION_CLOSE,
    code::CURATION_ENTRY_SET,
    code::CURATION_POST_SET,
    // P61's private groups, at rule version 18 (the tests' PRIVATE_GROUPS
    // pins them before a row runs them). KEY_EPOCH_COMMIT is a wallet's in
    // its joiner form alone: the epoch key's commit never reaches a policy.
    // Neither gives a key a right the identity has not granted. A joiner's
    // external commit names p and members check it as any entry (P61
    // "Private groups", KEY_EPOCH_COMMIT's joiner form), so
    // its leaf passes P35 §2.3's authentication service only for a device
    // whose ACTIVE record holds its signature key ("Messaging devices and
    // records: rule version 15"): a device that MLS_DEVICE_SET, POLICY,
    // registered. A repair adds no reader: p is already a manager or a
    // reader (KEY_EPOCH_REPAIR's check 2), and its effects only rewind the
    // epoch and hand the commit key to p, whose device then commits epoch m.
    code::KEY_EPOCH_COMMIT,
    code::KEY_EPOCH_REPAIR,
];

/// The class of each operation whose body does not change it (P61 1.29,
/// "What each operation needs"): every operation the rows to rule version
/// 9 run that `wallet_op`'s body-aware arms leave, at the class 0.31.0
/// gives it, the default POLICY written out, and PAYOUT_SET, which 1.29's
/// table names MONEY; and the operations of the rows after them, each at
/// its own row's class. An operation in neither has no class, and step 9
/// refuses it (`judge`): a row that opens an operation names its class
/// here, or no wallet with a policy signs it. An operation no row runs
/// and 1.29 doesn't name has no row here, so the row that opens it must
/// name its class.
///
/// Rule version 10's, as 1.29's list of them names them: PROPOSAL_CREATE,
/// PROPOSAL_APPROVE and PROPOSAL_EXECUTE POLICY; the pTDH row's four
/// POLICY, as its section names no other class (from rule version 12
/// `CLASSES_ROW12` gives PTDH_REVOKE and PTDH_RATE their own); the
/// identity extras'
/// DELEGATION_MANAGER_REVOKE and DELEGATION_RENOUNCE a revoke, the class of
/// DELEGATION_REVOKE, and IDENTITY_EXIT, DELEGATION_MANAGER_SET and
/// HANDLE_RELEASE POLICY ("Identity extras: rule version 10"); and the AI
/// row's PROVIDER_REGISTER, PROVIDER_UPDATE and SERVING_GRANT POLICY ("6529
/// AI's providers: rule version 10"). The identity merges' two and the
/// profile statements' two are named in `wallet_op`'s arms instead:
/// PROFILE_STATEMENT_SET's class reads its body, and IDENTITY_MERGE,
/// IDENTITY_MERGE_STEP and PROFILE_STATEMENT_REMOVE sit beside it there,
/// by code, as their rows wrote them. Rule version 12's created assets
/// (P61 1.18): ASSET_BURN MONEY, as units leave the wallet, and
/// ASSET_CREATE and ASSET_MINT MONEY, as 1.9 classes them for an
/// identity's policy (`shared::class_of`), when the wallet signs them for
/// its identity.
///
/// Rule version 13's (proposed), as P61 1.20 names them:
/// EXTERNAL_CHECKPOINT_SUBMIT and EXTERNAL_INPUT_SUBMIT POLICY. They move
/// no money and no rights, but POLICY keeps a wallet's rule as it stands:
/// one of its keys alone is refused (0x0212), its two owner keys pass, and
/// a helper signs neither (0x0205).
///
/// Rule version 19's pools (P61 "Pools"): POOL_CREATE and
/// POOL_ADD_LIQUIDITY MONEY, POOL_REMOVE_LIQUIDITY EVERYDAY; POOL_SWAP
/// reads its body (`wallet_op`).
///
/// The table reads no rule version. 1.29 refuses an operation no row
/// classes from rule version 10 and classes every operation of rule
/// versions 1 to 10 in its table or its own section. The table agrees
/// with that at every rule version only because every operation a row
/// up to rule version 10 runs is named here or in a body-aware arm, each
/// as 1.29 classes it. The tests hold both halves: the oracle test for
/// rule versions 1 to 9, the coverage test for every row and the rows
/// `composed()` builds.
pub const CLASSES: &[(u16, WalletOp)] = &[
    // What the rows to rule version 9 run, at 0.31.0's classes, and
    // PAYOUT_SET, MONEY in 1.29's table.
    (code::AWARD_DELIVERY_SET, WalletOp::Money),
    (code::AWARD_CLAIM, WalletOp::Money),
    (code::PAYOUT_SET, WalletOp::Money),
    (code::CAPABILITY_REVOKE, WalletOp::Revoke),
    (code::DELEGATION_REVOKE, WalletOp::Revoke),
    (code::RECOVERY_START, WalletOp::Recovery),
    (code::POLICY_CANCEL, WalletOp::Stop),
    (code::IDENTITY_CREATE, WalletOp::Policy),
    (code::NONCE_SKIP, WalletOp::Policy),
    (code::POLICY_SET, WalletOp::Policy),
    (code::SHARED_CREATE, WalletOp::Policy),
    (code::IDENTITY_JOIN, WalletOp::Policy),
    (code::IDENTITY_REMOVE, WalletOp::Policy),
    // Rule version 10's, as 1.29's list of them names them (above).
    (code::PROPOSAL_CREATE, WalletOp::Policy),
    (code::PROPOSAL_APPROVE, WalletOp::Policy),
    (code::PROPOSAL_EXECUTE, WalletOp::Policy),
    (code::PTDH_GRANT, WalletOp::Policy),
    (code::PTDH_REVOKE, WalletOp::Policy),
    (code::PTDH_END_SET, WalletOp::Policy),
    (code::PTDH_RATE, WalletOp::Policy),
    (code::DELEGATION_MANAGER_REVOKE, WalletOp::Revoke),
    (code::DELEGATION_RENOUNCE, WalletOp::Revoke),
    (code::IDENTITY_EXIT, WalletOp::Policy),
    (code::DELEGATION_MANAGER_SET, WalletOp::Policy),
    (code::HANDLE_RELEASE, WalletOp::Policy),
    (code::PROVIDER_REGISTER, WalletOp::Policy),
    (code::PROVIDER_UPDATE, WalletOp::Policy),
    (code::SERVING_GRANT, WalletOp::Policy),
    // Rule version 11's fee sponsors (P61 1.34): a standing commitment of
    // W's money, and its revoke, which only stops it.
    (code::FEE_SPONSOR_SET, WalletOp::Money),
    (code::FEE_SPONSOR_REVOKE, WalletOp::Revoke),
    // Rule version 12's, the created assets (above).
    (code::ASSET_CREATE, WalletOp::Money),
    (code::ASSET_MINT, WalletOp::Money),
    (code::ASSET_BURN, WalletOp::Money),
    // Rule version 12's 6529 NFT (P61 1.22): the five its identity signs,
    // MONEY as 1.9 classes them for p, also for the policy wallet that
    // signs for p; its wallet's own three are `wallet_op`'s arms.
    (code::COLLECTION_CREATE, WalletOp::Money),
    (code::WORK_CREATE, WalletOp::Money),
    (code::NFT_MINT, WalletOp::Money),
    (code::CREATOR_ACCEPT, WalletOp::Money),
    (code::CLASS_ADD, WalletOp::Money),
    // Rule version 18's content changes (`content`, proposed): an offer or
    // a freeze, and a power's renounce, MONEY, as 1.9 classes them for p
    // (P61 "6529 NFT content changes: rule version 18"); a cancel of a
    // pending act is a revoke, so one member undoes it, locked or not, or
    // signers that meet MONEY. A holding wallet's acceptance is
    // `wallet_op`'s arm.
    (code::POWER_RENOUNCE, WalletOp::Money),
    (code::CONTENT_SET, WalletOp::Money),
    (code::POWER_CANCEL, WalletOp::Revoke),
    // Rule version 13's (proposed), as P61 1.20 names them (above).
    (code::EXTERNAL_CHECKPOINT_SUBMIT, WalletOp::Policy),
    (code::EXTERNAL_INPUT_SUBMIT, WalletOp::Policy),
    // Messaging devices (rule version 18, proposed; P61 "Messaging devices
    // and records", "Wallet classes"): MLS_DEVICE_SET POLICY, the class
    // its own section names, since a device it adds can read the
    // identity's private messages; MLS_DEVICE_REMOVE the revoke exception,
    // as CAPABILITY_REVOKE has it, since removing a device only narrows.
    (code::MLS_DEVICE_SET, WalletOp::Policy),
    (code::MLS_DEVICE_REMOVE, WalletOp::Revoke),
    // P61's private groups, at rule version 18 ("Private groups", "Who
    // signs under a policy"): PRIVATE_GROUP_CREATE and PRIVATE_GROUP_RESTART
    // MONEY, each naming a payer with a cap, a standing permission to
    // spend; its EVERYDAY two are in EVERYDAY_OPS, PRIVATE_GROUP_PAYER_SET
    // reads its body (`wallet_op`), and KEY_EPOCH_PROPOSAL has no class: no
    // wallet signs it, since step 5 refuses every key type but 4. The
    // tests' PRIVATE_GROUPS pins them before a row runs them.
    (code::PRIVATE_GROUP_CREATE, WalletOp::Money),
    (code::PRIVATE_GROUP_RESTART, WalletOp::Money),
    // Rule version 18's bridge (P61 1.26, 1.29): what moves the wallet's
    // money out MONEY (1.23, 1.33); a refund POLICY, paying only the
    // destination state fixes (the transfer's holder), never one its body
    // names.
    (code::BRIDGE_LOCK, WalletOp::Money),
    (code::BRIDGE_BURN, WalletOp::Money),
    (code::BRIDGE_REFUND, WalletOp::Policy),
    // Rule version 18's decision export and delivery jobs (P61 1.31,
    // "Class", 1.29): DELIVERY_JOB_FUND moves the wallet's money out, so
    // MONEY; DECISION_EXPORT, DELIVERY_FEE_CLAIM and DELIVERY_JOB_SETTLE
    // POLICY, a class the section names, which keeps the rule such a
    // wallet has today until a later change.
    (code::DECISION_EXPORT, WalletOp::Policy),
    (code::DELIVERY_JOB_FUND, WalletOp::Money),
    (code::DELIVERY_FEE_CLAIM, WalletOp::Policy),
    (code::DELIVERY_JOB_SETTLE, WalletOp::Policy),
    // Rule version 19's pools (P61 "Pools"): POOL_CREATE and
    // POOL_ADD_LIQUIDITY MONEY, as two assets leave the wallet;
    // POOL_REMOVE_LIQUIDITY EVERYDAY, as no body names a recipient and both
    // assets come back to the wallet whose shares leave. POOL_SWAP reads
    // its body (`wallet_op`).
    (code::POOL_CREATE, WalletOp::Money),
    (code::POOL_ADD_LIQUIDITY, WalletOp::Money),
    (code::POOL_REMOVE_LIQUIDITY, WalletOp::Everyday),
];

/// `CLASSES`' rule version 12 rows (P61 1.29 with P65, `ptdh_classes`):
/// from the row whose definition calls `ptdh_classes::open`, each code
/// here takes this class in place of its `CLASSES` row, whatever its
/// body. PTDH_REVOKE is a revoke, as CAPABILITY_REVOKE and
/// DELEGATION_REVOKE are, so any one non-helper member, locked or not, or
/// signers that meet MONEY, take a loan back; PTDH_RATE is EVERYDAY, a
/// rating set with TDH already lent. PTDH_GRANT and PTDH_END_SET keep
/// their POLICY rows. The definition's flag picks these rows
/// (`fixed_class_in`, `Rules::ptdh_classes`), not the rule version, so a
/// composed row and rule set L follow their definitions.
pub const CLASSES_ROW12: &[(u16, WalletOp)] =
    &[(code::PTDH_REVOKE, WalletOp::Revoke), (code::PTDH_RATE, WalletOp::Everyday)];

/// What a wallet's class reads of an escrow (P61 1.33, rule version 11):
/// the Escrow that ESCROW_FUND, ESCROW_REFUND or ESCROW_CANCEL names, as
/// step 9 finds it, chain-exec's read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EscrowFacts {
    /// Its `assetId`.
    pub asset_id: B32,
    /// Whether its `refundTo` is W's own address.
    pub refund_to_wallet: bool,
}

/// The read of the Escrow an escrow operation's class needs (`escrow_read`):
/// not made, made and absent, or made and found. A class that needs the
/// read has none when it was not made, so a reader that forgot it is
/// refused (`class_or_refused`) rather than given MONEY.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscrowRead {
    /// No Escrow was read: an operation whose class reads none, or a
    /// reader that did not read it.
    NotRead,
    /// The Escrow was read and is absent: a fund, refund or cancel of it
    /// is MONEY.
    Absent,
    /// The Escrow was read: its facts.
    Found(EscrowFacts),
    /// CHANNEL_CLOSE_COOP's Channel (6529 AI's paid channels, rule version
    /// 15), read as an escrow's Escrow is: whether W is its provider, for
    /// whom the close is EVERYDAY. A Channel that is absent is `Absent`,
    /// MONEY.
    Channel { provider_is_wallet: bool },
}

/// The class table (B4, "What each operation needs, for a wallet with a
/// policy"), read from the operation and its body, at block time `t_ms`
/// (a grant's start, when its `notBefore` is 0), with `currency` the
/// currencyAsset in force. `None` for an operation no row names a class
/// for, which step 9 refuses (`judge`): the table fails closed.
///
/// - A first HANDLE_CLAIM, its `expectedCurrent` empty, is EVERYDAY, so
///   the phone alone names a new identity; a rename, which gives up a
///   name, stays POLICY. No grant claims: HANDLE_CLAIM is not among
///   `EVERYDAY_GRANT_OPS`, so a grant naming it is POLICY.
/// - A DELEGATION_SET of use case 1, 2 or 997 is MONEY, any other POLICY,
///   as rule versions 9 and 10 shipped. Step 9 judges by `wallet_op_in`,
///   under which use case 3 is MONEY from rule version 11.
/// - The 6529 NFT (rule version 12, P61 1.22): units leave W in
///   NFT_TRANSFER and NFT_BURN, MONEY. RECEIPT_ACCEPT only brings units
///   in: with no receipt fee it is EVERYDAY and, like PENDING_CLAIM, not
///   held by the lock (`judge`); with one it is a payment of the fee, held
///   by the lock.
/// - The 6529 NFT market (rule version 14, P61 1.23): a SELL listing
///   locks W's units, MONEY. A BUY holds its total and twice its maker fee
///   (rule M-P), a payment of that sum naming `unitPrice` (field 6) when it
///   pays in the currency, and MONEY otherwise or past the bound of an
///   amount; no row opens BUY yet. A fill of a SELL takes at most its
///   `limit` from W, the most it pays in all, its taker fee included: the
///   fill moves exactly `limit` to its escrow and nothing else of W's, so
///   it is a payment of `limit` naming it (field 4). A fill that delivers
///   a unit into an offer (`serial` above 0) gives W's units, and one
///   naming an order signed off the chain reads an order this table
///   cannot: MONEY. A stored order's side
///   and currency are not in the fill's body. Until a row opens BUY every
///   stored order is a SELL, and rule version 14 refuses a fill of an
///   order in another asset with nothing moved (0x3409); the row that
///   opens either classes it. ORDER_CANCEL only withdraws, a revoke.
///   ORDER_END is a queue item and has no class.
/// - Batch payments (rule version 18, P61 "Batch payments", the network
///   draft A, the draft rules): a BATCH_TRANSFER of the
///   currency is one payment of its outputs' sum, naming `outputs` (body
///   field 2), held to the bucket, the reserve and the lock as a
///   BALANCE_TRANSFER of that amount is. One whose sum passes u128, or of
///   another asset, is MONEY; step 6 refuses both first.
/// - The pools (rule version 19, P61 "Pools"): POOL_SWAP whose `assetIn`
///   is the currency is a payment of `amountIn`, field 3; any other asset
///   in is MONEY.
/// - Every other operation's class is its code's (`fixed_class`).
///
/// Rule 10 classifies IDENTITY_MERGE as POLICY. Every participating
/// wallet must sign under that class (`merges::entry_wallet_test`).
/// IDENTITY_MERGE_STEP is EVERYDAY. A step only advances a merge
/// that every wallet already signed. The profile statements
/// ("Profile statements: rule version 10", the reference): a
/// SET of a plain type, below 0x8000, is EVERYDAY, an identity's details; a
/// SET of a claim type, the wallet-only class from 0x8000
/// (`statements::WALLET_ONLY_FROM`), is POLICY, fail-closed by its code row,
/// so a key that meets EVERYDAY alone makes no claim for the wallet; a
/// REMOVE is EVERYDAY. The table reads no rule set: step 1 refuses each
/// under a rule set that doesn't run it, so its class applies only where it
/// runs.
///
/// PRIVATE_GROUP_PAYER_SET reads its body (P61 "Private groups", "Who
/// signs under a policy"): at cap 0 the
/// revoke exception, so any one member that is not a helper stops a
/// group's spending, locked or not; with a non-zero cap MONEY, a standing
/// permission to spend.
pub fn wallet_op(op: &Op, t_ms: u64, currency: &B32) -> Option<WalletOp> {
    if let Op::Devnet(body) = op {
        return body.wallet_class();
    }
    let class = match op {
        // BALANCE_TRANSFER's `amount` is body field 2.
        Op::BalanceTransfer(o) if o.asset_id == *currency => WalletOp::Payment { amount: o.amount, field: 2 },
        Op::BalanceTransfer(_) => WalletOp::Money,
        // Batch payments (rule version 18): a batch of the currency is one
        // payment of its outputs' sum, `outputs` body field 2.
        Op::BatchTransfer(o) => match o.sum() {
            Some(amount) if o.asset_id == *currency => WalletOp::Payment { amount, field: 2 },
            _ => WalletOp::Money,
        },
        Op::WalletLock(l) if l.action == LOCK => WalletOp::Lock,
        Op::WalletLock(_) => WalletOp::Unlock,
        // Delayed large payments (P61, rule version 17): a HOLD needs MONEY;
        // a CANCEL is a stop, by the STOP rule (POLICY without one) or by
        // MONEY (`judge`).
        Op::PaymentHold(h) if h.action == crate::holds::HOLD => WalletOp::Money,
        Op::PaymentHold(_) => WalletOp::Stop,
        Op::CapabilityGrant(g) if within_default_bounds(g, t_ms, currency) => WalletOp::Everyday,
        Op::CapabilityGrant(_) => WalletOp::Policy,
        Op::DelegationSet(d) if matches!(d.use_case, use_case::ALL | use_case::MINTING | use_case::PRIMARY_ADDRESS) => {
            WalletOp::Money
        }
        Op::DelegationSet(_) => WalletOp::Policy,
        Op::HandleClaim(h) if h.expected_current.is_empty() => WalletOp::Everyday,
        // Rule version 10's rows (P61): a plain statement first, then by code,
        // the identity merges' section and the profile statements', a claim
        // type's SET falling to POLICY.
        Op::ProfileStatementSet(o) if o.statement_type < crate::statements::WALLET_ONLY_FROM => WalletOp::Everyday,
        o if o.code() == code::IDENTITY_MERGE => WalletOp::Policy,
        o if o.code() == code::IDENTITY_MERGE_STEP => WalletOp::Everyday,
        o if o.code() == code::PROFILE_STATEMENT_SET => WalletOp::Policy,
        o if o.code() == code::PROFILE_STATEMENT_REMOVE => WalletOp::Everyday,
        // Rule version 12's identity validator seat ("Identity validator
        // seat: rule version 12"), POLICY as [12]'s class table gives it: an
        // arm, not a `CLASSES` row, since no row of the table runs it yet.
        o if o.code() == code::VALIDATOR_SEAT_SET => WalletOp::Policy,
        Op::HandleClaim(_) => WalletOp::Policy,
        Op::NftTransfer(_) | Op::NftBurn(_) => WalletOp::Money,
        // Rule version 18's (`content`): a unit's acceptance moves its
        // version, as a send moves the unit, MONEY.
        Op::ContentAccept(_) => WalletOp::Money,
        Op::ReceiptAccept(r) if r.fee == 0 => WalletOp::Everyday,
        // ReceiptAcceptBody(receiptId, fee): the fee is field 2.
        Op::ReceiptAccept(r) => WalletOp::Payment { amount: r.fee, field: 2 },
        // The BUY's escrow bound names `unitPrice`, field 6 (rule M-P).
        Op::OrderCreate(o) if o.side == market_ops::side::BUY && o.pay_asset == *currency => {
            buy_holds(o).map_or(WalletOp::Money, |amount| WalletOp::Payment { amount, field: 6 })
        }
        Op::OrderCreate(_) => WalletOp::Money,
        // `limit`, field 4, is the most the fill pays in all, its taker
        // fee included: the fill moves exactly `limit` to its escrow.
        Op::OrderFill(f) if f.serial == 0 && f.signed.is_empty() => WalletOp::Payment { amount: f.limit, field: 4 },
        Op::OrderFill(_) => WalletOp::Money,
        Op::OrderFill2(f, _) if f.serial == 0 && f.signed.is_empty() => WalletOp::Payment { amount: f.limit, field: 4 },
        Op::OrderFill2(..) => WalletOp::Money,
        Op::OrderCancel(_) => WalletOp::Revoke,
        // Rule version 15's rows (proposed, `proposal_actions`): a member
        // approval by its pair, none for a pair the table gives no class
        // (fail closed); PROPOSAL_EXECUTE at opVersion 3 EVERYDAY, as
        // opVersion 1 is from that row (`wallet_op_in`); PROPOSAL_CREATE at
        // opVersion 2 POLICY, by its code.
        Op::ProposalApprove3(o) => {
            return crate::proposal_actions::approval_class(&o.action, t_ms, currency)
                .map(|class| WalletOp::Approve { class })
        }
        Op::ProposalExecute3(_) => WalletOp::Everyday,
        // Rule version 19's NETWORK forms (proposed, `network`): the create
        // POLICY, as every PROPOSAL_CREATE is; the approve and the execute
        // EVERYDAY, since their sender adds no authority: an approval's
        // weight is its entries' own signatures.
        Op::NetworkCreate(_) => WalletOp::Policy,
        Op::ProposalApprove2(_) | Op::ProposalExecute2(_) => WalletOp::Everyday,
        // 6529 AI's paid channels (rule version 15, `ai_channels`): an
        // opening MONEY, a claim EVERYDAY; a close's class reads its Channel
        // (`wallet_op_with_escrow`), so it has none here.
        Op::ChannelOpen(_) => crate::ai_channels::OPEN_CLASS,
        Op::ChannelClaim(_) => crate::ai_channels::CLAIM_CLASS,
        Op::ChannelCloseCoop(_) => return None,
        // Founder-run champions (rule version 17, `champions`): marking a
        // champion and changing one change who controls an account, POLICY;
        // a pause alone only stops, as POLICY_CANCEL does, STOP; a store's
        // root moves no value, EVERYDAY.
        Op::ChampionCreate(_) => WalletOp::Policy,
        Op::ChampionUpdate(u) if crate::champions::pause_alone(u) => WalletOp::Stop,
        Op::ChampionUpdate(_) => WalletOp::Policy,
        Op::StoreRootSet(_) => WalletOp::Everyday,
        // Champion key creation (rule version 18, `champion_keys`):
        // releasing a champion starts its keys' terms, POLICY, as changing
        // one is. A list moves no value and grants nothing, and a node sends
        // it unattended in its turn, EVERYDAY, as a store's root is; it is
        // not among `EVERYDAY_GRANT_OPS`, so a grant naming it is POLICY.
        Op::ChampionRelease(_) => WalletOp::Policy,
        Op::ChampionList(_) => WalletOp::Everyday,
        Op::PrivateGroupPayerSet(o) if o.day_cap == 0 => WalletOp::Revoke,
        Op::PrivateGroupPayerSet(_) => WalletOp::Money,
        // The decision export (P61 1.28 "Decision export", rule version 18,
        // the draft rules): POLICY, whoever
        // owns the decision. Where a decision's results go is the
        // controller's setting, and an exported result acts on Ethereum, so
        // the wallet's POLICY rule signs it, P and B on the default policy,
        // never its EVERYDAY key alone (0x0212), and a helper never (0x0205).
        Op::DecisionExportSet(_) => WalletOp::Policy,
        // Contract wallets' approvals (rule version 18): APPROVAL_PROVE
        // moves no money but its fee, EVERYDAY.
        Op::ApprovalProve(_) => WalletOp::Everyday,
        // Rule version 19's pools (P61 "Pools"): a swap whose `assetIn` is
        // the currency is a payment of `amountIn`, its field 3, the most it
        // can take, so step 9 names field 3 when it is over the bucket or
        // the reserve and reads the wallet's EverydaySpend; any other asset
        // in is MONEY.
        Op::PoolSwap(o) if o.asset_in == *currency => WalletOp::Payment { amount: o.amount_in, field: 3 },
        Op::PoolSwap(_) => WalletOp::Money,
        // A contract wallet's delegate (rule version 19, proposed): the
        // renounce, signed by the delegate's own address, takes
        // DELEGATION_REVOKE's class where that address has rules, as
        // DELEGATION_RENOUNCE does: it only narrows, and a delegate can
        // always step down. The appointment is signed by a contract
        // wallet's own address account, which never has rules (exception
        // 6), so it has no class.
        Op::WalletDelegateRenounce(_) => WalletOp::Revoke,
        o => return fixed_class(o.code()),
    };
    Some(class)
}

/// What a BUY listing holds from W (rule M-P, as `check_create_open`
/// bounds it): its total at `unitPrice` and twice its maker fee at a full
/// fill; `None` past the bound of an amount.
fn buy_holds(o: &market_ops::OrderCreate) -> Option<u128> {
    let total = o.unit_price.checked_mul(u128::from(o.quantity))?;
    let fee = market_ops::fee(&o.maker_fee, total, o.quantity)?;
    total.checked_add(fee.checked_mul(2)?)
}

/// `wallet_op` with rule version 11's escrow (P61 1.33), `escrow` the
/// Escrow the operation's class reads (`escrow_read`), as step 9 finds it.
/// Anything that moves W's money out is a payment or MONEY, never POLICY.
/// ESCROW_CREATE's `initialAmount` (body field 4) and ESCROW_FUND's
/// `amount` (body field 2) are a payment when in the currency, MONEY
/// otherwise or when the fund's Escrow is absent; over the bucket or the
/// reserve the payment's refusal names that field. ESCROW_RELEASE pays the
/// escrow's payees: MONEY.
/// ESCROW_REFUND and ESCROW_CANCEL pay the escrow's `refundTo`: EVERYDAY
/// when that is W's own address, so everything goes back to W; MONEY
/// otherwise or when the Escrow is absent. A fund, refund or cancel whose
/// Escrow was not read (`EscrowRead::NotRead`) has no class. Every other
/// operation's class is `wallet_op`'s. `wallet_op` alone gives an escrow
/// operation no class, so a reader that has not read its Escrow refuses
/// it rather than guess.
pub fn wallet_op_with_escrow(op: &Op, t_ms: u64, currency: &B32, escrow: EscrowRead) -> Option<WalletOp> {
    let class = match op {
        Op::EscrowCreate(o) if o.asset_id == *currency => WalletOp::Payment { amount: o.initial_amount, field: 4 },
        Op::EscrowCreate(_) => WalletOp::Money,
        Op::EscrowFund(o) => match escrow {
            EscrowRead::NotRead => return None,
            EscrowRead::Found(e) if e.asset_id == *currency => WalletOp::Payment { amount: o.amount, field: 2 },
            _ => WalletOp::Money,
        },
        Op::EscrowRelease(_) => WalletOp::Money,
        Op::EscrowRefund(_) | Op::EscrowCancel(_) => match escrow {
            EscrowRead::NotRead => return None,
            EscrowRead::Found(e) if e.refund_to_wallet => WalletOp::Everyday,
            _ => WalletOp::Money,
        },
        // 6529 AI's paid channels (rule version 15): EVERYDAY for the
        // channel's provider, MONEY for its buyer, another wallet or no
        // channel (`ai_channels::close_class`).
        Op::ChannelCloseCoop(_) => return crate::ai_channels::close_class(escrow),
        _ => return wallet_op(op, t_ms, currency),
    };
    Some(class)
}

/// The rule version from which a wallet's DELEGATION_SET of use case 3
/// (airdrops) is MONEY, beside use cases 1, 2 and 997: the row that ships
/// it, rule version 11. Rule versions 9 and 10 class it POLICY, as they
/// shipped.
pub const AIRDROPS_MONEY_RULE_VERSION: u32 = 11;

/// The class step 9 judges a wallet's operation by under `rules`, the rule
/// set in force: `wallet_op_with_escrow`'s, but from rule version 11
/// (`AIRDROPS_MONEY_RULE_VERSION`) a DELEGATION_SET of use case 3 is
/// MONEY, as an identity's policy classes it (`envelope`'s
/// `policy_class`): pointing W's airdrops elsewhere moves W's money. The
/// one class that reads the rule version. Under a definition with
/// `ptdh_classes` (rule version 12) a code `CLASSES_ROW12` lists takes that
/// row's class (`fixed_class_in`); no body-aware arm reads those codes.
/// `None` stays `None`: the table fails closed.
pub fn wallet_op_in(op: &Op, t_ms: u64, rules: &Rules, escrow: EscrowRead) -> Option<WalletOp> {
    match op {
        Op::MixedRequest(o) if rules.accepts_op(code::MIXED_REQUEST, 1) && o.ordinary(rules) => {
            Some(WalletOp::Everyday)
        }
        Op::DelegationSet(d) if d.use_case == use_case::AIRDROPS && rules.version >= AIRDROPS_MONEY_RULE_VERSION => {
            Some(WalletOp::Money)
        }
        o if rules.ptdh_classes() && CLASSES_ROW12.iter().any(|(c, _)| *c == o.code()) => {
            fixed_class_in(o.code(), true)
        }
        // Rule version 15 (proposed, `proposal_actions`): PROPOSAL_EXECUTE
        // at opVersion 1 is EVERYDAY, as opVersion 3 is: executing adds no
        // authority, and it runs only what the approvals allow. POLICY
        // before.
        Op::ProposalExecute(_) if rules.proposal_actions() => Some(WalletOp::Everyday),
        _ => wallet_op_with_escrow(op, t_ms, &rules.currency_asset, escrow),
    }
}

/// The Escrow whose record an escrow operation's class reads
/// (`wallet_op_with_escrow`): ESCROW_FUND's, ESCROW_REFUND's and
/// ESCROW_CANCEL's `escrowId`. `None` for any other operation:
/// ESCROW_CREATE's class is its body's, and ESCROW_RELEASE is MONEY
/// whatever its escrow.
pub fn escrow_read(op: &Op) -> Option<B32> {
    match op {
        Op::EscrowFund(o) => Some(o.escrow_id),
        Op::EscrowRefund(o) => Some(o.escrow_id),
        Op::EscrowCancel(o) => Some(o.escrow_id),
        // 6529 AI's paid channels (rule version 15): a close's class reads
        // the Channel its `channelId` names, the same way
        // (`EscrowRead::Channel`).
        Op::ChannelCloseCoop(o) => Some(o.channel_id),
        _ => None,
    }
}

/// The class an operation code gives whatever its body: `EVERYDAY_OPS`'
/// EVERYDAY, else `CLASSES`'. `None` for a code neither lists.
pub fn fixed_class(op_type: u16) -> Option<WalletOp> {
    if EVERYDAY_OPS.contains(&op_type) {
        return Some(WalletOp::Everyday);
    }
    CLASSES.iter().find(|(c, _)| *c == op_type).map(|(_, w)| *w)
}

/// `fixed_class` under a definition with `ptdh_classes` (rule version
/// 12): a code `CLASSES_ROW12` lists takes that row's class; every other
/// code, and every code without the flag, `fixed_class`'s.
pub fn fixed_class_in(op_type: u16, ptdh_classes: bool) -> Option<WalletOp> {
    match CLASSES_ROW12.iter().find(|(c, _)| ptdh_classes && *c == op_type) {
        Some((_, w)) => Some(*w),
        None => fixed_class(op_type),
    }
}

/// Step 9's reading of a class for a wallet with a policy (`judge`, item
/// 3): the class, or, for an operation no row names a class for, 0x0212
/// naming no field (detail 0). No signer set meets a rule that does not
/// exist, so nothing falls back to POLICY.
pub fn class_or_refused(class: Option<WalletOp>) -> Result<WalletOp, Reject> {
    class.ok_or(Reject::new(codes::SIGNER_THRESHOLD))
}

/// Step 9's check of a payment under EVERYDAY (`judge`, item 3): `amount`
/// within what the bucket has left and what W can spend above its reserve
/// (`WalletState`'s `bucket_left` and `spendable`), else 0x0217 naming
/// `field`, the body field that carries the amount (`WalletOp::Payment`).
pub fn payment_within(st: &WalletState<'_>, amount: u128, field: u32) -> Result<(), Reject> {
    if amount > st.bucket_left || amount > st.spendable {
        return Err(Reject::field(OVER_DAILY_LIMIT, field, 0));
    }
    Ok(())
}

/// Whether a grant is within an EVERYDAY grant's default bounds: its
/// operations among `EVERYDAY_GRANT_OPS`, every FEE budget in the currency
/// and at most `EVERYDAY_GRANT_FEE_MAX`, no other budget, and `expiresAt`
/// at most 90 days after its start (`notBefore`, or `t_ms` when that is 0).
pub fn within_default_bounds(g: &CapabilityGrant, t_ms: u64, currency: &B32) -> bool {
    let start = if g.not_before == 0 { t_ms } else { g.not_before };
    g.ops.iter().all(|o| EVERYDAY_GRANT_OPS.contains(o))
        && g.budgets
            .iter()
            .all(|b| b.kind == budget::FEE && b.asset_id == *currency && b.limit <= EVERYDAY_GRANT_FEE_MAX)
        && g.expires_at <= start.saturating_add(EVERYDAY_GRANT_MS)
}

// ------------------------------------------------------------ the bucket

/// `EverydaySpend[ADDRESS w] = (uint128 used, uint64 atMs)`: the bucket as
/// its last EVERYDAY payment left it. An absent record reads (0, 0).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bucket {
    pub used: u128,
    pub at_ms: u64,
}

impl Bucket {
    /// What the bucket has refilled to at `t_ms` under `daily_limit` (B4,
    /// the spec writer's fix of 30 Nov): 0 once a day has passed since
    /// `atMs`; before that, `used` less `dailyLimit x elapsed / 86,400,000`,
    /// floored at 0. So a limit lowered below `used` leaves the wallet
    /// waiting a day at most, never for ever.
    pub fn used_now(&self, daily_limit: u128, t_ms: u64) -> u128 {
        let elapsed = t_ms.saturating_sub(self.at_ms);
        if elapsed >= DAY_MS {
            return 0;
        }
        // dailyLimit < 2^96 (step 6) and elapsed < 2^27: no overflow.
        let refill = daily_limit.saturating_mul(u128::from(elapsed)) / u128::from(DAY_MS);
        self.used.saturating_sub(refill)
    }

    /// What is left to pay under EVERYDAY at `t_ms`.
    pub fn left(&self, daily_limit: u128, t_ms: u64) -> u128 {
        daily_limit.saturating_sub(self.used_now(daily_limit, t_ms))
    }

    /// The record an EVERYDAY payment of `amount` writes at `t_ms`.
    pub fn after(&self, daily_limit: u128, t_ms: u64, amount: u128) -> Bucket {
        Bucket { used: self.used_now(daily_limit, t_ms).saturating_add(amount), at_ms: t_ms }
    }
}

// ------------------------------------------------------------ the lock

/// AccountPolicy's `lock` (B4): who locked, whether signers meeting MONEY
/// confirmed it, when, and when an unconfirmed one lapses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lock {
    pub locker: [u8; 20],
    pub confirmed: bool,
    pub since_ms: u64,
    pub lapse_at_ms: u64,
}

/// The lock and `lockCooldown` of a wallet's record.
///
/// Every function takes `held`: whether a pending RECOVERY, not yet due,
/// holds an unconfirmed lock past its `lapseAtMs` (B4, draft 3): one whose
/// RECOVERY_START came before `lapseAtMs` holds it until the recovery
/// applies, is stopped or is replaced, and one started at or after
/// `lapseAtMs` never holds it (`wallet::WalletRecord::hold`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LockRecord {
    pub lock: Option<Lock>,
    /// (member, untilMs): a locker whose unconfirmed lock ended, by lapse,
    /// UNLOCK or takeover, waiting until `untilMs`.
    pub cooldown: Vec<([u8; 20], u64)>,
}

impl LockRecord {
    /// Whether the lock is live at `t_ms`: confirmed, before its lapse, or
    /// `held` by a pending RECOVERY. A RECOVERY that comes into force ends
    /// any lock (the executor's settle clears it).
    pub fn live(&self, t_ms: u64, held: bool) -> bool {
        self.lock.is_some_and(|l| l.confirmed || t_ms < l.lapse_at_ms || held)
    }

    /// Whether `member` is on its cooldown at `t_ms`: an entry of
    /// `lockCooldown`, or the locker of a lock that has lapsed, until 7
    /// days after its lapse.
    pub fn on_cooldown(&self, member: &[u8; 20], t_ms: u64, held: bool) -> bool {
        let listed = self.cooldown.iter().any(|(m, until)| m == member && t_ms < *until);
        let lapsed = !self.live(t_ms, held)
            && self.lock.is_some_and(|l| {
                !l.confirmed && l.locker == *member && t_ms < l.lapse_at_ms.saturating_add(LOCK_COOLDOWN_MS)
            });
        listed || lapsed
    }

    /// `member` on `lockCooldown` until `until`, or its later entry's
    /// time: one entry per member (the spec reference's `add_cooldown`).
    fn cool(&mut self, member: [u8; 20], until: u64) {
        let until = self.cooldown.iter().filter(|(m, _)| *m == member).fold(until, |u, (_, v)| u.max(*v));
        self.cooldown.retain(|(m, _)| *m != member);
        self.cooldown.push((member, until));
        self.cooldown.sort_unstable();
    }

    /// The record as every write leaves it at `t_ms` (B4: "expired entries
    /// are dropped on the next write"): a lapsed lock moves its locker to
    /// `lockCooldown` until 7 days after the lapse, and entries whose time
    /// has passed go.
    pub fn tidy(&mut self, t_ms: u64, held: bool) {
        if let Some(l) = self.lock {
            if !self.live(t_ms, held) {
                if !l.confirmed {
                    self.cool(l.locker, l.lapse_at_ms.saturating_add(LOCK_COOLDOWN_MS));
                }
                self.lock = None;
            }
        }
        self.cooldown.retain(|(_, until)| t_ms < *until);
    }

    /// A WALLET_LOCK admitted by `judge` (B4), applied at `t_ms` after
    /// `tidy`: LOCK by `signer` (entry 0's key address), `confirmed` when
    /// its signers meet MONEY; UNLOCK. An unconfirmed lock that ends by
    /// UNLOCK, by another locker taking it over or by MONEY's signers
    /// confirming it puts its locker on `lockCooldown` for 7 days (draft 3;
    /// the spec reference's `replaced`, whoever signs now). A one-member
    /// takeover keeps the lock's `sinceMs` and lapses 7 days on; a
    /// confirmed lock is (entry 0's key address, 1, t, 0). A transition that changes
    /// nothing, a one-member LOCK over a confirmed lock, or a one-member
    /// LOCK by a member on its cooldown, is LOCK_REFUSED naming the body's
    /// field 1. Step 9 runs it on a copy to refuse, and the handler on the
    /// record to write.
    pub fn apply(
        &mut self,
        action: u8,
        signer: [u8; 20],
        confirmed: bool,
        t_ms: u64,
        held: bool,
    ) -> Result<(), Reject> {
        let refused = Err(Reject::field(LOCK_REFUSED, 1, 0));
        let cooling = self.on_cooldown(&signer, t_ms, held);
        self.tidy(t_ms, held);
        // A confirmed lock never lapses: (entry 0's key address, 1, t, 0).
        let fresh = |confirmed: bool| Lock {
            locker: signer,
            confirmed,
            since_ms: t_ms,
            lapse_at_ms: if confirmed { 0 } else { t_ms.saturating_add(LOCK_LAPSE_MS) },
        };
        let until = t_ms.saturating_add(LOCK_COOLDOWN_MS);
        match (action, self.lock) {
            (LOCK, _) if !confirmed && cooling => refused,
            (LOCK, None) => {
                self.lock = Some(fresh(confirmed));
                Ok(())
            }
            (LOCK, Some(l)) if l.confirmed => refused,
            (LOCK, Some(l)) if !confirmed && l.locker == signer => refused,
            (LOCK, Some(l)) => {
                // Taken over by one member, or confirmed by MONEY's
                // signers: the old unconfirmed lock ends and its locker
                // waits 7 days. A takeover keeps when the lock began.
                self.cool(l.locker, until);
                let since_ms = if confirmed { t_ms } else { l.since_ms };
                self.lock = Some(Lock { since_ms, ..fresh(confirmed) });
                Ok(())
            }
            (_, None) => refused,
            (_, Some(l)) => {
                if !l.confirmed {
                    self.cool(l.locker, until);
                }
                self.lock = None;
                Ok(())
            }
        }
    }

    /// Every write of the record (the spec judge's M1): `lockCooldown`
    /// keeps only addresses `policy`, the policy in force, names as a
    /// member of either kind, so at most 16 entries remain (one per member,
    /// `MAX_LOCK_COOLDOWN`) whatever members came and went.
    pub fn members_only(&mut self, policy: &WalletPolicy) {
        self.cooldown.retain(|(m, _)| policy.member(m).is_some());
    }

    /// A pending RECOVERY that held the lock ended at `t_ms` without
    /// applying: stopped by POLICY_CANCEL, or replaced by a RECOVERY_START,
    /// which, started at `t_ms`, holds no lock past its `lapseAtMs`. An
    /// unconfirmed lock past its `lapseAtMs` ends at once (draft 3: no grace
    /// day), its locker on `lockCooldown` for 7 days.
    pub fn hold_ended(&mut self, t_ms: u64) {
        if let Some(l) = self.lock {
            if !l.confirmed && l.lapse_at_ms <= t_ms {
                self.cool(l.locker, t_ms.saturating_add(LOCK_COOLDOWN_MS));
                self.lock = None;
            }
        }
    }
}

// ------------------------------------------------------------ changes

/// Whether a Policy version 2 change strengthens the policy and so applies
/// at once (B4): 1.9's comparison over every class, EVERYDAY and STOP
/// included, with members matched by (key address, kind), so a helper made
/// an ordinary member weakens; `dailyLimit` not raised; `recoveryDelayDays`
/// unchanged; `soloStop` none, or the same member (address and kind) at
/// whatever index (safety row E13: naming a member eases, dropping it is at
/// once). Whether a HELPER signed it, which makes it wait whatever it does,
/// is the handler's (`Verdict::helpers`).
pub fn strengthens(old: &WalletPolicy, new: &WalletPolicy) -> bool {
    // 1.9's comparison matches members by id; an address word has twelve
    // zero bytes, so putting the kind in the first makes the id stand for
    // (address, kind).
    let tagged = |p: &Policy| {
        let mut q = p.clone();
        q.members.iter_mut().for_each(|m| m.id[0] = m.kind);
        q
    };
    let solo = new.solo_stop == SOLO_STOP_NONE || new.solo_member().is_some_and(|m| old.solo_member() == Some(m));
    new.daily_limit <= old.daily_limit
        && new.recovery_delay_days == old.recovery_delay_days
        && solo
        && shared::strengthens(&tagged(&old.policy), &tagged(&new.policy))
}

/// The member indexes of a set, ascending.
fn bits(set: u16) -> impl Iterator<Item = u32> {
    (0..16u32).filter(move |i| set >> i & 1 == 1)
}

/// How long a RECOVERY of an address account waits (B4): `policyDelayMs`
/// when its starters still meet the RECOVERY rule without any one of them
/// and one is not a helper; twice `recoveryDelayDays` when every starter
/// is a helper; else `recoveryDelayDays`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delay {
    /// Two independent signers agree.
    Fast,
    /// Helpers alone.
    Helpers,
    Normal,
}

impl WalletPolicy {
    /// The delay `starters` would wait, by B4's rule; the set must meet
    /// the RECOVERY rule.
    pub fn delay_kind(&self, starters: u16) -> Delay {
        let fast = starters.count_ones() >= 2
            && starters & self.non_helpers() != 0
            && bits(starters).all(|i| self.meets(class::RECOVERY, starters & !(1u16 << i)));
        if fast {
            Delay::Fast
        } else if starters & !self.helpers() == 0 {
            Delay::Helpers
        } else {
            Delay::Normal
        }
    }

    /// The delay in ms for a kind of start.
    pub fn delay_ms(&self, kind: Delay, policy_delay_ms: u64) -> u64 {
        let days = u64::from(self.recovery_delay_days) * DAY_MS;
        match kind {
            Delay::Fast => policy_delay_ms,
            Delay::Helpers => 2 * days,
            Delay::Normal => days,
        }
    }

    /// RECOVERY_START's starters rule (B4), in place of the minimal-set
    /// rule: each starter is named in the RECOVERY rule, they meet it, and
    /// each is needed: without it the rule is not met, or the set earns
    /// the fast path and would not without it (the spec reference's
    /// `recovery_starters`). A starter that only turns a helpers-only
    /// delay into recoveryDelayDays is not needed. `None` when they fail;
    /// else the kind of delay.
    pub fn starters_ok(&self, starters: u16) -> Option<Delay> {
        let named = bits(starters).all(|i| self.names(class::RECOVERY, i as usize));
        if !named || !self.meets(class::RECOVERY, starters) {
            return None;
        }
        let kind = self.delay_kind(starters);
        let needed = bits(starters).all(|i| {
            let less = starters & !(1u16 << i);
            !self.meets(class::RECOVERY, less) || (kind == Delay::Fast && self.delay_kind(less) != Delay::Fast)
        });
        needed.then_some(kind)
    }
}

// ------------------------------------------------------------ step 9

/// What step 9 reads of state for a wallet W with a policy, at block time
/// `t_ms`, and hands `judge`.
#[derive(Clone, Copy, Debug)]
pub struct WalletState<'a> {
    /// The policy in force (a due change moved in).
    pub policy: &'a WalletPolicy,
    /// The kind of a pending change not yet due, if any (1 WEAKENING, 2
    /// RECOVERY).
    pub pending: Option<u8>,
    /// Whether the lock is live (`LockRecord::live`).
    pub locked: bool,
    /// What the bucket holds (`Bucket::left`); 0 without an EVERYDAY rule.
    pub bucket_left: u128,
    /// W's balance in the currency less the transaction's `maxFee` and
    /// `EVERYDAY_RESERVE`, floored at 0: the most an EVERYDAY payment may
    /// send.
    pub spendable: u128,
    /// Whether the `soloStop` member may stop a recovery alone now:
    /// `lastSoloStopMs` is 0 or at least 30 days before the block.
    pub solo_ok: bool,
    /// The read of the Escrow an escrow operation's class needs
    /// (`escrow_read`); `EscrowRead::NotRead` for any other operation.
    pub escrow: EscrowRead,
    /// For a POLICY_CANCEL that names a principal through this wallet's
    /// rules, under the strict reading (`Rules::wallet_record_strict`): the
    /// kind of the change waiting, not yet due, in that principal's
    /// AccountPolicy, read as its handler reads it (a due change moved in);
    /// `None` when it has no record or nothing waits. The cancel rule reads
    /// it for an identity p W is bound to, and for a shared account S that
    /// names W only where W's rules judge S's transaction, under rule sets
    /// without rule version 10's shared accounts by wallets: there
    /// (`Rules::shared_signers_by_wallet_rules`) S's transaction goes
    /// through chain-exec's `signer::check_shared` and is not judged here,
    /// so the cancel rule does not apply to it at rule version 12; rule
    /// version 13 extends it. `None` for any other transaction, W's own
    /// cancels among them, which read `pending`.
    pub named_pending: Option<u8>,
    /// For a POLICY_CANCEL of kind 4 that names a principal p, under the
    /// strict reading: whether its handler (chain-exec's `control::cancel`)
    /// finds a change to cancel, ControlChange[proposalId] present, p's and
    /// PENDING, read as the handler reads it (P61 1.29, the network
    /// draft B). `false` for any other transaction.
    pub control_waits: bool,
    /// For the same cancel, its change pending (`control_waits`): whether
    /// its handler's seniority check passes. With an AccountPolicy record
    /// p's POLICY rule governs and the handler checks no seniority; with
    /// none, the one wallet that signs, W, must be Senior on the control
    /// clock at the block's time. `false` for any other transaction.
    pub control_senior: bool,
}

/// The way a wallet's transaction was admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    /// Under EVERYDAY: a payment adds its amount to the bucket.
    Everyday,
    /// Under MONEY.
    Money,
    Policy,
    /// Under the RECOVERY rule's starters, waiting this kind of delay.
    Recovery(Delay),
    Stop,
    /// A pending RECOVERY stopped by the `soloStop` member alone, which
    /// writes `lastSoloStopMs` (safety row E13).
    SoloStop,
    /// A LOCK, confirmed when its signers meet MONEY.
    Lock {
        confirmed: bool,
    },
    Unlock,
    /// A revoke by one non-helper member.
    Revoke,
    /// A member approval of a shared account's proposal (rule version 15,
    /// proposed, `WalletOp::Approve`): counted by the fee allowance unless
    /// its signers meet MONEY as it stands or POLICY by the minimal-set
    /// rule, but for chain-exec's safety approval.
    Approve,
}

/// Step 9's verdict on a wallet's signers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub path: Path,
    /// The members that signed, role 0 and the co-signers, bit i for
    /// member i of the policy in force.
    pub set: u16,
    /// Whether a HELPER is among them: a POLICY_SET so signed waits.
    pub helpers: bool,
    /// The amount an EVERYDAY payment adds to the bucket.
    pub everyday_spend: Option<u128>,
    /// Whether the daily fee allowance counts the transaction.
    pub counts: bool,
}

/// Step 9 for a transaction of wallet W with a policy (B5), over `signers`,
/// role 0's key address then the co-signers', in list order (step 8 has
/// verified them, and that the co-signers ascend), in this order:
/// 1. each signer a member, of either kind, and a HELPER only on
///    `HELPER_OPS`: else 0x0205 naming the entry, its place in the list,
///    so after a fee mode 2 sponsor's entry the first co-signer is entry 3
///    (`shared::signer_item`); one member twice, 0x010F naming the entry;
/// 2. on lanes 8 to 15, signers that meet POLICY, RECOVERY or STOP as the
///    rules stand, or any WALLET_LOCK: else 0x0212 naming header field 6;
/// 3. the class's rule (`WalletOp`, `wallet_op_in`'s under `rules`), and
///    for an operation with no class (`None`) 0x0212 naming no field:
///    EVERYDAY operations
///    by MONEY's minimal set, else EVERYDAY's while not locked (0x0216;
///    PENDING_CLAIM, an ESCROW_REFUND to W, and from rule version 12
///    RECEIPT_ACCEPT with no receipt fee, locked or not) and, for a
///    payment, within the bucket and the reserve (0x0217 naming the body
///    field that carries the payment's amount, `payment_within`);
///    MONEY, POLICY and STOP by their minimal sets; RECOVERY_START by its
///    starters (`starters`, the body's), which are exactly the signers,
///    and STOP too when it would replace a pending change; LOCK by exactly
///    one member or MONEY's minimal set (so B and R together are refused);
///    UNLOCK by MONEY's minimal set; a revoke by one
///    non-helper or MONEY's minimal set. Else 0x0212 naming the signature
///    list. Under the strict reading (`Rules::wallet_record_strict`) a
///    POLICY_CANCEL so admitted that its handler would refuse is refused
///    with the handler's refusal: kind 1 or 2 with no change of that kind
///    waiting in the record of the account it names (W's own with
///    principal zero, else the principal's, `named_pending`), 0x1002
///    naming field 1; kind 3 with principal zero, 0x1002 naming field 2;
///    kind 4 for a principal with no change of p's pending under its id
///    (`control_waits`), 0x1002 naming field 2, or, p with no policy, W
///    not Senior (`control_senior`), 0x2116 naming the signatures at 1.
///    Kind 3 for a principal stays admitted, counted against the
///    allowance. The `soloStop` member's path is W's own cancel's alone;
/// 4. 1.9's tip rule: a tip needs MONEY as it stands (0x0213, header field
///    15). A member approval (`Path::Approve`, rule version 15, proposed)
///    takes it after its own parts of step 9, one key one member, in the
///    section's step-9 order: chain-exec's `wallet::judge` applies it there.
///
/// The fee allowance counts the transaction unless its signers meet MONEY
/// as it stands, or POLICY by the minimal-set rule, or it is a RECOVERY_START
/// admitted by its starters, a POLICY_CANCEL by STOP (under the strict
/// reading not one of kind 3 for a principal) or a WALLET_LOCK, or one of
/// 1.9's allowance-free operations. A WALLET_LOCK's own refusal
/// (LOCK_REFUSED) reads the lock record (`LockRecord::apply`).
pub fn judge(
    st: &WalletState<'_>,
    a: &Admitted,
    signers: &[[u8; 20]],
    t_ms: u64,
    rules: &Rules,
) -> Result<Verdict, Reject> {
    let pol = st.policy;
    let op_type = a.tx.op_type;
    // Fee mode 2's sponsor entry (P61 "Fee sponsors: rule version 11")
    // stands before the co-signers, so each signer's item is counted past
    // it (`shared::signer_item`).
    let first = crate::envelope::first_cosigner_of(&a.tx);
    let set = signer_set_at(pol, op_type, signers, |i| shared::signer_item(i, first))?;
    let helpers = set & pol.helpers() != 0;
    let threshold = Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0));
    let h = &a.tx.header;
    lane_rule(pol, a, set)?;
    let money = pol.meets_minimal(class::MONEY, set);
    let everyday = || pol.meets_minimal(class::EVERYDAY, set);
    let mut spend = None;
    // An operation no row names a class for (`CLASSES`): no signers meet
    // it, so the table fails closed, 0x0212 naming no field.
    let class = class_or_refused(wallet_op_in(&a.op, t_ms, rules, st.escrow))?;
    let path = match class {
        WalletOp::Everyday | WalletOp::Payment { .. } if money => Path::Money,
        WalletOp::Everyday | WalletOp::Payment { .. } if !everyday() => return threshold,
        // The spec judge's S5: PENDING_CLAIM only brings money in, so a
        // locked wallet still claims its held credits. Nor does the lock hold
        // an ESCROW_REFUND whose class is EVERYDAY, its refundTo W (P61 1.33,
        // rule version 11): anyone may send it, and it only returns the
        // escrow's money to W. An ESCROW_CANCEL to W stays held: it ends the
        // payees' claim before the deadline, which is the owner's choice. Nor,
        // from rule version 12, a RECEIPT_ACCEPT with no receipt fee, which
        // only brings units in (P61 1.22).
        // Nor, from rule version 15, a CHANNEL_CLAIM, which only moves a
        // channel's money into the provider's address (6529 AI's paid
        // channels); a provider's CHANNEL_CLOSE_COOP stays held.
        WalletOp::Everyday | WalletOp::Payment { .. }
            if st.locked
                && !matches!(a.op, Op::PendingClaim(_) | Op::EscrowRefund(_) | Op::ChannelClaim(_))
                && !matches!(&a.op, Op::ReceiptAccept(r) if r.fee == 0) =>
        {
            return Err(Reject::new(WALLET_LOCKED))
        }
        WalletOp::Payment { amount, field } => {
            payment_within(st, amount, field)?;
            spend = Some(amount);
            Path::Everyday
        }
        WalletOp::Everyday => Path::Everyday,
        WalletOp::Money if money => Path::Money,
        WalletOp::Unlock if money => Path::Unlock,
        WalletOp::Policy if pol.meets_minimal(class::POLICY, set) => Path::Policy,
        WalletOp::Stop if pol.meets_minimal(pol.stop_class(), set) => Path::Stop,
        // A PAYMENT_HOLD CANCEL by MONEY's minimal set is a stop too.
        WalletOp::Stop if is_hold_cancel(&a.op) && money => Path::Stop,
        // Safety row E13: the soloStop member alone stops a pending
        // RECOVERY, never a WEAKENING, once in 30 days.
        // Under the strict reading only W's own cancel: `pending` is W's
        // record, never the record a cancel for a principal names.
        WalletOp::Stop
            if matches!(&a.op, Op::PolicyCancel(c) if c.kind == crate::ops::CANCEL_RECOVERY)
                && (!rules.wallet_record_strict || h.principal == crate::hash::ZERO32)
                && st.pending == Some(2)
                && st.solo_ok
                && pol.solo_stop != SOLO_STOP_NONE
                && u32::from(pol.solo_stop) < 16
                && set == 1 << pol.solo_stop =>
        {
            Path::SoloStop
        }
        // Rule version 15 (proposed): a member approval by W's rule for the
        // approved action's class, by the minimal-set rule. Its own path,
        // so the fee allowance counts it as item 4 says (below); no
        // EVERYDAY class is given before rule version 17's phone-alone
        // approval, which fails closed until then.
        WalletOp::Approve { class: c }
            if c != class::EVERYDAY && crate::envelope::member_minimal(pol, c, set, st.locked) =>
        {
            Path::Approve
        }
        // Rule version 17 (`member_groups`): a phone alone approving a
        // payment of the currency, or taking back an approval of a payment
        // pair, by EVERYDAY's minimal set, while W isn't locked; else 0x0212
        // naming the signature list. chain-exec's step 9 holds the rest: S's
        // MONEY rule always needing two members, and an approval's CoSpend.
        WalletOp::Approve { class: class::MONEY } if phone_alone(a, pol, set, rules) => {
            if st.locked {
                return threshold;
            }
            Path::Approve
        }
        WalletOp::Lock if set.count_ones() == 1 || money => Path::Lock { confirmed: money },
        WalletOp::Revoke if (set.count_ones() == 1 && !helpers) || money => Path::Revoke,
        WalletOp::Recovery => {
            let Op::RecoveryStart2(r) = &a.op else { return threshold };
            if r.starters != set {
                return threshold;
            }
            let Some(kind) = pol.starters_ok(set) else { return threshold };
            // B4: a RECOVERY_START that would replace a pending change, a
            // WEAKENING or a RECOVERY, also meets the STOP rule.
            if st.pending.is_some() && !pol.meets(pol.stop_class(), set) {
                return threshold;
            }
            Path::Recovery(kind)
        }
        _ => return threshold,
    };
    // Under the strict reading (`Rules::wallet_record_strict`, chain-tx's
    // `wallet_record`) a POLICY_CANCEL on the STOP path takes it only when
    // its handler would cancel something, so a key that meets W's STOP
    // alone can't spend W's balance, uncounted, on cancels that fail. Kind
    // 1 or 2 needs a change of that kind waiting, not yet due, in the
    // record of the account the cancel names, read as its handler reads it
    // (a due change moved in): W's own (`pending`) with principal zero,
    // else the principal's (`named_pending`, `None` with no record); else
    // it is refused here with the handler's own refusal, 0x1002 naming
    // field 1, uncharged. Kind 3 finds no proposal of a wallet's, ever: with
    // principal zero the handler's 0x1002 naming field 2, uncharged. For a
    // principal it may find one, so it stays admitted, but counted against
    // the allowance, and so held to the reserve (`stop_free`). Kind 4 for a
    // principal p takes it only when p has a change pending under its id
    // (`control_waits`), else it is refused with its handler's 0x1002
    // naming field 2, uncharged; and, p with no policy, only when W is
    // Senior (`control_senior`), else with its handler's 0x2116 naming the
    // signatures at 1, uncharged, in the handler's order (P61 1.29,
    // the reference; vector `cancelWaits`). Kind 4 with
    // principal zero is step 6's to refuse, from rule version 11, under
    // every rule set that takes kind 4.
    let mut stop_free = true;
    if rules.wallet_record_strict {
        if let (Path::Stop | Path::SoloStop, Op::PolicyCancel(c)) = (path, &a.op) {
            let own = h.principal == crate::hash::ZERO32;
            let waiting = if own { st.pending } else { st.named_pending };
            let kind = match c.kind {
                crate::ops::CANCEL_WEAKENING => Some(1),
                crate::ops::CANCEL_RECOVERY => Some(2),
                _ => None,
            };
            if c.kind == crate::ops::CANCEL_PROPOSAL {
                if own {
                    return Err(Reject::field(codes::NOT_FOUND, 2, 0));
                }
                stop_free = false;
            } else if c.kind == crate::ops::CANCEL_CONTROL && !own {
                if !st.control_waits {
                    return Err(Reject::field(codes::NOT_FOUND, 2, 0));
                }
                if !st.control_senior {
                    return Err(Reject::signatures(codes::NOT_SENIOR, 1));
                }
            } else if kind.is_some() && waiting != kind {
                return Err(Reject::field(codes::NOT_FOUND, 1, 0));
            }
        }
    }
    // From rule version 17 a stop, a cancel or a lock on lanes 8 to 15 of a
    // wallet with an EVERYDAY rule may tip from the safety bucket whoever
    // signs it (chain-exec's `holds`, which holds the bucket and its rules);
    // every other tip keeps 1.9's rule.
    if path != Path::Approve && !(rules.payments_held() && crate::holds::holds_wallet(pol) && safety_tip_op(a, path)) {
        tip_rule(pol, h, set)?;
    }
    let free = pol.meets(class::MONEY, set)
        || pol.meets_minimal(class::POLICY, set)
        || matches!(path, Path::Recovery(_) | Path::Lock { .. } | Path::Unlock)
        || (stop_free && matches!(path, Path::Stop | Path::SoloStop))
        || crate::envelope::ALLOWANCE_FREE_OPS.contains(&op_type);
    Ok(Verdict { path, set, helpers, everyday_spend: spend, counts: !free })
}

/// Whether a member approval's signers approve as a phone alone (rule
/// version 17, `member_groups::phone_alone`) or take back an approval of a
/// payment pair so (`member_groups::phone_withdraw`): this check's path for
/// them when they don't meet the class's own rule.
fn phone_alone(a: &Admitted, pol: &WalletPolicy, set: u16, rules: &Rules) -> bool {
    match &a.op {
        Op::ProposalApprove3(o) => {
            use crate::member_groups as mg;
            mg::phone_alone(pol, set, o, rules) || mg::phone_withdraw(pol, set, o, rules)
        }
        _ => false,
    }
}

/// `judge`'s item 1, which IDENTITY_MERGE's entries share (P61, rule
/// version 10): each of `signers` a member of `pol`, of either kind, and a
/// HELPER only on `HELPER_OPS`, else 0x0205 naming its entry, `first` for
/// the first; none twice (0x010F). The members that signed, bit i for
/// member i.
pub fn signer_set(pol: &WalletPolicy, op_type: u16, signers: &[[u8; 20]], first: u32) -> Result<u16, Reject> {
    signer_set_at(pol, op_type, signers, |i| first + i as u32)
}

/// `signer_set` with each signer's item given by `item`: `judge` counts
/// them past fee mode 2's sponsor entry (`shared::signer_item`).
pub fn signer_set_at(
    pol: &WalletPolicy,
    op_type: u16,
    signers: &[[u8; 20]],
    item: impl Fn(usize) -> u32,
) -> Result<u16, Reject> {
    let mut set = 0u16;
    for (i, s) in signers.iter().enumerate() {
        let entry = item(i);
        let Some((k, kind)) = pol.member(s).filter(|(k, _)| *k < 16) else {
            return Err(Reject::signatures(codes::KEY_NOT_BOUND, entry));
        };
        if kind == MEMBER_HELPER && !HELPER_OPS.contains(&op_type) {
            return Err(Reject::signatures(codes::KEY_NOT_BOUND, entry));
        }
        if set >> k & 1 == 1 {
            return Err(Reject::signatures(codes::SIGNATURE_LIST, entry));
        }
        set |= 1 << k;
    }
    Ok(set)
}

/// `judge`'s item 2, which IDENTITY_MERGE's entry 0 shares: on lanes 8 to
/// 15, signers `set` that meet POLICY, RECOVERY or STOP as the rules
/// stand, or any WALLET_LOCK, else 0x0212 naming header field 6.
pub fn lane_rule(pol: &WalletPolicy, a: &Admitted, set: u16) -> Result<(), Reject> {
    let lane_ok = matches!(a.op, Op::WalletLock(_))
        || is_hold_cancel(&a.op)
        || [class::POLICY, class::RECOVERY, pol.stop_class()].iter().any(|&c| pol.meets(c, set));
    if a.tx.header.nonce_lane >= 8 && !lane_ok {
        return Err(Reject::header(codes::SIGNER_THRESHOLD, 6));
    }
    Ok(())
}

/// A PAYMENT_HOLD CANCEL (delayed large payments): a stop, admitted on
/// lanes 8 to 15 whoever of its rule signs it.
pub fn is_hold_cancel(op: &Op) -> bool {
    matches!(op, Op::PaymentHold(h) if h.action == crate::holds::CANCEL)
}

/// Whether a transaction may tip from a wallet's safety bucket (delayed
/// large payments, rule version 17): on lanes 8 to 15, a POLICY_CANCEL by
/// the STOP rule or a solo stop, a PAYMENT_HOLD CANCEL, or a WALLET_LOCK
/// with LOCK.
pub fn safety_tip_op(a: &Admitted, path: Path) -> bool {
    a.tx.header.nonce_lane >= 8
        && match (&a.op, path) {
            (Op::PolicyCancel(_), Path::Stop | Path::SoloStop) => true,
            (Op::PaymentHold(_), Path::Stop) => is_hold_cancel(&a.op),
            (Op::WalletLock(l), Path::Lock { .. }) => l.action == LOCK,
            _ => false,
        }
}

/// `judge`'s item 4, 1.9's tip rule for a wallet, which IDENTITY_MERGE's
/// entry 0 shares: a tip needs signers `set` that meet MONEY as it stands,
/// else 0x0213 naming header field 15.
pub fn tip_rule(pol: &WalletPolicy, h: &TxHeader, set: u16) -> Result<(), Reject> {
    if h.tip_per_ru > 0 && !pol.meets(class::MONEY, set) {
        return Err(Reject::header(codes::TIP_NEEDS_MONEY, 15));
    }
    Ok(())
}

/// The NEW_SIGNER entries a POLICY_SET or RECOVERY_START needs (B5): each
/// member of the new policy that is not a member, of the same kind, of the
/// policy in force (`old`; `None` for a first policy) and that did not
/// sign as role 0 or a co-signer (`signed`), when it is a HELPER or has no
/// Receivable (`proven`). An entry for any other is 0x010F naming it; one
/// missing is the handler's 0x2206 (`missing_new_signer`).
pub fn needs_new_signer(
    new: &WalletPolicy,
    old: Option<&WalletPolicy>,
    signed: &[[u8; 20]],
    proven: &dyn Fn(&[u8; 20]) -> bool,
) -> Vec<[u8; 20]> {
    let mut out: Vec<[u8; 20]> = new
        .policy
        .members
        .iter()
        .filter_map(|m| {
            let a = word_address(&m.id)?;
            let kept = old.is_some_and(|o| o.member(&a).is_some_and(|(_, k)| k == m.kind));
            let fresh = !kept && !signed.contains(&a);
            (fresh && (m.kind == MEMBER_HELPER || !proven(&a))).then_some(a)
        })
        .collect();
    out.sort_unstable();
    out
}

/// Step 9's check of the NEW_SIGNER entries (B5): each names a member that
/// needs one (`needs_new_signer`), else 0x010F naming its entry, so a
/// relay can neither strip nor add one. `new_signers` are their key
/// addresses and `first_entry` the list position of the first of them.
pub fn check_new_signers(needed: &[[u8; 20]], new_signers: &[[u8; 20]], first_entry: usize) -> Result<(), Reject> {
    match new_signers.iter().position(|n| !needed.contains(n)) {
        Some(j) => Err(Reject::signatures(codes::SIGNATURE_LIST, (first_entry + j + 1) as u32)),
        None => Ok(()),
    }
}

/// The first member, in list order, that needs a NEW_SIGNER entry and has
/// none: the handler's 0x2206 MEMBER_UNPROVEN, naming body field 2 and the
/// member's position.
pub fn missing_new_signer(new: &WalletPolicy, needed: &[[u8; 20]], new_signers: &[[u8; 20]]) -> Result<(), Reject> {
    for (i, m) in new.policy.members.iter().enumerate() {
        if word_address(&m.id).is_some_and(|a| needed.contains(&a) && !new_signers.contains(&a)) {
            return Err(Reject::field(codes::MEMBER_UNPROVEN, 2, i as u32 + 1));
        }
    }
    Ok(())
}

// ------------------------------------------------------------ envelope

/// Whether NEW_SIGNER entries may follow the co-signers (B5): on
/// POLICY_SET and RECOVERY_START at opVersion 2, a wallet's, whose entry 0
/// is a wallet, under a rule set that opens wallet rules. At opVersion 1
/// (an identity's or a shared account's policy) 1.9's rule stands: a new
/// member has been proven before, and a NEW_SIGNER entry is refused 0x010F
/// at step 5, at its place.
pub fn takes_new_signers(op_type: u16, op_version: u16, h: &TxHeader, rules: &Rules) -> bool {
    rules.wallet_policies()
        && matches!(op_type, code::POLICY_SET | code::RECOVERY_START)
        && op_version == OP_VERSION_2
        && !h.is_session_key()
}

/// The members of the body's policy, for step 8's NEW_SIGNER check: a
/// POLICY_SET's or RECOVERY_START's at opVersion 2.
pub fn body_members(op: &Op) -> Vec<[u8; 20]> {
    let members = match op {
        Op::PolicySet2(p) => &p.policy.members,
        Op::RecoveryStart2(r) => &r.policy.policy.members,
        _ => return vec![],
    };
    members.iter().filter_map(|m| word_address(&m.id)).collect()
}

/// The key addresses of a transaction's role-0 entry and NEW_SIGNER entries,
/// derived again once step 8 has verified every signature (`verify_signature`
/// runs before step 9 at every admission): keyType 1's by recovery, keyType
/// 5's and 6's from the key description its proof carries, and from rule
/// version 18 (proposed, `approvals`) a keyType-3 entry 0's, keyId's
/// address, as step 8 finds it. The executor's step 9 and handlers read
/// them; step 8's checks are not repeated. `None` for a session key's
/// entry 0.
pub fn derived_signers(a: &Admitted) -> (Option<[u8; 20]>, Vec<[u8; 20]>) {
    (derived_role0(a), derived_new_signers(a))
}

/// `derived_signers`' role-0 key address alone.
pub fn derived_role0(a: &Admitted) -> Option<[u8; 20]> {
    if a.tx.header.is_session_key() {
        return None;
    }
    a.tx.signatures.first().filter(|s| s.role == ROLE_SIGNER).and_then(|s| derived_key(a, s))
}

/// `derived_signers`' NEW_SIGNER key addresses alone, in list order.
pub fn derived_new_signers(a: &Admitted) -> Vec<[u8; 20]> {
    a.tx.signatures.iter().filter(|s| s.role == ROLE_NEW_SIGNER).filter_map(|s| derived_key(a, s)).collect()
}

/// One verified entry's key address: keyType 1's by recovery, keyType 5's
/// and 6's from the key description its proof carries, and a keyType-3
/// entry 0's keyId's address. Step 5 lets key type 3 sign as entry 0 or a
/// co-signer alone, never as a NEW_SIGNER entry.
fn derived_key(a: &Admitted, s: &crate::header::SigEntry) -> Option<[u8; 20]> {
    match s.key_type {
        // Rule version 18: a contract wallet's entry 0 carries no
        // signature; it signs for keyId's address, which step 8 hands on
        // (`envelope::verify_signature`), so execution's signer checks read
        // what admission's read.
        crate::approvals::KEY_TYPE_CONTRACT if s.role == ROLE_SIGNER => word_address(&a.tx.header.key_id),
        // Rule version 19: a delegate's entry 0 is its wallet's own
        // signature, keyId's address, as step 8 hands it on.
        crate::wallet_delegates::KEY_TYPE_DELEGATE if s.role == ROLE_SIGNER => word_address(&a.tx.header.key_id),
        1 => crate::sig::recover_secp256k1(&a.tx_id, s.sig.as_slice().try_into().ok()?).ok(),
        crate::passkeys::KEY_TYPE_P256 => Some(crate::ids::key_address(s.key_type, &s.proof)),
        crate::passkeys::KEY_TYPE_WEBAUTHN => {
            Some(crate::ids::key_address(s.key_type, &crate::sig::WebAuthnProof::decode(&s.proof).ok()?.key_desc))
        }
        _ => None,
    }
}

/// The number of co-signer entries (role 2).
pub fn cosigner_count(a: &Admitted) -> usize {
    a.tx.signatures.iter().filter(|s| s.role == ROLE_COSIGNER).count()
}

// ------------------------------------------------------------ the row

/// The row's operations, in the order `open` adds them: POLICY_SET and
/// RECOVERY_START at opVersion 2, WALLET_LOCK at opVersion 1.
pub const OPS: [(u16, u16); 3] = [(code::POLICY_SET, 2), (code::RECOVERY_START, 2), (WALLET_LOCK, 1)];

/// Puts rule version 9's wallet rules into `d` (B12 item 4), over the
/// definition before it, which holds the shared accounts row
/// (`multisig::open`) when integration composes the rows: POLICY_SET and
/// RECOVERY_START at opVersion 2 and WALLET_LOCK, wallet-only; POLICY_SET,
/// RECOVERY_START, POLICY_CANCEL and WALLET_LOCK with principal zero,
/// WALLET_LOCK with principal zero alone. No FIRST_CHAIN row calls it.
/// Adding it twice changes nothing.
/// The wallet rules' entry values, keys ascending as
/// `params::KEYS_WALLET_RULES` lists them: everydayReserve, 1 of the
/// currency. The row that opens `open` takes `KEYS_WALLET_RULES` in its
/// `keys_added` and these in its entry (3.3: a rule version that
/// registers a new key comes with an entry that sets it).
/// EVERYDAY_GRANT_FEE_MAX stays rule version 9's own value, no key.
pub const ENTRY: [(u16, u128); 1] = [(0x0690, EVERYDAY_RESERVE)];

/// The wallet rules' entry params, each at its key's CE width.
pub fn entry_params() -> Vec<Param> {
    debug_assert!(ENTRY.iter().map(|(k, _)| *k).eq(KEYS_WALLET_RULES));
    ENTRY
        .iter()
        .map(|&(k, v)| {
            let w = key_type(k).expect("a key of 3.2").width();
            (k, v.to_be_bytes()[16 - w..].to_vec())
        })
        .collect()
}

pub fn open(d: &mut Definition) {
    fn add(list: &mut Vec<u16>, c: u16) {
        if !list.contains(&c) {
            list.push(c);
        }
    }
    for (c, v) in OPS {
        if !d.ops.contains(&(c, v)) {
            d.ops.push((c, v));
        }
        add(&mut d.wallet_only_ops, c);
    }
    for c in [code::POLICY_SET, code::RECOVERY_START, code::POLICY_CANCEL, WALLET_LOCK] {
        add(&mut d.principal_zero_ops, c);
    }
    add(&mut d.principal_zero_only_ops, WALLET_LOCK);
}

#[cfg(test)]
mod tests;
