//! Account policies (CHAIN-SPEC 1.9): a shared account, an account of its
//! own apart from any identity, whose members approve its operations under
//! a policy the account stores; and an identity's optional policy over its
//! own bound wallets, in the same form. An identity with no policy signs
//! with any one of its wallets.
//!
//! What is here needs no state: the policy's types and its limits (step 6),
//! which class an operation falls in, a rule's value over a set of
//! signers, the minimal-set rule direct mode's step 9 applies, whether a
//! POLICY_SET strengthens the policy, and a proposal's weight sums and
//! approval digest. Reading the account's AccountPolicy record, the
//! members' bindings and the TDH they hold is the executor's.
//!
//! - **The flat form.** A policy is its members and one list of nodes, each
//!   tagged with its class; a class's rule is its run of nodes
//!   (`Policy::rules`), the run's last node the root, and a node's inputs
//!   index earlier nodes of its own run.
//! - **Direct mode.** A transaction the policy governs carries the members'
//!   signatures: role 0 and up to 15 co-signers, each recovered at step 8
//!   (`envelope::verify_signature`). Step 9 then asks
//!   `Policy::check_direct_signers`: every signer a member (0x0205), and
//!   the class's rule true with the signers and false without any one of
//!   them (0x0212). So no relay can drop or add a signature and leave a
//!   valid transaction.
//! - **Proposal mode** (1.12). A proposal names one BALANCE_TRANSFER, and
//!   approvals, each a wallet's signature over `approve_digest`, gather
//!   on the chain. `tdh_add` keeps the TDH nodes' sums as approvers come;
//!   `rep_holds` judges a REP node over the approvers an EXECUTE lists;
//!   `evaluate` with a `Context` decides the rule, and
//!   `evaluate_except_delay` whether the first PROPOSAL_EXECUTE queues it.
//!   `policy_hash` names the policy a proposal was made under.

use crate::codes::{self, Reject};
use crate::envelope::domain_separator;
use crate::hash::{keccak256, keccak256_parts, word_address, Abi, B32, ZERO32};
use crate::ops::{code, Op, ProposalCreate};
use crate::rules::Rules;
use crate::schema::{registry, EncodeError, Ty, Value, MAX_RULE_NODES};
use crate::sig;

/// The policy classes.
pub mod class {
    /// BALANCE_TRANSFER, and PAYOUT_SET for an identity.
    pub const MONEY: u8 = 1;
    /// POLICY_SET, POLICY_CANCEL and NONCE_SKIP.
    pub const POLICY: u8 = 2;
    /// RECOVERY_START.
    pub const RECOVERY: u8 = 3;
    /// Rule version 9 (proposed), an address account's Policy version 2
    /// only (`wallet_rules`): the everyday operations and payments within
    /// the daily limit.
    pub const EVERYDAY: u8 = 4;
    /// Rule version 9 (proposed), Policy version 2 only, optional:
    /// POLICY_CANCEL, and a RECOVERY_START that replaces a pending change.
    pub const STOP: u8 = 5;
}

/// Node operations.
pub mod node {
    pub const MEMBER: u8 = 1;
    pub const ALL: u8 = 2;
    pub const ANY: u8 = 3;
    pub const AT_LEAST: u8 = 4;
    pub const AFTER: u8 = 5;
    pub const DELAY: u8 = 6;
    pub const TDH_SUM: u8 = 16;
    pub const TDH_SHARE: u8 = 17;
    pub const TDH_COUNT: u8 = 18;
    pub const REP_SUM: u8 = 19;
    pub const REP_COUNT: u8 = 20;
    /// The weight nodes, which read approvers' TDH or REP.
    pub const WEIGHT: [u8; 5] = [TDH_SUM, TDH_SHARE, TDH_COUNT, REP_SUM, REP_COUNT];
    /// The TDH nodes, whose sums the proposal keeps (`tdh_add`).
    pub const TDH: [u8; 3] = [TDH_SUM, TDH_SHARE, TDH_COUNT];
    /// The REP nodes, judged at PROPOSAL_EXECUTE over the approvers it
    /// lists (`rep_holds`).
    pub const REP: [u8; 2] = [REP_SUM, REP_COUNT];

    /// The argument's length for a defined operation; `None` for any
    /// other, LEVEL_COUNT and REP_SHARE (21, 22) included, which are
    /// reserved. Each fits a node's CE maximum of 64 bytes
    /// (`schema::MAX_NODE_ARG`).
    pub fn arg_len(op: u8) -> Option<usize> {
        Some(match op {
            MEMBER => 1,
            ALL | ANY => 0,
            AT_LEAST => 1,
            AFTER => 8,
            DELAY => 4,
            TDH_SUM => 18,
            TDH_SHARE | TDH_COUNT => 12,
            REP_SUM => 50,
            REP_COUNT => 48,
            _ => return None,
        })
    }

    /// Whether a node reads only the proposal's state: time and weight.
    /// A rule holding one is a proposal-mode rule.
    pub fn is_proposal_only(op: u8) -> bool {
        matches!(op, AFTER | DELAY) || WEIGHT.contains(&op)
    }
}

/// A member's kind: a wallet, by its address word. Kind 2 ACCOUNT is
/// reserved.
pub const MEMBER_WALLET: u8 = 1;
/// Policy version 2's other member kinds (rule version 9, proposed,
/// `wallet_rules`): 2 ACCOUNT, another 6529 wallet, and 4 HELPER_ACCOUNT,
/// both refused until the rule version that opens them; 3 HELPER, a key
/// address that counts only in the POLICY, RECOVERY and STOP rules.
pub const MEMBER_ACCOUNT: u8 = 2;
pub const MEMBER_HELPER: u8 = 3;
pub const MEMBER_HELPER_ACCOUNT: u8 = 4;
/// The policy's one version in rule version 1.
pub const POLICY_VERSION: u8 = 1;
/// The deepest a rule may be, from its root.
pub const MAX_DEPTH: usize = 4;
/// Weight nodes in one policy.
pub const MAX_WEIGHT_NODES: usize = 8;
/// A policy's CE bytes (CHAIN-SPEC 1.9). AccountPolicy holds a policy in
/// force and a pending one, so its largest value is 4 + 2,000 + (1 + 1 +
/// 2,000 + 8) + 8 = 4,022 bytes, within 4.1's 4,096.
pub const MAX_POLICY_BYTES: usize = 2_000;

/// The class of an operation a policy governs (1.9), or `None` for one it
/// does not, which one wallet signs unless co-signers make it a MONEY
/// operation at step 9 (1.3, 1.9). AWARD_DELIVERY_SET and AWARD_CLAIM are
/// MONEY (1.13). PAYOUT_SET is MONEY for an
/// identity (CHAIN-SPEC 1.9's classes); a shared account has no payout
/// route, and step 9 refuses it as a shared principal. Rule version 12's
/// ASSET_CREATE and ASSET_MINT, which an identity's wallet signs, are
/// MONEY (catalogue F.0 rule G). This table is never read at principal
/// zero, so ASSET_BURN has no row here: a wallet's own policy classes it,
/// MONEY (`wallet_rules::CLASSES`, P61 1.18). The 6529 NFT's five that an
/// identity signs are MONEY too (catalogue NF1.1, rule G; CREATOR_ACCEPT
/// because an acceptance commits the identity's name for good).
/// NFT_TRANSFER, NFT_BURN and RECEIPT_ACCEPT, at principal zero, have no
/// row here either: a wallet's own rules class them
/// (`wallet_rules::wallet_op`; P61 "6529 NFT basics: rule version 12").
/// Nor have the market's three, which take principal zero alone: a
/// wallet's own rules class them too (`wallet_rules::wallet_op`; P61 "6529
/// NFT market: rule version 14"). Rule version 18's content changes: an
/// offer or a freeze and a power's renounce are MONEY (P61 "6529 NFT
/// content changes: rule version 18", 1.30); POWER_CANCEL has no row,
/// since for a PERSON no rule governs it and one bound wallet other than
/// the act's signs (its co-signers, where a policy is in force, meet MONEY
/// as for any operation no rule governs); CONTENT_ACCEPT, at principal
/// zero, has none either.
pub fn class_of(op_type: u16) -> Option<u8> {
    Some(match op_type {
        code::BALANCE_TRANSFER | code::PAYOUT_SET | code::AWARD_DELIVERY_SET | code::AWARD_CLAIM => class::MONEY,
        code::ASSET_CREATE | code::ASSET_MINT => class::MONEY,
        code::COLLECTION_CREATE | code::WORK_CREATE | code::CLASS_ADD | code::CREATOR_ACCEPT | code::NFT_MINT => {
            class::MONEY
        }
        code::CONTENT_SET | code::POWER_RENOUNCE => class::MONEY,
        code::POLICY_SET | code::POLICY_CANCEL | code::NONCE_SKIP => class::POLICY,
        code::RECOVERY_START => class::RECOVERY,
        _ => return None,
    })
}

/// `PolicyMember = (uint8 kind, bytes32 id)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyMember {
    pub kind: u8,
    pub id: B32,
}

/// `PolicyNode = (uint8 class, uint8 op, list<uint8> inputs, bytes arg)`.
/// Inputs name earlier nodes of the same class's run, by their index in
/// the run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyNode {
    pub class: u8,
    pub op: u8,
    pub inputs: Vec<u8>,
    pub arg: Vec<u8>,
}

impl PolicyNode {
    /// A node of no class yet; `Policy::from_rules` and `Policy::set_rule`
    /// give it its rule's.
    pub fn new(op: u8, inputs: Vec<u8>, arg: Vec<u8>) -> PolicyNode {
        PolicyNode { class: 0, op, inputs, arg }
    }
}

/// A time or weight node's argument, its fields in CE order, each a
/// big-endian unsigned integer but REP's category (1.12). Every number is
/// the policy's; the protocol bounds only what `Policy::check` refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Args {
    /// AFTER: true from this time, in ms.
    After { time_ms: u64 },
    /// DELAY: true this many hours after the proposal was queued.
    Delay { hours: u32 },
    /// TDH_SUM: the approvers' TDH reaches `min`; an approver below
    /// `floor` adds nothing, and one adds at most `cap_bps` of `min`.
    TdhSum { min: u64, cap_bps: u16, floor: u64 },
    /// TDH_SHARE: the approvers' TDH reaches `bps` of the snapshot day's
    /// total; an approver below `floor` adds nothing, and one adds at most
    /// `cap_bps` of the total.
    TdhShare { bps: u16, cap_bps: u16, floor: u64 },
    /// TDH_COUNT: `k` approvers hold `per_signer` TDH each.
    TdhCount { per_signer: u64, k: u32 },
    /// REP_SUM: as TDH_SUM, over REP in `category`.
    RepSum { category: B32, min: u64, cap_bps: u16, floor: u64 },
    /// REP_COUNT: `k` approvers hold `per_signer` REP in `category`, from
    /// `min_raters` raters each.
    RepCount { category: B32, per_signer: u64, k: u32, min_raters: u32 },
}

impl PolicyNode {
    /// The argument of a time or weight node of the right length; `None`
    /// for any other node.
    pub fn args(&self) -> Option<Args> {
        let a = &self.arg;
        if node::arg_len(self.op) != Some(a.len()) {
            return None;
        }
        let u = |i: usize, j: usize| a[i..j].iter().fold(0u64, |x, &b| x << 8 | u64::from(b));
        let category = || {
            let mut c = ZERO32;
            c.copy_from_slice(&a[..32]);
            c
        };
        Some(match self.op {
            node::AFTER => Args::After { time_ms: u(0, 8) },
            node::DELAY => Args::Delay { hours: u(0, 4) as u32 },
            node::TDH_SUM => Args::TdhSum { min: u(0, 8), cap_bps: u(8, 10) as u16, floor: u(10, 18) },
            node::TDH_SHARE => Args::TdhShare { bps: u(0, 2) as u16, cap_bps: u(2, 4) as u16, floor: u(4, 12) },
            node::TDH_COUNT => Args::TdhCount { per_signer: u(0, 8), k: u(8, 12) as u32 },
            node::REP_SUM => {
                Args::RepSum { category: category(), min: u(32, 40), cap_bps: u(40, 42) as u16, floor: u(42, 50) }
            }
            node::REP_COUNT => Args::RepCount {
                category: category(),
                per_signer: u(32, 40),
                k: u(40, 44) as u32,
                min_raters: u(44, 48) as u32,
            },
            _ => return None,
        })
    }
}

/// One class's rule: its run of the policy's nodes, the last the root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyRule<'a> {
    pub class: u8,
    pub nodes: &'a [PolicyNode],
}

/// `Policy = (uint8 version, list<PolicyMember> members, list<PolicyNode>
/// nodes)`, the flat form (1.9): each class's nodes one contiguous run,
/// classes ascending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub version: u8,
    pub members: Vec<PolicyMember>,
    pub nodes: Vec<PolicyNode>,
}

/// Why a policy breaks 1.9's limits (step 6, 0x010D). The first fault
/// found, in the reference's order; which fault a node reports is not
/// consensus, only that there is one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyFault {
    Version,
    /// Fewer than 1 or more than `maxSharedMembers` members.
    MemberCount,
    /// A member that is not a WALLET with an address word.
    MemberKind,
    /// A member whose id is the zero address word (CHAIN-SPEC 1.6, 1.9).
    MemberZero,
    MembersRepeat,
    /// A class's nodes are not one contiguous run, or the classes are not
    /// ascending.
    Runs,
    /// A class with more than 32 nodes.
    RunLength,
    /// Not one rule per class, MONEY and POLICY among them.
    Classes,
    /// Node `i` of a rule: an undefined operation or an argument of the
    /// wrong length.
    NodeOp(usize),
    /// Node `i` names an input that is not an earlier node.
    ForwardInput(usize),
    /// Node `i` names one input twice.
    RepeatedInput(usize),
    /// Node `i` has inputs where it may not (MEMBER, AFTER, DELAY and the
    /// weight nodes), or none where it must (ALL, ANY, AT_LEAST).
    Inputs(usize),
    /// Node `i` is a MEMBER whose index is not below the member count.
    MemberIndex(usize),
    /// Node `i` is an AT_LEAST whose k is not from 1 to its inputs.
    AtLeastK(usize),
    /// A rule names one member in two MEMBER nodes.
    MemberTwice,
    /// Node `i` is a weight node whose argument breaks 1.12's limits:
    /// TDH_SHARE's bps from 1 to 10,000; a min, perSigner and k of at
    /// least 1; capBps at most 10,000, and a cap (min x capBps / 10,000)
    /// of at least 1 where capBps is set; REP_COUNT's k at most
    /// `maxRepReads`; a non-zero REP category.
    WeightArg(usize),
    Depth,
    /// A node of a rule that the root does not reach through inputs.
    Unreachable,
    /// A proposal-mode rule (time or weight nodes) for POLICY or RECOVERY.
    ProposalClass,
    /// A rule that holds with no approval: with every MEMBER and weight
    /// node false and every AFTER and DELAY node true (1.12).
    HoldsWithoutApproval,
    /// A rule whose REP nodes can need more than the `maxRepReads` reads
    /// one PROPOSAL_EXECUTE lists (`rep_need`).
    RepReads,
    /// A rule with more than one DELAY node.
    Delays,
    /// From rule version 12 (`Rules::delay_cap`), a DELAY node that waits
    /// more than `maxProposalDelayHours` (`delay_cap::MAX_PROPOSAL_DELAY_HOURS`).
    DelayCap,
    WeightNodes,
    /// Over 2,000 CE bytes, or past a CE maximum (16 members, 96 nodes, 16
    /// inputs, a 64-byte argument), so the policy has no wire form.
    Size,
}

fn u8_of(v: &Value) -> Option<u8> {
    v.as_uint()?.try_into().ok()
}

/// What a policy's version allows (step 6): its version, its member kinds
/// and its classes. Every other limit of 1.9 is the same for both.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub version: u8,
    pub kinds: &'static [u8],
    pub classes: &'static [u8],
}

impl Limits {
    /// Policy version 1 (1.9): WALLET members, MONEY, POLICY and RECOVERY.
    pub const V1: Limits = Limits {
        version: POLICY_VERSION,
        kinds: &[MEMBER_WALLET],
        classes: &[class::MONEY, class::POLICY, class::RECOVERY],
    };
}

impl Policy {
    /// A version-1 policy of these members and rules, as CHAIN-SPEC's
    /// reference builds one (`make_policy`): the rules in class order, each
    /// node tagged with its rule's class.
    pub fn from_rules(members: Vec<PolicyMember>, rules: Vec<(u8, Vec<PolicyNode>)>) -> Policy {
        let mut p = Policy { version: POLICY_VERSION, members, nodes: vec![] };
        for (class, nodes) in rules {
            p.set_rule(class, nodes);
        }
        p
    }

    /// Replaces a class's run with `nodes`, tagged with the class, placed
    /// before the first node of a higher class.
    pub fn set_rule(&mut self, class: u8, nodes: Vec<PolicyNode>) {
        self.nodes.retain(|n| n.class != class);
        let at = self.nodes.iter().position(|n| n.class > class).unwrap_or(self.nodes.len());
        let tagged = nodes.into_iter().map(|n| PolicyNode { class, ..n });
        self.nodes.splice(at..at, tagged);
    }

    /// The runs of the node list in order, one rule each (the reference's
    /// `rules_of`). In a policy step 6 admits, one per class, ascending.
    pub fn rules(&self) -> Vec<PolicyRule<'_>> {
        let mut out: Vec<PolicyRule<'_>> = Vec::new();
        let mut start = 0;
        for (i, n) in self.nodes.iter().enumerate() {
            if i + 1 == self.nodes.len() || self.nodes[i + 1].class != n.class {
                out.push(PolicyRule { class: n.class, nodes: &self.nodes[start..=i] });
                start = i + 1;
            }
        }
        out
    }

    /// The rule of a class, if the policy has one: its first run.
    pub fn rule(&self, class: u8) -> Option<PolicyRule<'_>> {
        self.rules().into_iter().find(|r| r.class == class)
    }

    /// Whether a class's rule holds a proposal-mode node, an AFTER, DELAY or
    /// weight node (ops 5, 6 and 16-20, CHAIN-SPEC 1.12): PROPOSAL_CREATE's
    /// check 2 for MONEY. False for a class with no rule. An identity's
    /// policy holds none (`check_direct_only`).
    pub fn is_proposal_rule(&self, class: u8) -> bool {
        self.rule(class).is_some_and(|r| r.nodes.iter().any(|n| node::is_proposal_only(n.op)))
    }

    /// The policy's fields as schema values: the body of POLICY_SET,
    /// RECOVERY_START and SHARED_CREATE.
    pub fn fields(&self) -> Vec<Value> {
        let u = |x: u8| Value::Uint(x.into());
        vec![
            u(self.version),
            Value::List(self.members.iter().map(|m| Value::Struct(vec![u(m.kind), Value::b32(&m.id)])).collect()),
            Value::List(
                self.nodes
                    .iter()
                    .map(|n| {
                        Value::Struct(vec![
                            u(n.class),
                            u(n.op),
                            Value::List(n.inputs.iter().map(|&i| u(i)).collect()),
                            Value::Bytes(n.arg.clone()),
                        ])
                    })
                    .collect(),
            ),
        ]
    }

    /// The policy's schema value, a `Policy` struct.
    pub fn to_value(&self) -> Value {
        Value::Struct(self.fields())
    }

    /// A policy from its fields' schema values.
    pub fn from_fields(f: &[Value]) -> Option<Policy> {
        let members = f
            .get(1)?
            .as_list()?
            .iter()
            .map(|m| {
                let mf = m.as_struct()?;
                Some(PolicyMember { kind: u8_of(mf.first()?)?, id: mf.get(1)?.as_b32()? })
            })
            .collect::<Option<_>>()?;
        let nodes = f
            .get(2)?
            .as_list()?
            .iter()
            .map(|n| {
                let nf = n.as_struct()?;
                Some(PolicyNode {
                    class: u8_of(nf.first()?)?,
                    op: u8_of(nf.get(1)?)?,
                    inputs: nf.get(2)?.as_list()?.iter().map(u8_of).collect::<Option<_>>()?,
                    arg: nf.get(3)?.as_bytes()?.to_vec(),
                })
            })
            .collect::<Option<_>>()?;
        Some(Policy { version: u8_of(f.first()?)?, members, nodes })
    }

    /// A policy from its schema value, a `Policy` struct.
    pub fn from_value(v: &Value) -> Option<Policy> {
        Policy::from_fields(v.as_struct()?)
    }

    /// CE of the policy; an error for one past a CE maximum, which can only
    /// be built in memory.
    pub fn encode(&self) -> Result<Vec<u8>, EncodeError> {
        registry().encode_vec(&Ty::Struct("Policy"), &self.to_value())
    }

    /// The index of the member whose address word names `address`.
    pub fn member_index(&self, address: &[u8; 20]) -> Option<usize> {
        self.members.iter().position(|m| word_address(&m.id).as_ref() == Some(address))
    }

    /// 1.9's and 1.12's limits, step 6, under the rule set's
    /// `maxSharedMembers` and `maxRepReads`. The CE maxima (16 members, 96
    /// nodes, 16 inputs, a 64-byte argument) hold already for a decoded
    /// policy: a 17th member fails decoding (0x0109) before step 6, so
    /// `MemberCount` refuses a decoded policy only past a `maxSharedMembers`
    /// set below 16, or one with no member. The faults come in the
    /// reference's order (`check_policy`).
    pub fn check(&self, rules: &Rules) -> Result<(), PolicyFault> {
        self.check_limits(rules, &Limits::V1)?;
        match self.encode() {
            Ok(bytes) if bytes.len() <= MAX_POLICY_BYTES => Ok(()),
            _ => Err(PolicyFault::Size),
        }
    }

    /// 1.9's limits but the size, under `limits`: version 1's for
    /// `check`, Policy version 2's for an address account
    /// (`wallet_rules::WalletPolicy::check`), which measures its own size
    /// with its two further fields.
    pub(crate) fn check_limits(&self, rules: &Rules, limits: &Limits) -> Result<(), PolicyFault> {
        let (max_members, max_reads) = (rules.max_shared_members, rules.max_rep_reads);
        let delay_cap = rules.delay_cap();
        let m = &self.members;
        if self.version != limits.version {
            return Err(PolicyFault::Version);
        }
        if m.is_empty() || m.len() > max_members {
            return Err(PolicyFault::MemberCount);
        }
        if m.iter().any(|x| !limits.kinds.contains(&x.kind) || word_address(&x.id).is_none()) {
            return Err(PolicyFault::MemberKind);
        }
        if m.iter().any(|x| x.id == ZERO32) {
            return Err(PolicyFault::MemberZero);
        }
        if m.iter().enumerate().any(|(i, x)| m[..i].iter().any(|y| y.id == x.id)) {
            return Err(PolicyFault::MembersRepeat);
        }
        let rules = self.rules();
        let classes: Vec<u8> = rules.iter().map(|r| r.class).collect();
        if classes.windows(2).any(|w| w[0] >= w[1]) {
            return Err(PolicyFault::Runs);
        }
        if rules.iter().any(|r| r.nodes.len() > MAX_RULE_NODES as usize) {
            return Err(PolicyFault::RunLength);
        }
        let known = classes.iter().all(|c| limits.classes.contains(c));
        if !known || !classes.contains(&class::MONEY) || !classes.contains(&class::POLICY) {
            return Err(PolicyFault::Classes);
        }
        let mut weights = 0;
        for r in &rules {
            let mut proposal = false;
            for (i, n) in r.nodes.iter().enumerate() {
                if node::arg_len(n.op) != Some(n.arg.len()) {
                    return Err(PolicyFault::NodeOp(i));
                }
                if n.inputs.iter().any(|&j| usize::from(j) >= i) {
                    return Err(PolicyFault::ForwardInput(i));
                }
                if n.inputs.iter().enumerate().any(|(a, j)| n.inputs[..a].contains(j)) {
                    return Err(PolicyFault::RepeatedInput(i));
                }
                let leaf = !matches!(n.op, node::ALL | node::ANY | node::AT_LEAST);
                if leaf != n.inputs.is_empty() {
                    return Err(PolicyFault::Inputs(i));
                }
                if n.op == node::MEMBER && usize::from(n.arg[0]) >= m.len() {
                    return Err(PolicyFault::MemberIndex(i));
                }
                if n.op == node::AT_LEAST && !(1..=n.inputs.len()).contains(&usize::from(n.arg[0])) {
                    return Err(PolicyFault::AtLeastK(i));
                }
                if n.args().is_some_and(|a| !weight_arg_ok(&a, max_reads)) {
                    return Err(PolicyFault::WeightArg(i));
                }
                proposal |= node::is_proposal_only(n.op);
                weights += usize::from(node::WEIGHT.contains(&n.op));
            }
            let named: Vec<u8> = r.nodes.iter().filter(|n| n.op == node::MEMBER).map(|n| n.arg[0]).collect();
            if named.iter().enumerate().any(|(a, x)| named[..a].contains(x)) {
                return Err(PolicyFault::MemberTwice);
            }
            if root_depth(r.nodes) > MAX_DEPTH {
                return Err(PolicyFault::Depth);
            }
            // Every node is the root or an input of it, directly or
            // through other nodes (CHAIN-SPEC 1.9's flat form).
            let mut reached = vec![false; r.nodes.len()];
            let mut todo = vec![r.nodes.len() - 1];
            while let Some(i) = todo.pop() {
                if !std::mem::replace(&mut reached[i], true) {
                    todo.extend(r.nodes[i].inputs.iter().map(|&j| usize::from(j)));
                }
            }
            if reached.contains(&false) {
                return Err(PolicyFault::Unreachable);
            }
            if proposal && r.class != class::MONEY {
                return Err(PolicyFault::ProposalClass);
            }
            // 1.12: never true with no approval; at most `maxRepReads` REP
            // reads; at most one DELAY.
            let no_approval = Context { now_ms: u64::MAX, queued_ms: 1, weights: vec![] };
            if eval_nodes(r.nodes, 0, Some(&no_approval), true) {
                return Err(PolicyFault::HoldsWithoutApproval);
            }
            if r.nodes.iter().map(rep_need).sum::<u64>() > u64::from(max_reads) {
                return Err(PolicyFault::RepReads);
            }
            if r.nodes.iter().filter(|n| n.op == node::DELAY).count() > 1 {
                return Err(PolicyFault::Delays);
            }
            // From rule version 12, no DELAY past maxProposalDelayHours.
            if delay_cap && r.nodes.iter().any(crate::delay_cap::over_cap) {
                return Err(PolicyFault::DelayCap);
            }
        }
        if weights > MAX_WEIGHT_NODES {
            return Err(PolicyFault::WeightNodes);
        }
        Ok(())
    }

    /// The handlers' node check for an identity's policy (1.9): direct mode
    /// only, so a node other than MEMBER, ALL, ANY and AT_LEAST fails
    /// POLICY_SET and RECOVERY_START with 0x2210 POLICY_NOT_DIRECT, naming
    /// body field 3 (`nodes`) and the node's 1-based position in the flat
    /// list, after the members' 0x220E.
    pub fn check_direct_only(&self) -> Result<(), Reject> {
        match self.nodes.iter().position(|n| !matches!(n.op, node::MEMBER | node::ALL | node::ANY | node::AT_LEAST)) {
            Some(i) => Err(Reject::field(codes::POLICY_NOT_DIRECT, 3, i as u32 + 1)),
            None => Ok(()),
        }
    }

    /// The handlers' member check (1.9), member by member in list order:
    /// for an identity (`bound` given), the member bound to it, else 0x220E
    /// MEMBER_NOT_BOUND; then a member `old`, the policy being replaced,
    /// does not name must be proven, else 0x2206 MEMBER_UNPROVEN. Each names
    /// body field 2 (`members`) and the member's 1-based position. So the
    /// first member that fails either check decides, as the reference's
    /// `check_new_members` and chain-exec's handlers run it.
    pub fn check_members(
        &self,
        old: Option<&Policy>,
        bound: Option<&AddressTest<'_>>,
        proven: &AddressTest<'_>,
    ) -> Result<(), Reject> {
        for (i, m) in self.members.iter().enumerate() {
            let at = i as u32 + 1;
            let Some(a) = word_address(&m.id) else {
                return Err(Reject::field(codes::MEMBER_NOT_BOUND, 2, at));
            };
            if bound.is_some_and(|b| !b(&a)) {
                return Err(Reject::field(codes::MEMBER_NOT_BOUND, 2, at));
            }
            let fresh = old.is_none_or(|o| !o.members.iter().any(|x| x.id == m.id));
            if fresh && !proven(&a) {
                return Err(Reject::field(codes::MEMBER_UNPROVEN, 2, at));
            }
        }
        Ok(())
    }

    /// Direct mode's step 9 (1.9), once the account's policy is read:
    /// `signers` are role 0's wallet address (`Admitted::wallet_address`)
    /// then the co-signers' that step 8 recovered; `envelope::resolve`
    /// calls this.
    /// An address listed twice is refused 0x010F, as step 8 refuses it, so
    /// one wallet never counts for two; a signer that is not a member is
    /// refused 0x0205. Both name the signature entry. The class's rule must
    /// hold with the signers and fail without any one of them, else 0x0212
    /// naming the signature list. Assumption: an operation whose class has
    /// no rule (RECOVERY_START on an account with no RECOVERY rule) is
    /// 0x0212 too, since no set of signers can meet it.
    pub fn check_direct_signers(&self, class: u8, signers: &[[u8; 20]]) -> Result<(), Reject> {
        self.check_direct_signers_from(class, signers, 1)
    }

    /// `check_direct_signers` for a signature list whose co-signers start
    /// at entry `first`: signer 0, entry 0, is item 1, and signer j its
    /// co-signer at entry `first + j - 1`, item `first + j`. IDENTITY_JOIN's
    /// start after its joiner, at entry 2 (`envelope::resolve`).
    pub fn check_direct_signers_from(&self, class: u8, signers: &[[u8; 20]], first: usize) -> Result<(), Reject> {
        let mut set: u16 = 0;
        for (i, a) in signers.iter().enumerate() {
            let entry = signer_item(i, first);
            if signers[..i].contains(a) {
                return Err(Reject::signatures(codes::SIGNATURE_LIST, entry));
            }
            match self.member_index(a) {
                Some(k) if k < 16 => set |= 1 << k,
                _ => return Err(Reject::signatures(codes::KEY_NOT_BOUND, entry)),
            }
        }
        let rule = self.rule(class).ok_or(Reject::signatures(codes::SIGNER_THRESHOLD, 0))?;
        if !minimal_set_ok(rule.nodes, set) {
            return Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0));
        }
        Ok(())
    }
}

impl Policy {
    /// An identity's policy in force once 5.7 unbinds a wallet it names
    /// (CHAIN-SPEC 1.9): its members still bound to the identity, by
    /// `still_bound`, which is false for the wallet unbound, keep their
    /// order, and every class it had becomes ALL over them, a single member
    /// as a MEMBER node. `None` when no member is still bound: the record
    /// is then deleted. The record's pending change and `seq` are the
    /// executor's.
    pub fn reduced(&self, still_bound: impl Fn(&[u8; 20]) -> bool) -> Option<Policy> {
        let left: Vec<PolicyMember> =
            self.members.iter().filter(|m| word_address(&m.id).is_some_and(|a| still_bound(&a))).cloned().collect();
        if left.is_empty() {
            return None;
        }
        let k = left.len() as u8;
        let all_of = || {
            let mut nodes: Vec<PolicyNode> = (0..k).map(|i| PolicyNode::new(node::MEMBER, vec![], vec![i])).collect();
            if k > 1 {
                nodes.push(PolicyNode::new(node::ALL, (0..k).collect(), vec![]));
            }
            nodes
        };
        let rules = self.rules().iter().map(|r| (r.class, all_of())).collect();
        Some(Policy::from_rules(left, rules))
    }
}

/// POLICY_SET's subset charge (CHAIN-SPEC 5.4), fixed by the body and
/// whether a policy is in force: 10 x 2^m RU per class rule of the new
/// policy made of MEMBER, ALL, ANY and AT_LEAST nodes, m its member
/// count, at most 3 x 10 x 2^16 = 1,966,080; none for an identity's first
/// policy, and none for a rule with time or weight nodes, which is
/// compared node by node.
pub fn policy_set_work(new: &Policy, policy_in_force: bool) -> u64 {
    policy_set_work_at(new, policy_in_force, crate::work::SUBSET_CHARGE)
}

/// `policy_set_work` at `per_subset` RU a subset, the price table's
/// (`work::Prices::subset`): rule set L's 10, which `policy_set_work`
/// takes, or `W1`'s. Saturates.
pub fn policy_set_work_at(new: &Policy, policy_in_force: bool, per_subset: u64) -> u64 {
    if !policy_in_force {
        return 0;
    }
    let per_rule = per_subset.saturating_mul(1u64 << new.members.len().min(59));
    let plain = |r: &PolicyRule<'_>| {
        r.nodes.iter().all(|n| matches!(n.op, node::MEMBER | node::ALL | node::ANY | node::AT_LEAST))
    };
    new.rules().iter().filter(|r| plain(r)).map(|_| per_rule).sum()
}

/// The signature item of signer `i` of a list whose co-signers start at
/// entry `first`: 1 for entry 0, `first + i` for co-signer i.
pub fn signer_item(i: usize, first: usize) -> u32 {
    if i == 0 {
        1
    } else {
        (first + i) as u32
    }
}

/// The root's depth: 1 for a leaf, else 1 more than its deepest input.
/// Inputs that are not earlier nodes count as leaves; `Policy::check`
/// refuses them first.
fn root_depth(nodes: &[PolicyNode]) -> usize {
    let mut depth = vec![1usize; nodes.len()];
    for (i, n) in nodes.iter().enumerate() {
        let below = n.inputs.iter().filter_map(|&j| depth.get(usize::from(j)).filter(|_| usize::from(j) < i));
        depth[i] = 1 + below.copied().max().unwrap_or(0);
    }
    depth.last().copied().unwrap_or(0)
}

/// What a proposal-mode rule reads besides its members: the block's time,
/// when the proposal was queued (0: not yet), and each weight node's
/// verdict by node index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Context {
    pub now_ms: u64,
    pub queued_ms: u64,
    /// (node index, holds).
    pub weights: Vec<(usize, bool)>,
}

/// A rule's value: `signed` is the set of member indexes that signed
/// (direct mode) or approved (proposal mode), bit i for member i. Without
/// a context (direct mode) AFTER, DELAY and the weight nodes are false.
/// An input that is not an earlier node reads false. Allocates nothing.
pub fn evaluate(nodes: &[PolicyNode], signed: u16, ctx: Option<&Context>) -> bool {
    eval_nodes(nodes, signed, ctx, false)
}

/// A proposal-mode rule with its DELAY nodes read as true (1.12): when this
/// holds and the proposal is not queued yet, the first PROPOSAL_EXECUTE
/// sets `queuedMs` and stops; once `evaluate` holds, EXECUTE runs the
/// action.
pub fn evaluate_except_delay(nodes: &[PolicyNode], signed: u16, ctx: Option<&Context>) -> bool {
    eval_nodes(nodes, signed, ctx, true)
}

/// Node values in a fixed array: an input is a `u8`, so no node past the
/// 256th is ever an input, and a later root is computed but not kept.
fn eval_nodes(nodes: &[PolicyNode], signed: u16, ctx: Option<&Context>, delay_holds: bool) -> bool {
    let mut val = [false; 256];
    let mut last = false;
    for (i, n) in nodes.iter().enumerate() {
        let input = |j: &u8| usize::from(*j) < i && val[usize::from(*j)];
        let arg_u64 = || n.arg.iter().fold(0u64, |a, &b| a.wrapping_shl(8) | u64::from(b));
        let v = match n.op {
            node::MEMBER => n.arg.first().is_some_and(|&k| k < 16 && signed >> k & 1 == 1),
            node::ALL => n.inputs.iter().all(input),
            node::ANY => n.inputs.iter().any(input),
            node::AT_LEAST => {
                n.inputs.iter().filter(|j| input(j)).count() >= n.arg.first().copied().unwrap_or(0).into()
            }
            node::AFTER => ctx.is_some_and(|c| c.now_ms >= arg_u64()),
            node::DELAY => {
                delay_holds
                    || ctx.is_some_and(|c| {
                        c.queued_ms != 0 && c.now_ms >= c.queued_ms.saturating_add(arg_u64().saturating_mul(3_600_000))
                    })
            }
            _ => ctx.is_some_and(|c| c.weights.iter().any(|&(k, holds)| k == i && holds)),
        };
        if let Some(slot) = val.get_mut(i) {
            *slot = v;
        }
        last = v;
    }
    last
}

/// The minimal-set rule (1.9, direct mode): the rule holds with `signed`
/// and fails without any one of its members.
pub fn minimal_set_ok(nodes: &[PolicyNode], signed: u16) -> bool {
    evaluate(nodes, signed, None)
        && (0..16).filter(|x| signed >> x & 1 == 1).all(|x| !evaluate(nodes, signed & !(1 << x), None))
}

/// What the strengthening check of a POLICY_SET found, and its cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Strengthening {
    /// Whether the change strengthens the policy and so applies at once.
    pub strengthens: bool,
    /// The subsets of the new members the check visits, in the
    /// reference's order: rule by rule as the new policy lists them, each
    /// rule's subsets ascending, stopping after the first that meets the
    /// new rule but not the old. What a POLICY_SET pays is fixed by its
    /// body instead (`policy_set_work`, CHAIN-SPEC 5.4).
    pub subsets_visited: u64,
}

/// Whether a POLICY_SET from `old` to `new` strengthens the policy and so
/// applies at once (1.9); `strengthening` gives the cost too.
pub fn strengthens(old: &Policy, new: &Policy) -> bool {
    strengthening(old, new).strengthens
}

/// The strengthening check (1.9): every new member was a member, the same
/// classes have rules, and for each class every set of new members that
/// meets the new rule meets the old one, members matched by address. A
/// rule with time or weight nodes, in either policy, must stay unchanged:
/// the same nodes, byte for byte, each MEMBER node naming the same address
/// in both policies, even where other members' indexes moved. Any other
/// change weakens the policy and waits `policyDelayMs`.
///
/// Each rule is evaluated over all 2^n subsets at once, one bit per
/// subset, so the cost is a few thousand word operations per node, not
/// 2^16 evaluations. A new policy of more than 16 members, which step 6
/// refuses, is reported as weakening with no subset visited.
pub fn strengthening(old: &Policy, new: &Policy) -> Strengthening {
    let weakens = |visited| Strengthening { strengthens: false, subsets_visited: visited };
    let to_old: Option<Vec<usize>> =
        new.members.iter().map(|x| old.members.iter().position(|y| y.id == x.id)).collect();
    let Some(to_old) = to_old else { return weakens(0) };
    let classes = |p: &Policy| {
        let mut c: Vec<u8> = p.rules().iter().map(|r| r.class).collect();
        c.sort_unstable();
        c.dedup();
        c
    };
    if classes(old) != classes(new) || new.members.len() > 16 {
        return weakens(0);
    }
    // A MEMBER node's address in a policy, by its index.
    let named = |p: &Policy, n: &PolicyNode| n.arg.first().and_then(|&k| p.members.get(usize::from(k))).map(|m| m.id);
    let n = new.members.len() as u32;
    let all_sets = 1u64 << n;
    let mut visited = 0;
    for r in new.rules() {
        let Some(o) = old.rule(r.class) else { return weakens(visited) };
        let plain = |ns: &[PolicyNode]| {
            ns.iter().all(|x| matches!(x.op, node::MEMBER | node::ALL | node::ANY | node::AT_LEAST))
        };
        if !plain(r.nodes) || !plain(o.nodes) {
            let moved = r.nodes.iter().any(|x| x.op == node::MEMBER && named(new, x) != named(old, x));
            if r.nodes != o.nodes || moved {
                return weakens(visited);
            }
            continue;
        }
        // Subset s of the new members meets the new rule; the old rule is
        // read over the same subsets, each old member true where a new
        // member with its address is.
        let new_sets = rule_sets(r.nodes, n, |k| member_sets(usize::from(k), n));
        let old_sets = rule_sets(o.nodes, n, |k| {
            let mut sets = Sets::none(n);
            for (i, _) in to_old.iter().enumerate().filter(|(_, &j)| j == usize::from(k)) {
                sets.or(&member_sets(i, n));
            }
            sets
        });
        match new_sets.first_not_in(&old_sets) {
            Some(first) => return weakens(visited + first + 1),
            None => visited += all_sets,
        }
    }
    Strengthening { strengthens: true, subsets_visited: visited }
}

/// A set of signer sets over `n` members: bit s for the subset whose
/// members are the bits of s, 2^n bits in all.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Sets {
    words: Vec<u64>,
    /// The valid bits of the last word (all of them from n = 6).
    mask: u64,
}

impl Sets {
    fn none(n: u32) -> Sets {
        let words = (1usize << n).div_ceil(64);
        let mask = if n >= 6 { u64::MAX } else { (1u64 << (1u32 << n)) - 1 };
        Sets { words: vec![0; words], mask }
    }

    fn all(n: u32) -> Sets {
        let mut s = Sets::none(n);
        s.words.iter_mut().for_each(|w| *w = u64::MAX);
        *s.words.last_mut().expect("at least one word") &= s.mask;
        s
    }

    fn or(&mut self, other: &Sets) {
        self.words.iter_mut().zip(&other.words).for_each(|(a, b)| *a |= b);
    }

    fn and(&mut self, other: &Sets) {
        self.words.iter_mut().zip(&other.words).for_each(|(a, b)| *a &= b);
    }

    /// The first subset in `self` and not in `other`, in ascending order.
    fn first_not_in(&self, other: &Sets) -> Option<u64> {
        self.words.iter().zip(&other.words).enumerate().find_map(|(w, (a, b))| {
            let d = a & !b;
            (d != 0).then(|| w as u64 * 64 + u64::from(d.trailing_zeros()))
        })
    }
}

/// The subsets of `n` members that hold member `i`.
fn member_sets(i: usize, n: u32) -> Sets {
    // Within a word, bit b of word w is subset 64w + b; member i < 6 is a
    // fixed pattern of the low six bits, member i >= 6 a bit of w.
    const LOW: [u64; 6] = [
        0xAAAA_AAAA_AAAA_AAAA,
        0xCCCC_CCCC_CCCC_CCCC,
        0xF0F0_F0F0_F0F0_F0F0,
        0xFF00_FF00_FF00_FF00,
        0xFFFF_0000_FFFF_0000,
        0xFFFF_FFFF_0000_0000,
    ];
    let mut s = Sets::none(n);
    if i >= n as usize {
        return s;
    }
    let mask = s.mask;
    for (w, word) in s.words.iter_mut().enumerate() {
        *word = if i < 6 {
            LOW[i]
        } else if (w >> (i - 6)) & 1 == 1 {
            u64::MAX
        } else {
            0
        } & mask;
    }
    s
}

/// A plain rule (MEMBER, ALL, ANY, AT_LEAST) over all subsets at once;
/// `leaf` gives a MEMBER node's sets. Reads as `evaluate` does: an input
/// that is not an earlier node is false, and any other node is false.
fn rule_sets(nodes: &[PolicyNode], n: u32, leaf: impl Fn(u8) -> Sets) -> Sets {
    let none = Sets::none(n);
    let mut val: Vec<Sets> = Vec::with_capacity(nodes.len());
    for (i, node) in nodes.iter().enumerate() {
        let input = |j: &u8| if usize::from(*j) < i { &val[usize::from(*j)] } else { &none };
        let v = match node.op {
            node::MEMBER => node.arg.first().map_or_else(|| none.clone(), |&k| leaf(k)),
            node::ALL => {
                let mut acc = Sets::all(n);
                node.inputs.iter().for_each(|j| acc.and(input(j)));
                acc
            }
            node::ANY => {
                let mut acc = none.clone();
                node.inputs.iter().for_each(|j| acc.or(input(j)));
                acc
            }
            node::AT_LEAST => {
                // at_least[c]: the subsets where at least c of the inputs
                // read so far hold, updated in place from the top down.
                let k = usize::from(node.arg.first().copied().unwrap_or(0));
                let mut at_least: Vec<Sets> = vec![none.clone(); k + 1];
                at_least[0] = Sets::all(n);
                for j in &node.inputs {
                    let x = input(j);
                    for c in (1..=k).rev() {
                        let (lower, upper) = at_least.split_at_mut(c);
                        let (below, here) = (&lower[c - 1], &mut upper[0]);
                        for ((h, b), xw) in here.words.iter_mut().zip(&below.words).zip(&x.words) {
                            *h |= b & xw;
                        }
                    }
                }
                at_least.swap_remove(k)
            }
            _ => none.clone(),
        };
        val.push(v);
    }
    val.pop().unwrap_or(none)
}

// ------------------------------------------------------------ proposals

/// A weight node's running sums over a proposal's approvers: the sum of
/// what they add, and how many added.
pub type WeightSum = (u128, u32);

/// `total x bps / 10,000`, rounded down, without overflow for any
/// `total`; saturates at `u128::MAX`.
fn bps_of(total: u128, bps: u128) -> u128 {
    let (q, r) = (total / 10_000, total % 10_000);
    q.saturating_mul(bps).saturating_add(r * bps / 10_000)
}

/// Whether `a x b >= c x d`, exactly.
fn mul_ge(a: u128, b: u128, c: u128, d: u128) -> bool {
    fn wide(x: u128, y: u128) -> (u128, u128) {
        let (xh, xl, yh, yl) = (x >> 64, x & u64::MAX as u128, y >> 64, y & u64::MAX as u128);
        let ll = xl * yl;
        let (lh, hl) = (xl * yh, xh * yl);
        let mid = (ll >> 64) + (lh & u64::MAX as u128) + (hl & u64::MAX as u128);
        let lo = (ll & u64::MAX as u128) | (mid << 64);
        let hi = xh * yh + (lh >> 64) + (hl >> 64) + (mid >> 64);
        (hi, lo)
    }
    wide(a, b) >= wide(c, d)
}

/// 1.12's limits on a weight node's argument (`PolicyFault::WeightArg`).
fn weight_arg_ok(a: &Args, max_reads: u32) -> bool {
    let capped =
        |min: u64, cap_bps: u16| cap_bps <= 10_000 && (cap_bps == 0 || u128::from(min) * u128::from(cap_bps) >= 10_000);
    match *a {
        Args::TdhSum { min, cap_bps, .. } => min >= 1 && capped(min, cap_bps),
        Args::TdhShare { bps, cap_bps, .. } => (1..=10_000).contains(&bps) && cap_bps <= 10_000,
        Args::TdhCount { per_signer, k } => per_signer >= 1 && k >= 1,
        Args::RepSum { category, min, cap_bps, .. } => category != ZERO32 && min >= 1 && capped(min, cap_bps),
        Args::RepCount { category, per_signer, k, .. } => {
            category != ZERO32 && per_signer >= 1 && (1..=max_reads).contains(&k)
        }
        Args::After { .. } | Args::Delay { .. } => true,
    }
}

/// The most approvers a PROPOSAL_EXECUTE can need to list for node `n`
/// (1.12): REP_COUNT's k; for REP_SUM, min over its cap rounded up, or 1
/// with no cap; 0 for any other node. A rule's nodes need at most 256 in
/// all (`PolicyFault::RepReads`).
pub fn rep_need(n: &PolicyNode) -> u64 {
    match n.args() {
        Some(Args::RepCount { k, .. }) => k.into(),
        Some(Args::RepSum { min, cap_bps, .. }) => {
            let cap = u128::from(min) * u128::from(cap_bps) / 10_000;
            if cap_bps != 0 && cap != 0 {
                // At most min, which is a u64.
                u128::from(min).div_ceil(cap) as u64
            } else {
                1
            }
        }
        _ => 0,
    }
}

/// One new approver's snapshot-day TDH into the running sums of TDH node
/// `n` (1.12), with `total` the snapshot day's `totalTDH`. TDH_SUM and
/// TDH_SHARE: below `floor` an approver adds nothing; else it adds its
/// TDH, at most the cap (`cap_bps` of TDH_SUM's `min`, of `total` for
/// TDH_SHARE; none when `cap_bps` is 0), and counts one. TDH_COUNT counts
/// the approvers holding `per_signer`. `None` for any other node.
pub fn tdh_add(n: &PolicyNode, sums: WeightSum, tdh: u128, total: u128) -> Option<WeightSum> {
    let (s, c) = sums;
    let (base, cap_bps, floor) = match n.args()? {
        Args::TdhSum { min, cap_bps, floor } => (u128::from(min), cap_bps, floor),
        Args::TdhShare { cap_bps, floor, .. } => (total, cap_bps, floor),
        Args::TdhCount { per_signer, .. } => {
            return Some((s, c.saturating_add(u32::from(tdh >= u128::from(per_signer)))));
        }
        _ => return None,
    };
    if tdh < u128::from(floor) {
        return Some((s, c));
    }
    let add = if cap_bps == 0 { tdh } else { tdh.min(bps_of(base, cap_bps.into())) };
    Some((s.saturating_add(add), c.saturating_add(1)))
}

/// Whether TDH node `n` holds with these sums (1.12): TDH_SUM when the sum
/// reaches `min`; TDH_SHARE when `total` is not zero and the sum reaches
/// `bps` of it; TDH_COUNT when `k` approvers counted. `None` for any other
/// node.
pub fn tdh_holds(n: &PolicyNode, sums: WeightSum, total: u128) -> Option<bool> {
    let (s, c) = sums;
    Some(match n.args()? {
        Args::TdhSum { min, .. } => s >= u128::from(min),
        Args::TdhShare { bps, .. } => total > 0 && mul_ge(s, 10_000, bps.into(), total),
        Args::TdhCount { k, .. } => c >= k,
        _ => return None,
    })
}

/// A listed approver's REP in a REP node's category: `RatingTotal`'s
/// `(sum, raters)` for the approver's principal, `(0, 0)` when it has
/// none. The executor reads it; for the ALL category, ALL's own record. A
/// sum of totals, such as ALL's across categories, is `rep_total_sum`'s.
pub type RepTotal = (i128, u64);

/// A test of an address, such as whether it is bound to an identity or
/// proven.
pub type AddressTest<'a> = dyn Fn(&[u8; 20]) -> bool + 'a;

/// The sum of REP totals, exact and then clamped: the values' true sum
/// (which may pass i128 on the way and come back) at most `i128::MAX` and
/// at least `i128::MIN`, and the raters' at most `u64::MAX`. Exact first,
/// so the result does not depend on the order of the parts, as a sum
/// saturated at each step would.
pub fn rep_total_sum(parts: &[RepTotal]) -> RepTotal {
    // The true sum is `acc + wraps x 2^128`.
    let (mut acc, mut wraps) = (0i128, 0i64);
    let mut raters: u128 = 0;
    for &(v, r) in parts {
        let (next, over) = acc.overflowing_add(v);
        if over {
            wraps += if v > 0 { 1 } else { -1 };
        }
        acc = next;
        raters += u128::from(r);
    }
    let sum = match wraps.cmp(&0) {
        core::cmp::Ordering::Greater => i128::MAX,
        core::cmp::Ordering::Less => i128::MIN,
        core::cmp::Ordering::Equal => acc,
    };
    (sum, u64::try_from(raters).unwrap_or(u64::MAX))
}

/// What one listed approver adds to REP_SUM node `n` (1.12): nothing below
/// `floor`, else its REP, at most the cap (`cap_bps` of `min`; none when
/// `cap_bps` is 0). `None` for any other node.
pub fn rep_sum_adds(n: &PolicyNode, total: RepTotal) -> Option<u128> {
    let Args::RepSum { min, cap_bps, floor, .. } = n.args()? else { return None };
    let (r, _) = total;
    if r < i128::from(floor) {
        return Some(0);
    }
    // r >= floor >= 0 here.
    let r = r as u128;
    Some(if cap_bps == 0 { r } else { r.min(u128::from(min) * u128::from(cap_bps) / 10_000) })
}

/// Whether one listed approver counts for REP_COUNT node `n` (1.12): REP
/// of at least `per_signer`, from at least `min_raters` raters. `None` for
/// any other node.
pub fn rep_count_counts(n: &PolicyNode, total: RepTotal) -> Option<bool> {
    let Args::RepCount { per_signer, min_raters, .. } = n.args()? else { return None };
    let (r, raters) = total;
    Some(r >= i128::from(per_signer) && raters >= u64::from(min_raters))
}

/// Whether REP node `n` holds over the approvers a PROPOSAL_EXECUTE lists
/// for it, `totals` one per listed approver (1.12): REP_SUM when what they
/// add reaches `min`, REP_COUNT when `k` of them count. Each adds zero or
/// more, so listing fewer approvers can only lower the result. `None` for
/// any other node.
pub fn rep_holds(n: &PolicyNode, totals: &[RepTotal]) -> Option<bool> {
    match n.args()? {
        Args::RepSum { min, .. } => {
            let sum = totals.iter().map(|&t| rep_sum_adds(n, t).unwrap_or(0)).fold(0u128, u128::saturating_add);
            Some(sum >= u128::from(min))
        }
        Args::RepCount { k, .. } => {
            let count = totals.iter().filter(|&&t| rep_count_counts(n, t) == Some(true)).count();
            Some(count >= k as usize)
        }
        _ => None,
    }
}

/// `policyHash = H("6529.PolicyHash.v1", uint64 seq, bytes32
/// keccak256(CE(policy)))` (1.12): the policy in force and its number,
/// AccountPolicy's `seq`, so a policy that returns to earlier bytes gets a
/// new hash. An error only for a policy past a CE maximum.
pub fn policy_hash(policy: &Policy, seq: u64) -> Result<B32, EncodeError> {
    Ok(Abi::tagged("6529.PolicyHash.v1").uint(seq.into()).bytes32(&keccak256(&policy.encode()?)).hash())
}

/// The message an approval signs (1.12), `ApproveProposal(bytes32
/// proposalId, bytes32 account, uint16 opType, BalanceTransferBody action,
/// uint64 expiresAt)`: the proposal's id and its terms, as its
/// PROPOSAL_CREATE gave them and its Proposal record keeps them.
pub fn approve_message(proposal_id: &B32, terms: &ProposalCreate) -> Value {
    Value::Struct(vec![
        Value::b32(proposal_id),
        Value::b32(&terms.account),
        Value::Uint(terms.op_type.into()),
        Op::BalanceTransfer(terms.action.clone()).to_value(),
        Value::Uint(terms.expires_at.into()),
    ])
}

/// The digest an approval signs (1.12): `keccak256(0x1901 ||
/// domainSeparator || hashStruct(ApproveProposal))`, in the transactions'
/// "6529 Network" domain of `network_id`.
pub fn approve_digest(network_id: &B32, proposal_id: &B32, terms: &ProposalCreate) -> B32 {
    let msg = registry()
        .hash_struct("ApproveProposal", &approve_message(proposal_id, terms))
        .expect("ApproveProposal has fixed-size fields only");
    keccak256_parts(&[b"\x19\x01", &domain_separator(network_id), &msg])
}

/// The wallets that signed a PROPOSAL_APPROVE's approvals over `digest`
/// (`approve_digest`), in the body's order (1.12). An approval that
/// recovers no address, or is not in its one canonical encoding, is
/// 0x220C naming field 2 and its 1-based position. Step 6 has refused an
/// approval that is not 65 bytes; one such is 0x220C too.
pub fn approval_signers(digest: &B32, approvals: &[Vec<u8>], v: &impl sig::Verifier) -> Result<Vec<[u8; 20]>, Reject> {
    approvals
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let invalid = Reject::field(codes::PROPOSAL_APPROVAL_INVALID, 2, i as u32 + 1);
            let a: &[u8; 65] = a.as_slice().try_into().map_err(|_| invalid)?;
            v.recover_secp256k1(digest, a).map_err(|_| invalid)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(i: u8) -> PolicyNode {
        PolicyNode::new(node::MEMBER, vec![], vec![i])
    }
    fn k(k: u8, inputs: Vec<u8>) -> PolicyNode {
        PolicyNode::new(node::AT_LEAST, inputs, vec![k])
    }
    fn all(inputs: Vec<u8>) -> PolicyNode {
        PolicyNode::new(node::ALL, inputs, vec![])
    }
    fn any(inputs: Vec<u8>) -> PolicyNode {
        PolicyNode::new(node::ANY, inputs, vec![])
    }
    fn policy(n: u8, money: Vec<PolicyNode>, pol: Vec<PolicyNode>) -> Policy {
        Policy::from_rules(
            (1..=n).map(|i| PolicyMember { kind: 1, id: crate::hash::address_word(&[i; 20]) }).collect(),
            vec![(class::MONEY, money), (class::POLICY, pol)],
        )
    }
    fn v1() -> Rules {
        Rules::v1(ZERO32)
    }
    fn two_of_three() -> Vec<PolicyNode> {
        vec![m(0), m(1), m(2), k(2, vec![0, 1, 2])]
    }
    fn be(x: u64, n: usize) -> Vec<u8> {
        x.to_be_bytes()[8 - n..].to_vec()
    }
    fn after(t: u64) -> PolicyNode {
        PolicyNode::new(node::AFTER, vec![], be(t, 8))
    }
    fn delay(hours: u32) -> PolicyNode {
        PolicyNode::new(node::DELAY, vec![], be(hours.into(), 4))
    }
    fn tdh_sum(min: u64, cap_bps: u16, floor: u64) -> PolicyNode {
        PolicyNode::new(node::TDH_SUM, vec![], [be(min, 8), be(cap_bps.into(), 2), be(floor, 8)].concat())
    }
    fn tdh_share(bps: u16, cap_bps: u16, floor: u64) -> PolicyNode {
        let arg = [be(bps.into(), 2), be(cap_bps.into(), 2), be(floor, 8)].concat();
        PolicyNode::new(node::TDH_SHARE, vec![], arg)
    }
    fn tdh_count(per_signer: u64, k: u32) -> PolicyNode {
        PolicyNode::new(node::TDH_COUNT, vec![], [be(per_signer, 8), be(k.into(), 4)].concat())
    }
    const CATEGORY: B32 = [0x5a; 32];
    fn rep_sum(min: u64, cap_bps: u16, floor: u64) -> PolicyNode {
        let arg = [CATEGORY.to_vec(), be(min, 8), be(cap_bps.into(), 2), be(floor, 8)].concat();
        PolicyNode::new(node::REP_SUM, vec![], arg)
    }
    fn rep_count(per_signer: u64, k: u32, min_raters: u32) -> PolicyNode {
        let arg = [CATEGORY.to_vec(), be(per_signer, 8), be(k.into(), 4), be(min_raters.into(), 4)].concat();
        PolicyNode::new(node::REP_COUNT, vec![], arg)
    }

    #[test]
    fn classes_and_shared_operations() {
        // The operations a policy governs (1.9): MONEY, an identity's
        // PAYOUT_SET included; POLICY; RECOVERY. The rest one wallet signs.
        for c in [code::BALANCE_TRANSFER, code::PAYOUT_SET, code::AWARD_DELIVERY_SET, code::AWARD_CLAIM] {
            assert_eq!(class_of(c), Some(class::MONEY), "0x{c:04X}");
        }
        for c in [code::COLLECTION_CREATE, code::WORK_CREATE, code::CLASS_ADD, code::CREATOR_ACCEPT, code::NFT_MINT] {
            assert_eq!(class_of(c), Some(class::MONEY), "0x{c:04X}");
        }
        for c in [code::NFT_TRANSFER, code::NFT_BURN, code::RECEIPT_ACCEPT] {
            assert_eq!(class_of(c), None, "0x{c:04X}: principal zero");
        }
        // Rule version 18's content changes: the offer or freeze and the
        // renounce MONEY; the acceptance at principal zero, and the cancel,
        // which for an identity one wallet other than the act's signs, none.
        for c in [code::CONTENT_SET, code::POWER_RENOUNCE] {
            assert_eq!(class_of(c), Some(class::MONEY), "0x{c:04X}");
        }
        assert_eq!(class_of(code::CONTENT_ACCEPT), None, "principal zero");
        assert_eq!(class_of(code::POWER_CANCEL), None, "not governed for an identity");
        for c in [code::POLICY_SET, code::POLICY_CANCEL, code::NONCE_SKIP] {
            assert_eq!(class_of(c), Some(class::POLICY), "0x{c:04X}");
        }
        assert_eq!(class_of(code::RECOVERY_START), Some(class::RECOVERY));
        for c in [
            code::PENDING_CLAIM,
            code::SHARED_CREATE,
            code::RATING_SET,
            code::PROFILE_REPLACE,
            code::HANDLE_CLAIM,
            code::CAPABILITY_GRANT,
            code::CAPABILITY_REVOKE,
            code::PROPOSAL_CREATE,
            code::VALIDATOR_SEAT_SET,
        ] {
            assert_eq!(class_of(c), None, "0x{c:04X}");
        }
    }

    #[test]
    fn limits() {
        let ok = policy(3, two_of_three(), vec![m(0), m(1), m(2), k(3, vec![0, 1, 2])]);
        assert_eq!(ok.check(&v1()), Ok(()));
        assert_eq!(Policy::from_value(&ok.to_value()), Some(ok.clone()));
        assert_eq!(
            ok.check(&Rules { max_shared_members: 2, ..v1() }),
            Err(PolicyFault::MemberCount),
            "maxSharedMembers is a rule value"
        );
        let with = |f: fn(&mut Policy)| {
            let mut p = ok.clone();
            f(&mut p);
            p.check(&v1())
        };
        assert_eq!(with(|p| p.version = 2), Err(PolicyFault::Version));
        assert_eq!(with(|p| p.members[1].kind = 2), Err(PolicyFault::MemberKind), "ACCOUNT is reserved");
        assert_eq!(with(|p| p.members[1].id = [9; 32]), Err(PolicyFault::MemberKind));
        assert_eq!(with(|p| p.members[1].id = ZERO32), Err(PolicyFault::MemberZero), "the zero address");
        assert_eq!(with(|p| p.members[2].id = p.members[0].id), Err(PolicyFault::MembersRepeat));
        // MONEY's run is nodes 0-3 and POLICY's 4-7.
        fn policy_run(p: &mut Policy, class: u8) {
            p.nodes[4..].iter_mut().for_each(|n| n.class = class);
        }
        assert_eq!(with(|p| policy_run(p, class::MONEY)), Err(PolicyFault::Classes), "one MONEY run");
        assert_eq!(with(|p| policy_run(p, 4)), Err(PolicyFault::Classes));
        assert_eq!(with(|p| p.nodes[3].op = 21), Err(PolicyFault::NodeOp(3)), "LEVEL_COUNT is reserved");
        assert_eq!(with(|p| p.nodes[0].arg = vec![0, 0]), Err(PolicyFault::NodeOp(0)));
        assert_eq!(with(|p| p.nodes[1].inputs = vec![0]), Err(PolicyFault::Inputs(1)));
        assert_eq!(with(|p| p.nodes[3].inputs = vec![]), Err(PolicyFault::Inputs(3)));
        assert_eq!(with(|p| p.nodes[3].inputs = vec![0, 4]), Err(PolicyFault::ForwardInput(3)));
        assert_eq!(with(|p| p.nodes[3].arg = vec![4]), Err(PolicyFault::AtLeastK(3)));
        assert_eq!(with(|p| p.nodes[2].arg = vec![3]), Err(PolicyFault::MemberIndex(2)));
        // Inputs index their own run: POLICY's root names its members 0-2
        // as nodes 0-2 of its run, and node 3 of the run is no input of it.
        assert_eq!(ok.nodes[7].inputs, vec![0, 1, 2]);
        assert_eq!(with(|p| p.nodes[7].inputs = vec![0, 1, 3]), Err(PolicyFault::ForwardInput(3)));
        // A time node makes a proposal-mode rule: MONEY only.
        let mut money_after = ok.clone();
        money_after.set_rule(class::MONEY, vec![m(0), after(0), all(vec![0, 1])]);
        assert_eq!(money_after.check(&v1()), Ok(()));
        let mut policy_after = ok.clone();
        policy_after.set_rule(class::POLICY, vec![m(0), after(0), all(vec![0, 1])]);
        assert_eq!(policy_after.check(&v1()), Err(PolicyFault::ProposalClass));
        // Nine weight nodes.
        let w = tdh_count(1, 1);
        let mut nine = ok.clone();
        let mut run = vec![w.clone(); 9];
        run.push(any((0..9).collect()));
        nine.set_rule(class::MONEY, run);
        assert_eq!(nine.check(&v1()), Err(PolicyFault::WeightNodes));
        let mut run = vec![w.clone(); 8];
        run.push(any((0..8).collect()));
        nine.set_rule(class::MONEY, run);
        assert_eq!(nine.check(&v1()), Ok(()));
    }

    #[test]
    fn the_flat_form() {
        // CHAIN-SPEC 1.9: one list of nodes, each class's one run, classes
        // ascending, at most 32 nodes a class.
        let ok = policy(3, two_of_three(), vec![m(0), m(1), m(2), k(3, vec![0, 1, 2])]);
        let classes: Vec<u8> = ok.nodes.iter().map(|n| n.class).collect();
        assert_eq!(classes, [1, 1, 1, 1, 2, 2, 2, 2]);
        let rules = ok.rules();
        assert_eq!(rules.iter().map(|r| (r.class, r.nodes.len())).collect::<Vec<_>>(), [(1, 4), (2, 4)]);
        assert_eq!(ok.rule(class::POLICY).unwrap().nodes, &ok.nodes[4..]);
        assert_eq!(ok.rule(class::RECOVERY), None);
        assert_eq!(Policy::from_fields(&ok.fields()), Some(ok.clone()));
        assert_eq!(Policy::from_value(&ok.to_value()), Some(ok.clone()));
        // from_rules sorts the rules by class; set_rule keeps them sorted.
        let members = ok.members.clone();
        let backwards = Policy::from_rules(
            members.clone(),
            vec![(class::POLICY, ok.rule(class::POLICY).unwrap().nodes.to_vec()), (class::MONEY, two_of_three())],
        );
        assert_eq!(backwards, ok);
        let mut r = ok.clone();
        r.set_rule(class::RECOVERY, vec![m(0)]);
        r.set_rule(class::MONEY, vec![m(1)]);
        let classes: Vec<u8> = r.nodes.iter().map(|n| n.class).collect();
        assert_eq!(classes, [1, 2, 2, 2, 2, 3]);
        assert_eq!(r.check(&v1()), Ok(()));
        // POLICY's nodes before MONEY's, or a class in two runs: Runs.
        let mut swapped = ok.clone();
        swapped.nodes.rotate_left(4);
        assert_eq!(swapped.rules().iter().map(|r| r.class).collect::<Vec<_>>(), [2, 1]);
        assert_eq!(swapped.check(&v1()), Err(PolicyFault::Runs));
        let mut split = ok.clone();
        split.nodes.swap(3, 4);
        assert_eq!(split.rules().len(), 4);
        assert_eq!(split.check(&v1()), Err(PolicyFault::Runs));
        // 33 nodes in one class.
        let mut long = ok.clone();
        let mut run = vec![m(0); 32];
        run.push(any((0..32).collect()));
        long.set_rule(class::MONEY, run);
        assert_eq!(long.check(&v1()), Err(PolicyFault::RunLength));
        // No nodes at all: no MONEY or POLICY rule.
        let empty = Policy { nodes: vec![], ..ok.clone() };
        assert_eq!(empty.rules(), vec![]);
        assert_eq!(empty.check(&v1()), Err(PolicyFault::Classes));
    }

    #[test]
    fn inputs_and_members_once() {
        // CHAIN-SPEC 1.9's limits: a node names an input once,
        // and a rule names a member once.
        let check = |money: Vec<PolicyNode>| policy(2, money, vec![m(0), m(1), k(2, vec![0, 1])]).check(&v1());
        assert_eq!(check(vec![m(0), m(1), k(2, vec![0, 1])]), Ok(()));
        assert_eq!(check(vec![m(0), m(1), k(2, vec![0, 0])]), Err(PolicyFault::RepeatedInput(2)));
        assert_eq!(check(vec![m(0), m(1), any(vec![1, 0, 1])]), Err(PolicyFault::RepeatedInput(2)));
        assert_eq!(check(vec![m(0), m(0), k(2, vec![0, 1])]), Err(PolicyFault::MemberTwice));
        assert_eq!(check(vec![m(1), m(0), m(1), any(vec![0, 1, 2])]), Err(PolicyFault::MemberTwice));
        // A node's faults come first, then a member twice, then depth.
        assert_eq!(check(vec![m(0), m(0), k(3, vec![0, 1])]), Err(PolicyFault::AtLeastK(2)));
        let deep = vec![m(0), m(0), all(vec![0, 1]), all(vec![2]), all(vec![3]), all(vec![4])];
        assert_eq!(check(deep), Err(PolicyFault::MemberTwice));
        // Every node is the root or reaches it through inputs.
        assert_eq!(check(vec![m(0), m(1), m(1)]), Err(PolicyFault::MemberTwice));
        assert_eq!(check(vec![m(0), m(1)]), Err(PolicyFault::Unreachable), "the root is m(1) alone");
        assert_eq!(check(vec![m(0), m(1), any(vec![1])]), Err(PolicyFault::Unreachable));
        assert_eq!(check(vec![m(0), m(1), any(vec![0]), any(vec![1, 2])]), Ok(()), "through node 2");
        assert_eq!(check(vec![m(0), m(1), any(vec![0, 1]), any(vec![0, 1])]), Err(PolicyFault::Unreachable));
        // Each rule may name every member.
        assert_eq!(
            policy(2, vec![m(0), m(1), any(vec![0, 1])], vec![m(1), m(0), all(vec![0, 1])]).check(&v1()),
            Ok(())
        );
    }

    #[test]
    fn rep_reads_follow_the_rule_set() {
        // maxRepReads (0x0640) bounds REP_COUNT's k and a rule's reads; rule
        // version 1 sets it at 256.
        assert_eq!(v1().max_rep_reads, 256);
        let few = Rules { max_rep_reads: 20, ..v1() };
        let money = |nodes: Vec<PolicyNode>, r: &Rules| policy(2, nodes, vec![m(0)]).check(r);
        assert_eq!(money(vec![rep_count(1, 20, 0)], &few), Ok(()));
        assert_eq!(money(vec![rep_count(1, 21, 0)], &few), Err(PolicyFault::WeightArg(0)));
        assert_eq!(money(vec![rep_count(1, 21, 0)], &v1()), Ok(()));
        assert_eq!(money(vec![rep_sum(1_000, 500, 0)], &few), Ok(()), "20 reads");
        let both = vec![rep_sum(1_000, 500, 0), rep_count(1, 1, 0), all(vec![0, 1])];
        assert_eq!(money(both.clone(), &few), Err(PolicyFault::RepReads));
        assert_eq!(money(both, &v1()), Ok(()));
    }

    #[test]
    fn an_identitys_policy_is_direct_mode_only() {
        // CHAIN-SPEC 1.9: POLICY_SET and RECOVERY_START on an identity refuse
        // a node other than MEMBER, ALL, ANY and AT_LEAST, 0x2210
        // POLICY_NOT_DIRECT on field 3 and the node's position in the flat
        // list.
        let p = policy(3, two_of_three(), vec![m(0), m(1), m(2), k(3, vec![0, 1, 2])]);
        assert_eq!(p.check_direct_only(), Ok(()));
        let mut timed = p.clone();
        timed.set_rule(class::POLICY, vec![m(0), m(1), all(vec![0, 1])]);
        timed.set_rule(class::MONEY, vec![m(0), after(9), all(vec![0, 1])]);
        assert_eq!(timed.check(&v1()), Ok(()), "a shared account may hold it");
        assert_eq!(timed.check_direct_only(), Err(Reject::field(codes::POLICY_NOT_DIRECT, 3, 2)));
        let mut weighed = p.clone();
        weighed.set_rule(class::MONEY, vec![m(0), tdh_count(1, 1), all(vec![0, 1])]);
        assert_eq!(weighed.check_direct_only(), Err(Reject::field(codes::POLICY_NOT_DIRECT, 3, 2)));
    }

    #[test]
    fn proposal_rules_by_class() {
        // A class's rule is a proposal-mode rule when it holds an AFTER,
        // DELAY or weight node (CHAIN-SPEC 1.12).
        let p = policy(3, two_of_three(), vec![m(0), m(1), m(2), k(3, vec![0, 1, 2])]);
        assert!(!p.is_proposal_rule(class::MONEY) && !p.is_proposal_rule(class::POLICY));
        assert!(!p.is_proposal_rule(class::RECOVERY), "no rule");
        for n in [after(9), delay(48), tdh_count(1, 1), rep_count(1, 1, 0)] {
            let mut q = p.clone();
            q.set_rule(class::MONEY, vec![m(0), n.clone(), all(vec![0, 1])]);
            assert!(q.is_proposal_rule(class::MONEY), "op {}", n.op);
            assert!(!q.is_proposal_rule(class::POLICY));
            assert_eq!(q.check_direct_only(), Err(Reject::field(codes::POLICY_NOT_DIRECT, 3, 2)), "op {}", n.op);
        }
    }

    #[test]
    fn the_size_and_member_limits() {
        // No member at all is MemberCount.
        let p = policy(3, two_of_three(), vec![m(0), m(1), m(2), k(3, vec![0, 1, 2])]);
        let none = Policy { members: vec![], ..p.clone() };
        assert_eq!(none.check(&v1()), Err(PolicyFault::MemberCount));
        // 2,000 CE bytes pass and 2,001 do not. Sixteen members and three
        // rules, each the 16 MEMBER nodes, fifteen AT_LEAST 1 of all of them
        // and an ANY of those: 2,355 bytes. Each AT_LEAST input dropped
        // is one byte less, and the policy stays valid while each rule's
        // first AT_LEAST keeps all sixteen, so the root reaches every node.
        let members: Vec<PolicyMember> =
            (1..=16u8).map(|i| PolicyMember { kind: 1, id: crate::hash::address_word(&[i; 20]) }).collect();
        let rule = || {
            let mut nodes: Vec<PolicyNode> = (0..16).map(m).collect();
            nodes.extend(std::iter::repeat_n(k(1, (0..16).collect()), 15));
            nodes.push(any((16..31).collect()));
            nodes
        };
        let mut sized = Policy::from_rules(
            members,
            vec![(class::MONEY, rule()), (class::POLICY, rule()), (class::RECOVERY, rule())],
        );
        let len = |p: &Policy| p.encode().unwrap().len();
        assert_eq!(len(&sized), 2_355);
        let mut cut = len(&sized) - MAX_POLICY_BYTES;
        for (i, n) in sized.nodes.iter_mut().filter(|n| n.op == node::AT_LEAST).enumerate() {
            if i % 15 == 0 {
                continue;
            }
            let take = cut.min(15);
            n.inputs.truncate(16 - take);
            cut -= take;
        }
        assert_eq!(cut, 0, "enough inputs to drop");
        assert_eq!(len(&sized), MAX_POLICY_BYTES);
        assert_eq!(sized.check(&v1()), Ok(()), "2,000 bytes");
        let n = sized.nodes.iter_mut().find(|n| n.op == node::AT_LEAST && n.inputs.len() < 16).unwrap();
        let next = (0..16u8).find(|j| !n.inputs.contains(j)).unwrap();
        n.inputs.push(next);
        assert_eq!(len(&sized), MAX_POLICY_BYTES + 1);
        assert_eq!(sized.check(&v1()), Err(PolicyFault::Size), "2,001 bytes");
    }

    #[test]
    fn member_checks_for_the_handlers() {
        // The members [1; 20], [2; 20] and [3; 20], by address.
        let p = policy(3, two_of_three(), two_of_three());
        let all = |_: &[u8; 20]| true;
        assert_eq!(p.check_members(None, Some(&all), &all), Ok(()));
        let not_2 = |a: &[u8; 20]| *a != [2; 20];
        assert_eq!(p.check_members(None, Some(&not_2), &all), Err(Reject::field(codes::MEMBER_NOT_BOUND, 2, 2)));
        let only_1 = |a: &[u8; 20]| *a == [1; 20];
        assert_eq!(p.check_members(None, None, &only_1), Err(Reject::field(codes::MEMBER_UNPROVEN, 2, 2)));
        // Member by member: member 1 unproven comes before member 2 unbound.
        let none = |_: &[u8; 20]| false;
        assert_eq!(p.check_members(None, Some(&not_2), &none), Err(Reject::field(codes::MEMBER_UNPROVEN, 2, 1)));
        // Member 2 unbound comes before member 3 unproven.
        let not_3 = |a: &[u8; 20]| *a != [3; 20];
        assert_eq!(p.check_members(None, Some(&not_2), &not_3), Err(Reject::field(codes::MEMBER_NOT_BOUND, 2, 2)));
        // A member the old policy names need not be proven again.
        assert_eq!(p.check_members(Some(&p), None, &none), Ok(()));
        // A shared account binds no one: no binding check.
        assert_eq!(p.check_members(None, None, &all), Ok(()));
    }

    #[test]
    fn rep_totals_sum_exactly_then_clamp() {
        let m = i128::MAX;
        // Saturated step by step, MAX + MAX - MAX would be 0; the exact
        // sum is MAX, in any order.
        assert_eq!(rep_total_sum(&[(m, 1), (m, 1), (-m, 1)]), (m, 3));
        assert_eq!(rep_total_sum(&[(-m, 1), (m, 1), (m, 1)]), (m, 3));
        assert_eq!(rep_total_sum(&[(m, 0), (m, 0)]), (m, 0));
        assert_eq!(rep_total_sum(&[(i128::MIN, 0), (-1, 0)]), (i128::MIN, 0));
        assert_eq!(rep_total_sum(&[(i128::MIN, 0), (-1, 0), (1, 0)]), (i128::MIN, 0));
        assert_eq!(rep_total_sum(&[(5, 2), (-7, 3)]), (-2, 5));
        assert_eq!(rep_total_sum(&[(0, u64::MAX), (0, 1)]), (0, u64::MAX));
        assert_eq!(rep_total_sum(&[]), (0, 0));
    }

    #[test]
    fn depth() {
        let mut deep = vec![m(0)];
        for i in 0..3 {
            deep.push(all(vec![i]));
        }
        assert_eq!(root_depth(&deep), 4);
        assert_eq!(policy(1, deep.clone(), vec![m(0)]).check(&v1()), Ok(()));
        deep.push(all(vec![3]));
        assert_eq!(policy(1, deep, vec![m(0)]).check(&v1()), Err(PolicyFault::Depth));
    }

    #[test]
    fn minimal_sets() {
        let r = two_of_three();
        assert!(minimal_set_ok(&r, 0b011));
        assert!(!minimal_set_ok(&r, 0b001), "one is short");
        assert!(!minimal_set_ok(&r, 0b111), "three: any one is not needed");
        let tree = vec![m(0), m(1), m(2), all(vec![0, 1]), any(vec![3, 2])];
        assert!(minimal_set_ok(&tree, 0b100));
        assert!(minimal_set_ok(&tree, 0b011));
        assert!(!minimal_set_ok(&tree, 0b101));
        assert!(!minimal_set_ok(&tree, 0));
    }

    #[test]
    fn direct_signers() {
        let p = policy(3, two_of_three(), vec![m(0), m(1), m(2), k(3, vec![0, 1, 2])]);
        let a = |i: u8| [i; 20];
        assert_eq!(p.check_direct_signers(class::MONEY, &[a(1), a(3)]), Ok(()));
        assert_eq!(p.check_direct_signers(class::MONEY, &[a(1)]), Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)));
        assert_eq!(
            p.check_direct_signers(class::MONEY, &[a(1), a(9)]),
            Err(Reject::signatures(codes::KEY_NOT_BOUND, 2))
        );
        assert_eq!(p.check_direct_signers(class::POLICY, &[a(1), a(2), a(3)]), Ok(()));
        // One wallet listed twice never counts for two, even under a rule
        // one member meets.
        let one = policy(3, vec![m(0), m(1), m(2), k(1, vec![0, 1, 2])], two_of_three());
        assert_eq!(one.check_direct_signers(class::MONEY, &[a(1)]), Ok(()));
        assert_eq!(
            one.check_direct_signers(class::MONEY, &[a(1), a(1)]),
            Err(Reject::signatures(codes::SIGNATURE_LIST, 2))
        );
        assert_eq!(
            p.check_direct_signers(class::MONEY, &[a(1), a(3), a(1)]),
            Err(Reject::signatures(codes::SIGNATURE_LIST, 3))
        );
        assert_eq!(
            p.check_direct_signers(class::RECOVERY, &[a(1), a(2)]),
            Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)),
            "no RECOVERY rule"
        );
    }

    /// The reference's loop, subset by subset, with its visit count: what
    /// `strengthening` must equal.
    fn naive(old: &Policy, new: &Policy) -> Strengthening {
        let weakens = |v| Strengthening { strengthens: false, subsets_visited: v };
        let Some(to_old) =
            new.members.iter().map(|x| old.members.iter().position(|y| y.id == x.id)).collect::<Option<Vec<_>>>()
        else {
            return weakens(0);
        };
        let classes = |p: &Policy| {
            let mut c: Vec<u8> = p.rules().iter().map(|r| r.class).collect();
            c.sort_unstable();
            c.dedup();
            c
        };
        if classes(old) != classes(new) {
            return weakens(0);
        }
        let same = new.members.iter().map(|m| m.id).eq(old.members.iter().map(|m| m.id));
        let n = new.members.len();
        let mut visited = 0;
        for r in new.rules() {
            let o = old.rule(r.class).unwrap();
            let plain = |ns: &[PolicyNode]| ns.iter().all(|x| matches!(x.op, 1..=4));
            if !plain(r.nodes) || !plain(o.nodes) {
                if r.nodes != o.nodes || !same {
                    return weakens(visited);
                }
                continue;
            }
            for bits in 0u32..(1 << n) {
                visited += 1;
                let s_new = bits as u16;
                let s_old = (0..n).filter(|i| s_new >> i & 1 == 1).fold(0u16, |a, i| a | 1 << to_old[i]);
                if evaluate(r.nodes, s_new, None) && !evaluate(o.nodes, s_old, None) {
                    return weakens(visited);
                }
            }
        }
        Strengthening { strengthens: true, subsets_visited: visited }
    }

    /// A small deterministic generator for random policies.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n.max(1)
        }
    }

    /// A random plain rule over `n` members, depth at most 4.
    fn random_rule(rng: &mut Rng, n: u8) -> Vec<PolicyNode> {
        let mut nodes: Vec<PolicyNode> = (0..n).map(m).collect();
        for _ in 0..rng.below(6) + 1 {
            let len = nodes.len() as u64;
            let count = rng.below(4) + 1;
            let inputs: Vec<u8> = (0..count).map(|_| rng.below(len) as u8).collect();
            nodes.push(match rng.below(3) {
                0 => all(inputs),
                1 => any(inputs),
                _ => {
                    let kk = rng.below(count) as u8 + 1;
                    k(kk, inputs)
                }
            });
        }
        nodes
    }

    #[test]
    fn strengthening_equals_the_reference_loop() {
        // Random old and new policies over 1 to 6 members, the new members
        // drawn from the old ones in any order: the verdict and the visit
        // count are the reference's.
        let mut rng = Rng(0x6529_6529_6529_6529);
        let mut both = [0, 0];
        for _ in 0..3_000 {
            let n_old = rng.below(6) as u8 + 1;
            let old = policy(n_old, random_rule(&mut rng, n_old), random_rule(&mut rng, n_old));
            let mut ids: Vec<B32> = old.members.iter().map(|x| x.id).collect();
            for i in (1..ids.len()).rev() {
                ids.swap(i, rng.below(i as u64 + 1) as usize);
            }
            ids.truncate(rng.below(n_old as u64) as usize + 1);
            if rng.below(8) == 0 {
                ids.push(crate::hash::address_word(&[0x99; 20]));
            }
            let n_new = ids.len() as u8;
            let mut new = policy(n_new, random_rule(&mut rng, n_new), random_rule(&mut rng, n_new));
            new.members = ids.into_iter().map(|id| PolicyMember { kind: 1, id }).collect();
            let got = strengthening(&old, &new);
            assert_eq!(got, naive(&old, &new));
            both[usize::from(got.strengthens)] += 1;
        }
        assert!(both[0] > 100 && both[1] > 100, "{both:?}");
        // 7 to 16 members, the new ones a reordered subset of the old, some
        // with one more: fewer pairs, since each visits up to 2^16 subsets.
        for _ in 0..24 {
            let n_old = rng.below(10) as u8 + 7;
            let old = policy(n_old, random_rule(&mut rng, n_old), random_rule(&mut rng, n_old));
            let mut ids: Vec<B32> = old.members.iter().map(|x| x.id).collect();
            for i in (1..ids.len()).rev() {
                ids.swap(i, rng.below(i as u64 + 1) as usize);
            }
            ids.truncate(rng.below(n_old as u64 - 6) as usize + 7);
            let n_new = ids.len() as u8;
            // The same rules over the reordered members, or random ones.
            let mut new = if rng.below(2) == 0 {
                old.clone()
            } else {
                policy(n_new, random_rule(&mut rng, n_new), random_rule(&mut rng, n_new))
            };
            new.members = ids.into_iter().map(|id| PolicyMember { kind: 1, id }).collect();
            assert_eq!(strengthening(&old, &new), naive(&old, &new), "{n_old} to {n_new} members");
        }
        // At 16 members, every subset of both rules.
        let sixteen: Vec<PolicyNode> = (0..16).map(m).chain([k(9, (0..16).collect())]).collect();
        let big = policy(16, sixteen.clone(), sixteen);
        assert_eq!(strengthening(&big, &big), Strengthening { strengthens: true, subsets_visited: 2 << 16 });
    }

    #[test]
    fn strengthening_at_its_largest() {
        // 16 members and three full rules (16 MEMBER nodes, 15 AT_LEAST 8
        // of 16, and an AT_LEAST 8 of those as the root), more than step
        // 6's 2,000 bytes allow, so an upper bound on the work: every subset
        // of every rule, 3 x 2^16, at 10 RU each 1,966,080 RU, which is what
        // `policy_set_work` charges for it (CHAIN-SPEC 5.4).
        let full = || -> Vec<PolicyNode> {
            let mut nodes: Vec<PolicyNode> = (0..16).map(m).collect();
            nodes.extend((0..15).map(|_| k(8, (0..16).collect())));
            nodes.push(k(8, (16..31).collect()));
            nodes
        };
        let mut p = policy(16, full(), full());
        p.set_rule(class::RECOVERY, full());
        assert_eq!(p.check(&v1()), Err(PolicyFault::Size));
        assert_eq!(strengthening(&p, &p), Strengthening { strengthens: true, subsets_visited: 3 << 16 });
        assert_eq!(10 * strengthening(&p, &p).subsets_visited, 1_966_080);
        assert_eq!(policy_set_work(&p, true), 1_966_080);
    }

    #[test]
    fn a_recovery_rule_added_or_dropped_waits() {
        // CHAIN-SPEC 1.9: a change applies at once only when the same
        // classes have rules, so adding or dropping a RECOVERY rule waits as
        // a weakening; keeping it unchanged applies at once.
        let flat = policy(3, two_of_three(), two_of_three());
        let mut with_recovery = flat.clone();
        with_recovery.set_rule(class::RECOVERY, two_of_three());
        assert_eq!(strengthening(&with_recovery, &flat), Strengthening { strengthens: false, subsets_visited: 0 });
        assert_eq!(strengthening(&flat, &with_recovery), Strengthening { strengthens: false, subsets_visited: 0 });
        assert_eq!(
            strengthening(&with_recovery, &with_recovery),
            Strengthening { strengthens: true, subsets_visited: 3 * 8 }
        );
        // Kept, with MONEY raised to 3 of 3: at once.
        let mut raised = with_recovery.clone();
        raised.set_rule(class::MONEY, vec![m(0), m(1), m(2), k(3, vec![0, 1, 2])]);
        assert!(strengthens(&with_recovery, &raised));
    }

    #[test]
    fn strengthening_cases() {
        let flat = policy(3, two_of_three(), two_of_three());
        let three = vec![m(0), m(1), m(2), k(3, vec![0, 1, 2])];
        assert!(strengthens(&flat, &policy(3, three.clone(), three.clone())), "raise k");
        assert!(!strengthens(&policy(3, three.clone(), three.clone()), &flat), "lower k");
        let mut more = policy(4, two_of_three(), two_of_three());
        more.members[3].id = crate::hash::address_word(&[4; 20]);
        assert!(!strengthens(&flat, &more), "a new member");
        // A time rule must stay as it is.
        let after = vec![PolicyNode::new(node::AFTER, vec![], vec![0; 8])];
        let timed = policy(3, after.clone(), two_of_three());
        assert!(strengthens(&timed, &timed.clone()));
        let mut other = timed.clone();
        other.nodes[0].arg[7] = 1;
        assert!(!strengthens(&timed, &other));
        // The timed MONEY rule, which names no member, unchanged while
        // member C leaves, and the POLICY rule 2 of A and B: at once. A time
        // rule's MEMBER nodes are compared by address, not the member list.
        let mut dropped = policy(2, after.clone(), vec![m(0), m(1), k(2, vec![0, 1])]);
        dropped.members = timed.members[..2].to_vec();
        assert_eq!(strengthening(&timed, &dropped), Strengthening { strengthens: true, subsets_visited: 4 });
        let mut kept = dropped.clone();
        kept.set_rule(class::MONEY, vec![m(0), m(1), k(2, vec![0, 1])]);
        let mut timed_two = timed.clone();
        timed_two.set_rule(class::MONEY, vec![m(0), m(1), m(2), k(2, vec![0, 1, 2])]);
        assert!(strengthens(&timed_two, &kept), "the same change without the time rule");
        // Visit counts: raising k visits all 8 subsets of each rule; lowering
        // it stops at the first set of signers the old rule refuses, {A}.
        let raised = policy(3, three.clone(), three.clone());
        assert_eq!(strengthening(&flat, &raised), Strengthening { strengthens: true, subsets_visited: 16 });
        assert_eq!(strengthening(&raised, &flat), Strengthening { strengthens: false, subsets_visited: 4 });
        assert_eq!(strengthening(&flat, &more), Strengthening { strengthens: false, subsets_visited: 0 });
    }

    #[test]
    fn a_time_rules_members_by_address() {
        // CHAIN-SPEC 1.9: a rule with time or weight nodes stays byte for
        // byte, and each of its MEMBER nodes names the same address in both
        // policies. Old: A, B, C; MONEY is B and AFTER 9, POLICY 2 of 3.
        let timed = vec![m(1), after(9), all(vec![0, 1])];
        let old = policy(3, timed.clone(), two_of_three());
        let ids: Vec<B32> = old.members.iter().map(|x| x.id).collect();
        let with = |order: &[usize], pol: Vec<PolicyNode>| {
            let mut p = policy(order.len() as u8, timed.clone(), pol);
            p.members = order.iter().map(|&i| PolicyMember { kind: 1, id: ids[i] }).collect();
            p
        };
        assert!(strengthens(&old, &old.clone()));
        // C leaves from the end: member 1 is still B. 2 of A, B: at once.
        let ab = with(&[0, 1], vec![m(0), m(1), k(2, vec![0, 1])]);
        assert_eq!(ab.check(&v1()), Ok(()));
        assert_eq!(strengthening(&old, &ab), Strengthening { strengthens: true, subsets_visited: 4 });
        // B leaves from the middle: the same bytes, but member 1 is now C.
        let ac = with(&[0, 2], vec![m(0), m(1), k(2, vec![0, 1])]);
        assert_eq!(ac.check(&v1()), Ok(()));
        assert_eq!(strengthening(&old, &ac), Strengthening { strengthens: false, subsets_visited: 0 });
        // Reordered to B, A, C: member 1 is A. Pointing the node at B again
        // changes its bytes, which waits too.
        let bac = with(&[1, 0, 2], two_of_three());
        assert!(!strengthens(&old, &bac));
        let mut moved = bac.clone();
        moved.set_rule(class::MONEY, vec![m(0), after(9), all(vec![0, 1])]);
        assert!(!strengthens(&old, &moved));
    }

    #[test]
    fn the_policy_set_charge() {
        // CHAIN-SPEC 5.4: 10 x 2^m RU per plain class rule of the new
        // policy, only when a policy is in force.
        let p = policy(3, two_of_three(), two_of_three());
        assert_eq!(policy_set_work(&p, false), 0, "an identity's first policy");
        assert_eq!(policy_set_work(&p, true), 2 * (10 << 3));
        let mut timed = p.clone();
        timed.set_rule(class::MONEY, vec![m(0), after(9), all(vec![0, 1])]);
        assert_eq!(policy_set_work(&timed, true), 10 << 3, "the timed rule costs nothing");
        let mut three = p.clone();
        three.set_rule(class::RECOVERY, two_of_three());
        assert_eq!(policy_set_work(&three, true), 3 * (10 << 3));
        // Sixteen members, three plain rules: 1,966,080 RU at most.
        let sixteen = Policy { members: (0..16u8).map(|i| PolicyMember { kind: 1, id: [i; 32] }).collect(), ..three };
        assert_eq!(policy_set_work(&sixteen, true), 1_966_080);
    }

    #[test]
    fn a_policy_reduced_by_an_unbinding() {
        // CHAIN-SPEC 1.9: once 5.7 unbinds a member, every class the policy
        // had becomes ALL over its members still bound, in their old order;
        // one member is a MEMBER node, and none deletes the policy.
        let mut p = policy(3, two_of_three(), vec![m(0), m(1), m(2), k(3, vec![0, 1, 2])]);
        p.set_rule(class::RECOVERY, two_of_three());
        // Bound: every member's address [i; 20] but those of `gone`.
        fn without(gone: &[u8]) -> impl Fn(&[u8; 20]) -> bool + '_ {
            move |a| !gone.iter().any(|&g| *a == [g; 20])
        }
        let all_of_two = || vec![m(0), m(1), all(vec![0, 1])];
        let three = |members: Vec<PolicyMember>| {
            Policy::from_rules(
                members,
                vec![(class::MONEY, all_of_two()), (class::POLICY, all_of_two()), (class::RECOVERY, all_of_two())],
            )
        };
        let ab = p.reduced(without(&[3])).unwrap();
        assert_eq!(ab, three(p.members[..2].to_vec()));
        assert_eq!(ab.check(&v1()), Ok(()));
        // The first member gone: B and C keep their order, as members 0
        // and 1.
        assert_eq!(p.reduced(without(&[1])), Some(three(p.members[1..].to_vec())));
        // One left: a MEMBER node per class; a policy with two classes
        // keeps two.
        let two_classes = policy(3, two_of_three(), two_of_three());
        let c = two_classes.reduced(without(&[1, 2])).unwrap();
        let want = Policy::from_rules(
            two_classes.members[2..].to_vec(),
            vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(0)])],
        );
        assert_eq!(c, want);
        assert_eq!(c.check(&v1()), Ok(()));
        assert_eq!(p.reduced(without(&[1, 2, 3])), None, "no member bound: deleted");
    }

    #[test]
    fn strengthening_matches_members_by_address() {
        // Members reordered, and one removed from the middle: each rule
        // keeps its meaning only when its indexes follow the addresses.
        let abc = policy(3, two_of_three(), two_of_three());
        let ids: Vec<B32> = abc.members.iter().map(|x| x.id).collect();
        let with = |order: &[usize], money: Vec<PolicyNode>| {
            let mut p = policy(order.len() as u8, money.clone(), money);
            p.members = order.iter().map(|&i| PolicyMember { kind: 1, id: ids[i] }).collect();
            p
        };
        // C alone, as member 2 of A, B, C.
        let c_alone = policy(3, vec![m(2)], vec![m(2)]);
        // Reordered to C, B, A: C is member 0.
        assert!(strengthens(&c_alone, &with(&[2, 1, 0], vec![m(0)])), "C alone, reordered");
        assert!(!strengthens(&c_alone, &with(&[2, 1, 0], vec![m(2)])), "A alone is not C alone");
        // B removed from the middle: A, C, with C member 1.
        assert!(strengthens(&c_alone, &with(&[0, 2], vec![m(1)])), "C alone, B removed");
        assert!(!strengthens(&c_alone, &with(&[0, 2], vec![m(0)])), "A alone is not C alone");
        // 2 of A, C after B leaves 2 of A, B, C: at once.
        assert!(strengthens(&abc, &with(&[0, 2], vec![m(0), m(1), k(2, vec![0, 1])])));
        // ALL of B, C reordered to C, B: the same rule.
        let bc = policy(3, vec![m(1), m(2), all(vec![0, 1])], vec![m(1), m(2), all(vec![0, 1])]);
        assert!(strengthens(&bc, &with(&[2, 1], vec![m(0), m(1), all(vec![0, 1])])));
        assert!(!strengthens(&bc, &with(&[2, 0], vec![m(0), m(1), all(vec![0, 1])])), "C and A are not B and C");
    }

    #[test]
    fn delay_and_after() {
        // ALL of member 0 and a 48-hour DELAY: before queueing it holds but
        // for the delay, which the first EXECUTE uses to queue it.
        let nodes = vec![m(0), delay(48), all(vec![0, 1])];
        let fresh = Context { now_ms: 1_000, queued_ms: 0, weights: vec![] };
        assert!(evaluate_except_delay(&nodes, 1, Some(&fresh)));
        assert!(!evaluate(&nodes, 1, Some(&fresh)));
        assert!(!evaluate_except_delay(&nodes, 0, Some(&fresh)), "the member is still needed");
        let queued = |now| Context { now_ms: now, queued_ms: 1_000, weights: vec![] };
        assert!(!evaluate(&nodes, 1, Some(&queued(1_000 + 48 * 3_600_000 - 1))));
        assert!(evaluate(&nodes, 1, Some(&queued(1_000 + 48 * 3_600_000))));
        // AFTER t: false at t - 1, true from t; false in direct mode.
        let t = 1_800_000_000_000;
        let nodes = vec![m(0), after(t), all(vec![0, 1])];
        let at = |now| Context { now_ms: now, queued_ms: 0, weights: vec![] };
        assert!(!evaluate(&nodes, 1, Some(&at(t - 1))));
        assert!(evaluate(&nodes, 1, Some(&at(t))));
        assert!(evaluate(&nodes, 1, Some(&at(u64::MAX))));
        assert!(!evaluate(&nodes, 1, None));
        assert_eq!(after(t).args(), Some(Args::After { time_ms: t }));
    }

    #[test]
    fn node_arguments() {
        // Each argument fits CE's 64 bytes (the spec lane's ruling of
        // 2026-11-08): REP_SUM's 50 and REP_COUNT's 48 encode.
        assert_eq!(crate::schema::MAX_NODE_ARG, 64);
        for (n, len) in [(rep_sum(1_000, 0, 0), 50), (rep_count(200, 2, 2), 48)] {
            assert_eq!(node::arg_len(n.op), Some(len));
            assert_eq!(n.arg.len(), len);
            let p = policy(2, vec![m(0), n, all(vec![0, 1])], vec![m(0)]);
            assert_eq!(p.check(&v1()), Ok(()));
            assert!(p.encode().is_ok());
        }
        // Each field read from its own offset.
        assert_eq!(tdh_sum(7, 300, 9).args(), Some(Args::TdhSum { min: 7, cap_bps: 300, floor: 9 }));
        assert_eq!(tdh_share(2_000, 500, 9).args(), Some(Args::TdhShare { bps: 2_000, cap_bps: 500, floor: 9 }));
        assert_eq!(tdh_count(100, 3).args(), Some(Args::TdhCount { per_signer: 100, k: 3 }));
        assert_eq!(
            rep_sum(1_000, 4_000, 50).args(),
            Some(Args::RepSum { category: CATEGORY, min: 1_000, cap_bps: 4_000, floor: 50 })
        );
        assert_eq!(
            rep_count(200, 2, 3).args(),
            Some(Args::RepCount { category: CATEGORY, per_signer: 200, k: 2, min_raters: 3 })
        );
        assert_eq!(delay(48).args(), Some(Args::Delay { hours: 48 }));
        assert_eq!(m(0).args(), None);
        assert_eq!(PolicyNode::new(node::TDH_SUM, vec![], vec![0; 17]).args(), None);
        // A 65-byte argument has no wire form.
        let long = PolicyNode::new(node::TDH_SUM, vec![], vec![1; 65]);
        let p = policy(2, vec![m(0), long, all(vec![0, 1])], vec![m(0)]);
        assert_eq!(p.check(&v1()), Err(PolicyFault::NodeOp(1)));
        assert!(p.encode().is_err());
    }

    #[test]
    fn weight_argument_limits() {
        // CHAIN-SPEC 1.12's limits on a weight node's argument, each
        // refused at step 6 as WeightArg naming the node.
        let check = |w: PolicyNode| policy(2, vec![m(0), w, all(vec![0, 1])], vec![m(0)]).check(&v1());
        let bad = Err(PolicyFault::WeightArg(1));
        assert_eq!(check(tdh_share(1, 0, 0)), Ok(()));
        assert_eq!(check(tdh_share(10_000, 10_000, 0)), Ok(()));
        assert_eq!(check(tdh_share(0, 0, 0)), bad, "bps 0");
        assert_eq!(check(tdh_share(10_001, 0, 0)), bad, "bps 10,001");
        assert_eq!(check(tdh_share(1, 10_001, 0)), bad, "capBps 10,001");
        assert_eq!(check(tdh_sum(1, 0, 0)), Ok(()));
        assert_eq!(check(tdh_sum(0, 0, 0)), bad, "min 0");
        assert_eq!(check(tdh_sum(1, 10_001, 0)), bad, "capBps 10,001");
        assert_eq!(check(tdh_sum(2, 5_000, 0)), Ok(()), "a cap of 1");
        assert_eq!(check(tdh_sum(1, 5_000, 0)), bad, "a cap of 0");
        assert_eq!(check(tdh_count(1, 1)), Ok(()));
        assert_eq!(check(tdh_count(0, 1)), bad, "perSigner 0");
        assert_eq!(check(tdh_count(1, 0)), bad, "k 0");
        assert_eq!(check(rep_sum(1, 0, 0)), Ok(()));
        assert_eq!(check(rep_sum(0, 0, 0)), bad, "min 0");
        assert_eq!(check(rep_sum(1, 5_000, 0)), bad, "a cap of 0");
        assert_eq!(check(rep_sum(1, 10_001, 0)), bad, "capBps 10,001");
        assert_eq!(check(rep_count(1, 256, 0)), Ok(()));
        assert_eq!(check(rep_count(1, 257, 0)), bad, "REP_COUNT k 257");
        assert_eq!(check(rep_count(1, 0, 0)), bad, "k 0");
        assert_eq!(check(rep_count(0, 1, 0)), bad, "perSigner 0");
        let mut zero = rep_sum(1, 0, 0);
        zero.arg[..32].fill(0);
        assert_eq!(check(zero), bad, "REP category zero");
        let mut zero = rep_count(1, 1, 0);
        zero.arg[..32].fill(0);
        assert_eq!(check(zero), bad, "REP category zero");
        // A weight node takes no input, ahead of its argument.
        let mut fed = tdh_sum(0, 0, 0);
        fed.inputs = vec![0];
        assert_eq!(check(fed), Err(PolicyFault::Inputs(1)));
    }

    #[test]
    fn rule_limits() {
        let money = |nodes: Vec<PolicyNode>| policy(2, nodes, vec![m(0)]).check(&v1());
        // Never true with no approval, AFTER and DELAY taken as passed.
        assert_eq!(money(vec![after(0)]), Err(PolicyFault::HoldsWithoutApproval));
        assert_eq!(money(vec![after(u64::MAX)]), Err(PolicyFault::HoldsWithoutApproval));
        assert_eq!(money(vec![delay(48)]), Err(PolicyFault::HoldsWithoutApproval));
        assert_eq!(money(vec![m(0), after(9), any(vec![0, 1])]), Err(PolicyFault::HoldsWithoutApproval));
        assert_eq!(money(vec![m(0), after(9), all(vec![0, 1])]), Ok(()));
        assert_eq!(money(vec![tdh_count(1, 1), after(9), all(vec![0, 1])]), Ok(()));
        // At most 256 REP reads: REP_COUNT's k, REP_SUM's min over its cap.
        assert_eq!(rep_need(&rep_count(1, 236, 0)), 236);
        assert_eq!(rep_need(&rep_sum(1_000, 500, 0)), 20);
        assert_eq!(rep_need(&rep_sum(10_000, 30, 0)), 334);
        assert_eq!(rep_need(&rep_sum(1_000, 0, 0)), 1);
        assert_eq!(rep_need(&tdh_count(1, 300)), 0);
        assert_eq!(money(vec![rep_sum(1_000, 500, 0), rep_count(1, 236, 0), all(vec![0, 1])]), Ok(()));
        assert_eq!(
            money(vec![rep_sum(1_000, 500, 0), rep_count(1, 237, 0), all(vec![0, 1])]),
            Err(PolicyFault::RepReads)
        );
        assert_eq!(money(vec![rep_sum(10_000, 30, 0)]), Err(PolicyFault::RepReads));
        assert_eq!(
            money(vec![rep_count(1, 200, 0), rep_count(1, 200, 0), all(vec![0, 1])]),
            Err(PolicyFault::RepReads)
        );
        // At most one DELAY.
        assert_eq!(money(vec![m(0), delay(1), all(vec![0, 1])]), Ok(()));
        assert_eq!(money(vec![m(0), delay(1), delay(2), all(vec![0, 1, 2])]), Err(PolicyFault::Delays));
    }

    #[test]
    fn tdh_sum_floor_and_cap() {
        // TDH_SUM min 1,000, capBps 2,500 (a cap of 250, of min), floor
        // 100. The snapshot total plays no part.
        let n = tdh_sum(1_000, 2_500, 100);
        let add = |tdh, total| tdh_add(&n, (0, 0), tdh, total).unwrap();
        assert_eq!(add(99, 1_000_000), (0, 0), "just below the floor adds nothing");
        assert_eq!(add(100, 1_000_000), (100, 1), "at the floor it counts");
        assert_eq!(add(250, 1_000_000), (250, 1));
        assert_eq!(add(251, 1_000_000), (250, 1), "above the cap it adds the cap");
        assert_eq!(add(60_000, 1), (250, 1), "the cap is of min, not of the total");
        // Four capped approvers reach min; three do not.
        let mut sums = (0, 0);
        for i in 0..4 {
            assert_eq!(tdh_holds(&n, sums, 0), Some(false), "{i}");
            sums = tdh_add(&n, sums, 5_000, 0).unwrap();
        }
        assert_eq!((sums, tdh_holds(&n, sums, 0)), ((1_000, 4), Some(true)));
        // No cap: the whole TDH.
        assert_eq!(tdh_add(&tdh_sum(1_000, 0, 100), (0, 0), 60_000, 1), Some((60_000, 1)));
    }

    #[test]
    fn tdh_share_floor_and_cap() {
        // TDH_SHARE 20% (bps 2,000), capBps 500 (5% of the total), floor
        // 100, over a total of 100,000: the cap is 5,000.
        let n = tdh_share(2_000, 500, 100);
        let total = 100_000;
        let add = |tdh| tdh_add(&n, (0, 0), tdh, total).unwrap();
        assert_eq!(add(99), (0, 0), "just below the floor adds nothing");
        assert_eq!(add(100), (100, 1), "at the floor it counts");
        assert_eq!(add(5_000), (5_000, 1));
        assert_eq!(add(5_001), (5_000, 1), "above the cap it adds the cap");
        assert_eq!(add(60_000), (5_000, 1));
        assert_eq!(tdh_holds(&n, (19_999, 9), total), Some(false));
        assert_eq!(tdh_holds(&n, (20_000, 4), total), Some(true));
        // A total of zero: never holds (1.12).
        assert_eq!(tdh_holds(&n, (1, 1), 0), Some(false));
        assert_eq!(tdh_holds(&tdh_share(1, 0, 0), (0, 0), 0), Some(false));
        // TDH_COUNT counts the approvers at perSigner.
        let c = tdh_count(100, 2);
        assert_eq!(tdh_add(&c, (0, 0), 99, total), Some((0, 0)));
        assert_eq!(tdh_add(&c, (0, 1), 100, total), Some((0, 2)));
        assert_eq!(tdh_holds(&c, (0, 1), total), Some(false));
        assert_eq!(tdh_holds(&c, (0, 2), total), Some(true));
        assert_eq!(tdh_add(&m(0), (0, 0), 1, total), None);
        assert_eq!(tdh_holds(&rep_count(1, 1, 0), (0, 0), total), None);
    }

    #[test]
    fn tdh_argument_offsets() {
        // Every field of TDH_SUM and TDH_SHARE distinct, so reading one
        // field at another's offset changes a result here.
        // TDH_SUM min 400, capBps 5,000 (a cap of 200), floor 150.
        let n = tdh_sum(400, 5_000, 150);
        assert_eq!(tdh_add(&n, (0, 0), 149, 0), Some((0, 0)));
        assert_eq!(tdh_add(&n, (0, 0), 150, 0), Some((150, 1)));
        assert_eq!(tdh_add(&n, (0, 0), 1_000, 0), Some((200, 1)));
        assert_eq!(tdh_holds(&n, (399, 2), 0), Some(false));
        assert_eq!(tdh_holds(&n, (400, 2), 0), Some(true));
        // TDH_SHARE bps 3,000, capBps 1,000, floor 70, total 10,000: a cap
        // of 1,000, holding at 3,000.
        let n = tdh_share(3_000, 1_000, 70);
        assert_eq!(tdh_add(&n, (0, 0), 69, 10_000), Some((0, 0)));
        assert_eq!(tdh_add(&n, (0, 0), 70, 10_000), Some((70, 1)));
        assert_eq!(tdh_add(&n, (0, 0), 2_500, 10_000), Some((1_000, 1)));
        assert_eq!(tdh_holds(&n, (2_999, 3), 10_000), Some(false));
        assert_eq!(tdh_holds(&n, (3_000, 3), 10_000), Some(true));
        // TDH_COUNT perSigner 30, k 4.
        let n = tdh_count(30, 4);
        assert_eq!(tdh_add(&n, (0, 0), 29, 0), Some((0, 0)));
        assert_eq!(tdh_add(&n, (0, 0), 30, 0), Some((0, 1)));
        assert_eq!(tdh_holds(&n, (0, 3), 0), Some(false));
        assert_eq!(tdh_holds(&n, (0, 4), 0), Some(true));
    }

    #[test]
    fn rep_nodes() {
        // REP_SUM min 1,000, capBps 4,000 (a cap of 400), floor 50.
        let n = rep_sum(1_000, 4_000, 50);
        assert_eq!(rep_sum_adds(&n, (900, 3)), Some(400));
        assert_eq!(rep_sum_adds(&n, (300, 1)), Some(300));
        assert_eq!(rep_sum_adds(&n, (50, 1)), Some(50), "at the floor");
        assert_eq!(rep_sum_adds(&n, (49, 4)), Some(0), "below the floor");
        assert_eq!(rep_sum_adds(&n, (-100, 2)), Some(0), "negative REP");
        assert_eq!(rep_holds(&n, &[(900, 3), (300, 1), (250, 2)]), Some(false), "950");
        assert_eq!(rep_holds(&n, &[(900, 3), (300, 1), (250, 2), (120, 5)]), Some(true), "1,070");
        assert_eq!(rep_holds(&n, &[]), Some(false));
        assert_eq!(rep_holds(&rep_sum(1_000, 0, 0), &[(i128::MAX, 1), (i128::MAX, 1)]), Some(true));
        // REP_COUNT perSigner 200, k 2, minRaters 2.
        let c = rep_count(200, 2, 2);
        assert_eq!(rep_count_counts(&c, (900, 3)), Some(true));
        assert_eq!(rep_count_counts(&c, (300, 1)), Some(false), "one rater");
        assert_eq!(rep_count_counts(&c, (199, 9)), Some(false));
        assert_eq!(rep_count_counts(&c, (200, 2)), Some(true));
        assert_eq!(rep_holds(&c, &[(900, 3), (250, 2)]), Some(true));
        assert_eq!(rep_holds(&c, &[(300, 1), (120, 5)]), Some(false));
        // Reading a field at another's offset changes these: perSigner
        // 200, k 1, minRaters 3.
        let c = rep_count(200, 1, 3);
        assert_eq!(rep_holds(&c, &[(200, 2)]), Some(false));
        assert_eq!(rep_holds(&c, &[(200, 3)]), Some(true));
        assert_eq!(rep_holds(&m(0), &[]), None);
        assert_eq!(rep_sum_adds(&c, (1, 1)), None);
        assert_eq!(rep_count_counts(&n, (1, 1)), None);
    }

    #[test]
    fn policy_hash_counts_the_seq() {
        // The same bytes under another seq hash differently (1.12).
        let p = policy(3, two_of_three(), vec![m(0), m(1), m(2), k(3, vec![0, 1, 2])]);
        let (h0, h1) = (policy_hash(&p, 0).unwrap(), policy_hash(&p, 1).unwrap());
        assert_ne!(h0, h1);
        let want = keccak256_parts(&[
            &crate::hash::tag("6529.PolicyHash.v1"),
            &crate::hash::uint_word(1),
            &keccak256(&p.encode().unwrap()),
        ]);
        assert_eq!(h1, want);
    }

    #[test]
    fn wide_arithmetic() {
        assert_eq!(bps_of(100_000, 100), 1_000);
        assert_eq!(bps_of(u128::MAX, 10_000), u128::MAX);
        assert!(mul_ge(u128::MAX, 65_535, 10_000, u128::MAX));
        assert!(!mul_ge(u128::MAX, 10_000, 65_535, u128::MAX));
        assert!(!mul_ge(u128::MAX, 2, u128::MAX, 3));
        assert!(mul_ge(3, 7, 7, 3) && mul_ge(0, 0, 0, 5));
    }
}
