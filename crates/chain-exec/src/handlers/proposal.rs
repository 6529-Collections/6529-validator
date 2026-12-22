//! Proposal mode (CHAIN-SPEC 1.12): a shared account whose MONEY rule needs
//! held weight, or more approvers than one transaction carries, gathers
//! approvals on the chain across blocks. PROPOSAL_CREATE (0x0108),
//! PROPOSAL_APPROVE (0x0109), PROPOSAL_EXECUTE (0x010C), POLICY_CANCEL's
//! kind 3, and the PROPOSAL_END and PROPOSAL_PURGE items (`items`).
//!
//! Each is signed for a PERSON by an identity's wallet, which pays: step 9
//! refuses a shared account as the principal (0x0205, header field 2).
//! They read the policy in force (`policy::in_force`) and never write
//! `AccountPolicy`.
//!
//! | Operation | Check, in order | On failure |
//! | --- | --- | --- |
//! | CREATE | 1: under the proposals row, the account is a shared account, read before its AccountPolicy | 0x1002, field 1 |
//! | CREATE | 1: the account has a policy | 0x1002, field 1 |
//! | CREATE | 2: its MONEY rule is a proposal-mode rule | 0x220A, field 1 |
//! | CREATE | 3: `tau < expiresAt`, and `expiresAt - tau <= maxProposalMs` | 0x100E, 0x1006; field 2 |
//! | CREATE | 4: a TDH day is applied | 0x210A |
//! | CREATE | 5: the creator is a member, or holds weight a node counts | 0x220B |
//! | CREATE | 6: the counts have room | 0x2207 |
//! | APPROVE, EXECUTE | the proposal exists | 0x1002, field 1 |
//! | APPROVE, EXECUTE | it is OPEN and before `expiresMs`; under the proposals row the definition runs its action and the action passes BALANCE_TRANSFER's step-6 rules in force, else it is of the block's rule version; the policy in force (none: closed) hashes to `policyHash` | 0x2208, field 1 |
//! | APPROVE | an approval recovers no wallet | 0x220C, field 2 and the entry |
//! | APPROVE | under the wallet rules, its wallet holds a record of its own | 0x220C, field 2 and the entry |
//! | EXECUTE | a read names no REP node of the rule, or no approver | 0x1002, field 2 and the read |
//! | EXECUTE | with a read, the day's binding step or rating scan has not finished | 0x2209 |
//! | EXECUTE | the rule holds not, nor would it but for DELAY with nothing queued | 0x220D |
//! | EXECUTE | the action's own checks (BALANCE_TRANSFER's) | their codes, no detail |
//! | POLICY_CANCEL 3 | the proposal is not the account's; it is not OPEN | 0x1002, 0x2208; field 2 |
//!
//! **Counts** (`ProposalCount`): the account's OPEN proposals under a
//! policy hash (party zero, at most `maxOpenProposals`), the non-members'
//! of them (party all ones, at most half, rounded down), and a non-member
//! creator's across policies (policy hash zero, party the creator, at most
//! one). The first two fall at execution, cancel, or a PROPOSAL_END that
//! finds the proposal OPEN; the creator's at execution or a PROPOSAL_END
//! that finds it OPEN or CANCELLED.
//!
//! **Approvals.** An approval is a wallet's signature over
//! `shared::approve_digest`. A member's sets its bit. A wallet bound to a
//! principal p counts once per pair: p, and its cluster c on the snapshot
//! day (its leaf's cid under the proposal's `walletRoot`, or
//! `H("6529.TdhIdentity.v1", [w])` with TDH 0 when it has no leaf). The
//! first counted entry writes both Approval records and `ApprovalAt`, and
//! adds c's `identityTDH` to every TDH node's sums. A duplicate or an
//! unbound wallet is no error. Under the wallet rules (rule version 10,
//! `Rules::shared_signers_by_wallet_rules`) a wallet that holds an
//! AccountPolicy record of its own approves only under those rules, which
//! one signature of its own key may no longer meet: its entry fails the
//! transaction 0x220C before it sets a bit or adds weight, member or not
//! (the section "Proposals: rule version 10", "An approval by a wallet
//! with rules of its own").

use chain_state::keys::{self, APPROVER_CLUSTER, APPROVER_PRINCIPAL};
use chain_state::queue::{self, Item};
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids;
use chain_tx::ops::{code, Op, ProposalApprove, ProposalCreate, ProposalExecute};
use chain_tx::shared::{self, node, Args, Context, PolicyNode};
use chain_tx::sig::Native;

use super::proposal_actions as pa;
use super::transfer::move_funds;
use super::Cx;
use crate::bindings::merge;
use crate::error::{ExecError, Fail};
use crate::policy;
use crate::ratings::REP;
use crate::signer::Signer;
use crate::tdh;
use crate::typed::{
    self, ApprovalAt, BindingScan, Meta, Proposal, ProposalCount, RatingScan, StoredProposal, TdhDay, WeightSum,
};
use crate::work;

/// The kinds of the proposal queue items (CHAIN-SPEC 5.8).
pub const PROPOSAL_END: u16 = 0x0F3D;
pub const PROPOSAL_PURGE: u16 = 0x0F3E;
/// The approvers one PROPOSAL_PURGE deletes at most.
pub const PURGE_CHUNK: u32 = 16;

/// 0x210A TDH_NOT_APPLIED.
use super::identity::TDH_NOT_APPLIED;

/// The non-members' party of `ProposalCount`.
const NON_MEMBERS: B32 = [0xff; 32];

/// An approver index below the proposal's count with no ApprovalAt: a
/// broken invariant.
const NO_APPROVAL_AT: &str = "an approver below the count with no ApprovalAt";

/// `H("6529.TdhIdentity.v1", [w])`, P28 §2.4's cid of a cluster of one
/// wallet: an `address[]` argument, encoded as `abi.encode` does.
pub fn lone_cluster(w: &[u8; 20]) -> B32 {
    tdh::lone_cid(w)
}

/// The work of reading `account`'s AccountPolicy: 12 RU a byte of its
/// value (5.4), 0 with none.
fn policy_read(s: &dyn StateWrite, account: &B32) -> Result<u64, ExecError> {
    Ok(crate::tx::policy_read_bytes(s, account)?.map_or(0, work::policy_read))
}

/// `policy_read` for the schemaVersion 2 records' handlers
/// (`proposal_actions`).
pub(crate) fn policy_read_of(s: &dyn StateWrite, account: &B32) -> Result<u64, ExecError> {
    policy_read(s, account)
}

fn creator_wallet(cx: &Cx<'_>, op: &'static str) -> Result<[u8; 20], Fail> {
    match cx.signer {
        Signer::Wallet { address } => Ok(*address),
        _ => Err(Fail::Stop(ExecError::Invariant(op))),
    }
}

fn count_key(account: &B32, policy_hash: &B32, party: &B32) -> Vec<u8> {
    keys::proposal_count(account, policy_hash, party)
}

pub(crate) fn open(s: &dyn StateWrite, account: &B32, policy_hash: &B32, party: &B32) -> Result<u8, ExecError> {
    Ok(typed::get::<ProposalCount, _>(s, &count_key(account, policy_hash, party))?.open)
}

fn add_count(s: &mut dyn StateWrite, account: &B32, policy_hash: &B32, party: &B32, up: bool) -> Result<(), ExecError> {
    let k = count_key(account, policy_hash, party);
    let n = typed::get::<ProposalCount, _>(&*s, &k)?.open;
    let open = if up { n.checked_add(1) } else { n.checked_sub(1) }
        .ok_or(ExecError::Invariant("a proposal count out of range"))?;
    typed::put(s, &k, &ProposalCount { open })
}

/// The proposal's counts move by one: the account's and the non-members'
/// under its policy hash, and its non-member creator's.
fn counts(s: &mut dyn StateWrite, p: &Proposal, up: bool, account: bool, creator: bool) -> Result<(), ExecError> {
    let nm = p.non_member_creator;
    if account {
        add_count(s, &p.account, &p.policy_hash, &ZERO32, up)?;
        if nm != ZERO32 {
            add_count(s, &p.account, &p.policy_hash, &NON_MEMBERS, up)?;
        }
    }
    if creator && nm != ZERO32 {
        add_count(s, &p.account, &ZERO32, &nm, up)?;
    }
    Ok(())
}

/// Whether p is MERGING or MERGED: its REP counts through the principal it
/// merges into, so a read of it sums nothing (CHAIN-SPEC 1.12).
pub(crate) fn merged_away(s: &dyn StateWrite, p: &B32) -> Result<bool, ExecError> {
    let st = typed::get::<typed::Principal, _>(s, &keys::principal(p))?.status;
    Ok(st == typed::Principal::MERGING || st == typed::Principal::MERGED)
}

/// p's REP total of a category as (sum, raters): `RatingTotal[(PRINCIPAL
/// t, REP, category)]` summed over p and each entry of its `mergedFrom`
/// (CHAIN-SPEC 5.7), zero where absent, and (0, 0) for a MERGING or MERGED
/// p.
pub(crate) fn rep_total(s: &dyn StateWrite, p: &B32, category: &B32) -> Result<(i128, u64), ExecError> {
    if merged_away(s, p)? {
        return Ok((0, 0));
    }
    Ok(merge::total(s, chain_tx::ops::TARGET_PRINCIPAL, p, REP, category)?.0)
}

/// Whether `account` is a shared account: a Principal of kind SHARED. An
/// address word or any other id with no Principal is none.
fn shared_account(s: &dyn StateWrite, account: &B32) -> Result<bool, ExecError> {
    Ok(typed::get::<typed::Principal, _>(s, &keys::principal(account))?.kind == typed::Principal::SHARED)
}

/// `shared_account` for the schemaVersion 2 records' handlers.
pub(crate) fn is_shared_account(s: &dyn StateWrite, account: &B32) -> Result<bool, ExecError> {
    shared_account(s, account)
}

/// The `mergedFrom` entries of p.
pub(crate) fn aliases(s: &dyn StateWrite, p: &B32) -> Result<u64, ExecError> {
    Ok(typed::get::<typed::Principal, _>(s, &keys::principal(p))?.merged_from.len() as u64)
}

/// Check 5's weight: the creator holds weight one of the rule's weight
/// nodes would count. TDH is its wallet's cluster's on the snapshot day;
/// REP its principal's as it stands.
pub(crate) fn eligible(s: &dyn StateWrite, nodes: &[PolicyNode], p: &B32, tdh: u64) -> Result<bool, ExecError> {
    for n in nodes.iter().filter(|n| node::WEIGHT.contains(&n.op)) {
        let (have, raters, bar, min_raters) = match n.args() {
            Some(Args::TdhSum { floor, .. }) | Some(Args::TdhShare { floor, .. }) => (i128::from(tdh), 0, floor, 0),
            Some(Args::TdhCount { per_signer, .. }) => (i128::from(tdh), 0, per_signer, 0),
            Some(Args::RepSum { category, floor, .. }) => {
                let (r, n) = rep_total(s, p, &category)?;
                (r, n, floor, 0)
            }
            Some(Args::RepCount { category, per_signer, min_raters, .. }) => {
                let (r, n) = rep_total(s, p, &category)?;
                (r, n, per_signer, min_raters)
            }
            _ => continue,
        };
        if have > 0 && have >= i128::from(bar) && raters >= u64::from(min_raters) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// PROPOSAL_CREATE. At check 5 a creator that is not a member adds an
/// alias read (`Prices::alias`: 3,000 RU under rule set L, 3,700 under
/// `W1`) per entry of its principal's `mergedFrom` for each REP node of
/// the rule, read or not (CHAIN-SPEC 1.12, 5.4).
pub fn create(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ProposalCreate) -> Result<(), Fail> {
    let w = creator_wallet(cx, "a PROPOSAL_CREATE by other than an identity's wallet")?;
    let (p, tau) = (cx.header.principal, cx.block.time_ms);
    // 1. Under the proposals row the account is a shared account, read
    // before its AccountPolicy: an address account's record is a wallet's
    // at schemaVersion 2 (`crate::wallet`), which the shared accounts'
    // reader doesn't decode, and an identity's money is no proposal's.
    // Only under the row: rule set L keeps 1.12's check as written (an
    // identity's policy fails check 2, 0x220A) and holds no wallet records.
    if cx.params.rules.proposals() && !shared_account(&*s, &o.account)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    // A reader alone: an address account's wallet rules are no policy here.
    // CREATE refuses them before its read is charged, while `takes` charges
    // the record's bytes before its comparison. Each follows its own 1.12
    // sentence: CREATE's read is "added once it is found", and wallet rules
    // are no found policy; `takes`' is "added before the comparison". Don't
    // make the two alike.
    // Under the strict reading (chain-tx's `wallet_record`) its own reader:
    // a record that can't be the account's fails as an absent one does,
    // 0x1002 naming field 1 (`policy::in_force_for_handler`), before its
    // read is charged.
    let rules = &cx.params.rules;
    let found = if rules.wallet_record_strict {
        policy::in_force_for_handler(&*s, rules, &o.account, tau, 1)?
    } else {
        policy::in_force_to_check(&*s, rules.fail_closed(), &o.account, tau)?
    };
    let Some(pol) = found else {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    };
    // Check 1 reads the account's AccountPolicy: 12 RU a byte (5.4).
    cx.meter.add(policy_read(&*s, &o.account)?)?;
    // 2.
    let nodes = policy::rule(&pol.policy, shared::class::MONEY).unwrap_or(&[]);
    if !policy::is_proposal_rule(nodes) {
        return Err(Fail::field(codes::NOT_PROPOSAL_MODE, 1));
    }
    // 3.
    if o.expires_at <= tau {
        return Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 2));
    }
    if o.expires_at - tau > cx.params.max_proposal_ms {
        return Err(Fail::field(codes::LIMIT, 2));
    }
    // 4.
    let day = typed::get::<Meta, _>(&*s, &keys::meta())?.tdh_cycle_current;
    if day == 0 {
        return Err(Fail::field(TDH_NOT_APPLIED, 0));
    }
    let td = typed::get_present::<TdhDay, _>(&*s, &keys::tdh_day(day), "an applied day with no TdhDay")?;
    // 5.
    let member = policy::member_index(&pol.policy, &w).is_some();
    if !member {
        let rep_nodes = nodes.iter().filter(|n| node::REP.contains(&n.op)).count() as u64;
        cx.meter.add(cx.params.prices().alias() * aliases(&*s, &p)? * rep_nodes)?;
        // 5.2: a cluster above 16 wallets reads as the creator's own.
        let t = tdh::leaf_now(&*s, cx.tdh, &w)?.map(tdh::as_read).map_or(0, |l| l.identity_tdh);
        if !eligible(&*s, nodes, &p, t)? {
            return Err(Fail::field(codes::CREATOR_NOT_ELIGIBLE, 0));
        }
    }
    // 6.
    let ph = policy::hash(&pol)?;
    let cap = cx.params.max_open_proposals;
    let full = open(&*s, &o.account, &ph, &ZERO32)? >= cap
        || !member
            && (open(&*s, &o.account, &ph, &NON_MEMBERS)? >= cap / 2 || open(&*s, &o.account, &ZERO32, &p)? >= 1);
    if full {
        return Err(Fail::field(codes::TOO_MANY_PROPOSALS, 0));
    }
    let id = ids::object_id(cx.tx_id, 0, ids::kind::PROPOSAL);
    let proposal = Proposal {
        account: o.account,
        non_member_creator: if member { ZERO32 } else { p },
        rule_version: cx.params.version,
        op_type: o.op_type,
        action: o.action.clone(),
        policy_hash: ph,
        snapshot_day: day,
        wallet_root: td.wallet_root,
        snapshot_total: td.total_tdh,
        created_ms: tau,
        expires_ms: o.expires_at,
        queued_ms: 0,
        status: Proposal::OPEN,
        member_bits: 0,
        sums: vec![WeightSum::default(); policy::tdh_nodes(nodes).len()],
        approvals: 0,
    };
    typed::put(s, &keys::proposal(&id), &proposal)?;
    counts(s, &proposal, true, true, true)?;
    let end = Item { kind: PROPOSAL_END, due_time: o.expires_at, object_ref: id, data: vec![] };
    queue::add(s, queue::EXPIRY, tau, end)?;
    Ok(())
}

/// The proposal, if it takes approvals and executions at `tau`, with the
/// policy in force and its MONEY rule: 0x1002 or 0x2208, naming `field`.
/// Under the proposals row (`Rules::proposals`) a proposal outlives the
/// rule version it was made under (daily on the first chain, while a
/// proposal may wait `maxProposalMs`): it takes approvals and executions
/// while the definition in force runs its action at opVersion 1, the
/// action passes BALANCE_TRANSFER's step-6 rules in force (the currency in
/// force and `maxAmount` among them), as PROPOSAL_CREATE's step 6 checked
/// it, and its policyHash matches. So it closes at the switch to $6529,
/// whose currency differs, when a definition lowers `maxAmount` below the
/// action's amount, or when one stops running the action (the rule version
/// 10 section). The status stays OPEN, so a later definition under which
/// the action passes again reopens it before `expiresMs`. A rule set
/// without the row, rule set L or a definition that drops PROPOSAL_CREATE,
/// keeps 1.12's check that the block's rule version is the proposal's.
fn takes(s: &dyn StateWrite, cx: &Cx<'_>, id: &B32, field: u32) -> Result<(Proposal, policy::InForce), Fail> {
    let k = keys::proposal(id);
    if !records::exists(s, &k)? {
        return Err(Fail::field(codes::NOT_FOUND, field));
    }
    let p = typed::get::<Proposal, _>(s, &k)?;
    let tau = cx.block.time_ms;
    let closed = Fail::field(codes::PROPOSAL_CLOSED, field);
    let in_force = action_in_force(&p, &cx.params.rules, cx.params.version, cx.header);
    if p.status != Proposal::OPEN || tau >= p.expires_ms || !in_force {
        return Err(closed);
    }
    // The policyHash check reads the account's AccountPolicy: 12 RU a
    // byte (5.4). An account with no policy in force has none that hashes
    // to it: the proposal is closed, a rule's refusal, never a stop. Under
    // the strict reading a record that is present and can't be the
    // account's fails 0x1002, no field, first and uncharged
    // (`policy::in_force_for_handler`); an absent one takes the path below.
    if cx.params.rules.wallet_record_strict {
        policy::in_force_for_handler(s, &cx.params.rules, &p.account, tau, 0)?;
    }
    cx.meter.add(policy_read(s, &p.account)?)?;
    let Some(pol) = policy::in_force_to_check(s, cx.params.rules.fail_closed(), &p.account, tau)? else {
        return Err(closed);
    };
    if policy::hash(&pol)? != p.policy_hash {
        return Err(closed);
    }
    Ok((p, pol))
}

/// Whether a proposal's action is in force under `rules`, the rule set of
/// rule version `version`, for a transaction with `header`: under the
/// proposals row, the definition runs its action at opVersion 1 and the
/// action passes BALANCE_TRANSFER's step-6 rules in force; else the
/// proposal is of rule version `version` (`takes`). Readers ask it as the
/// handler does, so the two never read the rule apart.
pub fn action_in_force(p: &Proposal, rules: &chain_tx::rules::Rules, version: u32, header: &TxHeader) -> bool {
    if rules.proposals() {
        rules.runs(p.op_type, 1) && Op::BalanceTransfer(p.action.clone()).check(header, rules).is_ok()
    } else {
        p.rule_version == version
    }
}

/// The terms an approval signs: the proposal's, as its PROPOSAL_CREATE
/// gave them.
fn terms(p: &Proposal) -> ProposalCreate {
    ProposalCreate { account: p.account, expires_at: p.expires_ms, op_type: p.op_type, action: p.action.clone() }
}

pub fn approve(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ProposalApprove) -> Result<(), Fail> {
    creator_wallet(cx, "a PROPOSAL_APPROVE by other than an identity's wallet")?;
    let id = o.proposal_id;
    // From rule version 15 (proposed, `proposal_actions`): a schemaVersion
    // 2 record takes bearer approvals of its pair; one of rule version 10
    // is closed.
    if pa::closes_schema_1(&cx.params.rules) {
        return match pa::read(&*s, &id)? {
            None => Err(Fail::field(codes::NOT_FOUND, 1)),
            Some(StoredProposal::V1(_)) => Err(Fail::field(codes::PROPOSAL_CLOSED, 1)),
            Some(StoredProposal::V2(_)) => pa::approve1(s, cx, &id, &o.approvals),
        };
    }
    let (mut p, pol) = takes(&*s, cx, &id, 1)?;
    let nodes = policy::rule(&pol.policy, shared::class::MONEY).unwrap_or(&[]).to_vec();
    let tdh_nodes = policy::tdh_nodes(&nodes);
    let digest = shared::approve_digest(&cx.params.network_id, &id, &terms(&p));
    // Each entry in order, once its price is added (5.4: 93,000 under rule
    // set L, `Prices::approval`); a counted
    // entry's records are written before the next entry is checked.
    for (i, a) in o.approvals.iter().enumerate() {
        cx.meter.add(cx.params.prices().approval())?;
        let w = match shared::approval_signers(&digest, core::slice::from_ref(a), &Native) {
            Ok(one) => one[0],
            Err(_) => return Err(Fail::Rule(Reject::field(codes::PROPOSAL_APPROVAL_INVALID, 2, i as u32 + 1))),
        };
        // The one way to sign (rule version 18, whatever the gate): an
        // approval is a key's signature, so a wallet that signs by approval
        // fails it as an invalid approval, its position.
        if crate::approvals::key_refused(&*s, &cx.params.rules, &w)? {
            return Err(Fail::Rule(Reject::field(codes::PROPOSAL_APPROVAL_INVALID, 2, i as u32 + 1)));
        }
        // Under the wallet rules, w's own AccountPolicy record: a presence
        // test, a flat read (`proposals::entry_record_read`) whether it is
        // there or not, the record never decoded. A record is always a
        // policy in force (a first policy comes into force at once), and
        // one with a change pending binds w until the change applies.
        if cx.params.rules.shared_signers_by_wallet_rules() {
            cx.meter.add(chain_tx::proposals::entry_record_read(&cx.params.rules))?;
            if records::exists(&*s, &crate::wallet::key(&w))? {
                return Err(Fail::Rule(Reject::field(codes::PROPOSAL_APPROVAL_INVALID, 2, i as u32 + 1)));
            }
        }
        // From rule version 18 the approval proves w as a key signer: its
        // Receivable at version 1 where it has none, at the state price, so
        // it can never sign by approval after (`proposals::worst_approve`
        // counts the 90 bytes).
        if crate::approvals::one_way_runs(&cx.params.rules) {
            crate::champions::prove(s, &w)?;
        }
        if let Some(m) = policy::member_index(&pol.policy, &w) {
            p.member_bits |= 1 << m;
        }
        let bk = keys::address_binding(&w);
        if !records::exists(&*s, &bk)? {
            continue;
        }
        let principal = typed::get::<typed::AddressBinding, _>(&*s, &bk)?.principal_id;
        // 5.2: a cluster above 16 wallets reads as the approver's own.
        let (cluster, t) = match cx.tdh.leaf_under(p.snapshot_day, &p.wallet_root, &w)?.map(tdh::as_read) {
            Some(l) => (l.cid, l.identity_tdh),
            None => (lone_cluster(&w), 0),
        };
        let k1 = keys::approval(&id, APPROVER_PRINCIPAL, &principal);
        let k2 = keys::approval(&id, APPROVER_CLUSTER, &cluster);
        if records::exists(&*s, &k1)? || records::exists(&*s, &k2)? {
            continue;
        }
        records::write(s, &k1, vec![])?;
        records::write(s, &k2, vec![])?;
        typed::put(s, &keys::approval_at(&id, p.approvals), &ApprovalAt { principal_id: principal, cluster })?;
        p.approvals = p.approvals.checked_add(1).ok_or(ExecError::Invariant("approvers past 2^32"))?;
        for (j, &ni) in tdh_nodes.iter().enumerate() {
            let sum = p.sums.get_mut(j).ok_or(ExecError::Invariant("a proposal's sums shorter than its TDH nodes"))?;
            let (total, count) = shared::tdh_add(&nodes[ni], (sum.sum, sum.count), t.into(), p.snapshot_total.into())
                .ok_or(ExecError::Invariant("a TDH node with no sums"))?;
            *sum = WeightSum { sum: total, count };
        }
    }
    typed::put(s, &keys::proposal(&id), &p)?;
    Ok(())
}

/// PROPOSAL_EXECUTE. Its work, as it goes (CHAIN-SPEC 1.12, 5.4): each
/// REP read's price (`Prices::rep_read`: 3,000 RU under rule set L, 12,600
/// under `W1`) before check 2 looks at it; at check 4, an alias read
/// (`Prices::alias`) per `mergedFrom` entry of each read's approver unless
/// it is MERGING or MERGED; and the action's opWork when it starts, failed
/// or not, with 5,000 more for a credit that pends.
pub fn execute(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &ProposalExecute) -> Result<(), Fail> {
    let id = o.proposal_id;
    // From rule version 15 (proposed, `proposal_actions`): any wallet
    // executes a schemaVersion 2 record's payment; one of rule version 10 is
    // closed.
    if pa::closes_schema_1(&cx.params.rules) {
        return match pa::read(&*s, &id)? {
            None => Err(Fail::field(codes::NOT_FOUND, 1)),
            Some(StoredProposal::V1(_)) => Err(Fail::field(codes::PROPOSAL_CLOSED, 1)),
            Some(StoredProposal::V2(_)) => pa::execute1(s, cx, o),
        };
    }
    creator_wallet(cx, "a PROPOSAL_EXECUTE by other than an identity's wallet")?;
    // 1.
    let (mut p, pol) = takes(&*s, cx, &id, 1)?;
    let nodes = policy::rule(&pol.policy, shared::class::MONEY).unwrap_or(&[]).to_vec();
    // 2, each read added before it is looked at.
    for (j, r) in o.rep_reads.iter().enumerate() {
        cx.meter.add(cx.params.prices().rep_read())?;
        let one = ProposalExecute { proposal_id: id, rep_reads: vec![*r] };
        if one.check_reads(&nodes, p.approvals).is_err() {
            return Err(Fail::Rule(Reject::field(codes::NOT_FOUND, 2, j as u32 + 1)));
        }
    }
    // 3.
    if !o.rep_reads.is_empty() {
        let day = typed::get::<Meta, _>(&*s, &keys::meta())?.tdh_cycle_current;
        let bound = typed::get::<BindingScan, _>(&*s, &keys::binding_scan())?.finished_day;
        let scanned = typed::get::<RatingScan, _>(&*s, &keys::rating_scan())?.finished_day;
        if bound != day || scanned != day {
            return Err(Fail::field(codes::REP_NOT_SETTLED, 0));
        }
    }
    // 4.
    for r in &o.rep_reads {
        let at = typed::get_present::<ApprovalAt, _>(&*s, &keys::approval_at(&id, r.approver), NO_APPROVAL_AT)?;
        if !merged_away(&*s, &at.principal_id)? {
            cx.meter.add(cx.params.prices().alias() * aliases(&*s, &at.principal_id)?)?;
        }
    }
    // 5.
    let mut weights = Vec::new();
    for (j, ni) in policy::tdh_nodes(&nodes).into_iter().enumerate() {
        let sum = *p.sums.get(j).ok_or(ExecError::Invariant("a proposal's sums shorter than its TDH nodes"))?;
        let holds = shared::tdh_holds(&nodes[ni], (sum.sum, sum.count), p.snapshot_total.into())
            .ok_or(ExecError::Invariant("a TDH node with no verdict"))?;
        weights.push((ni, holds));
    }
    for (ni, n) in nodes.iter().enumerate().filter(|(_, n)| node::REP.contains(&n.op)) {
        let category = match n.args() {
            Some(Args::RepSum { category, .. }) | Some(Args::RepCount { category, .. }) => category,
            _ => return Err(Fail::Stop(ExecError::Invariant("a REP node with no category"))),
        };
        let mut totals = Vec::new();
        for r in o.rep_reads.iter().filter(|r| usize::from(r.node) == ni) {
            let at = typed::get_present::<ApprovalAt, _>(&*s, &keys::approval_at(&id, r.approver), NO_APPROVAL_AT)?;
            totals.push(rep_total(&*s, &at.principal_id, &category)?);
        }
        let holds = shared::rep_holds(n, &totals).ok_or(ExecError::Invariant("a REP node with no verdict"))?;
        weights.push((ni, holds));
    }
    let ctx = Context { now_ms: cx.block.time_ms, queued_ms: p.queued_ms, weights };
    if shared::evaluate(&nodes, p.member_bits, Some(&ctx)) {
        // The action: BALANCE_TRANSFER from the account, which bears no
        // fee; its codes carry no detail.
        let transfer = work::base_op_work_in(code::BALANCE_TRANSFER, &cx.params.rules);
        cx.meter.add(transfer.ok_or(ExecError::Invariant("no transfer opWork"))?)?;
        move_funds(s, &p.account, &p.action, cx).map_err(|f| match f {
            Fail::Rule(r) => Fail::Rule(Reject::new(r.code)),
            stop => stop,
        })?;
        p.status = Proposal::EXECUTED;
        counts(s, &p, false, true, true)?;
        typed::put(s, &keys::proposal(&id), &p)?;
        return Ok(());
    }
    if p.queued_ms == 0 && shared::evaluate_except_delay(&nodes, p.member_bits, Some(&ctx)) {
        p.queued_ms = cx.block.time_ms;
        typed::put(s, &keys::proposal(&id), &p)?;
        return Ok(());
    }
    Err(Fail::field(codes::RULE_NOT_MET, 0))
}

/// POLICY_CANCEL kind 3 by account `account`: the proposal is cancelled,
/// and the account's and non-members' counts fall; a non-member
/// creator's waits for its PROPOSAL_END.
pub fn cancel(s: &mut dyn StateWrite, account: &B32, id: &B32) -> Result<(), Fail> {
    // A schemaVersion 2 record (rule version 15, proposed).
    if let Some(StoredProposal::V2(p)) = pa::read(&*s, id)? {
        return pa::cancel(s, account, id, p);
    }
    let k = keys::proposal(id);
    let mut p = typed::get::<Proposal, _>(&*s, &k)?;
    if !records::exists(&*s, &k)? || p.account != *account {
        return Err(Fail::field(codes::NOT_FOUND, 2));
    }
    if p.status != Proposal::OPEN {
        return Err(Fail::field(codes::PROPOSAL_CLOSED, 2));
    }
    p.status = Proposal::CANCELLED;
    counts(s, &p, false, true, false)?;
    typed::put(s, &k, &p)?;
    Ok(())
}

/// PROPOSAL_PURGE's work: 5,000 and 3,000 per approver its `data` names,
/// rule version 1's and rule set L's figures.
pub fn purge_work(it: &Item) -> u64 {
    purge_work_at(it, chain_tx::work::PROPOSAL_ITEM_WORK, chain_tx::work::PURGE_PER_APPROVER)
}

/// PROPOSAL_PURGE's work at a table's prices, its base and per approver
/// (`prices::ItemPrices::purge_base`, `purge_per_approver`): the proposals
/// row's under `W1` (P61 1.12, 5.4).
pub fn purge_work_at(it: &Item, base: u64, per_approver: u64) -> u64 {
    base + per_approver * u64::from(it.data.first().copied().unwrap_or(0))
}

fn purge_item(id: &B32, due: u64, approvals: u32) -> Item {
    let n = approvals.min(PURGE_CHUNK) as u8;
    Item { kind: PROPOSAL_PURGE, due_time: due, object_ref: *id, data: vec![n] }
}

/// PROPOSAL_END at `now`: an OPEN or CANCELLED proposal ends and its
/// counts fall; then one with no approver is deleted, and one with
/// approvers queues PROPOSAL_PURGE with the same `dueTime`. A NETWORK
/// proposal's is `network::end`'s, which queues no purge.
pub fn end(s: &mut dyn StateWrite, it: &Item, now: u64) -> Result<(), ExecError> {
    let k = keys::proposal(&it.object_ref);
    if !records::exists(&*s, &k)? {
        return Ok(());
    }
    // A schemaVersion 2 record (rule version 15, proposed), read as written.
    if let Some(StoredProposal::V2(p)) = pa::read(&*s, &it.object_ref)? {
        if p.account == super::network::account() {
            return super::network::end(s, &it.object_ref, &p);
        }
        return pa::end(s, it, now, p);
    }
    let mut p = typed::get::<Proposal, _>(&*s, &k)?;
    if matches!(p.status, Proposal::OPEN | Proposal::CANCELLED) {
        counts(s, &p, false, p.status == Proposal::OPEN, true)?;
        p.status = Proposal::ENDED;
    }
    if p.approvals == 0 {
        records::remove(s, &k)?;
        return Ok(());
    }
    typed::put(s, &k, &p)?;
    queue::add(s, queue::EXPIRY, now, purge_item(&it.object_ref, it.due_time, p.approvals))?;
    Ok(())
}

/// PROPOSAL_PURGE at `now`: the last n approvers go, n its `data`; then it
/// queues itself again while approvers remain, and deletes the proposal
/// once none do.
pub fn purge(s: &mut dyn StateWrite, it: &Item, now: u64) -> Result<(), ExecError> {
    let k = keys::proposal(&it.object_ref);
    if !records::exists(&*s, &k)? {
        return Ok(());
    }
    // A schemaVersion 2 record (rule version 15, proposed), read as written.
    if let Some(StoredProposal::V2(p)) = pa::read(&*s, &it.object_ref)? {
        return pa::purge(s, it, now, p);
    }
    let mut p = typed::get::<Proposal, _>(&*s, &k)?;
    let n = u32::from(*it.data.first().ok_or(ExecError::Invariant("a purge with no count"))?);
    if it.data.len() != 1 || n != p.approvals.min(PURGE_CHUNK) {
        return Err(ExecError::Invariant("a purge whose count is not min(16, approvals)"));
    }
    for _ in 0..n {
        let i = p.approvals - 1;
        let ak = keys::approval_at(&it.object_ref, i);
        let at = typed::get_present::<ApprovalAt, _>(&*s, &ak, NO_APPROVAL_AT)?;
        records::remove(s, &keys::approval(&it.object_ref, APPROVER_PRINCIPAL, &at.principal_id))?;
        records::remove(s, &keys::approval(&it.object_ref, APPROVER_CLUSTER, &at.cluster))?;
        records::remove(s, &ak)?;
        p.approvals = i;
    }
    if p.approvals == 0 {
        records::remove(s, &k)?;
        return Ok(());
    }
    typed::put(s, &k, &p)?;
    queue::add(s, queue::EXPIRY, now, purge_item(&it.object_ref, it.due_time, p.approvals))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_tx::hash::unhex32;

    #[test]
    fn a_lone_wallets_cluster_is_p28s_cid_of_one() {
        // The reference's H("6529.TdhIdentity.v1", [("address[]", [w])]).
        let want = unhex32("0x1f792ae5e6531e2bd3a5b768fbf5238f046d6d3f5d0a30406ba90bb818993503").unwrap();
        assert_eq!(lone_cluster(&[0xab; 20]), want);
    }

    #[test]
    fn a_purge_whose_count_is_off_stops_the_block() {
        let mut s = chain_state::State::new();
        let id = [7; 32];
        let p = Proposal { approvals: 3, status: Proposal::ENDED, ..Proposal::default() };
        typed::put(&mut s, &keys::proposal(&id), &p).unwrap();
        let item = |n: u8| Item { kind: PROPOSAL_PURGE, due_time: 5, object_ref: id, data: vec![n] };
        assert!(matches!(purge(&mut s, &item(2), 9), Err(ExecError::Invariant(_))));
        // A proposal already gone: nothing.
        let mut empty = chain_state::State::new();
        assert_eq!(purge(&mut empty, &item(3), 9), Ok(()));
        assert_eq!(end(&mut empty, &Item { kind: PROPOSAL_END, ..item(0) }, 9), Ok(()));
        assert_eq!(purge_work(&item(16)), 5_000 + 16 * 3_000);
    }

    #[test]
    fn an_approver_below_the_count_with_no_record_stops_the_purge() {
        // Each approver index below `approvals` has its ApprovalAt: an
        // absence is a broken invariant, never an approver of zero.
        let mut s = chain_state::State::new();
        let id = [7; 32];
        let p = Proposal { approvals: 2, status: Proposal::ENDED, ..Proposal::default() };
        typed::put(&mut s, &keys::proposal(&id), &p).unwrap();
        typed::put(&mut s, &keys::approval_at(&id, 0), &ApprovalAt { principal_id: [1; 32], cluster: [2; 32] })
            .unwrap();
        let item = Item { kind: PROPOSAL_PURGE, due_time: 5, object_ref: id, data: vec![2] };
        assert_eq!(purge(&mut s, &item, 9), Err(ExecError::Invariant(NO_APPROVAL_AT)));
    }
}
