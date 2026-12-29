//! Proposals (P61 1.12, opened by rule version 10's proposals row): what a
//! shared wallet's members and its other approvers read before they
//! approve or carry out a proposed payment. Read only.
//!
//! - `GET /v1/proposal/{id}`: one proposal as the next block reads it:
//!   what it pays and from which shared wallet, its status, whether it
//!   takes approvals now and why not, which members of the policy in force
//!   approved, how many approvers counted, each TDH node's running sum
//!   against its rule, and whether a PROPOSAL_EXECUTE would carry it out
//!   now, start its wait, or be refused. The rule is read with chain-tx's
//!   own `shared::tdh_holds`, `shared::evaluate` and
//!   `shared::evaluate_except_delay`, as the handler reads it, never
//!   again in the page. A rule with a REP node is not judged here: its
//!   reads come with the PROPOSAL_EXECUTE, and the node's answer to it
//!   says whether it held. The approval's digest
//!   (`shared::approve_digest`) comes with the terms it signs, so a page
//!   that builds the typed data itself can check its own digest first.
//! - `GET /v1/shared/{account}/proposals`: the shared wallet's proposals
//!   still in state (an ended one is deleted once its approvers are
//!   cleared), open ones first, then the newest.
//!
//! From rule version 15 (proposed, shared account rule changes by
//! proposal) a proposal is the catalogue's N3.9 record, schemaVersion 2:
//! its page names its pair, its members' marks and whether each still
//! counts, a member's take-back entry (rule version 17's mark 0, which no
//! approval writes) as `takenBack`, and the terms a member approval
//! (PROPOSAL_APPROVE opVersion 3) carries; the rule is read with the
//! handler's own readers (`handlers::proposal_actions`).

use chain_exec::policy;
use chain_exec::typed::{self, ApprovalAt, Proposal, Proposal2, StoredProposal};
use chain_state::keys::{self, family, KeyBuilder};
use chain_state::records;
use chain_state::state::StateScan;
use chain_state::State;
use chain_tx::hash::{word_address, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{ProposalCreate, RECIPIENT_ADDRESS, RECIPIENT_PRINCIPAL};
use chain_tx::proposal_actions as pa;
use chain_tx::rules::Rules;
use chain_tx::shared::{self, class, node, Args, Context};
use node_api::hex::{h, h32};
use serde_json::{json, Value as J};

use super::reads::ApiError;

/// The most Proposal records one list read scans.
pub const MAX_PROPOSAL_SCAN: usize = 50_000;

/// The most approvers one proposal read names; the count is always whole.
pub const MAX_APPROVERS_NAMED: u32 = 64;

/// A proposal's status in the words the app's routes use.
fn status_name(s: u8) -> &'static str {
    match s {
        Proposal::OPEN => "open",
        Proposal::EXECUTED => "carriedOut",
        Proposal::CANCELLED => "cancelled",
        Proposal::ENDED => "ended",
        _ => "unknown",
    }
}

/// A node's op by name, for the weight lines.
fn weight_name(op: u8) -> &'static str {
    match op {
        node::TDH_SUM => "tdhSum",
        node::TDH_SHARE => "tdhShare",
        node::TDH_COUNT => "tdhCount",
        node::REP_SUM => "repSum",
        node::REP_COUNT => "repCount",
        _ => "other",
    }
}

/// What a TDH node needs to hold, from its arguments: TDH_SUM a sum of at
/// least `min`, TDH_SHARE `bps` of the snapshot day's total, TDH_COUNT `k`
/// approvers holding `perSigner` each; and each approver's `floor` and
/// `capBps` where the node has them.
fn needs(n: &chain_tx::shared::PolicyNode) -> J {
    match n.args() {
        Some(Args::TdhSum { min, cap_bps, floor }) => {
            json!({ "min": min.to_string(), "capBps": cap_bps, "floor": floor.to_string() })
        }
        Some(Args::TdhShare { bps, cap_bps, floor }) => {
            json!({ "bps": bps, "capBps": cap_bps, "floor": floor.to_string() })
        }
        Some(Args::TdhCount { per_signer, k }) => json!({ "k": k, "perSigner": per_signer.to_string() }),
        _ => J::Null,
    }
}

/// The payment a proposal carries out: a BALANCE_TRANSFER from the shared
/// wallet, its recipient as an address or an account id.
fn action_json(p: &Proposal) -> J {
    let a = &p.action;
    let to = match a.recipient_kind {
        RECIPIENT_ADDRESS => json!({ "kind": "address", "address": word_address(&a.recipient).map(|w| h(&w)) }),
        RECIPIENT_PRINCIPAL => json!({ "kind": "account", "account": h32(&a.recipient) }),
        k => json!({ "kind": "other", "code": k, "word": h32(&a.recipient) }),
    };
    json!({
        "opType": format!("0x{:04x}", p.op_type),
        "assetId": h32(&a.asset_id),
        "amount": a.amount.to_string(),
        "recipientKind": a.recipient_kind,
        "recipient": h32(&a.recipient),
        "to": to,
        "memo": h32(&a.memo),
    })
}

/// Why a proposal takes no approvals or executions at `now_ms` under
/// `rules`, as the handler's `takes` reads it, or `None` when it takes
/// them: not open; past `expiresMs`; from rule version 15 (proposed),
/// a schemaVersion 1 record, which takes neither (`oldForm`, 0x2208 as
/// the handler gives it); the rule set no longer runs its action or the
/// action fails BALANCE_TRANSFER's checks in force (the currency in force
/// and `maxAmount` among them); the shared wallet's rules changed since
/// it was made.
pub(super) fn closed_why(p: &Proposal, rules: &Rules, now_ms: u64, hash_now: Option<B32>) -> Option<&'static str> {
    if p.status != Proposal::OPEN {
        return Some(status_name(p.status));
    }
    if now_ms >= p.expires_ms {
        return Some("expired");
    }
    if chain_exec::handlers::proposal_actions::closes_schema_1(rules) {
        return Some("oldForm");
    }
    // the handler's own check (`handlers::proposal::action_in_force`), for
    // a transaction of no particular header: the action's step-6 rules
    // read none of it
    let in_force = chain_exec::handlers::proposal::action_in_force(p, rules, rules.version, &TxHeader::default());
    if !in_force {
        return Some("actionNotRun");
    }
    if hash_now != Some(p.policy_hash) {
        return Some("rulesChanged");
    }
    None
}

/// `GET /v1/proposal/{id}` at `now_ms` under `rules`, the rule set of the
/// next block, on network `network_id`.
pub fn proposal(s: &State, rules: &Rules, network_id: &B32, id: &B32, now_ms: u64) -> Result<J, ApiError> {
    let k = keys::proposal(id);
    if !records::exists(s, &k)? {
        return Err(ApiError::not_found(
            "no proposal has that id: it was never made, or it ended and its approvals were cleared",
        ));
    }
    let p: Proposal = match chain_exec::handlers::proposal_actions::read(s, id)? {
        Some(StoredProposal::V2(p)) if p.account == chain_tx::network::account() => {
            return network_proposal(s, rules, network_id, id, &p, now_ms)
        }
        Some(StoredProposal::V2(p2)) => return proposal_v2(s, rules, network_id, id, &p2, now_ms),
        _ => typed::get(s, &k)?,
    };
    // A record that can't be read answers 422 unreadable_rules, never a 500.
    let pol = policy::in_force(s, &p.account, now_ms).map_err(super::wallets::read_error)?;
    let hash_now = match &pol {
        Some(x) => Some(policy::hash(x)?),
        None => None,
    };
    let closed = closed_why(&p, rules, now_ms, hash_now);
    let mut out = summary(&p, closed);
    // The members of the policy in force, and which approved. A member's
    // bit is its index in the policy the proposal was made under, which is
    // the policy in force while the proposal takes approvals.
    let same = hash_now == Some(p.policy_hash);
    let members: Vec<J> = match (&pol, same) {
        (Some(x), true) => x
            .policy
            .members
            .iter()
            .enumerate()
            .map(|(i, m)| {
                json!({
                    "address": word_address(&m.id).map(|w| h(&w)),
                    "approved": i < 16 && p.member_bits & (1 << i) != 0,
                })
            })
            .collect(),
        _ => Vec::new(),
    };
    out["members"] = J::Array(members);
    // The approvers that counted, by identity, in order: at most
    // MAX_APPROVERS_NAMED of them named.
    let mut approvers = Vec::new();
    for i in 0..p.approvals.min(MAX_APPROVERS_NAMED) {
        let ak = keys::approval_at(id, i);
        if !records::exists(s, &ak)? {
            break;
        }
        let at: ApprovalAt = typed::get(s, &ak)?;
        approvers.push(h32(&at.principal_id));
    }
    out["approvers"] = J::Array(approvers.into_iter().map(J::String).collect());
    // The MONEY rule and its weights, read as the handler reads them.
    let nodes = match (&pol, same) {
        (Some(x), true) => policy::rule(&x.policy, class::MONEY).unwrap_or(&[]).to_vec(),
        _ => Vec::new(),
    };
    let mut weights = Vec::new();
    let mut lines = Vec::new();
    for (j, ni) in policy::tdh_nodes(&nodes).into_iter().enumerate() {
        let Some(sum) = p.sums.get(j) else { break };
        let holds = shared::tdh_holds(&nodes[ni], (sum.sum, sum.count), p.snapshot_total.into());
        if let Some(hold) = holds {
            weights.push((ni, hold));
        }
        lines.push(json!({
            "node": ni,
            "op": weight_name(nodes[ni].op),
            "sum": sum.sum.to_string(),
            "count": sum.count,
            "needs": needs(&nodes[ni]),
            "holds": holds,
        }));
    }
    let rep = nodes.iter().any(|n| node::REP.contains(&n.op));
    for (ni, n) in nodes.iter().enumerate().filter(|(_, n)| node::REP.contains(&n.op)) {
        lines.push(json!({ "node": ni, "op": weight_name(n.op), "holds": null }));
    }
    out["weights"] = J::Array(lines);
    out["snapshotTotal"] = json!(p.snapshot_total.to_string());
    // What a PROPOSAL_EXECUTE would do at `now_ms`: carry it out, start its
    // wait (a DELAY node with nothing queued), or nothing. `null` when the
    // rule holds a REP node, whose reads come with the transaction.
    let execute = if closed.is_some() || nodes.is_empty() {
        J::String("closed".into())
    } else if rep {
        J::Null
    } else {
        let ctx = Context { now_ms, queued_ms: p.queued_ms, weights };
        if shared::evaluate(&nodes, p.member_bits, Some(&ctx)) {
            J::String("carriesOut".into())
        } else if p.queued_ms == 0 && shared::evaluate_except_delay(&nodes, p.member_bits, Some(&ctx)) {
            J::String("startsWait".into())
        } else {
            J::String("notYet".into())
        }
    };
    out["execute"] = execute;
    out["repChecked"] = json!(if rep { "whenCarriedOut" } else { "none" });
    // The terms an approval signs, and their digest.
    let terms =
        ProposalCreate { account: p.account, expires_at: p.expires_ms, op_type: p.op_type, action: p.action.clone() };
    out["approve"] = json!({
        "networkId": h32(network_id),
        "proposalId": h32(id),
        "account": h32(&p.account),
        "opType": p.op_type,
        "expiresAt": p.expires_ms.to_string(),
        "digest": h32(&shared::approve_digest(network_id, id, &terms)),
    });
    out["proposals"] = json!(rules.proposals());
    Ok(out)
}

/// A proposal's row: its id is the caller's.
fn summary(p: &Proposal, closed: Option<&'static str>) -> J {
    json!({
        "account": h32(&p.account),
        "status": status_name(p.status),
        "takesApprovals": closed.is_none(),
        "closedWhy": closed,
        "action": action_json(p),
        "creator": if p.non_member_creator == ZERO32 { json!({ "member": true }) } else { json!({ "member": false, "identity": h32(&p.non_member_creator) }) },
        "ruleVersion": p.rule_version,
        "createdMs": p.created_ms.to_string(),
        "expiresMs": p.expires_ms.to_string(),
        "queuedMs": p.queued_ms.to_string(),
        "memberApprovals": (p.member_bits.count_ones()),
        "approvals": p.approvals,
    })
}

/// `GET /v1/shared/{account}/proposals` at `now_ms` under `rules`: the
/// shared wallet's proposals still in state, open ones that take approvals
/// first, then by `createdMs`, newest first. S's record is read once, as
/// the handlers of `rules` read it (`s_read`): from rule version 12 one
/// that can't be S's (past 4,022 bytes, or not decoding) gives a
/// schemaVersion 1 row no policy hash, so it says "rulesChanged" if nothing
/// closes it first, and a schemaVersion 2 row that is otherwise open
/// answers 422 `unreadable_rules` (`closed_why_v2`).
pub fn of_account(s: &State, rules: &Rules, account: &B32, now_ms: u64) -> Result<J, ApiError> {
    let pk = keys::principal(account);
    if !records::exists(s, &pk)? {
        return Err(ApiError::not_found("no shared account has that id"));
    }
    let pr: typed::Principal = typed::get(s, &pk)?;
    if pr.kind != typed::Principal::SHARED {
        return Err(ApiError::not_found("that id is not a shared account's"));
    }
    let read = s_read(s, rules, account, now_ms)?;
    let hash_now = match read.as_ref().and_then(|pol| pol.as_ref()) {
        Some(x) => Some(policy::hash(x)?),
        None => None,
    };
    // schemaVersion 2 rows read S strictly, as their handlers do: the same
    // read where `rules` read it strictly, from rule version 12, which
    // every rule set that makes such a record does.
    let read_v2 = rules.wallet_record_strict.then(|| read.clone());
    let prefix = KeyBuilder::new(family::PROPOSAL).build();
    let mut after: Option<Vec<u8>> = None;
    let mut seen = 0usize;
    let mut rows: Vec<(bool, u64, J)> = Vec::new();
    loop {
        let page = s.range(&prefix, after.as_deref(), 1_024)?;
        let done = page.len() < 1_024;
        for (k, v) in &page {
            seen += 1;
            if seen > MAX_PROPOSAL_SCAN {
                return Err(ApiError::unavailable("too many proposals to scan here"));
            }
            let Some(id) = k.get(prefix.len()..prefix.len() + 32).and_then(|b| <B32>::try_from(b).ok()) else {
                continue;
            };
            // A schemaVersion 2 record (rule version 15, proposed).
            if records::schema_version_of(v) == Some(chain_exec::handlers::proposal_actions::SCHEMA_2) {
                let Some(StoredProposal::V2(p)) = chain_exec::handlers::proposal_actions::read_key(s, k)? else {
                    continue;
                };
                if p.account != *account {
                    continue;
                }
                let strict = match &read_v2 {
                    Some(r) => r.clone(),
                    None => s_strict(s, account, now_ms)?,
                };
                let (closed, _, _) = takes_v2(rules, &p, now_ms, strict)?;
                let mut row = summary_v2(&p, closed);
                row["proposalId"] = json!(h32(&id));
                rows.push((closed.is_none(), p.created_ms, row));
                continue;
            }
            let f = records::decode_value(family::PROPOSAL, v).map_err(|e| ApiError::bad(e.to_string()))?;
            let Some(p) = <Proposal as typed::Record>::from_fields(&f) else { continue };
            if p.account != *account {
                continue;
            }
            let closed = closed_why(&p, rules, now_ms, hash_now);
            let mut row = summary(&p, closed);
            row["proposalId"] = json!(h32(&id));
            rows.push((closed.is_none(), p.created_ms, row));
        }
        after = page.last().map(|(k, _)| k.clone());
        if done || after.is_none() {
            break;
        }
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
    Ok(J::Array(rows.into_iter().map(|(_, _, r)| r).collect()))
}

// ------------------------------------------------------------ schemaVersion 2

/// The pair a schemaVersion 2 proposal acts by, in words.
fn pair_name(pair: (u16, u16)) -> &'static str {
    if let Some(a) = chain_tx::network::names(pair) {
        return a.kind;
    }
    match pair {
        pa::PAIR_TRANSFER => "payment",
        pa::PAIR_POLICY_SET => "changeRules",
        pa::PAIR_RECOVERY_START => "recovery",
        pa::PAIR_POLICY_CANCEL => "stopChange",
        _ => "other",
    }
}

/// A pair as the reads show it: its opType and opVersion, and in words.
pub(super) fn pair_json(pair: (u16, u16)) -> J {
    json!({ "opType": pair.0, "opVersion": pair.1, "kind": pair_name(pair) })
}

/// What `closed_why_v2` finds: why the proposal takes nothing, S's policy
/// in force, and its hash.
pub(super) type TakesV2 = (Option<&'static str>, Option<policy::InForce>, Option<B32>);

/// A schemaVersion 2 proposal at `now_ms` as the handlers' `takes` reads
/// it: why it takes no approvals or executions, `None` when it takes them;
/// S's policy in force; and that policy's hash. S's record is read as the
/// handlers read it, strictly whatever `rules` (`s_strict`): they run only
/// from rule version 15. In their order: a proposal closed,
/// expired, of an unlisted pair or with its payment out of bounds says so
/// first, a record that can't be S's (past 4,022 bytes, or not decoding)
/// then no policy; for one otherwise open, such a record answers 422
/// `unreadable_rules`, where the handlers fail 0x1002; then the policy's
/// hash.
pub(super) fn closed_why_v2(s: &State, rules: &Rules, p: &Proposal2, now_ms: u64) -> Result<TakesV2, ApiError> {
    takes_v2(rules, p, now_ms, s_strict(s, &p.account, now_ms)?)
}

/// S's AccountPolicy in force at `now_ms`, read as the schemaVersion 1
/// handlers of `rules` read it: from rule version 12
/// (`Rules::wallet_record_strict`) strictly (`s_strict`); before, a record
/// that decodes is S's, whatever its length, and one that doesn't answers
/// 422 (`wallets::read_error`).
pub(super) fn s_read(
    s: &State,
    rules: &Rules,
    account: &B32,
    now_ms: u64,
) -> Result<Option<Option<policy::InForce>>, ApiError> {
    if !rules.wallet_record_strict {
        return Ok(Some(policy::in_force(s, account, now_ms).map_err(super::wallets::read_error)?));
    }
    s_strict(s, account, now_ms)
}

/// S's AccountPolicy in force at `now_ms`, read strictly (`s_in_force`), as
/// every schemaVersion 2 handler reads it: `None` for a record that can't
/// be S's, past 4,022 bytes or not decoding; else its policy in force, if
/// it has one.
pub(super) fn s_strict(s: &State, account: &B32, now_ms: u64) -> Result<Option<Option<policy::InForce>>, ApiError> {
    match chain_exec::handlers::proposal_actions::s_in_force(s, account, now_ms) {
        Ok(pol) => Ok(Some(pol)),
        Err(chain_exec::Fail::Rule(_)) => Ok(None),
        Err(chain_exec::Fail::Stop(e)) => Err(super::wallets::read_error(e)),
    }
}

/// `closed_why_v2` over S's record as read (`s_strict`). A proposal open but
/// for its action (an unlisted pair, or a payment out of bounds) says
/// "rulesChanged" when S's policy in force no longer hashes to its
/// `policyHash`, else "actionNotRun", that when S's record can't be read.
fn takes_v2(
    rules: &Rules,
    p: &Proposal2,
    now_ms: u64,
    read: Option<Option<policy::InForce>>,
) -> Result<TakesV2, ApiError> {
    use chain_exec::handlers::proposal_actions as pax;
    let hash_now = match read.as_ref().and_then(|pol| pol.as_ref()) {
        Some(x) => Some(policy::hash(x)?),
        None => None,
    };
    let readable = read.is_some();
    let not_taken = || if readable && hash_now != Some(p.policy_hash) { "rulesChanged" } else { "actionNotRun" };
    let closed = if p.status != Proposal::OPEN {
        Some(status_name(p.status))
    } else if now_ms >= p.expires_ms {
        Some("expired")
    } else if !pax::open_now(rules, p, &TxHeader::default(), now_ms) {
        Some(not_taken())
    } else {
        None
    };
    if closed.is_some() {
        return Ok((closed, read.flatten(), hash_now));
    }
    let Some(pol) = read else {
        return Err(ApiError::new(422, "unreadable_rules", crate::words::UNREADABLE_RULES));
    };
    Ok(((hash_now != Some(p.policy_hash)).then(not_taken), pol, hash_now))
}

/// A bearer approval's digest of a schemaVersion 2 proposal (PROPOSAL_APPROVE
/// opVersion 1, a wallet with no rules of its own), as the handler checks
/// it: a payment's is 1.12's `ApproveProposal` over the action, a rule
/// change's `Approve<X>` over its actionHash.
pub(super) fn bearer_digest_v2(network_id: &B32, id: &B32, p: &Proposal2) -> Option<B32> {
    match pa::Action::decode(pa::PAIR_TRANSFER, &p.action).filter(|_| p.pair() == pa::PAIR_TRANSFER) {
        Some(pa::Action::Transfer(t)) => {
            let terms = ProposalCreate { account: p.account, expires_at: p.expires_ms, op_type: p.op_type, action: t };
            Some(shared::approve_digest(network_id, id, &terms))
        }
        _ => pa::bearer_digest(network_id, id, &p.account, p.pair(), &p.action_hash, p.expires_ms),
    }
}

/// Member `i`'s `ApprovalKeys` on proposal `id`: the key addresses its
/// approval signed with, held while it counts; empty when absent.
fn held_keys(s: &State, id: &B32, i: u8) -> Result<Vec<[u8; 20]>, ApiError> {
    let k = keys::approval_keys(id, i);
    if !records::exists(s, &k)? {
        return Ok(Vec::new());
    }
    Ok(typed::get::<typed::ApprovalKeys, _>(s, &k)?.keys)
}

/// A schemaVersion 2 proposal's action as the page and the list show it: a
/// payment's every field, its memo among them, which a bearer approval's
/// `ApproveProposal` signs; a policy in full; a cancel's whole body, its
/// kind and proposalId, which a member's approval carries.
pub(super) fn action_json_v2(a: Option<&pa::Action>) -> J {
    match a {
        Some(pa::Action::Transfer(t)) => {
            let to = match t.recipient_kind {
                RECIPIENT_ADDRESS => {
                    json!({ "kind": "address", "address": word_address(&t.recipient).map(|w| h(&w)) })
                }
                RECIPIENT_PRINCIPAL => json!({ "kind": "account", "account": h32(&t.recipient) }),
                k => json!({ "kind": "other", "code": k, "word": h32(&t.recipient) }),
            };
            json!({
                "assetId": h32(&t.asset_id),
                "amount": t.amount.to_string(),
                "recipientKind": t.recipient_kind,
                "recipient": h32(&t.recipient),
                "to": to,
                "memo": h32(&t.memo),
            })
        }
        Some(pa::Action::PolicySet(x)) | Some(pa::Action::RecoveryStart(x)) => super::policy::policy_json(x, None),
        Some(pa::Action::PolicyCancel(c)) => json!({ "kind": c.kind, "proposalId": h32(&c.proposal_id) }),
        None => J::Null,
    }
}

/// A schemaVersion 2 proposal's row. Its action is the record's own: a
/// payment's and a cancel's; a policy's, kept in ProposalAction, only on
/// the proposal's page (`null` here).
fn summary_v2(p: &Proposal2, closed: Option<&'static str>) -> J {
    let creator = if pa::is_rule_change(p.pair()) {
        json!({ "member": true, "address": word_address(&p.creator).map(|w| h(&w)) })
    } else if p.creator == ZERO32 {
        json!({ "member": true })
    } else {
        json!({ "member": false, "identity": h32(&p.creator) })
    };
    json!({
        "schemaVersion": 2,
        "account": h32(&p.account),
        "status": status_name(p.status),
        "takesApprovals": closed.is_none(),
        "closedWhy": closed,
        "pair": pair_json(p.pair()),
        "class": p.class,
        "actionHash": h32(&p.action_hash),
        "creator": creator,
        "ruleVersion": p.rule_version,
        "createdMs": p.created_ms.to_string(),
        "expiresMs": p.expires_ms.to_string(),
        "queuedMs": p.queued_ms.to_string(),
        "memberApprovals": p.member_bits.count_ones(),
        "approvals": p.approvals,
        "action": action_json_v2(pa::Action::decode(p.pair(), &p.action).as_ref()),
    })
}

/// `GET /v1/proposal/{id}` for a schemaVersion 2 record: its row, the
/// action, the members of the policy in force with each one's bit, mark
/// and whether its approval counts now, what a PROPOSAL_EXECUTE at
/// opVersion 3 would do, and the terms a member approval carries (with
/// the bearer approval's digest for a rule change).
fn proposal_v2(
    s: &State,
    rules: &Rules,
    network_id: &B32,
    id: &B32,
    p: &Proposal2,
    now_ms: u64,
) -> Result<J, ApiError> {
    use chain_exec::handlers::proposal_actions as pax;
    let (closed, pol, hash_now) = closed_why_v2(s, rules, p, now_ms)?;
    let mut out = summary_v2(p, closed);
    let action = if matches!(p.pair(), pa::PAIR_POLICY_SET | pa::PAIR_RECOVERY_START) {
        let rec: typed::ProposalActionRecord = typed::get(s, &keys::proposal_action(id))?;
        rec.action
    } else {
        p.action.clone()
    };
    out["action"] = action_json_v2(pa::Action::decode(p.pair(), &action).as_ref());
    let same = hash_now == Some(p.policy_hash);
    let mut counting = 0u16;
    let mut members = Vec::new();
    if let (Some(x), true) = (&pol, same) {
        for i in 0..x.policy.members.len().min(16) {
            let Some(w) = pax::member_address(&x.policy, i) else { continue };
            let i8_ = i as u8;
            let approved = p.member_bits >> i & 1 == 1;
            // Whether the bit counts as an execution now decides it, a
            // contract wallet's entry by its own check (rule version 19).
            let counts =
                approved && pax::bit_counts(s, rules, p, &w, i8_, now_ms).map_err(super::draft::wallet_read_error)?;
            if counts {
                counting |= 1 << i;
            }
            let entry = p.marks.iter().find(|m| pa::member_of(m.member) == i8_);
            let mark = entry.map(|m| m.mark.to_string());
            // The keys a counting approval holds (`ApprovalKeys`), so a page
            // sees before it signs whether a key it would sign with is held
            // by another member's approval (0x2217).
            let held: Vec<J> =
                if counts { held_keys(s, id, i8_)?.iter().map(|k| json!(h(k))).collect() } else { Vec::new() };
            let mut row = json!({ "address": h(&w), "approved": approved, "mark": mark, "counts": counts });
            row["keys"] = J::Array(held);
            // A take-back entry, mark 0: the member's WITHDRAW left it, so a
            // page shows "took its approval back", not a mark of 0.
            row["takenBack"] = json!(entry.is_some_and(|m| m.mark == 0));
            members.push(row);
        }
    }
    out["members"] = J::Array(members);
    // What a PROPOSAL_EXECUTE at opVersion 3 would do now: a rule change by
    // S's rule over the bits that still count; a payment by its MONEY rule
    // with every REP node false (opVersion 3 reads none).
    out["execute"] = match (&pol, closed) {
        (Some(x), None) => {
            let class = pa::shared_rule_class(p.pair()).unwrap_or(class::MONEY);
            let nodes = policy::rule(&x.policy, class).unwrap_or(&[]).to_vec();
            let mut weights = Vec::new();
            for (j, ni) in policy::tdh_nodes(&nodes).into_iter().enumerate() {
                let (Some(sum), Some(n)) = (p.sums.get(j), nodes.get(ni)) else { break };
                if let Some(hold) = shared::tdh_holds(n, (sum.sum, sum.count), p.snapshot_total.into()) {
                    weights.push((ni, hold));
                }
            }
            for (ni, _) in nodes.iter().enumerate().filter(|(_, n)| node::REP.contains(&n.op)) {
                weights.push((ni, false));
            }
            let ctx = Context { now_ms, queued_ms: p.queued_ms, weights };
            if !nodes.is_empty() && shared::evaluate(&nodes, counting, Some(&ctx)) {
                J::String("carriesOut".into())
            } else if p.pair() == pa::PAIR_TRANSFER
                && p.queued_ms == 0
                && shared::evaluate_except_delay(&nodes, counting, Some(&ctx))
            {
                J::String("startsWait".into())
            } else {
                J::String("notYet".into())
            }
        }
        _ => J::String("closed".into()),
    };
    let bearer = bearer_digest_v2(network_id, id, p);
    out["approve"] = json!({
        "networkId": h32(network_id),
        "proposalId": h32(id),
        "account": h32(&p.account),
        "opType": p.op_type,
        "opVersion": p.op_version,
        "expiresAt": p.expires_ms.to_string(),
        "actionHash": h32(&p.action_hash),
        "memberApprovalOpVersion": pa::APPROVE_VERSION,
        "digest": bearer.map(|d| h32(&d)),
    });
    out["proposalActions"] = json!(rules.proposal_actions());
    Ok(out)
}

/// The NETWORK form reads the proposal's roster snapshot. It has no
/// shared wallet policy, member approvals or TDH snapshot.
fn network_proposal(
    s: &State,
    rules: &Rules,
    network_id: &B32,
    id: &B32,
    p: &Proposal2,
    now: u64,
) -> Result<J, ApiError> {
    use chain_exec::handlers::network::{self, Verdict};
    let closed = if p.status != Proposal::OPEN {
        Some(status_name(p.status))
    } else if now >= p.expires_ms {
        Some("expired")
    } else if p.policy_hash != network::policy_hash(rules) {
        Some("rulesChanged")
    } else if !chain_tx::network::listed(rules, p.pair()) {
        Some("actionNotRun")
    } else {
        None
    };
    let is_stage = p.pair() == chain_tx::network::PAIR;
    let target: B32 = if is_stage {
        p.action.as_slice().try_into().map_err(|_| ApiError::bad("invalid Main Stage decision"))?
    } else {
        ZERO32
    };
    let stage = keys::main_stage();
    let old = if is_stage && records::exists(s, &stage)? {
        typed::get::<typed::MainStage, _>(s, &stage)?.decision_id
    } else {
        ZERO32
    };
    let result = if closed.is_some() {
        "closed"
    } else {
        match network::verdict(p, rules, now)? {
            Verdict::BelowThreshold | Verdict::Waiting => "notYet",
            Verdict::StartWait => "startsWait",
            Verdict::Run if !is_stage => "readyForAction",
            Verdict::Run if old == target => "alreadyNamed",
            Verdict::Run if target != ZERO32 && !records::exists(s, &keys::decision(&target))? => "missingDecision",
            Verdict::Run => "carriesOut",
        }
    };
    let mut out = summary_v2(p, closed);
    out["creator"] = json!({"rosterAccount":h32(&p.creator)});
    out["action"] = if is_stage {
        json!({"decisionId":h32(&target)})
    } else if p.pair() == chain_tx::network::OUTBOUND {
        // Keep the original body alongside the same fields shown for the
        // creation record. A later rule may have closed the proposal.
        let invalid = || ApiError::bad("invalid outbound proposal");
        if !chain_tx::versions::allows_outbound(p.rule_version)
            || !rules.joint_19()
            || rules.version < p.rule_version
            || *network_id != rules.network_id
        {
            return Err(invalid());
        }
        let body = chain_tx::network::decode(p.pair(), &p.action).ok_or_else(invalid)?;
        let action = chain_tx::network::NetworkAction { pair: p.pair(), body };
        if action.hash() != Some(p.action_hash) {
            return Err(invalid());
        }
        let mut detail = crate::tx_ops::outbound_fields(&action).ok_or_else(invalid)?;
        detail["body"] = json!(h(&p.action));
        detail
    } else if p.pair() == (0x0D03, 1) {
        // N3 stores the call without its data. Never advertise those
        // bytes to an approver as the full signed body.
        json!({"type":pair_name(p.pair()),"storedBody":h(&p.action),"callDataSource":"creatingTransaction"})
    } else {
        json!({"type":pair_name(p.pair()),"body":h(&p.action)})
    };
    out["execute"] = json!(result);
    let approved = p.sums.first().ok_or_else(|| ApiError::bad("missing network vote total"))?;
    out["roster"] = json!({
        "day": p.snapshot_day,
        "top": h32(&p.snapshot_root),
        "keys": p.snapshot_keys,
        "total": p.snapshot_total.to_string(),
        "active": p.snapshot_active.to_string(),
        "approved": approved.sum.to_string(),
    });
    let until =
        if closed.is_none() && p.queued_ms != 0 { p.queued_ms.checked_add(rules.network_delay_ms) } else { None };
    out["waitUntilMs"] = json!(until.map(|ms| ms.to_string()));
    out["approve"] = json!({
        "networkId": h32(network_id),
        "proposalId": h32(id),
        "account": h32(&p.account),
        "opVersion": p.op_version,
        "opType": p.op_type,
        "expiresAt": p.expires_ms.to_string(),
        "actionHash": h32(&p.action_hash),
        "approvalOpVersion": chain_tx::network::OP_VERSION,
        "digest": chain_tx::network::listed(rules,p.pair()).then(||h32(&network::approvals::direct_digest(network_id,id,p))),
    });
    Ok(out)
}

#[cfg(test)]
mod network_tests {
    use super::*;
    use chain_exec::handlers::{network, proposal_actions};
    #[test]
    fn outbound_proposal_reads_the_committed_body_without_claiming_delivery() {
        use chain_tx::network::{NetworkAction, Outbound, OUTBOUND};
        let mut s = State::new();
        let id = [3; 32];
        let rules = crate::tests_tx_ops::joint_fixture(20);
        let body = Outbound {
            destination_chain_id: 31337,
            receiver: [7; 20],
            action_type: [8; 32],
            payload_hash: [9; 32],
            valid_from_ms: 1_900_000_000_001,
            valid_until_ms: 1_900_086_400_003,
        };
        let action = NetworkAction { pair: OUTBOUND, body: body.value() };
        let mut p = Proposal2 {
            account: network::account(),
            creator: [1; 32],
            rule_version: 20,
            policy_hash: network::policy_hash(&rules),
            snapshot_active: 1000,
            snapshot_total: 1000,
            status: Proposal::OPEN,
            op_type: OUTBOUND.0,
            op_version: OUTBOUND.1,
            action: action.stored_bytes().unwrap(),
            action_hash: action.hash().unwrap(),
            expires_ms: u64::MAX,
            sums: vec![typed::WeightSum { sum: 0, count: 0 }],
            ..Proposal2::default()
        };
        let page = |s: &State, r: &Rules| proposal(s, r, &r.network_id, &id, 10);
        proposal_actions::put(&mut s, &id, &p).unwrap();
        let first = page(&s, &rules).unwrap();
        assert_eq!(first["action"]["type"], "outboundAuthorize");
        assert_eq!(first["action"]["body"], h(&p.action));
        assert_eq!(first["action"]["destination_chain_id"], "31337");
        assert_eq!(first["action"]["receiver"], h(&body.receiver));
        assert_eq!(first["action"]["payload_hash"], h32(&body.payload_hash));
        assert_eq!(first["execute"], "notYet");
        let after =
            page(&s, &crate::tests_tx_ops::joint_fixture(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION)).unwrap();
        assert_eq!(after["action"], first["action"]);
        assert_eq!(after["execute"], "closed");
        assert!(after["approve"]["digest"].is_null());
        assert!(page(&s, &crate::tests_tx_ops::joint_fixture(19)).is_err());
        assert!(proposal(&s, &rules, &[7; 32], &id, 10).is_err());
        let mut wrong = rules.clone();
        wrong.currency_asset = chain_tx::ids::asset_6529();
        assert!(page(&s, &wrong).is_err());
        let mut unknown = rules.clone();
        unknown.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION + 1;
        assert!(page(&s, &unknown).is_err());
        p.action_hash[0] ^= 1;
        proposal_actions::put(&mut s, &id, &p).unwrap();
        assert!(page(&s, &rules).is_err());
    }

    #[test]
    fn network_proposal_reads_the_snapshot_and_execution_state() {
        let mut s = State::new();
        let id = [3; 32];
        let mut rules = Rules::rule19_preview([8; 32]);
        assert!(rules.private_base_19());
        let mut p = Proposal2 {
            account: network::account(),
            creator: [1; 32],
            rule_version: 19,
            policy_hash: network::policy_hash(&rules),
            snapshot_active: 1000,
            snapshot_total: 1000,
            status: Proposal::OPEN,
            op_type: chain_tx::network::PAIR.0,
            op_version: 1,
            action: vec![4; 32],
            expires_ms: u64::MAX,
            sums: vec![typed::WeightSum { sum: 600, count: 2 }],
            ..Proposal2::default()
        };
        let page = |s: &State, r: &Rules, t: u64| proposal(s, r, &r.network_id, &id, t).unwrap();
        proposal_actions::put(&mut s, &id, &p).unwrap();
        let first = page(&s, &rules, 10);
        assert_eq!(first["execute"], "startsWait");
        assert_eq!(first["pair"]["kind"], "mainStageSet");
        assert_eq!(first["roster"]["approved"], "600");
        assert_eq!(first["approve"]["approvalOpVersion"], 2);
        assert!(first["members"].is_null());
        p.queued_ms = 20;
        proposal_actions::put(&mut s, &id, &p).unwrap();
        let end = 20 + rules.network_delay_ms;
        assert_eq!(page(&s, &rules, end - 1)["execute"], "notYet");
        assert_eq!(page(&s, &rules, end)["execute"], "missingDecision");
        typed::put(&mut s, &keys::decision(&[4; 32]), &typed::Decision { status: 1, ..typed::Decision::default() })
            .unwrap();
        assert_eq!(page(&s, &rules, end)["execute"], "carriesOut");
        typed::put(&mut s, &keys::main_stage(), &typed::MainStage { decision_id: [4; 32] }).unwrap();
        assert_eq!(page(&s, &rules, end)["execute"], "alreadyNamed");
        p.op_type = 0x110E;
        proposal_actions::put(&mut s, &id, &p).unwrap();
        // Merely appending the carriers must not enable a draft action.
        let mut partial = Rules::with_later_ops([8; 32]);
        partial.version = 19;
        partial.ops.extend(chain_tx::network::OPS);
        assert!(!chain_tx::network::listed(&partial, chain_tx::network::FREEZE_APPLY));
        assert_eq!(page(&s, &partial, end)["execute"], "closed");
        let freeze = page(&s, &rules, end);
        assert_eq!(freeze["pair"]["kind"], "freezeApply");
        assert_eq!(freeze["execute"], "readyForAction");
        assert_eq!(freeze["action"]["body"], h32(&[4; 32]));
        assert_ne!(freeze["approve"]["digest"], first["approve"]["digest"]);
        p.op_type = 0x0D03;
        proposal_actions::put(&mut s, &id, &p).unwrap();
        let call = page(&s, &rules, end);
        assert!(call["action"]["body"].is_null());
        assert_eq!(call["action"]["callDataSource"], "creatingTransaction");
        p.op_type = 0xfffe;
        proposal_actions::put(&mut s, &id, &p).unwrap();
        let unknown = page(&s, &rules, end);
        assert_eq!(unknown["closedWhy"], "actionNotRun");
        assert!(unknown["approve"]["digest"].is_null());
        rules.network_delay_ms += 1;
        assert_eq!(page(&s, &rules, end)["closedWhy"], "rulesChanged");
        assert_eq!(page(&s, &rules, u64::MAX)["closedWhy"], "expired");
    }
}
