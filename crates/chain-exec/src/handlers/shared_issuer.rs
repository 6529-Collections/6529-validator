//! SHARED-only direct appointment and dismissal. No organization or proposal authority.
//! The envelope verifies the full MONEY rule before supplying Signer::Member.
//! The issuer cannot be chosen by the executor or by a member acting as a PERSON.
use super::{
    proposal, proposal_actions,
    shared_mandates::{self, Action},
    Cx,
};
use crate::{error::Fail, policy, signer::Signer, Env};
use chain_state::state::StateWrite;
use chain_tx::{
    hash::{B32, ZERO32},
    shared::class,
};

const MANDATE: u16 = 0x311d;

fn refused() -> Fail {
    Fail::field(MANDATE, 1)
}

/// Only this module can construct this evidence. It borrows the exact parsed
/// action until the single settlement, with no opportunity for mutation.
pub(crate) struct Authority<'a> {
    signed: &'a Action,
    tx: B32,
}

impl Authority<'_> {
    pub(crate) fn decision(&self) -> B32 {
        self.tx
    }

    pub(crate) fn authorizes(&self, cx: &Cx<'_>, action: &Action) -> bool {
        self.tx == *cx.tx_id && self.signed == action && direct_context(cx, action)
    }
}

fn direct_context(cx: &Cx<'_>, action: &Action) -> bool {
    matches!(cx.signer, Signer::Member { .. })
        && cx.params.rules.joint_19()
        && cx.params.rules.accepts_op(0x110d, 2)
        && cx.header.rule_version == cx.params.rules.version
        && cx.params.network_id != ZERO32
        && action.network == cx.params.network_id
        && action.account != ZERO32
        && cx.header.principal == action.account
        && *cx.tx_id != ZERO32
}

fn current(s: &dyn StateWrite, account: &B32, time: u64) -> Result<(u64, B32), Fail> {
    use crate::typed::{self, Principal};

    let principal: Principal = typed::get(s, &chain_state::keys::principal(account))?;
    if *account == ZERO32 || principal.kind != Principal::SHARED || principal.status != Principal::ACTIVE {
        return Err(refused());
    }
    let policy = proposal_actions::s_in_force(s, account, time)?.ok_or_else(refused)?;
    direct_policy(&policy)
}

fn direct_policy(policy: &policy::InForce) -> Result<(u64, B32), Fail> {
    let money = policy::rule(&policy.policy, class::MONEY).ok_or_else(refused)?;
    if money.is_empty() || policy::is_proposal_rule(money) {
        return Err(refused());
    }
    Ok((policy.seq, policy::hash(policy)?))
}

/// The caller budgets the policy read, including held-action rechecks.
/// This uses the effective sequence, including settled pending policy changes.
pub(crate) fn effective_policy(s: &dyn StateWrite, env: &Env<'_>, account: &B32) -> Result<(u64, B32), Fail> {
    if !env.params.rules.joint_19() || !env.params.rules.accepts_op(0x110d, 2) {
        return Err(refused());
    }
    current(s, account, env.block.time_ms)
}

/// Called only for explicitly decoded MANDATE_SET v2. Never treat the v1
/// mandate's payload or a preview vote as a direct decision.
pub(super) fn execute(s: &mut dyn StateWrite, cx: &Cx<'_>, body: &chain_tx::devnet::Body) -> Result<(), Fail> {
    use chain_tx::schema::Value;
    if !body.is_shared_mandate_v2() || body.row().policy_class() != Some(class::MONEY) {
        return Err(refused());
    }
    let Some([Value::Bytes(raw)]) = body.value().as_struct() else {
        return Err(refused());
    };
    let action = shared_mandates::parse_action(raw)?;
    if !direct_context(cx, &action) {
        return Err(refused());
    }
    cx.meter.add(proposal::policy_read_of(s, &action.account)?)?;
    let identity = current(s, &action.account, cx.block.time_ms)?;
    if identity != (action.policy_seq, action.policy_hash) {
        return Err(refused());
    }
    let proof = Authority { signed: &action, tx: *cx.tx_id };
    shared_mandates::settle(s, cx, &action, proof)
}

// These are input-classification checks. Member approval and signature
// verification are the envelope's job and are never synthesized here.
#[cfg(test)]
mod tests {
    use super::*;
    use chain_tx::hash::address_word;
    use chain_tx::shared::{node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};

    fn threshold(seq: u64) -> policy::InForce {
        let members = (1u8..=3).map(|i| PolicyMember { kind: MEMBER_WALLET, id: address_word(&[i; 20]) }).collect();
        let mut nodes = (0u8..3)
            .map(|i| PolicyNode { class: class::MONEY, op: node::MEMBER, inputs: vec![], arg: vec![i] })
            .collect::<Vec<_>>();
        nodes.push(PolicyNode { class: class::MONEY, op: node::AT_LEAST, inputs: vec![0, 1, 2], arg: vec![2] });
        let mut policy_nodes = nodes.clone();
        for item in &mut policy_nodes {
            item.class = class::POLICY;
        }
        nodes.extend(policy_nodes);
        policy::InForce { policy: Policy { version: 1, members, nodes }, seq }
    }

    #[test]
    fn policy_binding_distinguishes_sequence_and_money_threshold() {
        let first = threshold(7);
        let changed = threshold(8);
        let a = direct_policy(&first).unwrap();
        let b = direct_policy(&changed).unwrap();
        assert_eq!(a.0, 7);
        assert_eq!(b.0, 8);
        assert_ne!(a.1, b.1);
        let mut reduced = first.clone();
        reduced.policy.nodes[3].arg = vec![1];
        assert_ne!(a.1, direct_policy(&reduced).unwrap().1);
    }

    #[test]
    fn time_and_weight_nodes_never_take_the_direct_path() {
        let mut empty = threshold(1);
        empty.policy.nodes.clear();
        assert!(direct_policy(&empty).is_err());
        for op in [node::AFTER, node::DELAY].into_iter().chain(node::WEIGHT) {
            // Even when two ordinary members would suffice, the presence
            // of a proposal-only node requires the proposal route.
            let mut pending = threshold(7);
            pending.policy.nodes[0].op = op;
            pending.policy.nodes[0].arg = vec![0; node::arg_len(op).unwrap()];
            assert!(direct_policy(&pending).is_err());
        }
    }
}
