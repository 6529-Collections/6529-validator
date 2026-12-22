//! The spending preset's bodies (crates/node-ui/tools/preset-vectors.json,
//! rules.js `policyBody` with a wait): "Members approve over time; payments
//! wait N days before they go". Each is a proposal-mode MONEY rule (1.12),
//! the k members' approvals and one DELAY of N days in hours under ALL,
//! beside rules for changing the members and rules that sign directly.
//! Here chain-tx's `Policy::check` takes each under rule version 10, the
//! rule holds with k approvals only once the wait has passed, and a
//! proposal made for the longest it may stay open, approved within a day,
//! is due before it closes.

use chain_tx::shared::{class, evaluate, evaluate_except_delay, node, Context, PolicyNode};

use super::fit::{n, policy_of, rules10};
use super::*;

const VECTORS: &str = include_str!("../../../../node-ui/tools/preset-vectors.json");

#[test]
fn the_spending_presets_bodies_are_proposal_rules_the_chain_takes() {
    let r = rules10();
    let v: J = serde_json::from_str(VECTORS).expect("preset-vectors.json");
    for c in v["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let p = policy_of(&c["body"]);
        assert_eq!(p.check(&r), Ok(()), "{name}: the chain takes it");
        assert!(p.is_proposal_rule(class::MONEY), "{name}: spending by proposal");
        assert!(!p.is_proposal_rule(class::POLICY), "{name}: the rules sign directly");
        let money: Vec<PolicyNode> = p.nodes.iter().filter(|x| x.class == class::MONEY).cloned().collect();
        let delays: Vec<&PolicyNode> = money.iter().filter(|x| x.op == node::DELAY).collect();
        assert_eq!(delays.len(), 1, "{name}: one wait");
        let hours = delays[0].arg.iter().fold(0u64, |a, &b| a << 8 | u64::from(b));
        assert_eq!(hours, n(&c["r"]["wait"]), "{name}: the wait in hours");
        // k approvals: held back until the wait has passed since the first
        // EXECUTE queued it, then met; one fewer is never enough
        let k = n(&c["r"]["money"]) as u32;
        let first_k = ((1u32 << k) - 1) as u16;
        let at = |now| Context { now_ms: now, queued_ms: 10_000, weights: vec![] };
        let due = 10_000 + hours * 3_600_000;
        assert!(evaluate_except_delay(&money, first_k, Some(&at(10_000))), "{name}: met but for the wait");
        assert!(!evaluate(&money, first_k, Some(&at(due - 1))), "{name}: not before the wait ends");
        assert!(evaluate(&money, first_k, Some(&at(due))), "{name}: met once it has");
        assert!(!evaluate(&money, first_k >> 1, Some(&at(due))), "{name}: one approval fewer");
        // the approvals and the wait both finish before the proposal closes:
        // made at t0 for the longest a proposal stays open, its approvals
        // in a day and its wait started then, it is due before it closes
        // (chain-exec handlers/proposal.rs: closed at expiresMs)
        let t0 = 10_000u64;
        let expires = t0 + r.max_proposal_ms;
        let queued = t0 + chain_tx::rules::DAY_MS;
        assert!(queued + hours * 3_600_000 < expires, "{name}: due before the proposal closes");
    }
}
