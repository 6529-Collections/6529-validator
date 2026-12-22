//! A read-only rotation quote runs after independent committee proposal
//! verification. It cannot synthesize approval, install a key, set fee
//! terms, reserve funds or advance the relay nonce.
use super::*;
use crate::{handlers::champion_governance::authority::MemberCheck, money};
use chain_state::{keys::HolderKind, State};
use chain_tx::champion_keys::{JOINT_QUORUM, JOINT_SEATS};

pub(crate) fn rotation_economic(state: &State, cx: &Cx<'_>, checked: &MemberCheck, reserve: u128) -> Result<(), Fail> {
    let d = checked.committee();
    let t = checked.terms().ok_or_else(|| Fail::field(codes::FIELD_RULE, 0))?;
    let h = cx.header;
    let rules = &cx.params.rules;
    require(
        checked.action().is_none()
            && d.bill.op == wire::RESHARE
            && rules.accepts_op(wire::RESHARE, wire::rotation::VERSION)
            && rules.joint_19()
            && rules.version == h.rule_version
            && checked.candidate() == *cx.tx_id
            && *cx.tx_id != ZERO32
            && d.network == rules.network_id
            && d.champion != ZERO32
            && d.source != ZERO32
            && d.at.height == cx.block.height
            && d.at.ordinal == 0
            && usize::from(d.draw_seats) == JOINT_SEATS
            && usize::from(d.threshold) == JOINT_QUORUM
            && h.key_type == 1
            && h.key_id != ZERO32
            && h.principal != ZERO32
            && h.auth_ref == ZERO32
            && h.fee_mode == 3
            && h.sponsor_ref == ZERO32
            && h.tip_per_ru == 0
            && t.tip_per_ru == 0
            && t.asset == rules.currency_asset
            && t.max_fee == h.max_fee
            && d.bill.amount == t.max_fee
            && t.max_work == h.max_work
            && h.max_work > 0
            && h.max_work <= rules.max_tx_work
            && t.max_bytes > 0
            && t.max_bytes as usize <= rules.max_tx_bytes
            && t.expires_at == h.expires_at
            && h.not_before <= cx.block.time_ms
            && cx.block.time_ms < h.expires_at,
        codes::FIELD_RULE,
    )?;
    let s = &Overlay::new(state);
    require(read(s, &flex::receipt(&d.source))?.is_none(), codes::ALREADY_EXISTS)?;
    require(reserve > 0 && reserve <= t.max_fee, codes::LIMIT)?;
    let held = money::balance(s, HolderKind::Principal, &d.champion, &t.asset)?;
    require(held >= reserve, codes::INSUFFICIENT_BALANCE)?;
    // Check the same ledger and term transition that the eventual signed
    // envelope must revalidate at its own precise ordered position.
    let _ = fees::aggregate::Before::load(s, &d.champion, cx.block.time_ms, &t.asset)?;
    committee::new_term(s, d)?;
    fees::outflow(s, &d.champion, cx.block.time_ms, reserve, 0)?;
    Ok(())
}
