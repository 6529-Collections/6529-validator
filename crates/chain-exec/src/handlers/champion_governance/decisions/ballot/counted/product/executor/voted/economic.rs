//! Inspect a candidate at the selected pre-transaction state. A successful
//! inspection cannot produce authority, reserve funds or mutate a ballot.
use super::super::super::ordinary;
use super::*;
use crate::{
    count_service::Recovery,
    fees::Projection,
    handlers::champion_governance::authority::{MemberCheck, WalletCheck},
};
use chain_state::StateView;
use chain_tx::{
    envelope::{MemberDraft, WalletDraft},
    schedule::schedule_root,
};

pub(crate) fn economic(
    s: &State,
    cx: &Cx<'_>,
    item: &MemberDraft,
    check: &MemberCheck,
    reserve: u128,
    archive: Option<&Recovery<'_>>,
) -> Result<(), Fail> {
    inspect(s, cx, Projection::Member(item), check, reserve, archive)
}

// A wallet sees an endorsed OPEN. It never takes the aggregate-free
// route or obtains a payment permission from this inspection.
pub(crate) fn wallet_economic(
    s: &State,
    cx: &Cx<'_>,
    item: &WalletDraft,
    check: &WalletCheck,
    reserve: u128,
) -> Result<(), Fail> {
    inspect(s, cx, Projection::Wallet(item), check.target(), reserve, None)
}

fn inspect(
    s: &State,
    cx: &Cx<'_>,
    item: Projection<'_>,
    check: &MemberCheck,
    reserve: u128,
    archive: Option<&Recovery<'_>>,
) -> Result<(), Fail> {
    joint(cx)?;
    let fee = cx.fee.ok_or_else(invariant)?;
    let at = fee.champion_position().ok_or_else(invariant)?;
    let timeline = at.timeline().ok_or_else(invariant)?;
    let tx = item.signed_tx();
    let size = item.projected_size();
    ensure(
        at.matches(cx)
            && at.transaction == 0
            && at.ordinal == 0
            && !s.is_witness()
            && !at.parent_state.is_witness()
            && at.parent_root != ZERO32
            && check.parent_root() == at.parent_root
            && check.candidate() == item.tx_id()
            && check.role() == 3
            && item.tx_id() == *cx.tx_id
            && item.tx_id() != ZERO32
            && tx.header == *cx.header
            && tx.network_id == cx.params.network_id
            && tx.signatures.is_empty()
            && tx.op_type == lifecycle::ACT
            && tx.op_version == wire::VERSION
            && item.op().code() == tx.op_type
            && item.op().version() == tx.op_version
            && at.op == tx.op_type
            && at.op_version() == tx.op_version
            && at.admitted_body() == &tx.body
            && at.wire_size() == size
            && size > 0
            && size <= cx.params.rules.max_tx_bytes,
    )?;
    let rules = &cx.params.rules;
    let b = match item {
        Projection::Member(_) => {
            ensure(at.is_member_draft() && check.key_id() != ZERO32)?;
            wire::check_draft(&tx.body, cx.header, rules).map_err(Fail::Rule)?;
            let b = wire::parse_draft(&tx.body).map_err(Fail::Rule)?;
            ensure(b.aggregate == [0; 96])?;
            b
        }
        Projection::Wallet(_) => {
            ensure(at.is_wallet_preview() && check.key_id() == ZERO32 && archive.is_none())?;
            wire::check(&tx.body, cx.header, rules).map_err(Fail::Rule)?;
            let b = wire::parse(&tx.body).map_err(Fail::Rule)?;
            ensure(b.phase == wire::OPEN && b.aggregate != [0; 96])?;
            b
        }
    };
    ensure(
        b.source == check.digest()
            && b.champion == check.champion()
            && size <= b.max_bytes as usize
            && !cx.meter.out_of_work()
            && reserve != 0
            && fee.terms().is_some_and(|terms| terms.reserve() == reserve),
    )?;
    check_fee(cx)?;
    match b.phase {
        wire::OPEN => {
            let schedule = timeline.schedule();
            let now = slot(cx, cx.block.time_ms)?;
            let profile = schedule_root(schedule.activated(now));
            ensure(
                profile != ZERO32
                    && schedule.slot_start_ms(now) == Some(cx.block.time_ms)
                    && schedule.rules_at(now).is_some_and(|r| cx.params.agrees_with(r)),
            )?;
            let (p, rate, capacity) = ordinary::price::proposal(cx, &b, profile, size)?;
            let d = admission::issuer::draft_open(s, cx, check, b, (&p, rate, capacity))?;
            unfunded(s, cx, &d, &p, rate, reserve)
        }
        wire::PAY => {
            let Projection::Member(item) = item else {
                return Err(Fail::field(codes::FIELD_RULE, 0));
            };
            let archive = archive.ok_or_else(|| Fail::field(codes::NOT_RELEASED, 0))?;
            pay(s, cx, item, check, &b, reserve, archive)
        }
        _ => Err(Fail::field(codes::FIELD_RULE, 0)),
    }
}

fn liquidity(free: u128, reserve: u128, amount: u128, first: u128) -> Result<(), Fail> {
    require(
        reserve != 0
            && amount != 0
            && first != 0
            && free.checked_sub(reserve).and_then(|left| left.checked_sub(amount)).is_some_and(|left| left >= first),
        codes::FEE_UNCOVERED,
    )
}

fn unfunded(s: &State, cx: &Cx<'_>, d: &Domain, plan: &Plan, rate: Tariff, reserve: u128) -> Result<(), Fail> {
    let id = digest(d)?;
    let escrow = vault(&d.network, &id);
    ensure(escrow != ZERO32 && escrow != plan.owner && escrow != fees::fee_pool())?;
    ensure(d.binding.opens == cx.block.time_ms && plan.owner == cx.header.principal)?;
    let crate::Signer::Wallet { address } = cx.signer else {
        return Err(Fail::field(codes::KEY_TYPE_NOT_ALLOWED, 0));
    };
    let payer = typed::get::<Principal, _>(s, &keys::principal(&plan.owner))?;
    require(
        payer.anchor == *address
            && cx.header.key_id == address_word(address)
            && cx.header.key_type == 1
            && cx.header.auth_ref == ZERO32,
        codes::KEY_NOT_BOUND,
    )?;
    require(binding(s, &id)?.is_none(), codes::ALREADY_EXISTS)?;
    for key in [
        pending(&id),
        admission::origin(d),
        subkey(&id, 1),
        subkey(&id, 2),
        subkey(&id, 23),
        subkey(&id, 24),
        subkey(&id, 25),
    ] {
        require(s.get(&key).map_err(AccessError::State)?.is_none(), codes::ALREADY_EXISTS)?;
    }
    let balance = balances(s, plan, &escrow)?;
    require(balance.reserved == 0, codes::LIMIT)?;
    let amount = ordinary::price::terms(plan)?;
    let first = ordinary::price::first_fee(cx, plan, rate)?;
    liquidity(balance.available, reserve, amount, first)
}

fn pay(
    s: &State,
    cx: &Cx<'_>,
    item: &MemberDraft,
    check: &MemberCheck,
    b: &wire::Body,
    reserve: u128,
    archive: &Recovery<'_>,
) -> Result<(), Fail> {
    timing(b.closes, b.deadline, b.session_start, b.session_end, b.issued_at, cx.block.time_ms)?;
    let (d, p, _, _) = admission::indexed::load(s, cx, &b.vote)?;
    ensure(
        d.network == cx.params.network_id
            && d.binding.champion == b.champion
            && d.plan == b.plan
            && (1..u64::MAX).contains(&b.bound)
            && p.bound == b.bound
            && digest(&d)? == b.vote
            && b.cut != ZERO32
            && b.winner != ZERO32,
    )?;
    let prices = cx.params.rules.prices();
    cx.meter.add(work(prices.read().max(prices.absent()), prices.commit())?)?;
    let cursor = Cursor::read(s, &d, &b.vote)?;
    ensure(cursor.cut == b.cut && cursor.outcome == Decision::Winner(b.winner))?;
    let progress = cursor.checkpoint(b.vote, b.cut);
    ensure(progress.finished && progress.expected.vote == b.vote && progress.expected.cut == b.cut)?;
    let snapshot = ordinary::completed(s, cx, archive, &b.vote, &b.cut)?;
    ensure(snapshot.cut() == b.cut)?;
    let history = terminal::series::history::draft(s, cx, &d, progress.expected, &b.winner)?;
    approved::issuer::draft_pay(s, cx, item, b, check, reserve, (&d, &history))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_proposal_cannot_promise_the_fee_twice_or_spend_the_first_step() {
        for (reserve, principal, first) in [(1, 1, 1), (3, 5, 7), (11, 13, u128::MAX - 24)] {
            let total = reserve + principal + first;
            assert_eq!(liquidity(total, reserve, principal, first), Ok(()));
            assert_eq!(liquidity(total - 1, reserve, principal, first), Err(Fail::field(codes::FEE_UNCOVERED, 0)));
        }
        for amounts in [(0, 1, 1), (1, 0, 1), (1, 1, 0), (u128::MAX, 1, 1), (1, u128::MAX, 1)] {
            assert!(liquidity(u128::MAX, amounts.0, amounts.1, amounts.2).is_err());
        }
    }
}
