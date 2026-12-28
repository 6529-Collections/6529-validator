//! Ordinary, fee-paying counts. No block or inclusion rights accompany a quote.
use super::super::{admission::Capacity, *};
use chain_tx::{
    champion_lifecycle::voted as vote,
    envelope::Admitted,
    rules::{Rules, SECTION_TXS},
    schedule::{schedule_root, Schedule},
};

fn limited() -> Fail {
    Fail::field(codes::LIMIT, 0)
}

fn work(read: u64, commit: u64, reads: u64, writes: u64) -> Result<u64, Fail> {
    reads.checked_mul(read).and_then(|v| v.checked_add(writes.checked_mul(commit)?)).ok_or_else(limited)
}

fn tariff(rules: &Rules, per_ru: u128) -> Result<Tariff, Fail> {
    let prices = rules.prices();
    let read = prices.read().max(prices.absent());
    let commit = prices.commit();
    require(read > 0 && commit > 0 && per_ru > 0, codes::LIMIT)?;
    // Two number directions, conflict, principal twice, Meta and day;
    // 16 wallet rows and their bindings; group definition, two stored
    // lists of depth 16 plus membership, 16 clauses and 8 reverse aliases.
    let wallets = crate::work::MAX_WALLETS_CEILING;
    let reads =
        (7u64 + 1 + 2 * 17 + 16 + 8).checked_add(wallets.checked_mul(2).ok_or_else(limited)?).ok_or_else(limited)?;
    let lookup_limit = read
        .checked_mul(reads)
        .and_then(|v| v.checked_add(wallets.checked_mul(crate::ratings::cap::CAP_WALLET_WORK)?))
        .ok_or_else(limited)?;
    // Setup (already debited once), confirmed origin and book, three
    // current() checks, start and publish cursors, own release. The paid
    // archive, index and ordinary transaction remain separately metered.
    Ok(Tariff {
        per_ru,
        page: work(read, commit, 7 + 2 + 3 * 6 + 2 + 2, 1 + 2)?,
        pair: work(read, commit, 3, 0)?,
        lookup_limit,
        empty: read,
        finish: work(read, commit, 2, 2)?,
    })
}

fn opening(rules: &Rules) -> Result<u64, Fail> {
    let prices = rules.prices();
    // Three authority checks inside enrollment; origin, indexed terms
    // and funding; freeze/binding/pending/census; both balance snapshots;
    // payer, asset lock and book/cursor. Metered charges growth. The
    // earlier issuer verification pays its own census lookup.
    work(
        prices.read().max(prices.absent()),
        prices.commit(),
        3 + 4 + 1 + 4 + 2 + 4 + 2 + 1 + 1 + 2 + 2 + 1,
        3 + 2 + 2 + 2,
    )
}

pub(in super::super) fn terms(p: &Plan) -> Result<u128, Fail> {
    require(p.per_slot == 0, codes::FIELD_RULE)?;
    p.required().ok_or_else(limited)
}

fn build(rules: &Rules, owner: B32, bound: u64, close: u64, cutoff: u64, per_ru: u128) -> Result<(Plan, Tariff), Fail> {
    let r = tariff(rules, per_ru)?;
    let cap = rules.section_cap(SECTION_TXS);
    let limit = rules.max_tx_work.min(cap.max_ru);
    let prices = rules.prices();
    let read = prices.read().max(prices.absent());
    // Paid close, indexed and opening rows, wallet base and final credit.
    // Include final duty discharge (four reads and two writes) outside
    // the count unlock. Its actual execution charges are independent.
    // The executor also enforces the actual envelope and total meter.
    let outside = work(read, prices.commit(), 32 + 3 + 1 + 6 + 3 + 4, 2)?
        .checked_add(32_000)
        .and_then(|v| v.checked_add(151u64.checked_mul(u64::from(rules.state_ru_per_byte))?))
        .ok_or_else(limited)?;
    let available = limit.checked_sub(outside).ok_or_else(limited)?;
    let row = r.pair.checked_add(r.lookup_limit).ok_or_else(limited)?;
    let rows = available
        .checked_sub(r.page)
        .and_then(|v| v.checked_sub(r.finish))
        .and_then(|v| v.checked_div(row))
        .ok_or_else(limited)?;
    let pairs = rows.min(64).min(bound);
    require(pairs > 0 && bound < u64::MAX, codes::LIMIT)?;
    per_ru.checked_mul(u128::from(available)).ok_or_else(limited)?;
    let mut p = Plan {
        owner,
        asset: rules.currency_asset,
        allocation: ZERO32,
        bound,
        pairs,
        per_page: r.cost(r.page)?,
        per_pair: r.cost(row)?,
        empty: r.cost(r.empty)?,
        finish: r.cost(r.finish)?,
        close_slot: close.checked_add(1).ok_or_else(limited)?,
        per_slot: 0,
        session_start: close,
        cutoff,
        proof_slots: 0,
        signing_slots: 0,
    };
    p.allocation = p.ordinary_tag();
    terms(&p)?;
    r.terms(&p, available)?;
    Ok((p, r))
}

fn liquid_fee(bytes: usize, work: u64, b1: u128, b2: u128) -> Result<u128, Fail> {
    let n = u128::try_from(bytes).map_err(|_| limited())?;
    n.checked_mul(b1)
        .and_then(|v| v.checked_add(u128::from(work).checked_mul(b2)?))
        .filter(|v| *v > 0)
        .ok_or_else(limited)
}

/// Project the signed plan commitment, count prefund and separate first
/// page liquidity. The caller supplies the opening payer, the active TXS
/// byte and work rates, and the first slots starting at or after close
/// and deadline. The OPEN transaction itself still needs its normal fee.
///
/// This pure calculation cannot establish the census, available funds,
/// inclusion, eligibility, timing or any authority to pay.
pub fn voted_funding_quote(
    rules: &Rules,
    owner: [u8; 32],
    bound: u64,
    close: u64,
    cutoff: u64,
    b1: u128,
    b2: u128,
) -> Option<([u8; 32], u128, u128)> {
    let txs = rules.section_cap(SECTION_TXS);
    if owner == ZERO32
        || rules.network_id == ZERO32
        || rules.currency_asset == ZERO32
        || rules.max_tx_bytes == 0
        || txs.max_items == 0
        || !rules.accepts_op(lifecycle::ACT, vote::VERSION)
    {
        return None;
    }
    vote::base(rules)?;
    let (p, _) = build(rules, owner, bound, close, cutoff, b2).ok()?;
    let prefund = terms(&p).ok()?;
    let first = liquid_fee(rules.max_tx_bytes, rules.max_tx_work, b1, b2).ok()?;
    prefund.checked_add(first)?;
    Some((p.commitment(), prefund, first))
}

pub(in super::super) fn first_fee(cx: &Cx<'_>, p: &Plan, r: Tariff) -> Result<u128, Fail> {
    let rules = &cx.params.rules;
    let b2 = check_fee(cx)?;
    let fee = cx.fee.and_then(|step| step.terms()).ok_or_else(invariant)?;
    let fresh = build(rules, cx.header.principal, p.bound, p.session_start, p.cutoff, b2)?;
    require(fresh == (*p, r), codes::FEE_UNCOVERED)?;
    liquid_fee(rules.max_tx_bytes, rules.max_tx_work, fee.b1(), b2)
}

pub(in super::super) fn plan(
    cx: &Cx<'_>,
    item: &Admitted,
    schedule: &Schedule,
) -> Result<(Plan, Tariff, Capacity), Fail> {
    joint(cx)?;
    let tx = &item.tx;
    let rules = &cx.params.rules;
    let at = slot(cx, cx.block.time_ms)?;
    let active = schedule.rules_at(at).ok_or_else(limited)?;
    let profile = schedule_root(schedule.activated(at));
    require(
        profile != ZERO32
            && schedule.slot_start_ms(at) == Some(cx.block.time_ms)
            && cx.params.agrees_with(active)
            && item.tx_id == *cx.tx_id
            && tx.header == *cx.header
            && tx.network_id == cx.params.network_id
            && tx.op_type == lifecycle::ACT
            && item.op.code() == lifecycle::ACT
            && tx.op_version == vote::VERSION,
        codes::FIELD_RULE,
    )?;
    vote::check(&tx.body, cx.header, rules).map_err(Fail::Rule)?;
    let body = vote::parse(&tx.body).map_err(Fail::Rule)?;
    proposal(cx, &body, profile, item.size)
}

// Share only deterministic tariff arithmetic. Each caller verifies its
// own envelope and binds the schedule to the selected position first.
pub(in super::super) fn proposal(
    cx: &Cx<'_>,
    body: &vote::Body,
    profile: B32,
    size: usize,
) -> Result<(Plan, Tariff, Capacity), Fail> {
    let rules = &cx.params.rules;
    require(
        body.phase == vote::OPEN
            && body.opens == cx.block.time_ms
            && body.opens < body.closes
            && body.closes < body.deadline
            && body.deadline <= body.expires
            && size <= body.max_bytes as usize
            && size <= rules.max_tx_bytes,
        codes::FIELD_RULE,
    )?;
    let (p, rate) = build(
        rules,
        cx.header.principal,
        body.bound,
        crossing(cx, body.closes)?,
        crossing(cx, body.deadline)?,
        check_fee(cx)?,
    )?;
    require(body.plan == p.commitment(), codes::FIELD_RULE)?;
    let capacity = Capacity {
        profile,
        rules: rules.version,
        until: p.cutoff,
        // Principal issuance bound only. It confers no execution capacity.
        per_slot: 2 * u64::from(rules.section_cap(SECTION_TXS).max_items),
        crossing_extra: 0,
        crossing_slack: 0,
        other_system_ru: 0,
        guaranteed_ru: 0,
        opening_ru: opening(rules)?,
        opening_limit: terms(&p)?,
    };
    require(capacity.per_slot != 0 && capacity.opening_ru <= cx.header.max_work, codes::LIMIT)?;
    Ok((p, rate, capacity))
}

#[cfg(test)]
pub(in super::super) mod tests;

#[cfg(test)]
mod projection {
    use super::*;

    fn profile(version: u32) -> Rules {
        let mut r = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
        for n in 1..=version {
            r.version = n;
            r.define(chain_tx::versions::definition(n).unwrap());
            if let Some(params) = chain_tx::versions::entry_params(n) {
                r.apply_params(&params).unwrap();
            }
        }
        if version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            r.currency_asset = chain_tx::ids::asset_6529();
            r.issuance_start_day = 20_810;
            r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        }
        r
    }

    #[test]
    fn quote_matches_runtime_and_separates_first_page_liquidity() {
        let owner = [77; 32];
        let b1 = 160_000_000_000_000;
        let b2 = 1_600_000_000_000;
        for v in 19..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let rules = profile(v);
            let calc = |bytes, work| voted_funding_quote(&rules, owner, 4097, 12, 14, bytes, work).unwrap();
            let (p, _) = build(&rules, owner, 4097, 12, 14, b2).unwrap();
            let (plan, funds, liquid) = calc(b1, b2);
            assert_eq!(plan, p.commitment());
            assert_eq!(Some(funds), p.required());
            assert_eq!(liquid, (rules.max_tx_bytes as u128) * b1 + u128::from(rules.max_tx_work) * b2);
            assert_eq!(calc(b1 + 1, b2), (plan, funds, liquid + rules.max_tx_bytes as u128));
            assert_ne!(calc(b1, b2 + 1).0, plan);
            assert_ne!(calc(b1, b2 - 1).1, funds);
        }
    }

    // Pure arithmetic witness. No balances, appointments or permissions
    // are issued here. Each version is held fixed over its own example.
    fn term_horizon(release: u64, opens: u64, deadline: u64) -> Option<u64> {
        use chain_tx::champion_keys::term_of;
        if opens >= deadline {
            return None;
        }
        let first = term_of(release, opens)?;
        let last = term_of(release, deadline.checked_sub(1)?)?;
        last.checked_add(1)?; // the revision must fit
        Some(u64::from(last.checked_sub(first)?) + 1)
    }

    // Two previous-row reads, install anchor, term key, initial grant,
    // final grant and two Order directions. Each paid predecessor adds
    // an end anchor and each nonoriginal row adds two eligibility reads.
    // For revocation replace the end anchor by session key, binary search,
    // the two adjacent-status checks and revocation anchor. The successfully
    // selected final grant is still live, and cannot take this branch.
    fn replay_reads(k: u64, probes: Option<u32>) -> u64 {
        let extra = probes.map_or(1, |n| 4 + u64::from(n));
        8 * k + (2 + extra) * (k - 1)
    }

    #[test]
    fn term_horizon_uses_the_exclusive_deadline_and_does_not_renew_a_choice() {
        use chain_tx::champion_keys::{term_start, CHAMPION_TERM_MS as term};
        let release = 3 * term;
        let opens = release + 1;
        let close = term_start(release, 4).unwrap();
        let end = term_start(release, 5).unwrap();
        assert_eq!(term_horizon(release, opens, end), Some(5));
        assert_eq!(term_horizon(release, opens, end + 1), Some(6));
        assert_eq!(term_horizon(release, opens, opens), None);
        assert_eq!(term_horizon(release, opens, 0), None);
        assert_eq!(term_horizon(release, release - 1, end), None);
        assert_eq!(term_horizon(release, opens, term_start(release, u32::MAX).unwrap() + 1), None);

        // The count may finish late. Ending or withdrawing the first
        // eligible session never grants a later one the same payment.
        let deadline = end + 1;
        let first = (0..6).find(|&i| term_start(release, i + 1).unwrap() > close).unwrap();
        assert_eq!(first, 4);
        let until = deadline.min(term_start(release, first + 1).unwrap());
        assert_eq!(until, end);
        let valid = |at| close <= at && at < until;
        assert!(valid(end - 1));
        assert!(!valid(end));
        assert!(end < deadline);
    }

    #[test]
    fn ordinary_prefunding_does_not_establish_pay_replay_capacity() {
        use crate::handlers::champion_lifecycle::vote_terms::Terms;
        use chain_tx::{
            champion_keys::{term_of, term_start, CHAMPION_TERM_MS as term},
            champions::DAY_MS as day,
            rules::{RULE_V5_FEE_RESOURCES, SUPPLY_CAP},
        };
        let b1 = RULE_V5_FEE_RESOURCES[0].1.min_base_fee;
        let b2 = RULE_V5_FEE_RESOURCES[1].1.min_base_fee;
        let owner = [77; 32];
        let release = 20_900 * day;
        let opens = release + 3 * day;
        let cases = [
            (5_u64, 707_792_896_u64, 4_522_756_161_708_800_000_000_000_u128),
            (50, 8_670_416_896, 55_403_468_514_313_600_000_000_000),
            (176, 30_965_764_096, 197_869_463_102_473_600_000_000_000),
        ];
        for version in 19..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let rules = profile(version);
            let slot = u64::from(rules.slot_ms);
            assert_eq!(slot, 30_000);
            let width = 2 * u64::from(rules.section_cap(SECTION_TXS).max_items);
            assert_eq!(width, 2048);
            let read = rules.prices().read();
            let max = rules.max_tx_work;
            let operation = vote::base(&rules).unwrap();
            assert_eq!((read, max), (3700, 6_150_000));
            for (k, upper, lock) in cases {
                let duration = (k - 1) * term;
                let policy = Terms::registered([42; 32], 1, 1, Some(duration), None, true, true).unwrap();
                let document = policy.document(&rules.network_id, &[2; 32], &rules.currency_asset, &[3; 32], 10, 20);
                assert_ne!(document.unwrap(), ZERO32);
                let close = opens + policy.duration_ms;
                let deadline = close + day;
                let pay = deadline - slot;
                assert_eq!(term_horizon(release, opens, deadline), Some(k));
                assert!(opens + rules.max_validity_ms < close);
                assert!(pay < deadline && deadline - pay <= rules.max_validity_ms);

                // Consecutive revisions, fresh per-term grant, installation
                // before its use and no withdrawn or skipped appointment.
                for n in 0..k {
                    let ordinal = u32::try_from(n).unwrap();
                    let begin = term_start(release, ordinal).unwrap();
                    let install = begin + 2 * day;
                    let end = term_start(release, ordinal + 1).unwrap();
                    assert_eq!(term_of(release, install), Some(ordinal));
                    assert!(begin + day < install && install < end);
                    if n == 0 {
                        assert!(install < opens && opens < end);
                    }
                    if n + 1 < k {
                        assert!(end <= close);
                    } else {
                        assert!(install < close && close < pay && pay < end.min(deadline));
                    }
                }

                let at = opens / slot;
                let cut = close.div_ceil(slot);
                let stop = deadline.div_ceil(slot);
                let bound = 4096 + (cut - at) * width;
                assert_eq!(bound, upper);
                let (plan, rate) = build(&rules, owner, bound, cut, stop, b2).unwrap();
                let cap = Capacity {
                    profile: [3; 32],
                    rules: version,
                    until: stop,
                    per_slot: width,
                    crossing_extra: 0,
                    crossing_slack: 0,
                    other_system_ru: 0,
                    guaranteed_ru: 0,
                    opening_ru: opening(&rules).unwrap(),
                    opening_limit: terms(&plan).unwrap(),
                };
                assert_eq!(cap.issuance(4096, at, plan.close_slot), Some(bound));
                assert_eq!((plan.pairs, plan.close_slot, plan.cutoff), (14, cut + 1, stop));
                assert_eq!((rate.page, rate.pair + rate.lookup_limit, rate.finish), (135400, 389700, 21200));
                let (id, held, liquid) = voted_funding_quote(&rules, owner, bound, cut, stop, b1, b2).unwrap();
                assert_eq!((id, held), (plan.commitment(), lock));
                assert_eq!(held, b2 * u128::from(135400 * bound.div_ceil(14) + 389700 * bound + 21200));
                // OPEN and the first ordinary page must both still be
                // affordable. No account is assumed to own the full supply.
                assert!(held + 2 * liquid < SUPPLY_CAP);
                // One possible count for a census that stayed at 4096.
                // Timing here is arithmetic, never a promise of inclusion.
                assert!(cut + 1 + 4096_u64.div_ceil(plan.pairs) < pay / slot);
                let normal = replay_reads(k, None);
                let minimum = operation + chain_tx::work::ED25519_SIG_WORK + normal * read;
                if k == 5 {
                    let probes = term.div_ceil(1_000).next_power_of_two().ilog2();
                    assert_eq!(probes, 22);
                    assert_eq!(term.div_ceil(slot).next_power_of_two().ilog2(), 17);
                    // Retain the prior full cold case except the eight
                    // reads of the original one-term replay.
                    let cold = operation
                        + chain_tx::work::ED25519_SIG_WORK
                        + chain_tx::work::POLICY_READ_MAX
                        + (236 + 2197) * u64::from(rules.state_ru_per_byte)
                        + 127 * read
                        + 2 * rules.prices().commit();
                    assert_eq!(cold, 4_803_090);
                    let high = cold + (replay_reads(k, Some(probes)) - 8) * read;
                    assert_eq!(high, 5_335_890);
                    assert!(high <= max);
                } else if k == 50 {
                    assert_eq!((normal, minimum), (547, 6_173_376));
                    assert!(minimum > max);
                } else {
                    assert_eq!(k, 176);
                    // Conditional cost of a sealed, one-read receipt per
                    // pre-close middle term. Keep both Order directions
                    // on every row, full opening and active final checks.
                    let middle = k - 2;
                    let base = operation + chain_tx::work::ED25519_SIG_WORK;
                    let pairs = 2 * k;
                    let projected = 7 + middle + 8 + pairs;
                    assert_eq!(normal, 7 + 9 * middle + 8 + pairs);
                    assert_eq!(projected, 541);
                    let lower = base + projected * read;
                    assert_eq!(lower, 6_151_176);
                    assert!(lower > max);
                    // Removing middle Order lookups requires an independent
                    // proof of the first assignment, including all gaps,
                    // prior dispositions and revocation chronology. Even
                    // in that model the receipt cost still scales with k.
                    let endpoint_pairs = 4;
                    let original_high = 7 + 1 + 22 + 2;
                    let high = original_high + middle + 8 + endpoint_pairs;
                    assert_eq!(high, 218);
                    let other = base
                        + chain_tx::work::POLICY_READ_MAX
                        + (236 + 2197) * u64::from(rules.state_ru_per_byte)
                        + (127 - 8) * read
                        + 2 * rules.prices().commit();
                    assert_eq!(other + high * read, 5_580_090);
                    assert!(other + high * read <= max);
                }
            }
        }
    }

    #[test]
    fn no_quote_on_unsupported_profile_or_incomplete_funding() {
        let owner = [77; 32];
        let r = profile(19);
        let q = |who, n, s, t, b1, b2| voted_funding_quote(&r, who, n, s, t, b1, b2);
        assert!(voted_funding_quote(&profile(18), owner, 1, 12, 14, 1, 1).is_none());
        assert!(q(ZERO32, 1, 12, 14, 1, 1).is_none());
        assert!(q(owner, 0, 12, 14, 1, 1).is_none());
        assert!(q(owner, u64::MAX, 12, 14, 1, 1).is_none());
        assert!(q(owner, 1, u64::MAX, 14, 1, 1).is_none());
        assert!(q(owner, 1, 12, 14, 1, 0).is_none());
        assert!(q(owner, 1, 12, 14, u128::MAX, 1).is_none());
        assert!(q(owner, 1, 12, 14, 1, u128::MAX).is_none());
    }
}
