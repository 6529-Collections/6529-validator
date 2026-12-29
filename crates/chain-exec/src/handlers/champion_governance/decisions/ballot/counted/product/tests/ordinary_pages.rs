//! Exercise the ordinary charged transaction overlay and real vote,
//! cursor and fee accounts. This harness supplies a frozen electorate.
use super::*;

const BYTES: u128 = 1049 * 160_000_000_000_000;
fn first_work(x: &Example) -> u64 {
    x.rate.page + x.p.pairs * (x.rate.pair + LOCAL)
}

fn ordinary_case() -> (State, Example) {
    let (mut s, mut x) = example();
    x.upper = 64;
    (x.p, x.rate) = ordinary::price::tests::quote(&x.params.rules, OWNER, x.upper, x.base + 7, x.base + 20, RU);
    assert!((1..64).contains(&x.p.pairs));
    // The real quote chooses the page size. The electorate contains
    // exactly one more serial, so two pages must complete.
    for n in 3..=x.p.pairs + 1 {
        numbers::assign(&mut s, numbers::kind::PRINCIPAL, &ZERO32, &[u8::try_from(n).unwrap(); 32], 1).unwrap();
    }
    x.lane_ru = 0;
    x.d.plan = x.p.commitment();
    (s, x)
}

fn page(
    x: &Example,
    s: &mut State,
    frozen: &State,
    who: B32,
    offset: u64,
    expected: Expected,
) -> Result<Progress, Fail> {
    x.run(s, who, offset, true, |s, cx| {
        let cut = Ledger::on(frozen, &x.d, &x.id())?;
        cx.meter.add(SETUP)?;
        let view = View { meter: cx.meter, lookup: LOCAL, empty: false };
        cut.advance(
            s,
            cx,
            expected,
            &Worker { electorate: &view, funding: x.p, rate: x.rate, origin: Origin::Volunteer },
        )
    })
}

#[test]
fn a_verified_self_paid_page_releases_only_its_own_measured_work() {
    for current in [RU / 2, RU, RU * 2] {
        let (mut s, mut x) = ordinary_case();
        x.open(&mut s);
        x.vote(&mut s);
        let frozen = s.fork();
        x.fee_ru = current;
        let before = x.balance(&s, OWNER);
        let hold = x.locked(&s);
        let pool = x.pool(&s);
        let start = checkpoint(&s, &x.d, &CUT).unwrap().expected;
        let step = page(&x, &mut s, &frozen, OWNER, 8, start).unwrap();
        let fee = u128::from(BASE + first_work(&x)) * current + BYTES;
        let release = u128::from(first_work(&x)) * RU.min(current);
        assert_eq!(x.pool(&s) - pool, fee);
        assert_eq!(x.locked(&s), hold - release);
        assert_eq!(x.balance(&s, OWNER), before - fee + release);
        assert_eq!(Cursor::read(&s, &x.d, &x.id()).unwrap().spent, release);
        assert_eq!(step.expected.index, 1);
        assert!(!step.finished);
        let final_step = page(&x, &mut s, &frozen, OWNER, 500, step.expected).unwrap();
        assert!(final_step.finished);
        assert_eq!(x.locked(&s), 0);
        assert_eq!(x.balance(&s, PAYER), FUNDS);
        assert_eq!(x.total(&s), FUNDS * 2);
    }
}

#[test]
fn a_different_payer_pays_normally_and_cannot_redirect_any_refund() {
    let (mut s, x) = ordinary_case();
    x.open(&mut s);
    x.vote(&mut s);
    let frozen = s.fork();
    let first = checkpoint(&s, &x.d, &CUT).unwrap().expected;
    let owner = x.balance(&s, OWNER);
    let hold = x.locked(&s);
    let step = page(&x, &mut s, &frozen, PAYER, 8, first).unwrap();
    assert_eq!(x.locked(&s), hold);
    assert_eq!(x.balance(&s, OWNER), owner);
    assert_eq!(x.balance(&s, PAYER), FUNDS - BYTES - RU * u128::from(BASE + first_work(&x)));
    let last = page(&x, &mut s, &frozen, PAYER, 8, step.expected).unwrap();
    assert!(last.finished);
    assert_eq!(x.balance(&s, OWNER), owner + hold);
    assert_eq!(x.locked(&s), 0);
    assert_eq!(Cursor::read(&s, &x.d, &x.id()).unwrap().spent, 0);
    assert!(page(&x, &mut s, &frozen, PAYER, 9, step.expected).is_err());
    assert_eq!(x.balance(&s, OWNER), owner + hold);
    assert_eq!(x.total(&s), FUNDS * 2);
}

#[test]
fn failed_early_repeated_and_rolled_back_operations_cannot_release_funds() {
    let (mut s, x) = ordinary_case();
    x.open(&mut s);
    x.vote(&mut s);
    let frozen = s.fork();
    let first = checkpoint(&s, &x.d, &CUT).unwrap().expected;
    let hold = x.locked(&s);
    for (offset, attempted) in [
        (7, first),
        (8, Expected { index: 9, ..first }),
        (8, Expected { prior: [2; 32], ..first }),
        (8, Expected { cut: [3; 32], ..first }),
    ] {
        let fee = x.pool(&s);
        assert!(page(&x, &mut s, &frozen, OWNER, offset, attempted).is_err());
        assert!(x.pool(&s) > fee);
        assert_eq!(x.locked(&s), hold);
        assert_eq!(checkpoint(&s, &x.d, &CUT).unwrap().expected, first);
        assert_eq!(x.total(&s), FUNDS * 2);
    }
    let mut sibling = s.fork();
    let done = page(&x, &mut sibling, &frozen, OWNER, 9, first).unwrap();
    assert_eq!(x.locked(&s), hold);
    assert_eq!(checkpoint(&s, &x.d, &CUT).unwrap().expected, first);
    assert_eq!(page(&x, &mut s, &frozen, OWNER, 9, first).unwrap(), done);
    assert_eq!(s.roots(), sibling.roots());
    let lock = x.locked(&s);
    assert!(page(&x, &mut s, &frozen, OWNER, 10, first).is_err());
    assert_eq!(x.locked(&s), lock);
    assert_eq!(checkpoint(&s, &x.d, &CUT).unwrap(), done);
    assert_eq!(x.total(&s), FUNDS * 2);
}

#[test]
fn no_unpaid_fallback_and_late_tally_uses_only_timely_ballots() {
    let (mut s, x) = ordinary_case();
    x.open(&mut s);
    let body = Value::Struct(vec![Value::b32(&x.id()), Value::Uint(2)]);
    let mut without = s.fork();
    for offset in [7, 8, 20, 555] {
        let result = x.run(&mut without, OWNER, offset, true, |s, cx| vote(s, cx, &x, &x.d, &x.p, x.rate, &body));
        assert!(result.is_err());
        assert_eq!(Ledger::on(&without, &x.d, &x.id()).unwrap().counts(), (x.p.pairs + 1, 0));
    }
    x.run(&mut s, OWNER, 6, true, |s, cx| vote(s, cx, &x, &x.d, &x.p, x.rate, &body)).unwrap();
    let frozen = s.fork();
    let first = checkpoint(&s, &x.d, &CUT).unwrap().expected;
    let roots = s.roots();
    assert!(x.count(&mut s, &frozen, 8, false, first, (LOCAL, false)).is_err());
    assert_eq!(roots, s.roots());
    let mut early = s.fork();
    let a = page(&x, &mut early, &frozen, OWNER, 8, first).unwrap();
    let b = page(&x, &mut early, &frozen, PAYER, 9, a.expected).unwrap();
    let c = page(&x, &mut s, &frozen, OWNER, 40_000, first).unwrap();
    let d = page(&x, &mut s, &frozen, PAYER, 50_000, c.expected).unwrap();
    assert_eq!((a, b), (c, d));
    assert!(d.finished);
    assert_eq!(x.locked(&s), 0);
    assert_eq!(x.total(&s), 2 * FUNDS);
}

#[test]
fn opening_leaves_the_first_ordinary_transaction_liquid() {
    let (mut s, x) = ordinary_case();
    let required = x.p.required().unwrap();
    let first = x.run(&mut s, OWNER, 0, true, |_, cx| ordinary::price::first_fee(cx, &x.p, x.rate)).unwrap();
    let reserve = BYTES + RU * 1_000_000;
    let excess = x.balance(&s, OWNER) - (required + first + reserve - 1);
    money::debit(&mut s, HolderKind::Principal, &OWNER, &x.p.asset, excess).unwrap();
    let result = x.run(&mut s, OWNER, 0, true, |s, cx| open(s, cx, &x, &x.d, &x.p, x.rate));
    assert!(matches!(result,Err(Fail::Rule(e)) if e.code == codes::FEE_UNCOVERED));
    assert_eq!(x.locked(&s), 0);
    assert!(binding(&s, &x.id()).unwrap().is_none());
    let add = required + first + reserve - x.balance(&s, OWNER);
    money::credit(&mut s, HolderKind::Principal, &OWNER, &x.p.asset, add).unwrap();
    x.open(&mut s);
    assert_eq!(x.locked(&s), required);
    assert!(x.balance(&s, OWNER) >= first);
}

#[test]
fn a_tip_stays_in_the_proposer_bucket_and_does_not_unlock_more() {
    let (mut s, mut x) = ordinary_case();
    x.open(&mut s);
    x.vote(&mut s);
    let frozen = s.fork();
    let hold = x.locked(&s);
    let pool = x.pool(&s);
    let before = x.balance(&s, OWNER);
    let first = checkpoint(&s, &x.d, &CUT).unwrap().expected;
    x.tip_ru = 1;
    let next = page(&x, &mut s, &frozen, OWNER, 8, first).unwrap();
    assert!(!next.finished);
    let work = u128::from(first_work(&x));
    let charged = work + u128::from(BASE);
    let key = money::key_bucket(&[45; 32], &[46; 32]);
    let tip = money::balance(&s, HolderKind::FeeAccrual, &key, &x.p.asset).unwrap();
    assert_eq!(tip, charged * x.tip_ru);
    assert_eq!(hold - x.locked(&s), work * RU);
    assert_eq!(x.pool(&s) - pool, charged * RU + BYTES);
    assert_eq!(before - x.balance(&s, OWNER), u128::from(BASE) * RU + BYTES + tip);
    assert_eq!(x.total(&s) + tip, 2 * FUNDS);
}

#[test]
fn a_different_fee_asset_cannot_revive_an_old_balance_or_refund_the_last_page() {
    for payer in [OWNER, PAYER] {
        let (mut s, mut x) = ordinary_case();
        x.open(&mut s);
        x.vote(&mut s);
        let frozen = s.fork();
        let first = checkpoint(&s, &x.d, &CUT).unwrap().expected;
        let last = page(&x, &mut s, &frozen, OWNER, 8, first).unwrap().expected;
        let locked = x.locked(&s);
        assert!(locked > 0);
        let cursor = Cursor::read(&s, &x.d, &x.id()).unwrap().bytes();

        // Isolate the worker from switch scheduling. Give the active
        // payer current funds and remove the old owner's balance first.
        let removed = x.balance(&s, OWNER);
        money::debit(&mut s, HolderKind::Principal, &OWNER, &x.p.asset, removed).unwrap();
        let mut active = x.params.rules.clone();
        active.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        active.define(versions::definition(active.version).unwrap());
        if let Some(values) = versions::entry_params(active.version) {
            active.apply_params(&values).unwrap();
        }
        active.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        active.currency_asset = ids::asset_6529();
        x.params = Params::lone(active);
        let current = x.params.currency_asset;
        assert_ne!(x.p.asset, current);
        money::credit(&mut s, HolderKind::Principal, &payer, &current, FUNDS).unwrap();
        let attempt = page(&x, &mut s, &frozen, payer, 500, last);
        assert!(matches!(attempt, Err(Fail::Rule(e)) if e.code == codes::FIELD_RULE));
        let funds = money::balance(&s, HolderKind::Principal, &payer, &current).unwrap();
        assert_eq!(funds, FUNDS - BYTES - RU * u128::from(BASE + SETUP));
        assert_eq!(x.balance(&s, OWNER), 0);
        assert_eq!(x.locked(&s), locked);
        assert_eq!(Cursor::read(&s, &x.d, &x.id()).unwrap().bytes(), cursor);
    }
}

/// Two ordinary paid pages against the same frozen electorate. The
/// history test attaches these exact pre- and post-states to its branch.
pub(in super::super) fn accepted_payment<T>(
    champion: B32,
    opens: u64,
    first: u64,
    inspect: impl FnOnce(&Cx<'_>, &Domain, Expected, [State; 5]) -> Result<T, Fail>,
) -> Result<T, Fail> {
    let (mut state, mut x) = ordinary_case();
    let width = u64::from(x.params.slot_ms);
    assert_eq!(opens % width, 0);
    x.base = opens / width;
    (x.p, x.rate) = ordinary::price::tests::quote(&x.params.rules, OWNER, x.upper, x.base + 7, x.base + 20, RU);
    x.d.plan = x.p.commitment();
    x.d.binding.champion = champion;
    x.d.binding.opens = opens;
    x.d.binding.closes = opens + 7 * width;
    x.d.binding.expires = opens + 21 * width;
    let before = state.fork();
    x.open(&mut state);
    let opened = state.fork();
    x.vote(&mut state);
    let frozen = state.fork();
    let start = checkpoint(&state, &x.d, &CUT)?.expected;
    let step = page(&x, &mut state, &frozen, OWNER, first, start)?;
    assert!(!step.finished);
    let halfway = state.fork();
    let done = page(&x, &mut state, &frozen, PAYER, first + 1, step.expected)?;
    assert!(done.finished);
    assert_eq!(done.expected, checkpoint(&state, &x.d, &CUT)?.expected);
    assert_eq!(x.locked(&state), 0);
    assert_eq!(x.total(&state), 2 * FUNDS);
    let block = Block { height: 109, time_ms: opens + (first + 2) * width };
    x.execute(&mut state.fork(), PAYER, block, false, 1_000_000, |_, cx| {
        inspect(cx, &x.d, done.expected, [before, opened, frozen, halfway, state])
    })
}
