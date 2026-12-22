//! The prices are derived from the ordinary rule table. The tests below
//! create no approvals, service rights, signatures or dispatch records.
use super::*;
use chain_tx::{ids, versions};

const OWNER: B32 = [77; 32];
const B2: u128 = 1_600_000_000_000;

fn rules() -> Rules {
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for n in 1..=19 {
        r.version = n;
        r.define(versions::definition(n).unwrap());
        if let Some(params) = versions::entry_params(n) {
            r.apply_params(&params).unwrap();
        }
    }
    r
}

pub(in super::super::super) fn quote(
    rules: &Rules,
    owner: B32,
    bound: u64,
    close: u64,
    cutoff: u64,
    per_ru: u128,
) -> (Plan, Tariff) {
    build(rules, owner, bound, close, cutoff, per_ru).unwrap()
}

pub(in super::super::super) fn enrollment(r: &Rules) -> u64 {
    opening(r).unwrap()
}

#[test]
fn ordinary_w1_lookup_includes_alias_wallet_group_and_clause_extrema() {
    let rules = rules();
    let (p, r) = quote(&rules, OWNER, 1, 12, 14, B2);
    assert_eq!(r.lookup_limit, 98 * 3_700 + 16 * 1_000);
    assert_eq!(r.page, (7 + 2 + 18 + 2 + 2) * 3_700 + 3 * 6_900);
    assert_eq!(r.finish, 2 * (3_700 + 6_900));
    assert_eq!(r.pair, 3 * 3_700);
    assert_eq!(r.empty, 3_700);
    assert_eq!(r.fixed(&p.portion(1, 0).unwrap()).unwrap() + r.lookup_limit, 546_300);
    assert_eq!(r.fixed(&p.portion(0, 0).unwrap()).unwrap(), 160_300);
    assert_eq!(terms(&p).unwrap(), B2 * 546_300);
    assert_eq!(enrollment(&rules), 27 * 3_700 + 9 * 6_900);
}

#[test]
fn whole_count_quote_is_the_maximum_of_all_possible_frozen_portions() {
    let rules = rules();
    for bound in [1, 2, 13, 14, 15, 63, 64, 65, 255, 511] {
        let (p, r) = quote(&rules, OWNER, bound, 12, 14, B2);
        let lock = terms(&p).unwrap();
        let mut highest = 0;
        for frozen in 0..=bound {
            let mut n = 0;
            let mut total = 0;
            let mut index = 0;
            while let Some(page) = p.portion(frozen, index) {
                assert_eq!((page.index, page.first), (index, n + 1));
                assert!(page.length <= p.pairs);
                let worst = r.fixed(&page).unwrap() + page.length * r.lookup_limit;
                assert_eq!(page.ceiling, B2 * u128::from(worst));
                total += page.ceiling;
                n += page.length;
                index += 1;
                assert_eq!(page.last, n == frozen);
                assert!(index <= bound);
            }
            assert_eq!(n, frozen);
            assert!(total <= lock);
            highest = highest.max(total);
        }
        assert_eq!(highest, lock);
    }
}

#[test]
fn ordinary_price_change_invalidates_the_approved_commitment_in_either_direction() {
    let rules = rules();
    let (approved, _) = quote(&rules, OWNER, 129, 12, 24, B2);
    for price in [B2 - 1, B2 + 1] {
        let (current, _) = quote(&rules, OWNER, 129, 12, 24, price);
        assert_ne!(current.commitment(), approved.commitment());
        assert_ne!(current.allocation, approved.allocation);
        assert_ne!(current.required(), approved.required());
        let mut mixed = current;
        mixed.allocation = approved.allocation;
        assert_eq!(mixed.required(), None);
    }
}

#[test]
fn late_tally_carries_no_execution_entitlement_or_payment_extension() {
    let (p, _) = quote(&rules(), OWNER, 65_536, 12, 14, B2);
    assert_eq!((p.per_slot, p.proof_slots, p.signing_slots), (0, 0, 0));
    assert_eq!((p.session_start, p.close_slot, p.cutoff), (12, 13, 14));
    let last = p.bound.div_ceil(p.pairs) - 1;
    assert!(p.close_slot + last > p.cutoff);
    assert!(p.portion(p.bound, last).unwrap().last);
    assert!(p.portion(p.bound, last + 1).is_none());
    assert!(p.portion(p.bound + 1, 0).is_none());
    assert!(p.portion(p.bound, u64::MAX).is_none());
    let mut old = p;
    old.per_slot = 1;
    assert!(terms(&old).is_err());
    assert_eq!(p.cutoff, 14);
}

#[test]
fn one_useful_page_observes_exact_total_work_boundary_without_a_reserved_lane() {
    let mut rules = rules();
    let outside = 49 * 3_700 + 2 * 6_900 + 32_000 + 151 * u64::from(rules.state_ru_per_byte);
    rules.max_tx_work = 546_300 + outside;
    let (p, _) = quote(&rules, OWNER, 100, 12, 14, B2);
    assert_eq!(p.pairs, 1);
    rules.max_tx_work -= 1;
    assert!(build(&rules, OWNER, 100, 12, 14, B2).is_err());
    rules.max_tx_work += 1 + 389_700;
    assert_eq!(quote(&rules, OWNER, 100, 12, 14, B2).0.pairs, 2);
    rules.max_tx_work -= 1;
    assert_eq!(quote(&rules, OWNER, 100, 12, 14, B2).0.pairs, 1);
}

#[test]
fn malformed_or_unfundable_ordinary_plans_fail_even_with_a_recomputed_tag() {
    let rules = rules();
    let (p, _) = quote(&rules, OWNER, 256, 12, 14, B2);
    for index in 0..13 {
        let mut bad = p;
        match index {
            0 => bad.owner = ZERO32,
            1 => bad.asset = ZERO32,
            2 => bad.bound = 0,
            3 => bad.bound = u64::MAX,
            4 => bad.pairs = 0,
            5 => bad.pairs = 65,
            6 => bad.proof_slots = 1,
            7 => bad.signing_slots = 1,
            8 => bad.close_slot = bad.session_start,
            9 => bad.cutoff = bad.session_start,
            10 => bad.empty = 0,
            11 => bad.finish = u128::MAX,
            _ => bad.per_pair = u128::MAX,
        }
        bad.allocation = bad.ordinary_tag();
        assert!(terms(&bad).is_err());
    }
    assert!(build(&rules, OWNER, 1, u64::MAX, u64::MAX, B2).is_err());
    assert!(build(&rules, OWNER, 1, 12, 14, 0).is_err());
    assert!(build(&rules, OWNER, 1, 12, 14, u128::MAX).is_err());
    assert!(build(&rules, OWNER, u64::MAX, 12, 14, B2).is_err());
    assert!(work(u64::MAX, 1, 2, 1).is_err());
    assert!(work(1, u64::MAX, 1, 2).is_err());
    assert!(work(u64::MAX, 1, 1, 1).is_err());
}

#[test]
fn first_fee_is_only_current_no_tip_ordinary_liquidity() {
    let r = rules();
    let n = r.max_tx_bytes;
    let w = r.max_tx_work;
    let b1 = 160_000_000_000_000;
    let price = liquid_fee(n, w, b1, B2).unwrap();
    assert_eq!(price, n as u128 * b1 + u128::from(w) * B2);
    assert_eq!(liquid_fee(n, w, b1 + 1, B2).unwrap(), price + n as u128);
    assert_eq!(liquid_fee(n, w, b1, B2 + 1).unwrap(), price + u128::from(w));
    assert!(liquid_fee(1, 1, u128::MAX, 1).is_err());
    assert!(liquid_fee(2, 1, u128::MAX, 0).is_err());
    assert!(liquid_fee(1, 2, 0, u128::MAX).is_err());
    assert!(liquid_fee(1, 1, 0, 0).is_err());
}
