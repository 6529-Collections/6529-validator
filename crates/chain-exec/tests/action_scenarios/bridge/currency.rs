//! The switch has no release entry. A local candidate schedule keeps
//! the two exits for earlier exports and refuses new bridge business.
use super::*;
use chain_exec::{numbers, switch as deletion, typed::Asset};
use chain_tx::{rules::FIRST_CHAIN_SWITCH_RULE_VERSION as SWITCH, work::bridge as charge};

fn switch(prior: &Schedule, mut extra: Vec<(u16, Vec<u8>)>) -> Schedule {
    // Raise to rule 21 on the synthetic listing day, keeping the same
    // time to mint or burn an outstanding export across the switch.
    let mut rows = prior.entries()[..20].to_vec();
    let day = (rows[19].activation_time_ms / DAY) as u32 + 1;
    let old_clock = Schedule::new(rows.clone(), NETWORK_ID_CHAIN_1);
    let mut row = chain_tx::schedule::rule_entry(&old_clock, 21, Some(day)).unwrap();
    if let Some(listing) = prior.entries().get(20) {
        assert_eq!(row.activation_slot, listing.activation_slot);
        row.params.extend_from_slice(&listing.params);
        row.params.sort_unstable_by_key(|p| p.0);
        row.params_hash = params::params_hash(&row.params);
    }
    rows.push(row);
    let clock = Schedule::new(rows.clone(), NETWORK_ID_CHAIN_1);
    assert_eq!(clock.check(), Vec::<String>::new());
    let base = clock.rules_at(u64::MAX).unwrap();
    let last = rows.last().unwrap();
    let slot = last.activation_slot + DAY / u64::from(base.slot_ms);
    let time = last.activation_time_ms + DAY;
    let mut next = base.clone();
    next.currency_asset = ids::asset_6529();
    next.min_tx_rule_version = SWITCH;
    next.issuance_start_day = (time / DAY) as u32;
    let old = base.params();
    extra.extend(next.params().into_iter().filter(|p| !old.contains(p)));
    extra.sort_unstable_by_key(|p| p.0);
    rows.push(Entry::new(SWITCH, extra, slot, time));
    Schedule::new(rows, NETWORK_ID_CHAIN_1)
}

#[path = "posted.rs"]
mod posted;

fn retire(x: &mut Run, during: impl FnOnce(&mut Run)) {
    let original = x.cur();
    let s = switch(&calendar(true), vec![]);
    assert_eq!(s.check(), Vec::<String>::new());
    let last = s.entries().last().unwrap();
    let r = s.rules_at(last.activation_slot).unwrap();
    assert_eq!(r.currency_asset, ids::asset_6529());
    assert_ne!(original, r.currency_asset);
    assert!(op::registered_mirrors(r));
    assert!(!r.nft_bridge_settings());
    assert!(!actions::active(r));
    for &code in actions::DIRECT.iter().chain(chain_tx::beyond::DIRECT) {
        assert_eq!(r.accepts_op(code, 1), matches!(code, op::RETURN | op::RECLAIM), "{code:04x}");
    }

    // The ordinary synthetic opening gives each of the four participants
    // an address and a principal balance. Account for them in the native
    // retirement walk, including the fees already moved to the pool.
    let old = Asset {
        kind: chain_econ::switch::ASSET_KIND_NATIVE,
        decimals: chain_econ::switch::ASSET_DECIMALS,
        cap: chain_econ::SUPPLY_CAP,
        issued: 8 * BAL,
        symbol: "$fake6529".into(),
        ..Default::default()
    };
    typed::put(&mut x.s, &keys::asset(&original), &old).unwrap();
    for i in 1..=4 {
        numbers::assign(&mut x.s, numbers::kind::ADDRESS, &ZERO32, &addr(i), 0).unwrap();
        numbers::assign(&mut x.s, numbers::kind::PRINCIPAL, &ZERO32, &person(i), 0).unwrap();
    }
    let prev = s.rules_at(last.activation_slot - 1).unwrap();
    assert_eq!(prev.version, 21);
    assert_eq!(prev.nft_bridges, x.p.rules.nft_bridges);
    let height = x.height;
    let step = replay(&mut x.s, |s| {
        let mut o = Overlay::new(s);
        let result = deletion::step(&mut o, prev, r, r.issuance_start_day, height).unwrap();
        (result, o.into_diff())
    });
    assert_eq!(step.cursor.retired, original);
    assert!(step.burned > 0);
    x.p = Params::lone(r.clone());
    x.now = last.activation_time_ms;
    during(x);
    for _ in 0..100 {
        if !deletion::under_way(&x.s).unwrap() {
            break;
        }
        replay(&mut x.s, |s| {
            let mut o = Overlay::new(s);
            let result = deletion::deletion_in(&mut o, r.system_work_ru(), &x.p).unwrap().unwrap();
            (result, o.into_diff())
        });
    }
    assert!(!deletion::under_way(&x.s).unwrap());
    let retired = typed::get::<Asset, _>(&x.s, &keys::asset(&original)).unwrap();
    assert_eq!(retired.burned, old.issued);
    assert_eq!(typed::get::<Asset, _>(&x.s, &keys::asset(&r.currency_asset)).unwrap().issued, 0);
}

fn cross_currency(x: &mut Run) {
    retire(x, |_| {});
    let r = &x.p.rules;

    // Supply only the test funds used to pay fees in the new currency.
    // The switch itself creates the asset with no funds outstanding.
    let k = keys::asset(&r.currency_asset);
    let mut new = typed::get::<Asset, _>(&x.s, &k).unwrap();
    for i in [2, 3] {
        money::credit(&mut x.s, HolderKind::Principal, &person(i), &r.currency_asset, BAL).unwrap();
        new.issued += BAL;
    }
    typed::put(&mut x.s, &k, &new).unwrap();
    x.paid.fill(0);
    x.person_paid.fill(0);
}

#[test]
fn a_new_mint_and_burn_complete_the_prior_registration() {
    let (mut x, work, e) = leave(0, 3);
    let original = x.cur();
    cross_currency(&mut x);
    let seconds = x.now / 1000;
    assert!(seconds < e.expires_at);
    let mint = mint_log(&x, &e);
    let receipt = next_head(&mut x, seconds, &[mint]).unwrap();
    assert_eq!(receipt.handled, [(REGISTER, "executed")]);
    assert!(!records::exists(&x.s, &keys::outbox_entry(0)).unwrap());
    let id = market::class_id(&work, 1);
    let burn = burn_log(&x, &e, id, 3, 1);
    x.now += 1000;
    let receipt = next_head(&mut x, seconds + 1, &[burn]).unwrap();
    assert_eq!(receipt.handled, [(POOLED, "NFT burn")]);
    let price = x.p.rules.prices();
    assert_eq!(
        receipt.work,
        charge::ITEM + charge::EVENT + charge::NFT_BURNED + charge::completion(price.read(), price.commit(), 0, 0)
    );
    let key = [&[1][..], &id, &[1], &person(2), &addr(3)].concat();
    let a = record(&x, 0x1764, &key).unwrap();
    assert_eq!((word(&a, 4), word(&a, 12)), (3, x.now));
    let bridge = record(&x, 0x1760, &[1]).unwrap();
    assert_eq!(&bridge[4..36], &original);
    assert_eq!(word(&bridge, 146), 0);

    let form = arrival(work, 0, 3, person(2));
    bound(&mut x, 2, op::RETURN, form.clone());
    let S(mut other) = form.clone() else { unreachable!() };
    other[0] = N(2);
    x.request(2, person(2), (op::RETURN, 1), S(other), 0x1002);
    assert_eq!(record(&x, 0x1764, &key).unwrap(), a);
    let wrong = S(vec![N(1), b(work), N(1), N(0), N(3), b(addr(3))]);
    for (code, body) in [(op::OPEN, S(vec![N(1)])), (op::EXPORT, wrong)] {
        let request = x.signed_request(2, person(2), (code, 1), body.clone());
        assert!(request.action_registry(&x.p.rules).is_none());
        x.uncharged(2, person(2), (code, 1), body, chain_tx::codes::Reject::new(chain_tx::codes::UNKNOWN_OP));
    }
    let request = x.signed_request(2, person(2), (op::RETURN, 1), form.clone());
    assert!(request.action_registry(&x.p.rules).is_some());
    prices::priced(&mut x, 2, op::RETURN, form.clone(), 0, 19_500);
    assert_eq!(x.holding(work, 2).quantity, 3);
    assert!(record(&x, 0x1764, &key).is_none());
    assert_eq!(x.principal_cash(2), BAL);
    x.request(2, person(2), (op::RETURN, 1), form, 0x1002);
}

#[test]
fn the_old_lots_and_the_burners_wait_survive_a_currency_change() {
    let (mut x, work, e) = lot_carry::buy_and_export();
    let mint = mint_log(&x, &e);
    next_head(&mut x, e.not_before + 2, &[mint]).unwrap();
    let id = market::class_id(&work, 1);
    let burn = burn_log(&x, &e, id, 4, 1);
    let at = x.now + 5_000;
    x.now = at;
    next_head(&mut x, e.not_before + 3, &[burn]).unwrap();
    let key = [&[1][..], &id, &[1], &person(2), &addr(3)].concat();
    let pending = record(&x, 0x1764, &key).unwrap();
    assert_eq!((word(&pending, 4), word(&pending, 12)), (4, at));

    cross_currency(&mut x);
    assert_eq!(record(&x, 0x1764, &key).unwrap(), pending);
    let S(mut form) = arrival(work, 0, 2, person(2)) else { unreachable!() };
    form[9] = N(126);
    x.request(2, person(2), (op::RETURN, 1), S(form.clone()), 0x34b5);
    form[9] = N(125);
    x.request(2, person(2), (op::RETURN, 1), S(form.clone()), 0);
    let held = x.holding(work, 2);
    assert_eq!((held.quantity, held.avg_basis), (2, 125));
    let lots = held.lots.iter().map(|lot| (lot.quantity, lot.high)).collect::<Vec<_>>();
    assert_eq!(lots, [(1, 200), (1, 100)]);
    assert_eq!(word(&record(&x, 0x1764, &key).unwrap(), 4), 2);
    let remaining = lot_carry::count(&x, work).unwrap();
    assert_eq!((word(&remaining, 4), word(&remaining, 12)), (0, 2));
    assert_eq!(&remaining[20..], lot_carry::list(&[(2, 100)]));
    assert!(at + WAIT > x.now);
    x.now = at + WAIT - 1;
    x.request(3, person(3), (op::RETURN, 1), S(form.clone()), 0x1004);
    x.now += 1;
    x.request(3, person(3), (op::RETURN, 1), S(form), 0);
    let held = x.holding(work, 3);
    assert_eq!((held.quantity, held.avg_basis), (2, 125));
    assert_eq!(held.lots.len(), 1);
    // Only the original sender or its heir may take those highs (W-X).
    // The burner receives the same average basis and a lot with no high.
    assert_eq!((held.lots[0].quantity, held.lots[0].high), (2, 0));
    assert_eq!(lot_carry::count(&x, work).unwrap(), remaining);
    assert!(record(&x, 0x1764, &key).is_none());
}

#[test]
fn expired_copies_of_an_earlier_work_can_still_be_reclaimed() {
    let (mut x, work, e) = leave(1, 1);
    cross_currency(&mut x);
    let form = S(vec![N(1), N(1)]);
    let request = x.signed_request(2, person(2), (op::RECLAIM, 1), form.clone());
    assert!(request.action_registry(&x.p.rules).is_some());
    bound(&mut x, 2, op::RECLAIM, form.clone());
    x.request(2, person(2), (op::RECLAIM, 1), S(vec![N(2), N(1)]), 0x1002);
    x.request(3, person(3), (op::RECLAIM, 1), form.clone(), 0x1004);
    x.now = 1000 * e.expires_at;
    x.request(2, person(2), (op::RECLAIM, 1), form.clone(), 0x34b4);
    next_head(&mut x, e.expires_at, &[]);
    prices::priced(&mut x, 2, op::RECLAIM, form.clone(), 0, 38_400);
    assert_eq!(x.holding(work, 2).quantity, 1);
    assert_eq!(x.principal_cash(2), BAL);
    assert!(record(&x, 0x1762, &[1, 0, 0, 0, 0, 0, 0, 0, 1]).is_none());
    x.request(2, person(2), (op::RECLAIM, 1), form, 0x1002);
}

#[test]
fn only_the_matching_registered_profile_admits_these_two_exit_types() {
    let s = switch(&calendar(true), vec![]);
    assert_eq!(s.check(), Vec::<String>::new());
    let r = s.rules_at(u64::MAX).unwrap();
    for code in [op::RETURN, op::RECLAIM] {
        assert!(r.accepts_op(code, 1));
        assert!(!r.accepts_op(code, 2));
        let mut foreign = r.clone();
        foreign.network_id = ZERO32;
        let mut currency = r.clone();
        currency.currency_asset = ids::asset_fake6529();
        let mut floor = r.clone();
        floor.min_tx_rule_version = 20;
        let mut mirror = r.clone();
        mirror.eth_line_params[usize::from(POOLED - 1)].role = EthLineRole::CONSUMPTION_REGISTER;
        for wrong in [foreign, currency, floor, mirror] {
            assert!(!op::prior_mirror_exit(code, &wrong));
            assert!(!wrong.accepts_op(code, 1));
        }
    }
}

#[test]
fn a_switch_cannot_choose_a_new_bridge_or_mirror() {
    let empty = calendar(false);
    let registered = calendar(true);
    let r = registered.rules_at(u64::MAX).unwrap();
    let pair = (params::NFT_BRIDGE_BASE + 1, r.nft_bridges[0].unwrap().encode().to_vec());
    let mut lines = Vec::new();
    for number in [INDIVIDUAL, POOLED] {
        lines.push((params::ETH_LINE_BASE + number, r.eth_line_params[usize::from(number - 1)].encode().to_vec()));
    }
    let unlisted = switch(&empty, vec![]);
    assert_eq!(unlisted.check(), Vec::<String>::new());
    for code in [op::OPEN, op::EXPORT, op::RETURN, op::RECLAIM] {
        assert!(!unlisted.rules_at(u64::MAX).unwrap().accepts_op(code, 1));
    }
    let new_lines = switch(&empty, lines.clone()).check();
    assert!(new_lines.iter().any(|e| e.contains("cannot add an NFT mirror")), "{new_lines:?}");
    lines.push(pair);
    let bad = switch(&empty, lines).check();
    assert!(bad.iter().any(|e| e.contains("cannot add an NFT bridge")), "{bad:?}");
    let lost = switch(&registered, vec![(params::NFT_BRIDGE_BASE + 1, vec![0; 5])]).check();
    assert!(lost.iter().any(|e| e.contains("keeps its lines")), "{lost:?}");
}
