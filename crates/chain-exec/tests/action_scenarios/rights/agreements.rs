//! Signed offers and approvals on the first chain's registered clock.
//! Change the limits between requests. The original records remain binding.
use super::*;
use chain_exec::handlers::market;
use chain_tx::{
    codes::Reject,
    schedule::{Entry, Schedule},
};

const HOUR: u64 = 3_600_000;

fn limits(x: &mut Run, entries: &[[u64; 5]]) -> Schedule {
    let prior = crate::authority::first_chain_calendar();
    let mut rows = prior.entries().to_vec();
    for (day, values) in entries.iter().enumerate() {
        let ms = (T / DAY + day as u64) * DAY;
        let slot = prior.slot_at_ms(ms).unwrap();
        let params = chain_tx::params::KEYS_NFT_AGREEMENTS
            .into_iter()
            .zip(values)
            .map(|(key, v)| (key, v.to_be_bytes().to_vec()))
            .collect();
        rows.push(Entry::new(20, params, slot, ms));
    }
    let clock = Schedule::new(rows, ids::NETWORK_ID_CHAIN_1);
    assert_eq!(clock.check(), Vec::<String>::new());
    x.p.epochs = chain_exec::EpochClock::of(&clock).unwrap();
    x.p.rules = clock.rules_at(clock.slot_at_ms(x.now).unwrap()).unwrap().clone();
    assert!(x.p.rules.nft_agreement_settings());
    clock
}

fn next_entry(x: &mut Run, clock: &Schedule) {
    let entry = clock.entries().last().unwrap();
    let slot = entry.activation_slot;
    assert_eq!(clock.rules_at(slot - 1), Some(&x.p.rules));
    assert!(entry.activation_time_ms > x.now);
    x.now = entry.activation_time_ms;
    x.p.rules = clock.rules_at(slot).unwrap().clone();
    assert!(x.p.rules.nft_agreement_settings());
    assert_eq!(x.p.epochs.slot_at(x.now), Some(slot));
}

fn bind(x: &Run) -> B32 {
    let work: Work = typed::get(&x.s, &keys::work(&W)).unwrap();
    market::unit_bind(&market::work_bind(&W, &work), 1, 1, &x.unit(W, 1))
}

fn offer(x: &Run, version: u8, term: u64, life: u64, window: u64) -> Value {
    let S(mut terms) = x.terms(bind(x)) else { unreachable!() };
    terms[7] = N(term.into());
    terms[8] = N((x.now + life).into());
    terms[9] = N(window.into());
    if version == 2 {
        terms.extend([z(), N(0)]);
    }
    S(terms)
}

fn word(row: &[u8], at: usize) -> u64 {
    u64::from_be_bytes(row[at..at + 8].try_into().unwrap())
}

#[test]
fn both_offer_forms_charge_the_first_out_of_range_term() {
    let mut x = crate::machine::calendar::first_chain_at_t();
    x.units(W, 1, 1, true);
    limits(&mut x, &[[2 * HOUR, 3 * HOUR, HOUR, 2 * HOUR, DAY]]);
    for version in [1, 2] {
        for (term, life, window, field) in [
            (HOUR - 1, 1, HOUR, 8),
            (2 * HOUR + 1, 0, 0, 8),
            (HOUR, 0, HOUR, 9),
            (HOUR, 3 * HOUR + 1, 0, 9),
            (HOUR, 1, HOUR - 1, 10),
            (HOUR, 1, 2 * HOUR + 1, 10),
        ] {
            let body = offer(&x, version, term, life, window);
            x.request(1, person(1), (0x1452, version.into()), body, 0x3499);
            assert_eq!(x.last_detail, Reject::field(0x3499, field, 0).detail);
            assert_eq!(x.unit(W, 1).flags, 0);
        }
        for (term, life, window) in [(HOUR, 1, HOUR), (2 * HOUR, 3 * HOUR, 2 * HOUR)] {
            let body = offer(&x, version, term, life, window);
            let tx = x.request(1, person(1), (0x1452, version.into()), body, 0);
            let id = ids::object_id(&tx, 0, 0x1740);
            x.pay(1, 0x1455, S(vec![b(id), N(1)]));
            assert_eq!(x.unit(W, 1).flags, 0);
        }
    }
}

#[test]
fn a_longer_offer_limit_cannot_extend_the_borrowers_deadline() {
    let mut x = crate::machine::calendar::first_chain_at_t();
    x.units(W, 1, 1, true);
    let clock = limits(&mut x, &[[DAY; 5], [3 * DAY; 5]]);
    let tx = x.pay(1, 0x1452, offer(&x, 1, DAY, DAY, DAY));
    let id = ids::object_id(&tx, 0, 0x1740);
    let k = keys::KeyBuilder::new(0x1753).b32(&id).build();
    let original = x.s.get(&k).unwrap().unwrap();
    next_entry(&mut x, &clock);
    x.now = T + DAY;
    let fund = S(vec![b(id), N(1), N(1000), N(0), N(0), b(bind(&x)), N(100)]);
    let cash = x.cash(2);
    x.attempt(2, 0x1453, fund, 0x3497);
    assert_eq!(x.cash(2), cash);
    assert_eq!(x.s.get(&k).unwrap(), Some(original));
    x.pay(1, 0x1455, S(vec![b(id), N(1)]));
    let next = x.pay(1, 0x1452, offer(&x, 1, 3 * DAY, 3 * DAY, 3 * DAY));
    assert_ne!(next, tx);
}

#[test]
fn tighter_limits_leave_funding_call_and_refinance_on_the_signed_clock() {
    let mut x = crate::machine::calendar::first_chain_at_t();
    x.units(W, 1, 1, true);
    let term = 366 * DAY;
    let life = 31 * DAY;
    let window = 40 * DAY;
    let clock = limits(&mut x, &[[term, life, DAY, window, DAY], [HOUR, HOUR, HOUR, HOUR, DAY]]);
    let body = offer(&x, 1, term, life, window);
    let id = ids::object_id(&x.pay(1, 0x1452, body.clone()), 0, 0x1740);
    let k = keys::KeyBuilder::new(0x1753).b32(&id).build();
    let loan = |x: &Run| x.s.get(&k).unwrap().unwrap();
    let original = loan(&x);
    assert_eq!(&original[..4], [0x17, 0x53, 0, 1]);
    assert_eq!((word(&original, 85), word(&original, 93), word(&original, 109)), (term, T + life, window));
    next_entry(&mut x, &clock);
    x.attempt(1, 0x1452, body, 0x3499);
    assert_eq!(loan(&x), original);
    let lend = |x: &Run, mode, amount, round| S(vec![b(id), N(mode), N(amount), N(0), N(round), b(bind(x)), N(110)]);
    x.now = T + life - 1;
    x.pay(2, 0x1453, lend(&x, 1, 1000, 0));
    let due = x.now + term;
    assert_eq!(word(&loan(&x), 101), due);
    let call = S(vec![b(id), N(3), N(0), N(0)]);
    x.now = due - 1;
    x.attempt(2, 0x1454, call.clone(), 0x3497);
    x.now += 1;
    x.pay(2, 0x1454, call);
    assert_eq!(word(&loan(&x), 127), due + window);
    x.now += 2 * DAY;
    x.pay(3, 0x1453, lend(&x, 2, 1100, 1));
    assert_eq!(word(&loan(&x), 101), x.now + term);
    assert_eq!(word(&loan(&x), 109), window);
}

fn creators(x: &mut Run, power: u8) {
    x.open(Work {
        creators: vec![person(1), person(2)],
        controller: person(1),
        class_count: 1,
        birth_currency: x.cur(),
        ..Default::default()
    });
    let power = Power { power, holder: no::holder::CREATOR, rule: no::rule::PRIMARY, ..Default::default() };
    typed::put(&mut x.s, &keys::covenant(&W), &Covenant { delay_days: 2, powers: vec![power] }).unwrap();
}

#[test]
fn neither_shortening_nor_lengthening_consent_changes_an_existing_deadline() {
    for (initial, later) in [(3 * DAY, DAY), (DAY, 3 * DAY)] {
        let mut x = crate::machine::calendar::first_chain_at_t();
        x.units(W, 1, 1, true);
        creators(&mut x, no::power::ROYALTY);
        let clock = limits(&mut x, &[[DAY, DAY, DAY, DAY, initial], [DAY, DAY, DAY, DAY, later]]);
        let proposal =
            S(vec![b(W), N(1), N(1), S(vec![N(no::resale_base::PRICE.into()), N(500), N(0), N(0), N(0), N(0)])]);
        let open = |x: &mut Run| ids::object_id(&x.pay(1, 0x1456, proposal.clone()), 0, 0x1754);
        let key = |id: &B32| keys::KeyBuilder::new(0x1754).b32(id).build();
        let id = open(&mut x);
        let pending = x.s.get(&key(&id)).unwrap().unwrap();
        assert_eq!(&pending[..4], [0x17, 0x54, 0, 1]);
        assert_eq!((word(&pending, 70), word(&pending, 78)), (T, T + initial));
        next_entry(&mut x, &clock);
        x.now = T + initial - 1;
        x.attempt(1, 0x1456, proposal.clone(), 0x349c);
        assert_eq!(x.s.get(&key(&id)).unwrap(), Some(pending.clone()));
        let sign = S(vec![b(id), N(1), N(2), b(approval_digest(500))]);
        if initial > later {
            x.pay(2, 0x1457, sign);
            let c: NftClass = typed::get(&x.s, &keys::nft_class(&W, 1)).unwrap();
            assert_eq!((c.next_resale.rate_bps, c.next_resale_ms), (500, x.now + 2 * DAY));
        } else {
            x.now += 1;
            x.attempt(2, 0x1457, sign, 0x100e);
            assert_eq!(x.s.get(&key(&id)).unwrap(), Some(pending));
            let replacement = open(&mut x);
            assert!(x.s.get(&key(&id)).unwrap().is_none());
            assert_eq!(word(&x.s.get(&key(&replacement)).unwrap().unwrap(), 78), x.now + later);
        }
    }
}

fn bound(x: &mut Run, binding: u8) {
    x.units(W, 1, 1, true);
    creators(x, no::power::BIND_RELEASE);
    let k = keys::nft_class(&W, 1);
    let mut class: NftClass = typed::get(&x.s, &k).unwrap();
    class.binding = binding;
    class.supply_rule = no::supply::FIXED;
    class.role = no::role::EDITION;
    class.variation = no::variation::IDENTICAL;
    class.sale_handler = no::sale::NONE;
    class.gift_rule = no::gift::FREE;
    class.cap = 10;
    typed::put(&mut x.s, &k, &class).unwrap();
}

#[test]
fn only_the_registered_first_form_distinguishes_the_two_binding_refusals() {
    use chain_tx::beyond::classes::{CAPPED, GATED};
    for binding in [no::binding::IDENTITY, CAPPED, GATED] {
        for mut x in [Run::new(), crate::machine::calendar::first_chain_at_t()] {
            bound(&mut x, binding);
            let registered = x.p.network_id == ids::NETWORK_ID_CHAIN_1;
            assert_eq!(x.p.rules.nft_agreement_settings(), registered);
            let code = if registered && binding != no::binding::IDENTITY { 0x349f } else { 0x348d };
            let unit = x.unit(W, 1);
            x.attempt(1, 0x1452, offer(&x, 1, DAY, DAY, DAY), code);
            assert_eq!(x.last_detail, Reject::field(code, 2, 0).detail);
            assert_eq!(x.unit(W, 1), unit);
        }
    }
}

#[test]
fn an_identity_release_must_take_effect_before_a_new_offer() {
    let mut x = crate::machine::calendar::first_chain_at_t();
    bound(&mut x, no::binding::IDENTITY);
    x.pay(1, 0x1446, S(vec![b(W), N(1), N(255), N(1), N(0)]));
    x.now += 2 * DAY - 1;
    x.attempt(1, 0x1452, offer(&x, 1, DAY, DAY, DAY), 0x348d);
    x.now += 1;
    let tx = x.pay(1, 0x1452, offer(&x, 1, DAY, DAY, DAY));
    let id = ids::object_id(&tx, 0, 0x1740);
    let class: NftClass = typed::get(&x.s, &keys::nft_class(&W, 1)).unwrap();
    assert_eq!(class.binding, no::binding::IDENTITY);
    assert_eq!(x.unit(W, 1).lock_ref, id);
    x.pay(2, 0x1453, S(vec![b(id), N(1), N(1000), N(0), N(0), b(bind(&x)), N(100)]));
    x.pay(1, 0x1454, S(vec![b(id), N(2), N(1100), N(0)]));
    assert_eq!(x.unit(W, 1).flags, 0);
    assert_eq!(x.unit(W, 1).holder, addr(1));
}
