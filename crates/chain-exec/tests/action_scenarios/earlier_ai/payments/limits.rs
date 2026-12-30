//! Each provider has its own lifetime total under the deposit's ticket key.
use super::*;

const OTHER: u8 = 5;
const CAP: u128 = COIN;

fn register(x: &mut Run, provider: u8) {
    let contact = vec![[&[0xbd, 0x03][..], &[provider; 32], &[0, 0, 3, 0x11, 0xb1]].concat()];
    let op = Op::ProviderRegister(ao::ProviderRegister {
        offers: ao::offer::INFERENCE,
        classes: ao::class::FLOAT,
        contact,
        ..Default::default()
    });
    address(x, provider, &op, 0);
}

fn deposit(version: u32, providers: &[u8], amount: u128, reserve: u128) -> (Run, B32, SessionKey) {
    let mut x = Run::with_rules(10, opening::mandate_rules(version));
    assert_eq!(x.p.network_id, ids::NETWORK_ID_CHAIN_1);
    assert_eq!(actions::active(&x.p.rules), version == 20);
    for &p in providers {
        register(&mut x, p);
    }
    index(&mut x);
    let key = SessionKey::from_seed(b"provider ticket limits");
    let mut scope: Vec<_> = providers.iter().copied().map(addr).collect();
    scope.sort_unstable();
    let terms = vec![
        z(),
        b(x.cur()),
        N(amount),
        N(reserve),
        L(vec![capped_key(&key, CAP)]),
        L(scope.into_iter().map(b).collect()),
    ];
    let tx = payment(&mut x, BUYER, 0x1018, terms, 0);
    let id = ids::object_id(&tx, 0, if version == 19 { 0x120b } else { 0x1219 });
    check(&x, id, amount, reserve);
    (x, id, key)
}

fn check(x: &Run, id: B32, amount: u128, reserve: u128) {
    assert_eq!(funds(x, HolderKind::PayerDeposit, id), amount);
    assert_eq!(funds(x, HolderKind::TicketReserve, id), reserve);
    tracked(x, amount + reserve);
}

fn submit(x: &mut Run, who: u8, t: &Ticket, code: u16) {
    let charged = x.paid[who as usize];
    payment(x, who, 0x101b, redeem(t), code);
    assert!(x.paid[who as usize] > charged);
    if code != 0 {
        assert_eq!(x.last_detail, codes::Reject::field(code, 1, 1).detail);
    }
}

#[test]
fn all_eight_providers_can_reach_their_own_limit() {
    let providers = [1, 2, SELLER, OTHER, 6, 7, 8, 9];
    let (mut x, id, key) = deposit(20, &providers, 9 * CAP, COIN);
    let ticket = |p, face| ticket_for(id, &key, ids::NETWORK_ID_CHAIN_1, 1, p, face);
    register(&mut x, 10);
    submit(&mut x, 10, &ticket(10, 1), codes::OUT_OF_SCOPE);
    assert_eq!(x.cash(10), BAL);
    for (i, p) in providers.into_iter().enumerate() {
        submit(&mut x, p, &ticket(p, CAP), 0);
        submit(&mut x, p, &ticket(p, 1), codes::LIMIT);
        assert_eq!(x.cash(p), BAL + CAP);
        check(&x, id, (8 - i as u128) * CAP, COIN);
    }
    payment(&mut x, BUYER, 0x1019, vec![b(id)], 0);
    x.now += 7 * DAY;
    payment(&mut x, BUYER, 0x101a, vec![b(id)], 0);
    check(&x, id, 0, 0);
    assert_eq!(x.cash(BUYER), BAL - 8 * CAP);
}

#[test]
fn payments_survive_the_rule_change_a_new_day_and_more_funding() {
    let (mut x, id, key) = deposit(19, &[SELLER, OTHER], 3 * CAP, COIN);
    let ticket = |p, face| ticket_for(id, &key, ids::NETWORK_ID_CHAIN_1, 1, p, face);
    let first = ticket(SELLER, CAP - 1);
    let one = ticket(SELLER, 1);
    let excess = ticket(SELLER, 2);
    submit(&mut x, SELLER, &first, 0);
    submit(&mut x, SELLER, &excess, codes::LIMIT);
    submit(&mut x, OTHER, &ticket(OTHER, CAP), 0);
    check(&x, id, CAP + 1, COIN);
    let deposit = keys::deposit_escrow(&x.cur(), &id);
    let prior = x.s.get(&deposit).unwrap().unwrap();
    x.p = Params::lone(opening::mandate_rules(20));
    x.now += DAY;
    assert!(actions::active(&x.p.rules));
    submit(&mut x, SELLER, &excess, codes::LIMIT);
    assert_eq!(x.s.get(&deposit).unwrap().unwrap(), prior);
    let more = vec![b(id), b(x.cur()), N(COIN), N(0), L(vec![]), L(vec![])];
    payment(&mut x, BUYER, 0x1018, more, 0);
    assert_eq!(x.s.get(&deposit).unwrap().unwrap(), prior);
    submit(&mut x, SELLER, &excess, codes::LIMIT);
    submit(&mut x, OTHER, &ticket(OTHER, 1), codes::LIMIT);

    // Either ticket fits on its own. Together they exceed the limit by one.
    let another = ticket_for(id, &key, ids::NETWORK_ID_CHAIN_1, 129, SELLER, 1);
    let batch = vec![L(vec![ticket_item(&one), ticket_item(&another)])];
    payment(&mut x, SELLER, 0x101b, batch, codes::LIMIT);
    assert_eq!(x.last_detail, codes::Reject::field(codes::LIMIT, 1, 2).detail);
    assert_eq!(x.s.get(&deposit).unwrap().unwrap(), prior);
    for t in [&one, &another] {
        assert!(x.s.get(&keys::redeemed_ticket(&x.cur(), &t.digest(&x.p.network_id))).unwrap().is_none());
    }
    check(&x, id, CAP + COIN + 1, COIN);
    submit(&mut x, SELLER, &one, 0);
    submit(&mut x, SELLER, &another, codes::LIMIT);
    assert_eq!((x.cash(SELLER), x.cash(OTHER)), (BAL + CAP, BAL + CAP));
    check(&x, id, CAP + COIN, COIN);
}

#[test]
fn a_new_authorization_starts_new_totals_but_cannot_pay_a_used_ticket() {
    let (mut x, id, key) = deposit(20, &[SELLER, OTHER], 4 * CAP, COIN);
    let ticket = |p, nonce| ticket_for(id, &key, ids::NETWORK_ID_CHAIN_1, nonce, p, CAP);
    let first = ticket(SELLER, 1);
    let second = ticket(OTHER, 1);
    submit(&mut x, SELLER, &first, 0);
    payment(&mut x, BUYER, 0x1016, vec![N(2), b(id), L(vec![]), L(vec![N(0)])], 0);
    let authorize = || vec![N(2), b(id), L(vec![capped_key(&key, CAP)]), L(vec![])];
    x.now += DAY - 1;
    payment(&mut x, BUYER, 0x1016, authorize(), 0x3017);
    submit(&mut x, SELLER, &ticket(SELLER, 129), codes::LIMIT);
    submit(&mut x, OTHER, &second, 0);
    x.now += 1;
    submit(&mut x, OTHER, &ticket(OTHER, 129), 0x3025);
    check(&x, id, 2 * CAP, COIN);

    payment(&mut x, BUYER, 0x1016, authorize(), 0);
    submit(&mut x, SELLER, &first, codes::TICKET_USED);
    submit(&mut x, OTHER, &second, codes::TICKET_USED);
    check(&x, id, 2 * CAP, COIN);
    for p in [SELLER, OTHER] {
        submit(&mut x, p, &ticket(p, 257), 0);
        submit(&mut x, p, &ticket(p, 385), codes::LIMIT);
        assert_eq!(x.cash(p), BAL + 2 * CAP);
    }
    check(&x, id, 0, COIN);
}

#[test]
fn only_actual_payment_counts_but_the_entire_face_must_fit() {
    let quarter = CAP / 4;
    let (mut x, id, key) = deposit(20, &[SELLER, OTHER], quarter, 2 * quarter + 1);
    let ticket = |p, face| ticket_for(id, &key, ids::NETWORK_ID_CHAIN_1, 1, p, face);
    let mut partial = ticket(SELLER, CAP);
    partial.minimum = 2 * quarter + 1;
    submit(&mut x, SELLER, &partial, codes::INSUFFICIENT_BALANCE);
    check(&x, id, quarter, 2 * quarter + 1);
    let digest = partial.digest(&x.p.network_id);
    let replay = keys::redeemed_ticket(&x.cur(), &digest);
    assert!(x.s.get(&replay).unwrap().is_none());
    partial.minimum -= 1;
    submit(&mut x, SELLER, &partial, 0);
    assert_eq!(x.cash(SELLER), BAL + 2 * quarter);
    assert!(x.s.get(&replay).unwrap().unwrap().ends_with(&(2 * quarter).to_be_bytes()));
    check(&x, id, 0, quarter + 1);

    let mut excess = ticket(SELLER, 2 * quarter + 1);
    excess.minimum = 0;
    submit(&mut x, SELLER, &excess, codes::LIMIT);
    let mut exact = ticket(SELLER, 2 * quarter);
    exact.minimum = 0;
    submit(&mut x, SELLER, &exact, 0);
    submit(&mut x, SELLER, &exact, codes::TICKET_USED);
    assert_eq!(x.cash(SELLER), BAL + 2 * quarter);
    check(&x, id, 0, quarter + 1);
    x.now += DAY - 1;
    submit(&mut x, OTHER, &ticket(OTHER, quarter), 0);
    assert_eq!(x.cash(OTHER), BAL + quarter);
    check(&x, id, 0, 1);
    x.now += 1;
    submit(&mut x, OTHER, &ticket(OTHER, 1), 0x3056);
    let settle =
        |x: &mut Run, at| x.system(at, |s, env| chain_exec::halt_clock::deadlines(s, env, 50_000_000).unwrap());
    let ran = settle(&mut x, T + DAY + HOUR);
    assert_eq!((ran.ran.len(), ran.work), (1, 80_000));
    assert!(x.s.get(&keys::deposit_escrow(&x.cur(), &id)).unwrap().is_none());
    check(&x, id, 0, 0);
    assert_eq!(x.cash(BUYER), BAL - 3 * quarter);
    assert!(settle(&mut x, T + 2 * DAY).ran.is_empty());
    assert_eq!(x.cash(BUYER), BAL - 3 * quarter);
}
