//! The switch is a projection on a copy. A paid action on the ordinary
//! test clock establishes that an unchanged account can actually pay.
use super::*;
use chain_tx::codes::Reject;

fn burn_all(x: &mut Run, count: u64, amount: u128) {
    let cur = x.cur();
    typed::put(
        &mut x.s,
        &keys::asset(&cur),
        &Asset {
            kind: 1,
            decimals: 18,
            cap: chain_econ::SUPPLY_CAP,
            issued: 20 * BAL,
            symbol: "$fake6529".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let before = supply(&x.s, &cur);
    begin(&mut x.s, (x.now / DAY) as u32);
    apply(x, 0, u64::MAX, 10, count, amount);
    assert_eq!(supply(&x.s, &cur).burned - before.burned, amount);
}

fn guarded<T: std::fmt::Debug + PartialEq>(
    x: &Run,
    call: impl FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<T, Fail>,
) {
    let (out, changes) = probe(x, 6, true, call);
    assert_eq!(out, Err(Fail::field(0x3882, 2)));
    assert!(changes.is_empty());
}

#[test]
fn exit_and_court_debits_stop_at_the_asset_check() {
    let mut x = Run::new();
    let cur = x.cur();
    let w = declaration(&mut x);
    x.pay(1, 0x1884, terms(w, cur));
    let S(mut v) = vault(w, cur, 2, 2 | 16 | 64) else { unreachable!() };
    v[16] = N(1000);
    v[17] = N(5000);
    v[19] = N(2);
    v[20] = N(10 * COIN);
    x.pay(1, 0x1880, S(v));
    edition(&mut x, w, 1);
    x.pay(6, 0x1885, buy(w, cur, 2, 4 * COIN));
    x.pay(2, 0x1886, ok(w));
    x.pay(7, 0x1889, settle(w, 2));
    x.pay(6, 0x188a, claim(w, 6, 2, 0));
    x.pay(4, 0x1881, amount(w, 2, cur, 10 * COIN));
    let exit = |i| S(vec![b(w), N(1), N(1), N(1), L(vec![]), L(vec![S(vec![N(i), N(0)])])]);
    let mut active = Run::new();
    active.s = x.s.fork();
    active.height = x.height;
    active.now = x.now;
    active.pay(6, 0x1883, exit(2));
    assert_eq!(custody(&active, w, 2), 5 * COIN);
    assert_eq!(active.holding(w, 6).quantity, 1);
    let free = |s: &mut dyn StateWrite, cx: &Cx<'_>| fund::account_free(s, cx, &w, 2, 1);
    let pay = |s: &mut dyn StateWrite, cx: &Cx<'_>| fund::account_court_pay(s, cx, &w, 2, &person(4), COIN);
    let revoke = |s: &mut dyn StateWrite, cx: &Cx<'_>| fund::refund_pay(s, cx, &w, 2, 1, 0, &addr(6), 1, 1, COIN);
    assert_eq!(probe(&x, 6, false, free).0, Ok(10 * COIN));
    assert_eq!(probe(&x, 6, false, pay).0, Ok(()));
    assert_eq!(probe(&x, 6, false, revoke).0, Ok(COIN));
    let check = |x: &Run| {
        refused(x, 6, 0x1883, exit(1), Reject::field(0x3881, 6, 1).into());
        refused(x, 6, 0x1883, exit(2), Reject::field(0x3882, 6, 1).into());
        guarded(x, free);
        guarded(x, pay);
        guarded(x, revoke);
    };
    check(&x);
    burn_all(&mut x, 2, 10 * COIN);
    check(&x);
    assert_eq!(custody(&x, w, 2), 0);
    assert_eq!(x.holding(w, 6).quantity, 2);
}

#[test]
fn retired_court_can_release_a_pause_but_cannot_pause_or_pay() {
    use chain_exec::handlers::beyond::court;
    let mut x = crate::court::opened();
    let cur = x.cur();
    let S(mut v) = vault(W, cur, 1, 16 | 64) else { unreachable!() };
    v[16] = N(30_000);
    v[17] = N(90_000);
    v[19] = N(2);
    v[20] = N(10 * COIN);
    x.pay(1, 0x1880, S(v));
    x.pay(1, 0x1881, amount(W, 1, cur, 5 * COIN));
    let reason = || b([74; 32]);
    let pay = || S(vec![b(W), reason(), N(1), N(1), b(person(4)), N(COIN), empty()]);
    let pause = || S(vec![b(W), reason(), N(7000), N(1), L(vec![N(1)]), empty()]);
    let release = S(vec![b(W), reason(), L(vec![]), N(1), N(1), L(vec![N(1)]), empty()]);
    x.pay(2, 0x1847, pay());
    x.pay(2, 0x1846, pause());
    x.now += 70;
    let check = |x: &Run| {
        for (code, body) in [(0x1847, pay()), (0x1846, pause())] {
            let (result, changes) = probe(x, 2, true, |s, cx| court::run(s, cx, code, &body));
            assert_eq!(result, Err(Fail::field(0x3411, 1)));
            assert!(changes.is_empty());
        }
        assert_eq!(x.principal_cash(4), BAL + COIN);
    };
    check(&x);
    assert!(court::issue_paused(&x.s, &W, x.now).unwrap());
    burn_all(&mut x, 1, 4 * COIN);
    check(&x);
    let (released, changes) = probe(&x, 2, true, |s, cx| court::run(s, cx, 0x1843, &release));
    assert_eq!(released, Ok(()));
    assert!(changes.contains_key(&keys::KeyBuilder::new(0x1b40).b32(&W).u8(1).build()));
    assert!(changes.keys().all(|k| !k.starts_with(&keys::family::BALANCE.to_be_bytes())));
    x.s.apply(&changes).unwrap();
    assert!(!court::issue_paused(&x.s, &W, x.now).unwrap());
    assert_eq!(custody(&x, W, 1), 0);
    check(&x);
}

#[test]
fn covered_unit_refunds_check_the_asset_before_starting_a_refund_or_burning() {
    let (mut x, w, deadline, price) = crate::public_mint::covered();
    x.now = deadline;
    let revoke = |s: &mut dyn StateWrite, cx: &Cx<'_>| fund::refund_pay(s, cx, &w, 0, 1, 1, &addr(2), 1, 0, 0);
    assert_eq!(probe(&x, 2, false, revoke).0, Ok(price));
    let check = |x: &Run| {
        refused(
            x,
            2,
            0x188a,
            S(vec![b(w), N(1), N(1), N(1), N(0), L(vec![N(1)]), z(), N(price)]),
            Fail::field(0x3882, 2),
        );
        guarded(x, revoke);
        assert_eq!(x.holding(w, 2).quantity, 2);
    };
    check(&x);
    burn_all(&mut x, 1, 2 * price);
    check(&x);
}

#[test]
fn bad_live_custody_and_impossible_counters_still_stop_execution() {
    let (mut x, _, esc) = fixture();
    let cur = x.cur();
    let escrow = holder(&esc, 1);
    let check = |x: &Run, switched| {
        for (code, body) in [(0x1889, settle(esc, 3)), (0x188a, claim(esc, 6, 0, 6 * COIN))] {
            let (out, changes) = probe(x, 6, switched, |s, cx| fund::run(s, cx, code, &body));
            assert_eq!(out, Err(ExecError::Invariant("NFT account custody mismatch").into()));
            assert!(changes.is_empty());
        }
    };
    money::debit(&mut x.s, HolderKind::Escrow, &escrow, &cur, 1).unwrap();
    check(&x, false);
    x.s.delete(&keys::balance(HolderKind::Escrow, &escrow, &cur)).unwrap();
    check(&x, false);
    let key = keys::KeyBuilder::new(0x1b40).b32(&esc).u8(1).build();
    let row = x.s.get(&key).unwrap().unwrap();
    assert_eq!(&row[6..38], &cur);
    // Even on the projected clock the current asset must match custody.
    // The same holder has seven live coins, but these counters record six.
    let mut live = row.clone();
    live[6..38].copy_from_slice(&ids::asset_6529());
    x.s.set(&key, live).unwrap();
    check(&x, true);
    // Validate the retained gross counters even after deletion.
    for offset in [96, 112] {
        let mut bad = row.clone();
        bad[offset..offset + 16].copy_from_slice(&(6 * COIN + 1).to_be_bytes());
        x.s.set(&key, bad).unwrap();
        check(&x, true);
    }
}
