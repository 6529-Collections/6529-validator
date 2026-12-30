use super::*;
use chain_tx::{
    codes::{self, Reject},
    devnet, envelope, network, proposal_actions,
    shared::class,
    testing::SessionKey,
    wallet_rules::WalletOp,
    Rules,
};

#[test]
fn shared_signers_can_fund_a_refund_but_only_the_subscriber_receives_it() {
    use crate::identity::shared_works::{check, check_spend, no_holder, pair};
    let mut x = Run::new();
    let w = offered(&mut x);
    let id = pair(&mut x, true);
    let n = 4 * COIN;
    let cur = x.cur();
    let purchase = buy(w, cur, 2, n);
    no_holder(&mut x, id, 0x1885, purchase.clone());
    assert_eq!(custody(&x, w, 1), 0);
    x.pay(6, 0x1885, purchase);
    x.pay(5, 0x1888, amount(w, 1, cur, 2 * COIN));
    assert_eq!(custody(&x, w, 1), 2 * COIN);
    x.now = T + 2 * DAY;
    check(&mut x, id, 0x1889, settle(w, 3), 0);
    let refund = |min| claim(w, 6, 0, min);
    check(&mut x, id, 0x188a, refund(0), 0x1004);
    check_spend(&mut x, id, 0x1881, amount(w, 1, cur, 2 * COIN), 0, 2 * COIN);
    check(&mut x, id, 0x188a, refund(n + 1), 0x3884);
    assert_eq!(custody(&x, w, 1), n);
    assert_eq!(x.principal_cash(6), BAL - n);
    check(&mut x, id, 0x188a, refund(n), 0);
    assert_eq!(custody(&x, w, 1), 0);
    assert_eq!(x.principal_cash(6), BAL);
    check(&mut x, id, 0x188a, refund(n), 0x1002);
}

#[test]
fn shared_signers_cannot_exit_or_refund_a_members_units() {
    use crate::identity::shared_works::{check, no_holder, pair};
    let mut x = Run::new();
    let w = offered(&mut x);
    let id = pair(&mut x, true);
    let cur = x.cur();
    x.pay(3, 0x1885, buy(w, cur, 2, 4 * COIN));
    x.pay(2, 0x1886, ok(w));
    x.pay(7, 0x1889, settle(w, 2));
    check(&mut x, id, 0x188a, claim(w, 3, 2, 0), 0);
    assert_eq!(x.holding(w, 3).quantity, 2);
    x.pay(4, 0x1881, amount(w, 2, cur, 4 * COIN));
    let exit = S(vec![b(w), N(1), N(2), N(1), L(vec![]), L(vec![S(vec![N(2), N(COIN)])])]);
    let units = S(vec![b(w), N(1), N(1), N(1), N(1), L(vec![]), z(), N(0)]);
    no_holder(&mut x, id, 0x188a, units);
    no_holder(&mut x, id, 0x1883, exit.clone());
    assert_eq!((x.holding(w, 3).quantity, custody(&x, w, 2)), (2, 4 * COIN));
    x.pay(3, 0x1883, exit);
    assert_eq!((x.holding(w, 3).quantity, custody(&x, w, 2)), (1, 3 * COIN));
}

#[test]
fn a_shared_accounts_only_member_still_needs_its_two_keys() {
    use crate::identity::shared_works::{check, protected_member};
    let (mut x, w) = directed_release(true);
    pay_to_eight(&mut x, w);
    let id = protected_member(&mut x);
    check(&mut x, id, 0x1889, settle(w, 2), 0);
    check(&mut x, id, 0x188c, S(vec![b(w), N(2), N(1), N(1)]), 0);
    assert_eq!((custody(&x, w, 2), x.principal_cash(8)), (0, BAL + 4 * COIN));
}

#[test]
fn shared_signers_pay_from_the_account_or_fall_back_to_the_first_wallet() {
    use crate::identity::shared_works::{check, pair};
    for funded in [true, false] {
        let (mut x, w) = directed_release(true);
        pay_to_eight(&mut x, w);
        let id = pair(&mut x, funded);
        check(&mut x, id, 0x1889, settle(w, 2), 0);
        assert_eq!((custody(&x, w, 1), custody(&x, w, 2)), (0, 4 * COIN));
        check(&mut x, id, 0x188c, S(vec![b(w), N(2), N(1), N(1)]), 0);
        assert_eq!((custody(&x, w, 2), x.principal_cash(8)), (0, BAL + 4 * COIN));
        check(&mut x, id, 0x188a, claim(w, 6, 2, 0), 0);
        assert_eq!((x.holding(w, 6).quantity, x.holding(w, 3).quantity), (2, 0));
        assert_eq!(x.holding(w, 4).quantity, 0);
    }
}

#[test]
fn fixed_payments_need_one_wallet_but_giving_up_a_stake_needs_both() {
    let (mut x, w) = directed_release(true);
    pay_to_eight(&mut x, w);
    crate::identity::two_wallets(&mut x);
    let threshold = Reject::signatures(codes::SIGNER_THRESHOLD, 0);
    let run = S(vec![b(w), N(2), N(1), N(1)]);
    let units = S(vec![b(w), N(1), N(1), N(1), N(1), L(vec![]), z(), N(0)]);
    let before = x.person_paid[1];
    x.uncharged(1, person(1), (0x188a, 1), units, threshold);
    let spent = fees::spent_today(&x.s, &person(1), x.now).unwrap();
    x.uncharged(1, person(1), (0x188a, 1), claim(w, 1, 1, 0), threshold);
    x.attempt(1, 0x1889, settle(w, 3), 0x388e);
    x.pay(1, 0x1889, settle(w, 2));
    assert_eq!((custody(&x, w, 1), custody(&x, w, 2)), (0, 4 * COIN));
    x.attempt(1, 0x188c, S(vec![b(w), N(2), N(2), N(1)]), codes::STALE_VERSION);
    assert_eq!(custody(&x, w, 2), 4 * COIN);
    x.pay(1, 0x188c, run);
    assert_eq!((custody(&x, w, 2), x.principal_cash(8)), (0, BAL + 4 * COIN));
    assert!(x.person_paid[1] > before);
    assert_eq!(fees::spent_today(&x.s, &person(1), x.now).unwrap() - spent, x.person_paid[1] - before);
    assert_eq!(x.principal_cash(1), BAL);
    assert_eq!(x.cash(1), BAL);
    x.uncharged(1, person(1), (0x188a, 1), claim(w, 1, 0, 0), threshold);
}

#[test]
fn fixed_payments_keep_the_wallets_own_money_rule() {
    wallet_check(false);
    wallet_check(true);
}

fn wallet_check(delayed: bool) {
    let (mut x, w) = directed_release(true);
    pay_to_eight(&mut x, w);
    crate::identity::two_keys(&mut x, delayed);
    let threshold = Reject::signatures(codes::SIGNER_THRESHOLD, 0);
    let before = x.s.roots();
    x.uncharged(3, person(3), (0x1889, 1), settle(w, 2), threshold);
    x.uncharged(3, person(3), (0x188c, 1), S(vec![b(w), N(2), N(1), N(1)]), threshold);
    assert_eq!(x.s.roots(), before);
    for (op, body) in [(0x1889, settle(w, 2)), (0x188c, S(vec![b(w), N(2), N(1), N(1)]))] {
        let mut t = x.signed_request(3, person(3), (op, 1), body);
        let entry = wallet(4).entry(&t.tx_id().unwrap());
        t.signatures.push(chain_tx::header::SigEntry { role: chain_tx::header::ROLE_COSIGNER, ..entry });
        if delayed {
            // No count for these operations in the delayed payment table.
            let refused = Reject::new(codes::NOT_A_PAYMENT);
            x.submit_signed(3, t, Expected::Uncharged(refused), None, refused);
        } else {
            x.submit_signed(3, t, Some(0), None, Reject::header(codes::NONCE, 7));
        }
    }
    if delayed {
        assert_eq!(x.s.roots(), before);
        return;
    }
    assert_eq!((custody(&x, w, 2), x.principal_cash(8)), (0, BAL + 4 * COIN));
}

#[test]
fn fixed_payments_require_a_bound_wallet_and_direct_fees_on_the_new_clock() {
    let mut x = Run::new();
    let calendar = actions::calendar(&Rules::v1(actions::NET));
    for op in 0x1880..=0x188e {
        let row = devnet::row(op).unwrap();
        assert_eq!(row.wallet_class(), Some(WalletOp::Money));
        assert_eq!(row.policy_class(), (!matches!(op, 0x1889 | 0x188c)).then_some(class::MONEY));
        assert!(!network::listed(&x.p.rules, (op, 1)));
        assert_eq!(proposal_actions::pair_name((op, 1)), None);
    }
    let session = SessionKey::from_seed(b"escrow-only");
    for (op, body) in [(0x1889, settle(W, 2)), (0x188c, S(vec![b(W), N(2), N(1), N(1)]))] {
        let pair = (op, 1);
        let original = x.signed_request(3, person(3), pair, body.clone());
        let bytes = original.encode().unwrap();
        let a = envelope::admit(&bytes, &x.p.rules).unwrap();
        assert_eq!((a.policy_class(), a.policy_class_in(true)), (None, None));
        assert_eq!(envelope::wallet_class(&a.op, x.now, &x.cur()), Some(class::MONEY));
        for entry in calendar.entries() {
            let r = calendar.rules_at(entry.activation_slot).unwrap();
            if !actions::active(r) {
                assert!(!r.accepts_op(op, 1));
                assert!(envelope::admit(&bytes, r).is_err());
            }
        }
        x.uncharged(3, ZERO32, pair, body.clone(), Reject::header(codes::PRE_IDENTITY_OP, 2));
        x.uncharged(3, person(4), pair, body, Reject::signatures(codes::KEY_NOT_BOUND, 1));
        let mut t = original.clone();
        t.header.key_type = 2;
        t.header.auth_ref = [8; 32];
        t.header.key_id = session.key_id();
        t.signatures[0] = session.entry(&t.tx_id().unwrap());
        let refused = Reject::header(codes::WALLET_ONLY_OP, 3);
        x.submit_signed(3, t, Expected::Uncharged(refused), None, refused);
        let mut t = original;
        t.header.fee_mode = 1;
        t.header.sponsor_ref = [9; 32];
        t.signatures[0] = wallet(3).entry(&t.tx_id().unwrap());
        let refused = Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11);
        x.submit_signed(3, t, Expected::Uncharged(refused), None, refused);
    }
}
