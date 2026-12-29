//! Shared signers follow the same account policy for a change and a cancellation.
use super::*;
use chain_tx::{devnet, envelope, network, proposal_actions, wallet_rules::WalletOp, Rules};

fn balance(x: &Run, account: &B32) -> u128 {
    money::balance(&x.s, HolderKind::Principal, account, &x.cur()).unwrap()
}

pub(crate) fn pair(x: &mut Run, funded: bool) -> B32 {
    let mut members = vec![member(3), member(4)];
    members.sort_by_key(|m| m.id);
    let policy = Policy::from_rules(members, vec![(class::MONEY, both()), (class::POLICY, both())]);
    let tx = x.own(5, &Op::SharedCreate(policy), 0);
    let id = ids::object_id(&tx, 0, ids::kind::PRINCIPAL);
    let amount = if funded { 60 * 10u128.pow(18) } else { 0 };
    if funded {
        let transfer = Op::BalanceTransfer(ops::BalanceTransfer {
            asset_id: x.cur(),
            amount,
            recipient_kind: ops::RECIPIENT_PRINCIPAL,
            recipient: id,
            memo: ZERO32,
        });
        x.own(5, &transfer, 0);
    }
    assert_eq!(balance(x, &id), amount);
    id
}

pub(crate) fn protected_member(x: &mut Run) -> B32 {
    let tx = x.own(5, &Op::SharedCreate(single(3)), 0);
    two_keys(x, false);
    ids::object_id(&tx, 0, ids::kind::PRINCIPAL)
}

pub(crate) fn no_holder(x: &mut Run, account: B32, code: u16, body: Value) {
    let before = x.s.roots();
    let mut t = x.signed_request(3, account, (code, 1), body);
    let entry = wallet(4).entry(&t.tx_id().unwrap());
    t.signatures.push(SigEntry { role: chain_tx::header::ROLE_COSIGNER, ..entry });
    let a = envelope::admit(&t.encode().unwrap(), &x.p.rules).unwrap();
    assert!(!a.shared_account_allowed_in(&x.p.rules));
    let refused = Reject::header(codes::KEY_NOT_BOUND, 2);
    x.submit_signed(3, t, Expected::Uncharged(refused), None, refused);
    assert_eq!(x.s.roots(), before);
}

// The trial preserves the existing shared MONEY threshold and fee payer selection.
// No fee allowance for the single member who cannot satisfy that threshold.
pub(crate) fn check(x: &mut Run, account: B32, code: u16, body: Value, result: u16) {
    check_spend(x, account, code, body, result, 0);
}

pub(crate) fn check_spend(x: &mut Run, account: B32, code: u16, body: Value, result: u16, spend: u128) {
    let before = (balance(x, &account), x.cash(3), x.cash(4));
    let paid = x.person_paid[3];
    let spent = fees::spent_today(&x.s, &account, x.now).unwrap();
    let n = nonce::expected(&x.s, &account, &ZERO32, 0).unwrap();
    x.uncharged(3, account, (code, 1), body.clone(), Reject::signatures(codes::SIGNER_THRESHOLD, 0));
    x.uncharged(5, account, (code, 1), body.clone(), Reject::signatures(codes::KEY_NOT_BOUND, 1));
    let mut t = x.signed_request(3, account, (code, 1), body);
    let entry = wallet(4).entry(&t.tx_id().unwrap());
    t.signatures.push(SigEntry { role: chain_tx::header::ROLE_COSIGNER, ..entry });
    let bytes = t.encode().unwrap();
    let a = envelope::admit(&bytes, &x.p.rules).unwrap();
    assert!(!a.shared_account_allowed());
    assert!(a.shared_account_allowed_in(&x.p.rules));
    assert_eq!(chain_tx::cosign::p_class(&a, false), class::MONEY);
    let mut prefix = x.p.rules.clone();
    prefix.action_prefix = true;
    assert!(!a.shared_account_allowed_in(&prefix));
    let calendar = actions::calendar(&Rules::v1(actions::NET));
    for entry in calendar.entries() {
        let r = calendar.rules_at(entry.activation_slot).unwrap();
        if !actions::active(r) {
            assert!(!a.shared_account_allowed_in(r));
            assert!(envelope::admit(&bytes, r).is_err());
        }
    }
    x.submit_signed(3, t, Some(result), None, Reject::header(codes::NONCE, 7));
    assert_eq!(nonce::expected(&x.s, &account, &ZERO32, 0).unwrap(), n + 1);
    let fee = x.person_paid[3] - paid;
    assert!(fee > 0);
    let expect = if before.0 == 0 { (0, before.1 - fee) } else { (before.0 - spend - fee, before.1) };
    assert_eq!((balance(x, &account), x.cash(3)), expect);
    assert_eq!(x.cash(4), before.2);
    assert_eq!(fees::spent_today(&x.s, &account, x.now).unwrap(), spent);
}

#[test]
fn direct_mode_is_required_even_for_a_member_wallet() {
    use chain_tx::testing::SessionKey;
    let mut x = Run::new();
    let account = pair(&mut x, true);
    let body = S(vec![b([8; 32]), N(1), N(1)]);
    let before = x.s.roots();
    let mut t = x.signed_request(3, account, (0x1809, 1), body.clone());
    t.header.fee_mode = 1;
    t.header.sponsor_ref = [9; 32];
    t.signatures[0] = wallet(3).entry(&t.tx_id().unwrap());
    let refused = Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11);
    x.submit_signed(3, t, Expected::Uncharged(refused), None, refused);
    let mut t = x.signed_request(3, account, (0x1809, 1), body);
    let session = SessionKey::from_seed(b"settle-only");
    t.header.key_type = 2;
    t.header.auth_ref = [8; 32];
    t.header.key_id = session.key_id();
    t.signatures[0] = session.entry(&t.tx_id().unwrap());
    let refused = Reject::header(codes::WALLET_ONLY_OP, 3);
    x.submit_signed(3, t, Expected::Uncharged(refused), None, refused);
    assert_eq!(x.s.roots(), before);
}

#[test]
fn the_three_families_use_protected_wallets_and_no_proposals() {
    let x = Run::new();
    let ops: Vec<u16> = (0x1801..=0x1809).chain(0x1840..=0x184b).chain(0x1880..=0x188e).collect();
    assert_eq!(ops, chain_tx::beyond::DIRECT);
    for code in ops {
        let row = devnet::row(code).unwrap();
        assert_eq!(row.wallet_class(), Some(WalletOp::Money));
        assert_eq!(row.policy_class(), (!matches!(code, 0x1809 | 0x1889 | 0x188c)).then_some(class::MONEY));
        assert!(!network::listed(&x.p.rules, (code, 1)));
        assert_eq!(proposal_actions::pair_name((code, 1)), None);
    }
}
