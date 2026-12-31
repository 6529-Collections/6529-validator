use super::*;
use chain_exec::policy;
use chain_tx::{
    champion_lifecycle as life,
    hash::keccak256_parts,
    ops::{BalanceTransfer, RECIPIENT_PRINCIPAL},
    shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET},
};

const CAPITAL: u128 = 60 * COIN;

fn shared(x: &mut Run) -> B32 {
    let mut members = [6, 7].map(|i| PolicyMember { kind: MEMBER_WALLET, id: addr(i) });
    members.sort_by_key(|m| m.id);
    let rule = |kind| {
        vec![
            PolicyNode::new(node::MEMBER, vec![], vec![0]),
            PolicyNode::new(node::MEMBER, vec![], vec![1]),
            PolicyNode::new(kind, vec![0, 1], vec![]),
        ]
    };
    let policy =
        Policy::from_rules(members.to_vec(), vec![(class::MONEY, rule(node::ANY)), (class::POLICY, rule(node::ALL))]);
    let create = signed(x, 5, &Op::SharedCreate(policy), 0);
    let id = ids::object_id(&create, 0, ids::kind::PRINCIPAL);
    let transfer = Op::BalanceTransfer(BalanceTransfer {
        asset_id: x.cur(),
        amount: CAPITAL,
        recipient_kind: RECIPIENT_PRINCIPAL,
        recipient: id,
        memo: ZERO32,
    });
    signed(x, 5, &transfer, 0);
    assert_eq!(x.principal_cash(5), BAL - CAPITAL);
    assert_eq!(money::balance(&x.s, HolderKind::Principal, &id, &x.cur()).unwrap(), CAPITAL);
    id
}

// The charter names one SHARED account and a single payee. The decision
// can lower the limits but cannot replace that payee.
fn disclose(x: &mut Run, account: B32) -> B32 {
    let document = keccak256_parts(&[
        b"6529/champion/shared-payment-policy/v1",
        &x.p.network_id,
        &person(1),
        &[2],
        &account,
        &x.cur(),
        &1u16.to_be_bytes(),
        &[0],
        &person(4),
        &COIN.to_be_bytes(),
        &(10 * COIN).to_be_bytes(),
    ]);
    let plan = founder::with_document(x, document);
    x.request(1, person(1), (life::CHARTER, 1), plan.reveal(), 0);
    plan.creation_hash()
}

fn action(x: &Run, account: B32, seq: u32, prior: B32, hire: Option<(B32, B32)>) -> Vec<u8> {
    let policy = policy::in_force(&x.s, &account, x.now).unwrap().unwrap();
    let mut data = vec![1, if hire.is_some() { 1 } else { 2 }];
    data.extend(x.p.network_id);
    data.extend(account);
    data.extend(person(2));
    data.extend(policy.seq.to_be_bytes());
    data.extend(policy::hash(&policy).unwrap());
    data.extend(seq.to_be_bytes());
    data.extend(prior);
    if let Some((charter, payee)) = hire {
        data.extend(1u32.to_be_bytes());
        data.extend(1u32.to_be_bytes());
        data.extend(charter);
        data.extend(x.cur());
        data.extend(payee);
        data.extend((COIN / 2).to_be_bytes());
        data.extend((4 * COIN).to_be_bytes());
        data.extend((COIN / 20).to_be_bytes());
        data.extend((x.now + DAY).to_be_bytes());
    }
    data
}

fn receipt_key(seq: u32) -> Vec<u8> {
    [&[0xe1, 0x7c, 1][..], &person(2), &seq.to_be_bytes()].concat()
}

fn submit(x: &mut Run, account: B32, member: u8, seq: u32, bytes: &[u8], want: u16) -> B32 {
    let pointer = [&[0xe1, 0x7c, 0][..], &person(2)].concat();
    let row = receipt_key(seq);
    let previous = x.s.get(&pointer).unwrap();
    let original = x.s.get(&row).unwrap();
    let tx = x.request(member, account, (life::MANDATE, 2), S(vec![Value::Bytes(bytes.to_vec())]), want);
    if want != 0 {
        assert_eq!(x.s.get(&pointer).unwrap(), previous);
        assert_eq!(x.s.get(&row).unwrap(), original);
        return ZERO32;
    }
    assert!(original.is_none());
    let prefix = &[0xe1, 0x7c, 0, 1][..];
    let data = [prefix, &tx, &tx, &x.now.to_be_bytes(), bytes].concat();
    assert_eq!(x.s.get(&row).unwrap(), Some(data.clone()));
    let hash = keccak256_parts(&[b"6529/champion/shared-mandate/receipt/v1", &data]);
    assert_eq!(x.s.get(&pointer).unwrap(), Some([prefix, &seq.to_be_bytes(), &hash].concat()));
    hash
}

#[test]
fn the_combined_clock_keeps_the_first_chain_mandate_closed() {
    let mut x = Run::new();
    let account = shared(&mut x);
    let charter = disclose(&mut x, account);
    let issue = action(&x, account, 1, ZERO32, Some((charter, person(4))));
    x.uncharged(
        6,
        account,
        (life::MANDATE, 2),
        S(vec![Value::Bytes(issue)]),
        codes::Reject::header(codes::KEY_NOT_BOUND, 2),
    );
    assert_eq!(nonce::expected(&x.s, &account, &ZERO32, 0).unwrap(), 0);
    assert!(x.s.get(&receipt_key(1)).unwrap().is_none());
    assert_eq!(money::balance(&x.s, HolderKind::Principal, &account, &x.cur()).unwrap(), CAPITAL);
}

#[test]
fn members_alternate_on_one_sequence_through_renewal_and_dismissal() {
    // This version of the operation names only the first chain. Use its
    // unmodified definitions with synthetic accounts and a local clock.
    use chain_tx::{rules::FIRST_CHAIN_SWITCH_RULE_VERSION, versions, Rules};
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for v in 1..=FIRST_CHAIN_SWITCH_RULE_VERSION {
        r.version = v;
        r.define(versions::definition(v).unwrap());
        if let Some(values) = versions::entry_params(v) {
            r.apply_params(&values).unwrap();
        }
        if v < 19 {
            assert!(!r.accepts_op(life::MANDATE, 2));
            continue;
        }
        if v == FIRST_CHAIN_SWITCH_RULE_VERSION {
            r.currency_asset = ids::asset_6529();
            r.min_tx_rule_version = v;
        }
        assert!(r.accepts_op(life::MANDATE, 2));
        exercise(Run::with_rules(10, r.clone()));
    }
}

fn exercise(mut x: Run) {
    let account = shared(&mut x);
    let charter = disclose(&mut x, account);
    let terms = Some((charter, person(4)));
    let wrong = action(&x, account, 1, ZERO32, Some((charter, person(8))));
    submit(&mut x, account, 6, 1, &wrong, 0x311d);
    let hire = action(&x, account, 1, ZERO32, terms);
    let first = submit(&mut x, account, 6, 1, &hire, 0);
    let record = x.s.get(&receipt_key(1)).unwrap();
    x.now += 1;
    submit(&mut x, account, 7, 1, &hire, 0x311d);
    let renew = action(&x, account, 2, first, terms);
    let second = submit(&mut x, account, 7, 2, &renew, 0);
    let stale = action(&x, account, 3, first, None);
    submit(&mut x, account, 6, 3, &stale, 0x311d);
    let dismiss = action(&x, account, 3, second, None);
    let third = submit(&mut x, account, 6, 3, &dismiss, 0);
    let repeat = action(&x, account, 4, third, None);
    submit(&mut x, account, 7, 4, &repeat, 0x311d);
    assert_eq!(x.s.get(&receipt_key(1)).unwrap(), record);
    assert_eq!(nonce::expected(&x.s, &account, &ZERO32, 0).unwrap(), 7);
    for member in [6, 7] {
        assert_eq!(nonce::expected(&x.s, &account, &addr(member), 0).unwrap(), 0);
        assert_eq!(money::balance(&x.s, HolderKind::Principal, &person(member), &x.cur()).unwrap(), BAL);
    }
    let remaining = money::balance(&x.s, HolderKind::Principal, &account, &x.cur()).unwrap();
    assert_eq!(remaining + x.person_paid[6] + x.person_paid[7], CAPITAL);
    assert_eq!(x.principal_cash(4), BAL);
    println!("MANDATE|first-chain|{}|{}|7|{}", x.p.version, x.p.rules.joint_version(), CAPITAL - remaining);
}
