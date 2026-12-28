use super::*;
use chain_block::frame::Invalid;
use chain_tx::{
    codes,
    r19_assets::{REVOKE, SET, TRANSFER},
    shared::{class, Policy, PolicyMember, PolicyNode, MEMBER_WALLET},
};

fn successor() -> Wallet {
    Wallet::from_seed(b"synthetic successor")
}

fn fixture() -> Chain {
    let mut c = chain();
    let member = PolicyMember { kind: MEMBER_WALLET, id: provider().key_id() };
    let rule = || vec![PolicyNode::new(1, vec![], vec![0])];
    let policy = Policy::from_rules(vec![member], vec![(class::MONEY, rule()), (class::POLICY, rule())]);
    let mut next = policy.clone();
    next.members[0].id = successor().key_id();
    let pending = Some(typed::PendingPolicy {
        kind: typed::PendingPolicy::RECOVERY,
        policy: next,
        applies_at_ms: T0 + 73 * SLOT_MS,
    });
    typed::put(&mut c.state, &keys::account_policy(&SPENDER), &typed::AccountPolicy { policy, pending, seq: 0 })
        .unwrap();
    numbers::assign(&mut c.state, numbers::kind::PRINCIPAL, &ZERO32, &SPENDER, 1).unwrap();
    c
}

fn grant(currency: B32) -> Vec<Value> {
    vec![
        Value::b32(&currency),
        Value::b32(&SPENDER),
        Value::Uint(ONE),
        Value::List(vec![Value::Uint(TRANSFER.into())]),
        Value::Uint((T0 + 128 * SLOT_MS).into()),
    ]
}

fn current(code: u16, fields: Vec<Value>, slot: u64, nonce: u64) -> Vec<u8> {
    let (wallet, principal) = if code == TRANSFER { (provider(), SPENDER) } else { (writer(), WRITER) };
    current_as(&wallet, principal, code, fields, slot, nonce)
}

fn current_as(wallet: &Wallet, principal: B32, code: u16, fields: Vec<Value>, slot: u64, nonce: u64) -> Vec<u8> {
    let raw = sign(wallet.clone(), principal, code, fields, nonce);
    let mut tx = SignedTx::decode_admitted(&raw, &logs_clock(Rules::rule19_devnet(NID))).unwrap();
    tx.header.rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    tx.header.not_before = T0 + slot * SLOT_MS;
    tx.header.expires_at = tx.header.not_before + 60_000;
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![wallet.entry(&id)];
    tx.encode().unwrap()
}

fn check_pair(c: &mut Chain, peer: &mut Chain, slot: u64, txs: Vec<Vec<u8>>, expected: &[u16]) {
    let block = c.build(slot, Body { txs, ..Default::default() });
    let result = c.apply(&block);
    assert_eq!(result.results, peer.apply(&block).results);
    assert_eq!(c.state.roots(), peer.state.roots());
    assert_eq!(result.results.iter().map(|r| r.code).collect::<Vec<_>>(), expected);
}

#[test]
fn switched_allowance_has_no_spending_power() {
    let (mut c, mut peer) = (fixture(), fixture());
    let (old, new) = (asset_fake6529(), asset_6529());
    let key = |asset: &B32| [&[9u8, 3][..], &WRITER, &SPENDER, asset].concat();
    let draw = |asset: &B32| vec![Value::b32(&WRITER), Value::b32(asset), Value::Uint(ONE)];
    let grant19 = sign(writer(), WRITER, SET, grant(old), 0);
    check_pair(&mut c, &mut peer, 4, vec![pay(0x1006, 2 * ONE, 0), grant19], &[0, 0]);
    check_pair(&mut c, &mut peer, 8, vec![], &[]);
    assert!(c.state.get(&key(&old)).unwrap().is_some());
    assert!(c.state.get(&key(&new)).unwrap().is_none());
    for slot in 9..=68 {
        if !switch::under_way(&c.state).unwrap() {
            break;
        }
        check_pair(&mut c, &mut peer, slot, vec![], &[]);
    }
    assert!(!switch::under_way(&c.state).unwrap());
    let retired = typed::get::<Asset, _>(&c.state, &keys::asset(&old)).unwrap();
    assert_eq!(retired.issued, retired.burned);
    for (tx, field) in [(current(TRANSFER, draw(&old), 69, 0), 2), (current(SET, grant(old), 69, 1), 1)] {
        let b = c.draft(69, Body { txs: vec![tx], ..Default::default() });
        assert_eq!(
            invalid_of(c.run_draft(&b)),
            Invalid::Tx { item: 0, reject: codes::Reject::field(codes::FIELD_RULE, field, 0) }
        );
    }
    assert_eq!(c.state.roots(), peer.state.roots());
    assert!(c.state.get(&key(&old)).unwrap().is_some());
    assert_eq!(money::balance(&c.state, H::Principal, &WRITER, &new).unwrap(), 0);
    assert_eq!(money::balance(&c.state, H::Principal, &SPENDER, &new).unwrap(), 0);

    // Start a separate funded fixture from the matching post-switch states.
    // No grant or retired balance provides any funds for the next checks.
    for replica in [&mut c, &mut peer] {
        let k = keys::asset(&new);
        let mut asset = typed::get::<Asset, _>(&replica.state, &k).unwrap();
        asset.issued += 300 * ONE;
        typed::put(&mut replica.state, &k, &asset).unwrap();
        money::credit(&mut replica.state, H::Principal, &WRITER, &new, 100 * ONE).unwrap();
        for wallet in [provider(), successor()] {
            money::credit(&mut replica.state, H::Address, &wallet.key_id(), &new, 100 * ONE).unwrap();
        }
    }
    let ungranted = current(TRANSFER, draw(&new), 69, 0);
    check_pair(&mut c, &mut peer, 69, vec![ungranted], &[codes::NOT_FOUND]);
    assert_eq!(money::balance(&c.state, H::Principal, &SPENDER, &new).unwrap(), 0);
    let fresh = current(SET, grant(new), 70, 1);
    check_pair(&mut c, &mut peer, 70, vec![fresh], &[0]);
    let active = c.state.get(&key(&new)).unwrap().unwrap();
    let revoke = current(REVOKE, vec![Value::b32(&old), Value::b32(&SPENDER)], 71, 2);
    check_pair(&mut c, &mut peer, 71, vec![revoke], &[0]);
    assert!(c.state.get(&key(&old)).unwrap().is_none());
    assert_eq!(c.state.get(&key(&new)).unwrap(), Some(active));
    let draw20 = current(TRANSFER, draw(&new), 72, 1);
    check_pair(&mut c, &mut peer, 72, vec![draw20], &[0]);
    assert_eq!(money::balance(&c.state, H::Principal, &SPENDER, &new).unwrap(), ONE);
    // At the recovery boundary only the successor can use the shared balance.
    // A valid signer cannot make the retired currency transferable again.
    let send = |wallet: &Wallet, asset: &B32| {
        current_as(
            wallet,
            SPENDER,
            0x0901,
            vec![
                Value::b32(asset),
                Value::Uint(ONE / 10),
                Value::Uint(chain_tx::ops::RECIPIENT_ADDRESS.into()),
                Value::b32(&writer().key_id()),
                Value::b32(&ZERO32),
            ],
            73,
            2,
        )
    };
    for (tx, reject) in [
        (send(&provider(), &new), codes::Reject::signatures(codes::KEY_NOT_BOUND, 1)),
        (send(&successor(), &old), codes::Reject::field(codes::FIELD_RULE, 1, 0)),
    ] {
        let b = c.draft(73, Body { txs: vec![tx], ..Default::default() });
        assert_eq!(invalid_of(c.run_draft(&b)), Invalid::Tx { item: 0, reject });
        assert_eq!(c.state.roots(), peer.state.roots());
    }
    let recipient = |c: &Chain| money::balance(&c.state, H::Address, &writer().key_id(), &new).unwrap();
    let before = recipient(&c);
    check_pair(&mut c, &mut peer, 73, vec![send(&successor(), &new)], &[0]);
    assert_eq!(recipient(&c), before + ONE / 10);
    assert_eq!(typed::get::<Asset, _>(&c.state, &keys::asset(&old)).unwrap(), retired);
}
