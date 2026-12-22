use super::*;
use chain_exec::typed::{AccountPolicy, AssetMeta};
use chain_tx::shared::{class, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};

const OWNER: B32 = [44; 32];

fn ledger() -> Chain {
    let mut c = setup();
    install_ledger(&mut c);
    c
}

fn install_ledger(c: &mut Chain) {
    let s = &mut c.state;
    let member = PolicyMember { kind: MEMBER_WALLET, id: word(46) };
    let rule = || vec![PolicyNode::new(1, vec![], vec![0])];
    let policy = Policy::from_rules(vec![member], vec![(class::MONEY, rule()), (class::POLICY, rule())]);
    typed::put(s, &keys::account_policy(&SPENDER), &AccountPolicy { policy, pending: None, seq: 0 }).unwrap();
    money::credit(s, HolderKind::Principal, &OWNER, &asset_fake6529(), 2 * ONE).unwrap();
    let mut asset = typed::get::<Asset, _>(s, &keys::asset(&MEME)).unwrap();
    asset.controller = [43; 32];
    typed::put(s, &keys::asset(&MEME), &asset).unwrap();
    typed::put(
        s,
        &keys::asset_meta(&MEME),
        &AssetMeta { creator: asset.controller, created_ms: T0, ..Default::default() },
    )
    .unwrap();
}

fn operation_bytes(i: u8, p: B32, code: u16, fields: Vec<Value>, slot: u64, nonce: u64) -> Vec<u8> {
    let op = Op::from_value(code, &Value::Struct(fields)).unwrap();
    signed_at(i, p, op, slot, nonce, 400_000).0
}

#[test]
fn configure_draw_and_revoke() {
    let (mut c, mut peer) = (ledger(), ledger());
    let (first, _) = open(&mut c);
    peer.apply(&first);
    let currency = asset_fake6529();
    let grant = signed_as(44, OWNER, allowance(), 5, 400000).0;
    let cap = 50_000 * ONE;
    let configure = operation_bytes(
        43,
        [43; 32],
        r19_assets::CONFIGURE,
        vec![Value::b32(&MEME), Value::b32(&[43; 32]), Value::Uint(cap)],
        5,
        0,
    );
    let draw = operation_bytes(
        46,
        SPENDER,
        r19_assets::TRANSFER,
        vec![Value::b32(&OWNER), Value::b32(&currency), Value::Uint(ONE / 2)],
        6,
        0,
    );
    let revoke =
        operation_bytes(44, OWNER, r19_assets::REVOKE, vec![Value::b32(&currency), Value::b32(&SPENDER)], 6, 1);
    let key = [&[9u8, 3][..], &OWNER, &SPENDER, &currency].concat();
    let mut owner_fees = 0;
    for (slot, txs) in [(5, vec![grant, configure]), (6, vec![draw, revoke])] {
        if slot == 6 {
            let stranger = operation_bytes(
                47,
                SPENDER,
                r19_assets::TRANSFER,
                vec![Value::b32(&OWNER), Value::b32(&currency), Value::Uint(ONE / 2)],
                6,
                0,
            );
            let draft = c.draft(6, Body { txs: vec![stranger], ..Body::default() });
            let result = invalid_of(c.run_draft(&draft));
            assert!(matches!(result, Invalid::Tx { item: 0, .. }), "{result:?}");
            assert_eq!(c.state.roots(), peer.state.roots());
        }
        let b = c.build(slot, Body { txs, ..Body::default() });
        let a = c.apply(&b);
        owner_fees += a.results[if slot == 5 { 0 } else { 1 }].fee_paid;
        let other = peer.apply(&b);
        assert_eq!(a.results, other.results);
        if slot == 6 {
            assert_eq!(money::balance(&c.state, HolderKind::Principal, &SPENDER, &currency).unwrap(), ONE / 2);
        }
        assert_eq!(c.state.roots(), peer.state.roots());
        assert_eq!(a.results.iter().map(|r| r.code).collect::<Vec<_>>(), vec![0, 0]);
        assert_eq!(chain_state::records::exists(&c.state, &key).unwrap(), slot == 5);
        assert_eq!(typed::get::<Asset, _>(&c.state, &keys::asset(&MEME)).unwrap().cap, cap);
    }
    let after = operation_bytes(
        46,
        SPENDER,
        r19_assets::TRANSFER,
        vec![Value::b32(&OWNER), Value::b32(&currency), Value::Uint(ONE / 2)],
        7,
        1,
    );
    let b = c.build(7, Body { txs: vec![after], ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(a.results[0].code, chain_tx::codes::NOT_FOUND);
    assert_eq!(a.results, peer.apply(&b).results);
    assert_eq!(c.state.roots(), peer.state.roots());
    let balance = |p: &B32| money::balance(&c.state, HolderKind::Principal, p, &currency).unwrap();
    assert_eq!(balance(&OWNER), 2 * ONE - ONE / 2 - owner_fees);
    assert_eq!(balance(&SPENDER), ONE / 2 - a.results[0].fee_paid);
}

fn apply_pair(c: &mut Chain, peer: &mut Chain, slot: u64, tx: Vec<u8>, expected: u16) {
    let frame = c.build(slot, Body { txs: vec![tx], ..Default::default() });
    let result = c.apply(&frame);
    assert_eq!(result.results, peer.apply(&frame).results);
    assert_eq!(c.state.roots(), peer.state.roots());
    assert_eq!(result.results[0].code, expected, "slot {slot}");
}

#[test]
fn pending_offer_uses_current_policy_and_shared_controller_hands_back_before_mint() {
    use chain_tx::codes;
    let fixture = || {
        let mut c = ledger();
        recover_at(&mut c, 6);
        c
    };
    let (mut c, mut peer) = (fixture(), fixture());
    let (first, _) = open(&mut c);
    peer.apply(&first);
    let cap = 48_001 * ONE;
    let offer = |i, from, to, slot, nonce| {
        operation_bytes(
            i,
            from,
            r19_assets::CONFIGURE,
            vec![Value::b32(&MEME), Value::b32(&to), Value::Uint(cap)],
            slot,
            nonce,
        )
    };
    let mint = |i, from, slot, nonce| {
        operation_bytes(
            i,
            from,
            0x1402,
            vec![Value::b32(&MEME), Value::Uint(ONE), Value::Uint(RECIPIENT_ADDRESS.into()), Value::b32(&word(2))],
            slot,
            nonce,
        )
    };
    let asset = |c: &Chain| typed::get::<Asset, _>(&c.state, &keys::asset(&MEME)).unwrap();
    let pending =
        |c: &Chain| typed::get::<AssetMeta, _>(&c.state, &keys::asset_meta(&MEME)).unwrap().pending_controller;
    let reject = |c: &Chain, slot, tx, expected| {
        let draft = c.draft(slot, Body { txs: vec![tx], ..Default::default() });
        assert_eq!(invalid_of(c.run_draft(&draft)), Invalid::Tx { item: 0, reject: expected });
    };
    apply_pair(&mut c, &mut peer, 5, offer(43, [43; 32], SPENDER, 5, 0), 0);
    assert_eq!(asset(&c).controller, [43; 32]);
    assert_eq!(pending(&c), SPENDER);
    reject(&c, 6, offer(46, SPENDER, SPENDER, 6, 0), codes::Reject::signatures(codes::KEY_NOT_BOUND, 1));
    apply_pair(&mut c, &mut peer, 6, offer(47, SPENDER, SPENDER, 6, 0), 0);
    assert_eq!(asset(&c).controller, SPENDER);
    assert_eq!(pending(&c), ZERO32);
    reject(&c, 7, mint(47, SPENDER, 7, 1), codes::Reject::header(codes::KEY_NOT_BOUND, 2));
    apply_pair(&mut c, &mut peer, 7, mint(43, [43; 32], 7, 1), codes::NOT_AUTHORIZED_FOR_OBJECT);
    apply_pair(&mut c, &mut peer, 8, offer(47, SPENDER, OWNER, 8, 1), 0);
    assert_eq!(pending(&c), OWNER);
    assert_eq!(asset(&c).controller, SPENDER);
    apply_pair(&mut c, &mut peer, 9, mint(44, OWNER, 9, 0), codes::NOT_AUTHORIZED_FOR_OBJECT);
    apply_pair(&mut c, &mut peer, 10, offer(44, OWNER, OWNER, 10, 1), 0);
    assert_eq!(pending(&c), ZERO32);
    assert_eq!(asset(&c).controller, OWNER);
    assert_eq!(asset(&c).issued, cap - ONE);
    apply_pair(&mut c, &mut peer, 11, mint(44, OWNER, 11, 2), 0);
    apply_pair(&mut c, &mut peer, 12, mint(44, OWNER, 12, 3), codes::SUPPLY_CAP);
    assert_eq!(asset(&c).issued, cap);
    assert_eq!(asset(&c).cap, cap);
    assert_eq!(money::balance(&c.state, HolderKind::Address, &word(2), &MEME).unwrap(), 1001 * ONE);
}

#[test]
fn a_single_signature_cannot_grant_spending_from_a_multi_wallet_owner_or_during_recovery() {
    use chain_tx::shared::node;
    let fixture = |pending: bool| {
        let mut c = ledger();
        let s = &mut c.state;
        let mut p = typed::get::<Principal, _>(s, &keys::principal(&OWNER)).unwrap();
        p.wallets = 2;
        typed::put(s, &keys::principal(&OWNER), &p).unwrap();
        let addr = w(48).address();
        typed::put(s, &keys::bound_at(&OWNER, 1), &BoundAt { address: addr }).unwrap();
        typed::put(
            s,
            &keys::address_binding(&addr),
            &AddressBinding { principal_id: OWNER, via: 7, index: 1, ..Default::default() },
        )
        .unwrap();
        let key = keys::account_policy(&SPENDER);
        let mut rec = typed::get_present::<AccountPolicy, _>(s, &key, "shared").unwrap();
        let mut members =
            vec![46, 47].into_iter().map(|i| PolicyMember { kind: MEMBER_WALLET, id: word(i) }).collect::<Vec<_>>();
        members.sort_by_key(|m| m.id);
        let either = || {
            vec![
                PolicyNode::new(node::MEMBER, vec![], vec![0]),
                PolicyNode::new(node::MEMBER, vec![], vec![1]),
                PolicyNode::new(node::ANY, vec![0, 1], vec![]),
            ]
        };
        let policy = Policy::from_rules(members, vec![(class::MONEY, either()), (class::POLICY, either())]);
        if pending {
            rec.pending = Some(typed::PendingPolicy {
                policy,
                kind: typed::PendingPolicy::RECOVERY,
                applies_at_ms: T0 + 7 * SLOT_MS,
            });
        } else {
            rec.policy = policy;
        }
        typed::put(s, &key, &rec).unwrap();
        typed::put(
            s,
            &keys::principal(&[88; 32]),
            &Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Default::default() },
        )
        .unwrap();
        c
    };
    for pending in [true, false] {
        let (mut c, mut peer) = (fixture(pending), fixture(pending));
        let (first, _) = open(&mut c);
        peer.apply(&first);
        let person = signed_as(44, OWNER, allowance(), 5, 400_000).0;
        apply_pair(&mut c, &mut peer, 5, person, chain_tx::codes::OUT_OF_SCOPE);
        let shared = operation_bytes(
            46,
            SPENDER,
            r19_assets::SET,
            vec![
                Value::b32(&asset_fake6529()),
                Value::b32(&[88; 32]),
                Value::Uint(ONE),
                Value::List(vec![Value::Uint(r19_assets::TRANSFER.into())]),
                Value::Uint((T0 + 7 * SLOT_MS).into()),
            ],
            6,
            0,
        );
        apply_pair(&mut c, &mut peer, 6, shared, chain_tx::codes::OUT_OF_SCOPE);
        assert!(!c.state.entries().unwrap().iter().any(|(key, _)| key.starts_with(&[9, 3])));
    }
}

fn recover_at(c: &mut Chain, slot: u64) {
    let key = keys::account_policy(&SPENDER);
    let mut rec = typed::get_present::<AccountPolicy, _>(&c.state, &key, "spender").unwrap();
    let mut replacement = rec.policy.clone();
    replacement.members[0].id = word(47);
    rec.pending = Some(typed::PendingPolicy {
        kind: typed::PendingPolicy::RECOVERY,
        policy: replacement,
        applies_at_ms: T0 + slot * SLOT_MS,
    });
    typed::put(&mut c.state, &key, &rec).unwrap();
}

fn mixed_fixture() -> (Chain, B32) {
    let (mut c, bind) = market::source(chain_tx::nft_ops::numbering::AT_MINT);
    install_ledger(&mut c);
    recover_at(&mut c, 7);
    // Seed the shared account from a separate address. Its own fees and
    // transfers never draw automatically on the owner's allowance.
    let cur = asset_fake6529();
    money::debit(&mut c.state, HolderKind::Address, &word(12), &cur, 50 * ONE).unwrap();
    money::credit(&mut c.state, HolderKind::Principal, &SPENDER, &cur, 50 * ONE).unwrap();
    (c, bind)
}

fn charged_pair(c: &mut Chain, peer: &mut Chain, slot: u64, txs: Vec<Vec<u8>>, expected: &[u16]) -> Vec<u128> {
    let b = c.build(slot, Body { txs, ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(a.results, peer.apply(&b).results);
    assert_eq!(c.state.roots(), peer.state.roots());
    assert_eq!(a.results.iter().map(|r| r.code).collect::<Vec<_>>(), expected);
    assert!(a.results.iter().all(|r| r.fee_paid > 0));
    a.results.iter().map(|r| r.fee_paid).collect()
}

#[test]
fn shared_spending_does_not_authorize_wallet_trades() {
    use chain_state::state::StateView;
    use chain_tx::codes::{self, Reject};
    use Value::Uint as N;
    let (mut c, bind) = mixed_fixture();
    let (mut peer, _) = mixed_fixture();
    let cur = asset_fake6529();
    let value = |c: &Chain, kind, account: &B32| money::balance(&c.state, kind, account, &cur).unwrap();
    let addr = |c: &Chain, i| value(c, HolderKind::Address, &word(i));
    let shared = |c: &Chain| value(c, HolderKind::Principal, &SPENDER);
    let owner = |c: &Chain| value(c, HolderKind::Principal, &OWNER);
    let key = [&[9u8, 3][..], &OWNER, &SPENDER, &cur].concat();
    let list = Op::from_value(
        0x1422,
        &Value::Struct(vec![
            N(1),
            Value::b32(&market::ART),
            N(1),
            N(1),
            N(1),
            N(10 * ONE),
            Value::b32(&cur),
            N(0),
            N((T0 + 7 * SLOT_MS).into()),
            market::fee(),
            Value::b32(&bind),
            N(0),
        ]),
    )
    .unwrap();
    let (auction, txid) = signed(7, list, 4, 1_000_000);
    let id = chain_tx::ids::object_id(&txid, 0, 0x1721);
    let (pool, opening) = signed(1, create(FEE_BPS), 4, 400_000);
    let swap = operation(2, po::pool_id(&opening));
    let grant = operation_bytes(
        44,
        OWNER,
        r19_assets::SET,
        vec![
            Value::b32(&cur),
            Value::b32(&SPENDER),
            N(ONE),
            Value::List(vec![N(r19_assets::TRANSFER.into())]),
            N((T0 + 12 * SLOT_MS).into()),
        ],
        4,
        0,
    );
    let start = owner(&c);
    let costs = charged_pair(&mut c, &mut peer, 4, vec![auction, pool, grant], &[0, 0, 0]);
    let draw = |i, slot, nonce, n| {
        operation_bytes(i, SPENDER, r19_assets::TRANSFER, vec![Value::b32(&OWNER), Value::b32(&cur), N(n)], slot, nonce)
    };
    let bid = Op::from_value(0x1423, &Value::Struct(vec![Value::b32(&id), N(10 * ONE), market::fee()])).unwrap();
    let paid =
        charged_pair(&mut c, &mut peer, 5, vec![signed(8, bid, 5, 1_000_000).0, draw(46, 5, 0, ONE / 2)], &[0, 0]);
    assert_eq!(value(&c, HolderKind::Escrow, &id), 10 * ONE);
    let grant = c.state.get(&key).unwrap().unwrap();
    assert_eq!(&grant[20..36], &(ONE / 2).to_be_bytes());
    let send = || {
        Op::BalanceTransfer(BalanceTransfer {
            asset_id: cur,
            amount: ONE,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: word(13),
            memo: ZERO32,
        })
    };
    let recipient = addr(&c, 13);
    let transfer = signed_at(46, SPENDER, send(), 6, 1, 400_000).0;
    let fees = charged_pair(&mut c, &mut peer, 6, vec![transfer, draw(46, 6, 2, ONE)], &[0, 0x2909]);
    assert_eq!(addr(&c, 13), recipient + ONE);
    assert_eq!(c.state.get(&key).unwrap(), Some(grant));
    assert_eq!(owner(&c), start - costs[2] - ONE / 2);
    assert_eq!(shared(&c), 50 * ONE + ONE / 2 - ONE - paid[1] - fees[0] - fees[1]);
    let settle = Op::from_value(0x1424, &Value::Struct(vec![Value::b32(&id)])).unwrap();
    for (signer, op, reject) in [
        (46, send(), Reject::signatures(codes::KEY_NOT_BOUND, 1)),
        (47, swap.clone(), Reject::header(codes::PRE_IDENTITY_OP, 2)),
        (47, settle.clone(), Reject::header(codes::PRE_IDENTITY_OP, 2)),
    ] {
        let tx = signed_at(signer, SPENDER, op, 7, 3, 1_000_000).0;
        let draft = c.draft(7, Body { txs: vec![tx], ..Default::default() });
        assert_eq!(invalid_of(c.run_draft(&draft)), Invalid::Tx { item: 0, reject });
        assert_eq!(c.state.roots(), peer.state.roots());
    }
    let seller = addr(&c, 7);
    let artist = addr(&c, 11);
    let before = shared(&c);
    let revoke = operation_bytes(44, OWNER, r19_assets::REVOKE, vec![Value::b32(&cur), Value::b32(&SPENDER)], 7, 1);
    let transfer = signed_at(47, SPENDER, send(), 7, 3, 400_000).0;
    // The new signer may settle and swap only in its own wallet namespace.
    // Settlement reserves the maximum payout records even for this small auction.
    let work = chain_tx::work::admission_bound_for(
        &settle,
        true,
        &[w(47).entry(&ZERO32)],
        &Rules::rule19_devnet(NID),
        false,
        &Default::default(),
    )
    .unwrap();
    let settle = signed(47, settle, 7, work).0;
    let swap = signed_at(47, ZERO32, swap, 7, 1, 400_000).0;
    let last = charged_pair(&mut c, &mut peer, 7, vec![transfer, revoke, settle, swap], &[0, 0, 0, 0]);
    assert_eq!(value(&c, HolderKind::Escrow, &id), 0);
    assert_eq!(addr(&c, 7), seller + 9 * ONE);
    assert_eq!(addr(&c, 11), artist + ONE);
    assert_eq!(addr(&c, 13), recipient + 2 * ONE);
    assert!(c.state.get(&key).unwrap().is_none());
    let refused = charged_pair(&mut c, &mut peer, 8, vec![draw(47, 8, 4, ONE / 2)], &[codes::NOT_FOUND]);
    assert_eq!(owner(&c), start - costs[2] - ONE / 2 - last[1]);
    assert_eq!(shared(&c), before - ONE - last[0] - refused[0]);
}
