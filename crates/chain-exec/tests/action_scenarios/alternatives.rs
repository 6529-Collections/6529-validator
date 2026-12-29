//! A rejected request leaves the next usable nonce or proposal index intact.
use super::*;
use chain_exec::numbers;
use chain_tx::{
    codes::{self, Reject},
    ids::{kind, object_id},
    ops::{self, Op},
    private_groups as pg, standing as st,
    testing::SessionKey,
};

const UNIT: u128 = 1_000_000_000_000_000_000;

#[test]
fn the_epoch_key_appends_after_an_occupied_index_without_paying_twice() {
    let mut x = Run::new();
    let key = SessionKey::from_seed(b"two entries in the first epoch");
    let group = Op::PrivateGroupCreate(pg::PrivateGroupCreate {
        wave_id: x.new_wave(),
        class: pg::RULE,
        disclosure: pg::PUBLIC,
        commit_key: key.public_key(),
        inbox_key: [2; 32],
        relay: [3; 32],
        day_cap: 10 * UNIT,
        pay_until_ms: T + DAY,
    });
    let g = object_id(&x.previous(1, &group, 0), 0, kind::PRIVATE_GROUP);
    let entry =
        |x: &Run, index| typed::get::<typed::ProposalEntry, _>(&x.s, &keys::proposal_entry(&g, 0, index)).unwrap();
    let tally = |x: &Run| typed::get::<typed::KeyEpoch, _>(&x.s, &keys::key_epoch(&g, 0)).unwrap().proposals;
    let signed = |x: &Run, index, hash| {
        let op = Op::KeyEpochProposal(pg::KeyEpochProposal { g, n: 0, index, entry_hash: [hash; 32] });
        let mut tx = SignedTx {
            network_id: x.p.rules.network_id,
            header: TxHeader {
                rule_version: x.p.rules.version,
                principal: g,
                key_type: pg::KEY_TYPE_EPOCH,
                key_id: pg::epoch_key_id(&key.public_key()),
                nonce: 0,
                not_before: x.now - 1000,
                expires_at: x.now + 60_000,
                fee_mode: 3,
                max_fee: 20 * UNIT,
                max_work: pg::max_work_range(op.code(), &x.p.rules).unwrap().0,
                ..Default::default()
            },
            op_type: op.code(),
            op_version: op.version(),
            body: op.to_value(),
            signatures: vec![],
        };
        let mut sig = key.entry(&tx.tx_id().unwrap());
        sig.key_type = pg::KEY_TYPE_EPOCH;
        tx.signatures.push(sig);
        tx
    };
    let invalid = Reject::field(codes::PROPOSAL_INDEX, 3, 0);
    let initial = x.person_paid[1];
    for i in 0..2 {
        x.now += 1;
        x.submit_signed(1, signed(&x, i, i as u8 + 10), Some(0), None, invalid);
        assert_eq!(tally(&x), i + 1);
    }
    let before = (x.s.roots(), x.height, x.person_paid[1]);
    let previous = [entry(&x, 0), entry(&x, 1)];
    assert_eq!(previous[1], typed::ProposalEntry { entry_hash: [11; 32], included_ms: x.now });
    x.now += 1;
    let fault = signed(&x, 1, 12);
    let id = x.submit_signed(1, fault, Expected::Uncharged(invalid), None, invalid);
    println!("FREE|0512|{:04X}|{}|{}", invalid.code, chain_tx::hash::hex(&id), x.height);
    assert_eq!((x.s.roots(), x.height, x.person_paid[1]), before);
    assert_eq!(tally(&x), 2);
    x.submit_signed(1, signed(&x, 2, 12), Some(0), None, invalid);
    assert_eq!(tally(&x), 3);
    assert_eq!([entry(&x, 0), entry(&x, 1)], previous);
    assert_eq!(entry(&x, 2), typed::ProposalEntry { entry_hash: [12; 32], included_ms: x.now });
    let group: typed::PrivateGroup = typed::get(&x.s, &keys::private_group(&g)).unwrap();
    assert_eq!(group.day_spent, x.person_paid[1] - initial);
    assert!(group.day_spent > 0);

    // The next unused index is out of range once eight entries have landed.
    let limit = pg::MAX_PROPOSALS_PER_EPOCH;
    assert_eq!(limit, 8);
    for i in 3..limit {
        x.now += 1;
        let hash = 10 + i as u8;
        x.submit_signed(1, signed(&x, i, hash), Some(0), None, invalid);
        assert_eq!(entry(&x, i), typed::ProposalEntry { entry_hash: [hash; 32], included_ms: x.now });
    }
    let full: typed::PrivateGroup = typed::get(&x.s, &keys::private_group(&g)).unwrap();
    assert_eq!(tally(&x), limit);
    assert_eq!(full.day_spent, x.person_paid[1] - initial);
    assert!(full.day_spent > group.day_spent);
    let before = (x.s.roots(), x.height, x.person_paid[1]);
    x.now += 1;
    let id = x.submit_signed(1, signed(&x, limit, 18), Expected::Uncharged(invalid), None, invalid);
    println!("FREE|0512|{:04X}|{}|{}", invalid.code, chain_tx::hash::hex(&id), x.height);
    assert_eq!((x.s.roots(), x.height, x.person_paid[1]), before);
    assert!(!records::exists(&x.s, &keys::proposal_entry(&g, 0, limit)).unwrap());
}

#[test]
fn an_expired_second_item_leaves_the_first_claimable_with_the_same_nonce() {
    let mut x = Run::new();
    let asset = x.cur();
    let amount = 50 * UNIT;
    let recipient = 11;
    let mut rows = [1, 2].map(|sender| (ids::pending_id(&addr(sender), 0), sender));
    rows.sort();
    let [(fresh, later), (expires, first)] = rows;
    let transfer = Op::BalanceTransfer(ops::BalanceTransfer {
        asset_id: asset,
        amount,
        recipient_kind: ops::RECIPIENT_ADDRESS,
        recipient: addr(recipient),
        memo: ZERO32,
    });
    let slot = u64::from(x.p.rules.slot_ms);
    for sender in [first, later] {
        x.request(sender, ZERO32, (transfer.code(), 1), transfer.to_value(), 0);
        assert_eq!(x.cash(sender), BAL - amount);
        x.now += slot;
    }
    let expiry = |x: &Run, id| typed::get::<typed::Pending, _>(&x.s, &keys::pending(&id)).unwrap().expires_ms;
    let held = |x: &Run, id| money::balance(&x.s, HolderKind::Pending, &id, &asset).unwrap();
    x.now = expiry(&x, expires);
    assert!(x.now < expiry(&x, fresh));
    let claim = |pending_ids| Op::PendingClaim(ops::PendingClaim { pending_ids });
    let both = claim(vec![fresh, expires]);
    let before = (x.height, x.paid[recipient as usize]);
    x.uncharged(
        recipient,
        ZERO32,
        (both.code(), 1),
        both.to_value(),
        Reject::field(codes::NOT_PENDING_RECIPIENT, 1, 2),
    );
    assert_eq!((x.height, x.paid[recipient as usize]), before);
    assert_eq!((held(&x, fresh), held(&x, expires), x.cash(recipient)), (amount, amount, 0));
    x.request(recipient, ZERO32, (both.code(), 1), claim(vec![fresh]).to_value(), 0);
    assert_eq!((held(&x, fresh), held(&x, expires), x.cash(recipient)), (0, amount, amount));
    assert!(money::proven(&x.s, &wallet(recipient).address()).unwrap());
    assert!(x.paid[recipient as usize] > 0);
}

fn store_file(byte: u8) -> (Value, Value, Value) {
    const SIZE: u64 = 1 << 20;
    let data = vec![byte; SIZE as usize];
    let cid = [&[1, 0x55, 0x12, 0x20][..], &st::sha(&data)].concat();
    let mut node = st::sha(&[&[0][..], &data[..64]].concat());
    for _ in 0..(SIZE / 64).ilog2() {
        node = st::sha(&[&[1][..], &node, &node].concat());
    }
    let root = st::sha(&[&[2][..], &SIZE.to_be_bytes(), &node].concat());
    (Value::Bytes(cid), b(root), N(SIZE.into()))
}

#[test]
fn the_same_content_has_independent_store_numbers_and_revisions() {
    let mut x = Run::new();
    let (cid, root, size) = store_file(9);
    let create = |bytes| S(vec![cid.clone(), root.clone(), bytes, N(1), N(0), z(), z(), N(0)]);
    let next = |x: &Run| numbers::next(&x.s, 15, &ZERO32).unwrap();
    let read = |x: &Run, id: &B32| x.s.get(&[&keys::family::STORE.to_be_bytes()[..], id].concat()).unwrap().unwrap();
    let first = next(&x);
    let before = (x.height, x.person_paid[1]);
    x.uncharged(1, person(1), (st::CREATE, 1), create(N((1 << 20) - 1)), Reject::field(codes::STORE_INVALID, 3, 0));
    assert_eq!((x.height, x.person_paid[1], next(&x)), (before.0, before.1, first));
    let mut ids = vec![];
    for index in [first, first + 1] {
        let id = x.request(1, person(1), (st::CREATE, 1), create(size.clone()), 0);
        let store = object_id(&id, 0, keys::family::STORE);
        assert_eq!(numbers::id_of(&x.s, 15, &ZERO32, index).unwrap(), store);
        assert_eq!(next(&x), index + 1);
        ids.push(store);
    }
    assert_ne!(ids[0], ids[1]);
    let initial = read(&x, &ids[0]);
    assert_eq!(read(&x, &ids[1]), initial);
    let (cid, root, size) = store_file(10);
    let edit = S(vec![b(ids[1]), cid, root, size]);
    let before = x.person_paid[1];
    x.request(1, person(1), (st::MOVE, 1), edit.clone(), 0x2b1d);
    assert!(x.person_paid[1] > before);
    assert_eq!(read(&x, &ids[1]), initial);
    x.now += DAY;
    x.height += DAY / u64::from(x.p.rules.slot_ms);
    x.request(1, person(1), (st::MOVE, 1), edit, 0);
    assert_eq!(read(&x, &ids[0]), initial);
    assert_ne!(read(&x, &ids[1]), initial);
    assert_eq!(next(&x), first + 2);
}

#[test]
fn the_address_claims_all_with_zero_route_credits_and_keeps_the_fee_refund() {
    use chain_exec::delivery;
    let mut x = Run::new();
    let cur = x.cur();
    let account = addr(11);
    let award = 80 * UNIT;
    let opening = 30 * UNIT;
    // Fund a disposable address and its opening award from an existing test balance.
    money::debit(&mut x.s, HolderKind::Principal, &person(4), &cur, award + opening).unwrap();
    money::credit_unbound(&mut x.s, &wallet(11).address(), &cur, opening, 0).unwrap();
    money::credit(&mut x.s, HolderKind::Claimable, &account, &cur, award).unwrap();
    assert_eq!(x.principal_cash(4), BAL - award - opening);
    let read = |x: &Run| delivery::get(&x.s, &account, &cur).unwrap();
    let pool = |x: &Run| money::balance(&x.s, HolderKind::System, &fees::fee_pool(), &cur).unwrap();
    let mode = Op::AwardDeliverySet(ops::AwardDeliverySet { mode: ops::MODE_CLAIM });
    let claim = |amount| Op::AwardClaim(ops::AwardClaim { amount, max_credits: 0 });
    // The signed envelope restricts both award operations to address accounts.
    for op in [&mode, &claim(0)] {
        assert!(x.p.rules.principal_zero_only_ops.contains(&op.code()));
        x.uncharged(1, person(1), (op.code(), op.version()), op.to_value(), Reject::header(codes::PRE_IDENTITY_OP, 2));
    }
    x.request(11, ZERO32, (mode.code(), mode.version()), mode.to_value(), 0);
    assert_eq!((read(&x).mode, read(&x).claimable), (ops::MODE_CLAIM, award));
    let start = (pool(&x), x.paid[11], x.height);
    let small = claim(1);
    x.uncharged(11, ZERO32, (small.code(), small.version()), small.to_value(), Reject::new(codes::FEE_UNCOVERED));
    assert_eq!((pool(&x), x.paid[11], x.height), start);
    assert_eq!((read(&x).claimable, x.cash(11)), (award, opening));
    let all = claim(0);
    let tx = x.signed_request(11, ZERO32, (all.code(), all.version()), all.to_value());
    let prices = x.pricing();
    let (byte, work) = prices.txs_base_fees(&fees::base_fees_of(&x.s, &prices).unwrap()).unwrap();
    let reserve = byte * tx.encode().unwrap().len() as u128 + work * u128::from(tx.header.max_work);
    x.submit_signed(11, tx, Some(0), None, Reject::header(codes::NONCE, 7));
    let cost = x.paid[11] - start.1;
    assert!(cost > 0 && cost < reserve);
    let balance = money::balance(&x.s, HolderKind::Address, &account, &cur).unwrap();
    assert_eq!(balance, opening - start.1 + award - reserve);
    assert_eq!(read(&x).claimable, reserve - cost);
    assert_eq!(x.cash(11) + read(&x).claimable, opening + award);
    assert_eq!(pool(&x) - start.0, cost);
}
