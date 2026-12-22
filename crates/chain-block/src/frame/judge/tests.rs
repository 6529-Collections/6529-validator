//! The next slot's checks against the test chain: each gives the verdict
//! a block at that slot gives the same item, alone or after the items
//! before it.

use chain_exec::money;
use chain_state::keys::HolderKind;
use chain_tx::codes::{self, Reject};
use chain_tx::consensus::{decode_fault_item, AuthItem, Authorization};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids::asset_fake6529;
use chain_tx::ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS};
use chain_tx::testing::Wallet;

use super::*;
use crate::frame::{slot_step, Verdict};
use crate::testing::*;

const ONE: u128 = 1_000_000_000_000_000_000;

fn next(c: &Chain, slot: u64) -> NextSlot {
    let step = slot_step(&c.parent(), slot, &c.inputs()).unwrap();
    NextSlot::new(&c.parent(), &step, &c.inputs()).unwrap().unwrap()
}

fn wallet(i: u8) -> Wallet {
    Wallet::from_seed(&[b'w', i])
}

/// A BALANCE_TRANSFER of one $fake6529 from `from`'s address account,
/// valid for a minute from slot `slot`'s start.
fn pay(from: &Wallet, nonce: u64, slot: u64) -> Vec<u8> {
    let op = Op::BalanceTransfer(BalanceTransfer {
        asset_id: asset_fake6529(),
        amount: ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&wallet(3).address()),
        memo: ZERO32,
    });
    let at = T0 + slot * SLOT_MS;
    let h = TxHeader {
        rule_version: 1,
        principal: ZERO32,
        key_type: 1,
        key_id: from.key_id(),
        nonce,
        not_before: at,
        expires_at: at + 60_000,
        fee_mode: 3,
        max_fee: ONE,
        max_work: 200_000,
        tip_per_ru: 1_000_000_000,
        ..TxHeader::default()
    };
    let (op_type, body) = (op.code(), op.to_value());
    let mut tx = SignedTx { network_id: NID, header: h, op_type, op_version: 1, body, signatures: vec![] };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![from.entry(&id)];
    tx.encode().unwrap()
}

fn funded() -> Chain {
    let mut c = Chain::logs();
    money::credit(&mut c.state, HolderKind::Address, &address_word(&wallet(1).address()), &asset_fake6529(), 100 * ONE)
        .unwrap();
    c
}

/// An AUTH kind 1, as a block's AUTH section reads it.
fn kind1(a: &Authorization) -> AuthItem {
    AuthItem::Authorization(Box::new(a.clone()))
}

fn auth_alone(c: &Chain, n: &NextSlot, a: &Authorization) -> Result<(), Reject> {
    let p = c.parent();
    let mut o = n.state(&p).unwrap();
    n.auth(&mut o, &p, &c.inputs(), &kind1(a), &mut n.renewals()).unwrap()
}

/// The block's own verdict on the same AUTH items.
fn auth_in_block(c: &Chain, slot: u64, auth: Vec<Authorization>) -> Result<(), Reject> {
    match c.run_draft(&c.draft(slot, Body { auth, ..Body::default() })) {
        Verdict::Valid(_) => Ok(()),
        Verdict::Invalid(why) => Err(why.reject().unwrap()),
        v => panic!("{v:?}"),
    }
}

#[test]
fn an_auth_item_meets_what_its_block_gives_it() {
    // 8.1 through the next slot's prefix: an item that names no key passes
    // (the anchor's day); one at or below the account's authVersion fails
    // check 7, 0x2C14 field 3, as the block holding it is invalid.
    let c = Chain::logs();
    let n = next(&c, 1);
    let (w0, w1) = (validator(0), validator(1));
    for a in [authorization(&w0, 2, &[]), authorization(&w1, 1, &[])] {
        assert_eq!(auth_alone(&c, &n, &a), auth_in_block(&c, 1, vec![a.clone()]));
    }
    assert_eq!(auth_alone(&c, &n, &authorization(&w1, 1, &[])), Err(Reject::field(codes::AUTH_VERSION, 3, 0)));
}

#[test]
fn items_judged_in_order_see_the_ones_before_them() {
    // On one state the second item sees the first's writes: once w0's
    // authorization drops its keys, another empty one has none to drop.
    // Alone, on states of their own, both pass.
    let c = Chain::logs();
    let n = next(&c, 1);
    let w0 = validator(0);
    let (first, second) = (authorization(&w0, 2, &[]), authorization(&w0, 3, &[]));
    assert_eq!(auth_alone(&c, &n, &first), Ok(()));
    assert_eq!(auth_alone(&c, &n, &second), Ok(()));
    let p = c.parent();
    let mut o = n.state(&p).unwrap();
    let mut renewals = n.renewals();
    assert_eq!(n.auth(&mut o, &p, &c.inputs(), &kind1(&first), &mut renewals).unwrap(), Ok(()));
    let after = n.auth(&mut o, &p, &c.inputs(), &kind1(&second), &mut renewals).unwrap();
    assert_eq!(after, auth_in_block(&c, 1, vec![first, second]).map(|_| ()));
    assert!(after.is_err());
}

#[test]
fn a_fault_is_judged_once_and_its_second_copy_is_recorded() {
    // 8.5 kind 1 at the next slot: a key's double vote passes; the same
    // fault again in the same block fails, 0x2C03 FAULT_RECORDED. A
    // refused item leaves the state as it was.
    let c = Chain::logs();
    let n = next(&c, 2);
    let list = c.list(N0);
    let ev = decode_fault_item(&double_vote(0, &list[0], list.len())).unwrap();
    let p = c.parent();
    let mut o = n.state(&p).unwrap();
    let mut b = n.faults_block(&p, &c.inputs()).unwrap();
    assert_eq!(n.fault(&mut o, &p, &c.inputs(), &mut b, &ev).unwrap(), Ok(()));
    let before = o.diff().clone();
    assert_eq!(n.fault(&mut o, &p, &c.inputs(), &mut b, &ev).unwrap(), Err(Reject::new(codes::FAULT_RECORDED)));
    assert_eq!(o.diff(), &before);
}

#[test]
fn a_fault_past_faults_cap_is_refused_as_oversize_not_a_stop() {
    // 2.4's container rule at the next slot: `faults::try_item` takes only
    // an item that fits beside the block's items (FaultsBlock::fits), so
    // the judge refuses one that doesn't as OVERSIZE, a pool verdict,
    // where try_item would stop with an invariant. Double votes by one key
    // after another pass until FAULTS is full, then the next is refused
    // and the state stays as it was.
    let c = Chain::logs();
    let n = next(&c, 2);
    let list = c.list(N0);
    let p = c.parent();
    let mut o = n.state(&p).unwrap();
    let mut b = n.faults_block(&p, &c.inputs()).unwrap();
    let cap = c.sched.rules_at(2).unwrap().section_cap(chain_tx::rules::SECTION_FAULTS);
    let mut taken = 0;
    for i in 0..list.len() as u32 {
        let ev = decode_fault_item(&double_vote(i, &list[i as usize], list.len())).unwrap();
        let before = o.diff().clone();
        match n.fault(&mut o, &p, &c.inputs(), &mut b, &ev).unwrap() {
            Ok(()) => taken += 1,
            Err(r) => {
                assert_eq!(r, Reject::new(codes::OVERSIZE), "item {i}");
                assert_eq!(o.diff(), &before, "a refused item writes nothing");
                assert!(taken >= 1 && taken <= usize::from(cap.max_items));
                return;
            }
        }
    }
    panic!("FAULTS never filled: {taken} of {} items taken", list.len());
}

#[test]
fn a_transaction_is_judged_with_its_nonce_left_out_or_in() {
    // 6.5's entry: nonce 1 with nonce 0 not held fails the block's nonce
    // check (0x0301, header field 7), and passes with the nonce left out.
    // In order, nonce 0 then 1 both pass and the block's RU grows.
    let c = funded();
    let n = next(&c, 1);
    let p = c.parent();
    let inp = c.inputs();
    let (t0, t1) = (pay(&wallet(1), 0, 1), pay(&wallet(1), 1, 1));
    let alone = |t: &[u8], free: bool| {
        let mut o = n.state(&p).unwrap();
        let mut ru = 0;
        n.tx(&mut o, &p, &inp, t, free, &mut ru).unwrap()
    };
    assert_eq!(alone(&t0, false), Ok(()));
    assert_eq!(alone(&t1, false), Err(Reject::header(codes::NONCE, 7)));
    assert_eq!(alone(&t1, true), Ok(()));
    let mut o = n.state(&p).unwrap();
    let mut ru = 0;
    assert_eq!(n.tx(&mut o, &p, &inp, &t0, false, &mut ru).unwrap(), Ok(()));
    let after_one = ru;
    assert!(after_one > 0);
    assert_eq!(n.tx(&mut o, &p, &inp, &t1, false, &mut ru).unwrap(), Ok(()));
    assert!(ru > after_one);
    // The block itself takes both.
    let v = c.run_draft(&c.draft(1, Body { txs: vec![t0, t1], ..Body::default() }));
    assert!(matches!(v, Verdict::Valid(_)), "{v:?}");
}

#[test]
fn an_inadmissible_transaction_writes_nothing() {
    // A wallet with no balance can't cover its fee: inadmissible, with the
    // block's code, and the state as it was.
    let c = Chain::logs();
    let n = next(&c, 1);
    let p = c.parent();
    let mut o = n.state(&p).unwrap();
    let before = o.diff().clone();
    let mut ru = 0;
    let t = pay(&wallet(5), 0, 1);
    let got = n.tx(&mut o, &p, &c.inputs(), &t, true, &mut ru).unwrap();
    let block = match c.run_draft(&c.draft(1, Body { txs: vec![t], ..Body::default() })) {
        Verdict::Invalid(why) => why.reject(),
        v => panic!("{v:?}"),
    };
    assert_eq!(got.err(), block);
    assert!(got.is_err());
    assert_eq!(o.diff(), &before);
    assert_eq!(ru, 0);
}

#[test]
fn a_list_is_judged_with_the_roster_lists_its_block_reads() {
    // Champion key creation's CHAMPION_LIST at the next slot: its
    // handler's check 4 reads the sender's entry from day N0 + 1's roster
    // list, as the block's TXS does. The list by the holder of entry 2
    // passes, charges its RU and writes ChampionListLast for window 0 and
    // day N0 + 1, and the block itself takes it. With no roster lists there
    // the read would stop the check.
    let index = 2u32;
    let (c, w) = Chain::listing(index);
    let n = next(&c, 4);
    let p = c.parent();
    let t = list_tx(&w, index, 4);
    let mut o = n.state(&p).unwrap();
    let mut ru = 0;
    assert_eq!(n.tx(&mut o, &p, &c.inputs(), &t, false, &mut ru).unwrap(), Ok(()));
    assert!(ru > 0);
    let lk = chain_state::keys::champion_list_last(&LIST_CHAMPION);
    let last = chain_exec::typed::get::<chain_exec::typed::ChampionListLast, _>(&o, &lk).unwrap();
    assert_eq!((last.window, last.day), (0, N0 + 1));
    assert_eq!(last.sent.len(), c.list(N0 + 1).len().div_ceil(8));
    assert_eq!(last.sent[0], 1 << index);
    let v = c.run_draft(&c.draft(4, Body { txs: vec![t], ..Body::default() }));
    assert!(matches!(v, Verdict::Valid(_)), "{v:?}");
}

#[test]
fn a_check_on_another_parent_stops() {
    let c = Chain::logs();
    let n = next(&c, 1);
    let mut other = Chain::logs();
    let b = other.build(1, Body::default());
    other.apply(&b);
    assert!(n.state(&other.parent()).is_err());
    let mut o = n.state(&c.parent()).unwrap();
    let item = authorization(&validator(0), 2, &[]);
    assert!(n.auth(&mut o, &other.parent(), &other.inputs(), &kind1(&item), &mut n.renewals()).is_err());
}

#[test]
fn the_next_slot_reads_its_rules_time_and_base_fees() {
    let c = Chain::logs();
    let n = next(&c, 1);
    assert_eq!(n.slot(), 1);
    assert_eq!(n.time_ms(), T0 + SLOT_MS);
    assert_eq!(n.rules(), c.sched.rules_at(1).unwrap());
    let ids: Vec<u8> = n.base_fees().iter().map(|(id, _)| *id).collect();
    assert_eq!(ids, n.rules().fee_resources.iter().map(|(id, _)| *id).collect::<Vec<_>>());
    assert_eq!(n.proposer(), &c.proposer(1).key_id);
}

/// Private groups' joiner form (6.5) in the next slot's judging
/// (`NextSlot::tx`): a wallet's KEY_EPOCH_COMMIT whose handler refuses it,
/// its n stale (0x2513 EPOCH_MISMATCH, field 2), is refused with that code
/// where the mempool judges it (`nonce_free`), writing nothing, and is
/// taken and charged where a block judges it. The rule set is the logs'
/// clock with the section's operations opened (`private_groups::open`).
#[test]
fn a_joiners_stale_commit_is_refused_in_the_mempool_and_charged_in_a_block() {
    use chain_exec::typed::{self, AddressBinding, BoundAt, Principal, PrivateGroup, Wave};
    use chain_state::keys;
    use chain_tx::private_groups as pg;
    use chain_tx::versions::Definition;
    use chain_tx::wave_ops::wave;
    let mut c = Chain::logs();
    c.sched = c.sched.clone().map_rule_sets(|r| {
        let mut r = r.clone();
        let mut d = Definition::of(&r);
        pg::open(&mut d);
        r.define(&d);
        r
    });
    let (who, g, wave_id) = ([0xa7; 32], [0x47; 32], [0x77; 32]);
    let w = wallet(4);
    let s = &mut c.state;
    let person = Principal { kind: Principal::PERSON, status: Principal::ACTIVE, wallets: 1, ..Principal::default() };
    typed::put(s, &keys::principal(&who), &person).unwrap();
    let binding = AddressBinding { principal_id: who, via: 1, ..AddressBinding::default() };
    typed::put(s, &keys::address_binding(&w.address()), &binding).unwrap();
    typed::put(s, &keys::bound_at(&who, 0), &BoundAt { address: w.address() }).unwrap();
    money::credit(s, HolderKind::Principal, &who, &asset_fake6529(), 100 * ONE).unwrap();
    typed::put(s, &keys::wave(&wave_id), &Wave { controller: who, status: wave::OPEN, ..Wave::default() }).unwrap();
    let group = PrivateGroup {
        wave_id,
        class: pg::RULE,
        disclosure: pg::PUBLIC,
        epoch: 3,
        top_epoch: 3,
        key_source: pg::EXPORTER,
        status: pg::ACTIVE,
        ..PrivateGroup::default()
    };
    typed::put(s, &keys::private_group(&g), &group).unwrap();
    let op = Op::KeyEpochCommit(Box::new(pg::KeyEpochCommit {
        g,
        n: 2,
        ref_slot: 0,
        entry_hash: [2; 32],
        epoch_commitment: [3; 32],
        next_key: chain_tx::testing::SessionKey::from_seed(b"a joiner's next key").public_key(),
        next_inbox: [5; 32],
        next_relay: [6; 32],
    }));
    let at = T0 + SLOT_MS;
    let h = TxHeader {
        rule_version: 1,
        principal: who,
        key_type: 1,
        key_id: w.key_id(),
        nonce: 0,
        not_before: at,
        expires_at: at + 60_000,
        fee_mode: 3,
        // Above the worst at 1,000,000 RU and the logs' base fees (0x0305,
        // header field 13, at one of the currency).
        max_fee: 10 * ONE,
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    let (op_type, body) = (op.code(), op.to_value());
    let mut tx = SignedTx { network_id: NID, header: h, op_type, op_version: 1, body, signatures: vec![] };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![w.entry(&id)];
    let t = tx.encode().unwrap();
    let n = next(&c, 1);
    let p = c.parent();
    let inp = c.inputs();
    let held = |o: &Overlay<'_, State>| money::balance(o, HolderKind::Principal, &who, &asset_fake6529()).unwrap();
    // The mempool: refused with the handler's code, nothing written.
    let mut o = n.state(&p).unwrap();
    let mut ru = 0;
    let before = o.diff().clone();
    let got = n.tx(&mut o, &p, &inp, &t, true, &mut ru).unwrap();
    assert_eq!(got, Err(Reject::field(codes::EPOCH_MISMATCH, 2, 0)));
    assert_eq!((o.diff(), ru), (&before, 0));
    // A block: taken, its fee charged, the group as it was.
    let mut o = n.state(&p).unwrap();
    let got = n.tx(&mut o, &p, &inp, &t, false, &mut ru).unwrap();
    assert_eq!(got, Ok(()));
    assert!(ru > 0);
    assert!(held(&o) < 100 * ONE, "charged");
    assert_eq!(typed::get::<PrivateGroup, _>(&o, &keys::private_group(&g)).unwrap().epoch, 3);
}
