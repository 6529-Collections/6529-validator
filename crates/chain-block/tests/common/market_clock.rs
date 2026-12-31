//! Signed wallet transactions on independent copies of a synthetic clock.
//! Block producers use the existing test chain's stand-in signatures.

use chain_block::testing::*;
use chain_tx::{
    actions,
    rules::Rules,
    schedule::{decode_schedule_file, encode_schedule_file, Schedule},
};

pub(crate) fn calendar() -> Schedule {
    let first = Rules::v1(actions::NET);
    actions::calendar(&first)
}

use chain_exec::{
    held_money, money, nonce,
    typed::{self, Holding},
    Params,
};
use chain_state::keys::{self, HolderKind};
use chain_tx::{
    envelope::SignedTx,
    hash::{B32, ZERO32},
    header::TxHeader,
    ids::object_id,
    schema::Value::{self, Struct as S, Uint as N},
};

#[path = "../../../chain-exec/tests/common/action_setup.rs"]
mod opening;
#[path = "signed_story.rs"]
pub(crate) mod story;
use opening::*;

/// Commit the synthetic balances and lot into the test anchor itself.
/// Two readers must agree before the first block as well as after it.
pub(crate) fn starting(s: &Schedule) -> (chain_block::anchor::Anchor, B32) {
    let mut a = story::accounts(s);
    let now = s.slot_start_ms(0).unwrap();
    let p = Params::lone(s.rules_at(0).unwrap().clone());
    let bind = lot(&mut a.state, p.currency_asset, now, W, 1, 2);
    (a.commitment.app_state_root, a.commitment.registration_root) = a.state.roots();
    a.header = chain_block::anchor::anchor_header(&p.rules, &a.commitment.hash());
    a.root = chain_block::roots::block_root(&a.header);
    a.chain_activation_id = chain_block::roots::chain_activation_id(&actions::NET, &a.root);
    (a, bind)
}

fn seed(s: Schedule) -> (Chain, B32) {
    let (a, bind) = starting(&s);
    (Chain::anchored(s, a), bind)
}

struct Order {
    bytes: Vec<u8>,
    id: B32,
    code: u16,
    signer: u8,
    expected: u16,
}

fn sign(c: &Chain, slot: u64, i: u8, code: u16, body: Value, expected: u16) -> Order {
    let principal = if chain_tx::devnet::row(code).unwrap().wallet { ZERO32 } else { person(i) };
    transaction(c, slot, i, principal, (code, 1), body, expected)
}

fn transaction(
    c: &Chain,
    slot: u64,
    i: u8,
    principal: B32,
    (code, version): (u16, u16),
    body: Value,
    expected: u16,
) -> Order {
    by_wallet(c, slot, (i, &wallet(i)), principal, (code, version), body, expected)
}

fn by_wallet(
    c: &Chain,
    slot: u64,
    (i, w): (u8, &chain_tx::testing::Wallet),
    principal: B32,
    (code, version): (u16, u16),
    body: Value,
    expected: u16,
) -> Order {
    let at = c.sched.slot_start_ms(slot).unwrap();
    let r = c.sched.rules_at(slot).unwrap();
    let header = TxHeader {
        rule_version: r.version,
        principal,
        key_type: 1,
        key_id: w.key_id(),
        nonce: nonce::expected(&c.state, &principal, &w.key_id(), 0).unwrap(),
        not_before: at,
        expires_at: at + 60_000,
        fee_mode: 3,
        max_fee: 10_000_000_000_000_000_000,
        max_work: r.max_tx_work,
        tip_per_ru: 1_000_000_000,
        ..Default::default()
    };
    let mut tx =
        SignedTx { network_id: r.network_id, header, op_type: code, op_version: version, body, signatures: vec![] };
    let id = tx.tx_id().unwrap();
    tx.signatures.push(w.entry(&id));
    let bytes = tx.encode().unwrap();
    assert!(bytes.len() <= r.max_tx_bytes);
    Order { bytes, id, code, signer: i, expected }
}

pub(crate) fn run(mut record: impl FnMut(&Chain, &[u8])) {
    let original = calendar();
    let calendar = encode_schedule_file(original.entries()).unwrap();
    let next = Schedule::action_clock(decode_schedule_file(&calendar).unwrap());
    let activation = original.entries().last().unwrap().activation_slot;
    let now = original.slot_start_ms(activation).unwrap();
    let cur = original.rules_at(activation).unwrap().currency_asset;
    let (mut c, tag) = seed(original);
    let (mut d, bind) = seed(next);
    assert_eq!(tag, bind);
    assert_eq!(c.root, d.root);
    assert_eq!(c.state.roots(), d.state.roots());
    let auction = |id| S(vec![b(id)]);
    let bid = |id, n| S(vec![b(id), N(n), fee()]);
    let mut id = ZERO32;
    let mut post = ZERO32;
    let mut charged = [0; 6];
    let mut deposit_fee = 0;
    let mut count = 0;
    let mut archive = Vec::new();
    let deadline = now + 2_100_000;
    for slot in (1..activation)
        .step_by(240)
        .chain([
            activation - 1,
            activation,
            activation + 1,
            activation + 24,
            activation + 25,
            activation + 26,
            activation + 46,
            activation + 71,
        ])
        .chain((240..=2880).step_by(240).map(|i| activation + i))
    {
        let orders = match slot.checked_sub(activation) {
            Some(0) => {
                let lot = sign(
                    &c,
                    slot,
                    1,
                    0x1422,
                    S(vec![
                        N(1),
                        b(W),
                        N(1),
                        N(0),
                        N(2),
                        N(100),
                        b(cur),
                        N(0),
                        N((now + 900_000).into()),
                        fee(),
                        b(tag),
                        N(0),
                    ]),
                    0,
                );
                let prior = c.sched.rules_at(activation - 1).unwrap();
                assert!(SignedTx::decode_admitted(&lot.bytes, prior).is_err());
                id = object_id(&lot.id, 0, 0x1721);
                vec![lot]
            }
            Some(1) => {
                let data = Value::Bytes([&[1, 0x55, 0x12, 32][..], &[9; 32]].concat());
                let offer =
                    sign(&c, slot, 1, actions::POST, S(vec![b([2; 32]), b([3; 32]), data, N(deadline.into())]), 0);
                post = object_id(&offer.id, 0, 0x1206);
                vec![offer]
            }
            Some(24) => vec![sign(&c, slot, 2, 0x1423, bid(id, 100), 0)],
            Some(25) => vec![sign(&c, slot, 1, 0x1423, bid(id, 111), chain_tx::codes::SELF_FILL)],
            Some(26) => vec![sign(&c, slot, 3, 0x1423, bid(id, 110), 0)],
            // The bid at +26 moved expiry to +46. At equality only settlement can proceed.
            Some(46) => {
                vec![sign(&c, slot, 2, 0x1423, bid(id, 121), 0x3437), sign(&c, slot, 4, 0x1424, auction(id), 0)]
            }
            _ => vec![],
        };
        let costs = story::receipt::ordered(&c, slot, &orders);
        let txs = orders.iter().map(|t| t.bytes.clone()).collect();
        let block = c.build(slot, Body { txs, ..Body::default() });
        archive.push((slot, block.block.encode(), block.root()));
        let first = c.apply(&block);
        let second = d.apply(&block);
        assert_eq!(first.results, second.results);
        assert_eq!(first.commitment.hash(), second.commitment.hash());
        assert_eq!(c.state.roots(), d.state.roots());
        record(&c, &archive.last().unwrap().1);
        assert_eq!(first.results.len(), orders.len());
        assert_eq!(costs.len(), orders.len());
        for ((t, result), cost) in orders.iter().zip(&first.results).zip(costs) {
            let at = c.sched.rules_at(slot).unwrap();
            let admitted = chain_tx::envelope::admit(&t.bytes, at).unwrap();
            assert_eq!((result.tx_id, result.ru_used), (t.id, cost));
            assert_eq!((admitted.tx_id, admitted.tx.op_type), (t.id, t.code));
            println!(
                "BLOCK_ACTION|ORDER|{slot}|{:04X}|{}|{:04X}|{}|{}|{}|{}|{}",
                t.code,
                admitted.tx.op_version,
                result.code,
                result.fee_paid,
                result.ru_used,
                chain_tx::hash::hex(&t.id),
                chain_tx::hash::hex(&c.root),
                at.version
            );
            assert_eq!(result.code, t.expected, "{:04X} slot {slot}", t.code);
            assert!(result.fee_paid > 0 && result.ru_used > 0);
            if t.code == actions::POST {
                deposit_fee = result.fee_paid
            } else {
                charged[t.signer as usize] += result.fee_paid
            }
            println!("ORDER|{slot}|{:04X}|{:04X}|{}|{}", t.code, result.code, result.fee_paid, result.ru_used);
            count += 1;
        }
        if slot == activation + 24 || slot == activation + 25 {
            assert_eq!(held_money::held(&c.state, &id, &cur).unwrap(), 200);
        }
        if slot == activation + 26 {
            assert_eq!(held_money::held(&c.state, &id, &cur).unwrap(), 220);
        }
        // Expiry is processed when its daily bucket closes.
        if slot == activation + 46 || slot == activation + 71 || slot == activation + 2640 {
            assert_eq!(held_money::held(&c.state, &post, &cur).unwrap(), 100_000_000_000_000_000);
        }
    }
    let cash = |i| money::balance(&c.state, HolderKind::Address, &addr(i), &cur).unwrap() + charged[i as usize];
    assert_eq!([cash(1), cash(2), cash(3), cash(4), cash(5)], [BAL + 198, BAL, BAL - 220, BAL, BAL + 22]);
    assert_eq!(typed::get::<Holding, _>(&c.state, &keys::holding(&W, 1, &addr(3))).unwrap().quantity, 2);
    assert_eq!(held_money::held(&c.state, &id, &cur).unwrap(), 0);
    assert_eq!(held_money::held(&c.state, &post, &cur).unwrap(), 0);
    assert_eq!(money::balance(&c.state, HolderKind::Principal, &person(1), &cur).unwrap() + deposit_fee, BAL);
    assert_eq!(count, 7);

    // A new reader has only the schedule, the same initial fixtures and the
    // ordered encoded blocks. Require every header and receipt commitment.
    let (mut restored, _) = seed(Schedule::action_clock(decode_schedule_file(&calendar).unwrap()));
    for (slot, bytes, root) in &archive {
        let m = chain_block::copy::match_bytes(bytes, &actions::NET, &restored.sched, &Keyed).unwrap();
        let a = verdict(chain_block::frame::apply_block(&restored.parent(), &m, *slot, &restored.inputs()).unwrap());
        restored.state.commit(a.prepared).unwrap();
        restored.lists.keep(&a.fixes);
        assert_eq!(m.root(), *root);
        assert_eq!(m.block().header.slot, *slot);
        restored.root = m.root();
        restored.slot = *slot;
        restored.height += 1;
        restored.beside = a.beside;
    }
    assert_eq!(restored.root, c.root);
    assert_eq!(restored.state.roots(), c.state.roots());
    println!("ARCHIVE|{}|{count}|{}", archive.len(), chain_tx::hash::hex(&c.root));
}
