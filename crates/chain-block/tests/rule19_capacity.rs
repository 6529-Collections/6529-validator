//! Rehearse a full mixed block on the preview clock. Check exact wire costs,
//! charged work and state on a second executor. Wall time is diagnostic only.
#![cfg(feature = "test-chain")]

use chain_block::{frame::Invalid, testing::*};
use chain_exec::{
    money,
    typed::{self, Asset, Pool, Swap},
};
use chain_state::keys::{self, HolderKind};
use chain_tx::{
    envelope::SignedTx,
    hash::{address_word, B32, ZERO32},
    header::TxHeader,
    ids::asset_fake6529,
    ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS},
    pool_ops::{self as po, state, PoolCreate, PoolSwap},
    rules::Rules,
    testing::Wallet,
};
use std::time::Instant;

#[path = "rule19_capacity/champion.rs"]
mod champion;
#[path = "rule19_capacity/devnet.rs"]
mod devnet;
#[path = "rule19_capacity/maintenance.rs"]
mod maintenance;

const ONE: u128 = 1_000_000_000_000_000_000;
/// A created asset, kind 2, which wallets 1 to 48 hold.
const MEME: B32 = [0x33; 32];
const FEE_BPS: u16 = 30;

fn w(i: u8) -> Wallet {
    Wallet::from_seed(&[b'p', i])
}

fn word(i: u8) -> B32 {
    address_word(&w(i).address())
}

fn chain() -> Chain {
    let mut c = Chain::new(sched(vec![]));
    // Keep a preceding day so linear vesting has a rule to read.
    // The second entry marks the preview on the synthetic logs clock.
    c.sched =
        sched(vec![chain_tx::schedule::Entry::new(
            1,
            Rules { system_work_bps: 1700, ..rules() }.params(),
            4,
            T0 + 4 * SLOT_MS,
        )])
        .map_rule_sets(|r| {
            if r.system_work_bps == 1700 {
                logs_clock(Rules::rule19_preview(NID))
            } else {
                r.clone()
            }
        });
    let meme = Asset {
        kind: 2,
        decimals: 18,
        cap: 21_000_000 * ONE,
        issued: 48_000 * ONE,
        burned: 0,
        controller: [0x52; 32],
        symbol: "MEME".into(),
    };
    typed::put(&mut c.state, &keys::asset(&MEME), &meme).unwrap();
    for i in 1..=48 {
        money::credit(&mut c.state, HolderKind::Address, &word(i), &asset_fake6529(), 1_000 * ONE).unwrap();
        money::credit(&mut c.state, HolderKind::Address, &word(i), &MEME, 1_000 * ONE).unwrap();
    }
    c
}

fn signed(i: u8, op: Op, slot: u64, max_work: u64) -> (Vec<u8>, B32) {
    signed_as(i, ZERO32, op, slot, max_work)
}

fn signed_as(i: u8, principal: B32, op: Op, slot: u64, max_work: u64) -> (Vec<u8>, B32) {
    signed_at(i, principal, op, slot, 0, max_work)
}

fn signed_at(i: u8, principal: B32, op: Op, slot: u64, nonce: u64, max_work: u64) -> (Vec<u8>, B32) {
    let wallet = w(i);
    let at = T0 + slot * SLOT_MS;
    let header = TxHeader {
        rule_version: 19,
        principal,
        key_type: 1,
        key_id: wallet.key_id(),
        nonce,
        not_before: at,
        expires_at: at + 60_000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work,
        tip_per_ru: 1_000_000_000,
        ..TxHeader::default()
    };
    let mut t = SignedTx {
        network_id: NID,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let id = t.tx_id().unwrap();
    t.signatures.push(wallet.entry(&id));
    (t.encode().unwrap(), id)
}

/// The signer cannot select a private schema by writing 19 in the header.
/// These rehearsal operations need the independent rule set at the block slot.
fn rehearsal_tx(raw: &[u8], active: &Rules, id: B32) -> SignedTx {
    use chain_tx::codes::{Reject, UNKNOWN_OP};
    let tx = SignedTx::decode_admitted(raw, active).unwrap();
    if tx.op_type == chain_tx::ops::code::ORDER_CREATE {
        // The order preceding a batch is an existing public wire form.
        assert_eq!(SignedTx::decode(raw).unwrap(), tx);
    } else {
        assert_eq!(SignedTx::decode(raw), Err(Reject::new(UNKNOWN_OP)));
        assert!(SignedTx::decode_admitted(raw, &rules()).is_err());
    }
    assert_eq!(tx.header.rule_version, active.version);
    assert_eq!(tx.network_id, active.network_id);
    assert_eq!(tx.encode().unwrap(), raw);
    assert_eq!(tx.tx_id().unwrap(), id);
    assert!(SignedTx::decode_admitted(&raw[..raw.len() - 1], active).is_err());
    tx
}

fn create(fee_bps: u16) -> Op {
    let fake = asset_fake6529();
    let (lo, hi) = if fake < MEME { (fake, MEME) } else { (MEME, fake) };

    let open = PoolCreate { asset_a: lo, asset_b: hi, amount_a: 100 * ONE, amount_b: 100 * ONE, fee_bps };
    Op::PoolCreate(open)
}

fn open(c: &mut Chain) -> (Owned, B32) {
    let (create, id) = signed(1, create(FEE_BPS), 4, 400_000);
    let b = c.build(4, Body { txs: vec![create], ..Body::default() });
    assert_eq!(c.apply(&b).results[0].code, 0);
    (b, po::pool_id(&id))
}

fn operation(i: u8, pool_id: B32) -> Op {
    if i.is_multiple_of(3) {
        Op::BalanceTransfer(BalanceTransfer {
            asset_id: MEME,
            amount: ONE,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: word(1),
            memo: ZERO32,
        })
    } else {
        Op::PoolSwap(PoolSwap {
            pool_id,
            asset_in: if i.is_multiple_of(2) { MEME } else { asset_fake6529() },
            amount_in: ONE,
            min_out: if i.is_multiple_of(7) { 10 * ONE } else { 1 },
        })
    }
}

fn account(c: &Chain, i: u8) -> u128 {
    money::balance(&c.state, HolderKind::Address, &word(i), &MEME).unwrap()
}

#[test]
fn mixed_capacity_and_replay() {
    let mut writer = chain();
    let (first, pool) = open(&mut writer);
    let txs: Vec<_> = (2..=48).map(|i| signed(i, operation(i, pool), 5, 400_000).0).collect();
    let prefix = |count: usize| Body { txs: txs[..count].to_vec(), ..Body::default() };
    let n = (1..=txs.len()).rev().find(|&k| writer.draft(5, prefix(k)).block.encoded_len() <= 16_384).unwrap();
    assert_eq!(n, 44);
    let too_big = writer.draft(5, prefix(n + 1));
    let before = writer.state.roots();
    assert_eq!(invalid_of(writer.run_draft(&too_big)), Invalid::Block(chain_block::validity::Invalid::TooLarge));
    let repeated = writer.draft(5, Body { txs: vec![txs[0].clone(); 2], ..Body::default() });
    assert!(matches!(invalid_of(writer.run_draft(&repeated)), Invalid::Tx { item: 1, .. }));
    assert_eq!(before, writer.state.roots());
    let b = writer.build(5, prefix(n));
    let a = writer.apply(&b);
    assert_eq!(a.results.len(), n);
    assert!(a.results.iter().all(|r| r.code == 0 && r.ru_used > 0 && r.ru_used <= 400_000), "{:?}", a.results);
    let mut reader = chain();
    reader.apply(&first);
    let start = Instant::now();
    let replay = reader.apply(&b);
    assert_eq!((b.block.encoded_len(), too_big.block.encoded_len()), (16_254, 16_614));
    let elapsed = start.elapsed();
    let work: u64 = a.results.iter().map(|r| r.ru_used).sum();
    assert_eq!(work, 8_301_000);
    assert_eq!(a.field13.iter().find(|r| r.resource == chain_econ::fees::RESOURCE_RU).unwrap().used, work);
    eprintln!(
        "mixed count={n} bytes={} next={} ru={work} replay={elapsed:?}",
        b.block.encoded_len(),
        too_big.block.encoded_len()
    );
    assert_eq!(a.results, replay.results);
    assert_eq!(writer.state.roots(), reader.state.roots());
    assert_eq!(writer.root, reader.root);
    let p = typed::get::<Pool, _>(&reader.state, &keys::pool(&pool)).unwrap();
    assert_eq!((p.held_a, p.held_b), (0, 0));
    let reserve = money::balance(&reader.state, HolderKind::PoolReserve, &pool, &MEME).unwrap();
    assert_eq!((1..=48).map(|i| account(&reader, i)).sum::<u128>() + reserve, 48_000 * ONE);
    assert_eq!(account(&reader, 1), (900 + (n as u128 + 1) / 3) * ONE);
    for i in 2..=n as u8 + 1 {
        if i % 3 == 0 {
            assert_eq!(account(&reader, i), 999 * ONE);
            continue;
        }
        let swap = typed::get::<Swap, _>(&reader.state, &keys::swap(&pool, &word(i))).unwrap();
        if i % 7 == 0 {
            assert_eq!((swap.state, swap.out, account(&reader, i)), (state::RETURNED, 0, 1000 * ONE));
        } else {
            assert_eq!(swap.state, state::CLEARED);
            assert!(swap.out > 0);
            assert_eq!(account(&reader, i), if i % 2 == 0 { 999 * ONE } else { 1000 * ONE + swap.out });
        }
    }
}

#[test]
fn exact_admission_and_failed_swap() {
    use chain_tx::{
        codes::Reject,
        work::{admission_bound_for_header, Stored},
    };

    let mut c = chain();
    let (_, pool) = open(&mut c);
    let full = || Op::PoolSwap(PoolSwap { pool_id: pool, asset_in: MEME, amount_in: 1000 * ONE, min_out: 1 });
    let offer = |work| signed(2, full(), 5, work).0;
    let (bytes, id) = signed(2, full(), 5, 400_000);
    let sample = rehearsal_tx(&bytes, c.sched.rules_at(5).unwrap(), id);
    let r = Rules::rule19_preview(NID);
    let floor =
        admission_bound_for_header(&full(), &sample.signatures, &r, false, &Stored::default(), &sample.header).unwrap();
    let proposal = |work| c.draft(5, Body { txs: vec![offer(work)], ..Body::default() });
    assert_eq!(
        invalid_of(c.run_draft(&proposal(floor - 1))),
        Invalid::Tx { item: 0, reject: Reject::header(0x1009, 14) }
    );
    let run = |work| verdict(c.run_draft(&proposal(work))).results[0];
    let success = run(400_000);
    assert_eq!(success.code, 0);
    let exact = success.ru_used;
    // Selling the full balance prepays a possible refund record.
    assert_eq!(exact, floor);
    assert_eq!(run(exact).code, 0);
    let excess = Op::PoolSwap(PoolSwap { pool_id: pool, asset_in: MEME, amount_in: 1000 * ONE + 1, min_out: 1 });
    let failed = c.build(5, Body { txs: vec![signed(2, excess, 5, exact).0], ..Body::default() });
    let before = typed::get::<Pool, _>(&c.state, &keys::pool(&pool)).unwrap();
    let a = c.apply(&failed);
    let result = a.results[0];
    assert_eq!(Reject { code: result.code, detail: result.detail }, Reject::field(0x1007, 3, 0));
    assert!(result.ru_used > 0 && result.ru_used <= exact);
    assert!(result.fee_paid > 0);
    assert_eq!(account(&c, 2), 1000 * ONE);
    assert_eq!(typed::get::<Pool, _>(&c.state, &keys::pool(&pool)).unwrap(), before);
    assert!(!chain_state::records::exists(&c.state, &keys::swap(&pool, &word(2))).unwrap());
    eprintln!("swap admission={floor} execution={exact} RU");
}

#[test]
fn exact_block_bytes() {
    use chain_block::validity::{check_size, Invalid::TooLarge};
    let mut c = chain();
    let (_, pool) = open(&mut c);
    // 624 bytes of framing plus 2 creates, 6 transfers and 36 swaps.
    let mut txs: Vec<_> = (2..=45)
        .map(|i| {
            let op = match i {
                2 | 3 => create(u16::from(i)),
                4..=9 => operation(3, pool),
                _ => operation(2, pool),
            };
            signed(i, op, 5, 400_000).0
        })
        .collect();
    let r = Rules::rule19_preview(NID);
    let b = c.build(5, Body { txs: txs.clone(), ..Body::default() });
    assert_eq!(b.block.encoded_len(), 16_384);
    assert_eq!(check_size(&b.block, &r), Ok(()));
    // Isolate the size predicate before structural checks.
    let mut padded = b.clone();
    padded.context().push(0);
    assert_eq!(padded.block.encoded_len(), 16_385);
    assert_eq!(check_size(&padded.block, &r), Err(TooLarge));
    // A complete, individually signed transaction changes the total by two.
    txs[8] = signed(10, create(10), 5, 400_000).0;
    let over = c.draft(5, Body { txs, ..Body::default() });
    assert_eq!(over.block.encoded_len(), 16_386);
    assert_eq!(invalid_of(c.run_draft(&over)), Invalid::Block(TooLarge));
    let a = c.apply(&b);
    assert_eq!(a.results.len(), 44);
    assert!(a.results.iter().all(|r| r.code == 0), "{:?}", a.results.iter().map(|r| r.code).collect::<Vec<_>>());
}

#[test]
fn mixed_delegates_return_on_both_replicas() {
    use chain_exec::wallet_delegates::{record, write_record};
    use chain_tx::wallet_delegates::{WalletDelegateRenounce, NOT_DELEGATE};
    let setup = || {
        let mut c = chain();
        for i in 2..=17 {
            write_record(&mut c.state, &w(i + 100).address(), w(i).address(), T0).unwrap();
        }
        c
    };
    let mut proposer = setup();
    let mut peer = setup();
    let (first, pool) = open(&mut proposer);
    peer.apply(&first);
    let mut txs = vec![];
    for i in 2..=17 {
        let leave = Op::WalletDelegateRenounce(WalletDelegateRenounce { wallet: w(i + 100).address() });
        txs.push(signed(i, leave, 5, 400_000).0);
        txs.push(signed(i + 16, operation(i + 16, pool), 5, 400_000).0);
    }
    let other = Op::WalletDelegateRenounce(WalletDelegateRenounce { wallet: w(102).address() });
    txs.push(signed(34, other, 5, 400_000).0);
    let b = proposer.build(5, Body { txs, ..Body::default() });
    let a = proposer.apply(&b);
    let replay = peer.apply(&b);
    assert_eq!(a.results, replay.results);
    assert_eq!(proposer.state.roots(), peer.state.roots());
    assert_eq!(a.results.len(), 33);
    assert!(a.results[..32].iter().all(|r| r.code == 0));
    assert_eq!(a.results[32].code, NOT_DELEGATE);
    for i in 2..=17 {
        let row = record(&peer.state, &w(i + 100).address()).unwrap().unwrap();
        assert_eq!((row.seq, row.delegate, row.set_at_ms), (2, [0; 20], T0 + 5 * SLOT_MS));
    }
    eprintln!(
        "mixed delegates bytes={} RU={}",
        b.block.encoded_len(),
        a.results.iter().map(|r| r.ru_used).sum::<u64>()
    );
}
