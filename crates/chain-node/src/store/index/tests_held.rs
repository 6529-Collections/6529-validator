//! Held credits in the index (extra.rs): matching a block's writes to its
//! transfers and claims, the maps and reads over them, the returns beside
//! an account's pages, the wallets bodies name, the side log `extra.log`
//! (an index without it, a mixed one, an orphan record, its compaction),
//! and what the maps cost in memory.

use std::collections::{BTreeMap, BTreeSet};

use chain_exec::typed::{Balance, Pending, PendingCount, Record};
use chain_state::keys::{self as k, HolderKind};
use chain_state::records;
use chain_state::state::Diff;
use chain_tx::ids;
use chain_tx::ops::IdentityJoin;

use super::codec::{self, Record as Rec};
use super::extra::{held_rows, named_of, BlockExtra, Made, Outputs, TxExtra};
use super::*;

const ONE: u128 = 1_000_000_000_000_000_000;

fn b32(n: u8) -> B32 {
    [n; 32]
}

/// An address word.
fn word(n: u8) -> B32 {
    let mut w = [0; 32];
    w[12..].fill(n);
    w
}

fn addr(n: u8) -> [u8; 20] {
    [n; 20]
}

fn asset() -> B32 {
    chain_tx::ids::asset_fake6529()
}

/// A successful BALANCE_TRANSFER at `position` from address `from`
/// (principal zero) to address `to`.
fn transfer(position: u32, tx: u8, from: u8, to: u8, amount: u128) -> IndexTx {
    IndexTx {
        position,
        tx_id: b32(tx),
        op_type: code::BALANCE_TRANSFER,
        principal: [0; 32],
        key_id: word(from),
        nonce_lane: 0,
        nonce: u64::from(position),
        max_fee: 7,
        transfer: Some(TransferBody { asset_id: asset(), amount, recipient_kind: 2, recipient: word(to) }),
        result: Some(TxOutcome { code: 0, detail: 0, fee_paid: 3, ru_used: 100 }),
    }
}

/// A successful PENDING_CLAIM at `position` by address `by`.
fn claim(position: u32, tx: u8, by: u8) -> IndexTx {
    IndexTx { op_type: code::PENDING_CLAIM, transfer: None, ..transfer(position, tx, by, by, 0) }
}

fn block(root: u8, parent: u8, height: u64, txs: Vec<IndexTx>, extra: BlockExtra) -> IndexBlock {
    IndexBlock {
        root: b32(root),
        parent: b32(parent),
        slot: height * 2,
        height,
        day: 20769,
        time_ms: 1_000 * height,
        proposer_key: b32(0x90),
        proposer_account: b32(0x91),
        txs,
        settled: Vec::new(),
        fixes: Vec::new(),
        auth: Vec::new(),
        faults: Vec::new(),
        credits: Vec::new(),
        executed: true,
        extra: extra.into(),
    }
}

fn made(id: B32, to: u8, amount: u128) -> Made {
    Made { pending_id: id, recipient: addr(to), amount, expires_ms: 9_000 }
}

/// Extra rows of credits made at positions, closings at positions, and
/// returns.
fn extra(made_at: Vec<(u32, Made)>, closed_at: Vec<(u32, Vec<B32>)>, returned: Vec<B32>) -> BlockExtra {
    let mut txs: BTreeMap<u32, TxExtra> = BTreeMap::new();
    for (p, m) in made_at {
        txs.entry(p).or_insert_with(|| TxExtra { position: p, ..TxExtra::default() }).made.push(m);
    }
    for (p, c) in closed_at {
        txs.entry(p).or_insert_with(|| TxExtra { position: p, ..TxExtra::default() }).closed = c;
    }
    BlockExtra { held_known: true, txs: txs.into_values().collect(), returned, ..BlockExtra::default() }
}

fn value<R: Record>(r: &R) -> Option<Vec<u8>> {
    Some(records::encode_value(R::FAMILY, r.to_fields()).unwrap())
}

/// A block's writes: credits created (`(sender, recipient, amount, id)`),
/// each sender's nextSeq after it, and Pending records deleted.
fn writes(created: &[(B32, [u8; 20], u128, B32)], next: &[(B32, u64)], deleted: &[B32]) -> Diff {
    let mut d = Diff::new();
    for (s, r, x, id) in created {
        d.insert(k::pending(id), value(&Pending { recipient: *r, sender: *s, expires_ms: 9_000 }));
        d.insert(k::balance(HolderKind::Pending, id, &asset()), value(&Balance { amount: *x }));
    }
    for (s, n) in next {
        d.insert(k::pending_count(PendingCount::SENDER, s), value(&PendingCount { open: 1, next_seq: *n }));
    }
    for id in deleted {
        d.insert(k::pending(id), None);
    }
    d
}

/// Each sender's nextSeq before the block, 0 for one not named.
fn seqs(before: Vec<(B32, u64)>) -> impl Fn(&B32) -> Option<u64> {
    move |s| Some(before.iter().find(|(x, _)| x == s).map_or(0, |(_, n)| *n))
}

/// Each sender's credits made in a block go to its transfers in position
/// order, a transfer whose credit landed at once taking none; a deleted
/// record goes to the successful claim that names it, else to the expiry.
#[test]
fn a_blocks_writes_give_each_transfer_its_credit_and_each_claim_its_items() {
    let (a, b) = (word(0xa1), word(0xb1));
    // a held credits 3 and 4 (nextSeq 5 after the block); b its 0th.
    let (a3, a4, b0) = (ids::pending_id(&a, 3), ids::pending_id(&a, 4), ids::pending_id(&b, 0));
    let (old, gone) = (b32(0x71), b32(0x72));
    let txs = vec![
        transfer(0, 0x10, 0xa1, 0xc1, ONE), // to a proven address: at once
        transfer(1, 0x11, 0xa1, 0xc2, 2 * ONE),
        transfer(2, 0x12, 0xb1, 0xc2, 5 * ONE),
        transfer(3, 0x13, 0xa1, 0xc3, 3 * ONE),
        claim(4, 0x14, 0xc9),
    ];
    let d = writes(
        &[(a, addr(0xc2), 2 * ONE, a3), (a, addr(0xc3), 3 * ONE, a4), (b, addr(0xc2), 5 * ONE, b0)],
        &[(a, 5), (b, 1)],
        &[old, gone],
    );
    let before = seqs(vec![(a, 3)]);
    let (m, closed, returned) = held_rows(&txs, &[(4, vec![old])], &[], &d, &before).expect("lines up");
    assert_eq!(m.keys().copied().collect::<Vec<_>>(), [1, 2, 3], "position 0 landed at once");
    assert_eq!(m[&1], vec![Made { pending_id: a3, recipient: addr(0xc2), amount: 2 * ONE, expires_ms: 9_000 }]);
    assert_eq!(m[&2][0].pending_id, b0);
    assert_eq!(m[&3][0].pending_id, a4);
    assert_eq!(closed, BTreeMap::from([(4, vec![old])]));
    assert_eq!(returned, vec![gone], "the expiry's");
    // A failed claim closes nothing: its item goes to the expiry.
    let mut failed = txs.clone();
    failed[4].result = Some(TxOutcome { code: 0x1009, detail: 0, fee_paid: 3, ru_used: 100 });
    let (_, closed, returned) = held_rows(&failed, &[(4, vec![old])], &[], &d, &before).unwrap();
    assert!(closed.is_empty() && returned == vec![old, gone]);
}

/// Must fail: a batch output held and claimed in the same block leaves the
/// block's held rows unknown, as a transfer's does. Seq 0 (to c2) made and
/// claimed shows only as a deletion; without the range from the sender's
/// count before the block, c3's seq 1 would read as the batch's only held
/// output and c2's as landed.
#[test]
fn a_batch_output_claimed_in_its_block_is_unknown() {
    let a = word(0xa1);
    let (a0, a1) = (ids::pending_id(&a, 0), ids::pending_id(&a, 1));
    let mut batch = transfer(0, 0x11, 0xa1, 0, 0);
    batch.op_type = code::BATCH_TRANSFER;
    batch.transfer = None;
    let txs = vec![batch, claim(1, 0x12, 0xc2)];
    let outs = vec![(addr(0xc2), ONE), (addr(0xc3), ONE)];
    let one = writes(&[(a, addr(0xc3), ONE, a1)], &[(a, 2)], &[a0]);
    assert_eq!(held_rows(&txs, &[(1, vec![a0])], &[(0, asset(), outs.clone())], &one, &seqs(vec![])), None);
    // Without the claim, both outputs held: each its own seq, in order.
    let both = writes(&[(a, addr(0xc2), ONE, a0), (a, addr(0xc3), ONE, a1)], &[(a, 2)], &[]);
    let (m, _, _) = held_rows(&txs[..1], &[], &[(0, asset(), outs)], &both, &seqs(vec![])).expect("lines up");
    assert_eq!(m[&0].iter().map(|x| x.pending_id).collect::<Vec<_>>(), [a0, a1]);
}

/// A batch's outputs take a sender's credits in output order, among its
/// transfers in position order; an output that landed takes none.
#[test]
fn a_batchs_outputs_take_their_credits_in_order() {
    let a = word(0xa1);
    let (a0, a1, a2) = (ids::pending_id(&a, 0), ids::pending_id(&a, 1), ids::pending_id(&a, 2));
    let mut batch = transfer(1, 0x11, 0xa1, 0, 0);
    batch.op_type = code::BATCH_TRANSFER;
    batch.transfer = None;
    let txs = vec![transfer(0, 0x10, 0xa1, 0xc1, ONE), batch, transfer(2, 0x12, 0xa1, 0xc4, ONE)];
    // The batch: c2 (held), c9 (proven: at once), c3 (held).
    let outs = vec![(addr(0xc2), 2 * ONE), (addr(0xc9), 5 * ONE), (addr(0xc3), 3 * ONE)];
    let d =
        writes(&[(a, addr(0xc1), ONE, a0), (a, addr(0xc2), 2 * ONE, a1), (a, addr(0xc3), 3 * ONE, a2)], &[(a, 3)], &[]);
    let (m, _, _) = held_rows(&txs, &[], &[(1, asset(), outs)], &d, &seqs(vec![])).expect("lines up");
    assert_eq!(m[&0].iter().map(|x| x.pending_id).collect::<Vec<_>>(), [a0]);
    assert_eq!(
        m[&1].iter().map(|x| (x.pending_id, x.recipient)).collect::<Vec<_>>(),
        [(a1, addr(0xc2)), (a2, addr(0xc3))]
    );
    assert!(!m.contains_key(&2), "the last transfer landed at once");
}

/// A BATCH_TRANSFER at `position` from address `from`, its outputs in the
/// block's extra rows.
fn batch_tx(position: u32, tx: u8, from: u8) -> IndexTx {
    IndexTx { op_type: code::BATCH_TRANSFER, transfer: None, ..transfer(position, tx, from, 0, 0) }
}

/// A batch's outputs part: `(recipient, amount)` each.
fn outputs(to: &[(u8, u128)]) -> Outputs {
    Outputs { asset: asset(), to: to.iter().map(|(n, x)| (word(*n), *x)).collect() }
}

/// A batch is listed under its sender and each recipient, failed or not,
/// as a transfer is (its outputs' part, from its bytes), once on an
/// account's page of every transaction, and leaves with its block; the
/// part round-trips with each output's amount.
#[test]
fn a_batch_is_listed_under_its_sender_and_recipients() {
    let batch = batch_tx(0, 0x30, 0xa1);
    let x = BlockExtra {
        txs: vec![TxExtra {
            position: 0,
            outputs: Some(Box::new(outputs(&[(0xc1, 2 * ONE), (0xc2, u128::MAX)]))),
            ..TxExtra::default()
        }],
        ..BlockExtra::default()
    };
    match codec::decode(&codec::encode(&Rec::Extra { root: b32(1), extra: x.clone() })) {
        Ok(Rec::Extra { extra, .. }) => assert_eq!(extra, x),
        other => panic!("{other:?}"),
    }
    let mut ix = Index::in_memory();
    let base = ix.map_entries();
    ix.kept(block(1, 0, 1, vec![batch.clone()], x.clone())).unwrap();
    let chain: BTreeSet<B32> = [b32(1), b32(2)].into();
    let one = vec![At { root: b32(1), position: 0 }];
    for r in [word(0xa1), word(0xc1), word(0xc2)] {
        assert_eq!(ix.transfers_of(&r, &chain), one);
        // The sender's signer row is the same place: it goes once.
        assert_eq!(ix.txs_page(&r, &chain, None, 10).0, one);
    }
    let mut failed = batch;
    failed.result = Some(TxOutcome { code: 0x1007, detail: 2 << 16, fee_paid: 3, ru_used: 100 });
    ix.kept(block(2, 1, 2, vec![failed], x)).unwrap();
    for r in [word(0xa1), word(0xc1)] {
        assert_eq!(ix.transfers_of(&r, &chain).len(), 2, "the failed batch too, as a failed transfer is");
    }
    ix.finalized(&[], &[b32(1), b32(2)]).unwrap();
    assert_eq!(ix.map_entries(), base);
}

/// The bytes alone give a batch's outputs, each with its amount: a block a
/// rebuild reads lists the batch with what each output paid, never 0.
#[test]
fn a_rebuilt_batch_has_its_amounts() {
    use chain_block::codec::{BlockBody, Section, SEC_TXS};
    use chain_tx::batch::{BatchOutput, BatchTransfer};
    let op = Op::BatchTransfer(BatchTransfer {
        asset_id: asset(),
        outputs: vec![BatchOutput { to: addr(0xc1), amount: 2 * ONE }, BatchOutput { to: addr(0xc2), amount: 7 }],
    });
    let header = chain_tx::TxHeader { key_type: 1, key_id: word(0xa1), ..chain_tx::TxHeader::default() };
    let tx = chain_tx::SignedTx {
        network_id: b32(0x0e),
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: Vec::new(),
    };
    let body = BlockBody { sections: vec![Section { id: SEC_TXS, items: vec![tx.encode().unwrap()] }] };
    let x = BlockExtra::from_body(&body);
    assert!(!x.held_known, "no held rows from bytes");
    assert_eq!(x.tx(0).and_then(|t| t.outputs.as_deref()), Some(&outputs(&[(0xc1, 2 * ONE), (0xc2, 7)])));
}

/// Must fail: where the writes and the transactions don't line up, the
/// block's held rows are unknown, never guessed.
#[test]
fn a_mismatch_is_never_guessed() {
    let a = word(0xa1);
    let a3 = ids::pending_id(&a, 3);
    let txs = vec![transfer(0, 0x10, 0xa1, 0xc2, 2 * ONE)];
    let before = seqs(vec![(a, 3)]);
    let good = writes(&[(a, addr(0xc2), 2 * ONE, a3)], &[(a, 4)], &[]);
    assert!(held_rows(&txs, &[], &[], &good, &before).is_some());
    // nextSeq one off: the created ID isn't pending_id(a, 4).
    let off = writes(&[(a, addr(0xc2), 2 * ONE, a3)], &[(a, 5)], &[]);
    assert_eq!(held_rows(&txs, &[], &[], &off, &before), None);
    // A credit with no transfer to take it (the amount differs).
    let other = writes(&[(a, addr(0xc2), ONE, a3)], &[(a, 4)], &[]);
    assert_eq!(held_rows(&txs, &[], &[], &other, &before), None);
    // No sender count in the writes.
    let no_count = writes(&[(a, addr(0xc2), 2 * ONE, a3)], &[], &[]);
    assert_eq!(held_rows(&txs, &[], &[], &no_count, &before), None);
    // A successful claim of an item the block didn't delete.
    assert_eq!(held_rows(&[claim(0, 0x20, 0xc2)], &[(0, vec![a3])], &[], &Diff::new(), &before), None);
    // A rebuilt block, and one whose matching failed: unknown, no rows.
    let unknown = BlockExtra::default();
    assert!(!unknown.held_known && unknown.txs.is_empty());
}

/// Must fail (the index judge's case): a credit made and claimed in the
/// same block is gone with its recipient and amount, so the block is
/// unknown, never guessed. Two equal transfers held as seqs 5 and 6, the
/// first claimed in the block, would otherwise give the first transfer
/// seq 6 and read the second landed; a sender whose every new credit was
/// claimed in the block shows no created record at all.
#[test]
fn a_credit_made_and_claimed_in_one_block_is_unknown() {
    let s = word(0xa1);
    let (s5, s6) = (ids::pending_id(&s, 5), ids::pending_id(&s, 6));
    let txs = vec![transfer(0, 0x10, 0xa1, 0xc2, ONE), transfer(1, 0x11, 0xa1, 0xc2, ONE), claim(2, 0x12, 0xc2)];
    let before = seqs(vec![(s, 5)]);
    // Seq 5 made and closed: only its deletion shows; seq 6 created.
    let one = writes(&[(s, addr(0xc2), ONE, s6)], &[(s, 7)], &[s5]);
    assert_eq!(held_rows(&txs, &[(2, vec![s5])], &[], &one, &before), None);
    // Every new credit claimed: no created record, the count moved on.
    let all = writes(&[], &[(s, 7)], &[s5, s6]);
    assert_eq!(held_rows(&txs, &[(2, vec![s5, s6])], &[], &all, &before), None);
    // The parent's count can't be read: unknown.
    let both = writes(&[(s, addr(0xc2), ONE, s5), (s, addr(0xc2), ONE, s6)], &[(s, 7)], &[]);
    assert_eq!(held_rows(&txs[..2], &[], &[], &both, &|_| None), None);
    // A count that went back, or a created record past the new seqs.
    assert_eq!(held_rows(&txs[..2], &[], &[], &both, &seqs(vec![(s, 8)])), None);
    assert_eq!(held_rows(&txs[..2], &[], &[], &both, &seqs(vec![(s, 6)])), None);
    // Without the claim, both made: each transfer its own seq.
    let (m, _, _) = held_rows(&txs[..2], &[], &[], &both, &before).expect("lines up");
    assert_eq!((m[&0][0].pending_id, m[&1][0].pending_id), (s5, s6));
}

/// The parent's count comes from the state the block ran over
/// (`Prepared::over_get`): over a parent whose sender count is at 5, the
/// block's credit is seq 5.
#[test]
fn the_parents_count_comes_from_the_prepared_state() {
    use chain_state::state::StateWrite;
    let s = word(0xa1);
    let key = k::pending_count(PendingCount::SENDER, &s);
    let mut base = chain_state::State::new();
    base.set(&key, value(&PendingCount { open: 0, next_seq: 5 }).unwrap()).unwrap();
    let s5 = ids::pending_id(&s, 5);
    let mut o = chain_state::Overlay::new(&base);
    for (key, v) in writes(&[(s, addr(0xc2), ONE, s5)], &[(s, 6)], &[]) {
        o.set(&key, v.unwrap()).unwrap();
    }
    let prepared = o.prepare().unwrap();
    assert_eq!(prepared.over_get(&key).unwrap(), value(&PendingCount { open: 0, next_seq: 5 }));
    let x = BlockExtra::kept(&BlockBody::default(), &[transfer(0, 0x10, 0xa1, 0xc2, ONE)], &prepared);
    assert!(x.held_known);
    assert_eq!(x.tx(0).map(|t| t.made[0].pending_id), Some(s5));
}

/// A crash during an append to extra.log leaves a torn last frame: open
/// cuts it away, keeps every whole record before it, and the block whose
/// record was torn reads its held rows unknown.
#[test]
fn open_cuts_a_torn_extra_log_tail() {
    let dir = tempdir("extra-torn");
    let x = extra(vec![(0, made(b32(0x61), 0xc2, ONE))], vec![], vec![]);
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        ix.kept(block(1, 0, 1, vec![transfer(0, 0x10, 0xa1, 0xc2, ONE)], x.clone())).unwrap();
    }
    let path = dir.join(disk::EXTRA);
    let whole = std::fs::read(&path).unwrap();
    let torn = super::disk::frame_for_test(&codec::encode(&Rec::Extra { root: b32(2), extra: x.clone() }));
    let mut bytes = whole.clone();
    bytes.extend_from_slice(&torn[..torn.len() - 5]);
    std::fs::write(&path, &bytes).unwrap();
    let (ix, opened) = Index::open(&dir).unwrap();
    assert_eq!(opened.cut, vec![(disk::EXTRA, (torn.len() - 5) as u64)]);
    assert!(!opened.extra_damaged);
    assert_eq!(std::fs::read(&path).unwrap(), whole, "cut back to its whole records");
    assert!(ix.held_known(&b32(1)), "the whole record before it");
    drop(ix);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An empty or reversed range of heights reads no returns, never a panic.
#[test]
fn returns_of_an_empty_range_is_empty() {
    use std::ops::Bound::{Excluded, Included};
    let ix = Index::in_memory();
    let chain: BTreeSet<B32> = BTreeSet::new();
    for r in
        [(Excluded(5), Excluded(5)), (Included(6), Excluded(5)), (Included(6), Included(5)), (Excluded(5), Included(5))]
    {
        assert!(ix.returns_of(&word(0xa1), &chain, r).is_empty());
    }
}

/// Made, claimed and returned through the maps, on the reader's chain.
#[test]
fn a_credit_made_claimed_and_returned_reads_back() {
    let (a, c) = (word(0xa1), word(0xc2));
    let (id1, id2) = (b32(0x51), b32(0x52));
    let mut ix = Index::in_memory();
    let b1 = block(
        1,
        0,
        1,
        vec![transfer(0, 0x10, 0xa1, 0xc2, 2 * ONE), transfer(1, 0x11, 0xa1, 0xc3, ONE)],
        extra(vec![(0, made(id1, 0xc2, 2 * ONE)), (1, made(id2, 0xc3, ONE))], vec![], vec![]),
    );
    ix.kept(b1).unwrap();
    ix.kept(block(2, 1, 2, vec![claim(0, 0x20, 0xc2)], extra(vec![], vec![(0, vec![id1])], vec![]))).unwrap();
    ix.kept(block(3, 2, 3, vec![], extra(vec![], vec![], vec![id2]))).unwrap();
    let chain: BTreeSet<B32> = [b32(1), b32(2), b32(3)].into();
    let mine: Vec<B32> = ix.held_of(&a, &chain).map(|(_, _, m)| m.pending_id).collect();
    assert_eq!(mine, [id2, id1], "the sender's, newest first (position 1 above 0)");
    let theirs: Vec<B32> = ix.held_of(&c, &chain).map(|(_, _, m)| m.pending_id).collect();
    assert_eq!(theirs, [id1], "the recipient's");
    let (b, tx, m) = ix.held_made(&id1, &chain).unwrap();
    assert_eq!((b.height, tx.tx_id, m.amount), (1, b32(0x10), 2 * ONE));
    let (cb, by) = ix.held_closed(&id1, &chain).unwrap();
    assert_eq!((cb.height, by.map(|t| t.tx_id)), (2, Some(b32(0x20))), "claimed");
    let (rb, by) = ix.held_closed(&id2, &chain).unwrap();
    assert_eq!((rb.height, by.is_none()), (3, true), "returned");
    let back = ix.returns_of(&a, &chain, (Bound::Unbounded, Bound::Unbounded));
    assert_eq!(back.iter().map(|(b, id)| (b.height, *id)).collect::<Vec<_>>(), [(3, id2)]);
    assert!(ix.returns_of(&c, &chain, (Bound::Unbounded, Bound::Unbounded)).is_empty(), "under the sender");
    // A reader whose chain doesn't hold block 2 sees id1 waiting.
    let short: BTreeSet<B32> = [b32(1)].into();
    assert!(ix.held_closed(&id1, &short).is_none());
    // A final block with only a return keeps its rows.
    ix.finalized(&[b32(1), b32(2), b32(3)], &[]).unwrap();
    assert!(ix.held_closed(&id2, &BTreeSet::new()).is_some());
    assert!(ix.held_known(&b32(3)));
}

/// The same pendingId made on two branches: each reader sees its own; the
/// pruned branch's rows leave.
#[test]
fn the_same_id_made_on_two_branches() {
    let id = b32(0x51);
    let mut ix = Index::in_memory();
    let base = ix.map_entries();
    let left =
        block(2, 1, 2, vec![transfer(0, 0x10, 0xa1, 0xc2, ONE)], extra(vec![(0, made(id, 0xc2, ONE))], vec![], vec![]));
    let right = block(
        3,
        1,
        2,
        vec![transfer(0, 0x11, 0xa1, 0xc4, 4 * ONE)],
        extra(vec![(0, made(id, 0xc4, 4 * ONE))], vec![], vec![]),
    );
    ix.kept(left).unwrap();
    ix.kept(right).unwrap();
    let (l, r): (BTreeSet<B32>, BTreeSet<B32>) = ([b32(2)].into(), [b32(3)].into());
    assert_eq!(ix.held_made(&id, &l).map(|(_, t, m)| (t.tx_id, m.amount)), Some((b32(0x10), ONE)));
    assert_eq!(ix.held_made(&id, &r).map(|(_, t, m)| (t.tx_id, m.amount)), Some((b32(0x11), 4 * ONE)));
    assert_eq!(ix.held_of(&word(0xc4), &l).count(), 0, "the other branch's recipient");
    ix.finalized(&[b32(2)], &[b32(3)]).unwrap();
    assert_eq!(ix.held_made(&id, &BTreeSet::new()).map(|(_, t, _)| t.tx_id), Some(b32(0x10)));
    assert_eq!(ix.held_of(&word(0xc4), &BTreeSet::new()).count(), 0);
    // Pruning the rest takes every held row with it.
    let mut ix = Index::in_memory();
    ix.kept(block(
        2,
        1,
        2,
        vec![transfer(0, 0x10, 0xa1, 0xc2, ONE)],
        extra(vec![(0, made(id, 0xc2, ONE))], vec![], vec![]),
    ))
    .unwrap();
    ix.kept(block(3, 2, 3, vec![], extra(vec![], vec![], vec![id]))).unwrap();
    assert!(ix.map_entries() > base);
    ix.finalized(&[], &[b32(2), b32(3)]).unwrap();
    assert_eq!(ix.map_entries(), base, "no held row outlives its block");
}

/// A return is on exactly one page of an account's list: the page whose
/// rows reach its block's height (a return at the cursor's height went
/// with the page before; one at the oldest row's height goes with this
/// one), every one below on the last page.
#[test]
fn each_return_is_on_exactly_one_page() {
    let s = word(0xa1);
    let (m1, m2, m4) = (b32(0x51), b32(0x52), b32(0x54));
    let mut ix = Index::in_memory();
    let t = |p, tx, to| transfer(p, tx, 0xa1, to, ONE);
    ix.kept(block(1, 0, 1, vec![t(0, 0x10, 0xc1)], extra(vec![(0, made(m1, 0xc1, ONE))], vec![], vec![]))).unwrap();
    // Height 2: a row and a return.
    ix.kept(block(2, 1, 2, vec![t(0, 0x11, 0xc2)], extra(vec![(0, made(m2, 0xc2, ONE))], vec![], vec![m1]))).unwrap();
    ix.kept(block(3, 2, 3, vec![], extra(vec![], vec![], vec![m2]))).unwrap();
    ix.kept(block(4, 3, 4, vec![t(0, 0x13, 0xc4)], extra(vec![(0, made(m4, 0xc4, ONE))], vec![], vec![]))).unwrap();
    ix.kept(block(5, 4, 5, vec![t(0, 0x14, 0xc5)], BlockExtra { held_known: true, ..BlockExtra::default() })).unwrap();
    // Height 6: the newest row and a return.
    ix.kept(block(6, 5, 6, vec![t(0, 0x15, 0xc6)], extra(vec![], vec![], vec![m4]))).unwrap();
    let chain: BTreeSet<B32> = (1..=6).map(b32).collect();
    for limit in 1..=6 {
        let (mut seen, mut cursor) = (Vec::new(), None);
        loop {
            let (rows, more) = ix.txs_page(&s, &chain, cursor, limit);
            seen.extend(ix.returns_for_page(&s, &chain, cursor, &rows, more).into_iter().map(|(b, id)| (b.height, id)));
            match (more, rows.last()) {
                (true, Some(at)) => cursor = ix.place_of(&ix.tx_at(at).unwrap().1.tx_id),
                _ => break,
            }
        }
        assert_eq!(seen, [(6, m4), (3, m2), (2, m1)], "limit {limit}: each once, newest first");
    }
    // The first page of two rows (heights 6 and 5) takes the return at 6;
    // the next (cursor at height 5) none above it.
    let (rows, more) = ix.txs_page(&s, &chain, None, 2);
    let first: Vec<u64> = ix.returns_for_page(&s, &chain, None, &rows, more).iter().map(|(b, _)| b.height).collect();
    assert_eq!(first, [6]);
}

/// IDENTITY_JOIN's and IDENTITY_REMOVE's wallet are listed under
/// `by_signer` beside the signer, and leave with their block.
#[test]
fn a_wallet_a_body_names_is_listed() {
    assert_eq!(named_of(&Op::IdentityJoin(IdentityJoin { wallet: addr(0xd1) })), vec![word(0xd1)]);
    assert_eq!(named_of(&Op::IdentityRemove(chain_tx::ops::IdentityRemove { wallet: addr(0xd2) })), vec![word(0xd2)]);
    assert!(named_of(&Op::IdentityLeave).is_empty(), "the leaving wallet is the signer");
    let join = IndexTx { op_type: code::IDENTITY_JOIN, principal: b32(0xe1), transfer: None, ..claim(0, 0x30, 0xa1) };
    let x = BlockExtra {
        txs: vec![TxExtra { position: 0, named: vec![word(0xd1)], ..TxExtra::default() }],
        ..BlockExtra::default()
    };
    let mut ix = Index::in_memory();
    ix.kept(block(1, 0, 1, vec![join], x)).unwrap();
    let chain: BTreeSet<B32> = [b32(1)].into();
    assert_eq!(ix.txs_page(&word(0xd1), &chain, None, 10).0.len(), 1, "under the joining wallet");
    ix.finalized(&[], &[b32(1)]).unwrap();
    assert!(!ix.knows_account(&word(0xd1)));
}

/// FEE_SPONSOR_SET's beneficiaries (P61 "Fee sponsors") are listed under
/// `by_signer` beside the sponsor, a wallet by its address word and an
/// identity by its ID, so each finds the allowances set for it.
#[test]
fn a_sponsorships_beneficiaries_are_listed() {
    use chain_tx::sponsor::{member, FeeSponsorSet};
    use chain_tx::wave_ops::Member;
    let set = FeeSponsorSet {
        beneficiaries: vec![
            Member { kind: member::ADDRESS, value: word(0xd3) },
            Member { kind: member::PRINCIPAL, value: b32(0xe2) },
        ],
        ops: vec![code::BALANCE_TRANSFER],
        per_action_cap: 1,
        per_beneficiary_cap: 0,
        total_cap: 1,
        per_beneficiary_day_cap: 0,
        per_beneficiary_day_fail_cap: 0,
        flags: 0,
        expires_at: 1,
    };
    assert_eq!(named_of(&Op::FeeSponsorSet(Box::new(set))), vec![word(0xd3), b32(0xe2)]);
    let row = IndexTx { op_type: code::FEE_SPONSOR_SET, principal: [0; 32], transfer: None, ..claim(0, 0x31, 0xa2) };
    let x = BlockExtra {
        txs: vec![TxExtra { position: 0, named: vec![word(0xd3), b32(0xe2)], ..TxExtra::default() }],
        ..BlockExtra::default()
    };
    let mut ix = Index::in_memory();
    ix.kept(block(1, 0, 1, vec![row], x)).unwrap();
    let chain: BTreeSet<B32> = [b32(1)].into();
    for k in [word(0xd3), b32(0xe2), word(0xa2)] {
        assert_eq!(ix.txs_page(&k, &chain, None, 10).0.len(), 1, "under each beneficiary and the sponsor");
    }
}

/// An ESCROW_CREATE's parties (P61 "Escrow"): its controller as the body
/// holds it, an address word or an identity's ID, each payee and a
/// non-zero `refundTo`, each once; a prize names no controller and no
/// payee. The index lists the create under each and its signer, the
/// funder.
#[test]
fn an_escrows_parties_are_listed() {
    use chain_tx::escrow::{controller, EscrowCreate, EscrowPayout};
    let pay = |payee: u8| EscrowPayout { rank: 0, payee: addr(payee), amount: 1 };
    let held = EscrowCreate {
        template: 1,
        controller_kind: controller::ADDRESS,
        controller: word(0xc1),
        payouts: vec![pay(0xb1), pay(0xb2), pay(0xb1)],
        ..EscrowCreate::default()
    };
    assert_eq!(named_of(&Op::EscrowCreate(Box::new(held))), vec![word(0xc1), word(0xb1), word(0xb2)]);
    let by_identity = EscrowCreate {
        template: 1,
        controller_kind: controller::PRINCIPAL,
        controller: b32(0xe3),
        refund_to: addr(0x99),
        payouts: vec![pay(0xc1)],
        ..EscrowCreate::default()
    };
    let named = named_of(&Op::EscrowCreate(Box::new(by_identity)));
    assert_eq!(named, vec![b32(0xe3), word(0xc1), word(0x99)]);
    let prize = EscrowCreate {
        template: 2,
        controller_kind: controller::NONE,
        payouts: vec![EscrowPayout { rank: 1, payee: [0; 20], amount: 1 }],
        ..EscrowCreate::default()
    };
    assert!(named_of(&Op::EscrowCreate(Box::new(prize))).is_empty());
    let row = IndexTx { op_type: code::ESCROW_CREATE, principal: [0; 32], transfer: None, ..claim(0, 0x32, 0xf1) };
    let x = BlockExtra { txs: vec![TxExtra { position: 0, named, ..TxExtra::default() }], ..BlockExtra::default() };
    let mut ix = Index::in_memory();
    ix.kept(block(1, 0, 1, vec![row], x)).unwrap();
    let chain: BTreeSet<B32> = [b32(1)].into();
    for k in [b32(0xe3), word(0xc1), word(0x99), word(0xf1)] {
        assert_eq!(ix.txs_page(&k, &chain, None, 10).0.len(), 1, "under each party and the funder");
    }
}

/// A rebuild takes the accounts the bytes name and a batch's outputs, as
/// this release reads them (`BlockExtra::from_body`), and only execution's
/// rows from the block's old extra.log record: held rows, fee payers, their
/// two flags and parts a later release wrote. An old record from a release
/// that named fewer accounts (an ESCROW_CREATE's parties at position 0)
/// lists them after the rebuild, a name the bytes no longer give goes, and
/// a batch's outputs are the bytes' (position 4), its held rows the old
/// record's.
#[test]
fn a_rebuild_names_the_bodys_accounts_and_keeps_executions_rows() {
    use super::extra::FeePaid;
    let paid = Some(FeePaid { mode: 1, sponsor: addr(0x5b), allowance_id: Some(b32(0xa1)) });
    let body = BlockExtra {
        txs: vec![
            TxExtra { position: 0, named: vec![word(0xc1), word(0xb1)], ..TxExtra::default() },
            TxExtra { position: 2, named: vec![word(0xd3)], ..TxExtra::default() },
            TxExtra {
                position: 4,
                outputs: Some(Box::new(outputs(&[(0xc5, ONE), (0xc6, 2 * ONE)]))),
                ..TxExtra::default()
            },
        ],
        ..BlockExtra::default()
    };
    let made_at_1 = vec![made(b32(0x61), 0xc2, ONE)];
    let made_at_4 = vec![made(b32(0x64), 0xc6, 2 * ONE)];
    let old = BlockExtra {
        held_known: true,
        txs: vec![
            TxExtra { position: 0, fee_paid: paid, ..TxExtra::default() },
            TxExtra { position: 1, made: made_at_1.clone(), ..TxExtra::default() },
            TxExtra { position: 2, named: vec![word(0xd3)], ..TxExtra::default() },
            TxExtra { position: 3, closed: vec![b32(0x62)], named: vec![word(0xee)], ..TxExtra::default() },
            TxExtra {
                position: 4,
                made: made_at_4.clone(),
                outputs: Some(Box::new(outputs(&[(0xc7, ONE)]))),
                ..TxExtra::default()
            },
        ],
        returned: vec![b32(0x63)],
        fee_payers_known: true,
        other_parts: vec![(9, vec![1, 2])],
    };
    let want = BlockExtra {
        held_known: true,
        txs: vec![
            TxExtra { position: 0, named: vec![word(0xc1), word(0xb1)], fee_paid: paid, ..TxExtra::default() },
            TxExtra { position: 1, made: made_at_1, ..TxExtra::default() },
            TxExtra { position: 2, named: vec![word(0xd3)], ..TxExtra::default() },
            TxExtra { position: 3, closed: vec![b32(0x62)], ..TxExtra::default() },
            TxExtra {
                position: 4,
                made: made_at_4,
                outputs: Some(Box::new(outputs(&[(0xc5, ONE), (0xc6, 2 * ONE)]))),
                ..TxExtra::default()
            },
        ],
        returned: vec![b32(0x63)],
        fee_payers_known: true,
        other_parts: vec![(9, vec![1, 2])],
    };
    assert_eq!(BlockExtra::rebuilt(&body, old), want);
    // A block whose old record held nothing but names: the body's alone.
    let stale = BlockExtra {
        txs: vec![TxExtra { position: 0, named: vec![word(0xc1)], ..TxExtra::default() }],
        ..BlockExtra::default()
    };
    assert_eq!(BlockExtra::rebuilt(&body, stale), body);
}

/// The Extra record's parts: each round-trips, a block's fee payers read
/// unknown without their part, and a part a later release adds goes
/// through unread and is written back as it came.
#[test]
fn the_extra_record_is_tagged_parts() {
    use super::extra::FeePaid;
    let mut x = extra(vec![(0, made(b32(0x51), 0xc2, ONE))], vec![(2, vec![b32(0x52)])], vec![b32(0x53)]);
    x.txs.push(TxExtra { position: 3, named: vec![word(0xd1)], ..TxExtra::default() });
    let rt = |x: &BlockExtra| match codec::decode(&codec::encode(&Rec::Extra { root: b32(1), extra: x.clone() })) {
        Ok(Rec::Extra { extra, .. }) => extra,
        other => panic!("{other:?}"),
    };
    assert_eq!(rt(&x), x);
    assert!(!rt(&x).fee_payers_known, "no fees part: unknown");
    let paid = FeePaid { mode: 2, sponsor: addr(0xe5), allowance_id: Some(b32(0x77)) };
    x.fee_payers_known = true;
    x.txs[0].fee_paid = Some(paid);
    x.txs.push(TxExtra { position: 4, fee_paid: Some(FeePaid { allowance_id: None, ..paid }), ..TxExtra::default() });
    assert_eq!(rt(&x), x);
    // A batch's outputs (rule version 18): each address and amount, in the
    // body's order, beside a row's other parts or alone.
    x.txs[3].outputs = Some(Box::new(outputs(&[(0xc6, u128::MAX), (0xc5, ONE)])));
    x.txs.push(TxExtra { position: 5, outputs: Some(Box::new(outputs(&[(0xc7, 2 * ONE)]))), ..TxExtra::default() });
    assert_eq!(rt(&x), x);
    // A part this release doesn't know (tag 9), after the known ones.
    let mut bytes = codec::encode(&Rec::Extra { root: b32(1), extra: x.clone() });
    let count_at = 2 + 32;
    let n = u32::from_be_bytes(bytes[count_at..count_at + 4].try_into().unwrap());
    bytes[count_at..count_at + 4].copy_from_slice(&(n + 1).to_be_bytes());
    bytes.extend_from_slice(&[9, 0, 0, 0, 3, 0xaa, 0xbb, 0xcc]);
    let Ok(Rec::Extra { extra: later, .. }) = codec::decode(&bytes) else { panic!("a later part") };
    assert_eq!(later.other_parts, vec![(9, vec![0xaa, 0xbb, 0xcc])]);
    assert_eq!(BlockExtra { other_parts: vec![], ..later.clone() }, x);
    assert_eq!(codec::encode(&Rec::Extra { root: b32(1), extra: later }), bytes, "written back as it came");
    // A part twice is damage.
    let mut twice =
        codec::encode(&Rec::Extra { root: b32(1), extra: BlockExtra { held_known: true, ..BlockExtra::default() } });
    twice[count_at..count_at + 4].copy_from_slice(&2u32.to_be_bytes());
    let part = twice[count_at + 4..].to_vec();
    twice.extend_from_slice(&part);
    assert!(codec::decode(&twice).is_err());
}

/// A kept block's fee payers, as execution gives them (`Applied::fee_payers`,
/// chain-block's test of a block with every case): a mode-1 transfer the
/// allowance paid, a mode-1 failure its second payer paid (no entry), a
/// mode-2 transfer and a mode-3 one. Each sponsored row names its payer
/// beside the held rows, the rest none, and the part round-trips; a block
/// with no sponsored fee still reads known.
#[test]
fn a_kept_blocks_fee_payers_name_who_paid() {
    use chain_block::frame::FeePayer;

    use super::extra::FeePaid;
    let mut x = extra(vec![(2, made(b32(0x51), 0xc2, ONE))], vec![], vec![]);
    let payers = [
        (0, FeePayer { mode: 1, sponsor: addr(0xe5), allowance_id: Some(b32(0x77)) }),
        (2, FeePayer { mode: 2, sponsor: addr(0xe6), allowance_id: None }),
    ];
    x.fee_payers(&payers);
    assert!(x.fee_payers_known);
    let paid = |p: u32| x.tx(p).and_then(|t| t.fee_paid);
    assert_eq!(paid(0), Some(FeePaid { mode: 1, sponsor: addr(0xe5), allowance_id: Some(b32(0x77)) }));
    assert_eq!((paid(1), paid(3)), (None, None), "the second payer's and mode 3's");
    assert_eq!(paid(2), Some(FeePaid { mode: 2, sponsor: addr(0xe6), allowance_id: None }));
    assert_eq!(x.tx(2).map(|t| t.made.len()), Some(1), "beside its held credit");
    let positions: Vec<u32> = x.txs.iter().map(|t| t.position).collect();
    assert_eq!(positions, [0, 2], "in position order");
    let rt = match codec::decode(&codec::encode(&Rec::Extra { root: b32(1), extra: x.clone() })) {
        Ok(Rec::Extra { extra, .. }) => extra,
        other => panic!("{other:?}"),
    };
    assert_eq!(rt, x);
    let mut none = BlockExtra::default();
    none.fee_payers(&[]);
    assert!(none.fee_payers_known && none.txs.is_empty() && !none.is_empty());
}

fn tempdir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("chain-node-index-held-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn held_block(root: u8, parent: u8, height: u64, id: u8) -> IndexBlock {
    block(
        root,
        parent,
        height,
        vec![transfer(0, root, 0xa1, 0xc2, ONE)],
        extra(vec![(0, made(b32(id), 0xc2, ONE))], vec![], vec![]),
    )
}

/// The extra rows survive a reopen; an index written without extra.log (a
/// release before it) opens with held rows unknown, no rebuild.
#[test]
fn extra_log_reopens_and_its_absence_reads_unknown() {
    let dir = tempdir("reopen");
    {
        let (mut ix, opened) = Index::open(&dir).unwrap();
        assert!(opened.created);
        ix.kept(held_block(1, 0, 1, 0x51)).unwrap();
        ix.kept(held_block(2, 1, 2, 0x52)).unwrap();
    }
    let chain: BTreeSet<B32> = [b32(1), b32(2)].into();
    {
        let (ix, _) = Index::open(&dir).unwrap();
        assert!(ix.held_known(&b32(1)) && ix.held_made(&b32(0x52), &chain).is_some());
    }
    std::fs::remove_file(dir.join(disk::EXTRA)).unwrap();
    let (ix, opened) = Index::open(&dir).unwrap();
    assert!(!opened.extra_damaged && !opened.extra_compacted);
    assert!(ix.block(&b32(1)).is_some(), "the blocks read as before");
    assert!(!ix.held_known(&b32(1)) && ix.held_made(&b32(0x51), &chain).is_none(), "held unknown");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A mixed index: blocks a release before extra.log kept (no Extra record)
/// beside blocks with one.
#[test]
fn a_mixed_index_reads_each_block_as_written() {
    let dir = tempdir("mixed");
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        // As an older release kept it: no extra rows, so no Extra record.
        ix.kept(block(1, 0, 1, vec![transfer(0, 0x10, 0xa1, 0xc2, ONE)], BlockExtra::default())).unwrap();
        ix.kept(held_block(2, 1, 2, 0x52)).unwrap();
    }
    let (ix, _) = Index::open(&dir).unwrap();
    assert!(!ix.held_known(&b32(1)) && ix.held_known(&b32(2)));
    assert_eq!(disk::read_extra(&dir.join(disk::EXTRA)).unwrap().by_root.len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// An Extra record with no block (a crash between the two appends, or a
/// pruned block) is ignored on open; past EXTRA_COMPACT_AT of them the log
/// is written again from the blocks the index holds, a later release's
/// records kept.
#[test]
fn an_orphan_extra_is_ignored_and_compacted_away() {
    let dir = tempdir("orphan");
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        ix.kept(held_block(1, 0, 1, 0x51)).unwrap();
    }
    let append = |records: &[Vec<u8>]| {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(dir.join(disk::EXTRA)).unwrap();
        for r in records {
            f.write_all(&disk::frame_for_test(r)).unwrap();
        }
    };
    let orphan = |n: u8| {
        codec::encode(&Rec::Extra { root: [n; 32], extra: extra(vec![(0, made(b32(n), 0xc2, ONE))], vec![], vec![]) })
    };
    append(&[orphan(0xf0)]);
    let chain: BTreeSet<B32> = [b32(1)].into();
    {
        let (ix, opened) = Index::open(&dir).unwrap();
        assert!(!opened.extra_compacted, "one orphan stays until compaction");
        assert!(ix.held_made(&b32(0xf0), &BTreeSet::from([b32(0xf0)])).is_none(), "ignored");
        assert!(ix.held_made(&b32(0x51), &chain).is_some());
    }
    // A later release's record (version 2) and enough orphans to compact.
    let mut later = vec![codec::KIND_EXTRA, 2];
    later.extend_from_slice(&[7; 40]);
    let many: Vec<Vec<u8>> = (0..disk::EXTRA_COMPACT_AT as u8).map(|i| orphan(0x80 + (i % 0x70))).collect();
    append(&[later.clone()]);
    append(&many);
    {
        let (ix, opened) = Index::open(&dir).unwrap();
        assert!(opened.extra_compacted);
        assert!(ix.held_made(&b32(0x51), &chain).is_some());
    }
    let read = disk::read_extra(&dir.join(disk::EXTRA)).unwrap();
    assert_eq!(read.by_root.keys().copied().collect::<Vec<_>>(), [b32(1)], "only the block it holds");
    assert_eq!(read.others, vec![later], "a later release's record goes over unchanged");
    let _ = std::fs::remove_dir_all(&dir);
}

/// This process's resident memory in bytes, from Linux's /proc; `None`
/// elsewhere.
fn resident() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * 4096)
}

/// An index of `blocks` blocks from `make`, and what it grew the process
/// by: each block made as it goes in, so its own rows count too.
fn measured(blocks: u32, make: impl Fn(u32) -> IndexBlock) -> Option<(Index, u64)> {
    let r0 = resident()?;
    let mut ix = Index::in_memory();
    for b in 0..blocks {
        ix.kept(make(b)).unwrap();
    }
    Some((ix, resident()?.saturating_sub(r0)))
}

/// Root `b` of a measurement's blocks.
fn nth_root(b: u32) -> B32 {
    let mut root = [0x5b; 32];
    root[..4].copy_from_slice(&b.to_be_bytes());
    root
}

/// What the held maps cost: an index of 250,000 held transfers against
/// the same index without held rows. Run by hand on Linux, alone, as the
/// figure is the process's:
/// `cargo test -p chain-node --lib held_memory -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, run by hand on Linux"]
fn held_memory() {
    const BLOCKS: u32 = 2_500;
    const PER_BLOCK: u32 = 100;
    let n = u64::from(BLOCKS * PER_BLOCK);
    let make = |held: bool| {
        move |b: u32| {
            let (mut txs, mut x) = (Vec::new(), BlockExtra { held_known: held, ..BlockExtra::default() });
            for p in 0..PER_BLOCK {
                let i = b * PER_BLOCK + p;
                let mut t = transfer(p, 0, 0xa1, 0xc2, ONE);
                t.tx_id[..4].copy_from_slice(&i.to_be_bytes());
                let mut to = [0xc2; 20];
                to[..4].copy_from_slice(&i.to_be_bytes());
                t.transfer.as_mut().unwrap().recipient = chain_tx::hash::address_word(&to);
                let mut id = [0x77; 32];
                id[..4].copy_from_slice(&i.to_be_bytes());
                if held {
                    x.txs.push(TxExtra {
                        position: p,
                        made: vec![Made { pending_id: id, recipient: to, amount: ONE, expires_ms: 9 }],
                        ..TxExtra::default()
                    });
                }
                txs.push(t);
            }
            IndexBlock { root: nth_root(b), ..block(0, 0, u64::from(b) + 1, txs, x) }
        }
    };
    let Some((_a, without)) = measured(BLOCKS, make(false)) else {
        println!("held_memory: no /proc here, nothing measured");
        return;
    };
    let (h, with) = measured(BLOCKS, make(true)).unwrap();
    let entries = h.held_made.len() + h.held_by_account.len();
    println!(
        "held_memory: {n} held transfers; the index without held rows {without} B ({} B a transaction), \
         with them {with} B ({} B a transaction): {} B a held credit, {entries} map entries",
        without / n,
        with / n,
        with.saturating_sub(without) / n,
    );
}

// ------------------------------------------------------- fee sponsors' payers

/// From execution to the disk (P61 "Fee sponsors"): the test chain runs a
/// block of a mode-1 transfer its allowance pays, a mode-1 failure the same
/// allowance pays (it covers failures), a mode-1 failure its allowance
/// doesn't pay (its signer, the second payer, does), a mode-2 transfer and
/// a mode-3 one. `IndexBlock::kept` names who paid each fee a sponsor paid
/// from `Applied::fee_payers`, an index reopened from disk reads them back,
/// and the same block from its bytes alone knows none.
#[test]
fn a_kept_sponsored_blocks_payers_come_back_from_disk() {
    use chain_block::frame::{Beside, Verdict};
    use chain_block::testing::{genesis, sched, Body, Chain as TestChain, NID, SLOT_MS, T0};
    use chain_exec::typed::SponsorAllowance;
    use chain_tx::envelope::SignedTx;
    use chain_tx::hash::{address_word, ZERO32};
    use chain_tx::header::{SigEntry, TxHeader, ROLE_SPONSOR};
    use chain_tx::ops::{BalanceTransfer, RECIPIENT_ADDRESS};
    use chain_tx::testing::Wallet;

    use super::extra::FeePaid;
    let one = ONE;
    let wallet = |i: u8| Wallet::from_seed(&[b's', i]);
    let s = sched(vec![]).map_rule_sets(|r| chain_tx::sponsor::opened(r.clone(), true));
    let mut c = TestChain::new(s.clone());
    let cur = ids::asset_fake6529();
    for (w, x) in [(1, 100 * one), (2, 5 * one), (3, one), (5, one)] {
        chain_exec::money::credit(&mut c.state, HolderKind::Address, &wallet(w).key_id(), &cur, x).unwrap();
    }
    let allowance = |c: &mut TestChain, id: B32, beneficiary: u8, flags: u8, fail_cap: u128| {
        let al = SponsorAllowance {
            sponsor: wallet(1).address(),
            asset_id: cur,
            beneficiaries: vec![chain_tx::wave_ops::Member {
                kind: chain_tx::sponsor::member::ADDRESS,
                value: wallet(beneficiary).key_id(),
            }],
            ops: vec![code::BALANCE_TRANSFER],
            per_action_cap: one,
            per_beneficiary_cap: 0,
            total_cap: 10 * one,
            per_beneficiary_day_cap: 0,
            per_beneficiary_day_fail_cap: fail_cap,
            flags,
            expires_at: T0 + 30 * 86_400_000,
        };
        chain_exec::typed::put(&mut c.state, &k::sponsor_allowance(&id), &al).unwrap();
        chain_exec::money::credit(&mut c.state, HolderKind::Escrow, &id, &cur, 10 * one).unwrap();
    };
    let (bare, covering) = ([0xa1; 32], [0xa2; 32]);
    allowance(&mut c, bare, 2, 0, 0);
    allowance(&mut c, covering, 5, chain_tx::sponsor::flags::COVERS_FAILURES, one);
    // A transfer to wallet 4 at slot 1 in fee mode `mode`.
    let tx = |from: &Wallet, nonce: u64, amount: u128, mode: u8, sponsor_ref: B32| {
        let op = Op::BalanceTransfer(BalanceTransfer {
            asset_id: cur,
            amount,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: address_word(&wallet(4).address()),
            memo: ZERO32,
        });
        let at = T0 + SLOT_MS;
        let h = TxHeader {
            rule_version: 1,
            principal: ZERO32,
            key_type: 1,
            key_id: from.key_id(),
            nonce,
            not_before: at,
            expires_at: at + 60_000,
            fee_mode: mode,
            sponsor_ref,
            max_fee: one,
            max_work: 400_000,
            ..TxHeader::default()
        };
        let (op_type, body) = (op.code(), op.to_value());
        let mut t = SignedTx { network_id: NID, header: h, op_type, op_version: 1, body, signatures: vec![] };
        let id = t.tx_id().unwrap();
        t.signatures = vec![from.entry(&id)];
        if mode == 2 {
            let sig = wallet(1).sign(&chain_tx::sponsor::approval_digest(&NID, &id, one)).to_vec();
            t.signatures.push(SigEntry { role: ROLE_SPONSOR, key_type: 1, sig, proof: vec![] });
        }
        t.encode().unwrap()
    };
    let body = Body {
        txs: vec![
            tx(&wallet(5), 0, one / 10, 1, covering),
            tx(&wallet(5), 1, 50 * one, 1, covering),
            tx(&wallet(2), 0, 50 * one, 1, bare),
            tx(&wallet(3), 0, one / 10, 2, address_word(&wallet(1).address())),
            tx(&wallet(1), 0, one / 10, 3, ZERO32),
        ],
        ..Body::default()
    };
    let b = c.build(1, body);
    let Verdict::Valid(applied) = c.judge(&b) else { panic!("the block is valid") };
    // Wallet 5's first transfer lands; its second and wallet 2's name more
    // than they hold and fail.
    let codes: Vec<u16> = applied.results.iter().map(|r| r.code).collect();
    let short = chain_tx::codes::INSUFFICIENT_BALANCE;
    assert_eq!(codes, [0, short, short, 0, 0]);
    let record = crate::store::BlockRecord {
        root: b.root(),
        parent: genesis(&s).root,
        slot: 1,
        height: 1,
        day: u32::try_from(s.cycle_day(1).unwrap()).unwrap(),
        beside: Beside::default(),
    };
    let kept = IndexBlock::kept(&record, &applied, &b.block.body, T0 + SLOT_MS);
    let w1 = wallet(1).address();
    let paid = |x: &BlockExtra| (0..5).map(|p| x.tx(p).and_then(|t| t.fee_paid)).collect::<Vec<_>>();
    assert!(kept.extra.fee_payers_known);
    assert_eq!(
        paid(&kept.extra),
        vec![
            Some(FeePaid { mode: 1, sponsor: w1, allowance_id: Some(covering) }),
            Some(FeePaid { mode: 1, sponsor: w1, allowance_id: Some(covering) }),
            None,
            Some(FeePaid { mode: 2, sponsor: w1, allowance_id: None }),
            None,
        ]
    );
    let dir = tempdir("sponsored");
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        ix.kept(kept.clone()).unwrap();
    }
    let (ix, _) = Index::open(&dir).unwrap();
    let back = ix.block(&record.root).expect("the block reopens");
    assert!(back.extra.fee_payers_known);
    assert_eq!(paid(&back.extra), paid(&kept.extra));
    // From its bytes alone (a rebuild whose old extra.log record was lost):
    // nobody named, and not known.
    let rebuilt = IndexBlock::from_body(&record.info(), &b.block.body, T0 + SLOT_MS);
    assert!(!rebuilt.extra.fee_payers_known && paid(&rebuilt.extra).iter().all(Option::is_none));
    let _ = std::fs::remove_dir_all(&dir);
}

/// What a batch's outputs cost: 10,000 batches of 32 outputs against the
/// same batches without their outputs part, the outputs paying new
/// addresses (each a new account in the account index) and paying the
/// same 32 again. Run by hand on Linux, alone:
/// `cargo test -p chain-node --lib batch_memory -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, run by hand on Linux"]
fn batch_memory() {
    const BLOCKS: u32 = 2_500;
    const PER_BLOCK: u32 = 4;
    const OUTPUTS: u32 = 32;
    let n = u64::from(BLOCKS * PER_BLOCK * OUTPUTS);
    // 0: no outputs part; 1: new addresses; 2: the same 32.
    let make = |case: u8| {
        move |b: u32| {
            let (mut txs, mut x) = (Vec::new(), BlockExtra::default());
            for p in 0..PER_BLOCK {
                let i = b * PER_BLOCK + p;
                let mut t = batch_tx(p, 0, 0xa1);
                t.tx_id[..4].copy_from_slice(&i.to_be_bytes());
                txs.push(t);
                if case == 0 {
                    continue;
                }
                let to = (0..OUTPUTS)
                    .map(|j| {
                        let mut w = word(0xc2);
                        let k = if case == 1 { i * OUTPUTS + j } else { j };
                        w[12..16].copy_from_slice(&k.to_be_bytes());
                        (w, ONE)
                    })
                    .collect();
                x.txs.push(TxExtra {
                    position: p,
                    outputs: Some(Box::new(Outputs { asset: asset(), to })),
                    ..TxExtra::default()
                });
            }
            IndexBlock { root: nth_root(b), ..block(0, 0, u64::from(b) + 1, txs, x) }
        }
    };
    let Some((_a, without)) = measured(BLOCKS, make(0)) else {
        println!("batch_memory: no /proc here, nothing measured");
        return;
    };
    let (_b, new) = measured(BLOCKS, make(1)).unwrap();
    let (_c, same) = measured(BLOCKS, make(2)).unwrap();
    println!(
        "batch_memory: {n} outputs in {} batches; without the outputs part {without} B; with it, to new \
         addresses {new} B ({} B an output), to the same 32 {same} B ({} B an output)",
        BLOCKS * PER_BLOCK,
        new.saturating_sub(without) / n,
        same.saturating_sub(without) / n,
    );
}

/// A kept block with no transaction has no payer to name: its extra rows
/// are empty, stay inline (`Extra::Flags`, nothing boxed) and write no
/// record to extra.log.
#[test]
fn a_kept_empty_blocks_extra_stays_inline() {
    use chain_block::frame::{Beside, Verdict};
    use chain_block::testing::{genesis, sched, Body, Chain as TestChain, SLOT_MS, T0};

    use super::extra::Extra;
    let s = sched(vec![]).map_rule_sets(|r| chain_tx::sponsor::opened(r.clone(), true));
    let c = TestChain::new(s.clone());
    let b = c.build(1, Body::default());
    let Verdict::Valid(applied) = c.judge(&b) else { panic!("the block is valid") };
    let record = crate::store::BlockRecord {
        root: b.root(),
        parent: genesis(&s).root,
        slot: 1,
        height: 1,
        day: u32::try_from(s.cycle_day(1).unwrap()).unwrap(),
        beside: Beside::default(),
    };
    let kept = IndexBlock::kept(&record, &applied, &b.block.body, T0 + SLOT_MS);
    assert!(kept.txs.is_empty() && kept.extra.is_empty());
    assert!(matches!(kept.extra, Extra::Flags(false, false)), "inline: {:?}", kept.extra);
    let dir = tempdir("empty-kept");
    let size = || std::fs::metadata(dir.join(disk::EXTRA)).map_or(0, |m| m.len());
    drop(Index::open(&dir).unwrap());
    let before = size();
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        ix.kept(kept).unwrap();
    }
    assert_eq!(size(), before, "no record in extra.log");
    let (ix, _) = Index::open(&dir).unwrap();
    assert!(matches!(ix.block(&record.root).expect("the block reopens").extra, Extra::Flags(false, false)));
    let _ = std::fs::remove_dir_all(&dir);
}
