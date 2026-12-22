//! The index's rules (ENGINE.md 8): rows by txId, by account and by
//! account's settle units, on the reader's chain; finality and pruning;
//! replays of the same block; uptime; the logs' framing and crash-cut
//! repair. P61 has no vectors for the node's own index, so each case is
//! written from ENGINE.md 8 and the lane's rules for a rebuild.

use std::collections::BTreeSet;

use chain_tx::schedule::Schedule;

use super::codec::{self, Record};
use super::disk::{self, frame_for_test};
use super::*;

fn b32(n: u8) -> B32 {
    [n; 32]
}

fn transfer(position: u32, tx: u8, from: u8, to: u8, amount: u128, code: u16) -> IndexTx {
    IndexTx {
        position,
        tx_id: b32(tx),
        op_type: code::BALANCE_TRANSFER,
        principal: [0; 32],
        key_id: b32(from),
        nonce_lane: 0,
        nonce: u64::from(position),
        max_fee: 7,
        transfer: Some(TransferBody { asset_id: b32(0xa5), amount, recipient_kind: 2, recipient: b32(to) }),
        result: Some(TxOutcome { code, detail: 0, fee_paid: 3, ru_used: 100 }),
    }
}

fn settled(account: u8, cycle: u32, award: u128, released: u128, unvested: u128) -> Settled {
    Settled {
        account: b32(account),
        key_id: b32(account ^ 0x80),
        cycle,
        // The block's record carries none (codec.rs): what reads back.
        first: None,
        award,
        proposer_issued: award / 2,
        voter_issued: award - award / 2,
        proposer_returned: 0,
        voter_returned: 0,
        released,
        fees: 1,
        forfeited: 0,
        charged: 0,
        unvested,
        claimable_paid: 0,
    }
}

fn block(root: u8, parent: u8, height: u64, txs: Vec<IndexTx>) -> IndexBlock {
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
        extra: Default::default(),
    }
}

fn none_above() -> BTreeSet<B32> {
    BTreeSet::new()
}

fn above(roots: &[u8]) -> BTreeSet<B32> {
    roots.iter().map(|r| b32(*r)).collect()
}

// ------------------------------------------------------- the maps

/// ENGINE.md 8: a transaction is found by its txId, and only on the
/// reader's chain; a block off it (a fork the head doesn't descend from)
/// shows nothing.
#[test]
fn a_transaction_is_found_by_its_id_on_the_readers_chain_only() {
    let mut ix = Index::in_memory();
    ix.kept(block(1, 0, 1, vec![transfer(0, 0x10, 0xa1, 0xb1, 5, 0)])).unwrap();
    ix.kept(block(2, 0, 1, vec![transfer(0, 0x10, 0xa1, 0xb1, 5, 0)])).unwrap();
    assert_eq!(ix.tx(&b32(0x10), &above(&[1])), Some(At { root: b32(1), position: 0 }));
    assert_eq!(ix.tx(&b32(0x10), &above(&[2])), Some(At { root: b32(2), position: 0 }));
    assert_eq!(ix.tx(&b32(0x10), &none_above()), None, "neither block is final or on the reader's chain");
}

/// ENGINE.md 8, transfers by account: both the sender and the recipient
/// find a transfer, newest first by height then position.
#[test]
fn transfers_are_listed_for_sender_and_recipient_newest_first() {
    let mut ix = Index::in_memory();
    ix.kept(block(1, 0, 1, vec![transfer(0, 0x10, 0xa1, 0xb1, 5, 0)])).unwrap();
    ix.kept(block(2, 1, 2, vec![transfer(0, 0x11, 0xb1, 0xa1, 2, 0), transfer(1, 0x12, 0xa1, 0xc1, 1, 0)])).unwrap();
    let chain = above(&[1, 2]);
    let a = ix.transfers_of(&b32(0xa1), &chain);
    assert_eq!(
        a,
        vec![At { root: b32(2), position: 1 }, At { root: b32(2), position: 0 }, At { root: b32(1), position: 0 }]
    );
    let c = ix.transfers_of(&b32(0xc1), &chain);
    assert_eq!(c, vec![At { root: b32(2), position: 1 }], "the recipient finds it too");
    assert!(ix.transfers_of(&b32(0xd1), &chain).is_empty());
}

/// 1.3: an address account's transfer has principal zero and is the
/// signing wallet's, by its address word; a non-zero principal is the
/// sender itself.
#[test]
fn a_transfers_sender_is_its_wallet_with_principal_zero() {
    let mut ix = Index::in_memory();
    let mut by_principal = transfer(1, 0x11, 0xa1, 0xb1, 5, 0);
    by_principal.principal = b32(0xe1);
    ix.kept(block(1, 0, 1, vec![transfer(0, 0x10, 0xa1, 0xb1, 5, 0), by_principal])).unwrap();
    let chain = above(&[1]);
    assert_eq!(ix.transfers_of(&b32(0xa1), &chain), vec![At { root: b32(1), position: 0 }]);
    assert_eq!(ix.transfers_of(&b32(0xe1), &chain), vec![At { root: b32(1), position: 1 }]);
}

/// A transaction that isn't a BALANCE_TRANSFER is found by its id but is
/// no one's transfer.
#[test]
fn only_a_balance_transfer_is_an_accounts_transfer() {
    let mut ix = Index::in_memory();
    let mut t = transfer(0, 0x10, 0xa1, 0xb1, 5, 0);
    t.transfer = None;
    t.op_type = code::NONCE_SKIP;
    ix.kept(block(1, 0, 1, vec![t])).unwrap();
    assert!(ix.tx(&b32(0x10), &above(&[1])).is_some());
    assert!(ix.transfers_of(&b32(0xa1), &above(&[1])).is_empty());
}

/// The same root again changes nothing: a restart's replay may feed a
/// block the index holds.
#[test]
fn the_same_block_kept_twice_is_indexed_once() {
    let mut ix = Index::in_memory();
    ix.kept(block(1, 0, 1, vec![transfer(0, 0x10, 0xa1, 0xb1, 5, 0)])).unwrap();
    let mut again = block(1, 0, 1, vec![transfer(0, 0x10, 0xa1, 0xb1, 5, 0)]);
    again.txs[0].result = None;
    ix.kept(again).unwrap();
    assert_eq!(ix.len(), 1);
    let at = ix.tx(&b32(0x10), &above(&[1])).unwrap();
    assert!(ix.tx_at(&at).unwrap().1.result.is_some(), "the first record stands");
}

// ------------------------------------------- finality and pruning

/// A finalization marks blocks final, so every reader sees their rows,
/// and drops the rows of the blocks it pruned.
#[test]
fn finality_shows_rows_to_every_reader_and_pruning_drops_them() {
    let mut ix = Index::in_memory();
    ix.kept(block(1, 0, 1, vec![transfer(0, 0x10, 0xa1, 0xb1, 5, 0)])).unwrap();
    ix.kept(block(2, 0, 1, vec![transfer(0, 0x11, 0xa1, 0xb1, 6, 0)])).unwrap();
    ix.finalized(&[b32(1)], &[b32(2)]).unwrap();
    assert!(ix.is_final(&b32(1)));
    assert_eq!(ix.final_tip(), Some((1, b32(1))));
    assert!(ix.tx(&b32(0x10), &none_above()).is_some(), "final: on every chain");
    assert!(ix.tx(&b32(0x11), &above(&[2])).is_none(), "pruned: gone");
    assert!(ix.block(&b32(2)).is_none());
    assert_eq!(ix.transfers_of(&b32(0xa1), &none_above()).len(), 1);
}

/// A finalization naming nothing new writes nothing.
#[test]
fn a_finalization_naming_nothing_new_changes_nothing() {
    let dir = tempdir("final-again");
    let (mut ix, _) = Index::open(&dir).unwrap();
    ix.kept(block(1, 0, 1, vec![])).unwrap();
    ix.finalized(&[b32(1)], &[]).unwrap();
    let before = std::fs::metadata(dir.join(disk::FINAL)).unwrap().len();
    ix.finalized(&[b32(1)], &[b32(9)]).unwrap();
    assert_eq!(std::fs::metadata(dir.join(disk::FINAL)).unwrap().len(), before);
}

// ------------------------------------------- the awards ledger

/// 7.6: the chain keeps a bucket's last settle only, so the node's own
/// ledger keeps each unit, oldest first, on the reader's chain.
#[test]
fn the_awards_ledger_keeps_each_settle_unit_of_an_account() {
    let mut ix = Index::in_memory();
    let mut b1 = block(1, 0, 1, vec![]);
    b1.settled = vec![settled(0xa1, 20767, 100, 10, 90), settled(0xa2, 20767, 50, 5, 45)];
    let mut b2 = block(2, 1, 2, vec![]);
    b2.settled = vec![settled(0xa1, 20768, 100, 11, 179)];
    ix.kept(b1).unwrap();
    ix.kept(b2).unwrap();
    let rows = ix.settled_of(&b32(0xa1), &above(&[1, 2]));
    let days: Vec<u32> = rows.iter().map(|(_, s)| s.cycle).collect();
    assert_eq!(days, vec![20767, 20768]);
    assert_eq!(rows[1].1.unvested, 179);
    assert_eq!(ix.settled_of(&b32(0xa2), &above(&[1, 2])).len(), 1);
    assert!(ix.settled_of(&b32(0xa1), &above(&[1])).iter().all(|(b, _)| b.height == 1));
}

/// 8.1's retention keeps about a week of Roster records in state, so the
/// index keeps each fix: one per day on the reader's chain.
#[test]
fn roster_fixes_are_kept_by_day_on_the_readers_chain() {
    let mut ix = Index::in_memory();
    let mut b1 = block(1, 0, 1, vec![]);
    b1.fixes = vec![Fix { day: 20770, roster_root: b32(0x71), accounts: vec![b32(0xa1)] }];
    let mut b2 = block(2, 0, 1, vec![]);
    b2.fixes = vec![Fix { day: 20770, roster_root: b32(0x72), accounts: vec![b32(0xa2)] }];
    ix.kept(b1).unwrap();
    ix.kept(b2).unwrap();
    let on1: Vec<B32> = ix.fixes_on(&above(&[1])).iter().map(|f| f.roster_root).collect();
    assert_eq!(on1, vec![b32(0x71)]);
    let on2: Vec<B32> = ix.fixes_on(&above(&[2])).iter().map(|f| f.roster_root).collect();
    assert_eq!(on2, vec![b32(0x72)]);
}

/// An AUTH item is found by the keccak256 of its bytes, with its block.
#[test]
fn an_auth_item_is_found_by_its_hash() {
    let mut ix = Index::in_memory();
    let mut b = block(1, 0, 1, vec![]);
    b.auth = vec![Auth { position: 0, item_hash: b32(0x5a), account: b32(0xa1) }];
    ix.kept(b).unwrap();
    let (blk, a) = ix.auth(&b32(0x5a), &above(&[1])).unwrap();
    assert_eq!((blk.height, a.account), (1, b32(0xa1)));
    assert!(ix.auth(&b32(0x5a), &none_above()).is_none());
}

/// A day's `blocks` counts the blocks on the reader's chain its account
/// proposed.
#[test]
fn blocks_proposed_are_counted_by_day_on_the_readers_chain() {
    let mut ix = Index::in_memory();
    let mut other = block(3, 0, 1, vec![]);
    other.proposer_account = b32(0x92);
    ix.kept(block(1, 0, 1, vec![])).unwrap();
    ix.kept(block(2, 1, 2, vec![])).unwrap();
    ix.kept(other).unwrap();
    let days = ix.proposed_by(&b32(0x91), &above(&[1, 2, 3]));
    assert_eq!(days.get(&20769), Some(&2));
    assert_eq!(ix.proposed_by(&b32(0x91), &above(&[1])).get(&20769), Some(&1));
}

/// A FAULTS row is found by the key it proves and by each account it
/// wrote an incident for, newest first, on the reader's chain only; one a
/// rebuild read names no account, so only its key finds it.
#[test]
fn a_fault_is_found_by_its_key_and_its_accounts() {
    let mut ix = Index::in_memory();
    let mut b1 = block(1, 0, 1, vec![]);
    b1.faults = vec![Fault { position: 0, key_id: b32(0x61), kind: Fault::DOUBLE_VOTE, accounts: vec![b32(0xa1)] }];
    let mut b2 = block(2, 1, 2, vec![]);
    b2.faults = vec![Fault { position: 0, key_id: b32(0x62), kind: Fault::SURROUND_VOTE, accounts: vec![] }];
    ix.kept(b1).unwrap();
    ix.kept(b2).unwrap();
    let kinds = |v: Vec<(&IndexBlock, &Fault)>| v.iter().map(|(b, f)| (b.height, f.kind)).collect::<Vec<_>>();
    let chain = above(&[1, 2]);
    assert_eq!(kinds(ix.faults_of(&b32(0xa1), &[], &chain)), vec![(1, Fault::DOUBLE_VOTE)]);
    assert_eq!(
        kinds(ix.faults_of(&b32(0xa1), &[b32(0x61), b32(0x62)], &chain)),
        vec![(2, Fault::SURROUND_VOTE), (1, Fault::DOUBLE_VOTE)],
        "newest first, each once"
    );
    assert!(ix.faults_of(&b32(0xa1), &[b32(0x62)], &above(&[1])).len() == 1, "block 2 is off this reader's chain");
    ix.finalized(&[], &[b32(2)]).unwrap();
    assert!(ix.faults_of(&b32(0xa9), &[b32(0x62)], &chain).is_empty(), "a pruned block's rows go");
}

/// The rows are execution's from the anchor on, or from above the last
/// block a rebuild read, or from the lowest block held; the first whole
/// day follows.
#[test]
fn the_index_says_from_where_its_rows_are_executions() {
    let mut ix = Index::in_memory();
    assert_eq!(ix.complete_from(), None, "nothing held");
    ix.kept(block(1, 0, 1, vec![])).unwrap();
    ix.kept(block(2, 1, 2, vec![])).unwrap();
    ix.finalized(&[b32(1), b32(2)], &[]).unwrap();
    assert_eq!(ix.complete_from(), None, "every block since the anchor's");

    let mut ix = Index::in_memory();
    for (r, h, day, executed) in
        [(1u8, 1u64, 20769u32, false), (2, 2, 20769, false), (3, 3, 20770, true), (4, 4, 20770, true)]
    {
        let mut b = block(r, r.saturating_sub(1), h, vec![]);
        b.day = day;
        b.executed = executed;
        ix.kept(b).unwrap();
    }
    ix.finalized(&[b32(1), b32(2), b32(3), b32(4)], &[]).unwrap();
    assert_eq!(ix.complete_from(), Some(3));
    assert_eq!(ix.first_whole_day(3), Some(20770), "height 2 is a day earlier, so day 20770 is whole");
    assert_eq!(ix.first_whole_day(4), Some(20771), "height 3 is the same day");

    let mut ix = Index::in_memory();
    ix.kept(block(9, 8, 40, vec![])).unwrap();
    ix.finalized(&[b32(9)], &[]).unwrap();
    assert_eq!(ix.complete_from(), Some(40), "an index that starts after the anchor");
    assert_eq!(ix.first_whole_day(40), Some(20770), "the block before it may be of its day");
}

// ------------------------------------------------------ uptime

/// The uptime log merges overlapping runs, and gives a span's off time
/// only when its record covers the span whole: from the first run on.
#[test]
fn uptime_merges_runs_and_counts_off_time_only_where_it_covers() {
    let mut ix = Index::in_memory();
    assert_eq!(ix.off_ms(0, 100), None, "no run yet: no record of the span");
    ix.ran(10, 20).unwrap();
    ix.ran(15, 30).unwrap();
    ix.ran(50, 60).unwrap();
    ix.ran(60, 60).unwrap();
    assert_eq!(ix.uptime(), &[(10, 30), (50, 60)]);
    assert_eq!(ix.off_ms(10, 100), Some(90 - 20 - 10), "90 ms, 30 of them running");
    assert_eq!(ix.off_ms(0, 100), None, "it began before the first run: not covered whole");
    assert_eq!(ix.off_ms(9, 12), None);
    assert_eq!(ix.off_ms(20, 55), Some(35 - 10 - 5));
    assert_eq!(ix.off_ms(70, 100), Some(30), "after the last run, off");
}

// --------------------------------------------- the files

fn tempdir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("chain-node-index-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn sample() -> Vec<IndexBlock> {
    let mut b1 = block(1, 0, 1, vec![transfer(0, 0x10, 0xa1, 0xb1, 5, 0)]);
    b1.settled = vec![settled(0xa1, 20767, 100, 10, 90)];
    b1.fixes = vec![Fix { day: 20770, roster_root: b32(0x71), accounts: vec![b32(0xa1), b32(0xa2)] }];
    b1.auth = vec![Auth { position: 0, item_hash: b32(0x5a), account: b32(0xa1) }];
    b1.faults = vec![Fault { position: 0, key_id: b32(0x61), kind: Fault::DOUBLE_PROPOSAL, accounts: vec![b32(0xa1)] }];
    b1.credits = vec![(b32(0x81), 4)];
    let mut t = transfer(1, 0x11, 0xa1, 0xc1, 1, 0x0301);
    t.result = None;
    let b2 = block(2, 1, 2, vec![t]);
    vec![b1, b2]
}

/// Every record reads back as it was written.
#[test]
fn each_record_reads_back_as_written() {
    for b in sample() {
        let r = Record::Block(Box::new(b));
        assert_eq!(codec::decode(&codec::encode(&r)).unwrap(), r);
    }
    for r in [
        Record::Final { finalized: vec![b32(1)], pruned: vec![b32(2), b32(3)], at_ms: 7 },
        Record::Ran { from_ms: 1, to_ms: 2 },
    ] {
        assert_eq!(codec::decode(&codec::encode(&r)).unwrap(), r);
    }
    let mut bytes = codec::encode(&Record::Ran { from_ms: 1, to_ms: 2 });
    bytes.push(0);
    assert!(codec::decode(&bytes).is_err(), "bytes after a record");
    bytes.truncate(5);
    assert!(codec::decode(&bytes).is_err(), "a record cut short");
}

/// A reopened index holds what it held, finality and pruning included.
#[test]
fn a_reopened_index_holds_what_it_held() {
    let dir = tempdir("reopen");
    {
        let (mut ix, opened) = Index::open(&dir).unwrap();
        assert!(opened.created);
        for b in sample() {
            ix.kept(b).unwrap();
        }
        ix.kept(block(3, 0, 1, vec![transfer(0, 0x12, 0xa1, 0xb1, 9, 0)])).unwrap();
        ix.finalized(&[b32(1)], &[b32(3)]).unwrap();
        ix.ran(10, 20).unwrap();
    }
    let (ix, opened) = Index::open(&dir).unwrap();
    assert!(!opened.created && opened.cut.is_empty());
    assert_eq!(ix.len(), 2);
    assert!(ix.is_final(&b32(1)) && !ix.is_final(&b32(2)));
    assert!(ix.block(&b32(3)).is_none(), "pruned before the restart");
    assert_eq!(ix.uptime(), &[(10, 20)]);
    let at = ix.tx(&b32(0x11), &above(&[2])).unwrap();
    assert_eq!(ix.tx_at(&at).unwrap().1.result, None, "no result recorded stays none");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A crash during an append leaves a torn last frame: open cuts it away
/// and keeps every whole record before it.
#[test]
fn open_cuts_a_torn_last_frame() {
    let dir = tempdir("torn");
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        for b in sample() {
            ix.kept(b).unwrap();
        }
    }
    let path = dir.join(disk::BLOCKS);
    let whole = std::fs::read(&path).unwrap();
    let torn = frame_for_test(&codec::encode(&Record::Block(Box::new(block(9, 2, 3, vec![])))));
    let mut bytes = whole.clone();
    bytes.extend_from_slice(&torn[..torn.len() - 3]);
    std::fs::write(&path, &bytes).unwrap();
    let (ix, opened) = Index::open(&dir).unwrap();
    assert_eq!(opened.cut, vec![(disk::BLOCKS, (torn.len() - 3) as u64)]);
    assert_eq!(ix.len(), 2);
    assert_eq!(std::fs::read(&path).unwrap(), whole, "the file is cut back to its whole records");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A bad frame with a good one after it is damage, not a crash: open
/// fails, and the caller rebuilds.
#[test]
fn a_bad_frame_before_a_good_one_is_damage() {
    let dir = tempdir("damaged");
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        for b in sample() {
            ix.kept(b).unwrap();
        }
    }
    let path = dir.join(disk::BLOCKS);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[10] ^= 0xff;
    std::fs::write(&path, &bytes).unwrap();
    match Index::open(&dir) {
        Err(IndexError::Damaged { log, offset, .. }) => assert_eq!((log, offset), (disk::BLOCKS, 0)),
        other => panic!("{other:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A write that fails poisons the index: later writes refuse, so the maps
/// never get ahead of the files.
#[test]
fn a_failed_write_poisons_the_index() {
    let dir = tempdir("poison");
    let (mut ix, _) = Index::open(&dir).unwrap();
    ix.poisoned = true;
    assert!(matches!(ix.kept(block(1, 0, 1, vec![])), Err(IndexError::Poisoned)));
    assert!(matches!(ix.finalized(&[b32(1)], &[]), Err(IndexError::Poisoned)));
    assert!(matches!(ix.ran(1, 2), Err(IndexError::Poisoned)));
    assert!(ix.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------- memory and the read's cap

/// A final block with no rows leaves memory, keeping only its day's heights
/// and its proposer's count; one with rows stays.
#[test]
fn a_final_block_with_no_rows_keeps_only_its_counts() {
    let mut ix = Index::in_memory();
    ix.kept(block(1, 0, 1, vec![])).unwrap();
    ix.kept(block(2, 1, 2, vec![])).unwrap();
    ix.kept(block(3, 2, 3, vec![transfer(0, 0x10, 0xa1, 0xb1, 5, 0)])).unwrap();
    ix.finalized(&[b32(1), b32(2), b32(3)], &[]).unwrap();
    assert_eq!(ix.len(), 3);
    assert!(ix.block(&b32(1)).is_none() && ix.block(&b32(2)).is_none(), "no rows: gone from memory");
    assert!(ix.block(&b32(3)).is_some() && ix.is_final(&b32(3)));
    assert_eq!(ix.proposed_by(&b32(0x91), &none_above()).get(&20769), Some(&3), "counted at finalization");
    assert_eq!(ix.final_tip(), Some((3, b32(3))));
    assert_eq!(ix.complete_from(), None);
    ix.kept(block(1, 0, 1, vec![])).unwrap();
    assert_eq!(ix.len(), 3, "a final block again changes nothing");
}

/// A pruned block's rows leave every map, not only the block's own.
#[test]
fn a_pruned_blocks_rows_leave_every_map() {
    let mut ix = Index::in_memory();
    let mut b = block(1, 0, 1, vec![transfer(0, 0x10, 0xa1, 0xb1, 5, 0)]);
    b.settled = vec![settled(0xa1, 20767, 100, 10, 90)];
    b.fixes = vec![Fix { day: 20770, roster_root: b32(0x71), accounts: vec![b32(0xa1)] }];
    b.auth = vec![Auth { position: 0, item_hash: b32(0x5a), account: b32(0xa1) }];
    b.faults = vec![Fault { position: 0, key_id: b32(0x61), kind: Fault::DOUBLE_VOTE, accounts: vec![b32(0xa1)] }];
    ix.kept(b).unwrap();
    assert!(ix.map_entries() >= 6);
    ix.finalized(&[], &[b32(1)]).unwrap();
    assert_eq!((ix.map_entries(), ix.len()), (0, 0), "nothing of it left");
}

/// A reader's chain whose finalized block is at `height`, holding `above`.
struct Cap {
    height: u64,
    above: BTreeSet<B32>,
}

impl OnChain for Cap {
    fn above_final(&self, root: &B32) -> bool {
        self.above.contains(root)
    }
    fn final_height(&self) -> u64 {
        self.height
    }
}

/// A block finalized after a read was made is on its chain only through
/// the read's own blocks, so a read never mixes two finalizations.
#[test]
fn a_read_counts_no_final_block_above_its_own() {
    let mut ix = Index::in_memory();
    ix.kept(block(1, 0, 1, vec![transfer(0, 0x10, 0xa1, 0xb1, 5, 0)])).unwrap();
    ix.kept(block(2, 1, 2, vec![transfer(0, 0x11, 0xa1, 0xb1, 5, 0)])).unwrap();
    ix.finalized(&[b32(1), b32(2)], &[]).unwrap();
    let old = Cap { height: 1, above: BTreeSet::new() };
    assert!(ix.on_chain(&b32(1), &old) && !ix.on_chain(&b32(2), &old));
    assert!(!ix.is_final_on(&b32(2), &old));
    let holds = Cap { height: 1, above: [b32(2)].into_iter().collect() };
    assert!(ix.on_chain(&b32(2), &holds), "the read's own block");
}

// ------------------------------------------------- rebuild and reconcile

/// A store holding the anchor and `n` test-chain blocks, the first
/// `finalized` of them final; block `junk`'s bytes, when given, don't
/// decode.
pub(super) fn store_of(n: u64, finalized: u64, junk: Option<u64>) -> (crate::store::mem::MemStore, Vec<B32>, Schedule) {
    use crate::store::{BlockRecord, Store};
    use chain_block::frame::Beside;
    use chain_block::testing::{genesis, sched, Body, Chain as TestChain};
    use chain_state::state::Diff;
    let s = sched(vec![]);
    let g = genesis(&s);
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    let mut st = crate::store::mem::MemStore::new();
    let day = |slot: u64| u32::try_from(s.cycle_day(slot).unwrap()).unwrap();
    let rec = |root: B32, parent: B32, slot: u64, height: u64| BlockRecord {
        root,
        parent,
        slot,
        height,
        day: day(slot),
        beside: Beside::default(),
    };
    st.put_block(&rec(g.root, [0; 32], 0, 0), b"anchor").unwrap();
    st.commit_finalized(&g.root, 0, &Diff::default()).unwrap();
    let (mut roots, mut parent) = (Vec::new(), g.root);
    for slot in 1..=n {
        let b = c.build(slot, Body::default());
        c.apply(&b);
        let bytes = if junk == Some(slot) { b"junk".to_vec() } else { b.block.encode() };
        st.put_block(&rec(b.root(), parent, slot, slot), &bytes).unwrap();
        if slot <= finalized {
            st.commit_finalized(&b.root(), slot, &Diff::default()).unwrap();
        }
        roots.push(b.root());
        parent = b.root();
    }
    (st, roots, s)
}

/// A rebuild walks the store's finalized chain from the anchor up, reads
/// each block's bytes, leaves out one it can't, marks them all final, sets
/// the old folder aside and keeps its uptime log; the ledger starts above
/// what it read. Its blocks' execution-only extra rows come across from
/// the old extra.log, by root; a name the old record holds and the
/// block's bytes don't give goes (`BlockExtra::rebuilt`).
#[test]
fn a_rebuild_reads_the_finalized_chain_and_sets_the_old_files_aside() {
    let (st, roots, s) = store_of(4, 3, Some(2));
    let dir = tempdir("rebuild").join("index");
    // A block's extra rows, which only execution gives (held credits), and
    // in its old record a stale name its bytes don't give.
    let x = extra::BlockExtra { held_known: true, returned: vec![[0x99; 32]], ..extra::BlockExtra::default() };
    let stale = extra::TxExtra { position: 0, named: vec![[0xee; 32]], ..extra::TxExtra::default() };
    let old_x = extra::BlockExtra { txs: vec![stale], ..x.clone() };
    {
        let (mut old, _) = Index::open(&dir).unwrap();
        old.ran(1_000, 61_000).unwrap();
        let mut b = block(0, 0, 3, vec![]);
        (b.root, b.extra) = (roots[2], old_x.clone().into());
        old.kept(b).unwrap();
        // And one for the block whose bytes the rebuild can't read.
        let mut b = block(0, 0, 2, vec![]);
        (b.root, b.extra) = (roots[1], old_x.clone().into());
        old.kept(b).unwrap();
    }
    std::fs::write(dir.join(disk::BLOCKS), b"damaged").unwrap();
    let (ix, done) = rebuild::rebuild(&st, &s, Some(&dir), Some("damaged".into()), 77).unwrap();
    assert_eq!(
        ix.block(&roots[2]).map(|b| extra::BlockExtra::clone(&b.extra)),
        Some(x.clone()),
        "extra.log's held rows came across, the stale name dropped"
    );
    // An unread block keeps no rows, so the index holds no row of it; its
    // old record, carried, would have made it a block with rows.
    assert!(ix.block(&roots[1]).is_none(), "not an unread block's record");
    assert_eq!((done.blocks, done.left_out.clone(), done.uptime_kept), (2, vec![roots[1]], true));
    assert!(dir.with_file_name("index.damaged-77").join(disk::BLOCKS).exists(), "set aside");
    assert_eq!(ix.final_tip(), Some((3, roots[2])), "the finalized chain, final");
    assert_eq!(ix.len(), 3, "the unread block too, with no rows");
    assert_eq!(ix.complete_from(), Some(4), "nothing of the three from execution");
    assert_eq!(ix.uptime(), &[(1_000, 61_000)]);
    drop(ix);
    let (again, _) = Index::open(&dir).unwrap();
    assert_eq!((again.final_tip(), again.uptime().len()), (Some((3, roots[2])), 1), "and it reopens");
    assert_eq!(
        again.block(&roots[2]).map(|b| extra::BlockExtra::clone(&b.extra)),
        Some(x),
        "written to the new extra.log"
    );
    let _ = std::fs::remove_dir_all(dir.parent().unwrap());
}

/// Crash point (a): the store finalized blocks the index holds pending.
/// The reconcile marks them final, adds the one it lacks from its bytes as
/// unexecuted, and drops a pending fork block below the new tip.
#[test]
fn a_reconcile_catches_the_index_up_with_the_stores_finalization() {
    let (st, roots, s) = store_of(3, 3, None);
    let mut ix = Index::in_memory();
    let row = |i: usize, h: u64, parent: B32| {
        let mut b = block(0, 0, h, vec![]);
        b.root = roots[i];
        b.parent = parent;
        b
    };
    ix.kept(row(0, 1, [0; 32])).unwrap();
    ix.kept(row(1, 2, roots[0])).unwrap();
    let mut fork = block(0xee, 0, 2, vec![transfer(0, 0x12, 0xa1, 0xb1, 5, 0)]);
    fork.parent = roots[0];
    ix.kept(fork).unwrap();
    let done = rebuild::reconcile(&mut ix, &st, &s).unwrap();
    assert_eq!((done.finalized, done.added, done.pruned), (2, 1, 1));
    assert_eq!(ix.final_tip(), Some((3, roots[2])));
    assert!(ix.pending().is_empty() && ix.block(&b32(0xee)).is_none(), "the fork went");
    assert_eq!(ix.complete_from(), Some(4), "block 3's rows came from bytes alone");
    let again = rebuild::reconcile(&mut ix, &st, &s).unwrap();
    assert_eq!(again, rebuild::Reconciled::default(), "nothing more to do");
}

/// A finalization whose record was lost leaves a hole in the finals'
/// heights: the rows are execution's only above it. A later final at the
/// hole closes it.
#[test]
fn a_hole_in_the_finals_is_marked() {
    let mut ix = Index::in_memory();
    for (r, p, h) in [(1u8, 0u8, 1u64), (2, 1, 2), (3, 2, 3), (4, 3, 4)] {
        ix.kept(block(r, p, h, vec![transfer(0, 0x10 + r, 0xa1, 0xb1, 5, 0)])).unwrap();
    }
    ix.finalized(&[b32(1)], &[]).unwrap();
    ix.finalized(&[b32(3), b32(4)], &[]).unwrap();
    assert_eq!(ix.complete_from(), Some(3), "height 2 never finalized here");
    ix.finalized(&[b32(2)], &[]).unwrap();
    assert_eq!(ix.complete_from(), None, "closed");
}

/// M4: a finalization written before its time was recorded (version 1)
/// still reads, with no time; one written now is version 2.
#[test]
fn a_version_1_finalization_still_reads() {
    let v2 = codec::encode(&Record::Final { finalized: vec![b32(1)], pruned: vec![], at_ms: 9 });
    assert_eq!((v2[0], v2[1]), (codec::KIND_FINAL, 2));
    let mut v1 = vec![codec::KIND_FINAL, 1];
    v1.extend_from_slice(&1u32.to_be_bytes());
    v1.extend_from_slice(&b32(1));
    v1.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(codec::decode(&v1).unwrap(), Record::Final { finalized: vec![b32(1)], pruned: vec![], at_ms: 0 });
    let mut v3 = v1.clone();
    v3[1] = 3;
    assert!(codec::decode(&v3).is_err(), "a version this release doesn't read");
}

/// Mutant F: a reopened index keeps when each block with rows became
/// final.
#[test]
fn a_reopened_index_keeps_final_times() {
    let dir = tempdir("final-ms");
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        ix.kept(block(1, 0, 1, vec![transfer(0, 0x10, 0xa1, 0xb1, 5, 0)])).unwrap();
        ix.finalized_at(&[b32(1)], &[], 123_456).unwrap();
        assert_eq!(ix.final_ms(&b32(1)), Some(123_456));
    }
    let (again, _) = Index::open(&dir).unwrap();
    assert_eq!(again.final_ms(&b32(1)), Some(123_456));
    let _ = std::fs::remove_dir_all(&dir);
}

/// L-a1: a reconcile doesn't know when the blocks it finalizes became
/// final, so it records no time, and their transfers read final_time null.
#[test]
fn a_reconcile_records_no_final_time() {
    let (st, roots, s) = store_of(2, 2, None);
    let mut ix = Index::in_memory();
    let mut b = block(0, 0, 1, vec![transfer(0, 0x12, 0xa1, 0xb1, 5, 0)]);
    b.root = roots[0];
    b.parent = [0; 32];
    ix.kept(b).unwrap();
    rebuild::reconcile(&mut ix, &st, &s).unwrap();
    assert_eq!(ix.final_tip(), Some((2, roots[1])));
    assert!(ix.block(&roots[0]).is_some_and(|b| b.has_rows()), "kept, with its row");
    assert_eq!(ix.final_ms(&roots[0]), None, "no time it can't know");
}

/// L-a3: a page starts at its cursor's place: the rows strictly below it,
/// newest first, whatever lies above.
#[test]
fn a_transfers_page_starts_below_its_cursor() {
    let mut ix = Index::in_memory();
    for h in 1..=5u8 {
        ix.kept(block(
            h,
            h - 1,
            u64::from(h),
            vec![transfer(0, h, 0xa1, 0xb1, 5, 0), transfer(1, h + 0x40, 0xa1, 0xb1, 6, 0)],
        ))
        .unwrap();
    }
    let chain = above(&[1, 2, 3, 4, 5]);
    let acc = b32(0xa1);
    let page = |cursor, limit| {
        let (rows, more) = ix.transfers_page(&acc, &chain, cursor, limit);
        (rows.iter().map(|a| (ix.block(&a.root).unwrap().height, a.position)).collect::<Vec<_>>(), more)
    };
    assert_eq!(page(Some((3, 1)), 3), (vec![(3, 0), (2, 1), (2, 0)], true));
    assert_eq!(page(Some((1, 0)), 3), (vec![], false));
    assert_eq!(page(None, 2), (vec![(5, 1), (5, 0)], true));
}
