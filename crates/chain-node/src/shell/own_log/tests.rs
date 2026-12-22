use super::*;

/// A fresh folder for one test, under the system's temp folder.
fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("h15-ownlog-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn id(n: u8) -> B32 {
    [n; 32]
}

fn open(p: &Path) -> (OwnLog, Opened) {
    OwnLog::open(p).unwrap()
}

#[test]
fn a_sent_transaction_survives_a_reopen() {
    let p = dir("sent").join("mempool").join("own.log");
    let (mut log, opened) = open(&p);
    assert_eq!(opened, Opened::default());
    assert!(log.sent(id(1), b"tx one", 1_000).unwrap());
    assert!(log.sent(id(2), b"tx two", 900).unwrap());
    drop(log);
    let (log, opened) = open(&p);
    assert_eq!(opened, Opened::default());
    let t = log.get(&id(1)).unwrap();
    assert_eq!((t.bytes.as_slice(), t.sent_ms, t.state), (&b"tx one"[..], 1_000, OwnState::Held));
    // Held, oldest sent first: what a restart sends again.
    assert_eq!(log.held().iter().map(|t| t.tx_id).collect::<Vec<_>>(), vec![id(2), id(1)]);
}

#[test]
fn each_state_is_kept_with_its_fields() {
    let p = dir("states").join("own.log");
    let (mut log, _) = open(&p);
    for n in 1..=4 {
        log.sent(id(n), &[n; 10], u64::from(n)).unwrap();
    }
    let bad = Reject { code: 0x0305, detail: 7 };
    let states = [
        (id(1), OwnState::Dropped { why: Dropped::Inadmissible(bad), at_ms: 50 }),
        (id(2), OwnState::Included { root: [9; 32], slot: 77 }),
        (id(3), OwnState::Dropped { why: Dropped::Replaced, at_ms: 60 }),
    ];
    for (t, s) in states {
        assert!(log.state(&t, s).unwrap());
    }
    // A reorg brings 2 back: held again.
    assert!(log.state(&id(2), OwnState::Held).unwrap());
    drop(log);
    let (log, _) = open(&p);
    assert_eq!(log.get(&id(1)).unwrap().state, states[0].1);
    assert_eq!(log.get(&id(2)).unwrap().state, OwnState::Held);
    assert_eq!(log.get(&id(3)).unwrap().state, states[2].1);
    assert_eq!(log.get(&id(4)).unwrap().state, OwnState::Held);
    // Every reason round-trips.
    let whys = [
        Dropped::NextPassed,
        Dropped::Expired,
        Dropped::Inadmissible(bad),
        Dropped::Replaced,
        Dropped::OutsideWindow,
        Dropped::Evicted,
    ];
    for why in whys {
        let mut txs = BTreeMap::new();
        apply(&mut txs, &sent_body(&id(5), b"x", 1).unwrap()).unwrap();
        let s = OwnState::Dropped { why, at_ms: 3 };
        apply(&mut txs, &state_body(&id(5), &s)).unwrap();
        assert_eq!(txs[&id(5)].state, s);
    }
}

#[test]
fn a_repeat_writes_nothing() {
    let p = dir("repeat").join("own.log");
    let (mut log, _) = open(&p);
    assert!(log.sent(id(1), b"a", 1).unwrap());
    let len = log.len();
    // The same txId again, the same state again, a txId never sent.
    assert!(!log.sent(id(1), b"other bytes", 2).unwrap());
    assert!(!log.state(&id(1), OwnState::Held).unwrap());
    assert!(!log.state(&id(2), OwnState::Held).unwrap());
    assert_eq!(log.len(), len);
    assert_eq!(fs::metadata(&p).unwrap().len(), len);
    assert_eq!(log.get(&id(1)).unwrap().bytes, b"a");
}

#[test]
fn a_torn_last_record_is_cut_off() {
    let p = dir("torn").join("own.log");
    let (mut log, _) = open(&p);
    log.sent(id(1), b"kept", 1).unwrap();
    let good = log.len();
    drop(log);
    // Half of a second record: an append a crash cut short.
    let half = frame(&sent_body(&id(2), b"lost", 2).unwrap());
    let mut f = OpenOptions::new().append(true).open(&p).unwrap();
    f.write_all(&half[..half.len() / 2]).unwrap();
    drop(f);
    let (log, opened) = open(&p);
    assert_eq!(opened.torn, (half.len() / 2) as u64);
    assert_eq!(fs::metadata(&p).unwrap().len(), good);
    assert!(log.get(&id(1)).is_some() && log.get(&id(2)).is_none());
}

#[test]
fn a_failed_appends_part_record_is_cut_before_the_next_record() {
    // H9's probe: half a record from an append that failed part way (a
    // full disk), written while the log is open, then a good append. The
    // good record must follow the last good one, or the next open reads
    // the half record before it as damage and the shell can't open.
    let p = dir("part").join("own.log");
    let (mut log, _) = open(&p);
    log.sent(id(1), b"kept", 1).unwrap();
    let good = log.len();
    let half = frame(&sent_body(&id(2), b"failed", 2).unwrap());
    let mut f = OpenOptions::new().append(true).open(&p).unwrap();
    f.write_all(&half[..half.len() / 2]).unwrap();
    drop(f);
    assert!(log.sent(id(3), b"after", 3).unwrap());
    assert!(log.state(&id(1), OwnState::Included { root: [9; 32], slot: 4 }).unwrap());
    assert_eq!(fs::metadata(&p).unwrap().len(), log.len());
    assert!(log.len() > good);
    drop(log);
    let (log, opened) = open(&p);
    assert_eq!(opened, Opened::default());
    assert!(log.get(&id(2)).is_none());
    assert_eq!(log.get(&id(3)).unwrap().bytes, b"after");
    assert_eq!(log.get(&id(1)).unwrap().state, OwnState::Included { root: [9; 32], slot: 4 });
}

#[test]
fn a_log_cut_under_the_node_writes_nothing_more() {
    let p = dir("short").join("own.log");
    let (mut log, _) = open(&p);
    log.sent(id(1), b"one", 1).unwrap();
    log.sent(id(2), b"two", 2).unwrap();
    let f = OpenOptions::new().write(true).open(&p).unwrap();
    f.set_len(log.len() - 5).unwrap();
    drop(f);
    let before = fs::read(&p).unwrap();
    let e = log.sent(id(3), b"three", 3).unwrap_err();
    assert!(e.to_string().contains("shorter"), "{e}");
    assert!(log.get(&id(3)).is_none());
    assert_eq!(fs::read(&p).unwrap(), before, "nothing written");
}

#[test]
fn a_zero_filled_tail_is_torn() {
    let p = dir("zeros").join("own.log");
    let (mut log, _) = open(&p);
    log.sent(id(1), b"kept", 1).unwrap();
    drop(log);
    let mut f = OpenOptions::new().append(true).open(&p).unwrap();
    f.write_all(&[0; 300]).unwrap();
    drop(f);
    let (log, opened) = open(&p);
    assert_eq!(opened.torn, 300);
    assert!(log.get(&id(1)).is_some());
}

#[test]
fn a_bad_record_with_a_good_one_after_it_is_damage() {
    let p = dir("damage").join("own.log");
    let (mut log, _) = open(&p);
    log.sent(id(1), b"first", 1).unwrap();
    log.sent(id(2), b"second", 2).unwrap();
    drop(log);
    let mut bytes = fs::read(&p).unwrap();
    bytes[14] ^= 0xff; // inside the first record's body
    fs::write(&p, &bytes).unwrap();
    assert!(matches!(OwnLog::open(&p), Err(OwnLogError::Damaged { offset: 0 })));
    // Nothing was cut.
    assert_eq!(fs::read(&p).unwrap(), bytes);
}

#[test]
fn a_state_for_a_transaction_never_sent_is_damage() {
    let p = dir("orphan").join("own.log");
    let mut bytes = frame(&sent_body(&id(1), b"a", 1).unwrap());
    let at = bytes.len();
    bytes.extend(frame(&state_body(&id(2), &OwnState::Included { root: [1; 32], slot: 3 })));
    fs::write(&p, &bytes).unwrap();
    assert!(matches!(OwnLog::open(&p), Err(OwnLogError::Damaged { offset }) if offset == at as u64));
}

#[test]
fn a_second_sent_record_of_one_txid_is_damage() {
    let p = dir("twice").join("own.log");
    let mut bytes = frame(&sent_body(&id(1), b"a", 1).unwrap());
    bytes.extend(frame(&sent_body(&id(1), b"a", 1).unwrap()));
    fs::write(&p, &bytes).unwrap();
    assert!(matches!(OwnLog::open(&p), Err(OwnLogError::Damaged { .. })));
}

/// A real SignedTx at `nonce`, valid until `expires_at`.
fn signed(nonce: u64, expires_at: u64) -> Vec<u8> {
    use chain_tx::envelope::SignedTx;
    use chain_tx::header::TxHeader;
    use chain_tx::ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS};
    let w = chain_tx::testing::Wallet::from_seed(b"own log");
    let op = Op::BalanceTransfer(BalanceTransfer {
        asset_id: chain_tx::ids::asset_fake6529(),
        amount: 1,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: chain_tx::hash::address_word(&w.address()),
        memo: [0; 32],
    });
    let header = TxHeader {
        rule_version: 1,
        key_type: 1,
        key_id: w.key_id(),
        nonce,
        expires_at,
        fee_mode: 3,
        max_fee: 1,
        max_work: 1,
        ..TxHeader::default()
    };
    let mut s = SignedTx {
        network_id: [7; 32],
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = s.tx_id().unwrap();
    s.signatures = vec![w.entry(&id)];
    s.encode().unwrap()
}

#[test]
fn compaction_keeps_a_finished_transaction_until_its_expiry() {
    // C2's send book: a dropped transfer stays in own.log until its
    // expiresAt has passed, the newest sent_ms being own.log's now, even
    // when it is the oldest of more than KEEP_FINISHED finished ones.
    let p = dir("compact-expiry").join("own.log");
    let (mut log, _) = open(&p);
    let n = KEEP_FINISHED + 10;
    let newest = n as u64 + 1;
    let (live, dead) = (signed(0, newest + 1), signed(1, newest));
    for (i, tx) in [&live, &dead].into_iter().enumerate() {
        let id = chain_tx::hash::keccak256(tx);
        log.sent(id, tx, i as u64).unwrap();
        log.state(&id, OwnState::Dropped { why: Dropped::Evicted, at_ms: i as u64 }).unwrap();
    }
    for i in 2..=newest {
        let mut t = [0u8; 32];
        t[..8].copy_from_slice(&i.to_be_bytes());
        log.sent(t, b"payload", i).unwrap();
        log.state(&t, OwnState::Included { root: [2; 32], slot: i }).unwrap();
    }
    drop(log);
    let (log, opened) = open(&p);
    assert!(opened.compacted);
    let kept = log.get(&chain_tx::hash::keccak256(&live)).unwrap();
    assert_eq!(kept.state, OwnState::Dropped { why: Dropped::Evicted, at_ms: 0 });
    assert_eq!((kept.nonce(), kept.expires_at()), (Some(0), Some(newest + 1)));
    assert!(log.get(&chain_tx::hash::keccak256(&dead)).is_none(), "expired at the newest sent_ms");
    assert_eq!(log.all().count(), KEEP_FINISHED + 1);
}

#[test]
fn opening_compacts_past_the_finished_bound() {
    let p = dir("compact").join("own.log");
    let (mut log, _) = open(&p);
    let n = KEEP_FINISHED + 10;
    for i in 0..n {
        let mut t = [0u8; 32];
        t[..8].copy_from_slice(&(i as u64).to_be_bytes());
        log.sent(t, b"payload", i as u64).unwrap();
        // All but three finish.
        if i >= 3 {
            log.state(&t, OwnState::Included { root: [2; 32], slot: i as u64 }).unwrap();
        }
    }
    let before = log.len();
    drop(log);
    let (log, opened) = open(&p);
    assert!(opened.compacted);
    assert!(fs::metadata(&p).unwrap().len() < before);
    // Every held one stays, and the latest finished ones by sent_ms.
    assert_eq!(log.held().len(), 3);
    let finished: Vec<u64> = log.all().filter(|t| t.state != OwnState::Held).map(|t| t.sent_ms).collect();
    assert_eq!(finished.len(), KEEP_FINISHED);
    assert_eq!(finished.iter().min(), Some(&((n - KEEP_FINISHED) as u64)));
    drop(log);
    // Compacted, it opens as it is, the same transactions.
    let (log, opened) = open(&p);
    assert_eq!(opened, Opened::default());
    assert_eq!(log.all().count(), KEEP_FINISHED + 3);
    // No scratch file is left beside it.
    let left: Vec<_> = fs::read_dir(p.parent().unwrap()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(left, vec![std::ffi::OsString::from("own.log")]);
}

#[test]
fn a_transaction_too_large_is_refused_and_writes_nothing() {
    let p = dir("large").join("own.log");
    let (mut log, _) = open(&p);
    assert!(log.sent(id(1), &vec![0; MAX_BODY], 1).is_err());
    assert_eq!(log.len(), 0);
    assert!(log.get(&id(1)).is_none());
}

/// The byte range of the sent record that carries `tx`.
fn sent_record_at(bytes: &[u8], tx: &[u8]) -> std::ops::Range<usize> {
    let at = bytes.windows(tx.len()).position(|w| w == tx).unwrap();
    let start = bytes[..at].windows(8).rposition(|w| w == MARKER).unwrap();
    let (_, end) = next_record(bytes, start).unwrap();
    start..end
}

#[test]
fn salvage_keeps_the_held_transactions_on_both_sides_of_the_damage() {
    // H2's M1: damage between two held transactions. Both are kept, the
    // damaged record's bytes are counted lost, and the damaged file is
    // copied aside whole.
    let p = dir("salvage").join("own.log");
    let (mut log, _) = open(&p);
    log.sent(id(1), b"before the damage", 1).unwrap();
    log.sent(id(3), b"the damaged one", 2).unwrap();
    log.sent(id(2), b"after the damage", 3).unwrap();
    drop(log);
    let mut bytes = fs::read(&p).unwrap();
    let r = sent_record_at(&bytes, b"the damaged one");
    bytes[r.start + 20] ^= 0xff;
    fs::write(&p, &bytes).unwrap();
    assert!(matches!(OwnLog::open(&p), Err(OwnLogError::Damaged { .. })));
    let s = salvage(&p, 77).unwrap();
    assert_eq!((s.kept, s.held, s.lost_bytes), (2, 2, r.len() as u64));
    assert_eq!(s.aside, p.with_file_name("own.log.damaged-77"));
    assert_eq!(fs::read(&s.aside).unwrap(), bytes, "the damaged file, whole");
    let (log, opened) = open(&p);
    assert_eq!(opened, Opened::default());
    assert_eq!(log.held().iter().map(|t| t.tx_id).collect::<Vec<_>>(), vec![id(1), id(2)]);
    assert_eq!(log.get(&id(2)).unwrap().bytes, b"after the damage");
    assert!(log.get(&id(3)).is_none());
}

#[test]
fn salvage_never_replaces_an_earlier_copy_and_leaves_out_orphan_states() {
    let p = dir("salvage-twice").join("own.log");
    let (mut log, _) = open(&p);
    log.sent(id(1), b"kept", 1).unwrap();
    log.sent(id(2), b"lost sent record", 2).unwrap();
    log.state(&id(2), OwnState::Included { root: [5; 32], slot: 9 }).unwrap();
    drop(log);
    let mut bytes = fs::read(&p).unwrap();
    let r = sent_record_at(&bytes, b"lost sent record");
    bytes[r.start + 20] ^= 0xff;
    fs::write(&p, &bytes).unwrap();
    let first = salvage(&p, 5).unwrap();
    // The state record of the lost transaction checks but names no sent
    // record left: it is lost too.
    assert_eq!((first.kept, first.held), (1, 1));
    assert_eq!(first.lost_bytes, (bytes.len() - r.start) as u64);
    // The same file damaged again, salvaged at the same time: a new copy.
    fs::write(&p, &bytes).unwrap();
    let second = salvage(&p, 5).unwrap();
    assert_eq!(second.aside, p.with_file_name("own.log.damaged-5-1"));
    assert!(first.aside.exists() && second.aside.exists());
    let (log, _) = open(&p);
    assert_eq!(log.all().count(), 1);
}
