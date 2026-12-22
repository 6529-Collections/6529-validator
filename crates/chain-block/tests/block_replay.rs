//! Compare a block producer with a reader catching up from retained bytes.
//! Use the fixture network and its preview rules. The reader reopens its state
//! store at each height and keeps the roster lists and parent metadata beside it.
//! This exercises the block path separately from the joint schedule tests.
#![cfg(feature = "test-chain")]

use chain_block::{
    codec::{Section, SEC_TXS},
    copy::match_bytes,
    frame::{apply_block, build_block, keep_tx_writes, Applied, Verdict},
    roots::{body_roots, proposal_digest, results_root},
    testing::{logs_clock, rules, sched, sign, verdict, Body, Chain, Keyed, Owned, NID, SLOT_MS, T0},
};
use chain_exec::{
    money,
    typed::{self, Asset, IdentityImport, Pool, Swap},
};
use chain_state::{
    keys::{self, HolderKind},
    store::FileStore,
    Diff, State,
};
use chain_tx::{
    codes::{self, Reject},
    envelope::SignedTx,
    hash::{address_word, B32, ZERO32},
    header::TxHeader,
    ids::{asset_fake6529, NETWORK_ID_CHAIN_1},
    ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS},
    pool_ops::{self, state, PoolCreate, PoolSwap},
    rules::Rules,
    schedule::Entry,
    testing::Wallet,
};
use std::{fs, path::Path};

const UNIT: u128 = 1_000_000_000_000_000_000;
const ART: B32 = [0x33; 32];

fn wallet(index: u8) -> Wallet {
    Wallet::from_seed(&[b'p', index])
}

fn holder(i: u8) -> B32 {
    address_word(&wallet(i).address())
}

fn chain() -> Chain {
    assert_ne!(NID, NETWORK_ID_CHAIN_1);
    let mut c = Chain::new(sched(vec![]));
    let marker = Entry::new(1, Rules { system_work_bps: 1700, ..rules() }.params(), 4, T0 + 4 * SLOT_MS);
    c.sched = sched(vec![marker]).map_rule_sets(|r| {
        if r.system_work_bps == 1700 {
            logs_clock(Rules::rule19_devnet(NID))
        } else {
            r.clone()
        }
    });
    assert_eq!(c.sched.rules_at(3).unwrap().version, 1);
    let active = c.sched.rules_at(4).unwrap();
    assert_eq!(active.version, 19);
    assert!(!active.joint_19());
    let asset = Asset {
        kind: 2,
        decimals: 18,
        cap: 21_000_000 * UNIT,
        issued: 4_000 * UNIT,
        burned: 0,
        controller: [0x52; 32],
        symbol: "ART".into(),
    };
    typed::put(&mut c.state, &keys::asset(&ART), &asset).unwrap();
    let done = IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 1 };
    typed::put(&mut c.state, &keys::identity_import(), &done).unwrap();
    for i in 1..=4 {
        for asset_id in [asset_fake6529(), ART] {
            money::credit(&mut c.state, HolderKind::Address, &holder(i), &asset_id, 1000 * UNIT).unwrap();
        }
    }
    c
}

fn transaction(i: u8, slot: u64, nonce: u64, op: Op) -> (Vec<u8>, B32) {
    assert_ne!(NID, NETWORK_ID_CHAIN_1);
    let w = wallet(i);
    let at = T0 + slot * SLOT_MS;
    let mut t = SignedTx {
        network_id: NID,
        header: TxHeader {
            rule_version: 19,
            principal: ZERO32,
            key_type: 1,
            key_id: w.key_id(),
            nonce,
            not_before: at,
            expires_at: at + 60_000,
            fee_mode: 3,
            max_fee: 10 * UNIT,
            max_work: 400_000,
            tip_per_ru: 1_000_000_000,
            ..TxHeader::default()
        },
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let id = t.tx_id().unwrap();
    t.signatures.push(w.entry(&id));
    (t.encode().unwrap(), id)
}

fn art(s: &State, account: u8) -> u128 {
    money::balance(s, HolderKind::Address, &holder(account), &ART).unwrap()
}

struct Frame {
    bytes: Vec<u8>,
    root: B32,
    state: State,
    executed: Applied,
}

// The generic Owned builder reads transactions without an active rule set.
// Pool transactions have a schema only under a schedule that enables them.
// Use the exact rules at this slot for the proposer as well as the reader.
fn build_at_slot(c: &Chain, slot: u64, transactions: Vec<Vec<u8>>) -> Owned {
    let rules = c.sched.rules_at(slot).unwrap();
    let mut proposal = c.draft(slot, Body::default());
    if !transactions.is_empty() {
        proposal.block.body.sections.push(Section { id: SEC_TXS, items: transactions });
    }
    let roots = body_roots(&proposal.block.body, |index, item| {
        let tx = SignedTx::decode_admitted(item, rules)
            .unwrap_or_else(|e| panic!("transaction {index} at slot {slot}: {e:?}"));
        assert_eq!(tx.network_id, NID);
        assert_eq!(tx.encode().unwrap().as_slice(), item);
        Ok::<_, ()>(tx.tx_leaf(&tx.tx_id().unwrap()))
    })
    .unwrap();
    proposal.block.header.body_root = roots.body_root;
    proposal.block.header.body_bytes = proposal.block.body.encoded_len() as u32;
    let seal = |b: &mut Owned| {
        let digest = proposal_digest(&NID, slot, &b.root());
        b.block.header.signature = sign(&digest, &[(&b.signer, 1)]);
    };
    seal(&mut proposal);
    let applied = verdict(build_block(&c.parent(), &proposal.block, &roots, &c.inputs()).unwrap());
    proposal.block.header.state_commitment = applied.commitment.hash();
    proposal.block.header.results_root = applied.results_root;
    proposal.block.header.resources = applied.field13.clone();
    seal(&mut proposal);
    proposal
}

fn produce(c: &mut Chain, slot: u64, transactions: Vec<Vec<u8>>) -> Frame {
    let b = build_at_slot(c, slot, transactions);
    let bytes = b.block.encode();
    let executed = c.apply(&b);
    assert_eq!(executed.results_root, results_root(&executed.results));
    assert_eq!(executed.results_root, b.block.header.results_root);
    assert_eq!(executed.commitment.hash(), b.block.header.state_commitment);
    assert_eq!(c.root, b.root());
    assert_eq!(executed.tx_writes.len(), executed.results.len());
    assert!(executed.results.iter().all(|x| x.ru_used > 0 && x.fee_paid > 0));
    Frame { bytes, root: c.root, state: c.state.copy_full(), executed }
}

fn history(gap: u64) -> Vec<Frame> {
    let mut c = chain();
    let currency = asset_fake6529();
    let (a, b) = if currency < ART { (currency, ART) } else { (ART, currency) };
    let create =
        Op::PoolCreate(PoolCreate { asset_a: a, asset_b: b, amount_a: 100 * UNIT, amount_b: 100 * UNIT, fee_bps: 30 });
    let (opening, id) = transaction(1, 4, 0, create);
    let pool_id = pool_ops::pool_id(&id);
    let swap = |asset_in, amount_in| Op::PoolSwap(PoolSwap { pool_id, asset_in, amount_in, min_out: 1 });
    let mut frames = vec![produce(&mut c, 3, vec![]), produce(&mut c, 4, vec![opening])];
    assert_eq!(frames[1].executed.results[0].code, codes::OK);
    assert_eq!(art(&c.state, 1), 900 * UNIT);
    let held = |s: &State| typed::get::<Pool, _>(s, &keys::pool(&pool_id)).unwrap();
    let before = held(&c.state);
    let slot = 5 + gap;
    let fail = transaction(2, slot, 0, swap(ART, 1000 * UNIT + 1)).0;
    let send = transaction(
        3,
        slot,
        0,
        Op::BalanceTransfer(BalanceTransfer {
            asset_id: ART,
            amount: UNIT,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: holder(1),
            memo: ZERO32,
        }),
    )
    .0;
    let mixed = produce(&mut c, slot, vec![fail, send]);
    let r = &mixed.executed.results;
    assert_eq!(r.len(), 2);
    assert_eq!(Reject { code: r[0].code, detail: r[0].detail }, Reject::field(codes::INSUFFICIENT_BALANCE, 3, 0));
    assert_eq!(r[1].code, codes::OK);
    assert_eq!(held(&c.state), before);
    assert_eq!((art(&c.state, 1), art(&c.state, 2), art(&c.state, 3)), (901 * UNIT, 1000 * UNIT, 999 * UNIT));
    frames.push(mixed);
    let sell = transaction(2, slot + 1, 1, swap(ART, UNIT)).0;
    let buy = transaction(4, slot + 1, 0, swap(currency, UNIT)).0;
    let next = produce(&mut c, slot + 1, vec![sell, buy]);
    assert_eq!(next.executed.results.len(), 2);
    assert!(next.executed.results.iter().all(|r| r.code == codes::OK));
    assert_eq!(art(&c.state, 2), 999 * UNIT);
    let order = typed::get::<Swap, _>(&c.state, &keys::swap(&pool_id, &holder(4))).unwrap();
    assert_eq!(order.state, state::CLEARED);
    assert!(order.out > 0);
    assert_eq!(art(&c.state, 4), 1000 * UNIT + order.out);
    let end = held(&c.state);
    assert_eq!((end.held_a, end.held_b), (0, 0));
    let reserve = money::balance(&c.state, HolderKind::PoolReserve, &pool_id, &ART).unwrap();
    assert_eq!((1..=4).map(|i| art(&c.state, i)).sum::<u128>() + reserve, 4000 * UNIT);
    frames.push(next);
    frames
}

fn compare(expected: &Applied, received: &Applied) {
    assert_eq!(received.results, expected.results);
    assert_eq!(received.results_root, expected.results_root);
    assert_eq!(received.field13, expected.field13);
    assert_eq!(received.slot_work, expected.slot_work);
    assert_eq!(received.system_items_work, expected.system_items_work);
    assert_eq!(received.tx_writes, expected.tx_writes);
    assert_eq!(received.fee_payers, expected.fee_payers);
    assert_eq!(received.commitment.encode(), expected.commitment.encode());
    assert_eq!(received.prepared.diff(), expected.prepared.diff());
}

fn same_state(a: &State, b: &State) {
    assert_eq!(a.roots(), b.roots());
    assert_eq!(a.entries().unwrap(), b.entries().unwrap());
    for i in 1..=4 {
        let fee_balance = |s: &State| money::balance(s, HolderKind::Address, &holder(i), &asset_fake6529()).unwrap();
        assert_eq!(art(a, i), art(b, i));
        assert_eq!(fee_balance(a), fee_balance(b));
    }
}

fn catch_up(gap: u64) {
    keep_tx_writes(|_| true);
    let frames = history(gap);
    let mut peer = chain();
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(root).unwrap();
    let dir = root.join(format!("blocks-{gap}-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let mut disk = FileStore::open(&dir).unwrap();
    let initial: Diff = peer.state.entries().unwrap().into_iter().map(|(k, v)| (k, Some(v))).collect();
    disk.commit(0, &initial).unwrap();
    drop(disk);
    for f in &frames {
        let mut disk = FileStore::open(&dir).unwrap();
        assert_eq!(disk.cut_bytes(), 0);
        assert_eq!(disk.height(), Some(peer.height));
        peer.state = disk.state().copy_full();
        let block = match_bytes(&f.bytes, &NID, &peer.sched, &Keyed).unwrap();
        let h = &block.block().header;
        assert_eq!(h.parent_root, peer.root);
        assert_eq!(h.height, peer.height + 1);
        assert_eq!(h.rule_version, if h.slot < 4 { 1 } else { 19 });
        assert_eq!(block.root(), f.root);
        let before = peer.state.roots();
        let read = |now| apply_block(&peer.parent(), &block, now, &peer.inputs()).unwrap();
        assert!(matches!(read(h.slot - 1), Verdict::Held));
        assert_eq!(peer.state.roots(), before);
        let replayed = *verdict(read(12));
        compare(&f.executed, &replayed);
        let ids: Vec<_> = replayed.results.iter().map(|x| x.tx_id).collect();
        assert_eq!(ids.as_slice(), block.tx_ids());
        assert_eq!(results_root(&replayed.results), h.results_root);
        assert_eq!(replayed.commitment.hash(), h.state_commitment);
        assert_eq!(peer.state.roots(), before);
        disk.commit(h.height, replayed.prepared.diff()).unwrap();
        if h.height == 2 {
            disk.compact().unwrap();
        }
        peer.lists.keep(&replayed.fixes);
        peer.beside = replayed.beside;
        peer.root = block.root();
        peer.slot = h.slot;
        peer.height = h.height;
        same_state(disk.state(), &f.state);
        drop(disk);
        let reopened = FileStore::open(&dir).unwrap();
        assert_eq!(reopened.cut_bytes(), 0);
        assert_eq!(reopened.height(), Some(h.height));
        same_state(reopened.state(), &f.state);
    }
    assert_eq!(peer.height, 4);
    assert_eq!(peer.slot, 6 + gap);
    assert_eq!(dir.canonicalize().unwrap().parent(), Some(root.canonicalize().unwrap().as_path()));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn delayed_import_matches_the_producer() {
    catch_up(0)
}

#[test]
fn delayed_import_after_a_missed_slot() {
    catch_up(1)
}
