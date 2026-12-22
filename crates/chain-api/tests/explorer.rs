//! The block explorer's routes over a driver on the engine, wired as the
//! node wires them, the routes on their own thread and the driver passing
//! on this one: a chain of four blocks above the anchor, a transfer in the
//! first, and a block that lost its place to another, which the store
//! holds off the chain.
//!
//! - a block by its height and by its root: its header, its transaction
//!   with the result execution gave, its proposer and votes from its
//!   day's log, its parent and the next block; the anchor at height 0;
//! - the block off the chain, with the chain's block at its height;
//! - a transaction by its ID, from both sides;
//! - a search by height, by ID, by an ID's first digits, by address;
//! - an account at the head, and its transfers;
//! - 404 above the head, for a root or a transaction the node doesn't hold,
//!   and for an identity nothing names.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chain_api::chain::ChainInfo;
use chain_api::{AskFn, EngineChainApi};
use chain_block::anchor::Anchor;
use chain_block::testing::{genesis, sched, Body, Chain as TestChain, Keyed, Owned, NID};
use chain_node::driver::inbox::{Caps, Peer, Pushed, Received};
use chain_node::driver::ports::{Command, Ports};
use chain_node::driver::run::Pass;
use chain_node::driver::{Core, Open, ScheduleClock, Time};
use chain_node::engine::daily::{Daily, OwnDay};
use chain_node::engine::Engine;
use chain_node::read::ports::{command, ports};
use chain_node::read::OwnAccount;
use chain_node::sm::forkchoice::SlotClock;
use chain_node::store::index::Index;
use chain_node::store::mem::MemStore;
use chain_state::keys::HolderKind;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;
use chain_tx::testing::Wallet;
use node_api::chain::{
    AccountKind, BlockId, BlockState, ChainApi, ChainApiError, ChainState, Coverage, Direction, FindMatch,
    TransferState,
};
use node_api::hex::{h, h32};
use node_ui::fake::chain::{ChainStory, FakeChain};

type Eng = Engine<MemStore, Peer>;

const E: u128 = 1_000_000_000_000_000_000;

struct NoDays;

impl Daily for NoDays {
    fn day(&self, _: u32) -> Option<Arc<OwnDay>> {
        None
    }
}

struct At(AtomicU64);

impl Time for At {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    fn may_sign(&self) -> bool {
        true
    }
}

fn clock() -> ScheduleClock {
    ScheduleClock::new(Arc::new(sched(vec![]))).expect("the test chain's schedule checks")
}

fn holder() -> Wallet {
    Wallet::from_seed(b"explorer sender")
}

fn word(a: &[u8; 20]) -> B32 {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

const TO: [u8; 20] = [0x92; 20];

fn funded(s: &Schedule) -> Anchor {
    let mut anchor = genesis(s);
    chain_exec::money::credit(
        &mut anchor.state,
        HolderKind::Address,
        &word(&holder().address()),
        &chain_tx::ids::asset_fake6529(),
        100 * E,
    )
    .unwrap();
    anchor
}

/// The holder's transfer of 7 to [`TO`], valid at slot 1.
fn transfer() -> (Vec<u8>, B32) {
    use chain_tx::envelope::SignedTx;
    use chain_tx::header::TxHeader;
    use chain_tx::ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS};
    let w = holder();
    let rules = chain_tx::rules::Rules::v1(NID);
    let op = Op::BalanceTransfer(BalanceTransfer {
        asset_id: rules.currency_asset,
        amount: 7 * E,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: word(&TO),
        memo: [0; 32],
    });
    let at = clock().slot_start(1);
    let header = TxHeader {
        rule_version: rules.version,
        principal: [0; 32],
        key_type: 1,
        key_id: w.key_id(),
        nonce: 0,
        not_before: at - 60_000,
        expires_at: at + 3_600_000,
        fee_mode: 3,
        max_fee: E,
        max_work: 200_000,
        tip_per_ru: 0,
        ..TxHeader::default()
    };
    let (op_type, body) = (op.code(), op.to_value());
    let mut tx = SignedTx { network_id: NID, header, op_type, op_version: 1, body, signatures: vec![] };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![w.entry(&id)];
    (tx.encode().unwrap(), id)
}

fn info(s: &Schedule) -> ChainInfo {
    let fake = FakeChain::new(ChainStory::Live, 20_780, 0, "Mac mini").chain();
    ChainInfo {
        state: ChainState::Live,
        reason: None,
        off_detail: None,
        proposes: true,
        proposes_why: None,
        network_id: Some(NID),
        registry_domain: [0x77; 32],
        start_day: s.cycle_day(0).and_then(|d| u32::try_from(d).ok()),
        start_ms: s.slot_start_ms(0),
        currency: fake.currency,
        switch: None,
        catch_up: None,
        schedule: Some(Arc::new(s.clone())),
        sync: None,
        own_turns: Vec::new(),
        own_turns_day: None,
        refetch: None,
        tdh_days: None,
    }
}

/// The chain the test feeds the node: blocks at slots 1 to 3 and 5, a
/// transfer in the first, and at slot 4 a block on block 2 that block 3's
/// chain leaves behind.
struct Fed {
    blocks: Vec<Owned>,
    lost: Owned,
    tx_id: B32,
}

fn chain(s: &Schedule) -> Fed {
    let mut tc = TestChain::anchored(s.clone(), funded(s));
    let (tx, tx_id) = transfer();
    let mut blocks = Vec::new();
    let b1 = tc.build(1, Body { txs: vec![tx], ..Body::default() });
    tc.apply(&b1);
    blocks.push(b1);
    let b2 = tc.build(2, Body::default());
    tc.apply(&b2);
    blocks.push(b2);
    let b3 = tc.build(3, Body::default());
    let lost = tc.build(4, Body::default());
    tc.apply(&b3);
    blocks.push(b3);
    let b4 = tc.build(5, Body::default());
    tc.apply(&b4);
    blocks.push(b4);
    Fed { blocks, lost, tx_id }
}

fn node(s: &Schedule) -> (Core<Eng>, EngineChainApi, Anchor) {
    let anchor = funded(s);
    let w = holder();
    let e = Engine::from_anchor(MemStore::new(), &anchor, s.clone(), Arc::new(Keyed), Arc::new(NoDays)).unwrap();
    let own = vec![OwnAccount { account: word(&w.address()), address: Some(w.address()), keys: Vec::new() }];
    let (ix, rd, reads) = ports(Index::in_memory_with_days(), Arc::new(s.clone()), own);
    let ports = Ports { index: Some(Box::new(ix)), read: Some(Box::new(rd)), ..Ports::default() };
    let time = Arc::new(At(AtomicU64::new(clock().slot_start(6) + 1)));
    let c = Core::new(e, anchor.root, Open::default(), clock(), time, ports, Caps::default());
    let inboxes = c.inboxes().clone();
    let push = move |q: Command<Eng>| inboxes.api.push(Peer::Own, q) == Pushed::Queued;
    let ask: AskFn = Arc::new(move |q| push(command::<MemStore>(q)));
    let info = info(s);
    let api = EngineChainApi::new(Arc::new(move || reads.latest()), Arc::new(move || info.clone())).with_ask(ask);
    (c, api, anchor)
}

fn drive<T: Send + 'static>(c: &mut Core<Eng>, f: impl FnOnce() -> T + Send + 'static) -> T {
    let h = std::thread::spawn(f);
    for _ in 0..2_000 {
        if h.is_finished() {
            break;
        }
        c.pass();
        std::thread::sleep(Duration::from_millis(2));
    }
    h.join().expect("the routes' thread")
}

#[test]
fn the_explorer_reads_the_chain_the_node_holds() {
    let s = sched(vec![]);
    let (mut c, api, anchor) = node(&s);
    let fed = chain(&s);
    let mut all: Vec<&Owned> = fed.blocks.iter().collect();
    all.insert(3, &fed.lost);
    for b in all {
        let r =
            Received { bytes: b.block.encode(), received_ms: clock().slot_start(b.block.header.slot), ticket: None };
        c.inboxes().blocks.push(Peer::Net("peer".into()), r);
        c.pass();
    }
    for _ in 0..3 {
        c.pass();
    }
    let roots: Vec<String> = fed.blocks.iter().map(|b| h32(&b.root())).collect();
    let lost = h32(&fed.lost.root());
    let tx_id = h32(&fed.tx_id);
    let me = h(&holder().address());
    let to = h(&TO);

    let a = api.clone();
    let (a2, root0) = (a.clone(), roots[0].clone());
    let (r1, r1_root) = drive(&mut c, move || (a2.block(&BlockId::Height(1)), a2.block(&BlockId::Root(root0))));
    let b1 = r1.expect("block 1");
    assert_eq!(b1, r1_root.expect("block 1 by its root"), "by height or by root");
    assert_eq!((b1.height, b1.root.clone(), b1.state), (1, roots[0].clone(), BlockState::NotFinal));
    assert_eq!(b1.parent.as_ref().map(|p| (p.height, p.root.clone())), Some((0, h32(&anchor.root))));
    assert_eq!(b1.next.as_ref().map(|n| (n.height, n.root.clone())), Some((2, roots[1].clone())));
    assert_eq!(b1.transactions.len(), 1);
    let t = &b1.transactions[0];
    assert_eq!(
        (t.id.clone(), t.kind.as_str(), t.from.clone(), t.to.clone()),
        (tx_id.clone(), "transfer", me.clone(), Some(to.clone()))
    );
    assert!(t.result.as_ref().is_some_and(|r| r.ok) && t.fee.is_some() && t.computation.is_some(), "{t:?}");
    assert_eq!(
        (t.state, t.own, t.block.as_ref().map(|b| (b.position, b.of))),
        (TransferState::InBlock, Some(Direction::Out), Some((0, 1)))
    );
    let p = b1.proposer.as_ref().expect("a proposer");
    assert!(p.recorded && p.account.is_some() && p.key_code.is_some(), "from its day's log: {p:?}");
    assert_eq!((b1.votes.as_ref().map(Vec::len), b1.votes_recorded), (Some(0), Coverage::All));
    assert_eq!(b1.fees, t.fee);
    assert!(!b1.resources.is_empty() && b1.resources.iter().all(|r| r.kind.is_some()));

    // The anchor, final at height 0: no parent, no proposer.
    let a2 = a.clone();
    let b0 = drive(&mut c, move || a2.block(&BlockId::Height(0))).expect("the anchor");
    assert_eq!(
        (b0.root.clone(), b0.state, b0.parent.clone(), b0.proposer.clone()),
        (h32(&anchor.root), BlockState::Final, None, None)
    );
    assert_eq!(b0.next.map(|n| n.root), Some(roots[0].clone()));

    // The block that lost its place: off the chain, with the chain's
    // block at its height.
    let (a2, l2) = (a.clone(), lost.clone());
    let off = drive(&mut c, move || a2.block(&BlockId::Root(l2))).expect("held off the chain");
    assert_eq!((off.state, off.next.clone()), (BlockState::OffChain, None));
    assert_eq!(off.chain_block.map(|l| (l.height, l.root)), Some((3, roots[2].clone())));

    // Above the head, and a root the store doesn't hold.
    let a2 = a.clone();
    let (above, unknown) =
        drive(&mut c, move || (a2.block(&BlockId::Height(5)), a2.block(&BlockId::Root(h32(&[0x3c; 32])))));
    assert_eq!((above, unknown), (Err(ChainApiError::NotFound), Err(ChainApiError::NotFound)));

    // The transaction, from the sender's side and as found.
    let (a2, id2) = (a.clone(), tx_id.clone());
    let (tv, none) = drive(&mut c, move || (a2.tx(&id2), a2.tx(&h32(&[0x3d; 32]))));
    let tv = tv.expect("the transfer");
    assert_eq!((tv.tx.block.as_ref().map(|b| b.height), tv.tx.own), (Some(1), Some(Direction::Out)));
    assert_eq!(none, Err(ChainApiError::NotFound));

    // A search: by height, by ID, by its first digits, by address.
    let (a2, id2, r2, me2) = (a.clone(), tx_id.clone(), roots[1].clone(), me.clone());
    let found = drive(&mut c, move || {
        [a2.find("2"), a2.find(&id2), a2.find(&id2[..10]), a2.find(&r2), a2.find(&me2), a2.find("nothing here")]
            .map(|f| f.expect("a search").matches)
    });
    assert!(matches!(&found[0][..], [FindMatch::Block { height: 2, on_chain: true, .. }]), "{:?}", found[0]);
    assert!(matches!(&found[1][..], [FindMatch::Tx { height: Some(1), .. }]), "{:?}", found[1]);
    assert!(found[2].iter().any(|m| matches!(m, FindMatch::Tx { id, .. } if *id == tx_id)), "{:?}", found[2]);
    assert!(matches!(&found[3][..], [FindMatch::Block { height: 2, .. }]), "{:?}", found[3]);
    assert!(matches!(&found[4][..], [FindMatch::Account { own: true, .. }]), "{:?}", found[4]);
    assert!(found[5].is_empty());

    // The accounts at the head, and their transfers.
    let (a2, me2, to2) = (a.clone(), me.clone(), to.clone());
    let (mine, theirs, nobody, sent, got) = drive(&mut c, move || {
        (
            a2.account(&me2),
            a2.account(&to2),
            a2.account(&h32(&[0x3e; 32])),
            a2.account_transfers(&me2, None, 20),
            a2.account_transfers(&to2, None, 20),
        )
    });
    let mine = mine.expect("this computer's account");
    let fee = t.fee.expect("a fee").0;
    assert_eq!((mine.kind, mine.own, mine.available.0), (AccountKind::Address, true, 100 * E - 7 * E - fee));
    let theirs = theirs.expect("any address is an account");
    assert_eq!((theirs.own, theirs.available.0, theirs.validator.is_none()), (false, 7 * E, true));
    assert_eq!(nobody, Err(ChainApiError::NotFound), "an identity nothing names");
    let sent = sent.expect("its transfers").transfers;
    let got = got.expect("its transfers").transfers;
    assert_eq!(sent.iter().map(|t| (t.id.clone(), t.dir)).collect::<Vec<_>>(), vec![(tx_id.clone(), Direction::Out)]);
    assert_eq!(
        got.iter().map(|t| (t.id.clone(), t.dir, t.counterparty.clone())).collect::<Vec<_>>(),
        vec![(tx_id, Direction::In, me)]
    );
}
