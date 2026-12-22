//! A transfer sent end to end through H15's pool (the C2 review's L13): the
//! routes over a driver on the engine, with the API's ports and the mempool
//! shell wired as the node wires them, the routes on their own thread and
//! the driver passing on this one.
//!
//! - the draft is admitted by the pool at the engine's head and own.log
//!   holds it once;
//! - a retry of the same signed draft, and the same bytes handed to the
//!   pool again, answer as sent and write nothing more;
//! - the transfer is listed waiting, and the next draft takes the nonce
//!   after it;
//! - after a restart, a new book takes it back from own.log.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use chain_api::chain::ChainInfo;
use chain_api::{AskFn, EngineChainApi, OwnAllFn, OwnAllReply, OwnFn, SubmitFn};
use chain_block::anchor::Anchor;
use chain_block::testing::{genesis, sched, Body, Chain as TestChain, Keyed, NID};
use chain_node::driver::inbox::Received;
use chain_node::driver::inbox::{Caps, Inboxes, Peer, Pushed};
use chain_node::driver::ports::{Command, Cx, Ports};
use chain_node::driver::run::Pass;
use chain_node::driver::{Core, Open, ScheduleClock, Time};
use chain_node::engine::daily::{Daily, OwnDay};
use chain_node::engine::Engine;
use chain_node::read::ports::{add_own_command, command, own_states_command, ports, OwnReply, Reads};
use chain_node::read::OwnAccount;
use chain_node::shell::port::ShellPort;
use chain_node::shell::run::Shell;
use chain_node::shell::{OwnState, OwnTx};
use chain_node::sm::forkchoice::SlotClock;
use chain_node::sm::mempool::{Cfg, Rules as MRules};
use chain_node::store::index::Index;
use chain_node::store::mem::MemStore;
use chain_state::keys::HolderKind;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;
use chain_tx::testing::Wallet;
use node_api::chain::{
    Amount, ChainApi, ChainState, SignedDraft, Submitted, TransferDraft, TransferDraftRequest, TransferState,
};
use node_api::hex::{h, parse32};
use node_ui::fake::chain::{ChainStory, FakeChain};

type Eng = Engine<MemStore, Peer>;

const E: u128 = 1_000_000_000_000_000_000;

struct NoDays;

impl Daily for NoDays {
    fn day(&self, _: u32) -> Option<Arc<OwnDay>> {
        None
    }
}

/// The driver's time: set by the test, trusted.
struct At(AtomicU64);

impl Time for At {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    fn may_sign(&self) -> bool {
        true
    }
}

fn schedule() -> Schedule {
    sched(vec![])
}

fn clock() -> ScheduleClock {
    ScheduleClock::new(Arc::new(schedule())).expect("the test chain's schedule checks")
}

fn holder() -> Wallet {
    Wallet::from_seed(b"c2 l13 sender")
}

fn word(a: &[u8; 20]) -> B32 {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

fn own_log(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("c2-send-pool-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d.join("mempool").join("own.log")
}

/// The test chain's anchor with the holder's wallet given 100.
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

/// A node: the driver on the engine over the funded anchor, with the API's
/// ports and the shell on `log`; and the routes over it, as the node wires
/// them.
fn node(log: &Path) -> (Core<Eng>, EngineChainApi) {
    let s = schedule();
    let anchor = funded(&s);
    let w = holder();
    let e = Engine::from_anchor(MemStore::new(), &anchor, s.clone(), Arc::new(Keyed), Arc::new(NoDays)).unwrap();
    let own = vec![OwnAccount { account: word(&w.address()), address: Some(w.address()), keys: Vec::new() }];
    let (ix, rd, reads) = ports(Index::in_memory(), Arc::new(s.clone()), own);
    let rules = MRules { nonce_window: 16, hold_ms: 2_000, hold_random_wait_ms: 0 };
    let shell = ShellPort::new(Shell::open(log, Cfg::new([3; 32]), rules, 1, 1).unwrap().0);
    let ports =
        Ports { index: Some(Box::new(ix)), read: Some(Box::new(rd)), txs: Some(Box::new(shell)), ..Ports::default() };
    let time = Arc::new(At(AtomicU64::new(clock().slot_start(1) + 1)));
    let c = Core::new(e, anchor.root, Open::default(), clock(), time, ports, Caps::default());
    let api = routes(reads, c.inboxes().clone(), s);
    (c, api)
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
        start_day: None,
        start_ms: None,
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

/// The routes over the driver's inbox: each read of the engine, submit,
/// own records and own.log runs as an API command at the driver's next
/// pass (node::chain_engine::run's wiring).
fn routes(reads: Reads, inboxes: Arc<Inboxes<Eng>>, s: Schedule) -> EngineChainApi {
    let push = move |c: Command<Eng>| inboxes.api.push(Peer::Own, c) == Pushed::Queued;
    let (p1, p2, p3, p4) = (push.clone(), push.clone(), push.clone(), push);
    let ask: AskFn = Arc::new(move |q| p1(command::<MemStore>(q)));
    let submit: SubmitFn = Arc::new(move |bytes, reply| p2(add_own_command::<MemStore>(bytes, reply)));
    let own: OwnFn = Arc::new(move |ids, reply| p3(own_states_command::<MemStore>(ids, reply)));
    let own_all: OwnAllFn = Arc::new(move |reply: OwnAllReply| {
        p4(Box::new(move |cx: &mut Cx<'_, Eng>| reply(cx.pool().map(|p| p.own_all()).unwrap_or_default())))
    });
    let info = info(&s);
    EngineChainApi::new(Arc::new(move || reads.latest()), Arc::new(move || info.clone()))
        .with_ask(ask)
        .with_submit(submit)
        .with_own(own)
        .with_own_all(own_all)
}

/// `f` on its own thread, the driver passing on this one until it's done.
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

/// own.log's records, through the driver's pool.
fn own_all(c: &mut Core<Eng>) -> Vec<OwnTx> {
    let (tx, rx) = mpsc::channel();
    let ask: Command<Eng> = Box::new(move |cx: &mut Cx<'_, Eng>| {
        let _ = tx.send(cx.pool().map(|p| p.own_all()).unwrap_or_default());
    });
    assert_eq!(c.inboxes().api.push(Peer::Own, ask), Pushed::Queued);
    c.pass();
    rx.try_recv().expect("the pass ran it")
}

fn sign(d: &TransferDraft) -> SignedDraft {
    SignedDraft { draft_id: d.draft_id.clone(), signature: h(&holder().sign(&parse32(&d.tx_id).unwrap())), proof: None }
}

fn request(amount: u128) -> TransferDraftRequest {
    TransferDraftRequest::new(h(&[0x91; 20]), Amount(amount))
}

fn nonce(d: &TransferDraft) -> serde_json::Value {
    d.typed_data["message"]["header"]["nonce"].clone()
}

#[test]
fn a_transfer_goes_through_the_pool_once_and_survives_a_restart() {
    let log = own_log("once");
    let (mut c, api) = node(&log);
    c.pass();
    // Draft, sign and send: the pool admits it at the engine's head, and
    // own.log holds it.
    let a = api.clone();
    let (d, sent) = drive(&mut c, move || {
        let d = a.draft_transfer(request(5 * E)).expect("a draft");
        let sent = a.submit_transfer(sign(&d));
        (d, sent)
    });
    assert_eq!(sent, Ok(Submitted { id: d.tx_id.clone() }));
    let id = parse32(&d.tx_id).unwrap();
    let log_has = |all: &[OwnTx]| all.iter().filter(|t| t.tx_id == id).map(|t| t.state).collect::<Vec<_>>();
    let all = own_all(&mut c);
    assert_eq!(log_has(&all), vec![OwnState::Held], "own.log holds it, once");
    // L7: the same signed draft again answers as sent; the same bytes
    // handed to the pool again are taken as held. Neither writes again.
    let a = api.clone();
    let retry = sign(&d);
    assert_eq!(drive(&mut c, move || a.submit_transfer(retry)), Ok(Submitted { id: d.tx_id.clone() }));
    let bytes = all.iter().find(|t| t.tx_id == id).unwrap().bytes.clone();
    let (tx, rx) = mpsc::channel();
    let reply: OwnReply = Box::new(move |v| {
        let _ = tx.send(v);
    });
    assert_eq!(c.inboxes().api.push(Peer::Own, add_own_command::<MemStore>(bytes, reply)), Pushed::Queued);
    c.pass();
    let again = rx.try_recv().expect("the pass ran it").expect("a pool is wired");
    assert_eq!(again.map(|a| a.tx_id), Ok(id), "taken as held");
    assert_eq!(log_has(&own_all(&mut c)), vec![OwnState::Held], "still once");
    // Listed waiting; the next draft takes the nonce after it.
    let a = api.clone();
    let (list, next) = drive(&mut c, move || (a.transfers(None, 20), a.draft_transfer(request(E))));
    let list = list.unwrap();
    assert_eq!(list.transfers.len(), 1);
    assert_eq!(
        (list.transfers[0].id.clone(), list.transfers[0].state),
        (d.tx_id.clone(), TransferState::WaitingForBlock)
    );
    assert_eq!((nonce(&d), nonce(&next.unwrap())), ("0".into(), "1".into()));
    // A restart: a new node on the same own.log, a new book. It takes the
    // transfer back, still held, and the next draft still goes after it.
    drop(c);
    drop(api);
    let (mut c, api) = node(&log);
    c.pass();
    let a = api.clone();
    let (list, next) = drive(&mut c, move || (a.transfers(None, 20), a.draft_transfer(request(E))));
    let list = list.unwrap();
    assert_eq!(
        list.transfers.iter().map(|t| (t.id.clone(), t.state)).collect::<Vec<_>>(),
        vec![(d.tx_id.clone(), TransferState::WaitingForBlock)]
    );
    assert_eq!(nonce(&next.unwrap()), "1", "never its nonce again");
    assert_eq!(log_has(&own_all(&mut c)), vec![OwnState::Held]);
    let _ = std::fs::remove_dir_all(log.parent().unwrap().parent().unwrap());
}

/// The holder's transfer of `amount` at `nonce`, signed, valid at slot 1:
/// another transaction than any the routes drafted.
fn other_transfer(nonce: u64, amount: u128) -> Vec<u8> {
    use chain_tx::envelope::SignedTx;
    use chain_tx::header::TxHeader;
    use chain_tx::ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS};
    let w = holder();
    let rules = chain_tx::rules::Rules::v1(NID);
    let op = Op::BalanceTransfer(BalanceTransfer {
        asset_id: rules.currency_asset,
        amount,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: word(&[0x92; 20]),
        memo: [0; 32],
    });
    let at = clock().slot_start(1);
    let header = TxHeader {
        rule_version: rules.version,
        principal: [0; 32],
        key_type: 1,
        key_id: w.key_id(),
        nonce,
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
    tx.encode().unwrap()
}

/// L-a5 (the review's mutant N6): another transfer of the wallet takes the
/// sent one's nonce in a block at the head, not final. A reorg could still
/// let the sent one land, so it reads waiting, never replaced.
#[test]
fn a_nonce_used_at_the_head_only_leaves_the_transfer_waiting() {
    let log = own_log("head-only");
    let (mut c, api) = node(&log);
    c.pass();
    let a = api.clone();
    let (d, sent) = drive(&mut c, move || {
        let d = a.draft_transfer(request(5 * E)).expect("a draft");
        let sent = a.submit_transfer(sign(&d));
        (d, sent)
    });
    assert!(sent.is_ok(), "{sent:?}");
    let s = schedule();
    let tc = TestChain::anchored(s.clone(), funded(&s));
    let other = other_transfer(0, 7 * E);
    let b = tc.build(1, Body { txs: vec![other.clone()], ..Body::default() });
    let r = Received { bytes: b.block.encode(), received_ms: clock().slot_start(1), ticket: None };
    c.inboxes().blocks.push(Peer::Net("peer".into()), r);
    for _ in 0..3 {
        c.pass();
    }
    let a = api.clone();
    let id = d.tx_id.clone();
    let (t, list) = drive(&mut c, move || (a.transfer(&id), a.transfers(None, 20)));
    let states: Vec<_> = list.unwrap().transfers.iter().map(|t| (t.amount.0, t.state)).collect();
    assert!(states.contains(&(7 * E, TransferState::InBlock)), "the other one is in the head's block: {states:?}");
    assert_eq!(t.unwrap().state, TransferState::WaitingForBlock, "not final: it may still land");
    let _ = std::fs::remove_dir_all(log.parent().unwrap().parent().unwrap());
}
