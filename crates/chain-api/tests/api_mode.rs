//! API mode over a driver on the engine, wired as the node wires it: the
//! read tap publishes the views and the index tap starts the feed at the
//! first pass; a signed transfer submitted through `/v1/submit` reaches
//! the pool as a relayed copy (held, never in own.log), reads `pending`,
//! then `in_block` once a block holds it.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chain_api::api_mode::http::{Limits, Request, Response};
use chain_api::api_mode::taps::{IndexTap, ReadTap};
use chain_api::api_mode::{routes, Config, Driver, Hub};
use chain_block::anchor::Anchor;
use chain_block::testing::{genesis, sched, Body, Chain as TestChain, Keyed, NID};
use chain_node::driver::inbox::{Caps, Peer, Pushed, Received};
use chain_node::driver::ports::{Command, Cx, Ports};
use chain_node::driver::run::Pass;
use chain_node::driver::{Core, Open, ScheduleClock, Time};
use chain_node::engine::daily::{Daily, OwnDay};
use chain_node::engine::Engine;
use chain_node::read::ports::{add_relayed_command, holds_command, ports};
use chain_node::shell::port::ShellPort;
use chain_node::shell::run::Shell;
use chain_node::sm::forkchoice::SlotClock;
use chain_node::sm::mempool::{Cfg, Rules as MRules};
use chain_node::store::index::Index;
use chain_node::store::mem::MemStore;
use chain_state::keys::HolderKind;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;
use chain_tx::testing::Wallet;
use node_api::hex::h;
use serde_json::json;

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

fn schedule() -> Schedule {
    sched(vec![])
}

fn clock() -> ScheduleClock {
    ScheduleClock::new(Arc::new(schedule())).expect("the test chain's schedule checks")
}

fn holder() -> Wallet {
    Wallet::from_seed(b"api mode relayed sender")
}

fn word(a: &[u8; 20]) -> B32 {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("api-mode-it-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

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

/// A driver on the engine with the node's ports, API mode's taps on the
/// index and read ports, the shell's own.log under `d`, and the hub's
/// driver handles on the API inbox.
fn node(d: &std::path::Path) -> (Core<Eng>, Arc<Hub>) {
    let s = schedule();
    let anchor = funded(&s);
    let e = Engine::from_anchor(MemStore::new(), &anchor, s.clone(), Arc::new(Keyed), Arc::new(NoDays)).unwrap();
    let (ix, rd, reads) = ports(Index::in_memory(), Arc::new(s.clone()), Vec::new());
    let hub = Hub::open(&d.join("api")).unwrap();
    let rules = MRules { nonce_window: 16, hold_ms: 2_000, hold_random_wait_ms: 0 };
    let shell = ShellPort::new(Shell::open(&d.join("own.log"), Cfg::new([3; 32]), rules, 1, 1).unwrap().0);
    let ports = Ports {
        index: Some(Box::new(IndexTap::new(Box::new(ix), hub.clone()))),
        read: Some(Box::new(ReadTap::new(Box::new(rd), hub.clone()))),
        txs: Some(Box::new(shell)),
        ..Ports::default()
    };
    let time = Arc::new(At(AtomicU64::new(clock().slot_start(1) + 1)));
    let c = Core::new(e, anchor.root, Open::default(), clock(), time, ports, Caps::default());
    let inboxes = c.inboxes().clone();
    let push = move |cmd: Command<Eng>| inboxes.api.push(Peer::Own, cmd) == Pushed::Queued;
    let (p1, p2) = (push.clone(), push);
    hub.set_driver(Driver {
        relay: Arc::new(move |b, r| p1(add_relayed_command::<MemStore>(b, r))),
        holds: Arc::new(move |ids, r| p2(holds_command::<MemStore>(ids, r))),
        read: Arc::new(move || reads.latest()),
    });
    (c, hub)
}

fn limits() -> Limits {
    Limits::of(&Config::new("127.0.0.1:0".parse().unwrap(), PathBuf::new()))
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

fn call(c: &mut Core<Eng>, hub: &Arc<Hub>, req: Request) -> Response {
    let hub = hub.clone();
    drive(c, move || routes::handle(&hub, &req, &limits()))
}

/// The holder's transfer of `amount` at `nonce`, signed, valid at slot 1.
fn transfer(nonce: u64, amount: u128) -> Vec<u8> {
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

#[test]
fn a_relayed_transfer_is_held_and_gossiped_never_own_and_reads_pending_then_in_block() {
    let d = dir("relay");
    let (mut c, hub) = node(&d);
    c.pass();
    // The first pass published the views and started the feed.
    let v = hub.views().expect("the read tap's views");
    assert_eq!((v.head.at.height, v.finalized.at.height), (0, 0));
    let st = call(&mut c, &hub, Request::get("/v1/status"));
    assert_eq!(st.json()["data"]["ready"], true);
    assert_eq!(call(&mut c, &hub, Request::get("/v1/identities")).json()["data"], json!([]));
    // Submit the signed bytes: checked here, relayed to the pool.
    let bytes = transfer(0, 5 * E);
    let body = serde_json::to_vec(&json!({ "signed": h(&bytes) })).unwrap();
    let r = call(&mut c, &hub, Request::post("/v1/submit", &body));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let id = r.json()["data"]["txId"].as_str().unwrap().to_string();
    // Held in the pool, and never this node's own: own.log is empty.
    let (tx, rx) = std::sync::mpsc::channel();
    let ask: Command<Eng> = Box::new(move |cx: &mut Cx<'_, Eng>| {
        let _ = tx.send(cx.pool().map(|p| p.own_all()).unwrap_or_default());
    });
    assert_eq!(c.inboxes().api.push(Peer::Own, ask), Pushed::Queued);
    c.pass();
    assert!(rx.try_recv().unwrap().is_empty(), "a relayed copy is never own");
    let st = call(&mut c, &hub, Request::get(&format!("/v1/tx/{id}")));
    assert_eq!(st.json()["data"]["status"], "pending", "{}", st.json());
    // The same bytes again: taken as held, the same txId.
    let again = call(&mut c, &hub, Request::post("/v1/submit", &body));
    assert_eq!(again.json()["data"]["txId"], id.as_str());
    // A block holding it: in_block at the head, and the views follow the head.
    let s = schedule();
    let tc = TestChain::anchored(s.clone(), funded(&s));
    let b = tc.build(1, Body { txs: vec![bytes.clone()], ..Body::default() });
    let rcv = Received { bytes: b.block.encode(), received_ms: clock().slot_start(1), ticket: None };
    c.inboxes().blocks.push(Peer::Net("peer".into()), rcv);
    for _ in 0..3 {
        c.pass();
    }
    let st = call(&mut c, &hub, Request::get(&format!("/v1/tx/{id}")));
    assert_eq!(st.json()["data"]["status"], "in_block", "{}", st.json());
    assert_eq!(st.json()["data"]["height"], 1);
    let v = hub.views().unwrap();
    assert_eq!(v.head.at.height, 1, "a fork of the head's state after the block");
    // A head read sees the block's write (the sender's nonce); the
    // finalized read doesn't yet.
    let nonce = chain_state::keys::nonce(&[0; 32], &holder().key_id(), 0);
    let head = call(&mut c, &hub, Request::get(&format!("/v1/state/{}?at=head", h(&nonce))));
    assert_eq!(head.json()["data"]["name"], "Nonce");
    assert_ne!(head.json()["data"]["value"], serde_json::Value::Null, "{}", head.json());
    let fin = call(&mut c, &hub, Request::get(&format!("/v1/state/{}", h(&nonce))));
    assert_eq!(fin.json()["data"]["value"], serde_json::Value::Null);
    // A transfer with another wallet's signature never reaches the pool.
    let mut bad = transfer(1, E);
    let n = bad.len();
    bad[n - 10] ^= 0x55;
    let body = serde_json::to_vec(&json!({ "signed": h(&bad) })).unwrap();
    let r = call(&mut c, &hub, Request::post("/v1/submit", &body));
    assert_eq!(r.status, 422, "{}", String::from_utf8_lossy(&r.body));
    let _ = std::fs::remove_dir_all(&d);
}
