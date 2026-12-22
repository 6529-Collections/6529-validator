//! B110 (the rc.7 review's OPS-02): a `sync/objects` answer for an old day
//! held the core lock, which the driver signs under, while it listed, read
//! and hashed stored files. A slow disk then held up signing, vote checks
//! and controls. Here the store blocks inside its read until the test lets
//! it go, and the driver's pass must finish meanwhile.

mod common;

use common::*;
use node_api::ports::{BookKind, ObjectKind, PeerRef, Store, SyncServer};
use node_api::status::CycleRecord;
use node_api::sync::{ObjectQuery, SyncAnswer, SyncRequest};
use node_api::types::IdentityWeights;
use node_api::{PortError, B32};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::Duration;

/// A `FileStore` whose reads of certificates, once armed, stop until the
/// test opens the gate; and that counts the files a read returns.
struct SlowStore {
    inner: Arc<node::FileStore>,
    armed: AtomicBool,
    /// (a read is waiting, the gate is open)
    gate: Mutex<(bool, bool)>,
    moved: Condvar,
    read: AtomicUsize,
    asked_max: AtomicUsize,
}

impl SlowStore {
    fn hold(&self, kind: ObjectKind) {
        if kind != ObjectKind::Certificate || !self.armed.load(Ordering::SeqCst) {
            return;
        }
        let mut g = self.gate.lock().unwrap();
        g.0 = true;
        self.moved.notify_all();
        while !g.1 {
            g = self.moved.wait(g).unwrap();
        }
    }

    fn wait_for_reader(&self, limit: Duration) -> bool {
        let g = self.gate.lock().unwrap();
        let (g, _) = self.moved.wait_timeout_while(g, limit, |g| !g.0).unwrap();
        g.0
    }

    fn open(&self) {
        let mut g = self.gate.lock().unwrap();
        g.1 = true;
        self.moved.notify_all();
    }
}

impl Store for SlowStore {
    fn cycle(&self, day: u32) -> Result<Option<CycleRecord>, PortError> {
        self.inner.cycle(day)
    }
    fn put_cycle(&self, record: &CycleRecord) -> Result<(), PortError> {
        self.inner.put_cycle(record)
    }
    fn cycle_with_state(&self, day: u32) -> Result<Option<(CycleRecord, Option<serde_json::Value>)>, PortError> {
        self.inner.cycle_with_state(day)
    }
    fn put_cycle_with_state(&self, record: &CycleRecord, state: &node_api::sm::cycle::Cycle) -> Result<(), PortError> {
        self.inner.put_cycle_with_state(record, state)
    }
    fn cycle_days(&self) -> Result<Vec<u32>, PortError> {
        self.inner.cycle_days()
    }
    fn put_object(&self, day: u32, kind: ObjectKind, ce: &[u8]) -> Result<bool, PortError> {
        self.inner.put_object(day, kind, ce)
    }
    fn objects(&self, day: u32, kind: ObjectKind) -> Result<Vec<Vec<u8>>, PortError> {
        self.hold(kind);
        let o = self.inner.objects(day, kind)?;
        if kind == ObjectKind::Certificate {
            self.read.fetch_add(o.len(), Ordering::SeqCst);
        }
        Ok(o)
    }
    fn newest_objects(&self, day: u32, kind: ObjectKind, max: usize) -> Result<Vec<Vec<u8>>, PortError> {
        self.hold(kind);
        let o = self.inner.newest_objects(day, kind, max)?;
        if kind == ObjectKind::Certificate {
            self.read.fetch_add(o.len(), Ordering::SeqCst);
            self.asked_max.store(max, Ordering::SeqCst);
        }
        Ok(o)
    }
    fn put_roster(&self, roster_root: &B32, ce: &[u8]) -> Result<(), PortError> {
        self.inner.put_roster(roster_root, ce)
    }
    fn roster(&self, roster_root: &B32) -> Result<Option<Vec<u8>>, PortError> {
        self.inner.roster(roster_root)
    }
    fn put_weights(&self, weights: &IdentityWeights) -> Result<(), PortError> {
        self.inner.put_weights(weights)
    }
    fn weights(&self, day: u32) -> Result<Option<IdentityWeights>, PortError> {
        self.inner.weights(day)
    }
    fn put_book(&self, book: BookKind, bytes: &[u8]) -> Result<(), PortError> {
        self.inner.put_book(book, bytes)
    }
    fn book(&self, book: BookKind) -> Result<Option<Vec<u8>>, PortError> {
        self.inner.book(book)
    }
    fn prune(&self, keep_from: u32) -> Result<(), PortError> {
        self.inner.prune(keep_from)
    }
    fn drop_chain(&self, books: &[node_api::ports::BookKind]) -> Result<(), PortError> {
        self.inner.drop_chain(books)
    }
}

/// While a peer's request for an old day's certificates waits on the disk,
/// node 1's driver still makes its pass; and the answer reads at most the
/// newest `STORED_CERTS_READ_MAX` files of a day that holds hundreds.
#[test]
fn serving_an_old_day_never_holds_up_the_driver() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    let slow: Arc<Mutex<Option<Arc<SlowStore>>>> = Arc::default();
    let made = slow.clone();
    specs[1].store = Some(Arc::new(move |inner: Arc<node::FileStore>| {
        let s = Arc::new(SlowStore {
            inner,
            armed: AtomicBool::new(false),
            gate: Mutex::new((false, false)),
            moved: Condvar::new(),
            read: AtomicUsize::new(0),
            asked_max: AtomicUsize::new(0),
        });
        *made.lock().unwrap() = Some(s.clone());
        s as Arc<dyn Store>
    }));
    let mut sim = Sim::new("b110", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 1800);
    let store = slow.lock().unwrap().clone().unwrap();
    // An old day this node holds 300 certificate files of, none in memory.
    let old = D0 - 1;
    for i in 0..300u32 {
        store.put_object(old, ObjectKind::Certificate, &i.to_be_bytes()).unwrap();
    }
    store.armed.store(true, Ordering::SeqCst);

    let inbound = sim.node(1).inbound();
    let node = sim.node(1);
    let request = SyncRequest::Objects(ObjectQuery::Certificates(old));
    std::thread::scope(|s| {
        let answer = s.spawn(|| inbound.answer(&PeerRef("joiner".into()), &request));
        assert!(store.wait_for_reader(Duration::from_secs(30)), "the answer reads the store");
        let (tx, rx) = mpsc::channel();
        s.spawn(move || {
            let r = node.tick().map(|_| ());
            let _ = tx.send(r);
        });
        let ticked = rx.recv_timeout(Duration::from_secs(30));
        store.open();
        let answer = answer.join().unwrap();
        assert!(matches!(ticked, Ok(Ok(()))), "the driver's pass waited for the store's read: {ticked:?}");
        assert_eq!(answer, SyncAnswer::Objects(vec![]), "none of the files is a certificate");
    });
    assert_eq!(store.asked_max.load(Ordering::SeqCst), node::inbound::STORED_CERTS_READ_MAX);
    assert_eq!(store.read.load(Ordering::SeqCst), node::inbound::STORED_CERTS_READ_MAX);
}
