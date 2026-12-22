//! A withdrawal's deadline reached through the node (P61 1.25 "Outbox"
//! and 1.26 "Bridge", rule version 18). A devnet can't reach one:
//! bridgeWindowSec is at least a day, a head is committed only once its
//! timestamp is ethMinAgeMs behind protocol time, and a devnet's protocol
//! clock runs 86,400 / cycle-seconds times its Ethereum's, so Ethereum's
//! timestamps never catch up with a deadline set in protocol time. Here a
//! scripted Ethereum reading puts the next head a week on, past the
//! deadline, and the node's own path commits it: each key's duty reads it
//! through a [`Background`] cache and signs its claim (`EthSigner`), the
//! proposer's pool picks the aggregate (`EthPool::pick`), and the block's
//! ETH_HEAD_ATTEST items commit it (`eth::head::apply_items`). Then:
//!
//! - the block's expiry queue (system work's step 5, `items::run_queue`)
//!   runs the entry's prepaid CHECK at its due time, which finds the
//!   deadline delivered and queues END, whose settle ends the entry EXPIRED
//!   and the bridge's hook pays the lock back to the holder: the vectors'
//!   outboxEnd "END runs the settle";
//! - or the holder's BRIDGE_REFUND does it first: bridgeRefund "refunded".
//!
//! Each end state is compared with the vectors' snapshot whole, through
//! chain-exec's own reference worlds (tests/common/bridge_world.rs), the
//! queue alone left out where the expiry queue has run its items: the
//! reference's outboxEnd steps call `run_end` on the items directly and
//! leave them queued, a handler-level snapshot of the queue.

#[path = "../../chain-exec/tests/common/bridge_world.rs"]
mod bridge_world;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bridge_world::*;
use chain_exec::attest::AttestCx;
use chain_exec::consensus::{RosterEntry, RosterLists};
use chain_exec::eth::head::apply_items;
use chain_node::bls::{KeysBls, KeysSigSum};
use chain_node::driver::eth_attest::{record_and_lines, Added, Background, EthPool, EthReading, EthSigner, Finalized};
use chain_tx::rules::DAY_MS;

/// Four validator keys on the reference worlds' network, weights 40, 30,
/// 20 and 10 of a roster of 100, each with its own signer.
struct Four {
    entries: Vec<RosterEntry>,
    signers: Vec<::keys::chain_signer::ChainSigner>,
    dir: PathBuf,
}

impl RosterLists for Four {
    fn len(&self, _: u32) -> Result<u32, chain_exec::ExecError> {
        Ok(4)
    }
    fn entry(&self, _: u32, i: u32) -> Result<RosterEntry, chain_exec::ExecError> {
        Ok(self.entries[i as usize])
    }
}

impl Drop for Four {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn four(name: &str) -> Four {
    let dir = std::env::temp_dir().join(format!("chain-node-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut ks: Vec<(RosterEntry, ::keys::chain_signer::ChainSigner)> = (0..4u8)
        .map(|i| {
            let sk = ::keys::bls::SecretKey::from_ikm(&[i + 31; 32]).unwrap();
            let pubkey = sk.public_key().to_bytes();
            let d = dir.join(format!("key-{i}"));
            std::fs::create_dir_all(&d).unwrap();
            let entry = RosterEntry {
                key_id: ::keys::digests::key_id(&pubkey),
                pubkey,
                account: [i; 32],
                weight: 0,
                first: false,
                active: true,
            };
            (entry, ::keys::chain_signer::ChainSigner::open(&d, sk, NETWORK_ID_CHAIN_1).unwrap())
        })
        .collect();
    ks.sort_by_key(|k| k.0.key_id);
    let (mut entries, signers): (Vec<_>, Vec<_>) = ks.into_iter().unzip();
    for (e, w) in entries.iter_mut().zip([40, 30, 20, 10]) {
        e.weight = w;
    }
    Four { entries, signers, dir }
}

/// Ethereum as the script has it: final up to `finalized`, the heads it
/// holds, and no log of any listed contract.
#[derive(Clone)]
struct Script {
    chain_id: u64,
    finalized: u64,
    heads: BTreeMap<u64, EthHead>,
}

impl EthReading for Script {
    fn finalized(&self) -> Option<Finalized> {
        Some(Finalized { chain_id: self.chain_id, class: 2, number: self.finalized })
    }
    fn head(&self, number: u64) -> Option<EthHead> {
        self.heads.get(&number).copied()
    }
    fn logs(&self, _: u64, _: u64, _: &[[u8; 20]]) -> Option<Vec<Log>> {
        Some(Vec::new())
    }
}

/// Head `h` committed at protocol time `now` the node's way: each key's
/// duty reads the script through its own [`Background`] cache and signs its
/// claim, the pool picks the aggregate, and the block's ETH_HEAD_ATTEST
/// items commit it, the head's itemLeaf going to the world's `ethItemAcc`.
fn commit_by_the_keys(w: &mut World, f: &Four, h: EthHead, now: u64) {
    let round = u32::try_from(now / DAY_MS).unwrap();
    let into = now % DAY_MS;
    assert!(into > 60_000 && DAY_MS - into > 60_000, "a time a minute or more from midnight: one round");
    let roster = typed::Roster { roster_root: [1; 32], keys: 4, accounts: 4, w: 100, x: 100, ..Default::default() };
    typed::put(&mut w.s, &chain_state::keys::roster(round), &roster).unwrap();
    let script = Script { chain_id: w.r.eth_chain_id, finalized: h.number, heads: BTreeMap::from([(h.number, h)]) };
    // The head's record and its lines from one state, as the duty reads
    // them, signed as the duty signs (`due_on`).
    let read = record_and_lines(&w.s, &w.r).unwrap();
    let signer = EthSigner::default();
    let mut pool = EthPool::default();
    for (i, entry) in f.entries.iter().enumerate() {
        let reading = Background::spawn(Arc::new(script.clone()));
        let start = Instant::now();
        let claim = loop {
            match signer.due_on(&read, &w.r, &*reading, round, now) {
                Ok(c) => break c,
                Err(_) if start.elapsed() < Duration::from_secs(10) => std::thread::sleep(Duration::from_millis(10)),
                Err(e) => panic!("key {i} signs nothing for head {}: {e:?}", h.number),
            }
        };
        assert_eq!((claim.head, claim.events_root), (h, no_events()), "key {i}'s claim");
        let sig = f.signers[i]
            .sign_eth_head(w.r.eth_chain_id, claim.round, &claim.attest_root(), claim.source_class)
            .unwrap()
            .to_bytes();
        assert_eq!(pool.add(claim, entry.key_id, sig), Added::New);
    }
    let bls = KeysBls::new();
    let got = pool.pick(&w.s, f, &w.r, round, now, &KeysSigSum, &bls);
    assert_eq!(got.iter().map(|i| i.head).collect::<Vec<_>>(), [h], "the proposer's pick");
    let p = chain_exec::Params::new(w.r.clone());
    let cx = AttestCx { params: &p, time_ms: now, bls: &bls, rosters: f };
    let mut o = chain_state::Overlay::new(&w.s);
    let ran = apply_items(&mut o, &got, &cx).unwrap().unwrap();
    assert!(ran.items.iter().any(|i| i.committed), "the four commit head {}: {ran:?}", h.number);
    let d = o.into_diff();
    w.s.apply(&d).unwrap();
    for leaf in ran.leaves {
        w.acc.push(leaf);
    }
    assert_eq!(w.head(), h, "the committed head");
}

/// The block at `t`'s expiry queue (system work's step 5).
fn expiry_queue_at(w: &mut World, t: u64) {
    let p = chain_exec::Params::new(w.r.clone());
    let tdh = chain_exec::tdh::HeldLists::new();
    let ordinal = chain_exec::EntryOrdinal::new();
    let env = chain_exec::Env {
        block: chain_exec::Block { height: 10, time_ms: t },
        params: &p,
        tdh: &tdh,
        entry_ordinal: &ordinal,
    };
    let mut o = chain_state::Overlay::new(&w.s);
    chain_exec::items::run_queue(&mut o, &env, 64, 10_000_000).unwrap();
    let d = o.into_diff();
    w.s.apply(&d).unwrap();
}

/// The head after the world's, a week on as the reference's `commit_until`
/// stamps it, past `deadline`; and the protocol time a block commits it
/// at: its timestamp plus ethMinAgeMs and a minute.
fn head_past(w: &World, deadline: u64) -> (EthHead, u64) {
    let ts = w.head().timestamp + 7 * 86_400;
    assert!(ts >= deadline, "a week on passes the deadline");
    let h = head_of(w.top(), ts);
    (h, ts * 1_000 + u64::from(w.r.eth_min_age_ms) + 60_000)
}

#[test]
fn the_prepaid_check_ends_a_withdrawal_past_its_deadline_and_the_lock_comes_back() {
    let v = big_vectors();
    let step = steps_of(&v, "outboxEnd");
    let f = four("bridge-expiry-check");
    let mut w = live_world();
    let (n, index) = w.transfer(false, ALICE, 1, 5 * E18, BOB, b"lock tx").unwrap();
    let e = typed::get::<typed::OutboxEntry, _>(&w.s, &chain_state::keys::outbox_entry(index)).unwrap();
    let alice = chain_tx::hash::address_word(&addr(ALICE));
    let held = |w: &World| w.balance(chain_state::keys::HolderKind::Address, &alice, &fake());
    assert_eq!(held(&w), 95 * E18, "the lock took 5");
    let check = w.queued().pop().unwrap();
    assert_eq!((check.due_time, check.data.clone()), (e.expires_at * 1_000 + 3_600_000, vec![1, 1]));
    // The head past the deadline, committed by the keys before the CHECK is
    // due; the queue before then runs nothing of the entry's.
    let (h, at) = head_past(&w, e.expires_at);
    assert!(at < check.due_time);
    expiry_queue_at(&mut w, at);
    assert_eq!(w.queued(), std::slice::from_ref(&check), "nothing of the entry's runs before its CHECK is due");
    commit_by_the_keys(&mut w, &f, h, at);
    let d = lines::deliver(&w.s).unwrap().unwrap();
    assert_eq!((d.done_number, d.done_timestamp), (h.number, h.timestamp), "the head delivered at once: no event");
    // The queue runs a day's bucket once the day is over (4.4, "Running":
    // while the head bucket has ended): at the CHECK's due time nothing runs
    // yet. The first block after that UTC day runs the CHECK, which finds
    // the deadline delivered and adds END "with this item's dueTime, so it
    // runs after this one" (P61 1.25 "Outbox", OUTBOX_END class 1, case
    // 3). Its bucket is max(floor(dueTime / bucketMs), headBucket),
    // the head bucket, at `seq` its count (4.4, "Adding"), and the run goes
    // on while `headSeq` is below that count, within systemChunkItems and
    // the system budget: the same block settles it, EXPIRED, the lock back
    // at Alice's address. The vector's queue keeps both items because the
    // reference calls `run_end` on them directly, a handler-level snapshot,
    // and never runs the queue.
    expiry_queue_at(&mut w, check.due_time);
    assert_eq!(w.queued(), std::slice::from_ref(&check), "the CHECK's day is not over");
    let next_day = (check.due_time / DAY_MS + 1) * DAY_MS + 60_000;
    expiry_queue_at(&mut w, next_day);
    assert!(w.queued().is_empty(), "CHECK and END ran: {:?}", w.queued());
    assert!(!chain_state::records::exists(&w.s, &chain_state::keys::bridge_transfer(n)).unwrap(), "the transfer ended");
    assert_eq!(held(&w), 100 * E18, "the 5 back");
    let x = step("END runs the settle");
    check_state_except("END runs the settle", &w, &x["state"], &["queue"]);
    assert_eq!(chain_exec::bridge::equations(&w.s).unwrap(), Vec::<(u16, &str)>::new());
}

#[test]
fn a_holders_refund_takes_the_lock_back_once_the_keys_deliver_its_deadline() {
    let v = big_vectors();
    let refund = steps_of(&v, "bridgeRefund");
    let f = four("bridge-expiry-refund");
    let mut w = live_world();
    let (n, _) = w.transfer(false, ALICE, 1, 5 * E18, BOB, b"a").unwrap();
    assert_eq!(copy_of(&w).refund(n), Err(want_refused(&refund("check 2 before the deadline")["refused"])));
    let exp =
        typed::get::<typed::BridgeTransfer, _>(&w.s, &chain_state::keys::bridge_transfer(n)).unwrap().expires_at_sec;
    let (h, at) = head_past(&w, exp);
    commit_by_the_keys(&mut w, &f, h, at);
    assert_eq!(w.refund(n), Ok(()), "{}", s(&refund("refunded")["result"]));
    check_state("refunded", &w, &refund("refunded")["state"]);
    assert_eq!(w.refund(n), Err(want_refused(&refund("a second refund")["refused"])));
    assert_eq!(chain_exec::bridge::equations(&w.s).unwrap(), Vec::<(u16, &str)>::new());
}
