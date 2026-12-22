//! CUT-GATE(rc.16), first half: four validator nodes in one process (the
//! rig, `chain_rig`), each running the 6529 chain as the validator runs it,
//! from one genesis under the chain's own NETWORK_ID. Blocks must flow:
//! every node keeps blocks the others proposed. A second run reports how
//! many epochs the four take to justify and finalize.
//!
//! Slow (they wait for slots of real time), so they are `#[ignore]`d; run
//! them with `--ignored`.

mod chain_rig;

use std::time::{Duration, Instant};

use chain_rig::{clock_before_t0, four, stop, TestNode, BEFORE_T0_S};

#[test]
#[ignore = "CUT-GATE(rc.16): four nodes over real slots; run with --ignored"]
fn cut_gate_chain_devnet_blocks_flow() {
    let nodes = four(clock_before_t0(), None);
    let start = Instant::now();
    let want = 8;
    loop {
        let kept: Vec<(u64, Option<u64>)> = nodes.iter().map(TestNode::kept).collect();
        if kept.iter().all(|(k, _)| *k >= want) {
            eprintln!("blocks flow after {:?}: {kept:?}", start.elapsed());
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(180 + BEFORE_T0_S), "blocks didn't flow: kept {kept:?}");
        std::thread::sleep(Duration::from_millis(500));
    }
    stop(nodes);
}

/// The four justify and finalize, with the vote schedule set and the vote
/// shell's sums merged into VOTES; the epochs it takes are printed. The
/// cut's gate for finality is H16's cut_gate_chain_devnet_votes_finalize.
#[test]
#[ignore = "four nodes over real slots; run with --ignored"]
fn four_nodes_justify_and_finalize() {
    let tap = std::sync::Arc::new(chain_rig::Tap::default());
    let nodes = four(clock_before_t0(), Some(tap.clone()));
    let start = Instant::now();
    loop {
        let f: Vec<(u64, u64, u64)> =
            nodes.iter().map(|n| (n.justified_epoch(), n.finalized_epoch(), n.snapshot().now.slot)).collect();
        if f.iter().all(|(_, fin, _)| *fin >= 1) {
            eprintln!("finalized after {:?}: (justified, finalized, slot) {f:?}", start.elapsed());
            break;
        }
        if start.elapsed() > Duration::from_secs(300 + BEFORE_T0_S) {
            for (i, n) in nodes.iter().enumerate() {
                let s = n.snapshot();
                eprintln!(
                    "node {i}: bridge {:?}
  driver {:?}
  run {:?}",
                    n.bridge.counts(),
                    s.counts,
                    s.run
                );
            }
            let blocks = tap.blocks.lock().unwrap();
            let votes: Vec<usize> = blocks
                .iter()
                .filter_map(|b| chain_block::codec::Block::decode(b).ok())
                .map(|b| b.body.section(chain_tx::rules::SECTION_VOTES).map_or(0, |s| s.items.len()))
                .collect();
            eprintln!("own blocks' VOTES items: {votes:?}; own pieces {}", tap.pieces.lock().unwrap().len());
            panic!("no finality: (justified, finalized, slot) {f:?}");
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    stop(nodes);
}

/// A gossiped block's arrival on a devnet (rc.22's real devnet, "by gossip,
/// arrived 2209438136 ms after its slot began"): the four nodes' clock is a
/// devnet's before T0 (`clock_before_t0`), its protocol time a month and more from
/// the system's. Once blocks flow, every block a node kept by gossip
/// arrived within two slots of its slot's start, as the import line says,
/// so fork choice's boost and the early backup hold read real timeliness.
/// Must fail: the bridge with no protocol clock (`ChainNet::set_clock`),
/// so each gossiped copy reads as arriving at the system's time.
#[test]
#[ignore = "four nodes over real slots; run with --ignored"]
fn gossiped_blocks_arrive_within_their_slot_on_a_devnet_clock() {
    let nodes = four(clock_before_t0(), None);
    let start = Instant::now();
    let want = 6;
    loop {
        let kept: Vec<(u64, Option<u64>)> = nodes.iter().map(TestNode::kept).collect();
        if kept.iter().all(|(k, _)| *k >= want) {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(180 + BEFORE_T0_S), "blocks didn't flow: kept {kept:?}");
        std::thread::sleep(Duration::from_millis(500));
    }
    let mut gossiped = 0;
    for (i, n) in nodes.iter().enumerate() {
        for a in &n.snapshot().arrivals {
            if a.via == chain_node::driver::snapshot::Via::Gossip {
                gossiped += 1;
                assert!(
                    (0..60_000).contains(&a.after_ms),
                    "node {i}: slot {}'s block by gossip arrived {} ms after its slot began",
                    a.slot,
                    a.after_ms
                );
            }
        }
    }
    assert!(gossiped > 0, "blocks kept by gossip");
    stop(nodes);
}
