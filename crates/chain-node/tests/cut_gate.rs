//! CUT-GATE(rc.16): the chain's in-process cut gate. Four nodes in this one
//! test process run the real engine, duties, vote check and sync over an
//! in-memory mesh on one clock the test sets (`cut_gate_common`), and must
//! agree on every block:
//!
//! - (a) a late start: the nodes first start 3 h after T0, nothing produced
//!   before; slots before the start stay empty, the first block is the
//!   current slot's, on the anchor, and the four finalize within
//!   [`FINALITY_EPOCHS`] of it;
//! - (b) a start after day N0's 22:00 roster fix: day N0 + 1's roster is
//!   genesis's carried forward, with no stall at midnight;
//! - (c) a relaunch under a new chain NETWORK_ID loads, signs under its own
//!   ID, and leaves the daily network's ID and signer records untouched;
//!   a genesis that names the daily network's ID is refused;
//! - (d) the chain's NETWORK_ID is its own, never the daily network's;
//! - a node down for two epochs comes back, catches up, votes again, and
//!   the four finalize;
//! - check 9 (CUT-LOG 9 and 15), the day-1 stuck-catching-up cases over
//!   sync's real shell: a peer's false finalized claim (a root no node
//!   holds, past the clock's epoch less two or at an epoch the clock
//!   allows, in the empty slots; a block every node holds, at a later
//!   epoch; the same from a peer that answers statuses only, its head
//!   level with theirs) keeps none of the other three from signing and
//!   finalizing; and a node that comes back to a gap of more than 64 slots
//!   that a peer's empty ranges hide catches up, charging no honest peer.
//!
//! cut.sh runs every check here by its exact name with
//! `--include-ignored`, so at the cut each one must pass.
//!
//! The gate's main run, `cut_gate_chain_devnet_votes_finalize`, is the
//! node's (crates/node), over the real network bridge and real BLS.

mod cut_gate_common;

use std::path::{Path, PathBuf};

use chain_block::anchor::{ROSTER, SCHEDULE};
use chain_block::genesis::{entry0, roster, WalletList};
use chain_exec::consensus::faults::conflicting;
use chain_exec::tdh::TdhLeaf;
use chain_node::bls::KeysBls;
use chain_node::driver::ports::Follow;
use chain_node::genesis::{load_dir, GenesisError, NETWORK_ID_FILE};
use chain_node::sm::forkchoice::ChainVote;
use chain_node::sm::forkchoice::SlotClock;
use chain_node::wire::Status;
use chain_tx::consensus::{AuthKey, Authorization};
use chain_tx::hash::{keccak256, unhex32, B32};
use chain_tx::ids::{network_id, NETWORK_ID_VALIDATOR_2};
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::testing::Wallet;
use cut_gate_common::{peer, Asked, Claim, Launch, Net, Published, Serves, Signed, N0, STEP_MS};
use keys::bls::{SecretKey, Signature};
use keys::chain_signer::ChainSigner;
use keys::digests::{chain_proposal_digest, vote_digest, SourceClass};
use keys::signer::SignerState;

/// One epoch of the launch rules: 8 slots of 30 s.
const EPOCH_MS: u64 = 240_000;
const SLOT_MS: u64 = 30_000;
const SLOTS_PER_EPOCH: u64 = 8;

/// The bound every finality check states: from its first block (or its
/// return), the nodes finalize that block's epoch within this many epochs.
/// FFG justifies an epoch's target once the clock leaves it and finalizes
/// it once the next is justified: two epochs, and two to spare.
const FINALITY_EPOCHS: u64 = 4;

/// The late start: 3 h after T0, 1 ms into slot 360.
const LATE_MS: u64 = 3 * 3_600_000 + 1;

/// The node that claims falsely in the claim checks, muted: it sends
/// nothing, and answers sync with its claim.
const LIAR: usize = 3;

/// The daily genesis commitment both chain IDs are made from (spec draft A
/// 1.1).
const COMMITMENT: &str = "0xe97d178382e428ca19ee6db38cd96002a1f7d1d1addb1b04210f7fcfb91b1392";

/// Every slot from `first` to `last` has exactly one block, each on the
/// one before, the first on `parent`.
fn one_chain(blocks: &[Published], first: u64, last: u64, parent: B32) {
    let mut want_parent = parent;
    for slot in first..=last {
        let at: Vec<&Published> = blocks.iter().filter(|b| b.slot == slot).collect();
        assert_eq!(at.len(), 1, "slot {slot} has one block: {at:?}");
        assert_eq!(at[0].parent, want_parent, "slot {slot}'s block is on slot {}'s", slot - 1);
        want_parent = at[0].root;
    }
}

/// The epoch each of `nodes` has finalized (0 for none).
fn finalized(net: &Net, nodes: &[usize]) -> Vec<u64> {
    nodes.iter().map(|i| net.snapshot(*i).finalized.map_or(0, |c| c.epoch)).collect()
}

/// Steps the clock a slot at a time until every one of `nodes` has
/// finalized epoch `epoch` or later, failing at `by_ms` with what each
/// node held.
fn finalize_by(net: &mut Net, nodes: &[usize], epoch: u64, by_ms: u64) {
    loop {
        if finalized(net, nodes).iter().all(|e| *e >= epoch) {
            return;
        }
        if net.now() >= by_ms {
            break;
        }
        net.run_to((net.now() + SLOT_MS).min(by_ms));
    }
    let held: Vec<(Option<u64>, Option<u64>)> = nodes
        .iter()
        .map(|i| {
            let s = net.snapshot(*i);
            (s.justified.map(|c| c.epoch), s.finalized.map(|c| c.epoch))
        })
        .collect();
    panic!("nodes {nodes:?} didn't finalize epoch {epoch} by {by_ms}: (justified, finalized) {held:?}");
}

/// Each of `nodes` follows and sent vote pieces after `since_ms` (each
/// key votes once an epoch), and, two or more, they published blocks
/// after it (one node's keys may hold no proposer slot in a short span):
/// they sign.
fn sign(net: &Net, nodes: &[usize], since_ms: u64) {
    for &i in nodes {
        assert_eq!(net.snapshot(i).follows, Follow::Following, "node {i} follows");
        let pieces = net.pieces().iter().filter(|(f, at, _)| *f == i && *at > since_ms).count();
        assert!(pieces > 0, "node {i} votes after {since_ms}");
    }
    if nodes.len() > 1 {
        let blocks = net.blocks().iter().filter(|b| nodes.contains(&b.from) && b.at_ms > since_ms).count();
        assert!(blocks > 0, "nodes {nodes:?} propose after {since_ms}");
    }
}

/// CUT-LOG check 5 (a): the four nodes first start 3 h after T0, with
/// nothing produced before. No block names a slot before the start; the
/// first is the current slot's, on the anchor, and every slot after has
/// its block, each on the one before; the four end on one head.
#[test]
fn cut_gate_a_late_start_builds_from_the_current_slot_on_the_anchor() {
    let launch = Launch::at_day_start(LATE_MS);
    let mut net = Net::syncing(launch.clone());
    let start = net.slot();
    assert_eq!(start, 360, "3 h of 30 s slots after T0");
    net.run_to(launch.start_ms + 3 * EPOCH_MS);
    let end = net.slot();
    let blocks = net.blocks();
    assert!(blocks.iter().all(|b| b.slot >= start), "no block before the start: {blocks:?}");
    let first = blocks.iter().min_by_key(|b| b.slot).expect("a block");
    assert_eq!((first.slot, first.parent), (start, net.anchor), "the first block is the current slot's, on the anchor");
    one_chain(&blocks, start, end, net.anchor);
    let last = blocks.iter().find(|b| b.slot == end).unwrap().root;
    for (i, s) in net.snapshots().iter().enumerate() {
        assert_eq!(s.head, Some(chain_node::sm::forkchoice::Head::Block(last)), "node {i}'s head");
    }
}

/// CUT-LOG check 6 (b): the four first start at 22:01 on day N0, after
/// the day's 22:00 roster fix, with nothing produced before; this node has
/// no TDH day of its own, so day N0 + 1's roster is genesis's carried
/// forward. Every slot from the start to two epochs past midnight has its
/// block, each on the one before, with no stall at midnight; the votes
/// after midnight name day N0 + 1's roster, not day N0's, and every node
/// counts them, refusing none; and the four finalize midnight's epoch
/// within [`FINALITY_EPOCHS`] of it, on the new day's roster.
#[test]
fn cut_gate_b_a_start_after_the_roster_fix_carries_the_genesis_roster_into_the_next_day() {
    let launch = Launch::at_day_start(22 * 3_600_000 + 60_000 + 1);
    let mut net = Net::syncing(launch.clone());
    let start = net.slot();
    let midnight = launch.t0_ms + DAY_MS;
    net.run_to(midnight + 2 * EPOCH_MS);
    let end = net.slot();
    one_chain(&net.blocks(), start, end, net.anchor);
    let pieces = net.pieces();
    let roots = |after: bool| -> std::collections::BTreeSet<B32> {
        pieces.iter().filter(|(_, at, _)| (*at >= midnight) == after).map(|(_, _, p)| p.vote.roster_root).collect()
    };
    let (before, after) = (roots(false), roots(true));
    assert_eq!(before.len(), 1, "day N0's votes name one roster: {before:?}");
    assert_eq!(after.len(), 1, "day N0 + 1's votes name one roster: {after:?}");
    assert_ne!(before, after, "day N0 + 1's votes name its own roster");
    for (i, n) in net.nodes.iter().enumerate() {
        let c = n.shell.lock().unwrap().counts;
        assert!(c.counted > 0 && c.refused == 0 && c.expired == 0, "node {i}'s votes: {c:?}");
    }
    let s = net.snapshots();
    assert!(s.iter().all(|x| x.head == s[0].head), "one head");
    let midnight_epoch = net.clock.slot_at(midnight) / SLOTS_PER_EPOCH;
    finalize_by(&mut net, &[0, 1, 2, 3], midnight_epoch, midnight + FINALITY_EPOCHS * EPOCH_MS);
}

/// CUT-LOG check 5 (a), finality: after the late start the four justify
/// and finalize the first block's epoch within [`FINALITY_EPOCHS`] of it,
/// though the 45 epochs before it are empty.
#[test]
fn cut_gate_a_late_start_finalizes_within_four_epochs() {
    let launch = Launch::at_day_start(LATE_MS);
    let mut net = Net::syncing(launch.clone());
    let first_epoch = net.slot() / SLOTS_PER_EPOCH;
    net.run_to(launch.start_ms);
    finalize_by(&mut net, &[0, 1, 2, 3], first_epoch, launch.start_ms + FINALITY_EPOCHS * EPOCH_MS);
    sign(&net, &[0, 1, 2, 3], launch.start_ms);
}

/// A node down two epochs and a slot (stopped, cut off) comes back: within
/// an epoch it holds the others' head and follows, and it votes again;
/// the four finalize the epoch it came back in within [`FINALITY_EPOCHS`].
#[test]
fn cut_gate_back_after_two_epochs_down_catches_up_votes_and_finalizes() {
    let launch = Launch::at_day_start(1);
    let mut net = Net::syncing(launch.clone());
    net.run_to(launch.start_ms + 2 * EPOCH_MS);
    net.down(3, true);
    net.run_to(launch.start_ms + 4 * EPOCH_MS + SLOT_MS);
    let back = net.now();
    let back_epoch = net.slot() / SLOTS_PER_EPOCH;
    net.down(3, false);
    net.run_to(back + EPOCH_MS);
    assert_eq!(net.snapshot(3).head, net.snapshot(0).head, "node 3 holds the others' head an epoch after it came back");
    sign(&net, &[3], back);
    finalize_by(&mut net, &[0, 1, 2, 3], back_epoch, back + FINALITY_EPOCHS * EPOCH_MS);
}

/// The late start with a muted peer that claims `claim` from the start and
/// serves `serves`. With `deciding`, each of the three's sync asks only
/// it, outbound, and one honest node, inbound (draft B's P4b: the liar
/// decides the ranges, and one honest status beside it), gossip as ever.
/// The honest peer is there because with the liar as a node's only sync
/// peer the shell, once it refuses the liar's status, never follows
/// (sent to draft C's sync design, 11 Nov); P4b's machine test does.
/// The other three sign from the start, finalize the first block's epoch
/// within [`FINALITY_EPOCHS`], and still sign in the last epoch; with
/// `refused`, each of them charged the liar for that reason: it read the
/// claim and refused it, the way the check means.
fn the_three_ignore(claim: impl FnOnce(&Net) -> Claim, serves: Serves, deciding: bool, refused: Option<&str>) {
    let launch = Launch::at_day_start(LATE_MS);
    let mut net = Net::syncing(launch.clone());
    let first_epoch = net.slot() / SLOTS_PER_EPOCH;
    net.mute(LIAR);
    let c = claim(&net);
    net.claim(LIAR, Some(c), serves);
    let three = [0, 1, 2];
    if deciding {
        for i in three {
            net.sync_peers(i, &[LIAR, (i + 1) % 3]);
            net.outbound(i, &[LIAR]);
        }
    }
    net.run_to(launch.start_ms + EPOCH_MS);
    sign(&net, &three, launch.start_ms);
    finalize_by(&mut net, &three, first_epoch, launch.start_ms + FINALITY_EPOCHS * EPOCH_MS);
    let last = net.now();
    net.run_to(last + EPOCH_MS);
    sign(&net, &three, last);
    if let Some(why) = refused {
        for i in three {
            let c = net.charges(i, LIAR);
            assert!(c.iter().any(|w| w == why), "node {i} charged the liar for {why:?}: {c:?}");
        }
    }
}

/// Check 9, an unheld claim, draft B's P4b in the mesh: the liar, each
/// node's deciding (outbound) sync peer, claims epoch 44 finalized at a root no node
/// holds, at slot 355 in the empty slots before the first block, its head
/// there too: past the clock's epoch (45) less two. Each of the three
/// refuses the status and charges it, and the three sign and finalize.
#[test]
fn cut_gate_9_an_unheld_claim_past_the_clock_less_two_stalls_no_one() {
    the_three_ignore(
        |net| {
            let start = net.slot();
            let (epoch, slot) = (start / SLOTS_PER_EPOCH - 1, start - 5);
            Claim::Fixed(Status {
                finalized_epoch: epoch,
                finalized_root: [0xee; 32],
                finalized_slot: slot,
                head_root: [0xee; 32],
                head_slot: slot,
                oldest_body_slot: 0,
            })
        },
        Serves::All,
        true,
        Some("a finalized epoch the clock can't have reached"),
    );
}

/// Check 9, an unheld claim the clock allows, draft B's empty-slots
/// case in the mesh: the liar, each node's deciding (outbound) sync peer,
/// claims
/// epoch 43 (the clock's epoch less two) finalized at a root no node
/// holds, at slot 347 in the empty slots before the first block, its head
/// there too. Each node asks the liar for the block by root, can't get it,
/// and charges it; the three sign and finalize.
#[test]
fn cut_gate_9_an_unheld_claim_the_clock_allows_stalls_no_one() {
    the_three_ignore(
        |net| {
            let epoch = net.slot() / SLOTS_PER_EPOCH - 2;
            let slot = epoch * SLOTS_PER_EPOCH + 3;
            Claim::Fixed(Status {
                finalized_epoch: epoch,
                finalized_root: [0xee; 32],
                finalized_slot: slot,
                head_root: [0xee; 32],
                head_slot: slot,
                oldest_body_slot: 0,
            })
        },
        Serves::All,
        true,
        Some("a finalized block it can't give"),
    );
}

/// Check 9, later finality at a held block (sync H12's draft D): the
/// peer claims a block every node holds (the anchor) finalized at a later
/// epoch, 44: finality a node hasn't reached is no block it lacks. The
/// three still sign and finalize.
#[test]
fn cut_gate_9_later_finality_at_a_held_block_stalls_no_one() {
    the_three_ignore(
        |net| {
            Claim::Fixed(Status {
                finalized_epoch: net.slot() / SLOTS_PER_EPOCH - 1,
                finalized_root: net.anchor,
                finalized_slot: 0,
                head_root: net.anchor,
                head_slot: 0,
                oldest_body_slot: 0,
            })
        },
        Serves::All,
        false,
        None,
    );
}

/// Check 9, a statuses-only liar, draft E's probe of draft D (sync
/// H12's draft F), in the mesh: after the late start only nodes 0 and
/// 1 sign at first, so the chain grows while finality stays at the anchor,
/// more than two epochs behind the clock. Node 3, inbound to both, answers
/// statuses only, its head level with node 0's, and from epoch 47 claims
/// finalized, at the first block's epoch, the first block: a block they
/// hold that is neither their finalized block nor their head. They read it
/// at sync's idle status re-ask. Node 2 then joins; the three sign, and
/// finalize within [`FINALITY_EPOCHS`] of the first epoch they all sign
/// (node 2 catches up first).
#[test]
fn cut_gate_9_a_statuses_only_liar_stalls_no_one() {
    let launch = Launch::at_day_start(LATE_MS);
    let mut net = Net::syncing(launch.clone());
    let first_epoch = net.slot() / SLOTS_PER_EPOCH;
    net.mute(LIAR);
    net.down(2, true);
    let from_ms = launch.start_ms + 2 * EPOCH_MS;
    net.claim(LIAR, Some(Claim::HeldAt { slot: net.slot(), level_with: 0, from_ms }), Serves::StatusesOnly);
    // Past the first idle re-ask after the claim (sync's 300 s).
    net.run_to(from_ms + 150_000);
    assert_eq!(finalized(&net, &[0, 1]), [0, 0], "finality lags the clock: two of four sign");
    net.down(2, false);
    let back = net.now();
    let three = [0, 1, 2];
    net.run_to(back + EPOCH_MS);
    sign(&net, &three, back);
    finalize_by(&mut net, &three, first_epoch, back + (1 + FINALITY_EPOCHS) * EPOCH_MS);
}

/// Check 9, an honest claim behind a hidden gap, draft E's probe of
/// draft D (sync H12's draft F), in the mesh: node 3 goes down after
/// 4 epochs, its head near slot 32, while the other three build on and
/// finalize more than 64 slots past it. Then the chain stands still (the
/// three muted, answering sync only) for an epoch, and node 3 comes back.
/// Node 2, its one outbound peer, claims a finalized checkpoint of its own
/// (the honest epoch at a block 16 slots below the honest one), its head
/// level, and answers every range empty, hiding the gap; node 0, inbound
/// and its one honest peer (node 1 is cut off meanwhile), claims the head
/// and finalized checkpoint correctly. Within two epochs node 3 holds its
/// head (it builds on it alone after), charging node 0 nothing. The three
/// sign again, and the four finalize.
#[test]
fn cut_gate_9_a_gap_of_more_than_64_slots_hidden_charges_no_honest_peer() {
    let launch = Launch::at_day_start(1);
    let mut net = Net::syncing(launch.clone());
    net.run_to(launch.start_ms + 4 * EPOCH_MS);
    let held = net.slot();
    net.down(3, true);
    let fin = loop {
        net.run_to(net.now() + EPOCH_MS);
        let f = net.snapshot(0).finalized.expect("a finalized checkpoint");
        if f.epoch * SLOTS_PER_EPOCH > held + 64 + 16 {
            break f;
        }
        assert!(net.now() < launch.start_ms + 30 * EPOCH_MS, "the three finalize past slot {}", held + 80);
    };
    for i in 0..3 {
        net.mute(i);
    }
    let liar_slot = fin.epoch * SLOTS_PER_EPOCH - 16;
    net.claim(2, Some(Claim::FinalizedAt { slot: liar_slot, level_with: 0 }), Serves::EmptyBlocks);
    net.outbound(3, &[2]);
    net.cut(1, true);
    net.run_to(net.now() + EPOCH_MS);
    let back = net.now();
    let Some(chain_node::sm::forkchoice::Head::Block(head)) = net.snapshot(0).head else { panic!("a head") };
    net.down(3, false);
    while !net.holds(3, &head) {
        assert!(net.now() < back + 2 * EPOCH_MS, "node 3 didn't catch up behind the hidden gap in two epochs");
        net.run_to(net.now() + SLOT_MS);
    }
    let charged = net.mesh.charged.lock().unwrap().clone();
    // The catch-up's by-root walk behind the gap asks fast; the mesh carries
    // what is left past 8 rounds to the next step, at most 20 times here.
    let busy = *net.mesh.busy.lock().unwrap();
    assert!(busy <= 20, "the catch-up kept the mesh talking for {busy} steps");
    net.cut(1, false);
    for honest in [0, 1] {
        let name = match peer(honest) {
            chain_node::driver::inbox::Peer::Net(n) => n,
            chain_node::driver::inbox::Peer::Own => unreachable!(),
        };
        let of: Vec<_> = charged.iter().filter(|(by, of, _)| *by == 3 && *of == name).collect();
        assert!(of.is_empty(), "node 3 charged honest node {honest}: {of:?}");
    }
    for i in 0..3 {
        net.unmute(i);
    }
    net.claim(2, None, Serves::All);
    let again = net.now();
    let epoch = net.slot() / SLOTS_PER_EPOCH;
    net.run_to(again + EPOCH_MS);
    sign(&net, &[0, 1, 2, 3], again);
    finalize_by(&mut net, &[0, 1, 2, 3], epoch, again + (1 + FINALITY_EPOCHS) * EPOCH_MS);
}

/// The design pass's S2 (the lane's DESIGN-sync-claims.md, section 5),
/// over H12's gate where claims only order fetches: three of the four
/// nodes (75% of the weight) on one fork after the late start; node 3, its
/// gossip cut off and its sync alone, builds a fork of its own, and as a
/// liar answers chain-status claiming finalized, at epoch 43 (the clock's
/// epoch less two at the start, while the three have finalized nothing),
/// its own fork's first block, which it serves when asked. The three ask
/// for it, sign throughout, and finalize the first block's epoch within
/// [`FINALITY_EPOCHS`]: the conflicting claim pauses no one. Must-fail:
/// finality claims back on the gate (a peer's later finalized epoch
/// pausing duties).
#[test]
fn cut_gate_s2_a_conflicting_finality_claim_pauses_no_one() {
    let launch = Launch::at_day_start(LATE_MS);
    let mut net = Net::syncing(launch.clone());
    let start = net.slot();
    let first_epoch = start / SLOTS_PER_EPOCH;
    net.gossip_cut(LIAR, true);
    net.sync_peers(LIAR, &[]);
    net.claim(LIAR, Some(Claim::Forked { slot: start, epoch: first_epoch - 2 }), Serves::All);
    let three = [0, 1, 2];
    net.run_to(launch.start_ms + EPOCH_MS);
    sign(&net, &three, launch.start_ms);
    assert!(net.blocks().iter().any(|b| b.from == LIAR), "the liar built a fork of its own");
    finalize_by(&mut net, &three, first_epoch, launch.start_ms + FINALITY_EPOCHS * EPOCH_MS);
    let last = net.now();
    net.run_to(last + EPOCH_MS);
    sign(&net, &three, last);
    let fork_head = net.snapshot(LIAR).head;
    assert_ne!(fork_head, net.snapshot(0).head, "the liar's fork is its own");
    let asked = net.mesh.asked.lock().unwrap();
    assert!(
        three.iter().all(|i| asked.iter().any(|(f, t, w)| f == i && *t == LIAR && *w == "roots")),
        "each of the three asked the liar for its claim, by root"
    );
    assert_eq!(*net.mesh.busy.lock().unwrap(), 0, "no step left the mesh talking");
}

/// CUT-LOG's chain ID (spec draft A 1.1): the first chain's NETWORK_ID is
/// H("6529.Network.v1", keccak256("6529-chain-1"), the daily genesis
/// commitment), 0xf2da1673...c7dedf, and the daily network keeps its own,
/// `6529-validator-2`'s, from the same commitment. A relaunch's
/// `6529-chain-2` is a third.
#[test]
fn cut_gate_d_the_chain_id_is_its_own() {
    let commitment = unhex32("0xe97d178382e428ca19ee6db38cd96002a1f7d1d1addb1b04210f7fcfb91b1392").unwrap();
    let chain = network_id("6529-chain-1", &commitment);
    let want = unhex32("0xf2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf").unwrap();
    assert_eq!(chain, want, "6529-chain-1's NETWORK_ID");
    assert_eq!(network_id("6529-validator-2", &commitment), NETWORK_ID_VALIDATOR_2, "the daily network's own ID");
    assert_ne!(chain, NETWORK_ID_VALIDATOR_2, "the chain's NETWORK_ID differs from DAILY_NETWORK_ID");
    let relaunch = network_id("6529-chain-2", &commitment);
    assert!(relaunch != chain && relaunch != NETWORK_ID_VALIDATOR_2, "a relaunch has a third ID");
    // The whole day: entry 0 at day N0's start.
    assert_eq!(Launch::at_day_start(0).t0_ms % DAY_MS, 0);

    // Signatures, not only IDs: a key's chain signer under the chain's ID
    // signs a block proposal and a vote that verify under that ID and
    // never under the daily network's; its daily vote under the daily ID
    // verifies under that ID only.
    let f = Folder::new("ids");
    let sk = bls_key(1);
    let c = ChainSigner::open(&f.0, sk.clone(), chain).unwrap();
    let p = c.sign_proposal(7, &[0xa7; 32]).unwrap();
    assert!(verifies(&sk, &chain_proposal_digest(&chain, 7, &[0xa7; 32]), &p), "a block under the chain ID");
    assert!(!verifies(&sk, &chain_proposal_digest(&NETWORK_ID_VALIDATOR_2, 7, &[0xa7; 32]), &p), "never the daily");
    let v = keys::digests::ChainVote {
        slot: 7,
        head: [0xa7; 32],
        source: keys::digests::ChainCheckpoint { epoch: 0, root: [0; 32] },
        target: keys::digests::ChainCheckpoint { epoch: 0, root: [0xa0; 32] },
        roster_root: [0xb0; 32],
    };
    let vs = c.sign_vote(&v).unwrap();
    assert!(verifies(&sk, &keys::digests::chain_vote_digest(&chain, &v), &vs), "a vote under the chain ID");
    assert!(!verifies(&sk, &keys::digests::chain_vote_digest(&NETWORK_ID_VALIDATOR_2, &v), &vs), "never the daily");
    let daily = SignerState::open(&f.0, NETWORK_ID_VALIDATOR_2).unwrap();
    daily.create_empty(&sk.public_key().key_id(), N0 - 1).unwrap();
    let d = daily.sign_vote(&sk, N0, &[4; 32], SourceClass::OwnNode).unwrap();
    assert!(verifies(&sk, &vote_digest(&NETWORK_ID_VALIDATOR_2, N0, &[4; 32], SourceClass::OwnNode), &d));
    assert!(!verifies(&sk, &vote_digest(&chain, N0, &[4; 32], SourceClass::OwnNode), &d), "no chain vote");
}

/// A folder of its own under the system's temporary folder, removed when
/// dropped.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Folder {
        let d = std::env::temp_dir().join(format!("chain-node-cut-gate-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Folder(d)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn bls_key(i: usize) -> SecretKey {
    SecretKey::from_ikm(&keccak256(format!("cut gate, key {i}").as_bytes())).unwrap()
}

fn wallet(i: usize) -> Wallet {
    Wallet::from_seed(format!("cut gate, wallet {i}").as_bytes())
}

/// A devnet genesis folder for the chain `nid`, as the release tooling's
/// library makes it (chain_block::genesis): entry 0 at day N0's start on
/// the launch rules, and a first roster of four generated keys, each
/// authorized by its own wallet under `nid`, with an equal TDH.
fn genesis_dir(dir: &Path, nid: &B32) {
    let mut r = Rules::v1(*nid);
    r.issuance_start_day = N0;
    let schedule = entry0(&r, u64::from(N0) * DAY_MS).expect("entry 0");
    let auths: Vec<Authorization> = (0..4)
        .map(|i| {
            let (w, sk) = (wallet(i), bls_key(i));
            let pop = sk.sign_chain_pop(nid, &keys::Address(w.address())).to_bytes();
            let mut a = Authorization {
                wallet: w.address(),
                principal: [0; 32],
                auth_version: 1,
                ref_block_number: 24_000_000,
                ref_block_hash: [7; 32],
                machine_group: [0; 32],
                keys: vec![AuthKey { pubkey: sk.public_key().to_bytes(), share: 1, pop }],
                limited_key: None,
                wallet_signature: [0; 65],
            };
            a.wallet_signature = w.sign(&a.digest(nid, &chain_tx::consensus::registry_domain()));
            a
        })
        .collect();
    let mut leaves: Vec<TdhLeaf> = (0..4)
        .map(|i| {
            let w = wallet(i).address();
            TdhLeaf { wallet: w, cid: keccak256(&w), identity_tdh: 10, wallet_tdh: 10, wallet_count: 1 }
        })
        .collect();
    leaves.sort_by_key(|l| l.wallet);
    let main = chain_tx::consensus::registry_domain();
    let list = WalletList { day: N0 - 1, leaves };
    let roster = roster(nid, &main, &schedule, &auths, &list, &KeysBls::new()).expect("roster");
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join(NETWORK_ID_FILE), format!("0x{}\n", keys::hex::encode(nid))).unwrap();
    std::fs::write(dir.join(SCHEDULE), &schedule).unwrap();
    std::fs::write(dir.join(ROSTER), &roster.bytes).unwrap();
}

/// Every file of `dir`, by name, with its bytes.
fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.file_type().unwrap().is_file())
        .map(|e| (e.file_name().to_string_lossy().into_owned(), std::fs::read(e.path()).unwrap()))
        .collect();
    out.sort();
    out
}

/// The signer folder's daily files: every file but the chain's records
/// and lock.
fn daily_files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    files(dir).into_iter().filter(|(n, _)| !n.contains(".chain.")).collect()
}

fn verifies(sk: &SecretKey, digest: &B32, sig: &Signature) -> bool {
    sk.public_key().verify(digest, sig)
}

/// CUT-LOG check (c): the chain relaunched under its own new NETWORK_ID,
/// `6529-chain-2`, beside a daily network whose key signs a vote a day.
/// The relaunch's genesis loads under its ID and its signer signs there,
/// at a slot the first chain signed too; the daily network's ID is the
/// same, the signer folder's daily files are the same byte for byte, the
/// first chain's record is the same, and the next daily vote signs under
/// the daily ID only. A genesis whose network-id is the daily network's
/// is refused (`SameAsDaily`).
#[test]
fn cut_gate_c_a_relaunch_under_its_own_id_leaves_the_daily_network_untouched() {
    let commitment = unhex32(COMMITMENT).unwrap();
    let (daily_id, one, two) =
        (NETWORK_ID_VALIDATOR_2, network_id("6529-chain-1", &commitment), network_id("6529-chain-2", &commitment));
    let f = Folder::new("relaunch");
    let signer_dir = f.0.join("signer");
    std::fs::create_dir_all(&signer_dir).unwrap();
    let sk = bls_key(0);
    let key_id = sk.public_key().key_id();

    // The daily network: day N0 - 1's vote signed.
    let daily = SignerState::open(&signer_dir, daily_id).unwrap();
    daily.create_empty(&key_id, N0 - 2).unwrap();
    daily.sign_vote(&sk, N0 - 1, &[1; 32], SourceClass::OwnNode).unwrap();

    // The first chain loads and signs slot 10.
    genesis_dir(&f.0.join("chain-1"), &one);
    let g1 = load_dir(&f.0.join("chain-1"), &daily_id, &chain_tx::consensus::registry_domain(), &KeysBls::new())
        .expect("chain 1's genesis");
    assert_eq!(g1.network_id(), &one);
    let c1 = ChainSigner::open(&signer_dir, sk.clone(), one).unwrap();
    let p1 = c1.sign_proposal(10, &[0xa1; 32]).unwrap();
    assert!(verifies(&sk, &chain_proposal_digest(&one, 10, &[0xa1; 32]), &p1));
    let daily_before = daily_files(&signer_dir);
    let c1_before = c1.load().unwrap();

    // The relaunch: chain 2's genesis loads under its own ID, and its
    // signer signs slot 10 again, on its own record.
    genesis_dir(&f.0.join("chain-2"), &two);
    let g2 = load_dir(&f.0.join("chain-2"), &daily_id, &chain_tx::consensus::registry_domain(), &KeysBls::new())
        .expect("the relaunch's genesis");
    assert_eq!(g2.network_id(), &two);
    let c2 = ChainSigner::open(&signer_dir, sk.clone(), two).unwrap();
    let p2 = c2.sign_proposal(10, &[0xb2; 32]).unwrap();
    assert!(verifies(&sk, &chain_proposal_digest(&two, 10, &[0xb2; 32]), &p2));
    assert!(!verifies(&sk, &chain_proposal_digest(&one, 10, &[0xb2; 32]), &p2), "chain 2 signs under its own ID");

    // The daily network is untouched.
    assert_eq!(daily_files(&signer_dir), daily_before, "the daily signer's files, byte for byte");
    assert_eq!(c1.load().unwrap(), c1_before, "the first chain's record");
    let v = daily.sign_vote(&sk, N0, &[2; 32], SourceClass::OwnNode).unwrap();
    assert!(verifies(&sk, &vote_digest(&daily_id, N0, &[2; 32], SourceClass::OwnNode), &v), "under the daily ID");
    for chain in [one, two] {
        assert!(!verifies(&sk, &vote_digest(&chain, N0, &[2; 32], SourceClass::OwnNode), &v), "and no chain's");
    }

    // A relaunch that reuses the daily network's ID is refused.
    genesis_dir(&f.0.join("daily-id"), &daily_id);
    let refused = load_dir(&f.0.join("daily-id"), &daily_id, &chain_tx::consensus::registry_domain(), &KeysBls::new())
        .map(|g| *g.network_id());
    assert_eq!(refused, Err(GenesisError::SameAsDaily), "a genesis under the daily network's ID");
}

/// What node 3's signers gave in S1's run: the votes and proposals they
/// signed, by key, and the requests they refused.
struct Gave {
    votes: std::collections::BTreeMap<B32, Vec<ChainVote>>,
    proposals: std::collections::BTreeMap<(B32, u64), Vec<B32>>,
    refused: Vec<(String, String)>,
    /// The target epochs of the votes it signed while cut off: its fork's.
    fork_targets: std::collections::BTreeSet<u64>,
}

/// The design pass's S1 (the lane's DESIGN-sync-claims.md, section 5) on
/// real keys, each through its own chain signer: node 3, cut off for 3
/// epochs and then until it has just voted a slot on its own minority fork
/// (it keeps following and signing while cut off), rejoins within that
/// slot and reorgs onto the others' chain within 2 epochs. With
/// `forgetful`, its voter forgets its voted slots on the reorg. Checked:
/// nothing its signers signed is a fault by 8.5 (chain-exec's
/// `faults::conflicting`, or two proposals of a key at a slot); only the
/// switch epoch's votes are refused (the H2 probe's signer clause: the
/// epoch it rejoined in, which it had voted on its fork); no node saw an
/// equivocator or a double proposal; and the four finalize.
fn s1(forgetful: bool) -> Gave {
    let launch = Launch { nid: [0xc3; 32], ..Launch::at_day_start(1) };
    let mut net = Net::real_with(launch.clone(), 3, if forgetful { &[3] } else { &[] });
    net.run_to(launch.start_ms + 2 * EPOCH_MS);
    let cut_at = net.now();
    net.cut(3, true);
    net.run_to(cut_at + 3 * EPOCH_MS);
    // On until node 3 has voted the slot in progress on its fork, one of
    // its epoch's first two: a key that voted there is likely to hold a
    // later seat of that epoch on the others' chain (their seeds differ),
    // so the switch epoch asks it again.
    let voted_now = |net: &Net| {
        let slot = net.slot();
        slot % SLOTS_PER_EPOCH < 2
            && net.nodes[3]
                .signed
                .lock()
                .unwrap()
                .iter()
                .any(|x| matches!(x, Signed::Vote { vote, .. } if vote.slot == slot))
    };
    while !voted_now(&net) {
        assert!(net.now() < cut_at + 8 * EPOCH_MS, "node 3 voted an epoch's first slots on its fork");
        net.run_to(net.now() + STEP_MS);
    }
    let back = net.now();
    let on_fork = |what: &str, n: usize| assert!(n > 0, "node 3 {what} on its fork while cut off");
    on_fork("voted", net.pieces().iter().filter(|(f, at, _)| *f == 3 && *at > cut_at).count());
    on_fork("proposed", net.blocks().iter().filter(|b| b.from == 3 && b.at_ms > cut_at).count());
    assert_ne!(net.snapshot(3).head, net.snapshot(0).head, "a fork of its own");
    net.cut(3, false);
    net.run_to(back + 2 * EPOCH_MS);
    assert_eq!(net.snapshot(3).head, net.snapshot(0).head, "node 3 reorged onto the others' chain");

    let mut gave = Gave {
        votes: Default::default(),
        proposals: Default::default(),
        refused: Vec::new(),
        fork_targets: Default::default(),
    };
    for x in net.nodes[3].signed.lock().unwrap().iter() {
        match x {
            Signed::Vote { key, vote } => gave.votes.entry(*key).or_default().push(*vote),
            Signed::Proposal { key, slot, root } => gave.proposals.entry((*key, *slot)).or_default().push(*root),
            Signed::Refused { what, why, .. } => gave.refused.push((what.clone(), why.clone())),
        }
    }
    for (key, vs) in &gave.votes {
        for (i, a) in vs.iter().enumerate() {
            for b in &vs[i + 1..] {
                assert!(!conflicting(a, b), "key {:?}: a fault in what it signed: {a:?} and {b:?}", &key[..4]);
            }
        }
    }
    for ((key, slot), roots) in &gave.proposals {
        let distinct: std::collections::BTreeSet<&B32> = roots.iter().collect();
        assert_eq!(distinct.len(), 1, "key {:?}: two proposals at slot {slot}", &key[..4]);
    }
    gave.fork_targets = gave
        .votes
        .values()
        .flatten()
        .filter(|v| v.slot * SLOT_MS + launch.t0_ms > cut_at && v.slot * SLOT_MS + launch.t0_ms <= back)
        .map(|v| v.target.epoch)
        .collect();
    // The H2 probe's signer clause: only the switch epoch's votes (the
    // epoch it rejoined in, which it had voted on its fork) are refused.
    let switch = (back - launch.t0_ms) / EPOCH_MS;
    assert!(gave.fork_targets.contains(&switch), "it voted the switch epoch on its fork");
    for (what, why) in &gave.refused {
        let target: u64 = what.rsplit(' ').next().unwrap().parse().unwrap();
        assert_eq!(target, switch, "refused only the switch epoch's votes: {what}: {why}");
    }
    for (i, s) in net.snapshots().iter().enumerate() {
        assert_eq!((s.equivocators, s.counts.double_proposals), (0, 0), "node {i} saw no fault");
    }
    let epoch = (back - launch.t0_ms) / EPOCH_MS;
    finalize_by(&mut net, &[0, 1, 2, 3], epoch, back + (2 + FINALITY_EPOCHS) * EPOCH_MS);
    gave
}

/// S1, the honest path: node 3's duties ask a key for a vote of the
/// switch epoch again only when it holds a later seat of that epoch on the
/// others' chain (their draw differs from its fork's); that refusal is the
/// signer's, allowed, and only of the switch epoch; nothing it signed is a
/// fault.
#[test]
fn cut_gate_s1_a_minority_fork_and_its_reorg_sign_no_fault() {
    let _ = s1(false);
}

/// S1, the signer's case: node 3's voter forgets its voted slots on the
/// reorg (as a restart in the switch epoch would), so it asks its keys for
/// a second vote of an epoch they voted on the fork. Their chain signers
/// refuse it (at least once), and nothing they signed is a fault: the
/// signer, not the sync gate, keeps the node safe. Must-fail: the chain
/// signer's double-vote check off (keys::chain_signer::decide_vote), which
/// signs a pair `faults::conflicting` finds.
#[test]
fn cut_gate_s1_a_voter_that_asks_again_after_the_reorg_is_refused() {
    let gave = s1(true);
    assert!(!gave.refused.is_empty(), "the signers refused a second vote of the switch epoch");
}

/// A node cut off long enough that its own blocks put its head `epochs`
/// epochs above where it parted from the others, who finalize meanwhile,
/// joins again; with `restart`, first restarted over its own store, as a
/// holder stuck on such a fork updates (P61 2.7's restart, this release's
/// sync). It reorgs onto the others' chain within an epoch, and finalizes
/// with them. Its own blocks keep its head at the clock, so no peer's head
/// is ahead of it by slot: only their finalized checkpoint is (the
/// rule-change devnet of 14 Nov, whose node-3 never came back).
fn s3(epochs: u64, restart: bool) {
    s3_with(epochs, restart, false);
}

/// [`s3`]; with `stalled`, node 2 down from the start, so the others hold
/// half the weight and finalize nothing, as the live chain hadn't until
/// 15 Nov 00:28. No finalized checkpoint is then ahead: the peers' branch,
/// asked down by root from the head their votes name, reaches past node 3's
/// orphan bounds without linking (a deep branch), and the engine holds no
/// more waiting blocks than its own bounds. The fetch starts from the
/// finalized block, here the anchor, once a wait.
fn s3_with(epochs: u64, restart: bool, stalled: bool) {
    let launch = Launch::at_day_start(1);
    let mut net = Net::syncing(launch.clone());
    if stalled {
        net.down(2, true);
    }
    net.run_to(launch.start_ms + 2 * EPOCH_MS);
    let cut_at = net.now();
    net.cut(3, true);
    net.run_to(cut_at + epochs * EPOCH_MS);
    let own: Vec<u64> = net.blocks().iter().filter(|b| b.from == 3 && b.at_ms > cut_at).map(|b| b.slot).collect();
    let parted = (cut_at - launch.t0_ms) / SLOT_MS;
    if epochs * SLOTS_PER_EPOCH > 72 {
        assert!(own.last().is_some_and(|s| *s > parted + 64), "own blocks a range above the parting: {own:?}");
    }
    assert_ne!(net.snapshot(3).head, net.snapshot(0).head, "a fork of its own");
    if restart {
        let sched = launch.schedule();
        net.restart(3, &sched, |_| {});
    }
    let back = net.now();
    net.cut(3, false);
    let by = back + 2 * EPOCH_MS;
    loop {
        net.run_to(net.now() + SLOT_MS);
        if net.now() >= by || net.snapshot(3).head == net.snapshot(0).head {
            break;
        }
    }
    let took = (net.now() - back) / SLOT_MS;
    assert_eq!(
        net.snapshot(3).head,
        net.snapshot(0).head,
        "{epochs} epochs on its own: node 3 reorged in {took} slots"
    );
    if !stalled {
        let epoch = finalized(&net, &[0])[0];
        finalize_by(&mut net, &[0, 3], epoch + 1, by + 4 * EPOCH_MS);
    } else {
        // Nothing finalized: the fetch from the finalized block up came
        // once, within the wait between two (sync's `branch_next_ms`).
        let from_anchor = net
            .mesh
            .asked_log
            .lock()
            .unwrap()
            .iter()
            .filter(|(at, a)| a.from == 3 && *at >= back && matches!(a.what, Asked::Range { from_slot: 1, .. }))
            .count();
        assert!(from_anchor <= 2, "from the anchor up {from_anchor} times");
    }
    let charged: Vec<Vec<String>> = (0..3).map(|i| net.charges(3, i)).collect();
    assert!(charged.iter().all(Vec::is_empty), "node 3 charged no one: {charged:?}");
}

#[test]
fn cut_gate_s3_a_fork_within_a_range_rejoins() {
    s3(6, false);
}

#[test]
fn cut_gate_s3_a_fork_deeper_than_a_range_rejoins() {
    s3(16, false);
}

#[test]
fn cut_gate_s3_a_fork_40_epochs_deep_rejoins() {
    s3(40, false);
}

#[test]
fn cut_gate_s3_a_node_stuck_on_a_deep_fork_rejoins_after_a_restart_over_its_store() {
    s3(40, true);
}

#[test]
fn cut_gate_s3_a_fork_40_epochs_deep_rejoins_a_chain_that_finalizes_nothing() {
    s3_with(40, false, true);
}

#[test]
fn cut_gate_s3_a_stuck_node_restarted_rejoins_a_chain_that_finalizes_nothing() {
    s3_with(40, true, true);
}

/// A new validator joins from its release's chain checkpoint (CHAIN-SPEC
/// 2.7, hook 9; R2): node 3, down from the start, comes up on an
/// empty store once the three have finalized, its sync given their
/// finalized checkpoint as the release's. It walks the chain down from the
/// checkpoint's block, by root first, before it takes any block, then
/// catches up: it holds the three's head within two epochs and votes, and
/// the four finalize on.
#[test]
fn cut_gate_a_new_node_joins_from_its_release_chain_checkpoint() {
    let launch = Launch::at_day_start(1);
    let mut net = Net::syncing(launch.clone());
    net.down(3, true);
    net.run_to(launch.start_ms + 6 * EPOCH_MS);
    let fin = net.snapshot(0).finalized.expect("the three finalized");
    assert!(fin.epoch >= 2, "a checkpoint past the anchor: {fin:?}");
    net.rejoin_fresh(3, chain_node::sm::sync::Release { epoch: fin.epoch, root: fin.root, known: None });
    let back = net.now();
    net.down(3, false);
    let by = back + 2 * EPOCH_MS;
    loop {
        net.run_to(net.now() + SLOT_MS);
        if net.now() >= by || net.snapshot(3).head == net.snapshot(0).head {
            break;
        }
    }
    assert_eq!(net.snapshot(3).head, net.snapshot(0).head, "node 3 holds the three's head within two epochs");
    let walked = net
        .mesh
        .asked_log
        .lock()
        .unwrap()
        .iter()
        .any(|(_, a)| a.from == 3 && matches!(&a.what, Asked::Roots(r) if r.contains(&fin.root)));
    assert!(walked, "the walk asked for the checkpoint's block by root");
    let epoch = net.slot() / SLOTS_PER_EPOCH;
    net.run_to(net.now() + EPOCH_MS);
    sign(&net, &[3], back);
    let by = net.now() + FINALITY_EPOCHS * EPOCH_MS;
    finalize_by(&mut net, &[0, 3], epoch, by);
}

/// A restart during a new validator's first walk from its release's chain
/// checkpoint (R2; review B round 2): node 3 comes up on an empty store,
/// cut off, so its walk can't end, and runs a few slots: fork choice
/// writes its first state, and the store holds the anchor alone. It is
/// restarted over that store, as an update or a reboot would, its sync
/// given the release again, as the node gives a store with nothing past
/// the anchor its walk (node's `chain_engine::run::releases_of`), and its
/// fork choice none. Back on the network it walks again from the
/// checkpoint's block, fork choice takes the release when the walk ends,
/// and the node catches up, votes, and the four finalize on.
#[test]
fn cut_gate_a_restart_during_the_first_walk_walks_again_and_joins() {
    let launch = Launch::at_day_start(1);
    let mut net = Net::syncing(launch.clone());
    net.down(3, true);
    net.run_to(launch.start_ms + 6 * EPOCH_MS);
    let fin = net.snapshot(0).finalized.expect("the three finalized");
    net.rejoin_fresh(3, chain_node::sm::sync::Release { epoch: fin.epoch, root: fin.root, known: None });
    net.down(3, false);
    net.cut(3, true);
    net.run_to(net.now() + 3 * SLOT_MS);
    net.restart(3, &launch.schedule(), |s| {
        use chain_node::store::Store;
        assert!(s.saved().is_some(), "fork choice's first write");
        assert!(s.valid_above(0).is_empty(), "the anchor alone");
    });
    let asked_before = net.mesh.asked_log.lock().unwrap().len();
    let back = net.now();
    net.cut(3, false);
    let by = back + 2 * EPOCH_MS;
    loop {
        net.run_to(net.now() + SLOT_MS);
        if net.now() >= by || net.snapshot(3).head == net.snapshot(0).head {
            break;
        }
    }
    assert_eq!(net.snapshot(3).head, net.snapshot(0).head, "node 3 holds the three's head within two epochs");
    let walked = net.mesh.asked_log.lock().unwrap()[asked_before..]
        .iter()
        .any(|(_, a)| a.from == 3 && matches!(&a.what, Asked::Roots(r) if r.contains(&fin.root)));
    assert!(walked, "the walk asked again for the checkpoint's block by root");
    let epoch = net.slot() / SLOTS_PER_EPOCH;
    net.run_to(net.now() + EPOCH_MS);
    sign(&net, &[3], back);
    let by = net.now() + FINALITY_EPOCHS * EPOCH_MS;
    finalize_by(&mut net, &[0, 3], epoch, by);
}

/// A restart while the walked chain comes in (R2; review A round 3): node
/// 3 comes up on an empty store and walks from the checkpoint; fork choice
/// takes the release and writes it (`driver::choice::stored_release`). It
/// is restarted once it holds part of the walked chain but not the
/// checkpoint's block, finalized still the anchor. Sync and fork choice
/// take the written release again, the walk done, as the node gives it
/// (node's `chain_engine::run::releases_of`), so the rest of the chain
/// comes in under the release: node 3 holds the three's head, votes, and
/// the four finalize on.
#[test]
fn cut_gate_a_restart_while_the_walked_chain_comes_in_takes_the_release_again() {
    use chain_node::store::Store;
    let launch = Launch::at_day_start(1);
    let mut net = Net::syncing(launch.clone());
    net.down(3, true);
    net.run_to(launch.start_ms + 6 * EPOCH_MS);
    let fin = net.snapshot(0).finalized.expect("the three finalized");
    // The walk keeps none of its blocks, and ranges are answered only
    // below the checkpoint's epoch: the walked chain comes in part way.
    *net.mesh.walk_keep_bytes.lock().unwrap() = Some(0);
    net.rejoin_fresh(3, chain_node::sm::sync::Release { epoch: fin.epoch, root: fin.root, known: None });
    let below = net.clock.first_slot(fin.epoch.saturating_sub(1));
    *net.mesh.ranges_below.lock().unwrap() = Some(below);
    net.down(3, false);
    let by = net.now() + 2 * EPOCH_MS;
    loop {
        net.run_to(net.now() + STEP_MS);
        let s = net.nodes[3].core.chain().store();
        assert!(s.known(&fin.root).is_none(), "node 3 took the checkpoint's block");
        if !s.valid_above(0).is_empty() {
            break;
        }
        assert!(net.now() < by, "node 3 took no block of the walked chain");
    }
    net.run_to(net.now() + SLOT_MS);
    *net.mesh.ranges_below.lock().unwrap() = None;
    let stored = chain_node::driver::choice::stored_release(net.nodes[3].core.chain().store()).expect("written");
    assert_eq!((stored.epoch, stored.root), (fin.epoch, fin.root));
    net.restart(3, &launch.schedule(), |s| {
        assert!(s.known(&fin.root).is_none(), "not the checkpoint's block");
        assert_eq!(s.saved().map(|x| x.finalized.epoch), Some(0), "finalized the anchor");
    });
    let back = net.now();
    let by = back + 2 * EPOCH_MS;
    loop {
        net.run_to(net.now() + SLOT_MS);
        if net.now() >= by || net.snapshot(3).head == net.snapshot(0).head {
            break;
        }
    }
    assert_eq!(net.snapshot(3).head, net.snapshot(0).head, "node 3 holds the three's head within two epochs");
    let release = net.nodes[3].core.choice().and_then(|c| c.fc().release().cloned());
    assert_eq!(release, Some(stored), "fork choice took the written release again");
    let epoch = net.slot() / SLOTS_PER_EPOCH;
    net.run_to(net.now() + EPOCH_MS);
    sign(&net, &[3], back);
    let by = net.now() + FINALITY_EPOCHS * EPOCH_MS;
    finalize_by(&mut net, &[0, 3], epoch, by);
}

/// A node down from the start, its store empty, comes up 30 epochs into
/// the chain (the join devnet of 14 Nov restarted node-3 on an empty store
/// some 2,700 blocks behind): it catches up, and proposes no block on a
/// head more than a range (64 slots) below the slot, the old head it would
/// fork from. The harness answers within a step, so gate (3) covers this
/// here; sync_rules' `far_behind_and_catching_up_keeps_duties_paused_between_slow_answers`
/// is gate (4)'s must-fail.
#[test]
fn cut_gate_a_node_far_behind_proposes_on_no_old_head() {
    let launch = Launch::at_day_start(1);
    let mut net = Net::syncing(launch.clone());
    net.down(3, true);
    net.run_to(launch.start_ms + 30 * EPOCH_MS);
    let back = net.now();
    net.down(3, false);
    let by = back + 4 * EPOCH_MS;
    loop {
        net.run_to(net.now() + SLOT_MS);
        if net.now() >= by || net.snapshot(3).head == net.snapshot(0).head {
            break;
        }
    }
    assert_eq!(net.snapshot(3).head, net.snapshot(0).head, "node 3 caught up by {by}");
    let slot_of: std::collections::BTreeMap<B32, u64> = net.blocks().iter().map(|b| (b.root, b.slot)).collect();
    let old: Vec<(u64, u64)> = net
        .blocks()
        .iter()
        .filter(|b| b.from == 3 && b.at_ms >= back)
        .map(|b| (b.slot, slot_of.get(&b.parent).copied().unwrap_or(0)))
        .filter(|(slot, parent)| slot - parent > 64)
        .collect();
    assert!(old.is_empty(), "node 3 proposed on an old head: (slot, parent's slot) {old:?}");
}

/// A validator restarted over its own store a few blocks behind, as an
/// update restarts it (down four slots, then up again on its store with
/// the same keys), keeps proposing and voting with no pause. From the slot
/// after it is back it follows at every pass, every slot has its block,
/// each on the one before, and it proposes and votes in every slot it
/// would have had it never stopped (the same net run without the restart).
#[test]
fn cut_gate_a_node_restarted_a_few_blocks_behind_keeps_proposing_and_voting() {
    let launch = Launch::at_day_start(1);
    let down_at = launch.start_ms + 3 * EPOCH_MS;
    let end = down_at + 4 * SLOT_MS + 3 * EPOCH_MS;
    let mut net = Net::syncing(launch.clone());
    net.run_to(down_at);
    net.down(3, true);
    net.run_to(down_at + 4 * SLOT_MS);
    let slot_of = |net: &Net, i: usize| {
        let Some(chain_node::sm::forkchoice::Head::Block(h)) = net.snapshot(i).head else { return 0 };
        net.blocks().iter().find(|b| b.root == h).map_or(0, |b| b.slot)
    };
    let behind = slot_of(&net, 0) - slot_of(&net, 3);
    assert!((3..=4).contains(&behind), "node 3 is {behind} slots behind");
    net.restart(3, &launch.schedule(), |_| {});
    net.down(3, false);
    let back = net.now();
    let first = net.slot() + 1;
    let mut paused = Vec::new();
    while net.now() < end {
        net.run_to(net.now() + STEP_MS);
        if net.slot() >= first && net.snapshot(3).follows != Follow::Following {
            paused.push((net.now() - back) / 1_000);
        }
    }
    assert!(paused.is_empty(), "node 3 paused at (s after back) {:?}", &paused[..paused.len().min(8)]);
    let last = net.slot() - 1;
    let blocks = net.blocks();
    let parent = blocks.iter().find(|b| b.slot == first - 1).map_or(net.anchor, |b| b.root);
    one_chain(&blocks, first, last, parent);
    let mut never = Net::syncing(launch.clone());
    never.run_to(end);
    let duties = |net: &Net| {
        let proposed: Vec<u64> =
            net.blocks().iter().filter(|b| b.from == 3 && (first..=last).contains(&b.slot)).map(|b| b.slot).collect();
        let voted: Vec<(u64, usize)> = net
            .pieces()
            .iter()
            .filter(|(f, _, p)| *f == 3 && (first..=last).contains(&p.vote.slot))
            .map(|(_, _, p)| (p.vote.slot, p.counts.iter().map(|c| usize::from(*c)).sum()))
            .collect();
        (proposed, voted)
    };
    let (did, would) = (duties(&net), duties(&never));
    assert!(
        !would.0.is_empty() && would.1.len() > 3,
        "node 3 has seats and votes from slot {first} to {last}: {would:?}"
    );
    assert_eq!(did, would, "node 3's (blocks, votes) from slot {first}, restarted vs never stopped");
}
