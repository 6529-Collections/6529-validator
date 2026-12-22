//! CUT-GATE(rc.16), on the node's real path: four validator nodes in one
//! process (the shared rig, `chain_rig`), each running the 6529 chain as
//! the validator runs it, over the whole p2p host stack on the memory
//! transport, with real BLS keys, from one genesis under the chain's own
//! NETWORK_ID:
//!
//! - check 1, `cut_gate_chain_devnet_votes_finalize`: every slot's block
//!   on time, every key's vote in a VOTES item, and FFG finality advancing
//!   for at least two epochs;
//! - check 3, `cut_gate_3_...`: the devnet's first roster from the daily
//!   network's test grants (`chain_node::grant_roster`, what `validator
//!   devnet init --chain` runs), every good grant's key seated, a grant
//!   whose wallet signature is bad left out and listed; the four finalize
//!   on it. The grants are signed under the devnet's own registryDomain,
//!   and each node builds the anchor under its network's, the same one
//!   (the coordinator's option (a));
//! - check 12, (d): what the nodes' duties sign (their blocks, RANDAO
//!   reveals and vote pieces, through the key ring `run::open` builds)
//!   verifies under the chain's ID and never under the daily network's;
//!   the daily signer's vote and possession proof verify under the daily
//!   network's only.
//!
//! Slow (they wait for slots of real time), so they are `#[ignore]`d;
//! cut.sh runs each by its exact name with `--include-ignored`.
//!
//! The rig's slots are 2 s with a block's send window of 1 s
//! (`chain_rig::genesis_files`): debug builds on a shared machine missed a
//! 100 ms window a few slots in 24. That is the test's figure, not the
//! launch rules' (30 s slots).

mod chain_rig;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chain_block::codec::Block;
use chain_block::genesis::WalletList;
use chain_block::roots::block_root;
use chain_exec::tdh::TdhLeaf;
use chain_node::bls::KeysBls;
use chain_node::grant_roster::{self, Omitted};
use chain_rig::{
    bls_key, clock_before_t0, four, four_from, stop, wallet, Tap, TestNode, BEFORE_T0_S, CHAIN, N0, NODES,
};
use chain_tx::consensus::{ChainVote, VoteItem};
use chain_tx::hash::{keccak256, B32};
use chain_tx::rules::SECTION_VOTES;
use keys::bls::{PublicKey, SecretKey, Signature};
use keys::digests::{chain_pop_digest, chain_proposal_digest, chain_randao_digest, chain_vote_digest};
use keys::digests::{pop_digest, vote_digest, SourceClass};
use keys::signer::SignerState;
use node_api::NetworkParams;
use protocol::messages::{Grant, GrantKey};

/// The rig's launch rules: 8 slots an epoch.
const SLOTS_PER_EPOCH: u64 = 8;

/// The daily network the rig's nodes run beside the chain.
fn daily() -> NetworkParams {
    NetworkParams::devnet("chain-four").unwrap()
}

fn keys() -> Vec<SecretKey> {
    (0..NODES).map(bls_key).collect()
}

/// The keys of the four nodes whose signature over `digest` verifies.
fn signers(digest: &B32, sig: &[u8; 96]) -> Vec<usize> {
    let Ok(sig) = Signature::from_bytes(sig) else { return Vec::new() };
    keys().iter().enumerate().filter(|(_, k)| k.public_key().verify(digest, &sig)).map(|(i, _)| i).collect()
}

fn vote_of(v: &ChainVote) -> keys::digests::ChainVote {
    let cp = |c: chain_tx::consensus::ChainCheckpoint| keys::digests::ChainCheckpoint { epoch: c.epoch, root: c.root };
    keys::digests::ChainVote {
        slot: v.slot,
        head: v.head,
        source: cp(v.source),
        target: cp(v.target),
        roster_root: v.roster_root,
    }
}

/// Waits until every node's finalized checkpoint is at epoch `epoch` or
/// later, failing past `bound` with each node's justified and finalized
/// epochs.
fn finalize(nodes: &[TestNode], epoch: u64, bound: Duration) -> Duration {
    let start = Instant::now();
    loop {
        if nodes.iter().all(|n| n.finalized_epoch() >= epoch) {
            return start.elapsed();
        }
        let held: Vec<(u64, u64)> = nodes.iter().map(|n| (n.justified_epoch(), n.finalized_epoch())).collect();
        assert!(
            start.elapsed() < bound,
            "the four didn't finalize epoch {epoch} in {bound:?}: (justified, finalized) {held:?}"
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// CUT-LOG check 1: the four finalize epoch 3, FFG finality advancing for
/// at least two epochs past the first, within 8 epochs of 2 s slots and a
/// margin. The first block comes within epoch 0 (the four dial each other
/// and trade statuses first), and every slot from it to epoch 3's first
/// has exactly one block the duties published (a late block is never
/// published, so none is missing); in each of epochs 1 and 2 the blocks'
/// VOTES items carry a positive count for each of the four keys' seats.
#[test]
#[ignore = "CUT-GATE(rc.16): four nodes over real slots; run with --include-ignored"]
fn cut_gate_chain_devnet_votes_finalize() {
    let tap = Arc::new(Tap::default());
    let nodes = four(clock_before_t0(), Some(tap.clone()));
    let took = finalize(&nodes, 3, Duration::from_secs(8 * 8 * 2 + 60 + BEFORE_T0_S));
    eprintln!("the four finalized epoch 3 after {took:?}");
    // Each key's start floor (no record at the start) at the chain's first
    // slot: the nodes started before T0.
    for (i, n) in nodes.iter().enumerate() {
        let v = n.chain.start_floor_view();
        assert_eq!(v.floored.len(), 1, "node {i}: {v:?}");
        let f = v.floored[0];
        assert_eq!((f.at.slot, f.at.epoch, f.source), (0, 0, 0), "node {i}: the floor at slot 0 of epoch 0: {f:?}");
    }
    let blocks: Vec<Block> = tap.blocks.lock().unwrap().iter().map(|b| Block::decode(b).expect("a block")).collect();
    stop(nodes);

    let last = 3 * SLOTS_PER_EPOCH;
    let mut by_slot: BTreeMap<u64, BTreeSet<B32>> = BTreeMap::new();
    for b in &blocks {
        by_slot.entry(b.header.slot).or_default().insert(block_root(&b.header));
    }
    let first = *by_slot.keys().next().expect("a block");
    assert!(first < SLOTS_PER_EPOCH, "the first block within epoch 0: slot {first}");
    let missing: Vec<(u64, usize)> =
        (first..=last).map(|s| (s, by_slot.get(&s).map_or(0, BTreeSet::len))).filter(|(_, n)| *n != 1).collect();
    assert!(missing.is_empty(), "every slot from {first} to {last} has one block: (slot, blocks) {missing:?}");

    // Each epoch's seats with a positive count in some block's VOTES: the
    // (vote slot, member) pairs, one committee a slot on this roster.
    let mut seats: BTreeMap<u64, BTreeSet<(u64, usize)>> = BTreeMap::new();
    for b in &blocks {
        for s in b.body.sections.iter().filter(|s| s.id == SECTION_VOTES) {
            for item in &s.items {
                let v = VoteItem::decode(item).expect("a VOTES item");
                for (m, c) in v.counts.iter().enumerate().filter(|(_, c)| **c > 0) {
                    let _ = c;
                    seats.entry(v.vote.target.epoch).or_default().insert((v.vote.slot, m));
                }
            }
        }
    }
    for epoch in 1..=2 {
        let n = seats.get(&epoch).map_or(0, BTreeSet::len);
        assert_eq!(n, NODES, "epoch {epoch}: every key's vote in a VOTES item: {:?}", seats.get(&epoch));
    }
}

/// CUT-LOG check 12, (d): with the chain's NETWORK_ID not the daily
/// network's, every block, RANDAO reveal and vote piece the four nodes'
/// duties published (signed through the key ring `run::open` builds,
/// ChainKeys over the node's keystore) verifies under the chain's ID by
/// exactly its key, and under the daily network's ID by none. The daily
/// side keeps its own: the daily signer's vote and its possession proof
/// for an account verify under the daily network only, never as the
/// chain's. A key ring opened under the daily ID (the plant) fails it.
#[test]
#[ignore = "CUT-GATE(rc.16): four nodes over real slots; run with --include-ignored"]
fn cut_gate_12_the_nodes_sign_under_the_chain_id_never_the_daily_one() {
    let daily = daily();
    assert_ne!(CHAIN, daily.network_id, "the rig's chain ID is its own");
    let tap = Arc::new(Tap::default());
    let nodes = four(clock_before_t0(), Some(tap.clone()));
    let start = Instant::now();
    loop {
        let (b, p) = (tap.blocks.lock().unwrap().len(), tap.pieces.lock().unwrap().len());
        if b >= 8 && p >= 8 {
            break;
        }
        let bound = Duration::from_secs(120 + BEFORE_T0_S);
        assert!(start.elapsed() < bound, "the duties sent {b} blocks and {p} pieces in {bound:?}");
        std::thread::sleep(Duration::from_millis(250));
    }
    let dir = nodes[0].dir.clone();
    let blocks: Vec<Block> = tap.blocks.lock().unwrap().iter().map(|b| Block::decode(b).expect("a block")).collect();
    let pieces = tap.pieces.lock().unwrap().clone();

    for b in &blocks {
        let h = &b.header;
        assert_eq!(h.network_id, CHAIN, "slot {}'s block names the chain", h.slot);
        let root = block_root(h);
        let by = signers(&chain_proposal_digest(&CHAIN, h.slot, &root), &h.signature);
        assert_eq!(by.len(), 1, "slot {}'s block verifies under the chain ID by its key", h.slot);
        assert_eq!(bls_key(by[0]).public_key().key_id(), h.proposer_key_id, "slot {}'s proposer", h.slot);
        assert!(signers(&chain_proposal_digest(&daily.network_id, h.slot, &root), &h.signature).is_empty());
        let epoch = h.slot / SLOTS_PER_EPOCH;
        assert_eq!(signers(&chain_randao_digest(&CHAIN, epoch), &h.randao_reveal), by, "slot {}'s reveal", h.slot);
        assert!(signers(&chain_randao_digest(&daily.network_id, epoch), &h.randao_reveal).is_empty());
    }
    for p in &pieces {
        let v = vote_of(&p.vote);
        assert_eq!(signers(&chain_vote_digest(&CHAIN, &v), &p.signature).len(), 1, "slot {}'s piece", p.vote.slot);
        assert!(signers(&chain_vote_digest(&daily.network_id, &v), &p.signature).is_empty());
    }

    // The daily side, on node 0's own signer folder: a vote and a
    // possession proof under the daily network's ID and domain only.
    let sk = bls_key(0);
    let pk: PublicKey = sk.public_key();
    let state = SignerState::open(node_api::DataDir::new(&dir).signer(), daily.network_id).unwrap();
    let cycle = chain_rig::N0 + 5;
    let _ = state.create_empty(&pk.key_id(), cycle - 1);
    let vote = state.sign_vote(&sk, cycle, &[3; 32], SourceClass::OwnNode).expect("the daily vote");
    assert!(pk.verify(&vote_digest(&daily.network_id, cycle, &[3; 32], SourceClass::OwnNode), &vote));
    assert!(!pk.verify(&vote_digest(&CHAIN, cycle, &[3; 32], SourceClass::OwnNode), &vote), "no chain vote");
    let account = keys::Address(wallet(0).address());
    let pop = sk.sign_pop(&daily.registry_domain, &account);
    assert!(pk.verify_pop(&pop_digest(&daily.registry_domain, &pk.key_id(), &account), &pop));
    assert!(!pk.verify_pop(&chain_pop_digest(&CHAIN, &pk.key_id(), &account), &pop), "no chain PoP");
    stop(nodes);
}

/// The daily network's grant of wallet `i` for key `sk` at `cutoff`: the
/// wallet's signature over the ValidatorGrant digest, the key's daily
/// possession proof, both under the daily network's registry domain.
fn daily_grant(i: usize, sk: &SecretKey, cutoff: u64) -> Grant {
    let rd = daily().registry_domain;
    let w = wallet(i);
    let account = keys::Address(w.address());
    let mut g = Grant {
        account,
        auth_version: 1,
        ref_block_number: cutoff,
        ref_block_hash: [7; 32],
        keys: vec![GrantKey { pubkey: sk.public_key(), share: 1, pop: sk.sign_pop(&rd, &account) }],
        wallet_signature: [0; 65],
    };
    g.wallet_signature = w.sign(&g.grant_hash(&rd));
    g
}

/// CUT-LOG check 3: the devnet's first roster built from the daily
/// network's test grants, as `validator devnet init --chain` builds it
/// (`chain_node::grant_roster` over H1's `roster_from_grants`), not the
/// authorization builder: the four nodes' wallets each grant its key, and
/// a fifth wallet's grant carries a bad wallet signature. Every good key
/// is seated, the bad grant is left out and listed as invalid, and the
/// four nodes on that genesis finalize epoch 2. The seats' weights are
/// the rule's (identity weight from rule version 1 on), so only seats are
/// asserted.
#[test]
#[ignore = "CUT-GATE(rc.16): four nodes over real slots; run with --include-ignored"]
fn cut_gate_3_the_devnet_genesis_from_daily_grants_seats_them_and_finalizes() {
    let cutoff = 24_000_000;
    let mut grants: Vec<Grant> = (0..NODES).map(|i| daily_grant(i, &bls_key(i), cutoff)).collect();
    let mut bad = daily_grant(NODES, &bls_key(NODES), cutoff);
    bad.wallet_signature[10] ^= 1;
    grants.push(bad);
    let mut leaves: Vec<TdhLeaf> = (0..=NODES)
        .map(|i| {
            let w = wallet(i).address();
            TdhLeaf { wallet: w, cid: keccak256(&w), identity_tdh: 10, wallet_tdh: 10, wallet_count: 1 }
        })
        .collect();
    leaves.sort_by_key(|l| l.wallet);
    let (schedule, _) = chain_rig::genesis_files();
    let from = grant_roster::roster(
        &CHAIN,
        &schedule,
        &grants,
        cutoff,
        &WalletList { day: N0 - 1, leaves },
        None,
        &daily().registry_domain,
        &KeysBls::new(),
    )
    .expect("the first roster from the grants");
    let seated: BTreeSet<[u8; 48]> =
        from.roster.file.accounts.iter().flat_map(|a| a.auth.keys.iter().map(|k| k.pubkey)).collect();
    let good: BTreeSet<[u8; 48]> = (0..NODES).map(|i| bls_key(i).public_key().to_bytes()).collect();
    assert_eq!(seated, good, "every good grant's key seated, and only those");
    assert_eq!(from.omitted.len(), 1, "one grant left out: {:?}", from.omitted);
    assert_eq!(from.omitted[0].0, wallet(NODES).address(), "the bad grant's wallet");
    assert!(matches!(from.omitted[0].1, Omitted::Invalid(_)), "left out as invalid: {:?}", from.omitted[0].1);

    let nodes = four_from(clock_before_t0(), None, &(schedule, from.roster.bytes));
    let took = finalize(&nodes, 2, Duration::from_secs(8 * 8 * 2 + 60 + BEFORE_T0_S));
    eprintln!("the four finalized epoch 2 on the grants' roster after {took:?}");
    stop(nodes);
}
