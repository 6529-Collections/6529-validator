//! The padded block message on the host (`p2p::chain::home_block`, W10,
//! the owner's option of 13 Nov 2026): a home over Tor that hides which
//! blocks are its own sends one block-sized message to two peers every
//! slot, its block in its turn and a dummy otherwise; the peers import and
//! publish a block, drop a dummy at no cost, and charge a frame that is
//! neither. In-memory transport, the homes on the Arti cell model
//! (`transport::MemoryUplink::arti`).

mod common;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chain_tx::consensus::{ChainCheckpoint, ChainVote, CommitteeAggregate};
use common::*;
use p2p::chain::{
    encode_list, home_block_protocol, home_block_wire_bytes, ChainMessage, HomeBlockStats, VoteForward, VoteSchedule,
};
use p2p::transport::{MemoryUplink, ARTI_LINE, CELL};
use p2p::{
    AcceptAll, ChainBudget, ChainConfig, ChainTag, ChainTopic, Event, Host, HostHandle, Multiaddr, PeerId, Validation,
};

const TAG: ChainTag = ChainTag([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);

/// Block classes, by a block's first byte: the engines here accept 0xAA,
/// reject 0xFF and ignore 0xEE; 0xAB they accept, a slow judge late.
const ACCEPT: u8 = 0xAA;
const REJECT: u8 = 0xFF;
const IGNORE: u8 = 0xEE;
const LATE: u8 = 0xAB;

/// Rule version 1's blockMaxHomeBytes: what every padded block is padded to.
const PADDED: usize = 16_384;

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

/// A block of `len` bytes of class `class`, made distinct by `n`.
fn block(class: u8, n: u8, len: usize) -> Vec<u8> {
    let mut b = vec![n; len];
    b[0] = class;
    b
}

/// A vote piece for `slot` and `committee`, with these counts.
fn piece(slot: u64, committee: u16, counts: Vec<u8>, head: u8) -> Vec<u8> {
    let vote = ChainVote {
        slot,
        head: [head; 32],
        source: ChainCheckpoint { epoch: 1, root: [1; 32] },
        target: ChainCheckpoint { epoch: 2, root: [2; 32] },
        roster_root: [3; 32],
    };
    CommitteeAggregate { vote, committee, counts, signature: [7; 96] }.encode().unwrap()
}

/// A frame of `payload`: its 2-byte length first.
fn frame(payload: &[u8]) -> Vec<u8> {
    let mut f = (payload.len() as u16).to_be_bytes().to_vec();
    f.extend_from_slice(payload);
    f
}

/// The payload of `block` as a home sends it: its length, the block, zeros
/// to [`PADDED`].
fn padded(block: &[u8]) -> Vec<u8> {
    let mut p = (block.len() as u16).to_be_bytes().to_vec();
    p.extend_from_slice(block);
    p.resize(2 + PADDED, 0);
    p
}

/// A dummy's payload: a block length of 0 and zeros.
fn dummy() -> Vec<u8> {
    vec![0; 2 + PADDED]
}

/// Slots of `slot_ms` from `lead_ms` from now, a block due `send_ms` and the
/// vote `deadline_ms` into each; rule version 1's sizes (paddedVoteBytes
/// 466, blockMaxHomeBytes 16,384); one committee a slot.
fn schedule(slot_ms: u64, send_ms: u64, deadline_ms: u64, lead_ms: u64) -> VoteSchedule {
    VoteSchedule {
        genesis_ms: now_ms() + lead_ms,
        slot_ms,
        deadline_ms,
        padded_bytes: 466,
        msgs_per_vote_message: 24,
        messages_per_committee: 4,
        forward_bound: 32,
        committees: 1,
        block_send_ms: send_ms,
        padded_block_bytes: PADDED,
    }
}

async fn sleep_until_ms(t: u64) {
    tokio::time::sleep(Duration::from_millis(t.saturating_sub(now_ms()))).await;
}

struct Node {
    handle: HostHandle,
    id: PeerId,
    addr: Multiaddr,
    /// The chain-block messages its engine was handed.
    blocks: Arc<Mutex<Vec<ChainMessage>>>,
    /// Its own blocks sent unpadded although it pads them
    /// (`ChainConfig::turns_shown`).
    shown: Arc<AtomicU64>,
}

impl Node {
    fn dial_addr(&self) -> Multiaddr {
        self.addr.clone().with_p2p(self.id).unwrap()
    }

    async fn dial(&self, other: &Node) {
        self.handle.dial(other.dial_addr()).await.unwrap();
        connected(&self.handle, other.id, true).await;
    }

    /// When its engine was first handed `data`, and from whom.
    fn got(&self, data: &[u8]) -> Option<(u64, PeerId)> {
        self.blocks.lock().unwrap().iter().find(|m| m.data == data).map(|m| (m.received_ms, m.from))
    }

    async fn stats(&self, peer: PeerId) -> HomeBlockStats {
        self.handle.home_block_stats(peer).await.unwrap().unwrap_or_default()
    }

    /// Its turns that went out unpadded.
    fn shown(&self) -> u64 {
        self.shown.load(Ordering::Relaxed)
    }
}

/// A host carrying `chain`, on `uplink` if given, whose engine judges a
/// block by its class, accepts every list, and accepts every vote piece and
/// forwards none of it. No pings: an uplink counts only what the chain
/// sends.
fn spawn(chain: ChainConfig, uplink: Option<MemoryUplink>) -> Node {
    spawn_judging(chain, uplink, None)
}

/// [`spawn`], whose engine accepts a block of class [`LATE`] `late` after
/// it came, if given.
fn spawn_judging(chain: ChainConfig, uplink: Option<MemoryUplink>, late: Option<Duration>) -> Node {
    let (mut cfg, addr) = memory_config();
    let shown = chain.turns_shown.clone();
    cfg.chain = Some(chain);
    cfg.kademlia = false;
    cfg.ceiling = false;
    cfg.ping = p2p::pinger::Config::new(Duration::from_secs(20), Duration::from_secs(3_600), Duration::from_secs(5));
    cfg.memory_uplink = uplink;
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).expect("host");
    let id = host.local_peer_id();
    host.spawn();
    let blocks = Arc::new(Mutex::new(Vec::new()));
    let mut chain = events.take_chain().unwrap();
    let (h, b) = (handle.clone(), blocks.clone());
    tokio::spawn(async move {
        while let Some(e) = chain.recv().await {
            match e {
                Event::ChainMessage(m) => {
                    let verdict = match (m.topic, m.data[0]) {
                        (
                            ChainTopic::Tx | ChainTopic::TdhAttest | ChainTopic::EthAttest | ChainTopic::ChampionKeys,
                            _,
                        ) => Some(Validation::Accept),
                        (ChainTopic::Block, ACCEPT) => Some(Validation::Accept),
                        (ChainTopic::Block, REJECT) => Some(Validation::Reject),
                        (ChainTopic::Block, IGNORE) => Some(Validation::Ignore),
                        (ChainTopic::Block, LATE) => match late {
                            None => Some(Validation::Accept),
                            Some(after) => {
                                let (h, id) = (h.clone(), m.id.clone());
                                tokio::spawn(async move {
                                    tokio::time::sleep(after).await;
                                    let _ = h.chain_verdict(id, Validation::Accept).await;
                                });
                                None
                            }
                        },
                        (ChainTopic::Block, _) => None,
                    };
                    let id = m.id.clone();
                    if m.topic == ChainTopic::Block {
                        b.lock().unwrap().push(m);
                    }
                    if let Some(v) = verdict {
                        let _ = h.chain_verdict(id, v).await;
                    }
                }
                Event::VotePiece(p) => {
                    let _ = h.vote_verdict(p.ticket, Validation::Accept, VoteForward::Nothing).await;
                }
                _ => {}
            }
        }
    });
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    Node { handle, id, addr, blocks, shown }
}

/// A relay: a host with the chain at memory speed.
fn relay() -> Node {
    spawn(ChainConfig::new(TAG, ChainBudget::new(256 << 20)), None)
}

/// A relay whose engine accepts a [`LATE`] block 3.5 s after it came, as a
/// slow day's round trip would delay it, its verdict time long enough.
fn slow_relay() -> Node {
    let mut chain = ChainConfig::new(TAG, ChainBudget::new(256 << 20));
    chain.block_verdict_time = Duration::from_secs(10);
    spawn_judging(chain, None, Some(Duration::from_millis(3_500)))
}

/// A home's session host over Tor: Forwarding, its own votes padded, its
/// own blocks padded when it `hides` them, on `budget` and `uplink`.
fn home(hides: bool, budget: ChainBudget, uplink: &MemoryUplink) -> Node {
    let mut chain = home_chain(budget);
    chain.pad_own_votes = true;
    chain.pad_own_blocks = hides;
    spawn(chain, Some(uplink.clone()))
}

/// A home host's chain configuration on `budget`: it sends no chain-tx
/// list back to a peer that dialed it (P61 3.5; node-net's
/// `chain::config_for`).
fn home_chain(budget: ChainBudget) -> ChainConfig {
    let mut chain = ChainConfig::new(TAG, budget);
    chain.forward_to_dialers = false;
    chain
}

/// Wait until `cond` holds, asking every 20 ms.
async fn until<F: std::future::Future<Output = bool>>(what: &str, mut cond: impl FnMut() -> F) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !cond().await {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Wait until `handle`'s chain-block mesh holds `peers`.
async fn block_mesh(handle: &HostHandle, peers: &[PeerId]) {
    until("the chain-block mesh", || async {
        let mesh = handle.chain_mesh_peers(ChainTopic::Block).await.unwrap();
        peers.iter().all(|p| mesh.contains(p))
    })
    .await;
}

/// Each uplink's wire bytes every 5 ms until `until_ms`: (when, bytes of
/// each).
fn sample(uplinks: Vec<MemoryUplink>, until_ms: u64) -> tokio::task::JoinHandle<Vec<(u64, Vec<u64>)>> {
    tokio::spawn(async move {
        let mut out = Vec::new();
        while now_ms() < until_ms {
            out.push((now_ms(), uplinks.iter().map(MemoryUplink::written).collect()));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        out
    })
}

/// Which slots are a home's turns can't be told from its line: two homes
/// that hide their turns (the owner's option, on), one with a block and a
/// vote in slot 2 and one with neither, put the same bytes on their Tor
/// uplinks at the same moment in every slot: two padded copies, 34 cells
/// each, at blockSendMs and the grace into the slot, and their padded vote
/// frames at the deadline, and nothing else all slot. A producer makes a
/// block in every other slot, so each home takes a block in and reacts to
/// it in every slot: its own comes back from its peers as any block would,
/// and it forwards it to neither. Each peer sees one block-sized frame from
/// its home every slot; only a peer, reading the frame, sees which holds a
/// block. A third home, the option off, shows its turn: its block alone,
/// in slot 2 only. (Must-fail, by mutation: the option off in the first
/// home, and its slot 2 is the third's.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn which_slots_are_a_homes_turns_cant_be_told() {
    let racks: Vec<Node> = (0..6).map(|_| relay()).collect();
    let uplinks: Vec<MemoryUplink> = (0..3).map(|_| MemoryUplink::arti(125_000, ARTI_LINE)).collect();
    let turn = home(true, ChainBudget::home_onion(), &uplinks[0]);
    let quiet = home(true, ChainBudget::home_onion(), &uplinks[1]);
    let shown = home(false, ChainBudget::home_onion(), &uplinks[2]);
    let homes = [&turn, &quiet, &shown];
    for (i, h) in homes.iter().enumerate() {
        for r in &racks[2 * i..2 * i + 2] {
            h.dial(r).await;
        }
    }
    block_mesh(&shown.handle, &[racks[4].id, racks[5].id]).await;
    // The producer, a data-center node on the four racks of the two homes
    // that hide their turns.
    let producer = relay();
    for r in &racks[..4] {
        producer.dial(r).await;
    }
    for (i, h) in [&turn, &quiet].iter().enumerate() {
        for r in &racks[2 * i..2 * i + 2] {
            block_mesh(&r.handle, &[h.id, producer.id]).await;
        }
    }
    // Slots of 4 s: a block due at 0.5 s and its message at 1.5 s, the
    // vote at 2.5 s; slot 0 from 3 s on.
    let s = schedule(4_000, 500, 2_500, 3_000);
    for n in racks.iter().chain(homes).chain([&producer]) {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    // The producer's block in slots 1 and 3, at 0.5 s.
    let produced = {
        let handle = producer.handle.clone();
        tokio::spawn(async move {
            for slot in [1u64, 3] {
                sleep_until_ms(s.start_of(slot) + 500).await;
                handle.publish_chain(ChainTopic::Block, block(ACCEPT, 0x40 + slot as u8, 1_556)).await.unwrap();
            }
        })
    };
    // Readings to 3.7 s into slot 3, before slot 4's message.
    let samples = sample(uplinks.clone(), s.start_of(4) - 300);
    for h in [&turn, &shown] {
        h.handle.publish_vote_piece(piece(2, 0, vec![1; 60], 2)).await.unwrap();
    }
    // The turn: each home's block for slot 2, handed over 100 ms into it.
    // The home that hides it hears back once it went, at the message.
    sleep_until_ms(s.start_of(2) + 100).await;
    // A full block: a stray forward of it would be 34 cells.
    let mine = block(ACCEPT, 1, PADDED);
    shown.handle.publish_chain(ChainTopic::Block, block(IGNORE, 2, 1_556)).await.unwrap();
    turn.handle.publish_chain(ChainTopic::Block, mine.clone()).await.unwrap();
    assert!(now_ms() + 20 >= s.block_message_of(2), "answered when its message went");
    let samples = samples.await.unwrap();
    produced.await.unwrap();
    // The peers' counts at once, before slot 4's message goes.
    let mut seen = Vec::new();
    for (r, h) in [(&racks[0], &turn), (&racks[1], &turn), (&racks[2], &quiet), (&racks[3], &quiet)] {
        seen.push((r.stats(h.id).await, h.stats(r.id).await));
    }
    let shown_got = racks[4].stats(shown.id).await;
    // Each home's bytes on its line at `t`, and from `a` to `b`.
    let at = |t: u64, h: usize| samples.iter().take_while(|(ms, _)| *ms <= t).last().map_or(0, |(_, w)| w[h]);
    let between = |a: u64, b: u64, h: usize| at(b, h).saturating_sub(at(a, h));
    let cell = CELL as u64;
    let copies = 2 * home_block_wire_bytes(PADDED) as u64;
    assert_eq!(copies, 2 * 34 * cell);
    for slot in 0..4u64 {
        let (start, due, deadline) = (s.start_of(slot), s.block_message_of(slot), s.deadline_of(slot));
        let blocks: Vec<u64> = (0..3).map(|h| between(due - 50, due + 450, h)).collect();
        let votes: Vec<u64> = (0..3).map(|h| between(deadline - 50, deadline + 450, h)).collect();
        let whole: Vec<u64> = (0..3).map(|h| between(start, start + 3_700, h)).collect();
        eprintln!("slot {slot}: block messages {blocks:?}, vote frames {votes:?}, the slot {whole:?} bytes");
        assert!(blocks[0].abs_diff(blocks[1]) <= 2 * cell, "slot {slot}: the same bytes from both: {blocks:?}");
        // Slot 0 opens each connection's stream as well.
        assert!(blocks[0] >= copies && blocks[0] <= copies + 4 * cell, "slot {slot}: two padded copies: {blocks:?}");
        assert!(votes[0].abs_diff(votes[1]) <= 2 * cell && votes[0] >= 2 * cell, "slot {slot}: the votes: {votes:?}");
        // A home forwards no block to its two racks in any slot; a yamux
        // ping takes a cell.
        assert!(whole[0].abs_diff(whole[1]) <= 3 * cell, "slot {slot}: the whole slot alike: {whole:?}");
        // When: the first reading 60 cells past the message's window start.
        let went = |h: usize| {
            let base = at(due - 50, h);
            samples.iter().find(|(ms, w)| *ms >= due - 50 && w[h].saturating_sub(base) >= 60 * cell).map(|(ms, _)| *ms)
        };
        let (a, b) = (went(0).expect("the turn's home sent"), went(1).expect("the quiet home sent"));
        assert!(a.abs_diff(b) <= 250, "slot {slot}: {a} and {b} ms, more than 250 ms apart");
        assert!(a + 20 >= due && a <= due + 250, "slot {slot}: {} ms from the message's time", a as i64 - due as i64);
    }
    // The home that doesn't hide its turns shows slot 2: its block, alone,
    // as soon as it was handed over.
    let shown_early = |slot: u64| between(s.start_of(slot), s.block_message_of(slot) - 100, 2);
    assert!(shown_early(1) < 2 * cell && shown_early(3) < 2 * cell, "nothing in the slots that aren't its turn");
    assert!(shown_early(2) >= 4 * cell, "its block in its turn: {} bytes", shown_early(2));
    // The peers: one block-sized frame from each home that hides, every
    // slot, a block in one; none from the home that doesn't.
    let frame = (2 + 2 + PADDED) as u64;
    for ((got, sent), blocks) in seen.into_iter().zip([1, 1, 0, 0]) {
        // A rack may have had the block from the producer first: then the
        // home's frame held a copy.
        let took = got.blocks + got.duplicates;
        assert_eq!((got.received, got.dummies, took, got.rejected), (4, 4 - blocks, blocks, 0), "{got:?}");
        assert_eq!((sent.sent, sent.sent_bytes, sent.late, sent.unsent), (4, 4 * frame, 0, 0), "{sent:?}");
    }
    assert_eq!(shown_got.received, 0);
    assert_eq!((turn.shown(), quiet.shown()), (0, 0), "every turn went out padded");
    assert!(racks[..2].iter().any(|r| r.got(&mine).map(|(_, from)| from) == Some(turn.id)), "the block, from the home");
    assert!(racks[..2].iter().all(|r| r.got(&mine).is_some()), "at both its racks");
    assert_eq!(
        turn.got(&mine).map(|(_, from)| racks[..2].iter().any(|r| r.id == from)),
        Some(true),
        "back from a peer"
    );
    for slot in [1u64, 3] {
        let theirs = block(ACCEPT, 0x40 + slot as u8, 1_556);
        assert!(turn.got(&theirs).is_some() && quiet.got(&theirs).is_some(), "slot {slot}: the producer's block in");
    }
    eprintln!(
        "a home that hides its turns: 2 copies of {} bytes on the wire a slot, {:.1} MB a day",
        home_block_wire_bytes(PADDED),
        (2_880 * copies) as f64 / 1e6
    );
}

/// The padded block makes the vote: from a home on a Tor uplink of 20,000
/// B/s (its onion host's whole chain budget), its own padded vote held for
/// the same slot, a full block reaches both peers, and the peer the two
/// share in their mesh, well before the 17 s vote deadline: under 5 s from
/// the slot's start. The first peer has it from the home and passes it on
/// as any block; the second has it from the home or, its copy still on the
/// home's line, from the mesh peer first, and then the home's frame is a
/// copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_padded_block_reaches_both_peers_and_their_mesh_in_under_5_s() {
    let relays: Vec<Node> = (0..2).map(|_| relay()).collect();
    let mesh = relay();
    let h = home(true, ChainBudget::home_onion(), &MemoryUplink::arti(20_000, ARTI_LINE));
    for r in &relays {
        mesh.dial(r).await;
        h.dial(r).await;
    }
    for r in &relays {
        block_mesh(&r.handle, &[mesh.id]).await;
    }
    let s = schedule(30_000, 500, 17_000, 1_000);
    for n in relays.iter().chain([&mesh, &h]) {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    h.handle.publish_vote_piece(piece(0, 0, vec![1; 60], 2)).await.unwrap();
    sleep_until_ms(s.start_of(0) + 100).await;
    let b = block(ACCEPT, 7, PADDED);
    h.handle.publish_chain(ChainTopic::Block, b.clone()).await.unwrap();
    until("the block at both peers and their mesh peer", || async {
        relays.iter().chain([&mesh]).all(|n| n.got(&b).is_some())
    })
    .await;
    for (i, n) in relays.iter().chain([&mesh]).enumerate() {
        let (at, _) = n.got(&b).unwrap();
        let ms = at.saturating_sub(s.start_of(0));
        eprintln!("node {i}: the block {ms} ms into its slot");
        assert!(ms < 5_000, "node {i}: {ms} ms into the slot");
    }
    let from = |n: &Node| n.got(&b).map(|(_, from)| from);
    assert!(relays.iter().any(|r| from(r) == Some(h.id)), "a peer has it from the home");
    assert!(relays.iter().any(|r| from(&mesh) == Some(r.id)), "the mesh peer from a peer");
    until("both frames read", || async {
        let mut all = true;
        for r in &relays {
            all &= r.stats(h.id).await.received == 1;
        }
        all
    })
    .await;
    for r in &relays {
        let got = r.stats(h.id).await;
        assert_eq!(got.blocks + got.duplicates, 1, "a block, or a copy of one it had: {got:?}");
    }
}

/// On a 1 Mbit/s Tor uplink behind a full load of the home's own lists, a
/// load that keeps its whole chain budget (here the uplink's own rate, more
/// than a home's ever is) busy, the padded block still reaches both peers
/// well before the vote deadline: under 17 s from the slot's start. The
/// block's frames take no turn behind the lists in the budget; only the
/// bytes already on the line go first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_padded_block_makes_the_vote_on_1_mbit_behind_a_full_load_of_lists() {
    let relays: Vec<Node> = (0..2).map(|_| relay()).collect();
    let h = home(true, ChainBudget::new(125_000), &MemoryUplink::arti(125_000, ARTI_LINE));
    for r in &relays {
        h.dial(r).await;
    }
    block_mesh(&h.handle, &[relays[0].id, relays[1].id]).await;
    let s = schedule(30_000, 500, 17_000, 4_000);
    for n in relays.iter().chain([&h]) {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    // Full lists, 64 items of 256 bytes, every 40 ms from now until the
    // block is in: more than the budget sends, so it never idles.
    let load = {
        let handle = h.handle.clone();
        tokio::spawn(async move {
            for n in 0u32.. {
                let item = |i: u32| {
                    let mut item = [n.to_be_bytes(), i.to_be_bytes()].concat();
                    item.resize(256, 0x40);
                    item
                };
                let items: Vec<Vec<u8>> = (0..64).map(item).collect();
                let _ = handle.publish_chain(ChainTopic::Tx, encode_list(&items)).await;
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        })
    };
    h.handle.publish_vote_piece(piece(0, 0, vec![1; 60], 2)).await.unwrap();
    sleep_until_ms(s.start_of(0) + 100).await;
    let b = block(ACCEPT, 9, PADDED);
    h.handle.publish_chain(ChainTopic::Block, b.clone()).await.unwrap();
    until("the block at both peers", || async { relays.iter().all(|n| n.got(&b).is_some()) }).await;
    load.abort();
    for (i, r) in relays.iter().enumerate() {
        let (at, from) = r.got(&b).unwrap();
        let ms = at.saturating_sub(s.start_of(0));
        eprintln!("peer {i}: the block {ms} ms into its slot, behind a full load of lists");
        assert_eq!(from, h.id);
        assert!(ms < 17_000, "peer {i}: {ms} ms into the slot");
    }
}

/// A peer that takes the padded block message (a relay) imports a block in
/// it and publishes it on chain-block, as any block; drops a dummy, and a
/// copy of a block it holds, at no cost; charges a frame that is neither a
/// block nor a dummy, and a block its engine rejects, as rejected chain
/// messages; and past 3 frames from a peer in a slot drops the rest unread,
/// counted against the peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_imports_a_padded_block_drops_a_dummy_and_charges_the_rest() {
    let (r, mesh) = (relay(), relay());
    mesh.dial(&r).await;
    block_mesh(&r.handle, &[mesh.id]).await;
    // Slots of 2 s from now.
    let s = schedule(2_000, 500, 1_700, 0);
    for n in [&r, &mesh] {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    let good = block(ACCEPT, 1, 1_556);
    let bad = block(REJECT, 2, 900);
    let mut junk = padded(&block(ACCEPT, 3, 100));
    *junk.last_mut().unwrap() = 1;
    let ms = Duration::from_millis;
    let script = vec![
        // Slot 0: three frames.
        (ms(200), frame(&dummy())),
        (ms(100), frame(&padded(&good))),
        (ms(100), frame(&padded(&good))),
        // Slot 1: four, the fourth past the three.
        (ms(2_000), frame(&junk)),
        (ms(100), frame(&padded(&bad))),
        (ms(100), frame(&dummy())),
        (ms(100), frame(&dummy())),
    ];
    let protocol = home_block_protocol(&TAG);
    let (sender, _) = raw_gossip_listener(r.dial_addr(), r.id, protocol.as_ref(), script, true);
    until("seven frames", || async { r.stats(sender).await.received == 7 }).await;
    let charged = || async { r.handle.chain_stats(sender).await.unwrap().unwrap_or_default() };
    until("the bad block judged", || async { charged().await.rejected == 2 }).await;
    let st = r.stats(sender).await;
    assert_eq!(
        (st.dummies, st.blocks, st.duplicates, st.rejected, st.limited, st.dropped),
        (2, 2, 1, 1, 1, 0),
        "the junk frame is charged here, the bad block by the engine: {st:?}"
    );
    assert_eq!(r.got(&good).map(|(_, from)| from), Some(sender), "the block went to the engine, from its sender");
    until("the block at the mesh peer", || async { mesh.got(&good).is_some() }).await;
    assert_eq!(mesh.got(&good).map(|(_, from)| from), Some(r.id), "published on as any block");
    assert!(mesh.got(&bad).is_none(), "a rejected block goes nowhere");
    let c = charged().await;
    assert_eq!((c.accepted, c.rejected, c.rate_limited), (1, 2, 1), "{c:?}");
}

/// A block handed over after its slot's message went still goes, at once,
/// padded, in a frame of its own to the same peers: the block isn't lost,
/// and the host counts that this slot showed a turn. The grace there is
/// half the way from blockSendMs to the deadline: the message at 1.25 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_own_block_goes_in_a_frame_of_its_own() {
    let relays: Vec<Node> = (0..2).map(|_| relay()).collect();
    let h = home(true, ChainBudget::home_onion(), &MemoryUplink::arti(125_000, ARTI_LINE));
    for r in &relays {
        h.dial(r).await;
    }
    let s = schedule(4_000, 500, 2_000, 1_000);
    for n in relays.iter().chain([&h]) {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    // 1.6 s in: the slot's message went at 1.25 s.
    assert_eq!(s.block_message_of(0), s.start_of(0) + 1_250);
    sleep_until_ms(s.start_of(0) + 1_600).await;
    let b = block(ACCEPT, 4, 2_000);
    h.handle.publish_chain(ChainTopic::Block, b.clone()).await.unwrap();
    until("the late block at both peers", || async { relays.iter().all(|n| n.got(&b).is_some()) }).await;
    for r in &relays {
        let sent = h.stats(r.id).await;
        assert_eq!(sent.late, 1, "{sent:?}");
        assert!(sent.sent >= 2, "the slot's dummy and the late block: {sent:?}");
        let (at, _) = r.got(&b).unwrap();
        assert!(at < s.start_of(0) + 2_500, "it went at once, not at the next slot's message");
    }
    assert_eq!(h.shown(), 1, "the late block's turn showed, and is counted");
}

/// A block larger than the schedule's padded size can't go padded: it is
/// gossiped as any own block, and the slots' messages go on as dummies.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_over_the_padded_size_is_gossiped_as_it_is() {
    let relays: Vec<Node> = (0..2).map(|_| relay()).collect();
    let h = home(true, ChainBudget::home_onion(), &MemoryUplink::arti(125_000, ARTI_LINE));
    for r in &relays {
        h.dial(r).await;
    }
    block_mesh(&h.handle, &[relays[0].id, relays[1].id]).await;
    let s = VoteSchedule { padded_block_bytes: 1_000, ..schedule(3_000, 500, 2_000, 1_000) };
    for n in relays.iter().chain([&h]) {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    sleep_until_ms(s.start_of(0) + 100).await;
    let b = block(ACCEPT, 5, 1_556);
    h.handle.publish_chain(ChainTopic::Block, b.clone()).await.unwrap();
    until("the block at both peers", || async { relays.iter().all(|n| n.got(&b).is_some()) }).await;
    sleep_until_ms(s.start_of(1)).await;
    for r in &relays {
        let got = r.stats(h.id).await;
        assert_eq!((got.dummies, got.blocks), (1, 0), "slot 0's message, a dummy of the schedule's size: {got:?}");
        let sent = h.stats(r.id).await;
        assert_eq!(sent.sent_bytes, (2 + 2 + 1_000) as u64, "{sent:?}");
    }
    assert_eq!(h.shown(), 1, "the block that went as it was showed its turn");
}

/// The node's own block is answered for once it went: `publish_chain` on a
/// home that hides its turns returns when the slot's message took the
/// block to a peer, and with an error when it went nowhere (no peer at
/// all), so node-net's bridge knows of an own block the network never got.
/// The same block handed over again is a duplicate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_own_block_is_answered_for_when_it_went_or_went_nowhere() {
    let r = relay();
    let h = home(true, ChainBudget::home_onion(), &MemoryUplink::arti(125_000, ARTI_LINE));
    let alone = home(true, ChainBudget::home_onion(), &MemoryUplink::arti(125_000, ARTI_LINE));
    h.dial(&r).await;
    let s = schedule(3_000, 500, 2_000, 1_000);
    for n in [&r, &h, &alone] {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    sleep_until_ms(s.start_of(0) + 100).await;
    let b = block(ACCEPT, 6, 1_556);
    h.handle.publish_chain(ChainTopic::Block, b.clone()).await.unwrap();
    assert!(now_ms() + 20 >= s.block_message_of(0), "answered at its message, not when held");
    let again = h.handle.publish_chain(ChainTopic::Block, b.clone()).await;
    assert!(again.as_ref().is_err_and(|e| e.is_duplicate_publish()), "{again:?}");
    let lost = alone.handle.publish_chain(ChainTopic::Block, block(ACCEPT, 7, 1_556)).await;
    assert!(lost.is_err(), "no peer: it went nowhere, and the caller hears: {lost:?}");
    assert_eq!((h.shown(), alone.shown()), (0, 0), "a block that went nowhere showed no turn");
    until("the block at the peer", || async { r.got(&b).is_some() }).await;
}

/// A host that doesn't pad its own blocks, though the holder turned the
/// setting on (Tor not the way out, or a Bootstrap), counts each own block
/// it gossips as a turn shown (`ChainConfig::count_turns`), so the page
/// claims nothing for that time; with the setting off it counts none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_own_block_sent_as_it_is_while_the_setting_is_on_counts() {
    let r = relay();
    let mut chain = home_chain(ChainBudget::home_onion());
    chain.count_turns = true;
    let on = spawn(chain, None);
    let off = spawn(home_chain(ChainBudget::home_onion()), None);
    for n in [&on, &off] {
        n.dial(&r).await;
        block_mesh(&n.handle, &[r.id]).await;
    }
    let (a, b) = (block(ACCEPT, 4, 1_556), block(ACCEPT, 5, 1_556));
    on.handle.publish_chain(ChainTopic::Block, a.clone()).await.unwrap();
    off.handle.publish_chain(ChainTopic::Block, b.clone()).await.unwrap();
    until("both blocks at the relay", || async { r.got(&a).is_some() && r.got(&b).is_some() }).await;
    assert_eq!((on.shown(), off.shown()), (1, 0));
}

/// On a slow day its own block comes back to the home late, past the 3 s
/// an IDONTWANT keeps a peer from a forward. The home still forwards it to
/// neither of its two peers: they get its frames alone. (Must-fail, by
/// mutation: no quiet peers, and the home forwards its block, 34 cells, to
/// the peer whose copy it didn't take.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_echo_of_its_own_block_goes_back_to_neither_peer() {
    let relays: Vec<Node> = (0..2).map(|_| slow_relay()).collect();
    let uplink = MemoryUplink::arti(125_000, ARTI_LINE);
    let h = home(true, ChainBudget::home_onion(), &uplink);
    for r in &relays {
        h.dial(r).await;
    }
    for r in &relays {
        block_mesh(&r.handle, &[h.id]).await;
    }
    block_mesh(&h.handle, &[relays[0].id, relays[1].id]).await;
    let s = schedule(30_000, 500, 17_000, 1_000);
    for n in relays.iter().chain([&h]) {
        n.handle.set_vote_schedule(s).await.unwrap();
    }
    sleep_until_ms(s.start_of(0) + 100).await;
    let b = block(LATE, 8, PADDED);
    h.handle.publish_chain(ChainTopic::Block, b.clone()).await.unwrap();
    // The frames on the line, then what the home sends after them.
    sleep_until_ms(s.block_message_of(0) + 1_000).await;
    let before = uplink.written();
    until("its block back", || async { h.got(&b).is_some() }).await;
    let (back, from) = h.got(&b).unwrap();
    assert!(relays.iter().any(|r| r.id == from), "back from a peer");
    assert!(back >= s.block_message_of(0) + 3_000, "{} ms after its message: not late", back - s.block_message_of(0));
    sleep_until_ms(back + 2_000).await;
    let after = uplink.written() - before;
    assert!(after < 4 * CELL as u64, "no forward of its own block to its peers: {after} bytes");
}
