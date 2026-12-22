//! Round 1s checked as they come, on every node, a seat in the attempt or
//! not. A round 1 whose commitment holds another number of points than the
//! threshold, or whose proof of knowledge fails, puts its seat out for the
//! term on every node, the one with no seat too: the first list leaves it
//! out, and the attempt makes the key without it. Each test runs whole
//! services on one topic with real messages: three validators with seats
//! and one with none, each with a service of its own, and validators whose
//! messages the test writes. A stand-in lands the draw's list records
//! from the lists and endorsements the services send ([`common::Chain`]).

mod common;

use std::collections::BTreeMap;

use chain_tx::hash::B32;
use champion_keys::dkg::{DkgParams, SeatDkg};
use champion_keys::msgkey::ServiceKeys;
use champion_keys::seats::{self, DrawInput, RosterEntry};
use champion_keys::service::{ChainClock, Committee, DrawFacts, Reading, Record, Round1s, Service};
use champion_keys::wire::{body_cap, Envelope, Kind};
use champion_keys::{Seat, Session};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

const NETWORK: B32 = [1; 32];
const CHAMPION: B32 = [2; 32];
const TERM: u64 = 1;
const ROSTER_DAY: u64 = 20_430;
const WAIT_MS: u64 = 30_000;
/// The chain's time at the start, past the floor schedule's last step: the
/// floor is 12 at 16 seats with threshold 11, and 28 at 39 seats with
/// threshold 27. It moves on with the test's clock.
const CHAIN_MS: u64 = 12_000_000;
/// The validators with seats, each run by a service of its own.
const SEATED: [B32; 3] = [[0x0a; 32], [0x0b; 32], [0x0c; 32]];
/// A validator with no seat in the committee, run by a service too.
const NO_SEAT: B32 = [0x4e; 32];
/// Validators whose messages the test writes: one that cheats, one that
/// stays silent.
const CHEAT: B32 = [0x58; 32];
const SILENT: B32 = [0x53; 32];
/// The services, in order: the three with seats, then the one with none.
const NAMES: [&str; 4] = ["seated a", "seated b", "seated c", "no seat"];

/// The chain's slot schedule: 30,000-ms slots from 0, the next step 96
/// slots on. A step reads the slot a 500th of the chain's time, so at
/// [`CHAIN_MS`] the floor is the schedule's last.
struct Slots;

impl ChainClock for Slots {
    fn next(&self, slot: u64) -> u64 {
        slot.saturating_add(96)
    }

    fn start_ms(&self, slot: u64) -> u64 {
        slot.saturating_mul(30_000)
    }
}

/// One service and what it logged.
struct Node {
    service: Service,
    rng: ChaCha20Rng,
    log: Vec<String>,
    /// The last block of list records it took: it reads on from the block
    /// after it.
    lists_to: Option<(u64, B32)>,
}

/// A committee on one topic.
struct Net {
    nodes: Vec<Node>,
    facts: DrawFacts,
    holders: Vec<B32>,
    seats: u16,
    now_ms: u64,
    rng: ChaCha20Rng,
    /// The keys of the validators the test writes messages for.
    written: BTreeMap<B32, ServiceKeys>,
    /// The draw's list records ([`common::Chain`]).
    chain: common::Chain,
}

impl Net {
    /// The services of [`SEATED`] and [`NO_SEAT`], and the records of the
    /// validators `written`, on a draw where each of `written` holds
    /// exactly one seat and the validators with services hold the rest.
    fn new(seats: u16, threshold: u16, written: &[B32], seed: u64) -> Net {
        let one_seat = 3_000 / u128::from(seats);
        let mut entries: Vec<RosterEntry> = SEATED.iter().map(|k| RosterEntry { key_id: *k, weight: 1_000 }).collect();
        entries.extend(written.iter().map(|k| RosterEntry { key_id: *k, weight: one_seat }));
        entries.sort_by_key(|e| e.key_id);
        let (mix, holders) = (0..=255u8)
            .find_map(|m| {
                let input = DrawInput {
                    network_id: NETWORK,
                    champion_id: CHAMPION,
                    term: TERM,
                    roster_day: ROSTER_DAY,
                    mix: [m; 32],
                };
                let holders = seats::seat_keys(&entries, &seats::draw(&input, &entries, seats).unwrap()).unwrap();
                let once = written.iter().all(|k| holders.iter().filter(|h| *h == k).count() == 1);
                once.then_some(([m; 32], holders))
            })
            .expect("a mix where each written validator holds one seat");
        let facts = DrawFacts {
            roster_day: ROSTER_DAY,
            mix,
            start_ms: 0,
            start_slot: CHAIN_MS / 500,
            entries: entries.iter().map(|e| (*e, [e.key_id[0]; 48])).collect(),
        };
        let cfg = Committee {
            champion_id: CHAMPION,
            term: TERM,
            seats,
            threshold,
            epoch: 1,
            runner: SEATED[0],
            ops: Vec::new(),
            wait_ms: WAIT_MS,
            max_per_hour: 10,
        };
        let mut nodes = Vec::new();
        for (i, key) in SEATED.iter().chain([&NO_SEAT]).enumerate() {
            let mut rng = ChaCha20Rng::seed_from_u64(seed * 16 + i as u64 + 1);
            let keys = ServiceKeys::generate(&mut rng);
            let mut service = Service::new(
                cfg.clone(),
                vec![*key],
                keys,
                Box::new(|_, _, _, _| Some([5; 96])),
                Box::new(|_, _, _| true),
                Box::new(|_, _| Ok(())),
                Round1s { saved: Vec::new(), save: Box::new(|_| Ok(())) },
            )
            .unwrap();
            service.set_chain_clock(Box::new(Slots));
            service.set_roster_bls(Box::new(common::Endorsed));
            nodes.push(Node { service, rng, log: Vec::new(), lists_to: None });
        }
        let rng = ChaCha20Rng::seed_from_u64(seed * 16);
        let chain = common::Chain::new(NETWORK, &cfg, &facts, Box::new(Slots));
        let mut net = Net { nodes, facts, holders, seats, now_ms: 0, rng, written: BTreeMap::new(), chain };
        for key in written {
            let keys = ServiceKeys::generate(&mut net.rng);
            let (message_key, enc_key) = (keys.message_key().public(), keys.enc_key().public());
            let record = Record { network_id: NETWORK, key_id: *key, message_key, enc_key, sig: [5; 96] };
            net.send(&record.encode());
            net.written.insert(*key, keys);
        }
        net
    }

    /// The one seat of a validator the test writes messages for.
    fn seat_of(&self, key: &B32) -> Seat {
        Seat::try_from(self.holders.iter().position(|h| h == key).unwrap()).unwrap()
    }

    /// Hands `bytes` to every service, and to the draw's list records.
    fn send(&mut self, bytes: &[u8]) {
        self.chain.hear(bytes);
        for node in &mut self.nodes {
            node.service.on_message(bytes);
        }
    }

    /// A round 1 of the written validator `key`'s seat in attempt 0,
    /// signed with its message key.
    fn send_round1(&mut self, key: &B32, body: Vec<u8>) {
        let session = Session { network_id: NETWORK, champion_id: CHAMPION, term: TERM, attempt: 0 };
        let e =
            Envelope::new(session, Kind::Round1, self.seat_of(key), body, &self.written[key].message_key()).unwrap();
        self.send(&e.encode().unwrap());
    }

    /// A round 1 as the library's part 1 makes it for `seat`, with
    /// `points` points: its proof holds for `seat`.
    fn round1(&mut self, seat: Seat, points: u16) -> Vec<u8> {
        let params = DkgParams {
            session: Session { network_id: NETWORK, champion_id: CHAMPION, term: TERM, attempt: 0 },
            roster_day: ROSTER_DAY,
            seat_table: [0; 32],
            first_list: [0; 32],
            seats: self.seats,
            participants: (0..self.seats).collect(),
            threshold: points,
            floor: points + 1,
        };
        SeatDkg::start(params, seat, &mut self.rng).unwrap().1
    }

    /// One step of every service, each one's messages handed to the others
    /// as it publishes them; then the clock, and the chain's time with it,
    /// moves on a second. Before the steps the draw's list records land
    /// through the slot before theirs, and each service reads those after
    /// the last block it took.
    fn tick(&mut self) {
        let slot = (CHAIN_MS + self.now_ms) / 500;
        let through = slot.saturating_sub(1);
        self.chain.land(through);
        let reading = Reading {
            network_id: NETWORK,
            now_ms: self.now_ms,
            slot,
            draw: Some(self.facts.clone()),
            ..Reading::default()
        };
        for i in 0..self.nodes.len() {
            let node = &mut self.nodes[i];
            let reading = Reading { final_lists: self.chain.records_for(node.lists_to, through), ..reading.clone() };
            let out = node.service.step(&reading, &mut node.rng);
            node.lists_to = out.final_lists_to;
            node.log.extend(out.log);
            for m in &out.publish {
                self.chain.hear(m);
                for (j, other) in self.nodes.iter_mut().enumerate() {
                    if j != i {
                        other.service.on_message(m);
                    }
                }
            }
        }
        self.now_ms += 1_000;
    }

    /// The first two steps: the seat table, the records, and attempt 0's
    /// round 1s from the services' seats.
    fn start(&mut self) {
        self.tick();
        self.tick();
        self.every_node_logged("key creation attempt 0:");
    }

    /// Steps until every service holds the key, or the clock passes
    /// `until_ms`.
    fn run(&mut self, until_ms: u64) {
        while self.now_ms <= until_ms && self.nodes.iter().any(|n| n.service.group_key().is_none()) {
            self.tick();
        }
    }

    fn every_node_logged(&self, line: &str) {
        for (node, name) in self.nodes.iter().zip(NAMES) {
            assert!(node.log.iter().any(|l| l.contains(line)), "{name} never logged {line:?}: {:#?}", node.log);
        }
    }

    fn no_node_logged(&self, line: &str) {
        for (node, name) in self.nodes.iter().zip(NAMES) {
            assert!(!node.log.iter().any(|l| l.contains(line)), "{name} logged {line:?}: {:#?}", node.log);
        }
    }

    /// Every service, the one with no seat too, took the same key, made by
    /// attempt 0 under a first list of `participants` seats, and no node
    /// ended an attempt.
    fn key_made_at_attempt_0_by(&self, participants: u16) {
        self.every_node_logged(&format!("fixes {participants} participants,"));
        self.every_node_logged("key created at attempt 0:");
        self.no_node_logged("attempt 0 ends");
        let keys: Vec<Option<[u8; 32]>> = self.nodes.iter().map(|n| n.service.group_key()).collect();
        assert!(keys[0].is_some() && keys.iter().all(|k| *k == keys[0]), "{keys:?}");
    }
}

/// A seat sends a round 1 made with min_signers one below the threshold
/// and a proof that holds: within the round 1 cap, so every node files it.
/// The library's part 2 would refuse it naming nobody, and its sum of the
/// commitments would fail or leave points out, so before the check the
/// attempt ended with nobody out, again in every attempt. Now every node,
/// with a seat or without, puts the seat out for the term as the round 1
/// comes, the first list leaves it out, and attempt 0 makes the key
/// without it.
#[test]
fn a_round_1_a_point_short_puts_its_seat_out_on_every_node() {
    let mut net = Net::new(16, 11, &[CHEAT], 1);
    net.start();
    let cheat = net.seat_of(&CHEAT);
    let short = net.round1(cheat, 10);
    assert!(short.len() <= body_cap(Kind::Round1, 16, 11), "{} bytes", short.len());
    net.send_round1(&CHEAT, short);
    net.run(300_000);
    net.every_node_logged(&format!(
        "seat {cheat}'s round 1 of attempt 0 fails its check as it comes: out for the term"
    ));
    net.key_made_at_attempt_0_by(15);
}

/// A seat sends a round 1 made with min_signers one above the threshold
/// and a proof that holds, at 39 seats with threshold 27, where it is
/// within the round 1 cap (the cap test in the dkg module): every node
/// files and checks it, and every node, with a seat or without, puts the
/// seat out for the term. The first list leaves it out, and attempt 0
/// makes the key without it.
#[test]
fn a_round_1_a_point_long_within_the_cap_puts_its_seat_out_on_every_node() {
    let mut net = Net::new(39, 27, &[CHEAT], 2);
    net.start();
    let cheat = net.seat_of(&CHEAT);
    let long = net.round1(cheat, 28);
    assert!(long.len() <= body_cap(Kind::Round1, 39, 27), "{} bytes", long.len());
    net.send_round1(&CHEAT, long);
    net.run(300_000);
    net.every_node_logged(&format!(
        "seat {cheat}'s round 1 of attempt 0 fails its check as it comes: out for the term"
    ));
    net.key_made_at_attempt_0_by(38);
}

/// The same round 1, a point long, at 16 seats with threshold 11 is over
/// the round 1 cap: every node refuses it as it comes, unchecked, so the
/// seat is silent in round 1, not out for the term. Round 1 ends at its
/// wait, the first list leaves the seat out, and attempt 0 makes the key
/// without it.
#[test]
fn a_round_1_a_point_long_over_the_cap_counts_as_silence() {
    let mut net = Net::new(16, 11, &[CHEAT], 3);
    net.start();
    let cheat = net.seat_of(&CHEAT);
    let long = net.round1(cheat, 12);
    assert!(long.len() > body_cap(Kind::Round1, 16, 11), "{} bytes", long.len());
    net.send_round1(&CHEAT, long);
    net.run(300_000);
    net.no_node_logged(&format!("seat {cheat}'s round 1 of attempt 0"));
    net.key_made_at_attempt_0_by(15);
}

/// A seat sends a round 1 of the right length whose proof fails (part 1
/// made it for another seat), while another seat stays silent, so round 1
/// ends at its wait: only the check as each round 1 comes sees it. Every
/// node, the one with no seat too, puts the seat out for the term as it
/// comes; the first list leaves it and the silent seat out, and attempt 0
/// makes the key without them.
#[test]
fn a_round_1_whose_proof_fails_puts_its_seat_out_on_a_node_with_no_seat() {
    let mut net = Net::new(16, 11, &[CHEAT, SILENT], 4);
    net.start();
    let (cheat, silent) = (net.seat_of(&CHEAT), net.seat_of(&SILENT));
    let other = (0..16).find(|s| *s != cheat).unwrap();
    let wrong = net.round1(other, 11);
    net.send_round1(&CHEAT, wrong);
    net.run(300_000);
    net.every_node_logged(&format!(
        "seat {cheat}'s round 1 of attempt 0 fails its check as it comes: out for the term"
    ));
    net.no_node_logged(&format!("seat {silent}'s round 1 of attempt 0"));
    net.key_made_at_attempt_0_by(14);
}
