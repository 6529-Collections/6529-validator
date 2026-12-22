//! A node that restarts during key creation. Its seats' round 1s for an
//! attempt are written to disk and synced before any of them goes out, and
//! a node that restarts reads them back: it signs no round 1 for that
//! attempt or an earlier one, so no seat of its signs a second version and
//! none is put out. Each test runs whole services on one topic with real
//! messages, each with a folder of its own: two validators with seats, one
//! with none, and two validators whose messages the test writes, one seat
//! each. The first of those signs two versions of its round 1 in attempt
//! 0, the second in attempt 1, so each attempt ends with one out and
//! attempt 2 runs. The second validator with seats stops once it has
//! signed its round 1s for attempt 2, and a new service starts on its
//! folder. The others, in attempt 2 with no first list held, run it to
//! its first step's end, where the draw's list records end it, and all
//! meet in attempt 3, which they start. A stand-in lands those records
//! from the lists and endorsements the services send ([`common::Chain`]),
//! and the validators the test writes for send their records each wait,
//! as every holder does. Every round 1 a service sends was saved before it
//! went out.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chain_tx::hash::B32;
use champion_keys::dkg::{DkgParams, SeatDkg};
use champion_keys::msgkey::ServiceKeys;
use champion_keys::seats::{self, DrawInput, RosterEntry};
use champion_keys::service::{
    ChainClock, Committee, DrawFacts, Reading, Record, Round1s, SaveRecord, SaveRound1s, Service, RECORD,
};
use champion_keys::store::{ShareStore, ROUND1S_MAGIC};
use champion_keys::wire::{Envelope, Kind, COUNTER_LEN};
use champion_keys::{Error, Seat, Session};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

const NETWORK: B32 = [1; 32];
const CHAMPION: B32 = [2; 32];
const TERM: u64 = 1;
const SEATS: u16 = 16;
const THRESHOLD: u16 = 11;
const ROSTER_DAY: u64 = 20_430;
const WAIT_MS: u64 = 30_000;
/// How long an attempt that no first list holds for runs, from its start
/// to the next attempt's, which the draw's list records start: round 1's
/// wait, its first step's 32 turns at 16 seats, half a wait each, and the
/// 96 slots to the next start, at 500 ms a slot.
const RAN_OUT_MS: u64 = (60 + 32 * 30 + 96) * 500;
/// The time an attempt that every service runs is given to make the key:
/// round 1's wait, the first list's turns and record, the 96 slots to
/// round 2, round 2's wait, the second list's turns and record, the 96
/// slots to the results' start at C, and the results take well under it.
const KEY_MS: u64 = 400_000;
/// The chain's time at the start, past the floor schedule's last step: the
/// floor is 12. It moves on with the test's clock.
const CHAIN_MS: u64 = 12_000_000;
const PASSWORD: &[u8] = b"the machine's password file";
/// The validators with seats, each run by a service of its own.
const SEATED: [B32; 2] = [[0x0a; 32], [0x0b; 32]];
/// A validator with no seat in the committee, run by a service too.
const NO_SEAT: B32 = [0x4e; 32];
/// Validators whose messages the test writes, each holding one seat.
const CHEATS: [B32; 2] = [[0x58; 32], [0x59; 32]];
/// The services, in order.
const NAMES: [&str; 3] = ["seated a", "seated b", "no seat"];
/// The service that restarts: seated b.
const B: usize = 1;

/// One service, its folder and what it did.
struct Node {
    key: B32,
    dir: PathBuf,
    service: Service,
    rng: ChaCha20Rng,
    /// What it logged, across restarts.
    log: Vec<String>,
    /// The envelopes it published since it last started.
    sent: Vec<Envelope>,
    /// Every envelope it published, across restarts, with the counter it
    /// went out under.
    all_sent: Vec<(u32, Envelope)>,
    /// Every round 1 it saved, across restarts.
    saved: Arc<Mutex<Vec<Envelope>>>,
    /// How many times it started again.
    restarts: u64,
    /// The last block of list records it took since it last started: it
    /// reads on from the block after it.
    lists_to: Option<(u64, B32)>,
}

/// A service on the folder `dir`, as a node starts one: its keys read back
/// if they were written there, new ones the first time, and its round 1s
/// read back. Records and round 1s are written to the folder before they
/// are sent; each round 1 saved goes into `log` too. A save of round 1s of
/// attempt `stop` leaves the new file half written and fails, as a node
/// that stops during the save leaves it.
fn start_service(
    key: B32,
    dir: &Path,
    cfg: &Committee,
    rng: &mut ChaCha20Rng,
    log: Arc<Mutex<Vec<Envelope>>>,
    stop: Option<u32>,
) -> Service {
    let store = Arc::new(ShareStore::with_cost(dir, PASSWORD, 10).unwrap());
    let (keys, _) = store.open_service_keys(&NETWORK, &dir.join("records"), rng).unwrap();
    let saved = store.load_round1s(&NETWORK, &CHAMPION, TERM, SEATS, THRESHOLD).unwrap();
    let records = Arc::clone(&store);
    let save_record: SaveRecord = Box::new(move |r, service_keys| {
        records.save_service_keys(&r.network_id, service_keys, &mut rand_core::OsRng)?;
        records.save_record(&r.network_id, &r.key_id, &r.encode())?;
        Ok(())
    });
    let save: SaveRound1s = Box::new(move |round1s| {
        if stop.is_some_and(|a| round1s.iter().any(|e| e.session.attempt == a)) {
            let new = store.round1s_path(&NETWORK, &CHAMPION, TERM).with_extension("sent.new");
            let mut half = ROUND1S_MAGIC.to_vec();
            half.extend_from_slice(&u16::try_from(round1s.len()).unwrap().to_be_bytes());
            fs::write(new, half).unwrap();
            return Err(Error::Io("the node stopped during the save".into()));
        }
        store.save_round1s(round1s)?;
        log.lock().unwrap().extend_from_slice(round1s);
        Ok(())
    });
    let mut service = Service::new(
        cfg.clone(),
        vec![key],
        keys,
        Box::new(|_, _, _, _| Some([5; 96])),
        Box::new(|_, _, _| true),
        save_record,
        Round1s { saved, save },
    )
    .unwrap();
    service.set_chain_clock(Box::new(Slots));
    service.set_roster_bls(Box::new(common::Endorsed));
    service
}

/// The chain's slot schedule: 30,000-ms slots from 0, the next step 96
/// slots on. A step reads the slot a 500th of the chain's time, so at
/// [`CHAIN_MS`] the floor is 12, the schedule's last.
struct Slots;

impl ChainClock for Slots {
    fn next(&self, slot: u64) -> u64 {
        slot.saturating_add(96)
    }

    fn start_ms(&self, slot: u64) -> u64 {
        slot.saturating_mul(30_000)
    }
}

/// A committee on one topic.
struct Net {
    /// The folder of the services' folders.
    root: PathBuf,
    cfg: Committee,
    nodes: Vec<Node>,
    facts: DrawFacts,
    holders: Vec<B32>,
    now_ms: u64,
    rng: ChaCha20Rng,
    /// The keys of the validators the test writes messages for.
    written: BTreeMap<B32, ServiceKeys>,
    /// Every record sent on the topic.
    records: BTreeSet<Vec<u8>>,
    /// A node whose messages of the step that starts an attempt are lost,
    /// and the attempt; and whether that happened.
    lose: Option<(usize, u32)>,
    lost: bool,
    /// How far the chain's clock has been moved on past the test's.
    chain_skew_ms: u64,
    /// The draw's list records ([`common::Chain`]).
    chain: common::Chain,
    /// The wait index under which the validators the test writes for last
    /// sent their records ([`Net::send_records`]).
    records_sent: Option<u32>,
}

impl Net {
    /// The services of [`SEATED`] and [`NO_SEAT`], each on a new folder
    /// for the test `name`, and the records of [`CHEATS`], on a draw where
    /// each of the cheats holds one seat and each validator with a service
    /// more than seats minus threshold seats, so the round 1s of either
    /// one show other nodes the attempt it runs.
    fn new(name: &str, seed: u64) -> Net {
        Net::with_stop(name, seed, None)
    }

    /// [`Net::new`], where the first service of node `stop.0` stops during
    /// its save of round 1s for attempt `stop.1`.
    fn with_stop(name: &str, seed: u64, stop: Option<(usize, u32)>) -> Net {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("champion-keys-restart-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let one_seat = 2_000 / u128::from(SEATS);
        let mut entries: Vec<RosterEntry> = SEATED.iter().map(|k| RosterEntry { key_id: *k, weight: 1_000 }).collect();
        entries.extend(CHEATS.iter().map(|k| RosterEntry { key_id: *k, weight: one_seat }));
        entries.sort_by_key(|e| e.key_id);
        let held = |holders: &[B32], key: &B32| holders.iter().filter(|h| *h == key).count();
        let (mix, holders) = (0..=255u8)
            .find_map(|m| {
                let input = DrawInput {
                    network_id: NETWORK,
                    champion_id: CHAMPION,
                    term: TERM,
                    roster_day: ROSTER_DAY,
                    mix: [m; 32],
                };
                let holders = seats::seat_keys(&entries, &seats::draw(&input, &entries, SEATS).unwrap()).unwrap();
                let fits = CHEATS.iter().all(|k| held(&holders, k) == 1)
                    && SEATED.iter().all(|k| held(&holders, k) > usize::from(SEATS - THRESHOLD));
                fits.then_some(([m; 32], holders))
            })
            .expect("a mix where each cheat holds one seat and each service more than five");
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
            seats: SEATS,
            threshold: THRESHOLD,
            epoch: 1,
            runner: SEATED[0],
            ops: Vec::new(),
            wait_ms: WAIT_MS,
            max_per_hour: 10,
        };
        let mut nodes = Vec::new();
        for (i, (key, label)) in SEATED.iter().chain([&NO_SEAT]).zip(NAMES).enumerate() {
            let dir = root.join(label.replace(' ', "-"));
            let mut rng = ChaCha20Rng::seed_from_u64(seed * 16 + i as u64 + 1);
            let saved = Arc::new(Mutex::new(Vec::new()));
            let at = stop.and_then(|(n, attempt)| (n == i).then_some(attempt));
            let service = start_service(*key, &dir, &cfg, &mut rng, Arc::clone(&saved), at);
            let (log, sent, all_sent) = (Vec::new(), Vec::new(), Vec::new());
            nodes.push(Node { key: *key, dir, service, rng, log, sent, all_sent, saved, restarts: 0, lists_to: None });
        }
        let rng = ChaCha20Rng::seed_from_u64(seed * 16);
        let chain = common::Chain::new(NETWORK, &cfg, &facts, Box::new(Slots));
        let mut net = Net {
            root,
            cfg,
            nodes,
            facts,
            holders,
            now_ms: 0,
            rng,
            written: BTreeMap::new(),
            records: BTreeSet::new(),
            lose: None,
            lost: false,
            chain_skew_ms: 0,
            chain,
            records_sent: None,
        };
        for key in CHEATS {
            let keys = ServiceKeys::generate(&mut net.rng);
            let (message_key, enc_key) = (keys.message_key().public(), keys.enc_key().public());
            let record = Record { network_id: NETWORK, key_id: key, message_key, enc_key, sig: [5; 96] };
            net.send(&record.encode());
            net.written.insert(key, keys);
        }
        net
    }

    /// The seats of validator `key`.
    fn seats_of(&self, key: &B32) -> Vec<Seat> {
        (0..SEATS).filter(|s| self.holders[usize::from(*s)] == *key).collect()
    }

    /// Hands `bytes` to every service, and to the draw's list records.
    fn send(&mut self, bytes: &[u8]) {
        if bytes.first() == Some(&RECORD) {
            self.records.insert(bytes.to_vec());
        }
        self.chain.hear(bytes);
        for node in &mut self.nodes {
            node.service.on_message(bytes);
        }
    }

    /// A round 1 of cheat `key`'s seat in `attempt`, as the library's part
    /// 1 makes it, signed with the cheat's message key.
    fn cheat_round1(&mut self, key: &B32, attempt: u32) -> Vec<u8> {
        let seat = self.seats_of(key)[0];
        let session = Session { network_id: NETWORK, champion_id: CHAMPION, term: TERM, attempt };
        let params = DkgParams {
            session,
            roster_day: ROSTER_DAY,
            seat_table: [0; 32],
            first_list: [0; 32],
            seats: SEATS,
            participants: (0..SEATS).collect(),
            threshold: THRESHOLD,
            floor: THRESHOLD + 1,
        };
        let body = SeatDkg::start(params, seat, &mut self.rng).unwrap().1;
        Envelope::new(session, Kind::Round1, seat, body, &self.written[key].message_key()).unwrap().encode().unwrap()
    }

    /// The first cheat signs two versions of its round 1 for attempt 0;
    /// the second signs one for attempt 0 and two for attempt 1. Attempts
    /// 0 and 1 end with a cheat out, and attempt 2 runs with the seats of
    /// the services.
    fn cheat(&mut self) {
        let [first, second] = CHEATS;
        for (key, attempt) in [(first, 0), (first, 0), (second, 0), (second, 1), (second, 1)] {
            let m = self.cheat_round1(&key, attempt);
            self.send(&m);
        }
    }

    /// One step of every service, each one's messages handed to the others
    /// as it publishes them; then the clock moves on a second, the chain's
    /// with it. So the wait index moves on every 30 steps, and each node
    /// sends its messages of the running attempt again, the restarted one
    /// too, and the validators the test writes for their records. Before
    /// the steps the draw's list records land through the slot before
    /// theirs, and each node reads those after the last block it took. What
    /// the node `lose` names publishes in the step that starts its attempt
    /// is lost: the node stops before it goes out. Every round 1 a node
    /// publishes is one it saved, a lost one too.
    fn tick(&mut self) {
        assert_eq!(self.nodes.len(), NAMES.len(), "a name for each node");
        self.send_records();
        let slot = self.chain_ms() / 500;
        let through = slot.saturating_sub(1);
        self.chain.land(through);
        let reading = Reading {
            network_id: NETWORK,
            now_ms: self.now_ms,
            slot,
            draw: Some(self.facts.clone()),
            ..Reading::default()
        };
        for (i, name) in NAMES.iter().enumerate().take(self.nodes.len()) {
            let node = &mut self.nodes[i];
            let reading = Reading { final_lists: self.chain.records_for(node.lists_to, through), ..reading.clone() };
            let out = node.service.step(&reading, &mut node.rng);
            node.lists_to = out.final_lists_to;
            let lost = self.lose.is_some_and(|(n, attempt)| {
                n == i && out.log.iter().any(|l| l.starts_with(&format!("key creation attempt {attempt}:")))
            });
            node.log.extend(out.log);
            let mut published = Vec::new();
            for m in &out.publish {
                let Ok(e) = Envelope::decode(m) else { continue };
                if e.kind == Kind::Round1 {
                    let saved = node.saved.lock().unwrap().contains(&e);
                    let (attempt, seat) = (e.session.attempt, e.seat);
                    assert!(saved, "{name} sent a round 1 it hadn't saved: attempt {attempt}, seat {seat}");
                }
                let counter = u32::from_be_bytes(m[m.len() - COUNTER_LEN..].try_into().unwrap());
                published.push((counter, e));
            }
            if lost {
                self.lose = None;
                self.lost = true;
                continue;
            }
            for (counter, e) in published {
                node.all_sent.push((counter, e.clone()));
                node.sent.push(e);
            }
            for m in &out.publish {
                if m.first() == Some(&RECORD) {
                    self.records.insert(m.clone());
                }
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

    /// Each validator the test writes for sends its record again once a
    /// wait, under the wait's index, as every holder does: it is heard, so
    /// its seat stays live.
    fn send_records(&mut self) {
        let index = u32::try_from(self.chain_ms() / WAIT_MS).unwrap();
        if self.records_sent == Some(index) {
            return;
        }
        self.records_sent = Some(index);
        let records: Vec<Vec<u8>> = self
            .written
            .iter()
            .map(|(key, keys)| {
                let (message_key, enc_key) = (keys.message_key().public(), keys.enc_key().public());
                Record { network_id: NETWORK, key_id: *key, message_key, enc_key, sig: [5; 96] }.encode_with(index)
            })
            .collect();
        for m in &records {
            self.send(m);
        }
    }

    /// The chain's time now: the test's clock past [`CHAIN_MS`], and what
    /// [`Net::next_wait`] moved it on.
    fn chain_ms(&self) -> u64 {
        CHAIN_MS + self.now_ms + self.chain_skew_ms
    }

    /// Moves the chain's clock on to the start of the next wait index and
    /// steps once, so every node with an attempt running sends its messages
    /// of it again in that step. Returns that index. The slot moves on with
    /// the clock, and key creation's waits and turns with the slot.
    fn next_wait(&mut self) -> u32 {
        self.chain_skew_ms += WAIT_MS - self.chain_ms() % WAIT_MS;
        let index = u32::try_from(self.chain_ms() / WAIT_MS).unwrap();
        self.tick();
        index
    }

    /// The first two steps: the seat table, the records, and attempt 0's
    /// round 1s from the services' seats; then the cheats' round 1s.
    fn start(&mut self) {
        self.tick();
        self.tick();
        self.every_node_logged("key creation attempt 0:");
        self.cheat();
    }

    /// Steps until node `i` starts `attempt`: at most two attempts' runs
    /// ([`RAN_OUT_MS`]) and a minute's steps.
    fn until_attempt(&mut self, i: usize, attempt: u32) {
        let line = format!("key creation attempt {attempt}:");
        for _ in 0..2 * RAN_OUT_MS / 1_000 + 60 {
            self.tick();
            if self.nodes[i].log.iter().any(|l| l.starts_with(&line)) {
                return;
            }
        }
        panic!("{} never started attempt {attempt}: {:#?}", NAMES[i], self.nodes[i].log);
    }

    /// Node `i` stops, and a new service starts on its folder: its keys and
    /// round 1s read back from disk, nothing else kept, and an rng seeded
    /// for this start, so no two of its starts draw the same numbers. It
    /// gets every record again, as each holder sends its own each wait.
    fn start_again(&mut self, i: usize) {
        let mut rng = ChaCha20Rng::seed_from_u64(1_000 + 16 * self.nodes[i].restarts + i as u64);
        let log = Arc::clone(&self.nodes[i].saved);
        let service = start_service(self.nodes[i].key, &self.nodes[i].dir, &self.cfg, &mut rng, log, None);
        let node = &mut self.nodes[i];
        node.log.push("(restart)".into());
        node.restarts += 1;
        (node.service, node.rng, node.sent, node.lists_to) = (service, rng, Vec::new(), None);
        for m in &self.records {
            self.nodes[i].service.on_message(m);
        }
    }

    /// [`Net::start_again`], and node `i` gets the round 1s of `attempt` the
    /// other nodes sent: it sees that attempt run.
    fn restart(&mut self, i: usize, attempt: u32) {
        self.start_again(i);
        let round1s: Vec<Vec<u8>> = self
            .nodes
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .flat_map(|(_, n)| n.sent.iter())
            .filter(|e| e.kind == Kind::Round1 && e.session.attempt == attempt)
            .map(|e| e.encode().unwrap())
            .collect();
        assert!(!round1s.is_empty(), "attempt {attempt} ran");
        for m in &round1s {
            self.nodes[i].service.on_message(m);
        }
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

    /// Node `i` signed no round 1 for `mark` or an earlier attempt since it
    /// last started, and sent none of them again; the first attempt it
    /// started is the one after, and each of its seats sent its round 1 for
    /// that one, once or again each wait.
    fn no_round1_at_or_below(&self, i: usize, mark: u32) {
        let node = &self.nodes[i];
        let low: Vec<(u32, Seat)> = node
            .sent
            .iter()
            .filter(|e| e.kind == Kind::Round1 && e.session.attempt <= mark)
            .map(|e| (e.session.attempt, e.seat))
            .collect();
        assert!(low.is_empty(), "{} sent round 1s at or below attempt {mark}: {low:?}", NAMES[i]);
        let restarted = node.log.iter().rposition(|l| l == "(restart)").expect("a restart");
        let first = node.log[restarted..].iter().find_map(|l| started(l));
        assert_eq!(first, Some(mark + 1), "{}: {:#?}", NAMES[i], &node.log[restarted..]);
        let next: BTreeSet<Seat> = node
            .sent
            .iter()
            .filter(|e| e.kind == Kind::Round1 && e.session.attempt == mark + 1)
            .map(|e| e.seat)
            .collect();
        let seats: BTreeSet<Seat> = self.seats_of(&node.key).into_iter().collect();
        assert_eq!(next, seats, "{}'s round 1s for attempt {}", NAMES[i], mark + 1);
    }

    /// No node put a seat of node `i` out for the term or holds two
    /// versions of a message of one.
    fn none_out(&self, i: usize) {
        let theirs = self.seats_of(&self.nodes[i].key);
        for (node, name) in self.nodes.iter().zip(NAMES) {
            for line in &node.log {
                let named = named_out(line);
                assert!(named.iter().all(|s| !theirs.contains(s)), "{name} put out seats of {}: {line}", NAMES[i]);
            }
        }
    }

    /// Every service, the one with no seat too, took the same key, made by
    /// an attempt after `mark`, and node `i` holds a share for each of its
    /// seats: its seats took part.
    fn key_with(&self, i: usize, mark: u32) {
        let keys: Vec<Option<[u8; 32]>> = self.nodes.iter().map(|n| n.service.group_key()).collect();
        assert!(keys[0].is_some() && keys.iter().all(|k| *k == keys[0]), "{keys:?}");
        for (node, name) in self.nodes.iter().zip(NAMES) {
            let made = node.log.iter().rev().find_map(|l| l.strip_prefix("key created at attempt "));
            let attempt = made.and_then(|l| l.split(':').next()).and_then(|a| a.parse::<u32>().ok());
            assert!(attempt.is_some_and(|a| a > mark), "{name}: {made:?}");
        }
        let seats = self.seats_of(&self.nodes[i].key);
        assert_eq!(self.nodes[i].service.shares().len(), seats.len(), "{} holds a share of each seat", NAMES[i]);
    }

    /// Each seat of node `i` sent its round 1 for `attempt` under the
    /// counter `index` and under an earlier one, across all its restarts,
    /// and every copy is one signed message: it dealt once and sent that
    /// round 1 again a wait later.
    fn sent_again(&self, i: usize, attempt: u32, index: u32) {
        let node = &self.nodes[i];
        for seat in self.seats_of(&node.key) {
            let copies: Vec<&(u32, Envelope)> = node
                .all_sent
                .iter()
                .filter(|(_, e)| e.kind == Kind::Round1 && e.session.attempt == attempt && e.seat == seat)
                .collect();
            let counters: BTreeSet<u32> = copies.iter().map(|(c, _)| *c).collect();
            let again = counters.contains(&index) && counters.iter().any(|c| *c < index);
            assert!(again, "{} seat {seat}'s round 1 for attempt {attempt} under {counters:?}", NAMES[i]);
            assert!(copies.iter().all(|(_, e)| *e == copies[0].1), "{} seat {seat} dealt twice", NAMES[i]);
        }
    }

    /// Node `i` read back its round 1s of `attempt` from disk when it last
    /// started, and said so.
    fn read_back(&self, i: usize, attempt: u32) {
        let log = &self.nodes[i].log;
        let restarted = log.iter().rposition(|l| l == "(restart)").expect("a restart");
        let line = format!("round 1s of attempt {attempt} read back from disk");
        assert!(log[restarted..].iter().any(|l| l.starts_with(&line)), "{}: {:#?}", NAMES[i], &log[restarted..]);
    }

    /// The attempts of the round 1s on node `i`'s disk.
    fn on_disk(&self, i: usize) -> BTreeSet<u32> {
        let store = ShareStore::with_cost(&self.nodes[i].dir, PASSWORD, 10).unwrap();
        let saved = store.load_round1s(&NETWORK, &CHAMPION, TERM, SEATS, THRESHOLD).unwrap();
        saved.iter().map(|e| e.session.attempt).collect()
    }
}

/// The attempt a log line says the node starts, from "key creation attempt
/// N: ...".
fn started(line: &str) -> Option<u32> {
    let (attempt, _) = line.strip_prefix("key creation attempt ")?.split_once(':')?;
    attempt.parse().ok()
}

/// The seats a log line puts out for the term, or names as having signed
/// two versions of one message. A seat the line names only as silent is
/// not among them.
fn named_out(line: &str) -> Vec<Seat> {
    let list = |s: &str| -> Vec<Seat> {
        s.split(']').next().unwrap_or("").split(',').filter_map(|n| n.trim().parse().ok()).collect()
    };
    let first = |s: &str, end: char| -> Option<Seat> { s.split(end).next().and_then(|n| n.parse().ok()) };
    let mut named = Vec::new();
    if let Some((_, rest)) = line.split_once("out for the term [") {
        named.extend(list(rest));
    }
    if line.contains("two versions") {
        if let Some(rest) = line.strip_prefix("seats [") {
            named.extend(list(rest));
        }
        if let Some(rest) = line.strip_prefix("seat ") {
            named.extend(first(rest, ' '));
        }
    }
    if line.contains("fails its check as it comes") {
        if let Some(rest) = line.strip_prefix("seat ") {
            named.extend(first(rest, '\''));
        }
    }
    named
}

/// A node sends its round 1s for attempt 2, stops, starts again on the
/// same folder and sees attempt 2's round 1s. With nothing on disk it
/// would join attempt 2 again and sign a second round 1 for each of its
/// seats, which every node holds as two versions, and its seats would be
/// out for the term. It reads attempt 2 back instead: it signs nothing for
/// it, and waits for attempt 3. The other nodes, in attempt 2 with no
/// first list held and nothing dealt, run it to its first step's end,
/// where the draw's list records end it, and all start attempt 3 there
/// ([`RAN_OUT_MS`]). Its seats take part in the key.
#[test]
fn a_restarted_node_signs_no_second_round_1_and_takes_part_in_the_next_attempt() {
    let mut net = Net::new("second-version", 1);
    net.start();
    net.until_attempt(B, 2);
    net.restart(B, 2);
    let restarted_ms = net.now_ms;
    net.run(restarted_ms + RAN_OUT_MS + KEY_MS);
    assert!(net.nodes[B].log.iter().any(|l| l.starts_with("round 1s of attempt 2 read back from disk")));
    net.no_round1_at_or_below(B, 2);
    net.none_out(B);
    net.key_with(B, 2);
    let _ = fs::remove_dir_all(&net.root);
}

/// A node stops after it wrote its round 1s for attempt 2 and before any
/// went out, so its seats are silent in attempt 2. Started again, it signs
/// no round 1 for attempt 2 though it sees that attempt run: it goes by
/// the file, not by what went out. It waits for attempt 3, and the other
/// nodes, in attempt 2 with no first list held, start it with it where the
/// draw's list records end attempt 2, at its first step's end
/// ([`RAN_OUT_MS`]). Nothing is put out, and its seats take part in the key.
#[test]
fn a_crash_between_saving_and_sending_signs_nothing_at_or_below_the_mark() {
    let mut net = Net::new("crash", 2);
    net.start();
    net.lose = Some((B, 2));
    net.until_attempt(B, 2);
    assert!(net.lost, "seated b's round 1s for attempt 2 never went out");
    let store = ShareStore::with_cost(&net.nodes[B].dir, PASSWORD, 10).unwrap();
    let saved = store.load_round1s(&NETWORK, &CHAMPION, TERM, SEATS, THRESHOLD).unwrap();
    let seats: Vec<Seat> = saved.iter().map(|e| e.seat).collect();
    assert_eq!(seats, net.seats_of(&SEATED[B]), "the round 1s of every seat of seated b are on disk");
    assert!(saved.iter().all(|e| e.kind == Kind::Round1 && e.session.attempt == 2), "{saved:?}");
    net.restart(B, 2);
    let restarted_ms = net.now_ms;
    net.run(restarted_ms + RAN_OUT_MS + KEY_MS);
    net.no_round1_at_or_below(B, 2);
    net.none_out(B);
    net.key_with(B, 2);
    let _ = fs::remove_dir_all(&net.root);
}

/// A node sends its round 1s for attempt 2 and stops while attempt 2 runs.
/// Started again, it reads them back, and before its first step it is
/// handed its own round 1s for attempt 2 again, under the next wait's
/// counter, as the copies its first run would have sent then; the other
/// restarts hand the other nodes' round 1s of the attempt instead. The
/// other nodes get the copies too. It files none of them: with no attempt
/// running, the attempts it files start at the one after the one it read
/// back, and the attempt it starts is never below that one. It starts
/// attempt 3 and deals no second round 1 for attempt 2, none of its seats
/// is put out, it sends its round 1s for attempt 3 again a wait later as
/// the same messages, and its seats take part in the key a later attempt
/// makes.
#[test]
fn a_restarted_nodes_own_round_1s_sent_again_bring_no_second_deal() {
    let mut net = Net::new("own-copies", 3);
    net.start();
    net.until_attempt(B, 2);
    let own: Vec<(u32, Envelope)> = net.nodes[B]
        .all_sent
        .iter()
        .filter(|(_, e)| e.kind == Kind::Round1 && e.session.attempt == 2)
        .cloned()
        .collect();
    assert_eq!(own.len(), net.seats_of(&SEATED[B]).len(), "seated b sent a round 1 for attempt 2 from each seat");
    let copies: Vec<Vec<u8>> = own.iter().map(|(counter, e)| e.encode_with(counter + 1).unwrap()).collect();
    net.start_again(B);
    for copy in &copies {
        net.send(copy);
    }
    net.until_attempt(B, 3);
    let index = net.next_wait();
    net.run(net.now_ms + KEY_MS);
    net.read_back(B, 2);
    net.no_round1_at_or_below(B, 2);
    net.none_out(B);
    net.key_with(B, 2);
    net.sent_again(B, 3, index);
    let _ = fs::remove_dir_all(&net.root);
}

/// A node stops during its save of round 1s for attempt 2: the new file is
/// half written, and none of them went out. Started again, it reads back
/// attempt 1's, so it may deal for attempt 2, and it does, once: over the
/// half-written file, saved before any goes out. A wait later it sends
/// them again as the same messages. It stops again while attempt 2 runs,
/// reads attempt 2 back, and sits it out. No seat of it dealt twice, none
/// is put out, and its seats take part in the key a later attempt makes.
#[test]
fn a_node_stopped_before_its_round_1s_were_saved_deals_once() {
    let mut net = Net::with_stop("stopped-save", 4, Some((B, 2)));
    net.start();
    net.until_attempt(B, 2);
    let line = "round 1s of attempt 2 not saved, so not sent";
    assert!(net.nodes[B].log.iter().any(|l| l.starts_with(line)), "{:#?}", net.nodes[B].log);
    let new = |net: &Net| {
        let store = ShareStore::with_cost(&net.nodes[B].dir, PASSWORD, 10).unwrap();
        store.round1s_path(&NETWORK, &CHAMPION, TERM).with_extension("sent.new")
    };
    assert!(new(&net).exists(), "the stopped save left its new file");
    assert_eq!(net.on_disk(B), BTreeSet::from([1]));
    net.restart(B, 2);
    net.tick();
    net.read_back(B, 1);
    let dealt: BTreeSet<Seat> =
        net.nodes[B].sent.iter().filter(|e| e.kind == Kind::Round1 && e.session.attempt == 2).map(|e| e.seat).collect();
    let seats: BTreeSet<Seat> = net.seats_of(&SEATED[B]).into_iter().collect();
    assert_eq!(dealt, seats, "seated b dealt for attempt 2 once started again: {:#?}", net.nodes[B].log);
    assert_eq!(net.on_disk(B), BTreeSet::from([2]));
    assert!(!new(&net).exists(), "the save replaced the half-written file");
    let index = net.next_wait();
    let ended = |l: &String| l.starts_with("key creation attempt 2 ends") || l.starts_with("key created");
    assert!(!net.nodes.iter().any(|n| n.log.iter().any(ended)), "attempt 2 still runs when seated b stops again");
    net.restart(B, 2);
    // Attempt 2 may hold its first list before seated b stops again, and
    // then runs on to its second step's end: within two first steps' runs.
    net.run(net.now_ms + 2 * RAN_OUT_MS + KEY_MS);
    net.read_back(B, 2);
    net.sent_again(B, 2, index);
    net.no_round1_at_or_below(B, 2);
    net.none_out(B);
    net.key_with(B, 2);
    let _ = fs::remove_dir_all(&net.root);
}
