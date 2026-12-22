//! Signing through the service: a committee with a key, the runner
//! proposing a request, the collector, commitments, partial signatures and
//! the signature, every step made by each node's [`Service`] at times the
//! test sets. Every message a node publishes reaches every other node, as
//! the topic carries it. The key is made with the library's key creation
//! ([`SeatDkg`]) and put in each node's service, so a test starts at
//! signing.
//!
//! Sixteen seats are drawn and the threshold is 11. Seat 0's holder missed
//! the attempt that made the key, so the key's seats are 1 to 15. Seat 1,
//! the key's lowest, collects the first round, as the runner's proposal
//! names it; its holder holds no other seat, nor do the holders of seats 2
//! and 3. Seats 4 to 8 have one holder and seats 9 to 15 another. The
//! runner holds no seat.

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::super::*;
use super::{a_champion_transaction, reading_at, round_session};
use crate::checks::Installed;

const SEATS: Seat = 16;
const THRESHOLD: u16 = 11;
const WAIT_MS: u64 = 30_000;
/// The champion, and the grant under which the chain installed the
/// committee's key for it.
const CHAMPION: B32 = [2; 32];
const GRANT: B32 = [21; 32];

/// The validator keys: seat 0's holder, outside the key; the holders of
/// seat 1, of seat 2, of seat 3, of seats 4 to 8 and of seats 9 to 15; and
/// the runner.
const OUTSIDER: B32 = [10; 32];
const FIRST: B32 = [11; 32];
const SECOND: B32 = [12; 32];
const THIRD: B32 = [16; 32];
const LOW: B32 = [13; 32];
const HIGH: B32 = [14; 32];
const RUNNER: B32 = [15; 32];
/// The nodes, the runner first, each stepped in this order. Seat 0's
/// holder runs no service here: the test sends its messages.
const NODES: [B32; 6] = [RUNNER, FIRST, SECOND, THIRD, LOW, HIGH];

/// The holder of `seat`.
fn holder(seat: Seat) -> B32 {
    match seat {
        0 => OUTSIDER,
        1 => FIRST,
        2 => SECOND,
        3 => THIRD,
        4..=8 => LOW,
        _ => HIGH,
    }
}

fn committee() -> Committee {
    Committee {
        champion_id: CHAMPION,
        term: 1,
        seats: SEATS,
        threshold: THRESHOLD,
        epoch: 1,
        runner: RUNNER,
        ops: vec![chain_tx::ops::code::PROFILE_REPLACE],
        wait_ms: WAIT_MS,
        max_per_hour: 100,
    }
}

/// The committee's key `key` as the chain installs it for the champion:
/// under [`GRANT`], which lists PROFILE_REPLACE and has 1,000 of its fee
/// budget left, the champion neither frozen nor paused.
fn installed(key: [u8; 32]) -> ChampionKey {
    let ops = vec![chain_tx::ops::code::PROFILE_REPLACE];
    ChampionKey::Installed(Installed { key, grant_id: GRANT, ops, fee_left: 1_000, frozen: false, paused: false })
}

/// The key, made by seats 1 to 15 with the library's key creation, every
/// piece sealed to one holder key: each seat's share, and the group key.
fn key_shares(rng: &mut ChaCha20Rng) -> (Vec<KeyShare>, [u8; 32]) {
    let params = DkgParams {
        session: round_session(0),
        roster_day: 1,
        seat_table: [4; 32],
        first_list: [0; 32],
        seats: SEATS,
        participants: (1..SEATS).collect(),
        threshold: THRESHOLD,
        floor: 12,
    };
    let mut dkgs = Vec::new();
    let mut round1s = BTreeMap::new();
    for s in 1..SEATS {
        let (dkg, body) = SeatDkg::start(params.clone(), s, rng).unwrap();
        round1s.insert(s, body);
        dkgs.push(dkg);
    }
    let enc = EncKey::generate(rng);
    let holder_keys: BTreeMap<Seat, [u8; 32]> = (1..SEATS).map(|s| (s, enc.public())).collect();
    let mut round2s = BTreeMap::new();
    for dkg in &mut dkgs {
        round2s.insert(dkg.seat(), dkg.deal(&round1s, &holder_keys, rng).unwrap());
    }
    let mut shares = Vec::new();
    for dkg in &dkgs {
        match dkg.finish(&round2s, &enc, &BTreeMap::new()).unwrap() {
            Finish::Done(created) => shares.push(created.share),
            Finish::Complain(dealers) => panic!("seat {} complains of {dealers:?}", dkg.seat()),
        }
    }
    let group_key = shares[0].group_key();
    (shares, group_key)
}

/// One node: its validator key, its service, and what the service
/// published, logged and handed on as signed.
struct Node {
    id: B32,
    service: Service,
    sent: Vec<Envelope>,
    proposed: Vec<Proposal>,
    logs: Vec<String>,
    signed: Vec<(String, [u8; 64])>,
}

impl Node {
    fn logged(&self, line: &str) -> bool {
        self.logs.iter().any(|l| l.contains(line))
    }

    /// The collector each proposal this node published names, in order.
    fn collectors(&self) -> Vec<Seat> {
        self.proposed.iter().map(|p| p.collector).collect()
    }

    /// The seats of the package this node published in `round`.
    fn package_seats(&self, round: u32) -> Option<Vec<Seat>> {
        let e = self.sent.iter().find(|e| e.kind == Kind::Package && e.session.attempt == round)?;
        sign::package_seats(&e.body, 0..SEATS).ok()
    }
}

/// The committee's nodes and the topic between them.
struct Net {
    nodes: Vec<Node>,
    rng: ChaCha20Rng,
    /// Seat 0's holder's keys: its record is checked, and it holds no
    /// share.
    outsider: ServiceKeys,
    group_key: [u8; 32],
    /// Nodes none of whose messages reach the others.
    quiet: BTreeSet<B32>,
    /// Nodes whose signatures reach the others spoiled: one byte changed,
    /// and the message signed again with the node's message key.
    spoils: BTreeSet<B32>,
    /// Nodes whose signatures reach the others one byte short, the message
    /// signed again with the node's message key.
    shortens: BTreeSet<B32>,
    /// Messages of a kind from a node that never reach the others.
    drops: Vec<(B32, Kind)>,
    /// Messages of a kind from a node that reach the runner alone.
    runner_only: Vec<(B32, Kind)>,
    /// Nodes that never receive the runner's proposal of a round.
    misses: Vec<(B32, u32)>,
    /// Seats whose partial signatures never reach the others in rounds of
    /// one parity: 0 for the even rounds, 1 for the odd.
    turns: Vec<(Seat, u32)>,
    /// The champion's key every node reads from the chain: by default the
    /// key the committee made, installed ([`installed`]).
    champion_key: ChampionKey,
    /// The finalized block every node reads the champion's key at.
    champion_block: (u64, B32),
}

impl Net {
    /// The committee with its key, each node holding every holder's
    /// checked record, the randomness seeded with `seed`.
    fn new(seed: u64) -> Net {
        Net::with_holders(seed, holder)
    }

    /// [`Net::new`], with `holders` giving each seat's holder.
    fn with_holders(seed: u64, holders: fn(Seat) -> B32) -> Net {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let (mut shares, group_key) = key_shares(&mut rng);
        let keys: Vec<ServiceKeys> = NODES.iter().map(|_| ServiceKeys::generate(&mut rng)).collect();
        let outsider = ServiceKeys::generate(&mut rng);
        let record = |key_id: B32, keys: &ServiceKeys| Record {
            network_id: [1; 32],
            key_id,
            message_key: keys.message_key().public(),
            enc_key: keys.enc_key().public(),
            sig: [5; 96],
        };
        let mut records: Vec<Record> = NODES.iter().zip(&keys).map(|(id, k)| record(*id, k)).collect();
        records.push(record(OUTSIDER, &outsider));
        let mut nodes = Vec::new();
        for (id, k) in NODES.into_iter().zip(keys) {
            let mut service = Service::new(
                committee(),
                vec![id],
                k,
                Box::new(|_, _, _, _| Some([5; 96])),
                Box::new(|_, _, _| true),
                Box::new(|_, _| Ok(())),
                Round1s { saved: Vec::new(), save: Box::new(|_| Ok(())) },
            )
            .unwrap();
            service.network_id = Some([1; 32]);
            service.table = Some(Table {
                input: DrawInput { network_id: [1; 32], champion_id: [2; 32], term: 1, roster_day: 1, mix: [3; 32] },
                holders: (0..SEATS).map(holders).collect(),
                hash: [4; 32],
                bls: records.iter().map(|r| (r.key_id, [1u8; 48])).collect(),
                fixed: 0,
                start_ms: 0,
                start_slot: 0,
            });
            for r in &records {
                service.records.insert(r.key_id, r.clone());
            }
            let (mine, rest): (Vec<KeyShare>, Vec<KeyShare>) =
                std::mem::take(&mut shares).into_iter().partition(|s| holders(s.seat()) == id);
            shares = rest;
            let participants = (1..SEATS).collect();
            service.key = Some(Key { shares: mine, group_key, participants, threshold: THRESHOLD });
            let (sent, proposed, logs, signed) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
            nodes.push(Node { id, service, sent, proposed, logs, signed });
        }
        let (quiet, spoils, shortens) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
        let (drops, runner_only, misses, turns) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let (champion_key, champion_block) = (installed(group_key), (5, [5; 32]));
        Net {
            nodes,
            rng,
            outsider,
            group_key,
            quiet,
            spoils,
            shortens,
            drops,
            runner_only,
            misses,
            turns,
            champion_key,
            champion_block,
        }
    }

    fn node(&self, id: B32) -> &Node {
        self.nodes.iter().find(|n| n.id == id).expect("a node of the committee")
    }

    fn node_mut(&mut self, id: B32) -> &mut Node {
        self.nodes.iter_mut().find(|n| n.id == id).expect("a node of the committee")
    }

    /// The request the tests sign: the champion's PROFILE_REPLACE from the
    /// key the chain installed, under its grant; while none is installed,
    /// from the committee's key under [`GRANT`].
    fn tx(&self) -> Vec<u8> {
        let (key, grant) = self.champion_key.installed().map_or((self.group_key, GRANT), |i| (i.key, i.grant_id));
        a_champion_transaction(CHAMPION, &key, grant)
    }

    /// The txId of [`Net::tx`].
    fn tx_id(&self) -> B32 {
        SignedTx::decode(&self.tx()).unwrap().tx_id().unwrap()
    }

    /// [`Net::tx`], handed to the runner as request `name`.
    fn request(&mut self, name: &str) {
        let tx = self.tx();
        self.node_mut(RUNNER).service.request(name.into(), tx);
    }

    /// Every node steps at `now_ms`, the runner first; then each message a
    /// node published reaches every other node, as [`Net::on_the_way`]
    /// lets it.
    fn step(&mut self, now_ms: u64) {
        let (champion_key, champion_block) = (self.champion_key.clone(), self.champion_block);
        let reading = Reading { champion_key, champion_block, ..reading_at(now_ms) };
        let mut published = Vec::new();
        for node in &mut self.nodes {
            let out = node.service.step(&reading, &mut self.rng);
            node.logs.extend(out.log);
            node.signed.extend(out.signed);
            for m in out.publish {
                node.sent.extend(Envelope::decode(&m).ok());
                node.proposed.extend(Proposal::decode(&m).ok());
                published.push((node.id, m));
            }
        }
        for (from, m) in published {
            let Some(m) = self.on_the_way(from, m) else { continue };
            let round = Proposal::decode(&m).ok().map(|p| p.session.attempt);
            let kind = Envelope::decode(&m).ok().map(|e| e.kind);
            let runner_only = kind.is_some_and(|k| self.runner_only.contains(&(from, k)));
            for node in self.nodes.iter_mut().filter(|n| n.id != from) {
                if round.is_some_and(|r| self.misses.contains(&(node.id, r))) || (runner_only && node.id != RUNNER) {
                    continue;
                }
                node.service.on_message(&m);
            }
        }
    }

    /// What of a message `from` published reaches the others: nothing from
    /// a quiet node, nothing of a kind it drops, and a spoiled or short
    /// signature from one that spoils or shortens them.
    fn on_the_way(&self, from: B32, m: Vec<u8>) -> Option<Vec<u8>> {
        if self.quiet.contains(&from) {
            return None;
        }
        let Ok(e) = Envelope::decode(&m) else { return Some(m) };
        if self.drops.contains(&(from, e.kind)) {
            return None;
        }
        if e.kind == Kind::Share && self.turns.contains(&(e.seat, e.session.attempt % 2)) {
            return None;
        }
        let changed = self.spoils.contains(&from) || self.shortens.contains(&from);
        if e.kind != Kind::Signature || !changed {
            return Some(m);
        }
        let mut body = e.body;
        if self.spoils.contains(&from) {
            body[0] ^= 1;
        } else {
            body.pop();
        }
        let key = &self.node(from).service.message_key;
        Envelope::new(e.session, e.kind, e.seat, body, key).and_then(|e| e.encode()).ok()
    }

    /// A step every second from `from_ms` to `to_ms`.
    fn run(&mut self, from_ms: u64, to_ms: u64) {
        for now_ms in (from_ms..=to_ms).step_by(1_000) {
            self.step(now_ms);
        }
    }

    /// A proposal of the request in `round` naming `collector` and leaving
    /// out `left_out`, signed with the runner's message key, which every
    /// node receives.
    fn deliver_from_runner(&mut self, round: u32, collector: Seat, left_out: Vec<Seat>) {
        let key = &self.node(RUNNER).service.message_key;
        let p = Proposal::new(round_session(round), collector, left_out, self.tx(), key).unwrap();
        let m = p.encode().unwrap();
        for node in &mut self.nodes {
            node.service.on_message(&m);
        }
    }

    /// A message of seat 0's holder, which every node receives.
    fn deliver_from_outsider(&mut self, e: &Envelope) {
        let m = e.encode().unwrap();
        for node in &mut self.nodes {
            node.service.on_message(&m);
        }
    }

    /// Whether `sig` passes the chain's keyType 2 check over the request's
    /// txId with the committee's key.
    fn passes(&self, sig: &[u8; 64]) -> bool {
        let key = chain_tx::sig::SignerKey::Ed25519(&self.group_key);
        chain_tx::sig::verify_tx_signature(&chain_tx::sig::Native, &self.tx_id(), sig, &[], key).is_ok()
    }
}

/// Seat 0, drawn but outside the key and the lowest seat, commits for the
/// request's first round; its holder's record is checked, so its
/// commitment is filed. The collector packages the key's first 11 seats
/// without it, and the runner is handed a signature that passes the
/// chain's keyType 2 check. The library refuses seat 0's commitment in a
/// package of the key's seats too.
#[test]
fn a_commit_from_a_seat_outside_the_key_is_not_packaged() {
    let mut net = Net::new(31);
    net.request("first");
    net.step(1_000);
    assert!(net.node(RUNNER).logged("request first: proposed in round 0"), "{:?}", net.node(RUNNER).logs);
    // Two nonce points, made as any seat makes them.
    let mut rng = ChaCha20Rng::seed_from_u64(32);
    let (_, body) = sign::commit(&net.node(FIRST).service.shares()[0], &net.tx_id(), &mut rng).unwrap();
    let commit = Envelope::new(round_session(0), Kind::Commit, 0, body, &net.outsider.message_key()).unwrap();
    net.deliver_from_outsider(&commit);
    net.run(2_000, 10_000);

    let collector = net.node(FIRST);
    let commitments = collector.service.bodies(0, Kind::Commit);
    assert_eq!(commitments.keys().copied().collect::<Vec<Seat>>(), (0..SEATS).collect::<Vec<Seat>>());
    let first_11: Vec<Seat> = (1..=11).collect();
    assert_eq!(collector.package_seats(0), Some(first_11), "{:?}", collector.logs);
    let runner = net.node(RUNNER);
    assert_eq!(runner.signed.len(), 1, "{:?}", runner.logs);
    assert_eq!(runner.signed[0].0, "first");
    assert!(net.passes(&runner.signed[0].1));

    let key_seats: BTreeSet<Seat> = (1..SEATS).collect();
    let refused = sign::package(&net.tx_id(), &commitments, THRESHOLD, &key_seats);
    assert_eq!(refused, Err(Error::BadCommitment { seat: 0 }));
}

/// The collector, seat 1, adds up the first round's parts and signs, but
/// its signature reaches the others spoiled, and then it goes quiet. No
/// node takes the round as signed and the runner is handed nothing; the
/// runner proposes the request again at once, the next round's collector
/// is seat 2, and the runner is handed that round's signature, which
/// passes the chain's keyType 2 check.
#[test]
fn a_collectors_bad_signature_finishes_nothing_and_the_next_round_has_another_collector() {
    let mut net = Net::new(41);
    net.spoils.insert(FIRST);
    net.request("first");
    net.run(1_000, 5_000);
    assert_eq!(net.node(FIRST).package_seats(0), Some((1..=11).collect()), "{:?}", net.node(FIRST).logs);
    assert!(net.node(FIRST).sent.iter().any(|e| e.kind == Kind::Signature && e.session.attempt == 0));
    net.quiet.insert(FIRST);
    net.step(6_000);
    let failed = "round 0: collector seat 1's signature for tx";
    for id in [RUNNER, SECOND, THIRD, LOW, HIGH] {
        let node = net.node(id);
        assert!(node.logged(failed), "{:?}", node.logs);
        assert!(!node.logged("round 0: signature"), "{:?}", node.logs);
    }
    assert!(net.node(RUNNER).signed.is_empty(), "{:?}", net.node(RUNNER).logs);

    net.run(7_000, 15_000);
    let runner = net.node(RUNNER);
    assert!(runner.logged("request first: round 0 unsigned: its collector's signature failed"), "{:?}", runner.logs);
    assert!(runner.logged("request first: proposed in round 1"), "{:?}", runner.logs);
    assert_eq!(net.node(SECOND).package_seats(1), Some((2..=12).collect()), "{:?}", net.node(SECOND).logs);
    assert_eq!(runner.signed.len(), 1, "{:?}", runner.logs);
    assert!(net.passes(&runner.signed[0].1));
    assert!(runner.logged("round 1: signature"), "{:?}", runner.logs);
}

/// Seat 3 is chosen in the first round's package and signs, but its
/// partial signature never reaches the others, so the round stays
/// unsigned. After the wait the runner proposes the request again, that
/// round's package leaves seat 3 out, and the runner is handed its
/// signature, which passes the chain's keyType 2 check.
#[test]
fn a_withholding_signer_is_left_out_of_the_next_package() {
    let mut net = Net::new(51);
    net.drops.push((THIRD, Kind::Share));
    net.request("first");
    net.run(1_000, 30_000);
    let collector = net.node(FIRST);
    assert_eq!(collector.package_seats(0), Some((1..=11).collect()), "{:?}", collector.logs);
    assert!(net.node(THIRD).sent.iter().any(|e| e.kind == Kind::Share && e.session.attempt == 0));
    assert!(net.node(RUNNER).signed.is_empty(), "{:?}", net.node(RUNNER).logs);
    assert!(!net.node(RUNNER).logged("round 1"), "{:?}", net.node(RUNNER).logs);

    net.run(31_000, 40_000);
    let runner = net.node(RUNNER);
    assert!(runner.logged("request first: round 0 unsigned after the wait"), "{:?}", runner.logs);
    assert!(runner.logged("request first: proposed in round 1"), "{:?}", runner.logs);
    let packages: Vec<Vec<Seat>> = net.nodes.iter().filter_map(|n| n.package_seats(1)).collect();
    let without_3: Vec<Seat> = [1, 2].into_iter().chain(4..=12).collect();
    assert_eq!(packages, [without_3]);
    assert_eq!(runner.signed.len(), 1, "{:?}", runner.logs);
    assert_eq!(runner.signed[0].0, "first");
    assert!(net.passes(&runner.signed[0].1));
}

/// The collector, seat 1, commits and signs as the others do but sends no
/// package and no signature, so the first round stays unsigned. After the
/// wait the runner proposes the request again. Seat 1 is left out as that
/// round's collector, seat 2 collects it with seat 1 still among the
/// signers, and the runner is handed its signature, which passes the
/// chain's keyType 2 check.
#[test]
fn a_silent_collector_is_left_out_and_the_next_round_has_another_collector() {
    let mut net = Net::new(61);
    net.drops.extend([(FIRST, Kind::Package), (FIRST, Kind::Signature)]);
    net.request("first");
    net.run(1_000, 30_000);
    assert_eq!(net.node(FIRST).package_seats(0), Some((1..=11).collect()), "{:?}", net.node(FIRST).logs);
    for id in [SECOND, THIRD, LOW, HIGH] {
        let node = net.node(id);
        assert!(!node.sent.iter().any(|e| e.kind == Kind::Share), "{:?}", node.logs);
    }
    assert!(net.node(RUNNER).signed.is_empty(), "{:?}", net.node(RUNNER).logs);

    net.run(31_000, 40_000);
    let runner = net.node(RUNNER);
    assert!(runner.logged("request first: round 0 unsigned after the wait"), "{:?}", runner.logs);
    assert!(runner.logged("request first: proposed in round 1"), "{:?}", runner.logs);
    assert_eq!(net.node(FIRST).package_seats(1), None, "{:?}", net.node(FIRST).logs);
    assert_eq!(net.node(SECOND).package_seats(1), Some((1..=11).collect()), "{:?}", net.node(SECOND).logs);
    assert_eq!(runner.signed.len(), 1, "{:?}", runner.logs);
    assert_eq!(runner.signed[0].0, "first");
    assert!(net.passes(&runner.signed[0].1));
    assert!(runner.logged("round 1: signature"), "{:?}", runner.logs);
}

/// Seats 9 to 15's holder never receives the request's first proposal, so
/// that round has too few commitments and ends unsigned. The runner
/// proposes the request again after the wait and names seat 2 to collect
/// it. That holder, which keeps no earlier round of the request, follows
/// seat 2 as every other member does: its seats chosen in seat 2's
/// package sign, and the runner is handed the signature, which passes the
/// chain's keyType 2 check.
#[test]
fn a_node_that_missed_a_proposal_follows_the_next_ones_collector() {
    let mut net = Net::new(71);
    net.misses.push((HIGH, 0));
    net.request("first");
    net.run(1_000, 30_000);
    assert!(net.node(HIGH).service.rounds.is_empty());
    assert_eq!(net.node(FIRST).package_seats(0), None, "{:?}", net.node(FIRST).logs);
    assert!(net.node(RUNNER).signed.is_empty(), "{:?}", net.node(RUNNER).logs);

    net.run(31_000, 40_000);
    let runner = net.node(RUNNER);
    assert!(runner.logged("request first: round 0 unsigned after the wait"), "{:?}", runner.logs);
    assert_eq!(runner.collectors(), [1, 2]);
    let high = net.node(HIGH);
    assert_eq!(high.service.rounds.get(&1).map(|r| r.collector), Some(2));
    assert_eq!(net.node(SECOND).package_seats(1), Some((1..=11).collect()), "{:?}", net.node(SECOND).logs);
    let shares = high.sent.iter().filter(|e| e.kind == Kind::Share && e.session.attempt == 1);
    assert_eq!(shares.map(|e| e.seat).collect::<Vec<Seat>>(), [9, 10, 11], "{:?}", high.logs);
    assert_eq!(runner.signed.len(), 1, "{:?}", runner.logs);
    assert_eq!(runner.signed[0].0, "first");
    assert!(net.passes(&runner.signed[0].1));
    assert!(runner.logged("round 1: signature"), "{:?}", runner.logs);
}

/// No package reaches the others for the request's first eleven rounds,
/// and seats 9 to 15's holder never sends one. Each round's collector's
/// holder collects no later round until every holder has collected one:
/// seats 1, 2, 3, 4 and 9 collect rounds 0 to 4, round 5 starts the order
/// again, and round 10 once more. Once packages reach the others, round
/// 11's collector, seat 2, adds up the parts and the runner is handed the
/// signature, which passes the chain's keyType 2 check.
#[test]
fn a_request_signs_past_its_tenth_round_and_its_collectors_wrap() {
    let mut net = Net::new(81);
    net.drops.extend(NODES.map(|id| (id, Kind::Package)));
    net.drops.push((HIGH, Kind::Signature));
    net.request("first");
    net.run(1_000, 330_000);
    assert!(net.node(RUNNER).signed.is_empty(), "{:?}", net.node(RUNNER).logs);
    assert!(net.node(RUNNER).logged("request first: proposed in round 10"));

    net.drops.retain(|(id, _)| *id == HIGH);
    net.run(331_000, 340_000);
    let runner = net.node(RUNNER);
    assert_eq!(runner.collectors(), [1, 2, 3, 4, 9, 1, 2, 3, 4, 9, 1, 2]);
    assert_eq!(net.node(SECOND).package_seats(11), Some((1..=11).collect()), "{:?}", net.node(SECOND).logs);
    assert_eq!(runner.signed.len(), 1, "{:?}", runner.logs);
    assert_eq!(runner.signed[0].0, "first");
    assert!(net.passes(&runner.signed[0].1));
    assert!(runner.logged("round 11: signature"), "{:?}", runner.logs);
}

/// The runner's message key signs four proposals that don't fit the key:
/// one names seat 0, outside the key, to collect; one names seat 3 to
/// collect and leaves it out; one leaves out seat 0; one leaves out five
/// of the key's fifteen seats, so fewer than the threshold of 11 are left
/// in. Every member refuses each and commits to none. A fifth proposal,
/// which fits, has every member with a seat commit.
#[test]
fn a_proposal_that_does_not_fit_the_key_is_refused_by_every_member() {
    let mut net = Net::new(91);
    let unfit: [(Seat, Vec<Seat>, &str); 4] = [
        (0, vec![], "its collector holds no share of the key"),
        (3, vec![3], "its collector is left out"),
        (1, vec![0], "a seat it leaves out holds no share of the key"),
        (1, vec![2, 3, 4, 5, 6], "it leaves fewer than the threshold of the key's seats in"),
    ];
    for (round, (collector, left_out, _)) in (0..).zip(&unfit) {
        net.deliver_from_runner(round, *collector, left_out.clone());
    }
    net.step(1_000);
    for (round, (_, _, why)) in (0..).zip(&unfit) {
        let refused = format!("round {round}: proposal refused: {why}");
        for node in &net.nodes {
            assert!(node.logged(&refused), "{refused}: {:?}", node.logs);
        }
    }
    assert!(net.nodes.iter().all(|n| n.sent.iter().all(|e| e.kind != Kind::Commit)));

    net.deliver_from_runner(4, 1, vec![2]);
    net.step(2_000);
    for id in [FIRST, SECOND, THIRD, LOW, HIGH] {
        let node = net.node(id);
        assert!(node.sent.iter().any(|e| e.kind == Kind::Commit && e.session.attempt == 4), "{:?}", node.logs);
        assert!(!node.logged("round 4: proposal refused"), "{:?}", node.logs);
    }
}

/// [`holder`], but seat 12's holder is seat 3's.
fn paired(seat: Seat) -> B32 {
    if seat == 12 {
        THIRD
    } else {
        holder(seat)
    }
}

/// Seats 4 and 5, of one holder, take turns: seat 4 sends no partial
/// signature in the even rounds and seat 5 none in the odd ones. Each
/// round that ends unsigned leaves out the seats that withheld in any
/// round of the request so far, not only in the last: the holder's five
/// seats would leave fewer than the threshold in, so only seats 4 and 5
/// are. The third round leaves out both, its package chooses neither, and
/// the runner is handed its signature, which passes the chain's keyType 2
/// check.
#[test]
fn two_seats_withholding_in_turns_are_both_left_out() {
    let mut net = Net::new(101);
    net.turns.extend([(4, 0), (5, 1)]);
    net.request("first");
    net.run(1_000, 60_000);
    assert!(net.node(RUNNER).signed.is_empty(), "{:?}", net.node(RUNNER).logs);
    let without_4: Vec<Seat> = (1..=3).chain(5..=12).collect();
    assert_eq!(net.node(SECOND).package_seats(1), Some(without_4), "{:?}", net.node(SECOND).logs);

    net.run(61_000, 70_000);
    let runner = net.node(RUNNER);
    assert!(runner.logged("request first: proposed in round 1, collected by seat 2, seats [4] left out"));
    assert!(runner.logged("request first: proposed in round 2, collected by seat 3, seats [4, 5] left out"));
    let without_4_5: Vec<Seat> = (1..=3).chain(6..=13).collect();
    assert_eq!(net.node(THIRD).package_seats(2), Some(without_4_5), "{:?}", net.node(THIRD).logs);
    assert_eq!(runner.signed.len(), 1, "{:?}", runner.logs);
    assert_eq!(runner.signed[0].0, "first");
    assert!(net.passes(&runner.signed[0].1));
    assert!(runner.logged("round 2: signature"), "{:?}", runner.logs);
}

/// Seat 3's holder also holds seat 12 and sends no partial signature. The
/// first round's package chooses seat 3 and not seat 12; the request's
/// next round leaves out both of the holder's seats, so its package
/// chooses neither, and the runner is handed its signature, which passes
/// the chain's keyType 2 check.
#[test]
fn a_withholding_holders_other_seats_are_left_out_too() {
    let mut net = Net::with_holders(111, paired);
    net.drops.push((THIRD, Kind::Share));
    net.request("first");
    net.run(1_000, 30_000);
    assert_eq!(net.node(FIRST).package_seats(0), Some((1..=11).collect()), "{:?}", net.node(FIRST).logs);
    assert!(net.node(RUNNER).signed.is_empty(), "{:?}", net.node(RUNNER).logs);

    net.run(31_000, 40_000);
    let runner = net.node(RUNNER);
    assert!(runner.logged("request first: proposed in round 1, collected by seat 2, seats [3, 12] left out"));
    let without_3_12: Vec<Seat> = [1, 2].into_iter().chain(4..=11).chain([13]).collect();
    assert_eq!(net.node(SECOND).package_seats(1), Some(without_3_12), "{:?}", net.node(SECOND).logs);
    assert_eq!(runner.signed.len(), 1, "{:?}", runner.logs);
    assert_eq!(runner.signed[0].0, "first");
    assert!(net.passes(&runner.signed[0].1));
}

/// [`holder`], but the runner holds seats 2 and 3.
fn runner_holds_two(seat: Seat) -> B32 {
    match seat {
        2 | 3 => RUNNER,
        _ => holder(seat),
    }
}

/// The runner holds seats 2 and 3, so its proposal names seat 2, its
/// lowest, to collect the first round, not the key's lowest, seat 1. No
/// package of the runner's reaches the others, so the round ends unsigned
/// after the wait. The runner's holder collects no later round of the
/// request: the next proposal names seat 1, not the runner's seat 3. Its
/// own package and parts are all the runner saw of the round, so the next
/// round leaves no signer out, and the runner is handed its signature,
/// which passes the chain's keyType 2 check.
#[test]
fn a_runner_with_seats_collects_first_and_its_unsent_package_leaves_no_signer_out() {
    let mut net = Net::with_holders(131, runner_holds_two);
    net.drops.push((RUNNER, Kind::Package));
    net.request("first");
    net.run(1_000, 30_000);
    assert_eq!(net.node(RUNNER).package_seats(0), Some((1..=11).collect()), "{:?}", net.node(RUNNER).logs);
    assert!(net.node(RUNNER).signed.is_empty(), "{:?}", net.node(RUNNER).logs);

    net.run(31_000, 40_000);
    let runner = net.node(RUNNER);
    assert_eq!(runner.collectors(), [2, 1]);
    assert_eq!(runner.proposed[1].left_out, Vec::<Seat>::new());
    assert_eq!(net.node(FIRST).package_seats(1), Some((1..=11).collect()), "{:?}", net.node(FIRST).logs);
    assert_eq!(runner.signed.len(), 1, "{:?}", runner.logs);
    assert_eq!(runner.signed[0].0, "first");
    assert!(net.passes(&runner.signed[0].1));
}

/// Seat 1 collects the first round, but its package reaches the runner
/// alone, so no other seat signs, and the runner wrongly marks the seats
/// it chose as withholding: seats 8 to 11 are left out, as many as leave
/// the threshold in. No package reaches anyone in the next rounds, so
/// seats 2, 3, 4 and 12 collect rounds 1 to 4, each unsigned, with those
/// seats left out. Every holder of a seat not left out has then collected
/// one, which ends the cycle: round 5 has seat 1 collect again, and the
/// marks stay, so seats 8 to 11 are still left out. Its package of the
/// other eleven seats reaches the others, and the runner is handed its
/// signature, which passes the chain's keyType 2 check.
#[test]
fn seats_marked_for_withholding_stay_out_when_a_cycle_ends() {
    let mut net = Net::new(141);
    net.runner_only.push((FIRST, Kind::Package));
    net.request("first");
    net.run(1_000, 30_000);
    assert!(net.node(RUNNER).signed.is_empty(), "{:?}", net.node(RUNNER).logs);

    net.runner_only.clear();
    net.drops.extend(NODES.map(|id| (id, Kind::Package)));
    net.run(31_000, 150_000);
    assert!(net.node(RUNNER).signed.is_empty(), "{:?}", net.node(RUNNER).logs);

    net.drops.clear();
    net.run(151_000, 160_000);
    let runner = net.node(RUNNER);
    assert_eq!(runner.collectors(), [1, 2, 3, 4, 12, 1]);
    let marked: Vec<Seat> = (8..=11).collect();
    let left_out: Vec<Vec<Seat>> = runner.proposed.iter().map(|p| p.left_out.clone()).collect();
    assert_eq!(left_out, [vec![], marked.clone(), marked.clone(), marked.clone(), marked.clone(), marked]);
    let not_marked: Vec<Seat> = (1..=7).chain(12..=15).collect();
    assert_eq!(net.node(FIRST).package_seats(5), Some(not_marked), "{:?}", net.node(FIRST).logs);
    assert_eq!(runner.signed.len(), 1, "{:?}", runner.logs);
    assert_eq!(runner.signed[0].0, "first");
    assert!(net.passes(&runner.signed[0].1));
    assert!(runner.logged("round 5: signature"), "{:?}", runner.logs);
}

/// Seat 1 collects the first round, but its package reaches the runner
/// alone, so the runner wrongly marks the seats it chose as withholding,
/// and seat 2's holder is offline, so 14 seats commit. The marks leave
/// out only as many of the seats that committed as keep the threshold of
/// them in: seats 10 to 12, not 9 to 12, which would leave 10. Seat 2
/// collects round 1 and sends nothing; seat 3 collects round 2 with the
/// 11 committed seats left in, and the runner is handed its signature,
/// which passes the chain's keyType 2 check.
#[test]
fn wrong_marks_leave_the_threshold_of_the_committed_seats_in() {
    let mut net = Net::new(151);
    net.runner_only.push((FIRST, Kind::Package));
    net.quiet.insert(SECOND);
    net.request("first");
    net.run(1_000, 70_000);
    let runner = net.node(RUNNER);
    assert_eq!(runner.collectors(), [1, 2, 3], "{:?}", runner.logs);
    let marked: Vec<Seat> = (10..=12).collect();
    let left_out: Vec<Vec<Seat>> = runner.proposed.iter().map(|p| p.left_out.clone()).collect();
    assert_eq!(left_out, [vec![], marked.clone(), marked]);
    let committed_in: Vec<Seat> = [1].into_iter().chain(3..=9).chain(13..=15).collect();
    assert_eq!(net.node(THIRD).package_seats(2), Some(committed_in), "{:?}", net.node(THIRD).logs);
    assert_eq!(runner.signed.len(), 1, "{:?}", runner.logs);
    assert_eq!(runner.signed[0].0, "first");
    assert!(net.passes(&runner.signed[0].1));
    assert!(runner.logged("round 2: signature"), "{:?}", runner.logs);
}

/// Seats 1, 2 and 3's holders send no package, and seats 1 and 2 take
/// turns: seat 1 sends no partial signature in the odd rounds and seat 2
/// none in the even ones, though both commit in every round. Seats 1, 2
/// and 3 collect rounds 0 to 2, each unsigned. Seat 4 collects round 3,
/// its package chooses seats 1 to 11, and seat 1 withholds; seat 9
/// collects round 4, which leaves out seat 1, its package chooses seats 2
/// to 12, and seat 2 withholds. Every holder of a seat not left out has
/// then collected one, which ends the cycle, and the marks stay: rounds 5
/// and 6 leave out seats 1 and 2. Seat 3 collects round 5 and sends
/// nothing; seat 4 collects round 6 and packages seats 3 to 13, and the
/// runner is handed its signature, which passes the chain's keyType 2
/// check. Were the marks cleared as the cycle ends, seats 1 and 2 would
/// be chosen together again, and each round would miss one of them.
#[test]
fn seats_withholding_in_turns_stay_out_past_the_end_of_a_cycle() {
    let mut net = Net::new(161);
    net.drops.extend([(FIRST, Kind::Package), (SECOND, Kind::Package), (THIRD, Kind::Package)]);
    net.turns.extend([(1, 1), (2, 0)]);
    net.request("first");
    net.run(1_000, 190_000);
    let runner = net.node(RUNNER);
    assert_eq!(runner.collectors(), [1, 2, 3, 4, 9, 3, 4], "{:?}", runner.logs);
    let left_out: Vec<Vec<Seat>> = runner.proposed.iter().map(|p| p.left_out.clone()).collect();
    let marks: [Vec<Seat>; 7] = [vec![], vec![], vec![], vec![], vec![1], vec![1, 2], vec![1, 2]];
    assert_eq!(left_out, marks);
    assert_eq!(net.node(LOW).package_seats(3), Some((1..=11).collect()), "{:?}", net.node(LOW).logs);
    assert_eq!(net.node(HIGH).package_seats(4), Some((2..=12).collect()), "{:?}", net.node(HIGH).logs);
    assert_eq!(net.node(LOW).package_seats(6), Some((3..=13).collect()), "{:?}", net.node(LOW).logs);
    assert_eq!(runner.signed.len(), 1, "{:?}", runner.logs);
    assert_eq!(runner.signed[0].0, "first");
    assert!(net.passes(&runner.signed[0].1));
    assert!(runner.logged("round 6: signature"), "{:?}", runner.logs);
}

/// The collector, seat 1, adds up the first round's parts, but its 64-byte
/// signature reaches the others one byte short. Every other node files the
/// 63 bytes, logs that they fail the chain's check and takes nothing as
/// signed. The runner proposes the request again at once, naming seat 2 to
/// collect, and is handed that round's signature, which passes the chain's
/// keyType 2 check.
#[test]
fn a_collectors_63_byte_signature_finishes_nothing_and_the_next_round_has_another_collector() {
    let mut net = Net::new(121);
    net.shortens.insert(FIRST);
    net.request("first");
    net.run(1_000, 6_000);
    let sent = net.node(FIRST).sent.iter().find(|e| e.kind == Kind::Signature && e.session.attempt == 0);
    assert_eq!(sent.map(|e| e.body.len()), Some(64), "{:?}", net.node(FIRST).logs);
    let failed = "round 0: collector seat 1's signature for tx";
    for id in [RUNNER, SECOND, THIRD, LOW, HIGH] {
        let node = net.node(id);
        assert_eq!(node.service.bodies(0, Kind::Signature).get(&1).map(Vec::len), Some(63));
        assert!(node.logged(failed), "{:?}", node.logs);
        assert!(!node.logged("round 0: signature"), "{:?}", node.logs);
    }
    assert!(net.node(RUNNER).signed.is_empty(), "{:?}", net.node(RUNNER).logs);

    net.run(7_000, 15_000);
    let runner = net.node(RUNNER);
    assert!(runner.logged("request first: round 0 unsigned: its collector's signature failed"), "{:?}", runner.logs);
    assert_eq!(runner.collectors(), [1, 2]);
    assert_eq!(runner.signed.len(), 1, "{:?}", runner.logs);
    assert_eq!(runner.signed[0].0, "first");
    assert!(net.passes(&runner.signed[0].1));
    assert!(runner.logged("round 1: signature"), "{:?}", runner.logs);
}

/// Seat 1 collects the first round and adds up its parts, but its
/// signature reaches no one, so the round ends unsigned after the wait.
/// Seat 2 collects round 1, and its package reaches no one either. Seat
/// 1's signature of round 0 then reaches the runner late, while round 1 is
/// open: it passes the chain's keyType 2 check over the request's
/// transaction, so the runner is handed it at its next step and proposes
/// no round 2.
#[test]
fn a_late_signature_of_an_earlier_round_signs_the_request() {
    let mut net = Net::new(171);
    net.drops.extend([(FIRST, Kind::Signature), (SECOND, Kind::Package)]);
    net.request("first");
    net.run(1_000, 40_000);
    let runner = net.node(RUNNER);
    assert!(runner.logged("request first: proposed in round 1"), "{:?}", runner.logs);
    assert!(runner.signed.is_empty(), "{:?}", runner.logs);
    let late = net.node(FIRST).sent.iter().find(|e| e.kind == Kind::Signature && e.session.attempt == 0);
    let late = late.map(|e| e.encode().unwrap()).expect("seat 1's signature of round 0");
    net.node_mut(RUNNER).service.on_message(&late);

    net.step(41_000);
    let runner = net.node(RUNNER);
    assert!(runner.logged("round 0: signature"), "{:?}", runner.logs);
    assert_eq!(runner.signed.len(), 1, "{:?}", runner.logs);
    assert_eq!(runner.signed[0].0, "first");
    assert!(net.passes(&runner.signed[0].1));

    net.run(42_000, 90_000);
    let runner = net.node(RUNNER);
    assert_eq!(runner.collectors(), [1, 2], "{:?}", runner.logs);
    assert_eq!(runner.signed.len(), 1, "{:?}", runner.logs);
}

/// The lines that say what the checks found end with the finalized block
/// the champion was read at, slot `slot` and root `[slot; 32]`.
fn at(slot: u8) -> String {
    format!(" (finalized slot {slot}, block {})", hex(&[slot; 32]))
}

/// How many of `node`'s lines are `line`.
fn count(node: &Node, line: &str) -> usize {
    node.logs.iter().filter(|l| l.as_str() == line).count()
}

/// The chain installed the committee's key for the champion. Every node
/// with a seat passes the checks, naming the finalized block it read the
/// key at, and the request is signed. Each node says once, over every
/// step, that the key is its own, with its grant and that block.
#[test]
fn members_sign_under_the_key_the_chain_installed_and_say_so_once() {
    let mut net = Net::new(201);
    net.request("first");
    net.run(1_000, 10_000);
    let runner = net.node(RUNNER);
    assert_eq!(runner.signed.len(), 1, "{:?}", runner.logs);
    assert!(net.passes(&runner.signed[0].1));
    let own = hex(&net.group_key);
    let line = format!("the chain's key for the champion is this node's, {own}, grant {}{}", hex(&GRANT), at(5));
    for node in &net.nodes {
        assert_eq!(count(node, &line), 1, "{:?}", node.logs);
    }
    for node in net.nodes.iter().filter(|n| n.id != RUNNER) {
        assert!(node.logged(&format!("passes the checks; {} commitments sent{}", node.service.shares().len(), at(5))));
    }
}

/// The chain installed another key for the champion, and the request is a
/// transaction of that key. Every node refuses the request's round as one
/// under a key that isn't the champion's, so no seat commits, and each
/// says once, over steps that read the same key, that its shares are idle
/// for the term.
#[test]
fn members_refuse_a_request_under_a_key_the_chain_did_not_install() {
    let mut net = Net::new(181);
    net.champion_key = installed([9; 32]);
    net.request("first");
    net.run(1_000, 10_000);
    let idle = format!(
        "the chain's key for the champion is {}, not this node's {}{}: this node refuses every request, and its \
         shares are idle for the term",
        hex(&[9u8; 32]),
        hex(&net.group_key),
        at(5)
    );
    for node in &net.nodes {
        assert_eq!(count(node, &idle), 1, "{:?}", node.logs);
        assert!(node.sent.iter().all(|e| e.kind != Kind::Commit), "{:?}", node.logs);
    }
    for node in net.nodes.iter().filter(|n| n.id != RUNNER) {
        assert!(node.logged(&format!("refused: NotTheKey{}", at(5))), "{:?}", node.logs);
    }
    assert!(net.node(RUNNER).signed.is_empty());
}

/// The chain had installed the committee's key, and at a later finalized
/// block it has none: the grant was revoked. Every node says once that the
/// key is its own and then once that none is installed, naming each
/// block, and refuses the request made after it, so no seat commits.
#[test]
fn members_refuse_every_request_once_the_chain_has_no_key_installed() {
    let mut net = Net::new(191);
    net.run(1_000, 2_000);
    net.champion_key = ChampionKey::NotInstalled;
    net.champion_block = (6, [6; 32]);
    net.request("first");
    net.run(3_000, 12_000);
    let own = hex(&net.group_key);
    let was = format!("the chain's key for the champion is this node's, {own}, grant {}{}", hex(&GRANT), at(5));
    let none = format!(
        "the chain has installed no key for the champion{}: this node refuses every request until it does",
        at(6)
    );
    for node in &net.nodes {
        assert_eq!((count(node, &was), count(node, &none)), (1, 1), "{:?}", node.logs);
        assert!(node.sent.iter().all(|e| e.kind != Kind::Commit), "{:?}", node.logs);
    }
    for node in net.nodes.iter().filter(|n| n.id != RUNNER) {
        assert!(node.logged(&format!("refused: NoChampion{}", at(6))), "{:?}", node.logs);
    }
    assert!(net.node(RUNNER).signed.is_empty());
}

/// A transaction of the installed key that names another grant as its
/// authRef is refused by every node with a seat, so no seat commits.
#[test]
fn members_refuse_a_transaction_under_another_grant() {
    let mut net = Net::new(211);
    let tx = a_champion_transaction(CHAMPION, &net.group_key, [22; 32]);
    net.node_mut(RUNNER).service.request("other".into(), tx);
    net.run(1_000, 10_000);
    for node in net.nodes.iter().filter(|n| n.id != RUNNER) {
        assert!(node.logged(&format!("refused: NotTheKey{}", at(5))), "{:?}", node.logs);
        assert!(node.sent.iter().all(|e| e.kind != Kind::Commit), "{:?}", node.logs);
    }
    assert!(net.node(RUNNER).signed.is_empty());
}
