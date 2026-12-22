//! Helpers of the in-process network tests: nodes on fresh `/memory`
//! addresses or loopback ports, a fake node (validator and sync server)
//! that holds what a test gives it, real protocol objects (keys, grants,
//! votes, rosters, certificates, reports) and polling waits.
//!
//! Every key, wallet and address here is a test value derived from a label;
//! no real wallet appears.

#![allow(dead_code)]

use commit::tdh::CycleHeader;
use keys::bls::{aggregate, SecretKey, Signature};
use keys::digests::{vote_digest, SourceClass};
use keys::{eip712, keccak256, Address, B32};
use node_api::config::{Config, Mode, CONFIG_FORMAT};
use node_api::ports::{InboundValidator, NetEvent, Network, PeerRef, SyncServer, TopicKind, Verdict};
use node_api::sync::{GrantQuery, ObjectQuery, RefusedReason, SyncAnswer, SyncRequest};
use node_api::{DataDir, ManualClock, NetworkParams};
use node_net::network::LookFn;
use node_net::sm::home_hosts::{self, Look};
use node_net::wire::BundlePages;
use node_net::{NetParams, P2pNetwork};
use p2p::{HostConfig, Identity, Keypair, Multiaddr};
use protocol::ce::TopLevel;
use protocol::messages::*;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Protocol time of every test node.
pub const NOW: u64 = 20_800 * 86_400 + 3_600;
/// The cycle the fixtures are of.
pub const DAY: u32 = 20_800;
/// The cap on every wait for an eventual condition (no latency bar: a
/// passing run is no slower). 120 s, since a Windows runner testing the
/// whole workspace at once took over 40 s for addrbook_shell's books.
pub const WAIT: Duration = Duration::from_secs(120);

static NEXT_PORT: AtomicU64 = AtomicU64::new(52_000);

/// The made-up onion addresses of the test nodes' records, each at the
/// `/memory` address its node listens on ([`register_onion`]).
static ONIONS: Mutex<BTreeMap<String, Multiaddr>> = Mutex::new(BTreeMap::new());

/// The address book dials `onion` at `addr` from now on.
pub fn register_onion(onion: &str, addr: Multiaddr) {
    ONIONS.lock().unwrap_or_else(|e| e.into_inner()).insert(onion.to_string(), addr);
}

/// Where the test networks' address books dial a record's address: a
/// registered onion address at its node's `/memory` address, any other at
/// itself (a holder's `/memory` entry; an onion address no host here can
/// dial, as without Tor).
pub fn book_addrs() -> node_net::book::AddrOf {
    Arc::new(|a: &str| ONIONS.lock().unwrap_or_else(|e| e.into_inner()).get(a).cloned().or_else(|| a.parse().ok()))
}

/// A fresh `/memory` address.
pub fn memory_addr() -> Multiaddr {
    format!("/memory/{}", NEXT_PORT.fetch_add(1, Ordering::Relaxed)).parse().unwrap()
}

/// A fresh, empty temporary directory.
pub fn tmp(name: &str) -> PathBuf {
    let n = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("node-net-it-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A valid configuration of `mode` (Tor off) on mainnet's format.
pub fn config(mode: Mode) -> Config {
    let mut c = Config::defaults(mode);
    c.format = CONFIG_FORMAT;
    c.tor.enabled = Some(false);
    c
}

/// Parameters of a test node on the devnet `nettest`, at [`NOW`].
pub fn params(cfg: Config, dir: &std::path::Path) -> NetParams {
    NetParams {
        network: NetworkParams::devnet("nettest").unwrap(),
        config: cfg.validate().unwrap(),
        data: DataDir::new(dir),
        clock: Arc::new(ManualClock::at(NOW)),
        tor: None,
    }
}

/// What a fake node holds and answers from.
#[derive(Default)]
pub struct Held {
    pub votes: BTreeMap<u32, Vec<(B32, Vec<u8>)>>,
    pub grants: Vec<(B32, Address, u64, Vec<u8>)>,
    pub objects: BTreeMap<(u8, u32), Vec<Vec<u8>>>,
    pub rosters: BTreeMap<B32, Vec<u8>>,
    pub bundle: Option<BundlePages>,
    /// The answer to a peer-keys question (D156); `None` refuses it, as a
    /// release before it does.
    pub peer_keys: Option<Vec<Vec<u8>>>,
}

/// A node's part as the network adapter sees it: judges gossip (Reject a
/// vote whose keyId starts 0xFF, Ignore one starting 0xEE, else Accept)
/// and answers sync requests from what it holds.
#[derive(Default)]
pub struct FakeNode {
    pub held: Mutex<Held>,
    pub judged: Mutex<Vec<(TopicKind, String, u64)>>,
    pub asked: Mutex<Vec<(String, SyncRequest)>>,
    /// When set, a message it holds already (by its debug form) is ignored
    /// as a duplicate, as the node's own records do; every other one is
    /// kept here once judged.
    pub holds: Mutex<Option<std::collections::HashSet<String>>>,
}

impl InboundValidator for FakeNode {
    fn validate(&self, topic: TopicKind, message: &Message, from: &PeerRef, receipt_unix: u64) -> Verdict {
        self.judged.lock().unwrap().push((topic, from.0.clone(), receipt_unix));
        if let Some(held) = self.holds.lock().unwrap().as_mut() {
            if !held.insert(format!("{message:?}")) {
                return Verdict::Ignore;
            }
        }
        match message {
            Message::Vote(v) if v.key_id[0] == 0xFF => Verdict::Reject,
            Message::Vote(v) if v.key_id[0] == 0xEE => Verdict::Ignore,
            _ => Verdict::Accept,
        }
    }
}

const WHAT_CERTS: u8 = 1;
const WHAT_REPORTS: u8 = 3;
const WHAT_COMPARE: u8 = 4;
const WHAT_EVIDENCE: u8 = 5;

impl SyncServer for FakeNode {
    fn answer(&self, from: &PeerRef, request: &SyncRequest) -> SyncAnswer {
        self.asked.lock().unwrap().push((from.0.clone(), request.clone()));
        let h = self.held.lock().unwrap();
        match request {
            SyncRequest::Votes { cycle_day, after } => {
                let all = h.votes.get(cycle_day).cloned().unwrap_or_default();
                let votes: Vec<Vec<u8>> =
                    all.into_iter().filter(|(k, _)| after.is_none_or(|a| *k > a)).map(|(_, v)| v).collect();
                SyncAnswer::Votes { cycle_day: *cycle_day, votes, more: false, next_after: None }
            }
            SyncRequest::Grants(GrantQuery::ByHash(hs)) => {
                SyncAnswer::Grants(h.grants.iter().filter(|g| hs.contains(&g.0)).map(|g| g.3.clone()).collect())
            }
            SyncRequest::Grants(GrantQuery::ByAccount { account, min_auth_version }) => SyncAnswer::Grants(
                h.grants.iter().filter(|g| g.1 == *account && g.2 >= *min_auth_version).map(|g| g.3.clone()).collect(),
            ),
            SyncRequest::Grants(GrantQuery::After(after)) => SyncAnswer::Grants(
                h.grants.iter().filter(|g| after.is_none_or(|a| g.0 > a)).map(|g| g.3.clone()).collect(),
            ),
            SyncRequest::Objects(ObjectQuery::PeerKeys) => match &h.peer_keys {
                Some(k) => SyncAnswer::Objects(k.clone()),
                None => SyncAnswer::Refused(RefusedReason::Invalid),
            },
            SyncRequest::Objects(ObjectQuery::Roster(root)) => match h.rosters.get(root) {
                Some(r) => SyncAnswer::Objects(vec![r.clone()]),
                None => SyncAnswer::Refused(RefusedReason::NotHeld),
            },
            SyncRequest::Objects(q) => {
                let key = match q {
                    ObjectQuery::Certificates(d) => (WHAT_CERTS, *d),
                    ObjectQuery::CycleReports(d) => (WHAT_REPORTS, *d),
                    ObjectQuery::CompareReports(d) => (WHAT_COMPARE, *d),
                    ObjectQuery::Evidence(d) => (WHAT_EVIDENCE, *d),
                    ObjectQuery::Roster(_) | ObjectQuery::PeerKeys => unreachable!(),
                };
                SyncAnswer::Objects(h.objects.get(&key).cloned().unwrap_or_default())
            }
            SyncRequest::Proofs { .. } => SyncAnswer::Proofs(vec![]),
            SyncRequest::History { .. } => match &h.bundle {
                Some(b) => b.page(request),
                None => SyncAnswer::Refused(RefusedReason::NotHeld),
            },
        }
    }
}

impl FakeNode {
    pub fn hold_certificate(&self, c: &Certificate) {
        self.held.lock().unwrap().objects.entry((WHAT_CERTS, c.cycle_day)).or_default().push(c.encode().unwrap());
    }

    pub fn hold_report(&self, r: &CycleReport) {
        self.held.lock().unwrap().objects.entry((WHAT_REPORTS, r.cycle_day)).or_default().push(r.encode().unwrap());
    }

    pub fn hold_roster(&self, r: &Roster) {
        let (root, _) = r.root().unwrap();
        self.held.lock().unwrap().rosters.insert(root, r.encode().unwrap());
    }

    pub fn hold_grant(&self, g: &Grant, rd: &B32) {
        self.held.lock().unwrap().grants.push((g.grant_hash(rd), g.account, g.auth_version, g.encode().unwrap()));
    }

    pub fn hold_vote(&self, v: &Vote) {
        let mut h = self.held.lock().unwrap();
        let list = h.votes.entry(v.cycle_day).or_default();
        list.push((v.key_id, v.encode().unwrap()));
        list.sort();
    }
}

/// A started test node.
pub struct Node {
    pub net: Arc<P2pNetwork>,
    pub fake: Arc<FakeNode>,
    pub addr: Multiaddr,
    pub id: PeerRef,
}

impl Node {
    /// Its address with `/p2p/<id>`, to dial.
    pub fn dial_addr(&self) -> Multiaddr {
        format!("{}/p2p/{}", self.addr, self.id.0).parse().unwrap()
    }

    pub fn dial(&self, other: &Node) {
        self.net.dial(other.dial_addr()).unwrap();
    }

    /// Every event within `d`.
    pub fn drain(&self, d: Duration) -> Vec<NetEvent> {
        let end = Instant::now() + d;
        let mut out = Vec::new();
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            match self.net.next_event(left.min(Duration::from_millis(100))) {
                Some(e) => out.push(e),
                None if Instant::now() >= end => break,
                None => {}
            }
        }
        out
    }

    /// Waits for the first accepted message whose bytes are `ce`.
    pub fn wait_accepted(&self, ce: &[u8]) -> Option<node_api::ports::Inbound> {
        let end = Instant::now() + WAIT;
        while Instant::now() < end {
            if let Some(NetEvent::Accepted(i)) = self.net.next_event(Duration::from_millis(200)) {
                if i.ce == ce {
                    return Some(*i);
                }
            }
        }
        None
    }
}

/// A node on a fresh memory address, started with a fresh fake node.
pub fn memory_node(name: &str) -> Node {
    let addr = memory_addr();
    let mut hc = HostConfig::memory(Identity::FreshPerSession, vec![addr.clone()]);
    hc.gossip_heartbeat = Duration::from_millis(100);
    start(name, hc, addr)
}

/// A node from a host configuration, listening on `addr`.
pub fn start(name: &str, hc: HostConfig, addr: Multiaddr) -> Node {
    let dir = tmp(name);
    let net =
        Arc::new(P2pNetwork::with_host_config(params(config(Mode::Rack), &dir), hc).with_book_addrs(book_addrs()));
    let fake = Arc::new(FakeNode::default());
    net.start(fake.clone(), fake.clone()).unwrap();
    let id = net.local_peer().unwrap();
    Node { net, fake, addr, id }
}

/// Polls `cond` until it holds or [`WAIT`] passes.
pub fn eventually(what: &str, mut cond: impl FnMut() -> bool) {
    let end = Instant::now() + WAIT;
    while !cond() {
        assert!(Instant::now() < end, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Publishes until a peer takes it (the mesh forms in a few heartbeats).
pub fn publish(n: &Node, topic: TopicKind, ce: &[u8]) {
    let end = Instant::now() + WAIT;
    loop {
        match n.net.publish(topic, ce.to_vec()) {
            Ok(()) => return,
            Err(e) if e.is_transient() && Instant::now() < end => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => panic!("publish: {e}"),
        }
    }
}

// ----------------------------------------------------------- a home's two hosts

/// How long Tor must be off Snowflake before the onion host starts again,
/// here.
pub const HOLD: Duration = Duration::from_millis(1500);
/// How often the onion host's machine looks, here.
pub const LOOK: Duration = Duration::from_millis(100);

/// A home with two hosts, and the switch that says Tor goes through
/// Snowflake.
pub struct Home {
    pub net: Arc<P2pNetwork>,
    pub fake: Arc<FakeNode>,
    pub session: PeerRef,
    pub snowflake: Arc<AtomicBool>,
}

impl Home {
    /// A home whose session host dials `session_to`, and whose onion host
    /// dials `onion_to` as its own list. As at home, the session host is
    /// outbound only (it listens nowhere, so no peer can reach it but those
    /// it dials) and neither host serves the DHT.
    /// Peer exchange runs with [`exchange_timings`].
    pub fn new(name: &str, session_to: Vec<Multiaddr>, onion_to: Vec<Multiaddr>) -> Home {
        Home::with(name, session_to, onion_to, exchange_timings(), config(Mode::Rack))
    }

    /// [`Home::new`] with peer exchange's `timings` and the configuration
    /// `cfg`, in a folder of its own.
    pub fn with(
        name: &str,
        session_to: Vec<Multiaddr>,
        onion_to: Vec<Multiaddr>,
        timings: node_net::exchange::Timings,
        cfg: Config,
    ) -> Home {
        Home::in_dir(&tmp(name), Keypair::generate_ed25519(), session_to, onion_to, timings, cfg)
    }

    /// [`Home::with`] in `dir`, its onion host's identity `key`: a home
    /// started again on its own data.
    pub fn in_dir(
        dir: &std::path::Path,
        key: Keypair,
        session_to: Vec<Multiaddr>,
        onion_to: Vec<Multiaddr>,
        timings: node_net::exchange::Timings,
        cfg: Config,
    ) -> Home {
        Home::in_dir_with_chain(dir, key, session_to, onion_to, timings, cfg, None)
    }

    /// [`Home::new`] whose two hosts carry the chain `chain`.
    pub fn with_chain(
        name: &str,
        session_to: Vec<Multiaddr>,
        onion_to: Vec<Multiaddr>,
        chain: node_net::chain::ChainParams,
    ) -> Home {
        let (dir, key) = (tmp(name), Keypair::generate_ed25519());
        Home::in_dir_with_chain(&dir, key, session_to, onion_to, exchange_timings(), config(Mode::Rack), Some(chain))
    }

    /// [`Home::in_dir`], its two hosts carrying `chain` if given.
    pub fn in_dir_with_chain(
        dir: &std::path::Path,
        key: Keypair,
        session_to: Vec<Multiaddr>,
        onion_to: Vec<Multiaddr>,
        timings: node_net::exchange::Timings,
        cfg: Config,
        chain: Option<node_net::chain::ChainParams>,
    ) -> Home {
        let mut session = HostConfig::memory(Identity::FreshPerSession, vec![]);
        session.gossip_heartbeat = Duration::from_millis(100);
        session.kad_server = false;
        session.bootstrap = session_to;
        // The onion host's identity is stable, as a home's is: the same peer
        // ID after each stop and start. (A home's has no listen address, its
        // onion service aside; here each start takes a fresh `/memory` port,
        // as a stopped host's port is not freed at once.)
        let any: Multiaddr = "/memory/0".parse().unwrap();
        let mut onion = HostConfig::memory(Identity::Stable(Box::new(key)), vec![any]);
        onion.gossip_heartbeat = Duration::from_millis(100);
        onion.kad_server = false;
        onion.bootstrap = onion_to;
        let snowflake = Arc::new(AtomicBool::new(false));
        let flag = snowflake.clone();
        let look: LookFn =
            Arc::new(move || Look { wanted: true, over_snowflake: flag.load(Ordering::SeqCst), tor_ready: true });
        let hosts = home_hosts::Cfg { start_after: HOLD.as_millis() as u64 };
        let net = Arc::new(
            P2pNetwork::with_two_hosts(params(cfg, dir), session, onion, look, hosts, LOOK)
                .with_exchange_timings(timings)
                .with_book_addrs(book_addrs()),
        );
        if let Some(c) = chain {
            net.set_chain(c);
        }
        let fake = Arc::new(FakeNode::default());
        net.start(fake.clone(), fake.clone()).unwrap();
        let session = net.local_peer().unwrap();
        eventually("the onion host starts", || net.onion_host_peer().is_some());
        Home { net, fake, session, snowflake }
    }

    pub fn onion(&self) -> PeerRef {
        self.net.onion_host_peer().expect("the onion host runs")
    }

    /// The onion host's address with its peer ID, to dial.
    pub fn onion_dial(&self) -> Multiaddr {
        let mut addrs = Vec::new();
        eventually("the onion host listens", || {
            addrs = self.net.onion_host_listen_addrs();
            !addrs.is_empty()
        });
        format!("{}/p2p/{}", addrs[0], self.onion().0).parse().unwrap()
    }

    pub fn accepted(&self, d: Duration) -> Vec<Vec<u8>> {
        let end = std::time::Instant::now() + d;
        let mut out = Vec::new();
        while std::time::Instant::now() < end {
            if let Some(NetEvent::Accepted(i)) = self.net.next_event(Duration::from_millis(100)) {
                out.push(i.ce);
            }
        }
        out
    }
}

/// Peer exchange's timings in these tests: a useful delivery counts after
/// 2 s connected, the own record is looked at every 100 ms, and asks are
/// checked every 200 ms, with rounds at least 50 ms apart. The address
/// book ticks every 200 ms and looks for another outbound peer every
/// 300 ms; it rotates hourly, as a running node's does.
pub fn exchange_timings() -> node_net::exchange::Timings {
    node_net::exchange::Timings {
        useful_after: Duration::from_secs(2),
        look_every: Duration::from_millis(100),
        ask_check: Duration::from_millis(200),
        ask_gap: Duration::from_millis(50),
        book_tick: Duration::from_millis(200),
        book_need: Duration::from_millis(300),
        ..node_net::exchange::Timings::default()
    }
}

// ----------------------------------------------------------------- objects

/// Signs a digest under the signature DST outside any signer state: the
/// tests play every validator, as the protocol crate's tests do.
pub fn raw_sign(sk: &SecretKey, digest: &B32) -> Signature {
    let raw = blst::min_pk::SecretKey::from_bytes(keys::test_utils::secret_bytes(sk).as_ref()).unwrap();
    Signature::from_bytes(&raw.sign(digest, keys::bls::SIG_DST, &[]).compress()).unwrap()
}

pub fn bls(label: &str) -> SecretKey {
    SecretKey::from_ikm(&keccak256(format!("node-net test bls {label}").as_bytes())).unwrap()
}

pub fn wallet(label: &str) -> [u8; 32] {
    keccak256(format!("node-net test wallet {label}").as_bytes())
}

/// A vote of `sk` for `root` of `day`, its keyId replaced by `key_id` if
/// given (the fake node judges by its first byte).
pub fn vote(sk: &SecretKey, day: u32, root: B32, key_id: Option<B32>, nid: &B32) -> Vote {
    let class = SourceClass::Verified;
    Vote {
        cycle_day: day,
        cycle_root: root,
        source_class: class,
        key_id: key_id.unwrap_or_else(|| sk.public_key().key_id()),
        grant_hash: [4; 32],
        signature: raw_sign(sk, &vote_digest(nid, day, &root, class)),
    }
}

/// A grant signed by `secret`'s wallet with PoPs for each key.
pub fn grant(secret: &[u8; 32], keys: &[&SecretKey], rd: &B32) -> Grant {
    let account = eip712::address_of_secret(secret).unwrap();
    let ks: Vec<GrantKey> =
        keys.iter().map(|sk| GrantKey { pubkey: sk.public_key(), share: 1, pop: sk.sign_pop(rd, &account) }).collect();
    let mut g = Grant {
        account,
        auth_version: 1,
        ref_block_number: 26_000_000,
        ref_block_hash: keccak256(b"ref block"),
        keys: ks,
        wallet_signature: [0; 65],
    };
    g.wallet_signature = eip712::sign(secret, &g.grant_hash(rd)).unwrap();
    g
}

pub fn header(day: u32, salt: &str) -> CycleHeader {
    let h = |s: &str| keccak256(format!("{day} {salt} {s}").as_bytes());
    CycleHeader {
        cycle_day: day,
        boundary: u64::from(day) * 86_400,
        tdh_rule_id: keccak256(b"rule"),
        cutoff_number: 26_165_481,
        cutoff_hash: h("cutoff"),
        cutoff_timestamp: u64::from(day) * 86_400 - 1,
        wallet_root: h("wallet root"),
        wallet_count: 11,
        identity_count: 10,
        total_tdh: 1_000_000,
        token_root: h("token root"),
        token_count: 5,
    }
}

/// A small network of one key per account: grants, a roster, the header of
/// the agreed cycle.
pub struct Fixture {
    pub nid: B32,
    pub rd: B32,
    pub keys: Vec<SecretKey>,
    pub grants: Vec<Grant>,
    pub roster: Roster,
    pub hdr: CycleHeader,
}

impl Fixture {
    pub fn new(weights: &[u64]) -> Self {
        let nid = keys::provisional::network_id();
        let rd = keys::provisional::registry_domain();
        let (mut keys, mut grants, mut entries) = (Vec::new(), Vec::new(), Vec::new());
        for (i, w) in weights.iter().enumerate() {
            let k = bls(&format!("key {i}"));
            let g = grant(&wallet(&format!("wallet {i}")), &[&k], &rd);
            entries.push(RosterEntry {
                key_id: k.public_key().key_id(),
                pubkey: k.public_key(),
                cid: keccak256(format!("cid {i}").as_bytes()),
                weight: *w,
                grant_hash: g.grant_hash(&rd),
            });
            keys.push(k);
            grants.push(g);
        }
        entries.sort_by_key(|e| e.key_id);
        let roster = Roster { cycle_day: DAY, weight_basis: [5; 32], entries };
        Fixture { nid, rd, keys, grants, roster, hdr: header(DAY, "agreed") }
    }

    pub fn root(&self) -> B32 {
        cycle_root(&self.hdr, &self.nid)
    }

    /// The FINAL certificate of the header's root signed by `signers`.
    pub fn certificate(&self, signers: &[usize]) -> Certificate {
        let root = self.root();
        let (roster_root, w) = self.roster.root().unwrap();
        let mut bitfield = vec![0u8; bitfield_len(self.roster.entries.len() as u32)];
        let (mut sigs, mut weight) = (Vec::new(), 0u64);
        for &i in signers {
            let k = &self.keys[i];
            let idx = self.roster.index_of(&k.public_key().key_id()).unwrap();
            set_bit(&mut bitfield, idx);
            sigs.push(raw_sign(k, &vote_digest(&self.nid, DAY, &root, SourceClass::OwnNode)));
            weight += self.roster.entries[idx].weight;
        }
        let refs: Vec<&Signature> = sigs.iter().collect();
        Certificate {
            cycle_day: DAY,
            header: self.hdr.clone(),
            weight_basis: self.roster.weight_basis,
            roster_root,
            roster_count: self.roster.entries.len() as u32,
            w,
            groups: vec![SignerGroup {
                source_class: SourceClass::OwnNode,
                bitfield,
                weight,
                aggregate: aggregate(&refs).unwrap(),
            }],
            signed_weight: weight,
            raw_signed_tdh: 0,
            raw_registered_tdh: 0,
            network_tdh: 1_000_000,
            signing_accounts: signers.len() as u32,
            flags: flags::FINAL,
            excluded_accounts: vec![],
        }
    }

    /// Key `i`'s SIGNED CycleReport reporting `history`.
    pub fn report(&self, i: usize, history: History) -> CycleReport {
        let body = CycleReportBody {
            status: CycleStatus::Signed,
            header: Some(self.hdr.clone()),
            source_class: Some(SourceClass::Verified),
            source_text: "rpc.example".into(),
            software_id: keccak256(b"release manifest"),
            implementations: implementations::RUST_CORE | implementations::PROGRAM_B,
            dual_run: DualRun::Agreed,
            history: Some(history),
            diagnostics: None,
            compute_millis: 700,
            continent: None,
            infrastructure: None,
            country: None,
            state: None,
            metro: None,
        };
        Report::sign(DAY, body, &self.keys[i], &self.nid).unwrap()
    }
}
