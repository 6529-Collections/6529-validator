//! B118: on a network that blocks Tor, rc.6's page never came up. The node
//! started its data source (the light client's first answers, through Tor)
//! and its network before the page; with every server timing out the start
//! failed and the process stopped, and the service manager started it again
//! for an hour. Here the node is wired in `validator run`'s order (the data
//! source's own start, the page, then the network) over fakes: Ethereum's
//! servers time out and Tor never connects. The page and the API answer
//! within seconds and say what the node waits for; the node keeps running
//! through every failed round, and catches up once the servers answer.

use node::{FileStore, KeystoreSigner, Node, NodeParams, Ports};
use node_api::ports::{
    AgreedImport, DataError, DataSource, DataStatus, HistoryState, InboundValidator, NetEvent, NetStatus, Network,
    PeerRef, Prepared, ServerStatus, SourceConnecting, SyncServer, TopicKind,
};
use node_api::status::StatusSnapshot;
use node_api::sync::{SyncAnswer, SyncRequest};
use node_api::types::WaitReason;
use node_api::{Clock, Config, DataDir, ManualClock, NetworkParams, PortError, B32};
use node_compute::{CycleData, DualCompute};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const NOW: u64 = 20_760 * 86_400 + 3_600;

/// Ethereum's beacon servers as a network that blocks Tor leaves them:
/// every round over the four times out, until `answering`.
struct Servers {
    answering: AtomicBool,
    rounds: AtomicU32,
}

struct TimingOut {
    servers: Arc<Servers>,
}

impl TimingOut {
    fn server_states(&self) -> Vec<ServerStatus> {
        let ok = self.servers.answering.load(Ordering::SeqCst);
        (0..4)
            .map(|i| ServerStatus {
                name: format!("beacon-{i}"),
                role: "beacon".into(),
                state: if ok { node_api::status::SERVER_OK } else { node_api::status::SERVER_SLOW }.into(),
                via_tor: true,
                last_error: (!ok).then(|| "transport: over Tor: no stream within 60 s".into()),
            })
            .collect()
    }
}

impl DataSource for TimingOut {
    type Input = CycleData;

    fn start(&self) -> Result<(), PortError> {
        Ok(())
    }

    fn poll(&self, now: u64) -> Result<DataStatus, PortError> {
        if !self.servers.answering.load(Ordering::SeqCst) {
            // A round over the servers takes a while, then fails.
            std::thread::sleep(Duration::from_millis(200));
            self.servers.rounds.fetch_add(1, Ordering::SeqCst);
            return Err(PortError::Unavailable(
                "checkpoint: 0 of the required 1 servers confirmed it; beacon-0: no stream within 60 s; asking \
                 again in 30 s"
                    .into(),
            ));
        }
        Ok(DataStatus {
            anchor: Some((24_000_000, [7; 32])),
            anchor_unix: Some(now),
            history: HistoryState::Empty,
            servers: self.server_states(),
            class: None,
            ..DataStatus::default()
        })
    }

    fn connecting(&self) -> Option<SourceConnecting> {
        if self.servers.answering.load(Ordering::SeqCst) {
            return None;
        }
        let rounds = self.servers.rounds.load(Ordering::SeqCst);
        Some(SourceConnecting {
            since_unix: NOW,
            tried: if rounds > 0 { 4 } else { 0 },
            of: 4,
            rounds,
            next_try_unix: (rounds > 0).then_some(NOW + 30),
            last_error: (rounds > 0).then(|| "no stream within 60 s".into()),
            why: (rounds > 0).then(|| "NO_ANSWER".into()),
        })
    }

    fn cycle_input(&self, _day: u32) -> Result<Prepared<CycleData>, DataError> {
        Err(DataError::Waiting(WaitReason::WaitingSource, "no beacon server answers".into()))
    }

    fn block_is_canonical(&self, _number: u64, _hash: &B32) -> Result<bool, PortError> {
        Err(PortError::Unavailable("no finalized anchor yet".into()))
    }

    fn latest_finalized(&self) -> Result<(u64, B32), PortError> {
        Err(PortError::Unavailable("no finalized anchor yet".into()))
    }

    fn history_state(&self) -> HistoryState {
        HistoryState::Empty
    }

    fn import_agreed(&self, _import: AgreedImport) -> Result<(), PortError> {
        Err(PortError::Unavailable("not in this test".into()))
    }

    fn confirm_agreed(&self, _day: u32, _reproduced: &B32) -> Result<(), node_api::ConfirmError> {
        Err(node_api::ConfirmError::Store { detail: "not in this test".into() })
    }

    /// What the source holds now, as the node reads it at every status:
    /// the final block once the servers answer.
    fn status(&self) -> DataStatus {
        DataStatus {
            anchor: self.servers.answering.load(Ordering::SeqCst).then_some((24_000_000, [7; 32])),
            anchor_unix: None,
            history: HistoryState::Empty,
            servers: self.server_states(),
            class: None,
            ..DataStatus::default()
        }
    }
}

/// A network whose Tor never connects: its start waits for Tor (as a home
/// node with `p2p.relays` does, up to three minutes), then runs with no peer.
struct TorBlocked {
    start_wait: Duration,
}

impl Network for TorBlocked {
    fn start(&self, _v: Arc<dyn InboundValidator>, _s: Arc<dyn SyncServer>) -> Result<(), PortError> {
        std::thread::sleep(self.start_wait);
        Ok(())
    }
    fn publish(&self, _topic: TopicKind, _ce: Vec<u8>) -> Result<(), PortError> {
        Err(PortError::Unavailable("no peer to publish to yet".into()))
    }
    fn request(&self, _peer: &PeerRef, _r: &SyncRequest, _t: Duration) -> Result<SyncAnswer, PortError> {
        Err(PortError::Unavailable("no peer".into()))
    }
    fn peers(&self) -> Vec<PeerRef> {
        vec![]
    }
    fn next_event(&self, max_wait: Duration) -> Option<NetEvent> {
        std::thread::sleep(max_wait.min(Duration::from_millis(50)));
        None
    }
    fn status(&self) -> NetStatus {
        NetStatus {
            tor_state: "BLOCKED".into(),
            tor_progress: Some("unable to connect to the internet".into()),
            tor_since_unix: Some(NOW),
            tor_percent: Some(0),
            tor_reason: Some(node_api::status::TOR_TIMEOUT.into()),
            tor_detail: Some("We seem to be offline".into()),
            ..NetStatus::default()
        }
    }
    fn shutdown(&self) {}
}

/// Sets the flag when dropped, a panic's unwinding included.
struct StopOnDrop<'a>(&'a AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn get_status(addr: SocketAddr, token: &str) -> (Duration, StatusSnapshot) {
    let t = Instant::now();
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let req = format!(
        "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {token}\r\nConnection: \
         close\r\n\r\n",
        addr.port()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut out = vec![];
    s.read_to_end(&mut out).unwrap();
    let took = t.elapsed();
    let end = out.windows(4).position(|w| w == b"\r\n\r\n").expect("a whole answer") + 4;
    let head = String::from_utf8_lossy(&out[..end]).into_owned();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    (took, serde_json::from_slice(&out[end..]).expect("a status"))
}

#[test]
fn the_page_answers_while_tor_is_blocked_and_the_servers_time_out_and_the_node_recovers() {
    let dir = std::env::temp_dir().join(format!("validator-page-first-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let data = DataDir::new(&dir);
    let config = Config::parse("mode = \"home\"\n").unwrap().validate().unwrap();
    let network = NetworkParams::mainnet();
    let clock = Arc::new(ManualClock::at(NOW));
    let servers = Arc::new(Servers { answering: AtomicBool::new(false), rounds: AtomicU32::new(0) });
    let ports = Ports {
        clock: clock.clone() as Arc<dyn Clock>,
        store: Arc::new(FileStore::open(&data.store()).unwrap()),
        signer: Arc::new(KeystoreSigner::open(&data, &config.config.keys, &network).unwrap()),
        data: TimingOut { servers: servers.clone() },
        compute: DualCompute,
        network: Arc::new(TorBlocked { start_wait: Duration::from_secs(4) }),
        comparator: None,
        chain_days: None,
    };
    let node = Node::new(NodeParams { network, config, data: data.clone(), devnet: None }, ports).unwrap();

    // `validator run`'s order: the data source's own start, the page, then
    // the network and the polls.
    let started = Instant::now();
    node.start_data().unwrap();
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let ui = node_ui::start(node_ui::UiParams { bind, lan: false, data: data.clone() }, node.status_api()).unwrap();
    let (addr, token) = (ui.local_addr, ui.admin_token().to_string());
    let stop = AtomicBool::new(false);

    std::thread::scope(|scope| {
        let run = scope.spawn(|| node.run(&stop));
        // A failed check below panics, and the scope then waits for the
        // node, which runs until `stop`: set it on the way out, so the test
        // fails with its message (rc.10's macOS run waited 55 minutes).
        let _stop = StopOnDrop(&stop);

        // While the network start still waits for Tor: the page answers at
        // once and says Tor is blocked and why, and Ethereum's servers are
        // being asked.
        let (took, s) = get_status(addr, &token);
        assert!(started.elapsed() < Duration::from_secs(3), "the page is up within seconds");
        assert!(took < Duration::from_secs(2), "an answer within seconds, not {took:?}");
        let c = s.data.connecting.as_ref().expect("Ethereum is still being reached");
        assert_eq!((c.of, c.since_unix), (4, NOW));
        std::thread::sleep(Duration::from_millis(1_500));
        let (_, s) = get_status(addr, &token);
        assert_eq!(s.tor.state, "BLOCKED", "the refresher keeps the status live while the network starts");
        assert_eq!(s.tor.reason.as_deref(), Some("TIMEOUT"));
        assert_eq!(s.tor.since_unix, Some(NOW));
        assert_eq!(s.tor.attempts.len(), 1);
        assert_eq!((s.tor.attempts[0].way.as_str(), s.tor.attempts[0].state.as_str()), ("relays", "failed"));
        assert_eq!(s.net.peers, 0);
        assert!(!run.is_finished(), "the node runs while its network starts");

        // Round after round fails; the node keeps running and the page
        // keeps answering, with each server's last outcome by name. The
        // page is what is waited for: the source counts a round before the
        // node has taken it in (rc.10's macOS run read "rounds: 2" there).
        let deadline = Instant::now() + Duration::from_secs(30);
        let s = loop {
            assert!(Instant::now() < deadline, "the polls go on");
            assert!(!run.is_finished(), "a failed round does not stop the node");
            clock.advance(31);
            std::thread::sleep(Duration::from_millis(300));
            let (took, s) = get_status(addr, &token);
            assert!(took < Duration::from_secs(2), "an answer within seconds, not {took:?}");
            if s.data.connecting.as_ref().is_some_and(|c| c.rounds >= 3) {
                break s;
            }
        };
        let c = s.data.connecting.as_ref().expect("still reaching Ethereum");
        assert_eq!((c.tried, c.of), (4, 4));
        assert!(servers.rounds.load(Ordering::SeqCst) >= c.rounds, "{c:?}");
        assert_eq!(s.data.servers.len(), 4, "each server by name, live from the source");
        assert!(s.data.servers.iter().all(|x| x.state == "SLOW" && x.last_error.is_some()), "{:?}", s.data.servers);

        // The servers answer: the next poll brings the anchor, and the
        // connecting view is gone.
        servers.answering.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            clock.advance(31);
            std::thread::sleep(Duration::from_millis(300));
            let (_, s) = get_status(addr, &token);
            if s.data.anchor_number == Some(24_000_000) {
                assert!(s.data.connecting.is_none());
                assert!(s.data.servers.iter().all(|x| x.state == "OK"));
                break;
            }
            assert!(Instant::now() < deadline, "the node catches up once the servers answer");
        }
        assert!(!run.is_finished());
        stop.store(true, Ordering::SeqCst);
        let result = run.join().unwrap();
        assert!(result.is_ok(), "{result:?}");
    });
    ui.stop();
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}
