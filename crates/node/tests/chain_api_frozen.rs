//! A frozen snapshot for recordings (`validator run --api-frozen-snapshot`,
//! `node::chain_engine::frozen`): API mode over a stopped node's chain as
//! it stands, from a private copy, the data dir never written; ready at
//! the copy's finalized block with API mode's own files, every answer
//! marked frozen, no transaction taken; refused beside a running node, a
//! validator key, a configuration naming a peer, a missing or unstarted
//! store, a port in use, too little room or a copy folder it didn't make.

mod common;

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chain_block::testing::{self, Keyed, NID};
use chain_tx::schedule::encode_schedule_file;
use common::*;
use node::chain_engine::frozen;
use node::chain_engine::run::{self, chain_dir, devnet_genesis_dir, ChainRun, ChainSetup};
use node::chain_engine::start::{ChainOnNode, NodeFacts};
use node::KeystoreSigner;
use node_api::config::KeysSection;
use node_api::{Clock, Config, DataDir, ManualClock, Mode};

/// A devnet data folder whose chain genesis is the test chain's.
fn chain_data(tag: &str) -> DataDir {
    let root: PathBuf = temp_root(&format!("{tag}-frozen"));
    let data = DataDir::new(root);
    let dir = devnet_genesis_dir(&data);
    std::fs::create_dir_all(&dir).unwrap();
    let hex: String = NID.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(dir.join("network-id"), format!("0x{hex}\n")).unwrap();
    std::fs::write(dir.join("roster"), testing::roster_file_in(&devnet().registry_domain)).unwrap();
    let sched = testing::sched(vec![]);
    std::fs::write(dir.join("schedule"), encode_schedule_file(&sched.entries()[..1]).unwrap()).unwrap();
    data
}

fn open(data: &DataDir) -> Arc<ChainRun> {
    open_at(data, 1_794_096_000)
}

fn open_at(data: &DataDir, now: u64) -> Arc<ChainRun> {
    let net = devnet();
    let signer = Arc::new(KeystoreSigner::open(data, &KeysSection::default(), &net).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::at(now));
    Arc::new(run::open(ChainSetup {
        network: net,
        data: data.clone(),
        clock,
        facts: NodeFacts { registry_domain: [3; 32], has_keys: false },
        signer,
        net: None,
        outlets: None,
        sync: None,
        on_thread: None,
        on_running: None,
        bls: Some(Arc::new(Keyed)),
        before_open: None,
        releases: None,
        devnet: None,
        checkpoint: None,
    }))
}

/// A frozen start of `data` under `parent` on any port, with room, no stop
/// asked, and its lines kept in `said`.
fn serve(
    data: &DataDir,
    parent: &Path,
    stop: &AtomicBool,
    said: &Mutex<Vec<String>>,
) -> Result<frozen::Frozen, String> {
    serve_on(data, parent, "127.0.0.1:0".parse().unwrap(), stop, said)
}

fn serve_on(
    data: &DataDir,
    parent: &Path,
    listen: std::net::SocketAddr,
    stop: &AtomicBool,
    said: &Mutex<Vec<String>>,
) -> Result<frozen::Frozen, String> {
    let network = devnet();
    let room = |_: &Path| Some(u64::MAX);
    let say = |l: &str| said.lock().unwrap().push(l.to_string());
    frozen::serve(frozen::Setup {
        network: &network,
        data,
        parent,
        listen,
        free_bytes: &room,
        stop,
        say: &say,
        bls: Some(Arc::new(Keyed)),
    })
}

/// One request's raw bytes: its status, its headers (names lower case)
/// and its body's bytes.
fn exchange(addr: std::net::SocketAddr, raw: &[u8]) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(raw).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    let end = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let text = String::from_utf8_lossy(&out[..end]).into_owned();
    let mut lines = text.lines();
    let status = lines.next().unwrap()[9..12].parse().unwrap();
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    (status, headers, out.split_off(end + 4))
}

/// [`exchange`], its body read as JSON.
fn send(addr: std::net::SocketAddr, raw: &[u8]) -> (u16, Vec<(String, String)>, serde_json::Value) {
    let (status, headers, body) = exchange(addr, raw);
    (status, headers, serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null))
}

fn ask(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, Vec<(String, String)>, serde_json::Value) {
    let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    raw.extend_from_slice(body);
    send(addr, &raw)
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

/// Every folder and file under `dir`, each file with its bytes.
fn files(dir: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                out.insert(p.clone(), None);
                stack.push(p);
            } else {
                out.insert(p.clone(), Some(std::fs::read(&p).unwrap()));
            }
        }
    }
    out
}

/// `data`'s files once a stopped run's last writes settled: two reads
/// alike, apart.
fn settled(data: &DataDir) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut before = files(data.root());
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let again = files(data.root());
        if again == before || Instant::now() > until {
            return before;
        }
        before = again;
    }
}

#[test]
fn a_frozen_snapshot_serves_a_stopped_nodes_copy_and_never_writes_the_data_dir() {
    // A chain run with API mode, as a gateway node runs, to its first
    // state: what it served is what the snapshot must serve.
    let data = chain_data("serves");
    let run = open(&data);
    let mode = run.api_mode(&data, "127.0.0.1:0".parse().unwrap(), false, Vec::new()).unwrap();
    run.begin();
    let until = Instant::now() + Duration::from_secs(60);
    let mut live = serde_json::Value::Null;
    while Instant::now() < until {
        let (_, _, s) = ask(mode.server.addr(), "GET", "/v1/status", b"");
        if !s["data"]["finalized"].is_null() {
            live = s;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(matches!(run.chain(), ChainOnNode::Running { .. }), "the chain runs: {live}");
    let parent = TempRoot::new("frozen-parent");
    let (stop, said) = (AtomicBool::new(false), Mutex::new(Vec::new()));
    // A node running on the data dir: refused, nothing copied.
    let e = serve(&data, &parent, &stop, &said).err().unwrap();
    assert!(e.contains("a validator is running on"), "{e}");
    assert!(std::fs::read_dir(&parent).unwrap().next().is_none());
    // Stopped: the data dir at a mark. The live node counts its requests.
    let (_, _, live) = ask(mode.server.addr(), "GET", "/v1/status", b"");
    assert!(live["data"]["requests"].as_u64().is_some_and(|n| n >= 2), "{live}");
    drop(mode);
    drop(run);
    let before = settled(&data);
    assert!(before.keys().any(|p| p.starts_with(chain_dir(&data).join("api"))), "API mode's files to serve");
    // A copy a dead process left, removed at the start, and said.
    let stale = parent.join(format!("{}4000000000", frozen::COPY_PREFIX));
    std::fs::create_dir_all(stale.join("chain")).unwrap();
    std::fs::write(stale.join("chain").join("left"), b"left by a crash").unwrap();
    let served = serve(&data, &parent, &stop, &said).expect("a frozen snapshot of the stopped chain");
    assert!(!stale.exists(), "the dead process's copy is gone");
    assert!(said.lock().unwrap().iter().any(|l| l.contains("Removed") && l.contains("4000000000")));
    assert_eq!(served.copy(), parent.join(format!("{}{}", frozen::COPY_PREFIX, std::process::id())));
    let addr = served.server.addr();
    // Ready at once, at the stopped node's finalized block, its feed and
    // day memberships as the node kept them.
    let get_status = b"GET /v1/status HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n";
    let (code, h, first) = exchange(addr, get_status);
    let st: serde_json::Value = serde_json::from_slice(&first).unwrap();
    assert_eq!(code, 200, "{st}");
    let d = &st["data"];
    assert!(["requests", "submitted", "relayed"].iter().all(|c| d.get(c).is_none()), "no counters: {st}");
    assert_eq!((d["ready"].clone(), d["frozen"].clone()), (serde_json::json!(true), serde_json::json!(true)));
    assert_eq!(d["snapshot"]["height"], served.height);
    assert_eq!(d["snapshot"]["height"], live["data"]["finalized"]["height"]);
    assert_eq!(d["snapshot"]["root"], live["data"]["finalized"]["root"], "the stopped node's finalized block");
    assert_eq!(d["head"]["root"], d["finalized"]["root"], "the head pinned to the finalized block");
    assert_eq!(
        (d["feed"].clone(), d["membershipDays"].clone()),
        (live["data"]["feed"].clone(), live["data"]["membershipDays"].clone())
    );
    assert!(d["snapshot"]["appStateRoot"].as_str().is_some_and(|r| r.len() == 66));
    let height = served.height.to_string();
    let frozen_of = |h: &[(String, String)]| header(h, "x-6529-frozen").map(str::to_string);
    assert_eq!(frozen_of(&h), Some(height.clone()));
    assert_eq!(header(&h, "cache-control"), Some("no-store"));
    assert!(header(&h, "access-control-expose-headers").is_some_and(|v| v.contains("X-6529-Frozen")));
    // Every answer says so: a read's, an error's, a refused submit's, and
    // the listener's own refusal of a request it can't read.
    let (code, h, ids) = ask(addr, "GET", "/v1/identities", b"");
    assert_eq!((code, ids["data"].clone(), frozen_of(&h)), (200, serde_json::json!([]), Some(height.clone())));
    assert_eq!(header(&h, "cache-control"), Some("no-store"));
    let (code, h, _) = ask(addr, "GET", "/v1/nothing", b"");
    assert_eq!((code, frozen_of(&h)), (404, Some(height.clone())));
    let (code, h, _) = ask(addr, "GET", &format!("/v1/identities?height={}", served.height + 1), b"");
    assert_eq!((code, frozen_of(&h)), (409, Some(height.clone())), "nothing past the snapshot");
    let (code, h, refused) = ask(addr, "POST", "/v1/submit", b"{}");
    assert_eq!((code, frozen_of(&h)), (503, Some(height.clone())));
    assert_eq!(refused["error"]["code"], "frozen");
    let (code, h, _) = send(addr, b"NOT HTTP\r\n\r\n");
    assert_eq!((code, frozen_of(&h)), (400, Some(height.clone())));
    // After all of those, the status a recording replays: the same bytes.
    let (code, _, again) = exchange(addr, get_status);
    assert_eq!((code, String::from_utf8_lossy(&again)), (200, String::from_utf8_lossy(&first)));
    // Stopped: the copy goes, and the data dir is as it was, its folders
    // and its files byte for byte.
    let copy = served.copy().to_path_buf();
    drop(served);
    assert!(!copy.exists(), "the copy is removed at the stop");
    assert_eq!(files(data.root()), before, "the data dir was never written");
    // Served again, as a replay serves it: a fresh copy, the same status.
    let again = serve(&data, &parent, &stop, &said).expect("the stopped chain served again");
    let (code, _, replayed) = exchange(again.server.addr(), get_status);
    assert_eq!((code, String::from_utf8_lossy(&replayed)), (200, String::from_utf8_lossy(&first)));
    drop(again);
    assert!(!copy.exists() && files(data.root()) == before, "removed again, the data dir untouched");
}

#[test]
fn frozen_profiles_restore_only_the_finalized_day_from_the_private_copy() {
    use chain_block::testing::{tdh_day_of, tdh_lists, Body, Chain, N0};
    use chain_node::engine::daily::{days::OwnDays, OwnDay};
    use chain_node::engine::{import::Copy, Engine, Out};
    use chain_node::sm::forkchoice::{ChainCheckpoint, Saved};
    use chain_node::store::disk::DiskStore;
    use chain_node::store::Store;
    let data = chain_data("profiles");
    let net = devnet();
    let genesis =
        chain_node::genesis::load_dir(&devnet_genesis_dir(&data), &net.network_id, &net.registry_domain, &Keyed)
            .unwrap();
    let now = genesis.schedule.slot_start_ms(5).unwrap() / 1000;
    let store_dir = genesis.store_dir(&chain_dir(&data));
    let store = DiskStore::open(&store_dir).unwrap();
    let own = Arc::new(OwnDays::open(store_dir.join("days"), N0).unwrap());
    let relative = Path::new("api").join("tdh-profiles");
    let index = chain_dir(&data).join(&relative);
    own.keep_profiles(index.clone()).unwrap();
    let (mut engine, _) = Engine::<DiskStore, u8>::open(
        store,
        &genesis.anchor,
        genesis.schedule.clone(),
        Arc::new(Keyed),
        own.clone(),
        0,
    )
    .unwrap();
    let mut chain = Chain::anchored(genesis.schedule, genesis.anchor);
    for (day, slot) in [(N0, 1), (N0 + 1, 5)] {
        let item = tdh_day_of(&mut chain, day);
        own.put(OwnDay { item, lists: tdh_lists() }).unwrap();
        let block = chain.build(slot, Body { system: vec![item.system_item()], ..Body::default() });
        chain.apply(&block);
        let copy = Copy { bytes: block.block.encode(), from: 1, received_ms: 1000 };
        let out = engine.receive(copy, slot, &mut |_| {}).unwrap();
        assert!(out.iter().any(|o| matches!(o, Out::Checked { root, .. } if root == &block.root())));
        engine.keep(&block.root(), slot).unwrap();
        engine.set_head(&block.root()).unwrap();
        if day == N0 {
            // The fixture drives the engine directly. Also persist the
            // matching fork-choice record that an ordinary driver writes
            // before finalization. Slot 2 is empty, so epoch 1 points at
            // its slot-1 ancestor, never at the later selected block.
            let cp = ChainCheckpoint { epoch: 1, root: block.root() };
            let saved = Saved {
                justified: cp,
                finalized: cp,
                unrealized_justified: cp,
                unrealized_finalized: cp,
                time_ms: now * 1000,
                marks: None,
            };
            engine.store_mut().put_saved(&saved).unwrap();
            engine.finalize(&block.root()).unwrap();
        }
    }
    let until = Instant::now() + Duration::from_secs(10);
    while own.profiles(N0).is_none() {
        assert!(Instant::now() < until, "expected a finalized daily profile snapshot");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(own.profiles(N0 + 1).is_none());
    let source = own.profiles(N0).unwrap().source;
    drop(engine);
    drop(own);
    let before = files(data.root());
    let name = std::fs::read_dir(&index).unwrap().next().unwrap().unwrap().file_name();
    let path = index.join(&name);
    let bytes = std::fs::read(path).unwrap();
    let parent = TempRoot::new("frozen-profile-parent");
    let served = serve(&data, &parent, &AtomicBool::new(false), &Mutex::default()).unwrap();
    assert_eq!(served.height, 1);
    let addr = served.server.addr();
    let url = |day| format!("/v1/tdh/days/{day}/profiles");
    let (code, headers, page) = ask(addr, "GET", &url(N0), b"");
    assert_eq!(code, 200, "{page}");
    assert_eq!(header(&headers, "x-6529-frozen"), Some("1"));
    assert_eq!(page["data"]["source"]["height"], source.height);
    assert_eq!(page["data"]["source"]["root"], chain_tx::hash::hex(&source.root));
    let (code, _, missing) = ask(addr, "GET", &url(N0 + 1), b"");
    assert_eq!(code, 503, "the selected head is not final: {missing}");
    assert_eq!(missing["error"]["code"], "snapshot_unavailable");
    assert_eq!(std::fs::read(served.copy().join("chain").join(relative).join(name)).unwrap(), bytes);
    drop(served);
    assert_eq!(files(data.root()), before);

    // An ordinary API restart over the original stopped store must select
    // exactly the same application, even while it follows the later head.
    let run = open_at(&data, now);
    let live = run.api_mode(&data, "127.0.0.1:0".parse().unwrap(), false, Vec::new()).unwrap();
    run.begin();
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(stop) = run.chain().stopped() {
            panic!("ordinary API restart stopped: {}", stop.detail);
        }
        let (code, headers, got) = ask(live.server.addr(), "GET", &url(N0), b"");
        if code == 200 {
            assert_eq!(header(&headers, "x-6529-frozen"), None);
            assert_eq!(got["data"], page["data"]);
            break;
        }
        assert!(code == 503 && Instant::now() < until, "ordinary API restart: {code} {got}");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(ask(live.server.addr(), "GET", &url(N0 + 1), b"").0, 503);
}

#[test]
fn a_frozen_snapshot_refuses_what_it_cant_serve_in_one_line() {
    let (stop, said) = (AtomicBool::new(false), Mutex::new(Vec::new()));
    let parent = TempRoot::new("frozen-refuses-parent");
    // A peer in the configuration, a key in the data dir.
    let data = chain_data("refuses");
    let rack = |p2p: &str| {
        Config::parse(&format!("network = \"devnet\"\nmode = \"rack\"\n[tor]\nenabled = false\n[p2p]\n{p2p}\n"))
            .unwrap()
    };
    assert_eq!(frozen::refusals(&rack(""), &data), Vec::<String>::new());
    let why = frozen::refusals(&rack("listen = [\"/ip4/192.0.2.1/tcp/9000\"]"), &data);
    assert!(why.len() == 1 && why[0].starts_with("p2p.listen"), "{why:?}");
    for key in ["ab.keystore.json", "cd.secret"] {
        let d = chain_data(&format!("refuses-{key}"));
        std::fs::create_dir_all(d.keys()).unwrap();
        std::fs::write(d.keys().join(key), b"{}").unwrap();
        let why = frozen::refusals(&rack(""), &d);
        assert!(why.len() == 1 && why[0].contains("holds a validator key"), "{key}: {why:?}");
    }
    assert_eq!(frozen::refusals(&Config::defaults(Mode::Home), &data).len(), 2, "the release's peers and Tor's");
    // Too little room, in one line naming the temporary folder's setting.
    let low = frozen::room(Some(100 << 20), 50 << 20, Path::new("/tmp-parent"), Path::new("/data/chain")).unwrap_err();
    assert!(low.contains("100 MB free") && low.contains("needs 50 MB") && low.contains("TMPDIR"), "{low}");
    assert!(frozen::room(None, 50 << 20, Path::new("/p"), Path::new("/s")).is_ok());
    // No chain at all; a genesis but no store; a store never started.
    let empty_root = TempRoot::new("frozen-empty");
    let empty = DataDir::new(empty_root.to_path_buf());
    std::fs::create_dir_all(empty.root()).unwrap();
    assert!(serve(&empty, &parent, &stop, &said).err().unwrap().contains("holds no chain to serve"));
    let e = serve(&data, &parent, &stop, &said).err().unwrap();
    assert!(e.contains("holds no chain store for this network's genesis"), "{e}");
    let run = open(&data);
    let g = run.chain().genesis().cloned().expect("the genesis checked");
    drop(run);
    let store = g.store_dir(&chain_dir(&data));
    drop(chain_node::store::disk::DiskStore::open(&store).unwrap());
    let e = serve(&data, &parent, &stop, &said).err().unwrap();
    assert!(e.contains("its store was never started"), "{e}");
    // A port in use, found before any copy.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let e = serve_on(&data, &parent, taken.local_addr().unwrap(), &stop, &said).err().unwrap();
    assert!(e.contains("can't listen"), "{e}");
    // A copy folder already there (made by someone else, or a link):
    // refused, and left alone.
    let own = parent.join(format!("{}{}", frozen::COPY_PREFIX, std::process::id()));
    std::fs::create_dir_all(&own).unwrap();
    let e = serve(&data, &parent, &stop, &said).err().unwrap();
    assert!(e.contains("exists already"), "{e}");
    assert!(own.exists());
    std::fs::remove_dir_all(&own).unwrap();
    // A temporary folder inside the data dir.
    let inside = data.root().join("tmp");
    std::fs::create_dir_all(&inside).unwrap();
    let e = serve(&data, &inside, &stop, &said).err().unwrap();
    assert!(e.contains("is inside the data dir"), "{e}");
    assert!(std::fs::read_dir(&inside).unwrap().next().is_none(), "nothing left inside");
    // A stop asked during the copy: stopped, and its folder gone.
    let stopped = AtomicBool::new(true);
    let e = serve(&data, &parent, &stopped, &said).err().unwrap();
    assert!(e.contains("stopped (Ctrl-C) while copying; the copy is removed"), "{e}");
    assert!(!own.exists(), "a stopped copy leaves no folder");
}
