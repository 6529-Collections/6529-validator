//! A live check of the random mix of Ethereum servers (D154): the node's
//! default execution and beacon servers, read through the validator's own
//! transport (directly, or through the built-in Tor client) the way the
//! node reads them, for a number of minutes, with each server's share of
//! the requests printed at the end.
//!
//! ```text
//! cargo run --release -p node-outbound --example server_mix -- --route tor --minutes 10
//! ```
//!
//! `--execution name=url,...` reads other execution servers instead, such
//! as one that refuses large batches, to see the batch size it settles on.
//!
//! Each round syncs the light client from the release checkpoint, then
//! runs the checked scan over the `--blocks` blocks below its finalized
//! block: headers linked to the anchor, receipts and transactions checked
//! against their roots. The clients are built as the node builds them
//! (`node-compute`'s `build_clients`): 15 calls a second and batches of 25
//! per execution server, 6 workers. Requests carry the validator's generic
//! User-Agent, as the node's do.

use eth::anchor::{now_unix, LightClientAnchor};
use eth::beacon::{BeaconClient, BeaconEndpoint};
use eth::{CheckpointConfig, Endpoint, MemorySink, RetryPolicy, RpcClient, ScanConfig, Scanner, Transport};
use node_api::config::{ServerRole, ServerSpec};
use node_outbound::{OutboundTransport, RoutePolicy, TorHttp, TorHttpSettings};
use p2p::tor::{Tor, TorSettings};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Args {
    route: String,
    minutes: f64,
    blocks: u64,
    tor_dir: String,
    /// Execution servers instead of the defaults.
    execution: Vec<ServerSpec>,
}

fn args() -> Result<Args, String> {
    let mut a = Args {
        route: "direct".into(),
        minutes: 10.0,
        blocks: 300,
        tor_dir: std::env::temp_dir().join("server-mix-arti").display().to_string(),
        execution: ServerSpec::public_defaults(ServerRole::Execution),
    };
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let mut v = || it.next().ok_or_else(|| format!("{k} needs a value"));
        match k.as_str() {
            "--route" => a.route = v()?,
            "--minutes" => a.minutes = v()?.parse().map_err(|_| "--minutes N".to_string())?,
            "--blocks" => a.blocks = v()?.parse().map_err(|_| "--blocks N".to_string())?,
            "--tor-dir" => a.tor_dir = v()?,
            "--execution" => {
                let list: Vec<String> = v()?.split(',').map(str::to_string).collect();
                a.execution = ServerSpec::parse_list(&list)?;
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if a.route != "direct" && a.route != "tor" {
        return Err("--route direct or tor".into());
    }
    Ok(a)
}

fn main() {
    if let Err(e) = run() {
        eprintln!("server_mix: {e}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let a = args()?;
    let tor_on = a.route == "tor";
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let http = if tor_on {
        let mut ts = TorSettings::in_dir(&a.tor_dir);
        ts.trust_all_file_permissions = true;
        let tor = {
            let _g = rt.enter();
            Tor::new(&ts).map_err(|e| e.to_string())?
        };
        let t0 = Instant::now();
        rt.block_on(async { tokio::time::timeout(Duration::from_secs(900), tor.bootstrap()).await })
            .map_err(|_| "Tor did not bootstrap within 15 minutes".to_string())?
            .map_err(|e| e.to_string())?;
        eprintln!("Tor bootstrapped in {:.1} s", t0.elapsed().as_secs_f64());
        Some(TorHttp::new(tor, TorHttpSettings::default()))
    } else {
        None
    };
    let policy = RoutePolicy { tor_ethereum: tor_on, tor_fetches: tor_on, direct: vec![] };
    let transport: Arc<dyn Transport> = Arc::new(OutboundTransport::new(policy, http));

    let exec: Vec<Endpoint> = a
        .execution
        .iter()
        .map(|s| Endpoint::new(&s.name, &s.url).with_rate(15.0).with_batch(25).with_timeout(Duration::from_secs(90)))
        .collect();
    let rpc = RpcClient::new(transport.clone(), exec, RetryPolicy::default()).map_err(|e| e.to_string())?;
    let beacon_eps =
        ServerSpec::public_defaults(ServerRole::Beacon).iter().map(|s| BeaconEndpoint::new(&s.name, &s.url)).collect();
    let beacon = BeaconClient::new(transport, beacon_eps).map_err(|e| e.to_string())?;

    let cp = node_api::release::RELEASE_CHECKPOINT.ok_or("this release has no checkpoint")?;
    let root = lightclient::json::hex_bytes::<32>(cp.root).map_err(|e| format!("the release checkpoint: {e:?}"))?;
    let mut lc = LightClientAnchor::bootstrap(&beacon, &CheckpointConfig { root, min_confirmations: 1 }, now_unix())
        .map_err(|e| e.to_string())?;

    let mut cfg = ScanConfig::mainnet();
    cfg.workers = 6;
    let started = Instant::now();
    let deadline = started + Duration::from_secs_f64(a.minutes * 60.0);
    let (mut rounds, mut blocks, mut failed) = (0u64, 0u64, 0u64);
    while Instant::now() < deadline {
        rounds += 1;
        let t0 = Instant::now();
        let anchor = match lc.sync(&beacon, now_unix()) {
            Ok(x) => x,
            Err(e) => {
                failed += 1;
                eprintln!("round {rounds}: the light client did not sync: {e}");
                std::thread::sleep(Duration::from_secs(10));
                continue;
            }
        };
        let applied =
            lc.finality_reports().iter().filter(|r| r.contains("applied") || r.contains("nothing new")).count();
        let scanner = Scanner::new(&rpc, cfg.clone()).map_err(|e| e.to_string())?;
        let from = anchor.number() + 1 - a.blocks;
        match scanner.scan(&mut MemorySink::default(), &anchor, from, anchor.number()) {
            Ok(r) => {
                blocks += r.stats.blocks;
                eprintln!(
                    "round {rounds}: anchor {}, {applied} of {} finality updates verified, {} blocks checked in {:.1} s",
                    anchor.number(),
                    beacon.len(),
                    r.stats.blocks,
                    t0.elapsed().as_secs_f64()
                );
            }
            Err(e) => {
                failed += 1;
                eprintln!("round {rounds}: the scan failed: {e}");
            }
        }
    }

    let s = rpc.stats();
    let total: u64 = (0..rpc.len()).map(|i| rpc.share(i).requests).sum();
    println!(
        "route {}: {:.1} minutes, {rounds} rounds ({failed} failed), {blocks} blocks checked; {} requests, {} calls, \
         {} retries, {} batches shrunk, {} refused while cooling down",
        a.route,
        started.elapsed().as_secs_f64() / 60.0,
        s.requests,
        s.calls,
        s.retries,
        s.shrunk,
        s.cooled
    );
    println!("| Server | Requests | Share | Calls answered | Failures | Batch |");
    println!("| --- | ---: | ---: | ---: | ---: | ---: |");
    for i in 0..rpc.len() {
        let sh = rpc.share(i);
        println!(
            "| {} | {} | {:.1}% | {} | {} | {} |",
            rpc.endpoint(i).name,
            sh.requests,
            100.0 * sh.requests as f64 / total.max(1) as f64,
            sh.calls,
            sh.failures,
            sh.batch
        );
    }
    Ok(())
}
