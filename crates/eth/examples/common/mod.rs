//! Public servers and the light client for the examples and the live test.
#![allow(dead_code)] // each example uses part of this module

use eth::anchor::{check_checkpoint, now_unix, LightClientAnchor};
use eth::beacon::{BeaconClient, BeaconEndpoint};
use eth::{CheckpointConfig, Endpoint, FinalizedAnchor, HttpTransport, RetryPolicy, RpcClient};
use std::sync::Arc;
use std::time::Duration;

/// The rate this client allows itself on each server, in calls a
/// second: `ETH_RPC_RATE`, default 25.
fn rate() -> f64 {
    std::env::var("ETH_RPC_RATE").ok().and_then(|r| r.parse().ok()).unwrap_or(25.0)
}

/// Public execution servers or the comma-separated `ETH_RPC` list.
pub fn rpc_endpoints() -> Vec<Endpoint> {
    if let Ok(list) = std::env::var("ETH_RPC") {
        return list
            .split(',')
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .enumerate()
            .map(|(i, u)| Endpoint::new(format!("rpc{i}"), u).with_rate(rate()).with_batch(25))
            .collect();
    }
    [
        ("senseinode", "https://eth.senseinode.com"),
        ("bloxroute", "https://eth.rpc.blxrbdn.com"),
        ("polkachu", "https://ethereum-rpc.polkachu.com"),
        ("6529", "https://eth.validator.6529.io/rpc"),
    ]
    .into_iter()
    .map(|(name, url)| {
        Endpoint::new(name, url)
            .with_rate(rate())
            .with_batch(25)
            .with_timeout(Duration::from_secs(90))
            .with_header_method()
    })
    .collect()
}

/// Public beacon servers or the comma-separated `ETH_BEACON` list.
pub fn beacon_endpoints() -> Vec<BeaconEndpoint> {
    if let Ok(list) = std::env::var("ETH_BEACON") {
        return list
            .split(',')
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .enumerate()
            .map(|(i, u)| BeaconEndpoint::new(format!("beacon{i}"), u))
            .collect();
    }
    vec![
        BeaconEndpoint::new("lodestar", "https://lodestar-mainnet.chainsafe.io"),
        BeaconEndpoint::new("6529-beacon", "https://eth.validator.6529.io/beacon"),
    ]
}

pub fn transport() -> Arc<HttpTransport> {
    Arc::new(HttpTransport::new())
}

pub fn rpc(transport: Arc<HttpTransport>) -> RpcClient {
    RpcClient::new(transport, rpc_endpoints(), RetryPolicy::default()).expect("endpoints")
}

pub fn beacon(transport: Arc<HttpTransport>) -> BeaconClient {
    BeaconClient::new(transport, beacon_endpoints()).expect("endpoints")
}

/// Both beacon servers must confirm the root you supply.
pub fn checkpoint() -> CheckpointConfig {
    let hex = std::env::var("ETH_CHECKPOINT").expect("set ETH_CHECKPOINT to a trusted finalized beacon block root");
    let root = lightclient::json::hex_bytes::<32>(hex.trim()).expect("ETH_CHECKPOINT is a 32-byte hex root");
    CheckpointConfig { root, min_confirmations: 2 }
}

/// Runs the light client from the checkpoint to the latest finality.
pub fn anchor(beacon: &BeaconClient) -> FinalizedAnchor {
    let cfg = checkpoint();
    let check = check_checkpoint(beacon, &cfg).expect("the checkpoint is confirmed");
    eprintln!("checkpoint 0x{} confirmed by {} beacon servers", eth::beacon::hex(&cfg.root), check.confirmed);
    for c in &check.conflicts {
        eprintln!("  CONFLICT: {c}");
    }
    let now = now_unix();
    let mut lc = LightClientAnchor::bootstrap(beacon, &cfg, now).expect("bootstrap");
    let a = lc.sync(beacon, now).expect("light-client sync");
    for r in lc.finality_reports() {
        eprintln!("  finality: {r}");
    }
    if let eth::AnchorSource::LightClient { beacon_slot, beacon_root } = a.source() {
        eprintln!(
            "anchor: block {} {} (light client: finalized beacon slot {beacon_slot}, root 0x{})",
            a.number(),
            a.hash(),
            eth::beacon::hex(&beacon_root)
        );
    }
    a
}
