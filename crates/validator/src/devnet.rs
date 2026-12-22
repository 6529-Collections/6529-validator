//! `validator devnet init|run` (ARCHITECTURE.md, sections 9.4 and 13.1): a
//! local network of validators with its own network ID, a fast clock, and
//! replayed cycles.
//!
//! `devnet init --dir DIR` writes:
//!
//! - `DIR/devnet.toml`, the genesis every node reads: the clock's epoch
//!   (`now + --start-in`), the cycles replayed, the test identities with
//!   their test wallets and ranks, and the nodes (listen
//!   `/ip4/127.0.0.1/tcp/<base-port + i>`, UI `127.0.0.1:<base-port - 1000 +
//!   i>`, the peer ID of each node's stable identity; `node-0` bootstraps);
//! - `DIR/node-<i>/`, one data directory per node: `config.toml` (devnet,
//!   rack, Tor and the comparison off, `[devnet] genesis = "../devnet.toml"`,
//!   its index and faults), the keystore password, the peer identity, one
//!   validator key per test identity it holds, the test wallets' secrets in
//!   `devnet/` (test wallets only: they hold nothing anywhere else), and the
//!   grant book with every identity's grant, signed by its test wallet with
//!   refBlock B of `first_day - 1`.
//!
//! Identity `j` (rank `j + 1`) is held by node `j mod nodes`.
//! `--clone-key FROM:TO` copies node FROM's keys to node TO with an empty
//! signer state (P53 VR6's mistake, for the double-vote scenario).
//!
//! `devnet run --dir DIR` starts every node as a child process (`validator
//! run --data-dir DIR/<node> --no-browser`, output in
//! `DIR/<node>/logs/devnet-run.out`), prints a line whenever a node's cycle
//! changes state, and stops them on Ctrl-C.

use crate::cli::Parsed;
use crate::common::{self, Fail, Res};
use node_api::config::{Config, DevnetSection, Mode, NetworkChoice, CONFIG_HEADER};
use node_api::devnet::{Bundles, DevnetFaults, DevnetIdentity, DevnetNode, DEVNET_FORMAT};
use node_api::hex::{h, h32};
use node_api::ports::{BookKind, Signer, Store};
use node_api::{DataDir, DevnetGenesis, NetworkParams, B32};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The genesis file's name in the devnet's directory.
pub const GENESIS_FILE: &str = "devnet.toml";

/// What `devnet init` builds, from its flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// The devnet's directory.
    pub dir: PathBuf,
    /// Nodes.
    pub nodes: usize,
    /// Recorded or synthetic cycles.
    pub bundles: Bundles,
    /// The first cycle replayed.
    pub first_day: u32,
    /// The last.
    pub last_day: u32,
    /// Real seconds per cycle.
    pub cycle_seconds: u32,
    /// node-0's peer port.
    pub base_port: u16,
    /// The devnet's name.
    pub name: String,
    /// Test identities.
    pub identities: usize,
    /// Real seconds until the clock's epoch.
    pub start_in: u64,
    /// `(from, to)` node indices.
    pub clone_keys: Vec<(usize, usize)>,
    /// Faults by node index.
    pub faults: Vec<DevnetFaults>,
    /// Nodes that take the history from the network's agreement (D130)
    /// instead of the replay: late joiners.
    pub late: Vec<usize>,
    /// Nodes that compare each cycle with 6529.io's upload (live Arweave).
    pub compare: Vec<usize>,
    /// Nodes at home through Tor (live Tor): outbound only, reaching node-0
    /// at an onion service it then runs.
    pub home: Vec<usize>,
    /// Outside test wallets (`--wallet`), each a test identity of its own,
    /// ranked after the made ones, with no key or grant: its holder makes a
    /// key and authorizes it as any holder does (round 6's operator
    /// appended `[[identities]]` to devnet.toml by hand for an anvil key).
    pub wallets: Vec<String>,
    /// The cycle from which chain 2 takes over (D168), for every node.
    pub switch_day: Option<u32>,
    /// The 6529 chain too (`--chain`): its genesis from the devnet's daily
    /// grants, on the devnet's clock (node::devnet_chain).
    pub chain: bool,
    /// The chain's real slot in seconds (`--chain-slot-seconds`), such as
    /// mainnet's 30, in place of the shortest of 2 s or more
    /// (`node::devnet_chain::clock_rules`).
    pub chain_slot_seconds: Option<u32>,
    /// The chain's later rule versions (`--rule-day V=+D`): each with the
    /// days after the chain's first day it starts on.
    pub rule_days: Vec<(u32, u32)>,
    /// The Identities v1 file the chain imports at row 6's activation
    /// (`--import-file FILE`, node::devnet_chain::with_import_file).
    pub import_file: Option<Vec<u8>>,
    /// The Waves v1 file the chain imports at row 7's activation
    /// (`--waves-file FILE`, node::devnet_chain::with_waves_file).
    pub waves_file: Option<Vec<u8>>,
    /// The devnet's own Ethereum in the chain's Ethereum input
    /// (`--eth-input FILE`, node::devnet_chain::EthDevnet).
    pub eth_input: Option<node::devnet_chain::EthDevnet>,
}

/// `--rule-day V=+D`, each given: rule version V from the chain's first
/// day plus D days. Refused unless the versions go up by one from 2 and
/// the days rise, as a release's schedule does.
fn rule_days(p: &Parsed) -> Res<Vec<(u32, u32)>> {
    let mut out: Vec<(u32, u32)> = Vec::new();
    for v in p.all("--rule-day") {
        let bad =
            || Fail::usage(format!("--rule-day {v:?}: give V=+D, such as 2=+1, rule version 2 a day after the start"));
        let (version, days) = v.split_once('=').ok_or_else(bad)?;
        let version: u32 = version.trim().parse().map_err(|_| bad())?;
        let days: u32 = days.trim().strip_prefix('+').ok_or_else(bad)?.parse().map_err(|_| bad())?;
        let (want, after) = out.last().map_or((2, 0), |(v, d)| (v + 1, *d));
        if version != want || days <= after {
            return Err(Fail::usage(format!(
                "--rule-day {v:?}: rule version {want} next, on a later day than the one before"
            )));
        }
        out.push((version, days));
    }
    Ok(out)
}

/// `devnet init`'s first peer port: node i listens on `47100 + i`, its
/// page on `46100 + i`.
pub const DEFAULT_BASE_PORT: u16 = 47_100;

fn number<T: std::str::FromStr>(p: &Parsed, flag: &str, default: T) -> Res<T> {
    match p.get(flag) {
        None => Ok(default),
        Some(v) => v.replace(['_', ','], "").parse().map_err(|_| Fail::usage(format!("{flag} {v:?}: a number"))),
    }
}

fn node_index(s: &str, nodes: usize, what: &str) -> Res<usize> {
    let i: usize = s
        .trim()
        .trim_start_matches("node-")
        .parse()
        .map_err(|_| Fail::usage(format!("{what} {s:?}: a node index (0, 1, ...) or name (node-0, ...)")))?;
    if i >= nodes {
        return Err(Fail::usage(format!("{what} {s:?}: the devnet has {nodes} nodes")));
    }
    Ok(i)
}

/// The plan of `devnet init`'s flags.
///
/// # Errors
///
/// A usage error.
pub fn plan(p: &Parsed) -> Res<Plan> {
    let dir = PathBuf::from(p.get("--dir").ok_or_else(|| Fail::usage("--dir DIR is required"))?);
    let nodes: usize = number(p, "--nodes", 4)?;
    if !(1..=64).contains(&nodes) {
        return Err(Fail::usage("--nodes: 1 to 64"));
    }
    let bundles = match (p.get("--bundles"), p.get("--synthetic")) {
        (Some(b), None) => {
            let d = PathBuf::from(b);
            let d = std::fs::canonicalize(&d).unwrap_or(d);
            Bundles::Recorded { dir: strip_verbatim(d) }
        }
        (None, Some(s)) => Bundles::Synthetic {
            seed: s.parse().map_err(|_| Fail::usage(format!("--synthetic {s:?}: a seed (a number)")))?,
        },
        _ => return Err(Fail::usage("give exactly one of --bundles DIR and --synthetic SEED")),
    };
    let first_day: u32 = match p.get("--first-day") {
        Some(_) => number(p, "--first-day", 0)?,
        None if matches!(bundles, Bundles::Synthetic { .. }) => 20_745,
        None => return Err(Fail::usage("--first-day is required with --bundles")),
    };
    let last_day: u32 = number(p, "--last-day", first_day + 3)?;
    if last_day < first_day || first_day < 2 {
        return Err(Fail::usage("--last-day must not be before --first-day"));
    }
    let cycle_seconds: u32 = number(p, "--cycle-seconds", 720)?;
    let min = node::devnet_chain::MIN_CYCLE_SECONDS;
    if !p.has("--chain") && !p.all("--rule-day").is_empty() {
        return Err(Fail::usage("--rule-day needs --chain: it moves the chain's rules"));
    }
    if !p.has("--chain") && p.get("--import-file").is_some() {
        return Err(Fail::usage("--import-file needs --chain: the chain imports it"));
    }
    if !p.has("--chain") && p.get("--waves-file").is_some() {
        return Err(Fail::usage("--waves-file needs --chain: the chain imports it"));
    }
    if p.get("--waves-file").is_some() && p.get("--import-file").is_none() {
        return Err(Fail::usage(node::devnet_chain::WAVES_NEEDS_IMPORT));
    }
    if !p.has("--chain") && p.get("--eth-input").is_some() {
        return Err(Fail::usage("--eth-input needs --chain: the chain's Ethereum input reads it"));
    }
    if p.has("--chain") && cycle_seconds < min {
        return Err(Fail::usage(format!(
            "--chain needs --cycle-seconds {min} or more: shorter days leave the chain's system work no room in a slot"
        )));
    }
    // 47100, not 47000: Windows Server's WinRM listens on 47001 (round 2:
    // node-1 could not listen there and the devnet ran with node-0 alone).
    let base_port: u16 = number(p, "--base-port", DEFAULT_BASE_PORT)?;
    if base_port < 2_000 || usize::from(base_port) + nodes > 65_535 {
        return Err(Fail::usage("--base-port: 2,000 or more, with room for every node's port"));
    }
    let name = p.get("--name").unwrap_or("local").to_string();
    // A set slot fits the cycle, and 3.2 passes it, before anything is
    // made; the refusal names a cycle that takes it.
    let chain_slot_seconds = match p.get("--chain-slot-seconds") {
        None => None,
        Some(_) if !p.has("--chain") => return Err(Fail::usage("--chain-slot-seconds needs --chain")),
        Some(_) => {
            use node::devnet_chain::SlotRefused;
            let s: u32 = number(p, "--chain-slot-seconds", 0)?;
            let nid = node::devnet_chain::network_id(&node::devnet_chain::chain_id(&name, 1));
            let day = first_day.saturating_add(1);
            node::devnet_chain::set_slot_rules(nid, cycle_seconds, u64::from(s) * 1_000, day).map_err(|r| {
                Fail::usage(match r {
                    SlotRefused::Short => format!("--chain-slot-seconds {s}: 2 seconds or more"),
                    SlotRefused::Cycle { why, works: Some(c) } => {
                        format!("--chain-slot-seconds {s} needs --cycle-seconds {c}: {why}.")
                    }
                    SlotRefused::Cycle { why, works: None } => {
                        format!("--chain-slot-seconds {s}: {why}, and no cycle of a day or less takes it.")
                    }
                })
            })?;
            Some(s)
        }
    };
    NetworkParams::devnet(&name).map_err(|e| Fail::usage(format!("--name {name:?}: {e}")))?;
    let identities: usize = number(p, "--identities", nodes)?;
    if !(1..=256).contains(&identities) {
        return Err(Fail::usage("--identities: 1 to 256"));
    }
    let start_in: u64 = number(p, "--start-in", 60)?;
    let mut clone_keys = Vec::new();
    for c in p.all("--clone-key") {
        let (a, b) = c.split_once(':').ok_or_else(|| Fail::usage(format!("--clone-key {c:?}: FROM:TO")))?;
        let (a, b) = (node_index(a, nodes, "--clone-key")?, node_index(b, nodes, "--clone-key")?);
        if a == b || clone_keys.iter().any(|(_, t)| *t == b) {
            return Err(Fail::usage(format!("--clone-key {c:?}: two different nodes, each target once")));
        }
        clone_keys.push((a, b));
    }
    let mut faults = vec![DevnetFaults::default(); nodes];
    // rc.7: both nodes of a cloned key sign on when they see it sign on the
    // other (S5 needs the double vote that a node now stops before).
    for (a, b) in &clone_keys {
        faults[*a].ignore_key_elsewhere = true;
        faults[*b].ignore_key_elsewhere = true;
    }
    for f in p.all("--faults") {
        let parts: Vec<&str> = f.split(':').collect();
        let [n, kind, day] = parts.as_slice() else {
            return Err(Fail::usage(format!("--faults {f:?}: NODE:KIND:DAY")));
        };
        let i = node_index(n, nodes, "--faults")?;
        let day: u32 = day.parse().map_err(|_| Fail::usage(format!("--faults {f:?}: DAY is a cycle number")))?;
        let list = match *kind {
            "dual-mismatch" => &mut faults[i].dual_mismatch_days,
            "wrong-root" => &mut faults[i].wrong_root_days,
            "withhold-finality" => &mut faults[i].withhold_finality_days,
            "crash-after-signer-write" => &mut faults[i].crash_after_signer_write_days,
            "source-outage" => &mut faults[i].source_outage_days,
            k => {
                return Err(Fail::usage(format!(
                    "--faults {f:?}: {k:?} is not dual-mismatch, wrong-root, withhold-finality, \
                     crash-after-signer-write or source-outage"
                )))
            }
        };
        list.push(day);
    }
    let nodes_of = |flag: &str| -> Res<Vec<usize>> {
        let mut v = Vec::new();
        for s in p.all(flag) {
            let i = node_index(s, nodes, flag)?;
            if !v.contains(&i) {
                v.push(i);
            }
        }
        Ok(v)
    };
    let late = nodes_of("--late")?;
    if late.contains(&0) {
        return Err(Fail::usage("--late node-0: the bootstrap node starts with the devnet"));
    }
    let compare = nodes_of("--compare")?;
    let home = nodes_of("--home")?;
    if home.contains(&0) {
        return Err(Fail::usage("--home node-0: node-0 is the rack whose onion service the home nodes reach"));
    }
    let switch_day = match p.get("--switch-day") {
        None => None,
        Some(_) => {
            let d: u32 = number(p, "--switch-day", 0)?;
            if d <= first_day || d > last_day {
                return Err(Fail::usage(format!(
                    "--switch-day {d}: a cycle after --first-day {first_day}, up to --last-day {last_day}"
                )));
            }
            Some(d)
        }
    };
    let mut wallets: Vec<String> = Vec::new();
    for w in p.all("--wallet") {
        let a = common::parse_address(w)?.to_string();
        if !wallets.contains(&a) {
            wallets.push(a);
        }
    }
    Ok(Plan {
        dir,
        nodes,
        bundles,
        first_day,
        last_day,
        cycle_seconds,
        base_port,
        name,
        identities,
        start_in,
        clone_keys,
        faults,
        late,
        compare,
        home,
        wallets,
        switch_day,
        chain: p.has("--chain"),
        rule_days: rule_days(p)?,
        chain_slot_seconds,
        import_file: import_file(p)?,
        waves_file: waves_file(p)?,
        eth_input: eth_input(p)?,
    })
}

/// `--eth-input FILE`: the devnet's own Ethereum for the chain's Ethereum
/// input (node::devnet_chain::EthDevnet's JSON, at most 64 KiB). Whether a
/// rule day starts the rule version that registers ethStart, and whether
/// the rule set takes the values, is node::devnet_chain's to say.
fn eth_input(p: &Parsed) -> Res<Option<node::devnet_chain::EthDevnet>> {
    let Some(path) = p.get("--eth-input") else { return Ok(None) };
    let path = PathBuf::from(path);
    let len = std::fs::metadata(&path).map_err(io_fail(&path))?.len();
    if len > 65_536 {
        return Err(Fail::usage(format!("{}: {len} bytes, past 64 KiB", path.display())));
    }
    let bytes = std::fs::read(&path).map_err(io_fail(&path))?;
    node::devnet_chain::EthDevnet::parse(&bytes).map(Some).map_err(Fail::usage)
}

/// `--import-file FILE`: the Identities v1 file's bytes, at most the
/// node's limit (chain_node::genesis::MAX_IDENTITIES_BYTES). Whether it is
/// one a node accepts, and whether a rule day registers its hash, is
/// node::devnet_chain's to say.
fn import_file(p: &Parsed) -> Res<Option<Vec<u8>>> {
    let Some(path) = p.get("--import-file") else { return Ok(None) };
    let path = PathBuf::from(path);
    let len = std::fs::metadata(&path).map_err(io_fail(&path))?.len();
    if len > chain_node::genesis::MAX_IDENTITIES_BYTES {
        return Err(Fail::usage(format!("{}: {len} bytes, past a node's limit", path.display())));
    }
    std::fs::read(&path).map(Some).map_err(io_fail(&path))
}

/// `--waves-file FILE`: the Waves v1 file's bytes, at most the node's
/// limit for a waves file (chain_node::genesis::MAX_WAVES_BYTES, 64 MiB,
/// P61 4.7's waves rule 1), so a devnet is never made from a file its
/// nodes refuse. Whether a node accepts it otherwise, and whether a rule
/// day registers its hash, is node::devnet_chain's to say.
fn waves_file(p: &Parsed) -> Res<Option<Vec<u8>>> {
    let Some(path) = p.get("--waves-file") else { return Ok(None) };
    let path = PathBuf::from(path);
    let len = std::fs::metadata(&path).map_err(io_fail(&path))?.len();
    if len > chain_node::genesis::MAX_WAVES_BYTES {
        return Err(Fail::usage(format!("{}: {len} bytes, past a node's limit", path.display())));
    }
    std::fs::read(&path).map(Some).map_err(io_fail(&path))
}

/// `\\?\C:\x` to `C:\x`.
fn strip_verbatim(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
        _ => p,
    }
}

/// B of `day`: (number, hash), from the bundles the genesis names.
///
/// # Errors
///
/// A recorded day that is missing or unreadable.
pub fn cutoff_block(bundles: &Bundles, first_day: u32, last_day: u32, day: u32) -> Res<(u64, B32)> {
    let c = match bundles {
        Bundles::Synthetic { seed } => {
            node_compute::synthetic::SyntheticChain::new(*seed, first_day, last_day).map_err(Fail::usage)?.cutoff(day)
        }
        Bundles::Recorded { dir } => {
            let path = node_compute::replay::recorded_file(dir, day);
            let header = node_compute::recorded::read_header(&path).map_err(|e| {
                Fail::usage(format!(
                    "{}: {e} (copy the daily job's days {} to {} there first)",
                    path.display(),
                    first_day - 1,
                    last_day
                ))
            })?;
            node_compute::recorded::cutoff_of(&header["cutoff"], "cutoff")
                .map_err(|e| Fail::failed(format!("{}: {e}", path.display())))?
        }
    };
    Ok((c.number, c.hash.0))
}

/// A new test wallet: a secp256k1 secret from the operating system's
/// randomness and its address.
fn test_wallet() -> Res<([u8; 32], keys::Address)> {
    for _ in 0..16 {
        let mut s = [0u8; 32];
        getrandom::getrandom(&mut s).map_err(|e| Fail::failed(format!("OS randomness: {e}")))?;
        if let Ok(a) = keys::eip712::address_of_secret(&s) {
            return Ok((s, a));
        }
    }
    Err(Fail::failed("no valid secp256k1 secret from the operating system's randomness"))
}

/// The grant of `account` (signed with `secret`) for `keys` with share 1,
/// authVersion 1, refBlock `ref_block`; checked as every node checks it.
///
/// # Errors
///
/// The grant does not validate.
pub fn signed_grant(
    secret: &[u8; 32],
    account: keys::Address,
    keys: Vec<protocol::messages::GrantKey>,
    ref_block: (u64, B32),
    registry_domain: &B32,
) -> Res<protocol::grants::ValidGrant> {
    let mut g = protocol::messages::Grant {
        account,
        auth_version: 1,
        ref_block_number: ref_block.0,
        ref_block_hash: ref_block.1,
        keys,
        wallet_signature: [0; 65],
    };
    let digest = g.message().digest(registry_domain);
    g.wallet_signature =
        keys::eip712::sign(secret, &digest).map_err(|e| Fail::failed(format!("signing the grant: {e:?}")))?;
    protocol::grants::validate_grant(&g, registry_domain, true)
        .map_err(|e| Fail::failed(format!("the devnet grant of {account} does not validate: {e}")))
}

fn io_fail(path: &Path) -> impl FnOnce(std::io::Error) -> Fail + '_ {
    move |e| Fail::failed(format!("{}: {e}", path.display()))
}

/// [`io_fail`], saying what to do when a running node holds the files
/// (Windows' "os error 32": a file in use).
fn in_use_fail(path: &Path) -> impl FnOnce(std::io::Error) -> Fail + '_ {
    move |e| {
        let in_use = e.raw_os_error() == Some(32) || e.kind() == std::io::ErrorKind::ResourceBusy;
        let hint = if in_use { ": a node of the devnet still runs from it; stop it and run this again" } else { "" };
        Fail::failed(format!("{}: {e}{hint}", path.display()))
    }
}

/// A node's configuration. A home node (`--home`) runs as at home with Tor
/// on, and node-0 then adds an onion service for it; the replay needs no
/// Ethereum server, so neither sends Ethereum calls or fetches through Tor.
fn node_config(plan: &Plan, i: usize, ui_bind: &str) -> Res<Config> {
    let home = plan.home.contains(&i);
    let mut c = Config::defaults(if home { Mode::Home } else { Mode::Rack });
    c.format = node_api::config::CONFIG_FORMAT;
    c.network = NetworkChoice::Devnet;
    c.devnet = Some(DevnetSection {
        genesis: PathBuf::from(format!("../{GENESIS_FILE}")),
        node_index: i as u32,
        faults: plan.faults[i].clone(),
        history_from_network: plan.late.contains(&i),
        switch_day: plan.switch_day,
        eth_horizon_ms: None,
        ethereum: None,
    });
    c.node.name = Some(format!("node-{i}"));
    c.keys.password_file = PathBuf::from("secrets/password");
    let onion = i == 0 && !plan.home.is_empty();
    c.tor.enabled = Some(home || onion);
    if home || onion {
        c.tor.ethereum = Some(false);
        c.tor.fetches = Some(false);
        c.p2p.onion = onion;
    }
    c.compare.enabled = plan.compare.contains(&i);
    c.ui.bind = Some(ui_bind.to_string());
    c.ui.open_browser = false;
    c.validate().map_err(|e| Fail::failed(format!("node-{i}'s configuration does not validate:\n{e}")))?;
    Ok(c)
}

/// What `devnet init` made.
#[derive(Debug)]
pub struct Made {
    /// The genesis.
    pub genesis: DevnetGenesis,
    /// Its path.
    pub genesis_path: PathBuf,
    /// Per node: (data directory, keyIds).
    pub nodes: Vec<(PathBuf, Vec<String>)>,
    /// refBlock of every grant.
    pub ref_block: (u64, B32),
    /// The chain's genesis, with `--chain`.
    pub chain: Option<node::devnet_chain::Made>,
}

/// Builds the devnet of `plan`.
///
/// # Errors
///
/// An existing devnet without `force`, I/O, a recorded day missing.
pub fn init(plan: &Plan, force: bool) -> Res<Made> {
    let genesis_path = plan.dir.join(GENESIS_FILE);
    // A devnet, or what an init that failed part way left (round 5's
    // subject: the --force retry after "os error 32" kept the first try's
    // keys and signer locks, and node-0's status showed a key it never
    // used, refused by its signer).
    let leftovers: Vec<PathBuf> = (0..64).map(|i| plan.dir.join(format!("node-{i}"))).filter(|d| d.is_dir()).collect();
    if genesis_path.exists() || !leftovers.is_empty() {
        if !force {
            let what = if genesis_path.exists() { genesis_path.clone() } else { leftovers[0].clone() };
            return Err(Fail::usage(format!("{} exists: pass --force to replace the devnet", what.display())));
        }
        for d in leftovers {
            std::fs::remove_dir_all(&d).map_err(in_use_fail(&d))?;
        }
        // An earlier init's chain files and test wallets, by their paths.
        let chain = node::devnet_chain::devnet_chain_dir(&plan.dir);
        if chain.is_dir() {
            std::fs::remove_dir_all(&chain).map_err(in_use_fail(&chain))?;
        }
        let wallets = plan.dir.join(WALLETS_FILE);
        if wallets.is_file() {
            std::fs::remove_file(&wallets).map_err(io_fail(&wallets))?;
        }
    }
    std::fs::create_dir_all(&plan.dir).map_err(io_fail(&plan.dir))?;
    let ref_day = plan.first_day - 1;
    let ref_block = cutoff_block(&plan.bundles, plan.first_day, plan.last_day, ref_day)?;
    let network = NetworkParams::devnet(&plan.name).map_err(Fail::usage)?;
    let rd = network.registry_domain;

    // Data directories, passwords and peer identities.
    let datas: Vec<DataDir> = (0..plan.nodes).map(|i| DataDir::new(plan.dir.join(format!("node-{i}")))).collect();
    let mut passwords: Vec<zeroize::Zeroizing<String>> = Vec::with_capacity(plan.nodes);
    let mut genesis_nodes = Vec::with_capacity(plan.nodes);
    for (i, data) in datas.iter().enumerate() {
        for (dir, private) in crate::init::layout(data) {
            common::make_dir(&dir, private).map_err(io_fail(&dir))?;
        }
        passwords.push(crate::init::new_password()?);
        let identity = node_net::hosts::load_or_create_identity(&data.p2p_identity())
            .map_err(|e| Fail::failed(format!("node-{i}'s peer identity: {e}")))?;
        let port = usize::from(plan.base_port) + i;
        genesis_nodes.push(DevnetNode {
            name: format!("node-{i}"),
            listen: format!("/ip4/127.0.0.1/tcp/{port}"),
            peer_id: identity.public().to_peer_id().to_base58(),
            ui_bind: format!("127.0.0.1:{}", port - 1000),
            bootstrap: i == 0,
        });
    }
    // A clone's keystores are encrypted with its source's password.
    for (from, to) in &plan.clone_keys {
        passwords[*to] = passwords[*from].clone();
    }
    for (data, pw) in datas.iter().zip(&passwords) {
        let path = data.password(Path::new("secrets/password"));
        common::write_file(&path, pw.as_bytes(), true).map_err(io_fail(&path))?;
    }

    // Test wallets, keys and grants.
    let mut identities = Vec::with_capacity(plan.identities);
    let mut grants = node::books::Grants::default();
    let mut node_keys: Vec<Vec<String>> = vec![vec![]; plan.nodes];
    let mut test_wallets: Vec<serde_json::Value> = Vec::with_capacity(plan.identities);
    let keys_cfg =
        node_api::config::KeysSection { password_file: PathBuf::from("secrets/password"), ..Default::default() };
    for j in 0..plan.identities {
        let i = j % plan.nodes;
        let data = &datas[i];
        let (secret, account) = test_wallet()?;
        test_wallets.push(wallet_entry(j, i, &account.to_string(), &secret));
        let wallet_dir = data.root().join("devnet");
        common::make_dir(&wallet_dir, true).map_err(io_fail(&wallet_dir))?;
        let name = if j < plan.nodes { "wallet.key".to_string() } else { format!("wallet-{j}.key") };
        let wpath = wallet_dir.join(name);
        let text = format!("{}\n{}\n", h(&secret), account);
        common::write_file(&wpath, text.as_bytes(), true).map_err(io_fail(&wpath))?;
        let signer = node::KeystoreSigner::open(data, &keys_cfg, &network)
            .map_err(|e| Fail::failed(format!("node-{i}: {e}")))?;
        let info = signer
            .generate(Some(&format!("devnet identity {j}")))
            .map_err(|e| Fail::failed(format!("node-{i}: a key: {e}")))?;
        let kid = common::parse_b32(&info.key_id, "keyId").map_err(|f| Fail::failed(f.msg))?;
        let pop = signer.pop(&kid, &account).map_err(|e| Fail::failed(format!("node-{i}: {e}")))?;
        let pk_bytes = keys::hex::decode(info.pubkey.trim_start_matches("0x")).map_err(Fail::failed)?;
        let pubkey = keys::bls::PublicKey::from_bytes(&pk_bytes).map_err(|e| Fail::failed(e.to_string()))?;
        let v = signed_grant(
            &secret,
            account,
            vec![protocol::messages::GrantKey { pubkey, share: 1, pop }],
            ref_block,
            &rd,
        )?;
        grants.insert(v);
        node_keys[i].push(info.key_id.clone());
        identities.push(DevnetIdentity { wallets: vec![account.to_string()], rank: j as u32 + 1 });
    }
    for (k, w) in plan.wallets.iter().enumerate() {
        identities.push(DevnetIdentity { wallets: vec![w.clone()], rank: (plan.identities + k) as u32 + 1 });
    }

    // Cloned keys: the source's keystores and records, with an empty signer
    // state on the target.
    for (from, to) in &plan.clone_keys {
        let (src, dst) = (datas[*from].keys(), datas[*to].keys());
        for kid in node_keys[*from].clone() {
            let bare = kid.trim_start_matches("0x").to_string();
            for e in std::fs::read_dir(&src).map_err(io_fail(&src))?.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.starts_with(&bare) {
                    std::fs::copy(e.path(), dst.join(&n)).map_err(io_fail(&dst))?;
                }
            }
            let signer = node::KeystoreSigner::open(&datas[*to], &keys_cfg, &network)
                .map_err(|e| Fail::failed(format!("node-{to}: {e}")))?;
            let id = common::parse_b32(&kid, "keyId").map_err(|f| Fail::failed(f.msg))?;
            signer.start_record(&id, 0).map_err(|e| Fail::failed(format!("node-{to}: {e}")))?;
            node_keys[*to].push(kid);
        }
    }

    // The genesis, then each node's configuration and grant book.
    let epoch = common::unix_now().saturating_mul(1000).saturating_add(plan.start_in.saturating_mul(1000));
    let genesis = DevnetGenesis {
        format: DEVNET_FORMAT,
        name: plan.name.clone(),
        epoch_real_unix_ms: epoch,
        first_day: plan.first_day,
        last_day: plan.last_day,
        cycle_seconds: plan.cycle_seconds,
        lead_seconds: 3_600,
        finality_delay_seconds: 900,
        chain_tdh_days_from_slot: None,
        champion_keys: None,
        bundles: plan.bundles.clone(),
        identities,
        groups: vec![],
        nodes: genesis_nodes,
    };
    genesis.validate().map_err(|e| Fail::usage(format!("the genesis does not validate:\n{e}")))?;
    let book = grants.encode();
    // With --chain, the chain's genesis is made before any file of the
    // devnet's: the grants and the test wallets are complete here. If the
    // chain can't be made, nor is the devnet: the node folders this init
    // made are removed, each by its path.
    let chain = if plan.chain {
        let inp = node::devnet_chain::Inputs {
            name: plan.name.clone(),
            launch: 1,
            cycle_seconds: plan.cycle_seconds,
            real_slot_ms: plan.chain_slot_seconds.map(|s| u64::from(s) * 1_000),
            first_day: plan.first_day,
            // As each node's store keeps it: sealed with its SHA-256.
            grants_book: node::store::seal(&book),
            wallets: genesis
                .identities
                .iter()
                .flat_map(|d| d.wallets.iter())
                .filter_map(|w| address_bytes(w))
                .collect(),
            cutoff_block: ref_block.0,
            registry_domain: rd,
            rule_days: plan.rule_days.clone(),
            import_file: plan.import_file.clone(),
            waves_file: plan.waves_file.clone(),
            eth_input: plan.eth_input.clone(),
        };
        match node::devnet_chain::genesis(&inp, &chain_node::bls::KeysBls::new()) {
            Ok(made) => Some((inp, made)),
            Err(e) => {
                for d in &datas {
                    let _ = std::fs::remove_dir_all(d.root());
                }
                // An earlier devnet's genesis, its nodes already gone with
                // --force.
                let _ = std::fs::remove_file(&genesis_path);
                let replaced = if force { " The devnet --force replaced is gone too." } else { "" };
                return Err(Fail::failed(format!(
                    "--chain: {e}. The devnet wasn't made: its node folders are removed from {}.{replaced}",
                    common::shown(&plan.dir)
                )));
            }
        }
    } else {
        None
    };
    let text = format!(
        "# A devnet of the 6529 validator (docs/node/ARCHITECTURE.md, section 9). Every wallet here is a\n\
         # test wallet, made by `validator devnet init` or given with --wallet; nothing in it is valid on\n\
         # mainnet.\n{}",
        genesis.to_toml()
    );
    common::write_file(&genesis_path, text.as_bytes(), false).map_err(io_fail(&genesis_path))?;
    let mut nodes = Vec::with_capacity(plan.nodes);
    for (i, data) in datas.iter().enumerate() {
        let c = node_config(plan, i, &genesis.nodes[i].ui_bind)?;
        let text = format!("{CONFIG_HEADER}\n{}", c.to_toml());
        let path = data.config();
        common::write_file(&path, text.as_bytes(), false).map_err(io_fail(&path))?;
        let store = node::FileStore::open(&data.store()).map_err(|e| Fail::failed(format!("node-{i}: {e}")))?;
        store.put_book(BookKind::Grants, &book).map_err(|e| Fail::failed(format!("node-{i}: {e}")))?;
        nodes.push((data.root().to_path_buf(), node_keys[i].clone()));
    }
    let chain = match chain {
        Some((inp, made)) => {
            let wallets_path = plan.dir.join(WALLETS_FILE);
            let text = serde_json::to_string_pretty(&json!({ "format": 1, "wallets": test_wallets }))
                .map_err(|e| Fail::failed(e.to_string()))?;
            common::write_file(&wallets_path, format!("{text}\n").as_bytes(), true).map_err(io_fail(&wallets_path))?;
            write_chain(&plan.dir, &inp, &made)?;
            Some(made)
        }
        None => None,
    };
    Ok(Made { genesis, genesis_path, nodes, ref_block, chain })
}

/// `DIR/wallets.json`, with `--chain`: each test identity's wallet and its
/// secret, by node, for scripts that sign the chain's transactions as it
/// (chain-fe's send test). Test wallets only: they hold nothing anywhere
/// else, and the file never leaves the devnet's folder.
pub const WALLETS_FILE: &str = "wallets.json";

/// One test wallet in `DIR/wallets.json`: its identity, its node, its
/// address and its secret, `0x` hex.
fn wallet_entry(identity: usize, node: usize, wallet: &str, secret: &[u8; 32]) -> serde_json::Value {
    json!({ "identity": identity, "node": node, "wallet": wallet, "secret": h(secret) })
}

/// A `0x` address's 20 bytes.
fn address_bytes(w: &str) -> Option<[u8; 20]> {
    let s = w.strip_prefix("0x")?;
    let b = keys::hex::decode(s).ok()?;
    b.try_into().ok()
}

/// The chain of `inp` (node::devnet_chain): its genesis from the daily
/// grants, written to `dir/chain/` with what made it, and to each node's
/// `chain/genesis/`. The nodes are `dir/node-<i>/`.
fn make_chain(dir: &Path, inp: &node::devnet_chain::Inputs) -> Res<node::devnet_chain::Made> {
    let made = node::devnet_chain::genesis(inp, &chain_node::bls::KeysBls::new())
        .map_err(|e| Fail::failed(format!("the chain: {e}")))?;
    write_chain(dir, inp, &made)?;
    Ok(made)
}

/// The chain `made` from `inp`: its files in `dir/chain/` with what made
/// it, and in each node's `chain/genesis/`.
fn write_chain(dir: &Path, inp: &node::devnet_chain::Inputs, made: &node::devnet_chain::Made) -> Res<()> {
    use node::devnet_chain as dc;
    let nodes: Vec<PathBuf> =
        (0..64).map(|i| dir.join(format!("node-{i}"))).filter(|d| d.join("config.toml").is_file()).collect();
    dc::save_inputs(dir, inp).map_err(|e| Fail::failed(format!("the chain's inputs: {e}")))?;
    dc::write(dir, made, inp.cycle_seconds, &nodes).map_err(|e| Fail::failed(format!("the chain's files: {e}")))?;
    Ok(())
}

/// `YYYY-MM-DD HH:MM:SS UTC` of Unix seconds: a devnet's clock starts
/// seconds before its first cycle.
fn clock_secs(unix: u64) -> String {
    let s = unix % 86_400;
    format!("{} {:02}:{:02}:{:02} UTC", common::date_of(unix / 86_400), s / 3600, (s / 60) % 60, s % 60)
}

/// `validator devnet init`.
pub fn run_init(p: &Parsed) -> Res<()> {
    let plan = plan(p)?;
    let made = init(&plan, p.has("--force"))?;
    let g = &made.genesis;
    let starts = g.epoch_real_unix_ms / 1000;
    let t_first = starts + g.lead_seconds / u64::from(g.scale());
    let dir = common::shell_word(&common::shown(&plan.dir));
    println!(
        "Devnet {:?} ({}), genesis {}: {} nodes, {} test identities, cycles {} to {}, {} s each.",
        g.name,
        g.network().map(|n| n.chain_id).unwrap_or_default(),
        common::shown(&made.genesis_path),
        g.nodes.len(),
        g.identities.len(),
        g.first_day,
        g.last_day,
        g.cycle_seconds
    );
    // To the second, and each block said for what it is (round 6: "starts
    // at 18:13 UTC and reaches cycle 20758 at 18:13 UTC"; "grants refer to
    // block 13,642,662" here, 13,642,663 in a grant drafted later).
    println!(
        "The clock starts at {} and reaches cycle {} (day one) at {}.",
        clock_secs(starts),
        g.first_day,
        clock_secs(t_first)
    );
    println!(
        "The test identities' grants refer to block {} ({}), the last block before day one, so they count from \
         day one. A grant drafted before day one refers to the next block, {}, the newest final one, and counts \
         from day one too.",
        common::thousands(made.ref_block.0),
        h32(&made.ref_block.1),
        common::thousands(made.ref_block.0 + 1)
    );
    for (n, (dir, keys)) in g.nodes.iter().zip(&made.nodes) {
        println!(
            "  {}  peer {}  listen {}  UI http://{}  keys {}  ({})",
            n.name,
            n.peer_id,
            n.listen,
            n.ui_bind,
            keys.len(),
            common::shown(dir)
        );
    }
    if let Some(c) = &made.chain {
        let real_slot = u64::from(c.rules.slot_ms) * u64::from(g.cycle_seconds) / 86_400;
        println!(
            "The chain {} starts on day {}: {} ms slots, {} to an epoch, about {} real ms a slot. Its files are in {}, the test wallets' secrets in {}.",
            c.chain_id,
            c.t0_ms / DAY_MS,
            common::thousands(u64::from(c.rules.slot_ms)),
            c.rules.slots_per_epoch,
            common::thousands(real_slot),
            common::shown(&node::devnet_chain::devnet_chain_dir(&plan.dir)),
            common::shown(&plan.dir.join(WALLETS_FILE))
        );
        println!("A node's one-time login link: validator devnet login --dir {dir} --node N");
    }
    println!("Start it: validator devnet run --dir {dir}");
    println!("Watch one node: validator status --data-dir {}", common::shell_word(&common::shown(&made.nodes[0].0)));
    Ok(())
}

// ----------------------------------------------------------------- sign --

/// The test wallet of `account` among a devnet node's `devnet/*.key` files
/// (each the secret's hex, then the address, a line each).
///
/// # Errors
///
/// No such wallet, or a file that does not parse.
pub fn test_wallet_secret(data: &DataDir, account: &str) -> Res<zeroize::Zeroizing<[u8; 32]>> {
    let dir = data.root().join("devnet");
    let entries = std::fs::read_dir(&dir).map_err(io_fail(&dir))?;
    for e in entries.flatten() {
        let path = e.path();
        if path.extension().and_then(|x| x.to_str()) != Some("key") {
            continue;
        }
        let text = zeroize::Zeroizing::new(std::fs::read_to_string(&path).map_err(io_fail(&path))?);
        let mut lines = text.lines();
        let (Some(secret), Some(address)) = (lines.next(), lines.next()) else { continue };
        if !address.trim().eq_ignore_ascii_case(account.trim()) {
            continue;
        }
        let s = common::parse_b32(secret.trim(), "the test wallet's secret")
            .map_err(|_| Fail::failed(format!("{}: not a test wallet file", path.display())))?;
        return Ok(zeroize::Zeroizing::new(s));
    }
    Err(Fail::failed(format!("no test wallet {account} in {}", dir.display())))
}

/// `validator devnet chain --dir DIR --launch N`: the devnet's chain again,
/// launch N, its nodes stopped. The same grants and wallets as init's
/// (`DIR/chain/inputs.json` and `grants.bin`) under a new chain ID and
/// NETWORK_ID, `6529-chain-devnet-<name>-<N>`, starting at the devnet's
/// next day, so nothing of the earlier launch counts on it. Each node
/// keeps the earlier launch's store under its own tag and starts the new
/// one beside it.
pub fn run_chain(p: &Parsed) -> Res<()> {
    let dir = strip_verbatim(PathBuf::from(p.get("--dir").ok_or_else(|| Fail::usage("--dir DIR is needed"))?));
    let mut inp = node::devnet_chain::load_inputs(&dir)
        .map_err(|e| Fail::usage(format!("{e}: make the devnet with `validator devnet init --chain` first")))?;
    let launch: u32 = number(p, "--launch", inp.launch + 1)?;
    if launch <= inp.launch {
        return Err(Fail::usage(format!("--launch {launch}: above the current launch, {}", inp.launch)));
    }
    let running: Vec<String> = (0..64)
        .map(|i| (i, DataDir::new(dir.join(format!("node-{i}")))))
        .filter(|(_, d)| d.config().is_file())
        .filter(|(_, d)| answers(d))
        .map(|(i, _)| format!("node-{i}"))
        .collect();
    if !running.is_empty() {
        return Err(Fail::usage(format!("stop the devnet first: {} still running", running.join(", "))));
    }
    let text = std::fs::read_to_string(dir.join(GENESIS_FILE)).map_err(io_fail(&dir.join(GENESIS_FILE)))?;
    let g = DevnetGenesis::parse(&text).map_err(Fail::failed)?;
    let today = node_api::Clock::now_millis(&g.clock().map_err(Fail::failed)?) / DAY_MS;
    inp.launch = launch;
    inp.first_day = inp.first_day.max(u32::try_from(today).map_err(|_| Fail::failed("the devnet's day"))?);
    if !p.all("--rule-day").is_empty() {
        inp.rule_days = rule_days(p)?;
    }
    if let Some(file) = import_file(p)? {
        inp.import_file = Some(file);
    }
    if let Some(file) = waves_file(p)? {
        inp.waves_file = Some(file);
    }
    if let Some(eth) = eth_input(p)? {
        inp.eth_input = Some(eth);
    }
    let made = make_chain(&dir, &inp)?;
    println!(
        "The devnet's chain is now {} (NETWORK_ID {}), from day {}: {} ms slots. Start it: validator devnet run --dir {}",
        made.chain_id,
        h32(&made.network_id),
        made.t0_ms / DAY_MS,
        made.rules.slot_ms,
        common::shell_word(&common::shown(&dir))
    );
    Ok(())
}

/// Whether the validator of `d` answers at its `run/api.json` address as
/// itself, within 2 seconds. Nothing is asked of it but that.
fn answers(d: &DataDir) -> bool {
    let Ok(text) = std::fs::read_to_string(d.api_file()) else { return false };
    let Ok(f) = serde_json::from_str::<node_api::paths::ApiFile>(&text) else { return false };
    crate::api_client::Api::new(&f.url, &f.token)
        .map(|a| a.with_timeout(Duration::from_secs(2)).check_identity().is_ok())
        .unwrap_or(false)
}

/// A protocol day in milliseconds.
const DAY_MS: u64 = 86_400_000;

/// `validator devnet login --dir DIR --node N`: a fresh one-time login link
/// to node N's page, printed, as `validator open --print` gives one. Each
/// link works once, so a test that signs in again asks again.
pub fn run_login(p: &Parsed) -> Res<()> {
    let dir = strip_verbatim(PathBuf::from(p.get("--dir").ok_or_else(|| Fail::usage("--dir DIR is needed"))?));
    let n: usize = number(p, "--node", 0)?;
    let data = DataDir::new(dir.join(format!("node-{n}")));
    if !data.config().is_file() {
        return Err(Fail::usage(format!("{} is not a devnet node's folder", data.root().display())));
    }
    let wait: u64 = number(p, "--wait", 0)?;
    match crate::open::login_link(&data, Duration::from_secs(wait.min(600))) {
        Ok(url) => {
            println!("{url}");
            Ok(())
        }
        Err(crate::open::Miss::NotRunning(m)) => {
            Err(Fail::waiting(format!("node-{n} isn't running ({m}): start the devnet with validator devnet run")))
        }
        Err(crate::open::Miss::Failed(m)) => Err(Fail::failed(m)),
        Err(crate::open::Miss::Forbidden(path)) => Err(Fail::failed(format!("{} can't be read here", path.display()))),
    }
}

/// `validator devnet sign`.
pub fn run_sign(p: &Parsed) -> Res<()> {
    let data = common::data_dir(p);
    let l = common::load(&data, None)?;
    if l.genesis.is_none() || !matches!(l.network.kind, node_api::NetworkKind::Devnet) || l.network.is_mainnet_id() {
        return Err(Fail::usage(format!(
            "{} is not a devnet node: test wallets sign only there",
            data.root().display()
        )));
    }
    let account = p.get("--account").ok_or_else(|| Fail::usage("--account 0xWALLET is required"))?;
    let digest =
        common::parse_b32(p.get("--digest").ok_or_else(|| Fail::usage("--digest 0xDIGEST is required"))?, "--digest")?;
    let secret = test_wallet_secret(&data, account)?;
    let sig = keys::eip712::sign(&secret, &digest).map_err(|e| Fail::failed(format!("signing: {e:?}")))?;
    println!("{}", h(&sig));
    Ok(())
}

// ------------------------------------------------------------------ run --

fn spawn(exe: &Path, dir: &Path) -> Res<Child> {
    let logs = dir.join("logs");
    common::make_dir(&logs, false).map_err(io_fail(&logs))?;
    let out_path = logs.join("devnet-run.out");
    let out = std::fs::File::create(&out_path).map_err(io_fail(&out_path))?;
    let err = out.try_clone().map_err(io_fail(&out_path))?;
    Command::new(exe)
        .arg("run")
        .arg("--data-dir")
        .arg(dir)
        .arg("--no-browser")
        .stdin(Stdio::null())
        .stdout(out)
        .stderr(err)
        .spawn()
        .map_err(|e| Fail::failed(format!("starting {}: {e}", exe.display())))
}

/// One line about a node: its peers and its two latest cycles. The cycle
/// before the genesis's first is computed only for the first weights: no
/// one votes on it.
fn status_line(name: &str, s: &node_api::status::StatusSnapshot, first_day: u32) -> String {
    let mut parts = vec![format!("peers {}", s.net.peers)];
    for c in s.cycles.iter().take(2) {
        let mut t = format!("cycle {} {}", c.day, crate::status::state_words(c.state));
        if c.day + 1 == first_day {
            t.push_str(" (the first weights only)");
        }
        if let Some(r) = &c.cycle_root {
            t.push_str(&format!(" root {}", common::short_hex(r)));
        }
        if let Some(cert) = &c.certificate {
            t.push_str(&format!(" cert {} ({} signers)", cert.level, cert.signing_accounts));
        }
        if let Some(why) = &c.not_signed {
            t.push_str(&format!(" ({why})"));
        }
        parts.push(t);
    }
    format!("{name}: {}", parts.join("; "))
}

/// The last `n` non-empty lines of a node's output file.
fn last_lines(path: &Path, n: usize) -> Vec<String> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<String> = text.lines().map(str::trim_end).filter(|l| !l.is_empty()).map(str::to_string).collect();
    lines[lines.len().saturating_sub(n)..].to_vec()
}

/// A devnet's child processes. Whatever still runs when this is dropped
/// (an error, a panic) is stopped, so no node outlives `devnet run`.
struct Children(Vec<(String, PathBuf, Child, Option<std::process::ExitStatus>)>);

impl Drop for Children {
    fn drop(&mut self) {
        for (_, _, child, exited) in &mut self.0 {
            if exited.is_none() && matches!(child.try_wait(), Ok(None)) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

/// `validator devnet run`.
pub fn run_run(p: &Parsed) -> Res<()> {
    let dir = PathBuf::from(p.get("--dir").ok_or_else(|| Fail::usage("--dir DIR is required"))?);
    let g = common::read_genesis(&dir.join(GENESIS_FILE))?;
    let only = p.all("--only");
    for o in &only {
        if !g.nodes.iter().any(|n| n.name == *o) {
            return Err(Fail::usage(format!(
                "--only {o:?}: the devnet's nodes are {:?}",
                g.nodes.iter().map(|n| &n.name).collect::<Vec<_>>()
            )));
        }
    }
    let exe = std::env::current_exe().map_err(|e| Fail::failed(format!("this program's path: {e}")))?;
    let stop = Arc::new(AtomicBool::new(false));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Fail::failed(format!("the runtime: {e}")))?;
    {
        let s = stop.clone();
        rt.spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                s.store(true, Ordering::SeqCst);
            }
        });
    }
    let mut nodes = Children(Vec::new());
    for n in g.nodes.iter().filter(|n| only.is_empty() || only.contains(&n.name.as_str())) {
        let d = dir.join(&n.name);
        let child = spawn(&exe, &d)?;
        println!("{}: started (process {}), UI http://{}", n.name, child.id(), n.ui_bind);
        nodes.0.push((n.name.clone(), d, child, None));
    }
    let children = &mut nodes.0;
    println!("Ctrl-C stops every node.");
    let mut last: Vec<String> = vec![String::new(); children.len()];
    while !stop.load(Ordering::SeqCst) {
        // In the runtime, which also drives the Ctrl-C task.
        rt.block_on(async { tokio::time::sleep(Duration::from_secs(2)).await });
        let mut running = 0;
        for (k, (name, d, child, exited)) in children.iter_mut().enumerate() {
            if exited.is_none() {
                if let Ok(Some(st)) = child.try_wait() {
                    let out = d.join("logs").join("devnet-run.out");
                    println!("{name}: exited ({st}); its output is in {}", out.display());
                    // Its last words, so a node that could not start says
                    // why here (round 2: node-1 could not listen and the
                    // devnet ran on with node-0 alone, the reason unread).
                    for line in last_lines(&out, 3) {
                        println!("  {name}: {line}");
                    }
                    *exited = Some(st);
                }
            }
            if exited.is_none() {
                running += 1;
            }
            let api = crate::api_client::Api::from_data_dir(&DataDir::new(d.as_path()))
                .map(|a| a.with_timeout(Duration::from_secs(2)));
            if let Ok(s) = api.and_then(|a| a.status()) {
                let line = status_line(name, &s, g.first_day);
                if line != last[k] {
                    println!("{line}");
                    last[k] = line;
                }
            }
        }
        if running == 0 {
            println!("every node has exited");
            break;
        }
    }
    // The nodes saw the Ctrl-C too when they share this console; give them
    // time to stop cleanly, then stop the rest.
    let deadline = Instant::now() + Duration::from_secs(15);
    for (name, _, child, exited) in children.iter_mut() {
        if exited.is_some() {
            continue;
        }
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(200)),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
            }
        }
        println!("{name}: stopped");
    }
    rt.shutdown_timeout(Duration::from_secs(1));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli;

    fn parsed(s: &str) -> Parsed {
        cli::parse(&cli::DEVNET_INIT, &s.split_whitespace().map(str::to_string).collect::<Vec<_>>()).unwrap()
    }

    /// Round 6's operator: "The clock starts at 18:13 UTC and reaches cycle
    /// 20758 at 18:13 UTC" read as a contradiction: the 15 s lead was lost
    /// to the minute.
    #[test]
    fn the_clock_start_is_said_to_the_second() {
        let t = 20_757 * 86_400 + 18 * 3600 + 13 * 60;
        assert_eq!(clock_secs(t), "2026-10-31 18:13:00 UTC");
        assert_eq!(clock_secs(t + 15), "2026-10-31 18:13:15 UTC");
    }

    /// Round 2: on Windows Server node-1's port 47001 is WinRM's, and the
    /// devnet ran on with node-0 alone; the status lines printed Rust's
    /// names (`NotSigned`).
    #[test]
    fn the_default_ports_leave_winrm_alone_and_the_lines_read_in_words() {
        let p = plan(&parsed("--dir x --nodes 4 --synthetic 1")).unwrap();
        assert_eq!(p.base_port, DEFAULT_BASE_PORT);
        assert!((0..16).all(|i| usize::from(p.base_port) + i != 47_001));
        let mut s = crate::status::tests::sample();
        s.cycles[1].state = node_api::types::CycleState::NotSigned;
        let line = status_line("node-1", &s, 20_700);
        assert!(line.contains("cycle 20757 signed") && line.contains("cycle 20756 not signed"), "{line}");
        assert!(!line.contains("NotSigned") && !line.contains("Signed "), "{line}");
        let d = std::env::temp_dir().join(format!("validator-devnet-out-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let out = d.join("devnet-run.out");
        std::fs::write(
            &out,
            "starting

listening
the node: invalid: /ip4/127.0.0.1/tcp/47001: in use

",
        )
        .unwrap();
        assert_eq!(last_lines(&out, 2), vec!["listening", "the node: invalid: /ip4/127.0.0.1/tcp/47001: in use"]);
        assert!(last_lines(&d.join("none"), 3).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_flags_make_a_plan() {
        let p = plan(&parsed(
            "--dir x --nodes 3 --synthetic 6529 --first-day 20745 --last-day 20748 --cycle-seconds 120 \
             --faults 1:dual-mismatch:20746 --faults node-2:wrong-root:20747 --clone-key 0:2",
        ))
        .unwrap();
        assert_eq!((p.nodes, p.first_day, p.last_day, p.cycle_seconds, p.identities), (3, 20_745, 20_748, 120, 3));
        assert_eq!(p.bundles, Bundles::Synthetic { seed: 6529 });
        assert_eq!(p.faults[1].dual_mismatch_days, vec![20_746]);
        assert_eq!(p.faults[2].wrong_root_days, vec![20_747]);
        assert_eq!(p.clone_keys, vec![(0, 2)]);
        assert!(p.faults[0].ignore_key_elsewhere && p.faults[2].ignore_key_elsewhere);
        assert!(!p.faults[1].ignore_key_elsewhere);
        assert!(p.late.is_empty() && p.compare.is_empty());
        let p = plan(&parsed(
            "--dir x --nodes 3 --synthetic 1 --late node-2 --late 2 --compare 0 --faults 1:source-outage:20746",
        ))
        .unwrap();
        assert_eq!((p.late, p.compare), (vec![2], vec![0]));
        assert_eq!(p.faults[1].source_outage_days, vec![20_746]);
        let p = plan(&parsed("--dir x --nodes 4 --synthetic 1 --home node-3 --home 2")).unwrap();
        assert_eq!(p.home, vec![3, 2]);
        let (rack, onion, home) = (
            node_config(&p, 1, "127.0.0.1:1").unwrap(),
            node_config(&p, 0, "127.0.0.1:2").unwrap(),
            node_config(&p, 3, "127.0.0.1:3").unwrap(),
        );
        assert_eq!((rack.mode, rack.tor.enabled, rack.p2p.onion), (Mode::Rack, Some(false), false));
        assert_eq!((onion.mode, onion.tor.enabled, onion.p2p.onion), (Mode::Rack, Some(true), true));
        assert_eq!((home.mode, home.tor.enabled, home.tor.ethereum), (Mode::Home, Some(true), Some(false)));
        for bad in [
            "--dir x --synthetic 1 --home node-0",
            "--dir x --synthetic 1 --late node-0",
            "--dir x --synthetic 1 --late node-9",
            "--dir x --synthetic 1 --compare x",
            "--nodes 3 --synthetic 1",
            "--dir x --synthetic 1 --bundles y",
            "--dir x",
            "--dir x --bundles y",
            "--dir x --synthetic 1 --faults 9:wrong-root:1",
            "--dir x --synthetic 1 --faults 0:melt:1",
            "--dir x --synthetic 1 --clone-key 1:1",
            "--dir x --synthetic 1 --name Mainnet",
            "--dir x --synthetic 1 --wallet 0x12",
            "--dir x --synthetic 1 --chain --cycle-seconds 479",
        ] {
            assert!(plan(&parsed(bad)).is_err(), "{bad}");
        }
        // --chain: on its own clock's floor of 480 s cycles, and off by
        // default, whatever the clock.
        let p = plan(&parsed("--dir x --synthetic 1 --chain")).unwrap();
        assert!(p.chain);
        assert_eq!(p.cycle_seconds, 720);
        assert!(plan(&parsed("--dir x --synthetic 1 --chain --cycle-seconds 480")).unwrap().chain);
        let p = plan(&parsed("--dir x --synthetic 1 --cycle-seconds 120")).unwrap();
        assert!(!p.chain);
        let e = plan(&parsed("--dir x --synthetic 1 --chain --cycle-seconds 120")).unwrap_err();
        assert!(e.msg.contains("480"), "{}", e.msg);
        // --chain-slot-seconds: mainnet's 30 s on 2-hour cycles, 15 s on
        // 1-hour ones; a cycle that can't take the slot is refused, naming
        // one that can; only with --chain.
        let p = plan(&parsed("--dir x --synthetic 1 --chain --cycle-seconds 7200 --chain-slot-seconds 30")).unwrap();
        assert_eq!((p.cycle_seconds, p.chain_slot_seconds), (7_200, Some(30)));
        let p = plan(&parsed("--dir x --synthetic 1 --chain --cycle-seconds 3600 --chain-slot-seconds 15")).unwrap();
        assert_eq!(p.chain_slot_seconds, Some(15));
        assert_eq!(plan(&parsed("--dir x --synthetic 1 --chain")).unwrap().chain_slot_seconds, None);
        for (bad, says) in [
            (
                "--chain --cycle-seconds 3600 --chain-slot-seconds 30",
                "at 3600 s cycles a chain day holds 120 slots, too few for the chain's daily system work.",
            ),
            (
                "--chain --cycle-seconds 1800 --chain-slot-seconds 30",
                "at 1800 s cycles it comes to 1440 protocol seconds, which doesn't divide the day",
            ),
            (
                "--chain --chain-slot-seconds 30",
                "at 720 s cycles a chain day holds 3 epochs, and the chain needs at least 4.",
            ),
            (
                "--chain --cycle-seconds 7000 --chain-slot-seconds 30",
                "7000 s cycles don't divide the day's 86,400 seconds.",
            ),
        ] {
            let e = plan(&parsed(&format!("--dir x --synthetic 1 {bad}"))).unwrap_err();
            assert!(e.msg.starts_with("--chain-slot-seconds 30 needs --cycle-seconds 7200: "), "{bad}: {}", e.msg);
            assert!(e.msg.contains(says), "{bad}: {}", e.msg);
        }
        let e = plan(&parsed("--dir x --synthetic 1 --chain --cycle-seconds 7200 --chain-slot-seconds 1")).unwrap_err();
        assert_eq!(e.msg, "--chain-slot-seconds 1: 2 seconds or more");
        let e = plan(&parsed("--dir x --synthetic 1 --cycle-seconds 7200 --chain-slot-seconds 30")).unwrap_err();
        assert!(e.msg.contains("needs --chain"), "{}", e.msg);
    }

    /// `--waves-file` without `--import-file` is a usage error before any
    /// file is read: a node's start check holds the waves file to the
    /// identities file the release schedule names. With both, the check
    /// passes and the files are read (missing here, so the read refuses).
    #[test]
    fn a_waves_file_needs_the_import_file() {
        let e = plan(&parsed("--dir x --synthetic 1 --chain --waves-file w.bin")).unwrap_err();
        assert_eq!(e.msg, node::devnet_chain::WAVES_NEEDS_IMPORT);
        let e = plan(&parsed("--dir x --synthetic 1 --chain --waves-file w.bin --import-file i.bin")).unwrap_err();
        assert!(e.msg.starts_with("i.bin: ") && !e.msg.contains("needs --import-file"), "{}", e.msg);
    }

    /// `--waves-file` holds the node's waves cap, 64 MiB (P61 4.7's waves
    /// rule 1; `chain_node::genesis::MAX_WAVES_BYTES`), not the identities
    /// file's 256 MiB: a file one byte over is a usage error, one at the cap
    /// is read. Sparse files (`set_len`), so the test writes no 64 MiB.
    #[test]
    fn a_waves_file_over_64_mib_is_refused() {
        let most = chain_node::genesis::MAX_WAVES_BYTES;
        assert_eq!(most, 64 << 20);
        assert!(most < chain_node::genesis::MAX_IDENTITIES_BYTES);
        let d = std::env::temp_dir().join(format!("validator-devnet-waves-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let ids = d.join("identities.bin");
        std::fs::write(&ids, b"an identities file").unwrap();
        let sized = |name: &str, len: u64| {
            let f = d.join(name);
            std::fs::File::create(&f).unwrap().set_len(len).unwrap();
            f
        };
        let (over, at) = (sized("over.bin", most + 1), sized("at.bin", most));
        let args = |w: &std::path::Path| {
            format!("--dir x --synthetic 1 --chain --import-file {} --waves-file {}", ids.display(), w.display())
        };
        let e = plan(&parsed(&args(&over))).unwrap_err();
        assert_eq!(e.code, crate::cli::exit::USAGE, "{}", e.msg);
        assert_eq!(e.msg, format!("{}: {} bytes, past a node's limit", over.display(), most + 1));
        let p = plan(&parsed(&args(&at))).unwrap();
        assert_eq!(p.waves_file.map(|b| b.len() as u64), Some(most));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// DIR/wallets.json's entry: what a script signing as a test identity
    /// reads, by name.
    #[test]
    fn a_test_wallets_entry_names_its_identity_node_address_and_secret() {
        let e = wallet_entry(2, 1, "0x00000000000000000000000000000000000000aa", &[0x11; 32]);
        assert_eq!(e["identity"], 2);
        assert_eq!(e["node"], 1);
        assert_eq!(e["wallet"], "0x00000000000000000000000000000000000000aa");
        assert_eq!(e["secret"], format!("0x{}", "11".repeat(32)));
        assert_eq!(e.as_object().unwrap().len(), 4);
    }

    /// `devnet chain` refuses before it makes anything: a devnet with no
    /// chain, and a launch at or below the current one.
    #[test]
    fn a_relaunch_needs_a_chain_and_a_later_launch() {
        let dir = std::env::temp_dir().join(format!("validator-devnet-relaunch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let args = |s: &str| {
            let a: Vec<String> =
                format!("--dir {} {s}", dir.display()).split_whitespace().map(str::to_string).collect();
            cli::parse(&cli::DEVNET_CHAIN, &a).unwrap()
        };
        let e = run_chain(&args("--launch 2")).unwrap_err();
        assert!(e.msg.contains("devnet init --chain"), "{}", e.msg);
        let inp = node::devnet_chain::Inputs {
            name: "local".into(),
            launch: 3,
            cycle_seconds: 720,
            real_slot_ms: None,
            first_day: 20_800,
            grants_book: node::store::seal(&[1, 0, 0, 0, 0]),
            wallets: vec![[1; 20]],
            cutoff_block: 7,
            registry_domain: [2; 32],
            rule_days: Vec::new(),
            import_file: None,
            waves_file: None,
            eth_input: None,
        };
        node::devnet_chain::save_inputs(&dir, &inp).unwrap();
        for launch in ["2", "3"] {
            let e = run_chain(&args(&format!("--launch {launch}"))).unwrap_err();
            assert!(e.msg.contains("above the current launch, 3"), "{}", e.msg);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A devnet of two nodes: a valid genesis whose peer IDs are the
    /// nodes' identities, configurations that load, and every node holding
    /// every grant, each of a test wallet over the key of its node.
    #[test]
    fn init_makes_a_devnet_every_node_can_load() {
        let dir = std::env::temp_dir().join(format!("validator-devnet-init-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = plan(&parsed(&format!(
            "--dir {} --nodes 2 --identities 3 --synthetic 7 --first-day 20745 --last-day 20746 \
             --cycle-seconds 120 --clone-key 0:1 --late node-1 --compare node-1 \
             --wallet 0x1111111111111111111111111111111111111111 --wallet 0x1111111111111111111111111111111111111111",
            dir.display()
        )))
        .unwrap();
        assert_eq!(p.wallets.len(), 1, "a wallet given twice is one identity");
        let made = init(&p, false).unwrap();
        assert!(init(&p, false).is_err(), "an existing devnet needs --force");
        // What an init that failed part way left (no genesis yet): refused
        // without --force, and removed whole with it, keys included.
        std::fs::remove_file(&made.genesis_path).unwrap();
        let stale = dir.join("node-0").join("keys").join("stale.json");
        std::fs::write(&stale, b"{}").unwrap();
        assert!(init(&p, false).is_err(), "a partial devnet needs --force");
        let made = init(&p, true).unwrap();
        assert!(!stale.exists(), "the first try's files are gone");
        let g = common::read_genesis(&made.genesis_path).unwrap();
        assert_eq!(g, made.genesis);
        // Round 6's operator: an outside test wallet (an anvil account) is
        // an identity of its own, ranked last, with no grant of its own.
        assert_eq!(g.identities.len(), 4);
        assert_eq!(g.identities[3].wallets, vec!["0x1111111111111111111111111111111111111111".to_string()]);
        assert_eq!(g.identities[3].rank, 4);
        let net = g.network().unwrap();
        for (i, n) in g.nodes.iter().enumerate() {
            let data = DataDir::new(dir.join(&n.name));
            let l = common::load(&data, None).unwrap();
            assert_eq!(l.network.chain_id, net.chain_id);
            let key = node_net::hosts::load_or_create_identity(&data.p2p_identity()).unwrap();
            assert_eq!(key.public().to_peer_id().to_base58(), n.peer_id, "{}", n.name);
            let store = node::FileStore::open(&data.store()).unwrap();
            let book = store.book(BookKind::Grants).unwrap().unwrap();
            let (grants, dropped) = node::books::Grants::decode(&book, &net.registry_domain).unwrap();
            assert_eq!((grants.held.len(), dropped), (3, 0));
            let (signer, _) = crate::keygen::open_signer(&l).unwrap();
            // node-0 holds identities 0 and 2; node-1 holds identity 1 and node-0's clones.
            assert_eq!(signer.keys().unwrap().len(), if i == 0 { 2 } else { 3 }, "{}", n.name);
            // node-1 is a late joiner that compares; node-0 neither.
            let d = l.config.config.devnet.as_ref().unwrap();
            assert_eq!(d.history_from_network, i == 1, "{}", n.name);
            assert_eq!(l.config.config.compare.enabled, i == 1, "{}", n.name);
        }
        // `devnet sign`: node-0's test wallet of identity 2 signs a digest
        // that recovers to it; another node's wallet is not there.
        let data0 = DataDir::new(dir.join("node-0"));
        let account = g.identities[2].wallets[0].clone();
        let secret = test_wallet_secret(&data0, &account).unwrap();
        let digest = [7u8; 32];
        let sig = keys::eip712::sign(&secret, &digest).unwrap();
        assert_eq!(keys::eip712::recover(&digest, &sig).unwrap().to_string(), account.to_lowercase());
        assert!(test_wallet_secret(&data0, &g.identities[1].wallets[0]).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
