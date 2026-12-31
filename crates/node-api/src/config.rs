//! `config.toml` (ARCHITECTURE.md, "Configuration").
//!
//! Every section and field is optional; [`Config::load`] fills defaults,
//! then [`Config::validate`] resolves the mode-dependent ones and refuses
//! contradictions. Unknown fields are refused, so a typo never silently
//! falls back to a default. A file states `format = 1`.

use crate::network::{NetworkKind, NetworkParams};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The configuration file's format.
pub const CONFIG_FORMAT: u32 = 1;

/// The page's address that `validator init` wrote into `[ui] bind` up to
/// 0.1.0-rc.7. It reads as no address given (B130): 6529 Desktop asks for
/// port 6529 for its own window first, and a fixed port lets any website
/// a holder visits find out that this computer runs a validator by timing
/// 127.0.0.1:6529.
pub const OLD_DEFAULT_UI_BIND: &str = "127.0.0.1:6529";

/// The local UI's and API's IP address when `ui.bind` names none: loopback
/// only (D120). The port is this install's own, chosen at random
/// (`node_ui::port`).
pub const DEFAULT_UI_IP: std::net::Ipv4Addr = std::net::Ipv4Addr::LOCALHOST;

/// Home or rack (P53 §8.1, VA19).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Outbound only, Tor by default, a fresh peer identity per session,
    /// Kademlia client.
    #[default]
    Home,
    /// Public listening (or behind sentries), a stable identity, Tor off by
    /// default.
    Rack,
}

/// Which network.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkChoice {
    /// `6529-validator-1`.
    #[default]
    Mainnet,
    /// A devnet, described by `[devnet] genesis`.
    Devnet,
}

/// The whole file.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Must be [`CONFIG_FORMAT`].
    #[serde(default = "format_default")]
    pub format: u32,
    /// `mainnet` (default) or `devnet`.
    #[serde(default)]
    pub network: NetworkChoice,
    /// `home` (default) or `rack`.
    #[serde(default)]
    pub mode: Mode,
    /// `[node]`.
    #[serde(default)]
    pub node: NodeSection,
    /// `[keys]`.
    #[serde(default)]
    pub keys: KeysSection,
    /// `[ethereum]`.
    #[serde(default)]
    pub ethereum: EthereumSection,
    /// `[tor]`.
    #[serde(default)]
    pub tor: TorSection,
    /// `[p2p]`.
    #[serde(default)]
    pub p2p: P2pSection,
    /// `[privacy]`: read and ignored, never written (D161).
    #[serde(default, skip_serializing)]
    pub privacy: PrivacySection,
    /// Ignore legacy settings. Write an explicit opt-out for older clients.
    #[serde(default, deserialize_with = "old_compare", serialize_with = "save_compare_off")]
    pub compare: CompareSection,
    /// `[location]`.
    #[serde(default)]
    pub location: LocationSection,
    /// `[ui]`.
    #[serde(default)]
    pub ui: UiSection,
    /// `[dual_run]`.
    #[serde(default)]
    pub dual_run: DualRunSection,
    /// `[log]`.
    #[serde(default)]
    pub log: LogSection,
    /// `[update]`: the release check (`docs/releases-feed.md`). Written to
    /// the file only when it differs from the defaults.
    #[serde(default, skip_serializing_if = "UpdateSection::is_default")]
    pub update: UpdateSection,
    /// `[chain]`: a devnet's own 6529 chain checkpoint, and API mode
    /// (`[chain.api]`). Written to the file only when set.
    #[serde(default, skip_serializing_if = "ChainSection::is_default")]
    pub chain: ChainSection,
    /// `[content]`: identities' documents and pictures from IPFS
    /// ([`crate::content`]). Written to the file only when it differs from
    /// the defaults.
    #[serde(default, skip_serializing_if = "ContentSection::is_default")]
    pub content: ContentSection,
    /// `[devnet]`: required with `network = "devnet"`, refused otherwise.
    #[serde(default)]
    pub devnet: Option<DevnetSection>,
}

fn format_default() -> u32 {
    CONFIG_FORMAT
}

/// `[node]`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeSection {
    /// A local label for this machine ("Closet Pi"). Shown in the UI; never
    /// published, never sent to a peer.
    #[serde(default)]
    pub name: Option<String>,
    /// What this machine does while no authorization of its key counts
    /// (D156), shown in the status: a Sentry, a Bootstrap, or (absent) a
    /// Watcher. A machine whose authorization counts, usually from the day
    /// after the wallet signs it, is a Signer whatever this says.
    #[serde(default)]
    pub role: Option<KeylessRole>,
    /// "Keep this computer awake while plugged in" (macOS and Windows): the
    /// running validator keeps the system from sleeping while it runs on
    /// AC power, and nothing more. Absent, it is on for the main network on
    /// macOS and Windows, an install from before the switch included, as
    /// `[update] auto` is (owner: defaults on), and off elsewhere
    /// ([`Config::keeps_awake`]). Written only when it differs from that
    /// ([`stored_keep_awake`]). The holder changes it with the switch in
    /// Settings, or here; the running validator reads the file again within
    /// seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_awake: Option<bool>,
}

/// Whether the validator can keep a computer on `os`
/// (`std::env::consts::OS`) awake: macOS and Windows.
pub fn keep_awake_here(os: &str) -> bool {
    matches!(os, "macos" | "windows")
}

/// `[node] keep_awake` as Settings writes `on` for a configuration on
/// `network`, on `os`: nothing when it is the default ([`Config::keeps_awake`]).
pub fn stored_keep_awake(on: bool, network: NetworkChoice, os: &str) -> Option<bool> {
    let default = network == NetworkChoice::Mainnet && keep_awake_here(os);
    (on != default).then_some(on)
}

/// The warning for `[node] keep_awake` turned on where it does nothing.
fn keep_awake_warning(keep_awake: Option<bool>, os: &str) -> Option<String> {
    (keep_awake == Some(true) && !keep_awake_here(os))
        .then(|| "node.keep_awake: keeps a Mac or a Windows PC awake; on this system it does nothing".to_string())
}

/// A machine's role while it has no key a wallet authorized (D156). Each
/// only relays: it holds no key, signs nothing and names no account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KeylessRole {
    /// Follows the network and checks each day's result: every install
    /// starts as one.
    Watcher,
    /// Relays for the validators behind it.
    Sentry,
    /// A first peer for new validators, which serves them the history; it
    /// may run at home over Tor.
    Bootstrap,
}

impl KeylessRole {
    /// The status's name for it ([`crate::status::StatusSnapshot::role`]).
    pub fn code(self) -> &'static str {
        match self {
            KeylessRole::Watcher => crate::status::ROLE_WATCHER,
            KeylessRole::Sentry => crate::status::ROLE_SENTRY,
            KeylessRole::Bootstrap => crate::status::ROLE_BOOTSTRAP,
        }
    }
}

/// `[keys]` (P53 §5.6).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysSection {
    /// The keystores' password file, readable only by the service user.
    /// Relative paths are under the data directory.
    #[serde(default = "password_default")]
    pub password_file: PathBuf,
    /// Allow a plaintext key file with 0600 permissions (P53 §5.6: only
    /// behind an explicit flag).
    #[serde(default)]
    pub allow_plaintext: bool,
}

fn password_default() -> PathBuf {
    PathBuf::from("secrets").join("password")
}

impl Default for KeysSection {
    fn default() -> Self {
        KeysSection { password_file: password_default(), allow_plaintext: false }
    }
}

/// `[ethereum]` (P53 §11). Server entries are `name=url` or `url`. Empty
/// lists take [`ServerSpec::public_defaults`]. Every answer is checked
/// against Ethereum (D118), so the choice affects speed and privacy, not
/// correctness.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EthereumSection {
    /// Execution JSON-RPC servers: headers, receipts, blocks.
    #[serde(default)]
    pub execution: Vec<String>,
    /// Beacon API servers with the light-client routes.
    #[serde(default)]
    pub beacon: Vec<String>,
    /// Servers that answer `eth_getProof` at B_N once it is hours old
    /// (archive state, P53 VR5).
    #[serde(default)]
    pub archive: Vec<String>,
    /// A trusted beacon block root to start the light client from. Without
    /// one, the first beacon server's finalized root, confirmed by at least
    /// two servers, is used and the node says so.
    #[serde(default)]
    pub checkpoint: Option<String>,
    /// Calls a second to each execution server.
    #[serde(default = "rate_default")]
    pub rpc_rate: f64,
    /// Header-walk and receipt workers. Sixteen since rc.8: receipts through
    /// Tor came three times as fast as with six, measured (the header walk
    /// stays at the servers' rate limits whatever the count).
    #[serde(default = "workers_default")]
    pub workers: u32,
    /// The operator's own node: OWN_NODE needs its consensus client
    /// (P53 §11.1).
    #[serde(default)]
    pub own_node: Option<OwnNodeSection>,
    /// `[ethereum.history]`.
    #[serde(default)]
    pub history: HistorySection,
    /// The blocks below its finalized block at which the execution servers
    /// still keep state, so answer `eth_getProof` (the prove route's account
    /// and slot proofs; receipts and logs are kept at any age):
    /// [`crate::chain::ETH_STATE_KEEP_BLOCKS`] when absent
    /// ([`EthereumSection::state_keep_blocks`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_keep_blocks: Option<u64>,
}

impl EthereumSection {
    /// `state_keep_blocks`, or its default.
    pub fn state_keep_blocks(&self) -> u64 {
        self.state_keep_blocks.unwrap_or(crate::chain::ETH_STATE_KEEP_BLOCKS)
    }
}

fn rate_default() -> f64 {
    15.0
}

fn workers_default() -> u32 {
    16
}

impl Default for EthereumSection {
    fn default() -> Self {
        EthereumSection {
            execution: vec![],
            beacon: vec![],
            archive: vec![],
            checkpoint: None,
            rpc_rate: rate_default(),
            workers: workers_default(),
            own_node: None,
            history: HistorySection::default(),
            state_keep_blocks: None,
        }
    }
}

/// `[ethereum.own_node]`: the operator's own clients, usually local.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnNodeSection {
    /// The execution client's JSON-RPC, such as `http://127.0.0.1:8545`.
    pub execution: String,
    /// The consensus client's beacon API, such as `http://127.0.0.1:5052`.
    pub beacon: String,
}

/// How the node holds the history (P53 §11.4, D130).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HistoryChoice {
    /// From the network's agreement (D130), the default.
    #[default]
    Network,
    /// Check every block from A_N's deployment (D118), with an own node or
    /// era1 files.
    Full,
    /// `eth_getLogs` on trust: computes and reports, never signs
    /// (development only).
    Unchecked,
}

/// `[ethereum.history]`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistorySection {
    /// `network` (default), `full` or `unchecked`.
    #[serde(default)]
    pub mode: HistoryChoice,
    /// era1 files for the pre-merge range of a full check.
    #[serde(default)]
    pub era1_dir: Option<PathBuf>,
    /// A history bundle file (or `https://` URL) to take instead of asking
    /// peers for one. It is checked against the agreed `historyRoot` all
    /// the same.
    #[serde(default)]
    pub bundle: Option<String>,
    /// `eth_getLogs` servers for `unchecked`.
    #[serde(default)]
    pub logs: Vec<String>,
    /// History checkpoints of the operator's own (D156), in the form the
    /// release carries (`node_api::release::HistoryCheckpoint`:
    /// `cycle:cutoff number:historyRoot:historyCount:cycleRoot:rosterRoot`),
    /// used with the release's and the signed release list's. A devnet has
    /// no release checkpoint: one set here is its only one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checkpoints: Vec<String>,
}

/// How Tor circuits are shared between remote servers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Isolation {
    /// One circuit family per server per day: no exit sees two servers, and
    /// a server cannot link one day's requests to the next by circuit.
    #[default]
    PerServer,
    /// A fresh isolation token per request: slower, nothing linked.
    PerRequest,
}

/// `[tor]` (P53 §8.1, VA19).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TorSection {
    /// The built-in Tor client. Default: on at home, off in a rack.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Remote Ethereum servers through Tor. Default: as `enabled`.
    #[serde(default)]
    pub ethereum: Option<bool>,
    /// Route remote downloads through Tor. Defaults to `enabled`.
    #[serde(default)]
    pub fetches: Option<bool>,
    /// Bridge lines, where Tor is blocked. Set, they take precedence: Tor
    /// uses them and nothing else (no bridge ladder).
    #[serde(default)]
    pub bridges: Vec<String>,
    /// A pluggable transport binary for the bridges. Default: the lyrebird
    /// beside the validator (obfs4, WebTunnel, Snowflake).
    #[serde(default)]
    pub pluggable_transport: Option<PathBuf>,
    /// Always use a bridge ("Always use a bridge"): the bridge ladder never
    /// tries Tor's ordinary relays, on any network, not even after the
    /// bridges failed. Off by default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub always_bridge: bool,
    /// Hide which blocks are mine ("Hide which blocks are mine", W10): at
    /// home over Tor, the session host sends one padded message of
    /// blockMaxHomeBytes to two peers every slot, the home's block in its
    /// turn and a dummy otherwise, so someone watching the home's line can't
    /// tell its turns. About 100 MB a day more upload. Read when the network
    /// hosts launch, so it takes effect at the next start. Does nothing on a
    /// home Bootstrap (`p2p.bootstrap_service`), which sends its own
    /// messages unpadded. Off by default.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hide_block_turns: bool,
    /// Ask the Tor Project's bridge service for other bridges once the
    /// built-in ones failed (D163): through Tor's domain-fronted path, with
    /// the country code (`[location] country`) when one is set. On by
    /// default; off, the bridge ladder never contacts it.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub bridge_service: bool,
    /// A proxy for Tor's own connections, for a network that lets
    /// connections out only through its proxy: `socks5://IP:port`,
    /// `socks4://IP:port` or `http://IP:port` (HTTP CONNECT), an IP
    /// address. The bridge program goes through it too. Settings › Privacy
    /// and `validator tor proxy` set it ([`crate::proxy::check`]), in
    /// effect at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// Hosts and networks reached directly, never through Tor: the
    /// operator's own node. Entries are host names, IP addresses or CIDR
    /// blocks ([`check_direct_entry`]: no block wider than /16 or /48
    /// outside local space). Loopback and private addresses and
    /// `localhost` are always direct; a `*.local` or `*.localhost` name
    /// only when listed here.
    #[serde(default)]
    pub direct: Vec<String>,
    /// `per-server` (default) or `per-request`.
    #[serde(default)]
    pub isolation: Isolation,
    /// Seconds to build a circuit and open a stream.
    #[serde(default = "tor_connect_default")]
    pub connect_timeout_secs: u64,
    /// Seconds for a whole request over Tor.
    #[serde(default = "tor_request_default")]
    pub request_timeout_secs: u64,
}

fn yes() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

fn tor_connect_default() -> u64 {
    60
}

fn tor_request_default() -> u64 {
    180
}

impl Default for TorSection {
    fn default() -> Self {
        TorSection {
            enabled: None,
            ethereum: None,
            fetches: None,
            bridges: vec![],
            pluggable_transport: None,
            always_bridge: false,
            hide_block_turns: false,
            bridge_service: true,
            proxy: None,
            direct: vec![],
            isolation: Isolation::default(),
            connect_timeout_secs: tor_connect_default(),
            request_timeout_secs: tor_request_default(),
        }
    }
}

/// A `[tor] bridges` line Tor can't use on this computer (B139).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeSkip {
    /// The line as `config.toml` (or Settings) has it, trimmed.
    pub line: String,
    /// `WEB_ADDRESS` (a web address, such as the bridge page's own),
    /// `TRANSPORT` (a transport this validator doesn't carry), `NO_PROGRAM`
    /// (no bridge program for its transport) or `UNREADABLE` (Tor can't
    /// read it).
    pub code: String,
    /// The transport it needs, for `TRANSPORT` and `NO_PROGRAM`.
    pub transport: Option<String>,
}

/// `[tor] bridges` sorted into the lines Tor uses and the ones it can't
/// (B139). One line Arti can't read fails Tor's whole configuration, so
/// every line is checked first: node-net's [`BridgeCheck`] with Arti's own
/// parser, which the node takes from outside, as it depends on no Tor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BridgeSort {
    /// The lines Tor uses, as it gets them, each once.
    pub lines: Vec<String>,
    /// The lines it can't use.
    pub skipped: Vec<BridgeSkip>,
    /// `pluggable_transport` names a program that isn't there.
    pub missing_program: bool,
}

impl BridgeSort {
    /// The check without Tor's parser, for a node given none: a line whose
    /// first word is a web address (the bridge page's own) is skipped, the
    /// others kept as written.
    pub fn without_tor(tor: &TorSection) -> BridgeSort {
        let mut out = BridgeSort::default();
        for line in tor.bridges.iter().map(|l| l.trim()).filter(|l| !l.is_empty()) {
            let mut words = line.split_whitespace();
            let mut first = words.next().unwrap_or_default();
            if first.eq_ignore_ascii_case("bridge") {
                first = words.next().unwrap_or_default();
            }
            let lower = first.to_ascii_lowercase();
            let web = lower.starts_with("http:")
                || lower.starts_with("https:")
                || first.contains(['/', '?', '#'])
                || (first.contains('.') && !first.contains(':') && first.parse::<std::net::IpAddr>().is_err());
            if web {
                out.skipped.push(BridgeSkip { line: line.into(), code: "WEB_ADDRESS".into(), transport: None });
            } else if !out.lines.iter().any(|l| l == line) {
                out.lines.push(line.into());
            }
        }
        out
    }
}

/// The bridge check (B139): node-net's, with Arti's parser
/// (`node_net::bridges::held`), handed to the node by `validator run`.
pub type BridgeCheck = std::sync::Arc<dyn Fn(&TorSection) -> BridgeSort + Send + Sync>;

/// A bridge line as an alert or Settings names it: its first 28 characters,
/// then "…". Enough to tell which line, not a whole bridge's address and
/// keys (p2p's `tor::lines::shorten` says the same).
pub fn bridge_line_start(line: &str) -> String {
    const SHOWN: usize = 28;
    let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() <= SHOWN {
        return line;
    }
    let mut s: String = line.chars().take(SHOWN).collect();
    s.push('…');
    s
}

/// A peer identity's lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentityChoice {
    /// A fresh identity per session (home default).
    Fresh,
    /// Kept in the data directory (rack default).
    Stable,
}

impl P2pSection {
    /// `onion = true` written in the file: a rack's or a devnet node's
    /// onion service.
    pub fn onion_asked(&self) -> bool {
        self.onion
    }

    /// `[p2p] wave_relay_records`, or the release's default
    /// ([`WAVE_RELAY_RECORDS_DEFAULT`]). Where it is taken: node-net's
    /// `hosts::wave_relay_keys` (a clearnet rack or a devnet node).
    pub fn wave_relay_records(&self) -> bool {
        self.wave_relay_records.unwrap_or(WAVE_RELAY_RECORDS_DEFAULT)
    }

    /// "Accept connections through Tor" at home with Tor: on unless the
    /// holder turned it off (`accept_tor = false`).
    pub fn accepts_tor(&self) -> bool {
        self.accept_tor.unwrap_or(true)
    }
}

/// `[p2p]` (P53 §8).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P2pSection {
    /// Bootstrap multiaddrs, added to the release's list.
    #[serde(default)]
    pub bootstrap: Vec<String>,
    /// Use only `bootstrap`, not the release's list (VX10).
    #[serde(default)]
    pub replace_bootstrap: bool,
    /// Listening multiaddrs. Rack only.
    #[serde(default)]
    pub listen: Vec<String>,
    /// Addresses to announce. Rack only.
    #[serde(default)]
    pub external: Vec<String>,
    /// Host an onion service for peers on a rack or a devnet node (and
    /// later the paired app). At home the service follows
    /// [`P2pSection::accept_tor`] instead: every release up to rc.13 wrote
    /// `onion = false` into every file, so it can't say the holder's
    /// choice there.
    #[serde(default)]
    pub onion: bool,
    /// "Accept connections through Tor" at home with Tor (the peer-to-peer
    /// release): unset, on; `false`, the holder turned it off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_tor: Option<bool>,
    /// Circuit relays for a home node where Tor and bridges fail.
    #[serde(default)]
    pub relays: Vec<String>,
    /// Offer the validator's relay service. Rack only, opt-in. It needs at
    /// least 20 Mbit/s of upload: its answers and its other bytes below the
    /// daily votes take up to 1 MiB/s (design 4.2).
    #[serde(default)]
    pub relay_service: bool,
    /// Talk only to these sentries (rack behind sentries).
    #[serde(default)]
    pub sentries: Vec<String>,
    /// Direct gossip peers, rack only: a sentry lists its validators, a
    /// validator behind sentries lists its sentries. Each is a peer ID or
    /// an address ending in `/p2p/<peer id>` (only the peer ID is used; the
    /// address is not dialed). The two send each other every vote and every
    /// other gossip message, outside gossipsub's mesh, which a busy sentry
    /// prunes every few seconds: on rc.8 a validator, an inbound peer of its
    /// sentries, was outside their meshes most of the time and heard about
    /// one vote in six late. List both sides in the same rollout. Empty by
    /// default, and written only when set; no home node needs it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direct_peers: Vec<String>,
    /// `fresh` or `stable`. Default: fresh at home, stable in a rack (and
    /// at home with `bootstrap_service`).
    #[serde(default)]
    pub identity: Option<IdentityChoice>,
    /// Help new validators find the network: at home, with Tor on, serve as
    /// a Bootstrap through an onion service (no port forwarding, no public
    /// IP). It keeps one onion address and one peer ID across restarts, so
    /// others can add it: they recognise this computer's validator across
    /// restarts, but not where it is. Off by default; a rack listening
    /// publicly is a Bootstrap already.
    #[serde(default)]
    pub bootstrap_service: bool,
    /// Inbound connections at most (B114). Unset: 64 at home, the
    /// protocol's estimate; 16,384 on a rack (P53 8.7), within
    /// [`P2P_MAX_INBOUND_MAX`] (32,768). A Bootstrap that every validator
    /// connects to raises it (6529's run 512); 1 to [`P2P_MAX_INBOUND_MAX`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_inbound: Option<u32>,
    /// A rack's measured uplink, in bytes a second: the operator's or the
    /// release tooling's clearnet measurement. The rack's chain budget is
    /// two-thirds of it and never below 16 MiB/s (P53 8.7; p2p's
    /// `ChainBudget::rack_for_uplink`). Unset, the floor. Rack only; 1 to
    /// [`P2P_RACK_UPLINK_MAX`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rack_uplink_bytes_per_sec: Option<u64>,
    /// Keep the wave relays' provider records (wave-net): a clearnet rack,
    /// or a devnet node, keeps at most 20 records of the relays key of the
    /// chain it carries, so that relays find each other through the
    /// validator network without being its peers (p2p's
    /// `HostConfig::kad_provider_keys`). Unset: the release's default,
    /// [`WAVE_RELAY_RECORDS_DEFAULT`], off until wave-net ships. Rack only,
    /// and not behind sentries; written only when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wave_relay_records: Option<bool>,
}

/// Whether a rack keeps the wave relays' provider records when
/// `[p2p] wave_relay_records` is unset: off until wave-net ships, when a
/// release turns it on for every clearnet rack. That release's notes say
/// that relays find each other through the validator network only once
/// the racks closest to a chain's relays key run it; until then, through
/// the relay addresses they are given.
pub const WAVE_RELAY_RECORDS_DEFAULT: bool = false;

/// The largest `[p2p] max_inbound` a node takes: twice a release-list
/// rack's 16,384 inbound connections (P53 8.7), so the busiest rack's peak
/// of about 10,000 during an update's handovers has room to spare. A
/// rack's service unit allows 65,536 open files.
pub const P2P_MAX_INBOUND_MAX: u32 = 32_768;

/// The largest `[p2p] rack_uplink_bytes_per_sec` a node takes: 10 Gbit/s.
pub const P2P_RACK_UPLINK_MAX: u64 = 1_250_000_000;

/// The least uplink a rack on the release's list should have: 200 Mbit/s.
/// Below it validation warns: the rack's chain budget, at its floor of 16
/// MiB/s, is more than two-thirds of the uplink. At 200 Mbit/s itself
/// two-thirds is a little under the floor (16,666,666 B/s).
pub const P2P_RACK_UPLINK_LISTED_MIN: u64 = 25_000_000;

/// The peer ID in a `[p2p] direct_peers` entry: the entry itself, or what
/// follows the `/p2p/` that ends an address. This checks the shape (46 to
/// 60 base58 characters, as libp2p's peer IDs are); node-net parses it.
///
/// # Errors
///
/// What is wrong with the entry, in a few words.
pub fn direct_peer_id(entry: &str) -> Result<&str, String> {
    const BASE58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let e = entry.trim();
    let id = if e.starts_with('/') {
        match e.rsplit_once("/p2p/") {
            Some((_, id)) if !id.contains('/') => id,
            _ => return Err("an address must end in /p2p/<peer id>".into()),
        }
    } else {
        e
    };
    if !(46..=60).contains(&id.len()) || !id.chars().all(|c| BASE58.contains(c)) {
        return Err("not a peer ID (46 to 60 base58 characters, such as 12D3KooW and 44 more)".into());
    }
    Ok(id)
}

/// `[privacy]`: nothing in it has an effect. Releases before 0.1.0-rc.6
/// read `publish_delay` here, and Settings could write it. Since D161 a
/// validator sends its vote as soon as it signs, so the key is still read,
/// for a `config.toml` written before, and ignored; the next change from
/// Settings drops the section from the file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivacySection {
    /// Ignored (D161).
    #[serde(default)]
    pub publish_delay: Option<bool>,
}

/// Older files may list these settings. None of them starts a comparison.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CompareSection {
    /// Ignored.
    pub enabled: bool,
    /// Ignored.
    pub gateways: Vec<String>,
    /// Ignored.
    pub api_opt_in: bool,
}

fn old_compare<'de, D: serde::Deserializer<'de>>(d: D) -> Result<CompareSection, D::Error> {
    CompareSection::deserialize(d)?;
    Ok(CompareSection::default())
}

// Version 0.31.18 would fetch published results if the section were missing.
// Saving a setting and then rolling back must not turn a fetch back on.
fn save_compare_off<S: serde::Serializer>(_: &CompareSection, s: S) -> Result<S::Ok, S::Error> {
    CompareSection::default().serialize(s)
}

fn true_default() -> bool {
    true
}

/// `[location]` (P53 §15.3, D124, D126, D127, D159). Nothing here is
/// published unless its `publish_*` is on: the continent and the kind of
/// place by default, the country by default only in a data center.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocationSection {
    /// Look up this machine's country, state and provider class locally
    /// (the IP never leaves the machine). Default on.
    #[serde(default)]
    pub detect: Option<bool>,
    /// An ISO 3166-1 alpha-2 country, or SPACE for hardware in space.
    #[serde(default)]
    pub country: Option<String>,
    /// A correction of the detected state (ISO 3166-2, D127 countries).
    #[serde(default)]
    pub state: Option<String>,
    /// A chosen metro area from the list (D127).
    #[serde(default)]
    pub metro: Option<String>,
    /// Publish the continent and the kind of place in CycleReports (P53
    /// §15.3 tier 1; "Show my continent"). On by default. Off, the reports
    /// carry neither; this machine still shows them as its own label.
    #[serde(default = "true_default")]
    pub publish_continent: bool,
    /// Publish the country in CycleReports (D126, D159; "Show my
    /// country"). Unset: on when this machine's address is a data
    /// center's (the IP data names a hosting provider, and the kind of
    /// place is data center), off otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_country: Option<bool>,
    /// Publish the state (D127). Off by default.
    #[serde(default)]
    pub publish_state: bool,
    /// Publish the metro area (D127). Off by default.
    #[serde(default)]
    pub publish_metro: bool,
    /// The coarse public label (P53 §15.3 tier 1): `home`, `office`,
    /// `rack`, `off-grid` or `sea`. Default: `home` at home, `rack` in a
    /// rack.
    #[serde(default)]
    pub infrastructure: Option<String>,
    /// Let `detect` ask outside services (STUN, DNS and HTTPS echoes run by
    /// Google, Cloudflare, Twilio, OpenDNS and Amazon) for this machine's
    /// public address, when its own interfaces and the router give none.
    /// They see that address, outside Tor. Default: off while Tor is on,
    /// on when it is off (peers and servers see the address then anyway).
    #[serde(default)]
    pub outside_lookup: Option<bool>,
}

impl Default for LocationSection {
    /// What a file without `[location]` means: detection on, the
    /// continent and the kind of place published, nothing finer.
    fn default() -> Self {
        LocationSection {
            detect: None,
            country: None,
            state: None,
            metro: None,
            publish_continent: true,
            publish_country: None,
            publish_state: false,
            publish_metro: false,
            infrastructure: None,
            outside_lookup: None,
        }
    }
}

/// `[ui]` (D120).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiSection {
    /// Serve the built-in UI and the local API.
    #[serde(default = "true_default")]
    pub enabled: bool,
    /// The holder's own address (IP and port), kept as given. Unset, the
    /// page listens on loopback, on this install's own port, chosen at
    /// random once and kept in `ui/port.json` (B130). The old default,
    /// [`OLD_DEFAULT_UI_BIND`], reads as unset and is not written back.
    #[serde(default, deserialize_with = "holder_bind", skip_serializing_if = "Option::is_none")]
    pub bind: Option<String>,
    /// Allow a non-loopback `bind`, with a one-time token printed at start.
    #[serde(default)]
    pub lan: bool,
    /// Open the UI in the default browser at start (desktop sessions).
    #[serde(default = "true_default")]
    pub open_browser: bool,
    /// Show times in this computer's time zone, with UTC beside them, on
    /// the page and in `validator status` ("Show this computer's time").
    /// Off by default: every time is in UTC, so a screenshot doesn't give
    /// away the holder's time zone (B134). Written only when on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_time: bool,
}

/// `[ui] bind` as read: the old default is no address given (B130).
fn holder_bind<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let s = Option::<String>::deserialize(d)?;
    Ok(s.filter(|b| b.trim() != OLD_DEFAULT_UI_BIND))
}

impl Default for UiSection {
    fn default() -> Self {
        UiSection { enabled: true, bind: None, lan: false, open_browser: true, local_time: false }
    }
}

/// Where the page listens (B130).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiListen {
    /// `ui.bind`, the holder's own address: that one, and no other.
    Own(std::net::SocketAddr),
    /// This install's own port on this IP: loopback, or every interface
    /// with `ui.lan`.
    Install(std::net::IpAddr),
}

impl UiSection {
    /// Where the page listens: `bind`, except that with `lan` on and a
    /// loopback `bind` it is every interface on that port; with no `bind`,
    /// this install's own port, on loopback or (`lan`) every interface.
    /// Settings › Access writes `lan` alone (round 2: the toggle was saved,
    /// and after the restart the page still answered on loopback only).
    ///
    /// # Errors
    ///
    /// `bind` is not an IP address and port.
    pub fn listen(&self) -> Result<UiListen, String> {
        let every = std::net::IpAddr::from(std::net::Ipv4Addr::UNSPECIFIED);
        let Some(bind) = &self.bind else {
            return Ok(UiListen::Install(if self.lan { every } else { DEFAULT_UI_IP.into() }));
        };
        let a: std::net::SocketAddr =
            bind.trim().parse().map_err(|_| format!("ui.bind {bind:?} is not an IP address and port"))?;
        Ok(UiListen::Own(if self.lan && a.ip().is_loopback() { std::net::SocketAddr::new(every, a.port()) } else { a }))
    }
}

/// `[dual_run]` (D125): the two built-in implementations always run; the
/// Python reference is an optional third.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DualRunSection {
    /// Run the Python reference too.
    #[serde(default)]
    pub python: bool,
    /// The interpreter (3.10 or later).
    #[serde(default = "python_default")]
    pub python_bin: String,
    /// The directory that contains the Python TDH model.
    #[serde(default)]
    pub reference_dir: Option<PathBuf>,
    /// Seconds the Python run may take.
    #[serde(default = "python_timeout_default")]
    pub timeout_secs: u64,
}

fn python_default() -> String {
    "python3".to_string()
}

fn python_timeout_default() -> u64 {
    300
}

impl Default for DualRunSection {
    fn default() -> Self {
        DualRunSection {
            python: false,
            python_bin: python_default(),
            reference_dir: None,
            timeout_secs: python_timeout_default(),
        }
    }
}

/// The signed release list a node reads by default.
pub const DEFAULT_UPDATE_URL: &str = "https://6529.io/validator/releases.json";

/// `[update]`: the release check and automatic updates
/// (`docs/releases-feed.md`). The node itself installs nothing: it tells
/// the holder a newer release is out and, with `auto` on, downloads it for
/// the separate updater to install (P36).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSection {
    /// Fetch the list at `url`: once at start, then once an hour at a
    /// random minute, through Tor when `tor.fetches` is on. Default: on
    /// (mainnet), off on a devnet. Off, the node still takes signed lists
    /// from its peers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<bool>,
    /// The list (`https://`). Default: [`DEFAULT_UPDATE_URL`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Install updates automatically (`docs/releases-feed.md` section 10):
    /// the node downloads a newer release by itself and the updater
    /// installs it after the day's vote. Default: on, on every network.
    /// Written only when off. It needs `check` on: with the check off,
    /// nothing is fetched, so nothing installs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto: Option<bool>,
}

/// `[chain]`: the 6529 chain on this node.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainSection {
    /// A devnet's own chain checkpoint (CHAIN-SPEC 2.7), in the form a
    /// release carries (`node_api::release::ChainCheckpoint`:
    /// `networkId:epoch:slot:root:tdhDay:time`), in place of the release's.
    /// A devnet's release carries none, so this is its only one. Mainnet
    /// takes only the release's: set here, it is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<String>,
    /// `[chain.api]`: API mode, the public chain gateway's read-and-submit
    /// API on a listener of its own. Off unless set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<ChainApiSection>,
    /// `[chain.eth_prove]`: the prove route's limits, each its default
    /// when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eth_prove: Option<ChainEthProveSection>,
}

impl ChainSection {
    /// No field set: the section is left out of the file.
    pub fn is_default(&self) -> bool {
        self.checkpoint.is_none() && self.api.is_none() && self.eth_prove.is_none()
    }
}

/// `[content]`: identities' profile documents and pictures from IPFS
/// ([`crate::content`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentSection {
    /// Fetch identities' documents and pictures. Off: the page shows what
    /// this computer holds already. Pictures wait for the configured list.
    #[serde(default = "true_default")]
    pub enabled: bool,
    /// IPFS gateways (`https://` only), asked in turn. Empty: the built-in
    /// public ones ([`crate::content::DEFAULT_GATEWAYS`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateways: Vec<String>,
    /// The block list: `"6529"` (none set: 6529's, delivered with the
    /// release list), `"off"`, or the path of the operator's own file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_list: Option<String>,
    /// Read a refreshed document the picture map names in place of the
    /// move document, while the chain still names the move document. The
    /// map's entries are off in this release, so this does nothing yet.
    #[serde(default = "true_default")]
    pub refreshed: bool,
}

impl Default for ContentSection {
    fn default() -> Self {
        ContentSection { enabled: true, gateways: vec![], block_list: None, refreshed: true }
    }
}

/// Which block list the `[content] block_list` setting names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockListChoice {
    /// 6529's, delivered with the release list: the default.
    Of6529,
    /// None.
    Off,
    /// The operator's own file.
    File(std::path::PathBuf),
}

impl ContentSection {
    /// Every field its default: the section is left out of the file.
    pub fn is_default(&self) -> bool {
        self == &ContentSection::default()
    }

    /// The block list the setting names.
    pub fn block_list_choice(&self) -> BlockListChoice {
        match self.block_list.as_deref().map(str::trim) {
            None | Some("6529") => BlockListChoice::Of6529,
            Some("off") => BlockListChoice::Off,
            Some(p) => BlockListChoice::File(std::path::PathBuf::from(p)),
        }
    }

    /// The gateways asked: the configured ones, or the built-in ones.
    pub fn gateways_or_default(&self) -> Vec<String> {
        if self.gateways.is_empty() {
            crate::content::DEFAULT_GATEWAYS.iter().map(|g| (*g).to_string()).collect()
        } else {
            self.gateways.clone()
        }
    }
}

/// `[chain.eth_prove]`: the limits of the prove route (`POST
/// /api/v1/chain/eth/prove` and API mode's `POST /v1/eth/prove`,
/// [`crate::chain::eth_prove`]). Each absent value is its default.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainEthProveSection {
    /// The most storage slots one request proves:
    /// [`crate::chain::ETH_PROVE_SLOTS_MAX`] when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slots_max: Option<usize>,
    /// The most CHILD steps a request's reach takes:
    /// [`crate::chain::ETH_PROVE_CHILD_MAX`] when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_steps_max: Option<u64>,
    /// API mode's requests per client a minute:
    /// [`crate::chain::ETH_PROVE_API_PER_MINUTE`] when absent; 0 answers
    /// every request 429.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_per_minute: Option<u32>,
    /// API mode's requests per client a UTC day:
    /// [`crate::chain::ETH_PROVE_API_PER_DAY`] when absent; 0 answers every
    /// request 429.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_per_day: Option<u32>,
    /// The reads of its Ethereum servers this node gives API mode's prove
    /// requests a minute, every client together:
    /// [`crate::chain::ETH_PROVE_API_READS_PER_MINUTE`] when absent; past
    /// them a request is 429 `busy` and no server is asked. The node's own
    /// reads never take from it. They add to the node's own at a provider:
    /// with `[ethereum] rpc_rate` at a provider's cap, leave room for them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_reads_per_minute: Option<u32>,
}

/// `[chain.api]`: the node's public read-and-submit API (API mode), for
/// the chain gateway's proxy in front of it. It runs only on a node that
/// holds no validator key: a node with one refuses to start it, and says
/// so in the log.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainApiSection {
    /// On when true.
    #[serde(default)]
    pub enabled: bool,
    /// The address it listens on, `host:port`: [`CHAIN_API_LISTEN`] when
    /// absent. The gateway reaches it over a private network; nothing on
    /// it needs a token, so it never faces the internet bare.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    /// Devnet only: lets API mode run beside this node's validator key, so
    /// a devnet scenario tries it on a validator. Refused in the config of
    /// any other network; without it a node with a key refuses API mode.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub devnet_beside_keys: bool,
    /// The IP addresses of the proxies in front of API mode, such as the
    /// gateway's: only a connection from one of them has its client read
    /// from `X-Forwarded-For` (the last address of its last line, the one
    /// the proxy wrote), for the prove route's per-client limits, where an
    /// IPv6 client is its /64. Empty by default, so every client is the
    /// address its connection comes from: a node behind a gateway must list
    /// the gateway's address, or its users share one limit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_proxies: Vec<String>,
}

/// API mode's address when `[chain.api] listen` is absent.
pub const CHAIN_API_LISTEN: &str = "127.0.0.1:6531";

impl ChainApiSection {
    /// Warn before starting API mode or serving a frozen snapshot outside loopback.
    pub fn listen_warning(listen: std::net::SocketAddr) -> Option<String> {
        (!listen.ip().is_loopback()).then(|| {
            "chain.api.listen allows connections from other computers without authentication or TLS. \
             Use a loopback address or restrict access to a trusted gateway on a private network."
                .into()
        })
    }

    /// The address to listen on.
    ///
    /// # Errors
    ///
    /// `listen` isn't `host:port` with an IP host.
    pub fn listen_addr(&self) -> Result<std::net::SocketAddr, String> {
        let s = self.listen.as_deref().unwrap_or(CHAIN_API_LISTEN);
        s.parse()
            .map_err(|_| format!("[chain.api] listen = {s:?}: an IP address and a port, such as {CHAIN_API_LISTEN}"))
    }

    /// `trusted_proxies` as addresses.
    ///
    /// # Errors
    ///
    /// An entry isn't an IP address.
    pub fn trusted_proxy_addrs(&self) -> Result<Vec<std::net::IpAddr>, String> {
        self.trusted_proxies
            .iter()
            .map(|s| {
                s.trim().parse().map_err(|_| {
                    format!("[chain.api] trusted_proxies: {s:?} is not an IP address, such as \"192.0.2.10\"")
                })
            })
            .collect()
    }
}

impl Config {
    /// What keeps this configuration from serving a frozen snapshot
    /// (`validator run --api-frozen-snapshot`, a command-line option only,
    /// for recordings): one line for each setting that would have a live
    /// node reach a peer or take one. Empty: the file is peerless. The
    /// frozen server starts no network whatever the file says, but a file
    /// that still names peers was not written for a recording, so the
    /// server refuses it rather than ignore it. Ethereum's servers have no
    /// off setting (empty lists mean the release's); the frozen server never
    /// reads them.
    pub fn frozen_snapshot_refusals(&self) -> Vec<String> {
        let p = &self.p2p;
        let mut out = Vec::new();
        if !p.bootstrap.is_empty() {
            out.push("p2p.bootstrap names peers: a frozen snapshot has none (bootstrap = [])".to_string());
        } else if self.network == NetworkChoice::Mainnet && !p.replace_bootstrap {
            out.push(
                "p2p.replace_bootstrap is off, so the release's bootstrap peers apply: set replace_bootstrap = true \
                 with bootstrap = []"
                    .to_string(),
            );
        }
        for (name, list) in [
            ("listen", &p.listen),
            ("external", &p.external),
            ("relays", &p.relays),
            ("sentries", &p.sentries),
            ("direct_peers", &p.direct_peers),
        ] {
            if !list.is_empty() {
                out.push(format!("p2p.{name} is set: a frozen snapshot has no peers ({name} = [])"));
            }
        }
        if p.onion {
            out.push("p2p.onion is on: a frozen snapshot hosts no onion service (onion = false)".to_string());
        }
        let tor = self.tor.enabled.unwrap_or(self.mode == Mode::Home);
        if tor && p.accepts_tor() {
            out.push("p2p accepts connections through Tor: set accept_tor = false, or tor.enabled = false".to_string());
        }
        if p.bootstrap_service {
            out.push(
                "p2p.bootstrap_service is on: a frozen snapshot serves no peer (bootstrap_service = false)".into(),
            );
        }
        if p.relay_service {
            out.push("p2p.relay_service is on: a frozen snapshot relays for no peer (relay_service = false)".into());
        }
        out
    }
}

impl UpdateSection {
    /// No field set: the section is left out of the file.
    pub fn is_default(&self) -> bool {
        self == &UpdateSection::default()
    }
}

/// Log line format.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// One line of text per event.
    #[default]
    Text,
    /// One JSON object per line.
    Json,
}

/// `[log]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogSection {
    /// `error`, `warn`, `info`, `debug` or `trace`.
    #[serde(default = "level_default")]
    pub level: String,
    /// `text` or `json`.
    #[serde(default)]
    pub format: LogFormat,
    /// Also write `logs/validator.log` in the data directory (past 8 MiB it
    /// becomes `logs/validator.old.log`, and a new one starts).
    #[serde(default = "true_default")]
    pub file: bool,
}

fn level_default() -> String {
    "info".to_string()
}

impl Default for LogSection {
    fn default() -> Self {
        LogSection { level: level_default(), format: LogFormat::Text, file: true }
    }
}

/// `[devnet]`: this node's part in a devnet.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevnetSection {
    /// The devnet's shared genesis file ([`crate::devnet::DevnetGenesis`]).
    pub genesis: PathBuf,
    /// This node's index in the genesis's node list.
    pub node_index: u32,
    /// Faults to inject (honoured only on a devnet).
    #[serde(default)]
    pub faults: crate::devnet::DevnetFaults,
    /// A late joiner: the replay holds no history at start, and the node
    /// takes it from the network's agreement (D130, `sync/history`) as a
    /// mainnet node with `ethereum.history.mode = "network"` does.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub history_from_network: bool,
    /// The cycle from which this devnet's chain 2 takes over (D168), as
    /// cycle 20765 is mainnet's: its own NETWORK_ID, the burn addresses in
    /// the export, and chain 1's days dropped. Per node, so that a devnet can
    /// mix nodes that switch with nodes of a release that does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub switch_day: Option<u32>,
    /// An Ethereum fork horizon for this node's replay, in Unix
    /// milliseconds of the devnet's clock (rc.25): the replay serves no
    /// cycle whose B_N + 1 is stamped at or after it, so the node can't
    /// compute those days. That is the end result a mainnet build reaches
    /// past the horizon in force (the 6529 chain's ethKnownUntil, else
    /// `eth::scan::MAINNET_HORIZON`), not mainnet's
    /// exact wait: there the light client stops first and the day waits for
    /// finality; here it waits for the source. Absent, none. Honoured only
    /// on a devnet whose NETWORK_ID is not mainnet's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eth_horizon_ms: Option<u64>,
    /// `[devnet.ethereum]`: the devnet's own proof-of-stake Ethereum, which
    /// its 6529 chain's Ethereum input reads (rule version 13). Absent, the
    /// node has no Ethereum reading and signs no Ethereum head.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ethereum: Option<DevnetEthereum>,
}

/// `[devnet.ethereum]`: a devnet's own proof-of-stake Ethereum (a local
/// execution client and beacon nodes with the light-client server, on
/// throwaway keys): its execution chain id and its beacon chain, which the
/// light client follows in place of mainnet's. The servers and the trusted
/// checkpoint stay `[ethereum]`'s, and every head is still the light
/// client's: no server's "finalized" is taken. The preset stays mainnet's
/// (a devnet runs it with short slots). Only in `[devnet]`, so never on
/// mainnet; a node whose 6529 chain is a live network's refuses it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevnetEthereum {
    /// The execution chain id (`eth_chainId`), not 1 (mainnet's).
    pub chain_id: u64,
    /// The beacon chain's genesis time, Unix seconds.
    pub genesis_time: u64,
    /// Seconds a slot, 1 to 12.
    pub seconds_per_slot: u64,
    /// Its `genesis_validators_root`: 0x and 64 hex digits.
    pub genesis_validators_root: String,
    /// The fork versions, phase 0 to Fulu: seven of 0x and 8 hex digits.
    pub fork_versions: Vec<String>,
    /// Their activation epochs, phase 0's 0, none decreasing; a fork the
    /// devnet never runs gets 18446744073709551615 (far future).
    pub fork_epochs: Vec<u64>,
    /// The epoch from which a fork this build does not know may be active
    /// (the light client then stops). Absent: never.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_fork_epoch: Option<u64>,
}

/// [`DevnetEthereum`]'s values, checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevnetEthereumValues {
    /// The execution chain id.
    pub chain_id: u64,
    /// The beacon chain's genesis time, Unix seconds.
    pub genesis_time: u64,
    /// Seconds a slot.
    pub seconds_per_slot: u64,
    /// `genesis_validators_root`.
    pub genesis_validators_root: [u8; 32],
    /// Fork versions, phase 0 to Fulu.
    pub fork_versions: [[u8; 4]; 7],
    /// Their activation epochs.
    pub fork_epochs: [u64; 7],
    /// The horizon for unknown forks (`u64::MAX`: none).
    pub unknown_fork_epoch: u64,
}

impl DevnetEthereum {
    /// The checked values.
    ///
    /// # Errors
    ///
    /// Every value that is out of shape, one per line.
    pub fn values(&self) -> Result<DevnetEthereumValues, String> {
        let mut errs = Vec::new();
        if self.chain_id == 0 || self.chain_id == 1 {
            errs.push("devnet.ethereum.chain_id: a devnet's own, not 0 and not mainnet's 1".to_string());
        }
        if !(1..=12).contains(&self.seconds_per_slot) {
            errs.push("devnet.ethereum.seconds_per_slot: 1 to 12".to_string());
        }
        let root = crate::hex::parse32(&self.genesis_validators_root).unwrap_or_else(|_| {
            errs.push("devnet.ethereum.genesis_validators_root: 0x and 64 hex digits".to_string());
            [0; 32]
        });
        let mut versions = [[0u8; 4]; 7];
        if self.fork_versions.len() == 7 {
            for (i, v) in self.fork_versions.iter().enumerate() {
                match keys::hex::decode_fixed::<4>(v.trim()) {
                    Ok(b) => versions[i] = b,
                    Err(_) => errs.push(format!("devnet.ethereum.fork_versions[{i}]: 0x and 8 hex digits")),
                }
            }
        } else {
            errs.push("devnet.ethereum.fork_versions: seven, phase 0 to Fulu".to_string());
        }
        let mut epochs = [0u64; 7];
        if self.fork_epochs.len() == 7 {
            epochs.copy_from_slice(&self.fork_epochs);
            if epochs[0] != 0 || epochs.windows(2).any(|w| w[1] < w[0]) {
                errs.push("devnet.ethereum.fork_epochs: phase 0 at 0, none decreasing".to_string());
            }
        } else {
            errs.push("devnet.ethereum.fork_epochs: seven, phase 0 to Fulu".to_string());
        }
        if !errs.is_empty() {
            return Err(errs.join("\n"));
        }
        Ok(DevnetEthereumValues {
            chain_id: self.chain_id,
            genesis_time: self.genesis_time,
            seconds_per_slot: self.seconds_per_slot,
            genesis_validators_root: root,
            fork_versions: versions,
            fork_epochs: epochs,
            unknown_fork_epoch: self.unknown_fork_epoch.unwrap_or(u64::MAX),
        })
    }
}

/// One server: a name for logs and provenance, and its URL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerSpec {
    /// For logs, provenance and the UI.
    pub name: String,
    /// The URL, which may hold an access key: never logged or published.
    pub url: String,
}

impl ServerSpec {
    fn new(name: &str, url: &str) -> Self {
        ServerSpec { name: name.into(), url: url.into() }
    }

    /// `scheme://host[:port]` only: what logs and provenance record.
    pub fn origin(&self) -> String {
        let (scheme, rest) = self.url.split_once("://").unwrap_or(("", &self.url));
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host = authority.rsplit('@').next().unwrap_or("");
        format!("{scheme}://{host}")
    }

    /// The host, without port or user info.
    pub fn host(&self) -> String {
        let o = self.origin();
        let h = o.split_once("://").map_or(o.as_str(), |(_, h)| h);
        if let Some(rest) = h.strip_prefix('[') {
            return rest.split(']').next().unwrap_or("").to_string();
        }
        h.rsplit_once(':').map_or(h, |(host, _)| host).to_string()
    }

    /// Warn on an unencrypted connection beyond this machine, including
    /// a server on the LAN. Never include a server name or address.
    pub fn transport_warning(&self) -> Option<&'static str> {
        if !self.url.starts_with("http://") {
            return None;
        }
        let host = self.host();
        let host = host.trim_end_matches('.');
        if host.eq_ignore_ascii_case("localhost")
            || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.to_canonical().is_loopback())
        {
            return None;
        }
        Some("A remote Ethereum server uses HTTP. Use HTTPS to protect requests and API keys in transit.")
    }

    /// Parses one `name=url` or `url` entry.
    ///
    /// # Errors
    ///
    /// Not an `http://` or `https://` URL with a host.
    pub fn parse(entry: &str) -> Result<Self, String> {
        let entry = entry.trim();
        let (name, url) = match entry.split_once('=') {
            Some((n, u)) if !n.contains("://") => (n.trim().to_string(), u.trim().to_string()),
            _ => (String::new(), entry.to_string()),
        };
        let host_ok = ["https://", "http://"]
            .iter()
            .find_map(|p| url.strip_prefix(p))
            .is_some_and(|rest| !rest.is_empty() && !rest.starts_with('/'));
        if !host_ok {
            return Err("expected an HTTP or HTTPS server URL with a host".into());
        }
        let mut s = ServerSpec { name, url };
        if s.name.is_empty() {
            s.name = s.host();
        }
        Ok(s)
    }

    /// Parses a list, refusing duplicate names.
    ///
    /// # Errors
    ///
    /// As [`ServerSpec::parse`], or two entries with one name.
    pub fn parse_list(entries: &[String]) -> Result<Vec<Self>, String> {
        let mut out: Vec<ServerSpec> = Vec::new();
        for e in entries {
            let s = ServerSpec::parse(e)?;
            if out.iter().any(|o| o.name == s.name) {
                return Err(format!("two servers are named {:?}", s.name));
            }
            out.push(s);
        }
        Ok(out)
    }

    /// Public testnet defaults for each role. The validator draws a
    /// responding server at random for each request (D154). A failing
    /// server rests while others take its share. Keep the pinned test
    /// and candidate list in sync. The optional diagnostic is described
    /// in the Servers section of `crates/eth/README.md`.
    /// The server list marks bloXroute and Alchemy as
    /// tracking callers. Tracking is unknown for SenseiNode, Polkachu and Lodestar.
    ///
    /// 6529's own node is in the execution and beacon mix through its
    /// public gateway (D154), as `6529` and `6529-beacon`: one server among
    /// the others, drawn at random like them. The testnet counts it once
    /// per role. Three outside execution servers and one outside beacon
    /// remain if it fails. A configured checkpoint still needs two
    /// confirmations. The gateway serves only the calls the validator makes,
    /// rate-limited. The same checks apply to it.
    pub fn public_defaults(role: ServerRole) -> Vec<ServerSpec> {
        match role {
            ServerRole::Execution => vec![
                ServerSpec::new("senseinode", "https://eth.senseinode.com"),
                ServerSpec::new("bloxroute", "https://eth.rpc.blxrbdn.com"),
                ServerSpec::new("polkachu", "https://ethereum-rpc.polkachu.com"),
                // 6529's gateway (D154): the execution calls only, rate-limited.
                ServerSpec::new("6529", "https://eth.validator.6529.io/rpc"),
            ],
            // Every one serves the light-client routes over HTTPS (a plain
            // HTTP server could be read and rewritten by a Tor exit:
            // security review M1). The first two must confirm a checkpoint
            // (`/eth/v1/beacon/headers/{root}`), which a configured one
            // needs twice.
            ServerRole::Beacon => vec![
                ServerSpec::new("lodestar", "https://lodestar-mainnet.chainsafe.io"),
                // 6529's gateway (D154): the light-client routes,
                // headers/{root}, headers/head and genesis only.
                ServerSpec::new("6529-beacon", "https://eth.validator.6529.io/beacon"),
            ],
            ServerRole::Archive => vec![ServerSpec::new("alchemy", "https://eth-mainnet.g.alchemy.com/public")],
            // `eth_getLogs` over 10,000 blocks at least, directly and over
            // Tor (Tenderly's gateway refused 40-50% of Tor exits).
            ServerRole::Logs => vec![ServerSpec::new("senseinode", "https://eth.senseinode.com")],
        }
    }
}

/// A server role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerRole {
    /// Execution JSON-RPC.
    Execution,
    /// Beacon API.
    Beacon,
    /// `eth_getProof` at older blocks.
    Archive,
    /// `eth_getLogs` (the unchecked development mode only).
    Logs,
}

/// A configuration that passed validation, with its warnings and the values
/// resolved from the mode.
#[derive(Clone, Debug)]
pub struct Validated {
    /// The file as read.
    pub config: Config,
    /// Things the operator should know: Tor off at home, plaintext keys, a
    /// UI on the local network, unchecked history.
    pub warnings: Vec<String>,
    /// Tor on.
    pub tor: bool,
    /// Remote Ethereum servers through Tor.
    pub tor_ethereum: bool,
    /// Remote downloads through Tor.
    pub tor_fetches: bool,
    /// The peer identity's lifetime.
    pub identity: IdentityChoice,
    /// A home node serving as a Bootstrap over its onion service
    /// (`p2p.bootstrap_service`): an onion service, a stable identity, the
    /// DHT served.
    pub bootstrap_service: bool,
    /// The resolved server lists.
    pub execution: Vec<ServerSpec>,
    /// Beacon servers.
    pub beacon: Vec<ServerSpec>,
    /// Archive servers.
    pub archive: Vec<ServerSpec>,
    /// `eth_getLogs` servers for the unchecked mode.
    pub logs: Vec<ServerSpec>,
    /// The location label of tier 1.
    pub infrastructure: String,
    /// `[update] check`, resolved: on by default on mainnet, off on a
    /// devnet.
    pub update_check: bool,
    /// `[update] url`, resolved.
    pub update_url: String,
    /// `[update] auto`, resolved: on by default, on every network.
    pub update_auto: bool,
}

const INFRASTRUCTURE: [&str; 5] = ["home", "office", "rack", "off-grid", "sea"];

impl Config {
    /// Parses TOML.
    ///
    /// # Errors
    ///
    /// The parser's message, which names the line and the field.
    pub fn parse(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|e| e.to_string())
    }

    /// Reads and parses `path`.
    ///
    /// # Errors
    ///
    /// I/O or parse errors.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// The defaults of `mode` as TOML (what `validator init` writes, with
    /// its header comment).
    pub fn to_toml(&self) -> String {
        toml::to_string_pretty(self).unwrap_or_default()
    }

    /// The network this configuration names. A devnet's comes from its
    /// genesis file, which the caller reads ([`crate::DevnetGenesis`]).
    pub fn network_kind(&self) -> NetworkKind {
        match self.network {
            NetworkChoice::Mainnet => NetworkKind::Mainnet,
            NetworkChoice::Devnet => NetworkKind::Devnet,
        }
    }

    /// Mainnet's parameters, or `None` on a devnet (read its genesis).
    pub fn mainnet_params(&self) -> Option<NetworkParams> {
        (self.network == NetworkChoice::Mainnet).then(NetworkParams::mainnet)
    }

    /// Checks the file and resolves the mode's defaults.
    ///
    /// # Errors
    ///
    /// Every contradiction found, one per line.
    pub fn validate(&self) -> Result<Validated, String> {
        let mut errs: Vec<String> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();
        let home = self.mode == Mode::Home;
        if self.format != CONFIG_FORMAT {
            errs.push(format!("format = {} (this release reads format {CONFIG_FORMAT})", self.format));
        }
        match (self.network, &self.devnet) {
            (NetworkChoice::Devnet, None) => errs.push("network = \"devnet\" needs a [devnet] section".into()),
            (NetworkChoice::Mainnet, Some(_)) => errs.push("[devnet] is only for network = \"devnet\"".into()),
            (NetworkChoice::Devnet, Some(d))
                if d.history_from_network && self.ethereum.history.mode != HistoryChoice::Network =>
            {
                errs.push("[devnet] history_from_network needs ethereum.history.mode = \"network\"".into())
            }
            _ => {}
        }
        if let Some(Err(e)) = self.devnet.as_ref().and_then(|d| d.ethereum.as_ref()).map(DevnetEthereum::values) {
            errs.extend(e.lines().map(str::to_string));
        }
        if let Some(name) = &self.node.name {
            if name.chars().count() > 64 || name.chars().any(char::is_control) {
                errs.push("node.name: at most 64 characters, no control characters".into());
            }
        }
        warnings.extend(keep_awake_warning(self.node.keep_awake, std::env::consts::OS));
        if let Some(n) = self.p2p.max_inbound {
            if n == 0 || n > P2P_MAX_INBOUND_MAX {
                errs.push(format!("p2p.max_inbound = {n}: from 1 to {P2P_MAX_INBOUND_MAX}"));
            }
        }
        if let Some(n) = self.p2p.rack_uplink_bytes_per_sec {
            if home {
                errs.push("p2p.rack_uplink_bytes_per_sec: rack only".into());
            } else if n == 0 || n > P2P_RACK_UPLINK_MAX {
                errs.push(format!(
                    "p2p.rack_uplink_bytes_per_sec = {n}: from 1 to {P2P_RACK_UPLINK_MAX} (10 Gbit/s), in bytes a second"
                ));
            } else if n < P2P_RACK_UPLINK_LISTED_MIN {
                warnings.push(format!(
                    "p2p.rack_uplink_bytes_per_sec = {n}: under 200 Mbit/s, the least a rack on the release's list \
                     should have; the chain's budget stays at its floor of 16 MiB/s, more than two-thirds of this \
                     uplink"
                ));
            }
        }
        // A validator behind sentries connects to them alone: a direct peer
        // that is not one of them would never connect.
        let sentries: Vec<&str> = self.p2p.sentries.iter().filter_map(|s| direct_peer_id(s).ok()).collect();
        for entry in &self.p2p.direct_peers {
            match direct_peer_id(entry) {
                Err(e) => errs.push(format!("p2p.direct_peers {entry:?}: {e}")),
                Ok(id) if !self.p2p.sentries.is_empty() && !sentries.contains(&id) => errs.push(format!(
                    "p2p.direct_peers {entry:?}: not one of p2p.sentries, the only peers a validator behind \
                     sentries connects to"
                )),
                Ok(_) => {}
            }
        }
        if home {
            if !self.p2p.listen.is_empty() {
                errs.push("p2p.listen: a home node listens on no clearnet address (use p2p.onion)".into());
            }
            if self.p2p.relay_service {
                errs.push("p2p.relay_service: rack only".into());
            }
            if !self.p2p.sentries.is_empty() {
                errs.push("p2p.sentries: rack only".into());
            }
            if !self.p2p.direct_peers.is_empty() {
                errs.push("p2p.direct_peers: rack only (a sentry and the validators behind it)".into());
            }
            if !self.p2p.external.is_empty() {
                errs.push("p2p.external: rack only".into());
            }
            if self.p2p.wave_relay_records == Some(true) {
                errs.push(
                    "p2p.wave_relay_records: rack only (a home node, a home Bootstrap too, takes no relay's \
                     connection: relays have no Tor)"
                        .into(),
                );
            }
        }
        if self.p2p.wave_relay_records == Some(true) && !self.p2p.sentries.is_empty() {
            errs.push("p2p.wave_relay_records: a validator behind sentries serves no Kademlia".into());
        }
        let tor = self.tor.enabled.unwrap_or(home);
        if self.p2p.bootstrap_service {
            if !home {
                errs.push(
                    "p2p.bootstrap_service: home only (a rack that listens on a public address is a Bootstrap \
                     already)"
                        .into(),
                );
            } else if !tor {
                errs.push(
                    "p2p.bootstrap_service needs Tor: a home Bootstrap is reached through its onion service".into(),
                );
            }
            if self.p2p.identity == Some(IdentityChoice::Fresh) {
                errs.push(
                    "p2p.bootstrap_service needs a stable identity: others add it by its onion address and peer ID \
                     (remove p2p.identity = \"fresh\")"
                        .into(),
                );
            }
        }
        let tor_ethereum = self.tor.ethereum.unwrap_or(tor);
        let tor_fetches = self.tor.fetches.unwrap_or(tor);
        if (tor_ethereum || tor_fetches) && !tor {
            errs.push("tor.ethereum and tor.fetches need tor.enabled".into());
        }
        if home && !tor {
            warnings.push("Tor is off: peers and data servers see this machine's IP address".into());
        }
        if tor {
            match (tor_ethereum, tor_fetches) {
                (false, false) => warnings.push(
                    "tor.ethereum and tor.fetches are off. Ethereum servers, IPFS gateways and release servers see \
                     this machine's IP address. Only peers go through Tor."
                        .into(),
                ),
                (false, true) => warnings.push(
                    "tor.ethereum is off. Ethereum servers see this machine's IP address. Peers, IPFS gateways and \
                     release servers still go through Tor."
                        .into(),
                ),
                (true, false) => warnings.push(
                    "tor.fetches is off. IPFS gateways and release servers see this machine's IP address. Peers and \
                     Ethereum servers still go through Tor."
                        .into(),
                ),
                (true, true) => {}
            }
        }
        for entry in &self.tor.direct {
            if let Err(e) = check_direct_entry(entry) {
                errs.push(format!("tor.direct {entry:?}: {e}"));
            }
        }
        if !self.tor.bridges.is_empty() && !tor {
            errs.push("tor.bridges need tor.enabled".into());
        }
        if let Some(proxy) = &self.tor.proxy {
            let addr = ["socks5://", "socks4://", "socks4a://", "http://"].iter().find_map(|s| proxy.strip_prefix(s));
            if addr.is_none_or(|a| a.trim_end_matches('/').parse::<std::net::SocketAddr>().is_err()) {
                errs.push(format!(
                    "tor.proxy {proxy:?}: socks5://, socks4:// or http:// and an IP address with its port"
                ));
            }
        }
        if self.tor.connect_timeout_secs == 0 || self.tor.request_timeout_secs == 0 {
            errs.push("tor timeouts must be positive".into());
        }
        if self.keys.allow_plaintext {
            warnings.push("keys.allow_plaintext: a validator key may be stored unencrypted".into());
        }
        let list = |entries: &[String], role: ServerRole, errs: &mut Vec<String>, what: &str| {
            if entries.is_empty() {
                return ServerSpec::public_defaults(role);
            }
            ServerSpec::parse_list(entries).unwrap_or_else(|e| {
                errs.push(format!("ethereum.{what}: {e}"));
                vec![]
            })
        };
        let execution = list(&self.ethereum.execution, ServerRole::Execution, &mut errs, "execution");
        let beacon = list(&self.ethereum.beacon, ServerRole::Beacon, &mut errs, "beacon");
        let archive = list(&self.ethereum.archive, ServerRole::Archive, &mut errs, "archive");
        let logs = list(&self.ethereum.history.logs, ServerRole::Logs, &mut errs, "history.logs");
        let mut transport =
            execution.iter().chain(&beacon).chain(&archive).chain(&logs).find_map(ServerSpec::transport_warning);
        if let Some(own) = &self.ethereum.own_node {
            for (what, u) in [("execution", &own.execution), ("beacon", &own.beacon)] {
                match ServerSpec::parse(u) {
                    Ok(s) => transport = transport.or_else(|| s.transport_warning()),
                    Err(e) => errs.push(format!("ethereum.own_node.{what}: {e}")),
                }
            }
        }
        if let Some(warning) = transport {
            warnings.push(warning.into());
        }
        if tor_ethereum {
            // A local name is never looked up with Tor on (the route refuses
            // it unless tor.direct lists it): say so now, with the fix.
            let own = self
                .ethereum
                .own_node
                .iter()
                .flat_map(|o| [&o.execution, &o.beacon])
                .filter_map(|u| ServerSpec::parse(u).ok().map(|s| ("ethereum.own_node".to_string(), s)));
            let lists =
                [("execution", &execution), ("beacon", &beacon), ("archive", &archive), ("history.logs", &logs)];
            let listed =
                lists.iter().flat_map(|(what, l)| l.iter().map(move |s| (format!("ethereum.{what}"), s.clone())));
            for (what, s) in own.chain(listed) {
                let host = s.host().trim_end_matches('.').to_ascii_lowercase();
                let local = host.ends_with(".local") || host.ends_with(".localhost");
                let direct = self.tor.direct.iter().any(|d| d.trim().trim_end_matches('.').eq_ignore_ascii_case(&host));
                if local && !direct {
                    errs.push(format!(
                        "{what}: {host} is a local name, which is never looked up with tor.ethereum on: list it in \
                         tor.direct, or use the node's IP address"
                    ));
                }
            }
        }
        if let Some(c) = &self.ethereum.checkpoint {
            if crate::hex::parse32(c).is_err() {
                errs.push("ethereum.checkpoint: 0x and 64 hex digits".into());
            }
        } else if self.network == NetworkChoice::Mainnet && crate::release::RELEASE_CHECKPOINT.is_none() {
            warnings
                .push("no ethereum.checkpoint: the light client starts from a root two beacon servers confirm".into());
        }
        if !(self.ethereum.rpc_rate > 0.0 && self.ethereum.rpc_rate.is_finite()) {
            errs.push("ethereum.rpc_rate must be positive".into());
        }
        if self.ethereum.workers == 0 || self.ethereum.workers > 64 {
            errs.push("ethereum.workers: 1 to 64".into());
        }
        if self.ethereum.history.mode == HistoryChoice::Unchecked {
            warnings.push("ethereum.history.mode = \"unchecked\": this node computes but never signs".into());
        }
        for c in &self.ethereum.history.checkpoints {
            if let Err(e) = crate::release::HistoryCheckpoint::parse(c) {
                errs.push(format!("ethereum.history.checkpoints: {e}"));
            }
        }
        if let Some(c) = &self.chain.checkpoint {
            if self.network == NetworkChoice::Mainnet {
                errs.push("chain.checkpoint: mainnet takes only its release's chain checkpoint".into());
            } else if let Err(e) = crate::release::ChainCheckpoint::parse(c) {
                errs.push(format!("chain.checkpoint: {e}"));
            }
        }
        if let Some(api) = self.chain.api.as_ref() {
            if api.enabled {
                match api.listen_addr() {
                    Ok(listen) => warnings.extend(ChainApiSection::listen_warning(listen)),
                    Err(e) => errs.push(e),
                }
            }
            if let Err(e) = api.trusted_proxy_addrs() {
                errs.push(e);
            }
            if api.devnet_beside_keys && self.network != NetworkChoice::Devnet {
                errs.push("chain.api.devnet_beside_keys: a devnet's switch; on this network API mode never runs beside a validator key".into());
            }
        }
        for g in &self.content.gateways {
            if !g.starts_with("https://") {
                errs.push(format!("content.gateways: {g:?} is not https://"));
            }
        }
        if self.content.block_list.as_deref().is_some_and(|b| b.trim().is_empty()) {
            errs.push("content.block_list: \"6529\", \"off\" or a file's path, not empty".into());
        }
        let bind_loopback = match &self.ui.bind {
            None => true,
            Some(b) => b
                .trim()
                .parse::<std::net::SocketAddr>()
                .map(|a| a.ip().is_loopback())
                .map_err(|_| errs.push(format!("ui.bind {b:?} is not an IP address and port")))
                .unwrap_or(true),
        };
        if !bind_loopback && !self.ui.lan {
            errs.push("ui.bind is not loopback: set ui.lan = true to serve the local network".into());
        }
        if self.ui.lan {
            warnings.push(
                "ui.lan: the page answers on the local network too, to a browser that opens a one-time link (validator open --print)"
                    .into(),
            );
        }
        let infrastructure =
            self.location.infrastructure.clone().unwrap_or_else(|| if home { "home" } else { "rack" }.to_string());
        if !INFRASTRUCTURE.contains(&infrastructure.as_str()) {
            errs.push(format!("location.infrastructure: one of {}", INFRASTRUCTURE.join(", ")));
        }
        if let Some(c) = &self.location.country {
            if c != "SPACE" && protocol::messages::Country::new(c).is_none() {
                errs.push(format!("location.country {c:?}: an ISO 3166-1 alpha-2 code or SPACE"));
            }
        }
        if self.dual_run.python && self.dual_run.reference_dir.is_none() {
            errs.push("dual_run.python needs dual_run.reference_dir".into());
        }
        if !["error", "warn", "info", "debug", "trace"].contains(&self.log.level.as_str()) {
            errs.push("log.level: error, warn, info, debug or trace".into());
        }
        let update_url = self.update.url.clone().unwrap_or_else(|| DEFAULT_UPDATE_URL.to_string());
        // releases::feed_url_ok: https only; a test-feed build also takes its
        // local feed, plain http from this computer.
        if !releases::feed_url_ok(&update_url) {
            errs.push(format!("update.url {update_url:?} is not an https:// address"));
        }
        if !errs.is_empty() {
            return Err(errs.join("\n"));
        }
        Ok(Validated {
            config: self.clone(),
            warnings,
            tor,
            tor_ethereum,
            tor_fetches,
            identity: self.p2p.identity.unwrap_or(if home && !self.p2p.bootstrap_service {
                IdentityChoice::Fresh
            } else {
                IdentityChoice::Stable
            }),
            bootstrap_service: home && tor && self.p2p.bootstrap_service,
            execution,
            beacon,
            archive,
            logs,
            infrastructure,
            update_check: self.update.check.unwrap_or(self.network == NetworkChoice::Mainnet),
            update_url,
            update_auto: self.update.auto.unwrap_or(true),
        })
    }

    /// The configuration `validator init` writes for `mode` on mainnet.
    pub fn defaults(mode: Mode) -> Self {
        Config { mode, ..Config::default() }
    }

    /// "Keep this computer awake while plugged in" on `os`
    /// (`std::env::consts::OS`): `[node] keep_awake` as set, else on for
    /// the main network on macOS and Windows and off elsewhere.
    pub fn keeps_awake(&self, os: &str) -> bool {
        self.node.keep_awake.unwrap_or(self.network == NetworkChoice::Mainnet && keep_awake_here(os))
    }
}

/// The shortest IPv4 prefix a `tor.direct` block may have outside local
/// space: a /16 is 65,536 addresses, more than any operator's own nodes.
pub const DIRECT_MIN_PREFIX_V4: u8 = 16;
/// The same for IPv6: a /48 is one site.
pub const DIRECT_MIN_PREFIX_V6: u8 = 48;

/// Address ranges that are always reached directly (loopback, private,
/// link-local), where a `tor.direct` block of any size changes nothing.
const LOCAL_V4: [(u32, u8); 5] = [
    (0x7f00_0000, 8),  // 127.0.0.0/8
    (0x0a00_0000, 8),  // 10.0.0.0/8
    (0xac10_0000, 12), // 172.16.0.0/12
    (0xc0a8_0000, 16), // 192.168.0.0/16
    (0xa9fe_0000, 16), // 169.254.0.0/16
];
const LOCAL_V6: [(u128, u8); 3] = [
    (1, 128),                 // ::1
    (0xfc00_u128 << 112, 7),  // fc00::/7
    (0xfe80_u128 << 112, 10), // fe80::/10
];
/// `::ffff:0:0/96`: IPv4 addresses written as IPv6.
const MAPPED_V4: u128 = 0xffff_u128 << 32;

/// Whether the block `net/bits` lies inside `range/range_bits`.
fn within(net: u128, bits: u8, range: u128, range_bits: u8, width: u8) -> bool {
    if bits < range_bits {
        return false;
    }
    let shift = u32::from(width - range_bits);
    let mask = if range_bits == 0 { 0 } else { (u128::MAX >> (128 - u32::from(width))) >> shift << shift };
    net & mask == range & mask
}

/// Checks one `tor.direct` entry: a host name, an IP address, or a CIDR
/// block reached directly, never through Tor.
///
/// Refused (security review, Low "direct routes"): anything with a
/// scheme, port, path or user; wildcards (each host is listed by name);
/// `.onion` names, which only Tor reaches; a malformed block; and a block
/// wider than [`DIRECT_MIN_PREFIX_V4`] or [`DIRECT_MIN_PREFIX_V6`] outside
/// the local ranges, such as `0.0.0.0/0`, which would send every call
/// from this machine's address. The route ignores an entry this refuses
/// (`node_outbound::RoutePolicy`), so a refused entry never widens what
/// goes direct.
///
/// # Errors
///
/// Why the entry is refused, in a few words.
pub fn check_direct_entry(entry: &str) -> Result<(), String> {
    let e = entry.trim();
    if e.is_empty() {
        return Err("an empty entry".into());
    }
    if e.contains("://") || e.contains(['@', '?', '#', '\\', ' ', '\t']) {
        return Err("a host name, IP address or CIDR block, without a scheme, user or path".into());
    }
    if let Some((net, bits)) = e.split_once('/') {
        let net: std::net::IpAddr =
            net.parse().map_err(|_| "a CIDR block is an IP address, a slash and a prefix length".to_string())?;
        let bits: u8 = bits.parse().map_err(|_| "the prefix length is a number".to_string())?;
        return match net {
            std::net::IpAddr::V4(a) => {
                if bits > 32 {
                    return Err("an IPv4 prefix is at most 32".into());
                }
                let n = u128::from(u32::from(a));
                let local = LOCAL_V4.iter().any(|&(r, rb)| within(n, bits, u128::from(r), rb, 32));
                if bits < DIRECT_MIN_PREFIX_V4 && !local {
                    return Err(format!(
                        "a block wider than /{DIRECT_MIN_PREFIX_V4} would send calls to much of the Internet from \
                         this machine's address; list the own node's address"
                    ));
                }
                Ok(())
            }
            std::net::IpAddr::V6(a) => {
                if bits > 128 {
                    return Err("an IPv6 prefix is at most 128".into());
                }
                let n = u128::from(a);
                if within(n, bits, MAPPED_V4, 96, 128) {
                    // An IPv4 block written as IPv6: the IPv4 rule.
                    let local =
                        LOCAL_V4.iter().any(|&(r, rb)| within(n & 0xffff_ffff, bits - 96, u128::from(r), rb, 32));
                    if bits - 96 < DIRECT_MIN_PREFIX_V4 && !local {
                        return Err(format!("an IPv4-mapped block wider than /{}", 96 + DIRECT_MIN_PREFIX_V4));
                    }
                    return Ok(());
                }
                let local = LOCAL_V6.iter().any(|&(r, rb)| within(n, bits, r, rb, 128));
                if bits < DIRECT_MIN_PREFIX_V6 && !local {
                    return Err(format!(
                        "a block wider than /{DIRECT_MIN_PREFIX_V6} would send calls to much of the Internet from \
                         this machine's address; list the own node's address"
                    ));
                }
                if bits < 96 && within(MAPPED_V4, 96, n, bits, 128) {
                    return Err("a block that holds every IPv4-mapped address".into());
                }
                Ok(())
            }
        };
    }
    if e.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }
    let host = e.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(e);
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        return Ok(());
    }
    if e.contains(':') {
        return Err("a host without a port".into());
    }
    if e.contains('*') {
        return Err("no wildcards: list each host by name".into());
    }
    let name = e.trim_end_matches('.').to_ascii_lowercase();
    if name == "onion" || name.ends_with(".onion") {
        return Err("an onion service is always reached through Tor".into());
    }
    let label_ok = |l: &str| {
        !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if name.is_empty() || name.len() > 253 || !name.split('.').all(label_ok) {
        return Err("not a host name".into());
    }
    Ok(())
}

/// The header `validator init` writes above the TOML.
pub const CONFIG_HEADER: &str = "\
# 6529 validator settings (release 0.1.0). The page's Settings changes most of
# them; docs/node/ARCHITECTURE.md, \"Configuration\", lists every field. Every
# answer from an Ethereum server is checked against Ethereum itself, so the
# servers below change only speed and privacy.
# 6529 never starts a DM with you or asks for a seed phrase.
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_file_is_a_home_mainnet_node_with_tor() {
        let c = Config::parse("").unwrap();
        assert_eq!(c.mode, Mode::Home);
        assert_eq!(c.network, NetworkChoice::Mainnet);
        let v = c.validate().unwrap();
        assert!(v.tor && v.tor_ethereum && v.tor_fetches);
        assert_eq!(v.identity, IdentityChoice::Fresh);
        assert_eq!(v.infrastructure, "home");
        assert_eq!(v.execution, ServerSpec::public_defaults(ServerRole::Execution));
        assert!(c.mainnet_params().is_some());
    }

    /// `[chain.api]`: API mode, off and unwritten by default; its listen
    /// address checked when on; its devnet switch refused on mainnet.
    #[test]
    fn api_mode_is_off_by_default_and_its_devnet_switch_stays_on_a_devnet() {
        let c = Config::parse("").unwrap();
        assert_eq!(c.chain.api, None);
        assert!(!Config::defaults(Mode::Rack).to_toml().contains("[chain"));
        let on = Config::parse(
            "[chain.api]
enabled = true
",
        )
        .unwrap();
        assert!(on.validate().is_ok());
        let api = on.chain.api.as_ref().unwrap();
        assert_eq!(api.listen_addr().unwrap().to_string(), CHAIN_API_LISTEN);
        assert!(!api.devnet_beside_keys);
        assert_eq!(Config::parse(&on.to_toml()).unwrap().chain.api, on.chain.api);
        let bad = Config::parse(
            "[chain.api]
enabled = true
listen = \"nowhere\"
",
        )
        .unwrap();
        assert!(bad.validate().unwrap_err().contains("[chain.api] listen"));
        let switch = Config::parse(
            "[chain.api]
enabled = true
devnet_beside_keys = true
",
        )
        .unwrap();
        assert!(switch.validate().unwrap_err().contains("devnet_beside_keys"), "refused on mainnet");
    }

    #[test]
    fn api_mode_warns_only_for_enabled_non_loopback_listeners() {
        let mut config = Config::parse("[chain.api]\nenabled = true\n").unwrap();
        for (listen, expected) in [
            (None, false),
            (Some("127.0.0.2:6531"), false),
            (Some("[::1]:6531"), false),
            (Some("0.0.0.0:6531"), true),
            (Some("[::]:6531"), true),
            (Some("192.0.2.10:6531"), true),
            (Some("[2001:db8::10]:6531"), true),
        ] {
            config.chain.api.as_mut().unwrap().listen = listen.map(str::to_string);
            let warnings = config.validate().unwrap().warnings;
            let mut api = warnings.iter().filter(|w| w.starts_with("chain.api.listen"));
            let warning = api.next();
            assert_eq!(warning.is_some(), expected, "{listen:?}");
            assert!(api.next().is_none());
            if let Some(text) = warning {
                assert!(text.contains("without authentication or TLS"));
                assert!(!text.contains(listen.unwrap()));
            }
        }
    }

    #[test]
    fn frozen_snapshot_checks_its_listener_even_when_api_mode_is_off() {
        let config = Config::parse("[chain.api]\nenabled = false\nlisten = \"192.0.2.10:6531\"\n").unwrap();
        assert!(config.validate().unwrap().warnings.iter().all(|w| !w.starts_with("chain.api.listen")));
        let listen = config.chain.api.unwrap().listen_addr().unwrap();
        assert!(ChainApiSection::listen_warning(listen).is_some());
    }

    /// The frozen snapshot (`validator run --api-frozen-snapshot`): a
    /// command-line option only, so no key of the file turns it on; and a
    /// file that names a peer is refused, one line per setting.
    #[test]
    fn a_frozen_snapshot_is_command_line_only_and_needs_a_peerless_file() {
        for text in [
            "api_frozen_snapshot = true\n",
            "frozen_snapshot = true\n",
            "[chain.api]\nfrozen_snapshot = true\n",
            "[chain.api]\nfrozen = true\n",
            "[chain]\nfrozen_snapshot = true\n",
        ] {
            assert!(Config::parse(text).is_err(), "{text:?} sets nothing: the file has no such key");
        }
        // The waves devnet's recording copy: a rack on a devnet, Tor off,
        // no peer lists.
        let devnet = Config::parse(
            "network = \"devnet\"\nmode = \"rack\"\n[tor]\nenabled = false\n[p2p]\nbootstrap = []\nlisten = []\n",
        )
        .unwrap();
        assert_eq!(devnet.frozen_snapshot_refusals(), Vec::<String>::new());
        // Mainnet at home: the release's bootstrap peers, and Tor's
        // inbound connections.
        let home = Config::parse("").unwrap();
        let why = home.frozen_snapshot_refusals();
        assert_eq!(why.len(), 2, "{why:?}");
        assert!(why[0].contains("replace_bootstrap") && why[1].contains("accept_tor"), "{why:?}");
        let quiet = Config::parse("[tor]\nenabled = false\n[p2p]\nreplace_bootstrap = true\n").unwrap();
        assert_eq!(quiet.frozen_snapshot_refusals(), Vec::<String>::new());
        // Each other setting, one line each.
        let rack = |p2p: &str| {
            Config::parse(&format!("network = \"devnet\"\nmode = \"rack\"\n[tor]\nenabled = false\n[p2p]\n{p2p}\n"))
                .unwrap()
                .frozen_snapshot_refusals()
        };
        for (set, word) in [
            ("bootstrap = [\"/ip4/192.0.2.1/tcp/9000\"]", "p2p.bootstrap"),
            ("listen = [\"/ip4/192.0.2.1/tcp/9000\"]", "p2p.listen"),
            ("external = [\"/ip4/192.0.2.1/tcp/9000\"]", "p2p.external"),
            ("relays = [\"/ip4/192.0.2.1/tcp/9000\"]", "p2p.relays"),
            ("sentries = [\"/ip4/192.0.2.1/tcp/9000\"]", "p2p.sentries"),
            ("direct_peers = [\"12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN\"]", "p2p.direct_peers"),
            ("onion = true", "p2p.onion"),
            ("bootstrap_service = true", "p2p.bootstrap_service"),
            ("relay_service = true", "p2p.relay_service"),
        ] {
            let why = rack(set);
            assert_eq!(why.len(), 1, "{set}: {why:?}");
            assert!(why[0].starts_with(word), "{set}: {why:?}");
        }
        let tor = Config::parse("network = \"devnet\"\nmode = \"rack\"\n[tor]\nenabled = true\n").unwrap();
        assert!(tor.frozen_snapshot_refusals()[0].contains("accept_tor"));
    }

    /// B114: `[p2p] max_inbound`, unset by default (the host's: 64 at
    /// home, 16,384 on a rack) and written only when set; from 1 to
    /// 32,768.
    #[test]
    fn the_inbound_cap_is_unset_by_default_and_bounded() {
        let c = Config::parse("").unwrap();
        assert_eq!(c.p2p.max_inbound, None);
        assert!(!Config::defaults(Mode::Rack).to_toml().contains("max_inbound"));
        let raised = Config::parse("mode = \"rack\"\n[p2p]\nmax_inbound = 512\n").unwrap();
        assert_eq!(raised.p2p.max_inbound, Some(512));
        assert!(raised.validate().is_ok());
        assert_eq!(Config::parse(&raised.to_toml()).unwrap().p2p.max_inbound, Some(512));
        for bad in [0, P2P_MAX_INBOUND_MAX + 1] {
            let c = Config::parse(&format!("[p2p]\nmax_inbound = {bad}\n")).unwrap();
            let e = c.validate().unwrap_err();
            assert!(e.contains("p2p.max_inbound"), "{e}");
        }
        // A release-list rack's 16,384 (P53 8.7) and the ceiling, 32,768,
        // are both taken.
        assert_eq!(P2P_MAX_INBOUND_MAX, 32_768);
        for good in [16_384, P2P_MAX_INBOUND_MAX] {
            let c = Config::parse(&format!("mode = \"rack\"\n[p2p]\nmax_inbound = {good}\n")).unwrap();
            assert!(c.validate().is_ok(), "{good}");
        }
    }

    /// P53 8.7: `[p2p] rack_uplink_bytes_per_sec`, a rack's measured uplink
    /// for its chain budget. Unset and unwritten by default; rack only;
    /// from 1 to 10 Gbit/s; under 200 Mbit/s it passes with a warning.
    #[test]
    fn the_rack_uplink_is_unset_by_default_rack_only_and_bounded() {
        let c = Config::parse("").unwrap();
        assert_eq!(c.p2p.rack_uplink_bytes_per_sec, None);
        assert!(!Config::defaults(Mode::Rack).to_toml().contains("rack_uplink"));
        let rack =
            |n: u64| Config::parse(&format!("mode = \"rack\"\n[p2p]\nrack_uplink_bytes_per_sec = {n}\n")).unwrap();
        // 200 Mbit/s, the coordinator's line (11 November): two-thirds of
        // it, 16,666,666 B/s, is a little under the floor of 16 MiB/s.
        assert_eq!(P2P_RACK_UPLINK_LISTED_MIN, 25_000_000);
        // 1 Gbit/s, and the edges.
        for n in [125_000_000, P2P_RACK_UPLINK_LISTED_MIN, P2P_RACK_UPLINK_MAX] {
            let v = rack(n).validate().unwrap();
            assert_eq!(v.config.p2p.rack_uplink_bytes_per_sec, Some(n));
            assert!(v.warnings.iter().all(|w| !w.contains("rack_uplink")), "{n}: {:?}", v.warnings);
            assert_eq!(Config::parse(&rack(n).to_toml()).unwrap().p2p.rack_uplink_bytes_per_sec, Some(n));
        }
        for bad in [0, P2P_RACK_UPLINK_MAX + 1] {
            let e = rack(bad).validate().unwrap_err();
            assert!(e.contains(&format!("p2p.rack_uplink_bytes_per_sec = {bad}: from 1 to 1250000000")), "{e}");
        }
        // Below 200 Mbit/s: taken, with a warning that the floor is more
        // than two-thirds of it.
        for low in [1, P2P_RACK_UPLINK_LISTED_MIN - 1] {
            let v = rack(low).validate().unwrap();
            assert!(
                v.warnings.iter().any(|w| w.contains("rack_uplink_bytes_per_sec")
                    && w.contains("under 200 Mbit/s")
                    && w.contains("floor of 16 MiB/s")),
                "{low}: {:?}",
                v.warnings
            );
        }
        // Not at home.
        let home = Config::parse("[p2p]\nrack_uplink_bytes_per_sec = 125000000\n").unwrap();
        assert!(home.validate().unwrap_err().contains("p2p.rack_uplink_bytes_per_sec: rack only"));
    }

    /// `[p2p] direct_peers`: a sentry's validators, a validator's sentries.
    /// Empty and unwritten by default; rack only; each a peer ID or an
    /// address ending in `/p2p/<peer id>`; behind sentries, sentries only.
    #[test]
    fn direct_peers_are_peer_ids_in_a_rack() {
        let id = |c: char| format!("12D3KooW{}", c.to_string().repeat(44));
        let (a, b) = (id('A'), id('B'));
        let at = |id: &str| format!("/ip4/192.0.2.7/tcp/4001/p2p/{id}");
        let rack = |sentries: &[String], direct: &[String]| {
            let mut c = Config::parse("mode = \"rack\"").unwrap();
            c.p2p.sentries = sentries.to_vec();
            c.p2p.direct_peers = direct.to_vec();
            c
        };
        assert!(Config::parse("").unwrap().p2p.direct_peers.is_empty());
        assert!(!Config::defaults(Mode::Rack).to_toml().contains("direct_peers"));
        // A sentry lists its validators, by peer ID or address.
        let sentry = rack(&[], &[a.clone(), at(&b)]);
        assert!(sentry.validate().is_ok(), "{:?}", sentry.validate().err());
        assert_eq!(Config::parse(&sentry.to_toml()).unwrap().p2p.direct_peers, vec![a.clone(), at(&b)]);
        assert_eq!(direct_peer_id(&at(&b)), Ok(b.as_str()));
        assert_eq!(direct_peer_id(&format!(" {a} ")), Ok(a.as_str()));
        // A validator lists its sentries, and only them.
        assert!(rack(&[at(&a), at(&b)], &[at(&a), b.clone()]).validate().is_ok());
        let e = rack(&[at(&a)], std::slice::from_ref(&b)).validate().unwrap_err();
        assert!(e.contains(&format!("p2p.direct_peers {b:?}: not one of p2p.sentries")), "{e}");
        // Not at home.
        let mut home = Config::parse("").unwrap();
        home.p2p.direct_peers = vec![a.clone()];
        assert!(home.validate().unwrap_err().contains("p2p.direct_peers: rack only"));
        // Malformed entries, each said plainly.
        let no_id = "/ip4/192.0.2.7/tcp/4001".to_string();
        let circuit = format!("{}/p2p-circuit", at(&a));
        for bad in [no_id, circuit] {
            let e = rack(&[], std::slice::from_ref(&bad)).validate().unwrap_err();
            assert!(e.contains(&format!("p2p.direct_peers {bad:?}: an address must end in /p2p/<peer id>")), "{e}");
        }
        let short = a[..40].to_string();
        let zero = a.replace('A', "0");
        for bad in [short, zero, String::new(), at("")] {
            let e = rack(&[], std::slice::from_ref(&bad)).validate().unwrap_err();
            assert!(e.contains(&format!("p2p.direct_peers {bad:?}: not a peer ID")), "{e}");
        }
    }

    /// B134: "Show this computer's time" is `[ui] local_time`, off by
    /// default and written only when on, so an older file reads the same.
    #[test]
    fn the_time_shown_is_utc_by_default_and_round_trips() {
        let c = Config::parse("").unwrap();
        assert!(!c.ui.local_time);
        assert!(!Config::defaults(Mode::Home).to_toml().contains("local_time"));
        let on = Config::parse("[ui]\nlocal_time = true\n").unwrap();
        assert!(on.ui.local_time);
        assert!(on.validate().is_ok());
        let again = Config::parse(&on.to_toml()).unwrap();
        assert!(again.ui.local_time, "{}", on.to_toml());
    }

    /// `[node] keep_awake`: absent, it is on for the main network on macOS
    /// and Windows, an install from before the switch included, and off on
    /// Linux and on a devnet; Settings writes it only when it differs from
    /// that; and a warning where it does nothing.
    #[test]
    fn keep_awake_is_on_by_default_on_macos_and_windows_and_written_only_when_it_differs() {
        let old = Config::parse("[node]\nname = \"Closet Pi\"\n").unwrap();
        assert_eq!(old.node.keep_awake, None);
        assert!(!Config::defaults(Mode::Home).to_toml().contains("keep_awake"));
        for os in ["macos", "windows"] {
            assert!(old.keeps_awake(os), "{os}: on, unwritten");
        }
        assert!(!old.keeps_awake("linux"));
        let devnet = Config { network: NetworkChoice::Devnet, ..old.clone() };
        assert!(!devnet.keeps_awake("macos"), "a devnet's nodes stay as they are");
        for v in [true, false] {
            let c = Config::parse(&format!("[node]\nkeep_awake = {v}\n")).unwrap();
            assert_eq!(c.node.keep_awake, Some(v));
            assert_eq!((c.keeps_awake("macos"), c.keeps_awake("linux")), (v, v), "as set, anywhere");
            assert_eq!(Config::parse(&c.to_toml()).unwrap().node.keep_awake, Some(v), "{}", c.to_toml());
        }
        assert!(Config::parse("[node]\nkeep_awake = \"yes\"\n").is_err());
        let main = NetworkChoice::Mainnet;
        assert_eq!(stored_keep_awake(true, main, "macos"), None, "the default is not written");
        assert_eq!(stored_keep_awake(false, main, "windows"), Some(false));
        assert_eq!(stored_keep_awake(true, NetworkChoice::Devnet, "macos"), Some(true));
        assert_eq!(stored_keep_awake(false, NetworkChoice::Devnet, "macos"), None);
        assert_eq!(stored_keep_awake(true, main, "linux"), Some(true));
        assert!(keep_awake_here("macos") && keep_awake_here("windows") && !keep_awake_here("linux"));
        assert_eq!(keep_awake_warning(Some(true), "macos"), None);
        assert_eq!(keep_awake_warning(Some(true), "windows"), None);
        assert_eq!(keep_awake_warning(Some(false), "linux"), None);
        assert_eq!(keep_awake_warning(None, "linux"), None);
        let w = keep_awake_warning(Some(true), "linux").expect("a warning on Linux");
        assert!(w.starts_with("node.keep_awake: "), "{w}");
        // validate() says it on this (Linux) test machine.
        let on = Config::parse("[node]\nkeep_awake = true\n").unwrap().validate().unwrap();
        assert_eq!(on.warnings.iter().any(|x| x.starts_with("node.keep_awake")), cfg!(target_os = "linux"));
    }

    /// `[content]`: on, the built-in gateways, 6529's block list and the
    /// refreshed documents by default, and unwritten then; a gateway that
    /// isn't `https://` is refused.
    #[test]
    fn content_is_on_with_6529s_list_by_default_and_unwritten() {
        let c = Config::parse("").unwrap();
        assert!(c.content.enabled && c.content.refreshed);
        assert_eq!(c.content.block_list_choice(), BlockListChoice::Of6529);
        assert_eq!(c.content.gateways_or_default().len(), crate::content::DEFAULT_GATEWAYS.len());
        assert!(!Config::defaults(Mode::Home).to_toml().contains("[content]"));
        for (text, want) in [
            ("[content]\nblock_list = \"6529\"\n", BlockListChoice::Of6529),
            ("[content]\nblock_list = \"off\"\n", BlockListChoice::Off),
            ("[content]\nblock_list = \"my.deny\"\n", BlockListChoice::File("my.deny".into())),
        ] {
            let c = Config::parse(text).unwrap();
            c.validate().unwrap();
            assert_eq!(c.content.block_list_choice(), want, "{text}");
            assert_eq!(Config::parse(&c.to_toml()).unwrap().content, c.content, "written back as read");
        }
        let own = Config::parse("[content]\ngateways = [\"https://gw.example\"]\nrefreshed = false\n").unwrap();
        assert_eq!(own.content.gateways_or_default(), vec!["https://gw.example".to_string()]);
        assert!(!own.content.refreshed);
        let plain = Config::parse("[content]\ngateways = [\"http://gw.example\"]\n").unwrap();
        assert!(plain.validate().unwrap_err().contains("content.gateways"));
        let empty = Config::parse("[content]\nblock_list = \" \"\n").unwrap();
        assert!(empty.validate().unwrap_err().contains("content.block_list"));
        assert!(Config::parse("[content]\nunknown = 1\n").is_err());
        // Only the documented content settings apply.
        for key in ["pictures", "pictures_fetch", "fetch_pictures", "images"] {
            assert!(Config::parse(&format!("[content]\n{key} = true\n")).is_err(), "{key}");
        }
    }

    /// `[update] auto`: on by default on every network, and written only
    /// when off, so a new file keeps no `[update]` section.
    #[test]
    fn automatic_updates_are_on_by_default_and_written_only_when_off() {
        let devnet = "network = \"devnet\"\n[devnet]\ngenesis = \"devnet.toml\"\nnode_index = 0\n";
        for text in ["", devnet] {
            let c = Config::parse(text).unwrap();
            assert_eq!(c.update.auto, None);
            assert!(c.validate().unwrap().update_auto, "{text}");
        }
        assert!(!Config::defaults(Mode::Home).to_toml().contains("[update]"));
        let off = Config::parse("[update]\nauto = false\n").unwrap();
        assert!(!off.validate().unwrap().update_auto);
        assert!(off.to_toml().contains("[update]\nauto = false"), "{}", off.to_toml());
    }

    /// `[devnet.ethereum]`: a devnet's own Ethereum, checked; only in
    /// `[devnet]`, so a mainnet file can't hold it; written back as read.
    #[test]
    fn a_devnet_s_own_ethereum_is_checked_and_stays_on_the_devnet() {
        let section = |extra: &str| {
            format!(
                "network = \"devnet\"\n[devnet]\ngenesis = \"devnet.toml\"\nnode_index = 0\n[devnet.ethereum]\n\
                 chain_id = 65290\ngenesis_time = 1795000000\nseconds_per_slot = 2\ngenesis_validators_root = \
                 \"0x{}\"\nfork_versions = [\"0x10000038\", \"0x20000038\", \"0x30000038\", \"0x40000038\", \
                 \"0x50000038\", \"0x60000038\", \"0x70000038\"]\nfork_epochs = [0, 0, 0, 0, 0, 0, 0]\n{extra}",
                "07".repeat(32)
            )
        };
        let c = Config::parse(&section("")).unwrap();
        c.validate().unwrap();
        let e = c.devnet.as_ref().unwrap().ethereum.as_ref().unwrap();
        let v = e.values().unwrap();
        assert_eq!((v.chain_id, v.seconds_per_slot, v.genesis_validators_root), (65_290, 2, [7; 32]));
        assert_eq!((v.fork_versions[6], v.fork_epochs, v.unknown_fork_epoch), ([0x70, 0, 0, 0x38], [0; 7], u64::MAX));
        assert_eq!(Config::parse(&c.to_toml()).unwrap(), c, "written back as read");
        let with = Config::parse(&section("unknown_fork_epoch = 9\n")).unwrap();
        assert_eq!(with.devnet.unwrap().ethereum.unwrap().values().unwrap().unknown_fork_epoch, 9);

        let refused = |text: String, why: &str| {
            let e = Config::parse(&text).unwrap().validate().unwrap_err();
            assert!(e.contains(why), "{why}: {e}");
        };
        refused(section("").replace("chain_id = 65290", "chain_id = 1"), "not mainnet's 1");
        refused(section("").replace("seconds_per_slot = 2", "seconds_per_slot = 0"), "seconds_per_slot: 1 to 12");
        refused(section("").replace(&"07".repeat(32), "07"), "genesis_validators_root");
        refused(section("").replace("\"0x70000038\"", "\"0x7000\""), "fork_versions[6]");
        refused(section("").replace(", \"0x70000038\"]", "]"), "fork_versions: seven");
        refused(section("").replace("[0, 0, 0, 0, 0, 0, 0]", "[0, 0, 0, 0, 0, 5, 4]"), "none decreasing");
        refused(section("").replace("[0, 0, 0, 0, 0, 0, 0]", "[1, 1, 1, 1, 1, 1, 1]"), "phase 0 at 0");
        // In a mainnet file it can only sit in a [devnet] section, which is refused there.
        refused(section("").replace("network = \"devnet\"\n", ""), "[devnet] is only for network = \"devnet\"");
    }

    /// `[update] url` is https only. A test-feed build (releases'
    /// `test-feed`) also takes its local feed, plain http from this
    /// computer; a release build refuses that too.
    #[test]
    fn the_list_s_address_is_https_but_a_test_feed_build_s_local_feed() {
        let valid = |url: &str| Config::parse(&format!("[update]\nurl = \"{url}\"\n")).unwrap().validate().is_ok();
        assert!(valid("https://6529.io/validator/releases.json") && valid("https://127.0.0.1:8443/releases.json"));
        assert!(!valid("http://6529.io/validator/releases.json"));
        for local in ["http://127.0.0.1:8080/releases.json", "http://[::1]:8080/releases.json"] {
            assert_eq!(valid(local), releases::TEST_FEED, "{local}");
        }
        let e = Config::parse("[update]\nurl = \"http://127.0.0.1:8080/releases.json\"\n").unwrap().validate();
        if !releases::TEST_FEED {
            assert!(e.unwrap_err().contains("is not an https:// address"));
        }
    }

    /// Owner, 2026-11-02 (D159): "Show my continent" is
    /// `[location] publish_continent`, on by default, and "Show my
    /// country" is unset until the holder chooses, so a data center can
    /// default it on. Both survive a write and a read.
    #[test]
    fn the_location_switches_default_and_round_trip() {
        let c = Config::parse("").unwrap();
        assert!(c.location.publish_continent);
        assert_eq!(c.location.publish_country, None);
        assert_eq!(c.location, LocationSection::default());
        let written = Config::defaults(Mode::Home).to_toml();
        assert!(written.contains("[location]\npublish_continent = true\n"), "{written}");
        assert!(!written.contains("publish_country"), "unset until the holder chooses: {written}");
        for text in [
            "[location]\npublish_continent = false\n",
            "[location]\npublish_continent = false\npublish_country = true\n",
            "[location]\npublish_country = false\n",
        ] {
            let c = Config::parse(text).unwrap();
            let again = Config::parse(&c.to_toml()).unwrap();
            assert_eq!(again.location, c.location, "{text}");
        }
        let off = Config::parse("[location]\npublish_continent = false\npublish_country = true\n").unwrap();
        assert!(!off.location.publish_continent);
        assert_eq!(off.location.publish_country, Some(true));
    }

    /// `p2p.bootstrap_service`: at home with Tor, a stable identity; refused
    /// without Tor, with a fresh identity, or in a rack.
    #[test]
    fn a_home_bootstrap_takes_a_stable_identity_and_needs_tor() {
        let v = Config::parse("[p2p]\nbootstrap_service = true\n").unwrap().validate().unwrap();
        assert!(v.bootstrap_service && v.tor);
        assert_eq!(v.identity, IdentityChoice::Stable);
        let off = Config::parse("").unwrap().validate().unwrap();
        assert!(!off.bootstrap_service);
        assert_eq!(off.identity, IdentityChoice::Fresh);
        for (bad, why) in [
            ("[p2p]\nbootstrap_service = true\n[tor]\nenabled = false\n", "needs Tor"),
            ("[p2p]\nbootstrap_service = true\nidentity = \"fresh\"\n", "stable identity"),
            ("mode = \"rack\"\n[p2p]\nbootstrap_service = true\n", "home only"),
        ] {
            let e = Config::parse(bad).unwrap().validate().unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }

    /// `p2p.wave_relay_records`: unset, the release's default (off); on in
    /// a rack; refused at home (a home Bootstrap too) and behind sentries.
    /// A file without it keeps none, and writing it back adds none.
    #[test]
    fn wave_relay_records_are_a_rack_s_opt_in() {
        let unset = Config::parse("mode = \"rack\"\n").unwrap();
        assert!(!unset.p2p.wave_relay_records());
        assert!(!unset.to_toml().contains("wave_relay_records"));
        let on = Config::parse("mode = \"rack\"\n[p2p]\nwave_relay_records = true\n").unwrap();
        assert!(on.p2p.wave_relay_records());
        on.validate().unwrap();
        assert!(on.to_toml().contains("wave_relay_records = true"));
        let off = Config::parse("[p2p]\nwave_relay_records = false\n").unwrap();
        assert!(!off.p2p.wave_relay_records());
        off.validate().unwrap();
        for (bad, why) in [
            ("[p2p]\nwave_relay_records = true\n", "rack only"),
            ("[p2p]\nwave_relay_records = true\nbootstrap_service = true\n", "rack only"),
            (
                "mode = \"rack\"\n[p2p]\nwave_relay_records = true\nsentries = [\"/ip4/10.0.0.2/tcp/4001/p2p/12D3KooWGzMNmwAtF2ccP7gcrnBNLJjYbr6S3GwakDPUWE6pbGcS\"]\n",
                "behind sentries",
            ),
        ] {
            let e = Config::parse(bad).unwrap().validate().unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }

    #[test]
    fn a_rack_defaults_to_clearnet_and_a_stable_identity() {
        let c = Config::parse("mode = \"rack\"\n[p2p]\nlisten = [\"/ip4/192.0.2.10/tcp/4001\"]\n").unwrap();
        let v = c.validate().unwrap();
        assert!(!v.tor);
        assert_eq!(v.identity, IdentityChoice::Stable);
        assert!(v.warnings.iter().all(|w| !w.contains("Tor is off")));
    }

    #[test]
    fn contradictions_are_refused() {
        for (bad, why) in [
            ("[p2p]\nlisten = [\"/ip4/192.0.2.1/tcp/1\"]", "home listen"),
            ("[p2p]\nrelay_service = true", "home relay"),
            ("[tor]\nenabled = false\nethereum = true", "tor.ethereum without tor"),
            ("[ui]\nbind = \"0.0.0.0:6529\"", "LAN bind without lan"),
            ("[ui]\nbind = \"localhost\"", "not an address"),
            ("network = \"devnet\"", "devnet without [devnet]"),
            ("[ethereum]\nexecution = [\"ftp://x\"]", "bad server"),
            ("[ethereum]\ncheckpoint = \"0x12\"", "bad checkpoint"),
            ("[ethereum]\nworkers = 0", "workers"),
            ("[location]\ninfrastructure = \"moon\"", "infrastructure"),
            ("[location]\ncountry = \"usa\"", "country"),
            ("[dual_run]\npython = true", "python without reference"),
            ("format = 2", "format"),
        ] {
            let c = Config::parse(bad).unwrap();
            assert!(c.validate().is_err(), "{why}");
        }
        assert!(Config::parse("[tor]\nenabeld = true").is_err(), "unknown fields are refused");
        assert!(Config::parse("mode = \"cloud\"").is_err());
    }

    #[test]
    fn warnings_say_what_the_operator_gave_up() {
        let v = Config::parse("[tor]\nenabled = false\n[keys]\nallow_plaintext = true").unwrap().validate().unwrap();
        assert!(v.warnings.iter().any(|w| w.contains("IP address")));
        assert!(v.warnings.iter().any(|w| w.contains("unencrypted")));
        let lan = Config::parse("[ui]\nbind = \"192.0.2.5:6529\"\nlan = true").unwrap().validate().unwrap();
        assert!(lan.warnings.iter().any(|w| w.contains("local network")));
    }

    /// Security review, Low "direct routes": turning only part of Tor off
    /// is said plainly, as turning all of it off is.
    #[test]
    fn turning_part_of_tor_off_is_a_warning() {
        let warned = |toml: &str, what: &str| {
            let v = Config::parse(toml).unwrap().validate().unwrap();
            v.warnings.iter().any(|w| w.contains(what) && w.contains("IP address"))
        };
        assert!(warned("[tor]\nethereum = false", "tor.ethereum is off"));
        assert!(warned("[tor]\nfetches = false", "tor.fetches is off"));
        assert!(warned("[tor]\nethereum = false\nfetches = false", "Only peers go through Tor"));
        // the IPFS gateways identities' documents come from, in each
        for toml in ["[tor]\nfetches = false", "[tor]\nethereum = false\nfetches = false"] {
            assert!(warned(toml, "IPFS gateways and release servers see"), "{toml}");
        }
        assert!(warned("[tor]\nethereum = false", "IPFS gateways and release servers still go through Tor"));
        let v = Config::parse("").unwrap().validate().unwrap();
        assert!(v.warnings.iter().all(|w| !w.contains("tor.")), "{:?}", v.warnings);
        let rack = Config::parse("mode = \"rack\"").unwrap().validate().unwrap();
        assert!(rack.warnings.iter().all(|w| !w.contains("tor.")), "Tor off as a whole is the rack default");
    }

    /// Security review, Low "direct routes": `tor.direct` entries are
    /// checked; `0.0.0.0/0` would have sent every call from this machine.
    #[test]
    fn direct_entries_are_checked() {
        for ok in [
            "node.example",
            "Node.Example.",
            "my_node.lan",
            "mynode.local",
            "198.51.100.7",
            "2001:db8::7",
            "[2001:db8::7]",
            "198.51.100.0/24",
            "203.0.113.0/16",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "2001:db8:1::/48",
            "fc00::/7",
            "fe80::/10",
            "::ffff:198.51.100.0/120",
            "0.0.0.0",
        ] {
            assert_eq!(check_direct_entry(ok), Ok(()), "{ok}");
        }
        for (bad, why) in [
            ("0.0.0.0/0", "wider than /16"),
            ("::/0", "wider than /48"),
            ("203.0.113.0/8", "wider than /16"),
            ("192.168.0.0/15", "wider than /16"),
            ("2001:db8::/32", "wider than /48"),
            ("::ffff:0:0/96", "IPv4-mapped"),
            ("::/64", "IPv4-mapped"),
            ("192.0.2.0/33", "at most 32"),
            ("192.0.2.0/x", "a number"),
            ("node/24", "CIDR"),
            ("", "empty"),
            ("http://node.example", "without a scheme"),
            ("user@node.example", "without a scheme"),
            ("node.example:8545", "without a port"),
            ("*.example", "wildcards"),
            ("abc.onion", "through Tor"),
            ("bad..name", "not a host name"),
            ("bad name", "without a scheme"),
        ] {
            let e = check_direct_entry(bad).unwrap_err();
            assert!(e.contains(why), "{bad}: {e}");
        }
        let e = Config::parse("[tor]\ndirect = [\"192.168.1.10\", \"0.0.0.0/0\"]").unwrap().validate().unwrap_err();
        assert!(e.contains("tor.direct \"0.0.0.0/0\""), "{e}");
        assert!(Config::parse("[tor]\ndirect = [\"192.168.1.10\", \"node.example\"]").unwrap().validate().is_ok());
    }

    /// With Tor on, a server named by an unlisted `*.local` or
    /// `*.localhost` name would be refused at every call: the configuration
    /// says so at once, with the fix.
    #[test]
    fn local_server_names_need_tor_direct() {
        let own = "[ethereum.own_node]\nexecution = \"http://mynode.local:8545\"\nbeacon = \"http://127.0.0.1:5052\"\n";
        let e = Config::parse(own).unwrap().validate().unwrap_err();
        assert!(e.contains("ethereum.own_node: mynode.local is a local name") && e.contains("tor.direct"), "{e}");
        assert!(Config::parse(&format!("{own}[tor]\ndirect = [\"MyNode.local\"]\n")).unwrap().validate().is_ok());
        assert!(Config::parse(&format!("{own}[tor]\nethereum = false\n")).unwrap().validate().is_ok());
        let e =
            Config::parse("[ethereum]\nbeacon = [\"b=http://beacon.localhost:5052\"]").unwrap().validate().unwrap_err();
        assert!(e.contains("ethereum.beacon: beacon.localhost"), "{e}");
        assert!(Config::parse(
            "[ethereum.own_node]\nexecution = \"http://localhost:8545\"\nbeacon = \"http://[::1]:5052\""
        )
        .unwrap()
        .validate()
        .is_ok());
    }

    #[test]
    fn ethereum_transport_warns_once_without_server_details() {
        let warning = "A remote Ethereum server uses HTTP. Use HTTPS to protect requests and API keys in transit.";
        let baseline = Config::parse("").unwrap().validate().unwrap().warnings;
        assert!(!baseline.iter().any(|w| w == warning));
        let remote = "fixture=http://rpc.example.invalid:8545/path-marker?tag=query-marker";
        for role in ["execution", "beacon", "archive", "history.logs"] {
            let text = format!("[ethereum]\n{role} = [\"{remote}\", \"http://192.0.2.7\"]");
            let mut actual = Config::parse(&text).unwrap().validate().unwrap().warnings;
            assert_eq!(actual.iter().filter(|w| *w == warning).count(), 1);
            actual.retain(|w| w != warning);
            assert_eq!(actual, baseline);
        }
        for (execution, beacon) in [(remote, "http://[::1]"), ("http://localhost", remote)] {
            let text = format!("[ethereum.own_node]\nexecution = \"{execution}\"\nbeacon = \"{beacon}\"");
            let actual = Config::parse(&text).unwrap().validate().unwrap().warnings;
            assert_eq!(actual.iter().filter(|w| *w == warning).count(), 1);
        }
    }

    #[test]
    fn ethereum_transport_preserves_local_clients_and_https() {
        for endpoint in [
            "http://localhost:8545",
            "http://LOCALHOST.",
            "http://127.0.0.2",
            "http://[::1]:5052",
            "http://[::ffff:127.0.0.1]",
            "https://rpc.example.invalid",
        ] {
            assert_eq!(ServerSpec::parse(endpoint).unwrap().transport_warning(), None);
        }
        for endpoint in ["http://10.0.0.2", "http://[2001:db8::1]", "http://localhost.example.invalid"] {
            assert!(ServerSpec::parse(endpoint).unwrap().transport_warning().is_some());
        }
    }

    #[test]
    fn malformed_ethereum_server_error_omits_input() {
        for entry in ["fixture=https:///marker?tag=check", "ftp://node.invalid/marker?tag=check"] {
            let error = ServerSpec::parse_list(&[entry.into()]).unwrap_err();
            assert_eq!(error, "expected an HTTP or HTTPS server URL with a host");
        }
    }

    #[test]
    fn servers_parse_and_log_only_their_origin() {
        let s = ServerSpec::parse("own=http://127.0.0.1:18545/key/abc?x=1").unwrap();
        assert_eq!(s.name, "own");
        assert_eq!(s.origin(), "http://127.0.0.1:18545");
        assert_eq!(s.host(), "127.0.0.1");
        assert_eq!(ServerSpec::parse("https://user:pw@rpc.example/p").unwrap().name, "rpc.example");
        assert_eq!(ServerSpec::parse("http://[2001:db8::1]:8545").unwrap().host(), "2001:db8::1");
        assert!(ServerSpec::parse_list(&["a=https://x.example".into(), "a=https://y.example".into()]).is_err());
        for role in [ServerRole::Execution, ServerRole::Beacon, ServerRole::Archive, ServerRole::Logs] {
            gateway_rule(role, &ServerSpec::public_defaults(role)).unwrap();
        }
    }

    /// D154 and D120: 6529's node joins the defaults only as the gateway's
    /// entries, `6529` for execution and `6529-beacon` for beacon reads, and
    /// counts once per role on testnet. Check the outside servers
    /// separately so loss of the gateway cannot hide a shortfall.
    fn gateway_rule(role: ServerRole, list: &[ServerSpec]) -> Result<(), String> {
        testnet_mix(role, list, true)
    }

    fn testnet_mix(role: ServerRole, list: &[ServerSpec], shipped: bool) -> Result<(), String> {
        let gateway = match role {
            ServerRole::Execution => Some("6529"),
            ServerRole::Beacon => Some("6529-beacon"),
            ServerRole::Archive | ServerRole::Logs => None,
        };
        let is_6529 = |s: &&ServerSpec| s.url.contains("6529") || s.name.contains("6529");
        if let Some(s) = list.iter().filter(is_6529).find(|s| Some(s.name.as_str()) != gateway) {
            return Err(format!("{role:?}: {} is not the D154 gateway's entry", s.name));
        }
        let others = list.iter().filter(|s| !is_6529(s)).count();
        let mut hosts = std::collections::BTreeSet::new();
        if list.len() - others > 1 || !list.iter().all(|s| hosts.insert(s.host())) {
            return Err(format!("{role:?}: repeated gateway or host"));
        }
        let (total, outside) = match role {
            ServerRole::Execution => (4, 3),
            ServerRole::Beacon => (2, 1),
            ServerRole::Archive | ServerRole::Logs => (1, 1),
        };
        if (shipped && list.len() < total) || others < outside {
            return Err(format!("{role:?}: {others} servers besides 6529's"));
        }
        Ok(())
    }

    /// The defaults hold the gateway's two entries and nothing else of
    /// 6529's; the rule refuses any other 6529 server, and a list that
    /// leans on the gateway.
    #[test]
    fn the_6529_gateway_is_in_the_mix_and_never_required() {
        let names = |role| -> Vec<String> { ServerSpec::public_defaults(role).into_iter().map(|s| s.name).collect() };
        assert!(names(ServerRole::Execution).contains(&"6529".to_string()));
        assert!(names(ServerRole::Beacon).contains(&"6529-beacon".to_string()));
        for role in [ServerRole::Archive, ServerRole::Logs] {
            assert!(ServerSpec::public_defaults(role).iter().all(|s| !s.url.contains("6529")), "{role:?}");
        }
        // Loss of the gateway keeps the outside mix but cannot meet the full release count.
        for role in [ServerRole::Execution, ServerRole::Beacon] {
            let without: Vec<ServerSpec> =
                ServerSpec::public_defaults(role).into_iter().filter(|s| !s.name.starts_with("6529")).collect();
            testnet_mix(role, &without, false).unwrap();
            assert!(gateway_rule(role, &without).is_err());
            assert!(testnet_mix(role, &without[1..], false).is_err());
            let mut short = ServerSpec::public_defaults(role);
            short.remove(0);
            assert!(gateway_rule(role, &short).is_err());
            short.push(short.last().unwrap().clone());
            assert!(gateway_rule(role, &short).is_err());
            let mut duplicate = ServerSpec::public_defaults(role);
            duplicate.push(duplicate[0].clone());
            assert!(gateway_rule(role, &duplicate).is_err());
        }
        let with = |role, extra: ServerSpec| {
            let mut l = ServerSpec::public_defaults(role);
            l.push(extra);
            l
        };
        let rpc = || ServerSpec::new("6529", "https://eth.validator.6529.io/rpc");
        for (role, extra) in [
            (ServerRole::Archive, rpc()),
            (ServerRole::Logs, rpc()),
            (ServerRole::Beacon, rpc()),
            (ServerRole::Execution, ServerSpec::new("6529-node", "https://rpc.6529.example")),
        ] {
            assert!(gateway_rule(role, &with(role, extra)).is_err(), "{role:?}");
        }
        assert!(gateway_rule(ServerRole::Execution, &[rpc()]).is_err(), "never required");
    }

    /// Pin every testnet default, including the gateway (D154).
    /// The optional diagnostic measures these same endpoints.
    #[test]
    fn the_public_defaults_are_the_qualified_servers() {
        let pinned = |role| -> Vec<(String, String)> {
            ServerSpec::public_defaults(role).into_iter().map(|s| (s.name, s.url)).collect()
        };
        let list = |l: &[(&str, &str)]| -> Vec<(String, String)> {
            l.iter().map(|(n, u)| (n.to_string(), u.to_string())).collect()
        };
        assert_eq!(
            pinned(ServerRole::Execution),
            list(&[
                ("senseinode", "https://eth.senseinode.com"),
                ("bloxroute", "https://eth.rpc.blxrbdn.com"),
                ("polkachu", "https://ethereum-rpc.polkachu.com"),
                ("6529", "https://eth.validator.6529.io/rpc"),
            ])
        );
        assert_eq!(
            pinned(ServerRole::Beacon),
            list(&[
                ("lodestar", "https://lodestar-mainnet.chainsafe.io"),
                ("6529-beacon", "https://eth.validator.6529.io/beacon"),
            ])
        );
        assert_eq!(pinned(ServerRole::Archive), list(&[("alchemy", "https://eth-mainnet.g.alchemy.com/public")]));
        assert_eq!(pinned(ServerRole::Logs), list(&[("senseinode", "https://eth.senseinode.com")]));
        // The rules a new list must keep: HTTPS only, enough servers, and
        // one company each (no two hosts of a role under one domain).
        for (role, least) in
            [(ServerRole::Execution, 4), (ServerRole::Beacon, 2), (ServerRole::Archive, 1), (ServerRole::Logs, 1)]
        {
            let l = ServerSpec::public_defaults(role);
            assert!(l.len() >= least, "{role:?}");
            assert!(l.iter().all(|s| s.url.starts_with("https://")), "{role:?}");
            let mut domains: Vec<String> = l
                .iter()
                .map(|s| {
                    let host = s.host();
                    let labels: Vec<&str> = host.rsplit('.').take(2).collect();
                    labels.into_iter().rev().collect::<Vec<_>>().join(".")
                })
                .collect();
            domains.sort();
            domains.dedup();
            assert_eq!(domains.len(), l.len(), "{role:?}: two servers of one company");
        }
    }

    /// D156: a keyless machine's role is declared in `[node] role`, and only
    /// a keyless role can be: a Signer is one by its key's authorization.
    #[test]
    fn the_keyless_role_is_read_checked_and_written_back() {
        assert_eq!(Config::parse("").unwrap().node.role, None, "a Watcher unless it says");
        for (text, role, code) in [
            ("sentry", KeylessRole::Sentry, "SENTRY"),
            ("bootstrap", KeylessRole::Bootstrap, "BOOTSTRAP"),
            ("watcher", KeylessRole::Watcher, "WATCHER"),
        ] {
            let c = Config::parse(&format!("[node]\nrole = \"{text}\"")).unwrap();
            assert_eq!(c.node.role, Some(role));
            assert_eq!(role.code(), code);
            assert!(c.validate().is_ok());
            let back = Config::parse(&format!("{CONFIG_HEADER}{}", c.to_toml())).unwrap();
            assert_eq!(back, c, "round trip");
            assert!(c.to_toml().contains(&format!("role = \"{text}\"")));
        }
        for bad in ["signer", "Sentry", "relay", ""] {
            assert!(Config::parse(&format!("[node]\nrole = \"{bad}\"")).is_err(), "{bad:?}");
        }
        let home = Config::parse("mode = \"home\"\n[node]\nrole = \"bootstrap\"\n[p2p]\nonion = true").unwrap();
        assert!(home.validate().is_ok_and(|v| v.tor), "a Bootstrap may run at home over Tor");
    }

    #[test]
    fn the_defaults_round_trip_through_toml() {
        for mode in [Mode::Home, Mode::Rack] {
            let c = Config::defaults(mode);
            let text = format!("{CONFIG_HEADER}{}", c.to_toml());
            assert_eq!(Config::parse(&text).unwrap(), c);
        }
    }

    #[test]
    fn old_comparison_settings_load_without_enabling_a_fetch() {
        for enabled in ["true", "false"] {
            let text =
                format!("[compare]\nenabled = {enabled}\ngateways = ['https://gateway.example']\napi_opt_in = true\n");
            let c = Config::parse(&text).unwrap();
            assert!(c.validate().is_ok());
            assert_eq!(c.compare, CompareSection::default());
            assert!(!c.compare.enabled && !c.compare.api_opt_in && c.compare.gateways.is_empty());
            assert!(!c.to_toml().contains("gateway.example"));
            assert_eq!(Config::parse(&c.to_toml()).unwrap(), c);
        }
        for bad in ["enable = true", "enabled = 1", "gateways = [false]", "api_opt_in = 'true'"] {
            assert!(Config::parse(&format!("[compare]\n{bad}")).is_err());
        }
    }

    #[test]
    fn saving_settings_keeps_external_reads_off_after_rollback() {
        // Read the raw TOML as an older client would, without old_compare.
        let check = |c: &Config| {
            let saved: toml::Value = toml::from_str(&c.to_toml()).unwrap();
            assert_eq!(saved["compare"]["enabled"].as_bool(), Some(false));
            assert_eq!(saved["compare"]["api_opt_in"].as_bool(), Some(false));
            assert!(saved["compare"]["gateways"].as_array().unwrap().is_empty());
        };
        for mode in [Mode::Home, Mode::Rack] {
            let mut c = Config::defaults(mode);
            check(&c);
            c.compare.enabled = true;
            c.compare.api_opt_in = true;
            c.compare.gateways.push("https://gateway.example".into());
            check(&c);
        }
        check(&Config::parse("[compare]\nenabled = false").unwrap());
        check(&Config::parse("[compare]\nenabled = true\napi_opt_in = true").unwrap());
    }

    /// D161: a `config.toml` that Settings wrote before rc.6 can name
    /// `[privacy] publish_delay`. It still loads, has no effect, and is
    /// gone from the file once Settings writes it again.
    #[test]
    fn an_old_publish_delay_line_loads_and_is_dropped() {
        for v in ["true", "false"] {
            let c = Config::parse(&format!("[privacy]\npublish_delay = {v}\n")).unwrap();
            assert!(c.validate().is_ok());
            let text = c.to_toml();
            assert!(!text.contains("privacy") && !text.contains("publish_delay"), "{text}");
            assert_eq!(Config::parse(&text).unwrap().privacy, PrivacySection::default());
        }
        assert!(Config::parse("[privacy]\npublish_dely = true").is_err(), "unknown fields are refused");
    }

    /// Round 2: Settings › Access saved `ui.lan = true` and the page still
    /// listened on loopback only after the restart.
    #[test]
    fn ui_lan_listens_on_every_interface() {
        let mut ui = UiSection::default();
        let loopback = std::net::IpAddr::from(DEFAULT_UI_IP);
        assert_eq!(ui.listen().unwrap(), UiListen::Install(loopback));
        ui.lan = true;
        assert_eq!(ui.listen().unwrap(), UiListen::Install(std::net::Ipv4Addr::UNSPECIFIED.into()));
        ui.bind = Some("127.0.0.1:7000".into());
        assert_eq!(ui.listen().unwrap(), UiListen::Own("0.0.0.0:7000".parse().unwrap()), "the holder's port");
        ui.bind = Some("192.0.2.5:7000".into());
        assert_eq!(ui.listen().unwrap(), UiListen::Own("192.0.2.5:7000".parse().unwrap()), "an address given is kept");
        ui.bind = Some("not an address".into());
        assert!(ui.listen().is_err());
    }

    /// `[chain.api] trusted_proxies`: IP addresses, none by default, each
    /// checked; `[chain.eth_prove] api_reads_per_minute` kept.
    #[test]
    fn trusted_proxies_are_addresses_and_none_by_default() {
        let c = Config::parse(
            "[chain.api]
enabled = true
",
        )
        .unwrap();
        assert_eq!(c.chain.api.as_ref().unwrap().trusted_proxy_addrs(), Ok(Vec::new()));
        assert!(!c.to_toml().contains("trusted_proxies"), "{}", c.to_toml());
        let c = Config::parse(
            "[chain.api]
enabled = true
trusted_proxies = [\"192.0.2.10\", \"2001:db8::10\"]

[chain.eth_prove]
api_reads_per_minute = 120
",
        )
        .unwrap();
        assert!(c.validate().is_ok());
        let ips = c.chain.api.as_ref().unwrap().trusted_proxy_addrs().unwrap();
        assert_eq!(ips, ["192.0.2.10".parse::<std::net::IpAddr>().unwrap(), "2001:db8::10".parse().unwrap()]);
        assert_eq!(c.chain.eth_prove.as_ref().and_then(|p| p.api_reads_per_minute), Some(120));
        let again = Config::parse(&c.to_toml()).unwrap();
        assert_eq!((again.chain.api, again.chain.eth_prove), (c.chain.api.clone(), c.chain.eth_prove.clone()));
        let bad = Config::parse(
            "[chain.api]
enabled = true
trusted_proxies = [\"gateway\"]
",
        )
        .unwrap();
        assert!(bad.validate().unwrap_err().contains("trusted_proxies"));
    }

    /// `[ethereum] state_keep_blocks`: 9,950 when absent, and not written
    /// back then; a value given is kept.
    #[test]
    fn state_keep_blocks_defaults_to_a_pruning_nodes_window() {
        let c = Config::parse("[ethereum]\nrpc_rate = 15.0\n").unwrap();
        assert_eq!((c.ethereum.state_keep_blocks, c.ethereum.state_keep_blocks()), (None, 9_950));
        assert!(!c.to_toml().contains("state_keep_blocks"), "{}", c.to_toml());
        let c = Config::parse("[ethereum]\nstate_keep_blocks = 100000\n").unwrap();
        assert_eq!(c.ethereum.state_keep_blocks(), 100_000);
        assert!(c.to_toml().contains("state_keep_blocks = 100000"), "{}", c.to_toml());
        assert!(c.validate().is_ok());
    }

    /// B130: `validator init` wrote `bind = "127.0.0.1:6529"` up to rc.7.
    /// That exact line reads as no address given, so an upgrade moves to
    /// this install's own port, and Settings no longer writes it. Any other
    /// address is the holder's own and stays.
    #[test]
    fn the_old_default_address_is_no_address() {
        for text in
            ["[ui]\nbind = \"127.0.0.1:6529\"\n", "[ui]\nenabled = true\nbind = \"127.0.0.1:6529\"\nlan = true\n"]
        {
            let c = Config::parse(text).unwrap();
            assert_eq!(c.ui.bind, None, "{text}");
            assert!(matches!(c.ui.listen().unwrap(), UiListen::Install(_)), "{text}");
            assert!(!c.to_toml().contains("bind"), "not written back: {}", c.to_toml());
            assert!(c.validate().is_ok());
        }
        for own in ["127.0.0.1:6530", "127.0.0.1:7000", "[::1]:6529", "192.0.2.5:6529"] {
            let c = Config::parse(&format!("[ui]\nbind = \"{own}\"\nlan = true\n")).unwrap();
            assert_eq!(c.ui.bind.as_deref(), Some(own));
            assert!(c.to_toml().contains(&format!("bind = \"{own}\"")), "kept: {}", c.to_toml());
        }
        let fresh = Config::defaults(Mode::Home).to_toml();
        assert!(fresh.contains("[ui]") && !fresh.contains("bind"), "a new install names no address: {fresh}");
    }
}
