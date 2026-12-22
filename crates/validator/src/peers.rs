//! `validator peers list|add|remove`, and the keeper of Settings › Peers on
//! the page (node-ui's `PeersDesk`): the bootstrap list this node dials at
//! start. Lane bootstrap.
//!
//! The list is the release's (`node_net::RELEASE_BOOTSTRAP`: seven machines,
//! each by its onion address and by its IP address, with no operator
//! name; one line a machine, by the address this node dials: through Tor its
//! onion address, without Tor its IP address; on a devnet, the genesis's
//! bootstrap nodes) followed by `p2p.bootstrap` in `config.toml`, which
//! these commands change. An entry is checked as the node reads it at start before it is
//! written, so a saved entry never stops the node from starting.
//!
//! - With the node running (`run/api.json`), the commands go through its
//!   local API (`/api/v1/peers`): the node writes `config.toml` and dials
//!   an added peer at once, so it needs no restart to connect.
//! - Otherwise they edit `config.toml` themselves, and the node reads it at
//!   its next start.

use crate::api_client::{Api, ApiError};
use crate::cli::Parsed;
use crate::common::{self, Fail, Res};
use node_api::config::NetworkChoice;
use node_api::ports::{ControlError, Network};
use node_api::Config;
use node_net::hosts::{plan, HostPlan};
use node_net::{parse_bootstrap, BootstrapPeer, NetParams, P2pNetwork};
use node_ui::peers::{
    added_words, bootstrap_costs, bootstrap_words, kind_of, read_pasted, unreachable_why, why_sentence, words,
    BootstrapView, Change, PeerChange, PeerView, PeersDesk, PeersReply, PeersView, Reach,
};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The release's entries, or on a devnet the genesis's bootstrap nodes but
/// this one: the list `p2p.bootstrap` adds to. None with
/// `p2p.replace_bootstrap`.
pub fn built_in(params: &NetParams) -> Vec<BootstrapPeer> {
    let mut p = params.clone();
    p.config.config.p2p.bootstrap.clear();
    node_net::bootstrap_list(&p).unwrap_or_default()
}

/// How the node reaches peers as configured: onion addresses through Tor
/// at home, or a rack's (or devnet node's) onion service and its Tor
/// client; at home with Tor on every connection goes through Tor (TCP to
/// public addresses only); a devnet runs without QUIC.
pub fn reach(params: &NetParams) -> Reach {
    let plan = plan(params);
    Reach {
        onion: match plan {
            HostPlan::HomeTor => true,
            HostPlan::Rack | HostPlan::Devnet => params.config.config.p2p.onion_asked(),
            _ => false,
        },
        through_tor: plan == HostPlan::HomeTor,
        quic: !matches!(plan, HostPlan::HomeTor | HostPlan::Devnet),
    }
}

/// On a devnet a peer may be listed twice by two addresses (its genesis
/// loopback address and its onion address, `devnet init --home`), as the
/// node dials them; elsewhere a peer is listed once.
fn same(a: &BootstrapPeer, b: &BootstrapPeer, devnet: bool) -> bool {
    a.peer == b.peer && (!devnet || a.addr == b.addr)
}

fn is_devnet(params: &NetParams) -> bool {
    params.config.config.network == NetworkChoice::Devnet
}

fn view_of_peer(b: &BootstrapPeer, built_in: bool, params: &NetParams, connected: &BTreeSet<String>) -> PeerView {
    let address = b.addr.to_string();
    let kind = kind_of(&address).to_string();
    let peer_id = b.peer.to_base58();
    let why = unreachable_why(&address, reach(params));
    PeerView {
        operator: if b.operator.starts_with("peer:") { String::new() } else { b.operator.clone() },
        reachable: why.is_none(),
        why: why.unwrap_or_default().to_string(),
        connected: connected.contains(&peer_id),
        address,
        peer_id,
        kind,
        built_in,
    }
}

/// The list as the page and `validator peers list` show it: the built-in
/// entries, then `added` (without peers listed already, as the node dials
/// them). `connected` is `None` when the node is not running.
pub fn view_of(params: &NetParams, added: &[String], connected: Option<&BTreeSet<String>>) -> PeersView {
    let none = BTreeSet::new();
    let live = connected.unwrap_or(&none);
    let devnet = is_devnet(params);
    let mut listed = built_in(params);
    let mut peers: Vec<PeerView> = listed.iter().map(|b| view_of_peer(b, true, params, live)).collect();
    for e in added {
        match parse_bootstrap(e) {
            Ok(b) => {
                if !listed.iter().any(|x| same(x, &b, devnet)) {
                    peers.push(view_of_peer(&b, false, params, live));
                    listed.push(b);
                }
            }
            // A line the node would refuse at start: shown as it is, so it
            // can be removed.
            Err(_) => peers.push(PeerView {
                address: e.clone(),
                kind: kind_of(e).into(),
                reachable: false,
                why: words::WHY_UNREADABLE.into(),
                ..PeerView::default()
            }),
        }
    }
    let c = &params.config.config;
    // D156: the history is checked against the checkpoint, and who serves
    // it is never counted, so the view sets no count of operators (B76:
    // the page said a peer "counts toward the history check").
    PeersView {
        peers,
        connected: live.len() as u32,
        editable: plan(params) != HostPlan::RackBehindSentries,
        tor: reach(params).onion,
        running: connected.is_some(),
        devnet,
        bootstrap: BootstrapView {
            available: bootstrap_available(params),
            on: c.p2p.bootstrap_service,
            active: connected.is_some() && params.config.bootstrap_service,
            keyed: has_key(&params.data),
        },
    }
}

/// Whether this data directory holds a validator key (`keys/`): its votes
/// leave from this node.
pub fn has_key(data: &node_api::DataDir) -> bool {
    std::fs::read_dir(data.keys())
        .map(|d| d.flatten().any(|e| e.file_name().to_string_lossy().ends_with(".json")))
        .unwrap_or(false)
}

/// Whether this node can help new validators find the network
/// (`p2p.bootstrap_service`): at home, with Tor on.
pub fn bootstrap_available(params: &NetParams) -> bool {
    params.config.config.mode == node_api::config::Mode::Home && params.config.tor
}

/// Turns the home Bootstrap on or off in the configuration file: the words
/// and whether a restart applies it.
///
/// # Errors
///
/// As [`edit_config`]; refused where it cannot be on.
pub fn set_bootstrap(path: &Path, params: &NetParams, on: bool) -> Result<(String, bool), ControlError> {
    let available = bootstrap_available(params);
    edit_config(path, |c| {
        let r = bootstrap_words(available, c.p2p.bootstrap_service, on)?;
        c.p2p.bootstrap_service = on;
        Ok(r)
    })
}

/// Checks a new entry against the lists: the entry as it is written to
/// `p2p.bootstrap` (the canonical multiaddr, with its `name=`), and the
/// peer. Several addresses of one peer may be pasted (another validator's
/// onion address and a direct one): the one a node set up as `reach`
/// dials is kept ([`node_ui::peers::Pasted::best`]).
///
/// # Errors
///
/// One of node-ui's [`words`].
pub fn check_add(
    entry: &str,
    built_in: &[BootstrapPeer],
    added: &[String],
    own: Option<&str>,
    devnet: bool,
    reach: Reach,
) -> Result<(String, BootstrapPeer), &'static str> {
    let pasted = read_pasted(entry)?;
    let one = pasted.entry(pasted.best(reach));
    let b = parse_bootstrap(&one).map_err(|_| words::NOT_AN_ADDRESS)?;
    let id = b.peer.to_base58();
    if own == Some(id.as_str()) {
        return Err(words::OWN);
    }
    if built_in.iter().any(|x| same(x, &b, devnet)) {
        return Err(words::BUILT_IN);
    }
    if added.iter().filter_map(|e| parse_bootstrap(e).ok()).any(|x| same(&x, &b, devnet)) {
        return Err(words::ADDED);
    }
    let canonical =
        if b.operator.starts_with("peer:") { b.addr.to_string() } else { format!("{}={}", b.operator, b.addr) };
    Ok((canonical, b))
}

/// Removes from `added` every entry that is `what`: as written, its
/// multiaddr, its peer ID, or the name it was added with. Returns the
/// entries removed.
///
/// # Errors
///
/// [`ControlError::Refused`] for a built-in peer; [`ControlError::Invalid`]
/// when nothing matches.
pub fn remove_from(
    added: &mut Vec<String>,
    what: &str,
    built_in: &[BootstrapPeer],
) -> Result<Vec<String>, ControlError> {
    let what = what.trim();
    let bare = what.split_once('=').filter(|(op, _)| !op.starts_with('/')).map_or(what, |(_, a)| a.trim());
    let hit = |e: &String| {
        e.trim() == what
            || parse_bootstrap(e)
                .is_ok_and(|b| b.addr.to_string() == bare || b.peer.to_base58() == bare || b.operator == what)
    };
    let removed: Vec<String> = added.iter().filter(|e| hit(e)).cloned().collect();
    if removed.is_empty() {
        let built =
            built_in.iter().any(|b| b.addr.to_string() == bare || b.peer.to_base58() == bare || b.operator == what);
        return Err(if built {
            ControlError::Refused(words::BUILT_IN_STAYS.into())
        } else {
            ControlError::Invalid(words::NOT_LISTED.into())
        });
    }
    added.retain(|e| !hit(e));
    Ok(removed)
}

/// Reads `config.toml`, applies `f`, checks the result as the node does at
/// start, and writes it back through a temporary file (as private as it
/// was). Nothing is written when `f` or the check fails.
///
/// # Errors
///
/// `f`'s error; [`ControlError::Invalid`] when the result does not
/// validate; [`ControlError::Refused`] for I/O.
pub fn edit_config<T>(path: &Path, f: impl FnOnce(&mut Config) -> Result<T, ControlError>) -> Result<T, ControlError> {
    let old = std::fs::read_to_string(path).map_err(|e| ControlError::Refused(format!("{}: {e}", path.display())))?;
    let mut c = Config::parse(&old).map_err(|e| ControlError::Refused(format!("{}: {e}", path.display())))?;
    let out = f(&mut c)?;
    c.validate().map_err(|e| ControlError::Invalid(e.replace('\n', "; ")))?;
    // The file's leading comment (`validator init`'s, with the line that
    // 6529 never starts a DM with you) is kept; the rest is written from
    // the settings.
    let head: String = old.lines().take_while(|l| l.starts_with('#')).map(|l| format!("{l}\n")).collect();
    let head = if head.is_empty() {
        "# config.toml: written by the validator (Settings, validator peers) and read by the validator and its commands.\n".to_string()
    } else {
        head
    };
    let text = format!("{head}{}", c.to_toml());
    let private = !common::readable_by_others(path);
    common::write_file(path, text.as_bytes(), private)
        .map_err(|e| ControlError::Refused(format!("{}: {e}", path.display())))?;
    Ok(out)
}

/// Adds `entry` to `p2p.bootstrap` in the configuration file: the line
/// written and the peer.
///
/// # Errors
///
/// As [`edit_config`]; an address refused in node-ui's [`words`].
pub fn add_entry(
    path: &Path,
    params: &NetParams,
    entry: &str,
    own: Option<&str>,
) -> Result<(String, BootstrapPeer), ControlError> {
    if plan(params) == HostPlan::RackBehindSentries {
        return Err(ControlError::Refused(words::BEHIND_SENTRIES.into()));
    }
    let built = built_in(params);
    edit_config(path, |c| {
        let (written, b) = check_add(entry, &built, &c.p2p.bootstrap, own, is_devnet(params), reach(params))
            .map_err(|w| ControlError::Invalid(w.into()))?;
        c.p2p.bootstrap.push(written.clone());
        Ok((written, b))
    })
}

/// One change to the configuration file, without a running node: what
/// happened, in words.
///
/// # Errors
///
/// As [`edit_config`]; an add or remove refused in node-ui's [`words`].
pub fn change_file(
    path: &Path,
    params: &NetParams,
    change: &PeerChange,
    own: Option<&str>,
) -> Result<String, ControlError> {
    let built = built_in(params);
    match change.one() {
        Some(Change::Add(entry)) => {
            let (written, b) = add_entry(path, params, entry, own)?;
            let note = unreachable_why(&b.addr.to_string(), reach(params)).map(why_sentence);
            Ok(format!("Added {written}.{}", note.map(|n| format!(" {n}")).unwrap_or_default()))
        }
        Some(Change::Remove(what)) => {
            let removed = edit_config(path, |c| remove_from(&mut c.p2p.bootstrap, what, &built))?;
            Ok(format!("Removed {}.", removed.join(", ")))
        }
        Some(Change::Bootstrap(on)) => set_bootstrap(path, params, on).map(|(m, _)| m),
        None => Err(ControlError::Invalid(words::ONE_CHANGE.into())),
    }
}

/// The running node's keeper of the list (Settings › Peers): it changes
/// `config.toml`, dials an added peer at once, and hands the history
/// check the list as saved, so it can ask an added validator with no
/// restart.
pub struct NodePeers {
    config_path: PathBuf,
    params: NetParams,
    net: Arc<P2pNetwork>,
    history: Option<Arc<node_net::HistoryClient>>,
    edit: Mutex<()>,
}

impl NodePeers {
    /// The keeper of the node that reads `config_path` and runs `net`.
    pub fn new(config_path: PathBuf, params: NetParams, net: Arc<P2pNetwork>) -> Self {
        NodePeers { config_path, params, net, history: None, edit: Mutex::new(()) }
    }

    /// The history check whose list of validators to ask follows this one.
    pub fn with_history(mut self, history: Arc<node_net::HistoryClient>) -> Self {
        self.history = Some(history);
        self
    }

    /// Hands the history check the list as saved now.
    /// Returns whether it took them (the list read, a history check there).
    fn refresh_history(&self) -> bool {
        let Some(h) = &self.history else { return false };
        let mut params = self.params.clone();
        params.config.config.p2p.bootstrap = self.added();
        match node_net::hosts::known_peers(&params) {
            Ok(list) => {
                h.set_bootstrap(&list);
                true
            }
            Err(e) => {
                tracing::warn!("peers: the history check keeps its peers until the next start ({e})");
                false
            }
        }
    }

    fn added(&self) -> Vec<String> {
        Config::load(&self.config_path)
            .map_or_else(|_| self.params.config.config.p2p.bootstrap.clone(), |c| c.p2p.bootstrap)
    }

    fn connected(&self) -> Option<BTreeSet<String>> {
        self.net.local_peer()?;
        Some(self.net.peers().into_iter().map(|p| p.0).collect())
    }
}

impl PeersDesk for NodePeers {
    fn view(&self) -> PeersView {
        let mut v = view_of(&self.params, &self.added(), self.connected().as_ref());
        // The setting as saved now; `active` is what the node started with,
        // while its onion service runs: connected without Tor on this
        // network (B119), the host has none.
        if let Ok(c) = Config::load(&self.config_path) {
            v.bootstrap.on = c.p2p.bootstrap_service;
        }
        if v.bootstrap.active {
            v.bootstrap.active = self.net.listen_addrs().iter().any(p2p::onion::is_onion);
        }
        v
    }

    fn change(&self, change: &PeerChange) -> Result<PeersReply, ControlError> {
        let _one = self.edit.lock().unwrap_or_else(|e| e.into_inner());
        let own = self.net.local_peer().map(|p| p.0);
        match change.one() {
            Some(Change::Bootstrap(on)) => {
                let (message, restart) = set_bootstrap(&self.config_path, &self.params, on)?;
                tracing::info!(on, "peers: the home Bootstrap setting changed in config.toml");
                Ok(PeersReply { view: self.view(), message, restart })
            }
            Some(Change::Add(entry)) => {
                // The line written: of several addresses pasted, the one
                // this node reaches.
                let (_, b) = add_entry(&self.config_path, &self.params, entry, own.as_deref())?;
                let why = unreachable_why(&b.addr.to_string(), reach(&self.params));
                let dialed = why.is_none()
                    && match self.net.dial(b.addr.clone()) {
                        Ok(()) => true,
                        Err(e) => {
                            tracing::info!("peers: an added peer is dialed at the next start ({e})");
                            false
                        }
                    };
                tracing::info!(peer = %b.peer, "peers: added a bootstrap peer to config.toml");
                let view = self.view();
                // The history check takes the list now
                // (HistoryClient::set_bootstrap). A new peer is never a
                // count toward it (D156), so its words never say so.
                self.refresh_history();
                let (message, restart) = added_words(why, dialed);
                Ok(PeersReply { view, message, restart })
            }
            Some(Change::Remove(_)) => {
                let parsed = |entries: Vec<String>| -> Vec<BootstrapPeer> {
                    entries.iter().filter_map(|e| parse_bootstrap(e).ok()).collect()
                };
                let before = parsed(self.added());
                change_file(&self.config_path, &self.params, change, own.as_deref())?;
                tracing::info!("peers: removed a bootstrap peer from config.toml");
                // Not dialed again from now on, the address or the whole
                // peer; a connection open now stays until it closes. A
                // built-in peer is dialed whatever the list adds or removes.
                let after = parsed(self.added());
                let built: BTreeSet<p2p::PeerId> = built_in(&self.params).iter().map(|b| b.peer).collect();
                for b in before.iter().filter(|b| !after.iter().any(|a| a.addr == b.addr)) {
                    if built.contains(&b.peer) {
                        continue;
                    }
                    if after.iter().any(|a| a.peer == b.peer) {
                        self.net.forget_addr(&b.addr);
                        // Still listed by its other addresses, which the
                        // plan keeps (a peer listed twice is known by its
                        // first address only).
                        for a in after.iter().filter(|a| a.peer == b.peer) {
                            let _ = self.net.dial(a.addr.clone());
                        }
                    } else {
                        self.net.forget(b.peer);
                    }
                }
                self.refresh_history();
                Ok(PeersReply {
                    view: self.view(),
                    message: "Removed. The validator won't dial it again.".into(),
                    restart: false,
                })
            }
            None => Err(ControlError::Invalid(words::ONE_CHANGE.into())),
        }
    }
}

// ---------------------------------------------------------------- the CLI

fn net_params(l: &common::Loaded) -> NetParams {
    NetParams {
        network: l.network.clone(),
        config: l.config.clone(),
        data: l.data.clone(),
        clock: Arc::new(node_api::SystemClock::new()),
        tor: None,
    }
}

/// This node's peer ID when it keeps one on disk (never made here).
fn own_id(l: &common::Loaded) -> Option<String> {
    let path = l.data.p2p_identity();
    if !path.exists() {
        return None;
    }
    node_net::hosts::load_or_create_identity(&path).ok().map(|k| k.public().to_peer_id().to_base58())
}

/// The running node's API, if one answers.
fn running(data: &node_api::DataDir) -> Option<Api> {
    let api = Api::from_data_dir(data).ok()?.with_timeout(Duration::from_secs(10));
    match api.request("GET", "/api/v1/session", None) {
        Ok(_) => Some(api),
        Err(_) => None,
    }
}

/// A refused address: a usage error (exit 2) when it is not one the node
/// can use, a failure (exit 1) when the list already has it, or lacks it.
fn refusal(m: String) -> Fail {
    if [words::ADDED, words::BUILT_IN, words::OWN, words::NOT_LISTED].contains(&m.as_str()) {
        Fail::failed(m)
    } else {
        Fail::usage(m)
    }
}

fn api_fail(e: ApiError) -> Fail {
    match e {
        ApiError::Status(400, m) => refusal(m),
        ApiError::Status(404, _) => Fail::failed(
            "the running validator does not keep a peer list over its API (an older build): stop it, run this \
             again, then start it",
        ),
        ApiError::Status(_, m) => Fail::failed(m),
        other => Fail::failed(other.to_string()),
    }
}

fn control_fail(e: ControlError) -> Fail {
    match e {
        ControlError::Invalid(m) => refusal(m),
        ControlError::Refused(m) => Fail::failed(m),
        ControlError::NotYet(w) => Fail::not_yet(w),
    }
}

/// `validator peers list`.
pub fn run_list(p: &Parsed) -> Res<()> {
    let data = common::found_data_dir(p);
    common::readable(&data, "peers list", &[])?;
    let (view, live) = match running(&data) {
        Some(api) => {
            let v = api.get_json::<PeersView>("/api/v1/peers").map_err(api_fail)?;
            // The counts `validator status` gives, so the two agree
            // (language round 3: status said 19, this said 6).
            let st = api.get_json::<serde_json::Value>("/api/v1/status").ok();
            let n = |k: &str| st.as_ref().and_then(|s| s.pointer(k)).and_then(serde_json::Value::as_u64);
            let live = n("/net/peers").map(|p| (p, n("/net/mesh_peers").unwrap_or(0)));
            (v, live)
        }
        None => {
            let l = common::load(&data, None)?;
            (view_of(&net_params(&l), &l.config.config.p2p.bootstrap, None), None)
        }
    };
    if p.has("--json") {
        common::print_json(&view);
        return Ok(());
    }
    print!("{}", list_text(&view, live));
    Ok(())
}

/// `validator peers list` in words; `live` is the running validator's
/// count of connected validators and of those that pass it signatures
/// directly, as `validator status` says them.
pub fn list_text(v: &PeersView, live: Option<(u64, u64)>) -> String {
    let mut s = String::new();
    let line = |s: &mut String, p: &PeerView| {
        // The release's built-in peers name no one (D156): said as built in
        // (language round 2: "added without a name" for peers nobody added).
        let who = if !p.operator.is_empty() {
            p.operator.clone()
        } else if p.built_in {
            "built in".to_string()
        } else {
            "added without a name".to_string()
        };
        let state = if !v.running {
            ""
        } else if p.connected {
            " · connected"
        } else {
            " · not connected"
        };
        let reach = match (p.reachable, p.why.as_str(), p.kind.as_str()) {
            (true, _, _) => "",
            // The same peer by another of its lines (round 5's Pi subject:
            // "connected · a local address, which Tor can't reach" of a
            // built-in peer this node reached by its onion address).
            (false, _, _) if v.running && p.connected => " through another of its addresses",
            (false, words::WHY_NEEDS_TOR, _) => " · needs Tor, which is off here",
            (false, words::WHY_NOT_OVER_TOR, _) => " · QUIC, which Tor doesn't carry",
            (false, words::WHY_TCP_ONLY, _) => " · QUIC, and a devnet runs on TCP",
            (false, words::WHY_LOCAL, _) => " · a local address, which Tor can't reach",
            (false, "", "onion") if !p.peer_id.is_empty() => " · needs Tor",
            (false, "", "quic") if !p.peer_id.is_empty() => " · not over Tor",
            (false, _, _) => " · the node refuses this line at start: remove it",
        };
        s.push_str(&format!("  {who} · {}{state}{reach}\n    {}\n", p.kind, p.address));
    };
    s.push_str(if v.devnet { "Built in (this devnet's genesis):\n" } else { "Built in (this release):\n" });
    let built: Vec<&PeerView> = v.peers.iter().filter(|p| p.built_in).collect();
    if built.is_empty() {
        s.push_str(if v.devnet { "  none\n" } else { "  none (p2p.replace_bootstrap is set)\n" });
    }
    for p in built {
        line(&mut s, p);
    }
    s.push_str("Added by you:\n");
    let added: Vec<&PeerView> = v.peers.iter().filter(|p| !p.built_in).collect();
    if added.is_empty() {
        s.push_str("  none yet (validator peers add ADDRESS adds one)\n");
    }
    for p in added {
        line(&mut s, p);
    }
    let mut notes: Vec<String> = Vec::new();
    if v.running {
        let (all, direct) = live.unwrap_or((u64::from(v.connected), 0));
        notes.push(match live {
            Some(_) => connected_words(all, direct),
            None if all == 0 => "No validator is connected now.".into(),
            None => format!("Connected to {} now.", validators(all)),
        });
    } else {
        notes.push("The validator isn't running, so this list doesn't show which are connected.".into());
    }
    if !v.editable {
        notes.push(words::BEHIND_SENTRIES.into());
    }
    if !v.tor && v.peers.iter().any(|p| p.kind == "onion") && !v.peers.iter().any(|p| p.reachable) {
        notes.push(
            "Every address here is an onion address, and this validator has Tor off. Add one it can reach, with \
             validator peers add."
                .into(),
        );
    }
    if v.peers.iter().any(|p| p.why == words::WHY_LOCAL) {
        notes.push(
            "Through Tor this validator reaches public addresses only, not a validator on this computer or your \
             network. Add that one by its onion address, or run this validator with Tor off."
                .into(),
        );
    }
    for n in notes {
        s.push('\n');
        s.push_str(&crate::cli::wrap(&n, 0, 79));
    }
    s
}

/// `n validators`, `1 validator`.
fn validators(n: u64) -> String {
    format!("{} validator{}", common::thousands(n), if n == 1 { "" } else { "s" })
}

/// How many validators are connected, and how signatures reach this one,
/// in words (language round 4: "6 of them pass signatures to this
/// validator directly" was mesh jargon). `direct` is the votes mesh.
pub(crate) fn connected_words(all: u64, direct: u64) -> String {
    // How signatures travel among them is the network's business, not
    // the holder's (language round 5).
    let _ = direct;
    match all {
        0 => "No validator is connected now.".into(),
        a => format!("Connected to {}.", validators(a)),
    }
}

/// The longest name a peer takes (node-net's `OPERATOR_NAME_MAX`).
const NAME_MAX: usize = 64;

/// A name as the holder typed it, made one the list can keep: spaces
/// joined, no `=` (it ends a name in `NAME=ADDRESS`), no leading `/` or
/// `peer:` (they start an address). The holder isn't told a rule for that
/// (language round 4: "with no = sign, and don't start with /" read as a
/// computer error); only the length is theirs to keep.
fn clean_name(raw: &str) -> String {
    let name = raw.replace('=', " ");
    let mut name = name.split_whitespace().collect::<Vec<_>>().join(" ");
    loop {
        let trimmed = name.trim_start_matches('/').trim_start();
        let trimmed = trimmed.strip_prefix("peer:").unwrap_or(trimmed).trim_start();
        if trimmed.len() == name.len() {
            break;
        }
        name = trimmed.to_string();
    }
    name
}

fn entry_of(p: &Parsed) -> Res<String> {
    // Several addresses of one peer, pasted without quotes, are one entry.
    let addr = p.positional.iter().map(|s| s.trim()).collect::<Vec<_>>().join(" ");
    match p.get("--name") {
        Some(_) if addr.contains('=') && !addr.starts_with('/') => {
            Err(Fail::usage("the address already starts with a name (NAME=ADDRESS), so leave out --name"))
        }
        // The name as written, "a friend's validator" too: checked here, so
        // an '=' in it is never read as the end of the name.
        Some(raw) => match node_net::operator_name(&clean_name(raw)) {
            Some(name) => Ok(format!("{name}={addr}")),
            None if clean_name(raw).is_empty() => Err(Fail::usage("the name is empty: give a few words")),
            None => Err(Fail::usage(format!("the name is too long: up to {NAME_MAX} characters"))),
        },
        None => Ok(addr),
    }
}

/// `validator peers add ADDRESS [--name NAME]`.
pub fn run_add(p: &Parsed) -> Res<()> {
    let change = PeerChange { add: Some(entry_of(p)?), remove: None, bootstrap: None };
    apply(p, &change).map(drop)
}

/// `validator peers remove ADDRESS|PEER_ID`.
pub fn run_remove(p: &Parsed) -> Res<()> {
    let what = p.positional.first().cloned().unwrap_or_default();
    apply(p, &PeerChange { add: None, remove: Some(what), bootstrap: None }).map(drop)
}

/// `validator bootstrap [on|off]`.
pub fn run_bootstrap(p: &Parsed) -> Res<()> {
    let on = match p.positional.first().map(String::as_str) {
        None => return show_bootstrap(p),
        Some("on") => true,
        Some("off") => false,
        Some(other) => return Err(Fail::usage(format!("on or off, not {other:?}"))),
    };
    let message = apply(p, &PeerChange { add: None, remove: None, bootstrap: Some(on) })?;
    // What it costs, once, as the page says it beside the switch.
    if on && message != words::BOOTSTRAP_SAME && !p.has("--json") {
        let keyed = has_key(&common::found_data_dir(p));
        println!("{}\n{}", words::BOOTSTRAP_WHAT, bootstrap_costs(keyed));
    }
    Ok(())
}

/// The home Bootstrap setting in words, and the address others add while
/// the validator runs as one.
fn show_bootstrap(p: &Parsed) -> Res<()> {
    let data = common::found_data_dir(p);
    common::readable(&data, "bootstrap", &[])?;
    let (view, address) = match running(&data) {
        Some(api) => {
            let v = api.get_json::<PeersView>("/api/v1/peers").map_err(api_fail)?;
            let st = api.get_json::<serde_json::Value>("/api/v1/status").ok();
            (v, st.as_ref().and_then(onion_address))
        }
        None => {
            let l = common::load(&data, None)?;
            (view_of(&net_params(&l), &l.config.config.p2p.bootstrap, None), None)
        }
    };
    if p.has("--json") {
        common::print_json(&serde_json::json!({ "bootstrap": view.bootstrap, "address": address }));
        return Ok(());
    }
    print!("{}", bootstrap_text(&view.bootstrap, view.running, address.as_deref()));
    Ok(())
}

/// This node's announced onion address with its peer ID, from a status.
pub fn onion_address(st: &serde_json::Value) -> Option<String> {
    let id = st.pointer("/net/peer_id")?.as_str()?;
    let onion = st
        .pointer("/net/announced")?
        .as_array()?
        .iter()
        .filter_map(|a| a.as_str())
        .find(|a| a.starts_with("/onion3/"))?;
    Some(if onion.contains("/p2p/") { onion.to_string() } else { format!("{onion}/p2p/{id}") })
}

/// `validator bootstrap` in words.
pub fn bootstrap_text(b: &BootstrapView, running: bool, address: Option<&str>) -> String {
    let mut s = format!("{}: ", words::BOOTSTRAP_TITLE);
    s.push_str(match (b.on, b.active) {
        (true, true) => "on.\n",
        (true, false) if running => "on from the next start (restart the validator to start it).\n",
        (true, false) => "on.\n",
        (false, true) => "off from the next start (it still serves until then).\n",
        (false, false) => "off.\n",
    });
    if !b.available {
        s.push_str(words::BOOTSTRAP_HOME_TOR);
        s.push('\n');
        return s;
    }
    if let Some(a) = address.filter(|_| b.active) {
        s.push_str(&format!("Others add this validator with:\n  validator peers add {a}\n"));
    }
    // What it costs stays in view while it is on, as on the page.
    if b.on {
        s.push_str(&format!("{}\n", bootstrap_costs(b.keyed)));
    } else {
        // The advice first (language round 4: the cost read as being
        // watched before anything said it is a choice few make).
        s.push_str(&format!(
            "Most holders leave this off.\n{}\n{}\nTo turn it on, run validator bootstrap on.\n",
            words::BOOTSTRAP_WHAT,
            bootstrap_costs(b.keyed)
        ));
    }
    s
}

/// Makes `change` through the running validator, or in config.toml when it
/// is stopped, and prints what happened: the change's words.
fn apply(p: &Parsed, change: &PeerChange) -> Res<String> {
    let data = common::found_data_dir(p);
    let what = match change.one() {
        Some(Change::Add(_)) => "peers add",
        Some(Change::Bootstrap(_)) => "bootstrap",
        _ => "peers remove",
    };
    common::readable(&data, what, &[])?;
    if let Some(api) = running(&data) {
        let body = serde_json::to_vec(change).map_err(|e| Fail::failed(e.to_string()))?;
        let (status, answer) = api.request("POST", "/api/v1/peers", Some(&body)).map_err(api_fail)?;
        if !(200..300).contains(&status) {
            return Err(api_fail(ApiError::Status(status, crate::api_client::error_text(&answer))));
        }
        let reply: PeersReply = serde_json::from_slice(&answer).map_err(|e| Fail::failed(e.to_string()))?;
        if p.has("--json") {
            common::print_json(&reply);
        } else {
            println!("{}", reply.message);
        }
        return Ok(reply.message);
    }
    let l = common::load(&data, None)?;
    let params = net_params(&l);
    let message = change_file(&l.config_path, &params, change, own_id(&l).as_deref()).map_err(control_fail)?;
    if p.has("--json") {
        let saved = Config::load(&l.config_path).ok();
        let mut view = view_of(&params, &saved.as_ref().map(|c| c.p2p.bootstrap.clone()).unwrap_or_default(), None);
        if let Some(c) = &saved {
            view.bootstrap.on = c.p2p.bootstrap_service;
        }
        let reply = PeersReply { view, message, restart: true };
        common::print_json(&reply);
        return Ok(reply.message);
    }
    println!("{message} The validator isn't running; it reads config.toml when it starts.");
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::config::{HistoryChoice, CONFIG_FORMAT};
    use node_api::{DataDir, Mode};

    /// The first built-in machine's peer ID.
    const A: &str = "12D3KooWJGxj3YhpdhVtYh7RjZ5iEvxVWk4wB5qv5zrZ5inNdWeT";
    const B: &str = "12D3KooWJMNhzmU4VkutdDjG3xDbQyGE5x6r13ven1yCJmUA4hNH";

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("validator-peers-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn flat(s: &str) -> String {
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    fn peer_id() -> String {
        p2p::Keypair::generate_ed25519().public().to_peer_id().to_base58()
    }

    /// The release's machines: one built-in line each, whatever number of
    /// addresses it has.
    fn machines() -> usize {
        node_net::RELEASE_BOOTSTRAP.iter().map(|e| parse_bootstrap(e).unwrap().peer).collect::<BTreeSet<_>>().len()
    }

    fn write(dir: &Path, mut c: Config) -> common::Loaded {
        c.format = CONFIG_FORMAT;
        std::fs::write(dir.join("config.toml"), c.to_toml()).unwrap();
        common::load(&DataDir::new(dir), None).unwrap()
    }

    /// D156: no release labels a machine, so each built-in onion machine
    /// counts as its own (rc.4 named its two "6529", one operator, and a
    /// node with the release's list alone could not take the history).
    #[test]
    fn a_home_node_lists_the_onion_machines_built_in_with_no_labels() {
        let dir = tmp("home");
        let l = write(&dir, Config::defaults(Mode::Home));
        let v = view_of(&net_params(&l), &[], None);
        assert_eq!(v.peers.len(), machines());
        assert_eq!(machines(), 7);
        assert!(v.peers.iter().all(|p| p.built_in && p.operator.is_empty() && p.kind == "onion" && p.reachable));
        assert!(v.tor && v.editable && !v.running);
        let text = list_text(&v, None);
        assert!(!flat(&text).contains("operators, and this list has"), "{text}");
        assert!(!text.contains("needs Tor"));

        // Tor off at home (rc.5's known issue 1): every machine by its IP
        // address, in reach. (Up to rc.12 the first had an onion address
        // only, out of reach, and the list said so.)
        let mut c = Config::defaults(Mode::Home);
        c.tor.enabled = Some(false);
        let l = write(&dir, c.clone());
        let v = view_of(&net_params(&l), &[], None);
        assert!(!v.tor && v.peers.len() == machines());
        assert!(v.peers.iter().all(|p| p.kind == "tcp" && p.reachable && p.address.starts_with("/ip4/")));
        let text = flat(&list_text(&v, None));
        assert!(!text.contains("needs Tor"), "{text}");
        assert!(!text.contains("Tor off. Add one it can reach"), "{text}");
        // Only onion addresses and Tor off: the list says what to do.
        c.p2p.replace_bootstrap = true;
        c.p2p.bootstrap = vec![node_net::RELEASE_BOOTSTRAP[0].to_string()];
        let v = view_of(&net_params(&write(&dir, c)), &[node_net::RELEASE_BOOTSTRAP[0].to_string()], None);
        assert!(v.peers.iter().all(|p| !p.reachable));
        assert!(flat(&list_text(&v, None)).contains("Tor off. Add one it can reach"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_entry_is_checked_as_the_node_reads_it_before_it_is_kept() {
        let dir = tmp("check");
        let l = write(&dir, Config::defaults(Mode::Home));
        let built = built_in(&net_params(&l));
        let p = peer_id();
        let tcp = format!("/ip4/198.51.100.7/tcp/6530/p2p/{p}");
        let home = reach(&net_params(&l));
        let check = |e: &str, added: &[String], own: Option<&str>| check_add(e, &built, added, own, false, home);
        let (w, b) = check(&format!(" friend={tcp} "), &[], None).unwrap();
        assert_eq!(w, format!("friend={tcp}"));
        assert_eq!(b.operator, "friend");
        assert_eq!(check(&tcp, &[], None).unwrap().0, tcp, "a bare entry stays bare");
        assert_eq!(check(&tcp, std::slice::from_ref(&tcp), None).unwrap_err(), words::ADDED);
        assert_eq!(check(&tcp, &[format!("x={tcp}")], None).unwrap_err(), words::ADDED);
        assert_eq!(check(&tcp, &[], Some(p.as_str())).unwrap_err(), words::OWN);
        let sentry = node_net::RELEASE_BOOTSTRAP[0];
        assert_eq!(check(sentry, &[], None).unwrap_err(), words::BUILT_IN);
        // The node dials a peer once, by its first address.
        let other = format!("/ip4/198.51.100.8/tcp/1/p2p/{A}");
        assert_eq!(check(&other, &[], None).unwrap_err(), words::BUILT_IN);
        assert_eq!(check("", &[], None).unwrap_err(), words::EMPTY);
        assert_eq!(check("/ip4/198.51.100.7/tcp/6530", &[], None).unwrap_err(), words::NO_PEER_ID);
        assert_eq!(check(&format!("/p2p/{p}"), &[], None).unwrap_err(), words::NO_TRANSPORT);
        // The light check passes these; the node's own parse does not.
        assert_eq!(check(&format!("/ip4/198.51.100.700/tcp/1/p2p/{p}"), &[], None).unwrap_err(), words::NOT_AN_ADDRESS);
        assert_eq!(
            check("/ip4/198.51.100.7/tcp/1/p2p/12D3KooWnotapeer", &[], None).unwrap_err(),
            words::NOT_AN_ADDRESS
        );
        let bad_onion = format!("/onion3/{}:6529/p2p/{p}", "1".repeat(56));
        assert_eq!(check(&bad_onion, &[], None).unwrap_err(), words::NOT_AN_ADDRESS);
        // A devnet node may list a genesis peer again by another address.
        let devnet = check_add(&other, &built, &[], None, true, Reach::default());
        assert!(devnet.is_ok(), "{devnet:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn add_and_remove_write_config_toml_and_the_node_reads_it() {
        let dir = tmp("file");
        let l = write(&dir, Config::defaults(Mode::Home));
        let params = net_params(&l);
        let p = peer_id();
        let tcp = format!("/ip4/198.51.100.7/tcp/6530/p2p/{p}");
        let add = PeerChange { add: Some(format!("friend={tcp}")), remove: None, bootstrap: None };
        let m = change_file(&l.config_path, &params, &add, None).unwrap();
        assert_eq!(m, format!("Added friend={tcp}."));
        let c = Config::load(&l.config_path).unwrap();
        assert_eq!(c.p2p.bootstrap, vec![format!("friend={tcp}")]);
        // What the node builds at start from the file.
        let reread = common::load(&DataDir::new(&dir), None).unwrap();
        let list = node_net::bootstrap_list(&net_params(&reread)).unwrap();
        assert_eq!(list.len(), machines() + 1);
        assert_eq!(list.last().unwrap().operator, "friend");
        let v = view_of(&params, &c.p2p.bootstrap, Some(&BTreeSet::from([p.clone(), A.to_string()])));
        assert_eq!(v.connected, 2);
        assert!(v.peers[0].connected && !v.peers[1].connected, "the first sentry is connected");
        let friend = &v.peers[machines()];
        assert!(friend.connected && !friend.built_in && friend.operator == "friend");
        assert!(!flat(&list_text(&v, None)).contains("operators, and this list has"));

        // Refused: the same peer, garbage, a built-in entry; nothing written.
        let before = std::fs::read(&l.config_path).unwrap();
        assert!(
            matches!(change_file(&l.config_path, &params, &add, None), Err(ControlError::Invalid(m)) if m == words::ADDED)
        );
        let junk = PeerChange { add: Some("not an address".into()), remove: None, bootstrap: None };
        assert!(matches!(change_file(&l.config_path, &params, &junk, None), Err(ControlError::Invalid(_))));
        let built = PeerChange { add: None, remove: Some(A.into()), bootstrap: None };
        assert!(
            matches!(change_file(&l.config_path, &params, &built, None), Err(ControlError::Refused(m)) if m == words::BUILT_IN_STAYS)
        );
        let nothing = PeerChange { add: None, remove: Some(B.replace('J', "K")), bootstrap: None };
        assert!(
            matches!(change_file(&l.config_path, &params, &nothing, None), Err(ControlError::Invalid(m)) if m == words::NOT_LISTED)
        );
        assert_eq!(std::fs::read(&l.config_path).unwrap(), before, "nothing written");

        // Removed by peer ID, by address, or as written.
        for what in [p.clone(), tcp.clone(), format!("friend={tcp}"), "friend".to_string()] {
            if Config::load(&l.config_path).unwrap().p2p.bootstrap.is_empty() {
                change_file(&l.config_path, &params, &add, None).unwrap();
            }
            let m = change_file(
                &l.config_path,
                &params,
                &PeerChange { add: None, remove: Some(what), bootstrap: None },
                None,
            )
            .unwrap();
            assert_eq!(m, format!("Removed friend={tcp}."));
            assert!(Config::load(&l.config_path).unwrap().p2p.bootstrap.is_empty());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `validator init`'s header (with the anti-scam line) stays,
    /// and a file as private as config.toml can be stays so.
    #[test]
    fn the_file_keeps_its_header() {
        let dir = tmp("head");
        let l = write(&dir, Config::defaults(Mode::Home));
        let body = std::fs::read_to_string(&l.config_path).unwrap();
        std::fs::write(
            &l.config_path,
            format!("# a header\n# 6529 never starts a DM with you or asks for a seed phrase.\n{body}"),
        )
        .unwrap();
        let add = PeerChange {
            add: Some(format!("/ip4/198.51.100.7/tcp/1/p2p/{}", peer_id())),
            remove: None,
            bootstrap: None,
        };
        change_file(&l.config_path, &net_params(&l), &add, None).unwrap();
        let text = std::fs::read_to_string(&l.config_path).unwrap();
        assert!(
            text.starts_with("# a header\n# 6529 never starts a DM with you or asks for a seed phrase.\n"),
            "{text}"
        );
        assert_eq!(Config::parse(&text).unwrap().p2p.bootstrap.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_rack_reaches_no_onion_and_behind_sentries_adds_nothing() {
        let dir = tmp("rack");
        let l = write(&dir, Config::defaults(Mode::Rack));
        let params = net_params(&l);
        let v = view_of(&params, &[], None);
        // A rack without an onion service: the built-in machines by their
        // IP addresses, all in reach.
        assert!(!v.tor && v.peers.iter().all(|p| p.reachable && p.kind != "onion"), "{:?}", v.peers);
        assert_eq!(v.peers.iter().filter(|p| p.reachable).count(), 7);
        let p = peer_id();
        let m = change_file(
            &l.config_path,
            &params,
            &PeerChange {
                add: Some(format!("/onion3/{}:6529/p2p/{p}", "a".repeat(56))),
                remove: None,
                bootstrap: None,
            },
            None,
        )
        .unwrap();
        assert!(m.ends_with("can't reach an onion address until Tor is on."), "{m}");
        let quic = format!("/ip4/198.51.100.7/udp/6530/quic-v1/p2p/{}", peer_id());
        assert!(change_file(
            &l.config_path,
            &params,
            &PeerChange { add: Some(quic), remove: None, bootstrap: None },
            None
        )
        .unwrap()
        .ends_with('.'));

        let mut c = Config::defaults(Mode::Rack);
        c.p2p.sentries = vec![format!("/ip4/10.0.0.2/tcp/4001/p2p/{}", peer_id())];
        let l = write(&dir, c);
        let params = net_params(&l);
        assert!(!view_of(&params, &[], None).editable);
        let add = PeerChange {
            add: Some(format!("/ip4/198.51.100.7/tcp/1/p2p/{}", peer_id())),
            remove: None,
            bootstrap: None,
        };
        assert!(
            matches!(change_file(&l.config_path, &params, &add, None), Err(ControlError::Refused(m)) if m == words::BEHIND_SENTRIES)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `validator bootstrap on|off` and the Settings switch: written to
    /// config.toml, read by the node at start, refused where it cannot be on.
    #[test]
    fn the_home_bootstrap_is_turned_on_and_off_in_config_toml() {
        let dir = tmp("boot");
        let l = write(&dir, Config::defaults(Mode::Home));
        let params = net_params(&l);
        let b = view_of(&params, &[], None).bootstrap;
        assert!(b.available && !b.on && !b.active && !b.keyed, "{b:?}");
        let text = flat(&bootstrap_text(&b, false, None));
        assert!(text.contains(words::BOOTSTRAP_PRIVACY) && text.contains(words::BOOTSTRAP_UPTIME), "{text}");
        assert!(text.contains("validator bootstrap on"), "{text}");
        assert!(!text.contains(words::BOOTSTRAP_LINK), "no key here, so no vote of its own: {text}");
        // With a key, what it gives up and how to keep that private.
        std::fs::create_dir_all(l.data.keys()).unwrap();
        std::fs::write(l.data.keys().join(format!("{}.json", "ab".repeat(32))), "{}").unwrap();
        let b = view_of(&params, &[], None).bootstrap;
        assert!(b.keyed);
        let text = flat(&bootstrap_text(&b, false, None));
        assert!(text.contains(words::BOOTSTRAP_LINK) && text.contains(words::BOOTSTRAP_APART), "{text}");
        // A spare computer without a key, never "(a Watcher)": no new role
        // name where the holder decides (language round 5, peers.rs).
        assert!(!text.contains("(a Watcher)"), "{text}");

        let on = PeerChange { add: None, remove: None, bootstrap: Some(true) };
        assert_eq!(change_file(&l.config_path, &params, &on, None).unwrap(), words::BOOTSTRAP_ON);
        // What the node builds at start from the file.
        let l = common::load(&DataDir::new(&dir), None).unwrap();
        assert!(l.config.config.p2p.bootstrap_service && l.config.bootstrap_service);
        assert_eq!(l.config.identity, node_api::config::IdentityChoice::Stable);
        let params = net_params(&l);
        assert_eq!(set_bootstrap(&l.config_path, &params, true).unwrap(), (words::BOOTSTRAP_SAME.to_string(), false));
        assert_eq!(set_bootstrap(&l.config_path, &params, false).unwrap(), (words::BOOTSTRAP_OFF.to_string(), true));
        let l = common::load(&DataDir::new(&dir), None).unwrap();
        assert!(!l.config.bootstrap_service);
        assert_eq!(l.config.identity, node_api::config::IdentityChoice::Fresh, "a fresh identity again when off");

        // While it runs as one: the address others add.
        let onion = format!("/onion3/{}:6529", "a".repeat(56));
        let st = serde_json::json!({ "net": { "peer_id": A, "announced": [onion] } });
        let address = onion_address(&st).unwrap();
        assert_eq!(address, format!("{onion}/p2p/{A}"));
        let active = BootstrapView { available: true, on: true, active: true, keyed: true };
        let text = bootstrap_text(&active, true, Some(&address));
        assert!(text.contains(&format!("validator peers add {address}")), "{text}");
        assert!(flat(&text).contains(words::BOOTSTRAP_LINK), "what it costs stays in view while on: {text}");
        let pending = BootstrapView { available: true, on: true, active: false, keyed: true };
        assert!(bootstrap_text(&pending, true, Some(&address)).contains("restart the validator"), "not active yet");

        // Not with Tor off, and not in a rack: nothing is written.
        let mut c = Config::defaults(Mode::Home);
        c.tor.enabled = Some(false);
        let l = write(&dir, c);
        let params = net_params(&l);
        assert!(!view_of(&params, &[], None).bootstrap.available);
        assert!(
            matches!(set_bootstrap(&l.config_path, &params, true), Err(ControlError::Refused(m)) if m == words::BOOTSTRAP_HOME_TOR)
        );
        assert!(!Config::load(&l.config_path).unwrap().p2p.bootstrap_service);
        assert!(flat(&bootstrap_text(&view_of(&params, &[], None).bootstrap, false, None))
            .contains(words::BOOTSTRAP_HOME_TOR));
        let l = write(&dir, Config::defaults(Mode::Rack));
        assert!(matches!(set_bootstrap(&l.config_path, &net_params(&l), true), Err(ControlError::Refused(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_line_the_node_would_refuse_is_listed_so_it_can_be_removed() {
        let dir = tmp("junk");
        let mut c = Config::defaults(Mode::Home);
        c.ethereum.history.mode = HistoryChoice::Full;
        let l = write(&dir, c);
        let params = net_params(&l);
        let v = view_of(&params, &["garbage".to_string()], None);
        let junk = v.peers.last().unwrap();
        assert!(!junk.built_in && !junk.reachable && junk.address == "garbage");
        assert!(flat(&list_text(&v, None)).contains("refuses this line at start"));
        assert!(
            !flat(&list_text(&v, None)).contains("operators, and this list has"),
            "a full history check needs none"
        );
        let mut added = vec!["garbage".to_string()];
        assert_eq!(remove_from(&mut added, "garbage", &[]).unwrap(), vec!["garbage".to_string()]);
        assert!(added.is_empty());
        assert_eq!(junk.why, words::WHY_UNREADABLE);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The page's light check (node-ui) and the node's own parse (node-net)
    /// keep the same names, so a name the page takes never stops the node.
    #[test]
    fn the_page_and_the_node_keep_the_same_names() {
        let long = "é".repeat(64);
        let over = "x".repeat(65);
        for raw in [
            "a friend's validator",
            "  a   friend ",
            "Zoë · Lisboa",
            "AC/DC",
            "6529",
            long.as_str(),
            over.as_str(),
            "",
            " ",
            "a=b",
            "/x",
            "peer:x",
            "bell\u{7}",
            "line\nbreak",
        ] {
            assert_eq!(node_ui::peers::operator_name(raw), node_net::operator_name(raw), "{raw:?}");
        }
        assert_eq!(node_ui::peers::OPERATOR_NAME_MAX, node_net::hosts::OPERATOR_NAME_MAX);
    }

    /// Subject round 2: "a friend" was saved as "a-friend", and "a friend's
    /// validator" was refused in config-file words. The name is kept as
    /// written, in config.toml and in the list, and the node reads it.
    #[test]
    fn a_name_in_the_holders_words_is_kept() {
        let dir = tmp("name");
        let l = write(&dir, Config::defaults(Mode::Home));
        let params = net_params(&l);
        let tcp = format!("/ip4/198.51.100.7/tcp/6530/p2p/{}", peer_id());
        let add = PeerChange { add: Some(format!("a friend's  validator={tcp}")), remove: None, bootstrap: None };
        let m = change_file(&l.config_path, &params, &add, None).unwrap();
        assert_eq!(m, format!("Added a friend's validator={tcp}."));
        let reread = common::load(&DataDir::new(&dir), None).unwrap();
        assert_eq!(reread.config.config.p2p.bootstrap, vec![format!("a friend's validator={tcp}")]);
        let list = node_net::bootstrap_list(&net_params(&reread)).unwrap();
        assert_eq!(list.last().unwrap().operator, "a friend's validator");
        let v = view_of(&params, &reread.config.config.p2p.bootstrap, None);
        assert_eq!(v.peers.last().unwrap().operator, "a friend's validator");
        assert!(list_text(&v, None).contains("  a friend's validator · tcp\n"), "{}", list_text(&v, None));
        // Removed by the name as written.
        let rm = PeerChange { add: None, remove: Some("a friend's validator".into()), bootstrap: None };
        assert_eq!(
            change_file(&l.config_path, &params, &rm, None).unwrap(),
            format!("Removed a friend's validator={tcp}.")
        );

        // `--name NAME` takes the same names; an '=' or a leading '/' is
        // dropped from the name by itself (language round 4), and only the
        // length is a rule.
        let parse = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            crate::cli::parse(&crate::cli::PEERS_ADD, &args).unwrap()
        };
        assert_eq!(entry_of(&parse(&[&tcp, "--name", " a  friend "])).unwrap(), format!("a friend={tcp}"));
        assert_eq!(entry_of(&parse(&[&tcp, "--name", "a=b"])).unwrap(), format!("a b={tcp}"));
        assert_eq!(entry_of(&parse(&[&tcp, "--name", "/ peer:x"])).unwrap(), format!("x={tcp}"));
        let long = "x".repeat(65);
        let e = entry_of(&parse(&[&tcp, "--name", &long])).unwrap_err();
        assert!(format!("{e:?}").contains("up to 64 characters"), "{e:?}");
        assert!(entry_of(&parse(&[&tcp, "--name", "=/"])).is_err());
        assert_eq!(connected_words(19, 6), "Connected to 19 validators.");
        assert_eq!(connected_words(1, 0), "Connected to 1 validator.");
        assert_eq!(connected_words(0, 0), "No validator is connected now.");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Subject round 3: another validator's Copy address gave its onion
    /// address and a direct one on two lines, and the paste was refused.
    /// Both lines are taken as one peer, and the line written is the one
    /// this validator reaches: the onion address at home through Tor, a
    /// public address on a rack without Tor. The node reads it at start.
    #[test]
    fn two_lines_of_one_peer_keep_the_address_this_validator_reaches() {
        let dir = tmp("twolines");
        let p = peer_id();
        let host = node_net::RELEASE_BOOTSTRAP[0].split_once("/onion3/").unwrap().1.split_once('/').unwrap().0;
        let onion = format!("/onion3/{host}/p2p/{p}");
        let public = format!("/ip4/198.51.100.7/tcp/6530/p2p/{p}");
        let lo = format!("/ip4/127.0.0.1/tcp/47001/p2p/{p}");

        let l = write(&dir, Config::defaults(Mode::Home));
        let pasted = PeerChange { add: Some(format!("{lo}\n{onion}\n")), remove: None, bootstrap: None };
        let m = change_file(&l.config_path, &net_params(&l), &pasted, None).unwrap();
        assert_eq!(m, format!("Added {onion}."), "at home, through Tor: the onion line, and nothing out of reach");
        let reread = common::load(&DataDir::new(&dir), None).unwrap();
        assert_eq!(reread.config.config.p2p.bootstrap, vec![onion.clone()]);
        assert_eq!(node_net::bootstrap_list(&net_params(&reread)).unwrap().len(), machines() + 1);
        // The same peer again, by its other line: already listed.
        let again = PeerChange { add: Some(lo.clone()), remove: None, bootstrap: None };
        assert!(
            matches!(change_file(&l.config_path, &net_params(&l), &again, None), Err(ControlError::Invalid(m)) if m == words::ADDED)
        );

        // A rack without Tor keeps the public address, named as pasted.
        let l = write(&dir, Config::defaults(Mode::Rack));
        let named = PeerChange { add: Some(format!("a friend={onion}{public}")), remove: None, bootstrap: None };
        assert_eq!(
            change_file(&l.config_path, &net_params(&l), &named, None).unwrap(),
            format!("Added a friend={public}.")
        );

        // Two validators in one paste: refused, nothing written.
        let l = write(&dir, Config::defaults(Mode::Home));
        let two = PeerChange {
            add: Some(format!("{onion}\n/ip4/198.51.100.8/tcp/1/p2p/{}", peer_id())),
            remove: None,
            bootstrap: None,
        };
        assert!(
            matches!(change_file(&l.config_path, &net_params(&l), &two, None), Err(ControlError::Invalid(m)) if m == words::ONE_PEER)
        );
        assert!(Config::load(&l.config_path).unwrap().p2p.bootstrap.is_empty());

        // In a terminal, the lines pasted without quotes are one entry.
        let args: Vec<String> =
            [lo.as_str(), onion.as_str(), "--name", "a friend"].iter().map(|a| a.to_string()).collect();
        let parsed = crate::cli::parse(&crate::cli::PEERS_ADD, &args).unwrap();
        assert_eq!(entry_of(&parsed).unwrap(), format!("a friend={lo} {onion}"));
        let m = change_file(
            &l.config_path,
            &net_params(&l),
            &PeerChange { add: Some(entry_of(&parsed).unwrap()), remove: None, bootstrap: None },
            None,
        )
        .unwrap();
        assert_eq!(m, format!("Added a friend={onion}."));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Operator subject round 2: a node with Tor on listed loopback peers as
    /// just "not connected". Through Tor an exit refuses a local address, so
    /// the list says why, and how to reach the peer instead.
    #[test]
    fn a_local_peer_through_tor_says_why() {
        let dir = tmp("local");
        let l = write(&dir, Config::defaults(Mode::Home));
        let params = net_params(&l);
        assert_eq!(reach(&params), Reach { onion: true, through_tor: true, quic: false });
        let loopback = format!("/ip4/127.0.0.1/tcp/47000/p2p/{}", peer_id());
        let lan = format!("/ip4/192.168.1.20/tcp/6530/p2p/{}", peer_id());
        let public = format!("/ip4/198.51.100.7/tcp/6530/p2p/{}", peer_id());
        let added = vec![loopback.clone(), format!("lan={lan}"), public];
        let v = view_of(&params, &added, Some(&BTreeSet::new()));
        let local: Vec<&PeerView> = v.peers.iter().filter(|p| p.why == words::WHY_LOCAL).collect();
        assert_eq!(local.len(), 2);
        assert!(local.iter().all(|p| !p.reachable));
        assert!(v.peers.last().unwrap().reachable, "a public address goes through Tor");
        let text = flat(&list_text(&v, None));
        assert!(text.contains("tcp · not connected · a local address, which Tor can't reach"), "{text}");
        // Connected by its onion line, the same peer's local line says so.
        let mut v2 = v.clone();
        for p in v2.peers.iter_mut().filter(|p| p.why == words::WHY_LOCAL) {
            p.connected = true;
        }
        let t2 = list_text(&v2, None);
        assert!(t2.contains("tcp · connected through another of its addresses\n"), "{t2}");
        assert!(!t2.contains("connected · a local address"), "{t2}");
        assert!(
            text.contains("reaches public addresses only, not a validator on this computer or your network"),
            "{text}"
        );
        // Adding one says it is saved but out of reach.
        let m = change_file(
            &l.config_path,
            &params,
            &PeerChange { add: Some(format!("/ip4/10.0.0.9/tcp/1/p2p/{}", peer_id())), remove: None, bootstrap: None },
            None,
        )
        .unwrap();
        assert!(m.ends_with("so it can't reach one on this machine or your home network."), "{m}");

        // Tor off: dialed directly, nothing to say.
        let mut c = Config::defaults(Mode::Home);
        c.tor.enabled = Some(false);
        let l = write(&dir, c);
        let v = view_of(&net_params(&l), &added, None);
        assert!(v.peers.iter().filter(|p| !p.built_in).all(|p| p.reachable && p.why.is_empty()));
        let built: Vec<&PeerView> = v.peers.iter().filter(|p| p.built_in).collect();
        assert!(built.iter().all(|p| p.why.is_empty()), "no onion-only machine");
        assert_eq!(built.iter().filter(|p| p.reachable).count(), 7, "every one, by IP address");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Judge round 2: the same peer under two names counted as two
    /// operators. The list counts as the joining node does: by peer.
    #[test]
    fn a_peer_named_twice_is_one_operator() {
        let dir = tmp("twice");
        let l = write(&dir, Config::defaults(Mode::Home));
        let params = net_params(&l);
        let sentry = node_net::RELEASE_BOOTSTRAP[0];
        // A line naming a built-in peer again is dropped as the node drops it.
        let v = view_of(&params, &[format!("a friend={sentry}")], None);
        assert_eq!(v.peers.len(), machines());
        let p = peer_id();
        let twice = vec![format!("x=/ip4/198.51.100.7/tcp/1/p2p/{p}"), format!("y=/ip4/198.51.100.8/tcp/1/p2p/{p}")];
        let v = view_of(&params, &twice, None);
        assert_eq!(v.peers.len(), machines() + 1, "one peer, listed once");
        let mut c = Config::defaults(Mode::Home);
        c.p2p.bootstrap = twice;
        let known = node_net::hosts::known_peers(&net_params(&write(&dir, c))).unwrap();
        let mut ops: Vec<&str> = known.iter().map(|b| b.operator.as_str()).collect();
        ops.dedup();
        assert_eq!(ops.len(), machines() + 1, "the node's own count agrees: {ops:?}");
        let n = machines();
        assert!(ops[..n].iter().all(|o| o.starts_with("peer:")) && ops[n] == "x", "{ops:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
