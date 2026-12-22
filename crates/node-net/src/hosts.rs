//! The p2p host's configuration per mode (`docs/node/ARCHITECTURE.md`
//! section 3.5), the bootstrap list and its operators, the addresses dialed
//! (the release's machines by onion address through Tor, by IP address
//! without it), and the stable peer identity.
//!
//! | Mode | p2p crate config |
//! | --- | --- |
//! | home, Tor on | two hosts ([`two_hosts`]): the session host, `HostConfig::home(tor)` with a fresh identity and no onion service; and the onion host ([`onion_host_config`]), `HostConfig::home(tor)` `with_onion` and the stable identity, started and stopped by `sm::home_hosts` (not over Snowflake, not with `p2p.accept_tor = false`). A home Bootstrap (`p2p.bootstrap_service`): one host, `with_onion` with a rack's introduction and handshake limits and its admission of new identities (6 a second, bursts of 256), a stable identity, the DHT served |
//! | home, Tor blocked, bridges fail | `HostConfig::home_via_relays(p2p.relays)`, with a warning ([`relay_fallback_config`]) |
//! | home, Tor off | `HostConfig::home_without_tor()`, with a warning |
//! | rack | `HostConfig::rack(identity, p2p.listen)`; `p2p.external`; `with_onion` if set; the relay service if set; a `/tls/ws` listen address (port 443, B119) with the certificate in `p2p/wss/` |
//! | rack behind sentries | `HostConfig::rack_behind_sentries(identity, p2p.sentries, p2p.listen)` |
//! | devnet | `HostConfig::rack(identity, [its genesis listen address] + p2p.listen)`, TCP only, the genesis's bootstrap nodes |
//!
//! Every mode takes the network's NETWORK_ID, so a devnet's topics and
//! identify version never meet mainnet's.

use crate::{NetParams, RELEASE_BOOTSTRAP};
use node_api::config::{IdentityChoice, Mode, NetworkChoice};
use node_api::{DataDir, DevnetGenesis, PortError};
use p2p::tor::OnionListen;
use p2p::{HostConfig, Identity, Keypair, Multiaddr, PeerId};
use std::path::{Path, PathBuf};

/// The onion service's nickname: Arti keeps its key under it, so the onion
/// address survives restarts.
pub const ONION_NICKNAME: &str = "validator-p2p";
/// The onion service's virtual port.
pub const ONION_VIRTUAL_PORT: u16 = 6529;

/// One bootstrap node, and the name its entry gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapPeer {
    /// The name before `=`, as the holder wrote it, for display only: who
    /// runs a machine is not counted (D156). An entry without one is named
    /// by its peer ID (`peer:<id>`).
    pub operator: String,
    /// Its address, ending in `/p2p/<peer id>`.
    pub addr: Multiaddr,
    /// Its peer ID.
    pub peer: PeerId,
}

/// The longest operator name, in characters.
pub const OPERATOR_NAME_MAX: usize = 64;

/// An operator name as its holder wrote it ("a friend's validator", in any
/// language), trimmed and with each run of white space made one space; or
/// `None` when the node cannot keep it: empty, longer than
/// [`OPERATOR_NAME_MAX`] characters, with `=` (which ends the name) or a
/// control character (the entry is one line of `config.toml`), or starting
/// with `/` (an address) or `peer:` (the name of an entry without one).
/// Names are compared as kept, so "Alice" and "alice" are two operators.
pub fn operator_name(raw: &str) -> Option<String> {
    let name = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let ok = !name.is_empty()
        && name.chars().count() <= OPERATOR_NAME_MAX
        && !name.contains('=')
        && !name.chars().any(char::is_control)
        && !name.starts_with('/')
        && !name.starts_with("peer:");
    ok.then_some(name)
}

/// Parses a bootstrap entry: `operator=multiaddr` or a bare multiaddr,
/// which must end in `/p2p/<peer id>`. The operator is any name
/// [`operator_name`] keeps.
///
/// # Errors
///
/// A bad name, a bad multiaddr, or one without its peer ID.
pub fn parse_bootstrap(entry: &str) -> Result<BootstrapPeer, String> {
    let entry = entry.trim();
    let (operator, addr) = match entry.split_once('=') {
        Some((op, addr)) if !op.starts_with('/') => (Some(op), addr.trim()),
        _ => (None, entry),
    };
    let operator = match operator {
        Some(op) => Some(operator_name(op).ok_or_else(|| {
            format!(
                "bootstrap operator {:?}: 1 to {OPERATOR_NAME_MAX} characters, without '=' or a control \
                 character, not starting with '/' or 'peer:'",
                op.trim()
            )
        })?),
        None => None,
    };
    let addr: Multiaddr = addr.parse().map_err(|e| format!("bootstrap {addr:?}: {e}"))?;
    let peer = p2p::peer_of(&addr).ok_or_else(|| format!("bootstrap {addr}: must end in /p2p/<peer id>"))?;
    let operator = operator.unwrap_or_else(|| format!("peer:{peer}"));
    Ok(BootstrapPeer { operator, addr, peer })
}

fn parse_addrs(entries: &[String], what: &str) -> Result<Vec<Multiaddr>, PortError> {
    entries
        .iter()
        .map(|e| e.trim().parse::<Multiaddr>().map_err(|err| PortError::Invalid(format!("p2p.{what} {e:?}: {err}"))))
        .collect()
}

/// The devnet's genesis and this node's index in it.
///
/// # Errors
///
/// No `[devnet]` section, an unreadable or invalid genesis, an index past
/// its nodes.
pub fn devnet_genesis(params: &NetParams) -> Result<(DevnetGenesis, usize), PortError> {
    let d = params
        .config
        .config
        .devnet
        .as_ref()
        .ok_or_else(|| PortError::Invalid("network = \"devnet\" needs a [devnet] section".into()))?;
    let path = if d.genesis.is_absolute() { d.genesis.clone() } else { params.data.root().join(&d.genesis) };
    let text = std::fs::read_to_string(&path).map_err(|e| PortError::Io(format!("{}: {e}", path.display())))?;
    let g = DevnetGenesis::parse(&text).map_err(|e| PortError::Invalid(format!("{}: {e}", path.display())))?;
    g.validate().map_err(|e| PortError::Invalid(format!("{}: {e}", path.display())))?;
    let i = d.node_index as usize;
    if i >= g.nodes.len() {
        return Err(PortError::Invalid(format!("devnet.node_index {i}: the genesis has {} nodes", g.nodes.len())));
    }
    Ok((g, i))
}

fn genesis_peer(g: &DevnetGenesis, i: usize) -> Result<BootstrapPeer, PortError> {
    let n = &g.nodes[i];
    let peer: PeerId =
        n.peer_id.parse().map_err(|e| PortError::Invalid(format!("devnet node {}: peer ID: {e}", n.name)))?;
    let listen: Multiaddr =
        n.listen.parse().map_err(|e| PortError::Invalid(format!("devnet node {}: listen: {e}", n.name)))?;
    let addr = listen.with_p2p(peer).map_err(|_| PortError::Invalid(format!("devnet node {}: listen", n.name)))?;
    Ok(BootstrapPeer { operator: n.name.clone(), addr, peer })
}

/// Whether this node dials `addr`, an address of one of the release's
/// machines ([`RELEASE_BOOTSTRAP`]). Through Tor, onion addresses only: a
/// home node reaches the machines inside Tor, as before rc.6 (an IP address
/// would leave Tor at an exit, and QUIC can't go through Tor at all).
/// Without Tor, IP addresses, TCP and QUIC; onion addresses too on a node
/// with a Tor client of its own (a rack's onion service, `p2p.onion`).
fn dials_release_addr(params: &NetParams, plan: HostPlan, addr: &Multiaddr) -> bool {
    let onion = p2p::onion::is_onion(addr);
    match plan {
        HostPlan::HomeTor | HostPlan::HomeViaRelays => onion,
        HostPlan::HomeWithoutTor => !onion,
        HostPlan::Rack | HostPlan::RackBehindSentries | HostPlan::Devnet => {
            !onion || params.config.config.p2p.onion_asked()
        }
    }
}

/// The release's machines, in the list's order (none with
/// `p2p.replace_bootstrap`): each as this node lists it, by the first of
/// its addresses it dials, a direct one before an onion address (by its
/// first entry when it dials none), and every address of it this node
/// dials.
fn release_machines(params: &NetParams, plan: HostPlan) -> Result<Vec<(BootstrapPeer, Vec<Multiaddr>)>, PortError> {
    if params.config.config.p2p.replace_bootstrap {
        return Ok(Vec::new());
    }
    let mut machines: Vec<Vec<BootstrapPeer>> = Vec::new();
    for e in RELEASE_BOOTSTRAP {
        let b = parse_bootstrap(e).map_err(PortError::Invalid)?;
        match machines.iter_mut().find(|m| m[0].peer == b.peer) {
            Some(m) => m.push(b),
            None => machines.push(vec![b]),
        }
    }
    Ok(machines
        .into_iter()
        .map(|m| {
            let mut dials: Vec<Multiaddr> =
                m.iter().map(|b| b.addr.clone()).filter(|a| dials_release_addr(params, plan, a)).collect();
            dials.sort_by_key(p2p::onion::is_onion);
            let shown = dials.first().and_then(|a| m.iter().find(|b| &b.addr == a)).unwrap_or(&m[0]).clone();
            (shown, dials)
        })
        .collect())
}

/// The bootstrap nodes this node dials at start, one entry a peer: on a
/// devnet the genesis's bootstrap nodes but itself; otherwise the release's
/// machines ([`RELEASE_BOOTSTRAP`]), each by the address this node dials
/// first, and `p2p.bootstrap`, or `p2p.bootstrap` alone with
/// `p2p.replace_bootstrap`. A peer listed twice keeps its first entry.
///
/// # Errors
///
/// A malformed entry, or a devnet genesis that cannot be read.
pub fn bootstrap_list(params: &NetParams) -> Result<Vec<BootstrapPeer>, PortError> {
    let mut out: Vec<BootstrapPeer> = Vec::new();
    if params.config.config.network == NetworkChoice::Devnet {
        let (g, me) = devnet_genesis(params)?;
        for i in (0..g.nodes.len()).filter(|&i| i != me && g.nodes[i].bootstrap) {
            out.push(genesis_peer(&g, i)?);
        }
        // A devnet node at home through Tor also dials what `p2p.bootstrap`
        // lists: node-0's onion address, its genesis address being loopback.
        for e in &params.config.config.p2p.bootstrap {
            let b = parse_bootstrap(e).map_err(PortError::Invalid)?;
            if !out.iter().any(|o| o.peer == b.peer && o.addr == b.addr) {
                out.push(b);
            }
        }
        return Ok(out);
    }
    out.extend(release_machines(params, plan(params))?.into_iter().map(|(b, _)| b));
    for e in &params.config.config.p2p.bootstrap {
        let b = parse_bootstrap(e).map_err(PortError::Invalid)?;
        if !out.iter().any(|o| o.peer == b.peer) {
            out.push(b);
        }
    }
    Ok(out)
}

/// The addresses this node dials at start, and redials while their peer is
/// not connected ([`crate::redial`]): every address of the release's
/// machines it dials (their onion addresses through Tor; their IP
/// addresses, TCP and QUIC, without Tor), then the address of each other
/// entry of [`bootstrap_list`]. A release machine it can dial at no
/// address (one with an onion address only, from a node without Tor) is
/// left out. On a devnet, the addresses of [`bootstrap_list`].
///
/// # Errors
///
/// As [`bootstrap_list`].
pub fn bootstrap_addrs(params: &NetParams) -> Result<Vec<Multiaddr>, PortError> {
    bootstrap_addrs_for(params, plan(params))
}

/// [`bootstrap_addrs`] for a node that runs as `plan` (a home node with Tor
/// on that connects without it on one network, [`without_tor_config`]).
fn bootstrap_addrs_for(params: &NetParams, plan: HostPlan) -> Result<Vec<Multiaddr>, PortError> {
    let list = bootstrap_list(params)?;
    if params.config.config.network == NetworkChoice::Devnet {
        return Ok(list.into_iter().map(|b| b.addr).collect());
    }
    let release = release_machines(params, plan)?;
    let mut out = Vec::new();
    for b in list {
        match release.iter().find(|(r, _)| r.peer == b.peer) {
            Some((_, dials)) => out.extend(dials.iter().cloned()),
            None => out.push(b.addr),
        }
    }
    Ok(out)
}

/// The peers a joining node asks first for the history: the bootstrap
/// list, and on a devnet every other node of the genesis. Who runs them is
/// not counted (D156).
///
/// # Errors
///
/// As [`bootstrap_list`].
pub fn known_peers(params: &NetParams) -> Result<Vec<BootstrapPeer>, PortError> {
    if params.config.config.network == NetworkChoice::Devnet {
        let (g, me) = devnet_genesis(params)?;
        return (0..g.nodes.len()).filter(|&i| i != me).map(|i| genesis_peer(&g, i)).collect();
    }
    bootstrap_list(params)
}

/// Which of the host's configurations a node runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostPlan {
    /// Home, every connection through the built-in Tor client.
    HomeTor,
    /// Home where Tor is blocked: clearnet to the named relays only.
    HomeViaRelays,
    /// Home with Tor switched off by the operator.
    HomeWithoutTor,
    /// Rack: clearnet, a stable identity.
    Rack,
    /// Rack behind its own sentries.
    RackBehindSentries,
    /// A devnet node: a rack on loopback.
    Devnet,
}

/// The plan a configuration asks for at start. `HomeViaRelays` is never
/// asked for: the node falls back to it when Tor cannot connect
/// ([`relay_fallback_config`]).
pub fn plan(params: &NetParams) -> HostPlan {
    plan_of(&params.config)
}

/// [`plan`] of a configuration.
pub fn plan_of(c: &node_api::config::Validated) -> HostPlan {
    if c.config.network == NetworkChoice::Devnet {
        // A devnet node at home with Tor on (`devnet init --home`): every
        // connection through Tor, outbound only, as at home on mainnet; it
        // reaches the devnet through node-0's onion address in
        // `p2p.bootstrap`. Every other devnet node is a rack on loopback.
        return if c.config.mode == Mode::Home && c.tor { HostPlan::HomeTor } else { HostPlan::Devnet };
    }
    match c.config.mode {
        Mode::Home if c.tor => HostPlan::HomeTor,
        Mode::Home => HostPlan::HomeWithoutTor,
        Mode::Rack if !c.config.p2p.sentries.is_empty() => HostPlan::RackBehindSentries,
        Mode::Rack => HostPlan::Rack,
    }
}

/// Whether the host of configuration `c` goes over Tor: at home with Tor
/// on (every connection), or a rack with an onion service. The status shows
/// Tor's state only then; a rack whose host has no Tor shows `OFF`, though
/// its Ethereum calls may go through Tor.
pub fn host_uses_tor(c: &node_api::config::Validated) -> bool {
    match (c.config.network, c.config.mode) {
        (_, Mode::Home) => c.tor,
        // A devnet's racks: an onion service when `p2p.onion` (devnet_config).
        (NetworkChoice::Devnet, Mode::Rack) => c.tor && c.config.p2p.onion_asked(),
        // Behind sentries a rack has no onion service (its host plan).
        (_, Mode::Rack) => c.tor && c.config.p2p.onion_asked() && c.config.p2p.sentries.is_empty(),
    }
}

/// The Kademlia keys whose provider records the host `cfg` of `params`
/// keeps for others ([`HostConfig::kad_provider_keys`]): the wave relays'
/// key of the chain tagged `tag`, on a clearnet rack or a devnet node that
/// serves Kademlia, where `[p2p] wave_relay_records` is on (off by default
/// until wave-net ships, `node_api::config::WAVE_RELAY_RECORDS_DEFAULT`).
/// None anywhere else, as before: at home (a home Bootstrap too: its
/// inbound is onion only, and relays have no Tor), behind sentries, a
/// devnet node at home, and every host with the flag off. Validation
/// refuses the flag at home and behind sentries; this holds even so.
pub fn wave_relay_keys(params: &NetParams, cfg: &HostConfig, tag: &p2p::ChainTag) -> Vec<Vec<u8>> {
    let rack = matches!(plan(params), HostPlan::Rack | HostPlan::Devnet) && cfg.mode == p2p::Mode::Rack;
    let serves = cfg.kademlia && cfg.kad_server && cfg.allowed_peers.is_none();
    if params.config.config.p2p.wave_relay_records() && rack && serves {
        vec![p2p::chain::wave_relays_key(tag)]
    } else {
        Vec::new()
    }
}

/// Reads the stable peer identity at `path`, or makes one and keeps it
/// there (written to a temporary file and renamed; readable by the owner
/// only on Unix).
///
/// # Errors
///
/// I/O, or a file that holds no identity.
pub fn load_or_create_identity(path: &Path) -> Result<Keypair, PortError> {
    match std::fs::read(path) {
        Ok(bytes) => Keypair::from_protobuf_encoding(&bytes)
            .map_err(|e| PortError::Invalid(format!("{}: not a peer identity: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = Keypair::generate_ed25519();
            let bytes = key.to_protobuf_encoding().map_err(|e| PortError::Invalid(format!("peer identity: {e}")))?;
            write_private(path, &bytes)?;
            Ok(key)
        }
        Err(e) => Err(PortError::Io(format!("{}: {e}", path.display()))),
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), PortError> {
    use std::io::Write;
    let io = |e: std::io::Error| PortError::Io(format!("{}: {e}", path.display()));
    let dir = path.parent().map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    std::fs::create_dir_all(&dir).map_err(io)?;
    let tmp = dir.join(format!(".identity.{}.tmp", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp).map_err(io)?;
    f.write_all(bytes).map_err(io)?;
    f.sync_all().map_err(io)?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(io)
}

fn stable_identity(params: &NetParams) -> Result<Keypair, PortError> {
    load_or_create_identity(&params.data.p2p_identity())
}

/// The release from which a home's onion host retires an identity that its
/// own items could have tied to the account ([`retire_linked_identity`]).
pub const IDENTITY_RETIRED_IN: &str = "0.1.0-rc.18";

/// Where a data folder notes that its onion host's identity was retired:
/// `<data>/p2p/identity-retired`, which holds the release that did it.
pub fn retired_marker(data: &DataDir) -> PathBuf {
    data.p2p_identity().with_file_name("identity-retired")
}

/// What [`retire_linked_identity`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Retired {
    /// Not a home with two hosts: nothing moved.
    NotHere,
    /// Done at an earlier start.
    Before,
    /// Done now: the files and folders moved, each under `folder`. None,
    /// and no folder, at a home that had no identity yet.
    Now {
        /// `<data>/p2p/retired-<unix time>`.
        folder: Option<PathBuf>,
        /// Where each went.
        moved: Vec<PathBuf>,
    },
}

/// How many times a move is tried: a virus scanner on Windows can hold a
/// file for a moment (as `p2p::tor::storage` finds).
const RETIRE_TRIES: u32 = 3;

/// Gives a home's onion host a new peer ID and a new onion address at the
/// first start of 0.1.0-rc.18, and again at the first start with two hosts
/// after a start that carried the node's own items under the stable
/// identity. From 0.1.0-rc.16 to rc.17 the chain bridge could send the
/// home's own blocks and votes by its onion host (`chain::ChainHost`), so a
/// peer could tie the onion host's peer ID, and the onion address its peer
/// record carries, to the home's account; a home Bootstrap, a rack, or a
/// home with `p2p.identity = "stable"` and one host sends them under it by
/// design.
///
/// At a home with two hosts ([`two_hosts`]) on mainnet that has not done
/// it yet, this moves into `<data>/p2p/retired-<unix time>/` (made
/// readable by its owner only): the onion service's key and records in
/// Tor's state (`keystore/hss/validator-p2p` and `hss/validator-p2p`; the
/// service's lock file stays), Tor's vanguards (`state/vanguards.json`:
/// the relays the service's circuits go through, which a peer could match
/// across the two addresses; the guards stay), the stable identity
/// (`p2p/identity.key`), its record's sequence number (`p2p/record-seq`)
/// and the address book (`p2p/addrbook`: its Tried peers, dialed again at
/// a start, would match the old identity's). Then it writes
/// [`retired_marker`]. The next onion host makes a new identity, Arti a new
/// onion key and new vanguards, and the book starts empty, as at a new
/// install. Nothing is deleted. A move that fails moves back what moved
/// and writes no note, so the run keeps its old identity whole and the
/// next start tries again.
///
/// Run before the Tor client starts. A devnet node keeps its identity,
/// which its devnet's genesis names. A start whose one host carries the
/// node's own items under the stable identity (a home Bootstrap, a rack,
/// `p2p.identity = "stable"` without two hosts) ties that identity to the
/// account again: it removes the note, so the next start with two hosts
/// retires it again. The validator calls this at every start, Tor on or
/// off, before the Tor client starts.
///
/// # Errors
///
/// A move, or the note, that failed.
pub fn retire_linked_identity(
    c: &node_api::config::Validated,
    data: &DataDir,
    tor_state: &Path,
    now_unix: u64,
) -> Result<Retired, PortError> {
    let io = |p: &Path, e: std::io::Error| PortError::Io(format!("{}: {e}", p.display()));
    if c.config.network == NetworkChoice::Devnet {
        return Ok(Retired::NotHere);
    }
    let marker = retired_marker(data);
    if !two_hosts(c) {
        if c.identity == IdentityChoice::Stable {
            match std::fs::remove_file(&marker) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(io(&marker, e)),
            }
        }
        return Ok(Retired::NotHere);
    }
    if marker.exists() {
        return Ok(Retired::Before);
    }
    let identity = data.p2p_identity();
    let folder = identity.with_file_name(format!("retired-{now_unix}"));
    let items = [
        (tor_state.join("keystore").join("hss").join(ONION_NICKNAME), "keystore-hss"),
        (tor_state.join("hss").join(ONION_NICKNAME), "hss"),
        (tor_state.join("state").join("vanguards.json"), "vanguards.json"),
        (identity.clone(), "identity.key"),
        (crate::exchange::seq_path(&identity), "record-seq"),
        (crate::book::book_path(&identity), "addrbook"),
    ];
    let mut moved: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut step = || -> Result<(), PortError> {
        for (from, name) in &items {
            match std::fs::symlink_metadata(from) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(io(from, e)),
            }
            make_private_dir(&folder).map_err(|e| io(&folder, e))?;
            let to = folder.join(name);
            rename_tried(from, &to).map_err(|e| io(from, e))?;
            moved.push((from.clone(), to));
        }
        Ok(())
    };
    if let Err(e) = step() {
        // Back as they were; one that can't go back is named, so no one
        // reads the identity as whole.
        let stuck: Vec<String> = moved
            .iter()
            .rev()
            .filter_map(|(from, to)| rename_tried(to, from).err().map(|b| format!("{} ({b})", to.display())))
            .collect();
        return Err(if stuck.is_empty() {
            e
        } else {
            PortError::Io(format!("{e}; and these couldn't be moved back: {}", stuck.join(", ")))
        });
    }
    write_private(&marker, format!("{IDENTITY_RETIRED_IN}\n").as_bytes())?;
    let moved: Vec<PathBuf> = moved.into_iter().map(|(_, to)| to).collect();
    Ok(Retired::Now { folder: (!moved.is_empty()).then_some(folder), moved })
}

/// `std::fs::rename`, tried [`RETIRE_TRIES`] times 100 ms apart.
fn rename_tried(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut tries = 1;
    loop {
        match std::fs::rename(from, to) {
            Err(_) if tries < RETIRE_TRIES => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            r => return r,
        }
    }
}

/// A folder readable by its owner only on Unix, made with its parents.
fn make_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn tor_of(params: &NetParams, why: &str) -> Result<p2p::tor::Tor, PortError> {
    params.tor.clone().ok_or_else(|| PortError::Invalid(format!("{why} needs the Tor client, and none was started")))
}

/// Whether the node runs an onion service of its own, "Accept connections
/// through Tor" (the peer-to-peer release: item (a)). At home with Tor: on
/// unless `p2p.accept_tor = false`, never while Tor goes through Snowflake
/// (volunteers' bandwidth: the home stays outbound only there), and always
/// for a home Bootstrap (`p2p.bootstrap_service`). A rack or a devnet node
/// only with `p2p.onion = true`; without Tor, or through the relays, none.
/// The DHT is not served at home either way (`HostConfig::home`), but by a
/// home Bootstrap.
pub fn onion_service_wanted(params: &NetParams) -> bool {
    onion_service_wanted_of(&params.config, params.tor.as_ref())
}

/// [`onion_service_wanted`] of a configuration and the Tor client, if one
/// runs yet.
pub fn onion_service_wanted_of(c: &node_api::config::Validated, tor: Option<&p2p::tor::Tor>) -> bool {
    match plan_of(c) {
        HostPlan::HomeTor if c.bootstrap_service => true,
        HostPlan::HomeTor => c.config.p2p.accepts_tor() && !over_snowflake(c, tor),
        HostPlan::Rack | HostPlan::Devnet => c.config.p2p.onion_asked(),
        HostPlan::HomeWithoutTor | HostPlan::HomeViaRelays | HostPlan::RackBehindSentries => false,
    }
}

/// Whether a home runs two p2p hosts (the peer-to-peer release, step 1):
/// a home with Tor that is not a home Bootstrap. The **session host**
/// ([`host_config`]) carries the home's own messages and requests, with a
/// fresh identity each session and no onion service; the **onion host**
/// ([`onion_host_config`]) holds the stable identity and the onion service,
/// takes other validators' connections and relays their messages, and never
/// publishes the home's own. A home Bootstrap keeps one host: its address and
/// identity are public by design.
pub fn two_hosts(c: &node_api::config::Validated) -> bool {
    plan_of(c) == HostPlan::HomeTor && !c.bootstrap_service
}

/// Whether the onion host is wanted by the configuration: [`two_hosts`]
/// and "Accept connections through Tor" on (`p2p.accept_tor` not false).
/// Over Snowflake it is stopped all the same (`sm::home_hosts`).
pub fn onion_host_wanted(c: &node_api::config::Validated) -> bool {
    two_hosts(c) && c.config.p2p.accepts_tor()
}

/// The onion host's configuration ([`two_hosts`]): `HostConfig::home(tor)`
/// with the onion service (a home's introduction and handshake limits), the
/// stable identity in `p2p/identity.key`, and the bootstrap list. No DHT is
/// served. The session host never gets an onion service or this identity.
///
/// # Errors
///
/// Not a home with two hosts; no Tor client; a malformed bootstrap address;
/// an unreadable identity.
pub fn onion_host_config(params: &NetParams) -> Result<HostConfig, PortError> {
    if !two_hosts(&params.config) {
        return Err(PortError::Invalid("only a home with Tor runs an onion host".into()));
    }
    let tor = tor_of(params, "the onion host")?;
    let mut c = HostConfig::home(tor.clone()).with_onion(tor, OnionListen::open(ONION_NICKNAME, ONION_VIRTUAL_PORT));
    // It relays and carries none of the home's own votes or blocks: its
    // pings go every minute, not 15 s (rc.27), each a cell each way over
    // Tor. A connection of its that stalls closes 110 to 170 s after, not
    // 65 to 80 (`p2p::provisional::ONION_HOST_PING_INTERVAL`); the session
    // host's links to the racks keep 15 s.
    c.ping = c.ping.with_interval(p2p::provisional::ONION_HOST_PING_INTERVAL);
    c.bootstrap = bootstrap_addrs(params)?;
    c.identity = Identity::Stable(Box::new(stable_identity(params)?));
    finish(c, params)
}

/// Whether the node's own onion watcher owns Tor client restarts: a home
/// Bootstrap's or a rack's service (version 2's ladder). An ordinary home's
/// service doesn't: a Tor whose every dial times out is restarted by the
/// redial plan's suspicion through the connect machine, sooner than the
/// watcher would, and the service moves to the new client.
pub fn onion_owns_tor_restarts(c: &node_api::config::Validated) -> bool {
    c.bootstrap_service || (matches!(plan_of(c), HostPlan::Rack | HostPlan::Devnet) && c.config.p2p.onion_asked())
}

/// Tor goes through Snowflake now: the Tor client's bridges (the ladder's
/// choice), else the holder's configured ones, are Snowflake's.
pub fn over_snowflake(c: &node_api::config::Validated, tor: Option<&p2p::tor::Tor>) -> bool {
    let snowflake = |b: &String| b.trim_start().to_ascii_lowercase().starts_with("snowflake");
    match tor {
        Some(t) => t.settings().bridges.iter().any(snowflake),
        None => c.config.tor.bridges.iter().any(snowflake),
    }
}

/// Builds the host configuration of `params` at start: home (Tor or not),
/// rack, rack behind sentries; a devnet is a rack on loopback.
///
/// # Errors
///
/// A malformed address in `[p2p]`, Tor on (or an onion service asked for)
/// without a Tor client, a devnet whose genesis cannot be read or whose
/// peer ID is not this node's identity.
pub fn host_config(params: &NetParams) -> Result<HostConfig, PortError> {
    let p2p = &params.config.config.p2p;
    let bootstrap = bootstrap_addrs(params)?;
    let mut cfg = match plan(params) {
        HostPlan::HomeTor => {
            let tor = tor_of(params, "a home node with Tor on")?;
            let mut c = HostConfig::home(tor.clone());
            // With two hosts this is the session host: the onion service
            // is the onion host's ([`onion_host_config`]).
            if onion_service_wanted(params) && !two_hosts(&params.config) {
                c = c.with_onion(tor, OnionListen::open(ONION_NICKNAME, ONION_VIRTUAL_PORT));
            }
            // A home Bootstrap (`p2p.bootstrap_service`): it takes inbound
            // connections over its onion service, under the same limits as
            // a rack's, and serves the DHT, so the joiners it serves learn
            // other peers' addresses from it. Its stable identity (below)
            // keeps its onion address and peer ID, which it announces.
            if params.config.bootstrap_service {
                c.kad_server = true;
                // A rack's introductions and handshakes: every joiner it
                // serves introduces itself to it.
                c.max_pending_onion_inbound = p2p::provisional::MAX_PENDING_CONNECTIONS as usize;
                if let p2p::TransportKind::Tor { onion: Some(o), .. } = &mut c.transport {
                    o.intro_rate = p2p::provisional::ONION_INTRO_RATE;
                    o.intro_burst = p2p::provisional::ONION_INTRO_BURST;
                }
                // A rack's admission of new identities: it takes joiners.
                c.new_inbound_peers_per_sec = p2p::provisional::RACK_NEW_INBOUND_PEERS_PER_SEC;
                c.new_inbound_peer_burst = p2p::provisional::RACK_NEW_INBOUND_PEER_BURST;
            }
            c
        }
        HostPlan::HomeWithoutTor => {
            if p2p.onion_asked() {
                return Err(PortError::Invalid("p2p.onion needs Tor".into()));
            }
            HostConfig::home_without_tor()
        }
        HostPlan::HomeViaRelays => {
            return relay_fallback_config(params)?
                .ok_or_else(|| PortError::Invalid("the relay fallback needs p2p.relays".into()));
        }
        HostPlan::Rack => {
            let mut c = HostConfig::rack(rack_identity(params)?, parse_addrs(&p2p.listen, "listen")?);
            c.external_addrs = parse_addrs(&p2p.external, "external")?;
            c.relay_service = p2p.relay_service;
            if p2p.onion_asked() {
                c = c.with_onion(tor_of(params, "p2p.onion")?, OnionListen::open(ONION_NICKNAME, ONION_VIRTUAL_PORT));
            }
            c
        }
        HostPlan::RackBehindSentries => {
            let sentries = parse_addrs(&p2p.sentries, "sentries")?;
            if sentries.iter().any(|s| p2p::peer_of(s).is_none()) {
                return Err(PortError::Invalid("p2p.sentries: each must end in /p2p/<peer id>".into()));
            }
            if p2p.relay_service {
                return Err(PortError::Invalid(
                    "p2p.relay_service: a validator behind sentries relays for no one".into(),
                ));
            }
            let mut c =
                HostConfig::rack_behind_sentries(rack_identity(params)?, sentries, parse_addrs(&p2p.listen, "listen")?);
            c.announce_private_addrs = true;
            return finish(c, params);
        }
        HostPlan::Devnet => return devnet_config(params),
    };
    cfg.bootstrap = bootstrap;
    // With two hosts the stable identity is the onion host's: the session
    // host takes a fresh one every session, whatever `p2p.identity` says,
    // so the two never share a peer ID.
    if let (Mode::Home, IdentityChoice::Stable) = (params.config.config.mode, params.config.identity) {
        if !two_hosts(&params.config) {
            cfg.identity = Identity::Stable(Box::new(stable_identity(params)?));
        }
    }
    finish(cfg, params)
}

fn rack_identity(params: &NetParams) -> Result<Keypair, PortError> {
    match params.config.identity {
        IdentityChoice::Stable => stable_identity(params),
        IdentityChoice::Fresh => Ok(Keypair::generate_ed25519()),
    }
}

fn finish(mut cfg: HostConfig, params: &NetParams) -> Result<HostConfig, PortError> {
    cfg.network_id = params.network.network_id;
    // identify names the release (from 0.1.0-rc.9 on), the same on every
    // machine that runs it, so peers can count each other by release.
    cfg.agent_version = p2p::protocols::agent_version(node_api::RELEASE);
    // A sentry's validators, a validator's sentries: every gossip message,
    // outside the mesh (`[p2p] direct_peers`, rack only).
    cfg.direct_peers = direct_peers(&params.config.config.p2p.direct_peers)?;
    // B114: a Bootstrap raises its inbound cap (`[p2p] max_inbound`); the
    // config wins. Unset, a rack's default (16,384) is held to the most the
    // config may set (`P2P_MAX_INBOUND_MAX`, 32,768), which is above it.
    match params.config.config.p2p.max_inbound {
        Some(n) => cfg.max_inbound = n,
        None => cfg.max_inbound = cfg.max_inbound.min(node_api::config::P2P_MAX_INBOUND_MAX),
    }
    // A WebSocket-over-TLS listen address (`/tls/ws`, a Bootstrap's port
    // 443, B119) takes the node's own self-signed certificate, made once
    // and kept in `p2p/wss/`: dialers check the peer by Noise, not by it.
    if cfg.wss.is_none() && cfg.listen_addrs.iter().any(p2p::wss::is_wss) {
        let dir = wss_dir(params);
        cfg.wss = Some(
            p2p::wss::WssServer::load_or_create(&dir)
                .map_err(|e| PortError::Io(format!("the port-443 listener's certificate: {e}")))?,
        );
    }
    Ok(cfg)
}

/// `[p2p] direct_peers` as peer IDs, each once: an entry is a peer ID or an
/// address ending in `/p2p/<peer id>`, whose address is not dialed.
fn direct_peers(entries: &[String]) -> Result<Vec<PeerId>, PortError> {
    let mut out = Vec::new();
    for e in entries {
        let t = e.trim();
        let peer = if t.starts_with('/') {
            t.parse::<Multiaddr>().ok().and_then(|a| p2p::peer_of(&a))
        } else {
            t.parse::<PeerId>().ok()
        };
        let peer = peer.ok_or_else(|| {
            PortError::Invalid(format!("p2p.direct_peers {e:?}: a peer ID, or an address ending in /p2p/<peer id>"))
        })?;
        if !out.contains(&peer) {
            out.push(peer);
        }
    }
    Ok(out)
}

/// Where a node keeps its WebSocket listener's key and certificate.
pub fn wss_dir(params: &NetParams) -> PathBuf {
    let id = params.data.p2p_identity();
    id.parent().map_or_else(|| params.data.root().join("p2p"), Path::to_path_buf).join("wss")
}

/// A devnet node: a rack with its stable identity, listening on its
/// genesis address on loopback, TCP only, announcing loopback addresses,
/// dialing the genesis's bootstrap nodes.
fn devnet_config(params: &NetParams) -> Result<HostConfig, PortError> {
    let (g, me) = devnet_genesis(params)?;
    let mine = genesis_peer(&g, me)?;
    let key = stable_identity(params)?;
    if key.public().to_peer_id() != mine.peer {
        return Err(PortError::Invalid(format!(
            "devnet node {}: the identity in {} is not the genesis's peer ID",
            g.nodes[me].name,
            params.data.p2p_identity().display()
        )));
    }
    let listen: Multiaddr =
        g.nodes[me].listen.parse().map_err(|e| PortError::Invalid(format!("devnet listen: {e}")))?;
    // And `p2p.listen`'s, beside it: a devnet Bootstrap on port 443 too
    // (the firewall test, B119).
    let mut all = vec![listen];
    all.extend(parse_addrs(&params.config.config.p2p.listen, "listen")?);
    let mut c = HostConfig::rack(key, all);
    c.quic = false;
    c.autonat = false;
    c.dcutr = false;
    c.announce_private_addrs = true;
    c.bootstrap = bootstrap_list(params)?.into_iter().map(|b| b.addr).collect();
    // An onion service too (`devnet init --home`): the devnet's home nodes
    // reach it through Tor.
    if params.config.config.p2p.onion_asked() {
        c = c.with_onion(tor_of(params, "p2p.onion")?, OnionListen::open(ONION_NICKNAME, ONION_VIRTUAL_PORT));
    }
    // A Signer behind Sentries, as 6529's run (`p2p.sentries`, each a devnet
    // node's address with its peer ID): it talks to them alone.
    let sentries = parse_addrs(&params.config.config.p2p.sentries, "sentries")?;
    if !sentries.is_empty() {
        if sentries.iter().any(|s| p2p::peer_of(s).is_none()) {
            return Err(PortError::Invalid("p2p.sentries: each must end in /p2p/<peer id>".into()));
        }
        c = c.with_sentries(sentries);
    }
    finish(c, params)
}

/// The home node's configuration once Tor could not connect: through the
/// configured relays (`p2p.relays`), which see the node's IP address; `None`
/// when no relay is configured (the node keeps trying Tor).
///
/// # Errors
///
/// A malformed relay address.
pub fn relay_fallback_config(params: &NetParams) -> Result<Option<HostConfig>, PortError> {
    let p2p = &params.config.config.p2p;
    if params.config.config.mode != Mode::Home || p2p.relays.is_empty() {
        return Ok(None);
    }
    let relays = parse_addrs(&p2p.relays, "relays")?;
    if relays.iter().any(|r| p2p::peer_of(r).is_none()) {
        return Err(PortError::Invalid("p2p.relays: each must end in /p2p/<peer id>".into()));
    }
    let mut c = HostConfig::home_via_relays(relays);
    c.bootstrap = bootstrap_addrs(params)?;
    // Only a stable identity asked for by name: a home Bootstrap's is for
    // its onion service, which the relays do not carry, and the relays see
    // this machine's IP address. With two hosts never: the stable identity
    // is the onion host's, and this is the session host.
    if p2p.identity == Some(IdentityChoice::Stable) && !two_hosts(&params.config) {
        c.identity = Identity::Stable(Box::new(stable_identity(params)?));
    }
    finish(c, params).map(Some)
}

/// The configuration of a home node with Tor on, on a network where the
/// holder chose to connect without Tor (B119, [`crate::without_tor`]): as
/// with Tor off (outbound only, no listening address, no onion service),
/// dialing the release's machines by their IP addresses, and on a devnet
/// the bootstrap entries that are not onion addresses. A fresh identity
/// unless `p2p.identity = "stable"` asks for one by name: a home
/// Bootstrap's stable identity is for its onion service, which does not
/// run here, and peers see this network's IP address.
///
/// # Errors
///
/// A malformed bootstrap entry; a devnet genesis that cannot be read.
pub fn without_tor_config(params: &NetParams) -> Result<HostConfig, PortError> {
    let mut c = HostConfig::home_without_tor();
    c.bootstrap = bootstrap_addrs_for(params, HostPlan::HomeWithoutTor)?
        .into_iter()
        .filter(|a| !p2p::onion::is_onion(a))
        .collect();
    // Port 443 over WebSocket and TLS first: such a network often lets only
    // HTTPS out, and that is what these look like.
    c.bootstrap.sort_by_key(|a| !p2p::wss::is_wss(a));
    // With two hosts never: the stable identity is the onion host's, and
    // this is the session host.
    if params.config.config.p2p.identity == Some(IdentityChoice::Stable) && !two_hosts(&params.config) {
        c.identity = Identity::Stable(Box::new(stable_identity(params)?));
    }
    finish(c, params)
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::config::{Config, DevnetSection};
    use node_api::{DataDir, ManualClock, NetworkParams};
    use std::sync::Arc;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("node-net-hosts-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn params(cfg: Config, dir: &Path) -> NetParams {
        let mut cfg = cfg;
        // node-api: Config::defaults leaves format 0 (reported).
        cfg.format = node_api::config::CONFIG_FORMAT;
        let network = match cfg.network {
            NetworkChoice::Mainnet => NetworkParams::mainnet(),
            NetworkChoice::Devnet => NetworkParams::devnet("unit").unwrap(),
        };
        NetParams {
            network,
            config: cfg.validate().unwrap(),
            data: DataDir::new(dir),
            clock: Arc::new(ManualClock::at(20_745 * 86_400)),
            tor: None,
        }
    }

    /// The status shows Tor's state exactly where the host goes over Tor:
    /// at home with Tor on, and a rack (a devnet's too) with an onion
    /// service; not a rack behind sentries, nor one whose Tor serves only
    /// its outbound calls (integration lane, rc.11: a devnet Bootstrap with
    /// an onion service said OFF).
    #[test]
    fn the_status_shows_tor_where_the_host_goes_over_it() {
        let dir = tmp("uses-tor");
        let check = |mut cfg: Config, onion: bool, sentries: bool, devnet: bool, tor: bool| {
            cfg.tor.enabled = Some(tor);
            cfg.p2p.onion = onion;
            if sentries {
                cfg.p2p.sentries =
                    vec![format!("/ip4/192.0.2.9/tcp/4001/p2p/{}", Keypair::generate_ed25519().public().to_peer_id())];
            }
            if devnet {
                cfg.network = NetworkChoice::Devnet;
                cfg.devnet = Some(DevnetSection {
                    genesis: "../devnet.toml".into(),
                    node_index: 1,
                    faults: Default::default(),
                    history_from_network: false,
                    switch_day: None,
                    eth_horizon_ms: None,
                    ethereum: None,
                });
            }
            let p = params(cfg, &dir);
            host_uses_tor(&p.config)
        };
        assert!(check(Config::defaults(Mode::Home), false, false, false, true));
        assert!(!check(Config::defaults(Mode::Home), false, false, false, false));
        assert!(check(Config::defaults(Mode::Rack), true, false, false, true));
        assert!(!check(Config::defaults(Mode::Rack), false, false, false, true), "Tor for the outbound calls only");
        assert!(!check(Config::defaults(Mode::Rack), true, true, false, true), "behind sentries: no onion service");
        assert!(check(Config::defaults(Mode::Rack), true, false, true, true), "a devnet Bootstrap with an onion");
        assert!(check(Config::defaults(Mode::Home), false, false, true, true), "a devnet home node");
        assert!(!check(Config::defaults(Mode::Rack), false, false, true, true));
    }

    /// The peer-to-peer release's item (a): "Accept connections through
    /// Tor" is on by default at home with Tor, off with `p2p.onion = false`
    /// and while Tor goes through Snowflake; a home Bootstrap always has
    /// one; a rack only with `p2p.onion = true`; none without Tor.
    #[test]
    fn an_onion_service_is_on_by_default_at_home_with_tor() {
        let dir = tmp("wanted");
        let wanted = |mode: Mode, tor: bool, accept: Option<bool>, onion: bool, bridges: &[&str]| {
            let mut cfg = Config::defaults(mode);
            cfg.tor.enabled = Some(tor);
            cfg.p2p.accept_tor = accept;
            cfg.p2p.onion = onion;
            cfg.tor.bridges = bridges.iter().map(|b| b.to_string()).collect();
            onion_service_wanted(&params(cfg, &dir))
        };
        assert!(wanted(Mode::Home, true, None, false, &[]), "on by default at home");
        assert!(wanted(Mode::Home, true, Some(true), false, &[]));
        assert!(!wanted(Mode::Home, true, Some(false), false, &[]), "the holder turned it off");
        assert!(!wanted(Mode::Home, true, Some(false), true, &[]), "onion = true doesn't overrule it at home");
        let snowflake = "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72";
        let obfs4 = "obfs4 192.0.2.4:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=x iat-mode=0";
        assert!(!wanted(Mode::Home, true, None, false, &[snowflake]), "outbound only over Snowflake");
        assert!(wanted(Mode::Home, true, None, false, &[obfs4]), "other bridges are fine");
        assert!(!wanted(Mode::Home, false, None, false, &[]), "none without Tor");
        assert!(!wanted(Mode::Rack, true, None, false, &[]), "a rack only when asked");
        assert!(wanted(Mode::Rack, true, None, true, &[]));
        assert_eq!(Config::defaults(Mode::Home).p2p.accept_tor, None, "a new configuration says nothing");
        // Written only when the holder changes it: never by default, so an
        // earlier release (which refuses unknown keys) still reads the file
        // after a go-back.
        assert!(!Config::defaults(Mode::Home).to_toml().contains("accept_tor"));
        let mut off = Config::defaults(Mode::Home);
        off.p2p.accept_tor = Some(false);
        assert!(off.to_toml().contains("accept_tor = false"));
        // Who restarts a stuck Tor: an ordinary home's service leaves it to
        // the redial plan and the connect machine; a rack's watcher owns it.
        let owns = |mode: Mode, onion: bool| {
            let mut cfg = Config::defaults(mode);
            cfg.tor.enabled = Some(true);
            cfg.p2p.onion = onion;
            onion_owns_tor_restarts(&params(cfg, &dir).config)
        };
        assert!(!owns(Mode::Home, false), "a home's service leaves stuck Tor to the connect machine");
        assert!(!owns(Mode::Home, true));
        assert!(owns(Mode::Rack, true));
        assert!(!owns(Mode::Rack, false));
        // A file an earlier release wrote says `onion = false` at home,
        // which was never the holder's choice: the service is on.
        let earlier = Config::parse("mode = \"home\"\n[tor]\nenabled = true\n[p2p]\nonion = false\n").unwrap();
        assert!(onion_service_wanted(&params(earlier, &dir)), "an earlier release's file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn peer_addr(ip: &str, port: u16) -> (PeerId, String) {
        let p = Keypair::generate_ed25519().public().to_peer_id();
        (p, format!("/ip4/{ip}/tcp/{port}/p2p/{p}"))
    }

    #[test]
    fn bootstrap_entries_name_their_operator() {
        let (p, a) = peer_addr("192.0.2.10", 4001);
        let b = parse_bootstrap(&format!("op-a.example_1={a}")).unwrap();
        assert_eq!((b.operator.as_str(), b.peer), ("op-a.example_1", p));
        let bare = parse_bootstrap(&a).unwrap();
        assert_eq!(bare.operator, format!("peer:{p}"));
        assert!(parse_bootstrap("op=/ip4/192.0.2.10/tcp/4001").is_err(), "no peer ID");
        assert!(parse_bootstrap(&format!("={a}")).is_err());
        assert!(parse_bootstrap(&format!("  ={a}")).is_err());
        assert!(parse_bootstrap("op=not an address").is_err());
        // The holder's own words are kept (subject round 2: "a friend" was
        // saved as "a-friend", and "a friend's validator" was refused).
        for (raw, kept) in [
            ("a friend's validator", "a friend's validator"),
            ("  a   friend  ", "a friend"),
            ("Zoë · Lisboa", "Zoë · Lisboa"),
            ("AC/DC", "AC/DC"),
            ("tab\there", "tab here"),
            ("op-a.example_1", "op-a.example_1"),
        ] {
            let b = parse_bootstrap(&format!("{raw}={a}")).unwrap();
            assert_eq!(b.operator, kept, "{raw:?}");
            assert_eq!(operator_name(raw).as_deref(), Some(kept));
        }
        let long = "é".repeat(OPERATOR_NAME_MAX);
        assert_eq!(parse_bootstrap(&format!("{long}={a}")).unwrap().operator, long, "64 characters, not bytes");
        for bad in
            [String::new(), "   ".into(), "x".repeat(65), "bell\u{7}".into(), "peer:12D3KooW".into(), "/x".into()]
        {
            assert_eq!(operator_name(&bad), None, "{bad:?}");
        }
        // A name with '=' ends at it, so the rest is no address.
        assert!(parse_bootstrap(&format!("a=b={a}")).is_err());
        assert!(parse_bootstrap(&format!("bell\u{7}={a}")).is_err());
        assert!(parse_bootstrap(&format!("peer:x={a}")).is_err());
    }

    /// B114: `[p2p] max_inbound` reaches the host and wins. Unset, a rack
    /// takes its default, 16,384, within the most the config may set
    /// (`P2P_MAX_INBOUND_MAX`, 32,768).
    #[test]
    fn the_inbound_cap_comes_from_the_config() {
        let dir = tmp("cap");
        let mut cfg = Config::defaults(Mode::Rack);
        let rack = p2p::provisional::RACK_MAX_INBOUND_CONNECTIONS;
        assert_eq!(
            host_config(&params(cfg.clone(), &dir)).unwrap().max_inbound,
            rack.min(node_api::config::P2P_MAX_INBOUND_MAX)
        );
        cfg.p2p.max_inbound = Some(512);
        assert_eq!(host_config(&params(cfg, &dir)).unwrap().max_inbound, 512, "the config wins");
    }

    /// identify names the release on every plan: a rack, one behind
    /// sentries, and at home without Tor (the plans that need no Tor
    /// client here).
    #[test]
    fn identify_names_the_release() {
        let dir = tmp("agent");
        let want = format!("6529-validator/{}", node_api::RELEASE);
        let mut rack = Config::defaults(Mode::Rack);
        assert_eq!(host_config(&params(rack.clone(), &dir)).unwrap().agent_version, want);
        let (_, sentry) = peer_addr("192.0.2.10", 4001);
        rack.p2p.sentries = vec![sentry];
        assert_eq!(host_config(&params(rack, &dir)).unwrap().agent_version, want);
        let mut home = Config::defaults(Mode::Home);
        home.tor.enabled = Some(false);
        assert_eq!(host_config(&params(home, &dir)).unwrap().agent_version, want);
    }

    /// `[p2p] direct_peers` reaches the host as peer IDs, each once; none
    /// by default. Behind sentries, its sentries.
    #[test]
    fn direct_peers_come_from_the_config() {
        let dir = tmp("direct");
        let mut cfg = Config::defaults(Mode::Rack);
        assert!(host_config(&params(cfg.clone(), &dir)).unwrap().direct_peers.is_empty());
        let (a, a_at) = peer_addr("192.0.2.10", 4001);
        let (b, _) = peer_addr("192.0.2.11", 4001);
        cfg.p2p.direct_peers = vec![a_at.clone(), b.to_string(), format!(" {a} ")];
        assert_eq!(host_config(&params(cfg.clone(), &dir)).unwrap().direct_peers, vec![a, b]);
        cfg.p2p.sentries = vec![a_at];
        cfg.p2p.direct_peers = vec![a.to_string()];
        let behind = host_config(&params(cfg.clone(), &dir)).unwrap();
        assert_eq!((behind.direct_peers, behind.allowed_peers), (vec![a], Some(vec![a])));
        // The shape of a peer ID (node-api's check), but none.
        cfg.p2p.sentries = vec![];
        cfg.p2p.direct_peers = vec!["z".repeat(46)];
        let e = host_config(&params(cfg, &dir)).unwrap_err();
        assert!(matches!(&e, PortError::Invalid(m) if m.starts_with("p2p.direct_peers \"zzz")), "{e:?}");
    }

    #[test]
    fn the_bootstrap_list_adds_or_replaces_and_drops_duplicates() {
        let dir = tmp("list");
        let (_, a) = peer_addr("192.0.2.10", 4001);
        let (_, b) = peer_addr("198.51.100.4", 4001);
        let mut cfg = Config::defaults(Mode::Rack);
        cfg.p2p.bootstrap = vec![format!("x={a}"), format!("y={b}"), format!("z={a}")];
        let list = bootstrap_list(&params(cfg.clone(), &dir)).unwrap();
        // The release's machines first, unnamed (each its own, by peer ID),
        // then the added.
        let ops: Vec<&str> = list.iter().map(|b| b.operator.as_str()).collect();
        let p = params(cfg.clone(), &dir);
        let n = release_machines(&p, plan(&p)).unwrap().len();
        assert_eq!(n, 7);
        assert!(ops[..n].iter().all(|o| o.starts_with("peer:")), "{ops:?}");
        assert_eq!(ops[n..], ["x", "y"]);
        // Each added peer is dialed once, by its first entry.
        let dialed = bootstrap_addrs(&params(cfg.clone(), &dir)).unwrap();
        assert_eq!(dialed[dialed.len() - 2..], [list[n].addr.clone(), list[n + 1].addr.clone()]);
        cfg.p2p.replace_bootstrap = true;
        assert_eq!(bootstrap_list(&params(cfg.clone(), &dir)).unwrap().len(), 2);
        assert_eq!(bootstrap_addrs(&params(cfg.clone(), &dir)).unwrap().len(), 2, "the release's addresses neither");
        cfg.p2p.bootstrap.push("garbage".into());
        assert!(bootstrap_list(&params(cfg, &dir)).is_err());
    }

    fn onion(a: &Multiaddr) -> bool {
        p2p::onion::is_onion(a)
    }

    /// rc.5's known issue 1: a node without Tor reached no built-in peer. It
    /// dials the release's machines by their IP addresses, TCP and QUIC, and
    /// lists each by its TCP address. (Up to rc.12 the first machine had an
    /// onion address only, listed as out of its reach and not dialed.)
    #[test]
    fn without_tor_the_release_machines_are_dialed_by_ip_address() {
        let dir = tmp("no-tor");
        let mut home = Config::defaults(Mode::Home);
        home.tor.enabled = Some(false);
        for (cfg, plan_is) in [(Config::defaults(Mode::Rack), HostPlan::Rack), (home, HostPlan::HomeWithoutTor)] {
            let p = params(cfg, &dir);
            assert_eq!(plan(&p), plan_is);
            let list = bootstrap_list(&p).unwrap();
            assert_eq!(list.len(), 7, "one entry a machine");
            for b in &list {
                assert!(b.addr.to_string().starts_with("/ip4/") && b.addr.to_string().contains("/tcp/4001/p2p/"));
            }
            let dialed = host_config(&p).unwrap().bootstrap;
            assert_eq!(dialed, bootstrap_addrs(&p).unwrap());
            assert_eq!(dialed.len(), 28, "seven machines, TCP and QUIC on 4001 and 443: {dialed:?}");
            assert!(dialed.iter().all(|a| !onion(a)), "no onion address without Tor: {dialed:?}");
            for b in &list {
                let theirs: Vec<String> =
                    dialed.iter().filter(|a| p2p::peer_of(a) == Some(b.peer)).map(ToString::to_string).collect();
                assert_eq!(theirs.len(), 4, "{theirs:?}");
                assert!(theirs[0].contains("/tcp/4001/") && theirs[1].contains("/udp/4001/quic-v1/"), "{theirs:?}");
                // B119: and on port 443, over WebSocket and TLS, and QUIC.
                assert!(
                    theirs[2].contains("/tcp/443/tls/ws/") && theirs[3].contains("/udp/443/quic-v1/"),
                    "{theirs:?}"
                );
            }
            // Every address the node dials is one of the release's, as written.
            assert!(dialed.iter().all(|a| RELEASE_BOOTSTRAP.contains(&a.to_string().as_str())));
        }
        // A rack with an onion service has a Tor client: it dials the onion
        // addresses too, after the direct ones.
        let mut rack = Config::defaults(Mode::Rack);
        rack.p2p.onion = true;
        let p = params(rack, &dir);
        let dialed = bootstrap_addrs(&p).unwrap();
        assert_eq!(dialed.len(), RELEASE_BOOTSTRAP.len());
        assert!(dialed[..4].iter().all(|a| !onion(a)) && onion(&dialed[4]), "direct first: {dialed:?}");
        assert!(bootstrap_list(&p).unwrap().iter().all(|b| !onion(&b.addr)), "listed by a direct address");
    }

    /// B119: a home node with Tor on, on a network where the holder chose to
    /// connect without Tor, runs as one with Tor off: no Tor in its
    /// transport, the release's machines by their IP addresses, no onion
    /// address dialed, a fresh identity unless one is asked for by name.
    #[test]
    fn without_tor_on_one_network_a_home_node_runs_as_with_tor_off() {
        let dir = tmp("without-tor-here");
        let mut cfg = Config::defaults(Mode::Home);
        cfg.p2p.bootstrap = vec![
            format!("/onion3/{}:6529/p2p/{}", "a".repeat(56), Keypair::generate_ed25519().public().to_peer_id()),
            peer_addr("198.51.100.9", 4001).1,
        ];
        let p = params(cfg.clone(), &dir);
        assert_eq!(plan(&p), HostPlan::HomeTor);
        let c = without_tor_config(&p).unwrap();
        assert!(matches!(c.transport, p2p::TransportKind::Clearnet), "{:?}", c.transport);
        assert!(c.listen_addrs.is_empty());
        assert!(c.bootstrap.iter().all(|a| !onion(a)), "{:?}", c.bootstrap);
        assert_eq!(
            c.bootstrap.len(),
            29,
            "seven machines by TCP and QUIC on two ports, and the added one: {:?}",
            c.bootstrap
        );
        // Port 443 over WebSocket and TLS first (B119).
        assert!(c.bootstrap[..7].iter().all(p2p::wss::is_wss), "{:?}", c.bootstrap);
        assert!(c.bootstrap[7..].iter().all(|a| !p2p::wss::is_wss(a)));
        assert!(c.bootstrap.iter().any(|a| a.to_string().starts_with("/ip4/198.51.100.9/")));
        assert!(matches!(c.identity, Identity::FreshPerSession));
        assert_eq!(c.network_id, p.network.network_id);
        // Asked for by name: still fresh, for this is a home with two hosts
        // and the stable identity is its onion host's (the peer-to-peer
        // release). A home Bootstrap, with one host, takes it.
        cfg.p2p.identity = Some(IdentityChoice::Stable);
        assert!(matches!(without_tor_config(&params(cfg.clone(), &dir)).unwrap().identity, Identity::FreshPerSession));
        cfg.p2p.bootstrap_service = true;
        assert!(matches!(without_tor_config(&params(cfg, &dir)).unwrap().identity, Identity::Stable(_)));
    }

    /// B119: a rack listening on port 443 over WebSocket and TLS beside port
    /// 4001 gets its own self-signed certificate, made once and kept.
    #[test]
    fn a_rack_listening_on_wss_keeps_its_certificate() {
        let dir = tmp("rack-wss");
        let mut cfg = Config::defaults(Mode::Rack);
        cfg.p2p.listen = vec![
            "/ip4/0.0.0.0/tcp/4001".into(),
            "/ip4/0.0.0.0/udp/4001/quic-v1".into(),
            "/ip4/0.0.0.0/tcp/443/tls/ws".into(),
        ];
        let p = params(cfg.clone(), &dir);
        let c = host_config(&p).unwrap();
        assert_eq!(c.listen_addrs.len(), 3);
        let first = c.wss.expect("a certificate for the /tls/ws listener").cert_der().to_vec();
        assert!(wss_dir(&p).join(p2p::wss::CERT_FILE).exists());
        let again = host_config(&p).unwrap().wss.unwrap().cert_der().to_vec();
        assert_eq!(first, again, "the same certificate after a restart");
        cfg.p2p.listen.pop();
        assert!(host_config(&params(cfg, &dir)).unwrap().wss.is_none(), "none without such a listener");
    }

    /// With Tor on, a home node dials the release's machines by their onion
    /// addresses only, as before rc.6: no IP address of theirs reaches its
    /// host, which runs the Tor transport alone (no clearnet stack, so
    /// nothing leaves outside Tor). Through relays (Tor blocked), the same
    /// seven machines, each reached through a relay by its peer ID.
    #[test]
    fn with_tor_the_release_machines_are_dialed_by_onion_address_only() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let _in = rt.enter();
        let dir = tmp("tor-on");
        let mut ts = p2p::tor::TorSettings::in_dir(dir.join("tor"));
        ts.trust_all_file_permissions = true;
        ts.bridges = vec!["127.0.0.1:1 0123456789ABCDEF0123456789ABCDEF01234567".into()];
        let mut cfg = Config::defaults(Mode::Home);
        cfg.p2p.relays = vec![peer_addr("192.0.2.7", 4001).1];
        let mut p = params(cfg, &dir);
        p.tor = Some(p2p::tor::Tor::new(&ts).unwrap());
        assert_eq!(plan(&p), HostPlan::HomeTor);
        let c = host_config(&p).unwrap();
        assert!(matches!(c.transport, p2p::TransportKind::Tor { .. }), "every connection through Tor");
        assert_eq!(c.bootstrap.len(), 7, "{:?}", c.bootstrap);
        assert!(c.bootstrap.iter().all(onion), "onion addresses only: {:?}", c.bootstrap);
        assert!(bootstrap_list(&p).unwrap().iter().all(|b| onion(&b.addr)));
        let relayed = relay_fallback_config(&p).unwrap().unwrap();
        assert_eq!(relayed.bootstrap, c.bootstrap, "the relays carry them by peer ID");
    }

    #[test]
    fn rack_configs_keep_their_identity_and_take_the_network_id() {
        let dir = tmp("rack");
        let mut cfg = Config::defaults(Mode::Rack);
        cfg.p2p.listen = vec!["/ip4/0.0.0.0/tcp/4001".into()];
        cfg.p2p.external = vec!["/ip4/203.0.113.5/tcp/4001".into()];
        cfg.p2p.relay_service = true;
        let p = params(cfg.clone(), &dir);
        assert_eq!(plan(&p), HostPlan::Rack);
        let c = host_config(&p).unwrap();
        assert_eq!(c.network_id, NetworkParams::mainnet().network_id);
        assert!(c.relay_service && c.kad_server && c.quic);
        assert_eq!(c.external_addrs.len(), 1);
        let Identity::Stable(k1) = &c.identity else { panic!("a rack keeps its identity") };
        let Identity::Stable(k2) = host_config(&p).unwrap().identity else { panic!() };
        assert_eq!(k1.public().to_peer_id(), k2.public().to_peer_id(), "kept in the data directory");
        assert!(dir.join("p2p").join("identity.key").exists());
        // An onion service needs Tor.
        cfg.p2p.onion = true;
        assert!(host_config(&params(cfg, &dir)).is_err());
    }

    #[test]
    fn a_rack_behind_sentries_talks_to_them_only() {
        let dir = tmp("sentries");
        let (s, a) = peer_addr("10.0.0.2", 4001);
        let mut cfg = Config::defaults(Mode::Rack);
        cfg.p2p.sentries = vec![a];
        cfg.p2p.bootstrap = vec![peer_addr("192.0.2.10", 4001).1];
        let p = params(cfg.clone(), &dir);
        assert_eq!(plan(&p), HostPlan::RackBehindSentries);
        let c = host_config(&p).unwrap();
        assert_eq!(c.allowed_peers, Some(vec![s]));
        assert_eq!(c.bootstrap.len(), 1, "the sentries, not the bootstrap list");
        assert!(!c.kademlia && !c.relay_service);
        cfg.p2p.sentries = vec!["/ip4/10.0.0.2/tcp/4001".into()];
        assert!(host_config(&params(cfg, &dir)).is_err());
    }

    /// B63, a home Bootstrap over Tor (`p2p.bootstrap_service`): it listens
    /// on its onion service and nowhere else, serves the DHT, keeps one peer
    /// ID across restarts (the identity file), and takes inbound
    /// connections under the same limits as a rack; off again, it is an
    /// ordinary home node with a fresh identity each session, and on again
    /// it has its old peer ID back.
    #[test]
    fn a_home_bootstrap_keeps_its_identity_serves_its_onion_and_the_dht() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let _in = rt.enter();
        let dir = tmp("home-bootstrap");
        let mut ts = p2p::tor::TorSettings::in_dir(dir.join("tor"));
        ts.trust_all_file_permissions = true;
        ts.bridges = vec!["127.0.0.1:1 0123456789ABCDEF0123456789ABCDEF01234567".into()];
        let tor = p2p::tor::Tor::new(&ts).unwrap();
        let with = |on: bool| {
            let mut cfg = Config::defaults(Mode::Home);
            cfg.p2p.bootstrap_service = on;
            let mut p = params(cfg, &dir);
            p.tor = Some(tor.clone());
            host_config(&p).unwrap()
        };
        let peer = |c: &HostConfig| match &c.identity {
            Identity::Stable(k) => Some(k.public().to_peer_id()),
            Identity::FreshPerSession => None,
        };
        let a = with(true);
        assert!(matches!(&a.transport, p2p::TransportKind::Tor { onion: Some(o), .. } if o.nickname == ONION_NICKNAME
            && o.port == ONION_VIRTUAL_PORT && o.authorized_clients.is_empty()));
        assert!(a.listen_addrs.is_empty() && a.external_addrs.is_empty(), "no clearnet address at home");
        assert!(a.kad_server && !a.relay_service && !a.dcutr && !a.autonat);
        // A rack's introductions and handshakes through its service, not a
        // home's.
        assert_eq!(a.max_pending_onion_inbound, p2p::provisional::MAX_PENDING_CONNECTIONS as usize);
        assert!(matches!(&a.transport, p2p::TransportKind::Tor { onion: Some(o), .. }
            if o.intro_burst == p2p::provisional::ONION_INTRO_BURST && o.intro_rate == p2p::provisional::ONION_INTRO_RATE));
        assert!(a.announces_addresses(), "it announces its onion address");
        let id = peer(&a).expect("a stable identity");
        assert!(params_dir_identity(&dir).exists());
        // A restart: the same peer ID.
        assert_eq!(peer(&with(true)), Some(id));
        // The inbound limits a rack has.
        let rack = HostConfig::rack(Keypair::generate_ed25519(), vec![]);
        assert_eq!(
            (a.new_inbound_peers_per_sec, a.new_inbound_peer_burst, a.request_buffer, a.max_pending_request_bytes),
            (
                rack.new_inbound_peers_per_sec,
                rack.new_inbound_peer_burst,
                rack.request_buffer,
                rack.max_pending_request_bytes
            )
        );
        assert_eq!(
            (a.answer_bytes_pinned_per_peer, a.answer_bytes_pinned, a.answer_bytes_per_sec_per_peer, a.request_timeout),
            (
                rack.answer_bytes_pinned_per_peer,
                rack.answer_bytes_pinned,
                rack.answer_bytes_per_sec_per_peer,
                rack.request_timeout
            )
        );
        // Off: an ordinary home with two hosts (the peer-to-peer release).
        // Its session host: a fresh identity, no DHT, and no onion service.
        let b = with(false);
        assert_eq!(peer(&b), None);
        assert!(matches!(&b.transport, p2p::TransportKind::Tor { onion: None, .. }));
        assert!(!b.kad_server && !b.announces_addresses());
        // Its onion host: the onion service (a home's limits) and the stable
        // identity, the same as the Bootstrap's; no DHT.
        let mut cfg = Config::defaults(Mode::Home);
        cfg.p2p.bootstrap_service = false;
        let mut p = params(cfg, &dir);
        p.tor = Some(tor.clone());
        assert!(two_hosts(&p.config) && onion_host_wanted(&p.config));
        let o = onion_host_config(&p).unwrap();
        assert!(matches!(&o.transport, p2p::TransportKind::Tor { onion: Some(s), .. } if s.nickname == ONION_NICKNAME
            && s.intro_burst == p2p::provisional::HOME_ONION_INTRO_BURST
            && s.intro_rate == p2p::provisional::HOME_ONION_INTRO_RATE));
        assert_eq!(
            (o.new_inbound_peers_per_sec, o.new_inbound_peer_burst),
            (p2p::provisional::NEW_INBOUND_PEERS_PER_SEC, p2p::provisional::NEW_INBOUND_PEER_BURST)
        );
        assert_ne!(o.max_pending_onion_inbound, p2p::provisional::MAX_PENDING_CONNECTIONS as usize);
        assert!(!o.kad_server);
        assert_eq!(peer(&o), Some(id));
        // Over Tor (rc.27): the onion host pings every minute, the session
        // host, which carries the home's own votes and blocks to the racks,
        // every 15 s; both ask identify every 30 minutes, and rest the delay
        // probe below their floors' share.
        use p2p::provisional::{
            HOME_TOR_PROBE_BUSY_FOR, ONION_HOST_PING_INTERVAL, PING_INTERVAL, TOR_IDENTIFY_INTERVAL,
        };
        assert_eq!((o.ping.interval(), b.ping.interval()), (ONION_HOST_PING_INTERVAL, PING_INTERVAL));
        assert_eq!(
            (o.identify_interval, b.identify_interval),
            (Some(TOR_IDENTIFY_INTERVAL), Some(TOR_IDENTIFY_INTERVAL))
        );
        assert_eq!((o.probe.tor.busy_for, b.probe.tor.busy_for), (HOME_TOR_PROBE_BUSY_FOR, HOME_TOR_PROBE_BUSY_FOR));
        // The values pinned (until rc.26: 15 s for both hosts' pings, 5
        // minutes for identify, the probe on any send).
        let secs = std::time::Duration::from_secs;
        assert_eq!((ONION_HOST_PING_INTERVAL, PING_INTERVAL, TOR_IDENTIFY_INTERVAL), (secs(60), secs(15), secs(1800)));
        assert_eq!(HOME_TOR_PROBE_BUSY_FOR, secs(5));
        // "Accept connections through Tor" off: no onion host wanted.
        p.config.config.p2p.accept_tor = Some(false);
        assert!(two_hosts(&p.config) && !onion_host_wanted(&p.config));
        // On again: its old peer ID, which others added.
        assert_eq!(peer(&with(true)), Some(id));
        // A Bootstrap runs one host, so no onion host of its own.
        let mut cfg = Config::defaults(Mode::Home);
        cfg.p2p.bootstrap_service = true;
        let mut p = params(cfg, &dir);
        p.tor = Some(tor.clone());
        assert!(!two_hosts(&p.config));
        assert!(onion_host_config(&p).is_err());
    }

    /// A home with two hosts and `p2p.identity = "stable"`: the stable
    /// identity is the onion host's alone. The session host takes a fresh
    /// one through Tor, without Tor and through the relays, so the two never
    /// share a peer ID.
    #[test]
    fn the_session_host_never_takes_the_stable_identity() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let _in = rt.enter();
        let dir = tmp("two-hosts-identity");
        let mut ts = p2p::tor::TorSettings::in_dir(dir.join("tor"));
        ts.trust_all_file_permissions = true;
        ts.bridges = vec!["127.0.0.1:1 0123456789ABCDEF0123456789ABCDEF01234567".into()];
        let tor = p2p::tor::Tor::new(&ts).unwrap();
        let mut cfg = Config::defaults(Mode::Home);
        cfg.p2p.identity = Some(IdentityChoice::Stable);
        cfg.p2p.relays =
            vec![format!("/ip4/192.0.2.7/tcp/4001/p2p/{}", Keypair::generate_ed25519().public().to_peer_id())];
        let mut p = params(cfg, &dir);
        p.tor = Some(tor);
        assert!(two_hosts(&p.config));
        let fresh = |c: &HostConfig| matches!(c.identity, Identity::FreshPerSession);
        assert!(fresh(&host_config(&p).unwrap()), "through Tor");
        assert!(fresh(&without_tor_config(&p).unwrap()), "without Tor");
        assert!(fresh(&relay_fallback_config(&p).unwrap().unwrap()), "through the relays");
        assert!(matches!(onion_host_config(&p).unwrap().identity, Identity::Stable(_)), "the onion host's");
    }

    fn params_dir_identity(dir: &Path) -> PathBuf {
        DataDir::new(dir).p2p_identity()
    }

    #[test]
    fn home_without_tor_warns_and_home_with_tor_needs_the_client() {
        let dir = tmp("home");
        let mut cfg = Config::defaults(Mode::Home);
        let p = params(cfg.clone(), &dir);
        assert_eq!(plan(&p), HostPlan::HomeTor);
        assert!(host_config(&p).is_err(), "Tor on and no Tor client");
        cfg.tor.enabled = Some(false);
        let p = params(cfg.clone(), &dir);
        assert_eq!(plan(&p), HostPlan::HomeWithoutTor);
        let c = host_config(&p).unwrap();
        assert!(matches!(c.identity, Identity::FreshPerSession));
        assert!(c.listen_addrs.is_empty() && !c.kad_server && !c.dcutr && !c.autonat);
        assert!(relay_fallback_config(&p).unwrap().is_none(), "no relays configured");
        let (_, r) = peer_addr("192.0.2.7", 4001);
        cfg.p2p.relays = vec![r];
        let fallback = relay_fallback_config(&params(cfg.clone(), &dir)).unwrap().unwrap();
        assert_eq!(fallback.transport.relays().len(), 1);
        assert_eq!(fallback.network_id, NetworkParams::mainnet().network_id);
        // A home Bootstrap whose Tor is blocked: through the relays, which
        // see its IP address, with a fresh identity, not the onion one.
        let mut boot = cfg.clone();
        boot.p2p.bootstrap_service = true;
        boot.tor.enabled = Some(true);
        let fallback = relay_fallback_config(&params(boot, &dir)).unwrap().unwrap();
        assert!(matches!(fallback.identity, Identity::FreshPerSession));
        assert!(!fallback.kad_server && fallback.listen_addrs.is_empty());
        cfg.p2p.identity = Some(IdentityChoice::Stable);
        let fallback = relay_fallback_config(&params(cfg.clone(), &dir)).unwrap().unwrap();
        assert!(matches!(fallback.identity, Identity::Stable(_)), "asked for by name");
        assert!(matches!(host_config(&params(cfg, &dir)).unwrap().identity, Identity::Stable(_)));
    }

    #[test]
    fn devnet_nodes_listen_on_their_genesis_address_and_dial_its_bootstrap_nodes() {
        let dir = tmp("devnet");
        let keys: Vec<Keypair> = (0..3).map(|_| Keypair::generate_ed25519()).collect();
        let nodes: String = keys
            .iter()
            .enumerate()
            .map(|(i, k)| {
                format!(
                    "[[nodes]]\nname = \"node-{i}\"\nlisten = \"/ip4/127.0.0.1/tcp/{}\"\npeer_id = \"{}\"\nui_bind = \"127.0.0.1:{}\"\nbootstrap = {}\n\n",
                    47_000 + i,
                    k.public().to_peer_id(),
                    46_000 + i,
                    i == 0
                )
            })
            .collect();
        let genesis = format!(
            "format = 1\nname = \"unit\"\nepoch_real_unix_ms = 1000000\nfirst_day = 20745\nlast_day = 20748\ncycle_seconds = 120\n\n[bundles]\nkind = \"synthetic\"\nseed = 6529\n\n[[identities]]\nwallets = [\"0x1111111111111111111111111111111111111111\"]\nrank = 1\n\n{nodes}"
        );
        std::fs::write(dir.join("devnet.toml"), genesis).unwrap();
        let node_dir = dir.join("node-1");
        std::fs::create_dir_all(node_dir.join("p2p")).unwrap();
        std::fs::write(node_dir.join("p2p").join("identity.key"), keys[1].to_protobuf_encoding().unwrap()).unwrap();
        let mut cfg = Config::defaults(Mode::Rack);
        cfg.network = NetworkChoice::Devnet;
        cfg.tor.enabled = Some(false);
        cfg.devnet = Some(DevnetSection {
            genesis: "../devnet.toml".into(),
            node_index: 1,
            faults: Default::default(),
            history_from_network: false,
            switch_day: None,
            eth_horizon_ms: None,
            ethereum: None,
        });
        let p = params(cfg.clone(), &node_dir);
        assert_eq!(plan(&p), HostPlan::Devnet);
        let c = host_config(&p).unwrap();
        assert_eq!(c.network_id, NetworkParams::devnet("unit").unwrap().network_id);
        assert_eq!(c.listen_addrs, vec!["/ip4/127.0.0.1/tcp/47001".parse::<Multiaddr>().unwrap()]);
        assert_eq!(c.bootstrap.len(), 1, "node-0 only");
        assert_eq!(p2p::peer_of(&c.bootstrap[0]), Some(keys[0].public().to_peer_id()));
        assert!(!c.quic && c.announce_private_addrs);
        // Every other genesis node counts as its own operator for D130.
        let ops = known_peers(&p).unwrap();
        assert_eq!(ops.iter().map(|b| b.operator.as_str()).collect::<Vec<_>>(), ["node-0", "node-2"]);
        // At home with Tor on (`devnet init --home`): every connection
        // through Tor, node-0's onion address from p2p.bootstrap dialed too.
        let mut home = cfg.clone();
        home.mode = Mode::Home;
        home.tor.enabled = Some(true);
        let onion = format!("/onion3/{}:4001/p2p/{}", "a".repeat(56), keys[0].public().to_peer_id());
        home.p2p.bootstrap = vec![onion.clone()];
        let hp = params(home, &node_dir);
        assert_eq!(plan(&hp), HostPlan::HomeTor);
        let b = bootstrap_list(&hp).unwrap();
        assert_eq!(b.len(), 2, "node-0's loopback address and its onion");
        assert_eq!(b[1].addr.to_string(), onion);
        // Another identity than the genesis's is refused.
        std::fs::write(node_dir.join("p2p").join("identity.key"), keys[2].to_protobuf_encoding().unwrap()).unwrap();
        assert!(host_config(&p).is_err());
        cfg.devnet.as_mut().unwrap().node_index = 9;
        assert!(host_config(&params(cfg, &node_dir)).is_err());
    }

    /// A devnet of three nodes in `dir`, node-1's configuration and data
    /// directory, as `devnet init` writes them (a rack on loopback), with
    /// the nodes' keys.
    fn devnet_node(dir: &Path) -> (Config, PathBuf, Vec<Keypair>) {
        let keys: Vec<Keypair> = (0..3).map(|_| Keypair::generate_ed25519()).collect();
        let nodes: String = keys
            .iter()
            .enumerate()
            .map(|(i, k)| {
                format!(
                    "[[nodes]]\nname = \"node-{i}\"\nlisten = \"/ip4/127.0.0.1/tcp/{}\"\npeer_id = \"{}\"\nui_bind = \"127.0.0.1:{}\"\nbootstrap = {}\n\n",
                    47_100 + i,
                    k.public().to_peer_id(),
                    46_100 + i,
                    i == 0
                )
            })
            .collect();
        let genesis = format!(
            "format = 1\nname = \"unit\"\nepoch_real_unix_ms = 1000000\nfirst_day = 20745\nlast_day = 20748\ncycle_seconds = 120\n\n[bundles]\nkind = \"synthetic\"\nseed = 6529\n\n[[identities]]\nwallets = [\"0x1111111111111111111111111111111111111111\"]\nrank = 1\n\n{nodes}"
        );
        std::fs::write(dir.join("devnet.toml"), genesis).unwrap();
        let node_dir = dir.join("node-1");
        std::fs::create_dir_all(node_dir.join("p2p")).unwrap();
        std::fs::write(node_dir.join("p2p").join("identity.key"), keys[1].to_protobuf_encoding().unwrap()).unwrap();
        let mut cfg = Config::defaults(Mode::Rack);
        cfg.network = NetworkChoice::Devnet;
        cfg.tor.enabled = Some(false);
        cfg.devnet = Some(DevnetSection {
            genesis: "../devnet.toml".into(),
            node_index: 1,
            faults: Default::default(),
            history_from_network: false,
            switch_day: None,
            eth_horizon_ms: None,
            ethereum: None,
        });
        (cfg, node_dir, keys)
    }

    /// (a) Which hosts keep the wave relays' provider records: a clearnet
    /// rack (a sentry too) and a devnet node with `[p2p]
    /// wave_relay_records` on; with it off or unset (the release's
    /// default), none, as before. Never a home,
    /// a home Bootstrap (onion inbound only; relays have no Tor), a rack
    /// behind sentries, a devnet node at home or a devnet Signer behind
    /// Sentries: validation refuses the flag there, and the wiring keeps
    /// none even so.
    #[test]
    fn only_a_clearnet_rack_or_a_devnet_node_keeps_the_wave_relays_records() {
        let tag = p2p::ChainTag([7; 8]);
        let key = p2p::chain::wave_relays_key(&tag);
        let keys = |p: &NetParams| wave_relay_keys(p, &host_config(p).unwrap(), &tag);
        let on = |p: &mut NetParams| p.config.config.p2p.wave_relay_records = Some(true);
        // A clearnet rack: on, off, unset.
        let dir = tmp("wave-relays-rack");
        let mut rack = Config::defaults(Mode::Rack);
        rack.p2p.listen = vec!["/ip4/0.0.0.0/tcp/4001".into()];
        for (flag, want) in [(Some(true), vec![key.clone()]), (Some(false), Vec::new()), (None, Vec::new())] {
            rack.p2p.wave_relay_records = flag;
            let p = params(rack.clone(), &dir);
            assert_eq!(plan(&p), HostPlan::Rack);
            assert_eq!(keys(&p), want, "{flag:?}");
        }
        // A sentry: a clearnet rack that lists the validators behind it as
        // direct peers keeps them as any clearnet rack does.
        let mut sentry = rack.clone();
        sentry.p2p.direct_peers = vec![peer_addr("10.0.0.3", 4001).1];
        sentry.p2p.wave_relay_records = Some(true);
        assert_eq!(keys(&params(sentry, &dir)), vec![key.clone()]);
        // A rack behind sentries.
        let mut behind = Config::defaults(Mode::Rack);
        behind.p2p.sentries = vec![peer_addr("10.0.0.2", 4001).1];
        let mut refused = behind.clone();
        refused.p2p.wave_relay_records = Some(true);
        assert!(refused.validate().unwrap_err().contains("p2p.wave_relay_records: a validator behind sentries"));
        let mut p = params(behind, &dir);
        on(&mut p);
        assert_eq!(plan(&p), HostPlan::RackBehindSentries);
        assert!(keys(&p).is_empty());
        // A home with Tor, a home Bootstrap, a home without Tor: whatever
        // a host there serves (a rack's configuration stands in).
        let server = HostConfig::rack(Keypair::generate_ed25519(), Vec::new());
        let homes = [
            (false, true, HostPlan::HomeTor),
            (true, true, HostPlan::HomeTor),
            (false, false, HostPlan::HomeWithoutTor),
        ];
        for (bootstrap, tor, want) in homes {
            let mut home = Config::defaults(Mode::Home);
            home.p2p.bootstrap_service = bootstrap;
            home.tor.enabled = Some(tor);
            let mut refused = home.clone();
            refused.p2p.wave_relay_records = Some(true);
            assert!(refused.validate().unwrap_err().contains("p2p.wave_relay_records: rack only"));
            let mut p = params(home, &dir);
            on(&mut p);
            assert_eq!(plan(&p), want);
            assert!(wave_relay_keys(&p, &server, &tag).is_empty(), "{want:?}, Bootstrap {bootstrap}");
        }
        // A devnet node: on and off.
        let ddir = tmp("wave-relays-devnet");
        let (devnet, node_dir, nodes) = devnet_node(&ddir);
        let mut with = devnet.clone();
        with.p2p.wave_relay_records = Some(true);
        let p = params(with, &node_dir);
        assert_eq!(plan(&p), HostPlan::Devnet);
        assert_eq!(keys(&p), vec![key.clone()]);
        assert!(keys(&params(devnet.clone(), &node_dir)).is_empty());
        // A devnet Signer behind Sentries.
        let mut signer = devnet.clone();
        signer.p2p.sentries = vec![format!("/ip4/127.0.0.1/tcp/47100/p2p/{}", nodes[0].public().to_peer_id())];
        let mut p = params(signer, &node_dir);
        on(&mut p);
        assert_eq!(plan(&p), HostPlan::Devnet);
        assert!(keys(&p).is_empty());
        // A devnet node at home with Tor (`devnet init --home`).
        let mut home = devnet;
        home.mode = Mode::Home;
        home.tor.enabled = Some(true);
        let mut p = params(home, &node_dir);
        on(&mut p);
        assert_eq!(plan(&p), HostPlan::HomeTor);
        assert!(wave_relay_keys(&p, &server, &tag).is_empty());
    }

    #[test]
    fn a_corrupt_identity_file_is_refused_not_replaced() {
        let dir = tmp("identity");
        let path = dir.join("p2p").join("identity.key");
        let k = load_or_create_identity(&path).unwrap();
        assert_eq!(load_or_create_identity(&path).unwrap().public(), k.public());
        std::fs::write(&path, b"junk").unwrap();
        assert!(load_or_create_identity(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"junk");
    }

    /// Lays out a home's identity, its neighbours, its onion service's key
    /// and records and Tor's vanguards and guards, as rc.16 and rc.17 left
    /// them, with another service's key and the service's lock beside them.
    fn old_home(dir: &Path) -> (PeerId, PathBuf) {
        let data = DataDir::new(dir);
        let old = load_or_create_identity(&data.p2p_identity()).unwrap().public().to_peer_id();
        std::fs::write(crate::exchange::seq_path(&data.p2p_identity()), "1700000400\n").unwrap();
        std::fs::write(crate::book::book_path(&data.p2p_identity()), "{}").unwrap();
        let state = dir.join("tor").join("state");
        for svc in [ONION_NICKNAME, "app-pairing"] {
            std::fs::create_dir_all(state.join("keystore/hss").join(svc)).unwrap();
            std::fs::write(state.join("keystore/hss").join(svc).join("ks_hs_id.ed25519_expanded_private"), svc)
                .unwrap();
        }
        std::fs::create_dir_all(state.join("hss").join(ONION_NICKNAME)).unwrap();
        std::fs::write(state.join("hss").join(ONION_NICKNAME).join("ipts.json"), "{}").unwrap();
        std::fs::write(state.join("hss").join(format!("{ONION_NICKNAME}.lock")), "").unwrap();
        std::fs::create_dir_all(state.join("state")).unwrap();
        std::fs::write(state.join("state/vanguards.json"), "{}").unwrap();
        std::fs::write(state.join("state/guards.json"), "{}").unwrap();
        (old, state)
    }

    fn peer_in(data: &DataDir) -> PeerId {
        load_or_create_identity(&data.p2p_identity()).unwrap().public().to_peer_id()
    }

    /// 0.1.0-rc.18: a home with two hosts gives its onion host a new peer
    /// ID and a new onion address once. The onion service's key and
    /// records, the vanguards, the identity, its record's number and the
    /// address book move aside (nothing deleted); the lock, the guards and
    /// another service's key stay. A second start keeps the new identity.
    #[test]
    fn a_home_retires_its_onion_hosts_identity_once() {
        let dir = tmp("retire");
        let (old, state) = old_home(&dir);
        let p = params(Config::defaults(Mode::Home), &dir);
        assert!(two_hosts(&p.config));
        let Retired::Now { folder: Some(folder), moved } =
            retire_linked_identity(&p.config, &p.data, &state, 1_700_000_000).unwrap()
        else {
            panic!("moved aside")
        };
        assert_eq!(folder, dir.join("p2p").join("retired-1700000000"));
        let names: Vec<_> = moved.iter().map(|m| m.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names, ["keystore-hss", "hss", "vanguards.json", "identity.key", "record-seq", "addrbook"]);
        assert!(moved.iter().all(|m| m.starts_with(&folder) && m.exists()));
        assert_eq!(
            Keypair::from_protobuf_encoding(&std::fs::read(folder.join("identity.key")).unwrap())
                .unwrap()
                .public()
                .to_peer_id(),
            old,
            "kept as it was"
        );
        assert!(folder.join("keystore-hss").join("ks_hs_id.ed25519_expanded_private").is_file());
        assert!(!state.join("keystore/hss").join(ONION_NICKNAME).exists(), "Arti makes a new onion key");
        assert!(!state.join("hss").join(ONION_NICKNAME).exists());
        assert!(!state.join("state/vanguards.json").exists(), "and new vanguards");
        assert!(state.join("state/guards.json").is_file(), "the guards stay");
        assert!(state.join("hss").join(format!("{ONION_NICKNAME}.lock")).is_file(), "the lock stays");
        assert!(state.join("keystore/hss/app-pairing").is_dir(), "another service's key stays");
        for gone in [p.data.p2p_identity(), crate::exchange::seq_path(&p.data.p2p_identity())] {
            assert!(!gone.exists(), "{}", gone.display());
        }
        assert_eq!(std::fs::read_to_string(retired_marker(&p.data)).unwrap(), "0.1.0-rc.18\n");
        // The onion host's next identity is a new one, and it stays.
        let new = peer_in(&p.data);
        assert_ne!(new, old);
        assert_eq!(retire_linked_identity(&p.config, &p.data, &state, 1_700_000_600).unwrap(), Retired::Before);
        assert_eq!(peer_in(&p.data), new);
        assert!(!dir.join("p2p").join("retired-1700000600").exists());
    }

    /// A home Bootstrap, a rack and a home with `p2p.identity = "stable"`
    /// and Tor off carry their own items under the stable identity: they
    /// keep it, and remove the note, so a later start with two hosts
    /// retires it again. A home with Tor off and a fresh identity keeps the
    /// note; a devnet node, whose genesis names its identity, does nothing.
    #[test]
    fn a_start_that_carries_own_items_under_the_identity_retires_it_again_later() {
        let dir = tmp("retire-again");
        let (_, state) = old_home(&dir);
        let home = params(Config::defaults(Mode::Home), &dir);
        let mut boot = Config::defaults(Mode::Home);
        boot.p2p.bootstrap_service = true;
        let mut stable_off = Config::defaults(Mode::Home);
        stable_off.tor.enabled = Some(false);
        stable_off.p2p.identity = Some(IdentityChoice::Stable);
        let mut at = 1_700_000_000;
        for (cfg, again) in [(boot, true), (Config::defaults(Mode::Rack), true), (stable_off, true)] {
            assert!(matches!(
                retire_linked_identity(&home.config, &home.data, &state, at).unwrap(),
                Retired::Now { folder: Some(_), .. }
            ));
            let carried = peer_in(&home.data);
            let p = params(cfg, &dir);
            assert_eq!(retire_linked_identity(&p.config, &p.data, &state, at + 1).unwrap(), Retired::NotHere);
            assert_eq!(retired_marker(&p.data).exists(), !again);
            assert_eq!(peer_in(&p.data), carried, "kept while it carries own items");
            at += 10;
        }
        let Retired::Now { folder: Some(_), .. } =
            retire_linked_identity(&home.config, &home.data, &state, at).unwrap()
        else {
            panic!("retired again")
        };
        // A home with Tor off and a fresh identity: the note stays.
        let mut fresh_off = Config::defaults(Mode::Home);
        fresh_off.tor.enabled = Some(false);
        let p = params(fresh_off, &dir);
        assert_eq!(retire_linked_identity(&p.config, &p.data, &state, at + 1).unwrap(), Retired::NotHere);
        assert!(retired_marker(&p.data).is_file());
        // A devnet node at home with Tor on: nothing moved, the note as it was.
        let mut devnet = Config::defaults(Mode::Home);
        devnet.network = NetworkChoice::Devnet;
        devnet.devnet = Some(DevnetSection {
            genesis: "../devnet.toml".into(),
            node_index: 1,
            faults: Default::default(),
            history_from_network: false,
            switch_day: None,
            eth_horizon_ms: None,
            ethereum: None,
        });
        let dir = tmp("retire-devnet");
        let (old, state) = old_home(&dir);
        let p = params(devnet, &dir);
        assert!(two_hosts(&p.config));
        assert_eq!(retire_linked_identity(&p.config, &p.data, &state, at).unwrap(), Retired::NotHere);
        assert_eq!(peer_in(&p.data), old);
        assert!(!retired_marker(&p.data).exists());
    }

    /// A home with nothing to move yet (a new install) notes it all the
    /// same, so the identity it makes is never retired. A move that fails
    /// moves back what moved and writes no note: the run keeps its old
    /// identity and onion key together, and the next start tries again.
    #[test]
    fn a_new_home_notes_it_and_a_failed_move_moves_back() {
        let dir = tmp("retire-new");
        let p = params(Config::defaults(Mode::Home), &dir);
        let state = dir.join("tor").join("state");
        assert_eq!(
            retire_linked_identity(&p.config, &p.data, &state, 1_700_000_000).unwrap(),
            Retired::Now { folder: None, moved: vec![] }
        );
        assert!(retired_marker(&p.data).is_file());

        let dir = tmp("retire-fails");
        let (old, state) = old_home(&dir);
        let p = params(Config::defaults(Mode::Home), &dir);
        // A folder where the identity goes, after the Tor items moved: that
        // move fails, and the Tor items come back.
        std::fs::create_dir_all(dir.join("p2p").join("retired-1700000000").join("identity.key").join("x")).unwrap();
        assert!(retire_linked_identity(&p.config, &p.data, &state, 1_700_000_000).is_err());
        assert!(!retired_marker(&p.data).exists());
        assert_eq!(peer_in(&p.data), old);
        assert!(state.join("keystore/hss").join(ONION_NICKNAME).join("ks_hs_id.ed25519_expanded_private").is_file());
        assert!(state.join("hss").join(ONION_NICKNAME).join("ipts.json").is_file());
        assert!(state.join("state/vanguards.json").is_file());
        let Retired::Now { moved, .. } = retire_linked_identity(&p.config, &p.data, &state, 1_700_000_060).unwrap()
        else {
            panic!("tried again")
        };
        assert_eq!(moved.len(), 6);
    }
}
