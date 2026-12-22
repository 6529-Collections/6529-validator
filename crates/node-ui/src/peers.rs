//! Settings › Peers: the bootstrap list a node dials at start, as the page
//! shows it, and the one change the page makes at a time (add one entry,
//! or remove one). `validator run` hands the server a [`PeersDesk`] over
//! node-net and `config.toml` (`validator peers` is its terminal side); a
//! demo over the fake node keeps a list in memory ([`FakePeers`]).
//!
//! | Route | Answer |
//! | --- | --- |
//! | `GET /api/v1/peers` | [`PeersView`]; WATCH, as the other reads. A caller that is not logged in sees the built-in entries whole and only the operator, kind and state of the ones added here |
//! | `POST /api/v1/peers` | A [`PeerChange`] → [`PeersReply`]; ADMIN, as `/api/v1/control` |
//!
//! Every desk refuses an address in the same words ([`words`]), so the
//! page, the CLI and the fake node say the same thing.

use node_api::ports::{ControlError, StatusApi};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

/// The words for a refused change: the same from every desk.
pub mod words {
    /// Nothing was pasted.
    pub const EMPTY: &str = "Paste the peer's address first.";
    /// Not a multiaddr.
    pub const NOT_AN_ADDRESS: &str = "That isn't a validator's address. Ask the other person to copy theirs from \
         Settings › Peers › This validator, and paste it here whole.";
    /// A multiaddr without its peer ID.
    pub const NO_PEER_ID: &str = "The address must end in /p2p/ and the peer's ID. Whoever runs it can copy the \
         whole address from Settings › Peers, or print it with validator id.";
    /// A name the node can't keep ([`super::operator_name`]).
    pub const BAD_NAME: &str = "Use up to 64 characters, with no = sign, and don't start with /.";
    /// No way to reach it: neither an onion address nor an IP address or
    /// name with a port.
    pub const NO_TRANSPORT: &str = "Paste the full address the other validator gave you.";
    /// The peer is in the release's list already.
    pub const BUILT_IN: &str = "That peer is already in the built-in list.";
    /// The peer was added before.
    pub const ADDED: &str = "That peer is already in your list.";
    /// Addresses of two different peers pasted at once.
    pub const ONE_PEER: &str = "Those are two different validators. Add one at a time.";
    /// This node's own address.
    pub const OWN: &str = "That's this validator's own address.";
    /// Removing a built-in entry.
    pub const BUILT_IN_STAYS: &str = "That peer comes with this release, so it stays. You can remove only peers \
         you added.";
    /// Removing what is not there.
    pub const NOT_LISTED: &str = "No peer you added has that address or ID.";
    /// A validator behind sentries talks to its sentries only.
    pub const BEHIND_SENTRIES: &str = "This validator talks only to its own sentries (p2p.sentries), so it dials \
         no other peer. Add peers to the sentries instead.";
    /// The change is neither an add nor a remove.
    pub const ONE_CHANGE: &str = "Send one change: {\"add\": address}, {\"remove\": address or peer ID} or \
         {\"bootstrap\": true or false}.";

    /// The setting that makes a home validator a Bootstrap
    /// (`p2p.bootstrap_service`), as Settings › Peers names it.
    pub const BOOTSTRAP_TITLE: &str = "Help new validators find the network";
    /// What it does, in the page and `validator bootstrap`.
    pub const BOOTSTRAP_WHAT: &str = "When on, new validators can reach this one through Tor to find the network. \
         It needs no change to your router, and this computer's internet address stays hidden.";
    /// What it costs (the owner's words).
    pub const BOOTSTRAP_PRIVACY: &str =
        "Others will be able to recognise this computer's validator across restarts, but not where it is.";
    /// When it is worth it.
    pub const BOOTSTRAP_UPTIME: &str = "Turn it on only on a computer that stays on most of the time.";
    /// What it gives up when this machine signs (D158): a peer connected
    /// to it receives this validator's own votes from it first, and
    /// probing the onion address shows when it is on.
    pub const BOOTSTRAP_LINK: &str = "On a computer with a key, validators that connect can tell which identity it \
         signs for and when it's on, though not where it is.";
    /// How to keep that private, without asking anyone to buy a computer
    /// (language round 5: "must I buy another?").
    pub const BOOTSTRAP_APART: &str = "If you have a spare computer, run this there, without a key.";
    /// Turned on.
    pub const BOOTSTRAP_ON: &str = "On from the next start: this validator will run an onion service and keep one \
         address and peer ID, which others add with validator peers add.";
    /// Turned off (rc.18: its own items went out under that address, so the
    /// next start without it retires it).
    pub const BOOTSTRAP_OFF: &str = "Off from the next start: this validator then gets a new address and peer \
         ID, so entries others added for it stop working.";
    /// What turning it off does to the address (rc.18), in the page's row.
    pub const BOOTSTRAP_OFF_ADDRESS: &str = "Turned off, it gets a new address at its next start.";
    /// Already so.
    pub const BOOTSTRAP_SAME: &str = "Nothing to change: it's already set that way.";
    /// Not available here.
    pub const BOOTSTRAP_HOME_TOR: &str = "Only a validator at home with Tor on can help new validators this way. \
         A server in a data center that listens on a public address does so already.";

    /// [`super::PeerView::why`]: an onion address, and this node has no Tor.
    pub const WHY_NEEDS_TOR: &str = "Needs Tor";
    /// A QUIC address, and every connection goes through Tor (TCP only).
    pub const WHY_NOT_OVER_TOR: &str = "Not over Tor";
    /// A QUIC address on a devnet, which runs on TCP.
    pub const WHY_TCP_ONLY: &str = "TCP only here";
    /// A local address (this machine, the home network), and every
    /// connection goes through Tor, whose exits reach public addresses only.
    pub const WHY_LOCAL: &str = "Local: not over Tor";
    /// A line of `p2p.bootstrap` the node cannot read.
    pub const WHY_UNREADABLE: &str = "Can't be read";
}

/// The longest operator name, in characters (node-net's
/// `OPERATOR_NAME_MAX`).
pub const OPERATOR_NAME_MAX: usize = 64;

/// An operator name as its holder wrote it, trimmed and with each run of
/// white space made one space, or `None` when the node cannot keep it:
/// empty, longer than [`OPERATOR_NAME_MAX`] characters, with `=` or a
/// control character, or starting with `/` or `peer:`. The same rule as
/// node-net's `operator_name`, which the node applies at start (the
/// validator crate's tests hold the two the same).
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

/// One bootstrap peer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerView {
    /// Who runs it, as the holder named it before `=`; empty for an
    /// address added without one, and for the release's entries, which
    /// name no one (D156).
    pub operator: String,
    /// The multiaddr, ending in `/p2p/<peer id>`; empty when hidden from a
    /// caller that is not logged in.
    pub address: String,
    /// Its libp2p peer ID, base58 as `validator id` prints it.
    pub peer_id: String,
    /// `onion`, `tcp` or `quic`.
    pub kind: String,
    /// In the release's list (on a devnet: the genesis's bootstrap nodes).
    pub built_in: bool,
    /// Connected now.
    pub connected: bool,
    /// This node can dial it as it is set up: an onion address needs Tor,
    /// and Tor carries TCP to public addresses only.
    pub reachable: bool,
    /// Why it can't, when `reachable` is false: one of the `WHY_` [`words`],
    /// a short label the page and `validator peers list` show.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub why: String,
}

/// The bootstrap list and how many peers the node is connected to.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeersView {
    /// The built-in entries first, then the ones added here, in the order
    /// the node dials them.
    pub peers: Vec<PeerView>,
    /// Peers connected now, bootstrap nodes or not.
    pub connected: u32,
    /// Peers can be added here: false behind sentries, which dial nothing
    /// else.
    pub editable: bool,
    /// The node reaches onion addresses (Tor is on, or a rack keeps an
    /// onion service).
    pub tor: bool,
    /// The node is running, so `connected` is live.
    pub running: bool,
    /// A devnet: the built-in entries are its genesis's bootstrap nodes,
    /// not the release's.
    #[serde(default)]
    pub devnet: bool,
    /// Whether this validator helps new validators find the network
    /// (`p2p.bootstrap_service`). Absent from an older node.
    #[serde(default)]
    pub bootstrap: BootstrapView,
}

/// The home Bootstrap setting (`p2p.bootstrap_service`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapView {
    /// It can be on here: at home, with Tor on.
    pub available: bool,
    /// On in `config.toml`.
    pub on: bool,
    /// On in the running node (it was on at its start): its onion address
    /// is in the status's announced addresses.
    pub active: bool,
    /// This machine holds a validator key, so its own votes leave from the
    /// onion address others connect to ([`words::BOOTSTRAP_LINK`]).
    #[serde(default)]
    pub keyed: bool,
}

/// What the home Bootstrap costs, in the page's order: the uptime it needs,
/// the owner's sentence, and, on a machine with a key, that a computer that
/// connects can tell whose validator it is and how to keep that private.
pub fn bootstrap_costs(keyed: bool) -> String {
    let mut s = format!("{} {}", words::BOOTSTRAP_UPTIME, words::BOOTSTRAP_PRIVACY);
    if keyed {
        s.push_str(&format!(" {} {}", words::BOOTSTRAP_LINK, words::BOOTSTRAP_APART));
    }
    s
}

/// How a node reaches peers, from its configuration: what
/// [`unreachable_why`] needs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reach {
    /// It dials onion addresses: Tor at home, or a rack's onion service.
    pub onion: bool,
    /// Every connection goes through Tor (home, Tor on): TCP only, and an
    /// exit reaches public addresses only.
    pub through_tor: bool,
    /// It dials QUIC (not through Tor, not on a devnet).
    pub quic: bool,
}

/// Why a node set up as `r` cannot dial `addr` (a multiaddr's text), as
/// one of the `WHY_` [`words`]; `None` when it can.
pub fn unreachable_why(addr: &str, r: Reach) -> Option<&'static str> {
    match kind_of(addr) {
        "onion" => (!r.onion).then_some(words::WHY_NEEDS_TOR),
        "quic" if r.through_tor => Some(words::WHY_NOT_OVER_TOR),
        "quic" if !r.quic => Some(words::WHY_TCP_ONLY),
        _ if r.through_tor && is_local(addr) => Some(words::WHY_LOCAL),
        _ => None,
    }
}

/// A local address: one a Tor exit refuses to connect to, as Arti decides
/// it (`arti-client`'s `is_globally_reachable_unicast`): loopback, private
/// (RFC 1918), link-local, shared (100.64.0.0/10), unspecified, broadcast,
/// multicast, unique local IPv6, and the name `localhost`.
pub fn is_local(addr: &str) -> bool {
    let mut parts = addr.split('/').skip(1);
    let (Some(proto), Some(host)) = (parts.next(), parts.next()) else { return false };
    match proto {
        "ip4" | "ip6" => host.parse::<IpAddr>().is_ok_and(|ip| match ip.to_canonical() {
            IpAddr::V4(v4) => {
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_unspecified()
                    || v4.is_link_local()
                    || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
                    || v4.is_broadcast()
                    || v4.is_multicast()
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_unique_local()
                    || v6.is_unicast_link_local()
                    || v6.is_multicast()
            }
        }),
        "dns" | "dns4" | "dns6" => host.eq_ignore_ascii_case("localhost"),
        _ => false,
    }
}

/// One change: exactly one of the two.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerChange {
    /// An entry to add: `multiaddr`, or `name=multiaddr` to say who runs it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub add: Option<String>,
    /// An entry to remove: as listed, its multiaddr, its peer ID, or the
    /// name it was added with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remove: Option<String>,
    /// Turn the home Bootstrap on or off (`p2p.bootstrap_service`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<bool>,
}

impl PeerChange {
    /// The one change asked for: exactly one of the three, else `None`.
    pub fn one(&self) -> Option<Change<'_>> {
        match (&self.add, &self.remove, self.bootstrap) {
            (Some(a), None, None) => Some(Change::Add(a)),
            (None, Some(r), None) => Some(Change::Remove(r)),
            (None, None, Some(on)) => Some(Change::Bootstrap(on)),
            _ => None,
        }
    }
}

/// [`PeerChange::one`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change<'a> {
    /// Add an entry.
    Add(&'a str),
    /// Remove an entry.
    Remove(&'a str),
    /// The home Bootstrap on or off.
    Bootstrap(bool),
}

/// What a change did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeersReply {
    /// The list after it.
    pub view: PeersView,
    /// What happened, in words for the page and the terminal.
    pub message: String,
    /// Some of it takes effect at the next start.
    pub restart: bool,
}

/// The bootstrap list's keeper (`validator run`'s over `config.toml` and
/// the running network; [`FakePeers`] for demos).
pub trait PeersDesk: Send + Sync {
    /// The list now.
    fn view(&self) -> PeersView;

    /// Adds or removes one entry.
    ///
    /// # Errors
    ///
    /// [`ControlError::Invalid`] for an address that is refused (in
    /// [`words`]); [`ControlError::Refused`] for a built-in entry, or when
    /// the configuration cannot be written.
    fn change(&self, change: &PeerChange) -> Result<PeersReply, ControlError>;
}

/// What a caller that is not logged in sees: the addresses of the entries
/// added here are hidden (a friend's home address is the operator's
/// business); the built-in ones are public in every release.
pub fn redact(view: &mut PeersView) {
    for p in view.peers.iter_mut().filter(|p| !p.built_in) {
        p.address.clear();
    }
}

/// The kind of a multiaddr from its text: `onion`, `quic` or `tcp`.
pub fn kind_of(addr: &str) -> &'static str {
    if addr.starts_with("/onion3/") {
        "onion"
    } else if addr.contains("/udp/") {
        "quic"
    } else {
        "tcp"
    }
}

/// The start of every address a node dials: what follows a peer ID when a
/// field joined two pasted lines into one.
const ADDRESS_STARTS: [&str; 6] = ["/onion3/", "/ip4/", "/ip6/", "/dns/", "/dns4/", "/dns6/"];

/// The addresses in pasted text, in order: one per run of non-space text,
/// and two where a single-line field dropped the line break between them
/// (`…/p2p/12D3KooW…/ip4/127.0.0.1/…`). Words that are not addresses
/// ("mine:") are left for [`read_pasted`] to judge.
pub fn split_addresses(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in text.split_whitespace() {
        let mut rest = token;
        loop {
            let cut = rest.match_indices("/p2p/").find_map(|(i, _)| {
                let after = i + "/p2p/".len();
                let end = rest[after..].find('/').map(|j| after + j)?;
                ADDRESS_STARTS.iter().any(|s| rest[end..].starts_with(s)).then_some(end)
            });
            match cut {
                Some(end) => {
                    out.push(rest[..end].to_string());
                    rest = &rest[end..];
                }
                None => {
                    out.push(rest.to_string());
                    break;
                }
            }
        }
    }
    out
}

/// One address's light check: a way to reach the peer, then `/p2p/<id>`.
/// Returns the peer ID.
fn check_address(addr: &str) -> Result<&str, &'static str> {
    if !addr.starts_with('/') {
        return Err(words::NOT_AN_ADDRESS);
    }
    let Some((head, id)) = addr.rsplit_once("/p2p/") else { return Err(words::NO_PEER_ID) };
    if id.is_empty() || id.contains('/') || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(words::NO_PEER_ID);
    }
    let parts: Vec<&str> = head.split('/').skip(1).collect();
    let reach = match parts.as_slice() {
        ["onion3", a, ..] => a.contains(':'),
        ["ip4" | "ip6" | "dns" | "dns4" | "dns6", _, "tcp" | "udp", port, ..] => {
            port.parse::<u16>().is_ok_and(|p| p > 0)
        }
        _ => false,
    };
    if !reach {
        return Err(words::NO_TRANSPORT);
    }
    Ok(id)
}

/// What was pasted into "Add a peer" (or given to `validator peers add`):
/// who runs the peer, and every address given for it. Another validator's
/// page can give two lines, its onion address and a direct one (subject
/// round 3: two pasted lines ran together and were refused).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pasted {
    /// The name as kept ([`operator_name`]), or empty.
    pub operator: String,
    /// Each address once, in the order given; at least one.
    pub addrs: Vec<String>,
    /// The peer they all reach.
    pub peer_id: String,
}

impl Pasted {
    /// The address a node set up as `r` dials: through Tor its onion
    /// address; otherwise a direct public address, then a local one, then
    /// an onion address. One it can reach comes before one it can't; the
    /// first is kept when none fits.
    pub fn best(&self, r: Reach) -> &str {
        let ok: Vec<&String> = self.addrs.iter().filter(|a| unreachable_why(a, r).is_none()).collect();
        let onion = |a: &str| kind_of(a) == "onion";
        let pick = if r.through_tor {
            ok.iter().find(|a| onion(a)).or_else(|| ok.first())
        } else {
            ok.iter()
                .find(|a| !onion(a) && !is_local(a))
                .or_else(|| ok.iter().find(|a| !onion(a)))
                .or_else(|| ok.first())
        };
        pick.map_or(self.addrs[0].as_str(), |a| a.as_str())
    }

    /// `addr` as a line of `p2p.bootstrap`: `name=addr`, or `addr`.
    pub fn entry(&self, addr: &str) -> String {
        if self.operator.is_empty() {
            addr.to_string()
        } else {
            format!("{}={addr}", self.operator)
        }
    }
}

/// Reads what was pasted: an optional `name=` (a name [`operator_name`]
/// keeps), then one or more addresses of one peer, each starting with a
/// way to reach it and ending in `/p2p/<id>`. Words that are no address
/// ("mine:") are passed over. The real desk then parses the address it
/// picks as the node does at start.
///
/// # Errors
///
/// One of [`words`]: for the first address that is wrong, or
/// [`words::ONE_PEER`] for addresses of two peers.
pub fn read_pasted(entry: &str) -> Result<Pasted, &'static str> {
    let entry = entry.trim();
    if entry.is_empty() {
        return Err(words::EMPTY);
    }
    let (operator, rest) = match entry.split_once('=') {
        Some((op, addr)) if !op.starts_with('/') => (operator_name(op).ok_or(words::BAD_NAME)?, addr),
        _ => (String::new(), entry),
    };
    // An address has no space in it, so a word that doesn't start with /
    // is no part of one: "mine:", or `validator id`'s "bootstrap entry for
    // other operators:" before each of its lines.
    let found: Vec<String> = split_addresses(rest).into_iter().filter(|a| a.starts_with('/')).collect();
    if found.is_empty() {
        return Err(words::NOT_AN_ADDRESS);
    }
    let mut addrs: Vec<String> = Vec::new();
    let mut peer_id = String::new();
    for a in &found {
        let id = check_address(a)?;
        if peer_id.is_empty() {
            peer_id = id.to_string();
        } else if peer_id != id {
            return Err(words::ONE_PEER);
        }
        if !addrs.contains(a) {
            addrs.push(a.clone());
        }
    }
    Ok(Pasted { operator, addrs, peer_id })
}

/// A light check of an entry's text: [`read_pasted`], with its first
/// address. Returns (operator as kept, multiaddr, peer ID).
///
/// # Errors
///
/// One of [`words`].
pub fn check_text(entry: &str) -> Result<(String, String, String), &'static str> {
    let p = read_pasted(entry)?;
    let first = p.addrs[0].clone();
    Ok((p.operator, first, p.peer_id))
}

/// One of the `WHY_` [`words`] as a sentence: what stops this validator
/// from reaching such a peer.
pub fn why_sentence(why: &str) -> &'static str {
    match why {
        words::WHY_NEEDS_TOR => "This validator has Tor off, so it can't reach an onion address until Tor is on.",
        words::WHY_LOCAL => {
            "Through Tor this validator reaches only public addresses, so it can't reach one on this machine or your home network."
        }
        words::WHY_TCP_ONLY => "A test network runs on TCP only, so this validator can't reach a QUIC address.",
        words::WHY_NOT_OVER_TOR => "Tor carries TCP only, so this validator can't reach a QUIC address.",
        _ => "The validator can't read this line, and refuses to start with it. Remove it.",
    }
}

/// What adding a peer did, in words, and whether some of it waits for the
/// next start: `why` the node can't dial it, and whether it `dialed` it.
///
/// Who serves the history isn't counted (D156): a peer added never
/// "counts toward the history check", and the view carries no count of
/// operators (language round 3, B76).
pub fn added_words(why: Option<&str>, dialed: bool) -> (String, bool) {
    match why {
        Some(w) => (format!("Saved. {}", why_sentence(w)), true),
        None if !dialed => ("Added. The validator connects to it from its next start.".into(), true),
        None => ("Added. Connecting to it now.".into(), false),
    }
}

/// A demo's list, in memory: the release's four onion bootstrap nodes
/// (made-up addresses), unnamed as the release lists them, the first
/// connected, and nothing added. [`FakePeers::following`] a fake node's
/// status, it is connected as that status says: to none with Tor blocked
/// (language round 4: "Connected" beside a blocked Tor).
pub struct FakePeers {
    view: Mutex<PeersView>,
    status: Option<Arc<dyn StatusApi>>,
}

impl std::fmt::Debug for FakePeers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakePeers").field("view", &self.view).field("following", &self.status.is_some()).finish()
    }
}

impl FakePeers {
    /// The demo's list, connected as `status` says (start_demo).
    pub fn following(status: Arc<dyn StatusApi>) -> Self {
        FakePeers { status: Some(status), ..Self::default() }
    }

    /// `v` as the page sees it: with no validator connected in the
    /// status, no peer is.
    fn shown(&self, v: &PeersView) -> PeersView {
        let mut v = v.clone();
        if let Some(s) = &self.status {
            let n = s.status().net.peers;
            v.connected = n;
            if n == 0 {
                for p in &mut v.peers {
                    p.connected = false;
                }
            }
        }
        v
    }
}

impl Default for FakePeers {
    fn default() -> Self {
        let onion = |c: char, port: u16| format!("/onion3/{}:{port}", c.to_string().repeat(56));
        let peers = [(FAKE_PEER_A, 'a'), (FAKE_PEER_B, 'b'), (FAKE_PEER_C, 'c'), (FAKE_PEER_D, 'd')]
            .into_iter()
            .enumerate()
            .map(|(i, (id, c))| PeerView {
                operator: String::new(),
                address: format!("{}/p2p/{}", onion(c, 6529), id),
                peer_id: id.into(),
                kind: "onion".into(),
                built_in: true,
                connected: i == 0,
                reachable: true,
                why: String::new(),
            })
            .collect();
        FakePeers {
            status: None,
            view: Mutex::new(PeersView {
                peers,
                connected: 6,
                editable: true,
                tor: true,
                running: true,
                devnet: false,
                bootstrap: BootstrapView { available: true, on: false, active: false, keyed: true },
            }),
        }
    }
}

/// The reply to turning the home Bootstrap `on` or off, given whether it
/// can be on here and whether it is so already: the words and whether a
/// restart applies it; `Err` when it cannot be on here.
pub fn bootstrap_words(available: bool, was: bool, on: bool) -> Result<(String, bool), ControlError> {
    if on && !available {
        return Err(ControlError::Refused(words::BOOTSTRAP_HOME_TOR.into()));
    }
    if was == on {
        return Ok((words::BOOTSTRAP_SAME.into(), false));
    }
    Ok((if on { words::BOOTSTRAP_ON } else { words::BOOTSTRAP_OFF }.into(), true))
}

/// The fake's made-up peer IDs (the shape of a libp2p Ed25519 ID, not a
/// real one).
pub const FAKE_PEER_A: &str = "12D3KooWExamp1eFakeNodeOnlyPeerAAAAAAAAAAAAAAAAAAAAAAA";
/// The second.
pub const FAKE_PEER_B: &str = "12D3KooWExamp1eFakeNodeOnlyPeerBBBBBBBBBBBBBBBBBBBBBBB";
/// The third.
pub const FAKE_PEER_C: &str = "12D3KooWExamp1eFakeNodeOnlyPeerCCCCCCCCCCCCCCCCCCCCCCC";
/// The fourth.
pub const FAKE_PEER_D: &str = "12D3KooWExamp1eFakeNodeOnlyPeerDDDDDDDDDDDDDDDDDDDDDDD";

impl PeersDesk for FakePeers {
    fn view(&self) -> PeersView {
        self.shown(&self.view.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn change(&self, change: &PeerChange) -> Result<PeersReply, ControlError> {
        let mut v = self.view.lock().unwrap_or_else(|e| e.into_inner());
        match change.one() {
            Some(Change::Bootstrap(on)) => {
                let (message, restart) = bootstrap_words(v.bootstrap.available, v.bootstrap.on, on)?;
                v.bootstrap.on = on;
                Ok(PeersReply { view: self.shown(&v), message, restart })
            }
            Some(Change::Add(entry)) => {
                let pasted = read_pasted(entry).map_err(|w| ControlError::Invalid(w.into()))?;
                if let Some(p) = v.peers.iter().find(|p| p.peer_id == pasted.peer_id) {
                    return Err(ControlError::Invalid(if p.built_in { words::BUILT_IN } else { words::ADDED }.into()));
                }
                // A home demo: Tor on, or off.
                let reach = Reach { onion: v.tor, through_tor: v.tor, quic: !v.tor };
                let address = pasted.best(reach).to_string();
                let (operator, peer_id) = (pasted.operator, pasted.peer_id);
                let kind = kind_of(&address).to_string();
                let why = unreachable_why(&address, reach);
                v.peers.push(PeerView {
                    operator,
                    address,
                    peer_id,
                    kind,
                    built_in: false,
                    connected: false,
                    reachable: why.is_none(),
                    why: why.unwrap_or_default().into(),
                });
                let (message, restart) = added_words(why, true);
                Ok(PeersReply { view: self.shown(&v), message, restart })
            }
            Some(Change::Remove(what)) => {
                let what = what.trim();
                let hit = |p: &PeerView| {
                    p.address == what || p.peer_id == what || (!p.operator.is_empty() && p.operator == what)
                };
                if !v.peers.iter().any(hit) {
                    return Err(ControlError::Invalid(words::NOT_LISTED.into()));
                }
                if v.peers.iter().any(|p| hit(p) && p.built_in) {
                    return Err(ControlError::Refused(words::BUILT_IN_STAYS.into()));
                }
                v.peers.retain(|p| !hit(p));
                Ok(PeersReply {
                    view: self.shown(&v),
                    message: "Removed. The validator stops dialing it at the next start.".into(),
                    restart: true,
                })
            }
            None => Err(ControlError::Invalid(words::ONE_CHANGE.into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "12D3KooWJ3YcdGBJwiTLx8uvYUXyZQCVtusAydXw47Ae3N2NpUWo";

    #[test]
    fn the_light_check_takes_what_a_node_dials_and_names_what_is_wrong() {
        let onion = format!("/onion3/{}:6529/p2p/{ID}", "a".repeat(56));
        assert_eq!(check_text(&onion).unwrap(), (String::new(), onion.clone(), ID.into()));
        let named = format!("  friend.1=/ip4/198.51.100.7/tcp/6530/p2p/{ID} ");
        assert_eq!(check_text(&named).unwrap().0, "friend.1");
        assert!(check_text(&format!("/dns4/peer.example/udp/6530/quic-v1/p2p/{ID}")).is_ok());
        assert_eq!(check_text("   "), Err(words::EMPTY));
        assert_eq!(check_text("hello"), Err(words::NOT_AN_ADDRESS));
        assert_eq!(check_text("mine: hello"), Err(words::NOT_AN_ADDRESS));
        // A space inside an address leaves its first half without a peer ID.
        assert_eq!(check_text(&format!("/ip4/198.51.100.7/tcp/6530 /p2p/{ID}")), Err(words::NO_PEER_ID));
        assert_eq!(check_text("/ip4/198.51.100.7/tcp/6530"), Err(words::NO_PEER_ID));
        assert_eq!(check_text("/ip4/198.51.100.7/tcp/6530/p2p/"), Err(words::NO_PEER_ID));
        assert_eq!(check_text(&format!("/p2p/{ID}")), Err(words::NO_TRANSPORT));
        assert_eq!(check_text(&format!("/ip4/198.51.100.7/tcp/0/p2p/{ID}")), Err(words::NO_TRANSPORT));
        // The holder's words are kept (subject round 2: "a friend's
        // validator" was refused in config-file words).
        let tcp = format!("/ip4/198.51.100.7/tcp/1/p2p/{ID}");
        assert_eq!(check_text(&format!("a friend's  validator={tcp}")).unwrap().0, "a friend's validator");
        assert_eq!(check_text(&format!("Zoë · Lisboa={tcp}")).unwrap().0, "Zoë · Lisboa");
        for bad in ["=", "a=b=", "peer:x=", "  ="] {
            let e = check_text(&format!("{bad}{tcp}"));
            assert!(e == Err(words::BAD_NAME) || e == Err(words::NOT_AN_ADDRESS), "{bad}: {e:?}");
        }
        assert_eq!(check_text(&format!("{}={tcp}", "x".repeat(65))), Err(words::BAD_NAME));
        assert_eq!(check_text(&format!("{}={tcp}", "é".repeat(64))).unwrap().0, "é".repeat(64));
        assert_eq!(kind_of(&onion), "onion");
        assert_eq!(kind_of("/ip6/2001:db8::1/udp/1/quic-v1"), "quic");
        assert_eq!(kind_of("/dns/peer.example/tcp/1"), "tcp");
    }

    #[test]
    fn the_fake_adds_removes_and_keeps_its_built_in_entries() {
        let f = FakePeers::default();
        assert_eq!(f.view().peers.len(), 4);
        let entry = format!("/ip4/198.51.100.7/tcp/6530/p2p/{ID}");
        let r = f.change(&PeerChange { add: Some(entry.clone()), remove: None, bootstrap: None }).unwrap();
        assert_eq!(r.view.peers.len(), 5);
        // Connected at once, with no restart, and never counted toward the
        // history (D156).
        assert!(!r.restart);
        assert_eq!(r.message, "Added. Connecting to it now.");
        let again = f.change(&PeerChange { add: Some(entry.clone()), remove: None, bootstrap: None }).unwrap_err();
        assert_eq!(again, ControlError::Invalid(words::ADDED.into()));
        let built = f.view().peers[0].address.clone();
        let e = f.change(&PeerChange { add: None, remove: Some(built), bootstrap: None }).unwrap_err();
        assert_eq!(e, ControlError::Refused(words::BUILT_IN_STAYS.into()));
        let r = f.change(&PeerChange { add: None, remove: Some(ID.into()), bootstrap: None }).unwrap();
        assert_eq!(r.view.peers.len(), 4);
        assert!(r.restart);
        let both = PeerChange { add: Some(entry.clone()), remove: Some(entry), bootstrap: None };
        assert_eq!(f.change(&both).unwrap_err(), ControlError::Invalid(words::ONE_CHANGE.into()));
        assert!(f.change(&PeerChange::default()).is_err());

        let mut v = f.view();
        v.peers.push(PeerView { address: "/ip4/198.51.100.7/tcp/1/p2p/x".into(), ..Default::default() });
        redact(&mut v);
        assert!(v.peers[0].address.starts_with("/onion3/"), "built in: public");
        assert!(v.peers.last().unwrap().address.is_empty(), "added here: hidden");
    }

    /// Subject round 3: another validator's Copy address gave two lines,
    /// its onion address and a loopback one; pasted into the one-line field
    /// they ran together and were refused. Every way the two lines arrive
    /// is read as one peer with two addresses.
    #[test]
    fn two_pasted_lines_are_one_peer_with_two_addresses() {
        let onion = format!("/onion3/{}:6529/p2p/{ID}", "a".repeat(56));
        let lo = format!("/ip4/127.0.0.1/tcp/47001/p2p/{ID}");
        let public = format!("/ip4/198.51.100.7/tcp/6530/p2p/{ID}");
        for pasted in [
            format!("{onion}\n{lo}"),
            format!("{onion}\r\n{lo}\n"),
            format!("{onion} {lo}"),
            // A single-line field drops the line break.
            format!("{onion}{lo}"),
            format!("mine: {onion}\n{lo}"),
            // `validator id`'s lines, pasted whole.
            format!("{ID}\nbootstrap entry for other operators: {onion}\nbootstrap entry for other operators: {lo}\n"),
        ] {
            let p = read_pasted(&pasted).unwrap();
            assert_eq!(p.addrs, vec![onion.clone(), lo.clone()], "{pasted:?}");
            assert_eq!((p.operator.as_str(), p.peer_id.as_str()), ("", ID));
        }
        assert_eq!(split_addresses(&format!("{onion}{lo}{public}")), vec![onion.clone(), lo.clone(), public.clone()]);
        // A relay address keeps its circuit: /p2p-circuit is no new address.
        let relayed = format!("/ip4/198.51.100.7/tcp/1/p2p/{ID}/p2p-circuit/p2p/{ID}");
        assert_eq!(split_addresses(&relayed), vec![relayed.clone()]);
        // The name applies to the peer; a repeated line counts once.
        let p = read_pasted(&format!("a friend's validator={onion}\n{onion}\n{lo}")).unwrap();
        assert_eq!(p.operator, "a friend's validator");
        assert_eq!(p.addrs.len(), 2);
        assert_eq!(
            p.entry(p.best(Reach { onion: true, through_tor: true, quic: false })),
            format!("a friend's validator={onion}")
        );
        // Two different validators, or a bad second line: said.
        let other = "12D3KooWJMNhzmU4VkutdDjG3xDbQyGE5x6r13ven1yCJmUA4hNH";
        assert_eq!(read_pasted(&format!("{onion}\n/ip4/198.51.100.8/tcp/1/p2p/{other}")), Err(words::ONE_PEER));
        assert_eq!(read_pasted(&format!("{onion}\n/ip4/198.51.100.8/tcp/1")), Err(words::NO_PEER_ID));
        assert_eq!(check_text(&format!("{onion}\n{lo}")).unwrap().1, onion, "check_text keeps the first");
    }

    /// The address kept is the one this node dials as it is set up.
    #[test]
    fn the_address_kept_is_one_this_validator_can_reach() {
        let onion = format!("/onion3/{}:6529/p2p/{ID}", "a".repeat(56));
        let lo = format!("/ip4/127.0.0.1/tcp/47001/p2p/{ID}");
        let public = format!("/ip4/198.51.100.7/tcp/6530/p2p/{ID}");
        let quic = format!("/ip4/198.51.100.7/udp/6530/quic-v1/p2p/{ID}");
        let tor = Reach { onion: true, through_tor: true, quic: false };
        let rack = Reach { onion: false, through_tor: false, quic: true };
        let rack_onion = Reach { onion: true, through_tor: false, quic: true };
        let devnet = Reach { onion: true, through_tor: false, quic: false };
        let p = |addrs: &[&String]| Pasted {
            operator: String::new(),
            addrs: addrs.iter().map(|a| a.to_string()).collect(),
            peer_id: ID.into(),
        };
        // Home with Tor: the onion address, wherever it is in the paste.
        assert_eq!(p(&[&lo, &onion]).best(tor), onion);
        assert_eq!(p(&[&quic, &public]).best(tor), public, "Tor carries TCP");
        // A rack: a public address first, its own onion service last.
        assert_eq!(p(&[&onion, &lo, &public]).best(rack_onion), public);
        assert_eq!(p(&[&onion, &lo]).best(rack), lo, "an onion address it can't reach comes last");
        assert_eq!(p(&[&onion, &quic]).best(rack), quic);
        // A devnet: loopback before onion; QUIC is out of reach there.
        assert_eq!(p(&[&onion, &lo]).best(devnet), lo);
        assert_eq!(p(&[&quic, &onion]).best(devnet), onion);
        // None it can reach: the first, saved with the reason it can't.
        assert_eq!(p(&[&lo, &quic]).best(tor), lo);
    }

    #[test]
    fn the_fake_keeps_the_address_a_home_validator_reaches() {
        let f = FakePeers::default();
        let onion = format!("/onion3/{}:6529/p2p/{ID}", "e".repeat(56));
        let lo = format!("/ip4/127.0.0.1/tcp/47001/p2p/{ID}");
        let r = f.change(&PeerChange { add: Some(format!("{lo}\n{onion}")), remove: None, bootstrap: None }).unwrap();
        let added = r.view.peers.last().unwrap();
        assert_eq!(added.address, onion);
        assert!(added.reachable && added.why.is_empty());
        assert_eq!(r.message.split(" It counts").next().unwrap(), "Added. Connecting to it now.");
    }

    /// Why a peer can't be dialed, as Arti refuses local addresses through
    /// Tor (operator subject round 2: `peers list` said "not connected" with
    /// no reason for a loopback peer over Tor).
    #[test]
    fn a_peer_out_of_reach_says_why() {
        let tor = Reach { onion: true, through_tor: true, quic: false };
        let off = Reach { onion: false, through_tor: false, quic: true };
        let devnet = Reach { onion: false, through_tor: false, quic: false };
        let onion = format!("/onion3/{}:6529/p2p/{ID}", "a".repeat(56));
        assert_eq!(unreachable_why(&onion, tor), None);
        assert_eq!(unreachable_why(&onion, off), Some(words::WHY_NEEDS_TOR));
        for local in [
            "/ip4/127.0.0.1/tcp/47000",
            "/ip4/10.0.0.2/tcp/1",
            "/ip4/192.168.1.20/tcp/1",
            "/ip4/172.16.0.1/tcp/1",
            "/ip4/169.254.1.1/tcp/1",
            "/ip4/100.64.0.1/tcp/1",
            "/ip4/0.0.0.0/tcp/1",
            "/ip6/::1/tcp/1",
            "/ip6/fd00::1/tcp/1",
            "/ip6/fe80::1/tcp/1",
            "/ip6/::ffff:127.0.0.1/tcp/1",
            "/dns/LOCALHOST/tcp/1",
        ] {
            let a = format!("{local}/p2p/{ID}");
            assert!(is_local(&a), "{a}");
            assert_eq!(unreachable_why(&a, tor), Some(words::WHY_LOCAL), "{a}");
            assert_eq!(unreachable_why(&a, off), None, "{a}: dialed directly");
        }
        for public in
            ["/ip4/198.51.100.7/tcp/1", "/ip4/100.128.0.1/tcp/1", "/ip6/2001:db8::1/tcp/1", "/dns4/peer.example/tcp/1"]
        {
            assert!(!is_local(public), "{public}");
            assert_eq!(unreachable_why(public, tor), None, "{public}");
        }
        let quic = "/ip4/198.51.100.7/udp/1/quic-v1";
        assert_eq!(unreachable_why(quic, tor), Some(words::WHY_NOT_OVER_TOR));
        assert_eq!(unreachable_why(quic, devnet), Some(words::WHY_TCP_ONLY));
        assert_eq!(unreachable_why(quic, off), None);
        // What adding one says.
        assert!(added_words(Some(words::WHY_LOCAL), false).0.contains("only public addresses"));
        assert!(added_words(Some(words::WHY_NEEDS_TOR), false).0.contains("Tor off"));
        assert_eq!(added_words(None, true), ("Added. Connecting to it now.".to_string(), false));
        assert!(added_words(None, false).1);
        for w in [words::NOT_AN_ADDRESS, words::NO_PEER_ID, words::BOOTSTRAP_LINK] {
            assert!(!w.contains("operator") && !w.contains("history check"), "{w}");
        }
    }
}
