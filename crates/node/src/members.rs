//! Who takes part, and this node's connections (B96): the Network page's
//! `NetworkView.members` and `NetworkView.connections`, from what the node
//! holds and nothing else.
//!
//! - **Members.** Each account on a day's roster and its keys: weights from
//!   the roster, the account's TDH from the weights the roster was built
//!   with, its wallet from the grant behind each key. The day's signature of
//!   each key from the votes and certificates held; the days signed before
//!   from [`crate::books::Settings::signers`] and the final certificates
//!   held, counted only over the days this node knows the signers of
//!   (rc.26: any other day is not known here, never a miss); where each
//!   runs, its release and its Ethereum source from its newest signed
//!   CycleReport in memory.
//! - **Connections.** Each connected peer, how this node reaches it, and
//!   what it is where known: a Validator when its statements (D156,
//!   `ObjectQuery::PeerKeys`) name an account, a Bootstrap when this node
//!   lists it, else not known. A background round ([`refresh`]) asks each
//!   new peer once, and again after [`ASK_AGAIN_SECS`]; the API's snapshot
//!   only reads what the last round found, never the network.

use crate::core::{Core, CycleMem};
use crate::node::Shared;
use crate::standing::Listing;
use node_api::hex::{h32, key_code, parse32};
use node_api::ports::PeerRef;
use node_api::status::{
    agent_release_shown, ConnectionView, MemberAccount, MemberMachine, MemberReport, MembersView, LINK_DIRECT,
    LINK_LOCAL, LINK_RELAY, LINK_TOR, MEMBER_MISSED, MEMBER_NOT_KNOWN, MEMBER_NOT_YET, MEMBER_OTHER, MEMBER_SIGNED,
    PEER_BOOTSTRAP, PEER_UNKNOWN, PEER_VALIDATOR, SOFTWARE_DEVELOPMENT,
};
use node_api::sync::{ObjectQuery, SyncAnswer, SyncRequest};
use node_api::B32;
use protocol::messages::{flags, Certificate, CycleReportBody, CycleStatus, Roster};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// A peer's statements are asked again after this long (protocol time): a
/// Watcher that became a Signer names its account by then.
pub const ASK_AGAIN_SECS: u64 = 30 * 60;
/// How long one peer's answer is waited for.
const ASK_TIMEOUT: Duration = Duration::from_secs(20);

/// One connected peer as the last background round saw it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerSeen {
    /// The remote addresses of its connections (multiaddrs), never shown.
    pub addresses: Vec<String>,
    /// When its statements were last asked (protocol time); 0: never.
    pub asked_unix: u64,
    /// Its statements, as it last answered; `None` while it never answered.
    pub statements: Option<Vec<Vec<u8>>>,
    /// Whether this node ran through Tor at the last round: at home with
    /// Tor on, unless it connects without Tor on this network (B119).
    /// `None` before the first.
    pub through_tor: Option<bool>,
    /// 0.31.2: the release it named in identify, as the network read it
    /// at the last round that had it (`Network::peer_releases`); `None`
    /// while it has not identified. Dropped with the rest of its entry at
    /// the first round it is no longer connected (`refresh`).
    pub agent_release: Option<String>,
}

/// Names a CycleReport's `softwareId`: the release the signed release list
/// this node holds names by it.
pub type ReleaseNames = std::sync::Arc<dyn Fn(&B32) -> Option<String> + Send + Sync>;

/// The peers this node lists ([`Shared::bootstrap_peers`]): the release's
/// built-in ones, and the bootstrap entries of `config.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listed {
    /// The release's built-in peers (on a devnet, its genesis's), by peer ID.
    pub built_in: BTreeSet<String>,
    /// Every listed peer's ID, the built-in ones included.
    pub all: BTreeSet<String>,
}

/// The peer ID at the end of a bootstrap entry (`name=/onion3/…/p2p/ID`).
pub fn peer_id_of(entry: &str) -> Option<String> {
    let id = entry.rsplit_once("/p2p/")?.1.trim();
    (!id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric())).then(|| id.to_string())
}

/// One background round: the connected peers' addresses, the release each
/// named in identify and, for each new one or one asked [`ASK_AGAIN_SECS`]
/// ago, its statements. Peers no longer connected leave. Takes no lock
/// while it waits on the network.
pub(crate) fn refresh(shared: &Shared) {
    let now = shared.clock.now();
    let peers = shared.net.peers();
    let mut releases: BTreeMap<String, String> =
        shared.net.peer_releases().into_iter().map(|(p, r)| (p.0, r)).collect();
    let mut seen = shared.peers_seen.lock().unwrap_or_else(|p| p.into_inner()).clone();
    // How this node connects now, read once a round.
    let cfg = &shared.config;
    let mut tor_now: Option<bool> = None;
    let ids: BTreeSet<&str> = peers.iter().map(|p| p.0.as_str()).collect();
    seen.retain(|id, _| ids.contains(id.as_str()));
    for p in &peers {
        let e = seen.entry(p.0.clone()).or_default();
        if e.addresses.is_empty() {
            e.addresses = shared.net.peer_addresses(p);
        }
        // A round whose read missed it keeps the last.
        if let Some(r) = releases.remove(&p.0) {
            e.agent_release = Some(r);
        }
        let home_tor = cfg.tor && cfg.config.mode == node_api::Mode::Home;
        let now_tor = *tor_now.get_or_insert_with(|| home_tor && shared.net.without_tor_here() != Some(true));
        e.through_tor = Some(now_tor);
        if e.asked_unix == 0 || now >= e.asked_unix + ASK_AGAIN_SECS {
            e.asked_unix = now.max(1);
            if let Some(s) = ask(shared, p) {
                elsewhere(shared, p, &s);
                e.statements = Some(s);
            }
        }
    }
    *shared.peers_seen.lock().unwrap_or_else(|p| p.into_inner()) = seen;
}

/// rc.7: a statement of one of this node's keys from another machine stops
/// the key (`crate::elsewhere`).
fn elsewhere(shared: &Shared, p: &PeerRef, statements: &[Vec<u8>]) {
    let own_peer = shared.net.status().peer_id;
    let nid = shared.network.network_id;
    let mine: Vec<(B32, keys::bls::PublicKey)> = {
        let core = shared.lock();
        core.key_ids.iter().filter_map(|k| crate::elsewhere::own_key(&core, k).map(|pk| (*k, pk))).collect()
    };
    for st in statements.iter().take(protocol::peerkeys::PEER_KEYS_MAX) {
        for (k, pk) in &mine {
            if let Some(e) = crate::elsewhere::judge_statement(st, pk, &nid, &p.0, own_peer.as_deref()) {
                let mut core = shared.lock();
                let today = crate::core::day_of(core.now);
                crate::elsewhere::stop(shared, &mut core, *k, today, e, Some(p.0.clone()));
            }
        }
    }
}

fn ask(shared: &Shared, p: &PeerRef) -> Option<Vec<Vec<u8>>> {
    match shared.net.request(p, &SyncRequest::Objects(ObjectQuery::PeerKeys), ASK_TIMEOUT) {
        Ok(SyncAnswer::Objects(o)) => Some(o),
        _ => None,
    }
}

/// How this node reaches a peer from the addresses of its connections:
/// through Tor for an onion address, or whenever this node dials through
/// Tor (at home with Tor on, every connection runs through it); through a
/// relay's circuit; on this machine or a local network; else straight.
pub fn link_of(addresses: &[String], through_tor: bool) -> &'static str {
    if addresses.iter().any(|a| a.contains("/onion3/")) {
        return LINK_TOR;
    }
    if addresses.iter().any(|a| a.contains("/p2p-circuit")) {
        return LINK_RELAY;
    }
    if through_tor {
        return LINK_TOR;
    }
    if !addresses.is_empty() && addresses.iter().all(|a| is_local(a)) {
        return LINK_LOCAL;
    }
    LINK_DIRECT
}

/// A multiaddr on this machine or a local network.
fn is_local(addr: &str) -> bool {
    let mut parts = addr.split('/').skip(1);
    let (proto, host) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    match proto {
        "ip4" | "ip6" => match host.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(ip)) => {
                ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified()
            }
            Ok(std::net::IpAddr::V6(ip)) => {
                ip.is_loopback() || ip.is_unspecified() || (ip.segments()[0] & 0xfe00) == 0xfc00
            }
            Err(_) => false,
        },
        "dns" | "dns4" | "dns6" => host.eq_ignore_ascii_case("localhost"),
        _ => false,
    }
}

/// What [`connections`] knows of each key whose statement came from a
/// connected peer: the link, and where the peer runs when it is a data
/// center reached directly ([`place_of`]).
pub(crate) type KeyLinks = BTreeMap<B32, (String, Option<String>)>;

/// Where a peer reached directly runs, from its connections' addresses,
/// when one is a hosting provider's: "Frankfurt (europe-west3) · data
/// center · Google" (B78, `crate::labels::data_center_place`). `None` for
/// any other link or address; never the address.
pub fn place_of(addresses: &[String], link: &str) -> Option<String> {
    if link != LINK_DIRECT {
        return None;
    }
    addresses.iter().find_map(|a| {
        let mut parts = a.split('/').skip(1);
        match (parts.next(), parts.next()) {
            (Some("ip4" | "ip6"), Some(host)) => {
                host.parse::<std::net::IpAddr>().ok().and_then(|ip| crate::labels::data_center_place(&ip))
            }
            _ => None,
        }
    })
}

/// The connections now, and the link (and a data center's place) of each
/// key whose statement came from a connected peer.
pub(crate) fn connections(
    shared: &Shared,
    core: &Core,
    seen: &BTreeMap<String, PeerSeen>,
    listed: &Listed,
) -> (Vec<ConnectionView>, KeyLinks) {
    let cfg = &shared.config;
    let home_tor = cfg.tor && cfg.config.mode == node_api::Mode::Home;
    let nid = shared.network.network_id;
    let mut links = BTreeMap::new();
    let mut out = Vec::new();
    for (id, p) in seen {
        // Through Tor as the node ran at the last round (not while it
        // connects without Tor on this network).
        let link = link_of(&p.addresses, p.through_tor.unwrap_or(home_tor));
        let place = place_of(&p.addresses, link);
        let mut accounts = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for st in p.statements.iter().flatten().take(protocol::peerkeys::PEER_KEYS_MAX) {
            if let Ok(a) = protocol::peerkeys::account_of(id.as_bytes(), st, &core.grants.book, &nid) {
                if let Ok(s) = protocol::peerkeys::PeerKeyStatement::decode(st) {
                    keys.insert(s.key_id);
                    accounts.insert(a.to_string());
                    links.insert(s.key_id, (link.to_string(), place.clone()));
                }
            }
        }
        let role = if !accounts.is_empty() {
            PEER_VALIDATOR
        } else if listed.all.contains(id) {
            PEER_BOOTSTRAP
        } else {
            PEER_UNKNOWN
        };
        out.push(ConnectionView {
            peer_id: id.clone(),
            link: link.into(),
            role: role.into(),
            built_in: listed.built_in.contains(id),
            accounts: accounts.into_iter().collect(),
            keys: keys.iter().map(h32).collect(),
            agent_release: p.agent_release.as_deref().map(agent_release_shown),
        });
    }
    (out, links)
}

/// The connections and each key's link and data center place, as the last
/// background round saw them ([`connections`]): worked out once per cache,
/// for the network view and for Keys' account keys, which show the Network
/// page's words for where a key runs (rc.26).
pub(crate) fn peer_links(shared: &Shared, core: &Core) -> (Vec<ConnectionView>, KeyLinks) {
    let seen = shared.peers_seen.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let listed = shared.bootstrap_peers.lock().unwrap_or_else(|p| p.into_inner()).clone();
    connections(shared, core, &seen, &listed)
}

/// The newest signed daily report of each key that this node holds in
/// memory, of cycle `upto` or before, with its cycle: what the Network
/// page's members show ([`MemberMachine::report`]) and Keys' account keys
/// show too (rc.26: one source for where a key runs).
pub(crate) fn newest_reports(core: &Core, upto: u32) -> BTreeMap<B32, (u32, &CycleReportBody)> {
    let mut out: BTreeMap<B32, (u32, &CycleReportBody)> = BTreeMap::new();
    for (d, m) in core.cycles.range(..=upto).rev() {
        for (k, (r, _)) in &m.reports {
            if r.body.status == CycleStatus::Signed {
                out.entry(*k).or_insert((*d, &r.body));
            }
        }
    }
    out
}

/// What a signed report says ([`MemberReport`]), with its `softwareId`
/// named by `name`.
pub fn report_of(day: u32, body: &CycleReportBody, name: &dyn Fn(&B32) -> Option<String>) -> MemberReport {
    MemberReport {
        cycle_day: day,
        infrastructure: body.infrastructure.map(|i| crate::labels::infrastructure_label(i).to_string()),
        continent: body.continent.map(|c| crate::labels::continent_code(c).to_string()),
        country: body.country.map(|c| c.as_str().to_string()),
        state: body.state.as_ref().map(|s| s.as_str().to_string()),
        metro: body.metro.as_ref().map(|m| m.id().to_string()),
        software: name(&body.software_id),
        source_class: body.source_class.map(|c| node_api::types::class_code(c).to_string()),
    }
}

/// A `softwareId` by name: a development build's, this build's own, or one
/// the signed release list names; `None` otherwise.
pub fn software_name(id: &B32, own: &B32, list: Option<&ReleaseNames>) -> Option<String> {
    if *id == crate::reports::development_software_id() {
        return Some(SOFTWARE_DEVELOPMENT.into());
    }
    if let Some(n) = list.and_then(|f| f(id)) {
        return Some(n);
    }
    (*id == *own).then(|| node_api::RELEASE.to_string())
}

/// Days of `days` in the `n` days before `day`, from `from` on: none when
/// `from` is `day` or later (a range from past its end panics).
pub fn signed_in(days: &BTreeSet<u32>, day: u32, n: u32, from: Option<u32>) -> u32 {
    let lo = day.saturating_sub(n).max(from.unwrap_or(0));
    if lo >= day {
        return 0;
    }
    days.range(lo..day).count() as u32
}

/// The days from `from` to the day before `day` that are not in `known`:
/// days whose signers this node doesn't hold (rc.26). None when `from` is
/// `day` or later.
pub fn unknown_in(known: &BTreeSet<u32>, from: u32, day: u32) -> u32 {
    (from..day).filter(|d| !known.contains(d)).count() as u32
}

/// [`MemberMachine::unknown_7`] and `unknown_30`: of the `n` days before
/// `day`, from `floor` on (the first day the key could sign), those not in
/// `known`. With no floor, the whole `n` days.
pub fn unknown_of_last(known: &BTreeSet<u32>, day: u32, n: u32, floor: Option<u32>) -> u32 {
    unknown_in(known, day.saturating_sub(n).max(floor.unwrap_or(0)), day)
}

/// [`MemberMachine::unknown_after_last`]: the days after `last`, before
/// `day`, not in `known`; with no `last`, those from `floor` on; `None`
/// with neither.
pub fn unknown_after(known: &BTreeSet<u32>, day: u32, last: Option<u32>, floor: Option<u32>) -> Option<u32> {
    let from = match last {
        Some(l) => l.saturating_add(1),
        None => floor?,
    };
    Some(unknown_in(known, from, day))
}

/// [`MemberMachine::first_signed_sure`] and `KeyView::first_signed_sure`
/// for a key this node knows signed first on `first`: every day from
/// `floor` (the first day it could sign) to the day before is in `known`,
/// so it signed none of them. With no floor nothing says so.
pub fn first_is_sure(known: &BTreeSet<u32>, first: u32, floor: Option<u32>) -> bool {
    floor.is_some_and(|f| unknown_in(known, f, first) == 0)
}

/// Whether a certificate says who signed its day (rc.26): FINAL, and
/// STRONG, more than two thirds of W signed it. FINAL alone is only the
/// final time's stamp: a node that held no other vote then stamps its
/// one-signer certificate FINAL all the same, and every other key would
/// read as missing. Network's members, Keys' account keys and the record
/// of who signed ([`crate::books::Settings::record_signers`]) take a day
/// from such a certificate only.
pub fn strong_final(x: &Certificate) -> bool {
    x.has(flags::FINAL) && protocol::certificate::level(x.signed_weight, x.w) == protocol::certificate::Level::Strong
}

/// Who signed each day before `before`, as this node knows it from its
/// sources besides the record of who signed (rc.26): `finals`, the signers
/// of each day's STRONG final certificate in memory; `agreed`, the day the
/// network agreed on when this node joined, where a day has no such
/// certificate here; and `chain`, the days the checkpoint chain checked,
/// whose signers join the day's (as Keys' account keys read them).
pub fn day_signers<'a>(
    finals: impl IntoIterator<Item = (u32, BTreeSet<B32>)>,
    agreed: Option<(u32, BTreeSet<B32>)>,
    chain: impl IntoIterator<Item = (u32, &'a BTreeSet<B32>)>,
    before: u32,
) -> BTreeMap<u32, BTreeSet<B32>> {
    let mut out: BTreeMap<u32, BTreeSet<B32>> =
        finals.into_iter().filter(|(d, s)| *d < before && !s.is_empty()).collect();
    if let Some((d, s)) = agreed.filter(|(d, _)| *d < before) {
        out.entry(d).or_insert(s);
    }
    for (d, s) in chain.into_iter().filter(|(d, _)| *d < before) {
        out.entry(d).or_default().extend(s.iter().copied());
    }
    out
}

/// [`day_signers`] from what `core` holds, and with the record of who
/// signed the days known here before `before`: those whose final
/// certificate's signers this node holds. Only these count, signed or
/// not; any other day is not known here, never a miss (owner, 22 Nov: a
/// laptop that was off three days showed every validator missing them).
/// Someone signed every recorded day, so a day the record holds for any
/// key is known.
pub(crate) fn known_days(core: &Core, before: u32) -> (BTreeMap<u32, BTreeSet<B32>>, BTreeSet<u32>) {
    let finals = core.cycles.range(..before).filter_map(|(d, m)| {
        let x = m.certs.values().filter(|x| strong_final(x)).max_by_key(|x| x.signed_weight)?;
        // Its signers on the roster it was made on; none while this node
        // holds no such roster, and then the day isn't known.
        Some((*d, m.signers_of(x)))
    });
    let agreed = match (core.agreed_cert.as_ref(), core.agreed_roster.as_deref()) {
        // One rule (rc.26): the agreed day says who signed only as a STRONG
        // final certificate does.
        (Some(x), Some(r)) if strong_final(x) => Some((x.cycle_day, crate::core::signers_in(x, r))),
        _ => None,
    };
    let live = day_signers(finals, agreed, core.chain.days.iter().map(|(d, x)| (*d, &x.signers)), before);
    // The record's days rc.25 kept unchecked (before signers_trusted_from)
    // are known only where a STRONG final or the checkpoint chain says so
    // again (rc.26).
    let trusted = |d: &u32| core.settings.signers_trusted_from.is_none_or(|t| *d >= t) || live.contains_key(d);
    let known = core
        .settings
        .signers
        .values()
        .flatten()
        .copied()
        .filter(trusted)
        .chain(live.keys().copied())
        .filter(|d| *d < before)
        .collect();
    (live, known)
}

/// The first day any authorization listed `key`, where this node can be
/// sure of it (rc.26): for each wallet whose held authorizations list it,
/// the first of them that does, when every one before it from #1 is held
/// here (so none earlier listed it) and its first day is settled. `None`
/// when any wallet's is not sure. A lapse and a rejoin don't move it, as
/// they move the first roster that lists the key.
pub(crate) fn first_listed(core: &Core, key: &B32) -> Option<u32> {
    let wallets: BTreeSet<_> = core.grants.book.grants_listing(key).map(|g| g.wallet()).collect();
    let listings: Vec<Vec<Listing>> = wallets
        .into_iter()
        .map(|w| {
            core.grants
                .held
                .iter()
                .filter(|(_, g)| g.grant.account == w)
                .map(|(h, g)| Listing {
                    auth_version: g.grant.auth_version,
                    lists: g.grant.keys.iter().any(|k| k.pubkey.key_id() == *key),
                    day: crate::standing::grant_day(core, h).unwrap_or(u32::MAX),
                    settled: crate::standing::grant_day_settled(core, h).unwrap_or(false),
                })
                .collect()
        })
        .collect();
    first_listing(&listings)
}

/// [`first_listed`] from each wallet's held authorizations: the first day
/// of the first one that lists the key, when every one before it from #1
/// is held and its day is settled; the earliest over the wallets, `None`
/// when any is not sure (or none lists it).
pub fn first_listing(wallets: &[Vec<Listing>]) -> Option<u32> {
    let mut first: Option<u32> = None;
    for held in wallets {
        let l = held.iter().filter(|g| g.lists).min_by_key(|g| g.auth_version)?;
        if !l.settled || !(1..l.auth_version).all(|n| held.iter().any(|g| g.auth_version == n)) {
            return None;
        }
        first = Some(first.map_or(l.day, |f| f.min(l.day)));
    }
    first
}

/// [`MemberMachine::first_signed_sure`] and `KeyView::first_signed_sure`
/// (rc.26, one rule for Network and Keys): whether `first`, the first day
/// this node knows `key` signed, is its first signature. The floor is the
/// later of the first day an authorization listed it where that is sure
/// ([`first_listed`]) and `first_day`, the network's first where exact;
/// a key's first roster is no floor, as a lapse and rejoin moves it.
///
/// A verdict once sure is kept ([`crate::books::Settings::first_signed_sure`],
/// [`remember_first_signed`]): it stays while `first` does, also once the
/// days before it leave the record of who signed. For this computer's own
/// key a day its own record holds unsigned is known too ([`own_unsigned`]).
pub(crate) fn first_signed_sure(
    core: &Core,
    known: &BTreeSet<u32>,
    key: &B32,
    first: Option<u32>,
    first_day: Option<u32>,
) -> bool {
    first.is_some_and(|f| {
        let hex = h32(key);
        let kept = core.settings.first_signed_sure.get(&hex).copied();
        // No key signs before the network's first day, whatever its
        // authorization's reference block says.
        let floor = first_listed(core, key).filter(|l| *l <= f).max(first_day);
        // A day before it whose signers this node holds lists the key: it
        // signed before `first` (rc.26).
        let from = floor.unwrap_or(0).min(f);
        let before = core.settings.signers.get(&hex).is_some_and(|d| d.range(from..f).next().is_some())
            || core.chain.days.range(from..f).any(|(_, x)| x.signers.contains(key));
        if before {
            return false;
        }
        // The record's days from before rc.26 checked them (rc.25 kept any
        // FINAL's signers) make nothing sure, unless held again here.
        let trusted: BTreeSet<u32> = match core.settings.signers_trusted_from {
            Some(t) => known
                .iter()
                .copied()
                .filter(|d| {
                    *d >= t
                        || core.chain.days.contains_key(d)
                        || core.cycles.get(d).is_some_and(|c| c.certs.values().any(strong_final))
                })
                .collect(),
            None => known.clone(),
        };
        kept == Some(f) || sure_by(&trusted, &own_unsigned(core, key), f, floor)
    })
}

/// rc.26, once after an upgrade from rc.25, whose record of who signed
/// ([`crate::books::Settings::signers`]) took any FINAL certificate's
/// signers, a one-signer one too: each recorded day held in memory with no
/// STRONG final certificate leaves the record (the catch-up asks peers for
/// the day's again), and the record's days before the oldest day in memory
/// make no first signature sure ([`crate::books::Settings::signers_trusted_from`]).
/// Whether it ran.
pub(crate) fn check_signers(core: &mut Core) -> bool {
    if core.settings.signers_checked {
        return false;
    }
    let Some(oldest) = core.cycles.keys().next().copied() else { return false };
    let strong_view =
        |v: &node_api::status::CertificateView| v.level == "STRONG" && v.flags.iter().any(|f| f == "FINAL");
    let weak: BTreeSet<u32> = core
        .cycles
        .iter()
        .filter(|(_, c)| {
            !c.certs.values().any(strong_final)
                && !c.record.certificate.iter().chain(&c.record.other_roots).any(strong_view)
        })
        .map(|(d, _)| *d)
        .collect();
    for days in core.settings.signers.values_mut() {
        days.retain(|d| !weak.contains(d));
    }
    core.settings.signers.retain(|_, d| !d.is_empty());
    core.settings.signers_trusted_from = Some(oldest);
    core.settings.signers_checked = true;
    true
}

/// [`first_is_sure`] over `known` and the days `own` (this computer's own
/// record of its key, unsigned) adds.
pub fn sure_by(known: &BTreeSet<u32>, own: &BTreeSet<u32>, first: u32, floor: Option<u32>) -> bool {
    if own.is_empty() {
        return first_is_sure(known, first, floor);
    }
    let all: BTreeSet<u32> = known.union(own).copied().collect();
    first_is_sure(&all, first, floor)
}

/// The days this computer's own record holds its key `key` unsigned
/// (rc.26): such a key signs nowhere else while this node never saw it sign
/// on another computer (`Settings::key_elsewhere`), so the day is one it
/// didn't sign, known here, though its final certificate isn't held (a
/// laptop authorized on Monday that was off, or downloading the history,
/// until Wednesday). Empty for another computer's key.
fn own_unsigned(core: &Core, key: &B32) -> BTreeSet<u32> {
    if !core.key_ids.contains(key) || core.settings.key_elsewhere.contains_key(&h32(key)) {
        return BTreeSet::new();
    }
    core.cycles
        .iter()
        .filter(|(_, c)| c.outcome(key).is_some_and(|o| o.outcome != node_api::status::Outcome::Signed))
        .map(|(d, _)| *d)
        .collect()
}

/// Keeps each sure first signed day ([`first_signed_sure`] into
/// [`crate::books::Settings::first_signed_sure`], rc.26) of this computer's
/// keys, first as Keys reads it, and of today's roster's, first as the
/// Network page reads it. The earliest sure day of a key is kept; a key
/// already kept at its first is not judged again. Whether anything
/// changed.
pub(crate) fn remember_first_signed(core: &mut Core, today: u32, first_day: Option<u32>) -> bool {
    let (_, known) = known_days(core, today.saturating_add(1));
    let mut firsts: Vec<(B32, u32)> = Vec::new();
    for k in &core.key_ids {
        let hex = h32(k);
        let mine = core
            .cycles
            .iter()
            .find(|(_, c)| c.outcome(k).is_some_and(|o| o.outcome == node_api::status::Outcome::Signed));
        let first = core.settings.first_signed.get(&hex).copied().into_iter().chain(mine.map(|(d, _)| *d)).min();
        firsts.extend(first.map(|f| (*k, f)));
    }
    if let Some((_, roster)) = members_cycle(core, today) {
        for e in &roster.entries {
            let hex = h32(&e.key_id);
            let own = core.key_ids.contains(&e.key_id);
            let first = [
                core.settings.signers_first.get(&hex).copied(),
                core.settings.first_signed.get(&hex).copied().filter(|_| own),
                core.settings.signers.get(&hex).and_then(|d| d.first().copied()),
            ]
            .into_iter()
            .flatten()
            .min();
            firsts.extend(first.map(|f| (e.key_id, f)));
        }
    }
    let sure: Vec<(String, u32)> = firsts
        .into_iter()
        .filter(|(k, f)| core.settings.first_signed_sure.get(&h32(k)) != Some(f))
        .filter(|(k, f)| first_signed_sure(core, &known, k, Some(*f), first_day))
        .map(|(k, f)| (h32(&k), f))
        .collect();
    let mut changed = false;
    for (hex, f) in sure {
        let at = core.settings.first_signed_sure.entry(hex).or_insert(u32::MAX);
        if f < *at {
            *at = f;
            changed = true;
        }
    }
    // Only this computer's keys and those on a roster in memory (the last
    // eight days and any not frozen) are kept.
    let current: BTreeSet<String> = core
        .key_ids
        .iter()
        .chain(
            core.cycles
                .values()
                .filter_map(|c| c.build.as_ref())
                .flat_map(|b| b.roster.entries.iter().map(|e| &e.key_id)),
        )
        .map(h32)
        .collect();
    let before = core.settings.first_signed_sure.len();
    core.settings.first_signed_sure.retain(|k, _| current.contains(k));
    changed | (core.settings.first_signed_sure.len() != before)
}

/// The day's state of a key: on the leading result's certificate or with a
/// vote for it (the certificate alone once it is final), on another result,
/// or neither, before or after signing closed. After the close, a miss
/// only where this node `knows` (it holds the day's final certificate, or
/// the key is its own); else not known here (rc.26).
pub fn today_of(
    lead: bool,
    lead_final: bool,
    voted_lead: bool,
    other: bool,
    closed: bool,
    knows: bool,
) -> &'static str {
    if lead || (voted_lead && !lead_final) {
        MEMBER_SIGNED
    } else if other {
        MEMBER_OTHER
    } else if closed && knows {
        MEMBER_MISSED
    } else if closed {
        MEMBER_NOT_KNOWN
    } else {
        MEMBER_NOT_YET
    }
}

/// The day the members are shown for, and its roster: today's when held,
/// else the newest held in memory. A joiner that checks certificates on
/// peers' rosters (B93) can hand such a roster in here.
fn members_cycle(core: &Core, today: u32) -> Option<(&CycleMem, &Roster)> {
    fn of(c: &CycleMem) -> Option<&Roster> {
        c.build.as_ref().map(|b| &b.roster).filter(|r| !r.entries.is_empty())
    }
    if let Some(c) = core.cycles.get(&today) {
        if let Some(r) = of(c) {
            return Some((c, r));
        }
    }
    core.cycles.range(..=today).rev().find_map(|(_, c)| of(c).map(|r| (c, r)))
}

/// `NetworkView.members`, or `None` while this node holds no roster.
/// `first_day`: the network's first day where this node is sure of it
/// (`NetworkView.first_day_exact`): no key signed before it.
pub(crate) fn members(
    shared: &Shared,
    core: &Core,
    today: u32,
    links: &KeyLinks,
    names: Option<&ReleaseNames>,
    first_day: Option<u32>,
) -> Option<MembersView> {
    let (c, roster) = members_cycle(core, today)?;
    let day = c.record.day;
    let nid = shared.network.network_id;
    let now = core.now.max(shared.clock.now());
    let build = c.build.as_ref()?;
    // The leading result: the heaviest certificate held, else this node's
    // own root.
    let lead_cert = c.certs.values().max_by_key(|x| x.signed_weight);
    let lead_root = lead_cert.map(|x| x.root(&nid)).or_else(|| c.own_root());
    let lead_final = lead_cert.is_some_and(|x| x.has(flags::FINAL));
    // Each certificate's signers on the roster it was made on (one made
    // before the roster grew read as none against today's).
    let lead_signers: BTreeSet<B32> = lead_cert.map(|x| c.signers_of(x)).unwrap_or_default();
    let mut other_signers: BTreeSet<B32> = BTreeSet::new();
    for (root, x) in &c.certs {
        if Some(*root) != lead_root {
            other_signers.extend(c.signers_of(x));
        }
    }
    let closed = now > c.window.closes;
    // rc.26: who signed the day itself, once this node knows it: its
    // STRONG final certificate here, else the record of who signed, which
    // also takes a peer's STRONG final certificate of a day whose own final
    // one here is weak (a node that held no other vote at the final time).
    let day_record: Option<BTreeSet<B32>> =
        c.certs.values().filter(|x| strong_final(x)).max_by_key(|x| x.signed_weight).map(|x| c.signers_of(x)).or_else(
            || {
                let book = &core.settings.signers;
                book.values().any(|s| s.contains(&day)).then(|| {
                    book.iter().filter(|(_, s)| s.contains(&day)).filter_map(|(k, _)| parse32(k).ok()).collect()
                })
            },
        );
    // Who signed each day before it, and the days known here
    // ([`known_days`]): only those count, signed or not.
    let (live, known) = known_days(core, day);
    let signers_from = core.settings.signers_from.into_iter().chain(live.keys().next().copied()).min();
    let own_keys: BTreeSet<B32> = core.key_ids.iter().copied().collect();
    // The wallets of this computer's accounts (rc.26: never one that left).
    let own_wallets: BTreeSet<String> = crate::account::own_account(core, today)
        .map(|o| o.wallets.iter().chain(o.others.iter().flatten()).map(ToString::to_string).collect())
        .unwrap_or_default();
    let name = |id: &B32| software_name(id, &core.software_id, names);
    // The newest signed report of each key in memory, the day's or before.
    let reports: BTreeMap<B32, MemberReport> =
        newest_reports(core, day).into_iter().map(|(k, (d, body))| (k, report_of(d, body, &name))).collect();
    // The rosters held in memory up to the day, oldest first: a key on
    // none but the newest few started since (`MemberMachine::listed_from`).
    let rostered: Vec<(u32, BTreeSet<B32>)> = core
        .cycles
        .range(..=day)
        .filter_map(|(d, m)| m.build.as_ref().map(|b| (*d, &b.roster)))
        .filter(|(_, r)| !r.entries.is_empty())
        .map(|(d, r)| (d, r.entries.iter().map(|e| e.key_id).collect()))
        .collect();
    let mut accounts: BTreeMap<B32, MemberAccount> = BTreeMap::new();
    for e in &roster.entries {
        let k = e.key_id;
        let hex = h32(&k);
        let votes = c.votes.of_key(&k);
        let voted_lead = votes.iter().any(|v| Some(v.vote().cycle_root) == lead_root)
            || lead_root.is_some_and(|r| c.wrapped.contains(&(r, k)));
        let other =
            other_signers.contains(&k) || votes.iter().any(|v| lead_root.is_some_and(|r| v.vote().cycle_root != r));
        let own = own_keys.contains(&k);
        // After the close, "didn't sign" only where the day's record says
        // so, or of this node's own key; once it is known, the record says
        // who signed, not a weak certificate this node made alone.
        let today_state = match &day_record {
            Some(r) => today_of(r.contains(&k), true, voted_lead, other, closed, true),
            None => today_of(lead_signers.contains(&k), lead_final, voted_lead, other, closed, own),
        };
        let signed = today_state == MEMBER_SIGNED;
        let own_signed = own.then(|| c.outcome(&k).and_then(|o| o.signed_unix)).flatten();
        let mut days: BTreeSet<u32> = core.settings.signers.get(&hex).cloned().unwrap_or_default();
        days.extend(live.iter().filter(|(_, s)| s.contains(&k)).map(|(d, _)| *d));
        if signed {
            days.insert(day);
        }
        let own_first = core.settings.first_signed.get(&hex).copied().filter(|_| own);
        let first = [core.settings.signers_first.get(&hex).copied(), own_first, days.first().copied()]
            .into_iter()
            .flatten()
            .min();
        let last = days.range(..=day).next_back().copied();
        // The first day it could sign in its current run (rc.26), for the
        // counts: the later of its first roster held and the first day of
        // its authorization's run where that is settled (a restarted node
        // holds few rosters), the days before neither counted nor not
        // known; with neither, the network's first day.
        let st = crate::standing::standing(core, today, &k);
        let authorized =
            crate::standing::listed_since(core, today, &k, &st, first).filter(|s| s.1 && s.0 <= day).map(|s| s.0);
        let listed = listed_from(&rostered, &k).max(authorized);
        let floor = listed.max(first_day);
        let machine = MemberMachine {
            key_id: hex,
            code: key_code(&e.pubkey.to_bytes()),
            weight: e.weight,
            own,
            today: today_state.into(),
            signed_unix: if signed { own_signed.or_else(|| c.vote_seen.get(&k).copied()) } else { None },
            first_signed_day: first,
            // One rule with Keys' KeyView: from its first listing ever.
            first_signed_sure: first_signed_sure(core, &known, &k, first, first_day),
            last_signed_day: last,
            unknown_after_last: unknown_after(&known, day, last, floor),
            signed_7: signed_in(&days, day, 7, listed),
            signed_30: signed_in(&days, day, 30, listed),
            known_7: signed_in(&known, day, 7, listed),
            known_30: signed_in(&known, day, 30, listed),
            unknown_7: unknown_of_last(&known, day, 7, floor),
            unknown_30: unknown_of_last(&known, day, 30, floor),
            report: reports.get(&k).cloned(),
            link: links.get(&k).map(|l| l.0.clone()),
            place: links.get(&k).and_then(|l| l.1.clone()),
            listed_from: listed,
        };
        let wallet = core.grants.book.get(&e.grant_hash).map(|g| g.wallet().to_string()).unwrap_or_default();
        let a = accounts.entry(e.cid).or_insert_with(|| MemberAccount {
            wallet: wallet.clone(),
            tdh: c.weights.as_ref().and_then(|w| w.identity_tdh.get(&e.cid).copied()).unwrap_or(0),
            weight: 0,
            own: false,
            machines: vec![],
        });
        a.weight = a.weight.saturating_add(e.weight);
        a.own |= own || own_wallets.contains(&wallet);
        a.machines.push(machine);
    }
    let mut accounts: Vec<MemberAccount> = accounts
        .into_values()
        .map(|mut a| {
            if a.tdh == 0 {
                a.tdh = a.weight;
            }
            a.machines.sort_by(|x, y| y.weight.cmp(&x.weight).then(x.key_id.cmp(&y.key_id)));
            a
        })
        .collect();
    accounts.sort_by(|x, y| y.weight.cmp(&x.weight).then(x.wallet.cmp(&y.wallet)));
    Some(MembersView { cycle_day: day, w: build.w, signers_from, accounts })
}

/// [`MemberMachine::listed_from`]: the first of `rostered` (each day's
/// roster keys, oldest first) that lists `k`, unless it is the oldest:
/// then an earlier roster, not held, may list it too.
fn listed_from(rostered: &[(u32, BTreeSet<B32>)], k: &B32) -> Option<u32> {
    let oldest = rostered.first().map(|(d, _)| *d);
    let first = rostered.iter().find(|(_, keys)| keys.contains(k)).map(|(d, _)| *d)?;
    (Some(first) != oldest).then_some(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// rc.26 (Network judge): a laptop authorized on day 90 that was off,
    /// or downloading the history, until 96: its own record holds 92 to 94
    /// as unsigned, so its first signature on 96 is sure, where the days
    /// known from final certificates alone leave it "on or before".
    #[test]
    fn this_computers_own_record_makes_its_first_signature_sure() {
        let known: BTreeSet<u32> = [90, 91, 95].into_iter().collect();
        let own: BTreeSet<u32> = [92, 93, 94].into_iter().collect();
        assert!(!sure_by(&known, &BTreeSet::new(), 96, Some(90)), "92 to 94 not known");
        assert!(sure_by(&known, &own, 96, Some(90)), "its own record: not signed");
        assert!(!sure_by(&known, &own, 96, None), "with no floor nothing says so");
        assert!(!sure_by(&known, &[93].into_iter().collect(), 96, Some(90)), "92 and 94 still not known");
    }

    /// rc.9 (owner): a validator that started today showed "0 of 3" for
    /// its last 7 days. The days before the first roster that lists it are
    /// days it couldn't sign; on the oldest roster held, nothing is known
    /// of the days before (a node that restarted holds today's alone).
    #[test]
    fn a_key_is_listed_from_its_first_roster_unless_that_is_the_oldest_held() {
        let (a, b, c) = ([1; 32], [2; 32], [3; 32]);
        let rostered = vec![
            (100, BTreeSet::from([a])),
            (101, BTreeSet::from([a, b])),
            (102, BTreeSet::from([a, b])),
            (103, BTreeSet::from([a, b, c])),
        ];
        assert_eq!(listed_from(&rostered, &a), None, "on the oldest roster held: maybe earlier ones too");
        assert_eq!(listed_from(&rostered, &b), Some(101));
        assert_eq!(listed_from(&rostered, &c), Some(103), "its first day");
        assert_eq!(listed_from(&rostered, &[4; 32]), None, "on no roster held");
        assert_eq!(listed_from(&rostered[3..], &c), None, "today's roster alone, as after a restart");
        assert_eq!(listed_from(&[], &a), None);
    }

    #[test]
    fn a_connection_is_tor_relayed_local_or_direct() {
        let onion = format!("/onion3/{}:6529", "a".repeat(56));
        assert_eq!(link_of(&[onion], false), LINK_TOR);
        assert_eq!(link_of(&["/ip4/198.51.100.7/tcp/6530/p2p/X/p2p-circuit".into()], false), LINK_RELAY);
        assert_eq!(link_of(&["/ip4/198.51.100.7/tcp/6530".into()], false), LINK_DIRECT);
        assert_eq!(link_of(&["/ip4/198.51.100.7/tcp/6530".into()], true), LINK_TOR, "at home every dial is Tor's");
        assert_eq!(link_of(&[], true), LINK_TOR);
        assert_eq!(link_of(&[], false), LINK_DIRECT);
        for local in
            ["/ip4/127.0.0.1/tcp/6530", "/ip4/192.168.1.20/tcp/6530", "/ip6/::1/tcp/1", "/dns4/localhost/tcp/1"]
        {
            assert_eq!(link_of(&[local.into()], false), LINK_LOCAL, "{local}");
        }
        assert_eq!(link_of(&["/ip6/2001:db8::1/tcp/6530".into()], false), LINK_DIRECT);
    }

    /// B78: a machine reached directly at a hosting provider's address shows
    /// where it runs; through Tor, a relay, locally, or at a home line's
    /// address, nothing (the geo fixtures: Hetzner's 203.0.113.0/24 in DE,
    /// a home line in GR).
    #[test]
    fn a_data_center_reached_directly_shows_where_it_runs() {
        let fixtures = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../geo/tests/fixtures/data");
        assert!(crate::labels::ip_place(&[fixtures]).is_some());
        let dc = vec!["/ip4/203.0.113.10/tcp/6530".to_string()];
        assert_eq!(place_of(&dc, LINK_DIRECT).as_deref(), Some("Germany · data center · Hetzner"));
        for link in [LINK_TOR, LINK_RELAY, LINK_LOCAL] {
            assert_eq!(place_of(&dc, link), None, "{link}");
        }
        assert_eq!(place_of(&["/ip6/2001:db8:8::1/tcp/6530".into()], LINK_DIRECT), None, "a home line");
        assert_eq!(place_of(&["/dns4/node.example/tcp/6530".into()], LINK_DIRECT), None);
        assert_eq!(place_of(&[], LINK_DIRECT), None);
    }

    #[test]
    fn a_bootstrap_entry_names_its_peer() {
        assert_eq!(peer_id_of("friend=/onion3/abc:6529/p2p/12D3KooWAbc").as_deref(), Some("12D3KooWAbc"));
        assert_eq!(peer_id_of("/ip4/198.51.100.7/tcp/6530/p2p/12D3KooWX").as_deref(), Some("12D3KooWX"));
        assert_eq!(peer_id_of("/ip4/198.51.100.7/tcp/6530"), None);
        assert_eq!(peer_id_of("/p2p/"), None);
    }

    #[test]
    fn days_signed_count_the_days_before_from_the_first_known() {
        let days: BTreeSet<u32> = [90, 95, 96, 97, 99, 100].into_iter().collect();
        assert_eq!(signed_in(&days, 100, 7, None), 4, "93..=99, not the day itself");
        assert_eq!(signed_in(&days, 100, 30, None), 5);
        assert_eq!(signed_in(&days, 100, 30, Some(96)), 3, "nothing before the record began");
        assert_eq!(signed_in(&BTreeSet::new(), 5, 7, None), 0);
        // A record that begins on the day or after it: nothing, no panic.
        assert_eq!(signed_in(&days, 100, 7, Some(100)), 0);
        assert_eq!(signed_in(&days, 100, 7, Some(101)), 0);
    }

    #[test]
    fn the_day_is_signed_another_result_not_yet_missed_or_not_known() {
        assert_eq!(today_of(true, true, true, false, true, true), MEMBER_SIGNED);
        assert_eq!(today_of(false, false, true, false, false, false), MEMBER_SIGNED, "a vote before the final time");
        assert_eq!(today_of(false, true, true, false, true, true), MEMBER_MISSED, "late: not on the final certificate");
        assert_eq!(today_of(false, false, false, true, false, false), MEMBER_OTHER);
        assert_eq!(today_of(false, false, false, false, false, false), MEMBER_NOT_YET);
        assert_eq!(today_of(false, false, false, false, true, true), MEMBER_MISSED, "the final certificate lacks it");
        // rc.26 (audit row 5): closed, and no final certificate here yet.
        assert_eq!(today_of(false, false, false, false, true, false), MEMBER_NOT_KNOWN);
        assert_eq!(today_of(false, false, true, false, true, false), MEMBER_SIGNED, "its vote is held");
    }

    /// rc.26 (owner, 22 Nov): a laptop off three of the last seven days
    /// showed every validator missing them. Only the days this node holds
    /// a final certificate's signers of count; the others are not known
    /// here, apart, never a miss.
    #[test]
    fn a_day_not_known_here_is_counted_neither_way() {
        let d = 100;
        // Known: 93, 94, then off 95..=97, then 98, 99.
        let known: BTreeSet<u32> = [93, 94, 98, 99].into_iter().collect();
        let signed: BTreeSet<u32> = [93, 94, 98, 99, 100].into_iter().collect();
        assert_eq!(signed_in(&signed, d, 7, None), 4);
        assert_eq!(signed_in(&known, d, 7, None), 4, "4 of 4 known");
        assert_eq!(unknown_of_last(&known, d, 7, Some(1)), 3, "95, 96, 97");
        // From its first roster or the network's first day: a day before is
        // neither known nor unknown.
        assert_eq!(unknown_of_last(&known, d, 7, Some(96)), 2);
        assert_eq!(unknown_of_last(&known, d, 30, Some(90)), 6, "90, 91, 92 and 95, 96, 97");
        assert_eq!(unknown_of_last(&known, d, 7, None), 3);
        assert_eq!(unknown_of_last(&known, d, 7, Some(100)), 0, "its first day");
    }

    /// rc.26: "Last signed" says no day as the newest when later days are
    /// not known here, and "Not yet" only when every day it could sign is.
    #[test]
    fn the_days_after_the_last_signed_not_known_here_are_counted() {
        let known: BTreeSet<u32> = [93, 94, 98, 99].into_iter().collect();
        assert_eq!(unknown_after(&known, 100, Some(94), Some(90)), Some(3), "95, 96, 97: it may have signed one");
        assert_eq!(unknown_after(&known, 100, Some(98), Some(90)), Some(0), "98 is its newest");
        assert_eq!(unknown_after(&known, 100, Some(100), Some(90)), Some(0), "signed the day itself");
        // None signed: from the first day it could sign.
        assert_eq!(unknown_after(&known, 100, None, Some(98)), Some(0), "it signed none");
        assert_eq!(unknown_after(&known, 100, None, Some(93)), Some(3));
        assert_eq!(unknown_after(&known, 100, None, None), None, "nothing bounds them");
    }

    /// rc.26 (audit row 3): a node installed on a Friday said every
    /// validator had signed since that Friday. The first day this node
    /// knows a key signed is its first signature only when every day before
    /// it that the key could sign is known here.
    #[test]
    fn a_first_signed_day_is_sure_only_with_every_day_before_it_known() {
        let known: BTreeSet<u32> = [96, 97, 98, 99].into_iter().collect();
        assert!(!first_is_sure(&known, 96, Some(90)), "the first day recorded: on or before it");
        assert!(first_is_sure(&known, 96, Some(96)), "it couldn't sign before");
        assert!(first_is_sure(&known, 98, Some(96)), "96 and 97 known, not signed");
        assert!(!first_is_sure(&known, 96, None), "nothing says when it could first sign");
        let gap: BTreeSet<u32> = [90, 91, 95].into_iter().collect();
        assert!(!first_is_sure(&gap, 95, Some(90)), "off 92 to 94: it may have signed then");
        assert!(first_is_sure(&gap, 91, Some(90)));
    }

    fn cert(signed_weight: u64, w: u64, fl: u8) -> Certificate {
        let header = node_api::types::CycleHeader {
            cycle_day: 100,
            boundary: protocol::messages::boundary(100),
            tdh_rule_id: [0; 32],
            cutoff_number: 0,
            cutoff_hash: [0; 32],
            cutoff_timestamp: 0,
            wallet_root: [0; 32],
            wallet_count: 0,
            identity_count: 0,
            total_tdh: 0,
            token_root: [0; 32],
            token_count: 0,
        };
        Certificate {
            cycle_day: 100,
            header,
            weight_basis: [0; 32],
            roster_root: [0; 32],
            roster_count: 4,
            w,
            groups: vec![],
            signed_weight,
            raw_signed_tdh: 0,
            raw_registered_tdh: 0,
            network_tdh: 0,
            signing_accounts: 1,
            flags: fl,
            excluded_accounts: vec![],
        }
    }

    /// rc.26 (judge): FINAL is the final time's stamp. A node that held no
    /// other vote then stamps its one-signer certificate FINAL; only one
    /// above two thirds says who signed.
    #[test]
    fn only_a_strong_final_certificate_says_who_signed() {
        assert!(strong_final(&cert(800, 1000, flags::FINAL)));
        assert!(!strong_final(&cert(250, 1000, flags::FINAL)), "one of four: a stamp, not agreement");
        assert!(!strong_final(&cert(666, 1000, flags::FINAL)), "two thirds exactly is not above");
        assert!(!strong_final(&cert(1000, 1000, 0)), "not final yet");
        assert!(strong_final(&cert(1000, 1000, flags::FINAL | flags::LATE)));
    }

    /// rc.26: each source of who signed a day: the STRONG final
    /// certificates in memory, the day this node joined on where none is
    /// held, and the checkpoint chain's signers joined to the day's.
    #[test]
    fn each_source_of_a_days_signers_counts() {
        let (a, b, c) = ([1; 32], [2; 32], [3; 32]);
        let set = |k: &[B32]| k.iter().copied().collect::<BTreeSet<B32>>();
        let chain_96 = set(&[a, c]);
        let chain_98 = set(&[b]);
        let got = day_signers(
            [(97, set(&[a, b])), (99, BTreeSet::new()), (101, set(&[a]))],
            Some((95, set(&[b, c]))),
            [(96, &chain_96), (98, &chain_98)],
            100,
        );
        assert_eq!(got.keys().copied().collect::<Vec<_>>(), vec![95, 96, 97, 98], "none on or after the day itself");
        assert_eq!(got[&95], set(&[b, c]), "the day it joined on");
        assert_eq!(got[&96], chain_96, "a checkpoint chain day");
        assert_eq!(got[&97], set(&[a, b]));
        assert!(!got.contains_key(&99), "no roster to read its signers on: not known");
        // The agreed day where a final certificate is held: the certificate's.
        let held = day_signers([(95, set(&[a]))], Some((95, set(&[b, c]))), std::iter::empty(), 100);
        assert_eq!(held[&95], set(&[a]));
        // The checkpoint chain's signers join a held day's.
        let joined = day_signers([(96, set(&[b]))], None, [(96, &chain_96)], 100);
        assert_eq!(joined[&96], set(&[a, b, c]));
    }

    /// rc.26 (judge): a node whose network first day isn't exact (it was
    /// installed after it, on a network whose genesis doesn't say) has no
    /// floor: it never says "Not yet", never a sure first day, and counts
    /// every day of the window it doesn't know as not known.
    #[test]
    fn with_no_exact_first_day_nothing_is_sure() {
        let known: BTreeSet<u32> = [98, 99].into_iter().collect();
        assert_eq!(unknown_after(&known, 100, None, None), None, "\"Not known here\", never \"Not yet\"");
        assert_eq!(unknown_after(&known, 100, Some(97), None), Some(0), "a last signed day bounds it");
        assert!(!first_is_sure(&known, 98, None));
        assert_eq!(unknown_of_last(&known, 100, 7, None), 5, "93 to 97");
        assert_eq!(signed_in(&known, 100, 7, None), 2);
    }

    /// rc.26 (judge): the floor of a sure first signature is the first day
    /// any authorization listed the key, never its current run's: a lapse
    /// and a rejoin (listed in #1, dropped in #2, back in #3) move the
    /// first roster that lists it, not its first listing.
    #[test]
    fn a_first_listing_is_sure_only_back_to_the_wallets_first() {
        let l = |auth_version: u64, lists: bool, day: u32| Listing { auth_version, lists, day, settled: true };
        assert_eq!(first_listing(&[vec![l(1, true, 10)]]), Some(10));
        // A lapse and a rejoin: the first listing still, not #3's.
        assert_eq!(first_listing(&[vec![l(1, true, 10), l(2, false, 20), l(3, true, 30)]]), Some(10));
        // #1 didn't list it: #2 is its first.
        assert_eq!(first_listing(&[vec![l(1, false, 10), l(2, true, 20)]]), Some(20));
        // #1 isn't held here: an earlier listing can't be ruled out.
        assert_eq!(first_listing(&[vec![l(2, true, 20)]]), None);
        // Not settled: its day may move earlier.
        assert_eq!(first_listing(&[vec![Listing { settled: false, ..l(1, true, 10) }]]), None);
        // Two wallets: the earlier; one not sure makes none sure.
        assert_eq!(first_listing(&[vec![l(1, true, 15)], vec![l(1, true, 12)]]), Some(12));
        assert_eq!(first_listing(&[vec![l(1, true, 15)], vec![l(2, true, 12)]]), None);
        assert_eq!(first_listing(&[]), None);
        // The rule it feeds: a key whose first listing is day 10, first
        // known to sign on 30 after a lapse, is sure only with 10 to 29
        // known here.
        let known: BTreeSet<u32> = (10..30).collect();
        assert!(first_is_sure(&known, 30, Some(10)));
        let gap: BTreeSet<u32> = (20..30).collect();
        assert!(!first_is_sure(&gap, 30, Some(10)), "the run from 30 would have said sure");
    }

    #[test]
    fn a_report_says_where_which_release_and_which_source() {
        use protocol::messages::{Continent, Country, Infrastructure};
        let own = [3; 32];
        let listed: ReleaseNames = std::sync::Arc::new(|id: &B32| (*id == [9; 32]).then(|| "0.1.0-rc.6".to_string()));
        let mut body = crate::reports::tests::not_signed_body();
        body.status = CycleStatus::Signed;
        body.continent = Some(Continent::Europe);
        body.infrastructure = Some(Infrastructure::Rack);
        body.country = Country::new("DE");
        body.source_class = Some(keys::digests::SourceClass::Verified);
        body.software_id = [9; 32];
        let name = |id: &B32| software_name(id, &own, Some(&listed));
        let r = report_of(20_771, &body, &name);
        assert_eq!(r.cycle_day, 20_771);
        assert_eq!(r.infrastructure.as_deref(), Some("rack"));
        assert_eq!(r.continent.as_deref(), Some("EUROPE"));
        assert_eq!(r.country.as_deref(), Some("DE"));
        assert_eq!((r.state, r.metro), (None, None));
        assert_eq!(r.source_class.as_deref(), Some("VERIFIED"));
        assert_eq!(r.software.as_deref(), Some("0.1.0-rc.6"));
        // A development build, this build, and one no list names.
        let dev = crate::reports::development_software_id();
        assert_eq!(software_name(&dev, &own, None).as_deref(), Some(SOFTWARE_DEVELOPMENT));
        assert_eq!(software_name(&own, &own, None).as_deref(), Some(node_api::RELEASE));
        assert_eq!(software_name(&[7; 32], &own, Some(&listed)), None);
        // Show my continent off: no place in the report.
        body.continent = None;
        body.infrastructure = None;
        body.country = None;
        let r = report_of(1, &body, &name);
        assert_eq!((r.continent, r.infrastructure, r.country), (None, None, None));
    }
}
