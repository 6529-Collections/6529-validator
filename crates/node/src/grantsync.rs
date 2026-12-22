//! Grants a peer served in a `sync/grants` answer (P53 §8.3), and the
//! grants this node asks peers for (security review H2).
//!
//! A sync answer passes the same checks as a grant on the `grants` topic
//! (P53 §8.4), and more, before anything is kept:
//!
//! 1. **Asked for.** Only grants this node requested: by hash, the hashes
//!    asked; by account, that wallet's grants from the floor `authVersion`.
//!    Anything else in the answer is dropped unread.
//! 2. **Who may publish.** The signing wallet's identity has positive TDH in
//!    the latest cycle this node computed, as on the gossip topic.
//! 3. **A cap per account.** At most [`GRANTS_PER_ACCOUNT_PER_CYCLE`] new
//!    grants per signing wallet per UTC day, gossip and sync together; the
//!    highest `authVersion`s first.
//! 4. **Signatures, then the reference block.** The wallet's signature and
//!    every possession proof first (`validate_grant`), and only then the
//!    data source's check of the reference block, which can cost header
//!    fetches.
//! 5. **Off the core lock.** All of it runs on the job's thread; the driver
//!    takes the lock only to keep what passed.
//!
//! What this node asks for, and when, is the grant fetch machine's
//! (`crate::sm::grantfetch`): this module is its shell. It feeds the
//! machine the votes, rosters and joins that want a grant, the answers, and
//! a tick each pass; it turns the machine's asks into sync requests and its
//! lines into the log, and keeps a join's wants in the settings book.

use crate::core::{day_of, Core, DAY};
use crate::node::Shared;
use crate::sm::grantfetch as gf;
use node_api::hex::{h32, parse32};
use node_api::ports::PeerRef;
use node_api::sync::{GrantQuery, SyncRequest, GRANTS_MAX};
use node_api::types::Address;
use node_api::B32;
use protocol::ce::TopLevel;
use protocol::grants::{validate_grant, ValidGrant};
use protocol::messages::{Grant, Vote};
use std::collections::BTreeMap;

/// New grants kept per signing wallet per UTC day, gossip and sync
/// together (P53 §8.2 [E]).
pub const GRANTS_PER_ACCOUNT_PER_CYCLE: u32 = 4;
/// Distinct unknown grants wanted for one key's votes per cycle.
pub const HASHES_PER_KEY_PER_CYCLE: u32 = 2;
/// Unknown grants wanted for keys no held grant lists, per relaying peer
/// per cycle.
pub const UNKNOWN_PER_PEER_PER_CYCLE: u32 = 64;

/// The machine's bounds: this module's constants, and its retry schedule.
pub fn cfg() -> &'static gf::Cfg {
    static CFG: std::sync::OnceLock<gf::Cfg> = std::sync::OnceLock::new();
    CFG.get_or_init(|| gf::Cfg {
        hashes_per_key: HASHES_PER_KEY_PER_CYCLE,
        unknown_per_peer: UNKNOWN_PER_PEER_PER_CYCLE,
        ..gf::Cfg::default()
    })
}

/// A `sync/grants` answer, checked: what may be kept, and why each grant
/// asked for by hash that is not kept did not come.
#[derive(Debug, Default)]
pub(crate) struct Checked {
    pub kept: Vec<ValidGrant>,
    pub missed: Vec<(B32, gf::Miss)>,
}

/// The grants of `list` this node may keep, checked: the request's, from
/// wallets with positive TDH, within each wallet's daily cap, with valid
/// signatures and a canonical reference block. Runs off the core lock (it
/// takes it twice, briefly, to read the book and the weights). For a
/// request by hash, also why each hash asked and not kept did not come.
pub(crate) fn check_answer(shared: &Shared, request: &SyncRequest, list: &[Vec<u8>], receipt: u64) -> Checked {
    use gf::Miss;
    let rd = shared.network.registry_domain;
    let today = day_of(receipt);
    let SyncRequest::Grants(query) = request else { return Checked::default() };
    let mut missed: BTreeMap<B32, Miss> = match query {
        GrantQuery::ByHash(hashes) => hashes.iter().map(|h| (*h, Miss::NotHeld)).collect(),
        _ => BTreeMap::new(),
    };
    // 1. Asked for; decoded once each.
    let mut asked: BTreeMap<B32, Grant> = BTreeMap::new();
    for ce in list.iter().take(GRANTS_MAX) {
        let Ok(g) = Grant::decode(ce) else { continue };
        let hash = g.grant_hash(&rd);
        let ok = match query {
            GrantQuery::ByHash(_) => missed.contains_key(&hash),
            GrantQuery::ByAccount { account, min_auth_version } => {
                g.account == *account && g.auth_version >= *min_auth_version
            }
            GrantQuery::After(after) => after.is_none_or(|a| hash > a),
        };
        if ok {
            asked.entry(hash).or_insert(g);
        }
    }
    let miss = |missed: &mut BTreeMap<B32, Miss>, h: &B32, m: Miss| {
        if let Some(x) = missed.get_mut(h) {
            *x = m;
        }
    };
    // 2-3. Not held, positive TDH, within the cap: under a short lock.
    let mut by_account: BTreeMap<Address, Vec<Grant>> = BTreeMap::new();
    {
        let core = shared.lock();
        let mut room: BTreeMap<Address, u32> = BTreeMap::new();
        for (hash, g) in asked {
            if core.grants.book.get(&hash).is_some() {
                missed.remove(&hash);
                continue;
            }
            let tdh = core.has_positive_tdh(&g.account);
            let left = *room.entry(g.account).or_insert_with(|| {
                if tdh {
                    GRANTS_PER_ACCOUNT_PER_CYCLE
                        .saturating_sub(core.grant_rate.get(&(g.account, today)).copied().unwrap_or(0))
                } else {
                    0
                }
            });
            if left > 0 {
                by_account.entry(g.account).or_default().push(g);
            } else {
                miss(&mut missed, &hash, if tdh { Miss::WalletCap } else { Miss::NoWeights });
            }
        }
        for (account, v) in by_account.iter_mut() {
            v.sort_by_key(|g| std::cmp::Reverse(g.auth_version));
            let left = room.get(account).copied().unwrap_or(0) as usize;
            for g in v.iter().skip(left) {
                miss(&mut missed, &g.grant_hash(&rd), Miss::WalletCap);
            }
            v.truncate(left);
        }
    }
    // 4. Signatures first, then the reference block: no lock held.
    let mut kept = Vec::new();
    for g in by_account.into_values().flatten() {
        let hash = g.grant_hash(&rd);
        let Ok(v) = validate_grant(&g, &rd, true) else {
            miss(&mut missed, &hash, Miss::Invalid);
            continue;
        };
        match shared.chain.block_is_canonical(g.ref_block_number, &g.ref_block_hash) {
            Ok(true) => {
                missed.remove(&hash);
                kept.push(v);
            }
            // Every copy names the same block: not the peer's fault.
            Ok(false) => miss(&mut missed, &hash, Miss::NotCanonical),
            Err(_) => miss(&mut missed, &hash, Miss::BlockNotCheckable),
        }
    }
    Checked { kept, missed: missed.into_iter().collect() }
}

/// Keeps checked grants (`check_answer`'s), within each wallet's daily cap
/// as it stands now. The hashes the cap left out (grants kept in the
/// meantime used it up).
pub(crate) fn keep(core: &mut Core, grants: Vec<ValidGrant>, receipt: u64) -> Vec<B32> {
    let today = day_of(receipt);
    let mut capped = Vec::new();
    for v in grants {
        let account = v.grant().account;
        let used = core.grant_rate.get(&(account, today)).copied().unwrap_or(0);
        if used >= GRANTS_PER_ACCOUNT_PER_CYCLE {
            capped.push(v.grant_hash());
            continue;
        }
        let (hash, words) = (v.grant_hash(), crate::inbound::grant_words(v.grant(), &v.grant_hash()));
        if core.grants.insert(v) {
            if core.log_grant_once(&hash) {
                tracing::info!("{words} taken from a peer's answer");
            }
            *core.grant_rate.entry((account, today)).or_default() += 1;
            core.dirty.grants = true;
            core.changed = true;
        }
    }
    capped
}

/// One event into the grant fetch machine. Its lines go to the log, an
/// illegal move to `node_api::sm::illegal`, and a join's wants to the
/// settings book; its asks are returned for the driver to send.
fn fetch(core: &mut Core, e: gf::Event) -> Vec<(PeerRef, Vec<B32>)> {
    let now = core.now;
    // The hashes whose join want this event can add or end: its own (a
    // tick's ended ones are added below). A prune never ends a join's.
    let mut touched: Vec<String> = match &e {
        gf::Event::Want { hash, why: gf::Why::Join, .. } | gf::Event::Held { hash } => vec![hash.clone()],
        gf::Event::Answer { held, .. } => held.clone(),
        _ => vec![],
    };
    let from = std::mem::take(&mut core.grant_fetch);
    let logged = tracing::enabled!(target: node_api::sm::TARGET, tracing::Level::DEBUG);
    let before = logged.then(|| (from.clone(), e.clone()));
    let (to, fx) = gf::step(cfg(), from, e, now);
    if let Some((from, e)) = before {
        node_api::sm::transition(gf::MACHINE, 1, now, &from, &e, &to, &fx);
    }
    core.grant_fetch = to;
    for f in &fx {
        if let gf::Effect::Log(gf::Line::Ended { hashes }) = f {
            touched.extend(hashes.iter().cloned());
        }
    }
    // Hash by hash, so a join's thousands of grants arriving one by one
    // cost no full copy each.
    for h in touched {
        let since = core.grant_fetch.wants.get(&h).filter(|w| w.why.contains(&gf::Why::Join)).map(|w| w.since);
        let changed = match since {
            Some(t) => core.settings.grants_wanted.insert(h, t) != Some(t),
            None => core.settings.grants_wanted.remove(&h).is_some(),
        };
        core.dirty.settings |= changed;
    }
    let mut asks = Vec::new();
    for f in fx {
        match f {
            gf::Effect::Ask { peer, hashes } => {
                asks.push((PeerRef(peer), hashes.iter().filter_map(|h| parse32(h).ok()).collect()))
            }
            gf::Effect::Log(line) => log_line(core, &line),
            gf::Effect::Illegal { from, event } => node_api::sm::illegal(gf::MACHINE, &from, &event),
        }
    }
    asks
}

fn short(h: &str) -> String {
    parse32(h).map(|b| crate::inbound::short_hash(&b)).unwrap_or_else(|_| h.to_string())
}

/// `grant 0x9d2e…1d4c`, or `3 grants (0x9d2e…1d4c, …)`.
fn grants_words(hashes: &[String]) -> String {
    match hashes {
        [one] => format!("grant {}", short(one)),
        _ => {
            let first: Vec<String> = hashes.iter().take(3).map(|h| short(h)).collect();
            let more = if hashes.len() > 3 { ", …" } else { "" };
            format!("{} grants ({}{more})", hashes.len(), first.join(", "))
        }
    }
}

fn log_line(core: &Core, line: &gf::Line) {
    use gf::{Line, Miss, Refusal};
    match line {
        Line::VoteHeld { hash, key_id, cycle } => {
            let key = parse32(key_id).map(|k| core.key_code(&k)).unwrap_or_else(|_| key_id.clone());
            let grant = short(hash);
            tracing::info!(cycle, "vote held: grant {grant} not known (key {key}, cycle {cycle}); asking peers for it");
        }
        Line::Missed { hashes, miss, retry_in } => {
            let why = match miss {
                Miss::NotHeld => "a peer asked doesn't hold it yet",
                Miss::BlockNotCheckable => "this validator can't check its Ethereum block yet",
                Miss::NoWeights => "its wallet holds no TDH in this validator's latest weights",
                Miss::WalletCap => "its wallet's new grants for the day are used",
                Miss::Invalid => "a peer's copy doesn't check out",
                Miss::NoAnswer => "a peer didn't answer",
                Miss::NotCanonical => "its Ethereum block is not on this validator's chain",
            };
            let next = match (miss, retry_in) {
                (Miss::NoWeights, _) => "asking again when this validator has new weights".into(),
                (_, Some(s)) if *s < 120 => format!("asking again in {s} s"),
                (_, Some(s)) => format!("asking again in {} min", s / 60),
                (_, None) => "no more asks".into(),
            };
            tracing::info!("{}: {why}; {next}", grants_words(hashes));
        }
        Line::Ended { hashes } => {
            tracing::info!("{}: not found in time; this validator stops asking", grants_words(hashes));
        }
        Line::Refused { hash, cycle, why } => {
            let why = match why {
                Refusal::PerKey => "its key named other unknown grants this cycle already",
                Refusal::PerPeer => "the peer that relayed it brought too many unknown grants this cycle",
                Refusal::Full => "too many grants are wanted already",
                Refusal::Displaced => {
                    tracing::info!(
                        cycle,
                        "grant {} no longer asked for: too many grants are wanted, and the peer that brought it \
                         brought the most (and no more lines of this kind for the cycle)",
                        short(hash)
                    );
                    return;
                }
            };
            tracing::info!(
                cycle,
                "grant {} not asked for: {why} (and no more lines of this kind for the cycle)",
                short(hash)
            );
        }
    }
}

/// The node wants the grant `v` names, which it does not hold: within the
/// machine's bounds (`key_known`: a held grant proves the vote's key, and
/// the caller verified the vote's signature with it). The want lasts as
/// long as the held vote, its `receipt` and a day. Asked for in the
/// driver's pass.
pub(crate) fn want(core: &mut Core, v: &Vote, from: &PeerRef, key_known: bool, receipt: u64) {
    // A vote only a home's onion host relayed asks nobody for its grant:
    // the session host's ask would show a peer of both hosts that the two
    // belong together (a made-up grant hash costs nothing). The vote waits
    // for a copy through the session host, as gossip brings one.
    if core.grants.book.get(&v.grant_hash).is_some() || from.via_onion_host() {
        return;
    }
    let hash = h32(&v.grant_hash);
    let why = gf::Why::Vote { key_id: h32(&v.key_id), cycle: v.cycle_day };
    let until = Some(receipt.saturating_add(DAY));
    fetch(core, gf::Event::Want { hash, why, from: Some(from.0.clone()), key_known, until });
}

/// The grants of `from`'s roster of `day` that prove keys no held grant
/// proves, wanted until `until` (the cycle frozen). They count against
/// `from`'s bound of unverified wants.
pub(crate) fn want_for_roster(core: &mut Core, day: u32, hashes: Vec<B32>, from: &PeerRef, until: u64) {
    // As `want`: nothing asked for on the word of a home's onion host alone.
    if from.via_onion_host() {
        return;
    }
    for h in hashes {
        if core.grants.book.get(&h).is_none() {
            let why = gf::Why::Roster { cycle: day };
            let from = Some(from.0.clone());
            fetch(core, gf::Event::Want { hash: h32(&h), why, from, key_known: false, until: Some(until) });
        }
    }
}

/// The grants a join's agreed roster names: kept in the settings book and
/// asked for once this node has weights to check them by.
pub(crate) fn want_for_join(core: &mut Core, hashes: Vec<B32>) {
    let want: Vec<B32> = hashes.into_iter().filter(|h| core.grants.book.get(h).is_none()).collect();
    if !want.is_empty() {
        tracing::info!(
            grants = want.len(),
            "history: {} grants of the agreed roster to come; asked of peers once this validator has weights",
            want.len()
        );
    }
    for h in want {
        fetch(core, gf::Event::Want { hash: h32(&h), why: gf::Why::Join, from: None, key_known: true, until: None });
    }
}

/// Each pass: wanted grants the book holds now leave, and what is due is
/// asked. The asks, for the driver to send.
pub(crate) fn asks_due(core: &mut Core) -> Vec<(PeerRef, Vec<B32>)> {
    if core.grant_fetch.wants.is_empty() {
        return vec![];
    }
    let held: Vec<String> = core
        .grant_fetch
        .wants
        .keys()
        .filter(|h| parse32(h).is_ok_and(|b| core.grants.book.get(&b).is_some()))
        .cloned()
        .collect();
    for hash in held {
        fetch(core, gf::Event::Held { hash });
    }
    // In turn by day: the first peers asked change from day to day.
    let mut peers: Vec<String> = core.peers.iter().map(|p| p.0.clone()).collect();
    peers.sort();
    if !peers.is_empty() {
        let k = day_of(core.now) as usize % peers.len();
        peers.rotate_left(k);
    }
    let weights = core.latest_weights.as_ref().map(|w| w.cycle_day);
    fetch(core, gf::Event::Tick { weights, peers })
}

/// A peer's answer to an ask by hash, after [`keep`]: the grants it
/// brought that the book holds now, and why the rest did not come (`capped`:
/// those [`keep`] left out for the wallet's cap).
pub(crate) fn answered(core: &mut Core, peer: &PeerRef, brought: &[B32], capped: &[B32], missed: Vec<(B32, gf::Miss)>) {
    let mut held = Vec::new();
    let mut missed: Vec<(String, gf::Miss)> = missed.into_iter().map(|(h, m)| (h32(&h), m)).collect();
    for h in brought {
        if core.grants.book.get(h).is_some() {
            held.push(h32(h));
        } else if capped.contains(h) {
            missed.push((h32(h), gf::Miss::WalletCap));
        }
    }
    fetch(core, gf::Event::Answer { peer: peer.0.clone(), held, missed });
}

/// An ask by hash that brought no list of grants: no answer, or a refusal.
pub(crate) fn failed(core: &mut Core, peer: &PeerRef, asked: &[B32]) {
    let missed = asked.iter().map(|h| (h32(h), gf::Miss::NoAnswer)).collect();
    fetch(core, gf::Event::Answer { peer: peer.0.clone(), held: vec![], missed });
}

/// Cycles before `floor` are gone.
pub(crate) fn prune(core: &mut Core, floor: u32) {
    fetch(core, gf::Event::Prune { floor });
}

/// Whether a vote's signature verifies under the key a held grant proves:
/// `Some(true)` or `Some(false)`; `None` when no held grant lists the key.
pub(crate) fn vote_signature(book: &protocol::grants::GrantBook, v: &Vote, network_id: &B32) -> Option<bool> {
    let pk = book.proven_key(&v.key_id)?;
    Some(pk.verify(&v.digest(network_id), &v.signature))
}
