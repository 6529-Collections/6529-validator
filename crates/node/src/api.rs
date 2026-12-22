//! The local API over the node's state ([`StatusApi`], D120;
//! ARCHITECTURE.md §7).
//!
//! Reads come from a cache the driver rebuilds after each tick, so a slow
//! reader never holds the driver up; a cycle's detail and the control
//! commands take the node's lock briefly. Control commands act at once:
//! pausing, keys, key codes, grant drafts and submissions, acknowledgements.

use crate::core::{day_of, Core};
use crate::memory::Daily;
use crate::node::Shared;
use node_api::hex::{h, h32, parse32};
use node_api::ports::{BookKind, ControlError, HistoryState, ObjectKind, StatusApi, TopicKind};
use node_api::status::Outcome;
use node_api::status::{
    AccountKeyView, AccountView, ClockView, ControlCommand, ControlReply, CycleDetail, CycleRecord, DataView,
    GrantView, HeaderView, KeyView, KeysView, NetView, NetworkInfo, NetworkView, RecordView, ServerView, SetupView,
    StatusSnapshot, TorView, STATUS_FORMAT, TDH_COUNTED, TDH_UNKNOWN, TDH_ZERO,
};
use node_api::types::{Address, Alert, HistoryKind};
use node_api::{ClockHealth, NetworkKind, NetworkParams, B32};
use protocol::ce::TopLevel;
use protocol::grants::validate_grant;
use protocol::messages::{CycleStatus, Grant, GrantKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// What the driver leaves for the API after each tick, and a control
/// command after it changed something.
#[derive(Clone, Debug, Default)]
pub struct Cache {
    /// Taken under the node's lock as the cache was built: a cache built
    /// from older state never replaces one built from newer.
    pub seq: u64,
    /// `GET /api/v1/status`.
    pub status: Option<StatusSnapshot>,
    /// `GET /api/v1/keys`.
    pub keys: Option<KeysView>,
    /// `GET /api/v1/network`.
    pub network: Option<NetworkView>,
    /// The daily grants this computer's keys sign under on its newest
    /// roster ([`join_grants`]): the 6529 chain's joiner reads them
    /// (`Node::chain_join_grants`).
    pub join: Vec<Grant>,
}

/// A grant drafted here, kept as `grants/<account>-<authVersion>.json`
/// until the wallet's signature comes back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantDraft {
    /// The signing wallet.
    pub account: String,
    /// `authVersion`.
    pub auth_version: u64,
    /// `refBlockNumber`.
    pub ref_block_number: u64,
    /// `refBlockHash`.
    pub ref_block_hash: String,
    /// The keys: pubkey, share, possession proof (`0x` hex).
    pub keys: Vec<DraftKey>,
    /// The EIP-712 typed data the wallet signs.
    pub typed_data: String,
    /// The digest (`grantHash`).
    pub digest: String,
    /// `grantHash` once submitted.
    #[serde(default)]
    pub submitted: Option<String>,
}

/// What every writer of `grants/<account>-<authVersion>.json` puts in it:
/// this node's [`GrantDraft`], and `validator grant draft`'s file, whose
/// typed data is a JSON object and which says `state` instead of
/// `submitted`, and holds the wallet's `signature` once imported. The
/// grant is built from these fields alone.
#[derive(Clone, Debug, Deserialize)]
struct DraftFields {
    account: String,
    auth_version: u64,
    ref_block_number: u64,
    ref_block_hash: String,
    keys: Vec<DraftKey>,
    #[serde(default)]
    submitted: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    signature: Option<String>,
}

impl DraftFields {
    /// Whether a wallet signed it. This node's file says `submitted` once
    /// this node keeps the grant, sent to a peer or not;
    /// `validator grant draft`'s holds the wallet's `signature`, and says a
    /// `state` past `DRAFT`, once imported. Any one of the three is enough.
    /// The one test for a signed file: a draft never writes over one
    /// ([`draft_may_replace`]), and this node never lists one as a draft
    /// ([`drafts`]) or removes one as abandoned ([`abandoned_files`]).
    fn signed(&self) -> bool {
        self.submitted.is_some() || self.signature.is_some() || self.state.as_deref().is_some_and(|s| s != "DRAFT")
    }

    fn grant(&self, signature: [u8; 65]) -> Result<Grant, String> {
        GrantDraft {
            account: self.account.clone(),
            auth_version: self.auth_version,
            ref_block_number: self.ref_block_number,
            ref_block_hash: self.ref_block_hash.clone(),
            keys: self.keys.clone(),
            typed_data: String::new(),
            digest: String::new(),
            submitted: None,
        }
        .grant(signature)
    }
}

/// Whether `text` is this node's own draft file ([`GrantDraft`]): the
/// fields every writer puts in it ([`DraftFields`]), and neither `state`
/// nor `signature`, which only `validator grant draft`'s file has.
pub fn is_node_draft(text: &str) -> bool {
    serde_json::from_str::<DraftFields>(text).is_ok_and(|d| d.state.is_none() && d.signature.is_none())
}

/// Why a new draft is not written where a grant file is
/// ([`draft_may_replace`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeptFile {
    /// A wallet signed what it holds.
    Signed,
    /// It can't be read, or it is no grant file of either writer's: why,
    /// in words.
    Unreadable(String),
}

impl KeptFile {
    /// What the file is, in words, after its path.
    pub fn words(&self) -> String {
        match self {
            KeptFile::Signed => "holds a signed authorization, which may not be sent yet".into(),
            KeptFile::Unreadable(why) => format!("can't be read ({why}), and it may hold a signed authorization"),
        }
    }
}

/// Whether a new draft may be written at `path`, an authorization's file
/// in `grants/`: yes when no file is there, or when it is either writer's
/// draft ([`DraftFields`]) that no wallet signed, which says neither
/// `submitted`, nor a `state` past `DRAFT`, nor a `signature`. A signed
/// file may be the only copy of its signature (imported while no validator
/// ran, and not sent yet), and so may a file that can't be read or parsed.
/// Such a file is never written over.
///
/// # Errors
///
/// Why the file stays.
pub fn draft_may_replace(path: &std::path::Path) -> Result<(), KeptFile> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(KeptFile::Unreadable(e.to_string())),
    };
    let d = serde_json::from_str::<DraftFields>(&text).map_err(|e| KeptFile::Unreadable(e.to_string()))?;
    if d.signed() {
        return Err(KeptFile::Signed);
    }
    Ok(())
}

/// The refusal of a draft whose file at `path` is kept. `passed_most`:
/// this node chose the number, after moving past the most numbers it does
/// ([`KEPT_FILES_PASSED_MAX`]), each with a kept file too.
fn kept_refusal(
    account: &Address,
    auth_version: u64,
    path: &std::path::Path,
    k: &KeptFile,
    passed_most: bool,
) -> ControlError {
    let then = if passed_most {
        format!(
            "The {KEPT_FILES_PASSED_MAX} numbers before it have such files too. Draft version {} or higher \
             with --auth-version, or move the kept files out of grants/.",
            auth_version + 1
        )
    } else {
        "Draft a higher version, or leave the version out.".to_string()
    };
    ControlError::Refused(format!(
        "Authorization {auth_version} of {account} has a file on this computer, {}, that {}. It was left as it \
         is and nothing was drafted. {then}",
        path.display(),
        k.words()
    ))
}

/// The most numbers a draft that this node numbers moves past.
const KEPT_FILES_PASSED_MAX: u64 = 100;

/// `v` when a new draft may be written at its file ([`draft_may_replace`]).
/// Otherwise, when this node chose `v`, the first number after it whose
/// file may be written, each number passed named in the log; when `v` was
/// asked for, refused.
fn free_number(s: &Shared, account: &Address, v: u64, asked: bool) -> Result<u64, ControlError> {
    let mut n = v;
    loop {
        let path = s.data_dir.grant_draft(account, n);
        match draft_may_replace(&path) {
            Ok(()) => return Ok(n),
            Err(k) if !asked && n - v < KEPT_FILES_PASSED_MAX => {
                tracing::warn!(
                    "{} {}, so a draft for {account} takes authorization {}",
                    path.display(),
                    k.words(),
                    n + 1
                );
                n += 1;
            }
            Err(k) => return Err(kept_refusal(account, n, &path, &k, !asked)),
        }
    }
}

/// One key of a draft.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftKey {
    /// 48 bytes, `0x` hex.
    pub pubkey: String,
    /// 1 to 10,000.
    pub share: u16,
    /// The possession proof for the draft's account, 96 bytes `0x` hex.
    pub pop: String,
}

/// A key code: what another machine's key brings to a grant draft.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyCode {
    /// 48 bytes, `0x` hex.
    pub pubkey: String,
    /// The possession proof for `account`.
    pub pop: String,
    /// The account it is for.
    pub account: String,
}

impl GrantDraft {
    /// The grant, signed by the wallet's `signature`.
    ///
    /// # Errors
    ///
    /// A malformed field.
    pub fn grant(&self, signature: [u8; 65]) -> Result<Grant, String> {
        let account = Address::parse(&self.account)?;
        let mut keys = Vec::with_capacity(self.keys.len());
        for k in &self.keys {
            let pubkey = keys::bls::PublicKey::from_bytes(&keys::hex::decode(&k.pubkey)?).map_err(|e| e.to_string())?;
            let pop = keys::bls::Signature::from_bytes(&keys::hex::decode(&k.pop)?).map_err(|e| e.to_string())?;
            keys.push(GrantKey { pubkey, share: k.share, pop });
        }
        Ok(Grant {
            account,
            auth_version: self.auth_version,
            ref_block_number: self.ref_block_number,
            ref_block_hash: parse32(&self.ref_block_hash)?,
            keys,
            wallet_signature: signature,
        })
    }
}

/// The node's [`StatusApi`].
pub struct NodeStatus {
    network: NetworkParams,
    shared: Option<Arc<Shared>>,
}

impl std::fmt::Debug for NodeStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeStatus").field("chain_id", &self.network.chain_id).finish()
    }
}

fn network_info(n: &NetworkParams) -> NetworkInfo {
    NetworkInfo {
        kind: match n.kind {
            NetworkKind::Mainnet => "mainnet".into(),
            NetworkKind::Devnet => "devnet".into(),
        },
        chain_id: n.chain_id.clone(),
        network_id: h32(&n.network_id),
        topic_tag: n.topic_tag(),
        signed_tdh_from: NetworkInfo::signed_tdh_from(n),
    }
}

fn empty_snapshot(network: &NetworkParams) -> StatusSnapshot {
    let mut s = StatusSnapshot {
        format: STATUS_FORMAT,
        release: node_api::RELEASE.to_string(),
        rule_version: node_api::RULE_VERSION.to_string(),
        network: network_info(network),
        now_unix: 0,
        clock: ClockView { health: "UNKNOWN".into(), offset_secs: None, scale: 1 },
        mode: String::new(),
        name: None,
        signing_paused: false,
        paused_unix: None,
        today: 0,
        cycles: vec![],
        keys: vec![],
        data: DataView {
            connecting: None,
            blocks: None,
            anchor_number: None,
            anchor_age_secs: None,
            history: "NONE".into(),
            history_progress_permille: None,
            history_note: None,
            class: None,
            servers: vec![],
            history_stage: None,
            stage_since_unix: None,
            moved_unix: None,
            history_sources: vec![],
            history_sources_note: None,
            anchor_block_unix: None,
            failing: None,
            history_held: Some(false),
            history_peers_needed: None,
            history_peers_connected: None,
            history_waits_for_day: None,
        },
        tor: TorView {
            enabled: false,
            state: "OFF".into(),
            progress: None,
            bridges: 0,
            ethereum: false,
            fetches: false,
            onion: None,
            ..Default::default()
        },
        net: NetView {
            mode: String::new(),
            peers: 0,
            mesh_peers: 0,
            announced: vec![],
            warnings: vec![],
            peer_id: None,
            peer_agents: vec![],
            onion_host_peers: 0,
            onion_host_peer_id: None,
            bootstrap_service: false,
            hide_block_turns: false,
            turns_shown: 0,
            turns_shown_last_unix: 0,
            peer_records: 0,
            gossip: Default::default(),
            closes: Default::default(),
            alone: None,
        },
        alerts: vec![],
        setup_pending: vec![],
        account: None,
        accounts: vec![],
        record: None,
        update_by_unix: None,
        cli_data_dir: None,
        power: None,
        location: None,
        update: None,
        role: node_api::status::ROLE_WATCHER.into(),
        day: None,
        restart_gap: None,
    };
    // Nothing in it contradicts itself; the fields every screen reads are set.
    let _ = node_api::display::fill(&mut s);
    s
}

/// B101: the join's progress never goes back while one join runs (rc.6's
/// live joiners: 80%, 90%, then 85%). `shown` keeps the highest shown; it
/// starts again when the history is held, when the node is not taking its
/// history from the network, and when a join attempt ends with nothing
/// (the progress goes back to none, and the next attempt counts afresh).
pub(crate) fn forward_only(
    shown: &mut Option<u32>,
    state: &HistoryState,
    network_mode: bool,
    progress: Option<u32>,
) -> Option<u32> {
    if !network_mode || matches!(state, HistoryState::Held { .. }) || progress.is_none() {
        *shown = None;
        return progress;
    }
    let p = progress.max(*shown);
    *shown = p;
    p
}

/// `n` with its digits grouped by threes, as every number the node says:
/// `13,657,062` (round 3: "held through block 13657062" beside "block
/// 13,657,063").
pub(crate) fn grouped(n: u64) -> String {
    let d = n.to_string();
    let mut out = String::with_capacity(d.len() + d.len() / 3);
    for (i, ch) in d.chars().enumerate() {
        if i > 0 && (d.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

pub(crate) fn history_name(k: HistoryKind) -> &'static str {
    match k {
        HistoryKind::FullCheck => "FULL_CHECK",
        HistoryKind::NetworkAgreed => "NETWORK_AGREED",
        HistoryKind::Replay => "REPLAY",
        HistoryKind::Unchecked => "UNCHECKED",
    }
}

fn key_views(core: &Core, today: u32, ids: Option<&crate::standing::IdentityDays>) -> Vec<KeyView> {
    let c = core.cycles.get(&today).or_else(|| core.cycles.values().next_back());
    let own = crate::account::own_account(core, today);
    let lately = core.cycles.range(..=today).rev().find_map(|(_, c)| c.resolved.as_ref());
    let names = crate::account::key_account_names(core, today);
    core.keys
        .iter()
        .map(|info| {
            let kid = parse32(&info.key_id).unwrap_or([0; 32]);
            let resolved = c.and_then(|c| c.resolved.as_ref()).and_then(|r| r.key(&kid));
            let weight = c
                .and_then(|c| c.build.as_ref())
                .and_then(|b| b.roster.index_of(&kid).map(|i| b.roster.entries[i].weight));
            let excluded_until = resolved.and_then(|(a, _)| {
                core.exclusions.book.incidents(&a.cid).iter().find(|i| i.excludes(today)).map(|i| i.ends())
            });
            let signed_days: Vec<u32> = core
                .cycles
                .iter()
                .filter(|(_, c)| c.outcome(&kid).is_some_and(|o| o.outcome == Outcome::Signed))
                .map(|(d, _)| *d)
                .collect();
            let mut streak = 0;
            let closed: Vec<u32> =
                core.cycles.iter().filter(|(_, c)| core.now > c.window.closes).map(|(d, _)| *d).rev().collect();
            for d in closed {
                if signed_days.contains(&d) {
                    streak += 1;
                } else {
                    break;
                }
            }
            let st = crate::standing::standing(core, today, &kid);
            // Kept in the settings book from the first vote on; a key that
            // signed before the book kept it, from the cycles held.
            let first_signed = core
                .settings
                .first_signed
                .get(&h32(&kid))
                .copied()
                .into_iter()
                .chain(signed_days.first().copied())
                .min();
            let since = crate::standing::listed_since(core, today, &kid, &st, first_signed);
            KeyView {
                // rc.26: the wallets that left the account and still list
                // it, and whether only they do.
                departed_wallets: own.as_ref().map_or_else(Vec::new, |o| {
                    crate::account::departed_listing(core, o, &kid).iter().map(ToString::to_string).collect()
                }),
                departed_only: own.as_ref().is_some_and(|o| crate::account::departed_only(core, o, &kid)),
                unlisted: own.as_ref().is_some_and(|o| crate::account::unlisted(core, o, &kid)),
                unknown_account: crate::account::unknown_account(core, own.as_ref(), &kid, today)
                    .map(|w| w.to_string()),
                // Today's list, else the newest resolved before it: Keys
                // never offers Retire for a key that counts (rc.26). With
                // no list resolved yet (a restart), not known: never
                // offered either.
                counted_lately: lately.is_none_or(|r| r.key(&kid).is_some()),
                uncountable: lately.and_then(|r| {
                    if r.pooled.contains(&kid) {
                        Some(node_api::status::UNCOUNTABLE_POOLED.to_string())
                    } else if r.barred.contains_key(&kid) {
                        Some(node_api::status::UNCOUNTABLE_BARRED.to_string())
                    } else {
                        None
                    }
                }),
                listed_since_day: since.map(|s| s.0),
                listed_since_settled: since.map(|s| s.1),
                elsewhere: core.settings.key_elsewhere.get(&h32(&kid)).cloned(),
                key: info.clone(),
                granted_for: resolved.map(|(a, _)| a.wallet.to_string()),
                share: resolved.map(|(_, k)| k.share),
                weight,
                excluded_until,
                last_signed_day: signed_days.last().copied(),
                streak_days: streak,
                standing: st.standing.to_string(),
                counts_from_day: st.authz.map(|a| a.first_day),
                counts_from_settled: st.authz.and_then(|a| crate::standing::grant_day_settled(core, &a.hash)),
                authorized_by: st.authz.map(|a| a.wallet.to_string()),
                auth_version: st.authz.map(|a| a.auth_version),
                first_signed_day: first_signed,
                // Set by `build_cache`, which knows the network's first day.
                first_signed_sure: false,
                certificates: core.settings.certified.get(&h32(&kid)).map_or(0, |d| d.len() as u32),
                authorization_note: crate::standing::authorization_note(core, today, &kid, ids),
                account: names.get(&kid).map(ToString::to_string),
            }
        })
        .collect()
}

/// The first day of the unbroken run of `known` days that ends at the
/// newest: from it on, a day missing from a key's signed days was not
/// signed. A day this node holds nothing of (it was off, or before its
/// record) breaks the run, so a day before it is never read as missed.
fn unbroken_from(known: &BTreeSet<u32>) -> Option<u32> {
    let mut first = *known.last()?;
    while first > 0 && known.contains(&(first - 1)) {
        first -= 1;
    }
    Some(first)
}

/// [`AccountKeyView::signed_days`] holds the last this many: more than the
/// 41 days of records the page's Today counts, as the record of who signed
/// ([`crate::books::SIGNERS_DAYS`]) is, so the account's record there knows
/// each day another of its keys signed (rc.25).
const SIGNED_DAYS_SHOWN: usize = 45;

/// The days of records the page's Today counts (app.js: the cycles from 40
/// days back, and today).
const TODAY_COUNTS: usize = 41;
// The record of who signed, and the list of another key's signed days,
// both outlast them, so a day another of the account's computers covered
// stays covered there.
const _: () = assert!(SIGNED_DAYS_SHOWN >= TODAY_COUNTS && crate::books::SIGNERS_DAYS as usize >= TODAY_COUNTS);

/// [`KeysView::account_keys`] (B90): every key that the newest held
/// authorization of one of this node's accounts lists, or the one in force
/// today, this node's own left out (rc.26: each account's current wallets'
/// by (refBlockNumber, authVersion), never a wallet's that left it,
/// [`crate::account`]); each with its standing as this node
/// works it out for its own keys, the days this node knows it signed, and
/// where its newest daily report says its computer runs. Who signed each
/// day is the Network page's members' rule ([`crate::members::known_days`],
/// rc.26): a STRONG final certificate only, the heaviest of each cycle in
/// memory (the last eight, and any not yet frozen), the day the network
/// agreed on when this node joined, the days the checkpoint chain checked,
/// and the record kept across restarts of who signed each such
/// certificate ([`crate::books::Settings::signers`], the last
/// [`crate::books::SIGNERS_DAYS`] days), so the page's Today can tell which
/// days the account's other computers signed (rc.25). A partial
/// certificate, a weak final one or a key's own report says nothing of a
/// day, signed or not. Where a key runs is
/// what the Network page's members say of it (rc.26): the same newest
/// signed report ([`crate::members::newest_reports`]) and the same data
/// center reached directly (`links`, [`crate::members::peer_links`] as the
/// network view takes it).
fn account_keys(core: &Core, today: u32, links: &crate::members::KeyLinks) -> Vec<AccountKeyView> {
    // The account's authorization as resolution picks it, now and among
    // those in force today: its keys this computer doesn't hold (one list
    // with OTHER_KEY_STOPPED's, crate::account::other_keys), each with the
    // account (of `accounts`, 0.31.7) whose authorization lists it first.
    let accounts: Vec<Vec<Address>> = crate::account::own_account(core, today)
        .map(|o| std::iter::once(o.wallets).chain(o.others).collect())
        .unwrap_or_default();
    let in_force = |hash: &B32| crate::standing::grant_day(core, hash).is_some_and(|d| d <= today);
    let group_of = |id: &B32| {
        accounts
            .iter()
            .position(|ws| {
                let newest = crate::account::account_grant(core, ws);
                let held = crate::account::account_grant_where(core, ws, |hash, _| in_force(hash));
                newest.into_iter().chain(held).any(|(_, g)| g.grant.keys.iter().any(|k| k.pubkey.key_id() == *id))
            })
            .unwrap_or(0)
    };
    let keys: BTreeMap<B32, (String, usize)> =
        crate::account::other_keys(core, today).into_iter().map(|(id, pk)| (id, (h(&pk), group_of(&id)))).collect();
    if keys.is_empty() {
        return vec![];
    }
    // 0.31.7: with two or more accounts here, the address each goes by
    // (crate::account::accounts_here), by its place in `accounts`.
    let here = crate::account::accounts_here(core, today);
    let named = |i: usize| here.iter().find(|a| accounts.get(i) == Some(&a.wallets)).map(|a| a.address.to_string());
    // Who signed each day, and the days known here, by the members' rule:
    // the days of the record of who signed and of `live` are known, the
    // others not; the run that ends at the newest is days_from..=days_to.
    let (live, known) = crate::members::known_days(core, today.saturating_add(1));
    let days_from = unbroken_from(&known);
    let days_to = known.last().copied();
    let book = &core.settings.signers;
    let reports = crate::members::newest_reports(core, today);
    keys.into_iter()
        .map(|(kid, (pubkey, group))| {
            let mut signed: BTreeSet<u32> = book.get(&h32(&kid)).cloned().unwrap_or_default();
            signed.extend(live.iter().filter(|(_, s)| s.contains(&kid)).map(|(d, _)| *d));
            let mut signed: Vec<u32> = signed.into_iter().collect();
            let st = crate::standing::standing(core, today, &kid);
            let since = crate::standing::listed_since(core, today, &kid, &st, signed.first().copied());
            let reported = reports.get(&kid).map(|(d, body)| crate::chain::place_of_body(*d, body));
            let place = reported.into_iter().chain(core.chain.places.get(&kid).cloned()).max_by_key(|p| p.cycle_day);
            let shown = signed.split_off(signed.len().saturating_sub(SIGNED_DAYS_SHOWN));
            AccountKeyView {
                key_id: h32(&kid),
                pubkey,
                standing: st.standing.to_string(),
                counts_from_day: st.authz.map(|a| a.first_day),
                listed_since_day: since.map(|s| s.0),
                listed_since_settled: since.map(|s| s.1),
                days_from,
                // The run's end: a day after it is one this node doesn't
                // know, never one the key missed (rc.26).
                days_to,
                signed_days: shown,
                place,
                link_place: links.get(&kid).and_then(|l| l.1.clone()),
                account: named(group),
            }
        })
        .collect()
}

/// One held grant as the page and the CLI show it.
fn held_view(
    shared: &Shared,
    core: &Core,
    today: u32,
    a: &Address,
    g: &crate::books::HeldGrant,
    latest: Option<u64>,
) -> GrantView {
    let hash = g.grant.grant_hash(&shared.network.registry_domain);
    // One day for the page, the CLI and the record: the first cycle whose
    // cutoff block is at or after the reference block, kept once known
    // (crate::standing).
    let from = crate::standing::grant_day(core, &hash);
    let own = core.settings.own_grants.get(&h32(&hash));
    GrantView {
        account: a.to_string(),
        auth_version: g.grant.auth_version,
        grant_hash: Some(h32(&hash)),
        ref_block_number: g.grant.ref_block_number,
        keys: g.grant.keys.iter().map(|k| (h32(&k.pubkey.key_id()), k.share)).collect(),
        state: if latest.is_some_and(|l| l > g.grant.auth_version) {
            "SUPERSEDED".into()
        } else if core.grants.book.is_voided(a, g.grant.auth_version) {
            // Two different grants of this wallet carry this authVersion:
            // neither counts (P53 §5.2).
            "VOIDED".into()
        } else if from.is_some_and(|d| d <= today) {
            "EFFECTIVE".into()
        } else {
            "SUBMITTED".into()
        },
        effective_from_day: from,
        effective_from_settled: crate::standing::grant_day_settled(core, &hash),
        seen_by: own.map(|o| o.sent_to),
        received_unix: own.map(|o| o.held_unix),
        keys_when_held: own.and_then(|o| o.keys_then),
        accounts_when_held: own.and_then(|o| o.accounts_then),
        pubkeys: g.grant.keys.iter().map(|k| h(&k.pubkey.to_bytes())).collect(),
    }
}

fn grant_views(shared: &Shared, core: &Core, today: u32) -> Vec<GrantView> {
    let mut out = Vec::new();
    let accounts = crate::core::own_accounts(&core.grants.book, &core.key_ids);
    for a in &accounts {
        let latest = core.grants.book.latest_auth_version(a);
        for g in core.grants.of_account(a, 0) {
            out.push(held_view(shared, core, today, a, g, latest));
        }
    }
    for (_, d) in drafts(shared, core) {
        out.push(GrantView {
            account: d.account.clone(),
            auth_version: d.auth_version,
            grant_hash: None,
            ref_block_number: d.ref_block_number,
            keys: d
                .keys
                .iter()
                .filter_map(|k| {
                    let pk = keys::bls::PublicKey::from_bytes(&keys::hex::decode(&k.pubkey).ok()?).ok()?;
                    Some((h32(&pk.key_id()), k.share))
                })
                .collect(),
            state: "DRAFT".into(),
            effective_from_day: None,
            effective_from_settled: None,
            seen_by: None,
            received_unix: None,
            keys_when_held: None,
            accounts_when_held: None,
            pubkeys: d
                .keys
                .iter()
                .filter(|k| keys::hex::decode(&k.pubkey).is_ok_and(|b| keys::bls::PublicKey::from_bytes(&b).is_ok()))
                .map(|k| k.pubkey.clone())
                .collect(),
        });
    }
    out
}

/// The drafts in `grants/` still waiting for a wallet's signature, each
/// with its file; signed files ([`DraftFields::signed`]) and drafts this
/// node knows were abandoned ([`abandoned`]) left out.
fn drafts(shared: &Shared, core: &Core) -> Vec<(std::path::PathBuf, DraftFields)> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(shared.data_dir.grants()) else { return out };
    for e in rd.flatten() {
        let Ok(text) = std::fs::read_to_string(e.path()) else { continue };
        let Ok(d) = serde_json::from_str::<DraftFields>(&text) else { continue };
        if d.signed() || abandoned(shared, core, &d) {
            continue;
        }
        out.push((e.path(), d));
    }
    out
}

/// Every draft file this node knows was abandoned ([`abandoned`]), to
/// remove when a grant is submitted. A signed file
/// ([`DraftFields::signed`]) is never one: it may be the only copy of its
/// signature.
fn abandoned_files(shared: &Shared, core: &Core) -> Vec<std::path::PathBuf> {
    let Ok(rd) = std::fs::read_dir(shared.data_dir.grants()) else { return vec![] };
    rd.flatten()
        .filter_map(|e| {
            let text = std::fs::read_to_string(e.path()).ok()?;
            let d = serde_json::from_str::<DraftFields>(&text).ok()?;
            (!d.signed() && abandoned(shared, core, &d)).then(|| e.path())
        })
        .collect()
}

/// A draft no wallet will sign any more: its wallet already holds a grant
/// that counts at its `authVersion` or later (a signed grant supersedes it),
/// another wallet authorized every one of this node's keys it lists (the
/// page drafted for one wallet, and the holder then signed with another),
/// or it lists keys for a wallet this node now knows holds no TDH (drafted
/// before the history arrived: signed, it would not count). A replaced
/// delegate's grant counts for no cycle, so it supersedes no draft (P53
/// §5.2).
fn abandoned(shared: &Shared, core: &Core, d: &DraftFields) -> bool {
    let Ok(account) = Address::parse(&d.account) else { return true };
    let (view, states) = (shared.delegate_view(), crate::inbound::delegate_states(core));
    if core.grants.book.latest_auth_version_in(view, &states, &account).is_some_and(|l| l >= d.auth_version) {
        return true;
    }
    if !d.keys.is_empty() && known_zero_tdh(core, &account).is_some() {
        return true;
    }
    let own: Vec<B32> = d
        .keys
        .iter()
        .filter_map(|k| keys::bls::PublicKey::from_bytes(&keys::hex::decode(&k.pubkey).ok()?).ok())
        .map(|pk| pk.key_id())
        .filter(|kid| core.key_ids.contains(kid))
        .collect();
    !own.is_empty()
        && own.len() == d.keys.len()
        && own.iter().all(|kid| core.grants.book.grants_listing(kid).any(|g| g.wallet() != account))
}

/// Keys and accounts whose grants count for tomorrow, as this node holds
/// them (UI-SPEC A7): the grants resolved against the latest weights this
/// node computed (kept across a restart: round 3's founders counted every
/// held grant after one, "7 keys" for a roster of 5). Before any (a joiner
/// without its history) the keys of each wallet's latest grant, and no
/// account count: without weights this node cannot tell which wallets are
/// one account, or which hold TDH, so a count of wallets would overstate it.
fn next_roster(core: &Core, today: u32) -> (u32, Option<u32>, Vec<node_api::status::NextMember>) {
    if let Some(w) = latest_weights(core) {
        // Keys barred since an exclusion (VA8) do not count; nor do accounts
        // left with none.
        let r = protocol::grants::resolve_cycle_with(
            &core.grants.book,
            today + 1,
            &w.identity_wallets,
            u64::MAX,
            &core.exclusions.book,
        );
        let keys: usize = r.accounts.values().map(|a| a.keys.len()).sum();
        let accounts = r.accounts.values().filter(|a| !a.keys.is_empty()).count();
        // Heaviest first, then by wallet, so the page's list is stable.
        let mut members: Vec<node_api::status::NextMember> = r
            .accounts
            .values()
            .filter(|a| !a.keys.is_empty())
            .map(|a| node_api::status::NextMember {
                wallet: a.wallet.to_string(),
                keys: a.keys.len() as u32,
                tdh: w.identity_tdh.get(&a.cid).copied().unwrap_or(0),
            })
            .collect();
        members.sort_by(|x, y| y.tdh.cmp(&x.tdh).then_with(|| x.wallet.cmp(&y.wallet)));
        return (keys as u32, Some(accounts as u32), members);
    }
    let mut latest: BTreeMap<Address, &crate::books::HeldGrant> = BTreeMap::new();
    for g in core.grants.held.values() {
        let a = g.grant.account;
        if latest.get(&a).is_none_or(|x| x.grant.auth_version < g.grant.auth_version) {
            latest.insert(a, g);
        }
    }
    let mut keys = std::collections::BTreeSet::new();
    for g in latest.values() {
        keys.extend(g.grant.keys.iter().map(|k| k.pubkey.key_id()));
    }
    (keys.len() as u32, None, Vec::new())
}

/// The newest weights this node holds: the latest it computed (kept across
/// restarts), else those a cycle in memory is weighed with.
fn latest_weights(core: &Core) -> Option<Arc<node_api::types::IdentityWeights>> {
    core.newest_weights()
}

/// The wallet's newest grant: the newest this node holds, or a newer one
/// its peers served whose block it can't check yet (B135: a new computer
/// joining through Tor reached Authorize before it could, and its setup
/// drafted without the account's other keys).
fn latest_grant_view(shared: &Shared, core: &Core, today: u32, address: &Address) -> Option<GrantView> {
    let held =
        core.grants.of_account(address, 0).into_iter().max_by_key(|g| (g.grant.auth_version, g.grant.ref_block_number));
    let served = shared
        .grants_served
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .get(address)
        .and_then(|s| s.newest.clone())
        .filter(|g| {
            held.is_none_or(|h| (g.auth_version, g.ref_block_number) > (h.grant.auth_version, h.grant.ref_block_number))
        });
    match (served, held) {
        (Some(g), _) => Some(served_view(shared, address, &g)),
        (None, Some(g)) => {
            Some(held_view(shared, core, today, address, g, core.grants.book.latest_auth_version(address)))
        }
        (None, None) => None,
    }
}

/// A grant peers served that this node has no copy of yet: its keys as the
/// wallet signed them, not yet counted here.
fn served_view(shared: &Shared, a: &Address, g: &Grant) -> GrantView {
    GrantView {
        account: a.to_string(),
        auth_version: g.auth_version,
        grant_hash: Some(h32(&g.grant_hash(&shared.network.registry_domain))),
        ref_block_number: g.ref_block_number,
        keys: g.keys.iter().map(|k| (h32(&k.pubkey.key_id()), k.share)).collect(),
        state: "SUBMITTED".into(),
        effective_from_day: None,
        effective_from_settled: None,
        seen_by: None,
        received_unix: None,
        keys_when_held: None,
        accounts_when_held: None,
        pubkeys: g.keys.iter().map(|k| h(&k.pubkey.to_bytes())).collect(),
    }
}

/// rc.26: each alert with the keys it was raised about, and the wallet each
/// names ([`node_api::types::AlertKey`], NO_TDH and NOT_COUNTED), from the
/// alert book.
fn with_keys(core: &Core, mut alerts: Vec<Alert>) -> Vec<Alert> {
    for a in &mut alerts {
        if let Some(e) = core.alerts.by_id.get(&a.id) {
            a.keys = e.subjects.iter().filter_map(|s| node_api::types::AlertKey::parse(s)).collect();
        }
    }
    alerts
}

/// The account `address` belongs to, from this node's own latest weights
/// (UI-SPEC A4). Before this node has computed a cycle its TDH is
/// `UNKNOWN` (the page says it can check the wallet once the history
/// arrives); after, a wallet in no account holds `ZERO`, so the page shows
/// "Try a wallet in your account" instead of a signature that would not
/// count.
fn account_view(shared: &Shared, core: &Core, today: u32, address: &Address) -> AccountView {
    let w = latest_weights(core);
    let mut view = AccountView {
        address: address.to_string(),
        wallets: vec![address.to_string()],
        tdh: None,
        tdh_source: "none".into(),
        tdh_day: None,
        weight_ppm: None,
        is_contract: false,
        delegate_only: false,
        // Any grant of the wallet, not only those listing this node's keys:
        // a second computer sees the authorization of the first (B32), also
        // while it can't check that authorization's block yet (B135).
        latest_grant: latest_grant_view(shared, core, today, address),
        tdh_state: TDH_UNKNOWN.into(),
        account_grant: None,
        wallets_known: false,
        departed: vec![],
        keys: vec![],
        record: None,
        day: None,
    };
    if let Some(w) = w {
        view.tdh_source = "own".into();
        view.tdh_day = Some(w.cycle_day);
        // The account's wallets from the one place that says (rc.26).
        match crate::account::account_of(core, address) {
            Some(crate::account::Membership { cid, wallets }) => {
                let mut all = vec![address.to_string()];
                all.extend(wallets.iter().filter(|x| *x != address).map(|x| x.to_string()));
                view.wallets = all;
                view.tdh = Some(w.identity_tdh.get(&cid).copied().unwrap_or(0));
                // The authorization a new one from this wallet replaces: the
                // newest of any of the account's wallets, as resolution
                // orders them (P53 §5.3), so a holder who signs with
                // another wallet is told (B32).
                view.account_grant = crate::account::account_grant(core, &wallets).map(|(_, g)| {
                    let a = g.grant.account;
                    held_view(shared, core, today, &a, g, core.grants.book.latest_auth_version(&a))
                });
                let build = core.cycles.get(&today).and_then(|c| c.build.as_ref());
                view.weight_ppm = build.and_then(|b| {
                    let mine = *b.counted.get(&cid)?;
                    (b.w > 0).then(|| (u128::from(mine) * 1_000_000 / u128::from(b.w)) as u32)
                });
            }
            // In no account this node computed: it holds no TDH.
            None => view.tdh = Some(0),
        }
        view.tdh_state = if view.tdh.is_some_and(|t| t > 0) { TDH_COUNTED } else { TDH_ZERO }.into();
        view.wallets_known = true;
    }
    view
}

/// Peers asked for one wallet's grants before a draft, at most.
pub const GRANT_ASK_PEERS: usize = 8;
/// The account page asks peers for a wallet's grants at most this often.
pub const GRANT_ASK_EVERY_SECS: u64 = 60;
/// ... and this often while no peer has answered for that wallet yet.
pub const GRANT_ASK_UNANSWERED_SECS: u64 = 10;
/// What a draft says before the light client has a finalized anchor: the
/// grant names Ethereum's newest final block (P53 §5.2). The Authorize step
/// waits on these words instead of showing them (B132, grant.js).
pub const NO_FINAL_BLOCK: &str =
    "Ethereum has no confirmed block this validator can name yet. Try again in a few minutes.";
/// What a draft says when no peer answered (B33).
pub const GRANTS_UNSEEN: &str = "Can't see this account's existing authorizations yet. Connect to the network \
     first, or pass the next version on the command line (validator grant draft --auth-version N)";

/// The `authVersion` a new grant of an account takes: one above `latest`,
/// the highest among its grants that count, or 1 with none. P53 §5.2 has an
/// account's versions strictly increasing, in a uint64, and sets them no
/// top. So past a grant that counts at 2^64 - 1 there is no later version:
/// `None`, and the draft is refused, never wrapped to 0 and never a panic.
fn next_auth_version(latest: Option<u64>) -> Option<u64> {
    latest.map_or(Some(1), |l| l.checked_add(1))
}

/// Why no later grant can be drafted for `account`: one of its grants that
/// count is at 2^64 - 1 ([`next_auth_version`]).
fn no_later_version(account: &Address) -> String {
    format!(
        "Authorization {} of {account} is the highest number an authorization can have, so no later one can be \
         drafted for this account.",
        u64::MAX
    )
}

/// One wallet's grants as this node and its peers hold them.
pub(crate) struct AccountGrants {
    /// Peers that answered.
    pub answered: usize,
    /// Every grant of the wallet with a valid signature, held here or
    /// served, by `grantHash`.
    pub grants: BTreeMap<B32, Grant>,
}

impl AccountGrants {
    /// The greatest `authVersion` among them.
    pub fn latest(&self) -> Option<u64> {
        self.grants.values().map(|g| g.auth_version).max()
    }

    /// The newest: the greatest `(authVersion, refBlockNumber)`.
    pub fn newest(&self) -> Option<&Grant> {
        self.grants.values().max_by_key(|g| (g.auth_version, g.ref_block_number))
    }
}

/// What peers last served of one wallet's grants ([`Shared::grants_served`]),
/// kept once a peer has answered for them.
#[derive(Clone, Debug)]
pub(crate) struct Served {
    /// The newest grant served in that answer that this node had no copy
    /// of, with verified signatures, whose block is Ethereum's or can't be
    /// checked yet.
    pub newest: Option<Grant>,
}

/// The grants of `account` that this node holds and that its peers serve
/// (`sync/grants` by account, at most [`GRANT_ASK_PEERS`] peers at once,
/// each within `timeout`). Two grants of one wallet with one `authVersion`
/// void that version (P53 §5.2), so a draft must know every version the
/// network holds, not only those this node kept: a node without its
/// history keeps no grant from gossip (no TDH to judge it by, §8.4), and a
/// second computer drafted version 1 for a wallet whose version 1 already
/// authorized another machine (B33).
///
/// A served grant counts when the wallet's signature and every possession
/// proof verify. It is kept in the book as well when its reference block
/// is canonical, so the account page and `keep_current` see it: the TDH
/// gate of gossip does not apply to the one wallet the operator looks up.
pub(crate) fn account_grants(s: &Shared, account: &Address, timeout: std::time::Duration) -> AccountGrants {
    let rd = s.network.registry_domain;
    // Only the grants that count in a state a new grant is tested in. A
    // replaced delegate's grant is not the account's latest (P53 §5.2), so
    // it sets no floor and no version.
    let (floor, mut grants) = {
        let core = s.lock();
        let view = s.delegate_view();
        let states = crate::inbound::delegate_states(&core);
        let held: BTreeMap<B32, Grant> =
            core.grants.of_account_in(view, &states, account).into_iter().map(|(h, g)| (h, g.grant.clone())).collect();
        (core.grants.book.latest_auth_version_in(view, &states, account).unwrap_or(0), held)
    };
    let peers: Vec<node_api::ports::PeerRef> = s.net.peers().into_iter().take(GRANT_ASK_PEERS).collect();
    let request = node_api::sync::SyncRequest::Grants(node_api::sync::GrantQuery::ByAccount {
        account: *account,
        min_auth_version: floor,
    });
    let answers: Vec<Vec<Vec<u8>>> = std::thread::scope(|sc| {
        let asks: Vec<_> = peers.iter().map(|p| sc.spawn(|| s.net.request(p, &request, timeout))).collect();
        asks.into_iter()
            .filter_map(|a| match a.join() {
                Ok(Ok(node_api::sync::SyncAnswer::Grants(list))) => Some(list),
                _ => None,
            })
            .collect()
    });
    let answered = answers.len();
    let mut unchecked: Vec<B32> = Vec::new();
    let mut fresh: Vec<protocol::grants::ValidGrant> = Vec::new();
    for ce in answers.iter().flat_map(|l| l.iter().take(node_api::sync::GRANTS_MAX)) {
        let Ok(g) = Grant::decode(ce) else { continue };
        if g.account != *account || g.auth_version < floor {
            continue;
        }
        let hash = g.grant_hash(&rd);
        if grants.contains_key(&hash) {
            continue;
        }
        let Ok(v) = validate_grant(&g, &rd, true) else { continue };
        grants.insert(hash, g);
        fresh.push(v);
    }
    // A grant whose block is Ethereum's is kept in the book; one whose block
    // can't be checked yet (no final block here yet, or too deep to link
    // now) is only served (B135); one on a block that isn't Ethereum's is
    // neither.
    let mut keep: Vec<protocol::grants::ValidGrant> = Vec::new();
    for v in fresh {
        match s.chain.block_is_canonical(v.grant().ref_block_number, &v.grant().ref_block_hash) {
            Ok(true) => keep.push(v),
            Ok(false) => {}
            Err(_) => unchecked.push(v.grant_hash()),
        }
    }
    if answered > 0 {
        let newest = keep
            .iter()
            .map(protocol::grants::ValidGrant::grant)
            .chain(unchecked.iter().filter_map(|h| grants.get(h)))
            .max_by_key(|g| (g.auth_version, g.ref_block_number))
            .cloned();
        let mut served = s.grants_served.lock().unwrap_or_else(|p| p.into_inner());
        served.insert(*account, Served { newest });
    }
    if !keep.is_empty() {
        let mut core = s.lock();
        let mut added = false;
        for v in keep {
            added |= core.grants.insert(v);
        }
        if added {
            if s.store.put_book(BookKind::Grants, &core.grants.encode()).is_err() {
                core.dirty.grants = true;
            }
            core.changed = true;
        }
    }
    AccountGrants { answered, grants }
}

/// How long a draft waits for each peer's answer: as the driver's sync
/// requests, never under half a minute through Tor.
fn grant_ask_timeout(s: &Shared) -> std::time::Duration {
    let floor = if s.config.tor { crate::node::SYNC_TIMEOUT_TOR } else { std::time::Duration::from_secs(2) };
    s.clock.real_duration(30).max(floor)
}

/// Whether this node knows `account` holds no TDH: by the newest weights
/// it holds, the account page's ([`latest_weights`]), the wallet's account
/// holds none or the wallet is in no account. Before any weights it cannot
/// know, and says so instead (`TDH_UNKNOWN`). The draft's refusal and the
/// account page never disagree.
fn known_zero_tdh(core: &Core, account: &Address) -> Option<u32> {
    let w = latest_weights(core)?;
    (!crate::standing::holds_tdh(&w, account)).then_some(w.cycle_day)
}

/// The network's first day as this node knows it, and whether that is
/// certain (`NetworkView.first_day`, `first_day_exact`): a devnet's genesis
/// says; otherwise the earliest certificate it has held, or the agreed
/// cycle it joined from, never "today plus one". Certain when the genesis
/// says, or this node ran before that day's window opened and took no
/// history from a later agreement.
pub(crate) fn network_first_day(shared: &Shared, core: &Core) -> (Option<u32>, bool) {
    let held_first = core.cycles.iter().find(|(_, c)| c.record.certificate.is_some()).map(|(d, _)| *d);
    // The STRONG cycle whose agreed history this node took (D130): it
    // verified that cycle's certificates, though it keeps none of its own.
    let joined = core.join.reproducing_day().or(core.settings.agreed_day);
    if let (Some(g), true) = (&shared.devnet, shared.is_devnet()) {
        return (Some(g.first_day.max(shared.network.first_signed_day)), true);
    }
    // A later chain's first signed day is its first day (D168).
    if shared.network.chain >= 2 {
        return (Some(shared.network.first_signed_day), true);
    }
    let first = [core.settings.first_certified_day, held_first, joined].into_iter().flatten().min();
    let exact = joined.is_none()
        && first.is_some_and(|f| core.settings.started_unix.is_some_and(|t| t <= protocol::messages::boundary(f)));
    (first, exact)
}

/// This machine's record across every key it has held
/// (`StatusSnapshot.record`).
fn record_view(shared: &Shared, core: &Core) -> RecordView {
    record_of(shared, core, None)
}

/// 0.31.7, the family pack: the status's `accounts`
/// ([`crate::account::accounts_here`]), where this computer's keys serve two
/// or more accounts: each as `account_view` gives it, with its keys here,
/// its current one first as every reader ranks them
/// (`node_api::display::key_rank`), and its record. Empty with one.
fn accounts_view(shared: &Shared, core: &Core, today: u32, keys: &[KeyView]) -> Vec<AccountView> {
    let accounts = crate::account::accounts_here(core, today);
    if accounts.is_empty() {
        return Vec::new();
    }
    let own = crate::account::own_account(core, today);
    let attributed: BTreeSet<String> = crate::account::key_accounts(core, today).keys().map(h32).collect();
    accounts
        .into_iter()
        .enumerate()
        .map(|(i, a)| {
            let mut v = account_view(shared, core, today, &a.address);
            if let Some(o) = own.as_ref().filter(|o| o.wallets == a.wallets) {
                v.departed = o.departed.iter().map(ToString::to_string).collect();
            }
            // The first listed: the account as kept (account::accounts_here).
            let first = i == 0;
            let ids: BTreeSet<String> = a.keys.iter().map(h32).collect();
            // Its record: its keys here, the ones retired while serving it,
            // and on the first account the keys no account is known for (a
            // key retired before 0.31.7).
            let wallets: BTreeSet<String> = a.wallets.iter().map(ToString::to_string).collect();
            let theirs = |k: &&String| match core.settings.retired_accounts.get(*k) {
                Some(ws) => ws.iter().any(|w| wallets.contains(w)),
                None => first && !attributed.contains(*k),
            };
            let mut counted = ids.clone();
            counted.extend(core.settings.certified.keys().filter(theirs).cloned());
            let mut mine: Vec<(usize, &KeyView)> =
                keys.iter().enumerate().filter(|(_, k)| ids.contains(&k.key.key_id)).collect();
            mine.sort_by_key(|(i, k)| {
                let made = Some(k.key.created_unix);
                node_api::display::key_rank(&k.standing, k.granted_for.is_some(), k.unlisted, made, *i)
            });
            v.keys = mine.iter().map(|(_, k)| k.key.key_id.clone()).collect();
            v.record = Some(record_of(shared, core, Some(&counted)));
            v
        })
        .collect()
}

/// [`record_view`] of the keys `only` names (`0x` keyIds), or of every key
/// this computer has held: 0.31.7's per-account record.
fn record_of(shared: &Shared, core: &Core, only: Option<&BTreeSet<String>>) -> RecordView {
    let ours = |k: &str| only.is_none_or(|o| o.contains(k));
    let days: std::collections::BTreeSet<u32> =
        core.settings.certified.iter().filter(|(k, _)| ours(k)).flat_map(|(_, d)| d.iter().copied()).collect();
    let (first, exact) = network_first_day(shared, core);
    let now = core.now.max(shared.clock.now());
    // Signed, its final time still to come, not in the record yet.
    let signed_not_final = core
        .cycles
        .iter()
        .filter(|(d, c)| {
            !days.contains(d)
                && now < c.window.final_at()
                && c.record.keys.iter().any(|k| k.outcome == Outcome::Signed && ours(&k.key_id))
        })
        .map(|(d, _)| *d)
        .collect();
    RecordView {
        certificates: days.len() as u32,
        first_day: days.first().copied(),
        last_day: days.last().copied(),
        network_first_day: exact && first.is_some_and(|f| days.contains(&f)),
        signed_not_final,
    }
}

fn network_view(
    shared: &Shared,
    core: &Core,
    today: u32,
    peers: (Vec<node_api::status::ConnectionView>, crate::members::KeyLinks),
) -> NetworkView {
    let nid = shared.network.network_id;
    let c = core.cycles.get(&today);
    let build = c.and_then(|c| c.build.as_ref());
    let mut recent: Vec<_> = core.cycles.values().rev().filter_map(|c| c.record.certificate.clone()).take(8).collect();
    recent.sort_by_key(|c| std::cmp::Reverse(c.cycle_day));
    let mut continents: BTreeMap<String, u32> = BTreeMap::new();
    let mut places: BTreeMap<String, u32> = BTreeMap::new();
    let reports_day = core.cycles.range(..=today).rev().find(|(_, c)| !c.reports.is_empty()).map(|(_, c)| c);
    if let Some(c) = reports_day {
        for (r, _) in c.reports.values() {
            if r.body.status == CycleStatus::Signed {
                if let Some(k) = r.body.continent {
                    *continents.entry(format!("{k:?}")).or_default() += 1;
                }
                if let Some(k) = r.body.infrastructure {
                    *places.entry(format!("{k:?}")).or_default() += 1;
                }
            }
        }
    }
    let _ = nid;
    let (next_keys, next_accounts, next_members) = next_roster(core, today);
    let (first_day, first_day_exact) = network_first_day(shared, core);
    let joined = core.join.reproducing_day().or(core.settings.agreed_day);
    let history_held = matches!(shared.chain.history_state(), HistoryState::Held { .. });
    let (newest_agreed, newest_agreed_checkpoint, newest_agreed_header) = newest_agreed(shared, core, history_held);
    // The newest agreed day this node checked is certified and final, also
    // before it holds a certificate of its own (B93).
    let agreed_day = newest_agreed.as_ref().map(|v| v.cycle_day);
    let held_latest = core.cycles.iter().rev().find(|(_, c)| c.record.certificate.is_some()).map(|(d, _)| *d);
    let latest_certified_day = held_latest.into_iter().chain(joined).chain(agreed_day).max();
    let held_final = core
        .cycles
        .iter()
        .rev()
        .find(|(_, c)| c.record.certificate.as_ref().is_some_and(|v| v.flags.iter().any(|f| f == "FINAL")))
        .map(|(d, _)| *d);
    let latest_final_day = held_final.into_iter().chain(joined).chain(agreed_day).max();
    let unheld = unheld_days(shared, core, today, first_day, history_held);
    // B96: who takes part, and this node's connections as the last
    // background round saw them (never the network, from here): worked out
    // once for the cache (`crate::members::peer_links`), Keys' account keys
    // reading the same.
    let names = shared.release_names.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let (connections, links) = peers;
    let members =
        crate::members::members(shared, core, today, &links, names.as_ref(), first_day.filter(|_| first_day_exact));
    let peer_roster = members.as_ref().and_then(|m| peer_roster_view(shared, core, m.cycle_day, today));
    let (roster_weights, own_weight) = match build {
        Some(b) => {
            let (others, own) = crate::core::account_weights(None, &b.roster, &core.key_ids);
            let mut w: Vec<u64> = others.into_iter().map(|a| a.0).collect();
            w.sort_unstable_by(|a, b| b.cmp(a));
            (w, own.map(|o| o.0))
        }
        None => (vec![], None),
    };
    NetworkView {
        newest_agreed,
        newest_agreed_checkpoint,
        newest_agreed_header,
        cycle_day: today,
        accounts: build.map_or(0, |b| b.counted.len() as u32),
        keys: build.map_or(0, |b| b.roster.entries.len() as u32),
        w: build.map_or(0, |b| b.w),
        parties: build.map_or(0, |b| b.parties as u32),
        cap_inactive: build.is_none_or(|b| b.cap_inactive),
        recent,
        continents: continents.into_iter().collect(),
        places: places.into_iter().collect(),
        next_keys: Some(next_keys),
        next_accounts,
        next_members,
        first_day,
        latest_certified_day,
        latest_final_day,
        first_day_exact,
        history_held,
        unheld,
        roster_weights,
        own_weight,
        reported: reported_views(shared, core),
        members,
        peer_roster,
        connections,
    }
}

/// `NetworkView.peer_roster`: the roster of `day` as other validators hold
/// it, from the certificate with the most signers this node checked on a
/// roster other than its own (`CycleMem::peer_heaviest`). Only while this
/// node's lease is short (`driver::lease_short_now`: it also holds nothing
/// of a day of the week) and today's refill from peers has not ended;
/// afterwards the node's own roster holds what the peers' certificates
/// showed.
fn peer_roster_view(shared: &Shared, core: &Core, day: u32, today: u32) -> Option<node_api::status::PeerRosterView> {
    if !crate::driver::lease_short_now(shared, core, today) || core.lease_catchup.refilled_on(today) {
        return None;
    }
    let p = core.cycles.get(&day)?.peer_heaviest.as_ref()?;
    Some(node_api::status::PeerRosterView {
        cycle_day: day,
        roster_root: h32(&p.roster_root),
        keys: p.keys,
        accounts: p.accounts,
        signed_keys: p.signers,
    })
}

/// `NetworkView.newest_agreed`, `newest_agreed_checkpoint` and
/// `newest_agreed_header` (B93): the newest day the network agreed on (a
/// FINAL, STRONG certificate) that this node checked. The newest day the
/// checkpoint chain checked ([`Core::chain`]) while no record of its own is
/// as new ([`chain_shown`]): weighed with the checkpoint's roster
/// (`core::endorsed_view`; AGREE-01, rc.8), so each account's weight is the
/// checkpoint's, with this node's keys as its own and the checkpoint it was
/// checked from. Otherwise its own newest record whose certificate is FINAL
/// and STRONG, as the record shows it (with its roster's accounts when the
/// node held that roster).
fn newest_agreed(
    shared: &Shared,
    core: &Core,
    history_held: bool,
) -> (Option<node_api::status::CertificateView>, Option<u32>, Option<HeaderView>) {
    let nid = shared.network.network_id;
    let own = core.cycles.iter().rev().find_map(|(d, c)| {
        let v = c.record.certificate.as_ref()?;
        (v.level == "STRONG" && v.flags.iter().any(|f| f == "FINAL")).then_some((*d, c, v))
    });
    let chained = core.chain.newest();
    let checkpoint = core.chain.checkpoint_roster.as_deref();
    match (own, chained.zip(checkpoint)) {
        (own, Some(((day, x), cp))) if chain_shown(own.map(|(d, ..)| d), *day, history_held) => {
            let own_root = core.cycles.get(day).and_then(|c| c.own_root());
            let view = crate::core::endorsed_view(&x.cert, &x.roster, cp, &nid, &core.key_ids, own_root.as_ref());
            (Some(view), core.chain.checkpoint_day, Some(HeaderView::of(&x.cert.header)))
        }
        (Some((day, c, v)), _) => {
            // The certificate's own header: from the certificates of the
            // day this node holds, the headers its reports gave, the one
            // the network agreed on (D130), or its own computation's.
            let root = parse32(&v.cycle_root).ok();
            let agreed = core.agreed_cert.as_ref().filter(|a| a.cycle_day == day && Some(a.root(&nid)) == root);
            let computed = c.record.header.clone().filter(|_| c.record.cycle_root.as_ref() == Some(&v.cycle_root));
            let header = root
                .and_then(|r| c.certs.get(&r).map(|x| &x.header).or_else(|| c.headers.get(&r)))
                .or(agreed.map(|a| &a.header))
                .map(HeaderView::of)
                .or(computed);
            (Some(v.clone()), None, header)
        }
        _ => (None, None, None),
    }
}

/// Whether `NetworkView.newest_agreed` shows the checkpoint chain's newest
/// day, `chained`, rather than this node's own newest FINAL STRONG record,
/// of day `own`. Without the history: unless its own is newer. With it
/// (B152): until it holds that day's certificate itself. A joiner's history
/// ends at the join's day, a day before the chain's; dropping the chain
/// once the history was in stepped the view back a day until the newer
/// day's certificate came (the devnet's S18 read it in that moment).
pub(crate) fn chain_shown(own: Option<u32>, chained: u32, history_held: bool) -> bool {
    match own {
        None => true,
        Some(d) if history_held => d < chained,
        Some(d) => d <= chained,
    }
}

/// `NetworkView.reported`: the certificates peers sent of days this node
/// holds no checked certificate of, as they state themselves.
fn reported_views(shared: &Shared, core: &Core) -> Vec<node_api::status::CertificateView> {
    let nid = shared.network.network_id;
    let mut out = Vec::new();
    for (day, roots) in core.reported.iter().rev() {
        let held = core.cycles.get(day).is_some_and(|c| c.record.certificate.is_some());
        if held {
            continue;
        }
        let mut views: Vec<_> = roots
            .values()
            .map(|r| {
                let mut v = crate::core::certificate_view(&r.cert, &nid, None, None, &[]);
                v.verified_here = false;
                v.reported_by = r.peers.len() as u32;
                v
            })
            .collect();
        views.sort_by(|a, b| b.signed_weight.cmp(&a.signed_weight).then(b.reported_by.cmp(&a.reported_by)));
        out.extend(views);
    }
    out
}

/// `NetworkView.unheld`: the days since the network's first day (the last
/// 14 at most) whose final time has passed, or that peers spoke of, and of
/// which this node holds no certificate, with why, from the day's record:
/// signed before the node held its history, while it was off, before it
/// first ran, or none reached it. Round 3: Network said "Not held here:
/// this validator wasn't connected that day" of a day the node was
/// connected all through, only without its history.
fn unheld_days(
    shared: &Shared,
    core: &Core,
    today: u32,
    first_day: Option<u32>,
    history_held: bool,
) -> Vec<node_api::status::UnheldDay> {
    use node_api::status::{
        UNHELD_BEFORE_HISTORY, UNHELD_BEFORE_START, UNHELD_NOT_HEARD, UNHELD_OFFLINE, UNHELD_WAITING,
    };
    let now = core.now.max(shared.clock.now());
    // A joiner holds no certificate to name the first day by: the earliest
    // day peers spoke of, or its own first.
    let first = first_day.or_else(|| core.heard.keys().next().copied()).or(core.settings.first_day);
    let Some(first) = first else { return vec![] };
    let from = first.max(today.saturating_sub(13));
    let mut out = Vec::new();
    for day in from..=today {
        // Days whose signing is over; a day still being signed only when
        // peers spoke of it.
        if now < protocol::messages::boundary(day) + 19 * 3600 + 1800 && core.heard_of(day).is_none() {
            continue;
        }
        let record = match core.cycles.get(&day) {
            Some(c) => Some(c.record.clone()),
            None => shared.store.cycle(day).ok().flatten(),
        };
        if record.as_ref().is_some_and(|r| r.certificate.is_some()) {
            continue;
        }
        let reason =
            record.as_ref().and_then(|r| r.keys.iter().find_map(|k| k.reason.clone()).or_else(|| r.not_signed.clone()));
        let waiting = record.as_ref().is_some_and(|r| {
            matches!(r.state, node_api::types::CycleState::Open | node_api::types::CycleState::Closed)
        });
        let why = match reason.as_deref() {
            _ if waiting && history_held => UNHELD_WAITING,
            Some("BEFORE_HISTORY") => UNHELD_BEFORE_HISTORY,
            Some("WINDOW_CLOSED" | "BEHIND") => UNHELD_OFFLINE,
            Some("BEFORE_START") => UNHELD_BEFORE_START,
            _ if !history_held => UNHELD_BEFORE_HISTORY,
            _ if crate::standing::before_start(core, day, protocol::messages::boundary(day) + 19 * 3600) => {
                UNHELD_BEFORE_START
            }
            _ => UNHELD_NOT_HEARD,
        };
        let heard = core.heard_of(day);
        out.push(node_api::status::UnheldDay {
            cycle_day: day,
            why: why.into(),
            heard_accounts: heard.map(|h| h.accounts),
            heard_final: heard.is_some_and(|h| h.final_),
            heard_strong: heard.is_some_and(|h| h.strong),
            heard_keys: heard.map(|h| h.keys),
            heard_roster_keys: heard.map(|h| h.roster_keys),
            heard_weight_ppm: heard.map(|h| h.weight_ppm),
        });
    }
    out
}

/// A cycle's record as the status shows it. A cycle whose window closed
/// before this data directory first ran was never one this validator could
/// sign: while it still waits (a joiner waiting for its history, which then
/// closes it), the status gives it `BEFORE_START` and no wait reason, as a
/// computed one's record has, rather than "waiting".
fn status_record(core: &Core, c: &crate::core::CycleMem) -> CycleRecord {
    let mut r = c.record.clone();
    if r.state == node_api::types::CycleState::Closed
        && r.not_signed.is_none()
        && crate::standing::before_start(core, r.day, c.window.closes)
    {
        r.not_signed = Some(node_api::types::BEFORE_START.into());
        r.waiting = None;
    }
    r
}

/// [`TorView::attempts`]: the bridge ladder's ways when it runs (B119),
/// else the one way this node tries, Tor's relays or the holder's bridges,
/// and how it goes (B118).
fn tor_attempts(
    cfg: &node_api::config::Validated,
    net: &node_api::ports::NetStatus,
) -> Vec<node_api::status::TorAttempt> {
    use node_api::status::{TorAttempt, WAY_CONFIGURED, WAY_RELAYS};
    if !cfg.tor {
        return vec![];
    }
    if !net.tor_attempts.is_empty() {
        return net.tor_attempts.clone();
    }
    use node_api::status::TorState;
    let state = match TorState::parse(&net.tor_state) {
        Some(TorState::Ready) => "connected",
        Some(TorState::Blocked) => "failed",
        Some(TorState::Bootstrapping) => "trying",
        Some(TorState::Off) | None => return vec![],
    };
    let way = if cfg.config.tor.bridges.is_empty() { WAY_RELAYS } else { WAY_CONFIGURED };
    vec![TorAttempt {
        way: way.into(),
        state: state.into(),
        reason: (state == "failed").then(|| net.tor_reason.clone()).flatten(),
        since_unix: net.tor_since_unix,
        ended_unix: None,
        ..TorAttempt::default()
    }]
}

/// Whether Tor is a setup step still to do: on in the configuration and
/// not connected, unless the holder chose to connect without Tor on this
/// network (B119). There Tor is OFF by that choice, and `validator status`
/// told the holder to add bridges.
fn tor_pending(tor_on: bool, tor_state: &str, without_tor_here: Option<bool>) -> bool {
    tor_on
        && node_api::status::TorState::parse(tor_state) != Some(node_api::status::TorState::Ready)
        && without_tor_here != Some(true)
}

/// The driver's snapshot for the API.
pub(crate) fn build_cache(shared: &Shared) -> Cache {
    let net_status = shared.net.status();
    // The release check's view, read before the core's lock is taken.
    let update = shared.updates.lock().unwrap_or_else(|p| p.into_inner()).clone().map(|u| u.view());
    let mut core = shared.lock();
    core.cache_seq += 1;
    let seq = core.cache_seq;
    // B82: the data source's block scan, measured across caches.
    let blocks =
        core.blocks.observe(shared.chain.scan_progress(), shared.chain.scan_headers(), std::time::Instant::now());
    let now = shared.clock.now();
    let today = day_of(now);
    let cfg = &shared.config;
    let (health, offset) = match shared.clock.health() {
        ClockHealth::Synchronized { offset_secs, .. } => ("SYNCHRONIZED", Some(offset_secs)),
        ClockHealth::Off { offset_secs } => ("OFF", Some(offset_secs)),
        ClockHealth::Unknown => ("UNKNOWN", None),
    };
    let mode = match cfg.config.mode {
        node_api::Mode::Home => "home",
        node_api::Mode::Rack => "rack",
    };
    let history_state = shared.chain.history_state();
    let bundle = shared.history.lock().unwrap_or_else(|p| p.into_inner()).as_ref().and_then(|h| h.bundle_progress());
    let network_mode = cfg.config.ethereum.history.mode == node_api::config::HistoryChoice::Network;
    // The join machine's view (`sm::join::view`): the history word, its
    // progress, the note and the stage, from its state and what the data
    // source and the history client say now.
    let seen = crate::sm::join::Seen { state: (&history_state).into(), bundle, blocks: blocks.clone() };
    let fields = crate::sm::join::view(&crate::driver::join_cfg(shared), &core.join, &seen);
    let history = fields.history.clone();
    let progress = forward_only(&mut core.join_shown, &history_state, network_mode, fields.progress_permille);
    // A store of Ethereum data that won't open: no history step to show,
    // and the note gives the DATA_STORE alert's words.
    let trouble = shared.chain.trouble();
    let stage: Option<&'static str> = fields
        .stage
        .as_deref()
        .and_then(|x| node_api::status::HISTORY_STAGES.iter().copied().find(|s| *s == x))
        .filter(|_| trouble.is_none());
    // B145: when the stage began in this run and when its count last moved.
    let counts = [
        blocks.as_ref().map_or(0, |b| b.read),
        blocks.as_ref().and_then(|b| b.headers).unwrap_or(0),
        bundle.map_or(0, |(done, _)| done),
        u64::from(progress.unwrap_or(0)),
    ];
    let stage_clock = core.stage_clock.observe(stage, &counts, now);
    let note = trouble.clone().or_else(|| fields.note.clone());
    // The source's own view, at every read: a failed poll keeps the final
    // block, the class and the servers a sync gave, and each server's last
    // answer is there before any poll finished.
    let live = shared.chain.live_status();
    let connecting = shared.chain.connecting();
    let data = DataView {
        connecting: connecting.map(|c| node_api::status::ConnectingView {
            since_unix: c.since_unix,
            tried: c.tried,
            of: c.of,
            rounds: c.rounds,
            next_try_unix: c.next_try_unix,
            last_error: c.last_error,
            why: c.why,
        }),
        blocks,
        // The newest final block the source holds now, also while a long
        // first poll runs: a grant draft names it, and the Authorize step
        // waits for it.
        anchor_number: live.anchor.map(|a| a.0),
        anchor_age_secs: live.anchor_unix.map(|t| now.saturating_sub(t)),
        history,
        history_progress_permille: progress,
        history_note: note,
        class: live.class.map(|c| node_api::types::class_code(c).to_string()),
        history_stage: stage.map(str::to_string),
        stage_since_unix: stage_clock.map(|(since, _)| since),
        moved_unix: stage_clock.map(|(_, moved)| moved),
        servers: live
            .servers
            .iter()
            .map(|x| ServerView {
                name: x.name.clone(),
                role: x.role.clone(),
                healthy: x.healthy(),
                via_tor: x.via_tor,
                last_error: x.last_error.clone(),
                state: x.state.clone(),
            })
            .collect(),
        // D156: who served it, each of 6529's built-in Bootstraps marked
        // by its peer ID in the release's own list.
        history_sources: {
            let built_in = shared.bootstrap_peers.lock().unwrap_or_else(|p| p.into_inner()).built_in.clone();
            core.settings
                .history_sources
                .as_ref()
                .map(|h| {
                    h.machines
                        .iter()
                        .map(|m| node_api::status::HistorySourceView {
                            built_in: built_in.contains(&m.peer_id),
                            ..m.clone()
                        })
                        .collect()
                })
                .unwrap_or_default()
        },
        history_sources_note: core.settings.history_sources.as_ref().and_then(crate::sources::note),
        anchor_block_unix: live.anchor_block_unix,
        failing: live.failing.clone().map(|(since_unix, words)| node_api::status::FailingView { since_unix, words }),
        // The one answer to "is the history held" (inventory D4), from the
        // same state as `setup_pending`'s HISTORY and `network.history_held`.
        history_held: Some(matches!(history_state, HistoryState::Held { .. })),
        // The join machine's numbers behind its note (`sm::join::view`).
        history_peers_needed: fields.peers_needed,
        history_peers_connected: fields.peers_connected,
        history_waits_for_day: fields.waits_for_day,
    };
    let ids = shared.identity_days.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let mut keys = key_views(&core, today, ids.as_ref());
    // rc.26: whether each key's first signed day is its first signature,
    // by the rule Network's members use (`members::first_signed_sure`).
    {
        let (first_day, exact) = network_first_day(shared, &core);
        let (_, known) = crate::members::known_days(&core, today.saturating_add(1));
        for k in &mut keys {
            let Ok(kid) = parse32(&k.key.key_id) else { continue };
            k.first_signed_sure =
                crate::members::first_signed_sure(&core, &known, &kid, k.first_signed_day, first_day.filter(|_| exact));
        }
    }
    // A stopped key's stop, read now: "stopping" while a chain signature
    // may still be under way, "stopped" once none is.
    for k in &mut keys {
        let Some(e) = k.elsewhere.as_mut() else { continue };
        let Ok(kid) = parse32(&k.key.key_id) else { continue };
        e.stop = match shared.signer.stop_state(&kid) {
            Ok(Some(keys::signer::StopState::Stopping { .. })) => Some(node_api::status::STOP_STOPPING.into()),
            Ok(Some(keys::signer::StopState::Stopped { .. })) => Some(node_api::status::STOP_STOPPED.into()),
            _ => None,
        };
    }
    // D156: a Signer while one of its keys stands authorized; else the
    // keyless role its operator declared, a Watcher by default.
    let role = if keys.iter().any(|k| k.standing == node_api::status::STANDING_AUTHORIZED) {
        node_api::status::ROLE_SIGNER
    } else {
        cfg.config.node.role.map_or(node_api::status::ROLE_WATCHER, |r| r.code())
    };
    let mut warnings = net_status.warnings.clone();
    for w in &core.net_warnings {
        if !warnings.contains(w) {
            warnings.push(w.clone());
        }
    }
    let mut setup = Vec::new();
    if core.keys.is_empty() {
        setup.push("KEY".to_string());
    } else if crate::core::own_accounts(&core.grants.book, &core.key_ids).is_empty() {
        setup.push("GRANT".to_string());
    }
    if live.anchor.is_none() {
        setup.push("ETHEREUM".to_string());
    }
    if tor_pending(cfg.tor, &net_status.tor_state, net_status.without_tor_here) {
        setup.push("TOR".to_string());
    }
    // A store that won't open says nothing of the history it holds: the
    // DATA_STORE alert says what is wrong instead.
    if !matches!(history_state, HistoryState::Held { .. }) && trouble.is_none() {
        setup.push("HISTORY".to_string());
    }
    let mut status = StatusSnapshot {
        format: STATUS_FORMAT,
        release: node_api::RELEASE.to_string(),
        rule_version: node_api::RULE_VERSION.to_string(),
        network: network_info(&shared.network),
        now_unix: now,
        clock: ClockView { health: health.into(), offset_secs: offset, scale: shared.clock.scale() },
        mode: mode.into(),
        name: cfg.config.node.name.clone(),
        signing_paused: core.settings.signing_paused,
        paused_unix: core.settings.paused_unix.filter(|_| core.settings.signing_paused),
        today,
        cycles: core.cycles.values().rev().take(8).map(|c| status_record(&core, c)).collect(),
        keys: keys.clone(),
        data,
        tor: TorView {
            enabled: cfg.tor,
            state: if net_status.tor_state.is_empty() { "OFF".into() } else { net_status.tor_state.clone() },
            progress: net_status.tor_progress.clone(),
            bridges: cfg.config.tor.bridges.len() as u32,
            ethereum: cfg.tor_ethereum,
            fetches: cfg.tor_fetches,
            onion: net_status.onion.clone(),
            since_unix: net_status.tor_since_unix,
            percent: net_status.tor_percent,
            reason: net_status.tor_reason.clone(),
            detail: net_status.tor_detail.clone(),
            attempts: tor_attempts(cfg, &net_status),
            next_try_unix: net_status.tor_next_try_unix,
            network_state: net_status.tor_network_state.clone(),
            via: match (&net_status.tor_via, node_api::status::TorState::parse(&net_status.tor_state)) {
                (Some(v), _) => Some(v.clone()),
                (None, Some(node_api::status::TorState::Ready)) if !cfg.config.tor.bridges.is_empty() => {
                    Some(node_api::status::WAY_CONFIGURED.into())
                }
                (None, Some(node_api::status::TorState::Ready)) => Some(node_api::status::WAY_RELAYS.into()),
                _ => None,
            },
            without_tor_here: net_status.without_tor_here,
            always_bridge: cfg.tor.then_some(cfg.config.tor.always_bridge),
            bridge_service: cfg.tor.then_some(cfg.config.tor.bridge_service),
            // The connect machine's: Settings › Privacy changes it at once.
            proxy: cfg.tor.then_some(net_status.tor_proxy_url.is_some()),
            proxy_url: net_status.tor_proxy_url.clone().filter(|_| cfg.tor),
            proxy_answers: net_status.tor_proxy_answers.filter(|_| cfg.tor),
            // Offered, never used by itself.
            system_proxy: if cfg.tor { shared.system_proxy.current() } else { None },
            report: None,
            lost_since_unix: net_status.tor_lost_since_unix,
            relays_fallback: net_status.tor_relays_fallback,
            // Written by `display_fill` below.
            r#use: None,
            onion_trouble: net_status.onion_trouble.clone(),
        },
        net: NetView {
            mode: mode.into(),
            peers: net_status.peers.max(core.peers.len() as u32),
            mesh_peers: net_status.mesh_peers,
            announced: net_status.announced.clone(),
            warnings,
            peer_id: net_status.peer_id.clone(),
            peer_agents: net_status.peer_agents.clone(),
            onion_host_peers: net_status.onion_host_peers,
            onion_host_peer_id: net_status.onion_host_peer_id.clone(),
            bootstrap_service: net_status.bootstrap_service,
            hide_block_turns: net_status.hide_block_turns,
            turns_shown: net_status.turns_shown,
            turns_shown_last_unix: net_status.turns_shown_last_unix,
            peer_records: net_status.peer_records,
            gossip: net_status.gossip.clone(),
            closes: net_status.closes.clone(),
            alone: net_status.alone.clone(),
        },
        alerts: with_keys(&core, node_api::sm::alerts::view(&crate::alerts::CFG, &core.alerts, core.now)),
        setup_pending: setup,
        // rc.26: the account this computer's keys are authorized for, named
        // by the wallet that signed its authorization; never a wallet that
        // left it (before: the lowest address of every wallet whose grants
        // ever listed a key here).
        account: crate::account::own_account(&core, today).map(|o| {
            let mut v = account_view(shared, &core, today, &o.address);
            v.departed = o.departed.iter().map(ToString::to_string).collect();
            v
        }),
        record: Some(record_view(shared, &core)),
        // Written below, where this computer's keys serve two or more.
        accounts: vec![],
        update_by_unix: (shared.network.kind == NetworkKind::Mainnet).then_some(node_api::UPDATE_BY_UNIX),
        cli_data_dir: shared.cli_data_dir.lock().unwrap_or_else(|p| p.into_inner()).clone(),
        // What `validator run`'s keep-awake thread sees now (rc.27).
        power: shared.power.lock().unwrap_or_else(|p| p.into_inner()).as_ref().and_then(|f| f()),
        location: Some(core.labels.view()),
        update,
        role: role.to_string(),
        // Written below, from the network and keys views.
        day: None,
        // Written below, from the rest.
        restart_gap: None,
    };
    // The Tor report, made by itself once Tor has not connected for ten
    // minutes (rc.10): the page offers it with Copy, Report a problem
    // carries it, and the log has it once a run.
    if node_api::diagnose::automatic_due(&status.tor, now) {
        let text = node_api::diagnose::tor_text(&status, &node_api::diagnose::os_words(), now);
        if !shared.tor_report_logged.swap(true, std::sync::atomic::Ordering::SeqCst) {
            tracing::info!("Tor hasn't connected for 10 minutes. Its report, for a bug report:\n{text}");
        }
        status.tor.report = Some(node_api::status::TorReport { made_unix: now, automatic: true, text });
    }
    display_fill(&mut status);
    status.accounts = accounts_view(shared, &core, today, &status.keys);
    // 0.31.7: where there are two or more, the status names the first of
    // them, the account as kept, also on a day it doesn't count and another
    // does: the page and the CLI open on it.
    if let Some(first) = status.accounts.first() {
        if status.account.as_ref().is_none_or(|a| !a.address.eq_ignore_ascii_case(&first.address)) {
            let mut v = first.clone();
            v.keys = Vec::new();
            v.record = None;
            v.day = None;
            status.account = Some(v);
        }
    }
    let grants = grant_views(shared, &core, today);
    let peers = crate::members::peer_links(shared, &core);
    let keys = KeysView { keys, grants, account_keys: account_keys(&core, today, &peers.1) };
    let network = network_view(shared, &core, today, peers);
    // The day's state every screen and the CLI show (inventory D1, D15).
    status.day = node_api::display::day_of(&status, Some(&network), Some(&keys));
    // 0.31.7: each account's, where there are two or more.
    node_api::display::fill_account_days(&mut status, Some(&network), Some(&keys));
    // The updater's question, and the page's line while a release waits.
    let too_old = shared.release_too_old.lock().unwrap_or_else(|p| p.into_inner()).clone().is_some_and(|f| f());
    let gap = node_api::install::restart_gap_with(&status, too_old);
    if let Some(a) = status.update.as_mut().and_then(|u| u.auto.as_mut()) {
        if a.state == node_api::status::AUTO_READY && a.waiting_for.is_none() {
            a.waiting_for = Some(match &gap {
                node_api::sm::auto::Gap::Wait(why) => why.clone(),
                _ => node_api::install::INSTALL_SOON.into(),
            });
        }
    }
    status.restart_gap = Some(gap);
    let join = join_grants(&core, today);
    Cache { seq, status: Some(status), keys: Some(keys), network: Some(network), join }
}

/// The daily grants this computer's keys sign under on the daily roster
/// for the current cycle ([`current_roster`]): each key's grant as the
/// roster names it (`grantHash`), which is P53 §5.3's pick for the key's
/// identity, held whole with its wallet signature and proofs. Under rule
/// version 2's join rules the 6529 chain seats an account by its pick with
/// nothing new to sign (CHAIN-SPEC 8.1, "What nodes submit": a join only
/// while the identity is on the daily network's roster for the current
/// cycle). Empty with no key on it, or no roster that current.
fn join_grants(core: &Core, today: u32) -> Vec<Grant> {
    let built = |d: u32| core.cycles.get(&d).and_then(|c| c.build.as_deref());
    let Some(build) = current_roster(today, built) else { return Vec::new() };
    picked(&build.roster, &core.key_ids)
        .iter()
        .filter_map(|h| core.grants.held.get(h))
        .map(|g| g.grant.clone())
        .collect()
}

/// The daily roster for the current cycle: today's, or yesterday's while
/// today's isn't built yet (it is built during the day). Never an older
/// one: a node whose daily side stopped building rosters sends no grant
/// from a cycle long gone, which could seat a grant its holder has
/// revoked since.
fn current_roster<'a>(
    today: u32,
    built: impl Fn(u32) -> Option<&'a protocol::roster::RosterBuild>,
) -> Option<&'a protocol::roster::RosterBuild> {
    built(today).or_else(|| today.checked_sub(1).and_then(built))
}

/// The grants `roster` names for the keys `own`, by `grantHash`, each once.
fn picked(roster: &protocol::messages::Roster, own: &[B32]) -> BTreeSet<B32> {
    roster.entries.iter().filter(|e| own.contains(&e.key_id)).map(|e| e.grant_hash).collect()
}

/// The fields every screen reads, decided once ([`node_api::display`]).
/// What contradicts itself is logged once a run per kind, with no alert:
/// the holder can't act on it.
fn display_fill(status: &mut StatusSnapshot) {
    static LOGGED: std::sync::Mutex<BTreeSet<node_api::display::Contradiction>> =
        std::sync::Mutex::new(BTreeSet::new());
    for c in node_api::display::fill(status) {
        if LOGGED.lock().unwrap_or_else(|p| p.into_inner()).insert(c) {
            tracing::warn!("status: {}", c.words());
        }
    }
    carried_through_tor(status);
}

/// At home, with peers carried through Tor while its way-in check fails
/// (`tor.use` READY over a Tor state that isn't, [`node_api::display::tor_use_with_peers`]):
/// no setup step and no warning says Tor can't connect, so `validator
/// status` and the page don't say it beside "connected".
fn carried_through_tor(status: &mut StatusSnapshot) {
    use node_api::status::{TOR_LADDER_WARNING as LADDER_WARNING, TOR_PLAIN_WARNING as PLAIN_WARNING};
    if status.tor.r#use == Some(node_api::display::TorUse::Ready) && status.tor.state != "READY" {
        status.setup_pending.retain(|p| p != "TOR");
        status.net.warnings.retain(|w| w != LADDER_WARNING && w != PLAIN_WARNING);
    }
}

/// Keeps `cache` for the API unless a cache built from newer state is
/// there already (the driver's tick and a control command can build one at
/// the same time).
pub(crate) fn store_cache(shared: &Shared, cache: Cache) {
    let mut w = shared.cache.write().unwrap_or_else(|p| p.into_inner());
    if cache.seq >= w.seq {
        *w = cache;
    }
}

/// The API's cache built again now: what a control command changed shows
/// at once, not after the driver's next pass (round 2: `validator pause`
/// then `validator status` still said "Signed", and `grant import` then
/// `status` said "Not authorized yet").
fn refresh_now(shared: &Shared) {
    store_cache(shared, build_cache(shared));
}

/// A card the holder closed on the page: tells the release check, and
/// answers with its view.
fn seen(
    shared: &Shared,
    close: impl FnOnce(&dyn node_api::ports::Updates) -> node_api::status::UpdateView,
) -> Result<ControlReply, ControlError> {
    let updates = shared.updates.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let Some(u) = updates else {
        return Err(ControlError::NotYet("the release check, which this validator runs without"));
    };
    let update = close(u.as_ref());
    refresh_now(shared);
    Ok(ControlReply::Update { update: Box::new(update) })
}

impl NodeStatus {
    /// A status with no node behind it: an empty snapshot of `network`
    /// (what `validator status` shows before the first run).
    pub fn new(network: NetworkParams) -> Self {
        NodeStatus { network, shared: None }
    }

    pub(crate) fn over(shared: Arc<Shared>) -> Self {
        NodeStatus { network: shared.network.clone(), shared: Some(shared) }
    }

    fn cache(&self) -> Option<Cache> {
        let s = self.shared.as_ref()?;
        Some(s.cache.read().unwrap_or_else(|p| p.into_inner()).clone())
    }

    fn record(&self, s: &Shared, day: u32) -> Option<CycleRecord> {
        if let Some(c) = s.lock().cycles.get(&day) {
            return Some(c.record.clone());
        }
        s.store.cycle(day).ok().flatten()
    }

    fn draft(
        &self,
        s: &Shared,
        account: &str,
        auth: Option<u64>,
        keys: &[(String, u16)],
        keep_current: bool,
    ) -> Result<GrantDraft, ControlError> {
        let invalid = |m: String| ControlError::Invalid(m);
        let account = Address::parse(account).map_err(invalid)?;
        if keys.len() > protocol::schema::GRANT_KEYS_MAX {
            return Err(invalid(format!("An authorization can list up to {} keys.", protocol::schema::GRANT_KEYS_MAX)));
        }
        // A grant from a wallet with no TDH would not count, and peers would
        // not even pass it on (P53 §8.4): no draft to sign for nothing. A
        // revocation (no keys) is still drafted.
        if !keys.is_empty() || keep_current {
            if let Some(day) = known_zero_tdh(&s.lock(), &account) {
                // The owner's sentence (B28), then the connect step's answer
                // to "did I ever consolidate?" (language round 6).
                return Err(ControlError::Refused(format!(
                    "{account} holds no TDH on {}, the latest day this validator computed, so an authorization it \
                     signs wouldn't count. Use any of the wallets in the consolidated account that holds your TDH. \
                     If you never consolidated wallets on 6529.io, each wallet is its own account. Use the one with \
                     the most TDH.",
                    crate::updates::date_words(day)
                )));
            }
        }
        let (ref_number, ref_hash) =
            s.chain.latest_finalized().map_err(|e| ControlError::Refused(format!("{NO_FINAL_BLOCK} ({e})")))?;
        // B33: the next version after every one this node or its peers
        // hold; never drafted blind, unless the operator names the version.
        let seen = account_grants(s, &account, grant_ask_timeout(s));
        let auth_version = match (auth, seen.latest()) {
            (Some(a), Some(l)) if a <= l => {
                let instead = match next_auth_version(Some(l)) {
                    Some(n) => format!("Draft version {n} instead, or leave the version out"),
                    None => no_later_version(&account),
                };
                return Err(ControlError::Refused(format!(
                    "authorization {a} of {account} is taken: the network holds version {l}. {instead}"
                )));
            }
            (Some(a), _) => a,
            (None, _) if seen.answered == 0 => return Err(ControlError::Refused(GRANTS_UNSEEN.into())),
            (None, l) => next_auth_version(l).ok_or_else(|| ControlError::Refused(no_later_version(&account)))?,
        };
        // A file at that number that is signed or can't be read may be the
        // only copy of a signed authorization, so it is never written over:
        // a number this node chose moves past it, and one asked for is
        // refused.
        let auth_version = free_number(s, &account, auth_version, auth.is_some())?;
        let rd = s.network.registry_domain;
        // 0.31.7: this computer's keys drafted for an account serve it (their
        // possession proofs), so a new account past the most is refused
        // here as a key made for one is.
        let _one = GENERATE.lock().unwrap_or_else(|p| p.into_inner());
        let held = s.signer.keys().map_err(|e| ControlError::Refused(e.to_string()))?;
        let local: Vec<B32> = keys
            .iter()
            .filter_map(|(k, _)| parse32(k).ok())
            .filter(|kid| held.iter().any(|i| parse32(&i.key_id).ok() == Some(*kid)))
            .collect();
        if !local.is_empty() {
            if let Some(why) = crate::account::past_the_most(&s.lock(), &account, &local) {
                return Err(ControlError::Refused(why));
            }
        }
        let mut out = Vec::with_capacity(keys.len());
        for (k, share) in keys {
            if *share == 0 || *share > protocol::grants::SHARE_MAX {
                // Shares are out of 10,000 (P53 §5.2): 1 is 0.01%.
                return Err(invalid(format!("A share must be between 0.01% and 100% (1 to 10,000; {share} given).")));
            }
            let dk = if let Ok(kid) = parse32(k) {
                let held = s.signer.keys().map_err(|e| ControlError::Refused(e.to_string()))?;
                let retired = s.lock().settings.retired.contains(&h32(&kid));
                if retired {
                    return Err(invalid(format!("{k}: retired on this computer; it never signs again")));
                }
                if let Some(info) = held.into_iter().find(|i| parse32(&i.key_id).ok() == Some(kid)) {
                    let pop = s.signer.pop(&kid, &account).map_err(|e| ControlError::Refused(e.to_string()))?;
                    DraftKey { pubkey: info.pubkey, share: *share, pop: h(pop.as_bytes()) }
                } else {
                    // Another computer's key that this wallet already
                    // authorized: kept with the share asked for (B24). Its
                    // possession proof is for this wallet, so it comes from
                    // this wallet's grants only, the newest first.
                    let mut mine: Vec<&Grant> = seen.grants.values().collect();
                    mine.sort_by_key(|g| std::cmp::Reverse((g.auth_version, g.ref_block_number)));
                    let kept = mine.iter().flat_map(|g| g.keys.iter()).find(|x| x.pubkey.key_id() == kid).ok_or_else(
                        || {
                            invalid(format!(
                                "{k}: not a key of this computer, and no authorization from {account} lists it; bring \
                             its key code"
                            ))
                        },
                    )?;
                    DraftKey { pubkey: h(&kept.pubkey.to_bytes()), share: *share, pop: h(kept.pop.as_bytes()) }
                }
            } else {
                let code: KeyCode = serde_json::from_str(k).map_err(|e| {
                    invalid(format!(
                        "That isn't a join code. Copy it again from the other computer's Keys › Add a computer. ({e})"
                    ))
                })?;
                if Address::parse(&code.account).map_err(invalid)? != account {
                    return Err(invalid(
                        "That join code is for another account. On the other computer, make its join code for this \
                         account's wallet."
                            .into(),
                    ));
                }
                let pk = keys::bls::PublicKey::from_bytes(&keys::hex::decode(&code.pubkey).map_err(invalid)?)
                    .map_err(|e| invalid(e.to_string()))?;
                let pop = keys::bls::Signature::from_bytes(&keys::hex::decode(&code.pop).map_err(invalid)?)
                    .map_err(|e| invalid(e.to_string()))?;
                if !pk.verify_pop(&keys::digests::pop_digest(&rd, &pk.key_id(), &account), &pop) {
                    return Err(invalid(
                        "That join code doesn't match its key. Copy it again from the other computer's Keys › Add a \
                         computer."
                            .into(),
                    ));
                }
                DraftKey { pubkey: code.pubkey, share: *share, pop: code.pop }
            };
            out.push(dk);
        }
        // Counted from now by the check of the most accounts; the key list
        // shows it after a restart, as rc.26's did.
        if !local.is_empty() {
            let mut core = s.lock();
            for kid in &local {
                core.proofs.insert(*kid, account);
            }
        }
        if keep_current {
            // A4: the account's latest grant's keys stay, as granted, before
            // the new ones; nothing to copy from the other machine.
            // The newest grant here or at a peer (B33: a node without its
            // history holds none from gossip).
            let latest = seen.newest().map(|g| g.keys.clone()).unwrap_or_default();
            let mut kept: Vec<DraftKey> = latest
                .iter()
                .filter(|k| !out.iter().any(|d| d.pubkey == h(&k.pubkey.to_bytes())))
                .map(|k| DraftKey { pubkey: h(&k.pubkey.to_bytes()), share: k.share, pop: h(k.pop.as_bytes()) })
                .collect();
            kept.append(&mut out);
            out = kept;
            if out.len() > protocol::schema::GRANT_KEYS_MAX {
                return Err(invalid(format!(
                    "An authorization can list up to {} keys, and this account's keys with the new ones are more.",
                    protocol::schema::GRANT_KEYS_MAX
                )));
            }
        }
        let mut draft = GrantDraft {
            account: account.to_string(),
            auth_version,
            ref_block_number: ref_number,
            ref_block_hash: h32(&ref_hash),
            keys: out,
            typed_data: String::new(),
            digest: String::new(),
            submitted: None,
        };
        let msg = draft.grant([0; 65]).map_err(invalid)?.message();
        draft.typed_data = msg.typed_data_json(&rd);
        draft.digest = h32(&msg.digest(&rd));
        let json = serde_json::to_vec_pretty(&draft).map_err(|e| invalid(e.to_string()))?;
        let path = s.data_dir.grant_draft(&account, auth_version);
        // Again right before the write: a file may have come meanwhile.
        if let Err(k) = draft_may_replace(&path) {
            return Err(kept_refusal(&account, auth_version, &path, &k, false));
        }
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        crate::store::write_durably(&s.data_dir.grants(), &name, &json)
            .map_err(|e| ControlError::Refused(e.to_string()))?;
        Ok(draft)
    }

    fn submit(&self, s: &Shared, account: &str, auth: u64, signature: &str) -> Result<ControlReply, ControlError> {
        let invalid = |m: String| ControlError::Invalid(m);
        let account = Address::parse(account).map_err(invalid)?;
        let sig = keys::hex::decode_fixed::<65>(signature.trim()).map_err(invalid)?;
        // The same grant sent again while the first is still at work (a
        // client that got node-ui's 504 and sent it again) waits for the
        // first, then takes the answer below: it is never checked, kept and
        // published a second time beside it.
        let Some(_running) = s.submitting.begin((account, auth, sig), SUBMIT_WAIT) else {
            return Err(ControlError::Refused(
                "This authorization is still being sent from an earlier request. Look again in a minute.".into(),
            ));
        };
        // The same grant sent again: the first answer never reached the
        // caller (a connection dropped, a client that stopped waiting), or
        // the holder pressed twice. It was kept then, so the answer is the
        // one it had, with nothing checked or sent again: the chain and the
        // peers asked below can be slow or out of reach now, and the driver
        // sends a grant no peer has yet by itself.
        if let Some(reply) = submitted_already(s, &account, auth, &sig) {
            tracing::info!("grant {account} #{auth} submitted again; this validator kept it already");
            return Ok(reply);
        }
        let path = s.data_dir.grant_draft(&account, auth);
        let text = std::fs::read_to_string(&path)
            .map_err(|_| invalid(format!("No authorization was drafted here for {account} with number {auth}.")))?;
        // Either writer's file (`DraftFields`); its other fields are kept as
        // they are when `submitted` is added below.
        let mut file: serde_json::Value = serde_json::from_str(&text).map_err(|e| invalid(e.to_string()))?;
        let draft: DraftFields = serde_json::from_value(file.clone()).map_err(|e| invalid(e.to_string()))?;
        let g = draft.grant(sig).map_err(invalid)?;
        let canonical = s.chain.block_is_canonical(g.ref_block_number, &g.ref_block_hash).map_err(|e| {
            ControlError::Refused(format!(
                "The Ethereum block this authorization names {}. Try again in a few minutes. ({e})",
                node_api::ports::BLOCK_NOT_CHECKABLE
            ))
        })?;
        let v = validate_grant(&g, &s.network.registry_domain, canonical)
            .map_err(|e| ControlError::Refused(format!("This authorization doesn't check out: {e}")))?;
        let hash = v.grant_hash();
        // B33: another device signed this version or a later one since the
        // draft was made. Sent now, the two at one version would void it
        // (P53 §5.2), or a later one would supersede this at once.
        let seen = account_grants(s, &account, grant_ask_timeout(s));
        if let Some(other) =
            seen.grants.iter().filter(|(h, o)| **h != hash && o.auth_version >= auth).map(|(_, o)| o.auth_version).max()
        {
            let again = match next_auth_version(Some(seen.latest().unwrap_or(other))) {
                Some(n) => format!("Draft again; the new draft takes version {n}"),
                None => no_later_version(&account),
            };
            return Err(ControlError::Refused(format!(
                "this account's authorization {other} was signed elsewhere after this draft was made, so \
                 authorization {auth} was not sent: sending it could cancel that one. {again}"
            )));
        }
        let ce = g.encode().map_err(|e| invalid(e.to_string()))?;
        let today = day_of(s.clock.now());
        let (effective_from_day, stale, kept_before) = {
            let mut core = s.lock();
            let inserted = core.grants.insert(v);
            // Held now, so marked to be written at once: a write of the
            // record below that fails returns here, and the pass's end then
            // writes the grant, which a send again finds held.
            if inserted {
                core.dirty.grants = true;
                core.changed = true;
            }
            // Submitted here, recorded and saved before the grant is: a
            // pass before the publish below, a crash, or a grants book that
            // fails to save would otherwise leave a held grant this node
            // takes for a change it didn't make (GRANT_CHANGED). The time
            // and the counts are those of this first acceptance.
            let id = h32(&hash);
            // Kept by an earlier submission: the answer says so (the record
            // below is this submission's own otherwise).
            let kept_before = core.settings.own_grants.contains_key(&id);
            if !kept_before {
                let now = core.now.max(s.clock.now());
                let (k, a, _) = next_roster(&core, day_of(now));
                core.settings.own_grants.insert(
                    id,
                    crate::books::OwnGrant { held_unix: now, sent_to: 0, keys_then: Some(k), accounts_then: a },
                );
                // rc.26: its wallet is one of this computer's authorizing
                // wallets (crate::account::unknown_account).
                crate::account::record_authorizing(&mut core, &account, now);
                // Marked first: a write that fails is made again at the
                // pass's end, so the record is never lost while the grant
                // is kept.
                core.dirty.settings = true;
                save_settings(s, &mut core)?;
                core.dirty.settings = false;
            }
            if inserted {
                s.store
                    .put_book(BookKind::Grants, &core.grants.encode())
                    .map_err(|e| ControlError::Refused(e.to_string()))?;
                core.dirty.grants = false;
            }
            // The day the page shows from here on, kept: the same the API's
            // grant views and keys give (crate::standing).
            crate::standing::refresh(&mut core, today);
            let day = crate::standing::grant_day(&core, &hash).unwrap_or(today + 1);
            (day, abandoned_files(s, &core), kept_before)
        };
        // Drafts no wallet will sign any more (the page drafted for a wallet
        // the holder then did not use): gone, so `grant show` lists none.
        for p in stale {
            if p != path {
                let _ = std::fs::remove_file(&p);
                // `validator grant draft` keeps the typed data beside it.
                if let Some(stem) = p.file_stem() {
                    let _ =
                        std::fs::remove_file(p.with_file_name(format!("{}.typed-data.json", stem.to_string_lossy())));
                }
            }
        }
        // Sent to the peers connected now. With none (or a failed publish)
        // it is kept as not sent, and the driver sends it again as soon as a
        // peer connects: round 2, a grant signed while this machine had no
        // peer never reached the network.
        let peers = s.net.status().peers;
        let sent = s.net.publish(TopicKind::Grants, ce).is_ok();
        let (received_unix, sent_to, already_submitted) = {
            let mut core = s.lock();
            let peers = peers.max(core.peers.len() as u32);
            let now = core.now.max(s.clock.now());
            let id = h32(&hash);
            // The moment it was accepted, kept as it was then: the time, and
            // tomorrow's keys and accounts with this grant among them (a
            // second submission of the same grant changes neither).
            let kept = core.settings.own_grants.get(&id).copied();
            let held_unix = kept.map_or(now, |o| o.held_unix);
            let (keys_then, accounts_then) = match kept {
                Some(o) => (o.keys_then, o.accounts_then),
                None => {
                    let (k, a, _) = next_roster(&core, day_of(now));
                    (Some(k), a)
                }
            };
            // A grant sent before stays sent: a second submission whose
            // publish found no peer never marks it unsent.
            let sent_now = if sent { peers } else { 0 };
            let sent_to = sent_now.max(kept.map_or(0, |o| o.sent_to));
            match (sent_now, sent_to) {
                (0, 0) => tracing::info!("grant {id} kept; no peer is connected yet, so it is sent as soon as one is"),
                (0, _) => tracing::info!("grant {id} kept; {sent_to} peers had it already"),
                (n, _) => tracing::info!("grant {id} published to {n} peers"),
            }
            core.settings
                .own_grants
                .insert(id, crate::books::OwnGrant { held_unix, sent_to, keys_then, accounts_then });
            save_settings(s, &mut core)?;
            core.changed = true;
            (held_unix, sent_to, kept_before)
        };
        if let Some(o) = file.as_object_mut() {
            o.insert("submitted".into(), serde_json::Value::String(h32(&hash)));
        }
        if let Ok(json) = serde_json::to_vec_pretty(&file) {
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let _ = crate::store::write_durably(&s.data_dir.grants(), &name, &json);
        }
        Ok(ControlReply::Grant {
            grant_hash: h32(&hash),
            effective_from_day,
            received_unix: Some(received_unix),
            already_submitted,
            sent_to: Some(sent_to),
        })
    }
}

/// Writes the settings at once, the alerts first when they changed, as the
/// pass writes them: a grant watch saved before the GRANT_CHANGED it raised
/// would lose the alert in a crash between the two.
fn save_settings(s: &Shared, core: &mut Core) -> Result<(), ControlError> {
    if core.dirty.alerts {
        let json = serde_json::to_vec(&core.alerts).map_err(|e| ControlError::Refused(e.to_string()))?;
        s.store.put_book(BookKind::Alerts, &json).map_err(|e| ControlError::Refused(e.to_string()))?;
        core.dirty.alerts = false;
    }
    let json = serde_json::to_vec(&core.settings).map_err(|e| ControlError::Refused(e.to_string()))?;
    s.store.put_book(BookKind::Settings, &json).map_err(|e| ControlError::Refused(e.to_string()))
}

/// How long a `SubmitGrant` waits for the same grant's earlier one to end
/// ([`Submitting::begin`]): node-ui's limit for a handler.
const SUBMIT_WAIT: std::time::Duration = std::time::Duration::from_secs(180);

/// One grant's submission: its account, `authVersion` and signature.
type Submission = (Address, u64, [u8; 65]);

/// The `SubmitGrant`s running now. A second one of the same grant waits
/// for the first to end, so it finds the grant kept and answers as kept: a
/// client that got node-ui's 504 and sent the grant again at once would
/// otherwise check, keep and publish it a second time beside the first, and
/// could answer that no peer had it.
#[derive(Debug, Default)]
pub(crate) struct Submitting {
    running: std::sync::Mutex<BTreeSet<Submission>>,
    ended: std::sync::Condvar,
}

impl Submitting {
    /// Marks `grant` as being submitted, once no other submission of it
    /// runs; `None` when one still runs after `limit`.
    fn begin(&self, grant: Submission, limit: std::time::Duration) -> Option<SubmissionRunning<'_>> {
        let running = self.running.lock().unwrap_or_else(|p| p.into_inner());
        let (mut running, _) =
            self.ended.wait_timeout_while(running, limit, |r| r.contains(&grant)).unwrap_or_else(|p| p.into_inner());
        if !running.insert(grant) {
            return None;
        }
        Some(SubmissionRunning { of: self, grant })
    }
}

/// A submission [`Submitting::begin`] let run: it ends when dropped, on
/// every way out of `submit`, and wakes a second one waiting.
struct SubmissionRunning<'a> {
    of: &'a Submitting,
    grant: Submission,
}

impl Drop for SubmissionRunning<'_> {
    fn drop(&mut self) {
        self.of.running.lock().unwrap_or_else(|p| p.into_inner()).remove(&self.grant);
        self.of.ended.notify_all();
    }
}

/// The reply to a `SubmitGrant` of a grant this validator took from an
/// earlier `SubmitGrant`: the same account, version and signature, held
/// and recorded as its own. `None` for any other grant, which goes through
/// every check.
fn submitted_already(s: &Shared, account: &Address, auth: u64, sig: &[u8; 65]) -> Option<ControlReply> {
    let today = day_of(s.clock.now());
    let mut core = s.lock();
    let hash = core
        .grants
        .of_account(account, auth)
        .into_iter()
        .find(|g| g.grant.auth_version == auth && g.grant.wallet_signature == *sig)
        .map(|g| g.grant.grant_hash(&s.network.registry_domain))?;
    let own = core.settings.own_grants.get(&h32(&hash)).copied()?;
    // The day as the first answer gave it (crate::standing).
    crate::standing::refresh(&mut core, today);
    let day = crate::standing::grant_day(&core, &hash).unwrap_or(today + 1);
    Some(ControlReply::Grant {
        grant_hash: h32(&hash),
        effective_from_day: day,
        received_unix: Some(own.held_unix),
        already_submitted: true,
        sent_to: Some(own.sent_to),
    })
}

/// The `Configure` fields this build writes (A3).
pub const CONFIGURABLE: [&str; 22] = [
    "mode",
    "name",
    "tor_enabled",
    "tor_ethereum",
    "bridges",
    "own_node",
    "own_node_beacon",
    "servers",
    "history_mode",
    "publish_continent",
    "publish_country",
    "country",
    "outside_lookup",
    "ui_lan",
    "update_check",
    "update_auto",
    "always_bridge",
    "hide_block_turns",
    "bridge_service",
    "local_time",
    "tor_proxy",
    "keep_awake",
];

/// The settings a `Configure` command changes (A3).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ConfigPatch {
    /// `home` or `rack`.
    pub mode: Option<String>,
    /// `node.name`.
    pub name: Option<String>,
    /// `tor.enabled`.
    pub tor_enabled: Option<bool>,
    /// `tor.ethereum`.
    pub tor_ethereum: Option<bool>,
    /// `tor.bridges`.
    pub bridges: Option<Vec<String>>,
    /// `ethereum.own_node.execution`; empty removes the own node.
    pub own_node: Option<String>,
    /// `ethereum.own_node.beacon`.
    pub own_node_beacon: Option<String>,
    /// `ethereum.execution`.
    pub servers: Option<Vec<String>>,
    /// `ethereum.history.mode`: `agreed` (`network`) or `full`.
    pub history_mode: Option<String>,
    /// `location.publish_continent` ("Show my continent").
    pub publish_continent: Option<bool>,
    /// `location.publish_country` ("Show my country").
    pub publish_country: Option<bool>,
    /// `location.country`: a code [`crate::labels::continent_of`] knows;
    /// empty removes it.
    pub country: Option<String>,
    /// `location.outside_lookup`.
    pub outside_lookup: Option<bool>,
    /// `ui.lan`.
    pub ui_lan: Option<bool>,
    /// `update.check`: in effect at once, no restart.
    pub update_check: Option<bool>,
    /// `update.auto` ("Install updates automatically"): in effect at once,
    /// no restart.
    pub update_auto: Option<bool>,
    /// `tor.always_bridge` ("Always use a bridge").
    pub always_bridge: Option<bool>,
    /// `tor.hide_block_turns` ("Hide which blocks are mine"): the network
    /// hosts read it at their launch, so it takes effect at the next start.
    pub hide_block_turns: Option<bool>,
    /// `tor.bridge_service` (ask the Tor Project's bridge service).
    pub bridge_service: Option<bool>,
    /// `tor.proxy` ([`node_api::proxy::check`]); empty removes it. The
    /// caller puts it in place at once ([`node_api::Network::set_tor_proxy`]).
    pub tor_proxy: Option<String>,
    /// `ui.local_time` ("Show this computer's time", B134): in effect at
    /// once, no restart.
    pub local_time: Option<bool>,
    /// `node.keep_awake` ("Keep this computer awake while plugged in",
    /// macOS and Windows): the running validator reads the file again
    /// within seconds, so no restart.
    pub keep_awake: Option<bool>,
    /// Removes the `tor.bridges` lines Tor can't use here, which the run
    /// already leaves out, and a `tor.pluggable_transport` that isn't there
    /// (B139): no restart needed.
    pub remove_bad_bridges: Option<bool>,
}

/// Why Settings refuses a bridge line (B139), for the page to show under
/// the box: `line` is its place among `of` lines.
fn bridge_refusal(line: usize, of: usize, skip: &node_api::config::BridgeSkip) -> String {
    let this = if of == 1 { "This line".to_string() } else { format!("Line {line}") };
    let t = skip.transport.as_deref().unwrap_or("a transport");
    match skip.code.as_str() {
        "WEB_ADDRESS" => format!(
            "{} the address of the page that gives bridge lines, not a line itself. Open it in a browser and copy \
             the lines it shows.",
            if of == 1 { "That's".to_string() } else { format!("Line {line} is") }
        ),
        "TRANSPORT" => format!(
            "{this} needs {t}, which this validator doesn't have. It takes plain, obfs4, WebTunnel and Snowflake \
             bridges."
        ),
        "NO_PROGRAM" => format!(
            "{this} needs {t}, and Tor's bridge program isn't beside the validator. Plain bridge lines work without \
             it."
        ),
        _ => format!(
            "{this} isn't a bridge line Tor can read. A bridge line has an address with its port, such as \
             192.0.2.10:443, and a fingerprint of 40 letters and digits."
        ),
    }
}

/// `mode` into `c` as the page's switch sets it (rc.26). Another mode takes
/// its own Tor defaults, unless `patch` sets them (the re-judge): a data
/// center's Tor turned off would otherwise stay off at home, and a home's
/// Tor for Ethereum turned on would make a data center with Tor off refuse
/// to validate (tor.ethereum needs tor.enabled).
fn set_mode(c: &mut node_api::Config, mode: node_api::Mode, patch: &ConfigPatch) {
    if mode != c.mode {
        if patch.tor_enabled.is_none() {
            c.tor.enabled = None;
        }
        if patch.tor_ethereum.is_none() {
            c.tor.ethereum = None;
        }
        c.tor.fetches = None;
    }
    c.mode = mode;
}

/// Whether the page's switch to the other mode would save (rc.26; the
/// third judge): `c` in that mode, as [`set_mode`] sets it, validates. A
/// home's bridge lines or Bootstrap service, or a data center's listen
/// address, sentries, direct peers or relay service, belong to one mode;
/// the page then neither offers the switch nor says the mode was chosen by
/// itself, since its way back would be refused.
fn switch_validates(c: &node_api::Config) -> bool {
    let mut c = c.clone();
    let to = if c.mode == node_api::Mode::Home { node_api::Mode::Rack } else { node_api::Mode::Home };
    set_mode(&mut c, to, &ConfigPatch::default());
    c.validate().is_ok()
}

/// `v` without the note of a mode chosen by itself and the offer of
/// data-center mode where the config.toml at `path` would refuse the
/// switch they lead to ([`switch_validates`]), or can't be read (rc.26).
fn only_switches_it_takes(v: &mut SetupView, path: &std::path::Path) {
    if !node_api::Config::load(path).is_ok_and(|c| switch_validates(&c)) {
        v.mode_auto = None;
        v.datacenter_offer = None;
    }
}

/// The bridge check of a node `validator run` gave none
/// ([`Node::set_bridge_check`](crate::Node::set_bridge_check)): web
/// addresses only, without Tor's parser.
pub fn plain_bridge_check() -> node_api::config::BridgeCheck {
    std::sync::Arc::new(node_api::config::BridgeSort::without_tor)
}

/// [`configure_with`] with [`plain_bridge_check`].
///
/// # Errors
///
/// As [`configure_with`].
pub fn configure(path: &std::path::Path, patch: &ConfigPatch) -> Result<ControlReply, ControlError> {
    configure_with(path, patch, &plain_bridge_check())
}

/// Writes `patch` into the `config.toml` at `path` (A3): read, change,
/// `Config::validate`, then replace the file atomically. Nothing is
/// written when the result does not validate. The node reads the file at
/// start, so the changes take effect at the next start. Bridge lines go
/// through `bridges` (B139: node-net's check with Arti's parser).
///
/// # Errors
///
/// [`ControlError::Invalid`] naming the field, or the validation's message;
/// [`ControlError::Refused`] for I/O.
pub fn configure_with(
    path: &std::path::Path,
    patch: &ConfigPatch,
    bridges: &node_api::config::BridgeCheck,
) -> Result<ControlReply, ControlError> {
    use node_api::config::{HistoryChoice, OwnNodeSection};
    let invalid = |field: &str, m: &str| ControlError::Invalid(format!("{field}: {m}"));
    let mut c = node_api::Config::load(path).map_err(ControlError::Refused)?;
    if let Some(m) = &patch.mode {
        let mode = match m.as_str() {
            "home" => node_api::Mode::Home,
            "datacenter" | "rack" => node_api::Mode::Rack,
            _ => return Err(invalid("mode", "home or datacenter")),
        };
        set_mode(&mut c, mode, patch);
    }
    if let Some(n) = &patch.name {
        let n = n.trim();
        if n.chars().count() > 64 || n.chars().any(char::is_control) {
            return Err(invalid("name", "at most 64 characters, one line"));
        }
        c.node.name = (!n.is_empty()).then(|| n.to_string());
    }
    if let Some(v) = patch.tor_enabled {
        c.tor.enabled = Some(v);
    }
    if let Some(v) = patch.tor_ethereum {
        c.tor.ethereum = Some(v);
    }
    if let Some(b) = &patch.bridges {
        // Each line through Arti's parser, as the start checks them (B139:
        // rc.7 saved the bridge page's address, and Tor then refused every
        // start). Saved as Tor gets them.
        let given: Vec<String> = b.iter().map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
        let sorted = bridges(&node_api::config::TorSection { bridges: given.clone(), ..c.tor.clone() });
        if let Some(s) = sorted.skipped.first() {
            let at = given.iter().position(|g| *g == s.line).map_or(1, |i| i + 1);
            return Err(ControlError::Invalid(bridge_refusal(at, given.len(), s)));
        }
        c.tor.bridges = sorted.lines;
    }
    if patch.remove_bad_bridges == Some(true) {
        // What the run already does: the lines Tor uses stay, as it gets
        // them; a program that isn't there gives way to lyrebird.
        let sorted = bridges(&c.tor);
        c.tor.bridges = sorted.lines;
        if sorted.missing_program {
            c.tor.pluggable_transport = None;
        }
    }
    if patch.own_node.is_some() || patch.own_node_beacon.is_some() {
        let old = c.ethereum.own_node.take();
        let execution = match &patch.own_node {
            Some(u) => u.trim().to_string(),
            None => old.as_ref().map(|o| o.execution.clone()).unwrap_or_default(),
        };
        let beacon = match &patch.own_node_beacon {
            Some(u) => u.trim().to_string(),
            None => old.as_ref().map(|o| o.beacon.clone()).unwrap_or_default(),
        };
        // An empty execution URL removes the own node; the OWN_NODE class
        // needs both clients (P53 §11.1), so one without the other is said
        // plainly instead of failing as a URL.
        c.ethereum.own_node = match (execution.is_empty(), beacon.is_empty()) {
            (true, _) => None,
            (false, true) => {
                return Err(invalid(
                    "Your own Ethereum node",
                    "add its consensus client's beacon API URL too, such as http://127.0.0.1:5052",
                ))
            }
            (false, false) => Some(OwnNodeSection { execution, beacon }),
        };
    }
    if let Some(s) = &patch.servers {
        c.ethereum.execution = s.iter().map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
    }
    if let Some(h) = &patch.history_mode {
        c.ethereum.history.mode = match h.as_str() {
            "agreed" | "network" => HistoryChoice::Network,
            "full" => HistoryChoice::Full,
            _ => return Err(invalid("history_mode", "agreed or full")),
        };
    }
    if let Some(v) = patch.publish_continent {
        c.location.publish_continent = v;
    }
    if let Some(v) = patch.publish_country {
        c.location.publish_country = Some(v);
    }
    if let Some(code) = &patch.country {
        // The continent is read from it: a code without one would publish
        // no continent, so it is refused here, not kept.
        let code = code.trim().to_ascii_uppercase();
        if !code.is_empty() && crate::labels::continent_of(&code).is_none() {
            return Err(invalid("country", "a two-letter country code, such as GR"));
        }
        c.location.country = (!code.is_empty()).then_some(code);
    }
    if let Some(v) = patch.outside_lookup {
        c.location.outside_lookup = Some(v);
    }
    if let Some(v) = patch.ui_lan {
        c.ui.lan = v;
    }
    if let Some(v) = patch.always_bridge {
        c.tor.always_bridge = v;
    }
    if let Some(v) = patch.hide_block_turns {
        c.tor.hide_block_turns = v;
    }
    if let Some(v) = patch.bridge_service {
        c.tor.bridge_service = v;
    }
    if let Some(p) = &patch.tor_proxy {
        c.tor.proxy =
            if p.trim().is_empty() { None } else { Some(node_api::proxy::check(p).map_err(ControlError::Invalid)?) };
    }
    if let Some(v) = patch.local_time {
        c.ui.local_time = v;
    }
    if let Some(v) = patch.keep_awake {
        // Written only when it differs from the default (on for the main
        // network on macOS and Windows), as `[update] auto` is.
        c.node.keep_awake = node_api::config::stored_keep_awake(v, c.network, std::env::consts::OS);
    }
    if let Some(v) = patch.update_check {
        // Written only when it differs from the default, so the file keeps
        // no [update] section it does not need.
        let default = c.network == node_api::config::NetworkChoice::Mainnet;
        c.update.check = (v != default).then_some(v);
    }
    if let Some(v) = patch.update_auto {
        // On by default on every network: written only when off.
        c.update.auto = (!v).then_some(false);
    }
    let v = c.validate().map_err(|e| ControlError::Invalid(e.replace('\n', "; ")))?;
    // The file's own comment block stays on top, the anti-scam line among
    // them (round 3: a change from Settings dropped it); a file without one
    // gets `validator init`'s.
    let old = std::fs::read_to_string(path).unwrap_or_default();
    let head: String = old.lines().take_while(|l| l.starts_with('#')).map(|l| format!("{l}\n")).collect();
    let head = if head.is_empty() { node_api::config::CONFIG_HEADER.to_string() } else { head };
    let text = format!("{head}\n{}", c.to_toml());
    let dir = path.parent().map(std::path::Path::to_path_buf).unwrap_or_default();
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "config.toml".into());
    crate::store::write_durably(&dir, &name, text.as_bytes()).map_err(|e| ControlError::Refused(e.to_string()))?;
    if patch.mode.is_some() {
        // rc.26: a mode the holder chose is no longer one chosen by itself,
        // whichever it is; the page's note and its switch go with the
        // record. The mode is saved either way, so a record that can't be
        // removed is only logged.
        let record = node_api::DataDir::new(&dir).mode_auto();
        match std::fs::remove_file(&record) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                tracing::warn!("configure: {} can't be removed: {e}", record.display())
            }
            _ => {}
        }
    }
    let mut warnings = v.warnings;
    let restart = needs_restart(patch);
    if restart {
        warnings.push(RESTART_WORDS.into());
    }
    Ok(ControlReply::Configured { warnings, restart })
}

/// Whether a saved `patch` waits for the next start of a validator that
/// only reads config.toml. Only the release check's two switches, the time
/// shown and the keep-awake switch are in effect at once: the page and
/// `validator status` read the file's `local_time`, and `validator run`
/// reads `keep_awake` again within seconds. The removal of bridge lines
/// the run already left out needs no restart (B139). Tor's proxy is put in
/// place by the caller, at once. A running node also takes `[location]`'s
/// country and its two switches at once ([`without_location_at_once`]).
pub fn needs_restart(patch: &ConfigPatch) -> bool {
    ConfigPatch {
        update_check: None,
        update_auto: None,
        local_time: None,
        keep_awake: None,
        remove_bad_bridges: None,
        tor_proxy: None,
        ..patch.clone()
    } != ConfigPatch::default()
}

/// [`ConfigPatch`] without the `[location]` fields a running node applies at
/// once (owner, 14 Nov: Settings' country, Show my location and Show my
/// country, never "from the next start"): the country and its two
/// switches. `outside_lookup` still waits: the country is looked up at
/// the start.
pub fn without_location_at_once(patch: &ConfigPatch) -> ConfigPatch {
    ConfigPatch { country: None, publish_country: None, publish_continent: None, ..patch.clone() }
}

/// The `[location]` fields of a `Configure` the running node takes at once
/// (owner, 14 Nov): the labels again from config.toml's `[location]`
/// as just written ([`crate::labels::Labels::relabel`]), so the status,
/// Settings and the next daily report carry them now, and no restart for
/// them in `reply`.
fn apply_location(s: &Shared, patch: &ConfigPatch, reply: &mut ControlReply) {
    let location = match node_api::Config::load(&s.data_dir.config()) {
        Ok(c) => c.location,
        Err(e) => {
            tracing::warn!("location: config.toml can't be read again, so the change waits for a restart: {e}");
            return;
        }
    };
    {
        let mut core = s.lock();
        core.labels = core.labels.relabel(&location, &s.config.infrastructure);
        // A country now: the note that it has none goes.
        if core.labels.known.is_some() {
            core.alert_ok("LOCATION", None, None);
        }
        core.location = Some(location);
        core.changed = true;
    }
    if let ControlReply::Configured { warnings, restart } = reply {
        if *restart && !needs_restart(&without_location_at_once(patch)) {
            *restart = false;
            warnings.retain(|w| w != RESTART_WORDS);
        }
    }
    refresh_now(s);
}

/// Held across a `Configure`'s write of config.toml and what it applies
/// at once ([`apply_location`], Tor's proxy), so overlapping changes apply
/// in the order they were written (code review, rc.18).
static CONFIGURE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Held across a `GenerateKey`, a `KeyCode` or a draft's possession
/// proofs, from the check of the most accounts for one computer
/// ([`crate::account::past_the_most`]) to the proof among the ones it
/// counts (`Core::proofs`): two requests at once for two
/// new accounts can't both pass the check.
static GENERATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// A saved setting the running validator takes only at its next start.
pub const RESTART_WORDS: &str = "Saved to config.toml. Restart the validator for it to take effect: quit and reopen \
                                 the app, or restart its service. Until then it runs as before.";

/// The hardware tier a machine fits (P53 §15.1, VA13, D146): guidance
/// only, never a minimum. Two layers, five tiers:
///
/// - **Data center** (D146), which runs in rack mode: `CLOUD_VM` for a
///   virtual machine at a cloud provider ([`cloud_vm`]), whatever mode it
///   was set up in; `RACK` for any other machine set up in rack mode (bare
///   metal, rented or colocated).
/// - **Home**, by cores and memory against the card's specs: `GREAT` (8
///   cores, 32 GB: the card's home server, which also runs its own Ethereum
///   node), `GOOD` (4 cores, 16 GB), `ACCEPTABLE` (anything less: a PC
///   already owned, a Raspberry Pi 5). Memory a little under the round size
///   (the OS and firmware keep some) still counts as that size.
///
/// `None` when the home tier cannot be told (memory unknown).
fn tier_of(mode: node_api::Mode, cloud: bool, cores: Option<u32>, ram_gb: Option<u32>) -> Option<&'static str> {
    if cloud {
        return Some("CLOUD_VM");
    }
    if mode == node_api::Mode::Rack {
        return Some("RACK");
    }
    match (cores, ram_gb) {
        (Some(c), Some(r)) if c >= 8 && r >= 30 => Some("GREAT"),
        (Some(c), Some(r)) if c >= 4 && r >= 15 => Some("GOOD"),
        (Some(_), Some(_)) => Some("ACCEPTABLE"),
        _ => None,
    }
}

/// Whether the firmware strings of a machine (Linux's
/// `/sys/class/dmi/id`: vendor, product, BIOS vendor and version, chassis
/// asset tag) name a cloud provider's virtual machine. Generic hypervisors (a VM on
/// one's own desktop) are not cloud machines and do not count.
pub fn cloud_vm(dmi: &str) -> bool {
    cloud_provider(dmi).is_some()
}

/// The cloud provider [`cloud_vm`] finds in the firmware strings, in plain
/// words ("Amazon EC2"): the first of its marks the strings hold. Public
/// for `validator init --mode auto` (rc.26, [`public_cloud`]), which
/// chooses data-center mode on a cloud provider's virtual machine and
/// records this name for the page.
pub fn cloud_provider(dmi: &str) -> Option<&'static str> {
    const MARKS: [(&str, &str); 14] = [
        ("amazon ec2", "Amazon EC2"),
        ("google compute engine", "Google Compute Engine"),
        ("digitalocean", "DigitalOcean"),
        ("hetzner", "Hetzner"),
        ("alibaba cloud", "Alibaba Cloud"),
        ("tencent cloud", "Tencent Cloud"),
        ("oraclecloud", "Oracle Cloud"),
        ("scaleway", "Scaleway"),
        ("vultr", "Vultr"),
        ("linode", "Linode"),
        ("akamai", "Akamai"),
        ("openstack", "OpenStack"),
        ("upcloud", "UpCloud"),
        // Azure's fixed chassis asset tag.
        ("7783-7084-3265-9085-8269-3286-77", "Microsoft Azure"),
    ];
    // rc.26: older Xen-based EC2 types (t2, m4, c4, r4) say "Xen" and "HVM
    // domU", with Amazon only at the end of the BIOS version ("4.11.amazon"
    // on t2, "4.2.amazon" on older types, as published logs show; not run
    // on one here). Matched only where a line ends with it: a free-form
    // asset tag could hold "x.amazon.com".
    const LINE_ENDS: [(&str, &str); 1] = [(".amazon", "Amazon EC2")];
    let d = dmi.to_ascii_lowercase();
    MARKS
        .iter()
        .find(|(m, _)| d.contains(m))
        .or_else(|| LINE_ENDS.iter().find(|(m, _)| d.lines().any(|l| l.trim().ends_with(m))))
        .map(|(_, name)| *name)
}

/// The provider [`cloud_provider`] names that also runs private clouds,
/// in companies and home labs: its machines are only offered data-center
/// mode, never switched to it by themselves (rc.26).
pub const PRIVATE_CLOUDS_TOO: &str = "OpenStack";

/// [`cloud_provider`] where `validator init --mode auto` chooses
/// data-center mode by itself (rc.26): every provider but
/// [`PRIVATE_CLOUDS_TOO`].
pub fn public_cloud(dmi: &str) -> Option<&'static str> {
    cloud_provider(dmi).filter(|p| *p != PRIVATE_CLOUDS_TOO)
}

/// The firmware strings [`cloud_vm`] reads: Linux's `/sys/class/dmi/id`,
/// and on Windows the registry's copy of them
/// (`HKLM\HARDWARE\DESCRIPTION\System\BIOS`, read through the registry's
/// API once per process, never `reg query`'s words: an AWS machine says
/// "Amazon EC2" there); empty elsewhere.
pub fn dmi_strings() -> String {
    static WINDOWS: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if std::env::consts::OS == "windows" {
        return WINDOWS
            .get_or_init(|| {
                windows_bios_strings(|name| node_api::winreg::machine_string(r"HARDWARE\DESCRIPTION\System\BIOS", name))
            })
            .clone();
    }
    ["sys_vendor", "product_name", "bios_vendor", "chassis_asset_tag", "board_vendor", "bios_version"]
        .iter()
        .filter_map(|f| std::fs::read_to_string(format!("/sys/class/dmi/id/{f}")).ok())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The BIOS key's vendor, product and version values, given how to read
/// one.
fn windows_bios_strings(value: impl Fn(&str) -> Option<String>) -> String {
    const NAMES: [&str; 6] = [
        "SystemManufacturer",
        "SystemProductName",
        "BIOSVendor",
        "BaseBoardManufacturer",
        "SystemFamily",
        "BIOSVersion",
    ];
    NAMES.iter().filter_map(|n| value(n)).map(|v| v.trim().to_string()).collect::<Vec<_>>().join("\n")
}

/// What this machine works out by itself (UI-SPEC A3), from local signals
/// only: the OS, its cores and memory, a display or not, a cloud provider's
/// virtual machine or not, and the hardware tier it fits ([`tier_of`]). The
/// mode is the one `validator init` chose.
#[cfg(test)]
fn detect_setup(config: &node_api::Validated) -> SetupView {
    detect_setup_in(config, None, None, None, false, Daily::default())
}

/// What `validator init` recorded when it chose data-center mode by itself
/// (rc.26, [`node_api::DataDir::mode_auto`]): the cloud provider the
/// firmware named, the file's first line without control characters, at
/// most 64 characters. `None` without a record, or with nothing in it.
pub fn mode_auto_of(data: &node_api::DataDir) -> Option<String> {
    use std::io::Read;
    let mut head = Vec::new();
    std::fs::File::open(data.mode_auto()).ok()?.take(256).read_to_end(&mut head).ok()?;
    let text = String::from_utf8_lossy(&head);
    let name: String = text.lines().next()?.trim().chars().filter(|c| !c.is_control()).take(64).collect();
    (!name.is_empty()).then_some(name)
}

/// [`detect_setup`], with the free disk under `data` when given.
/// `firmware`: the cloud provider this machine's firmware names
/// ([`cloud_provider`]). `hosted`: the provider whose data center this
/// machine's public address belongs to, when the IP data said so (owner,
/// rc.5). `data_center`: the labels count this machine as one, so "Show my
/// country" is on unless the holder turned it off (D159).
///
/// rc.26: in rack mode, `mode_auto` says when `validator init` chose it by
/// itself (the record in `data`); at home, `datacenter_offer` names a sign
/// of a data center, for the page to offer the switch: the firmware, or
/// else an address the labels count as a data center's. The address alone
/// never switches anything (a VPN's exit is in a data center too, and its
/// holder wants Tor), so it is only an offer; and neither ever changes a
/// mode the holder has.
///
/// rc.27: `memory`, the daily peaks of the validator's memory and the
/// machine's, and the machine's memory in all ([`crate::memory::daily`]),
/// for the page's Hardware row.
fn detect_setup_in(
    config: &node_api::Validated,
    data: Option<&std::path::Path>,
    firmware: Option<&str>,
    hosted: Option<&str>,
    data_center: bool,
    memory: Daily,
) -> SetupView {
    use node_api::status::{DatacenterOffer, OFFER_BY_ADDRESS, OFFER_BY_CLOUD};
    let os = match std::env::consts::OS {
        "macos" => "macos",
        "windows" => "windows",
        _ => "linux",
    };
    let cores = std::thread::available_parallelism().ok().map(|n| n.get() as u32);
    let ram_gb = memory_gb().or_else(system_memory_gb);
    let headless =
        os == "linux" && std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none();
    let cloud = firmware.is_some() || hosted.is_some();
    let tier = tier_of(config.config.mode, cloud, cores, ram_gb);
    let mode_auto = match config.config.mode {
        node_api::Mode::Rack => data.and_then(|d| mode_auto_of(&node_api::DataDir::new(d))),
        node_api::Mode::Home => None,
    };
    let offer = |by: &str, provider: &str| Some(DatacenterOffer { by: by.into(), provider: provider.into() });
    let datacenter_offer = match (config.config.mode, firmware, hosted) {
        (node_api::Mode::Home, Some(p), _) => offer(OFFER_BY_CLOUD, p),
        (node_api::Mode::Home, None, Some(p)) if data_center => offer(OFFER_BY_ADDRESS, p),
        _ => None,
    };
    let (mode, reason) = match (config.config.mode, firmware, hosted) {
        (node_api::Mode::Home, Some(p), _) => (
            "home",
            format!(
                "Chosen when this validator was set up: a home connection. This machine is a cloud server ({p}), \
                 which usually runs in data-center mode (validator init --mode datacenter)."
            ),
        ),
        (node_api::Mode::Home, None, Some(p)) => (
            "home",
            format!(
                "Chosen when this validator was set up: a home connection. Its internet address belongs to {p}, \
                 a data center, which usually runs in data-center mode (validator init --mode datacenter)."
            ),
        ),
        (node_api::Mode::Home, None, None) => {
            ("home", "Chosen when this validator was set up: a home connection.".to_string())
        }
        (node_api::Mode::Rack, _, _) => (
            "rack",
            match &mode_auto {
                Some(p) => format!("Chosen by itself when this validator was set up: a cloud server ({p})."),
                None => "Chosen when this validator was set up: a server connection.".to_string(),
            },
        ),
    };
    SetupView {
        detected_mode: mode.into(),
        reason,
        os: os.into(),
        device: device_name(),
        headless,
        cores,
        ram_gb,
        disk_free_gb: data.and_then(disk_free_gb),
        tier: tier.map(str::to_string),
        own_node_found: config.config.ethereum.own_node.is_some(),
        configurable: configurable_on(std::env::consts::OS),
        settings: Some(settings_view(config, data_center)),
        settings_saved: None,
        places: Some(node_api::status::PlacesView {
            program: std::env::current_exe().ok().map(|p| p.display().to_string()),
            data_dir: data.map(|d| d.display().to_string()),
        }),
        mode_auto,
        datacenter_offer,
        mem_peak_mb: memory.own_mb,
        mem_used_peak_mb: memory.used_mb,
        mem_total_mb: memory.total_mb,
    }
}

/// [`CONFIGURABLE`] on `os` (`std::env::consts::OS`): the keep-awake switch
/// only where `validator run` can keep the computer awake, macOS and
/// Windows.
fn configurable_on(os: &str) -> Vec<String> {
    let awake = node_api::config::keep_awake_here(os);
    CONFIGURABLE.iter().filter(|k| awake || **k != "keep_awake").map(|s| s.to_string()).collect()
}

/// The settings behind `Configure` as `config.toml` at `path` has them
/// now, when it reads and validates: what the node runs with after its
/// next start.
#[cfg(test)]
fn saved_settings(path: &std::path::Path, data_center: bool) -> Option<node_api::status::SettingsView> {
    saved_settings_with(path, data_center, &plain_bridge_check())
}

/// [`saved_settings`] with the node's bridge check (B139).
fn saved_settings_with(
    path: &std::path::Path,
    data_center: bool,
    bridges: &node_api::config::BridgeCheck,
) -> Option<node_api::status::SettingsView> {
    let c = node_api::Config::load(path).ok()?;
    let v = c.validate().ok()?;
    Some(node_api::status::SettingsView { bad_bridges: bad_bridges(&v, bridges), ..settings_view(&v, data_center) })
}

/// The settings behind `Configure`, as the running node read them (A3).
/// "Show my country" as it applies: as set, else on in a data center
/// (`data_center`, the labels' word for this machine; D159).
fn settings_view(v: &node_api::Validated, data_center: bool) -> node_api::status::SettingsView {
    let c = &v.config;
    node_api::status::SettingsView {
        mode: Some(match c.mode {
            node_api::Mode::Home => "home".into(),
            node_api::Mode::Rack => "rack".into(),
        }),
        tor_enabled: Some(v.tor),
        tor_ethereum: Some(v.tor_ethereum),
        bridges: c.tor.bridges.len() as u32,
        own_node: c.ethereum.own_node.as_ref().map(|o| o.execution.clone()),
        own_node_beacon: c.ethereum.own_node.as_ref().map(|o| o.beacon.clone()),
        servers: c.ethereum.execution.clone(),
        history_mode: Some(match c.ethereum.history.mode {
            node_api::config::HistoryChoice::Network => "agreed".into(),
            node_api::config::HistoryChoice::Full => "full".into(),
            node_api::config::HistoryChoice::Unchecked => "unchecked".into(),
        }),
        publish_country: Some(crate::labels::publishes_country(&c.location, data_center)),
        publish_continent: Some(c.location.publish_continent),
        ui_lan: Some(c.ui.lan),
        python: Some(c.dual_run.python),
        country: c.location.country.as_deref().map(|x| x.trim().to_ascii_uppercase()),
        server_list: server_list(v),
        outside_lookup: Some(c.location.outside_lookup.unwrap_or(!v.tor)),
        always_bridge: Some(c.tor.always_bridge),
        hide_block_turns: Some(c.tor.hide_block_turns),
        bridge_service: Some(c.tor.bridge_service),
        tor_proxy: c.tor.proxy.clone(),
        local_time: Some(c.ui.local_time),
        keep_awake: Some(c.keeps_awake(std::env::consts::OS)),
        bad_bridges: vec![],
    }
}

/// The `tor.bridges` lines Tor can't use here (B139), each by its start,
/// for Settings' Remove: none in the running node's settings, which the
/// start already left out; config.toml's while it still lists them.
fn bad_bridges(v: &node_api::Validated, bridges: &node_api::config::BridgeCheck) -> Vec<node_api::status::BadBridge> {
    if !v.tor {
        return vec![];
    }
    bridges(&v.config.tor)
        .skipped
        .into_iter()
        .map(|s| node_api::status::BadBridge {
            line: node_api::config::bridge_line_start(&s.line),
            why: s.code,
            transport: s.transport,
        })
        .collect()
}

/// The servers behind Settings › Ethereum (owner, rc.3: "Automatic: 4
/// public servers" over an empty list): each role's list as the
/// configuration resolves it, the chosen ones or the release's defaults.
fn server_list(v: &node_api::Validated) -> Vec<node_api::status::ServerEntry> {
    let e = &v.config.ethereum;
    [
        ("execution", &v.execution, !e.execution.is_empty()),
        ("beacon", &v.beacon, !e.beacon.is_empty()),
        ("archive", &v.archive, !e.archive.is_empty()),
        ("logs", &v.logs, !e.history.logs.is_empty()),
    ]
    .into_iter()
    .flat_map(|(role, list, chosen)| {
        list.iter().map(move |s| node_api::status::ServerEntry {
            name: s.name.clone(),
            role: role.into(),
            url: s.url.clone(),
            chosen,
        })
    })
    .collect()
}

/// Total memory in GB from the OS through sysinfo: every OS, Windows
/// included (round 2: Welcome's machine row never showed on Windows). Read
/// once a process.
fn system_memory_gb() -> Option<u32> {
    static RAM: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *RAM.get_or_init(|| {
        use sysinfo::{MemoryRefreshKind, RefreshKind, System};
        let sys =
            System::new_with_specifics(RefreshKind::nothing().with_memory(MemoryRefreshKind::nothing().with_ram()));
        let bytes = sys.total_memory();
        (bytes > 0).then(|| ((bytes + (512 << 20)) >> 30) as u32)
    })
}

/// Free disk in GB on the volume that holds `dir` (the data directory), at
/// most once a minute.
fn disk_free_gb(dir: &std::path::Path) -> Option<u32> {
    static LAST: std::sync::Mutex<Option<(std::time::Instant, Option<u32>)>> = std::sync::Mutex::new(None);
    let mut last = LAST.lock().unwrap_or_else(|p| p.into_inner());
    if let Some((at, v)) = *last {
        if at.elapsed() < std::time::Duration::from_secs(60) {
            return v;
        }
    }
    let dir = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
    let disks = sysinfo::Disks::new_with_refreshed_list();
    let v = disks
        .list()
        .iter()
        .filter(|d| dir.starts_with(d.mount_point()))
        .max_by_key(|d| d.mount_point().as_os_str().len())
        .map(|d| (d.available_space() >> 30) as u32);
    *last = Some((std::time::Instant::now(), v));
    v
}

/// The machine as its owner knows it, when the OS says: a Raspberry Pi by
/// its device tree, a Mac by its model. `None` elsewhere (a PC).
fn device_name() -> Option<String> {
    if let Ok(m) = std::fs::read_to_string("/proc/device-tree/model") {
        if let Some(name) = board_name(&m) {
            return Some(name);
        }
    }
    if std::env::consts::OS == "macos" {
        let out = std::process::Command::new("/usr/sbin/sysctl").args(["-n", "hw.model"]).output().ok()?;
        return mac_name(String::from_utf8_lossy(&out.stdout).trim());
    }
    None
}

/// "Raspberry Pi 5 Model B Rev 1.0" to "Raspberry Pi 5".
fn board_name(model: &str) -> Option<String> {
    let m = model.trim_end_matches('\0').trim();
    let rest = m.strip_prefix("Raspberry Pi ")?;
    let n = rest.split_whitespace().next()?;
    Some(format!("Raspberry Pi {n}"))
}

/// A Mac's `hw.model` ("Macmini9,1") as people call it ("Mac mini").
fn mac_name(model: &str) -> Option<String> {
    let family: String = model.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
    let name = match family.as_str() {
        "Macmini" => "Mac mini",
        "MacBookAir" => "MacBook Air",
        "MacBookPro" => "MacBook Pro",
        "MacBook" => "MacBook",
        "iMac" | "iMacPro" => "iMac",
        "MacPro" => "Mac Pro",
        "Mac" => "Mac",
        _ => return None,
    };
    Some(name.to_string())
}

/// Total memory in GB, where the OS says it without a system call:
/// `/proc/meminfo` on Linux, `sysctl hw.memsize` on macOS.
fn memory_gb() -> Option<u32> {
    if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
        let kb: u64 = text
            .lines()
            .find_map(|l| l.strip_prefix("MemTotal:"))?
            .trim()
            .trim_end_matches("kB")
            .trim()
            .parse()
            .ok()?;
        return Some(((kb + 512 * 1024) / (1024 * 1024)) as u32);
    }
    if std::env::consts::OS == "macos" {
        let out = std::process::Command::new("/usr/sbin/sysctl").args(["-n", "hw.memsize"]).output().ok()?;
        let bytes: u64 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
        return Some(((bytes + (512 << 20)) >> 30) as u32);
    }
    None
}

impl StatusApi for NodeStatus {
    fn setup(&self) -> Option<SetupView> {
        let s = self.shared.as_ref()?;
        let (hosted, data_center, location) = {
            let core = s.lock();
            (core.labels.hosting.clone(), core.labels.data_center, core.location.clone())
        };
        let firmware = cloud_provider(&dmi_strings());
        let memory = crate::memory::daily();
        let mut v =
            detect_setup_in(&s.config, Some(s.data_dir.root()), firmware, hosted.as_deref(), data_center, memory);
        // [location] as it applies now, changed at once from Settings: so
        // nothing reads "after a restart" for it.
        if let (Some(set), Some(loc)) = (v.settings.as_mut(), location.as_ref()) {
            set.country = loc.country.as_deref().map(|x| x.trim().to_ascii_uppercase());
            set.publish_country = Some(crate::labels::publishes_country(loc, data_center));
            set.publish_continent = Some(loc.publish_continent);
        }
        // B139: the bridge lines Tor can't use here, as the node's check says.
        let bridges = s.bridge_check();
        if let Some(set) = v.settings.as_mut() {
            set.bad_bridges = bad_bridges(&s.config, &bridges);
        }
        let saved = saved_settings_with(&s.data_dir.config(), data_center, &bridges);
        // Keep awake: as config.toml has it now, which `validator run` reads
        // again within seconds, so it never reads "after a restart".
        if let (Some(set), Some(now)) = (v.settings.as_mut(), saved.as_ref()) {
            set.keep_awake = now.keep_awake;
        }
        v.settings_saved = saved.filter(|saved| v.settings.as_ref() != Some(saved));
        only_switches_it_takes(&mut v, &s.data_dir.config());
        Some(v)
    }

    fn account(&self, address: &str) -> Option<AccountView> {
        let s = self.shared.as_ref()?;
        let a = Address::parse(address).ok()?;
        // The wallet's grants from peers too, so the page can show an
        // authorization this node holds no copy of (no history yet) before
        // anything is drafted (B32, B33). At most once a minute per wallet,
        // every 10 s while no peer has answered for it (B135: a new
        // computer's first look comes before it reaches any), and a quarter
        // of a minute per peer at most.
        let now = s.clock.now();
        let answered = s.grants_served.lock().unwrap_or_else(|p| p.into_inner()).contains_key(&a);
        let every = if answered { GRANT_ASK_EVERY_SECS } else { GRANT_ASK_UNANSWERED_SECS };
        let due = {
            let mut asks = s.grant_asks.lock().unwrap_or_else(|p| p.into_inner());
            let due = asks.get(&a).is_none_or(|t| now >= t + every);
            if due {
                asks.insert(a, now);
            }
            due
        };
        if due {
            account_grants(s, &a, grant_ask_timeout(s).min(std::time::Duration::from_secs(15)));
        }
        let core = s.lock();
        Some(account_view(s, &core, day_of(s.clock.now()), &a))
    }

    fn status(&self) -> StatusSnapshot {
        self.cache().and_then(|c| c.status).unwrap_or_else(|| empty_snapshot(&self.network))
    }

    fn tor_speed(&self) -> node_api::torspeed::TorSpeedView {
        self.shared.as_ref().map(|s| s.net.tor_speed()).unwrap_or_default()
    }

    fn diagnose_tor(&self) -> Option<node_api::status::TorReport> {
        let s = self.status();
        let now = s.now_unix;
        Some(node_api::status::TorReport {
            made_unix: now,
            automatic: false,
            text: node_api::diagnose::tor_text(&s, &node_api::diagnose::os_words(), now),
        })
    }

    fn releases(&self) -> Option<node_api::status::ReleasesView> {
        let s = self.shared.as_ref()?;
        let updates = s.updates.lock().unwrap_or_else(|p| p.into_inner()).clone();
        updates?.releases()
    }

    fn cycles(&self, from: u32, to: u32) -> Vec<CycleRecord> {
        let Some(s) = &self.shared else { return vec![] };
        let (lo, hi) = (from.min(to), from.max(to));
        let hi = hi.min(lo.saturating_add(63));
        (lo..=hi).filter_map(|d| self.record(s, d)).collect()
    }

    fn cycle(&self, day: u32) -> Option<CycleDetail> {
        let s = self.shared.as_ref()?;
        let core = s.lock();
        let Some(c) = core.cycles.get(&day) else {
            drop(core);
            let record = s.store.cycle(day).ok().flatten()?;
            return Some(CycleDetail { record, votes_by_root: vec![], reports: vec![], accounts: vec![] });
        };
        let mut by_root: BTreeMap<B32, (u32, u64)> = BTreeMap::new();
        for v in c.votes.votes() {
            let e = by_root.entry(v.vote().cycle_root).or_default();
            e.0 += 1;
            e.1 += c
                .build
                .as_ref()
                .and_then(|b| b.roster.index_of(&v.vote().key_id).map(|i| b.roster.entries[i].weight))
                .unwrap_or(0);
        }
        let nid = s.network.network_id;
        let reports = c
            .reports
            .values()
            .map(|(r, _)| {
                let status = match r.body.status {
                    CycleStatus::Signed => "SIGNED".to_string(),
                    CycleStatus::NotSigned(x) => node_api::types::reason_code(x).to_string(),
                };
                (h32(&r.key_id), status, r.body.header.as_ref().map(|hd| h32(&hd.root(&nid))))
            })
            .collect();
        let mut detail = CycleDetail {
            record: c.record.clone(),
            votes_by_root: by_root.into_iter().map(|(r, (n, w))| (h32(&r), n, w)).collect(),
            reports,
            accounts: vec![],
        };
        // The ring's accounts: copied in this hold of the lock, with the
        // record, then built without it (crate::ring reads the store).
        let snap = crate::ring::snapshot(&core, day);
        drop(core);
        detail.accounts = snap.map(|x| crate::ring::accounts(s, day, x)).unwrap_or_default();
        Some(detail)
    }

    fn certificate_ce(&self, day: u32) -> Option<Vec<u8>> {
        let s = self.shared.as_ref()?;
        {
            let core = s.lock();
            if let Some(c) = core.cycles.get(&day) {
                let own = c.own_root();
                // Its own root's, else the heaviest, a lower root on a tie.
                let main = own.and_then(|r| c.certs.get(&r)).or_else(|| {
                    c.certs.iter().min_by_key(|(r, x)| (std::cmp::Reverse(x.signed_weight), **r)).map(|(_, x)| x)
                });
                if let Some(x) = main {
                    return x.encode().ok();
                }
            }
        }
        // A day no longer in memory: of its own files, the newest of the
        // root its record names; else of the peers' (a day it missed) the one
        // the record keeps: FINAL first, the heaviest, a lower root on a tie.
        let nid = s.network.network_id;
        let decoded = |kind| -> Vec<(protocol::messages::Certificate, Vec<u8>)> {
            let files = s.store.objects(day, kind).unwrap_or_default();
            files
                .into_iter()
                .filter_map(|ce| protocol::messages::Certificate::decode(&ce).ok().map(|x| (x, ce)))
                .collect()
        };
        let rank = |x: &protocol::messages::Certificate| {
            let fin = x.has(protocol::messages::flags::FINAL);
            (!fin, std::cmp::Reverse(x.signed_weight), x.root(&nid))
        };
        let root = s.store.cycle(day).ok().flatten().and_then(|r| r.certificate).map(|v| v.cycle_root);
        let own = decoded(ObjectKind::Certificate);
        let of_root = own.iter().rev().find(|(x, _)| root.as_deref() == Some(h32(&x.root(&nid)).as_str()));
        of_root.or_else(|| own.iter().min_by_key(|(x, _)| rank(x))).map(|(_, ce)| ce.clone()).or_else(|| {
            decoded(ObjectKind::ReceivedCertificate).into_iter().min_by_key(|(x, _)| rank(x)).map(|(_, ce)| ce)
        })
    }

    fn keys(&self) -> KeysView {
        // The keys alone, not a copy of the whole cache: the chain's read
        // port asks for them at each of its passes (chain_engine::own).
        let keys = self.shared.as_ref().and_then(|s| s.cache.read().unwrap_or_else(|p| p.into_inner()).keys.clone());
        keys.unwrap_or(KeysView { keys: vec![], grants: vec![], account_keys: vec![] })
    }

    fn network(&self) -> NetworkView {
        self.cache().and_then(|c| c.network).unwrap_or(NetworkView {
            newest_agreed: None,
            newest_agreed_checkpoint: None,
            newest_agreed_header: None,
            cycle_day: 0,
            accounts: 0,
            keys: 0,
            w: 0,
            parties: 0,
            cap_inactive: true,
            recent: vec![],
            continents: vec![],
            next_keys: None,
            next_accounts: None,
            next_members: Vec::new(),
            first_day: None,
            latest_certified_day: None,
            latest_final_day: None,
            first_day_exact: false,
            history_held: false,
            unheld: vec![],
            roster_weights: vec![],
            own_weight: None,
            reported: vec![],
            places: vec![],
            members: None,
            peer_roster: None,
            connections: vec![],
        })
    }

    fn alerts(&self) -> Vec<Alert> {
        match &self.shared {
            Some(s) => {
                let core = s.lock();
                with_keys(&core, node_api::sm::alerts::all(&crate::alerts::CFG, &core.alerts, core.now))
            }
            None => vec![],
        }
    }

    fn control(&self, command: ControlCommand) -> Result<ControlReply, ControlError> {
        let Some(s) = &self.shared else { return Err(ControlError::Refused("the validator isn't running".into())) };
        match command {
            ControlCommand::PauseSigning | ControlCommand::ResumeSigning => {
                let pause = matches!(command, ControlCommand::PauseSigning);
                {
                    let mut core = s.lock();
                    if core.settings.signing_paused != pause {
                        tracing::info!("{}", if pause { "signing paused by the operator" } else { "signing resumed" });
                        core.settings.paused_unix = pause.then_some(core.now.max(s.clock.now()));
                    }
                    core.settings.signing_paused = pause;
                    if !pause {
                        // The holder looked: unreadable settings no longer
                        // hold signing, the chain's either, which takes
                        // the retired keys the settings hold now.
                        core.clear_alert(crate::node::SETTINGS_ALERT);
                        let mut chain = s.chain_retired.write().unwrap_or_else(|p| p.into_inner());
                        if chain.is_none() {
                            *chain = Some(crate::node::retired_ids(&core.settings));
                        }
                    }
                    save_settings(s, &mut core)?;
                    core.changed = true;
                }
                refresh_now(s);
                Ok(ControlReply::Ok)
            }
            ControlCommand::GenerateKey { label, account } => {
                // 0.31.7, the family pack: a key made for an account serves
                // it from now (its possession proof, account::key_accounts);
                // a new account past MAX_ACCOUNTS is refused before any key
                // is made.
                let account = account.as_deref().map(Address::parse).transpose().map_err(ControlError::Invalid)?;
                let _one = GENERATE.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(why) = account.as_ref().and_then(|a| crate::account::past_the_most(&s.lock(), a, &[])) {
                    return Err(ControlError::Refused(why));
                }
                // Every key's keystore takes the machine's own password
                // (`validator init`'s, in a file only the validator reads),
                // so no key is ever locked (B76).
                let mut key = s.signer.generate(label.as_deref()).map_err(|e| ControlError::Refused(e.to_string()))?;
                let kid = parse32(&key.key_id).ok();
                if let (Some(a), Some(kid)) = (&account, kid) {
                    s.signer.pop(&kid, a).map_err(|e| ControlError::Refused(e.to_string()))?;
                }
                {
                    let mut core = s.lock();
                    if let (Some(a), Some(kid)) = (&account, kid) {
                        let now = core.now.max(s.clock.now());
                        crate::account::record_authorizing(&mut core, a, now);
                        // The key list names the account a new key was made
                        // for at once only where this computer signs for two
                        // or more accounts with it (another account added);
                        // a one-account install's list stays as rc.26's until
                        // a restart.
                        if crate::account::several_with(&core, a, &kid) {
                            key.account = Some(a.to_string());
                        }
                        core.proofs.insert(kid, *a);
                    }
                    if let Some(kid) = kid {
                        core.key_ids.push(kid);
                        core.keys.push(key.clone());
                    }
                    core.changed = true;
                }
                refresh_now(s);
                Ok(ControlReply::Key { key })
            }
            ControlCommand::RetireKey { key_id } => {
                let kid = parse32(&key_id).map_err(ControlError::Invalid)?;
                let id = h32(&kid);
                let mut core = s.lock();
                // Retired already: a second press, or the same command
                // again after its first answer was lost. A first one whose
                // write failed left the key listed: it is finished below.
                if core.settings.retired.contains(&id) && !core.key_ids.contains(&kid) {
                    return Ok(ControlReply::Ok);
                }
                if !core.key_ids.contains(&kid) {
                    return Err(ControlError::Invalid(format!("{key_id} isn't a key of this validator")));
                }
                core.settings.retired.insert(id.clone());
                // The chain's key ring drops it at its next read, as the
                // set in memory holds it, the save's outcome aside.
                if let Some(set) = s.chain_retired.write().unwrap_or_else(|p| p.into_inner()).as_mut() {
                    set.insert(kid);
                }
                // 0.31.7: the account it served keeps its certificates.
                let today = crate::core::day_of(core.now);
                if let Some(ws) = crate::account::key_accounts(&core, today).remove(&kid) {
                    let ws = ws.iter().map(ToString::to_string).collect();
                    core.settings.retired_accounts.insert(id.clone(), ws);
                }
                save_settings(s, &mut core)?;
                core.key_ids.retain(|k| *k != kid);
                core.keys.retain(|k| !k.key_id.eq_ignore_ascii_case(&id));
                core.changed = true;
                tracing::info!(
                    "key {id} retired by the operator: this node signs nothing more with it from its next pass on"
                );
                drop(core);
                refresh_now(s);
                Ok(ControlReply::Ok)
            }
            ControlCommand::ResumeKey { key_id } => {
                let kid = parse32(&key_id).map_err(ControlError::Invalid)?;
                if !s.lock().key_ids.contains(&kid) {
                    return Err(ControlError::Invalid(format!("{key_id} isn't a key of this validator")));
                }
                // The signer's step runs with the core lock released. The
                // chain's resume waits for the key's chain lock, which a
                // slow chain write can hold for long, and the driver takes
                // the core lock every pass, for every key.
                let through = crate::elsewhere::resume(s, &kid).map_err(ControlError::Refused)?;
                let mut core = s.lock();
                // A stop writes the stop file under the core lock, and the
                // resume removed the file. A file there now is a stop that
                // came after the resume: it stands, with its settings and
                // its alert. A second resume lifts it.
                let code = core.key_code(&kid);
                match s.signer.key_stopped(&kid) {
                    Ok(None) => {}
                    Ok(Some(_)) => {
                        return Err(ControlError::Refused(format!(
                            "key {code} was seen signing on another computer again while it resumed, so it stays \
                             stopped"
                        )))
                    }
                    Err(e) => {
                        return Err(ControlError::Refused(format!("can't read whether key {code} is stopped: {e}")))
                    }
                }
                crate::elsewhere::resumed(&mut core, &kid, through);
                save_settings(s, &mut core)?;
                drop(core);
                refresh_now(s);
                Ok(ControlReply::Ok)
            }
            ControlCommand::KeyCode { key_id, account } => {
                let kid = parse32(&key_id).map_err(ControlError::Invalid)?;
                let acct = Address::parse(&account).map_err(ControlError::Invalid)?;
                if s.lock().settings.retired.contains(&h32(&kid)) {
                    return Err(ControlError::Invalid(format!("{key_id}: retired on this computer")));
                }
                let info = s
                    .signer
                    .keys()
                    .map_err(|e| ControlError::Refused(e.to_string()))?
                    .into_iter()
                    .find(|i| i.key_id == h32(&kid))
                    .ok_or_else(|| ControlError::Invalid("That isn't a key of this validator.".into()))?;
                // 0.31.7: a join code makes the key serve its wallet's
                // account (its possession proof), so a new account past the
                // most is refused here as a key made for one is.
                let _one = GENERATE.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(why) = crate::account::past_the_most(&s.lock(), &acct, &[kid]) {
                    return Err(ControlError::Refused(why));
                }
                let pop = s.signer.pop(&kid, &acct).map_err(|e| ControlError::Refused(e.to_string()))?;
                // rc.26: the account a join code is made for is one this
                // computer authorizes for (crate::account::unknown_account).
                {
                    let mut core = s.lock();
                    let now = core.now.max(s.clock.now());
                    crate::account::record_authorizing(&mut core, &acct, now);
                    core.proofs.insert(kid, acct);
                }
                let code = KeyCode { pubkey: info.pubkey, pop: h(pop.as_bytes()), account: acct.to_string() };
                Ok(ControlReply::KeyCode { code: serde_json::to_string(&code).unwrap_or_default() })
            }
            ControlCommand::DraftGrant { account, auth_version, keys, keep_current } => {
                let d = self.draft(s, &account, auth_version, &keys, keep_current.unwrap_or(false))?;
                refresh_now(s);
                Ok(ControlReply::Draft { typed_data: d.typed_data, digest: d.digest })
            }
            ControlCommand::Configure {
                mode,
                name,
                tor_enabled,
                tor_ethereum,
                bridges,
                own_node,
                own_node_beacon,
                servers,
                history_mode,
                publish_country,
                publish_continent,
                country,
                outside_lookup,
                ui_lan,
                update_check,
                update_auto,
                always_bridge,
                hide_block_turns,
                bridge_service,
                tor_proxy,
                local_time,
                keep_awake,
                remove_bad_bridges,
            } => {
                let patch = ConfigPatch {
                    mode,
                    name,
                    tor_enabled,
                    tor_ethereum,
                    bridges,
                    own_node,
                    own_node_beacon,
                    servers,
                    history_mode,
                    publish_continent,
                    publish_country,
                    country,
                    outside_lookup,
                    ui_lan,
                    update_check,
                    update_auto,
                    always_bridge,
                    hide_block_turns,
                    bridge_service,
                    tor_proxy: tor_proxy.clone(),
                    local_time,
                    keep_awake,
                    remove_bad_bridges,
                };
                // One Configure at a time (code review, rc.18): each writes
                // config.toml and applies what it wrote, so two changes never
                // apply in the other order than they were written.
                let _one = CONFIGURE.lock().unwrap_or_else(|p| p.into_inner());
                // The proxy in the file before, put back if Tor refuses the
                // new one.
                let before = tor_proxy
                    .as_ref()
                    .and_then(|_| node_api::Config::load(&s.data_dir.config()).ok())
                    .map(|c| c.tor.proxy.unwrap_or_default());
                let mut reply = configure_with(&s.data_dir.config(), &patch, &s.bridge_check())?;
                // The country and its two switches: in effect at once.
                if patch.country.is_some() || patch.publish_country.is_some() || patch.publish_continent.is_some() {
                    apply_location(s, &patch, &mut reply);
                }
                // Tor's proxy: in effect at once, through the connect
                // machine (saved first, so a restart keeps it).
                if let (Some(p), true) = (&tor_proxy, s.config.tor) {
                    let proxy = node_api::proxy::check(p).ok().filter(|_| !p.trim().is_empty());
                    let later = match s.net.set_tor_proxy(proxy) {
                        Ok(now) => !now,
                        // Still being put in place: saved, and it goes on.
                        Err(node_api::PortError::Unavailable(m)) => {
                            if let ControlReply::Configured { warnings, .. } = &mut reply {
                                warnings.push(m);
                            }
                            false
                        }
                        Err(e) => {
                            tracing::warn!("Tor's proxy: {e}");
                            if let Some(old) = before {
                                let back = ConfigPatch { tor_proxy: Some(old), ..ConfigPatch::default() };
                                if let Err(w) = configure_with(&s.data_dir.config(), &back, &s.bridge_check()) {
                                    tracing::warn!("Tor's proxy: the earlier one could not be written back: {w:?}");
                                }
                            }
                            refresh_now(s);
                            let why = match e {
                                node_api::PortError::Refused(m) => m,
                                other => other.to_string(),
                            };
                            return Err(ControlError::Refused(format!(
                                "{} The proxy setting wasn't changed.",
                                why.trim_end().trim_end_matches('.').to_string() + "."
                            )));
                        }
                    };
                    if let ControlReply::Configured { warnings, restart } = &mut reply {
                        if later && !*restart {
                            *restart = true;
                            warnings.push(RESTART_WORDS.into());
                        }
                    }
                    refresh_now(s);
                }
                // The release check's two switches are in effect at once.
                if update_check.is_some() || update_auto.is_some() {
                    if let Some(u) = s.updates.lock().unwrap_or_else(|p| p.into_inner()).clone() {
                        if let Some(on) = update_check {
                            u.set_check(on);
                        }
                        if let Some(on) = update_auto {
                            u.set_auto(on);
                        }
                    }
                    refresh_now(s);
                }
                Ok(reply)
            }
            // B119: the holder's choice for the network the computer is on
            // now, after the page's confirm step; never made by the node.
            // The app's word on Windows: the proxy of the person signed in,
            // which the service can't read. Shown, never used by itself.
            ControlCommand::SystemProxy { proxy_server } => {
                s.system_proxy.from_app(proxy_server.as_deref());
                refresh_now(s);
                Ok(ControlReply::Ok)
            }
            ControlCommand::ConnectWithoutTor | ControlCommand::UseTorHere => {
                let without_tor = matches!(command, ControlCommand::ConnectWithoutTor);
                s.net.connect_without_tor(without_tor).map_err(|e| match e {
                    node_api::PortError::NotYet(w) => ControlError::NotYet(w),
                    node_api::PortError::Refused(m) | node_api::PortError::Invalid(m) => ControlError::Refused(m),
                    other => ControlError::Refused(other.to_string()),
                })?;
                refresh_now(s);
                Ok(ControlReply::Ok)
            }
            ControlCommand::CheckUpdates => {
                let updates = s.updates.lock().unwrap_or_else(|p| p.into_inner()).clone();
                let Some(u) = updates else {
                    return Err(ControlError::NotYet("the release check, which this validator runs without"));
                };
                let update = u.check_now();
                refresh_now(s);
                Ok(ControlReply::Update { update: Box::new(update) })
            }
            // "Update now" (node_api::install): the holder's press; the
            // node downloads and checks, and installs nothing.
            ControlCommand::DownloadUpdate | ControlCommand::CancelDownload => {
                let updates = s.updates.lock().unwrap_or_else(|p| p.into_inner()).clone();
                let Some(u) = updates else {
                    return Err(ControlError::NotYet("the release check, which this validator runs without"));
                };
                let update = if matches!(command, ControlCommand::DownloadUpdate) {
                    u.download().map_err(ControlError::Refused)?
                } else {
                    u.cancel_download()
                };
                refresh_now(s);
                Ok(ControlReply::Update { update: Box::new(update) })
            }
            // Windows, across a version drop: the holder's Go back, asked
            // through the app, which the automatic updater does at its next
            // run (node_api::install::GO_BACK_FILE).
            ControlCommand::GoBackByUpdater { to } => {
                let updates = s.updates.lock().unwrap_or_else(|p| p.into_inner()).clone();
                let Some(u) = updates else {
                    return Err(ControlError::NotYet("the release check, which this validator runs without"));
                };
                let (to, asked_unix) = u.ask_back(&to).map_err(ControlError::Refused)?;
                refresh_now(s);
                Ok(ControlReply::GoBackAsked { to, asked_unix })
            }
            // What's new and the automatic update's line, closed on the page
            // (docs/releases-feed.md sections 9 and 10).
            ControlCommand::WhatsNewSeen { version } => seen(s, |u| u.whats_new_seen(&version)),
            ControlCommand::AutoResultSeen { at_unix } => seen(s, |u| u.auto_result_seen(at_unix)),
            // "Test Tor speed" (rc.13): never while a vote is due, never
            // without Tor here, and stopped by itself when either changes.
            ControlCommand::TorSpeedStart => {
                let now = self.status();
                if let Some(why) = node_api::torspeed::refusal(&now) {
                    return Ok(ControlReply::TorSpeedRefused { why: why.into() });
                }
                let (stop_from, path_from, clock) = (s.clone(), s.clone(), s.clock.clone());
                let hooks = node_api::ports::TorSpeedHooks {
                    stop: Arc::new(move || {
                        let c = stop_from.cache.read().unwrap_or_else(|p| p.into_inner());
                        c.status.as_ref().and_then(node_api::torspeed::stop)
                    }),
                    now: Arc::new(move || clock.now()),
                    path: Arc::new(move || {
                        let c = path_from.cache.read().unwrap_or_else(|p| p.into_inner());
                        c.status.as_ref().map_or_else(
                            || (node_api::torspeed::REACH_DIRECT.into(), None, false),
                            node_api::torspeed::path,
                        )
                    }),
                };
                match s.net.tor_speed_start(hooks) {
                    Ok(()) => {
                        tracing::info!("Tor speed test started");
                        Ok(ControlReply::TorSpeedStarted)
                    }
                    Err(why) => Ok(ControlReply::TorSpeedRefused { why: why.into() }),
                }
            }
            ControlCommand::TorSpeedCancel => {
                s.net.tor_speed_cancel();
                Ok(ControlReply::TorSpeedCancelled)
            }
            ControlCommand::SubmitGrant { account, auth_version, signature } => {
                let reply = self.submit(s, &account, auth_version, &signature)?;
                refresh_now(s);
                Ok(reply)
            }
            ControlCommand::Acknowledge { id, raised_unix } => {
                {
                    let mut core = s.lock();
                    let held = core.alerts.by_id.get(&id).map(|a| a.raised_unix);
                    if raised_unix.is_some() && held.is_some() && held != raised_unix {
                        return Err(ControlError::Refused(format!(
                            "Alert {id} was raised again since you saw it. Read it again first."
                        )));
                    }
                    if !core.acknowledge_alert(&id) {
                        return Err(ControlError::Invalid(format!("There's no alert {id}.")));
                    }
                    let json = serde_json::to_vec(&core.alerts).map_err(|e| ControlError::Refused(e.to_string()))?;
                    s.store.put_book(BookKind::Alerts, &json).map_err(|e| ControlError::Refused(e.to_string()))?;
                    // Written here, at once: the pass need not write it again.
                    core.dirty.alerts = false;
                    core.changed = true;
                }
                refresh_now(s);
                Ok(ControlReply::Ok)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Peers carried through Tor while its way-in check fails: the node
    /// says connected, and drops the setup step and the warning that said
    /// Tor can't connect. Without peers both stay.
    #[test]
    fn peers_carried_through_tor_leave_no_step_or_warning_that_it_cant_connect() {
        use node_api::status::{TOR_LADDER_WARNING as LADDER_WARNING, TOR_PLAIN_WARNING as PLAIN_WARNING};
        let blocked = |peers: u32| {
            let mut s = empty_snapshot(&NetworkParams::mainnet());
            s.mode = "home".into();
            s.tor = node_api::status::TorView { enabled: true, state: "BLOCKED".into(), ..Default::default() };
            s.net.peers = peers;
            s.setup_pending = vec!["TOR".into(), "GRANT".into()];
            s.net.warnings = vec![LADDER_WARNING.into(), PLAIN_WARNING.into(), "another warning".into()];
            display_fill(&mut s);
            s
        };
        let carried = blocked(3);
        assert_eq!(carried.tor.r#use, Some(node_api::display::TorUse::Ready));
        assert_eq!(carried.setup_pending, vec!["GRANT".to_string()]);
        assert_eq!(carried.net.warnings, vec!["another warning".to_string()]);
        let alone = blocked(0);
        assert_eq!(alone.tor.r#use, Some(node_api::display::TorUse::Blocked));
        assert_eq!(alone.setup_pending, vec!["TOR".to_string(), "GRANT".to_string()]);
        assert_eq!(alone.net.warnings.len(), 3);
    }

    /// The grants the 6529 chain's joiner sends: those the daily roster
    /// for the current cycle names for this computer's keys, each once,
    /// from today's roster or, before it is built, yesterday's; never an
    /// older one.
    #[test]
    fn the_joiners_grants_are_the_current_rosters_picks_for_this_computers_keys() {
        use protocol::messages::{Roster, RosterEntry};
        use protocol::roster::RosterBuild;
        let key = |i: u8| keys::bls::SecretKey::from_ikm(&[i; 32]).unwrap().public_key();
        let entry = |i: u8, grant: u8| RosterEntry {
            key_id: key(i).key_id(),
            pubkey: key(i),
            cid: [i; 32],
            weight: 10,
            grant_hash: [grant; 32],
        };
        let mut entries = vec![entry(1, 0xa1), entry(2, 0xa1), entry(3, 0xb2), entry(4, 0xc3)];
        entries.sort_by_key(|e| e.key_id);
        let build = |day: u32| RosterBuild {
            roster: Roster { cycle_day: day, weight_basis: [0; 32], entries: entries.clone() },
            root: [0; 32],
            w: 40,
            cap_inactive: false,
            parties: 3,
            raw_registered_tdh: 40,
            raw_slices: BTreeMap::new(),
            counted: BTreeMap::new(),
            excluded: vec![],
        };
        // Keys 1 and 2 are this computer's under one grant, key 4 under
        // another; key 3 isn't this computer's.
        let own = [key(1).key_id(), key(2).key_id(), key(4).key_id(), key(9).key_id()];
        let r = build(20_770);
        assert_eq!(picked(&r.roster, &own), BTreeSet::from([[0xa1; 32], [0xc3; 32]]));
        assert!(picked(&r.roster, &[key(9).key_id()]).is_empty(), "no key of this computer's on it");
        let (today, yesterday, older) = (build(20_770), build(20_769), build(20_765));
        let held = |days: &'static [u32]| {
            let all = [(20_770u32, &today), (20_769, &yesterday), (20_765, &older)];
            move |d: u32| all.iter().find(|(x, _)| *x == d && days.contains(&d)).map(|(_, b)| *b)
        };
        let day = |b: Option<&RosterBuild>| b.map(|b| b.cycle_day());
        assert_eq!(day(current_roster(20_770, held(&[20_770, 20_769]))), Some(20_770), "today's");
        assert_eq!(
            day(current_roster(20_770, held(&[20_769, 20_765]))),
            Some(20_769),
            "yesterday's, today's not built"
        );
        assert_eq!(day(current_roster(20_770, held(&[20_765]))), None, "never an older one");
    }

    /// The state-machine inventory (C1, LB9): on a network where the holder
    /// chose to connect without Tor, Tor is OFF by choice, and the status
    /// listed it as setup still to do, so `validator status` said "add
    /// bridges".
    #[test]
    fn tor_is_no_setup_step_where_the_holder_chose_to_connect_without_it() {
        assert!(tor_pending(true, "BOOTSTRAPPING", None));
        assert!(tor_pending(true, "BLOCKED", Some(false)));
        assert!(!tor_pending(true, "READY", None));
        assert!(!tor_pending(true, "OFF", Some(true)), "the holder's choice on this network");
        assert!(!tor_pending(false, "OFF", None), "Tor off in the configuration");
    }

    /// B101: rc.6's live joiners showed 80%, 90%, then 85%. The progress
    /// shown never goes back within one join; it counts afresh once a join
    /// attempt ends with nothing, once the history is held, and outside
    /// the network mode.
    #[test]
    fn the_join_progress_only_moves_forward() {
        let imported = HistoryState::Imported { day: 20_745 };
        let mut shown = None;
        let mut at = |state: &HistoryState, p: Option<u32>| forward_only(&mut shown, state, true, p);
        assert_eq!(at(&HistoryState::AwaitingAgreement, Some(100)), Some(100));
        assert_eq!(at(&HistoryState::AwaitingAgreement, Some(800)), Some(800));
        assert_eq!(at(&imported, Some(900)), Some(900));
        assert_eq!(at(&imported, Some(850)), Some(900), "not back to 85%");
        assert_eq!(at(&imported, Some(887)), Some(900));
        assert_eq!(at(&imported, Some(950)), Some(950));
        // An attempt that ended with nothing: the next one counts afresh.
        assert_eq!(at(&HistoryState::AwaitingAgreement, None), None);
        assert_eq!(at(&HistoryState::AwaitingAgreement, Some(100)), Some(100));
        let held = HistoryState::Held { kind: HistoryKind::NetworkAgreed, through: 9 };
        assert_eq!(at(&held, Some(1000)), Some(1000));
        assert_eq!(shown, None, "held: nothing kept");
        let mut kept = Some(900);
        assert_eq!(forward_only(&mut kept, &imported, false, Some(250)), Some(250), "a full check counts its own");
    }

    /// B152 (the devnet's S18): a joiner's view showed the chain's day F+1,
    /// then, once its history was in, its own newest final day F until F+1's
    /// certificate came. The chain's day stays until the node holds a final
    /// certificate of that day itself; with no history, as before.
    #[test]
    fn the_chains_newer_day_stays_shown_until_the_node_holds_it() {
        const F: u32 = 20_762;
        // No history: the chain's day unless a record of its own is newer.
        assert!(chain_shown(None, F + 1, false));
        assert!(chain_shown(Some(F), F + 1, false));
        assert!(chain_shown(Some(F + 1), F + 1, false), "the same day: weighed with the checkpoint's roster");
        assert!(!chain_shown(Some(F + 2), F + 1, false));
        // The history held, its own newest final day the join's: still F+1.
        assert!(chain_shown(None, F + 1, true));
        assert!(chain_shown(Some(F), F + 1, true), "never back to F");
        // Its own final certificate of F+1: its own record, as it holds it.
        assert!(!chain_shown(Some(F + 1), F + 1, true));
        assert!(!chain_shown(Some(F + 2), F + 1, true));
    }

    #[test]
    fn a_status_without_a_node_names_its_network() {
        let s = NodeStatus::new(NetworkParams::mainnet()).status();
        assert_eq!(s.network.topic_tag, "305a60a8");
        assert_eq!(s.release, node_api::RELEASE, "the full name every screen shows");
        assert!(serde_json::to_string(&s).unwrap().contains("\"rule_version\":\"tdh-v1.4\""));
        assert!(NodeStatus::new(NetworkParams::mainnet()).control(ControlCommand::PauseSigning).is_err());
    }

    /// UI-SPEC A3: Settings writes config.toml through Config::validate;
    /// a value that does not validate writes nothing.
    #[test]
    fn configure_writes_config_toml_and_refuses_what_does_not_validate() {
        let dir = std::env::temp_dir().join(format!("node-api-configure-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let mut fresh = node_api::Config::defaults(node_api::Mode::Home);
        fresh.format = node_api::config::CONFIG_FORMAT;
        std::fs::write(&path, fresh.to_toml()).unwrap();
        let patch = ConfigPatch {
            name: Some("Mac mini".into()),
            tor_enabled: Some(false),
            publish_country: Some(true),
            publish_continent: Some(false),
            history_mode: Some("full".into()),
            servers: Some(vec!["mine=https://rpc.example".into(), " ".into()]),
            own_node: Some("http://192.0.2.7:8545".into()),
            own_node_beacon: Some("http://192.0.2.7:5052".into()),
            ..ConfigPatch::default()
        };
        let reply = configure(&path, &patch).unwrap();
        assert!(matches!(reply, ControlReply::Configured { restart: true, .. }), "{reply:?}");
        let c = node_api::Config::load(&path).unwrap();
        assert_eq!(c.node.name.as_deref(), Some("Mac mini"));
        assert_eq!(c.tor.enabled, Some(false));
        assert_eq!(c.location.publish_country, Some(true));
        assert!(!c.location.publish_continent, "Show my continent, off");
        let s = settings_view(&c.validate().unwrap(), false);
        assert_eq!((s.publish_country, s.publish_continent), (Some(true), Some(false)));
        // On again, and the file says so.
        configure(&path, &ConfigPatch { publish_continent: Some(true), ..ConfigPatch::default() }).unwrap();
        assert!(node_api::Config::load(&path).unwrap().location.publish_continent);
        assert!(std::fs::read_to_string(&path).unwrap().contains("publish_continent = true"));
        assert_eq!(c.ethereum.history.mode, node_api::config::HistoryChoice::Full);
        assert_eq!(c.ethereum.execution, vec!["mine=https://rpc.example".to_string()]);
        let own = c.ethereum.own_node.clone().unwrap();
        assert_eq!((own.execution.as_str(), own.beacon.as_str()), ("http://192.0.2.7:8545", "http://192.0.2.7:5052"));
        // Changing only the execution URL keeps the beacon.
        let only = ConfigPatch { own_node: Some("http://192.0.2.9:8545".into()), ..ConfigPatch::default() };
        configure(&path, &only).unwrap();
        let own = node_api::Config::load(&path).unwrap().ethereum.own_node.unwrap();
        assert_eq!((own.execution.as_str(), own.beacon.as_str()), ("http://192.0.2.9:8545", "http://192.0.2.7:5052"));
        let before = std::fs::read_to_string(&path).unwrap();
        let bad = ConfigPatch { mode: Some("castle".into()), ..ConfigPatch::default() };
        assert!(matches!(configure(&path, &bad), Err(ControlError::Invalid(m)) if m.starts_with("mode")));
        let bad = ConfigPatch { name: Some("two\nlines".into()), ..ConfigPatch::default() };
        assert!(matches!(configure(&path, &bad), Err(ControlError::Invalid(_))));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before, "nothing written");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// B134: "Show this computer's time" (`[ui] local_time`) is off by
    /// default and unwritten, is in effect at once with no restart, and the
    /// settings carry it.
    #[test]
    fn the_time_shown_is_saved_at_once_and_off_by_default() {
        let dir = std::env::temp_dir().join(format!("node-api-local-time-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let mut fresh = node_api::Config::defaults(node_api::Mode::Home);
        fresh.format = node_api::config::CONFIG_FORMAT;
        std::fs::write(&path, fresh.to_toml()).unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("local_time"), "unwritten while off");
        let v = node_api::Config::load(&path).unwrap().validate().unwrap();
        assert_eq!(settings_view(&v, false).local_time, Some(false));
        assert!(CONFIGURABLE.contains(&"local_time"));
        let on = ConfigPatch { local_time: Some(true), ..ConfigPatch::default() };
        assert_eq!(configure(&path, &on).unwrap(), ControlReply::Configured { warnings: vec![], restart: false });
        assert!(node_api::Config::load(&path).unwrap().ui.local_time);
        assert_eq!(saved_settings(&path, false).unwrap().local_time, Some(true));
        // With another field, the other field still asks for a restart.
        let both = ConfigPatch { local_time: Some(false), ui_lan: Some(true), ..ConfigPatch::default() };
        assert!(matches!(configure(&path, &both).unwrap(), ControlReply::Configured { restart: true, .. }));
        assert!(!std::fs::read_to_string(&path).unwrap().contains("local_time"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// rc.27: "Keep this computer awake while plugged in" (`[node]
    /// keep_awake`): absent, on for the main network on macOS and Windows
    /// and off elsewhere; saved by Settings with no restart (`validator run`
    /// reads the file again), written only when it differs from that; and
    /// offered only on macOS and Windows.
    #[test]
    fn keep_awake_is_saved_without_a_restart_and_offered_on_macos_and_windows() {
        let os = std::env::consts::OS;
        let dir = std::env::temp_dir().join(format!("node-api-keep-awake-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let mut old = node_api::Config::defaults(node_api::Mode::Home);
        old.format = node_api::config::CONFIG_FORMAT;
        std::fs::write(&path, old.to_toml()).unwrap();
        let v = node_api::Config::load(&path).unwrap().validate().unwrap();
        let here = node_api::config::keep_awake_here(os);
        assert_eq!(settings_view(&v, false).keep_awake, Some(here), "a file without it: on here only on a Mac or a PC");
        assert!(CONFIGURABLE.contains(&"keep_awake"));
        for on in [true, false, true] {
            let p = ConfigPatch { keep_awake: Some(on), ..ConfigPatch::default() };
            assert!(!needs_restart(&p));
            let ControlReply::Configured { warnings, restart } = configure(&path, &p).unwrap() else {
                panic!("configured")
            };
            assert!(!restart);
            // Where it does nothing, config.toml's check says so.
            assert_eq!(warnings.iter().any(|w| w.starts_with("node.keep_awake")), on && !here);
            let c = node_api::Config::load(&path).unwrap();
            assert_eq!(c.node.keep_awake, node_api::config::stored_keep_awake(on, c.network, os), "{on}");
            assert_eq!(c.keeps_awake(os), on);
            assert_eq!(saved_settings(&path, false).unwrap().keep_awake, Some(on));
        }
        let both = ConfigPatch { keep_awake: Some(true), ui_lan: Some(true), ..ConfigPatch::default() };
        assert!(needs_restart(&both), "the other field still waits");
        for (os, offered) in [("macos", true), ("windows", true), ("linux", false), ("freebsd", false)] {
            let list = configurable_on(os);
            assert_eq!(list.iter().any(|k| k == "keep_awake"), offered, "{os}");
            assert_eq!(list.len(), CONFIGURABLE.len() - usize::from(!offered), "{os}: only that one differs");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// W10 (the owner, 13 Nov): Hide which blocks are mine is off by
    /// default and unwritten; Settings saves it, it takes effect at the
    /// next start, and both settings views carry it.
    #[test]
    fn hide_block_turns_is_saved_for_the_next_start_and_off_by_default() {
        let dir = std::env::temp_dir().join(format!("node-api-hide-block-turns-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let mut fresh = node_api::Config::defaults(node_api::Mode::Home);
        fresh.format = node_api::config::CONFIG_FORMAT;
        std::fs::write(&path, fresh.to_toml()).unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("hide_block_turns"), "unwritten while off");
        let v = node_api::Config::load(&path).unwrap().validate().unwrap();
        assert_eq!(settings_view(&v, false).hide_block_turns, Some(false));
        assert!(CONFIGURABLE.contains(&"hide_block_turns"));
        let on = ConfigPatch { hide_block_turns: Some(true), ..ConfigPatch::default() };
        assert!(matches!(configure(&path, &on).unwrap(), ControlReply::Configured { restart: true, .. }));
        assert!(node_api::Config::load(&path).unwrap().tor.hide_block_turns);
        assert_eq!(saved_settings(&path, false).unwrap().hide_block_turns, Some(true));
        let off = ConfigPatch { hide_block_turns: Some(false), ..ConfigPatch::default() };
        assert!(matches!(configure(&path, &off).unwrap(), ControlReply::Configured { restart: true, .. }));
        assert!(!std::fs::read_to_string(&path).unwrap().contains("hide_block_turns"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Owner, 14 Nov: Settings' country, Show my location and Show my
    /// country apply at once on a running node (its Configure, through
    /// `apply_location`). The file alone still says restart, for a
    /// validator that only reads config.toml; the running node drops that
    /// for those three, and keeps it when another field waits.
    #[test]
    fn the_location_at_once_needs_no_restart_unless_another_field_waits() {
        let country = ConfigPatch { country: Some("GR".into()), ..ConfigPatch::default() };
        assert!(needs_restart(&country), "the file alone waits");
        assert!(!needs_restart(&without_location_at_once(&country)));
        let switches =
            ConfigPatch { publish_country: Some(true), publish_continent: Some(false), ..ConfigPatch::default() };
        assert!(!needs_restart(&without_location_at_once(&switches)));
        // The outside lookup runs at the start: it waits.
        let lookup = ConfigPatch { country: Some("GR".into()), outside_lookup: Some(true), ..ConfigPatch::default() };
        assert!(needs_restart(&without_location_at_once(&lookup)));
        let lan = ConfigPatch { publish_country: Some(true), ui_lan: Some(true), ..ConfigPatch::default() };
        assert!(needs_restart(&without_location_at_once(&lan)));
        // With the at-once fields of before, still none.
        let quick = ConfigPatch { local_time: Some(true), publish_continent: Some(true), ..ConfigPatch::default() };
        assert!(!needs_restart(&without_location_at_once(&quick)));
    }

    /// B139: rc.7 saved the bridge page's address as a bridge line, and Tor
    /// then refused every start. Settings refuses it, with words for the
    /// page; it takes the shapes rc.8 carries, says which transport a line
    /// needs that this validator lacks, and removes lines saved before.
    #[test]
    fn configure_refuses_a_bridge_line_tor_cannot_use() {
        const PAGE: &str = "bridges.torproject.org/bridges?transport=vanilla";
        const FP: &str = "0123456789ABCDEF0123456789ABCDEF01234567";
        let dir = std::env::temp_dir().join(format!("node-api-bridges-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let mut fresh = node_api::Config::defaults(node_api::Mode::Home);
        fresh.format = node_api::config::CONFIG_FORMAT;
        std::fs::write(&path, fresh.to_toml()).unwrap();
        let before = std::fs::read_to_string(&path).unwrap();
        let lines = |l: &[&str]| ConfigPatch {
            bridges: Some(l.iter().map(|x| x.to_string()).collect()),
            ..ConfigPatch::default()
        };
        // node-net's check, with Arti's parser, as `validator run` gives it.
        let check = node_net::bridges::held::check();
        let set = |p: &ConfigPatch| configure_with(&path, p, &check);
        let refused = |l: &[&str]| match set(&lines(l)) {
            Err(ControlError::Invalid(m)) => m,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            refused(&[PAGE]),
            "That's the address of the page that gives bridge lines, not a line itself. Open it in a browser and \
             copy the lines it shows."
        );
        let plain = format!("192.0.2.10:443 {FP}");
        assert!(refused(&[&plain, &format!("https://{PAGE}")]).starts_with("Line 2 is the address of the page"));
        let meek = format!("meek_lite 192.0.2.18:80 {FP} url=https://example.com/ front=example.net");
        assert_eq!(
            refused(&[&meek]),
            "This line needs meek_lite, which this validator doesn't have. It takes plain, obfs4, WebTunnel and \
             Snowflake bridges."
        );
        assert!(refused(&["", &plain, "obfs4 192.0.2.7:443 cert=x"])
            .starts_with("Line 2 isn't a bridge line Tor can read."));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before, "nothing written");
        // A node given no check still refuses the page's address.
        let plain_check = configure(&path, &lines(&[PAGE]));
        assert!(
            matches!(&plain_check, Err(ControlError::Invalid(m)) if m.starts_with("That's the address")),
            "{plain_check:?}"
        );
        // The shapes rc.8 carries, saved as Tor gets them. (Without a
        // bridge program beside the test, only the plain line can run: a
        // transport's line is refused for that, in words.)
        let obfs4 = format!("Bridge obfs4 192.0.2.7:443 {FP} cert=x iat-mode=0");
        if p2p::tor::lyrebird::beside_this_program().is_some() {
            set(&lines(&[&plain, &obfs4])).unwrap();
        } else {
            assert!(refused(&[&plain, &obfs4]).starts_with("Line 2 needs obfs4, and Tor's bridge program isn't"));
            set(&lines(&[&format!(" {plain} "), ""])).unwrap();
        }
        let c = node_api::Config::load(&path).unwrap();
        assert_eq!(c.tor.bridges[0], plain);
        assert!(c.tor.bridges.iter().all(|l| !l.starts_with("Bridge ")));
        // A line saved before rc.8 checked (written by hand here): listed for
        // Settings, and one click removes it, with no restart.
        let mut old = c.clone();
        old.tor.bridges = vec![PAGE.into(), plain.clone()];
        std::fs::write(&path, old.to_toml()).unwrap();
        let saved = saved_settings_with(&path, false, &check).unwrap();
        assert_eq!(saved.bad_bridges.len(), 1);
        assert_eq!(
            (saved.bad_bridges[0].line.as_str(), saved.bad_bridges[0].why.as_str()),
            ("bridges.torproject.org/bridg…", "WEB_ADDRESS")
        );
        let remove = ConfigPatch { remove_bad_bridges: Some(true), ..ConfigPatch::default() };
        let reply = set(&remove).unwrap();
        assert!(
            matches!(&reply, ControlReply::Configured { restart: false, warnings } if !warnings.iter().any(|w| w.contains("Restart"))),
            "{reply:?}"
        );
        assert_eq!(node_api::Config::load(&path).unwrap().tor.bridges, vec![plain]);
        assert!(saved_settings_with(&path, false, &check).unwrap().bad_bridges.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Round 3's subjects: "Show my country" saved On still showed Off
    /// after a reload, and clicking it Off wrote On again; the Access switch
    /// the same; and a change from Settings dropped the file's anti-scam
    /// line. The saved settings now show beside the running ones while they
    /// differ, a second change undoes the first, and the header stays.
    #[test]
    fn a_saved_setting_shows_until_the_restart_and_the_header_stays() {
        let dir = std::env::temp_dir().join(format!("node-api-saved-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let mut fresh = node_api::Config::defaults(node_api::Mode::Home);
        fresh.format = node_api::config::CONFIG_FORMAT;
        std::fs::write(&path, format!("{}\n{}", node_api::config::CONFIG_HEADER, fresh.to_toml())).unwrap();
        let running = settings_view(&node_api::Config::load(&path).unwrap().validate().unwrap(), false);
        let unsaved = |p: &std::path::Path| saved_settings(p, false).filter(|s| *s != running);
        assert_eq!(unsaved(&path), None, "nothing changed yet");
        let on = ConfigPatch { publish_country: Some(true), ui_lan: Some(true), ..ConfigPatch::default() };
        configure(&path, &on).unwrap();
        let saved = unsaved(&path).expect("a change waits for the restart");
        assert_eq!((saved.publish_country, saved.ui_lan), (Some(true), Some(true)));
        assert_eq!((running.publish_country, running.ui_lan), (Some(false), Some(false)));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with(node_api::config::CONFIG_HEADER), "{text}");
        assert!(text.contains("6529 never starts a DM with you"), "{text}");
        // The second click: back to what runs, so nothing waits.
        let off = ConfigPatch { publish_country: Some(false), ui_lan: Some(false), ..ConfigPatch::default() };
        configure(&path, &off).unwrap();
        assert_eq!(unsaved(&path), None);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches("6529 never starts a DM with you").count(), 1, "{text}");
        // A file without a comment block gets init's.
        std::fs::write(&path, fresh.to_toml()).unwrap();
        configure(&path, &on).unwrap();
        assert!(std::fs::read_to_string(&path).unwrap().starts_with(node_api::config::CONFIG_HEADER));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Owner, rc.3: Settings said "Automatic: 4 public servers" over an
    /// empty list. The settings carry each role's servers as the
    /// configuration resolves them, the release's defaults or the chosen
    /// ones; and `Configure` writes the country the continent is read from.
    #[test]
    fn the_settings_list_the_servers_in_use_and_take_a_country() {
        use node_api::config::{ServerRole, ServerSpec};
        let mut c = node_api::Config::defaults(node_api::Mode::Home);
        c.format = node_api::config::CONFIG_FORMAT;
        let s = settings_view(&c.validate().unwrap(), false);
        for (role, r) in [
            ("execution", ServerRole::Execution),
            ("beacon", ServerRole::Beacon),
            ("archive", ServerRole::Archive),
            ("logs", ServerRole::Logs),
        ] {
            let listed: Vec<(&str, &str)> =
                s.server_list.iter().filter(|e| e.role == role).map(|e| (e.name.as_str(), e.url.as_str())).collect();
            let defaults = ServerSpec::public_defaults(r);
            assert_eq!(
                listed,
                defaults.iter().map(|d| (d.name.as_str(), d.url.as_str())).collect::<Vec<_>>(),
                "{role}"
            );
        }
        assert!(s.server_list.iter().all(|e| !e.chosen));
        assert_eq!(s.country, None);
        c.ethereum.execution = vec!["mine=https://rpc.example".into()];
        c.location.country = Some("GR".into());
        let s = settings_view(&c.validate().unwrap(), false);
        let exec: Vec<_> = s.server_list.iter().filter(|e| e.role == "execution").collect();
        assert_eq!((exec.len(), exec[0].name.as_str(), exec[0].chosen), (1, "mine", true));
        assert!(s.server_list.iter().filter(|e| e.role == "beacon").all(|e| !e.chosen));
        assert_eq!(s.country.as_deref(), Some("GR"));

        let dir = std::env::temp_dir().join(format!("node-api-country-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let mut fresh = node_api::Config::defaults(node_api::Mode::Home);
        fresh.format = node_api::config::CONFIG_FORMAT;
        std::fs::write(&path, fresh.to_toml()).unwrap();
        let set = |code: &str| configure(&path, &ConfigPatch { country: Some(code.into()), ..ConfigPatch::default() });
        set(" jp ").unwrap();
        assert_eq!(node_api::Config::load(&path).unwrap().location.country.as_deref(), Some("JP"));
        for bad in ["ZZ", "GRC", "Greece"] {
            assert!(matches!(set(bad), Err(ControlError::Invalid(m)) if m.starts_with("country")), "{bad}");
        }
        assert_eq!(node_api::Config::load(&path).unwrap().location.country.as_deref(), Some("JP"));
        set("").unwrap();
        assert_eq!(node_api::Config::load(&path).unwrap().location.country, None, "empty removes it");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Owner, rc.5: a data center is told from the IP data (the address's
    /// provider) and, on Windows too, from the firmware strings (the build
    /// server, an AWS machine, says "Amazon EC2"). A home machine is home.
    #[test]
    fn a_data_center_is_told_from_the_address_and_the_firmware() {
        let aws = |n: &str| match n {
            "BIOSVendor" | "SystemManufacturer" => Some("Amazon EC2".to_string()),
            "SystemProductName" => Some("r8i.12xlarge".to_string()),
            _ => None,
        };
        let strings = windows_bios_strings(aws);
        assert_eq!(strings, "Amazon EC2\nr8i.12xlarge\nAmazon EC2");
        assert!(cloud_vm(&strings));
        let home = |n: &str| match n {
            "SystemManufacturer" => Some("Dell Inc.".to_string()),
            "SystemProductName" => Some("XPS 13 9340".to_string()),
            _ => None,
        };
        assert!(!cloud_vm(&windows_bios_strings(home)));
        let mut c = node_api::Config::defaults(node_api::Mode::Home);
        c.format = node_api::config::CONFIG_FORMAT;
        let v = c.validate().unwrap();
        let s = detect_setup_in(&v, None, None, Some("Hetzner"), true, Daily::default());
        assert_eq!(s.detected_mode, "home", "the mode chosen at setup stays");
        assert!(s.reason.contains("belongs to Hetzner, a data center"), "{}", s.reason);
        assert!(matches!(s.tier.as_deref(), Some("CLOUD_VM")), "{:?}", s.tier);
        // D159: in a data center "Show my country" is on until the holder
        // turns it off; at home it is off until they turn it on.
        let shown = |dc: bool, set: Option<bool>| {
            let mut c = c.clone();
            c.location.publish_country = set;
            settings_view(&c.validate().unwrap(), dc).publish_country
        };
        assert_eq!(s.settings.as_ref().and_then(|x| x.publish_country), Some(true));
        assert_eq!((shown(true, None), shown(true, Some(false))), (Some(true), Some(false)));
        assert_eq!((shown(false, None), shown(false, Some(true))), (Some(false), Some(true)));
        // Tor on: outside services are off unless the holder turns them on.
        assert_eq!(settings_view(&v, false).outside_lookup, Some(false));
        c.tor.enabled = Some(false);
        assert_eq!(settings_view(&c.validate().unwrap(), false).outside_lookup, Some(true));
    }

    /// A3 and A2's fallback: the machine detected from local signals; this
    /// build asks for no key password.
    #[test]
    fn the_setup_view_names_the_os_and_its_settings() {
        let mut c = node_api::Config::defaults(node_api::Mode::Home);
        c.format = node_api::config::CONFIG_FORMAT;
        let v = c.validate().unwrap();
        let s = detect_setup(&v);
        assert!(["macos", "windows", "linux"].contains(&s.os.as_str()));
        assert_eq!(s.detected_mode, "home");
        assert!(s.configurable.iter().any(|f| f == "tor_enabled"));
        assert_eq!(s.settings.unwrap().mode.as_deref(), Some("home"));
        let five = ["ACCEPTABLE", "GOOD", "GREAT", "RACK", "CLOUD_VM"];
        assert!(s.tier.as_deref().is_none_or(|t| five.contains(&t)), "{:?}", s.tier);
        // Set up in rack mode: a data-center tier.
        let mut c = node_api::Config::defaults(node_api::Mode::Rack);
        c.format = node_api::config::CONFIG_FORMAT;
        let s = detect_setup(&c.validate().unwrap());
        assert_eq!(s.detected_mode, "rack");
        assert!(matches!(s.tier.as_deref(), Some("RACK" | "CLOUD_VM")), "{:?}", s.tier);
    }

    /// Round 2: on Windows Welcome's machine row never showed (memory,
    /// free disk and device all null), and a home tier needs the memory.
    /// Every OS now gives memory and the data directory's free disk; a Pi
    /// and a Mac are named as their owners know them.
    #[test]
    fn the_setup_view_knows_the_machine_on_every_os() {
        let mut c = node_api::Config::defaults(node_api::Mode::Home);
        c.format = node_api::config::CONFIG_FORMAT;
        let v = c.validate().unwrap();
        let dir = std::env::temp_dir();
        let s = detect_setup_in(&v, Some(&dir), None, None, false, Daily::default());
        assert!(s.ram_gb.is_some_and(|g| g > 0), "{s:?}");
        assert!(s.disk_free_gb.is_some(), "{s:?}");
        assert!(s.tier.is_some(), "a home tier from cores and memory: {s:?}");
        assert_eq!(board_name("Raspberry Pi 5 Model B Rev 1.0 ").as_deref(), Some("Raspberry Pi 5"));
        assert_eq!(board_name("Raspberry Pi 4 Model B Rev 1.4").as_deref(), Some("Raspberry Pi 4"));
        assert_eq!(board_name("Some Other Board"), None);
        assert_eq!(mac_name("Macmini9,1").as_deref(), Some("Mac mini"));
        assert_eq!(mac_name("MacBookAir10,1").as_deref(), Some("MacBook Air"));
        assert_eq!(mac_name("MacBookPro18,3").as_deref(), Some("MacBook Pro"));
        assert_eq!(mac_name("Mac14,13").as_deref(), Some("Mac"));
        assert_eq!(mac_name("VMware7,1"), None);
    }

    /// rc.27: the setup view carries the daily memory peaks it is given
    /// (crate::memory), and the machine's memory in all, in MB; a node
    /// without them, or an older one, leaves them out, and a page reads an
    /// answer without them as none.
    #[test]
    fn the_setup_view_carries_the_daily_memory_peaks() {
        let mut c = node_api::Config::defaults(node_api::Mode::Rack);
        c.format = node_api::config::CONFIG_FORMAT;
        let v = c.validate().unwrap();
        let peaks = Daily { own_mb: Some(1915), used_mb: Some(3584), total_mb: Some(3891) };
        let s = detect_setup_in(&v, None, None, None, false, peaks);
        assert_eq!((s.mem_peak_mb, s.mem_used_peak_mb, s.mem_total_mb), (Some(1915), Some(3584), Some(3891)));
        let json = serde_json::to_value(&s).unwrap();
        let mb = |k: &str| json[k].as_u64().unwrap_or(0);
        assert_eq!((mb("mem_peak_mb"), mb("mem_used_peak_mb"), mb("mem_total_mb")), (1915, 3584, 3891));
        let none = detect_setup_in(&v, None, None, None, false, Daily::default());
        let mut json = serde_json::to_value(&none).unwrap();
        assert!(json.as_object().unwrap().keys().all(|k| !k.starts_with("mem_")), "{json}");
        // An older node's answer: no such fields.
        json.as_object_mut().unwrap().retain(|k, _| !k.starts_with("mem_"));
        let back: SetupView = serde_json::from_value(json).unwrap();
        assert_eq!((back.mem_peak_mb, back.mem_used_peak_mb, back.mem_total_mb), (None, None, None));
    }

    /// P53 §15.1 and D146: five tiers in two layers, guidance only.
    #[test]
    fn five_tiers_home_and_data_center() {
        use node_api::Mode::{Home, Rack};
        // Home, by the card's specs (memory a little under the round size
        // still counts).
        assert_eq!(tier_of(Home, false, Some(4), Some(8)), Some("ACCEPTABLE"), "a Raspberry Pi 5");
        assert_eq!(tier_of(Home, false, Some(2), Some(4)), Some("ACCEPTABLE"), "no minimum");
        assert_eq!(tier_of(Home, false, Some(4), Some(15)), Some("GOOD"), "a mini PC with 16 GB");
        assert_eq!(tier_of(Home, false, Some(8), Some(16)), Some("GOOD"));
        assert_eq!(tier_of(Home, false, Some(8), Some(31)), Some("GREAT"), "a home server with 32 GB");
        assert_eq!(tier_of(Home, false, Some(4), Some(64)), Some("GOOD"), "Great needs 8 cores");
        assert_eq!(tier_of(Home, false, Some(8), None), None, "memory unknown");
        // Data center: rack mode, bare metal or a cloud VM.
        assert_eq!(tier_of(Rack, false, Some(16), Some(64)), Some("RACK"));
        assert_eq!(tier_of(Rack, false, None, None), Some("RACK"));
        assert_eq!(tier_of(Rack, true, Some(4), Some(16)), Some("CLOUD_VM"));
        assert_eq!(tier_of(Home, true, Some(2), Some(8)), Some("CLOUD_VM"), "a cloud VM set up as home");
    }

    #[test]
    fn cloud_virtual_machines_by_their_firmware_strings() {
        assert!(cloud_vm("Amazon EC2\nm7g.large\nAmazon EC2\n"));
        assert!(cloud_vm("Google\nGoogle Compute Engine\nGoogle\n"));
        assert!(cloud_vm(
            "Microsoft Corporation\nVirtual Machine\nMicrosoft Corporation\n7783-7084-3265-9085-8269-3286-77\n"
        ));
        assert!(cloud_vm("Hetzner\nvServer\n"));
        assert!(cloud_vm("DigitalOcean\nDroplet\n"));
        assert!(cloud_vm("QEMU\nStandard PC\nSeaBIOS\nOracleCloud.com\n"));
        assert!(cloud_vm("OpenStack Foundation\nOpenStack Nova\n"));
        // Bare metal and a VM on one's own desktop are not.
        assert!(!cloud_vm("Dell Inc.\nPowerEdge R650\nDell Inc.\n"));
        assert!(!cloud_vm("innotek GmbH\nVirtualBox\ninnotek GmbH\n"));
        assert!(!cloud_vm("Microsoft Corporation\nVirtual Machine\nMicrosoft Corporation\n"));
        assert!(!cloud_vm(""));
        // rc.26: the provider in plain words, for `validator init --mode
        // auto`'s record and the page.
        assert_eq!(cloud_provider("Amazon EC2\nm7g.large\nAmazon EC2\n"), Some("Amazon EC2"));
        assert_eq!(cloud_provider("Google\nGoogle Compute Engine\nGoogle\n"), Some("Google Compute Engine"));
        assert_eq!(cloud_provider("Microsoft Corporation\n7783-7084-3265-9085-8269-3286-77"), Some("Microsoft Azure"));
        assert_eq!(cloud_provider("QEMU\nStandard PC\nSeaBIOS\nOracleCloud.com\n"), Some("Oracle Cloud"));
        assert_eq!(cloud_provider("Dell Inc.\nPowerEdge R650\n"), None);
        // OpenStack also runs private and home-lab clouds: named, offered
        // at home, never chosen by itself.
        let openstack = "OpenStack Foundation\nOpenStack Nova\n";
        assert_eq!(cloud_provider(openstack), Some("OpenStack"));
        assert_eq!(public_cloud(openstack), None);
        assert_eq!(public_cloud("Amazon EC2\nm7g.large\n"), Some("Amazon EC2"));
        assert_eq!(public_cloud("Hetzner\nvServer\n"), Some("Hetzner"));
        // rc.26: an older Xen-based EC2 type (t2, m4, c4, r4) names Amazon at
        // the end of its BIOS version only, as published logs show (t2:
        // 4.11.amazon; older: 4.2.amazon); not run on one here.
        let xen = "Xen\nHVM domU\nXen\n\nXen\n4.11.amazon\n";
        assert_eq!(public_cloud(xen), Some("Amazon EC2"));
        assert_eq!(public_cloud("Xen\nHVM domU\nXen\n\nXen\n4.2.amazon \n"), Some("Amazon EC2"));
        assert!(!cloud_vm("Xen\nHVM domU\nXen\n\nXen\n4.11.2\n"), "Xen on one's own machine is no cloud");
        // Only at a line's end: a free-form asset tag naming a host is none.
        assert!(!cloud_vm("Dell Inc.\nOptiPlex 7090\nx.amazon.com\nDell Inc.\n1.2.3\n"));
        let ec2_xen = |n: &str| match n {
            "SystemManufacturer" | "BIOSVendor" => Some("Xen".to_string()),
            "SystemProductName" => Some("HVM domU".to_string()),
            "BIOSVersion" => Some("4.11.amazon".to_string()),
            _ => None,
        };
        assert_eq!(cloud_provider(&windows_bios_strings(ec2_xen)), Some("Amazon EC2"), "Windows reads the version too");
    }

    /// rc.26: data-center mode chosen by itself, and the offer of it at
    /// home. `validator init --mode auto` chose rack mode on a cloud
    /// server's firmware and left its record: the page says so. At home on
    /// such firmware, or on an address the labels count as a data center's,
    /// the page offers the switch; nothing switches by itself, and an
    /// ordinary home has neither.
    #[test]
    fn the_setup_view_says_when_data_center_mode_was_chosen_by_itself_or_fits() {
        use node_api::status::{OFFER_BY_ADDRESS, OFFER_BY_CLOUD};
        let dir = std::env::temp_dir().join(format!("node-api-mode-auto-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let data = node_api::DataDir::new(&dir);
        let of = |mode: node_api::Mode| {
            let mut c = node_api::Config::defaults(mode);
            c.format = node_api::config::CONFIG_FORMAT;
            c.validate().unwrap()
        };
        let (home, rack) = (of(node_api::Mode::Home), of(node_api::Mode::Rack));
        // Chosen by itself: the record, in rack mode.
        std::fs::write(data.mode_auto(), "Amazon EC2\n").unwrap();
        assert_eq!(mode_auto_of(&data).as_deref(), Some("Amazon EC2"));
        let s = detect_setup_in(&rack, Some(&dir), Some("Amazon EC2"), Some("Amazon"), true, Daily::default());
        assert_eq!((s.detected_mode.as_str(), s.mode_auto.as_deref()), ("rack", Some("Amazon EC2")));
        assert_eq!(s.datacenter_offer, None, "no offer in rack mode");
        assert!(s.reason.contains("Chosen by itself") && s.reason.contains("Amazon EC2"), "{}", s.reason);
        assert_eq!(s.tier.as_deref(), Some("CLOUD_VM"));
        // A record read at home (a config edited by hand) says nothing.
        let s = detect_setup_in(&home, Some(&dir), None, None, false, Daily::default());
        assert_eq!((s.mode_auto, s.datacenter_offer), (None, None));
        // Rack mode the holder chose: no record, no note.
        std::fs::remove_file(data.mode_auto()).unwrap();
        let s = detect_setup_in(&rack, Some(&dir), Some("Amazon EC2"), None, false, Daily::default());
        assert_eq!((s.mode_auto, s.datacenter_offer), (None, None));
        assert!(s.reason.contains("a server connection"), "{}", s.reason);
        // A record that is empty, or only control characters, names no one.
        std::fs::write(data.mode_auto(), "\n").unwrap();
        assert_eq!(mode_auto_of(&data), None);
        std::fs::write(data.mode_auto(), format!("{}\u{7}\nsecond line\n", "x".repeat(80))).unwrap();
        assert_eq!(mode_auto_of(&data), Some("x".repeat(64)), "one line, at most 64 characters");
        // Home on a cloud server's firmware (set up before rc.26, or as home
        // by hand): offered, with the provider.
        let s = detect_setup_in(&home, Some(&dir), Some("Hetzner"), Some("Hetzner"), true, Daily::default());
        assert_eq!(s.detected_mode, "home", "the mode chosen at setup stays");
        let o = s.datacenter_offer.unwrap();
        assert_eq!((o.by.as_str(), o.provider.as_str()), (OFFER_BY_CLOUD, "Hetzner"));
        assert_eq!(s.mode_auto, None);
        assert!(s.reason.contains("--mode datacenter"), "{}", s.reason);
        // Home on a hosting company's address alone (a VPN's exit, or a
        // rented server whose firmware names no cloud): offered, never made.
        let s = detect_setup_in(&home, Some(&dir), None, Some("Hetzner"), true, Daily::default());
        let o = s.datacenter_offer.unwrap();
        assert_eq!((o.by.as_str(), o.provider.as_str()), (OFFER_BY_ADDRESS, "Hetzner"));
        assert_eq!(s.detected_mode, "home");
        // ...but not where the holder set the kind of place (the labels
        // don't count it as a data center).
        assert_eq!(
            detect_setup_in(&home, Some(&dir), None, Some("Hetzner"), false, Daily::default()).datacenter_offer,
            None
        );
        // An ordinary home: neither.
        let s = detect_setup_in(&home, Some(&dir), None, None, false, Daily::default());
        assert_eq!((&s.mode_auto, &s.datacenter_offer), (&None, &None));
        // An older page reads a newer node's view, and a newer page an
        // older node's: the fields are left out when empty and default.
        let json = serde_json::to_value(&s).unwrap();
        assert!(json.get("mode_auto").is_none() && json.get("datacenter_offer").is_none(), "{json}");
        let back: SetupView = serde_json::from_value(json).unwrap();
        assert_eq!(back, s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// rc.26: the holder's own choice of a mode through the page removes
    /// the record of one chosen by itself, whichever mode it is; any other
    /// change keeps it.
    #[test]
    fn a_mode_chosen_in_settings_removes_the_record_of_one_chosen_by_itself() {
        let dir = std::env::temp_dir().join(format!("node-api-mode-choice-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let data = node_api::DataDir::new(&dir);
        let mut rack = node_api::Config::defaults(node_api::Mode::Rack);
        rack.format = node_api::config::CONFIG_FORMAT;
        std::fs::write(data.config(), rack.to_toml()).unwrap();
        std::fs::write(data.mode_auto(), "Amazon EC2\n").unwrap();
        let name = ConfigPatch { name: Some("rack-01".into()), ..ConfigPatch::default() };
        configure(&data.config(), &name).unwrap();
        assert!(data.mode_auto().exists(), "another setting keeps it");
        // A mode the page refuses writes nothing and keeps it.
        let bad = ConfigPatch { mode: Some("castle".into()), ..ConfigPatch::default() };
        assert!(configure(&data.config(), &bad).is_err());
        assert!(data.mode_auto().exists());
        let to_home = ConfigPatch { mode: Some("home".into()), ..ConfigPatch::default() };
        let reply = configure(&data.config(), &to_home).unwrap();
        assert!(matches!(reply, ControlReply::Configured { restart: true, .. }), "from the next start: {reply:?}");
        assert_eq!(node_api::Config::load(&data.config()).unwrap().mode, node_api::Mode::Home);
        assert!(!data.mode_auto().exists(), "the holder chose");
        // The same mode chosen again, with no record left: nothing to remove.
        std::fs::write(data.mode_auto(), "Amazon EC2\n").unwrap();
        let keep = ConfigPatch { mode: Some("datacenter".into()), ..ConfigPatch::default() };
        configure(&data.config(), &keep).unwrap();
        assert!(!data.mode_auto().exists(), "chosen by the holder, even the same mode");
        configure(&data.config(), &keep).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// rc.26 (the re-judge): the page's switch of mode takes the new mode's
    /// Tor defaults. A data center with Tor turned off goes home with Tor
    /// on; a home with Tor for Ethereum turned on becomes a data center
    /// with Tor off instead of a refusal. A change that sets Tor too, or
    /// keeps the mode, keeps what it has.
    #[test]
    fn a_new_mode_takes_its_own_tor_defaults() {
        let dir = std::env::temp_dir().join(format!("node-api-mode-tor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let write = |mode: node_api::Mode, tor: Option<bool>, eth: Option<bool>| {
            let mut c = node_api::Config::defaults(mode);
            c.format = node_api::config::CONFIG_FORMAT;
            c.tor.enabled = tor;
            c.tor.ethereum = eth;
            std::fs::write(&path, c.to_toml()).unwrap();
        };
        let set = |mode: &str, tor: Option<bool>| {
            let patch = ConfigPatch { mode: Some(mode.into()), tor_enabled: tor, ..ConfigPatch::default() };
            configure(&path, &patch).unwrap();
            node_api::Config::load(&path).unwrap().validate().unwrap()
        };
        write(node_api::Mode::Rack, Some(false), None);
        let v = set("home", None);
        assert_eq!((v.config.mode, v.config.tor.enabled, v.tor), (node_api::Mode::Home, None, true), "home's Tor on");
        write(node_api::Mode::Home, Some(true), Some(true));
        let v = set("datacenter", None);
        assert_eq!(
            (v.config.tor.enabled, v.config.tor.ethereum, v.tor),
            (None, None, false),
            "a data center's Tor off"
        );
        // Set in the same change, or the same mode: kept.
        write(node_api::Mode::Rack, Some(false), None);
        assert_eq!(set("home", Some(false)).config.tor.enabled, Some(false));
        write(node_api::Mode::Rack, Some(true), None);
        let v = set("datacenter", None);
        assert_eq!((v.config.tor.enabled, v.tor), (Some(true), true), "the same mode keeps Tor on");
        // Tor for the release check and Arweave turned on at home (the third
        // judge): a data center with Tor off, not a refusal.
        let mut c = node_api::Config::defaults(node_api::Mode::Home);
        c.format = node_api::config::CONFIG_FORMAT;
        c.tor.fetches = Some(true);
        std::fs::write(&path, c.to_toml()).unwrap();
        let v = set("datacenter", None);
        assert_eq!((v.config.tor.fetches, v.tor_fetches, v.tor), (None, false, false));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// rc.26 (the third judge): the page offers a switch, or says a mode
    /// was chosen by itself with its way back, only where config.toml would
    /// take the switch; a setting of the one mode makes the other refuse.
    #[test]
    fn a_switch_config_toml_would_refuse_is_never_offered() {
        let of = |mode: node_api::Mode, edit: &dyn Fn(&mut node_api::Config)| {
            let mut c = node_api::Config::defaults(mode);
            c.format = node_api::config::CONFIG_FORMAT;
            edit(&mut c);
            c.validate().expect("valid as it is");
            switch_validates(&c)
        };
        assert!(of(node_api::Mode::Home, &|_| {}));
        assert!(of(node_api::Mode::Rack, &|_| {}));
        assert!(of(node_api::Mode::Home, &|c| c.tor.ethereum = Some(true)), "Tor's own settings follow the mode");
        assert!(of(node_api::Mode::Rack, &|c| c.tor.enabled = Some(false)));
        let bridge = "192.0.2.10:443 0123456789ABCDEF0123456789ABCDEF01234567".to_string();
        assert!(!of(node_api::Mode::Home, &|c| c.tor.bridges = vec![bridge.clone()]));
        assert!(!of(node_api::Mode::Home, &|c| c.p2p.bootstrap_service = true));
        assert!(!of(node_api::Mode::Rack, &|c| c.p2p.listen = vec!["/ip4/0.0.0.0/tcp/4001".into()]));
        assert!(!of(node_api::Mode::Rack, &|c| c.p2p.relay_service = true));
    }

    /// rc.26: the node's setup view keeps the note and the offer only while
    /// the config.toml it saves to would take the switch, read at each
    /// answer; one it can't read keeps neither.
    #[test]
    fn the_setup_view_drops_a_switch_config_toml_would_refuse() {
        use node_api::status::{DatacenterOffer, OFFER_BY_ADDRESS};
        let dir = std::env::temp_dir().join(format!("node-api-switch-takes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        let view = || {
            let mut c = node_api::Config::defaults(node_api::Mode::Home);
            c.format = node_api::config::CONFIG_FORMAT;
            let mut v = detect_setup(&c.validate().unwrap());
            v.mode_auto = Some("Amazon EC2".into());
            v.datacenter_offer = Some(DatacenterOffer { by: OFFER_BY_ADDRESS.into(), provider: "Hetzner".into() });
            v
        };
        let write = |edit: &dyn Fn(&mut node_api::Config)| {
            let mut c = node_api::Config::defaults(node_api::Mode::Home);
            c.format = node_api::config::CONFIG_FORMAT;
            edit(&mut c);
            std::fs::write(&path, c.to_toml()).unwrap();
        };
        write(&|_| {});
        let mut v = view();
        only_switches_it_takes(&mut v, &path);
        assert!(v.mode_auto.is_some() && v.datacenter_offer.is_some(), "a switch it takes: kept");
        write(&|c| c.p2p.bootstrap_service = true);
        let mut v = view();
        only_switches_it_takes(&mut v, &path);
        assert_eq!((v.mode_auto, v.datacenter_offer), (None, None), "a home Bootstrap: a data center refuses it");
        std::fs::write(&path, "not toml [").unwrap();
        let mut v = view();
        only_switches_it_takes(&mut v, &path);
        assert_eq!((v.mode_auto, v.datacenter_offer), (None, None), "unreadable: neither");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_draft_round_trips_to_its_grant() {
        let sk = keys::bls::SecretKey::from_ikm(&[1; 32]).unwrap();
        let secret = keys::keccak256(b"api test wallet");
        let account = keys::eip712::address_of_secret(&secret).unwrap();
        let rd = NetworkParams::devnet("api").unwrap().registry_domain;
        let d = GrantDraft {
            account: account.to_string(),
            auth_version: 2,
            ref_block_number: 10,
            ref_block_hash: h32(&[3; 32]),
            keys: vec![DraftKey {
                pubkey: h(&sk.public_key().to_bytes()),
                share: 1,
                pop: h(sk.sign_pop(&rd, &account).as_bytes()),
            }],
            typed_data: String::new(),
            digest: String::new(),
            submitted: None,
        };
        let unsigned = d.grant([0; 65]).unwrap();
        let sig = keys::eip712::sign(&secret, &unsigned.grant_hash(&rd)).unwrap();
        let g = d.grant(sig).unwrap();
        assert!(validate_grant(&g, &rd, true).is_ok());
        let json = serde_json::to_string(&d).unwrap();
        assert_eq!(serde_json::from_str::<GrantDraft>(&json).unwrap(), d);
    }

    /// The day of the tests' node.
    fn today() -> u32 {
        (crate::testnode::NOW / 86_400) as u32
    }

    /// `key` stopped on the test node, as a vote of it from another
    /// computer stops it.
    fn stop_key(t: &crate::testnode::TestNode, key: &B32, day: u32) {
        let shared = &t.node.shared;
        let mut core = shared.lock();
        crate::elsewhere::stop(shared, &mut core, *key, day, crate::elsewhere::Evidence::Vote, None);
        assert!(core.settings.key_elsewhere.contains_key(&h32(key)));
    }

    /// A holder's resume runs the chain's resume with the core lock
    /// released. That resume waits for the key's chain lock, here up to
    /// 10 s, as it does behind a stalled chain write. The driver's pass,
    /// which takes the core lock, ends meanwhile, and the resume then
    /// finishes: the stop file, the stop's settings and its alert go.
    #[test]
    fn a_resume_waiting_on_the_chain_lock_never_holds_the_daily_pass() {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};
        let sk = keys::bls::SecretKey::from_ikm(&[41; 32]).unwrap();
        let kid = sk.public_key().key_id();
        let t = crate::testnode::TestNode::new("resume-unlocked", vec![sk]);
        t.node.start().unwrap();
        stop_key(&t, &kid, today());
        let (began, has_begun) = mpsc::channel();
        let (let_go, wait) = mpsc::channel::<()>();
        let wait = std::sync::Mutex::new(wait);
        let signer = t.signer.clone();
        t.node.set_chain_resume(Arc::new(move |key| {
            let _ = began.send(());
            let _ = wait.lock().unwrap().recv_timeout(Duration::from_secs(10));
            node_api::Signer::resume_key(&*signer, key).map_err(|e| e.to_string())
        }));
        let api = t.node.status_api();
        let id = h32(&kid);
        let resume = std::thread::spawn(move || api.control(ControlCommand::ResumeKey { key_id: id }));
        has_begun.recv_timeout(Duration::from_secs(10)).expect("the chain's resume began");
        let start = Instant::now();
        t.node.tick().unwrap();
        let pass = start.elapsed();
        let _ = let_go.send(());
        let reply = resume.join().unwrap();
        // The resume waits 10 s: a pass well under that never waited on it.
        assert!(pass < Duration::from_secs(5), "the daily pass waited {pass:?} for the resume");
        assert!(matches!(reply, Ok(ControlReply::Ok)), "{reply:?}");
        let core = t.node.shared.lock();
        assert!(core.settings.key_elsewhere.is_empty(), "the stop's settings went");
        assert_eq!(core.alerts.level_of(crate::elsewhere::ALERT), None, "and its alert");
        drop(core);
        assert_eq!(node_api::Signer::key_stopped(&*t.signer, &kid).unwrap(), None, "and the stop file");
    }

    /// A stop that comes between the signer's resume and the settings'
    /// stands: its stop file, its settings and its alert stay, and the
    /// holder is told. The holder's second resume lifts it.
    #[test]
    fn a_stop_that_comes_while_the_key_resumes_stands() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};
        let sk = keys::bls::SecretKey::from_ikm(&[42; 32]).unwrap();
        let kid = sk.public_key().key_id();
        let t = crate::testnode::TestNode::new("resume-raced", vec![sk]);
        t.node.start().unwrap();
        stop_key(&t, &kid, today());
        // The chain's resume, then, the first time only, a stop for the
        // next day on a thread of its own, as the driver makes one with
        // the core lock. It is given 5 s: a resume that held the core lock
        // would hold it off until after the settings.
        let (signer, shared) = (t.signer.clone(), Arc::downgrade(&t.node.shared));
        let first = AtomicBool::new(true);
        t.node.set_chain_resume(Arc::new(move |key| {
            let through = node_api::Signer::resume_key(&*signer, key).map_err(|e| e.to_string())?;
            if first.swap(false, Ordering::SeqCst) {
                let (shared, key) = (shared.clone(), *key);
                let stopper = std::thread::spawn(move || {
                    let shared = shared.upgrade().unwrap();
                    let mut core = shared.lock();
                    let seen = crate::elsewhere::Evidence::Vote;
                    crate::elsewhere::stop(&shared, &mut core, key, today() + 1, seen, None);
                });
                let end = Instant::now() + Duration::from_secs(5);
                while !stopper.is_finished() && Instant::now() < end {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            Ok(through)
        }));
        let api = t.node.status_api();
        let reply = api.control(ControlCommand::ResumeKey { key_id: h32(&kid) });
        assert!(matches!(&reply, Err(ControlError::Refused(m)) if m.contains("stays stopped")), "{reply:?}");
        {
            let core = t.node.shared.lock();
            let entry = core.settings.key_elsewhere.get(&h32(&kid)).expect("the stop's settings stay");
            assert_eq!(entry.cycle_day, today() + 1);
            assert!(core.alerts.level_of(crate::elsewhere::ALERT).is_some(), "and its alert");
        }
        assert_eq!(node_api::Signer::key_stopped(&*t.signer, &kid).unwrap(), Some(today() + 1));
        let again = api.control(ControlCommand::ResumeKey { key_id: h32(&kid) });
        assert!(matches!(again, Ok(ControlReply::Ok)), "{again:?}");
        assert!(t.node.shared.lock().settings.key_elsewhere.is_empty());
        assert_eq!(node_api::Signer::key_stopped(&*t.signer, &kid).unwrap(), None);
    }

    /// Another key's days are known from the start of the unbroken run of
    /// days this node holds, ending at the newest: a day it was off breaks
    /// the run.
    #[test]
    fn a_keys_days_are_known_from_the_unbroken_run_ending_at_the_newest() {
        let set = |d: &[u32]| d.iter().copied().collect::<BTreeSet<u32>>();
        assert_eq!(unbroken_from(&set(&[])), None);
        assert_eq!(unbroken_from(&set(&[100])), Some(100));
        assert_eq!(unbroken_from(&set(&[90, 91, 92, 93, 94])), Some(90));
        assert_eq!(unbroken_from(&set(&[80, 81, 85, 86, 87])), Some(85), "off on 82-84");
    }
}
