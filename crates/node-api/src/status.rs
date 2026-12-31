//! The local API's JSON (ARCHITECTURE.md, "Local API"), and the cycle
//! record the node's Store keeps. Field names are the JSON's; hashes are
//! `0x` hex strings; times are protocol Unix seconds; TDH and weights are
//! JSON integers (below 2^53).
//!
//! | Route | Body |
//! | --- | --- |
//! | `GET /api/v1/status` | [`StatusSnapshot`] |
//! | `GET /api/v1/cycles?from=N&to=M` | `[CycleRecord]` (at most 64) |
//! | `GET /api/v1/cycles/{day}` | [`CycleDetail`] |
//! | `GET /api/v1/certificates/{day}` | `[CertificateView]`; `?format=ce` the CE bytes of the latest, `application/octet-stream` |
//! | `GET /api/v1/keys` | [`KeysView`] |
//! | `GET /api/v1/network` | [`NetworkView`] |
//! | `GET /api/v1/alerts` | `[Alert]` |
//! | `GET /api/v1/setup` | [`SetupView`] (UI-SPEC A3; 404 from a node that does not detect) |
//! | `GET /api/v1/account/{address}` | [`AccountView`] (UI-SPEC A4; its `tdh_state` says whether the node could check it yet) |
//! | `POST /api/v1/control` | [`ControlCommand`] in, [`ControlReply`] out (admin token or session, CSRF token) |
//!
//! The UI's additions (UI-SPEC §8.2, A2-A7) are additive: optional fields
//! with serde defaults, new commands and routes; [`STATUS_FORMAT`] stays 1.

use crate::types::{Alert, CycleState, DualRunReport, HistoryKind, KeyInfo, WaitReason};
use serde::{Deserialize, Serialize};

/// The JSON format version of every body here.
pub const STATUS_FORMAT: u32 = 1;

/// The cycle header as JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderView {
    /// N.
    pub cycle_day: u32,
    /// `t_N`.
    pub boundary: u64,
    /// `tdhRuleId`.
    pub tdh_rule_id: String,
    /// B_N.
    pub cutoff_number: u64,
    /// hash(B_N).
    pub cutoff_hash: String,
    /// ts(B_N).
    pub cutoff_timestamp: u64,
    /// `walletRoot`.
    pub wallet_root: String,
    /// Leaves in `walletRoot`.
    pub wallet_count: u32,
    /// Non-sink identities with a wallet record.
    pub identity_count: u32,
    /// Sum of identity TDH over non-sink identities.
    pub total_tdh: u64,
    /// `tokenRoot`.
    pub token_root: String,
    /// Leaves in `tokenRoot`.
    pub token_count: u32,
}

impl HeaderView {
    /// The JSON of a header.
    pub fn of(h: &crate::types::CycleHeader) -> Self {
        use crate::hex::h32;
        HeaderView {
            cycle_day: h.cycle_day,
            boundary: h.boundary,
            tdh_rule_id: h32(&h.tdh_rule_id),
            cutoff_number: h.cutoff_number,
            cutoff_hash: h32(&h.cutoff_hash),
            cutoff_timestamp: h.cutoff_timestamp,
            wallet_root: h32(&h.wallet_root),
            wallet_count: h.wallet_count,
            identity_count: h.identity_count,
            total_tdh: h.total_tdh,
            token_root: h32(&h.token_root),
            token_count: h.token_count,
        }
    }

    /// The header back from JSON.
    ///
    /// # Errors
    ///
    /// A malformed hash.
    pub fn header(&self) -> Result<crate::types::CycleHeader, String> {
        use crate::hex::parse32;
        Ok(crate::types::CycleHeader {
            cycle_day: self.cycle_day,
            boundary: self.boundary,
            tdh_rule_id: parse32(&self.tdh_rule_id)?,
            cutoff_number: self.cutoff_number,
            cutoff_hash: parse32(&self.cutoff_hash)?,
            cutoff_timestamp: self.cutoff_timestamp,
            wallet_root: parse32(&self.wallet_root)?,
            wallet_count: self.wallet_count,
            identity_count: self.identity_count,
            total_tdh: self.total_tdh,
            token_root: parse32(&self.token_root)?,
            token_count: self.token_count,
        })
    }
}

/// A cycle's window as this node applies it (P53 §10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowView {
    /// `t_N`.
    pub opens: u64,
    /// `close_D` (19:00 UTC of N, or of a later day D when late).
    pub closes: u64,
    /// `close_D + 30 min`.
    pub final_at: u64,
    /// `t_N + 7 days`.
    pub frozen_at: u64,
    /// Signed in a later day's window (P53 §10.2).
    pub late: bool,
}

/// What one of this node's keys did in a cycle (`KeyOutcome.outcome`). The
/// API sends it as `PENDING`, `SIGNED` or `NOT_SIGNED`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Outcome {
    /// Not decided yet.
    Pending,
    /// The key signed the cycle's root.
    Signed,
    /// The key did not sign; `reason` says why.
    NotSigned,
    /// A value a later release sends that this one does not know: read,
    /// never sent.
    #[serde(other)]
    Unknown,
}

/// What one of the node's keys did in a cycle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyOutcome {
    /// keyId.
    pub key_id: String,
    /// `SIGNED`, `NOT_SIGNED` or `PENDING`.
    pub outcome: Outcome,
    /// A P53 §13.2 code when not signed (`NOT_GRANTED`, `EXCLUDED`,
    /// `SIGNER_STATE`, `CLOCK`, or the cycle's own reason), or a local one
    /// ([`crate::types::Reason`]): `WINDOW_CLOSED` (off or asleep when the
    /// window closed), `BEHIND` (running but still catching up),
    /// `BEFORE_START` (before this data directory first ran),
    /// `BEFORE_HISTORY` (before this node held its history), `BEFORE_GRANT`
    /// (the key's authorization counts from a later cycle), `PAUSED`.
    pub reason: Option<String>,
    /// When it signed.
    pub signed_unix: Option<u64>,
    /// When its vote was published: as soon as it was signed, or once a
    /// peer took it.
    pub published_unix: Option<u64>,
    /// The vote's `grantHash`.
    pub grant_hash: Option<String>,
    /// Whether this node's latest certificate for the cycle includes it.
    pub in_certificate: bool,
}

/// Where a cycle's data came from (P53 §11.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceView {
    /// `OWN_NODE` or `VERIFIED`.
    pub class: String,
    /// `sourceText`.
    pub source_text: String,
    /// The servers that answered (names only).
    pub servers: Vec<String>,
    /// The light client's anchor the cycle was checked against.
    pub anchor_number: u64,
}

/// A certificate, summarized (P53 §7.4, §9.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateView {
    /// N.
    pub cycle_day: u32,
    /// `cycleRoot`.
    pub cycle_root: String,
    /// `STRONG`, `MAJORITY` or `WEAK`.
    pub level: String,
    /// `signedWeight`.
    pub signed_weight: u64,
    /// `W`.
    pub w: u64,
    /// Signed weight per class: OWN_NODE, VERIFIED.
    pub weight_own_node: u64,
    /// VERIFIED's.
    pub weight_verified: u64,
    /// `rawSignedTDH`.
    pub raw_signed_tdh: u64,
    /// `rawRegisteredTDH`.
    pub raw_registered_tdh: u64,
    /// `networkTDH`.
    pub network_tdh: u64,
    /// `signingAccounts`.
    pub signing_accounts: u32,
    /// `rosterCount`.
    pub roster_count: u32,
    /// `rosterRoot`.
    pub roster_root: String,
    /// `weightBasis`.
    pub weight_basis: String,
    /// The flags set: `CAP_INACTIVE`, `LATE`, `FINAL`, `SPLIT`.
    pub flags: Vec<String>,
    /// Excluded accounts listed.
    pub excluded_accounts: u32,
    /// Whether this node checked every aggregate itself (it always does
    /// before showing one).
    pub verified_here: bool,
    /// Whether the root is this node's own.
    pub ours: bool,
    /// Keys on the cycle's roster: the ring's n (UI-SPEC A6). 0 from an
    /// older build.
    #[serde(default)]
    pub key_count: u32,
    /// Keys whose votes the certificate aggregates: the ring's k (A6).
    #[serde(default)]
    pub signed_keys: u32,
    /// Accounts on the certificate's own roster: the M of "Accounts behind
    /// them, N of M" on any day's certificate page (merge round 5: only the
    /// network's current day had an M). 0 when this node does not hold
    /// that roster (a joiner's agreed day), or from an older build.
    #[serde(default)]
    pub roster_accounts: u32,
    /// The weight each account signed this root with, heaviest first: the
    /// filled arcs of the page's agreement meter. This node's own account
    /// is left out (see [`Self::own_weight`]). Empty when this node does not
    /// hold the certificate's roster, or from an older build.
    #[serde(default)]
    pub signer_weights: Vec<u64>,
    /// The weight each other account on the roster holds and did not sign
    /// this root with, heaviest first: the meter's grey arcs. With
    /// [`Self::signer_weights`] and [`Self::own_weight`] it adds up to `w`.
    #[serde(default)]
    pub unsigned_weights: Vec<u64>,
    /// This node's account's weight on the certificate's roster, when it is
    /// on it and this node holds the roster.
    #[serde(default)]
    pub own_weight: Option<u64>,
    /// The part of [`Self::own_weight`] that signed this root.
    #[serde(default)]
    pub own_signed: u64,
    /// 0 for a certificate this node checked. For one it could not check
    /// (no roster: its history is not here yet), the validators that sent
    /// it: what peers report, never shown as checked
    /// ([`NetworkView::reported`]).
    #[serde(default)]
    pub reported_by: u32,
    /// When this node first held this result's certificate at Strong
    /// (protocol time): the moment the day was agreed, as seen here, for
    /// the page's timeline. Kept across later certificates of the same
    /// root. `None` below Strong, for a certificate this node took whole
    /// (a joiner's agreed day, one it missed), or from an older build.
    #[serde(default)]
    pub strong_unix: Option<u64>,
}

/// An external comparison saved by an earlier release (P53 §12).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareView {
    /// `COMPARED`, `PENDING_LIVE`, `LIVE_GAP` or `SKIPPED`.
    pub status: String,
    /// Identity records compared.
    pub identities_compared: u32,
    /// Identity records differing.
    pub identities_differing: u32,
    /// Wallet records compared.
    pub wallets_compared: u32,
    /// Wallet records differing.
    pub wallets_differing: u32,
    /// Differences by class A, B, C, D.
    pub by_class: [u32; 4],
    /// Local and external total TDH, including sinks.
    pub totals: Option<(u64, u64)>,
    /// When it ran.
    pub compared_unix: Option<u64>,
    /// Why a `SKIPPED` comparison was not made, when the node let it go
    /// itself: [`SKIP_CATCH_UP`]. `None` for any other (the comparison off,
    /// no key, a schema pause, an upload not admitted) and any other status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<String>,
}

/// [`CompareView::skip_reason`] of a day whose records the node let go
/// while it worked out several days in a row, keeping those of the newest
/// two for their comparison (rc.26).
pub const SKIP_CATCH_UP: &str = "CATCH_UP";

/// One cycle as this node recorded it: the Store's record and the API's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycleRecord {
    /// [`STATUS_FORMAT`].
    pub format: u32,
    /// N.
    pub day: u32,
    /// The state.
    pub state: CycleState,
    /// While CLOSED: what the node waits for.
    pub waiting: Option<WaitReason>,
    /// A P53 §13.2 code when no key signed for a reason of the cycle's own,
    /// or a local one: `WINDOW_CLOSED`, `BEFORE_START`, `BEFORE_HISTORY`,
    /// `UNCHECKED`, `WAITING_WEIGHTS` ([`crate::types::Reason`]).
    pub not_signed: Option<String>,
    /// The window.
    pub window: WindowView,
    /// When B_N + 1 was finalized here.
    pub finalized_unix: Option<u64>,
    /// How the history was obtained.
    pub history_kind: Option<HistoryKind>,
    /// The header.
    pub header: Option<HeaderView>,
    /// `cycleRoot_N`.
    pub cycle_root: Option<String>,
    /// `historyRoot`.
    pub history_root: Option<String>,
    /// `historyCount`.
    pub history_count: Option<u64>,
    /// Where the data came from.
    pub source: Option<SourceView>,
    /// D125.
    pub dual_run: Option<DualRunReport>,
    /// Each key's outcome.
    pub keys: Vec<KeyOutcome>,
    /// This node's latest certificate for its own root (or the heaviest).
    pub certificate: Option<CertificateView>,
    /// Other roots' certificates (`SPLIT`).
    pub other_roots: Vec<CertificateView>,
    /// A comparison recorded before the upgrade, if present.
    pub compare: Option<CompareView>,
    /// Compute milliseconds.
    pub compute_millis: Option<u32>,
    /// When this node finished computing the day (protocol time), also on
    /// a day it held back: the time a page shows beside "computed" instead
    /// of "not known" (language round 3). `None` before it computed, and
    /// from an older build.
    #[serde(default)]
    pub computed_unix: Option<u64>,
    /// When this node's own computation of the day gave no result (protocol
    /// time): its TDH programs erred on the day's data. The record's
    /// `not_signed` and the reports say INPUT_INVALID then, as a server's
    /// answers that didn't pass the checks do; this field tells the two
    /// apart for the updater's probation alone, and goes on no report.
    /// `None` otherwise, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute_failed_unix: Option<u64>,
    /// When the record last changed.
    pub updated_unix: u64,
}

impl CycleRecord {
    /// A new record for an OPEN or CLOSED cycle.
    pub fn new(day: u32, state: CycleState, window: WindowView, now: u64) -> Self {
        CycleRecord {
            format: STATUS_FORMAT,
            day,
            state,
            waiting: None,
            not_signed: None,
            window,
            finalized_unix: None,
            history_kind: None,
            header: None,
            cycle_root: None,
            history_root: None,
            history_count: None,
            source: None,
            dual_run: None,
            keys: vec![],
            certificate: None,
            other_roots: vec![],
            compare: None,
            compute_millis: None,
            computed_unix: None,
            compute_failed_unix: None,
            updated_unix: now,
        }
    }
}

/// `GET /api/v1/cycles/{day}`: the record and what peers said.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycleDetail {
    /// The record.
    pub record: CycleRecord,
    /// Votes held for the cycle, by root: (root, keys, signed weight).
    pub votes_by_root: Vec<(String, u32, u64)>,
    /// CycleReports held: (keyId, status code, root).
    pub reports: Vec<(String, String, Option<String>)>,
    /// Every account on the roster this node holds for the day, this
    /// node's own included, heaviest first ([`crate::ring`]): for the
    /// certificate ring's popups. Empty when it holds no roster for it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<crate::ring::RingAccount>,
}

/// The network and the clock.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInfo {
    /// `mainnet` or `devnet`.
    pub kind: String,
    /// The chain ID.
    pub chain_id: String,
    /// NETWORK_ID.
    pub network_id: String,
    /// The topics' tag.
    pub topic_tag: String,
    /// The day signed TDH starts (the network D168): the first day of the
    /// chain after this one, or this chain's own first day when it started
    /// after another; on mainnet cycle 20765 on either chain. `None` on a
    /// network with one chain. The page says what happened to the days
    /// before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_tdh_from: Option<u32>,
}

impl NetworkInfo {
    /// [`NetworkInfo::signed_tdh_from`] of a network.
    pub fn signed_tdh_from(n: &crate::NetworkParams) -> Option<u32> {
        if n.chain >= 2 {
            Some(n.first_signed_day)
        } else {
            n.next_chain_from
        }
    }
}

/// The clock, as the node judges it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockView {
    /// `SYNCHRONIZED`, `OFF` or `UNKNOWN`.
    pub health: String,
    /// Reference minus local, when known.
    pub offset_secs: Option<i64>,
    /// Protocol seconds per real second.
    pub scale: u32,
}

/// The Ethereum side.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataView {
    /// The light client's latest finalized execution block.
    pub anchor_number: Option<u64>,
    /// Seconds since this node first saw a final block of that number (its
    /// own time is [`Self::anchor_block_unix`]).
    pub anchor_age_secs: Option<u64>,
    /// `FULL_CHECK`, `NETWORK_AGREED`, `REPLAY`, `UNCHECKED`, or `NONE` yet.
    pub history: String,
    /// Progress of a running full check or import, 0 to 1000 (per mille).
    pub history_progress_permille: Option<u32>,
    /// What the history mode depends on, in plain words ("waiting for two
    /// peers to serve the agreed history", "linking headers: 3.2 million of
    /// 12.8 million").
    pub history_note: Option<String>,
    /// The class this node would sign with now.
    pub class: Option<String>,
    /// Each server: name, role, healthy, through Tor.
    pub servers: Vec<ServerView>,
    /// While the node is not yet holding its history: the stage it is at,
    /// one of [`HISTORY_STAGES`], so a page can show how close the node is
    /// to signing without reading `history_note`. `None` once the history
    /// is held, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_stage: Option<String>,
    /// The machines that served this node the history it took from the
    /// network (D156), for transparency: where each is and which account
    /// runs it, where known. What the node took is checked against its
    /// history checkpoint, never decided by who served it. Empty when the
    /// node checked the history itself, or from an older build.
    #[serde(default)]
    pub history_sources: Vec<HistorySourceView>,
    /// [`Self::history_sources`] in a sentence or two: "History from 2
    /// machines (Tor, 192.0.0.0/16), both run by account 0x5eed…00ab. It
    /// matches this validator's history checkpoint, so that account could
    /// not change it."
    #[serde(default)]
    pub history_sources_note: Option<String>,
    /// While a joining node reads the Ethereum blocks after the agreed
    /// history ([`STAGE_BLOCKS`]) or a full check runs: the blocks read and
    /// the blocks to read, counted from where this pass started, and the
    /// time left at the rate measured (B82). `None` otherwise, and from an
    /// older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocks: Option<BlocksView>,
    /// While the node has not reached Ethereum yet (its light client has
    /// not started from the checkpoint): the servers it asked and when it
    /// tries again (B118). Each server's last answer is in
    /// [`Self::servers`]. `None` once it has, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connecting: Option<ConnectingView>,
    /// B145: while [`Self::history_stage`] is set, when this run of the
    /// node entered that stage, protocol time. `None` otherwise, and from
    /// an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_since_unix: Option<u64>,
    /// B145: while [`Self::history_stage`] is set, when its work last
    /// moved, protocol time: a block checked, a header read, a page of the
    /// history downloaded, the join's progress; the stage's start until
    /// then. A page says "last one 2 s ago" from it, so a slow step still
    /// shows it is alive. `None` otherwise, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moved_unix: Option<u64>,
    /// Whether this computer holds the network's history and has checked
    /// it: the one answer every screen and `validator status` read, from
    /// the same history state as [`NetworkView::history_held`]. While the
    /// history is imported or checked, [`Self::history`] already names its
    /// kind and this is still `false`. `None` from an older build: read it
    /// through [`StatusSnapshot::history_held`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_held: Option<bool>,
    /// While the history comes from the network and isn't held: how many
    /// validators serving the same history it needs, 1 with a history
    /// checkpoint, 2 without. `None` otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_peers_needed: Option<u32>,
    /// While [`Self::history_stage`] is [`STAGE_PEERS`]: the validators
    /// connected that the history waits on. `None` otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_peers_connected: Option<u32>,
    /// While [`Self::history_stage`] is [`STAGE_BEING_SIGNED`]: the cycle
    /// whose final certificate it waits for. `None` otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_waits_for_day: Option<u32>,
    /// The finalized block's own time (its beacon slot), protocol time;
    /// [`Self::anchor_age_secs`] counts from when this node first saw it.
    /// `None` before one, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_block_unix: Option<u64>,
    /// While the data source's checks fail: since when, and why in plain
    /// words. `None` while they answer, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failing: Option<FailingView>,
}

/// [`DataView::failing`]: the data source's checks have failed in a row.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailingView {
    /// The first failure of the row, protocol time.
    pub since_unix: u64,
    /// Why, in plain words, under 20 of them.
    pub words: String,
}

/// [`DataView::connecting`]: the node is still reaching Ethereum's beacon
/// servers, which it needs before it can read anything. It keeps trying:
/// after 30 s, 1 min, 2 min, then every 5 min.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectingView {
    /// When this run first asked, protocol time.
    pub since_unix: u64,
    /// Beacon servers asked so far.
    pub tried: u32,
    /// Beacon servers it can ask.
    pub of: u32,
    /// Rounds over the servers that ended without an answer.
    pub rounds: u32,
    /// When the next round starts, protocol time, while it waits; `None`
    /// while a round runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_try_unix: Option<u64>,
    /// How the last round ended, in the client's words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// Why the last round ended: `NOT_ASKED` (no server was asked),
    /// `NO_ANSWER` (none replied), `REFUSED` (servers replied, but none of
    /// their answers started it) or `CHECKPOINT` (the checkpoint no longer
    /// starts it: a newer one, or an update, is needed). `None` while the
    /// first round runs, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

/// [`DataView::blocks`]: a scan of Ethereum blocks under way.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocksView {
    /// Blocks read so far in this pass.
    pub read: u64,
    /// Blocks this pass reads: from where it started to the newest final
    /// block, which moves on about 7,200 blocks a day.
    pub total: u64,
    /// Seconds left at the rate measured over the last minutes; `None`
    /// until a rate is measured, and while `headers` counts (B101: the
    /// rate of reading blocks is not known before the first block is read).
    #[serde(default)]
    pub eta_secs: Option<u64>,
    /// While the scan links the block headers of this pass, before it reads
    /// any block: the headers linked so far, of `total` (B101: the count of
    /// blocks read stood at 0 for 7 to 13 minutes). `None` once they are
    /// linked, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<u64>,
}

/// One machine that served this node its history (D156), as this node saw
/// it when it joined.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistorySourceView {
    /// Its libp2p peer ID.
    pub peer_id: String,
    /// Where it is, never its address: its country when the IP database
    /// says, else the network its address is in (`192.0.0.0/16` for IPv4,
    /// a /32 for IPv6), "Tor, location unknown", "this machine or a local
    /// network", "through a relay" or "location unknown".
    pub location: String,
    /// [`SOURCE_SIGNER`]: one of its keys says it runs there and a wallet's
    /// newest authorization lists that key; [`SOURCE_RELAY`]: it named no
    /// account (it has no key authorized, or runs a release that does not
    /// say), so it is shown as a machine that only relays.
    pub role: String,
    /// The wallets whose authorizations list its keys, for a Signer: the
    /// account that runs it. Usually one.
    #[serde(default)]
    pub accounts: Vec<String>,
    /// rc.8: one of 6529's built-in Bootstraps, by its peer ID in the
    /// release's own list (`p2p.bootstrap`). Marked when the status is
    /// read, from the release running now; `false` from an older build.
    #[serde(default)]
    pub built_in: bool,
}

/// [`HistorySourceView::role`]: a machine whose key names its account.
pub const SOURCE_SIGNER: &str = "SIGNER";
/// [`HistorySourceView::role`]: a machine that named no account.
pub const SOURCE_RELAY: &str = "RELAY";

/// The machines that served a joining node its history, kept across
/// restarts (D156).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistorySources {
    /// The cycle whose history the node took.
    pub cycle_day: u32,
    /// The history was checked against a history checkpoint (always on
    /// mainnet). Without one (a test network that sets none) it was what
    /// most of the peers asked served.
    pub checkpoint: bool,
    /// The machines, in the order asked.
    pub machines: Vec<HistorySourceView>,
}

/// [`DataView::history_stage`]: too few peers are connected or answered
/// (one with a history checkpoint, two without).
pub const STAGE_PEERS: &str = "PEERS";
/// [`DataView::history_stage`]: no peer holds a certificate yet; the
/// history comes from the network's first one once it is final.
pub const STAGE_FIRST_CERTIFICATE: &str = "FIRST_CERTIFICATE";
/// [`DataView::history_stage`]: the network's newest certificate is still
/// being signed; the history comes from it once it is final.
pub const STAGE_BEING_SIGNED: &str = "BEING_SIGNED";
/// [`DataView::history_stage`]: asking peers for the newest day they agree
/// on, or waiting to ask again.
pub const STAGE_ASKING: &str = "ASKING";
/// [`DataView::history_stage`]: the network agreed on a day; downloading
/// its history from peers.
pub const STAGE_DOWNLOADING: &str = "DOWNLOADING";
/// [`DataView::history_stage`]: checking the download against what the
/// network agreed on, and taking the signers of the days before it.
pub const STAGE_CHECKING: &str = "CHECKING";
/// [`DataView::history_stage`]: rebuilding the agreed day from the
/// history, to get the same result as the network.
pub const STAGE_REBUILDING: &str = "REBUILDING";
/// [`DataView::history_stage`]: checking the Ethereum blocks after the
/// agreed history.
pub const STAGE_BLOCKS: &str = "BLOCKS";
/// [`DataView::history_stage`]: checking the whole history against
/// Ethereum (a full check, from the node's own Ethereum node).
pub const STAGE_FULL_CHECK: &str = "FULL_CHECK";
/// Every [`DataView::history_stage`], in the order a node passes them.
pub const HISTORY_STAGES: [&str; 9] = [
    STAGE_PEERS,
    STAGE_FIRST_CERTIFICATE,
    STAGE_BEING_SIGNED,
    STAGE_ASKING,
    STAGE_DOWNLOADING,
    STAGE_CHECKING,
    STAGE_BLOCKS,
    STAGE_REBUILDING,
    STAGE_FULL_CHECK,
];

/// One data server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerView {
    /// Its name.
    pub name: String,
    /// `execution`, `beacon`, `archive`, `own-execution`, `own-beacon`.
    pub role: String,
    /// Whether its last answers passed the checks.
    pub healthy: bool,
    /// Whether calls go through Tor.
    pub via_tor: bool,
    /// The last error, in plain words.
    pub last_error: Option<String>,
    /// How its recent answers went: [`SERVER_OK`], [`SERVER_SLOW`],
    /// [`SERVER_FAILING`], [`SERVER_TOR_REFUSED`] or [`SERVER_NOT_ASKED`].
    /// Empty from an older build (then `healthy` alone says it).
    #[serde(default)]
    pub state: String,
}

/// [`ServerView::state`]: its recent answers passed.
pub const SERVER_OK: &str = "OK";
/// [`ServerView::state`]: it timed out, or asked this node to slow down.
pub const SERVER_SLOW: &str = "SLOW";
/// [`ServerView::state`]: it failed a request or a check.
pub const SERVER_FAILING: &str = "FAILING";
/// [`ServerView::state`]: it turns calls away that come through Tor
/// (HTTP 401 or 403 over Tor).
pub const SERVER_TOR_REFUSED: &str = "TOR_REFUSED";
/// [`ServerView::state`]: not asked anything yet.
pub const SERVER_NOT_ASKED: &str = "NOT_ASKED";

/// What this node's daily reports say about where it runs (P53 §15.3):
/// the labels the node computed from `[location]` and the detected
/// country, the same values its CycleReports carry. The page and the CLI
/// show these, never a guess.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocationView {
    /// The continent: `AFRICA`, `ANTARCTICA`, `ASIA`, `EUROPE`,
    /// `NORTH_AMERICA`, `OCEANIA` or `SOUTH_AMERICA`, published unless
    /// `continent_published` is false. `None`: no country is known, so
    /// there is none.
    pub continent: Option<String>,
    /// The kind of place: `home`, `office`, `rack`, `off-grid` or `sea`,
    /// published unless `continent_published` is false.
    pub infrastructure: Option<String>,
    /// The reports carry the continent and the kind of place
    /// (`[location] publish_continent`, "Show my continent"). False: they
    /// carry neither, and `continent` and `infrastructure` are this
    /// machine's own label. An older node, which always published them,
    /// sends no such field.
    #[serde(default = "published_by_default")]
    pub continent_published: bool,
    /// The country the continent is read from (ISO 3166-1 alpha-2), when
    /// one is known. It leaves this machine only when `country_published`;
    /// a caller that is not signed in reads it only then.
    pub country: Option<String>,
    /// Where `country` came from: [`COUNTRY_CONFIGURED`] or
    /// [`COUNTRY_DETECTED`].
    pub country_source: Option<String>,
    /// The reports carry the country (`publish_country`, with a country
    /// known).
    pub country_published: bool,
    /// The published state (ISO 3166-2), with `publish_state`.
    #[serde(default)]
    pub state: Option<String>,
    /// The published metro area, with `publish_metro`.
    #[serde(default)]
    pub metro: Option<String>,
    /// The provider whose data center this machine's public address
    /// belongs to ("Amazon", "Hetzner": `node::labels::provider_name`),
    /// when the bundled IP data says so: the kind of place is then `rack`
    /// unless `[location] infrastructure` says otherwise. Never published.
    #[serde(default)]
    pub hosting: Option<String>,
    /// Where in that provider's network this machine is: the city and the
    /// provider's region code, from the providers' own address lists
    /// (`geo::CloudRegions`), in a data center only (B78). Never published:
    /// for this machine's pages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// The labels come from the bundled IP data (DB-IP Lite, CC BY 4.0):
    /// the page credits it ("IP data by DB-IP").
    #[serde(default)]
    pub ip_data: bool,
    /// Why this machine found no country, once its search ended without
    /// one and none is configured: [`NOT_FOUND_NO_IP_DATA`],
    /// [`NOT_FOUND_NO_ADDRESS`], [`NOT_FOUND_NO_ADDRESS_OUTSIDE`] or
    /// [`NOT_FOUND_NOT_IN_DATA`]. `None` while it searches, and once a
    /// country is known. Settings says why, and what the holder can do.
    #[serde(default)]
    pub not_found: Option<String>,
}

/// [`LocationView::not_found`]: this build has no IP data (a build from
/// source, without `geo/`).
pub const NOT_FOUND_NO_IP_DATA: &str = "NO_IP_DATA";
/// [`LocationView::not_found`]: neither this machine's interfaces nor its
/// router gave a public address, and no outside service was asked (Tor on,
/// or `[location] outside_lookup = false`).
pub const NOT_FOUND_NO_ADDRESS: &str = "NO_ADDRESS";
/// [`LocationView::not_found`]: outside services were asked too, and no
/// two of them agreed on a public address.
pub const NOT_FOUND_NO_ADDRESS_OUTSIDE: &str = "NO_ADDRESS_OUTSIDE";
/// [`LocationView::not_found`]: the IP data names no country for the
/// public address.
pub const NOT_FOUND_NOT_IN_DATA: &str = "NOT_IN_DATA";

fn published_by_default() -> bool {
    true
}

impl Default for LocationView {
    /// No label known, and the continent published once there is one, as
    /// a node with the default `[location]` does.
    fn default() -> Self {
        LocationView {
            continent: None,
            infrastructure: None,
            continent_published: true,
            country: None,
            country_source: None,
            country_published: false,
            state: None,
            metro: None,
            hosting: None,
            region: None,
            ip_data: false,
            not_found: None,
        }
    }
}

/// [`LocationView::country_source`]: `[location] country` in config.toml.
pub const COUNTRY_CONFIGURED: &str = "CONFIGURED";
/// [`LocationView::country_source`]: looked up on this machine (D126).
pub const COUNTRY_DETECTED: &str = "DETECTED";

/// Tor's warning in `net.warnings` once every way it tried failed (node-net
/// `sm::view`, the ladder). The node leaves it out while peers are carried
/// through Tor ([`crate::display::tor_use_with_peers`]).
pub const TOR_LADDER_WARNING: &str =
    "Tor could not connect by any way it tried, so peers are out of reach until it does; it tries again by itself";
/// Tor's warning in `net.warnings` while blocked with the holder's own
/// bridges (node-net `sm::view`); left out as [`TOR_LADDER_WARNING`] is.
pub const TOR_PLAIN_WARNING: &str = "Tor cannot connect, so peers are out of reach until it does: configure \
                                     tor.bridges, or p2p.relays (which see this machine's IP address)";

/// Tor.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorView {
    /// Configured on.
    pub enabled: bool,
    /// `OFF`, `BOOTSTRAPPING`, `READY`, `BLOCKED` (bridges or relays in use
    /// or needed).
    pub state: String,
    /// Arti's progress text.
    pub progress: Option<String>,
    /// Bridges configured.
    pub bridges: u32,
    /// Remote Ethereum servers through Tor.
    pub ethereum: bool,
    /// Remote downloads through Tor.
    pub fetches: bool,
    /// The node's own onion service, when it runs one (`p2p.onion`).
    /// Absent in a status written by an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onion: Option<OnionView>,
    /// When this run started trying to connect, protocol time (B118).
    /// `None` with Tor off, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_unix: Option<u64>,
    /// Arti's bootstrap, 0 to 100, while it connects. `None` with Tor off,
    /// once it is `READY`, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    /// While `BLOCKED`: [`TOR_TIMEOUT`], [`TOR_REFUSED`], [`TOR_TLS`] or
    /// [`TOR_OTHER`]. `BLOCKED` comes once a way into Tor failed on this
    /// network (Tor's relays after 75 s at the soonest, later while Arti's
    /// percentage keeps moving), after [`TOR_BLOCKED_AFTER_SECS`] without
    /// the bridge ladder, or [`TOR_BLOCKED_AFTER_SECS`] into a loss after
    /// `READY`; it stays until a way connects or the computer moves to
    /// another network. Tor keeps trying after that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Arti's own words for what holds it up, while it is not `READY`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Each way in this round, in the order the bridge ladder takes them
    /// (B119): `relays` (Tor's ordinary relays), then the built-in bridges
    /// by transport (`webtunnel` when the list has lines, `obfs4` and
    /// `snowflake` tried at once), the way remembered for this network
    /// first; or the one row `configured` (the bridges in `tor.bridges`,
    /// which take precedence: no ladder). While a bridge is tried after a
    /// way failed, [`Self::state`] is `BLOCKED`; once one connects,
    /// `READY` with [`Self::via`]. Empty with Tor off, and from an older
    /// build.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attempts: Vec<TorAttempt>,
    /// Once every way failed, when it starts them again. `None` while it
    /// keeps trying the one it is on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_try_unix: Option<u64>,
    /// `OFFLINE` (no internet connection) or `PORTAL` (the network wants a
    /// browser sign-in first), when the node can tell; `None` otherwise.
    /// The bridge ladder waits while it is set, trying no bridge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_state: Option<String>,
    /// While `READY`: the way it connected by, [`WAY_RELAYS`], `webtunnel`,
    /// `obfs4`, `snowflake` or [`WAY_CONFIGURED`] (the bridge ladder,
    /// B119). `None` from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// At home with Tor on: `true` while the node connects without Tor on
    /// the network the computer is on now, because its holder chose so for
    /// that network ([`ControlCommand::ConnectWithoutTor`]; never by
    /// itself); `false` while it uses Tor there. The state is then `OFF`.
    /// Absent where the choice does not apply (a rack, Tor off) and from
    /// an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub without_tor_here: Option<bool>,
    /// `[tor] always_bridge` (Always use a bridge). `None` with Tor off,
    /// and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub always_bridge: Option<bool>,
    /// `[tor] bridge_service`: the bridge ladder may ask the Tor Project's
    /// bridge service. `None` with Tor off, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_service: Option<bool>,
    /// Tor goes out through a proxy (`[tor] proxy`, as the holder set it;
    /// a change from Settings is in effect at once). `None` with Tor off,
    /// and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<bool>,
    /// The proxy Tor goes through now, `scheme://IP:port`
    /// ([`crate::proxy::check`]). `None` without one, and from an older
    /// build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_url: Option<String>,
    /// While Tor is not `READY` and goes through a proxy: `false` when the
    /// proxy refuses the connection or does not answer within 5 s (the
    /// program that runs it may be closed), `true` when it answers. `None`
    /// otherwise, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_answers: Option<bool>,
    /// This computer's own proxy setting, as Tor would use it
    /// (`http://127.0.0.1:7890`, `socks5://127.0.0.1:7891`;
    /// [`crate::proxy`]): macOS's network settings, the Internet Options of
    /// the person signed in to Windows (which the app sends), or the
    /// environment. Tor goes through it only once the holder chooses so
    /// (`[tor] proxy`); never by itself. `None` with Tor off, without one,
    /// with one Tor can't use (a host name, a PAC script, a user name), and
    /// from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_proxy: Option<String>,
    /// The Tor report ([`crate::diagnose`]), made by itself once Tor has
    /// not connected for [`crate::diagnose::TOR_REPORT_AFTER_SECS`] (the
    /// page offers it with Copy; Report a problem carries it). `None`
    /// otherwise: `GET /api/v1/diagnose/tor` makes one on demand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<TorReport>,
    /// While Tor is not `READY` after it was on this network: when it
    /// stopped carrying traffic, protocol time. Kept through the new round
    /// that starts 10 minutes later (at once when nothing has gone through
    /// Tor for 5 minutes, or the computer just woke), until Tor is `READY`
    /// again, the computer moves to another network, or a way in fails
    /// after the loss (with the holder's own bridges, at once when stale).
    /// `None` otherwise, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost_since_unix: Option<u64>,
    /// `true` while this home validator's peers go through the relays in
    /// `p2p.relays` (they see its IP address) because Tor did not connect
    /// in time at the start; until it restarts. `None` otherwise, and from
    /// an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relays_fallback: Option<bool>,
    /// What Tor is doing for this computer now, the one value every screen
    /// and `validator status` read ([`crate::display::tor_use_with_peers`],
    /// written by [`crate::display::fill`] only). `None` from an older
    /// build: read it through [`StatusSnapshot::tor_use`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#use: Option<crate::display::TorUse>,
    /// Tor works, but no known validator's onion address answers through
    /// it: since when, and the node's own Tor restarts. Absent otherwise,
    /// and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onion_trouble: Option<OnionTrouble>,
}

impl TorView {
    /// [`Self::state`] typed; `None` for a word this release does not know
    /// (a status from a later one).
    pub fn tor_state(&self) -> Option<TorState> {
        TorState::parse(&self.state)
    }
}

/// [`TorView::state`]'s four values, typed. The status keeps the string,
/// so an app or CLI of another release reads it; Rust compares through
/// this.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TorState {
    /// Tor off in the settings, or not used on this network as the holder
    /// chose, or a host without Tor.
    Off,
    /// Connecting, or a loss after `READY` less than 90 s old.
    Bootstrapping,
    /// Tor carries traffic.
    Ready,
    /// A way in failed on this network and none connected since, or a loss
    /// after `READY` lasted 90 s, or the relay fallback.
    Blocked,
}

impl TorState {
    /// The status's word: `OFF`, `BOOTSTRAPPING`, `READY`, `BLOCKED`.
    pub fn as_str(self) -> &'static str {
        match self {
            TorState::Off => "OFF",
            TorState::Bootstrapping => "BOOTSTRAPPING",
            TorState::Ready => "READY",
            TorState::Blocked => "BLOCKED",
        }
    }

    /// The state a status word names; an empty one is `OFF` (as the status
    /// says it); any other word is `None`.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "OFF" | "" => Some(TorState::Off),
            "BOOTSTRAPPING" => Some(TorState::Bootstrapping),
            "READY" => Some(TorState::Ready),
            "BLOCKED" => Some(TorState::Blocked),
            _ => None,
        }
    }
}

/// A Tor report: what this computer tried to reach Tor, how far each way
/// got, the Ethereum servers asked through it, the clock, the system and
/// the release, in plain text a holder can copy and paste
/// ([`crate::diagnose::tor_text`]). It holds no IP address, bridge line,
/// onion or account address, URL or host name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorReport {
    /// When it was made, protocol time.
    pub made_unix: u64,
    /// Made by itself (Tor not connected for ten minutes), not asked for.
    pub automatic: bool,
    /// The report.
    pub text: String,
}

/// [`TorView::attempts`]: one way into Tor and how it went.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorAttempt {
    /// `relays`, `configured` (the holder's bridges), `webtunnel`,
    /// `obfs4`, `snowflake`.
    pub way: String,
    /// `waiting`, `trying`, `failed` or `connected`.
    pub state: String,
    /// Once failed: as [`TorView::reason`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// When it began, protocol time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_unix: Option<u64>,
    /// When it connected or was given up, protocol time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_unix: Option<u64>,
    /// Once failed: what happened, in a few words ("timed out", "refused,
    /// or reset during the handshake"), never a guessed cause.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// This way connected on this network last time, so it is tried first
    /// (and Tor's relays are not tried on a network remembered as blocking
    /// them).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub remembered: bool,
    /// A bridge way: its bridges tried this round.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub tried: u32,
    /// Of those, the bridges that answered: the bridge program reached
    /// them and finished the transport's handshake.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub answered: u32,
    /// The highest bootstrap percentage Tor reached through this way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    /// What Tor said held it up when it was given up: `OFFLINE` (no relay
    /// or bridge reached), `FILTERING` (connections opened, then their
    /// handshakes failed), `CLOCK` (the relays say the clock is off) or
    /// `OTHER`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stuck: Option<String>,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// Seconds without a Tor connection after which [`TorView::state`] says
/// `BLOCKED` (B118: about a minute and a half, then the page says why).
pub const TOR_BLOCKED_AFTER_SECS: u64 = 90;
/// [`TorView::reason`]: no connection to a relay got through in time.
pub const TOR_TIMEOUT: &str = "TIMEOUT";
/// [`TorView::reason`]: connections were refused or reset.
pub const TOR_REFUSED: &str = "REFUSED";
/// [`TorView::reason`]: connections opened, then their encryption failed
/// (something on the network reads or blocks encrypted connections).
pub const TOR_TLS: &str = "TLS";
/// [`TorView::reason`]: anything else (a wrong clock, a directory that
/// would not download).
pub const TOR_OTHER: &str = "OTHER";
/// [`TorAttempt::way`]: Tor's ordinary relays.
pub const WAY_RELAYS: &str = "relays";
/// [`TorAttempt::way`]: the bridges the holder put in `tor.bridges`.
pub const WAY_CONFIGURED: &str = "configured";
/// [`TorAttempt::way`]: the built-in bridges, by transport (B119).
pub const WAY_WEBTUNNEL: &str = "webtunnel";
/// [`TorAttempt::way`]: obfs4.
pub const WAY_OBFS4: &str = "obfs4";
/// [`TorAttempt::way`]: Snowflake.
pub const WAY_SNOWFLAKE: &str = "snowflake";

/// The health of the node's own onion service: Arti's state, the last probe
/// of it from outside (a connection to its own address through a circuit of
/// its own, as a peer makes one), and what the node did about trouble.
/// Times are protocol time.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnionView {
    /// Its address, `/onion3/<address>:<port>`.
    pub address: String,
    /// Arti's state: `RUNNING`, `DEGRADED_REACHABLE`, `BOOTSTRAPPING`,
    /// `DEGRADED_UNREACHABLE`, `RECOVERING`, `BROKEN`, `SHUTDOWN`, or
    /// `REBUILDING` while the node rebuilds it.
    pub state: String,
    /// Arti's most severe current problem, in words.
    pub problem: Option<String>,
    /// Whether peers can reach it, as far as the node can tell: false from
    /// a failed probe (or, with no recent probe, a state Arti does not
    /// count as reachable) until a probe connects.
    pub reachable: bool,
    /// Since when it has not been, if it is not.
    pub unreachable_since_unix: Option<u64>,
    /// When the last probe ended.
    pub last_probe_unix: Option<u64>,
    /// Whether it connected.
    pub last_probe_ok: Option<bool>,
    /// How long it took to connect, milliseconds.
    pub last_probe_ms: Option<u64>,
    /// Why it failed.
    pub last_probe_error: Option<String>,
    /// Times the node rebuilt the service, with the same keys, since it
    /// started.
    pub rebuilds: u32,
    /// Times it restarted its Tor client for it.
    pub tor_restarts: u32,
    /// The last of those, in words, and when.
    pub last_action: Option<String>,
    /// When the last action was taken.
    pub last_action_unix: Option<u64>,
}

/// `net.alone`: while no other validator is connected, since when and what
/// the dials met (the redial plan's cause, T12).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alone {
    /// Since when (Unix seconds).
    pub since_unix: u64,
    /// `TOR_NOT_READY`, `ASLEEP`, `NOT_FOUND`, `REFUSED`, `OTHER_NETWORK`,
    /// `TIMEOUT`, `ONIONS_ONLY` (Tor works, but no known validator's onion
    /// address answers through it), or `UNKNOWN` (a mix, or nothing yet).
    pub cause: String,
    /// For `ASLEEP`: how long the computer was asleep, in minutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asleep_minutes: Option<u64>,
}

/// `tor.onion_trouble`: Tor works, but no known validator's onion address
/// answers through it. Where the node restarts its Tor connection for this,
/// it does so on a doubling clock (T12).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnionTrouble {
    /// Since when every known validator's onion address has failed through
    /// this Tor connection (Unix seconds).
    pub since_unix: u64,
    /// The Tor connection restarts in this spell with no peer: each a new
    /// Tor client that took over (a restart that failed keeps the old one
    /// and isn't counted).
    pub restarts: u32,
    /// Whether the node restarts its Tor connection itself for this. Not
    /// where its onion service's watcher owns Tor restarts (a Bootstrap, a
    /// rack's onion service): there the connect machine never restarts it.
    #[serde(default)]
    pub restarts_tor: bool,
    /// This spell's last restart (Unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_restart_unix: Option<u64>,
    /// The connect machine's next restart, not before this (Unix seconds):
    /// the earliest time, not a promise; absent once it has passed. Its
    /// record lasts a day, so it can come from an earlier spell's restarts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_offer_unix: Option<u64>,
}

/// The peer-to-peer side.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetView {
    /// `home` or `rack`.
    pub mode: String,
    /// Connected peers.
    pub peers: u32,
    /// Peers in the votes topic's mesh, and the direct peers that take
    /// votes (`[p2p] direct_peers`: a sentry's validators, a validator's
    /// sentries), which get every vote outside the mesh. A validator behind
    /// sentries that lists them has no mesh and counts them here.
    pub mesh_peers: u32,
    /// What this node announces: onion and public addresses only, never a
    /// private one at home.
    pub announced: Vec<String>,
    /// Warnings ("the relays see this machine's IP address").
    pub warnings: Vec<String>,
    /// This node's libp2p peer ID, once its host started: what other
    /// operators put in `p2p.bootstrap` (`.../p2p/<peer id>`). Absent in a
    /// status written by an older build.
    #[serde(default)]
    pub peer_id: Option<String>,
    /// Connected peers counted by the agent string each sent in identify
    /// ([`count_peer_agents`]): most first, at most [`MAX_PEER_AGENTS`]
    /// strings. A peer that has not identified yet, or sent a rarer string,
    /// is not counted here: `peers` minus the sum. Self-reported and
    /// unsigned, for counting releases only. Absent when empty, and from
    /// an older build.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peer_agents: Vec<PeerAgents>,
    /// Peers connected to a home's onion host (the peer-to-peer release:
    /// the host that takes other validators' connections and relays their
    /// messages; `peers` counts the session host's). 0 without one, and
    /// from an older build.
    #[serde(default)]
    pub onion_host_peers: u32,
    /// The onion host's peer ID while it runs: the stable identity other
    /// validators know the home's onion address by. For this computer's
    /// own pages only: reports and anything else that leaves the computer
    /// leave it out. Absent without one, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onion_host_peer_id: Option<String>,
    /// A home Bootstrap ("Help new validators find the network",
    /// `p2p.bootstrap_service`): its one host sends its own votes as they
    /// are, not padded, so its page says they show the account. Absent
    /// when off, and from an older build.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bootstrap_service: bool,
    /// Hide which blocks are mine (`[tor] hide_block_turns`, as the running
    /// network hosts read it at their launch): at a home over Tor, the
    /// session host sends a block-sized message every slot, so its page
    /// says its blocks, as its votes, can't be told from padding by their
    /// size or count. Absent when off, and from an older build.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hide_block_turns: bool,
    /// Of this validator's own blocks since the first start with Hide which
    /// blocks are mine on (kept across starts, dropped at a start with it
    /// off), those that went out without padding all the same (a block too
    /// late for its slot's message, one no peer took, or one sent where the
    /// padding isn't in force, as at a Bootstrap or off Tor): each
    /// showed a turn, so the page no longer says its blocks don't show the
    /// account. 0 without, and from an older build.
    #[serde(default)]
    pub turns_shown: u64,
    /// When the validator saw the last of `turns_shown`, Unix seconds; 0 for
    /// none. 0 with `turns_shown` 1: its record couldn't be read, and counts
    /// as one so the page claims nothing it can't back.
    #[serde(default)]
    pub turns_shown_last_unix: u64,
    /// Signed peer records this validator holds for its address book (the
    /// peer-to-peer release: a home's onion host, a rack or a devnet node).
    /// A count only. 0 without them, and from an older build.
    #[serde(default)]
    pub peer_records: u32,
    /// Gossip's health on this node's hosts ([`GossipView`]). All zero
    /// from an older build.
    #[serde(default)]
    pub gossip: GossipView,
    /// The hosts' closed connections by cause ([`CloseView`], 0.28.1). All
    /// zero from an older build.
    #[serde(default)]
    pub closes: CloseView,
    /// While no other validator is connected: since when, and why. Absent
    /// while one is, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alone: Option<Alone>,
}

/// [`NetView::closes`]: the connections this node's hosts saw close since
/// each started, by why (a host rebuilt starts afresh; a home's two hosts
/// are summed), and the unix second of the last close, `None` before any.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CloseView {
    /// Closed by this node: a ping limit, failed sync requests, no
    /// identify in time, a peer on another network, a disconnect, a ban,
    /// gossip's stream-attempt cap or a refusal of gossip.
    pub here: u64,
    /// Ended from the other side: the peer closed it, or the path to it
    /// ended (a Tor circuit that closed); a reset or a broken pipe too.
    pub by_peer: u64,
    /// Another I/O error.
    pub io_error: u64,
    /// Nothing kept it open for the host's idle time.
    pub idle: u64,
    /// When the last one closed.
    pub last_unix: Option<u64>,
}

impl CloseView {
    /// `other`'s counts added to these, and the later last second (a
    /// home's two hosts).
    pub fn add(&mut self, other: &CloseView) {
        self.here += other.here;
        self.by_peer += other.by_peer;
        self.io_error += other.io_error;
        self.idle += other.idle;
        self.last_unix = self.last_unix.max(other.last_unix);
    }
}

/// [`NetView::gossip`]: what went wrong with gossip on this node's hosts
/// since each started (a host rebuilt starts afresh; a home's two hosts are
/// summed). Each count goes with the unix second it last grew, `None`
/// while it is 0.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GossipView {
    /// Connections whose gossip went off at gossipsub's stream-attempt cap
    /// on their inbound side, each then closed so that a redial starts
    /// afresh.
    pub disabled_inbound: u64,
    /// The same on the outbound side.
    pub disabled_outbound: u64,
    /// When one of those last did.
    pub last_disabled_unix: Option<u64>,
    /// Inbound gossip streams dropped because an RPC on one was over a
    /// decode limit: its frame, its publish count or its control bytes.
    pub decode_limit_errors: u64,
    /// When one last was.
    pub last_decode_limit_error_unix: Option<u64>,
    /// Inbound gossip streams dropped for another read error: an RPC that
    /// isn't protobuf, or the stream failing under it.
    pub other_read_errors: u64,
    /// When one last was.
    pub last_other_read_error_unix: Option<u64>,
    /// Connections that refused gossipsub (an older peer's at its
    /// stream-attempt cap refuses so too).
    pub not_supported: u64,
    /// When one last did.
    pub last_not_supported_unix: Option<u64>,
    /// Connections closed because their peer refused gossipsub while it
    /// listed gossipsub in identify, at most one a peer in 10 minutes.
    pub refusal_closes: u64,
    /// When one last was.
    pub last_refusal_close_unix: Option<u64>,
    /// Messages to peers dropped: the peer's gossip queue was full, or a
    /// publish waited in it past gossipsub's 5 s timeout.
    pub queue_full_drops: u64,
    /// When one last was.
    pub last_queue_full_unix: Option<u64>,
}

impl GossipView {
    /// `other`'s counts added to these, and the later of each last second
    /// (a home's two hosts).
    pub fn add(&mut self, other: &GossipView) {
        fn later(a: &mut Option<u64>, b: Option<u64>) {
            *a = (*a).max(b);
        }
        self.disabled_inbound += other.disabled_inbound;
        self.disabled_outbound += other.disabled_outbound;
        later(&mut self.last_disabled_unix, other.last_disabled_unix);
        self.decode_limit_errors += other.decode_limit_errors;
        later(&mut self.last_decode_limit_error_unix, other.last_decode_limit_error_unix);
        self.other_read_errors += other.other_read_errors;
        later(&mut self.last_other_read_error_unix, other.last_other_read_error_unix);
        self.not_supported += other.not_supported;
        later(&mut self.last_not_supported_unix, other.last_not_supported_unix);
        self.refusal_closes += other.refusal_closes;
        later(&mut self.last_refusal_close_unix, other.last_refusal_close_unix);
        self.queue_full_drops += other.queue_full_drops;
        later(&mut self.last_queue_full_unix, other.last_queue_full_unix);
    }
}

/// [`NetView::peer_agents`]: the connected peers that sent one agent
/// string.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerAgents {
    /// The string, cut to 64 printable ASCII characters (`?` for any
    /// other): `6529-validator/<release>` from 0.1.0-rc.9 on,
    /// `6529-validator` alone from earlier releases, anything at all from
    /// other software.
    pub agent: String,
    /// How many peers sent it.
    pub peers: u32,
}

/// The most agent strings [`NetView::peer_agents`] lists: peers choose
/// their own, so a node with many peers could otherwise list hundreds.
pub const MAX_PEER_AGENTS: usize = 32;

/// Counts `agents`, one per connected peer, for [`NetView::peer_agents`]:
/// most peers first, then by the string; the [`MAX_PEER_AGENTS`] most
/// common only.
pub fn count_peer_agents<S: AsRef<str>>(agents: impl IntoIterator<Item = S>) -> Vec<PeerAgents> {
    let mut counts: std::collections::BTreeMap<String, u32> = std::collections::BTreeMap::new();
    for a in agents {
        *counts.entry(a.as_ref().to_string()).or_default() += 1;
    }
    let mut out: Vec<PeerAgents> = counts.into_iter().map(|(agent, peers)| PeerAgents { agent, peers }).collect();
    // Stable: equal counts stay in the string's order.
    out.sort_by_key(|a| std::cmp::Reverse(a.peers));
    out.truncate(MAX_PEER_AGENTS);
    out
}

/// A key and its standing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyView {
    /// The key.
    pub key: KeyInfo,
    /// The account whose resolved grant lists it for today, if any.
    pub granted_for: Option<String>,
    /// Its share in that grant.
    pub share: Option<u16>,
    /// Its slice of the account's counted weight on today's roster.
    pub weight: Option<u64>,
    /// The account is excluded until this cycle.
    pub excluded_until: Option<u32>,
    /// The highest cycle its signer state records.
    pub last_signed_day: Option<u32>,
    /// Days signed in a row up to the latest closed window. The page never
    /// shows it (no streaks, UI-SPEC §2.6).
    pub streak_days: u32,
    /// Where the key stands with its authorization, one answer for the API,
    /// the CLI and the page: [`STANDING_AUTHORIZED`] (it counts today),
    /// [`STANDING_LATER`] (authorized; it counts from `counts_from_day`),
    /// [`STANDING_NOT_COUNTED`] (its authorization's day has come, but
    /// today's roster does not count it: the account holds no TDH, or a
    /// newer grant from another of its wallets wins), [`STANDING_REMOVED`]
    /// (its wallet's newest authorization no longer lists it),
    /// [`STANDING_ENDED`] (that authorization lists no key at all),
    /// [`STANDING_NONE`] (no authorization lists it). Empty from an older
    /// build.
    #[serde(default)]
    pub standing: String,
    /// The first cycle the authorization behind `standing` counts in: the
    /// same day as that grant's [`GrantView::effective_from_day`] and the
    /// `effective_from_day` its submission answered.
    #[serde(default)]
    pub counts_from_day: Option<u32>,
    /// Whether `counts_from_day` is settled: the cutoff blocks this node
    /// knows fix it, so it can no longer come a day earlier (the node's
    /// `GrantDay::certain`). `None` with no authorization, or from an older
    /// build.
    #[serde(default)]
    pub counts_from_settled: Option<bool>,
    /// The wallet that signed that authorization.
    #[serde(default)]
    pub authorized_by: Option<String>,
    /// Its `authVersion`.
    #[serde(default)]
    pub auth_version: Option<u64>,
    /// The first cycle the key signed, kept across restarts and pruning:
    /// "counts since Mon 19 Oct, first signed Thu 22 Oct". A key that
    /// counts from day one can still first sign later (it had no history
    /// yet, or was off). `None` until it signs.
    #[serde(default)]
    pub first_signed_day: Option<u32>,
    /// rc.26: [`Self::first_signed_day`] is the key's first signature, by
    /// the rule Network's members use ([`MemberMachine::first_signed_sure`]):
    /// this node knows every day before it from the first an authorization
    /// listed the key, else from the network's first day. `false`: it may
    /// have signed before (on another computer, or while this node's record
    /// didn't reach), and the page says "on or before". Always sent, so
    /// Keys tells `false` from a node that doesn't say.
    #[serde(default)]
    pub first_signed_sure: bool,
    /// Final certificates that hold this key's signature, kept across
    /// restarts and pruning ([`StatusSnapshot::record`] counts every key's).
    #[serde(default)]
    pub certificates: u32,
    /// The first cycle of the earliest authorization that has listed this
    /// key without a break up to today (B90): its wallet's authorizations
    /// this node holds, newest back, as long as each lists the key. A key
    /// in #2 and #3 has signed since #2's day, though #3 is the newest and
    /// counts from a later one. Never after a day the key signed. `None`
    /// with no authorization, or from an older build.
    #[serde(default)]
    pub listed_since_day: Option<u32>,
    /// Whether [`Self::listed_since_day`] is settled: that authorization's
    /// day is settled, and it is the wallet's first or the one before it is
    /// held here and doesn't list the key. Unsettled, the day is the latest
    /// it can be. `None` with [`Self::listed_since_day`].
    #[serde(default)]
    pub listed_since_settled: Option<bool>,
    /// rc.7: this node stopped signing with the key because it saw the key
    /// sign on another machine (ARCHITECTURE.md §4.1); `None` while it
    /// signs, and from an older build. It stays until the holder resumes
    /// the key (`ControlCommand::ResumeKey`, `validator resume --key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elsewhere: Option<KeyElsewhereView>,
    /// rc.10: why the key's authorization, in force today, isn't on
    /// today's list of signers, and from which day it counts when that is
    /// known. `None` when it counts today, when no authorization in force
    /// lists it, before today's list is known, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_note: Option<AuthorizationNote>,
    /// rc.26: the wallets that left this computer's account
    /// ([`AccountView::departed`]) and whose authorizations still list this
    /// key, the newest listing first. Empty from an older build.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub departed_wallets: Vec<String>,
    /// rc.26: only such wallets list the key; the account's authorization
    /// doesn't. It can't count for the account again, and the page offers
    /// to retire it (`ControlCommand::RetireKey`). The node raises no daily
    /// note about it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub departed_only: bool,
    /// rc.26: an authorization held here listed the key, and the
    /// authorization of none of this computer's accounts lists it now
    /// (replaced by a newer one, or listed only by wallets that left). It
    /// can't count for the account again without a new authorization: the
    /// node raises no daily note about it, and the page offers to retire it
    /// once it no longer counts.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unlisted: bool,
    /// rc.26: the wallet whose authorization counts this key on today's list
    /// for an account this computer doesn't know: not its account, and
    /// holding none of the wallets whose authorizations were submitted here.
    /// A warning only; signing goes on as before. `None` otherwise, before
    /// any authorization was submitted here, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_account: Option<String>,
    /// rc.26: the key counts on today's list, or, before that is resolved
    /// (a day's first minutes, a source held, a restart), on the newest
    /// resolved day's, for any account; true too while no list is resolved
    /// (a restart): Keys offers Retire only for a key that doesn't. Always
    /// sent.
    #[serde(default)]
    pub counted_lately: bool,
    /// rc.26: why no list counts the key though an authorization lists it,
    /// on that same list: [`UNCOUNTABLE_POOLED`] (two or more accounts'
    /// authorizations list it, so it counts for none) or
    /// [`UNCOUNTABLE_BARRED`] (barred for its account). Signing again
    /// doesn't help: a new key does. `None` otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncountable: Option<String>,
    /// 0.31.7, the family pack: the account this key serves, by the address
    /// the status names it by, where this computer's keys serve two or more
    /// accounts (the node's `account::key_accounts`: today's list, else the
    /// newest grant listing it, else its possession proof). `None` with one
    /// account, for a key in none yet, and from an older build: then every
    /// key is the one account's ([`crate::display::current_key`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

/// [`KeyView::uncountable`]: two or more accounts' authorizations list it.
pub const UNCOUNTABLE_POOLED: &str = "POOLED";
/// [`KeyView::uncountable`]: barred for the account whose authorization
/// lists it.
pub const UNCOUNTABLE_BARRED: &str = "BARRED";

/// [`KeyView::authorization_note`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationNote {
    /// [`NOTE_JOINED_AFTER_CUTOFF`], [`NOTE_NOT_IN_ACCOUNT`],
    /// [`NOTE_ACCOUNT_FULL`] or [`NOTE_REPLACED`].
    pub why: String,
    /// The wallet that signed the authorization.
    pub wallet: String,
    /// The first day it counts, when known ([`NOTE_JOINED_AFTER_CUTOFF`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counts_from_day: Option<u32>,
    /// The day whose TDH today's list of signers is weighed with: that
    /// day's cutoff is the last one before today's list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cutoff_day: Option<u32>,
    /// [`NOTE_ACCOUNT_FULL`]: the wallets the account already has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_wallets: Option<u32>,
    /// Whether the newest TDH day this node has groups wallets by the 6529
    /// chain's identities (tdh-v1.5, from the identity switch's day on, P26
    /// 6.0) rather than by 6529.io's consolidations (tdh-v1.4): every note's
    /// "account" is then the holder's identity on the chain. An older node
    /// says nothing: false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_identity: bool,
    /// [`NOTE_NOT_IN_ACCOUNT`] and [`NOTE_ACCOUNT_FULL`]: the most wallets
    /// that day's grouping puts in one account: 4 for a consolidation
    /// (tdh-v1.4), the chain's maxWalletsPerIdentity for an identity. An
    /// older node: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_wallets: Option<u32>,
}

/// [`AuthorizationNote::why`]: the wallet joined its account (or the
/// account got TDH) after the cutoff today's list is weighed from; the
/// authorization counts from the next day's list, which is weighed with
/// the TDH it is in.
pub const NOTE_JOINED_AFTER_CUTOFF: &str = "JOINED_AFTER_CUTOFF";
/// [`AuthorizationNote::why`]: the wallet holds no TDH on the newest day
/// this node has: it is in no account, or one with none. Another wallet of
/// the account must sign. On a day grouped by 6529.io's consolidations,
/// the consolidation may not be complete yet (each of its wallets must
/// register it with every other, both ways). On a day grouped by the
/// chain's identities ([`AuthorizationNote::by_identity`]), the wallet may
/// not be in the holder's identity, may have joined it after that day's
/// cutoff (it counts once the next day's TDH is in), or the identity holds
/// none: the node can't tell which.
pub const NOTE_NOT_IN_ACCOUNT: &str = "NOT_IN_ACCOUNT";
/// [`AuthorizationNote::why`]: as [`NOTE_NOT_IN_ACCOUNT`], and the account
/// this computer's other authorizations sign for already holds the most
/// wallets that day's grouping allows ([`AuthorizationNote::max_wallets`]:
/// 4 for a consolidation, the chain's maxWalletsPerIdentity for an
/// identity), so this wallet can't join it.
pub const NOTE_ACCOUNT_FULL: &str = "ACCOUNT_FULL";
/// [`AuthorizationNote::why`]: the wallet's account held TDH for today's
/// list, but its authorization in force doesn't list the key: another
/// wallet of the account signed a newer one without it, or another account
/// lists the same key.
pub const NOTE_REPLACED: &str = "REPLACED";

/// [`KeyElsewhereView::evidence`]: a vote of the key for a day this
/// machine never signed.
pub const ELSEWHERE_VOTE: &str = "VOTE";
/// [`KeyElsewhereView::evidence`]: a second, different vote of the key for
/// a day it signed (the double vote happened).
pub const ELSEWHERE_SECOND_VOTE: &str = "SECOND_VOTE";
/// [`KeyElsewhereView::evidence`]: a certificate with the key's signature
/// for a day this machine never signed.
pub const ELSEWHERE_CERTIFICATE: &str = "CERTIFICATE";
/// [`KeyElsewhereView::evidence`]: another machine's statement that the
/// key runs on it (D156).
pub const ELSEWHERE_PEER: &str = "PEER";
/// [`KeyElsewhereView::evidence`]: this node stopped the key earlier, and
/// the reason was not kept (its settings were lost or could not be read).
pub const ELSEWHERE_STOPPED: &str = "STOPPED";

/// [`KeyView::elsewhere`]: why this node stopped signing with a key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyElsewhereView {
    /// What showed it: [`ELSEWHERE_VOTE`], [`ELSEWHERE_SECOND_VOTE`],
    /// [`ELSEWHERE_CERTIFICATE`] or [`ELSEWHERE_PEER`]; [`ELSEWHERE_STOPPED`]
    /// when this node stopped it earlier and the reason was not kept.
    pub evidence: String,
    /// The highest day the key was seen signing elsewhere (for
    /// [`ELSEWHERE_PEER`], the day it was seen). A resume keeps this day
    /// and every one before it unsigned here.
    pub cycle_day: u32,
    /// When this node first saw it (protocol time).
    pub since_unix: u64,
    /// [`ELSEWHERE_PEER`]: the other machine's peer ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    /// Where the stop stands, read at each status: [`STOP_STOPPING`] while
    /// a chain signature of the key may still be under way (no new one
    /// starts), [`STOP_STOPPED`] once none is. Never saved; `None` from an
    /// older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop: Option<String>,
}

/// [`KeyElsewhereView::stop`]: the stop is written, so no signature of the
/// key starts, and a chain signature already past its check may finish.
pub const STOP_STOPPING: &str = "stopping";
/// [`KeyElsewhereView::stop`]: and none is under way.
pub const STOP_STOPPED: &str = "stopped";

/// [`KeysView::account_keys`]: another computer's key of this node's
/// account, as this node knows it from the authorizations, certificates
/// and daily reports it holds (B90).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountKeyView {
    /// Its keyId (`0x`, 32 bytes).
    pub key_id: String,
    /// Its public key (`0x`, 48 bytes).
    pub pubkey: String,
    /// Where it stands today, as [`KeyView::standing`] names it.
    pub standing: String,
    /// The first cycle the authorization behind `standing` counts in, as
    /// [`KeyView::counts_from_day`].
    #[serde(default)]
    pub counts_from_day: Option<u32>,
    /// As [`KeyView::listed_since_day`].
    #[serde(default)]
    pub listed_since_day: Option<u32>,
    /// As [`KeyView::listed_since_settled`].
    #[serde(default)]
    pub listed_since_settled: Option<bool>,
    /// The first day of the unbroken run of days whose signers this node
    /// knows (from the day's FINAL certificate it holds or checked, with its
    /// roster, or its record of who signed), the run that ends at
    /// [`Self::days_to`]: a day of the run that is not in
    /// [`Self::signed_days`] was not signed. A day after `days_to` is not
    /// known (rc.26: a node off until yesterday knows none of those days
    /// yet). `None` while it knows no day's signers: a joiner without its
    /// history and nothing checked yet. The page then says the days show
    /// later, never "no signing days".
    #[serde(default)]
    pub days_from: Option<u32>,
    /// rc.26: the newest day whose signers this node knows, the end of the
    /// run that starts at [`Self::days_from`]. `None` from a node before
    /// rc.26, or while it knows none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_to: Option<u32>,
    /// The cycles this node knows the key signed: its signature in the
    /// day's FINAL certificate (rc.26: never a partial certificate's, nor
    /// the key's own report that it signed), kept for 45 days, oldest
    /// first, the last 45 at most. From [`Self::days_from`] to
    /// [`Self::days_to`], every day is known; a day outside them may be
    /// listed too.
    #[serde(default)]
    pub signed_days: Vec<u32>,
    /// What the key's newest daily report says about where its computer
    /// runs (P53 §7.5 tier-1 labels, D159): the report the Network page's
    /// members show ([`MemberMachine::report`], rc.26), or the checkpoint
    /// chain's, whichever is newer. `None` while this node holds no report
    /// of the key.
    #[serde(default)]
    pub place: Option<PlaceView>,
    /// rc.26: where it runs when this node reaches it directly at a hosting
    /// provider's address, in the Network page's words for it
    /// ([`MemberMachine::place`]: "Frankfurt (europe-west3) · data center ·
    /// Google"). `None` for any other machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_place: Option<String>,
    /// 0.31.7, the family pack: the account of this computer whose key it is,
    /// by the address the status names that account by, where this
    /// computer's keys serve two or more accounts ([`KeyView::account`]).
    /// `None` with one account, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
}

/// [`AccountKeyView::place`]: where a computer runs, as its own daily
/// report declares it. No provider and no address: reports carry neither.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaceView {
    /// The cycle of the report it comes from.
    pub cycle_day: u32,
    /// The kind of place, as reports name it (`Home`, `Office`, `Rack`,
    /// `OffGrid`, `Sea`), when published.
    #[serde(default)]
    pub infrastructure: Option<String>,
    /// The continent, as reports name it (`Europe`, `NorthAmerica`, ...),
    /// when published.
    #[serde(default)]
    pub continent: Option<String>,
    /// The country, ISO 3166-1 alpha-2, when published (a data center's by
    /// default, D159).
    #[serde(default)]
    pub country: Option<String>,
}

/// [`KeyView::standing`]: the key counts today.
pub const STANDING_AUTHORIZED: &str = "AUTHORIZED";
/// [`KeyView::standing`]: authorized; it counts from a later cycle,
/// `counts_from_day` (a grant counts from the first cycle whose cutoff
/// block is at or after its reference block).
pub const STANDING_LATER: &str = "AUTHORIZED_LATER";
/// [`KeyView::standing`]: the authorization's day has come, but today's
/// roster does not count the key.
pub const STANDING_NOT_COUNTED: &str = "NOT_COUNTED";
/// [`KeyView::standing`]: a newer authorization of its wallet dropped it
/// for other keys.
pub const STANDING_REMOVED: &str = "REMOVED";
/// [`KeyView::standing`]: its wallet's newest authorization, in effect,
/// lists no keys: the holder stopped validating (round 3: Today said "This
/// key is no longer in your authorization" beside Leave's "Thank you for
/// validating.").
pub const STANDING_ENDED: &str = "ENDED";
/// [`KeyView::standing`]: no authorization lists the key.
pub const STANDING_NONE: &str = "NONE";

/// `GET /api/v1/keys`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeysView {
    /// The node's keys.
    pub keys: Vec<KeyView>,
    /// Grants drafted here and their state: `DRAFT`, `SUBMITTED`,
    /// `EFFECTIVE` (refBlock at or below today's B_N), `SUPERSEDED`,
    /// `VOIDED`.
    pub grants: Vec<GrantView>,
    /// The other keys of this node's account (B90): every key its newest
    /// authorization lists, and every key the authorization counting today
    /// lists, this node's own left out. Empty from an older build.
    #[serde(default)]
    pub account_keys: Vec<AccountKeyView>,
}

/// A grant this node drafted or holds for its keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantView {
    /// The signing wallet.
    pub account: String,
    /// `authVersion`.
    pub auth_version: u64,
    /// `grantHash`, once signed.
    pub grant_hash: Option<String>,
    /// `refBlockNumber`.
    pub ref_block_number: u64,
    /// keyIds and shares.
    pub keys: Vec<(String, u16)>,
    /// `DRAFT`, `SUBMITTED`, `EFFECTIVE`, `SUPERSEDED` or `VOIDED` (two
    /// different grants of the wallet carry its authVersion, so neither
    /// counts).
    pub state: String,
    /// The first cycle it counts in (UI-SPEC A7): the first cycle whose
    /// cutoff block is at or after its reference block (P53 §5.3). Worked
    /// out once and kept, so it does not move from day to day; the node's
    /// answer to `submit_grant` and `KeyView.counts_from_day` give the same
    /// day. `None` for a draft.
    #[serde(default)]
    pub effective_from_day: Option<u32>,
    /// Whether `effective_from_day` is settled
    /// ([`KeyView::counts_from_settled`]). `None` for a draft, or from an
    /// older build.
    #[serde(default)]
    pub effective_from_settled: Option<bool>,
    /// Peers it was sent to (UI-SPEC A7), for a grant submitted here: the
    /// peers connected when the node last published it, `Some(0)` while no
    /// peer has had it (the node sends it again as soon as one connects).
    /// `None` for a grant that came from the network, or a draft.
    #[serde(default)]
    pub seen_by: Option<u32>,
    /// When this node first held the signed grant (protocol time): the
    /// moment it was authorized here. `None` for a draft, or a grant that
    /// came from the network.
    #[serde(default)]
    pub received_unix: Option<u64>,
    /// The keys and accounts authorized for the day after this node first
    /// held the grant, as it counted them then ([`NetworkView::next_keys`],
    /// [`NetworkView::next_accounts`] at that moment, this grant included),
    /// kept with the grant so the moment it was accepted reads the same on
    /// every later visit (round 5: the peak, opened again two days on, said
    /// "one of the first 6 accounts" of a day five accounts signed). `None`
    /// for a draft, a grant from the network, or one held by an older build;
    /// `accounts_when_held` also while this node had no weights to count
    /// accounts with.
    #[serde(default)]
    pub keys_when_held: Option<u32>,
    /// See [`Self::keys_when_held`].
    #[serde(default)]
    pub accounts_when_held: Option<u32>,
    /// The public key (`0x`, 48 bytes) of each of [`Self::keys`], in the
    /// same order: the page shows each key's code (its last 4 bytes) and
    /// keeps a key of another computer by its keyId. Empty from an older
    /// build.
    #[serde(default)]
    pub pubkeys: Vec<String>,
}

/// One account of [`NetworkView::next_members`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextMember {
    /// The wallet whose authorization lists the keys (`0x`, 40 hex digits).
    pub wallet: String,
    /// Its keys on the next day's roster.
    pub keys: u32,
    /// Its TDH, as computed for the next day's weights.
    pub tdh: u64,
}

/// `GET /api/v1/network`: the roster and agreement as this node sees them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkView {
    /// Today's cycle.
    pub cycle_day: u32,
    /// Accounts on today's roster.
    pub accounts: u32,
    /// Keys on today's roster.
    pub keys: u32,
    /// W.
    pub w: u64,
    /// Parties of the water-fill, and whether the cap is active.
    pub parties: u32,
    /// `CAP_INACTIVE` below six parties.
    pub cap_inactive: bool,
    /// Certificates of recent cycles, newest first.
    pub recent: Vec<CertificateView>,
    /// Continents of today's signers, from their CycleReports (tier 1).
    pub continents: Vec<(String, u32)>,
    /// The kinds of place today's signers run in, as their CycleReports
    /// declare them (`Home`, `Office`, `Rack`, `OffGrid`, `Sea`), counted
    /// as [`Self::continents`] are. Empty from an older build.
    #[serde(default)]
    pub places: Vec<(String, u32)>,
    /// Keys whose resolved grants count for `cycle_day + 1`, as this node
    /// holds them (UI-SPEC A7: the peak's number, release night). A lower
    /// bound: grants published before this node connected reach it only
    /// as votes name them. Before this node has computed a cycle it counts
    /// the keys of each wallet's latest grant.
    #[serde(default)]
    pub next_keys: Option<u32>,
    /// The accounts behind [`NetworkView::next_keys`]. `None` until this
    /// node has computed a cycle: without weights it cannot tell which
    /// wallets are one account, or which hold TDH (say keys, not accounts).
    #[serde(default)]
    pub next_accounts: Option<u32>,
    /// The accounts of [`NetworkView::next_accounts`], heaviest first: the
    /// wallet whose authorization lists their keys, how many, and the TDH
    /// that weighs them (owner, rc.8: "we show addresses and TDH and
    /// validates somewhere very obvious in app for tomorrow"). As this node
    /// resolves them, like the counts; empty before it has weights, and from
    /// an older build.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next_members: Vec<NextMember>,
    /// The network's first day as this node knows it: on a devnet its
    /// genesis's first cycle; otherwise the earliest cycle this node has
    /// held a certificate of (partial or final), or the cycle whose agreed
    /// history it joined from, kept across restarts. `None` while it knows
    /// of no certificate: release night. A page should end its release-night
    /// copy on any certificate, not on the date of today plus one.
    #[serde(default)]
    pub first_day: Option<u32>,
    /// The newest cycle this node knows has a certificate: one it holds,
    /// final or not, or the STRONG cycle whose agreed history it took
    /// (D130). Set means release night is over, even on a node that joined
    /// later and holds no certificate of its own yet.
    #[serde(default)]
    pub latest_certified_day: Option<u32>,
    /// The newest cycle whose certificate this node holds as FINAL, or the
    /// agreed cycle it joined from. Network's "being signed" copy ends here.
    #[serde(default)]
    pub latest_final_day: Option<u32>,
    /// `first_day` is the network's first day for certain: a devnet's
    /// genesis says so, or this node ran before that day's window opened,
    /// so no earlier certificate could have passed it by. False for a node
    /// that joined later (its earliest certificate is not the network's
    /// first): a page names a day "day one", or a certificate "the
    /// network's first", only when this is true.
    #[serde(default)]
    pub first_day_exact: bool,
    /// This node holds its history, so it checks and keeps the network's
    /// certificates. Without it (a validator taking its history from the
    /// network) it holds none, though connected: the page says that, never
    /// "not connected" (round 3: Network said "Nothing heard from the
    /// network yet" while Today said "Connected to 3 validators").
    #[serde(default)]
    pub history_held: bool,
    /// The days since the network's first day (the last 14 at most) whose
    /// signing is over, or that peers spoke of while it is signed, and of
    /// which this node holds no certificate, oldest first, with why
    /// ([`UnheldDay::why`]) and what peers said of each: a joiner without
    /// its history can say "Day one is final: 5 accounts, as two validators
    /// say" before it can check it.
    #[serde(default)]
    pub unheld: Vec<UnheldDay>,
    /// Each account's weight on today's roster, heaviest first, this node's
    /// own left out ([`Self::own_weight`]): the meter's arcs before any
    /// certificate. Empty while this node holds no roster for today.
    #[serde(default)]
    pub roster_weights: Vec<u64>,
    /// This node's account's weight on today's roster, when it is on it.
    #[serde(default)]
    pub own_weight: Option<u64>,
    /// Certificates peers sent of days this node could not check them for
    /// (no roster: its history is not here yet), unchecked, as they state
    /// themselves: per day the heaviest of each result (at most four),
    /// newest day first, with [`CertificateView::reported_by`] set. A day
    /// leaves the list once this node holds a checked certificate of it.
    /// The page draws these apart from checked ones (B41: a joiner showed
    /// "being signed" for a day peers reported as agreed).
    #[serde(default)]
    pub reported: Vec<CertificateView>,
    /// The newest day the network agreed on (a FINAL, STRONG certificate)
    /// that this node has checked: one it holds, or, until it holds one
    /// as new (B152: also once it holds the history, which ends a day
    /// earlier for a joiner), one whose signers hold more than two thirds
    /// of the weight of its history checkpoint's roster (B93; ARCHITECTURE
    /// §2.9's chain, from [`Self::newest_agreed_checkpoint`]), weighed with
    /// that roster: its weights, W, keys and accounts are the checkpoint's
    /// (AGREE-01).
    /// With its roster's accounts (`signer_weights`, `unsigned_weights`,
    /// `own_weight`) whenever this node holds that roster. `None` while it
    /// has checked none.
    #[serde(default)]
    pub newest_agreed: Option<CertificateView>,
    /// The history checkpoint's cycle [`Self::newest_agreed`] was checked
    /// forward from, when the day is the chain's; `None` when it is a
    /// certificate this node holds.
    #[serde(default)]
    pub newest_agreed_checkpoint: Option<u32>,
    /// The header [`Self::newest_agreed`]'s certificate carries: that day's
    /// total TDH (`total_tdh`) and the accounts holding it
    /// (`identity_count`), as the network agreed on them, before this node
    /// computes any day itself (Welcome's TDH card).
    #[serde(default)]
    pub newest_agreed_header: Option<HeaderView>,
    /// Who takes part (B96): each account on a day's roster and its keys,
    /// with what this node holds of each: the day's signatures, the days
    /// signed before, and where each runs from its newest signed report.
    /// `None` while this node holds no roster (release night, a joiner that
    /// has checked no day yet), or from an older build.
    #[serde(default)]
    pub members: Option<MembersView>,
    /// The day's roster as other validators hold it, for the day of
    /// [`Self::members`]: of the certificates of that day this node checked
    /// on a roster other than its own, signed by two accounts or more, the
    /// one with the most signers. Set only while this node's lease is short
    /// beside such a roster and today's refill from peers has not ended: it
    /// holds a shorter roster than the network's until it fills in the
    /// week, and the page says the larger size as reported. `None`
    /// otherwise, and from an older build.
    #[serde(default)]
    pub peer_roster: Option<PeerRosterView>,
    /// The peers connected now, each with how this node reaches it and
    /// what it is where known (B96). Empty from an older build, and for a
    /// caller that is not signed in.
    #[serde(default)]
    pub connections: Vec<ConnectionView>,
}

/// [`NetworkView::peer_roster`]: the size of a roster another validator's
/// certificate was made on, the certificate checked here.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRosterView {
    /// The day.
    pub cycle_day: u32,
    /// The roster's `rosterRoot`.
    pub roster_root: String,
    /// Keys on it that this node's own resolution of the day places: a key
    /// whose grant this node doesn't hold is left out, so the count is
    /// never above the keys the day authorizes here.
    pub keys: u32,
    /// Their accounts, as this node's resolution places them (never as the
    /// peer's roster names them).
    pub accounts: u32,
    /// Keys whose signatures the certificate holds.
    pub signed_keys: u32,
}

/// [`NetworkView::members`]: the accounts and keys on one day's roster.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembersView {
    /// The day: today when this node holds today's roster, else the newest
    /// day it holds a roster of (a joiner shows the newest day it checked).
    pub cycle_day: u32,
    /// That roster's W: the counted TDH. Every weight below is part of it.
    pub w: u64,
    /// The first day this node holds the signers of. rc.26: the days
    /// signed below no longer count from it; they count over the days
    /// known here ([`MemberMachine::known_7`]), as a node that was off
    /// holds gaps after it. `None` while it holds none.
    pub signers_from: Option<u32>,
    /// The accounts, heaviest first.
    pub accounts: Vec<MemberAccount>,
}

/// One account on the roster ([`MembersView::accounts`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberAccount {
    /// The wallet whose authorization lists its keys (`0x`, 40 hex digits).
    pub wallet: String,
    /// Its TDH of the day before, as computed for the roster, before the
    /// limit on one account's share.
    pub tdh: u64,
    /// Its counted weight on the roster, after that limit: the sum of its
    /// keys' weights.
    pub weight: u64,
    /// One of this node's keys is listed by its authorization.
    pub own: bool,
    /// Its keys on the roster, heaviest first.
    pub machines: Vec<MemberMachine>,
}

/// One key on the roster, and the machine it runs on ([`MemberAccount`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberMachine {
    /// Its keyId (`0x` hex).
    pub key_id: String,
    /// The last 4 bytes of its public key in hex (`9f3a2c71`): the code
    /// Keys shows for a key.
    pub code: String,
    /// Its slice of the account's weight.
    pub weight: u64,
    /// This node's own key.
    pub own: bool,
    /// The day ([`MembersView::cycle_day`]): [`MEMBER_SIGNED`],
    /// [`MEMBER_OTHER`], [`MEMBER_NOT_YET`], [`MEMBER_MISSED`] or
    /// [`MEMBER_NOT_KNOWN`].
    pub today: String,
    /// When this node first held its signature of the day (protocol time);
    /// for this node's own key, when it signed. Another key's reaches this
    /// node through its peers, so this is when it arrived here.
    pub signed_unix: Option<u64>,
    /// The first day it signed, as far as this node knows.
    pub first_signed_day: Option<u32>,
    /// rc.26: [`Self::first_signed_day`] is its first signature: this
    /// computer's own first signature with its own key, or a day before
    /// which this node knows every day the key could sign (from
    /// [`Self::listed_from`], else the network's first day). `false`: only
    /// the first day this node knows it signed; it may have signed before,
    /// and the page says "on or before" (audit row 3: a node installed on a
    /// Friday said every validator had signed since that Friday).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub first_signed_sure: bool,
    /// The newest day it signed that this node knows of, the day itself
    /// included.
    pub last_signed_day: Option<u32>,
    /// rc.26: the days after [`Self::last_signed_day`], before the day,
    /// whose final certificate's signers this node doesn't hold: it may
    /// have signed on any of them, so the page says so beside the day. With
    /// no last signed day, the days from the first it could sign
    /// ([`Self::listed_from`], else the network's first day): 0 says it has
    /// signed none. `None` when nothing bounds them (the network's first day
    /// isn't known here).
    #[serde(default)]
    pub unknown_after_last: Option<u32>,
    /// Of the 7 days before the day, from [`Self::listed_from`], those whose
    /// final certificate this node holds with its signature.
    pub signed_7: u32,
    /// The same over the 30 days before the day.
    pub signed_30: u32,
    /// rc.26: of those 7 days, the ones whose final certificate's signers
    /// this node holds (the record of who signed, the final certificates in
    /// memory, the day it joined on, the checkpoint chain's days): the
    /// days [`Self::signed_7`] counts over.
    #[serde(default)]
    pub known_7: u32,
    /// rc.26: the same over the 30 days before the day.
    #[serde(default)]
    pub known_30: u32,
    /// rc.26: of those 7 days, from the first the key could sign, the ones
    /// this node holds no final certificate's signers of (it was off, or
    /// installed since): not known here, never a miss and never counted.
    #[serde(default)]
    pub unknown_7: u32,
    /// rc.26: the same over the 30 days before the day.
    #[serde(default)]
    pub unknown_30: u32,
    /// What its newest signed daily report says. `None` when no report of
    /// it has reached this node in the days it keeps.
    pub report: Option<MemberReport>,
    /// How this node is connected to the machine: [`LINK_TOR`],
    /// [`LINK_DIRECT`], [`LINK_RELAY`] or [`LINK_LOCAL`]; `None` when it is
    /// not connected to it, or doesn't know which peer runs the key.
    pub link: Option<String>,
    /// Where it runs, when this node reaches it directly ([`LINK_DIRECT`])
    /// at a hosting provider's address, in the owner's words ("Germany ·
    /// data center · Amazon", D159): the cloud region, else the country,
    /// then "data center" and the provider (`node::labels::provider_name`),
    /// such as "Frankfurt (europe-west3) · data center · Google" (B78). This
    /// node works it out from the address it sees, with the IP data the
    /// release ships; no report carries it. `None` for any other machine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<String>,
    /// The first day it is on a roster this node holds in memory, when an
    /// older roster held there doesn't list it, or (rc.26) the first day of
    /// its authorization's run of listings where that is settled, the later
    /// of the two: the days before it are days it couldn't sign, and
    /// [`MembersView::cycle_day`] here is its first day. `None` when it is
    /// on the oldest roster held (it may be on earlier ones) and nothing
    /// settles its authorization's first day, and from an older build.
    /// rc.9 (owner): "Last 7 days" counts only the days a validator could
    /// have signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listed_from: Option<u32>,
}

/// [`MemberMachine::today`]: its signature is on the day's leading result.
pub const MEMBER_SIGNED: &str = "SIGNED";
/// [`MemberMachine::today`]: it signed another result.
pub const MEMBER_OTHER: &str = "OTHER";
/// [`MemberMachine::today`]: no signature of it here yet; the day is still
/// being signed.
pub const MEMBER_NOT_YET: &str = "NOT_YET";
/// [`MemberMachine::today`]: no signature of it, signing has closed, and
/// the final certificate this node holds of the day lacks it (or it is
/// this node's own key).
pub const MEMBER_MISSED: &str = "MISSED";
/// [`MemberMachine::today`] (rc.26): no signature of it reached this node,
/// signing has closed, and this node holds no final certificate of the day
/// yet: whether it signed is not known here, never a miss (audit row 5: a
/// node started after the close said every validator "Didn't sign").
pub const MEMBER_NOT_KNOWN: &str = "NOT_KNOWN";

/// [`MemberMachine::report`]: the labels and software a key's newest
/// SIGNED CycleReport carries (P53 §7.5, §15.3; D159), as it published them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberReport {
    /// The day of that report.
    pub cycle_day: u32,
    /// `home`, `office`, `rack`, `off-grid` or `sea`; `None` when the
    /// holder turned "Show my continent" off.
    pub infrastructure: Option<String>,
    /// `EUROPE`, `NORTH_AMERICA`, ... as [`LocationView::continent`].
    pub continent: Option<String>,
    /// ISO 3166-1 alpha-2, only when it publishes its country.
    pub country: Option<String>,
    /// ISO 3166-2, only when it publishes its state.
    pub state: Option<String>,
    /// The metro area's identifier on the metro list (its country code
    /// first), only when it publishes one.
    pub metro: Option<String>,
    /// The release that made the report, as the signed release list this
    /// node holds names it (`0.1.0-rc.6`), [`SOFTWARE_DEVELOPMENT`] for a
    /// development build; `None` when no list this node holds names it.
    pub software: Option<String>,
    /// How it read Ethereum that day: `OWN_NODE` or `VERIFIED`.
    pub source_class: Option<String>,
}

/// [`MemberReport::software`]: a development build's software ID.
pub const SOFTWARE_DEVELOPMENT: &str = "development";

/// [`ConnectionView::link`] and [`MemberMachine::link`]: the connection
/// runs through Tor (an onion address, or Tor on this side).
pub const LINK_TOR: &str = "TOR";
/// The connection runs straight over the internet.
pub const LINK_DIRECT: &str = "DIRECT";
/// The connection runs through a relay's circuit.
pub const LINK_RELAY: &str = "RELAY";
/// The peer is on this machine or a local network.
pub const LINK_LOCAL: &str = "LOCAL";

/// [`ConnectionView::role`]: a peer in this node's bootstrap list (the
/// release's built-in peers, or one the holder added).
pub const PEER_BOOTSTRAP: &str = "BOOTSTRAP";
/// [`ConnectionView::role`]: a peer whose keys an authorization lists: its
/// statements (`ObjectQuery::PeerKeys`, D156) name an account.
pub const PEER_VALIDATOR: &str = "VALIDATOR";
/// [`ConnectionView::role`]: a peer that named no account, or wasn't asked
/// yet: a Watcher, a Sentry or a Bootstrap this node doesn't list.
pub const PEER_UNKNOWN: &str = "UNKNOWN";

/// A peer connected now ([`NetworkView::connections`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionView {
    /// Its libp2p peer ID.
    pub peer_id: String,
    /// [`LINK_TOR`], [`LINK_DIRECT`], [`LINK_RELAY`] or [`LINK_LOCAL`].
    pub link: String,
    /// [`PEER_VALIDATOR`], [`PEER_BOOTSTRAP`] or [`PEER_UNKNOWN`]. A
    /// bootstrap peer that names an account is a Validator.
    pub role: String,
    /// In the release's built-in list.
    pub built_in: bool,
    /// The accounts its keys sign for, for a Validator.
    pub accounts: Vec<String>,
    /// The keys it said it runs (keyIds), for a Validator.
    pub keys: Vec<String>,
    /// 0.31.2: the release it named in identify (its agent string,
    /// `6529-validator/<release>`, as `p2p::protocols::agent_release` reads
    /// it), as [`agent_release_shown`] shows it: 1 to
    /// [`MAX_AGENT_RELEASE_CHARS`] letters, digits, `.`, `+` or `-`, else
    /// [`AGENT_RELEASE_UNKNOWN`]. Self-reported and unsigned: for counting
    /// peers by release, never decided on. Absent while the peer has not
    /// identified, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_release: Option<String>,
}

/// [`ConnectionView::agent_release`]: the peer identified, and its agent
/// string names no release this build reads: other software, a release up
/// to 0.1.0-rc.8 (which sent the name alone), or a string too long or with
/// other characters.
pub const AGENT_RELEASE_UNKNOWN: &str = "unknown";

/// The longest release [`ConnectionView::agent_release`] shows, in
/// characters: `p2p::protocols::agent_release`'s limit.
pub const MAX_AGENT_RELEASE_CHARS: usize = 32;

/// A peer's release as [`ConnectionView::agent_release`] shows it:
/// `release` itself when it is 1 to [`MAX_AGENT_RELEASE_CHARS`] ASCII
/// letters, digits, `.`, `+` or `-`, else [`AGENT_RELEASE_UNKNOWN`]. A peer
/// chooses its agent string freely; nothing else of it reaches the API.
pub fn agent_release_shown(release: &str) -> String {
    let readable = !release.is_empty()
        && release.len() <= MAX_AGENT_RELEASE_CHARS
        && release.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'));
    if readable {
        release.to_string()
    } else {
        AGENT_RELEASE_UNKNOWN.to_string()
    }
}

/// [`NetworkView::unheld`]: a day this node holds no certificate of.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnheldDay {
    /// The cycle.
    pub cycle_day: u32,
    /// [`UNHELD_BEFORE_HISTORY`], [`UNHELD_OFFLINE`],
    /// [`UNHELD_BEFORE_START`], [`UNHELD_NOT_HEARD`] or [`UNHELD_WAITING`].
    pub why: String,
    /// The accounts the day's certificate names, as at least two peers
    /// stated it (the lower of the two highest), unchecked here: this node
    /// could not verify it. `None` when fewer than two said.
    pub heard_accounts: Option<u32>,
    /// At least two peers sent it as final.
    pub heard_final: bool,
    /// At least two peers stated a Strong weight (more than two thirds).
    pub heard_strong: bool,
    /// The keys whose votes the day's certificate aggregates (the ring's
    /// k), as two peers state it, unchecked: round 6, a joiner's ring stayed
    /// a hollow track through day one while its peers had a Strong
    /// certificate. `None` when fewer than two said, or from an older build.
    #[serde(default)]
    pub heard_keys: Option<u32>,
    /// The keys on that certificate's roster (the ring's n), likewise.
    #[serde(default)]
    pub heard_roster_keys: Option<u32>,
    /// Its signed weight per million of W (the arc), likewise.
    #[serde(default)]
    pub heard_weight_ppm: Option<u32>,
}

/// [`UnheldDay::why`]: signed before this node held the history; the
/// network's record has it.
pub const UNHELD_BEFORE_HISTORY: &str = "BEFORE_HISTORY";
/// [`UnheldDay::why`]: this validator was off or asleep through it.
pub const UNHELD_OFFLINE: &str = "OFFLINE";
/// [`UnheldDay::why`]: before this validator first ran.
pub const UNHELD_BEFORE_START: &str = "BEFORE_START";
/// [`UnheldDay::why`]: it ran and held the history, but no certificate of
/// the day reached it.
pub const UNHELD_NOT_HEARD: &str = "NOT_HEARD";
/// [`UnheldDay::why`]: the day is still being signed and this node waits
/// for its data (Ethereum's finality as its own light client sees it, or
/// a server), while peers already sign it (round 3: Today said "none of the
/// network's validators can sign yet" when four had signed).
pub const UNHELD_WAITING: &str = "WAITING";

/// `GET /api/v1/status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSnapshot {
    /// [`STATUS_FORMAT`].
    pub format: u32,
    /// `0.1.0`.
    pub release: String,
    /// `tdh-v1.4`.
    pub rule_version: String,
    /// The network.
    pub network: NetworkInfo,
    /// Protocol time of the snapshot.
    pub now_unix: u64,
    /// The clock.
    pub clock: ClockView,
    /// `home` or `rack`.
    pub mode: String,
    /// The local label.
    pub name: Option<String>,
    /// Whether the operator paused signing.
    pub signing_paused: bool,
    /// When the operator paused signing (protocol time), while paused.
    #[serde(default)]
    pub paused_unix: Option<u64>,
    /// Today's cycle: `floor(now / 86,400)`.
    pub today: u32,
    /// Records of the last eight cycles, newest first.
    pub cycles: Vec<CycleRecord>,
    /// The keys.
    pub keys: Vec<KeyView>,
    /// Ethereum.
    pub data: DataView,
    /// Tor.
    pub tor: TorView,
    /// Peers.
    pub net: NetView,
    /// Open alerts, highest level first.
    pub alerts: Vec<Alert>,
    /// Setup steps still open: `KEY`, `GRANT`, `ETHEREUM`, `TOR`,
    /// `HISTORY`. No key is ever locked: the validator keeps each key's
    /// password in a file beside it and starts by itself (B76).
    pub setup_pending: Vec<String>,
    /// The account this node's keys are authorized for (UI-SPEC A4): named
    /// by the wallet that signed its authorization, the newest of its
    /// current wallets' (rc.26: never a wallet that left it, whatever its
    /// old authorizations list).
    #[serde(default)]
    pub account: Option<AccountView>,
    /// This machine's record: the final certificates that hold a signature
    /// of any key it has held, kept across restarts, pruning and key
    /// replacements. One count for every screen and the CLI. `None` from an
    /// older build.
    #[serde(default)]
    pub record: Option<RecordView>,
    /// 0.31.7, the family pack: every account this computer's keys serve,
    /// where they serve two or more ([`MAX_ACCOUNTS`] at most by the page
    /// and the CLI): [`Self::account`] first, each with its keys here
    /// ([`AccountView::keys`]) and its record ([`AccountView::record`]).
    /// Empty with one account, so a one-account install's status doesn't
    /// change, and from an older build.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<AccountView>,
    /// The time this validator stops reading Ethereum (protocol time): the
    /// Ethereum fork horizon in force (P53 §11.1), the chain's rule, else
    /// the one this release was built with, for tools. From it this
    /// validator makes no daily signatures and stops following the chain.
    /// People see it
    /// only in the `UPDATE_DEADLINE` alert's words, from 48 hours before it
    /// with a newer release listed (`updates::horizon_line`). `None` on a
    /// test network, which reads no Ethereum.
    #[serde(default)]
    pub update_by_unix: Option<u64>,
    /// The data directory `validator` commands on this machine must name
    /// with `--data-dir` to reach this node; `None` when they find it by
    /// themselves (the default one, or an installed validator's). The page
    /// types the command the CLI would, `validator cert export DAY` with
    /// this flag (round 5: "Check it yourself" said `--data-dir DIR`).
    #[serde(default)]
    pub cli_data_dir: Option<String>,
    /// Power and sleep on a Mac or a Windows PC, as the running validator
    /// sees them now (rc.27, "Keep this computer awake while plugged in").
    /// `None` on Linux, from `validator grant sign-page`, and from an older
    /// build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub power: Option<PowerView>,
    /// What the daily reports say about where this validator runs, as the
    /// running node computed it. `None` from an older build.
    #[serde(default)]
    pub location: Option<LocationView>,
    /// The release check (`docs/releases-feed.md`): whether a newer release
    /// is out, from the newest signed release list this node holds. `None`
    /// from a build without the check (0.1.0-rc.4 and older), and from the
    /// grant page.
    #[serde(default)]
    pub update: Option<UpdateView>,
    /// What this machine is (D156): [`ROLE_SIGNER`] while one of its keys
    /// stands authorized ([`STANDING_AUTHORIZED`]); otherwise the keyless
    /// role its operator declared (`[node] role`), [`ROLE_SENTRY`] or
    /// [`ROLE_BOOTSTRAP`]; else [`ROLE_WATCHER`], as every install starts.
    #[serde(default = "watcher")]
    pub role: String,
    /// The day's state, the one Today, This computer, History, Keys and
    /// `validator status` show ([`crate::display::day`], written by the
    /// node once it has built the network and keys views). `None` from an
    /// older build and before the first build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub day: Option<crate::display::DayView>,
    /// "Is now a safe gap?": whether restarting this validator now costs it
    /// a duty ([`crate::install::restart_gap`]). The updater asks it before
    /// an automatic install. `None` from a build before 0.1.0-rc.14.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_gap: Option<service_sm::auto::Gap>,
}

/// [`StatusSnapshot::role`]: a key of this machine is authorized and counts.
pub const ROLE_SIGNER: &str = "SIGNER";
/// [`StatusSnapshot::role`]: no key authorized; it relays for the validators
/// behind it.
pub const ROLE_SENTRY: &str = "SENTRY";
/// [`StatusSnapshot::role`]: no key authorized; new validators reach the
/// network through it and take the history from it.
pub const ROLE_BOOTSTRAP: &str = "BOOTSTRAP";
/// [`StatusSnapshot::role`]: no key authorized; it follows the network and
/// checks each day's result without signing.
pub const ROLE_WATCHER: &str = "WATCHER";

fn watcher() -> String {
    ROLE_WATCHER.to_string()
}

/// [`UpdateView::state`] and [`DownloadView::state`]: one type each, with
/// the status's strings on the wire (`CURRENT`, `AVAILABLE`, `URGENT`,
/// `UNKNOWN`; `DOWNLOADING`, `READY`, `FAILED`).
pub use service_sm::update::{FetchState, Verdict};

/// `StatusSnapshot::update` and `validator update check --json`: what the
/// newest signed release list this node holds says to this build. The
/// node itself installs nothing (P36): it tells, downloads on Update now or
/// for automatic updates ([`UpdateView::auto`]), and the app or the
/// updater installs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateView {
    /// What the held list says to this build: `CURRENT`, `AVAILABLE`,
    /// `URGENT`, or `UNKNOWN` until a list is held.
    pub state: Verdict,
    /// The node fetches the list itself (`[update] check`). Off, it still
    /// takes signed lists from its peers.
    pub check: bool,
    /// Where it fetches the list.
    pub url: String,
    /// This build's version as the list names it (`0.1.0-rc.5`), else the
    /// version compiled in.
    pub current: String,
    /// The list names this build (by its software ID).
    pub listed: bool,
    /// `test` or `stable`: a test build hears of test and stable releases.
    pub channel: String,
    /// The newest release offered to this build.
    pub latest: Option<String>,
    /// The oldest release the held list still supports (its
    /// `min_supported`), as the list names it: the Network page marks the
    /// releases below it. `None` while the list names none, or from a build
    /// before 0.1.0-rc.15.
    #[serde(default)]
    pub min_supported: Option<String>,
    /// `latest` is above this build.
    pub newer: bool,
    /// `normal` or `urgent`, when `newer` (urgent when any release above
    /// this build is).
    pub severity: Option<String>,
    /// Why it is urgent, as the list says.
    pub reason: Option<String>,
    /// The latest release's notes, plain text.
    pub notes: Option<String>,
    /// Its full notes.
    pub notes_url: Option<String>,
    /// Its date, `YYYY-MM-DD`.
    pub date: Option<String>,
    /// Its commit.
    pub commit: Option<String>,
    /// Where to download it (`https://6529.io/validator`).
    pub download_url: String,
    /// Its files with their sizes and SHA-256s, to check a download.
    pub files: Vec<UpdateFile>,
    /// Install a newer release before this (Unix seconds): the list's
    /// deadline for a version below its `min_supported`. Mainnet only.
    pub deadline_unix: Option<u64>,
    /// Why, as the list says.
    pub deadline_reason: Option<String>,
    /// This release is listed unsafe to run: why. The node warns; it keeps
    /// signing (the owner has not decided more).
    pub unsafe_reason: Option<String>,
    /// The held list's sequence.
    pub sequence: Option<u64>,
    /// Where the held list came from: `6529.io` (the node fetched it) or
    /// `peers` (another validator passed it on).
    pub source: Option<String>,
    /// When this node first held that list (protocol time).
    pub received_unix: Option<u64>,
    /// The last check that reached the list and verified it.
    pub checked_unix: Option<u64>,
    /// The last check, whatever came of it.
    pub attempted_unix: Option<u64>,
    /// The next scheduled check, when `check` is on.
    pub next_check_unix: Option<u64>,
    /// Why the last check failed, in plain words, when it did: "the list
    /// could not be reached", "its signature is not 6529's", "older than
    /// the list this validator holds". A quiet note, never an alert.
    pub error: Option<String>,
    /// Two verified release lists disagree at the sequence this validator
    /// holds. Gives the sequence and both signing digests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    /// How this install takes a new release from the page
    /// ([`crate::install::Install::word`]): `windows` and `mac` (the app
    /// installs it), `deb` (the page shows the command). `None`: by hand,
    /// from the download page. `None` from a build before 0.1.0-rc.10.
    #[serde(default)]
    pub install: Option<String>,
    /// The file "Update now" downloads for this install, from the newest
    /// release, while it is newer ([`crate::install::Install::pick`]).
    #[serde(default)]
    pub install_file: Option<UpdateFile>,
    /// "Update now", once pressed: the download and its check.
    #[serde(default)]
    pub download: Option<DownloadView>,
    /// The release the app may go back to (the one this validator ran
    /// before its last update, `run/update/previous.json`): only while the
    /// signed list names it, doesn't list it unsafe or below its
    /// `min_supported`, and, on mainnet, it follows the chain of the day
    /// ([`crate::install::chain_floor`]). `None`: no Go back.
    #[serde(default)]
    pub go_back: Option<String>,
    /// Why Go back to [`UpdateView::go_back`] waits, when it does: on
    /// Windows, this release has a higher version number, which Windows
    /// Installer never installs that release over
    /// ([`crate::install::Install::go_back_blocked`]); or that release is
    /// older than automatic updates and would refuse config.toml's
    /// `[update] auto = false`, so it wouldn't start. The page disables Go
    /// back with these words and the app refuses with them. `None`: nothing
    /// stops it.
    #[serde(default)]
    pub go_back_blocked: Option<String>,
    /// Windows, across a version drop: Go back to [`UpdateView::go_back`]
    /// is the automatic updater's, which holds both installers it needs
    /// ([`crate::install::UpdaterStatus::back_ready`]). The app asks for it
    /// ([`ControlCommand::GoBackByUpdater`]) instead of opening an
    /// installer itself, and the updater goes back at its next run.
    #[serde(default)]
    pub go_back_by_updater: bool,
    /// Windows: [`UpdateView::go_back`] is across a version drop, a lower
    /// version number than the release installed, which only the
    /// automatic updater installs ([`UpdateView::go_back_by_updater`]);
    /// otherwise [`UpdateView::go_back_blocked`] says when it opens, or how
    /// to go back by hand. The page shows Go back to it whether or not the
    /// app kept an installer.
    #[serde(default)]
    pub go_back_drop: bool,
    /// The list's reason, when it lists [`UpdateView::latest`] itself as
    /// unsafe: nothing installs it, by itself or by Update now. `None`:
    /// not listed unsafe.
    #[serde(default)]
    pub latest_unsafe: Option<String>,
    /// What's new, once after an update, until the holder closes it
    /// (`docs/releases-feed.md` section 9). `None` from a build before
    /// 0.1.0-rc.13.
    #[serde(default)]
    pub whats_new: Option<WhatsNewView>,
    /// Automatic updates (`docs/releases-feed.md` section 10). `None`: this
    /// install never updates by itself (a development build, an archive
    /// unpacked by hand, a shared AppImage, the Mac system daemon), or a build
    /// before 0.1.0-rc.14. `Some`: an install kind the updater serves
    /// (`windows`, `mac`, `deb`, `appimage`) in a release build.
    #[serde(default)]
    pub auto: Option<AutoView>,
    /// The 6529 chain stopped on this computer because this release is too
    /// old to follow it (`GET /chain`'s `stopped`, `release_too_old`): the
    /// update comes first, before the day's vote ([`UpdateView::vote_first`]).
    /// False from a build before 0.31.1.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub release_too_old: bool,
}

impl UpdateView {
    /// Whether an automatic install of the newer release waits for the
    /// day's vote at `now`. Not once the list's deadline for this build has
    /// passed (a version below its `min_supported`), nor while the chain
    /// stopped as this release is too old to follow it: then the update
    /// comes first, and it downloads and installs at once
    /// ([`crate::install::restart_gap_with`]). The list's deadline stops
    /// nothing; the release keeps signing until the update is in.
    pub fn vote_first(&self, now: u64) -> bool {
        !self.release_too_old && self.deadline_unix.is_none_or(|d| now < d)
    }

    /// The newer release installs by itself: automatic updates are on here,
    /// with the check, and its download is due, under way or checked, or it
    /// is installing. Not a release the updater refused after going back
    /// from it, nor one it is blocked from installing.
    pub fn installs_by_itself(&self) -> bool {
        // The AppImage never starts the new release on its own.
        self.install.as_deref() != Some("appimage")
            && self.check
            && self.newer
            && self.auto.as_ref().is_some_and(|a| {
                a.on && [AUTO_WAITING, AUTO_DOWNLOADING, AUTO_READY, AUTO_INSTALLING].contains(&a.state.as_str())
                    // An updater that doesn't run installs nothing.
                    && a.waiting_for.as_deref() != Some(crate::install::NO_UPDATER)
                    // Nor while it goes back, or checks the release
                    // before: its own sentence says so. A release it
                    // refuses shows IDLE.
                    && !self.busy_else()
            })
    }

    /// How automatic updates stand for a fix a release brings, from the
    /// switch (`[update] auto`) and the release check (`[update] check`)
    /// as they are, not the updater's state, which reads OFF while the check
    /// is off. CHAIN_OFF reads it ([`crate::chain_off`]).
    pub fn automatic(&self) -> Automatic {
        if self.install.as_deref() == Some("appimage") {
            return Automatic::ByHand;
        }
        let Some(a) = &self.auto else { return Automatic::ByHand };
        match (a.on, self.check) {
            (false, true) => Automatic::Off,
            (true, false) => Automatic::CheckOff,
            (false, false) => Automatic::BothOff,
            (true, true) if a.state == AUTO_BLOCKED || a.waiting_for.as_deref() == Some(crate::install::NO_UPDATER) => {
                Automatic::CantInstall
            }
            (true, true) => Automatic::On,
        }
    }

    /// The updater is busy with something other than installing the newer
    /// release: going back, checking the release before, or waiting for
    /// Windows to finish going back. Its sentence ([`AutoView::waiting_for`])
    /// says which.
    pub fn busy_else(&self) -> bool {
        self.auto.as_ref().is_some_and(|a| {
            a.state == AUTO_INSTALLING
                && a.waiting_for.as_deref().is_some_and(|w| crate::sm::auto::restart_for(w).is_none())
        })
    }

    /// Why the updater doesn't install the newer release, while it refuses
    /// it ([`AutoView::refused`]): [`AUTO_ROLLED_BACK`], [`AUTO_FAILED`] or
    /// [`AUTO_BY_HAND`].
    pub fn refused_why(&self) -> Option<&str> {
        let a = self.auto.as_ref()?;
        let r = a.refused.as_ref().filter(|r| self.newer && self.latest.as_deref() == Some(r.version.as_str()))?;
        Some(r.why.as_str())
    }

    /// The updater went back from the newer release here, so it doesn't
    /// install it by itself, and the next release does: the holder has no
    /// step, urgent or with a deadline. Not while this release is listed
    /// unsafe; the caller also checks that its deadline hasn't passed,
    /// after which it no longer signs and the step is to install it.
    pub fn went_back(&self) -> bool {
        self.check
            && self.unsafe_reason.is_none()
            && self.auto.as_ref().is_some_and(|a| a.on && (a.state == AUTO_IDLE || self.busy_else()))
            && self.refused_why() == Some(AUTO_ROLLED_BACK)
    }

    /// A restart only the holder can do, and the words for it: Windows'
    /// restart to finish an install or a way back, or this computer's,
    /// because the updater hasn't run for an hour; on a Mac, opening the
    /// app instead, whose updater doesn't run (rc.26: its two `BLOCKED`
    /// lines, [`crate::install::mac_needs_app`]). `(step, row)`: the
    /// sentence the page's Today and `validator status` give, and the
    /// Update row's short form. It needs the holder everywhere: the page,
    /// [`crate::alerts::status_needs_you`] (the CLI's exit 5) and the
    /// tray, which reads it from the status as this does.
    pub fn restart_step(&self) -> Option<(String, String)> {
        if self.install.as_deref() == Some("appimage") {
            let a = self.auto.as_ref()?;
            return (a.state == AUTO_READY && self.install_file.is_none() && self.download.is_none())
                .then(|| a.waiting_for.clone())
                .flatten()
                .map(|line| (line, "stop the validator when it is safe, then reopen this AppImage".into()));
        }
        // Windows finishes an install at its restart whatever the switch
        // says: that step stays when automatic updates are off too.
        let a = self.auto.as_ref()?;
        if let Some(v) = a
            .waiting_for
            .as_deref()
            .and_then(crate::sm::auto::restart_for)
            .filter(|v| *v != self.current && [AUTO_INSTALLING, AUTO_OFF].contains(&a.state.as_str()))
        {
            return Some((
                format!("Restart Windows to finish installing {v}. Until then this computer runs {}.", self.current),
                format!("restart Windows to finish installing {v}"),
            ));
        }
        // A Mac whose updater doesn't run, with a newer release held: the
        // app starts it again, never a restart of the computer.
        if let Some(v) = self.latest.as_deref().filter(|_| {
            self.newer
                && self.check
                && a.on
                && a.state == AUTO_BLOCKED
                && a.blocked.as_deref().is_some_and(crate::install::mac_needs_app)
        }) {
            return Some((
                format!(
                    "{v} hasn't installed by itself. Open the 6529 Validator app, or install it from the Update page."
                ),
                format!("open the 6529 Validator app to install {v}"),
            ));
        }
        let a = self.auto.as_ref().filter(|a| self.check && a.on && a.state != AUTO_BLOCKED)?;
        let w = a.waiting_for.as_deref();
        let latest = self.latest.as_deref().filter(|_| self.newer);
        match (a.state.as_str(), w, latest) {
            (AUTO_INSTALLING, Some(w), _) if w.starts_with(crate::sm::auto::BACK_RESTART_WAIT) => {
                let row = w.trim_end_matches('.').replacen("Restart", "restart", 1);
                Some((format!("{} didn't run properly. {w}", self.current), row))
            }
            // The release the restart finishes, from the line; none once it
            // runs.
            (AUTO_INSTALLING, Some(w), _) if crate::sm::auto::restart_for(w).is_some_and(|v| v != self.current) => {
                let v = crate::sm::auto::restart_for(w).unwrap_or_default();
                Some((
                    format!(
                        "Restart Windows to finish installing {v}. Until then this computer runs {}.",
                        self.current
                    ),
                    format!("restart Windows to finish installing {v}"),
                ))
            }
            (AUTO_READY, Some(crate::install::NO_UPDATER), Some(v)) => Some((
                format!("{v} hasn't installed by itself. Restart this computer, or install it from the Update page."),
                format!("restart this computer to install {v}"),
            )),
            _ => None,
        }
    }

    /// An urgent release with no step for the holder: it installs by itself
    /// and no restart waits for the holder, or the updater went back from
    /// it, or goes back or checks the release before. The node's alert for
    /// it is then a note. Not while this release is listed unsafe; the
    /// caller also checks that this release still signs.
    pub fn urgent_without_step(&self) -> bool {
        let busy = self.busy_else()
            && self
                .auto
                .as_ref()
                .and_then(|a| a.waiting_for.as_deref())
                .is_some_and(|w| !w.starts_with(crate::sm::auto::BACK_RESTART_WAIT));
        self.newer
            && self.severity.as_deref() == Some("urgent")
            && self.unsafe_reason.is_none()
            && self.auto.as_ref().is_some_and(|a| a.on && self.check)
            && (self.went_back() || busy || (self.installs_by_itself() && self.restart_step().is_none()))
    }

    /// What a newer release that installs by itself does at `now`, in the
    /// node's alerts: installed and waiting for Windows' restart, installing
    /// now, installing after the day's vote, or, once the update comes first
    /// ([`UpdateView::vote_first`]), installing with no vote to wait for.
    pub fn by_itself_words(&self, now: u64) -> String {
        match self.auto.as_ref().and_then(|a| a.waiting_for.as_deref()).and_then(crate::sm::auto::restart_for) {
            Some(v) => format!("{v} is installed. Restart Windows to finish installing it."),
            None if self.auto.as_ref().is_some_and(|a| a.state == AUTO_INSTALLING) => {
                format!("This validator is installing {} by itself now.", self.latest.as_deref().unwrap_or("it"))
            }
            // Nothing to wait for (paused, or no vote near): the node's own
            // sentence says when.
            None if self.auto.as_ref().and_then(|a| a.waiting_for.as_deref()) == Some(crate::install::INSTALL_SOON) => {
                "This validator installs it by itself within 15 minutes.".into()
            }
            None if !self.vote_first(now) => "This validator installs it by itself.".into(),
            None => "This validator installs it by itself, after the day's vote.".into(),
        }
    }
}

/// What every screen says in place of a step for [`UpdateView::went_back`]
/// (node-ui views.js wentBackWords).
pub fn went_back_words(latest: &str) -> String {
    format!(
        "This validator went back from {latest}, so it doesn't install it by itself. The next release installs by \
         itself once it's out."
    )
}

/// How automatic updates stand for a fix a release brings
/// ([`UpdateView::automatic`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Automatic {
    /// On, with the release check on, and the updater can install here.
    On,
    /// Off, with the release check on.
    Off,
    /// On, but the release check is off, so nothing installs by itself.
    CheckOff,
    /// Off, and the release check is off too.
    BothOff,
    /// On, with the release check on, but blocked, or no updater runs:
    /// the Automatic updates line says why.
    CantInstall,
    /// This install doesn't update by itself ([`UpdateView::auto`] is
    /// `None`: a development build, an archive unpacked by hand, the
    /// AppImage, a Mac set up in Terminal), or no release check is wired.
    ByHand,
}

/// [`UpdateView::auto`]: whether this validator installs updates by
/// itself, and where it is now.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoView {
    /// `[update] auto`.
    pub on: bool,
    /// [`AUTO_OFF`], [`AUTO_IDLE`], [`AUTO_WAITING`], [`AUTO_DOWNLOADING`],
    /// [`AUTO_READY`], [`AUTO_INSTALLING`] or [`AUTO_BLOCKED`].
    pub state: String,
    /// [`AUTO_WAITING`]: when the download starts (protocol time, Unix
    /// seconds).
    pub download_at: Option<u64>,
    /// [`AUTO_READY`]: why it isn't installing yet, one plain line ("After
    /// today's vote.").
    pub waiting_for: Option<String>,
    /// [`AUTO_BLOCKED`]: one plain line saying what to do.
    pub blocked: Option<String>,
    /// The updater's last outcome, until the holder closes it
    /// (`auto_result_seen`) or 3 days pass.
    pub last: Option<AutoResultView>,
    /// When the updater last ran here (Unix seconds, wall clock), from its
    /// status file. `None`: never.
    pub updater_ran_unix: Option<u64>,
    /// The release the updater doesn't install while the list offers the
    /// same file, and why, for as long as it doesn't: the Update page says
    /// why after Today's line is closed. `None`: nothing refused, or a
    /// build before it.
    #[serde(default)]
    pub refused: Option<AutoRefusedView>,
    /// [`AUTO_IDLE`] after an automatic install: the release checked
    /// through its first day's vote, and about when that ends (Unix
    /// seconds, wall clock). The page and the CLI say it only while that
    /// release runs. `None` otherwise, and from a build before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vote_check: Option<service_sm::auto::Checking>,
    /// [`AUTO_WAITING`] after an automatic download that didn't work: why,
    /// in the download's plain words ("Tor isn't connected yet, and this
    /// validator downloads nothing without it"); the next try is at
    /// [`AutoView::download_at`]. `None` otherwise, and from a build before
    /// 0.1.0-rc.26.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// [`AutoView::refused`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoRefusedView {
    /// The release.
    pub version: String,
    /// [`AUTO_ROLLED_BACK`] (the updater went back from it), [`AUTO_FAILED`]
    /// (it couldn't be installed), [`AUTO_BY_HAND`] (the holder went back
    /// from it) or [`AUTO_REINSTALLED`] (the release that runs was installed
    /// again by hand).
    pub why: String,
}

/// [`AutoView::last`]: what the updater's last install came to.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoResultView {
    /// [`AUTO_UPDATED`], [`AUTO_ROLLED_BACK`] or [`AUTO_FAILED`].
    pub outcome: String,
    /// The release it ran before.
    pub from: String,
    /// The release it tried to install.
    pub to: String,
    /// When (Unix seconds, wall clock); `auto_result_seen` names it.
    pub at_unix: u64,
    /// The one plain line the page and `validator status` show: "Updated
    /// to 0.1.0-rc.15.", "0.1.0-rc.15 didn't run properly, so this
    /// validator went back to 0.1.0-rc.14.", or "0.1.0-rc.15 couldn't be
    /// installed: `<why>`. This validator still runs 0.1.0-rc.14, and installs
    /// the next release by itself."
    pub line: String,
    /// The result of a Go back the holder asked through the app: the Update
    /// page shows it under Go back as well.
    #[serde(default)]
    pub asked: bool,
}

/// [`AutoView::state`]: `[update] auto` is off.
pub const AUTO_OFF: &str = "OFF";
/// [`AutoView::state`]: on, with nothing newer to install.
pub const AUTO_IDLE: &str = "IDLE";
/// [`AutoView::state`]: a newer release is held; its download starts at
/// [`AutoView::download_at`], after a random wait.
pub const AUTO_WAITING: &str = "WAITING";
/// [`AutoView::state`]: the node is downloading the file, as Update now
/// does.
pub const AUTO_DOWNLOADING: &str = "DOWNLOADING";
/// [`AutoView::state`]: the file is downloaded and checked; the updater
/// installs it once [`AutoView::waiting_for`] clears.
pub const AUTO_READY: &str = "READY";
/// [`AutoView::state`]: the updater is installing it.
pub const AUTO_INSTALLING: &str = "INSTALLING";
/// [`AutoView::state`]: it can't install by itself here
/// ([`AutoView::blocked`] says what to do).
pub const AUTO_BLOCKED: &str = "BLOCKED";
/// [`AutoResultView::outcome`]: the new release runs.
pub const AUTO_UPDATED: &str = "UPDATED";
/// [`AutoResultView::outcome`]: the new release didn't run properly, and
/// the updater put the previous one back.
pub const AUTO_ROLLED_BACK: &str = "ROLLED_BACK";
/// [`AutoResultView::outcome`]: the install didn't happen; the previous
/// release still runs.
pub const AUTO_FAILED: &str = "FAILED";
/// [`AutoRefusedView::why`]: the holder went back from the release by
/// hand (Go back, or an older installer).
pub const AUTO_BY_HAND: &str = "BY_HAND";
/// [`AutoRefusedView::why`]: the release that runs was installed again by
/// hand here, so newer releases don't install by themselves until one is
/// installed by hand (Update now) ([`reinstalled_words`]).
pub const AUTO_REINSTALLED: &str = "REINSTALLED";

/// What every screen says while the updater holds back `latest` because
/// the release that runs was installed again by hand ([`AUTO_REINSTALLED`]).
pub fn reinstalled_words(latest: &str) -> String {
    format!(
        "6529 Validator was installed again by hand here, so {latest} doesn't install by itself. Update now installs \
         it, and then updates install by themselves again."
    )
}

/// [`UpdateView::whats_new`]: the release this validator was updated to,
/// and the releases since the one it ran before.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhatsNewView {
    /// The release it runs now.
    pub version: String,
    /// The releases it covers, newest first: `version`, then each one
    /// offered to this build since the release it ran before (only
    /// `version` when that one isn't known).
    pub releases: Vec<String>,
}

/// [`ReleaseNotesView::full`]: the notes file is held and checked;
/// `text` has it.
pub const NOTES_HELD: &str = "HELD";
/// [`ReleaseNotesView::full`]: the release lists no notes file.
pub const NOTES_NONE: &str = "NONE";
/// [`ReleaseNotesView::full`]: not fetched yet.
pub const NOTES_WAITING: &str = "WAITING";
/// [`ReleaseNotesView::full`]: the last fetch failed (`why`); the node
/// tries again later.
pub const NOTES_FAILED: &str = "FAILED";
/// [`ReleaseNotesView::full`]: not fetched, because the release check is
/// off (Settings, `[update] check`).
pub const NOTES_OFF: &str = "OFF";

/// `GET /api/v1/releases`: every release the held list offers to this
/// build, with its notes (`docs/releases-feed.md` section 9).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleasesView {
    /// This build's version as the list names it, else the version
    /// compiled in.
    pub current: String,
    /// The list names this build.
    pub listed: bool,
    /// `test` or `stable`.
    pub channel: String,
    /// The held list's sequence; `None`: no list held yet.
    pub sequence: Option<u64>,
    /// Newest first.
    pub releases: Vec<ReleaseNotesView>,
}

/// One release in [`ReleasesView`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseNotesView {
    /// `0.1.0-rc.13`.
    pub version: String,
    /// `test` or `stable`.
    pub channel: String,
    /// `YYYY-MM-DD`.
    pub date: String,
    /// `urgent` when the list says so.
    pub severity: Option<String>,
    /// Why it is urgent, as the list says.
    pub reason: Option<String>,
    /// The list's summary, plain text.
    pub summary: String,
    /// The full notes on the web.
    pub notes_url: Option<String>,
    /// [`NOTES_HELD`], [`NOTES_NONE`], [`NOTES_WAITING`], [`NOTES_FAILED`]
    /// or [`NOTES_OFF`].
    pub full: String,
    /// The full notes, checked against the list as they were read: a plain
    /// subset of Markdown, for the page to render as text.
    pub text: Option<String>,
    /// Why the last fetch failed, in plain words.
    pub why: Option<String>,
    /// Newer than the release this validator runs: the Update page shows
    /// the notes of each such release before Install. `false` from a node
    /// before it said so.
    #[serde(default)]
    pub newer: bool,
}

/// [`UpdateView::download`]: the holder pressed "Update now", and the node
/// fetches the newest release's file for this install (through Tor at
/// home), checks its size and SHA-256 against the signed list it holds and
/// keeps it in `run/update/` ([`crate::install`]). It installs nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadView {
    /// `DOWNLOADING`, `READY` or `FAILED`.
    pub state: FetchState,
    /// The release.
    pub version: String,
    /// The file.
    pub name: String,
    /// Its bytes.
    pub size: u64,
    /// Its SHA-256, as the signed list gives it.
    pub sha256: String,
    /// The checked file's full path, once `READY`: the Linux
    /// command names it.
    pub path: Option<String>,
    /// When "Update now" was pressed (protocol time).
    pub started_unix: u64,
    /// When it ended, ready or failed (protocol time).
    pub finished_unix: Option<u64>,
    /// Why it failed, in plain words.
    pub error: Option<String>,
    /// It failed because 6529.io no longer offers the file (HTTP 404): it
    /// serves the newest release's files only, so a newer release is out
    /// than the list this validator holds names. The page asks to check
    /// again, never says the update is broken. `false` from a validator
    /// before 0.1.0-rc.13.
    #[serde(default)]
    pub superseded: bool,
    /// Bytes of the file on disk so far, a part kept from before a failure
    /// or a restart included: the download resumes from there. The size
    /// once `READY`. `0` from a validator before 0.1.0-rc.14.
    #[serde(default)]
    pub done_bytes: u64,
    /// While `DOWNLOADING`: bytes a second, over about the last minute.
    /// None before the first bytes.
    #[serde(default)]
    pub rate_bytes_per_sec: Option<u64>,
    /// While `DOWNLOADING`: when it should end at that rate (protocol
    /// time), rounded. None in the first 30 seconds of data, and while no
    /// data comes.
    #[serde(default)]
    pub eta_unix: Option<u64>,
}

impl DownloadView {
    /// While it downloads, how far it is in words: "42 MB of 94 MB, about
    /// 9 minutes left", or without the time when there is no estimate.
    /// None before the first bytes, and once it isn't downloading.
    pub fn progress_words(&self, now: u64) -> Option<String> {
        if self.state != FetchState::Downloading || self.done_bytes == 0 || self.size == 0 {
            return None;
        }
        let of = format!("{} of {}", megabytes(self.done_bytes.min(self.size)), megabytes(self.size));
        Some(match self.eta_unix {
            Some(t) => format!("{of}, {}", time_left(t.saturating_sub(now))),
            None => of,
        })
    }
}

/// Bytes in megabytes as the Update page says them: whole from 1 MB, one
/// decimal below.
pub fn megabytes(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{} MB", (n + 500_000) / 1_000_000)
    } else {
        format!("{:.1} MB", n as f64 / 1e6)
    }
}

/// "about 9 minutes left", "about a minute left", "about 2 hours left".
pub fn time_left(secs: u64) -> String {
    if secs < 90 {
        "about a minute left".into()
    } else if secs < 90 * 60 {
        format!("about {} minutes left", (secs + 30) / 60)
    } else {
        format!("about {} hours left", (secs + 1800) / 3600)
    }
}

/// One file of a release, as `SHA256SUMS` lists it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateFile {
    /// Its name.
    pub name: String,
    /// Bytes.
    pub size: u64,
    /// SHA-256, 64 lowercase hex digits.
    pub sha256: String,
}

/// [`StatusSnapshot::record`]: the final certificates with this machine's
/// signature (round 3: Settings said 8 certificates where History, Today
/// and Leave said 12, and a replaced key's days vanished from History).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordView {
    /// Days whose final certificate holds a signature of one of this
    /// machine's keys, the replaced ones included.
    pub certificates: u32,
    /// The first such day.
    pub first_day: Option<u32>,
    /// The latest such day.
    pub last_day: Option<u32>,
    /// One of them is the network's first day (`NetworkView.first_day`,
    /// when `first_day_exact`).
    pub network_first_day: bool,
    /// Days one of this machine's keys signed whose certificate is not
    /// final yet (its final time has not passed), oldest first: the page
    /// says "2 final so far, and today's at 20:30" (round 6: Today and Keys
    /// said "3 days signed" while Settings and Leave said "2 certificates",
    /// the same morning). Not in `certificates` until final. Empty from an
    /// older build.
    #[serde(default)]
    pub signed_not_final: Vec<u32>,
}

/// `GET /api/v1/setup` (UI-SPEC A3): what this machine worked out by itself
/// from local signals only, for the first-run screen and for naming the
/// machine by its OS everywhere.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupView {
    /// `home` or `rack`: what the local signals suggest (a private address
    /// behind a gateway on a desktop OS is home; a public address on an
    /// interface, or a cloud metadata service, is a data center).
    pub detected_mode: String,
    /// The signal it was decided by, in plain words.
    pub reason: String,
    /// `macos`, `windows` or `linux`.
    pub os: String,
    /// The machine as its owner knows it ("Mac mini", "Raspberry Pi 5"),
    /// when the OS says.
    pub device: Option<String>,
    /// No display: a server, or a Pi reached through SSH.
    pub headless: bool,
    /// CPU cores.
    pub cores: Option<u32>,
    /// Memory, GB.
    pub ram_gb: Option<u32>,
    /// Free disk under the data directory, GB.
    pub disk_free_gb: Option<u32>,
    /// The hardware tier it fits (P53 §15.1, D146: guidance, no minimum):
    /// at home `ACCEPTABLE`, `GOOD` or `GREAT`; in a data center, in rack
    /// mode, `RACK` (bare metal, rented or colocated) or `CLOUD_VM`.
    pub tier: Option<String>,
    /// An Ethereum node answers on this machine.
    pub own_node_found: bool,
    /// The `Configure` fields this node writes to `config.toml` (A3); the
    /// page shows the others read-only.
    #[serde(default)]
    pub configurable: Vec<String>,
    /// The settings the running node read from `config.toml` at its start,
    /// for Settings (A3).
    #[serde(default)]
    pub settings: Option<SettingsView>,
    /// The settings as `config.toml` has them now, when a change saved
    /// there (Settings, or an edit by hand) differs from what the running
    /// node read: in effect at the next start. `None` while they agree. A
    /// switch shows this value, "on after a restart", and a second click
    /// changes it back (round 3: Access and "Show my country" saved On
    /// still showed Off, and clicking Off wrote On again).
    #[serde(default)]
    pub settings_saved: Option<SettingsView>,
    /// Where this validator lives on its machine, for Settings (owner, B52:
    /// "i have no idea where the validator actually is on my PC"). `None`
    /// from an older build, and for a page that is not signed in: a path
    /// can name the operator's account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub places: Option<PlacesView>,
    /// Data-center mode chosen by itself (rc.26): `validator init --mode
    /// auto`, which the .deb and the AppImage run, found a cloud provider's
    /// firmware, named here as it recorded it ("Amazon EC2",
    /// `DataDir::mode_auto`). Only while it runs in rack mode, and where
    /// config.toml would take the switch back to home; the holder's own
    /// choice of a mode (the page's switch on Welcome or This computer,
    /// `validator init --mode`) removes the record. `None` from an older
    /// build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_auto: Option<String>,
    /// At home, a sign that this machine is in a data center (rc.26), for
    /// the page to offer data-center mode. Never switched by itself: an
    /// address in a hosting company's range is also a VPN's exit, whose
    /// holder wants Tor. `None` in rack mode, where config.toml would refuse
    /// the switch, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub datacenter_offer: Option<DatacenterOffer>,
    /// The validator's own memory at its daily peak (rc.27): the most it
    /// held on the last two UTC days, in MB of 2^20 bytes (`ram_gb`'s GB is
    /// 2^30). `None` for the first three hours of readings, and from an
    /// older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_peak_mb: Option<u32>,
    /// The machine's used memory at its daily peak (rc.27), every program's,
    /// as [`SetupView::mem_peak_mb`], never under it: the page says Tight
    /// when it nears [`SetupView::mem_total_mb`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_used_peak_mb: Option<u32>,
    /// The machine's memory in all (rc.27), in MB of 2^20 bytes: `ram_gb`
    /// unrounded, what the daily peak is measured against. `None` before
    /// the first reading, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_total_mb: Option<u32>,
}

/// [`StatusSnapshot::power`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowerView {
    /// The validator keeps this computer from sleeping now: the switch is
    /// on, it runs on AC power, and the system took the request.
    pub kept_awake: bool,
    /// It runs on battery now, where it may sleep as usual.
    pub on_battery: bool,
    /// It has a battery: a laptop, whose lid still puts it to sleep.
    pub battery: bool,
    /// macOS: FileVault is on, so after a restart the Mac waits for a
    /// password before anything starts, the validator included.
    pub filevault: bool,
    /// Why the system didn't take the request, in plain words, while the
    /// switch is on and it didn't.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// [`SetupView::datacenter_offer`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatacenterOffer {
    /// [`OFFER_BY_CLOUD`]: the firmware names a cloud provider (a home
    /// configuration from before rc.26, or one set up as home by hand).
    /// [`OFFER_BY_ADDRESS`]: only the public address belongs to a hosting
    /// company.
    pub by: String,
    /// The cloud provider ("Amazon EC2"), or the hosting company as the IP
    /// data names it ("Hetzner", "Other hosting").
    pub provider: String,
}

/// [`DatacenterOffer::by`]: the firmware names a cloud provider.
pub const OFFER_BY_CLOUD: &str = "CLOUD";
/// [`DatacenterOffer::by`]: only the address belongs to a hosting company.
pub const OFFER_BY_ADDRESS: &str = "ADDRESS";

/// [`SetupView::places`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlacesView {
    /// The running program's file.
    pub program: Option<String>,
    /// The data folder: the keys, the signer state and `config.toml`.
    pub data_dir: Option<String>,
}

/// The values behind `Configure`'s fields (A3): as the running node read
/// them ([`SetupView::settings`]), or as `config.toml` holds them now
/// ([`SetupView::settings_saved`]). `None`: not known.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsView {
    /// `home` or `rack`.
    pub mode: Option<String>,
    /// Tor for peers.
    pub tor_enabled: Option<bool>,
    /// Tor for remote Ethereum servers.
    pub tor_ethereum: Option<bool>,
    /// Bridge lines configured.
    pub bridges: u32,
    /// The holder's own Ethereum node, when one is set.
    pub own_node: Option<String>,
    /// Its consensus client's beacon API, when one is set.
    #[serde(default)]
    pub own_node_beacon: Option<String>,
    /// Remote execution servers configured (empty: automatic).
    pub servers: Vec<String>,
    /// `agreed` or `full`.
    pub history_mode: Option<String>,
    /// Publish the country: as set, else on in a data center
    /// (`[location] publish_country`, D159).
    pub publish_country: Option<bool>,
    /// Publish the continent and the kind of place ("Show my continent").
    #[serde(default)]
    pub publish_continent: Option<bool>,
    /// Answer on the home network too.
    pub ui_lan: Option<bool>,
    /// The third check (Python) runs.
    pub python: Option<bool>,
    /// `[location] country`, as configured (ISO 3166-1 alpha-2). A caller
    /// that is not signed in never reads it.
    #[serde(default)]
    pub country: Option<String>,
    /// The servers the node reads Ethereum from, as the configuration
    /// resolves them: the chosen ones, else the release's public defaults,
    /// by role. Empty from an older build.
    #[serde(default)]
    pub server_list: Vec<ServerEntry>,
    /// `[location] outside_lookup` as it applies: outside services may be
    /// asked for this machine's address (off while Tor is on, unless the
    /// holder turned it on).
    #[serde(default)]
    pub outside_lookup: Option<bool>,
    /// `[tor] always_bridge` ("Always use a bridge"): the bridge ladder
    /// never tries Tor's ordinary relays. `None` from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub always_bridge: Option<bool>,
    /// `[tor] hide_block_turns` ("Hide which blocks are mine"): at a home
    /// over Tor, a block-sized message every slot, so the home's turns
    /// don't show on its line. Off by default; a change takes effect at the
    /// next start. `None` from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hide_block_turns: Option<bool>,
    /// `[tor] bridge_service`: the bridge ladder asks the Tor Project's
    /// bridge service once the built-in bridges failed (D163, on by
    /// default). `None` from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bridge_service: Option<bool>,
    /// `[tor] proxy`: the proxy Tor goes through, `scheme://IP:port`.
    /// `None` without one, and from an older build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tor_proxy: Option<String>,
    /// `[ui] local_time` ("Show this computer's time"): the page and
    /// `validator status` show this computer's time beside UTC. Off by
    /// default (B134). `None` from an older build, which the page reads as
    /// off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_time: Option<bool>,
    /// `[node] keep_awake` ("Keep this computer awake while plugged in"),
    /// as config.toml has it now: the running validator reads the file
    /// again within seconds. `None` from an older build, which the page
    /// reads as off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_awake: Option<bool>,
    /// `[tor] bridges` lines Tor can't use on this computer, which a start
    /// leaves out (B139). Empty from an older build.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bad_bridges: Vec<BadBridge>,
}

/// One of [`SettingsView::bad_bridges`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BadBridge {
    /// The line's first 28 characters and "…": enough to tell which.
    pub line: String,
    /// `WEB_ADDRESS` (the bridge page's address, not a line),
    /// `TRANSPORT` (a transport this validator doesn't carry),
    /// `NO_PROGRAM` (no bridge program beside the validator) or
    /// `UNREADABLE` (Tor can't read it).
    pub why: String,
    /// The transport it needs, for `TRANSPORT` and `NO_PROGRAM`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<String>,
}

/// One server of [`SettingsView::server_list`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerEntry {
    /// Its name, as [`ServerView::name`].
    pub name: String,
    /// `execution`, `beacon`, `archive` or `logs` (logs only for the
    /// unchecked history).
    pub role: String,
    /// Its URL; only its origin to a caller that is not signed in.
    pub url: String,
    /// Chosen in config.toml, not one of the release's defaults.
    pub chosen: bool,
}

/// `GET /api/v1/account/{address}` and `StatusSnapshot.account` (UI-SPEC
/// A4): the 6529 account a wallet belongs to, as this node knows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountView {
    /// The wallet asked about.
    pub address: String,
    /// Every wallet of the account (consolidations), the asked one first.
    pub wallets: Vec<String>,
    /// The account's TDH, when known: 0 for a wallet in no account once
    /// this node has computed a cycle.
    pub tdh: Option<u64>,
    /// `own` for a local calculation or `none` when the result is unavailable.
    /// Older records may use `upload` for an external file.
    pub tdh_source: String,
    /// The cycle the TDH is from.
    pub tdh_day: Option<u32>,
    /// Its counted share of the network's weight, parts per million.
    pub weight_ppm: Option<u32>,
    /// The address is a smart contract (a Safe).
    pub is_contract: bool,
    /// It is only a delegate of another wallet: it cannot authorize.
    pub delegate_only: bool,
    /// The account's latest grant this node holds.
    pub latest_grant: Option<GrantView>,
    /// The newest grant of any wallet of the account, as resolution orders
    /// them (P53 §5.3: the greatest refBlockNumber, then authVersion):
    /// the authorization a new one from [`Self::address`] would replace.
    /// `None` when no wallet of the account has one, or while
    /// [`Self::wallets_known`] is false.
    #[serde(default)]
    pub account_grant: Option<GrantView>,
    /// Whether this node knows the account's other wallets (it has
    /// computed a cycle). Before that only [`Self::address`]'s own grants
    /// are known.
    #[serde(default)]
    pub wallets_known: bool,
    /// What the node can say of this wallet's TDH: [`TDH_COUNTED`] (its
    /// account holds TDH in `tdh_day`), [`TDH_ZERO`] (it holds none, or the
    /// wallet is in no account: a grant from it would not count, and the
    /// node drafts none), [`TDH_UNKNOWN`] (this node has computed no cycle
    /// yet: it can check the wallet once the history arrives). Empty from
    /// an older build.
    #[serde(default)]
    pub tdh_state: String,
    /// rc.26, in the status's account only: the wallets the account's grant
    /// watch saw leave it, never one another current watch holds (the other
    /// part of a split is an account of its own). Their authorizations say
    /// nothing about the account. Empty before [`Self::wallets_known`], and
    /// from an older build.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub departed: Vec<String>,
    /// 0.31.7, in the status's `accounts` only: this computer's keys that
    /// serve the account (`0x` keyIds), its current one first
    /// ([`crate::display::current_key`]). Empty elsewhere.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
    /// 0.31.7, in the status's `accounts` only: the account's record on this
    /// computer, as [`StatusSnapshot::record`] is the computer's: the final
    /// certificates holding a signature of its keys here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<RecordView>,
    /// 0.31.7, in the status's `accounts` only: the account's day, as
    /// [`StatusSnapshot::day`] is the status's, from the status as the
    /// account sees it ([`crate::display::scoped`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub day: Option<crate::display::DayView>,
}

/// 0.31.7, the family pack: the most accounts the page and the CLI add to
/// one computer, each with its own key there. A product
/// rule, not the protocol's: a computer set up with more before keeps
/// signing for all of them.
pub const MAX_ACCOUNTS: usize = 5;

/// [`AccountView::tdh_state`]: the account holds TDH.
pub const TDH_COUNTED: &str = "COUNTED";
/// [`AccountView::tdh_state`]: the wallet holds no TDH, or is in no account.
pub const TDH_ZERO: &str = "ZERO";
/// [`AccountView::tdh_state`]: not known until the history arrives and this
/// node computes a cycle.
pub const TDH_UNKNOWN: &str = "UNKNOWN";

/// `POST /api/v1/control`. ADMIN only (P53 §14's scopes, locally).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum ControlCommand {
    /// Stop signing new votes (reports and certificates continue).
    PauseSigning,
    /// Resume.
    ResumeSigning,
    /// rc.7: sign again with a key this node stopped because it saw the
    /// key sign on another machine ([`KeyView::elsewhere`]), once the holder
    /// has stopped that machine. The key's signer record is raised first,
    /// so the days it was seen signing elsewhere stay unsigned here.
    ResumeKey {
        /// The key (`0x` keyId).
        key_id: String,
    },
    /// Generate a key on this machine. Its keystore takes the machine's own
    /// random password, as `validator init` made it, kept in a file only the
    /// validator reads, so the key is never locked (B76: rc.5 takes no
    /// typed password; the fields an older page sent are ignored).
    GenerateKey {
        /// The local label.
        label: Option<String>,
        /// 0.31.7, the family pack: the account (a wallet of it, `0x`) the key
        /// is made for. The node makes its possession proof for that wallet,
        /// so the key serves that account from then (`KeyView::account`),
        /// and refuses a new account past [`MAX_ACCOUNTS`]. `None`: as
        /// before.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account: Option<String>,
    },
    /// Change settings: each present field is written to `config.toml`
    /// through `Config::validate` (A3). Most take effect at the next start.
    /// Only the settings rc.5 writes are here (B76: built-in bridges, a
    /// declared continent, keep awake and sign before login were fields
    /// the node always refused, so the page could draw switches that never
    /// worked); a field an older page sends is ignored.
    Configure {
        /// `home` or `rack`.
        #[serde(default)]
        mode: Option<String>,
        /// The local label.
        #[serde(default)]
        name: Option<String>,
        /// Tor for peers.
        #[serde(default)]
        tor_enabled: Option<bool>,
        /// Tor for remote Ethereum servers.
        #[serde(default)]
        tor_ethereum: Option<bool>,
        /// Bridge lines.
        #[serde(default)]
        bridges: Option<Vec<String>>,
        /// The holder's own Ethereum node (execution URL); empty removes
        /// the own node.
        #[serde(default)]
        own_node: Option<String>,
        /// The own node's consensus client (beacon API URL), which the
        /// OWN_NODE class also needs (P53 §11.1).
        #[serde(default)]
        own_node_beacon: Option<String>,
        /// Remote servers, in order (empty: automatic).
        #[serde(default)]
        servers: Option<Vec<String>>,
        /// `agreed` or `full`.
        #[serde(default)]
        history_mode: Option<String>,
        /// Publish the country (opt-in at home, on by default in a data
        /// center).
        #[serde(default)]
        publish_country: Option<bool>,
        /// Publish the continent and the kind of place ("Show my
        /// continent", on by default).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        publish_continent: Option<bool>,
        /// `[location] country`: an ISO 3166-1 alpha-2 code the node knows
        /// the continent of (`GR`); empty removes it. The public continent
        /// is read from it at the next start.
        #[serde(default)]
        country: Option<String>,
        /// `[location] outside_lookup`: outside services may be asked for
        /// this machine's address, outside Tor.
        #[serde(default)]
        outside_lookup: Option<bool>,
        /// Answer on the home network too (`ui.lan`).
        #[serde(default)]
        ui_lan: Option<bool>,
        /// Check 6529.io for new releases (`[update] check`); in effect at
        /// once.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        update_check: Option<bool>,
        /// Install updates by itself (`[update] auto`); in effect at once.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        update_auto: Option<bool>,
        /// Always use a bridge (`[tor] always_bridge`): never Tor's
        /// ordinary relays. From the next start.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        always_bridge: Option<bool>,
        /// Hide which blocks are mine (`[tor] hide_block_turns`): a
        /// block-sized message every slot at a home over Tor. From the next
        /// start.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hide_block_turns: Option<bool>,
        /// Ask the Tor Project's bridge service (`[tor] bridge_service`).
        /// From the next start.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bridge_service: Option<bool>,
        /// The proxy Tor goes through (`[tor] proxy`): `socks5://`,
        /// `socks4://` or `http://` and an IP address with its port
        /// ([`crate::proxy::check`]); empty removes it. In effect at once.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tor_proxy: Option<String>,
        /// Show this computer's time beside UTC (`[ui] local_time`, B134);
        /// in effect at once.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local_time: Option<bool>,
        /// Keep this computer awake while plugged in (`[node] keep_awake`,
        /// macOS and Windows); in effect within seconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keep_awake: Option<bool>,
        /// Remove the bridge lines Tor can't use here
        /// ([`SettingsView::bad_bridges`]), which the run already leaves
        /// out (B139). In effect at once.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remove_bad_bridges: Option<bool>,
    },
    /// Retire one of this machine's keys: the node never signs, reports
    /// or drafts with it again, though its keystore stays on disk. Keys ›
    /// Replace retires the old key when the new one signs for another
    /// account, whose authorization the old key would otherwise go on
    /// signing for (B24).
    RetireKey {
        /// keyId.
        key_id: String,
    },
    /// A key's possession proof for an account: the "key code" another
    /// machine's grant draft imports.
    KeyCode {
        /// keyId.
        key_id: String,
        /// The account.
        account: String,
    },
    /// Draft a grant: the EIP-712 typed data for the wallet to sign. The
    /// node picks `refBlockNumber`/`refBlockHash`: its latest finalized
    /// block. `keys` lists this node's keys by keyId and other machines'
    /// keys by key code.
    DraftGrant {
        /// The signing wallet.
        account: String,
        /// `authVersion`; default: one above the latest known.
        auth_version: Option<u64>,
        /// (keyId or key code JSON, share). Empty: a revocation.
        keys: Vec<(String, u16)>,
        /// Also list the keys of the account's latest grant, with their
        /// shares and possession proofs as granted: "Add a computer" with
        /// nothing to copy (A4).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keep_current: Option<bool>,
    },
    /// The wallet's signature over a draft: the node validates the grant,
    /// keeps it and publishes it.
    SubmitGrant {
        /// The draft's account.
        account: String,
        /// The draft's `authVersion`.
        auth_version: u64,
        /// 65 bytes, `0x` hex.
        signature: String,
    },
    /// Acknowledge an alert.
    Acknowledge {
        /// The alert's id.
        id: String,
        /// When the alert the holder saw was raised (`Alert.raised_unix`):
        /// refused if the alert was raised again since, so a dismissal
        /// never hides words the holder hasn't read.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        raised_unix: Option<u64>,
    },
    /// Check for a new release now (`validator update check`, the Update
    /// page's "Check now"): fetch the signed list and answer with
    /// [`ControlReply::Update`]. It reports; it never installs.
    CheckUpdates,
    /// "Connect without Tor on this network" (B119), the holder's choice,
    /// asked for on the page after a confirm step: at home with Tor on,
    /// once Tor is `BLOCKED` (its relays failed, [`TOR_BLOCKED_AFTER_SECS`]
    /// at the least), connect without Tor on the network the computer is on
    /// now, and again each time it is back on it. Peers and Ethereum
    /// servers then see this network's IP address. Refused while Tor is
    /// connected or not blocked yet, with Tor off, in a rack, and when the
    /// node cannot tell which network it is on.
    ConnectWithoutTor,
    /// Use Tor on the network the computer is on now again (undoes
    /// [`ControlCommand::ConnectWithoutTor`] for it).
    UseTorHere,
    /// The app, on Windows: the proxy of the Internet Options of the person
    /// signed in, which the service (its own account) can't read. The node
    /// shows it as [`TorView::system_proxy`] for the holder to choose, for
    /// 10 minutes unless the app sends it again; it never uses it by
    /// itself.
    SystemProxy {
        /// `ProxyServer` while `ProxyEnable` is 1, as Windows keeps it
        /// (`127.0.0.1:7890`, or `http=...;https=...;socks=...`); `None`
        /// while the proxy is off.
        #[serde(default)]
        proxy_server: Option<String>,
    },
    /// "Update now" on the Update page (rc.10): download the newest
    /// release's file for this install and check it against the signed
    /// list ([`UpdateView::download`]). Answers at once with
    /// [`ControlReply::Update`]; the download goes on in the background.
    /// It installs nothing.
    DownloadUpdate,
    /// Stop a download "Update now" started, and forget a checked file.
    CancelDownload,
    /// The holder closed What's new for `version` ([`UpdateView::whats_new`]),
    /// so it isn't shown again. Answers with [`ControlReply::Update`].
    WhatsNewSeen {
        /// The release the card was for.
        version: String,
    },
    /// "Test Tor speed" (rc.13, [`crate::torspeed`]): start the test.
    /// Answers [`ControlReply::TorSpeedStarted`], or
    /// [`ControlReply::TorSpeedRefused`] with why; `GET /api/v1/tor_speed`
    /// follows it.
    TorSpeedStart,
    /// Stop the Tor speed test (nothing when none runs).
    TorSpeedCancel,
    /// The holder closed the automatic update's line on Today
    /// ([`AutoView::last`]), so it isn't shown again. Answers with
    /// [`ControlReply::Update`].
    AutoResultSeen {
        /// The outcome's [`AutoResultView::at_unix`].
        at_unix: u64,
    },
    /// Windows, across a version drop: ask the automatic updater to go back
    /// to `to` ([`UpdateView::go_back_by_updater`]), which it does at its
    /// next run, as SYSTEM, with every check of its own way back. Only the
    /// installing user's app sends it, with the admin token: a page's
    /// session may not. Answers with [`ControlReply::GoBackAsked`].
    GoBackByUpdater {
        /// The release to go back to: [`UpdateView::go_back`].
        to: String,
    },
}

/// The answer to a control command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "snake_case")]
pub enum ControlReply {
    /// Done.
    Ok,
    /// A generated key.
    Key {
        /// The key.
        key: KeyInfo,
    },
    /// A key code: `{"pubkey": "0x..", "pop": "0x..", "account": "0x.."}`.
    KeyCode {
        /// The JSON text to carry to the machine drafting the grant.
        code: String,
    },
    /// A grant draft.
    Draft {
        /// The EIP-712 typed data, as `eth_signTypedData_v4` takes it.
        typed_data: String,
        /// The digest the wallet signs.
        digest: String,
    },
    /// A submitted grant.
    Grant {
        /// `grantHash`.
        grant_hash: String,
        /// The first cycle it can take effect in.
        effective_from_day: u32,
        /// When this node first held it, protocol time: the instant the
        /// peak shows, the same as [`GrantView::received_unix`] after a
        /// reload (round 3: the signing view said 00:04, a reload 00:00).
        #[serde(default)]
        received_unix: Option<u64>,
        /// This validator already held this grant from an earlier
        /// `SubmitGrant` of it, whose answer may never have reached the
        /// caller: nothing was done again, and the rest of the reply is as
        /// that submission left it. False from an older build.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        already_submitted: bool,
        /// The peers it was sent to when this validator published it; 0
        /// while none had it (the validator sends it as soon as one
        /// connects). `None` from an older build.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sent_to: Option<u32>,
    },
    /// Settings written (A3).
    Configured {
        /// What the holder should know ("takes effect at the next start").
        warnings: Vec<String>,
        /// A restart is needed for some of it.
        restart: bool,
    },
    /// The release check's state after `CheckUpdates`.
    Update {
        /// The state (boxed: the other replies are small).
        update: Box<UpdateView>,
    },
    /// [`ControlCommand::GoBackByUpdater`] asked: the updater goes back at
    /// its next run.
    GoBackAsked {
        /// The release it goes back to.
        to: String,
        /// When it was asked (Unix seconds).
        asked_unix: u64,
    },
    /// The Tor speed test started.
    TorSpeedStarted,
    /// The Tor speed test did not start.
    TorSpeedRefused {
        /// [`crate::torspeed::SIGN_FIRST`], [`crate::torspeed::NO_TOR`],
        /// [`crate::torspeed::TOR_NOT_READY`] or
        /// [`crate::torspeed::ALREADY_RUNNING`].
        why: String,
    },
    /// The Tor speed test was stopped, or none ran.
    TorSpeedCancelled,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A way back to 0.1.0-rc.14 reads the cycle records this release
    /// stored (serde JSON, `node::store`): its own struct, copied here as it
    /// was, takes a record with `compute_failed_unix` and leaves it aside.
    /// This release reads a record 0.1.0-rc.14 stored, without the field,
    /// as `None`.
    #[test]
    fn a_cycle_record_reads_both_ways_across_0_1_0_rc_14() {
        #[derive(Debug, Deserialize)]
        #[allow(dead_code)]
        struct Rc14CycleRecord {
            pub format: u32,
            pub day: u32,
            pub state: CycleState,
            pub waiting: Option<WaitReason>,
            pub not_signed: Option<String>,
            pub window: WindowView,
            pub finalized_unix: Option<u64>,
            pub history_kind: Option<HistoryKind>,
            pub header: Option<HeaderView>,
            pub cycle_root: Option<String>,
            pub history_root: Option<String>,
            pub history_count: Option<u64>,
            pub source: Option<SourceView>,
            pub dual_run: Option<DualRunReport>,
            pub keys: Vec<KeyOutcome>,
            pub certificate: Option<CertificateView>,
            pub other_roots: Vec<CertificateView>,
            pub compare: Option<CompareView>,
            pub compute_millis: Option<u32>,
            #[serde(default)]
            pub computed_unix: Option<u64>,
            pub updated_unix: u64,
        }
        let window = WindowView { opens: 0, closes: 68_400, final_at: 70_200, frozen_at: 604_800, late: false };
        let mut r = CycleRecord::new(3, crate::types::CycleState::NotSigned, window, 9);
        r.not_signed = Some("INPUT_INVALID".into());
        r.compute_failed_unix = Some(1_000);
        let new = serde_json::to_vec_pretty(&r).unwrap();
        assert!(String::from_utf8_lossy(&new).contains("\"compute_failed_unix\": 1000"));
        let read: Rc14CycleRecord = serde_json::from_slice(&new).expect("0.1.0-rc.14 reads it");
        assert_eq!((read.day, read.not_signed.as_deref()), (3, Some("INPUT_INVALID")));
        // Stored by 0.1.0-rc.14: no such field.
        let mut v: serde_json::Value = serde_json::from_slice(&new).unwrap();
        v.as_object_mut().unwrap().remove("compute_failed_unix");
        let back: CycleRecord = serde_json::from_value(v).unwrap();
        assert_eq!(back, CycleRecord { compute_failed_unix: None, ..r });
    }

    #[test]
    fn a_keys_outcome_is_sent_as_its_three_strings() {
        for (o, text) in
            [(Outcome::Pending, "\"PENDING\""), (Outcome::Signed, "\"SIGNED\""), (Outcome::NotSigned, "\"NOT_SIGNED\"")]
        {
            assert_eq!(serde_json::to_string(&o).unwrap(), text);
            assert_eq!(serde_json::from_str::<Outcome>(text).unwrap(), o);
        }
        // A later release's value never breaks the read of a whole status.
        assert_eq!(serde_json::from_str::<Outcome>("\"SOMETHING_NEW\"").unwrap(), Outcome::Unknown);
    }

    #[test]
    fn a_header_round_trips_through_json() {
        let h = crate::types::CycleHeader {
            cycle_day: 20_741,
            boundary: 20_741 * 86_400,
            tdh_rule_id: [7; 32],
            cutoff_number: 26_194_188,
            cutoff_hash: [8; 32],
            cutoff_timestamp: 20_741 * 86_400 - 1,
            wallet_root: [9; 32],
            wallet_count: 11_131,
            identity_count: 10_280,
            total_tdh: 2_072_124_687,
            token_root: [10; 32],
            token_count: 128_741,
        };
        let v = HeaderView::of(&h);
        let json = serde_json::to_string(&v).unwrap();
        assert_eq!(serde_json::from_str::<HeaderView>(&json).unwrap().header().unwrap(), h);
    }

    #[test]
    fn peers_by_agent_round_trip_and_an_older_status_reads() {
        let mut agents = vec!["6529-validator/0.1.0-rc.9"; 41];
        agents.extend(["6529-validator"; 23]);
        agents.extend(["6529-validator/0.1.0-rc.10", "other/1.0"]);
        let counted = count_peer_agents(agents);
        let pairs: Vec<(&str, u32)> = counted.iter().map(|a| (a.agent.as_str(), a.peers)).collect();
        // Most first; equal counts by the string.
        assert_eq!(
            pairs,
            [
                ("6529-validator/0.1.0-rc.9", 41),
                ("6529-validator", 23),
                ("6529-validator/0.1.0-rc.10", 1),
                ("other/1.0", 1)
            ]
        );
        let n = NetView {
            mode: "rack".into(),
            peers: 68,
            mesh_peers: 8,
            announced: vec![],
            warnings: vec![],
            peer_id: None,
            peer_agents: counted,
            onion_host_peers: 0,
            onion_host_peer_id: None,
            bootstrap_service: false,
            hide_block_turns: false,
            turns_shown: 0,
            turns_shown_last_unix: 0,
            peer_records: 0,
            gossip: GossipView::default(),
            closes: CloseView::default(),
            alone: None,
        };
        let json = serde_json::to_value(&n).unwrap();
        assert_eq!(json["peer_agents"][0], serde_json::json!({"agent": "6529-validator/0.1.0-rc.9", "peers": 41}));
        assert_eq!(serde_json::from_value::<NetView>(json).unwrap(), n);
        // Empty: absent, and an older build's status (without it) reads.
        let none = NetView { peer_agents: vec![], ..n };
        let json = serde_json::to_value(&none).unwrap();
        assert!(json.get("peer_agents").is_none(), "{json}");
        assert!(json.get("alone").is_none(), "absent while a peer is connected: {json}");
        assert_eq!(serde_json::from_value::<NetView>(json).unwrap(), none);
        // Alone (T12): since when and why; and Tor's onion trouble.
        let alone = NetView {
            alone: Some(Alone { since_unix: 1_800, cause: "ONIONS_ONLY".into(), asleep_minutes: None }),
            ..none.clone()
        };
        let json = serde_json::to_value(&alone).unwrap();
        assert_eq!(json["alone"], serde_json::json!({ "since_unix": 1_800, "cause": "ONIONS_ONLY" }));
        assert_eq!(serde_json::from_value::<NetView>(json).unwrap(), alone);
        let trouble = OnionTrouble {
            since_unix: 1_800,
            restarts: 2,
            restarts_tor: true,
            last_restart_unix: Some(2_700),
            next_offer_unix: Some(4_500),
        };
        let t = TorView { onion_trouble: Some(trouble.clone()), ..TorView::default() };
        let json = serde_json::to_value(&t).unwrap();
        assert_eq!(
            json["onion_trouble"],
            serde_json::json!({ "since_unix": 1_800, "restarts": 2, "restarts_tor": true, "last_restart_unix": 2_700, "next_offer_unix": 4_500 })
        );
        assert_eq!(serde_json::from_value::<TorView>(json).unwrap().onion_trouble, Some(trouble));
        assert!(serde_json::to_value(TorView::default()).unwrap().get("onion_trouble").is_none());
        // Peers choose their strings: at most 32 are listed.
        let many: Vec<String> = (0..300).map(|i| format!("x/{i}")).collect();
        assert_eq!(count_peer_agents(&many).len(), MAX_PEER_AGENTS);
    }

    /// `net.gossip`: every count and its last second, by name; a status
    /// from an older build (no `gossip`) reads as all zero; two hosts add.
    #[test]
    fn the_gossip_counts_are_named_and_additive() {
        let g = GossipView {
            disabled_inbound: 1,
            disabled_outbound: 2,
            last_disabled_unix: Some(1_794_400_000),
            decode_limit_errors: 3,
            last_decode_limit_error_unix: Some(1_794_400_001),
            other_read_errors: 4,
            last_other_read_error_unix: Some(1_794_400_002),
            not_supported: 5,
            last_not_supported_unix: Some(1_794_400_003),
            refusal_closes: 6,
            last_refusal_close_unix: Some(1_794_400_004),
            queue_full_drops: 7,
            last_queue_full_unix: None,
        };
        let json = serde_json::to_value(&g).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "disabled_inbound": 1, "disabled_outbound": 2, "last_disabled_unix": 1_794_400_000u64,
                "decode_limit_errors": 3, "last_decode_limit_error_unix": 1_794_400_001u64,
                "other_read_errors": 4, "last_other_read_error_unix": 1_794_400_002u64,
                "not_supported": 5, "last_not_supported_unix": 1_794_400_003u64,
                "refusal_closes": 6, "last_refusal_close_unix": 1_794_400_004u64,
                "queue_full_drops": 7, "last_queue_full_unix": null
            })
        );
        assert_eq!(serde_json::from_value::<GossipView>(json).unwrap(), g);
        // An older build's net object, without `gossip`.
        let older = serde_json::json!({
            "mode": "home", "peers": 3, "mesh_peers": 2, "announced": [], "warnings": []
        });
        assert_eq!(serde_json::from_value::<NetView>(older).unwrap().gossip, GossipView::default());
        // A home's two hosts: counts add, the later second stays.
        let mut sum = g.clone();
        sum.add(&GossipView {
            decode_limit_errors: 10,
            last_decode_limit_error_unix: Some(1),
            last_queue_full_unix: Some(9),
            ..GossipView::default()
        });
        assert_eq!(sum.decode_limit_errors, 13);
        assert_eq!(sum.last_decode_limit_error_unix, Some(1_794_400_001));
        assert_eq!(sum.last_queue_full_unix, Some(9));
        assert_eq!((sum.disabled_inbound, sum.queue_full_drops), (1, 7));
    }

    /// `net.closes`: each cause by name and the last second; a status from
    /// an older build (no `closes`) reads as all zero; two hosts add.
    #[test]
    fn the_close_counts_are_named_and_additive() {
        let c = CloseView { here: 1, by_peer: 2, io_error: 3, idle: 4, last_unix: Some(1_794_400_000) };
        let json = serde_json::to_value(&c).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "here": 1, "by_peer": 2, "io_error": 3, "idle": 4, "last_unix": 1_794_400_000u64
            })
        );
        assert_eq!(serde_json::from_value::<CloseView>(json).unwrap(), c);
        let older = serde_json::json!({
            "mode": "home", "peers": 3, "mesh_peers": 2, "announced": [], "warnings": []
        });
        assert_eq!(serde_json::from_value::<NetView>(older).unwrap().closes, CloseView::default());
        // A home's two hosts: counts add, the later second stays; a host
        // with none closed leaves the other's second.
        let mut sum = c.clone();
        sum.add(&CloseView { by_peer: 10, last_unix: Some(1), ..CloseView::default() });
        assert_eq!(sum, CloseView { here: 1, by_peer: 12, io_error: 3, idle: 4, last_unix: Some(1_794_400_000) });
        let mut none = CloseView::default();
        none.add(&c);
        assert_eq!(none, c);
        none.add(&CloseView::default());
        assert_eq!(none.last_unix, Some(1_794_400_000));
    }

    #[test]
    fn control_commands_are_tagged_json() {
        let c: ControlCommand = serde_json::from_str(r#"{"command":"generate_key","label":"Closet Pi"}"#).unwrap();
        assert_eq!(c, ControlCommand::GenerateKey { label: Some("Closet Pi".into()), account: None });
        // 0.31.7: with the account the key is made for; an older node reads
        // the command without it as before (serde's default).
        let a = r#"{"command":"generate_key","label":null,"account":"0x00000000000000000000000000000000000000aa"}"#;
        let c: ControlCommand = serde_json::from_str(a).unwrap();
        let aa = "0x00000000000000000000000000000000000000aa";
        assert_eq!(c, ControlCommand::GenerateKey { label: None, account: Some(aa.into()) });
        assert_eq!(serde_json::to_string(&c).unwrap(), a);
        let r = serde_json::to_string(&ControlReply::Ok).unwrap();
        assert_eq!(r, r#"{"reply":"ok"}"#);
    }

    /// The release check's command, reply and status field: a status from
    /// an older build (no `update`) still reads, and the Settings switch is
    /// one more optional `Configure` field.
    #[test]
    fn the_release_check_is_additive() {
        let c: ControlCommand = serde_json::from_str(r#"{"command":"check_updates"}"#).unwrap();
        assert_eq!(c, ControlCommand::CheckUpdates);
        let c: ControlCommand = serde_json::from_str(r#"{"command":"configure","update_check":false}"#).unwrap();
        assert!(matches!(c, ControlCommand::Configure { update_check: Some(false), mode: None, .. }));
        let r = ControlReply::Update {
            update: Box::new(UpdateView { state: Verdict::Available, ..UpdateView::default() }),
        };
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.starts_with(r#"{"reply":"update","update":{"state":"AVAILABLE""#), "{json}");
        assert_eq!(serde_json::from_str::<ControlReply>(&json).unwrap(), r);
    }

    /// Automatic updates: the switch and the closed line are one more
    /// optional field and one more command, and a status from a build
    /// without them reads with `auto` absent.
    #[test]
    fn automatic_updates_are_additive() {
        let c: ControlCommand = serde_json::from_str(r#"{"command":"configure","update_auto":false}"#).unwrap();
        assert!(matches!(c, ControlCommand::Configure { update_auto: Some(false), update_check: None, .. }));
        let c: ControlCommand = serde_json::from_str(r#"{"command":"auto_result_seen","at_unix":1800000000}"#).unwrap();
        assert_eq!(c, ControlCommand::AutoResultSeen { at_unix: 1_800_000_000 });
        let mut old = serde_json::to_value(UpdateView::default()).unwrap();
        old.as_object_mut().unwrap().remove("auto");
        assert_eq!(serde_json::from_value::<UpdateView>(old).unwrap().auto, None);
        let v = UpdateView {
            auto: Some(AutoView {
                on: true,
                state: AUTO_READY.into(),
                waiting_for: Some("After today's vote.".into()),
                last: Some(AutoResultView {
                    outcome: AUTO_UPDATED.into(),
                    from: "0.1.0-rc.14".into(),
                    to: "0.1.0-rc.15".into(),
                    at_unix: 1_800_000_000,
                    line: "Updated to 0.1.0-rc.15.".into(),
                    asked: false,
                }),
                ..AutoView::default()
            }),
            ..UpdateView::default()
        };
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(json["auto"]["state"], "READY");
        assert_eq!(json["auto"]["last"]["outcome"], "UPDATED");
        assert_eq!(serde_json::from_value::<UpdateView>(json.clone()).unwrap(), v);
        // `refused`, from a node that has it, and an auto from one that hasn't.
        let mut refused = json.clone();
        refused["auto"]["refused"] = serde_json::json!({ "version": "0.1.0-rc.15", "why": AUTO_BY_HAND });
        let r = serde_json::from_value::<UpdateView>(refused).unwrap().auto.unwrap().refused.unwrap();
        assert_eq!((r.version.as_str(), r.why.as_str()), ("0.1.0-rc.15", "BY_HAND"));
        let mut before = json;
        before["auto"].as_object_mut().unwrap().remove("refused");
        assert_eq!(serde_json::from_value::<UpdateView>(before).unwrap().auto.unwrap().refused, None);
    }

    #[test]
    fn the_ui_additions_are_additive() {
        // B76: an older page's password fields are ignored, never kept;
        // there is no key to unlock.
        let c: ControlCommand = serde_json::from_str(
            r#"{"command":"generate_key","label":null,"password":"three words here","remember":false}"#,
        )
        .unwrap();
        assert_eq!(c, ControlCommand::GenerateKey { label: None, account: None });
        assert_eq!(
            serde_json::to_string(&ControlCommand::GenerateKey { label: None, account: None }).unwrap(),
            r#"{"command":"generate_key","label":null}"#
        );
        assert!(serde_json::from_str::<ControlCommand>(r#"{"command":"unlock","password":"x"}"#).is_err());
        assert!(serde_json::from_str::<ControlCommand>(r#"{"command":"forget_password"}"#).is_err());
        // A3: only the fields given.
        let c: ControlCommand = serde_json::from_str(r#"{"command":"configure","ui_lan":true}"#).unwrap();
        assert!(matches!(c, ControlCommand::Configure { ui_lan: Some(true), mode: None, .. }));
        // B76: a switch no release has is no field, so it changes nothing.
        let c: ControlCommand = serde_json::from_str(r#"{"command":"configure","run_before_login":true}"#).unwrap();
        assert_eq!(c, serde_json::from_str::<ControlCommand>(r#"{"command":"configure"}"#).unwrap());
        // rc.27: keep_awake is one ("Keep this computer awake while plugged in").
        let c: ControlCommand = serde_json::from_str(r#"{"command":"configure","keep_awake":false}"#).unwrap();
        assert!(matches!(c, ControlCommand::Configure { keep_awake: Some(false), local_time: None, .. }));
        let none =
            serde_json::to_string(&serde_json::from_str::<ControlCommand>(r#"{"command":"configure"}"#).unwrap());
        assert!(!none.unwrap().contains("keep_awake"), "unset, unwritten");
        // A4: keep_current is optional both ways.
        let d: ControlCommand =
            serde_json::from_str(r#"{"command":"draft_grant","account":"0x00","auth_version":null,"keys":[]}"#)
                .unwrap();
        assert!(matches!(d, ControlCommand::DraftGrant { keep_current: None, .. }));
        // A6, A7: bodies from an older build still read.
        let g: GrantView = serde_json::from_str(
            r#"{"account":"0x00","auth_version":1,"grant_hash":null,"ref_block_number":5,"keys":[],"state":"DRAFT"}"#,
        )
        .unwrap();
        assert_eq!((g.effective_from_day, g.seen_by, g.received_unix), (None, None, None));
        let n: NetworkView = serde_json::from_str(
            r#"{"cycle_day":1,"accounts":0,"keys":0,"w":0,"parties":0,"cap_inactive":true,"recent":[],"continents":[]}"#,
        )
        .unwrap();
        assert_eq!((n.next_keys, n.next_accounts), (None, None));
        assert_eq!((n.latest_certified_day, n.latest_final_day), (None, None));
    }

    /// D156: a status from an older build is a Watcher's, with no sources.
    #[test]
    fn the_role_and_the_history_sources_are_additive() {
        let d: DataView = serde_json::from_str(
            r#"{"anchor_number":null,"anchor_age_secs":null,"history":"NONE","history_progress_permille":null,
                "history_note":null,"class":null,"servers":[]}"#,
        )
        .unwrap();
        assert!(d.history_sources.is_empty() && d.history_sources_note.is_none());
        let v = HistorySourceView {
            peer_id: "12D3KooWExamplePeer".into(),
            location: "Tor, location unknown".into(),
            role: SOURCE_SIGNER.into(),
            accounts: vec!["0x5eed0000000000000000000000000000000000ab".into()],
            built_in: false,
        };
        let back: HistorySourceView = serde_json::from_str(&serde_json::to_string(&v).unwrap()).unwrap();
        assert_eq!(back, v);
        assert_eq!(watcher(), ROLE_WATCHER);
    }

    /// B96: who takes part and the connections are additive: a network
    /// view from an older build has neither, and both round-trip.
    #[test]
    fn the_members_and_the_connections_are_additive() {
        let old = r#"{"cycle_day":20771,"accounts":3,"keys":6,"w":10,"parties":3,"cap_inactive":true,"recent":[],
            "continents":[]}"#;
        let v: NetworkView = serde_json::from_str(old).unwrap();
        assert!(v.members.is_none() && v.connections.is_empty());
        let m = MembersView {
            cycle_day: 20_771,
            w: 10,
            signers_from: Some(20_758),
            accounts: vec![MemberAccount {
                wallet: "0x5eed0000000000000000000000000000000000ab".into(),
                tdh: 12,
                weight: 10,
                own: false,
                machines: vec![MemberMachine {
                    key_id: "0x01".into(),
                    code: "9f3a2c71".into(),
                    weight: 10,
                    own: false,
                    today: MEMBER_SIGNED.into(),
                    signed_unix: Some(1_794_620_000),
                    first_signed_day: Some(20_758),
                    first_signed_sure: true,
                    last_signed_day: Some(20_771),
                    unknown_after_last: Some(0),
                    signed_7: 4,
                    signed_30: 10,
                    known_7: 4,
                    known_30: 10,
                    unknown_7: 3,
                    unknown_30: 3,
                    report: Some(MemberReport {
                        cycle_day: 20_771,
                        infrastructure: Some("rack".into()),
                        continent: Some("EUROPE".into()),
                        country: Some("DE".into()),
                        software: Some(SOFTWARE_DEVELOPMENT.into()),
                        source_class: Some("VERIFIED".into()),
                        ..MemberReport::default()
                    }),
                    link: Some(LINK_TOR.into()),
                    place: None,
                    listed_from: None,
                }],
            }],
        };
        let c = ConnectionView {
            peer_id: "12D3KooWExamplePeer".into(),
            link: LINK_DIRECT.into(),
            role: PEER_VALIDATOR.into(),
            built_in: false,
            accounts: vec!["0x5eed0000000000000000000000000000000000ab".into()],
            keys: vec!["0x01".into()],
            agent_release: None,
        };
        let mut n = v.clone();
        n.members = Some(m);
        n.connections = vec![c];
        let back: NetworkView = serde_json::from_str(&serde_json::to_string(&n).unwrap()).unwrap();
        assert_eq!(back, n);
        // rc.26: a machine from an older build knows no day apart, and its
        // first day isn't sure.
        let old = r#"{"key_id":"0x01","code":"9f3a2c71","weight":10,"own":false,"today":"MISSED",
            "signed_unix":null,"first_signed_day":20758,"last_signed_day":20770,"signed_7":6,"signed_30":12,
            "report":null,"link":null}"#;
        let k: MemberMachine = serde_json::from_str(old).unwrap();
        assert_eq!((k.known_7, k.known_30, k.unknown_7, k.unknown_30), (0, 0, 0, 0));
        assert!(!k.first_signed_sure && k.unknown_after_last.is_none());
    }

    /// 0.31.2: a connection's release from identify is additive. Without
    /// one, a connection writes exactly the fields an older build wrote,
    /// with the same values; with one, it adds `agent_release` alone. A
    /// connection from an older build reads with none.
    #[test]
    fn a_connection_s_agent_release_is_additive() {
        let c = ConnectionView {
            peer_id: "12D3KooWExamplePeer".into(),
            link: LINK_TOR.into(),
            role: PEER_VALIDATOR.into(),
            built_in: true,
            accounts: vec!["0x5eed0000000000000000000000000000000000ab".into()],
            keys: vec!["0x01".into()],
            agent_release: None,
        };
        let before = serde_json::json!({
            "peer_id": "12D3KooWExamplePeer",
            "link": "TOR",
            "role": "VALIDATOR",
            "built_in": true,
            "accounts": ["0x5eed0000000000000000000000000000000000ab"],
            "keys": ["0x01"],
        });
        assert_eq!(serde_json::to_value(&c).unwrap(), before, "the old fields, unchanged");
        let old: ConnectionView = serde_json::from_value(before.clone()).unwrap();
        assert_eq!(old, c, "an older build's connection reads with no release");
        let on = ConnectionView { agent_release: Some("0.31.2".into()), ..c.clone() };
        let mut after = before;
        after["agent_release"] = "0.31.2".into();
        assert_eq!(serde_json::to_value(&on).unwrap(), after);
        let back: ConnectionView = serde_json::from_value(after).unwrap();
        assert_eq!(back, on);
        // An older reader, which knows the old fields only, still reads it.
        #[derive(Deserialize)]
        #[allow(dead_code)]
        struct OlderConnection {
            peer_id: String,
            link: String,
            role: String,
            built_in: bool,
            accounts: Vec<String>,
            keys: Vec<String>,
        }
        let o: OlderConnection = serde_json::from_str(&serde_json::to_string(&on).unwrap()).unwrap();
        assert_eq!((o.peer_id, o.keys), ("12D3KooWExamplePeer".to_string(), vec!["0x01".to_string()]));
    }

    /// 0.31.2: what a peer named reaches the API as a release of at most 32
    /// letters, digits, `.`, `+` or `-`, else as "unknown".
    #[test]
    fn a_peer_s_release_is_shown_only_in_a_safe_form() {
        for r in ["0.31.2", "0.1.0-rc.9", "0.31.2+build.7", "9".repeat(MAX_AGENT_RELEASE_CHARS).as_str()] {
            assert_eq!(agent_release_shown(r), r, "{r:?}");
        }
        for odd in [
            "",
            " ",
            "0.31.2 ",
            "0.31.2;rm -rf",
            "0.31.2\u{7}",
            "0.31.2\u{1b}[2J",
            "<script>",
            "0.31.2\"",
            "0.31.\u{2e3}2",
            "0.31.2/x",
            "\u{ff10}.31.2",
            "9".repeat(MAX_AGENT_RELEASE_CHARS + 1).as_str(),
            "x".repeat(10_000).as_str(),
        ] {
            assert_eq!(agent_release_shown(odd), AGENT_RELEASE_UNKNOWN, "{odd:?}");
        }
    }

    #[test]
    fn a_new_record_is_empty() {
        let w = WindowView { opens: 0, closes: 68_400, final_at: 70_200, frozen_at: 604_800, late: false };
        let r = CycleRecord::new(1, CycleState::Closed, w, 5);
        let back: CycleRecord = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(back, r);
        assert_eq!(back.format, STATUS_FORMAT);
    }

    /// rc.27: the power view and the keep-awake switch are additive: a
    /// status and settings from an older build read with neither, and
    /// neither is written unset.
    #[test]
    fn the_power_view_and_the_keep_awake_switch_are_additive() {
        let old: StatusSnapshot = serde_json::from_str(include_str!("../tests/diagnose_status.json")).unwrap();
        assert_eq!(old.power, None);
        assert!(serde_json::to_value(&old).unwrap().get("power").is_none());
        assert!(!serde_json::to_string(&SettingsView::default()).unwrap().contains("keep_awake"));
        let p = PowerView { kept_awake: true, battery: true, filevault: true, ..PowerView::default() };
        let now = StatusSnapshot { power: Some(p.clone()), ..old };
        let json = serde_json::to_value(&now).unwrap();
        assert_eq!(json["power"]["kept_awake"], true);
        assert!(json["power"].get("problem").is_none(), "no problem, no field");
        assert_eq!(serde_json::from_value::<StatusSnapshot>(json).unwrap().power, Some(p));
    }
}
