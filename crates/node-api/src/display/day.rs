//! `day`: the one state of the day that Today, This computer, History, Keys
//! and `validator status` show (inventory D1, D15). Before, the page
//! (views.js `derive`) and the CLI (`state_answer`) each worked it out in
//! their own order, and a state could hide another: a pause under a
//! blocked Tor, a day already signed under a blocked Tor.
//!
//! [`day`] is pure: it reads a narrow copy of the status, the network view
//! and the keys view ([`DayIn`]), made from their JSON, so the node, the CLI
//! and the shared vectors (`vectors/display/day.json`, recorded from the
//! page's own tests) all feed it the same way. The first match in the
//! order below wins; flags that a state must not hide ([`DayView::signed`],
//! [`DayView::stopping`]) are carried beside it.

use super::TorUse;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The network's first day on mainnet (Sun 1 Nov 2026), as the release
/// names it.
pub const MAINNET_FIRST_DAY: u32 = 20_758;
const DAY: u64 = 86_400;
/// A day's certificate is final 19:30 UTC that day, unless its window ran
/// late.
const FINAL_SECS: u64 = 19 * 3600 + 1800;

/// The day's state, first match wins (see [`day`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DayState {
    /// No validator key yet.
    NoKey,
    /// The account's authorization changed, or went away, and this
    /// computer didn't submit the change (the safety lane's GRANT_CHANGED,
    /// while it needs the holder): what a stolen wallet of the account
    /// does, so it leads over every state its grant can bring about.
    GrantChanged,
    /// The holder's authorization lists no keys from today on: stopped.
    Ended,
    /// A key, and no authorization for it yet.
    NotAuthorized,
    /// This computer stopped a key it saw signing on another computer.
    Elsewhere,
    /// Its Ethereum data won't open (the eth lane's DATA_STORE): nothing
    /// it says of the history or the day holds meanwhile.
    DataStore,
    /// No internet connection.
    Offline,
    /// The network wants a browser sign-in first.
    Portal,
    /// Tor can't get through here, or was lost.
    TorBlocked,
    /// The clock is off.
    Clock,
    /// The account is excluded for now.
    Excluded,
    /// Signing is paused, before today's signature.
    Paused,
    /// Authorized, but today's list doesn't count the key.
    NotCounted,
    /// No certificate known anywhere: the network's first day is ahead.
    Launch,
    /// No certificate known here, though the network has run for days.
    Joining,
    /// Taking or checking the network's history.
    Syncing,
    /// The history is checked and both programs agree on today's TDH. No key has signed yet.
    Ready,
    /// Authorized from a later day.
    Authorized,
    /// Waiting for the day's data.
    Waiting,
    /// Waiting for Ethereum's finality for over 30 minutes.
    EthWait,
    /// Computing the day before, whose TDH weighs today's signatures.
    ComputingEarlier,
    /// Ethereum's servers aren't answering.
    Servers,
    /// Computing the day.
    Computing,
    /// Validators signed different results for the day.
    Differs,
    /// Signed; the vote not taken by another validator yet.
    Sending,
    /// Signed and sent.
    Sent,
    /// Signed, and in the day's certificate.
    InCertificate,
    /// The day is final with this computer's signature.
    Final,
    /// The day is final without this computer's signature.
    FinalWithout,
    /// The two TDH programs disagreed: nothing signed.
    Error,
    /// Not in the authorization for the day.
    NotGranted,
    /// The key's signing record is missing.
    SignerState,
    /// The day's window passed without a signature.
    Missed,
}

/// [`day`]'s answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayView {
    /// The day's state.
    pub state: DayState,
    /// This computer's key signed the day (shown beside any state: a
    /// pause, a blocked Tor or a dropped connection after the signature
    /// changes nothing about it).
    pub signed: bool,
    /// While the holder's authorization stops all keys from a later day:
    /// that day.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopping: Option<u32>,
    /// [`DayState::Syncing`] at the moment day one became agreed: the page
    /// may show "Day one is agreed." once, by its own record of having
    /// shown it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub day_one_agreed: bool,
    /// The network signed more than one result for the day (the
    /// certificate's SPLIT flag). Set on any signed or final day whose
    /// state isn't [`DayState::Differs`], whatever this computer signed or
    /// didn't: the page and the CLI say it as the network's note ("Some
    /// validators signed a different result today.", the day named as the
    /// page names it), never as this computer's. Only a root this computer
    /// signed that isn't the certificate's, or another root as heavy as
    /// the certificate's, makes the day [`DayState::Differs`], and then
    /// this stays false. Absent when false, so older readers and the fakes
    /// read the same JSON.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub split: bool,
}

// ------------------------------------------------------------------ the input

/// What [`day`] reads: the status, the network view and the keys view's
/// grants, each narrowed to the fields it reads, all optional, made from
/// their JSON ([`DayIn::from_json`]).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct DayIn {
    /// `GET /api/v1/status`.
    pub status: St,
    /// `GET /api/v1/network`, when it is known.
    pub network: Option<Net>,
    /// `GET /api/v1/keys`, when it is known.
    pub keys: Option<Keys>,
    /// Older records a reader holds beside the status's eight.
    pub cycles: Vec<Cycle>,
}

#[allow(missing_docs)]
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct St {
    pub today: u32,
    pub now_unix: u64,
    pub setup_pending: Vec<String>,
    pub signing_paused: bool,
    pub network: NetInfo,
    pub tor: Tor,
    pub clock: ClockIn,
    pub data: Data,
    pub keys: Vec<Key>,
    pub cycles: Vec<Cycle>,
    pub account: Option<Account>,
    pub alerts: Vec<AlertIn>,
}

/// An open alert, as much as [`day`] reads of it: its code, and what
/// tells whether it needs the holder now (`needs_you` as the node served
/// it, else the table's rule on its level, day and time).
#[allow(missing_docs)]
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct AlertIn {
    pub id: String,
    pub code: String,
    pub level: Option<crate::types::AlertLevel>,
    pub cycle_day: Option<u32>,
    pub raised_unix: u64,
    pub acknowledged: bool,
    pub needs_you: Option<bool>,
}

impl AlertIn {
    /// Whether it needs the holder at `now_unix`, as the node serves it
    /// (`alerts::served_needs_you`).
    fn needs_you(&self, now_unix: u64) -> bool {
        let a = crate::types::Alert {
            id: self.id.clone(),
            level: self.level.unwrap_or(crate::types::AlertLevel::AL4),
            code: self.code.clone(),
            cycle_day: self.cycle_day,
            message: String::new(),
            raised_unix: self.raised_unix,
            acknowledged: self.acknowledged,
            needs_you: self.needs_you,
            keys: vec![],
        };
        crate::alerts::served_needs_you(&a, now_unix)
    }
}

#[allow(missing_docs)]
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct NetInfo {
    pub kind: String,
    pub chain_id: String,
    pub signed_tdh_from: Option<u32>,
}

#[allow(missing_docs)]
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Tor {
    pub r#use: Option<TorUse>,
}

#[allow(missing_docs)]
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct ClockIn {
    pub health: String,
}

#[allow(missing_docs)]
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Data {
    pub history: String,
    pub history_progress_permille: Option<u32>,
    pub history_held: Option<bool>,
}

#[allow(missing_docs)]
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Key {
    pub key: KeyId,
    pub granted_for: Option<String>,
    pub standing: String,
    pub excluded_until: Option<u32>,
    pub elsewhere: Option<Value>,
    pub last_signed_day: Option<u32>,
    pub first_signed_day: Option<u32>,
    pub counts_from_day: Option<u32>,
    pub listed_since_day: Option<u32>,
    pub unlisted: bool,
}

#[allow(missing_docs)]
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct KeyId {
    pub key_id: String,
    pub created_unix: Option<u64>,
}

#[allow(missing_docs)]
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Cycle {
    pub day: u32,
    pub state: String,
    pub waiting: Option<String>,
    pub not_signed: Option<String>,
    pub window: Window,
    pub keys: Vec<Outcome>,
    pub certificate: Option<Cert>,
    pub other_roots: Vec<Cert>,
    pub history_kind: Option<String>,
    pub dual_run: Option<crate::types::DualRunReport>,
    pub cycle_root: Option<String>,
}

#[allow(missing_docs)]
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Window {
    pub opens: u64,
}

#[allow(missing_docs)]
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Outcome {
    pub outcome: String,
    pub reason: Option<String>,
    pub in_certificate: bool,
    pub published_unix: Option<u64>,
}

#[allow(missing_docs)]
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Cert {
    pub cycle_day: u32,
    pub cycle_root: String,
    pub flags: Vec<String>,
    pub signed_weight: u64,
    pub ours: Option<bool>,
    pub signed_keys: u32,
    pub signing_accounts: u32,
}

#[allow(missing_docs)]
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Account {
    pub latest_grant: Option<Grant>,
    pub account_grant: Option<Grant>,
    pub wallets: Vec<String>,
    pub wallets_known: bool,
}

#[allow(missing_docs)]
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Net {
    pub recent: Vec<Cert>,
    pub newest_agreed: Option<Cert>,
    pub first_day: Option<u32>,
    pub first_day_exact: bool,
    pub latest_certified_day: Option<u32>,
}

#[allow(missing_docs)]
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Keys {
    pub grants: Vec<Grant>,
}

#[allow(missing_docs)]
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Grant {
    pub account: String,
    pub ref_block_number: u64,
    pub keys: Vec<(String, Value)>,
    pub effective_from_day: Option<u32>,
    pub state: String,
    pub auth_version: u64,
}

impl DayIn {
    /// From the views' JSON (`/api/v1/status`, `/network`, `/keys`).
    pub fn from_json(status: Value, network: Option<Value>, keys: Option<Value>) -> Result<DayIn, serde_json::Error> {
        Ok(DayIn {
            status: serde_json::from_value(status)?,
            network: network.map(serde_json::from_value).transpose()?,
            keys: keys.map(serde_json::from_value).transpose()?,
            cycles: vec![],
        })
    }

    /// This computer's keys, its current one first, as every reader orders
    /// them: listed by an authorization, else signing today, else none;
    /// then the newest made.
    pub fn order_keys(&mut self) {
        let mut v: Vec<(usize, Key)> = std::mem::take(&mut self.status.keys).into_iter().enumerate().collect();
        v.sort_by_key(|(i, k)| key_rank(&k.standing, k.granted_for.is_some(), k.unlisted, k.key.created_unix, *i));
        self.status.keys = v.into_iter().map(|(_, k)| k).collect();
    }
}

/// Where a key sorts among this computer's keys (the first is its current
/// one): one that no authorization of the computer's accounts lists now
/// last (rc.26, KeyView::unlisted: it can't count for the account again);
/// then listed by an authorization, else signing today, else none; then
/// the newest made, then the last listed. One rule for the day, the CLI and
/// the page (app.js orderKeys).
pub fn key_rank(standing: &str, granted: bool, unlisted: bool, created_unix: Option<u64>, index: usize) -> impl Ord {
    let listed = if ["AUTHORIZED", "AUTHORIZED_LATER", "NOT_COUNTED"].contains(&standing) {
        0
    } else if granted {
        1
    } else {
        2
    };
    (unlisted, listed, std::cmp::Reverse(created_unix.unwrap_or(0)), std::cmp::Reverse(index))
}

// ------------------------------------------------------------------ helpers

const COUNTED: [&str; 3] = ["AUTHORIZED", "AUTHORIZED_LATER", "NOT_COUNTED"];
const NOT_ITS_DAY: [&str; 4] = ["NOT_GRANTED", "BEFORE_GRANT", "BEFORE_START", "BEFORE_HISTORY"];
const FINAL_STATES: [&str; 2] = ["CERTIFIED", "FROZEN"];

fn same_id(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn is_final(c: &Cert) -> bool {
    c.flags.iter().any(|f| f == "FINAL")
}

/// A certificate is final once flagged, or from its day's final time on
/// unless its window ran late.
fn final_now(c: &Cert, now: u64) -> bool {
    is_final(c) || (!c.flags.iter().any(|f| f == "LATE") && now >= u64::from(c.cycle_day) * DAY + FINAL_SECS)
}

fn record_of(i: &DayIn, day: u32) -> Option<&Cycle> {
    i.status.cycles.iter().find(|c| c.day == day).or_else(|| i.cycles.iter().find(|c| c.day == day))
}

fn outcome_rank(o: &Outcome) -> u8 {
    if o.in_certificate {
        0
    } else if o.outcome == "SIGNED" {
        1
    } else if o.outcome == "PENDING" {
        2
    } else if o.reason.as_deref().is_some_and(|r| NOT_ITS_DAY.contains(&r)) {
        4
    } else {
        3
    }
}

/// This computer's outcome for a day: the best of its keys'.
fn own_key(rec: Option<&Cycle>) -> Option<&Outcome> {
    let ks = &rec?.keys;
    ks.iter().enumerate().min_by_key(|(i, o)| (outcome_rank(o), *i)).map(|(_, o)| o)
}

fn own_root(rec: &Cycle, c: &Cert) -> bool {
    c.ours == Some(true) || rec.cycle_root.as_deref().is_some_and(|r| r.eq_ignore_ascii_case(&c.cycle_root))
}

/// Signed, and the only signature held for the day is its own.
fn lone_own(rec: &Cycle) -> bool {
    let (Some(c), Some(own)) = (rec.certificate.as_ref(), own_key(Some(rec))) else { return false };
    if own.outcome != "SIGNED" || !rec.other_roots.is_empty() || c.flags.iter().any(|f| f == "SPLIT") {
        return false;
    }
    own_root(rec, c) && c.signed_keys <= 1 && c.signing_accounts <= 1
}

fn is_test(i: &DayIn) -> bool {
    i.status.network.kind == "devnet"
}

fn chain_number(i: &DayIn) -> u32 {
    let id = &i.status.network.chain_id;
    id.rsplit_once('-').and_then(|(_, n)| n.parse().ok()).filter(|_| id.contains('-')).unwrap_or(1)
}

/// The network's day one: the node's own answer where it is sure, else
/// the release's (on a later chain, its first day).
fn network_first_day(i: &DayIn) -> Option<u32> {
    let net = i.network.as_ref();
    let f = net.and_then(|n| n.first_day);
    if !is_test(i) {
        if let (Some(f), true) = (f, net.is_some_and(|n| n.first_day_exact)) {
            return Some(f);
        }
        if chain_number(i) >= 2 {
            if let Some(s) = i.status.network.signed_tdh_from {
                return Some(s);
            }
        }
        return Some(MAINNET_FIRST_DAY);
    }
    f
}

/// The authorization of this computer's account held here, never a draft
/// and never a void one (two different grants of one version, so neither
/// counts): each of its current wallets' newest (greatest authVersion),
/// then the greatest by (refBlockNumber, authVersion), as resolution ranks
/// one wallet's grant against another's (P53 §5.3). Once the node knows the
/// account's wallets ([`Account::wallets_known`]), a wallet that left it is
/// none of them: its old grants never stand for the account (rc.26; before,
/// the greatest authVersion of every wallet that ever listed a key here). A
/// void grant is passed over for the wallet's one before it, where
/// resolution counts none of that wallet's: the day's display model reads
/// it so, and its vectors with it. The page's views.js latestGrant is its
/// twin.
fn latest_grant(i: &DayIn) -> Option<&Grant> {
    let held = i.keys.iter().flat_map(|k| k.grants.iter());
    let account = i.status.account.as_ref();
    let own =
        account.and_then(|a| a.account_grant.as_ref()).into_iter().chain(account.and_then(|a| a.latest_grant.as_ref()));
    let member = |g: &Grant| match account.filter(|a| a.wallets_known && !a.wallets.is_empty()) {
        Some(a) => g.account.is_empty() || a.wallets.iter().any(|w| same_id(w, &g.account)),
        None => true,
    };
    // Each wallet's newest, in the order its wallet first comes.
    let mut wallets: Vec<(String, &Grant)> = Vec::new();
    for g in held.chain(own).filter(|g| g.state != "DRAFT" && g.state != "VOIDED" && member(g)) {
        let k = g.account.to_ascii_lowercase();
        match wallets.iter_mut().find(|(w, _)| *w == k) {
            Some((_, top)) if g.auth_version > top.auth_version => *top = g,
            Some(_) => {}
            None => wallets.push((k, g)),
        }
    }
    wallets.into_iter().map(|(_, g)| g).fold(None, |best: Option<&Grant>, g| match best {
        Some(b) if (b.ref_block_number, b.auth_version) >= (g.ref_block_number, g.auth_version) => Some(b),
        _ => Some(g),
    })
}

fn lists_key(g: Option<&Grant>, me: Option<&Key>) -> bool {
    match (g, me) {
        (Some(g), Some(me)) => g.keys.iter().any(|(id, _)| same_id(id, &me.key.key_id)),
        _ => false,
    }
}

struct NetFacts {
    day1: Option<u32>,
    any: bool,
    first: Option<u32>,
    /// The heaviest certificate per day, newest first.
    days: Vec<Cert>,
}

fn net_facts(i: &DayIn) -> NetFacts {
    let mut certs: Vec<&Cert> = vec![];
    if let Some(n) = &i.network {
        certs.extend(n.recent.iter());
    }
    for r in i.status.cycles.iter().chain(i.cycles.iter()) {
        certs.extend(r.certificate.iter());
        certs.extend(r.other_roots.iter());
    }
    if let Some(a) = i.network.as_ref().and_then(|n| n.newest_agreed.as_ref()) {
        certs.push(a);
    }
    let mut days: Vec<u32> = certs.iter().map(|c| c.cycle_day).collect();
    if let Some(f) = i.network.as_ref().and_then(|n| n.first_day) {
        days.push(f);
    }
    let mut by_day: std::collections::BTreeMap<u32, &Cert> = std::collections::BTreeMap::new();
    for c in &certs {
        let keep = match by_day.get(&c.cycle_day) {
            None => true,
            Some(b) => c.signed_weight > b.signed_weight || (is_final(c) && !is_final(b)),
        };
        if keep {
            by_day.insert(c.cycle_day, c);
        }
    }
    NetFacts {
        day1: network_first_day(i),
        any: !certs.is_empty() || i.network.as_ref().is_some_and(|n| n.latest_certified_day.is_some()),
        first: days.iter().copied().min(),
        days: by_day.into_values().rev().cloned().collect(),
    }
}

/// The day this computer's key counts from.
fn counts_from(i: &DayIn, me: Option<&Key>, g: Option<&Grant>, net: &NetFacts) -> Option<u32> {
    let mut from = None;
    if let Some(me) = me.filter(|m| m.counts_from_day.is_some() && COUNTED.contains(&m.standing.as_str())) {
        from = me.counts_from_day;
    } else if lists_key(g, me) {
        from = g.and_then(|g| g.effective_from_day).filter(|d| *d != 0);
    }
    if let (Some(f), Some(l)) =
        (from, me.filter(|m| COUNTED.contains(&m.standing.as_str())).and_then(|m| m.listed_since_day))
    {
        from = Some(f.min(l));
    }
    let from = from?;
    let held = i.status.cycles.iter().chain(i.cycles.iter()).find(|r| r.day == from);
    match (held, net.first) {
        (Some(h), Some(first)) if h.certificate.is_none() && first > from => Some(first),
        _ => Some(from),
    }
}

fn authorized(me: Option<&Key>, g: Option<&Grant>) -> bool {
    me.is_some_and(|m| m.granted_for.is_some() || COUNTED.contains(&m.standing.as_str())) || lists_key(g, me)
}

// ------------------------------------------------------------------ the rule

/// The eth lane's alert while its Ethereum data won't open.
const DATA_STORE: &str = "DATA_STORE";
/// The safety lane's alert when the account's authorization changed and
/// this computer didn't submit it.
const GRANT_CHANGED: &str = "GRANT_CHANGED";

/// The day's state; first match wins, in this order:
/// 1. no key; the account's authorization changed and this computer didn't
///    make the change (unless the account is excluded or a key signed
///    elsewhere); an authorization that stopped every key; no
///    authorization;
/// 2. a key stopped because it signed elsewhere; before today's signature,
///    Ethereum's data that won't open;
/// 3. before today's signature: no internet, a sign-in page, Tor blocked
///    or lost; the clock off; excluded; paused (before today's
///    signature); not counted;
/// 4. the history: none yet, or still checked;
/// 5. ready; authorized from a later day;
/// 6. the day's record: not signed and why, open or closed and what it
///    waits for, computing, two results, signed, final.
pub fn day(i: &DayIn) -> DayView {
    use DayState as D;
    let st = &i.status;
    let today = st.today;
    let now = st.now_unix;
    // Status can still contain yesterday's record before today's first cycle opens.
    let rec = record_of(i, today);
    let own = own_key(rec);
    let own_signed = own.is_some_and(|o| o.outcome == "SIGNED");
    let me = st.keys.first();
    let net = net_facts(i);
    let mut finals: Vec<&Cert> = i.network.iter().flat_map(|n| n.recent.iter()).filter(|c| final_now(c, now)).collect();
    if finals.is_empty() {
        finals = net.days.iter().filter(|c| is_final(c)).collect();
    }
    let g = latest_grant(i);
    let from = counts_from(i, me, g, &net);
    let pending = |p: &str| st.setup_pending.iter().any(|x| x == p);
    let mut out =
        DayView { state: D::Waiting, signed: own_signed, stopping: None, day_one_agreed: false, split: false };
    let pick = |mut o: DayView, s: DayState| {
        o.state = s;
        o
    };

    if pending("KEY") {
        return pick(out, D::NoKey);
    }
    let excluded_now = me.and_then(|m| m.excluded_until).is_some_and(|u| u > today);
    let elsewhere = st.keys.iter().any(|k| k.elsewhere.as_ref().is_some_and(|e| !e.is_null())) && !excluded_now;
    // A change of the account's authorization this computer didn't make
    // (safety lane): a stolen wallet can stop every key, drop this one or
    // void the grant, and the states that follow would ask the holder to
    // sign again, from a wallet the thief may hold too. So it leads, but
    // never over an exclusion or a key that signed elsewhere, whose steps
    // come first.
    let changed = !excluded_now && !elsewhere && st.alerts.iter().any(|a| a.code == GRANT_CHANGED && a.needs_you(now));
    if let Some(g) = g.filter(|g| g.keys.is_empty()) {
        if let Some(eff) = g.effective_from_day {
            if eff <= today && me.is_none_or(|m| m.granted_for.is_none()) && !changed {
                return pick(out, D::Ended);
            }
            if eff > today {
                out.stopping = Some(eff);
            }
        }
    }
    if changed {
        return pick(out, D::GrantChanged);
    }
    if me.is_some_and(|m| m.standing == "ENDED" && m.granted_for.is_none()) && out.stopping.is_none() {
        return pick(out, D::Ended);
    }
    if pending("GRANT") && !authorized(me, g) {
        return pick(out, D::NotAuthorized);
    }
    if elsewhere {
        return pick(out, D::Elsewhere);
    }
    // Its Ethereum data won't open: the status then reads no history even
    // where it holds one (the eth lane), so nothing below holds. A day
    // already signed stays signed, as for a connection lost.
    let store_down = st.alerts.iter().any(|a| a.code == DATA_STORE);
    if !own_signed && store_down {
        return pick(out, D::DataStore);
    }
    // Once today is signed, the connection changes nothing about the day
    // (LB3): the machine's own lines say what Tor is doing.
    if !own_signed {
        match st.tor.r#use {
            Some(TorUse::Offline) => return pick(out, D::Offline),
            Some(TorUse::Portal) => return pick(out, D::Portal),
            Some(TorUse::Blocked | TorUse::Failed | TorUse::Lost | TorUse::ProxyDown) => {
                return pick(out, D::TorBlocked)
            }
            _ => {}
        }
    }
    if st.clock.health == "OFF" {
        return pick(out, D::Clock);
    }
    if excluded_now {
        return pick(out, D::Excluded);
    }
    if st.signing_paused && !own_signed {
        return pick(out, D::Paused);
    }
    if me.is_some_and(|m| m.standing == "NOT_COUNTED" && m.granted_for.is_none()) && !own_signed {
        return pick(out, D::NotCounted);
    }
    let ever_signed = st.keys.iter().any(|k| k.last_signed_day.is_some()) || own_signed;
    let before_any = if net.day1.is_some_and(|d| today > d) { D::Joining } else { D::Launch };
    let history = st.data.history.as_str();
    let hp = st.data.history_progress_permille;
    // While its Ethereum data won't open the history reads NONE whatever
    // it holds: a day signed goes by its record.
    if history == "NONE" && !store_down {
        if finals.is_empty() {
            return pick(out, before_any);
        }
        let day_one = net.day1.is_none_or(|d| finals[0].cycle_day == d);
        out.day_one_agreed = day_one && finals.len() == 1 && hp.is_none();
        return pick(out, D::Syncing);
    }
    if history == "NETWORK_AGREED" && hp.is_some_and(|p| p < 1000) {
        let day_one = finals.len() == 1 && net.day1.is_none_or(|d| finals[0].cycle_day == d);
        out.day_one_agreed = day_one && hp.is_some_and(|p| (100..=800).contains(&p));
        return pick(out, if net.any || out.day_one_agreed { D::Syncing } else { before_any });
    }
    if !ever_signed
        && rec.is_some_and(|r| {
            (r.state == "CLOSED" || r.state == "OPEN") && r.waiting.as_deref() == Some("WAITING_HISTORY")
        })
    {
        return pick(out, if net.any { D::Syncing } else { before_any });
    }
    if !net.any && !ever_signed {
        return pick(out, before_any);
    }
    // A certificate can arrive before this computer finishes checking the day.
    // Only its own two programs can establish agreement, and only for today.
    let checked = |kind: &str| matches!(kind, "FULL_CHECK" | "NETWORK_AGREED") || (is_test(i) && kind == "REPLAY");
    let completed = rec.is_some_and(|r| {
        let reason = own.and_then(|o| o.reason.as_deref()).or(r.not_signed.as_deref());
        let expected = match reason {
            Some("BEFORE_START" | "BEFORE_HISTORY" | "BEFORE_GRANT") => true,
            Some("NOT_GRANTED") => lists_key(g, me),
            None => FINAL_STATES.contains(&r.state.as_str()),
            _ => false,
        };
        // The best key alone cannot speak for a second key still trying to sign.
        let settled = r
            .keys
            .iter()
            .all(|k| k.outcome == "NOT_SIGNED" && k.reason.as_deref().is_some_and(|why| NOT_ITS_DAY.contains(&why)));
        r.day == today
            && settled
            && (r.state == "NOT_SIGNED" || FINAL_STATES.contains(&r.state.as_str()))
            && expected
            && r.waiting.is_none()
            && r.cycle_root.as_ref().is_some_and(|root| !root.is_empty())
            && r.history_kind.as_deref().is_some_and(checked)
            && r.dual_run.as_ref().is_some_and(crate::types::DualRunReport::agreed)
    });
    // A retired key may survive only in the local cycle records. A current
    // key may have a first signature older than the records we still keep.
    let prior_signature = || {
        st.keys.iter().any(|k| k.first_signed_day.is_some())
            || st.cycles.iter().chain(&i.cycles).any(|c| c.keys.iter().any(|k| k.outcome == "SIGNED"))
    };
    if !ever_signed
        && authorized(me, g)
        && checked(history)
        && hp.is_none_or(|p| p == 1000)
        && st.data.history_held.unwrap_or_else(|| !pending("HISTORY"))
        && completed
        && !prior_signature()
    {
        return pick(out, D::Ready);
    }
    let later = from.is_some_and(|f| f > today);
    if me.is_some_and(|m| m.granted_for.is_none())
        && !own_signed
        && (later || (own.is_some_and(|o| o.reason.as_deref() == Some("NOT_GRANTED")) && lists_key(g, me)))
    {
        return pick(out, D::Authorized);
    }
    let Some(rec) = rec else { return pick(out, D::Waiting) };
    // Two results only where this computer's own is not the day's: its
    // signed root isn't the certificate's, or another root weighs as much
    // as the certificate. The network's SPLIT flag alone is not this
    // computer's (0.29.1: it read "Other result" on every validator of a
    // split day, the certificate's signers too); it is said as the
    // network's note (`split`).
    let differs = rec.certificate.as_ref().is_some_and(|c| {
        own_signed
            && !lone_own(rec)
            && (!own_root(rec, c) || rec.other_roots.iter().any(|o| o.signed_weight >= c.signed_weight))
    });
    // Said beside a signed or final day only (below): a day still being
    // computed or waited on says its own state alone.
    let split = !differs && rec.certificate.as_ref().is_some_and(|c| c.flags.iter().any(|f| f == "SPLIT"));
    let not_signed = own
        .filter(|o| o.outcome == "NOT_SIGNED")
        .and_then(|o| o.reason.clone())
        .filter(|r| !r.is_empty())
        .or_else(|| rec.not_signed.clone().filter(|r| !r.is_empty()));
    if rec.state == "NOT_SIGNED" || (FINAL_STATES.contains(&rec.state.as_str()) && not_signed.is_some()) {
        return pick(
            out,
            match not_signed.as_deref().unwrap_or("") {
                "BEFORE_START" | "BEFORE_HISTORY" | "BEFORE_GRANT" => {
                    if authorized(me, g) {
                        D::Authorized
                    } else {
                        D::Waiting
                    }
                }
                "DUAL_RUN_MISMATCH" => D::Error,
                "NOT_GRANTED" if lists_key(g, me) => D::Authorized,
                "NOT_GRANTED" => D::NotGranted,
                "SIGNER_STATE" => D::SignerState,
                "EXCLUDED" => D::Excluded,
                // Missed while paused: said as paused only while it still is;
                // once resumed, a missed day like any other.
                "PAUSED" if st.signing_paused => D::Paused,
                _ => D::Missed,
            },
        );
    }
    if rec.state == "OPEN" || rec.state == "CLOSED" {
        let age = now.saturating_sub(rec.window.opens);
        return pick(
            out,
            match rec.waiting.as_deref() {
                Some("WAITING_FINALITY") if age > 1800 => D::EthWait,
                Some("WAITING_SOURCE") => D::Servers,
                Some("WAITING_WEIGHTS") => D::ComputingEarlier,
                // A step held until the clock is trusted (safety lane).
                Some("CLOCK") => D::Clock,
                _ => D::Waiting,
            },
        );
    }
    if rec.state == "COMPUTING" {
        return pick(out, D::Computing);
    }
    if differs {
        return pick(out, D::Differs);
    }
    if rec.state == "SIGNED" {
        out.split = split;
        return pick(
            out,
            if own.is_some_and(|o| o.in_certificate) {
                D::InCertificate
            } else if own.is_some_and(|o| o.published_unix.is_some()) {
                D::Sent
            } else {
                D::Sending
            },
        );
    }
    if FINAL_STATES.contains(&rec.state.as_str()) {
        out.split = split;
        return pick(out, if own.is_some_and(|o| o.in_certificate) { D::Final } else { D::FinalWithout });
    }
    pick(out, D::Waiting)
}
