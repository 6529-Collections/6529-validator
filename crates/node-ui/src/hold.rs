//! `/api/v1/chain/id/hold`: a signed transaction this node keeps and sends
//! at its `notBefore`, while it runs (DESIGN.md Part C, 3.3: the cancel
//! window on a large first payment, and payments that wait for a time).
//!
//! - `POST /api/v1/chain/id/hold` `{ "submit": <the body /chain/id/submit
//!   takes>, "notBeforeMs": n }` keeps it, under the txId of the
//!   transaction it carries, read from its bytes ([`submit_tx_id`]); a
//!   `"txId"` given beside it must be that one, so a wrong label can
//!   neither take another entry's place nor cancel it. Admin and JSON, as
//!   every chain write. `notBeforeMs` is when the node sends it; the chain
//!   still judges the transaction's own window, so a wrong value only
//!   sends early (the refusal is retried) or late.
//! - `GET /api/v1/chain/id/hold` lists what is held and what became of it,
//!   to a signed-in caller only (a session or the admin token): when a
//!   payment goes is the holder's business.
//! - `POST /api/v1/chain/id/hold/cancel` `{ "txId": "0x<64>" }` drops one
//!   that is still waiting. The node never relays a held transaction before
//!   its time, so a cancel here is final for the copy the node holds.
//! - A txId the list holds past waiting isn't held again: cancelled, 409
//!   `already_cancelled`; sent (or unconfirmed, failed, not landed), 409
//!   `already_sent`. So a page's stale copy can't send it a second time.
//!   A refused one may be held again. The list keeps a settled entry an
//!   hour ([`KEEP_SETTLED_MS`]); the node also remembers the txId alone,
//!   from the moment it settles, with the same answers, until the
//!   transaction's own `expiresAt` ([`PAST_MARGIN_MS`] after it), at most
//!   [`MAX_PAST`] of them. Those txIds, their ends and how they settled
//!   are kept in [`PAST_FILE`] in the data folder, so a restart remembers
//!   them too; a file that is missing or doesn't read starts an empty
//!   memory, with a log line.
//!
//! Nothing signed is written to disk, by design: a restart forgets every
//! held transaction (the list then comes back empty, which the page reads
//! as "send it again or let it go"), and remembers only the txIds above.
//! At most [`MAX_HELD`]
//! at once, each at most a day ahead ([`MAX_AHEAD_MS`], a validity
//! window's longest). A send the chain refuses as too early (0x0302, the
//! node's clock ahead of the block's), or that the node's pool turns away
//! as busy (submit's 503 [`POOL_BUSY`], before the pool takes it, so a
//! retry can't send it twice), is retried for [`RETRY_MS`].
//!
//! A send's answer settles it only when it is sure: 200 is `sent`; a
//! refusal (a 4xx, or a 503, which submit answers only before it hands the
//! transaction to the pool) is `refused`. Any other answer (504, the pool
//! taking it but not answering in time; another 5xx; a lost or garbled
//! answer) leaves it `unconfirmed`: it may still land. The node then asks
//! the chain for its txId (`GET /v1/tx/{id}`, as the page does) every
//! [`CHECK_GAP_MS`]: in a block, `sent`; failed in a final block, `failed`
//! (failed in a block that isn't final yet may be reorganised away and
//! land again, so it asks again);
//! neither in a block nor in the pool of a node whose chain has read past
//! the transaction's `expiresAt`, twice in a row, `not_landed` (it can't
//! land any more); anything else (pending, not ready) asks again, until
//! [`ASK_LATE_MS`] past its `expiresAt`, when it stays `unconfirmed`.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use chain_tx::envelope::SignedTx;
use node_api::chain::POOL_BUSY;
use serde_json::{json, Value};

/// The most transactions held at once, waiting or settled.
pub const MAX_HELD: usize = 32;
/// The furthest ahead a `notBeforeMs` may be: a day, the longest validity
/// window (P61 1.3 row 8, `maxValidityMs`).
pub const MAX_AHEAD_MS: u64 = 86_400_000;
/// The latest end a held transaction's `expiresAt` is taken for, from the
/// hold: it is sent at most a day on ([`MAX_AHEAD_MS`]) and the chain
/// takes no window longer than a day, so a transaction that can land then
/// ends within two days. A later `expiresAt` is held as this, so the
/// asking after it and the memory of it end.
///
/// "No window longer than a day" is the rule `maxValidityMs` (0x0602) as
/// every rule version has it (a test checks it against the rules). If a
/// rule change ever lengthens it, a held transaction whose window runs
/// past this end is asked after, and remembered, only to this end: it
/// stays unconfirmed, or is forgotten, sooner than it could still land.
pub const LONGEST_END_MS: u64 = 2 * MAX_AHEAD_MS;
/// How long after `notBeforeMs` a too-early or busy refusal is sent again.
pub const RETRY_MS: u64 = 120_000;
/// How long a settled entry (sent, refused, cancelled) stays in the list.
pub const KEEP_SETTLED_MS: u64 = 3_600_000;
/// The scheduler's beat.
const BEAT: Duration = Duration::from_millis(1_000);
/// The gap between two sends of one transaction refused as too early or
/// busy.
const RETRY_GAP_MS: u64 = 5_000;
/// The largest `submit` body kept, as the local API's request limit
/// allows (a transaction is at most 4,096 bytes; its JSON a few times
/// that).
pub const MAX_BODY: usize = 64 * 1024;
/// The gap between two asks after an unconfirmed send.
pub const CHECK_GAP_MS: u64 = 10_000;
/// How long past its `expiresAt` an unconfirmed send is still asked after.
pub const ASK_LATE_MS: u64 = 3_600_000;
/// The most unconfirmed sends asked after in one beat. Each ask may wait
/// for a pool that doesn't answer (5 s, submit's wait), and the beat also
/// sends what is due: so a beat spends at most about 20 s asking, and the
/// rest are asked on the next beats, the longest due first.
pub const ASKS_PER_BEAT: usize = 4;
/// The most txIds remembered after they leave the list ([`Holds`]'s
/// `past`). Each is a few hundred bytes at most, so the memory stays under
/// a megabyte; and with at most [`MAX_HELD`] held at once and each window
/// a day at most, reaching it means settling about three holds a minute
/// for a whole day. Past it, the one whose window ends first goes first:
/// it is the nearest to harmless.
pub const MAX_PAST: usize = 4_096;
/// How long after its `expiresAt` a txId is still remembered: the node's
/// clock may run ahead of the block's (as a too-early refusal shows), so
/// the chain may still take the transaction a little after the node
/// thinks its window closed.
pub const PAST_MARGIN_MS: u64 = 120_000;
/// The file in the data folder that keeps the remembered txIds across a
/// restart: `{"version": 1, "txIds": [{"txId", "until", "gone"}]}`, each
/// `gone` "cancelled" or "sent". No transaction's bytes. A file of another
/// version is read the same way while its `txIds` rows still read, so a
/// newer release's file isn't set aside by an older one.
///
/// So the rows are a contract between releases: `txId` (0x and 64 hex
/// digits), `until` (Unix ms, the end of what is remembered) and `gone`
/// ("cancelled" or "sent") keep their names and meanings. A change of
/// meaning takes a new key, never a new meaning under an old one, which an
/// older release would read as before; a new key an older release passes
/// over.
pub const PAST_FILE: &str = "chain-holds-past.json";
/// The reads of [`PAST_FILE`] at start: a read that fails or doesn't parse
/// is tried once more, [`READ_AGAIN_MS`] later, before the file is set
/// aside.
const READS: u32 = 2;
const READ_AGAIN_MS: u64 = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Waiting,
    Sending,
    Sent,
    /// Sent, its outcome unknown: asked after on later beats.
    Unconfirmed,
    /// Sent, its outcome still unknown when the asking ended.
    Unanswered,
    /// In a final block, its result a failure.
    Failed,
    /// Sent, in no block, and past its window.
    NotLanded,
    Refused,
    Cancelled,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            State::Waiting | State::Sending => "waiting",
            State::Sent => "sent",
            State::Unconfirmed | State::Unanswered => "unconfirmed",
            State::Failed => "failed",
            State::NotLanded => "not_landed",
            State::Refused => "refused",
            State::Cancelled => "cancelled",
        }
    }
    fn settled(self) -> bool {
        !matches!(self, State::Waiting | State::Sending | State::Unconfirmed)
    }
    /// What a hold or a cancel of this txId answers once the entry leaves
    /// the list: cancelled, or sent in any way. `None` for a refusal (held
    /// again by design) and for what isn't settled.
    fn gone(self) -> Option<Gone> {
        match self {
            State::Cancelled => Some(Gone::Cancelled),
            State::Sent | State::Unanswered | State::Failed | State::NotLanded => Some(Gone::Sent),
            State::Waiting | State::Sending | State::Unconfirmed | State::Refused => None,
        }
    }
}

/// How a txId remembered past the list settled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Gone {
    Cancelled,
    Sent,
}

impl Gone {
    fn name(self) -> &'static str {
        match self {
            Gone::Cancelled => "cancelled",
            Gone::Sent => "sent",
        }
    }

    fn of(name: &str) -> Option<Gone> {
        match name {
            "cancelled" => Some(Gone::Cancelled),
            "sent" => Some(Gone::Sent),
            _ => None,
        }
    }

    /// A hold (`cancel` false) or a cancel of it: refused, in the same
    /// words as while the list held it.
    fn refusal(self, tx_id: &str, cancel: bool) -> HoldError {
        match self {
            Gone::Cancelled => cancelled_already(tx_id),
            Gone::Sent => sent_already(tx_id, cancel),
        }
    }
}

/// 409 `already_cancelled`.
fn cancelled_already(tx_id: &str) -> HoldError {
    refuse(409, "already_cancelled", format!("{tx_id} is cancelled already"))
}

/// 409 `already_sent`, to a cancel or to a hold.
fn sent_already(tx_id: &str, cancel: bool) -> HoldError {
    let so = if cancel { "it can't be cancelled" } else { "it isn't held again" };
    refuse(409, "already_sent", format!("{tx_id} was sent already, so {so}; check the chain for it"))
}

#[derive(Debug)]
struct Held {
    tx_id: String,
    body: Vec<u8>,
    not_before_ms: u64,
    /// The transaction's own `expiresAt` (exclusive), in protocol ms: what
    /// the chain's answers are judged against (`checked`).
    expires_at_ms: u64,
    /// That, at most [`LONGEST_END_MS`] from the hold: when the asking
    /// after it stops ([`ASK_LATE_MS`] on) and how long its txId is
    /// remembered.
    end_ms: u64,
    held_at_ms: u64,
    next_try_ms: u64,
    state: State,
    settled_at_ms: u64,
    tries: u32,
    answer: Option<(u16, Value)>,
    /// The asks after an unconfirmed send, and the chain's last answer.
    checks: u32,
    check: Option<(u16, Value)>,
    /// Answers in a row saying it can't land any more.
    lapsed: u32,
}

impl Held {
    fn view(&self) -> Value {
        let answer =
            |a: &Option<(u16, Value)>| a.as_ref().map(|(status, body)| json!({ "status": status, "body": body }));
        json!({
            "txId": self.tx_id,
            "notBeforeMs": self.not_before_ms,
            "heldAtMs": self.held_at_ms,
            "state": self.state.name(),
            "tries": self.tries,
            "answer": answer(&self.answer),
            "checks": self.checks,
            "check": answer(&self.check),
        })
    }

    fn settle(&mut self, state: State, now_ms: u64) {
        self.state = state;
        self.settled_at_ms = now_ms;
        self.body = Vec::new();
    }
}

/// How a beat sends one body: its status and JSON, as the identity submit
/// route answers.
pub type Submit<'a> = &'a dyn Fn(&[u8]) -> (u16, Vec<u8>);
/// How a beat asks the chain after a txId: its status and JSON, as the
/// identity route `tx/{txId}` answers.
pub type Status<'a> = &'a dyn Fn(&str) -> (u16, Vec<u8>);

/// What a send's answer says.
#[derive(Debug, PartialEq, Eq)]
enum Answer {
    /// Taken (200).
    Taken,
    /// Refused before the pool took it: a 4xx, or a 503 (submit answers
    /// 503 only before it hands the transaction on).
    Refused,
    /// Anything else (504, another 5xx, a lost or garbled answer): it may
    /// have reached the pool.
    Unknown,
}

fn answered(status: u16, answer: &Value) -> Answer {
    match status {
        200 => Answer::Taken,
        _ if !answer.is_object() => Answer::Unknown,
        400..=499 | 503 => Answer::Refused,
        _ => Answer::Unknown,
    }
}

/// What the chain's answer for an unconfirmed send's txId says.
#[derive(Debug, PartialEq, Eq)]
enum Checked {
    Landed,
    Failed,
    /// Not in a block, and the node read its chain past `expiresAt`: it
    /// can't land any more.
    Lapsed,
    /// Pending, not ready, or an answer that says nothing: ask again.
    Ask,
}

/// The chain's answer for a txId whose `expiresAt` is `expires_at_ms`:
/// `{"read": .., "data": {"status": ..}}`, or a refusal. A 404 says
/// "neither a block nor the pool holds it" only once the node read its
/// chain and its pool answered (else 503); the read it carries says how far
/// the chain was read.
fn checked(status: u16, answer: &Value, expires_at_ms: u64) -> Checked {
    match (status, answer["data"]["status"].as_str(), answer["error"]["code"].as_str()) {
        (200, Some("in_block" | "final"), _) => Checked::Landed,
        // Only a final block's failure stands: one above it may be
        // reorganised away, the transaction back in the pool.
        (200, Some("failed"), _) if answer["data"]["final"] == true => Checked::Failed,
        (404, _, Some("not_found")) if answer["read"]["time"].as_u64().is_some_and(|t| t >= expires_at_ms) => {
            Checked::Lapsed
        }
        _ => Checked::Ask,
    }
}

/// Why a hold or a cancel is refused: an HTTP status, a code, words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoldError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

fn refuse(status: u16, code: &'static str, message: impl Into<String>) -> HoldError {
    HoldError { status, code, message: message.into() }
}

/// The held transactions, and the scheduler once one is held.
#[derive(Debug, Default)]
pub struct Holds {
    inner: Mutex<Vec<Held>>,
    /// The txIds that settled cancelled or sent, each to the end of its
    /// window (`expiresAt` and [`PAST_MARGIN_MS`]), at most [`MAX_PAST`]:
    /// a hold of one is refused while the chain could still take it.
    /// Locked after `inner`, never before.
    past: Mutex<BTreeMap<String, (u64, Gone)>>,
    /// Where `past` is kept across a restart ([`PAST_FILE`]); none in
    /// tests and without a data folder.
    file: Option<PathBuf>,
    runner: OnceLock<()>,
    /// The file writes tried, for the tests.
    #[cfg(test)]
    saves: std::sync::atomic::AtomicUsize,
}

/// The remembered txIds in `path` still open at `now_ms`: empty, with a
/// log line, when the file is missing or doesn't read. A row that doesn't
/// read is passed over.
fn load_past(path: &std::path::Path, now_ms: u64) -> BTreeMap<String, (u64, Gone)> {
    load_past_by(path, now_ms, &|p| std::fs::read(p))
}

/// [`load_past`], reading the file with `read`.
fn load_past_by(
    path: &std::path::Path,
    now_ms: u64,
    read: &dyn Fn(&std::path::Path) -> std::io::Result<Vec<u8>>,
) -> BTreeMap<String, (u64, Gone)> {
    let mut past = BTreeMap::new();
    let mut why = String::new();
    for n in 0..READS {
        if n > 0 {
            std::thread::sleep(Duration::from_millis(READ_AGAIN_MS));
        }
        let bytes = match read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tracing::info!("chain hold: no remembered txIds yet ({})", path.display());
                return past;
            }
            Err(e) => {
                why = format!("doesn't read ({e})");
                continue;
            }
        };
        let file: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        // Any version whose rows still read.
        let Some(rows) = file["txIds"].as_array() else {
            why = "isn't a list of txIds".into();
            continue;
        };
        // No row is held past the longest a hold made now could need.
        let latest = now_ms.saturating_add(LONGEST_END_MS + PAST_MARGIN_MS);
        for r in rows {
            let id = r["txId"].as_str().and_then(tx_id_of);
            let gone = r["gone"].as_str().and_then(Gone::of);
            if let (Some(id), Some(until), Some(gone)) = (id, r["until"].as_u64(), gone) {
                let until = until.min(latest);
                if now_ms < until {
                    Holds::remember(&mut past, id, until, gone);
                }
            }
        }
        return past;
    }
    tracing::warn!("chain hold: {} {why}, read {READS} times; remembering no txIds", path.display());
    set_aside(path, now_ms);
    past
}

/// Moves a file that doesn't read to `<name>.bad-<now_ms>` beside it, so
/// the next write doesn't overwrite what someone may want to look at.
fn set_aside(path: &std::path::Path, now_ms: u64) {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("past");
    let aside = path.with_file_name(format!("{name}.bad-{now_ms}"));
    match std::fs::rename(path, &aside) {
        Ok(()) => tracing::warn!("chain hold: moved it to {}", aside.display()),
        Err(e) => tracing::warn!("chain hold: {} not moved aside: {e}", path.display()),
    }
}

/// `0x` and 64 hex digits, in lower case.
fn tx_id_of(s: &str) -> Option<String> {
    let hex = s.strip_prefix("0x")?;
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then(|| format!("0x{}", hex.to_ascii_lowercase()))
}

/// The txId of the transaction a `submit` body carries (the JSON object
/// `/chain/id/submit` takes): from its `signed` bytes, or from its
/// `unsigned` bytes, since the signatures never change it.
pub fn submit_tx_id(submit: &Value) -> Result<String, HoldError> {
    submit_tx(submit).map(|(id, _, _)| id)
}

/// The txId, the `notBefore` and the `expiresAt` of the transaction a
/// `submit` body carries.
fn submit_tx(submit: &Value) -> Result<(String, u64, u64), HoldError> {
    let bad = |m: &'static str| refuse(400, "bad_request", m);
    let o = submit.as_object().ok_or_else(|| bad("submit: the JSON object /chain/id/submit takes"))?;
    let hex_of =
        |k: &str| o.get(k).and_then(Value::as_str).filter(|s| s.starts_with("0x")).and_then(chain_tx::hash::unhex);
    let bytes = if o.contains_key("signed") {
        hex_of("signed").ok_or_else(|| bad("submit.signed: 0x hex"))?
    } else {
        let mut b = hex_of("unsigned").ok_or_else(|| bad("submit: signed, or unsigned and signatures"))?;
        chain_tx::header::encode_signatures(&[], &mut b);
        b
    };
    let tx = SignedTx::decode(&bytes).map_err(|_| bad("submit: not a transaction this node reads"))?;
    let id = tx.tx_id().map_err(|_| bad("submit: an operation this node doesn't know"))?;
    Ok((chain_tx::hash::hex(&id), tx.header.not_before, tx.header.expires_at))
}

impl Holds {
    pub fn new() -> Holds {
        Holds::default()
    }

    /// With the remembered txIds kept in `path` ([`PAST_FILE`]): those
    /// still open at `now_ms` read back now.
    pub fn with_file(path: PathBuf, now_ms: u64) -> Holds {
        let past = load_past(&path, now_ms);
        Holds { past: Mutex::new(past), file: Some(path), ..Holds::default() }
    }

    /// Remembers each entry of `list` settled cancelled or sent, and
    /// forgets the txIds whose window ended; the file is written when that
    /// changed anything. False when that write failed, or there is no file
    /// (no data folder): the memory holds them, but a restart won't. True
    /// when nothing changed (a txId remembered already, or one whose
    /// window had ended, which no restart needs to refuse).
    fn record(&self, list: &[Held], now_ms: u64) -> bool {
        let mut past = self.past.lock().unwrap_or_else(|e| e.into_inner());
        let mut changed = false;
        for h in list {
            if let Some(gone) = h.state.gone() {
                let row = (h.end_ms.saturating_add(PAST_MARGIN_MS), gone);
                // A row whose end has passed is nothing to remember: put
                // back, it would be dropped again below and the file
                // written at every beat.
                if row.0 > now_ms && past.get(&h.tx_id) != Some(&row) {
                    Self::remember(&mut past, h.tx_id.clone(), row.0, gone);
                    // Unless the cap let it go again at once (its end the
                    // earliest), the memory changed.
                    changed |= past.get(&h.tx_id) == Some(&row);
                }
            }
        }
        let n = past.len();
        past.retain(|_, (until, _)| now_ms < *until);
        if changed || past.len() != n {
            return self.save(&past);
        }
        true
    }

    /// Writes `past` to the file, through a temporary file, then syncs the
    /// folder so the rename itself is kept (on Unix: Windows opens no
    /// folder to sync). A failure is logged and answers false: the memory
    /// still answers until a restart. With no file, false too: nothing
    /// outlasts a restart.
    fn save(&self, past: &BTreeMap<String, (u64, Gone)>) -> bool {
        let Some(path) = &self.file else { return false };
        #[cfg(test)]
        self.saves.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let rows: Vec<Value> =
            past.iter().map(|(id, (until, gone))| json!({ "txId": id, "until": until, "gone": gone.name() })).collect();
        let body = serde_json::to_vec(&json!({ "version": 1, "txIds": rows })).unwrap_or_default();
        if let Err(e) = crate::write_private(path, &body) {
            tracing::warn!("chain hold: {} not written: {e}", path.display());
            return false;
        }
        #[cfg(unix)]
        if let Err(e) = path.parent().map_or(Ok(()), |d| std::fs::File::open(d).and_then(|d| d.sync_all())) {
            tracing::warn!("chain hold: {}'s folder not synced: {e}", path.display());
            return false;
        }
        true
    }

    /// Drops the entries settled an hour ago, each cancelled or sent one
    /// remembered first ([`Self::record`]), and forgets the txIds whose
    /// window has ended.
    fn prune(&self, list: &mut Vec<Held>, now_ms: u64) {
        self.record(list, now_ms);
        list.retain(|h| !h.state.settled() || now_ms < h.settled_at_ms.saturating_add(KEEP_SETTLED_MS));
    }

    /// Remembers `tx_id` until `until_ms`; past [`MAX_PAST`], the one whose
    /// window ends first goes.
    fn remember(past: &mut BTreeMap<String, (u64, Gone)>, tx_id: String, until_ms: u64, gone: Gone) {
        past.insert(tx_id, (until_ms, gone));
        while past.len() > MAX_PAST {
            let Some(first) = past.iter().min_by_key(|(_, (until, _))| *until).map(|(k, _)| k.clone()) else { break };
            past.remove(&first);
        }
    }

    /// Keeps a transaction: its `submit` body, sent at `not_before_ms`,
    /// under its own txId ([`submit_tx_id`]). A `label` given must be that
    /// txId.
    pub fn hold(
        &self,
        label: Option<&str>,
        submit: &Value,
        not_before_ms: u64,
        now_ms: u64,
    ) -> Result<Value, HoldError> {
        let (tx_id, tx_not_before_ms, expires_at_ms) = submit_tx(submit)?;
        // The transaction's own start, like the hold's, at most a day off:
        // with windows of a day at most, it then ends within LONGEST_END_MS.
        if tx_not_before_ms > now_ms.saturating_add(MAX_AHEAD_MS) {
            return Err(refuse(400, "bad_request", "submit: the transaction's notBefore is more than a day from now"));
        }
        if let Some(l) = label {
            let l = tx_id_of(l).ok_or_else(|| refuse(400, "bad_request", "txId: 0x and 64 hex digits"))?;
            if l != tx_id {
                return Err(refuse(400, "tx_id_mismatch", format!("txId: the transaction's txId is {tx_id}")));
            }
        }
        let body = serde_json::to_vec(submit).map_err(|e| refuse(400, "bad_request", format!("submit: {e}")))?;
        self.keep(tx_id, body, not_before_ms, expires_at_ms, now_ms)
    }

    /// Keeps `body` under `tx_id`, the transaction's own, whose
    /// `expiresAt` is `expires_at_ms`.
    fn keep(
        &self,
        tx_id: String,
        body: Vec<u8>,
        not_before_ms: u64,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<Value, HoldError> {
        if body.is_empty() || body.len() > MAX_BODY {
            return Err(refuse(400, "bad_request", "submit: the body /chain/id/submit takes, at most 64 KiB"));
        }
        if not_before_ms > now_ms.saturating_add(MAX_AHEAD_MS) {
            return Err(refuse(400, "bad_request", "notBeforeMs: at most a day from now"));
        }
        let mut list = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.prune(&mut list, now_ms);
        // A txId the list holds past waiting isn't held again, so a stale
        // copy can't send a cancelled or sent transaction a second time:
        // only a refused one may be (the retry it documents).
        let held = list.iter().find(|h| h.tx_id == tx_id);
        match held.map(|h| h.state) {
            None | Some(State::Refused) => {}
            Some(State::Waiting | State::Sending) => {
                return Err(refuse(409, "already_held", format!("{tx_id} is already held")))
            }
            Some(State::Cancelled) => return Err(cancelled_already(&tx_id)),
            Some(State::Sent | State::Unconfirmed | State::Unanswered | State::Failed | State::NotLanded) => {
                return Err(sent_already(&tx_id, false))
            }
        }
        // Nor one that left the list so, while its window is open.
        if let Some(&(_, gone)) = self.past.lock().unwrap_or_else(|e| e.into_inner()).get(&tx_id) {
            return Err(gone.refusal(&tx_id, false));
        }
        list.retain(|h| h.tx_id != tx_id);
        if list.len() >= MAX_HELD {
            return Err(refuse(429, "too_many", format!("this node holds {MAX_HELD} transactions already")));
        }
        // What asks after it and remembers it ends by LONGEST_END_MS: a
        // later end can't be the window the chain takes it in. Its answers
        // are still judged by its own expiresAt.
        let end_ms = expires_at_ms.min(now_ms.saturating_add(LONGEST_END_MS));
        let held = Held {
            tx_id,
            body,
            not_before_ms,
            expires_at_ms,
            end_ms,
            held_at_ms: now_ms,
            next_try_ms: not_before_ms,
            state: State::Waiting,
            settled_at_ms: 0,
            tries: 0,
            answer: None,
            checks: 0,
            check: None,
            lapsed: 0,
        };
        let v = held.view();
        list.push(held);
        Ok(v)
    }

    /// What is held, oldest first.
    pub fn list(&self, now_ms: u64) -> Value {
        let mut list = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.prune(&mut list, now_ms);
        Value::Array(list.iter().map(Held::view).collect())
    }

    /// Drops a transaction still waiting. One past waiting is never
    /// "not held": the answer says what became of it, each in its own code.
    pub fn cancel(&self, tx_id: &str, now_ms: u64) -> Result<Value, HoldError> {
        let tx_id = tx_id_of(tx_id).ok_or_else(|| refuse(400, "bad_request", "txId: 0x and 64 hex digits"))?;
        let mut list = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(h) = list.iter_mut().find(|h| h.tx_id == tx_id) else {
            // Gone from the list: what it settled as, while its window is
            // open; else the node doesn't hold it.
            let past = self.past.lock().unwrap_or_else(|e| e.into_inner());
            return Err(match past.get(&tx_id) {
                Some(&(until, gone)) if now_ms < until => gone.refusal(&tx_id, true),
                _ => refuse(404, "not_held", format!("this node doesn't hold {tx_id}")),
            });
        };
        match h.state {
            State::Waiting => {}
            State::Sending => return Err(refuse(409, "sending", format!("{tx_id} is being sent now"))),
            State::Sent | State::Unconfirmed | State::Unanswered | State::Failed | State::NotLanded => {
                return Err(sent_already(&tx_id, true))
            }
            State::Refused => {
                return Err(refuse(409, "already_refused", format!("{tx_id} was sent and refused; nothing to cancel")))
            }
            State::Cancelled => return Err(cancelled_already(&tx_id)),
        }
        h.settle(State::Cancelled, now_ms);
        let mut v = h.view();
        // Whether the cancel is remembered across a restart: false when
        // the memory's file couldn't be written, or there is none.
        let remembered = self.record(&list, now_ms);
        v["remembered"] = json!(remembered);
        Ok(v)
    }

    /// One beat: sends each waiting transaction whose time has come, through
    /// `submit` (the body, to the answer's status and JSON), and asks after
    /// each unconfirmed one whose gap has passed, through `status` (its
    /// txId, to the answer's status and JSON), outside the lock, and records
    /// what the chain said.
    pub fn tick(&self, now_ms: u64, submit: Submit<'_>, status: Status<'_>) {
        let due: Vec<(String, Vec<u8>)> = {
            let mut list = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            list.iter_mut()
                .filter(|h| h.state == State::Waiting && h.next_try_ms <= now_ms)
                .map(|h| {
                    h.state = State::Sending;
                    (h.tx_id.clone(), h.body.clone())
                })
                .collect()
        };
        for (tx_id, body) in due {
            let (code, bytes) = submit(&body);
            let answer: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            let too_early = code != 200 && String::from_utf8_lossy(&bytes).contains("0x0302");
            let busy = code == 503 && answer["error"]["message"] == POOL_BUSY;
            let mut list = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(h) = list.iter_mut().find(|h| h.tx_id == tx_id && h.state == State::Sending) {
                h.tries += 1;
                let said = answered(code, &answer);
                h.answer = Some((code, answer));
                match said {
                    Answer::Taken => h.settle(State::Sent, now_ms),
                    Answer::Refused if (too_early || busy) && now_ms < h.not_before_ms.saturating_add(RETRY_MS) => {
                        h.state = State::Waiting;
                        h.next_try_ms = now_ms.saturating_add(RETRY_GAP_MS);
                    }
                    Answer::Refused => h.settle(State::Refused, now_ms),
                    Answer::Unknown => {
                        h.state = State::Unconfirmed;
                        h.body = Vec::new();
                        h.next_try_ms = now_ms.saturating_add(CHECK_GAP_MS);
                    }
                }
            }
        }
        let asks: Vec<(String, u64)> = {
            let mut list = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            for h in list.iter_mut().filter(|h| h.state == State::Unconfirmed) {
                if now_ms >= h.end_ms.saturating_add(ASK_LATE_MS) {
                    h.settle(State::Unanswered, now_ms);
                }
            }
            // At most ASKS_PER_BEAT, the longest due first; the rest on the
            // next beats.
            let mut due: Vec<&Held> =
                list.iter().filter(|h| h.state == State::Unconfirmed && h.next_try_ms <= now_ms).collect();
            due.sort_by_key(|h| h.next_try_ms);
            due.into_iter().take(ASKS_PER_BEAT).map(|h| (h.tx_id.clone(), h.expires_at_ms)).collect()
        };
        for (tx_id, expires_at_ms) in asks {
            let (code, bytes) = status(&tx_id);
            let answer: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            let said = checked(code, &answer, expires_at_ms);
            let mut list = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(h) = list.iter_mut().find(|h| h.tx_id == tx_id && h.state == State::Unconfirmed) {
                h.checks += 1;
                h.check = Some((code, answer));
                h.next_try_ms = now_ms.saturating_add(CHECK_GAP_MS);
                h.lapsed = if said == Checked::Lapsed { h.lapsed.saturating_add(1) } else { 0 };
                match said {
                    Checked::Landed => h.settle(State::Sent, now_ms),
                    Checked::Failed => h.settle(State::Failed, now_ms),
                    // Twice, a gap apart: a block the node kept just
                    // before its read isn't taken for "never landed".
                    Checked::Lapsed if h.lapsed >= 2 => h.settle(State::NotLanded, now_ms),
                    Checked::Lapsed | Checked::Ask => {}
                }
            }
        }
        // Each one settled sent or failed in this beat, remembered (and
        // written) now, not an hour on.
        let list = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.record(&list, now_ms);
    }

    /// Starts the scheduler once: a thread that beats every second for as
    /// long as the process runs, sending through `chain`'s submit and
    /// asking after a txId through its `tx/{txId}`.
    pub fn start(self: &Arc<Self>, chain: Arc<dyn node_api::chain::ChainApi>) {
        let holds = self.clone();
        self.runner.get_or_init(|| {
            let spawned = std::thread::Builder::new().name("chain-hold".into()).spawn(move || loop {
                std::thread::sleep(BEAT);
                holds.tick(
                    now_ms(),
                    &|body| {
                        let a = chain.identity_route("POST", "submit", &[], body);
                        (a.status, a.body)
                    },
                    &|tx_id| {
                        let a = chain.identity_route("GET", &format!("tx/{tx_id}"), &[], &[]);
                        (a.status, a.body)
                    },
                );
            });
            if let Err(e) = spawned {
                tracing::warn!("chain hold: the scheduler didn't start: {e}");
            }
        });
    }
}

/// Unix time in ms.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const T: u64 = 1_764_720_000_000;
    /// The test transactions' `expiresAt`.
    const EXPIRES: u64 = T + MAX_AHEAD_MS;

    /// The chain's tx route, never asked where no send is unconfirmed.
    fn unasked(tx_id: &str) -> (u16, Vec<u8>) {
        panic!("asked after {tx_id}, which no send left unconfirmed")
    }

    fn id(n: u8) -> String {
        format!("0x{}", format!("{n:02x}").repeat(32))
    }

    /// A signed transfer of wallet `n`'s, as `submit` takes it, and its
    /// txId: `{"signed": ..}` and `{"unsigned": .., "signatures": [..]}`.
    fn transfer(n: u8) -> (Value, Value, String) {
        transfer_until(n, EXPIRES)
    }

    /// The same, with `expiresAt` `expires_at`.
    fn transfer_until(n: u8, expires_at: u64) -> (Value, Value, String) {
        transfer_at(n, 0, expires_at)
    }

    /// The same, from `not_before`.
    fn transfer_at(n: u8, not_before: u64, expires_at: u64) -> (Value, Value, String) {
        use chain_tx::header::TxHeader;
        use chain_tx::ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS};
        let w = chain_tx::testing::Wallet::from_seed(&[n]);
        let op = Op::BalanceTransfer(BalanceTransfer {
            asset_id: [7; 32],
            amount: 1,
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: chain_tx::hash::address_word(&[0x99; 20]),
            memo: [0; 32],
        });
        let header = TxHeader {
            rule_version: 9,
            key_type: 1,
            key_id: chain_tx::hash::address_word(&w.address()),
            nonce: u64::from(n),
            not_before,
            expires_at,
            ..TxHeader::default()
        };
        let mut tx = SignedTx {
            network_id: [1; 32],
            header,
            op_type: op.code(),
            op_version: op.version(),
            body: op.to_value(),
            signatures: vec![],
        };
        let tx_id = tx.tx_id().unwrap();
        let e = w.entry(&tx_id);
        tx.signatures = vec![e.clone()];
        let signed = json!({ "signed": chain_tx::hash::hex(&tx.encode().unwrap()) });
        let sig = json!({ "role": e.role, "keyType": e.key_type, "sig": chain_tx::hash::hex(&e.sig), "proof": "0x" });
        let unsigned = json!({ "unsigned": chain_tx::hash::hex(&tx.unsigned_bytes().unwrap()), "signatures": [sig] });
        (signed, unsigned, chain_tx::hash::hex(&tx_id))
    }

    /// The txId is the transaction's own: read from the signed bytes or the
    /// unsigned ones, a label given must match it (in either case), and a
    /// wrong label can neither take another entry's place nor cancel it.
    #[test]
    fn a_hold_is_kept_under_its_transactions_own_txid() {
        let h = Holds::new();
        let (signed, unsigned, tx_id) = transfer(1);
        assert_eq!(submit_tx_id(&signed).unwrap(), tx_id);
        assert_eq!(submit_tx_id(&unsigned).unwrap(), tx_id, "the signatures don't change it");
        let (other, _, other_id) = transfer(2);
        assert_ne!(other_id, tx_id);
        // A label that isn't the transaction's is refused, and holds nothing.
        let e = h.hold(Some(&other_id), &signed, T + 600_000, T).unwrap_err();
        assert_eq!((e.status, e.code), (400, "tx_id_mismatch"));
        assert!(e.message.contains(&tx_id), "{}", e.message);
        assert_eq!(h.list(T).as_array().map(Vec::len), Some(0));
        let v = h.hold(Some(&tx_id.to_ascii_uppercase().replace("0X", "0x")), &signed, T + 600_000, T).unwrap();
        assert_eq!((v["txId"].as_str(), v["state"].as_str()), (Some(tx_id.as_str()), Some("waiting")));
        // The same transaction, unsigned form and no label: the same entry.
        assert_eq!(h.hold(None, &unsigned, T + 1, T).unwrap_err().code, "already_held");
        // The other one, labelled with the first's txId: refused, so it
        // can't take the first's place once that one settles.
        assert_eq!(h.hold(Some(&tx_id), &other, T + 1, T).unwrap_err().code, "tx_id_mismatch");
        assert_eq!(h.hold(None, &other, T + 1, T).unwrap()["txId"], other_id.as_str());
        // A cancel names a txId the node computed: the other's cancel leaves
        // the first waiting.
        assert_eq!(h.cancel(&other_id, T + 2).unwrap()["state"], "cancelled");
        assert_eq!(h.list(T + 2)[0]["state"], "waiting");
        let bad_bodies = [json!({}), json!({ "signed": "0x01" }), json!({ "signed": 1 }), json!({ "unsigned": "zz" })];
        for bad in bad_bodies.into_iter().chain([json!([1])]) {
            assert_eq!(h.hold(None, &bad, T, T).unwrap_err().status, 400, "{bad}");
        }
        assert_eq!(h.hold(Some("0x12"), &signed, T, T).unwrap_err().status, 400);
    }

    #[test]
    fn a_held_transaction_waits_and_a_cancel_drops_it() {
        let h = Holds::new();
        let v = h.keep(id(0xab), b"{\"signed\":1}".to_vec(), T + 600_000, EXPIRES, T).unwrap();
        assert_eq!((v["txId"].as_str(), v["state"].as_str()), (Some(id(0xab).as_str()), Some("waiting")));
        assert_eq!(h.keep(id(0xab), b"{}".to_vec(), T + 1, EXPIRES, T).unwrap_err().code, "already_held");
        assert_eq!(h.keep(id(2), b"{}".to_vec(), T + MAX_AHEAD_MS + 1, EXPIRES, T).unwrap_err().status, 400);
        assert_eq!(h.keep(id(2), Vec::new(), T, EXPIRES, T).unwrap_err().status, 400);
        // Its time hasn't come: a beat sends nothing.
        let sent = RefCell::new(0);
        h.tick(
            T + 599_999,
            &|_| {
                *sent.borrow_mut() += 1;
                (200, b"{}".to_vec())
            },
            &unasked,
        );
        assert_eq!(*sent.borrow(), 0);
        let c = h.cancel(&id(0xab), T + 10).unwrap();
        assert_eq!(c["state"], "cancelled");
        assert_eq!(h.cancel(&id(0xab), T + 11).unwrap_err().code, "already_cancelled");
        h.tick(
            T + 700_000,
            &|_| {
                *sent.borrow_mut() += 1;
                (200, b"{}".to_vec())
            },
            &unasked,
        );
        assert_eq!(*sent.borrow(), 0, "a cancelled transaction is never sent");
        // Settled entries stay an hour in the list, then go.
        assert_eq!(h.list(T + 10 + KEEP_SETTLED_MS - 1).as_array().map(Vec::len), Some(1));
        assert_eq!(h.list(T + 10 + KEEP_SETTLED_MS).as_array().map(Vec::len), Some(0));
    }

    #[test]
    fn at_its_time_it_is_sent_once_and_the_answer_kept() {
        let h = Holds::new();
        h.keep(id(3), b"{\"signed\":3}".to_vec(), T, EXPIRES, T - 1_000).unwrap();
        let calls = RefCell::new(Vec::new());
        let ok = |b: &[u8]| {
            calls.borrow_mut().push(b.to_vec());
            (200, br#"{"data":{"txId":"0x03","accepted":true}}"#.to_vec())
        };
        h.tick(T, &ok, &unasked);
        h.tick(T + 5_000, &ok, &unasked);
        assert_eq!(calls.borrow().as_slice(), [b"{\"signed\":3}".to_vec()]);
        let l = h.list(T + 5_000);
        assert_eq!(l[0]["state"], "sent");
        assert_eq!(l[0]["answer"]["body"]["data"]["accepted"], true);
        assert_eq!(h.cancel(&id(3), T + 6_000).unwrap_err().code, "already_sent");
    }

    #[test]
    fn too_early_is_sent_again_for_two_minutes_and_another_refusal_is_final() {
        let h = Holds::new();
        h.keep(id(4), b"{}".to_vec(), T, EXPIRES, T).unwrap();
        let early = |_: &[u8]| (409, br#"{"error":{"code":"inadmissible","message":"0x0302 NOT_YET_VALID"}}"#.to_vec());
        h.tick(T, &early, &unasked);
        assert_eq!(h.list(T)[0]["state"], "waiting");
        h.tick(T + 1_000, &early, &unasked);
        assert_eq!(h.list(T)[0]["tries"], 1, "the next try waits its gap");
        h.tick(T + RETRY_GAP_MS, &early, &unasked);
        assert_eq!(h.list(T)[0]["tries"], 2);
        h.tick(T + RETRY_MS, &early, &unasked);
        assert_eq!(h.list(T + RETRY_MS)[0]["state"], "refused", "two minutes on, the refusal stands");
        h.keep(id(5), b"{}".to_vec(), T, EXPIRES, T).unwrap();
        h.tick(T, &|_| (409, br#"{"error":{"code":"inadmissible","message":"0x0301 NONCE"}}"#.to_vec()), &unasked);
        assert_eq!(h.list(T)[1]["state"], "refused");
        // A refused transaction may be held again.
        assert!(h.keep(id(5), b"{}".to_vec(), T + 1, EXPIRES, T).is_ok());
    }

    #[test]
    fn at_most_thirty_two_at_once() {
        let h = Holds::new();
        for i in 0..MAX_HELD {
            h.keep(id(i as u8 + 10), b"{}".to_vec(), T + 1_000, EXPIRES, T).unwrap();
        }
        assert_eq!(h.keep(id(200), b"{}".to_vec(), T + 1_000, EXPIRES, T).unwrap_err().status, 429);
    }

    /// Submit's 504: it handed the transaction to the pool, which didn't
    /// answer in time.
    const TIMEOUT: &[u8] =
        br#"{"error":{"code":"timeout","message":"the node's pool didn't answer in time; ask GET /v1/tx/{txId}"}}"#;

    fn timeout(_: &[u8]) -> (u16, Vec<u8>) {
        (504, TIMEOUT.to_vec())
    }

    /// A submit never called again once a send is unconfirmed.
    fn unsent(_: &[u8]) -> (u16, Vec<u8>) {
        panic!("an unconfirmed send is never sent again")
    }

    /// The chain's tx route's answer as API mode gives it: `status`, from a
    /// node whose chain was read to protocol time `read_ms`.
    fn found(read_ms: u64, status: &str) -> Vec<u8> {
        found_in(read_ms, status, status != "in_block")
    }

    /// The same, saying whether the block is final.
    fn found_in(read_ms: u64, status: &str, fin: bool) -> Vec<u8> {
        let code = if status == "failed" { "0x2901" } else { "0x0000" };
        let data = json!({ "status": status, "final": fin, "result": { "code": code } });
        serde_json::to_vec(&json!({ "read": { "at": "finalized", "time": read_ms }, "data": data })).unwrap()
    }

    /// Its refusal: `status` and `code`, with the read it was answered
    /// from, if any.
    fn refusal(read_ms: Option<u64>, status: u16, code: &str) -> (u16, Vec<u8>) {
        let mut j = json!({ "error": { "code": code, "message": "words" } });
        if let Some(t) = read_ms {
            j["read"] = json!({ "at": "finalized", "time": t });
        }
        (status, serde_json::to_vec(&j).unwrap())
    }

    /// A transaction held for `T`, sent at `T`, answered 504.
    fn unconfirmed(n: u8) -> Holds {
        let h = Holds::new();
        h.keep(id(n), b"{}".to_vec(), T, EXPIRES, T).unwrap();
        h.tick(T, &timeout, &unasked);
        assert_eq!(h.list(T)[0]["state"], "unconfirmed", "a 504 isn't a refusal");
        h
    }

    /// A 504 leaves the send unconfirmed; a gap later the node asks the
    /// chain after its txId, never sending it again: in a block, sent; in a
    /// block but failed, failed, the chain's result kept.
    #[test]
    fn a_504_is_unconfirmed_until_the_chain_says_it_landed_or_failed() {
        for (n, status, state) in [(0x31, "in_block", "sent"), (0x32, "final", "sent"), (0x33, "failed", "failed")] {
            let h = unconfirmed(n);
            assert_eq!(h.list(T)[0]["answer"]["status"], 504);
            h.tick(T + CHECK_GAP_MS - 1, &unsent, &unasked);
            let asked = RefCell::new(Vec::new());
            h.tick(T + CHECK_GAP_MS, &unsent, &|tx| {
                asked.borrow_mut().push(tx.to_string());
                (200, found(T, status))
            });
            assert_eq!(asked.borrow().as_slice(), [id(n)]);
            let l = h.list(T + CHECK_GAP_MS);
            let got = (l[0]["state"].as_str(), l[0]["tries"].as_u64(), l[0]["checks"].as_u64());
            assert_eq!(got, (Some(state), Some(1), Some(1)), "{status}");
            assert_eq!(l[0]["check"]["body"]["data"]["status"], status, "the chain's answer is kept");
            // Settled: never asked again.
            h.tick(T + 10 * CHECK_GAP_MS, &unsent, &unasked);
        }
    }

    /// The chain's answers are judged by the transaction's own expiresAt,
    /// not by the end the hold takes it as: past the two-day end but not
    /// past its own, a 404 doesn't make it "not landed"; one whose own
    /// expiresAt is earlier is judged by that.
    #[test]
    fn the_chains_answers_are_judged_by_the_real_expiry() {
        let lapsed_at = |t: u64| move |_: &str| refusal(Some(t), 404, "not_found");
        let h = Holds::new();
        let (far, _, _) = transfer_until(14, T + LONGEST_END_MS + 3_600_000);
        h.hold(None, &far, T, T).unwrap();
        h.tick(T, &timeout, &unasked);
        let past_the_end = lapsed_at(T + LONGEST_END_MS);
        h.tick(T + CHECK_GAP_MS, &unsent, &past_the_end);
        h.tick(T + 2 * CHECK_GAP_MS, &unsent, &past_the_end);
        assert_eq!(h.list(T + 2 * CHECK_GAP_MS)[0]["state"], "unconfirmed", "not past its own expiresAt");
        let h = Holds::new();
        let soon = T + 3_600_000;
        let (near, _, _) = transfer_until(15, soon);
        h.hold(None, &near, T, T).unwrap();
        h.tick(T, &timeout, &unasked);
        h.tick(T + CHECK_GAP_MS, &unsent, &lapsed_at(soon));
        h.tick(T + 2 * CHECK_GAP_MS, &unsent, &lapsed_at(soon));
        assert_eq!(h.list(T + 2 * CHECK_GAP_MS)[0]["state"], "not_landed", "past its own expiresAt");
    }

    /// A transaction whose expiresAt is far off is held as ending two days
    /// from the hold: the asking after it ends then (and an hour), so
    /// does the memory of it.
    #[test]
    fn a_held_transactions_end_is_at_most_two_days_on() {
        let h = Holds::new();
        let (signed, _, tx_id) = transfer_until(10, u64::MAX);
        h.hold(None, &signed, T, T).unwrap();
        h.tick(T, &timeout, &unasked);
        let end = T + LONGEST_END_MS + ASK_LATE_MS;
        h.tick(end - 1, &unsent, &|_| refusal(Some(T), 503, "unavailable"));
        assert_eq!(h.list(end - 1)[0]["checks"], 1, "still asked before the end");
        h.tick(end, &unsent, &unasked);
        h.tick(end + CHECK_GAP_MS, &unsent, &unasked);
        assert_eq!(h.cancel(&tx_id, end).unwrap_err().code, "already_sent");
    }

    /// At most ASKS_PER_BEAT unconfirmed sends are asked after in a beat,
    /// the longest due first; the others on the next beat.
    #[test]
    fn a_beat_asks_after_at_most_four_unconfirmed_sends() {
        let h = Holds::new();
        let ids: Vec<String> = (0xa1..=0xa6).map(id).collect();
        for i in &ids {
            h.keep(i.clone(), b"{}".to_vec(), T, EXPIRES, T).unwrap();
        }
        h.tick(T, &timeout, &unasked);
        let asked = RefCell::new(Vec::new());
        let pending = |tx: &str| {
            asked.borrow_mut().push(tx.to_string());
            (200, found(T, "pending"))
        };
        h.tick(T + CHECK_GAP_MS, &unsent, &pending);
        assert_eq!(asked.borrow().as_slice(), &ids[..ASKS_PER_BEAT]);
        asked.borrow_mut().clear();
        h.tick(T + CHECK_GAP_MS + 1_000, &unsent, &pending);
        assert_eq!(asked.borrow().as_slice(), &ids[ASKS_PER_BEAT..], "the rest, a beat later");
    }

    /// Failed in a block that isn't final (or with no `final` said): it may
    /// be reorganised away and land again, so the node asks again. Failed
    /// in a final block stands.
    #[test]
    fn a_failure_in_a_block_not_final_yet_is_asked_again() {
        let h = unconfirmed(0x35);
        let mut at = T;
        let mut ask = |answer: Vec<u8>| {
            at += CHECK_GAP_MS;
            h.tick(at, &unsent, &|_| (200, answer.clone()));
            h.list(at)[0]["state"].as_str().unwrap().to_string()
        };
        assert_eq!(ask(found_in(T, "failed", false)), "unconfirmed", "the block isn't final");
        let unsaid = serde_json::to_vec(&json!({ "read": { "time": T }, "data": { "status": "failed" } })).unwrap();
        assert_eq!(ask(unsaid), "unconfirmed", "no `final`: not taken for final");
        assert_eq!(ask(found_in(T, "failed", true)), "failed", "the block is final");
        // Reorganised away and landed: sent.
        let h = unconfirmed(0x36);
        h.tick(T + CHECK_GAP_MS, &unsent, &|_| (200, found_in(T, "failed", false)));
        h.tick(T + 2 * CHECK_GAP_MS, &unsent, &|_| (200, found_in(T, "in_block", false)));
        assert_eq!(h.list(T + 2 * CHECK_GAP_MS)[0]["state"], "sent");
    }

    /// Pending, not ready (503), a 404 from a chain not yet read past the
    /// transaction's `expiresAt`, or one carrying no read: none settles it.
    /// Two 404s in a row from a chain read past it: it can't land any
    /// more, `not_landed`, never "refused". The `expiresAt` is the
    /// transaction's own, read from its bytes: an hour after its time here,
    /// neither its time, nor the hold's, nor a day after it.
    #[test]
    fn an_unconfirmed_send_is_asked_after_until_it_lands_or_cannot() {
        const SOON: u64 = T + 3_600_000;
        let h = Holds::new();
        let (signed, _, tx_id) = transfer_until(9, SOON);
        h.hold(None, &signed, T, T).unwrap();
        h.tick(T, &timeout, &unasked);
        let mut at = T;
        let mut ask = |answer: (u16, Vec<u8>)| {
            at += CHECK_GAP_MS;
            h.tick(at, &unsent, &|tx| {
                assert_eq!(tx, tx_id);
                answer.clone()
            });
            h.list(at)[0]["state"].as_str().unwrap().to_string()
        };
        let past = Some(SOON);
        let answers = [
            refusal(Some(T), 503, "unavailable"),
            (200, found(T, "pending")),
            refusal(None, 503, "starting"),
            refusal(Some(SOON - 1), 404, "not_found"),
            refusal(Some(SOON - 1), 404, "not_found"),
            refusal(None, 404, "not_found"),
            refusal(past, 404, "not_found"),
            refusal(Some(T), 503, "unavailable"),
            refusal(past, 404, "not_found"),
            (0, Vec::new()),
        ];
        for (i, answer) in answers.into_iter().enumerate() {
            assert_eq!(ask(answer), "unconfirmed", "answer {i}");
        }
        assert_eq!(ask(refusal(past, 404, "not_found")), "unconfirmed", "one in a row");
        assert_eq!(ask(refusal(past, 404, "not_found")), "not_landed", "two in a row");
        let l = h.list(at);
        assert_eq!((l[0]["tries"].as_u64(), l[0]["checks"].as_u64()), (Some(1), Some(12)));
        assert_eq!(l[0]["answer"]["status"], 504, "the send's own answer stays");
    }

    /// With no answer from the chain an hour past its `expiresAt`, the node
    /// stops asking; the send stays unconfirmed, and goes from the list an
    /// hour later. Until then it isn't held again: it was sent.
    #[test]
    fn the_asking_ends_an_hour_past_its_window() {
        let h = unconfirmed(0x34);
        assert_eq!(h.keep(id(0x34), b"{}".to_vec(), T, EXPIRES, T).unwrap_err().code, "already_sent");
        let late = EXPIRES + ASK_LATE_MS;
        h.tick(late - 1, &unsent, &|_| refusal(Some(T), 503, "unavailable"));
        assert_eq!(h.list(late - 1)[0]["checks"], 1);
        h.tick(late, &unsent, &unasked);
        assert_eq!(h.list(late)[0]["state"], "unconfirmed");
        h.tick(late + CHECK_GAP_MS, &unsent, &unasked);
        assert_eq!(h.cancel(&id(0x34), late).unwrap_err().code, "already_sent");
        assert_eq!(h.list(late + KEEP_SETTLED_MS).as_array().map(Vec::len), Some(0));
    }

    /// A lost or garbled answer (no status, a body that isn't JSON) and a
    /// 5xx other than 503 may come after the pool took it: unconfirmed.
    #[test]
    fn a_lost_or_garbled_answer_is_unconfirmed() {
        let answers: [(u16, &[u8]); 4] = [
            (0, b""),
            (502, b"<html>bad gateway</html>"),
            (500, br#"{"error":{"code":"internal","message":"words"}}"#),
            (409, br#"{"error":"#),
        ];
        for (i, (status, body)) in answers.into_iter().enumerate() {
            let h = Holds::new();
            h.keep(id(0x41 + i as u8), b"{}".to_vec(), T, EXPIRES, T).unwrap();
            h.tick(T, &|_| (status, body.to_vec()), &unasked);
            assert_eq!(h.list(T)[0]["state"], "unconfirmed", "{status} {}", String::from_utf8_lossy(body));
        }
    }

    /// A refusal is a 4xx with the chain's words, or a 503, which submit
    /// answers only before the pool takes the transaction: refused (a busy
    /// pool's is tried again first: the next test).
    #[test]
    fn only_a_4xx_or_a_503_before_the_pool_took_it_is_refused() {
        let refusals = [
            (400, "bad_request", "unsigned: a transaction this node reads"),
            (409, "inadmissible", "0x0217 OVER_DAILY_LIMIT"),
            (404, "not_found", "the 6529 chain's identities aren't read on this computer"),
            (503, "unavailable", "no chain state yet"),
            (503, "unavailable", "the node's pool isn't running"),
            (503, "unavailable", "this node runs no pool"),
        ];
        for (i, (status, code, message)) in refusals.into_iter().enumerate() {
            let h = Holds::new();
            h.keep(id(0x50 + i as u8), b"{}".to_vec(), T, EXPIRES, T).unwrap();
            let body = serde_json::to_vec(&json!({ "error": { "code": code, "message": message } })).unwrap();
            h.tick(T, &|_| (status, body.clone()), &unasked);
            let l = h.list(T);
            assert_eq!(l[0]["state"], "refused", "{status} {message}");
            assert_eq!(l[0]["answer"]["body"]["error"]["message"], message);
        }
    }

    /// The pool turning a send away as busy comes before it takes the
    /// transaction: sent again, a gap apart, for two minutes; still busy
    /// then, refused.
    #[test]
    fn a_busy_pool_is_tried_again_for_two_minutes_then_refused() {
        let busy = |_: &[u8]| {
            let j = json!({ "error": { "code": "unavailable", "message": POOL_BUSY } });
            (503, serde_json::to_vec(&j).unwrap())
        };
        let h = Holds::new();
        h.keep(id(0x70), b"{}".to_vec(), T, EXPIRES, T).unwrap();
        h.tick(T, &busy, &unasked);
        assert_eq!(h.list(T)[0]["state"], "waiting", "busy isn't a refusal");
        h.tick(T + 1_000, &busy, &unasked);
        assert_eq!(h.list(T)[0]["tries"], 1, "the next try waits its gap");
        h.tick(T + RETRY_GAP_MS, &|_| (200, b"{}".to_vec()), &unasked);
        let l = h.list(T + RETRY_GAP_MS);
        assert_eq!(
            (l[0]["state"].as_str(), l[0]["tries"].as_u64()),
            (Some("sent"), Some(2)),
            "taken once there was room"
        );
        let h = Holds::new();
        h.keep(id(0x71), b"{}".to_vec(), T, EXPIRES, T).unwrap();
        h.tick(T, &busy, &unasked);
        // The last try inside the window; the next one is due at its end.
        h.tick(T + RETRY_MS - RETRY_GAP_MS, &busy, &unasked);
        assert_eq!(h.list(T + RETRY_MS - RETRY_GAP_MS)[0]["state"], "waiting");
        h.tick(T + RETRY_MS, &busy, &unasked);
        assert_eq!(h.list(T + RETRY_MS)[0]["state"], "refused", "two minutes on, still busy: refused");
    }

    /// A txId the list holds past waiting isn't held again, so a page's
    /// stale copy can't send it a second time: cancelled, 409
    /// already_cancelled, and nothing is sent at the old time; sent,
    /// unconfirmed, failed, not landed, or unconfirmed when the asking
    /// ended, 409 already_sent. A refused one may be held again.
    #[test]
    fn a_txid_past_waiting_is_not_held_again_but_a_refused_one_is() {
        let again = |h: &Holds, n: u8, now: u64| {
            let e = h.keep(id(n), b"{}".to_vec(), now, EXPIRES, now).unwrap_err();
            (e.status, e.code)
        };
        let never = |_: &[u8]| -> (u16, Vec<u8>) { panic!("a cancelled transaction is never sent") };
        let h = Holds::new();
        h.keep(id(0x81), b"{}".to_vec(), T + 600_000, EXPIRES, T).unwrap();
        h.cancel(&id(0x81), T + 1).unwrap();
        let e = h.keep(id(0x81), b"{}".to_vec(), T + 600_000, EXPIRES, T + 2).unwrap_err();
        assert_eq!((e.status, e.code), (409, "already_cancelled"));
        assert_eq!(e.message, h.cancel(&id(0x81), T + 3).unwrap_err().message, "the cancel route's words");
        h.tick(T + 600_000, &never, &unasked);
        assert_eq!(h.list(T + 600_000)[0]["state"], "cancelled");
        // Sent.
        let h = Holds::new();
        h.keep(id(0x82), b"{}".to_vec(), T, EXPIRES, T).unwrap();
        h.tick(T, &|_| (200, b"{}".to_vec()), &unasked);
        assert_eq!(again(&h, 0x82, T + 1), (409, "already_sent"));
        // Unconfirmed.
        let h = unconfirmed(0x83);
        assert_eq!(again(&h, 0x83, T + 1), (409, "already_sent"));
        // Failed.
        let h = unconfirmed(0x84);
        h.tick(T + CHECK_GAP_MS, &unsent, &|_| (200, found(T, "failed")));
        assert_eq!(h.list(T + CHECK_GAP_MS)[0]["state"], "failed");
        assert_eq!(again(&h, 0x84, T + CHECK_GAP_MS), (409, "already_sent"));
        // Not landed.
        let h = unconfirmed(0x85);
        let lapsed = |_: &str| refusal(Some(EXPIRES), 404, "not_found");
        h.tick(T + CHECK_GAP_MS, &unsent, &lapsed);
        h.tick(T + 2 * CHECK_GAP_MS, &unsent, &lapsed);
        assert_eq!(h.list(T + 2 * CHECK_GAP_MS)[0]["state"], "not_landed");
        assert_eq!(again(&h, 0x85, T + 2 * CHECK_GAP_MS), (409, "already_sent"));
        // Unconfirmed when the asking ended.
        let h = unconfirmed(0x86);
        let late = EXPIRES + ASK_LATE_MS;
        h.tick(late, &unsent, &unasked);
        assert_eq!(again(&h, 0x86, late), (409, "already_sent"));
        // Refused: held again, waiting.
        let h = Holds::new();
        h.keep(id(0x87), b"{}".to_vec(), T, EXPIRES, T).unwrap();
        h.tick(T, &|_| (409, br#"{"error":{"code":"inadmissible","message":"0x0301 NONCE"}}"#.to_vec()), &unasked);
        assert_eq!(h.list(T)[0]["state"], "refused");
        assert_eq!(h.keep(id(0x87), b"{}".to_vec(), T + 1, EXPIRES, T + 1).unwrap()["state"], "waiting");
    }

    /// A txId that left the list cancelled or sent is still not held again
    /// while its window is open, and a cancel says what became of it; past
    /// its `expiresAt` (and the margin) it is forgotten. A refused one isn't
    /// remembered: held again. A restart forgets them all (memory only).
    #[test]
    fn a_txid_gone_from_the_list_is_not_held_again_inside_its_window() {
        let h = Holds::new();
        h.keep(id(0x91), b"{}".to_vec(), T + 600_000, EXPIRES, T).unwrap();
        h.cancel(&id(0x91), T + 1).unwrap();
        h.keep(id(0x92), b"{\"n\":2}".to_vec(), T, EXPIRES, T).unwrap();
        h.keep(id(0x93), b"{\"n\":3}".to_vec(), T, EXPIRES, T).unwrap();
        h.tick(
            T,
            &|b| match b {
                b"{\"n\":2}" => (200, b"{}".to_vec()),
                _ => (409, br#"{"error":{"code":"inadmissible","message":"0x0301 NONCE"}}"#.to_vec()),
            },
            &unasked,
        );
        let gone = T + 1 + KEEP_SETTLED_MS;
        assert_eq!(h.list(gone).as_array().map(Vec::len), Some(0), "all three left the list");
        let again = |n: u8, now: u64| h.keep(id(n), b"{}".to_vec(), now, EXPIRES, now).map_err(|e| (e.status, e.code));
        assert_eq!(again(0x91, gone).unwrap_err(), (409, "already_cancelled"));
        assert_eq!(h.cancel(&id(0x91), gone).unwrap_err().code, "already_cancelled");
        assert_eq!(h.cancel(&id(0x92), gone).unwrap_err().code, "already_sent");
        assert_eq!(h.cancel(&id(0x94), gone).unwrap_err().code, "not_held", "never held");
        // A refused one isn't remembered: held again.
        assert_eq!(again(0x93, gone).unwrap()["state"], "waiting");
        let end = EXPIRES + PAST_MARGIN_MS;
        assert_eq!(again(0x92, end - 1).unwrap_err(), (409, "already_sent"), "its window still open");
        // Its window ended: forgotten.
        assert_eq!(h.cancel(&id(0x91), end).unwrap_err().code, "not_held");
        assert_eq!(again(0x91, end).unwrap()["state"], "waiting");
        assert_eq!(again(0x92, end).unwrap()["state"], "waiting");
    }

    /// At most MAX_PAST txIds are remembered; past that the one whose
    /// window ends first goes, even the one just remembered.
    #[test]
    fn the_memory_keeps_at_most_max_past_and_drops_the_earliest_end_first() {
        let mut past = BTreeMap::new();
        let key = |i: usize| format!("0x{i:064x}");
        for i in 0..MAX_PAST {
            Holds::remember(&mut past, key(i), 10_000 + i as u64, Gone::Sent);
        }
        assert_eq!(past.len(), MAX_PAST);
        Holds::remember(&mut past, key(MAX_PAST), 5_000, Gone::Cancelled);
        assert_eq!(past.len(), MAX_PAST);
        assert!(!past.contains_key(&key(MAX_PAST)), "it ended first");
        Holds::remember(&mut past, key(MAX_PAST + 1), 99_999, Gone::Cancelled);
        assert_eq!(past.len(), MAX_PAST);
        assert!(!past.contains_key(&key(0)) && past.contains_key(&key(1)), "the earliest end went");
        assert_eq!(past.get(&key(MAX_PAST + 1)), Some(&(99_999, Gone::Cancelled)));
    }

    /// A fresh file for a test's remembered txIds.
    fn past_file(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("chain-hold-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join(PAST_FILE)
    }

    /// The txIds settled cancelled or sent outlast a restart (a new Holds
    /// from the same file), each to its window's end; a refused one isn't
    /// kept. Nothing signed is in the file.
    #[test]
    fn remembered_txids_outlast_a_restart() {
        let path = past_file("restart");
        let h = Holds::with_file(path.clone(), T);
        let body = |n: u8| format!(r#"{{"signed":"0xfeed{n:02x}"}}"#).into_bytes();
        h.keep(id(0xb1), body(1), T + 600_000, EXPIRES, T).unwrap();
        h.cancel(&id(0xb1), T + 1).unwrap();
        h.keep(id(0xb2), body(2), T, EXPIRES, T).unwrap();
        h.keep(id(0xb3), body(3), T, EXPIRES, T).unwrap();
        h.tick(
            T,
            &|b| match b {
                b if b == body(2).as_slice() => (200, b"{}".to_vec()),
                _ => (409, br#"{"error":{"code":"inadmissible","message":"0x0301 NONCE"}}"#.to_vec()),
            },
            &unasked,
        );
        drop(h);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(&id(0xb1)) && text.contains(&id(0xb2)), "{text}");
        assert!(!text.contains(&id(0xb3)), "a refused one isn't kept: {text}");
        assert!(!text.contains("feed"), "no transaction's bytes: {text}");
        // A restart within the hour.
        let h = Holds::with_file(path.clone(), T + 5);
        assert_eq!(h.list(T + 5).as_array().map(Vec::len), Some(0), "the list itself is forgotten");
        let again = |h: &Holds, n: u8, now: u64| h.keep(id(n), b"{}".to_vec(), now, EXPIRES, now).map_err(|e| e.code);
        assert_eq!(again(&h, 0xb1, T + 5).unwrap_err(), "already_cancelled");
        assert_eq!(again(&h, 0xb2, T + 5).unwrap_err(), "already_sent");
        assert_eq!(h.cancel(&id(0xb1), T + 5).unwrap_err().code, "already_cancelled");
        assert_eq!(again(&h, 0xb3, T + 5).unwrap()["state"], "waiting");
        drop(h);
        // A restart past their windows: forgotten. Their rows stay in the
        // file, passed over when read, until the next write leaves them
        // out: here the cancel of a hold whose window is still open (a
        // cancel of an ended one writes nothing).
        let end = EXPIRES + PAST_MARGIN_MS;
        let h = Holds::with_file(path.clone(), end);
        assert_eq!(again(&h, 0xb1, end).unwrap()["state"], "waiting");
        h.cancel(&id(0xb1), end).unwrap();
        h.keep(id(0xb4), b"{}".to_vec(), end + 600_000, end + MAX_AHEAD_MS, end).unwrap();
        assert_eq!(h.cancel(&id(0xb4), end).unwrap()["remembered"], true);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(&id(0xb4)) && !text.contains(&id(0xb1)) && !text.contains(&id(0xb2)), "{text}");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// A missing file, or one that doesn't read, starts an empty memory
    /// (with a log line), never a refusal to start; the next settle writes
    /// it whole again.
    #[test]
    fn a_missing_or_unreadable_file_starts_an_empty_memory() {
        let path = past_file("unreadable");
        let h = Holds::with_file(path.clone(), T);
        assert!(h.keep(id(0xc1), b"{}".to_vec(), T + 600_000, EXPIRES, T).is_ok(), "no file yet");
        drop(h);
        let bads: [&[u8]; 3] = [b"not json", br#"{"version":1,"txIds":{}}"#, br#"{"version":1,"rows":[]}"#];
        for bad in bads {
            std::fs::write(&path, bad).unwrap();
            let h = Holds::with_file(path.clone(), T);
            assert!(h.past.lock().unwrap().is_empty(), "{}", String::from_utf8_lossy(bad));
            h.keep(id(0xc2), b"{}".to_vec(), T + 600_000, EXPIRES, T).unwrap();
            h.cancel(&id(0xc2), T).unwrap();
            let h = Holds::with_file(path.clone(), T + 1);
            assert_eq!(h.keep(id(0xc2), b"{}".to_vec(), T, EXPIRES, T + 1).unwrap_err().code, "already_cancelled");
        }
        // A row that doesn't read is passed over; the others stay.
        let rows = format!(
            r#"{{"version":1,"txIds":[{{"txId":"0x12","until":{u},"gone":"sent"}},{{"txId":"{}","until":{u},"gone":"lost"}},{{"txId":"{}","until":{u},"gone":"sent"}}]}}"#,
            id(0xc3),
            id(0xc4),
            u = EXPIRES
        );
        std::fs::write(&path, rows).unwrap();
        let h = Holds::with_file(path.clone(), T);
        assert_eq!(h.past.lock().unwrap().keys().cloned().collect::<Vec<_>>(), [id(0xc4)]);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// A settle whose window has already ended is nothing to remember: an
    /// unanswered send (an hour past its end), or a cancel of a hold whose
    /// window closed, writes no file, and quiet beats after it write none
    /// either.
    #[test]
    fn a_settle_past_its_end_writes_nothing_and_quiet_beats_write_nothing() {
        let path = past_file("quiet");
        let h = Holds::with_file(path.clone(), T);
        let saves = || h.saves.load(std::sync::atomic::Ordering::Relaxed);
        h.keep(id(0xd1), b"{}".to_vec(), T, EXPIRES, T).unwrap();
        h.tick(T, &timeout, &unasked);
        let late = EXPIRES + ASK_LATE_MS;
        h.tick(late, &unsent, &unasked);
        assert_eq!(h.list(late)[0]["state"], "unconfirmed", "settled, its asking ended");
        let after = saves();
        for beat in 1..=2 {
            h.tick(late + beat * 1_000, &unsent, &unasked);
            h.list(late + beat * 1_000);
        }
        assert_eq!(saves(), after, "quiet beats write nothing");
        assert_eq!(after, 0, "nothing to remember: its end had passed");
        // A cancel of a hold whose window closed: the same.
        let ended = late - PAST_MARGIN_MS - 1;
        h.keep(id(0xd2), b"{}".to_vec(), late + 600_000, ended, late).unwrap();
        h.cancel(&id(0xd2), late).unwrap();
        h.tick(late + 3_000, &unsent, &unasked);
        assert_eq!(saves(), 0);
        assert!(!path.exists(), "never written");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// A cancel answers whether it is remembered across a restart: false
    /// when the memory's file can't be written (here a folder stands where
    /// the file goes).
    #[test]
    fn a_cancel_says_whether_its_memory_was_written() {
        let path = past_file("unwritable");
        let h = Holds::with_file(path.clone(), T);
        h.keep(id(0xe1), b"{}".to_vec(), T + 600_000, EXPIRES, T).unwrap();
        assert_eq!(h.cancel(&id(0xe1), T + 1).unwrap()["remembered"], true);
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir_all(&path).unwrap();
        h.keep(id(0xe2), b"{}".to_vec(), T + 600_000, EXPIRES, T).unwrap();
        let c = h.cancel(&id(0xe2), T + 2).unwrap();
        assert_eq!((c["state"].clone(), c["remembered"].clone()), (json!("cancelled"), json!(false)));
        // The memory itself still answers.
        assert_eq!(h.keep(id(0xe2), b"{}".to_vec(), T, EXPIRES, T + 3).unwrap_err().code, "already_cancelled");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// Read back, a row's end is at most what a hold made now could need;
    /// a file that doesn't read is moved aside, never overwritten.
    #[test]
    fn rows_read_back_are_clamped_and_a_bad_file_is_moved_aside() {
        let path = past_file("clamp");
        let far = format!(r#"{{"version":1,"txIds":[{{"txId":"{}","until":{},"gone":"sent"}}]}}"#, id(0xe3), u64::MAX);
        std::fs::write(&path, far).unwrap();
        let h = Holds::with_file(path.clone(), T);
        let until = h.past.lock().unwrap().get(&id(0xe3)).map(|r| r.0);
        assert_eq!(until, Some(T + LONGEST_END_MS + PAST_MARGIN_MS));
        std::fs::write(&path, b"half a fi").unwrap();
        let _h = Holds::with_file(path.clone(), T + 7);
        let aside = path.with_file_name(format!("{PAST_FILE}.bad-{}", T + 7));
        assert_eq!(std::fs::read(&aside).unwrap(), b"half a fi");
        assert!(!path.exists(), "moved, not left to be overwritten");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// A hold whose transaction's own notBefore is more than a day from now
    /// is refused, so its end is within two days. The pages' holds pass:
    /// each holds its transaction at the notBefore it signed, at most a
    /// day on (a payment two hours on, the Wallet tab's held payment).
    #[test]
    fn a_transactions_own_start_more_than_a_day_off_is_refused() {
        let h = Holds::new();
        let (far, _, _) = transfer_at(11, T + MAX_AHEAD_MS + 1, T + MAX_AHEAD_MS + 3_600_000);
        let e = h.hold(None, &far, T, T).unwrap_err();
        assert_eq!((e.status, e.code), (400, "bad_request"));
        assert!(e.message.contains("notBefore"), "{}", e.message);
        let two_hours = T + 2 * 3_600_000;
        let (wallet, _, _) = transfer_at(12, two_hours, two_hours + 15 * 60_000);
        assert_eq!(h.hold(None, &wallet, two_hours, T).unwrap()["state"], "waiting");
        let (edge, _, _) = transfer_at(13, T + MAX_AHEAD_MS, T + 2 * MAX_AHEAD_MS);
        assert_eq!(h.hold(None, &edge, T + MAX_AHEAD_MS, T).unwrap()["state"], "waiting", "a day on, exactly");
    }

    /// A read at start that fails, or reads half a file, is tried once
    /// more before the file is set aside; failing twice, it is.
    #[test]
    fn a_read_that_fails_once_at_start_is_tried_again() {
        use std::cell::Cell;
        use std::path::Path;
        let path = past_file("again");
        let good =
            format!(r#"{{"version":1,"txIds":[{{"txId":"{}","until":{},"gone":"cancelled"}}]}}"#, id(0xf1), EXPIRES);
        std::fs::write(&path, good).unwrap();
        let reads = Cell::new(0);
        let busy = |p: &Path| {
            reads.set(reads.get() + 1);
            if reads.get() == 1 {
                Err(std::io::Error::other("busy"))
            } else {
                std::fs::read(p)
            }
        };
        assert!(load_past_by(&path, T, &busy).contains_key(&id(0xf1)));
        assert_eq!(reads.get(), 2);
        let reads = Cell::new(0);
        let torn = |p: &Path| {
            reads.set(reads.get() + 1);
            if reads.get() == 1 {
                Ok(b"{\"vers".to_vec())
            } else {
                std::fs::read(p)
            }
        };
        assert!(load_past_by(&path, T, &torn).contains_key(&id(0xf1)));
        assert!(path.exists(), "read the second time: not set aside");
        let never = |_: &Path| -> std::io::Result<Vec<u8>> { Err(std::io::Error::other("busy")) };
        assert!(load_past_by(&path, T + 9, &never).is_empty());
        assert!(path.with_file_name(format!("{PAST_FILE}.bad-{}", T + 9)).exists(), "twice: set aside");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// A file of another version whose txIds rows still read is read the
    /// same, never set aside.
    #[test]
    fn a_file_of_another_version_is_read_while_its_rows_read() {
        let path = past_file("version");
        let v2 = format!(
            r#"{{"version":2,"new":true,"txIds":[{{"txId":"{}","until":{},"gone":"sent","more":1}}]}}"#,
            id(0xf2),
            EXPIRES
        );
        std::fs::write(&path, v2).unwrap();
        let h = Holds::with_file(path.clone(), T);
        assert_eq!(h.keep(id(0xf2), b"{}".to_vec(), T, EXPIRES, T).unwrap_err().code, "already_sent");
        assert!(path.exists(), "not set aside");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// Without a file (no data folder), a cancel can't outlast a restart:
    /// it says so.
    #[test]
    fn without_a_file_a_cancel_says_it_is_not_remembered() {
        let h = Holds::new();
        h.keep(id(0xf3), b"{}".to_vec(), T + 600_000, EXPIRES, T).unwrap();
        assert_eq!(h.cancel(&id(0xf3), T + 1).unwrap()["remembered"], false);
        assert_eq!(h.keep(id(0xf3), b"{}".to_vec(), T, EXPIRES, T + 2).unwrap_err().code, "already_cancelled");
    }

    /// LONGEST_END_MS assumes the chain takes no window longer than a day:
    /// the rule maxValidityMs at every rule version, each with the rows and
    /// entries before it as a chain runs them (the switch's own entry is
    /// built at the switch, not here).
    #[test]
    fn the_longest_end_rests_on_max_validity_of_a_day() {
        let mut r = chain_tx::rules::Rules::v1([0; 32]);
        for v in 1..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let d = chain_tx::versions::definition(v).unwrap_or_else(|| panic!("rule version {v}"));
            r.version = v;
            r.define(d);
            if let Some(p) = chain_tx::versions::entry_params(v) {
                r.apply_params(&p).unwrap_or_else(|e| panic!("rule version {v}'s entry: {e:?}"));
            }
            assert!(r.max_validity_ms <= MAX_AHEAD_MS, "rule version {v}: maxValidityMs {}", r.max_validity_ms);
        }
        assert_eq!(LONGEST_END_MS, 2 * MAX_AHEAD_MS);
    }

    /// A cancel of a transaction past waiting says what became of it, each
    /// in its own code; "not held" only for one the node never held.
    #[test]
    fn a_cancel_says_what_became_of_it() {
        let h = Holds::new();
        for n in 0x61..=0x64 {
            h.keep(id(n), format!(r#"{{"n":{n}}}"#).into_bytes(), T, EXPIRES, T).unwrap();
        }
        h.cancel(&id(0x64), T).unwrap();
        h.tick(
            T,
            &|b| {
                let n = serde_json::from_slice::<Value>(b).unwrap()["n"].as_u64().unwrap() as u8;
                assert_eq!(h.cancel(&id(n), T).unwrap_err().code, "sending", "mid-send");
                match n {
                    0x61 => (200, b"{}".to_vec()),
                    0x62 => timeout(b),
                    _ => (409, br#"{"error":{"code":"inadmissible","message":"0x0301 NONCE"}}"#.to_vec()),
                }
            },
            &unasked,
        );
        let l = h.list(T);
        let states: Vec<&str> = l.as_array().unwrap().iter().map(|e| e["state"].as_str().unwrap()).collect();
        assert_eq!(states, ["sent", "unconfirmed", "refused", "cancelled"]);
        let code = |n: u8| {
            let e = h.cancel(&id(n), T + 1).unwrap_err();
            (e.status, e.code)
        };
        assert_eq!(code(0x61), (409, "already_sent"));
        assert_eq!(code(0x62), (409, "already_sent"));
        assert!(h.cancel(&id(0x62), T + 1).unwrap_err().message.contains("check the chain"));
        assert_eq!(code(0x63), (409, "already_refused"));
        assert_eq!(code(0x64), (409, "already_cancelled"));
        assert_eq!(code(0x66), (404, "not_held"));
        assert_eq!(h.list(T + 1)[1]["state"], "unconfirmed", "a refused cancel changes nothing");
    }
}
