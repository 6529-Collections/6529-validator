//! API mode's routes, all under `/v1/`. Every answer is JSON:
//!
//! ```text
//! { "read": { "at": "finalized"|"head", "height", "root", "slot", "time",
//!             "finalizedHeight", "headHeight", "network" },
//!   "data": ...,
//!   "next": cursor or null }                        (lists only)
//! { "read": ..., "error": { "code", "message" } }   (a refusal; "read" when the node has one)
//! ```
//!
//! `?at=finalized` (the default) reads the finalized block's state;
//! `?at=head` the head's. Lists take `limit` and `after` (the `next` of the
//! page before). The route list with each shape is GATEWAY-API.md.

use serde_json::{json, Value as J};

use chain_exec::delegations::query::{Filter, Holder};
use chain_tx::hash::B32;
use node_api::hex::{h, h32};

use super::http::{Limits, Request, Response};
use super::json::{address, word};
use super::reads::{self, ApiError, Ctx, DelegList};
use super::{Hub, Side, TdhHeld, Views};

/// The API's version, in `/v1/status`.
pub const API_VERSION: &str = "1";

/// The most wallets `/v1/identities/by-wallets` takes at once.
pub const MAX_WALLETS: usize = 100;

/// A JSON refusal, unstamped.
pub fn error_response(status: u16, code: &str, message: &str) -> Response {
    let body = serde_json::to_vec(&json!({ "error": { "code": code, "message": message } })).unwrap_or_default();
    cors(Response::json_bytes(status, body).with_header("Cache-Control", "no-store"))
}

fn cors(r: Response) -> Response {
    r.with_header("Access-Control-Allow-Origin", "*").with_header(
        "Access-Control-Expose-Headers",
        "X-Chain-Height, X-Chain-Finalized-Height, X-Chain-Head-Height, X-6529-Frozen",
    )
}

/// Which state a read takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    Finalized,
    Head,
}

fn at_of(req: &Request) -> Result<At, ApiError> {
    match req.query("at") {
        None | Some("") | Some("finalized") => Ok(At::Finalized),
        Some("head") => Ok(At::Head),
        Some(o) => Err(ApiError::bad(format!("{o}: at is finalized or head"))),
    }
}

fn side(v: &Views, at: At) -> &Side {
    match at {
        At::Finalized => &v.finalized,
        At::Head => &v.head,
    }
}

/// The read's stamp: the side it read (`at` of `holder`, the views a
/// pinned read took) and the node's heights now (`now`).
fn stamp(now: &Views, holder: &Views, at: At) -> J {
    stamp_point(now, side(holder, at).at, at)
}

fn stamp_point(now: &Views, point: super::Point, at: At) -> J {
    json!({
        "at": if at == At::Head { "head" } else { "finalized" },
        "height": point.height,
        "root": h32(&point.root),
        "slot": point.slot,
        "time": point.time_ms,
        "finalizedHeight": now.finalized.at.height,
        "headHeight": now.head.at.height,
        "network": h32(&now.network_id),
    })
}

/// What a route answers before the envelope: data, and a cursor for a list.
pub(super) struct Answer {
    pub(super) data: J,
    pub(super) next: Option<Option<String>>,
}

pub(super) fn data(j: J) -> Answer {
    Answer { data: j, next: None }
}

/// A page of `rows` as a route built and counted it, and its cursor (the
/// waves routes, `waves.rs`).
pub(super) fn list_page(rows: Vec<J>, next: Option<String>) -> Answer {
    Answer { data: J::Array(rows), next: Some(next) }
}

/// A page of `rows` cut to the hub's byte budget ([`fit`]), and its cursor.
pub(super) fn list(hub: &Hub, rows: reads::Rows, next: Option<String>) -> Answer {
    let (rows, next) = fit(rows, next, hub.page_bytes());
    Answer { data: J::Array(rows), next: Some(next) }
}

/// The bytes `j` takes as JSON, counted without writing it out.
pub fn json_len(j: &J) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0 += b.len();
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut c = Count(0);
    let _ = serde_json::to_writer(&mut c, j);
    c.0
}

/// `rows` cut to `budget` bytes of JSON: the rows that fit, at least one,
/// with the cursor after the last one given when the cut leaves rows out;
/// else every row, with `next`. A list so ends a page short by bytes as
/// well as by count, so no answer passes the node's limit (8 MiB).
pub fn fit(rows: reads::Rows, next: Option<String>, budget: usize) -> (Vec<J>, Option<String>) {
    let mut out = Vec::with_capacity(rows.len());
    let (mut used, mut last) = (0usize, None);
    for (row, cursor) in rows {
        let n = json_len(&row) + 1;
        if !out.is_empty() && used + n > budget {
            return (out, last);
        }
        used += n;
        out.push(row);
        last = Some(cursor);
    }
    (out, next)
}

/// Answers `req`, stamped as a frozen snapshot's when the server serves
/// one (`limits.frozen`, [`super::FROZEN_HEADER`]).
pub fn handle(hub: &Hub, req: &Request, limits: &Limits) -> Response {
    super::http::stamped(answer(hub, req, limits), limits)
}

fn answer(hub: &Hub, req: &Request, limits: &Limits) -> Response {
    hub.count(&hub.counts.requests);
    if req.method == "OPTIONS" {
        return Response::json_bytes(204, Vec::new())
            .with_header("Access-Control-Allow-Origin", "*")
            .with_header("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
            .with_header("Access-Control-Allow-Headers", "Content-Type")
            .with_header("Access-Control-Max-Age", "86400");
    }
    let path = req.path.trim_end_matches('/');
    let Some(rest) = path.strip_prefix("/v1/") else {
        return error_response(404, "not_found", "no such route; every route is under /v1/");
    };
    let parts: Vec<&str> = rest.split('/').collect();
    match req.method.as_str() {
        "POST" => {
            let r = match parts.as_slice() {
                ["draft"] => {
                    // Keep the quote and its response stamp on one view, even across a same-height replacement.
                    let pinned = hub.views();
                    let result = super::draft::draft_at(hub, &req.body, pinned.as_deref());
                    return post_answer(pinned.as_deref(), result, limits);
                }
                // A frozen snapshot serves reads for a recording: it takes
                // no transaction and relays nothing.
                ["submit"] if hub.is_frozen() => Err(ApiError::new(
                    503,
                    "frozen",
                    "This node serves a frozen snapshot for recordings and accepts no transactions.",
                )),
                ["submit"] => super::draft::submit(hub, &req.body),
                // A co-signer's description of a transaction from its
                // bytes (rule version 9's signing requests): a read, so a
                // frozen snapshot answers it too.
                ["describe"] => super::policy::describe_request(hub, &req.body),
                // Rule version 13's drafts that put an Ethereum fact on the
                // chain, rate-limited per client.
                ["eth", "prove"] => crate::eth_prove::api_mode_answer(hub, req),
                _ => Err(ApiError::new(404, "not_found", "no such route")),
            };
            post_answer(hub.views().as_deref(), r, limits)
        }
        "GET" | "HEAD" => get(hub, req, &parts, limits),
        _ => error_response(405, "method", "GET, HEAD, OPTIONS or POST"),
    }
}

fn post_answer(views: Option<&Views>, r: Result<J, ApiError>, limits: &Limits) -> Response {
    let read = views.map(|v| stamp(v, v, At::Head));
    let (status, body, retry_after) = match r {
        Ok(j) => (200, json!({ "read": read, "data": j }), None),
        Err(e) => (e.status, json!({ "read": read, "error": { "code": e.code, "message": e.message } }), e.retry_after),
    };
    let r = finish(status, &body, limits, Cache::No, views.map(|v| (v, v.head.at.height)));
    match retry_after {
        Some(s) => r.with_header("Retry-After", s.to_string()),
        None => r,
    }
}

/// How long an answer may be cached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cache {
    No,
    /// A read at the latest finalized height: until it moves.
    Short,
    /// A read pinned to a finalized height: it never changes.
    Long,
}

fn finish(status: u16, body: &J, limits: &Limits, cache: Cache, v: Option<(&Views, u64)>) -> Response {
    let bytes = match serde_json::to_vec(body) {
        Ok(b) => b,
        Err(_) => return error_response(500, "internal", "the answer couldn't be written"),
    };
    if bytes.len() > limits.max_response {
        return error_response(413, "too_large", "the answer is over the node's limit; ask a smaller limit");
    }
    let mut r = cors(Response::json_bytes(status, bytes));
    let cc = match cache {
        Cache::No => "no-store",
        Cache::Short => "public, max-age=2",
        Cache::Long => "public, max-age=3600",
    };
    r = r.with_header("Cache-Control", cc);
    if let Some((v, height)) = v {
        r = r
            .with_header("X-Chain-Height", height.to_string())
            .with_header("X-Chain-Finalized-Height", v.finalized.at.height.to_string())
            .with_header("X-Chain-Head-Height", v.head.at.height.to_string());
    }
    r
}

fn get(hub: &Hub, req: &Request, parts: &[&str], limits: &Limits) -> Response {
    // Routes that need no state view.
    match parts {
        ["feed", "families"] => {
            return finish(200, &json!({ "data": super::json::families_json() }), limits, Cache::Short, None)
        }
        ["status"] => return status(hub, limits),
        _ => {}
    }
    let Some(now) = hub.views() else {
        return error_response(503, "starting", "the node has no chain state to read yet; try again");
    };
    // These reads have their own finalized application point. The matching
    // live view can have aged out, and a head must never substitute for it.
    if let ["tdh", "days", day, "profiles", tail @ ..] = parts {
        return match super::tdh_profiles::read(hub, &now, req, day, tail) {
            Ok((point, a)) => {
                let read = stamp_point(&now, point, At::Finalized);
                finish_read(Ok(a), read, limits, Cache::No, &now, point.height)
            }
            Err(e) => error_response(e.status, e.code, &e.message),
        };
    }
    // The views read: the latest, or those holding a pinned height.
    let (holder, at, pinned) = match pinned_views(hub, req) {
        Ok(Some((v, a))) => (v, a, true),
        Ok(None) => match at_of(req) {
            Ok(a) => (now.clone(), a, false),
            Err(e) => return error_response(e.status, e.code, &e.message),
        },
        Err(e) => {
            let read = stamp(&now, &now, At::Finalized);
            let body = json!({ "read": read, "error": { "code": e.code, "message": e.message } });
            return finish(e.status, &body, limits, Cache::No, Some((&now, now.finalized.at.height)));
        }
    };
    let s = side(&holder, at);
    let tdh = chain_exec::tdh::current_day(&s.state).ok().flatten().and_then(|d| hub.tdh(d.day, &d.wallet_root));
    // The identities' legacy ids, built once per import state.
    let legacy = if matches!(parts.first(), Some(&"identities")) { hub.legacy_ids(&s.state).ok() } else { None };
    let rules = holder.schedule.rules_at(s.at.slot.saturating_add(1));
    let seat = seat_rules(&holder.schedule, s.at.time_ms);
    let c = Ctx { state: &s.state, at: s.at, tdh, legacy, imported: hub.plan(), rules, seat, feed: Some(&hub.feed) };
    let r = match parts {
        ["identities", "by-level"] if at != At::Finalized || pinned => {
            Err(ApiError::bad("the level ranking reads the latest finalized state: no at=head, no height"))
        }
        // The days come from this node's record as it stands, not from a
        // state: a pinned answer, cached as one that never changes, would
        // keep a range that moves.
        ["identities", _, "validators", "days"] | ["wallets", _, "validators", "days"] if pinned => {
            Err(ApiError::bad("the days signed and missed are this node's record as it stands: no height"))
        }
        _ => route(hub, &holder, at, &c, req, parts),
    };
    let read = stamp(&now, &holder, at);
    // The transactions' rows follow the index's latest read whatever
    // height the state is pinned to: never kept as a pinned read is.
    let latest_rows = matches!(parts, ["identities", _, "txs"] | ["accounts", _, "txs"] | ["tx", _]);
    let cache = match (at, pinned && !latest_rows) {
        (At::Head, _) => Cache::No,
        (At::Finalized, true) => Cache::Long,
        (At::Finalized, false) => Cache::Short,
    };
    finish_read(r, read, limits, cache, &now, s.at.height)
}

fn finish_read(
    r: Result<Answer, ApiError>,
    read: J,
    limits: &Limits,
    cache: Cache,
    now: &Views,
    height: u64,
) -> Response {
    let heights = Some((now, height));
    match r {
        Ok(a) => {
            let mut body = json!({ "read": read, "data": a.data });
            if let Some(next) = a.next {
                body["next"] = next.map_or(J::Null, J::String);
            }
            finish(200, &body, limits, cache, heights)
        }
        Err(e) => {
            let body = json!({ "read": read, "error": { "code": e.code, "message": e.message } });
            let cache = if e.status == 404 { cache } else { Cache::No };
            finish(e.status, &body, limits, cache, heights)
        }
    }
}

/// `?height=N`: the views holding height N as their finalized block (else
/// as their head); `None` with no `height`; 409 `height_gone` when the
/// node no longer (or not yet) holds it.
fn pinned_views(hub: &Hub, req: &Request) -> Result<Option<(std::sync::Arc<Views>, At)>, ApiError> {
    let Some(h) = req.query("height").filter(|s| !s.is_empty()) else { return Ok(None) };
    let n = h.parse::<u64>().map_err(|_| ApiError::bad(format!("{h}: height is a block height")))?;
    match hub.views_at(n) {
        Some((v, true)) => Ok(Some((v, At::Finalized))),
        Some((v, false)) => Ok(Some((v, At::Head))),
        None => {
            let held = hub.pinnable().map_or("none".to_string(), |(lo, hi)| format!("{lo} to {hi}"));
            Err(ApiError::new(
                409,
                "height_gone",
                format!(
                    "this node holds no state at height {n}; it holds the finalized heights {held}. Pin a newer one"
                ),
            ))
        }
    }
}

pub(super) fn limit_of(req: &Request, default: usize) -> Result<usize, ApiError> {
    match req.query("limit") {
        None | Some("") => Ok(default),
        Some(s) => s.parse::<usize>().map_err(|_| ApiError::bad(format!("{s}: limit is a number"))),
    }
}

pub(super) fn need_word(s: &str, what: &str) -> Result<B32, ApiError> {
    word(s).ok_or_else(|| ApiError::bad(format!("{s}: {what} is 0x and 64 hex digits")))
}

/// The rule set at the read's next slot, what a transaction sent now
/// meets; 503 when the schedule gives none.
fn next_rules<'a>(c: &Ctx<'a>) -> Result<&'a chain_tx::rules::Rules, ApiError> {
    c.rules.ok_or_else(|| ApiError::unavailable("no rule set at the read's next slot"))
}

fn need_address(s: &str) -> Result<[u8; 20], ApiError> {
    address(&s.to_ascii_lowercase()).ok_or_else(|| ApiError::bad(format!("{s}: an address is 0x and 40 hex digits")))
}

pub(super) fn after_word(req: &Request) -> Result<Option<B32>, ApiError> {
    req.query("after").filter(|s| !s.is_empty()).map(|s| need_word(s, "after")).transpose()
}

fn after_address(req: &Request) -> Result<Option<[u8; 20]>, ApiError> {
    req.query("after").filter(|s| !s.is_empty()).map(need_address).transpose()
}

fn after_bytes(req: &Request) -> Result<Option<Vec<u8>>, ApiError> {
    req.query("after")
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.starts_with("0x")
                .then(|| chain_tx::hash::unhex(s))
                .flatten()
                .ok_or_else(|| ApiError::bad(format!("{s}: after is a cursor a page gave")))
        })
        .transpose()
}

pub(super) fn uuid_of(s: &str) -> Result<[u8; 16], ApiError> {
    let hex: String = s.trim_start_matches("0x").chars().filter(|c| *c != '-').collect();
    chain_tx::hash::unhex(&hex)
        .and_then(|b| <[u8; 16]>::try_from(b).ok())
        .ok_or_else(|| ApiError::bad(format!("{s}: a legacy ID is a UUID")))
}

fn identity_or_404(c: &Ctx<'_>, p: Option<B32>, what: &str) -> Result<Answer, ApiError> {
    let p = p.ok_or_else(|| ApiError::not_found(format!("no identity has {what}")))?;
    reads::identity(c, &p)?.map(data).ok_or_else(|| ApiError::not_found(format!("no identity has {what}")))
}

/// The time signing rules are read at: the node's own at the head, so a
/// change that comes due before the next block reads as in force, as step
/// 9 will read it; the block's at a finalized read.
fn rules_now(v: &Views, at: At, c: &Ctx<'_>) -> u64 {
    match at {
        At::Head => v.made_ms.max(c.at.time_ms),
        At::Finalized => c.at.time_ms,
    }
}

/// No lists of TDH `day` held: while `day` is the current TDH day of the
/// views' finalized or head state, the read tap hasn't copied it off the
/// engine yet (503, as the level ranking answers); else this node doesn't
/// keep it (404): it keeps the days its recent states read (`Hub::prune_tdh`).
fn no_lists(v: &Views, day: u32) -> ApiError {
    let current = |side: &Side| chain_exec::tdh::current_day(&side.state).ok().flatten().map(|d| d.day);
    if current(&v.finalized) == Some(day) || current(&v.head) == Some(day) {
        return ApiError::unavailable(format!("this node hasn't copied TDH day {day} yet; try again"));
    }
    ApiError::not_found(format!("this node holds no lists of TDH day {day}; it keeps the current and previous day"))
}

/// The read's state holds no TdhDay record of `day` (404).
fn no_record(day: u32) -> ApiError {
    ApiError::not_found(format!("the state holds no TdhDay record of day {day}"))
}

/// The lists of TDH day `day` for a read of state `s`: only a day `s` reads
/// (its current day and the day before), by the root `s` names. A day with
/// no TdhDay record in `s` gets [`no_record`], as `/v1/tdh/days/{day}` does;
/// any other day not read, or not copied, gets [`no_lists`]. So a list route
/// never answers a day that the same read's `/v1/tdh/days/{day}` refuses,
/// though the hub keeps a day a while for reads of older views.
fn read_lists(hub: &Hub, v: &Views, s: &chain_state::State, day: u32) -> Result<std::sync::Arc<TdhHeld>, ApiError> {
    let Some(d) = super::tdh_days_read(s).into_iter().find(|d| d.day == day) else {
        if !chain_state::records::exists(s, &chain_state::keys::tdh_day(day))? {
            return Err(no_record(day));
        }
        return Err(no_lists(v, day));
    };
    hub.tdh(d.day, &d.wallet_root).ok_or_else(|| no_lists(v, day))
}

fn route(hub: &Hub, v: &Views, at: At, c: &Ctx<'_>, req: &Request, parts: &[&str]) -> Result<Answer, ApiError> {
    let s = c.state;
    match parts {
        // ---------------------------------------------------- identities
        ["identities"] => {
            let (rows, next) = reads::identities(c, after_word(req)?.as_ref(), limit_of(req, 100)?)?;
            Ok(list(hub, rows, next))
        }
        ["identities", "by-handle", handle] => {
            let hd = handle.to_ascii_lowercase();
            identity_or_404(c, reads::principal_of_handle(s, &hd)?, &format!("the handle {hd}"))
        }
        ["identities", "by-wallet", a] => {
            let a = need_address(a)?;
            identity_or_404(c, reads::principal_of_wallet(s, &a)?, &format!("the wallet {}", h(&a)))
        }
        ["identities", "by-wallets"] => {
            // Many wallets at once: each wallet's identity, or null.
            let list = req.query("wallets").ok_or_else(|| ApiError::bad("wallets: addresses, comma separated"))?;
            let wallets: Vec<&str> = list.split(',').map(str::trim).filter(|w| !w.is_empty()).collect();
            if wallets.len() > MAX_WALLETS {
                return Err(ApiError::bad(format!("at most {MAX_WALLETS} wallets a call")));
            }
            let mut out = serde_json::Map::new();
            for w in wallets {
                let a = need_address(w)?;
                let id = match reads::principal_of_wallet(s, &a)? {
                    Some(p) => reads::identity(c, &p)?.unwrap_or(J::Null),
                    None => J::Null,
                };
                out.insert(h(&a), id);
            }
            Ok(data(J::Object(out)))
        }
        ["levels", p] => {
            let p = need_word(p, "a principal id")?;
            if !chain_state::records::exists(s, &chain_state::keys::principal(&p))? {
                return Err(ApiError::not_found("no identity has that principal id"));
            }
            Ok(data(reads::level(c, &p)?))
        }
        ["identities", "by-level"] => {
            // Every identity by level, highest first: a ranking of the
            // finalized state kept up to two minutes, each page's
            // identities read now.
            let ranked = hub
                .ranked(c)?
                .ok_or_else(|| ApiError::unavailable("this node hasn't copied the read's TDH day yet; try again"))?;
            let limit = limit_of(req, 100)?.clamp(1, reads::MAX_IDENTITIES);
            let start = match req.query("after").filter(|a| !a.is_empty()) {
                None => 0,
                Some(a) => {
                    let (raw, p) = a.split_once('_').ok_or_else(|| ApiError::bad("after is a cursor a page gave"))?;
                    let raw = raw.parse::<i128>().map_err(|_| ApiError::bad("after is a cursor a page gave"))?;
                    let p = need_word(p, "after's principal id")?;
                    let key = (std::cmp::Reverse(raw), p);
                    ranked.rows.partition_point(|(r, _, q)| (std::cmp::Reverse(*r), *q) <= key)
                }
            };
            let page = &ranked.rows[start..ranked.rows.len().min(start + limit)];
            let mut rows = Vec::with_capacity(page.len());
            for (i, (raw, level, p)) in page.iter().enumerate() {
                let row = json!({
                    "rank": start + i + 1,
                    "level": level,
                    "raw": raw.to_string(),
                    "identity": reads::identity(c, p)?,
                });
                rows.push((row, format!("{raw}_{}", h32(p))));
            }
            let next = if start + page.len() < ranked.rows.len() {
                page.last().map(|(raw, _, p)| format!("{raw}_{}", h32(p)))
            } else {
                None
            };
            let mut a = list(hub, rows, next);
            a.data = json!({ "rankedAt": ranked.height, "count": ranked.rows.len(), "rows": a.data });
            Ok(a)
        }
        ["identities", "by-handle-prefix", prefix] => {
            let prefix = prefix.to_ascii_lowercase();
            let after = req.query("after").filter(|a| !a.is_empty()).map(str::to_ascii_lowercase);
            let limit = limit_of(req, 20)?.clamp(1, 100);
            let (found, next) = reads::handles_by_prefix(s, &prefix, after.as_deref(), limit, c.at.time_ms)?;
            let mut rows = Vec::with_capacity(found.len());
            for (f, cursor) in found {
                let Some(p) = f["principalId"].as_str().and_then(word) else { continue };
                if f["status"] == "claimed" {
                    if let Some(id) = reads::identity(c, &p)? {
                        rows.push((id, cursor));
                    }
                }
            }
            Ok(list(hub, rows, next))
        }
        ["identities", p, "imported"] => {
            // The identities file's entry the import created p from (I4b):
            // what the import wrote, to tell it from a person's own write.
            let p = need_word(p, "a principal id")?;
            if !hub.has_plan() {
                return Err(ApiError::not_found("this node's chain imports no identities file"));
            }
            let e = hub.imported(&p).ok_or_else(|| ApiError::not_found("the import didn't create that principal"))?;
            Ok(data(json!({
                "principalId": h32(&p),
                "legacyId": (e.legacy_id != [0; 16]).then(|| reads::uuid_text(&e.legacy_id)),
                "handle": if e.handle.is_empty() { J::Null } else { json!(e.handle) },
                "wallets": e.wallets.iter().map(|w| h(w)).collect::<Vec<_>>(),
                "primary": h(&e.primary),
                "profileDocCid": if e.profile_doc_cid.is_empty() { J::Null } else { json!(h(&e.profile_doc_cid)) },
            })))
        }
        ["identities", p, "control"] => {
            // The identity control rule's view of p: its wallets' standing
            // and its pending control changes, under the rule set of the
            // read's next slot.
            let p = need_word(p, "a principal id")?;
            let rules = v
                .schedule
                .rules_at(c.at.slot.saturating_add(1))
                .ok_or_else(|| ApiError::unavailable("no rule set at the read"))?;
            match reads::control(s, &p, rules, c.at.time_ms)? {
                Some(j) => Ok(data(j)),
                None => Err(ApiError::not_found("that principal id")),
            }
        }
        ["identities", "by-legacy", u] => {
            identity_or_404(c, reads::principal_of_legacy(s, &uuid_of(u)?)?, "that legacy ID")
        }
        ["identities", p, "statements"] => {
            // Identity p's profile statements (D192), slot by slot.
            let p = need_word(p, "a principal id")?;
            if !chain_state::records::exists(s, &chain_state::keys::principal(&p))? {
                return Err(ApiError::not_found("no identity has that principal id"));
            }
            Ok(data(reads::statements(c, &p)?))
        }
        // Its TDH on a TDH day (`day`, else the read's) and on the day
        // before: 404 no_identity, never not_found, for no such identity.
        ["identities", p, "tdh"] => {
            let p = need_word(p, "a principal id")?;
            let day = match req.query("day") {
                None | Some("") => None,
                Some(d) => Some(day_of(d)?),
            };
            let breakdown = match req.query("breakdown") {
                None | Some("false") => false,
                Some("true") => true,
                _ => return Err(ApiError::bad("breakdown must be true or false")),
            };
            match reads::identity_tdh(hub, c, &p, day, breakdown)? {
                reads::TdhOf::Absent => Err(super::validators::no_identity("that principal id")),
                reads::TdhOf::NoDay(d) => Err(no_record(d)),
                reads::TdhOf::NoLists(d) => Err(no_lists(v, d)),
                reads::TdhOf::Found(j) => Ok(data(j)),
            }
        }
        ["identities", p, "keys"] => {
            // Its session keys and their grants (the device list's
            // Auto-approve lines).
            Ok(data(super::keys::keys_of(s, &need_word(p, "a principal id")?, c.at.time_ms)?))
        }
        // Its validators (`validators`): 404 no_identity, never not_found,
        // for no such identity.
        ["identities", p, "validators"] => {
            let p = need_word(p, "a principal id")?;
            Ok(data(super::validators::of(c, &p, validators_at(v, c)?)?))
        }
        // The days each of its validator keys signed and missed, from this
        // node's record of the chain's award marks (`key_days`): 404
        // no_identity for no such identity.
        ["identities", p, "validators", "days"] => {
            let p = need_word(p, "a principal id")?;
            Ok(data(super::key_days::route(hub, c, &p, req.query("from"), req.query("to"))?))
        }
        // The groups it is a member of, a page of groups walked at a time
        // (`waves::identity_groups`); 404 no_identity for no such identity.
        ["identities", p, "groups"] => super::waves::identity_groups(hub, c, req, &need_word(p, "a principal id")?),
        // Its transactions and its wallets', newest first, a page at a time
        // (`txs`): 404 no_identity for no such identity.
        ["identities", p, "txs"] => {
            let p = need_word(p, "a principal id")?;
            let limit = limit_of(req, super::txs::PAGE_DEFAULT)?;
            let (j, next) = super::txs::route_identity(hub, c, &p, after_word(req)?, limit)?;
            Ok(Answer { data: j, next: Some(next) })
        }
        ["identities", p] => {
            let p = need_word(p, "a principal id")?;
            identity_or_404(c, Some(p), "that principal id")
        }
        // Founder-run champions (rule version 17): p's level by the chain's
        // own functions and, for a champion, its freeze, pause and cap;
        // `champion` null for any other principal. 404 for no identity; no
        // guess where this node doesn't hold the read's TDH lists.
        ["level", p] => {
            let p = need_word(p, "a principal id")?;
            match reads::level_of(c, &p)? {
                reads::LevelOf::Absent => Err(ApiError::not_found("no identity has that principal id")),
                reads::LevelOf::NoLists(day) => Err(no_lists(v, day)),
                reads::LevelOf::Found(j) => Ok(data(j)),
            }
        }
        // Founder-run champions (rule version 17): every champion in the
        // order made, paged by its ChampionAt index, or one founder's.
        ["champions"] => {
            let after = match req.query("after").filter(|a| !a.is_empty()) {
                None => None,
                Some(a) => Some(a.parse::<u32>().map_err(|_| ApiError::bad("after is a cursor a page gave"))?),
            };
            let founder =
                req.query("founder").filter(|f| !f.is_empty()).map(|f| need_word(f, "founder")).transpose()?;
            let (rows, next) = reads::champions(c, after, founder.as_ref(), limit_of(req, 100)?)?;
            Ok(list(hub, rows, next))
        }
        // P61's private groups (rule version 18): a private wave's group,
        // by its handle or by its wave's id or number, with what one key
        // change reserves at the head's base fees; `?for={principalId}`
        // adds what that identity may do in it.
        ["private-groups", "by-wave", w] => {
            let id = match w.parse::<u64>() {
                Ok(_) => super::waves::by_number_or_404(s, chain_exec::numbers::kind::WAVE, w, "wave")?,
                Err(_) => need_word(w, "a wave id or number")?,
            };
            let for_p = req.query("for").filter(|f| !f.is_empty()).map(|f| need_word(f, "for")).transpose()?;
            let base_fees = hub.driver().and_then(|d| (d.read)()).map(|r| r.base_fees.clone());
            Ok(data(super::private_groups::group_of_wave(c, &id, base_fees.as_deref(), for_p.as_ref())?))
        }
        // The node's payer index, outside consensus: the groups an
        // identity or a wallet pays for, a page by handle, `after` the
        // last handle a page gave.
        ["private-groups", "by-payer", p] => {
            let by = super::private_groups::PaidBy::Payer(need_word(p, "a payer's principal id")?);
            let (after, limit) = (after_word(req)?, limit_of(req, 100)?);
            let index = hub.payers(s)?;
            let (rows, next) = super::private_groups::paid_by(c, &index, by, after.as_ref(), limit)?;
            Ok(list(hub, rows, next))
        }
        ["private-groups", "by-payer-wallet", a] => {
            let by = super::private_groups::PaidBy::Wallet(need_address(a)?);
            let (after, limit) = (after_word(req)?, limit_of(req, 100)?);
            let index = hub.payers(s)?;
            let (rows, next) = super::private_groups::paid_by(c, &index, by, after.as_ref(), limit)?;
            Ok(list(hub, rows, next))
        }
        ["private-groups", g] => {
            let g = need_word(g, "a group handle")?;
            let for_p = req.query("for").filter(|f| !f.is_empty()).map(|f| need_word(f, "for")).transpose()?;
            let base_fees = hub.driver().and_then(|d| (d.read)()).map(|r| r.base_fees.clone());
            Ok(data(super::private_groups::group_of(c, &g, base_fees.as_deref(), for_p.as_ref())?))
        }
        // Rule version 8's handle limits, with no identity (`null`
        // before them).
        ["handle-rules"] => Ok(data(reads::handle_rules(c))),
        // Rule version 15's paid channels' deposits and lifetimes (`null`
        // before them): with at=head as a CHANNEL_OPEN sent now meets them,
        // by default as they stand after the finalized block.
        ["channel-rules"] => Ok(data(reads::channel_rules(c))),
        ["handles"] => {
            let prefix = req.query("prefix").unwrap_or("").to_ascii_lowercase();
            let after = req.query("after").filter(|a| !a.is_empty()).map(str::to_ascii_lowercase);
            let (rows, next) =
                reads::handles_by_prefix(s, &prefix, after.as_deref(), limit_of(req, 20)?, c.at.time_ms)?;
            Ok(list(hub, rows, next))
        }
        ["handles", handle] => {
            let handle = handle.to_ascii_lowercase();
            let mut j = reads::handle_status(c, &handle)?;
            // `?for=<principalId>`: whether that identity may claim it now.
            if let Some(f) = req.query("for").filter(|f| !f.is_empty()) {
                let p = need_word(f, "for")?;
                let hc = reads::handle_claim_of(c, &p, &handle)?;
                let claimable = j["available"].as_bool() == Some(true) && hc["eligible"].as_bool() == Some(true);
                j["handleClaim"] = hc;
                j["claimable"] = json!(claimable);
            }
            Ok(data(j))
        }
        // ---------------------------------------------------- wallets
        // A 6529 wallet's rules (rule version 9): 404 no_rules without a
        // policy; the bucket read at the read's block time.
        ["wallets", a] => {
            let rules = v
                .schedule
                .rules_at(c.at.slot)
                .ok_or_else(|| ApiError::unavailable("no rule set at the read's slot"))?;
            Ok(data(super::wallets::wallet(s, &need_address(a)?, c.at.time_ms, &rules.currency_asset)?))
        }
        // The session keys and grants of the identity the wallet is in.
        ["wallets", a, "keys"] => {
            let p = super::keys::identity_of_wallet(s, &need_address(a)?)?;
            Ok(data(super::keys::keys_of(s, &p, c.at.time_ms)?))
        }
        // The validators of the identity the wallet is in.
        ["wallets", a, "validators"] => {
            let p = super::keys::identity_of_wallet(s, &need_address(a)?)?;
            Ok(data(super::validators::of(c, &p, validators_at(v, c)?)?))
        }
        // Contract wallets' approvals read from Ethereum (rule version 18,
        // proposed): a wallet's on record, all or one by its changeId, at
        // the read's block time, `counts` under the next slot's rule set.
        ["wallets", a, "approvals"] => {
            let frozen = next_rules(c)?.eth_input_frozen;
            Ok(data(super::approvals::approvals_of(s, &need_address(a)?, frozen, c.at.time_ms)?))
        }
        ["wallets", a, "approvals", change] => {
            let (w, change) = (need_address(a)?, need_word(change, "a changeId")?);
            let frozen = next_rules(c)?.eth_input_frozen;
            Ok(data(super::approvals::approval(s, &w, &change, frozen, c.at.time_ms)?))
        }
        // The gate, the bound and the lifetime under the next slot's rule
        // set.
        ["approvals"] => Ok(data(super::approvals::gate(next_rules(c)?))),
        // The days the validator keys of the identity the wallet is in
        // signed and missed.
        ["wallets", a, "validators", "days"] => {
            let p = super::keys::identity_of_wallet(s, &need_address(a)?)?;
            Ok(data(super::key_days::route(hub, c, &p, req.query("from"), req.query("to"))?))
        }
        // The chain's list of validators for a UTC day, paged by keyId
        // (`validator_days`): 404 no_day, never not_found, for a day the
        // read's state holds no list of.
        ["validators", "days", day] => {
            let day = day_of(day)?;
            let after = after_word(req)?;
            let limit = limit_of(req, super::validator_days::MAX_KEYS)?;
            let (mut head, rows, next) = super::validator_days::day(hub, s, day, after.as_ref(), limit)?;
            let mut a = list(hub, rows, next);
            head["rows"] = a.data;
            a.data = head;
            Ok(a)
        }
        // ---------------------------------------------------- membership
        ["membership"] => {
            let import: chain_exec::typed::IdentityImport =
                chain_exec::typed::get(s, &chain_state::keys::identity_import())?;
            Ok(data(json!({
                "log": reads::membership_log(s)?,
                "import": {
                    "fileHash": h32(&import.file_hash),
                    "count": import.count,
                    "next": import.next,
                    "startMs": import.start_ms,
                    "doneHeight": import.done_height,
                    "startHeight": hub.feed.import_start(),
                    "completed": import.count > 0 && import.next == import.count,
                },
                "daysSaved": hub.feed.days(),
            })))
        }
        ["membership", "wallets"] => {
            let (rows, next) = reads::members(s, after_address(req)?.as_ref(), limit_of(req, 1_000)?)?;
            Ok(list(hub, rows, next))
        }
        ["membership", "wallets", a] => Ok(data(reads::wallet_membership(s, &need_address(a)?)?)),
        ["membership", "wallets", a, "history"] => {
            // Each binding change the feed holds: who the wallet is bound
            // to from each height (I6). Exact within the feed's ranges.
            let a = need_address(a)?;
            let changes: Vec<J> = hub
                .feed
                .wallet_history(&a)
                .iter()
                .map(|(height, p)| json!({ "height": height, "principalId": p.map(|p| h32(&p)) }))
                .collect();
            Ok(data(json!({ "wallet": h(&a), "changes": changes, "ranges": hub.feed.ranges() })))
        }
        ["membership", "days", day] => {
            let day = day_of(day)?;
            let rec = reads::membership_day(s, day)?;
            let saved = hub.feed.day(day);
            if rec.is_none() && saved.is_none() {
                return Err(ApiError::not_found(format!("no MembershipDay record of day {day} here")));
            }
            Ok(data(json!({
                "record": rec.as_ref().map(|r| reads::membership_day_json(day, r)),
                "saved": saved.as_ref().map(|d| json!({
                    "record": reads::membership_day_json(day, &d.record),
                    "members": d.members.len(),
                    "matchesState": rec.as_ref().map(|r| *r == d.record),
                    "countMatches": d.members.len() == d.record.wallets as usize,
                })),
            })))
        }
        ["membership", "days", day, "wallets"] => {
            let day = day_of(day)?;
            let d = hub.feed.day(day).ok_or_else(|| {
                ApiError::not_found(format!(
                    "this node didn't save day {day}'s membership (it started after that day's height, or the day is \
                     older than the days it keeps)"
                ))
            })?;
            let limit = limit_of(req, 1_000)?.clamp(1, reads::MAX_MEMBERS);
            let after = after_address(req)?;
            let start = after.map_or(0, |a| d.members.partition_point(|(w, _)| *w <= a));
            let page = &d.members[start..d.members.len().min(start + limit)];
            let next = if start + page.len() < d.members.len() { page.last().map(|(w, _)| h(w)) } else { None };
            let rows = page.iter().map(|(w, p)| (json!({ "wallet": h(w), "principalId": h32(p) }), h(w))).collect();
            let mut a = list(hub, rows, next);
            a.data = json!({ "record": reads::membership_day_json(day, &d.record), "wallets": a.data });
            Ok(a)
        }
        // ---------------------------------------------------- delegations
        // These lists (by-holder, by-delegate, by-collection, by-use-case,
        // of-wallet) are records, not answers. Any answer of use case 1, 2
        // or 3 for an identity with an AccountPolicy reads its IDENTITY
        // records alone (`reads::identity_answer_holders`, the safety
        // audit's E29); the feed carries AccountPolicy (family 0x0109) for a
        // mirror to apply the same rule.
        ["delegations", "by-holder", who] => {
            let holder = if who.len() == 42 {
                Holder::Wallet(need_address(who)?)
            } else {
                Holder::Identity(need_word(who, "a holder")?)
            };
            delegs(hub, c, req, DelegList::Holder(holder))
        }
        ["delegations", "by-delegate", a] => delegs(hub, c, req, DelegList::Delegate(need_address(a)?)),
        ["delegations", "by-collection", a] => delegs(hub, c, req, DelegList::Collection(need_address(a)?)),
        ["delegations", "by-use-case", u] => {
            let u = u.parse::<u16>().map_err(|_| ApiError::bad(format!("{u}: a use case is a number")))?;
            delegs(hub, c, req, DelegList::UseCase(u))
        }
        ["delegations", "airdrop", who] => {
            // P61 1.14's one delegate, as 6529.io keeps an airdrop address:
            // a wallet bound to an identity, and the identity itself, answer
            // over the identity's records (every bound wallet's and its own;
            // its own alone while it has a policy,
            // `reads::identity_answer_holders`).
            let collection = req
                .query("collection")
                .filter(|x| !x.is_empty())
                .map(need_address)
                .transpose()?
                .unwrap_or(chain_exec::delegations::ALL_COLLECTIONS);
            let (wallet, principal) = if who.len() == 42 {
                let a = need_address(who)?;
                (Some(a), reads::principal_of_wallet(s, &a)?)
            } else {
                let p = need_word(who, "a wallet or a principal id")?;
                if !chain_state::records::exists(s, &chain_state::keys::principal(&p))? {
                    return Err(ApiError::not_found("no identity has that principal id"));
                }
                (None, Some(p))
            };
            let (holders, identity_records_only) = match (wallet, principal) {
                (_, Some(p)) => reads::identity_answer_holders(s, &p)?,
                (Some(a), None) => (vec![Holder::Wallet(a)], false),
                (None, None) => (Vec::new(), false),
            };
            let found = chain_exec::delegations::query::one_delegate(s, &holders, &collection, c.at.time_ms)?;
            Ok(data(json!({
                "wallet": wallet.map(|a| h(&a)),
                "principalId": principal.map(|p| h32(&p)),
                "collection": h(&collection),
                "identityRecordsOnly": identity_records_only,
                "delegate": found.as_ref().map(|(k, _)| h(&k.delegate)),
                "record": found.as_ref().map(|(k, d)| reads::delegation_json(k, d, c.at.time_ms)),
            })))
        }
        ["delegations", "of-wallet", a] => {
            // Records, not an answer (above). Each record's `counted` is
            // false where E29's reader rule leaves it out (a bound wallet's
            // own record of use case 1, 2 or 3 while its identity has a
            // policy) and true otherwise. Other reader rules stand as
            // written: a wallet's own 997 record never sets the primary
            // address, which reads the identity's 997 records alone
            // (`query::primary_address`). The identity's entry says whether
            // it has a policy (`hasPolicy`).
            let a = need_address(a)?;
            let filter = filter_of(req, c)?;
            let governed = match reads::principal_of_wallet(s, &a)? {
                Some(p) => reads::has_policy(s, &p)?,
                None => false,
            };
            let mut out = Vec::new();
            for holder in reads::holders(s, &a)? {
                // Two holders of at most 1,000 records of a fixed size (each
                // under 1 KiB): no byte cut needed.
                let (rows, next) = reads::delegations(c, DelegList::Holder(holder), &filter, None, 1_000)?;
                let (scope, word) = holder.scope_and_holder();
                let records: Vec<J> = rows
                    .into_iter()
                    .map(|(mut r, _)| {
                        let money = r["useCase"].as_u64().is_some_and(|u| reads::IDENTITY_ONLY_USE_CASES.contains(&u));
                        r["counted"] = json!(!(scope == 2 && governed && money));
                        r
                    })
                    .collect();
                let mut entry = json!({
                    "scope": if scope == 1 { "identity" } else { "wallet" },
                    "holder": if scope == 1 { h32(&word) } else { h(&a) },
                    "records": records,
                    "more": next.is_some(),
                });
                if scope == 1 {
                    entry["hasPolicy"] = json!(governed);
                }
                out.push(entry);
            }
            Ok(data(json!(out)))
        }
        // ---------------------------------------------------- ratings
        ["ratings", "by-target", p] => {
            let p = need_word(p, "a principal id")?;
            let m = reads::matter_of(req.query("matter"))?;
            let (rows, next) = reads::ratings_by_target(s, &p, m, after_bytes(req)?.as_deref(), limit_of(req, 500)?)?;
            Ok(list(hub, rows, next))
        }
        ["ratings", "by-rater", p] => {
            let p = need_word(p, "a principal id")?;
            let m = reads::matter_of(req.query("matter"))?;
            let (rows, next) = reads::ratings_by_rater(s, &p, m, after_bytes(req)?.as_deref(), limit_of(req, 500)?)?;
            Ok(list(hub, rows, next))
        }
        ["ratings", "totals", p] => {
            let p = need_word(p, "a principal id")?;
            let m = reads::matter_of(req.query("matter"))?;
            Ok(data(json!(reads::rating_totals(s, &p, m)?)))
        }
        // ---------------------------------------------------- the 6529 NFT
        // Rule version 12: a work with its splits and classes, what a wallet
        // holds a page at a time, a wallet's numbered units of one class,
        // and one numbered unit by its work, class and serial.
        ["works", w] => {
            let cur = v
                .schedule
                .rules_at(c.at.slot)
                .map(|r| r.currency_asset)
                .ok_or_else(|| ApiError::unavailable("no rule set at the read's slot"))?;
            reads::work(c, &cur, &need_word(w, "a work ID")?)?
                .map(data)
                .ok_or_else(|| ApiError::not_found("no work has that ID"))
        }
        // The works an identity made, controls or is a creator of (a draft
        // it may accept among them), and the collections it controls or
        // made, a page at a time.
        ["works", "by-identity", p] => {
            let p = need_word(p, "an identity ID")?;
            let limit = limit_of(req, reads::MAX_HOLDINGS)?.min(reads::MAX_HOLDINGS);
            Ok(data(reads::works_of(c, &p, after_bytes(req)?.as_deref(), limit)?))
        }
        ["collections", "by-identity", p] => {
            let p = need_word(p, "an identity ID")?;
            let limit = limit_of(req, reads::MAX_HOLDINGS)?.min(reads::MAX_HOLDINGS);
            Ok(data(reads::collections_of(c, &p, after_bytes(req)?.as_deref(), limit)?))
        }
        ["collections", id] => {
            let cur = v
                .schedule
                .rules_at(c.at.slot)
                .map(|r| r.currency_asset)
                .ok_or_else(|| ApiError::unavailable("no rule set at the read's slot"))?;
            reads::collection(c, &cur, &need_word(id, "a collection ID")?)?
                .map(data)
                .ok_or_else(|| ApiError::not_found("no collection has that ID"))
        }
        // Units held for a wallet that had never signed: what waits for a
        // wallet to take, what a wallet sent that waits, and one receipt.
        ["receipts", "by-recipient", a] | ["receipts", "by-sender", a] => {
            let side =
                if parts[1] == "by-recipient" { reads::ReceiptSide::Recipient } else { reads::ReceiptSide::Sender };
            let w = reads::wallet_holder(&need_address(a)?);
            let limit = limit_of(req, reads::MAX_HOLDINGS)?.min(reads::MAX_HOLDINGS);
            Ok(data(reads::receipts_of(c, &w, side, after_bytes(req)?.as_deref(), limit)?))
        }
        ["receipts", id] => reads::receipt(c, &need_word(id, "a receipt ID")?)?
            .map(data)
            .ok_or_else(|| ApiError::not_found("no receipt has that ID: it was taken, went back, or never was")),
        ["holdings", "by-wallet", a] => {
            let holder = reads::wallet_holder(&need_address(a)?);
            let limit = limit_of(req, reads::MAX_HOLDINGS)?.min(reads::MAX_HOLDINGS);
            Ok(data(reads::holdings(c, &holder, after_bytes(req)?.as_deref(), limit)?))
        }
        ["units", "by-wallet", a, w, class_index] => {
            let holder = reads::wallet_holder(&need_address(a)?);
            let w = need_word(w, "a work ID")?;
            let class_index = class_index.parse::<u8>().map_err(|_| ApiError::bad("a class index: 1 to 255"))?;
            let after = req
                .query("after")
                .filter(|s| !s.is_empty())
                .map(|s| s.parse::<u64>().map_err(|_| ApiError::bad("after: a serial a page gave")))
                .transpose()?;
            let limit = limit_of(req, reads::MAX_HOLDINGS)?.min(reads::MAX_HOLDINGS);
            Ok(data(reads::units_held(c, &holder, &w, class_index, after, limit)?))
        }
        ["units", w, class_index, serial] => {
            let w = need_word(w, "a work ID")?;
            let class_index = class_index.parse::<u8>().map_err(|_| ApiError::bad("a class index: 1 to 255"))?;
            let serial = serial.parse::<u64>().map_err(|_| ApiError::bad("a serial: a whole number"))?;
            reads::unit(c, &w, class_index, serial)?
                .map(data)
                .ok_or_else(|| ApiError::not_found("no unit has that serial"))
        }
        // Rule version 14: the 6529 NFT market's stored orders. A wallet's
        // own, with Cancel beside each on its page; a work's, to buy from.
        ["orders", "by-maker", a] => {
            let f = reads::OrderFilter::Maker(reads::wallet_holder(&need_address(a)?));
            let limit = limit_of(req, reads::MAX_ORDERS)?.min(reads::MAX_ORDERS);
            Ok(data(reads::orders(c, f, after_word(req)?.as_ref(), limit)?))
        }
        ["orders", "by-work", w] => {
            let f = reads::OrderFilter::Work(need_word(w, "a work ID")?);
            let limit = limit_of(req, reads::MAX_ORDERS)?.min(reads::MAX_ORDERS);
            Ok(data(reads::orders(c, f, after_word(req)?.as_ref(), limit)?))
        }
        ["orders", o] => reads::order(c, &need_word(o, "an order ID")?)?
            .map(data)
            .ok_or_else(|| ApiError::not_found("no open order has that ID")),
        // A held fill's outcome at its block's clearing step, which no
        // record keeps: as this node computed it when it executed the
        // block (P61, "6529 NFT market: rule version 14").
        ["fills", t] => Ok(data(reads::fill(hub, &need_word(t, "a txId")?)?)),
        // ---------------------------------------------------- TDH
        ["tdh"] => reads::tdh_latest(c)?.map(data).ok_or_else(|| ApiError::not_found("no TDH day applied yet")),
        ["tdh", "days", day] => {
            let day = day_of(day)?;
            if !chain_state::records::exists(s, &chain_state::keys::tdh_day(day))? {
                return Err(no_record(day));
            }
            let held = read_lists(hub, v, s, day).ok();
            Ok(data(reads::tdh_day_json(s, day, held.as_deref())?))
        }
        ["tdh", "days", day, which @ ("wallets" | "identities")] => {
            let day = day_of(day)?;
            let t = read_lists(hub, v, s, day)?;
            let limit = limit_of(req, 1_000)?;
            let (rows, next) = if *which == "wallets" {
                reads::tdh_wallets(&t, after_address(req)?.as_ref(), limit)
            } else {
                reads::tdh_identities(&t, after_word(req)?.as_ref(), limit)
            };
            let mut a = list(hub, rows, next);
            a.data = json!({
                "day": day,
                "walletRoot": h32(&t.roots.wallet_root),
                "walletCount": t.roots.wallet_count,
                "identityCount": t.identities().len(),
                "rows": a.data,
            });
            Ok(a)
        }
        ["tdh", "days", day, "details", wallet] => {
            let day = day_of(day)?;
            let a = need_address(wallet)?;
            let scope = match req.query("scope") {
                Some(scope @ ("wallet" | "cluster")) => scope,
                _ => return Err(ApiError::bad("scope must be wallet or cluster")),
            };
            let start = match req.query("after") {
                None => 0,
                Some(s) => s.parse::<usize>().map_err(|_| ApiError::bad("after must be a token offset"))?,
            };
            let limit = limit_of(req, 100)?.clamp(1, 100);
            let t = read_lists(hub, v, s, day)?;
            let leaves = t.leaves();
            let i = leaves
                .binary_search_by_key(&a, |l| l.wallet)
                .map_err(|_| ApiError::not_found("no wallet leaf for this day"))?;
            let leaf = &leaves[i];
            let applied: chain_exec::typed::TdhDay = chain_exec::typed::get(s, &chain_state::keys::tdh_day(day))?;
            let missing = || ApiError::not_found("this node does not hold matching local TDH details for this day");
            let details = hub.details(day, &t.roots.wallet_root, &applied.token_root).ok_or_else(missing)?;
            let f =
                if scope == "cluster" { details.cluster(&leaf.cid) } else { details.wallet(&a) }.ok_or_else(missing)?;
            let expected = if scope == "cluster" { leaf.identity_tdh } else { leaf.wallet_tdh };
            if f.final_tdh != u128::from(expected) {
                return Err(missing());
            }
            let (rows, next) = reads::detail_rows(f, start, limit)?;
            let mut answer = list(hub, rows, next);
            let figures = reads::detail_json(f);
            answer.data = json!({
                "day": day, "scope": scope, "wallet": h(&a), "cid": h32(&leaf.cid),
                "walletRoot": h32(&t.roots.wallet_root), "tokenRoot": h32(&applied.token_root),
                "figures": figures, "rows": answer.data,
            });
            Ok(answer)
        }
        ["tdh", "days", day, "tokens"] => {
            // The token list, in tokenRoot's order, for the days whose
            // wallet lists this read gives: days its state reads, so their
            // TdhDay records are there.
            let day = day_of(day)?;
            read_lists(hub, v, s, day)?;
            let t: chain_exec::typed::TdhDay = chain_exec::typed::get(s, &chain_state::keys::tdh_day(day))?;
            let rows = hub.tokens(day, &t.token_root, t.token_count).ok_or_else(|| {
                ApiError::not_found(format!(
                    "this node has no token rows of TDH day {day}: only a node in API mode keeps them, for days it \
                     computed itself; a day the chain handed it (fetched from peers) has none"
                ))
            })?;
            let after = after_bytes(req)?;
            let (page, next) = reads::tdh_tokens(&rows, after.as_deref(), limit_of(req, 1_000)?);
            let mut a = list(hub, page, next);
            a.data = json!({
                "day": day,
                "tokenRoot": h32(&t.token_root),
                "tokenCount": t.token_count,
                "rows": a.data,
            });
            Ok(a)
        }
        ["tdh", "wallets", a] => {
            let a = need_address(a)?;
            let t = match (c.tdh.clone(), chain_exec::tdh::current_day(s)?) {
                (Some(t), _) => t,
                // The read's day, its lists not copied off the engine yet.
                (None, Some(_)) => {
                    return Err(ApiError::unavailable("this node hasn't copied the read's TDH day yet; try again"))
                }
                (None, None) => return Err(ApiError::not_found("no TDH day applied yet")),
            };
            Ok(data(reads::tdh_wallet(c, &t, &a)?))
        }
        // ---------------------------------------------------- the AI row (P61 1.17)
        ["anchor", rest @ ..] if rest.len() <= 1 => {
            // The read's slot: the mix's life is randaoKeepMs from there on.
            let read_slot = side(v, at).at.slot;
            let e = match rest {
                [e] => Some(e.parse::<u64>().map_err(|_| ApiError::bad(format!("{e}: an epoch")))?),
                _ => None,
            };
            let a = super::providers::anchor(s, &v.schedule, read_slot, e)?;
            a.map(data).ok_or_else(|| match e {
                Some(e) => ApiError::not_found(format!("epoch {e} hasn't ended, or its mix isn't held")),
                None => ApiError::not_found("no ended epoch whose RANDAO mix this state holds"),
            })
        }
        ["providers", "keys", k] => {
            let k = need_word(k, "a serving key")?;
            let owner = super::providers::key_owner(s, &k)?;
            owner.map(data).ok_or_else(|| ApiError::not_found(format!("no provider has listed the key {}", h32(&k))))
        }
        ["providers", a] => {
            let a = need_address(a)?;
            let p = super::providers::provider(s, &a)?;
            p.map(data).ok_or_else(|| ApiError::not_found(format!("the wallet {} isn't a provider", h(&a))))
        }
        // ----------------------------------- the model list (6529 AI's part A)
        ["models", id] => {
            let id = need_word(id, "a model ID")?;
            let e = super::models::entry(s, &id)?;
            e.map(data).ok_or_else(|| ApiError::not_found(format!("no model list entry has the ID {}", h32(&id))))
        }
        // ---------------------------------------------------- records
        ["state", key] => Ok(data(reads::state_record(s, &key_of(key)?)?)),
        ["curations", q, "items"] => super::waves::mixed::page(hub, c, req, q, v, at == At::Finalized),
        ["proof", key] => Ok(data(reads::proof(side(v, at), &key_of(key)?)?)),
        ["feed"] => feed(hub, req, v),
        ["ops"] => Ok(data(super::draft::ops_json(v)?)),
        // An escrow's terms and state (P61 "Escrow: rule version 11"), its
        // prize's result read at the next slot's prices.
        ["escrows", id] => {
            let id = need_word(id, "an escrow id")?;
            let rules = v
                .schedule
                .rules_at(v.head.at.slot.saturating_add(1))
                .ok_or_else(|| ApiError::unavailable("no rule set at the next slot"))?;
            Ok(data(super::escrows::escrow_json(s, &id, rules.prices())?))
        }
        ["tx", id] => Ok(data(super::draft::tx_status(hub, &need_word(id, "a txId")?)?)),
        // One account's transactions (`txs`): a wallet's, by its address,
        // or an identity's or a shared account's own, by its ID.
        ["accounts", a, "txs"] => {
            let account = match (address(&a.to_ascii_lowercase()), word(a)) {
                (Some(w), _) => chain_tx::hash::address_word(&w),
                (None, Some(id)) => id,
                _ => return Err(ApiError::bad(format!("{a}: an account is an address or an identity's ID"))),
            };
            let limit = limit_of(req, super::txs::PAGE_DEFAULT)?;
            let (j, next) = super::txs::route_account(hub, c, &account, after_word(req)?, limit)?;
            Ok(Answer { data: j, next: Some(next) })
        }
        // P61 "Fee sponsors": a sponsor's allowances, and one allowance.
        ["sponsors", "by-sponsor", a] => {
            let limit = limit_of(req, super::sponsors::PAGE_MOST)?;
            let (j, next) = super::sponsors::route_by_sponsor(hub, v, c, &need_address(a)?, req.query("after"), limit)?;
            Ok(Answer { data: j, next: Some(next) })
        }
        // The allowances that pay for a wallet or its identity.
        ["sponsors", "for", a] => {
            let limit = limit_of(req, super::sponsors::PAGE_MOST)?;
            let (j, next) = super::sponsors::route_for(hub, v, c, &need_address(a)?, req.query("after"), limit)?;
            Ok(Answer { data: j, next: Some(next) })
        }
        ["sponsors", id] => Ok(data(super::sponsors::route_one(c, &need_word(id, "an allowanceId")?)?)),
        // P61 "Escrow": the escrows a wallet or its identity is party to.
        ["escrows", "for", a] => {
            let limit = limit_of(req, super::escrows::PAGE_MOST)?;
            let (j, next) = super::escrows::route_for(hub, v, c, &need_address(a)?, req.query("after"), limit)?;
            Ok(Answer { data: j, next: Some(next) })
        }
        // P61 "Held transfers from addresses": an address's held credits.
        ["held", a] => Ok(data(super::held::route(hub, v, c, &need_address(a)?)?)),
        // ---------------------------------------------------- signing rules (rule version 9)
        ["policy", "by-member", a] => Ok(data(super::policy::by_member(s, &need_address(a)?, rules_now(v, at, c))?)),
        ["policy", "wallet", a] => Ok(data(super::policy::wallet_facts(s, &need_address(a)?)?)),
        ["policy", p] => {
            Ok(data(super::policy::account_rules(s, &need_word(p, "an account id")?, rules_now(v, at, c))?))
        }
        // ---------------------------------------------------- proposals (rule version 10)
        ["proposal", id] => {
            let rules = v
                .schedule
                .rules_at(c.at.slot.saturating_add(1))
                .ok_or_else(|| ApiError::unavailable("no rule set at the next slot"))?;
            let id = need_word(id, "a proposal id")?;
            Ok(data(super::proposals::proposal(s, rules, &v.network_id, &id, rules_now(v, at, c))?))
        }
        ["shared", p, "proposals"] => {
            let rules = v
                .schedule
                .rules_at(c.at.slot.saturating_add(1))
                .ok_or_else(|| ApiError::unavailable("no rule set at the next slot"))?;
            let p = need_word(p, "a shared account's id")?;
            Ok(data(super::proposals::of_account(s, rules, &p, rules_now(v, at, c))?))
        }
        ["shared", p] => {
            let cur = v
                .schedule
                .rules_at(c.at.slot.saturating_add(1))
                .map(|r| r.currency_asset)
                .ok_or_else(|| ApiError::unavailable("no rule set at the next slot"))?;
            Ok(data(super::policy::shared_account(
                s,
                &need_word(p, "a shared account's id")?,
                rules_now(v, at, c),
                &cur,
            )?))
        }
        ["blocks", n] => {
            // A finalized block's place and root: the heights this node saw
            // finalize since it started.
            let n = n.parse::<u64>().map_err(|_| ApiError::bad(format!("{n}: a block height")))?;
            let (slot, root) = hub.block_at(n).filter(|_| n <= v.finalized.at.height).ok_or_else(|| {
                ApiError::not_found(format!("this node holds no finalized block at height {n} (it keeps those it saw finalize since it started)"))
            })?;
            let time = v.schedule.slot_start_ms(slot).ok_or_else(|| ApiError::not_found("no slot time"))?;
            Ok(data(super::waves::block_json(n, slot, time, &root)))
        }
        // The pTDH row's reads (P65 14, 16): grants, holders, credit.
        ["ptdh", ..] => super::ptdh::route(hub, c, req, parts),
        // ---------------------------------------------------- assets
        // Rule version 12's created assets, the currency and pool shares:
        // a wallet's balances of each, and one asset's record.
        ["assets", "by-wallet", a] => {
            let a = need_address(a)?;
            let (rows, next) = reads::wallet_assets(s, &a, after_word(req)?.as_ref(), limit_of(req, 100)?)?;
            Ok(list(hub, rows, next))
        }
        ["assets", id] => {
            let id = need_word(id, "an asset id")?;
            reads::asset(s, &id)?.map(data).ok_or_else(|| ApiError::not_found("no asset has that id"))
        }
        // Rule version 7's routes: waves, groups, decisions, entries,
        // votes, polls, legacy ids.
        _ => super::waves::route(hub, c, req, parts),
    }
}

pub(super) fn day_of(s: &str) -> Result<u32, ApiError> {
    s.parse::<u32>().map_err(|_| ApiError::bad(format!("{s}: a day is a UTC day number")))
}

fn key_of(s: &str) -> Result<Vec<u8>, ApiError> {
    s.starts_with("0x")
        .then(|| chain_tx::hash::unhex(s))
        .flatten()
        .ok_or_else(|| ApiError::bad(format!("{s}: a state key is 0x hex")))
}

fn filter_of(req: &Request, c: &Ctx<'_>) -> Result<Filter, ApiError> {
    let use_case = req
        .query("useCase")
        .filter(|s| !s.is_empty())
        .map(|u| u.parse::<u16>().map_err(|_| ApiError::bad(format!("{u}: useCase is a number"))))
        .transpose()?;
    let collection = req.query("collection").filter(|s| !s.is_empty()).map(need_address).transpose()?;
    let delegate = req.query("delegate").filter(|s| !s.is_empty()).map(need_address).transpose()?;
    let live = matches!(req.query("live"), Some("1" | "true"));
    Ok(Filter { use_case, collection, delegate, live_at_ms: live.then_some(c.at.time_ms) })
}

fn delegs(hub: &Hub, c: &Ctx<'_>, req: &Request, which: DelegList) -> Result<Answer, ApiError> {
    let filter = filter_of(req, c)?;
    let (rows, next) = reads::delegations(c, which, &filter, after_bytes(req)?.as_deref(), limit_of(req, 500)?)?;
    Ok(list(hub, rows, next))
}

/// `from`: a height, or `height:index` from a page that ended inside a
/// block (the block's write list from that index).
fn feed_from(req: &Request) -> Result<(u64, usize), ApiError> {
    let f = req.query("from").ok_or_else(|| ApiError::bad("from: the first finalized height to read"))?;
    let bad = || ApiError::bad("from is a height, or height:index as a page's next gave it");
    match f.split_once(':') {
        None => Ok((f.parse::<u64>().map_err(|_| bad())?, 0)),
        Some((h, i)) => Ok((h.parse::<u64>().map_err(|_| bad())?, i.parse::<usize>().map_err(|_| bad())?)),
    }
}

/// One block of a feed page: its JSON with `extra`'s fields and without
/// its records, the records from `first` on (of `families` only, when
/// given) that fit in `budget` bytes with `used` taken already, the bytes
/// they take with the block's own, and the record it stopped before when
/// one didn't fit. `any`: the page gives a block already; a page always
/// gives at least one record, so it moves on.
fn page_block(
    b: &super::feed::FeedBlock,
    first: usize,
    families: Option<&[u16]>,
    (budget, used, any): (usize, usize, bool),
    extra: &[(&str, J)],
) -> (J, Vec<J>, usize, Option<usize>) {
    let import = super::feed::import_of(b).map(|i| {
        json!({
            "next": i.next,
            "count": i.count,
            "doneHeight": i.done_height,
            "completedHere": i.done_height == b.height,
        })
    });
    let mut block = json!({
        "height": b.height,
        "slot": b.slot,
        "root": h32(&b.root),
        "time": b.time_ms,
        "import": import,
        "recordsFrom": first,
        "complete": true,
    });
    for (k, val) in extra {
        block[*k] = val.clone();
    }
    let mut size = json_len(&block) + 16;
    let by_import = super::feed::import_writes(b);
    let mut records = Vec::new();
    for (i, ((k, val), mine)) in b.entries.iter().zip(by_import).enumerate().skip(first) {
        if families.is_some_and(|fs| chain_state::keys::family_of(k).is_none_or(|f| !fs.contains(&f))) {
            continue;
        }
        let mut r = super::json::record_json(k, val.as_deref());
        r["byImport"] = mine.map_or(J::Null, J::Bool);
        r["writer"] = writer_json(b, k, mine);
        let n = json_len(&r) + 1;
        if used + size + n > budget && (any || !records.is_empty()) {
            return (block, records, size, Some(i));
        }
        size += n;
        records.push(r);
    }
    (block, records, size, None)
}

/// `/v1/feed`: the finalized blocks from `from`, each with its records in
/// the feed's families; with `at=head` asked, then the blocks above the
/// finalized one on the head's branch ([`Views::above`]). Only that
/// query asks for them: a read pinned to a head's height (`?height=N`,
/// which reads at the head) without it is the finalized feed, as before;
/// with it, the feed of the views that hold N, their branch above.
///
/// `families` naming a family the feed took on later
/// ([`super::feed::LATER_FAMILIES`]) from below the height its log carries
/// it from ([`super::feed::Feed::families_from`]) is 410 `gone`, as a
/// height the feed doesn't hold is. An unfiltered read from below it is
/// answered as before, without that family's records there; every answer's
/// `data.familiesFrom` gives each such family's first height, as
/// `/v1/status` does.
///
/// With `at=head`, a finalized block says `final: true`; a block above
/// finalized says `final: false` and `parentRoot`, every one listed, one
/// with no record of the asked families too; `data.finalized` is the
/// split, `{height, root}`. `data.head`, the head's `{height, root}`, is
/// there only when the answer gives the whole branch, every block from
/// finalized + 1 to the head: not when `limit` or the page's bytes cut it,
/// nor when the branch is longer than [`super::HEAD_BLOCKS`] (finality
/// stalled), nor when `from` is above finalized + 1, nor when the feed's
/// log hasn't reached the finalized height. Once the page has given every
/// finalized height it asked, `next` is finalized + 1, never a height
/// above it, so no cursor points inside a block a reorg can replace.
///
/// A reader that follows the head: it takes each `final: true` block in
/// order, from any answer (a finalized block never changes); it replaces
/// its blocks above finalized only from an answer with `data.head`,
/// dropping any whose root isn't among its `final: false` blocks (it
/// left the chain); an answer without `data.head` changes nothing above
/// finalized; but on any answer, it drops each block it holds as not final
/// at or below the lower of `data.through` and `data.finalized.height`:
/// that height is final, and the answer has given its finalized blocks; it
/// follows `next`. During a stall longer than
/// `HEAD_BLOCKS`, or while the blocks above finalized don't fit a page,
/// no answer has `data.head`, and the reader keeps the last whole branch
/// it had.
fn feed(hub: &Hub, req: &Request, v: &Views) -> Result<Answer, ApiError> {
    let (from, skip) = feed_from(req)?;
    let limit = limit_of(req, 100)?.clamp(1, 1_000);
    let families: Option<Vec<u16>> = req
        .query("families")
        .filter(|s| !s.is_empty())
        .map(|s| {
            let mut out = Vec::new();
            for f in s.split(',').map(str::trim) {
                match family_group(f) {
                    Some(g) => out.extend_from_slice(g),
                    None => out.push(
                        u16::from_str_radix(f.trim_start_matches("0x"), 16)
                            .map_err(|_| ApiError::bad(format!("{f}: a family is a hex id or a group's name")))?,
                    ),
                }
            }
            Ok::<_, ApiError>(out)
        })
        .transpose()?;
    // A family the feed took on later has no record in the log below the
    // height it carries it from: a read of it from there would miss its
    // changes, so it is 410 as a height the feed doesn't hold.
    if let Some(asked) = families.as_deref() {
        let carried = hub.feed.families_from();
        let short = asked.iter().filter_map(|f| carried.get(f).map(|h| (*f, *h))).filter(|&(_, h)| from < h);
        if let Some((f, h)) = short.max_by_key(|&(_, h)| h) {
            return Err(ApiError::new(
                410,
                "gone",
                format!(
                    "this node's feed carries family 0x{f:04x} from height {h}, not from {from}. Read its records whole through /v1/state, then follow the feed from height {h}"
                ),
            ));
        }
    }
    let page = hub.feed.read(from, limit).map_err(|e| match e {
        super::feed::FeedError::Gone(ranges) => ApiError::new(
            410,
            "gone",
            format!(
                "this node's feed doesn't hold height {from}; it holds {}. Read the lists whole, then follow the feed from a height it holds",
                ranges.iter().map(|(a, b)| format!("{a}-{b}")).collect::<Vec<_>>().join(", ")
            ),
        ),
        super::feed::FeedError::Io(e) => ApiError::new(500, "feed", e),
    })?;
    // Never past the finalized height the read is stamped with; never more
    // than the hub's page bytes of blocks, so a page can end before a block
    // or inside one (`cut`: where the next page starts).
    let head = req.query("at") == Some("head");
    let fin = v.finalized.at.height;
    let budget = hub.page_bytes();
    let mut used = 0usize;
    let mut blocks: Vec<J> = Vec::new();
    let mut cut: Option<(u64, usize)> = None;
    // At the head, a finalized block says so (`final`); old callers' blocks
    // are as before.
    let fin_extra: Vec<(&str, J)> = if head { vec![("final", json!(true))] } else { Vec::new() };
    for b in page.blocks.iter().filter(|b| b.height <= fin) {
        let first = if b.height == from { skip.min(b.entries.len()) } else { 0 };
        let (mut block, records, size, stop) =
            page_block(b, first, families.as_deref(), (budget, used, !blocks.is_empty()), &fin_extra);
        match stop {
            // Nothing of this block fits: the next page starts at it.
            Some(_) if records.is_empty() => {
                cut = Some((b.height, first));
                break;
            }
            Some(i) => {
                block["complete"] = json!(false);
                block["records"] = J::Array(records);
                blocks.push(block);
                cut = Some((b.height, i));
                break;
            }
            None => {
                // A reader of some families alone gets the blocks with a
                // record of theirs; `through` still covers every height.
                if families.is_some() && records.is_empty() {
                    continue;
                }
                used += size;
                block["records"] = J::Array(records);
                blocks.push(block);
            }
        }
    }
    // At the head, once the page has given every finalized height it
    // asked: the blocks above the finalized one on the head's branch, with
    // `final: false` and the parent's root. Each is listed, one with no
    // record of the asked families too, so a reader holds the whole branch
    // from the finalized block to the head and can drop a block of its own
    // whose root isn't on it any more.
    let mut head_through = None;
    let above_part = head && cut.is_none() && (from > fin || page.through >= fin);
    if above_part {
        for hb in v.above.iter().filter(|x| x.block.height >= from.max(fin + 1)) {
            let b = &hb.block;
            if blocks.len() >= limit {
                cut = Some((b.height, 0));
                break;
            }
            let first = if b.height == from { skip.min(b.entries.len()) } else { 0 };
            let extra = [("final", json!(false)), ("parentRoot", json!(h32(&hb.parent)))];
            let (mut block, records, size, stop) =
                page_block(b, first, families.as_deref(), (budget, used, !blocks.is_empty()), &extra);
            match stop {
                Some(_) if records.is_empty() => {
                    cut = Some((b.height, first));
                    break;
                }
                Some(i) => {
                    block["complete"] = json!(false);
                    block["records"] = J::Array(records);
                    blocks.push(block);
                    cut = Some((b.height, i));
                    break;
                }
                None => {
                    used += size;
                    block["records"] = J::Array(records);
                    blocks.push(block);
                    head_through = Some(b.height);
                }
            }
        }
    }
    // The whole branch given: from finalized + 1, uncut, to the head.
    let whole = above_part
        && cut.is_none()
        && from <= fin + 1
        && v.above.last().map_or(fin, |b| b.block.height) == v.head.at.height;
    // `through`: the last height this page gave whole; `next` resumes after
    // it, inside a block (`height:index`) when the page ended there; past
    // the finalized part, at finalized + 1, so a reader sees each block
    // above finalized again until it is final.
    let (through, next) = match cut {
        Some((h, 0)) => (h.saturating_sub(1), h.to_string()),
        Some((h, i)) => (h.saturating_sub(1), format!("{h}:{i}")),
        None => {
            let through = head_through.unwrap_or_else(|| page.through.min(fin));
            (through, (through + 1).max(from).to_string())
        }
    };
    let next = if above_part { (fin + 1).to_string() } else { next };
    let mut data = json!({ "from": from, "through": through, "blocks": blocks, "ranges": hub.feed.ranges() });
    data["familiesFrom"] = families_from_json(hub);
    if head {
        // Where the answer splits: the first block above has this root as
        // its `parentRoot`.
        data["finalized"] = json!({ "height": fin, "root": h32(&v.finalized.at.root) });
    }
    if whole {
        data["head"] = json!({ "height": v.head.at.height, "root": h32(&v.head.at.root) });
    }
    Ok(Answer { data, next: Some(Some(next)) })
}

/// IdentityImport in `s`, with the import's first height from the feed.
fn import_json(hub: &Hub, s: &chain_state::State) -> J {
    match chain_exec::typed::get::<chain_exec::typed::IdentityImport, _>(s, &chain_state::keys::identity_import()) {
        Ok(i) => json!({
            "fileHash": h32(&i.file_hash),
            "count": i.count,
            "next": i.next,
            "startMs": i.start_ms,
            "startHeight": hub.feed.import_start(),
            "doneHeight": i.done_height,
            "completed": i.count > 0 && i.next == i.count,
        }),
        Err(_) => J::Null,
    }
}

/// A feed record's last writer in its block: the transaction (txId,
/// opType and its name), or the step of system work, named by what wrote
/// the record's family outside a transaction: `IMPORT` (the identity
/// import), `RATING_SCAN` (the daily rating reduction: a cap cut),
/// `BINDING` (the binding step's cursor and bindings), `MEMBERSHIP_DAY`
/// (the day's membership record), `QUEUE` (a queued item, such as an
/// expiry), `REGISTRATION` (a ValidatorAuth or KeyAuthAt the registration
/// tree's own work wrote: a block's AUTH items, the daily roster scan, a
/// fault's bar or a lapse) or `SYSTEM`. `null` for a block recorded before
/// writers were kept.
fn writer_json(b: &super::feed::FeedBlock, key: &[u8], by_import: Option<bool>) -> J {
    if b.writers.len() != b.entries.len() {
        return J::Null;
    }
    let Some(i) = b.entries.iter().position(|(k, _)| k.as_slice() == key) else { return J::Null };
    if let Some((id, op)) = b.writers[i] {
        return json!({
            "kind": "tx",
            "txId": h32(&id),
            "opType": op,
            "opName": chain_tx::schema::devnet_registry().op(op).map(|d| d.name),
        });
    }
    let fam = chain_state::keys::family_of(key).unwrap_or(0);
    let step = if by_import == Some(true) || (by_import.is_none() && super::feed::import_family(fam)) {
        "IMPORT"
    } else {
        match fam {
            0x0701..=0x0709 => "RATING_SCAN",
            0x0102 | 0x0103 | 0x010A | 0x010D | 0x0114 | 0x0117 => "BINDING",
            0x0118 => "MEMBERSHIP_DAY",
            0x0201 | 0x0301 => "QUEUE",
            0x0C12 | 0x0C14 => "REGISTRATION",
            _ => "SYSTEM",
        }
    };
    json!({ "kind": "system", "step": step })
}

/// The family groups `/v1/feed?families=` takes by name, beside hex ids.
pub const FAMILY_GROUPS: &[(&str, &[u16])] = &[
    // Ratings, totals, budgets, categories, the raters' lists, the
    // reduction's cursors.
    ("ratings", &[0x0701, 0x0702, 0x0703, 0x0704, 0x0705, 0x0706, 0x0707, 0x0708, 0x0709]),
    // Who is bound to whom, the log and the days.
    ("membership", &[0x0101, 0x0102, 0x0103, 0x010A, 0x0114, 0x0117, 0x0118]),
    ("profiles", &[0x0104]),
    ("handles", &[0x0105]),
    ("delegations", &[0x0120, 0x0121, 0x0122]),
    ("import", &[0x0108, 0x0115, 0x0116]),
    ("grants", &[0x0201, 0x0301]),
];

fn family_group(name: &str) -> Option<&'static [u16]> {
    FAMILY_GROUPS.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, g)| *g)
}

/// The families the feed took on later, each with the first height its log
/// carries them from ([`super::feed::Feed::families_from`]), as
/// `{"0x0c12": 76263, ...}`: `/v1/status` and every `/v1/feed` answer give
/// it.
fn families_from_json(hub: &Hub) -> J {
    J::Object(hub.feed.families_from().iter().map(|(f, from)| (format!("0x{f:04x}"), json!(from))).collect())
}

fn status(hub: &Hub, limits: &Limits) -> Response {
    let views = hub.views();
    let counts = &hub.counts;
    let ld = std::sync::atomic::Ordering::Relaxed;
    let ready = hub.readiness();
    let families_from = families_from_json(hub);
    let mut body = json!({
        "data": {
            "api": API_VERSION,
            "node": node_api::RELEASE,
            "ready": ready.is_ok(),
            "notReady": ready.err(),
            "lagSlots": ready.ok(),
            "head": views.as_deref().map(|v| stamp(v, v, At::Head)),
            "finalized": views.as_deref().map(|v| stamp(v, v, At::Finalized)),
            "pinnable": hub.pinnable().map(|(lo, hi)| json!({ "from": lo, "to": hi })),
            "ruleVersion": views.as_deref().and_then(|v| v.schedule.rules_at(v.head.at.slot.saturating_add(1)).map(|r| r.version)),
            "chainTag": hub.chain_tag().map(|t| node_api::hex::h(&t)[2..].to_string()),
            "feed": hub.feed.ranges(),
            "familiesFrom": families_from,
            "membershipDays": hub.feed.days(),
            "import": views.as_deref().map(|v| import_json(hub, &v.finalized.state)),
        }
    });
    // This process's own counters: the requests it has answered, and the
    // transactions it took and relayed. A frozen snapshot leaves them out,
    // so the same copy served again answers with the same bytes (a
    // recording's replay check); it takes no transaction anyway.
    if !hub.is_frozen() {
        body["data"]["requests"] = json!(counts.requests.load(ld));
        body["data"]["submitted"] = json!(counts.submitted.load(ld));
        body["data"]["relayed"] = json!(counts.relayed.load(ld));
    }
    // A frozen snapshot says so, with the block it holds: its height, its
    // root and its app state root, so a recording names the exact copy.
    // A live node's status has no such field.
    if let (Some(h), Some(v)) = (hub.frozen(), views.as_deref()) {
        body["data"]["frozen"] = json!(true);
        body["data"]["snapshot"] = json!({
            "height": h,
            "root": h32(&v.finalized.at.root),
            "appStateRoot": h32(&v.finalized.state.roots().0),
            "slot": v.finalized.at.slot,
            "time": v.finalized.at.time_ms,
        });
    }
    // A load balancer reads the code alone: 503 until ready.
    let code = if ready.is_ok() { 200 } else { 503 };
    finish(code, &body, limits, Cache::No, views.as_deref().map(|v| (v, v.finalized.at.height)))
}

/// The validators read's values (`validators::At`) from the schedule: the
/// `leaseMs` in force at the read's block time (`lapse::lease_ms_at`), the
/// currency asset at its slot, and the next roster fix `standsFor`'s
/// `chain` is judged at: `default`'s, under the seat rule's rule set, once
/// it is in force; else under the rule set at the read's next slot.
fn validators_at(v: &Views, c: &Ctx<'_>) -> Result<super::validators::At, ApiError> {
    let r = v.schedule.rules_at(c.at.slot).ok_or_else(|| ApiError::unavailable("no rule set at the read's slot"))?;
    let (fix_rules, from_ms) = match (c.seat, c.rules) {
        (Some(seat), Some(next)) if next.validator_seat() => seat,
        (_, next) => (next.unwrap_or(r), 0),
    };
    Ok(super::validators::At {
        lease_ms: chain_exec::consensus::lapse::lease_ms_at(&v.schedule, c.at.time_ms)?,
        currency: r.currency_asset,
        fix: reads::next_fix_at(c, fix_rules, from_ms)?,
        by_source: fix_rules.version >= chain_tx::rules::JOIN_RULE_VERSION,
    })
}

/// The first rule set from the one in force at `now_ms` on that runs the
/// validator seat (rule version 12), with its entry's activation
/// time: what the identity read's `seatDefault` and the chain view's
/// `seat_default` read, in force or scheduled by this node's release.
pub fn seat_rules(sched: &chain_tx::schedule::Schedule, now_ms: u64) -> Option<(&chain_tx::rules::Rules, u64)> {
    let entries = sched.entries();
    let from = entries.iter().rposition(|e| e.activation_time_ms <= now_ms).unwrap_or(0);
    (from..entries.len())
        .find_map(|i| sched.rules(i).filter(|r| r.validator_seat()).map(|r| (r, entries[i].activation_time_ms)))
}

#[cfg(test)]
mod seat_tests {
    use super::seat_rules;
    use chain_tx::schedule::{Entry, Schedule};

    /// A schedule with rule version 12's seat at a later entry gives its
    /// rule set and activation before the switch and after it; one without
    /// gives none.
    #[test]
    fn the_scheduled_seat_is_read_before_the_switch() {
        let nid = chain_tx::ids::NETWORK_ID_VALIDATOR_2;
        let base = Schedule::new(
            vec![Entry::new(1, chain_tx::rules::Rules::v1(nid).params(), 0, 1_000), Entry::new(2, vec![], 4, 121_000)],
            nid,
        );
        let later = base.clone().map_rule_sets(|r| match r.version >= 2 {
            true => r.clone().into_control_preview(0).with_seat(),
            false => r.clone().into_control_preview(0),
        });
        let none = base.map_rule_sets(|r| r.clone().into_control_preview(0));
        assert_eq!(
            seat_rules(&later, 5_000).map(|(r, at)| (r.validator_seat(), at)),
            Some((true, 121_000)),
            "before it"
        );
        assert_eq!(seat_rules(&later, 130_000).map(|(_, at)| at), Some(121_000), "in force");
        assert!(seat_rules(&none, 5_000).is_none() && seat_rules(&none, 130_000).is_none(), "not scheduled");
    }
}
