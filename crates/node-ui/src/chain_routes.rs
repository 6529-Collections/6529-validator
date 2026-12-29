//! The local API's chain routes (`node_api::chain`): reads with the read
//! rule every other read follows, writes with `control`'s admin and CSRF
//! check and a JSON body. Each route calls the [`ChainApi`] the server was
//! handed. The caller's right to read or write is checked first; then, on
//! the grant page or with no chain handed over, every chain route answers
//! 404, which the page reads as no chain on this computer.
//!
//! The document routes (`/api/v1/chain/id/docs/...`, node-api's
//! `docs_route_open`) are this node's own app's alone: a write (POST) or
//! an erasure (DELETE, theirs alone) with the admin check, and a read with
//! the app's own check, the CLI's token or the page's session with its
//! CSRF token (a GET carries no Origin), not the read rule: a statement's
//! words and nonce are this computer's until its holder publishes them, so
//! no other page or program on this computer reads them. A write's body
//! may be up to [`crate::http::MAX_DOC_BODY`].
//!
//! The picture route (`GET /api/v1/chain/id/media/{cid}`, node-api's
//! `media_route_open`) follows the read rule, so the page's `<img>` can
//! show a picture: it serves only pictures the node fetched for a document
//! the chain names and checked against their CIDs, which are public.
//!
//! Addresses and IDs are checked here, once, so the engine and the fake
//! node get the same inputs: an address is `0x` and 40 hex digits, an ID
//! `0x` and 64, either case, passed on in lower case.

use node_api::chain::{
    docs_route_open, id_route_open, media_route_open, AuthorizationDraftRequest, BlockId, ChainApi, ChainApiError,
    FinalizedKeys, IdAnswer, SignedDraft, TransferDraftRequest, FIND_TEXT_MOST, ID_POSTS, NETWORK_BLOCKS_DEFAULT,
    NETWORK_BLOCKS_MOST, NETWORK_DAYS_DEFAULT, NETWORK_DAYS_MOST, NETWORK_KEYS_DEFAULT, NETWORK_KEYS_MOST,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::net::SocketAddr;

use crate::http::{Request, Response};
use crate::routes::{login_first, Ctx, Mode};

/// The most transfers one page of `GET /api/v1/transfers` lists.
const MAX_TRANSFERS: usize = 100;
/// `limit`'s default.
const DEFAULT_TRANSFERS: usize = 20;
/// The most days one `GET /api/v1/awards/days` answer covers, as
/// `/api/v1/cycles` does.
const MAX_DAYS: u32 = 64;

/// Whether `api` (the path after `/api/v1/`) is a chain route.
pub(crate) fn is_chain(api: &str) -> bool {
    matches!(api, "chain" | "awards" | "awards/days" | "transfers" | "transfers/draft")
        || api.starts_with("awards/network/")
        || api.starts_with("transfers/")
        || api.starts_with("address/")
        || api.starts_with("chain/")
}

fn local_checkpoint(bind: SocketAddr, peer: Option<SocketAddr>) -> bool {
    bind.ip().is_loopback() && peer.is_some_and(|p| p.ip().is_loopback())
}

#[test]
fn finalized_record_needs_both_a_loopback_listener_and_a_loopback_caller() {
    let local = "127.0.0.1:46000".parse().unwrap();
    let v6 = "[::1]:46000".parse().unwrap();
    let lan = "192.168.1.2:46000".parse().unwrap();
    assert!(local_checkpoint(local, Some(local)));
    assert!(local_checkpoint(v6, Some(v6)));
    assert!(!local_checkpoint(local, None));
    assert!(!local_checkpoint(lan, Some(local)));
    assert!(!local_checkpoint(local, Some(lan)));
    assert!(!local_checkpoint("0.0.0.0:46000".parse().unwrap(), Some(local)));
}

/// Answers one chain route. `admin` runs `control`'s check, for writes;
/// `known` says the caller signed in (a session or the admin token), which
/// the list of held transactions needs; `own` the app's own check without
/// the Origin, for a document read.
#[allow(clippy::too_many_arguments)]
pub(crate) fn route(
    ctx: &Ctx,
    req: &Request,
    api: &str,
    get: bool,
    post: bool,
    reads: bool,
    known: bool,
    admin: impl FnOnce() -> Result<(), Response>,
    own: impl FnOnce() -> Result<(), Response>,
) -> Response {
    // DELETE erases a stored document, and nothing else.
    let delete = req.method == "DELETE" && api.strip_prefix("chain/id/").is_some_and(|r| docs_route_open("DELETE", r));
    // A document read gives this computer's private words.
    let doc_read = get && api.strip_prefix("chain/id/").is_some_and(|r| docs_route_open("GET", r));
    let checkpoint = matches!(api, "chain/finalized-record" | "chain/evidence-blocks" | "chain/evidence-state");
    if checkpoint && !local_checkpoint(ctx.bind, req.peer) {
        return Response::error(404, "not found");
    }
    if api == "chain/storage-offer" {
        if !local_checkpoint(ctx.bind, req.peer) {
            return Response::error(404, "not found");
        }
        if !post {
            return Response::error(405, "method not allowed");
        }
    }
    if get {
        if !reads || (api == "chain/id/hold" && !known) {
            return Response::error(401, login_first(ctx));
        }
        if doc_read || checkpoint {
            if let Err(r) = own() {
                return r;
            }
        }
    } else if post || delete {
        if let Err(r) = admin() {
            return r;
        }
        if post && !req.header("content-type").is_some_and(|c| c.to_ascii_lowercase().starts_with("application/json")) {
            return Response::error(415, "send it as application/json");
        }
    } else {
        return Response::error(405, "method not allowed");
    }
    let chain = match ctx.chain.get() {
        Some(c) if ctx.mode == Mode::Node => c,
        _ => return Response::error(404, "the 6529 chain isn't running on this computer"),
    };
    if let Some(route @ ("hold" | "hold/cancel")) = api.strip_prefix("chain/id/") {
        return hold(ctx, chain, req, route, get);
    }
    let chain: &dyn ChainApi = chain.as_ref();
    if let Some(route) = api.strip_prefix("chain/id/") {
        return identity(chain, req, route, get);
    }
    if api == "chain/eth/prove" {
        return eth_prove(chain, req, get);
    }
    if get {
        read(chain, req, api)
    } else {
        write(chain, req, api)
    }
}

/// `/api/v1/chain/id/{route}`: API mode's identity routes over this node's
/// own state, answered as API mode answers them (its envelope, status and
/// refusals), never cached. Only [`id_route_open`]'s reads and the two
/// POSTs, and the document routes ([`docs_route_open`]); anything else is
/// 404 in API mode's shape.
fn identity(chain: &dyn ChainApi, req: &Request, route: &str, get: bool) -> Response {
    let method = if get { "GET" } else { req.method.as_str() };
    if media_route_open(method, route) {
        return media(chain, &route["media/".len()..]);
    }
    let open = if get { id_route_open(route) } else { method == "POST" && ID_POSTS.contains(&route) };
    let a = if get && docs_route_open(method, route) {
        chain.docs_read(route, &req.query)
    } else if docs_route_open(method, route) {
        chain.docs_route(method, route, &req.body)
    } else if open {
        chain.identity_route(method, route, &req.query, &req.body)
    } else {
        IdAnswer::error(404, "not_found", "no such identity route here")
    };
    Response {
        status: a.status,
        content_type: "application/json",
        headers: vec![("Cache-Control".into(), "no-store".into())],
        body: a.body,
    }
}

/// `GET /api/v1/chain/id/media/{cid}`: a picture the node holds, its type
/// as its first bytes say, kept by the browser for ten minutes; a refusal
/// in API mode's shape, never cached.
fn media(chain: &dyn ChainApi, id: &str) -> Response {
    let a = chain.media(id);
    let cache = if a.status == 200 { "private, max-age=600" } else { "no-store" };
    Response {
        status: a.status,
        content_type: a.content_type,
        headers: vec![("Cache-Control".into(), cache.into())],
        body: a.body,
    }
}

/// `POST /api/v1/chain/eth/prove` (`node_api::chain::eth_prove`): the
/// drafts that put an Ethereum fact on the chain, answered as API mode's
/// `POST /v1/eth/prove` answers (its status, body and refusals), never
/// cached. A GET is 405.
fn eth_prove(chain: &dyn ChainApi, req: &Request, get: bool) -> Response {
    if get {
        return Response::error(405, "POST the request: node_api::chain::EthProveRequest");
    }
    let a = chain.eth_prove(&req.body);
    Response {
        status: a.status,
        content_type: "application/json",
        headers: vec![("Cache-Control".into(), "no-store".into())],
        body: a.body,
    }
}

/// What `POST /api/v1/chain/id/hold` takes. `txId`, when given, must be
/// the transaction's own ([`crate::hold::submit_tx_id`]).
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HoldRequest {
    submit: serde_json::Value,
    #[serde(default)]
    tx_id: Option<String>,
    not_before_ms: u64,
}

/// What `POST /api/v1/chain/id/hold/cancel` takes.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CancelRequest {
    tx_id: String,
}

/// `/api/v1/chain/id/hold` and `hold/cancel` ([`crate::hold`]), answered
/// in API mode's shape: `{ "data": .. }` or `{ "error": { "code",
/// "message" } }`, never cached. The scheduler starts with the first hold.
fn hold(ctx: &Ctx, chain: &std::sync::Arc<dyn ChainApi>, req: &Request, route: &str, get: bool) -> Response {
    let now = crate::hold::now_ms();
    let r = match (route, get) {
        ("hold", true) => Ok(ctx.holds.list(now)),
        ("hold", false) => match serde_json::from_slice::<HoldRequest>(&req.body) {
            Ok(h) => {
                let r = ctx.holds.hold(h.tx_id.as_deref(), &h.submit, h.not_before_ms, now);
                if r.is_ok() {
                    ctx.holds.start(chain.clone());
                }
                r
            }
            Err(e) => Err(crate::hold::HoldError { status: 400, code: "bad_request", message: format!("{e}") }),
        },
        ("hold/cancel", false) => match serde_json::from_slice::<CancelRequest>(&req.body) {
            Ok(c) => ctx.holds.cancel(&c.tx_id, now),
            Err(e) => Err(crate::hold::HoldError { status: 400, code: "bad_request", message: format!("{e}") }),
        },
        _ => Err(crate::hold::HoldError { status: 405, code: "method", message: "method not allowed".into() }),
    };
    match r {
        Ok(data) => Response::json(200, &serde_json::json!({ "data": data })),
        Err(e) => Response::json(e.status, &serde_json::json!({ "error": { "code": e.code, "message": e.message } })),
    }
}

fn write(chain: &dyn ChainApi, req: &Request, api: &str) -> Response {
    match api {
        "chain/storage-offer" => {
            if !req.query.is_empty() || req.body.len() > 42 * 1024 {
                return Response::error(400, "send one bounded storage offer without a query");
            }
            match serde_json::from_slice::<node_api::chain::StorageOffer>(&req.body) {
                Ok(offer) => answer(chain.offer_storage(offer)),
                Err(_) => Response::error(400, "invalid storage offer"),
            }
        }
        "transfers/draft" => match body::<TransferDraftRequest>(req) {
            Ok(mut b) => match address(&b.to, "to") {
                Ok(to) => {
                    b.to = to;
                    answer(chain.draft_transfer(b))
                }
                Err(r) => r,
            },
            Err(r) => r,
        },
        "transfers" => body::<SignedDraft>(req).map_or_else(|r| r, |b| answer(chain.submit_transfer(b))),
        "chain/authorization/draft" => match body::<AuthorizationDraftRequest>(req) {
            Ok(mut b) => match address(&b.wallet, "wallet") {
                Ok(w) => {
                    b.wallet = w;
                    answer(chain.draft_authorization(b))
                }
                Err(r) => r,
            },
            Err(r) => r,
        },
        "chain/authorization" => body::<SignedDraft>(req).map_or_else(|r| r, |b| answer(chain.submit_authorization(b))),
        _ => Response::error(405, "method not allowed"),
    }
}

fn evidence_state(chain: &dyn ChainApi, req: &Request) -> Response {
    use node_api::chain::{EvidenceAt, EvidenceError, EvidenceState};
    let day = req.query("day");
    let keys = req.query.iter().filter(|(name, _)| name == "key").map(|(_, value)| value.as_str());
    let count = 2 + usize::from(day.is_some()) + keys.clone().count();
    let at =
        EvidenceAt::parse(req.query("height").unwrap_or_default(), req.query("root").unwrap_or_default(), day, keys);
    let Some(at) = at.filter(|_| req.query.len() == count && req.body.is_empty()) else {
        return Response::error(400, "supply one height and root, an optional roster day and up to four state keys");
    };
    match chain.evidence_state(&at) {
        Ok(state) => {
            let response = Response::json(200, &state);
            if response.body.len() > EvidenceState::MAX_JSON {
                return Response::error(503, "the selected state exceeds the response limit");
            }
            response
        }
        Err(EvidenceError::Disabled) => Response::error(404, "not found"),
        Err(EvidenceError::Pruned) => Response::error(410, "the requested history is no longer retained"),
        Err(EvidenceError::Unavailable) => Response::error(503, "no consistent state available at that block"),
    }
}

fn read(chain: &dyn ChainApi, req: &Request, api: &str) -> Response {
    match api {
        "chain" => Response::json(200, &chain.chain()),
        "chain/evidence-state" => evidence_state(chain, req),
        "chain/evidence-blocks" => {
            let range = node_api::chain::EvidenceRange::parse(
                req.query("from_height").unwrap_or_default(),
                req.query("limit").unwrap_or_default(),
            );
            let Some(range) = range.filter(|_| req.query.len() == 2 && req.body.is_empty()) else {
                return Response::error(400, "supply from_height above zero and limit from 1 to 16");
            };
            match chain.evidence_blocks(range) {
                Err(ChainApiError::Unavailable) => Response::error(503, "no consistent block page available now"),
                r => answer(r),
            }
        }
        "chain/finalized-record" => {
            if !req.body.is_empty() || req.query.iter().any(|(name, _)| name != "key") {
                return Response::error(400, "only state keys can accompany this read");
            }
            if !req.query.is_empty() {
                let Some(keys) = FinalizedKeys::parse(req.query.iter().map(|(_, v)| v.as_str())) else {
                    return Response::error(400, "supply one to four distinct state keys as 0x hex");
                };
                return match chain.finalized_proofs(&keys) {
                    Err(ChainApiError::Unavailable) => {
                        Response::error(503, "no matching finalized proofs available now")
                    }
                    r => answer(r),
                };
            }
            match chain.finalized_record() {
                Err(ChainApiError::Unavailable) => Response::error(503, "no finalized record available now"),
                r => answer(r.map(|record| serde_json::json!({ "record": record }))),
            }
        }
        "awards" => answer(chain.awards()),
        "awards/days" => match days(req) {
            Ok((from, to)) => answer(chain.award_days(from, to)),
            Err(r) => r,
        },
        "transfers" => match page(req) {
            Ok((before, limit)) => answer(chain.transfers(before.as_deref(), limit)),
            Err(r) => r,
        },
        "awards/network/days" => match network_days(req) {
            Ok((from, to, limit)) => answer(chain.network_days(from, to, limit)),
            Err(r) => r,
        },
        "transfers/draft" => Response::error(405, "method not allowed"),
        "chain/me" => answer(chain.me()),
        "chain/days" => answer(chain.chain_days()),
        "chain/roster" => answer(chain.roster()),
        "chain/authorization" => match req.query("wallet").map(|w| address(w, "wallet")) {
            Some(Ok(w)) => answer(chain.authorization(&w)),
            Some(Err(r)) => r,
            None => Response::error(400, "wallet: the address to read"),
        },
        "chain/find" => match req.query("q").map(str::trim) {
            Some("") => Response::error(400, "q: the text to search for"),
            Some(q) if q.chars().count() > FIND_TEXT_MOST => Response::error(400, "q: at most 200 characters"),
            Some(q) => answer(chain.find(q)),
            None => Response::error(400, "q: the text to search for"),
        },
        _ => {
            if let Some(rest) = api.strip_prefix("chain/") {
                return explorer(chain, req, rest);
            }
            if let Some(t) = api.strip_prefix("transfers/") {
                match id(t, "the transfer") {
                    Ok(t) => answer(chain.transfer(&t)),
                    Err(r) => r,
                }
            } else if let Some(rest) = api.strip_prefix("awards/network/day/") {
                network_day(chain, req, rest)
            } else if let Some(a) = api.strip_prefix("address/") {
                match address(a, "the address") {
                    Ok(a) => answer(chain.address(&a)),
                    Err(r) => r,
                }
            } else {
                Response::error(404, "no such chain route")
            }
        }
    }
}

/// A page's `before` (a transaction's ID) and `limit` (1 to 100, 20 when
/// absent), as `GET /transfers` takes them.
fn page(req: &Request) -> Result<(Option<String>, usize), Response> {
    let limit = match req.query("limit") {
        None => DEFAULT_TRANSFERS,
        Some(l) => match l.parse::<usize>() {
            Ok(n) if l.bytes().all(|b| b.is_ascii_digit()) && (1..=MAX_TRANSFERS).contains(&n) => n,
            _ => return Err(Response::error(400, "limit: a whole number from 1 to 100")),
        },
    };
    let before = req.query("before").map(|b| id(b, "before")).transpose()?;
    Ok((before, limit))
}

/// The explorer's routes under `chain/`, `rest` the path after it: a
/// block by height or root, a transaction, an account, its transfers and
/// all its transactions.
fn explorer(chain: &dyn ChainApi, req: &Request, rest: &str) -> Response {
    if let Some(b) = rest.strip_prefix("block/") {
        let block = if !b.is_empty() && b.len() <= 20 && b.bytes().all(|c| c.is_ascii_digit()) {
            match b.parse::<u64>() {
                Ok(h) => BlockId::Height(h),
                Err(_) => return Response::error(400, "the block: a height or 0x and 64 hex digits"),
            }
        } else {
            match hex(b, 64, "the block", "a height or 0x and 64 hex digits") {
                Ok(root) => BlockId::Root(root),
                Err(r) => return r,
            }
        };
        return answer(chain.block(&block));
    }
    if let Some(t) = rest.strip_prefix("tx/") {
        return match id(t, "the transaction") {
            Ok(t) => answer(chain.tx(&t)),
            Err(r) => r,
        };
    }
    if let Some(a) = rest.strip_prefix("account/") {
        // `/transfers` (true), `/txs` (false), or the account itself.
        let (a, list) = match (a.strip_suffix("/transfers"), a.strip_suffix("/txs")) {
            (Some(a), _) => (a, Some(true)),
            (None, Some(a)) => (a, Some(false)),
            (None, None) => (a, None),
        };
        let account = match account(a) {
            Ok(a) => a,
            Err(r) => return r,
        };
        let Some(transfers) = list else { return answer(chain.account(&account)) };
        return match page(req) {
            Ok((before, limit)) if transfers => answer(chain.account_transfers(&account, before.as_deref(), limit)),
            Ok((before, limit)) => answer(chain.account_txs(&account, before.as_deref(), limit)),
            Err(r) => r,
        };
    }
    Response::error(404, "no such chain route")
}

/// An account: `0x` and 40 hex digits for an address account, or 64 for
/// an identity, in lower case.
fn account(value: &str) -> Result<String, Response> {
    let digits = value.strip_prefix("0x").map_or(0, str::len);
    let n = if digits == 40 { 40 } else { 64 };
    hex(value, n, "the account", "0x and 40 hex digits for an address, or 64 for an identity")
}

/// `from` and `to` from the query, each absent or a day number, with `from`
/// at or before `to` and at most 64 days between them.
fn days(req: &Request) -> Result<(Option<u32>, Option<u32>), Response> {
    let day = |name: &str| match req.query(name) {
        None => Ok(None),
        Some(v) => v.parse().map(Some).map_err(|_| Response::error(400, &format!("{name}: a day number"))),
    };
    let (from, to) = (day("from")?, day("to")?);
    if let (Some(f), Some(t)) = (from, to) {
        if f > t {
            return Err(Response::error(400, "from: at or before to"));
        }
        if t - f >= MAX_DAYS {
            return Err(Response::error(400, "at most 64 days at once"));
        }
    }
    Ok((from, to))
}

/// A query's whole number `name`: `default` when absent, else digits
/// within `lo..=hi`.
fn number<T: std::str::FromStr + PartialOrd + Copy + std::fmt::Display>(
    req: &Request,
    name: &str,
    default: T,
    lo: T,
    hi: T,
) -> Result<T, Response> {
    let Some(v) = req.query(name) else { return Ok(default) };
    match v.parse::<T>() {
        Ok(n) if v.bytes().all(|b| b.is_ascii_digit()) && n >= lo && n <= hi => Ok(n),
        _ => Err(Response::error(400, &format!("{name}: a whole number from {lo} to {hi}"))),
    }
}

/// `/awards/network/days`' `from` and `to`, day numbers with `from` at or
/// before `to`, and its `limit`.
fn network_days(req: &Request) -> Result<(Option<u32>, Option<u32>, u32), Response> {
    let day = |name: &str| match req.query(name) {
        None => Ok(None),
        Some(v) if v.bytes().all(|b| b.is_ascii_digit()) => {
            v.parse().map(Some).map_err(|_| Response::error(400, &format!("{name}: a day number")))
        }
        Some(_) => Err(Response::error(400, &format!("{name}: a day number"))),
    };
    let (from, to) = (day("from")?, day("to")?);
    if let (Some(f), Some(t)) = (from, to) {
        if f > t {
            return Err(Response::error(400, "from: at or before to"));
        }
    }
    let limit = number(req, "limit", NETWORK_DAYS_DEFAULT, 1, NETWORK_DAYS_MOST)?;
    Ok((from, to, limit))
}

/// `/awards/network/day/{d}` and `/awards/network/day/{d}/blocks`, `rest`
/// the path after `day/`.
fn network_day(chain: &dyn ChainApi, req: &Request, rest: &str) -> Response {
    let (d, blocks) = match rest.strip_suffix("/blocks") {
        Some(d) => (d, true),
        None => (rest, false),
    };
    let day = match d.parse::<u32>() {
        Ok(n) if d.bytes().all(|b| b.is_ascii_digit()) => n,
        _ => return Response::error(400, "the day: a day number"),
    };
    if blocks {
        let after = match req.query("after_slot") {
            None => None,
            Some(v) => match v.parse::<u64>() {
                Ok(n) if v.bytes().all(|b| b.is_ascii_digit()) => Some(n),
                _ => return Response::error(400, "after_slot: a slot number"),
            },
        };
        let proposer = match req.query("proposer").map(account).transpose() {
            Ok(p) => p,
            Err(r) => return r,
        };
        match number(req, "limit", NETWORK_BLOCKS_DEFAULT, 1, NETWORK_BLOCKS_MOST) {
            Ok(limit) => answer(chain.network_blocks(day, after, limit, proposer.as_deref())),
            Err(r) => r,
        }
    } else {
        let after = match number(req, "after", 0, 0, u32::MAX) {
            Ok(a) => a,
            Err(r) => return r,
        };
        match number(req, "limit", NETWORK_KEYS_DEFAULT, 1, NETWORK_KEYS_MOST) {
            Ok(limit) => answer(chain.network_day(day, after, limit)),
            Err(r) => r,
        }
    }
}

/// `0x` and `digits` hex digits, in lower case; a 400 naming `what` for
/// anything else.
fn hex(value: &str, digits: usize, what: &str, form: &str) -> Result<String, Response> {
    match value.strip_prefix("0x") {
        Some(h) if h.len() == digits && h.bytes().all(|b| b.is_ascii_hexdigit()) => {
            Ok(format!("0x{}", h.to_ascii_lowercase()))
        }
        _ => Err(Response::error(400, &format!("{what}: {form}"))),
    }
}

fn address(value: &str, what: &str) -> Result<String, Response> {
    hex(value, 40, what, "an address is 0x and 40 hex digits")
}

fn id(value: &str, what: &str) -> Result<String, Response> {
    hex(value, 64, what, "an ID is 0x and 64 hex digits")
}

/// A JSON body, or a 400 that says why it isn't one.
fn body<T: DeserializeOwned>(req: &Request) -> Result<T, Response> {
    serde_json::from_slice(&req.body).map_err(|e| Response::error(400, &format!("not the expected JSON: {e}")))
}

/// The answer, or the status and body its error maps to.
fn answer<T: Serialize>(r: Result<T, ChainApiError>) -> Response {
    match r {
        Ok(v) => Response::json(200, &v),
        Err(ChainApiError::NotFound) => Response::error(404, "not found"),
        Err(ChainApiError::BadRequest(why)) => Response::error(400, &why),
        Err(ChainApiError::Refused(refusal)) => Response::json(409, &refusal),
        Err(ChainApiError::Unavailable) => Response::error(503, "the chain engine didn't answer in time"),
    }
}
