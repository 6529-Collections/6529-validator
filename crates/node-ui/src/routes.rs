//! The routes (ARCHITECTURE.md §7.1): the page, its assets, the login link
//! and `/api/v1/...` over the node's [`StatusApi`].

use crate::assets;
use crate::auth::{Auth, Redeem};
use crate::http::{Request, Response};
use crate::peers::{PeerChange, PeersDesk};
use node_api::ports::ControlError;
use node_api::status::{
    ControlCommand, GrantView, KeyView, KeysView, NetworkView, SetupView, StatusSnapshot, TorReport,
};
use node_api::types::Alert;
use node_api::StatusApi;
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

/// The request header that carries a one-time login token in place of
/// `/login?token=` (lower case, as [`Request::header`] looks it up): the
/// 6529 Validator app's window signs in with it.
pub const LOGIN_HEADER: &str = "x-validator-login";
/// The app's own release, sent beside [`LOGIN_HEADER`] by its window
/// (rc.10): the top bar names it when the service runs another release.
pub const APP_RELEASE_HEADER: &str = "x-validator-app";

/// The paths that serve the page itself; the script picks the screen
/// (UI-SPEC §3). `/certificate/{day}` and `/card/{day}` too ([`is_page`]).
pub const PAGES: &[&str] = &[
    "/",
    "/setup/welcome",
    "/setup/key",
    "/setup/authorize",
    "/setup/done",
    "/certificate",
    "/chain",
    "/network",
    "/account",
    "/awards",
    "/awards/send",
    "/awards/network",
    // every transaction the page can make, each opening its own screen
    // (29 Nov)
    "/transactions",
    // the Transactions page's own screens: Send, all your transactions,
    // what waits for you, how awards are paid and claimed, and cancelling
    // transactions this validator still has waiting
    "/transactions/send",
    "/transactions/history",
    "/transactions/waiting",
    "/transactions/awards",
    "/transactions/cancel",
    // the apps and devices an identity let act for it, and ending them
    "/identity/devices",
    // provenance notes: add one, and correct or withdraw your own
    "/notes",
    "/notes/correct",
    // the holder's identity on the 6529 chain (rc.27) and its changes,
    // each signed in the browser's wallet
    "/identity",
    "/identity/create",
    "/identity/handle",
    "/identity/wallets/add",
    "/identity/wallets/remove",
    "/identity/delegations/add",
    "/identity/delegations/revoke",
    // the identity extras: release or take back the handle, a
    // wallet leaving as itself, delegation managers, refusing a delegation
    "/identity/handle/release",
    "/identity/handle/back",
    "/identity/wallets/exit",
    "/identity/managers/add",
    "/identity/managed/add",
    "/identity/managed/remove",
    "/identity/delegations/refuse",
    "/identity/fund",
    // the 6529 wallet (rule version 9) and its pages; a request or an
    // invitation travels after "#", so no /wallet path has a part of its own
    "/wallet",
    // the 6529 wallet's own home, now that /wallet opens the identity page
    // at its wallets
    "/wallet/home",
    "/wallet/new",
    "/wallet/pay",
    "/wallet/request",
    "/wallet/lock",
    "/wallet/contact",
    "/wallet/limit",
    "/wallet/replace",
    "/wallet/stop",
    "/wallet/lost",
    "/wallet/help",
    "/wallet/devices",
    "/wallet/activity",
    "/wallet/check",
    "/wallet/protect",
    "/wallet/join",
    // REP or NIC given to another identity (0.29.0)
    "/identity/rate",
    // the identity's leftover moved to one of its wallets (rule version 7)
    "/identity/move",
    // rule version 10: a detail added, changed or removed (profile
    // statements), two identities merged, and more of a merge run
    "/identity/statement",
    "/identity/statement/remove",
    "/identity/merge",
    "/identity/merge/finish",
    // 6529 AI's providers (P61 1.17): a wallet's listing, its change, its
    // serving keys, and a signed key list posted by another account
    "/providers/register",
    "/providers/listing",
    "/providers/keys",
    "/providers/keys/post",
    // 6529 AI's model list (its part A): a listing and its withdrawal
    "/models/list",
    "/models/withdraw",
    // proxy TDH (the pTDH row): give, end a proxy, change when it
    // ends, and rate with proxy TDH you hold
    "/identity/tdh/proxy",
    "/identity/tdh/take-back",
    "/identity/tdh/end",
    "/identity/tdh/rate",
    // escrow (rule version 11): open one by its ID, hold a payment, put up
    // a prize
    "/escrow",
    "/escrow/new",
    "/escrow/prize",
    // held transfers (rule version 11): claim what waits for a wallet
    "/claim",
    // fee sponsors (rule version 11): a wallet's sponsorships, and a new one
    "/sponsor",
    "/sponsor/new",
    // batch payments (rule version 18): pay several people at once
    "/pay",
    // created assets (rule version 12): find one, and its four screens;
    // not under /assets/, which serves the page's own files
    "/asset",
    "/asset/create",
    "/asset/mint",
    "/asset/burn",
    "/asset/send",
    // the 6529 NFT (rule version 12): the wallet's NFTs and works, and the
    // screens of its eight transactions
    "/nft",
    "/nft/collection/new",
    "/nft/work/new",
    "/nft/class",
    "/nft/accept",
    "/nft/mint",
    "/nft/send",
    "/nft/burn",
    "/nft/claim",
    // the 6529 NFT market (rule version 14): a wallet's open orders with
    // Cancel, Sell and Buy
    "/market",
    "/market/sell",
    "/market/buy",
    // the waves' results that are ready to settle (rule version 7)
    "/waves",
    "/keys",
    "/keys/chain",
    "/keys/replace",
    "/keys/stop",
    "/keys/add",
    "/keys/move",
    "/keys/how",
    // 0.31.7, the family pack
    "/keys/add-account",
    "/grant",
    "/history",
    "/alerts",
    "/settings",
    "/settings/access",
    "/update",
    "/releases",
    "/leave",
    "/leave/uninstall",
    "/help",
    // Help's pages (rc.18), one a group of questions
    "/help/start",
    "/help/day",
    "/help/chain",
    "/help/awards",
    "/help/keys",
    "/help/privacy",
    "/help/problems",
    "/help/glossary",
    // Help's pages before rc.18, which bookmarks still name: the page sends
    // each to the answer that replaced it (assets/lib.js HELP_MOVED)
    "/help/ethereum",
    "/help/certificate",
    "/help/roles",
    "/help/history",
    "/help/proofs",
    "/this",
];

/// The TDH guide and its examples read no validator state.
pub const TDH_PAGE: &str = "/help/tdh";

/// Pages that moved, as (old path, new path): a bookmark or a login link
/// that names the old path opens the page at the new one.
pub const MOVED_PAGES: &[(&str, &str)] = &[
    // Give proxy TDH: its address says proxy, as the page's words do
    ("/identity/tdh/lend", "/identity/tdh/proxy"),
];

/// Where a page that moved ([`MOVED_PAGES`]) is now.
pub fn moved_to(path: &str) -> Option<&'static str> {
    MOVED_PAGES.iter().find(|(old, _)| *old == path).map(|&(_, new)| new)
}

/// Whether `path` serves the page: one of [`PAGES`], a day's certificate,
/// card or network awards (`/certificate/20771`, `/card/20771`,
/// `/awards/network/20771`), a sent transfer's page, or one of the block
/// explorer's (`/chain/find`, `/chain/block/{height or 0x root}`,
/// `/chain/tx/{0x id}`, `/chain/account/{0x address or identity}`).
pub fn is_page(path: &str) -> bool {
    if PAGES.contains(&path) {
        return true;
    }
    // the block explorer under Chain (rc.19): search, a block by its
    // height or root, a transaction, an account
    if path == "/chain/find" {
        return true;
    }
    if let Some(b) = path.strip_prefix("/chain/block/") {
        return (!b.is_empty() && b.len() <= 15 && b.bytes().all(|c| c.is_ascii_digit())) || hex_of(b, 64);
    }
    if let Some(t) = path.strip_prefix("/chain/tx/") {
        return hex_of(t, 64);
    }
    if let Some(a) = path.strip_prefix("/chain/account/") {
        return hex_of(a, 40) || hex_of(a, 64);
    }
    // one day's blocks on Chain: /chain/day/20798 (rc.18)
    if let Some(d) = path.strip_prefix("/chain/day/") {
        return !d.is_empty() && d.len() <= 9 && d.bytes().all(|b| b.is_ascii_digit());
    }
    // one day of the network's awards: /awards/network/20798 (rc.18)
    if let Some(d) = path.strip_prefix("/awards/network/") {
        return !d.is_empty() && d.len() <= 9 && d.bytes().all(|b| b.is_ascii_digit());
    }
    // another identity's page, by its ID or by a wallet of it
    if let Some(x) = path.strip_prefix("/identity/") {
        if hex_of(x, 40) || hex_of(x, 64) {
            return true;
        }
    }
    // an identity change followed to final: /identity/tx/0x and its id
    if let Some(t) = path.strip_prefix("/identity/tx/") {
        return hex_of(t, 64);
    }
    // an AI provider's change followed to final, the same way
    if let Some(t) = path.strip_prefix("/providers/tx/") {
        return hex_of(t, 64);
    }
    // an asset's page, and an action on it: /asset/0x… and /asset/0x…/send
    if let Some(a) = path.strip_prefix("/asset/") {
        let (id, action) = a.split_once('/').unwrap_or((a, ""));
        return hex_of(id, 64) && ["", "send", "burn", "mint"].contains(&action) && !a.ends_with('/');
    }
    // a collection's page, a work's page and an action on it, and one
    // receipt's claim: /nft/collection/0x…, /nft/work/0x…/mint,
    // /nft/claim/0x…
    if let Some(c) = path.strip_prefix("/nft/collection/") {
        return hex_of(c, 64);
    }
    if let Some(w) = path.strip_prefix("/nft/work/") {
        let (id, action) = w.split_once('/').unwrap_or((w, ""));
        return hex_of(id, 64)
            && ["", "class", "accept", "mint", "send", "burn"].contains(&action)
            && !w.ends_with('/');
    }
    if let Some(r) = path.strip_prefix("/nft/claim/") {
        return hex_of(r, 64);
    }
    // a model listing's change followed to final, as a provider's:
    // /models/tx/0x and its id
    if let Some(t) = path.strip_prefix("/models/tx/") {
        return hex_of(t, 64);
    }
    if is_rules_page(path) {
        return true;
    }
    // the NFT market: a listing to buy or cancel, a market change followed
    // to final, and an NFT to sell by its work, class and serial
    for prefix in ["/market/buy/", "/market/cancel/", "/market/tx/"] {
        if let Some(t) = path.strip_prefix(prefix) {
            return hex_of(t, 64);
        }
    }
    if let Some(rest) = path.strip_prefix("/market/sell/") {
        let parts: Vec<&str> = rest.split('/').collect();
        let number = |s: &str, most: usize| !s.is_empty() && s.len() <= most && s.bytes().all(|b| b.is_ascii_digit());
        return parts.len() == 3 && hex_of(parts[0], 64) && number(parts[1], 3) && number(parts[2], 20);
    }
    // an escrow's page, and each action on it: /escrow/0x and its id, then
    // /fund, /release, /refund or /cancel
    if let Some(rest) = path.strip_prefix("/escrow/") {
        let (id, action) = rest.split_once('/').unwrap_or((rest, ""));
        return hex_of(id, 64) && ["", "fund", "release", "refund", "cancel"].contains(&action);
    }
    // a sponsorship's page, and ending it: /sponsor/0x and its id, then /end
    if let Some(rest) = path.strip_prefix("/sponsor/") {
        let (id, action) = rest.split_once('/').unwrap_or((rest, ""));
        return hex_of(id, 64) && ["", "end"].contains(&action);
    }
    // one due result's own address on Waves: /waves/0x and its decision's
    // 32-byte id, then /settle
    if let Some(id) = path.strip_prefix("/waves/").and_then(|r| r.strip_suffix("/settle")) {
        return hex_of(id, 64);
    }
    // 0.31.7, the family pack: Remove from this computer, for the account
    // its address names (the page acts on that account only)
    if let Some(a) = path.strip_prefix("/keys/remove-account/") {
        return hex_of(a, 40);
    }
    // a sent transfer's page: /awards/send/0x and its id (rc.16)
    if let Some(id) = path.strip_prefix("/awards/send/0x") {
        return !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_hexdigit());
    }
    ["/certificate/", "/card/"].iter().any(|p| {
        path.strip_prefix(p).is_some_and(|d| !d.is_empty() && d.len() <= 9 && d.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// Signing rules and shared accounts (rule version 9, assets/rules.js and
/// cosign.js): a signing request, pasted (`/transactions/sign`) or by its
/// transaction's id; the shared accounts this computer's wallets are in,
/// one by its id and its changes; an identity's signing rules and the
/// changes they govern. From rule version 10 (assets/proposals.js) a shared
/// account's proposals and a proposal to propose, and one proposal by its id.
/// From rule version 15 (assets/proposalactions.js) a stop of its waiting
/// change, or a recovery, to propose.
pub fn is_rules_page(path: &str) -> bool {
    const FIXED: &[&str] = &[
        "/transactions/sign",
        "/shared",
        "/shared/create",
        "/identity/rules",
        "/identity/rules/cancel",
        "/identity/rules/add",
        "/identity/rules/remove",
        "/identity/recovery",
    ];
    // A shared account's pages, by the part after its id.
    const SHARED: &[&str] = &[
        "",
        "rules",
        "send",
        "cancel",
        "recovery",
        "fund",
        "propose",
        "proposals",
        "propose-stop",
        "propose-recovery",
        "propose-rules",
    ];
    if FIXED.contains(&path) {
        return true;
    }
    if let Some(t) = path.strip_prefix("/transactions/sign/") {
        return hex_of(t, 64);
    }
    if let Some(rest) = path.strip_prefix("/shared/") {
        let (id, page) = rest.split_once('/').unwrap_or((rest, ""));
        return hex_of(id, 64) && SHARED.contains(&page);
    }
    if let Some(id) = path.strip_prefix("/proposal/") {
        return hex_of(id, 64);
    }
    false
}

/// `0x` and `n` hex digits, either case.
fn hex_of(s: &str, n: usize) -> bool {
    s.strip_prefix("0x").is_some_and(|h| h.len() == n && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// At most this many cycles per `GET /api/v1/cycles`.
pub const MAX_CYCLES: u32 = 64;

/// What the server serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// The whole UI of a running node.
    Node,
    /// Only the grant page (`validator grant sign-page`).
    SignPage,
}

/// Everything a request is answered from.
pub struct Ctx {
    /// The node (or the CLI's drafting stand-in, for the sign page).
    pub api: Arc<dyn StatusApi>,
    /// Tokens and sessions.
    pub auth: Auth,
    /// The address actually bound.
    pub bind: SocketAddr,
    /// Whether the bind is off loopback: reads need a session too.
    pub lan: bool,
    /// What is served.
    pub mode: Mode,
    /// A demo over the fake node: the page tags every day after release
    /// night "Example day" (SCORECARD C1).
    pub demo: bool,
    /// The bootstrap list's keeper (Settings › Peers), once `validator run`
    /// or a demo hands one over ([`crate::UiHandle::set_peers`]).
    pub peers: OnceLock<Arc<dyn PeersDesk>>,
    /// The 6529 chain's API, once `validator run` or a demo hands it over
    /// ([`crate::UiHandle::set_chain`]).
    pub chain: OnceLock<Arc<dyn node_api::chain::ChainApi>>,
    /// The signed transactions the node sends at their time
    /// (`/api/v1/chain/id/hold`, [`crate::hold`]): memory only.
    pub holds: Arc<crate::hold::Holds>,
    /// What the page asks the node to remember (`ui/state.json`).
    pub memory: crate::memory::UiMemory,
    /// The data directory, as `--data-dir` names it: the certificate
    /// page's `validator cert export` and `verify cert --full` lines on a
    /// test network, whose data folder is never the default (judges round
    /// 5: a `DIR` placeholder). None for a demo and the grant page.
    pub data_dir: Option<String>,
    /// `run/progress.json`, the validator service's start as it writes it
    /// (the app's Starting screen reads the same file): served as it is by
    /// `GET /api/v1/progress`, so the page shows what the service is doing
    /// while it gets ready (owner, rc.7). None for the grant page.
    pub progress_file: Option<std::path::PathBuf>,
    /// `firewall.json`, where Windows' side of Settings › Access says what
    /// it did with the firewall's rule ([`crate::lan::FIREWALL_FILE`]).
    /// None for the grant page.
    pub firewall_file: Option<std::path::PathBuf>,
}

impl std::fmt::Debug for Ctx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ctx").field("bind", &self.bind).field("lan", &self.lan).field("mode", &self.mode).finish()
    }
}

impl Ctx {
    /// The session cookie's name. Cookies ignore ports, so each server
    /// (a devnet runs several on one machine) names its own.
    pub fn cookie_name(&self) -> String {
        format!("validator_session_{}", self.bind.port())
    }

    /// The origin the page is served from, as a browser names it: the
    /// address it connected to.
    fn origin_of(host: &str) -> String {
        format!("http://{host}")
    }
}

/// Who is asking.
struct Caller {
    /// The session's id, its CSRF token, and whether the app's window
    /// opened it.
    session: Option<(String, String, bool)>,
    /// The CLI's bearer token was given.
    bearer: bool,
}

impl Caller {
    fn known(&self) -> bool {
        self.session.is_some() || self.bearer
    }
}

/// The data directory a session may see: a signed-in caller, a node (not
/// the grant page or a demo), a test network.
fn session_data_dir(ctx: &Ctx, known: bool, network_kind: &str) -> Option<String> {
    (known && ctx.mode == Mode::Node && network_kind == "devnet").then(|| ctx.data_dir.clone()).flatten()
}

/// `GET /api/v1/session`: what the page may do.
#[derive(Debug, Serialize)]
struct SessionInfo<'a> {
    /// A session (or the bearer token) is present.
    authenticated: bool,
    /// The session's CSRF token for `X-CSRF-Token`.
    csrf: Option<&'a str>,
    /// Control commands are allowed.
    admin: bool,
    /// Reads are allowed.
    reads: bool,
    /// The bind is off loopback.
    lan: bool,
    /// This request comes from this computer, as a one-time link for this
    /// computer is checked ([`from_here`]): the page offers that link only
    /// then (0.30).
    here: bool,
    /// The 6529 Validator app's window opened this session (its login
    /// header): the page offers the browser's wallet through the default
    /// browser, since the window has no wallet of its own.
    app: bool,
    /// The app's own release, as its window sent it (rc.10), when this is
    /// the app's session.
    app_release: Option<String>,
    /// `node` or `sign_page`.
    mode: Mode,
    /// The bound address, for the page's settings.
    bind: String,
    /// Off loopback, to a caller that may read: where a browser on this
    /// computer's network opens the page (Settings › Access), as
    /// `IP:port`; none when no private or local address is found
    /// ([`crate::lan::address`]).
    lan_at: Option<String>,
    /// On Windows, off loopback, to a caller that may read: whether Windows
    /// Firewall lets the local network in yet, `open`, `blocked` or
    /// `pending` ([`crate::lan::firewall_at`], rc.27).
    firewall: Option<&'static str>,
    /// A demo over made-up data: later days are tagged "Example day".
    demo: bool,
    /// `mainnet` or `devnet`: the grant page checks the domain's salt
    /// against mainnet's.
    network: String,
    /// The network's chain ID, so the test strip names its test network
    /// on the grant page too, which has no status of its own (subjects
    /// round 3: "local" on a devnet named "closet").
    chain_id: String,
    /// The day of the "You're in the record." moment the holder has seen,
    /// on any browser (UI-SPEC §5.7, "shown once").
    moment_seen: Option<u32>,
    /// Settings' theme, kept by the node (`light`, `dark`; none follows
    /// the device), so the app's window and every browser start in it
    /// (B147).
    theme: Option<String>,
    /// Only a signed-in node page can read the app's language.
    #[serde(skip_serializing_if = "Option::is_none")]
    language: Option<String>,
    /// The holder's names for the keys, by code, on a signed-in node page.
    key_names: Option<std::collections::BTreeMap<String, String>>,
    /// What the 6529 wallet's pages remember of the holder's wallets
    /// (rule version 9), to a signed-in caller; null until a
    /// page sends one, and on the grant page. With two or more identities
    /// here, the first's; `identity_wallets` holds each other's.
    wallets: Option<serde_json::Value>,
    /// Whose `wallets` record it is: the identity's address (0.31.7).
    #[serde(skip_serializing_if = "Option::is_none")]
    wallets_owner: Option<String>,
    /// The same record of each other identity here (the family pack), by
    /// address in lower case; none while none is kept.
    #[serde(skip_serializing_if = "Option::is_none")]
    identity_wallets: Option<std::collections::BTreeMap<String, serde_json::Value>>,
    /// 0.31.7, the family pack: the names of the accounts on this computer,
    /// by address in lower case, to a signed-in caller; none
    /// while none is named.
    #[serde(skip_serializing_if = "Option::is_none")]
    account_names: Option<std::collections::BTreeMap<String, String>>,
    /// The build the page's files are from ([`crate::assets::page_build`]):
    /// a tab whose own build, in its `<html data-build>`, differs was
    /// loaded before an update, and reloads (rc.20).
    page_build: &'static str,
    /// The grant page's account, when its drafting desk names one
    /// (`validator grant sign-page --account`).
    account: Option<String>,
    /// The data directory, only to a signed-in page on a test network:
    /// the commands it prints then run as shown. A mainnet install's
    /// validator finds its own folder, and a path can carry a user name
    /// a screenshot would share.
    data_dir: Option<String>,
}

/// Answers one request.
pub fn handle(ctx: &Ctx, req: &Request) -> Response {
    let Some(host) = req.header("host") else {
        return Response::text(400, "a Host header is required");
    };
    if !crate::host_allowed(host, &ctx.bind) {
        // DNS rebinding: a page on another name reaching this port.
        return Response::text(421, "this server answers only for its own address");
    }
    let now = Instant::now();
    let caller = Caller {
        session: req
            .cookie(&ctx.cookie_name())
            .and_then(|id| ctx.auth.session(id, now).map(|live| (id.to_string(), live.csrf, live.app))),
        bearer: ctx.auth.bearer_ok(req.header("authorization")),
    };
    let get = matches!(req.method.as_str(), "GET" | "HEAD");
    let path = req.path.as_str();
    if let Some(api) = path.strip_prefix("/api/v1/") {
        return api_route(ctx, req, host, &caller, api, now);
    }
    if !get {
        return Response::text(405, "method not allowed").with_header("Allow", "GET, HEAD");
    }
    if path == "/login" {
        return login(ctx, req, now);
    }
    if path == TDH_PAGE {
        return asset_response(req, assets::get("tdh.html").expect("tdh.html is compiled in"));
    }
    if is_page(path) {
        return page_response(req);
    }
    // a page that moved: to its new path, as a 303 that no browser keeps
    if let Some(to) = moved_to(path) {
        return Response::see_other(to);
    }
    if let Some(name) = path.strip_prefix("/assets/") {
        if name != "index.html" {
            if let Some(a) = assets::get(name) {
                return asset_response(req, a);
            }
        }
        return Response::text(404, "no such file");
    }
    if path == "/favicon.ico" {
        return Response::see_other("/assets/app-icon.svg");
    }
    // A page that doesn't exist gets the page itself, with its top bar and
    // a way back, as a 404 (language round 2: the bare words "no such page"
    // with no way back).
    let index = assets::get("index.html").expect("index.html is compiled in");
    Response {
        status: 404,
        content_type: index.content_type,
        headers: vec![("Cache-Control".into(), "no-store".into())],
        body: assets::page().to_vec(),
    }
}

/// The page, stamped with the build its files are from, under a tag of
/// its own: a browser holding an unchanged index.html from the release
/// before gets the new stamp, never a 304 (rc.20).
fn page_response(req: &Request) -> Response {
    let index = assets::get("index.html").expect("index.html is compiled in");
    let tag = assets::page_etag();
    if req.header("if-none-match").is_some_and(|v| v.split(',').any(|t| t.trim() == tag)) {
        let mut r = Response::text(304, "");
        r.headers = vec![("ETag".into(), tag.into()), ("Cache-Control".into(), "no-cache".into())];
        return r;
    }
    Response {
        status: 200,
        content_type: index.content_type,
        headers: vec![("ETag".into(), tag.into()), ("Cache-Control".into(), "no-cache".into())],
        body: assets::page().to_vec(),
    }
}

fn asset_response(req: &Request, a: &'static assets::Asset) -> Response {
    let tag = assets::etag(a);
    if req.header("if-none-match").is_some_and(|v| v.split(',').any(|t| t.trim() == tag)) {
        let mut r = Response::text(304, "");
        r.headers = vec![("ETag".into(), tag.into()), ("Cache-Control".into(), "no-cache".into())];
        return r;
    }
    Response {
        status: 200,
        content_type: a.content_type,
        headers: vec![("ETag".into(), tag.into()), ("Cache-Control".into(), "no-cache".into())],
        body: a.bytes.to_vec(),
    }
}

/// Where a login link leads once it has signed in: `next` when it names
/// one of the page's own paths ([`is_page`]) or How TDH is computed, so a
/// link can open the step it was made for (the app's "Sign in your
/// browser" opens the Authorize step, and its own screens open the page
/// of a tab or of ≡'s list); a page that moved ([`MOVED_PAGES`]) at its new
/// path; anything else is the home page, never another site.
pub fn after_login(mode: Mode, next: Option<&str>) -> &str {
    match (mode, next) {
        (Mode::SignPage, _) => "/grant",
        (Mode::Node, Some(p)) if is_page(p) || p == TDH_PAGE => p,
        (Mode::Node, Some(p)) => moved_to(p).unwrap_or("/"),
        (Mode::Node, None) => "/",
    }
}

/// Whether a request comes from this computer: a connection from loopback,
/// or from the address the page is bound to. A link for this computer opens
/// only from here (B131), and the page offers one only here (session
/// `here`).
fn from_here(ctx: &Ctx, req: &Request) -> bool {
    req.peer.is_some_and(|p| p.ip().is_loopback() || p.ip() == ctx.bind.ip())
}

fn login(ctx: &Ctx, req: &Request, now: Instant) -> Response {
    let home = after_login(ctx.mode, req.query("next"));
    // A link followed from another site is never tried (security review,
    // Low): the holder opens it from the terminal, the tray or the address
    // bar (`none`), never from a page. Browsers send Sec-Fetch-Site on every
    // navigation; a client that sends none (curl) is not a web page.
    if req.header("sec-fetch-site").is_some_and(|v| v.trim().eq_ignore_ascii_case("cross-site")) {
        return Response::see_other(&format!("{home}?login=elsewhere"));
    }
    // The app's window (crates/app) sends the token in a header, so it is in
    // no URL: not in the window's address, its history or any log of URLs.
    // A web page cannot add this header to a navigation, and a cross-site
    // fetch that carries it is preflighted, which this server never grants.
    let header = req.header(LOGIN_HEADER);
    let token = header.or_else(|| req.query("token")).unwrap_or("");
    // A link made for another browser on this computer opens only from it
    // (B131): a connection from loopback, or from the address the page is
    // bound to.
    let here = from_here(ctx, req);
    match ctx.auth.redeem_from(token, now, header.is_some(), here) {
        Redeem::Session(id) => {
            if header.is_some() {
                // In a header, or (Windows: WebView2 takes one extra request
                // header only, rc.10) as ?app= beside the header login.
                if let Some(r) = req.header(APP_RELEASE_HEADER).or_else(|| req.query("app")) {
                    ctx.auth.note_app_release(&id, r);
                }
            }
            Response::see_other(home).with_header(
                "Set-Cookie",
                format!(
                    "{}={id}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
                    ctx.cookie_name(),
                    crate::auth::SESSION_TTL.as_secs()
                ),
            )
        }
        Redeem::Refused => Response::see_other(&format!("{home}?login=refused")),
    }
}

fn api_route(ctx: &Ctx, req: &Request, host: &str, caller: &Caller, api: &str, now: Instant) -> Response {
    let get = matches!(req.method.as_str(), "GET" | "HEAD");
    let post = req.method == "POST";
    let reads = !ctx.lan || caller.known();
    match (api, get, post) {
        // Before any token is sent (crate::identity, B130): open to every
        // caller, on a LAN bind too; it gives nothing away.
        ("identity", true, _) => match req.query("challenge") {
            Some(c) if crate::identity::challenge_ok(c) => {
                Response::json(200, &serde_json::json!({ "proof": crate::identity::proof(ctx.auth.admin_token(), c) }))
            }
            _ => Response::error(400, "challenge: 64 lower-case hex digits"),
        },
        ("session", true, _) => {
            let csrf = caller.session.as_ref().map(|(_, c, _)| c.as_str());
            let status = ctx.api.status();
            let data_dir = session_data_dir(ctx, caller.known(), &status.network.kind);
            // The wallets' records go by their owners: the first identity's
            // in `wallets`, whichever identity is first now.
            // Reading the local dashboard does not open the holder's records
            // or cause a change in their ownership.
            let private = caller.known() && ctx.mode == Mode::Node;
            let mem = if private {
                ctx.memory.own_wallets(&identities_here(&status)).unwrap_or_else(|_| ctx.memory.get())
            } else {
                ctx.memory.get()
            };
            Response::json(
                200,
                &SessionInfo {
                    authenticated: caller.known(),
                    csrf,
                    admin: caller.known(),
                    reads,
                    lan: ctx.lan,
                    here: from_here(ctx, req),
                    app: caller.session.as_ref().is_some_and(|(_, _, app)| *app),
                    app_release: caller.session.as_ref().and_then(|(id, _, _)| ctx.auth.app_release(id)),
                    mode: ctx.mode,
                    bind: ctx.bind.to_string(),
                    lan_at: (ctx.lan && reads).then_some(ctx.bind).and_then(crate::lan::address).map(|a| a.to_string()),
                    firewall: ctx
                        .firewall_file
                        .as_deref()
                        .filter(|_| cfg!(windows) && ctx.lan && reads)
                        .map(|f| crate::lan::firewall_at(f, ctx.bind.port())),
                    demo: ctx.demo,
                    network: status.network.kind,
                    chain_id: status.network.chain_id,
                    moment_seen: mem.moment_seen,
                    theme: mem.theme,
                    language: mem.language.filter(|_| private),
                    key_names: private.then_some(mem.key_names),
                    wallets: mem.wallets.filter(|_| private),
                    wallets_owner: mem.wallets_owner.filter(|_| private),
                    identity_wallets: Some(mem.identity_wallets).filter(|w| private && !w.is_empty()),
                    account_names: Some(mem.account_names).filter(|n| private && !n.is_empty()),
                    page_build: crate::assets::page_build(),
                    account: (ctx.mode == Mode::SignPage).then(|| status.account.map(|a| a.address)).flatten(),
                    data_dir,
                },
            )
        }
        ("session/logout", _, true) => {
            if let Err(r) = admin_check(ctx, req, host, caller) {
                return r;
            }
            if let Some((id, _, _)) = &caller.session {
                ctx.auth.logout(id);
            }
            Response::json(200, &serde_json::json!({ "ok": true })).with_header(
                "Set-Cookie",
                format!("{}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0", ctx.cookie_name()),
            )
        }
        ("session/login-url", _, true) => {
            // A fresh link for another browser: the CLI's bearer token, or a
            // page that may already change everything (a session with its
            // CSRF token and the page's Origin), so a holder never needs a
            // terminal for it (subjects round 2). A link gives no more than
            // the session that asks for it.
            if !caller.bearer {
                if caller.session.is_none() {
                    return Response::error(
                        401,
                        "this needs to log in: run validator open --print, or pass --data-dir with the validator's folder",
                    );
                }
                if let Err(r) = admin_check(ctx, req, host, caller) {
                    return r;
                }
            }
            if ctx.mode != Mode::Node {
                return Response::error(404, "not on the grant page");
            }
            // `{"next": "/setup/authorize"}`: the link opens that page
            // (after_login). Only the page's own paths.
            let next = match login_next(&req.body) {
                Ok(n) => n,
                Err(r) => return r,
            };
            let body = serde_json::from_slice::<serde_json::Value>(&req.body).ok();
            let flag = |k: &str| body.as_ref().is_some_and(|v| v.get(k) == Some(&serde_json::Value::Bool(true)));
            let with_next = |mut url: String| {
                if let Some(p) = &next {
                    url.push_str("&next=");
                    url.push_str(p);
                }
                url
            };
            // `"device": "other"` (0.30): a link for another device on the
            // home network, at the address Settings › Access shows (the page
            // draws its QR code, lib.js qrCode). Made on the press for five
            // minutes, from any address the page answers (auth.rs
            // mint_network); `"day": true` keeps the CLI's day (validator
            // open --print), for the bearer only. With Access off there is
            // none.
            if body.as_ref().and_then(|v| v.get("device")).and_then(serde_json::Value::as_str) == Some("other") {
                if !ctx.lan {
                    return Response::error(409, OTHER_DEVICE_ACCESS_OFF);
                }
                // The address first, so a failed lookup leaves no token.
                let Some(at) = crate::network_address(ctx.lan, &ctx.bind) else {
                    return Response::error(409, OTHER_DEVICE_NO_ADDRESS);
                };
                // A day only for the CLI's token; a page's link is made on
                // the press, for five minutes.
                let day = flag("day") && caller.bearer;
                let token = if day { ctx.auth.mint_login(now) } else { ctx.auth.mint_network(now) };
                return Response::json(200, &serde_json::json!({ "url": with_next(crate::link_at(at, &token)) }));
            }
            // `"local": true`: a link for another browser on this computer,
            // for five minutes (B131: the Authorize step's Copy).
            let token = if flag("local") { ctx.auth.mint_local(now) } else { ctx.auth.mint_login(now) };
            Response::json(200, &serde_json::json!({ "url": with_next(crate::login_url(&ctx.bind, &token)) }))
        }
        ("ui", _, true) => ui_memory(ctx, req, host, caller),
        ("control", _, true) => control(ctx, req, host, caller),
        ("peers", true, _) => {
            if !reads {
                return Response::error(401, login_first(ctx));
            }
            match ctx.peers.get().filter(|_| ctx.mode == Mode::Node) {
                Some(desk) => {
                    let mut v = desk.view();
                    if !caller.known() {
                        crate::peers::redact(&mut v);
                    }
                    Response::json(200, &v)
                }
                None => Response::error(404, "this server keeps no list of peers"),
            }
        }
        ("peers", _, true) => peers_change(ctx, req, host, caller),
        (r, _, _) if crate::chain_routes::is_chain(r) => crate::chain_routes::route(
            ctx,
            req,
            r,
            get,
            post,
            reads,
            caller.known(),
            || admin_check(ctx, req, host, caller),
            || own_check(ctx, req, caller),
        ),
        (_, true, _) => {
            if !reads {
                return Response::error(401, login_first(ctx));
            }
            read(ctx, req, api, caller.known())
        }
        (_, false, _) => Response::error(405, "method not allowed"),
    }
}

/// `POST /api/v1/session/login-url` for another device with Access off.
pub const OTHER_DEVICE_ACCESS_OFF: &str =
    "Another device opens this page only with Access on. Turn it on in Settings, under Access.";
/// The same, with Access on but no home-network address found.
pub const OTHER_DEVICE_NO_ADDRESS: &str =
    "This computer has no address on a home network for another device to open. Check that it's connected to one.";

/// The page a new login link should open, from `POST
/// /api/v1/session/login-url`'s body: none for an empty body or one without
/// `next` (the CLI's `validator open`); the new path of a page that moved
/// ([`MOVED_PAGES`]); a 400 for a `next` that isn't one of the page's paths.
fn login_next(body: &[u8]) -> Result<Option<String>, Response> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    let v: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| Response::error(400, &format!("not JSON: {e}")))?;
    match v.get("next") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(p)) if is_page(p) => Ok(Some(p.clone())),
        Some(serde_json::Value::String(p)) if moved_to(p).is_some() => Ok(moved_to(p).map(String::from)),
        Some(_) => Err(Response::error(400, "next must be one of the page's paths, such as /setup/authorize")),
    }
}

/// The 401's words: the link that opens this server signed in. The sign
/// page has its own, printed by `validator grant sign-page` (truth round 3:
/// it sent the holder to the link `validator run` printed).
pub(crate) fn login_first(ctx: &Ctx) -> &'static str {
    match ctx.mode {
        Mode::Node => "log in first: open the link that validator run printed",
        Mode::SignPage => "log in first: open the whole link that validator grant sign-page printed, with its ?token=",
    }
}

/// Checks a control request: the bearer token, or a session with its CSRF
/// token and the page's own `Origin`, and a JSON body.
fn admin_check(ctx: &Ctx, req: &Request, host: &str, caller: &Caller) -> Result<(), Response> {
    if caller.bearer {
        return Ok(());
    }
    let Some((_, csrf, _)) = &caller.session else {
        return Err(Response::error(401, login_first(ctx)));
    };
    let given = req.header("x-csrf-token").unwrap_or("");
    if !crate::auth::same(given, csrf) {
        return Err(Response::error(403, "This page's session ended. Reload the page."));
    }
    if req.header("origin") != Some(Ctx::origin_of(host).as_str()) {
        return Err(Response::error(403, "the request must come from this page"));
    }
    Ok(())
}

/// A read only the node's own app makes (the document routes' reads): the
/// CLI's token, or the page's session with its CSRF token. A GET carries no
/// Origin; no other page can send the token, and no other program on this
/// computer has it.
fn own_check(ctx: &Ctx, req: &Request, caller: &Caller) -> Result<(), Response> {
    if caller.bearer {
        return Ok(());
    }
    let Some((_, csrf, _)) = &caller.session else {
        return Err(Response::error(401, login_first(ctx)));
    };
    if !crate::auth::same(req.header("x-csrf-token").unwrap_or(""), csrf) {
        return Err(Response::error(403, "This page's session ended. Reload the page."));
    }
    Ok(())
}

fn control(ctx: &Ctx, req: &Request, host: &str, caller: &Caller) -> Response {
    if let Err(r) = admin_check(ctx, req, host, caller) {
        return r;
    }
    if !req.header("content-type").is_some_and(|c| c.to_ascii_lowercase().starts_with("application/json")) {
        return Response::error(415, "send the command as application/json");
    }
    let command: ControlCommand = match serde_json::from_slice(&req.body) {
        Ok(c) => c,
        Err(e) => return Response::error(400, &format!("not a control command: {e}")),
    };
    // The app alone asks the updater to go back, with the admin token: never
    // a page's session, whatever its CSRF token and Origin.
    if matches!(command, ControlCommand::GoBackByUpdater { .. }) && !caller.bearer {
        return Response::error(403, "only the app asks the updater to go back");
    }
    if ctx.mode == Mode::SignPage
        && !matches!(
            command,
            ControlCommand::DraftGrant { .. } | ControlCommand::SubmitGrant { .. } | ControlCommand::KeyCode { .. }
        )
    {
        return Response::error(403, "the grant page only drafts and submits grants");
    }
    match ctx.api.control(command) {
        Ok(reply) => Response::json(200, &reply),
        Err(ControlError::Invalid(m)) => Response::error(400, &m),
        Err(ControlError::Refused(m)) => Response::error(409, &m),
        Err(ControlError::NotYet(what)) => Response::error(501, &format!("not yet: {what}")),
    }
}

/// `POST /api/v1/ui`: `{"moment_seen": day}`, `{"theme": "light" |
/// "dark" | "device"}`, `{"language": "auto" | "de-DE" | ...}` or
/// `{"key_name": {"code": "9f3a2c71",
/// "name": "Office PC"}}` (a null or blank name forgets it; rc.20) or
/// `{"wallets": {"wallets": [...]}}` (the 6529 wallet's record, rule
/// version 9; null forgets it), what the page asks the node to remember,
/// checked as a control command is.
fn ui_memory(ctx: &Ctx, req: &Request, host: &str, caller: &Caller) -> Response {
    if let Err(r) = admin_check(ctx, req, host, caller) {
        return r;
    }
    if !req.header("content-type").is_some_and(|c| c.to_ascii_lowercase().starts_with("application/json")) {
        return Response::error(415, "send it as application/json");
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Change {
        #[serde(default)]
        moment_seen: Option<u32>,
        #[serde(default)]
        theme: Option<String>,
        #[serde(default)]
        language: Option<String>,
        #[serde(default)]
        key_name: Option<KeyName>,
        /// Present (`Some`), the record or null; absent, `None`.
        #[serde(default, deserialize_with = "present")]
        wallets: Option<Option<serde_json::Value>>,
        /// Whose `wallets` they are, with two or more identities here: an
        /// identity of this computer's other than the first. None, or the
        /// first: the first's.
        #[serde(default)]
        identity: Option<String>,
        #[serde(default)]
        account_name: Option<AccountName>,
    }
    fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Option<serde_json::Value>>, D::Error> {
        <Option<serde_json::Value> as serde::Deserialize>::deserialize(d).map(Some)
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct KeyName {
        code: String,
        #[serde(default)]
        name: Option<String>,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AccountName {
        address: String,
        #[serde(default)]
        name: Option<String>,
    }
    let Ok(c) = serde_json::from_slice::<Change>(&req.body) else {
        return Response::error(400, "send {\"moment_seen\": day} or {\"theme\": \"light\"}");
    };
    if let Some(w) = c.wallets {
        if ctx.mode != Mode::Node {
            return Response::error(404, "the grant page keeps no wallets");
        }
        // The family pack: another identity's record is its own, kept
        // apart from the first's, which a release before 0.31.7 reads. The
        // records go by their owners first, so a record lands with the
        // identity it names whichever identity is first now.
        let here = identities_here(&ctx.api.status());
        let other = match wallets_owner(&here, c.identity.as_deref()) {
            Ok(o) => o,
            Err(why) => return Response::error(400, why),
        };
        if let Err(crate::memory::WalletsError::Io(e)) = ctx.memory.own_wallets(&here) {
            return Response::error(500, &format!("not kept: {e}"));
        }
        let kept = match (&other, here.first()) {
            (Some(id), _) => ctx.memory.set_identity_wallets(id, w),
            (None, Some(first)) => ctx.memory.set_wallets_of(&first.address, w),
            (None, None) => ctx.memory.set_wallets(w),
        };
        return match kept {
            Ok(s) => Response::json(200, &s),
            Err(crate::memory::WalletsError::Invalid(why)) => Response::error(400, why),
            Err(crate::memory::WalletsError::Io(e)) => Response::error(500, &format!("not kept: {e}")),
        };
    }
    let named = |r: Result<crate::memory::UiState, crate::memory::NameError>| match r {
        Ok(s) => Response::json(200, &s),
        Err(crate::memory::NameError::Invalid(why)) => Response::error(400, why),
        Err(crate::memory::NameError::Full) => Response::error(409, "too many names: forget one first"),
        Err(crate::memory::NameError::Io(e)) => Response::error(500, &format!("not kept: {e}")),
    };
    if c.key_name.is_some() || c.account_name.is_some() {
        if ctx.mode != Mode::Node {
            return Response::error(404, "the grant page keeps no names");
        }
        if let Some(k) = c.key_name {
            return named(ctx.memory.set_key_name(&k.code, k.name.as_deref()));
        }
        // 0.31.7: the name an account goes by on this computer.
        if let Some(a) = c.account_name {
            return named(ctx.memory.set_account_name(&a.address, a.name.as_deref()));
        }
    }
    if let Some(tag) = c.language.as_deref() {
        if ctx.mode != Mode::Node {
            return Response::error(404, "the grant page keeps no preferences");
        }
        let language = match tag {
            "auto" => None,
            t if assets::get(&format!("languages/{t}.json")).is_some() => Some(t),
            _ => return Response::error(400, "choose a supported language"),
        };
        return match ctx.memory.set_language(language) {
            Ok(_) => Response::json(200, &serde_json::json!({ "language": language })),
            Err(_) => Response::error(500, "could not save your language"),
        };
    }
    if let Some(t) = c.theme.as_deref() {
        let theme = match t {
            "light" | "dark" => Some(t),
            "device" => None,
            _ => return Response::error(400, "theme: light, dark or device"),
        };
        return match ctx.memory.set_theme(theme) {
            Ok(s) => Response::json(200, &s),
            Err(e) => Response::error(500, &format!("not kept: {e}")),
        };
    }
    let Some(day) = c.moment_seen else {
        return Response::error(400, "send {\"moment_seen\": day} or {\"theme\": \"light\"}");
    };
    // Never a day the node hasn't reached.
    if day > ctx.api.status().today {
        return Response::error(400, "that day hasn't come yet");
    }
    match ctx.memory.set_moment_seen(day) {
        Ok(s) => Response::json(200, &s),
        Err(e) => Response::error(500, &format!("not kept: {e}")),
    }
}

/// Whose wallets' record a `POST /api/v1/ui` keeps, with the identities
/// this computer signs for ([`identities_here`], the first the first
/// identity; one with one): `Ok(None)` for the first's (no `identity`, or
/// any wallet of the first), `Ok(Some(address))` for another identity's,
/// by its address in lower case.
///
/// # Errors
///
/// An `identity` that isn't one this computer signs for.
fn wallets_owner(here: &[crate::memory::IdentityHere], identity: Option<&str>) -> Result<Option<String>, &'static str> {
    let Some(id) = identity else { return Ok(None) };
    match here.iter().position(|i| i.holds(id)) {
        Some(0) => Ok(None),
        Some(i) => Ok(Some(here[i].address.clone())),
        None => Err("identity: not one this computer signs for"),
    }
}

/// The identities this computer signs for, the first first: the status's
/// list with two or more, else its one identity (`account`); none before
/// the node knows it.
fn identities_here(status: &StatusSnapshot) -> Vec<crate::memory::IdentityHere> {
    let one = |a: &node_api::status::AccountView| crate::memory::IdentityHere::new(&a.address, &a.wallets);
    if status.accounts.is_empty() {
        status.account.iter().map(one).collect()
    } else {
        status.accounts.iter().map(one).collect()
    }
}

/// `POST /api/v1/peers`: one change to the bootstrap list, checked as a
/// control command is.
fn peers_change(ctx: &Ctx, req: &Request, host: &str, caller: &Caller) -> Response {
    if let Err(r) = admin_check(ctx, req, host, caller) {
        return r;
    }
    if !req.header("content-type").is_some_and(|c| c.to_ascii_lowercase().starts_with("application/json")) {
        return Response::error(415, "send the change as application/json");
    }
    let Some(desk) = ctx.peers.get().filter(|_| ctx.mode == Mode::Node) else {
        return Response::error(404, "this server keeps no list of peers");
    };
    let change: PeerChange = match serde_json::from_slice(&req.body) {
        Ok(c) => c,
        Err(_) => return Response::error(400, crate::peers::words::ONE_CHANGE),
    };
    match desk.change(&change) {
        Ok(reply) => Response::json(200, &reply),
        Err(ControlError::Invalid(m)) => Response::error(400, &m),
        Err(ControlError::Refused(m)) => Response::error(409, &m),
        Err(ControlError::NotYet(what)) => Response::error(501, &format!("not yet: {what}")),
    }
}

/// The most `run/progress.json` may hold: its 40 events of 200 characters
/// and its steps are far under it.
const MAX_PROGRESS: u64 = 256 * 1024;

/// `GET /api/v1/progress`: `run/progress.json` as the service wrote it,
/// checked to be JSON; `null` while there is none (an older service, or
/// one that stopped cleanly), so the page's poll is no console error. It
/// holds no address of any kind (its writer's rule), so it is read as the
/// status is.
fn progress(file: Option<&std::path::Path>) -> Response {
    let small = |p: &std::path::Path| std::fs::metadata(p).map(|m| m.len() <= MAX_PROGRESS).unwrap_or(false);
    let read = file.filter(|p| small(p)).and_then(|p| std::fs::read(p).ok());
    let v = read.and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok()).unwrap_or(serde_json::Value::Null);
    Response::json(200, &v)
}

fn read(ctx: &Ctx, req: &Request, api: &str, private: bool) -> Response {
    let api_ = &ctx.api;
    // The grant page's stand-in for a node answers only for keys, the
    // machine and accounts.
    if ctx.mode == Mode::SignPage && api != "keys" && api != "setup" && !api.starts_with("account/") {
        return Response::error(404, "not on the grant page");
    }
    match api {
        "status" => Response::json(200, &redacted_status(api_.status(), private)),
        "setup" => match api_.setup() {
            Some(v) => Response::json(200, &redacted_setup(v, private)),
            None => Response::error(404, "this node does not detect its machine"),
        },
        "cycles" => {
            let parse = |k: &str| req.query(k).map(|v| v.parse::<u32>().map_err(|_| k.to_string())).transpose();
            let (from, to) = match (parse("from"), parse("to")) {
                (Ok(f), Ok(t)) => (f, t),
                (Err(k), _) | (_, Err(k)) => return Response::error(400, &format!("{k} must be a cycle number")),
            };
            let to = match to {
                Some(t) => t,
                None => api_.status().today,
            };
            let from = from.unwrap_or_else(|| to.saturating_sub(MAX_CYCLES - 1));
            if from > to || to - from >= MAX_CYCLES {
                return Response::error(400, &format!("from must be at most to, and at most {MAX_CYCLES} cycles"));
            }
            Response::json(200, &api_.cycles(from, to))
        }
        "keys" => Response::json(200, &redacted_keys(api_.keys(), private)),
        "network" => Response::json(200, &redacted_network(api_.network(), private)),
        "alerts" => {
            let mut alerts = api_.alerts();
            if !private {
                redact_alerts(&mut alerts);
            }
            Response::json(200, &alerts)
        }
        "progress" => progress(ctx.progress_file.as_deref()),
        // The Tor speed test (rc.13, node_api::torspeed): timings and the
        // kind of way into Tor only, read as the status is; starting and
        // stopping it are control commands.
        "tor_speed" => Response::json(200, &api_.tor_speed()),
        // The Tor report (node_api::diagnose), made now: cleaned of every
        // address and bridge line, for the holder to copy.
        "diagnose/tor" => match api_.diagnose_tor() {
            Some(mut r) => {
                if !private {
                    redact_report(&mut r, &api_.status().tor.state);
                }
                Response::json(200, &r)
            }
            None => Response::error(404, "this node makes no Tor report"),
        },
        // The releases offered to this build, with their full notes, each
        // checked against the signed list as it was read
        // (docs/releases-feed.md section 9).
        "releases" => match api_.releases() {
            Some(r) => Response::json(200, &r),
            None => Response::error(404, "this node keeps no release list"),
        },
        _ => {
            if let Some(address) = api.strip_prefix("account/") {
                let ok = address.len() == 42
                    && address.starts_with("0x")
                    && address[2..].bytes().all(|b| b.is_ascii_hexdigit());
                if !ok {
                    return Response::error(400, "the address must be 0x and 40 hex digits");
                }
                // `?missing=null`: the page's own ask, answered 200 `null`
                // when nothing is known, so a wallet the node can't place
                // is no console error on release night (judge round 1).
                return match api_.account(&address.to_ascii_lowercase()) {
                    Some(mut v) => {
                        if !private {
                            redact_account_grants(&mut v);
                        }
                        Response::json(200, &v)
                    }
                    None if req.query("missing") == Some("null") => Response::json(200, &serde_json::Value::Null),
                    None => Response::error(404, "nothing known of that address yet"),
                };
            }
            if let Some(day) = api.strip_prefix("cycles/") {
                let Ok(day) = day.parse::<u32>() else {
                    return Response::error(400, "the cycle must be a number");
                };
                return match api_.cycle(day) {
                    Some(d) => Response::json(200, &d),
                    None => Response::error(404, "no record of that cycle"),
                };
            }
            if let Some(day) = api.strip_prefix("certificates/") {
                let Ok(day) = day.parse::<u32>() else {
                    return Response::error(400, "the cycle must be a number");
                };
                if req.query("format") == Some("ce") {
                    return match api_.certificate_ce(day) {
                        Some(bytes) => Response {
                            status: 200,
                            content_type: "application/octet-stream",
                            headers: vec![
                                ("Cache-Control".into(), "no-store".into()),
                                (
                                    "Content-Disposition".into(),
                                    format!("attachment; filename=\"certificate-{day}.ce\""),
                                ),
                            ],
                            body: bytes,
                        },
                        None => Response::error(404, "no certificate of that cycle"),
                    };
                }
                return match api_.cycle(day) {
                    Some(d) => {
                        let mut v: Vec<_> = d.record.certificate.into_iter().collect();
                        v.extend(d.record.other_roots);
                        Response::json(200, &v)
                    }
                    None => Response::error(404, "no record of that cycle"),
                };
            }
            Response::error(404, "no such route")
        }
    }
}

/// A configured server as `scheme://host[:port]`, with its `name=` kept:
/// a URL's path, query and user part can carry an access key.
fn server_origin(entry: &str) -> String {
    let (name, url) = match entry.split_once('=') {
        Some((n, u)) if !n.contains("://") => (Some(n), u),
        _ => (None, entry),
    };
    let (scheme, rest) = url.split_once("://").unwrap_or(("", url));
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let origin = if scheme.is_empty() { host.to_string() } else { format!("{scheme}://{host}") };
    match name {
        Some(n) => format!("{n}={origin}"),
        None => origin,
    }
}

/// The setup a caller that is not logged in may read: the configured
/// servers' and own node's origins only (security re-review N3).
fn redacted_setup(mut v: SetupView, private: bool) -> SetupView {
    if !private {
        v.settings.iter_mut().chain(v.settings_saved.iter_mut()).for_each(redact_settings);
        // A path can name the operator's account.
        v.places = None;
    }
    v
}

fn redact_settings(s: &mut node_api::status::SettingsView) {
    s.servers = s.servers.iter().map(|x| server_origin(x)).collect();
    s.own_node = s.own_node.as_deref().map(server_origin);
    s.own_node_beacon = s.own_node_beacon.as_deref().map(server_origin);
    s.server_list.iter_mut().for_each(|e| e.url = server_origin(&e.url));
    // The country stays with the holder (D126).
    s.country = None;
    // A bridge line's start can hold a bridge's address (B139).
    s.bad_bridges.clear();
    // The way out of this network (rc.13): the holder's.
    s.tor_proxy = None;
}

/// The network view a caller that is not logged in reads (B96): who takes
/// part, as every validator's reports and certificates say it, without the
/// peers this node is connected to or how. Signature times, its own
/// included, are public: a vote goes out right after it is signed (D161).
fn redacted_network(mut v: NetworkView, private: bool) -> NetworkView {
    if !private {
        v.connections.clear();
        for k in v.members.iter_mut().flat_map(|m| &mut m.accounts).flat_map(|a| &mut a.machines) {
            k.link = None;
        }
    }
    v
}

// Keep public key standing and published votes. Local labels, import times
// and the peer that contacted this machine belong to the holder.
fn redact_key(k: &mut KeyView) {
    k.key.label = None;
    k.key.created_unix = 0;
    k.key.account = None;
    if let Some(other) = &mut k.elsewhere {
        other.peer_id = None;
    }
}

// Keep signed authorizations without the local publication history.
fn public_grant(g: &mut GrantView) -> bool {
    g.seen_by = None;
    g.received_unix = None;
    g.keys_when_held = None;
    g.accounts_when_held = None;
    g.state != "DRAFT" && g.grant_hash.is_some()
}

fn redact_account_grants(a: &mut node_api::status::AccountView) {
    for grant in [&mut a.latest_grant, &mut a.account_grant] {
        if grant.as_mut().is_some_and(|g| !public_grant(g)) {
            *grant = None;
        }
    }
}

fn redacted_keys(mut v: KeysView, private: bool) -> KeysView {
    if !private {
        v.keys.iter_mut().for_each(redact_key);
        v.grants.retain_mut(public_grant);
        for k in &mut v.account_keys {
            k.link_place = None;
        }
    }
    v
}

// The page can still show the alert by code, severity and day. Its free
// text and list of subjects can include the holder's details.
fn redact_alerts(alerts: &mut [Alert]) {
    for a in alerts {
        a.keys.clear();
        a.message.clear();
    }
}

// A local reader may copy the overall Tor state without the full machine
// diagnostics. Use the same summary for automatic and requested reports.
fn redact_report(report: &mut TorReport, state: &str) {
    report.text = match state {
        "OFF" => "Tor is off.",
        "BOOTSTRAPPING" => "Tor is connecting.",
        "READY" => "Tor is connected.",
        "BLOCKED" => "Tor could not connect.",
        _ => "Tor status unavailable.",
    }
    .into();
}

fn redacted_status(mut s: StatusSnapshot, private: bool) -> StatusSnapshot {
    if !private {
        s.name = None;
        s.keys.iter_mut().for_each(redact_key);
        s.account.iter_mut().chain(&mut s.accounts).for_each(redact_account_grants);
        redact_alerts(&mut s.alerts);
        if let Some(report) = &mut s.tor.report {
            redact_report(report, &s.tor.state);
        }
        // A path can carry a user name, and a page that can only look has
        // no command to type (as SessionInfo::data_dir).
        s.cli_data_dir = None;
        // The country only when the reports carry it anyway (D126).
        if let Some(l) = s.location.as_mut().filter(|l| !l.country_published) {
            l.country = None;
        }
        // The proxy's address, the computer's or the holder's (rc.13): that
        // one is in use stays (tor.proxy), where it is goes.
        s.tor.proxy_url = None;
        s.tor.system_proxy = None;
        // Whether the Mac asks for a password after a restart, and its
        // battery: the holder's (rc.27).
        s.power = None;
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The family pack: a wallets' record is the first identity's without an
    /// identity or with the first's, another identity's with its own, and
    /// refused for one this computer doesn't sign for.
    #[test]
    fn a_wallets_record_is_the_identity_it_names() {
        let view = |a: &str, more: &[&str]| -> node_api::status::AccountView {
            let wallets: Vec<&str> = std::iter::once(a).chain(more.iter().copied()).collect();
            serde_json::from_value(serde_json::json!({
                "address": a, "wallets": wallets, "tdh": null, "tdh_source": "none",
                "is_contract": false, "delegate_only": false
            }))
            .expect("an account view")
        };
        let first = "0x00000000000000000000000000000000000000e1";
        let second = "0x00000000000000000000000000000000000000E2";
        let seconds_other = "0x00000000000000000000000000000000000000f2";
        let mut status = crate::fake::FakeNode::new(crate::fake::Scenario::Final).status();
        status.accounts = vec![view(first, &[]), view(second, &[seconds_other])];
        let here = identities_here(&status);
        assert_eq!(here.iter().map(|i| i.address.as_str()).collect::<Vec<_>>(), [first, &second.to_ascii_lowercase()]);
        assert_eq!(wallets_owner(&here, None), Ok(None));
        assert_eq!(wallets_owner(&here, Some(first)), Ok(None));
        assert_eq!(wallets_owner(&here, Some(second)), Ok(Some(second.to_ascii_lowercase())));
        assert_eq!(
            wallets_owner(&here, Some(seconds_other)),
            Ok(Some(second.to_ascii_lowercase())),
            "any wallet of it"
        );
        assert!(wallets_owner(&here, Some("0x00000000000000000000000000000000000000e3")).is_err());
        // one identity here (no list): its own account, the first
        status.accounts.clear();
        status.account = Some(view(first, &[]));
        let one = identities_here(&status);
        assert_eq!(wallets_owner(&one, None), Ok(None));
        assert_eq!(wallets_owner(&one, Some(first)), Ok(None));
        assert!(wallets_owner(&one, Some(second)).is_err());
        // before the node knows its identity: only no identity
        status.account = None;
        assert!(identities_here(&status).is_empty());
        assert_eq!(wallets_owner(&[], None), Ok(None));
        assert!(wallets_owner(&[], Some(first)).is_err());
    }

    /// 6529 AI's providers: each screen and a change's own page load the
    /// page, and nothing else under /providers does.
    #[test]
    fn the_provider_screens_are_pages() {
        let id = format!("0x{}", "7e".repeat(32));
        for p in ["/providers/register", "/providers/listing", "/providers/keys", "/providers/keys/post"] {
            assert!(is_page(p), "{p}");
        }
        assert!(is_page(&format!("/providers/tx/{id}")));
        let longer = format!("/providers/tx/{id}/x");
        for p in ["/providers", "/providers/tx/0x7e", "/providers/keys/x", longer.as_str()] {
            assert!(!is_page(p), "{p}");
        }
    }

    /// 6529 AI's model list: each screen and a change's own page load the
    /// page, and nothing else under /models does.
    #[test]
    fn the_model_list_screens_are_pages() {
        let id = format!("0x{}", "7e".repeat(32));
        for p in ["/models/list", "/models/withdraw"] {
            assert!(is_page(p), "{p}");
        }
        assert!(is_page(&format!("/models/tx/{id}")));
        let longer = format!("/models/tx/{id}/x");
        for p in ["/models", "/models/tx/0x7e", "/models/list/x", longer.as_str()] {
            assert!(!is_page(p), "{p}");
        }
    }

    /// The Transactions page's own screens, an identity's apps and devices,
    /// and provenance notes each load the page, and nothing deeper under
    /// them does.
    #[test]
    fn the_transactions_screens_are_pages() {
        let screens = [
            "/transactions/send",
            "/transactions/history",
            "/transactions/waiting",
            "/transactions/awards",
            "/transactions/cancel",
            "/identity/devices",
            "/notes",
            "/notes/correct",
        ];
        for p in screens {
            assert!(is_page(p), "{p}");
            assert!(!is_page(&format!("{p}/x")), "{p}/x");
        }
        for p in ["/transactions/x", "/notes/x", "/identity/devices/0x7e"] {
            assert!(!is_page(p), "{p}");
        }
    }

    /// A page that moved: its old path is no page and sends the browser on
    /// with a 303 to the new one, and a login link for the old path opens
    /// the new one, whether the link names it or the app asks for one.
    /// Give proxy TDH was at `/identity/tdh/lend`.
    #[test]
    fn a_moved_page_opens_at_its_new_path() {
        assert_eq!(MOVED_PAGES.to_vec(), vec![("/identity/tdh/lend", "/identity/tdh/proxy")]);
        let ctx = page_at("127.0.0.1:41234");
        let here = ("127.0.0.1:41234", "127.0.0.1:50000");
        let cli = [("authorization", format!("Bearer {}", ctx.auth.admin_token()))];
        let browser = [("sec-fetch-site", "none".to_string())];
        let opens = |r: &Response| (r.status, header(r, "location").map(str::to_string));
        for &(old, new) in MOVED_PAGES {
            assert!(!is_page(old) && is_page(new), "{old} -> {new}");
            assert_eq!(moved_to(old), Some(new));
            // a bookmark or a typed address: the old path sends it on
            assert_eq!(opens(&ask(&ctx, old, here, &[], "")), (303, Some(new.to_string())), "{old}");
            assert_eq!(ask(&ctx, new, here, &[], "").status, 200, "{new}");
            // a login link made for the old path signs in at the new one
            assert_eq!(after_login(Mode::Node, Some(old)), new);
            let token = ctx.auth.mint_login(Instant::now());
            let r = ask(&ctx, &format!("/login?token={token}&next={old}"), here, &browser, "");
            assert_eq!(opens(&r), (303, Some(new.to_string())), "/login?next={old}");
            assert!(header(&r, "set-cookie").is_some(), "signed in");
            // the app asks for a link to the old path: it gets one to the new
            let v = json(&ask(&ctx, MINT, here, &cli, &format!(r#"{{"next":"{old}"}}"#)));
            let url = v["url"].as_str().unwrap();
            assert!(url.ends_with(&format!("&next={new}")), "{url}");
        }
        // nothing else is sent on
        assert_eq!(ask(&ctx, "/identity/tdh/give", here, &[], "").status, 404);
        assert_eq!(after_login(Mode::Node, Some("/identity/tdh/give")), "/");
        assert_eq!(moved_to("/identity/tdh/proxy"), None);
    }

    /// Rule version 9's pages: a signing request, pasted or by its id; the
    /// shared accounts and one by its id with its changes; an identity's
    /// signing rules. Nothing else under them is a page.
    #[test]
    fn the_signing_rules_pages_and_only_those() {
        let id = format!("0x{}", "ab".repeat(32));
        for p in [
            "/transactions/sign".to_string(),
            format!("/transactions/sign/{id}"),
            "/shared".into(),
            "/shared/create".into(),
            format!("/shared/{id}"),
            format!("/shared/{id}/rules"),
            format!("/shared/{id}/send"),
            format!("/shared/{id}/cancel"),
            format!("/shared/{id}/recovery"),
            format!("/shared/{id}/fund"),
            // rule version 10: proposals
            format!("/shared/{id}/propose"),
            format!("/shared/{id}/proposals"),
            // rule version 15: a stop or a recovery to propose
            format!("/shared/{id}/propose-stop"),
            format!("/shared/{id}/propose-recovery"),
            // a change of the shared wallet's rules to propose
            format!("/shared/{id}/propose-rules"),
            format!("/proposal/{id}"),
            "/identity/rules".into(),
            "/identity/rules/cancel".into(),
            "/identity/rules/add".into(),
            "/identity/rules/remove".into(),
            "/identity/recovery".into(),
        ] {
            assert!(is_page(&p), "{p}");
        }
        for p in [
            "/transactions/sign/0x12".to_string(),
            format!("/transactions/sign/{id}/x"),
            "/shared/0x12".into(),
            format!("/shared/{id}/other"),
            format!("/shared/{id}/rules/x"),
            format!("/shared/{id}/propose-stop/x"),
            format!("/shared/{id}/propose-other"),
            "/shared/".into(),
            "/identity/rules/x".into(),
            "/proposal/0x12".into(),
            format!("/proposal/{id}/x"),
            "/proposal".into(),
        ] {
            assert!(!is_page(&p), "{p}");
        }
    }

    /// The NFT market's pages (market.js routeOf): the three without an ID,
    /// a listing or a change by its 64-digit ID, and an NFT to sell by its
    /// work, class (at most 3 digits) and serial (at most 20).
    #[test]
    fn the_market_pages_are_served_by_their_ids() {
        let id = format!("0x{}", "93".repeat(32));
        for p in ["/market", "/market/sell", "/market/buy"] {
            assert!(is_page(p), "{p}");
        }
        for prefix in ["/market/buy/", "/market/cancel/", "/market/tx/"] {
            assert!(is_page(&format!("{prefix}{id}")), "{prefix}");
            assert!(!is_page(&format!("{prefix}0x93")), "{prefix}: a short ID");
        }
        assert!(is_page(&format!("/market/sell/{id}/1/7")));
        assert!(is_page(&format!("/market/sell/{id}/255/18446744073709551615")));
        let bad = [
            format!("/market/sell/{id}/1"),
            format!("/market/sell/{id}/1000/7"),
            format!("/market/sell/{id}/1/123456789012345678901"),
            format!("/market/sell/{id}/x/7"),
            "/market/sell/0x93/1/7".to_string(),
            "/market/orders".to_string(),
        ];
        for p in bad {
            assert!(!is_page(&p), "{p}");
        }
    }

    /// The money pages: rule version 11's escrow's, Claim and the fee
    /// sponsors', and rule version 18's batch payment, each fixed page by
    /// name, and an escrow's or a sponsorship's own pages by its 64-digit
    /// ID and an action.
    #[test]
    fn the_money_pages_are_served() {
        let id = format!("0x{}", "ab".repeat(32));
        for p in ["/escrow", "/escrow/new", "/escrow/prize", "/claim", "/sponsor", "/sponsor/new", "/pay"] {
            assert!(is_page(p), "{p}");
        }
        for a in ["", "/fund", "/release", "/refund", "/cancel"] {
            assert!(is_page(&format!("/escrow/{id}{a}")), "escrow {a}");
        }
        assert!(is_page(&format!("/sponsor/{id}")));
        assert!(is_page(&format!("/sponsor/{id}/end")));
        for p in ["/escrow/0x12", "/sponsor/0x12", "/claim/x", "/pay/x"] {
            assert!(!is_page(p), "{p}");
        }
        assert!(!is_page(&format!("/escrow/{id}/pay")));
        assert!(!is_page(&format!("/sponsor/{id}/fund")));
    }

    #[test]
    fn local_views_keep_the_same_public_status() {
        let fake = crate::fake::FakeNode::new(crate::fake::Scenario::Final);
        let mut keys = fake.keys();
        let mut draft = keys.grants[0].clone();
        draft.state = "DRAFT".into();
        draft.grant_hash = None;
        keys.grants.push(draft.clone());
        keys.account_keys
            .push(node_api::status::AccountKeyView { link_place: Some("Example site".into()), ..Default::default() });
        assert_eq!(redacted_keys(keys.clone(), true), keys);
        let view = redacted_keys(keys.clone(), false);
        assert_eq!(view.keys[0].standing, keys.keys[0].standing);
        assert_eq!(view.keys[0].key.key_id, keys.keys[0].key.key_id);
        assert_eq!(view.keys[0].key.label, None);
        assert_eq!(view.keys[0].key.created_unix, 0);
        assert_eq!(view.keys[0].key.account, None);
        assert_eq!(view.grants.len(), 1);
        assert_eq!(view.grants[0].grant_hash, keys.grants[0].grant_hash);
        assert_eq!((view.grants[0].received_unix, view.grants[0].seen_by), (None, None));
        assert_eq!(view.account_keys.last().unwrap().link_place, None);

        let mut s = fake.status();
        let account = s.account.as_mut().unwrap();
        account.latest_grant = Some(draft);
        account.account_grant = Some(keys.grants[0].clone());
        s.alerts = crate::fake::FakeNode::new(crate::fake::Scenario::Alerts).alerts();
        s.alerts[0].keys.push(node_api::types::AlertKey { key_id: "sample".into(), wallet: "example".into() });
        s.tor.state = "BLOCKED".into();
        s.tor.report = Some(TorReport { made_unix: 1, automatic: true, text: "Machine details".into() });
        assert_eq!(redacted_status(s.clone(), true), s);
        let out = redacted_status(s.clone(), false);
        assert_eq!(out.keys, view.keys);
        let a = out.account.unwrap();
        assert_eq!(a.latest_grant, None);
        assert_eq!(a.account_grant.as_ref(), view.grants.first());
        assert_eq!(out.alerts[0].code, s.alerts[0].code);
        assert!(out.alerts[0].message.is_empty() && out.alerts[0].keys.is_empty());
        assert_eq!(out.tor.report.unwrap().text, "Tor could not connect.");
    }

    #[test]
    fn a_local_dashboard_keeps_holder_data_private() {
        let ctx = crate::context(
            "127.0.0.1:41234".parse().unwrap(),
            Arc::new(crate::fake::FakeNode::new(crate::fake::Scenario::Alerts)),
            Mode::Node,
            false,
            crate::memory::UiMemory::open(None),
            None,
        );
        let here = ("127.0.0.1:41234", "127.0.0.1:50000");
        let first = crate::fake::ACCOUNT;
        let other = "0x00000000000000000000000000000000000000e2";
        let wallets = serde_json::json!({ "wallets": [{ "address": first }] });
        ctx.memory.set_key_name("9f3a2c71", Some("Example key")).unwrap();
        ctx.memory.set_account_name(first, Some("Example name")).unwrap();
        ctx.memory.set_wallets_of(first, Some(wallets.clone())).unwrap();
        let before = ctx.memory.set_identity_wallets(other, Some(wallets)).unwrap();
        let session = json(&ask(&ctx, "/api/v1/session", here, &[], ""));
        assert_eq!(session["reads"], true);
        for field in ["key_names", "wallets", "wallets_owner", "identity_wallets", "account_names"] {
            assert!(session[field].is_null(), "{field}");
        }
        assert_eq!(ctx.memory.get(), before);
        let bearer = [("authorization", format!("Bearer {}", ctx.auth.admin_token()))];
        let held = json(&ask(&ctx, "/api/v1/session", here, &bearer, ""));
        assert_eq!(held["key_names"]["9f3a2c71"], "Example key");
        assert_eq!(held["account_names"][first], "Example name");
        let public = json(&ask(&ctx, "/api/v1/keys", here, &[], ""));
        let private = json(&ask(&ctx, "/api/v1/keys", here, &bearer, ""));
        assert!(public["keys"][0]["key"]["label"].is_null());
        assert!(private["keys"][0]["key"]["label"].is_string());
        let alerts = json(&ask(&ctx, "/api/v1/alerts", here, &[], ""));
        let full = json(&ask(&ctx, "/api/v1/alerts", here, &bearer, ""));
        assert_eq!(alerts[0]["code"], full[0]["code"]);
        assert_eq!(alerts[0]["message"], "");
        assert!(!full[0]["message"].as_str().unwrap().is_empty());
        let summary = json(&ask(&ctx, "/api/v1/diagnose/tor", here, &[], ""));
        let report = json(&ask(&ctx, "/api/v1/diagnose/tor", here, &bearer, ""));
        assert_ne!(summary["text"], report["text"]);
        assert!(summary["text"].as_str().unwrap().starts_with("Tor "));
    }

    /// rc.13: where the proxy for Tor is stays with the holder; that one
    /// is used does not.
    #[test]
    fn the_proxys_address_is_read_only_signed_in() {
        let mut st = crate::fake::FakeNode::new(crate::fake::Scenario::Final).status();
        st.tor.proxy = Some(true);
        st.tor.proxy_url = Some("http://127.0.0.1:7890".into());
        st.tor.system_proxy = Some("http://127.0.0.1:7890".into());
        let kept = redacted_status(st.clone(), true);
        assert_eq!(kept.tor.proxy_url.as_deref(), Some("http://127.0.0.1:7890"));
        let out = redacted_status(st, false);
        assert_eq!((out.tor.proxy, out.tor.proxy_url, out.tor.system_proxy), (Some(true), None, None));
        let mut set =
            node_api::status::SettingsView { tor_proxy: Some("socks5://192.0.2.7:1080".into()), ..Default::default() };
        redact_settings(&mut set);
        assert_eq!(set.tor_proxy, None);
    }

    /// Security re-review N3: a caller that is not logged in reads only the
    /// origin of each configured server, never a path, query or user part,
    /// which can carry an access key.
    #[test]
    fn servers_read_without_a_login_are_origins_only() {
        assert_eq!(server_origin("https://rpc.example/v2/SECRETKEY"), "https://rpc.example");
        assert_eq!(server_origin("mine=https://rpc.example/?apikey=SECRET"), "mine=https://rpc.example");
        assert_eq!(server_origin("http://user:pass@192.0.2.7:8545/x"), "http://192.0.2.7:8545");
        assert_eq!(server_origin("https://rpc.example?key=a=b"), "https://rpc.example");
        assert_eq!(server_origin("https://rpc.example"), "https://rpc.example");
        let mut s = node_api::status::SettingsView {
            servers: vec!["https://a.example/k/SECRET".into()],
            own_node: Some("http://192.0.2.7:8545/SECRET".into()),
            own_node_beacon: Some("http://192.0.2.7:5052".into()),
            ..Default::default()
        };
        redact_settings(&mut s);
        assert_eq!(s.servers, vec!["https://a.example".to_string()]);
        assert_eq!(s.own_node.as_deref(), Some("http://192.0.2.7:8545"));
        assert_eq!(s.own_node_beacon.as_deref(), Some("http://192.0.2.7:5052"));
    }

    /// Merge round 5: the folder the page's "Check it yourself" names
    /// (StatusSnapshot::cli_data_dir) reaches a signed-in page only, as the
    /// session's data_dir does: a path can carry a user name.
    #[test]
    fn the_cli_folder_reaches_only_a_signed_in_page() {
        let mut s = crate::fake::FakeNode::new(crate::fake::Scenario::Devnet).status();
        s.cli_data_dir = Some("D:/devnet/node-0".into());
        assert_eq!(redacted_status(s.clone(), true).cli_data_dir.as_deref(), Some("D:/devnet/node-0"));
        assert_eq!(redacted_status(s, false).cli_data_dir, None);
    }

    /// B96: this node's peers and how it reaches each validator reach only a
    /// signed-in page; who takes part, and when each key signed, is public
    /// (D161: its own vote goes out right after it is signed).
    #[test]
    fn the_peers_reach_only_a_signed_in_page() {
        let fake = crate::fake::FakeNode::new(crate::fake::Scenario::Window).with_shape(crate::fake::Shape::Small);
        let n = fake.network();
        assert!(!n.connections.is_empty());
        let shown = redacted_network(n.clone(), true);
        assert_eq!(shown, n);
        let seen = redacted_network(n.clone(), false);
        assert!(seen.connections.is_empty());
        let machines = |v: &NetworkView| {
            v.members.iter().flat_map(|m| m.accounts.clone()).flat_map(|a| a.machines).collect::<Vec<_>>()
        };
        assert_eq!(machines(&seen).len(), machines(&n).len(), "who takes part stays");
        assert!(machines(&seen).iter().all(|k| k.link.is_none()));
        let own = machines(&seen).into_iter().find(|k| k.own).expect("this node's key");
        let own_full = machines(&n).into_iter().find(|k| k.own).expect("this node's key");
        assert_eq!(own.signed_unix, own_full.signed_unix, "its own time is public too");
        assert!(machines(&seen).iter().any(|k| !k.own && k.signed_unix.is_some()), "others' times are public");
    }

    /// The country the continent is read from reaches only a signed-in
    /// page, unless the reports carry it anyway; the servers in use reach
    /// a page that can only look as origins.
    #[test]
    fn the_country_reaches_only_a_signed_in_page() {
        let fake = crate::fake::FakeNode::new(crate::fake::Scenario::Final);
        let s = fake.status();
        assert_eq!(redacted_status(s.clone(), true).location.unwrap().country.as_deref(), Some("GR"));
        let l = redacted_status(s.clone(), false).location.unwrap();
        assert_eq!((l.country, l.continent.as_deref()), (None, Some("EUROPE")), "the continent is public");
        let mut shown = s;
        shown.location.as_mut().unwrap().country_published = true;
        assert_eq!(redacted_status(shown, false).location.unwrap().country.as_deref(), Some("GR"));
        let mut v = fake.setup().unwrap();
        v.settings.as_mut().unwrap().server_list[0].url = "https://rpc.example/v2/SECRET".into();
        v.settings.as_mut().unwrap().country = Some("GR".into());
        let open = redacted_setup(v.clone(), false).settings.unwrap();
        assert_eq!((open.country, open.server_list[0].url.as_str()), (None, "https://rpc.example"));
        let mine = redacted_setup(v, true).settings.unwrap();
        assert_eq!(mine.country.as_deref(), Some("GR"));
    }

    /// rc.27: power and sleep (FileVault, the battery) reach only a
    /// signed-in page.
    #[test]
    fn power_reaches_only_a_signed_in_page() {
        let mut s = crate::fake::FakeNode::new(crate::fake::Scenario::Final).status();
        s.power = Some(node_api::status::PowerView { filevault: true, battery: true, ..Default::default() });
        assert_eq!(redacted_status(s.clone(), true).power, s.power);
        assert_eq!(redacted_status(s, false).power, None);
    }

    /// Settings › Access: where the page answers (`lan_at`) goes only to a
    /// caller that may read, a session or the CLI's token, and is null to
    /// anyone else. A bind on one private address is that address, with no
    /// socket asked.
    #[test]
    fn where_it_answers_goes_only_to_a_caller_that_may_read() {
        let ctx = crate::context(
            "192.168.1.20:41234".parse().unwrap(),
            Arc::new(crate::fake::FakeNode::new(crate::fake::Scenario::Window)),
            Mode::Node,
            false,
            crate::memory::UiMemory::open(None),
            None,
        );
        assert!(ctx.lan);
        let session = |extra: Option<(&str, String)>| {
            let mut headers = vec![("host".to_string(), "192.168.1.20:41234".to_string())];
            headers.extend(extra.map(|(k, v)| (k.to_string(), v)));
            let req = Request {
                method: "GET".into(),
                path: "/api/v1/session".into(),
                query: vec![],
                headers,
                body: vec![],
                peer: Some("192.168.1.7:50000".parse().unwrap()),
            };
            let r = handle(&ctx, &req);
            assert_eq!(r.status, 200);
            let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            (v["reads"].clone(), v["lan_at"].clone())
        };
        let (no, yes) = (serde_json::json!(false), serde_json::json!(true));
        let at = serde_json::json!("192.168.1.20:41234");
        assert_eq!(session(None), (no.clone(), serde_json::Value::Null), "not signed in");
        let wrong = Some(("cookie", format!("{}=not-a-session", ctx.cookie_name())));
        assert_eq!(session(wrong), (no.clone(), serde_json::Value::Null));
        assert_eq!(session(Some(("authorization", "Bearer wrong".into()))), (no, serde_json::Value::Null));
        let now = Instant::now();
        let Redeem::Session(id) = ctx.auth.redeem(&ctx.auth.mint_login(now), now) else { panic!("a session") };
        let cookie = Some(("cookie", format!("{}={id}", ctx.cookie_name())));
        assert_eq!(session(cookie), (yes.clone(), at.clone()), "a signed-in browser");
        let bearer = Some(("authorization", format!("Bearer {}", ctx.auth.admin_token())));
        assert_eq!(session(bearer), (yes, at), "the CLI's token");
    }

    /// A page bound to `bind`.
    fn page_at(bind: &str) -> Arc<Ctx> {
        crate::context(
            bind.parse().unwrap(),
            Arc::new(crate::fake::FakeNode::new(crate::fake::Scenario::Window)),
            Mode::Node,
            false,
            crate::memory::UiMemory::open(None),
            None,
        )
    }

    /// A request to `ctx` from `peer`, with `Host: host` and `extra` headers:
    /// a POST with `body`, a GET without one.
    fn ask(ctx: &Ctx, target: &str, (host, peer): (&str, &str), extra: &[(&str, String)], body: &str) -> Response {
        let (path, q) = target.split_once('?').unwrap_or((target, ""));
        let query = q.split('&').filter(|kv| !kv.is_empty()).map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (k.to_string(), v.to_string())
        });
        let mut headers = vec![("host".to_string(), host.to_string())];
        headers.extend(extra.iter().map(|(k, v)| ((*k).to_string(), v.clone())));
        let method = if body.is_empty() { "GET" } else { "POST" };
        let req = Request {
            method: method.into(),
            path: path.into(),
            query: query.collect(),
            headers,
            body: body.as_bytes().to_vec(),
            peer: Some(peer.parse().unwrap()),
        };
        handle(ctx, &req)
    }

    fn header<'a>(r: &'a Response, name: &str) -> Option<&'a str> {
        r.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    fn json(r: &Response) -> serde_json::Value {
        serde_json::from_slice(&r.body).unwrap()
    }

    const MINT: &str = "/api/v1/session/login-url";

    /// 0.30: a one-time link for another device, with Access on, is at the
    /// home-network address Settings › Access shows; a phone on the home
    /// network signs in with it once, on the step it was made for. This computer's link is refused from the
    /// phone. The Host check is unchanged. With Access off there is none.
    #[test]
    fn another_devices_link_signs_a_phone_in_once_from_the_home_network() {
        let ctx = page_at("192.168.1.20:41234");
        assert!(ctx.lan);
        let (home, at) = ("http://192.168.1.20:41234", "192.168.1.20:41234");
        let phone = (at, "192.168.1.7:50000");
        let cli = (at, "127.0.0.1:50001");
        let bearer = [("authorization", format!("Bearer {}", ctx.auth.admin_token()))];
        let mint = |body: &str| {
            let r = ask(&ctx, MINT, cli, &bearer, body);
            assert_eq!(r.status, 200, "{body}: {}", String::from_utf8_lossy(&r.body));
            json(&r)
        };
        let from_phone = |path: &str| ask(&ctx, path, phone, &[("sec-fetch-site", "none".into())], "");
        let v = mint(r#"{"device":"other","next":"/awards/send"}"#);
        let url = v["url"].as_str().unwrap().to_string();
        assert!(url.starts_with(&format!("{home}/login?token=")) && url.ends_with("&next=/awards/send"), "{url}");
        let path = url.strip_prefix(home).unwrap();
        let r = from_phone(path);
        assert_eq!(r.status, 303);
        assert_eq!(header(&r, "location"), Some("/awards/send"), "the step it was made for");
        let cookie = header(&r, "set-cookie").expect("the phone signs in").split(';').next().unwrap().to_string();
        let s = ask(&ctx, "/api/v1/session", phone, &[("cookie", cookie)], "");
        assert_eq!(json(&s)["admin"], serde_json::json!(true), "the phone's session");
        let again = from_phone(path);
        assert_eq!(header(&again, "location"), Some("/awards/send?login=refused"), "once");
        assert!(header(&again, "set-cookie").is_none());
        // the CLI's link for another device keeps its day; it has no next
        let day = mint(r#"{"device":"other","day":true}"#);
        let day_url = day["url"].as_str().unwrap();
        assert!(day_url.starts_with(&format!("{home}/login?token=")) && !day_url.contains("next="), "{day_url}");
        let later = Instant::now() + crate::auth::NETWORK_LOGIN_TTL + std::time::Duration::from_secs(60);
        let token_of = |url: &str| url.split_once("token=").unwrap().1.split('&').next().unwrap().to_string();
        assert!(matches!(ctx.auth.redeem_from(&token_of(day_url), later, false, false), Redeem::Session(_)), "a day");
        // a page's asks for a day get five minutes
        let now = Instant::now();
        let Redeem::Session(id) = ctx.auth.redeem(&ctx.auth.mint_login(now), now) else { panic!("a session") };
        let csrf = ctx.auth.session(&id, now).unwrap().csrf;
        let page = [
            ("cookie", format!("{}={id}", ctx.cookie_name())),
            ("x-csrf-token", csrf),
            ("origin", format!("http://{at}")),
        ];
        let r = ask(&ctx, MINT, phone, &page, r#"{"device":"other","day":true}"#);
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let paged = token_of(json(&r)["url"].as_str().unwrap());
        assert_eq!(ctx.auth.redeem_from(&paged, later, false, false), Redeem::Refused, "five minutes, not a day");
        // this computer's link: refused from the phone
        let local = mint(r#"{"next":"/awards/send","local":true}"#);
        let token = local["url"].as_str().unwrap().split_once("token=").unwrap().1.split('&').next().unwrap();
        let r = from_phone(&format!("/login?token={token}"));
        assert_eq!(header(&r, "location"), Some("/?login=refused"), "this computer's link, from the phone");
        // the Host check is unchanged: a name, or another port, is refused
        for host in ["evil.example:41234", "192.168.1.20:80"] {
            assert_eq!(ask(&ctx, MINT, (host, phone.1), &bearer, r#"{"device":"other"}"#).status, 421, "{host}");
        }
        // a page that can't act makes none
        assert_eq!(ask(&ctx, MINT, phone, &[], r#"{"device":"other"}"#).status, 401);
        // the session says whether the page is on this computer, as the
        // link for this computer is checked: loopback, or the bind's own
        // address (a ui.bind on the home network), never the phone
        let here = |peer: &str| json(&ask(&ctx, "/api/v1/session", (at, peer), &[], ""))["here"].clone();
        assert_eq!(here("127.0.0.1:50002"), serde_json::json!(true));
        assert_eq!(here("192.168.1.20:50003"), serde_json::json!(true), "the bind's own address");
        assert_eq!(here(phone.1), serde_json::json!(false), "the phone");
        // Access off: no link for another device, and why; this computer's as before
        let off = page_at("127.0.0.1:41234");
        assert!(!off.lan);
        let bearer = [("authorization", format!("Bearer {}", off.auth.admin_token()))];
        let here = ("127.0.0.1:41234", "127.0.0.1:50001");
        let r = ask(&off, MINT, here, &bearer, r#"{"device":"other"}"#);
        assert_eq!(r.status, 409);
        assert_eq!(json(&r)["error"], serde_json::json!(OTHER_DEVICE_ACCESS_OFF));
        let url = json(&ask(&off, MINT, here, &bearer, "{}"))["url"].as_str().unwrap().to_string();
        assert!(url.starts_with("http://127.0.0.1:41234/login?token="), "{url}");
    }
}
