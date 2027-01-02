//! `validator identity` (rc.26): the holder's identity on the 6529 chain,
//! and every operation rule version 6 opens for identities, from a
//! terminal.
//!
//! Every figure comes from the running validator's own state, through its
//! local API's identity routes (`/api/v1/chain/id/`, API mode's routes over
//! the node's state, node-api `ID_ROUTES`); nothing is looked up on 6529.io
//! or anywhere else.
//!
//! An operation goes in three steps, as on the Identity screen:
//! 1. the validator drafts it (`POST /api/v1/chain/id/draft`): the EIP-712
//!    typed data, its digest (the txId) and the signatures it needs;
//! 2. the holder's wallet signs the typed data (`eth_signTypedData_v4`, or
//!    `cast wallet sign --data --from-file`); a join needs the identity's
//!    wallet and the joining wallet, in either order, and the draft file
//!    holds the first signature until the second comes;
//! 3. the validator checks and sends it (`POST /api/v1/chain/id/submit`),
//!    and `validator identity tx` follows it to final.
//!
//! The validator key never signs any of it.

use crate::api_client::{Api, ApiError};
use crate::cli::Parsed;
use crate::common::{self, Fail, Res};
use node_api::DataDir;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as J};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// NFTDelegation's collection that stands for every collection.
pub const ALL_COLLECTIONS: &str = "0x8888888888888888888888888888888888888888";

/// The collections 6529.io's Delegation Center offers: (name on the
/// command line, name in the output, contract).
pub const COLLECTIONS: [(&str, &str, &str); 4] = [
    ("any", "Any collection", ALL_COLLECTIONS),
    ("memes", "The Memes", "0x33fd426905f149f8376e227d0c9d3340aad17af1"),
    ("memelab", "Meme Lab", "0x4db52a61dc491e15a2f78f5ac001c14ffe3568cb"),
    ("gradient", "6529 Gradient", "0x0c58ef43ff3032005e472cb5709f8908acb00205"),
];

/// NFTDelegation's use cases, as 6529.io names them: (number, name on the
/// command line, name in the output). 999, consolidation, is membership on
/// the chain, never a delegation.
pub const USE_CASES: [(u16, &str, &str); 19] = [
    (1, "all", "All"),
    (2, "minting", "Minting / Allowlist"),
    (3, "airdrops", "Airdrops"),
    (4, "voting", "Voting / Governance"),
    (5, "avatar", "Avatar Display"),
    (6, "social", "Social Media"),
    (7, "physical-events", "Physical Events Access"),
    (8, "virtual-events", "Virtual Events Access"),
    (9, "club", "Club Access"),
    (10, "metaverse", "Metaverse Access"),
    (11, "metaverse-land", "Metaverse Land"),
    (12, "gameplay", "Gameplay"),
    (13, "ip-licensing", "IP Licensing"),
    (14, "rentals", "NFT rentals"),
    (15, "view", "View Access"),
    (16, "manage", "Manage Access"),
    (17, "mint-to", "Mint To Address"),
    (997, "primary", "Primary Address"),
    (998, "sub-delegation", "Delegation Management (Sub-Delegation)"),
];

/// A delegation with no end: NFTDelegation's and 6529.io's "never" date,
/// 1 Jan 4000, in Unix seconds.
pub const NEVER: u64 = 64_060_588_800;

/// The most wallets an identity holds (row 6's maxWalletsPerIdentity).
pub const MAX_WALLETS: usize = 16;

/// How long a join's draft stays signable: 23 hours, so the two wallets
/// may sign hours apart. The chain refuses a window longer than a day
/// (row 6's maxValidityMs, VALIDITY_TOO_LONG), the node's draft starts the
/// window a minute or more early (notBefore: earlier while its head block
/// is behind its clock, but never more than a day before the end), and an
/// hour is left as margin. Other drafts keep the node's hour.
pub const JOIN_VALID_MS: u64 = MAX_JOIN_VALID_HOURS * 3_600_000;

/// The longest `--valid-hours` a join takes ([`JOIN_VALID_MS`]'s reason).
pub const MAX_JOIN_VALID_HOURS: u64 = 23;

/// How far before now the node's draft starts its window (notBefore) at
/// the least: a minute, more while its head block is behind its clock.
pub const DRAFT_EARLY_MS: u64 = 60_000;

// The longest window, with the draft's early minute, stays inside the
// chain's day (row 6's maxValidityMs): checked when this builds.
const _: () = assert!(JOIN_VALID_MS + DRAFT_EARLY_MS < chain_tx::rules::DAY_MS);

/// The signature roles a draft needs (P61): the signing wallet, and a
/// join's joining wallet.
pub const ROLE_SIGNER: u8 = 0;
pub const ROLE_JOINER: u8 = 4;

const DAY_SECS: u64 = 86_400;

// ------------------------------------------------------------ parsing

/// Whom a command names: a wallet, a handle or an identity's id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Who {
    Wallet(String),
    Handle(String),
    Principal(String),
}

impl Who {
    /// The identity route that reads it.
    pub fn route(&self) -> String {
        match self {
            Who::Wallet(a) => format!("identities/by-wallet/{a}"),
            Who::Handle(h) => format!("identities/by-handle/{h}"),
            Who::Principal(p) => format!("identities/{p}"),
        }
    }

    /// Match the complete canonical handle before using the returned identity.
    /// A test name and its unprefixed suffix can belong to different people.
    fn lookup(&self, api: &Api, at: &str) -> Res<Option<J>> {
        let reply = id_get(api, &format!("{}{at}", self.route()))?;
        if let (Self::Handle(expected), Some(v)) = (self, &reply) {
            if v["data"]["handle"].as_str() != Some(expected.as_str()) {
                return Err(Fail::failed(format!("The validator did not confirm {}.", self.words())));
            }
        }
        Ok(reply)
    }

    fn target(&self, api: &Api) -> Res<J> {
        self.lookup(api, "?at=head")?
            .ok_or_else(|| Fail::failed(format!("{} has no identity on the 6529 chain", capital(&self.words()))))
    }

    fn words(&self) -> String {
        match self {
            Who::Wallet(a) => format!("the wallet {a}"),
            Who::Handle(h) => format!("the handle {}", shown_handle(h)),
            Who::Principal(p) => format!("the identity {p}"),
        }
    }
}

fn hex_of(s: &str, digits: usize) -> Option<String> {
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    (h.len() == digits && h.bytes().all(|b| b.is_ascii_hexdigit())).then(|| format!("0x{}", h.to_ascii_lowercase()))
}

/// A wallet address: `0x` and 40 hex digits, in lower case.
///
/// # Errors
///
/// Anything else (usage).
pub fn address_of(s: &str, what: &str) -> Res<String> {
    let a =
        hex_of(s.trim(), 40).ok_or_else(|| Fail::usage(format!("{what} {s:?}: an address is 0x and 40 hex digits")))?;
    if a == "0x0000000000000000000000000000000000000000" {
        return Err(Fail::usage(format!("{what}: the zero address")));
    }
    Ok(a)
}

/// A canonical handle. The node's next-slot rules decide when a test
/// handle can be claimed.
pub fn handle_ok(h: &str) -> bool {
    chain_tx::text::is_handle(h) || chain_tx::text::is_test_handle(h)
}

/// Keep the test prefix visible without changing any signed or stored bytes.
fn shown_handle(h: &str) -> String {
    match h.strip_prefix(chain_tx::text::TEST_HANDLE_PREFIX) {
        Some(suffix) => format!("T-{suffix}"),
        None => h.to_owned(),
    }
}

/// The longest short name (P61's handle limits, rule version 8 on): one of
/// 3 or 4 characters waits while short names are closed.
pub const SHORT_HANDLE_MAX: usize = 4;

/// [`handle_ok`], and while short names are closed (rule version 8's
/// `handleClaim.shortNamesOpen` false) longer than a short name.
pub fn handle_ok_now(h: &str, short_names_open: bool) -> bool {
    handle_ok(h) && (short_names_open || h.len() > SHORT_HANDLE_MAX)
}

/// A wallet, an identity's id, or a handle (any case, compared in lower
/// case).
///
/// # Errors
///
/// None of the three (usage).
pub fn who_of(s: &str) -> Res<Who> {
    let s = s.trim();
    if let Some(a) = hex_of(s, 40) {
        return Ok(Who::Wallet(a));
    }
    if let Some(p) = hex_of(s, 64) {
        return Ok(Who::Principal(p));
    }
    // 0x and anything else is a wallet or an id mistyped; a handle that
    // starts with 0x is named with its @.
    if s.starts_with("0x") || s.starts_with("0X") {
        return Err(Fail::usage(format!(
            "{s:?}: a wallet is 0x and 40 hex digits, an identity's id 0x and 64 (a handle that starts with 0x: @{s})"
        )));
    }
    let h = s.trim_start_matches('@').to_ascii_lowercase();
    if handle_ok(&h) {
        return Ok(Who::Handle(h));
    }
    Err(Fail::usage(format!(
        "{s:?}: name a wallet (0x and 40 hex digits), an identity's id (0x and 64) or a handle \
         (3 to 15 of a-z, 0-9, _ or T- followed by 8 to 13 of those characters)"
    )))
}

/// A use case by its number or its name on the command line.
///
/// # Errors
///
/// Neither (usage).
pub fn use_case_of(s: &str) -> Res<u16> {
    let s = s.trim().to_ascii_lowercase();
    if let Ok(n) = s.parse::<u16>() {
        if USE_CASES.iter().any(|u| u.0 == n) {
            return Ok(n);
        }
        return Err(Fail::usage(format!("use case {n}: one of 1 to 17, 997 or 998")));
    }
    USE_CASES.iter().find(|u| u.1 == s).map(|u| u.0).ok_or_else(|| {
        Fail::usage(format!(
            "use case {s:?}: a number or one of {}",
            USE_CASES.iter().map(|u| u.1).collect::<Vec<_>>().join(", ")
        ))
    })
}

/// A use case's name, as 6529.io writes it.
pub fn use_case_name(n: u64) -> String {
    USE_CASES.iter().find(|u| u64::from(u.0) == n).map_or_else(|| format!("Use case {n}"), |u| u.2.to_string())
}

/// A collection by its name on the command line or its contract.
///
/// # Errors
///
/// Neither (usage).
pub fn collection_of(s: &str) -> Res<String> {
    let k = s.trim().to_ascii_lowercase();
    if let Some(c) = COLLECTIONS.iter().find(|c| c.0 == k || (k == "all" && c.0 == "any")) {
        return Ok(c.2.to_string());
    }
    address_of(&k, "--collection")
        .map_err(|_| Fail::usage(format!("--collection {s:?}: any, memes, memelab, gradient, or a contract's address")))
}

/// A collection's name, or its contract.
pub fn collection_name(c: &str) -> String {
    let c = c.to_ascii_lowercase();
    COLLECTIONS.iter().find(|x| x.2 == c).map_or(c, |x| x.1.to_string())
}

/// A token id, decimal or `0x` hex, as the 32-byte word the chain keeps.
///
/// # Errors
///
/// Not a number below 2^256 (usage).
pub fn token_of(s: &str) -> Res<String> {
    let s = s.trim();
    let bad = || Fail::usage(format!("--token {s:?}: a token id, in decimal or 0x hex"));
    let mut word = [0u8; 32];
    if let Some(h) = s.strip_prefix("0x") {
        if h.is_empty() || h.len() > 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad());
        }
        return Ok(format!("0x{:0>64}", h.to_ascii_lowercase()));
    }
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    // Decimal digits into a big-endian word: times ten, plus the digit.
    for d in s.bytes().map(|b| u32::from(b - b'0')) {
        let mut carry = d;
        for byte in word.iter_mut().rev() {
            let v = u32::from(*byte) * 10 + carry;
            *byte = (v & 0xff) as u8;
            carry = v >> 8;
        }
        if carry != 0 {
            return Err(bad());
        }
    }
    Ok(format!("0x{}", word.iter().map(|b| format!("{b:02x}")).collect::<String>()))
}

/// `--until`: a date (`2027-01-31`, the start of that day UTC) or `never`.
///
/// # Errors
///
/// Neither (usage).
pub fn expiry_of(s: &str) -> Res<u64> {
    let s = s.trim();
    if s.eq_ignore_ascii_case("never") {
        return Ok(NEVER);
    }
    let day = common::parse_day(s).map_err(|e| Fail::usage(format!("--until {s:?}: {e}, or never")))?;
    Ok(u64::from(day) * DAY_SECS)
}

/// A delegation's end as the output writes it.
pub fn expiry_text(secs: u64) -> String {
    if secs >= NEVER {
        "no end".into()
    } else {
        format!("until {}", common::date_of(secs / DAY_SECS))
    }
}

/// Digits without their thousands commas (`1,000` is `1000`). `None` when
/// a comma is anywhere but before each group of three digits, so `1,5` is
/// refused, never read as 15. Text without a comma comes back as it is.
fn ungrouped(s: &str) -> Option<String> {
    let mut groups = s.split(',');
    let first = groups.next().unwrap_or_default();
    let digits = |g: &str| g.bytes().all(|b| b.is_ascii_digit());
    let grouped = (1..=3).contains(&first.len()) && digits(first) && groups.all(|g| g.len() == 3 && digits(g));
    (grouped || !s.contains(',')).then(|| s.replace(',', ""))
}

/// [`ungrouped`] for a whole number with at most one sign before its
/// digits, which is kept: `+1,000` is `+1000`.
fn ungrouped_signed(s: &str) -> Option<String> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    let sign = &s[..s.len() - digits.len()];
    ungrouped(digits).map(|d| format!("{sign}{d}"))
}

/// An amount in the chain's currency (`12.5`) as base units.
///
/// # Errors
///
/// Not a positive number with at most `decimals` decimals, or a comma that
/// doesn't group thousands (usage).
pub fn units_of(s: &str, decimals: u32) -> Res<u128> {
    let s = s.trim();
    let bad = || Fail::usage(format!("--amount {s:?}: a number such as 2 or 0.5"));
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    let whole = ungrouped(whole).ok_or_else(bad)?;
    if whole.is_empty() && frac.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
        || frac.len() > decimals as usize
    {
        return Err(bad());
    }
    let unit = 10u128.checked_pow(decimals).ok_or_else(bad)?;
    let w: u128 = if whole.is_empty() { 0 } else { whole.parse().map_err(|_| bad())? };
    let f: u128 = if frac.is_empty() {
        0
    } else {
        format!("{frac:0<width$}", width = decimals as usize).parse().map_err(|_| bad())?
    };
    let total = w.checked_mul(unit).and_then(|x| x.checked_add(f)).ok_or_else(bad)?;
    if total == 0 {
        return Err(Fail::usage("--amount: more than 0"));
    }
    Ok(total)
}

/// `--value`: a rating, a whole number that may be below 0.
///
/// # Errors
///
/// Not a whole number, or a comma that doesn't group thousands (usage).
pub fn rating_of(s: &str) -> Res<i64> {
    ungrouped_signed(s.trim())
        .and_then(|d| d.parse().ok())
        .ok_or_else(|| Fail::usage("--value: a whole number, such as 500 or -20"))
}

/// `--rep-budget` or `--nic-budget`: a whole number.
///
/// # Errors
///
/// Not a whole number, or a comma that doesn't group thousands (usage).
pub fn budget_of(s: &str, flag: &str) -> Res<u128> {
    ungrouped_signed(s.trim())
        .and_then(|d| d.parse().ok())
        .ok_or_else(|| Fail::usage(format!("{flag}: a whole number")))
}

/// Base units as the output writes them: two decimals, rounded down, with
/// thousands separators (`1,234.50`).
pub fn amount_text(units: u128, decimals: u32) -> String {
    let unit = 10u128.checked_pow(decimals.saturating_sub(2)).unwrap_or(1);
    let cents = units / unit;
    format!("{}.{:02}", grouped(cents / 100), cents % 100)
}

fn grouped(n: u128) -> String {
    let d = n.to_string();
    let mut out = String::new();
    for (i, c) in d.chars().enumerate() {
        if i > 0 && (d.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A signed integer string with separators (`-1,234`).
fn signed_text(s: &str) -> String {
    match s.strip_prefix('-') {
        Some(rest) => format!("-{}", rest.parse::<u128>().map_or_else(|_| rest.to_string(), grouped)),
        None => s.parse::<u128>().map_or_else(|_| s.to_string(), grouped),
    }
}

/// A 65-byte signature as the chain takes it: `0x` and 130 hex digits,
/// `v` 27 or 28 (a wallet's 0 or 1 is moved up by 27).
///
/// # Errors
///
/// Not 65 bytes of hex, or a `v` of another value (usage).
pub fn signature_of(s: &str) -> Res<[u8; 65]> {
    let t = s.trim();
    let h = t.strip_prefix("0x").unwrap_or(t);
    let bad = || Fail::usage(format!("--sig {}: a signature is 0x and 130 hex digits", short(t)));
    if h.len() != 130 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let mut out = [0u8; 65];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
    }
    match out[64] {
        0 | 1 => out[64] += 27,
        27 | 28 => {}
        _ => return Err(bad()),
    }
    Ok(out)
}

fn short(s: &str) -> String {
    if s.len() > 14 {
        format!("{}…{}", &s[..8], &s[s.len() - 4..])
    } else {
        s.to_string()
    }
}

fn hex_bytes(b: &[u8]) -> String {
    format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

fn word32(s: &str) -> Option<[u8; 32]> {
    let h = hex_of(s, 64)?;
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 + 2 * i..4 + 2 * i], 16).ok()?;
    }
    Some(out)
}

// ------------------------------------------------------------ the node's words

/// What a session key's tip refused under rule version 7 says (0x0305,
/// detail 0x010F0000): when the identity's first wallet (its anchor) pays
/// its fee, it may not tip.
pub const TIP_WORDS: &str =
    "A session key can't add a tip when the identity's first wallet pays its fee. Send it with no tip, or sign it \
     with a wallet.";

/// The chain's refusal in plain words: the node's message names the code
/// (`0x2101 ADDRESS_BOUND, detail 1`), the words say what it means for the
/// holder, and the code stays at the end for anyone asked to help.
pub fn refusal_words(message: &str) -> String {
    // 0x0305 at header field 15, tipPerRu (rule version 7): a session key's
    // transaction that a wallet pays for may not tip. FEE_UNCOVERED's other
    // details keep its general words below.
    let detail =
        message.split_once(" FEE_UNCOVERED, detail ").map(|(_, d)| d.split(|c: char| !c.is_ascii_digit()).next());
    if detail == Some(Some("17760256")) {
        let code = message.split(',').next().unwrap_or(message);
        return format!("{TIP_WORDS} ({code})");
    }
    // The handle refusals in the node's own words, the rule set's figures
    // in them, first; the code after, as the others.
    if let Some((code, words)) = message.split_once(": ") {
        if HANDLE_REFUSALS.iter().any(|c| code.contains(&format!(" {c},"))) {
            return format!("{words} ({})", code.split(',').next().unwrap_or(code));
        }
    }
    let words = [
        ("IMPORT_RUNNING", "Identities open when the import of 6529.io's identities finishes."),
        ("ADDRESS_BOUND", "That wallet already belongs to an identity."),
        ("REJOIN_WAIT", "That wallet left an identity too recently to join or start another one yet."),
        ("IDENTITY_FULL", "An identity holds at most 16 wallets."),
        ("LAST_WALLET", "An identity's last wallet can't be removed."),
        ("NOT_IN_IDENTITY", "That wallet isn't one of this identity's."),
        ("REMOVE_NOT_SELF", "Sign this request with the wallet you want to remove."),
        ("DELEGATION_ABSENT", "There is no such delegation to revoke."),
        ("NOT_DELEGATOR", "That delegation belongs to a wallet outside this identity."),
        ("HANDLE_TAKEN", "That handle is taken."),
        // Rule version 8's handle limits (HANDLE_REFUSALS) when the node's
        // words aren't there: a failed operation's code alone. No figure.
        ("HANDLE_TOO_SHORT", "Short handles open later."),
        ("HANDLE_CLAIM_WAIT", "This identity claimed a handle too recently."),
        ("HANDLE_TDH_LOW", "This identity's wallets hold too little TDH for a handle."),
        ("HANDLE_LEVEL_LOW", "This identity's Level is too low for a regular handle."),
        ("HANDLE_RESERVED", "That handle is reserved."),
        ("BAD_SIGNATURE", "A signature isn't from the wallet the draft names."),
        ("KEY_NOT_BOUND", "The signing wallet isn't one of this identity's wallets."),
        ("FEE_UNCOVERED", "The balance that pays this fee is too small."),
        ("EXPIRED", "The draft expired. Draft it again."),
        ("NONCE", "Another operation from this wallet went first. Draft it again."),
        ("SIGNATURE_LIST", "The signatures don't match what the draft needs."),
    ];
    for (code, w) in words {
        if message.contains(&format!(" {code},")) || message.contains(&format!(" {code}:")) || message.ends_with(code) {
            let code = message.split(',').next().unwrap_or(message);
            return format!("{w} ({code})");
        }
    }
    message.to_string()
}

/// An identity route's answer: its `data` (and `read`), `None` on API
/// mode's 404, or the error in words.
fn id_get(api: &Api, route: &str) -> Res<Option<J>> {
    let (status, body) = api.request("GET", &format!("/api/v1/chain/id/{route}"), None).map_err(api_fail)?;
    let v: J = serde_json::from_slice(&body).unwrap_or(J::Null);
    match status {
        200 => Ok(Some(v)),
        404 => Ok(None),
        503 => Err(Fail::waiting("this validator hasn't read the chain's state yet. Try again in a minute.")),
        _ => Err(Fail::failed(error_of(&v, status))),
    }
}

fn error_of(v: &J, status: u16) -> String {
    v["error"]["message"]
        .as_str()
        .or_else(|| v["error"].as_str())
        .map_or_else(|| format!("the validator answered {status}"), refusal_words)
}

fn api_fail(e: ApiError) -> Fail {
    match e {
        ApiError::NotRunning(_) => Fail::waiting(
            "the validator isn't running. Open 6529 Validator to start it, or run `validator run`".to_string(),
        ),
        e => Fail::failed(e.to_string()),
    }
}

fn post(api: &Api, route: &str, body: &J) -> Res<J> {
    let bytes = serde_json::to_vec(body).map_err(|e| Fail::failed(e.to_string()))?;
    let (status, answer) =
        api.request("POST", &format!("/api/v1/chain/id/{route}"), Some(&bytes)).map_err(|e| match e {
            ApiError::Bad(m) => Fail::failed(format!(
                "the validator's answer didn't arrive ({m}). It may have gone through: check with `validator \
                 identity tx`"
            )),
            e => api_fail(e),
        })?;
    let v: J = serde_json::from_slice(&answer).unwrap_or(J::Null);
    match status {
        200 => Ok(v["data"].clone()),
        404 => Err(Fail::failed("the 6529 chain isn't running on this computer")),
        503 | 504 => Err(Fail::waiting(error_of(&v, status))),
        _ => Err(Fail::failed(error_of(&v, status))),
    }
}

// ------------------------------------------------------------ the chain's state

/// Whether identities are open on this validator's chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdState {
    /// The chain doesn't run here.
    NoChain,
    /// The rule version at the next block runs no identity operation.
    NotYet { rule_version: u64 },
    /// Row 6 runs, and the import hasn't finished: (units done, units).
    Importing { next: u64, count: u64 },
    /// Open: the currency's asset id and its symbol.
    Open { currency: String },
}

/// The chain's state for identities: `GET /api/v1/chain`, the operations
/// the next block's rules run, and the import.
///
/// # Errors
///
/// The validator not running, or an answer this build can't read.
pub fn open_state(api: &Api) -> Res<IdState> {
    let (status, _) = api.request("GET", "/api/v1/chain", None).map_err(api_fail)?;
    if status == 404 {
        return Ok(IdState::NoChain);
    }
    let Some(ops) = id_get(api, "ops")? else { return Ok(IdState::NoChain) };
    let d = &ops["data"];
    let names: Vec<&str> =
        d["ops"].as_array().map(|a| a.iter().filter_map(|o| o["name"].as_str()).collect()).unwrap_or_default();
    if !names.contains(&"IDENTITY_JOIN") {
        return Ok(IdState::NotYet { rule_version: d["ruleVersion"].as_u64().unwrap_or(0) });
    }
    let m = id_get(api, "membership")?.unwrap_or(J::Null);
    let i = &m["data"]["import"];
    if i["completed"] != J::Bool(true) {
        return Ok(IdState::Importing {
            next: i["next"].as_u64().unwrap_or(0),
            count: i["count"].as_u64().unwrap_or(0),
        });
    }
    Ok(IdState::Open { currency: d["currencyAsset"].as_str().unwrap_or("").to_string() })
}

/// What a closed state says.
pub fn closed_words(o: &IdState) -> Option<String> {
    match o {
        IdState::NoChain => Some("The 6529 chain isn't running on this computer.".into()),
        IdState::NotYet { rule_version } => Some(format!(
            "Identities aren't open on the 6529 chain yet: the rules in force (rule version {rule_version}) run no \
             identity operation."
        )),
        IdState::Importing { next, count } => Some(if *count > 0 {
            format!(
                "Identities open when the import of 6529.io's identities finishes ({}% done).",
                next.saturating_mul(100) / count
            )
        } else {
            "Identities open when the import of 6529.io's identities finishes.".to_string()
        }),
        IdState::Open { .. } => None,
    }
}

/// This computer's wallet: the one that authorized this validator, as the
/// node names it (`GET /api/v1/chain/me`), else its account's.
fn own_wallet(api: &Api) -> Option<String> {
    let me: J = api.get_json("/api/v1/chain/me").ok()?;
    if let Some(w) = me["wallet"].as_str() {
        return Some(w.to_ascii_lowercase());
    }
    let awards: J = api.get_json("/api/v1/awards").ok()?;
    awards["account"].as_str().filter(|a| a.len() == 42).map(str::to_ascii_lowercase)
}

/// The chain's currency: its symbol and decimals (`GET /api/v1/chain`).
fn currency(api: &Api) -> (String, u32) {
    let c: J = api.get_json("/api/v1/chain").unwrap_or(J::Null);
    let symbol = c["currency"]["symbol"].as_str().unwrap_or("$6529").to_string();
    let decimals = c["currency"]["decimals"].as_u64().and_then(|d| u32::try_from(d).ok()).unwrap_or(18);
    (symbol, decimals)
}

/// The first rule version that takes no transfer into an identity (P61
/// 1.15, 6.3): an identity's wallets hold its money, and the chain refuses
/// a BALANCE_TRANSFER to a PRINCIPAL recipient (0x010A, field 3) at draft
/// and at submit.
pub const NO_FUND_RULE_VERSION: u64 = 7;

/// What the command line says from that rule version for anything that
/// would send into an identity, before it is drafted or sent.
pub const NO_FUND_WORDS: &str = "Identities don't hold money; send to one of its wallets.";

/// A uint as a draft's body takes it: a number, decimal digits, or 0x hex.
fn uint_of(v: &J) -> Option<u64> {
    match v {
        J::Number(n) => n.as_u64(),
        J::String(s) => match s.strip_prefix("0x") {
            Some(hex) => u64::from_str_radix(hex, 16).ok(),
            None => s.parse().ok(),
        },
        _ => None,
    }
}

/// The rule version in force at the next slot, as the pages read it
/// (`GET /api/v1/chain`'s `rule_version`, a draft's `ruleVersion`); `None`
/// when the answer doesn't say, and the node's draft decides.
fn rule_version(api: &Api) -> Option<u64> {
    let c: J = api.get_json("/api/v1/chain").ok()?;
    uint_of(&c["rule_version"])
}

/// Whether an operation sends into an identity: a BALANCE_TRANSFER whose
/// recipient kind is PRINCIPAL (1).
pub fn into_identity(op: &str, body: &J) -> bool {
    op.eq_ignore_ascii_case("BALANCE_TRANSFER") && uint_of(&body["recipientKind"]) == Some(1)
}

/// From rule version 7, the refusal of a transfer into an identity, before
/// anything is drafted or sent; under rule version 6, nothing.
fn no_fund(api: &Api) -> Res<()> {
    match rule_version(api) {
        Some(v) if v >= NO_FUND_RULE_VERSION => Err(Fail::failed(NO_FUND_WORDS)),
        _ => Ok(()),
    }
}

/// The first rule version with the handle limits (P61): an identity starts
/// without a name (IDENTITY_CREATE with a handle is refused, 0x010D naming
/// field 2). The limits on later claims depend on the active rules.
pub const HANDLE_LIMITS_RULE_VERSION: u64 = 8;

/// What `identity create --handle` says from that rule version, before
/// anything is drafted.
pub const CREATE_NO_HANDLE_WORDS: &str =
    "Create the identity first, without --handle, then claim a handle with validator identity handle.";

/// The handler's refusals of a HANDLE_CLAIM, including Rule 21's Level check.
/// The node words them with the rule set's own figures, which
/// [`refusal_words`] passes through, words first; without the node's words
/// (a failed operation's code alone) it says them with no figure.
pub const HANDLE_REFUSALS: [&str; 4] = ["HANDLE_TOO_SHORT", "HANDLE_CLAIM_WAIT", "HANDLE_TDH_LOW", "HANDLE_LEVEL_LOW"];

/// What a claim says when this validator can't read the TDH it needs
/// (`handleClaim.reason` "tdh_unchecked", the draft's `handleClaimTdh`):
/// the chain checks it when the claim runs.
pub const TDH_AT_RUN_WORDS: &str = "The TDH a handle needs is checked when the claim runs.";
const LEVEL_AT_RUN_WORDS: &str = "The identity's Level is checked when the claim runs.";

/// A claim whose identity last read too little TDH, when the node can't
/// check the TDH now: stopped before anything is signed.
pub const TDH_UNREAD_WORDS: &str = "This validator can't check the identity's TDH right now, and the last check \
     found too little for a handle. Nothing was signed; try again later.";

/// A claim's note before it is signed. Rule 21 checks Level instead of
/// seasoned TDH. A T- claim has no such note.
pub fn claim_note(draft: &J) -> Option<&'static str> {
    draft["handleClaimTdh"].as_str()?;
    Some(if uint_of(&draft["envelope"]["header"]["ruleVersion"]).is_some_and(|v| v >= 21) {
        LEVEL_AT_RUN_WORDS
    } else {
        TDH_AT_RUN_WORDS
    })
}

/// Whether the identity's view lets a claim of `want` go as asked
/// (`handleClaim`: `{ eligible, seasonedTdh, minTdh, nextClaimAt,
/// shortNamesOpen, reason }`, rule version 8 on): false for a short handle
/// while short handles are closed, and for a claim the view says isn't
/// eligible for a reason this build knows ("short", "wait", "tdh", "level"). Such a
/// claim skips the handle's own lookup, and the node's draft refuses it in
/// its own words and figures, before anything is signed ([`claim_facts`]
/// adds what the view knows). "tdh_unchecked" (this node lacks the TDH
/// lists, so `eligible` reflects the wait alone) goes on, and
/// [`claim_note`] says the TDH is checked when the claim runs; so do a node
/// without the field and a reason this build doesn't know.
pub fn claim_open(claim: &J, want: &str) -> bool {
    if !claim.is_object() {
        return true;
    }
    if !handle_ok_now(want, claim["shortNamesOpen"].as_bool().unwrap_or(true)) {
        return false;
    }
    if chain_tx::text::is_test_handle(want) {
        return claim["testEligible"] == true;
    }
    !(claim["eligible"] == J::Bool(false)
        && matches!(claim["reason"].as_str(), Some("short" | "wait" | "tdh" | "level")))
}

/// What the identity's view adds to the node's refusal of a claim: when
/// the next claim opens (`nextClaimAt`, rounded up to the minute), or the
/// seasoned TDH the identity has; nothing otherwise.
pub fn claim_facts(claim: &J) -> String {
    match claim["reason"].as_str() {
        Some("wait") => claim["nextClaimAt"].as_u64().map_or_else(String::new, |ms| {
            format!(" The next one opens {}.", common::time_of(ms.div_ceil(60_000) * 60))
        }),
        Some("tdh") => claim["seasonedTdh"]
            .as_str()
            .and_then(|s| s.parse::<u128>().ok())
            .map_or_else(String::new, |t| format!(" This identity has {} TDH.", grouped(t))),
        Some("level") => claim["level"].as_u64().map_or_else(String::new, |l| format!(" This identity is Level {l}.")),
        _ => String::new(),
    }
}

/// A refusal's words with `facts` before its code: "Words. Facts. (0x...)".
fn with_facts(msg: &str, facts: &str) -> String {
    match msg.rfind(" (0x") {
        Some(i) if msg.ends_with(')') => format!("{}{facts}{}", &msg[..i], &msg[i..]),
        _ => format!("{msg}{facts}"),
    }
}

/// An account's view (`GET /api/v1/chain/account/{account}`); null when
/// none is recorded or the node doesn't answer.
fn account(api: &Api, id: &str) -> J {
    api.get_json::<J>(&format!("/api/v1/chain/account/{id}")).unwrap_or(J::Null)
}

/// An identity's own balance, what it pays its operations' fees from
/// (the account view's `available`; none recorded reads 0).
fn balance(api: &Api, principal: &str) -> u128 {
    account(api, principal)["available"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0)
}

// ------------------------------------------------------------ show

/// Everything `validator identity show` prints, as the node gave it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Shown {
    /// The identity (API mode's identity object).
    pub identity: J,
    /// `ratings/totals`: one row per matter and category.
    pub totals: J,
    /// The identity's own delegations (scope identity).
    pub delegations: Vec<J>,
    /// Each wallet's own delegations (scope wallet), wallet by wallet.
    pub wallet_delegations: Vec<J>,
    /// Its balance in base units.
    pub balance: u128,
    /// From rule version 7, what it holds (the account view's `holdings`:
    /// `{ total, identity, wallets: [{ address, amount }] }`); `None`
    /// before, or from a node that doesn't say.
    pub holdings: Option<J>,
    /// Whether rule version 7 or later is in force at the next slot: the
    /// first wallet (the identity's `anchor`) is marked, which pays a
    /// session key's fees once the leftover is short.
    pub rules_v7: bool,
    /// With `holdings`, the identity view at the newest block, where the
    /// amounts were read: its wallets' marks (first wallet, primary) come
    /// from it, so a wallet joined minutes ago is marked as it is listed.
    pub marks: Option<J>,
    /// This computer's wallet, when it is one of the identity's.
    pub own_wallet: Option<String>,
}

/// The identity's view as text.
pub fn render(s: &Shown, symbol: &str, decimals: u32) -> String {
    let id = &s.identity;
    let mut out = String::new();
    let handle = id["handle"].as_str();
    let title =
        handle.map_or_else(|| "Identity with no handle".to_string(), |h| format!("Identity {}", shown_handle(h)));
    out.push_str(&format!("{title}\n"));
    let pid = id["principalId"].as_str().unwrap_or("");
    out.push_str(&format!("  id          {pid}\n"));
    match id["level"].as_object() {
        Some(l) => {
            let raw = l.get("raw").and_then(J::as_str).unwrap_or("0");
            out.push_str(&format!(
                "  level       {}   ({} = REP {} + TDH {})\n",
                l.get("level").and_then(J::as_u64).unwrap_or(0),
                signed_text(raw),
                signed_text(l.get("rep").and_then(J::as_str).unwrap_or("0")),
                signed_text(l.get("tdh").and_then(J::as_str).unwrap_or("0")),
            ));
        }
        None => out.push_str("  level       not read yet (this validator hasn't copied the day's TDH)\n"),
    }
    let marked = s.marks.as_ref().unwrap_or(id);
    let primary = marked["primary"].as_str().unwrap_or("");
    let first = marked["anchor"].as_str().filter(|_| s.rules_v7).unwrap_or("");
    // Rule version 7: an identity holds what its wallets hold, each
    // wallet's amount on its line, and what is left in it from before.
    let units = |v: &J| v.as_str().and_then(|x| x.parse::<u128>().ok()).unwrap_or(0);
    let held: Vec<(&str, u128)> = s
        .holdings
        .as_ref()
        .and_then(|h| h["wallets"].as_array())
        .map(|a| a.iter().map(|w| (w["address"].as_str().unwrap_or(""), units(&w["amount"]))).collect())
        .unwrap_or_default();
    // From rule version 7 the wallets listed are the ones the amounts were
    // read for (the account view, at the newest block), so what it holds
    // adds up line by line, a wallet joined minutes ago too; before, the
    // identity's own list.
    let wallets: Vec<&str> = match &s.holdings {
        Some(_) => held.iter().map(|(a, _)| *a).collect(),
        None => id["wallets"].as_array().map(|a| a.iter().filter_map(J::as_str).collect()).unwrap_or_default(),
    };
    out.push_str(&format!("  wallets     {} of {MAX_WALLETS}\n", wallets.len()));
    for w in &wallets {
        let mut marks = Vec::new();
        if w.eq_ignore_ascii_case(first) {
            marks.push("first wallet");
        }
        if *w == primary {
            marks.push("primary");
        }
        if s.own_wallet.as_deref() == Some(*w) {
            marks.push("this validator's wallet");
        }
        let amount = held
            .iter()
            .find(|(a, _)| a.eq_ignore_ascii_case(w))
            .map(|(_, n)| format!("  {} {symbol}", amount_text(*n, decimals)))
            .unwrap_or_default();
        out.push_str(&format!("    {w}{amount}{}{}\n", if marks.is_empty() { "" } else { "  " }, marks.join(", ")));
    }
    match &s.holdings {
        Some(h) => {
            let total = amount_text(units(&h["total"]), decimals);
            let left = units(&h["identity"]);
            let of_which = if left > 0 {
                format!(", of which {} {symbol} left over in the identity", amount_text(left, decimals))
            } else {
                String::new()
            };
            out.push_str(&format!("  holds       {total} {symbol}{of_which}\n"));
        }
        None => out.push_str(&format!(
            "  balance     {} {symbol}  (pays the fees of its changes)\n",
            amount_text(s.balance, decimals)
        )),
    }
    // REP: the total, then each category; NIC: its one total.
    let rows: Vec<&J> = s.totals["data"].as_array().map(|a| a.iter().collect()).unwrap_or_default();
    let raters = |m: &str| id[m]["raters"].as_u64().unwrap_or(0);
    out.push_str(&format!(
        "\nREP {} from {} {}\n",
        signed_text(id["rep"]["total"].as_str().unwrap_or("0")),
        raters("rep"),
        if raters("rep") == 1 { "rater" } else { "raters" }
    ));
    let mut cats: Vec<(String, String)> = rows
        .iter()
        .filter(|r| r["matter"] == "rep" && r["category"]["name"].is_string())
        .map(|r| {
            (r["category"]["name"].as_str().unwrap_or("").to_string(), r["total"].as_str().unwrap_or("0").to_string())
        })
        .collect();
    cats.sort_by(|a, b| {
        let n =
            |x: &str| x.trim_start_matches('-').parse::<i128>().unwrap_or(0) * if x.starts_with('-') { -1 } else { 1 };
        n(&b.1).cmp(&n(&a.1)).then(a.0.cmp(&b.0))
    });
    let width = cats.iter().map(|c| c.0.chars().count()).max().unwrap_or(0);
    for (name, total) in &cats {
        out.push_str(&format!("  {name:<width$}  {}\n", signed_text(total)));
    }
    out.push_str(&format!(
        "NIC {} from {} {}\n",
        signed_text(id["nic"]["total"].as_str().unwrap_or("0")),
        raters("nic"),
        if raters("nic") == 1 { "rater" } else { "raters" }
    ));
    // Delegations: the identity's, then each wallet's own.
    let all: Vec<(&J, String)> = s
        .delegations
        .iter()
        .map(|d| (d, "this identity".to_string()))
        .chain(s.wallet_delegations.iter().map(|d| (d, format!("wallet {}", d["holder"].as_str().unwrap_or("")))))
        .collect();
    out.push_str(&format!("\nDelegations ({})\n", all.len()));
    if all.is_empty() {
        out.push_str("  none\n");
    }
    for (d, covers) in all {
        let token = if d["allTokens"] == J::Bool(true) || d["allTokens"] == 1 {
            String::new()
        } else {
            format!(", token {}", d["tokenId"].as_str().unwrap_or(""))
        };
        let expiry =
            d["expiry"].as_str().and_then(|e| e.parse::<u64>().ok()).or_else(|| d["expiry"].as_u64()).unwrap_or(NEVER);
        out.push_str(&format!(
            "  {} for {}{token}: {} {}, {}, {}{}\n",
            use_case_name(d["useCase"].as_u64().unwrap_or(0)),
            collection_name(d["collection"].as_str().unwrap_or("")),
            d["delegate"].as_str().unwrap_or(""),
            expiry_text(expiry),
            covers,
            if d["source"] == "imported" { "imported" } else { "set on the chain" },
            if d["expired"] == J::Bool(true) { ", expired" } else { "" },
        ));
    }
    out
}

/// `validator identity show [WHO]`.
///
/// # Errors
///
/// The validator not running, an identity not found, or an answer this
/// build can't read.
pub fn run_show(p: &Parsed) -> Res<()> {
    let (data, api) = connect(p)?;
    let json = p.has("--json");
    if !json {
        println!("{}", common::data_dir_line(&data));
    }
    if let Some(w) = closed_words(&open_state(&api)?) {
        if json {
            println!("{}", json!({ "identity": null, "closed": w }));
        } else {
            println!("{w}");
        }
        return Ok(());
    }
    let own = own_wallet(&api);
    let who = match p.positional.first() {
        Some(s) => who_of(s)?,
        None => Who::Wallet(own.clone().ok_or_else(|| {
            Fail::usage("this validator names no wallet yet. Name one: validator identity show 0xWALLET (or a handle)")
        })?),
    };
    let at = if p.get("--at") == Some("head") { "?at=head" } else { "" };
    let Some(identity) = who.lookup(&api, at)? else {
        let words = format!("{} has no identity on the 6529 chain.", capital(&who.words()));
        if json {
            println!("{}", json!({ "identity": null }));
            return Ok(());
        }
        println!("{words}");
        if matches!(who, Who::Wallet(_)) {
            println!(
                "To start one: validator identity create --wallet {}",
                match &who {
                    Who::Wallet(a) => a.as_str(),
                    _ => "",
                }
            );
        }
        return Ok(());
    };
    let pid = identity["data"]["principalId"].as_str().unwrap_or("").to_string();
    let totals = id_get(&api, &format!("ratings/totals/{pid}{at}"))?.unwrap_or(J::Null);
    let delegations = id_get(&api, &format!("delegations/by-holder/{pid}{at}"))?
        .and_then(|v| v["data"].as_array().cloned())
        .unwrap_or_default();
    let mut wallet_delegations = Vec::new();
    for w in identity["data"]["wallets"].as_array().cloned().unwrap_or_default() {
        let Some(w) = w.as_str() else { continue };
        if let Some(v) = id_get(&api, &format!("delegations/by-holder/{w}{at}"))? {
            wallet_delegations.extend(v["data"].as_array().cloned().unwrap_or_default());
        }
    }
    let acct = account(&api, &pid);
    let v7 = rule_version(&api).is_some_and(|v| v >= NO_FUND_RULE_VERSION);
    let holdings = Some(acct["holdings"].clone()).filter(|h| v7 && h.is_object());
    // The amounts are the newest block's: the marks too, from the identity
    // view there.
    // A newest block this validator can't read yet (a 503) leaves the last
    // final block's marks, and a quiet note says so.
    let (marks, marks_final) = match (&holdings, at) {
        (None, _) => (None, false),
        (Some(_), "?at=head") => (Some(identity["data"].clone()), false),
        (Some(_), _) => match id_get(&api, &format!("identities/{pid}?at=head")) {
            Ok(v) => (v.map(|v| v["data"].clone()), false),
            Err(_) => (None, true),
        },
    };
    let listed = marks.as_ref().unwrap_or(&identity["data"]);
    let own_wallet = own.filter(|w| listed["wallets"].as_array().is_some_and(|a| a.iter().any(|x| x == w.as_str())));
    let shown = Shown {
        balance: acct["available"].as_str().and_then(|s| s.parse().ok()).unwrap_or(0),
        holdings,
        rules_v7: v7,
        marks,
        own_wallet,
        identity: identity["data"].clone(),
        totals,
        delegations,
        wallet_delegations,
    };
    if json {
        let mut v = json!({
            "identity": shown.identity,
            "ratings": shown.totals["data"],
            "delegations": shown.delegations,
            "walletDelegations": shown.wallet_delegations,
            "balance": shown.balance.to_string(),
            "read": identity["read"],
        });
        if let Some(h) = &shown.holdings {
            v["holdings"] = h.clone();
        }
        println!("{v}");
        return Ok(());
    }
    let (symbol, decimals) = currency(&api);
    print!("{}", render(&shown, &symbol, decimals));
    if marks_final {
        println!();
        println!("{MARKS_FINAL_WORDS}");
    }
    Ok(())
}

/// `identity show`'s note when the wallets' marks are the last final
/// block's, the newest block's identity view not readable yet.
pub const MARKS_FINAL_WORDS: &str =
    "The wallets' marks are from the last final block: this validator couldn't read the newest one yet.";

fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

fn connect(p: &Parsed) -> Res<(DataDir, Api)> {
    let data = common::found_data_dir(p);
    common::readable(&data, "identity", &[])?;
    let api = match Api::from_data_dir(&data) {
        Ok(api) => api,
        Err(ApiError::NotRunning(_)) if crate::status::holds_lock(&data) => {
            return Err(Fail::failed(
                "the validator runs without its page (validator run --no-ui), so it has no local API to read the \
                 chain from",
            ))
        }
        Err(e) => return Err(api_fail(e)),
    };
    Ok((data, api))
}

// ------------------------------------------------------------ drafts

/// A draft as the command keeps it until it is signed and sent.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DraftFile {
    /// `validator identity` draft file, version 1.
    pub kind: String,
    /// What it does, in words.
    pub what: String,
    /// The operation's name.
    pub op: String,
    /// The wallet that signs as the operation's signer.
    pub signer: String,
    /// A join's joining wallet, which signs too.
    pub joiner: Option<String>,
    /// The node's draft, unchanged (`POST /api/v1/chain/id/draft`'s data).
    pub draft: J,
    /// The signatures given so far.
    pub signatures: Vec<Signed>,
    /// The txId once sent.
    pub sent: Option<String>,
}

/// One signature of a draft.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed {
    pub role: u8,
    pub wallet: String,
    pub sig: String,
}

const DRAFT_KIND: &str = "validator identity draft 1";

impl DraftFile {
    /// The txId every signature signs.
    pub fn tx_id(&self) -> String {
        self.draft["txId"].as_str().unwrap_or("").to_string()
    }

    /// The wallets still to sign: (role, wallet).
    pub fn missing(&self) -> Vec<(u8, String)> {
        let mut need = vec![(ROLE_SIGNER, self.signer.clone())];
        if let Some(j) = &self.joiner {
            need.push((ROLE_JOINER, j.clone()));
        }
        need.retain(|(r, _)| !self.signatures.iter().any(|s| s.role == *r));
        need
    }

    /// Adds `sig` in the role of the wallet it recovers to.
    ///
    /// # Errors
    ///
    /// Not a signature over this draft's txId by a wallet it needs.
    pub fn add(&mut self, sig: &str) -> Res<(u8, String)> {
        let bytes = signature_of(sig)?;
        let digest = word32(&self.tx_id()).ok_or_else(|| Fail::failed("the draft file has no txId"))?;
        let by = keys::eip712::recover(&digest, &bytes)
            .map(|a| a.to_string().to_ascii_lowercase())
            .map_err(|_| Fail::usage("that signature isn't a valid signature of this draft"))?;
        let needed: Vec<(u8, String)> = {
            let mut n = vec![(ROLE_SIGNER, self.signer.clone())];
            if let Some(j) = &self.joiner {
                n.push((ROLE_JOINER, j.clone()));
            }
            n
        };
        let Some((role, wallet)) = needed.into_iter().find(|(_, w)| *w == by) else {
            let want: Vec<String> = self.missing().into_iter().map(|(_, w)| w).collect();
            return Err(Fail::usage(format!(
                "that signature is from {by}, which this draft doesn't need (it needs {}). Check that the wallet \
                 signed this draft's typed data with the right account",
                if want.is_empty() { "no more".to_string() } else { want.join(" and ") }
            )));
        };
        self.signatures.retain(|s| s.role != role);
        self.signatures.push(Signed { role, wallet: wallet.clone(), sig: hex_bytes(&bytes) });
        self.signatures.sort_by_key(|s| s.role);
        Ok((role, wallet))
    }

    /// What `POST /submit` takes: the unsigned bytes and the signatures.
    pub fn submit_body(&self) -> J {
        let sigs: Vec<J> =
            self.signatures.iter().map(|s| json!({ "role": s.role, "keyType": 1, "sig": s.sig })).collect();
        json!({ "unsigned": self.draft["unsigned"], "signatures": sigs })
    }

    /// When the draft stops being signable, Unix ms.
    pub fn expires_ms(&self) -> u64 {
        let e = &self.draft["envelope"]["header"]["expiresAt"];
        e.as_str().and_then(|s| s.parse().ok()).or_else(|| e.as_u64()).unwrap_or(0)
    }
}

/// An operation to draft: its name, principal, signer and body.
#[derive(Clone, Debug, PartialEq)]
pub struct Op {
    pub op: String,
    /// The identity it acts for; `None` for principal zero (the signing
    /// wallet's own address account).
    pub principal: Option<String>,
    pub signer: String,
    pub joiner: Option<String>,
    pub body: J,
    pub what: String,
    pub valid_ms: Option<u64>,
}

impl Op {
    /// `POST /draft`'s request.
    pub fn request(&self) -> J {
        let mut r = json!({ "opType": self.op, "signer": self.signer, "body": self.body });
        if let Some(p) = &self.principal {
            r["principal"] = json!(p);
        }
        if let Some(v) = self.valid_ms {
            r["validForMs"] = json!(v);
        }
        r
    }
}

/// Checks the node's draft against what was asked before any wallet sees
/// it: the operation, its principal, its signers and its body, field for
/// field. A draft that differs is never written.
///
/// # Errors
///
/// The first difference, in words.
pub fn check_draft(op: &Op, d: &J) -> Res<()> {
    let differs = |what: &str| {
        Err(Fail::failed(format!("this validator drafted something else ({what}), so nothing was written")))
    };
    if d["opName"].as_str() != Some(op.op.as_str()) {
        return differs("the operation");
    }
    let principal = d["envelope"]["header"]["principal"].as_str().unwrap_or("");
    let want = op.principal.clone().unwrap_or_else(|| format!("0x{}", "0".repeat(64)));
    if principal != want {
        return differs("the identity it acts for");
    }
    let body = typed_body(d);
    if let Some(fields) = op.body.as_object() {
        for (k, v) in fields {
            // Unlike a hex value, the exact case of the handle is signed.
            let matches = if matches!(op.op.as_str(), "HANDLE_CLAIM" | "HANDLE_RELEASE")
                && matches!(k.as_str(), "handle" | "expectedCurrent")
            {
                v == &body[k]
            } else {
                same(v, &body[k])
            };
            if !matches {
                return differs(&format!("its {k}"));
            }
        }
    }
    let signers: Vec<String> = d["signatures"]
        .as_array()
        .map(|a| a.iter().filter_map(|s| s["signer"].as_str().map(str::to_ascii_lowercase)).collect())
        .unwrap_or_default();
    let mut want = vec![op.signer.clone()];
    want.extend(op.joiner.clone());
    if signers != want {
        return differs("the wallets that sign");
    }
    if d["txId"].as_str().and_then(word32).is_none() || !d["unsigned"].is_string() {
        return differs("no txId");
    }
    Ok(())
}

/// A draft's body as its typed data carries it.
fn typed_body(d: &J) -> &J {
    let msg = &d["typedData"]["message"];
    if msg["body"].is_object() {
        &msg["body"]
    } else {
        msg
    }
}

/// Whether the typed data's `got` says what was asked, `want`: numbers
/// by their decimal digits (a large one comes as a string), hex in either
/// case, lists item by item, objects field by field; a value asked as
/// null (an absent optional) is the chain's default, not compared.
pub fn same(want: &J, got: &J) -> bool {
    let digits = |v: &J| match v {
        J::Number(n) => Some(n.to_string()),
        J::String(s) if !s.is_empty() && s.trim_start_matches('-').bytes().all(|b| b.is_ascii_digit()) => {
            Some(s.clone())
        }
        _ => None,
    };
    match (want, got) {
        (J::Null, _) => true,
        (J::String(a), J::String(b)) => a.eq_ignore_ascii_case(b),
        (J::Array(a), J::Array(b)) => a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same(x, y)),
        (J::Object(a), J::Object(_)) => a.iter().all(|(k, v)| same(v, &got[k])),
        (J::Bool(a), J::Bool(b)) => a == b,
        (J::Bool(a), J::Number(n)) => n.as_u64() == Some(u64::from(*a)),
        _ => matches!((digits(want), digits(got)), (Some(x), Some(y)) if x == y),
    }
}

/// Drafts `op`, checks the draft, writes it and its typed data, and says
/// how to sign; then, at a terminal, asks for the signatures and sends.
fn draft_and_sign(p: &Parsed, api: &Api, op: Op) -> Res<()> {
    let interactive = std::io::IsTerminal::is_terminal(&std::io::stdin()) && !p.has("--json");
    draft_to(p, api, op, interactive).map(|_| ())
}

/// [`draft_and_sign`], at a terminal or not; the draft file's path.
fn draft_to(p: &Parsed, api: &Api, op: Op, interactive: bool) -> Res<PathBuf> {
    if into_identity(&op.op, &op.body) {
        no_fund(api)?;
    }
    let d = post(api, "draft", &op.request())?;
    check_draft(&op, &d)?;
    let file = DraftFile {
        kind: DRAFT_KIND.into(),
        what: op.what.clone(),
        op: op.op.clone(),
        signer: op.signer.clone(),
        joiner: op.joiner.clone(),
        draft: d,
        signatures: Vec::new(),
        sent: None,
    };
    if p.has("--json") {
        println!("{}", serde_json::to_string(&file.draft).unwrap_or_default());
    }
    let path = match p.get("--out") {
        Some(o) => PathBuf::from(o),
        None => PathBuf::from(default_name(&file)),
    };
    save(&path, &file)?;
    let typed_path = typed_name(&path);
    let typed = serde_json::to_vec_pretty(&file.draft["typedData"]).map_err(|e| Fail::failed(e.to_string()))?;
    common::write_file(&typed_path, &typed, false)
        .map_err(|e| Fail::failed(format!("{}: {e}", common::shown(&typed_path))))?;
    let (symbol, decimals) = currency(api);
    let say = |s: String| {
        if p.has("--json") {
            eprintln!("{s}");
        } else {
            println!("{s}");
        }
    };
    say(format!("Drafted: {}.", file.what));
    // Every command drafts for the signing wallet's own identity, but
    // `identity draft --identity`, which names any principal: a person's
    // or another account, as the node shows it, when an account pays.
    let whose = whose_of(api, &op, p.get("--identity").is_some(), &file.draft);
    say(fee_words(&op, &file.draft, whose, &symbol, decimals, |pid| balance(api, pid)));
    if let Some(note) = claim_note(&file.draft) {
        say(note.to_string());
    }
    say(format!(
        "Sign it before {} with {}.",
        common::time_of(file.expires_ms() / 1000),
        match &file.joiner {
            Some(j) => format!(
                "both wallets, in either order: {} (a wallet of the identity) and {j} (the joining wallet)",
                file.signer
            ),
            None => file.signer.clone(),
        }
    ));
    say(format!("The draft:      {}", common::shown(&path)));
    say(format!(
        "Its typed data: {}  (for eth_signTypedData_v4, or `cast wallet sign --data --from-file`)",
        common::shown(&typed_path)
    ));
    say(format!("Its digest:     {}  (what the signature signs)", file.tx_id()));
    if !interactive {
        say(format!("Then: validator identity submit {} --sig 0xSIGNATURE", common::shell_word(&common::shown(&path))));
        return Ok(path);
    }
    sign_at_terminal(api, &path, file, p.has("--wait"))?;
    Ok(path)
}

/// Whose account a draft's principal is, as its fee line names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whose {
    /// The signing wallet's own identity.
    Own,
    /// Another identity (a person), named with `identity draft --identity`.
    Person,
    /// Anything else named so: a shared account, or one the node doesn't
    /// show as a person.
    Other,
}

/// Whose account `op`'s principal is, for its draft `d`'s fee line: the
/// signing wallet's own identity unless it was named by hand (`named`,
/// `identity draft --identity`); one named by hand, when the draft's payer
/// is that account, as the node's identity view shows it at the head: a
/// person's (the signing wallet's own when its wallets include the signer),
/// or anything else (a shared account, whatever its members).
fn whose_of(api: &Api, op: &Op, named: bool, d: &J) -> Whose {
    let Some(pid) = op.principal.as_deref().filter(|_| named) else {
        return if named { Whose::Other } else { Whose::Own };
    };
    if d["feePayer"]["kind"] != "identity" {
        return Whose::Other;
    }
    let Ok(Some(v)) = id_get(api, &format!("identities/{pid}?at=head")) else { return Whose::Other };
    let view = &v["data"];
    if view["kind"] != "person" {
        return Whose::Other;
    }
    let signer = json!(op.signer);
    if view["wallets"].as_array().is_some_and(|w| w.iter().any(|x| same(&signer, x))) {
        Whose::Own
    } else {
        Whose::Person
    }
}

/// A draft's fee line: the most it costs and who pays it. From rule
/// version 7 (the draft's own `ruleVersion`), as its `feePayer` says
/// (`{ kind: "identity" | "wallet", account }`): "Paid by wallet 0x..." or
/// "Paid from your identity's leftover" when the principal is the signing
/// wallet's own identity, "Paid from 0x...'s leftover" for another person's
/// and "Paid from 0x...'s own balance" for anything else (`whose`: a
/// principal named with `identity draft --identity`, a shared account say);
/// null for AWARD_CLAIM and PENDING_CLAIM, which pay from what they claim.
/// Under rule version 6, or from a node whose draft doesn't say, the words
/// before it: the identity's balance (`held`), or the signing wallet's own.
pub fn fee_words(op: &Op, d: &J, whose: Whose, symbol: &str, decimals: u32, held: impl FnOnce(&str) -> u128) -> String {
    let fee = d["fee"]["maxFee"].as_str().and_then(|f| f.parse::<u128>().ok()).unwrap_or(0);
    let most = format!("The fee is at most {} {symbol}", amount_text(fee.max(1), decimals));
    let v7 = uint_of(&d["envelope"]["header"]["ruleVersion"]).is_some_and(|v| v >= NO_FUND_RULE_VERSION);
    if let Some(fp) = d.get("feePayer").filter(|_| v7) {
        match (fp["kind"].as_str(), fp["account"].as_str()) {
            (Some("wallet"), Some(a)) => return format!("{most}. Paid by wallet {a}."),
            (Some("identity"), Some(a)) => {
                return match whose {
                    Whose::Own => format!("{most}. Paid from your identity's leftover."),
                    Whose::Person => format!("{most}. Paid from {a}'s leftover."),
                    Whose::Other => format!("{most}. Paid from {a}'s own balance."),
                };
            }
            _ if fp.is_null() && matches!(op.op.as_str(), "AWARD_CLAIM" | "PENDING_CLAIM") => {
                return format!("{most}. Paid from the claimed amount.");
            }
            _ => {}
        }
    }
    let payer = match &op.principal {
        Some(pid) => format!("the identity's balance ({} {symbol})", amount_text(held(pid), decimals)),
        None => format!("{}'s own balance", op.signer),
    };
    format!("{most}, paid from {payer}.")
}

fn default_name(f: &DraftFile) -> String {
    let op = f.op.to_ascii_lowercase().replace('_', "-");
    let id = f.tx_id();
    format!("identity-{op}-{}.json", id.get(2..10).unwrap_or("draft"))
}

/// The typed data's file beside the draft: `X.json` -> `X.typed.json`.
pub fn typed_name(path: &Path) -> PathBuf {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("identity-draft");
    path.with_file_name(format!("{stem}.typed.json"))
}

fn save(path: &Path, f: &DraftFile) -> Res<()> {
    let bytes = serde_json::to_vec_pretty(f).map_err(|e| Fail::failed(e.to_string()))?;
    common::write_file(path, &bytes, false).map_err(|e| Fail::failed(format!("{}: {e}", common::shown(path))))
}

fn load(path: &Path) -> Res<DraftFile> {
    let text = std::fs::read_to_string(path).map_err(|e| Fail::failed(format!("{}: {e}", common::shown(path))))?;
    let f: DraftFile = serde_json::from_str(&text)
        .map_err(|e| Fail::failed(format!("{}: not a draft of validator identity ({e})", common::shown(path))))?;
    if f.kind != DRAFT_KIND {
        return Err(Fail::failed(format!("{}: not a draft of validator identity", common::shown(path))));
    }
    Ok(f)
}

/// At a terminal: asks for each signature still missing, then sends.
fn sign_at_terminal(api: &Api, path: &Path, mut file: DraftFile, wait: bool) -> Res<()> {
    let stdin = std::io::stdin();
    while let Some((_, wallet)) = file.missing().first().cloned() {
        println!("\nPaste the signature from {wallet}, or press Enter to stop here:");
        let mut line = String::new();
        if stdin.read_line(&mut line).map_err(|e| Fail::failed(e.to_string()))? == 0 || line.trim().is_empty() {
            println!(
                "Stopped. The draft keeps what was signed. Later: validator identity submit {} --sig 0xSIGNATURE",
                common::shell_word(&common::shown(path))
            );
            return Ok(());
        }
        match file.add(line.trim()) {
            Ok((_, w)) => {
                println!("Signed by {w}.");
                save(path, &file)?;
            }
            Err(f) => println!("{}", f.msg),
        }
    }
    send(api, path, &mut file, wait)
}

/// Sends a draft whose signatures are all in, and says what happened.
fn send(api: &Api, path: &Path, file: &mut DraftFile, wait: bool) -> Res<()> {
    let now_ms = common::unix_now().saturating_mul(1000);
    if file.expires_ms() > 0 && now_ms > file.expires_ms() {
        return Err(Fail::failed(format!(
            "this draft expired at {}. Draft it again; nothing was sent",
            common::time_of(file.expires_ms() / 1000)
        )));
    }
    // A transfer into an identity drafted before rule version 7, sent after.
    if into_identity(&file.op, typed_body(&file.draft)) {
        no_fund(api)?;
    }
    let r = post(api, "submit", &file.submit_body())?;
    let id = r["txId"].as_str().unwrap_or_else(|| file.draft["txId"].as_str().unwrap_or("")).to_string();
    file.sent = Some(id.clone());
    save(path, file)?;
    println!("Sent: {}.", file.what);
    println!("Its ID: {id}");
    if !wait {
        println!("A block usually takes it within a minute. Follow it: validator identity tx {id} --wait");
        return Ok(());
    }
    follow(api, &id)
}

/// `GET tx/{id}` until final, failed, or 15 minutes.
fn follow(api: &Api, id: &str) -> Res<()> {
    let start = std::time::Instant::now();
    let mut last = String::new();
    loop {
        let (words, done) = tx_words(id_get(api, &format!("tx/{id}"))?.as_ref());
        if words != last {
            println!("{words}");
            last = words;
        }
        if done {
            return Ok(());
        }
        if start.elapsed() > Duration::from_secs(900) {
            println!("Still not final after 15 minutes. Check later: validator identity tx {id}");
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(3));
    }
}

/// A transaction's state in words, and whether it is settled (final or
/// failed).
pub fn tx_words(v: Option<&J>) -> (String, bool) {
    let Some(v) = v else {
        return (
            "This validator doesn't know that operation: it isn't in its pool or on its chain. If it was just sent, \
             ask again in a moment."
                .into(),
            false,
        );
    };
    let d = &v["data"];
    let height = d["height"].as_u64().map(|h| grouped(u128::from(h))).unwrap_or_default();
    match d["status"].as_str().unwrap_or("") {
        "pending" => ("Waiting for a block in this validator's pool.".into(), false),
        "in_block" => (format!("In block {height}. Final in about 10 minutes."), false),
        "final" => (format!("Final, in block {height}."), true),
        "failed" => {
            let r = &d["result"];
            let name = r["name"].as_str().unwrap_or("");
            let words = refusal_words(&format!("{} {name}, detail {}", r["code"].as_str().unwrap_or(""), r["detail"]));
            (format!("It failed in block {height} and paid its fee: {words}"), true)
        }
        other => (format!("This validator says it is {other}."), false),
    }
}

// ------------------------------------------------------------ the commands

/// The signing wallet: `--wallet`, else this validator's.
fn signer(p: &Parsed, api: &Api) -> Res<String> {
    match p.get("--wallet") {
        Some(w) => address_of(w, "--wallet"),
        None => own_wallet(api).ok_or_else(|| Fail::usage("name the wallet that signs: --wallet 0xWALLET")),
    }
}

/// The identity `wallet` belongs to: its id and handle.
fn identity_of_wallet(api: &Api, wallet: &str) -> Res<(String, Option<String>, J)> {
    let v = id_get(api, &format!("identities/by-wallet/{wallet}?at=head"))?.ok_or_else(|| {
        Fail::failed(format!(
            "{wallet} belongs to no identity on the 6529 chain. Sign with one of the identity's wallets, or start \
             one: validator identity create --wallet {wallet}"
        ))
    })?;
    let d = v["data"].clone();
    Ok((d["principalId"].as_str().unwrap_or("").to_string(), d["handle"].as_str().map(String::from), d))
}

fn named(handle: &Option<String>, pid: &str) -> String {
    handle.as_deref().map(shown_handle).unwrap_or_else(|| format!("the identity {}", short(pid)))
}

/// Opens the validator, and refuses while identities are closed.
fn open_api(p: &Parsed) -> Res<(Api, String)> {
    let (_, api) = connect(p)?;
    match open_state(&api)? {
        IdState::Open { currency } => Ok((api, currency)),
        o => Err(Fail::failed(closed_words(&o).unwrap_or_default())),
    }
}

/// `validator identity create`.
///
/// # Errors
///
/// As every operation: usage, the validator, the chain's refusal.
pub fn run_create(p: &Parsed) -> Res<()> {
    let (api, _) = open_api(p)?;
    create(p, &api)
}

/// [`run_create`] on a validator whose identities are open: from rule
/// version 8 a handle is refused before anything is read or drafted.
fn create(p: &Parsed, api: &Api) -> Res<()> {
    if p.get("--handle").is_some() && rule_version(api).is_some_and(|v| v >= HANDLE_LIMITS_RULE_VERSION) {
        return Err(Fail::failed(CREATE_NO_HANDLE_WORDS));
    }
    let wallet = signer(p, api)?;
    if id_get(api, &format!("identities/by-wallet/{wallet}?at=head"))?.is_some() {
        return Err(Fail::failed(format!("{wallet} already belongs to an identity: validator identity show {wallet}")));
    }
    if let Some(when) = rejoin_wait(api, &wallet, None)? {
        return Err(Fail::failed(format!(
            "{wallet} left an identity recently. It can join or create another identity after {when}"
        )));
    }
    let handle = match p.get("--handle") {
        Some(h) => {
            let h = h.trim_start_matches('@').to_ascii_lowercase();
            if !chain_tx::text::is_handle(&h) {
                return Err(Fail::usage(format!("--handle {h:?}: 3 to 15 of a-z, 0-9 and _")));
            }
            h
        }
        None => String::new(),
    };
    let cid = match p.get("--profile-cid") {
        Some(c) => cid_of(c)?,
        None => "0x".into(),
    };
    let what = if handle.is_empty() {
        format!("start an identity with {wallet}")
    } else {
        format!("start the identity {handle} with {wallet}")
    };
    let body = json!({ "handle": handle, "profileDocCid": cid });
    draft_and_sign(
        p,
        api,
        Op { op: "IDENTITY_CREATE".into(), principal: None, signer: wallet, joiner: None, body, what, valid_ms: None },
    )
}

fn cid_of(s: &str) -> Res<String> {
    let t = s.trim();
    if t.eq_ignore_ascii_case("none") || t == "0x" {
        return Ok("0x".into());
    }
    let h = t.strip_prefix("0x").ok_or_else(|| Fail::usage(format!("{t:?}: a CID's bytes as 0x hex, or none")))?;
    if h.len() % 2 != 0 || h.len() > 128 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Fail::usage(format!("{t:?}: a CID's bytes as 0x hex (at most 64 bytes), or none")));
    }
    Ok(format!("0x{}", h.to_ascii_lowercase()))
}

/// `validator identity profile`: PROFILE_REPLACE with a new document CID.
///
/// # Errors
///
/// As every operation.
pub fn run_profile(p: &Parsed) -> Res<()> {
    let (api, _) = open_api(p)?;
    let wallet = signer(p, &api)?;
    let (pid, handle, d) = identity_of_wallet(&api, &wallet)?;
    let cid = cid_of(p.get("--cid").ok_or_else(|| Fail::usage("--cid: the profile document's CID, or none"))?)?;
    let version = d["profile"]["version"].as_u64().unwrap_or(0);
    let what = if cid == "0x" {
        format!("clear the profile of {}", named(&handle, &pid))
    } else {
        format!("set the profile of {} to the document {cid}", named(&handle, &pid))
    };
    let body = json!({ "expectedVersion": version, "docCid": cid });
    draft_and_sign(
        p,
        &api,
        Op {
            op: "PROFILE_REPLACE".into(),
            principal: Some(pid),
            signer: wallet,
            joiner: None,
            body,
            what,
            valid_ms: None,
        },
    )
}

/// `validator identity handle`: HANDLE_CLAIM.
///
/// # Errors
///
/// As every operation; a handle that is taken or reserved.
pub fn run_handle(p: &Parsed) -> Res<()> {
    let (api, _) = open_api(p)?;
    claim_handle(p, &api)
}

/// [`run_handle`] on a validator whose identities are open: from rule
/// version 8 a claim the identity's limits stop ([`claim_open`]) is asked
/// of the node's draft first ([`probe_claim`]), nothing signed, before the
/// handle is looked up and the claim drafted and signed.
fn claim_handle(p: &Parsed, api: &Api) -> Res<()> {
    let wallet = signer(p, api)?;
    let (pid, handle, d) = identity_of_wallet(api, &wallet)?;
    let want = p.get("--handle").ok_or_else(|| Fail::usage("--handle: the handle to claim"))?;
    let name = want.trim_start_matches('@');
    let want = if let Some(suffix) = name.strip_prefix("T-").or_else(|| name.strip_prefix("t-")) {
        let canonical = format!("{}{suffix}", chain_tx::text::TEST_HANDLE_PREFIX);
        if !chain_tx::text::is_test_handle(&canonical) {
            return Err(Fail::usage("Use T- followed by 8 to 13 characters from a-z, 0-9 and _."));
        }
        if d["handleClaim"]["testPrefix"] != chain_tx::text::TEST_HANDLE_PREFIX {
            return Err(Fail::failed("This validator does not offer T- handles yet."));
        }
        canonical
    } else {
        name.to_ascii_lowercase()
    };
    if !handle_ok(&want) {
        return Err(Fail::usage(format!(
            "--handle {want:?}: use 3 to 15 of a-z, 0-9 and _ or T- followed by 8 to 13."
        )));
    }
    let shown = shown_handle(&want);
    let what = match &handle {
        Some(old) => format!("change the handle {} to {shown}", shown_handle(old)),
        None => format!("claim the handle {shown} for the identity {}", short(&pid)),
    };
    let body = json!({ "handle": want, "expectedCurrent": handle.clone().unwrap_or_default() });
    let op = Op {
        op: "HANDLE_CLAIM".into(),
        principal: Some(pid.clone()),
        signer: wallet,
        joiner: None,
        body,
        what,
        valid_ms: None,
    };
    // Rule version 8: a claim the identity's view says won't go is asked
    // of the node's draft first, nothing signed or written.
    let claim = &d["handleClaim"];
    if !claim_open(claim, &want) {
        probe_claim(api, &op, claim)?;
    }
    if let Some(h) = id_get(api, &format!("handles/{want}?at=head"))? {
        if h["data"]["available"] == J::Bool(false) && h["data"]["principalId"].as_str() != Some(pid.as_str()) {
            let status = h["data"]["status"].as_str().unwrap_or("taken");
            return Err(Fail::failed(format!("the handle {shown} is {status}; pick another")));
        }
    }
    draft_and_sign(p, api, op)
}

/// A claim the identity's view says won't go ([`claim_open`]), asked of
/// the node's draft with nothing signed or written. Its refusal comes in
/// the node's own words, with what the view adds ([`claim_facts`]). A
/// draft that passes all the same goes on, and the handle is looked up as
/// any claim's: the view's reason may be gone (the wait over, short handles
/// open, more TDH). But when the view said "tdh" and the draft can't check
/// the TDH now (its `handleClaimTdh`, a TDH day turning or the lists not
/// read here), the claim stops: signed, it could be refused with its fee
/// charged ([`TDH_UNREAD_WORDS`]).
fn probe_claim(api: &Api, op: &Op, claim: &J) -> Res<()> {
    let d = post(api, "draft", &op.request()).map_err(|f| with_claim_facts(f, claim))?;
    check_draft(op, &d)?;
    if claim_note(&d).is_some() {
        match claim["reason"].as_str() {
            Some("tdh") => return Err(Fail::failed(TDH_UNREAD_WORDS)),
            Some("level") => return Err(Fail::failed(
                "This validator can't check the identity's Level now. Its last Level was too low. Nothing was signed.",
            )),
            _ => {}
        }
    }
    Ok(())
}

/// A refusal of a claim with what the identity's view adds, when it is one
/// of the handler's (HANDLE_REFUSALS); any other failure as it is.
fn with_claim_facts(f: Fail, claim: &J) -> Fail {
    if HANDLE_REFUSALS.iter().any(|c| f.msg.contains(&format!(" {c})"))) {
        Fail { msg: with_facts(&f.msg, &claim_facts(claim)), ..f }
    } else {
        f
    }
}

/// `validator identity join`: IDENTITY_JOIN, a wallet added to the
/// identity, signed by a wallet of it and by the wallet joining.
///
/// # Errors
///
/// As every operation; a wallet already in an identity, or a full one.
pub fn run_join(p: &Parsed) -> Res<()> {
    let (api, _) = open_api(p)?;
    let wallet = signer(p, &api)?;
    let new = address_of(
        p.get("--new-wallet").ok_or_else(|| Fail::usage("--new-wallet: the wallet to add"))?,
        "--new-wallet",
    )?;
    if new == wallet {
        return Err(Fail::usage("--new-wallet: another wallet than the one that signs for the identity"));
    }
    let (pid, handle, d) = identity_of_wallet(&api, &wallet)?;
    if d["wallets"].as_array().is_some_and(|a| a.len() >= MAX_WALLETS) {
        return Err(Fail::failed(format!(
            "{} already holds {MAX_WALLETS} wallets, the most an identity holds",
            named(&handle, &pid)
        )));
    }
    if let Some(other) = id_get(&api, &format!("identities/by-wallet/{new}?at=head"))? {
        let theirs = other["data"]["principalId"].as_str().unwrap_or("");
        return Err(Fail::failed(if theirs == pid {
            format!("{new} is already a wallet of {}", named(&handle, &pid))
        } else {
            format!(
                "{new} already belongs to another identity. It can join this one {} after it leaves that one",
                wait_words(rejoin_wait_ms(&api))
            )
        }));
    }
    if let Some(when) = rejoin_wait(&api, &new, Some(&pid))? {
        return Err(Fail::failed(format!(
            "{new} left another identity recently. It can join another identity after {when}"
        )));
    }
    let what = format!("add {new} to {}", named(&handle, &pid));
    let body = json!({ "wallet": new });
    let valid = Some(p.get("--valid-hours").map_or(Ok(JOIN_VALID_MS), hours_ms)?);
    draft_and_sign(
        p,
        &api,
        Op {
            op: "IDENTITY_JOIN".into(),
            principal: Some(pid),
            signer: wallet,
            joiner: Some(new),
            body,
            what,
            valid_ms: valid,
        },
    )
}

/// A removed wallet's wait before it joins or starts another identity
/// when the chain doesn't say: row 6's rejoinWaitMs, a day (the owner's
/// ruling, 22 Nov).
pub const REJOIN_WAIT_DEFAULT_MS: u64 = 86_400_000;

/// The chain's rejoin wait, from the operations the next block's rules run
/// (`ops`' `rejoinWaitMs`), else [`REJOIN_WAIT_DEFAULT_MS`].
fn rejoin_wait_ms(api: &Api) -> u64 {
    id_get(api, "ops").ok().flatten().and_then(|v| v["data"]["rejoinWaitMs"].as_u64()).unwrap_or(REJOIN_WAIT_DEFAULT_MS)
}

/// A wait in words: "a day", "3 days", "an hour", "2 hours", "90 minutes".
pub fn wait_words(ms: u64) -> String {
    const HOUR: u64 = 3_600_000;
    const DAY: u64 = 24 * HOUR;
    let unit = |n: u64, one: &str, many: &str| if n == 1 { one.to_string() } else { format!("{n} {many}") };
    if ms >= DAY && ms.is_multiple_of(DAY) {
        unit(ms / DAY, "a day", "days")
    } else if ms >= HOUR && ms.is_multiple_of(HOUR) {
        unit(ms / HOUR, "an hour", "hours")
    } else {
        unit(ms.div_ceil(60_000), "a minute", "minutes")
    }
}

/// When `wallet`, out of every identity now, may join one again: `None`
/// when it may now (it never left one, its wait is over, or it left
/// `joining` itself, which it may rejoin at once), else the time in words.
/// The wait is the chain's rejoinWaitMs ([`rejoin_wait_ms`]).
fn rejoin_wait(api: &Api, wallet: &str, joining: Option<&str>) -> Res<Option<String>> {
    let Some(m) = id_get(api, &format!("membership/wallets/{wallet}?at=head"))? else { return Ok(None) };
    Ok(rejoin_from(&m["data"], joining, common::unix_now().saturating_mul(1000), rejoin_wait_ms(api)))
}

/// [`rejoin_wait`]'s rule over a wallet's membership answer at `now_ms`,
/// with the chain's wait `wait_ms`.
pub fn rejoin_from(m: &J, joining: Option<&str>, now_ms: u64, wait_ms: u64) -> Option<String> {
    let left = m["leftAt"].as_object()?;
    if m["principalId"].is_string() {
        return None;
    }
    if joining.is_some() && left.get("from").and_then(J::as_str) == joining {
        return None;
    }
    let from = left.get("leftMs").and_then(J::as_u64)?.saturating_add(wait_ms);
    (now_ms < from).then(|| common::time_of(from / 1000))
}

/// `--valid-hours`: 1 to [`MAX_JOIN_VALID_HOURS`], as milliseconds; else a
/// usage error.
fn hours_ms(h: &str) -> Res<u64> {
    match h.trim().parse::<u64>() {
        Ok(n) if (1..=MAX_JOIN_VALID_HOURS).contains(&n) => Ok(n * 3_600_000),
        Ok(n) if n > MAX_JOIN_VALID_HOURS => {
            Err(Fail::usage(format!("A join stays signable for at most {MAX_JOIN_VALID_HOURS} hours.")))
        }
        _ => Err(Fail::usage(format!("--valid-hours {h:?}: a whole number of hours, 1 to {MAX_JOIN_VALID_HOURS}"))),
    }
}

/// `validator identity remove`: IDENTITY_REMOVE.
///
/// # Errors
///
/// As every operation; the last wallet, or a wallet not of the identity.
pub fn run_remove(p: &Parsed) -> Res<()> {
    let (api, _) = open_api(p)?;
    let wallet = signer(p, &api)?;
    let gone = leaving_wallet(p, &wallet)?;
    let (pid, handle, d) = identity_of_wallet(&api, &wallet)?;
    let wallets: Vec<String> = d["wallets"]
        .as_array()
        .map(|a| a.iter().filter_map(|w| w.as_str().map(String::from)).collect())
        .unwrap_or_default();
    if !wallets.contains(&gone) {
        return Err(Fail::failed(format!("{gone} isn't one of the wallets of {}", named(&handle, &pid))));
    }
    if wallets.len() < 2 {
        return Err(Fail::failed("an identity's last wallet can't be removed"));
    }
    if !p.has("--json") {
        let until = common::unix_now().saturating_mul(1000).saturating_add(rejoin_wait_ms(&api));
        println!(
            "After this, {gone} can't join or create another identity until {}. It can rejoin {} at any time.",
            common::time_of(until / 1000),
            named(&handle, &pid)
        );
    }
    let what = format!("take {gone} out of {}", named(&handle, &pid));
    let body = json!({ "wallet": gone });
    draft_and_sign(
        p,
        &api,
        Op {
            op: "IDENTITY_REMOVE".into(),
            principal: Some(pid),
            signer: wallet,
            joiner: None,
            body,
            what,
            valid_ms: None,
        },
    )
}

/// The wallet `identity remove` takes out: `--remove`, which must be the
/// signing wallet for this command. Reject a mismatch before reading
/// the identity or drafting a request.
fn leaving_wallet(p: &Parsed, wallet: &str) -> Res<String> {
    let gone = address_of(
        p.get("--remove").ok_or_else(|| Fail::usage("--remove: the signing wallet, which leaves its identity"))?,
        "--remove",
    )?;
    if !gone.eq_ignore_ascii_case(wallet) {
        return Err(Fail::usage(format!(
            "{gone} isn't the signing wallet, {wallet}. This command removes the signing wallet. \
             Sign with the wallet you want to remove (--wallet {gone})."
        )));
    }
    Ok(gone)
}

/// The delegation fields both delegation commands take.
fn delegation_fields(p: &Parsed) -> Res<(String, String, u16, u8, String)> {
    let delegate = address_of(
        p.get("--delegate").ok_or_else(|| Fail::usage("--delegate: the wallet delegated to"))?,
        "--delegate",
    )?;
    let use_case = use_case_of(
        p.get("--use-case")
            .ok_or_else(|| Fail::usage("--use-case: a number or a name (all, minting, airdrops, ...)"))?,
    )?;
    let collection = collection_of(p.get("--collection").unwrap_or("any"))?;
    let (all_tokens, token) = match p.get("--token") {
        Some(t) => (0u8, token_of(t)?),
        None => (1u8, format!("0x{}", "0".repeat(64))),
    };
    Ok((collection, delegate, use_case, all_tokens, token))
}

/// `validator identity delegate`: DELEGATION_SET, for the whole identity,
/// or with `--wallet-scope` for the signing wallet alone (as
/// NFTDelegation's).
///
/// # Errors
///
/// As every operation.
pub fn run_delegate(p: &Parsed) -> Res<()> {
    let (api, _) = open_api(p)?;
    let wallet = signer(p, &api)?;
    let (collection, delegate, use_case, all_tokens, token) = delegation_fields(p)?;
    let expiry = expiry_of(p.get("--until").unwrap_or("never"))?;
    let (principal, whose) = if p.has("--wallet-scope") {
        (None, format!("{wallet} alone"))
    } else {
        let (pid, handle, _) = identity_of_wallet(&api, &wallet)?;
        let n = named(&handle, &pid);
        (Some(pid), n)
    };
    let what = format!(
        "delegate {} for {} to {delegate}, {}, for {whose}",
        use_case_name(u64::from(use_case)),
        collection_name(&collection),
        expiry_text(expiry)
    );
    let body = json!({
        "collection": collection,
        "delegate": delegate,
        "useCase": use_case,
        "allTokens": all_tokens,
        "tokenId": token,
        "expiry": expiry.to_string(),
    });
    draft_and_sign(
        p,
        &api,
        Op { op: "DELEGATION_SET".into(), principal, signer: wallet, joiner: None, body, what, valid_ms: None },
    )
}

/// `validator identity revoke`: DELEGATION_REVOKE of the identity's
/// record, of the signing wallet's own (`--wallet-scope`), or of another
/// of the identity's wallets' own records (`--of-wallet`).
///
/// # Errors
///
/// As every operation; no such record.
pub fn run_revoke(p: &Parsed) -> Res<()> {
    let (api, _) = open_api(p)?;
    let wallet = signer(p, &api)?;
    let (collection, delegate, use_case, all_tokens, token) = delegation_fields(p)?;
    let word = |a: &str| format!("0x{}{}", "0".repeat(24), a.trim_start_matches("0x"));
    let (principal, scope, holder, whose) = if p.has("--wallet-scope") {
        (None, 2u8, word(&wallet), format!("{wallet}'s own"))
    } else {
        let (pid, handle, d) = identity_of_wallet(&api, &wallet)?;
        match p.get("--of-wallet") {
            Some(w) => {
                let w = address_of(w, "--of-wallet")?;
                if !d["wallets"].as_array().is_some_and(|a| a.iter().any(|x| x == w.as_str())) {
                    return Err(Fail::failed(format!("{w} isn't one of the wallets of {}", named(&handle, &pid))));
                }
                (Some(pid), 2u8, word(&w), format!("{w}'s own"))
            }
            None => {
                let n = named(&handle, &pid);
                (Some(pid.clone()), 1u8, pid, format!("{n}'s"))
            }
        }
    };
    let what = format!(
        "revoke {whose} delegation of {} for {} to {delegate}",
        use_case_name(u64::from(use_case)),
        collection_name(&collection)
    );
    let body = json!({
        "scope": scope,
        "holder": holder,
        "collection": collection,
        "delegate": delegate,
        "useCase": use_case,
        "allTokens": all_tokens,
        "tokenId": token,
    });
    draft_and_sign(
        p,
        &api,
        Op { op: "DELEGATION_REVOKE".into(), principal, signer: wallet, joiner: None, body, what, valid_ms: None },
    )
}

/// `validator identity rate`: RATING_SET, REP in a category or NIC.
///
/// # Errors
///
/// As every operation.
pub fn run_rate(p: &Parsed) -> Res<()> {
    let (api, _) = open_api(p)?;
    let wallet = signer(p, &api)?;
    let (pid, handle, _) = identity_of_wallet(&api, &wallet)?;
    let target_who = who_of(
        p.get("--target")
            .ok_or_else(|| Fail::usage("--target: whom to rate (a handle, a wallet or an identity's id)"))?,
    )?;
    let target = target_who.target(&api)?;
    let tid = target["data"]["principalId"].as_str().unwrap_or("").to_string();
    if tid == pid {
        return Err(Fail::usage("--target: an identity rates others, not itself"));
    }
    let value =
        rating_of(p.get("--value").ok_or_else(|| Fail::usage("--value: the rating, a whole number (0 clears it)"))?)?;
    let (matter, category, name, label) = match (p.get("--rep"), p.has("--nic")) {
        (Some(c), false) => {
            let c = c.trim();
            if !chain_tx::text::is_category_name(c) {
                return Err(Fail::usage(
                    "--rep: a category name starts with a letter or digit, then letters, digits, spaces, & ' . - _",
                ));
            }
            (1u8, hex_bytes(&chain_tx::ids::category_id(c)), c.to_string(), format!("REP in {c}"))
        }
        (None, true) => (2u8, format!("0x{}", "0".repeat(64)), String::new(), "NIC".to_string()),
        _ => return Err(Fail::usage("give --rep CATEGORY or --nic, one of the two")),
    };
    // priorVersion: the rating's updatedHeight, 0 when it has none.
    let mine =
        id_get(&api, &format!("ratings/by-rater/{pid}?at=head&matter={}", if matter == 1 { "rep" } else { "nic" }))?
            .and_then(|v| v["data"].as_array().cloned())
            .unwrap_or_default();
    let prior = mine
        .iter()
        .find(|r| r["target"].as_str() == Some(tid.as_str()) && r["category"]["id"].as_str() == Some(category.as_str()))
        .and_then(|r| r["updatedHeight"].as_u64())
        .unwrap_or(0);
    let tname = target["data"]["handle"].as_str().map_or_else(|| short(&tid), shown_handle);
    let what = format!("rate {tname} {value} {label}, as {}", named(&handle, &pid));
    let body = json!({
        "matter": matter,
        "targetKind": 1,
        "target": tid,
        "category": category,
        "categoryName": name,
        "value": value.to_string(),
        "priorVersion": prior.to_string(),
    });
    draft_and_sign(
        p,
        &api,
        Op { op: "RATING_SET".into(), principal: Some(pid), signer: wallet, joiner: None, body, what, valid_ms: None },
    )
}

/// The longest `--days` of a session key's grant: row 6's
/// maxSessionLifetimeMs, 365 days.
const SESSION_DAYS_MOST: u64 = 365;

/// How far before this computer's time a session key's grant starts: a
/// minute, so a clock a little ahead of the chain's doesn't leave the key
/// waiting.
const SESSION_EARLY_MS: u64 = 60_000;

/// A session key's grant window, `(notBefore, expiresAt)` in ms, for
/// `days` from `now_ms`, this computer's time (the clock its validator
/// checks): its own start, [`SESSION_EARLY_MS`] before `now_ms`, and its
/// end `days` after that start, never more than [`SESSION_DAYS_MOST`]. The
/// chain measures the grant's lifetime from this start (a body notBefore
/// of 0 would measure it from the draft's header notBefore, which a head
/// behind the node's clock moves earlier).
fn session_window(now_ms: u64, days: u64) -> (u64, u64) {
    let start = now_ms.saturating_sub(SESSION_EARLY_MS);
    (start, start.saturating_add(days.min(SESSION_DAYS_MOST).saturating_mul(DAY_SECS * 1000)))
}

/// `validator identity session grant`: CAPABILITY_GRANT of a session key
/// (Ed25519) for profile and rating changes, with a fee budget.
///
/// # Errors
///
/// As every operation.
pub fn run_session_grant(p: &Parsed) -> Res<()> {
    let (api, asset) = open_api(p)?;
    let wallet = signer(p, &api)?;
    let (pid, handle, _) = identity_of_wallet(&api, &wallet)?;
    let key = p
        .get("--key")
        .ok_or_else(|| Fail::usage("--key: the session key's Ed25519 public key, 0x and 64 hex digits"))?;
    let pk = word32(key).ok_or_else(|| Fail::usage("--key: an Ed25519 public key is 0x and 64 hex digits"))?;
    let (symbol, decimals) = currency(&api);
    let fee_budget = units_of(p.get("--fee-budget").unwrap_or("1"), decimals)?;
    let days: u64 = match p.get("--days").unwrap_or("30").trim().parse() {
        Ok(d) if (1..=SESSION_DAYS_MOST).contains(&d) => d,
        _ => return Err(Fail::usage("--days: 1 to 365")),
    };
    let mut ops: Vec<u16> = p
        .get("--ops")
        .unwrap_or("profile,rating")
        .split(',')
        .map(|o| match o.trim() {
            "profile" => Ok(0x0102),
            "rating" => Ok(0x0701),
            other => Err(Fail::usage(format!("--ops {other:?}: profile, rating, or both"))),
        })
        .collect::<Res<Vec<u16>>>()?;
    ops.sort_unstable();
    ops.dedup();
    let mut budgets = vec![json!({ "kind": 4, "assetId": asset, "limit": fee_budget.to_string() })];
    if ops.contains(&0x0701) {
        for (kind, flag) in [(1u8, "--rep-budget"), (2u8, "--nic-budget")] {
            let n = budget_of(p.get(flag).unwrap_or("10000"), flag)?;
            if n > 0 {
                budgets
                    .push(json!({ "kind": kind, "assetId": format!("0x{}", "0".repeat(64)), "limit": n.to_string() }));
            }
        }
    }
    budgets.sort_by_key(|b| b["kind"].as_u64().unwrap_or(0));
    let grantee = hex_bytes(&chain_tx::ids::key_id(2, &pk));
    let (starts, expires) = session_window(common::unix_now().saturating_mul(1000), days);
    let what = format!(
        "let the session key {} sign {} for {} for {days} days, its fees up to {} {symbol}",
        short(&hex_bytes(&pk)),
        ops.iter().map(|o| if *o == 0x0102 { "profile changes" } else { "ratings" }).collect::<Vec<_>>().join(" and "),
        named(&handle, &pid),
        amount_text(fee_budget, decimals)
    );
    let body = json!({
        "granteeKind": 1,
        "grantee": grantee,
        "granteeKeyType": 2,
        "granteePublicKey": hex_bytes(&pk),
        "ops": ops,
        "flags": 0,
        "scopes": [],
        "budgets": budgets,
        "notBefore": starts.to_string(),
        "expiresAt": expires.to_string(),
        "acceptMode": 1,
    });
    draft_and_sign(
        p,
        &api,
        Op {
            op: "CAPABILITY_GRANT".into(),
            principal: Some(pid),
            signer: wallet,
            joiner: None,
            body,
            what,
            valid_ms: None,
        },
    )
}

/// A grant's id from the txId of its CAPABILITY_GRANT.
pub fn grant_id_of(tx_id: &str) -> Option<String> {
    let t = word32(tx_id)?;
    Some(hex_bytes(&chain_tx::ids::object_id(&t, 0, chain_tx::ids::kind::CAPABILITY)))
}

/// `validator identity session revoke`: CAPABILITY_REVOKE of a grant, by
/// its id or by the ID of the operation that granted it.
///
/// # Errors
///
/// As every operation.
pub fn run_session_revoke(p: &Parsed) -> Res<()> {
    let (api, _) = open_api(p)?;
    let wallet = signer(p, &api)?;
    let (pid, handle, _) = identity_of_wallet(&api, &wallet)?;
    let grant = match (p.get("--grant"), p.get("--granted-by")) {
        (Some(g), None) => hex_of(g, 64).ok_or_else(|| Fail::usage("--grant: the grant's id, 0x and 64 hex digits"))?,
        (None, Some(t)) => {
            grant_id_of(t).ok_or_else(|| Fail::usage("--granted-by: the grant operation's ID, 0x and 64 hex digits"))?
        }
        _ => return Err(Fail::usage("give --grant ID or --granted-by TXID, one of the two")),
    };
    let version: u64 =
        p.get("--version").unwrap_or("1").trim().parse().map_err(|_| Fail::usage("--version: a whole number"))?;
    let what = format!("revoke the session key grant {} of {}", short(&grant), named(&handle, &pid));
    let body = json!({ "grantId": grant, "expectedVersion": version, "p2pSeqCutoff": null });
    draft_and_sign(
        p,
        &api,
        Op {
            op: "CAPABILITY_REVOKE".into(),
            principal: Some(pid),
            signer: wallet,
            joiner: None,
            body,
            what,
            valid_ms: None,
        },
    )
}

/// `validator identity fund`: BALANCE_TRANSFER from the signing wallet's
/// own address account to an identity, which then pays its operations'
/// fees from it. From rule version 7 nothing goes into an identity, and it
/// is refused before anything is drafted.
///
/// # Errors
///
/// As every operation; from rule version 7, [`NO_FUND_WORDS`].
pub fn run_fund(p: &Parsed) -> Res<()> {
    let (api, asset) = open_api(p)?;
    fund(p, &api, &asset)
}

/// [`run_fund`] on a validator whose identities are open.
fn fund(p: &Parsed, api: &Api, asset: &str) -> Res<()> {
    no_fund(api)?;
    let wallet = signer(p, api)?;
    let to = match p.get("--to") {
        Some(t) => who_of(t)?,
        None => Who::Wallet(wallet.clone()),
    };
    let target = to.target(api)?;
    let pid = target["data"]["principalId"].as_str().unwrap_or("").to_string();
    let handle = target["data"]["handle"].as_str().map(String::from);
    let (symbol, decimals) = currency(api);
    let amount = units_of(
        p.get("--amount").ok_or_else(|| Fail::usage("--amount: how much to send, such as 2 or 0.5"))?,
        decimals,
    )?;
    let what = format!("send {} {symbol} from {wallet} to {}", amount_text(amount, decimals), named(&handle, &pid));
    let body =
        json!({ "assetId": asset, "amount": amount.to_string(), "recipientKind": 1, "recipient": pid, "memo": null });
    draft_and_sign(
        p,
        api,
        Op { op: "BALANCE_TRANSFER".into(), principal: None, signer: wallet, joiner: None, body, what, valid_ms: None },
    )
}

/// `validator identity submit FILE [--sig SIG]...`: adds signatures to a
/// draft; once it has all it needs, sends it.
///
/// # Errors
///
/// A file that isn't a draft, a signature it doesn't need, the chain's
/// refusal.
pub fn run_submit(p: &Parsed) -> Res<()> {
    let path = PathBuf::from(p.positional.first().ok_or_else(|| Fail::usage("the draft file"))?);
    let mut file = load(&path)?;
    if let Some(id) = &file.sent {
        if p.all("--sig").is_empty() {
            println!("This draft was sent: {id}. Follow it: validator identity tx {id}");
            return Ok(());
        }
    }
    for s in p.all("--sig") {
        let (role, wallet) = file.add(s)?;
        println!("Signed by {wallet}{}.", if role == ROLE_JOINER { " (the joining wallet)" } else { "" });
    }
    save(&path, &file)?;
    let missing = file.missing();
    if !missing.is_empty() {
        println!(
            "Kept in {}. Still to sign: {}. Then: validator identity submit {} --sig 0xSIGNATURE",
            common::shown(&path),
            missing.iter().map(|(_, w)| w.as_str()).collect::<Vec<_>>().join(" and "),
            common::shell_word(&common::shown(&path))
        );
        return Ok(());
    }
    let (_, api) = connect(p)?;
    send(&api, &path, &mut file, p.has("--wait"))
}

/// `validator identity tx ID [--wait]`.
///
/// # Errors
///
/// The validator not running, or not an ID.
pub fn run_tx(p: &Parsed) -> Res<()> {
    let id = p
        .positional
        .first()
        .and_then(|s| hex_of(s, 64))
        .ok_or_else(|| Fail::usage("an operation's ID: 0x and 64 hex digits"))?;
    let (_, api) = connect(p)?;
    if p.has("--wait") {
        return follow(&api, &id);
    }
    let v = id_get(&api, &format!("tx/{id}"))?;
    if p.has("--json") {
        println!("{}", v.map_or(J::Null, |v| v["data"].clone()));
        return Ok(());
    }
    println!("{}", tx_words(v.as_ref()).0);
    Ok(())
}

/// `validator identity draft --op NAME --body JSON`: any operation the
/// rules run, its body as API mode takes it, for what the other commands
/// don't cover.
///
/// # Errors
///
/// As every operation.
pub fn run_draft(p: &Parsed) -> Res<()> {
    let (api, _) = open_api(p)?;
    draft_op(p, &api)
}

/// [`run_draft`] on a validator whose identities are open; a transfer into
/// an identity is refused from rule version 7 ([`draft_to`]).
fn draft_op(p: &Parsed, api: &Api) -> Res<()> {
    let wallet = signer(p, api)?;
    let name = p
        .get("--op")
        .ok_or_else(|| Fail::usage("--op: the operation's name, such as NONCE_SKIP"))?
        .to_ascii_uppercase();
    let mut body: J = serde_json::from_str(p.get("--body").unwrap_or("{}"))
        .map_err(|e| Fail::usage(format!("--body: JSON ({e})")))?;
    if matches!(name.as_str(), "HANDLE_CLAIM" | "HANDLE_RELEASE") {
        for field in ["handle", "expectedCurrent"] {
            if let Some(J::String(value)) = body.get_mut(field) {
                if value.starts_with("T-") {
                    value[..1].make_ascii_lowercase();
                }
            }
        }
    }
    let principal = if p.has("--no-identity") {
        None
    } else {
        Some(match p.get("--identity") {
            Some(i) => {
                hex_of(i, 64).ok_or_else(|| Fail::usage("--identity: an identity's id, 0x and 64 hex digits"))?
            }
            None => identity_of_wallet(api, &wallet)?.0,
        })
    };
    let joiner = if name == "IDENTITY_JOIN" { body["wallet"].as_str().map(str::to_ascii_lowercase) } else { None };
    let what = format!("{name}, signed by {wallet}");
    draft_and_sign(p, api, Op { op: name, principal, signer: wallet, joiner, body, what, valid_ms: None })
}

#[cfg(test)]
mod tests;
