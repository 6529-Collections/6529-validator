//! The JSON a node may read besides the uploads: the public API's listings,
//! totals, rules and live values (opt-in, P38 §2.6, P53 §12 item 2), and an
//! Arweave gateway's GraphQL index.
//!
//! The parsers of live values are crate-private. A node reads them through
//! [`ApiSource`](crate::fetch::ApiSource) or, for a response saved earlier,
//! through [`open_saved_totals`], [`open_saved_rules`] and
//! [`open_saved_capture`]; every one of these needs a
//! [`BlindToken`] and checks the response's own cycle
//! against it. [`ApiTotals`], [`ApiRules`] and [`ApiCapture`] have private
//! fields, so the comparison takes only values that came through the gate.
//!
//! Only the fields the comparison uses are kept. `/tdh/consolidated_metrics`
//! rows also carry handles, profile pictures and other profile data; they
//! are never read into memory beyond the JSON parse.

use crate::blind::BlindToken;
use crate::fetch::{ArweaveId, FetchError};
use crate::number::parse_uint;
use std::collections::BTreeMap;
use tdh_core::json::{self, Value};

fn perr(e: impl Into<String>) -> FetchError {
    FetchError::Parse(e.into())
}

fn parse_json(bytes: &[u8]) -> Result<Value, FetchError> {
    let text = std::str::from_utf8(bytes).map_err(|e| perr(format!("not UTF-8: {}", e)))?;
    json::parse(text).map_err(perr)
}

fn field<'v>(obj: &'v Value, key: &str) -> Result<&'v Value, FetchError> {
    obj.get(key).ok_or_else(|| perr(format!("missing {:?}", key)))
}

fn uint(obj: &Value, key: &str) -> Result<u64, FetchError> {
    let v = field(obj, key)?;
    let t = v.number_text().ok_or_else(|| perr(format!("{:?} is not a number", key)))?;
    parse_uint(t).map_err(|e| perr(format!("{}: {}", key, e)))
}

fn string<'v>(obj: &'v Value, key: &str) -> Result<&'v str, FetchError> {
    field(obj, key)?.as_str().ok_or_else(|| perr(format!("{:?} is not a string", key)))
}

/// The paginated envelope `{count, page, next, data}`.
fn page(v: &Value) -> Result<(&[Value], Option<String>), FetchError> {
    let data = field(v, "data")?.as_array().ok_or_else(|| perr("data is not an array"))?;
    let next = match v.get("next") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => None,
        Some(Value::Str(s)) => Some(s.clone()),
        Some(Value::Bool(true)) => Some(String::new()),
        Some(_) => return Err(perr("next is neither a URL nor null")),
    };
    Ok((data, next))
}

fn cycle_of_compact(date: &str) -> Result<u32, FetchError> {
    let n = tdh_core::cycle::day_number(date).map_err(perr)?;
    u32::try_from(n).map_err(|_| perr("date before 1970"))
}

/// One row of `/consolidated_uploads` or `/uploads`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListingEntry {
    /// `YYYYMMDD`.
    pub date: String,
    pub cycle_day: u32,
    pub block: u64,
    pub url: String,
    /// The Arweave id at the end of `url`, when it has one.
    pub arweave_id: Option<ArweaveId>,
}

/// One page of an upload listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListingPage {
    pub count: u64,
    pub next: Option<String>,
    pub entries: Vec<ListingEntry>,
}

/// Parse an upload listing page.
pub(crate) fn parse_listing(bytes: &[u8]) -> Result<ListingPage, FetchError> {
    let v = parse_json(bytes)?;
    let (data, next) = page(&v)?;
    let mut entries = Vec::new();
    for row in data {
        let date = string(row, "date")?.to_string();
        let url = string(row, "url")?.to_string();
        entries.push(ListingEntry {
            cycle_day: cycle_of_compact(&date)?,
            date,
            block: uint(row, "block")?,
            arweave_id: ArweaveId::from_url(&url).ok(),
            url,
        });
    }
    Ok(ListingPage { count: uint(&v, "count")?, next, entries })
}

/// Network totals from `/tdh_global_history` (P38 §2.4, "Totals"). Made only
/// by the gated readers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiTotals {
    cycle_day: u32,
    block: u64,
    total_boosted_tdh: u64,
    total_tdh: u64,
    total_tdh_raw: u64,
    total_consolidated_wallets: u64,
    total_wallets: u64,
}

impl ApiTotals {
    pub fn cycle_day(&self) -> u32 {
        self.cycle_day
    }

    pub fn block(&self) -> u64 {
        self.block
    }

    /// Sinks included.
    pub fn total_boosted_tdh(&self) -> u64 {
        self.total_boosted_tdh
    }

    pub fn total_tdh(&self) -> u64 {
        self.total_tdh
    }

    pub fn total_tdh_raw(&self) -> u64 {
        self.total_tdh_raw
    }

    /// Rows of the consolidated upload.
    pub fn total_consolidated_wallets(&self) -> u64 {
        self.total_consolidated_wallets
    }

    /// Rows of the wallet upload.
    pub fn total_wallets(&self) -> u64 {
        self.total_wallets
    }
}

/// Parse a `/tdh_global_history` page: its rows and whether a next page
/// exists. `date` is `YYYY-MM-DD`.
pub(crate) fn parse_global_history(bytes: &[u8]) -> Result<(Vec<ApiTotals>, bool), FetchError> {
    let v = parse_json(bytes)?;
    let (data, next) = page(&v)?;
    let mut rows = Vec::new();
    for row in data {
        let date = string(row, "date")?;
        let compact: String = date.chars().take(10).filter(|c| *c != '-').collect();
        if date.len() < 10 || compact.len() != 8 {
            return Err(perr(format!("date {:?} is not YYYY-MM-DD", date)));
        }
        rows.push(ApiTotals {
            cycle_day: cycle_of_compact(&compact)?,
            block: uint(row, "block")?,
            total_boosted_tdh: uint(row, "total_boosted_tdh")?,
            total_tdh: uint(row, "total_tdh")?,
            total_tdh_raw: uint(row, "total_tdh__raw")?,
            total_consolidated_wallets: uint(row, "total_consolidated_wallets")?,
            total_wallets: uint(row, "total_wallets")?,
        });
    }
    Ok((rows, next.is_some()))
}

/// A saved `/tdh_global_history` page: the token's cycle's row, if the page
/// lists it.
pub fn open_saved_totals(token: &BlindToken<'_>, bytes: &[u8]) -> Result<Option<ApiTotals>, FetchError> {
    token.recheck()?;
    let (rows, _) = parse_global_history(bytes)?;
    match rows.into_iter().find(|r| r.cycle_day == token.cycle_day()) {
        Some(r) => {
            token.check(r.cycle_day)?;
            Ok(Some(r))
        }
        None => Ok(None),
    }
}

/// One complete season of `/api/tdh/rules`' `season_sets`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SeasonSet {
    pub season: u64,
    pub start: u64,
    pub end: u64,
    pub count: u64,
}

/// The Rules level of P38 §2.4, from `/api/tdh/rules`: the snapshot block,
/// the eligible Meme count and the season sets. Made only by the gated
/// readers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiRules {
    /// The day after the snapshot block's UTC date (P26 §4.1).
    cycle_day: u32,
    block: u64,
    block_timestamp: u64,
    eligible_memes_count: u64,
    season_sets: Vec<SeasonSet>,
}

impl ApiRules {
    pub fn cycle_day(&self) -> u32 {
        self.cycle_day
    }

    /// `snapshot.block_number`.
    pub fn block(&self) -> u64 {
        self.block
    }

    /// `snapshot.block_timestamp`, Unix seconds.
    pub fn block_timestamp(&self) -> u64 {
        self.block_timestamp
    }

    /// `snapshot.eligible_memes_count`.
    pub fn eligible_memes_count(&self) -> u64 {
        self.eligible_memes_count
    }

    /// `boost.season_sets`, ascending season.
    pub fn season_sets(&self) -> &[SeasonSet] {
        &self.season_sets
    }
}

/// `YYYY-MM-DDTHH:MM:SS(.sss)Z` as Unix seconds.
fn iso_seconds(s: &str) -> Result<u64, FetchError> {
    let b = s.as_bytes();
    let shape = b.len() >= 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[b.len() - 1] == b'Z';
    if !shape {
        return Err(perr(format!("{:?} is not an ISO UTC time", s)));
    }
    let day = tdh_core::cycle::day_number(&format!("{}{}{}", &s[0..4], &s[5..7], &s[8..10])).map_err(perr)?;
    let num = |r: std::ops::Range<usize>| -> Result<u64, FetchError> {
        let t = &s[r];
        if !t.bytes().all(|c| c.is_ascii_digit()) {
            return Err(perr(format!("{:?} is not an ISO UTC time", s)));
        }
        t.parse::<u64>().map_err(|_| perr(format!("{:?} is not an ISO UTC time", s)))
    };
    let (h, m, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if h > 23 || m > 59 || sec > 59 || day < 0 {
        return Err(perr(format!("{:?} is not an ISO UTC time", s)));
    }
    Ok(day as u64 * 86_400 + h * 3600 + m * 60 + sec)
}

/// Parse `/api/tdh/rules`.
pub(crate) fn parse_rules(bytes: &[u8]) -> Result<ApiRules, FetchError> {
    let v = parse_json(bytes)?;
    let snap = field(&v, "snapshot")?;
    let block_timestamp = iso_seconds(string(snap, "block_timestamp")?)?;
    let cycle_day = u32::try_from(block_timestamp / 86_400 + 1).map_err(|_| perr("snapshot time out of range"))?;
    let mut season_sets = Vec::new();
    let sets =
        field(field(&v, "boost")?, "season_sets")?.as_array().ok_or_else(|| perr("season_sets is not an array"))?;
    for s in sets {
        season_sets.push(SeasonSet {
            season: uint(s, "season")?,
            start: uint(s, "start_index")?,
            end: uint(s, "end_index")?,
            count: uint(s, "count")?,
        });
    }
    season_sets.sort();
    Ok(ApiRules {
        cycle_day,
        block: uint(snap, "block_number")?,
        block_timestamp,
        eligible_memes_count: uint(snap, "eligible_memes_count")?,
        season_sets,
    })
}

/// A saved `/api/tdh/rules` response, admitted if its snapshot is the
/// token's cycle.
pub fn open_saved_rules(token: &BlindToken<'_>, bytes: &[u8]) -> Result<ApiRules, FetchError> {
    token.recheck()?;
    let r = parse_rules(bytes)?;
    token.check(r.cycle_day)?;
    Ok(r)
}

/// One identity's live values from `/tdh/consolidated_metrics`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiIdentityValues {
    /// The consolidation key.
    pub key: String,
    /// Final TDH.
    pub boosted_tdh: u64,
    /// Base TDH.
    pub unboosted_tdh: u64,
}

/// One page of `/tdh/consolidated_metrics`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MetricsPage {
    pub rows: Vec<ApiIdentityValues>,
    pub next: bool,
}

/// Parse a metrics page, keeping only the key and the two TDH values.
pub(crate) fn parse_metrics_page(bytes: &[u8]) -> Result<MetricsPage, FetchError> {
    let v = parse_json(bytes)?;
    let (data, next) = page(&v)?;
    let mut rows = Vec::with_capacity(data.len());
    for row in data {
        rows.push(ApiIdentityValues {
            key: string(row, "consolidation_key")?.to_ascii_lowercase(),
            boosted_tdh: uint(row, "boosted_tdh")?,
            unboosted_tdh: uint(row, "unboosted_tdh")?,
        });
    }
    Ok(MetricsPage { rows, next: next.is_some() })
}

/// A capture of the live API values, taken after the upload (P38 §3.1:
/// `t_N + 2 h` and `t_N + 12 h`), for L4. Made only by the gated readers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiCapture {
    cycle_day: u32,
    captured_at: u64,
    rows: BTreeMap<String, ApiIdentityValues>,
}

impl ApiCapture {
    pub(crate) fn new(cycle_day: u32, captured_at: u64) -> ApiCapture {
        ApiCapture { cycle_day, captured_at, rows: BTreeMap::new() }
    }

    pub(crate) fn add_page(&mut self, page: MetricsPage) {
        for r in page.rows {
            self.rows.insert(r.key.clone(), r);
        }
    }

    pub fn cycle_day(&self) -> u32 {
        self.cycle_day
    }

    /// Unix seconds of the capture.
    pub fn captured_at(&self) -> u64 {
        self.captured_at
    }

    pub fn rows(&self) -> &BTreeMap<String, ApiIdentityValues> {
        &self.rows
    }
}

/// Saved `/tdh/consolidated_metrics` pages read at `captured_at`, admitted
/// for the token's cycle under the rule [`ApiSource`](crate::fetch::ApiSource)
/// applies when it reads them ([`BlindToken::check_current`]): they were
/// read on the day the token's cycle was signed in, and every key has
/// closed that day's own cycle, whose live values they are. A LATE token
/// whose day is still open gets
/// [`BlindError::CurrentDayOpen`](crate::BlindError::CurrentDayOpen):
/// that cycle has no L4.
pub fn open_saved_capture(token: &BlindToken<'_>, captured_at: u64, pages: &[&[u8]]) -> Result<ApiCapture, FetchError> {
    token.check_current((captured_at / 86_400) as u32)?;
    let mut c = ApiCapture::new(token.cycle_day(), captured_at);
    for p in pages {
        c.add_page(parse_metrics_page(p)?);
    }
    Ok(c)
}

/// An Arweave transaction from a gateway's GraphQL index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArweaveTx {
    pub id: ArweaveId,
    pub size: u64,
    pub content_type: Option<String>,
    /// `None` while the transaction is pending.
    pub block_height: Option<u64>,
    pub block_timestamp: Option<u64>,
}

/// The GraphQL request body listing `owner`'s newest `text/csv`
/// transactions. The uploads carry no date tag, so the cycle comes from the
/// block time ([`uploads_for_cycle`]) and is confirmed by the file's own
/// `date` column when it is opened.
pub fn graphql_uploads_query(owner: &str, first: u32) -> Result<String, FetchError> {
    if owner.len() != 43 || !owner.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_') {
        return Err(FetchError::BadId(format!("owner {:?} is not an Arweave address", owner)));
    }
    if first == 0 || first > 100 {
        return Err(FetchError::Config("first must be 1-100".into()));
    }
    let query = format!(
        "{{ transactions(owners: [\\\"{}\\\"], tags: [{{name: \\\"Content-Type\\\", values: [\\\"text/csv\\\"]}}], \
         sort: HEIGHT_DESC, first: {}) {{ edges {{ node {{ id data {{ size type }} block {{ height timestamp }} }} }} }} }}",
        owner, first
    );
    Ok(format!("{{\"query\":\"{}\"}}", query))
}

/// Parse a GraphQL `transactions` response.
pub(crate) fn parse_graphql_uploads(bytes: &[u8]) -> Result<Vec<ArweaveTx>, FetchError> {
    let v = parse_json(bytes)?;
    if let Some(errors) = v.get("errors") {
        if errors.as_array().map(|a| !a.is_empty()).unwrap_or(true) {
            return Err(perr("GraphQL returned errors"));
        }
    }
    let edges = v
        .get("data")
        .and_then(|d| d.get("transactions"))
        .and_then(|t| t.get("edges"))
        .and_then(|e| e.as_array())
        .ok_or_else(|| perr("no data.transactions.edges"))?;
    let mut out = Vec::new();
    for e in edges {
        let node = field(e, "node")?;
        let id = ArweaveId::parse(string(node, "id")?)?;
        let data = field(node, "data")?;
        let size = parse_uint(string(data, "size")?).map_err(perr)?;
        let content_type = data.get("type").and_then(|t| t.as_str()).map(str::to_string);
        let (block_height, block_timestamp) = match node.get("block") {
            None | Some(Value::Null) => (None, None),
            Some(b) => (Some(uint(b, "height")?), Some(uint(b, "timestamp")?)),
        };
        out.push(ArweaveTx { id, size, content_type, block_height, block_timestamp });
    }
    Ok(out)
}

/// Transactions mined in the first day after the cycle boundary `t_N`,
/// when the live job uploads (it runs at 00:01 UTC, P38 §3.1).
pub fn uploads_for_cycle(txs: &[ArweaveTx], cycle_day: u32) -> Vec<ArweaveTx> {
    let t_n = cycle_day as u64 * 86_400;
    txs.iter()
        .filter(|t| matches!(t.block_timestamp, Some(ts) if ts >= t_n && ts < t_n + 86_400))
        .filter(|t| t.content_type.as_deref().map(|c| c == "text/csv").unwrap_or(true))
        .cloned()
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::blind::tests::closed_view;
    use crate::blind::BlindError;

    /// The 2026-10-14 row of /tdh_global_history, trimmed to the fields
    /// P38 §2.4 compares plus two it does not.
    pub const HISTORY_20261014: &[u8] = br#"{"count":1165,"page":1,"next":"https://api.example/api/tdh_global_history?page=2","data":[{"date":"2026-10-14","block":26187014,"net_tdh":1690972,"total_boosted_tdh":2070436337,"total_tdh":1492217871,"total_tdh__raw":178949674,"total_consolidated_wallets":10282,"total_wallets":11133,"nextgen_balance":1000}]}"#;

    /// `/api/tdh/rules` of 2026-10-14, trimmed to three seasons.
    pub const RULES_20261014: &[u8] = br#"{"snapshot":{"block_number":26187014,"block_timestamp":"2026-10-13T23:59:59.000Z","eligible_memes_count":560},"boost":{"base_multiplier":1,"season_sets":[{"season":2,"start_index":48,"end_index":86,"count":39,"bonus":0.05},{"season":1,"start_index":1,"end_index":47,"count":47,"bonus":0.05}],"gradients":{"bonus_per_token":0.02}}}"#;

    #[test]
    fn global_history_row() {
        let (rows, next) = parse_global_history(HISTORY_20261014).unwrap();
        assert!(next);
        assert_eq!(
            rows[0],
            ApiTotals {
                cycle_day: 20_740,
                block: 26_187_014,
                total_boosted_tdh: 2_070_436_337,
                total_tdh: 1_492_217_871,
                total_tdh_raw: 178_949_674,
                total_consolidated_wallets: 10_282,
                total_wallets: 11_133,
            }
        );
        assert!(parse_global_history(br#"{"data":[{"date":"20261014"}]}"#).is_err());
        // A saved page opens only for its own cycle.
        let v40 = closed_view(20_740);
        let t40 = BlindToken::issue(&v40, 20_740).unwrap();
        assert_eq!(open_saved_totals(&t40, HISTORY_20261014).unwrap().unwrap().total_wallets(), 11_133);
        let v39 = closed_view(20_739);
        let t39 = BlindToken::issue(&v39, 20_739).unwrap();
        assert_eq!(open_saved_totals(&t39, HISTORY_20261014).unwrap(), None);
    }

    #[test]
    fn rules_of_the_snapshot() {
        let r = parse_rules(RULES_20261014).unwrap();
        assert_eq!((r.cycle_day(), r.block(), r.eligible_memes_count()), (20_740, 26_187_014, 560));
        assert_eq!(r.block_timestamp(), 20_740 * 86_400 - 1);
        assert_eq!(
            r.season_sets(),
            &[
                SeasonSet { season: 1, start: 1, end: 47, count: 47 },
                SeasonSet { season: 2, start: 48, end: 86, count: 39 }
            ]
        );
        let v40 = closed_view(20_740);
        let t40 = BlindToken::issue(&v40, 20_740).unwrap();
        assert!(open_saved_rules(&t40, RULES_20261014).is_ok());
        let v41 = closed_view(20_741);
        let t41 = BlindToken::issue(&v41, 20_741).unwrap();
        assert_eq!(
            open_saved_rules(&t41, RULES_20261014).unwrap_err(),
            FetchError::Blind(BlindError::CycleMismatch { token: 20_741, data: 20_740 })
        );
        assert!(parse_rules(br#"{"snapshot":{"block_number":1,"block_timestamp":"2026-10-13 23:59:59","eligible_memes_count":1},"boost":{"season_sets":[]}}"#).is_err());
    }

    #[test]
    fn metrics_keep_only_keys_and_values() {
        let body = br#"{"count":2,"page":1,"next":null,"data":[{"consolidation_key":"0x1111111111111111111111111111111111111111","handle":"someone","boosted_tdh":5,"unboosted_tdh":4,"tdh":5,"level":3}]}"#;
        let p = parse_metrics_page(body).unwrap();
        assert!(!p.next);
        assert_eq!(p.rows[0].boosted_tdh, 5);
        assert_eq!(p.rows[0].unboosted_tdh, 4);
        assert!(
            parse_metrics_page(br#"{"data":[{"consolidation_key":"x","boosted_tdh":-1,"unboosted_tdh":0}]}"#).is_err()
        );
        // A saved capture opens on the day its cycle was signed in.
        let v = closed_view(20_740);
        let t = BlindToken::issue(&v, 20_740).unwrap();
        let c = open_saved_capture(&t, 20_740 * 86_400 + 7_200, &[body]).unwrap();
        assert_eq!(c.rows().len(), 1);
        assert!(matches!(
            open_saved_capture(&t, 20_741 * 86_400 + 7_200, &[body]),
            Err(FetchError::Blind(BlindError::StaleToken { .. }))
        ));
    }

    /// Verifier probe `n1b`: saved pages of day 20,741, opened with the
    /// token of 20,740 (signed LATE in 20,741's window) while 20,741 is
    /// open, were admitted as cycle 20,740's capture.
    #[test]
    fn a_saved_capture_of_an_open_day_stays_closed() {
        let v = crate::fetch::tests::LateFor20740;
        let t40 = BlindToken::issue(&v, 20_740).unwrap();
        let page: &[u8] = br#"{"count":1,"page":1,"next":null,"data":[{"consolidation_key":"0x00000000000000000000000000000000000000a1","boosted_tdh":5,"unboosted_tdh":5}]}"#;
        assert_eq!(
            open_saved_capture(&t40, 20_741 * 86_400 + 7_200, &[page]).unwrap_err(),
            FetchError::Blind(BlindError::CurrentDayOpen { token: 20_740, current: 20_741, key: [9; 32] })
        );
        // Not a malformed page either: the refusal comes before the parse.
        assert!(matches!(
            open_saved_capture(&t40, 20_741 * 86_400 + 7_200, &[b"not json"]),
            Err(FetchError::Blind(BlindError::CurrentDayOpen { .. }))
        ));
    }

    #[test]
    fn graphql_round_trip() {
        let owner = "a".repeat(43);
        let q = graphql_uploads_query(&owner, 10).unwrap();
        // The body is JSON whose `query` is the GraphQL text.
        let v = json::parse(&q).unwrap();
        let text = v.get("query").unwrap().as_str().unwrap();
        assert!(text.contains(&format!("owners: [\"{}\"]", owner)) && text.contains("first: 10"));
        assert!(graphql_uploads_query("bad", 10).is_err());
        let body = br#"{"data":{"transactions":{"edges":[
            {"node":{"id":"5V7lje2GIOEr6opL7J6j7KPcBiZDeGFNSrUtkRPpQI8","data":{"size":"44645249","type":"text/csv"},"block":{"height":2020849,"timestamp":1791936758}}},
            {"node":{"id":"250Amm_PGfsFZ_79ZX0_FcV7B6IR7xlwcsG7KRyXank","data":{"size":"44627889","type":"text/csv"},"block":{"height":2020169,"timestamp":1791850734}}},
            {"node":{"id":"p1ZpChcxNbFasJyZKLplZbDO4ZLm3KB7C5NceNzrmjI","data":{"size":"46423585","type":"text/csv"},"block":null}}]}}}"#;
        let txs = parse_graphql_uploads(body).unwrap();
        assert_eq!(txs.len(), 3);
        assert_eq!(txs[2].block_height, None);
        let day = uploads_for_cycle(&txs, 20_740);
        assert_eq!(day.len(), 1);
        assert_eq!(day[0].id.as_str(), "5V7lje2GIOEr6opL7J6j7KPcBiZDeGFNSrUtkRPpQI8");
        assert_eq!(uploads_for_cycle(&txs, 20_739)[0].size, 44_627_889);
    }
}
