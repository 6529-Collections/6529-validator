//! Test helpers: TDH v1.4 results from the conformance vectors, rendered as
//! uploads in the backend's exact format, and a signer state.

#![allow(dead_code)]

use compare::api::{open_saved_capture, open_saved_rules, open_saved_totals, ApiCapture, ApiRules, ApiTotals};
use compare::blind::{BlindToken, KeyCycleState, KeyId, SignerStateView};
use compare::engine::{LiveInput, OurSnapshot};
use compare::fetch::{FetchedFile, OpenError, OpenedFile};
use compare::number::Decimal;
use compare::upload::{UploadKind, COMMON_COLUMNS, CONSOLIDATED_COLUMNS, WALLET_COLUMNS};
use std::path::PathBuf;
use tdh_core::arith;
use tdh_core::registry::Registry;
use tdh_core::scores::Record;
use tdh_core::snapshot::{compute, CycleInput, CycleOutput};
use tdh_core::types::{Address, Collection, TokenKey};

pub fn vector(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/tdh").join(name)
}

/// A vector's registry and cycle input.
pub fn load(name: &str) -> (Registry, CycleInput) {
    tdh_core::vectors::load_cycle(&vector(name)).expect("vector loads").expect("vector has a result")
}

pub fn run(input: &CycleInput, reg: &Registry) -> CycleOutput {
    compute(input, reg).expect("cycle computes")
}

/// A signer state whose one key voted in every cycle.
pub struct Voted;

impl SignerStateView for Voted {
    fn node_keys(&self) -> Result<Vec<KeyId>, String> {
        Ok(vec![[7; 32]])
    }

    fn key_state(&self, _key: &KeyId, _cycle_day: u32) -> Result<KeyCycleState, String> {
        Ok(KeyCycleState::Voted)
    }
}

pub fn token(cycle_day: u32) -> BlindToken<'static> {
    BlindToken::issue(&Voted, cycle_day).expect("closed")
}

/// Our snapshot of a vector's cycle.
pub fn snapshot<'a>(cycle_day: u32, out: &'a CycleOutput, input: &'a CycleInput, transfers: bool) -> OurSnapshot<'a> {
    OurSnapshot {
        cycle_day,
        cutoff_block: input.cutoff_block,
        cutoff_timestamp: input.cutoff_timestamp,
        output: out,
        transfers: if transfers { Some(&input.transfers) } else { None },
    }
}

/// One token object.
#[derive(Clone, Debug)]
pub struct Tok {
    pub collection: Collection,
    pub id: String,
    pub balance: u64,
    pub rate_h: u64,
    pub tdh: u64,
    pub raw: u64,
    pub days: Vec<u64>,
}

/// One upload row, before rendering.
#[derive(Clone, Debug)]
pub struct Row {
    pub key: String,
    pub wallets: Vec<String>,
    pub boosted_tdh: u64,
    pub tdh: u64,
    pub raw: u64,
    pub boost_h: u64,
    /// Per collection: boosted, tdh, raw.
    pub sums: [[u64; 3]; 3],
    pub tokens: Vec<Tok>,
    /// The BUG-15 columns, in `compare::fields::EXCLUDED_BUG15` order.
    pub owner: [u64; 10],
}

fn ci(c: Collection) -> usize {
    match c {
        Collection::Memes => 0,
        Collection::Gradients => 1,
        Collection::NextGen => 2,
    }
}

/// Day lists for `positive` copies summing to `raw`.
pub fn days(raw: u64, positive: u64) -> Vec<u64> {
    if positive == 0 {
        return vec![];
    }
    let (q, r) = (raw / positive, raw % positive);
    (0..positive).map(|i| if i < r { q + 1 } else { q }).collect()
}

impl Row {
    fn from_record(key: String, r: &Record, rates: &std::collections::BTreeMap<TokenKey, u128>) -> Row {
        let mut tokens = Vec::new();
        let mut sums = [[0u64; 3]; 3];
        for (k, v) in &r.tokens {
            let f = r.token_finals[k] as u64;
            let i = ci(k.0);
            sums[i][0] += f;
            sums[i][1] += v.base as u64;
            sums[i][2] += v.raw as u64;
            tokens.push(Tok {
                collection: k.0,
                id: k.1.to_string(),
                balance: v.balance as u64,
                rate_h: rates[k] as u64,
                tdh: v.base as u64,
                raw: v.raw as u64,
                days: days(v.raw as u64, v.positive_copies as u64),
            });
        }
        let balance: u64 = tokens.iter().map(|t| t.balance).sum();
        Row {
            key,
            wallets: r.wallets.iter().map(|a| a.to_string()).collect(),
            boosted_tdh: r.final_tdh as u64,
            tdh: r.base as u64,
            raw: r.raw as u64,
            boost_h: r.beta as u64,
            sums,
            tokens,
            owner: [balance, balance, 0, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    /// Recompute the row's sums and finals from its tokens, as the live job
    /// would, so that L1 holds.
    pub fn resum(&mut self) {
        self.sums = [[0; 3]; 3];
        for t in &self.tokens {
            let i = ci(t.collection);
            self.sums[i][0] += arith::final_tdh(t.tdh, self.boost_h) as u64;
            self.sums[i][1] += t.tdh;
            self.sums[i][2] += t.raw;
        }
        self.boosted_tdh = self.sums.iter().map(|s| s[0]).sum();
        self.tdh = self.sums.iter().map(|s| s[1]).sum();
        self.raw = self.sums.iter().map(|s| s[2]).sum();
    }

    pub fn token_mut(&mut self, collection: Collection, id: &str) -> &mut Tok {
        self.tokens.iter_mut().find(|t| t.collection == collection && t.id == id).expect("token in row")
    }
}

/// Rows for every identity (or wallet) of a result.
pub fn rows(out: &CycleOutput, kind: UploadKind) -> Vec<Row> {
    let rates = &out.eligibility.rates;
    match kind {
        UploadKind::Consolidated => out.identities.iter().map(|(k, r)| Row::from_record(k.clone(), r, rates)).collect(),
        UploadKind::Wallet => out.wallets.iter().map(|(a, r)| Row::from_record(a.to_string(), r, rates)).collect(),
    }
}

fn quote(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn token_json(t: &Tok) -> String {
    let id = match t.collection {
        Collection::NextGen => format!("\"{}\"", t.id),
        _ => t.id.clone(),
    };
    let days: Vec<String> = t.days.iter().map(|d| d.to_string()).collect();
    format!(
        "{{\"id\":{},\"balance\":{},\"hodl_rate\":{},\"tdh\":{},\"tdh__raw\":{},\"days_held_per_edition\":[{}],\"rank\":1}}",
        id,
        t.balance,
        Decimal::from_hundredths(t.rate_h),
        t.tdh,
        t.raw,
        days.join(",")
    )
}

/// Render rows as the backend writes an upload (`json2csv`).
pub fn render(rows: &[Row], kind: UploadKind, date: &str, block: u64) -> String {
    let own: &[&str] = match kind {
        UploadKind::Consolidated => &CONSOLIDATED_COLUMNS,
        UploadKind::Wallet => &WALLET_COLUMNS,
    };
    let header: Vec<&str> = own.iter().chain(COMMON_COLUMNS.iter()).copied().collect();
    let mut lines = vec![header.join(",")];
    for (rank, r) in rows.iter().enumerate() {
        let mut f: Vec<String> = Vec::new();
        match kind {
            UploadKind::Consolidated => {
                let wallets: Vec<String> = r.wallets.iter().map(|w| format!("\"{}\"", w)).collect();
                f.push(r.key.clone());
                f.push("display, text".into());
                f.push(format!("[{}]", wallets.join(",")));
            }
            UploadKind::Wallet => f.push(r.key.clone()),
        }
        let list = |c: Collection| -> String {
            let items: Vec<String> = r.tokens.iter().filter(|t| t.collection == c).map(token_json).collect();
            format!("[{}]", items.join(","))
        };
        let o = r.owner;
        let common: Vec<String> = vec![
            block.to_string(),
            date.into(),
            o[0].to_string(),
            r.boosted_tdh.to_string(),
            (rank + 1).to_string(),
            r.tdh.to_string(),
            r.raw.to_string(),
            Decimal::from_hundredths(r.boost_h).to_string(),
            o[1].to_string(),
            o[2].to_string(),
            o[3].to_string(),
            o[4].to_string(),
            o[5].to_string(),
            o[6].to_string(),
            o[7].to_string(),
            r.sums[0][0].to_string(),
            r.sums[0][1].to_string(),
            r.sums[0][2].to_string(),
            "-1".into(),
            list(Collection::Memes),
            o[8].to_string(),
            r.sums[1][0].to_string(),
            r.sums[1][1].to_string(),
            r.sums[1][2].to_string(),
            "-1".into(),
            list(Collection::Gradients),
            o[9].to_string(),
            r.sums[2][0].to_string(),
            r.sums[2][1].to_string(),
            r.sums[2][2].to_string(),
            list(Collection::NextGen),
            "{\"memes_card_sets\":{\"available\":0.944051,\"available_info\":[\"text, with a comma\"]}}".into(),
        ];
        f.extend(common);
        lines.push(f.iter().map(|s| quote(s)).collect::<Vec<_>>().join(","));
    }
    lines.join("\n")
}

/// Open rendered upload text through the gate.
pub fn try_open(token: &BlindToken<'_>, text: &str) -> Result<OpenedFile, OpenError> {
    FetchedFile::from_bytes(token, text.as_bytes().to_vec(), None, "test").expect("gate holds").open(token)
}

pub fn open(token: &BlindToken<'_>, text: &str) -> OpenedFile {
    try_open(token, text).unwrap_or_else(|e| panic!("{}", e))
}

/// A `/tdh/consolidated_metrics` page of `(key, boosted_tdh, unboosted_tdh)`
/// rows, read through the gate at two hours into `cycle_day`.
pub fn capture(token: &BlindToken<'_>, rows: &[(&str, u64, u64)]) -> ApiCapture {
    let data: Vec<String> = rows
        .iter()
        .map(|(k, b, u)| {
            format!(
                r#"{{"consolidation_key":"{}","handle":"x","boosted_tdh":{},"unboosted_tdh":{},"tdh":{}}}"#,
                k, b, u, b
            )
        })
        .collect();
    let page = format!(r#"{{"count":{},"page":1,"next":null,"data":[{}]}}"#, rows.len(), data.join(","));
    open_saved_capture(token, token.cycle_day() as u64 * 86_400 + 7_200, &[page.as_bytes()]).expect("capture")
}

/// A `/tdh_global_history` page with one row for the token's cycle.
pub fn totals(token: &BlindToken<'_>, block: u64, v: [u64; 5]) -> ApiTotals {
    let d = date_of(token.cycle_day());
    let body = format!(
        r#"{{"count":1,"page":1,"next":null,"data":[{{"date":"{}-{}-{}","block":{},"total_boosted_tdh":{},"total_tdh":{},"total_tdh__raw":{},"total_consolidated_wallets":{},"total_wallets":{}}}]}}"#,
        &d[0..4],
        &d[4..6],
        &d[6..8],
        block,
        v[0],
        v[1],
        v[2],
        v[3],
        v[4]
    );
    open_saved_totals(token, body.as_bytes()).expect("parses").expect("the cycle's row")
}

/// `/tdh/rules` for the token's cycle.
pub fn rules(token: &BlindToken<'_>, block: u64, eligible: u64, seasons: &[(u64, u64, u64)]) -> ApiRules {
    let prev = date_of(token.cycle_day() - 1);
    let sets: Vec<String> = seasons
        .iter()
        .map(|(s, a, b)| {
            format!(r#"{{"season":{},"start_index":{},"end_index":{},"count":{},"bonus":0.05}}"#, s, a, b, b + 1 - a)
        })
        .collect();
    let body = format!(
        r#"{{"snapshot":{{"block_number":{},"block_timestamp":"{}-{}-{}T23:59:59.000Z","eligible_memes_count":{}}},"boost":{{"season_sets":[{}]}}}}"#,
        block,
        &prev[0..4],
        &prev[4..6],
        &prev[6..8],
        eligible,
        sets.join(",")
    );
    open_saved_rules(token, body.as_bytes()).expect("rules")
}

/// The upload date `YYYYMMDD` of a cycle day.
pub fn date_of(cycle_day: u32) -> String {
    // Civil from days (H. Hinnant).
    let z = cycle_day as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{:04}{:02}{:02}", y, m, d)
}

/// Admit two rendered uploads.
pub fn live(cycle_day: u32, block: u64, ids: &[Row], wallets: &[Row]) -> LiveInput {
    let date = date_of(cycle_day);
    let c = render(ids, UploadKind::Consolidated, &date, block);
    let w = render(wallets, UploadKind::Wallet, &date, block);
    let t = token(cycle_day);
    LiveInput::admit(&t, open(&t, &c), open(&t, &w)).expect("admitted")
}

/// A transfer of Memes #1 in `tx` number `tx`.
#[allow(clippy::too_many_arguments)]
pub fn transfer(
    block: u64,
    tx_index: u64,
    log_index: u64,
    timestamp: u64,
    from: Address,
    to: Address,
    amount: u128,
    tx: u8,
) -> tdh_core::types::Transfer {
    let mut tx_hash = [0u8; 32];
    tx_hash[31] = tx;
    tdh_core::types::Transfer {
        block,
        tx_index,
        log_index,
        batch_pos: 0,
        timestamp,
        tx_hash,
        collection: Collection::Memes,
        token: tdh_core::bignum::U256::from_u128(1),
        from,
        to,
        amount,
    }
}

pub fn addr(s: &str) -> Address {
    Address::parse(s).expect("address")
}
