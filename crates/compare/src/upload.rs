//! The dated uploads of 6529.io and their strict parsers.
//!
//! Every day the live TDH job publishes two CSV files to Arweave and lists
//! them in the public API (`/consolidated_uploads` and `/uploads`, each
//! row `{date, block, url}`). The backend builds them in
//! `src/tdhLoop/tdh_upload.ts` (`6529seize-backend`, unchanged at
//! draft A): one row per identity (consolidated upload) or per wallet
//! (wallet upload), sorted by `tdh_rank`, written by `json2csv`
//! (`json-2-csv` 5.x, default options; see the crate-private `csv` module) and
//! stored with the tag `Content-Type: text/csv`.
//!
//! # Columns
//!
//! The consolidated upload has `consolidation_key`, `consolidation_display`
//! and `wallets`, then [`COMMON_COLUMNS`]; the wallet upload has `wallet`,
//! then the same 32 columns (35 and 33 columns on 2026-10-14). The parser
//! requires exactly these columns in exactly this order.
//!
//! | Column | Content | Parsed as |
//! | --- | --- | --- |
//! | `consolidation_key` | Lowercase member addresses, sorted, joined with `-` (the P26 §6.5 identity key) | Checked against `wallets` |
//! | `consolidation_display` | ENS names or addresses joined with ` - ` | Read and dropped: it can hold community names |
//! | `wallets` | JSON array of the lowercase member addresses | `Vec<Address>`, non-empty, distinct |
//! | `wallet` | Lowercase address | `Address` |
//! | `block` | The live cutoff block (P26 DEV-3) | Same in every row |
//! | `date` | `YYYYMMDD`, the date of `t_N` (the block's date plus one day) | Same in every row; gives the cycle day `N` (P26 §4.1) |
//! | `boost` | The multiplier, at most two decimals (`1`, `1.2`, `2.04`) | [`Decimal`] |
//! | `boosted_tdh`, `tdh`, `tdh__raw` | Record final, base and raw (P26 §7.3, §8.4) | Integers |
//! | `boosted_<c>_tdh`, `<c>_tdh`, `<c>_tdh__raw` for `memes`, `gradients`, `nextgen` | Per-collection sums | Integers |
//! | `tdh_rank`, `tdh_rank_memes`, `tdh_rank_gradients` | Ranks (out of P26's scope) | Signed integers |
//! | `memes`, `gradients`, `nextgen` | JSON arrays of token objects, below | [`UploadToken`] |
//! | `total_balance`, `memes_balance`, `unique_memes`, `memes_cards_sets`, `memes_cards_sets_minus1`, `memes_cards_sets_minus2`, `genesis`, `nakamoto`, `gradients_balance`, `nextgen_balance` | Owner balances at upload time, not the snapshot (BUG-15) | Integers, never compared |
//! | `boost_breakdown` | JSON object describing the boost | Checked to be a JSON object, then dropped |
//!
//! A token object has exactly the keys `id`, `balance`, `hodl_rate`, `tdh`,
//! `tdh__raw`, `days_held_per_edition` and `rank`. Their order is the
//! parser's one tolerance: the backend builds the two uploads' objects
//! differently (the wallet upload in the order above; the consolidated
//! upload `id`, `tdh`, `balance`, `tdh__raw`, `hodl_rate`,
//! `days_held_per_edition`, `rank` for Memes and `id`, `tdh`, `rank`, ... for
//! Gradients and NextGen on 2026-10-14), so any order is accepted. `id` is a JSON number for Memes and
//! Gradients and a JSON string of digits for NextGen (`"10000000013"`).
//! `hodl_rate` is the rate rounded to two decimals; `tdh` the token's base
//! (P26 §8.2; for an identity, the sum of its wallets' bases);
//! `days_held_per_edition` lists the positive day counts of the copies, so
//! it is shorter than `balance` when a copy is zero days old.
//!
//! Numbers follow [`number`](crate::number). The JSON columns (`wallets`,
//! `memes`, `gradients`, `nextgen`, `boost_breakdown`) are compact, as
//! `JSON.stringify` writes them: no whitespace outside strings, no
//! duplicated key. Any other column set or order, key set, type or number
//! form, JSON layout, a duplicated row key, a wallet in two identities, rows
//! from two cycles or an empty upload is a [`ParseError`] naming the line
//! and column; nothing is skipped.
//!
//! # The gate
//!
//! The parsers are crate-private. A live file becomes an [`Upload`] only
//! through [`FetchedFile::open`](crate::fetch::FetchedFile::open), which
//! needs a [`BlindToken`](crate::BlindToken) for the cycle that the file's
//! own `date` column names. That column is checked first, row by row and
//! before any other field is parsed (`check_dates`), so a file of another
//! cycle is refused without being parsed and no parse error quotes its
//! values. An [`Upload`]'s fields are private and have no setter, so its
//! cycle cannot be changed after that check.

use crate::csv;
use crate::number::{parse_decimal, parse_int, parse_uint, Decimal};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use tdh_core::bignum::U256;
use tdh_core::json::{self, Value};
use tdh_core::types::{Address, Collection, TokenKey};

/// The 32 columns both uploads share, in the order the backend writes them.
pub const COMMON_COLUMNS: [&str; 32] = [
    "block",
    "date",
    "total_balance",
    "boosted_tdh",
    "tdh_rank",
    "tdh",
    "tdh__raw",
    "boost",
    "memes_balance",
    "unique_memes",
    "memes_cards_sets",
    "memes_cards_sets_minus1",
    "memes_cards_sets_minus2",
    "genesis",
    "nakamoto",
    "boosted_memes_tdh",
    "memes_tdh",
    "memes_tdh__raw",
    "tdh_rank_memes",
    "memes",
    "gradients_balance",
    "boosted_gradients_tdh",
    "gradients_tdh",
    "gradients_tdh__raw",
    "tdh_rank_gradients",
    "gradients",
    "nextgen_balance",
    "boosted_nextgen_tdh",
    "nextgen_tdh",
    "nextgen_tdh__raw",
    "nextgen",
    "boost_breakdown",
];

/// Columns of the consolidated upload before [`COMMON_COLUMNS`].
pub const CONSOLIDATED_COLUMNS: [&str; 3] = ["consolidation_key", "consolidation_display", "wallets"];
/// Column of the wallet upload before [`COMMON_COLUMNS`].
pub const WALLET_COLUMNS: [&str; 1] = ["wallet"];

/// The keys of a token object.
pub const TOKEN_KEYS: [&str; 7] = ["id", "balance", "hodl_rate", "tdh", "tdh__raw", "days_held_per_edition", "rank"];

/// Which upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UploadKind {
    /// One row per identity (`/consolidated_uploads`).
    Consolidated,
    /// One row per wallet (`/uploads`).
    Wallet,
}

impl UploadKind {
    pub fn name(&self) -> &'static str {
        match self {
            UploadKind::Consolidated => "consolidated",
            UploadKind::Wallet => "wallet",
        }
    }
}

/// The three collections in P26 order; index of [`UploadRow::tokens`].
pub const COLLECTIONS: [Collection; 3] = [Collection::Memes, Collection::Gradients, Collection::NextGen];

/// Index of a collection in [`COLLECTIONS`].
pub fn collection_index(c: Collection) -> usize {
    match c {
        Collection::Memes => 0,
        Collection::Gradients => 1,
        Collection::NextGen => 2,
    }
}

/// The row's key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RowKey {
    /// An identity: its P26 §6.5 key and its wallets, ascending.
    Identity {
        key: String,
        wallets: Vec<Address>,
    },
    Wallet(Address),
}

impl RowKey {
    /// The alignment key: the identity key, or the lowercase address.
    pub fn text(&self) -> String {
        match self {
            RowKey::Identity { key, .. } => key.clone(),
            RowKey::Wallet(a) => a.to_string(),
        }
    }
}

/// One token object of a `memes`, `gradients` or `nextgen` column.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadToken {
    pub id: U256,
    pub balance: u64,
    pub hodl_rate: Decimal,
    /// The token's base TDH (P26 §8.2).
    pub tdh: u64,
    pub tdh_raw: u64,
    pub days_held_per_edition: Vec<u64>,
    pub rank: i64,
}

/// Per-collection sums of a row.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CollectionSums {
    /// `boosted_<c>_tdh`.
    pub boosted: u64,
    /// `<c>_tdh`.
    pub tdh: u64,
    /// `<c>_tdh__raw`.
    pub raw: u64,
}

/// The BUG-15 columns: owner balances read when the file was written, not
/// the snapshot's (P26 §12 BUG-15, `tdh_upload.ts:110-131`). Kept so a
/// report can list them; never compared (P38 §2.4, T7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OwnerBalanceColumns {
    pub total_balance: u64,
    pub memes_balance: u64,
    pub unique_memes: u64,
    pub memes_cards_sets: u64,
    pub memes_cards_sets_minus1: u64,
    pub memes_cards_sets_minus2: u64,
    pub genesis: u64,
    pub nakamoto: u64,
    pub gradients_balance: u64,
    pub nextgen_balance: u64,
}

/// Rank columns (P26 §1 puts ranks out of scope; never compared).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RankColumns {
    pub tdh_rank: i64,
    pub tdh_rank_memes: i64,
    pub tdh_rank_gradients: i64,
}

/// One parsed row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadRow {
    /// The row's first line in the file (the header is line 1).
    pub line: usize,
    pub key: RowKey,
    /// `boosted_tdh`: the record's final TDH (P26 §8.4).
    pub boosted_tdh: u64,
    /// `tdh`: the record's base (sum of token bases).
    pub tdh: u64,
    /// `tdh__raw`.
    pub tdh_raw: u64,
    /// `boost`, the multiplier.
    pub boost: Decimal,
    /// Sums per collection, indexed as [`COLLECTIONS`].
    pub sums: [CollectionSums; 3],
    /// Token objects per collection, indexed as [`COLLECTIONS`].
    pub tokens: [Vec<UploadToken>; 3],
    pub ranks: RankColumns,
    pub owner_balances: OwnerBalanceColumns,
}

impl UploadRow {
    /// Every token of the row by P26 token key.
    pub fn token_map(&self) -> BTreeMap<TokenKey, &UploadToken> {
        let mut m = BTreeMap::new();
        for (i, list) in self.tokens.iter().enumerate() {
            for t in list {
                m.insert((COLLECTIONS[i], t.id), t);
            }
        }
        m
    }
}

/// A parsed upload. Read-only: the fields are private and are set once,
/// by the parser, from the file itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upload {
    kind: UploadKind,
    /// The `date` column, `YYYYMMDD`.
    date: String,
    /// The cycle day `N` of `date` (P26 §4.1).
    cycle_day: u32,
    /// The `block` column: the live cutoff block.
    block: u64,
    /// Rows in file order.
    rows: Vec<UploadRow>,
}

impl Upload {
    pub fn kind(&self) -> UploadKind {
        self.kind
    }

    /// The `date` column, `YYYYMMDD`.
    pub fn date(&self) -> &str {
        &self.date
    }

    /// The cycle day `N` that the file's own `date` names (P26 §4.1).
    pub fn cycle_day(&self) -> u32 {
        self.cycle_day
    }

    /// The `block` column: the live cutoff block.
    pub fn block(&self) -> u64 {
        self.block
    }

    /// Rows in file order.
    pub fn rows(&self) -> &[UploadRow] {
        &self.rows
    }

    /// Rows by alignment key.
    pub fn by_key(&self) -> BTreeMap<String, &UploadRow> {
        self.rows.iter().map(|r| (r.key.text(), r)).collect()
    }
}

/// What kind of problem a [`ParseError`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseErrorKind {
    /// Not UTF-8, or a byte order mark.
    Encoding,
    /// CSV syntax.
    Csv,
    /// Missing, unknown or repeated columns, or no header.
    Header,
    /// A row with the wrong number of fields.
    FieldCount,
    /// A number not in the form of [`number`](crate::number).
    Number,
    /// A JSON column that does not parse or has the wrong shape.
    Json,
    /// A token object with missing, unknown or ill-typed keys, or a token
    /// listed twice.
    Token,
    /// An address that is not `0x` and 40 lowercase hex digits.
    Address,
    /// A consolidation key that does not match its wallets.
    Key,
    /// A repeated row key, or a wallet in two identities.
    Duplicate,
    /// Rows with different `block` or `date`, or an invalid date.
    Cycle,
    /// A header with no rows.
    Empty,
    /// A consolidated upload where a wallet upload was expected, or the
    /// reverse.
    Kind,
}

/// A malformed upload: where, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub kind: ParseErrorKind,
    /// 1-based line of the record (0 when the whole file is at fault).
    pub line: usize,
    pub column: Option<String>,
    pub detail: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "upload line {}", self.line)?;
        if let Some(c) = &self.column {
            write!(f, ", column {}", c)?;
        }
        write!(f, ": {:?}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for ParseError {}

fn perr(kind: ParseErrorKind, line: usize, column: Option<&str>, detail: impl Into<String>) -> ParseError {
    ParseError { kind, line, column: column.map(str::to_string), detail: detail.into() }
}

/// Why [`check_dates`] refused a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DateGate {
    /// The first row's `date` names this other cycle day.
    OtherCycle(u32),
    /// The header, the CSV or the `date` column is malformed, or a later
    /// row has another date than the first. The error quotes no value of
    /// any row.
    Parse(ParseError),
}

/// The gate's first look at a live file (P53 §12 item 1): the header, and
/// then the `date` column of every row, before any other field is read.
/// The first row's date must name `cycle_day`; the file is refused as soon
/// as it does not, so nothing of another cycle's file is parsed, and every
/// later row must have the same date. Errors here name a line and a reason,
/// never a value: a full parse ([`parse_upload`]) runs only on a file whose
/// every row is of `cycle_day`.
pub(crate) fn check_dates(bytes: &[u8], cycle_day: u32) -> Result<(), DateGate> {
    let fail = |kind, line, column: Option<&str>, detail: &str| DateGate::Parse(perr(kind, line, column, detail));
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        return Err(fail(ParseErrorKind::Encoding, 1, None, "byte order mark"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| fail(ParseErrorKind::Encoding, 0, None, "not UTF-8"))?;
    let mut recs = csv::records(text);
    let header = match recs.next() {
        None => return Err(fail(ParseErrorKind::Header, 0, None, "empty file")),
        Some(Err(e)) => return Err(fail(ParseErrorKind::Csv, e.line, None, &e.message)),
        Some(Ok(h)) => h,
    };
    let (_, cols) = Parser::header(&header.fields).map_err(DateGate::Parse)?;
    let at = cols.get("date");
    let mut first: Option<String> = None;
    for rec in recs {
        let rec = rec.map_err(|e| fail(ParseErrorKind::Csv, e.line, None, &e.message))?;
        if rec.fields.len() != cols.count {
            return Err(fail(
                ParseErrorKind::FieldCount,
                rec.line,
                None,
                "a row with another field count than the header",
            ));
        }
        let date = rec.fields[at].as_ref();
        match &first {
            None => {
                let day = if date.len() == 8 { tdh_core::cycle::day_number(date).ok() } else { None };
                let day = day.and_then(|d| u32::try_from(d).ok());
                match day {
                    None => return Err(fail(ParseErrorKind::Cycle, rec.line, Some("date"), "not a YYYYMMDD date")),
                    Some(d) if d != cycle_day => return Err(DateGate::OtherCycle(d)),
                    Some(_) => first = Some(date.to_string()),
                }
            }
            Some(f) => {
                if f != date {
                    return Err(fail(
                        ParseErrorKind::Cycle,
                        rec.line,
                        Some("date"),
                        "a row of another date than the first row's",
                    ));
                }
            }
        }
    }
    if first.is_none() {
        return Err(fail(ParseErrorKind::Empty, 0, None, "the upload has a header and no rows"));
    }
    Ok(())
}

/// Parse either upload; the header decides which. Crate-private: live
/// files are opened through the gate.
pub(crate) fn parse_upload(bytes: &[u8]) -> Result<Upload, ParseError> {
    Parser::run(bytes, None)
}

/// Parse an upload of the given kind, refusing the other kind.
pub(crate) fn parse_kind(bytes: &[u8], kind: UploadKind) -> Result<Upload, ParseError> {
    Parser::run(bytes, Some(kind))
}

/// Parse a lowercase `0x` address.
pub fn parse_lower_address(s: &str) -> Result<Address, String> {
    let ok = s.len() == 42
        && s.starts_with("0x")
        && s.as_bytes()[2..].iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c));
    if !ok {
        return Err(format!("{:?} is not 0x and 40 lowercase hex digits", s));
    }
    Address::parse(s)
}

/// The P26 §6.5 identity key of a wallet set: lowercase addresses sorted
/// and joined with `-`.
pub fn identity_key(wallets: &[Address]) -> String {
    let mut w: Vec<Address> = wallets.to_vec();
    w.sort();
    w.iter().map(|a| a.to_string()).collect::<Vec<_>>().join("-")
}

struct Columns {
    index: BTreeMap<&'static str, usize>,
    count: usize,
}

impl Columns {
    fn get(&self, name: &str) -> usize {
        self.index[name]
    }
}

struct Parser;

impl Parser {
    fn run(bytes: &[u8], want: Option<UploadKind>) -> Result<Upload, ParseError> {
        if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
            return Err(perr(ParseErrorKind::Encoding, 1, None, "byte order mark"));
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|e| perr(ParseErrorKind::Encoding, 0, None, format!("not UTF-8: {}", e)))?;
        let mut recs = csv::records(text);
        let header = match recs.next() {
            None => return Err(perr(ParseErrorKind::Header, 0, None, "empty file")),
            Some(Err(e)) => return Err(perr(ParseErrorKind::Csv, e.line, None, e.message)),
            Some(Ok(h)) => h,
        };
        let (kind, cols) = Self::header(&header.fields)?;
        if let Some(w) = want {
            if w != kind {
                return Err(perr(
                    ParseErrorKind::Kind,
                    1,
                    None,
                    format!("expected the {} upload, found the {} upload", w.name(), kind.name()),
                ));
            }
        }
        let mut rows = Vec::new();
        let mut keys: BTreeSet<String> = BTreeSet::new();
        let mut wallet_owner: BTreeMap<Address, usize> = BTreeMap::new();
        let mut cycle: Option<(String, u64)> = None;
        for rec in recs {
            let rec = rec.map_err(|e| perr(ParseErrorKind::Csv, e.line, None, e.message))?;
            if rec.fields.len() != cols.count {
                return Err(perr(
                    ParseErrorKind::FieldCount,
                    rec.line,
                    None,
                    format!("{} fields, the header has {}", rec.fields.len(), cols.count),
                ));
            }
            let row = Self::row(kind, &cols, &rec)?;
            let date = rec.fields[cols.get("date")].to_string();
            match &cycle {
                None => {
                    if date.len() != 8 {
                        return Err(perr(ParseErrorKind::Cycle, rec.line, Some("date"), "not YYYYMMDD"));
                    }
                    cycle = Some((date, row_block(&rec, &cols)?));
                }
                Some((d, b)) => {
                    if *d != date || *b != row_block(&rec, &cols)? {
                        return Err(perr(
                            ParseErrorKind::Cycle,
                            rec.line,
                            None,
                            format!(
                                "row of date {} block {} in an upload of date {} block {}",
                                date,
                                row_block(&rec, &cols)?,
                                d,
                                b
                            ),
                        ));
                    }
                }
            }
            if !keys.insert(row.key.text()) {
                return Err(perr(
                    ParseErrorKind::Duplicate,
                    rec.line,
                    None,
                    format!("key {} listed twice", row.key.text()),
                ));
            }
            if let RowKey::Identity { wallets, .. } = &row.key {
                for w in wallets {
                    if let Some(first) = wallet_owner.insert(*w, rec.line) {
                        return Err(perr(
                            ParseErrorKind::Duplicate,
                            rec.line,
                            Some("wallets"),
                            format!("wallet {} also belongs to the identity on line {}", w, first),
                        ));
                    }
                }
            }
            rows.push(row);
        }
        let Some((date, block)) = cycle else {
            return Err(perr(ParseErrorKind::Empty, 0, None, "the upload has a header and no rows"));
        };
        let day = tdh_core::cycle::day_number(&date).map_err(|e| perr(ParseErrorKind::Cycle, 2, Some("date"), e))?;
        let cycle_day =
            u32::try_from(day).map_err(|_| perr(ParseErrorKind::Cycle, 2, Some("date"), "date before 1970"))?;
        Ok(Upload { kind, date, cycle_day, block, rows })
    }

    fn header(fields: &[std::borrow::Cow<'_, str>]) -> Result<(UploadKind, Columns), ParseError> {
        let names: Vec<&str> = fields.iter().map(|f| f.as_ref()).collect();
        let kind = match (names.contains(&"consolidation_key"), names.contains(&"wallet")) {
            (true, false) => UploadKind::Consolidated,
            (false, true) => UploadKind::Wallet,
            _ => {
                return Err(perr(
                    ParseErrorKind::Header,
                    1,
                    None,
                    "the header names neither or both of consolidation_key and wallet",
                ))
            }
        };
        let own: &[&'static str] = match kind {
            UploadKind::Consolidated => &CONSOLIDATED_COLUMNS,
            UploadKind::Wallet => &WALLET_COLUMNS,
        };
        let expected: Vec<&'static str> = own.iter().chain(COMMON_COLUMNS.iter()).copied().collect();
        let mut index = BTreeMap::new();
        for (i, n) in names.iter().enumerate() {
            let Some(&known) = expected.iter().find(|e| *e == n) else {
                return Err(perr(ParseErrorKind::Header, 1, Some(n), "unknown column"));
            };
            if index.insert(known, i).is_some() {
                return Err(perr(ParseErrorKind::Header, 1, Some(n), "column listed twice"));
            }
        }
        if let Some(missing) = expected.iter().find(|e| !index.contains_key(*e)) {
            return Err(perr(ParseErrorKind::Header, 1, Some(missing), "missing column"));
        }
        if let Some((n, e)) = names.iter().zip(expected.iter()).find(|(n, e)| *n != *e) {
            return Err(perr(
                ParseErrorKind::Header,
                1,
                Some(n),
                format!("column {} where the backend writes {}", n, e),
            ));
        }
        Ok((kind, Columns { index, count: names.len() }))
    }

    fn row(kind: UploadKind, cols: &Columns, rec: &csv::Record<'_>) -> Result<UploadRow, ParseError> {
        let line = rec.line;
        let field = |name: &'static str| -> &str { rec.fields[cols.get(name)].as_ref() };
        let uint = |name: &'static str| -> Result<u64, ParseError> {
            parse_uint(field(name)).map_err(|e| perr(ParseErrorKind::Number, line, Some(name), e))
        };
        let int = |name: &'static str| -> Result<i64, ParseError> {
            parse_int(field(name)).map_err(|e| perr(ParseErrorKind::Number, line, Some(name), e))
        };

        let key = match kind {
            UploadKind::Wallet => RowKey::Wallet(
                parse_lower_address(field("wallet"))
                    .map_err(|e| perr(ParseErrorKind::Address, line, Some("wallet"), e))?,
            ),
            UploadKind::Consolidated => {
                // The display can name people: read it as text and drop it.
                let _display: &str = field("consolidation_display");
                let wallets = parse_wallets(field("wallets")).map_err(|(k, e)| perr(k, line, Some("wallets"), e))?;
                let key = field("consolidation_key");
                for part in key.split('-') {
                    parse_lower_address(part)
                        .map_err(|e| perr(ParseErrorKind::Address, line, Some("consolidation_key"), e))?;
                }
                let want = identity_key(&wallets);
                if key != want {
                    return Err(perr(
                        ParseErrorKind::Key,
                        line,
                        Some("consolidation_key"),
                        format!("key {} is not the sorted join of its wallets, {}", key, want),
                    ));
                }
                let mut sorted = wallets;
                sorted.sort();
                RowKey::Identity { key: want, wallets: sorted }
            }
        };

        let boost = parse_decimal(field("boost")).map_err(|e| perr(ParseErrorKind::Number, line, Some("boost"), e))?;
        let mut tokens: [Vec<UploadToken>; 3] = Default::default();
        for (i, name) in ["memes", "gradients", "nextgen"].into_iter().enumerate() {
            tokens[i] = parse_tokens(COLLECTIONS[i], field(name)).map_err(|(k, e)| perr(k, line, Some(name), e))?;
        }
        let breakdown =
            compact_json(field("boost_breakdown")).map_err(|(k, e)| perr(k, line, Some("boost_breakdown"), e))?;
        if breakdown.as_object().is_none() {
            return Err(perr(ParseErrorKind::Json, line, Some("boost_breakdown"), "not a JSON object"));
        }
        uint("block")?;
        Ok(UploadRow {
            line,
            key,
            boosted_tdh: uint("boosted_tdh")?,
            tdh: uint("tdh")?,
            tdh_raw: uint("tdh__raw")?,
            boost,
            sums: [
                CollectionSums {
                    boosted: uint("boosted_memes_tdh")?,
                    tdh: uint("memes_tdh")?,
                    raw: uint("memes_tdh__raw")?,
                },
                CollectionSums {
                    boosted: uint("boosted_gradients_tdh")?,
                    tdh: uint("gradients_tdh")?,
                    raw: uint("gradients_tdh__raw")?,
                },
                CollectionSums {
                    boosted: uint("boosted_nextgen_tdh")?,
                    tdh: uint("nextgen_tdh")?,
                    raw: uint("nextgen_tdh__raw")?,
                },
            ],
            tokens,
            ranks: RankColumns {
                tdh_rank: int("tdh_rank")?,
                tdh_rank_memes: int("tdh_rank_memes")?,
                tdh_rank_gradients: int("tdh_rank_gradients")?,
            },
            owner_balances: OwnerBalanceColumns {
                total_balance: uint("total_balance")?,
                memes_balance: uint("memes_balance")?,
                unique_memes: uint("unique_memes")?,
                memes_cards_sets: uint("memes_cards_sets")?,
                memes_cards_sets_minus1: uint("memes_cards_sets_minus1")?,
                memes_cards_sets_minus2: uint("memes_cards_sets_minus2")?,
                genesis: uint("genesis")?,
                nakamoto: uint("nakamoto")?,
                gradients_balance: uint("gradients_balance")?,
                nextgen_balance: uint("nextgen_balance")?,
            },
        })
    }
}

fn row_block(rec: &csv::Record<'_>, cols: &Columns) -> Result<u64, ParseError> {
    parse_uint(&rec.fields[cols.get("block")]).map_err(|e| perr(ParseErrorKind::Number, rec.line, Some("block"), e))
}

type FieldError = (ParseErrorKind, String);

/// `JSON.stringify`'s layout: no whitespace outside strings. Duplicate keys
/// are refused by the JSON parser itself.
fn compact_json(text: &str) -> Result<Value, FieldError> {
    let (mut in_str, mut esc) = (false, false);
    for c in text.bytes() {
        if in_str {
            if esc {
                esc = false;
            } else if c == b'\\' {
                esc = true;
            } else if c == b'"' {
                in_str = false;
            }
        } else if c == b'"' {
            in_str = true;
        } else if matches!(c, b' ' | b'\t' | b'\n' | b'\r') {
            return Err((ParseErrorKind::Json, "whitespace outside a string (JSON.stringify writes none)".into()));
        }
    }
    json::parse(text).map_err(|e| (ParseErrorKind::Json, e))
}

fn parse_wallets(text: &str) -> Result<Vec<Address>, FieldError> {
    let v = compact_json(text)?;
    let items = v.as_array().ok_or((ParseErrorKind::Json, "not a JSON array".to_string()))?;
    if items.is_empty() {
        return Err((ParseErrorKind::Json, "no wallets".into()));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let s = item.as_str().ok_or((ParseErrorKind::Json, "a wallet is not a JSON string".to_string()))?;
        let a = parse_lower_address(s).map_err(|e| (ParseErrorKind::Address, e))?;
        if out.contains(&a) {
            return Err((ParseErrorKind::Duplicate, format!("wallet {} listed twice", a)));
        }
        out.push(a);
    }
    Ok(out)
}

fn number_text<'v>(v: &'v Value, key: &str) -> Result<&'v str, FieldError> {
    v.number_text().ok_or_else(|| (ParseErrorKind::Token, format!("{} is not a JSON number", key)))
}

fn token_uint(obj: &Value, key: &str) -> Result<u64, FieldError> {
    let v = obj.get(key).expect("key set checked");
    parse_uint(number_text(v, key)?).map_err(|e| (ParseErrorKind::Number, format!("{}: {}", key, e)))
}

fn parse_tokens(c: Collection, text: &str) -> Result<Vec<UploadToken>, FieldError> {
    let v = compact_json(text)?;
    let items = v.as_array().ok_or((ParseErrorKind::Json, "not a JSON array".to_string()))?;
    let mut out: Vec<UploadToken> = Vec::with_capacity(items.len());
    let mut seen = BTreeSet::new();
    for obj in items {
        let members = obj.as_object().ok_or((ParseErrorKind::Token, "a token is not a JSON object".to_string()))?;
        for (k, _) in members {
            if !TOKEN_KEYS.contains(&k.as_str()) {
                return Err((ParseErrorKind::Token, format!("unknown token key {:?}", k)));
            }
        }
        if members.len() != TOKEN_KEYS.len() {
            let missing: Vec<&str> = TOKEN_KEYS.iter().copied().filter(|k| obj.get(k).is_none()).collect();
            return Err((ParseErrorKind::Token, format!("token keys missing: {}", missing.join(", "))));
        }
        let idv = obj.get("id").expect("key set checked");
        let id = match c {
            Collection::Memes | Collection::Gradients => {
                let n =
                    parse_uint(number_text(idv, "id")?).map_err(|e| (ParseErrorKind::Number, format!("id: {}", e)))?;
                U256::from_u128(n as u128)
            }
            Collection::NextGen => {
                let s = idv
                    .as_str()
                    .ok_or((ParseErrorKind::Token, "a NextGen id is not a JSON string of digits".to_string()))?;
                let ok = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && !(s.len() > 1 && s.starts_with('0'));
                let id = if ok { U256::from_dec_str(s) } else { None };
                id.ok_or_else(|| (ParseErrorKind::Number, format!("NextGen id {:?} is not a canonical uint256", s)))?
            }
        };
        if !seen.insert(id) {
            return Err((ParseErrorKind::Token, format!("{}#{} listed twice", c.name(), id)));
        }
        let rate_v = obj.get("hodl_rate").expect("key set checked");
        let hodl_rate = parse_decimal(number_text(rate_v, "hodl_rate")?)
            .map_err(|e| (ParseErrorKind::Number, format!("hodl_rate: {}", e)))?;
        let days_v = obj.get("days_held_per_edition").expect("key set checked");
        let days_items = days_v
            .as_array()
            .ok_or((ParseErrorKind::Token, "days_held_per_edition is not a JSON array".to_string()))?;
        let mut days = Vec::with_capacity(days_items.len());
        for d in days_items {
            days.push(
                parse_uint(number_text(d, "days_held_per_edition")?)
                    .map_err(|e| (ParseErrorKind::Number, format!("days_held_per_edition: {}", e)))?,
            );
        }
        let rank_v = obj.get("rank").expect("key set checked");
        let rank =
            parse_int(number_text(rank_v, "rank")?).map_err(|e| (ParseErrorKind::Number, format!("rank: {}", e)))?;
        out.push(UploadToken {
            id,
            balance: token_uint(obj, "balance")?,
            hodl_rate,
            tdh: token_uint(obj, "tdh")?,
            tdh_raw: token_uint(obj, "tdh__raw")?,
            days_held_per_edition: days,
            rank,
        });
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const A1: &str = "0x1111111111111111111111111111111111111111";
    pub const A2: &str = "0x2222222222222222222222222222222222222222";

    /// A minimal header line for `kind`.
    pub fn header(kind: UploadKind) -> String {
        let own: &[&str] = match kind {
            UploadKind::Consolidated => &CONSOLIDATED_COLUMNS,
            UploadKind::Wallet => &WALLET_COLUMNS,
        };
        own.iter().chain(COMMON_COLUMNS.iter()).copied().collect::<Vec<_>>().join(",")
    }

    fn quote(s: &str) -> String {
        if s.contains(',') || s.contains('"') {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s.to_string()
        }
    }

    /// One wallet-upload line.
    pub fn wallet_line_full(wallet: &str, memes: &str, gradients: &str, nextgen: &str) -> String {
        let mut f: Vec<String> = vec![wallet.into()];
        let common = [
            "26187014", "20261014", "2", "433", "1", "433", "110", "1", "2", "1", "0", "0", "0", "0", "0", "433",
            "433", "110", "1", memes, "0", "0", "0", "0", "-1", gradients, "0", "0", "0", "0", nextgen, "{}",
        ];
        f.extend(common.iter().map(|s| quote(s)));
        f.join(",")
    }

    /// One wallet-upload line with the given Memes.
    pub fn wallet_line(wallet: &str, memes: &str) -> String {
        wallet_line_full(wallet, memes, "[]", "[]")
    }

    const MEME: &str =
        r#"[{"id":1,"balance":2,"hodl_rate":3.94,"tdh":433,"tdh__raw":110,"days_held_per_edition":[60,50],"rank":7}]"#;

    #[test]
    fn parses_a_wallet_upload() {
        let text = format!("{}\n{}", header(UploadKind::Wallet), wallet_line(A1, MEME));
        let u = parse_kind(text.as_bytes(), UploadKind::Wallet).unwrap();
        assert_eq!(u.kind, UploadKind::Wallet);
        assert_eq!((u.date.as_str(), u.cycle_day, u.block), ("20261014", 20_740, 26_187_014));
        let r = &u.rows[0];
        assert_eq!(r.line, 2);
        assert_eq!(r.key, RowKey::Wallet(Address::parse(A1).unwrap()));
        assert_eq!((r.boosted_tdh, r.tdh, r.tdh_raw), (433, 433, 110));
        assert_eq!(r.boost, Decimal { units: 1, scale: 0 });
        let t = &r.tokens[0][0];
        assert_eq!((t.balance, t.tdh, t.tdh_raw, t.rank), (2, 433, 110, 7));
        assert_eq!(t.hodl_rate.hundredths(), Some(394));
        assert_eq!(t.days_held_per_edition, vec![60, 50]);
        assert_eq!(r.ranks.tdh_rank_gradients, -1);
        assert_eq!(r.owner_balances.total_balance, 2);
        // The kind is checked.
        assert_eq!(parse_kind(text.as_bytes(), UploadKind::Consolidated).unwrap_err().kind, ParseErrorKind::Kind);
    }

    fn expect_err(text: &str, kind: ParseErrorKind, line: usize, column: Option<&str>) {
        let e = parse_upload(text.as_bytes()).unwrap_err();
        assert_eq!((e.kind, e.line, e.column.as_deref()), (kind, line, column), "{}", e);
    }

    #[test]
    fn refuses_malformed_rows() {
        let h = header(UploadKind::Wallet);
        let ok = wallet_line(A1, MEME);
        expect_err(&format!("{}\n{}\n{}", h, ok, wallet_line(A1, MEME)), ParseErrorKind::Duplicate, 3, None);
        expect_err(
            &format!("{}\n{}", h, wallet_line("0x1111111111111111111111111111111111111ABC", MEME)),
            ParseErrorKind::Address,
            2,
            Some("wallet"),
        );
        expect_err(
            &format!("{}\n{}", h, ok.replacen(",433,", ",4.5,", 1)),
            ParseErrorKind::Number,
            2,
            Some("boosted_tdh"),
        );
        expect_err(&format!("{}\n{},x", h, ok), ParseErrorKind::FieldCount, 2, None);
        expect_err(&format!("{}\n\n{}", h, ok), ParseErrorKind::FieldCount, 2, None);
        // No line end after the last row: json2csv writes none.
        expect_err(&format!("{}\n{}\n", h, ok), ParseErrorKind::Csv, 3, None);
        let other_block = wallet_line(A2, MEME).replace("26187014", "26187015");
        expect_err(&format!("{}\n{}\n{}", h, ok, other_block), ParseErrorKind::Cycle, 3, None);
        expect_err(&h, ParseErrorKind::Empty, 0, None);
        expect_err(&format!("{},extra\n", h), ParseErrorKind::Header, 1, Some("extra"));
        expect_err(&h.replace(",boost_breakdown", ""), ParseErrorKind::Header, 1, Some("boost_breakdown"));
        // Token objects: unknown key, missing key, wrong id type, exponent,
        // trailing zero, duplicate id.
        for (memes, what) in [
            (
                r#"[{"id":1,"balance":2,"hodl_rate":3.94,"tdh":433,"tdh__raw":110,"days_held_per_edition":[],"rank":7,"x":1}]"#,
                ParseErrorKind::Token,
            ),
            (
                r#"[{"id":1,"balance":2,"hodl_rate":3.94,"tdh":433,"tdh__raw":110,"days_held_per_edition":[]}]"#,
                ParseErrorKind::Token,
            ),
            (
                r#"[{"id":"1","balance":2,"hodl_rate":3.94,"tdh":433,"tdh__raw":110,"days_held_per_edition":[],"rank":7}]"#,
                ParseErrorKind::Token,
            ),
            (
                r#"[{"id":1,"balance":2,"hodl_rate":3.94e0,"tdh":433,"tdh__raw":110,"days_held_per_edition":[],"rank":7}]"#,
                ParseErrorKind::Number,
            ),
            (
                r#"[{"id":1,"balance":2,"hodl_rate":3.90,"tdh":433,"tdh__raw":110,"days_held_per_edition":[],"rank":7}]"#,
                ParseErrorKind::Number,
            ),
            (
                r#"[{"id":1,"balance":2,"hodl_rate":3.94,"tdh":433,"tdh__raw":110,"days_held_per_edition":[],"rank":7},{"id":1,"balance":2,"hodl_rate":3.94,"tdh":433,"tdh__raw":110,"days_held_per_edition":[],"rank":7}]"#,
                ParseErrorKind::Token,
            ),
            (
                r#"[{"id":1,"balance":2,"hodl_rate":3.94,"tdh":433,"tdh__raw":110,"days_held_per_edition":[1.5],"rank":7}]"#,
                ParseErrorKind::Number,
            ),
            (r#"{"id":1}"#, ParseErrorKind::Json),
            (r#"[{"id":1,]"#, ParseErrorKind::Json),
        ] {
            expect_err(&format!("{}\n{}", h, wallet_line(A1, memes)), what, 2, Some("memes"));
        }
    }

    /// Verifier mutant `X rows of two dates`: the parser compared the block
    /// of every row with the first row's, and its date was checked only
    /// together with the block. A row of another date at the same block is
    /// refused.
    #[test]
    fn rows_of_two_dates_are_refused() {
        let h = header(UploadKind::Wallet);
        let next_day = wallet_line(A2, MEME).replace("20261014", "20261015");
        let text = format!("{}\n{}\n{}", h, wallet_line(A1, MEME), next_day);
        expect_err(&text, ParseErrorKind::Cycle, 3, None);
        // The gate's first look refuses it too, quoting no date.
        match check_dates(text.as_bytes(), 20_740) {
            Err(DateGate::Parse(e)) => {
                assert_eq!((e.kind, e.line, e.column.as_deref()), (ParseErrorKind::Cycle, 3, Some("date")));
                assert!(!e.to_string().contains("20261015"), "{}", e);
            }
            other => panic!("{:?}", other),
        }
    }

    #[test]
    fn the_date_gate() {
        let h = header(UploadKind::Wallet);
        let ok = format!("{}\n{}\n{}", h, wallet_line(A1, MEME), wallet_line(A2, MEME));
        assert_eq!(check_dates(ok.as_bytes(), 20_740), Ok(()));
        // Another cycle's file: refused at its first row, by cycle, even
        // with a malformed second row.
        assert_eq!(check_dates(ok.as_bytes(), 20_739), Err(DateGate::OtherCycle(20_740)));
        let broken = format!("{}\n{}\n{},x", h, wallet_line(A1, MEME), wallet_line(A2, MEME));
        assert_eq!(check_dates(broken.as_bytes(), 20_739), Err(DateGate::OtherCycle(20_740)));
        // Malformed before any date is known: a parse error.
        let gate_err = |text: &str| match check_dates(text.as_bytes(), 20_740) {
            Err(DateGate::Parse(e)) => (e.kind, e.line),
            other => panic!("{:?}", other),
        };
        assert_eq!(gate_err(&h), (ParseErrorKind::Empty, 0));
        assert_eq!(gate_err(&format!("{}\n{},x", h, wallet_line(A1, MEME))), (ParseErrorKind::FieldCount, 2));
        assert_eq!(
            gate_err(&format!("{}\n{}", h, wallet_line(A1, MEME).replace("20261014", "2026101x"))).0,
            ParseErrorKind::Cycle
        );
        assert_eq!(
            gate_err(&format!("{}\n{}", h, wallet_line(A1, MEME).replace("20261014", "202610140"))).0,
            ParseErrorKind::Cycle
        );
        assert_eq!(gate_err(&h.replace("date", "day")), (ParseErrorKind::Header, 1));
        assert_eq!(gate_err(&format!("\u{feff}{}", ok)), (ParseErrorKind::Encoding, 1));
    }

    /// Review finding (CSV strictness): the column order and the JSON
    /// layout are the backend's, exactly.
    #[test]
    fn column_order_and_json_layout_are_the_backends() {
        let h = header(UploadKind::Wallet);
        let ok = wallet_line(A1, MEME);
        assert!(parse_upload(format!("{}\n{}", h, ok).as_bytes()).is_ok());
        // Two columns swapped: the same set in another order.
        let swapped = h.replacen("boosted_tdh,tdh_rank", "tdh_rank,boosted_tdh", 1);
        assert_ne!(swapped, h);
        expect_err(&format!("{}\n{}", swapped, ok), ParseErrorKind::Header, 1, Some("tdh_rank"));
        // Whitespace in a JSON column, outside a string.
        let spaced = MEME.replacen(r#""balance":2"#, r#""balance": 2"#, 1);
        expect_err(&format!("{}\n{}", h, wallet_line(A1, &spaced)), ParseErrorKind::Json, 2, Some("memes"));
        let spaced = format!("[{}]", &MEME[1..MEME.len() - 1]).replacen('[', "[\n", 1);
        expect_err(&format!("{}\n{}", h, wallet_line(A1, &spaced)), ParseErrorKind::Json, 2, Some("memes"));
        // Inside a string a space is text.
        let note = wallet_line(A1, MEME).replacen(",{}", r#","{""note"":""a b, c""}""#, 1);
        assert!(parse_upload(format!("{}\n{}", h, note).as_bytes()).is_ok());
        // A duplicated key in a token object.
        let dup = MEME.replacen(r#""rank":7"#, r#""rank":7,"rank":7"#, 1);
        expect_err(&format!("{}\n{}", h, wallet_line(A1, &dup)), ParseErrorKind::Json, 2, Some("memes"));
    }

    #[test]
    fn nextgen_ids_are_strings() {
        let h = header(UploadKind::Wallet);
        let ng = r#"[{"id":"10000000013","balance":1,"hodl_rate":3.94,"tdh":3822,"tdh__raw":970,"days_held_per_edition":[970],"rank":632}]"#;
        let line = wallet_line_full(A1, "[]", "[]", ng);
        let u = parse_kind(format!("{}\n{}", h, line).as_bytes(), UploadKind::Wallet).unwrap();
        assert_eq!(u.rows[0].tokens[2][0].id, U256::from_u128(10_000_000_013));
        for bad in [ng.replace("\"10000000013\"", "10000000013"), ng.replace("\"10000000013\"", "\"010000000013\"")] {
            let line = wallet_line_full(A1, "[]", "[]", &bad);
            let e = parse_kind(format!("{}\n{}", h, line).as_bytes(), UploadKind::Wallet).unwrap_err();
            assert!(matches!(e.kind, ParseErrorKind::Token | ParseErrorKind::Number), "{}", e);
            assert_eq!(e.column.as_deref(), Some("nextgen"));
        }
    }

    #[test]
    fn consolidation_keys_must_match_wallets() {
        let h = header(UploadKind::Consolidated);
        let wl = wallet_line(A1, MEME);
        let common = wl.split_once(',').unwrap().1;
        let key = format!("{}-{}", A1, A2);
        let wallets = format!("\"[\"\"{}\"\",\"\"{}\"\"]\"", A2, A1);
        let good = format!("{},disp,{},{}", key, wallets, common);
        let u = parse_kind(format!("{}\n{}", h, good).as_bytes(), UploadKind::Consolidated).unwrap();
        match &u.rows[0].key {
            RowKey::Identity { key: k, wallets } => {
                assert_eq!(k, &key);
                assert_eq!(wallets[0], Address::parse(A1).unwrap());
            }
            _ => panic!(),
        }
        let unsorted = format!("{}-{},disp,{},{}", A2, A1, wallets, common);
        expect_err(&format!("{}\n{}", h, unsorted), ParseErrorKind::Key, 2, Some("consolidation_key"));
        let one = format!("{},disp,\"[\"\"{}\"\"]\",{}", A1, A1, common);
        let overlap = format!("{}\n{}\n{}", h, good, one);
        expect_err(&overlap, ParseErrorKind::Duplicate, 3, Some("wallets"));
    }

    #[test]
    fn refuses_a_byte_order_mark_and_bad_utf8() {
        let text = format!("\u{feff}{}\n{}", header(UploadKind::Wallet), wallet_line(A1, MEME));
        assert_eq!(parse_upload(text.as_bytes()).unwrap_err().kind, ParseErrorKind::Encoding);
        assert_eq!(parse_upload(&[0xff, 0xfe]).unwrap_err().kind, ParseErrorKind::Encoding);
    }
}
