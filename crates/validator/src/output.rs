//! The files a daily run writes, byte for byte.
//!
//! The Python reference run (`tools/tdh-daily/python_compute.py`) writes the
//! same record files, so the two implementations can be compared by hash
//! first and field by field after.
//!
//! # Record files
//!
//! `identities.jsonl` and `wallets.jsonl` hold one JSON object per line:
//! first a header, then one record per identity or wallet in ascending key
//! order (bytewise, which is the lowercase-hex order of P26 §6.5). Every
//! object is compact (no whitespace) with its keys sorted bytewise, which is
//! what Python's `json.dumps(o, sort_keys=True, separators=(",", ":"))`
//! writes. Each line ends with `\n`.
//!
//! ```text
//! {"count":10282,"day":20741,"format":"6529validator.tdh-records.v1","level":"identity","mode":"UNCHECKED"}
//! {"boost":"1.2","boosted_gradients_tdh":0,...,"consolidation_key":"0x..-0x..",...,"wallets":["0x..","0x.."]}
//! ```
//!
//! A record carries exactly the TDH fields of 6529.io's dated uploads
//! (P38 §2.4; the compare crate's `upload` module lists the columns), named
//! as the upload names them:
//!
//! | Key | Value |
//! | --- | --- |
//! | `consolidation_key`, `wallets` (identity) or `wallet` | P26 §6.5 key and members, lowercase |
//! | `boost` | beta as a decimal string in shortest form (`"1"`, `"1.2"`, `"2.04"`) |
//! | `boosted_tdh`, `tdh`, `tdh__raw` | the record's final, base and raw (P26 §7.3, §8.4) |
//! | `boosted_<c>_tdh`, `<c>_tdh`, `<c>_tdh__raw` | per collection `memes`, `gradients`, `nextgen`: sums of the tokens' final, base and raw |
//! | `memes`, `gradients`, `nextgen` | tokens ascending by id: `id` (decimal string), `balance`, `hodl_rate` (rate in shortest decimal form), `tdh` (base), `tdh__raw` |
//!
//! Ranks and the owner-balance columns of the upload are not TDH values
//! (P26 §1, BUG-15) and are not written; neither is `days_held_per_edition`,
//! which P38 §2.4 does not compare.
//!
//! # The canonical input
//!
//! `canonical-input.jsonl.gz`: a header line, then every log of A_N from
//! the history start through B_N in `(block, logIndex)` order, each as an
//! `eth_getLogs` entry with `blockTimestamp` added, keys sorted. The header
//! carries the cutoff, the previous cutoff, the floors read at B_N, the
//! history commitment and the mode. The Python run computes from exactly
//! these logs, so the two runs compare computation, not ingestion; the
//! SHA-256 of the uncompressed text is in `summary.json`.

use eth::IngestedLog;
use std::collections::BTreeMap;
use tdh_core::scores::Record;
use tdh_core::types::{hex, Collection, TokenKey};

/// The record files' format name.
pub const RECORDS_FORMAT: &str = "6529validator.tdh-records.v1";
/// The canonical input's format name.
pub const INPUT_FORMAT: &str = "6529validator.canonical-input.v1";
/// The summary's format name.
pub const SUMMARY_FORMAT: &str = "6529validator.tdh-daily-summary.v1";

/// The record level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Identity,
    Wallet,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Level::Identity => "identity",
            Level::Wallet => "wallet",
        }
    }
}

/// `h` hundredths as a decimal in shortest form: `"1"`, `"1.2"`, `"2.04"`.
pub fn decimal_hundredths(h: u128) -> String {
    let (i, f) = (h / 100, h % 100);
    if f == 0 {
        format!("{i}")
    } else if f % 10 == 0 {
        format!("{i}.{}", f / 10)
    } else {
        format!("{i}.{f:02}")
    }
}

/// A JSON string. Keys and values here are ASCII; anything else is escaped
/// as Python's `json.dumps` escapes it by default.
pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 || (c as u32) > 0x7e => {
                let mut buf = [0u16; 2];
                for u in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{u:04x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A compact object from rendered values, keys sorted bytewise.
fn object(fields: BTreeMap<&str, String>) -> String {
    let body: Vec<String> = fields.into_iter().map(|(k, v)| format!("{}:{v}", json_str(k))).collect();
    format!("{{{}}}", body.join(","))
}

fn array(items: &[String]) -> String {
    format!("[{}]", items.join(","))
}

/// The header line of a record file.
pub fn records_header(level: Level, day: u64, mode: &str, count: usize) -> String {
    object(BTreeMap::from([
        ("count", count.to_string()),
        ("day", day.to_string()),
        ("format", json_str(RECORDS_FORMAT)),
        ("level", json_str(level.name())),
        ("mode", json_str(mode)),
    ]))
}

const COLLECTIONS: [Collection; 3] = [Collection::Memes, Collection::Gradients, Collection::NextGen];

fn index(c: Collection) -> usize {
    match c {
        Collection::Memes => 0,
        Collection::Gradients => 1,
        Collection::NextGen => 2,
    }
}

/// One record as a line. `rates` are the cycle's token rates in cents
/// (`Eligibility::rates`).
///
/// # Errors
///
/// A held token without a rate (tdh-core makes such an input invalid
/// first, P26 §5.2).
pub fn record_line(level: Level, key: &str, r: &Record, rates: &BTreeMap<TokenKey, u128>) -> Result<String, String> {
    let mut sums = [(0u128, 0u128, 0u128); 3];
    let mut tokens: [Vec<String>; 3] = Default::default();
    for (k, v) in &r.tokens {
        let i = index(k.0);
        let f = r.token_finals.get(k).copied().ok_or_else(|| format!("{key}: no final for a token"))?;
        let rate = rates.get(k).copied().ok_or_else(|| format!("{key}: a held token without a rate"))?;
        sums[i].0 += f;
        sums[i].1 += v.base;
        sums[i].2 += v.raw;
        tokens[i].push(object(BTreeMap::from([
            ("balance", v.balance.to_string()),
            ("hodl_rate", json_str(&decimal_hundredths(rate))),
            ("id", json_str(&k.1.to_string())),
            ("tdh", v.base.to_string()),
            ("tdh__raw", v.raw.to_string()),
        ])));
    }
    let mut fields: BTreeMap<&str, String> = BTreeMap::new();
    match level {
        Level::Identity => {
            let mut wallets: Vec<String> = r.wallets.iter().map(|w| json_str(&w.to_string())).collect();
            wallets.sort();
            fields.insert("consolidation_key", json_str(key));
            fields.insert("wallets", array(&wallets));
        }
        Level::Wallet => {
            fields.insert("wallet", json_str(key));
        }
    }
    fields.insert("boost", json_str(&decimal_hundredths(r.beta)));
    fields.insert("boosted_tdh", r.final_tdh.to_string());
    fields.insert("tdh", r.base.to_string());
    fields.insert("tdh__raw", r.raw.to_string());
    const KEYS: [[&str; 4]; 3] = [
        ["memes", "boosted_memes_tdh", "memes_tdh", "memes_tdh__raw"],
        ["gradients", "boosted_gradients_tdh", "gradients_tdh", "gradients_tdh__raw"],
        ["nextgen", "boosted_nextgen_tdh", "nextgen_tdh", "nextgen_tdh__raw"],
    ];
    for (i, c) in COLLECTIONS.iter().enumerate() {
        let [list, boosted, base, raw] = KEYS[index(*c)];
        fields.insert(list, array(&tokens[i]));
        fields.insert(boosted, sums[i].0.to_string());
        fields.insert(base, sums[i].1.to_string());
        fields.insert(raw, sums[i].2.to_string());
    }
    Ok(object(fields))
}

/// `0x` and lowercase hex.
pub fn hex0x(b: &[u8]) -> String {
    format!("0x{}", hex(b))
}

/// A JSON-RPC quantity: `0x` and hex digits without leading zeros.
pub fn quantity(n: u64) -> String {
    format!("0x{n:x}")
}

/// One log as an `eth_getLogs` entry with `blockTimestamp`, keys sorted.
pub fn log_line(l: &IngestedLog) -> String {
    let topics: Vec<String> = l.topics.iter().map(|t| json_str(&hex0x(&t.0))).collect();
    object(BTreeMap::from([
        ("address", json_str(&hex0x(&l.address.0 .0))),
        ("blockHash", json_str(&hex0x(&l.block_hash.0))),
        ("blockNumber", json_str(&quantity(l.block_number))),
        ("blockTimestamp", json_str(&quantity(l.block_timestamp))),
        ("data", json_str(&hex0x(&l.data))),
        ("logIndex", json_str(&quantity(l.log_index))),
        ("topics", array(&topics)),
        ("transactionHash", json_str(&hex0x(&l.tx_hash.0))),
        ("transactionIndex", json_str(&quantity(l.tx_index))),
    ]))
}

/// Days since 1970-01-01 to `YYYYMMDD` (H. Hinnant's `civil_from_days`).
pub fn date_of_day(day: u64) -> String {
    let z = day as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}{m:02}{d:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tdh_core::registry::Registry;
    use tdh_core::snapshot::{compute, CycleInput};
    use tdh_core::types::{Address, Transfer, ZERO};

    #[test]
    fn decimals_are_in_shortest_form() {
        for (h, s) in [(0, "0"), (100, "1"), (120, "1.2"), (204, "2.04"), (5, "0.05"), (394, "3.94"), (10_000, "100")] {
            assert_eq!(decimal_hundredths(h), s);
        }
    }

    #[test]
    fn dates_of_days() {
        assert_eq!(date_of_day(0), "19700101");
        assert_eq!(date_of_day(20_737), "20261011");
        assert_eq!(date_of_day(20_741), "20261015");
        assert_eq!(date_of_day(20_818), "20261231");
        assert_eq!(date_of_day(19_782), "20240229");
        for d in [0u64, 1, 59, 365, 11_016, 20_741, 40_000] {
            assert_eq!(tdh_core::cycle::day_number(&date_of_day(d)).unwrap(), d as i64);
        }
    }

    #[test]
    fn json_strings_escape_as_python_does() {
        assert_eq!(json_str("0xab-0xcd"), "\"0xab-0xcd\"");
        assert_eq!(json_str("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
        assert_eq!(json_str("é"), "\"\\u00e9\"");
        assert_eq!(json_str("\u{1f600}"), "\"\\ud83d\\ude00\"");
    }

    fn addr(b: u8) -> Address {
        Address([b; 20])
    }

    const MEMES: &str = "0x33fd426905f149f8376e227d0c9d3340aad17af1";

    fn transfer(block: u64, ts: u64, id: u128, from: Address, to: Address, amount: u128) -> Transfer {
        Transfer {
            block,
            tx_index: 0,
            log_index: 0,
            batch_pos: 0,
            timestamp: ts,
            tx_hash: [block as u8; 32],
            collection: Collection::Memes,
            token: tdh_core::bignum::U256::from_u128(id),
            from,
            to,
            amount,
        }
    }

    /// Two Memes held by two wallets; the record lines carry the upload's
    /// fields with the per-collection sums and sorted keys.
    #[test]
    fn record_lines_have_the_uploads_fields() {
        let day = 86_400;
        let t = 100 * day;
        let input = CycleInput {
            cutoff_block: 50,
            cutoff_timestamp: t,
            transfers: vec![
                transfer(1, 10 * day, 1, ZERO, addr(1), 3),
                transfer(2, 20 * day, 2, ZERO, addr(2), 1),
                transfer(3, 30 * day, 1, addr(1), addr(2), 1),
            ],
            delegation_events: vec![],
            claim_total_max: BTreeMap::new(),
            ignored_logs: BTreeMap::new(),
            consolidation: Default::default(),
        };
        let out = compute(&input, &Registry::v1_0()).unwrap();
        let w2 = &out.wallets[&addr(2)];
        let line = record_line(Level::Wallet, &addr(2).to_string(), w2, &out.eligibility.rates).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
        assert_eq!(keys.len(), 17);
        assert_eq!(v["wallet"], format!("0x{}", "02".repeat(20)));
        assert_eq!(v["memes"].as_array().unwrap().len(), 2);
        assert_eq!(v["memes"][0]["id"], "1");
        assert_eq!(v["memes"][0]["tdh__raw"], 70);
        assert_eq!(v["memes"][1]["tdh__raw"], 80);
        // Edition 3 and 1: H = 3, rates 1.00 and 3.00.
        assert_eq!(v["memes"][0]["hodl_rate"], "1");
        assert_eq!(v["memes"][1]["hodl_rate"], "3");
        assert_eq!(v["memes_tdh__raw"], 150);
        assert_eq!(v["tdh"].as_u64().unwrap(), 70 + 240);
        assert_eq!(v["boosted_tdh"].as_u64().unwrap() as u128, w2.final_tdh);
        assert_eq!(v["boosted_memes_tdh"], v["boosted_tdh"]);
        assert_eq!(v["gradients"], serde_json::json!([]));
        assert!(!line.contains(' '));

        let id = out.identities.keys().next().unwrap();
        let line = record_line(Level::Identity, id, &out.identities[id], &out.eligibility.rates).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v.as_object().unwrap().len(), 18);
        assert_eq!(v["consolidation_key"], *id);
        assert_eq!(v["wallets"], serde_json::json!([id]));
        assert_eq!(
            records_header(Level::Identity, 20_741, "UNCHECKED", 2),
            r#"{"count":2,"day":20741,"format":"6529validator.tdh-records.v1","level":"identity","mode":"UNCHECKED"}"#
        );
    }

    #[test]
    fn a_log_line_is_an_eth_get_logs_entry() {
        use ethverify::{Address as A, Bytes, B256};
        let l = IngestedLog {
            block_number: 26_165_481,
            block_hash: B256::repeat_byte(0x11),
            block_timestamp: 1_791_676_799,
            tx_index: 0,
            tx_hash: B256::repeat_byte(0xaa),
            log_index: 16,
            address: MEMES.parse::<A>().unwrap(),
            topics: vec![B256::repeat_byte(0xc3)],
            data: Bytes::from(vec![0u8, 1]),
        };
        let line = log_line(&l);
        assert!(line.starts_with(&format!(r#"{{"address":"{MEMES}","blockHash":"0x1111"#)));
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["blockNumber"], "0x18f40e9");
        assert_eq!(v["transactionIndex"], "0x0");
        assert_eq!(v["logIndex"], "0x10");
        assert_eq!(v["data"], "0x0001");
        assert_eq!(v["topics"][0], format!("0x{}", "c3".repeat(32)));
    }
}
