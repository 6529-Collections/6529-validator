//! The daily job's canonical input files (`canonical-input.jsonl.gz`,
//! `validator compute`'s format `6529validator.canonical-input.v1`): read
//! strictly, written byte for byte as `validator compute` writes them, and
//! compared.
//!
//! A file is a header line, then every log of A_N from the history start
//! through B_N in `(block, logIndex)` order, one `eth_getLogs` entry each
//! with `blockTimestamp` added, compact JSON with its keys sorted. The header
//! names the cycle, the mode (`UNCHECKED` for history from `eth_getLogs`,
//! `CHECKED` for a full check), the cutoffs, the floors read at B_N and the
//! history commitment.
//!
//! The replay of a devnet (docs/node/ARCHITECTURE.md §9.3) reads these
//! files into an input that is never signable ([`RecordedInput::to_input`]).
//! The full check writes its own input in the same format, so the two can be
//! compared byte for byte ([`compare`]): the log lines must be identical and
//! the headers may differ in `mode` alone.

use eth::canonical::prepare_recorded;
use eth::history::History;
use eth::store::FloorEntry;
use eth::{CanonicalInput, IngestedLog, RecordedCutoff, UncheckedHistory};
use ethverify::{Address, Bytes, B256};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::fmt;
use std::io::{BufRead, Write};
use std::path::Path;

/// The format name in the header.
pub const INPUT_FORMAT: &str = "6529validator.canonical-input.v1";

/// The mode label of a history as the daily job's files write it.
pub fn mode_label(mode: eth::HistoryMode) -> &'static str {
    match mode {
        eth::HistoryMode::UncheckedHistory => "UNCHECKED",
        eth::HistoryMode::FullCheck => "CHECKED",
        eth::HistoryMode::ProofAnchored => "PROOF_ANCHORED",
    }
}

fn hex0x(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 + 2 * b.len());
    s.push_str("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn quantity(n: u64) -> String {
    format!("0x{n:x}")
}

/// One log as `validator compute` writes it: an `eth_getLogs` entry with
/// `blockTimestamp`, keys sorted, no whitespace. Every value is ASCII hex,
/// so no string needs escaping.
pub fn log_line(l: &IngestedLog) -> String {
    let topics: Vec<String> = l.topics.iter().map(|t| format!("\"{}\"", hex0x(&t.0))).collect();
    format!(
        "{{\"address\":\"{}\",\"blockHash\":\"{}\",\"blockNumber\":\"{}\",\"blockTimestamp\":\"{}\",\"data\":\"{}\",\"logIndex\":\"{}\",\"topics\":[{}],\"transactionHash\":\"{}\",\"transactionIndex\":\"{}\"}}",
        hex0x(&l.address.0 .0),
        hex0x(&l.block_hash.0),
        quantity(l.block_number),
        quantity(l.block_timestamp),
        hex0x(&l.data),
        quantity(l.log_index),
        topics.join(","),
        hex0x(&l.tx_hash.0),
        quantity(l.tx_index),
    )
}

/// A quantity as P26 §3.1 reads one: `0x` and lowercase hex digits without
/// leading zeros, below 2^64.
fn parse_quantity(s: &str) -> Result<u64, String> {
    let digits = s.strip_prefix("0x").ok_or_else(|| format!("quantity {s:?} without 0x"))?;
    let ok = !digits.is_empty()
        && digits.len() <= 16
        && digits.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && (digits == "0" || !digits.starts_with('0'));
    if !ok {
        return Err(format!("quantity {s:?} is not canonical"));
    }
    u64::from_str_radix(digits, 16).map_err(|e| format!("quantity {s:?}: {e}"))
}

fn parse_hex(s: &str, len: Option<usize>) -> Result<Vec<u8>, String> {
    let digits = s.strip_prefix("0x").ok_or_else(|| format!("hex {s:?} without 0x"))?;
    if digits.len() % 2 != 0 || digits.bytes().any(|b| !(b.is_ascii_digit() || (b'a'..=b'f').contains(&b))) {
        return Err(format!("hex {s:?} is not lowercase hex bytes"));
    }
    let bytes: Vec<u8> =
        (0..digits.len()).step_by(2).map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap_or(0)).collect();
    if let Some(n) = len {
        if bytes.len() != n {
            return Err(format!("hex {s:?} is {} bytes, not {n}", bytes.len()));
        }
    }
    Ok(bytes)
}

fn b256(s: &str) -> Result<B256, String> {
    Ok(B256::from_slice(&parse_hex(s, Some(32))?))
}

/// Reads one log line strictly: exactly the nine keys, each at its type.
///
/// # Errors
///
/// A description of the first departure.
pub fn parse_log_line(line: &str) -> Result<IngestedLog, String> {
    let v: Value = serde_json::from_str(line).map_err(|e| format!("not JSON: {e}"))?;
    let m = v.as_object().ok_or("not an object")?;
    const KEYS: [&str; 9] = [
        "address",
        "blockHash",
        "blockNumber",
        "blockTimestamp",
        "data",
        "logIndex",
        "topics",
        "transactionHash",
        "transactionIndex",
    ];
    if m.len() != KEYS.len() || KEYS.iter().any(|k| !m.contains_key(*k)) {
        return Err(format!("keys {:?}, not {KEYS:?}", m.keys().collect::<Vec<_>>()));
    }
    let s = |k: &str| m[k].as_str().ok_or_else(|| format!("{k} is not a string"));
    let topics = m["topics"]
        .as_array()
        .ok_or("topics is not an array")?
        .iter()
        .map(|t| t.as_str().ok_or_else(|| "a topic is not a string".to_string()).and_then(b256))
        .collect::<Result<Vec<_>, _>>()?;
    if topics.len() > 4 {
        return Err("more than four topics".into());
    }
    let log = IngestedLog {
        block_number: parse_quantity(s("blockNumber")?)?,
        block_hash: b256(s("blockHash")?)?,
        block_timestamp: parse_quantity(s("blockTimestamp")?)?,
        tx_index: parse_quantity(s("transactionIndex")?)?,
        tx_hash: b256(s("transactionHash")?)?,
        log_index: parse_quantity(s("logIndex")?)?,
        address: Address::from_slice(&parse_hex(s("address")?, Some(20))?),
        topics,
        data: Bytes::from(parse_hex(s("data")?, None)?),
    };
    // What is read must be what is written: one spelling per log.
    if log_line(&log) != line {
        return Err("not in the canonical spelling".into());
    }
    Ok(log)
}

/// A cutoff as the header writes it.
fn cutoff_json(c: &eth::store::Boundary) -> Value {
    json!({
        "day": c.day(),
        "block": c.number(),
        "hash": hex0x(&c.hash().0),
        "timestamp": c.timestamp(),
        "next_hash": hex0x(&c.next_hash().0),
        "next_timestamp": c.next_timestamp(),
    })
}

/// A cutoff of a header (`cutoff` or `previous_cutoff`).
///
/// # Errors
///
/// A field missing or of another type.
pub fn cutoff_of(v: &Value, what: &str) -> Result<RecordedCutoff, String> {
    let m = v.as_object().ok_or_else(|| format!("{what} is not an object"))?;
    let n = |k: &str| m.get(k).and_then(Value::as_u64).ok_or_else(|| format!("{what}.{k} is not a number"));
    let h = |k: &str| m.get(k).and_then(Value::as_str).ok_or_else(|| format!("{what}.{k} is not a string"));
    Ok(RecordedCutoff {
        day: n("day")?,
        number: n("block")?,
        hash: b256(h("hash")?)?,
        timestamp: n("timestamp")?,
        next_hash: b256(h("next_hash")?)?,
        next_timestamp: n("next_timestamp")?,
    })
}

/// `YYYYMMDD` of a cycle day (H. Hinnant's `civil_from_days`).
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

/// The header line `validator compute` writes for `input`, labelled `mode`.
pub fn header_of<H: History>(input: &CanonicalInput<H>, mode: &str) -> Value {
    let floors: Vec<Value> = input
        .floors()
        .entries()
        .iter()
        .map(|e| {
            json!({"meme_id": e.meme_id, "has_claim": e.has_claim, "total_max": e.total_max,
                   "instance_id": hex0x(&e.instance_id.0)})
        })
        .collect();
    let h = input.history();
    json!({
        "format": INPUT_FORMAT,
        "day": input.day(),
        "date": date_of_day(input.day()),
        "mode": mode,
        "rule_version": tdh_core::RULE_VERSION,
        "registry_hash": hex0x(&input.registry().registry_hash()),
        "cutoff": cutoff_json(input.cutoff()),
        "previous_cutoff": input.previous_cutoff().map_or(Value::Null, cutoff_json),
        "floors": floors,
        "history": {"root": hex0x(&h.root.0), "count": h.count},
        "logs": input.raw_logs().len(),
        "history_start": eth::contracts::HISTORY_START,
    })
}

/// JSON with every object's keys sorted bytewise, no whitespace: what
/// `serde_json` writes without `preserve_order`, made explicit so a feature
/// elsewhere in a build cannot change a byte.
pub fn canonical_json(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let body: Vec<String> = keys
                .into_iter()
                .map(|k| format!("{}:{}", serde_json::to_string(k).unwrap_or_default(), canonical_json(&m[k])))
                .collect();
            format!("{{{}}}", body.join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(canonical_json).collect::<Vec<_>>().join(",")),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

/// The whole uncompressed text of a canonical input file.
pub fn text(header: &Value, logs: &[IngestedLog]) -> Vec<u8> {
    let mut out = Vec::with_capacity(logs.len() * 700 + 2048);
    out.extend_from_slice(canonical_json(header).as_bytes());
    out.push(b'\n');
    for l in logs {
        out.extend_from_slice(log_line(l).as_bytes());
        out.push(b'\n');
    }
    out
}

fn sha256_hex(data: &[u8]) -> String {
    hex0x(&Sha256::digest(data))[2..].to_string()
}

/// What [`write`] wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Written {
    /// SHA-256 of the uncompressed text.
    pub content_sha256: String,
    /// Its length.
    pub content_bytes: u64,
    /// SHA-256 of the file.
    pub file_sha256: String,
    /// Log lines.
    pub logs: usize,
}

/// Writes `header` and `logs` as `validator compute` does: gzip level 6
/// with no time in its header, through a temporary file and a rename.
///
/// # Errors
///
/// I/O.
pub fn write(path: &Path, header: &Value, logs: &[IngestedLog]) -> Result<Written, String> {
    let body = text(header, logs);
    let tmp = path.with_extension("gz.tmp");
    let file = std::fs::File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    let mut gz = flate2::GzBuilder::new().mtime(0).write(std::io::BufWriter::new(file), flate2::Compression::new(6));
    gz.write_all(&body).map_err(|e| e.to_string())?;
    let mut w = gz.finish().map_err(|e| e.to_string())?;
    w.flush().map_err(|e| e.to_string())?;
    drop(w);
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))?;
    let file = std::fs::read(path).map_err(|e| e.to_string())?;
    Ok(Written {
        content_sha256: sha256_hex(&body),
        content_bytes: body.len() as u64,
        file_sha256: sha256_hex(&file),
        logs: logs.len(),
    })
}

/// A recorded day as read.
#[derive(Clone, Debug)]
pub struct RecordedInput {
    /// The header line, parsed.
    pub header: Value,
    /// The header line's bytes.
    pub header_line: String,
    /// The logs, in order.
    pub logs: Vec<IngestedLog>,
    /// SHA-256 of the uncompressed text.
    pub content_sha256: String,
}

impl RecordedInput {
    /// The cycle day.
    pub fn day(&self) -> Option<u64> {
        self.header.get("day").and_then(Value::as_u64)
    }

    /// The input the record describes, for the development replay: logs,
    /// cutoffs and floors taken on trust and decoded under every input rule.
    /// [`UncheckedHistory`]: never signable.
    ///
    /// # Errors
    ///
    /// A header without its fields, or an input the rules refuse.
    pub fn to_input(&self) -> Result<CanonicalInput<UncheckedHistory>, String> {
        let h = &self.header;
        if h.get("format").and_then(Value::as_str) != Some(INPUT_FORMAT) {
            return Err("not a canonical input of this format".into());
        }
        if h.get("rule_version").and_then(Value::as_str) != Some(tdh_core::RULE_VERSION) {
            return Err(format!("rule version {:?}, not {}", h.get("rule_version"), tdh_core::RULE_VERSION));
        }
        let cutoff = cutoff_of(&h["cutoff"], "cutoff")?;
        let previous = match h.get("previous_cutoff") {
            None | Some(Value::Null) => None,
            Some(p) => Some(cutoff_of(p, "previous_cutoff")?),
        };
        let floors = h
            .get("floors")
            .and_then(Value::as_array)
            .ok_or("no floors")?
            .iter()
            .map(|f| {
                let n = |k: &str| f.get(k).and_then(Value::as_u64).ok_or_else(|| format!("floor {k}"));
                Ok(FloorEntry {
                    meme_id: n("meme_id")?,
                    total_max: n("total_max")?,
                    has_claim: f.get("has_claim").and_then(Value::as_bool).ok_or("floor has_claim")?,
                    instance_id: b256(f.get("instance_id").and_then(Value::as_str).ok_or("floor instance_id")?)?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let input = prepare_recorded(self.logs.clone(), cutoff, previous, floors).map_err(|e| e.to_string())?;
        let stated = h.get("history").cloned().unwrap_or(Value::Null);
        let ours = json!({"root": hex0x(&input.history().root.0), "count": input.history().count});
        if stated != ours {
            return Err(format!("the record states history {stated}, its logs give {ours}"));
        }
        Ok(input)
    }
}

/// Reads only the header line of a canonical input file.
///
/// # Errors
///
/// I/O or a header that is not JSON.
pub fn read_header(path: &Path) -> Result<Value, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut r = std::io::BufReader::new(flate2::read::GzDecoder::new(file));
    let mut line = String::new();
    r.read_line(&mut line).map_err(|e| e.to_string())?;
    serde_json::from_str(line.trim_end()).map_err(|e| format!("the header: {e}"))
}

/// Reads a canonical input file (gzip) strictly.
///
/// # Errors
///
/// I/O, a malformed header or log line.
pub fn read(path: &Path) -> Result<RecordedInput, String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut r = std::io::BufReader::with_capacity(1 << 20, flate2::read::GzDecoder::new(file));
    let mut sha = Sha256::new();
    let mut line = String::new();
    r.read_line(&mut line).map_err(|e| e.to_string())?;
    sha.update(line.as_bytes());
    let header_line = line.strip_suffix('\n').ok_or("a header line without its newline")?.to_string();
    let header: Value = serde_json::from_str(&header_line).map_err(|e| format!("the header: {e}"))?;
    let mut logs = Vec::new();
    loop {
        line.clear();
        let n = r.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        sha.update(line.as_bytes());
        let body = line.strip_suffix('\n').ok_or_else(|| format!("log line {} without its newline", logs.len() + 1))?;
        logs.push(parse_log_line(body).map_err(|e| format!("log line {}: {e}", logs.len() + 1))?);
    }
    if header.get("logs").and_then(Value::as_u64) != Some(logs.len() as u64) {
        return Err(format!("the header states {:?} logs, the file has {}", header.get("logs"), logs.len()));
    }
    Ok(RecordedInput { header, header_line, logs, content_sha256: hex0x(&sha.finalize())[2..].to_string() })
}

/// The comparison of two canonical inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comparison {
    /// Log lines in each.
    pub logs: (usize, usize),
    /// Whether every log line is byte-identical, in order.
    pub logs_identical: bool,
    /// The first log line that differs (0-based), if any.
    pub first_difference: Option<usize>,
    /// SHA-256 of the log lines of each (everything after the header line).
    pub logs_sha256: (String, String),
    /// Header keys whose values differ.
    pub header_differences: Vec<String>,
}

impl Comparison {
    /// The logs are identical and the headers differ at most in `mode`.
    pub fn equal_but_mode(&self) -> bool {
        self.logs_identical && self.header_differences.iter().all(|k| k == "mode")
    }
}

impl fmt::Display for Comparison {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "log lines: {} and {}", self.logs.0, self.logs.1)?;
        writeln!(f, "log lines byte-identical: {}", self.logs_identical)?;
        if let Some(i) = self.first_difference {
            writeln!(f, "first different log line: {i}")?;
        }
        writeln!(f, "sha256 of the log lines: {} and {}", self.logs_sha256.0, self.logs_sha256.1)?;
        write!(f, "header keys that differ: {:?}", self.header_differences)
    }
}

fn logs_sha(logs: &[IngestedLog]) -> String {
    let mut sha = Sha256::new();
    for l in logs {
        sha.update(log_line(l).as_bytes());
        sha.update(b"\n");
    }
    hex0x(&sha.finalize())[2..].to_string()
}

/// Compares two canonical inputs: the log lines byte for byte, the headers
/// key by key.
pub fn compare(ours: (&Value, &[IngestedLog]), theirs: (&Value, &[IngestedLog])) -> Comparison {
    let first_difference = ours
        .1
        .iter()
        .zip(theirs.1)
        .position(|(a, b)| log_line(a) != log_line(b))
        .or_else(|| (ours.1.len() != theirs.1.len()).then(|| ours.1.len().min(theirs.1.len())));
    let empty = Map::new();
    let (a, b) = (ours.0.as_object().unwrap_or(&empty), theirs.0.as_object().unwrap_or(&empty));
    let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
    keys.sort();
    keys.dedup();
    let header_differences = keys.into_iter().filter(|k| a.get(*k) != b.get(*k)).cloned().collect();
    Comparison {
        logs: (ours.1.len(), theirs.1.len()),
        logs_identical: first_difference.is_none(),
        first_difference,
        logs_sha256: (logs_sha(ours.1), logs_sha(theirs.1)),
        header_differences,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log(block: u64, index: u64) -> IngestedLog {
        IngestedLog {
            block_number: block,
            block_hash: B256::repeat_byte(block as u8),
            block_timestamp: 1_700_000_000 + block,
            tx_index: index,
            tx_hash: B256::repeat_byte(0x10 + index as u8),
            log_index: index,
            address: eth::contracts::GRADIENTS.address,
            topics: vec![B256::repeat_byte(1), B256::ZERO],
            data: Bytes::from(vec![0xab; index as usize]),
        }
    }

    #[test]
    fn a_log_line_reads_back_to_the_same_log_and_bytes() {
        for l in [log(13_360_863, 0), log(26_000_000, 3)] {
            let line = log_line(&l);
            assert_eq!(parse_log_line(&line).unwrap(), l);
            // Keys sorted, compact, quantities without leading zeros.
            assert!(line.starts_with("{\"address\":\"0x"));
            assert!(line.contains(&format!("\"blockNumber\":\"0x{:x}\"", l.block_number)));
            let v: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(canonical_json(&v), line);
        }
        let zero = log(1, 0);
        assert!(log_line(&zero).contains("\"logIndex\":\"0x0\"") && log_line(&zero).contains("\"data\":\"0x\""));
    }

    #[test]
    fn a_log_line_in_another_spelling_is_refused() {
        let line = log_line(&log(100, 2));
        let spoilt = [
            line.replace("\"logIndex\":\"0x2\"", "\"logIndex\":\"0x02\""),
            line.replace("\"logIndex\":\"0x2\"", "\"logIndex\":\"2\""),
            line.replace("0xabab", "0xABAB"),
            line.replace("{\"address\"", "{ \"address\""),
            line.replace(",\"topics\"", ",\"removed\":false,\"topics\""),
            line.replace("\"topics\":[", "\"topics\":[\"0x01\","),
        ];
        for s in spoilt {
            assert!(parse_log_line(&s).is_err(), "{s}");
        }
    }

    #[test]
    fn canonical_json_sorts_keys_at_every_depth() {
        let v = json!({"b": 1, "a": {"d": [1, {"z": 0, "y": "x"}], "c": null}});
        assert_eq!(canonical_json(&v), r#"{"a":{"c":null,"d":[1,{"y":"x","z":0}]},"b":1}"#);
        assert_eq!(canonical_json(&v), serde_json::to_string(&v).unwrap());
    }

    #[test]
    fn dates_are_civil() {
        assert_eq!(date_of_day(20_757), "20261031");
        assert_eq!(date_of_day(0), "19700101");
        assert_eq!(date_of_day(20_741), "20261015");
    }

    #[test]
    fn written_files_read_back_and_compare() {
        let dir = std::env::temp_dir().join(format!("node-compute-recorded-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let header = json!({"format": INPUT_FORMAT, "logs": 2, "mode": "UNCHECKED", "day": 1});
        let logs = vec![log(10, 0), log(11, 1)];
        let w = write(&dir.join("a.jsonl.gz"), &header, &logs).unwrap();
        let again = write(&dir.join("b.jsonl.gz"), &header, &logs).unwrap();
        assert_eq!(w, again, "the same input gives the same file");
        let r = read(&dir.join("a.jsonl.gz")).unwrap();
        assert_eq!((r.logs.clone(), r.content_sha256.clone()), (logs.clone(), w.content_sha256.clone()));
        assert_eq!(r.header_line, canonical_json(&header));
        let mut checked = header.clone();
        checked["mode"] = json!("CHECKED");
        let c = compare((&checked, &logs), (&r.header, &r.logs));
        assert!(c.equal_but_mode() && c.logs_identical && c.header_differences == ["mode"], "{c}");
        let mut other = logs.clone();
        other[1].data = Bytes::from(vec![1]);
        let c = compare((&header, &other), (&r.header, &r.logs));
        assert_eq!((c.logs_identical, c.first_difference), (false, Some(1)));
        let c = compare((&header, &logs[..1]), (&r.header, &r.logs));
        assert_eq!(c.first_difference, Some(1));
        // A header that states another count is refused.
        let bad = json!({"format": INPUT_FORMAT, "logs": 3});
        write(&dir.join("c.jsonl.gz"), &bad, &logs).unwrap();
        assert!(read(&dir.join("c.jsonl.gz")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
