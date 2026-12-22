//! Checks a candidate `chainSchedule` for the signed release list before
//! the list is signed (CHAIN-SPEC 3.3, "Publisher rules"), with chain-tx's
//! own code for every rule:
//!
//! - the list agrees with the lists published before it, where it may
//!   drop only an entry the release already carries
//!   (`check_list_history_pruned`, for each supported release);
//! - each entry passes against the schedule of every supported release
//!   (`take_list`): a node of that release takes it, or already carries it
//!   byte for byte;
//! - a release's schedule file carries every list entry announced before
//!   that release was cut;
//! - the field fits the release list's size budget.
//!
//! `judge` is a pure function of its input; `main.rs` reads the files and
//! prints the report as JSON. `networks` holds the NETWORK_IDs chains
//! have used and refuses a genesis on one of them. `genesis` writes rule
//! version 1's two genesis files with chain-block's genesis tools.

pub mod genesis;
pub mod networks;

use chain_tx::hash::{hex, unhex, unhex32, B32};
use chain_tx::params::Param;
use chain_tx::schedule::{
    check_list_history_pruned, decode_list_schedule, decode_schedule_file, take_list, Entry, ListItem,
    SCHEMA_LIST_SCHEDULE, SCHEMA_SCHEDULE_FILE,
};
use serde_json::{json, Value};

/// The release lane's cap on `chainSchedule`: 8 KiB of hex digits, the
/// `0x` not counted, so 4 KiB of bytes.
pub const DEFAULT_MAX_HEX_CHARS: usize = 8_192;

/// One supported release: its name, its schedule file's entries, and the
/// time it was cut, in milliseconds.
pub struct Release {
    pub name: String,
    pub entries: Vec<Entry>,
    pub cut_ms: u64,
}

/// What `judge` checks.
pub struct Input {
    pub network_id: B32,
    /// The candidate ListSchedule v1 bytes.
    pub list: Vec<u8>,
    /// The candidate list's `published` x 1,000.
    pub published_ms: u64,
    /// The lists published before it: `(published x 1,000, ListSchedule bytes)`.
    pub earlier: Vec<(u64, Vec<u8>)>,
    pub releases: Vec<Release>,
    pub max_hex_chars: usize,
}

/// The report: `ok` is false when any rule refuses the list.
pub fn judge(input: &Input) -> Value {
    let hex_chars = 2 * input.list.len();
    let mut refusals: Vec<String> = Vec::new();
    if hex_chars > input.max_hex_chars {
        refusals.push(format!("chainSchedule is {hex_chars} hex characters, over the cap of {}", input.max_hex_chars));
    }
    let items = match decode_list_schedule(&input.list) {
        Ok(items) => items,
        Err(e) => {
            refusals.push(format!("the list does not decode as ListSchedule v1: {e:?}"));
            return json!({ "ok": false, "hexChars": hex_chars, "history": [], "releases": [], "refusals": refusals });
        }
    };
    let mut earlier = Vec::with_capacity(input.earlier.len());
    for (published, bytes) in &input.earlier {
        if *published >= input.published_ms {
            refusals.push(format!(
                "a list published at {published} is not earlier than this one, published at {}",
                input.published_ms
            ));
        }
        match decode_list_schedule(bytes) {
            Ok(old) => earlier.push((*published, old)),
            Err(e) => refusals.push(format!("the list published at {published} does not decode: {e:?}")),
        }
    }
    let mut history: Vec<String> = Vec::new();

    let mut releases = Vec::new();
    for r in &input.releases {
        // A list may drop an entry only when this release carries it, so
        // the history is judged against each supported release.
        let release_history = check_list_history_pruned(&earlier, &items, &r.entries);
        for h in &release_history {
            refusals.push(format!("{}: {h}", r.name));
            if !history.contains(h) {
                history.push(h.clone());
            }
        }
        let (whole, per_item, taken) = match take_list(&r.entries, &items, input.published_ms, input.network_id) {
            Ok((taken, failures)) => (None, failures, taken),
            Err(why) => (Some(why), vec![Vec::new(); items.len()], Vec::new()),
        };
        if let Some(why) = &whole {
            for w in why {
                refusals.push(format!("{}: the list is ignored whole: {w}", r.name));
            }
        }
        let release_leaves: Vec<B32> = r.entries.iter().map(Entry::leaf).collect();
        let taken_leaves: Vec<B32> = taken.iter().map(Entry::leaf).collect();
        let mut out_items = Vec::new();
        let mut missing_at_cut = Vec::new();
        for (it, failures) in items.iter().zip(&per_item) {
            let leaf = it.entry.leaf();
            let carried = release_leaves.contains(&leaf);
            for f in failures {
                refusals.push(format!("{}: entry {}: {f}", r.name, hex(&leaf)));
            }
            if it.announced_ms < r.cut_ms && !carried {
                missing_at_cut.push(hex(&leaf));
                refusals.push(format!(
                    "{}: entry {} was announced at {} before the release was cut at {}, and its schedule file lacks it",
                    r.name,
                    hex(&leaf),
                    it.announced_ms,
                    r.cut_ms
                ));
            }
            out_items.push(json!({
                "leaf": hex(&leaf),
                "announcedMs": it.announced_ms,
                "activationTimeMs": it.entry.activation_time_ms,
                "taken": taken_leaves.contains(&leaf),
                "carried": carried,
                "failures": failures,
            }));
        }
        releases.push(json!({
            "name": r.name,
            "history": release_history,
            "ignoredWhole": whole,
            "items": out_items,
            "missingAtCut": missing_at_cut,
        }));
    }
    json!({
        "ok": refusals.is_empty(),
        "hexChars": hex_chars,
        "history": history,
        "releases": releases,
        "refusals": refusals,
    })
}

/// Reads a file's bytes: raw when it starts with the schema ID `schema`,
/// else hex text: an optional UTF-8 byte order mark, an optional `0x` or
/// `0X`, hex digits in either case, and any whitespace.
pub fn read_bytes(contents: &[u8], schema: u16) -> Result<Vec<u8>, String> {
    if contents.len() >= 2 && u16::from_be_bytes([contents[0], contents[1]]) == schema {
        return Ok(contents.to_vec());
    }
    let contents = contents.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(contents);
    let text = std::str::from_utf8(contents).map_err(|_| "neither the schema's bytes nor hex text".to_string())?;
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    let digits = compact.strip_prefix("0x").or_else(|| compact.strip_prefix("0X")).unwrap_or(&compact);
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("not valid hex".to_string());
    }
    unhex(digits).ok_or_else(|| "not valid hex".to_string())
}

/// A schedule file's entries, from raw ScheduleFile v1 bytes or their hex.
pub fn read_schedule_file(contents: &[u8]) -> Result<Vec<Entry>, String> {
    let bytes = read_bytes(contents, SCHEMA_SCHEDULE_FILE)?;
    let entries = decode_schedule_file(&bytes).map_err(|e| format!("not a ScheduleFile v1: {e:?}"))?;
    if entries.is_empty() {
        return Err("the schedule file holds no entry 0".to_string());
    }
    Ok(entries)
}

/// A ListSchedule v1, from raw bytes or hex.
pub fn read_list(contents: &[u8]) -> Result<Vec<u8>, String> {
    read_bytes(contents, SCHEMA_LIST_SCHEDULE)
}

/// An entry in the JSON form CHAIN-SPEC's vectors use: `ruleVersion`,
/// `params` (each `key` and hex `value`), `activationSlot`,
/// `activationTimeMs`, and optionally `programIdsRoot` (zero when absent).
/// `paramsHash` is always computed from the params.
pub fn entry_from_json(v: &Value) -> Result<Entry, String> {
    let n = |k: &str| v[k].as_u64().ok_or_else(|| format!("{k}: not an unsigned integer"));
    let rule_version = u32::try_from(n("ruleVersion")?).map_err(|_| "ruleVersion: over uint32".to_string())?;
    let mut params: Vec<Param> = Vec::new();
    for p in v["params"].as_array().ok_or("params: not a list")? {
        let key = p["key"].as_u64().and_then(|k| u16::try_from(k).ok()).ok_or("a param's key: not a uint16")?;
        let value = p["value"]
            .as_str()
            .and_then(|s| unhex(s.strip_prefix("0x").unwrap_or(s)))
            .ok_or("a param's value: not hex")?;
        params.push((key, value));
    }
    let mut e = Entry::new(rule_version, params, n("activationSlot")?, n("activationTimeMs")?);
    if let Some(root) = v.get("programIdsRoot").filter(|x| !x.is_null()) {
        let s = root.as_str().ok_or("programIdsRoot: not hex")?;
        e.program_ids_root = unhex32(s).ok_or("programIdsRoot: not 32 bytes of hex")?;
    }
    Ok(e)
}

/// An entry as JSON, the form `entry_from_json` reads, with its
/// `paramsHash` and leaf.
pub fn entry_to_json(e: &Entry) -> Value {
    json!({
        "ruleVersion": e.rule_version,
        "params": e.params.iter().map(|(k, v)| json!({ "key": k, "value": hex(v) })).collect::<Vec<_>>(),
        "paramsHash": hex(&e.params_hash),
        "activationSlot": e.activation_slot,
        "activationTimeMs": e.activation_time_ms,
        "programIdsRoot": hex(&e.program_ids_root),
        "leaf": hex(&e.leaf()),
    })
}

/// A list's items as JSON.
pub fn items_to_json(items: &[ListItem]) -> Value {
    Value::Array(
        items
            .iter()
            .map(|it| {
                let mut e = entry_to_json(&it.entry);
                e["announcedMs"] = json!(it.announced_ms);
                e
            })
            .collect(),
    )
}
