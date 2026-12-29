//! The release's rule schedule (P61 3.3; the core plan's 8.6): the
//! ScheduleFile this release carries, entry 0 and every later entry it
//! knows, which the node joins with its genesis's entry 0 into the one
//! schedule it runs (`genesis`).
//!
//! **The files,** in `crates/chain-node/release/`:
//! - `schedule.json`, the source: entry 0 and each later entry by rule
//!   version and the UTC day it starts, a date or `PLACEHOLDER` until the
//!   owner gives it at the cut ([`Source`]);
//! - `schedule.bin`, the ScheduleFile v1 made from it ([`file`]), which the
//!   build compiles in ([`CARRIED`]), so the release's code signature covers
//!   it;
//! - `schedule.prev.bin`, the previous release's file, which this one must
//!   carry byte for byte as its prefix: releases only append (3.3). rc.17
//!   ran its genesis's entry 0 alone, so rc.18's is that file.
//!
//! **Entry 0** comes from `schedule.prev.bin`, never from the source: it
//! is the genesis's, and the genesis's `schedule` file is that entry alone,
//! whose keccak256 `genesis.hashes` commits ([`genesis_faults`]). Each
//! later entry is the core's for its rule version at its day
//! (`rule_entry`), so the source names no key and no slot.
//!
//! **The cut** ([`cut_faults`], which `schedule-cut --check` runs): the
//! file is the one the source makes, the core's cut check passes it
//! (`check_cut`: entry 0 the genesis's, the previous file its prefix, no
//! placeholder, a schedule the node runs), and each new entry gives 3.3's
//! notice ([`notice_faults`]). A placeholder never ships, and a node never
//! runs one: `node_schedule` refuses it.
//!
//! **importFileHash** (0x061B, P61 1.14): a new dated entry that sets it
//! zero is refused ([`entries`]) unless its row says `"importFailSafe":
//! true`. A zero hash keeps 1.14's gate shut, so every identity operation
//! is refused, and a later entry that keeps the rule version sets values
//! only (3.3), never this rule: a forgotten hash would keep identities
//! shut until the next rule version. The data cut gives the hash with
//! `schedule-cut --identities`.
//!
//! **ethStart** (0x1201, the Ethereum input's start): the input's entry
//! registers it zero, which the rule set's rule 2 refuses, and no later
//! entry changes it (3.4 rule 7). The cut takes it from two sources, an
//! Ethereum node and a light client, which must give the same block
//! ([`eth_start_of_sources`]), and writes it into the row
//! (`schedule-cut --eth-start`); a new dated entry without it is refused
//! ([`entries`]).

use std::path::{Path, PathBuf};

use chain_tx::hash::{keccak256, unhex32, B32, ZERO32};
use chain_tx::rules::{EthStart, DAY_MS};
use chain_tx::schedule::{decode_schedule_file, encode_schedule_file, Entry, Schedule};
use serde_json::Value;

use crate::genesis::Hashes;
use chain_tx::schedule::{check_cut, is_placeholder, rule_entry};

/// The source's file name.
pub const SOURCE: &str = "schedule.json";
/// The ScheduleFile's.
pub const FILE: &str = "schedule.bin";
/// The previous release's ScheduleFile's.
pub const PREVIOUS: &str = "schedule.prev.bin";

/// A day the owner hasn't given yet, as the source writes it.
pub const PLACEHOLDER_DAY: &str = "PLACEHOLDER";

/// Rule version 13's handleFixFileHash on the live chain: the keccak256 of
/// the one-entry Handle fixes v1 file (P61 "Handle corrections: rule
/// version 13", 4.7) row 13's activation runs, made with the reference's
/// encoder. The table's entry keeps the key zero, as
/// row 6's importFileHash and row 7's wavesImportFileHash, so every devnet
/// names its own file; the release's schedule.json names this one at row
/// 13 (`schedule-cut --handle-fixes rv13=FILE`), and the tests hold a row
/// 13 there to it.
pub const ROW13_HANDLE_FIX_FILE_HASH: B32 = [
    0x9c, 0x1a, 0xb6, 0xf0, 0x8d, 0xf0, 0x9b, 0x93, 0x37, 0xfe, 0xfe, 0x5f, 0x5d, 0xf4, 0x21, 0xf5, 0x33, 0xca, 0xac,
    0x70, 0x3e, 0x92, 0x61, 0xd2, 0xb1, 0x05, 0x9c, 0x47, 0xbf, 0x19, 0x6d, 0x4e,
];

/// This release's ScheduleFile v1, compiled in.
pub const CARRIED: &[u8] = include_bytes!("../release/schedule.bin");

/// 3.3's notice for an entry that raises the rule version and keeps
/// $fake6529: it activates no earlier than the first UTC day start at
/// least this long after the release list that first names its release is
/// published. Six hours on the testnet (owner, 22 Nov 2026: "yes 6 hours
/// notice"); 12 hours before rc.25.
pub const NOTICE_MS: u64 = 6 * 3_600_000;

/// 3.3's notice for every other entry: the switch's, every entry under
/// $6529, and an entry that changes values alone.
pub const LONG_NOTICE_MS: u64 = 3 * DAY_MS;

/// How long before a day starts the list must name a release that isn't
/// marked urgent for the automatic updates of validators on rc.24 or older
/// to have it by then: those download it up to 12 hours after the list
/// (an urgent one within 30 minutes), and nothing downloads or installs
/// from 23:15 UTC until the day's vote (validator autodl, node-api
/// install). Validators running rc.25 or newer download any release within
/// 30 minutes, so it arrives about 1 h 45 min after the list. Not 3.3's
/// rule: the time the cut prints beside [`publish_by`]'s.
pub const NORMAL_UPDATE_MS: u64 = 12 * 3_600_000 + 45 * 60_000;

/// The folder in the tree that holds the three files.
pub fn tree_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("release")
}

/// The tree's `genesis.hashes`, which entry 0 is held to.
pub fn tree_hashes() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("genesis").join(crate::genesis::HASHES_FILE)
}

/// One row of the source: a rule version and its day, `None` for a
/// placeholder; `what` is for people.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub rule_version: u32,
    pub day: Option<u32>,
    pub what: String,
    /// `importFileHash` (0x061B, P61 1.14) for this entry: the keccak256 of
    /// the Identities v1 file the release carries as `identities`. Only a
    /// rule version that registers the key takes it; the data cut sets it
    /// (`schedule-cut --identities`).
    pub import_file_hash: Option<B32>,
    /// `wavesImportFileHash` (0x0660, P61 1.15) for this entry: the
    /// keccak256 of the Waves v1 file the release carries as `waves`. Only
    /// rule version 7 and later take it; the data cut sets it
    /// (`schedule-cut --waves`).
    pub waves_import_file_hash: Option<B32>,
    /// `handleFixFileHash` (0x0695, P61 "Handle corrections: rule version
    /// 13") for this entry: the keccak256 of the
    /// Handle fixes v1 file whose run its activation starts, carried in the
    /// release's genesis slot as `handleFixes-` and the hash. Only a rule
    /// version that registers the key takes it; the cut sets it
    /// (`schedule-cut --handle-fixes`).
    pub handle_fix_file_hash: Option<B32>,
    /// The row's `"importFailSafe": true`: its entry ships importFileHash
    /// zero on purpose, so 1.14's gate refuses every identity operation
    /// until a later rule version sets the hash. Without it [`entries`]
    /// refuses a new dated entry that sets the key zero. Never beside
    /// `importFileHash`.
    pub import_fail_safe: bool,
    /// `ethStart` (0x1201) for this entry: the Ethereum block the input
    /// starts from. Only the rule version that registers the key takes it;
    /// the cut sets it from two sources (`schedule-cut --eth-start`).
    pub eth_start: Option<EthStart>,
}

/// `schedule.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub about: String,
    /// The chain's name, `6529-chain-1`.
    pub chain: String,
    pub network_id: B32,
    pub rows: Vec<Row>,
}

impl Source {
    /// The source's text, as [`Source::text`] writes it. Every field is
    /// required and no other is taken, so a misspelt one is refused.
    pub fn parse(text: &str) -> Result<Source, String> {
        let v: Value = serde_json::from_str(text).map_err(|e| format!("{SOURCE} doesn't read as JSON: {e}"))?;
        let o = v.as_object().ok_or_else(|| format!("{SOURCE} isn't a JSON object"))?;
        only(o, &["about", "chain", "networkId", "entries"], SOURCE)?;
        let s = |k: &str| o.get(k).and_then(Value::as_str).ok_or_else(|| format!("{SOURCE}: {k} isn't text"));
        let network_id =
            unhex32(s("networkId")?).ok_or_else(|| format!("{SOURCE}: networkId isn't 32 bytes of hex"))?;
        let mut rows = Vec::new();
        let list =
            o.get("entries").and_then(Value::as_array).ok_or_else(|| format!("{SOURCE}: entries isn't a list"))?;
        for (i, r) in list.iter().enumerate() {
            let at = format!("{SOURCE} entry {i}");
            let r = r.as_object().ok_or_else(|| format!("{at} isn't an object"))?;
            let fields = [
                "ruleVersion",
                "day",
                "what",
                "importFileHash",
                "wavesImportFileHash",
                "handleFixFileHash",
                "importFailSafe",
                "ethStart",
            ];
            only(r, &fields, &at)?;
            let rule_version = r
                .get("ruleVersion")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| format!("{at}: ruleVersion isn't a number"))?;
            let day = match r.get("day").and_then(Value::as_str) {
                Some(PLACEHOLDER_DAY) => None,
                Some(d) => Some(
                    day_of_date(d)
                        .ok_or_else(|| format!("{at}: day {d:?} is neither YYYY-MM-DD nor {PLACEHOLDER_DAY}"))?,
                ),
                None => return Err(format!("{at}: day isn't text")),
            };
            let what =
                r.get("what").and_then(Value::as_str).ok_or_else(|| format!("{at}: what isn't text"))?.to_string();
            let hash = |name: &str| -> Result<Option<B32>, String> {
                match r.get(name) {
                    None => Ok(None),
                    Some(v) => v
                        .as_str()
                        .and_then(|h| h.strip_prefix("0x"))
                        .and_then(unhex32)
                        .map(Some)
                        .ok_or_else(|| format!("{at}: {name} isn't 0x and 64 hex digits")),
                }
            };
            let import_file_hash = hash("importFileHash")?;
            let waves_import_file_hash = hash("wavesImportFileHash")?;
            let handle_fix_file_hash = hash("handleFixFileHash")?;
            let import_fail_safe = match r.get("importFailSafe") {
                None => false,
                Some(Value::Bool(true)) => true,
                Some(_) => return Err(format!("{at}: importFailSafe is written only as true")),
            };
            if import_fail_safe && import_file_hash.is_some() {
                return Err(format!("{at}: importFailSafe and importFileHash both; give one"));
            }
            let eth_start = match r.get("ethStart") {
                None => None,
                Some(v) => Some(eth_start_field(v).map_err(|e| format!("{at}: ethStart{e}"))?),
            };
            rows.push(Row {
                rule_version,
                day,
                what,
                import_file_hash,
                waves_import_file_hash,
                handle_fix_file_hash,
                import_fail_safe,
                eth_start,
            });
        }
        Ok(Source { about: s("about")?.to_string(), chain: s("chain")?.to_string(), network_id, rows })
    }

    /// The source as the tree keeps it: one row a line, so a cut's diff
    /// shows the day it set and nothing else.
    pub fn text(&self) -> String {
        let q = |s: &str| serde_json::to_string(s).unwrap_or_default();
        let rows: Vec<String> = self
            .rows
            .iter()
            .map(|r| {
                let day = r.day.map_or_else(|| PLACEHOLDER_DAY.to_string(), date_of);
                let hash = |name: &str, h: Option<B32>| {
                    h.map_or_else(String::new, |h| format!(", \"{name}\": {}", q(&chain_tx::hash::hex(&h))))
                };
                let hash = hash("importFileHash", r.import_file_hash)
                    + &hash("wavesImportFileHash", r.waves_import_file_hash)
                    + &hash("handleFixFileHash", r.handle_fix_file_hash);
                let safe = if r.import_fail_safe { ", \"importFailSafe\": true" } else { "" };
                let eth = r.eth_start.map_or_else(String::new, |s| {
                    format!(
                        ", \"ethStart\": {{ \"number\": {}, \"hash\": {}, \"timestamp\": {} }}",
                        s.number,
                        q(&chain_tx::hash::hex(&s.hash)),
                        s.timestamp
                    )
                });
                format!(
                    "    {{ \"ruleVersion\": {}, \"day\": {}, \"what\": {}{hash}{safe}{eth} }}",
                    r.rule_version,
                    q(&day),
                    q(&r.what)
                )
            })
            .collect();
        format!(
            "{{\n  \"about\": {},\n  \"chain\": {},\n  \"networkId\": {},\n  \"entries\": [\n{}\n  ]\n}}\n",
            q(&self.about),
            q(&self.chain),
            q(&chain_tx::hash::hex(&self.network_id)),
            rows.join(",\n")
        )
    }

    /// Sets rule version `rule_version`'s day: the cut's step. A rule
    /// version the source doesn't list, the next after its last row, gets
    /// its row first, a placeholder, so the owner's yes at the cut is one
    /// more `--set`. Refused for entry 0, whose day is the genesis's, for
    /// any other rule version the source doesn't list, and for one whose
    /// day is set already: a cut set it, a release may carry it, and a
    /// shipped entry never changes (3.3). A day set at a cut that never
    /// shipped is put back to PLACEHOLDER by hand, and a row added by
    /// mistake is deleted by hand.
    pub fn set(&mut self, rule_version: u32, day: u32) -> Result<(), String> {
        if let Some(why) = unschedulable(rule_version) {
            return Err(why);
        }
        let listed = self.rows.iter().skip(1).any(|r| r.rule_version == rule_version);
        let next = self.rows.last().and_then(|r| r.rule_version.checked_add(1));
        if !listed && next == Some(rule_version) {
            self.rows.push(Row {
                rule_version,
                day: None,
                what: what_of(rule_version),
                import_file_hash: None,
                waves_import_file_hash: None,
                handle_fix_file_hash: None,
                import_fail_safe: false,
                eth_start: None,
            });
        }
        let row = self
            .rows
            .iter_mut()
            .skip(1)
            .find(|r| r.rule_version == rule_version)
            .ok_or_else(|| format!("{SOURCE} lists no later entry for rule version {rule_version}"))?;
        if let Some(set) = row.day {
            return Err(format!(
                "rule version {rule_version}'s day is set already, {}: a release may carry it, and a shipped entry \
                 never changes",
                date_of(set)
            ));
        }
        row.day = Some(day);
        Ok(())
    }
}

impl Source {
    /// Sets rule version `rule_version`'s `importFileHash` to `hash`: the
    /// data cut's step (P61 1.14), with the release's `identities` file.
    /// Refused for a rule version the source doesn't list, and for one
    /// whose hash is set already to another: a shipped entry never changes.
    /// Refused too for a row that says `importFailSafe`.
    pub fn set_import_file_hash(&mut self, rule_version: u32, hash: B32) -> Result<(), String> {
        if self.later_row(rule_version)?.import_fail_safe {
            return Err(format!(
                "rule version {rule_version}'s row says importFailSafe: its entry ships importFileHash zero"
            ));
        }
        self.set_hash(rule_version, hash, "importFileHash", |r| &mut r.import_file_hash)
    }

    /// Sets rule version `rule_version`'s `wavesImportFileHash` to `hash`:
    /// rule version 7's data cut (P61 1.15), with the release's `waves`
    /// file. Refused as `set_import_file_hash` refuses, the importFailSafe
    /// rule aside.
    pub fn set_waves_import_file_hash(&mut self, rule_version: u32, hash: B32) -> Result<(), String> {
        self.set_hash(rule_version, hash, "wavesImportFileHash", |r| &mut r.waves_import_file_hash)
    }

    /// Sets rule version `rule_version`'s `handleFixFileHash` to `hash`:
    /// the cut of the rule version that starts a handle corrections run
    /// (P61 "Handle corrections: rule version 13"), with the release's
    /// `handleFixes-` file. Refused as `set_waves_import_file_hash` refuses.
    pub fn set_handle_fix_file_hash(&mut self, rule_version: u32, hash: B32) -> Result<(), String> {
        self.set_hash(rule_version, hash, "handleFixFileHash", |r| &mut r.handle_fix_file_hash)
    }

    fn set_hash(
        &mut self,
        rule_version: u32,
        hash: B32,
        name: &str,
        field: impl Fn(&mut Row) -> &mut Option<B32>,
    ) -> Result<(), String> {
        let slot = field(self.later_row(rule_version)?);
        match *slot {
            Some(h) if h != hash => Err(format!(
                "rule version {rule_version}'s {name} is set already, {}: a release may carry it",
                chain_tx::hash::hex(&h)
            )),
            _ => {
                *slot = Some(hash);
                Ok(())
            }
        }
    }

    /// Marks rule version `rule_version`'s row `importFailSafe`: its entry
    /// ships importFileHash zero on purpose (`schedule-cut
    /// --import-fail-safe`). Refused for a rule version the source doesn't
    /// list, and for a row that names a hash.
    pub fn set_import_fail_safe(&mut self, rule_version: u32) -> Result<(), String> {
        let row = self.later_row(rule_version)?;
        if let Some(h) = row.import_file_hash {
            return Err(format!(
                "rule version {rule_version}'s row names importFileHash {}: it isn't the fail-safe",
                chain_tx::hash::hex(&h)
            ));
        }
        row.import_fail_safe = true;
        Ok(())
    }

    /// Sets rule version `rule_version`'s `ethStart` to `start`: the cut's
    /// step, with the block two sources agree on ([`eth_start_of_sources`]).
    /// Refused for a rule version the source doesn't list, for a start with
    /// a zero value, and for a row whose start is set already to another: a
    /// release may carry it, and no entry changes it (3.4 rule 7).
    pub fn set_eth_start(&mut self, rule_version: u32, start: EthStart) -> Result<(), String> {
        if let Some(zero) = eth_start_zero(&start) {
            return Err(format!("rule version {rule_version}'s ethStart: {zero}"));
        }
        let row = self.later_row(rule_version)?;
        match row.eth_start {
            Some(s) if s != start => Err(format!(
                "rule version {rule_version}'s ethStart is set already, block {} ({}): a release may carry it, and \
                 no entry changes it (3.4 rule 7)",
                s.number,
                chain_tx::hash::hex(&s.hash)
            )),
            _ => {
                row.eth_start = Some(start);
                Ok(())
            }
        }
    }

    /// The row after entry 0's for rule version `rule_version`.
    fn later_row(&mut self, rule_version: u32) -> Result<&mut Row, String> {
        self.rows
            .iter_mut()
            .skip(1)
            .find(|r| r.rule_version == rule_version)
            .ok_or_else(|| format!("{SOURCE} lists no later entry for rule version {rule_version}"))
    }
}

/// A row's `ethStart`, `{ "number": N, "hash": "0x...", "timestamp": T }`,
/// each part given and none zero.
fn eth_start_field(v: &Value) -> Result<EthStart, String> {
    let o = v.as_object().ok_or(": it isn't an object")?;
    if let Some(k) = o.keys().find(|k| !["number", "hash", "timestamp"].contains(&k.as_str())) {
        return Err(format!(" takes number, hash and timestamp, not {k:?}"));
    }
    let num = |k: &str| o.get(k).and_then(Value::as_u64).ok_or_else(|| format!(": its {k} isn't a number"));
    let hash = o
        .get("hash")
        .and_then(Value::as_str)
        .filter(|h| h.starts_with("0x"))
        .and_then(unhex32)
        .ok_or(": its hash isn't 0x and 64 hex digits")?;
    let start = EthStart { number: num("number")?, hash, timestamp: num("timestamp")? };
    match eth_start_zero(&start) {
        Some(zero) => Err(format!(": {zero}")),
        None => Ok(start),
    }
}

/// Why `s` can't be an ethStart, the rule set's rule 2: a zero number,
/// hash or timestamp.
fn eth_start_zero(s: &EthStart) -> Option<String> {
    let zero: Vec<&str> = [("number", s.number == 0), ("hash", s.hash == ZERO32), ("timestamp", s.timestamp == 0)]
        .iter()
        .filter(|(_, z)| *z)
        .map(|(k, _)| *k)
        .collect();
    let is = if zero.len() == 1 { "is" } else { "are" };
    (!zero.is_empty()).then(|| format!("its {} {is} zero, which the rule set's rule 2 refuses", zero.join(" and ")))
}

/// Refuses a key of `o` not in `keys`.
fn only(o: &serde_json::Map<String, Value>, keys: &[&str], at: &str) -> Result<(), String> {
    match o.keys().find(|k| !keys.contains(&k.as_str())) {
        Some(k) => Err(format!("{at}: {k:?} is no field of it; it takes {}", keys.join(", "))),
        None => Ok(()),
    }
}

/// The entries `source` gives over the previous release's file
/// `previous`: entry 0 from it, the genesis's, and each entry it carries,
/// byte for byte, its row naming the same rule version and day; then each
/// later row's entry (`rule_entry`), a placeholder where the row's day is.
/// A new dated entry that sets importFileHash zero is refused unless its
/// row says `importFailSafe` (P61 1.14: identities would stay shut). So is
/// a row that says it for an entry that sets no importFileHash, or for a
/// shipped entry whose importFileHash isn't zero.
pub fn entries(source: &Source, previous: &[Entry]) -> Result<Vec<Entry>, String> {
    let e0 = previous.first().ok_or_else(|| format!("{PREVIOUS} holds no entry 0"))?;
    let e0_day = u32::try_from(e0.activation_time_ms / DAY_MS).map_err(|_| "entry 0's day is past u32".to_string())?;
    match source.rows.first() {
        Some(r) if r.rule_version == 1 && r.day == Some(e0_day) => {}
        _ => {
            return Err(format!(
                "{SOURCE}'s first entry is entry 0, the genesis's: rule version 1 on {}",
                date_of(e0_day)
            ))
        }
    }
    let mut out = vec![e0.clone()];
    for (i, row) in source.rows.iter().enumerate().skip(1) {
        if let Some(shipped) = previous.get(i) {
            let day = u32::try_from(shipped.activation_time_ms / DAY_MS).ok();
            if row.rule_version != shipped.rule_version || row.day != day {
                return Err(format!(
                    "{SOURCE} entry {i}: the previous release carried rule version {} from {} here, and a \
                     shipped entry never changes",
                    shipped.rule_version,
                    day.map_or_else(|| "a placeholder".into(), date_of)
                ));
            }
            if row.import_file_hash.is_some_and(|h| import_hash_of(shipped) != Some(h)) {
                return Err(format!("{SOURCE} entry {i}: the previous release carried it with another importFileHash"));
            }
            if row.waves_import_file_hash.is_some_and(|h| waves_hash_of(shipped) != Some(h)) {
                return Err(format!(
                    "{SOURCE} entry {i}: the previous release carried it with another wavesImportFileHash"
                ));
            }
            if row.handle_fix_file_hash.is_some_and(|h| handle_fix_hash_of(shipped) != Some(h)) {
                return Err(format!(
                    "{SOURCE} entry {i}: the previous release carried it with another handleFixFileHash"
                ));
            }
            if row.import_fail_safe && import_hash_of(shipped) != Some(ZERO32) {
                let set = match import_hash_of(shipped) {
                    None => "sets no importFileHash",
                    Some(_) => "doesn't set importFileHash zero",
                };
                return Err(format!(
                    "{SOURCE} entry {i}: the row says importFailSafe, and the entry the previous release carried {set}"
                ));
            }
            if row.eth_start.is_some_and(|s| eth_start_of(shipped) != Some(s)) {
                return Err(format!("{SOURCE} entry {i}: the previous release carried it with another ethStart"));
            }
            out.push(shipped.clone());
            continue;
        }
        if let Some(why) = unschedulable(row.rule_version) {
            return Err(format!("{SOURCE} entry {i}: {why}"));
        }
        let before = Schedule::new(out.clone(), source.network_id);
        let mut e = rule_entry(&before, row.rule_version, row.day).map_err(|w| format!("{SOURCE} entry {i}: {w}"))?;
        if let Some(h) = row.import_file_hash {
            e = with_import_hash(&e, &h).map_err(|w| format!("{SOURCE} entry {i}: {w}"))?;
        }
        if let Some(h) = row.waves_import_file_hash {
            e = with_waves_hash(&e, &h).map_err(|w| format!("{SOURCE} entry {i}: {w}"))?;
        }
        if let Some(h) = row.handle_fix_file_hash {
            e = with_handle_fix_hash(&e, &h).map_err(|w| format!("{SOURCE} entry {i}: {w}"))?;
        }
        if let Some(s) = row.eth_start {
            e = with_eth_start(&e, &s).map_err(|w| format!("{SOURCE} entry {i}: {w}"))?;
        }
        if eth_start_of(&e).is_some_and(|s| eth_start_zero(&s).is_some()) && !is_placeholder(&e) {
            return Err(format!(
                "{SOURCE} entry {i}: rule version {0}'s entry would ship ethStart zero, which the rule set's rule 2 \
                 refuses. Give the start at the cut from an Ethereum node and a light client (schedule-cut \
                 --eth-start rv{0}=NODE_FILE --eth-start rv{0}=LIGHT_CLIENT_FILE)",
                row.rule_version
            ));
        }
        match (import_hash_of(&e), row.import_fail_safe) {
            (Some(ZERO32), false) if !is_placeholder(&e) => {
                return Err(format!(
                    "{SOURCE} entry {i}: rule version {0}'s entry would ship importFileHash zero, and 1.14's gate \
                     would then refuse every identity operation until a later rule version. Give the identities \
                     file (schedule-cut --identities rv{0}=FILE), or add \"importFailSafe\": true to the row if \
                     that is meant",
                    row.rule_version
                ))
            }
            (None, true) => {
                return Err(format!(
                    "{SOURCE} entry {i}: the row says importFailSafe, and rule version {}'s entry sets no \
                     importFileHash",
                    row.rule_version
                ))
            }
            _ => {}
        }
        out.push(e);
    }
    Ok(out)
}

/// `importFileHash` as entry `e` sets it, if it does.
pub fn import_hash_of(e: &Entry) -> Option<B32> {
    hash_of(e, chain_exec::import::IMPORT_FILE_HASH)
}

/// The hashes a release whose schedule sets `wavesImportFileHash` must
/// carry files for, (waves, identities): `Ok(None)` when `sched` sets no
/// non-zero `wavesImportFileHash`. A waves file is held to the identities
/// file at every node's start (P61 4.7 rules 2 and 3), so such a release
/// carries the identities file too, with the schedule's `importFileHash`
/// (the coordinator's ruling, rc29 GATES); a schedule that sets no
/// non-zero `importFileHash` is refused, as a node refuses it.
pub fn waves_carry(sched: &chain_tx::schedule::Schedule) -> Result<Option<(B32, B32)>, String> {
    use chain_exec::import::{scheduled, waves::WAVES_IMPORT_FILE_HASH, IMPORT_FILE_HASH};
    let Some((_, waves)) = scheduled(sched, WAVES_IMPORT_FILE_HASH) else { return Ok(None) };
    match scheduled(sched, IMPORT_FILE_HASH) {
        Some((_, ids)) => Ok(Some((waves, ids))),
        None => Err(format!(
            "the schedule sets wavesImportFileHash {} and no importFileHash: a node's start check holds the waves \
             file to the identities file the schedule names (P61 4.7 rules 2 and 3), so it refuses this one",
            chain_tx::hash::hex(&waves)
        )),
    }
}

/// `waves_carry` at the cut, with the identities file the cut was given:
/// `None` when the schedule sets no waves hash or `identities` is the file
/// it needs; else why not, naming the `importFileHash` the release must
/// carry.
pub fn waves_carry_fault(sched: &chain_tx::schedule::Schedule, identities: Option<&[u8]>) -> Option<String> {
    let (waves, ids) = match waves_carry(sched) {
        Ok(Some(h)) => h,
        Ok(None) => return None,
        Err(e) => return Some(e),
    };
    let hex = chain_tx::hash::hex;
    match identities.map(chain_tx::hash::keccak256) {
        Some(got) if got == ids => None,
        got => Some(format!(
            "the schedule sets wavesImportFileHash {}: the release must carry the identities file too, \
             importFileHash {}, since every node's start check holds the waves file to it; {}",
            hex(&waves),
            hex(&ids),
            match got {
                None => "none was given".to_string(),
                Some(g) => format!("the one given is {}", hex(&g)),
            }
        )),
    }
}

/// `wavesImportFileHash` as entry `e` sets it, if it does.
pub fn waves_hash_of(e: &Entry) -> Option<B32> {
    hash_of(e, chain_exec::import::waves::WAVES_IMPORT_FILE_HASH)
}

/// `handleFixFileHash` as entry `e` sets it, if it does.
pub fn handle_fix_hash_of(e: &Entry) -> Option<B32> {
    hash_of(e, chain_tx::params::HANDLE_FIX_FILE_HASH)
}

/// Entry `e` with `handleFixFileHash` set to `hash` (P61 "Handle
/// corrections: rule version 13"). Refused for a rule version whose params
/// don't hold the key, which no rule version before the row that opens the
/// handle corrections registers.
pub fn with_handle_fix_hash(e: &Entry, hash: &B32) -> Result<Entry, String> {
    with_hash(e, chain_tx::params::HANDLE_FIX_FILE_HASH, "handleFixFileHash", hash)
}

/// P61 "Handle corrections: rule version 13" (the reference, 4.7) at
/// the cut: a node starts only from genesis, so a release carries the file
/// of every run any entry of `sched` starts (each entry after entry 0 whose
/// non-zero handleFixFileHash differs from the entry's before it), whatever
/// it shipped before. Each in `slot`, the files of the release's genesis
/// slot as (name, bytes): named `handleFixes-` and the hash, with that
/// keccak256, no longer than the longest Handle fixes v1 file, and passing
/// its rules, since the release tooling refuses a file that breaks them.
/// A slot file named `handleFixes-...` that no run needs, or whose name is
/// not a hash's, is refused too. A schedule that starts no run needs no
/// file, and `slot` may then be `None`.
pub fn handle_fix_faults(sched: &Schedule, slot: Option<&[(String, Vec<u8>)]>) -> Vec<String> {
    use chain_tx::handle_fix as hf;
    let started = handle_fix_starts(sched);
    let hex = chain_tx::hash::hex;
    let mut out = Vec::new();
    let Some(files) = slot else {
        if !started.is_empty() {
            let all: Vec<String> = started.iter().map(|h| hex(h)).collect();
            out.push(format!(
                "the schedule starts handle corrections runs, handleFixFileHash {}: give the genesis slot folder \
                 (--slot DIR), whose handleFixes- files the cut checks",
                all.join(", ")
            ));
        }
        return out;
    };
    for h in &started {
        let name = hf::file_name(h);
        match files.iter().find(|(n, _)| *n == name) {
            None => out.push(format!(
                "the release carries no {name}: the schedule starts a run with handleFixFileHash {}, and a node \
                 starting from genesis needs its file",
                hex(h)
            )),
            Some((_, b)) if b.len() as u64 > hf::MAX_FILE_BYTES => {
                out.push(format!("{name} is longer than any Handle fixes v1 file"))
            }
            Some((_, b)) if keccak256(b) != *h => {
                out.push(format!("{name}'s keccak256 is {}, not the hash its name gives", hex(&keccak256(b))))
            }
            Some((_, b)) => {
                if let Err(e) = hf::read(b) {
                    out.push(format!("{name} breaks Handle fixes v1, {e}"));
                }
            }
        }
    }
    for (n, _) in files.iter().filter(|(n, _)| n.starts_with(hf::FILE_PREFIX)) {
        match hf::hash_of_name(n) {
            None => out.push(format!("{n} is not handleFixes- and 64 lowercase hex digits")),
            Some(h) if !started.contains(&h) => out.push(format!("{n}: the schedule starts no run of it")),
            Some(_) => {}
        }
    }
    out
}

/// The genesis slot folder `dir`'s handle fixes files as (name, bytes),
/// ascending by name: each file whose name starts `handleFixes-`. They are
/// the release's carried ones, which the cut holds to the schedule
/// (`handle_fix_cut_faults`).
pub fn slot_handle_fix_files(dir: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
    let list = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut out = Vec::new();
    for e in list {
        let e = e.map_err(|why| format!("{}: {why}", dir.display()))?;
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with(chain_tx::handle_fix::FILE_PREFIX) {
            let bytes = std::fs::read(e.path()).map_err(|why| format!("{}: {why}", e.path().display()))?;
            out.push((name, bytes));
        }
    }
    out.sort();
    Ok(out)
}

/// The hashes of the handle corrections runs `sched` starts (P61 "Handle
/// corrections: rule version 13"), each once, in entry order: each entry
/// after entry 0 whose non-zero handleFixFileHash differs from the entry's
/// before it. A release carries the file of each.
pub fn handle_fix_starts(sched: &Schedule) -> Vec<B32> {
    let key = chain_tx::params::HANDLE_FIX_FILE_HASH;
    let mut started: Vec<B32> = Vec::new();
    for i in 1..sched.entries().len() {
        let before = chain_exec::import::hash_at(sched, i - 1, key);
        let now = chain_exec::import::hash_at(sched, i, key);
        if now != ZERO32 && now != before && !started.contains(&now) {
            started.push(now);
        }
    }
    started
}

/// Rule version `rv`'s row against the handle fixes file `bytes`
/// (`schedule-cut --handle-fixes rvN=FILE`): why the row doesn't carry
/// its keccak256 as handleFixFileHash, if it doesn't.
pub fn handle_fix_row_fault(source: &Source, rv: u32, bytes: &[u8]) -> Option<String> {
    let want = keccak256(bytes);
    let row = source.rows.iter().skip(1).find(|r| r.rule_version == rv);
    (row.and_then(|r| r.handle_fix_file_hash) != Some(want)).then(|| {
        format!("rule version {rv}'s handleFixFileHash isn't the handle fixes file's, {}", chain_tx::hash::hex(&want))
    })
}

/// The release build's check of its fetched genesis slot (`schedule-cut
/// --check-slot DIR`): the schedule file `file` the release ships, on
/// `network_id`, its runs held to the slot's handle fixes files
/// (`handle_fix_faults`). A file that doesn't decode is refused.
pub fn check_slot_faults(file: &[u8], network_id: B32, slot: &[(String, Vec<u8>)]) -> Vec<String> {
    match decode_schedule_file(file) {
        Err(e) => vec![format!("{FILE} doesn't decode: {e:?}")],
        Ok(entries) => handle_fix_faults(&Schedule::new(entries, network_id), Some(slot)),
    }
}

/// The cut's handle corrections check (P61 "Handle corrections: rule
/// version 13"), on the schedule made, `sched`. The release carries the
/// genesis slot's files alone (`slot`, `schedule-cut --slot`), held to
/// every run the schedule starts (`handle_fix_faults`); a file named on the
/// command line (`handle_fixes`, `schedule-cut --handle-fixes rvN=FILE`) is
/// never counted as carried. It only names rule version N's row, which must
/// carry its keccak256, and, with a slot, the bytes the slot must hold
/// under that hash's name.
pub fn handle_fix_cut_faults(
    source: &Source,
    sched: &Schedule,
    handle_fixes: Option<(u32, &[u8])>,
    slot: Option<&[(String, Vec<u8>)]>,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some((rv, bytes)) = handle_fixes {
        let want = keccak256(bytes);
        out.extend(handle_fix_row_fault(source, rv, bytes));
        if let Some(files) = slot {
            let name = chain_tx::handle_fix::file_name(&want);
            match files.iter().find(|(n, _)| *n == name) {
                None => out.push(format!("the genesis slot carries no {name}, the file --handle-fixes names")),
                Some((_, b)) if b.as_slice() != bytes => {
                    out.push(format!("the genesis slot's {name} isn't the file --handle-fixes names"))
                }
                Some(_) => {}
            }
        }
    }
    out.extend(handle_fix_faults(sched, slot));
    out
}

fn hash_of(e: &Entry, key: u16) -> Option<B32> {
    e.params.iter().find(|(k, _)| *k == key).and_then(|(_, v)| v.as_slice().try_into().ok())
}

/// Entry `e` with `importFileHash` set to `hash`: the data cut's entry
/// (P61 1.14). Refused for a rule version whose params don't hold the key,
/// which no rule version below 6 registers.
pub fn with_import_hash(e: &Entry, hash: &B32) -> Result<Entry, String> {
    with_hash(e, chain_exec::import::IMPORT_FILE_HASH, "importFileHash", hash)
}

/// Entry `e` with `wavesImportFileHash` set to `hash`: rule version 7's
/// data cut (P61 1.15). Refused for a rule version whose params don't hold
/// the key, which no rule version below 7 registers.
pub fn with_waves_hash(e: &Entry, hash: &B32) -> Result<Entry, String> {
    with_hash(e, chain_exec::import::waves::WAVES_IMPORT_FILE_HASH, "wavesImportFileHash", hash)
}

fn with_hash(e: &Entry, key: u16, name: &str, hash: &B32) -> Result<Entry, String> {
    let mut params = e.params.clone();
    let slot = params
        .iter_mut()
        .find(|(k, _)| *k == key)
        .ok_or_else(|| format!("rule version {} does not register {name}", e.rule_version))?;
    slot.1 = hash.to_vec();
    Ok(Entry::new(e.rule_version, params, e.activation_slot, e.activation_time_ms))
}

/// `ethStart` (0x1201) as entry `e` sets it, if it does: the Ethereum
/// input's entry alone.
pub fn eth_start_of(e: &Entry) -> Option<EthStart> {
    let (_, v) = e.params.iter().find(|(k, _)| *k == chain_tx::params::ETH_START)?;
    let (number, rest) = v.split_first_chunk::<8>()?;
    let (hash, timestamp) = rest.split_first_chunk::<32>()?;
    let timestamp: &[u8; 8] = timestamp.try_into().ok()?;
    Some(EthStart { number: u64::from_be_bytes(*number), hash: *hash, timestamp: u64::from_be_bytes(*timestamp) })
}

/// Entry `e` with `ethStart` set to `start`: the cut's entry for the
/// Ethereum input. Refused for a rule version whose params don't hold the
/// key: only the input's own row registers it.
pub fn with_eth_start(e: &Entry, start: &EthStart) -> Result<Entry, String> {
    if eth_start_of(e).is_none() {
        return Err(format!("rule version {} does not register ethStart", e.rule_version));
    }
    Ok(chain_tx::schedule::with_eth_start(e.clone(), start))
}

/// How long before the cut the block `ethStart` names may have been made,
/// in seconds: the release tooling "takes a block final within the hour
/// before the cut".
pub const ETH_START_MAX_AGE_S: u64 = 3_600;

/// The two kinds of source `ethStart` comes from ([`read_eth_source`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EthSource {
    /// An Ethereum node's answer to `eth_getBlockByNumber`, the JSON-RPC
    /// answer or its `result`: `number`, `hash` and `timestamp` in hex.
    Node,
    /// A light client's finality update, the beacon API's
    /// `/eth/v1/beacon/light_client/finality_update` answer or its `data`:
    /// `finalized_header.execution`'s `block_number`, `block_hash` and
    /// `timestamp`, the numbers in decimal.
    LightClient,
}

impl EthSource {
    fn words(self) -> &'static str {
        match self {
            EthSource::Node => "an Ethereum node's block",
            EthSource::LightClient => "a light client's finality update",
        }
    }
}

/// The block one source's file names, and which kind of source it is.
pub fn read_eth_source(text: &str) -> Result<(EthSource, EthStart), String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("doesn't read as JSON: {e}"))?;
    let o = v.as_object().ok_or("isn't a JSON object")?;
    if let Some(e) = o.get("error") {
        return Err(format!("is an error answer: {e}"));
    }
    let hash = |x: &serde_json::Map<String, Value>, k: &str| {
        x.get(k)
            .and_then(Value::as_str)
            .filter(|h| h.starts_with("0x"))
            .and_then(unhex32)
            .ok_or_else(|| format!("its {k} isn't 0x and 64 hex digits"))
    };
    let update = o.get("data").and_then(Value::as_object).unwrap_or(o);
    if let Some(h) = update.get("finalized_header") {
        let x = h.get("execution").and_then(Value::as_object).ok_or("its finalized_header has no execution header")?;
        let dec = |k: &str| {
            x.get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or_else(|| format!("its finalized_header.execution.{k} isn't a decimal number"))
        };
        let start =
            EthStart { number: dec("block_number")?, hash: hash(x, "block_hash")?, timestamp: dec("timestamp")? };
        return Ok((EthSource::LightClient, start));
    }
    let block = match o.get("result") {
        Some(Value::Object(b)) => b,
        Some(_) => return Err("is a node's answer that holds no block".into()),
        None => o,
    };
    if !["number", "hash", "timestamp"].iter().all(|k| block.contains_key(*k)) {
        return Err("is neither an Ethereum node's block (eth_getBlockByNumber) nor a light client's finality \
                    update (light_client/finality_update)"
            .into());
    }
    let qty = |k: &str| {
        block
            .get(k)
            .and_then(Value::as_str)
            .and_then(|s| s.strip_prefix("0x"))
            .filter(|s| (1..=16).contains(&s.len()))
            .and_then(|s| u64::from_str_radix(s, 16).ok())
            .ok_or_else(|| format!("its {k} isn't a 0x hex number"))
    };
    Ok((EthSource::Node, EthStart { number: qty("number")?, hash: hash(block, "hash")?, timestamp: qty("timestamp")? }))
}

/// `ethStart` from two sources, as the cut takes it: `files`, each a name
/// and its text, are one Ethereum node's block and one light client's
/// finality update ([`read_eth_source`]), which must name the same block,
/// by number, hash and timestamp, none of them zero. With `cut_s`, the
/// cut's time in Unix seconds, the block must be made in the hour before
/// it ([`ETH_START_MAX_AGE_S`]). The tool compares the two; each source is
/// the operator's to fetch: the light client's update first, then the
/// node's block of that number.
pub fn eth_start_of_sources(files: &[(String, String)], cut_s: Option<u64>) -> Result<EthStart, String> {
    let [(name_a, a), (name_b, b)] = files else {
        return Err(format!(
            "ethStart takes two sources, an Ethereum node's block and a light client's finality update; {} given",
            files.len()
        ));
    };
    let (kind_a, sa) = read_eth_source(a).map_err(|e| format!("{name_a} {e}"))?;
    let (kind_b, sb) = read_eth_source(b).map_err(|e| format!("{name_b} {e}"))?;
    if kind_a == kind_b {
        return Err(format!(
            "{name_a} and {name_b} are both {}: ethStart takes one Ethereum node's block and one light client's \
             finality update",
            kind_a.words()
        ));
    }
    let hex = chain_tx::hash::hex;
    let mut differ = Vec::new();
    if sa.number != sb.number {
        differ.push(format!("number {} and {}", sa.number, sb.number));
    }
    if sa.hash != sb.hash {
        differ.push(format!("hash {} and {}", hex(&sa.hash), hex(&sb.hash)));
    }
    if sa.timestamp != sb.timestamp {
        differ.push(format!("timestamp {} and {}", sa.timestamp, sb.timestamp));
    }
    if !differ.is_empty() {
        return Err(format!("{name_a} and {name_b} name different blocks: {}", differ.join("; ")));
    }
    if let Some(zero) = eth_start_zero(&sa) {
        return Err(format!("the block {name_a} and {name_b} name can't be ethStart: {zero}"));
    }
    if let Some(cut) = cut_s {
        if sa.timestamp > cut {
            return Err(format!(
                "block {} is stamped {} s after the cut's time: this machine's clock or the sources are wrong",
                sa.number,
                sa.timestamp - cut
            ));
        }
        let age = cut - sa.timestamp;
        if age > ETH_START_MAX_AGE_S {
            return Err(format!(
                "block {} was made {} min before the cut: ethStart is a block final within the hour before it, so \
                 fetch both sources again",
                sa.number,
                age / 60
            ));
        }
    }
    Ok(sa)
}

/// The ScheduleFile v1 `source` makes over `previous`.
pub fn file(source: &Source, previous: &[Entry]) -> Result<Vec<u8>, String> {
    encode_schedule_file(&entries(source, previous)?).map_err(|e| format!("the schedule file doesn't encode: {e:?}"))
}

/// What the release's files are held to at the cut: the source, the made
/// file and the previous one, and `genesis.hashes`' text.
#[derive(Clone, Copy, Debug)]
pub struct Cut<'a> {
    pub source: &'a str,
    pub file: &'a [u8],
    pub previous: &'a [u8],
    pub hashes: &'a str,
    /// When the release list that first names this release is published,
    /// Unix ms: at the cut, the earliest it can be.
    pub published_ms: u64,
}

/// Every reason the files may not ship, in words; empty when they may.
pub fn cut_faults(c: &Cut<'_>) -> Vec<String> {
    let source = match Source::parse(c.source) {
        Ok(s) => s,
        Err(e) => return vec![e],
    };
    let previous = match decode_schedule_file(c.previous) {
        Ok(p) => p,
        Err(e) => return vec![format!("{PREVIOUS} doesn't decode: {e:?}")],
    };
    let mut bad = genesis_faults(&source, &previous, c.hashes);
    if !bad.is_empty() {
        return bad;
    }
    match file(&source, &previous) {
        Ok(made) if made == c.file => {}
        Ok(_) => bad.push(format!("{FILE} isn't the file {SOURCE} makes: run schedule-cut to make it again")),
        Err(e) => bad.push(e),
    }
    bad.extend(check_cut(c.file, Some(c.previous), &previous[0], source.network_id));
    if let Ok(entries) = decode_schedule_file(c.file) {
        bad.extend(notice_faults(&entries, previous.len(), c.published_ms, source.network_id));
    }
    bad
}

/// The source and the previous file against the genesis: the source's
/// NETWORK_ID is the one `genesis.hashes` names, and the previous file's
/// entry 0, alone, is the genesis's `schedule` file, by its keccak256.
pub fn genesis_faults(source: &Source, previous: &[Entry], hashes: &str) -> Vec<String> {
    let h = match Hashes::parse(hashes) {
        Ok(h) => h,
        Err(e) => return vec![e.to_string()],
    };
    let mut bad = Vec::new();
    if source.network_id != h.network_id {
        bad.push(format!("{SOURCE}'s networkId isn't the one genesis.hashes names"));
    }
    match previous.first().map(|e0| encode_schedule_file(std::slice::from_ref(e0))) {
        Some(Ok(alone)) if keccak256(&alone) == h.schedule => {}
        Some(_) => bad.push(format!(
            "{PREVIOUS}'s entry 0 isn't the genesis's: its schedule file differs from the one genesis.hashes commits"
        )),
        None => bad.push(format!("{PREVIOUS} holds no entry 0")),
    }
    bad
}

/// 3.3's notice for each entry from index `shipped` on, the ones no earlier
/// release carried: one that raises the rule version and keeps $fake6529
/// activates at the first UTC day start at least [`NOTICE_MS`] after
/// `published_ms`, or later; any other, [`LONG_NOTICE_MS`]. A placeholder
/// is the cut check's to refuse.
pub fn notice_faults(entries: &[Entry], shipped: usize, published_ms: u64, network_id: B32) -> Vec<String> {
    let s = Schedule::new(entries.to_vec(), network_id);
    let fake = chain_tx::ids::asset_fake6529();
    let mut bad = Vec::new();
    for (i, e) in entries.iter().enumerate().skip(shipped.max(1)) {
        if is_placeholder(e) {
            continue;
        }
        let (before, after) = (s.rules(i - 1).map(|r| r.currency_asset), s.rules(i).map(|r| r.currency_asset));
        let raises = e.rule_version > entries[i - 1].rule_version;
        let short = raises && before == Some(fake) && after == Some(fake);
        let lead = if short { NOTICE_MS } else { LONG_NOTICE_MS };
        let earliest = published_ms.saturating_add(lead).div_ceil(DAY_MS).saturating_mul(DAY_MS);
        if e.activation_time_ms < earliest {
            let day = |ms: u64| date_of(u32::try_from(ms / DAY_MS).unwrap_or(u32::MAX));
            bad.push(format!(
                "entry {i}: rule version {} starts on {}, before {}, the first UTC day start at least {} after the \
                 release list is published (3.3)",
                e.rule_version,
                day(e.activation_time_ms),
                day(earliest),
                if short { format!("{} hours", NOTICE_MS / 3_600_000) } else { "three days".to_string() }
            ));
        }
    }
    bad
}

/// The latest time, Unix ms, the release list that first names this
/// release may be published for each entry from index `shipped` on to give
/// 3.3's notice: the earliest of their activations less their lead. `None`
/// with no such entry dated.
pub fn publish_by(entries: &[Entry], shipped: usize, network_id: B32) -> Option<u64> {
    let s = Schedule::new(entries.to_vec(), network_id);
    let fake = chain_tx::ids::asset_fake6529();
    (shipped.max(1)..entries.len())
        .filter(|i| !is_placeholder(&entries[*i]))
        .map(|i| {
            let e = &entries[i];
            let same = |j: usize| s.rules(j).map(|r| r.currency_asset) == Some(fake);
            let short = e.rule_version > entries[i - 1].rule_version && same(i - 1) && same(i);
            e.activation_time_ms.saturating_sub(if short { NOTICE_MS } else { LONG_NOTICE_MS })
        })
        .min()
}

/// [`publish_by`] for a release that isn't marked urgent: each entry's
/// lead is at least [`NORMAL_UPDATE_MS`], so the automatic updates of
/// validators on rc.24 or older have the release before its day. `None` as
/// [`publish_by`].
pub fn publish_by_normal(entries: &[Entry], shipped: usize, network_id: B32) -> Option<u64> {
    let s = Schedule::new(entries.to_vec(), network_id);
    let fake = chain_tx::ids::asset_fake6529();
    (shipped.max(1)..entries.len())
        .filter(|i| !is_placeholder(&entries[*i]))
        .map(|i| {
            let e = &entries[i];
            let same = |j: usize| s.rules(j).map(|r| r.currency_asset) == Some(fake);
            let short = e.rule_version > entries[i - 1].rule_version && same(i - 1) && same(i);
            let lead = if short { NOTICE_MS } else { LONG_NOTICE_MS };
            e.activation_time_ms.saturating_sub(lead.max(NORMAL_UPDATE_MS))
        })
        .min()
}

/// Day `day`'s UTC date, `YYYY-MM-DD` (proleptic Gregorian, Howard
/// Hinnant's `civil_from_days`).
pub fn date_of(day: u32) -> String {
    let z = i64::from(day) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// The UTC day of date `s`, `YYYY-MM-DD`; `None` for any other text or a
/// date that doesn't exist (Hinnant's `days_from_civil`).
pub fn day_of_date(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let t = s.get(r)?;
        t.bytes().all(|c| c.is_ascii_digit()).then(|| t.parse().ok()).flatten()
    };
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    if !(1..=12).contains(&m) || d < 1 {
        return None;
    }
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let day = u32::try_from(era * 146_097 + doe - 719_468).ok()?;
    // A day past its month's end comes back as another date.
    (date_of(day) == s).then_some(day)
}

/// Why no release may carry an entry raising to `rule_version`, if none
/// may: a dormant row of the table (`versions::Version::dormant`), which
/// its own train makes a row of its day first; the switch, or a version
/// past it, while `versions::SWITCH_SCHEDULABLE` is false, whatever the
/// dormant rows are; or the switch, or a version past it, while a dormant
/// row sits before the switch, since the switch takes the last row's
/// definition and would open the dormant row's feature (coordinator, 30
/// Nov). chain-tx's `rule_entry` builds a dormant row's entry still, for
/// tests and devnets; a release never ships one.
pub fn unschedulable(rule_version: u32) -> Option<String> {
    unschedulable_when(rule_version, switch_schedulable())
}

/// `versions::SWITCH_SCHEDULABLE`. In this crate's tests a test may set
/// it for its own thread (`SWITCH_SCHEDULABLE_HERE`), to show the flip
/// works; nothing else changes it.
#[cfg(not(test))]
fn switch_schedulable() -> bool {
    chain_tx::versions::SWITCH_SCHEDULABLE
}

#[cfg(test)]
thread_local! {
    static SWITCH_SCHEDULABLE_HERE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn switch_schedulable() -> bool {
    SWITCH_SCHEDULABLE_HERE.with(|h| h.get()).unwrap_or(chain_tx::versions::SWITCH_SCHEDULABLE)
}

/// `unschedulable` with the switch's flag given.
fn unschedulable_when(rule_version: u32, switch_schedulable: bool) -> Option<String> {
    let rows = &chain_tx::versions::FIRST_CHAIN;
    if chain_tx::versions::dormant(rule_version) {
        let what = rows[rule_version as usize - 1].what;
        return Some(format!(
            "rule version {rule_version} ({what}) is a dormant row: no release carries its entry until its own \
             train makes it a row of its day"
        ));
    }
    let switch = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    if rule_version >= switch && !switch_schedulable {
        return Some(format!(
            "rule version {rule_version} is the switch or past it: no release carries the switch's entry until \
             the switch's own train sets versions::SWITCH_SCHEDULABLE"
        ));
    }
    (rule_version >= switch && rows.iter().any(|r| r.dormant)).then(|| {
        format!(
            "rule version {rule_version} is the switch or past it, and a dormant row sits before the switch: no \
             switch entry ships while one does"
        )
    })
}

/// The source's words for a later rule version's row that `--set` adds.
fn what_of(rule_version: u32) -> String {
    match rule_version {
        2 => "the join rules".into(),
        3 => "the proposer change and linear vesting".into(),
        v => format!("rule version {v}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_tx::schedule::placeholder_fault;

    /// T0's day, the genesis's: 2026-11-13.
    const T0_DAY: u32 = 20_770;

    /// Dates and days both ways, a leap day and a day that doesn't exist
    /// among them.
    #[test]
    fn dates_read_and_write_as_utc_days() {
        for (day, date) in [(0, "1970-01-01"), (20_770, "2026-11-13"), (20_774, "2026-11-17"), (11_016, "2000-02-29")] {
            assert_eq!(date_of(day), date);
            assert_eq!(day_of_date(date), Some(day), "{date}");
        }
        for bad in ["2026-02-29", "2026-13-01", "2026-11-00", "26-11-13", "2026-11-1x", "PLACEHOLDER", ""] {
            assert_eq!(day_of_date(bad), None, "{bad:?}");
        }
    }

    /// P61 1.14's data cut: a row's `importFileHash` reads and writes with
    /// the source, is set once, and goes into its entry only for a rule
    /// version that registers the key: none below 6. On the tree's rows
    /// below rule version 6, whatever row 6 the cut has written (none, or
    /// with its hash: [`the_live_rows_carry_the_import_file_hash_from_rule_version_6`]).
    #[test]
    fn a_row_carries_its_import_file_hash() {
        let (text, previous, _) = tree();
        let mut s = Source::parse(&text).unwrap();
        s.rows.retain(|r| r.rule_version < 6);
        assert!(s.rows.iter().all(|r| r.import_file_hash.is_none()));
        assert!(s.rows.len() >= 2, "entry 0 and a later rule version");
        let rv = s.rows.last().unwrap().rule_version;
        s.set_import_file_hash(rv, [0xab; 32]).unwrap();
        assert!(s.text().contains(&format!("\"importFileHash\": \"0x{}\"", "ab".repeat(32))));
        assert_eq!(Source::parse(&s.text()).unwrap(), s);
        assert!(s.set_import_file_hash(rv, [0xab; 32]).is_ok(), "the same again");
        assert!(s.set_import_file_hash(rv, [0xcd; 32]).unwrap_err().contains("set already"));
        assert!(s.set_import_file_hash(rv + 7, [0xab; 32]).is_err());
        let bad =
            text.replace("\"what\": \"rule version 4\"", "\"what\": \"rule version 4\", \"importFileHash\": \"0x12\"");
        assert!(Source::parse(&bad).unwrap_err().contains("importFileHash"));
        // Rule version 5 shipped without the hash, and registers no key for
        // one either way: against the previous file's entries below rule
        // version 6, as the rows are.
        let prev: Vec<Entry> =
            decode_schedule_file(&previous).unwrap().into_iter().filter(|e| e.rule_version < 6).collect();
        let e = entries(&s, &prev).unwrap_err();
        assert!(e.contains("another importFileHash") || e.contains("does not register importFileHash"), "{e}");
        // An entry of a rule version without the key refuses it: the
        // previous file's last below rule version 6, whatever a later train
        // shipped after it.
        let e = prev.iter().rfind(|e| e.rule_version < 6).unwrap();
        assert!(with_import_hash(e, &[1; 32]).unwrap_err().contains("does not register importFileHash"));
        assert_eq!(import_hash_of(e), None);
    }

    /// P61 1.15's data cut: `wavesImportFileHash` reads and writes with the
    /// source beside `importFileHash`, is set once, and an entry of a rule
    /// version without the key (none below 7) refuses it. Over the tree's
    /// rows below rule version 6, which carry neither hash whatever a cut
    /// has written at 6 or above (row 6's importFileHash at 0.28.0's cut,
    /// row 7's wavesImportFileHash at 0.29.0's), and the previous file's
    /// last entry below rule version 7.
    #[test]
    fn a_row_carries_its_waves_import_file_hash() {
        let (text, previous, _) = tree();
        let mut s = Source::parse(&text).unwrap();
        s.rows.retain(|r| r.rule_version < 6);
        assert!(s.rows.len() >= 2, "entry 0 and a later rule version");
        assert!(s.rows.iter().all(|r| r.import_file_hash.is_none() && r.waves_import_file_hash.is_none()));
        let rv = s.rows.last().unwrap().rule_version;
        s.set_import_file_hash(rv, [0xab; 32]).unwrap();
        s.set_waves_import_file_hash(rv, [0xcd; 32]).unwrap();
        let t = s.text();
        let both = format!(
            "\"importFileHash\": \"0x{}\", \"wavesImportFileHash\": \"0x{}\"",
            "ab".repeat(32),
            "cd".repeat(32)
        );
        assert!(t.contains(&both), "{t}");
        assert_eq!(Source::parse(&t).unwrap(), s);
        assert!(s.set_waves_import_file_hash(rv, [0xcd; 32]).is_ok(), "the same again");
        let again = s.set_waves_import_file_hash(rv, [0xef; 32]).unwrap_err();
        assert!(again.contains("wavesImportFileHash is set already"), "{again}");
        let bad = text
            .replace("\"what\": \"rule version 4\"", "\"what\": \"rule version 4\", \"wavesImportFileHash\": \"0x12\"");
        assert!(Source::parse(&bad).unwrap_err().contains("wavesImportFileHash"));
        let e = decode_schedule_file(&previous).unwrap().into_iter().rfind(|e| e.rule_version < 7).unwrap();
        assert!(with_waves_hash(&e, &[1; 32]).unwrap_err().contains("does not register wavesImportFileHash"));
        assert_eq!(waves_hash_of(&e), None);
        // An entry that holds the key takes the hash.
        let key = chain_exec::import::waves::WAVES_IMPORT_FILE_HASH;
        let with_key = Entry::new(e.rule_version, vec![(key, vec![0; 32])], e.activation_slot, e.activation_time_ms);
        assert_eq!(waves_hash_of(&with_waves_hash(&with_key, &[7; 32]).unwrap()), Some([7; 32]));
    }

    /// The coordinator's carry ruling (rc29 GATES): at the cut, a schedule
    /// that sets `wavesImportFileHash` needs the identities file with its
    /// `importFileHash`, named when the cut has none or another; with no
    /// `importFileHash` the schedule itself is refused; a zero or absent
    /// waves hash asks for nothing. Over the previous file's entries below
    /// rule version 6, so no importFileHash a cut has shipped (row 6's at
    /// 0.28.0's) is in force under the made-up entry.
    #[test]
    fn a_waves_release_carries_the_identities_file() {
        use chain_exec::import::{waves::WAVES_IMPORT_FILE_HASH, IMPORT_FILE_HASH};
        use chain_tx::hash::{hex, keccak256};
        let (text, previous, _) = tree();
        let nid = Source::parse(&text).unwrap().network_id;
        let prev: Vec<Entry> =
            decode_schedule_file(&previous).unwrap().into_iter().filter(|e| e.rule_version < 6).collect();
        assert!(prev.len() >= 2, "entry 0 and a later rule version");
        let last = prev.last().unwrap().clone();
        let sched = |params: Vec<(u16, Vec<u8>)>| {
            let mut e = prev.clone();
            e.push(Entry::new(last.rule_version, params, last.activation_slot + 1, last.activation_time_ms + 1));
            chain_tx::schedule::Schedule::new(e, nid)
        };
        let ids = b"a made-up identities file".to_vec();
        let (ih, wh) = (keccak256(&ids), [9; 32]);
        let none = sched(vec![]);
        assert_eq!((waves_carry(&none), waves_carry_fault(&none, None)), (Ok(None), None));
        let zero = sched(vec![(IMPORT_FILE_HASH, ih.to_vec()), (WAVES_IMPORT_FILE_HASH, vec![0; 32])]);
        assert_eq!((waves_carry(&zero), waves_carry_fault(&zero, None)), (Ok(None), None));
        let both = sched(vec![(IMPORT_FILE_HASH, ih.to_vec()), (WAVES_IMPORT_FILE_HASH, wh.to_vec())]);
        assert_eq!(waves_carry(&both), Ok(Some((wh, ih))));
        assert_eq!(waves_carry_fault(&both, Some(&ids[..])), None);
        let missing = waves_carry_fault(&both, None).unwrap();
        assert!(
            missing.contains(&format!("importFileHash {}", hex(&ih))) && missing.ends_with("none was given"),
            "{missing}"
        );
        let other = waves_carry_fault(&both, Some(&b"another file"[..])).unwrap();
        assert!(other.ends_with(&format!("the one given is {}", hex(&keccak256(b"another file")))), "{other}");
        let alone = sched(vec![(WAVES_IMPORT_FILE_HASH, wh.to_vec())]);
        let e = waves_carry(&alone).unwrap_err();
        assert!(e.contains(&format!("wavesImportFileHash {} and no importFileHash", hex(&wh))), "{e}");
        assert_eq!(waves_carry_fault(&alone, Some(&ids[..])), Some(e));
    }

    /// The tree's schedule, whatever days a cut has set (none yet, rule
    /// version 6's at 0.28.0's cut, rule version 7's at 0.29.0's): no row
    /// below rule version 6 carries an importFileHash, and none of their
    /// entries the key; each row whose entry holds the key (rule version
    /// 6's) carries one, well-formed on its own line and not zero, and its
    /// entry in the file this build compiled in ([`CARRIED`], the one the
    /// source makes) the same; a row whose entry doesn't hold it (rule
    /// version 7's) carries none. When `RELEASE_SCHEDULE_IDENTITIES` names
    /// the release's identities file, or the tree holds it at
    /// `genesis/identities` (kept out of git, so absent in CI), the hash is
    /// that file's keccak256. A cut with `--import-fail-safe rv6` (no hash
    /// on purpose) would change this test.
    #[test]
    fn the_live_rows_carry_the_import_file_hash_from_rule_version_6() {
        let (text, previous, _) = tree();
        let s = Source::parse(&text).unwrap();
        let made = file(&s, &decode_schedule_file(&previous).unwrap()).unwrap();
        assert!(made == CARRIED, "the build compiled in the file the source makes");
        let entries = decode_schedule_file(CARRIED).unwrap();
        assert_eq!(entries.len(), s.rows.len());
        let carried = release_file("RELEASE_SCHEDULE_IDENTITIES", crate::genesis::IDENTITIES);
        let key = chain_exec::import::IMPORT_FILE_HASH;
        for (row, e) in s.rows.iter().zip(&entries) {
            let rv = row.rule_version;
            assert_eq!(e.rule_version, rv, "the entry of rule version {rv}'s row");
            if rv < 6 || !holds(e, key) {
                assert!(rv != 6, "rule version 6's entry holds importFileHash");
                assert_eq!(row.import_file_hash, None, "rule version {rv}'s row carries no importFileHash");
                assert_eq!(import_hash_of(e), None, "rule version {rv}'s entry carries no importFileHash");
                continue;
            }
            assert!(!row.import_fail_safe, "rule version {rv}'s row ships the fail-safe, not the data cut's hash");
            let h = row.import_file_hash.unwrap_or_else(|| panic!("rule version {rv}'s row carries importFileHash"));
            assert_ne!(h, ZERO32, "rule version {rv}'s importFileHash");
            let line = text.lines().find(|l| l.contains(&format!("\"ruleVersion\": {rv},"))).unwrap();
            let written = format!("\"importFileHash\": \"{}\"", chain_tx::hash::hex(&h));
            assert!(line.contains(&written), "rule version {rv}'s row writes its hash: {line}");
            assert_eq!(import_hash_of(e), Some(h), "rule version {rv}'s entry carries its row's hash");
            if let Some((path, k)) = &carried {
                assert_eq!(h, *k, "rule version {rv}'s importFileHash is {}'s keccak256", path.display());
            }
        }
    }

    /// The same for P61 1.15's waves file. Policy: a release carrying rule
    /// version 7's row must carry a non-zero wavesImportFileHash, equal to
    /// its entry's and to the waves file's keccak256 when the file is
    /// present. So no row below rule version 7 carries a
    /// wavesImportFileHash, and none of their entries the key; each row
    /// whose entry holds the key (rule version 7's) carries one,
    /// well-formed on its own line and not zero, and its entry in
    /// [`CARRIED`] the same. When `RELEASE_SCHEDULE_WAVES` names the
    /// release's waves file, or the tree holds it at `genesis/waves` (kept
    /// out of git, so absent in CI), the hash is that file's keccak256.
    #[test]
    fn the_live_rows_carry_the_waves_import_file_hash_from_rule_version_7() {
        let (text, previous, _) = tree();
        let s = Source::parse(&text).unwrap();
        let made = file(&s, &decode_schedule_file(&previous).unwrap()).unwrap();
        assert!(made == CARRIED, "the build compiled in the file the source makes");
        let entries = decode_schedule_file(CARRIED).unwrap();
        assert_eq!(entries.len(), s.rows.len());
        let carried = release_file("RELEASE_SCHEDULE_WAVES", chain_exec::import::waves::FILE);
        let key = chain_exec::import::waves::WAVES_IMPORT_FILE_HASH;
        for (row, e) in s.rows.iter().zip(&entries) {
            let rv = row.rule_version;
            assert_eq!(e.rule_version, rv, "the entry of rule version {rv}'s row");
            if rv < 7 || !holds(e, key) {
                assert!(rv != 7, "rule version 7's entry holds wavesImportFileHash");
                assert_eq!(row.waves_import_file_hash, None, "rule version {rv}'s row carries no wavesImportFileHash");
                assert_eq!(waves_hash_of(e), None, "rule version {rv}'s entry carries no wavesImportFileHash");
                continue;
            }
            let h = row
                .waves_import_file_hash
                .unwrap_or_else(|| panic!("rule version {rv}'s row carries wavesImportFileHash"));
            assert_ne!(h, ZERO32, "rule version {rv}'s wavesImportFileHash");
            let line = text.lines().find(|l| l.contains(&format!("\"ruleVersion\": {rv},"))).unwrap();
            let written = format!("\"wavesImportFileHash\": \"{}\"", chain_tx::hash::hex(&h));
            assert!(line.contains(&written), "rule version {rv}'s row writes its hash: {line}");
            assert_eq!(waves_hash_of(e), Some(h), "rule version {rv}'s entry carries its row's hash");
            if let Some((path, k)) = &carried {
                assert_eq!(h, *k, "rule version {rv}'s wavesImportFileHash is {}'s keccak256", path.display());
            }
        }
    }

    /// Whether entry `e`'s params hold `key`, as the rule version that
    /// registers it writes it (zero until a cut sets it).
    fn holds(e: &Entry, key: u16) -> bool {
        e.params.iter().any(|(k, _)| *k == key)
    }

    /// The release's import file the live-rows tests hold a hash to: the
    /// one the environment variable `var` names, else `name` beside
    /// genesis.hashes, with its keccak256; `None` when it is absent and not
    /// named (CI); any other read failure fails the test.
    fn release_file(var: &str, name: &str) -> Option<(std::path::PathBuf, B32)> {
        let named = std::env::var_os(var);
        let path = named.clone().map_or_else(|| tree_hashes().with_file_name(name), std::path::PathBuf::from);
        match std::fs::read(&path) {
            Ok(f) => Some((path, keccak256(&f))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && named.is_none() => None,
            Err(e) => panic!("{}: {e}", path.display()),
        }
    }

    /// The tree's source, its previous file and genesis.hashes.
    fn tree() -> (String, Vec<u8>, String) {
        let d = tree_dir();
        (
            std::fs::read_to_string(d.join(SOURCE)).unwrap(),
            std::fs::read(d.join(PREVIOUS)).unwrap(),
            std::fs::read_to_string(tree_hashes()).unwrap(),
        )
    }

    /// P61 "Handle corrections: rule version 13": a row's
    /// `handleFixFileHash` reads and writes with the source, is set once,
    /// and the previous release's entry must carry it: a shipped entry that
    /// carried another, or none, is refused, so a release cannot drop or
    /// change a run it shipped. An entry without the key refuses it.
    #[test]
    fn a_row_carries_its_handle_fix_file_hash() {
        let (text, previous, _) = tree();
        let mut s = Source::parse(&text).unwrap();
        // The previous file's entries below rule version 13 only: rows from 13 on may carry the key.
        let prev: Vec<Entry> =
            decode_schedule_file(&previous).unwrap().into_iter().filter(|e| e.rule_version < 13).collect();
        let n = prev.len().min(s.rows.len());
        assert!(n >= 2, "entry 0 and a shipped later rule version");
        s.rows.truncate(n);
        let shipped = prev[..n].to_vec();
        assert!(s.rows.iter().all(|r| r.handle_fix_file_hash.is_none()));
        let (i, rv) = (n - 1, s.rows[n - 1].rule_version);
        s.set_handle_fix_file_hash(rv, [0xab; 32]).unwrap();
        let t = s.text();
        assert!(t.contains(&format!("\"handleFixFileHash\": \"0x{}\"", "ab".repeat(32))), "{t}");
        assert_eq!(Source::parse(&t).unwrap(), s);
        assert!(s.set_handle_fix_file_hash(rv, [0xab; 32]).is_ok(), "the same again");
        let again = s.set_handle_fix_file_hash(rv, [0xcd; 32]).unwrap_err();
        assert!(again.contains("handleFixFileHash is set already"), "{again}");
        let bad = text
            .replace("\"what\": \"rule version 4\"", "\"what\": \"rule version 4\", \"handleFixFileHash\": \"0x12\"");
        assert!(Source::parse(&bad).unwrap_err().contains("handleFixFileHash"));
        // The previous release shipped the entry with no handleFixFileHash.
        let e = entries(&s, &shipped).unwrap_err();
        assert!(e.contains(&format!("entry {i}")) && e.contains("another handleFixFileHash"), "{e}");
        // Shipped with this hash, it is carried as it is.
        let key = chain_tx::params::HANDLE_FIX_FILE_HASH;
        let mut carried = shipped.clone();
        let last = &shipped[i];
        let mut params = last.params.clone();
        params.push((key, vec![0xab; 32]));
        params.sort_by_key(|(k, _)| *k);
        carried[i] = Entry::new(last.rule_version, params, last.activation_slot, last.activation_time_ms);
        assert_eq!(entries(&s, &carried).unwrap(), carried);
        assert_eq!(handle_fix_hash_of(&carried[i]), Some([0xab; 32]));
        // An entry of a rule version without the key refuses it; one that
        // holds the key takes it.
        assert!(with_handle_fix_hash(last, &[1; 32]).unwrap_err().contains("does not register handleFixFileHash"));
        assert_eq!(handle_fix_hash_of(&with_handle_fix_hash(&carried[i], &[7; 32]).unwrap()), Some([7; 32]));
    }

    /// P61 "Handle corrections: rule version 13" at the cut: the release
    /// carries the file of every run any entry starts (a node starts only
    /// from genesis), each under its hash's name, with that keccak256,
    /// within the length bound and passing Handle fixes v1's rules, and no
    /// other `handleFixes-` file. A schedule that starts none needs none.
    #[test]
    fn the_cut_holds_the_handle_fixes_files_to_the_runs_the_schedule_starts() {
        use chain_tx::handle_fix::{encode, file_name, HandleFix, MAX_FILE_BYTES};
        let (text, previous, _) = tree();
        let nid = Source::parse(&text).unwrap().network_id;
        let e0 = decode_schedule_file(&previous).unwrap()[0].clone();
        let key = chain_tx::params::HANDLE_FIX_FILE_HASH;
        let at = |n: u64, h: B32| Entry::new(1, vec![(key, h.to_vec())], n * 100, e0.activation_time_ms + n * DAY_MS);
        let fix = |p: u8, h: &str| encode(&[HandleFix { principal: [p; 32], handle: h.into() }]);
        let (a, b) = (fix(0x31, "fix_one"), fix(0x32, "fix_two"));
        let (ha, hb) = (keccak256(&a), keccak256(&b));
        // A, then 0, then A again, then B: three runs of two files.
        let sched = Schedule::new(vec![e0.clone(), at(1, ha), at(2, ZERO32), at(3, ha), at(4, hb)], nid);
        let both = vec![(file_name(&ha), a.clone()), (file_name(&hb), b.clone())];
        assert_eq!(handle_fix_faults(&sched, Some(&both[..])), Vec::<String>::new());
        // No run started: nothing needed, a slot or none.
        let none = Schedule::new(vec![e0.clone()], nid);
        assert!(handle_fix_faults(&none, None).is_empty() && handle_fix_faults(&none, Some(&[])).is_empty());
        // Runs started and no slot given.
        let f = handle_fix_faults(&sched, None);
        assert!(f.len() == 1 && f[0].contains("--slot"), "{f:?}");
        // B's file missing.
        let f = handle_fix_faults(&sched, Some(&both[..1]));
        assert!(f.len() == 1 && f[0].contains("carries no") && f[0].contains(&file_name(&hb)), "{f:?}");
        // A's name over B's bytes.
        let wrong = [(file_name(&ha), b.clone()), (file_name(&hb), b.clone())];
        let f = handle_fix_faults(&sched, Some(&wrong[..]));
        assert!(f.len() == 1 && f[0].contains("not the hash its name gives"), "{f:?}");
        // A broken file under its own hash: no entry.
        let empty = encode(&[]);
        let he = keccak256(&empty);
        let slot = [(file_name(&he), empty)];
        let f = handle_fix_faults(&Schedule::new(vec![e0.clone(), at(1, he)], nid), Some(&slot[..]));
        assert!(f.len() == 1 && f[0].contains("breaks Handle fixes v1"), "{f:?}");
        // A file longer than any Handle fixes v1 file.
        let over = vec![0u8; MAX_FILE_BYTES as usize + 1];
        let ho = keccak256(&over);
        let slot = [(file_name(&ho), over)];
        let f = handle_fix_faults(&Schedule::new(vec![e0.clone(), at(1, ho)], nid), Some(&slot[..]));
        assert!(f.len() == 1 && f[0].contains("longer than"), "{f:?}");
        // A file no run needs, and a name that is not a hash's.
        let mut extra = both.clone();
        extra.push((file_name(&[9; 32]), a.clone()));
        extra.push(("handleFixes-AB".to_string(), a));
        let f = handle_fix_faults(&sched, Some(&extra[..]));
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f.iter().any(|x| x.contains("starts no run")) && f.iter().any(|x| x.contains("64 lowercase hex")));
    }

    /// The cut takes the carried handle fixes files from the genesis slot
    /// alone: the file `schedule-cut --handle-fixes` names is never
    /// counted as carried, so a schedule that starts its run needs the slot
    /// (`--slot`), and a slot without the file, or with other bytes under
    /// its name, is refused. The file names the row's hash, which must be
    /// its keccak256.
    #[test]
    fn the_cut_takes_the_carried_files_from_the_slot_alone() {
        use chain_tx::handle_fix::{encode, file_name, HandleFix};
        let (text, previous, _) = tree();
        let mut s = Source::parse(&text).unwrap();
        let e0 = decode_schedule_file(&previous).unwrap()[0].clone();
        let key = chain_tx::params::HANDLE_FIX_FILE_HASH;
        let a = encode(&[HandleFix { principal: [0x31; 32], handle: "fix_one".into() }]);
        let b = encode(&[HandleFix { principal: [0x32; 32], handle: "fix_two".into() }]);
        let (ha, hb) = (keccak256(&a), keccak256(&b));
        let rv = s.rows.last().unwrap().rule_version;
        s.set_handle_fix_file_hash(rv, ha).unwrap();
        let at = Entry::new(1, vec![(key, ha.to_vec())], 100, e0.activation_time_ms + DAY_MS);
        let sched = Schedule::new(vec![e0.clone(), at], s.network_id);
        // The file on the command line and no slot: not carried, refused.
        let f = handle_fix_cut_faults(&s, &sched, Some((rv, &a)), None);
        assert!(f.len() == 1 && f[0].contains("--slot"), "{f:?}");
        // A slot without it: refused, for the --handle-fixes file and for
        // the run.
        let empty: [(String, Vec<u8>); 0] = [];
        let f = handle_fix_cut_faults(&s, &sched, Some((rv, &a)), Some(&empty[..]));
        assert!(f.len() == 2 && f.iter().all(|x| x.contains(&file_name(&ha))), "{f:?}");
        // The slot holds it: nothing to refuse, with or without the flag.
        let slot = [(file_name(&ha), a.clone())];
        assert_eq!(handle_fix_cut_faults(&s, &sched, Some((rv, &a)), Some(&slot[..])), Vec::<String>::new());
        assert_eq!(handle_fix_cut_faults(&s, &sched, None, Some(&slot[..])), Vec::<String>::new());
        // Another file on the command line: the row's hash isn't its, and
        // the slot doesn't hold it.
        let f = handle_fix_cut_faults(&s, &sched, Some((rv, &b)), Some(&slot[..]));
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f.iter().any(|x| x.contains("isn't the handle fixes file's") && x.contains(&chain_tx::hash::hex(&hb))));
        assert!(f.iter().any(|x| x.contains(&format!("carries no {}", file_name(&hb)))), "{f:?}");
        // The slot folder's handleFixes- files, ascending, and no others.
        let dir = std::env::temp_dir().join(format!("chain-node-slot-handle-fixes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(file_name(&hb)), &b).unwrap();
        std::fs::write(dir.join(file_name(&ha)), &a).unwrap();
        std::fs::write(dir.join("roster"), b"not one").unwrap();
        let read = slot_handle_fix_files(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        let mut want = vec![(file_name(&ha), a), (file_name(&hb), b)];
        want.sort();
        assert_eq!(read, Ok(want));
    }

    /// The release build's slot check (`schedule-cut --check-slot`): the
    /// schedule file's runs, each once, held to the fetched slot's files;
    /// a file that doesn't decode is refused.
    #[test]
    fn the_build_checks_the_fetched_slot_against_the_schedule_file() {
        use chain_tx::handle_fix::{encode, file_name, HandleFix};
        let (text, previous, _) = tree();
        let nid = Source::parse(&text).unwrap().network_id;
        let e0 = decode_schedule_file(&previous).unwrap()[0].clone();
        let key = chain_tx::params::HANDLE_FIX_FILE_HASH;
        let at = |n: u64, h: B32| Entry::new(1, vec![(key, h.to_vec())], n * 100, e0.activation_time_ms + n * DAY_MS);
        let a = encode(&[HandleFix { principal: [0x31; 32], handle: "fix_one".into() }]);
        let b = encode(&[HandleFix { principal: [0x32; 32], handle: "fix_two".into() }]);
        let (ha, hb) = (keccak256(&a), keccak256(&b));
        let es = vec![e0.clone(), at(1, ha), at(2, ZERO32), at(3, ha), at(4, hb)];
        assert_eq!(handle_fix_starts(&Schedule::new(es.clone(), nid)), vec![ha, hb]);
        assert_eq!(handle_fix_starts(&Schedule::new(vec![e0.clone()], nid)), Vec::<B32>::new());
        let file = encode_schedule_file(&es).unwrap();
        let slot = [(file_name(&ha), a.clone()), (file_name(&hb), b)];
        assert_eq!(check_slot_faults(&file, nid, &slot), Vec::<String>::new());
        let f = check_slot_faults(&file, nid, &slot[..1]);
        assert!(f.len() == 1 && f[0].contains(&file_name(&hb)), "{f:?}");
        assert!(check_slot_faults(b"not a schedule file", nid, &slot)[0].contains("doesn't decode"));
        // The row against --handle-fixes' file.
        let mut s = Source::parse(&text).unwrap();
        let rv = s.rows.last().unwrap().rule_version;
        assert!(handle_fix_row_fault(&s, rv, &a).is_some(), "no hash yet");
        s.set_handle_fix_file_hash(rv, ha).unwrap();
        assert_eq!(handle_fix_row_fault(&s, rv, &a), None);
    }

    /// rc.17's file, the genesis's entry 0 alone, with a source of entry 0
    /// and rule version 2 on `day`, whatever the tree's own rows hold, and
    /// genesis.hashes: rc.18's cut, on any branch.
    fn rc18(day: Option<u32>) -> (Source, Vec<u8>, String) {
        let (text, prev, hashes) = tree();
        let tree = Source::parse(&text).unwrap();
        let e0 = decode_schedule_file(&prev).unwrap()[0].clone();
        let prev0 = encode_schedule_file(&[e0]).unwrap();
        let rows = vec![
            tree.rows[0].clone(),
            Row {
                rule_version: 2,
                day,
                what: "the join rules".into(),
                import_file_hash: None,
                waves_import_file_hash: None,
                handle_fix_file_hash: None,
                import_fail_safe: false,
                eth_start: None,
            },
        ];
        (Source { rows, ..tree }, prev0, hashes)
    }

    fn cut(s: &Source, file: &[u8], previous: &[u8], hashes: &str, published_ms: u64) -> Vec<String> {
        let text = s.text();
        cut_faults(&Cut { source: &text, file, previous, hashes, published_ms })
    }

    /// The source as the tree keeps it reads back to the same text, and a
    /// field or a day the source doesn't take is refused, as is a day set
    /// for entry 0.
    #[test]
    fn the_source_is_in_its_own_form() {
        let (text, ..) = tree();
        let mut s = Source::parse(&text).unwrap();
        assert_eq!(s.text(), text, "{SOURCE} is written as Source::text writes it");
        let e = Source::parse(&text.replace("\"what\"", "\"note\"")).unwrap_err();
        assert!(e.contains("\"note\" is no field"), "{e}");
        let e = Source::parse(&text.replacen("\"day\": \"2026-11-13\"", "\"day\": \"soon\"", 1)).unwrap_err();
        assert!(e.contains("neither YYYY-MM-DD nor PLACEHOLDER"), "{e}");
        assert!(s.set(1, T0_DAY + 1).unwrap_err().contains("no later entry for rule version 1"), "entry 0's day");
    }

    /// The cut with a day set: the made file passes, carries rc.17's entry
    /// 0 as its prefix, and puts rule version 2 at its day's first slot,
    /// with no key. Published 6 hours before the day starts or earlier,
    /// the day is in time (3.3); a minute later, the first UTC day start 6
    /// hours on is the next one, and the cut refuses the day.
    #[test]
    fn a_dated_file_passes_the_cut_and_a_day_too_soon_does_not() {
        let day = T0_DAY + 4;
        let (s, prev, hashes) = rc18(Some(day));
        let previous = decode_schedule_file(&prev).unwrap();
        let made = file(&s, &previous).unwrap();
        let e = decode_schedule_file(&made).unwrap();
        assert_eq!(e[0], previous[0], "entry 0, byte for byte");
        let at = u64::from(day) * DAY_MS;
        assert_eq!((e[1].rule_version, e[1].activation_time_ms), (2, at));
        assert!(e[1].params.is_empty(), "rule version 2 sets no key");
        // T0 is 12:00 of its day, slot 0; 30 s slots from there.
        assert_eq!(e[1].activation_slot, (at - previous[0].activation_time_ms) / 30_000);
        assert_eq!(publish_by(&e, 1, s.network_id), Some(at - NOTICE_MS), "the list's latest publish time");
        assert_eq!(
            publish_by_normal(&e, 1, s.network_id),
            Some(at - NORMAL_UPDATE_MS),
            "a normal release: 12 h 45 min before the day"
        );
        assert_eq!(publish_by(&e, 2, s.network_id), None, "nothing new to give notice of");
        assert_eq!(cut(&s, &made, &prev, &hashes, at - DAY_MS), Vec::<String>::new());
        assert_eq!(cut(&s, &made, &prev, &hashes, at - NOTICE_MS), Vec::<String>::new(), "exactly 6 hours");
        let late = cut(&s, &made, &prev, &hashes, at - NOTICE_MS + 60_000);
        assert_eq!(late.len(), 1, "{late:?}");
        assert!(late[0].starts_with("entry 1: rule version 2 starts on 2026-11-17, before 2026-11-18"), "{late:?}");
        // A file that isn't the one the source makes.
        let other = file(&rc18(Some(day + 1)).0, &previous).unwrap();
        let f = cut(&s, &other, &prev, &hashes, 0);
        assert!(f.iter().any(|f| f.contains("isn't the file schedule.json makes")), "{f:?}");
    }

    /// A placeholder fails the cut with the core's own words, by its
    /// index, and nothing else; a previous file whose entry 0 isn't the
    /// genesis's fails before anything is made.
    #[test]
    fn a_placeholder_is_refused_at_the_cut() {
        let (s, prev, hashes) = rc18(None);
        let made = file(&s, &decode_schedule_file(&prev).unwrap()).unwrap();
        assert_eq!(cut(&s, &made, &prev, &hashes, 0), vec![placeholder_fault(1)]);
        let mut other = decode_schedule_file(&prev).unwrap();
        other[0].activation_time_ms += DAY_MS;
        let other = encode_schedule_file(&other).unwrap();
        let f = cut(&s, &made, &other, &hashes, 0);
        assert!(f.iter().any(|f| f.contains("isn't the genesis's")), "{f:?}");
    }

    /// Releases only append: a file that moves an entry the previous
    /// release carried fails, by the entry's index.
    #[test]
    fn a_file_that_rewrites_a_shipped_entry_is_refused() {
        let day = T0_DAY + 4;
        let (s, prev, hashes) = rc18(Some(day));
        let shipped = file(&s, &decode_schedule_file(&prev).unwrap()).unwrap();
        // The next release's previous file is that one. A source that moves
        // the day makes no file over it.
        let (moved_source, ..) = rc18(Some(day + 1));
        let e = file(&moved_source, &decode_schedule_file(&shipped).unwrap()).unwrap_err();
        assert!(e.contains("entry 1") && e.contains("never changes"), "{e}");
        // A file made another way fails the cut by the entry's index.
        let moved = file(&moved_source, &decode_schedule_file(&prev).unwrap()).unwrap();
        let f = cut(&moved_source, &moved, &shipped, &hashes, 0);
        assert!(f.iter().any(|f| f.starts_with("entry 1:") && f.contains("releases only append")), "{f:?}");
        // The shipped entry is carried byte for byte, not made again.
        let next = file(&s, &decode_schedule_file(&shipped).unwrap()).unwrap();
        assert_eq!(next, shipped);
        // And a day set at a cut isn't set again.
        let mut again = s.clone();
        assert!(again.set(2, day + 1).unwrap_err().contains("set already"));
    }

    /// The notice: rule version 2 on $fake6529 takes 6 hours; an entry
    /// that changes values alone takes three days; a shipped entry isn't
    /// held to it again.
    #[test]
    fn the_notice_is_six_hours_for_a_rule_version_and_three_days_otherwise() {
        let (s, prev, _) = rc18(None);
        let e0 = decode_schedule_file(&prev).unwrap()[0].clone();
        let day = T0_DAY + 4;
        let rv2 = rule_entry(&Schedule::new(vec![e0.clone()], s.network_id), 2, Some(day)).unwrap();
        let at = u64::from(day) * DAY_MS;
        let entries = vec![e0.clone(), rv2.clone()];
        assert!(notice_faults(&entries, 1, at - NOTICE_MS, s.network_id).is_empty());
        assert_eq!(notice_faults(&entries, 1, at - NOTICE_MS + 1, s.network_id).len(), 1);
        assert!(notice_faults(&entries, 2, at, s.network_id).is_empty());
        let values = vec![e0, Entry { rule_version: 1, ..rv2 }];
        assert!(notice_faults(&values, 1, at - LONG_NOTICE_MS, s.network_id).is_empty());
        let f = notice_faults(&values, 1, at - LONG_NOTICE_MS + 1, s.network_id);
        assert!(f[0].ends_with("at least three days after the release list is published (3.3)"), "{f:?}");
    }

    /// Rule version 3's row after rule version 2's, on rc.17's real entry 0
    /// (13 November 12:00 UTC at slot 0, so a day D starts at slot
    /// 2,880 x (D - 20,770) - 1,440): the cut takes it as the core does, and
    /// 3.3's 6-hour notice applies to it, published 6 hours before its day
    /// it ships and a minute later it doesn't. An entry that switches the
    /// currency needs three days: the same 6-hour lead refuses it.
    #[test]
    fn rule_version_3_ships_with_6_hours_notice_and_a_switch_needs_three_days() {
        let day = T0_DAY + 3;
        let (mut s, prev, hashes) = rc18(Some(day));
        s.set(3, day + 2).expect("rule version 3's row, the next after the last");
        let want = Row {
            rule_version: 3,
            day: Some(day + 2),
            what: what_of(3),
            import_file_hash: None,
            waves_import_file_hash: None,
            handle_fix_file_hash: None,
            import_fail_safe: false,
            eth_start: None,
        };
        assert_eq!(s.rows[2], want);
        let previous = decode_schedule_file(&prev).unwrap();
        let made = file(&s, &previous).expect("the core builds rule version 3's entry");
        let entries = decode_schedule_file(&made).unwrap();
        let slot_of = |d: u32| 2_880 * u64::from(d - T0_DAY) - 1_440;
        assert_eq!(
            entries.iter().map(|e| (e.rule_version, e.activation_slot)).collect::<Vec<_>>(),
            [(1, 0), (2, slot_of(day)), (3, slot_of(day + 2))]
        );
        let v3: Vec<(u16, Vec<u8>)> =
            chain_tx::schedule::RULE_V3_ENTRY.iter().map(|(k, v)| (*k, v.to_be_bytes().to_vec())).collect();
        assert_eq!(entries[2].params, v3, "RULE_V3_ENTRY's values");
        assert!(check_cut(&made, Some(&prev), &previous[0], s.network_id).is_empty());
        // The core's rv3_cut gives rc.18's file for 2026-11-17 and
        // 2026-11-20 as these 1,207 bytes; the cut makes the same.
        let (mut pinned, _, _) = rc18(day_of_date("2026-11-17"));
        pinned.set(3, day_of_date("2026-11-20").unwrap()).unwrap();
        let bytes = file(&pinned, &previous).unwrap();
        let want = unhex32("0x483de57c074afc319b5811b2f43d238fa6284b675c9cc39a77ad052fb0a566aa").unwrap();
        assert_eq!((bytes.len(), keccak256(&bytes)), (1_207, want), "the core's rv3_cut file");
        let a = u64::from(day + 2) * DAY_MS;
        assert_eq!(cut(&s, &made, &prev, &hashes, u64::from(day - 1) * DAY_MS), Vec::<String>::new());
        let entry2 = |f: Vec<String>| f.into_iter().filter(|x| x.starts_with("entry 2:")).collect::<Vec<_>>();
        assert_eq!(entry2(cut(&s, &made, &prev, &hashes, a - NOTICE_MS)), Vec::<String>::new(), "6 hours ahead");
        let late = entry2(cut(&s, &made, &prev, &hashes, a - NOTICE_MS + 60_000));
        assert!(late.len() == 1 && late[0].contains("6 hours"), "{late:?}");
        // The same day for an entry that switches the currency.
        let mut switch = entries.clone();
        let asset = chain_tx::ids::asset_6529().to_vec();
        switch[2] = Entry::new(3, vec![(chain_tx::params::CURRENCY_ASSET, asset)], entries[2].activation_slot, a);
        let f = entry2(notice_faults(&switch, 1, a - NOTICE_MS, s.network_id));
        assert!(f.len() == 1 && f[0].contains("three days"), "{f:?}");
        assert_eq!(entry2(notice_faults(&switch, 1, a - LONG_NOTICE_MS, s.network_id)), Vec::<String>::new());
        // A placeholder row is refused as a placeholder alone, as the core
        // does.
        s.rows[2].day = None;
        let made = file(&s, &previous).unwrap();
        assert_eq!(cut(&s, &made, &prev, &hashes, u64::from(day - 1) * DAY_MS), vec![placeholder_fault(2)]);
    }

    /// `--set` adds a later rule version's row when the source doesn't list
    /// it and it is the next after the last; any other is refused.
    #[test]
    fn set_adds_the_next_rule_versions_row() {
        let (mut s, _, _) = rc18(None);
        assert!(s.set(4, T0_DAY + 9).unwrap_err().contains("no later entry for rule version 4"), "not the next");
        s.set(3, T0_DAY + 9).unwrap();
        assert_eq!(
            s.rows.iter().map(|r| (r.rule_version, r.day)).collect::<Vec<_>>(),
            [(1, Some(T0_DAY)), (2, None), (3, Some(T0_DAY + 9))]
        );
        let text = s.text();
        assert!(
            text.contains(
                r#"{ "ruleVersion": 3, "day": "2026-11-22", "what": "the proposer change and linear vesting" }"#
            ),
            "{text}"
        );
        assert_eq!(Source::parse(&text).unwrap(), s);
    }

    /// rc.17's file with a source of entry 0 and rule versions 2 to 5 on
    /// consecutive days from `T0_DAY + 4`, then rule version 6 on `day6`,
    /// with no importFileHash: a rule version 6 cut's shape, on any branch. The
    /// source, the previous file's entries and bytes, and genesis.hashes.
    fn to_rule_version_6(day6: Option<u32>) -> (Source, Vec<Entry>, Vec<u8>, String) {
        let (mut s, prev, hashes) = rc18(Some(T0_DAY + 4));
        for rv in 3..=5 {
            s.set(rv, T0_DAY + 2 + rv).unwrap();
        }
        s.rows.push(Row {
            rule_version: 6,
            day: day6,
            what: what_of(6),
            import_file_hash: None,
            waves_import_file_hash: None,
            handle_fix_file_hash: None,
            import_fail_safe: false,
            eth_start: None,
        });
        (s, decode_schedule_file(&prev).unwrap(), prev, hashes)
    }

    /// Rule version 6's entry with importFileHash
    /// zero keeps 1.14's gate shut, and a later entry that keeps rule
    /// version 6 sets values only (3.3). The tooling refuses that entry
    /// dated, an explicit zero too, unless the row says importFailSafe; it
    /// makes it with the data cut's hash or with the flag; a placeholder is
    /// the cut check's.
    #[test]
    fn rule_version_6_with_a_zero_import_file_hash_needs_the_fail_safe() {
        let day6 = T0_DAY + 8;
        let (s, prev, prev_bytes, hashes) = to_rule_version_6(Some(day6));
        let e = entries(&s, &prev).unwrap_err();
        assert!(e.starts_with("schedule.json entry 5: rule version 6's entry would ship importFileHash zero"), "{e}");
        assert!(e.contains("--identities rv6=FILE") && e.contains("\"importFailSafe\": true"), "{e}");
        let mut zero = s.clone();
        zero.rows[5].import_file_hash = Some(ZERO32);
        assert_eq!(entries(&zero, &prev).unwrap_err(), e, "a zero written out is no flag");
        // The cut check refuses it too: the source makes no file.
        let mut hashed = s.clone();
        hashed.set_import_file_hash(6, [0xab; 32]).unwrap();
        let made = file(&hashed, &prev).unwrap();
        let f = cut(&s, &made, &prev_bytes, &hashes, 0);
        assert!(f.contains(&e), "{f:?}");
        // The data cut's hash goes into the entry.
        let with_hash = decode_schedule_file(&made).unwrap();
        assert_eq!(import_hash_of(&with_hash[5]), Some([0xab; 32]));
        // The flag: the same entry with the key zero, and the text keeps it.
        let mut safe = s.clone();
        safe.set_import_fail_safe(6).unwrap();
        let row = format!(
            r#"{{ "ruleVersion": 6, "day": "{}", "what": "rule version 6", "importFailSafe": true }}"#,
            date_of(day6)
        );
        assert!(safe.text().contains(&row), "{}", safe.text());
        assert_eq!(Source::parse(&safe.text()).unwrap(), safe);
        let fail_safe = entries(&safe, &prev).unwrap();
        assert_eq!(import_hash_of(&fail_safe[5]), Some(ZERO32));
        assert_eq!(fail_safe[..5], with_hash[..5]);
        assert_eq!(fail_safe[5].params.len(), with_hash[5].params.len());
        // The flag and a hash never go together.
        let mut again = safe.clone();
        assert!(again.set_import_file_hash(6, [0xab; 32]).unwrap_err().contains("importFailSafe"));
        assert!(hashed.clone().set_import_fail_safe(6).unwrap_err().contains("isn't the fail-safe"));
        let both = hashed.text().replace("\" }\n  ]", "\", \"importFailSafe\": true }\n  ]");
        assert!(Source::parse(&both).unwrap_err().contains("importFailSafe and importFileHash both"), "{both}");
        let no = safe.text().replace("\"importFailSafe\": true", "\"importFailSafe\": false");
        assert!(Source::parse(&no).unwrap_err().contains("only as true"));
        // The flag on a rule version that registers no importFileHash.
        let mut rv5 = s.clone();
        rv5.rows.truncate(5);
        rv5.set_import_fail_safe(5).unwrap();
        assert!(entries(&rv5, &prev).unwrap_err().contains("rule version 5's entry sets no importFileHash"));
        // A placeholder isn't refused here: the cut check refuses it, and a
        // development branch builds with one.
        let (p, prev, ..) = to_rule_version_6(None);
        assert_eq!(import_hash_of(&entries(&p, &prev).unwrap()[5]), Some(ZERO32));
    }

    /// A shipped rule version 6 entry is carried as it is. A row that says
    /// importFailSafe must match an entry that shipped with the key zero.
    #[test]
    fn a_shipped_entry_keeps_its_import_file_hash() {
        let (s, prev, ..) = to_rule_version_6(Some(T0_DAY + 8));
        let mut safe = s.clone();
        safe.set_import_fail_safe(6).unwrap();
        let mut hashed = s.clone();
        hashed.set_import_file_hash(6, [0xab; 32]).unwrap();
        let shipped_safe = entries(&safe, &prev).unwrap();
        let shipped_hashed = entries(&hashed, &prev).unwrap();
        assert_eq!(entries(&safe, &shipped_safe).unwrap(), shipped_safe);
        assert_eq!(entries(&hashed, &shipped_hashed).unwrap(), shipped_hashed);
        let e = entries(&safe, &shipped_hashed).unwrap_err();
        assert!(e.contains("entry 5") && e.contains("doesn't set importFileHash zero"), "{e}");
        let e = entries(&hashed, &shipped_safe).unwrap_err();
        assert!(e.contains("entry 5") && e.contains("another importFileHash"), "{e}");
        // The flag on a shipped entry whose rule version sets no
        // importFileHash.
        let mut rv5 = s.clone();
        rv5.rows.truncate(5);
        let shipped_rv5 = entries(&rv5, &prev).unwrap();
        rv5.rows[4].import_fail_safe = true;
        let e = entries(&rv5, &shipped_rv5).unwrap_err();
        assert!(e.contains("entry 4") && e.ends_with("carried sets no importFileHash"), "{e}");
    }

    /// The release's own schedule raises to no dormant row and carries no
    /// switch entry: every row of release/schedule.json is below every
    /// dormant row of the table (`versions::Version::dormant`), if any, and
    /// below the switch. Rule version 10 left no dormant row.
    #[test]
    fn the_release_schedule_raises_to_no_dormant_row() {
        let (text, _, _) = tree();
        let s = Source::parse(&text).unwrap();
        let rows = &chain_tx::versions::FIRST_CHAIN;
        let first_dormant = rows.iter().position(|r| r.dormant).map(|i| i as u32 + 1);
        assert!(first_dormant.is_none_or(|d| d > 19), "rules 1 through 19 must be schedulable");
        for r in &s.rows {
            assert!(unschedulable(r.rule_version).is_none(), "{SOURCE}: rule version {}", r.rule_version);
            assert!(first_dormant.is_none_or(|d| r.rule_version < d), "{SOURCE}: rule version {}", r.rule_version);
        }
    }

    /// Rebuild the exact nineteenth entry over the file shipped with
    /// 0.31.16. Both the command line and an edited file must refuse a
    /// different day for an existing rule and any attempt to add the switch.
    #[test]
    fn a_cut_schedules_the_joint_row_once_and_still_refuses_the_switch() {
        let (text, shipped, _) = tree();
        let mut s = Source::parse(&text).unwrap();
        let switch = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        assert_eq!(switch, 21);
        assert!(matches!(s.rows.len(), 19 | 20));
        let all = decode_schedule_file(CARRIED).unwrap();
        assert_eq!(all.len(), s.rows.len());
        assert_eq!(shipped, chain_tx::schedule::encode_schedule_file(&all[..19]).unwrap());
        // Replay the historical cut, including its original final entry.
        // The separate file check compares the complete source and bytes.
        s.rows.truncate(19);
        let previous = chain_tx::schedule::released_through_eighteen();
        for v in 1..=19 {
            assert!(unschedulable(v).is_none(), "rule version {v} is schedulable");
        }
        let last = s.rows.pop().unwrap();
        assert_eq!(last.rule_version, 19);
        let day = last.day.expect("the release cut sets a day");
        assert_eq!(s.rows.last().unwrap().rule_version, 18);
        s.set(19, day).unwrap();
        let carried = &all[..19];
        assert_eq!(entries(&s, &previous).unwrap(), carried);
        assert_eq!(day, 20_809);
        assert_eq!(carried[18].activation_slot, 110_880);
        assert_eq!(carried[18].activation_time_ms, 1_797_897_600_000);
        assert_eq!(carried[18].params, chain_tx::rules::Rules::joint_entry());
        let why = s.set(19, day + 1).unwrap_err();
        assert!(why.contains("day is set already"), "{why}");
        let mut altered = s.clone();
        altered.rows[18].day = Some(day + 1);
        let why = entries(&altered, carried).unwrap_err();
        assert!(why.contains("entry 18") && why.contains("a shipped entry never changes"), "{why}");
        let why = s.set(switch, day + 1).unwrap_err();
        assert!(why.contains("SWITCH_SCHEDULABLE"), "{why}");
        s.rows.push(Row { rule_version: switch, day: Some(day + 1), what: "the switch".into(), ..last });
        let why = entries(&s, &previous).unwrap_err();
        assert!(why.contains("SWITCH_SCHEDULABLE"), "{why}");
    }

    /// The switch guard as this release ships it (`versions::SWITCH_SCHEDULABLE`
    /// false): the switch and every version past it are unschedulable,
    /// whatever the dormant rows are, at the cut's `--set` (schedule-cut's
    /// step) and at the entries a source edited by hand would make. The
    /// release's own schedule carries no such entry.
    #[test]
    fn no_release_carries_the_switch_while_the_guard_is_off() {
        const { assert!(!chain_tx::versions::SWITCH_SCHEDULABLE, "the switch's own train flips it") };
        let switch = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        for v in [switch, switch + 1, switch + 7] {
            let why = unschedulable(v).unwrap_or_else(|| panic!("rule version {v} is schedulable"));
            assert!(why.contains("SWITCH_SCHEDULABLE"), "{v}: {why}");
        }
        assert!(unschedulable(switch - 1).is_none_or(|w| !w.contains("SWITCH_SCHEDULABLE")), "the row before it");
        let (text, previous, _) = tree();
        let mut s = Source::parse(&text).unwrap();
        assert!(s.rows.iter().all(|r| r.rule_version < switch), "{SOURCE} carries the switch");
        let e = s.set(switch, 30_000).unwrap_err();
        assert!(e.contains("SWITCH_SCHEDULABLE"), "{e}");
        // A source edited by hand to hold a row for the switch after its last
        // row is refused when its entries are made, by the guard itself:
        // `entries` asks `unschedulable` of a row before it builds its entry.
        let last = s.rows.last().unwrap().clone();
        let mut bad = s.clone();
        bad.rows.push(Row { rule_version: switch, day: Some(30_000), what: "the switch".into(), ..last });
        let prev = decode_schedule_file(&previous).unwrap();
        let e = entries(&bad, &prev).unwrap_err();
        assert!(e.contains("SWITCH_SCHEDULABLE"), "{e}");
    }

    /// Turns the switch guard on for this thread until dropped, so a failing
    /// assert leaves no thread with it on.
    struct GuardOn;

    impl GuardOn {
        fn new() -> GuardOn {
            SWITCH_SCHEDULABLE_HERE.with(|h| h.set(Some(true)));
            GuardOn
        }
    }

    impl Drop for GuardOn {
        fn drop(&mut self) {
            SWITCH_SCHEDULABLE_HERE.with(|h| h.set(None));
        }
    }

    /// The flip works: with the guard on for this thread alone (the switch
    /// train's value), the switch is schedulable exactly when no dormant row
    /// sits before it, and refused for that dormant row otherwise. The
    /// guard's own words never come back with it on.
    #[test]
    fn the_switch_is_schedulable_once_its_train_turns_the_guard_on() {
        let switch = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        let dormant = chain_tx::versions::FIRST_CHAIN.iter().any(|r| r.dormant);
        let on = GuardOn::new();
        for v in [switch, switch + 1] {
            match unschedulable(v) {
                None => assert!(!dormant, "{v}: schedulable with a dormant row before the switch"),
                Some(why) => {
                    assert!(dormant && why.contains("dormant row"), "{v}: {why}");
                    assert!(!why.contains("SWITCH_SCHEDULABLE"), "{v}: {why}");
                }
            }
        }
        assert_eq!(unschedulable_when(switch, true), unschedulable(switch));
        // A cut lists every row before the switch, then sets the switch.
        let (text, _, _) = tree();
        let mut s = Source::parse(&text).unwrap();
        let mut refused = None;
        for (i, v) in (s.rows.last().unwrap().rule_version + 1..=switch).enumerate() {
            if let Err(e) = s.set(v, 40_000 + i as u32) {
                refused = Some((v, e));
                break;
            }
        }
        match refused {
            None => {
                assert!(!dormant);
                assert!(s.rows.iter().any(|r| r.rule_version == switch && r.day.is_some()), "the switch's row");
            }
            Some((v, e)) => {
                assert!(dormant && chain_tx::versions::dormant(v) && e.contains("dormant row"), "{v}: {e}");
            }
        }
        drop(on);
        assert!(unschedulable(switch).unwrap().contains("SWITCH_SCHEDULABLE"), "back off after the test");
    }

    /// A made-up block as an Ethereum node gives it, `eth_getBlockByNumber`'s
    /// answer.
    fn node_answer(number: u64, hash: &B32, timestamp: u64) -> String {
        format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"number":"0x{number:x}","hash":"{}","timestamp":"0x{timestamp:x}","parentHash":"0x{}"}}}}"#,
            chain_tx::hash::hex(hash),
            "11".repeat(32)
        )
    }

    /// The same block as a light client's finality update gives it, the
    /// beacon API's answer, under a later attested header.
    fn light_client_update(number: u64, hash: &B32, timestamp: u64) -> String {
        format!(
            r#"{{"version":"electra","data":{{"attested_header":{{"execution":{{"block_number":"{}","block_hash":"0x{}","timestamp":"{}"}}}},"finalized_header":{{"beacon":{{"slot":"96"}},"execution":{{"block_number":"{number}","block_hash":"{}","timestamp":"{timestamp}"}}}}}}}}"#,
            number + 64,
            "22".repeat(32),
            timestamp + 768,
            chain_tx::hash::hex(hash)
        )
    }

    /// ethStart at the cut: one Ethereum node's block and one light
    /// client's finality update that name the same block give it, in either
    /// order. Two of one kind, one alone, a difference in any of the three
    /// values, a zero value, and a block made more than an hour before the
    /// cut, or after it, are refused.
    #[test]
    fn eth_start_comes_from_a_node_and_a_light_client_that_agree() {
        let (n, h, t) = (4_242, [0x5c; 32], 1_700_000_000);
        let want = EthStart { number: n, hash: h, timestamp: t };
        let two = |a: String, b: String| vec![("node.json".to_string(), a), ("light.json".to_string(), b)];
        let (node, light) = (node_answer(n, &h, t), light_client_update(n, &h, t));
        assert_eq!(read_eth_source(&node), Ok((EthSource::Node, want)));
        assert_eq!(read_eth_source(&light), Ok((EthSource::LightClient, want)));
        // The bare block, and the update without the API's wrapper.
        let v: Value = serde_json::from_str(&node).unwrap();
        assert_eq!(read_eth_source(&v["result"].to_string()), Ok((EthSource::Node, want)));
        let v: Value = serde_json::from_str(&light).unwrap();
        assert_eq!(read_eth_source(&v["data"].to_string()), Ok((EthSource::LightClient, want)));
        assert_eq!(eth_start_of_sources(&two(node.clone(), light.clone()), None), Ok(want));
        let in_the_hour = Some(t + ETH_START_MAX_AGE_S);
        assert_eq!(eth_start_of_sources(&two(light.clone(), node.clone()), in_the_hour), Ok(want));
        let e = eth_start_of_sources(&two(node.clone(), node.clone()), None).unwrap_err();
        assert!(e.contains("are both an Ethereum node's block"), "{e}");
        let e = eth_start_of_sources(&two(light.clone(), light.clone()), None).unwrap_err();
        assert!(e.contains("are both a light client's finality update"), "{e}");
        let e = eth_start_of_sources(&two(node.clone(), light.clone())[..1], None).unwrap_err();
        assert!(e.ends_with("; 1 given"), "{e}");
        for (other, says) in [
            (node_answer(n + 1, &h, t), "number 4243 and 4242".to_string()),
            (node_answer(n, &[0x5d; 32], t), format!("hash 0x{}", "5d".repeat(32))),
            (node_answer(n, &h, t + 12), "timestamp 1700000012 and 1700000000".to_string()),
        ] {
            let e = eth_start_of_sources(&two(other, light.clone()), None).unwrap_err();
            assert!(e.starts_with("node.json and light.json name different blocks: ") && e.contains(&says), "{e}");
        }
        let e = eth_start_of_sources(&two(node_answer(0, &h, t), light_client_update(0, &h, t)), None).unwrap_err();
        assert!(e.ends_with("its number is zero, which the rule set's rule 2 refuses"), "{e}");
        let late = Some(t + ETH_START_MAX_AGE_S + 60);
        let e = eth_start_of_sources(&two(node.clone(), light.clone()), late).unwrap_err();
        assert!(e.contains("made 61 min before the cut") && e.ends_with("fetch both sources again"), "{e}");
        let e = eth_start_of_sources(&two(node.clone(), light.clone()), Some(t - 1)).unwrap_err();
        assert!(e.contains("stamped 1 s after the cut's time"), "{e}");
        // What isn't a source.
        for (text, says) in [
            ("[]", "isn't a JSON object"),
            (r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"no"}}"#, "is an error answer"),
            (r#"{"jsonrpc":"2.0","id":1,"result":null}"#, "holds no block"),
            (r#"{"data":{"attested_header":{}}}"#, "is neither"),
            (r#"{"data":{"finalized_header":{"beacon":{}}}}"#, "has no execution header"),
        ] {
            let e = read_eth_source(text).unwrap_err();
            assert!(e.contains(says), "{text}: {e}");
        }
        let e = read_eth_source(&light.replace("\"4242\"", "\"0x1092\"")).unwrap_err();
        assert!(e.contains("block_number isn't a decimal number"), "{e}");
        let e = read_eth_source(&node.replace("\"0x1092\"", "\"4242\"")).unwrap_err();
        assert!(e.contains("its number isn't a 0x hex number"), "{e}");
    }

    /// A row's `ethStart` reads and writes with the source and is set once;
    /// a zero or misshapen one is refused.
    #[test]
    fn a_row_carries_its_eth_start() {
        let (mut s, ..) = rc18(None);
        let st = EthStart { number: 4_242, hash: [0x5c; 32], timestamp: 1_700_000_000 };
        s.set_eth_start(2, st).unwrap();
        let t = s.text();
        let written =
            format!(r#""ethStart": {{ "number": 4242, "hash": "0x{}", "timestamp": 1700000000 }} }}"#, "5c".repeat(32));
        assert!(t.contains(&written), "{t}");
        assert_eq!(Source::parse(&t).unwrap(), s);
        assert!(s.set_eth_start(2, st).is_ok(), "the same again");
        let e = s.set_eth_start(2, EthStart { number: 4_243, ..st }).unwrap_err();
        assert!(e.contains("ethStart is set already, block 4242"), "{e}");
        let e = s.set_eth_start(3, st).unwrap_err();
        assert!(e.contains("no later entry for rule version 3"), "{e}");
        let e = rc18(None).0.set_eth_start(2, EthStart { hash: ZERO32, timestamp: 0, ..st }).unwrap_err();
        assert!(e.ends_with("its hash and timestamp are zero, which the rule set's rule 2 refuses"), "{e}");
        for (from, to, says) in [
            ("\"number\": 4242", "\"number\": 0", "ethStart: its number is zero"),
            ("\"number\": 4242", "\"number\": \"4242\"", "ethStart: its number isn't a number"),
            ("\"hash\": \"0x", "\"hash\": \"", "ethStart: its hash isn't 0x and 64 hex digits"),
            (", \"timestamp\": 1700000000", "", "ethStart: its timestamp isn't a number"),
            ("\"timestamp\"", "\"time\"", "ethStart takes number, hash and timestamp, not \"time\""),
        ] {
            let e = Source::parse(&t.replace(from, to)).unwrap_err();
            assert!(e.contains(says), "{from} -> {to}: {e}");
        }
    }

    /// The rule version that registers ethStart, the Ethereum input's, when
    /// this build's table has its row.
    fn eth_row() -> Option<u32> {
        chain_tx::versions::FIRST_CHAIN
            .iter()
            .position(|r| r.keys_added.contains(&chain_tx::params::ETH_START))
            .and_then(|i| u32::try_from(i + 1).ok())
    }

    /// The Ethereum input's entry registers ethStart zero, which the rule
    /// set's rule 2 refuses: the cut refuses that entry dated without a
    /// start, writes the row's start into it, and carries a shipped one as
    /// it is, refusing a row with another. An entry of a rule version
    /// without the key refuses a start. On a table without the input's row,
    /// that last alone, and a made-up entry that holds the key takes one.
    #[test]
    fn the_eth_entry_takes_its_start_at_the_cut() {
        let st = EthStart { number: 4_242, hash: [0x5c; 32], timestamp: 1_700_000_000 };
        let (mut s, prev, ..) = to_rule_version_6(Some(T0_DAY + 8));
        s.set_import_file_hash(6, [0xab; 32]).unwrap();
        let e5 = entries(&s, &prev).unwrap()[4].clone();
        assert_eq!((e5.rule_version, eth_start_of(&e5)), (5, None));
        assert!(with_eth_start(&e5, &st).unwrap_err().contains("rule version 5 does not register ethStart"));
        let key = chain_tx::params::ETH_START;
        let with_key = Entry::new(5, vec![(key, vec![0; 48])], e5.activation_slot, e5.activation_time_ms);
        assert_eq!(eth_start_of(&with_key), Some(EthStart::default()));
        assert_eq!(eth_start_of(&with_eth_start(&with_key, &st).unwrap()), Some(st));
        let mut on6 = s.clone();
        on6.set_eth_start(6, st).unwrap();
        let e = entries(&on6, &prev).unwrap_err();
        assert!(e.contains("entry 5: rule version 6 does not register ethStart"), "{e}");
        let Some(rv) = eth_row() else { return };
        for v in 7..=rv {
            s.set(v, T0_DAY + 2 + v).unwrap();
        }
        let i = s.rows.len() - 1;
        let e = entries(&s, &prev).unwrap_err();
        let starts = format!("schedule.json entry {i}: rule version {rv}'s entry would ship ethStart zero");
        assert!(e.starts_with(&starts), "{e}");
        assert!(e.contains(&format!("--eth-start rv{rv}=NODE_FILE --eth-start rv{rv}=LIGHT_CLIENT_FILE")), "{e}");
        // A placeholder isn't refused here: the cut check refuses it.
        let mut p = s.clone();
        p.rows[i].day = None;
        assert_eq!(eth_start_of(&entries(&p, &prev).unwrap()[i]), Some(EthStart::default()));
        s.set_eth_start(rv, st).unwrap();
        let made = entries(&s, &prev).unwrap();
        assert_eq!(eth_start_of(&made[i]), Some(st));
        assert!(made[..i].iter().all(|e| eth_start_of(e).is_none()), "no earlier entry holds the key");
        assert_eq!(entries(&s, &made).unwrap(), made, "shipped, it is carried as it is");
        let mut other = s.clone();
        other.rows[i].eth_start = Some(EthStart { number: 4_243, ..st });
        let e = entries(&other, &made).unwrap_err();
        assert!(e.contains(&format!("entry {i}: the previous release carried it with another ethStart")), "{e}");
    }
}
