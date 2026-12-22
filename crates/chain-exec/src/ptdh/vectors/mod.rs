//! P65's stateful vectors (`vectors-ptdh.json`, the reference's
//! `vectors_ptdh.py` at the reference draft A; the fixture manifest
//! pins the copy in chain-tx's `vectors/spec`), replayed through the
//! validator's own code. The stateless ones are chain-tx's
//! `tests/ptdh_vectors.rs`.
//!
//! Each log runs from the start of the object that holds it (the file's
//! `format.replayFrom`): its records, the TDH day's leaves, the day, the
//! block's time and height, the rules, whether the waves row is in force,
//! and P69's answers. The rules start as P65's own rule set, the pTDH rules
//! over row 7 (`Rules::ptdh_over_row_7`), as the reference runs them.
//! Every step is replayed and compared where the vectors pin it: a result
//! and its detail, the reads, the effects' reads and their price, and the
//! app tree's root after each step that has one;
//! at a log's end, the object's root and its pTDH records. A step kind no
//! module replays fails its log: no log is ever passed over.
//!
//! The steps are split by the code that runs them: the grant operations
//! (`tx`, the records lane), credit, votes, ratings and bindings (`votes`,
//! the integration lane), and system work (`scans`, the scan lane). This
//! module holds the world, the state changes the vectors make directly,
//! and the comparisons they share.
//!
//! Two things the validator's chain has no state for are stood in: the TDH
//! day the leaves belong to (`TdhDay`, which `cap(p)` reads; the vectors'
//! app tree holds none) and P69's records (each `SignerChange` the answers
//! name, family 0x011F, so its read is charged as present). Neither is
//! counted in a root.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use chain_state::keys;
use chain_state::records;
use chain_state::state::{Entries, StateError, StateView, StateWrite};
use chain_state::{Overlay, State};
use chain_tx::hash::{hex, unhex, unhex32, B32};
use chain_tx::params::key_name_type;
use chain_tx::rules::Rules;
use serde_json::Value as Json;

use crate::error::Fail;
use crate::params::{Block, Params};
use crate::ptdh::signer::{self, SignerRead};
use crate::tdh::{HeldLists, TdhLeaf};
use crate::typed::{self, Meta, TdhDay};

mod lean;
mod scans;
mod tx;
mod votes;

/// The family P69 gives `SignerChange` (keyed by the identity), as
/// `signer::injected::key` builds its keys.
pub(super) const SIGNER_CHANGE: [u8; 2] = [0x01, 0x1F];

pub(super) fn file() -> &'static Json {
    static FILE: OnceLock<Json> = OnceLock::new();
    FILE.get_or_init(|| {
        let path = format!("{}/../chain-tx/vectors/spec/vectors-ptdh.json", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    })
}

pub(super) fn s(j: &Json) -> Result<&str, String> {
    j.as_str().ok_or_else(|| format!("not a string: {j}"))
}

pub(super) fn u(j: &Json) -> Result<u64, String> {
    j.as_u64().ok_or_else(|| format!("not a u64: {j}"))
}

pub(super) fn b32(j: &Json) -> Result<B32, String> {
    unhex32(s(j)?).ok_or_else(|| format!("not 32 bytes: {j}"))
}

pub(super) fn bytes(j: &Json) -> Result<Vec<u8>, String> {
    unhex(s(j)?).ok_or_else(|| format!("not hex: {j}"))
}

pub(super) fn addr(j: &Json) -> Result<[u8; 20], String> {
    bytes(j)?.try_into().map_err(|_| format!("not an address: {j}"))
}

/// A result `[code, detail]`, detail `field << 16 | item`.
pub(super) fn result_of(j: &Json) -> Result<(u16, u32), String> {
    Ok((u(&j[0])? as u16, u(&j[1])? as u32))
}

/// A record's key as the vectors name it: its family's name and its hex.
pub(super) fn named(key: &[u8]) -> (String, String) {
    let name = match key {
        [a, b, ..] if [*a, *b] == SIGNER_CHANGE => "SignerChange".to_string(),
        _ => keys::family_of(key)
            .and_then(|f| records::family(f).ok())
            .map_or_else(|| "?".to_string(), |d| d.name.to_string()),
    };
    (name, hex(key))
}

/// A list of reads `[family, key]` as the vectors give them; a read named
/// by its family alone (a system unit's) keeps an empty key.
pub(super) fn reads_of(j: &Json) -> Result<Vec<(String, String)>, String> {
    let Some(list) = j.as_array() else { return Ok(vec![]) };
    list.iter()
        .map(|r| match r {
            Json::Array(p) => Ok((s(&p[0])?.to_string(), s(&p[1])?.to_string())),
            Json::String(n) => Ok((n.clone(), String::new())),
            other => Err(format!("a read: {other}")),
        })
        .collect()
}

/// P69's answers (the file's `format.start`): whether its records are
/// defined, each identity's factor and unread mask, the days its day queue
/// holds, head first, and its group queue's head and tail.
#[derive(Clone, Debug, Default)]
pub(super) struct P69 {
    pub defined: bool,
    pub factor: BTreeMap<B32, u32>,
    pub unread: BTreeMap<B32, u16>,
    pub day_queue: Vec<u32>,
    pub group_queue: (u32, u32),
}

impl P69 {
    fn of(j: &Json) -> Result<P69, String> {
        let map = |m: &Json| -> Result<BTreeMap<B32, u64>, String> {
            let Some(o) = m.as_object() else { return Ok(BTreeMap::new()) };
            o.iter().map(|(k, v)| Ok((unhex32(k).ok_or_else(|| k.to_string())?, u(v)?))).collect()
        };
        Ok(P69 {
            defined: j["defined"].as_bool().ok_or("P69's defined")?,
            factor: map(&j["factor"])?.into_iter().map(|(k, v)| (k, v as u32)).collect(),
            unread: map(&j["unreadMask"])?.into_iter().map(|(k, v)| (k, v as u16)).collect(),
            day_queue: j["dayQueue"]
                .as_array()
                .map_or(Ok(vec![]), |a| a.iter().map(|d| Ok(u(d)? as u32)).collect::<Result<Vec<u32>, String>>())?,
            group_queue: (u(&j["groupQueue"]["head"])? as u32, u(&j["groupQueue"]["tail"])? as u32),
        })
    }

    /// The identities the answers name, whose SignerChange is present.
    fn named(&self) -> Vec<B32> {
        let mut out: Vec<B32> = self.factor.keys().chain(self.unread.keys()).copied().collect();
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// The app tree with the stand-ins over it, as the code under test reads it.
pub(super) struct Layered<'a> {
    s: &'a State,
    extra: &'a BTreeMap<Vec<u8>, Vec<u8>>,
}

impl StateView for Layered<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        match self.extra.get(key) {
            Some(v) => Ok(Some(v.clone())),
            None => self.s.get(key),
        }
    }

    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
        self.s.range_counted(prefix, count)
    }
}

/// One log's world: the state and what the vectors give beside it.
pub(super) struct World {
    /// The app tree, as the vectors' roots count it.
    pub s: State,
    /// The stand-ins: each TDH day's TdhDay record, and P69's SignerChange
    /// records.
    extra: BTreeMap<Vec<u8>, Vec<u8>>,
    pub lists: HeldLists,
    pub leaves: Vec<TdhLeaf>,
    /// Each TDH day held, with its leaves as they were held.
    days: BTreeMap<u32, Vec<TdhLeaf>>,
    pub day: u32,
    pub now: u64,
    pub height: u64,
    pub rules: Rules,
    pub waves_row: bool,
    pub p69: P69,
    /// Whether the last `apply` succeeded and wrote anything.
    pub wrote: bool,
    /// Whether the vectors' rule set registers importFileHash, so the
    /// identity import's gate (0x210D) applies. Every rule set of the
    /// validator's table with the pTDH row registers it; the vectors' set
    /// it with a RULES step.
    pub import_gate: bool,
    /// Holds P69's injected answers while the world lives.
    _p69_live: Option<signer::injected::Guard>,
}

impl World {
    pub fn new(base: &Json) -> Result<World, String> {
        let mut st = State::new();
        for r in base["start"].as_array().ok_or("no start")? {
            let key = bytes(&r[1])?;
            let fam = keys::family_of(&key).and_then(|f| records::family(f).ok()).ok_or("an unknown family")?;
            if fam.name != s(&r[0])? {
                return Err(format!("{} is {}, not {}", s(&r[1])?, fam.name, s(&r[0])?));
            }
            st.set(&key, bytes(&r[2])?).map_err(|e| format!("{e:?}"))?;
        }
        let mut leaves = Vec::new();
        for l in base["leaves"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
            leaves.push(TdhLeaf {
                wallet: addr(&l[0])?,
                cid: b32(&l[1])?,
                wallet_tdh: u(&l[2])?,
                identity_tdh: u(&l[3])?,
                wallet_count: u(&l[4])? as u8,
            });
        }
        let mut w = World {
            s: st,
            extra: BTreeMap::new(),
            lists: HeldLists::new(),
            leaves,
            days: BTreeMap::new(),
            day: u(&base["day"])? as u32,
            now: u(&base["now"])?,
            height: u(&base["height"])?,
            // P65's own rule set (`Rules::ptdh_over_row_7`): its vectors pin
            // the pTDH rules over row 7, not the table's rows before the
            // pTDH row, which add row 8's handle limits (integration's 30
            // Nov ruling); the handle vectors pin row 8.
            rules: Rules::ptdh_over_row_7([0; 32]),
            waves_row: base["wavesRow"].as_bool().ok_or("wavesRow")?,
            p69: P69::default(),
            wrote: false,
            import_gate: false,
            _p69_live: None,
        };
        w.set_rules(&base["rules"])?;
        w.hold_day()?;
        w.set_p69(&base["p69"])?;
        Ok(w)
    }

    pub fn params(&self) -> Params {
        Params::new(self.rules.clone())
    }

    pub fn block(&self) -> Block {
        Block { height: self.height, time_ms: self.now }
    }

    /// The app tree's root.
    pub fn root(&self) -> String {
        hex(&self.s.roots().0)
    }

    /// The state as the code under test reads it, the stand-ins over the
    /// app tree.
    pub fn view(&self) -> Layered<'_> {
        Layered { s: &self.s, extra: &self.extra }
    }

    /// Runs `f` over the state as a transaction or a unit does: its writes
    /// land in the app tree when it succeeds, and are dropped when it fails.
    pub fn apply<T>(
        &mut self,
        f: impl FnOnce(&mut dyn StateWrite) -> Result<T, Fail>,
    ) -> Result<Result<T, Fail>, String> {
        let (r, diff) = {
            let view = self.view();
            let mut o = Overlay::new(&view);
            let r = f(&mut o);
            (r, o.into_diff())
        };
        self.wrote = r.is_ok() && !diff.is_empty();
        if r.is_ok() {
            self.s.apply(&diff).map_err(|e| format!("{e:?}"))?;
        }
        Ok(r)
    }

    /// Day `self.day`'s leaves held, with the TdhDay record `cap(p)` reads,
    /// beside every day held before; a leaf changed later holds the day anew.
    fn hold_day(&mut self) -> Result<(), String> {
        let mut leaves = self.leaves.clone();
        leaves.sort_by_key(|l| l.wallet);
        self.days.insert(self.day, leaves);
        self.lists = HeldLists::new();
        for (day, leaves) in &self.days {
            let (wallet_root, changes_root) =
                self.lists.insert(*day, leaves.clone(), vec![]).map_err(|e| format!("{e:?}"))?;
            let rec = TdhDay { wallet_root, wallet_count: leaves.len() as u32, changes_root, ..TdhDay::default() };
            let key = keys::tdh_day(*day);
            let mut one = State::new();
            typed::put(&mut one, &key, &rec).map_err(|e| format!("{e:?}"))?;
            let value = one.get(&key).map_err(|e| format!("{e:?}"))?.ok_or("TdhDay")?;
            self.extra.insert(key, value);
        }
        Ok(())
    }

    /// Writes `[family, key, value or null]`, as the vectors' state changes
    /// give them.
    pub fn write(&mut self, writes: &Json) -> Result<(), String> {
        for wr in writes.as_array().map(Vec::as_slice).unwrap_or(&[]) {
            let key = bytes(&wr[1])?;
            match &wr[2] {
                Json::Null => self.s.delete(&key).map_err(|e| format!("{e:?}"))?,
                v => self.s.set(&key, bytes(v)?).map_err(|e| format!("{e:?}"))?,
            }
        }
        Ok(())
    }

    /// The rules' values the vectors set, by key name.
    pub fn set_rules(&mut self, set: &Json) -> Result<(), String> {
        let Some(o) = set.as_object() else { return Ok(()) };
        let mut params: Vec<(u16, Vec<u8>)> = Vec::new();
        for (name, v) in o {
            // A hash the vectors name registers the key: the gate it opens is
            // `import_gate`'s, the value the import's own.
            if name == "importFileHash" {
                let hash = b32(v)?;
                self.import_gate = hash != [0; 32];
                self.rules.import_file_hash = hash;
                continue;
            }
            let k = (0..=0x0FFFu16)
                .find(|k| key_name_type(*k).is_some_and(|(n, _)| n == *name))
                .ok_or_else(|| format!("no key {name}"))?;
            let w = key_name_type(k).ok_or("a key")?.1.width();
            let x = u(v)?;
            if w < 8 && x >> (8 * w) != 0 {
                return Err(format!("{name} {x} is wider than its key"));
            }
            params.push((k, x.to_be_bytes()[8 - w..].to_vec()));
        }
        params.sort();
        self.rules.apply_params(&params).map_err(|e| format!("{set}: {e:?}"))
    }

    /// P69's answers, replacing all the ones before: the injected records
    /// and queues, and a stand-in SignerChange for each identity named.
    pub fn set_p69(&mut self, j: &Json) -> Result<(), String> {
        self._p69_live = None;
        self.extra.retain(|k, _| !k.starts_with(&SIGNER_CHANGE));
        self.p69 = P69::of(j)?;
        if !self.p69.defined {
            return Ok(());
        }
        let records: Vec<(B32, SignerRead)> = self
            .p69
            .named()
            .into_iter()
            .map(|p| {
                let factor = self.p69.factor.get(&p).copied().unwrap_or(signer::FULL);
                let unread_mask = self.p69.unread.get(&p).copied().unwrap_or(0);
                (p, SignerRead { factor, unread_mask })
            })
            .collect();
        for (p, _) in &records {
            self.extra.insert(signer::injected::key(p), [&SIGNER_CHANGE[..], &[0, 1]].concat());
        }
        let guard = signer::inject(&records);
        let (head, tail) = self.p69.group_queue;
        signer::injected::set_queues(&guard, self.p69.day_queue.first().copied(), head, tail);
        self._p69_live = Some(guard);
        Ok(())
    }

    /// The records of the pTDH families, `[family, key, value]` ascending.
    pub fn ptdh_records(&self) -> Result<Vec<(String, String, String)>, String> {
        let mut out = Vec::new();
        for (k, v) in self.s.entries().map_err(|e| format!("{e:?}"))? {
            if matches!(keys::family_of(&k), Some(0x0810..=0x081E)) {
                out.push((named(&k).0, hex(&k), hex(&v)));
            }
        }
        Ok(out)
    }
}

/// The fields each of the core's step kinds carries; one it doesn't know
/// fails the step, so a new pin is never passed over.
fn known(op: &str) -> Option<&'static [&'static str]> {
    Some(match op {
        "DAY" => &["op", "day", "now", "writes", "root"],
        "STATE" => &["op", "why", "writes", "root"],
        "LEAF" => &["op", "wallet", "cid", "walletTDH", "identityTDH", "walletCount"],
        "TIME" => &["op", "now"],
        "ORDER" => &["op", "voteScanFirst"],
        "WAVES_ROW" => &["op", "inForce"],
        "P69" => &["op", "defined", "factor", "unreadMask", "dayQueue", "groupQueue"],
        "RULES" => &["op", "set"],
        "ACTIVATE" => &["op", "day", "writes", "root"],
        _ => return None,
    })
}

/// One step, run and compared.
fn step(w: &mut World, st: &Json) -> Result<(), String> {
    let op = s(&st["op"])?;
    if let Some(fields) = known(op) {
        if let Some(k) = st.as_object().ok_or("a step")?.keys().find(|k| !fields.contains(&k.as_str())) {
            return Err(format!("a field this replay doesn't compare: {k}"));
        }
    }
    let done = match op {
        "DAY" => {
            w.write(&st["writes"])?;
            w.day = u(&st["day"])? as u32;
            w.now = u(&st["now"])?;
            w.hold_day()?;
            true
        }
        "LEAF" => {
            let wallet = addr(&st["wallet"])?;
            let leaf = TdhLeaf {
                wallet,
                cid: b32(&st["cid"])?,
                wallet_tdh: u(&st["walletTDH"])?,
                identity_tdh: u(&st["identityTDH"])?,
                wallet_count: u(&st["walletCount"])? as u8,
            };
            w.leaves.retain(|l| l.wallet != wallet);
            w.leaves.push(leaf);
            w.hold_day()?;
            true
        }
        "TIME" => {
            w.now = u(&st["now"])?;
            true
        }
        "RULES" => {
            w.set_rules(&st["set"])?;
            true
        }
        "P69" => {
            w.set_p69(st)?;
            true
        }
        "WAVES_ROW" => {
            w.waves_row = st["inForce"].as_bool().ok_or("inForce")?;
            true
        }
        "STATE" => {
            w.write(&st["writes"])?;
            // A change that moves Meta's day moves the day cap(p) reads,
            // whose leaves stay the log's.
            let day = typed::get::<Meta, _>(&w.view(), &keys::meta()).map_err(|e| format!("{e:?}"))?.tdh_cycle_current;
            if day != 0 && day != w.day {
                w.day = day;
                w.hold_day()?;
            }
            true
        }
        // A check: whether the vote scan's units run before the grant
        // scan's in the block (section 8, past the grant scan's bound).
        "ORDER" => {
            let want = st["voteScanFirst"].as_bool().ok_or("voteScanFirst")?;
            let got = crate::ptdh::scan::votes_first(&w.view(), &w.rules).map_err(|e| format!("{e:?}"))?;
            if got != want {
                return Err(format!("the vote scan first: {got}, want {want}"));
            }
            true
        }
        // The pTDH row's activation, at its entry's slot: what it writes.
        "ACTIVATE" => {
            if u(&st["day"])? as u32 != w.day {
                return Err(format!("activation on day {}, the log's is {}", st["day"], w.day));
            }
            w.apply(|s| crate::ptdh::scan::activate_row(s).map_err(Fail::from))?.map_err(|e| format!("{e:?}"))?;
            for wr in st["writes"].as_array().ok_or("writes")? {
                let key = bytes(&wr[1])?;
                let got = w.s.get(&key).map_err(|e| format!("{e:?}"))?.map(|v| hex(&v));
                if got.as_deref() != wr[2].as_str() {
                    return Err(format!("{} holds {got:?}, want {}", s(&wr[0])?, wr[2]));
                }
            }
            true
        }
        // What a step shows for a reader; the steps around it pin it.
        "NOTE" => true,
        _ => tx::step(w, st)? || votes::step(w, st)? || scans::step(w, st)?,
    };
    if !done {
        return Err(format!("no replay for {op}"));
    }
    if let Some(root) = st.get("root").and_then(Json::as_str) {
        let got = w.root();
        if got != root {
            return Err(format!("root {got}, want {root}"));
        }
    }
    Ok(())
}

/// Every log of `j`, each with the object whose start it runs from and the
/// object that holds it (`format.replayFrom`).
fn logs<'a>(j: &'a Json, base: Option<&'a Json>, path: String, out: &mut Vec<(String, &'a Json, &'a Json)>) {
    match j {
        Json::Object(o) => {
            let base = if o.contains_key("start") { Some(j) } else { base };
            if let (Some(b), Some(Json::Array(_))) = (base, o.get("log")) {
                out.push((path.clone(), b, j));
            }
            for (k, v) in o {
                if k != "log" && k != "start" {
                    logs(v, base, format!("{path}.{k}"), out);
                }
            }
        }
        Json::Array(a) => {
            for (i, v) in a.iter().enumerate() {
                logs(v, base, format!("{path}[{i}]"), out);
            }
        }
        _ => {}
    }
}

/// One log from its start: a signer row's steps 5 and 9 first, then each
/// step, then the object's root and its pTDH records at the end where it
/// gives them. A row that steps 5 or 9 refuse holds no step, so its result
/// is that refusal, compared here.
fn run(base: &Json, holder: &Json) -> Result<(), String> {
    let mut w = World::new(base)?;
    let log = holder["log"].as_array().ok_or("no log")?;
    if let Some(want) = holder.get("steps5and9") {
        let want = result_of(want)?;
        let got = tx::steps_5_and_9(&w, holder)?;
        if got != want {
            return Err(format!("steps 5 and 9 {got:?}, want {want:?}"));
        }
        if want != (0, 0) && (!log.is_empty() || result_of(&holder["result"])? != want) {
            return Err(format!("a row refused at steps 5 and 9 with steps or another result: {}", holder["result"]));
        }
        if want == (0, 0) && log.is_empty() {
            return Err("a row steps 5 and 9 pass with an empty log".into());
        }
    } else if log.is_empty() && holder.get("steps5to9").is_none() {
        return Err("an empty log".into());
    }
    for (i, st) in log.iter().enumerate() {
        step(&mut w, st).map_err(|e| format!("step {i} {}: {e}", st["op"]))?;
    }
    // A step-9 order row: its log sets the state, then steps 5 to 9 judge.
    if let Some(want) = holder.get("steps5to9") {
        let want = result_of(want)?;
        let got = tx::steps_5_to_9(&w, holder)?;
        if got != want {
            return Err(format!("steps 5 to 9 {got:?}, want {want:?}"));
        }
    }
    if let Some(root) = holder.get("root").and_then(Json::as_str) {
        let got = w.root();
        if got != root {
            return Err(format!("the log's root {got}, want {root}"));
        }
    }
    if let Some(after) = holder.get("after").and_then(Json::as_array) {
        let want: Vec<(String, String, String)> = after
            .iter()
            .map(|r| Ok((s(&r[0])?.to_string(), s(&r[1])?.to_string(), s(&r[2])?.to_string())))
            .collect::<Result<_, String>>()?;
        let got = w.ptdh_records()?;
        if got != want {
            let missing: Vec<_> = want.iter().filter(|r| !got.contains(r)).take(3).collect();
            let extra: Vec<_> = got.iter().filter(|r| !want.contains(r)).take(3).collect();
            return Err(format!("the pTDH records after: missing {missing:?}, not wanted {extra:?}"));
        }
    }
    Ok(())
}

/// Replays every log of `section`, and fails with each log that differs.
fn replay(section: &str) {
    let mut all = Vec::new();
    logs(&file()[section], None, section.to_string(), &mut all);
    assert!(!all.is_empty(), "{section} holds no log");
    let failed: Vec<String> =
        all.iter().filter_map(|(path, base, holder)| run(base, holder).err().map(|e| format!("{path}: {e}"))).collect();
    assert!(failed.is_empty(), "{} of {} logs differ:\n{}", failed.len(), all.len(), failed.join("\n"));
}

/// `ptdhRegistry.families`: each pTDH family's id, name and key and value
/// layouts as chain-state registers them.
#[test]
fn the_families() {
    for f in file()["ptdhRegistry"]["families"].as_array().unwrap() {
        let id = u16::from_str_radix(&s(&f["family"]).unwrap()[2..], 16).unwrap();
        let d = records::family(id).unwrap();
        assert_eq!(d.name, s(&f["name"]).unwrap(), "0x{id:04X}");
        let fields = |j: &Json| -> Vec<(String, String)> {
            j.as_array()
                .unwrap()
                .iter()
                .map(|p| (s(&p[0]).unwrap().to_string(), s(&p[1]).unwrap().to_string()))
                .collect()
        };
        let of = |fs: &chain_tx::schema::Fields| -> Vec<(String, String)> {
            fs.iter().map(|(n, t)| (n.to_string(), records::type_name(t))).collect()
        };
        assert_eq!(of(d.key_fields()), fields(&f["key"]), "{} key", d.name);
        assert_eq!(of(d.value_fields()), fields(&f["value"]), "{} value", d.name);
    }
}

#[test]
fn the_logs_number_what_the_reference_runs() {
    let mut all = Vec::new();
    logs(file(), None, String::new(), &mut all);
    assert_eq!(all.len(), 258);
}

#[test]
fn ptdh_lists() {
    replay("ptdhLists");
}

#[test]
fn ptdh_caps() {
    replay("ptdhCaps");
}

#[test]
fn ptdh_photographers() {
    replay("ptdhPhotographers");
}

#[test]
fn ptdh_timing() {
    replay("ptdhTiming");
}

#[test]
fn ptdh_cuts() {
    replay("ptdhCuts");
}

#[test]
fn ptdh_lent_cut() {
    replay("ptdhLentCut");
}

#[test]
fn ptdh_rate() {
    replay("ptdhRate");
}

#[test]
fn ptdh_wallets() {
    replay("ptdhWallets");
}

#[test]
fn ptdh_factor() {
    replay("ptdhFactor");
}

#[test]
fn ptdh_codes() {
    replay("ptdhCodes");
}

#[test]
fn ptdh_signers() {
    replay("ptdhSigners");
}
