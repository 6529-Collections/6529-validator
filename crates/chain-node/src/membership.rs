//! The 6529 chain's identity switch as the daily TDH reads it (P26 §6.0,
//! tdh-v1.5; CHAIN-SPEC 1.14; INTERFACES 9). Non-consensus: what this node
//! gives its own two TDH programs as each day's consolidation source.
//!
//! - [`Switch`]: day C, the UTC day of the schedule entry that first sets a
//!   non-zero `importFileHash`, and the identities file's `tdhDay` and
//!   `freezeBlock` (B_T). The schedule alone decides whether there is a
//!   switch and its day C. `tdhDay` and B_T come from the verified file's
//!   header when this release carries that first file; else from chain
//!   state once the import has written them (`IdentitySwitch`, P61 1.14),
//!   which the engine reads from its finalized state after each
//!   finalization ([`Keeper::after_commit`]), so a node started from a
//!   state snapshot agrees. A kept copy counts only when its day C and file
//!   hash are the schedule's. With neither, the days from C wait. Never a
//!   constant.
//! - [`Keeper`]: the membership at each day's record height. Block by block
//!   as the engine commits finalized blocks, before it commits the first
//!   block of a UTC day under native membership, it reads every
//!   AddressBinding of the state the block runs on (its parent's: the
//!   height `MembershipDay[N]` names) and, after checking it against the
//!   record the block writes (its height, its wallet count), keeps it in
//!   `<dir>/<N>.json`. A first block that writes no record (the import had
//!   not completed) is kept as "no record". The engine's own state moves on
//!   past that height within minutes; the files are what TDH reads later.
//! - [`Days::source_of`]: day N's source. N below C, whatever the file's
//!   `tdhDay`, and C itself when `tdhDay` is C or later: the events up to
//!   B_N, tdh-v1.4. N = C after `tdhDay`: the events up to B_T only. N
//!   after C: the membership kept for N,
//!   or the events up to B_T when N's first block wrote no record; not yet
//!   when this node hasn't committed N's first block (or never did: a node
//!   that started from a later checkpoint fetches the chain's lists of that
//!   day instead, as for any day it can't compute).
//!
//! Nothing here fails a block or a finalization: a fault is logged, and the
//! day waits.

#[cfg(any(test, feature = "test-utils"))]
pub mod notices;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use chain_exec::import::ImportPlan;
use chain_exec::typed::{self, AddressBinding};
use chain_state::keys;
use chain_state::records;
use chain_state::state::{Diff, Overlay, State, StateScan, StateView};
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;
use serde_json::{json, Value};
use tdh_core::consolidation::Source;
use tdh_core::types::Address;

/// The identity switch's days, as a release's schedule and identities file
/// give them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Switch {
    /// Day C: the UTC day the import starts in.
    pub day_c: u32,
    /// The TDH day whose clusters the file's wallet lists equal.
    pub tdh_day: u32,
    /// B_T, that day's cutoff block.
    pub freeze_block: u64,
}

impl Switch {
    /// The switch of `sched` with the release's verified `plan`: `None` when
    /// no entry sets a non-zero `importFileHash` (then every day is
    /// tdh-v1.4's). `Err` when an entry sets one and the plan is missing or
    /// another file's, which the start check refuses anyway.
    pub fn of(sched: &Schedule, plan: Option<&ImportPlan>) -> Result<Option<Switch>, String> {
        // The FIRST entry that sets a non-zero hash: a later identity import
        // (a correction) never moves day C, and its file's header isn't the
        // switch's. The start check now checks the latest hash, so a release
        // may carry only the later file: then the plan doesn't match, and
        // the switch comes from chain state alone.
        let Some(first) =
            sched.entries().iter().find(|e| crate::release_schedule::import_hash_of(e).is_some_and(|h| h != [0; 32]))
        else {
            return Ok(None);
        };
        let hash = crate::release_schedule::import_hash_of(first).unwrap_or([0; 32]);
        let plan = plan
            .filter(|p| p.file_hash() == hash)
            .ok_or("the schedule's first importFileHash has no identities file in this release")?;
        let day = sched.cycle_day(first.activation_slot).ok_or("the import's activation slot has no day")?;
        let day_c = u32::try_from(day).map_err(|_| "day C past 2^32")?;
        let h = &plan.file().header;
        Ok(Some(Switch { day_c, tdh_day: h.tdh_day, freeze_block: h.freeze_block }))
    }

    /// The switch as chain state holds it, with the identities file's hash:
    /// `IdentitySwitch`, which the identity import writes once, in the block
    /// that starts it. `None` before.
    pub fn in_state<V: StateView + ?Sized>(view: &V) -> Result<Option<(Switch, B32)>, String> {
        let k = keys::identity_switch();
        if !records::exists(view, &k).map_err(|e| format!("{e:?}"))? {
            return Ok(None);
        }
        let r = typed::get::<typed::IdentitySwitch, _>(view, &k).map_err(|e| format!("{e:?}"))?;
        Ok(Some((Switch { day_c: r.day_c, tdh_day: r.tdh_day, freeze_block: r.freeze_block }, r.file_hash)))
    }

    fn to_json(self, file_hash: &B32) -> Value {
        json!({ "dayC": self.day_c, "tdhDay": self.tdh_day, "freezeBlock": self.freeze_block,
                "fileHash": hex(file_hash) })
    }

    /// A kept switch and its file hash; `None` for anything else, an older
    /// copy without the hash among them (the next finalization writes it
    /// again).
    fn of_json(v: &Value) -> Option<(Switch, B32)> {
        let s = Switch {
            day_c: u32::try_from(v.get("dayC")?.as_u64()?).ok()?,
            tdh_day: u32::try_from(v.get("tdhDay")?.as_u64()?).ok()?,
            freeze_block: v.get("freezeBlock")?.as_u64()?,
        };
        Some((s, unhex::<32>(v.get("fileHash")?.as_str()?)?))
    }
}

/// A day's membership as this node kept it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kept {
    /// `MembershipDay[N]`'s height and log, and every principal's wallets
    /// bound at that height, each list ascending, the lists ascending by
    /// their lowest wallet: the chain's membership as P61 1.14 and the
    /// chain-spec reference's `rv6.tdhBoundary` give it. A principal with
    /// one wallet is listed; to TDH it is alone, as an unbound wallet is.
    Recorded { height: u64, head: B32, changes: u64, wallets: u32, identities: Vec<Vec<[u8; 20]>> },
    /// The day's first block wrote no record: the import had not completed.
    NoRecord,
}

/// The days a keeper's folder holds: the newest day's and the 30 before it.
pub const KEEP_DAYS: u32 = 30;

/// Keeps each day's membership in a folder of its own, one file a day.
#[derive(Clone, Debug)]
pub struct Keeper {
    pub(crate) dir: PathBuf,
    pub(crate) grants: crate::grant_views::GrantViews,
    /// The switch last written to `switch.json`, with its file hash, so
    /// each finalization writes only a change.
    written: std::sync::Arc<std::sync::Mutex<Option<(Switch, B32)>>>,
}

/// The days a block crosses: those after its parent's day, through its own.
fn crossed(sched: &Schedule, parent_slot: u64, slot: u64) -> Vec<u32> {
    let day = |s: u64| sched.cycle_day(s).and_then(|d| u32::try_from(d).ok());
    match (day(parent_slot), day(slot)) {
        (Some(p), Some(b)) if b > p => (p + 1..=b).collect(),
        _ => Vec::new(),
    }
}

/// Every wallet bound in `state` with its principal, ascending by wallet.
pub fn bindings(state: &State) -> Result<Vec<([u8; 20], B32)>, String> {
    let prefix = keys::family::ADDRESS_BINDING.to_be_bytes();
    let mut out = Vec::new();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = state.range(&prefix, after.as_deref(), 4096).map_err(|e| format!("{e:?}"))?;
        let Some((last, _)) = page.last() else { break };
        after = Some(last.clone());
        for (k, _) in &page {
            let w: [u8; 20] =
                k.get(2..).and_then(|b| b.try_into().ok()).ok_or("an AddressBinding key of another length")?;
            let b = typed::get::<AddressBinding, _>(state, k).map_err(|e| format!("{e:?}"))?;
            out.push((w, b.principal_id));
        }
    }
    Ok(out)
}

/// Every principal's wallets among `bound`, each list ascending, the
/// list ascending by lowest wallet.
pub fn identities(bound: &[([u8; 20], B32)]) -> Vec<Vec<[u8; 20]>> {
    let mut by: BTreeMap<B32, Vec<[u8; 20]>> = BTreeMap::new();
    for (w, p) in bound {
        by.entry(*p).or_default().push(*w);
    }
    let mut list: Vec<Vec<[u8; 20]>> = by
        .into_values()
        .map(|mut ws| {
            ws.sort_unstable();
            ws
        })
        .collect();
    list.sort_unstable();
    list
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 + 2 * b.len());
    s.push_str("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s = s.strip_prefix("0x")?;
    if s.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

impl Kept {
    fn to_json(&self, day: u32) -> Value {
        match self {
            Kept::NoRecord => json!({ "day": day, "record": false }),
            Kept::Recorded { height, head, changes, wallets, identities } => {
                let ids: Vec<Vec<String>> = identities.iter().map(|id| id.iter().map(|w| hex(w)).collect()).collect();
                json!({ "day": day, "record": true, "height": height, "head": hex(head), "changes": changes,
                        "wallets": wallets, "identities": ids })
            }
        }
    }

    fn of_json(v: &Value, day: u32) -> Option<Kept> {
        if v.get("day")?.as_u64()? != u64::from(day) {
            return None;
        }
        if !v.get("record")?.as_bool()? {
            return Some(Kept::NoRecord);
        }
        let ids = v.get("identities")?.as_array()?;
        let mut identities = Vec::with_capacity(ids.len());
        for id in ids {
            let ws: Option<Vec<[u8; 20]>> = id.as_array()?.iter().map(|w| unhex::<20>(w.as_str()?)).collect();
            identities.push(ws?);
        }
        Some(Kept::Recorded {
            height: v.get("height")?.as_u64()?,
            head: unhex::<32>(v.get("head")?.as_str()?)?,
            changes: v.get("changes")?.as_u64()?,
            wallets: u32::try_from(v.get("wallets")?.as_u64()?).ok()?,
            identities,
        })
    }
}

impl Keeper {
    /// A keeper whose files are in `dir` (made when first written).
    pub fn new(dir: impl Into<PathBuf>) -> Keeper {
        Keeper { dir: dir.into(), written: Default::default(), grants: Default::default() }
    }

    /// Give the daily roster reader the same finalized states as the chain.
    pub fn with_grants(mut self, grants: crate::grant_views::GrantViews) -> Self {
        self.grants = grants;
        self
    }

    fn path(&self, day: u32) -> PathBuf {
        self.dir.join(format!("{day}.json"))
    }

    fn switch_path(&self) -> PathBuf {
        self.dir.join("switch.json")
    }

    /// The switch the engine last read from its finalized state, with its
    /// identities file's hash, if any.
    pub fn kept_switch(&self) -> Option<(Switch, B32)> {
        let text = std::fs::read_to_string(self.switch_path()).ok()?;
        Switch::of_json(&serde_json::from_str(&text).ok()?)
    }

    /// The switch the engine last read from its finalized state, if any.
    pub fn switch(&self) -> Option<Switch> {
        self.kept_switch().map(|(s, _)| s)
    }

    /// After the engine commits a finalization: `switch.json` made to match
    /// `state`, the finalized state. The record written when it changed;
    /// the file removed while the state has no record, so a copy left from
    /// before (another chain's, an old store's) never outlives a
    /// finalization. Returns the record. One read a finalization.
    pub fn after_commit(&self, state: &State) -> Result<Option<Switch>, String> {
        let mut written = self.written.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(rec) = Switch::in_state(state)? else {
            *written = None;
            let path = self.switch_path();
            if path.exists() {
                std::fs::remove_file(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            }
            return Ok(None);
        };
        if *written != Some(rec) || self.kept_switch() != Some(rec) {
            std::fs::create_dir_all(&self.dir).map_err(|e| format!("{}: {e}", self.dir.display()))?;
            let tmp = self.dir.join("switch.json.tmp");
            let text = rec.0.to_json(&rec.1).to_string();
            std::fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
            std::fs::rename(&tmp, self.switch_path()).map_err(|e| format!("{}: {e}", self.switch_path().display()))?;
            *written = Some(rec);
        }
        Ok(Some(rec.0))
    }

    /// Day `day`'s membership, when kept.
    pub fn get(&self, day: u32) -> Option<Kept> {
        let text = std::fs::read_to_string(self.path(day)).ok()?;
        Kept::of_json(&serde_json::from_str(&text).ok()?, day)
    }

    /// Keeps day `day`'s membership, written whole or not at all; the
    /// engine's [`Keeper::before_commit`] calls it.
    pub fn put(&self, day: u32, kept: &Kept) -> Result<(), String> {
        std::fs::create_dir_all(&self.dir).map_err(|e| format!("{}: {e}", self.dir.display()))?;
        let tmp = self.dir.join(format!("{day}.json.tmp"));
        let text = serde_json::to_string(&kept.to_json(day)).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, self.path(day)).map_err(|e| format!("{}: {e}", self.path(day).display()))?;
        self.prune(day);
        Ok(())
    }

    /// Drops the days more than [`KEEP_DAYS`] before `day`: no TDH day that
    /// old is worked out again. Best effort; a file that stays is harmless.
    fn prune(&self, day: u32) {
        let Some(oldest) = day.checked_sub(KEEP_DAYS) else { return };
        let Ok(dir) = std::fs::read_dir(&self.dir) else { return };
        for e in dir.flatten() {
            let name = e.file_name();
            let kept_day = name
                .to_str()
                .and_then(|n| n.strip_suffix(".json").or_else(|| n.strip_suffix(".grantproof")))
                .and_then(|d| d.parse::<u32>().ok());
            if kept_day.is_some_and(|d| d < oldest) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }

    /// Before the engine commits the finalized block at `slot` and `height`
    /// on `state`, its parent's (at `parent_slot`), with the block's `diff`:
    /// when the block is the first of one or more UTC days under native
    /// membership, keeps each crossed day's membership. Returns the days
    /// kept. `Err` names what went wrong; nothing is kept for that day then.
    pub fn before_commit(
        &self,
        sched: &Schedule,
        state: &State,
        parent_slot: u64,
        slot: u64,
        height: u64,
        diff: &Diff,
    ) -> Result<Vec<u32>, String> {
        let days = crossed(sched, parent_slot, slot);
        if days.is_empty() || !sched.rules_at(slot).is_some_and(|r| r.native_membership()) {
            return Ok(Vec::new());
        }
        let mut after = Overlay::new(state);
        after.absorb(diff.clone());
        let mut bound: Option<Vec<([u8; 20], B32)>> = None;
        for &day in &days {
            let kept = match chain_exec::membership_day::record(&after, day).map_err(|e| format!("{e:?}"))? {
                None => Kept::NoRecord,
                Some(rec) => {
                    if bound.is_none() {
                        bound = Some(bindings(state)?);
                    }
                    let all = bound.as_deref().unwrap_or_default();
                    if Some(rec.height) != height.checked_sub(1) {
                        return Err(format!(
                            "MembershipDay[{day}] names height {}, and the block's parent is at {}",
                            rec.height,
                            height.saturating_sub(1)
                        ));
                    }
                    if u64::try_from(all.len()).ok() != Some(u64::from(rec.wallets)) {
                        return Err(format!(
                            "MembershipDay[{day}] counts {} wallets, and the state at height {} binds {}",
                            rec.wallets,
                            rec.height,
                            all.len()
                        ));
                    }
                    Kept::Recorded {
                        height: rec.height,
                        head: rec.head,
                        changes: rec.changes,
                        wallets: rec.wallets,
                        identities: identities(all),
                    }
                }
            };
            self.put(day, &kept)?;
        }
        Ok(days)
    }
}

/// Each TDH day's consolidation source on this node.
#[derive(Clone, Debug)]
pub struct Days {
    plan: Plan,
    keeper: Keeper,
    /// The schedule's first non-zero `importFileHash`: a kept switch counts
    /// only when it carries this hash ([`Days::with_import_hash`]).
    import_hash: Option<B32>,
}

/// What a node knows of the switch.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Plan {
    /// No entry sets a non-zero `importFileHash`: tdh-v1.4 every day.
    None,
    /// Day C, `tdhDay` and B_T.
    Known(Switch),
    /// Day C from the schedule, and no identities file read (refused,
    /// missing, or a chain whose genesis didn't check): tdhDay and B_T come
    /// from the kept copy of the chain's record when it matches, else the
    /// days from C wait.
    DayOnly { day_c: u32, why: String },
}

/// The first entry of a schedule's entries that sets a non-zero
/// `importFileHash`: its UTC day (day C) and the hash. For a node that has
/// the release's schedule but no checked genesis or identities file, and
/// for the hash a kept switch must carry.
pub fn first_import(entries: &[chain_tx::schedule::Entry]) -> Option<(u32, B32)> {
    let (first, hash) = entries
        .iter()
        .find_map(|e| crate::release_schedule::import_hash_of(e).filter(|h| *h != [0; 32]).map(|h| (e, h)))?;
    Some((u32::try_from(first.activation_time_ms / chain_tx::rules::DAY_MS).ok()?, hash))
}

/// Day C from a schedule's entries alone ([`first_import`]).
pub fn day_c_of(entries: &[chain_tx::schedule::Entry]) -> Option<u32> {
    first_import(entries).map(|(day, _)| day)
}

impl Days {
    /// The days of `switch` (none: every day is tdh-v1.4's), the kept
    /// membership in `keeper`.
    pub fn new(switch: Option<Switch>, keeper: Keeper) -> Days {
        Days { plan: switch.map_or(Plan::None, Plan::Known), keeper, import_hash: None }
    }

    /// Day C known from the schedule, the identities file not read (`why`):
    /// the days before C are tdh-v1.4's, as for every node ([`Days::source_of`]),
    /// day C waits for B_T, and a later day takes the kept membership or
    /// waits. Never tdh-v1.4 from day C on: a wrong root is worse than a day
    /// not signed.
    pub fn without_file(day_c: u32, why: impl Into<String>, keeper: Keeper) -> Days {
        Days { plan: Plan::DayOnly { day_c, why: why.into() }, keeper, import_hash: None }
    }

    /// The schedule's first non-zero `importFileHash`. A kept switch counts
    /// only when it carries this hash and the schedule's day C; without one
    /// set, no kept switch counts.
    #[must_use]
    pub fn with_import_hash(self, hash: B32) -> Days {
        Days { import_hash: Some(hash), ..self }
    }

    /// The switch, when the schedule has one and its file was read.
    pub fn switch(&self) -> Option<Switch> {
        match self.plan {
            Plan::Known(s) => Some(s),
            _ => None,
        }
    }

    /// Day C, when the schedule has a switch.
    pub fn day_c(&self) -> Option<u32> {
        match &self.plan {
            Plan::None => None,
            Plan::Known(s) => Some(s.day_c),
            Plan::DayOnly { day_c, .. } => Some(*day_c),
        }
    }

    /// The first TDH day whose rule is tdh-v1.5 (P26 §6.0, §10): the first
    /// day whose source, as [`Days::source_of`] gives it, isn't the events up
    /// to the day's own cutoff B_N (a day that waits counts: it never takes
    /// them). Day C, whatever the gap after `tdhDay`; day C + 1 when `tdhDay`
    /// is C or later. `None` with no switch. No day
    /// from it on groups by the events up to B_N, so a day this node
    /// computed from it on under another rule was computed by a release
    /// whose schedule had no switch: 0.28.0 sets it aside and computes it
    /// again (`OwnDays::set_rule_from`, the node's `stale_rule`).
    pub fn v15_from(&self) -> Option<u32> {
        let (day_c, tdh_day) = match &self.plan {
            Plan::None => return None,
            Plan::Known(s) => (s.day_c, Some(s.tdh_day)),
            Plan::DayOnly { day_c, .. } => (*day_c, self.kept_switch_of(*day_c).map(|(t, _)| t)),
        };
        // No day at or before tdhDay is the switch's, nor, without the
        // file's tdhDay, a day before C; day C + 1 never groups by the
        // events up to B_N.
        let lowest = tdh_day.map_or(day_c, |t| t.min(day_c));
        (lowest..=day_c.saturating_add(1)).find(|d| self.source_of(*d) != Ok(Source::Events))
    }

    /// The kept switch's `tdhDay` and B_T, when it carries day C `day_c`
    /// and the schedule's import hash ([`Days::with_import_hash`]).
    fn kept_switch_of(&self, day_c: u32) -> Option<(u32, u64)> {
        self.keeper
            .kept_switch()
            .filter(|(s, hash)| s.day_c == day_c && self.import_hash == Some(*hash))
            .map(|(s, _)| (s.tdh_day, s.freeze_block))
    }

    /// Day N's consolidation source (INTERFACES 9.2), or why not yet.
    ///
    /// The schedule decides whether there is a switch at all and on which
    /// day C: with no entry that sets an import hash, every day is
    /// tdh-v1.4's, whatever the store folder holds. A release that carries
    /// the first identities file gives tdhDay and B_T from its verified
    /// header (the chain's record holds the same values, written from that
    /// file). A node without the file takes them from the switch kept from
    /// chain state, and only when the copy carries the schedule's day C and
    /// file hash: one that another chain or an old store left behind never
    /// counts. Without either, the days from C wait.
    pub fn source_of(&self, day: u32) -> Result<Source, String> {
        let (day_c, freeze) = match &self.plan {
            Plan::None => return Ok(Source::Events),
            Plan::Known(s) => (s.day_c, Ok((s.tdh_day, s.freeze_block))),
            Plan::DayOnly { day_c, why } => (*day_c, self.kept_switch_of(*day_c).ok_or(why.as_str())),
        };
        let no_file = |why: &str| {
            format!(
                "the identity switch's freeze block for TDH day {day}, from the release's identities file, which \
                 this node didn't read ({why})"
            )
        };
        if day > day_c {
            return match self.keeper.get(day) {
                Some(Kept::Recorded { identities, .. }) => Ok(Source::Membership(
                    identities.into_iter().map(|id| id.into_iter().map(Address).collect()).collect(),
                )),
                Some(Kept::NoRecord) => freeze.map(|(_, b)| Source::EventsThrough(b)).map_err(no_file),
                None => Err(format!(
                    "the 6529 chain's membership for TDH day {day}, which this node keeps once the day's first \
                     block is final"
                )),
            };
        }
        // The new grouping starts at C, never before (P61 1.14, "TDH
        // clusters from the chain"; P26 §6.0): a day after tdhDay and before
        // C groups by the events up to its own B_N, as on 0.27.x. A release
        // whose schedule moved C past tdhDay + 1 (the Friday fallback: tdhDay
        // 20782, C 20784) would otherwise compute 20783 under another rule
        // id than the older releases on the same chain, and split its TDH
        // agreement.
        if day < day_c {
            return Ok(Source::Events);
        }
        match freeze {
            Ok((tdh_day, b)) if day > tdh_day => Ok(Source::EventsThrough(b)),
            Ok(_) => Ok(Source::Events),
            Err(why) => Err(no_file(why)),
        }
    }
}

/// The folder a chain store at `store_dir` keeps its days' membership in.
pub fn dir_beside(store_dir: &Path) -> PathBuf {
    store_dir.join("membership")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_exec::typed::MembershipDay;
    use chain_tx::rules::{Rules, DAY_MS};
    use chain_tx::schedule::Entry;

    const T0: u64 = 1_800_000_000_000 - 1_800_000_000_000 % DAY_MS;

    fn sched(row6: bool) -> Schedule {
        let r1 = Rules::v1([0; 32]);
        let s = Schedule::new(vec![Entry::new(1, r1.params(), 0, T0)], [0; 32]);
        if row6 {
            s.map_rule_sets(|r| r.clone().into_row6_preview())
        } else {
            s
        }
    }

    fn per_day(s: &Schedule) -> u64 {
        DAY_MS / u64::from(s.rules(0).unwrap().slot_ms)
    }

    /// The UTC day of slot `x`.
    fn day_of(s: &Schedule, x: u64) -> u32 {
        u32::try_from(s.cycle_day(x).unwrap()).unwrap()
    }

    fn bind(s: &mut State, w: u8, p: u8) {
        let b = AddressBinding { principal_id: [p; 32], via: 7, cid: [0; 32], bound_cycle: 0, index: 0 };
        typed::put(s, &keys::address_binding(&[w; 20]), &b).unwrap();
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("chain-node-membership-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// The parent's bindings, five wallets of one identity and two lone
    /// ones, and the record of the next day the first block writes.
    fn day_block(day: u32, height: u64, wallets: u32) -> (State, Diff) {
        let mut s = State::new();
        for w in 1..=5 {
            bind(&mut s, w, 0xa0);
        }
        bind(&mut s, 9, 0xb0);
        bind(&mut s, 0xe0, 0xc0);
        let rec = MembershipDay { height: height - 1, head: [4; 32], changes: 7, wallets };
        let mut o = Overlay::new(&s);
        typed::put(&mut o, &keys::membership_day(day), &rec).unwrap();
        // A binding the block itself makes is after the record's height.
        let b = AddressBinding { principal_id: [0xb0; 32], via: 8, cid: [0; 32], bound_cycle: 0, index: 1 };
        typed::put(&mut o, &keys::address_binding(&[0x0a; 20]), &b).unwrap();
        let diff = o.into_diff();
        (s, diff)
    }

    #[test]
    fn the_parents_bindings_are_kept_once_checked_against_the_record() {
        let sc = sched(true);
        let k = Keeper::new(tmp("kept"));
        let x = 3 * per_day(&sc);
        let d = day_of(&sc, x);
        let (s, diff) = day_block(d, 500, 7);
        assert_eq!(k.before_commit(&sc, &s, x - 1, x, 500, &diff).unwrap(), vec![d]);
        let Some(Kept::Recorded { height, wallets, identities, .. }) = k.get(d) else { panic!("kept") };
        assert_eq!((height, wallets), (499, 7));
        // One identity of five wallets; the two lone wallets read alone; the
        // block's own join (0x0a) is not in the day's membership.
        assert_eq!(
            identities,
            vec![vec![[1; 20], [2; 20], [3; 20], [4; 20], [5; 20]], vec![[9; 20]], vec![[0xe0; 20]]]
        );
    }

    #[test]
    fn a_record_that_does_not_match_the_state_is_not_kept() {
        let sc = sched(true);
        let k = Keeper::new(tmp("mismatch"));
        let x = 3 * per_day(&sc);
        let d = day_of(&sc, x);
        let (s, diff) = day_block(d, 500, 8);
        assert!(k.before_commit(&sc, &s, x - 1, x, 500, &diff).is_err());
        assert_eq!(k.get(d), None);
    }

    #[test]
    fn no_record_is_kept_as_such_and_a_block_inside_a_day_keeps_nothing() {
        let sc = sched(true);
        let k = Keeper::new(tmp("none"));
        let s = State::new();
        let x = 4 * per_day(&sc);
        let d = day_of(&sc, x);
        assert_eq!(k.before_commit(&sc, &s, x - 1, x, 9, &Diff::new()).unwrap(), vec![d]);
        assert_eq!(k.get(d), Some(Kept::NoRecord));
        assert!(k.before_commit(&sc, &s, x + 1, x + 2, 10, &Diff::new()).unwrap().is_empty());
        // Without native membership nothing is kept.
        let v1 = sched(false);
        let k1 = Keeper::new(tmp("v1"));
        assert!(k1.before_commit(&v1, &s, x - 1, x, 9, &Diff::new()).unwrap().is_empty());
        assert_eq!(k1.get(d), None);
    }

    #[test]
    fn days_24_25_26_read_the_events_the_freeze_and_the_membership() {
        let dir = tmp("days");
        let k = Keeper::new(&dir);
        let switch = Switch { day_c: 25, tdh_day: 24, freeze_block: 1_000 };
        let days = Days::new(Some(switch), k.clone());
        assert_eq!(days.source_of(24), Ok(Source::Events));
        assert_eq!(days.source_of(25), Ok(Source::EventsThrough(1_000)));
        assert!(days.source_of(26).is_err(), "not kept yet: the day waits");
        let ids = vec![vec![[1; 20], [2; 20], [3; 20], [4; 20], [5; 20]]];
        let rec = Kept::Recorded { height: 77, head: [1; 32], changes: 9, wallets: 6, identities: ids };
        k.put(26, &rec).unwrap();
        let Ok(Source::Membership(m)) = days.source_of(26) else { panic!("membership") };
        assert_eq!(m, vec![(1..=5u8).map(|w| Address([w; 20])).collect::<Vec<_>>()]);
        k.put(27, &Kept::NoRecord).unwrap();
        assert_eq!(days.source_of(27), Ok(Source::EventsThrough(1_000)));
        // No switch: every day is tdh-v1.4's.
        assert_eq!(Days::new(None, k.clone()).source_of(30), Ok(Source::Events));
        // Day C from the schedule and no file: before C tdh-v1.4, day C
        // waits, a kept day after C reads its membership, and a day after C
        // with no record waits for the freeze block.
        let blind = Days::without_file(25, "0x2C27 GENESIS_FILES field 5", k);
        assert_eq!(blind.source_of(24), Ok(Source::Events));
        assert!(blind.source_of(25).is_err());
        assert!(matches!(blind.source_of(26), Ok(Source::Membership(_))));
        assert!(blind.source_of(27).is_err());
        assert!(blind.source_of(28).is_err(), "not kept: waits");
        assert_eq!(blind.day_c(), Some(25));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The first tdh-v1.5 day is the first whose source isn't the events
    /// up to its own cutoff, and every day from it on is one. The new
    /// grouping starts at C, never before: GO (C 20783, tdhDay 20782) gives
    /// 20783; the Friday fallback (C 20784, tdhDay 20782) gives 20784, and
    /// 20783 groups by the events up to its own B_N, as on 0.27.x; tdhDay
    /// at or past C gives C + 1; a node without the file takes day C, or
    /// C + 1 when the kept switch carries the schedule's hash and a tdhDay
    /// at C. None without a switch.
    #[test]
    fn the_first_tdh_v1_5_day_is_day_c() {
        use tdh_core::consolidation::RULE_VERSION_1_5;
        let dir = tmp("v15-from");
        let k = Keeper::new(&dir);
        let v15 = |d: &Days, day: u32| d.source_of(day).map(|s| s.rule_version() == RULE_VERSION_1_5);
        assert_eq!(Days::new(None, k.clone()).v15_from(), None);

        let go = Days::new(Some(Switch { day_c: 20_783, tdh_day: 20_782, freeze_block: 1_000 }), k.clone());
        assert_eq!(go.v15_from(), Some(20_783));
        assert_eq!(go.source_of(20_782), Ok(Source::Events));
        assert_eq!(go.source_of(20_783), Ok(Source::EventsThrough(1_000)));

        let fallback = Days::new(Some(Switch { day_c: 20_784, tdh_day: 20_782, freeze_block: 1_000 }), k.clone());
        assert_eq!(fallback.v15_from(), Some(20_784));
        assert_eq!(fallback.source_of(20_782), Ok(Source::Events));
        assert_eq!(fallback.source_of(20_783), Ok(Source::Events), "between tdhDay and C: as on 0.27.x");
        assert_eq!(fallback.source_of(20_784), Ok(Source::EventsThrough(1_000)));
        assert_eq!(v15(&fallback, 20_784), Ok(true));

        // tdhDay at or past C: day C still groups by the events up to B_N,
        // and the day after it by the switch.
        for tdh_day in [25, 26] {
            let late = Days::new(Some(Switch { day_c: 25, tdh_day, freeze_block: 1_000 }), k.clone());
            assert_eq!(late.v15_from(), Some(26), "tdhDay {tdh_day}");
            assert_eq!(late.source_of(25), Ok(Source::Events));
        }
        k.put(26, &Kept::NoRecord).unwrap();
        let late = Days::new(Some(Switch { day_c: 25, tdh_day: 26, freeze_block: 1_000 }), k.clone());
        assert_eq!(late.source_of(26), Ok(Source::EventsThrough(1_000)));

        // No file: day C, which never groups by the events up to B_N.
        let blind = Days::without_file(25, "no file", k.clone()).with_import_hash([3; 32]);
        assert_eq!(blind.v15_from(), Some(25));
        // A kept switch with the schedule's hash and tdhDay at C: C + 1;
        // with another hash it never counts: day C.
        let mut state = State::new();
        let rec = typed::IdentitySwitch { day_c: 25, tdh_day: 25, freeze_block: 1_000, file_hash: [3; 32] };
        typed::put(&mut state, &keys::identity_switch(), &rec).unwrap();
        k.after_commit(&state).unwrap();
        assert_eq!(blind.v15_from(), Some(26));
        assert_eq!(blind.source_of(25), Ok(Source::Events));
        let foreign = Days::without_file(25, "no file", k).with_import_hash([4; 32]);
        assert_eq!(foreign.v15_from(), Some(25));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The switch chain state holds, read after a finalization, serves a
    /// node without the identities file (started from a state snapshot): it
    /// computes day C and the days after it. A node with the file keeps the
    /// file's header, and a kept copy of another import never counts.
    #[test]
    fn the_switch_in_chain_state_serves_a_node_without_the_file() {
        let dir = tmp("switch");
        let k = Keeper::new(&dir);
        let mut s = State::new();
        assert_eq!(k.after_commit(&s).unwrap(), None);
        let blind = Days::without_file(25, "no file", k.clone()).with_import_hash([3; 32]);
        assert!(blind.source_of(25).is_err(), "no file and no record: day C waits");
        let rec = typed::IdentitySwitch { day_c: 25, tdh_day: 24, freeze_block: 1_000, file_hash: [3; 32] };
        typed::put(&mut s, &keys::identity_switch(), &rec).unwrap();
        let read = Switch { day_c: 25, tdh_day: 24, freeze_block: 1_000 };
        assert_eq!(k.after_commit(&s).unwrap(), Some(read));
        assert_eq!(k.switch(), Some(read));
        assert_eq!(blind.source_of(24), Ok(Source::Events));
        assert_eq!(blind.source_of(25), Ok(Source::EventsThrough(1_000)));
        k.put(26, &Kept::NoRecord).unwrap();
        assert_eq!(blind.source_of(26), Ok(Source::EventsThrough(1_000)));
        // The verified file's header stands where the release carries it,
        // whatever a kept copy says.
        let same_c = Days::new(Some(Switch { day_c: 25, tdh_day: 24, freeze_block: 9 }), k.clone());
        assert_eq!(same_c.source_of(25), Ok(Source::EventsThrough(9)));
        let other = Days::new(Some(Switch { day_c: 30, tdh_day: 29, freeze_block: 9 }), k.clone());
        assert_eq!(other.source_of(25), Ok(Source::Events));
        assert_eq!(other.source_of(30), Ok(Source::EventsThrough(9)));
        // Without the file, a kept copy of another import (same day C, other
        // hash) or with no hash set never counts: day C waits.
        let foreign = Days::without_file(25, "no file", k.clone()).with_import_hash([4; 32]);
        let err = foreign.source_of(25).unwrap_err();
        assert!(err.contains("freeze block"), "{err}");
        let unset = Days::without_file(25, "no file", k.clone());
        assert!(unset.source_of(25).unwrap_err().contains("freeze block"));
        // A finalized state with no record clears the copy.
        assert_eq!(k.after_commit(&State::new()).unwrap(), None);
        assert_eq!(k.switch(), None);
        assert!(!dir.join("switch.json").exists());
        assert!(blind.source_of(25).is_err(), "the copy is gone: day C waits again");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A kept copy written before the file hash was kept reads as none.
    #[test]
    fn a_kept_switch_without_its_file_hash_reads_as_none() {
        let dir = tmp("nohash");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("switch.json"), r#"{"dayC":25,"tdhDay":24,"freezeBlock":1000}"#).unwrap();
        let k = Keeper::new(&dir);
        assert_eq!(k.switch(), None);
        let blind = Days::without_file(25, "no file", k).with_import_hash([3; 32]);
        assert!(blind.source_of(25).unwrap_err().contains("freeze block"));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A store folder that holds a `switch.json` (another chain's, or a
    /// stale one) on a chain whose schedule sets no import hash: every day
    /// stays tdh-v1.4's, and the kept days are never read.
    #[test]
    fn a_planted_switch_file_without_an_import_in_the_schedule_changes_nothing() {
        let dir = tmp("planted");
        let k = Keeper::new(&dir);
        let mut s = State::new();
        let rec = typed::IdentitySwitch { day_c: 25, tdh_day: 24, freeze_block: 1_000, file_hash: [3; 32] };
        typed::put(&mut s, &keys::identity_switch(), &rec).unwrap();
        assert!(k.after_commit(&s).unwrap().is_some());
        assert!(dir.join("switch.json").exists(), "the planted file is there");
        k.put(
            26,
            &Kept::Recorded {
                height: 1,
                head: [0; 32],
                changes: 1,
                wallets: 2,
                identities: vec![vec![[1; 20], [2; 20]]],
            },
        )
        .unwrap();
        let none = Days::new(None, k.clone());
        for day in [20, 24, 25, 26, 27, 40] {
            assert_eq!(none.source_of(day), Ok(Source::Events), "day {day}");
        }
        assert_eq!(none.day_c(), None);
        // The same file under a schedule whose day C is another: ignored,
        // even with its hash.
        let blind = Days::without_file(30, "no file", k).with_import_hash([3; 32]);
        assert_eq!(blind.source_of(26), Ok(Source::Events));
        let err = blind.source_of(30).unwrap_err();
        assert!(err.contains("freeze block"), "day C waits for its own freeze block: {err}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_keeper_keeps_thirty_days_and_day_c_reads_from_the_schedule() {
        let dir = tmp("prune");
        let k = Keeper::new(&dir);
        for d in 100..=140u32 {
            k.put(d, &Kept::NoRecord).unwrap();
        }
        assert_eq!(k.get(109), None);
        assert_eq!(k.get(110), Some(Kept::NoRecord));
        assert_eq!(k.get(140), Some(Kept::NoRecord));
        let _ = std::fs::remove_dir_all(dir);
        // Day C of a schedule's entries: the first that sets a non-zero hash.
        let mut e5 = Entry::new(5, vec![], 0, 20_773 * DAY_MS);
        let mut e6 = Entry::new(6, vec![(chain_exec::import::IMPORT_FILE_HASH, vec![0; 32])], 0, 20_774 * DAY_MS);
        assert_eq!(day_c_of(&[e5.clone(), e6.clone()]), None);
        e6.params[0].1 = vec![9; 32];
        assert_eq!(day_c_of(&[e5.clone(), e6.clone()]), Some(20_774));
        e5.params.push((chain_exec::import::IMPORT_FILE_HASH, vec![0; 32]));
        assert_eq!(day_c_of(&[e5.clone(), e6.clone()]), Some(20_774));
        assert_eq!(first_import(&[e5, e6]), Some((20_774, [9; 32])), "the first non-zero hash and its day");
    }

    /// End to end on the chain's own records: an imported identity of four
    /// wallets, a join and a removal on day C (IDENTITY_JOIN's and
    /// IDENTITY_REMOVE's effects, `membership::bind` and `unbind`), the
    /// record day C + 1's first block writes in slot processing, and a join
    /// in that block itself. Day C + 1 groups by the identity as day C left
    /// it: the joined wallet in, the removed one alone, the next block's
    /// join not yet. A wallet can't be in two identities: AddressBinding is
    /// keyed by wallet.
    #[test]
    fn a_join_and_a_removal_on_day_c_count_from_day_c_plus_1() {
        use chain_exec::membership::{bind, unbind};
        use chain_exec::typed::IdentityImport;
        let sc = sched(true);
        let x = 5 * per_day(&sc);
        let day = day_of(&sc, x);
        let (p, q) = ([0x70; 32], [0x71; 32]);
        let mut s = State::new();
        let done = IdentityImport { file_hash: [7; 32], count: 1, next: 1, start_ms: 0, done_height: 3 };
        typed::put(&mut s, &keys::identity_import(), &done).unwrap();
        for w in [1u8, 2, 3, 4] {
            bind(&mut s, &p, &[w; 20], chain_exec::membership::VIA_IMPORTED, 0, 3, false).unwrap();
        }
        bind(&mut s, &q, &[9; 20], chain_exec::membership::VIA_IMPORTED, 0, 3, false).unwrap();
        // Day C: a fifth wallet joins, the second is removed.
        bind(&mut s, &p, &[5; 20], chain_exec::membership::VIA_JOINED, 0, 40, false).unwrap();
        unbind(&mut s, &p, &[2; 20], &chain_tx::rules::Rules::v1([0; 32])).unwrap();
        // Day C + 1's first block: the record, then its own join.
        let height = 100;
        let mut o = Overlay::new(&s);
        let rec = chain_exec::membership_day::at_day_start(&mut o, &sc, x, day, height).unwrap().expect("a record");
        assert_eq!((rec.height, rec.wallets, rec.changes), (99, 5, 7));
        bind(&mut o, &p, &[6; 20], chain_exec::membership::VIA_JOINED, 0, height, false).unwrap();
        let diff = o.into_diff();
        let k = Keeper::new(tmp("e2e"));
        assert_eq!(k.before_commit(&sc, &s, x - 1, x, height, &diff).unwrap(), vec![day]);
        let Some(Kept::Recorded { identities, wallets, head, .. }) = k.get(day) else { panic!("kept") };
        assert_eq!((wallets, head), (5, rec.head));
        assert_eq!(identities, vec![vec![[1; 20], [3; 20], [4; 20], [5; 20]], vec![[9; 20]]]);
        let days = Days::new(Some(Switch { day_c: day - 1, tdh_day: day - 2, freeze_block: 1 }), k);
        let Ok(Source::Membership(m)) = days.source_of(day) else { panic!("membership") };
        assert_eq!(
            m,
            vec![[1u8, 3, 4, 5].iter().map(|w| Address([*w; 20])).collect::<Vec<_>>(), vec![Address([9; 20])]]
        );
        assert_eq!(days.source_of(day - 1), Ok(Source::EventsThrough(1)), "day C: the freeze");
        // Every wallet once.
        let all = bindings(&s).unwrap();
        let mut ws: Vec<[u8; 20]> = all.iter().map(|(w, _)| *w).collect();
        ws.dedup();
        assert_eq!(ws.len(), all.len());
    }
}
