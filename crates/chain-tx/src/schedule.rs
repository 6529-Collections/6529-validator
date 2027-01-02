//! CHAIN-SPEC 3.3 and 3.4, the rule schedule, as pure functions of its
//! entries:
//!
//! ```text
//! entry            = (uint32 ruleVersion, RuleParams params, uint64 activationSlot,
//!                     uint64 activationTimeMs, bytes32 programIdsRoot)
//! entryLeaf        = H("6529.RuleSchedule.v2", uint32 ruleVersion, bytes32 paramsHash,
//!                      uint64 activationSlot, uint64 activationTimeMs, bytes32 programIdsRoot)
//! ruleScheduleRoot = ROOT("6529.RuleScheduleRoot.v2", [entryLeaf of each entry activated so far])
//! ScheduleFile v1  = uint16 0x4111 || uint16 1 || list<ScheduleEntry>, at most 1,024
//! ListSchedule v1  = uint16 0x4112 || uint16 1 || list<ListScheduleEntry>, at most 1,024
//! ListScheduleEntry = (ScheduleEntry entry, uint64 announcedMs)
//! ```
//!
//! - `Schedule::new` takes the entries in activation order and builds the
//!   rule set in force from each: entry 0's from its params, each later
//!   one's over the set before it. `Schedule::check` lists what breaks 3.3
//!   or 3.4, each reason in the reference's words, with every rule set's
//!   3.2 faults (`Rules::faults`) and 3.4 rule 6 (`switch_faults`).
//!   `Schedule::new_l` is the same for rule set L (appendix A), the
//!   vectors' rule set for [L] text.
//! - The slot clock of 3.4 (`slot_start_ms`, `slot_at_ms`, `epoch`,
//!   `cycle_day`) and the rule set in force at a slot (`rules_at`) assume a
//!   schedule that passed `check`.
//! - The release list's value entries: `take_list` is which entries a node
//!   takes from one verified list, `check_list_entry` one entry's checks,
//!   and `check_list_history_pruned` a new list against the lists verified
//!   before it and the node's release (`check_list_history` with no
//!   release). Each is a pure function of the release's entries and the
//!   lists.
//!
//! What is not here: chain-exec appends an entry to state in the first
//! block at or after its `activationSlot` (2.8) and keeps
//! `ruleScheduleRoot` over the entries activated so far
//! (`Schedule::activated`, `schedule_root`); it judges each block under
//! `rules_at` its slot. The node fetches and verifies the release list
//! (its signature, its sequence, `published`), runs `check_list_history`
//! and `take_list` again whenever its release or its list changes, says
//! what it ignored, and alerts on a list that fails its history.

use std::collections::{BTreeMap, BTreeSet};

use crate::hash::{list_root, Abi, B32, ZERO32};
use crate::ids;
use crate::params::{
    encode_params, params_hash, Param, FEE_RESOURCE_BASE, MAX_FEE_RESOURCE_ID, MAX_PARAMS, MAX_VALUE_BYTES,
    SECTION_CAP_BASE,
};
use crate::rules::{Rules, DAY_MS, SECTIONS};

/// ScheduleFile's and ListSchedule's schema IDs.
pub const SCHEMA_SCHEDULE_FILE: u16 = 0x4111;
pub const SCHEMA_LIST_SCHEDULE: u16 = 0x4112;
/// The most entries either file holds.
pub const MAX_ENTRIES: usize = 1_024;
/// A list entry activates at least this long after it is announced.
pub const LEAD_MS: u64 = 3 * DAY_MS;
/// 3.4 rule 2's fault for an entry 0 off an epoch boundary of its day, or
/// less than an epoch before its day's rosterFixMs, its day's start
/// included: the reference's words.
pub const ENTRY_0_IN_ITS_DAY: &str = "entry 0: at an epoch boundary of its day, an epoch or more before rosterFixMs";

/// One schedule entry. `params_hash` is the entry's own claim; a
/// ScheduleFile, which carries no hash, gets the params' (`Entry::new`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub rule_version: u32,
    pub params: Vec<Param>,
    pub params_hash: B32,
    pub activation_slot: u64,
    pub activation_time_ms: u64,
    pub program_ids_root: B32,
}

impl Entry {
    /// An entry whose `paramsHash` is its params' and whose
    /// `programIdsRoot` is zero.
    pub fn new(rule_version: u32, params: Vec<Param>, activation_slot: u64, activation_time_ms: u64) -> Entry {
        let params_hash = params_hash(&params);
        Entry { rule_version, params, params_hash, activation_slot, activation_time_ms, program_ids_root: ZERO32 }
    }

    /// `entryLeaf`.
    pub fn leaf(&self) -> B32 {
        Abi::tagged("6529.RuleSchedule.v2")
            .uint(self.rule_version.into())
            .bytes32(&self.params_hash)
            .uint(self.activation_slot.into())
            .uint(self.activation_time_ms.into())
            .bytes32(&self.program_ids_root)
            .hash()
    }

    /// The ScheduleEntry's CE bytes: the params without RuleParams'
    /// header. Refused past 256 keys or a value over 64 bytes, as the
    /// decoder refuses them.
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), FileError> {
        if self.params.len() > MAX_PARAMS || self.params.iter().any(|(_, v)| v.len() > MAX_VALUE_BYTES) {
            return Err(FileError::TooLarge);
        }
        out.extend_from_slice(&self.rule_version.to_be_bytes());
        out.extend_from_slice(&encode_params(&self.params)[4..]);
        out.extend_from_slice(&self.activation_slot.to_be_bytes());
        out.extend_from_slice(&self.activation_time_ms.to_be_bytes());
        out.extend_from_slice(&self.program_ids_root);
        Ok(())
    }
}

/// `ruleScheduleRoot` over the entries activated so far, in order.
pub fn schedule_root(entries: &[Entry]) -> B32 {
    let leaves: Vec<B32> = entries.iter().map(Entry::leaf).collect();
    list_root("6529.RuleScheduleRoot.v2", &leaves)
}

/// Why a ScheduleFile or ListSchedule does not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileError {
    /// Another schema ID or version.
    Schema,
    /// The bytes end inside a field.
    Truncated,
    /// More than 1,024 entries, more than 256 keys, or a value over 64
    /// bytes.
    TooLarge,
    /// Bytes after the list.
    Trailing,
}

impl core::fmt::Display for FileError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            FileError::Schema => "another schema ID or version",
            FileError::Truncated => "the bytes end inside a field",
            FileError::TooLarge => "more than 1,024 entries, more than 256 keys, or a value over 64 bytes",
            FileError::Trailing => "bytes after the list",
        })
    }
}

/// A ScheduleFile v1 of `entries`. Refused past 1,024 entries, 256 keys
/// in one, or a value over 64 bytes.
pub fn encode_schedule_file(entries: &[Entry]) -> Result<Vec<u8>, FileError> {
    let mut out = header(SCHEMA_SCHEDULE_FILE, entries.len())?;
    for e in entries {
        e.encode(&mut out)?;
    }
    Ok(out)
}

/// The entries of a ScheduleFile v1, each with its params' `paramsHash`.
/// The keys' order and values are `Schedule::check`'s.
pub fn decode_schedule_file(bytes: &[u8]) -> Result<Vec<Entry>, FileError> {
    let mut r = Cursor { b: bytes, at: 0 };
    let n = r.header(SCHEMA_SCHEDULE_FILE)?;
    let entries = (0..n).map(|_| r.entry()).collect::<Result<Vec<_>, _>>()?;
    r.finish()?;
    Ok(entries)
}

/// One item of a release list's `chainSchedule`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListItem {
    pub entry: Entry,
    pub announced_ms: u64,
}

/// A ListSchedule v1 of `items`. Refused past 1,024 items, 256 keys in
/// one, or a value over 64 bytes.
pub fn encode_list_schedule(items: &[ListItem]) -> Result<Vec<u8>, FileError> {
    let mut out = header(SCHEMA_LIST_SCHEDULE, items.len())?;
    for it in items {
        it.entry.encode(&mut out)?;
        out.extend_from_slice(&it.announced_ms.to_be_bytes());
    }
    Ok(out)
}

/// The items of a ListSchedule v1.
pub fn decode_list_schedule(bytes: &[u8]) -> Result<Vec<ListItem>, FileError> {
    let mut r = Cursor { b: bytes, at: 0 };
    let n = r.header(SCHEMA_LIST_SCHEDULE)?;
    let items = (0..n)
        .map(|_| Ok(ListItem { entry: r.entry()?, announced_ms: r.u64()? }))
        .collect::<Result<Vec<_>, FileError>>()?;
    r.finish()?;
    Ok(items)
}

fn header(schema: u16, n: usize) -> Result<Vec<u8>, FileError> {
    let n = u32::try_from(n).ok().filter(|n| *n as usize <= MAX_ENTRIES).ok_or(FileError::TooLarge)?;
    let mut out = Vec::new();
    out.extend_from_slice(&schema.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&n.to_be_bytes());
    Ok(out)
}

struct Cursor<'a> {
    b: &'a [u8],
    at: usize,
}

impl Cursor<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], FileError> {
        let s = self.b.get(self.at..self.at + n).ok_or(FileError::Truncated)?;
        self.at += n;
        Ok(s)
    }
    fn uint(&mut self, n: usize) -> Result<u64, FileError> {
        Ok(self.take(n)?.iter().fold(0u64, |x, b| x << 8 | u64::from(*b)))
    }
    fn u64(&mut self) -> Result<u64, FileError> {
        self.uint(8)
    }
    fn header(&mut self, schema: u16) -> Result<usize, FileError> {
        if (self.uint(2)?, self.uint(2)?) != (u64::from(schema), 1) {
            return Err(FileError::Schema);
        }
        let n = self.uint(4)? as usize;
        if n > MAX_ENTRIES {
            return Err(FileError::TooLarge);
        }
        Ok(n)
    }
    fn entry(&mut self) -> Result<Entry, FileError> {
        let rule_version = self.uint(4)? as u32;
        let n = self.uint(4)? as usize;
        if n > MAX_PARAMS {
            return Err(FileError::TooLarge);
        }
        let mut params = Vec::with_capacity(n);
        for _ in 0..n {
            let key = self.uint(2)? as u16;
            let len = self.uint(4)? as usize;
            if len > MAX_VALUE_BYTES {
                return Err(FileError::TooLarge);
            }
            params.push((key, self.take(len)?.to_vec()));
        }
        let (slot, ms) = (self.u64()?, self.u64()?);
        let root: B32 = self.take(32)?.try_into().expect("32 bytes");
        Ok(Entry { program_ids_root: root, ..Entry::new(rule_version, params, slot, ms) })
    }
    fn finish(&self) -> Result<(), FileError> {
        if self.at == self.b.len() {
            Ok(())
        } else {
            Err(FileError::Trailing)
        }
    }
}

/// The running state of a schedule, one entry at a time: what
/// `Schedule::new` folds over its entries, and what `take_list` keeps of
/// the entries before an item.
#[derive(Clone, Debug)]
struct Tail {
    #[cfg(any(test, feature = "test-clock"))]
    devnet: bool,
    #[cfg(feature = "test-clock")]
    action_clock: bool,
    #[cfg(feature = "test-clock")]
    model_panel: Option<crate::actions::model_panel::Panel>,
    #[cfg(feature = "test-clock")]
    nft_limits: Option<crate::actions::nft_limits::Trial>,
    #[cfg(any(test, feature = "test-clock"))]
    preview: Option<bool>,
    network_id: B32,
    /// The entries so far.
    n: usize,
    last: Option<Last>,
    /// Rule version 13's `ethStart` and `ethChainId` at the entry that
    /// first registers them (3.4): every later entry that holds them is
    /// compared with these.
    eth_registered: Option<(crate::rules::EthStart, u64)>,
    /// Whether entry 0's rule set is rule set L (`Rules::with_later_ops`)
    /// rather than rule version 1's (`Rules::v1`).
    rule_set_l: bool,
    /// A vector's logs' registry on rule set L (`Schedule::new_l_logs`,
    /// `rules::RuleSet`'s doc): 0 for every other schedule.
    #[cfg(any(test, feature = "test-clock"))]
    log_keys: u8,
    #[cfg(feature = "test-clock")]
    gateway_trial: Option<crate::actions::gateway::Trial>,
    /// Whether entry 0's rule set reads the handle corrections' stand-in
    /// registry (`Schedule::new_handle_fixes_stand_in`): this crate's tests
    /// alone.
    #[cfg(test)]
    handle_fixes_stand_in: bool,
    /// The definition of each rule version an entry raises to: the first
    /// chain's (`versions::definition`), or a test's own
    /// (`Schedule::with_definitions`).
    definition: fn(u32) -> Option<&'static crate::versions::Definition>,
}

/// What the next entry's checks read of the last: its version, slot and
/// time, the rule set in force from it, the keys set so far and its
/// epochStart.
#[derive(Clone, Debug)]
struct Last {
    rule_version: u32,
    activation_slot: u64,
    activation_time_ms: u64,
    rules: Rules,
    keys: BTreeSet<u16>,
    epoch_start: u64,
    /// Whether it has a value for every key its rule version registers.
    /// An entry without one is refused for that alone, and no rule reads
    /// its values at the entry after it (3.4).
    complete: bool,
}

/// 3.4's words for an entry that changes rule version 13's `ethStart` or
/// `ethChainId` after the entry that registers them.
pub const ETH_KEPT: &str = "ethStart and ethChainId change in no entry after the one that registers them (3.4)";

/// `ethStart` and `ethChainId` where `r` registers them (rule version 13).
fn held_eth(r: &Rules) -> Option<(crate::rules::EthStart, u64)> {
    let held = r.holds_key(crate::params::ETH_START) && r.holds_key(crate::params::ETH_CHAIN_ID);
    held.then_some((r.eth_start, r.eth_chain_id))
}

/// 3.4's words for rule version 18's lines between entries (P61 1.24,
/// "Listed contracts on the Ethereum input", rules (6) and (7)).
pub const LINE_KEPT: &str = "a set line's account, codeHash and role never change, a line is never unset, and lastBlock changes once, from zero (3.4)";
pub const LINE_ONE_ADDRESS: &str =
    "an entry that sets a line whose account another line names, ended or not, is invalid (3.4)";

/// The lines where `r` registers them (rule version 18).
fn held_lines(r: &Rules) -> Option<[crate::eth_lines::EthLineParam; 32]> {
    r.holds_key(crate::params::MAX_ETH_LINES).then_some(r.eth_line_params)
}

/// Rules (6) and (7) of the listed contracts between entries: a set line
/// keeps its account, codeHash and role and is never unset, and its
/// lastBlock changes once, from zero (one rule, one sentence); and no two
/// set lines name one account. `old` is the entry before's lines, where it
/// held them.
pub fn line_faults(
    old: Option<&[crate::eth_lines::EthLineParam; 32]>,
    new: &[crate::eth_lines::EthLineParam; 32],
) -> Vec<&'static str> {
    let mut out = Vec::new();
    if let Some(old) = old {
        let kept = old.iter().zip(new).all(|(a, b)| {
            !a.is_set() || (b.is_set() && (a.account, a.code_hash, a.role) == (b.account, b.code_hash, b.role))
        });
        let once = !old.iter().zip(new).any(|(a, b)| a.is_set() && a.last_block != 0 && b.last_block != a.last_block);
        if !kept || !once {
            out.push(LINE_KEPT);
        }
    }
    let set: Vec<&[u8; 20]> = new.iter().filter(|p| p.is_set()).map(|p| &p.account).collect();
    if set.iter().enumerate().any(|(i, a)| set[..i].contains(a)) {
        out.push(LINE_ONE_ADDRESS);
    }
    out
}

/// Rules (6) and (7) at an entry after the first whose rule set holds the
/// lines. Rule (7) reads the entry alone, so it holds after an entry
/// refused for a missing key too (`prev_keys` false), and no schedule
/// lists one account on two lines, which the listing would stop on. Rule
/// (6) reads the entry before's lines, and only where its keys were whole
/// (3.4: after an entry missing a key, no rule reads its values).
fn entry_line_faults(
    old: Option<&[crate::eth_lines::EthLineParam; 32]>,
    prev_keys: bool,
    new: &[crate::eth_lines::EthLineParam; 32],
) -> Vec<&'static str> {
    line_faults(old.filter(|_| prev_keys), new)
}

/// The last entry's values an entry's checks read.
struct Prev {
    rule_version: u32,
    activation_slot: u64,
    activation_time_ms: u64,
    slot_ms: u64,
    slots_per_epoch: u64,
    epoch_start: u64,
    currency_asset: B32,
    issuance_start_day: u32,
    max_roster_keys: u16,
    max_candidates: u64,
    fault_window_days: u16,
    vote_inclusion_epochs: u16,
    vest_rule: u16,
    vest_divisor: u16,
    /// `wavesImportFileHash` in force (zero when none).
    waves_import_file_hash: B32,
    /// `handleFixFileHash` in force (zero when none; P61 3.2 [13]).
    handle_fix_file_hash: B32,
    /// importFileHash where the rule set holds it (1.14).
    import_file_hash: Option<B32>,
    /// Rule version 18's lines where the rule set registers them.
    eth_lines: Option<[crate::eth_lines::EthLineParam; 32]>,
    nft_bridges: [Option<crate::params::NftBridgeParam>; 3],
    complete: bool,
}

/// 3.2 (rule version 7, P61 1.15): once an entry sets wavesImportFileHash
/// non-zero, every later entry keeps that value, so the waves import runs
/// once. Zero, then a hash, is no fault.
pub fn waves_hash_kept(before: &B32, now: &B32) -> bool {
    *before == ZERO32 || now == before
}

/// A rule set's importFileHash where it holds the key (1.14), as the
/// reference's `rs.get("importFileHash")` reads it.
fn held_import_hash(r: &Rules) -> Option<B32> {
    r.holds_key(crate::params::IMPORT_FILE_HASH).then_some(r.import_file_hash)
}

/// 3.4 rule 6 for a later entry, given the entry before it: the
/// reference's `switch_rules`, in its order and words. issuanceStartDay
/// keeps its value unless the entry changes currencyAsset. An entry that
/// does (the switch to $6529, 3.6) changes it from $fake6529 to $6529,
/// raises the rule version, sets minTxRuleVersion to its rule version and
/// issuanceStartDay to its own day, and keeps vestRule (the reference,
/// the draft rules lines 39609-39614, vector `invalidSchedules`' 149th): the
/// switch step reads the rule set before the entry and the deletion's
/// units the one in force (3.6), so the two agree on 7.4's rule. A rule
/// set whose rule version doesn't register vestRule holds 1
/// (`Rules::vest_rule`), the reference's `get("vestRule", 1)`. Entry 0's
/// currency is $fake6529 (`check`).
fn switch_faults(
    prev_rule_version: u32,
    prev_currency: &B32,
    prev_start_day: u32,
    prev_vest_rule: u16,
    e: &Entry,
    r: &Rules,
) -> Vec<&'static str> {
    if r.currency_asset == *prev_currency {
        if r.issuance_start_day != prev_start_day {
            return vec!["issuanceStartDay changes only with currencyAsset"];
        }
        return Vec::new();
    }
    let mut bad = Vec::new();
    if *prev_currency != ids::asset_fake6529() || r.currency_asset != ids::asset_6529() {
        bad.push("currencyAsset changes only from $fake6529 to $6529");
    }
    if Some(e.rule_version) != prev_rule_version.checked_add(1) {
        bad.push("an entry that changes currencyAsset raises the rule version");
    }
    if r.min_tx_rule_version != e.rule_version {
        bad.push("an entry that changes currencyAsset sets minTxRuleVersion to its rule version");
    }
    if u64::from(r.issuance_start_day) != e.activation_time_ms / DAY_MS {
        bad.push("an entry that changes currencyAsset sets issuanceStartDay to its own day");
    }
    if r.vest_rule() != prev_vest_rule {
        bad.push("an entry that changes currencyAsset keeps vestRule (3.6, 7.4)");
    }
    bad
}

/// What one entry gives: its params' decoding error, as "entry i: why"
/// and bare, and its faults under 3.3 and 3.4 (`check`'s, given the
/// entries before it).
struct Step {
    error: Option<String>,
    why: Option<String>,
    faults: Vec<String>,
}

/// Unscheduled test fixture only. Preserve the original value defaults,
/// with the same definition and parameter application as the rehearsal.
#[cfg(any(test, feature = "test-clock"))]
pub(crate) fn draft_preview(net: B32, extended: bool) -> Rules {
    let mut t = Tail::new(net, false);
    t.devnet = true;
    t.preview = Some(extended);
    for v in 1..=18 {
        let p = crate::versions::entry_params(v).unwrap_or_default();
        let step = t.push(&Entry::new(v, p, 0, 0));
        assert!(step.why.is_none(), "preceding entry");
    }
    t.last.as_mut().expect("preceding rule").rules.eth_start = TEST_ETH_START;
    // Deliberately no shape-only preview for this profile. Require a checked schedule over row 18.
    if Rules::pool_book_net(&net)
        || Rules::book_net(&net)
        || Rules::set_net(&net)
        || Rules::allowance_net(&net)
        || Rules::orders_net(&net)
        || crate::nft_rights::narrow_domain(&net)
    {
        return t.last.expect("prior").rules;
    }
    let step = t.push(&Entry::new(19, Rules::draft_entry(), 0, 0));
    assert!(step.why.is_none(), "draft entry");
    t.last.expect("draft").rules
}

impl Tail {
    fn new(network_id: B32, rule_set_l: bool) -> Tail {
        Tail {
            network_id,
            n: 0,
            last: None,
            eth_registered: None,
            rule_set_l,
            #[cfg(any(test, feature = "test-clock"))]
            log_keys: 0,
            #[cfg(feature = "test-clock")]
            gateway_trial: None,
            #[cfg(test)]
            handle_fixes_stand_in: false,
            #[cfg(any(test, feature = "test-clock"))]
            devnet: false,
            #[cfg(feature = "test-clock")]
            action_clock: false,
            #[cfg(feature = "test-clock")]
            model_panel: None,
            #[cfg(feature = "test-clock")]
            nft_limits: None,
            #[cfg(any(test, feature = "test-clock"))]
            preview: None,
            definition: crate::versions::definition,
        }
    }

    /// Rule set L's first rule set: `Rules::with_later_ops`, or for a
    /// vector's logs with its registry (`Schedule::new_l_logs`).
    fn rule_set_l(&self) -> Rules {
        #[cfg(any(test, feature = "test-clock"))]
        if self.log_keys != 0 {
            return Rules::with_later_ops_logs(self.network_id, self.log_keys);
        }
        Rules::with_later_ops(self.network_id)
    }

    /// The next entry: its rule set over the one before (entry 0's from
    /// rule version 1's definitions, or rule set L's, and its params
    /// alone), with the entry's
    /// rule version; an entry whose params do not decode keeps the set
    /// before it, since `apply_params` is all or nothing. An entry whose
    /// rule version is not the one before's puts that version's definition
    /// in force first (1.3, `versions`); one of a version the release does
    /// not know puts rule version 1's, as it reads rule version 1's keys
    /// (`Rules::keys_in_force`) and the reference rule version 1's
    /// operations; rule set L's schedules keep rule set L's.
    /// Definitions decide no fault: `Rules::faults` reads values and
    /// registered keys only. Its faults are
    /// the reference's checks of entry `i`, in its order. Nothing here
    /// overflows: a sum past u64 saturates, and `check` refuses such a
    /// schedule.
    fn push(&mut self, e: &Entry) -> Step {
        let i = self.n;
        // What the checks read of the last entry; its rule set and keys move
        // into this one's.
        let prev = self.last.as_ref().map(|l| Prev {
            rule_version: l.rule_version,
            activation_slot: l.activation_slot,
            activation_time_ms: l.activation_time_ms,
            slot_ms: u64::from(l.rules.slot_ms),
            slots_per_epoch: u64::from(l.rules.slots_per_epoch),
            epoch_start: l.epoch_start,
            currency_asset: l.rules.currency_asset,
            issuance_start_day: l.rules.issuance_start_day,
            max_roster_keys: l.rules.max_roster_keys,
            max_candidates: l.rules.max_candidates(),
            fault_window_days: l.rules.fault_window_days,
            vote_inclusion_epochs: l.rules.vote_inclusion_epochs,
            vest_rule: l.rules.vest_rule(),
            vest_divisor: l.rules.vest_divisor,
            waves_import_file_hash: l.rules.waves_import_file_hash,
            handle_fix_file_hash: l.rules.handle_fix_file_hash,
            import_file_hash: held_import_hash(&l.rules),
            eth_lines: held_lines(&l.rules),
            nft_bridges: l.rules.nft_bridges,
            complete: l.complete,
        });
        // The identity control rule's start (`Rules::control_since_ms`): set
        // at the first entry whose rule set runs it, kept by every later one.
        let had_control = self.last.as_ref().is_some_and(|l| l.rules.control_rule());
        let (mut r, mut keys) = match self.last.take() {
            Some(l) => (l.rules, l.keys),
            None => {
                let mut r = if self.rule_set_l { self.rule_set_l() } else { Rules::v1(self.network_id) };
                #[cfg(test)]
                if self.handle_fixes_stand_in {
                    r = r.into_handle_fixes_stand_in();
                }
                #[cfg(any(test, feature = "test-clock"))]
                let preserve_defaults = self.preview.is_some();
                #[cfg(not(any(test, feature = "test-clock")))]
                let preserve_defaults = false;
                if !preserve_defaults {
                    r.fee_resources.clear();
                }
                (r, BTreeSet::new())
            }
        };
        let changes_version = prev.as_ref().is_some_and(|l| l.rule_version != e.rule_version);
        r.version = e.rule_version;
        #[cfg(feature = "test-clock")]
        if self.action_clock {
            r.action_fixture = true;
            r.action_prefix = crate::actions::predecessor(r.version);
            r.model_panel = self.model_panel.filter(|_| crate::actions::candidate(r.version));
            r.nft_limits = self.nft_limits.filter(|_| crate::actions::candidate(r.version));
        }
        #[cfg(any(test, feature = "test-clock"))]
        let rehearsal = self.devnet && matches!(crate::rules::joint_version(e.rule_version), 19 | 20);
        #[cfg(not(any(test, feature = "test-clock")))]
        let rehearsal = false;
        #[cfg(any(test, feature = "test-clock"))]
        let direct = rehearsal
            && (Rules::set_net(&r.network_id)
                || Rules::allowance_net(&r.network_id)
                || Rules::orders_net(&r.network_id));
        let display = rehearsal
            && (Rules::pool_book_net(&r.network_id)
                || Rules::book_net(&r.network_id)
                || crate::nft_rights::narrow_domain(&r.network_id));
        if changes_version && !self.rule_set_l && (!rehearsal || e.rule_version == 19 || display) {
            #[cfg(any(test, feature = "test-clock"))]
            let draft = rehearsal.then(|| {
                if direct {
                    Rules::direct_definition(&r.network_id)
                } else if display {
                    Rules::display_definition(e.rule_version, &r.network_id)
                } else {
                    r.draft_definition(self.preview.unwrap_or(true))
                }
            });
            #[cfg(not(any(test, feature = "test-clock")))]
            let draft: Option<crate::versions::Definition> = None;
            let d = draft
                .as_ref()
                .or_else(|| (self.definition)(e.rule_version))
                .or_else(|| (self.definition)(1))
                .expect("rule version 1 is the table's first row");
            r.define(d);
        }
        let why = match r.apply_params(&e.params) {
            Ok(()) => {
                keys.extend(e.params.iter().map(|(k, _)| *k));
                None
            }
            Err(err) => Some(err.why()),
        };
        #[cfg(feature = "test-clock")]
        if crate::actions::candidate(r.version) {
            r.gateway_trial = self.gateway_trial;
        }
        if changes_version && r.actions_since_ms == 0 && crate::actions::shape(&r) && r.joint_19() {
            r.actions_since_ms = e.activation_time_ms;
        }
        if r.control_rule() && !had_control {
            r.control_since_ms = e.activation_time_ms;
        }
        let epoch_start = match &prev {
            None => 0,
            Some(l) => l
                .epoch_start
                .saturating_add(e.activation_slot.saturating_sub(l.activation_slot) / l.slots_per_epoch.max(1)),
        };
        let mut faults = Vec::new();
        #[cfg(any(test, feature = "test-clock"))]
        if rehearsal {
            let predecessor = prev.as_ref().map(|l| crate::rules::joint_version(l.rule_version));
            if !matches!((predecessor, r.joint_version()), (Some(18 | 19), 19) | (Some(19 | 20), 20))
                || !(if direct {
                    self.preview.is_none() && (r.direct_allowances() || r.direct_orders() || r.private_set())
                } else if display {
                    self.preview.is_none() && (r.private_display() || r.private_book() || r.private_pool())
                } else if self.preview == Some(false) {
                    r.private_base_19()
                } else {
                    r.private_full_19()
                })
            {
                faults.push(format!("entry {i}: invalid private rehearsal profile"));
            }
        }
        // 3.4 (the draft rules lines 39631-39636, and
        // rules 1 and 5, lines 39592-39593 and 39605-39608): an entry without a
        // value for a key its rule version registers is refused for that
        // alone, as an entry with a zero divisor is (3.2), and is
        // `complete` no more.
        let missing = r.registered().iter().filter(|k| !keys.contains(k)).count();
        if missing > 0 {
            faults.push(format!("entry {i}: {missing} registered keys without a value"));
        } else {
            if !rehearsal
                && !self.rule_set_l
                && matches!(crate::rules::joint_version(e.rule_version), 19 | 20)
                && !r.joint_19()
            {
                faults.push(format!("entry {i}: invalid rights and allowances definition or parameters"));
            }
            // Rule set L's entries are checked as the reference's L harness
            // checks them, `Schedule(.., test_only=True)`: without 3.2's
            // system rules, which its 9 November budget does not meet at
            // rule version 1's prices. Only `new_l`, built for tests alone,
            // makes such a tail.
            #[cfg(any(test, feature = "test-clock"))]
            let rule = if self.rule_set_l { r.faults_test_only() } else { r.faults() };
            #[cfg(not(any(test, feature = "test-clock")))]
            let rule = r.faults();
            faults.extend(rule.into_iter().map(|f| format!("entry {i}: {f}")));
            // 3.2 (the draft rules lines 38214-38221, the
            // reference's `_divisors_ok` in Schedule.check): an entry
            // refused above for slotMs or slotsPerEpoch at 0 meets no rule
            // below, since they divide by them (`own_ok`). The entry after
            // it meets every rule but the two that read the previous
            // entry's slot length, its activation slot and maxCandidates
            // against the previous entry's (`prev_ok`, the reference's
            // `prev_ok`). After an entry refused for a missing key, no rule
            // reads that entry's values (3.4, lines 39631-39636;
            // the reference's `prev_keys`): its maxRosterKeys,
            // faultWindowDays and rule 6's switch rules are not checked
            // against it, nor, through `prev_ok`, maxCandidates and rule
            // 4's activation slot. The entry's own rules, rule 3's version
            // step and rule 2's order of activation times are.
            let divisors = |slot_ms: u64, slots_per_epoch: u64| slot_ms >= 1 && slots_per_epoch >= 1;
            let own_ok = divisors(u64::from(r.slot_ms), u64::from(r.slots_per_epoch));
            let prev_keys = prev.as_ref().is_none_or(|l| l.complete);
            let prev_ok = prev_keys && prev.as_ref().is_none_or(|l| divisors(l.slot_ms, l.slots_per_epoch));
            if own_ok {
                // 3.2's floor at each entry (the reference, the
                // reference's `entry_floor_faults` in Schedule.check):
                // randaoKeepMs at least 7 days, after the rule set's faults
                // and before paramsHash, rule set L's entries included.
                faults.extend(r.entry_floor_faults().into_iter().map(|f| format!("entry {i}: {f}")));
                if params_hash(&e.params) != e.params_hash {
                    faults.push(format!("entry {i}: paramsHash"));
                }
                // 3.4 rule 2 (the draft rules in
                // draft A; vectors invalidSchedules and midDayGenesis): every
                // entry at a UTC day start but entry 0, which may start at any
                // epoch boundary of its day at least one epoch before its
                // rosterFixMs, so the day has its fix. Entry 0 at its day's
                // start is held to the fix too (draft B drops that exemption,
                // invalidSchedules[134]). An epoch of 0, which 3.2 refuses,
                // is refused here before dividing by it.
                let into_day = e.activation_time_ms % DAY_MS;
                if prev.is_none() {
                    let epoch = r.epoch_ms();
                    if epoch == 0
                        || into_day % epoch != 0
                        || into_day.saturating_add(epoch) > u64::from(r.roster_fix_ms)
                    {
                        faults.push(ENTRY_0_IN_ITS_DAY.into());
                    }
                } else if into_day != 0 {
                    faults.push(format!("entry {i}: not at a UTC day boundary"));
                }
                match &prev {
                    None => {
                        if e.activation_slot != 0 || e.rule_version != 1 {
                            faults.push("entry 0 starts at slot 0 with version 1".into());
                        }
                        if u64::from(r.issuance_start_day) != e.activation_time_ms / DAY_MS {
                            faults.push("entry 0: issuanceStartDay is its day".into());
                        }
                        if r.currency_asset != ids::asset_fake6529() {
                            faults.push("entry 0: currencyAsset is $fake6529's".into());
                        }
                    }
                    Some(l) => {
                        if e.rule_version != l.rule_version && Some(e.rule_version) != l.rule_version.checked_add(1) {
                            faults.push(format!("entry {i}: rule version stays or goes up by one"));
                        }
                        if prev_keys && r.max_roster_keys < l.max_roster_keys {
                            faults.push(format!(
                                "entry {i}: maxRosterKeys never falls, so no roster passes the value in force (8.1)"
                            ));
                        }
                        // 3.2's entry relations (from
                        // draft C): an entry's maxCandidates at least the entry
                        // before it's, so the list a fix reads stays within the
                        // bound in force (8.1).
                        if prev_ok && r.max_candidates() < l.max_candidates {
                            faults.push(format!(
                            "entry {i}: maxCandidates never falls, so the candidate list stays within the value in force (8.1)"
                        ));
                        }
                        // 7.4 (rule version 3,
                        // the draft rules): vestRule never
                        // falls, so no entry takes linear entries back to rule
                        // version 1's release; and once it is 2, vestDivisor
                        // stays, since live entries were cut into parts of it.
                        if prev_keys && r.vest_rule() < l.vest_rule {
                            faults.push(format!("entry {i}: vestRule never falls (7.4)"));
                        }
                        if prev_keys && l.vest_rule == 2 && r.vest_divisor != l.vest_divisor {
                            faults.push(format!("entry {i}: vestDivisor stays once vestRule is 2 (7.4)"));
                        }
                        // 3.2: the fix of day D keeps rosters from D -
                        // faultWindowDays - 1, so the window may grow by one day
                        // an entry at most.
                        if prev_keys && u32::from(r.fault_window_days) > u32::from(l.fault_window_days) + 1 {
                            faults.push(format!(
                            "entry {i}: faultWindowDays rises by one at most, so the window names only retained rosters (8.1, 8.5)"
                        ));
                        }
                        // 8.2 (rule version 3, draft A, the draft rules lines
                        // 39275-39277): while the proposer rule is on, a vote
                        // stays includable no shorter than before, so no window
                        // record final before its seed becomes includable
                        // after it.
                        if prev_keys && r.proposer_window() > 0 && r.vote_inclusion_epochs < l.vote_inclusion_epochs {
                            faults.push(format!(
                                "entry {i}: voteInclusionEpochs never falls while proposerWindowEpochs is above 0 (8.2)"
                            ));
                        }
                        // 3.2 (rule version 7, P61 1.15): once an entry
                        // sets wavesImportFileHash non-zero, every later
                        // entry keeps it, so the waves import runs once.
                        if !waves_hash_kept(&l.waves_import_file_hash, &r.waves_import_file_hash) {
                            faults.push(format!("entry {i}: wavesImportFileHash stays once set (3.2)"));
                        }
                        // 3.2 [13] (P61 "Handle corrections: rule version
                        // 13"): where the rule set
                        // registers handleFixFileHash, a non-zero value
                        // other than the entry's before it only at an entry
                        // that raises the rule version, so each run starts
                        // when a rule version activates.
                        if prev_keys
                            && r.holds_key(crate::params::HANDLE_FIX_FILE_HASH)
                            && crate::handle_fix::new_hash_kept_version(
                                l.rule_version,
                                &l.handle_fix_file_hash,
                                e.rule_version,
                                &r.handle_fix_file_hash,
                            )
                        {
                            faults.push(format!(
                                "entry {i}: handleFixFileHash names a new file only at an entry that raises the rule version (3.2)"
                            ));
                        }
                        if prev_keys {
                            let switch = switch_faults(
                                l.rule_version,
                                &l.currency_asset,
                                l.issuance_start_day,
                                l.vest_rule,
                                e,
                                &r,
                            );
                            faults.extend(switch.into_iter().map(|f| format!("entry {i}: {f}")));
                        }
                        // 1.14 (the reference's Schedule.check after the
                        // switch rules, the reference
                        // draft E): once an entry's importFileHash is not
                        // zero, every later entry's is the same, so an
                        // import runs once. Zero to a hash is the data
                        // cut's entry; a hash changed, zeroed, or not held
                        // at the entry is refused.
                        if prev_keys
                            && l.import_file_hash.is_some_and(|h| h != [0; 32])
                            && held_import_hash(&r) != l.import_file_hash
                        {
                            faults.push(format!("entry {i}: importFileHash stays once it is not zero (1.14)"));
                        }
                        // 3.4 (rule version 13, "Ethereum input"; the
                        // reference's `entries_errors`): ethStart and
                        // ethChainId change in no entry after the one that
                        // registers them, so a network reads one Ethereum
                        // chain for its life and every committed head
                        // descends from the start. An entry whose rule set
                        // holds neither is not compared: one of a rule
                        // version no release knows reads rule version 1's
                        // keys alone (3.7). A later entry that holds them
                        // is compared with the entry that registered them,
                        // not with the entry before it.
                        if let Some(held) = held_eth(&r) {
                            match self.eth_registered {
                                Some(first) if first != held => faults.push(format!("entry {i}: {ETH_KEPT}")),
                                Some(_) => {}
                                None => self.eth_registered = Some(held),
                            }
                        }
                        // 3.4 (rule version 18, P61 1.24): rules
                        // (6) and (7) of the lines, (7) whatever the
                        // entry before.
                        if let Some(lines) = held_lines(&r) {
                            let f = entry_line_faults(l.eth_lines.as_ref(), prev_keys, &lines);
                            faults.extend(f.into_iter().map(|f| format!("entry {i}: {f}")));
                        }
                        if prev_keys && crate::r19_bridge::registered_mirrors(&r) {
                            let f = r.nft_bridge_changes(&l.nft_bridges, l.eth_lines.as_ref());
                            faults.extend(f.into_iter().map(|f| format!("entry {i}: {f}")));
                        }
                        let slot_ms = l.slot_ms;
                        match e.activation_time_ms.checked_sub(l.activation_time_ms).filter(|dt| *dt > 0) {
                            None => faults.push(format!("entry {i}: activation times strictly increase")),
                            Some(dt) => {
                                if prev_ok
                                    && (slot_ms == 0
                                        || dt % slot_ms != 0
                                        || Some(e.activation_slot) != l.activation_slot.checked_add(dt / slot_ms))
                                {
                                    faults.push(format!("entry {i}: activation slot"));
                                }
                            }
                        }
                    }
                }
            }
        }
        self.last = Some(Last {
            rule_version: e.rule_version,
            activation_slot: e.activation_slot,
            activation_time_ms: e.activation_time_ms,
            rules: r,
            keys,
            epoch_start,
            complete: missing == 0,
        });
        self.n += 1;
        Step { error: why.as_ref().map(|w| format!("entry {i}: {w}")), why, faults }
    }
}

/// A schedule: its entries in activation order, the rule set in force
/// from each, and the clock's epoch at each activation.
#[derive(Clone, Debug)]
pub struct Schedule {
    entries: Vec<Entry>,
    sets: Vec<Rules>,
    epoch_start: Vec<u64>,
    /// The params that do not decode, as "entry i: why".
    errors: Vec<String>,
    /// Every entry's 3.3 and 3.4 faults, in order.
    faults: Vec<String>,
}

/// An empty schedule's fault: 3.4 makes a schedule valid only with an
/// entry 0.
pub const NO_ENTRY_0: &str = "no entry 0: a schedule holds at least one entry";

impl Schedule {
    /// The entries' rule sets: entry 0's from rule version 1's
    /// definitions and its params alone, each later one's over the set
    /// before it, with the entry's rule version. An entry whose params do
    /// not decode keeps the set before it, and `check` refuses the
    /// schedule. Linear in the entries.
    pub fn new(entries: Vec<Entry>, network_id: B32) -> Schedule {
        Schedule::build(entries, Tail::new(network_id, false))
    }

    /// `new` for rule set L (CHAIN-SPEC appendix A): entry 0's rule set
    /// from `Rules::with_later_ops`'s definitions, registering the 22 [L]
    /// keys too (`params::registered_keys_l`). The vectors' rule set for
    /// [L] text; no chain runs it. Its entries are checked as the
    /// reference's L harness checks them, with the test-only rules
    /// (`Rules::faults_test_only`). Built only under `cfg(test)` or the
    /// `test-clock` feature, which dev-dependencies and one tool, chain-fuzz,
    /// turn on; no release package reaches chain-fuzz, and CI's normal build
    /// leaves it out (`cargo check --workspace --exclude chain-fuzz`), so no
    /// production path builds a rule set L schedule (test_features_scope).
    #[cfg(any(test, feature = "test-clock"))]
    pub fn new_l(entries: Vec<Entry>, network_id: B32) -> Schedule {
        Schedule::build(entries, Tail::new(network_id, true))
    }

    /// `new_l` for a vector's logs of rule version 3,
    /// the reference's `vectors_linear._registry(switch)`: rule set L,
    /// rule version 3 registering the keys of `params::KEYS_V3` in `keys`
    /// as well, and with `switch` rule version 4 known too, registering 3's,
    /// for a log's switch; without it rule version 4 is unknown, as rule
    /// set L's, and an entry at 4 is refused. Rule versions 1 and 2 are
    /// `new_l`'s. The production registry is unchanged: rule set L never
    /// registers `KEYS_V3` and knows rule versions 1 to 3
    /// (`params::registered_keys_l`). Built only under `cfg(test)` or the
    /// `test-clock` feature, as `new_l`.
    ///
    /// # Panics
    ///
    /// If `keys` names a key that isn't rule version 3's.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn new_l_logs(entries: Vec<Entry>, network_id: B32, keys: &[u16], switch: bool) -> Schedule {
        let bits = keys.iter().fold(u8::from(switch) << 2, |b, k| {
            let i = crate::params::KEYS_V3.iter().position(|x| x == k);
            b | 1 << i.unwrap_or_else(|| panic!("0x{k:04X} is not one of rule version 3's keys"))
        });
        let mut tail = Tail::new(network_id, true);
        tail.log_keys = bits;
        Schedule::build(entries, tail)
    }

    /// `new` with the definition of each rule version an entry raises to
    /// from `definition` in place of the first chain's
    /// (`versions::definition`): the plumbing's tests open operations at a
    /// rule version no shipped row opens, so no chain can reach it. The
    /// registry is the first chain's. Built only under `cfg(test)` or the
    /// `test-clock` feature, as `new_l`.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn with_definitions(
        entries: Vec<Entry>,
        network_id: B32,
        definition: fn(u32) -> Option<&'static crate::versions::Definition>,
    ) -> Schedule {
        let mut tail = Tail::new(network_id, false);
        tail.definition = definition;
        Schedule::build(entries, tail)
    }

    /// `new` on the handle corrections' stand-in registry: rule version 11
    /// registers `handle_fix::KEYS` beside row 11's keys, a stand-in for the
    /// row that opens them (`Rules::into_handle_fixes_stand_in`), so 3.2's
    /// [13] rule runs through `check` before any row registers the key.
    /// This crate's tests alone.
    #[cfg(test)]
    pub(crate) fn new_handle_fixes_stand_in(entries: Vec<Entry>, network_id: B32) -> Schedule {
        let mut tail = Tail::new(network_id, false);
        tail.handle_fixes_stand_in = true;
        Schedule::build(entries, tail)
    }

    /// This schedule with each entry's rule set replaced by `f` of it: a
    /// test's way to run a rule set no schedule builds yet, rule version
    /// 6's before the table holds its row (`Rules::into_row6_preview`).
    /// The entries, epochs and checks stay as built. Test-only.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn map_rule_sets(mut self, f: impl Fn(&Rules) -> Rules) -> Schedule {
        self.sets = self.sets.iter().map(f).collect();
        self
    }

    /// Follow the ordinary schedule up to row 18, open the local draft
    /// at 19, and carry its definition to the rehearsal switch.
    /// The release schedule and first-chain table never call this.
    #[cfg(any(test, feature = "test-clock"))]
    pub fn rule19_devnet(entries: Vec<Entry>, network_id: B32) -> Schedule {
        let mut tail = Tail::new(network_id, false);
        tail.devnet = true;
        Schedule::build(entries, tail)
    }

    /// Decode the ordinary sequence under the synthetic signing domain.
    /// The release path never selects this constructor, even if handed
    /// this network ID. There is no automatic switch of the currency.
    #[cfg(feature = "test-clock")]
    pub fn action_clock(entries: Vec<Entry>) -> Schedule {
        let mut tail = Tail::new(crate::actions::NET, false);
        tail.action_clock = true;
        tail.model_panel = crate::actions::model_panel::select(&entries);
        tail.nft_limits = crate::actions::nft_limits::select(&entries);
        tail.definition = |v| {
            if crate::actions::candidate(v) {
                Some(crate::actions::definition())
            } else {
                crate::versions::definition(v)
            }
        };
        tail.gateway_trial = crate::actions::gateway::select(&entries);
        Schedule::build(entries, tail)
    }

    fn build(entries: Vec<Entry>, mut tail: Tail) -> Schedule {
        let (mut sets, mut epoch_start, mut errors, mut faults) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for e in &entries {
            let step = tail.push(e);
            errors.extend(step.error);
            faults.extend(step.faults);
            let last = tail.last.as_ref().expect("pushed");
            sets.push(last.rules.clone());
            epoch_start.push(last.epoch_start);
        }
        Schedule { entries, sets, epoch_start, errors, faults }
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// 3.3's and 3.4's conditions, in the reference's order: what is wrong,
    /// empty for a valid schedule. Params that do not decode are listed
    /// alone, and an empty schedule has no entry 0 (`NO_ENTRY_0`).
    pub fn check(&self) -> Vec<String> {
        if self.entries.is_empty() {
            return vec![NO_ENTRY_0.into()];
        }
        if !self.errors.is_empty() {
            return self.errors.clone();
        }
        self.faults.clone()
    }

    /// The index of the entry in force at slot `s`: the last whose
    /// `activationSlot` is at most `s`. `None` when none is: an empty
    /// schedule, or a slot before entry 0's.
    pub fn index_at(&self, s: u64) -> Option<usize> {
        self.entries.iter().rposition(|e| e.activation_slot <= s)
    }

    /// The rule set in force at slot `s`.
    pub fn rules_at(&self, s: u64) -> Option<&Rules> {
        self.sets.get(self.index_at(s)?)
    }

    /// The rule set in force from entry `i`.
    pub fn rules(&self, i: usize) -> Option<&Rules> {
        self.sets.get(i)
    }

    /// 7.4's day A under vestRule 2 (rule version 3, D181; the draft rules
    /// lines 47016-47018, the reference's
    /// `settle.linear_from`): the day the first entry whose rule set has
    /// vestRule 2 activates, and the rule set in force on day A - 1, whose
    /// release vests a bucket's days before A. `None` when no entry sets
    /// vestRule 2, or entry 0 would, which no valid schedule has (entry 0
    /// is rule version 1, which registers no vestRule). Every node holds
    /// the schedule, so A is no state, and the day belongs to an entry,
    /// never a constant.
    pub fn linear_from(&self) -> Option<(u32, &Rules)> {
        let i = self.sets.iter().position(Rules::is_linear)?;
        let day = u32::try_from(self.entries[i].activation_time_ms / DAY_MS).ok()?;
        Some((day, self.sets.get(i.checked_sub(1)?)?))
    }

    /// The entries activated at or before slot `s`: what `ruleScheduleRoot`
    /// covers in a block at `s`.
    pub fn activated(&self, s: u64) -> &[Entry] {
        let n = self.entries.iter().take_while(|e| e.activation_slot <= s).count();
        &self.entries[..n]
    }

    /// `slotStart(s)`; `None` with no entry in force or past u64, which a
    /// slot from a block header can reach.
    pub fn slot_start_ms(&self, s: u64) -> Option<u64> {
        let i = self.index_at(s)?;
        let e = &self.entries[i];
        (s - e.activation_slot).checked_mul(u64::from(self.sets[i].slot_ms))?.checked_add(e.activation_time_ms)
    }

    /// `slotAt(t)`: the slot in progress at time `t`, `None` before
    /// activation, or for a schedule `check` refuses (a slot of 0 ms, a
    /// slot past u64).
    pub fn slot_at_ms(&self, t: u64) -> Option<u64> {
        let i = self.entries.iter().rposition(|e| e.activation_time_ms <= t)?;
        let e = &self.entries[i];
        e.activation_slot.checked_add((t - e.activation_time_ms).checked_div(u64::from(self.sets[i].slot_ms))?)
    }

    /// `epoch(s)`; `None` as for `slot_start_ms`, or for 0 slots an epoch.
    pub fn epoch(&self, s: u64) -> Option<u64> {
        let i = self.index_at(s)?;
        let into = (s - self.entries[i].activation_slot).checked_div(u64::from(self.sets[i].slots_per_epoch))?;
        self.epoch_start[i].checked_add(into)
    }

    /// `epochFirstSlot(e)`: epoch e's first slot, on the clock of the last
    /// entry whose first epoch is at or before e; `None` with no entry, or
    /// past u64.
    pub fn epoch_first_slot(&self, e: u64) -> Option<u64> {
        let i = self.epoch_start.iter().rposition(|&x| x <= e)?;
        (e - self.epoch_start[i])
            .checked_mul(u64::from(self.sets[i].slots_per_epoch))?
            .checked_add(self.entries[i].activation_slot)
    }

    /// `cycleDay(s)`.
    pub fn cycle_day(&self, s: u64) -> Option<u64> {
        Some(self.slot_start_ms(s)? / DAY_MS)
    }
}

/// The keys a signed release list may change (3.3): the clock, sizes and
/// section caps, network values (the transaction topic's txTopicMaxItems
/// and txTopicMaxBytes among them), committees, validator keys per account
/// and the roster's size, `maxTxWork` and `nonceWindow`, pending credits and payout
/// bounds (0x060C-0x0610 and 0x0612), a fee resource's target and maximum,
/// system work and retention. Every other key is a rule, 3.3's operation
/// parameters 0x0605-0x060B, 0x0611, 0x0613-0x061A, 0x0640 and 0x0650
/// among them.
pub fn is_value_key(key: u16) -> bool {
    matches!(
        key,
        0x0101..=0x0104
            | 0x0201..=0x0205
            | 0x0211..=0x021C
            | 0x0301..=0x030C
            | 0x0401
            | 0x0402
            | 0x0404..=0x0406
            | 0x0603
            | 0x0604
            | 0x060C..=0x0610
            | 0x0612
            | 0x0711
            | 0x0712
            | 0x0801
            | 0x0802
            | 0x090A
            | 0x090B
            | 0x0A03
    )
}

/// The entries of `among` for the same activation as `e`: the same slot
/// or the same time.
fn same_activation<'a>(among: impl Iterator<Item = &'a Entry>, e: &Entry) -> Vec<&'a Entry> {
    among.filter(|r| r.activation_slot == e.activation_slot || r.activation_time_ms == e.activation_time_ms).collect()
}

/// The entries before a list item, as one schedule's running state, and
/// what checking them gave.
#[derive(Clone)]
struct Before {
    tail: Tail,
    errors: Vec<String>,
    faults: Vec<String>,
}

impl Before {
    fn new(network_id: B32) -> Before {
        Before { tail: Tail::new(network_id, false), errors: Vec::new(), faults: Vec::new() }
    }

    fn push(&mut self, e: &Entry) {
        let s = self.tail.push(e);
        self.errors.extend(s.error);
        self.faults.extend(s.faults);
    }
}

/// One item's checks (3.3), given the entries before it in activation
/// order, those after it, the entries it shares an activation with, and
/// the release's first entry. With the failures, the running state after
/// the item when the merged schedule's check reached it, which `take_list`
/// keeps when it takes the item.
#[allow(clippy::too_many_arguments)]
fn list_entry_faults(
    before: &Before,
    after: &[&Entry],
    same: &[&Entry],
    first: Option<&Entry>,
    e: &Entry,
    announced_ms: u64,
    published_ms: u64,
) -> (Vec<String>, Option<Tail>) {
    let mut bad = Vec::new();
    if announced_ms > published_ms {
        bad.push("announced after the list was published".to_string());
    }
    if e.activation_time_ms % DAY_MS != 0 {
        bad.push("activates at a UTC day start".into());
    }
    if announced_ms.saturating_add(LEAD_MS) > e.activation_time_ms {
        bad.push("activates at least three days after it is announced".into());
    }
    if !same.is_empty() {
        if same.iter().any(|r| r.leaf() != e.leaf()) {
            bad.push("differs from the entry another source holds".into());
        }
        return (bad, None);
    }
    let Some(prev) = first.filter(|r0| e.activation_time_ms > r0.activation_time_ms).and(before.tail.last.as_ref())
    else {
        bad.push("activates at or before genesis".into());
        return (bad, None);
    };
    if e.rule_version != prev.rule_version {
        bad.push("keeps the rule version in force".into());
    }
    for (k, _) in &e.params {
        if !is_value_key(*k) {
            bad.push(format!("key 0x{k:04X} is a rule, not a value"));
        }
    }
    // The item over the entries before it: the rule set it puts in force,
    // and its own checks in the merged schedule.
    let mut t = before.tail.clone();
    let step = t.push(e);
    if let Some(why) = step.why {
        bad.push(why);
        return (bad, None);
    }
    let was = &prev.rules;
    let now = &t.last.as_ref().expect("pushed").rules;
    for (k, _) in &e.params {
        if (FEE_RESOURCE_BASE + 1..=FEE_RESOURCE_BASE + u16::from(MAX_FEE_RESOURCE_ID)).contains(k) {
            let id = (k - FEE_RESOURCE_BASE) as u8;
            let of = |r: &Rules| r.fee_resources.iter().find(|(i, _)| *i == id).map(|(_, f)| *f);
            let fixed =
                |f: &crate::rules::FeeResourceParams| (f.kind, f.section_id, f.min_base_fee, f.change_denominator);
            if of(was).zip(of(now)).is_none_or(|(a, b)| fixed(&a) != fixed(&b)) {
                bad.push(format!("feeResource.{id}: only the target and maximum change"));
            }
        }
        if (SECTION_CAP_BASE + 1..=SECTION_CAP_BASE + SECTIONS as u16).contains(k) {
            let n = k - SECTION_CAP_BASE;
            if (was.section_cap(n).max_items == 0) != (now.section_cap(n).max_items == 0) {
                bad.push(format!("sectionCap.{n}: opens or closes a section"));
            }
        }
    }
    // The merged schedule's check: the entries before, as checked, the
    // item, then those after it; decoding errors alone when there are any.
    let (mut errors, mut faults) = (Vec::new(), Vec::new());
    if !after.is_empty() {
        let mut rest = t.clone();
        for x in after {
            let s = rest.push(x);
            errors.extend(s.error);
            faults.extend(s.faults);
        }
    }
    if !before.errors.is_empty() || !errors.is_empty() {
        bad.extend(before.errors.iter().cloned().chain(errors));
    } else {
        bad.extend(before.faults.iter().cloned().chain(step.faults).chain(faults));
    }
    (bad, Some(t))
}

/// `release` and `taken` in activation order, stable: the reference's
/// merged schedule without the item.
fn by_time<'a>(release: &'a [Entry], taken: &'a [Entry]) -> Vec<&'a Entry> {
    let mut all: Vec<&Entry> = release.iter().chain(taken).collect();
    all.sort_by_key(|x| x.activation_time_ms);
    all
}

/// Whether a node takes entry `e` of a verified release list (3.3), given
/// its release's entries (entry 0 first) and the list entries it took
/// earlier in the same pass; `published_ms` is the list's `published` x
/// 1,000. Returns what fails, empty when it is taken. Linear in the
/// entries; `take_list` keeps the state between items instead.
pub fn check_list_entry(
    release: &[Entry],
    taken: &[Entry],
    e: &Entry,
    announced_ms: u64,
    published_ms: u64,
    network_id: B32,
) -> Vec<String> {
    let same = same_activation(release.iter().chain(taken), e);
    let all = by_time(release, taken);
    let mut before = Before::new(network_id);
    for x in all.iter().filter(|x| x.activation_time_ms < e.activation_time_ms) {
        before.push(x);
    }
    let after: Vec<&Entry> = all.into_iter().filter(|x| x.activation_time_ms > e.activation_time_ms).collect();
    list_entry_faults(&before, &after, &same, release.first(), e, announced_ms, published_ms).0
}

/// Which entries of one verified list a node takes (3.3), given its
/// release's entries: `Ok((taken, failures per item))`, or `Err(reasons)`
/// when the node ignores the list's `chainSchedule` whole. An entry the
/// release holds byte for byte passes and is not taken again. The items
/// ascend, so the entries before each are those before the last plus what
/// came between: one running schedule serves every item, and an item costs
/// only itself and the release's entries after it.
#[allow(clippy::type_complexity)]
pub fn take_list(
    release: &[Entry],
    items: &[ListItem],
    published_ms: u64,
    network_id: B32,
) -> Result<(Vec<Entry>, Vec<Vec<String>>), Vec<String>> {
    if items.windows(2).any(|w| w[1].entry.activation_time_ms <= w[0].entry.activation_time_ms) {
        return Err(vec!["entries not strictly ascending by activation".into()]);
    }
    let rel = by_time(release, &[]);
    let mut fed = 0;
    let mut before = Before::new(network_id);
    let (mut taken, mut results): (Vec<Entry>, Vec<Vec<String>>) = (Vec::new(), Vec::new());
    // The taken entries by slot and by time, so an item finds those it
    // shares an activation with without a pass over them.
    let (mut by_slot, mut by_ms) = (BTreeMap::<u64, Vec<usize>>::new(), BTreeMap::<u64, Vec<usize>>::new());
    for it in items {
        let e = &it.entry;
        while fed < rel.len() && rel[fed].activation_time_ms < e.activation_time_ms {
            before.push(rel[fed]);
            fed += 1;
        }
        let in_release = same_activation(release.iter(), e);
        let mut near: Vec<usize> = by_slot.get(&e.activation_slot).into_iter().flatten().copied().collect();
        near.extend(by_ms.get(&e.activation_time_ms).into_iter().flatten().copied());
        near.sort_unstable();
        near.dedup();
        let mut same = in_release.clone();
        same.extend(near.into_iter().map(|i| &taken[i]));
        let after: Vec<&Entry> =
            rel[fed..].iter().copied().filter(|x| x.activation_time_ms > e.activation_time_ms).collect();
        let (f, tail) = list_entry_faults(&before, &after, &same, release.first(), e, it.announced_ms, published_ms);
        if f.is_empty() && in_release.is_empty() {
            // Taken, so it checked clean over a clean before: its state is
            // the next item's before. `list_entry_faults` gives no state
            // only for an item that shares its activation with an entry it
            // is checked against, or that faults. With no release entry
            // there, `same` holds only earlier items of this list taken at
            // its slot; items strictly ascend by activation time, so such
            // an item's leaf differs from this one's and it faulted
            // ("differs from the entry another source holds"). A clean item
            // here always has its state.
            before.tail = tail.expect("a clean item with no entry at its activation has its state");
            by_slot.entry(e.activation_slot).or_default().push(taken.len());
            by_ms.entry(e.activation_time_ms).or_default().push(taken.len());
            taken.push(e.clone());
        }
        results.push(f);
    }
    Ok((taken, results))
}

/// A new list against the lists the node verified before it, each
/// `(publishedMs, items)` (3.3): every earlier entry is kept with its
/// `announcedMs`, and no entry new to a list was announced at or before
/// the `published` time of an earlier list that lacked it. On any failure
/// the node ignores the new list's `chainSchedule` whole and keeps the
/// last list that passed. `check_list_history_pruned` with no release.
pub fn check_list_history(earlier: &[(u64, Vec<ListItem>)], items: &[ListItem]) -> Vec<String> {
    check_list_history_pruned(earlier, items, &[])
}

/// `check_list_history` given the node's release's entries (3.3): an entry
/// the new list drops is pruned and breaks no rule when the release
/// carries it, byte for byte, or carries an entry of its own for the same
/// activation, which overrides it. So a list may drop
/// an entry every supported release carries, and a bad entry the releases
/// replaced.
pub fn check_list_history_pruned(
    earlier: &[(u64, Vec<ListItem>)],
    items: &[ListItem],
    release: &[Entry],
) -> Vec<String> {
    // As the reference's dicts: a leaf's last `announcedMs`, its first
    // place in the list.
    fn by_leaf(items: &[ListItem]) -> (Vec<B32>, BTreeMap<B32, u64>) {
        let (mut order, mut ann) = (Vec::new(), BTreeMap::new());
        for it in items {
            let leaf = it.entry.leaf();
            if ann.insert(leaf, it.announced_ms).is_none() {
                order.push(leaf);
            }
        }
        (order, ann)
    }
    let mut bad = Vec::new();
    let (_, new) = by_leaf(items);
    let leaves: Vec<B32> = items.iter().map(|it| it.entry.leaf()).collect();
    let carried: BTreeSet<B32> = release.iter().map(Entry::leaf).collect();
    let overridden: BTreeSet<u64> = release.iter().map(|e| e.activation_slot).collect();
    for (published, old_items) in earlier {
        let (old_order, old) = by_leaf(old_items);
        let slots: BTreeMap<B32, u64> =
            old_items.iter().map(|it| (it.entry.leaf(), it.entry.activation_slot)).collect();
        for leaf in &old_order {
            // Pruned (3.3): dropped by the new list, and the release carries
            // it or its own entry for the same activation.
            if !new.contains_key(leaf) && (carried.contains(leaf) || overridden.contains(&slots[leaf])) {
                continue;
            }
            if new.get(leaf) != old.get(leaf) {
                bad.push(format!("drops or changes an entry of the list published at {published}"));
            }
        }
        for (it, leaf) in items.iter().zip(&leaves) {
            let ann = it.announced_ms;
            if !old.contains_key(leaf) && ann <= *published {
                bad.push(format!("an entry announced at {ann}, which the list published at {published} lacked"));
            }
        }
    }
    bad
}

// ------------------------------------------- a release's own entries

/// The activation slot and time of an entry whose day is unset.
/// It is never a UTC day start, so `check` refuses such an
/// entry anyway; `node_schedule` and `check_cut` name it, so it can never
/// activate or ship by accident. The decoder reads it as any value, as the
/// reference's does.
pub const PLACEHOLDER: u64 = u64::MAX;

/// Whether `e` is a placeholder: its activation slot or time is
/// `PLACEHOLDER`.
pub fn is_placeholder(e: &Entry) -> bool {
    e.activation_slot == PLACEHOLDER || e.activation_time_ms == PLACEHOLDER
}

/// A placeholder's refusal, entry `i` by its index.
pub fn placeholder_fault(i: usize) -> String {
    format!("entry {i}: a placeholder (no activation day given)")
}

/// Rule version 3's entry (P61 3.2, the reference's
/// `RULE_V3_ENTRY`): `proposerWindowEpochs` 4 (0x040C), `vestDivisor` 90
/// (0x0904), `offRosterWorkBps` 2,000 (0x090B) and `vestRule` 2 (0x090C),
/// each a uint16, keys ascending.
pub const RULE_V3_ENTRY: [(u16, u16); 4] = [(0x040C, 4), (0x0904, 90), (0x090B, 2_000), (0x090C, 2)];

/// Rule version 4's entry (3.3, the reference's `RULE_V4_ENTRY`):
/// `backupDelayMs` 15,000 (0x0105), a uint32, so 4 bytes, 8.2's backup
/// maker at 15 s.
pub const RULE_V4_ENTRY: [(u16, u32); 1] = [(crate::params::BACKUP_DELAY_MS, 15_000)];

/// Rule version 12's entry beside its own keys (3.2, the reference's
/// `RULE_V12_ENTRY`): two keys of earlier rows,
/// importRecordsPerBlock 6,293 (0x061D, uint32), the largest that keeps the
/// worst block's commit records at 23,676, 100 under the limit, and
/// awardWalkDaysMax 1 (0x090D, uint16), so each walk of the settle takes
/// one day (7.5). `versions::row12_params` writes each at its key's width.
pub const RULE_V12_ENTRY: [(u16, u64); 2] =
    [(crate::params::IMPORT_RECORDS_PER_BLOCK, 6_293), (crate::params::AWARD_WALK_DAYS_MAX, 1)];

/// Rule version 5's TDH keys (3.2, 8.10; the one-chain design 2.3), keys
/// ascending, each value at its key's CE width (`rule_v5_params`):
/// tdhApplyFromMs 0 (0x0A01, uint32: the apply needs no hour once the
/// chain's attestations decide it), tdhAgreeMode 1 (0x0A04, uint8),
/// tdhPendingDays 7, tdhAttestItemsMax 2, tdhAttestKeysMax 4,096,
/// tdhFloorNum 3 and tdhFloorDen 4 (0x0A05-0x0A09, uint16).
pub const RULE_V5_ENTRY: [(u16, u64); 7] = [
    (0x0A01, 0),
    (crate::params::TDH_AGREE_MODE, 1),
    (0x0A05, 7),
    (0x0A06, 2),
    (0x0A07, 4_096),
    (0x0A08, 3),
    (0x0A09, 4),
];

/// The fee floors rule version 5's entry carries: feeResource.1 and
/// feeResource.2 (0x0711, 0x0712), each a whole FeeResource value at
/// `rules::RULE_V5_FEE_RESOURCES`, the floors 100 times lower (P61 3.2),
/// keys ascending. An entry that raises the rule version may change a
/// floor: the list's rule, a resource's target and maximum alone, binds
/// only list entries (3.3), and 3.2 and 3.4 tie no fee resource to the
/// entry before it. `rule_v5_params` merges it with `RULE_V5_ENTRY`.
pub fn rule_v5_fee_params() -> Vec<Param> {
    crate::rules::RULE_V5_FEE_RESOURCES
        .iter()
        .map(|(id, f)| (crate::params::FEE_RESOURCE_BASE + u16::from(*id), crate::params::encode_fee_resource(f)))
        .collect()
}

/// Rule version 5's entry's params: `RULE_V5_ENTRY`, each value encoded at
/// its key's CE width, and the fee floors (`rule_v5_fee_params`), one list,
/// keys strictly ascending.
pub fn rule_v5_params() -> Vec<Param> {
    let mut params: Vec<Param> = RULE_V5_ENTRY
        .iter()
        .map(|&(k, v)| {
            let width = crate::params::key_type(k).expect("a rule version 5 key").width();
            (k, v.to_be_bytes()[8 - width..].to_vec())
        })
        .collect();
    params.extend(rule_v5_fee_params());
    params.sort_by_key(|(k, _)| *k);
    params
}

/// The params a release's entry for `rule_version` carries: its row's in
/// the first chain's table (`versions::entry_params`): rule version 2's
/// none (8.1's join rules change no value), rule version 3's
/// `RULE_V3_ENTRY`, rule version 4's `RULE_V4_ENTRY`, rule version 5's
/// `rule_v5_params`. `None` for a rule version this release builds no
/// entry for, the switch's among them.
fn rule_params(rule_version: u32) -> Option<Vec<Param>> {
    crate::versions::entry_params(rule_version)
}

/// Rule version `rule_version`'s entry after the schedule `before`, its
/// params the rule version's own (`rule_params`), activating at the start
/// of UTC day `day`, at the slot `before`'s clock gives that time (3.4
/// rule 4: the last entry's slot plus the slots since its time). `None`
/// for `day` gives a placeholder (`PLACEHOLDER`). Errs when `before` has no
/// entry or its last is a placeholder, when the day does not start after
/// the last entry's activation or at one of its slots, when the version is
/// not the last entry's plus one, or when this release builds no entry for
/// it. Whether the schedule with it is valid is `check`'s.
pub fn rule_entry(before: &Schedule, rule_version: u32, day: Option<u32>) -> Result<Entry, String> {
    let i = before.entries.len().checked_sub(1).ok_or_else(|| NO_ENTRY_0.to_string())?;
    let last = &before.entries[i];
    if is_placeholder(last) {
        return Err(format!("entry {i}, the last, is a placeholder: no entry can follow it"));
    }
    if last.rule_version.checked_add(1) != Some(rule_version) {
        return Err(format!("rule version {rule_version} is not the next after entry {i}'s {}", last.rule_version));
    }
    let params = rule_params(rule_version).ok_or_else(|| format!("no entry for rule version {rule_version}"))?;
    let Some(day) = day else {
        return Ok(Entry::new(rule_version, params, PLACEHOLDER, PLACEHOLDER));
    };
    let ms = u64::from(day) * DAY_MS;
    let dt = ms
        .checked_sub(last.activation_time_ms)
        .filter(|dt| *dt > 0)
        .ok_or_else(|| format!("day {day} does not start after entry {i}'s activation"))?;
    let slot_ms = u64::from(before.sets[i].slot_ms);
    if slot_ms == 0 || dt % slot_ms != 0 {
        return Err(format!("day {day} does not start at one of entry {i}'s slots"));
    }
    let slot = last.activation_slot.checked_add(dt / slot_ms).ok_or_else(|| format!("day {day}: a slot past u64"))?;
    Ok(Entry::new(rule_version, params, slot, ms))
}

/// Entry `e` with ethStart (0x1201) set to `start`, when it carries the key
/// (the Ethereum input's row's entry, whose own ethStart is zero, which
/// 3.2's rule (2) refuses: the release tooling sets it at the cut); any
/// other entry as it is. A test that builds every row's entry with
/// `rule_entry` and checks the schedule gives the row a start this way.
pub fn with_eth_start(e: Entry, start: &crate::rules::EthStart) -> Entry {
    let key = crate::params::ETH_START;
    if !e.params.iter().any(|(k, _)| *k == key) {
        return e;
    }
    let params = e
        .params
        .iter()
        .map(|(k, v)| if *k == key { (*k, crate::params::encode_eth_start(start)) } else { (*k, v.clone()) })
        .collect();
    Entry::new(e.rule_version, params, e.activation_slot, e.activation_time_ms)
}

/// A non-zero ethStart for tests' schedules (`with_eth_start`): block 1,
/// stamped at 1 s.
pub const TEST_ETH_START: crate::rules::EthStart = crate::rules::EthStart { number: 1, hash: [0x5a; 32], timestamp: 1 };

/// Rule version `rule_version`'s entry as `rule_entry` builds it, with
/// importFileHash (0x061B) set to `file_hash`: the data cut's entry for
/// rule version 6 and a devnet's `--identities` file (1.14), so both build
/// the same bytes. Errs as `rule_entry` does, and when the version's entry
/// sets no importFileHash.
pub fn rule_entry_with_import(
    before: &Schedule,
    rule_version: u32,
    day: Option<u32>,
    file_hash: B32,
) -> Result<Entry, String> {
    let e = rule_entry(before, rule_version, day)?;
    let mut params = e.params;
    let hash = params
        .iter_mut()
        .find(|(k, _)| *k == crate::params::IMPORT_FILE_HASH)
        .ok_or_else(|| format!("rule version {rule_version}'s entry sets no importFileHash"))?;
    hash.1 = file_hash.to_vec();
    Ok(Entry::new(rule_version, params, e.activation_slot, e.activation_time_ms))
}

/// The schedule a node runs (P61 3.3, the reference's
/// `Schedule(sorted(release + taken)).check()`): its release's entries,
/// entry 0 first, and the list entries it took (`take_list`), in
/// activation order. Refused, with every reason:
/// - a placeholder (`placeholder_fault`, `i` its index in `release`, then
///   in `taken` after them);
/// - an entry 0 that is not `genesis_entry0`, byte for byte;
/// - a list entry for an activation the release holds another entry for
///   (one the release holds byte for byte counts once, as `take_list` never
///   takes it again);
/// - or what `check` finds. That includes a release that repeats an entry
///   or holds two for one activation: each counts, so the schedule's
///   activation times don't strictly increase.
pub fn node_schedule(
    release: &[Entry],
    taken: &[Entry],
    genesis_entry0: &Entry,
    network_id: B32,
) -> Result<Schedule, Vec<String>> {
    let mut bad: Vec<String> = release
        .iter()
        .chain(taken)
        .enumerate()
        .filter(|(_, e)| is_placeholder(e))
        .map(|(i, _)| placeholder_fault(i))
        .collect();
    match release.first() {
        None => bad.push(NO_ENTRY_0.into()),
        Some(e0) if e0 != genesis_entry0 => bad.push(NOT_GENESIS.into()),
        Some(_) => {}
    }
    if !bad.is_empty() {
        return Err(bad);
    }
    // Across the two sources only: a list entry the release holds byte for
    // byte goes, one that differs from the release's for its activation is
    // refused. The release's own entries all stay.
    let mut kept = Vec::with_capacity(taken.len());
    for (j, t) in taken.iter().enumerate() {
        let same = |r: &&Entry| r.activation_slot == t.activation_slot || r.activation_time_ms == t.activation_time_ms;
        match release.iter().enumerate().find(|(_, r)| same(r)) {
            Some((_, r)) if r == t => {}
            Some((i, r)) => bad.push(format!(
                "the release's entry {i} (slot {}, time {} ms) and the list's entry {j} (slot {}, time {} ms) \
                 share an activation and differ",
                r.activation_slot, r.activation_time_ms, t.activation_slot, t.activation_time_ms
            )),
            None => kept.push(t.clone()),
        }
    }
    if !bad.is_empty() {
        return Err(bad);
    }
    let sched = Schedule::new(by_time(release, &kept).into_iter().cloned().collect(), network_id);
    let faults = sched.check();
    if faults.is_empty() {
        Ok(sched)
    } else {
        Err(faults)
    }
}

/// `node_schedule`'s and `check_cut`'s words for an entry 0 that is not
/// the genesis entry.
pub const NOT_GENESIS: &str = "entry 0 is not the genesis entry";

/// The cut's check of a release's ScheduleFile (P61 3.3). Every failure,
/// in words; empty when the file may ship:
/// - the file decodes;
/// - its entry 0 is `genesis_entry0`, byte for byte;
/// - it carries `previous`'s entries (the last release's file) as its
///   prefix, byte for byte, since releases only append; with `None`, the
///   first release with a file, the prefix is entry 0 alone;
/// - no entry is a placeholder (`placeholder_fault`), and none is dated
///   after one;
/// - its entries before the first placeholder pass `check` in activation
///   order, as every node runs them (`node_schedule`, the reference's
///   `sorted`). A file need not ascend: 3.3's publisher rules keep the
///   previous file's entries in place and append each list entry announced
///   since, which may activate before them. A repeated entry, or two for
///   one activation, is still refused, since their times don't strictly
///   increase. `check`'s faults name each entry by its index in the file;
///   an entry that sorts at or before entry 0, which `check` would read as
///   the schedule's entry 0, is named too, in `take_list`'s words.
///
/// 3.3's notice rules are the release tooling's, not checked here.
pub fn check_cut(file: &[u8], previous: Option<&[u8]>, genesis_entry0: &Entry, network_id: B32) -> Vec<String> {
    let entries = match decode_schedule_file(file) {
        Ok(x) => x,
        Err(e) => return vec![format!("the schedule file does not decode: {e}")],
    };
    let prefix = match previous.map(decode_schedule_file) {
        None => Vec::new(),
        Some(Ok(x)) => x,
        Some(Err(e)) => return vec![format!("the previous release's schedule file does not decode: {e}")],
    };
    let mut bad = Vec::new();
    if entries.first() != Some(genesis_entry0) {
        bad.push(NOT_GENESIS.to_string());
    }
    if prefix.first().is_some_and(|p0| p0 != genesis_entry0) {
        bad.push("the previous release's entry 0 is not the genesis entry".to_string());
    }
    for (i, p) in prefix.iter().enumerate().skip(1) {
        if entries.get(i) != Some(p) {
            bad.push(format!("entry {i}: the previous release carried another entry here, and releases only append"));
        }
    }
    let mut placeholder_seen = false;
    for (i, e) in entries.iter().enumerate() {
        if is_placeholder(e) {
            bad.push(placeholder_fault(i));
            placeholder_seen = true;
        } else if placeholder_seen {
            bad.push(format!("entry {i}: dated after a placeholder"));
        }
    }
    // The entries before the first placeholder, in activation order (a
    // stable sort, as `by_time`); each one after it is named above.
    let dated = entries.iter().position(is_placeholder).unwrap_or(entries.len());
    let mut order: Vec<usize> = (0..dated).collect();
    order.sort_by_key(|&i| entries[i].activation_time_ms);
    if let Some(e0) = entries.first() {
        for (i, e) in entries.iter().enumerate().take(dated).skip(1) {
            if e.activation_time_ms <= e0.activation_time_ms {
                bad.push(format!("entry {i}: activates at or before genesis"));
            }
        }
    }
    let sorted: Vec<Entry> = order.iter().map(|&i| entries[i].clone()).collect();
    bad.extend(Schedule::new(sorted, network_id).check().into_iter().map(|f| in_file(&f, &order)));
    bad
}

/// `check`'s fault `f` with its "entry k" (k in activation order) renamed
/// to the entry's index in the file, `order[k]`.
fn in_file(f: &str, order: &[usize]) -> String {
    let renamed = f.strip_prefix("entry ").and_then(|rest| {
        let (k, tail) = rest.split_once(':')?;
        Some(format!("entry {}:{tail}", order.get(k.parse::<usize>().ok()?)?))
    });
    renamed.unwrap_or_else(|| f.to_string())
}

impl Schedule {
    /// The entries not yet activated at slot `s`, in order: what a node
    /// shows as coming, each with its rule version and activation.
    pub fn pending(&self, s: u64) -> &[Entry] {
        &self.entries[self.activated(s).len()..]
    }
}

/// Builds the same history for every test that appends a trial rule.
/// Check the complete file first, then pin the first 18 entries to the
/// bytes that shipped with 0.31.16. The current file can carry later rows.
#[cfg(any(test, feature = "test-utils"))]
pub fn released_through_eighteen() -> Vec<Entry> {
    use sha2::{Digest, Sha256};
    let bytes = include_bytes!("../../chain-node/release/schedule.bin");
    let rows = decode_schedule_file(bytes).unwrap();
    assert_eq!(encode_schedule_file(&rows).unwrap().as_slice(), bytes);
    let prior = &rows[..18];
    let file = encode_schedule_file(prior).unwrap();
    let expected = "0x6fddc88ad07ec294dffdc5b86f63609c097d2a71dd9266330eb7e7cc6eaadb9e";
    assert_eq!(crate::hash::hex(&Sha256::digest(file)), expected);
    prior.to_vec()
}

/// Appends to a test schedule that ends in row 19's entry the rows after
/// row 19 before the first chain's switch, a day apart and each with its
/// row's parameters as `versions::entry_params` gives them (none while the
/// switch follows row 19), and returns the
/// activation slot and time a day after the last entry, the earliest the
/// switch can take.
#[cfg(any(test, feature = "test-utils"))]
pub fn rows_to_switch(rows: &mut Vec<Entry>, slots_per_day: u64) -> (u64, u64) {
    let row19 = rows.last().expect("row 19's entry").clone();
    assert_eq!(row19.rule_version, 19, "a schedule that ends in row 19's entry");
    for (v, k) in (20..crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION).zip(1u64..) {
        let (slot, ms) = (row19.activation_slot + k * slots_per_day, row19.activation_time_ms + k * DAY_MS);
        let mut values = crate::versions::entry_params(v).unwrap_or_default();
        // The earlier rehearsal does not register the additional action keys.
        if !crate::versions::JOINT_KEYS.iter().all(|k| row19.params.iter().any(|(key, _)| key == k)) {
            values.retain(|(key, _)| crate::params::registered_keys(row19.rule_version).contains(key));
        }
        rows.push(Entry::new(v, values, slot, ms));
    }
    let last = rows.last().expect("an entry");
    (last.activation_slot + slots_per_day, last.activation_time_ms + DAY_MS)
}

/// The rule set `rows_to_switch`'s rows put in force over `r`, row 19's:
/// each row's parameters applied in turn, at the rule version before the
/// switch (`r` itself while the switch follows row 19).
#[cfg(any(test, feature = "test-utils"))]
pub fn rules_before_switch(r: &Rules) -> Rules {
    rules_before_switch_at(r, 0)
}

/// Apply the intervening rows to a synthetic calendar. A first-chain
/// calendar supplies the first action midnight used by `rows_to_switch`.
#[cfg(any(test, feature = "test-utils"))]
pub fn rules_before_switch_at(r: &Rules, first_action_ms: u64) -> Rules {
    let mut held = r.clone();
    let regular = r.joint_19() && r.network_id == crate::ids::NETWORK_ID_CHAIN_1;
    for v in 20..crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        held.version = v;
        let mut values = crate::versions::entry_params(v).unwrap_or_default();
        if regular {
            held.define(crate::versions::definition(v).expect("an intervening row"));
            if crate::actions::candidate(v) && held.actions_since_ms == 0 {
                assert_ne!(first_action_ms, 0, "give the first action midnight");
                held.actions_since_ms = first_action_ms;
            }
        } else {
            values.retain(|(key, _)| held.registered().contains(key));
        }
        held.apply_params(&values).expect("the row's parameters");
    }
    held
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::registered_keys;

    fn e0() -> Entry {
        let r = Rules::v1([5; 32]);
        Entry::new(1, r.params(), 0, u64::from(r.issuance_start_day) * DAY_MS)
    }

    /// 3.2 (the draft rules lines 38214-38221, the
    /// reference's `_divisors_ok` and `prev_ok`): an entry after one whose
    /// slotMs is 0 meets every rule but the two that read the slot before
    /// it. Its activation slot, 8,640 here where 2,880 would be right, and
    /// maxCandidates against entry 0's, which a zero slot makes immense,
    /// are not checked; the rest are.
    #[test]
    fn an_entry_after_a_zero_slot_is_not_divided_by_it() {
        let mut r = Rules::v1([5; 32]);
        r.slot_ms = 0;
        let e0 = Entry::new(1, r.params(), 0, u64::from(r.issuance_start_day) * DAY_MS);
        let e1 = Entry::new(1, vec![(0x0101, 30_000u32.to_be_bytes().to_vec())], 8_640, e0.activation_time_ms + DAY_MS);
        let got = Schedule::new(vec![e0, e1], [5; 32]).check();
        assert_eq!(got, ["entry 0: slotMs is a whole number of seconds, at least 1 s"]);
    }

    /// A later entry's own zero slot (3.2, the draft rules
    /// lines 38214-38221): entry 1 setting slotMs 0 is refused for that alone,
    /// whatever it breaks of the rules after its rule set's, as entry 0 is.
    /// Here 30 s off a UTC day start, at the slot that time gives, and at a
    /// wrong activation slot at a day start: each gives entry 1's slotMs
    /// failure alone. The shapes of invalidSchedules 141 and 142
    /// (spec_schedule replays them).
    #[test]
    fn a_later_entry_with_a_zero_slot_is_refused_for_that_alone() {
        let e0 = e0();
        let t = e0.activation_time_ms;
        let day_slots = DAY_MS / u64::from(Rules::v1([5; 32]).slot_ms);
        let zero = vec![(0x0101, 0u32.to_be_bytes().to_vec())];
        let alone = ["entry 1: slotMs is a whole number of seconds, at least 1 s"];
        let off_day = Entry::new(1, zero.clone(), day_slots + 1, t + DAY_MS + 30_000);
        assert_eq!(Schedule::new(vec![e0.clone(), off_day], [5; 32]).check(), alone, "30 s off a UTC day start");
        let wrong_slot = Entry::new(1, zero, day_slots + 7, t + DAY_MS);
        assert_eq!(Schedule::new(vec![e0, wrong_slot], [5; 32]).check(), alone, "a wrong activation slot");
    }

    /// [e0, e1 setting slotMs 0, e2 setting slotMs 30,000 and `with`, at
    /// slot `e2_slot`, `e2_off` ms into its day]: e2 follows an entry
    /// refused for a zero slot.
    fn after_a_zero_slot(with: Vec<(u16, Vec<u8>)>, e2_slot: u64, e2_off: u64) -> Vec<String> {
        let e0 = e0();
        let t = e0.activation_time_ms;
        let day_slots = DAY_MS / u64::from(Rules::v1([5; 32]).slot_ms);
        let e1 = Entry::new(1, vec![(0x0101, 0u32.to_be_bytes().to_vec())], day_slots, t + DAY_MS);
        let mut p2 = vec![(0x0101, 30_000u32.to_be_bytes().to_vec())];
        p2.extend(with);
        let e2 = Entry::new(1, p2, e2_slot, t + 2 * DAY_MS + e2_off);
        Schedule::new(vec![e0, e1, e2], [5; 32]).check()
    }

    /// The previous-entry path (3.2): the entry after
    /// one refused for a zero divisor is checked as usual, its
    /// minTxRuleVersion among its rules, but for its activation slot and
    /// maxCandidates against the previous entry's. The shapes of
    /// invalidSchedules 138 to 140 (spec_schedule replays them): one
    /// breaking minTxRuleVersion fails for it beside entry 1's zero slot;
    /// one at any activation slot gives entry 1's failure alone; one off a
    /// UTC day start fails for that too. Here minTxRuleVersion's rule is the
    /// rule set's (`rule_faults`), above the guard, so only the third tells
    /// the split from skipping every rule after a zero entry.
    #[test]
    fn an_entry_after_a_zero_slot_meets_its_other_rules() {
        let one = "entry 1: slotMs is a whole number of seconds, at least 1 s";
        assert_eq!(
            after_a_zero_slot(vec![(0x0601, 2u32.to_be_bytes().to_vec())], 5_760, 0),
            [one, "entry 2: 1 <= minTxRuleVersion <= ruleVersion"],
            "minTxRuleVersion"
        );
        assert_eq!(after_a_zero_slot(vec![], 12_345, 0), [one], "any activation slot");
        assert_eq!(
            after_a_zero_slot(vec![], 5_760, 30_000),
            [one, "entry 2: not at a UTC day boundary"],
            "a UTC day start"
        );
    }

    #[test]
    fn a_file_round_trips_and_refuses_what_is_not_one() {
        let e1 = Entry::new(1, vec![(0x0201, vec![0, 0, 0x80, 0])], 8_640, e0().activation_time_ms + DAY_MS);
        let f = encode_schedule_file(&[e0(), e1.clone()]).unwrap();
        assert_eq!(decode_schedule_file(&f), Ok(vec![e0(), e1.clone()]));
        assert_eq!(decode_schedule_file(&f[..f.len() - 1]), Err(FileError::Truncated));
        assert_eq!(decode_schedule_file(&[f.as_slice(), &[0]].concat()), Err(FileError::Trailing));
        let mut other = f.clone();
        other[1] = 0x12;
        assert_eq!(decode_schedule_file(&other), Err(FileError::Schema));
        assert_eq!(encode_schedule_file(&vec![e1.clone(); MAX_ENTRIES + 1]), Err(FileError::TooLarge));
        let items = [ListItem { entry: e1, announced_ms: 7 }];
        let l = encode_list_schedule(&items).unwrap();
        assert_eq!(decode_list_schedule(&l), Ok(items.to_vec()));
        assert_eq!(decode_list_schedule(&f), Err(FileError::Schema));
    }

    /// 3.3's start of the chain (midDayGenesis): entry 0 at any epoch
    /// boundary of its day at least one epoch before the day's roster fix;
    /// a later entry still at a UTC day boundary.
    #[test]
    fn entry_0_starts_at_an_epoch_boundary_of_its_day_before_its_fix() {
        let r = Rules::v1([5; 32]);
        let day0 = u64::from(r.issuance_start_day) * DAY_MS;
        let (epoch, fix) = (r.epoch_ms(), u64::from(r.roster_fix_ms));
        assert_eq!((epoch, fix), (240_000, 22 * 3_600_000), "the launch values: 4-minute epochs, the fix at 22:00");
        let at = |ms: u64| Schedule::new(vec![Entry::new(1, r.params(), 0, day0 + ms)], [5; 32]).check();
        let (none, refused) = (Vec::<String>::new(), vec![ENTRY_0_IN_ITS_DAY.to_string()]);
        assert_eq!(at(0), none, "the day's start");
        assert_eq!(at(12 * 3_600_000), none, "12:00, an epoch boundary");
        assert_eq!(at(12 * 3_600_000 + 60_000), refused, "12:01");
        // An epoch before the fix passes, 21:56; the next boundary, the fix
        // itself, is refused, and so is any later one.
        assert_eq!(at(fix - epoch), none, "21:56");
        assert_eq!(at(fix - epoch + 60_000), refused, "21:57, off a boundary");
        assert_eq!(at(fix), refused, "22:00");
        assert_eq!(at(fix + epoch), refused, "22:04");
        assert_eq!(at(DAY_MS - epoch), refused, "the day's last epoch");
        // A rosterFixMs below one epoch, where the reference's `rosterFixMs
        // - epoch` would go below 0: every entry 0 is refused, with no
        // underflow, at its day's start too (the reference holds the
        // day's start to the fix, invalidSchedules[134]: 00:00 under a
        // 2-minute fix and a 4-minute epoch).
        for tiny in [0, 1, 60_000, 120_000, epoch - 1] {
            let mut t = r.clone();
            t.roster_fix_ms = u32::try_from(tiny).unwrap();
            let at = |ms: u64| Schedule::new(vec![Entry::new(1, t.params(), 0, day0 + ms)], [5; 32]).check();
            for ms in [0, epoch, 12 * 3_600_000, DAY_MS - epoch] {
                assert!(at(ms).contains(&ENTRY_0_IN_ITS_DAY.to_string()), "fix {tiny}, at {ms}");
            }
        }
        // A fix at exactly one epoch: the day's start passes, an epoch
        // before it.
        let mut one = r.clone();
        one.roster_fix_ms = u32::try_from(epoch).unwrap();
        let at_one = Schedule::new(vec![Entry::new(1, one.params(), 0, day0)], [5; 32]).check();
        assert!(!at_one.contains(&ENTRY_0_IN_ITS_DAY.to_string()), "{at_one:?}");
        // The bound counts the epoch: under a fix at 22:02, off an epoch
        // boundary, entry 0 at 22:00 starts before the fix but less than
        // an epoch before it, so it is refused; at 21:56 it passes.
        // A bound of `into_day >= rosterFixMs`, the epoch dropped, would
        // pass 22:00 (lean.entry0UnderAnEpochBeforeFix).
        let mut late = r.clone();
        late.roster_fix_ms = 22 * 3_600_000 + 120_000;
        let at_late = |ms: u64| Schedule::new(vec![Entry::new(1, late.params(), 0, day0 + ms)], [5; 32]).check();
        assert!(at_late(22 * 3_600_000).contains(&ENTRY_0_IN_ITS_DAY.to_string()), "22:00 under a 22:02 fix");
        assert!(!at_late(22 * 3_600_000 - epoch).contains(&ENTRY_0_IN_ITS_DAY.to_string()), "21:56");
        // A later entry mid-day, even at an epoch boundary, is refused.
        let e1 = Entry::new(1, vec![(0x0201, vec![0, 0, 0x80, 0])], 8_640 * 3, day0 + 3 * DAY_MS + 12 * 3_600_000);
        let both = Schedule::new(vec![e0(), e1], [5; 32]).check();
        assert!(both.contains(&"entry 1: not at a UTC day boundary".to_string()), "{both:?}");
    }

    /// Entry 0 without `key`, the rest rule version 1's but `with`'s
    /// values, which entry 0's own rules, not checked, would not see.
    fn without(key: u16, with: &[(u16, Vec<u8>)]) -> Entry {
        let mut e = e0();
        e.params.retain(|(k, _)| *k != key);
        for (k, v) in with {
            e.params.iter_mut().find(|(p, _)| p == k).expect("a v1 key").1 = v.clone();
        }
        e.params_hash = params_hash(&e.params);
        e
    }

    /// 3.4 (the draft rules lines 39631-39636, the
    /// reference's `prev_keys`): every key of rule version 1's 81 missing
    /// from entry 0, then set by entry 1 to its value at the next day's
    /// start, at the right slot and a slot off. Each of the 162 gives
    /// entry 0's failure alone: entry 0 meets no other rule, and entry 1 no
    /// rule that reads entry 0's values, though entry 0's rule set holds
    /// rule version 1's value for the key here.
    #[test]
    fn every_v1_key_missing_from_entry_0_is_refused_alone() {
        let v1 = Rules::v1([5; 32]);
        let all = e0().params;
        assert_eq!(all.iter().map(|(k, _)| *k).collect::<Vec<_>>(), v1.registered());
        assert_eq!(all.len(), 81);
        let t = e0().activation_time_ms;
        let day_slots = DAY_MS / u64::from(v1.slot_ms);
        let mut differ = Vec::new();
        for (key, value) in &all {
            for slot in [day_slots, day_slots + 1] {
                let e1 = Entry::new(1, vec![(*key, value.clone())], slot, t + DAY_MS);
                let got = Schedule::new(vec![without(*key, &[]), e1], [5; 32]).check();
                if got != ["entry 0: 1 registered keys without a value"] {
                    differ.push(format!("0x{key:04X} at slot {slot}: {got:?}"));
                }
            }
        }
        assert!(differ.is_empty(), "{}", differ.join("\n"));
    }

    /// The same paragraph, each rule that reads the entry before's values
    /// in turn: entry 0, missing a key, holds a value its own rules would
    /// refuse beside entry 1's, and entry 1, setting the key, is refused
    /// for none of them. maxRosterKeys falling from 13,797 (3.2), and
    /// maxCandidates through it; faultWindowDays rising from 1 to 5 (3.2);
    /// issuanceStartDay moving with the currency kept (rule 6);
    /// maxCandidates falling through leaseMs alone (3.2); and the
    /// activation slot a slot off (rule 4).
    #[test]
    fn an_entry_after_one_missing_a_key_reads_none_of_its_values() {
        let v1 = Rules::v1([5; 32]);
        let t = e0().activation_time_ms;
        let day_slots = DAY_MS / u64::from(v1.slot_ms);
        let fwd = (0x0408u16, v1.fault_window_days.to_be_bytes().to_vec());
        let rows = [
            (
                "maxRosterKeys",
                without(0x0408, &[(0x0406, (v1.max_roster_keys + 1).to_be_bytes().to_vec())]),
                vec![(0x0406, v1.max_roster_keys.to_be_bytes().to_vec()), fwd.clone()],
                day_slots,
            ),
            (
                "faultWindowDays",
                without(0x0406, &[(0x0408, 1u16.to_be_bytes().to_vec())]),
                vec![(0x0406, v1.max_roster_keys.to_be_bytes().to_vec()), fwd.clone()],
                day_slots,
            ),
            (
                "issuanceStartDay",
                without(0x0408, &[(0x0902, (v1.issuance_start_day - 1).to_be_bytes().to_vec())]),
                vec![fwd.clone(), (0x0902, v1.issuance_start_day.to_be_bytes().to_vec())],
                day_slots,
            ),
            (
                "maxCandidates",
                without(0x0408, &[(0x0508, (v1.lease_ms + DAY_MS).to_be_bytes().to_vec())]),
                vec![fwd.clone(), (0x0508, v1.lease_ms.to_be_bytes().to_vec())],
                day_slots,
            ),
            ("activation slot", without(0x0408, &[]), vec![fwd.clone()], day_slots + 1),
        ];
        for (what, e0_short, set, slot) in rows {
            let e1 = Entry::new(1, set, slot, t + DAY_MS);
            assert_eq!(
                Schedule::new(vec![e0_short, e1], [5; 32]).check(),
                ["entry 0: 1 registered keys without a value"],
                "{what}"
            );
        }
    }

    /// The same paragraph's other half: after an entry refused for a
    /// missing key, the next entry still meets its own rules (3.2's on its
    /// rule set, its paramsHash, rule 2's day start), rule 3's version step
    /// and rule 2's order of activation times, each refused beside entry
    /// 0's failure.
    #[test]
    fn an_entry_after_one_missing_a_key_meets_its_own_rules() {
        let v1 = Rules::v1([5; 32]);
        let t = e0().activation_time_ms;
        let day_slots = DAY_MS / u64::from(v1.slot_ms);
        let set = |fw: u16| vec![(0x0408u16, fw.to_be_bytes().to_vec())];
        // At rule version 3 the entry sets its two new keys too, at rule
        // version 1's values, so it is refused for the step alone.
        let mut set3 = set(v1.fault_window_days);
        set3.extend([(0x040C, vec![0, 0]), (0x090C, vec![0, 1])]);
        let mut bad_hash = Entry::new(1, set(v1.fault_window_days), day_slots, t + DAY_MS);
        bad_hash.params_hash = [7; 32];
        let rows = [
            (
                Entry::new(1, set(7), day_slots, t + DAY_MS),
                "entry 1: the fault window bounded: (faultWindowDays + 1) days and two epochs within randaoKeepMs (8.1, 8.5)",
            ),
            (bad_hash, "entry 1: paramsHash"),
            (Entry::new(1, set(v1.fault_window_days), day_slots, t + DAY_MS + 30_000), "entry 1: not at a UTC day boundary"),
            (Entry::new(3, set3, day_slots, t + DAY_MS), "entry 1: rule version stays or goes up by one"),
            (Entry::new(1, set(v1.fault_window_days), 0, t), "entry 1: activation times strictly increase"),
        ];
        for (e1, own) in rows {
            assert_eq!(
                Schedule::new(vec![without(0x0408, &[]), e1], [5; 32]).check(),
                ["entry 0: 1 registered keys without a value", own],
                "{own}"
            );
        }
    }

    /// The first chain's rule versions under rule version 1's registry
    /// (3.3, 3.6): rule version 2 changing no value, rule version 3 setting
    /// its two keys, `KEYS_V3`, at rule version 1's values, rule version 4
    /// setting backupDelayMs (`RULE_V4_ENTRY`), rule version 5 setting its
    /// six keys and tdhApplyFromMs 0 (`RULE_V5_ENTRY`), then the switch to
    /// $6529 at rule version 6, which registers rule version 5's keys and
    /// keeps tdhAgreeMode 1. Valid. The switch straight after rule version 2
    /// at 3 lacks the two keys, straight after rule version 3 at 4 lacks
    /// backupDelayMs, and straight after rule version 4 at 5 lacks rule
    /// version 5's six; rule version 2 can't set rule version 3's keys, nor
    /// rule version 3 rule version 4's, nor rule version 4 rule version 5's;
    /// and rule version 3's entry turning both on is valid, both guards gone
    /// with their code (M3, M4b).
    #[test]
    fn the_first_chains_rule_versions() {
        use crate::params::{KEYS_V3, KEYS_V4, KEYS_V5};
        use crate::rules::{
            BACKUP_RULE_VERSION as V4, FIRST_CHAIN_SWITCH_RULE_VERSION as SWITCH, LIVENESS_RULE_VERSION as V3,
            TDH_AGREE_RULE_VERSION as V5,
        };
        let v1 = Rules::v1(crate::ids::NETWORK_ID_CHAIN_1);
        let t = e0().activation_time_ms;
        let day_slots = DAY_MS / u64::from(v1.slot_ms);
        let at = |k: u64, version: u32, params: Vec<(u16, Vec<u8>)>| {
            Entry::new(version, params, k * day_slots, t + k * DAY_MS)
        };
        let keys_v3 =
            |p: u16, vest: u16| vec![(0x040C, p.to_be_bytes().to_vec()), (0x090C, vest.to_be_bytes().to_vec())];
        let switch = |k: u64, version: u32| {
            let sw = Rules {
                min_tx_rule_version: version,
                issuance_start_day: v1.issuance_start_day + k as u32,
                currency_asset: crate::ids::asset_6529(),
                ..v1.clone()
            };
            at(
                k,
                version,
                [0x0601, 0x0902, crate::params::CURRENCY_ASSET].iter().map(|x| (*x, sw.param(*x).unwrap())).collect(),
            )
        };
        let v4_entry: Vec<(u16, Vec<u8>)> = RULE_V4_ENTRY.iter().map(|(k, v)| (*k, v.to_be_bytes().to_vec())).collect();
        assert_eq!(v4_entry, [(0x0105, vec![0, 0, 0x3a, 0x98])]);
        // Rule version 5's TDH keys alone (the fee floors are the fee
        // lane's, `rule_v5_fee_params`).
        let v5_entry: Vec<(u16, Vec<u8>)> =
            rule_v5_params().into_iter().filter(|(k, _)| *k == 0x0A01 || KEYS_V5.contains(k)).collect();
        assert_eq!(
            v5_entry,
            [
                (0x0A01, vec![0, 0, 0, 0]),
                (0x0A04, vec![1]),
                (0x0A05, vec![0, 7]),
                (0x0A06, vec![0, 2]),
                (0x0A07, vec![0x10, 0]),
                (0x0A08, vec![0, 3]),
                (0x0A09, vec![0, 4]),
            ]
        );
        let upto4 = vec![e0(), at(1, 2, vec![]), at(2, V3, keys_v3(0, 1)), at(3, V4, v4_entry.clone())];
        let upto5 = [upto4.clone(), vec![at(4, V5, v5_entry.clone())]].concat();
        // Row 6 (1.14), then the switch after it, rule version 7.
        let upto6 = [upto5.clone(), vec![at(5, 6, crate::membership::entry_params([0; 32]))]].concat();
        // Row 7 (1.15, 1.16), row 8's handle limits (P61), row 9's shared
        // accounts, passkeys and wallet rules (P61 1.9, 1.29), row 10 (proxy
        // TDH, P65, and rule version 10's other rows), row 11 (escrow, the
        // fee sponsors, held transfers and the identity control rule), row 12
        // (created assets, the 6529 NFT, the validator seat and rule version
        // 12's other rows), row 13 (the Ethereum input, with a test ethStart,
        // the handle corrections and rule version 13's other rows), row 14
        // (the seat count, the market and heirs), row 15 (proposal actions and
        // the paid channels), row 16 (no change of rules: no key, no param),
        // row 17 (delayed large payments, the champions and co-signing), then
        // row 18 and its 66 keys, row 19 and its ten, then the switch.
        let upto7 = [upto6.clone(), vec![at(6, 7, crate::waves::entry_params([0; 32]))]].concat();
        let upto8 = [upto7.clone(), vec![at(7, 8, crate::handles::entry_params())]].concat();
        let row9 = crate::versions::entry_params(9).expect("row 9's entry");
        let upto9 = [upto8.clone(), vec![at(8, 9, row9)]].concat();
        let row10 = crate::versions::entry_params(10).expect("row 10's entry");
        let upto10 = [upto9.clone(), vec![at(9, 10, row10)]].concat();
        let row11 = crate::versions::entry_params(11).expect("row 11's entry");
        let upto11 = [upto10.clone(), vec![at(10, 11, row11)]].concat();
        let row12 = crate::versions::entry_params(12).expect("row 12's entry");
        let upto12 = [upto11.clone(), vec![at(11, 12, row12)]].concat();
        let row13 = crate::versions::entry_params(13).expect("row 13's entry");
        let upto13 = [upto12.clone(), vec![with_eth_start(at(12, 13, row13), &TEST_ETH_START)]].concat();
        let row14 = crate::versions::entry_params(14).expect("row 14's entry");
        let upto14 = [upto13.clone(), vec![at(13, 14, row14)]].concat();
        let row15 = crate::versions::entry_params(15).expect("row 15's entry");
        let upto15 = [upto14.clone(), vec![at(14, 15, row15)]].concat();
        let row16 = crate::versions::entry_params(16).expect("row 16's entry");
        assert!(row16.is_empty(), "row 16 sets no key");
        let upto16 = [upto15.clone(), vec![at(15, 16, row16)]].concat();
        let row17 = crate::versions::entry_params(17).expect("row 17's entry");
        assert_eq!(row17, crate::versions::row17_params());
        let upto17 = [upto16.clone(), vec![at(16, 17, row17)]].concat();
        let row18 = crate::versions::entry_params(18).expect("row 18's entry");
        assert_eq!(row18, crate::versions::row18_params());
        let upto18 = [upto17.clone(), vec![at(17, 18, row18)]].concat();
        let upto19 = [upto18.clone(), vec![at(18, 19, Rules::joint_entry())]].concat();
        let domain = crate::ids::NETWORK_ID_CHAIN_1;
        let mut upto_switch = upto19.clone();
        let k = rows_to_switch(&mut upto_switch, day_slots).0 / day_slots;
        let first = Schedule::new([upto_switch.clone(), vec![switch(k, SWITCH)]].concat(), domain);
        assert!(!Schedule::new(upto19.clone(), [5; 32]).check().is_empty());
        assert_eq!(first.check(), Vec::<String>::new());
        assert_eq!((V4, V5, SWITCH), (4, 5, 22));
        let r = |k: u64| first.rules_at(k * day_slots).unwrap();
        let (r3, r4, r5, r6, r7) = (r(2), r(3), r(4), r(5), r(k));
        assert_eq!(*r3, Rules { version: 3, ..v1.clone() });
        assert_eq!(*r4, Rules { version: 4, backup_delay_ms: 15_000, ..v1.clone() });
        assert_eq!(
            *r5,
            Rules { version: 5, backup_delay_ms: 15_000, tdh_agree_mode: 1, tdh_apply_from_ms: 0, ..v1.clone() }
        );
        assert_eq!((r3.backup_delay(), r4.backup_delay(), r7.backup_delay()), (0, 15_000, 15_000));
        assert_eq!((r4.tdh_agree_mode(), r5.tdh_agree_mode(), r7.tdh_agree_mode()), (0, 1, 1));
        assert_eq!((r4.tdh_apply_from_ms, r5.tdh_apply_from_ms, r7.tdh_apply_from_ms), (7_200_000, 0, 0));
        assert!(r6.native_membership() && r6.identities() && !r5.identities());
        assert_eq!((r7.version, r7.currency_asset, r7.min_tx_rule_version), (SWITCH, crate::ids::asset_6529(), SWITCH));
        assert_eq!(r7.registered(), r(20).registered());
        assert!(!r(19).level_handles());
        assert!(r(20).level_handles());
        assert!(!r(18).registered().contains(&crate::params::AUDIT_REF_MAX));
        assert!(r(19).registered().contains(&crate::params::AUDIT_REF_MAX));
        assert!(r(18).joint_19() && r7.joint_19());
        assert_eq!(r(17).version, 18);
        assert!(crate::params::KEYS_ROW18_ADDED
            .iter()
            .all(|k| r(17).registered().contains(k) && !r(16).registered().contains(k)));
        assert!(crate::params::KEYS_ROW17_ADDED
            .iter()
            .all(|k| r(16).registered().contains(k) && !r(15).registered().contains(k)));
        assert!(r(16).payments_held() && r(16).champions() && r(16).wallet_cosign_open(), "row 17 opens the three");
        assert!(r7.payments_held() && r7.champions() && r7.wallet_cosign_open(), "the switch keeps them");
        assert!(!r(15).payments_held() && !r(15).champions() && !r(15).wallet_cosign_open());
        assert_eq!(r(15).registered(), r(14).registered(), "row 16 registers no key");
        assert!(crate::params::KEYS_ROW15_ADDED
            .iter()
            .all(|k| r(14).registered().contains(k) && !r(13).registered().contains(k)));
        assert!(crate::params::KEYS_ROW14_ADDED
            .iter()
            .all(|k| r(13).registered().contains(k) && !r(12).registered().contains(k)));
        assert!(crate::params::KEYS_ROW13_ADDED
            .iter()
            .all(|k| r(12).registered().contains(k) && !r(11).registered().contains(k)));
        assert!(crate::params::KEYS_ROW12_ADDED
            .iter()
            .all(|k| r(11).registered().contains(k) && !r(10).registered().contains(k)));
        assert!(crate::params::KEYS_ROW11_ADDED
            .iter()
            .all(|k| r(10).registered().contains(k) && !r(9).registered().contains(k)));
        assert!(r(9).ptdh() && r7.ptdh() && !r(8).ptdh() && !r(7).ptdh() && !r(6).ptdh());
        assert!(r(7).handle_limits() && r(8).handle_limits() && r7.handle_limits() && !r(6).handle_limits());
        assert!(crate::params::KEYS_PTDH.iter().all(|k| r7.registered().contains(k) && !r(8).registered().contains(k)));
        assert!(crate::params::KEYS_ROW9
            .iter()
            .all(|k| r(8).registered().contains(k) && r7.registered().contains(k) && !r(7).registered().contains(k)));
        assert!(crate::params::KEYS_HANDLES
            .iter()
            .all(|k| r(7).registered().contains(k) && !r(6).registered().contains(k)));
        assert!(r(6).waves() && !r6.waves() && crate::params::KEYS_ROW7.iter().all(|k| r7.registered().contains(k)));
        assert!(KEYS_V3.iter().chain(&KEYS_V4).chain(&KEYS_V5).all(|k| r7.registered().contains(k)));
        assert!(crate::params::KEYS_ROW6.iter().all(|k| r7.registered().contains(k)));
        assert!(KEYS_V4.iter().all(|k| !r3.registered().contains(k)));
        assert!(KEYS_V5.iter().all(|k| !r4.registered().contains(k)));
        // The switch at 3, straight after rule version 2, as grantJoin's
        // vectors have it under rule set L: under rule version 1's registry
        // it lacks rule version 3's keys. At 4, straight after rule version
        // 3, it lacks backupDelayMs; at 5, straight after rule version 4,
        // rule version 5's six keys.
        let at3 = Schedule::new(vec![e0(), at(1, 2, vec![]), switch(2, V3)], [5; 32]);
        assert_eq!(at3.check(), ["entry 2: 2 registered keys without a value"]);
        let at4 = Schedule::new(vec![e0(), at(1, 2, vec![]), at(2, V3, keys_v3(0, 1)), switch(3, V4)], [5; 32]);
        assert_eq!(at4.check(), ["entry 3: 1 registered keys without a value"]);
        let at5 = Schedule::new([upto4.clone(), vec![switch(4, V5)]].concat(), [5; 32]);
        assert_eq!(at5.check(), ["entry 4: 6 registered keys without a value"]);
        // The switch turning tdhAgreeMode back to 0 is refused: under $6529
        // the mode is 1 (3.6, 8.10).
        let mut back = switch(k, SWITCH);
        back.params.push((0x0A04, vec![0]));
        back.params.sort_unstable();
        back.params_hash = crate::params::params_hash(&back.params);
        let back = Schedule::new([upto_switch.clone(), vec![back]].concat(), domain);
        let fault = format!("entry {}: tdhAgreeMode 1 under $6529 (3.6, 8.10)", upto_switch.len());
        assert_eq!(back.check(), [fault]);
        // Rule version 2 registers neither of rule version 3's keys, rule
        // version 3 not rule version 4's, and rule version 4 not rule
        // version 5's.
        let early = Schedule::new(vec![e0(), at(1, 2, keys_v3(0, 1))], [5; 32]);
        assert_eq!(early.check(), ["entry 1: key 0x040C not registered"]);
        let early4 =
            Schedule::new(vec![e0(), at(1, 2, vec![]), at(2, V3, keys_v3(0, 1)), at(3, V3, v4_entry)], [5; 32]);
        assert_eq!(early4.check(), ["entry 3: key 0x0105 not registered"]);
        let early5 = Schedule::new([upto4.clone(), vec![at(4, V4, v5_entry.clone())]].concat(), [5; 32]);
        assert_eq!(early5.check(), ["entry 4: key 0x0A04 not registered"]);
        // tdhApplyFromMs alone is rule version 1's key: rule version 4 may
        // set it to 0 too, with no TDH key.
        let apply0 = Schedule::new([upto4.clone(), vec![at(4, V4, v5_entry[..1].to_vec())]].concat(), [5; 32]);
        assert_eq!(apply0.check(), Vec::<String>::new());
        // Rule version 5's entry with a value its rules refuse.
        let bad5 = |key: u16, value: Vec<u8>| {
            let mut e = v5_entry.clone();
            e.iter_mut().find(|(k, _)| *k == key).unwrap().1 = value;
            Schedule::new([upto4.clone(), vec![at(4, V5, e)]].concat(), [5; 32]).check()
        };
        assert_eq!(bad5(0x0A04, vec![2]), ["entry 4: tdhAgreeMode 0 or 1 (8.10)"]);
        assert_eq!(bad5(0x0A04, vec![0]), Vec::<String>::new());
        assert_eq!(
            bad5(0x0A05, vec![0, 8]),
            ["entry 4: tdhPendingDays from 1 to 7, so the window holds at most 8 days (8.10)"]
        );
        assert_eq!(
            bad5(0x0A06, vec![0, 0]),
            ["entry 4: tdhAttestItemsMax from 1 to SYSTEM's maxItems less one, so the apply fits beside them (8.10)"]
        );
        assert_eq!(bad5(0x0A07, vec![0x10, 1]), ["entry 4: tdhAttestKeysMax from 1 to 4,096 (8.10, 5.4)"]);
        assert_eq!(
            bad5(0x0A08, vec![0, 2]),
            ["entry 4: 3/4 <= tdhFloorNum / tdhFloorDen <= 1, so the bar is above half of W - F (8.10)"]
        );
        assert_eq!(
            bad5(0x0A01, 86_400_000u32.to_be_bytes().to_vec()),
            [
                "entry 4: rosterFixMs after tdhApplyFromMs, and an epoch before the day ends (8.1)",
                "entry 4: tdhApplyFromMs within the day"
            ]
        );
        // Rule version 4's entry with a backupDelayMs past the boost
        // window's end is refused by 3.2's rule (8.2); 0, no backup, is
        // valid.
        let delay = |ms: u32| {
            let es = vec![
                e0(),
                at(1, 2, vec![]),
                at(2, V3, keys_v3(0, 1)),
                at(3, V4, vec![(0x0105, ms.to_be_bytes().to_vec())]),
            ];
            Schedule::new(es, [5; 32]).check()
        };
        assert_eq!(delay(0), Vec::<String>::new());
        assert_eq!(
            delay(17_000),
            ["entry 3: backupDelayMs 0, or above blockSendMs and below the boost window's end (8.2)"]
        );
        // Rule version 3's entry, P 4, vestRule 2, vestDivisor 90 and
        // offRosterWorkBps 2,000: no rule of 3.2's broken, and no guard
        // refuses it, both gone with their code (M3, M4b).
        let mut entry = keys_v3(4, 2);
        entry.extend([(0x0904, 90u16.to_be_bytes().to_vec()), (0x090B, 2_000u16.to_be_bytes().to_vec())]);
        entry.sort_unstable();
        let on = Schedule::new(vec![e0(), at(1, 2, vec![]), at(2, V3, entry.clone())], [5; 32]);
        assert_eq!(on.check(), Vec::<String>::new());
        assert_eq!(on.rules(2).unwrap().proposer_window(), 4);
        // 8.2's entry rule: while P is above 0, an entry keeping
        // voteInclusionEpochs is valid, one lowering it is refused.
        let vie = |i: u16| {
            let es = vec![
                e0(),
                at(1, 2, vec![]),
                at(2, V3, entry.clone()),
                at(3, V3, vec![(0x0404, 3u16.to_be_bytes().to_vec())]),
                at(4, V3, vec![(0x0404, i.to_be_bytes().to_vec())]),
            ];
            Schedule::new(es, [5; 32]).check()
        };
        assert_eq!(vie(3), Vec::<String>::new());
        assert_eq!(vie(2), ["entry 4: voteInclusionEpochs never falls while proposerWindowEpochs is above 0 (8.2)"]);
    }

    /// 7.4's day A (`linear_from`, draft F): none until an entry sets
    /// vestRule 2; then that entry's day, with the rule set before it,
    /// whose release vests the days before A. A later entry keeping
    /// vestRule 2 moves nothing.
    #[test]
    fn the_day_linear_vesting_starts() {
        use crate::rules::LIVENESS_RULE_VERSION as V3;
        let v1 = Rules::v1([5; 32]);
        let t = e0().activation_time_ms;
        let day_slots = DAY_MS / u64::from(v1.slot_ms);
        let at = |k: u64, version: u32, params: Vec<(u16, Vec<u8>)>| {
            Entry::new(version, params, k * day_slots, t + k * DAY_MS)
        };
        let v3 = |p: u16, vest: u16, divisor: u16| {
            let mut x = vec![
                (0x040C, p.to_be_bytes().to_vec()),
                (0x0904, divisor.to_be_bytes().to_vec()),
                (0x090C, vest.to_be_bytes().to_vec()),
            ];
            x.sort_unstable();
            x
        };
        assert!(Schedule::new(vec![e0()], [5; 32]).linear_from().is_none());
        let off = Schedule::new(vec![e0(), at(1, 2, vec![]), at(2, V3, v3(0, 1, 91))], [5; 32]);
        assert!(off.linear_from().is_none());
        let n0 = v1.issuance_start_day;
        let on = Schedule::new(
            vec![e0(), at(1, 2, vec![]), at(3, V3, v3(4, 2, 90)), at(5, V3, vec![(0x0404, vec![0, 3])])],
            [5; 32],
        );
        let (a, before) = on.linear_from().unwrap();
        assert_eq!(a, n0 + 3);
        assert_eq!(*before, *on.rules(1).unwrap());
        assert_eq!((before.version, before.vest_rule, before.vest_divisor), (2, 1, 91));
        // Rule version 3 turning it on after its own rule version 3 entry.
        let later =
            Schedule::new(vec![e0(), at(1, 2, vec![]), at(2, V3, v3(0, 1, 91)), at(4, V3, v3(0, 2, 90))], [5; 32]);
        let (a, before) = later.linear_from().unwrap();
        assert_eq!((a, before.version, before.vest_rule), (n0 + 4, 3, 1));
    }

    /// The test-only schedule of rule set L for rule version 3's logs
    /// (`new_l_logs`; the reference's `vectors_linear._registry(switch)`):
    /// its rule version 3 registers vestRule, and
    /// proposerWindowEpochs when asked, so the logs' entry at 3 runs; with
    /// `switch` rule version 4 is known as 3, so a log's switch at 4 runs,
    /// and without it an entry at 4 is refused, as the reference's
    /// `_registry()` refuses it; rule versions 1 and 2 are `new_l`'s. Rule
    /// set L's production registry never registers rule version 3's keys,
    /// at any rule version, and `new_l` refuses them at 3.
    #[test]
    fn rule_set_l_for_rule_version_3s_logs() {
        use crate::params::{registered_keys_l, KEYS_V3};
        let l = Rules::with_later_ops([5; 32]);
        for v in 0..=6 {
            assert!(KEYS_V3.iter().all(|k| !registered_keys_l(v).contains(k)), "rule version {v}");
            let r = Rules { version: v, ..l.clone() };
            assert!(KEYS_V3.iter().all(|k| !r.registered().contains(k)), "rule version {v}");
        }
        let t = u64::from(l.issuance_start_day) * DAY_MS;
        let day_slots = DAY_MS / u64::from(l.slot_ms);
        let at = |k: u64, version: u32, params: Vec<(u16, Vec<u8>)>| {
            Entry::new(version, params, k * day_slots, t + k * DAY_MS)
        };
        let u16s = |kv: &[(u16, u16)]| kv.iter().map(|(k, v)| (*k, v.to_be_bytes().to_vec())).collect::<Vec<_>>();
        let e0 = Entry::new(1, l.params(), 0, t);
        let vest = u16s(&[(0x0904, 90), (0x090C, 2)]);
        let es = vec![e0.clone(), at(1, 2, vec![]), at(2, 3, vest.clone())];
        // new_l's rule set L: vestRule isn't registered.
        assert_eq!(Schedule::new_l(es.clone(), [5; 32]).check(), ["entry 2: key 0x090C not registered"]);
        // new_l_logs' with vestRule: the entry runs and the schedule is
        // valid, vestRule 2's guard lifted with D181's code.
        let logs = Schedule::new_l_logs(es.clone(), [5; 32], &[0x090C], false);
        assert_eq!(logs.check(), Vec::<String>::new());
        let r = logs.rules(2).unwrap();
        assert_eq!((r.version, r.vest_rule, r.vest_divisor), (3, 2, 90));
        assert!(r.registered().contains(&0x090C) && !r.registered().contains(&0x040C));
        assert_eq!(
            (logs.rules(0).unwrap().registered(), logs.rules(1).unwrap().registered()),
            (registered_keys_l(1), registered_keys_l(2))
        );
        // vestRule's own rules hold there: 91 days is refused.
        let wide = Schedule::new_l_logs(
            vec![e0.clone(), at(1, 2, vec![]), at(2, 3, u16s(&[(0x0904, 91), (0x090C, 2)]))],
            [5; 32],
            &[0x090C],
            false,
        );
        assert_eq!(wide.check(), ["entry 2: vestDivisor from 1 to 90 under vestRule 2 (7.4)"]);
        // proposerWindowEpochs, unless asked for, isn't registered.
        let mut both = vest.clone();
        both.insert(0, (0x040C, 4u16.to_be_bytes().to_vec()));
        let p = vec![e0.clone(), at(1, 2, vec![]), at(2, 3, both)];
        assert_eq!(
            Schedule::new_l_logs(p.clone(), [5; 32], &[0x090C], false).check(),
            ["entry 2: key 0x040C not registered"]
        );
        let asked = Schedule::new_l_logs(p, [5; 32], &[0x040C, 0x090C], false);
        assert_eq!(asked.check(), Vec::<String>::new());
        assert_eq!(asked.rules(2).unwrap().proposer_window(), 4);
        // The switch at rule version 4, `_registry(switch=True)`'s.
        let sw = Rules {
            min_tx_rule_version: 4,
            issuance_start_day: l.issuance_start_day + 3,
            currency_asset: crate::ids::asset_6529(),
            ..l.clone()
        };
        let switch = at(
            3,
            4,
            [0x0601, 0x0902, crate::params::CURRENCY_ASSET].iter().map(|k| (*k, sw.param(*k).unwrap())).collect(),
        );
        let mut with_switch = es.clone();
        with_switch.push(switch);
        let s4 = Schedule::new_l_logs(with_switch.clone(), [5; 32], &[0x090C], true);
        assert_eq!(s4.check(), Vec::<String>::new());
        let r4 = s4.rules(3).unwrap();
        assert_eq!((r4.version, r4.currency_asset, r4.vest_rule), (4, crate::ids::asset_6529(), 2));
        assert_eq!(r4.registered(), s4.rules(2).unwrap().registered());
        // Without `switch`, `_registry()`'s: rule version 4 is unknown.
        assert_eq!(
            Schedule::new_l_logs(with_switch.clone(), [5; 32], &[0x090C], false).check(),
            ["entry 3: key 0x0601 not registered"]
        );
        // And `switch` alone registers nothing at 3, knowing 4.
        let bare = Schedule::new_l_logs(vec![e0.clone(), at(1, 2, vec![])], [5; 32], &[], true);
        assert_eq!(bare.check(), Vec::<String>::new());
        // new_l's rule set L knows no rule version 4 either.
        assert_eq!(
            Schedule::new_l(with_switch, [5; 32]).check(),
            ["entry 2: key 0x090C not registered", "entry 3: key 0x0601 not registered"]
        );
        // A key that isn't rule version 3's is refused.
        assert!(std::panic::catch_unwind(|| Schedule::new_l_logs(vec![], [5; 32], &[0x0901], false)).is_err());
    }

    #[test]
    fn entry_0_alone_is_a_valid_schedule() {
        let s = Schedule::new(vec![e0()], [5; 32]);
        assert_eq!(s.check(), Vec::<String>::new());
        assert_eq!((s.slot_at_ms(e0().activation_time_ms - 1), s.slot_at_ms(e0().activation_time_ms)), (None, Some(0)));
        assert_eq!(s.rules_at(99).map(|r| r.slot_ms), Some(30_000));
        assert_eq!(s.activated(0).len(), 1);
        // Without a key, and with params that do not decode.
        let mut short = e0();
        short.params.pop();
        short.params_hash = params_hash(&short.params);
        assert_eq!(Schedule::new(vec![short], [5; 32]).check(), vec!["entry 0: 1 registered keys without a value"]);
        let mut bad = e0();
        bad.params.swap(0, 1);
        assert_eq!(Schedule::new(vec![bad], [5; 32]).check(), vec!["entry 0: keys strictly ascending"]);
    }

    /// The decoder's maxima, each its own branch; the encoder refuses the
    /// same.
    #[test]
    fn too_large() {
        let e1 = Entry::new(1, vec![(0x0201, vec![0, 0, 0x80, 0])], 8_640, e0().activation_time_ms + DAY_MS);
        let file =
            |n: u32, body: &[u8]| [&0x4111u16.to_be_bytes()[..], &1u16.to_be_bytes(), &n.to_be_bytes(), body].concat();
        // 1,025 entries: refused before any is read.
        assert_eq!(decode_schedule_file(&file(1_025, &[])), Err(FileError::TooLarge));
        // An entry of 257 keys, or of 2^32 - 1: refused before a vector of
        // them is made.
        for count in [257u32, u32::MAX] {
            let body = [&1u32.to_be_bytes()[..], &count.to_be_bytes()].concat();
            assert_eq!(decode_schedule_file(&file(1, &body)), Err(FileError::TooLarge), "{count}");
        }
        // A value of 65 bytes.
        let long =
            [&1u32.to_be_bytes()[..], &1u32.to_be_bytes(), &0x0201u16.to_be_bytes(), &65u32.to_be_bytes()].concat();
        assert_eq!(decode_schedule_file(&file(1, &long)), Err(FileError::TooLarge));
        // At the maxima it decodes: 64 bytes is a value's most.
        let mut at = e1.clone();
        at.params = vec![(0x0201, vec![0; 64])];
        at.params_hash = params_hash(&at.params);
        let f = encode_schedule_file(std::slice::from_ref(&at)).unwrap();
        assert_eq!(decode_schedule_file(&f), Ok(vec![at.clone()]));
        // The encoder refuses what the decoder does.
        let mut long_value = at.clone();
        long_value.params[0].1.push(0);
        let mut keys = at.clone();
        keys.params = (0..257u16).map(|k| (k, vec![])).collect();
        for e in [long_value, keys] {
            assert_eq!(encode_schedule_file(std::slice::from_ref(&e)), Err(FileError::TooLarge));
            let item = ListItem { entry: e, announced_ms: 0 };
            assert_eq!(encode_list_schedule(&[item]), Err(FileError::TooLarge));
        }
    }

    /// 3.4: a schedule is valid only with an entry 0, and the clock of one
    /// with none answers nothing rather than panic.
    #[test]
    fn an_empty_schedule_is_refused() {
        let empty = decode_schedule_file(&encode_schedule_file(&[]).unwrap()).unwrap();
        let s = Schedule::new(empty, [5; 32]);
        assert_eq!(s.check(), vec![NO_ENTRY_0]);
        assert_eq!((s.index_at(0), s.slot_start_ms(0), s.epoch(0), s.cycle_day(0)), (None, None, None, None));
        assert!(s.rules_at(0).is_none() && s.rules(0).is_none());
        assert_eq!((s.slot_at_ms(u64::MAX), s.activated(9).len()), (None, 0));
    }

    /// Slots and times at the ends of u64: no sum or product panics, the
    /// clock answers `None` past u64, and `check` refuses the schedule.
    #[test]
    fn no_overflow() {
        let s = Schedule::new(vec![e0()], [5; 32]);
        assert_eq!((s.slot_start_ms(u64::MAX), s.cycle_day(u64::MAX)), (None, None));
        assert_eq!(s.epoch(u64::MAX), Some(u64::MAX / 8));
        assert!(s.slot_start_ms(1 << 40).is_some());
        // Slots alternating 0 and u64::MAX, through the file.
        let mut es = vec![e0()];
        for i in 1..9u64 {
            let slot = if i % 2 == 1 { u64::MAX } else { 0 };
            es.push(Entry::new(1, vec![(0x0102, vec![0, 1])], slot, e0().activation_time_ms + i * DAY_MS));
        }
        let es = decode_schedule_file(&encode_schedule_file(&es).unwrap()).unwrap();
        let s = Schedule::new(es.clone(), [5; 32]);
        assert!(s.check().iter().any(|f| f.ends_with("activation slot")));
        for slot in [0, 1, u64::MAX - 1, u64::MAX] {
            let _ = (s.slot_start_ms(slot), s.epoch(slot), s.cycle_day(slot), s.rules_at(slot));
        }
        let _ = s.slot_at_ms(u64::MAX);
        // A list entry at slot u64::MAX reaches the merged schedule.
        let item = ListItem { entry: es[1].clone(), announced_ms: 0 };
        assert!(take_list(&[e0()], &[item], u64::MAX, [5; 32]).is_ok());
    }

    proptest::proptest! {
        /// Random entries, slots and times: nothing panics.
        #[test]
        fn random_schedules_do_not_panic(
            parts in proptest::collection::vec(
                (proptest::prelude::any::<u64>(), 0u64..40, 0u8..4, 0u32..3), 0..6),
            slots in proptest::collection::vec(proptest::prelude::any::<u64>(), 4),
        ) {
            let t0 = e0().activation_time_ms;
            let entries: Vec<Entry> = parts.iter().enumerate().map(|(i, &(slot, day, kind, version))| {
                let params = match kind {
                    0 if i == 0 => e0().params,
                    0 => vec![(0x0101, vec![0, 0, 0, 0])],
                    1 => vec![(0x0102, vec![0, 0])],
                    2 => vec![(0x0405, vec![0, 0x20])],
                    _ => vec![],
                };
                let slot = match slot % 3 { 0 => slot, 1 => u64::MAX - (slot % 5), _ => slot % 100_000 };
                Entry::new(version, params, slot, t0.wrapping_add(day * DAY_MS))
            }).collect();
            let s = Schedule::new(entries.clone(), [5; 32]);
            let _ = s.check();
            for &x in &slots {
                let _ = (s.index_at(x), s.rules_at(x), s.slot_start_ms(x), s.slot_at_ms(x), s.epoch(x), s.cycle_day(x));
            }
            let items: Vec<ListItem> =
                entries.into_iter().skip(1).map(|e| ListItem { entry: e, announced_ms: slots[0] }).collect();
            let _ = take_list(&[e0()], &items, slots[1], [5; 32]);
        }
    }

    /// 3.2: a later entry raises faultWindowDays by
    /// one at most over the entry before, so the window names only rosters
    /// the fixes kept (8.1, 8.5); keeping or lowering it is free.
    #[test]
    fn fault_window_days_rises_by_one_at_most() {
        let nid = [5; 32];
        let base = Rules::with_later_ops(nid);
        let t0 = u64::from(base.issuance_start_day) * DAY_MS;
        let faults = |fwd: u16| {
            let next = Rules { fault_window_days: fwd, ..base.clone() };
            let entries =
                vec![Entry::new(1, base.params(), 0, t0), Entry::new(1, next.params(), 4 * 2_880, t0 + 4 * DAY_MS)];
            Schedule::new_l(entries, nid).check()
        };
        let rises =
            "entry 1: faultWindowDays rises by one at most, so the window names only retained rosters (8.1, 8.5)";
        let f = base.fault_window_days;
        for ok in [f - 1, f, f + 1] {
            assert!(!faults(ok).iter().any(|x| x == rises), "{ok}");
        }
        assert!(faults(f + 2).iter().any(|x| x == rises));
    }

    /// A fee resource's target and maximum may come from the list, and
    /// nothing else of it: each of kind, section, floor and denominator is
    /// refused on its own.
    #[test]
    fn a_fee_resource_changes_only_its_target_and_maximum() {
        use crate::rules::FeeResourceParams as F;
        let t0 = e0().activation_time_ms;
        let base = Rules::v1([5; 32]).fee_resources[0].1;
        let check = |f: F| {
            let e = Entry::new(1, vec![(0x0711, crate::params::encode_fee_resource(&f))], 4 * 2_880, t0 + 4 * DAY_MS);
            check_list_entry(&[e0()], &[], &e, t0, t0, [5; 32])
        };
        let only = "feeResource.1: only the target and maximum change".to_string();
        assert_eq!(check(F { target_per_slot: base.target_per_slot - 1, ..base }), Vec::<String>::new());
        for (what, f) in [
            ("kind", F { kind: base.kind ^ 3, ..base }),
            ("sectionId", F { section_id: base.section_id + 1, ..base }),
            ("minBaseFee", F { min_base_fee: base.min_base_fee + 1, ..base }),
            ("changeDenominator", F { change_denominator: base.change_denominator + 1, ..base }),
        ] {
            let got = check(f);
            assert!(got.contains(&only), "{what}: {got:?}");
        }
    }

    /// Rule version 5's entry lowers both fee floors 100 times (P61 3.2,
    /// 3.3): a release entry that raises the rule version may change a
    /// floor, and the schedule stays valid with the floors in force from it
    /// and every other field of the resources as before. The list's rule, a resource's target and maximum alone, binds
    /// only a list entry, which keeps the rule version: the same floor from
    /// the list is refused. The entry is rule version 5's as this release
    /// builds it (`rule_entry`), its TDH keys and the floors.
    #[test]
    fn rule_version_5s_entry_lowers_the_fee_floors() {
        use crate::rules::{BACKUP_RULE_VERSION as V4, RULE_V5_FEE_RESOURCES};
        let v1 = Rules::v1([5; 32]);
        let t = e0().activation_time_ms;
        let day_slots = DAY_MS / u64::from(v1.slot_ms);
        let at = |k: u64, version: u32, params: Vec<Param>| Entry::new(version, params, k * day_slots, t + k * DAY_MS);
        let v3: Vec<Param> = RULE_V3_ENTRY.iter().map(|(k, v)| (*k, v.to_be_bytes().to_vec())).collect();
        let v4: Vec<Param> = RULE_V4_ENTRY.iter().map(|(k, v)| (*k, v.to_be_bytes().to_vec())).collect();
        let before = Schedule::new(vec![e0(), at(1, 2, vec![]), at(2, 3, v3), at(3, V4, v4)], [5; 32]);
        assert_eq!(before.check(), Vec::<String>::new());
        let day5 = (t / DAY_MS + 4) as u32;
        let fees = rule_v5_fee_params();
        // The 37 bytes of each FeeResource, as P61 3.2's table of rule
        // version 5's floors gives them in hex: kind, section, target,
        // maximum, the new floor, denominator 8.
        let enc = |kind: u8, target: u64, max: u64, floor: u128| {
            [&[kind][..], &6u16.to_be_bytes(), &target.to_be_bytes(), &max.to_be_bytes(), &floor.to_be_bytes(), &[0, 8]]
                .concat()
        };
        assert_eq!(
            fees,
            [
                (0x0711, enc(1, 8_192, 15_760, 1_600_000_000_000)),
                (0x0712, enc(2, 10_000_000, 20_000_000, 16_000_000_000)),
            ]
        );
        assert_eq!(fees[0].1[19..35], 0x0174_876e_8000u128.to_be_bytes());
        assert_eq!(fees[1].1[19..35], 0x03_b9ac_a000u128.to_be_bytes());
        let e5 = rule_entry(&before, V4 + 1, Some(day5)).unwrap();
        assert_eq!(e5.params, rule_v5_params());
        assert!(fees.iter().all(|f| e5.params.contains(f)), "rule version 5's entry carries the floors");
        let mut es = before.entries().to_vec();
        es.push(e5.clone());
        let s = Schedule::new(es.clone(), [5; 32]);
        assert_eq!(s.check(), Vec::<String>::new());
        let (r4, r5) = (s.rules(3).unwrap(), s.rules(4).unwrap());
        assert_eq!(r4.fee_resources, v1.fee_resources, "rule version 4 prices as rule version 1");
        assert_eq!(r5.fee_resources, RULE_V5_FEE_RESOURCES);
        for ((id, a), (j, b)) in r4.fee_resources.iter().zip(&r5.fee_resources) {
            assert_eq!((id, a.min_base_fee), (j, 100 * b.min_base_fee));
            assert_eq!(*b, crate::rules::FeeResourceParams { min_base_fee: b.min_base_fee, ..*a });
        }
        // The release's cut takes the same file.
        let file = encode_schedule_file(&es).unwrap();
        assert_eq!(check_cut(&file, None, &e0(), [5; 32]), Vec::<String>::new());
        // The same floors from the list, at rule version 4, are refused.
        let listed = at(4, V4, fees);
        let got = check_list_entry(before.entries(), &[], &listed, t, t, [5; 32]);
        for id in [1, 2] {
            assert!(got.contains(&format!("feeResource.{id}: only the target and maximum change")), "{got:?}");
        }
    }

    /// The largest list the bounds allow, handled in under a second in the
    /// debug test profile, which CI's test job runs: 1,024 entries, each a
    /// value entry setting every value key rule version 1 registers, all
    /// passing every check, through `check_list_history` against an
    /// earlier list of all of them and then `take_list`. The time goes to
    /// stderr unbuffered, so CI's log shows the margin on each runner.
    #[test]
    fn a_maximum_list_is_handled_within_a_second() {
        use std::io::Write;
        let t0 = e0().activation_time_ms;
        let v1 = Rules::v1([5; 32]);
        let values: Vec<Param> =
            registered_keys(1).iter().filter(|k| is_value_key(**k)).map(|k| (*k, v1.param(*k).unwrap())).collect();
        // 48 since 3.3 makes 0x0613, 0x0614, 0x0616, 0x0617 and 0x0640
        // rules, and 49 with section 8's maxRosterKeys (0x0406, draft G).
        // 47: rule version 1 does not register the [L] value
        // keys 0x060C-0x060E and 0x0612, and registers txTopicMaxItems and
        // txTopicMaxBytes (0x030B, 0x030C). 49, with 7.5's
        // offRosterSettleDays and offRosterWorkBps (0x090A, 0x090B).
        assert_eq!(values.len(), 49, "value keys");
        let items: Vec<ListItem> = (0..MAX_ENTRIES as u64)
            .map(|i| {
                let e = Entry::new(1, values.clone(), (3 + i) * 2_880, t0 + (3 + i) * DAY_MS);
                ListItem { entry: e, announced_ms: t0 }
            })
            .collect();
        let start = std::time::Instant::now();
        let history = check_list_history(&[(t0, items.clone())], &items);
        let (taken, failures) = take_list(&[e0()], &items, t0, [5; 32]).unwrap();
        let took = start.elapsed();
        let _ = writeln!(
            std::io::stderr(),
            "a maximum release list ({} entries of {} keys): {took:?}",
            items.len(),
            values.len()
        );
        assert!(history.is_empty());
        assert_eq!((taken.len(), failures.iter().all(Vec::is_empty)), (MAX_ENTRIES, true));
        assert!(took < std::time::Duration::from_secs(1), "{took:?}");
    }

    /// Compare the private rehearsal against the adopted joint rule without changing the carried schedule.
    #[test]
    fn rule19_replay_carried_history_and_switch() {
        use crate::versions::{Definition, FIRST_CHAIN, SWITCH_SCHEDULABLE};
        let mut rows = released_through_eighteen();
        let carried = encode_schedule_file(&rows).unwrap();
        let prior = Schedule::new(rows.clone(), [7; 32]);
        assert_eq!(prior.check(), Vec::<String>::new());
        let n = rows.len();
        let previous = rows.last().unwrap();
        assert_eq!(previous.rule_version, 18);
        assert_eq!(FIRST_CHAIN.len(), 21);
        assert!(!crate::versions::dormant(19));
        assert_ne!(crate::versions::definition(19), crate::versions::definition(18));
        assert_ne!(crate::versions::definition(20), crate::versions::definition(19));
        assert!(!std::hint::black_box(SWITCH_SCHEDULABLE));
        let prior_rules = prior.rules(n - 1).unwrap();
        let slot = previous.activation_slot + DAY_MS / u64::from(prior_rules.slot_ms);
        let t = previous.activation_time_ms + DAY_MS;
        let delta = crate::versions::row19_params();
        assert_eq!(delta, Rules::draft_entry());
        let mut expected_params = prior_rules.params();
        expected_params.extend(delta.clone());
        expected_params.sort_unstable_by_key(|p| p.0);
        rows.push(Entry::new(19, delta, slot, t));
        let ordinary = Schedule::new(rows.clone(), [7; 32]);
        assert!(!ordinary.check().is_empty());
        assert_eq!(ordinary.rules_at(slot - 1), Some(prior_rules));
        let held = ordinary.rules_at(slot).unwrap();
        assert!(!held.private_base_19() && !held.private_full_19());
        assert!(!held.joint_19());
        assert!(!held.accepts_op(0x1420, 1));
        assert_eq!(Some(&Definition::of(held)), crate::versions::definition(19));
        assert_ne!(Definition::of(held), Definition::of(&Rules::rule19_devnet([7; 32])));
        let preview = Schedule::rule19_devnet(rows.clone(), [7; 32]);
        assert_eq!(preview.check(), Vec::<String>::new());
        let r = preview.rules_at(slot).unwrap();
        assert!(r.private_full_19());
        assert_eq!(Definition::of(r), Definition::of(&Rules::rule19_devnet([7; 32])));
        assert_eq!(r.params(), expected_params);
        assert_eq!(preview.rules_at(slot - 1), Some(prior_rules));
        assert!(r.pools() && r.wallet_delegates() && r.network());
        assert!(r.params().len() <= MAX_PARAMS);
        assert_eq!(r.eth_start, prior_rules.eth_start);
        assert_eq!(r.currency_asset, prior_rules.currency_asset);
        let (next, at) = rows_to_switch(&mut rows, DAY_MS / u64::from(r.slot_ms));
        let before_switch = rules_before_switch(r);
        let mut switched = before_switch.clone();
        switched.min_tx_rule_version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        switched.issuance_start_day = (at / DAY_MS) as u32;
        switched.currency_asset = ids::asset_6529();
        let changed = switched.params().into_iter().filter(|p| !before_switch.params().contains(p)).collect::<Vec<_>>();
        assert_eq!(changed.len(), 3);
        rows.push(Entry::new(crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, changed, next, at));
        let bytes = encode_schedule_file(&rows).unwrap();
        let replay = Schedule::rule19_devnet(decode_schedule_file(&bytes).unwrap(), [7; 32]);
        assert_eq!(replay.check(), Vec::<String>::new());
        assert_eq!(encode_schedule_file(&replay.entries()[..n]).unwrap(), carried);
        assert_eq!(replay.rules_at(next - 1), Some(&before_switch));
        let after = replay.rules_at(next).unwrap();
        let normal = Schedule::new(decode_schedule_file(&bytes).unwrap(), [7; 32]);
        assert!(!normal.check().is_empty());
        switched.version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        assert!(switched.private_full_19());
        assert_eq!(after.registered(), r.registered());
        assert_eq!(schedule_root(normal.entries()), schedule_root(replay.entries()));
        assert_eq!(normal.rules_at(slot - 1), Some(prior_rules));
        for at in [slot, next - 1, next] {
            let expected = replay.rules_at(at).unwrap();
            let held = normal.rules_at(at).unwrap();
            assert!(!held.private_full_19() && !held.private_base_19());
            assert!(!held.accepts_op(0x1422, 1) && !held.accepts_op(0x1136, 1));
            let found = if at == next {
                &switched
            } else if at == slot {
                r
            } else {
                &before_switch
            };
            assert_eq!(found.version, expected.version);
            assert_eq!(Definition::of(found), Definition::of(expected));
            assert_eq!(found.params(), expected.params());
            assert_eq!(crate::params::params_hash(&found.params()), crate::params::params_hash(&expected.params()));
            assert_eq!(found.approvals_contract, prior_rules.approvals_contract);
        }
        assert_eq!(after.version, crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION);
        assert_eq!(after.currency_asset, ids::asset_6529());
        assert_eq!(Definition::of(after), Definition::of(r));
        assert_ne!(Definition::of(r), Definition::of(prior_rules));
        rows.last_mut().unwrap().rule_version = crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION - 1;
        assert!(!Schedule::rule19_devnet(rows, [7; 32]).check().is_empty());
    }

    #[test]
    fn rule19_switch_rehearsal() {
        use crate::hash::hex;
        use crate::params::params_hash;
        use crate::versions::{self, Definition};
        let r = Rules::rule19_preview([7; 32]);
        let last = 18;
        let public = versions::FIRST_CHAIN.len() as u32 + 1;
        assert_eq!(public, 22);
        assert_eq!(versions::definition(public), versions::definition(public - 1));
        assert_ne!(versions::definition(public), versions::definition(last + 1));
        assert_ne!(versions::definition(last + 1), versions::definition(last));
        let switch = public;
        assert_eq!(last + 1, r.version);
        assert!(versions::definition(switch + 1).is_none());
        assert_ne!(versions::definition(switch), Some(&Definition::of(&r)));
        assert!(r.private_base_19());
        let day = 20_772;
        let next = Rules {
            version: switch,
            min_tx_rule_version: switch,
            currency_asset: ids::asset_6529(),
            issuance_start_day: day,
            ..r.clone()
        };
        let check = |s: &Rules| {
            let e = Entry::new(s.version, s.params(), 0, u64::from(day) * DAY_MS);
            switch_faults(switch - 1, &r.currency_asset, r.issuance_start_day, r.vest_rule(), &e, s)
        };
        assert!(check(&next).is_empty());
        assert!(next.private_base_19());
        assert_eq!(
            check(&Rules { version: r.version, min_tx_rule_version: r.version, ..next.clone() }),
            ["an entry that changes currencyAsset raises the rule version"]
        );
        assert_eq!(
            check(&Rules { min_tx_rule_version: r.version, ..next.clone() }),
            ["an entry that changes currencyAsset sets minTxRuleVersion to its rule version"]
        );
        let d = Definition::of(&r);
        let old = versions::definition(last).unwrap().digest();
        assert_ne!(d.digest(), old);
        assert_eq!(d.digest(), Definition::of(&next).digest());
        assert_eq!(next.registered(), r.registered());
        let changed: Vec<_> = r
            .params()
            .iter()
            .zip(next.params())
            .filter_map(|((k, a), (n, b))| {
                assert_eq!(*k, n);
                (*a != b).then_some(n)
            })
            .collect();
        assert_eq!(changed, [0x0601, 0x0902, crate::params::CURRENCY_ASSET]);
        let p = params_hash(&r.params());
        // The switch's full set as first numbered, at minTxRuleVersion 20.
        let q = params_hash(&Rules { min_tx_rule_version: 20, ..next.clone() }.params());
        assert_ne!(p, q);
        assert_eq!(hex(&old), "0xcd6744e843ea9782e2f734bfeb75fb5ee5cb402188ad7f82d5507d0d5ed71e05");
        assert_eq!(hex(&d.digest()), "0x6fbda407c5d3cfc5dc99087fb9c201a4bbb68de86bf25cca7d02050acc90c081");
        // Synthetic full parameter sets, not an entry's delta or a schedule root.
        assert_eq!(hex(&p), "0x8d5e46baf2dbb52a90769e70fde03aade39ea00d61f1fd0fcf1a8a8a93a0c84b");
        assert_eq!(hex(&q), "0x534dcea13d1d335577bff590783df5b8eda7565aa7abb0f2cefc05105e043aa8");
    }

    /// 3.4 rule 6, each branch: issuanceStartDay moves only with
    /// currencyAsset, and a change of currencyAsset is the switch, from
    /// $fake6529 to $6529, one rule version up, with minTxRuleVersion and
    /// issuanceStartDay its own and vestRule kept.
    #[test]
    fn switch_faults_each_rule() {
        let (fake, real) = (ids::asset_fake6529(), ids::asset_6529());
        let day = 20_772u64;
        let e = |v: u32| Entry::new(v, Vec::new(), 0, day * DAY_MS);
        let base = Rules::v1([5; 32]);
        let switched = Rules {
            version: 2,
            currency_asset: real,
            min_tx_rule_version: 2,
            issuance_start_day: day as u32,
            ..base.clone()
        };
        assert!(switch_faults(1, &fake, 20_769, 1, &e(1), &base).is_empty());
        let moved = Rules { issuance_start_day: 20_770, ..base.clone() };
        assert_eq!(
            switch_faults(1, &fake, 20_769, 1, &e(1), &moved),
            ["issuanceStartDay changes only with currencyAsset"]
        );
        assert!(switch_faults(1, &fake, 20_769, 1, &e(2), &switched).is_empty());
        assert_eq!(
            switch_faults(2, &fake, 20_769, 1, &e(2), &switched),
            ["an entry that changes currencyAsset raises the rule version"]
        );
        assert_eq!(
            switch_faults(1, &fake, 20_769, 1, &e(2), &Rules { min_tx_rule_version: 1, ..switched.clone() }),
            ["an entry that changes currencyAsset sets minTxRuleVersion to its rule version"]
        );
        assert_eq!(
            switch_faults(1, &fake, 20_769, 1, &e(2), &Rules { issuance_start_day: 20_769, ..switched.clone() }),
            ["an entry that changes currencyAsset sets issuanceStartDay to its own day"]
        );
        let back = Rules { currency_asset: fake, version: 3, min_tx_rule_version: 3, ..switched.clone() };
        assert_eq!(
            switch_faults(2, &real, day as u32, 1, &e(3), &back),
            ["currencyAsset changes only from $fake6529 to $6529"]
        );
        assert_eq!(
            switch_faults(1, &fake, 20_769, 1, &e(2), &Rules { currency_asset: [7; 32], ..switched.clone() }),
            ["currencyAsset changes only from $fake6529 to $6529"]
        );
        // draft J: the switch keeps vestRule, the rule set before it holding
        // 1 where its rule version doesn't register the key. A switch that
        // raises it is refused, last; one that keeps 1 or 2 passes; an
        // entry that keeps the currency may still raise it. vestRule is read
        // as the rule set reads it (`Rules::vest_rule`): a switch at rule
        // version 3, which registers it, here.
        let switched3 = Rules { version: 3, min_tx_rule_version: 3, ..switched.clone() };
        let raises = Rules { vest_rule: 2, ..switched3.clone() };
        assert_eq!(
            switch_faults(2, &fake, 20_769, 1, &e(3), &raises),
            ["an entry that changes currencyAsset keeps vestRule (3.6, 7.4)"]
        );
        assert!(switch_faults(2, &fake, 20_769, 2, &e(3), &raises).is_empty());
        assert_eq!(
            switch_faults(2, &fake, 20_769, 2, &e(3), &switched3),
            ["an entry that changes currencyAsset keeps vestRule (3.6, 7.4)"],
            "nor lowers it"
        );
        // A value a rule set whose rule version doesn't register vestRule
        // still holds is ignored: read as 1.
        assert!(switch_faults(1, &fake, 20_769, 1, &e(2), &Rules { vest_rule: 2, ..switched.clone() }).is_empty());
        assert!(switch_faults(1, &fake, 20_769, 1, &e(1), &Rules { vest_rule: 2, ..base.clone() }).is_empty());
        assert_eq!(
            switch_faults(2, &fake, 20_769, 1, &e(2), &Rules { min_tx_rule_version: 1, ..raises }),
            [
                "an entry that changes currencyAsset raises the rule version",
                "an entry that changes currencyAsset sets minTxRuleVersion to its rule version",
                "an entry that changes currencyAsset keeps vestRule (3.6, 7.4)"
            ],
            "the reference's order"
        );
    }

    /// 3.3: a list may drop an entry the node's release carries, byte for
    /// byte, or overrides with its own for the same activation; dropping
    /// one the release has neither for still fails the history.
    #[test]
    fn a_list_prunes_what_the_release_carries() {
        let t0 = e0().activation_time_ms;
        let later = Entry::new(1, vec![(0x0202, 8_192u32.to_be_bytes().to_vec())], 3 * 2_880, t0 + 3 * DAY_MS);
        let earlier = [(t0, vec![ListItem { entry: later.clone(), announced_ms: t0 }])];
        let dropped = "drops or changes an entry of the list published at ".to_string() + &t0.to_string();
        assert_eq!(check_list_history(&earlier, &[]), std::slice::from_ref(&dropped));
        assert_eq!(check_list_history_pruned(&earlier, &[], &[e0()]), std::slice::from_ref(&dropped));
        assert!(check_list_history_pruned(&earlier, &[], &[e0(), later.clone()]).is_empty());
        // draft K: or an entry of its own for the same activation, which
        // overrides it, so a list can drop a bad entry the release
        // replaced. One for another activation does not.
        let own = Entry::new(1, vec![(0x0202, 16_384u32.to_be_bytes().to_vec())], 3 * 2_880, t0 + 3 * DAY_MS);
        assert_ne!(own.leaf(), later.leaf());
        assert!(check_list_history_pruned(&earlier, &[], &[e0(), own]).is_empty());
        let elsewhere = Entry::new(1, vec![(0x0202, 16_384u32.to_be_bytes().to_vec())], 4 * 2_880, t0 + 4 * DAY_MS);
        assert_eq!(check_list_history_pruned(&earlier, &[], &[e0(), elsewhere]), [dropped]);
    }

    /// An item at the slot of an earlier item it follows in time: it faults
    /// as differing from that entry, and is not taken, so `take_list` never
    /// reaches a clean item without its state.
    #[test]
    fn an_item_at_a_taken_items_slot_faults() {
        let t0 = e0().activation_time_ms;
        use crate::rules::FeeResourceParams as F;
        let base = Rules::v1([5; 32]).fee_resources[0].1;
        let value = |less: u64| {
            vec![(
                0x0711,
                crate::params::encode_fee_resource(&F { target_per_slot: base.target_per_slot - less, ..base }),
            )]
        };
        let a = Entry::new(1, value(1), 4 * 2_880, t0 + 4 * DAY_MS);
        let b = Entry::new(1, value(2), 4 * 2_880, t0 + 5 * DAY_MS);
        let items = [ListItem { entry: a, announced_ms: t0 }, ListItem { entry: b, announced_ms: t0 }];
        let (taken, failures) = take_list(&[e0()], &items, t0, [5; 32]).unwrap();
        assert_eq!(taken.len(), 1);
        assert!(failures[0].is_empty());
        assert!(failures[1].contains(&"differs from the entry another source holds".to_string()), "{:?}", failures[1]);
    }

    #[test]
    fn value_keys() {
        for k in [0x0101, 0x0216, 0x0610, 0x0711, 0x0A03] {
            assert!(is_value_key(k), "0x{k:04X}");
        }
        for k in [
            0x0210, 0x0503, 0x0601, 0x0611, 0x0613, 0x0614, 0x0616, 0x0617, 0x0640, 0x0650, 0x0701, 0x0713, 0x0907,
            0x0A01,
        ] {
            assert!(!is_value_key(k), "0x{k:04X}");
        }
    }

    /// `epoch_first_slot` (the reference's `epoch_first_slot`) is `epoch`'s
    /// inverse across a clock change: day 1's entry halves slotMs and
    /// doubles slotsPerEpoch, so its epochs are 16 slots from slot 2,880,
    /// epoch 360. Each epoch's first slot is in it and the slot before is
    /// in the epoch before, on both clocks; an empty schedule has none.
    #[test]
    fn an_epochs_first_slot_across_a_clock_change() {
        let first = e0();
        let day = first.activation_time_ms + DAY_MS;
        let clock = vec![(0x0101, 15_000u32.to_be_bytes().to_vec()), (0x0102, 16u16.to_be_bytes().to_vec())];
        let s = Schedule::new(vec![first, Entry::new(1, clock, 2_880, day)], [5; 32]);
        assert_eq!((s.epoch(2_879), s.epoch(2_880), s.epoch(2_896)), (Some(359), Some(360), Some(361)));
        for e in 0..800u64 {
            let x = s.epoch_first_slot(e).unwrap();
            assert_eq!(s.epoch(x), Some(e), "epoch {e}");
            assert_eq!(x.checked_sub(1).and_then(|y| s.epoch(y)), e.checked_sub(1), "epoch {e}");
        }
        assert_eq!(
            (s.epoch_first_slot(359), s.epoch_first_slot(360), s.epoch_first_slot(361)),
            (Some(2_872), Some(2_880), Some(2_896))
        );
        assert_eq!(Schedule::new(vec![], [5; 32]).epoch_first_slot(0), None);
    }

    /// 3.4's rules (6) and (7) of the lines (P61 1.24) at an entry after
    /// one refused for a missing key: rule (7), on the entry alone, still
    /// refuses two set lines naming one account; rule (6), which reads the
    /// entry before, does not run.
    #[test]
    fn the_one_account_rule_holds_after_an_entry_missing_a_key() {
        use crate::eth_lines::EthLineParam;
        let line = |a: u8| EthLineParam { account: [a; 20], code_hash: [7; 32], role: 1, ..EthLineParam::ZERO };
        let mut old = [EthLineParam::ZERO; 32];
        old[0] = line(1);
        // Line 1 unset (rule 6), and lines 2 and 3 on one account (rule 7).
        let mut new = [EthLineParam::ZERO; 32];
        new[1] = line(2);
        new[2] = line(2);
        assert_eq!(entry_line_faults(Some(&old), true, &new), [LINE_KEPT, LINE_ONE_ADDRESS]);
        assert_eq!(entry_line_faults(Some(&old), false, &new), [LINE_ONE_ADDRESS]);
        assert_eq!(entry_line_faults(None, true, &new), [LINE_ONE_ADDRESS]);
        new[2] = line(3);
        assert_eq!(entry_line_faults(Some(&old), false, &new), Vec::<&str>::new());
        assert_eq!(entry_line_faults(Some(&old), true, &new), [LINE_KEPT]);
    }
}
