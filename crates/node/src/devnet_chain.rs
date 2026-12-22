//! A devnet's chain (`validator devnet init --chain`): the rule values of
//! its fast clock, its genesis files from the devnet's test wallets and
//! keys, and where they go. The genesis comes from H13's library,
//! chain-block's `genesis::entry0` and `genesis::roster`, the functions
//! the release's tools wrap, so a devnet's files are built and checked as
//! a release's are.
//!
//! **The clock.** A devnet's protocol time runs `86,400 / cycle_seconds`
//! times faster than real time, and the chain's slot times are protocol
//! times, while blocks and votes cross the network in real time. So the
//! slot is set in protocol time to last about 2 real seconds or more,
//! enough for a devnet block's checks and two hops on loopback:
//! - The launch's 8 slots an epoch (3.2's 0x0102), so the epoch and
//!   committee math is the network's, and `slotMs = 10,800,000 / k`
//!   (86,400,000 over 8 k), with k the largest divisor of 10,800 that
//!   keeps the real slot, `125 x cycle_seconds / k` ms, at 2,000 ms or
//!   more, and at least 4, since an epoch must leave room in the day for
//!   the roster fix (8.1) and a test wants several epochs a cycle. So a
//!   slot is a whole number of seconds, as 3.2 asks, an epoch divides the
//!   day, and T0, a day's start, is an epoch's. At the default 720 s
//!   cycles, k = 45: a 240,000 ms slot, 2 real seconds, a 16-second epoch,
//!   45 epochs a cycle. Below 64 s cycles k is 4, and the real slot falls
//!   under 2 s.
//! - **A set slot** (`devnet init --chain-slot-seconds`, [`Inputs::real_slot_ms`]):
//!   a real slot the holder asks for, such as mainnet's 30 s, in place of
//!   the shortest ([`clock_rules`]). It must come to a whole number of
//!   protocol seconds that divides the day into 8-slot epochs, 4 epochs a
//!   day or more, on cycles that divide the day; and 3.2's system budget
//!   must pass, which takes some 240 slots a day, so a 30 s slot needs
//!   2-hour cycles and a 15 s one 1-hour cycles. A refusal names the
//!   shortest cycle that takes the slot ([`cycle_for`]). The proposer's
//!   lead (chain-node `LEAD_MS`, 2,000 ms) stays protocol time, so at
//!   2-hour cycles it prepares the next slot 167 real ms ahead, not
//!   mainnet's 2 s.
//! - The other slot times keep their share of the slot: `blockSendMs`
//!   (1/60), `voteDeadlineMs` (17/30), `holdMs` and `holdRandomWaitMs`
//!   (2/3 each), in whole milliseconds. `blockSendMs` is also at least
//!   [`MIN_REAL_SEND_MS`] (500) real milliseconds, the main chain's own
//!   real send time (500 ms of its 30 s slot). Its share of a 2 s slot is
//!   33 real ms, shorter than the chain thread's 100 ms between passes
//!   (chain-node's `PASS_EVERY`), and a proposer whose pass comes after
//!   `blockSendMs` skips its slot, so on a loaded computer most slots
//!   stayed empty and finality stalled. At the default 720 s cycles the
//!   floor is 60,000 protocol ms and `voteDeadlineMs` is 136,000, 1,133
//!   real ms, so the voters still have 633 real ms after it. Only a
//!   devnet's rules take the floor: the main chain's are `Rules::v1` as
//!   chain-tx gives them.
//! - `rosterFixMs` stays the launch's 22:00 while an epoch after it ends
//!   within the day, and is two epochs before the day ends otherwise: 3.2's
//!   "after `tdhApplyFromMs`, and an epoch before the day ends".
//! - System work: `systemWorkBps` rises by 100 at a time while 3.2's "the
//!   worst day's system work within 70%" refuses it, since fewer slots a
//!   day each take more, and `systemChunkItems` is each time the most 3.2's
//!   "system commit at most 2% of the vote deadline" allows. The shorter
//!   the cycle, the larger the budget; a full day keeps the launch's.
//!   Below [`MIN_CYCLE_SECONDS`] (480) no budget passes, and [`rules`]
//!   refuses.
//! - `issuanceStartDay` is T0's day.
//!
//! **The chain ID** differs from the daily network's, as on the real
//! network (`6529-chain-1` beside chain 2's daily ID): `6529-chain-devnet-
//! <name>-<launch>`, its NETWORK_ID `network_id(chainId,
//! keccak256("<chainId> no genesis"))`, as chain-schedule's networks.rs
//! derives a devnet's, so a devnet's chain ID follows from its name and
//! its launch. A relaunch takes the next launch number: a new NETWORK_ID
//! over the same grants. A file or a signature of one never counts on the
//! other, or on the daily network.
//!
//! **The genesis** (P61 8.1's first roster, the owner's direction of 11
//! Nov): built from the devnet's own daily grants, which `devnet init`
//! signs for each test identity's node key, by H13's grant roster builder
//! (`chain_node::grant_roster`, P53's checks on each grant, then the
//! wallet's latest at the cutoff). Its weights come from a wallet list of
//! day `first_day` ([`wallet_list`]), each test wallet alone in its
//! consolidation with TDH 1 (H13: nothing checks the list against the daily
//! path). T0 is the start of protocol day `first_day + 1`, so the daily
//! path has computed the day before it ([`schedule`]). Later TDH days reach
//! the chain from the node's own days (C1's bridge), their wallet list the
//! test wallets at their rank's TDH, as the daily side weighs them
//! (chain-node's `derive::DevnetTdh`), in place of the genesis list's TDH
//! 1 from the first day the chain applies. Every node of a devnet's chain
//! runs a release that derives the list so; a devnet made before such a
//! release relaunches its chain after updating (`validator devnet chain`).
//!
//! **Later rule versions** (`--rule-day`, P61 3.3): each given rule version
//! starts at the start of a protocol day after T0's, its entry the core's
//! (`rule_entry`), and the devnet's release schedule, entry 0 and those
//! entries, goes beside the genesis files as `release-schedule`
//! ([`release_schedule`]). A node of this release runs it; a release
//! before rc.18 reads entry 0 alone and leaves it be, so a mixed devnet
//! shows an old release meeting a rule change. A devnet given rule version
//! 3 starts from a larger system budget and a smaller system chunk, so 3.2
//! passes under rule version 3's entry too ([`rule_v3`]); without one its
//! values are the clock's alone.
//!
//! **A devnet's own Ethereum** (`--eth-input FILE`, [`EthDevnet`]): the
//! entry of the rule version that registers `ethStart` (the Ethereum input,
//! rule version 13 on mainnet) gets the devnet's `ethStart` and
//! `ethChainId`, which the release tooling chooses for mainnet's, and any
//! other value of that row the devnet shortens (keep times, the grid), as
//! the data cut sets its own; then the schedule is checked as a node checks
//! it. The nodes read that Ethereum through `[devnet.ethereum]`.
//!
//! **The files** ([`write`]): `DIR/chain/` holds `network-id`, `roster`,
//! `schedule`, `release-schedule` when a rule version is given, and
//! `genesis.json` (the chosen values, the anchor's root and the chain's
//! activation ID, for people and the devnet scripts), and each node's
//! `chain/genesis/` holds the same but `genesis.json`, the folder a devnet
//! node opens its chain from (`chain_engine::run`), never the release
//! package's. devnet.toml is left as it is, so a release before the chain
//! still reads it in a mixed devnet.

use std::path::{Path, PathBuf};

use chain_block::genesis::{self, WalletList};
use chain_exec::tdh::TdhLeaf;
use chain_tx::hash::{hex, keccak256, B32};
use chain_tx::rules::{Rules, DAY_MS};
use serde_json::{json, Value};

/// Slots an epoch on a devnet's chain: the launch's.
pub const SLOTS_PER_EPOCH: u16 = 8;
/// The real slot a devnet's chain keeps at least.
pub const MIN_REAL_SLOT_MS: u64 = 2_000;
/// The real time a devnet's proposer has at least from its slot's start
/// to send its block (`blockSendMs`).
pub const MIN_REAL_SEND_MS: u64 = 500;
/// 86,400,000 ms over 8 slots: a slot is this over a divisor of 10,800.
const DAY_OVER_EPOCH: u64 = DAY_MS / SLOTS_PER_EPOCH as u64;
/// [`DAY_OVER_EPOCH`] in seconds, whose divisors give whole-second slots.
const DIVIDEND: u64 = DAY_OVER_EPOCH / 1_000;

/// The folder under a node's data folder a devnet's chain opens from.
pub fn node_genesis_dir(node_dir: &Path) -> PathBuf {
    node_dir.join("chain").join("genesis")
}

/// The devnet's own copy of its chain's files.
pub fn devnet_chain_dir(dir: &Path) -> PathBuf {
    dir.join("chain")
}

/// The least epochs a day a devnet's chain has.
pub const MIN_EPOCHS_A_DAY: u64 = 4;

/// The shortest cycle a devnet's chain runs at: below it, 2-second slots
/// leave too few slots a day for 3.2's "the worst day's system work within
/// 70% of the day's system budget", even at 10,000 bps.
pub const MIN_CYCLE_SECONDS: u32 = 480;

/// The slot of a devnet whose cycles take `cycle_seconds` real seconds:
/// `10,800,000 / k` ms with k the largest divisor of 10,800 that keeps the
/// real slot at [`MIN_REAL_SLOT_MS`] or more, and at least
/// [`MIN_EPOCHS_A_DAY`] (the module doc's clock).
pub fn slot_ms(cycle_seconds: u32) -> u32 {
    // The real slot of k: 10,800,000 / k protocol ms at 86,400 / cs times.
    let real = |k: u64| DAY_OVER_EPOCH * u64::from(cycle_seconds) / (86_400 * k);
    let k = (MIN_EPOCHS_A_DAY..=DIVIDEND)
        .rev()
        .filter(|k| DIVIDEND.is_multiple_of(*k))
        .find(|&k| real(k) >= MIN_REAL_SLOT_MS)
        .unwrap_or(MIN_EPOCHS_A_DAY);
    (DIVIDEND / k * 1_000) as u32
}

/// The chain ID of launch `launch` of devnet `name`'s chain.
pub fn chain_id(name: &str, launch: u32) -> String {
    format!("6529-chain-devnet-{name}-{launch}")
}

/// A devnet chain's NETWORK_ID: `network_id(chainId, keccak256("<chainId>
/// no genesis"))`.
pub fn network_id(chain_id: &str) -> B32 {
    chain_tx::ids::network_id(chain_id, &keccak256(format!("{chain_id} no genesis").as_bytes()))
}

/// The devnet chain's rule values at cycles of `cycle_seconds`, its slot
/// the holder's `real_slot_ms` real milliseconds when set
/// ([`set_slot_rules`]), the shortest of [`slot_ms`] otherwise, T0 on day
/// `t0_day`. `Err` says why in words: 3.2's faults, or why a set slot can't
/// run at this cycle and the shortest cycle that takes it.
pub fn clock_rules(
    network_id: B32,
    cycle_seconds: u32,
    real_slot_ms: Option<u64>,
    t0_day: u32,
) -> Result<Rules, String> {
    let Some(real) = real_slot_ms else {
        return rules(network_id, cycle_seconds, t0_day)
            .map_err(|f| format!("no rule values pass 3.2's checks at this clock: {}", f.join("; ")));
    };
    set_slot_rules(network_id, cycle_seconds, real, t0_day).map_err(|r| match r {
        SlotRefused::Short => format!("a set slot must be whole seconds, {} or more", MIN_REAL_SLOT_MS / 1_000),
        SlotRefused::Cycle { why, works: Some(c) } => {
            format!("a {} s slot: {why}. Cycles of {c} s take it.", real / 1_000)
        }
        SlotRefused::Cycle { why, works: None } => {
            format!("a {} s slot: {why}. No cycle of a day or less takes it.", real / 1_000)
        }
    })
}

/// Why a set slot can't run ([`set_slot_rules`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlotRefused {
    /// Under [`MIN_REAL_SLOT_MS`], or not whole real seconds.
    Short,
    /// Not at this cycle: why, in words that follow "a N s slot:", and the
    /// shortest cycle that takes it ([`cycle_for`]), if one of a day or
    /// less does.
    Cycle { why: String, works: Option<u32> },
}

/// The rule values of a set real slot of `real` ms at cycles of
/// `cycle_seconds` ([`set_slot_ms`], then [`rules_at`]), or why not.
pub fn set_slot_rules(network_id: B32, cycle_seconds: u32, real: u64, t0_day: u32) -> Result<Rules, SlotRefused> {
    if !real.is_multiple_of(1_000) || real < MIN_REAL_SLOT_MS {
        return Err(SlotRefused::Short);
    }
    let refused = |why: String| SlotRefused::Cycle { why, works: cycle_for(network_id, real, t0_day) };
    let slot = set_slot_ms(cycle_seconds, real).map_err(refused)?;
    rules_at(network_id, cycle_seconds, slot, t0_day).map_err(|f| {
        refused(if f.iter().all(|x| x.contains("systemWorkBps holds")) {
            format!(
                "at {cycle_seconds} s cycles a chain day holds {} slots, too few for the chain's daily system work",
                DAY_MS / u64::from(slot)
            )
        } else {
            format!("at {cycle_seconds} s cycles the rule values fail 3.2's checks: {}", f.join("; "))
        })
    })
}

/// The protocol slot of a set real slot of `real` ms at cycles of
/// `cycle_seconds`, or why it doesn't fit: the cycle must divide the day
/// (the clock runs `86,400 / cycle_seconds` times real time), and the slot
/// must be whole protocol seconds dividing the day into 8-slot epochs, at
/// least [`MIN_EPOCHS_A_DAY`] of them.
fn set_slot_ms(cycle_seconds: u32, real: u64) -> Result<u32, String> {
    let cs = u64::from(cycle_seconds);
    if cs == 0 || cs > 86_400 || !86_400u64.is_multiple_of(cs) {
        return Err(format!("{cycle_seconds} s cycles don't divide the day's 86,400 seconds"));
    }
    let slot = real * (86_400 / cs);
    if !slot.is_multiple_of(1_000) || !DAY_OVER_EPOCH.is_multiple_of(slot) {
        return Err(format!(
            "at {cycle_seconds} s cycles it comes to {} protocol seconds, which doesn't divide the day into 8-slot \
             epochs",
            slot as f64 / 1_000.0
        ));
    }
    if DAY_OVER_EPOCH / slot < MIN_EPOCHS_A_DAY {
        return Err(format!(
            "at {cycle_seconds} s cycles a chain day holds {} epochs, and the chain needs at least {MIN_EPOCHS_A_DAY}",
            DAY_OVER_EPOCH / slot
        ));
    }
    u32::try_from(slot).map_err(|_| format!("at {cycle_seconds} s cycles it is too long a slot"))
}

/// The shortest cycle, a day at most, that takes a set real slot of `real`
/// ms with rule values passing 3.2's checks: cycles of `8 k x real` for
/// each divisor k of 10,800 from [`MIN_EPOCHS_A_DAY`] up, so the slot is
/// `10,800 / k` protocol seconds, as [`slot_ms`]'s are.
pub fn cycle_for(network_id: B32, real: u64, t0_day: u32) -> Option<u32> {
    (MIN_EPOCHS_A_DAY..=DIVIDEND)
        .filter(|k| DIVIDEND.is_multiple_of(*k))
        .map(|k| 8 * k * real / 1_000)
        .filter(|c| (u64::from(MIN_CYCLE_SECONDS)..=86_400).contains(c) && 86_400u64.is_multiple_of(*c))
        .filter_map(|c| u32::try_from(c).ok())
        .find(|&c| set_slot_ms(c, real).is_ok_and(|s| rules_at(network_id, c, s, t0_day).is_ok()))
}

/// `v x slot / 30,000`: a launch value's share of the 30 s slot, at
/// `slot`, in whole milliseconds.
fn share(v: u32, slot: u32) -> u32 {
    (u64::from(v) * u64::from(slot) / 30_000) as u32
}

/// `real` real milliseconds in protocol milliseconds at cycles of
/// `cycle_seconds`, rounded up.
fn real_floor(real: u64, cycle_seconds: u32) -> u32 {
    let cs = u64::from(cycle_seconds.max(1));
    u32::try_from((real * 86_400).div_ceil(cs)).unwrap_or(u32::MAX)
}

/// The rule values of a devnet's chain on network `network_id`, cycles of
/// `cycle_seconds`, T0 on day `t0_day` (the module doc's clock). `Err`
/// holds 3.2's faults when no system budget passes them.
pub fn rules(network_id: B32, cycle_seconds: u32, t0_day: u32) -> Result<Rules, Vec<String>> {
    rules_at(network_id, cycle_seconds, slot_ms(cycle_seconds), t0_day)
}

/// [`rules`] with the slot `slot` protocol ms (a set slot,
/// [`clock_rules`]): the other slot times its shares, `blockSendMs` at
/// least [`MIN_REAL_SEND_MS`] real.
pub fn rules_at(network_id: B32, cycle_seconds: u32, slot: u32, t0_day: u32) -> Result<Rules, Vec<String>> {
    let launch = Rules::v1(network_id);
    let mut r = launch.clone();
    r.slot_ms = slot;
    r.slots_per_epoch = SLOTS_PER_EPOCH;
    r.block_send_ms = share(launch.block_send_ms, r.slot_ms).max(real_floor(MIN_REAL_SEND_MS, cycle_seconds));
    r.vote_deadline_ms = share(launch.vote_deadline_ms, r.slot_ms);
    r.hold_ms = share(launch.hold_ms, r.slot_ms);
    r.hold_random_wait_ms = share(launch.hold_random_wait_ms, r.slot_ms);
    let epoch = u64::from(r.slot_ms) * u64::from(r.slots_per_epoch);
    if u64::from(r.roster_fix_ms) + epoch > DAY_MS {
        r.roster_fix_ms = (DAY_MS - 2 * epoch) as u32;
    }
    r.issuance_start_day = t0_day;
    loop {
        r.system_chunk_items = r.most_system_chunk_items();
        let faults = r.faults();
        if faults.is_empty() {
            return Ok(r);
        }
        let budget = faults.iter().all(|f| f.contains("systemWorkBps holds"));
        if !budget || r.system_work_bps >= 10_000 {
            return Err(faults);
        }
        r.system_work_bps = (r.system_work_bps + 100).min(10_000);
    }
}

/// The wallet list of day `day` a devnet's first roster weighs its
/// accounts by: each of `wallets` alone in its consolidation, its cid the
/// keccak256 of its address, TDH 1, ascending by wallet as 5.2 orders a
/// day's list. A wallet given twice is in it once.
pub fn wallet_list(day: u32, wallets: &[[u8; 20]]) -> WalletList {
    let mut ws = wallets.to_vec();
    ws.sort();
    ws.dedup();
    let leaves = ws.into_iter().map(|w| TdhLeaf {
        wallet: w,
        cid: keccak256(&w),
        identity_tdh: 1,
        wallet_tdh: 1,
        wallet_count: 1,
    });
    WalletList { day, leaves: leaves.collect() }
}

/// The genesis file `schedule` of a devnet's chain: entry 0 of `rules` at
/// T0, the start of protocol day `first_day + 1`, and T0 in ms. Refused as
/// chain-block's `entry0` refuses it, by 3.2's checks.
pub fn schedule(rules: &Rules, first_day: u32) -> Result<(Vec<u8>, u64), String> {
    let t0_ms = (u64::from(first_day) + 1) * DAY_MS;
    let file = genesis::entry0(rules, t0_ms).map_err(|r| format!("the chain's schedule: {r}"))?;
    Ok((file, t0_ms))
}

/// A devnet's release schedule (`--rule-day`): entry 0 of `schedule`, the
/// genesis file, then each of `rule_days`' rule versions at the start of
/// the protocol day that many days after T0's, as the core writes a
/// release's (`rule_entry`), checked as a node checks it
/// (`node_schedule`); rule version 4's backupDelayMs for the devnet's clock
/// of `cycle_seconds` cycles (`backup_entry`). `None` with no rule version
/// given.
pub fn release_schedule(
    schedule: &[u8],
    network_id: B32,
    rule_days: &[(u32, u32)],
    cycle_seconds: u32,
) -> Result<Option<Vec<u8>>, String> {
    release_schedule_with(schedule, network_id, rule_days, cycle_seconds, None)
}

/// [`release_schedule`], with the devnet's own Ethereum `eth` in the entry
/// of the rule version that registers ethStart ([`EthDevnet::apply`]),
/// before the schedule is checked: the row's own entry carries a zero
/// ethStart, which 3.2 refuses, so no schedule takes it without one.
/// Refused when `eth` is given and no rule day starts that rule version.
pub fn release_schedule_with(
    schedule: &[u8],
    network_id: B32,
    rule_days: &[(u32, u32)],
    cycle_seconds: u32,
    eth: Option<&EthDevnet>,
) -> Result<Option<Vec<u8>>, String> {
    use chain_tx::schedule::{decode_schedule_file, encode_schedule_file, Schedule};
    if rule_days.is_empty() {
        return match eth {
            Some(_) => Err(eth_needs_row()),
            None => Ok(None),
        };
    }
    let mut eth_set = false;
    let mut entries = decode_schedule_file(schedule).map_err(|e| format!("the chain's schedule: {e:?}"))?;
    let e0 = entries.first().cloned().ok_or("the chain's schedule has no entry 0")?;
    let t0_day = u32::try_from(e0.activation_time_ms / DAY_MS).map_err(|_| "T0 past u32 days")?;
    for &(version, after) in rule_days {
        let day = t0_day.checked_add(after).ok_or("a rule day past u32")?;
        let before = Schedule::new(entries.clone(), network_id);
        let mut e = chain_tx::schedule::rule_entry(&before, version, Some(day))
            .map_err(|w| format!("rule version {version} on day T0 + {after}: {w}"))?;
        if version == chain_tx::rules::BACKUP_RULE_VERSION {
            let r = before.rules(entries.len() - 1).ok_or("the release schedule: no rule set before rule version 4")?;
            e = backup_entry(&e, r, cycle_seconds);
        }
        if let Some(x) = eth.filter(|_| EthDevnet::registers(&e)) {
            e = x.apply(&e)?;
            eth_set = true;
        }
        let e = commit_fit(&entries, e, network_id);
        entries.push(e);
    }
    if eth.is_some() && !eth_set {
        return Err(eth_needs_row());
    }
    chain_tx::schedule::node_schedule(&entries, &[], &e0, network_id)
        .map_err(|f| format!("the release schedule: {}", f.join("; ")))?;
    encode_schedule_file(&entries).map(Some).map_err(|e| format!("the release schedule: {e:?}"))
}

/// `systemChunkItems` (3.2, 0x0802).
const SYSTEM_CHUNK_ITEMS: u16 = 0x0802;

/// Entry `e`, after `entries`, with 3.2's commit rule kept on a devnet's
/// fast clock. A devnet's launch gives `systemChunkItems` the whole commit
/// share its first rule versions leave (`rule_v3::launch`), so a later rule
/// version that commits more system records a block, rule version 6 with
/// the identity import's `importRecordsPerBlock`, would break the rule:
/// its entry then also sets `systemChunkItems` to the most its own rule set
/// allows (`Rules::most_system_chunk_items`). Mainnet's rule sets keep the
/// rule with room to spare and their entries carry no such value. `e` as
/// it is when its rule set already keeps the rule.
fn commit_fit(
    entries: &[chain_tx::schedule::Entry],
    e: chain_tx::schedule::Entry,
    network_id: B32,
) -> chain_tx::schedule::Entry {
    let mut with = entries.to_vec();
    with.push(e.clone());
    let s = chain_tx::schedule::Schedule::new(with, network_id);
    let Some(r) = s.rules(entries.len()) else { return e };
    if r.commit_rule_holds() {
        return e;
    }
    let most = r.most_system_chunk_items();
    let mut params: Vec<_> = e.params.iter().filter(|(k, _)| *k != SYSTEM_CHUNK_ITEMS).cloned().collect();
    params.push((SYSTEM_CHUNK_ITEMS, most.to_be_bytes().to_vec()));
    params.sort_by_key(|(k, _)| *k);
    chain_tx::schedule::Entry::new(e.rule_version, params, e.activation_slot, e.activation_time_ms)
}

/// Rule version 4's entry `e` for a devnet's clock of `cycle_seconds`
/// cycles, `before` the rule set it follows (P61 8.2): the release's
/// backupDelayMs, 15 s of a 30 s slot, scaled to the devnet's slot as
/// `rules_at` scales every other slot time, but at least 400 real ms
/// before the vote deadline, so the backup's block reaches the voters, and
/// down to a whole 100 real ms: 84,000 protocol ms, 0.7 s, on the default
/// fast clock, and mainnet's 15,000 at mainnet's clock. 0, no backup, when
/// that is not above `blockSendMs` and below the boost window's end. The
/// release's 15,000 fails 3.2 on a fast clock. Every other value is the
/// release's.
pub fn backup_entry(e: &chain_tx::schedule::Entry, before: &Rules, cycle_seconds: u32) -> chain_tx::schedule::Entry {
    let key = chain_tx::params::BACKUP_DELAY_MS;
    let cs = u64::from(cycle_seconds.max(1));
    let room = u64::from(before.vote_deadline_ms).saturating_sub(u64::from(real_floor(400, cycle_seconds)));
    let scaled = u64::from(share(15_000, before.slot_ms)).min(room);
    // To a whole 100 real ms, down: protocol ms run 86,400 / cycle_seconds
    // times real ones.
    let real = scaled * cs / 86_400 / 100 * 100;
    let delay = u32::try_from(real * 86_400 / cs).unwrap_or(0);
    let fits = before.block_send_ms < delay && u64::from(delay) < before.boost_window_ms();
    let delay = if fits { delay } else { 0 };
    let params = e
        .params
        .iter()
        .map(|(k, v)| if *k == key { (*k, delay.to_be_bytes().to_vec()) } else { (*k, v.clone()) })
        .collect();
    chain_tx::schedule::Entry::new(e.rule_version, params, e.activation_slot, e.activation_time_ms)
}

/// The release schedule `later` with `importFileHash` (P61 1.14, 0x061B)
/// set to the keccak256 of the Identities v1 file `file`, in the first
/// entry whose rule version registers the key (row 6's), as the data
/// cut's `schedule-cut --identities` sets it, then checked as a node
/// checks it (`devnet init --chain --import-file`). Refused with no
/// release schedule, or none of its entries registering the key: give the
/// rule version that does a `--rule-day`.
pub fn with_import_file(later: Option<&[u8]>, file: &[u8], network_id: B32) -> Result<Vec<u8>, String> {
    use chain_node::release_schedule::{import_hash_of, with_import_hash};
    use chain_tx::schedule::{decode_schedule_file, encode_schedule_file};
    const NO_ROW: &str =
        "--import-file needs a --rule-day for a rule version that registers importFileHash (rule version 6)";
    let later = later.ok_or(NO_ROW)?;
    let mut entries = decode_schedule_file(later).map_err(|e| format!("the release schedule: {e:?}"))?;
    let i = entries.iter().position(|e| import_hash_of(e).is_some()).ok_or(NO_ROW)?;
    entries[i] = with_import_hash(&entries[i], &chain_tx::hash::keccak256(file))?;
    let e0 = entries.first().cloned().ok_or("the release schedule has no entry 0")?;
    chain_tx::schedule::node_schedule(&entries, &[], &e0, network_id)
        .map_err(|f| format!("the release schedule with the import file: {}", f.join("; ")))?;
    encode_schedule_file(&entries).map_err(|e| format!("the release schedule: {e:?}"))
}

/// The Waves v1 file's name beside the genesis files, the second of the
/// node's import files (`chain_node::genesis::IMPORT_FILES`).
pub const WAVES: &str = "waves";

/// Why a devnet with a waves file and no identities file is refused, in
/// the flags' words ([`files`], `devnet init`): 3.2's [7] rules take a
/// `wavesImportFileHash` only beside a non-zero `importFileHash`.
pub const WAVES_NEEDS_IMPORT: &str = "--waves-file needs --import-file: a node's start check holds the waves file to \
                                      the identities file the release schedule names (P61 4.7 rule 2)";

/// The release schedule `later` with `wavesImportFileHash` (P61 1.15,
/// 0x0660) set to the keccak256 of the Waves v1 file `file`, in the first
/// entry whose rule version registers the key (row 7's), as the data
/// cut's `schedule-cut --waves` sets it, then checked as a node checks it
/// (`devnet init --chain --waves-file`). Refused with no release
/// schedule, or none of its entries registering the key: give the rule
/// version that does a `--rule-day`.
pub fn with_waves_file(later: Option<&[u8]>, file: &[u8], network_id: B32) -> Result<Vec<u8>, String> {
    use chain_node::release_schedule::{waves_hash_of, with_waves_hash};
    use chain_tx::schedule::{decode_schedule_file, encode_schedule_file};
    const NO_ROW: &str =
        "--waves-file needs a --rule-day for a rule version that registers wavesImportFileHash (rule version 7)";
    let later = later.ok_or(NO_ROW)?;
    let mut entries = decode_schedule_file(later).map_err(|e| format!("the release schedule: {e:?}"))?;
    let i = entries.iter().position(|e| waves_hash_of(e).is_some()).ok_or(NO_ROW)?;
    entries[i] = with_waves_hash(&entries[i], &chain_tx::hash::keccak256(file))?;
    let e0 = entries.first().cloned().ok_or("the release schedule has no entry 0")?;
    chain_tx::schedule::node_schedule(&entries, &[], &e0, network_id)
        .map_err(|f| format!("the release schedule with the waves file: {}", f.join("; ")))?;
    encode_schedule_file(&entries).map_err(|e| format!("the release schedule: {e:?}"))
}

/// The rule version whose row registers `ethStart` in this build: the
/// Ethereum input's (rule version 13 on mainnet's table). `None` in a build
/// without the row.
pub fn eth_rule_version() -> Option<u32> {
    let row =
        chain_tx::versions::FIRST_CHAIN.iter().position(|r| r.keys_added.contains(&chain_tx::params::ETH_START))?;
    u32::try_from(row + 1).ok()
}

/// Why `--eth-input` has no entry to go in, naming the rule version.
fn eth_needs_row() -> String {
    match eth_rule_version() {
        Some(v) => format!(
            "--eth-input needs a --rule-day for the rule version that registers ethStart (rule version {v} in this \
             build)"
        ),
        None => "--eth-input: this build has no rule version that registers ethStart".to_string(),
    }
}

/// The values of the Ethereum input's row a devnet may set by name
/// (`--eth-input`'s `set`), with their keys: all but ethStart and
/// ethChainId, which it always gives.
pub const ETH_DEVNET_KEYS: [(&str, u16); 9] = {
    use chain_tx::params as k;
    [
        ("ethMinAgeMs", k::ETH_MIN_AGE_MS),
        ("ethKnownUntil", k::ETH_KNOWN_UNTIL),
        ("ethHeaderKeepMs", k::ETH_HEADER_KEEP_MS),
        ("ethProofKeepMs", k::ETH_PROOF_KEEP_MS),
        ("maxEthStepBytes", k::MAX_ETH_STEP_BYTES),
        ("ethInputFrozen", k::ETH_INPUT_FROZEN),
        ("ethGridBlocks", k::ETH_GRID_BLOCKS),
        ("ethAttestWindow", k::ETH_ATTEST_WINDOW),
        ("ethAttestItemsMax", k::ETH_ATTEST_ITEMS_MAX),
    ]
};

/// A devnet's own proof-of-stake Ethereum in its chain's Ethereum input
/// (`devnet init --chain --eth-input FILE`), as JSON:
///
/// ```json
/// {"ethStart": {"number": 96, "hash": "0x..", "timestamp": 1795000192},
///  "ethChainId": 65290,
///  "set": {"ethProofKeepMs": 3600000, "ethGridBlocks": 8}}
/// ```
///
/// `ethStart` is a block of that Ethereum the devnet's beacon chain has
/// finalized, `ethChainId` its execution chain id, and `set` any other
/// value of the row ([`ETH_DEVNET_KEYS`]). The rule set's own rules (3.2)
/// still hold: a value they refuse is refused when the schedule is checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EthDevnet {
    /// ethStart.
    pub start: chain_tx::rules::EthStart,
    /// ethChainId.
    pub chain_id: u64,
    /// Other keys of the row, ascending, with their values.
    pub set: Vec<(u16, u64)>,
}

impl EthDevnet {
    /// From the file's JSON.
    ///
    /// # Errors
    ///
    /// A field missing or out of shape, or a `set` name the row has not.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let v: Value = serde_json::from_slice(bytes).map_err(|e| format!("--eth-input: not JSON: {e}"))?;
        Self::from_json(&v)
    }

    /// From its JSON value ([`EthDevnet::parse`], and `inputs.json`).
    ///
    /// # Errors
    ///
    /// As [`EthDevnet::parse`].
    pub fn from_json(v: &Value) -> Result<Self, String> {
        let bad = |what: &str| format!("--eth-input: {what}");
        let st = v.get("ethStart").ok_or_else(|| bad("no ethStart"))?;
        let number = st.get("number").and_then(Value::as_u64).ok_or_else(|| bad("ethStart.number"))?;
        let timestamp = st.get("timestamp").and_then(Value::as_u64).ok_or_else(|| bad("ethStart.timestamp"))?;
        let hash = st
            .get("hash")
            .and_then(Value::as_str)
            .and_then(|h| h.strip_prefix("0x"))
            .filter(|h| h.len() == 64)
            .and_then(|h| {
                (0..32).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()).collect::<Option<Vec<u8>>>()
            })
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or_else(|| bad("ethStart.hash: 0x and 64 hex digits"))?;
        let chain_id = v.get("ethChainId").and_then(Value::as_u64).ok_or_else(|| bad("ethChainId"))?;
        let mut set = Vec::new();
        if let Some(m) = v.get("set") {
            let m = m.as_object().ok_or_else(|| bad("set: an object of names and numbers"))?;
            for (name, value) in m {
                let key = ETH_DEVNET_KEYS
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, k)| *k)
                    .ok_or_else(|| bad(&format!("set.{name}: not a value of the row a devnet sets")))?;
                let value = value.as_u64().ok_or_else(|| bad(&format!("set.{name}: a whole number")))?;
                set.push((key, value));
            }
        }
        set.sort_unstable();
        Ok(EthDevnet { start: chain_tx::rules::EthStart { number, hash, timestamp }, chain_id, set })
    }

    /// Its JSON value, as [`EthDevnet::from_json`] reads it.
    pub fn to_json(&self) -> Value {
        let set: serde_json::Map<String, Value> = self
            .set
            .iter()
            .filter_map(|(k, v)| {
                ETH_DEVNET_KEYS.iter().find(|(_, key)| key == k).map(|(n, _)| ((*n).to_string(), json!(v)))
            })
            .collect();
        json!({
            "ethStart": {"number": self.start.number, "hash": hex(&self.start.hash), "timestamp": self.start.timestamp},
            "ethChainId": self.chain_id,
            "set": set,
        })
    }

    /// Whether entry `e` registers ethStart: the Ethereum input's row's.
    pub fn registers(e: &chain_tx::schedule::Entry) -> bool {
        e.params.iter().any(|(k, _)| *k == chain_tx::params::ETH_START)
    }

    /// Entry `e` (the row's, [`EthDevnet::registers`]) with these values,
    /// each at its key's width.
    ///
    /// # Errors
    ///
    /// A value too wide for its key, or a key the entry does not carry.
    pub fn apply(&self, e: &chain_tx::schedule::Entry) -> Result<chain_tx::schedule::Entry, String> {
        use chain_tx::params as k;
        let mut want: Vec<(u16, Vec<u8>)> = vec![(k::ETH_START, k::encode_eth_start(&self.start))];
        for &(key, value) in std::iter::once(&(k::ETH_CHAIN_ID, self.chain_id)).chain(self.set.iter()) {
            let w = k::key_type(key).map(|t| t.width()).ok_or_else(|| format!("key 0x{key:04X} has no type"))?;
            let bytes = value.to_be_bytes();
            if w < 8 && value >> (8 * w) != 0 {
                return Err(format!("--eth-input: {value} does not fit key 0x{key:04X}'s {w} bytes"));
            }
            let mut b = vec![0u8; w.saturating_sub(8)];
            b.extend_from_slice(&bytes[8usize.saturating_sub(w)..]);
            want.push((key, b));
        }
        let mut params = e.params.clone();
        for (key, bytes) in want {
            let slot = params
                .iter_mut()
                .find(|(pk, _)| *pk == key)
                .ok_or_else(|| format!("rule version {}'s entry sets no key 0x{key:04X}", e.rule_version))?;
            slot.1 = bytes;
        }
        Ok(chain_tx::schedule::Entry::new(e.rule_version, params, e.activation_slot, e.activation_time_ms))
    }
}

/// A devnet's chain genesis: the files and what they give.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Made {
    pub chain_id: String,
    pub network_id: B32,
    pub rules: Rules,
    pub t0_ms: u64,
    pub schedule: Vec<u8>,
    /// The release schedule (`--rule-day`), `release-schedule`; `None`:
    /// entry 0 alone.
    pub release_schedule: Option<Vec<u8>>,
    pub roster: Vec<u8>,
    pub anchor_root: B32,
    pub chain_activation_id: B32,
    pub genesis_files_root: B32,
    pub wallet_root: B32,
    /// The Identities v1 file (`--import-file`), `identities` beside the
    /// genesis files, whose keccak256 the release schedule's row-6 entry
    /// sets as `importFileHash`; `None`: no import.
    pub identities: Option<Vec<u8>>,
    /// The Waves v1 file (`--waves-file`), `waves` beside the genesis
    /// files, whose keccak256 the release schedule's row-7 entry sets as
    /// `wavesImportFileHash`; `None`: no waves import.
    pub waves: Option<Vec<u8>>,
}

/// What `genesis.json` holds: the chain's values and its anchor, for
/// people and the devnet scripts.
pub fn summary(made: &Made, cycle_seconds: u32) -> Value {
    let r = &made.rules;
    json!({
        "format": 1,
        "chainId": made.chain_id,
        "networkId": hex(&made.network_id),
        "cycleSeconds": cycle_seconds,
        "slotMs": r.slot_ms,
        "slotsPerEpoch": r.slots_per_epoch,
        "blockSendMs": r.block_send_ms,
        "voteDeadlineMs": r.vote_deadline_ms,
        "holdMs": r.hold_ms,
        "systemWorkBps": r.system_work_bps,
        "t0Ms": made.t0_ms,
        "t0Day": made.t0_ms / DAY_MS,
        "ruleDays": rule_days_of(made),
        "realSlotMs": u64::from(r.slot_ms) * u64::from(cycle_seconds) / 86_400,
        "anchorRoot": hex(&made.anchor_root),
        "chainActivationId": hex(&made.chain_activation_id),
        "genesisFilesRoot": hex(&made.genesis_files_root),
        "walletRoot": hex(&made.wallet_root),
        "importFileHash": made.identities.as_deref().map(|f| hex(&chain_tx::hash::keccak256(f))),
        "wavesImportFileHash": made.waves.as_deref().map(|f| hex(&chain_tx::hash::keccak256(f))),
    })
}

/// Each later entry of `made`'s release schedule: its rule version, its
/// day and its first slot, for `genesis.json`.
fn rule_days_of(made: &Made) -> Value {
    let entries = made
        .release_schedule
        .as_deref()
        .and_then(|f| chain_tx::schedule::decode_schedule_file(f).ok())
        .unwrap_or_default();
    let day = |e: &chain_tx::schedule::Entry| e.activation_time_ms / DAY_MS;
    Value::Array(
        entries
            .iter()
            .skip(1)
            .map(|e| json!({ "ruleVersion": e.rule_version, "day": day(e), "slot": e.activation_slot }))
            .collect(),
    )
}

/// Writes the chain's files (the module doc's files): the devnet's copy
/// under `dir`, and each node's `chain/genesis/`.
pub fn write(dir: &Path, made: &Made, cycle_seconds: u32, node_dirs: &[PathBuf]) -> std::io::Result<()> {
    let own = devnet_chain_dir(dir);
    std::fs::create_dir_all(&own)?;
    std::fs::write(own.join("network-id"), format!("{}\n", hex(&made.network_id)))?;
    std::fs::write(own.join("roster"), &made.roster)?;
    std::fs::write(own.join("schedule"), &made.schedule)?;
    write_release_schedule(&own, made)?;
    write_optional(&own, chain_node::genesis::IDENTITIES, made.identities.as_deref())?;
    write_optional(&own, WAVES, made.waves.as_deref())?;
    let text = serde_json::to_string_pretty(&summary(made, cycle_seconds)).map_err(std::io::Error::other)?;
    std::fs::write(own.join("genesis.json"), format!("{text}\n"))?;
    for n in node_dirs {
        let g = node_genesis_dir(n);
        std::fs::create_dir_all(&g)?;
        std::fs::write(g.join("network-id"), format!("{}\n", hex(&made.network_id)))?;
        std::fs::write(g.join("roster"), &made.roster)?;
        std::fs::write(g.join("schedule"), &made.schedule)?;
        write_release_schedule(&g, made)?;
        write_optional(&g, chain_node::genesis::IDENTITIES, made.identities.as_deref())?;
        write_optional(&g, WAVES, made.waves.as_deref())?;
    }
    Ok(())
}

/// `release-schedule` in `dir` when `made` has one; else none there, so a
/// relaunch without `--rule-day` leaves no earlier one behind.
fn write_release_schedule(dir: &Path, made: &Made) -> std::io::Result<()> {
    write_optional(dir, chain_node::genesis::RELEASE_SCHEDULE, made.release_schedule.as_deref())
}

/// The file `name` in `dir` with `bytes`, or none there when `None`, so a
/// relaunch without it leaves no earlier one behind.
fn write_optional(dir: &Path, name: &str, bytes: Option<&[u8]>) -> std::io::Result<()> {
    let path = dir.join(name);
    match bytes {
        Some(f) => std::fs::write(path, f),
        None => match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        },
    }
}

/// What a devnet's chain is made from, kept in `DIR/chain/` so a
/// relaunch makes it again with only the launch number changed: the
/// devnet's name, its clock, its first day, the daily grants book
/// (`grants.bin`'s bytes, sealed as a node's store keeps it), the test wallets the wallet list holds, the
/// grants' cutoff block and the daily network's `registryDomain`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inputs {
    pub name: String,
    pub launch: u32,
    pub cycle_seconds: u32,
    /// The real slot the holder set (`devnet init --chain-slot-seconds`),
    /// in ms; `None` for the shortest of 2 s or more ([`clock_rules`]).
    pub real_slot_ms: Option<u64>,
    pub first_day: u32,
    pub grants_book: Vec<u8>,
    pub wallets: Vec<[u8; 20]>,
    pub cutoff_block: u64,
    pub registry_domain: B32,
    /// Later rule versions (`--rule-day`): each with the protocol days
    /// after T0's day it starts on. Empty: entry 0 alone.
    pub rule_days: Vec<(u32, u32)>,
    /// The Identities v1 file the chain imports (`--import-file`) at the
    /// activation of the first rule version that registers
    /// `importFileHash` ([`with_import_file`]); `None`: no import.
    pub import_file: Option<Vec<u8>>,
    /// The Waves v1 file the chain imports (`--waves-file`) at the
    /// activation of the first rule version that registers
    /// `wavesImportFileHash` ([`with_waves_file`]); `None`: no waves import.
    pub waves_file: Option<Vec<u8>>,
    /// The devnet's own Ethereum (`--eth-input`) in the entry of the rule
    /// version that registers ethStart ([`release_schedule_with`]); `None`:
    /// that entry as the row gives it.
    pub eth_input: Option<EthDevnet>,
}

/// The genesis files of `inp`'s chain, before the anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Files {
    pub chain_id: String,
    pub network_id: B32,
    pub rules: Rules,
    pub t0_ms: u64,
    pub schedule: Vec<u8>,
    /// The release schedule ([`release_schedule`]).
    pub release_schedule: Option<Vec<u8>>,
    /// RosterFile v2, the first roster from the daily grants.
    pub roster: Vec<u8>,
    pub wallet_root: B32,
}

/// The chain's genesis files from `inp` (the module doc): its chain ID and
/// NETWORK_ID, the rule values of its clock, the schedule, and the first
/// roster from the daily grants (`chain_node::grant_roster`) weighed by
/// the wallet list. A grant the roster leaves out is refused: every test
/// identity's grant is the devnet's own and should be seated.
pub fn files(inp: &Inputs, bls: &dyn chain_exec::consensus::Bls) -> Result<Files, String> {
    if inp.waves_file.is_some() && inp.import_file.is_none() {
        return Err(WAVES_NEEDS_IMPORT.into());
    }
    if inp.cycle_seconds < MIN_CYCLE_SECONDS {
        return Err(format!(
            "a chain needs cycles of {MIN_CYCLE_SECONDS} seconds or more; this devnet's are {}",
            inp.cycle_seconds
        ));
    }
    let chain_id = chain_id(&inp.name, inp.launch);
    let nid = network_id(&chain_id);
    let rules = clock_rules(nid, inp.cycle_seconds, inp.real_slot_ms, inp.first_day.saturating_add(1))?;
    let (schedule, t0_ms) = schedule(&rules, inp.first_day)?;
    // Rule version 3 needs other launch values on a devnet (rule_v3).
    let (rules, schedule) = rule_v3::refit(rules, schedule, inp.first_day, &inp.rule_days)?;
    let mut later = release_schedule_with(&schedule, nid, &inp.rule_days, inp.cycle_seconds, inp.eth_input.as_ref())?;
    if let Some(file) = &inp.import_file {
        later = Some(with_import_file(later.as_deref(), file, nid)?);
    }
    if let Some(file) = &inp.waves_file {
        later = Some(with_waves_file(later.as_deref(), file, nid)?);
    }
    let grants = chain_node::grant_roster::read_book(&inp.grants_book)?;
    let wallets = wallet_list(inp.first_day, &inp.wallets);
    let from = chain_node::grant_roster::roster(
        &nid,
        &schedule,
        &grants,
        inp.cutoff_block,
        &wallets,
        // A devnet has no daily roster of its own chain to check against.
        None,
        &inp.registry_domain,
        bls,
    )
    .map_err(|r| format!("the first roster: {r:?}"))?;
    if !from.omitted.is_empty() {
        let left: Vec<String> = from.omitted.iter().map(|(w, why)| format!("{} ({why:?})", hex(w))).collect();
        return Err(format!("the first roster leaves out the devnet's own grants: {}", left.join(", ")));
    }
    Ok(Files {
        chain_id,
        network_id: nid,
        rules,
        t0_ms,
        schedule,
        release_schedule: later,
        roster: from.roster.bytes,
        wallet_root: from.roster.wallet_root,
    })
}

/// [`files`], and the anchor a node builds from them
/// (`chain_node::genesis::from_files`) under the devnet's registryDomain,
/// the one its grants are signed under, whose roots `genesis.json` shows.
/// A node that can't build the anchor keeps its chain off, so neither does
/// `devnet init`.
pub fn genesis(inp: &Inputs, bls: &dyn chain_exec::consensus::Bls) -> Result<Made, String> {
    let f = files(inp, bls)?;
    let gf = chain_block::anchor::GenesisFiles { reservations: None, roster: &f.roster, schedule: &f.schedule };
    let mut g = chain_node::genesis::from_files(&f.network_id, &inp.registry_domain, &gf, bls)
        .map_err(|e| anchor_words(&e, &f.roster))?;
    // The release schedule as a node opens it over this genesis, and the
    // import files as its start check reads them.
    if let Some(later) = &f.release_schedule {
        g.schedule = chain_node::genesis::run_schedule(&g, later).map_err(|e| e.to_string())?;
    }
    let mut imports: Vec<(&str, &[u8])> = Vec::new();
    if let Some(b) = inp.import_file.as_deref() {
        imports.push((chain_node::genesis::IDENTITIES, b));
    }
    if let Some(b) = inp.waves_file.as_deref() {
        imports.push((WAVES, b));
    }
    chain_node::genesis::imports(&mut g, &imports).map_err(|e| format!("the import files: {e}"))?;
    Ok(Made {
        chain_id: f.chain_id,
        network_id: f.network_id,
        rules: f.rules,
        t0_ms: f.t0_ms,
        schedule: f.schedule,
        release_schedule: f.release_schedule,
        roster: f.roster,
        anchor_root: g.anchor.root,
        chain_activation_id: g.anchor.chain_activation_id,
        genesis_files_root: g.anchor.genesis_files_root,
        wallet_root: f.wallet_root,
        identities: inp.import_file.clone(),
        waves: inp.waves_file.clone(),
    })
}

/// Why the anchor refused the first roster, in words: for an account
/// refused, its wallet, the check and P61's code.
fn anchor_words(e: &chain_node::genesis::GenesisError, roster: &[u8]) -> String {
    use chain_block::anchor::AnchorFault;
    use chain_exec::consensus::auth::AnchorRefused;
    let chain_node::genesis::GenesisError::Anchor(AnchorFault::Refused(AnchorRefused::Account { index, reject })) = e
    else {
        return format!("the anchor: {e}");
    };
    let wallet = genesis::decode_v2(roster)
        .ok()
        .and_then(|f| f.accounts.get(*index).map(|a| hex(&a.auth.wallet)))
        .unwrap_or_else(|| format!("account {index}"));
    let check = match reject.detail >> 16 {
        9 => "its wallet's signature over its daily grant",
        7 => "a key's possession proof or its keys",
        2 => "its account or its TDH",
        3 => "its authVersion or day",
        _ => "a check of 8.1",
    };
    format!(
        "the chain's first roster doesn't build an anchor: the grant of wallet {wallet} fails {check} (0x{:04X}, \
         detail 0x{:08X})",
        reject.code, reject.detail
    )
}

/// `inputs.json` and `grants.bin` in `DIR/chain/`: [`Inputs`] for a
/// relaunch.
pub fn save_inputs(dir: &Path, inp: &Inputs) -> std::io::Result<()> {
    let own = devnet_chain_dir(dir);
    std::fs::create_dir_all(&own)?;
    std::fs::write(own.join("grants.bin"), &inp.grants_book)?;
    let v = json!({
        "format": 1,
        "name": inp.name,
        "launch": inp.launch,
        "cycleSeconds": inp.cycle_seconds,
        "realSlotMs": inp.real_slot_ms,
        "firstDay": inp.first_day,
        "wallets": inp.wallets.iter().map(|w| hex(w)).collect::<Vec<_>>(),
        "cutoffBlock": inp.cutoff_block,
        "registryDomain": hex(&inp.registry_domain),
        "ruleDays": inp.rule_days.iter().map(|(v, d)| json!([v, d])).collect::<Vec<_>>(),
        "importFile": inp.import_file.is_some(),
        "wavesFile": inp.waves_file.is_some(),
        "ethInput": inp.eth_input.as_ref().map(EthDevnet::to_json),
    });
    let text = serde_json::to_string_pretty(&v).map_err(std::io::Error::other)?;
    std::fs::write(own.join("inputs.json"), format!("{text}\n"))
}

/// [`save_inputs`]' files back.
pub fn load_inputs(dir: &Path) -> Result<Inputs, String> {
    let own = devnet_chain_dir(dir);
    let read = |name: &str| std::fs::read(own.join(name)).map_err(|e| format!("{}: {e}", own.join(name).display()));
    let v: Value = serde_json::from_slice(&read("inputs.json")?).map_err(|e| format!("inputs.json: {e}"))?;
    let bad = |field: &str| format!("inputs.json: {field} is missing or not what devnet init writes");
    let num = |field: &str| v[field].as_u64().ok_or_else(|| bad(field));
    let small = |field: &str| num(field).and_then(|n| u32::try_from(n).map_err(|_| bad(field)));
    let hex_of = |s: &Value, n: usize| -> Option<Vec<u8>> {
        let s = s.as_str()?.strip_prefix("0x")?;
        (s.len() == 2 * n).then(|| (0..n).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect())?
    };
    let wallets = v["wallets"]
        .as_array()
        .ok_or_else(|| bad("wallets"))?
        .iter()
        .map(|w| hex_of(w, 20).and_then(|b| <[u8; 20]>::try_from(b).ok()).ok_or_else(|| bad("wallets")))
        .collect::<Result<Vec<_>, _>>()?;
    let registry_domain = hex_of(&v["registryDomain"], 32)
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| bad("registryDomain"))?;
    // An init before rc.18 wrote no ruleDays: entry 0 alone.
    let rule_days = match v.get("ruleDays") {
        None => Vec::new(),
        Some(d) => d
            .as_array()
            .ok_or_else(|| bad("ruleDays"))?
            .iter()
            .map(|p| {
                let n = |i: usize| p.get(i).and_then(Value::as_u64).and_then(|n| u32::try_from(n).ok());
                n(0).zip(n(1)).ok_or_else(|| bad("ruleDays"))
            })
            .collect::<Result<Vec<_>, _>>()?,
    };
    Ok(Inputs {
        name: v["name"].as_str().ok_or_else(|| bad("name"))?.to_string(),
        launch: small("launch")?,
        cycle_seconds: small("cycleSeconds")?,
        // Absent, or null, from a devnet made before the set slot: the
        // shortest.
        real_slot_ms: match &v["realSlotMs"] {
            Value::Null => None,
            n => Some(n.as_u64().ok_or_else(|| bad("realSlotMs"))?),
        },
        first_day: small("firstDay")?,
        grants_book: read("grants.bin")?,
        wallets,
        cutoff_block: num("cutoffBlock")?,
        registry_domain,
        rule_days,
        // `write` keeps the file itself beside the genesis files.
        import_file: match v.get("importFile").and_then(Value::as_bool) {
            Some(true) => Some(
                std::fs::read(own.join(chain_node::genesis::IDENTITIES))
                    .map_err(|e| format!("{}: {e}", own.join(chain_node::genesis::IDENTITIES).display()))?,
            ),
            _ => None,
        },
        // As the identities file: kept beside the genesis files; absent
        // from a devnet made before the waves file.
        waves_file: match v.get("wavesFile").and_then(Value::as_bool) {
            Some(true) => {
                Some(std::fs::read(own.join(WAVES)).map_err(|e| format!("{}: {e}", own.join(WAVES).display()))?)
            }
            _ => None,
        },
        // Absent, or null, from a devnet without its own Ethereum.
        eth_input: match v.get("ethInput") {
            None | Some(Value::Null) => None,
            Some(e) => Some(EthDevnet::from_json(e).map_err(|e| format!("inputs.json: {e}"))?),
        },
    })
}

pub mod rule_v3;

#[cfg(test)]
mod tests;
