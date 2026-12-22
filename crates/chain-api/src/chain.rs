//! `GET /api/v1/chain`: what the node's loader knows ([`ChainInfo`]) with
//! the driver's latest read ([`ChainRead`]).

use std::sync::Arc;

use chain_node::read::{fee_rules_of, ChainRead, Point};
use chain_tx::hash::B32;
use chain_tx::rules::Rules;
use chain_tx::schedule::Schedule;
use node_api::chain::{
    BlockPoint, CatchUp, ChainReason, ChainState, ChainView, Currency, FinalPoint, PendingRules, ProposesWhy,
    SafePoint, Switch, VestRules,
};
use node_api::hex::h32;

use crate::date::date_of;
use crate::fees::{fees_view, floors, transfer_fees};

/// What only the node knows of the chain: its state on this computer, the
/// release's network and genesis, and the currency. The node (H11) gives a
/// fresh one on each request.
#[derive(Clone, Debug)]
pub struct ChainInfo {
    /// From the genesis, the driver's run and the sync.
    pub state: ChainState,
    /// Why the chain is `stopped` or `off`; `None` in every other state.
    pub reason: Option<ChainReason>,
    /// The words for `validator status` when off, for example "no genesis
    /// in this release". `GET /chain` doesn't carry them.
    pub off_detail: Option<String>,
    pub proposes: bool,
    pub proposes_why: Option<ProposesWhy>,
    /// NETWORK_ID once a release announces the chain; `None` until then.
    pub network_id: Option<B32>,
    pub registry_domain: B32,
    /// The chain's first day, from its genesis; `None` while the release
    /// has no genesis.
    pub start_day: Option<u32>,
    /// The chain's first slot's start, Unix ms (T0); `None` while the
    /// release has no genesis.
    pub start_ms: Option<u64>,
    /// From the genesis rules: `$fake6529` in rule version 1.
    pub currency: Currency,
    /// The $6529 switch once a release carries it; `None` in rc.16.
    pub switch: Option<Switch>,
    /// While `state` is `catching_up`.
    pub catch_up: Option<CatchUp>,
    /// The genesis's rule schedule, so the rule figures show before the
    /// engine's first read; `None` while the release has no genesis.
    pub schedule: Option<Arc<Schedule>>,
    /// How this node's sync and its serving stand (`ChainView::sync`).
    pub sync: Option<node_api::chain::ChainSyncCounts>,
    /// The chain fetched again from the release's checkpoint at this start
    /// (`ChainView::refetch`).
    pub refetch: Option<node_api::chain::RefetchNote>,
    /// This computer's own proposer turns, this epoch and the two before
    /// (`ChainView::own_turns`).
    pub own_turns: Vec<node_api::chain::OwnTurn>,
    /// This computer's own proposer turns judged in the last day, and why
    /// those missed made no block (`ChainView::own_turns_day`).
    pub own_turns_day: Option<node_api::chain::OwnTurnsDay>,
    /// When the chain takes in TDH days, and whether this node follows
    /// (`ChainView::tdh_days`).
    pub tdh_days: Option<node_api::chain::TdhDays>,
}

/// The typical time from a block to its finality, in slots of an epoch: a
/// block's epoch's checkpoint is final two epochs after it (8.4), half an
/// epoch on average after the block itself.
const FINAL_AFTER_HALF_EPOCHS: u64 = 5;

/// The typical time from a block until it is safe, in half epochs: one
/// epoch before it is final. Checkpoint E is justified at epoch E + 1's
/// start, when fork choice takes it as its justified checkpoint, and final
/// at E + 2's, when E + 1 is justified too (8.4's rule for two justified
/// epochs in a row, 8.8's tick). So a block is safe one epoch, 4 minutes at
/// the launch values (8 slots of 30 s), before it is final.
const SAFE_AFTER_HALF_EPOCHS: u64 = FINAL_AFTER_HALF_EPOCHS - 2;

/// `GET /chain` from `info` and, once the driver has made one, `read`.
pub fn view(info: &ChainInfo, read: Option<&ChainRead>) -> ChainView {
    let started = info.state != ChainState::BeforeStart;
    let schedule = read.map(|r| &*r.schedule).or(info.schedule.as_deref());
    // The rules of the head's child; with no read, the first entry's.
    let next_slot = read.map_or(0, |r| r.head.slot.saturating_add(1));
    let rules: Option<&Rules> = schedule.and_then(|s| s.rules_at(next_slot).or_else(|| s.rules(0)));
    let fee_rules = rules.and_then(fee_rules_of);
    let base_fees = match (read, &fee_rules) {
        (Some(r), _) if !r.base_fees.is_empty() => r.base_fees.clone(),
        (_, Some(fr)) => floors(fr),
        _ => Vec::new(),
    };
    let fees = match (rules, &fee_rules) {
        (Some(r), Some(fr)) => fees_view(
            fr,
            &base_fees,
            transfer_fees(r, fr, &base_fees),
            crate::fees::sponsored_transfer_fees(r, fr, &base_fees),
        ),
        _ => node_api::chain::Fees {
            base: Vec::new(),
            transfer_estimate: Default::default(),
            transfer_max_work: 0,
            transfer_most: Default::default(),
            transfer_sponsored: None,
        },
    };
    let slot_ms = rules.map_or(0, |r| u64::from(r.slot_ms));
    let epoch_slots = rules.map_or(0, |r| u64::from(r.slots_per_epoch));
    let head = read.filter(|_| started).map(|r| block_point(&r.head));
    // The anchor is final from the start; `finalized` waits for a checkpoint.
    let finalized = read.filter(|r| started && r.finalized.height > 0).map(|r| FinalPoint {
        height: r.finalized.height,
        slot: r.finalized.slot,
        time: r.finalized.time_ms,
        root: h32(&r.finalized.root),
        epoch: r.finalized_epoch,
        tdh_day: Some(r.finalized_tdh_day),
    });
    // Fork choice's justified checkpoint's block (`read::safe_point`): null
    // while it is the anchor, as `finalized` is.
    let safe = read.filter(|r| started && r.safe.height > 0).map(|r| SafePoint {
        height: r.safe.height,
        slot: r.safe.slot,
        time: r.safe.time_ms,
        root: h32(&r.safe.root),
        epoch: r.safe_epoch,
    });
    ChainView {
        state: info.state,
        reason: info.reason,
        rule_version: rules.map_or(0, |r| r.version),
        seat_default: schedule.is_some_and(|s| {
            let now = s.slot_start_ms(next_slot).unwrap_or(0);
            crate::api_mode::routes::seat_rules(s, now).is_some()
        }),
        network_id: info.network_id.as_ref().map(h32),
        registry_domain: h32(&info.registry_domain),
        proposes: info.proposes,
        proposes_why: if info.proposes { None } else { info.proposes_why },
        start_day: info.start_day,
        start_date: info.start_day.map(date_of),
        start_time: info.start_ms,
        head,
        finalized,
        safe,
        catch_up: if info.state == ChainState::CatchingUp { info.catch_up.clone() } else { None },
        slot_ms,
        epoch_slots,
        final_after_ms: rules.map_or(0, final_after_ms),
        safe_after_ms: rules.map_or(0, safe_after_ms),
        currency: info.currency.clone(),
        switch: info.switch.clone(),
        rules: VestRules {
            vest_divisor: rules.map_or(0, |r| u32::from(r.vest_divisor)),
            vest_dust: node_api::chain::Amount(rules.map_or(0, |r| r.vest_dust)),
            vest_rule: rules.map_or(1, |r| r.vest_rule),
        },
        fees,
        state_records: read.filter(|_| started).map(|r| r.state_records),
        // From the clock's slot, or the head's next one if that is later:
        // a node catching up names no day that has passed.
        pending: schedule.map_or_else(Vec::new, |s| {
            let now = read.and_then(|r| s.slot_at_ms(r.at_ms)).unwrap_or(0);
            pending(s, next_slot.max(now))
        }),
        sync: info.sync,
        own_turns: info.own_turns.clone(),
        own_turns_day: info.own_turns_day.clone(),
        hide_block_turns_upload: rules
            .map_or(0, |r| node_api::chain::hide_block_turns_upload(r.block_max_home_bytes, u64::from(r.slot_ms))),
        refetch: info.refetch.clone(),
        tdh_days: info.tdh_days.clone(),
    }
}

/// The entries of `sched` not in force yet at `slot`: the rule changes the
/// release carries for later (P61 3.3), each from its day.
fn pending(sched: &Schedule, slot: u64) -> Vec<PendingRules> {
    sched
        .pending(slot)
        .iter()
        .map(|e| {
            let day = u32::try_from(e.activation_time_ms / chain_tx::rules::DAY_MS).unwrap_or(u32::MAX);
            PendingRules {
                rule_version: e.rule_version,
                day,
                date: date_of(day),
                slot: e.activation_slot,
                time: e.activation_time_ms,
            }
        })
        .collect()
}

/// The typical time from a block to its finality under `rules`.
pub(crate) fn final_after_ms(rules: &Rules) -> u64 {
    u64::from(rules.slot_ms).saturating_mul(u64::from(rules.slots_per_epoch)).saturating_mul(FINAL_AFTER_HALF_EPOCHS)
        / 2
}

/// The typical time from a block until it is safe under `rules`.
pub(crate) fn safe_after_ms(rules: &Rules) -> u64 {
    u64::from(rules.slot_ms).saturating_mul(u64::from(rules.slots_per_epoch)).saturating_mul(SAFE_AFTER_HALF_EPOCHS) / 2
}

fn block_point(p: &Point) -> BlockPoint {
    BlockPoint { height: p.height, slot: p.slot, time: p.time_ms, root: h32(&p.root) }
}
