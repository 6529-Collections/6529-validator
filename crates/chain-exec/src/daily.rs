//! TDH_DAILY_APPLY (CHAIN-SPEC §5.3): the block item that applies a TDH
//! day.
//!
//! ```text
//! SystemItem    = uint16 kind || body          kind 1 TDH_DAILY_APPLY; others reserved
//! TdhDailyApply = (uint32 cycleDay, uint64 boundary, bytes32 tdhRuleId, uint64 cutoffNumber,
//!                  bytes32 cutoffHash, uint64 cutoffTimestamp, bytes32 walletRoot,
//!                  uint32 walletCount, uint32 identityCount, uint64 totalTDH,
//!                  bytes32 tokenRoot, uint32 tokenCount, bytes32 changesRoot,
//!                  uint32 changesCount, bytes32 pairsRoot, uint32 pairsCount,
//!                  bytes32 actorsRoot, uint32 actorsCount)
//! ```
//!
//! The change, pair and actor lists are `tdh`'s: the change list holds
//! day N's actors as well as its moved leaves.
//!
//! - Two block rules (0x0412): its `cycleDay` is `Meta.tdhCycleCurrent +
//!   1`, or the activation day when no day is applied; and the block's
//!   time is at least `cycleDay x 86,400,000 + tdhApplyFromMs`.
//! - Effects: `TdhDay[N]` is the header and `Meta.tdhCycleCurrent = N`.
//!   `TdhDay[N - 2]` is deleted once the binding step has started its
//!   pass (`BindingScan.scanDay` or `finishedDay` at least N - 2);
//!   otherwise the step deletes it when it starts that pass (5.7).
//!   `N - 1` stays, so a proof made against the day before still
//!   verifies. The StateCommitment's
//!   `tdhExportHash` becomes `cycleRoot_N`, which `tdhExportAcc` gains
//!   (`export_acc`, chain-tx's `ListAcc`).
//! - Work: 5,000 RU from the system budget.
//! - Outside execution (2.8 step 7), the header must equal the node's own
//!   computation of day N (`TdhDailyApply::matches_own`); a node that has
//!   not computed it yet holds the block.
//!
//! **Rule version 5** (one chain, design 2.3; `attest`): SystemItem kind 2
//! is TDH_ATTEST (`SystemItem::decode`); before rule version 5 every byte
//! decodes as it did. Under `tdhAgreeMode` 1 the apply is valid only when,
//! after the block's attestation items, `TdhPassed[(cycleDay, the block's
//! UTC day)]` names `dayRoot` of the item (`attest::day_root`), else
//! 0x0422 TDH_APPLY_NOT_PASSED, a refusal and never an execution error;
//! 5.3's other checks keep 0x0412. Its effects are 5.3's plus
//! `TdhHistory[N]`, the agreed history pair when one passed, deleted with
//! `TdhDay`. The node's own computation is then no part of validity.
//! Under mode 0 the path is the one above.

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{Abi, ListAcc, B32};
use chain_tx::schema::Reader;

use crate::error::{ExecError, Fail};
use crate::params::{Params, DAY_MS};
use crate::typed::{self, BindingScan, Meta, TdhDay, TdhHistory};

/// SystemItem kind 1.
pub const TDH_DAILY_APPLY: u16 = 1;

/// Rule version 5's second system item, TDH_ATTEST (kind 2, declared in
/// attest.rs).
pub use crate::attest::TDH_ATTEST;

/// SystemItem kind 4.
pub const ETH_HEAD_ATTEST: u16 = 4;

/// SystemItem kind 5.
pub const ETH_EVENTS: u16 = 5;

// Rule version 18's ETH_EVENTS is chain-tx's (`eth_lines::ETH_EVENTS`),
// which builds the item; named here beside the other kinds.
const _: () = assert!(ETH_EVENTS == chain_tx::eth_lines::ETH_EVENTS);

/// A SYSTEM section's item: kind 1, a day's apply, or from rule version 5
/// kind 2, an attestation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SystemItem {
    Apply(TdhDailyApply),
    Attest(crate::attest::TdhAttest),
    /// Rule version 13's ETH_HEAD_ATTEST (`eth::head`).
    EthAttest(crate::eth::head::EthHeadAttest),
    /// Rule version 18's ETH_EVENTS (`eth::events`).
    EthEvents(chain_tx::eth_lines::EthEvents),
}

impl SystemItem {
    /// Decodes a SystemItem under the rule set in force. Kind 2 is
    /// TDH_ATTEST from rule version 5 (`attest::TDH_AGREE_RULE_VERSION`);
    /// before it, every byte decodes as `TdhDailyApply::decode_item` does,
    /// a kind other than 1 being 0x0410 SYSTEM_TX_MISMATCH.
    pub fn decode(bytes: &[u8], rules: &chain_tx::rules::Rules) -> Result<SystemItem, Reject> {
        if !crate::attest::AgreeRules::of(rules).attests {
            return TdhDailyApply::decode_item(bytes).map(SystemItem::Apply);
        }
        let mut r = Reader::new(bytes);
        match r.u16().map_err(Reject::new)? {
            TDH_DAILY_APPLY => TdhDailyApply::decode_item(bytes).map(SystemItem::Apply),
            TDH_ATTEST => crate::attest::TdhAttest::decode_body(&mut r).map(SystemItem::Attest),
            // Rule version 13 (P61 "Ethereum input"): where the rule set has
            // the input; else the unknown kind it was.
            ETH_HEAD_ATTEST if rules.eth_input() => {
                crate::eth::head::EthHeadAttest::decode_body(&mut r).map(SystemItem::EthAttest)
            }
            // Rule version 18 (P61 "Listed contracts on the Ethereum
            // input"): where the rule set has the listed contracts; else
            // the unknown kind it was.
            ETH_EVENTS if rules.eth_lines() => {
                chain_tx::eth_lines::EthEvents::decode_body(&mut r).map(SystemItem::EthEvents)
            }
            _ => Err(Reject::new(codes::SYSTEM_TX_MISMATCH)),
        }
    }

    /// The item's bytes, its kind first.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            SystemItem::Apply(h) => h.system_item(),
            SystemItem::Attest(a) => a.system_item(),
            SystemItem::EthAttest(a) => a.system_item(),
            SystemItem::EthEvents(e) => e.system_item(),
        }
    }
}

/// The cycle root's tag (P53 §4.2) and the accumulator's root class.
pub const CYCLE_ROOT: &str = "6529.TdhCycleRoot.v1";
pub const CYCLE_ACC: &str = "6529.TdhCycleAcc.v1";

/// A day's header, as the item carries it and `TdhDay[N]` keeps it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TdhDailyApply {
    pub cycle_day: u32,
    pub boundary: u64,
    pub tdh_rule_id: B32,
    pub cutoff_number: u64,
    pub cutoff_hash: B32,
    pub cutoff_timestamp: u64,
    pub wallet_root: B32,
    pub wallet_count: u32,
    pub identity_count: u32,
    pub total_tdh: u64,
    pub token_root: B32,
    pub token_count: u32,
    pub changes_root: B32,
    pub changes_count: u32,
    pub pairs_root: B32,
    pub pairs_count: u32,
    pub actors_root: B32,
    pub actors_count: u32,
}

/// A block rule an item breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyRule {
    /// Its `cycleDay` is not the next day to apply.
    NotNextDay,
    /// The block is before 02:00 UTC (`tdhApplyFromMs`) of its day.
    TooEarly,
}

impl TdhDailyApply {
    /// The body's length: every field is fixed-width.
    pub const BODY_LEN: usize = 284;

    /// CE of the body.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::BODY_LEN);
        out.extend_from_slice(&self.cycle_day.to_be_bytes());
        out.extend_from_slice(&self.boundary.to_be_bytes());
        out.extend_from_slice(&self.tdh_rule_id);
        out.extend_from_slice(&self.cutoff_number.to_be_bytes());
        out.extend_from_slice(&self.cutoff_hash);
        out.extend_from_slice(&self.cutoff_timestamp.to_be_bytes());
        out.extend_from_slice(&self.wallet_root);
        out.extend_from_slice(&self.wallet_count.to_be_bytes());
        out.extend_from_slice(&self.identity_count.to_be_bytes());
        out.extend_from_slice(&self.total_tdh.to_be_bytes());
        out.extend_from_slice(&self.token_root);
        out.extend_from_slice(&self.token_count.to_be_bytes());
        out.extend_from_slice(&self.changes_root);
        out.extend_from_slice(&self.changes_count.to_be_bytes());
        out.extend_from_slice(&self.pairs_root);
        out.extend_from_slice(&self.pairs_count.to_be_bytes());
        out.extend_from_slice(&self.actors_root);
        out.extend_from_slice(&self.actors_count.to_be_bytes());
        out
    }

    /// The SystemItem: `uint16 1 || body`.
    pub fn system_item(&self) -> Vec<u8> {
        [&TDH_DAILY_APPLY.to_be_bytes()[..], &self.encode()].concat()
    }

    /// Decodes a SystemItem. Assumption: a kind other than 1 is 0x0410
    /// SYSTEM_TX_MISMATCH; a body cut short is 0x0101 MALFORMED, and bytes
    /// past its end 0x0102 TRAILING_BYTES, as step 1 refuses a
    /// transaction's. §5.3 says only that other kinds are reserved.
    pub fn decode_item(bytes: &[u8]) -> Result<TdhDailyApply, Reject> {
        let mut r = Reader::new(bytes);
        let kind = r.u16().map_err(Reject::new)?;
        if kind != TDH_DAILY_APPLY {
            return Err(Reject::new(codes::SYSTEM_TX_MISMATCH));
        }
        let m = |_| Reject::new(codes::MALFORMED);
        let h = TdhDailyApply {
            cycle_day: r.u32().map_err(m)?,
            boundary: r.u64().map_err(m)?,
            tdh_rule_id: r.b32().map_err(m)?,
            cutoff_number: r.u64().map_err(m)?,
            cutoff_hash: r.b32().map_err(m)?,
            cutoff_timestamp: r.u64().map_err(m)?,
            wallet_root: r.b32().map_err(m)?,
            wallet_count: r.u32().map_err(m)?,
            identity_count: r.u32().map_err(m)?,
            total_tdh: r.u64().map_err(m)?,
            token_root: r.b32().map_err(m)?,
            token_count: r.u32().map_err(m)?,
            changes_root: r.b32().map_err(m)?,
            changes_count: r.u32().map_err(m)?,
            pairs_root: r.b32().map_err(m)?,
            pairs_count: r.u32().map_err(m)?,
            actors_root: r.b32().map_err(m)?,
            actors_count: r.u32().map_err(m)?,
        };
        r.finish().map_err(Reject::new)?;
        Ok(h)
    }

    /// `cycleRoot_N`: P53 §4.2's hash of DAILY_NETWORK_ID, the daily
    /// network's ID, never the block chain's (1.1, 5.3), and the header's
    /// twelve fields. As the spec's reference computes it, it leaves out
    /// the change, pair and actor lists' roots and counts, which P61 added
    /// to the header after P53; `TdhDay[N]` still commits them. It takes no
    /// ID, so no caller can pass the chain's.
    pub fn daily_cycle_root(&self) -> B32 {
        self.cycle_root_under(&chain_tx::ids::DAILY_NETWORK_ID)
    }

    fn cycle_root_under(&self, network_id: &B32) -> B32 {
        Abi::tagged(CYCLE_ROOT)
            .bytes32(network_id)
            .uint(self.cycle_day.into())
            .uint(self.boundary.into())
            .bytes32(&self.tdh_rule_id)
            .uint(self.cutoff_number.into())
            .bytes32(&self.cutoff_hash)
            .uint(self.cutoff_timestamp.into())
            .bytes32(&self.wallet_root)
            .uint(self.wallet_count.into())
            .uint(self.identity_count.into())
            .uint(self.total_tdh.into())
            .bytes32(&self.token_root)
            .uint(self.token_count.into())
            .hash()
    }

    /// 2.8 step 7, outside execution: the item equals the node's own
    /// computation of the day.
    pub fn matches_own(&self, own: &TdhDailyApply) -> bool {
        self == own
    }

    /// The earliest block time at which the item may apply.
    pub fn earliest_ms(&self, apply_from_ms: u64) -> u64 {
        u64::from(self.cycle_day).saturating_mul(DAY_MS).saturating_add(apply_from_ms)
    }

    /// The block rules it breaks, given `Meta.tdhCycleCurrent`, the
    /// activation day (the day of the schedule's entry 0), the block's time
    /// and `tdhApplyFromMs`.
    pub fn broken_rules(&self, current: u32, activation_day: u32, time_ms: u64, apply_from_ms: u64) -> Vec<ApplyRule> {
        let next = if current == 0 { u64::from(activation_day) } else { u64::from(current) + 1 };
        let mut out = Vec::new();
        if u64::from(self.cycle_day) != next {
            out.push(ApplyRule::NotNextDay);
        }
        if time_ms < self.earliest_ms(apply_from_ms) {
            out.push(ApplyRule::TooEarly);
        }
        out
    }

    /// The record `TdhDay[N]` holds.
    pub fn record(&self) -> TdhDay {
        TdhDay {
            boundary: self.boundary,
            tdh_rule_id: self.tdh_rule_id,
            cutoff_number: self.cutoff_number,
            cutoff_hash: self.cutoff_hash,
            cutoff_timestamp: self.cutoff_timestamp,
            wallet_root: self.wallet_root,
            wallet_count: self.wallet_count,
            identity_count: self.identity_count,
            total_tdh: self.total_tdh,
            token_root: self.token_root,
            token_count: self.token_count,
            changes_root: self.changes_root,
            changes_count: self.changes_count,
            pairs_root: self.pairs_root,
            pairs_count: self.pairs_count,
            actors_root: self.actors_root,
            actors_count: self.actors_count,
        }
    }
}

/// 5.3's block rules for the TDH_DAILY_APPLY items of one block's SYSTEM
/// section: at most one, whose `cycleDay` is the next day to
/// apply, in a block not before `tdhApplyFromMs` of that day. A block that
/// breaks one, a second item included, is invalid: 0x0412
/// TDH_APPLY_INVALID. `apply` checks one item's rules; whoever applies a
/// block's items checks this first, since `apply` sees one item at a time.
pub fn check_block(
    items: &[TdhDailyApply],
    current: u32,
    activation_day: u32,
    time_ms: u64,
    apply_from_ms: u64,
) -> Result<(), Reject> {
    let invalid = Reject::new(codes::TDH_APPLY_INVALID);
    if items.len() > 1 {
        return Err(invalid);
    }
    if items.iter().any(|h| !h.broken_rules(current, activation_day, time_ms, apply_from_ms).is_empty()) {
        return Err(invalid);
    }
    Ok(())
}

/// What applying a day gives the block: the new `tdhExportHash` and the
/// work it draws from the system budget. The hash is the daily network's
/// cycle root, the one validators sign (5.3), over DAILY_NETWORK_ID, not
/// the block chain's NETWORK_ID (1.1): the one place the chain reads the
/// daily network's ID, chain 2's on every chain (1.1 and 5.3,
/// the draft rules lines 191-226 and 42396-42398; vector
/// `chainIds`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Applied {
    pub cycle_root: B32,
    pub work: u64,
}

/// What TDH_DAILY_APPLY reads besides state: the rule values in force
/// (`networkId`, tdhApplyFromMs and the activation day, one source with
/// the rest of execution) and the block's time.
#[derive(Clone, Copy, Debug)]
pub struct ApplyContext<'a> {
    pub params: &'a Params,
    pub time_ms: u64,
}

/// Decodes a SystemItem, checks its block rules and applies it. A rule
/// failure (`Fail::Rule`, 0x0412 or a decoding code) makes the block
/// invalid.
pub fn apply(s: &mut dyn StateWrite, item: &[u8], cx: &ApplyContext<'_>) -> Result<Applied, Fail> {
    let p = cx.params;
    // The first day applied is the activation day; a rule set with none
    // cannot name it.
    if p.activation_day == 0 {
        return Err(Fail::Stop(ExecError::Invariant("a rule set with no activation day")));
    }
    let h = TdhDailyApply::decode_item(item)?;
    let meta_key = keys::meta();
    let current = typed::get::<Meta, _>(&*s, &meta_key)?.tdh_cycle_current;
    if !h.broken_rules(current, p.activation_day, cx.time_ms, u64::from(p.tdh_apply_from_ms)).is_empty() {
        return Err(Fail::Rule(Reject::new(codes::TDH_APPLY_INVALID)));
    }
    let n = h.cycle_day;
    let agree = crate::attest::AgreeRules::of(&p.rules);
    // Rule version 5, mode 1: the item's root passed the bar in the round
    // of the block's day (design 2.3), after the block's attestations.
    let passed = match agree.gated() {
        true => {
            let round = crate::attest::round_of(cx.time_ms);
            match crate::attest::passing(&*s, n, round)? {
                Some(q) if q.day_root == crate::attest::day_root(&h) => Some(q),
                _ => return Err(Fail::Rule(Reject::new(crate::attest::code::APPLY_NOT_PASSED))),
            }
        }
        false => None,
    };
    typed::put(s, &keys::tdh_day(n), &h.record())?;
    if let Some(q) = passed {
        // The agreed history pair, when one passed among the root's
        // attesters; none is no record (4.1).
        let hist = TdhHistory { history_root: q.history_root, history_count: q.history_count };
        typed::put(s, &keys::tdh_history(n), &hist)?;
    }
    if let Some(old) = n.checked_sub(2) {
        let scan = typed::get::<BindingScan, _>(&*s, &keys::binding_scan())?;
        if scan.scan_day.max(scan.finished_day) >= old {
            records::remove(s, &keys::tdh_day(old)).map_err(ExecError::from)?;
            if agree.attests {
                records::remove(s, &keys::tdh_history(old)).map_err(ExecError::from)?;
            }
        }
    }
    typed::put(s, &meta_key, &Meta { tdh_cycle_current: n })?;
    // Its work from the system budget, at the rule set's price.
    let work = p.rules.prices().tdh_apply();
    Ok(Applied { cycle_root: h.daily_cycle_root(), work })
}

/// `tdhExportAcc` (§2.6), empty: `ROOT("6529.TdhCycleAcc.v1", the cycle
/// roots applied so far)`, which the node keeps beside the state as its
/// frontier (`ListAcc::frontier`) and grows by each applied day's cycle
/// root (`Applied::cycle_root`).
pub fn export_acc() -> ListAcc {
    ListAcc::new(CYCLE_ACC)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_block_carries_at_most_one_day() {
        // draft A (5.3): two items, each of which alone would apply, make
        // the block invalid; one, or none, does not.
        let (cur, act, from) = (20_769, 20_769, 7_200_000);
        let item = TdhDailyApply { cycle_day: 20_770, ..TdhDailyApply::default() };
        let t = item.earliest_ms(from);
        assert_eq!(check_block(&[item], cur, act, t, from), Ok(()));
        assert_eq!(check_block(&[], cur, act, t, from), Ok(()));
        let invalid = Err(Reject::new(codes::TDH_APPLY_INVALID));
        assert_eq!(check_block(&[item, item], cur, act, t, from), invalid);
        // Alone, each rule still holds: a millisecond early, or a day
        // skipped.
        assert_eq!(check_block(&[item], cur, act, t - 1, from), invalid);
        let skip = TdhDailyApply { cycle_day: 20_771, ..TdhDailyApply::default() };
        assert_eq!(check_block(&[skip], cur, act, skip.earliest_ms(from), from), invalid);
    }
    use chain_state::State;
    use chain_tx::hash::{keccak256, list_root};

    fn sample(day: u32) -> TdhDailyApply {
        TdhDailyApply {
            cycle_day: day,
            boundary: u64::from(day) * 86_400,
            tdh_rule_id: [1; 32],
            cutoff_number: 7,
            cutoff_hash: [2; 32],
            cutoff_timestamp: 9,
            wallet_root: [3; 32],
            wallet_count: 4,
            identity_count: 3,
            total_tdh: 100,
            token_root: [5; 32],
            token_count: 6,
            changes_root: [6; 32],
            changes_count: 2,
            pairs_root: [7; 32],
            pairs_count: 3,
            actors_root: [8; 32],
            actors_count: 1,
        }
    }

    static P100: std::sync::LazyLock<Params> = std::sync::LazyLock::new(|| Params::with_later_ops_at([9; 32], 100));

    fn cx(day: u32) -> ApplyContext<'static> {
        ApplyContext { params: &P100, time_ms: u64::from(day) * DAY_MS + 7_200_000 }
    }

    #[test]
    fn a_rule_set_with_no_activation_day_applies_no_day() {
        // Execution's one activation day is Params'; zero names no day.
        let mut s = State::new();
        let zero = Params { activation_day: 0, ..(*P100).clone() };
        let none = ApplyContext { params: &zero, time_ms: cx(100).time_ms };
        let got = apply(&mut s, &sample(100).system_item(), &none);
        assert!(matches!(got, Err(Fail::Stop(ExecError::Invariant(_)))), "{got:?}");
        assert_eq!(s, State::new(), "nothing written");
        assert!(apply(&mut s, &sample(100).system_item(), &cx(100)).is_ok(), "day 100 on its activation day");
    }

    #[test]
    fn the_item_round_trips_and_refuses_other_bytes() {
        let h = sample(100);
        let item = h.system_item();
        assert_eq!(item.len(), 2 + TdhDailyApply::BODY_LEN);
        assert_eq!(TdhDailyApply::decode_item(&item), Ok(h));
        let mut other = item.clone();
        other[1] = 2;
        assert_eq!(TdhDailyApply::decode_item(&other), Err(Reject::new(codes::SYSTEM_TX_MISMATCH)));
        assert_eq!(TdhDailyApply::decode_item(&item[..item.len() - 1]).map_err(|r| r.code), Err(codes::MALFORMED));
        let mut long = item.clone();
        long.push(0);
        assert_eq!(TdhDailyApply::decode_item(&long).map_err(|r| r.code), Err(codes::TRAILING_BYTES));
    }

    #[test]
    fn applying_writes_day_n_deletes_n_minus_2_and_moves_meta() {
        let mut s = State::new();
        // The first day: the activation day, from 02:00.
        let r = apply(&mut s, &sample(100).system_item(), &cx(100)).unwrap();
        // The cycle root under DAILY_NETWORK_ID, not this chain's [9; 32].
        let h = sample(100);
        assert_eq!(r, Applied { cycle_root: h.daily_cycle_root(), work: 5_000 });
        assert_eq!(r.cycle_root, h.cycle_root_under(&chain_tx::ids::NETWORK_ID_VALIDATOR_2), "chain 2's");
        assert_ne!(r.cycle_root, h.cycle_root_under(&[9; 32]));
        assert_eq!(typed::get::<TdhDay, _>(&s, &keys::tdh_day(100)), Ok(sample(100).record()));
        assert_eq!(typed::get::<Meta, _>(&s, &keys::meta()).unwrap().tdh_cycle_current, 100);
        apply(&mut s, &sample(101).system_item(), &cx(101)).unwrap();
        assert!(records::exists(&s, &keys::tdh_day(100)).unwrap(), "N - 1 stays");
        // CHAIN-SPEC 5.3: N - 2 goes only once the binding step has
        // started its pass; until then the step deletes it when it does.
        let mut lagging = s.copy_full();
        apply(&mut lagging, &sample(102).system_item(), &cx(102)).unwrap();
        assert!(records::exists(&lagging, &keys::tdh_day(100)).unwrap(), "no pass for N - 2 yet: it stays");
        for started in [
            BindingScan { scan_day: 100, phase: 1, ..BindingScan::default() },
            BindingScan { finished_day: 100, ..BindingScan::default() },
        ] {
            let mut t = s.copy_full();
            typed::put(&mut t, &keys::binding_scan(), &started).unwrap();
            apply(&mut t, &sample(102).system_item(), &cx(102)).unwrap();
            assert!(!records::exists(&t, &keys::tdh_day(100)).unwrap(), "N - 2 goes: {started:?}");
        }
        let behind = BindingScan { scan_day: 99, phase: 1, ..BindingScan::default() };
        let mut t = s.copy_full();
        typed::put(&mut t, &keys::binding_scan(), &behind).unwrap();
        apply(&mut t, &sample(102).system_item(), &cx(102)).unwrap();
        assert!(records::exists(&t, &keys::tdh_day(100)).unwrap(), "a pass on N - 3 keeps N - 2");
        typed::put(&mut s, &keys::binding_scan(), &BindingScan { finished_day: 100, ..BindingScan::default() })
            .unwrap();
        apply(&mut s, &sample(102).system_item(), &cx(102)).unwrap();
        assert!(!records::exists(&s, &keys::tdh_day(100)).unwrap(), "N - 2 goes");
        assert!(records::exists(&s, &keys::tdh_day(101)).unwrap());
        // Refused: a skipped day, the same day again, a millisecond early.
        let mut t = s.copy_full();
        let bad = Fail::Rule(Reject::new(codes::TDH_APPLY_INVALID));
        assert_eq!(apply(&mut t, &sample(104).system_item(), &cx(104)), Err(bad.clone()));
        assert_eq!(apply(&mut t, &sample(102).system_item(), &cx(102)), Err(bad.clone()));
        let early = ApplyContext { time_ms: cx(103).time_ms - 1, ..cx(103) };
        assert_eq!(apply(&mut t, &sample(103).system_item(), &early), Err(bad));
        assert_eq!(t, s, "a refused item writes nothing");
    }

    #[test]
    fn the_node_compares_the_whole_header() {
        let h = sample(100);
        assert!(h.matches_own(&h));
        assert!(!h.matches_own(&TdhDailyApply { changes_count: 3, ..h }));
    }

    #[test]
    fn the_accumulator_is_the_list_root_at_every_length() {
        let mut acc = export_acc();
        let mut roots = Vec::new();
        assert_eq!(acc.root(), list_root(CYCLE_ACC, &roots));
        for i in 0..40u8 {
            let r = keccak256(&[i]);
            acc.push(r);
            roots.push(r);
            assert_eq!(acc.root(), list_root(CYCLE_ACC, &roots), "{} roots", roots.len());
        }
        assert_eq!(acc.len(), 40);
    }
}
