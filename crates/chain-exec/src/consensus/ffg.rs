//! Casper FFG in state (CHAIN-SPEC 8.4: justification
//! under W - F): checkpoints, Finality, and epoch processing's justification
//! and finalization with the owner's denominator. `step` is epoch
//! processing's steps 1 and 2 as a function of Finality and the two
//! epochs' checkpoints and rosters; `epoch_processing` runs it over state
//! with step 3's retention, and `unrealized` runs it as if the current
//! epoch ended, writing nothing, for fork choice (8.8).

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::B32;
use chain_tx::rules::Rules;
use chain_tx::schema::Value;

use super::Cx8;
use crate::error::ExecError;
use crate::typed::{self, Checkpoint, Record, Roster};

/// `ChainCheckpoint = (uint64 epoch, bytes32 root)`, the vote's (8.3).
pub use chain_tx::consensus::ChainCheckpoint;

/// `Finality` (0x0C1A): the justification bits, the previous and current
/// justified and the finalized checkpoints, the two target weights
/// counted so far, and the oldest epoch whose Checkpoint and
/// Participation are kept. Absent at the anchor: all zero, Ethereum's
/// genesis stub.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Finality {
    pub bits: u8,
    pub prev_justified: ChainCheckpoint,
    pub curr_justified: ChainCheckpoint,
    pub finalized: ChainCheckpoint,
    pub prev_target_weight: u64,
    pub curr_target_weight: u64,
    pub oldest_epoch: u64,
}

fn cp_of(v: &Value) -> Option<ChainCheckpoint> {
    match v.as_struct()? {
        [e, r] => Some(ChainCheckpoint { epoch: e.as_uint()?.try_into().ok()?, root: r.as_b32()? }),
        _ => None,
    }
}

fn cp_value(c: &ChainCheckpoint) -> Value {
    Value::Struct(vec![Value::Uint(c.epoch.into()), Value::b32(&c.root)])
}

impl Record for Finality {
    const FAMILY: u16 = keys::family::FINALITY;
    const FIELDS: &'static [&'static str] =
        &["bits", "prevJustified", "currJustified", "finalized", "prevTargetWeight", "currTargetWeight", "oldestEpoch"];

    fn from_fields(f: &[Value]) -> Option<Finality> {
        let u = |v: &Value| -> Option<u64> { v.as_uint()?.try_into().ok() };
        match f {
            [b, p, c, fin, pw, cw, o] => Some(Finality {
                bits: b.as_uint()?.try_into().ok()?,
                prev_justified: cp_of(p)?,
                curr_justified: cp_of(c)?,
                finalized: cp_of(fin)?,
                prev_target_weight: u(pw)?,
                curr_target_weight: u(cw)?,
                oldest_epoch: u(o)?,
            }),
            _ => None,
        }
    }

    fn to_fields(&self) -> Vec<Value> {
        vec![
            Value::Uint(self.bits.into()),
            cp_value(&self.prev_justified),
            cp_value(&self.curr_justified),
            cp_value(&self.finalized),
            Value::Uint(self.prev_target_weight.into()),
            Value::Uint(self.curr_target_weight.into()),
            Value::Uint(self.oldest_epoch.into()),
        ]
    }
}

/// A day's roster totals the rule reads: `W`, `X` and `F`, the part of W
/// held by accounts on their first roster day.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Weights {
    pub w: u64,
    pub x: u64,
    pub f: u64,
}

impl Weights {
    /// `W - F`, the weight FFG counts (8.4). A fix keeps F within W.
    pub fn counted(&self) -> u64 {
        self.w.saturating_sub(self.f)
    }
}

/// 8.4's rule: a target weight justifies under a day's roster when
/// `weight x finalityDen x floorDen > finalityNum x max(X x floorDen,
/// (W - F) x floorNum)`, so `required = max(X, (W - F) x floorNum /
/// floorDen)`.
pub fn justified(weight: u64, day: Weights, rules: &Rules) -> bool {
    let lhs = u128::from(weight) * u128::from(rules.finality_den) * u128::from(rules.floor_den);
    let floor =
        (u128::from(day.x) * u128::from(rules.floor_den)).max(u128::from(day.counted()) * u128::from(rules.floor_num));
    lhs > u128::from(rules.finality_num) * floor
}

/// Epoch processing's steps 1 and 2 for epoch E (8.4): when E is 2 or
/// more, the shift, the two justifications (E - 1's target under its
/// day's roster, then E's under its), and the four finality rules in
/// order, the last that applies setting `finalized`; then the target
/// weights move on. `cps` are `Checkpoint[E - 1]` and `Checkpoint[E]`,
/// `days` the rosters of those epochs' days.
pub fn step(f: Finality, e: u64, cps: (B32, B32), days: (Weights, Weights), rules: &Rules) -> Finality {
    step_detail(f, e, cps, (Some(days.0), Some(days.1)), rules).finality
}

/// `step`'s Finality, with each justification it made, `(epoch,
/// weight)`, and the finality rules that applied, 1 to 4 in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Step {
    pub finality: Finality,
    pub justified: Vec<(u64, u64)>,
    pub rules: Vec<u8>,
}

/// `step`, telling what it did, with each day's roster `None` when its
/// Roster record is missing: a missing roster justifies nothing, where an
/// empty one (W and X 0) is justified by any weight above 0, as the Lean
/// model has it (`Finality.lean`). Every epoch's day has its roster on a
/// chain, the anchor's and each fix's.
pub fn step_detail(
    f: Finality,
    e: u64,
    cps: (B32, B32),
    days: (Option<Weights>, Option<Weights>),
    rules: &Rules,
) -> Step {
    let mut n = f;
    let mut out = Step::default();
    if e >= 2 {
        n.prev_justified = f.curr_justified;
        n.bits = (f.bits << 1) & 0x0f;
        if days.0.is_some_and(|d| justified(f.prev_target_weight, d, rules)) {
            n.curr_justified = ChainCheckpoint { epoch: e - 1, root: cps.0 };
            n.bits |= 0b10;
            out.justified.push((e - 1, f.prev_target_weight));
        }
        if days.1.is_some_and(|d| justified(f.curr_target_weight, d, rules)) {
            n.curr_justified = ChainCheckpoint { epoch: e, root: cps.1 };
            n.bits |= 0b01;
            out.justified.push((e, f.curr_target_weight));
        }
        let set = |mask: u8| n.bits & mask == mask;
        let finalizing = [
            (1, set(0b1110) && f.prev_justified.epoch + 3 == e, f.prev_justified),
            (2, set(0b0110) && f.prev_justified.epoch + 2 == e, f.prev_justified),
            (3, set(0b0111) && f.curr_justified.epoch + 2 == e, f.curr_justified),
            (4, set(0b0011) && f.curr_justified.epoch + 1 == e, f.curr_justified),
        ];
        for (rule, applies, old) in finalizing {
            if applies {
                n.finalized = old;
                out.rules.push(rule);
            }
        }
    }
    n.prev_target_weight = f.curr_target_weight;
    n.curr_target_weight = 0;
    out.finality = n;
    out
}

/// The target weight a vote adds to (8.4): `currTargetWeight` for a vote
/// of the block's epoch whose source is `currJustified`,
/// `prevTargetWeight` for one of the epoch before whose source is
/// `prevJustified`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Current,
    Previous,
}

/// 8.4's counting of a first-included vote with `w` above 0, of epoch
/// `vote_epoch` in a block of epoch `block_epoch`: `weight` joins the
/// current target weight when its epoch is the block's and its source
/// `currJustified`, or the previous one when its epoch is the one before
/// and its source `prevJustified`; else it counts for no checkpoint (a
/// vote of an older epoch, or of another source). Returns the target, if
/// any. A target weight past 2^64 stops the block: each key counts once
/// an epoch, so it is at most its day's W.
pub fn count(
    f: &mut Finality,
    block_epoch: u64,
    vote_epoch: u64,
    source: &ChainCheckpoint,
    weight: u64,
) -> Result<Option<Target>, ExecError> {
    let (target, to) = if vote_epoch == block_epoch && *source == f.curr_justified {
        (Target::Current, &mut f.curr_target_weight)
    } else if vote_epoch.checked_add(1) == Some(block_epoch) && *source == f.prev_justified {
        (Target::Previous, &mut f.prev_target_weight)
    } else {
        return Ok(None);
    };
    *to = to.checked_add(weight).ok_or(ExecError::Invariant("a target weight past 2^64"))?;
    Ok(Some(target))
}

fn finality<V: StateView + ?Sized>(view: &V) -> Result<Finality, ExecError> {
    typed::get::<Finality, _>(view, &keys::finality())
}

fn checkpoint<V: StateView + ?Sized>(view: &V, epoch: u64) -> Result<B32, ExecError> {
    Ok(typed::get::<Checkpoint, _>(view, &keys::checkpoint(epoch))?.root)
}

/// The rosters' totals of epochs E - 1 and E, `None` for a missing Roster
/// record, and the rule values in force at epoch E + 1's first slot,
/// `first`.
type Inputs = (Option<Weights>, Option<Weights>, Rules);

fn inputs<V: StateView + ?Sized>(view: &V, cx: &Cx8<'_>, e: u64, first: u64) -> Result<Inputs, ExecError> {
    let gap = || ExecError::Invariant("a slot past the rule schedule");
    let rules = cx.sched.rules_at(first).ok_or_else(gap)?.clone();
    let spe = u64::from(rules.slots_per_epoch);
    let day_of = |epoch: u64| -> Result<u32, ExecError> {
        Ok(cx.sched.cycle_day(first.saturating_sub((e + 1 - epoch) * spe)).ok_or_else(gap)? as u32)
    };
    let weights = |epoch: u64| -> Result<Option<Weights>, ExecError> {
        let k = keys::roster(day_of(epoch)?);
        if !records::exists(view, &k)? {
            return Ok(None);
        }
        let r = typed::get::<Roster, _>(view, &k)?;
        Ok(Some(Weights { w: r.w, x: r.x, f: r.f }))
    };
    Ok((weights(e.saturating_sub(1))?, weights(e)?, rules))
}

/// 8.4 step 3's retention floor at epoch c, under `rules`: the Checkpoint
/// and Participation records below it go. `c - max(voteInclusionEpochs -
/// 1, 1)`, or from rule version 3, while proposerWindowEpochs is above 0,
/// `c - (voteInclusionEpochs + proposerWindowEpochs + 1)`, which keeps
/// 8.2's proposer window (D180); 0 for a floor below epoch 0.
pub fn retention_floor(rules: &Rules, c: u64) -> u64 {
    let i = u64::from(rules.vote_inclusion_epochs);
    match u64::from(rules.proposer_window()) {
        0 => c.saturating_sub(i.saturating_sub(1).max(1)),
        p => c.saturating_sub(i + p + 1),
    }
}

/// What slot processing of a block at `cx.slot`, whose parent is at
/// `cx.parent_slot`, does for FFG (8.4): the epochs whose checkpoint it
/// writes, each whose first slot is at or after the parent's and before
/// the block's, from the retention floor at the block's epoch on
/// (`retention_floor`, with the rule values in force at the block's
/// slot); and each epoch c whose first slot is after the parent's and at
/// or before the block's, with that first slot, whose epoch processing
/// runs.
pub fn slot_epochs(cx: &Cx8<'_>) -> Result<SlotEpochs, ExecError> {
    let gap = || ExecError::Invariant("a slot past the rule schedule");
    let (p, s) = (cx.parent_slot, cx.slot);
    let floor = retention_floor(cx.sched.rules_at(s).ok_or_else(gap)?, cx.sched.epoch(s).ok_or_else(gap)?);
    epoch_starts(&|x| cx.sched.epoch(x), p, s, floor).ok_or_else(gap)
}

/// `slot_epochs` on any clock, `epoch_of` its epoch of a slot, with the
/// retention floor given: the epochs whose first slot is at or after `p`
/// and before `s`, from `floor` on, and those whose first slot is after
/// `p` and at or before `s`. `None` for a slot the clock lacks.
pub fn epoch_starts(epoch_of: &dyn Fn(u64) -> Option<u64>, p: u64, s: u64, floor: u64) -> Option<SlotEpochs> {
    let (mut written, mut processed) = (Vec::new(), Vec::new());
    for x in p..=s {
        let e = epoch_of(x)?;
        let first = x == 0 || epoch_of(x - 1)? != e;
        if !first {
            continue;
        }
        if x < s && e >= floor {
            written.push(e);
        }
        if x > p {
            processed.push((e, x));
        }
    }
    Some(SlotEpochs { written, processed })
}

/// `slot_epochs`' answer: the checkpoints written, and each epoch whose
/// processing runs with its first slot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SlotEpochs {
    pub written: Vec<u64>,
    pub processed: Vec<(u64, u64)>,
}

/// Slot processing's checkpoints (8.4): `Checkpoint[e]` = the block's
/// `parentRoot` for each epoch `slot_epochs` names. Returns them.
pub fn checkpoints(s: &mut dyn StateWrite, cx: &Cx8<'_>) -> Result<Vec<u64>, ExecError> {
    let written = slot_epochs(cx)?.written;
    for e in &written {
        typed::put(s, &keys::checkpoint(*e), &Checkpoint { root: cx.parent_root })?;
    }
    Ok(written)
}

/// A block's `unrealizedJustified` and `unrealizedFinalized` (8.8): what
/// 8.4's epoch processing step 1 would make `currJustified` and
/// `finalized` if epoch E, the one holding the block's slot `cx.slot`,
/// ended at its post-state `view`. It reads `Checkpoint[E - 1]` and
/// `Checkpoint[E]`, the block itself, `block_root`, when it is at E's
/// first slot, where its own slot processing writes no `Checkpoint[E]`;
/// the Roster records of those epochs' days; and the rule values in force
/// at E + 1's first slot. Below epoch 2 it gives the state's own pair, as
/// step 1 does. Ethereum's pulled-up tip; it writes nothing.
pub fn unrealized<V: StateView + ?Sized>(
    view: &V,
    cx: &Cx8<'_>,
    block_root: &B32,
) -> Result<(ChainCheckpoint, ChainCheckpoint), ExecError> {
    let gap = || ExecError::Invariant("a slot past the rule schedule");
    let e = cx.sched.epoch(cx.slot).ok_or_else(gap)?;
    let starts = cx.slot == 0 || cx.sched.epoch(cx.slot - 1).ok_or_else(gap)? != e;
    let mut first = cx.slot;
    while cx.sched.epoch(first) == Some(e) {
        first += 1;
    }
    let (prev, curr, rules) = inputs(view, cx, e, first)?;
    let own = if starts { *block_root } else { checkpoint(view, e)? };
    let cps = (checkpoint(view, e.saturating_sub(1))?, own);
    let n = step_detail(finality(view)?, e, cps, (prev, curr), &rules).finality;
    Ok((n.curr_justified, n.finalized))
}

/// Epoch processing at the first slot `first` of epoch c, for E = c - 1
/// (8.4): steps 1 and 2 (`step`), then step 3, which deletes the Checkpoint
/// and Participation records below the retention floor at c
/// (`retention_floor`, with the rule values in force at `first`) from
/// `oldestEpoch`, which becomes the floor; a floor below `oldestEpoch`,
/// after an entry raises proposerWindowEpochs or voteInclusionEpochs,
/// leaves it where it is.
pub fn epoch_processing(s: &mut dyn StateWrite, cx: &Cx8<'_>, c: u64, first: u64) -> Result<Finality, ExecError> {
    let e = c.checked_sub(1).ok_or(ExecError::Invariant("epoch processing for epoch 0"))?;
    let (prev, curr, rules) = inputs(&*s, cx, e, first)?;
    let cps = (checkpoint(&*s, e.saturating_sub(1))?, checkpoint(&*s, e)?);
    let mut n = step_detail(finality(&*s)?, e, cps, (prev, curr), &rules).finality;
    let floor = retention_floor(&rules, c);
    for old in n.oldest_epoch..floor {
        records::remove(s, &keys::checkpoint(old))?;
        records::remove(s, &keys::participation(old))?;
    }
    n.oldest_epoch = n.oldest_epoch.max(floor);
    typed::put(s, &keys::finality(), &n)?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::consensus::{NoBls, NoRosters};
    use crate::settle::EveryHolder;
    use chain_state::State;
    use chain_tx::schedule::{Entry, Schedule};

    fn sched() -> Schedule {
        let r = Rules::v1([0; 32]);
        Schedule::new(vec![Entry::new(1, r.params(), 0, 0)], [0; 32])
    }

    #[test]
    fn unrealized_runs_the_step_and_epoch_processing_keeps_its_window() {
        // 8.4: at a slot of epoch 6 (eight slots an epoch, all of day 0),
        // 801 of W 1,200 for epoch 6's target justifies it unrealized, and
        // nothing is written. Epoch processing at epoch 7 then justifies
        // it in state, and step 3 deletes the Checkpoint and Participation
        // records below 7 - 1 = 6, from oldestEpoch 4.
        let sc = sched();
        let mut s = State::new();
        typed::put(&mut s, &keys::roster(0), &Roster { w: 1_200, x: 1_200, keys: 3, accounts: 3, ..Roster::default() })
            .unwrap();
        for e in 4..=6u64 {
            typed::put(&mut s, &keys::checkpoint(e), &Checkpoint { root: [e as u8; 32] }).unwrap();
            typed::put(&mut s, &keys::participation(e), &typed::Participation { bits: vec![1] }).unwrap();
        }
        let before = Finality {
            bits: 1,
            curr_justified: ChainCheckpoint { epoch: 5, root: [5; 32] },
            curr_target_weight: 801,
            oldest_epoch: 4,
            ..Finality::default()
        };
        typed::put(&mut s, &keys::finality(), &before).unwrap();
        let cx = Cx8 {
            slot: 6 * 8 + 2,
            parent_slot: 0,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: &NoRosters,
        };
        let (j, f) = unrealized(&s, &cx, &[0x77; 32]).unwrap();
        assert_eq!((j, f), (ChainCheckpoint { epoch: 6, root: [6; 32] }, ChainCheckpoint { epoch: 5, root: [5; 32] }));
        let n = epoch_processing(&mut s, &Cx8 { slot: 7 * 8, ..cx }, 7, 7 * 8).unwrap();
        assert_eq!((n.curr_justified, n.oldest_epoch, n.curr_target_weight, n.prev_target_weight), (j, 6, 0, 801));
        assert!(
            !records::exists(&s, &keys::checkpoint(5)).unwrap()
                && !records::exists(&s, &keys::participation(4)).unwrap()
        );
        assert!(records::exists(&s, &keys::checkpoint(6)).unwrap(), "epoch 6 kept");
    }

    #[test]
    fn a_block_at_its_epochs_first_slot_is_its_checkpoint() {
        // 8.8: a block at E's first slot writes no Checkpoint[E] in its slot
        // processing, so its unrealized read takes the block itself as E's
        // checkpoint. Here 801 of W 1,200 for epoch 6's target, at slot 48,
        // epoch 6's first, with Checkpoint[6] absent.
        let sc = sched();
        let mut s = State::new();
        typed::put(&mut s, &keys::roster(0), &Roster { w: 1_200, x: 1_200, keys: 3, accounts: 3, ..Roster::default() })
            .unwrap();
        typed::put(&mut s, &keys::checkpoint(5), &Checkpoint { root: [5; 32] }).unwrap();
        let before = Finality { curr_target_weight: 801, oldest_epoch: 5, ..Finality::default() };
        typed::put(&mut s, &keys::finality(), &before).unwrap();
        let cx = Cx8 {
            slot: 6 * 8,
            parent_slot: 5 * 8 + 3,
            parent_root: [5; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: &NoRosters,
        };
        let (j, _) = unrealized(&s, &cx, &[0x66; 32]).unwrap();
        assert_eq!(j, ChainCheckpoint { epoch: 6, root: [0x66; 32] });
        // One slot later the state's Checkpoint[6] is read, as epoch
        // processing reads it.
        typed::put(&mut s, &keys::checkpoint(6), &Checkpoint { root: [6; 32] }).unwrap();
        let (j, _) = unrealized(&s, &Cx8 { slot: 6 * 8 + 1, ..cx }, &[0x66; 32]).unwrap();
        assert_eq!(j, ChainCheckpoint { epoch: 6, root: [6; 32] });
    }

    #[test]
    fn justification_counts_w_less_f() {
        // 8.4: required = max(X, (W - F) x 1/2), F the first-day weight. W
        // 1,200 with F 600 and X 0: required 300, so more than 200 justifies
        // (2/3 of 300); with F 0, required 600 and more than 400.
        let r = Rules::v1([0; 32]);
        let day = Weights { w: 1_200, x: 0, f: 600 };
        assert_eq!(day.counted(), 600);
        assert!(justified(201, day, &r) && !justified(200, day, &r));
        let none = Weights { f: 0, ..day };
        assert!(justified(401, none, &r) && !justified(400, none, &r));
        // X above (W - F) / 2 sets required.
        let busy = Weights { x: 450, ..day };
        assert!(justified(301, busy, &r) && !justified(300, busy, &r));
    }

    #[test]
    fn a_missing_roster_justifies_nothing() {
        // 8.4 as the Lean model has it: a target weight is weighed under
        // its epoch's day's Roster record; with the record missing it
        // justifies nothing, where an empty roster (W and X 0) is
        // justified by any weight above 0. Rule version 1's clock from time
        // 0 puts every epoch here on day 0.
        let sc = sched();
        let cx = Cx8 {
            slot: 7 * 8,
            parent_slot: 0,
            parent_root: [0; 32],
            sched: &sc,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: &NoRosters,
        };
        let before = Finality { curr_target_weight: 1, oldest_epoch: 6, ..Finality::default() };
        for (record, justified) in [(false, false), (true, true)] {
            let mut s = State::new();
            if record {
                typed::put(&mut s, &keys::roster(0), &Roster { roster_root: [1; 32], ..Roster::default() }).unwrap();
            }
            typed::put(&mut s, &keys::checkpoint(6), &Checkpoint { root: [6; 32] }).unwrap();
            typed::put(&mut s, &keys::finality(), &before).unwrap();
            let n = epoch_processing(&mut s, &cx, 7, 7 * 8).unwrap();
            assert_eq!(n.bits & 1 == 1, justified, "a Roster record: {record}");
        }
    }

    #[test]
    fn finality_is_its_familys() {
        let cp = |e: u64| ChainCheckpoint { epoch: e, root: [e as u8; 32] };
        crate::typed::check::check(Finality {
            bits: 6,
            prev_justified: cp(4),
            curr_justified: cp(5),
            finalized: cp(3),
            prev_target_weight: 900,
            curr_target_weight: 1,
            oldest_epoch: 5,
        });
    }
}
