//! Epoch draws from the engine's view of a head ([`Draw`] for
//! `engine::Engine`): the committees of each slot (8.2,
//! `committees::of_slot`), its proposer and from rule version 4 its backup
//! (`committees::makers`) and this node's keys among them. They are read on the head's state advanced by
//! slot processing to the epoch's first slot ([`advanced`]): what a block
//! at that slot reads, its day's Roster record and the mix of its epoch
//! among it, however far behind the clock the head is. An epoch never
//! spans two days, so its slots all read that day's roster. The draw
//! itself is [`key_on`] and [`plan_on`], over any state and roster lists,
//! which the spec's committee vectors replay.
//!
//! The plan is a schedule only: the proposer checks again on the slot
//! step's own view before it signs, as the roster fixes in slot processing
//! are what a block's proposer check reads.

use chain_block::frame::{Inputs, Parent};
use chain_exec::consensus::ffg::Finality;
use chain_exec::consensus::slot::{self as slots, Committed, WithFixed};
use chain_exec::consensus::{committees, Cx8, RosterLists};
use chain_exec::error::ExecError;
use chain_exec::settle::Names;
use chain_exec::typed::{self, Roster};
use chain_state::state::Overlay;
use chain_state::state::StateView;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;
use chain_tx::sig::Native;

use super::duties::{Plan, Seat};
use super::inbox::Peer;
use super::join::Reads;
use super::planner::{Draw, Key};
use super::ports::Cx;
use crate::engine::Engine;
use crate::sm::forkchoice::SlotClock;
use crate::store::Store;

/// A draw, or why it can't be made: the read that failed, in words.
pub type Drawn<T> = Result<T, String>;

/// Epoch `epoch`'s key on a state `view` at or past the epoch's first
/// slot ([`advanced`]): its `seedMix` (8.2: the genesis mix for epochs 0
/// and 1, else `RandaoMix[e - 2]`, or the running mix while no block has
/// reached e - 2), its day's Roster record's root and the state's
/// justified checkpoint. `None` when a record it reads is missing.
pub fn key_on<V: StateView + ?Sized>(view: &V, sched: &Schedule, clock: &dyn SlotClock, epoch: u64) -> Option<Key> {
    let seed = committees::seed_mix(view, epoch).ok()?;
    let day = u32::try_from(sched.cycle_day(clock.first_slot(epoch))?).ok()?;
    let roster: Roster = typed::get(view, &chain_state::keys::roster(day)).ok()?;
    // The source a block including the epoch's votes checks them against
    // (8.3): its `currJustified`, the state's own, a zero root at genesis
    // as it is.
    let fin: Finality = typed::get(view, &chain_state::keys::finality()).ok()?;
    Some(Key { seed, roster_root: roster.roster_root, source: fin.curr_justified })
}

/// Epoch `epoch`'s plan on a head (`parent_slot`, `parent_root`) with state
/// `view` at or past the epoch's first slot, and roster lists `lists` as
/// execution reads them there: each slot's proposer and backup (8.2 from
/// rule version 4), and for the keys `own`, the slots they propose or back
/// up and each seat in each slot's committees, its committee, position and
/// the committee's size. `Err` names the read that failed: a slot past the
/// schedule, its makers' or committees' draw, or a roster entry.
#[allow(clippy::too_many_arguments)]
pub fn plan_on<V: StateView + ?Sized>(
    view: &V,
    lists: &dyn RosterLists,
    sched: &Schedule,
    clock: &dyn SlotClock,
    parent_slot: u64,
    parent_root: B32,
    epoch: u64,
    own: &[B32],
) -> Drawn<Plan> {
    let mut plan = Plan { epoch, ..Plan::default() };
    let mut slot = clock.first_slot(epoch);
    while clock.epoch(slot) == epoch {
        let c8 = Cx8 {
            slot,
            parent_slot,
            parent_root,
            sched,
            names: &chain_exec::settle::EveryHolder,
            bls: &NoBls,
            rosters: lists,
        };
        let day = sched
            .cycle_day(slot)
            .and_then(|d| u32::try_from(d).ok())
            .ok_or_else(|| format!("slot {slot} is past the schedule"))?;
        let (proposer, backup) =
            committees::makers(view, &c8, slot).map_err(|e| format!("slot {slot}'s proposer: {e}"))?;
        let (proposer, backup) = (proposer.key_id, backup.map(|b| b.key_id));
        plan.proposers.push(proposer);
        plan.backups.push(backup);
        if own.contains(&proposer) {
            plan.own_proposals.push((slot, proposer));
        }
        if let Some(b) = backup.filter(|b| own.contains(b)) {
            plan.own_backups.push((slot, b));
        }
        let sc = committees::of_slot(view, &c8, slot).map_err(|e| format!("slot {slot}'s committees: {e}"))?;
        for (committee, members) in sc.members.iter().enumerate() {
            for (position, index) in members.iter().enumerate() {
                let key_id =
                    lists.entry(day, *index).map_err(|e| format!("day {day}'s roster entry {index}: {e}"))?.key_id;
                if own.contains(&key_id) {
                    plan.own_seats.push(Seat {
                        slot,
                        committee: committee as u32,
                        position: position as u32,
                        size: members.len() as u32,
                        key_id,
                    });
                }
            }
        }
        slot += 1;
    }
    Ok(plan)
}

/// `f` on the head's state advanced by slot processing to `slot`, with the
/// roster lists that processing made (`WithFixed`): what a block at `slot`
/// reads, as `frame::slot_step` runs it. A slot at or before the head's
/// is read on the head's own state. `None` when slot processing stops, as
/// for a roster fix whose cap reads TDH lists the engine no longer holds.
pub fn advanced<R>(
    parent: &Parent<'_>,
    inp: &Inputs<'_, Native>,
    slot: u64,
    f: impl FnOnce(&dyn StateView, &dyn RosterLists) -> R,
) -> Option<R> {
    advance(parent, inp, slot, f).ok()
}

/// [`advanced`], saying why slot processing stopped.
pub fn advance<R>(
    parent: &Parent<'_>,
    inp: &Inputs<'_, Native>,
    slot: u64,
    f: impl FnOnce(&dyn StateView, &dyn RosterLists) -> R,
) -> Drawn<R> {
    let committed = Committed::new(parent.state, inp.rosters);
    if slot <= parent.slot {
        return Ok(f(parent.state, &committed));
    }
    let mut o = Overlay::new(parent.state);
    let c8 = Cx8 {
        slot,
        parent_slot: parent.slot,
        parent_root: parent.root,
        sched: inp.sched,
        names: &NoNames,
        bls: inp.bls,
        rosters: &committed,
    };
    let (seats, imports) = (&inp.start.seats, &inp.start.imports);
    let ran = slots::run_imported(&mut o, &c8, &committed, inp.tdh, seats, imports, parent.height + 1)
        .map_err(|e| format!("slot processing from slot {} to {slot}: {e}", parent.slot))?;
    let lists = WithFixed::new(&committed, &ran.fixes);
    Ok(f(&o, &lists))
}

/// Slot processing reads no naming, as a block's.
struct NoNames;

impl Names for NoNames {
    fn namer(&self, _: &B32) -> Result<Option<B32>, ExecError> {
        Err(ExecError::Invariant("a naming read in slot processing"))
    }
}

/// The draw reads no signature.
struct NoBls;

impl chain_exec::consensus::Bls for NoBls {
    fn decodes_pubkey(&self, _: &[u8; 48]) -> bool {
        false
    }

    fn decodes_signature(&self, _: &[u8; 96]) -> bool {
        false
    }

    fn verify_pop(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> bool {
        false
    }

    fn verify_counted(&self, _: &B32, _: &[(&[u8; 48], u16)], _: &[u8; 96]) -> chain_exec::consensus::Counted {
        chain_exec::consensus::Counted::Undecodable
    }

    fn key_sum(&self, _: Option<[u8; 48]>, _: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        None
    }

    fn verify_sum(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> chain_exec::consensus::Counted {
        chain_exec::consensus::Counted::Undecodable
    }

    fn keep_roster(&self, _: &[[u8; 48]]) {}

    fn keep_foreign(&self, _: &[[u8; 48]]) {}
}

/// The engine's draws.
#[derive(Clone, Copy, Debug, Default)]
pub struct EngineDraw;

impl<S: Store + Send> Draw<Engine<S, Peer>> for EngineDraw {
    fn key(&self, cx: &Cx<'_, Engine<S, Peer>>, head: &B32, epoch: u64) -> Drawn<Key> {
        let clock = cx.choice.clock();
        let first = clock.first_slot(epoch);
        let read = cx
            .chain
            .at(head, |parent, inp| advance(parent, inp, first, |view, _| key_on(view, inp.sched, clock, epoch)));
        held(read)?.and_then(|k| {
            k.ok_or_else(|| format!("epoch {epoch}'s seed, roster or finality record isn't in the head's state"))
        })
    }

    fn plan(&self, cx: &Cx<'_, Engine<S, Peer>>, head: &B32, epoch: u64, own: &[B32]) -> Drawn<Plan> {
        let clock = cx.choice.clock();
        let first = clock.first_slot(epoch);
        let read = cx.chain.at(head, |parent, inp| {
            advance(parent, inp, first, |view, lists| {
                plan_on(view, lists, inp.sched, clock, parent.slot, parent.root, epoch, own)
            })
        });
        held(read)?.and_then(|p| p)
    }
}

/// A read on a head through `Reads::at`: the engine's error, or a head the
/// tree doesn't hold, in words.
fn held<R>(read: Result<Option<R>, crate::driver::chain::ChainError>) -> Drawn<R> {
    match read {
        Ok(Some(r)) => Ok(r),
        Ok(None) => Err("the head isn't in the engine's tree".into()),
        Err(e) => Err(format!("the head's state: {e}")),
    }
}
