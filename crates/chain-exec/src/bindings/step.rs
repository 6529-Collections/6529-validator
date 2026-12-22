//! The binding step (CHAIN-SPEC 5.7, "The step"), in slot processing.
//!
//! It visits only what each day changed, one pass per applied day, in
//! order. The step's day is `scanDay` while a pass runs; otherwise
//! `finishedDay + 1`, or the activation day while `finishedDay` is 0. It
//! lags while its day is below `Meta.tdhCycleCurrent`.
//!
//! - **A pass starts** when none runs and the step's day N is at most
//!   `Meta.tdhCycleCurrent`: `scanDay` N, phase 1, `next` 0, and
//!   `TdhDay[N]`'s four list roots and counts copied in. If N is below
//!   `Meta.tdhCycleCurrent - 1`, `TdhDay[N]` is then deleted. The pass
//!   reads day N's lists under these copies.
//! - **Phase 1, marking**: one changed address w per unit. Each ACTIVE or
//!   HELD principal among w's own and those bound to a wallet of w's day-N
//!   cluster gets `reconcileDay` N. Until its unit in phase 2 has run, a
//!   transaction whose principal is marked by the pass under way fails
//!   0x020A at step 9 (`marked`).
//! - **Phase 2, running**: the change list again. A unit's principals,
//!   taken at its start, are w's own first, then the others bound to a
//!   wallet of w's cluster, ascending; for each marked with N the mark is
//!   cleared and the rule runs. Then phase 3 with `next` 1 on a day whose
//!   number is a multiple of 7, else the pass ends.
//! - **Phase 3, the weekly check**: one PRINCIPAL number per unit, from 1
//!   while below the counter's `next`; the rule runs for an ACTIVE or HELD
//!   principal. It marks nothing.
//! - **A pass ends** with `finishedDay` = `scanDay` and every other field
//!   0. A new pass never starts in the block where one ends.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::{B32, ZERO32};

use super::{binding_of, rule, Day, Detail, Note};
use crate::error::ExecError;
use crate::numbers;
use crate::params::{Block, Params};
use crate::tdh::{DayLists, TdhInputs};
use crate::typed::{self, BindingScan, Meta, Principal, TdhDay};

/// The phases of a pass.
pub const MARK: u8 = 1;
pub const RUN: u8 = 2;
pub const WEEKLY: u8 = 3;

fn scan_of<V: StateView + ?Sized>(view: &V) -> Result<BindingScan, ExecError> {
    typed::get::<BindingScan, _>(view, &keys::binding_scan())
}

fn current<V: StateView + ?Sized>(view: &V) -> Result<u32, ExecError> {
    Ok(typed::get::<Meta, _>(view, &keys::meta())?.tdh_cycle_current)
}

/// The step's day: `scanDay` while a pass runs, else `finishedDay + 1`, or
/// the activation day while `finishedDay` is 0.
pub fn binding_day<V: StateView + ?Sized>(view: &V, activation_day: u32) -> Result<u32, ExecError> {
    let b = scan_of(view)?;
    Ok(if b.scan_day != 0 {
        b.scan_day
    } else if b.finished_day != 0 {
        b.finished_day.checked_add(1).ok_or(ExecError::Invariant("a binding day past 2^32"))?
    } else if activation_day != 0 {
        activation_day
    } else {
        // The first pass is the activation day's; a rule set with none
        // cannot name it, and day 0 is no day.
        return Err(ExecError::Invariant("a rule set with no activation day"));
    })
}

/// Whether the step lags: a day is applied that its passes have not
/// finished, before the current one.
pub fn lags<V: StateView + ?Sized>(view: &V, activation_day: u32) -> Result<bool, ExecError> {
    let cur = current(view)?;
    Ok(cur != 0 && binding_day(view, activation_day)? < cur)
}

/// Whether the pass under way has marked the principal: its transactions
/// fail 0x020A at step 9 until its unit in phase 2 runs.
pub fn marked<V: StateView + ?Sized>(view: &V, pr: &Principal) -> Result<bool, ExecError> {
    let b = scan_of(view)?;
    Ok(b.scan_day != 0 && pr.reconcile_day == b.scan_day)
}

/// The lists of the pass under way, as BindingScan copied them.
pub fn pass_lists(b: &BindingScan) -> DayLists {
    DayLists {
        day: b.scan_day,
        wallet_root: b.wallet_root,
        wallet_count: b.wallet_count,
        changes_root: b.changes_root,
        changes_count: b.changes_count,
        pairs_root: b.pairs_root,
        pairs_count: b.pairs_count,
        actors_root: b.actors_root,
        actors_count: b.actors_count,
    }
}

/// Starts the pass for day `d`. `attests`: rule version 5 on, where
/// `TdhHistory[d]` goes with `TdhDay[d]` (design 2.3).
fn start_pass(s: &mut dyn StateWrite, d: u32, attests: bool) -> Result<(), ExecError> {
    let tk = keys::tdh_day(d);
    if !records::exists(&*s, &tk)? {
        return Err(ExecError::Invariant("a pass for a day state no longer holds"));
    }
    let td = typed::get::<TdhDay, _>(&*s, &tk)?;
    let b = scan_of(&*s)?;
    let next = BindingScan {
        scan_day: d,
        phase: MARK,
        next: 0,
        finished_day: b.finished_day,
        wallet_root: td.wallet_root,
        wallet_count: td.wallet_count,
        changes_root: td.changes_root,
        changes_count: td.changes_count,
        pairs_root: td.pairs_root,
        pairs_count: td.pairs_count,
        actors_root: td.actors_root,
        actors_count: td.actors_count,
    };
    typed::put(s, &keys::binding_scan(), &next)?;
    if u64::from(d) + 1 < u64::from(current(&*s)?) {
        records::remove(s, &tk)?;
        if attests {
            records::remove(s, &keys::tdh_history(d))?;
        }
    }
    Ok(())
}

fn end_pass(s: &mut dyn StateWrite, b: &BindingScan) -> Result<(), ExecError> {
    typed::put(s, &keys::binding_scan(), &BindingScan { finished_day: b.scan_day, ..BindingScan::default() })
}

/// A unit's principals at its start: w's own first, then the others bound
/// to wallets of w's day-N cluster, ascending by principal id.
fn principals_of(s: &dyn StateWrite, members: &[[u8; 20]], w: &[u8; 20]) -> Result<Vec<B32>, ExecError> {
    let first = binding_of(s, w)?.map(|b| b.principal_id);
    let mut others = std::collections::BTreeSet::new();
    for x in members {
        if let Some(b) = binding_of(s, x)? {
            others.insert(b.principal_id);
        }
    }
    if let Some(f) = first {
        others.remove(&f);
    }
    Ok(first.into_iter().chain(others).collect())
}

fn principal(s: &dyn StateWrite, p: &B32) -> Result<Principal, ExecError> {
    typed::get::<Principal, _>(s, &keys::principal(p))
}

fn put_scan(s: &mut dyn StateWrite, b: &BindingScan) -> Result<(), ExecError> {
    typed::put(s, &keys::binding_scan(), b)
}

/// One block's turn of the step, within `budget` RU: the block's first
/// unit always runs, and after it a unit or a free step starts only while
/// the rule set's `min_room` RU remain (`crate::prices::BindingPrices`).
/// Returns the RU used; `notes` gains what it
/// did. `block`: its height numbers the wallets it binds, and its time
/// finds the policy in force when it unbinds one (1.9).
pub fn step(
    s: &mut dyn StateWrite,
    inputs: &dyn TdhInputs,
    params: &Params,
    budget: u64,
    block: Block,
    notes: &mut Vec<Note>,
    detail: Detail,
) -> Result<u64, ExecError> {
    let (mut used, mut ran, mut ended) = (0u64, false, false);
    let bp = crate::prices::Prices::of(&params.rules).binding();
    while !ran || budget.saturating_sub(used) >= bp.min_room() {
        let b = scan_of(&*s)?;
        if b.scan_day == 0 {
            // No pass before the first day is applied.
            let cur = current(&*s)?;
            if ended || cur == 0 {
                break;
            }
            let d = binding_day(&*s, params.activation_day)?;
            if d > cur {
                break;
            }
            start_pass(s, d, crate::attest::AgreeRules::of(&params.rules).attests)?;
            notes.push(Note::PassStart(d));
            continue;
        }
        let n = b.scan_day;
        // 1.14: under native membership a pass has no unit in phases 1 to
        // 3, so it ends once it has started (or at the step's next turn, a
        // pass under way when native membership starts), `finishedDay` set
        // for the roster scan and the rating scan. It marks nothing.
        if params.native_membership() {
            end_pass(s, &b)?;
            ended = true;
            notes.push(Note::PassEnd(n));
            continue;
        }
        let day = Day { inputs, lists: pass_lists(&b) };
        if (b.phase == MARK || b.phase == RUN) && b.next >= u64::from(b.changes_count) {
            if b.phase == MARK {
                put_scan(s, &BindingScan { phase: RUN, next: 0, ..b })?;
            } else if n % 7 == 0 {
                put_scan(s, &BindingScan { phase: WEEKLY, next: 1, ..b })?;
            } else {
                end_pass(s, &b)?;
                ended = true;
                notes.push(Note::PassEnd(n));
            }
            continue;
        }
        if b.phase == WEEKLY {
            if b.next >= numbers::next(&*s, numbers::kind::PRINCIPAL, &ZERO32)? {
                end_pass(s, &b)?;
                ended = true;
                notes.push(Note::PassEnd(n));
                continue;
            }
            let p = numbers::id_of(&*s, numbers::kind::PRINCIPAL, &ZERO32, b.next)?;
            put_scan(s, &BindingScan { next: b.next + 1, ..b })?;
            used += bp.number();
            ran = true;
            // The weekly check runs the rule for a PERSON only: a shared
            // account binds no wallet.
            let pr = principal(&*s, &p)?;
            if pr.kind == Principal::PERSON && (pr.status == Principal::ACTIVE || pr.status == Principal::HELD) {
                let note = rule::run(s, &p, &day, params, block, detail)?;
                used += note.ru;
                notes.push(Note::Rule(note));
            }
            continue;
        }
        if b.phase != MARK && b.phase != RUN {
            return Err(ExecError::Invariant("a binding pass in no phase"));
        }
        let i = u32::try_from(b.next).map_err(|_| ExecError::Invariant("a change index past 2^32"))?;
        let w = inputs.change(&day.lists, i)?;
        put_scan(s, &BindingScan { next: b.next + 1, ..b })?;
        let members = day.members(&day.key(&w)?)?;
        used += bp.changed() + bp.wallet() * (members.len() as u64 - 1);
        ran = true;
        for p in principals_of(&*s, &members, &w)? {
            let pr = principal(&*s, &p)?;
            if b.phase == MARK {
                let live = pr.status == Principal::ACTIVE || pr.status == Principal::HELD;
                if live && pr.reconcile_day != n {
                    typed::put(s, &keys::principal(&p), &Principal { reconcile_day: n, ..pr })?;
                }
            } else if pr.reconcile_day == n {
                typed::put(s, &keys::principal(&p), &Principal { reconcile_day: 0, ..pr })?;
                let note = rule::run(s, &p, &day, params, block, detail)?;
                used += note.ru;
                notes.push(Note::Rule(note));
            }
        }
    }
    Ok(used)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bindings::bind;
    use crate::tdh::{HeldLists, Lists, TdhLeaf};
    use crate::typed::AddressBinding;
    use chain_state::State;

    fn at(height: u64) -> Block {
        Block { height, time_ms: 0 }
    }

    #[test]
    fn under_native_membership_a_pass_starts_and_ends_with_no_unit() {
        // 1.14 (N8): rule version 6's step starts day 8's pass as 5.7 does,
        // copying the roots and deleting TdhDay[8] (below day 10 - 1), then
        // ends it at once: no mark, no rule, `finishedDay` 8. A wallet bound
        // to an identity, and day 8 listing changes, change nothing. The
        // next turn passes day 9, keeping TdhDay[9]; then the step waits.
        use crate::tdh::Lists;
        let p = Params { activation_day: 8, ..Params::new(chain_tx::rules::Rules::row6_preview([0; 32])) };
        let mut s = State::new();
        let mut held = HeldLists::new();
        let leaf = |w: u8| TdhLeaf { wallet: [w; 20], cid: [w; 32], identity_tdh: 5, wallet_tdh: 5, wallet_count: 1 };
        for d in [8u32, 9] {
            let lists = Lists {
                leaves: vec![leaf(1), leaf(2)],
                changes: vec![[1; 20], [2; 20]],
                pairs: vec![],
                actors: vec![],
            };
            let day = held.insert_lists(d, lists).unwrap();
            typed::put(&mut s, &keys::tdh_day(d), &day.tdh_day()).unwrap();
        }
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 10 }).unwrap();
        let q: B32 = [0x71; 32];
        typed::put(
            &mut s,
            &keys::principal(&q),
            &Principal { kind: 1, status: 1, anchor: [1; 20], ..Principal::default() },
        )
        .unwrap();
        crate::membership::bind(&mut s, &q, &[1; 20], AddressBinding::ANCHOR, 0, 1, false).unwrap();
        let before = typed::get::<Principal, _>(&s, &keys::principal(&q)).unwrap();
        let mut notes = Vec::new();
        assert_eq!(step(&mut s, &held, &p, 250_000, at(2), &mut notes, Detail::Spec), Ok(0));
        assert_eq!(notes, vec![Note::PassStart(8), Note::PassEnd(8)]);
        assert_eq!(scan_of(&s).unwrap(), BindingScan { finished_day: 8, ..BindingScan::default() });
        assert!(!records::exists(&s, &keys::tdh_day(8)).unwrap(), "deleted as 5.7 deletes it");
        assert_eq!(typed::get::<Principal, _>(&s, &keys::principal(&q)).unwrap(), before, "no mark, no rule");
        let mut notes = Vec::new();
        assert_eq!(step(&mut s, &held, &p, 250_000, at(3), &mut notes, Detail::Spec), Ok(0));
        assert_eq!(notes, vec![Note::PassStart(9), Note::PassEnd(9)]);
        assert!(records::exists(&s, &keys::tdh_day(9)).unwrap(), "day 10 - 1 kept");
        // A pass under way when native membership starts ends at the next
        // turn with no further unit.
        let mut t = State::new();
        typed::put(&mut t, &keys::meta(), &Meta { tdh_cycle_current: 10 }).unwrap();
        let mid = BindingScan {
            scan_day: 9,
            phase: RUN,
            next: 1,
            changes_count: 2,
            finished_day: 8,
            ..BindingScan::default()
        };
        typed::put(&mut t, &keys::binding_scan(), &mid).unwrap();
        let mut notes = Vec::new();
        assert_eq!(step(&mut t, &held, &p, 250_000, at(4), &mut notes, Detail::Spec), Ok(0));
        assert_eq!(notes, vec![Note::PassEnd(9)]);
        assert_eq!(scan_of(&t).unwrap().finished_day, 9);
    }

    #[test]
    fn an_activation_day_of_zero_names_no_day() {
        // Params::with_later_ops() leaves the activation day 0. Before a day is applied
        // the step does nothing and IDENTITY_CREATE waits for nothing; once
        // one is, a pass for day 0 or a lag read off it would be wrong, so
        // both stop the block.
        let mut s = State::new();
        let (held, p) = (HeldLists::new(), Params::with_later_ops());
        assert_eq!(p.activation_day, 0);
        let mut notes = Vec::new();
        assert_eq!(step(&mut s, &held, &p, 250_000, at(1), &mut notes, Detail::Spec), Ok(0));
        assert_eq!(crate::bindings::held::create_gate(&s, 0), Ok(()));
        typed::put(&mut s, &keys::meta(), &crate::typed::Meta { tdh_cycle_current: 9 }).unwrap();
        assert!(matches!(
            step(&mut s, &held, &p, 250_000, at(1), &mut notes, Detail::Spec),
            Err(ExecError::Invariant(_))
        ));
        assert!(matches!(
            crate::bindings::held::create_gate(&s, 0),
            Err(crate::error::Fail::Stop(ExecError::Invariant(_)))
        ));
        assert!(notes.is_empty(), "no pass for day 0");
        // A pass that has run names the next day itself.
        let done = BindingScan { finished_day: 8, ..BindingScan::default() };
        typed::put(&mut s, &keys::binding_scan(), &done).unwrap();
        assert_eq!(binding_day(&s, 0), Ok(9));
    }

    #[test]
    fn a_pass_marks_only_active_or_held_principals_w_own_first() {
        // Day 8 lists wallet 1 as changed; 1 and 2 share its cluster. 1 is
        // P's, 2 is Q's, and Q (in a state no rule reaches, a MERGED
        // principal with a binding left) gets no mark.
        let (p, q) = ([0xa1; 32], [0xb2; 32]);
        for (q_status, marked) in [(Principal::HELD, true), (Principal::MERGED, false)] {
            let mut s = State::new();
            for (id, status, w) in [(p, Principal::ACTIVE, 1u8), (q, q_status, 2)] {
                let pr = Principal { kind: 1, status, anchor: [w; 20], ..Principal::default() };
                typed::put(&mut s, &keys::principal(&id), &pr).unwrap();
                bind(
                    &mut s,
                    &id,
                    &[w; 20],
                    AddressBinding::CLUSTER,
                    [0xc1; 32],
                    0,
                    1,
                    &chain_tx::ids::asset_fake6529(),
                )
                .unwrap();
            }
            let leaf =
                |w: u8| TdhLeaf { wallet: [w; 20], cid: [0xc1; 32], identity_tdh: 2, wallet_tdh: 1, wallet_count: 2 };
            let mut held = HeldLists::new();
            let lists = Lists { leaves: vec![leaf(1), leaf(2)], changes: vec![[1; 20]], ..Lists::default() };
            let d = held.insert_lists(8, lists).unwrap();
            typed::put(&mut s, &keys::tdh_day(8), &d.tdh_day()).unwrap();
            typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 8 }).unwrap();
            let params = Params { activation_day: 8, ..Params::with_later_ops() };
            let bp = crate::prices::Prices::of(&params.rules).binding();
            let mut notes = Vec::new();
            // The pass starts, and its first unit marks; no room for more.
            let used = step(&mut s, &held, &params, bp.changed(), at(2), &mut notes, Detail::Full).unwrap();
            assert_eq!(used, bp.changed() + bp.wallet(), "1's change, and the other wallet of its cluster");
            assert_eq!(notes, vec![Note::PassStart(8)]);
            let day_of = |id: &B32| typed::get::<Principal, _>(&s, &keys::principal(id)).unwrap().reconcile_day;
            assert_eq!(day_of(&p), 8);
            assert_eq!(day_of(&q) == 8, marked, "Q {q_status}");
            assert!(marked == marked_by(&s, &q), "the mark holds Q's transactions back");
        }
    }

    fn marked_by(s: &State, q: &B32) -> bool {
        marked(s, &typed::get::<Principal, _>(s, &keys::principal(q)).unwrap()).unwrap()
    }

    #[test]
    fn the_steps_day_and_its_lag() {
        let mut s = State::new();
        assert_eq!(binding_day(&s, 5), Ok(5), "the activation day before any pass");
        assert_eq!(lags(&s, 5), Ok(false), "no day applied");
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 7 }).unwrap();
        assert_eq!(lags(&s, 5), Ok(true));
        assert_eq!(lags(&s, 7), Ok(false));
        typed::put(&mut s, &keys::binding_scan(), &BindingScan { finished_day: 6, ..BindingScan::default() }).unwrap();
        assert_eq!((binding_day(&s, 5), lags(&s, 5)), (Ok(7), Ok(false)));
        let running = BindingScan { scan_day: 6, phase: MARK, finished_day: 5, ..BindingScan::default() };
        typed::put(&mut s, &keys::binding_scan(), &running).unwrap();
        assert_eq!((binding_day(&s, 5), lags(&s, 5)), (Ok(6), Ok(true)));
    }

    #[test]
    fn a_pass_holds_its_days_lists_after_its_tdh_day_goes() {
        // tdh::days_read: a pass that starts below tdhCycleCurrent - 1
        // deletes TdhDay[N] and reads day N's lists under its own copy, so
        // day N stays in the set until the pass ends.
        let mut s = State::new();
        for d in [7u32, 8, 9] {
            let day = TdhDay { wallet_root: [d as u8; 32], wallet_count: 1, ..TdhDay::default() };
            typed::put(&mut s, &keys::tdh_day(d), &day).unwrap();
        }
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
        let read = |s: &State| crate::tdh::days_read(s).unwrap().into_iter().collect::<Vec<_>>();
        start_pass(&mut s, 7, false).unwrap();
        assert!(!records::exists(&s, &keys::tdh_day(7)).unwrap(), "TdhDay[7] went at the pass's start");
        assert_eq!(read(&s), vec![(7, [7; 32]), (8, [8; 32]), (9, [9; 32])]);
        // The pass reads its lists through pass_lists.
        let lists = pass_lists(&scan_of(&s).unwrap());
        assert!(read(&s).contains(&(lists.day, lists.wallet_root)));
        let pass = scan_of(&s).unwrap();
        end_pass(&mut s, &pass).unwrap();
        assert_eq!(read(&s), vec![(8, [8; 32]), (9, [9; 32])]);
    }

    #[test]
    fn from_rule_version_5_tdh_history_goes_with_tdh_day() {
        // Design 2.3: TdhHistory[N] is deleted with TdhDay[N], here at the
        // pass's start; before rule version 5 the start touches no
        // TdhHistory record.
        use crate::typed::TdhHistory;
        let hist = TdhHistory { history_root: [4; 32], history_count: 4 };
        for attests in [false, true] {
            let mut s = State::new();
            for d in [7u32, 8, 9] {
                typed::put(&mut s, &keys::tdh_day(d), &TdhDay { wallet_count: 1, ..TdhDay::default() }).unwrap();
                typed::put(&mut s, &keys::tdh_history(d), &hist).unwrap();
            }
            typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
            start_pass(&mut s, 7, attests).unwrap();
            assert!(!records::exists(&s, &keys::tdh_day(7)).unwrap());
            assert_eq!(records::exists(&s, &keys::tdh_history(7)).unwrap(), !attests, "{attests}");
            assert!(records::exists(&s, &keys::tdh_history(8)).unwrap());
        }
    }
}
