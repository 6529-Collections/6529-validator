//! Private diagnostic for the single shared system_steps return point.
//! Never changes block validity, scheduler state, or the funding path.
//! Parent and overlay are both borrowed synchronously before VOTES.

use self::ledger::{Book, Demand, Fault, Review};
use super::*;
use chain_tx::schedule::schedule_root;

// The read-only interpretation is identical in both crates. No new public
// API, test-utils feature, reverse dependency, or copy of the cost table.
#[path = "../../../chain-exec/src/handlers/champion_governance/decisions/ballot/counted/product/admission/calendar/limits/observed/interval/ledger.rs"]
mod ledger;

#[derive(Debug)]
pub(super) struct Report {
    parent: B32,
    parent_slot: u64,
    slot: u64,
    height: u64,
    time_ms: u64,
    profile: B32,
    measured: Result<Demand, Fault>,
    projection: Result<Review, Fault>,
}

impl Report {
    // Do not conflate a required witness gap or broken count with an
    // unavailable profile. This diagnostic never changes block validity.
    fn proof_fault(&self) -> bool {
        matches!(&self.projection, Err(Fault::State(e)) if e.stops_block())
    }
}

pub(super) fn capture(
    parent: &Parent<'_>,
    view: &BlockView<'_>,
    env: &Env<'_>,
    at: &At<'_>,
    run: &SystemRun,
    items: u64,
) -> Report {
    let profile = schedule_root(at.sched.activated(at.slot));
    let measured = Demand::of(run, items);
    let rules = &env.params.rules;
    let projection = (|| {
        let current = at.sched.rules_at(at.slot).ok_or(Fault::Profile)?;
        if parent.slot != at.parent_slot
            || parent.root != at.parent_root
            || parent.height.checked_add(1) != Some(env.block.height)
            || at.slot <= parent.slot
            || at.sched.slot_start_ms(at.slot) != Some(env.block.time_ms)
        {
            return Err(Fault::OutOfOrder);
        }
        if current.version != 19
            || current.version != rules.version
            || rules.network_id != current.network_id
            || chain_tx::params::params_hash(&rules.params()) != chain_tx::params::params_hash(&current.params())
        {
            return Err(Fault::Profile);
        }
        let actual = measured.as_ref().map_err(|_| Fault::Capacity)?;
        // A SYSTEM item must not install a new reservation or lose one of
        // the accepted predecessor rows. Preserve the original lane even
        // if its intervening opportunities became unusable during a gap.
        let book = Book::read(parent.reads(), &rules.network_id)?;
        let original_end = book.until.checked_sub(1).ok_or(Fault::Malformed)?;
        if book.height != parent.height
            || at.sched.slot_start_ms(original_end).is_none()
            || schedule_root(at.sched.activated(original_end)) != profile
            || Book::read(view, &rules.network_id)? != book
        {
            return Err(Fault::OutOfOrder);
        }
        let (_, review) = book.project(rules, profile, parent.slot, at.slot, env.block.height, actual)?;
        // Conditional diagnostic only. Current predecessor receipts, lane
        // index, original approval and count cursor are checked separately.
        Ok(review)
    })();
    Report {
        parent: parent.root,
        parent_slot: parent.slot,
        slot: at.slot,
        height: env.block.height,
        time_ms: env.block.time_ms,
        profile,
        measured,
        projection,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{tdh_day_of, Chain, N0};

    // Same context construction as with_built. Call system_steps itself
    // without constructing a signed block or executing any later section.
    fn probe(c: &Chain, slot: u64, raw: &[Vec<u8>]) -> Result<Systemed, Invalid> {
        let parent = c.parent();
        let inp = c.inputs();
        let step = slot_step(&parent, slot, &inp).unwrap();
        let s = &step.0;
        assert_eq!((s.parent_root, s.parent_slot, s.slot), (parent.root, parent.slot, slot));
        let sched = inp.sched;
        let rules = sched.rules_at(slot).unwrap();
        let params = Params {
            rules: rules.clone(),
            activation_day: u32::try_from(sched.entries()[0].activation_time_ms / DAY_MS).unwrap(),
            epochs: EpochClock::of(sched).unwrap(),
        };
        let day = u32::try_from(sched.cycle_day(slot).unwrap()).unwrap();
        let ordinal = chain_exec::EntryOrdinal::new();
        let env = Env {
            block: chain_exec::Block { height: parent.height + 1, time_ms: sched.slot_start_ms(slot).unwrap() },
            params: &params,
            tdh: inp.tdh,
            entry_ordinal: &ordinal,
        };
        let committed = Committed::new(parent.reads(), inp.rosters);
        let rosters = WithFixed::new(&committed, &s.ran.fixes);
        let at =
            At { slot, parent_slot: parent.slot, parent_root: parent.root, sched, bls: inp.bls, rosters: &rosters };
        let d = system_items(raw, rules).map_err(Invalid::Block)?;
        let items = (&d.attest[..], &d.eth_attest[..], d.events.as_ref(), &d.apply[..]);
        let mut o: BlockView<'_> = Overlay::new(parent.reads());
        o.absorb(s.diff.clone());
        system_steps(&parent, &mut o, &env, &at, day, items, raw, &inp.start.imports).unwrap()
    }

    #[test]
    fn real_daily_apply_is_in_the_system_prefix_but_the_old_profile_gets_no_service() {
        let mut c = Chain::logs();
        let item = tdh_day_of(&mut c, N0);
        let before = c.state.roots();
        let ran = probe(&c, 1, &[item.system_item()]).unwrap();
        let prefix = &ran.prefix;
        let charged = prefix.measured.as_ref().unwrap();
        assert_eq!(charged.body, c.sched.rules_at(1).unwrap().prices().tdh_apply());
        assert_eq!(charged.body, ran.items_work);
        assert_eq!(charged.walk, ran.system.off_roster);
        assert_eq!(charged.total().unwrap(), ran.system.used() + ran.items_work);
        assert_eq!(prefix.parent, c.parent().root);
        assert_eq!(prefix.parent_slot, c.parent().slot);
        assert_eq!(prefix.height, c.parent().height + 1);
        assert_eq!(prefix.slot, 1);
        assert_eq!(prefix.time_ms, c.sched.slot_start_ms(1).unwrap());
        assert_eq!(prefix.profile, schedule_root(c.sched.activated(1)));
        assert!(matches!(&prefix.projection, Err(Fault::Profile)));
        assert!(!prefix.proof_fault());
        assert_eq!(before, c.state.roots());
    }

    #[test]
    fn empty_system_body_is_explicit_and_repeatable_on_the_same_parent() {
        let c = Chain::logs();
        let a = probe(&c, 1, &[]).unwrap();
        let b = probe(&c, 1, &[]).unwrap();
        let actual = a.prefix.measured.unwrap();
        assert_eq!(actual.body, 0);
        assert_eq!(actual.total().unwrap(), a.system.used());
        assert_eq!(actual, b.prefix.measured.unwrap());
        assert_eq!(a.prefix.parent, b.prefix.parent);
        assert!(a.prefix.projection.is_err() && b.prefix.projection.is_err());
    }

    #[test]
    fn refused_system_items_never_produce_a_prefix() {
        let mut c = Chain::logs();
        let first = tdh_day_of(&mut c, N0);
        let mut malformed = first.system_item();
        malformed[1] = 2;
        let next = TdhDailyApply { cycle_day: N0 + 1, ..first };
        assert!(matches!(
            probe(&c, 1, &[first.system_item(), next.system_item()]),
            Err(Invalid::System { item: None, .. })
        ));
        assert!(matches!(probe(&c, 1, &[malformed]), Err(Invalid::Block(_))));
    }
}
