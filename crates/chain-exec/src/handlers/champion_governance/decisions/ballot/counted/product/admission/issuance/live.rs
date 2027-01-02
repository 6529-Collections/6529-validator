//! Admission and recovery from the execution frame. No wire field can
//! supply a role verdict, an opening receipt or a historical snapshot.
use super::super::super::super::membership::snapshot::{retained, Placement};
use super::*;
use crate::meter::Meter;

use super::super::super::super::membership::{
    self,
    roles::accepted,
    snapshot::retained::{Frame, Seal},
};
use super::super::super::ordinary::price;
use super::super::issuer;
use crate::{
    ordered::Evidence,
    typed::{Group, GroupDef},
};
use chain_state::{Diff, State};
use chain_tx::envelope::Admitted;
use chain_tx::rules::joint_version;

enum GroupUse {
    Opening,
    Pinned,
}

fn check_group(s: &dyn StateWrite, cx: &Cx<'_>, d: &Domain, terms: &Reservation, usage: GroupUse) -> Result<(), Fail> {
    let r = &cx.params.rules;
    require(
        d.network == r.network_id
            && matches!((joint_version(terms.capacity.rules), r.joint_version()), (19, 19 | 20) | (20, 20))
            && terms.policy.terms != ZERO32
            && terms.policy.exclude_shared
            && terms.policy.exclude_champions
            && terms.policy.commitment() == d.policy
            && terms.group != ZERO32
            && terms.group_version > 0
            && slot(cx, cx.block.time_ms)? < terms.capacity.until,
        codes::FIELD_RULE,
    )?;
    cx.meter.add(r.prices().read().checked_mul(2).ok_or_else(invariant)?)?;
    active_group(s, &terms.group, terms.group_version, cx.block.time_ms, cx.block.height, usage)
}

pub(in super::super::super) fn draft_group(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    d: &Domain,
    terms: &Reservation,
) -> Result<(), Fail> {
    check_group(s, cx, d, terms, GroupUse::Opening)
}

fn active_group(s: &dyn StateWrite, id: &B32, version: u32, at: u64, height: u64, usage: GroupUse) -> Result<(), Fail> {
    // OPEN must select the active revision. GROUP_REPLACE preserves every
    // pinned definition, so later casts still evaluate the approved clauses.
    let g: Group = typed::get(s, &keys::group(id))?;
    let revision = match usage {
        GroupUse::Opening => g.version == version,
        GroupUse::Pinned => g.version >= version,
    };
    require(version != 0 && revision && g.active_from <= at, codes::NOT_AUTHORIZED_FOR_OBJECT)?;
    let def: GroupDef = typed::get_present(s, &keys::group_def(id, version), "missing voter group version")?;
    require(def.activation_height <= height && membership::bounded_group(&def), codes::NOT_AUTHORIZED_FOR_OBJECT)
}

fn position(cx: &Cx<'_>, branch: B32) -> Result<Position, Fail> {
    let pos = Position {
        branch,
        height: cx.block.height,
        at: cx.block.time_ms,
        tx: *cx.tx_id,
        principal: cx.header.principal,
    };
    pos.check(cx)?;
    Ok(pos)
}

pub(in super::super::super) fn approve(
    (current, before): (&State, &State),
    cx: &Cx<'_>,
    e: &Evidence<'_>,
    item: &Admitted,
    reserved: &Diff,
    (d, p, rate, terms): (&Domain, &Plan, Tariff, &Reservation),
    numbers: &registry::Numbered,
) -> Result<(Approved, registry::Verified, issuer::Parties), Fail> {
    joint(cx)?;
    check_fee(cx)?;
    if !std::ptr::eq(cx.header, &item.tx.header)
        || item.tx_id != *cx.tx_id
        || cx.meter.out_of_work()
        || e.base.is_witness()
        || before.is_witness()
        || current.is_witness()
    {
        return Err(invariant());
    }
    let position = position(cx, e.branch)?;
    check_group(current, cx, d, terms, GroupUse::Opening)?;
    let (receipt, parties) = issuer::approve(current, before, cx, e, item, (d, p, rate, terms))?;
    if receipt == ZERO32 || receipt != terms.commitment(d, p, rate)? {
        return Err(invariant());
    }
    // The signed body binds a finite count and its ordinary fee terms.
    // There is no reservation of block space or scheduled fallback.
    let (plan, tariff, capacity) = price::plan(cx, item, e.schedule)?;
    let quoted = Reservation { capacity, ..*terms };
    require(&plan == p && rate == tariff && quoted.commitment(d, p, rate)? == receipt, codes::FIELD_RULE)?;
    let a = Approved { position, receipt, reservation: *terms };
    let verified = registry::accepted::certify(current, cx, e, reserved, &a, d, numbers)?;
    verify(
        current,
        cx,
        OpeningInputs { approved: &a, domain: d, plan: p, rate, schedule: e.schedule },
        Some(verified.inventory()),
        Some(&verified.pin()),
    )?;
    Ok((a, verified, parties))
}

// group membership is rechecked through Voter::eligible inside submit.
// A cast never supplies its own weight, group, clock, terminal or principal.
pub(in super::super::super) fn voter(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    d: &Domain,
    terms: &Reservation,
    branch: B32,
) -> Result<Voter, Fail> {
    joint(cx)?;
    check_fee(cx)?;
    let pos = position(cx, branch)?;
    require((d.binding.opens..d.binding.closes).contains(&pos.at), 0x3120)?;
    check_group(s, cx, d, terms, GroupUse::Pinned)?;
    let price = cx.params.rules.prices().read();
    cx.meter.add(price.checked_mul(4).ok_or_else(invariant)?)?;
    issued(s, &pos.principal, counter_end(s)?)?;
    let actor: Principal = typed::get_present(s, &keys::principal(&pos.principal), "missing voter")?;
    let subjects = accepted::current(s, d, pos.at, price, cx.meter)?;
    require(
        u64::from(actor.wallets) <= crate::work::MAX_WALLETS_CEILING
            && !terms.policy.class_excluded(&pos.principal, &actor, chain_tx::actions::active(&cx.params.rules))?
            && !subjects.excludes(s, &pos.principal, &actor, price, cx.meter)?,
        codes::NOT_AUTHORIZED_FOR_OBJECT,
    )?;
    Ok(Voter {
        position: pos,
        vote: digest(d)?,
        policy: d.policy,
        group: terms.group,
        version: terms.group_version,
        role_excluded: false,
    })
}

// Rebuild the immutable historical cut on a paid transaction. Neither the
// transaction's slot nor the eventual PAY deadline can change the result.
pub(in super::super::super) fn paid_close(
    d: &Domain,
    p: &Plan,
    rate: Tariff,
    terms: &Reservation,
    ordinal: u64,
    frame: &Frame<'_>,
    meter: &Meter,
) -> Result<Snapshot, Fail> {
    let cap = terms.capacity;
    let at = frame.schedule.slot_at_ms(d.binding.opens).ok_or_else(invariant)?;
    let opening = frame.schedule.rules_at(at).ok_or_else(invariant)?;
    let limit = u64::from(opening.section_cap(SECTION_TXS).max_items);
    if p.commitment() != d.plan
        || p.close_slot > cap.until
        || cap.per_slot != 2 * limit
        || terms.policy.commitment() != d.policy
        || !terms.before_transactions
        || cap.crossing_slack != 0
        || cap.guaranteed_ru != 0
        || cap.other_system_ru != 0
        || cap.crossing_extra != 0
        || cap.until != p.cutoff
        || ordinal >= limit
    {
        return Err(invariant());
    }
    // The exact boundary includes mandatory changes at that time. A
    // missed boundary must not borrow the next block's later decisions.
    let exact = terms.before_transactions && frame.crossing.fields.native_time == d.binding.closes;
    let placement = match (exact, frame.before_transactions) {
        (true, Some(s)) if !s.is_witness() => {
            let (app, registration) = s.roots();
            Placement::BeforeTransactions { app, registration }
        }
        (false, None) => Placement::Parent,
        _ => return Err(invariant()),
    };
    let seal = Seal {
        parent: frame.parent.header.block_root(),
        crossing: frame.crossing.header.block_root(),
        ordinal,
        ticket: terms.commitment(d, p, rate)?,
        placement,
        profile: cap.profile,
        rules: cap.rules,
        policy: terms.policy,
        group: terms.group,
        version: terms.group_version,
        crossing_slack: cap.crossing_slack,
        first: p.close_slot,
        paid: true,
    };
    let roles = accepted::issue(d, &seal, frame, meter)?;
    retained::rebuild(d, &seal, frame, &roles, meter).map(|s| s.bind_opening(cap.profile, cap.rules))
}

// This exercises the actual price, issuer record, historical duty book
// and snapshot path. It deliberately starts from an enrolled vote.
#[cfg(test)]
mod tests {
    use super::super::super::super::fixture_receipt;
    use super::*;
    use crate::handlers::champion_governance::authority_history as duties;
    use crate::typed::ChampionRelease;
    use chain_tx::ids::NETWORK_ID_CHAIN_1 as NET;
    use membership::snapshot::{
        retained::{rules_switch, voter_fixture},
        tests::{clock, point},
        Point,
    };

    #[test]
    fn an_unknown_group_is_a_rejection_but_a_missing_active_definition_is_state_failure() {
        let mut s = State::new();
        let id = [91; 32];
        let open = |s: &State, version, at, height| active_group(s, &id, version, at, height, GroupUse::Opening);
        let reject = |result| {
            assert!(matches!(result, Err(Fail::Rule(r)) if r.code == codes::NOT_AUTHORIZED_FOR_OBJECT));
        };
        reject(open(&s, 1, 60, 3));
        reject(open(&s, 0, 60, 3));
        let g = Group { version: 2, active_from: 60, ..Default::default() };
        typed::put(&mut s, &keys::group(&id), &g).unwrap();
        let before = s.roots();
        for version in [0, 1, 3, u32::MAX] {
            reject(open(&s, version, 60, 3));
        }
        reject(open(&s, 2, 59, 3));
        assert!(matches!(open(&s, 2, 60, 3), Err(Fail::Stop(_))));
        assert_eq!(s.roots(), before);
        let def = GroupDef {
            predicate_mode: chain_tx::wave_ops::group::ALL_CLAUSES,
            activation_height: 3,
            ..Default::default()
        };
        typed::put(&mut s, &keys::group_def(&id, 2), &def).unwrap();
        reject(open(&s, 2, 60, 2));
        open(&s, 2, 60, 3).unwrap();

        // A replacement must not silently enroll another electorate, or
        // disable a ballot whose original group remains in state.
        typed::put(&mut s, &keys::group(&id), &Group { version: 3, active_from: 61, ..g }).unwrap();
        let replaced = GroupDef {
            predicate_mode: chain_tx::wave_ops::group::LIST_ONLY,
            activation_height: 4,
            ..Default::default()
        };
        typed::put(&mut s, &keys::group_def(&id, 3), &replaced).unwrap();
        reject(open(&s, 2, 61, 4));
        open(&s, 3, 61, 4).unwrap();
        active_group(&s, &id, 2, 61, 4, GroupUse::Pinned).unwrap();
        reject(active_group(&s, &id, 4, 61, 4, GroupUse::Pinned));
        reject(active_group(&s, &id, 2, 60, 4, GroupUse::Pinned));
        s.delete(&keys::group_def(&id, 2)).unwrap();
        assert!(matches!(active_group(&s, &id, 2, 61, 4, GroupUse::Pinned), Err(Fail::Stop(_))));
    }

    #[test]
    fn ordinary_count_replays_actual_receipt_after_rule_switch_and_deadline() {
        let (mut schedule, after) = clock();
        // The ballot opens as far into the rule version before the switch as
        // the clock's start sits into row 19's.
        let row19 = schedule.activated(after - 1).last().unwrap().activation_slot;
        let close = rules_switch(&mut schedule, after - 1, 1);
        let start = schedule.activated(close - 1).last().unwrap().activation_slot + (after - 1 - row19);
        assert_eq!(schedule.rules_at(close).unwrap().version, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION);
        replay(&schedule, start, start, close, 12_000);
    }

    // Space the three rule starts one day apart for short ballot terms.
    fn daily_rows() -> (Schedule, u64, u64) {
        let (clock, after) = clock();
        let start = after - 1;
        let mut rows = clock.activated(start).to_vec();
        let day = 86_400_000 / u64::from(clock.rules_at(start).unwrap().slot_ms);
        chain_tx::schedule::rows_to_switch(&mut rows, day);
        let schedule = Schedule::new(rows, NET);
        assert!(schedule.check().is_empty());
        for (offset, version) in [(0, 19), (day, 20), (day * 2, 21)] {
            assert_eq!(schedule.rules_at(start + offset).unwrap().version, version);
        }
        (schedule, start, day)
    }

    #[test]
    fn ordinary_count_and_fresh_payment_keep_the_prior_opening_across_the_action_cut() {
        let (schedule, start, day) = daily_rows();
        let close = start + day;
        let current = schedule.rules_at(close).unwrap();
        assert_eq!(current.version, 20);
        assert!(chain_tx::actions::active(current));
        assert_eq!(current.actions_since_ms, schedule.slot_start_ms(close).unwrap());
        replay(&schedule, start, start, close, 300_000);
    }

    #[test]
    fn first_action_day_ballots_keep_both_close_views_under_rule_21() {
        let (schedule, first, day) = daily_rows();
        // The first and second slots of Rule 20 both use its prices.
        // An empty closing slot selects the Rule 20 parent instead of
        // the Rule 21 crossing. Both views must serve the original plan.
        for start in [first + day, first + day + 1] {
            assert_eq!(schedule.rules_at(start).unwrap().version, 20);
            assert_eq!(schedule.rules_at(start + day).unwrap().version, 21);
            replay(&schedule, start, start, start + day, 300_000);
        }
    }

    #[test]
    fn rule_19_ballots_keep_only_their_own_snapshot_when_served_under_rule_21() {
        let (schedule, first, day) = daily_rows();
        let cut = first + 2 * day;
        // Neither a one-day ballot closing in the last Rule 20 slot nor
        // a two-day ballot closing in the first Rule 21 slot can be paid
        // in Rule 21. Their original Rule 19 parent remains countable.
        for (start, close, read) in [(first + day - 1, cut - 1, 20), (first, cut, 21)] {
            assert_eq!(schedule.rules_at(start).unwrap().version, 19);
            assert_eq!(schedule.rules_at(close).unwrap().version, read);
            assert_eq!(schedule.rules_at(close + 1).unwrap().version, 21);
            replay(&schedule, start, start, close, 300_000);
        }
    }

    #[test]
    fn rule_20_ordinary_count_keeps_its_close_and_payment_window_in_rule_21() {
        use chain_tx::schedule::{decode_schedule_file, node_schedule};
        let rows = decode_schedule_file(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../chain-node/release/schedule.bin"
        )))
        .unwrap();
        let schedule = node_schedule(&rows, &[], &rows[0], NET).unwrap();
        let cut = 148_320;
        let before = schedule.rules_at(cut - 1).unwrap();
        let after = schedule.rules_at(cut).unwrap();
        assert_eq!((before.version, after.version), (20, 21));
        assert!(chain_tx::actions::active(before) && chain_tx::actions::active(after));
        assert_eq!(before.actions_since_ms, after.actions_since_ms);
        assert_eq!(before.slot_ms, 30_000);

        // One day is 2,880 slots. Service starts one slot after the
        // crossing, with ten slots from the scheduled close to expiry.
        // A missed close can select a parent on either side of the cut.
        for close in [cut - 2, cut - 1, cut, cut + 1] {
            let start = close - 2_880;
            assert_eq!(schedule.rules_at(start).unwrap().version, 20);
            replay(&schedule, start, close - 1, close, 300_000);
        }
    }

    fn replay(schedule: &Schedule, start: u64, parent_slot: u64, close: u64, window: u64) {
        let opens = schedule.slot_start_ms(start).unwrap();
        let closes = schedule.slot_start_ms(close).unwrap();
        let deadline = closes + window;
        let cutoff = schedule.slot_at_ms(deadline - 1).unwrap() + 1;
        let rules = schedule.rules_at(start).unwrap();
        let per_slot = 2 * u64::from(rules.section_cap(SECTION_TXS).max_items);
        let bound = (close - start) * per_slot + 1;
        let (plan, rate) = price::tests::quote(rules, [4; 32], bound, close, cutoff, 17);
        let capacity = Capacity {
            profile: schedule_root(schedule.activated(start)),
            rules: rules.version,
            until: cutoff,
            per_slot,
            crossing_extra: 0,
            crossing_slack: 0,
            other_system_ru: 0,
            guaranteed_ru: 0,
            opening_ru: price::tests::enrollment(rules),
            opening_limit: plan.required().unwrap(),
        };
        let (d, terms, parties) = issuer::retained_ballot(NET, opens, closes, deadline, &plan, rate, capacity);
        let id = digest(&d).unwrap();
        let ticket = terms.commitment(&d, &plan, rate).unwrap();
        let who = [57; 32];
        let address = [29; 20];
        let mut state = State::new();
        let principal = Principal {
            kind: Principal::PERSON,
            status: Principal::ACTIVE,
            anchor: address,
            wallets: 1,
            created_height: 1,
            ..Default::default()
        };
        typed::put(&mut state, &keys::principal(&who), &principal).unwrap();
        numbers::assign(&mut state, numbers::kind::PRINCIPAL, &ZERO32, &who, 1).unwrap();
        let lists = voter_fixture(&mut state, who, address, terms.group, terms.group_version, opens);
        let champion = d.binding.champion;
        let release = ChampionRelease { slot: start - 1, time_ms: schedule.slot_start_ms(start - 1).unwrap() };
        duties::release(&mut state, &NET, &champion, &release).unwrap();
        typed::put(&mut state, &keys::champion_release(&champion), &release).unwrap();
        fixture_receipt(&mut state, &d, &ticket).unwrap();
        issuer::record(&mut state, &d, &parties).unwrap();
        duties::admit_all(&mut state, &NET, &champion, &id, &parties.pairs(), opens).unwrap();
        write(&mut state, &key(&id), &d.binding.bytes()).unwrap();
        let counter = Counter { count: 1, digest: id, options: 2 };
        state.set(&pending(&id), counter.bytes().to_vec()).unwrap();
        let marker = Marker::checked(2, opens, &d).unwrap();
        state.set(&voted(&id, &who), marker.bytes().to_vec()).unwrap();
        assert!(Marker::checked(1, d.binding.closes, &d).is_err());

        // A later role must not retroactively remove a valid ballot.
        let mut post = state.fork();
        duties::admit_all(&mut post, &NET, &champion, &[70; 32], &[(who, ZERO32)], d.binding.closes).unwrap();
        let before = (state.roots(), post.roots());
        let (mut parent, mut prior) = point(schedule, parent_slot, 42, [80; 32], &state);
        // The parent carries the rule version in force at its slot.
        prior.rule_version = schedule.rules_at(parent_slot).unwrap().version;
        parent.rule_version = prior.rule_version;
        parent.state_commitment = prior.hash();
        let mut crossings = vec![close, cutoff + 500];
        if close + 2 < cutoff {
            // Skip the closing slot, then test service on the last
            // payable slot and at the exclusive deadline.
            crossings.extend([close + 1, cutoff - 2, cutoff - 1]);
        }
        for next in crossings {
            let (mut header, mut fields) = point(schedule, next, 43, parent.block_root(), &post);
            fields.rule_version = schedule.rules_at(next).unwrap().version;
            header.rule_version = fields.rule_version;
            header.state_commitment = fields.hash();
            let frame = Frame {
                tip: header.block_root(),
                schedule,
                parent: Point { header: &parent, fields: &prior },
                crossing: Point { header: &header, fields: &fields },
                parent_state: &state,
                crossing_state: &post,
                before_transactions: (next == close).then_some(&state),
                lists: &lists,
            };
            let recover =
                |ordinal, supplied: &Reservation, m: &Meter| paid_close(&d, &plan, rate, supplied, ordinal, &frame, m);
            let meter = Meter::unlimited();
            let pin = recover(0, &terms, &meter).unwrap();
            let used = meter.ru_used();
            let reads = if next == close { 32 } else { 30 };
            assert_eq!(used, reads * rules.prices().read());
            assert!(recover(0, &terms, &Meter::new(used - 1, 0, 0)).is_err());
            let replay = recover(0, &terms, &Meter::new(used, 0, 0)).unwrap();
            assert_eq!(replay.cut(), pin.cut());
            if schedule.rules_at(next + 1).unwrap().version != chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                service(&frame, &replay, &d, &plan, &terms);
            }
            let view = replay.view(&meter).unwrap();
            assert_eq!(view.weight(view.ledger(), &pin.cut(), &who), Ok(Some(37)));
            assert_eq!(view.ledger().row(1).unwrap().1.unwrap().choice, 2);
            assert!(recover(per_slot / 2, &terms, &meter).is_err());
            let mut other = terms;
            other.capacity.profile = [94; 32];
            assert!(recover(0, &other, &meter).is_err());
            let mut other = terms;
            other.before_transactions = false;
            assert!(recover(0, &other, &meter).is_err());
            assert_eq!((state.roots(), post.roots()), before);
        }
    }

    // This checks the shared history and payment gates, without
    // producing a committee endorsement or authorizing a transfer.
    fn service(frame: &Frame<'_>, pin: &Snapshot, d: &Domain, p: &Plan, terms: &Reservation) {
        use crate::{consensus::NoRosters, Block, EntryOrdinal, EpochClock, Params, Signer};
        use chain_tx::header::TxHeader;
        let schedule = frame.schedule;
        let slot = frame.crossing.header.slot + 1;
        let rules = schedule.rules_at(slot).unwrap().clone();
        let params =
            Params { activation_day: rules.issuance_start_day, epochs: EpochClock::of(schedule).unwrap(), rules };
        let header = TxHeader { rule_version: params.rules.version, ..Default::default() };
        let cx = Cx {
            params: &params,
            header: &header,
            block: &Block { time_ms: schedule.slot_start_ms(slot).unwrap(), height: frame.crossing.header.height + 1 },
            signer: &Signer::Wallet { address: [29; 20] },
            tx_id: &[82; 32],
            tdh: frame.lists.as_ref(),
            rosters: &NoRosters,
            meter: &Meter::unlimited(),
            fee: None,
            entry_ordinal: &EntryOrdinal::new(),
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let group = (terms.group, terms.group_version);
        let check = |root, rule, first| pin.check_paid_plan(&cx, root, rule, group, true, first);
        let root = terms.capacity.profile;
        let opening = terms.capacity.rules;
        let service = params.rules.version;
        let selected = if frame.before_transactions.is_some() { frame.crossing } else { frame.parent };
        let original = selected.fields.rule_version == opening;
        let count = check(root, opening, p.close_slot);
        assert_eq!(check([55; 32], opening, p.close_slot), Err(invariant()));
        assert_eq!(check(root, opening, p.close_slot + 1), Err(invariant()));
        if (opening, service) == (19, 21) {
            let refusal = Err(Fail::field(codes::FIELD_RULE, 0));
            assert_eq!(count, if original { Ok(()) } else { refusal.clone() });
            assert!(!payment_profile(&cx, d, p, terms));
            assert_eq!(check_clock(&cx, p, terms, Some(d)).map(|_| ()), refusal);
            return;
        }
        count.unwrap();
        joint(&cx).unwrap();
        assert!(ordinary_limits::terms(&params.rules, p, terms));
        assert!(slot >= p.close_slot);
        assert!(payment_profile(&cx, d, p, terms));
        // Derive the payment decision from the original wall-clock
        // deadline, independent of the slot cutoff computed for the plan.
        let payable = cx.block.time_ms < terms.deadline;
        assert_eq!(slot < p.cutoff, payable);
        assert_eq!(check_clock(&cx, p, terms, Some(d)).is_ok(), payable);
        if opening == service {
            return;
        }
        assert_eq!(opening + 1, service);
        assert_eq!(check(root, service, p.close_slot), Err(invariant()));
        assert!(check_clock(&cx, p, terms, None).is_err());
        let stale = Cx { header: &TxHeader { rule_version: opening, ..Default::default() }, ..cx };
        assert!(!payment_profile(&stale, d, p, terms));
        let mut changed = *terms;
        changed.capacity.guaranteed_ru = 1;
        assert!(!payment_profile(&cx, d, p, &changed));
        let wrong = Domain { network: [77; 32], ..d.clone() };
        assert!(!payment_profile(&cx, &wrong, p, terms));
        let first = params.rules.actions_since_ms;
        assert!(!d.carries_opening(&params.rules, opening, first - 1));
        if opening == 19 {
            let mut late = d.clone();
            late.binding.opens = first;
            assert!(!payment_profile(&cx, &late, p, terms));
            // The original action cut still requires an earlier opening.
            // Preserve the legacy outcome when the times coincide.
            let mut legacy = params.clone();
            legacy.rules.actions_since_ms = d.binding.opens;
            let old = Cx { params: &legacy, ..cx };
            let old_count = pin.check_paid_plan(&old, root, opening, group, true, p.close_slot);
            assert_eq!(old_count, if original { Ok(()) } else { Err(invariant()) });
        } else {
            assert!(d.binding.opens >= first);
        }
        let mut retired = *p;
        retired.asset = chain_tx::ids::asset_6529();
        assert!(!payment_profile(&cx, d, &retired, terms));
    }
}
