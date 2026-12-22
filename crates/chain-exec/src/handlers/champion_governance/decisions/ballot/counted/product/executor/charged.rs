//! Disabled opening-only executor seam. Inputs belong to the executor,
//! never to a transaction or client. No production issuer is registered.
mod ordered_ballot;
use super::*;
use crate::{
    fees,
    meter::{Meter, Metered},
    money, nonce, work,
};
#[cfg(test)]
use chain_state::Prepared;
use chain_state::{keys::HolderKind, StateWrite};
pub(crate) use ordered_ballot::vote_at;
pub use ordered_ballot::with_batch;

#[cfg(test)]
type Roots = (B32, B32);

fn exact(v: bool) -> Result<(), Fail> {
    if v {
        Ok(())
    } else {
        Err(invariant())
    }
}

// One SlotStep must cover every elapsed slot and all schedule activations.
// The header height still advances only once. These pins cannot be built
// from the final root or from a caller-selected set of successful writes.
#[cfg(test)]
struct Ordered {
    position: Position,
    parent_height: u64,
    parent_slot: u64,
    target_slot: u64,
    schedule: B32,
    step: B32,
    body: B32,
    parent_roots: Roots,
    after: [Roots; 5],
    before_tx: Roots,
    before_reserve: Roots,
    prior_ru: u64,
}
#[cfg(test)]
struct Span<'a> {
    parent: B32,
    branch: B32,
    body: B32,
    schedule: B32,
    step: B32,
    from: u64,
    to: u64,
    slots: &'a Diff,
    system: &'a Diff,
    votes: &'a Diff,
    auth: &'a Diff,
    faults: &'a Diff,
}

fn apply(view: &mut State, delta: &Diff) -> Result<(), Fail> {
    view.apply(delta).map_err(|_| invariant())
}
fn rooted(base: &State, diff: &Diff) -> Result<State, Fail> {
    exact(!base.is_witness())?;
    let mut state = base.fork();
    apply(&mut state, diff)?;
    Ok(state)
}

// Reuse the successful frame's ordered outputs. Never replay SYSTEM
// from a late tip or treat a skipped interval as a sequence of blocks.
#[cfg(test)]
fn phases(base: &State, order: &Ordered, span: &Span<'_>) -> Result<(State, State), Fail> {
    exact(
        !base.is_witness()
            && base.roots() == order.parent_roots
            && order.position.parent == span.parent
            && order.position.branch == span.branch
            && span.body != ZERO32
            && span.body == order.body
            && span.schedule != ZERO32
            && span.schedule == order.schedule
            && span.step != ZERO32
            && span.step == order.step
            && span.from == order.parent_slot
            && span.to == order.target_slot
            && span.from < span.to
            && order.parent_height.checked_add(1) == Some(order.position.height),
    )?;
    let mut work = base.fork();
    apply(&mut work, span.slots)?;
    exact(work.roots() == order.after[0])?;
    apply(&mut work, span.system)?;
    exact(work.roots() == order.after[1])?;
    let post = work.fork();
    for (delta, want) in [span.votes, span.auth, span.faults].into_iter().zip(&order.after[2..]) {
        apply(&mut work, delta)?;
        exact(work.roots() == *want)?;
    }
    Ok((post, work))
}

// Produced only by the ordered frame after processing the admitted body.
// No constructor from wire bytes, raw diffs or authority claims.
#[cfg(test)]
pub(super) struct Context<'a> {
    generation: u64,
    base: &'a State,
    anchor: Prepared,
    order: Ordered,
    span: Span<'a>,
    prior: &'a [Prior<'a>],
}
#[cfg(test)]
enum Prior<'a> {
    Executed(B32, &'a Executed),
    Inadmissible,
}

// Issued only by the ordered frame at the actual point of use. Borrow
// the selected journal until this attempt ends. This is independent of
// the earlier Context. No wire constructor or live issuer is present.
#[cfg(test)]
pub(super) struct Selected<'a> {
    generation: u64,
    position: &'a Position,
    body: B32,
    step: B32,
    prior: &'a [(B32, &'a Executed)],
}

#[cfg(test)]
fn selected(generation: u64, order: &Ordered, prior: &[Prior<'_>], live: Selected<'_>) -> Result<(), Fail> {
    exact(
        generation == live.generation
            && &order.position == live.position
            && order.body == live.body
            && order.step == live.step
            && prior.len() == live.prior.len()
            && prior.len() == usize::from(order.position.item),
    )?;
    for (row, (id, actual)) in prior.iter().zip(live.prior) {
        let Prior::Executed(saved_id, saved) = row else {
            return Err(invariant());
        };
        // Compare full Executed including every write and fee field.
        // Intermediate effects can be invisible at the final roots.
        exact(id == saved_id && actual == saved)?;
    }
    Ok(())
}

#[cfg(test)]
fn prefix(mut state: State, prior: &[Prior<'_>], order: &Ordered) -> Result<State, Fail> {
    exact(prior.len() == usize::from(order.position.item))?;
    let mut ru = 0u64;
    for outcome in prior {
        let Prior::Executed(_, done) = outcome else {
            return Err(invariant());
        };
        // Include the charged envelope, pool, refund and nonce of failures.
        // Earlier operations can use other payers and other fee profiles.
        let charge = done.fee.as_ref().ok_or_else(invariant)?;
        exact(done.code == codes::OK || done.handler_bytes == 0)?;
        ru = ru.checked_add(charge.ru_used).ok_or_else(invariant)?;
        apply(&mut state, &done.diff)?;
    }
    exact(ru == order.prior_ru && state.roots() == order.before_tx)?;
    Ok(state)
}

// The pre-reserve diff prices writes. Only the full post-reserve diff
// supplies funds and nonce state to the opening handler.
struct Views {
    price: State,
    handler: State,
}
#[cfg(test)]
fn views(before: &State, envelope: &Diff, reserved: &Diff, order: &Ordered) -> Result<Views, Fail> {
    let price = rooted(before, envelope)?;
    let handler = rooted(before, reserved)?;
    exact(price.roots() == order.before_reserve && handler.roots() == order.position.roots)?;
    Ok(Views { price, handler })
}

fn reserve_matches(before: &State, v: &Views, item: &Admitted, asset: &B32, amount: u128) -> Result<(), Fail> {
    let (p, key, lane) = nonce::namespace(before, item)?;
    nonce::check(before, item)?;
    let next = item.tx.header.nonce.checked_add(1).ok_or_else(invariant)?;
    exact(
        p == item.tx.header.principal
            && p != ZERO32
            && amount != 0
            && nonce::expected(&v.price, &p, &key, lane)? == next
            && nonce::expected(&v.handler, &p, &key, lane)? == next,
    )?;
    // A scratch comparison, never a second withdrawal on the charged view.
    let mut expected = v.price.fork();
    money::debit(&mut expected, HolderKind::Principal, &p, asset, amount)?;
    exact(expected.roots() == v.handler.roots())
}

fn attempt<T>(
    v: &Views,
    meter: &Meter,
    f: impl FnOnce(&mut dyn StateWrite) -> Result<T, Fail>,
) -> Result<(T, Diff), Fail> {
    let mut child = Overlay::new(&v.handler);
    let result = f(&mut Metered::new(&mut child, &v.price, meter))?;
    if meter.out_of_work() {
        return Err(Fail::field(codes::WORK_EXHAUSTED, 0));
    }
    Ok((result, child.into_diff()))
}

// Called once within the ordinary metered attempt, before any handler
// writes. Return only that child's effects. An error drops the entire
// child, including writes staged before a later storage failure.
// Selection, late holds, daily veto, ordinal rollback and the one final
// fee call stay with the ordinary executor. This never commits a block.
#[cfg(test)]
fn take<T>(value: Option<T>) -> Result<T, Fail> {
    value.ok_or_else(|| Fail::field(codes::NOT_RELEASED, 0))
}

fn exact_time(schedule: &Schedule, slot: u64, at: u64) -> bool {
    schedule.slot_at_ms(at) == Some(slot) && schedule.slot_start_ms(slot) == Some(at)
}

#[cfg(test)]
pub(super) struct ChargedTransaction<'a, 'ctx> {
    pub current_parent: &'a State,
    pub item: &'a Admitted,
    pub cx: &'a Cx<'ctx>,
    pub envelope: &'a Diff,
    pub reserved: &'a Diff,
}

#[cfg(test)]
pub(super) fn run(
    context: Option<Context<'_>>,
    live: Option<Selected<'_>>,
    tx: ChargedTransaction<'_, '_>,
    opening: OpeningInputs<'_>,
    numbered: Option<Verified>,
    boundary: &Boundary<'_>,
    expected: Option<&B32>,
) -> Result<(B32, Diff), Fail> {
    let ChargedTransaction { current_parent, item, cx, envelope, reserved } = tx;
    let OpeningInputs { approved: a, domain: d, plan: p, rate: r, schedule } = opening;
    let context = take(context)?;
    let numbered = take(numbered)?;
    let Context { generation, base, anchor, order, span, prior } = context;
    selected(generation, &order, prior, take(live)?)?;
    exact(
        base.is_base_of(&anchor)
            && current_parent.is_base_of(&anchor)
            && base.roots() == boundary.parent.roots()
            && span.from == boundary.parent_slot
            && order.position.tx == item.tx_id
            && item.tx.network_id == d.network
            && item.tx.header.principal == a.position.principal
            && std::ptr::eq(cx.header, &item.tx.header)
            && exact_time(schedule, span.to, cx.block.time_ms)
            && chain_tx::schedule::schedule_root(schedule.activated(span.to)) == span.schedule,
    )?;
    let (post, state) = phases(base, &order, &span)?;
    exact(post.roots() == boundary.post.roots())?;
    let before = prefix(state, prior, &order)?;
    let fee = fees::personal_reserve(cx.fee.ok_or_else(invariant)?, cx.header)?;
    let v = views(&before, envelope, reserved, &order)?;
    reserve_matches(&before, &v, item, &cx.params.currency_asset, fee)?;
    exact(work::new_state_bytes(&before, envelope)? == cx.meter.envelope_bytes() && cx.meter.handler_bytes() == 0)?;
    let protection = opening_protection(&v.handler, cx, opening, order.position, numbered, boundary, expected)?;
    attempt(&v, cx.meter, |state| {
        let id = protection.reserve(state, cx, a, d, p, r, schedule)?;
        exact(id == digest(d)?)?;
        validate_receipt(state, d, &a.receipt)?;
        Ok(id)
    })
}

#[cfg(test)]
pub(in super::super) fn assert_no_selection(
    current_parent: &State,
    cx: &Cx<'_>,
    opening: OpeningInputs<'_>,
    boundary: &Boundary<'_>,
    expected: &B32,
) {
    use chain_tx::{
        envelope::SignedTx,
        ops::{Op, ProfileReplace},
    };
    let op = Op::ProfileReplace(ProfileReplace { expected_version: 0, doc_cid: vec![1; 36] });
    let item = Admitted {
        tx: SignedTx {
            network_id: opening.domain.network,
            header: cx.header.clone(),
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: Vec::new(),
        },
        op,
        tx_id: *cx.tx_id,
        size: 1049,
    };
    let roots = current_parent.roots();
    let blank = Diff::default();
    let charged = ChargedTransaction { current_parent, item: &item, cx, envelope: &blank, reserved: &blank };
    assert!(matches!(run(None, None, charged, opening, None, boundary, Some(expected)),
        Err(Fail::Rule(rejection)) if rejection.code == codes::NOT_RELEASED));
    assert_eq!(current_parent.roots(), roots);
}

#[cfg(test)]
mod tests {
    use super::super::super::tests::with_completed;
    use super::*;
    use crate::typed::{self, AddressBinding, FeeShares, Principal};
    use chain_state::{keys, StateView};
    use chain_tx::{
        envelope::SignedTx,
        header::TxHeader,
        ops::{Op, ProfileReplace},
    };

    fn one(s: &mut State, lane: u32, n: u64) -> Diff {
        let mut o = Overlay::new(&*s);
        nonce::set_next(&mut o, &[16; 32], &[17; 32], lane, n).unwrap();
        let diff = o.into_diff();
        s.apply(&diff).unwrap();
        diff
    }
    fn order(base: &State) -> Ordered {
        let roots = base.roots();
        Ordered {
            position: Position {
                parent: [1; 32],
                branch: [2; 32],
                tx: [3; 32],
                height: 11,
                at: 1234,
                item: 0,
                roots,
                stage: Stage::Charged,
            },
            parent_height: 10,
            parent_slot: 40,
            target_slot: 43,
            schedule: [4; 32],
            step: [5; 32],
            body: [6; 32],
            parent_roots: roots,
            after: [roots; 5],
            before_tx: roots,
            before_reserve: roots,
            prior_ru: 0,
        }
    }

    #[test]
    fn elapsed_slots_system_votes_auth_faults_have_separate_pins() {
        use super::super::super::super::membership::snapshot::tests::clock;
        let (schedule, slot) = clock();
        let at = schedule.slot_start_ms(slot).unwrap();
        assert!(exact_time(&schedule, slot, at));
        assert_eq!(schedule.slot_at_ms(at + 1), Some(slot));
        assert!(!exact_time(&schedule, slot, at + 1));
        let base = State::new();
        let mut o = order(&base);
        let mut copy = base.fork();
        let diffs: Vec<_> = (0..5)
            .map(|i| {
                let d = one(&mut copy, 0, i as u64 + 1);
                o.after[i] = copy.roots();
                d
            })
            .collect();
        let mut span = Span {
            parent: [1; 32],
            branch: [2; 32],
            body: [6; 32],
            schedule: [4; 32],
            step: [5; 32],
            from: 40,
            to: 43,
            slots: &diffs[0],
            system: &diffs[1],
            votes: &diffs[2],
            auth: &diffs[3],
            faults: &diffs[4],
        };
        let (post, final_state) = phases(&base, &o, &span).unwrap();
        assert_eq!(post.roots(), o.after[1]);
        assert_eq!(final_state.roots(), copy.roots());
        // All five steps write the same key. Omitting the middle write
        // would leave the same final roots.
        let empty = Diff::default();
        span.auth = &empty;
        assert!(phases(&base, &o, &span).is_err());
        span.auth = &diffs[3];
        span.step = ZERO32;
        assert!(phases(&base, &o, &span).is_err());
        span.step = [8; 32];
        assert!(phases(&base, &o, &span).is_err());
        span.step = o.step;
        span.schedule = [7; 32];
        assert!(phases(&base, &o, &span).is_err());
        span.schedule = o.schedule;
        span.from = 41;
        assert!(phases(&base, &o, &span).is_err());
        span.from = 40;
        span.branch = [9; 32];
        assert!(phases(&base, &o, &span).is_err());
        assert_eq!(base.roots(), o.parent_roots);
    }

    #[test]
    fn an_inadmissible_earlier_item_or_missing_context_never_opens() {
        let state = State::new();
        let mut o = order(&state);
        assert!(prefix(state.fork(), &[], &o).is_ok());
        o.position.item = 1;
        assert!(prefix(state.fork(), &[], &o).is_err());
        assert!(prefix(state.fork(), &[Prior::Inadmissible], &o).is_err());
        assert!(matches!(take::<Context<'_>>(None),Err(Fail::Rule(r))if r.code==codes::NOT_RELEASED));
        assert!(matches!(take::<Verified>(None),Err(Fail::Rule(r))if r.code==codes::NOT_RELEASED));
        let mut slot = Some(o);
        let _consumed = take(slot.take()).unwrap();
        assert!(take(slot.take()).is_err());
    }

    #[test]
    fn write_meter_prices_against_the_envelope_and_reads_the_reserved_view() {
        let mut price = State::new();
        let diff = one(&mut price, 2, 10);
        let (k, v) = diff.iter().next().unwrap();
        let mut handler = price.fork();
        handler.delete(k).unwrap();
        let views = Views { price, handler };
        let meter = Meter::new(1_000_000, 0, 50);
        let (_, out) = attempt(&views, &meter, |s| {
            assert!(s.get(k).unwrap().is_none());
            s.set(k, v.clone().unwrap()).unwrap();
            Ok(())
        })
        .unwrap();
        assert_eq!(meter.handler_bytes(), 0);
        assert_eq!(work::new_state_bytes(&views.handler, &out).unwrap(), 146);
        assert_eq!(work::new_state_bytes(&views.price, &out).unwrap(), 0);
        assert!(views.handler.get(k).unwrap().is_none());
        let meter = Meter::new(1_000_000, 0, 50);
        let k = keys::nonce(&[77; 32], &[78; 32], 0);
        let (_, out) = attempt(&views, &meter, |s| {
            s.set(&k, v.clone().unwrap()).unwrap();
            assert_eq!(meter.handler_bytes(), 146);
            s.delete(&k).unwrap();
            Ok(())
        })
        .unwrap();
        assert_eq!(work::new_state_bytes(&views.price, &out).unwrap(), 0);
        assert_eq!(meter.handler_bytes(), 0);
    }

    #[test]
    fn partial_storage_failure_and_exhaustion_discard_every_child_write() {
        let mut scratch = State::new();
        let diff = one(&mut scratch, 0, 1);
        let (key, value) = diff.iter().next().unwrap();
        let v = Views { price: State::new(), handler: State::new() };
        let before = v.handler.roots();
        let meter = Meter::new(1_000_000, 0, 50);
        let r = attempt(&v, &meter, |s| {
            s.set(key, value.clone().unwrap()).map_err(|_| invariant())?;
            let mut bad = value.clone().unwrap();
            bad[0] ^= 1;
            s.set(key, bad).map_err(|_| invariant())
        });
        assert!(matches!(r, Err(Fail::Stop(_))));
        assert_eq!(v.handler.roots(), before);
        let meter = Meter::new(1, 0, 50);
        assert!(
            attempt(&v, &meter, |s| nonce::set_next(s, &[16; 32], &[17; 32], 0, 7).map_err(|_| invariant())).is_err()
        );
        assert!(meter.out_of_work());
        assert_eq!(v.handler.roots(), before);
    }

    #[test]
    fn replacing_the_tree_with_equal_roots_does_not_transfer_prepared_rights() {
        let mut parent = State::new();
        let init = one(&mut parent, 1, 2);
        let mut other = State::new();
        other.apply(&init).unwrap();
        assert_eq!(parent.roots(), other.roots());
        let mut child = parent.fork();
        let delta = one(&mut child, 1, 3);
        let prepared = parent.prepare(delta.clone()).unwrap();
        assert!(!other.is_base_of(&prepared));
        assert!(other.commit(prepared).is_err());
        assert_eq!(parent.roots(), other.roots());
        let late = parent.prepare(delta.clone()).unwrap();
        one(&mut parent, 2, 9);
        let before = parent.roots();
        assert!(parent.commit(late).is_err());
        assert_eq!(parent.roots(), before);
        let valid = other.prepare(delta).unwrap();
        other.commit(valid).unwrap();
        assert_eq!(other.roots(), child.roots());
    }

    // Ordinary fee and nonce harness only. No Champion authority is made.
    #[test]
    fn an_unchanged_parent_cannot_authorize_a_replaced_body_or_generation() {
        let s = State::new();
        let o = order(&s);
        let current = |generation, body, step| Selected { generation, position: &o.position, body, step, prior: &[] };
        selected(7, &o, &[], current(7, o.body, o.step)).unwrap();
        assert!(selected(7, &o, &[], current(8, o.body, o.step)).is_err());
        assert!(selected(7, &o, &[], current(7, [8; 32], o.step)).is_err());
        assert!(selected(7, &o, &[], current(7, o.body, [8; 32])).is_err());
        let mut sibling = order(&s);
        sibling.position.branch = [9; 32];
        assert!(selected(7, &sibling, &[], current(7, o.body, o.step)).is_err());
        sibling.position.branch = o.position.branch;
        sibling.position.tx = [9; 32];
        assert!(selected(7, &sibling, &[], current(7, o.body, o.step)).is_err());
    }

    // Synthetic order probe. Keep both charge records identical so the
    // aggregate work and roots cannot identify which item came first.
    fn order_probe(sample: &Executed) -> Result<(), Fail> {
        let s = State::new();
        let mut copy = s.fork();
        let mut a = sample.clone();
        let mut b = sample.clone();
        a.diff = one(&mut copy, 0, 9);
        b.diff = one(&mut copy, 1, 8);
        let mut o = order(&s);
        o.before_tx = copy.roots();
        o.position.item = 2;
        o.prior_ru = 2 * sample.fee.as_ref().unwrap().ru_used;
        let x = [51; 32];
        let y = [52; 32];
        let observed = [(x, &a), (y, &b)];
        let live = || Selected { generation: 2, position: &o.position, body: o.body, step: o.step, prior: &observed };
        let good = [Prior::Executed(x, &a), Prior::Executed(y, &b)];
        let swapped = [Prior::Executed(y, &b), Prior::Executed(x, &a)];
        assert_eq!(prefix(s.fork(), &good, &o)?.roots(), prefix(s.fork(), &swapped, &o)?.roots());
        selected(2, &o, &good, live())?;
        assert!(selected(2, &o, &swapped, live()).is_err());
        let mislabeled = [Prior::Executed(y, &a), Prior::Executed(x, &b)];
        assert!(selected(2, &o, &mislabeled, live()).is_err());
        let replaced = [Prior::Executed(x, &b), Prior::Executed(y, &a)];
        assert!(selected(2, &o, &replaced, live()).is_err());
        let mut changed = a.clone();
        changed.detail ^= 1;
        let altered = [Prior::Executed(x, &changed), Prior::Executed(y, &b)];
        assert!(selected(2, &o, &altered, live()).is_err());
        let mut repriced = a.clone();
        repriced.fee.as_mut().unwrap().refund ^= 1;
        let fee_only = [Prior::Executed(x, &repriced), Prior::Executed(y, &b)];
        assert!(selected(2, &o, &fee_only, live()).is_err());
        let mut masked = a.clone();
        masked.diff = one(&mut copy, 1, 99);
        let mut overlap = s.fork();
        apply(&mut overlap, &a.diff)?;
        apply(&mut overlap, &masked.diff)?;
        masked.diff = {
            let mut staged = Overlay::new(&s);
            staged.absorb(a.diff.clone());
            staged.absorb(masked.diff);
            staged.into_diff()
        };
        assert_eq!(rooted(&s, &masked.diff)?.roots(), overlap.roots());
        let hidden = [Prior::Executed(x, &masked), Prior::Executed(y, &b)];
        assert_eq!(prefix(s.fork(), &hidden, &o)?.roots(), o.before_tx);
        assert!(selected(2, &o, &hidden, live()).is_err());
        let mut overflow = a.clone();
        overflow.fee.as_mut().unwrap().ru_used = u64::MAX;
        let too_heavy = [Prior::Executed(x, &overflow), Prior::Executed(y, &b)];
        assert!(prefix(s.fork(), &too_heavy, &o).is_err());
        Ok(())
    }

    fn fee_case(status: u16) {
        with_completed(|_, cx, d, p, _, _, _| {
            let mut s = State::new();
            let owner = [77; 32];
            let address = [77; 20];
            let key = address_word(&address);
            typed::put(
                &mut s,
                &keys::principal(&owner),
                &Principal {
                    kind: Principal::PERSON,
                    status: Principal::ACTIVE,
                    anchor: address,
                    ..Default::default()
                },
            )?;
            typed::put(
                &mut s,
                &keys::address_binding(&address),
                &AddressBinding { principal_id: owner, via: 1, ..Default::default() },
            )?;
            let funds = 100_000_000_000_000_000_000u128;
            money::credit(&mut s, HolderKind::Principal, &owner, &p.asset, funds)?;
            let now = cx.block.time_ms;
            let header = TxHeader {
                principal: owner,
                key_type: 1,
                key_id: key,
                rule_version: 19,
                fee_mode: 3,
                nonce: nonce::expected(&s, &owner, &key, 0)?,
                max_work: 1_000_000,
                max_fee: 10_000_000_000_000_000_000,
                expires_at: now + 1_000,
                ..Default::default()
            };
            let op = Op::ProfileReplace(ProfileReplace { expected_version: 0, doc_cid: vec![1; 36] });
            let tx = SignedTx {
                network_id: d.network,
                header,
                op_type: op.code(),
                op_version: 1,
                body: op.to_value(),
                signatures: vec![],
            };
            let item = Admitted { tx, op, tx_id: [42; 32], size: 1049 };
            let rules = fees::FeeRules::v1();
            let block = fees::BlockFees {
                fee_rules: &rules,
                base_fees: rules.first_base_fees(),
                ru_so_far: 0,
                proposer: ([45; 32], [46; 32]),
            };
            let step = fees::FeeStep::new(&block, false, &cx.params.rules);
            let f = fees::cover(&s, &item, &step, 0, now)?;
            let reserve = fees::personal_reserve(&step, &item.tx.header)?;
            assert_eq!(reserve, f.reserve());
            let mut outer = Overlay::new(&s);
            nonce::consume(&mut outer, &item)?;
            let envelope = outer.diff().clone();
            let meter = Meter::new(1_000_000, 0, 50);
            meter.envelope(work::new_state_bytes(&s, &envelope)?)?;
            meter.add(300_000)?;
            fees::take_reserve(&mut outer, &item, &step, &p.asset)?;
            let reserved = outer.diff().clone();
            let mut o = order(&s);
            o.before_reserve = rooted(&s, &envelope)?.roots();
            o.position.roots = rooted(&s, &reserved)?.roots();
            assert_ne!(o.before_reserve, o.position.roots);
            assert!(views(&s, &envelope, &envelope, &o).is_err());
            let v = views(&s, &envelope, &reserved, &o)?;
            reserve_matches(&s, &v, &item, &p.asset, reserve)?;
            assert!(reserve_matches(&s, &v, &item, &p.asset, reserve - 1).is_err());
            let (_, child) = attempt(&v, &meter, |st| {
                nonce::set_next(st, &[16; 32], &[17; 32], 1, 9)?;
                Ok(())
            })?;
            if status == codes::OK {
                outer.absorb(child);
            } else {
                assert_eq!(outer.diff(), &reserved);
            }
            let ru = match status {
                codes::OK => meter.ru_used(),
                codes::WORK_EXHAUSTED => {
                    assert!(meter.add(1_000_000).is_err());
                    item.tx.header.max_work
                }
                _ => meter.ru_used() - 50 * meter.handler_bytes(),
            };
            let cost = fees::pay(&mut outer, &item, &step, ru, status, now)?;
            fees::personal_paid(&cost, reserve)?;
            assert_eq!(cost.charge, 167_840_000_000_000_000 + u128::from(ru) * 1_600_000_000_000);
            assert_eq!(cost.refund == 0, status == codes::WORK_EXHAUSTED);
            let charge = cost.charge;
            let done = Executed {
                code: status,
                detail: 0,
                ru_used: ru,
                op_work: meter.op_work(),
                envelope_bytes: meter.envelope_bytes(),
                handler_bytes: if status == codes::OK { meter.handler_bytes() } else { 0 },
                fee: Some(cost),
                diff: outer.into_diff(),
            };
            let mut next = order(&s);
            next.position.item = 1;
            next.before_tx = rooted(&s, &done.diff)?.roots();
            next.prior_ru = ru;
            order_probe(&done)?;
            let mut absent = done.clone();
            absent.fee = None;
            assert!(prefix(s.fork(), &[Prior::Executed(item.tx_id, &absent)], &next).is_err());
            assert_eq!(done.fee.as_ref().unwrap().ru_used, ru);
            let after = prefix(s.fork(), &[Prior::Executed(item.tx_id, &done)], &next)?;
            next.prior_ru -= 1;
            assert!(prefix(s.fork(), &[Prior::Executed(item.tx_id, &done)], &next).is_err());
            assert_eq!(nonce::expected(&after, &owner, &key, 0)?, item.tx.header.nonce + 1);
            assert!(nonce::check(&after, &item).is_err());
            assert_eq!(money::balance(&after, HolderKind::Principal, &owner, &p.asset)?, funds - charge);
            assert_eq!(money::balance(&after, HolderKind::System, &fees::fee_pool(), &p.asset)?, charge);
            assert_eq!(typed::get::<FeeShares, _>(&after, &keys::fee_shares())?.unassigned, charge);
            assert_eq!(after.get(&keys::nonce(&[16; 32], &[17; 32], 1)).unwrap().is_some(), status == codes::OK);
            assert_eq!(money::balance(&s, HolderKind::Principal, &owner, &p.asset)?, funds);
            nonce::check(&s, &item)?;
            Ok(())
        })
        .unwrap();
    }
    #[test]
    fn earlier_success_contributes_the_entire_settled_diff() {
        fee_case(codes::OK)
    }
    #[test]
    fn late_veto_keeps_one_nonce_and_net_charge_only() {
        fee_case(codes::FIELD_RULE)
    }
    #[test]
    fn exhausted_work_consumes_the_whole_reserve_once() {
        fee_case(codes::WORK_EXHAUSTED)
    }
}
