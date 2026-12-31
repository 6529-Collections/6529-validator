//! SystemItem 0x0005 ETH_EVENTS (P61 1.24, "Listed contracts on the
//! Ethereum input", "The item"): a committed head's events, carried
//! a block's room at a time, each checked against the attested root by the
//! links that end at NO_EVENTS, then handed to its role's handler in
//! Ethereum's order; the head's delivery completes when the links reach
//! NO_EVENTS.
//!
//! **The checks,** in order, against the state after slot processing and
//! the SYSTEM items before it: (1) the head: `number` the committed head's
//! (0x042B detail 1), events left (detail 2), `first` the count delivered
//! (detail 3); (2) each event (0x042C, its 1-based place): its line has a
//! `fromBlock`, its block in the line's range and above the delivered
//! point, Ethereum's order, the role's test, the data cut to `maxData`; (3)
//! the links from `rest` back to the first event reach `EthDeliver.expect`
//! (0x042D). A refusal writes nothing.
//!
//! **The effects,** in order: each event to its handler (role 4 the
//! escrow's, role 5 the gateway's, role 6 `on_consumed`), or to nobody when
//! its line's code is marked changed, or its role's part is not open; then
//! `expect` becomes `rest`, `delivered` and `EthInput.eventTotal` rise by
//! the events; at `rest` NO_EVENTS the head's delivery completes: its
//! `itemLeaf` with its event count, the drain rule, the delivered point.

use chain_state::keys;
use chain_state::state::{Overlay, StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::eth_input::{self as ei, no_events};
use chain_tx::eth_lines::{self as el, EthEvents, EthLineRole};
use chain_tx::hash::B32;
use chain_tx::rules::Rules;
use chain_tx::work::bridge as w;

use crate::error::ExecError;
use crate::eth::lines;
use crate::typed::{self, EthDeliver, EthInput, EthLine};

/// What one ETH_EVENTS item did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EventsRan {
    /// Each event's line and what its handler did.
    pub handled: Vec<(u16, &'static str)>,
    /// The head's `itemLeaf`, when the item completed its delivery.
    pub leaf: Option<B32>,
    pub work: u64,
}

fn form(place: usize) -> Reject {
    el::form_refused(u32::try_from(place).unwrap_or(u32::MAX))
}

/// The item's checks 1 to 3 on the state `v`; the lines of its events, in
/// order, when it passes.
pub fn check<V: StateView + ?Sized>(v: &V, it: &EthEvents) -> Result<Result<Vec<EthLine>, Reject>, ExecError> {
    let inp = typed::get_present::<EthInput, _>(v, &keys::eth_input(), "an ETH_EVENTS item before the input")?;
    let d = lines::deliver(v)?.ok_or(ExecError::Invariant("an ETH_EVENTS item before the delivery's opening"))?;
    // 1. The head.
    if it.number != inp.head.number {
        return Ok(Err(el::head_refused(el::head_detail::NUMBER)));
    }
    if d.expect == no_events() {
        return Ok(Err(el::head_refused(el::head_detail::NONE_LEFT)));
    }
    if it.first != d.delivered {
        return Ok(Err(el::head_refused(el::head_detail::FIRST)));
    }
    // 2. Each event.
    let mut out = Vec::with_capacity(it.events.len());
    let mut prev: Option<(u64, u32)> = None;
    for (k, e) in it.events.iter().enumerate() {
        let place = k + 1;
        let Some(l) = lines::line(v, e.line)?.filter(|l| l.from_block > 0) else {
            return Ok(Err(form(place)));
        };
        let b = e.block_number;
        if b <= d.done_number || b > it.number || b < l.from_block || (l.end_block != 0 && b >= l.end_block) {
            return Ok(Err(form(place)));
        }
        if prev.is_some_and(|p| e.position() <= p) {
            return Ok(Err(form(place)));
        }
        prev = Some(e.position());
        if el::role_test(l.role, &e.topics).is_none() {
            return Ok(Err(form(place)));
        }
        let max = EthLineRole::max_data(l.role).unwrap_or(0);
        let n = e.data.len();
        if n > max || (e.data_length as usize) < n || (n < max && e.data_length as usize != n) {
            return Ok(Err(form(place)));
        }
        out.push(l);
    }
    // 3. The links.
    let mut link = it.rest;
    for (e, l) in it.events.iter().zip(&out).rev() {
        link = el::link(&e.leaf(&l.account), &link);
    }
    if link != d.expect {
        return Ok(Err(Reject::new(codes::ETH_EVENTS_LINK)));
    }
    Ok(Ok(out))
}

/// Runs a block's ETH_EVENTS item on `s`: the checks, then the effects; a
/// refusal is the block's and writes nothing. `block` is the block's: its
/// height numbers an address's first account and stamps a Consumed's end.
pub fn apply_item(
    s: &mut dyn StateWrite,
    it: &EthEvents,
    rules: &Rules,
    block: &crate::Block,
) -> Result<Result<EventsRan, Reject>, ExecError> {
    let height = block.height;
    if !rules.eth_lines() {
        return Ok(Err(Reject::new(codes::SYSTEM_TX_MISMATCH)));
    }
    let mut o = Overlay::new(&*s);
    let lines_of = match check(&o, it)? {
        Ok(l) => l,
        Err(r) => return Ok(Err(r)),
    };
    let mut ran = EventsRan { work: w::ITEM, ..EventsRan::default() };
    for (e, l) in it.events.iter().zip(&lines_of) {
        if l.role == EthLineRole::NFT_MIRROR {
            if !handler_open(l.role, rules) {
                return Ok(Err(form(ran.handled.len() + 1)));
            }
            let changed = l.code_changed != 0;
            let handler = if !chain_tx::r19_bridge::registered_mirrors(rules) {
                w::NFT_MIRROR_MOST
            } else if changed {
                0
            } else {
                w::NFT_BURNED
            };
            ran.work = ran.work.saturating_add(w::EVENT + handler);
            let what = if changed {
                "to nobody"
            } else {
                crate::handlers::r19_bridge::nft::on_burn(&mut o, rules, &l.account, e, block.time_ms)?
            };
            ran.handled.push((e.line, what));
            continue;
        }
        let handled = l.code_changed == 0 && handler_open(l.role, rules);
        // 5,700 and the handler's work by case, before it runs; an event
        // handed to no handler, 5,700 alone.
        let kind = el::role_test(l.role, &e.topics).ok_or(ExecError::Invariant("an event check 2 did not type"))?;
        let handler = if handled { w::handler(kind) } else { 0 };
        ran.work = ran.work.saturating_add(w::EVENT + handler);
        let what = match (handled, l.role) {
            (false, _) => "to nobody",
            (true, EthLineRole::ASSET_ESCROW | EthLineRole::W6529_GATEWAY)
                if matches!(rules.joint_version(), 19 | 20) && rules.runs(0x010c, 2) =>
            {
                if l.role == EthLineRole::ASSET_ESCROW {
                    crate::bridge::escrow_event(&mut o, &l.account, e, height, true)?
                } else {
                    crate::bridge::gateway_event(&mut o, &l.account, e, height, true)?
                }
            }
            (true, EthLineRole::ASSET_ESCROW) => crate::bridge::on_escrow(&mut o, &l.account, e, height)?,
            (true, EthLineRole::W6529_GATEWAY) => crate::bridge::on_gateway(&mut o, &l.account, e, height)?,
            (true, _) => {
                let delivery = crate::jobs::enabled(rules).then_some((rules, block));
                let (what, work) = crate::outbox::consume(&mut o, e.line, e, height, delivery)?;
                ran.work = ran.work.saturating_add(work);
                what
            }
        };
        ran.handled.push((e.line, what));
    }
    let n = u32::try_from(it.events.len()).map_err(|_| ExecError::Invariant("an item past 2^32 events"))?;
    let dk = keys::eth_deliver();
    let mut d = typed::get_present::<EthDeliver, _>(&o, &dk, "the delivery's record")?;
    d.expect = it.rest;
    d.delivered = d.delivered.checked_add(n).ok_or(ExecError::Invariant("a head of 2^32 events"))?;
    typed::put(&mut o, &dk, &d)?;
    let ik = keys::eth_input();
    let mut inp = typed::get_present::<EthInput, _>(&o, &ik, "the input's record")?;
    inp.event_total = inp.event_total.saturating_add(u64::from(n));
    typed::put(&mut o, &ik, &inp)?;
    if it.rest == no_events() {
        let leaf = ei::item_leaf(inp.seq, &inp.head.leaf(), &d.root, d.delivered);
        let (read, drained) = lines::complete(&mut o, inp.head.number, inp.head.timestamp)?;
        let p = rules.prices();
        ran.work = ran.work.saturating_add(w::completion(p.read(), p.commit(), read.into(), drained.into()));
        ran.leaf = Some(leaf);
    }
    for (k, v) in o.into_diff() {
        match v {
            Some(v) => s.set(&k, v).map_err(|e| ExecError::State(e.into()))?,
            None => s.delete(&k).map_err(|e| ExecError::State(e.into()))?,
        }
    }
    Ok(Ok(ran))
}

/// Whether a role's handler runs under `rules`: the bridge's two where the
/// rule set has the bridge, `on_consumed` wherever the listed contracts
/// run (the outbox has no switch of its own).
pub fn handler_open(r: u8, rules: &Rules) -> bool {
    match r {
        EthLineRole::ASSET_ESCROW | EthLineRole::W6529_GATEWAY => rules.bridge(),
        EthLineRole::CONSUMPTION_REGISTER => true,
        EthLineRole::NFT_MIRROR => crate::handlers::r19_bridge::nft::handles_burn(rules),
        _ => false,
    }
}

/// The completion of a head committed with no events (its root NO_EVENTS),
/// at its commit: its `itemLeaf` with no event, the drain rule and the
/// delivered point. The leaf and the completion's work.
pub fn complete_at_commit(
    s: &mut dyn StateWrite,
    rules: &Rules,
    seq: u64,
    head: &chain_tx::eth_input::EthHead,
) -> Result<(B32, u64), ExecError> {
    let leaf = ei::item_leaf(seq, &head.leaf(), &no_events(), 0);
    let (read, drained) = lines::complete(s, head.number, head.timestamp)?;
    let p = rules.prices();
    Ok((leaf, w::completion(p.read(), p.commit(), read.into(), drained.into())))
}

/// Check 2's rule 8 of a head item from rule version 18: every event of
/// the head before is delivered (`EthDeliver.expect` is NO_EVENTS).
pub fn head_rule_8<V: StateView + ?Sized>(v: &V) -> Result<bool, ExecError> {
    Ok(lines::deliver(v)?.is_none_or(|d| d.expect == no_events()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::State;
    use chain_tx::eth_input::EthHead;
    use chain_tx::eth_lines::{EthEvent, EventKind};
    use chain_tx::hash::ZERO32;
    use chain_tx::rules::EthStart;

    fn rules() -> Rules {
        Rules::eth_lines_preview([1; 32], EthStart { number: 64, hash: [5; 32], timestamp: 1_000 })
    }

    fn consumed(block: u64, i: u32) -> EthEvent {
        let k = EventKind::Consumed;
        EthEvent {
            line: 1,
            block_number: block,
            log_index: i,
            topics: vec![k.topic0()],
            data_length: 128,
            data: vec![0; 128],
        }
    }

    /// Head 96 committed with three events; the opening's head was 64.
    fn committed(events: &[EthEvent]) -> (State, B32) {
        let r = rules();
        let mut s = State::new();
        let inp = EthInput {
            seq: 1,
            head: EthHead { number: 64, timestamp: 1_000, ..EthHead::default() },
            ..EthInput::default()
        };
        typed::put(&mut s, &keys::eth_input(), &inp).unwrap();
        lines::open(&mut s, &r).unwrap();
        let l = EthLine {
            account: [0x61; 20],
            code_hash: [9; 32],
            role: EthLineRole::CONSUMPTION_REGISTER,
            rank: 1,
            share: 1,
            state: 2,
            from_block: 65,
            ..EthLine::default()
        };
        typed::put(&mut s, &keys::eth_line(1), &l).unwrap();
        let leaves: Vec<B32> = events.iter().map(|e| e.leaf(&[0x61; 20])).collect();
        let root = el::events_root(&leaves);
        let head = EthHead { number: 96, timestamp: 1_400, ..EthHead::default() };
        typed::put(&mut s, &keys::eth_input(), &EthInput { seq: 2, head, ..inp }).unwrap();
        assert!(!lines::on_commit(&mut s, &r, 96, 1_400, &root).unwrap().0);
        assert!(!head_rule_8(&s).unwrap(), "the next head waits for these events");
        (s, root)
    }

    #[test]
    fn a_head_delivered_in_two_items() {
        let r = rules();
        let evs = vec![consumed(70, 0), consumed(70, 3), consumed(90, 1)];
        let (mut s, root) = committed(&evs);
        let lk = el::links(&evs.iter().map(|e| e.leaf(&[0x61; 20])).collect::<Vec<_>>());
        let first = EthEvents { number: 96, first: 0, events: evs[..2].to_vec(), rest: lk[2] };
        let ran = apply_item(&mut s, &first, &r, &crate::Block { height: 10, time_ms: 0 }).unwrap().unwrap();
        assert_eq!(ran.leaf, None);
        // Two Consumed events that end no entry: on_consumed's flat 22,700
        // each.
        assert_eq!(ran.work, w::ITEM + 2 * (w::EVENT + w::CONSUMED));
        let d = lines::deliver(&s).unwrap().unwrap();
        assert_eq!((d.expect, d.delivered, d.root), (lk[2], 2, root));
        // The same item again: `first` is not the count delivered.
        assert_eq!(
            apply_item(&mut s.fork(), &first, &r, &crate::Block { height: 10, time_ms: 0 }).unwrap(),
            Err(el::head_refused(3))
        );
        let last = EthEvents { number: 96, first: 2, events: evs[2..].to_vec(), rest: no_events() };
        let ran = apply_item(&mut s, &last, &r, &crate::Block { height: 10, time_ms: 0 }).unwrap().unwrap();
        let inp = typed::get::<EthInput, _>(&s, &keys::eth_input()).unwrap();
        assert_eq!(ran.leaf, Some(ei::item_leaf(2, &inp.head.leaf(), &root, 3)));
        assert_eq!(inp.event_total, 3);
        let d = lines::deliver(&s).unwrap().unwrap();
        assert_eq!((d.expect, d.delivered, d.done_number, d.done_timestamp), (no_events(), 0, 96, 1_400));
        assert!(head_rule_8(&s).unwrap());
        // No event left.
        assert_eq!(
            apply_item(&mut s, &last, &r, &crate::Block { height: 10, time_ms: 0 }).unwrap(),
            Err(el::head_refused(2))
        );
    }

    #[test]
    fn each_refusal_of_the_checks() {
        let r = rules();
        let evs = vec![consumed(70, 0), consumed(70, 3)];
        let (s, _) = committed(&evs);
        let lk = el::links(&evs.iter().map(|e| e.leaf(&[0x61; 20])).collect::<Vec<_>>());
        let good = EthEvents { number: 96, first: 0, events: evs.clone(), rest: no_events() };
        let refused =
            |it: EthEvents| apply_item(&mut s.fork(), &it, &r, &crate::Block { height: 10, time_ms: 0 }).unwrap().err();
        assert_eq!(refused(good.clone()), None);
        assert_eq!(refused(EthEvents { number: 128, ..good.clone() }), Some(el::head_refused(1)));
        // Check 2, by place: an unlisted line, a block at the delivered
        // point, out of order, a role test failed, data uncut.
        let at = |k: usize, e: EthEvent| {
            let mut it = good.clone();
            it.events[k] = e;
            it
        };
        assert_eq!(refused(at(1, EthEvent { line: 2, ..evs[1].clone() })), Some(el::form_refused(2)));
        assert_eq!(refused(at(0, EthEvent { block_number: 64, ..evs[0].clone() })), Some(el::form_refused(1)));
        assert_eq!(refused(at(1, EthEvent { log_index: 0, ..evs[1].clone() })), Some(el::form_refused(2)));
        assert_eq!(refused(at(0, EthEvent { topics: vec![ZERO32], ..evs[0].clone() })), Some(el::form_refused(1)));
        assert_eq!(refused(at(0, EthEvent { data_length: 127, ..evs[0].clone() })), Some(el::form_refused(1)));
        // Check 3: a wrong rest, one event fewer.
        assert_eq!(refused(EthEvents { rest: [1; 32], ..good.clone() }), Some(Reject::new(codes::ETH_EVENTS_LINK)));
        assert_eq!(
            refused(EthEvents { events: evs[..1].to_vec(), rest: no_events(), ..good.clone() }),
            Some(Reject::new(codes::ETH_EVENTS_LINK))
        );
        let _ = lk;
    }
}
