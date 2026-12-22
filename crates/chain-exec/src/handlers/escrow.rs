//! Escrow's five handlers and its queue item (P61 "Escrow: rule version 11
//! (Sat 5 Dec)", the reference): money a wallet
//! locks for fixed payees until a controller releases it, or that returns
//! to `refundTo`. Money lives at addresses or in the escrow's held record
//! (`held_money`), never in an identity: the funder is the address that
//! signs ESCROW_CREATE, payees and `refundTo` are addresses, and every
//! credit lands at once, never pending.
//!
//! | Operation | Check, in order | On failure |
//! | --- | --- | --- |
//! | ESCROW_CREATE | `deadline` after the block's time | 0x100E, field 9 |
//! | ESCROW_CREATE | a PRINCIPAL controller exists, a PERSON (a shared account signs no escrow operation), ACTIVE or HELD | 0x100F, field 6 |
//! | ESCROW_CREATE | DECISION_PRIZE: `Decision[decisionId]` exists; it is PUBLISHED, RANK with result times (`firstResult` not 0), its `nextResultTime` at or before `resultTime` | 0x1002, field 7; 0x100F, field 7 |
//! | ESCROW_CREATE | `Balance[ADDRESS a]` after the reservation covers `initialAmount` | 0x1007, field 4 |
//! | FUND, RELEASE, REFUND, CANCEL | the Escrow exists, from rule version 18 and decodes as an Escrow record (`read`) | 0x1002, field 1 |
//! | FUND, RELEASE, REFUND, CANCEL | its asset is the currency | 0x2B07 |
//! | ESCROW_FUND | `a` is the funder; not terminal; before the deadline; `funded + amount` at most `target`; the balance covers `amount` | 0x1004; 0x2B01; 0x2B06; 0x2B02, field 2; 0x1007, field 2 |
//! | ESCROW_RELEASE | not terminal; ACTIVE; CONTROLLED: the controller signs, before the deadline; DECISION_PRIZE: its result time final and DECIDED | 0x2B01; 0x2B03; 0x1004, 0x2B06; 0x2B05 |
//! | ESCROW_REFUND | not terminal; a refund is due: CONTROLLED at or after the deadline; a prize at once when its time is final and not DECIDED or never, else at or after the deadline unless ACTIVE | 0x2B01; 0x2B04 |
//! | ESCROW_CANCEL | not terminal; the funder while FUNDING, the controller while a CONTROLLED escrow is ACTIVE; before the deadline | 0x2B01; 0x1004; 0x2B06 |
//!
//! Work (`chain_tx::work::escrow`): each operation starts at its opWork;
//! a credit adds 11,100 before it is made, and a prize's create its items'
//! share of the system budget as it queues the first (`prize_items`). ESCROW_END (0x0F40) costs
//! its class's flat price from the system budget (`end_price`).
//!
//! DECISION_PRIZE (template 2) runs where the rule set opens it
//! (`chain_tx::escrow::open_prize`; else step 6 refuses it, 0x010A): a
//! final DECIDED result's winners are paid by rank, each share to its
//! entry's author's anchor wallet, read at the release, and every share
//! with no such wallet, or a rank with no winner, to `refundTo` in one
//! credit at the end (`pay_prize`). A result time is final, open or never
//! (`time_state`), read from 1.16's Result and Decision records.

use chain_state::keys::{self, HolderKind};
use chain_state::queue::{self, Item};
use chain_state::records::{self, AccessError};
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes;
use chain_tx::escrow::{
    controller, status, template, EscrowCancel, EscrowCreate, EscrowFund, EscrowRefund, EscrowRelease,
};
use chain_tx::hash::{address_word, word_address, B32, ZERO32};
use chain_tx::ids;
use chain_tx::rules::Rules;
use chain_tx::wave_ops::decision::{ARCHIVED, PUBLISHED, SETTLING};
use chain_tx::work::escrow as price;
use chain_tx::work::Prices;

use super::Cx;
use crate::decisions::RESULT_DECIDED as DECIDED;
use crate::error::{ExecError, Fail};
use crate::held_money;
use crate::money;
use crate::params::{Env, DAY_MS};
use crate::signer::Signer;
use crate::typed::{self, Decision, Entry, Escrow, Principal, ResultRecord};

/// ESCROW_END's kind (P61 "Escrow: rule version 11", 5.8).
pub use chain_state::queue::ESCROW_END;

/// ESCROW_END for escrow `id` of `template`, due at `due`: its class, the
/// template, as one byte of `data`.
pub fn end_item(id: &B32, due: u64, template: u16) -> Item {
    Item { kind: ESCROW_END, due_time: due, object_ref: *id, data: vec![template as u8] }
}

/// ESCROW_END's price, by its class (`chain_tx::work::escrow::end_price`).
/// An item whose `data` names no class is one no step queues: broken
/// state, priced at the larger class so the queue still moves past it.
pub fn end_price(it: &Item) -> u64 {
    price::end_price(&it.data).unwrap_or(price::END_CLASS_2)
}

/// The signing wallet's address: entry 0's, a wallet's at any principal.
/// Step 5 refuses a session key (wallet-only) and step 8 a shared account's
/// member (0x0205), so either here stops the block.
fn signer_address(cx: &Cx<'_>) -> Result<[u8; 20], Fail> {
    match cx.signer {
        Signer::PreIdentity { address } | Signer::Wallet { address } => Ok(*address),
        Signer::SessionKey { .. } => Err(Fail::Stop(ExecError::Invariant("a session key signs no escrow operation"))),
        Signer::Member { .. } => Err(Fail::Stop(ExecError::Invariant("a shared account signs no escrow operation"))),
        // Step 5 holds a group's epoch key (key type 4) to KEY_EPOCH_COMMIT
        // and KEY_EPOCH_PROPOSAL (P61 "Private groups").
        Signer::EpochKey { .. } => {
            Err(Fail::Stop(ExecError::Invariant("a group's epoch key signs no escrow operation")))
        }
    }
}

/// The Escrow at `k`, `None` when it is absent. From rule version 18
/// (`strict`, `Rules::escrow_read_strict`; P61 1.29, "An Escrow that can't
/// be read") a value that doesn't decode as an Escrow record is `None`
/// too, so no read of it here stops the chain. Before it such a value
/// stops the block, as rule versions 11 to 17 shipped it.
fn read<V: StateView + ?Sized>(s: &V, strict: bool, k: &[u8]) -> Result<Option<Escrow>, ExecError> {
    if !strict {
        if !records::exists(s, k)? {
            return Ok(None);
        }
        return Ok(Some(typed::get::<Escrow, _>(s, k)?));
    }
    let Some(v) = s.get(k).map_err(AccessError::State)? else { return Ok(None) };
    Ok(typed::from_value::<Escrow>(&v).ok())
}

/// The escrow `id` names under the block's rule set, or 0x1002 naming
/// field 1: the four handlers' first check (P61 1.33), for an Escrow that
/// is absent and, from rule version 18, for one that doesn't decode
/// (`read`), a handler's failure, charged.
fn load(s: &dyn StateWrite, rules: &Rules, id: &B32) -> Result<Escrow, Fail> {
    let Some(e) = read(s, rules.escrow_read_strict, &keys::escrow(id))? else {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    };
    Ok(e)
}

/// 0x2B07 for an escrow whose asset is not the currency in force: retired
/// at the switch (3.6), its balance is never paid out by a transaction.
fn check_asset(cx: &Cx<'_>, e: &Escrow) -> Result<(), Fail> {
    if e.asset_id != cx.params.currency_asset {
        return Err(Fail::field(codes::ESCROW_ASSET_RETIRED, 0));
    }
    Ok(())
}

fn check_not_terminal(e: &Escrow) -> Result<(), Fail> {
    if status::terminal(e.status) {
        return Err(Fail::field(codes::ESCROW_TERMINAL, 0));
    }
    Ok(())
}

fn check_before_deadline(cx: &Cx<'_>, e: &Escrow) -> Result<(), Fail> {
    if cx.block.time_ms >= e.deadline {
        return Err(Fail::field(codes::ESCROW_PAST_DEADLINE, 0));
    }
    Ok(())
}

/// Whether the transaction's signer is a CONTROLLED escrow's controller: an
/// ADDRESS controller's own wallet, at any principal; a PRINCIPAL
/// controller, a PERSON, as the transaction's principal, which step 9
/// resolved to a wallet bound to it. A shared account signs no escrow
/// operation (step 8's 0x0205), so create refuses one as a controller.
fn signed_by_controller(cx: &Cx<'_>, a: &[u8; 20], e: &Escrow) -> bool {
    match e.controller_kind {
        controller::ADDRESS => word_address(&e.controller) == Some(*a),
        controller::PRINCIPAL => cx.header.principal != ZERO32 && cx.header.principal == e.controller,
        _ => false,
    }
}

/// `amount` of the held balance to `to` at once, never pending, its credit
/// priced as it is made; nothing for 0.
fn pay(s: &mut dyn StateWrite, cx: &Cx<'_>, id: &B32, e: &Escrow, to: &[u8; 20], amount: u128) -> Result<(), Fail> {
    if amount == 0 {
        return Ok(());
    }
    cx.meter.add(price::credit(cx.params.prices()))?;
    held_money::pay_out(s, id, &e.asset_id, to, amount, cx.block.height)?;
    Ok(())
}

/// The whole held balance to `refundTo`, and the escrow ends with `end`.
fn refund_all(s: &mut dyn StateWrite, cx: &Cx<'_>, id: &B32, mut e: Escrow, end: u8) -> Result<(), Fail> {
    let to = e.refund_to;
    pay(s, cx, id, &e, &to, e.funded)?;
    e.funded = 0;
    e.status = end;
    typed::put(s, &keys::escrow(id), &e)?;
    Ok(())
}

/// A prize's result time (P61 "Escrow: rule version 11", "A result
/// time's three states"): final and DECIDED, final and not, open or never.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeState {
    Decided,
    NotDecided,
    Open,
    Never,
}

/// A charge for each read or credit as it is made: a transaction's meter,
/// or nothing for system work, whose price is its class's.
type Charge<'a> = dyn FnMut(u64) -> Result<(), Fail> + 'a;

/// Prize `e`'s result time: `Result[(decisionId, resultTime)]` read, its
/// price charged first, and `Decision[decisionId]` read only when that
/// Result is absent or not final, its price charged first. A DRAFT decision
/// is never: ESCROW_CREATE requires a PUBLISHED one, and no operation
/// returns a decision to DRAFT. The test takes no clock.
pub fn time_state<V: StateView + ?Sized>(
    view: &V,
    e: &Escrow,
    p: &Prices,
    charge: &mut Charge<'_>,
) -> Result<TimeState, Fail> {
    charge(price::read(p))?;
    let rk = keys::result(&e.decision_id, e.result_time);
    if records::exists(view, &rk)? {
        let r = typed::get::<ResultRecord, _>(view, &rk)?;
        if r.settled_height != 0 {
            return Ok(if r.status == DECIDED { TimeState::Decided } else { TimeState::NotDecided });
        }
    }
    charge(price::read(p))?;
    let dk = keys::decision(&e.decision_id);
    if !records::exists(view, &dk)? {
        return Ok(TimeState::Never);
    }
    let d = typed::get::<Decision, _>(view, &dk)?;
    let t = e.result_time;
    Ok(match d.status {
        PUBLISHED if d.next_result_time <= t => TimeState::Open,
        ARCHIVED if d.phase == SETTLING && d.next_result_time == t => TimeState::Open,
        _ => TimeState::Never,
    })
}

/// A final DECIDED prize paid out (ESCROW_RELEASE's effects): for each
/// payout in list order, the Result's winners of its rank in `winners`
/// order, k of them, each `floor(amount / k)` and the first `amount mod k`
/// one unit more. Each winner's Entry is read (charged first); a share
/// above 0 reads its author's Principal (charged first) and is credited to
/// that identity's anchor wallet when it is a PERSON with a non-zero
/// anchor (a credit, charged first). An absent Entry's share, a share
/// with no anchor wallet and a payout no winner holds the rank of join
/// `refundTo`'s, one credit after the payouts. A share of 0 makes no
/// credit. The credits sum to the held balance.
fn pay_prize(
    s: &mut dyn StateWrite,
    id: &B32,
    e: &Escrow,
    height: u64,
    p: &Prices,
    charge: &mut Charge<'_>,
) -> Result<(), Fail> {
    let r = typed::get::<ResultRecord, _>(&*s, &keys::result(&e.decision_id, e.result_time))?;
    let add = |a: u128, b: u128| a.checked_add(b).ok_or(Fail::Stop(ExecError::Invariant("a prize past u128")));
    let mut to_refund: u128 = 0;
    for x in &e.payouts {
        let winners: Vec<&typed::Winner> = r.winners.iter().filter(|w| w.rank == x.rank).collect();
        if winners.is_empty() {
            to_refund = add(to_refund, x.amount)?;
            continue;
        }
        let k = winners.len() as u128;
        for (i, w) in winners.iter().enumerate() {
            let share = x.amount / k + u128::from((i as u128) < x.amount % k);
            charge(price::read(p))?;
            let ek = keys::entry(&w.entry_id);
            if !records::exists(&*s, &ek)? {
                to_refund = add(to_refund, share)?;
                continue;
            }
            if share == 0 {
                continue;
            }
            let author = typed::get::<Entry, _>(&*s, &ek)?.author;
            charge(price::read(p))?;
            let pk = keys::principal(&author);
            let pr = typed::get::<Principal, _>(&*s, &pk)?;
            if !records::exists(&*s, &pk)? || pr.kind != Principal::PERSON || pr.anchor == [0; 20] {
                to_refund = add(to_refund, share)?;
                continue;
            }
            charge(price::credit(p))?;
            held_money::pay_out(s, id, &e.asset_id, &pr.anchor, share, height)?;
        }
    }
    if to_refund > 0 {
        charge(price::credit(p))?;
        held_money::pay_out(s, id, &e.asset_id, &e.refund_to, to_refund, height)?;
    }
    Ok(())
}

/// A system item's failure: none is a rule's.
fn stop(f: Fail) -> ExecError {
    match f {
        Fail::Stop(e) => e,
        Fail::Rule(_) => ExecError::Invariant("a rule failure in ESCROW_END"),
    }
}

/// ESCROW_CREATE (0x0B01).
pub fn create(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &EscrowCreate) -> Result<(), Fail> {
    let a = signer_address(cx)?;
    let cur = cx.params.currency_asset;
    if o.deadline <= cx.block.time_ms {
        return Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 9));
    }
    match (o.template, o.controller_kind) {
        (template::CONTROLLED, controller::PRINCIPAL) => {
            let k = keys::principal(&o.controller);
            let p = typed::get::<Principal, _>(&*s, &k)?;
            // A PERSON: a shared account signs no escrow operation (step 8,
            // 0x0205), so no one could release or cancel for it.
            if !records::exists(&*s, &k)? || p.kind != Principal::PERSON || !p.counts_as_active() {
                return Err(Fail::field(codes::TARGET_INACTIVE, 6));
            }
        }
        (template::CONTROLLED, _) => {}
        _ => {
            // A prize's decision: one that exists, and a RANK decision with
            // result times, the only kind a count closes with winners.
            let dk = keys::decision(&o.decision_id);
            if !records::exists(&*s, &dk)? {
                return Err(Fail::field(codes::NOT_FOUND, 7));
            }
            // PUBLISHED, so its kind no longer changes, with its next
            // result time not past the prize's, so the time can still be
            // counted.
            let d = typed::get::<Decision, _>(&*s, &dk)?;
            if d.status != PUBLISHED
                || d.config.kind != chain_tx::wave_ops::decision::RANK
                || d.config.first_result == 0
                || d.next_result_time > o.result_time
            {
                return Err(Fail::field(codes::TARGET_INACTIVE, 7));
            }
        }
    }
    if money::balance(&*s, HolderKind::Address, &address_word(&a), &cur)? < o.initial_amount {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 4));
    }
    let id = ids::escrow_id(cx.tx_id);
    let e = Escrow {
        template: o.template,
        funder: a,
        controller_kind: o.controller_kind,
        controller: o.controller,
        asset_id: cur,
        target: o.target,
        funded: o.initial_amount,
        status: if o.initial_amount == o.target { status::ACTIVE } else { status::FUNDING },
        decision_id: o.decision_id,
        result_time: o.result_time,
        deadline: o.deadline,
        refund_to: if o.refund_to == [0; 20] { a } else { o.refund_to },
        end_runs: 0,
        payouts: o.payouts.clone(),
    };
    typed::put(s, &keys::escrow(&id), &e)?;
    held_money::hold(s, cx.params, &a, &id, &cur, o.initial_amount)?;
    // A prize pays what its items take of the system budget as it queues
    // the first, so a create that failed above pays none of it.
    if o.template == template::DECISION_PRIZE {
        cx.meter.add(price::prize_items(cx.params.escrow_end_retries))?;
    }
    queue::add(s, queue::EXPIRY, cx.block.time_ms, end_item(&id, o.deadline, o.template))?;
    Ok(())
}

/// ESCROW_FUND (0x0B02).
pub fn fund(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &EscrowFund) -> Result<(), Fail> {
    let a = signer_address(cx)?;
    let mut e = load(&*s, &cx.params.rules, &o.escrow_id)?;
    check_asset(cx, &e)?;
    if e.funder != a {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0));
    }
    check_not_terminal(&e)?;
    check_before_deadline(cx, &e)?;
    let funded = e.funded.checked_add(o.amount).filter(|f| *f <= e.target);
    let Some(funded) = funded else {
        return Err(Fail::field(codes::OVERBOOKED, 2));
    };
    if money::balance(&*s, HolderKind::Address, &address_word(&a), &e.asset_id)? < o.amount {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2));
    }
    held_money::hold(s, cx.params, &a, &o.escrow_id, &e.asset_id, o.amount)?;
    e.funded = funded;
    if funded == e.target {
        e.status = status::ACTIVE;
    }
    typed::put(s, &keys::escrow(&o.escrow_id), &e)?;
    Ok(())
}

/// ESCROW_RELEASE (0x0B03).
pub fn release(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &EscrowRelease) -> Result<(), Fail> {
    let a = signer_address(cx)?;
    let id = o.escrow_id;
    let mut e = load(&*s, &cx.params.rules, &id)?;
    check_asset(cx, &e)?;
    check_not_terminal(&e)?;
    if e.status != status::ACTIVE {
        return Err(Fail::field(codes::ESCROW_NOT_FUNDED, 0));
    }
    if e.template == template::CONTROLLED {
        if !signed_by_controller(cx, &a, &e) {
            return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0));
        }
        check_before_deadline(cx, &e)?;
        for x in e.payouts.clone() {
            pay(s, cx, &id, &e, &x.payee, x.amount)?;
        }
    } else {
        // A prize: anyone sends it once its result time is final and
        // DECIDED, after the deadline too, until its ESCROW_END does it.
        let mut charge = |ru| cx.meter.add(ru);
        if time_state(&*s, &e, cx.params.prices(), &mut charge)? != TimeState::Decided {
            return Err(Fail::field(codes::ESCROW_CONDITION_UNMET, 0));
        }
        pay_prize(s, &id, &e, cx.block.height, cx.params.prices(), &mut charge)?;
    }
    e.funded = 0;
    e.status = status::RELEASED;
    typed::put(s, &keys::escrow(&id), &e)?;
    Ok(())
}

/// ESCROW_REFUND (0x0B04).
pub fn refund(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &EscrowRefund) -> Result<(), Fail> {
    signer_address(cx)?;
    let e = load(&*s, &cx.params.rules, &o.escrow_id)?;
    check_asset(cx, &e)?;
    check_not_terminal(&e)?;
    let past = cx.block.time_ms >= e.deadline;
    let due = match e.template {
        template::CONTROLLED => past,
        // A prize: due at once when its time is final and not DECIDED or
        // never; else at the deadline, but for an ACTIVE prize, which its
        // release or its ESCROW_END ends.
        _ => match time_state(&*s, &e, cx.params.prices(), &mut |ru| cx.meter.add(ru))? {
            TimeState::NotDecided | TimeState::Never => true,
            _ if e.status == status::ACTIVE => false,
            _ => past,
        },
    };
    if !due {
        return Err(Fail::field(codes::ESCROW_NOT_DUE, 0));
    }
    refund_all(s, cx, &o.escrow_id, e, status::REFUNDED)
}

/// ESCROW_CANCEL (0x0B05).
pub fn cancel(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &EscrowCancel) -> Result<(), Fail> {
    let a = signer_address(cx)?;
    let e = load(&*s, &cx.params.rules, &o.escrow_id)?;
    check_asset(cx, &e)?;
    check_not_terminal(&e)?;
    let entitled = match e.status {
        status::FUNDING => e.funder == a,
        status::ACTIVE => e.template == template::CONTROLLED && signed_by_controller(cx, &a, &e),
        _ => false,
    };
    if !entitled {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0));
    }
    check_before_deadline(cx, &e)?;
    refund_all(s, cx, &o.escrow_id, e, status::CANCELLED)
}

/// ESCROW_END (0x0F40) at the block `env` gives: with E the escrow its
/// `objectRef` names, the first case that holds (P61 "Escrow: rule version
/// 11"): 1, E absent, or from rule version 18 a value that doesn't decode
/// as an Escrow record (`read`): nothing, the value and its held balance
/// left as they are and no item queued, so the queue consumes the item and
/// goes on; 2, E's asset retired: its held balance is
/// deleted into `burned`, and E; 3, E terminal: E is deleted; 4, an ACTIVE
/// prize whose time is final and DECIDED: released, and E deleted; 5, an
/// ACTIVE prize whose time is open with `endRuns` below `escrowEndRetries`:
/// `endRuns` + 1 and ESCROW_END queued again at the later of a day after
/// this item's `dueTime` and the block's time, the next day bucket, nothing
/// paid; 6, otherwise: E's held balance to `refundTo` at once, and E is
/// deleted. A system item: its price is its class's, so it reads and
/// credits with no meter. Returns the case that held.
pub fn end(s: &mut dyn StateWrite, it: &Item, env: &Env<'_>) -> Result<u8, ExecError> {
    let id = it.object_ref;
    let k = keys::escrow(&id);
    let Some(e) = read(&*s, env.params.escrow_read_strict, &k)? else {
        return Ok(1);
    };
    if e.asset_id != env.params.currency_asset {
        held_money::drop_retired(s, &id, &e.asset_id, &env.params.currency_asset)?;
        records::remove(s, &k)?;
        return Ok(2);
    }
    if status::terminal(e.status) {
        records::remove(s, &k)?;
        return Ok(3);
    }
    if e.template == template::DECISION_PRIZE && e.status == status::ACTIVE {
        let mut free = |_: u64| Ok::<(), Fail>(());
        match time_state(&*s, &e, env.params.prices(), &mut free).map_err(stop)? {
            // 4: released, and E deleted.
            TimeState::Decided => {
                pay_prize(s, &id, &e, env.block.height, env.params.prices(), &mut free).map_err(stop)?;
                records::remove(s, &k)?;
                return Ok(4);
            }
            // 5: postponed a day, nothing paid.
            TimeState::Open if e.end_runs < env.params.escrow_end_retries => {
                // A day after its due time, or the block's time when later:
                // the next day bucket, since items run only after their
                // bucket ends (4.4).
                let next = it.due_time.checked_add(DAY_MS).ok_or(ExecError::Invariant("a due time past 2^64"))?;
                let due = next.max(env.block.time_ms);
                typed::put(s, &k, &Escrow { end_runs: e.end_runs + 1, ..e })?;
                queue::add(s, queue::EXPIRY, env.block.time_ms, end_item(&id, due, template::DECISION_PRIZE))?;
                return Ok(5);
            }
            _ => {}
        }
    }
    // 6: back to refundTo.
    held_money::pay_out(s, &id, &e.asset_id, &e.refund_to, e.funded, env.block.height)?;
    records::remove(s, &k)?;
    Ok(6)
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;
