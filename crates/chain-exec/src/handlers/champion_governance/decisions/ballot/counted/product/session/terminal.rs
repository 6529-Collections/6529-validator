//! Settlement of the exact voted payment. Session order is read from a
//! separate authenticated state. The fee step, nonce and both irrevocable
//! spends are published in one transaction diff, never by the handler.
#[cfg(test)]
use super::super::super::membership::snapshot::Snapshot;
use super::super::admission::{self, Reservation};
use super::*;
use crate::{
    handlers::champion_governance::decisions::{
        fees::{aggregate::Before, outflow},
        read as read_action, ACTS,
    },
    meter::Meter,
    nonce,
    tx::Executed,
    work,
};
use chain_state::{Diff, Overlay, State, StateView};
use chain_tx::envelope::Admitted;

mod original;

const VOTE: u8 = 11;
const SOURCE: u8 = 12;
const FORWARD: u8 = 15;
const REVERSE: u8 = 16;

// Authority must authenticate the session register's two roots, prior
// opening, complete election, and the fresh request at this placement.
// No implementation is supplied by a voter, volunteer or receipt parser.
#[derive(Clone, Copy)]
pub(in super::super) struct Seal {
    pub roots: (B32, B32),
    pub expected: Expected,
    pub opening: Opening,
}

pub(in super::super) trait PaymentAuthority {
    // Check the original offer preimage and every bound in the seal.
    // Verify fresh signatures, current permission, grant and budget for
    // exactly this admitted action, checkpoint and first eligible session.
    fn authorized(
        &self,
        s: &dyn StateWrite,
        cx: &Cx<'_>,
        a: &Admitted,
        seal: &Seal,
        first: &Session,
    ) -> Result<(Current, lifecycle::Act), Fail>;
}

fn scope(d: &Domain, seal: &Seal) -> B32 {
    let mut b = b"6529/champion/payment-order/v1".to_vec();
    for id in [d.network, d.binding.champion, d.policy, seal.expected.vote, seal.opening.offer.winner] {
        b.extend(id);
    }
    keccak256(&b)
}

fn series_key(scope: &B32, kind: u8, tail: &[u8]) -> Vec<u8> {
    let mut b = scope.to_vec();
    b.push(kind);
    b.extend(tail);
    subkey(&keccak256(&b), kind)
}

pub(in super::super) struct Order<'a> {
    register: &'a State,
    meter: &'a Meter,
    pair_ru: u64,
    scope: B32,
    seal: Seal,
    selected: Selection,
}

impl<'a> Order<'a> {
    pub(in super::super) fn open(cx: &'a Cx<'_>, d: &Domain, register: &'a State, seal: Seal) -> Result<Self, Fail> {
        valid(register.roots() == seal.roots && seal.expected.vote == seal.opening.offer.vote)?;
        let pair_ru = cx.params.rules.prices().read().checked_mul(2).ok_or_else(invariant)?;
        let order = Self {
            register,
            meter: cx.meter,
            pair_ru,
            scope: scope(d, &seal),
            seal,
            selected: Selection::start(d, seal.expected, seal.opening)?,
        };
        let (previous, original, live) = order.lookup(order.selected.last.ordinal)?;
        valid(live && original == order.selected.last && previous != original.id)?;
        Ok(order)
    }

    // Exactly two point reads per complete step, both charged before lookup.
    // Missing rows and unresolved eligibility never count as ineligibility.
    fn lookup(&self, ordinal: u64) -> Result<(B32, Session, bool), Fail> {
        self.meter.add(self.pair_ru)?;
        let get = |k: Vec<u8>| {
            self.register.get(&k).map_err(AccessError::State)?.ok_or_else(|| Fail::field(codes::NOT_RELEASED, 0))
        };
        let raw = get(series_key(&self.scope, FORWARD, &ordinal.to_be_bytes()))?;
        if raw.len() != 86 || raw[..4] != tag(PENDING) || raw[4] != FORWARD {
            return Err(invariant());
        }
        let previous = raw[5..37].try_into().map_err(|_| invariant())?;
        let entry = Session {
            ordinal,
            id: raw[37..69].try_into().map_err(|_| invariant())?,
            starts: u64::from_be_bytes(raw[69..77].try_into().map_err(|_| invariant())?),
            ends: u64::from_be_bytes(raw[77..85].try_into().map_err(|_| invariant())?),
        };
        let eligible = match raw[85] {
            1 => false,
            2 => true,
            0 => return Err(Fail::field(codes::NOT_RELEASED, 0)),
            _ => return Err(invariant()),
        };
        let back = get(series_key(&self.scope, REVERSE, &entry.id))?;
        if back.len() != 13 || back[..4] != tag(PENDING) || back[4] != REVERSE || back[5..] != ordinal.to_be_bytes() {
            return Err(invariant());
        }
        Ok((previous, entry, eligible))
    }

    // The caller cannot name an ordinal. Once pinned, even discovery after
    // expiry can never turn a subsequent slot into the first opportunity.
    pub(in super::super) fn advance(&mut self) -> Result<bool, Fail> {
        valid(!self.selected.pinned)?;
        let n = self.selected.closed.next(self.selected.last.ordinal).ok_or_else(invariant)?;
        let (previous, row, allowed) = self.lookup(n)?;
        self.selected.advance(self.seal.expected, previous, row, n, Some(allowed))?;
        Ok(self.selected.pinned)
    }

    pub(in super::super) fn already_pinned(&self) -> bool {
        self.selected.pinned
    }

    fn first(&self, cx: &Cx<'_>, terms: &Reservation) -> Result<Session, Fail> {
        let row = self.selected.last;
        valid(
            self.selected.pinned
                && std::ptr::eq(self.meter, cx.meter)
                && terms.deadline == self.seal.opening.deadline
                && match self.selected.funded {
                    Some(scope) => {
                        terms.session == scope && terms.starts == self.selected.close && terms.ends == terms.deadline
                    }
                    None => terms.session == row.id && terms.starts == row.starts && terms.ends == row.ends,
                },
        )?;
        Ok(row)
    }
}

fn unused(s: &dyn StateWrite, key: DecisionKey, source: &B32) -> Result<(), Fail> {
    // Both keys are permanent. Never treat malformed data as absence.
    // Also refuse a source already spent by the separate direct path.
    for k in [subkey(&key.vote, VOTE), subkey(source, SOURCE), KeyBuilder::new(ACTS).u8(4).b32(source).build()] {
        require(s.get(&k).map_err(AccessError::State)?.is_none(), codes::ALREADY_EXISTS)?;
    }
    Ok(())
}

struct Proof<'a> {
    ledger: &'a Ledger<'a>,
    order: &'a Order<'a>,
    current: Current,
}

impl Evidence for Proof<'_> {
    fn close(&self, _: &dyn StateWrite, _: &Cx<'_>, vote: &B32) -> Result<(&Ledger<'_>, B32), Fail> {
        let e = self.order.seal.expected;
        valid(*vote == e.vote)?;
        Ok((self.ledger, e.cut))
    }

    fn selection(&self, _: &dyn StateWrite, _: &Cx<'_>, e: Expected, winner: B32) -> Result<&Selection, Fail> {
        valid(e == self.order.seal.expected && self.order.seal.opening.offer.winner == winner)?;
        Ok(&self.order.selected)
    }

    fn authorized(&self, _: &dyn StateWrite, _: &Cx<'_>, offer: &Offer, row: &Session) -> Result<Current, Fail> {
        valid(self.current.offer == *offer && self.current.session == row.id)?;
        Ok(self.current)
    }

    fn unused(&self, s: &dyn StateWrite, _: &Cx<'_>, key: DecisionKey, source: &B32) -> Result<(), Fail> {
        unused(s, key, source)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Funds {
    payer: u128,
    sender: B32,
    recipient: B32,
    from: u128,
    to: u128,
}

fn funds(s: &dyn StateWrite, check: &Checked, asset: &B32) -> Result<Funds, Fail> {
    let id = &check.key.champion;
    let target = &check.payment.recipient;
    let from = typed::get::<Principal, _>(s, &keys::principal(id))?;
    let to = typed::get::<Principal, _>(s, &keys::principal(target))?;
    valid(
        from.status == Principal::ACTIVE
            && from.is_champion()
            && to.status == Principal::ACTIVE
            && to.kind == Principal::PERSON
            && !to.is_champion()
            && from.anchor != to.anchor
            && money::bound_to(s, &from.anchor)? == Some(*id)
            && money::bound_to(s, &to.anchor)? == Some(*target),
    )?;
    let sender = address_word(&from.anchor);
    let recipient = address_word(&to.anchor);
    Ok(Funds {
        sender,
        recipient,
        payer: money::balance(s, HolderKind::Principal, id, asset)?,
        from: money::balance(s, HolderKind::Address, &sender, asset)?,
        to: money::balance(s, HolderKind::Address, &recipient, asset)?,
    })
}

// The original vote identifies an immutable economic choice. A fresh
// action can have a different wake, expiry and execution digest. Require
// the current action's own two writes, not an unrelated balance movement.
struct Movement {
    key: Vec<u8>,
    latest: Vec<u8>,
    digest: B32,
}

impl Movement {
    fn new(s: &dyn StateWrite, checked: &Checked, current: &Current, act: &lifecycle::Act) -> Result<Self, Fail> {
        let id = &checked.key.champion;
        let p = &checked.payment;
        valid(
            current.offer.champion == *id
                && current.offer.payment == *p
                && current.offer.winner == checked.winner
                && current.source == checked.source
                && current.session == checked.session
                && current.offer.vote == checked.key.vote
                && act.wake == current.wake
                && act.expires == current.expires
                && act.kind == 1
                && act.mandate == 0
                && p.mandate == 0
                && act.recipient == p.recipient
                && act.amount == p.amount
                && act.recipient != act.runner
                && act.recipient != act.auditor,
        )?;
        let key = KeyBuilder::new(0xe155).b32(id).u64(act.wake).u16(act.index).build();
        require(read_action(s, &key)?.is_none(), codes::ALREADY_EXISTS)?;
        if let Some(last) = crate::handlers::champion_lifecycle::latest_wake(s, id)? {
            require((act.wake, act.index) > (last.wake, last.index), codes::ALREADY_EXISTS)?;
        }
        let digest = act.digest(&checked.key.network, &current.offer.asset, id, current.offer.revision);
        let mut latest = digest.to_vec();
        latest.extend(act.leaf);
        latest.extend(current.offer.revision.to_be_bytes());
        latest.extend(act.wake.to_be_bytes());
        latest.extend(act.index.to_be_bytes());
        Ok(Self { key, latest, digest })
    }

    fn confirm(&self, s: &dyn StateWrite, id: &B32) -> Result<(), Fail> {
        let k = KeyBuilder::new(0xe157).b32(id).build();
        if read_action(s, &self.key)?.as_deref() != Some(self.digest.as_slice())
            || read_action(s, &k)?.as_deref() != Some(self.latest.as_slice())
        {
            return Err(invariant());
        }
        Ok(())
    }
}

// A single-use token borrows the immutable pre-envelope world and exact
// transaction. It cannot be copied to pay after a different state transition.
#[must_use]
pub(in super::super) struct Permit<'a, 'ctx> {
    cx: &'a Cx<'ctx>,
    base: &'a dyn StateWrite,
    item: &'a Admitted,
    at: (u64, u64),
    checked: Checked,
    funds: Funds,
    movement: Movement,
    day: Before,
    asset: B32,
}

fn fee(cx: &Cx<'_>, a: &Admitted, check: &Checked) -> Result<fees::Fee, Fail> {
    check_fee(cx)?;
    let step = cx.fee.ok_or_else(invariant)?;
    let f = step.terms().ok_or_else(invariant)?;
    let h = cx.header;
    valid(
        std::ptr::eq(h, &a.tx.header)
            && *cx.tx_id != ZERO32
            && *cx.tx_id == a.tx_id
            && a.tx.network_id == check.key.network
            && a.tx.network_id == cx.params.network_id
            && h.principal == check.key.champion
            && h.nonce != u64::MAX
            && h.rule_version == cx.params.rules.version
            && h.not_before <= cx.block.time_ms
            && cx.block.time_ms < h.expires_at
            && h.fee_mode == 3
            && h.tip_per_ru == 0
            && h.sponsor_ref == ZERO32
            && step.sponsor().is_none()
            && step.wallet().is_none()
            && f.payer() == fees::Payer::Principal
            && f.reserve() == check.reserve
            && cx.meter.max_work() == h.max_work,
    )?;
    Ok(f)
}

fn covered<'a, 'ctx>(
    s: &'a dyn StateWrite,
    a: &'a Admitted,
    cx: &'a Cx<'ctx>,
    checked: Checked,
    current: &Current,
    act: &lifecycle::Act,
) -> Result<Permit<'a, 'ctx>, Fail> {
    let f = fee(cx, a, &checked)?;
    nonce::check(s, a)?;
    unused(s, checked.key, &checked.source)?;
    let asset = cx.params.currency_asset;
    let id = &checked.key.champion;
    let now = cx.block.time_ms;
    let day = Before::load(s, id, now, &asset)?;
    let movement = Movement::new(s, &checked, current, act)?;
    let prior = funds(s, &checked, &asset)?;
    valid(
        current.offer.asset == asset
            && current.limits.max_fee == cx.header.max_fee
            && current.limits.work == cx.header.max_work
            && current.expires <= cx.header.expires_at
            && usize::try_from(current.wire_bytes).ok() == Some(a.size)
            && (current.byte_price, current.ru_price) == (f.b1(), f.b2())
            && day.totals() == (current.spent, current.fees)
            && prior.payer == f.payer_balance()
            && prior.payer == current.fee_funds
            && prior.from == current.address_funds
            && prior.to.checked_add(checked.payment.amount).is_some()
            && (cx.params.held_transfers || (cx.params.native_membership() && !cx.params.pending_credits)),
    )?;
    outflow(s, id, now, checked.reserve, checked.payment.amount)?;
    Ok(Permit { cx, base: s, item: a, at: (cx.block.height, now), checked, day, asset, funds: prior, movement })
}

// After ordinary admission checks and fee coverage, before the envelope.
// This does not enable the separate direct (NONE) profile for a voted action.
pub(in super::super) fn prepare<'a, 'ctx, A: PaymentAuthority>(
    s: &'a dyn StateWrite,
    a: &'a Admitted,
    cx: &'a Cx<'ctx>,
    count: admission::CountInputs<'_, '_>,
    order: &Order<'_>,
    original_act: &lifecycle::Act,
    auth: &A,
) -> Result<Permit<'a, 'ctx>, Fail> {
    let admission::CountInputs { domain: d, snapshot, reservation: terms, .. } = count;
    let crate::Signer::SessionKey { key_id, grant_id, grant } = cx.signer else {
        return Err(Fail::field(codes::KEY_TYPE_NOT_ALLOWED, 0));
    };
    let h = cx.header;
    require(
        h.key_type == 2
            && h.key_id == *key_id
            && h.key_id != ZERO32
            && h.auth_ref == *grant_id
            && h.auth_ref != ZERO32
            && h.principal == d.binding.champion
            && grant.grantor == h.principal
            && grant.grantee_kind == chain_tx::ops::GRANTEE_KEY
            && grant.grantee == *key_id
            && grant.ops == [lifecycle::ACT]
            && grant.live_at(cx.block.time_ms)
            && a.tx.op_type == lifecycle::ACT
            && a.op.code() == lifecycle::ACT,
        codes::OP_NOT_GRANTED,
    )?;
    let first = order.first(cx, terms)?;
    let (current, act) = auth.authorized(s, cx, a, &order.seal, &first)?;
    let view = snapshot.view(cx.meter)?;
    let proof = Proof { ledger: view.ledger(), order, current };
    let checked = admission::payment(s, cx, count, &proof)?;
    original::verify(d, &order.seal, &checked, original_act)?;
    covered(s, a, cx, checked, &current, &act)
}

impl Permit<'_, '_> {
    // Add to the ordinary envelope bound on both branches, before entry.
    // Two 35-byte keys, values 167 and 37, plus two 64-byte record costs.
    pub(in super::super) fn growth(&self) -> u64 {
        402 + if self.day.totals() == (0, 0) { 285 } else { 0 }
    }

    // Use this bound for both the initial meter and the fee calculation
    // that omits the handler's writes on a rule refusal.
    pub(in super::super) fn envelope_bytes(&self, envelope: &Diff) -> Result<u64, Fail> {
        work::new_state_bytes(self.base, envelope)?.checked_add(self.growth()).ok_or_else(invariant)
    }

    fn record(&self, s: &mut dyn StateWrite, code: u16, paid: u128) -> Result<(), Fail> {
        let c = &self.checked;
        unused(s, c.key, &c.source)?;
        let amount = if code == codes::OK { c.payment.amount } else { 0 };
        self.day.commit(s, &c.key.champion, self.at.1, &self.asset, amount, paid)?;
        let mut value = tag(PENDING).to_vec();
        value.push(VOTE);
        for id in [c.source, c.winner, c.session, c.payment.recipient] {
            value.extend(id);
        }
        value.extend(c.payment.amount.to_be_bytes());
        value.extend(paid.to_be_bytes());
        value.extend(code.to_be_bytes());
        let mut back = tag(PENDING).to_vec();
        back.push(SOURCE);
        back.extend(c.key.vote);
        s.set(&subkey(&c.key.vote, VOTE), value).map_err(AccessError::State)?;
        s.set(&subkey(&c.source, SOURCE), back).map_err(AccessError::State)?;
        // The voted path precharges the bounded duty reads and commits.
        // This is still the private fee overlay. Any failure discards it all.
        if self.item.tx.op_type == lifecycle::ACT && self.item.tx.op_version == lifecycle::voted::VERSION {
            crate::handlers::champion_governance::authority_history::discharge(
                s,
                &self.cx.params.network_id,
                &c.key.champion,
                &c.key.vote,
            )?;
        }
        Ok(())
    }
}

// At the ordinary fee boundary replace, never follow, the fees::pay call.
// baseline is the nonce-bearing envelope immediately after reservation.
// done is the ordinary selected result: on any late failure the entire
// child must already have been dropped. No changes escape on an error.
pub(in super::super) fn settle(permit: Permit<'_, '_>, baseline: &Diff, done: Executed) -> Result<Executed, Fail> {
    publish(permit, baseline, done).map_err(|e| match e {
        Fail::Rule(_) => invariant(),
        other => other,
    })
}

fn publish(permit: Permit<'_, '_>, baseline: &Diff, done: Executed) -> Result<Executed, Fail> {
    let cx = permit.cx;
    let a = permit.item;
    let base = permit.base;
    let h = cx.header;
    let c = &permit.checked;
    let paid_ok = done.code == codes::OK;
    let meter = cx.meter;
    let asset = &permit.asset;
    let now = cx.block.time_ms;
    let step = cx.fee.ok_or_else(invariant)?;
    let f = fee(cx, a, c)?;
    let expected_bytes = permit.envelope_bytes(baseline)?;
    let work = if meter.out_of_work() {
        if done.code != codes::WORK_EXHAUSTED {
            return Err(invariant());
        }
        h.max_work
    } else {
        if done.code == codes::WORK_EXHAUSTED {
            return Err(invariant());
        }
        let discarded = if paid_ok { 0 } else { meter.handler_bytes() };
        meter
            .ru_used()
            .checked_sub(discarded.checked_mul(u64::from(cx.params.state_ru_per_byte)).ok_or_else(invariant)?)
            .ok_or_else(invariant)?
    };
    if permit.at != (cx.block.height, now)
        || now >= c.until
        || *asset != cx.params.currency_asset
        || done.fee.is_some()
        || done.ru_used != work
        || done.ru_used > h.max_work
        || done.op_work != meter.op_work()
        || done.envelope_bytes != expected_bytes
        || done.envelope_bytes != meter.envelope_bytes()
        || done.handler_bytes != (if paid_ok { meter.handler_bytes() } else { 0 })
        || (!paid_ok && &done.diff != baseline)
    {
        return Err(invariant());
    }
    let (owner, key, lane) = nonce::namespace(base, a)?;
    let next = h.nonce.checked_add(1).ok_or_else(invariant)?;
    let mut expected = permit.funds;
    expected.payer = expected.payer.checked_sub(f.reserve()).ok_or_else(invariant)?;
    let check_nonce = |s: &dyn StateWrite| -> Result<(), Fail> {
        if nonce::expected(s, &owner, &key, lane)? != next {
            return Err(invariant());
        }
        Ok(())
    };
    let mut parent = Overlay::new(base);
    parent.absorb(baseline.clone());
    check_nonce(&parent)?;
    if funds(&parent, c, asset)? != expected {
        return Err(invariant());
    }
    unused(&parent, c.key, &c.source)?;
    let mut selected = Overlay::new(base);
    selected.absorb(done.diff);
    check_nonce(&selected)?;
    if paid_ok {
        permit.movement.confirm(&selected, &c.key.champion)?;
        expected.from = expected.from.checked_sub(c.payment.amount).ok_or_else(invariant)?;
        expected.to = expected.to.checked_add(c.payment.amount).ok_or_else(invariant)?;
    }
    if funds(&selected, c, asset)? != expected {
        return Err(invariant());
    }
    let cost = fees::pay(&mut selected, a, step, done.ru_used, done.code, now)?;
    expected.payer = permit.funds.payer.checked_sub(cost.charge).ok_or_else(invariant)?;
    if cost.charge == 0
        || cost.tip != 0
        || cost.base != cost.charge
        || cost.charge.checked_add(cost.refund) != Some(c.reserve)
        || funds(&selected, c, asset)? != expected
    {
        return Err(invariant());
    }
    let mut spent = Overlay::new(&selected);
    permit.record(&mut spent, done.code, cost.charge)?;
    if work::new_state_bytes(&selected, spent.diff())? != permit.growth() {
        return Err(invariant());
    }
    let changes = spent.into_diff();
    selected.absorb(changes);
    Ok(Executed { diff: selected.into_diff(), fee: Some(cost), ..done })
}

// Only the private joint fixture can supply these synthetic issuer facts.
// It uses admission::payment on the same real snapshot as the normal reader.
#[cfg(test)]
pub(in super::super) fn fixture(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    snapshot: &Snapshot,
    d: &Domain,
    p: &Plan,
    r: Tariff,
    terms: &Reservation,
) -> Result<Checked, Fail> {
    let view = snapshot.view(cx.meter)?;
    let (mut seal, first, current) = tests::seed(
        s,
        cx,
        d,
        p,
        view.ledger(),
        snapshot.cut(),
        (terms.session, terms.starts, terms.ends, terms.deadline),
    )?;
    let rows = tests::registry(d, &mut seal, first);
    let mut order = Order::open(cx, d, &rows, seal)?;
    valid(order.advance()? && order.first(cx, terms)? == first)?;
    let proof = Proof { ledger: view.ledger(), order: &order, current };
    let count = admission::CountInputs { domain: d, snapshot, plan: p, rate: r, reservation: terms };
    admission::payment(s, cx, count, &proof)
}

#[cfg(test)]
mod tests {
    use super::super::super::tests::with_completed;
    use super::*;
    use crate::{
        meter::Metered,
        typed::{AddressBinding, Champion},
        Signer,
    };
    use chain_tx::{
        champions::PRINCIPAL_CHAMPION,
        envelope::SignedTx,
        header::TxHeader,
        ops::{Op, ProfileReplace},
    };

    pub(super) fn seed(
        s: &dyn StateWrite,
        cx: &Cx<'_>,
        d: &Domain,
        p: &Plan,
        ledger: &Ledger<'_>,
        cut: B32,
        timing: (B32, u64, u64, u64),
    ) -> Result<(Seal, Session, Current), Fail> {
        let facts = super::super::cases::facts(s, cx, d, p, ledger, cut, timing)?;
        let expected = checkpoint(s, d, &cut)?.expected;
        let selected = facts.selection(s, cx, expected, d.ranked[1])?;
        let current = facts.authorized(s, cx, &selected.opening.offer, &selected.last)?;
        let seal = Seal { roots: (ZERO32, ZERO32), expected, opening: selected.opening };
        Ok((seal, selected.last, current))
    }

    fn put(rows: &mut State, context: &B32, previous: B32, v: Session, status: u8) {
        let mut value = tag(PENDING).to_vec();
        value.push(FORWARD);
        value.extend(previous);
        value.extend(v.id);
        value.extend(v.starts.to_be_bytes());
        value.extend(v.ends.to_be_bytes());
        value.push(status);
        rows.set(&series_key(context, FORWARD, &v.ordinal.to_be_bytes()), value).unwrap();
        let mut back = tag(PENDING).to_vec();
        back.push(REVERSE);
        back.extend(v.ordinal.to_be_bytes());
        rows.set(&series_key(context, REVERSE, &v.id), back).unwrap();
    }

    pub(super) fn registry(d: &Domain, seal: &mut Seal, first: Session) -> State {
        let mut rows = State::new();
        let key = scope(d, seal);
        put(&mut rows, &key, [50; 32], seal.opening.original, 2);
        put(&mut rows, &key, seal.opening.original.id, first, 2);
        seal.roots = rows.roots();
        rows
    }

    fn inputs(
        s: &dyn StateWrite,
        cx: &Cx<'_>,
        d: &Domain,
        p: &Plan,
        ledger: &Ledger<'_>,
        cut: B32,
    ) -> Result<(Seal, Session, Current), Fail> {
        let width = u64::from(cx.params.slot_ms);
        seed(s, cx, d, p, ledger, cut, ([52; 32], p.session_start * width, (p.cutoff + 2) * width, p.cutoff * width))
    }

    #[test]
    fn both_register_roots_and_each_reverse_mapping_are_required() {
        with_completed(|s, cx, d, p, _, ledger, cut| {
            let (mut seal, first, _) = inputs(s, cx, d, p, ledger, cut)?;
            let mut rows = registry(d, &mut seal, first);
            for which in [0, 1] {
                let mut wrong = seal;
                if which == 0 {
                    wrong.roots.0[0] ^= 1;
                } else {
                    wrong.roots.1[0] ^= 1;
                }
                assert!(Order::open(cx, d, &rows, wrong).is_err());
            }
            let key = scope(d, &seal);
            let alias = Session { ordinal: first.ordinal + 1, ..first };
            put(&mut rows, &key, first.id, alias, 2);
            seal.roots = rows.roots();
            let mut order = Order::open(cx, d, &rows, seal)?;
            assert!(order.advance().is_err());
            assert!(!order.selected.pinned);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn gaps_pending_rows_and_bad_predecessors_cannot_be_skipped() {
        with_completed(|s, cx, d, p, _, ledger, cut| {
            let (mut seal, first, _) = inputs(s, cx, d, p, ledger, cut)?;
            let key = scope(d, &seal);
            for case in 0..5 {
                let mut rows = State::new();
                put(&mut rows, &key, [50; 32], seal.opening.original, 2);
                match case {
                    0 => {}
                    1 => put(&mut rows, &key, seal.opening.original.id, first, 0),
                    2 => put(&mut rows, &key, [90; 32], first, 2),
                    3 => put(&mut rows, &key, seal.opening.original.id, first, 3),
                    _ => {
                        put(&mut rows, &key, seal.opening.original.id, first, 2);
                        let k = series_key(&key, FORWARD, &first.ordinal.to_be_bytes());
                        let mut raw = rows.get(&k).unwrap().unwrap();
                        raw.push(0);
                        rows.set(&k, raw).unwrap();
                    }
                }
                let later = Session { id: [53; 32], ordinal: 43, ..first };
                put(&mut rows, &key, first.id, later, 2);
                seal.roots = rows.roots();
                let mut order = Order::open(cx, d, &rows, seal)?;
                assert!(order.advance().is_err());
                assert_eq!(order.selected.last.id, seal.opening.original.id);
                assert!(order.advance().is_err());
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn only_proved_skips_precede_the_overlapping_first_session() {
        with_completed(|s, cx, d, p, _, ledger, cut| {
            let (mut seal, first, _) = inputs(s, cx, d, p, ledger, cut)?;
            let key = scope(d, &seal);
            let ended = Session { starts: seal.opening.original.ends, ends: d.binding.closes, ..first };
            let mut rows = registry(d, &mut seal, ended);
            let denied = Session { id: [53; 32], ordinal: 43, starts: d.binding.closes - 1, ..first };
            let pinned = Session { id: [54; 32], ordinal: 44, ends: cx.block.time_ms, ..denied };
            let newer = Session { id: [55; 32], ordinal: 45, ..first };
            put(&mut rows, &key, ended.id, denied, 1);
            put(&mut rows, &key, denied.id, pinned, 2);
            put(&mut rows, &key, pinned.id, newer, 2);
            seal.roots = rows.roots();
            let used = cx.meter.ru_used();
            let mut order = Order::open(cx, d, &rows, seal)?;
            assert!(!order.advance()?);
            assert!(!order.advance()?);
            assert!(order.advance()?);
            assert_eq!(order.selected.last.id, pinned.id);
            assert_eq!(order.selected.last.ends, cx.block.time_ms);
            assert!(order.advance().is_err());
            assert_eq!(cx.meter.ru_used() - used, 8 * cx.params.rules.prices().read());
            Ok(())
        })
        .unwrap();
    }

    // Unsigned economic fixture. Like product::tests::Example::execute,
    // use only the ordinary profile fee terms. No profile dispatch, ACT
    // signature, grant or voter authority is produced by this test.
    const FUNDS: u128 = 100_000_000_000_000_000_000;
    const RU: u128 = 1_600_000_000_000;
    const MAX: u64 = 1_000_000;
    const SIZE: usize = 1049;
    const SOURCE_ID: B32 = [59; 32];

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Path {
        Apply,
        Deny,
        ReplacementSession,
        Exhaust,
        Short,
        AlteredAmount,
        LostDiscard,
        WrongDigest,
        WrongTarget,
        WrongNonce,
        AlreadyCharged,
        CorruptDay,
        MissingGrowth,
    }

    fn prepare_balances(s: &mut dyn StateWrite, id: B32, asset: B32) -> Result<(), Fail> {
        for (who, flags) in [(id, PRINCIPAL_CHAMPION), ([7; 32], 0)] {
            let anchor = [who[0]; 20];
            typed::put(
                s,
                &keys::principal(&who),
                &Principal { kind: Principal::PERSON, status: Principal::ACTIVE, anchor, flags, ..Default::default() },
            )?;
            typed::put(
                s,
                &keys::address_binding(&anchor),
                &AddressBinding { principal_id: who, via: 1, ..Default::default() },
            )?;
        }
        typed::put(
            s,
            &keys::champion(&id),
            &Champion { founder: [17; 32], charter_hash: [18; 32], daily_out_cap: FUNDS, ..Default::default() },
        )?;
        money::credit(s, HolderKind::Principal, &id, &asset, FUNDS)?;
        money::credit(s, HolderKind::Address, &address_word(&[id[0]; 20]), &asset, 100)?;
        Ok(())
    }

    fn attempt(
        s: &dyn StateWrite,
        base: &Cx<'_>,
        (d, p, r): (&Domain, &Plan, Tariff),
        (ledger, cut): (&Ledger<'_>, B32),
        path: Path,
        tx_id: B32,
        source: B32,
    ) -> Result<Executed, Fail> {
        use crate::handlers::champion_governance::decisions::write as write_action;
        let id = d.binding.champion;
        let address = [id[0]; 20];
        let signer = Signer::Wallet { address };
        let header = TxHeader {
            principal: id,
            key_type: 1,
            key_id: address_word(&address),
            rule_version: 19,
            fee_mode: 3,
            nonce: nonce::expected(s, &id, &address_word(&address), 0)?,
            max_work: MAX,
            max_fee: 10_000_000_000_000_000_000,
            expires_at: d.binding.expires,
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
        let a = Admitted { tx, op, tx_id, size: SIZE };
        let rules = fees::FeeRules::v1();
        let b = fees::BlockFees {
            fee_rules: &rules,
            base_fees: rules.first_base_fees(),
            ru_so_far: 0,
            proposer: ([45; 32], [46; 32]),
        };
        let step = fees::FeeStep::new(&b, false, &base.params.rules);
        let price = u64::from(base.params.state_ru_per_byte);
        let meter = Meter::new(MAX, 0, price);
        let cx = Cx {
            header: &a.tx.header,
            tx_id: &a.tx_id,
            signer: &signer,
            block: base.block,
            params: base.params,
            tdh: base.tdh,
            rosters: base.rosters,
            meter: &meter,
            fee: Some(&step),
            entry_ordinal: base.entry_ordinal,
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let now = cx.block.time_ms;
        let f = fees::cover(s, &a, &step, 0, now)?;
        fees::account_checks(s, &a, &step, now)?;
        fees::block_budget(&step, MAX)?;
        let (mut seal, mut first, mut current) = inputs(s, &cx, d, p, ledger, cut)?;
        if path == Path::ReplacementSession {
            first.id = [70; 32];
            current.session = first.id;
        }
        current.source = source;
        current.limits = Limits {
            per_act: 7,
            per_day: 100,
            total_out: FUNDS,
            max_fee: cx.header.max_fee,
            work: MAX,
            bytes: SIZE as u32,
        };
        seal.opening.limits = current.limits;
        current.wire_bytes = SIZE as u32;
        current.byte_price = f.b1();
        current.ru_price = f.b2();
        current.remaining = if path == Path::Short { f.reserve() + 6 } else { FUNDS };
        current.address_funds = money::balance(s, HolderKind::Address, &address_word(&address), &p.asset)?;
        current.fee_funds = money::balance(s, HolderKind::Principal, &id, &p.asset)?;
        (current.spent, current.fees) = Before::load(s, &id, now, &p.asset)?.totals();
        let rows = registry(d, &mut seal, first);
        let mut order = Order::open(&cx, d, &rows, seal)?;
        assert!(order.advance()?);
        let proof = Proof { ledger, order: &order, current };
        let checked = super::super::check(s, &cx, d, p, r, &proof)?;
        let act = lifecycle::Act {
            wake: now / DAY_MS,
            index: 1,
            kind: 1,
            recipient: [7; 32],
            amount: if path == Path::AlteredAmount { 8 } else { 7 },
            mandate: 0,
            leaf: [8; 32],
            runner: [5; 32],
            auditor: [6; 32],
            expires: current.expires,
        };
        let permit = covered(s, &a, &cx, checked, &current, &act)?;
        assert_eq!(permit.growth(), if current.fees == 0 { 687 } else { 402 });
        let mut tx = Overlay::new(s);
        if path != Path::WrongNonce {
            nonce::consume(&mut tx, &a)?;
        }
        let bytes = permit.envelope_bytes(tx.diff())?;
        meter.envelope(bytes - if path == Path::MissingGrowth { 1 } else { 0 })?;
        fees::take_reserve(&mut tx, &a, &step, &p.asset)?;
        let baseline = tx.diff().clone();

        // Attempt the debit, credit and current-wake rows even in a child
        // that is about to fail. Only the selected, clean branch can settle.
        let mut child = Overlay::new(&tx);
        meter.add(30_000)?;
        {
            let mut m = Metered::new(&mut child, &tx, &meter);
            money::debit(&mut m, HolderKind::Address, &permit.funds.sender, &p.asset, 7)?;
            let recipient = if path == Path::WrongTarget { [6; 20] } else { [7; 20] };
            money::credit_address(&mut m, &recipient, 7, &id, cx.block, cx.params)?;
            let mut digest = act.digest(&d.network, &p.asset, &id, d.binding.version);
            assert_ne!(digest, permit.checked.winner);
            if path == Path::WrongDigest {
                digest[0] ^= 1;
            }
            let effect = KeyBuilder::new(0xe155).b32(&id).u64(act.wake).u16(act.index).build();
            write_action(&mut m, &effect, &digest)?;
            let mut latest = digest.to_vec();
            latest.extend(act.leaf);
            latest.extend(d.binding.version.to_be_bytes());
            latest.extend(act.wake.to_be_bytes());
            latest.extend(act.index.to_be_bytes());
            write_action(&mut m, &KeyBuilder::new(0xe157).b32(&id).build(), &latest)?;
            if path == Path::CorruptDay {
                let day = KeyBuilder::new(0xe156).b32(&id).u64(act.wake).build();
                write_action(&mut m, &day, &0u128.to_be_bytes())?;
            }
        }
        assert!(meter.handler_bytes() > 0);
        let delta = child.into_diff();
        let code = match path {
            Path::Deny | Path::LostDiscard => codes::FIELD_RULE,
            Path::Exhaust => {
                assert!(meter.add(MAX).is_err());
                codes::WORK_EXHAUSTED
            }
            _ => codes::OK,
        };
        let success = code == codes::OK;
        if success || path == Path::LostDiscard {
            tx.absorb(delta);
        }
        let ru_used = match path {
            Path::Exhaust => MAX,
            Path::Deny | Path::LostDiscard => meter.ru_used() - meter.handler_bytes() * price,
            _ => meter.ru_used(),
        };
        let fee = if path == Path::AlreadyCharged { Some(f.charge(ru_used, code).unwrap()) } else { None };
        let done = Executed {
            code,
            detail: 0,
            ru_used,
            op_work: meter.op_work(),
            envelope_bytes: meter.envelope_bytes(),
            handler_bytes: if success { meter.handler_bytes() } else { 0 },
            diff: tx.into_diff(),
            fee,
        };
        settle(permit, &baseline, done)
    }

    fn terminal(path: Path, expected: u16) {
        with_completed(|s, cx, d, p, r, ledger, cut| {
            let id = d.binding.champion;
            let asset = p.asset;
            let vote = digest(d)?;
            let actor = address_word(&[id[0]; 20]);
            let whom = address_word(&[7; 20]);
            let mut world = Overlay::new(&*s);
            prepare_balances(&mut world, id, asset)?;
            let pool = |state: &dyn StateWrite| money::balance(state, HolderKind::System, &fees::fee_pool(), &asset);
            let prior = pool(&world)?;
            let nonce = nonce::expected(&world, &id, &actor, 0)?;
            let result = attempt(&world, cx, (d, p, r), (ledger, cut), path, [66; 32], SOURCE_ID)?;
            assert_eq!(result.code, expected);
            let applied = expected == codes::OK;
            let amount = if applied { 7 } else { 0 };
            assert_eq!(result.handler_bytes > 0, applied);
            // One cold Nonce (70-byte key, 12-byte value, 64-byte overhead).
            assert_eq!(result.envelope_bytes, 146 + 687);
            let priced = result.op_work
                + (result.envelope_bytes + result.handler_bytes) * u64::from(cx.params.state_ru_per_byte);
            assert_eq!(result.ru_used, priced.min(MAX));
            assert_eq!(result.ru_used == MAX, path == Path::Exhaust);
            let cost = result.fee.unwrap();
            assert_eq!(cost.tip, 0);
            assert_eq!(cost.charge, cost.base);
            assert_eq!(cost.charge, RU * (100 * SIZE as u128 + u128::from(result.ru_used)));
            assert_eq!(cost.charge + cost.refund, RU * (100 * SIZE as u128 + u128::from(MAX)));
            assert_eq!(cost.refund == 0, path == Path::Exhaust);
            let growth = work::new_state_bytes(&world, &result.diff)?;
            assert_eq!(result.envelope_bytes + result.handler_bytes, growth);
            world.absorb(result.diff);
            assert_eq!(nonce::expected(&world, &id, &actor, 0)?, nonce + 1);
            assert_eq!(pool(&world)?, prior + cost.charge);
            assert_eq!(money::balance(&world, HolderKind::Principal, &id, &asset)?, FUNDS - cost.charge);
            assert_eq!(money::balance(&world, HolderKind::Address, &actor, &asset)?, 100 - amount);
            assert_eq!(money::balance(&world, HolderKind::Address, &whom, &asset)?, amount);
            let now = cx.block.time_ms;
            assert_eq!(Before::load(&world, &id, now, &asset)?.totals(), (amount, cost.charge));
            let last = KeyBuilder::new(0xe157).b32(&id).build();
            let effect = KeyBuilder::new(0xe155).b32(&id).u64(now / DAY_MS).u16(1).build();
            for k in [last, effect] {
                assert_eq!(read_action(&world, &k)?.is_some(), applied);
            }

            let forward = world.get(&subkey(&vote, VOTE)).unwrap().unwrap();
            assert_eq!(forward.len(), 167);
            assert_eq!(&forward[..4], &tag(PENDING));
            assert_eq!(forward[4], VOTE);
            assert_eq!(forward[5..37], SOURCE_ID);
            assert_eq!(forward[37..69], d.ranked[1]);
            assert_eq!(forward[69..101], [52; 32]);
            assert_eq!(forward[101..133], [7; 32]);
            assert_eq!(forward[133..149], 7u128.to_be_bytes());
            assert_eq!(forward[149..165], cost.charge.to_be_bytes());
            assert_eq!(forward[165..167], expected.to_be_bytes());
            let reverse = world.get(&subkey(&SOURCE_ID, SOURCE)).unwrap().unwrap();
            assert_eq!(reverse.len(), 37);
            assert_eq!(&reverse[..4], &tag(PENDING));
            assert_eq!(reverse[4], SOURCE);
            assert_eq!(reverse[5..], vote);

            // Re-price against the new balances and nonce. A different
            // submission ID or independently approved source cannot reset
            // the consumed decision. Nor can that source pay a second one.
            let old = world.diff().clone();
            for (path, source) in
                [(Path::Apply, SOURCE_ID), (Path::Apply, [60; 32]), (Path::ReplacementSession, [62; 32])]
            {
                let denied = attempt(&world, cx, (d, p, r), (ledger, cut), path, [67; 32], source);
                assert!(matches!(denied,Err(Fail::Rule(e)) if e.code==codes::ALREADY_EXISTS));
            }
            let other = DecisionKey { network: d.network, champion: id, vote: [61; 32] };
            assert!(matches!(unused(&world,other,&SOURCE_ID),
                Err(Fail::Rule(e)) if e.code==codes::ALREADY_EXISTS));
            assert_eq!(world.diff(), &old);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn applied_once_debits_only_the_exact_recipient_and_one_network_fee() {
        terminal(Path::Apply, codes::OK);
    }

    #[test]
    fn late_refusal_rolls_back_the_payment_and_retains_one_fee_and_both_spends() {
        terminal(Path::Deny, codes::FIELD_RULE);
    }

    #[test]
    fn exhausted_work_keeps_the_reserve_and_cannot_reopen_the_winner() {
        terminal(Path::Exhaust, codes::WORK_EXHAUSTED);
    }

    #[test]
    fn short_budget_or_altered_amount_never_advances_nonce_or_consumes_permission() {
        with_completed(|s, cx, d, p, r, ledger, cut| {
            let mut world = Overlay::new(&*s);
            prepare_balances(&mut world, d.binding.champion, p.asset)?;
            let before = world.diff().clone();
            for (path, code) in [(Path::Short, codes::LIMIT), (Path::AlteredAmount, codes::FIELD_RULE)] {
                let denied = attempt(&world, cx, (d, p, r), (ledger, cut), path, [66; 32], SOURCE_ID);
                assert!(matches!(denied,Err(Fail::Rule(e)) if e.code==code));
                assert_eq!(world.diff(), &before);
            }
            let done = attempt(&world, cx, (d, p, r), (ledger, cut), Path::Apply, [67; 32], SOURCE_ID)?;
            assert_eq!(done.code, codes::OK);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn partial_or_already_charged_diffs_cannot_publish_even_a_nonce() {
        with_completed(|s, cx, d, p, r, ledger, cut| {
            let mut world = Overlay::new(&*s);
            prepare_balances(&mut world, d.binding.champion, p.asset)?;
            let before = world.diff().clone();
            for path in [
                Path::LostDiscard,
                Path::WrongDigest,
                Path::WrongTarget,
                Path::WrongNonce,
                Path::AlreadyCharged,
                Path::CorruptDay,
                Path::MissingGrowth,
            ] {
                let denied = attempt(&world, cx, (d, p, r), (ledger, cut), path, [66; 32], SOURCE_ID);
                assert!(matches!(denied, Err(Fail::Stop(_))), "{path:?}");
                assert_eq!(world.diff(), &before);
            }
            let done = attempt(&world, cx, (d, p, r), (ledger, cut), Path::Apply, [67; 32], SOURCE_ID)?;
            assert_eq!(done.code, codes::OK);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn either_occupied_key_or_directly_spent_source_is_terminal() {
        with_completed(|s, _, d, _, _, _, _| {
            let vote = digest(d)?;
            let item = DecisionKey { network: d.network, champion: d.binding.champion, vote };
            unused(s, item, &SOURCE_ID)?;
            for k in
                [subkey(&vote, VOTE), subkey(&SOURCE_ID, SOURCE), KeyBuilder::new(ACTS).u8(4).b32(&SOURCE_ID).build()]
            {
                let mut world = Overlay::new(&*s);
                // All three keys are 35 bytes. The direct source uses ACTS.
                assert_eq!(k.len(), 35);
                let mut record = tag(PENDING).to_vec();
                record.push(0);
                if k == KeyBuilder::new(ACTS).u8(4).b32(&SOURCE_ID).build() {
                    let before = world.diff().clone();
                    assert_eq!((&world as &dyn StateWrite).get(&k).unwrap(), None);
                    assert_eq!(world.set(&k, record), Err(chain_state::StateError::ValueFamily));
                    assert_eq!(world.diff(), &before);
                    assert_eq!((&world as &dyn StateWrite).get(&k).unwrap(), None);
                    unused(&world, item, &SOURCE_ID)?;
                    crate::handlers::champion_governance::decisions::write(&mut world, &k, &[0])?;
                } else {
                    world.set(&k, record).unwrap();
                }
                assert!((&world as &dyn StateWrite).get(&k).unwrap().is_some());
                assert!(matches!(unused(&world,item,&SOURCE_ID),
                    Err(Fail::Rule(e)) if e.code==codes::ALREADY_EXISTS));
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn a_previous_fee_only_day_reuses_both_totals_and_adds_exactly_two_records() {
        with_completed(|s, cx, d, p, r, ledger, cut| {
            let id = d.binding.champion;
            let now = cx.block.time_ms;
            let mut world = Overlay::new(&*s);
            prepare_balances(&mut world, id, p.asset)?;
            // Existing independent payment refusal. No new vote receipt.
            money::debit(&mut world, HolderKind::Principal, &id, &p.asset, RU)?;
            fees::pool_add(&mut world, &p.asset, RU)?;
            let fresh = Before::load(&world, &id, now, &p.asset)?;
            fresh.commit(&mut world, &id, now, &p.asset, 0, RU)?;
            let done = attempt(&world, cx, (d, p, r), (ledger, cut), Path::Apply, [66; 32], SOURCE_ID)?;
            let mut envelope = Overlay::new(&world);
            let key = address_word(&[id[0]; 20]);
            let n = nonce::expected(&world, &id, &key, 0)?;
            nonce::consume_in(&mut envelope, &id, &key, 0, n)?;
            assert_eq!(done.envelope_bytes, work::new_state_bytes(&world, envelope.diff())? + 402);
            drop(envelope);
            let total = RU + done.fee.unwrap().charge;
            world.absorb(done.diff);
            assert_eq!(Before::load(&world, &id, now, &p.asset)?.totals(), (7, total));
            assert_eq!(money::balance(&world, HolderKind::Principal, &id, &p.asset)?, FUNDS - total);
            Ok(())
        })
        .unwrap();
    }
}

pub(in super::super) mod series;
pub(crate) use series::validate_session;
pub(in super::super) mod approved;
