//! The funding, vote book and cursor for an ordinary paid count.
use super::funding::Portion;
use super::tally::Tally;
use super::*;
use crate::{fees, money};
use chain_state::keys::HolderKind;

// E161 by itself is already used for the aggregate. Auxiliary keys
// add exactly one byte after the digest; their values still carry v2.
fn subkey(id: &B32, tag: u8) -> Vec<u8> {
    KeyBuilder::new(PENDING).b32(id).u8(tag).build()
}

fn vault(network: &B32, id: &B32) -> B32 {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut name = String::from("CHAMPION_COUNT_V2/");
    for &v in network.iter().chain(id) {
        name.push(char::from(HEX[usize::from(v >> 4)]));
        name.push(char::from(HEX[usize::from(v & 15)]));
    }
    fees::system_account(&name)
}

fn book(d: &Domain, p: &Plan, rate: Tariff) -> Result<Vec<u8>, Fail> {
    if p.commitment() != d.plan {
        return Err(invariant());
    }
    let mut bytes = tag(PENDING).to_vec();
    bytes.extend(d.canonical()?);
    bytes.extend(rate.bytes());
    bytes.extend(p.owner);
    bytes.extend(p.asset);
    bytes.extend(p.allocation);
    for n in [p.bound, p.pairs, p.close_slot, p.per_slot, p.session_start, p.cutoff, p.proof_slots, p.signing_slots] {
        bytes.extend(n.to_be_bytes());
    }
    for n in [p.per_page, p.per_pair, p.empty, p.finish] {
        bytes.extend(n.to_be_bytes());
    }
    Ok(bytes)
}

fn check_book(s: &dyn StateWrite, id: &B32, d: &Domain, p: &Plan, rate: Tariff) -> Result<(), Fail> {
    let b = s.get(&subkey(id, 1)).map_err(AccessError::State)?.ok_or_else(invariant)?;
    if b != book(d, p, rate)? || digest(d)? != *id {
        return Err(invariant());
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Decision {
    Pending,
    Empty,
    Rejected,
    Winner(B32),
}

// A single row must authenticate both the frozen cut and the entire
// running sum. A caller cannot independently replace the observed count.
struct Cursor {
    cut: B32,
    index: u64,
    spent: u128,
    outcome: Decision,
    tally: Tally,
}

impl Cursor {
    fn init(d: &Domain) -> Result<Self, Fail> {
        Ok(Self { cut: ZERO32, index: 0, spent: 0, outcome: Decision::Pending, tally: Tally::new(d)? })
    }

    fn bytes(&self) -> Vec<u8> {
        let mut b = tag(PENDING).to_vec();
        b.extend(self.cut);
        b.extend(self.index.to_be_bytes());
        b.extend(self.spent.to_be_bytes());
        let (status, winner) = match self.outcome {
            Decision::Pending => (0, ZERO32),
            Decision::Empty => (1, ZERO32),
            Decision::Rejected => (2, ZERO32),
            Decision::Winner(id) => (3, id),
        };
        b.push(status);
        b.extend(winner);
        b.extend(self.tally.bytes());
        b
    }

    fn read(s: &dyn StateWrite, d: &Domain, id: &B32) -> Result<Self, Fail> {
        let b = s.get(&subkey(id, 2)).map_err(AccessError::State)?.ok_or_else(invariant)?;
        if b.len() < 93 || b[..4] != tag(PENDING) {
            return Err(invariant());
        }
        let cut = b[4..36].try_into().map_err(|_| invariant())?;
        let index = u64::from_be_bytes(b[36..44].try_into().map_err(|_| invariant())?);
        let spent = u128::from_be_bytes(b[44..60].try_into().map_err(|_| invariant())?);
        let winner: B32 = b[61..93].try_into().map_err(|_| invariant())?;
        let outcome = match (b[60], winner == ZERO32) {
            (0, true) => Decision::Pending,
            (1, true) => Decision::Empty,
            (2, true) => Decision::Rejected,
            (3, false) => Decision::Winner(winner),
            _ => return Err(invariant()),
        };
        let tally = Tally::parse(d, &b[93..])?;
        let row = Self { cut, index, spent, outcome, tally };
        if (index == 0 && b != Self::init(d)?.bytes()) || (index != 0 && cut == ZERO32) || row.bytes() != b {
            return Err(invariant());
        }
        Ok(row)
    }
    fn put(&self, s: &mut dyn StateWrite, id: &B32) -> Result<(), Fail> {
        s.set(&subkey(id, 2), self.bytes()).map_err(AccessError::State)?;
        Ok(())
    }
    fn checkpoint(&self, id: B32, cut: B32) -> Progress {
        Progress {
            expected: Expected { vote: id, cut, index: self.index, prior: keccak256(&self.bytes()) },
            observed: self.tally.counts().1,
            finished: self.outcome != Decision::Pending,
        }
    }
}

// The trusted execution boundary is distinct from storage. An eligibility
// proof is current at cast. An opening authorization covers the full plan,
// including the specific payer, hard issuance limit and signing opportunity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Coverage {
    // Authenticated upper bound on the full issued domain at closure.
    pub(super) issuance_limit: u64,
    // Residual work guaranteed after earlier mandatory duties.
    pub(super) lane_ru: u64,
    // The authorized opportunity and payment deadline are in block time.
    pub(super) starts_ms: u64,
    pub(super) ends_ms: u64,
    pub(super) request_deadline_ms: u64,
}

pub(super) trait Authority {
    fn placement(&self, s: &dyn StateWrite, cx: &Cx<'_>) -> Result<(B32, u64), Fail>;
    fn authorize(&self, s: &dyn StateWrite, cx: &Cx<'_>, d: &Domain, p: &Plan, rate: Tariff) -> Result<Coverage, Fail>;
    fn eligible(&self, s: &dyn StateWrite, cx: &Cx<'_>, d: &Domain, id: &B32) -> Result<(), Fail>;
}

struct Account<'a, A> {
    authority: &'a A,
    domain: &'a Domain,
    funding: &'a Plan,
    opening: bool,
    rate: Tariff,
}

fn balances(s: &dyn StateWrite, p: &Plan, account: &B32) -> Result<Balance, Fail> {
    Ok(Balance {
        available: money::balance(s, HolderKind::Principal, &p.owner, &p.asset)?,
        reserved: money::balance(s, HolderKind::System, account, &p.asset)?,
    })
}

impl<A: Authority> Admission for Account<'_, A> {
    type Position = (B32, u64, u64, u64);

    fn position(&self, s: &dyn StateWrite, cx: &Cx<'_>) -> Result<Self::Position, Fail> {
        let (root, slot) = self.authority.placement(s, cx)?;
        if root == ZERO32 {
            return Err(invariant());
        }
        Ok((root, slot, cx.block.height, cx.block.time_ms))
    }
    fn accepted(&self, s: &dyn StateWrite, cx: &Cx<'_>, id: &B32) -> Result<Domain, Fail> {
        if self.opening {
            let _ = self.authority.authorize(s, cx, self.domain, self.funding, self.rate)?;
        } else {
            check_book(s, id, self.domain, self.funding, self.rate)?;
            let cursor = Cursor::read(s, self.domain, id)?;
            if cursor.index != 0 {
                return Err(invariant());
            }
        }
        Ok(self.domain.clone())
    }

    fn eligible(&self, s: &dyn StateWrite, cx: &Cx<'_>, d: &Domain, who: &B32) -> Result<(), Fail> {
        self.authority.eligible(s, cx, d, who)
    }

    fn plan(&self, _: &dyn StateWrite, d: &Domain) -> Result<Plan, Fail> {
        if d != self.domain {
            return Err(invariant());
        }
        Ok(*self.funding)
    }
    fn balance(&self, s: &dyn StateWrite, p: &Plan, id: &B32) -> Result<Balance, Fail> {
        balances(s, p, &vault(&self.domain.network, id))
    }

    fn lock_and_bind(&self, s: &mut dyn StateWrite, cx: &Cx<'_>, d: &Domain, id: &B32) -> Result<(), Fail> {
        let p = self.funding;
        require(
            self.opening
                && p.owner == cx.header.principal
                && p.asset == cx.params.currency_asset
                && cx.header.key_type == 1
                && cx.header.auth_ref == ZERO32,
            codes::FIELD_RULE,
        )?;
        let crate::Signer::Wallet { address } = cx.signer else {
            return Err(Fail::field(codes::KEY_TYPE_NOT_ALLOWED, 0));
        };
        let payer = typed::get::<Principal, _>(s, &keys::principal(&p.owner))?;
        require(
            payer.status == Principal::ACTIVE
                && payer.kind == Principal::PERSON
                && !payer.is_champion()
                && payer.anchor == *address
                && cx.header.key_id == address_word(address)
                && money::bound_to(s, address)? == Some(p.owner),
            codes::KEY_NOT_BOUND,
        )?;
        let at = self.position(s, cx)?.1;
        let rate = self.rate;
        require(
            check_fee(cx)? == rate.per_ru
                && at == slot(cx, cx.block.time_ms)?
                && p.close_slot > crossing(cx, d.binding.closes)?
                && p.cutoff <= crossing(cx, d.binding.expires)?,
            codes::FIELD_RULE,
        )?;
        let proof = self.authority.authorize(s, cx, d, p, rate)?;
        let end = d.binding.expires.min(proof.request_deadline_ms).min(proof.ends_ms);
        require(
            proof.starts_ms < proof.ends_ms
                && end > d.binding.closes.max(proof.starts_ms)
                && proof.issuance_limit >= counter_end(s)? - 1
                && p.bound >= proof.issuance_limit
                && p.session_start == crossing(cx, proof.starts_ms)?
                && p.cutoff == crossing(cx, end)?,
            codes::LIMIT,
        )?;
        if ordinary::direct(p) {
            require(proof.lane_ru == 0, codes::FIELD_RULE)?;
            rate.terms(p, cx.params.rules.max_tx_work)?;
        } else {
            rate.terms(p, cx.params.rules.system_work_ru().min(proof.lane_ru))?;
        }
        let escrow = vault(&d.network, id);
        require(escrow != ZERO32 && escrow != p.owner && escrow != fees::fee_pool(), codes::FIELD_RULE)?;
        let amount = p.required().ok_or_else(invariant)?;
        for index in [1, 2] {
            require(s.get(&subkey(id, index)).map_err(AccessError::State)?.is_none(), codes::ALREADY_EXISTS)?;
        }
        if ordinary::direct(p) {
            ordinary::liquid(s, cx, p, rate, amount)?;
        } else {
            lane::index::reserve(s, &d.network, id, p, at)?;
        }
        money::debit(s, HolderKind::Principal, &p.owner, &p.asset, amount)?;
        money::credit(s, HolderKind::System, &escrow, &p.asset, amount)?;
        s.set(&subkey(id, 1), book(d, p, rate)?).map_err(AccessError::State)?;
        Cursor::init(d)?.put(s, id)?;
        check_book(s, id, d, p, rate)
    }
}

// The dedicated fallback lane has no serialized TXS item. Its quote
// fixes a work price at opening; volunteers always use their own current
// block fee step. These are separate sources of payment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Tariff {
    pub(super) per_ru: u128,
    pub(super) page: u64,
    pub(super) pair: u64,
    pub(super) lookup_limit: u64,
    pub(super) empty: u64,
    pub(super) finish: u64,
}
impl Tariff {
    fn cost(self, work: u64) -> Result<u128, Fail> {
        self.per_ru.checked_mul(u128::from(work)).ok_or_else(invariant)
    }
    fn terms(self, p: &Plan, capacity: u64) -> Result<(), Fail> {
        let row = self.pair.checked_add(self.lookup_limit).ok_or_else(invariant)?;
        let max = row
            .checked_mul(p.pairs)
            .and_then(|w| self.page.checked_add(w.max(self.empty)))
            .and_then(|w| w.checked_add(self.finish))
            .ok_or_else(invariant)?;
        require(
            self.per_ru != 0
                && self.page != 0
                && self.pair != 0
                && self.lookup_limit != 0
                && self.empty != 0
                && self.finish != 0
                && (1..=64).contains(&p.pairs)
                && max <= capacity
                && p.per_page == self.cost(self.page)?
                && p.per_pair == self.cost(row)?
                && p.empty == self.cost(self.empty)?
                && p.finish == self.cost(self.finish)?,
            codes::LIMIT,
        )
    }
    fn fixed(self, page: &Portion) -> Result<u64, Fail> {
        let rows =
            if page.length == 0 { self.empty } else { self.pair.checked_mul(page.length).ok_or_else(invariant)? };
        self.page
            .checked_add(rows)
            .and_then(|v| v.checked_add(if page.last { self.finish } else { 0 }))
            .ok_or_else(invariant)
    }
    fn bytes(self) -> Vec<u8> {
        let mut b = self.per_ru.to_be_bytes().to_vec();
        for ru in [self.page, self.pair, self.lookup_limit, self.empty, self.finish] {
            b.extend(ru.to_be_bytes());
        }
        b
    }
}

fn slot(cx: &Cx<'_>, t: u64) -> Result<u64, Fail> {
    cx.params.epochs.slot_at(t).ok_or_else(invariant)
}
// First slot whose start is not earlier than the specified clock.
fn crossing(cx: &Cx<'_>, t: u64) -> Result<u64, Fail> {
    slot(cx, t.checked_sub(1).ok_or_else(invariant)?)?.checked_add(1).ok_or_else(invariant)
}

fn check_fee(cx: &Cx<'_>) -> Result<u128, Fail> {
    let deny = || Fail::field(codes::FEE_UNCOVERED, 0);
    let step = cx.fee.ok_or_else(deny)?;
    let f = step.terms().ok_or_else(deny)?;
    let h = cx.header;
    let price = step.block.fee_rules.txs_base_fees(&step.block.base_fees).map_err(|_| invariant())?;
    require(
        cx.params.agrees_with(step.rules)
            && h.principal != ZERO32
            && f.due()
            && f.reserve() != 0
            && f.reserve() <= h.max_fee
            && f.terms().max_fee() == h.max_fee
            && f.terms().max_work() == h.max_work
            && f.terms().tip_per_ru() == h.tip_per_ru
            && (f.b1(), f.b2()) == price,
        codes::FEE_UNCOVERED,
    )?;
    require(f.worst() <= h.max_fee && f.reserve() <= f.payer_balance(), codes::FEE_UNCOVERED)?;
    Ok(price.1)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    Volunteer,
    Reserved,
}
impl Origin {
    fn check(
        self,
        s: &dyn StateWrite,
        cx: &Cx<'_>,
        network: &B32,
        id: &B32,
        p: &Plan,
        page: &Portion,
    ) -> Result<(), Fail> {
        let now = slot(cx, cx.block.time_ms)?;
        if ordinary::direct(p) {
            // Only an ordinary, included, fee-paying transaction may count.
            // A PAY deadline never changes which ballots can be counted.
            require(self == Self::Volunteer && now >= p.close_slot, codes::FIELD_RULE)?;
        } else {
            require(now >= p.close_slot && now < p.cutoff, codes::FIELD_RULE)?;
        }
        match self {
            Self::Volunteer => {
                check_fee(cx)?;
            }
            Self::Reserved => {
                if cx.fee.is_some() {
                    return Err(invariant());
                }
                lane::check_page(s, network, id, p, page.index, now)?;
            }
        }
        Ok(())
    }
    fn charge(self, page: &Portion, rate: Tariff, work: u64) -> Result<u128, Fail> {
        let due = rate.cost(work)?;
        if due == 0 || due > page.ceiling {
            return Err(invariant());
        }
        Ok(if self == Self::Reserved { due } else { 0 })
    }
}

struct Running {
    sum: Tally,
    meter_start: u64,
}

trait Electorate {
    fn setup_ru(&self) -> u64;
    fn meter(&self) -> &crate::meter::Meter;
    fn cut(&self) -> B32;
    fn weight(&self, ledger: &Ledger<'_>, cut: &B32, who: &B32) -> Result<Option<u128>, Fail>;
}
impl Electorate for membership::Membership<'_> {
    fn setup_ru(&self) -> u64 {
        membership::Membership::setup_ru(self)
    }
    fn meter(&self) -> &crate::meter::Meter {
        membership::Membership::meter(self)
    }
    fn cut(&self) -> B32 {
        membership::Membership::cut(self)
    }
    fn weight(&self, ledger: &Ledger<'_>, cut: &B32, who: &B32) -> Result<Option<u128>, Fail> {
        membership::Membership::weight(self, ledger, cut, who)
    }
}

fn next_result(t: &Tally, d: &Domain, issued: u64, distinct: u64) -> Result<Decision, Fail> {
    let outcome = t.finish(d, issued, distinct)?;
    match outcome {
        Some(id) if id != ZERO32 && !t.empty() => Ok(Decision::Winner(id)),
        Some(_) => Err(invariant()),
        None if t.empty() => Ok(Decision::Empty),
        None => Ok(Decision::Rejected),
    }
}

struct Worker<'a, E> {
    electorate: &'a E,
    funding: Plan,
    origin: Origin,
    rate: Tariff,
}

impl<E: Electorate> CountStep for Worker<'_, E> {
    type Sum = Running;
    fn current(&self, s: &dyn StateWrite, cx: &Cx<'_>, ledger: &Ledger<'_>) -> Result<(Plan, Progress), Fail> {
        let d = ledger.domain();
        let cut = self.electorate.cut();
        let id = digest(d)?;
        let plan = self.funding;
        // Retirement forbids even reading the former fee balance.
        require(plan.asset == cx.params.currency_asset, codes::FIELD_RULE)?;
        check_book(s, &id, d, &plan, self.rate)?;
        let capacity =
            if ordinary::direct(&plan) { cx.params.rules.max_tx_work } else { cx.params.rules.system_work_ru() };
        self.rate.terms(&plan, capacity)?;
        if !std::ptr::eq(self.electorate.meter(), cx.meter) {
            return Err(invariant());
        }
        let t = Cursor::read(s, d, &id)?;
        let (issued, distinct) = ledger.counts();
        if issued > plan.bound || cut == ZERO32 || (t.cut != ZERO32 && t.cut != cut) || t.tally.counts().1 > distinct {
            return Err(invariant());
        }
        if load(s, d, &id, issued.checked_add(1).ok_or_else(invariant)?)?.count != distinct {
            return Err(invariant());
        }
        let limit = plan.required().ok_or_else(invariant)?;
        let left = limit.checked_sub(t.spent).ok_or_else(invariant)?;
        let locked = balances(s, &plan, &vault(&d.network, &id))?.reserved;
        if t.outcome == Decision::Pending {
            let page = plan.portion(issued, t.index).ok_or_else(invariant)?;
            if t.tally.counts().0 != page.first - 1 || locked != left || locked < page.ceiling {
                return Err(invariant());
            }
        } else {
            let last = plan.portion(issued, t.index.checked_sub(1).ok_or_else(invariant)?).ok_or_else(invariant)?;
            if !last.last || locked != 0 || t.outcome != next_result(&t.tally, d, issued, distinct)? {
                return Err(invariant());
            }
        }
        Ok((plan, t.checkpoint(id, cut)))
    }
    fn start(&self, s: &dyn StateWrite, cx: &Cx<'_>, cut: &Ledger<'_>, page: &Portion) -> Result<Running, Fail> {
        let d = cut.domain();
        let id = digest(d)?;
        let t = Cursor::read(s, d, &id)?;
        self.origin.check(s, cx, &d.network, &id, &self.funding, page)?;
        let setup = self.electorate.setup_ru();
        let used = cx.meter.ru_used();
        require(setup <= self.rate.page && setup <= used, codes::LIMIT)?;
        let meter_start = used - setup;
        cx.meter.add(self.rate.fixed(page)?.checked_sub(setup).ok_or_else(invariant)?)?;
        Ok(Running { sum: t.tally, meter_start })
    }
    fn include(
        &self,
        cut: &Ledger<'_>,
        running: &mut Running,
        n: u64,
        who: B32,
        mark: Option<Marker>,
    ) -> Result<(), Fail> {
        let authority = self.electorate;
        let meter = authority.meter();
        let prior = meter.ru_used();
        let weight = authority.weight(cut, &authority.cut(), &who)?;
        let used = meter.ru_used().checked_sub(prior).ok_or_else(invariant)?;
        require(used <= self.rate.lookup_limit, codes::LIMIT)?;
        running.sum.include(cut.domain(), n, who, weight, mark)
    }
    fn publish(
        &self,
        s: &mut dyn StateWrite,
        cx: &Cx<'_>,
        cut: &Ledger<'_>,
        page: &Portion,
        running: Running,
        observed: u64,
    ) -> Result<Progress, Fail> {
        let Running { sum, meter_start } = running;
        let d = cut.domain();
        let id = digest(d)?;
        let (issued, distinct) = cut.counts();
        let checked = page.first.checked_sub(1).and_then(|n| n.checked_add(page.length)).ok_or_else(invariant)?;
        if sum.counts() != (checked, observed) || page.last != (checked == issued) {
            return Err(invariant());
        }
        let outcome = if page.last { next_result(&sum, d, issued, distinct)? } else { Decision::Pending };
        let p = &self.funding;
        let mut t = Cursor::read(s, d, &id)?;
        self.origin.check(s, cx, &d.network, &id, p, page)?;
        let used = cx.meter.ru_used().checked_sub(meter_start).ok_or_else(invariant)?;
        let charge = if ordinary::direct(p) {
            ordinary::release(cx, p, page, self.rate, used)?
        } else {
            self.origin.charge(page, self.rate, used)?
        };
        t.spent = t.spent.checked_add(charge).ok_or_else(invariant)?;
        let refund = p.required().and_then(|v| v.checked_sub(t.spent)).ok_or_else(invariant)?;
        let escrow = vault(&d.network, &id);
        if charge != 0 {
            money::debit(s, HolderKind::System, &escrow, &p.asset, charge)?;
            if ordinary::direct(p) {
                // The ordinary transaction fee is charged by the executor.
                // Only unlock the original payer's own prepaid balance here.
                money::credit(s, HolderKind::Principal, &p.owner, &p.asset, charge)?;
            } else {
                fees::pool_add(s, &p.asset, charge)?;
            }
        }
        if page.last && refund != 0 {
            money::debit(s, HolderKind::System, &escrow, &p.asset, refund)?;
            money::credit(s, HolderKind::Principal, &p.owner, &p.asset, refund)?;
        }
        t.outcome = outcome;
        t.cut = self.electorate.cut();
        t.index = page.index.checked_add(1).ok_or_else(invariant)?;
        t.tally = sum;
        t.put(s, &id)?;
        Ok(t.checkpoint(id, t.cut))
    }
}

// These entry points consume already-authorized inputs at an exact
// execution position. No wire selector or synthetic admission is registered.
pub(super) fn open<A: Authority>(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    authority: &A,
    domain: &Domain,
    funding: &Plan,
    rate: Tariff,
) -> Result<B32, Fail> {
    let id = digest(domain)?;
    let checked = Account { authority, domain, funding, rate, opening: true };
    begin(s, cx, &id, &checked)?;
    Ok(id)
}

pub(super) fn vote<A: Authority>(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    authority: &A,
    domain: &Domain,
    funding: &Plan,
    rate: Tariff,
    body: &Value,
) -> Result<(), Fail> {
    let checked = Account { authority, domain, funding, rate, opening: false };
    cast(s, cx, body, &checked)
}

pub(super) fn checkpoint(s: &dyn StateWrite, d: &Domain, cut: &B32) -> Result<Progress, Fail> {
    let id = digest(d)?;
    let row = Cursor::read(s, d, &id)?;
    if *cut == ZERO32 || (row.cut != ZERO32 && row.cut != *cut) {
        return Err(invariant());
    }
    Ok(row.checkpoint(id, *cut))
}

pub(super) fn volunteer(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    view: &membership::Membership<'_>,
    funding: Plan,
    rate: Tariff,
    wanted: Expected,
) -> Result<Progress, Fail> {
    check_fee(cx)?;
    view.ledger().advance(s, cx, wanted, &Worker { electorate: view, funding, rate, origin: Origin::Volunteer })
}

// The system caller has to supply the ordered due-lane entry. A paid
// volunteer may already have consumed that page. Never advance the next
// cursor from the skipped page's allowance.
#[cfg(test)]
fn due<E: Electorate>(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    view: &E,
    ledger: &Ledger<'_>,
    funding: Plan,
    rate: Tariff,
    reserved_index: u64,
) -> Result<Progress, Fail> {
    joint(cx)?;
    if cx.fee.is_some() {
        return Err(invariant());
    }
    let d = ledger.domain();
    let id = digest(d)?;
    let now = slot(cx, cx.block.time_ms)?;
    lane::check_page(s, &d.network, &id, &funding, reserved_index, now)?;
    let worker = Worker { electorate: view, funding, rate, origin: Origin::Reserved };
    let (_, before) = worker.current(s, cx, ledger)?;
    if before.finished || before.expected.index > reserved_index {
        return Ok(before);
    }
    if before.expected.index != reserved_index {
        return Err(invariant());
    }
    ledger.advance(s, cx, before.expected, &worker)
}

#[cfg(test)]
pub(super) fn fallback(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    view: &membership::Membership<'_>,
    funding: Plan,
    rate: Tariff,
    reserved_index: u64,
) -> Result<Progress, Fail> {
    due(s, cx, view, view.ledger(), funding, rate, reserved_index)
}

pub mod ordinary;
#[cfg(test)]
pub(super) use admission::issuer::install_example;
pub(super) use admission::issuer::parties;
pub use executor::with_batch;
pub(crate) use executor::{vote_at, voted};
pub use ordinary::price::voted_funding_quote;
mod admission;
#[cfg(feature = "test-clock")]
pub mod clock;
#[cfg(all(test, feature = "test-clock"))]
mod rehearsal;
mod session;
pub(crate) use session::validate_session;
#[cfg(test)]
mod tests;

// The archival side store must see this exact, immutable admission row on
// both sides of the crossing. An envelope, policy, or origin alone cannot
// prove which reservation actually opened.
pub(super) fn validate_receipt(s: &dyn StateWrite, d: &Domain, ticket: &B32) -> Result<(), Fail> {
    if *ticket == ZERO32
        || s.get(&admission::origin(d)).map_err(AccessError::State)? != Some(admission::record(&digest(d)?, ticket))
    {
        return Err(invariant());
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn fixture_receipt(s: &mut dyn StateWrite, d: &Domain, ticket: &B32) -> Result<(), Fail> {
    let key = admission::origin(d);
    require(*ticket != ZERO32 && s.get(&key).map_err(AccessError::State)?.is_none(), codes::FIELD_RULE)?;
    s.set(&key, admission::record(&digest(d)?, ticket)).map_err(AccessError::State)?;
    validate_receipt(s, d, ticket)
}

mod executor;
