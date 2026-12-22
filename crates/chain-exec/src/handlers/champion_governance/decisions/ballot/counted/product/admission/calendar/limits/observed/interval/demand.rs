//! Accepted count-service demand on one selected executor branch.
//!
//! These rows and the order seal are inputs from a controller that actually
//! protects later work. The ordinary executor has no such writer today.
//! Neither an opening request nor a quiet prefix may provide that authority.
//! No live entry point, fee change, dispatch, cancellation or unlock here.
use super::*;
use chain_state::{State as OwnedState, StateView as ReadState};

type Roots = (B32, B32);
type Rate = u64;

// The input row records all 22 components in their canonical order. No
// sparse list, implicit idle entry, optional off-roster or body default.
const DEMAND: u8 = 21;
const PROTECTION: u8 = 22;
const DEMAND_LEN: usize = 5 + 32 + 7 * 8 + 22 * 18;

fn take<const N: usize>(b: &mut &[u8]) -> Result<[u8; N], Fail> {
    let value = b.get(..N).ok_or_else(limit)?.try_into().map_err(|_| limit())?;
    *b = &b[N..];
    Ok(value)
}

fn number(b: &mut &[u8]) -> Result<u64, Fail> {
    Ok(u64::from_be_bytes(take(b)?))
}

fn demand(raw: &[u8]) -> Result<Certificate, Fail> {
    let mut b = raw;
    require(
        b.len() == DEMAND_LEN && take::<4>(&mut b)? == tag(PENDING) && take::<1>(&mut b)? == [0x80 | DEMAND],
        codes::FIELD_RULE,
    )?;
    let mut proof = Certificate {
        profile: take(&mut b)?,
        first: number(&mut b)?,
        until: number(&mut b)?,
        off_roster: Some(number(&mut b)?),
        body: Some(number(&mut b)?),
        earlier: Some(number(&mut b)?),
        hash_ru: number(&mut b)?,
        overhead_ru: number(&mut b)?,
        lines: [None; 22],
    };
    for (i, component) in ALL.into_iter().enumerate() {
        let [key, kind] = take::<2>(&mut b)?;
        require(key == component as u8, codes::FIELD_RULE)?;
        let normal = number(&mut b)?;
        let arg = number(&mut b)?;
        let first = match (kind, arg) {
            (0, 0) => First::Idle,
            (1, 0) => First::Due,
            (2, 0) => First::ProbeOnly,
            (3, 0) => First::WithinBudget,
            (4, upper) => First::Upper(upper),
            (5, n) => First::PairEnds(u32::try_from(n).map_err(|_| limit())?),
            _ => return Err(limit()),
        };
        proof.lines[i] = Some(Line { component, normal, first });
    }
    require(b.is_empty(), codes::FIELD_RULE)?;
    Ok(proof)
}

#[cfg(test)]
fn encode(x: &Certificate) -> Result<Vec<u8>, Fail> {
    let mut b = tag(PENDING).to_vec();
    b.push(0x80 | DEMAND);
    b.extend(x.profile);
    for n in [
        x.first,
        x.until,
        x.off_roster.ok_or_else(limit)?,
        x.body.ok_or_else(limit)?,
        x.earlier.ok_or_else(limit)?,
        x.hash_ru,
        x.overhead_ru,
    ] {
        b.extend(n.to_be_bytes());
    }
    for (i, component) in ALL.into_iter().enumerate() {
        let line = x.lines[i].ok_or_else(limit)?;
        require(line.component == component, codes::FIELD_RULE)?;
        let (kind, arg) = line.first.code();
        b.extend([component as u8, kind]);
        b.extend(line.normal.to_be_bytes());
        b.extend(arg.to_be_bytes());
    }
    require(b.len() == DEMAND_LEN, codes::FIELD_RULE)?;
    Ok(b)
}

// A separate, immutable protection record from the accepted allocator.
// Its calendar pin is independent of the demand row. The schedule owner
// has to enforce the same bounds even on a skipped or unused opportunity.
// Head covers every predecessor and index through Book::read. Do not put
// the containing current state root into one of its own leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Protection {
    epoch: B32,
    calendar: B32,
    head: B32,
    from: u64,
    until: u64,
    opening: Rate,
    page: Rate,
    idle: Rate,
    read: Rate,
    guarantee: Rate,
    payment: u128,
}

impl Protection {
    fn parse(raw: &[u8]) -> Result<Self, Fail> {
        let mut b = raw;
        require(
            b.len() == 5 + 3 * 32 + 7 * 8 + 16
                && take::<4>(&mut b)? == tag(PENDING)
                && take::<1>(&mut b)? == [0x80 | PROTECTION],
            codes::FIELD_RULE,
        )?;
        let v = Self {
            epoch: take(&mut b)?,
            calendar: take(&mut b)?,
            head: take(&mut b)?,
            from: number(&mut b)?,
            until: number(&mut b)?,
            opening: number(&mut b)?,
            page: number(&mut b)?,
            idle: number(&mut b)?,
            read: number(&mut b)?,
            guarantee: number(&mut b)?,
            payment: u128::from_be_bytes(take(&mut b)?),
        };
        require(
            b.is_empty()
                && ![v.epoch, v.calendar, v.head].contains(&ZERO32)
                && v.from < v.until
                && v.payment > 0
                && ![v.opening, v.page, v.idle, v.read, v.guarantee].contains(&0),
            codes::FIELD_RULE,
        )?;
        Ok(v)
    }

    #[cfg(test)]
    fn encode(self) -> Vec<u8> {
        let mut b = tag(PENDING).to_vec();
        b.push(0x80 | PROTECTION);
        for x in [self.epoch, self.calendar, self.head] {
            b.extend(x);
        }
        for n in [self.from, self.until, self.opening, self.page, self.idle, self.read, self.guarantee] {
            b.extend(n.to_be_bytes());
        }
        b.extend(self.payment.to_be_bytes());
        b
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Rows {
    terms: Vec<u8>,
    right: Vec<u8>,
}

impl Rows {
    fn read<V: ReadState + ?Sized>(v: &V, id: &B32) -> Result<Self, Fail> {
        let get = |tag| v.get(&subkey(id, tag)).map_err(AccessError::State)?.ok_or_else(limit);
        let terms = get(DEMAND)?;
        let right = get(PROTECTION)?;
        require(terms.len() == DEMAND_LEN && right.len() == 173, codes::FIELD_RULE)?;
        Ok(Self { terms, right })
    }
}

// Structural cross-checks on the issuer's complete, prepaid upper bounds.
// They are floors, not a replacement for pricing of residual processing,
// state growth, or index maintenance. Never select maxima from a sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Floor {
    opening: Rate,
    page: Rate,
    idle: Rate,
}

fn floors(read: Rate, hash: Rate, overhead: Rate) -> Result<Floor, Fail> {
    require(read > 0 && hash > 0 && overhead > 0 && ledger::LIMIT == 8, codes::LIMIT)?;
    // Header, counted scan including an end check, 3 per indexed vote,
    // tail, index head and one sentinel. Eight votes, no unindexed lane.
    const BOOK: u64 = 1 + 9 + 3 * 8 + 3;
    const BOOK_HASH: u64 = 1 + 8;
    // The checked book constrains the lane to at most 8 ordinals.
    // Four boundaries, four probes, two neighbours, one final opportunity.
    const DUE: u64 = 3 + 2 * (4 + 4 + 2) + 2;
    const DUE_HASH: u64 = 4 + 4 + 2 + 1;
    let price = |n, h| add(add(mul(n, read)?, mul(h, hash)?)?, overhead);

    // Open: three concrete states, the staged view and the two reads
    // enclosing interval::reserve. Include both rows twice, ordinary lane
    // head, opening checks and the prior calendar's view/close allowance.
    let opening = price(6 * BOOK + 4 + 13 + 16, 6 * BOOK_HASH + 70)?;
    // Scheduled count: three ledger reads and three real due lookups
    // (consume, available, scheduled). Keep the generic view + close,
    // calendar and confirmed-book reads. 70 includes one lookup's hashes.
    let page = price(3 * BOOK + 3 * DUE + 16 + 6, 3 * BOOK_HASH + 2 * DUE_HASH + 70 + 1)?;
    // Even a gap, cancellation, missed page or dispatch has a ledger cost.
    let idle = price(3 * BOOK + DUE, 3 * BOOK_HASH + DUE_HASH + 1)?;
    Ok(Floor { opening, page, idle })
}

impl Floor {
    fn covered(&self, v: &Protection, opening: Rate, page: Rate) -> Result<(), Fail> {
        require(
            self.opening <= v.opening
                && v.opening <= opening
                && self.page <= v.page
                && v.page <= page
                && self.idle <= v.idle
                && v.idle <= v.page
                && v.page <= v.guarantee,
            codes::LIMIT,
        )
    }
}

// Snapshot of an actual, already accepted frame at the selected boundary.
// The controller supplies concrete immutable views, not account input.
// Source roots stay outside their own leaves. The epoch seal commits to
// both the post-SYSTEM view and the later view at this transaction index.
pub(in super::super::super::super::super::super) struct Boundary<'a> {
    pub branch: B32,
    // Ordered TXS position from the executor, separate from entry_ordinal.
    pub index: u32,
    pub parent: &'a OwnedState,
    pub parent_slot: u64,
    pub post: &'a OwnedState,
    pub system: &'a SystemRun,
    pub items_work: u64,
    pub receipts: Option<&'a [Spent]>,
    pub observed: &'a Observation,
}

fn extension(post: &Book, current: &Book) -> Result<(), Fail> {
    // A prior transaction can append an indexed vote or record cancellation.
    // It cannot reopen a slot or add a predecessor to the immutable cut.
    post.validate().map_err(stop)?;
    current.validate().map_err(stop)?;
    require(current.claims.len() >= post.claims.len(), codes::FIELD_RULE)?;
    let mut prefix = current.clone();
    let appended = prefix.claims.split_off(post.claims.len());
    for r in appended {
        require(
            !r.prior() && r.first > post.cursor && r.missed == 0 && (r.cancelled == 0 || r.cancelled == post.cursor),
            codes::FIELD_RULE,
        )?;
    }
    for (now, before) in prefix.claims.iter_mut().zip(&post.claims) {
        if before.cancelled == 0 && now.cancelled == post.cursor {
            now.cancelled = 0;
        }
    }
    require(&prefix == post, codes::FIELD_RULE)
}

fn retained(
    old: &Book,
    post: &Book,
    review: &ledger::Review,
    done: &Observation,
    receipts: Option<&[Spent]>,
) -> Result<u64, Fail> {
    let actual = preceding(old, review.slot, post.height, receipts)?;
    let runnable = matches!(review.kind, Kind::Page(_)) && review.cancelled == 0 && review.missed == 0;
    require(
        actual <= review.earlier
            && done.earlier == review.earlier
            && done.held == review.reserved
            && done.vote == review.id
            && done.cancelled == review.cancelled
            && done.missed == review.missed
            && done.dispatch_held == (review.kind == Kind::Dispatch)
            && done.progress.is_some() == runnable,
        codes::FIELD_RULE,
    )?;
    if let Some(p) = &done.progress {
        require(p.expected.vote == review.id && p.expected.cut != ZERO32, codes::FIELD_RULE)?;
    }
    Ok(actual)
}

// The current prefix itself must fit. In particular an idle interval
// still costs work. Cancellation or a missed page leaves its hold intact.
fn current_room(review: &ledger::Review, lock: &Protection) -> Result<(), Fail> {
    let paid = match review.kind {
        Kind::Idle => {
            require(review.reserved == 0, codes::FIELD_RULE)?;
            lock.idle
        }
        Kind::Dispatch | Kind::Page(_) => {
            let running = matches!(review.kind, Kind::Page(_)) && review.missed == 0 && review.cancelled == 0;
            let floor = if running { lock.page } else { lock.idle };
            require(review.reserved >= floor, codes::LIMIT)?;
            review.reserved
        }
    };
    require(paid <= review.available_before_count, codes::LIMIT)
}

fn roots(buf: &mut Vec<u8>, r: Roots) {
    buf.extend(r.0);
    buf.extend(r.1);
}

impl Boundary<'_> {
    fn replay(
        &self,
        cx: &Cx<'_>,
        schedule: &Schedule,
        book: &Book,
        current: Roots,
        lock: &Protection,
    ) -> Result<B32, Fail> {
        let net = &cx.params.rules.network_id;
        let old = Book::read(self.parent, net).map_err(stop)?;
        let post = Book::read(self.post, net).map_err(stop)?;
        let (now, profile) = active(cx, schedule, old.until)?;
        let actual = Demand::of(self.system, self.items_work).map_err(stop)?;
        let (projected, at) =
            old.project(&cx.params.rules, profile, self.parent_slot, now, cx.block.height, &actual).map_err(stop)?;
        require(post == projected, codes::FIELD_RULE)?;
        let spent = retained(&old, &post, &at, self.observed, self.receipts)?;
        current_room(&at, lock)?;
        extension(&post, book)?;

        let mut b = b"6529/champion/count-system-prefix/v1".to_vec();
        for v in [*net, self.branch, profile, *cx.tx_id, at.id, at.seal, at.allocation] {
            b.extend(v);
        }
        b.extend(self.index.to_be_bytes());
        for pair in [self.parent.roots(), self.post.roots(), current] {
            roots(&mut b, pair);
        }
        let (kind, index) = match at.kind {
            Kind::Idle => (0u8, 0),
            Kind::Page(n) => (1, n),
            Kind::Dispatch => (2, 0),
        };
        b.push(kind);
        b.push(u8::from(self.observed.progress.is_some()));
        if let Some(p) = &self.observed.progress {
            b.extend(p.expected.vote);
            b.extend(p.expected.cut);
            b.extend(p.expected.index.to_be_bytes());
            b.extend(p.expected.prior);
            b.extend(p.observed.to_be_bytes());
            b.push(u8::from(p.finished));
        }
        for n in [
            index,
            self.parent_slot,
            now,
            cx.block.height,
            cx.block.time_ms,
            at.cancelled,
            at.missed,
            at.reserved,
            at.earlier,
            spent,
            actual.walk,
            actual.body,
        ]
        .into_iter()
        .chain(actual.stages)
        {
            b.extend(n.to_be_bytes());
        }
        // Canonical claim order. The same total split between different
        // predecessor receipts is not the same authenticated prefix.
        let charges = self.receipts.ok_or_else(limit)?;
        b.push(u8::try_from(charges.len()).map_err(|_| limit())?);
        for r in &old.claims {
            if let Some(x) = charges.iter().find(|x| x.id == r.id) {
                b.extend(x.id);
                b.extend(x.seal);
                b.extend(x.ru.to_be_bytes());
            }
        }
        Ok(keccak256(&b))
    }
}

// The protected horizon must cover intervening idle blocks as well as
// count and dispatch slots. A predecessor keeps every stricter ceiling.
// Check at most eight claims; do not walk slots in a long signing gap.
fn future(book: &Book, checked: &Checked, epoch: &Protection, now: u64, cutoff: u64) -> Result<(), Fail> {
    let e = &checked.envelope;
    let next = add(now, 1)?;
    require(
        book.cursor == now
            && book.profile == e.profile
            && book.stock == checked.stock
            && book.first <= epoch.from
            && epoch.from <= now
            && epoch.from <= e.first
            && e.first <= next
            && next < cutoff
            && cutoff <= e.until
            && e.until <= epoch.until
            && epoch.until <= book.until
            && e.calendar == epoch.calendar
            && keccak256(&book.header()) == epoch.head
            && book.peak(e.first, e.until).map_err(stop)? <= e.earlier,
        codes::LIMIT,
    )?;
    let upper = Demand { stages: checked.maxima, walk: checked.walk, body: e.body };
    let occupied = add(upper.total().map_err(stop)?, e.earlier)?;
    require(
        occupied == e.sum()?
            && add(occupied, epoch.guarantee)? <= book.stock
            && add(occupied, epoch.idle)? <= book.stock,
        codes::LIMIT,
    )?;
    for old in &book.claims {
        if !old.prior() && old.dispatch >= next && old.first < e.until {
            require(
                old.upper.covers(&upper) && old.amount >= epoch.page && add(occupied, old.amount)? <= book.stock,
                codes::LIMIT,
            )?;
        }
    }
    Ok(())
}

// Price both extremes. A zero bound still pays for one page and
// finalization; a final partial page still carries its fixed charge.
fn escrow(p: &Plan) -> Result<u128, Fail> {
    require(p.pairs != 0 && p.bound < u64::MAX, codes::LIMIT)?;
    let empty = p.per_page.checked_add(p.empty).and_then(|n| n.checked_add(p.finish)).ok_or_else(limit)?;
    let pages = p.bound.div_ceil(p.pairs).max(1);
    let all = p
        .per_page
        .checked_mul(u128::from(pages))
        .and_then(|n| n.checked_add(p.per_pair.checked_mul(u128::from(p.bound))?))
        .and_then(|n| n.checked_add(p.finish))
        .ok_or_else(limit)?;
    let amount = empty.max(all);
    require(p.required() == Some(amount), codes::LIMIT)?;
    Ok(amount)
}

fn quote(cx: &Cx<'_>, a: &Approved, p: &Plan, r: Tariff, cert: &Certificate, v: &Protection) -> Result<(), Fail> {
    let c = a.reservation.capacity;
    let prices = cx.params.rules.prices();
    require(
        v.read >= prices.read().max(prices.absent())
            && c.opening_ru <= cx.header.max_work
            && c.guaranteed_ru == v.guarantee
            && c.until <= v.until
            && v.payment == escrow(p)?
            && v.payment <= c.opening_limit,
        codes::LIMIT,
    )?;
    floors(v.read, cert.hash_ru, cert.overhead_ru)?.covered(v, c.opening_ru, r.page)?;
    // Existing price and full/empty, largest-page and finalization checks.
    r.terms(p, c.guaranteed_ru)
}

struct Identified {
    vote: B32,
    branch: B32,
    tx: B32,
    receipt: B32,
    current: Roots,
    prefix: B32,
    rows: Rows,
    book: Book,
    cert: Certificate,
    lock: Protection,
}

impl Identified {
    fn seal(&self) -> B32 {
        let mut b = b"6529/champion/count-protected-opening/v1".to_vec();
        for v in [
            self.vote,
            self.branch,
            self.tx,
            self.receipt,
            self.prefix,
            self.book.network,
            self.book.profile,
            self.book.origin,
        ] {
            b.extend(v);
        }
        roots(&mut b, self.current);
        b.extend(&self.rows.terms);
        b.extend(&self.rows.right);
        keccak256(&b)
    }

    #[allow(clippy::too_many_arguments)]
    fn read(
        current: &OwnedState,
        cx: &Cx<'_>,
        a: &Approved,
        d: &Domain,
        p: &Plan,
        r: Tariff,
        schedule: &Schedule,
        at: &Boundary<'_>,
    ) -> Result<Self, Fail> {
        let branch = at.branch;
        let (recognized, now) = a.position.check(cx)?;
        let vote = digest(d)?;
        require(
            branch == recognized
                && vote != ZERO32
                && d.network == cx.params.rules.network_id
                && a.receipt == a.reservation.commitment(d, p, r)?,
            codes::FIELD_RULE,
        )?;
        let rows = Rows::read(current, &vote)?;
        let cert = demand(&rows.terms)?;
        let lock = Protection::parse(&rows.right)?;
        quote(cx, a, p, r, &cert, &lock)?;
        let checked = authenticated(cx.params, Scope::of(a), Some(&cert), Some(&lock.calendar))?;
        checked.envelope.validate(cx, &a.reservation, p, r)?;
        let book = Book::read(current, &d.network).map_err(stop)?;
        let pair = current.roots();
        let prefix = at.replay(cx, schedule, &book, pair, &lock)?;
        require(
            prefix != ZERO32
                && book.claims.len() < ledger::LIMIT
                && lane::allocation(&d.network, p, book.tail().map_err(stop)?)? == p.allocation,
            codes::LIMIT,
        )?;
        future(&book, &checked, &lock, now, p.cutoff)?;
        Ok(Self { vote, branch, tx: *cx.tx_id, receipt: a.receipt, current: pair, prefix, rows, book, cert, lock })
    }
}

// Open only under a distinct executor-selected commitment. The expected
// seal must cover an enforced policy and the complete opening position.
// This reader has no authority to publish a seal or authenticate a caller.
pub(in super::super::super::super::super::super) struct Accepted {
    data: Identified,
}

impl Accepted {
    #[allow(clippy::too_many_arguments)]
    pub(in super::super::super::super::super::super) fn open(
        current: &OwnedState,
        cx: &Cx<'_>,
        a: &Approved,
        d: &Domain,
        p: &Plan,
        r: Tariff,
        schedule: &Schedule,
        at: &Boundary<'_>,
        expected: Option<&B32>,
    ) -> Result<Self, Fail> {
        let external = expected.filter(|x| **x != ZERO32).ok_or_else(limit)?;
        let data = Identified::read(current, cx, a, d, p, r, schedule, at)?;
        require(data.seal() == *external, codes::FIELD_RULE)?;
        Ok(Self { data })
    }

    // Call immediately before creating the untouched transaction overlay.
    // A dyn StateWrite does not expose either authenticated state root.
    pub(in super::super::super::super::super::super) fn verify_at(&self, current: &OwnedState) -> Result<(), Fail> {
        require(current.roots() == self.data.current, codes::FIELD_RULE)
    }

    // Admission and the issuance ceiling are independently checked by the
    // controller. The untouched overlay must be discarded on any error.
    #[allow(clippy::too_many_arguments)]
    pub(in super::super::super::super::super::super) fn reserve(
        &self,
        s: &mut dyn StateWrite,
        cx: &Cx<'_>,
        a: &Approved,
        d: &Domain,
        p: &Plan,
        r: Tariff,
        schedule: &Schedule,
    ) -> Result<B32, Fail> {
        let x = &self.data;
        let (branch, now) = a.position.check(cx)?;
        require(
            branch == x.branch
                && *cx.tx_id == x.tx
                && a.receipt == x.receipt
                && x.vote == digest(d)?
                && x.receipt == a.reservation.commitment(d, p, r)?
                && d.network == x.book.network
                && now == x.book.cursor
                && cx.block.height == x.book.height,
            codes::FIELD_RULE,
        )?;
        quote(cx, a, p, r, &x.cert, &x.lock)?;
        require(
            Rows::read(&*s, &x.vote)? == x.rows && Book::read(&*s, &d.network).map_err(stop)? == x.book,
            codes::FIELD_RULE,
        )?;
        // No prefix debit or cursor update before this call. The existing
        // atomic reservation performs the actual escrow debit, rechecks
        // schedule, lane, receipt and earlier head, then persists the hold.
        super::reserve(s, cx, schedule, a, d, p, r, Some(&x.cert), Some(&x.lock.calendar))
    }
}

// Only isolated tests can author these inputs. They model previously
// authenticated records and a separate enforcement decision. They do
// not constitute a demand forecast for an ordinary block.
#[cfg(test)]
fn stage(s: &mut dyn StateWrite, id: &B32, rows: &Rows) -> Result<(), Fail> {
    atomic(s, |s| {
        for (k, value) in [(DEMAND, &rows.terms), (PROTECTION, &rows.right)] {
            let key = subkey(id, k);
            require(s.get(&key).map_err(AccessError::State)?.is_none(), codes::ALREADY_EXISTS)?;
            s.set(&key, value.clone()).map_err(AccessError::State)?;
        }
        require(Rows::read(&*s, id)? == *rows, codes::FIELD_RULE)
    })
}

#[cfg(test)]
pub(in super::super::super::super::super::super) fn fixture(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    a: &Approved,
    d: &Domain,
    p: &Plan,
    r: Tariff,
) -> Result<(), Fail> {
    let book = Book::read(&*s, &d.network).map_err(stop)?;
    let mut occupied = DAILY_APPLY;
    let mut proof = Certificate {
        profile: book.profile,
        first: add(book.cursor, 1)?,
        until: p.cutoff,
        off_roster: Some(0),
        body: Some(DAILY_APPLY),
        earlier: None,
        hash_ru: 1_000,
        overhead_ru: 150_000,
        lines: [None; 22],
    };
    for (i, component) in ALL.into_iter().enumerate() {
        let first = match component {
            C::Merge => First::ProbeOnly,
            C::Migration => First::WithinBudget,
            C::StandingSeed => First::Due,
            _ => First::Idle,
        };
        let line = Line { component, normal: 0, first };
        occupied = add(occupied, line.allowance(cx.params)?)?;
        proof.lines[i] = Some(line);
    }
    let c = a.reservation.capacity;
    proof.earlier = Some(c.other_system_ru.checked_sub(occupied).ok_or_else(limit)?);
    let right = Protection {
        epoch: [212; 32],
        calendar: proof.commitment(cx.params, a)?,
        head: keccak256(&book.header()),
        from: book.cursor,
        until: book.until,
        read: 4_000,
        opening: c.opening_ru,
        page: r.page,
        idle: 800_000,
        guarantee: c.guaranteed_ru,
        payment: escrow(p)?,
    };
    let rows = Rows { terms: encode(&proof)?, right: right.encode() };
    stage(s, &digest(d)?, &rows)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(in super::super::super::super::super::super) fn fixture_seal(
    current: &OwnedState,
    cx: &Cx<'_>,
    a: &Approved,
    d: &Domain,
    p: &Plan,
    r: Tariff,
    schedule: &Schedule,
    at: &Boundary<'_>,
) -> Result<B32, Fail> {
    Ok(Identified::read(current, cx, a, d, p, r, schedule, at)?.seal())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> Certificate {
        let mut lines = ALL.map(|component| Some(Line { component, normal: 0, first: First::Idle }));
        lines[C::Merge as usize].as_mut().unwrap().first = First::ProbeOnly;
        lines[C::Migration as usize].as_mut().unwrap().first = First::WithinBudget;
        lines[C::Champions as usize].as_mut().unwrap().first = First::Due;
        lines[C::TdhClean as usize].as_mut().unwrap().first = First::PairEnds(3);
        lines[C::Deletion as usize].as_mut().unwrap().first = First::Upper(9);
        Certificate {
            profile: [1; 32],
            first: 100,
            until: 130,
            lines,
            off_roster: Some(0),
            body: Some(5_000),
            earlier: Some(12),
            hash_ru: 1_000,
            overhead_ru: 150_000,
        }
    }

    #[test]
    fn all_component_bounds_must_be_present_in_exact_order() {
        let bytes = encode(&input()).unwrap();
        assert_eq!(bytes.len(), 489);
        assert_eq!(encode(&demand(&bytes).unwrap()).unwrap(), bytes);
        for i in 0..ALL.len() {
            let mut missing = input();
            missing.lines[i] = None;
            assert!(encode(&missing).is_err());
            let mut duplicate = bytes.clone();
            let start = DEMAND_LEN - ALL.len() * 18;
            duplicate[start + 18 * i] = ((i + 1) % ALL.len()) as u8;
            assert!(demand(&duplicate).is_err());
        }
        let mut missing = input();
        missing.off_roster = None;
        assert!(encode(&missing).is_err());
        let mut missing = input();
        missing.body = None;
        assert!(encode(&missing).is_err());
        let mut missing = input();
        missing.earlier = None;
        assert!(encode(&missing).is_err());
    }

    #[test]
    fn no_alternate_encoding_of_an_idle_unit_or_pair_count() {
        let bytes = encode(&input()).unwrap();
        for end in 0..bytes.len() {
            assert!(demand(&bytes[..end]).is_err());
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(demand(&trailing).is_err());
        let first = DEMAND_LEN - 22 * 18;
        for i in [0, 1, 2, 3, 4, first + 1, first + 17] {
            let mut bad = bytes.clone();
            bad[i] ^= 0x80;
            assert!(demand(&bad).is_err());
        }
        let mut wide = bytes;
        wide[first + C::TdhClean as usize * 18 + 10] = 1;
        assert!(demand(&wide).is_err());
    }

    fn grant() -> Protection {
        Protection {
            epoch: [11; 32],
            calendar: [12; 32],
            head: [13; 32],
            from: 100,
            until: 130,
            opening: 2_000_000,
            page: 1_150_000,
            idle: 800_000,
            read: 4_000,
            guarantee: 1_770_000,
            payment: 16_890_000,
        }
    }

    fn book() -> Book {
        Book {
            origin: [2; 32],
            network: [3; 32],
            profile: [1; 32],
            first: 90,
            until: 130,
            cursor: 100,
            height: 3,
            lane_start: 105,
            stock: 2_000_000,
            claims: vec![],
        }
    }

    fn prior(id: u8, first: u64, end: u64, amount: u64) -> Claim {
        Claim { id: [id; 32], pin: [id + 1; 32], first, end, amount, ..Default::default() }
    }

    fn upper() -> Demand {
        let mut v = Demand { body: 5_000, ..Default::default() };
        v.stages[C::Merge as usize] = 3_700;
        v.stages[C::StandingSeed as usize] = 128_000;
        v
    }

    fn later() -> Claim {
        Claim {
            id: [4; 32],
            pin: [5; 32],
            allocation: [6; 32],
            first: 105,
            end: 107,
            dispatch: 110,
            amount: 1_770_000,
            earlier: 93_300,
            upper: upper(),
            cancelled: 0,
            missed: 0,
        }
    }

    fn future_input() -> Checked {
        let u = upper();
        Checked {
            stock: 2_000_000,
            walk: u.walk,
            maxima: u.stages,
            envelope: Envelope {
                calendar: [12; 32],
                profile: [1; 32],
                first: 101,
                until: 130,
                body: u.body,
                normal: 0,
                first_units: 131_700,
                earlier: 93_300,
                hash_ru: 1_000,
                overhead_ru: 150_000,
            },
        }
    }

    #[test]
    fn two_state_rows_are_independent_and_staging_failure_rolls_back() {
        let mut s = OwnedState::new();
        let id = [4; 32];
        let rows = Rows { terms: encode(&input()).unwrap(), right: grant().encode() };
        assert!(Rows::read(&s, &id).is_err());
        s.set(&subkey(&id, PROTECTION), rows.right.clone()).unwrap();
        let before = s.roots();
        assert!(stage(&mut s, &id, &rows).is_err());
        assert_eq!(s.roots(), before);
        assert!(s.get(&subkey(&id, DEMAND)).unwrap().is_none());
        let mut s = OwnedState::new();
        stage(&mut s, &id, &rows).unwrap();
        assert_eq!(Rows::read(&s, &id).unwrap(), rows);
        assert!(Rows::read(&s, &[5; 32]).is_err());
        assert!(stage(&mut s, &id, &rows).is_err());
        let mut fork = s.fork();
        let mut changed = rows.right.clone();
        changed[5] ^= 1;
        fork.set(&subkey(&id, PROTECTION), changed).unwrap();
        assert_ne!(fork.roots(), s.roots());
        assert_ne!(Rows::read(&fork, &id).unwrap(), rows);
    }

    #[test]
    fn no_missing_head_calendar_epoch_or_paid_amount() {
        let g = grant();
        let b = g.encode();
        assert_eq!(b.len(), 173);
        assert_eq!(Protection::parse(&b).unwrap(), g);
        for end in 0..b.len() {
            assert!(Protection::parse(&b[..end]).is_err());
        }
        for i in 0..10 {
            let mut bad = g;
            match i {
                0 => bad.epoch = ZERO32,
                1 => bad.calendar = ZERO32,
                2 => bad.head = ZERO32,
                3 => bad.page = 0,
                4 => bad.idle = 0,
                5 => bad.from = bad.until,
                6 => bad.opening = 0,
                7 => bad.guarantee = 0,
                8 => bad.read = 0,
                _ => bad.payment = 0,
            }
            assert!(Protection::parse(&bad.encode()).is_err());
        }
        let mut trailing = b;
        trailing.push(0);
        assert!(Protection::parse(&trailing).is_err());
    }

    #[test]
    fn repeated_ledger_and_lane_checks_require_paid_headroom() {
        let f = floors(4_000, 1_000, 150_000).unwrap();
        assert_eq!(f, Floor { opening: 1_294_000, page: 1_102_000, idle: 733_000 });
        let exact = Protection { page: f.page, opening: f.opening, idle: f.idle, ..grant() };
        f.covered(&exact, f.opening, f.page).unwrap();
        for i in 0..3 {
            let mut low = exact;
            match i {
                0 => low.page -= 1,
                1 => low.opening -= 1,
                _ => low.idle -= 1,
            }
            assert!(f.covered(&low, f.opening, f.page).is_err());
        }
        assert!(f.covered(&exact, f.opening - 1, f.page).is_err());
        assert!(f.covered(&exact, f.opening, f.page - 1).is_err());
        assert!(f.covered(&grant(), 400_000, 850_000).is_err());
        assert!(floors(u64::MAX, 1, 1).is_err());
        assert!(floors(1, u64::MAX, 1).is_err());
        assert!(floors(1, 1, u64::MAX).is_err());
        assert!(floors(1, 0, 1).is_err());
    }

    #[test]
    fn escrow_prices_the_empty_and_full_extremes_and_rounds_up() {
        let mut p = Plan {
            owner: [4; 32],
            asset: [5; 32],
            allocation: [6; 32],
            bound: 0,
            pairs: 3,
            close_slot: 10,
            per_slot: 1,
            session_start: 8,
            cutoff: 30,
            proof_slots: 1,
            signing_slots: 1,
            per_page: 23,
            per_pair: 2,
            empty: 19,
            finish: 11,
        };
        assert_eq!(escrow(&p).unwrap(), 53);
        p.bound = 3;
        assert_eq!(escrow(&p).unwrap(), 53);
        p.bound = 4;
        assert_eq!(escrow(&p).unwrap(), 65);
        p.bound = 7;
        assert_eq!(escrow(&p).unwrap(), 94);
        p.per_pair = u128::MAX;
        assert!(escrow(&p).is_err());
        p.per_pair = 1;
        p.pairs = 0;
        assert!(escrow(&p).is_err());
    }

    #[test]
    fn no_predecessor_refund_on_cancellation_gap_or_miss() {
        let mut s = book();
        s.claims = vec![prior(10, 109, 112, 1), prior(20, 100, 130, 93_299)];
        s.claims[1].cancelled = 100;
        let c = future_input();
        let pin = |b: &Book| Protection { head: keccak256(&b.header()), ..grant() };
        let first = pin(&s);
        s.validate().unwrap();
        future(&s, &c, &first, 100, 130).unwrap();
        s.claims[0].amount += 1;
        assert!(future(&s, &c, &first, 100, 130).is_err());
        assert!(future(&s, &c, &pin(&s), 100, 130).is_err());
        s.claims[0].amount -= 1;
        s.claims.push(later());
        s.validate().unwrap();
        assert!(future(&s, &c, &first, 100, 130).is_err());
        future(&s, &c, &pin(&s), 100, 130).unwrap();
        s.cursor = 109;
        s.claims[2].missed = 106;
        s.validate().unwrap();
        // Dispatch at 110 still needs its paid ceiling.
        s.claims[2].upper.stages[C::StandingSeed as usize] -= 1;
        s.validate().unwrap();
        assert!(future(&s, &c, &pin(&s), 109, 130).is_err());
        s.claims[2].upper = upper();
        s.claims[2].amount = 100;
        assert!(future(&s, &c, &pin(&s), 109, 130).is_err());
        assert_eq!(s.tail().unwrap(), 111);
    }

    #[test]
    fn stricter_new_predecessor_allowance_preserves_the_old_slot() {
        let mut s = book();
        let c = future_input();
        s.claims.push(later());
        // The older calendar allows 90k. The new ceiling holds 93.3k
        // throughout the interval, including the existing dispatch.
        s.claims[0].earlier = 90_000;
        let pin = |b: &Book| Protection { head: keccak256(&b.header()), ..grant() };
        s.validate().unwrap();
        future(&s, &c, &pin(&s), 100, 130).unwrap();
        s.claims[0].amount += 1;
        s.validate().unwrap();
        assert!(future(&s, &c, &pin(&s), 100, 130).is_err());
    }

    #[test]
    fn independent_grant_reads_cannot_borrow_a_page_or_be_counted_twice() {
        let s = book();
        let mut c = future_input();
        let mut g = Protection { head: keccak256(&s.header()), ..grant() };
        let scan = mul(217, 3_700).unwrap();
        let other = c.envelope.sum().unwrap();
        assert_eq!((other, scan), (230_000, 802_900));
        assert_eq!(s.stock - g.page, 850_000);
        assert_eq!(s.stock - g.page - other, 620_000);
        assert_eq!(other + scan + g.page - s.stock, 182_900);
        assert_eq!(other + scan + g.guarantee - s.stock, 802_900);
        // Three distinct simultaneous obligations. The 620k difference
        // between the page and the hold is reserved for other count work.
        c.maxima[C::GrantScan as usize] = scan;
        c.envelope.normal = scan;
        assert!(future(&s, &c, &g, 100, 130).is_err());
        // Even reducing the hold to the page alone would not suffice.
        g.guarantee = g.page;
        assert!(future(&s, &c, &g, 100, 130).is_err());

        // Separate arithmetic fixture only, with no predecessor or seed.
        // A measured scan against the SAME protected stage consumes its
        // allowance once. This does not certify its first unit or CPU.
        c.envelope.earlier = 0;
        c.maxima[C::StandingSeed as usize] = 0;
        c.envelope.first_units = 3_700;
        assert_eq!(c.envelope.sum().unwrap(), 811_600);
        future(&s, &c, &g, 100, 130).unwrap();
        let protected = Demand { stages: c.maxima, walk: c.walk, body: c.envelope.body };
        let mut actual = protected;
        assert!(protected.covers(&actual));
        actual.stages[C::GrantScan as usize] += 1;
        assert!(!protected.covers(&actual));
    }

    #[test]
    fn no_hole_before_the_first_page_or_at_the_exclusive_end() {
        let s = book();
        let p = Protection { head: keccak256(&s.header()), ..grant() };
        for i in 0..7 {
            let mut g = p;
            let mut c = future_input();
            match i {
                0 => g.from = 101,
                1 => g.until -= 1,
                2 => c.envelope.first = 102,
                3 => c.envelope.until -= 1,
                4 => g.guarantee += 1,
                5 => c.envelope.body += 1,
                _ => c.envelope.calendar = [19; 32],
            }
            assert!(future(&s, &c, &g, 100, 130).is_err());
        }
    }

    #[test]
    fn earlier_transactions_only_append_or_stamp_a_current_cancellation() {
        let mut s = book();
        s.claims.push(prior(10, 97, 120, 8));
        let mut current = s.clone();
        current.claims[0].cancelled = 100;
        current.claims.push(later());
        extension(&s, &current).unwrap();
        for mode in 0..8 {
            let mut changed = current.clone();
            match mode {
                0 => {
                    changed.claims.remove(0);
                }
                1 => changed.claims[0].amount -= 1,
                2 => changed.claims[0].cancelled -= 1,
                3 => changed.claims[0].missed = 99,
                4 => changed.claims.insert(1, prior(60, 110, 112, 1)),
                5 => changed.origin[0] ^= 1,
                6 => changed.height += 1,
                _ => changed.claims[1].cancelled = 99,
            }
            assert!(extension(&s, &changed).is_err());
        }
    }

    #[test]
    fn spent_is_checked_per_obligation_even_at_the_same_total() {
        let mut s = book();
        s.claims = vec![prior(10, 100, 117, 200), prior(20, 100, 120, 100)];
        let review = ledger::Review {
            slot: 100,
            kind: Kind::Idle,
            id: ZERO32,
            seal: ZERO32,
            allocation: ZERO32,
            cancelled: 0,
            missed: 0,
            reserved: 0,
            earlier: 300,
            available_before_count: 1_990_000,
        };
        let done = Observation {
            vote: ZERO32,
            earlier: 300,
            held: 0,
            cancelled: 0,
            missed: 0,
            dispatch_held: false,
            progress: None,
        };
        let exact = [
            Spent { id: [20; 32], seal: [21; 32], slot: 100, height: 3, ru: 100 },
            Spent { id: [10; 32], seal: [11; 32], slot: 100, height: 3, ru: 50 },
        ];
        let check = |rows: &[Spent]| retained(&s, &s, &review, &done, Some(rows));
        assert_eq!(check(&exact).unwrap(), 150);
        assert!(retained(&s, &s, &review, &done, None).is_err());
        assert!(check(&exact[..1]).is_err());
        for i in 0..5 {
            let mut bad = exact;
            match i {
                0 => {
                    bad[0].ru += 1;
                    bad[1].ru -= 1;
                }
                1 => bad[1].seal = bad[0].seal,
                2 => bad[0].height += 1,
                3 => bad[0].slot -= 1,
                _ => bad[1] = bad[0],
            }
            assert!(check(&bad).is_err());
        }
        let page = ledger::Review { kind: Kind::Page(0), ..review };
        assert!(retained(&s, &s, &page, &done, Some(&exact)).is_err());
    }

    #[test]
    fn observed_idle_and_cancelled_work_still_require_room_now() {
        let g = grant();
        let mut at = ledger::Review {
            slot: 100,
            kind: Kind::Idle,
            id: ZERO32,
            seal: ZERO32,
            allocation: ZERO32,
            cancelled: 0,
            missed: 0,
            reserved: 0,
            earlier: 300,
            available_before_count: g.idle,
        };
        current_room(&at, &g).unwrap();
        at.available_before_count -= 1;
        assert!(current_room(&at, &g).is_err());
        at.kind = Kind::Page(0);
        at.reserved = g.guarantee;
        at.cancelled = 98;
        at.available_before_count = g.guarantee - 1;
        assert!(current_room(&at, &g).is_err());
        at.available_before_count = g.guarantee;
        current_room(&at, &g).unwrap();
        at.cancelled = 0;
        at.reserved = g.page - 1;
        assert!(current_room(&at, &g).is_err());
        at.kind = Kind::Dispatch;
        at.reserved = g.idle - 1;
        assert!(current_room(&at, &g).is_err());
    }
}
