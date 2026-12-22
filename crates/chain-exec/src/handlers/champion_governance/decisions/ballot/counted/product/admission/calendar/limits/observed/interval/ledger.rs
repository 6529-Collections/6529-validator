//! Shared read-only interpretation of a private interval book. Both the
//! execution test and frame test compile this file. No dispatcher, issuer
//! or new tariff. The accepted state is authoritative, never a supplied row.

use super::SystemRun;
use chain_state::{keys::KeyBuilder, StateError, StateView};
use chain_tx::{
    hash::{keccak256, B32, ZERO32},
    rules::Rules,
};

const FAMILY: u16 = 0xe161;
const VERSION: [u8; 4] = [0xe1, 0x61, 0, 2];
const HEADER: u8 = 13;
const CLAIM: u8 = 14;
// A bounded rehearsal only. There is no rollover, expiry or pruning rule.
pub(super) const LIMIT: usize = 8;

#[derive(Debug)]
pub(super) enum Fault {
    State(StateError),
    Absent,
    Malformed,
    OutOfOrder,
    Capacity,
    Profile,
}

use self::Fault::*;

type Check<T> = Result<T, Fault>;

fn need(ok: bool) -> Check<()> {
    if ok {
        Ok(())
    } else {
        Err(Malformed)
    }
}

fn add(x: u64, y: u64) -> Check<u64> {
    x.checked_add(y).ok_or(Capacity)
}

fn key(id: &B32, tag: u8) -> Vec<u8> {
    KeyBuilder::new(FAMILY).b32(id).u8(tag).build()
}

pub(super) fn head_key(network: &B32) -> Vec<u8> {
    key(network, HEADER)
}

pub(super) fn prefix(network: &B32) -> Vec<u8> {
    key(network, CLAIM)
}

pub(super) fn row_key(network: &B32, i: u8) -> Vec<u8> {
    KeyBuilder::new(FAMILY).b32(network).u8(CLAIM).u8(i).build()
}

fn tag(t: u8) -> Vec<u8> {
    let mut v = VERSION.to_vec();
    v.push(0x80 | t);
    v
}

fn take<const N: usize>(src: &mut &[u8]) -> Check<[u8; N]> {
    let v = src.get(..N).ok_or(Malformed)?.try_into().map_err(|_| Malformed)?;
    *src = &src[N..];
    Ok(v)
}

fn word(src: &mut &[u8]) -> Check<u64> {
    Ok(u64::from_be_bytes(take(src)?))
}

fn get<V: StateView + ?Sized>(v: &V, k: &[u8]) -> Check<Vec<u8>> {
    v.get(k).map_err(State)?.ok_or(Absent)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Demand {
    pub stages: [u64; 22],
    pub walk: u64,
    pub body: u64,
}

impl Demand {
    pub fn total(&self) -> Check<u64> {
        self.stages.into_iter().try_fold(add(self.walk, self.body)?, add)
    }

    // Field order is the stable SystemRun::used order. Actual execution
    // can move votes before grants, expiry after marks, deadlines before
    // rating. Never attribute work by the order in which a step ran.
    pub fn of(x: &SystemRun, body: u64) -> Check<Self> {
        let SystemRun {
            sweep,
            deletion,
            standing_seed,
            settle,
            raise_work,
            raise: _,
            queue,
            bindings,
            merge,
            scan,
            champions,
            grants,
            votes,
            off_roster,
            roster,
            tdh_clean,
            eth_clean,
            marks,
            grant_settle,
            import,
            market,
            payment_migration,
            deadlines,
            reclaim,
            fences: _,
        } = x;
        let stages = [
            sweep.work,
            deletion.as_ref().map_or(0, |d| d.work),
            *standing_seed,
            settle.chunks.work,
            *raise_work,
            queue.work,
            *bindings,
            *merge,
            *scan,
            *champions,
            *grants,
            *votes,
            roster.work,
            tdh_clean.work,
            eth_clean.work,
            marks.work,
            *grant_settle,
            import.work,
            market.work,
            payment_migration.work,
            deadlines.work,
            reclaim.work,
        ];
        let d = Self { stages, walk: *off_roster, body };
        // A saturated section result cannot buy capacity.
        if d.total()? != add(x.used(), body)? || body == u64::MAX {
            return Err(Capacity);
        }
        Ok(d)
    }

    pub fn covers(&self, actual: &Self) -> bool {
        actual.body <= self.body
            && actual.walk <= self.walk
            && actual.stages.iter().zip(self.stages).all(|(&a, b)| a <= b)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Claim {
    pub id: B32,
    pub pin: B32,
    // Zero is an independently reserved predecessor at the original cut.
    pub allocation: B32,
    pub first: u64,
    pub end: u64,
    pub dispatch: u64,
    pub amount: u64,
    pub earlier: u64,
    pub upper: Demand,
    // These are permanent observations. Neither releases the reservation.
    pub cancelled: u64,
    pub missed: u64,
}

impl Claim {
    pub fn prior(&self) -> bool {
        self.allocation == ZERO32
    }

    fn covers(&self, slot: u64) -> bool {
        (self.first..self.end).contains(&slot) || (!self.prior() && self.dispatch == slot)
    }

    fn encode(&self, i: u8) -> Vec<u8> {
        let mut v = tag(CLAIM);
        v.extend([1, i]);
        for digest in [self.id, self.pin, self.allocation] {
            v.extend(digest);
        }
        for n in [
            self.first,
            self.end,
            self.dispatch,
            self.amount,
            self.earlier,
            self.upper.walk,
            self.upper.body,
            self.cancelled,
            self.missed,
        ]
        .into_iter()
        .chain(self.upper.stages)
        {
            v.extend(n.to_be_bytes());
        }
        v
    }

    fn decode(mut src: &[u8], i: u8) -> Check<Self> {
        let original = src;
        let _ = take::<7>(&mut src)?;
        let mut c = Self {
            id: take(&mut src)?,
            pin: take(&mut src)?,
            allocation: take(&mut src)?,
            first: word(&mut src)?,
            end: word(&mut src)?,
            dispatch: word(&mut src)?,
            amount: word(&mut src)?,
            earlier: word(&mut src)?,
            upper: Demand { walk: word(&mut src)?, body: word(&mut src)?, stages: [0; 22] },
            cancelled: word(&mut src)?,
            missed: word(&mut src)?,
        };
        for n in &mut c.upper.stages {
            *n = word(&mut src)?;
        }
        need(src.is_empty() && c.encode(i).as_slice() == original)?;
        Ok(c)
    }

    // First unserved obligation strictly after the parent, strictly before
    // the next block. Proof/signing gaps are not missed service slots.
    fn skipped(&self, parent: u64, slot: u64) -> Check<u64> {
        let next = add(parent, 1)?.max(self.first);
        Ok(if next < slot && next < self.end {
            next
        } else if !self.prior() && parent < self.dispatch && self.dispatch < slot {
            self.dispatch
        } else {
            0
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Book {
    pub network: B32,
    pub profile: B32,
    pub origin: B32,
    pub lane_start: u64,
    pub first: u64,
    pub until: u64,
    pub cursor: u64,
    pub height: u64,
    pub stock: u64,
    pub claims: Vec<Claim>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    Idle,
    Page(u64),
    Dispatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Review {
    pub slot: u64,
    pub kind: Kind,
    pub id: B32,
    pub seal: B32,
    pub allocation: B32,
    pub cancelled: u64,
    pub missed: u64,
    // Nominal encumbrance, even if cancelled, missed, or not used.
    pub reserved: u64,
    pub earlier: u64,
    pub available_before_count: u64,
}

impl Book {
    fn prior(&self, slot: u64) -> Check<u64> {
        self.claims.iter().filter(|r| r.prior() && r.covers(slot)).try_fold(0, |n, r| add(n, r.amount))
    }

    // A closed-open sum only increases at a start. Check the left endpoint
    // and all contained starts, regardless of source order. No slot loop.
    pub fn peak(&self, first: u64, until: u64) -> Check<u64> {
        need(self.first <= first && first < until && until <= self.until)?;
        let mut high = self.prior(first)?;
        for r in &self.claims {
            if r.prior() && first < r.first && r.first < until {
                high = high.max(self.prior(r.first)?);
            }
        }
        Ok(high)
    }

    pub fn tail(&self) -> Check<u64> {
        match self.claims.last().filter(|r| !r.prior()) {
            Some(r) => add(r.dispatch, 1),
            None => Ok(self.lane_start),
        }
    }

    pub fn validate(&self) -> Check<()> {
        need(
            ![self.network, self.profile, self.origin].contains(&ZERO32)
                && self.first > 0
                && self.first <= self.cursor
                && self.cursor < self.until
                && self.first < self.lane_start
                && self.lane_start < self.until
                && self.height > 0
                && self.claims.len() <= LIMIT
                && (1..=2_000_000).contains(&self.stock),
        )?;
        if self.peak(self.first, self.until)? > self.stock {
            return Err(Capacity);
        }
        let mut tail = self.lane_start;
        for (i, r) in self.claims.iter().enumerate() {
            need(
                r.id != ZERO32
                    && r.pin != ZERO32
                    && r.amount > 0
                    && !self.claims[..i].iter().any(|x| x.id == r.id)
                    && r.first < r.end
                    && r.end > self.first
                    && r.first < self.until
                    && (r.cancelled == 0
                        || ((self.first..=self.cursor).contains(&r.cancelled) && r.cancelled < r.dispatch.max(r.end)))
                    && (r.missed == 0 || (r.covers(r.missed) && r.missed < self.cursor)),
            )?;
            if r.prior() {
                need(tail == self.lane_start && r.dispatch == 0 && r.earlier == 0 && r.upper == Demand::default())?;
                continue;
            }
            need(
                r.first >= tail
                    && r.end <= r.dispatch
                    && r.dispatch < self.until
                    && r.upper.stages[6] == 0
                    && r.upper.stages[7] > 0
                    && r.upper.body >= 5_000,
            )?;
            tail = add(r.dispatch, 1)?;
            // Hold the count ceiling at dispatch too, but grant no right
            // to pay. Signing gaps don't consume a count page.
            let overlap = self.peak(r.first, tail)?;
            let required = add(add(r.upper.total()?, r.earlier)?, r.amount)?;
            if overlap > r.earlier || required > self.stock {
                return Err(Capacity);
            }
        }
        Ok(())
    }

    pub fn rows(&self) -> Vec<Vec<u8>> {
        self.claims.iter().enumerate().map(|(i, r)| r.encode(i as u8)).collect()
    }

    pub fn header(&self) -> Vec<u8> {
        let mut v = tag(HEADER);
        v.push(1);
        for digest in [self.network, self.profile, self.origin] {
            v.extend(digest);
        }
        for n in [self.lane_start, self.first, self.until, self.cursor, self.height, self.stock] {
            v.extend(n.to_be_bytes());
        }
        v.push(self.claims.len() as u8);
        let mut bytes = b"6529/champion/count-interval/v1".to_vec();
        bytes.extend(&v);
        for row in self.rows() {
            bytes.extend(row);
        }
        v.extend(keccak256(&bytes));
        v
    }

    // Require the original persisted calendar seal, allocation, lane root
    // and ordered index in this view. A cancelled original is still covered.
    // No unsupported pre-existing unindexed lane may be adopted as empty.
    fn lane<V: StateView + ?Sized>(&self, view: &V) -> Check<()> {
        let net = &self.network;
        let mut ordinal = 0u64;
        let mut prior = self.lane_start;
        for r in self.claims.iter().filter(|r| !r.prior()) {
            let mut expected = tag(9);
            expected.extend(r.id);
            expected.extend(r.pin);
            need(get(view, &key(&r.id, 9))? == expected)?;
            let mut allocation = tag(4);
            allocation.extend(net);
            allocation.extend(r.id);
            allocation.extend(prior.to_be_bytes());
            allocation.extend(r.allocation);
            need(get(view, &key(&r.id, 4))? == allocation)?;

            // The frame cannot name the execution crate's private Plan.
            // Check the same fixed-width ordinal and recompute the original
            // allocation over the retained terms. Execution also opens it
            // through lane::index::due and the original plan.
            let mut k = key(net, 7);
            k.extend(ordinal.to_be_bytes());
            let entry = get(view, &k)?;
            let mut start = tag(7);
            start.extend(net);
            start.extend(ordinal.to_be_bytes());
            start.extend(r.id);
            let last = r.end.checked_sub(1).ok_or(Malformed)?;
            let next = add(r.dispatch, 1)?;
            for n in [prior, r.first, last, r.dispatch] {
                start.extend(n.to_be_bytes());
            }
            need(entry.len() == 333 && entry.starts_with(&start))?;
            let mut src = &entry[start.len()..];
            let owner_asset = take::<64>(&mut src)?;
            need(take::<32>(&mut src)? == r.allocation)?;
            let mut terms = [0u64; 8];
            for n in &mut terms {
                *n = word(&mut src)?;
            }
            let [bound, pairs, close, per_slot, session, cutoff, proof, signing] = terms;
            need(
                pairs != 0
                    && per_slot == 1
                    && bound != u64::MAX
                    && close > 0
                    && r.first == prior.max(close)
                    && cutoff <= self.until
                    && r.dispatch < cutoff
                    && src.len() == 64,
            )?;
            need(self.peak(close, cutoff)? <= r.earlier)?;
            need(
                r.end == add(r.first, bound.div_ceil(pairs).max(1))?
                    && r.dispatch == r.end.max(add(add(last, proof)?.max(session), signing)?),
            )?;
            let mut msg = b"6529/champion/count-lane/v1".to_vec();
            msg.extend(net);
            msg.extend(owner_asset);
            for n in terms.into_iter().chain([prior, r.first, last, r.dispatch, next]) {
                msg.extend(n.to_be_bytes());
            }
            msg.extend(src);
            need(keccak256(&msg) == r.allocation)?;
            prior = next;
            ordinal = add(ordinal, 1)?;
        }

        need(self.tail()? == prior)?;
        let mut tail = tag(3);
        tail.extend(net);
        tail.extend(prior.to_be_bytes());
        need(get(view, &key(net, 3))? == tail)?;
        let mut head = tag(6);
        head.extend(net);
        for n in [self.lane_start, prior, ordinal] {
            head.extend(n.to_be_bytes());
        }
        need(get(view, &key(net, 6))? == head)?;
        let mut after = key(net, 7);
        after.extend(ordinal.to_be_bytes());
        need(view.get(&after).map_err(State)?.is_none())
    }

    pub fn read<V: StateView + ?Sized>(view: &V, network: &B32) -> Check<Self> {
        let header = get(view, &head_key(network))?;
        let mut src = header.as_slice();
        let _ = take::<6>(&mut src)?;
        let mut x = Self {
            network: take(&mut src)?,
            profile: take(&mut src)?,
            origin: take(&mut src)?,
            lane_start: word(&mut src)?,
            first: word(&mut src)?,
            until: word(&mut src)?,
            cursor: word(&mut src)?,
            height: word(&mut src)?,
            stock: word(&mut src)?,
            claims: Vec::new(),
        };
        let [count] = take::<1>(&mut src)?;
        need(x.network == *network && src.len() == 32 && usize::from(count) <= LIMIT)?;
        let rows = view.range_counted(&prefix(network), u64::from(count)).map_err(State)?;
        need(rows.len() == usize::from(count))?;
        for (i, (k, v)) in rows.into_iter().enumerate() {
            need(k == row_key(network, i as u8))?;
            x.claims.push(Claim::decode(&v, i as u8)?);
        }
        need(header == x.header())?;
        x.validate()?;
        x.lane(view)?;
        Ok(x)
    }

    // No success here can reserve a later interval. This is a hypothetical
    // prefix with the entire earlier budget withheld, before its actual
    // receipts and the count cursor are rechecked on the execution side.
    pub fn project(
        &self,
        rules: &Rules,
        profile: B32,
        parent: u64,
        slot: u64,
        height: u64,
        actual: &Demand,
    ) -> Check<(Self, Review)> {
        self.validate()?;
        if rules.version != 19
            || !rules.joint_19()
            || !rules.native_membership()
            || rules.network_id != chain_tx::ids::NETWORK_ID_CHAIN_1
            || rules.network_id != self.network
            || profile != self.profile
            || !(1..=10_000).contains(&rules.system_work_bps)
            || self.stock != rules.system_work_ru().min(2_000_000)
        {
            return Err(Profile);
        }
        if self.cursor != parent || parent >= slot || slot >= self.until || self.height.checked_add(1) != Some(height) {
            return Err(OutOfOrder);
        }
        // Rule 19 native membership bypasses bindings. Every merge pass
        // prices the queue probe, even if it performs no merge unit.
        let p = rules.prices();
        if actual.stages[6] != 0
            || actual.stages[7] < p.absent().min(p.read())
            || actual.walk > rules.off_roster_share().ok_or(Profile)?
        {
            return Err(Profile);
        }

        let mut next = self.clone();
        next.cursor = slot;
        next.height = height;
        let mut review = Review {
            slot,
            kind: Kind::Idle,
            id: ZERO32,
            seal: ZERO32,
            allocation: ZERO32,
            cancelled: 0,
            missed: 0,
            reserved: 0,
            earlier: self.prior(slot)?,
            available_before_count: 0,
        };
        for r in &mut next.claims {
            if r.missed == 0 {
                r.missed = r.skipped(parent, slot)?;
            }
            if r.prior() || !r.covers(slot) {
                continue;
            }
            if review.kind != Kind::Idle || !r.upper.covers(actual) || review.earlier > r.earlier {
                return Err(Capacity);
            }
            review.kind = if slot == r.dispatch {
                Kind::Dispatch
            } else {
                Kind::Page(slot.checked_sub(r.first).ok_or(Malformed)?)
            };
            review.id = r.id;
            review.seal = r.pin;
            review.allocation = r.allocation;
            review.cancelled = r.cancelled;
            review.missed = r.missed;
            review.reserved = r.amount;
            review.earlier = r.earlier;
        }
        let consumed = add(actual.total()?, review.earlier)?;
        review.available_before_count = self.stock.checked_sub(consumed).ok_or(Capacity)?;
        if review.available_before_count < review.reserved {
            return Err(Capacity);
        }
        next.validate()?;
        Ok((next, review))
    }
}
