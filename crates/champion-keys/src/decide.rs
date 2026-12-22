//! The deciding records of key creation, read from the finalized chain.
//!
//! A step's list is its deciding record: the first CHAMPION_LIST record of
//! the step, in finalized order, that passes the record checks. Finalized
//! order is block order and, within a block, the order of the block's
//! transactions, so every node that reads the same finalized blocks takes
//! the same deciding records, and from their slots the same start and end
//! of every attempt ([`crate::schedule`]). Nothing here reads gossip or a
//! node's clock: a list that holds on gossip, with no record, decides
//! nothing.
//!
//! The record checks, numbered as the design's "What a node checks of a
//! record" numbers them, in the order they run, the cheap ones first
//! ([`Timeline::read`]):
//!
//! - check 1: the record's champion, term and seat table are the draw's,
//!   and its attempt is the one running at the record's slot, at the step
//!   running there: step 1 from the attempt's start A, step 2 from B, once
//!   the first step is decided;
//! - check 2: its turn is one of that step's, and its slot is in that
//!   turn's window ([`schedule::record_counts`]); a second list marked
//!   short names the step's first turn;
//! - check 3: `seats` is `ceil(n / 8)` bytes over the n seats, and
//!   `endorsers` and, at step 1, `out` are `ceil(h / 8)` over the h
//!   holders, with no bit past their end; the mark is 0 at step 1 and 0 or
//!   1 at step 2, and `out` is empty at step 2. At step 1, `out` names
//!   every holder of the draw in the term's out-set, and no seat in
//!   `seats` is a seat of a holder it names;
//! - check 4: the endorsing holders' seats, less those of holders in the
//!   term's out-set, reach the threshold;
//! - check 6: the step has no deciding record yet;
//! - check 5: the endorsers' aggregate verifies over [`lists::list_digest`]
//!   under their roster keys of the draw's roster day, each key once.
//!
//! Check 6 runs before check 5, as the design's "A node's work, at worst"
//! has it, so a record of a step already decided costs no pairing. The
//! slots are those of the design's "The schedule" ([`crate::schedule`]).
//!
//! A lister builds the record it sends with the same count and check 5
//! ([`Timeline::sign`]): its endorsers are the holders whose signatures
//! over the list's digest it holds, less those out for the term, and their
//! aggregate verifies before it gives the record. Whether a record would
//! pass checks 1 to 4 and 6 at a slot, and until which slot, the lister
//! reads from [`Timeline::passes_at`].
//!
//! What a deciding record does:
//!
//! - A first list's record, at slot R1, starts round 2 at B = `next(R1)`,
//!   unless it names fewer dealers than the floor in force at the attempt's
//!   start A, which ends the attempt at R1.
//! - A second list's record, at R2, ends the attempt there if it is marked
//!   short. If not, the results go out from C = `next(R2)`, and the attempt
//!   ends a wait later, at C + 60.
//! - A step with no deciding record before L, the end of its turns, ends
//!   the attempt at L, once every block before L is read.
//!
//! The next attempt, numbered one on, starts where the schedule puts it
//! ([`schedule::next_attempt`]); a record of it before then counts for
//! nothing, as does any record of an attempt that ended. Where the schedule
//! gives no slot, no attempt starts again ([`Timeline::running`] is `None`).
//!
//! An attempt's turns are those [`lists::attempt_first_turn`] gives it,
//! and they stop at u32's end: the last attempts before it keep fewer, and
//! one from there keeps none, so no record of it counts. Its steps still
//! end at L, w + 60 + 30T, not as it begins: the first such attempt is
//! some 66 million attempts into a term at 16 seats, far past any term.
//!
//! The term's out-set is the holders, by keyId, that the `out` of a deciding
//! first-list record of an earlier attempt of the term names, whichever
//! draw it was. A holder out is out with every seat it holds. A new draw at
//! the cap ends, at its block, the attempt running there, which adds its
//! deciding first record's `out` to the out-set, and this draw starts
//! nothing again ([`Timeline::new_draw`]). The node starts the new draw's
//! [`Timeline`] with [`Timeline::out_set`] and the number `new_draw` gives.

use std::collections::{BTreeMap, BTreeSet};

use chain_tx::hash::B32;

use crate::floor::SCHEDULE;
use crate::lists::{self, ListBody, ListRecord, Step};
use crate::schedule::{self, Ended};
use crate::service::{ChainClock, RosterBls};
use crate::{Error, MAX_SEATS};

/// A second list's mark when it is short.
pub const SHORT: u8 = 1;

/// The draw a key creation runs under, as the record checks read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Draw {
    pub network_id: B32,
    pub champion: B32,
    pub term: u64,
    /// The hash of the draw's seat table.
    pub seat_table: B32,
    /// Each seat's holder, by keyId, in seat order.
    pub holders: Vec<B32>,
    /// The holders' roster keys of the draw's roster day, by keyId.
    pub bls: BTreeMap<B32, [u8; 48]>,
    pub threshold: u16,
    /// The chain's time, in milliseconds, the floor's schedule counts from
    /// ([`schedule::floor_elapsed_ms`]). The design counts from the switch
    /// window's opening. The service passes its draw's
    /// [`DrawFacts::start_ms`](crate::service::DrawFacts::start_ms), the
    /// start of the first slot after the committee's epoch: the draw's
    /// block is the first at or past the opening, so that start is the
    /// same or later, and the floor read from it the same or higher, never
    /// lower. That holds for the term's first draw only. The design makes a
    /// new draw's key at the lowest floor, and a count from the new draw's
    /// own block would read the highest.
    pub began_ms: u64,
}

/// Why a record counts for nothing ([`Timeline::read`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// It comes before a record or a block already read: the records come
    /// in finalized order, so this is a reading out of order.
    Order,
    /// Check 1: another champion, term or seat table.
    Draw,
    /// Check 1: another attempt than the one running at its slot, or none
    /// runs there, or another step.
    Attempt,
    /// Check 2: a turn not of its step, a slot outside its turn's window, or
    /// a short list of a later turn than the step's first.
    Turn,
    /// Check 3: a bitmap of another length or with a bit past its end, a
    /// mark the step doesn't take, or an `out` at step 2.
    Form,
    /// Check 3: at step 1, an `out` that leaves out a holder of the term's
    /// out-set, or names a dealer's holder.
    Out,
    /// Check 4: the endorsers' seats, less those out for the term, fall
    /// short of the threshold.
    Endorsers,
    /// Check 6: its step already has its deciding record.
    Decided,
    /// Check 5: the aggregate doesn't verify, or an endorser has no roster
    /// key.
    Signature,
}

/// Why a record counts for nothing, as the node's log says it.
impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Refused::Order => "it comes out of finalized order",
            Refused::Draw => "it names another champion, term or seat table",
            Refused::Attempt => "it is not of the attempt and step running at its slot",
            Refused::Turn => "its turn is not its step's, or its slot is outside that turn's window",
            Refused::Form => "a bitmap, its mark or its out doesn't fit its step",
            Refused::Out => "its out leaves out a holder out for the term, or names a dealer's holder",
            Refused::Endorsers => "its endorsers' seats, less those out for the term, fall short of the threshold",
            Refused::Decided => "its step is decided already",
            Refused::Signature => "its aggregate doesn't verify, or an endorser has no roster key",
        })
    }
}

/// One attempt of the draw, as its deciding records fix it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub number: u32,
    /// A, its start.
    pub start: u64,
    /// The floor in force at A; `None` where no floor is read there, and
    /// then no first record carries the attempt on.
    pub floor: Option<u16>,
    /// The first step's deciding record: R1 is its slot.
    pub first: Option<ListRecord>,
    /// B, where round 2 starts: `next(R1)`.
    pub round2: Option<u64>,
    /// The second step's deciding record: R2 is its slot.
    pub second: Option<ListRecord>,
    /// C, where the results go out from: `next(R2)`.
    pub results: Option<u64>,
    /// How it ended: `None` while it runs, and where it stopped at no slot.
    pub ended: Option<Ended>,
}

/// The attempts of one draw, read from its CHAMPION_LIST records in
/// finalized order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Timeline {
    draw: Draw,
    /// The draw's distinct holders, ascending by keyId: the order of the
    /// bits of `out` and `endorsers`.
    keys: Vec<B32>,
    /// Each seat's holder, as its place in `keys`.
    seat_keys: Vec<usize>,
    /// Each holder's seats, in `keys`' order.
    key_seats: Vec<u16>,
    seats: u16,
    /// A step's turns ([`lists::max_turns`]).
    turns: u32,
    out_set: BTreeSet<B32>,
    running: Option<Attempt>,
    /// The attempt that ended last.
    last: Option<Attempt>,
    /// The number of the attempt the timeline began with.
    number: u32,
    /// Every block at a slot below this is read.
    read_below: u64,
    /// The slot and the place in its block of the last record read.
    last_read: Option<(u64, u32)>,
}

impl Timeline {
    /// The draw's attempts, from `attempt`, starting at `start`, its A, with
    /// the term's out-set `out_set` before it. A `start` of `u64::MAX` is no
    /// slot, and no attempt starts. Refuses a draw of no seat or more than
    /// [`MAX_SEATS`], and a threshold of 0 or above the seats.
    pub fn new(
        draw: Draw,
        attempt: u32,
        start: u64,
        out_set: BTreeSet<B32>,
        clock: &dyn ChainClock,
    ) -> Result<Timeline, Error> {
        let seats = u16::try_from(draw.holders.len())
            .ok()
            .filter(|s| (1..=MAX_SEATS).contains(s))
            .ok_or(Error::Params("a draw has 1 to MAX_SEATS seats"))?;
        if draw.threshold == 0 || draw.threshold > seats {
            return Err(Error::Params("a threshold of 1 to the seats"));
        }
        let mut keys = draw.holders.clone();
        keys.sort_unstable();
        keys.dedup();
        let seat_keys: Vec<usize> = draw.holders.iter().filter_map(|h| keys.binary_search(h).ok()).collect();
        let mut key_seats = vec![0u16; keys.len()];
        for &j in &seat_keys {
            if let Some(n) = key_seats.get_mut(j) {
                *n = n.saturating_add(1);
            }
        }
        let mut timeline = Timeline {
            draw,
            keys,
            seat_keys,
            key_seats,
            seats,
            turns: lists::max_turns(seats),
            out_set,
            running: None,
            last: None,
            number: attempt,
            read_below: 0,
            last_read: None,
        };
        if start != u64::MAX {
            timeline.running = Some(timeline.attempt(attempt, start, clock));
        }
        Ok(timeline)
    }

    /// The draw.
    pub fn draw(&self) -> &Draw {
        &self.draw
    }

    /// The draw's distinct holders, ascending by keyId: bit j of `out` and
    /// `endorsers` names the j-th.
    pub fn keys(&self) -> &[B32] {
        &self.keys
    }

    /// The attempt running, or the next to start: `None` once none starts.
    pub fn running(&self) -> Option<&Attempt> {
        self.running.as_ref()
    }

    /// The attempt that ended last.
    pub fn last(&self) -> Option<&Attempt> {
        self.last.as_ref()
    }

    /// The term's out-set before the running attempt, or, once
    /// [`Timeline::new_draw`] has ended this draw, before the new draw's
    /// first attempt.
    pub fn out_set(&self) -> &BTreeSet<B32> {
        &self.out_set
    }

    /// Every block at a slot below this is read.
    pub fn read_below(&self) -> u64 {
        self.read_below
    }

    /// Reads `record`, the next CHAMPION_LIST record of the draw's champion
    /// in finalized order, from a block at or after every block read: its
    /// step, if it is that step's deciding record, and what it decides
    /// takes effect; or why it counts for nothing. Every block before its
    /// slot counts as read, so a step whose L that passes ends first.
    pub fn read(&mut self, record: &ListRecord, clock: &dyn ChainClock, bls: &dyn RosterBls) -> Result<Step, Refused> {
        let here = (record.slot, record.index);
        if record.slot < self.read_below || self.last_read.is_some_and(|last| here <= last) {
            return Err(Refused::Order);
        }
        self.last_read = Some(here);
        self.read_to(record.slot, clock);
        let attempt = self.running.as_ref().ok_or(Refused::Attempt)?;
        self.check(attempt, record.slot, &record.body, bls)?;
        match record.body.step {
            Step::First => self.decide_first(record, clock),
            Step::Second => self.decide_second(record, clock),
        }
        Ok(record.body.step)
    }

    /// Notes that every block through `slot` is read: a step with no
    /// deciding record before its L ends its attempt at L once `slot`
    /// reaches L - 1.
    pub fn read_through(&mut self, slot: u64, clock: &dyn ChainClock) {
        self.read_to(slot.saturating_add(1), clock);
    }

    /// The seats of the holders `endorsers` names, a bitmap over
    /// [`Timeline::keys`], less those of the holders out for the term: what
    /// check 4 holds against the threshold, for a record read and for one a
    /// lister signs ([`Timeline::sign`]).
    pub fn counted(&self, endorsers: &[u8]) -> u32 {
        self.keys
            .iter()
            .zip(&self.key_seats)
            .enumerate()
            .filter(|(j, (key, _))| bit(endorsers, *j) && !self.out_set.contains(*key))
            .map(|(_, (_, seats))| u32::from(*seats))
            .sum()
    }

    /// The term's out-set as a first record's `out` names it, the bitmap
    /// check 3 wants at step 1: over [`Timeline::keys`], `ceil(h / 8)`
    /// bytes for the h holders, so never empty, with the bit of each holder
    /// out for the term.
    pub fn out_bits(&self) -> Vec<u8> {
        let out = self.keys.iter().enumerate().filter(|(_, key)| self.out_set.contains(*key));
        bits(self.keys.len(), out.map(|(j, _)| j))
    }

    /// The record of `unsigned`, a list of the running attempt, endorsed by
    /// the holders of `partials`, each partial its holder's roster key's
    /// signature over the list's [`lists::list_digest`] on the draw's
    /// network ([`RosterBls::sign_list`]). Its endorsers are those holders
    /// that are the draw's, have a roster key of its roster day and are not
    /// out for the term; its signature is their partials' aggregate. It is
    /// refused as check 4 refuses where their seats fall short of the
    /// threshold ([`Timeline::counted`]), and as check 5 does where the
    /// aggregate is none or doesn't verify, so it never gives a record that
    /// check 5 refuses. It checks no partial on its own: the caller gives
    /// those whose checks passed.
    pub fn sign(
        &self,
        unsigned: &ListBody,
        partials: &BTreeMap<B32, [u8; 96]>,
        bls: &dyn RosterBls,
    ) -> Result<ListBody, Refused> {
        let signers: Vec<(usize, [u8; 96])> = self
            .keys
            .iter()
            .enumerate()
            .filter(|(_, key)| self.draw.bls.contains_key(*key) && !self.out_set.contains(*key))
            .filter_map(|(j, key)| partials.get(key).map(|partial| (j, *partial)))
            .collect();
        let endorsers = bits(self.keys.len(), signers.iter().map(|(j, _)| *j));
        if self.counted(&endorsers) < u32::from(self.draw.threshold) {
            return Err(Refused::Endorsers);
        }
        let sigs: Vec<[u8; 96]> = signers.iter().map(|(_, partial)| *partial).collect();
        let signature = bls.aggregate(&sigs).ok_or(Refused::Signature)?;
        let record = ListBody { endorsers, signature, ..unsigned.clone() };
        if !self.verifies(&record, bls) {
            return Err(Refused::Signature);
        }
        Ok(record)
    }

    /// Whether `body` would pass the record checks 1 to 4 and 6 if it
    /// landed at `slot`, against the running attempt as read so far: the
    /// last slot in which a record of it still counts
    /// ([`schedule::last_counting_slot`]), the slot a lister sends it
    /// until, or why it would count for nothing. It reads no aggregate,
    /// which [`Timeline::sign`] checks, and changes nothing.
    pub fn passes_at(&self, body: &ListBody, slot: u64) -> Result<u64, Refused> {
        let a = self.running.as_ref().ok_or(Refused::Attempt)?;
        let (w, k) = self.check_before_pairing(a, slot, body)?;
        schedule::last_counting_slot(w, self.turns, k).ok_or(Refused::Turn)
    }

    /// Notes that every block below `slot` is read, and ends each attempt
    /// whose running step's L that reaches.
    fn read_to(&mut self, slot: u64, clock: &dyn ChainClock) {
        self.read_below = self.read_below.max(slot);
        while let Some(end) = self.running.as_ref().and_then(|a| self.step_end(a)) {
            if self.read_below < end {
                break;
            }
            self.end(Some(Ended::At(end)), clock);
        }
    }

    /// L of the running step of `a`: of the first step until it is
    /// decided, then of the second until it is. `None` once both are, and
    /// where L is no slot.
    fn step_end(&self, a: &Attempt) -> Option<u64> {
        match (&a.first, a.round2, &a.second) {
            (None, _, _) => schedule::turns_end(a.start, self.turns),
            (Some(_), Some(b), None) => schedule::turns_end(b, self.turns),
            _ => None,
        }
    }

    /// The record checks 1 to 6 of `body`, landed at `slot`, against the
    /// running attempt `a`, check 6 before check 5 (the module doc).
    fn check(&self, a: &Attempt, slot: u64, body: &ListBody, bls: &dyn RosterBls) -> Result<(), Refused> {
        self.check_before_pairing(a, slot, body)?;
        if !self.verifies(body, bls) {
            return Err(Refused::Signature);
        }
        Ok(())
    }

    /// The record checks 1 to 4 and 6 of `body`, landed at `slot`, against
    /// the running attempt `a`: every check but the aggregate's, which
    /// costs a pairing. Gives w, the start of the wait of its step, and k,
    /// its turn counted from the step's first.
    fn check_before_pairing(&self, a: &Attempt, slot: u64, body: &ListBody) -> Result<(u64, u32), Refused> {
        let draw = &self.draw;
        if body.champion != draw.champion || u64::from(body.term) != draw.term || body.seat_table != draw.seat_table {
            return Err(Refused::Draw);
        }
        if body.attempt != a.number || slot < a.start {
            return Err(Refused::Attempt);
        }
        let (w, step_turn) = match body.step {
            Step::First if a.round2.is_none_or(|b| slot < b) => (a.start, 0),
            Step::First => return Err(Refused::Attempt),
            Step::Second => (a.round2.filter(|&b| slot >= b).ok_or(Refused::Attempt)?, self.turns),
        };
        let first = u64::from(lists::attempt_first_turn(a.number, self.seats)) + u64::from(step_turn);
        let end = first.saturating_add(u64::from(self.turns)).min(u64::from(u32::MAX));
        let turn = u64::from(body.turn);
        let k = turn.checked_sub(first).filter(|_| turn < end).and_then(|k| u32::try_from(k).ok());
        let k = k.ok_or(Refused::Turn)?;
        if body.step == Step::Second && body.mark == SHORT && k != 0 {
            return Err(Refused::Turn);
        }
        if !schedule::record_counts(w, self.turns, k, slot) {
            return Err(Refused::Turn);
        }
        let (n, h) = (draw.holders.len(), self.keys.len());
        if !fits(&body.seats, n) || !fits(&body.endorsers, h) {
            return Err(Refused::Form);
        }
        match body.step {
            Step::First if body.mark != 0 || !fits(&body.out, h) => return Err(Refused::Form),
            Step::Second if body.mark > SHORT || !body.out.is_empty() => return Err(Refused::Form),
            Step::First => {
                let left_out =
                    self.keys.iter().enumerate().any(|(j, key)| self.out_set.contains(key) && !bit(&body.out, j));
                let dealer_out =
                    self.seat_keys.iter().enumerate().any(|(s, &j)| bit(&body.seats, s) && bit(&body.out, j));
                if left_out || dealer_out {
                    return Err(Refused::Out);
                }
            }
            Step::Second => {}
        }
        if self.counted(&body.endorsers) < u32::from(draw.threshold) {
            return Err(Refused::Endorsers);
        }
        // A second step's deciding record ends its attempt (`decide_second`),
        // so the one step a running attempt can have decided is its first.
        if body.step == Step::First && a.first.is_some() {
            return Err(Refused::Decided);
        }
        Ok((w, k))
    }

    /// Check 5: whether `body`'s aggregate verifies over its
    /// [`lists::list_digest`] on the draw's network under the roster keys
    /// of the holders its `endorsers` names, each once; false where one of
    /// them has no roster key of the draw's roster day.
    fn verifies(&self, body: &ListBody, bls: &dyn RosterBls) -> bool {
        let keys: Option<Vec<[u8; 48]>> = self
            .keys
            .iter()
            .enumerate()
            .filter(|(j, _)| bit(&body.endorsers, *j))
            .map(|(_, key)| self.draw.bls.get(key).copied())
            .collect();
        let digest = lists::list_digest(&self.draw.network_id, body);
        keys.is_some_and(|keys| bls.verify_counted(&digest, &keys, &body.signature))
    }

    /// The running attempt's first step is decided by `record`, at R1:
    /// round 2 starts at B = `next(R1)`, or the attempt ends at R1 where
    /// the record names fewer dealers than the floor in force at A, or
    /// where no floor is read there. Where B is no slot, nothing starts.
    fn decide_first(&mut self, record: &ListRecord, clock: &dyn ChainClock) {
        let dealers = (0..self.draw.holders.len()).filter(|&s| bit(&record.body.seats, s)).count();
        let Some(a) = self.running.as_mut() else { return };
        a.first = Some(record.clone());
        if a.floor.is_none_or(|floor| dealers < usize::from(floor)) {
            self.end(Some(Ended::At(record.slot)), clock);
            return;
        }
        match schedule::round2_start(clock, record.slot) {
            Some(b) => a.round2 = Some(b),
            None => self.end(None, clock),
        }
    }

    /// The running attempt's second step is decided by `record`, at R2: a
    /// short one ends the attempt at R2; otherwise the results go out from
    /// C = `next(R2)` and the attempt ends at C + 60. Where C is no slot,
    /// nothing starts.
    fn decide_second(&mut self, record: &ListRecord, clock: &dyn ChainClock) {
        let Some(a) = self.running.as_mut() else { return };
        a.second = Some(record.clone());
        if record.body.mark == SHORT {
            self.end(Some(Ended::At(record.slot)), clock);
            return;
        }
        match schedule::results_start(clock, record.slot) {
            Some(c) => {
                a.results = Some(c);
                self.end(Some(Ended::AfterResults(c)), clock);
            }
            None => self.end(None, clock),
        }
    }

    /// A new draw of the term in the block at slot `x`, taken after every
    /// block read and before any record of its own block: every block
    /// before `x` counts as read, the attempt running at `x` ends there, its
    /// deciding first record's `out`, if it has one, joining the term's
    /// out-set, and this draw starts no attempt again, so no record counts
    /// here from `x` on. An attempt whose second step was decided before
    /// `x` has ended already, its results running on to C + 60, and one set
    /// to start at `x` or later never starts.
    ///
    /// Gives the number of the new draw's first attempt: one past the last
    /// attempt of the term that started. That is one past the attempt
    /// ended at `x`; the number of the attempt that never starts; with
    /// none set to start, one past the last that ended; and with none ever
    /// run, the number the timeline began with. `None` past u32's end.
    ///
    /// A new draw out of order is refused and changes nothing
    /// ([`Refused::Order`]): one in a block already read, or at or before
    /// the block of a record already read, as [`Timeline::read`] refuses a
    /// record out of order.
    pub fn new_draw(&mut self, x: u64, clock: &dyn ChainClock) -> Result<Option<u32>, Refused> {
        if x < self.read_below || self.last_read.is_some_and(|(slot, _)| slot >= x) {
            return Err(Refused::Order);
        }
        self.read_to(x, clock);
        let running = self.running.as_ref().map(|a| (a.start < x, a.number));
        let next = match running {
            Some((true, _)) => self.close(Some(Ended::At(x))).and_then(|number| number.checked_add(1)),
            Some((false, number)) => Some(number),
            None => self.last.as_ref().map_or(Some(self.number), |a| a.number.checked_add(1)),
        };
        self.running = None;
        Ok(next)
    }

    /// Ends the running attempt as `ended` says, `None` for no slot, as
    /// `close` does, and sets the next attempt, numbered one on, to start
    /// where the schedule puts it. None starts where that is no slot, or
    /// not after the end, or past the last attempt number.
    fn end(&mut self, ended: Option<Ended>, clock: &dyn ChainClock) {
        let Some(number) = self.close(ended) else { return };
        let next = ended.and_then(|e| schedule::next_attempt(clock, e).filter(|&start| start > end_slot(e)));
        self.running = match (next, number.checked_add(1)) {
            (Some(start), Some(number)) => Some(self.attempt(number, start, clock)),
            _ => None,
        };
    }

    /// Ends the running attempt as `ended` says, `None` for no slot, and
    /// keeps it as the last: the holders its first record's `out` names
    /// join the term's out-set. Gives its number; `None` if none runs.
    fn close(&mut self, ended: Option<Ended>) -> Option<u32> {
        let mut a = self.running.take()?;
        a.ended = ended;
        if let Some(first) = &a.first {
            for (j, key) in self.keys.iter().enumerate() {
                if bit(&first.body.out, j) {
                    self.out_set.insert(*key);
                }
            }
        }
        let number = a.number;
        self.last = Some(a);
        Some(number)
    }

    /// Attempt `number`, starting at `start`, with the floor in force there.
    fn attempt(&self, number: u32, start: u64, clock: &dyn ChainClock) -> Attempt {
        let floor = schedule::floor_elapsed_ms(clock, self.draw.began_ms, start)
            .map(|elapsed| SCHEDULE.floor_at(elapsed, self.seats, self.draw.threshold, SCHEDULE.wait_ms));
        Attempt { number, start, floor, first: None, round2: None, second: None, results: None, ended: None }
    }
}

/// The slot an attempt that `ended` so ended at, or whose results started
/// at: the next attempt starts after it.
fn end_slot(ended: Ended) -> u64 {
    match ended {
        Ended::AfterResults(c) => c,
        Ended::At(x) => x,
    }
}

/// Whether `bits` is a bitmap of `len` bits: `ceil(len / 8)` bytes, with
/// no bit at `len` or above.
fn fits(bits: &[u8], len: usize) -> bool {
    let used = len % 8;
    bits.len() == len.div_ceil(8) && (used == 0 || bits.last().is_some_and(|last| last >> used == 0))
}

/// Whether bit `i` of `bits` is set, least significant bit first; false
/// past the end.
fn bit(bits: &[u8], i: usize) -> bool {
    bits.get(i / 8).is_some_and(|byte| (byte >> (i % 8)) & 1 == 1)
}

/// A bitmap of `len` bits with the bits `set`, least significant bit
/// first: `ceil(len / 8)` bytes, as the record checks read `seats`, `out`
/// and `endorsers`. A bit at `len` or above is left out.
pub fn bits(len: usize, set: impl IntoIterator<Item = usize>) -> Vec<u8> {
    let mut map = vec![0; len.div_ceil(8)];
    for i in set.into_iter().filter(|&i| i < len) {
        if let Some(byte) = map.get_mut(i / 8) {
            *byte |= 1 << (i % 8);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use chain_tx::hash::keccak256;

    use super::*;
    use crate::test_bls::FakeBls;

    /// 32-slot epochs of 30,000-ms slots from slot 0: `next` is the first
    /// slot of the third epoch after the slot's, and no slot past u64.
    struct Epochs;

    impl ChainClock for Epochs {
        fn next(&self, slot: u64) -> u64 {
            (slot / 32).checked_add(3).and_then(|e| e.checked_mul(32)).unwrap_or(u64::MAX)
        }

        fn start_ms(&self, slot: u64) -> u64 {
            slot.saturating_mul(30_000)
        }
    }

    /// [`Epochs`], whose `next` is no slot from the slot it holds on.
    struct NoNextFrom(u64);

    impl ChainClock for NoNextFrom {
        fn next(&self, slot: u64) -> u64 {
            if slot >= self.0 {
                u64::MAX
            } else {
                Epochs.next(slot)
            }
        }

        fn start_ms(&self, slot: u64) -> u64 {
            Epochs.start_ms(slot)
        }
    }

    /// [`Epochs`], whose `next` is the slot itself: never after it.
    struct Still;

    impl ChainClock for Still {
        fn next(&self, slot: u64) -> u64 {
            slot
        }

        fn start_ms(&self, slot: u64) -> u64 {
            Epochs.start_ms(slot)
        }
    }

    /// The aggregate these tests sign with: the digest, then the hash of
    /// the keys in order, each once.
    fn fake_aggregate(digest: &B32, keys: &[[u8; 48]]) -> [u8; 96] {
        let mut sig = [0; 96];
        sig[..32].copy_from_slice(digest);
        sig[32..64].copy_from_slice(&keccak256(&keys.concat()));
        sig
    }

    /// Roster keys whose aggregates are [`fake_aggregate`]'s, counting the
    /// aggregates they check.
    #[derive(Default)]
    struct Keys {
        checked: Cell<u32>,
    }

    impl RosterBls for Keys {
        fn sign_list(&self, _: &B32, _: &B32, _: &ListBody) -> Option<[u8; 96]> {
            None
        }

        fn aggregate(&self, _: &[[u8; 96]]) -> Option<[u8; 96]> {
            None
        }

        fn verify_counted(&self, digest: &B32, keys: &[[u8; 48]], sig: &[u8; 96]) -> bool {
            self.checked.set(self.checked.get() + 1);
            *sig == fake_aggregate(digest, keys)
        }
    }

    const NETWORK: B32 = [1; 32];
    const CHAMPION: B32 = [2; 32];
    const TABLE: B32 = [4; 32];

    /// Holder j's keyId, ascending with j.
    fn key(j: usize) -> B32 {
        [j as u8 + 1; 32]
    }

    /// The 16 seats' holders: seat s is held by holder 5s mod 12, so
    /// holders 0, 3, 5 and 10 hold two seats each and the 8 others one,
    /// and the seats' order is not the holders'.
    fn holders() -> Vec<B32> {
        (0..16).map(|s| key(5 * s % 12)).collect()
    }

    /// The seats of holder j.
    fn seats_of(j: usize) -> Vec<usize> {
        (0..16).filter(|s| 5 * s % 12 == j).collect()
    }

    /// The draw of 16 seats and threshold 11, its floor counted from
    /// `began_ms`.
    fn draw(began_ms: u64) -> Draw {
        Draw {
            network_id: NETWORK,
            champion: CHAMPION,
            term: 1,
            seat_table: TABLE,
            holders: holders(),
            bls: (0..12).map(|j| (key(j), [j as u8 + 1; 48])).collect(),
            threshold: 11,
            began_ms,
        }
    }

    /// The draw's attempts from attempt 0 at A = `start`, the holders `out`
    /// out for the term, the floor counted from slot 0.
    fn timeline(start: u64, out: &[usize]) -> Timeline {
        Timeline::new(draw(0), 0, start, out.iter().map(|&j| key(j)).collect(), &Epochs).unwrap()
    }

    /// An unsigned list of `attempt`'s `step`, of turn `k` of the step: every
    /// seat deals, no holder is out and every holder endorses.
    fn body(attempt: u32, step: Step, k: u32) -> ListBody {
        let second = if step == Step::Second { lists::max_turns(16) } else { 0 };
        ListBody {
            champion: CHAMPION,
            term: 1,
            seat_table: TABLE,
            attempt,
            step,
            turn: lists::attempt_first_turn(attempt, 16) + second + k,
            digest: [5; 32],
            mark: 0,
            seats: bits(16, 0..16),
            out: if step == Step::First { bits(12, []) } else { Vec::new() },
            endorsers: bits(12, 0..12),
            signature: [0; 96],
        }
    }

    /// `body` with its endorsers' aggregate over its digest on `network`.
    fn signed_on(network: &B32, mut body: ListBody) -> ListBody {
        let keys: Vec<[u8; 48]> = (0..12).filter(|&j| bit(&body.endorsers, j)).map(|j| [j as u8 + 1; 48]).collect();
        body.signature = fake_aggregate(&lists::list_digest(network, &body), &keys);
        body
    }

    /// `body`, signed, landed at `slot`, the `index`-th of its block.
    fn at(slot: u64, index: u32, body: ListBody) -> ListRecord {
        ListRecord { slot, index, body: signed_on(&NETWORK, body) }
    }

    /// The roster keys of the draw's holders, as the stand-in signs with
    /// them.
    fn roster() -> FakeBls {
        FakeBls::new(draw(0).bls)
    }

    /// The partials of the holders `by` over `body`'s digest on this
    /// network, by keyId.
    fn partials(bls: &FakeBls, body: &ListBody, by: impl IntoIterator<Item = usize>) -> BTreeMap<B32, [u8; 96]> {
        by.into_iter().filter_map(|j| bls.sign_list(&key(j), &NETWORK, body).map(|p| (key(j), p))).collect()
    }

    /// The first valid record of each step decides it: the first list's at
    /// R1 = 252 starts round 2 at B = next(252) = 320, and the second's at
    /// R2 = 380 starts the results at C = next(380) = 448. The attempt ends
    /// at C + 60 = 508, where attempt 1 starts, the floor read there, and
    /// another second list of attempt 0 counts for nothing.
    #[test]
    fn the_first_valid_record_of_each_step_decides_it() {
        let (mut t, keys) = (timeline(192, &[]), Keys::default());
        assert_eq!(t.running().map(|a| (a.number, a.start, a.floor)), Some((0, 192, Some(16))));
        assert_eq!(t.read(&at(252, 0, body(0, Step::First, 0)), &Epochs, &keys), Ok(Step::First));
        assert_eq!(t.running().map(|a| (a.number, a.round2)), Some((0, Some(320))));
        assert_eq!(t.read(&at(380, 0, body(0, Step::Second, 0)), &Epochs, &keys), Ok(Step::Second));
        assert_eq!(t.read(&at(380, 1, body(0, Step::Second, 1)), &Epochs, &keys), Err(Refused::Attempt));
        let last = t.last().unwrap();
        assert_eq!((last.number, last.round2, last.results), (0, Some(320), Some(448)));
        assert_eq!(last.ended, Some(Ended::AfterResults(448)));
        assert_eq!([&last.first, &last.second].map(|r| r.as_ref().map(|r| r.slot)), [Some(252), Some(380)]);
        assert_eq!(t.running().map(|a| (a.number, a.start, a.floor)), Some((1, 508, Some(16))));
        assert!(t.out_set().is_empty());
    }

    /// Of two valid records of a step in one block the earlier wins, and a
    /// later record of the step counts for nothing, refused before its
    /// aggregate is checked: neither costs a pairing, not even one whose
    /// aggregate would fail.
    #[test]
    fn of_two_valid_records_in_one_block_the_earlier_wins() {
        let (mut t, keys) = (timeline(192, &[]), Keys::default());
        let other = ListBody { digest: [6; 32], ..body(0, Step::First, 0) };
        assert_eq!(t.read(&at(252, 0, body(0, Step::First, 0)), &Epochs, &keys), Ok(Step::First));
        assert_eq!(t.read(&at(252, 1, other.clone()), &Epochs, &keys), Err(Refused::Decided));
        let unsigned = ListRecord { slot: 260, index: 0, body: other };
        assert_eq!(t.read(&unsigned, &Epochs, &keys), Err(Refused::Decided));
        assert_eq!(keys.checked.get(), 1);
        let first = t.running().and_then(|a| a.first.as_ref()).map(|r| (r.index, r.body.digest));
        assert_eq!(first, Some((0, [5; 32])));
    }

    /// A record of turn k counts from turn k's start, the step's for its
    /// first turn, to the end of turn k + 1: turn 1's from 282 to 341. A
    /// turn the step doesn't keep counts nowhere: turn 32 is the second
    /// step's first, and turn 65 attempt 1's first.
    #[test]
    fn a_record_counts_only_in_its_turns_window() {
        let keys = Keys::default();
        let mut t = timeline(192, &[]);
        for (i, (slot, turn)) in [(281, 1), (300, 32), (300, 65), (342, 1)].into_iter().enumerate() {
            let record = at(slot, i as u32, ListBody { turn, ..body(0, Step::First, 0) });
            assert_eq!(t.read(&record, &Epochs, &keys), Err(Refused::Turn), "turn {turn} at {slot}");
        }
        for slot in [282, 341] {
            let mut t = timeline(192, &[]);
            assert_eq!(t.read(&at(slot, 0, body(0, Step::First, 1)), &Epochs, &keys), Ok(Step::First), "at {slot}");
        }
    }

    /// A second list marked short names the step's first turn and counts
    /// from B = 320 up to B + 120 = 440: it ends the attempt at its slot,
    /// and the next starts at next(R2), 512 for R2 = 439. A record of
    /// attempt 1 counts for nothing before 512, nor one of turn 64, below
    /// attempt 1's first, 65; one of turn 65 counts from 512. An
    /// unmarked second list of turn 33 counts at 420, where a short one
    /// doesn't.
    #[test]
    fn a_short_second_record_ends_the_attempt_at_its_slot() {
        let keys = Keys::default();
        let short = |k: u32| ListBody { mark: SHORT, ..body(0, Step::Second, k) };
        let mut t = timeline(192, &[]);
        assert_eq!(t.read(&at(252, 0, body(0, Step::First, 0)), &Epochs, &keys), Ok(Step::First));
        assert_eq!(t.read(&at(420, 0, short(1)), &Epochs, &keys), Err(Refused::Turn));
        assert_eq!(t.read(&at(440, 0, short(0)), &Epochs, &keys), Err(Refused::Turn));
        let mut t = timeline(192, &[]);
        assert_eq!(t.read(&at(252, 0, body(0, Step::First, 0)), &Epochs, &keys), Ok(Step::First));
        assert_eq!(t.read(&at(439, 0, short(0)), &Epochs, &keys), Ok(Step::Second));
        assert_eq!(t.last().map(|a| (a.ended, a.results)), Some((Some(Ended::At(439)), None)));
        assert_eq!(t.running().map(|a| (a.number, a.start)), Some((1, 512)));
        assert_eq!(t.read(&at(480, 0, body(1, Step::First, 0)), &Epochs, &keys), Err(Refused::Attempt));
        let below = ListBody { turn: 64, ..body(1, Step::First, 0) };
        assert_eq!(t.read(&at(512, 0, below), &Epochs, &keys), Err(Refused::Turn));
        assert_eq!(t.read(&at(512, 1, body(1, Step::First, 0)), &Epochs, &keys), Ok(Step::First));
        let mut t = timeline(192, &[]);
        assert_eq!(t.read(&at(252, 0, body(0, Step::First, 0)), &Epochs, &keys), Ok(Step::First));
        assert_eq!(t.read(&at(420, 0, body(0, Step::Second, 1)), &Epochs, &keys), Ok(Step::Second));
    }

    /// A record of another term, champion or seat table counts for nothing,
    /// as does one of another attempt than the one running at its slot,
    /// one of that attempt before its start A, one of step 2 before B and
    /// one of step 1 from B. Between R1 = 252 and B = 320 a first list
    /// counts for nothing too, its step being decided. A second list counts
    /// from B itself, 320, where a first list no longer does.
    #[test]
    fn a_record_of_another_draw_attempt_or_step_counts_for_nothing() {
        let (mut t, keys) = (timeline(192, &[]), Keys::default());
        let first = || body(0, Step::First, 0);
        let refused = [
            (191, first(), Refused::Attempt),
            (252, ListBody { term: 2, ..first() }, Refused::Draw),
            (252, ListBody { champion: [9; 32], ..first() }, Refused::Draw),
            (252, ListBody { seat_table: [9; 32], ..first() }, Refused::Draw),
            (252, body(1, Step::First, 0), Refused::Attempt),
            (252, body(0, Step::Second, 0), Refused::Attempt),
        ];
        for (i, (slot, b, why)) in refused.into_iter().enumerate() {
            assert_eq!(t.read(&at(slot, i as u32, b), &Epochs, &keys), Err(why), "record {i}");
        }
        assert_eq!(t.read(&at(252, 9, first()), &Epochs, &keys), Ok(Step::First));
        assert_eq!(t.read(&at(300, 0, body(0, Step::Second, 0)), &Epochs, &keys), Err(Refused::Attempt));
        assert_eq!(t.read(&at(310, 0, body(0, Step::First, 1)), &Epochs, &keys), Err(Refused::Decided));
        assert_eq!(t.read(&at(320, 0, body(0, Step::First, 2)), &Epochs, &keys), Err(Refused::Attempt));
        assert_eq!(t.read(&at(320, 1, body(0, Step::Second, 0)), &Epochs, &keys), Ok(Step::Second));
    }

    /// A record whose bitmaps have another length or a bit past their end,
    /// whose mark its step doesn't take, or with an `out` at step 2, counts
    /// for nothing.
    #[test]
    fn a_record_whose_bitmaps_or_mark_dont_fit_counts_for_nothing() {
        let (mut t, keys) = (timeline(192, &[]), Keys::default());
        let first = || body(0, Step::First, 0);
        let refused = [
            ListBody { seats: bits(24, 0..16), ..first() },
            ListBody { seats: bits(8, 0..8), ..first() },
            ListBody { endorsers: bits(16, 0..13), ..first() },
            ListBody { out: Vec::new(), ..first() },
            ListBody { mark: SHORT, ..first() },
        ];
        for (i, b) in refused.into_iter().enumerate() {
            assert_eq!(t.read(&at(252, i as u32, b), &Epochs, &keys), Err(Refused::Form), "record {i}");
        }
        assert_eq!(t.read(&at(252, 9, first()), &Epochs, &keys), Ok(Step::First));
        let second = || body(0, Step::Second, 0);
        let refused = [ListBody { out: bits(12, []), ..second() }, ListBody { mark: 2, ..second() }];
        for (i, b) in refused.into_iter().enumerate() {
            assert_eq!(t.read(&at(380, i as u32, b), &Epochs, &keys), Err(Refused::Form), "second {i}");
        }
        assert_eq!(t.read(&at(380, 9, second()), &Epochs, &keys), Ok(Step::Second));
    }

    /// At step 1 `out` names every holder of the term's out-set, here
    /// holder 7, whose one seat is 11, and no dealer's holder. A deciding
    /// first record's `out` joins the out-set: holder 9 too, here.
    #[test]
    fn a_first_record_names_the_out_set_and_no_dealer_out() {
        let (mut t, keys) = (timeline(192, &[7]), Keys::default());
        assert_eq!([seats_of(7), seats_of(9), seats_of(2)], [[11], [9], [10]]);
        let listing = |out: &[usize], idle: &[usize]| ListBody {
            out: bits(12, out.iter().copied()),
            seats: bits(16, (0..16).filter(|s| !idle.contains(s))),
            ..body(0, Step::First, 0)
        };
        let refused = [listing(&[], &[11]), listing(&[7], &[]), listing(&[7, 2], &[11])];
        for (i, b) in refused.into_iter().enumerate() {
            assert_eq!(t.read(&at(252, i as u32, b), &Epochs, &keys), Err(Refused::Out), "record {i}");
        }
        assert_eq!(t.read(&at(252, 9, listing(&[7, 9], &[11, 9])), &Epochs, &keys), Ok(Step::First));
        assert_eq!(t.out_set(), &BTreeSet::from([key(7), key(9)]));
    }

    /// The endorsing holders' seats, less those of holders in the term's
    /// out-set, reach the threshold, 11. Holders 0, 3, 5 and 10 hold two
    /// seats each; with holder 0 out for the term, its two don't count.
    #[test]
    fn the_endorsers_seats_less_the_out_set_reach_the_threshold() {
        let keys = Keys::default();
        let endorsed = |by: &[usize], out: &[usize]| ListBody {
            endorsers: bits(12, by.iter().copied()),
            out: bits(12, out.iter().copied()),
            seats: bits(16, (0..16).filter(|s| out.iter().all(|&j| !seats_of(j).contains(s)))),
            ..body(0, Step::First, 0)
        };
        let (ten, eleven) = ([0, 3, 5, 10, 1, 2], [0, 3, 5, 10, 1, 2, 4]);
        let mut t = timeline(192, &[]);
        assert_eq!(t.read(&at(252, 0, endorsed(&ten, &[])), &Epochs, &keys), Err(Refused::Endorsers));
        assert_eq!(t.read(&at(252, 1, endorsed(&eleven, &[])), &Epochs, &keys), Ok(Step::First));
        let mut t = timeline(192, &[0]);
        assert_eq!(t.read(&at(252, 0, endorsed(&eleven, &[0])), &Epochs, &keys), Err(Refused::Endorsers));
        let thirteen = [0, 3, 5, 10, 1, 2, 4, 6, 7];
        assert_eq!(t.read(&at(252, 1, endorsed(&thirteen, &[0])), &Epochs, &keys), Ok(Step::First));
    }

    /// The aggregate verifies over the record's digest on this network
    /// under its endorsers' roster keys: one that doesn't, one made on
    /// another network, and one naming an endorser with no roster key,
    /// though the other endorsers' keys alone make its aggregate, count
    /// for nothing.
    #[test]
    fn the_aggregate_verifies_under_the_endorsers_roster_keys() {
        let (mut t, keys) = (timeline(192, &[]), Keys::default());
        let unsigned = ListRecord { slot: 252, index: 0, body: body(0, Step::First, 0) };
        assert_eq!(t.read(&unsigned, &Epochs, &keys), Err(Refused::Signature));
        let elsewhere = ListRecord { slot: 252, index: 1, body: signed_on(&[9; 32], body(0, Step::First, 0)) };
        assert_eq!(t.read(&elsewhere, &Epochs, &keys), Err(Refused::Signature));
        assert_eq!(t.read(&at(252, 2, body(0, Step::First, 0)), &Epochs, &keys), Ok(Step::First));
        let mut no_key = draw(0);
        no_key.bls.remove(&key(11));
        let mut t = Timeline::new(no_key, 0, 192, BTreeSet::new(), &Epochs).unwrap();
        let mut named = body(0, Step::First, 0);
        let others: Vec<[u8; 48]> = (0..11).map(|j| [j as u8 + 1; 48]).collect();
        named.signature = fake_aggregate(&lists::list_digest(&NETWORK, &named), &others);
        let named = ListRecord { slot: 252, index: 0, body: named };
        assert_eq!(t.read(&named, &Epochs, &keys), Err(Refused::Signature));
        let without = ListBody { endorsers: bits(12, 0..11), ..body(0, Step::First, 0) };
        assert_eq!(t.read(&at(252, 1, without), &Epochs, &keys), Ok(Step::First));
        assert_eq!(keys.checked.get(), 4);
    }

    /// The floor is read at A, from the draw's start, here slot 1,000's.
    /// At A = 3,848, under 24 hours on, it is all 16 seats, so a first
    /// record at R1 = 3,908 naming 15 dealers ends the attempt at R1,
    /// though 24 hours have passed there. Attempt 1 starts at next(3,908) =
    /// 4,000, where the floor is 15, and the same 15 dealers carry it on to
    /// B = 4,128.
    #[test]
    fn the_floor_is_read_at_a_and_a_first_record_short_of_it_ends_the_attempt() {
        let keys = Keys::default();
        let mut t = Timeline::new(draw(30_000_000), 0, 3_848, BTreeSet::new(), &Epochs).unwrap();
        let fifteen =
            |attempt| ListBody { seats: bits(16, (0..16).filter(|&s| s != 7)), ..body(attempt, Step::First, 0) };
        assert_eq!(t.running().map(|a| a.floor), Some(Some(16)));
        assert_eq!(t.read(&at(3_908, 0, fifteen(0)), &Epochs, &keys), Ok(Step::First));
        assert_eq!(t.last().map(|a| (a.ended, a.round2)), Some((Some(Ended::At(3_908)), None)));
        assert_eq!(t.running().map(|a| (a.number, a.start, a.floor)), Some((1, 4_000, Some(15))));
        assert_eq!(t.read(&at(4_060, 0, fifteen(1)), &Epochs, &keys), Ok(Step::First));
        assert_eq!(t.running().map(|a| (a.number, a.round2)), Some((1, Some(4_128))));
    }

    /// Where A's start is past u64 no floor is read there, and a first
    /// record ends the attempt at its slot whatever it names.
    #[test]
    fn where_no_floor_is_read_a_first_record_ends_the_attempt() {
        let a = u64::MAX / 30_000 + 1;
        let (mut t, keys) = (timeline(a, &[]), Keys::default());
        assert_eq!(t.running().map(|x| x.floor), Some(None));
        assert_eq!(t.read(&at(a + 60, 0, body(0, Step::First, 0)), &Epochs, &keys), Ok(Step::First));
        assert_eq!(t.last().map(|x| (x.ended, x.round2)), Some((Some(Ended::At(a + 60)), None)));
        assert_eq!(t.running().map(|x| (x.number, x.start)), Some((1, Epochs.next(a + 60))));
    }

    /// A step with no record before L ends the attempt at L once every
    /// block before L is read: the first step's L, 1,212, after which
    /// attempt 1 starts at next(1,212) = 1,280; the second step's, 1,340
    /// from B = 320, after which attempt 1 starts at 1,408. A late record
    /// of the attempt that ended revives nothing. A record past L ends the
    /// attempt there before it is read.
    #[test]
    fn a_step_with_no_record_before_l_ends_the_attempt_at_l() {
        let keys = Keys::default();
        let mut t = timeline(192, &[]);
        t.read_through(1_210, &Epochs);
        assert_eq!(t.running().map(|a| (a.number, a.ended)), Some((0, None)));
        t.read_through(1_211, &Epochs);
        assert_eq!(t.last().map(|a| (a.number, a.ended)), Some((0, Some(Ended::At(1_212)))));
        assert_eq!(t.running().map(|a| (a.number, a.start)), Some((1, 1_280)));
        assert_eq!(t.read(&at(1_212, 0, body(0, Step::First, 31)), &Epochs, &keys), Err(Refused::Attempt));
        assert_eq!(t.running().map(|a| (a.number, a.first.is_none())), Some((1, true)));
        let mut t = timeline(192, &[]);
        assert_eq!(t.read(&at(252, 0, body(0, Step::First, 0)), &Epochs, &keys), Ok(Step::First));
        t.read_through(1_338, &Epochs);
        assert_eq!(t.running().map(|a| a.number), Some(0));
        t.read_through(1_339, &Epochs);
        assert_eq!(t.last().map(|a| a.ended), Some(Some(Ended::At(1_340))));
        assert_eq!(t.running().map(|a| (a.number, a.start)), Some((1, 1_408)));
        let mut t = timeline(192, &[]);
        assert_eq!(t.read(&at(1_300, 0, body(1, Step::First, 0)), &Epochs, &keys), Ok(Step::First));
        assert_eq!(t.last().map(|a| a.ended), Some(Some(Ended::At(1_212))));
    }

    /// Where the schedule gives no slot nothing starts: not the next
    /// attempt after L, not round 2 after R1, not the results after R2. Nor
    /// does an attempt start where the last ended, or past the last attempt
    /// number, which keeps no turn.
    #[test]
    fn where_the_schedule_gives_no_slot_nothing_starts() {
        let keys = Keys::default();
        let never = NoNextFrom(0);
        let mut t = Timeline::new(draw(0), 0, 192, BTreeSet::new(), &never).unwrap();
        t.read_through(1_211, &never);
        assert_eq!((t.last().map(|a| a.ended), t.running()), (Some(Some(Ended::At(1_212))), None));
        assert_eq!(t.read(&at(1_300, 0, body(1, Step::First, 0)), &never, &keys), Err(Refused::Attempt));
        let mut t = Timeline::new(draw(0), 0, 192, BTreeSet::new(), &never).unwrap();
        assert_eq!(t.read(&at(252, 0, body(0, Step::First, 0)), &never, &keys), Ok(Step::First));
        assert_eq!((t.last().map(|a| (a.round2, a.ended)), t.running()), (Some((None, None)), None));
        let late = NoNextFrom(300);
        let mut t = Timeline::new(draw(0), 0, 192, BTreeSet::new(), &late).unwrap();
        assert_eq!(t.read(&at(252, 0, body(0, Step::First, 0)), &late, &keys), Ok(Step::First));
        assert_eq!(t.read(&at(380, 0, body(0, Step::Second, 0)), &late, &keys), Ok(Step::Second));
        assert_eq!((t.last().map(|a| (a.results, a.ended)), t.running()), (Some((None, None)), None));
        let mut t = Timeline::new(draw(0), 0, 192, BTreeSet::new(), &Still).unwrap();
        t.read_through(1_211, &Still);
        assert_eq!((t.last().map(|a| a.ended), t.running()), (Some(Some(Ended::At(1_212))), None));
        let mut t = Timeline::new(draw(0), u32::MAX, 192, BTreeSet::new(), &Epochs).unwrap();
        let last = ListBody { attempt: u32::MAX, turn: u32::MAX, ..body(0, Step::First, 0) };
        assert_eq!(t.read(&at(252, 0, last), &Epochs, &keys), Err(Refused::Turn));
        t.read_through(1_211, &Epochs);
        assert_eq!(
            (t.last().map(|a| (a.number, a.ended)), t.running()),
            (Some((u32::MAX, Some(Ended::At(1_212)))), None)
        );
    }

    /// Records are read in finalized order: one before a record or a block
    /// already read is a reading out of order, and counts for nothing.
    #[test]
    fn records_are_read_in_finalized_order() {
        let (mut t, keys) = (timeline(192, &[]), Keys::default());
        assert_eq!(t.read(&at(252, 1, body(0, Step::First, 0)), &Epochs, &keys), Ok(Step::First));
        assert_eq!(t.read(&at(252, 1, body(0, Step::First, 0)), &Epochs, &keys), Err(Refused::Order));
        assert_eq!(t.read(&at(252, 0, body(0, Step::First, 0)), &Epochs, &keys), Err(Refused::Order));
        t.read_through(300, &Epochs);
        assert_eq!(t.read_below(), 301);
        assert_eq!(t.read(&at(300, 5, body(0, Step::First, 1)), &Epochs, &keys), Err(Refused::Order));
        assert_eq!(t.read(&at(301, 0, body(0, Step::First, 1)), &Epochs, &keys), Err(Refused::Decided));
    }

    /// A draw of no seat or more than the most, or with a threshold of 0 or
    /// above its seats, makes no timeline, and a start past u64 starts no
    /// attempt. The bitmaps' holders are the draw's distinct holders,
    /// ascending by keyId, whatever the seats' order.
    #[test]
    fn a_timeline_needs_a_draw_it_can_read() {
        let made = |draw: Draw, start| Timeline::new(draw, 0, start, BTreeSet::new(), &Epochs);
        assert!(made(Draw { holders: Vec::new(), ..draw(0) }, 192).is_err());
        assert!(made(Draw { holders: vec![key(0); usize::from(MAX_SEATS) + 1], ..draw(0) }, 192).is_err());
        assert!(made(Draw { threshold: 0, ..draw(0) }, 192).is_err());
        assert!(made(Draw { threshold: 17, ..draw(0) }, 192).is_err());
        assert!(made(Draw { threshold: 16, ..draw(0) }, 192).is_ok());
        assert_eq!(made(draw(0), u64::MAX).map(|t| t.running().is_none()), Ok(true));
        assert_eq!(made(draw(0), 192).map(|t| t.keys().to_vec()), Ok((0..12).map(key).collect::<Vec<B32>>()));
    }

    /// A new draw at its block X ends the attempt running there at X, and
    /// that attempt's deciding first record's `out` joins the out-set.
    /// Attempt 0 from A = 2,900, over 24 hours on, where the floor is 15,
    /// decides its first list at 2,960 with holder 9 out and its one seat
    /// idle, and round 2 starts at B = 3,040. A new draw at 3,100 ends it as
    /// the second list's turns begin, holder 9 is out, and attempt 1 is the
    /// new draw's first. A record in the new draw's block counts for
    /// nothing, and this draw starts nothing again. With no record at all, a
    /// new draw at 1,300 finds attempt 0 ended at L = 1,212 and attempt 1
    /// running from 1,280: it ends attempt 1, and the new draw's first is 2.
    #[test]
    fn a_new_draw_ends_the_running_attempt_at_its_block() {
        let keys = Keys::default();
        let mut t = timeline(2_900, &[]);
        assert_eq!(t.running().map(|a| a.floor), Some(Some(15)));
        let dealing = (0..16).filter(|&s| s != 9);
        let out = ListBody { out: bits(12, [9]), seats: bits(16, dealing), ..body(0, Step::First, 0) };
        assert_eq!(t.read(&at(2_960, 0, out), &Epochs, &keys), Ok(Step::First));
        assert_eq!((t.running().map(|a| a.round2), t.out_set().len()), (Some(Some(3_040)), 0));
        assert_eq!(t.new_draw(3_100, &Epochs), Ok(Some(1)));
        assert_eq!(t.last().map(|a| (a.number, a.ended)), Some((0, Some(Ended::At(3_100)))));
        assert_eq!((t.out_set(), t.running()), (&BTreeSet::from([key(9)]), None));
        assert_eq!(t.read(&at(3_100, 0, body(0, Step::Second, 0)), &Epochs, &keys), Err(Refused::Attempt));
        t.read_through(5_000, &Epochs);
        assert_eq!(t.running(), None);
        let mut t = timeline(192, &[]);
        assert_eq!(t.new_draw(1_300, &Epochs), Ok(Some(2)));
        assert_eq!(t.last().map(|a| (a.number, a.start, a.ended)), Some((1, 1_280, Some(Ended::At(1_300)))));
    }

    /// The new draw's first attempt is numbered one past the last attempt
    /// of the term that started. Attempt 0's results run from C = 448 to
    /// 508, where attempt 1 is set to start: a new draw at 508 ends
    /// nothing, attempt 0's second list being decided, and attempt 1 never
    /// starts, so the new draw's first is 1. Where no attempt is set to
    /// start it is one past the last that ended, where none ever ran the
    /// number the timeline began with, and past u32's end there is none.
    #[test]
    fn a_new_draws_first_attempt_is_one_past_the_last_that_started() {
        let keys = Keys::default();
        let mut t = timeline(192, &[]);
        assert_eq!(t.read(&at(252, 0, body(0, Step::First, 0)), &Epochs, &keys), Ok(Step::First));
        assert_eq!(t.read(&at(380, 0, body(0, Step::Second, 0)), &Epochs, &keys), Ok(Step::Second));
        assert_eq!(t.running().map(|a| (a.number, a.start)), Some((1, 508)));
        assert_eq!(t.new_draw(508, &Epochs), Ok(Some(1)));
        assert_eq!(t.last().map(|a| (a.number, a.ended)), Some((0, Some(Ended::AfterResults(448)))));
        assert_eq!(t.running(), None);
        let never = NoNextFrom(0);
        let mut t = Timeline::new(draw(0), 4, 192, BTreeSet::new(), &never).unwrap();
        t.read_through(1_211, &never);
        assert_eq!(t.new_draw(2_000, &never), Ok(Some(5)));
        let mut t = Timeline::new(draw(0), 7, u64::MAX, BTreeSet::new(), &Epochs).unwrap();
        assert_eq!(t.new_draw(2_000, &Epochs), Ok(Some(7)));
        let mut t = Timeline::new(draw(0), u32::MAX, 192, BTreeSet::new(), &Epochs).unwrap();
        assert_eq!(t.new_draw(300, &Epochs), Ok(None));
    }

    /// A new draw out of order is refused and changes nothing: one in the
    /// block of a record read, or below a block read. Attempt 0 from
    /// A = 192 decides its first list at 252: a new draw at 252 or at 200
    /// is refused, and one at 253 ends attempt 0 there. With every block
    /// through 1,000 read and no record, a new draw at 1,000 is refused,
    /// and one at 1,001 ends attempt 0 there.
    #[test]
    fn a_new_draw_out_of_order_is_refused_and_changes_nothing() {
        let keys = Keys::default();
        let mut t = timeline(192, &[]);
        assert_eq!(t.read(&at(252, 0, body(0, Step::First, 0)), &Epochs, &keys), Ok(Step::First));
        let read = t.clone();
        assert_eq!(t.new_draw(252, &Epochs), Err(Refused::Order));
        assert_eq!(t.new_draw(200, &Epochs), Err(Refused::Order));
        assert_eq!(t, read);
        assert_eq!(t.new_draw(253, &Epochs), Ok(Some(1)));
        assert_eq!(t.last().map(|a| (a.number, a.ended)), Some((0, Some(Ended::At(253)))));
        let mut t = timeline(192, &[]);
        t.read_through(1_000, &Epochs);
        let read = t.clone();
        assert_eq!(t.new_draw(1_000, &Epochs), Err(Refused::Order));
        assert_eq!(t, read);
        assert_eq!(t.new_draw(1_001, &Epochs), Ok(Some(1)));
        assert_eq!(t.last().map(|a| (a.number, a.ended)), Some((0, Some(Ended::At(1_001)))));
    }

    /// A lister's record counts its endorsers' seats as check 4 does, less
    /// those of the holders out for the term, and names none of those.
    /// With holder 0 out its two seats don't count: the partials of holders
    /// 0, 3, 5, 10, 1, 2 and 4 are worth 9 seats, with holder 6 too 10, and
    /// make no record; with holder 7 as well they are worth 11, the
    /// threshold, and the record leaves holder 0 out. A record whose
    /// endorsers name holder 0, each of their partials in its aggregate, is
    /// worth 9 seats too: short of the threshold, it passes nowhere and
    /// decides nothing.
    #[test]
    fn a_record_is_signed_exactly_at_the_threshold_less_the_out_set() {
        let (mut t, bls) = (timeline(192, &[0]), roster());
        let dealing = (1..16).filter(|&s| s != 12);
        let unsigned = ListBody { out: t.out_bits(), seats: bits(16, dealing), ..body(0, Step::First, 0) };
        let (nine, ten, eleven) = ([0, 3, 5, 10, 1, 2, 4], [0, 3, 5, 10, 1, 2, 4, 6], [0, 3, 5, 10, 1, 2, 4, 6, 7]);
        assert_eq!(t.sign(&unsigned, &partials(&bls, &unsigned, nine), &bls), Err(Refused::Endorsers));
        assert_eq!(t.sign(&unsigned, &partials(&bls, &unsigned, ten), &bls), Err(Refused::Endorsers));
        let signed = t.sign(&unsigned, &partials(&bls, &unsigned, eleven), &bls).unwrap();
        assert_eq!(signed.endorsers, bits(12, [3, 5, 10, 1, 2, 4, 6, 7]), "holder 0 out");
        assert_eq!(t.counted(&signed.endorsers), 11);
        let sigs: Vec<[u8; 96]> = partials(&bls, &unsigned, nine).into_values().collect();
        let named = ListBody { endorsers: bits(12, nine), signature: bls.aggregate(&sigs).unwrap(), ..unsigned };
        assert_eq!(t.passes_at(&named, 252), Err(Refused::Endorsers));
        let record = ListRecord { slot: 252, index: 0, body: named };
        assert_eq!(t.read(&record, &Epochs, &bls), Err(Refused::Endorsers));
        assert!(t.running().is_some_and(|a| a.first.is_none()));
    }

    /// A record a lister signs passes every check where it would land and
    /// decides its step there: the first list's, with every holder's
    /// partial, at 252, which starts round 2 at B = 320, and the second
    /// list's at 380. Before it is read, the first counts until 311, the
    /// end of turn 1, and the second until 439.
    #[test]
    fn a_signed_record_passes_the_checks_and_decides_its_step() {
        let (mut t, bls) = (timeline(192, &[]), roster());
        for (step, slot, last) in [(Step::First, 252, 311), (Step::Second, 380, 439)] {
            let unsigned = body(0, step, 0);
            let signed = t.sign(&unsigned, &partials(&bls, &unsigned, 0..12), &bls).unwrap();
            assert_eq!(signed.endorsers, bits(12, 0..12), "{step:?}");
            assert_eq!(t.passes_at(&signed, slot), Ok(last), "{step:?}");
            assert_eq!(t.read(&ListRecord { slot, index: 0, body: signed }, &Epochs, &bls), Ok(step));
        }
        assert_eq!(t.last().map(|a| (a.round2, a.results)), Some((Some(320), Some(448))));
    }

    /// A partial that isn't its holder's over the list's digest on this
    /// network, here holder 3's made on another, spoils the aggregate: the
    /// lister gets no record, though the seats reach the threshold. The
    /// others' partials, without it, make one.
    #[test]
    fn a_bad_partial_leaves_no_record() {
        let (t, bls) = (timeline(192, &[]), roster());
        let unsigned = body(0, Step::First, 0);
        let mut held = partials(&bls, &unsigned, 0..12);
        held.insert(key(3), bls.sign_list(&key(3), &[9; 32], &unsigned).unwrap());
        assert_eq!(t.sign(&unsigned, &held, &bls), Err(Refused::Signature));
        held.remove(&key(3));
        let signed = t.sign(&unsigned, &held, &bls).map(|record| record.endorsers);
        assert_eq!(signed, Ok(bits(12, (0..12).filter(|&j| j != 3))));
    }

    /// A body passes checks 1 to 4 and 6 only where its record would count
    /// by its slot, and gives the last slot it would: turn 1's from 282 to
    /// 341, not at 281 or 342, and turn 0's from A = 192 itself, not
    /// before. Asking changes nothing. Once the first step is decided at
    /// 252, a first list passes nowhere before B = 320.
    #[test]
    fn a_body_passes_only_inside_its_turns_window() {
        let mut t = timeline(192, &[]);
        let before = t.clone();
        let cases = [(281, Err(Refused::Turn)), (282, Ok(341)), (341, Ok(341)), (342, Err(Refused::Turn))];
        for (slot, passes) in cases {
            assert_eq!(t.passes_at(&body(0, Step::First, 1), slot), passes, "turn 1 at {slot}");
        }
        assert_eq!(t.passes_at(&body(0, Step::First, 0), 191), Err(Refused::Attempt));
        assert_eq!(t.passes_at(&body(0, Step::First, 0), 192), Ok(311));
        assert_eq!(t, before);
        assert_eq!(t.read(&at(252, 0, body(0, Step::First, 0)), &Epochs, &Keys::default()), Ok(Step::First));
        assert_eq!(t.passes_at(&body(0, Step::First, 1), 300), Err(Refused::Decided));
    }

    /// The out bits name each holder of the draw out for the term, here
    /// holder 7, and no holder of another draw out with it; with none out
    /// they are two bytes of zeros, never empty. A first record carrying
    /// them, holder 7's one seat idle, passes check 3 and decides its step,
    /// where one naming no holder out doesn't pass.
    #[test]
    fn the_out_bits_name_the_out_set() {
        assert_eq!(timeline(192, &[]).out_bits(), vec![0, 0]);
        let out_set = BTreeSet::from([key(7), [99; 32]]);
        let (mut t, bls) = (Timeline::new(draw(0), 0, 192, out_set, &Epochs).unwrap(), roster());
        assert_eq!(t.out_bits(), bits(12, [7]));
        let dealing = (0..16).filter(|&s| s != 11);
        let unsigned = ListBody { out: t.out_bits(), seats: bits(16, dealing), ..body(0, Step::First, 0) };
        let signed = t.sign(&unsigned, &partials(&bls, &unsigned, 0..12), &bls).unwrap();
        let none_out = ListBody { out: bits(12, []), ..signed.clone() };
        assert_eq!(t.passes_at(&none_out, 252), Err(Refused::Out));
        assert_eq!(t.read(&ListRecord { slot: 252, index: 0, body: signed }, &Epochs, &bls), Ok(Step::First));
    }

    /// The first lister can reach ten seats. The next lister can reach
    /// eleven. A member that missed the change replays the same finalized
    /// records after a restart. No member follows the late first lister.
    #[test]
    fn devnet_replays_a_change_of_lister_after_a_partition() {
        let keys = Keys::default();
        let ten = [0, 3, 5, 10, 1, 2];
        let eleven = [0, 3, 5, 10, 1, 2, 4];
        let first = |turn, by: &[usize]| ListBody {
            endorsers: bits(12, by.iter().copied()),
            digest: [turn as u8; 32],
            ..body(0, Step::First, turn)
        };
        let lost = at(252, 0, first(0, &ten));
        let next = at(282, 0, first(1, &eleven));
        let late = at(312, 0, first(0, &eleven));
        let second = at(412, 0, body(0, Step::Second, 0));
        let mut live = timeline(192, &[]);
        assert_eq!(live.read(&lost, &Epochs, &keys), Err(Refused::Endorsers));
        assert!(live.running().unwrap().first.is_none());
        assert_eq!(live.read(&next, &Epochs, &keys), Ok(Step::First));
        assert_eq!(live.read(&next, &Epochs, &keys), Err(Refused::Order));
        assert_eq!(live.read(&late, &Epochs, &keys), Err(Refused::Turn));
        assert_eq!(live.read(&second, &Epochs, &keys), Ok(Step::Second));
        let decided = live.last().unwrap();
        assert_eq!(decided.first.as_ref(), Some(&next));
        assert_eq!(decided.second.as_ref(), Some(&second));

        let records = [&lost, &next, &late, &second];
        live.read_through(second.slot, &Epochs);
        for cut in 0..=records.len() {
            let mut restarted = timeline(192, &[]);
            for record in &records[..cut] {
                let _ = restarted.read(record, &Epochs, &keys);
            }
            if let Some(last) = records[..cut].last() {
                restarted.read_through(last.slot, &Epochs);
                assert_eq!(restarted.read(last, &Epochs, &keys), Err(Refused::Order));
            }
            for record in &records[cut..] {
                let _ = restarted.read(record, &Epochs, &keys);
            }
            restarted.read_through(second.slot, &Epochs);
            assert_eq!(restarted, live, "restarted after {cut} records");
        }
    }

    /// Repeat the draw with a fresh term but the same holders. An old
    /// record can still reach the trial quorum. Its term must disqualify it.
    #[test]
    fn devnet_rejects_the_previous_terms_quorum_after_restart() {
        let trial = Draw {
            holders: (0..128).map(key).collect(),
            bls: (0..128).map(|j| (key(j), [j as u8 + 1; 48])).collect(),
            threshold: 86,
            term: 2,
            ..draw(0)
        };
        let keys = Keys::default();
        let mut t = Timeline::new(trial.clone(), 0, 192, BTreeSet::new(), &Epochs).unwrap();
        let record = |term, count, index| {
            let mut first = ListBody {
                term,
                seats: bits(128, 0..128),
                out: bits(128, []),
                endorsers: bits(128, 0..count),
                ..body(0, Step::First, 0)
            };
            let roster: Vec<_> = (0..count).map(|j| trial.bls[&key(j)]).collect();
            first.signature = fake_aggregate(&lists::list_digest(&NETWORK, &first), &roster);
            ListRecord { slot: 252, index, body: first }
        };
        assert_eq!(t.read(&record(1, 128, 0), &Epochs, &keys), Err(Refused::Draw));
        assert_eq!(t.read(&record(2, 85, 1), &Epochs, &keys), Err(Refused::Endorsers));
        assert_eq!(keys.checked.get(), 0);
        assert_eq!(t.read(&record(2, 86, 2), &Epochs, &keys), Ok(Step::First));
        assert_eq!(keys.checked.get(), 1);
        assert_eq!(t.running().unwrap().first.as_ref().unwrap().body.term, 2);
    }
}
