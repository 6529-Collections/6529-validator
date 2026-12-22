//! Private projection of an accepted scoped session history. No handler,
//! grant snapshot or caller-provided session list establishes completeness.
//! Replay starts at the authenticated creation of this scope. Each step
//! touches a fixed number of keys. A fork restarts from its own history.
use super::*;
use std::collections::BTreeSet;

pub(in super::super::super) mod history;
pub(crate) use history::validate_session;
pub(in super::super::super) mod successor;

const THROUGH: u8 = 19;
const STATUS: u8 = 20;
type Roots = (B32, B32);

// The prefix identifies the accepted execution branch BEFORE this entry,
// including same-block history. Height and time alone are insufficient.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super::super) struct Position {
    pub height: u64,
    pub index: u64,
    pub time: u64,
    pub prefix: B32,
    pub overlay: Roots,
}
impl Position {
    fn check(self) -> Result<(), Fail> {
        valid(self.prefix != ZERO32 && self.overlay != (ZERO32, ZERO32))
    }
    fn follows(self, old: Self) -> Result<(), Fail> {
        self.check()?;
        valid(
            self.prefix != old.prefix
                && ((self.height == old.height && self.index > old.index && self.time == old.time)
                    || (self.height > old.height && self.time > old.time)),
        )
    }
    // A grant or term can expire between blocks. Use the last accepted
    // prefix covering that instant, advancing the logical clock only for
    // this exact due edge. No transaction may take this path.
    fn scheduled(self, old: Self, end: u64) -> Result<(), Fail> {
        self.check()?;
        valid(
            self.time == end
                && self.time > old.time
                && self.height == old.height
                && self.index > old.index
                && self.prefix != old.prefix,
        )
    }
    fn encode(self, b: &mut Vec<u8>) {
        for n in [self.height, self.index, self.time] {
            b.extend(n.to_be_bytes());
        }
        b.extend(self.prefix);
        b.extend(self.overlay.0);
        b.extend(self.overlay.1);
    }
}

#[derive(Clone, Copy)]
pub(in super::super::super) enum Transition {
    Assign,
    // Only the reference cases model a mutable pending assignment.
    // A live committee receipt starts immediately and stays immutable.
    #[cfg(test)]
    Change(B32),
    // Eligibility is the proved policy answer at max(start, close).
    // For pre-close sessions ending by close it is the historical answer.
    Start(Option<bool>),
    End,
    Revoke,
}
#[derive(Clone, Copy)]
pub(in super::super::super) struct Record {
    pub sequence: u64,
    pub at: Position,
    pub row: Session,
    pub assignment: B32,
    pub transition: Transition,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super::super) struct Watermark {
    pub birth: B32,
    pub sequence: u64,
    pub transcript: B32,
    pub through: Position,
    pub tx: B32,
    pub roots: Roots,
}

// Executor boundary. Authenticate the original opening, scope creation,
// canonical ancestry and ALL changes (including inactivity between entries)
// through the exact pre-ACT overlay. Return the independently accepted
// watermark, never a digest computed from this consumer's input alone.
// No live authority or issuance path is installed by this module.
pub(in super::super::super) trait History {
    fn accepted(&self, cx: &Cx<'_>, d: &Domain) -> Result<Watermark, Fail>;
}

fn encode(b: &mut Vec<u8>, s: Session) {
    b.extend(s.ordinal.to_be_bytes());
    b.extend(s.id);
    b.extend(s.starts.to_be_bytes());
    b.extend(s.ends.to_be_bytes());
}

fn birth(d: &Domain, seal: &Seal, at: Position, first: u64) -> Result<B32, Fail> {
    let o = seal.opening;
    let f = o.offer;
    let l = o.limits;
    let e = seal.expected;
    Selection::start(d, e, o)?;
    at.check()?;
    valid(
        first <= o.original.ordinal
            && at.time <= o.original.starts
            && f.vote == e.vote
            && f.network == d.network
            && f.champion == d.binding.champion
            && f.revision == d.binding.version
            && f.policy == d.policy
            && f.winner != ZERO32
            && f.asset != ZERO32
            && f.payment.mandate == 0
            && f.payment.amount > 0
            && f.payment.recipient != ZERO32
            && f.payment.recipient != f.champion
            && o.deadline > d.binding.closes
            && o.deadline <= o.envelope_expires,
    )?;
    let mut b = b"6529/payment-session/birth/v1".to_vec();
    b.extend(scope(d, seal));
    b.extend(e.cut);
    b.extend(e.index.to_be_bytes());
    b.extend(e.prior);
    b.extend(f.revision.to_be_bytes());
    b.extend(f.asset);
    b.extend(f.payment.recipient);
    for n in [f.payment.amount, l.per_act, l.per_day, l.total_out, l.max_fee] {
        b.extend(n.to_be_bytes());
    }
    b.extend(l.bytes.to_be_bytes());
    b.extend(l.work.to_be_bytes());
    b.extend(o.deadline.to_be_bytes());
    b.extend(o.envelope_expires.to_be_bytes());
    encode(&mut b, o.original);
    at.encode(&mut b);
    b.extend(first.to_be_bytes());
    Ok(keccak256(&b))
}

fn key(context: &B32, kind: u8, id: B32) -> Vec<u8> {
    let mut tail = vec![kind];
    tail.extend(id);
    series_key(context, STATUS, &tail)
}
fn missing(s: &State, k: &[u8]) -> Result<(), Fail> {
    valid(s.get(k).map_err(AccessError::State)?.is_none())
}
fn put(s: &mut State, k: &[u8], v: Vec<u8>) -> Result<(), Fail> {
    let target: &mut dyn StateWrite = s;
    target.set(k, v).map_err(AccessError::State)?;
    Ok(())
}

fn publish_row(s: &mut State, context: &B32, previous: B32, row: Session, allowed: bool) -> Result<(), Fail> {
    let f = series_key(context, FORWARD, &row.ordinal.to_be_bytes());
    let r = series_key(context, REVERSE, &row.id);
    missing(s, &f)?;
    missing(s, &r)?;
    let mut b = tag(PENDING).to_vec();
    b.push(FORWARD);
    b.extend(previous);
    b.extend(row.id);
    b.extend(row.starts.to_be_bytes());
    b.extend(row.ends.to_be_bytes());
    b.push(if allowed { 2 } else { 1 });
    put(s, &f, b)?;
    let mut back = tag(PENDING).to_vec();
    back.push(REVERSE);
    back.extend(row.ordinal.to_be_bytes());
    put(s, &r, back)
}

const ASSIGNED: u8 = 1;
const ALLOWED: u8 = 2;
const DENIED: u8 = 3;
const ENDED: u8 = 4;
const REVOKED: u8 = 5;

fn status(row: Session, assignment: B32, phase: u8) -> Vec<u8> {
    let mut b = tag(PENDING).to_vec();
    b.push(STATUS);
    encode(&mut b, row);
    b.extend(assignment);
    b.push(phase);
    b
}

// Transient replay cursor. The due index prevents an omitted start or
// scheduled end from being covered by a later watermark. It is rebuilt,
// never trusted on restart. All fallible writes go to an unpublished fork.
pub(in super::super::super) struct Journal {
    rows: State,
    seal: Seal,
    context: B32,
    birth: B32,
    last: Position,
    sequence: u64,
    transcript: B32,
    opens: u64,
    close: u64,
    first_ordinal: u64,
    closed: ClosedRanges,
    assigned: Option<Session>,
    started: Option<Session>,
    due: BTreeSet<(u64, B32)>,
    pinned: Option<Session>,
    // An overlapping appointment cannot displace a valid original.
    // Preserve the earliest independently eligible overlap in case the
    // original is revoked in the ordered prefix through close.
    overlap: Option<(Session, B32)>,
    revoked_original: bool,
    stopped: bool,
}
impl Journal {
    pub(in super::super::super) fn begin(
        d: &Domain,
        expected: Expected,
        opening: Opening,
        at: Position,
        first: u64,
    ) -> Result<Self, Fail> {
        let seal = Seal { roots: (ZERO32, ZERO32), expected, opening };
        let birth = birth(d, &seal, at, first)?;
        Ok(Self {
            rows: State::new(),
            seal,
            context: scope(d, &seal),
            birth,
            last: at,
            sequence: 0,
            transcript: birth,
            opens: d.binding.opens,
            close: d.binding.closes,
            first_ordinal: first,
            closed: ClosedRanges::default(),
            assigned: None,
            started: None,
            due: BTreeSet::new(),
            pinned: None,
            overlap: None,
            revoked_original: false,
            stopped: false,
        })
    }

    // A range is accepted only from the sealed parent index. The
    // physical clock is still that of the last retained event. Sequence
    // includes all Assign, Start and End/Revoke records in the range.
    fn bridge(&mut self, first: u64, last: u64, proof: B32) -> Result<(), Fail> {
        let prior = self.started.ok_or_else(invariant)?;
        valid(
            self.assigned == Some(prior)
                && self.due.is_empty()
                && self.closed.next(prior.ordinal) == Some(first)
                && first <= last
                && u32::try_from(last).is_ok()
                && proof != ZERO32,
        )?;
        let count = (last - first + 1).checked_mul(3).ok_or_else(invariant)?;
        let next = self.sequence.checked_add(count).ok_or_else(invariant)?;
        let transcript = chain_tx::hash::Abi::tagged("6529.ChampionPaymentRange.v1")
            .bytes32(&self.transcript)
            .bytes32(&proof)
            .uint(first.into())
            .uint(last.into())
            .uint(next.into())
            .hash();
        valid(transcript != ZERO32)?;
        self.closed.0.insert(prior.ordinal, last);
        self.sequence = next;
        self.transcript = transcript;
        Ok(())
    }

    pub(in super::super::super) fn step(&mut self, e: Record) -> Result<(), Fail> {
        let Record { sequence, at, row, assignment, transition } = e;
        if matches!(transition, Transition::End) && at.height == self.last.height && at.time > self.last.time {
            at.scheduled(self.last, row.ends)?;
        } else {
            at.follows(self.last)?;
        }
        valid(
            self.sequence.checked_add(1) == Some(sequence)
                && assignment != ZERO32
                && row.id != ZERO32
                && row.starts < row.ends
                && self.due.first().is_none_or(|(t, _)| *t >= at.time),
        )?;
        let original = self.seal.opening.original;
        let mut rows = self.rows.fork();
        let k = key(&self.context, 0, row.id);
        let mut b = b"6529/payment-session/step/v1".to_vec();
        b.extend(self.transcript);
        b.extend(sequence.to_be_bytes());
        at.encode(&mut b);
        encode(&mut b, row);
        b.extend(assignment);
        let mut pin = self.pinned;
        let mut overlap = self.overlap;
        let mut revoked = self.revoked_original;
        let mut stop = self.stopped;
        let prior = |id: B32| -> Result<u8, Fail> {
            let raw = self.rows.get(&k).map_err(AccessError::State)?.ok_or_else(invariant)?;
            let phase = *raw.last().ok_or_else(invariant)?;
            valid(raw == status(row, id, phase))?;
            Ok(phase)
        };
        let phase = match transition {
            Transition::Assign => {
                missing(&rows, &k)?;
                valid(
                    at.time <= row.starts
                        && match self.assigned {
                            None => row.ordinal == self.first_ordinal,
                            Some(last) => {
                                self.closed.next(last.ordinal) == Some(row.ordinal) && row.starts >= last.starts
                            }
                        },
                )?;
                b.push(1);
                ASSIGNED
            }
            #[cfg(test)]
            Transition::Change(old) => {
                valid(at.time <= row.starts && old != assignment && prior(old)? == ASSIGNED)?;
                b.push(2);
                b.extend(old);
                ASSIGNED
            }
            Transition::Start(answer) => {
                let allowed = answer.ok_or_else(invariant)?;
                valid(
                    at.time == row.starts && prior(assignment)? == ASSIGNED && self.due.contains(&(row.starts, row.id)),
                )?;
                let previous = match self.started {
                    None => {
                        valid(row.ordinal == self.first_ordinal)?;
                        ZERO32
                    }
                    Some(last) => {
                        valid(self.closed.next(last.ordinal) == Some(row.ordinal))?;
                        last.id
                    }
                };
                if row.ordinal == original.ordinal {
                    valid(row == original && allowed && pin.is_none())?;
                    if row.ends > self.close {
                        pin = Some(row);
                    }
                } else if allowed && row.ends > self.close {
                    // The latest signed grant is not automatically the first
                    // opportunity. Keep only the first eligible later ordinal.
                    valid(row.ordinal > original.ordinal)?;
                    if pin.is_none() {
                        pin = Some(row);
                    } else if pin == Some(original) && at.time <= self.close && overlap.is_none() {
                        overlap = Some((row, assignment));
                    }
                }
                publish_row(&mut rows, &self.context, previous, row, allowed)?;
                b.push(3);
                b.push(u8::from(allowed));
                if allowed {
                    ALLOWED
                } else {
                    DENIED
                }
            }
            Transition::End | Transition::Revoke => {
                let was = prior(assignment)?;
                valid(matches!(was, ALLOWED | DENIED) && self.due.contains(&(row.ends, row.id)))?;
                let before = row == original && at.time <= self.close && matches!(transition, Transition::Revoke);
                if before {
                    // The independent issuer must place a same-clock
                    // revocation strictly after the accepted opening.
                    valid(at.time >= self.opens && !revoked)?;
                    revoked = true;
                    if pin == Some(original) {
                        pin = overlap.map(|entry| entry.0);
                    }
                } else if pin == Some(row) {
                    stop = true;
                }
                if matches!(transition, Transition::End) {
                    valid(at.time == row.ends)?;
                    b.push(4);
                    ENDED
                } else {
                    valid(
                        at.time < row.ends
                            && (before || !(was == ALLOWED && row.ends > self.close && at.time <= self.close)),
                    )?;
                    b.push(5);
                    REVOKED
                }
            }
        };
        if phase == ASSIGNED {
            let a = key(&self.context, 1, assignment);
            missing(&rows, &a)?;
            let mut value = tag(PENDING).to_vec();
            value.push(STATUS);
            value.extend(row.id);
            put(&mut rows, &a, value)?;
        }
        put(&mut rows, &k, status(row, assignment, phase))?;
        match transition {
            Transition::Assign => {
                self.assigned = Some(row);
                self.due.insert((row.starts, row.id));
            }
            #[cfg(test)]
            Transition::Change(_) => {}
            Transition::Start(_) => {
                self.started = Some(row);
                self.due.remove(&(row.starts, row.id));
                self.due.insert((row.ends, row.id));
            }
            Transition::End | Transition::Revoke => {
                self.due.remove(&(row.ends, row.id));
            }
        }
        self.rows = rows;
        self.pinned = pin;
        self.overlap = overlap;
        self.revoked_original = revoked;
        self.stopped = stop;
        self.last = at;
        self.sequence = sequence;
        self.transcript = keccak256(&b);
        Ok(())
    }

    // A through marker names the precise transaction boundary. Sealing a
    // replay never makes its own transcript authoritative.
    fn project(&self, through: Position, tx: B32) -> Result<(State, Watermark), Fail> {
        through.follows(self.last)?;
        valid(
            tx != ZERO32
                && through.time >= self.close
                && self.started.is_some_and(|s| s.ordinal >= self.seal.opening.original.ordinal)
                && self.due.first().is_none_or(|(time, _)| *time > through.time),
        )?;
        let mut rows = self.rows.fork();
        let k = series_key(&self.context, THROUGH, &[]);
        missing(&rows, &k)?;
        let mut b = tag(PENDING).to_vec();
        b.push(THROUGH);
        b.extend(self.birth);
        b.extend(self.sequence.to_be_bytes());
        b.extend(self.transcript);
        through.encode(&mut b);
        b.extend(tx);
        put(&mut rows, &k, b)?;
        let mark = Watermark {
            birth: self.birth,
            sequence: self.sequence,
            transcript: self.transcript,
            through,
            tx,
            roots: rows.roots(),
        };
        Ok((rows, mark))
    }

    pub(in super::super::super) fn bind<'a>(
        &self,
        cx: &Cx<'_>,
        d: &Domain,
        overlay: &'a State,
        history: &'a dyn History,
    ) -> Result<Registry<'a>, Fail> {
        let auth = history.accepted(cx, d)?;
        let (rows, mark) = self.project(auth.through, *cx.tx_id)?;
        valid(mark == auth)?;
        let mut seal = self.seal;
        seal.roots = mark.roots;
        let out = Registry {
            rows,
            mark,
            seal,
            history,
            overlay,
            live: self.pinned.is_some() && !self.stopped,
            revoked_original: self.revoked_original,
            closed: self.closed.clone(),
        };
        out.check(cx, d)?;
        Ok(out)
    }
}

pub(in super::super::super) struct Registry<'a> {
    rows: State,
    mark: Watermark,
    seal: Seal,
    history: &'a dyn History,
    overlay: &'a State,
    live: bool,
    revoked_original: bool,
    closed: ClosedRanges,
}
impl Registry<'_> {
    fn check(&self, cx: &Cx<'_>, d: &Domain) -> Result<(), Fail> {
        let m = self.mark;
        valid(
            m.through.overlay == self.overlay.roots()
                && m.through.height == cx.block.height
                && m.through.time == cx.block.time_ms
                && m.tx == *cx.tx_id
                && d.network == cx.params.network_id
                && digest(d)? == self.seal.expected.vote
                && m.roots == self.seal.roots
                && m.roots == self.rows.roots(),
        )
    }
    pub(in super::super::super) fn seal(&self) -> Seal {
        self.seal
    }
    pub(in super::super::super) fn open<'a>(&'a self, cx: &'a Cx<'_>, d: &Domain) -> Result<Order<'a>, Fail> {
        self.check(cx, d)?;
        valid(self.live && self.history.accepted(cx, d)? == self.mark)?;
        let mut order = Order::open(cx, d, &self.rows, self.seal)?;
        order.selected.closed = self.closed.clone();
        // Only the complete authenticated pre-close history can disqualify
        // an otherwise current original session. A later revocation makes
        // the whole chosen entitlement unavailable at the prior guard.
        if self.revoked_original {
            order.selected.pinned = false;
        }
        Ok(order)
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::super::tests::with_completed;
    use super::super::tests::seed;
    use super::*;
    use std::cell::Cell;

    mod closed;

    // The verifier is synthetic and confined to the tests. Production needs
    // authenticated completeness from the accepted execution history.
    struct Fixed(Cell<Option<Watermark>>);
    impl History for Fixed {
        fn accepted(&self, _: &Cx<'_>, _: &Domain) -> Result<Watermark, Fail> {
            self.0.get().ok_or_else(invariant)
        }
    }
    fn fixture(f: impl FnOnce(&Cx<'_>, &Domain, Seal, Session, &State, Position) -> Result<(), Fail>) {
        with_completed(|s, cx, d, p, _, ledger, cut| {
            let w = u64::from(cx.params.slot_ms);
            let (seal, first, _) =
                seed(s, cx, d, p, ledger, cut, ([52; 32], p.session_start * w, (p.cutoff + 2) * w, p.cutoff * w))?;
            let mut overlay = State::new();
            put(&mut overlay, &subkey(&seal.expected.vote, THROUGH), tag(PENDING).to_vec())?;
            let at = Position {
                height: cx.block.height,
                time: cx.block.time_ms,
                index: 8,
                prefix: [81; 32],
                overlay: overlay.roots(),
            };
            f(cx, d, seal, first, &overlay, at)
        })
        .unwrap();
    }
    fn begin(d: &Domain, s: Seal, n: u64) -> Result<Journal, Fail> {
        Journal::begin(
            d,
            s.expected,
            s.opening,
            Position {
                height: 1,
                index: 0,
                time: s.opening.original.starts - 1,
                prefix: [71; 32],
                overlay: ([72; 32], [73; 32]),
            },
            n,
        )
    }
    fn record(j: &Journal, row: Session, id: u8, transition: Transition, time: u64) -> Record {
        let sequence = j.sequence + 1;
        let at = Position {
            height: j.last.height + u64::from(time > j.last.time),
            index: sequence,
            time,
            prefix: keccak256(&sequence.to_be_bytes()),
            overlay: j.last.overlay,
        };
        Record { sequence, at, row, assignment: [id; 32], transition }
    }
    fn emit(j: &mut Journal, row: Session, id: u8, event: Transition, time: u64) -> Result<(), Fail> {
        j.step(record(j, row, id, event, time))
    }
    fn start(j: &mut Journal, row: Session, id: u8, yes: bool) -> Result<(), Fail> {
        emit(j, row, id, Transition::Assign, row.starts)?;
        emit(j, row, id, Transition::Start(Some(yes)), row.starts)
    }
    fn initial(d: &Domain, s: Seal) -> Result<Journal, Fail> {
        let row = s.opening.original;
        let mut j = begin(d, s, row.ordinal)?;
        start(&mut j, row, 1, true)?;
        emit(&mut j, row, 1, Transition::End, row.ends)?;
        Ok(j)
    }
    fn proof(j: &Journal, cx: &Cx<'_>, at: Position) -> Result<Fixed, Fail> {
        Ok(Fixed(Cell::new(Some(j.project(at, *cx.tx_id)?.1))))
    }
    #[test]
    fn active_original_is_pinned_by_the_first_metered_pair() {
        fixture(|cx, d, mut seal, first, state, at| {
            seal.opening.original.ends = first.ends;
            let row = seal.opening.original;
            let mut j = begin(d, seal, row.ordinal)?;
            start(&mut j, row, 1, true)?;
            let auth = proof(&j, cx, at)?;
            let registry = j.bind(cx, d, state, &auth)?;
            let before = cx.meter.ru_used();
            let mut order = registry.open(cx, d)?;
            assert!(order.already_pinned() && order.selected.last == row);
            assert!(order.advance().is_err());
            assert_eq!(cx.meter.ru_used() - before, 2 * cx.params.rules.prices().read());
            Ok(())
        });
    }

    #[test]
    fn a_revoked_original_allows_only_the_proven_replacement() {
        fixture(|cx, d, mut seal, first, state, at| {
            seal.opening.original.ends = first.ends;
            let row = seal.opening.original;
            let mut j = begin(d, seal, row.ordinal)?;
            start(&mut j, row, 1, true)?;
            emit(&mut j, row, 1, Transition::Revoke, d.binding.closes - 1)?;
            let replacement = Session { starts: d.binding.closes, ..first };
            start(&mut j, replacement, 2, true)?;
            let auth = proof(&j, cx, at)?;
            let registry = j.bind(cx, d, state, &auth)?;
            let mut order = registry.open(cx, d)?;
            assert!(!order.already_pinned());
            assert!(order.advance()? && order.selected.last == replacement);
            assert!(order.advance().is_err());
            Ok(())
        });
    }

    #[test]
    fn complete_overlap_with_denied_predecessor_and_changed_assignment() {
        fixture(|cx, d, s, first, state, at| {
            let mut j = initial(d, s)?;
            let denied = Session { starts: first.starts - 2, ..first };
            start(&mut j, denied, 2, false)?;
            let next = Session { ordinal: first.ordinal + 1, id: [53; 32], starts: first.starts - 1, ..first };
            emit(&mut j, next, 3, Transition::Assign, next.starts)?;
            emit(&mut j, next, 4, Transition::Change([3; 32]), next.starts)?;
            assert!(emit(&mut j, next, 3, Transition::Start(Some(true)), next.starts).is_err());
            emit(&mut j, next, 4, Transition::Start(Some(true)), next.starts)?;
            let auth = proof(&j, cx, at)?;
            let r = j.bind(cx, d, state, &auth)?;
            assert!(r.seal().roots == auth.0.get().unwrap().roots);
            let mut order = r.open(cx, d)?;
            assert!(!order.advance()?);
            assert!(order.advance()? && order.selected.last == next);
            assert!(order.advance().is_err());
            Ok(())
        });
    }

    #[test]
    fn gaps_unknown_assignments_and_omitted_edges_fail_atomically() {
        fixture(|cx, d, s, first, _, at| {
            let row = s.opening.original;
            let mut j = begin(d, s, row.ordinal)?;
            let mut bad = record(&j, row, 1, Transition::Assign, row.starts);
            bad.sequence += 1;
            assert!(j.step(bad).is_err());
            assert!(emit(&mut j, first, 2, Transition::Assign, first.starts).is_err());
            assert!(emit(&mut j, row, 1, Transition::Start(Some(true)), row.starts).is_err());
            emit(&mut j, row, 1, Transition::Assign, row.starts)?;
            assert!(j.project(at, *cx.tx_id).is_err());
            assert!(emit(&mut j, row, 1, Transition::Start(None), row.starts).is_err());
            assert!(emit(&mut j, row, 1, Transition::Start(Some(false)), row.starts).is_err());
            emit(&mut j, row, 1, Transition::Start(Some(true)), row.starts)?;
            assert!(j.project(at, *cx.tx_id).is_err());
            assert!(emit(&mut j, first, 2, Transition::Assign, first.starts).is_err());
            emit(&mut j, row, 1, Transition::End, row.ends)?;
            assert!(emit(&mut j, first, 1, Transition::Assign, first.starts).is_err());
            assert!(emit(&mut j, Session { id: row.id, ..first }, 2, Transition::Assign, first.starts).is_err());
            let replay = initial(d, s)?;
            assert!(j.rows.roots() == replay.rows.roots() && j.transcript == replay.transcript);
            Ok(())
        });
    }

    #[test]
    fn earliest_eligible_cannot_be_replaced_by_a_later_session() {
        fixture(|cx, d, s, first, state, at| {
            for revoked in [true, false] {
                let mut j = initial(d, s)?;
                let early = Session { starts: first.starts - 1, ends: at.time - 1, ..first };
                start(&mut j, early, 2, true)?;
                assert!(emit(&mut j, early, 2, Transition::Revoke, d.binding.closes).is_err());
                if revoked {
                    emit(&mut j, early, 2, Transition::Revoke, at.time - 2)?;
                } else {
                    emit(&mut j, early, 2, Transition::End, early.ends)?;
                }
                let newer = Session { id: [54; 32], ordinal: first.ordinal + 1, starts: at.time - 1, ..first };
                start(&mut j, newer, 3, true)?;
                let auth = proof(&j, cx, at)?;
                let r = j.bind(cx, d, state, &auth)?;
                assert!(r.open(cx, d).is_err());
                assert!(j.pinned == Some(early));
            }
            Ok(())
        });
    }

    #[test]
    fn both_roots_placement_and_closed_through_history_are_rechecked() {
        fixture(|cx, d, s, first, state, at| {
            let mut j = initial(d, s)?;
            start(&mut j, first, 2, true)?;
            let auth = proof(&j, cx, at)?;
            let good = auth.0.get().unwrap();
            let r = j.bind(cx, d, state, &auth)?;
            assert!(r.open(cx, d)?.advance()?);
            auth.0.set(None);
            assert!(r.open(cx, d).is_err());
            for i in 0..12 {
                let mut wrong = good;
                match i {
                    0 => wrong.birth[0] ^= 1,
                    1 => wrong.sequence -= 1,
                    2 => wrong.transcript[0] ^= 1,
                    3 => wrong.through.height += 1,
                    4 => wrong.through.index += 1,
                    5 => wrong.through.prefix[0] ^= 1,
                    6 => wrong.through.overlay.0[0] ^= 1,
                    7 => wrong.through.overlay.1[0] ^= 1,
                    8 => wrong.through.time += 1,
                    9 => wrong.tx[0] ^= 1,
                    10 => wrong.roots.0[0] ^= 1,
                    _ => wrong.roots.1[0] ^= 1,
                }
                auth.0.set(Some(wrong));
                assert!(r.open(cx, d).is_err());
                assert!(j.bind(cx, d, state, &auth).is_err());
            }
            auth.0.set(Some(good));
            let mut altered = state.fork();
            put(&mut altered, &subkey(&s.expected.vote, STATUS), tag(PENDING).to_vec())?;
            assert!(j.bind(cx, d, &altered, &auth).is_err());
            let mut altered = s;
            altered.opening.limits.max_fee += 1;
            let mut replay = initial(d, altered)?;
            start(&mut replay, first, 2, true)?;
            assert!(replay.bind(cx, d, state, &auth).is_err());
            Ok(())
        });
    }

    #[test]
    fn no_hidden_earlier_overlap_or_sibling_replay() {
        fixture(|cx, d, s, first, state, at| {
            let original = s.opening.original;
            let prior = Session { ordinal: original.ordinal - 1, id: [50; 32], starts: original.starts, ..first };
            let mut j = begin(d, s, prior.ordinal)?;
            emit(&mut j, prior, 7, Transition::Assign, prior.starts)?;
            assert!(emit(&mut j, prior, 7, Transition::Start(Some(true)), prior.starts).is_err());
            let mut j = initial(d, s)?;
            let mut fork = initial(d, s)?;
            let mut change = record(&j, first, 2, Transition::Assign, first.starts);
            j.step(change)?;
            change.at.prefix = [92; 32];
            fork.step(change)?;
            for journal in [&mut j, &mut fork] {
                emit(journal, first, 2, Transition::Start(Some(true)), first.starts)?;
            }
            let auth = proof(&j, cx, at)?;
            assert!(j.rows.roots() == fork.rows.roots());
            assert!(fork.bind(cx, d, state, &auth).is_err());
            let mut other = at;
            other.prefix = [82; 32];
            let sibling = proof(&j, cx, other)?;
            assert!(j.bind(cx, d, state, &sibling)?.seal().roots != j.bind(cx, d, state, &auth)?.seal().roots);
            Ok(())
        });
    }
}
