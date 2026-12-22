//! The chain's CHAMPION_LIST records as the tests land them: [`Chain`],
//! shared by the integration tests ([`super`] is tests/common) and the
//! service's own tests, which take this file by its path. Its names come
//! from the module that takes it in.

use super::*;

/// Roster keys that sign one constant partial, [5; 96], whatever the key,
/// network and body, so a partial binds nothing here, and take one
/// aggregate, [6; 96], by any endorsers: the signature on the records
/// [`Chain`] lands. The tests of a partial's binding to its list and
/// network use the crate's own stand-in keys (`test_bls::FakeBls`).
pub struct Endorsed;

impl RosterBls for Endorsed {
    fn sign_list(&self, _: &B32, _: &B32, _: &ListBody) -> Option<[u8; 96]> {
        Some([5; 96])
    }

    fn aggregate(&self, _: &[[u8; 96]]) -> Option<[u8; 96]> {
        None
    }

    fn verify_counted(&self, _: &B32, keys: &[[u8; 48]], sig: &[u8; 96]) -> bool {
        !keys.is_empty() && *sig == [6u8; 96]
    }
}

/// The root [`Chain`] names every block by: a node names the last block it
/// took by its slot and root, and reads on from the block after it.
const ROOT: B32 = [8; 32];

/// A bitmap of `len` bits, least significant bit first, bit `i` set where
/// `on(i)`.
fn bitmap(len: usize, on: impl Fn(usize) -> bool) -> Vec<u8> {
    let mut bits = vec![0u8; len.div_ceil(8)];
    for i in (0..len).filter(|i| on(*i)) {
        bits[i / 8] |= 1 << (i % 8);
    }
    bits
}

/// The CHAMPION_LIST records of one draw, landed for the nodes, which
/// don't send their own yet. It reads every message on the topic and keeps
/// the lists and endorsements of the attempt its records run, of its first
/// step and, once that step's record is read, of its second, as a node
/// keeps them ([`Turns`]). Where a list holds on them, the earliest turn's
/// list that holders of the threshold's seats endorse, it lands that
/// list's record in the first block the record counts in
/// ([`schedule::record_counts`]): the list's dealers, its endorsing
/// holders and the signature [`Endorsed`] takes, with no holder out. A
/// second list's record is of the chain's turn its block is in, counted
/// from round 2's start B, or of the first turn while round 2's wait runs.
/// It lands no other record, so an attempt no first list holds for ends at
/// its first step's end, one no second list holds for at its second
/// step's, and one whose second record lands ends at C + 60, a wait after
/// its results start at C.
/// Nothing a node keeps goes into a record: only the messages it reads.
/// Every endorsement's partial is taken as passing its check, as the
/// tests' roster keys sign a constant ([`Endorsed`]).
pub struct Chain {
    clock: Box<dyn ChainClock>,
    timeline: Timeline,
    /// The first step of the attempt the records run, on the messages read.
    first: Option<Turns>,
    /// The second step of that attempt, once its first record is read: it
    /// follows the list the record names ([`Turns::second_step`]).
    second: Option<Turns>,
    /// The holders that endorse each list of `first` and `second`, by its
    /// turn and hash.
    endorsers: BTreeMap<(u32, B32), BTreeSet<B32>>,
    records: Vec<lists::ListRecord>,
}

impl Chain {
    /// The records of the draw `facts` of `cfg`'s committee on network
    /// `network_id`, on the slot schedule `clock`: none yet, and attempt 0
    /// running from the draw's start slot.
    pub fn new(network_id: B32, cfg: &Committee, facts: &DrawFacts, clock: Box<dyn ChainClock>) -> Chain {
        let input = DrawInput {
            network_id,
            champion_id: cfg.champion_id,
            term: cfg.term,
            roster_day: facts.roster_day,
            mix: facts.mix,
        };
        let entries: Vec<RosterEntry> = facts.entries.iter().map(|(e, _)| *e).collect();
        let holders = seats::seat_keys(&entries, &seats::draw(&input, &entries, cfg.seats).unwrap()).unwrap();
        let bls = facts.entries.iter().filter(|(e, _)| holders.contains(&e.key_id));
        let draw = Draw {
            network_id,
            champion: cfg.champion_id,
            term: cfg.term,
            seat_table: seats::seat_table_hash(&input, &holders),
            bls: bls.map(|(e, k)| (e.key_id, *k)).collect(),
            holders,
            threshold: cfg.threshold,
            began_ms: facts.start_ms,
        };
        Chain::of(draw, 0, facts.start_slot, clock)
    }

    /// The records of the draw `draw` on the slot schedule `clock`: none
    /// yet, and attempt `attempt` running from slot `start`.
    pub fn of(draw: Draw, attempt: u32, start: u64, clock: Box<dyn ChainClock>) -> Chain {
        let timeline = Timeline::new(draw, attempt, start, BTreeSet::new(), &*clock).unwrap();
        let mut chain =
            Chain { clock, timeline, first: None, second: None, endorsers: BTreeMap::new(), records: Vec::new() };
        chain.follow();
        chain
    }

    /// The draw's records as this chain reads them.
    pub fn timeline(&self) -> &Timeline {
        &self.timeline
    }

    /// Reads a message from the topic: a list or an endorsement of either
    /// step of the attempt the records run is kept as a node keeps it, each
    /// step taking its own alone, and an endorsement kept names its holder
    /// for the list; nothing else is read. Every partial kept passes its
    /// check ([`Endorsed`]). It comes in the first block not read yet.
    pub fn hear(&mut self, bytes: &[u8]) {
        let Ok(e) = Envelope::decode(bytes) else { return };
        let arrived = self.timeline.read_below();
        let holder = self.timeline.draw().holders.get(usize::from(e.seat)).copied();
        for turns in [self.first.as_mut(), self.second.as_mut()].into_iter().flatten() {
            if *turns.session() != e.session {
                continue;
            }
            match e.kind {
                Kind::List => {
                    turns.take_list(&e, arrived);
                }
                Kind::Endorse => {
                    let taken = turns.take_endorsement(&e);
                    if let (Taken::New, Ok(en), Some(holder)) = (taken, lists::Endorsement::decode(&e.body), holder) {
                        self.endorsers.entry((en.turn, en.list)).or_default().insert(holder);
                    }
                }
                _ => {}
            }
            turns.check_partials(|_, _, _| true);
        }
    }

    /// Lands the record due by slot `through`, if one is, and reads every
    /// block through it, as a node's step in the slot after reads them.
    pub fn land(&mut self, through: u64) {
        if let Some(record) = self.due(through) {
            let read = self.timeline.read(&record, &*self.clock, &Endorsed);
            assert!(read.is_ok(), "a record landed that counts for nothing: {read:?}");
            self.records.push(record);
        }
        self.timeline.read_through(through, &*self.clock);
        self.follow();
    }

    /// The records of the blocks after `after`, the last block a node took
    /// (the service's `Out::final_lists_to`), through `through`: from the
    /// draw's first block, for a node that took none.
    pub fn records_for(&self, after: Option<(u64, B32)>, through: u64) -> ListRecords {
        let records = self
            .records
            .iter()
            .filter(|r| after.is_none_or(|(s, _)| r.slot > s) && r.slot <= through)
            .cloned()
            .collect();
        ListRecords { after, through: Some((through, ROOT)), records }
    }

    /// Reads the first step of the attempt the records run, where it isn't
    /// the one read already, and its second step once its first record is
    /// read, following the list that record names.
    fn follow(&mut self) {
        let draw = self.timeline.draw();
        let Some(a) = self.timeline.running() else {
            self.first = None;
            self.second = None;
            return;
        };
        if self.first.as_ref().is_some_and(|f| f.session().attempt == a.number) {
            if self.second.is_some() {
                return;
            }
            let (Some(first), Some(record)) = (&self.first, &a.first) else { return };
            let Some((_, _, list)) = first.named(&record.body.digest) else { return };
            self.second = Some(first.second_step(record.body.turn, list).unwrap());
            return;
        }
        let session =
            Session { network_id: draw.network_id, champion_id: draw.champion, term: draw.term, attempt: a.number };
        let seats = u16::try_from(draw.holders.len()).unwrap();
        let (holders, threshold) = (draw.holders.clone(), draw.threshold);
        let start = lists::attempt_first_turn(a.number, seats);
        let first = Turns::new(session, Step::First, [0; 32], holders, threshold, start, schedule::WAIT_SLOTS);
        self.first = Some(first.unwrap());
        self.second = None;
        self.endorsers.clear();
    }

    /// The record due by slot `through`, if one is at or before it, in the
    /// first block from the first one not read that it counts in. While the
    /// running attempt's first step is undecided and a list holds on the
    /// messages read, that list's first record. Once the first record is
    /// read, B is set, and a second list holds, that list's second record,
    /// of the chain's turn its block is in, from B on: the first turn while
    /// round 2's wait runs.
    fn due(&self, through: u64) -> Option<lists::ListRecord> {
        let (a, draw) = (self.timeline.running()?, self.timeline.draw());
        let seats = u16::try_from(draw.holders.len()).ok()?;
        let (turns, first_turn) = (lists::max_turns(seats), lists::attempt_first_turn(a.number, seats));
        let (step, w, (turn, hash, list)) = match (&a.first, a.round2) {
            (None, _) => (Step::First, a.start, self.first.as_ref()?.held()?),
            (Some(_), Some(b)) => (Step::Second, b, self.second.as_ref()?.held()?),
            (Some(_), None) => return None,
        };
        let read_below = self.timeline.read_below();
        let (k, slot, record_turn) = match step {
            Step::First => {
                let k = turn.checked_sub(first_turn)?;
                (k, read_below.max(schedule::counts_from(w, k)?), turn)
            }
            Step::Second => {
                let slot = read_below.max(w);
                let k = schedule::turn_at(w, turns, slot).unwrap_or(0);
                (k, slot, first_turn.checked_add(turns)?.checked_add(k)?)
            }
        };
        if slot > through || !schedule::record_counts(w, turns, k, slot) {
            return None;
        }
        let (keys, endorsing) = (self.timeline.keys(), self.endorsers.get(&(turn, hash))?);
        let out = match step {
            Step::First => bitmap(keys.len(), |j| self.timeline.out_set().contains(&keys[j])),
            Step::Second => Vec::new(),
        };
        let body = ListBody {
            champion: draw.champion,
            term: u32::try_from(draw.term).ok()?,
            seat_table: draw.seat_table,
            attempt: a.number,
            step,
            turn: record_turn,
            digest: lists::seats_hash(self.first.as_ref()?.session(), list, &draw.holders),
            mark: 0,
            seats: bitmap(draw.holders.len(), |s| list.seats.keys().any(|x| usize::from(*x) == s)),
            out,
            endorsers: bitmap(keys.len(), |j| endorsing.contains(&keys[j])),
            signature: [6; 96],
        };
        Some(lists::ListRecord { slot, index: 0, body })
    }
}
