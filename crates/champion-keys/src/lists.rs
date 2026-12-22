//! The agreed lists of key creation: which seats deal, and whose pieces
//! count.
//!
//! If each member decided by its own clock who was silent, a message timed
//! to reach some members just before a deadline and others just after it
//! would split them into two sets of dealers and two keys, with no signed
//! proof of anything. So each set of seats in key creation is fixed by a
//! list that one seat, the lister, signs and the members endorse, as the
//! design's "How the lists are agreed" says:
//! - the first list names the seats whose round 1 the lister holds, each
//!   with its message's hash; the slot the attempt started at, A, where the
//!   floor in force is read ([`floor_at_start`]); and, for every holder
//!   of the seat table, the hash of the record it holds for it;
//! - the second list names the dealers that stay: seats of the first list
//!   whose round 2 the lister holds, neither failing nor lacking a piece,
//!   against whom no complaint was upheld or left without an answer, each
//!   with its message's hash.
//!
//! Turns are numbered over the term from 0, and the lister of turn `t` is
//! seat `t` modulo the seats ([`lister`]): the lowest seat that hasn't had a
//! turn since every seat last had one. A step's first turn is the one after
//! the turn of the list that held before it. A turn lasts half a wait
//! ([`turn_len`]), the design's 15 minutes at its 30-minute waits: if no list
//! holds by then, the next seat lists.
//!
//! What a lister leaves out ([`first_list`], [`second_list`]): seats whose
//! message reached it after the first half of the step's wait or not at all,
//! seats out for the term, seats whose holder's record it doesn't hold, and,
//! at the second list, dealers whose round 2 lacks a piece and dealers with
//! a complaint that reached it within the first half of the complaint wait
//! and has no answer that fits. What a member endorses ([`weigh_first`],
//! [`weigh_second`]): a list that leaves out no seat whose message reached
//! it within the first quarter of the wait, names no seat out for the term,
//! and names only messages and records it holds; it asks for the others by
//! hash ([`Ask`]) and weighs the list again once they come. At the second
//! list a member weighs nothing before its complaint wait ends; it lets a
//! dealer it heard early be left out only while a complaint that reached it
//! within the first three quarters of the complaint wait has no answer that
//! fits, and it waits while a list names a dealer with such a complaint
//! from the first quarter ([`weigh_second`] says why the marks differ). A
//! member endorses at most one list a turn, with one message for all its
//! holder's seats, sent under the holder's lowest seat.
//!
//! When a list holds ([`Turns::held`]): once the seats of the holders that
//! endorse it reach the threshold, 86 of 128. An endorsement counts once
//! its holder's partial passes its check ([`Turns::check_partials`]): the
//! holder's roster key's signature over the list's record digest
//! ([`list_digest`]), which the list's record aggregates. Of two lists of
//! one step that both hold, every node follows the earlier turn's. Two
//! lists from one lister in one turn void the turn: the pair is signed
//! proof that the lister cheated, and the lister is out for the term. Two
//! endorsements from one holder in one turn count for neither list and
//! prove nothing that matters, so they put nobody out: the draw's records
//! decide each step ([`crate::decide`]), and a partial counts only in a
//! record of the list it is over. Two nodes see two lists of one turn hold
//! only if the seats of the holders that cheat reach twice the threshold
//! less the seats, 44 of 128. The list that holds is a
//! function of the signed lists and endorsements a node took, and of
//! nothing else: not of its clock, and not of the order they came in. Nodes
//! that took the same messages follow the same list. A node's clock, the
//! slot it reads, decides only when it lists, when it endorses and when a
//! turn closes and takes no more (below).
//!
//! So the list that holds can change after a node acted on it: cheats hold
//! back their endorsements of an earlier turn's list until a later one
//! holds and then send them, or the second list of a pair voids the turn,
//! or a holder's second endorsement in a turn takes its first back. The
//! node then compares the list it acted on with the one that
//! holds now ([`overtake`]); while none holds, it waits for one, and if the
//! step runs out first the attempt ends.
//! - If the two name the same seats, each with the same message and with
//!   the same record for its holder, what the node did stands. Round 2 and
//!   the transcript name a first list by the digest of just these
//!   ([`seats_hash`]), and so does a second list, so the two lists share
//!   their round 2s and their second step. The node follows the list that
//!   holds now for the floor, read at that list's start, and its second
//!   step's first turn moves to the one after that list's
//!   ([`Turns::follow`]).
//! - If not, the attempt ends, and every seat the two lists don't agree on
//!   sits out the term's later attempts, as a dealer silent in round 2
//!   does. Each such seat is a cheat's. Both lists hold, so each has at
//!   least 44 honest endorsing seats at 128, and an honest member endorses
//!   a list only if each message and record it names is the one it holds,
//!   and leaves out only seats whose message reached it after its first
//!   quarter, or, at the second list, dealers it may leave out for a
//!   complaint. An honest seat sends one version of each message and its
//!   holder one record; its message reaches every honest node within its
//!   first quarter while their clocks are less than a quarter wait apart;
//!   and as a dealer it answers every complaint in time. So each such
//!   overtake costs the cheats a seat, and k seats that cheat cost at most
//!   k attempts.
//!
//! A turn closes in slots ([`Turns::close`]): once a turn has
//! passed since a node first saw a list hold, the turns before that list's
//! take no more lists or endorsements there, so no earlier list comes to
//! hold after. A list that holds is final here once every turn before it
//! is closed or void ([`Turns::settled`]). The service goes by the step's
//! record on the chain instead: a node deals under the list the first
//! record names, and sends its results and takes the key only under the
//! one the second record names ([`crate::service::Service`]).
//!
//! The design deals again instead: an honest dealer that dealt under a list
//! that an earlier one overtook deals again under the earlier one. This
//! crate's dealing can't: a seat's round 2 uses up its round-1 secret, and
//! round 2 is made for exactly the participants its round 1 was made for.
//! Until the dealing can, a node keeps its round 2 where the seats agree
//! and ends the attempt where they don't.
//!
//! Bounds. A step keeps the turns from its first to [`max_turns`] after it,
//! two rounds of turns and at most 64; past its last turn with no list
//! held, the step has run out and the attempt ends ([`Turns::ran_out`]). A
//! second step keeps as well the turns its first turn can move to, from the
//! one after the first step's first turn: under twice as many, at most 127
//! ([`Turns::second_step`]). For each turn it keeps at most one list and
//! one endorsement per holder, its hash, signature and partial. A list's
//! body is at most [`MAX_BODY`] bytes: one for 128 seats is under 13 KB,
//! and a first list fits a committee of up to 626 seats each with a holder
//! of its own
//! ([`largest_list_body`]); a step for a larger committee isn't made
//! ([`crate::wire::admits`]). So a first step holds under 4 MB at 128
//! seats, and a second step under 8 MB. The hashes a node asks for, and the
//! messages it sends again when asked, are paced ([`Pace`]).
//!
//! A list names the one record a node keeps for each holder: records have no
//! period or counter yet (`6529.ChampionKeysHolder.v2`), and a node keeps
//! the first record it checks for a holder. So a member refuses a list that
//! names another record for a holder than the one it holds; with the
//! records' period and counter, a newer record will do. Without a counter,
//! any two records of one holder with different hashes ([`record_hash`]) are
//! two records with one counter: signed proof that the holder cheated, as an
//! honest holder keeps its keys and its record. A node that holds such a
//! pair puts the holder's seats out for the term, and its lists name
//! neither record and none of its seats ([`FirstFacts::two_records`]): a
//! holder that sends one record to some members and another to the rest
//! can't leave every list refused by one half or the other.
//!
//! Synchrony. The lists assume, as the design's waits do, that honest
//! nodes' clocks are less than a quarter wait apart when a step's wait
//! opens, and that an honest message reaches every honest node within a
//! quarter wait. The marks a member weighs a list by are on its own clock:
//! at the first list the first quarter of round 1's wait and the cut for
//! the records it held ([`weigh_first`]); at the second, the first quarter
//! of round 2's wait and the first quarter, half and three quarters of the
//! complaint wait ([`weigh_second`]). A turn closes in slots, a
//! turn after a list holds ([`Turns::close`]). Within the assumption honest
//! nodes agree on what each mark lets in. Outside it an honest member may
//! withhold its endorsement from an honest list, or an endorsement may
//! count at one node and not at another: the step then costs a turn or the
//! attempt, and nodes that followed different lists end with different
//! transcripts, of which the chain installs at most one. It never gives a
//! wrong key.
//!
//! The crate's service drives its key creation by the lists the chain's
//! records name ([`crate::service::Service`]): the first list's record
//! fixes who deals, who is dealt to, and the floor. It agrees the second
//! list too, and sends no result and takes no key until the second list's
//! record is read and names a list with every dealer, each with the round
//! 2 it holds; one that leaves a dealer out ends the attempt. Each node
//! there still ends an attempt by its own clock for a dealer silent in
//! round 2.

use std::collections::{BTreeMap, BTreeSet};

use chain_tx::hash::{keccak256, Abi, B32};
use chain_tx::schema::Reader;

use crate::dkg::DkgParams;
use crate::floor::SCHEDULE;
use crate::schedule;
use crate::service::{ChainClock, Record};
use crate::wire::{admits, Envelope, Kind, MAX_BODY};
use crate::{Error, Seat, Session};

/// The tag of a list's hash.
pub const LIST_TAG: &str = "6529.ChampionKeysList.v1";
/// The tag of the digest of a list's seats.
pub const SEATS_TAG: &str = "6529.ChampionKeysListSeats.v1";
/// The first byte of an ask on the topic. A record's is 0x80, a proposal's
/// 0x81 and an envelope's its kind.
pub const ASK: u8 = 0x82;
/// The most hashes one ask carries.
pub const MAX_ASKED: u32 = 256;
/// An endorsement's body: the step, the turn, the list's hash and the
/// holder's partial ([`Endorsement`]).
pub const ENDORSE_BYTES: usize = 1 + 4 + 32 + 96;
/// A list's bytes before its seats: the step, the turn, the start and the
/// first list's seats' digest.
const LIST_HEAD: usize = 1 + 4 + 8 + 32;

/// The largest list body in a committee of `seats`: a first list naming
/// every seat, each with a holder of its own and so a record of its own,
/// `45 + 8 + 98 x seats` bytes. One for 626 seats fits in [`MAX_BODY`] and
/// one for 627 doesn't, so a larger committee is refused
/// ([`crate::wire::lists_fit`]).
pub fn largest_list_body(seats: u16) -> usize {
    LIST_HEAD + 4 + 4 + usize::from(seats) * (2 + 32 + 32 + 32)
}

/// The most seats a committee's lists carry: the most whose largest list
/// ([`largest_list_body`]) fits in [`MAX_BODY`], 626.
pub fn most_listed_seats() -> u16 {
    let room = (MAX_BODY as usize).saturating_sub(LIST_HEAD + 4 + 4) / (2 + 32 + 32 + 32);
    u16::try_from(room).unwrap_or(u16::MAX)
}

/// Which list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    /// Who deals: the seats whose round 1 the lister holds, with every
    /// holder's record.
    First,
    /// Whose pieces count: the dealers that stay.
    Second,
}

impl Step {
    pub fn code(self) -> u8 {
        match self {
            Step::First => 1,
            Step::Second => 2,
        }
    }

    pub fn from_code(code: u8) -> Option<Step> {
        match code {
            1 => Some(Step::First),
            2 => Some(Step::Second),
            _ => None,
        }
    }
}

/// A lister's turn: half a wait, the design's 15 minutes at its 30-minute
/// waits, in the wait's own unit: the service gives its waits in slots.
pub fn turn_len(wait: u64) -> u64 {
    (wait / 2).max(1)
}

/// The first quarter of a step's wait: a member refuses a list that leaves
/// out a seat whose message reached it within it.
pub fn quarter(wait: u64) -> u64 {
    wait / 4
}

/// The first half of a step's wait: a lister names only seats whose message
/// reached it within it.
pub fn half(wait: u64) -> u64 {
    wait / 2
}

/// The first three quarters of the complaint wait: a member lets a dealer it
/// heard early be left out of the second list only for a complaint that
/// reached it within them and has no answer that fits.
pub fn three_quarters(wait: u64) -> u64 {
    wait.saturating_sub(quarter(wait))
}

/// How much later a first list's start may lie than the slot at which the
/// member started the attempt, as the floor at that start is read
/// ([`floor_at_start`]): a sixth of a wait of `wait` slots, 10 slots of the
/// chain's 60-slot wait ([`schedule::WAIT_SLOTS`]), 5 minutes at 30-second
/// slots. It is in slots on every network, with no scale read. An earlier
/// start needs no slack ([`weigh_first`]).
pub fn start_slack(wait: u64) -> u64 {
    wait / 6
}

/// The lister of `turn` in a committee of `seats`: the seats take the turns
/// in order, so it is seat `turn` modulo the seats. Each attempt's turns
/// start at its own first turn ([`attempt_first_turn`]), and attempt n's
/// first lister is seat n modulo the seats. A silent lister costs its turn.
pub fn lister(turn: u32, seats: u16) -> Seat {
    let n = u32::from(seats.max(1));
    Seat::try_from(turn % n).unwrap_or(0)
}

/// The most turns a step keeps, whatever the committee's size: 16 hours of
/// turns at the design's 30-minute waits.
pub const MAX_STEP_TURNS: u32 = 64;

/// The turns a step keeps from its first: two rounds of turns, every seat
/// listing twice, and at most [`MAX_STEP_TURNS`]. A step that runs out of
/// them ends its attempt. Each attempt's turns are its own
/// ([`attempt_first_turn`]), so at 128 seats a group of 43 silent seats in
/// a row costs an attempt whose first lister is among them at most 43
/// turns, and the next attempt starts one seat on.
pub fn max_turns(seats: u16) -> u32 {
    u32::from(seats).saturating_mul(2).clamp(1, MAX_STEP_TURNS)
}

/// The turns from one attempt's first turn to the next one's in a
/// committee of `seats`: room for a first step's turns and a second
/// step's, at most twice [`max_turns`] from the first
/// ([`Turns::second_step`]), rounded up to whole rounds of the seats, and
/// one more. So each attempt's first lister is the seat after the last
/// attempt's at every committee size, and a silent seat heads one attempt
/// in every `seats`. 5 turns at one seat, 65 at 16 seats, 129 at 128.
pub fn attempt_stride(seats: u16) -> u32 {
    let s = u32::from(seats.max(1));
    let rounds = (2 * max_turns(seats)).div_ceil(s);
    s.saturating_mul(rounds).saturating_add(1)
}

/// The first turn of attempt `attempt` in a committee of `seats`: its
/// number times [`attempt_stride`]. An attempt's turns are its own and
/// depend on its number alone, so a node that joins an attempt knows its
/// turns whatever attempts it ran or missed, and the turns of two attempts
/// never meet. Its first lister ([`lister`]) is its number modulo the
/// seats. The turn stops at u32's end: the last attempts below it keep
/// fewer turns, and from the first that reaches it a step keeps none and
/// ends its attempt as it begins.
pub fn attempt_first_turn(attempt: u32, seats: u16) -> u32 {
    attempt.saturating_mul(attempt_stride(seats))
}

/// The attempts a node keeps lists and endorsements for: the one it runs,
/// and the next one it would start, the attempt other nodes run that it
/// would join. Those of any other attempt it files are dropped as they
/// come, and asked for again should it join that attempt. So what a node
/// keeps of lists is at most this many times a first and a second step
/// ([`largest_turns_bytes`]).
pub const TURNS_KEPT_ATTEMPTS: usize = 2;

/// An envelope's fields besides its body, as a node holds them: the
/// session, the kind, the seat and the signature.
pub(crate) const ENVELOPE_FIELDS: usize = 76 + 1 + 2 + 64;
/// A step's own fields besides its seats: the session, the step, the base,
/// the seats and threshold, the first, lowest and end turns, the turn's
/// length and when the node's first turn began.
const STEP_FIELDS: usize = 76 + 1 + 32 + 2 + 2 + 4 + 4 + 4 + 8 + 8;
/// A turn's own flags: void, endorsed and listed, and why its list was
/// refused, a pointer and a length.
const TURN_FLAGS: usize = 3 + 16;

/// The most bytes one step's [`Turns`] holds in a committee of `seats`,
/// each seat with a holder of its own, counting the data it keeps, not the
/// maps' or the allocator's own bookkeeping. In each turn it keeps:
/// - the list: its hash, the list decoded, its envelope with the body, and
///   when it came, a first list naming every seat at its largest
///   ([`largest_list_body`]);
/// - each holder's endorsement: the holder's key, the list's hash, the
///   signature, the partial and whether its check passed;
/// - the turn's flags.
///
/// A first step keeps [`max_turns`] turns, and a second one under twice
/// as many ([`Turns::second_step`]). Each step also keeps the seat table
/// and each holder's lowest seat and weight. At 128 seats a first step
/// holds 3,476,877 bytes at most, and a second 6,890,721.
pub fn largest_turns_bytes(seats: u16, step: Step) -> usize {
    let n = usize::from(seats);
    let one_round = max_turns(seats) as usize;
    let turns = match step {
        Step::First => one_round,
        Step::Second => 2 * one_round - 1,
    };
    let list = 32 + (LIST_HEAD + n * (2 + 32 + 32 + 32)) + ENVELOPE_FIELDS + largest_list_body(seats) + 8;
    let endorsements = n * (32 + 32 + 64 + 96 + 1);
    let table = n * 32 + n * (32 + 2 + 2);
    turns * (list + endorsements + TURN_FLAGS) + table + STEP_FIELDS
}

/// The hash a list names a seat's message by: the digest its sender signed
/// ([`Envelope::digest`]), which binds the attempt, the kind and the seat
/// as well as the body.
pub fn message_hash(e: &Envelope) -> B32 {
    Envelope::digest(&e.session, e.kind, e.seat, &e.body)
}

/// The hash a list names a holder's record by: the digest its validator key
/// signed ([`Record::digest`]), not the bytes it travels in. So two
/// encodings of one signed record are one record, and nothing depends on
/// the signature's encoding being canonical; and two records of one holder
/// with different hashes are two signed records.
pub fn record_hash(record: &Record) -> B32 {
    Record::digest(&record.network_id, &record.key_id, &record.message_key, &record.enc_key)
}

/// The floor an attempt runs at: the one in force at its first list's
/// start A, read at the chain's time at which slot A starts, less
/// `began_ms`, the chain's time the floor's schedule counts from
/// ([`crate::service::DrawFacts::start_ms`], [`schedule::floor_elapsed_ms`]).
/// Both are the chain's milliseconds, so the schedule's hours are hours of
/// the chain's time on every network, and no scale is read. Every node that
/// follows the list reads the same floor, whatever slot it reads it in.
/// Where slot A's start is past u64 there is no time to read it at, and the
/// floor is 0, which no attempt passes ([`DkgParams::check`]): never the
/// schedule's last.
pub fn floor_at_start(first: &List, clock: &dyn ChainClock, began_ms: u64, seats: u16, threshold: u16) -> u16 {
    schedule::floor_elapsed_ms(clock, began_ms, first.start)
        .map_or(0, |elapsed| SCHEDULE.floor_at(elapsed, seats, threshold, SCHEDULE.wait_ms))
}

/// A list, as its lister signs it in a [`Kind::List`] message.
///
/// `step (1) | turn (4) | start (8) | first list (32) | count (4) | count x
/// (seat (2) | message hash (32)) | records (4) | records x (validator key
/// (32) | record hash (32))`, seats and validator keys strictly ascending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List {
    pub step: Step,
    pub turn: u32,
    /// First list: the slot the attempt started at, A, by the lister's
    /// clock; the floor in force is read at it. Second list: 0.
    pub start: u64,
    /// Second list: the digest of the seats of the first list it follows
    /// ([`seats_hash`]). First list: zero.
    pub first: B32,
    /// The seats on the list, each with the hash of the message that puts it
    /// there ([`message_hash`]): its round 1 at the first list, its round 2
    /// at the second.
    pub seats: BTreeMap<Seat, B32>,
    /// First list: by validator key, the hash of the record the lister holds
    /// for each holder it names ([`record_hash`]). Second list: none.
    pub records: BTreeMap<B32, B32>,
}

impl List {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let seats = u32::try_from(self.seats.len()).map_err(|_| Error::Params("list seats"))?;
        let records = u32::try_from(self.records.len()).map_err(|_| Error::Params("list records"))?;
        let mut out = Vec::with_capacity(LIST_HEAD + 8 + self.seats.len() * 34 + self.records.len() * 64);
        out.push(self.step.code());
        out.extend_from_slice(&self.turn.to_be_bytes());
        out.extend_from_slice(&self.start.to_be_bytes());
        out.extend_from_slice(&self.first);
        out.extend_from_slice(&seats.to_be_bytes());
        for (seat, hash) in &self.seats {
            out.extend_from_slice(&seat.to_be_bytes());
            out.extend_from_slice(hash);
        }
        out.extend_from_slice(&records.to_be_bytes());
        for (key_id, hash) in &self.records {
            out.extend_from_slice(key_id);
            out.extend_from_slice(hash);
        }
        if out.len() > MAX_BODY as usize {
            return Err(Error::Params("list above 60 KiB"));
        }
        Ok(out)
    }

    /// Strict decoding for a committee of `seats`: every seat below it,
    /// seats and validator keys strictly ascending, no more of either than
    /// the seats, the fields its step leaves empty empty, and nothing after
    /// the last field.
    pub fn decode(body: &[u8], seats: u16) -> Result<List, Error> {
        let bad = |_: u16| Error::Malformed("list");
        let mut r = Reader::new(body);
        let step = Step::from_code(r.u8().map_err(bad)?).ok_or(Error::Malformed("list step"))?;
        let turn = r.u32().map_err(bad)?;
        let start = r.u64().map_err(bad)?;
        let first = r.b32().map_err(bad)?;
        let count = r.len_prefix(u32::from(seats)).map_err(bad)?;
        let mut listed = BTreeMap::new();
        let mut last: Option<Seat> = None;
        for _ in 0..count {
            let seat = r.u16().map_err(bad)?;
            let hash = r.b32().map_err(bad)?;
            if seat >= seats || last.is_some_and(|l| seat <= l) {
                return Err(Error::Malformed("list seats"));
            }
            last = Some(seat);
            listed.insert(seat, hash);
        }
        let count = r.len_prefix(u32::from(seats)).map_err(bad)?;
        let mut records = BTreeMap::new();
        let mut last: Option<B32> = None;
        for _ in 0..count {
            let key_id = r.b32().map_err(bad)?;
            let hash = r.b32().map_err(bad)?;
            if last.is_some_and(|l| key_id <= l) {
                return Err(Error::Malformed("list records"));
            }
            last = Some(key_id);
            records.insert(key_id, hash);
        }
        r.finish().map_err(bad)?;
        let fields_fit = match step {
            Step::First => first == [0; 32],
            Step::Second => first != [0; 32] && start == 0 && records.is_empty(),
        };
        if !fields_fit {
            return Err(Error::Malformed("list fields for its step"));
        }
        Ok(List { step, turn, start, first, seats: listed, records })
    }

    /// The list's hash in `session`: what endorsements name, and what a
    /// node asks for a list by. Round 2, the transcript and a second list
    /// name a first list by the digest of its seats instead
    /// ([`seats_hash`]).
    pub fn hash(&self, session: &Session) -> Result<B32, Error> {
        Ok(list_hash(session, &self.encode()?))
    }

    /// What the list names for `seat`, for the seat table `holders`: its
    /// message's hash, and the hash of the record the list names for its
    /// holder, if any; `None` if the list doesn't name the seat.
    fn named(&self, seat: Seat, holders: &[B32]) -> Option<(B32, Option<B32>)> {
        let record = holders.get(usize::from(seat)).and_then(|k| self.records.get(k)).copied();
        self.seats.get(&seat).map(|hash| (*hash, record))
    }
}

/// `H("6529.ChampionKeysList.v1", NETWORK_ID, championId, term, attempt,
/// bytes body)`: a list's hash, bound to its attempt.
pub fn list_hash(session: &Session, body: &[u8]) -> B32 {
    Abi::tagged(LIST_TAG)
        .bytes32(&session.network_id)
        .bytes32(&session.champion_id)
        .uint(u128::from(session.term))
        .uint(u128::from(session.attempt))
        .hash_with_bytes(body)
}

/// The digest of a list's seats in `session`, for the seat table
/// `holders`: `H("6529.ChampionKeysListSeats.v1", NETWORK_ID, championId,
/// term, attempt, step, bytes seats)`, the seats being `count (4) | count x
/// (seat (2) | message hash (32) | record hash (32))` in ascending order,
/// each with the hash of the record the list names for its holder (zero if
/// it names none, as at a second list).
///
/// This is what a round 2 is made from: who deals, with which round 1, to
/// which holders' encryption keys. Round 2 and the transcript name a first
/// list by it ([`crate::dkg::DkgParams::first_list`]), and so does a second
/// list ([`List::first`]). Two lists of one step that name the same seats
/// with the same messages and records share it, whatever their turns,
/// starts and the records of holders with no seat on them, so a round 2
/// made under one stands under the other ([`overtake`]).
pub fn seats_hash(session: &Session, list: &List, holders: &[B32]) -> B32 {
    let mut seats = Vec::with_capacity(4 + list.seats.len() * 66);
    seats.extend_from_slice(&u32::try_from(list.seats.len()).unwrap_or(u32::MAX).to_be_bytes());
    for seat in list.seats.keys() {
        let (hash, record) = list.named(*seat, holders).unwrap_or_default();
        seats.extend_from_slice(&seat.to_be_bytes());
        seats.extend_from_slice(&hash);
        seats.extend_from_slice(&record.unwrap_or_default());
    }
    Abi::tagged(SEATS_TAG)
        .bytes32(&session.network_id)
        .bytes32(&session.champion_id)
        .uint(u128::from(session.term))
        .uint(u128::from(session.attempt))
        .uint(u128::from(list.step.code()))
        .hash_with_bytes(&seats)
}

/// The tag of a CHAMPION_LIST record's `listDigest` ([`list_digest`]).
pub const CHAMPION_LIST_TAG: &str = "6529.ChampionList.v1";

/// A CHAMPION_LIST record's body (0x1136), as the service builds and reads
/// it: every field of the chain's `ChampionListBody` but `senderDay` and
/// `senderIndex`, which name the sender in its block's roster and which
/// the node fills. `seats` is a bitmap over the draw's seat table, and
/// `out` and `endorsers` over its holders, the distinct roster entries
/// ascending by keyId; each least significant bit first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListBody {
    pub champion: B32,
    /// The term the key is for: the chain's `uint32`.
    pub term: u32,
    /// The hash of the draw's seat table.
    pub seat_table: B32,
    pub attempt: u32,
    pub step: Step,
    pub turn: u32,
    /// The list's seats digest, which round 2 and the transcript name.
    pub digest: B32,
    /// The short mark: 0 at a first list; at a second, 1 for a short one.
    pub mark: u8,
    /// Step 1: the dealers. Step 2: the dealers that stay.
    pub seats: Vec<u8>,
    /// Step 1: every holder out for the term. Step 2: empty.
    pub out: Vec<u8>,
    /// The endorsing holders.
    pub endorsers: Vec<u8>,
    /// The endorsers' aggregate BLS signature over [`list_digest`], each
    /// endorsing holder's roster key counted once.
    pub signature: [u8; 96],
}

/// A CHAMPION_LIST record whose transaction ran with result code 0, where
/// it landed: the slot of its block, and its place among that block's
/// transactions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListRecord {
    pub slot: u64,
    pub index: u32,
    pub body: ListBody,
}

/// One champion's CHAMPION_LIST records in chain order, those in the blocks
/// after `after` through `through`, each block named by its slot and root.
/// The default, nothing read, takes nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListRecords {
    /// `None`: from the term's start.
    pub after: Option<(u64, B32)>,
    /// `None`: nothing read.
    pub through: Option<(u64, B32)>,
    pub records: Vec<ListRecord>,
}

/// `listDigest = H("6529.ChampionList.v1", bytes32 NETWORK_ID,
/// bytes32 champion, uint32 term, bytes32 seatTable, uint32 attempt,
/// uint8 step, uint32 turn, bytes32 digest, uint8 mark,
/// bytes32 keccak256(seats), bytes32 keccak256(out))`: what each endorsing
/// holder of a list signs with its roster key, under the validator
/// ciphersuite's DST, `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`. The
/// bitmaps enter as the keccak-256 of their bytes, so every field is one
/// word. `endorsers` and `signature` are outside it, as are `senderDay`
/// and `senderIndex`.
///
/// The tag is the record's own. Every other digest a roster key signs
/// under that DST is tagged, and distinct tags make distinct first words,
/// so no list digest is one of theirs. Possession proofs are tagged too,
/// but under the other DST, and every roster key has made one, so an
/// aggregate over one list digest is safe. A node's roster key signs a
/// list only through a function that builds this digest from the list's
/// fields itself (`keys::bls::SecretKey::sign_champion_list`, the
/// same digest as `keys::digests::champion_list`).
pub fn list_digest(network_id: &B32, body: &ListBody) -> B32 {
    Abi::tagged(CHAMPION_LIST_TAG)
        .bytes32(network_id)
        .bytes32(&body.champion)
        .uint(u128::from(body.term))
        .bytes32(&body.seat_table)
        .uint(u128::from(body.attempt))
        .uint(u128::from(body.step.code()))
        .uint(u128::from(body.turn))
        .bytes32(&body.digest)
        .uint(u128::from(body.mark))
        .bytes32(&keccak256(&body.seats))
        .bytes32(&keccak256(&body.out))
        .hash()
}

/// What a node does when the list that holds in a step is no longer the
/// one it acted on ([`Turns::held`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Overtake {
    /// The two name the same seats, each with the same message and the
    /// same record for its holder, so they share their digest
    /// ([`seats_hash`]): what the node did stands, and it follows the list
    /// that holds now.
    Keep,
    /// They don't: the attempt ends, and these seats, each one the two
    /// lists don't agree on, sit out the term's later attempts. Never
    /// empty.
    End { sit_out: Vec<Seat> },
}

/// Compares `acted`, the list a node acted on, with `held`, the list of
/// the same step that holds now, for the seat table `holders`: [`Overtake`]
/// says what stands. A seat they don't agree on is one that one list names
/// and the other doesn't, or that they name with another message or with
/// another record for its holder; the module doc says why each is a
/// cheat's.
pub fn overtake(acted: &List, held: &List, holders: &[B32]) -> Overtake {
    let seats: BTreeSet<Seat> = acted.seats.keys().chain(held.seats.keys()).copied().collect();
    let sit_out: Vec<Seat> =
        seats.into_iter().filter(|s| acted.named(*s, holders) != held.named(*s, holders)).collect();
    if sit_out.is_empty() {
        Overtake::Keep
    } else {
        Overtake::End { sit_out }
    }
}

/// An attempt's params once its first list `held` holds, from the params
/// `started` it started with, for the seat table `holders`: its
/// participants are the list's seats, its first list the digest of the
/// list's seats ([`seats_hash`]), and its floor the one in force at the
/// list's start ([`floor_at_start`]) on the chain's slot schedule `clock`,
/// `began_ms` being the chain's time the floor's schedule counts from.
/// The attempt, the roster day, the seat table, the committee and the
/// threshold stay those it started with. The caller checks them
/// ([`DkgParams::check`]): a list below its floor fixes no attempt.
pub fn listed_params(
    started: &DkgParams,
    held: &List,
    holders: &[B32],
    clock: &dyn ChainClock,
    began_ms: u64,
) -> DkgParams {
    DkgParams {
        first_list: seats_hash(&started.session, held, holders),
        participants: held.seats.keys().copied().collect(),
        floor: floor_at_start(held, clock, began_ms, started.seats, started.threshold),
        ..started.clone()
    }
}

/// An attempt's params when the first list that holds is `held` and the
/// node dealt round 2 under `acted` with the params `dealt`
/// ([`overtake`]). Where the two keep what was dealt, the participants and
/// the first list's digest stay the ones dealt under, which the two lists
/// share, and the floor is read at the start of `held`, the list that holds
/// now ([`floor_at_start`]): two lists with the same seats can start at
/// different slots. Where they don't, the seats to sit out. The caller
/// checks the params it gets ([`DkgParams::check`]).
pub fn kept_params(
    dealt: &DkgParams,
    acted: &List,
    held: &List,
    holders: &[B32],
    clock: &dyn ChainClock,
    began_ms: u64,
) -> Result<DkgParams, Vec<Seat>> {
    match overtake(acted, held, holders) {
        Overtake::Keep => {
            let floor = floor_at_start(held, clock, began_ms, dealt.seats, dealt.threshold);
            Ok(DkgParams { floor, ..dealt.clone() })
        }
        Overtake::End { sit_out } => Err(sit_out),
    }
}

/// A member's endorsement of a list, in a [`Kind::Endorse`] message sent
/// under its holder's lowest seat: `step (1) | turn (4) | list hash (32) |
/// partial (96)`. The partial is the holder's roster key's signature over
/// the list's record digest on the network ([`list_digest`]), which the
/// list's record aggregates; the message's own signature only names who
/// sent it on the topic. It counts once it passes its check
/// ([`Turns::check_partials`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endorsement {
    pub step: Step,
    pub turn: u32,
    pub list: B32,
    pub partial: [u8; 96],
}

impl Endorsement {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENDORSE_BYTES);
        out.push(self.step.code());
        out.extend_from_slice(&self.turn.to_be_bytes());
        out.extend_from_slice(&self.list);
        out.extend_from_slice(&self.partial);
        out
    }

    pub fn decode(body: &[u8]) -> Result<Endorsement, Error> {
        let bad = |_: u16| Error::Malformed("endorsement");
        let mut r = Reader::new(body);
        let step = Step::from_code(r.u8().map_err(bad)?).ok_or(Error::Malformed("endorsement step"))?;
        let turn = r.u32().map_err(bad)?;
        let list = r.b32().map_err(bad)?;
        let partial = crate::exact::<96>(r.take(96).map_err(bad)?, "endorsement partial")?;
        r.finish().map_err(bad)?;
        Ok(Endorsement { step, turn, list, partial })
    }
}

/// A node's ask for messages, records or lists it lacks, by hash, for one
/// attempt. Unsigned: anyone may ask, and any node that holds what is asked
/// for sends it again as it was signed, at most once a turn for each hash
/// ([`Pace`]).
///
/// `0x82 | network_id (32) | champion_id (32) | term (8) | attempt (4) |
/// count (4) | count x hash (32) | counter (4)`, the count from 1 to
/// [`MAX_ASKED`]. The counter is the sender's turn index
/// ([`schedule::turn_index`]), and nothing reads it: the network's hosts
/// refuse a message whose bytes they saw within the hour, so a node that
/// asks again for the same hashes, a turn later, sends a new counter, and
/// its ask is new bytes. Decoding drops it, so two asks for the same hashes
/// are equal whatever their counters. Exactly 4 bytes follow the
/// hashes; any other length is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    pub session: Session,
    pub hashes: Vec<B32>,
}

impl Ask {
    /// The ask's bytes, with `counter` at their end.
    pub fn encode(&self, counter: u32) -> Result<Vec<u8>, Error> {
        let count = u32::try_from(self.hashes.len())
            .ok()
            .filter(|c| (1..=MAX_ASKED).contains(c))
            .ok_or(Error::Params("asked hashes"))?;
        let mut out = Vec::with_capacity(1 + 76 + 4 + 32 * self.hashes.len() + 4);
        out.push(ASK);
        out.extend_from_slice(&self.session.network_id);
        out.extend_from_slice(&self.session.champion_id);
        out.extend_from_slice(&self.session.term.to_be_bytes());
        out.extend_from_slice(&self.session.attempt.to_be_bytes());
        out.extend_from_slice(&count.to_be_bytes());
        for hash in &self.hashes {
            out.extend_from_slice(hash);
        }
        out.extend_from_slice(&counter.to_be_bytes());
        Ok(out)
    }

    /// The ask in `bytes`, its counter dropped.
    pub fn decode(bytes: &[u8]) -> Result<Ask, Error> {
        let bad = |_: u16| Error::Malformed("ask");
        let mut r = Reader::new(bytes);
        if r.u8().map_err(bad)? != ASK {
            return Err(Error::Malformed("ask"));
        }
        let network_id = r.b32().map_err(bad)?;
        let champion_id = r.b32().map_err(bad)?;
        let term = r.u64().map_err(bad)?;
        let attempt = r.u32().map_err(bad)?;
        let count = r.len_prefix(MAX_ASKED).map_err(bad)?;
        if count == 0 {
            return Err(Error::Malformed("ask"));
        }
        let mut hashes = Vec::with_capacity(count);
        for _ in 0..count {
            hashes.push(r.b32().map_err(bad)?);
        }
        let _counter = r.u32().map_err(bad)?;
        r.finish().map_err(bad)?;
        Ok(Ask { session: Session { network_id, champion_id, term, attempt }, hashes })
    }
}

/// Paces what a node does for each hash, asking for it or sending it again:
/// at most once every `every` a hash, and at most `cap` hashes
/// remembered. Past the cap, hashes whose time is past are forgotten first;
/// if none is, it refuses, so asks can't make a node send, or remember,
/// without bound.
#[derive(Clone, Debug)]
pub struct Pace {
    every: u64,
    cap: usize,
    last: BTreeMap<B32, u64>,
}

impl Pace {
    pub fn new(every: u64, cap: usize) -> Pace {
        Pace { every, cap, last: BTreeMap::new() }
    }

    /// At most once a turn a hash, with steps of `wait`: the pace of a
    /// node's asks, whose counter moves once a turn of 30 slots
    /// ([`schedule::turn_index`]). Given a wait as long as the chain's 60
    /// slots, each ask it allows is in a turn of its own.
    pub fn once_a_turn(wait: u64, cap: usize) -> Pace {
        Pace::new(turn_len(wait), cap)
    }

    /// Whether to act for `hash` at `now`; noted if so.
    pub fn may(&mut self, hash: &B32, now: u64) -> bool {
        let every = self.every;
        match self.last.get(hash).map(|t| now >= t.saturating_add(every)) {
            Some(false) => return false,
            Some(true) => {}
            None => {
                if self.last.len() >= self.cap {
                    self.last.retain(|_, t| now < t.saturating_add(every));
                }
                if self.last.len() >= self.cap {
                    return false;
                }
            }
        }
        self.last.insert(*hash, now);
        true
    }
}

/// One seat's message for a step, as a node holds it: the slot at which
/// its first version reached the node, and the hash of each version it
/// holds ([`message_hash`]), the first and, where the seat sent two, the
/// other.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Heard {
    pub at: u64,
    pub hashes: Vec<B32>,
}

impl Heard {
    pub fn holds(&self, hash: &B32) -> bool {
        self.hashes.contains(hash)
    }
}

/// A complaint against a dealer, as a node holds it: the slot at which it
/// reached the node, and whether the dealer answered it with a piece
/// that fits its round-1 points. An answer that doesn't fit is proof that
/// puts the dealer out for the term ([`SecondFacts::out`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Complained {
    pub at: u64,
    pub fits: bool,
}

/// What a node holds when it makes or weighs a first list.
pub struct FirstFacts<'a> {
    /// The round-1 messages of the attempt it holds, by seat.
    pub round1: &'a BTreeMap<Seat, Heard>,
    /// The records it holds, by validator key: each record's hash and the
    /// slot at which it was checked.
    pub records: &'a BTreeMap<B32, (B32, u64)>,
    /// Seats out for the term on its evidence: a false round-1 proof, two
    /// versions of one message, and the rest the design's table names; and
    /// seats sitting out the term's later attempts, as after an overtake
    /// that ended an attempt ([`overtake`]).
    pub out: &'a BTreeSet<Seat>,
    /// The holders, by validator key, it holds two records of with
    /// different hashes ([`record_hash`]): proof that they cheated. A list
    /// names neither record and none of their seats, and a member lets a
    /// list leave their records and seats out.
    pub two_records: &'a BTreeSet<B32>,
    /// The slot its round-1 wait began at.
    pub opened: u64,
    /// The slot it started the attempt at, A.
    pub start: u64,
    /// The slot the draw's first attempt starts at
    /// ([`crate::service::DrawFacts::start_slot`]): no attempt of the draw
    /// starts before it.
    pub first_start: u64,
    pub wait: u64,
}

/// What a node holds when it makes or weighs a second list.
pub struct SecondFacts<'a> {
    /// The first list it follows, and the digest of its seats
    /// ([`seats_hash`]).
    pub first: &'a List,
    pub first_seats: B32,
    /// The round-2 messages under that list it holds, by dealer.
    pub round2: &'a BTreeMap<Seat, Heard>,
    /// Seats out for the term on its evidence: a round 2 that fails, an
    /// upheld complaint, and the rest the design's table names; and seats
    /// sitting out the term's later attempts.
    pub out: &'a BTreeSet<Seat>,
    /// Dealers whose round 2 lacks a piece for a seat the first list calls
    /// for: missing, out of this attempt only.
    pub incomplete: &'a BTreeSet<Seat>,
    /// The attempt's complaints it holds, by dealer and complainer.
    pub complaints: &'a BTreeMap<(Seat, Seat), Complained>,
    /// The slot its round-2 wait began at.
    pub opened: u64,
    /// The slot its complaint wait began at: once it held every
    /// round 2 the first list calls for, or round 2's wait ended.
    pub complaints_opened: u64,
    pub wait: u64,
}

/// A member's verdict on a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Endorse it.
    Endorse,
    /// Not yet: the first quarter of the wait hasn't passed and seats are
    /// still to send, the complaint wait hasn't ended, or the list names a
    /// dealer whose answer to a complaint is still to come.
    Wait,
    /// It names messages or records this node lacks: ask for them by hash,
    /// then weigh it again.
    Lacks(Vec<B32>),
    /// Refused, with why. The node doesn't weigh that list again.
    Refuse(&'static str),
}

/// The first list a lister publishes in `turn`: each seat whose round 1
/// reached it within the first half of the wait, not out for the term, and
/// whose holder's record it holds, with the hash of its message's first
/// version; the slot it started the attempt at; and, for every
/// holder of the seat table `holders`, the record it holds. It names no
/// record, and so no seat, of a holder it holds two records of.
pub fn first_list(turn: u32, holders: &[B32], f: &FirstFacts<'_>) -> List {
    let half_end = f.opened.saturating_add(half(f.wait));
    let table: BTreeSet<&B32> = holders.iter().collect();
    let records: BTreeMap<B32, B32> = f
        .records
        .iter()
        .filter(|(k, _)| table.contains(k) && !f.two_records.contains(*k))
        .map(|(k, (hash, _))| (*k, *hash))
        .collect();
    let seats = f
        .round1
        .iter()
        .filter(|(s, h)| h.at < half_end && !f.out.contains(*s))
        .filter(|(s, _)| holders.get(usize::from(**s)).is_some_and(|k| records.contains_key(k)))
        .filter_map(|(s, h)| h.hashes.first().map(|hash| (*s, *hash)))
        .collect();
    List { step: Step::First, turn, start: f.start, first: [0; 32], seats, records }
}

/// Whether a seat counts as a dealer at the second list: on the first list,
/// not out for the term and not lacking a piece.
fn counts(f: &SecondFacts<'_>, seat: Seat) -> bool {
    f.first.seats.contains_key(&seat) && !f.out.contains(&seat) && !f.incomplete.contains(&seat)
}

/// Whether a complaint against `dealer` that reached the node before `mark`
/// has no answer that fits.
fn unanswered(f: &SecondFacts<'_>, dealer: Seat, mark: u64) -> bool {
    f.complaints.range((dealer, 0)..=(dealer, Seat::MAX)).any(|(_, c)| c.at < mark && !c.fits)
}

/// The second list a lister publishes in `turn`: each seat of the first
/// list whose round 2 reached it within the first half of the wait, not out
/// for the term, not lacking a piece and with no complaint that reached it
/// within the first half of the complaint wait and has no answer that fits,
/// with the hash of its message's first version.
pub fn second_list(turn: u32, f: &SecondFacts<'_>) -> List {
    let half_end = f.opened.saturating_add(half(f.wait));
    let complaint_half = f.complaints_opened.saturating_add(half(f.wait));
    let seats = f
        .round2
        .iter()
        .filter(|(s, h)| h.at < half_end && counts(f, **s) && !unanswered(f, **s, complaint_half))
        .filter_map(|(s, h)| h.hashes.first().map(|hash| (*s, *hash)))
        .collect();
    List { step: Step::Second, turn, start: 0, first: f.first_seats, seats, records: BTreeMap::new() }
}

/// Whether a member endorses a first list that reached it at `arrived`,
/// weighed at `now`, for the seat table `holders`. It waits until the
/// first quarter of its round-1 wait has passed, unless every seat not out
/// for the term has sent. It refuses a list whose start lies later than its
/// own by more than [`start_slack`] slots of the chain's 60-slot wait, or
/// before the draw's first attempt starts, one that names a seat out for
/// the term, one that leaves out a seat whose round 1 reached it within the
/// first quarter, and one that names another record for a holder than the
/// one it holds, leaves out a record it held before the first quarter ended
/// and before the list reached it, names a record of a validator key that
/// holds no seat, or names a seat without its holder's record. Of a holder
/// it holds two records of, it refuses a list that names either record or
/// any of its seats, and lets a list leave them out. It asks for the
/// round-1 messages and records the list names that it lacks.
pub fn weigh_first(list: &List, arrived: u64, now: u64, holders: &[B32], f: &FirstFacts<'_>) -> Verdict {
    if list.step != Step::First {
        return Verdict::Refuse("not a first list");
    }
    let quarter_end = f.opened.saturating_add(quarter(f.wait));
    let seats = u16::try_from(holders.len()).unwrap_or(0);
    let all_in = (0..seats).filter(|s| !f.out.contains(s)).all(|s| f.round1.contains_key(&s));
    if now < quarter_end && !all_in {
        return Verdict::Wait;
    }
    // The floor read at a later start is as low or lower, and at an earlier
    // one as high or higher ([`floor_at_start`]): so only a start later than
    // this node's is held to the slack. A member that started the attempt
    // late, as one that joins it or starts again does, still endorses an
    // honest lister that started earlier. The slack is in slots, as the
    // start is, on every network.
    if list.start.saturating_sub(f.start) > start_slack(schedule::WAIT_SLOTS) {
        return Verdict::Refuse("its start is far from this node's");
    }
    if list.start < f.first_start {
        return Verdict::Refuse("its start is before the draw's first attempt");
    }
    if list.seats.keys().any(|s| usize::from(*s) >= holders.len() || f.out.contains(s)) {
        return Verdict::Refuse("it names a seat out for the term or past the table");
    }
    let proven = |s: &Seat| holders.get(usize::from(*s)).is_some_and(|k| f.two_records.contains(k));
    let kept_out = |s: &Seat| f.out.contains(s) || proven(s);
    if f.round1.iter().any(|(s, h)| h.at < quarter_end && !kept_out(s) && !list.seats.contains_key(s)) {
        return Verdict::Refuse("it leaves out a seat heard in the first quarter");
    }
    let table: BTreeSet<&B32> = holders.iter().collect();
    if list.records.keys().any(|k| !table.contains(k)) {
        return Verdict::Refuse("it names a record of a validator key that holds no seat");
    }
    if list.records.keys().any(|k| f.two_records.contains(k)) || list.seats.keys().any(proven) {
        return Verdict::Refuse("it names a holder proven to have two records, or one of its seats");
    }
    let record_cut = quarter_end.min(arrived);
    for (key_id, (hash, checked)) in f.records {
        if !table.contains(key_id) || f.two_records.contains(key_id) {
            continue;
        }
        match list.records.get(key_id) {
            Some(named) if named != hash => {
                return Verdict::Refuse("it names another record than the one this node holds");
            }
            None if *checked < record_cut => {
                return Verdict::Refuse("it leaves out a record held in the first quarter");
            }
            _ => {}
        }
    }
    if list.seats.keys().any(|s| holders.get(usize::from(*s)).is_none_or(|k| !list.records.contains_key(k))) {
        return Verdict::Refuse("it names a seat without its holder's record");
    }
    let mut lacks: Vec<B32> = list
        .seats
        .iter()
        .filter(|(s, hash)| f.round1.get(*s).is_none_or(|h| !h.holds(hash)))
        .map(|(_, hash)| *hash)
        .collect();
    lacks.extend(list.records.iter().filter(|(k, _)| !f.records.contains_key(*k)).map(|(_, hash)| *hash));
    if lacks.is_empty() {
        Verdict::Endorse
    } else {
        Verdict::Lacks(lacks)
    }
}

/// Whether a member endorses a second list, weighed at `now`. It weighs
/// none before its complaint wait ends: the second list comes once the
/// complaint window closes. It refuses a list on another first list than
/// the one it follows, one that names a seat not on that list, a dealer out
/// for the term or a dealer whose round 2 lacks a piece, and one that leaves
/// out a dealer whose round 2 reached it within the first quarter and
/// counts, unless a complaint against that dealer that reached it within
/// the first three quarters of the complaint wait has no answer that fits.
/// A complaint that comes later never lets a dealer be left out. It waits
/// while the list names a dealer with a complaint from the first quarter of
/// the complaint wait that has no answer that fits, and asks for the round-2
/// messages the list names that it lacks.
///
/// The marks leave room for honest nodes' clocks and for the time a message
/// takes. A member waits on a list that names a dealer for a complaint from
/// its first quarter, a lister leaves the dealer out for one from its first
/// half ([`second_list`]), and a member refuses to let the dealer be left
/// out unless one from its first three quarters is unanswered. So whenever
/// a complaint comes that its dealer never answers, the honest members
/// endorse the honest lister's list, whether it names the dealer or leaves
/// it out, and no complaint timed between two marks stalls the step. An
/// honest dealer answers within a quarter wait of a complaint, so its answer
/// is in when a member weighs, and a list that leaves it out is refused.
pub fn weigh_second(list: &List, now: u64, f: &SecondFacts<'_>) -> Verdict {
    if list.step != Step::Second || list.first != f.first_seats {
        return Verdict::Refuse("not a second list on the first list this node follows");
    }
    if now < f.complaints_opened.saturating_add(f.wait) {
        return Verdict::Wait;
    }
    if list.seats.keys().any(|s| !f.first.seats.contains_key(s)) {
        return Verdict::Refuse("it names a seat not on the first list");
    }
    if list.seats.keys().any(|s| f.out.contains(s)) {
        return Verdict::Refuse("it names a dealer out for the term");
    }
    if list.seats.keys().any(|s| f.incomplete.contains(s)) {
        return Verdict::Refuse("it names a dealer whose round 2 lacks a piece");
    }
    let quarter_end = f.opened.saturating_add(quarter(f.wait));
    let refuse_mark = f.complaints_opened.saturating_add(three_quarters(f.wait));
    let leaves_out = |s: Seat| counts(f, s) && !list.seats.contains_key(&s);
    if f.round2.iter().any(|(s, h)| h.at < quarter_end && leaves_out(*s) && !unanswered(f, *s, refuse_mark)) {
        return Verdict::Refuse("it leaves out a dealer heard in the first quarter with no complaint open");
    }
    let wait_mark = f.complaints_opened.saturating_add(quarter(f.wait));
    if list.seats.keys().any(|s| unanswered(f, *s, wait_mark)) {
        return Verdict::Wait;
    }
    let lacks: Vec<B32> = list
        .seats
        .iter()
        .filter(|(s, hash)| f.round2.get(*s).is_none_or(|h| !h.holds(hash)))
        .map(|(_, hash)| *hash)
        .collect();
    if lacks.is_empty() {
        Verdict::Endorse
    } else {
        Verdict::Lacks(lacks)
    }
}

/// What [`Turns::take_list`] and [`Turns::take_endorsement`] did with a
/// message whose signature the caller checked against its seat's holder's
/// record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Taken {
    /// Kept.
    New,
    /// The same message again; a holder's endorsement in a turn it endorsed
    /// in already, which makes the holder's count for neither list if it
    /// names another ([`Turns::take_endorsement`]); or a list for a turn
    /// whose lister sent two: nothing new.
    Repeat,
    /// A second, different list from a turn's lister: the first is given
    /// back, and the two are signed proof that the lister cheated. The turn
    /// holds no list from now on. Endorsements never give this: a holder's
    /// two in one turn prove nothing ([`Turns::take_endorsement`]).
    TwoVersions(Box<Envelope>),
    /// Not kept, with why.
    Dropped(&'static str),
}

/// What [`Turns::endorse`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Endorsing {
    /// Endorsements to send under each holder's lowest seat, each with a
    /// zero partial: the caller puts in each holder's own.
    pub endorse: Vec<Endorsement>,
    /// Hashes the lists name that this node lacks: ask for them.
    pub lacks: Vec<B32>,
    /// Lists refused now, by turn, with why: each is refused once.
    pub refused: Vec<(u32, &'static str)>,
}

/// A list a node holds, with the message that carried it and when it came.
#[derive(Clone, Debug)]
struct Kept {
    hash: B32,
    list: List,
    envelope: Envelope,
    arrived: u64,
}

/// A holder's endorsement as a turn keeps it.
#[derive(Clone, Copy, Debug)]
struct TurnEndorsement {
    /// The hash of the list it endorses.
    list: B32,
    /// The message's signature, to send it again ([`Turns::sent_by`]).
    sig: [u8; 64],
    /// The holder's partial over the list's record digest.
    partial: [u8; 96],
    /// Whether the partial passed its check ([`Turns::check_partials`]).
    checked: bool,
}

/// One turn of a step, as a node holds it.
#[derive(Clone, Debug, Default)]
struct Turn {
    /// The turn's list, from its lister.
    list: Option<Kept>,
    /// Its lister signed two lists for it: the turn holds no list.
    void: bool,
    /// Each holder's endorsement in the turn, by validator key, or `None`
    /// once it endorsed two lists in the turn, which counts for neither.
    endorsements: BTreeMap<B32, Option<TurnEndorsement>>,
    /// This node's own: it endorsed in the turn, listed in it, or refused
    /// its list, with why. It no longer counts as having endorsed in a turn
    /// none of whose endorsements went out ([`Turns::unendorse`]).
    endorsed: bool,
    listed: bool,
    refused: Option<&'static str>,
}

/// One step of one attempt, as a node holds it: each turn's list and
/// endorsements, and the list that holds. The caller checks each message's
/// signature against its seat's holder's record before it hands it here.
pub struct Turns {
    session: Session,
    step: Step,
    /// Second step: the digest of the seats of the first list it follows
    /// ([`seats_hash`]). First step: zero.
    base: B32,
    /// Each seat's holder, by validator key.
    holders: Vec<B32>,
    seats: u16,
    /// The endorsing seats a list needs.
    threshold: u16,
    /// Each holder's lowest seat and its number of seats.
    weight: BTreeMap<B32, (Seat, u16)>,
    first_turn: u32,
    /// The turns it keeps messages for: from `lowest` to before `end`. A
    /// first step's are its own, from `first_turn` to [`max_turns`] after
    /// it; a second step's also hold every turn its first turn can move to
    /// ([`Turns::second_step`]).
    lowest: u32,
    end: u32,
    turn_len: u64,
    /// The slot this node's first turn of the step began at.
    listing: Option<u64>,
    /// The turns before this one are closed: they take no list and no
    /// endorsement ([`Turns::close`]). It only grows.
    closed_below: u32,
    /// The turn of the list that holds, and the slot at which this node
    /// first saw that turn's list hold ([`Turns::close`]).
    held_since: Option<(u32, u64)>,
    /// The turns from `lowest` to before `end`, at most.
    turns: BTreeMap<u32, Turn>,
}

impl Turns {
    /// The step `step` of the attempt `session`, for the seat table
    /// `holders`, needing `threshold` endorsing seats, from `first_turn`. A
    /// second step names the first list it follows by the digest of its
    /// seats as `base` ([`seats_hash`]); a first step has zero there.
    pub fn new(
        session: Session,
        step: Step,
        base: B32,
        holders: Vec<B32>,
        threshold: u16,
        first_turn: u32,
        wait: u64,
    ) -> Result<Turns, Error> {
        let seats = u16::try_from(holders.len()).map_err(|_| Error::Params("seat count"))?;
        admits(seats, threshold)?;
        if (step == Step::First) != (base == [0; 32]) {
            return Err(Error::Params("a second list follows a first list, and a first list follows none"));
        }
        let mut weight: BTreeMap<B32, (Seat, u16)> = BTreeMap::new();
        for (s, h) in (0..seats).zip(holders.iter()) {
            let w = weight.entry(*h).or_insert((s, 0));
            w.1 = w.1.saturating_add(1);
        }
        Ok(Turns {
            session,
            step,
            base,
            holders,
            seats,
            threshold,
            weight,
            first_turn,
            lowest: first_turn,
            end: first_turn.saturating_add(max_turns(seats)),
            turn_len: turn_len(wait),
            listing: None,
            closed_below: 0,
            held_since: None,
            turns: BTreeMap::new(),
        })
    }

    /// The second step after the first list `list` of turn `turn`, the one
    /// the chain's first record of the attempt names ([`Turns::named`]),
    /// which it names by the digest of the list's seats ([`seats_hash`]).
    /// Its first turn is the one after `turn`. Besides its own turns it
    /// keeps every turn its first turn can move to, from the one after this
    /// step's first turn, so that it can follow an earlier list with the
    /// same seats that holds later ([`Turns::follow`]): under twice
    /// [`max_turns`] in all.
    pub fn second_step(&self, turn: u32, list: &List) -> Result<Turns, Error> {
        if self.step != Step::First {
            return Err(Error::Params("a second step follows a first step"));
        }
        Ok(Turns {
            session: self.session,
            step: Step::Second,
            base: seats_hash(&self.session, list, &self.holders),
            holders: self.holders.clone(),
            seats: self.seats,
            threshold: self.threshold,
            weight: self.weight.clone(),
            first_turn: turn.saturating_add(1),
            lowest: self.first_turn.saturating_add(1),
            end: self.end.saturating_add(max_turns(self.seats)),
            turn_len: self.turn_len,
            listing: None,
            closed_below: 0,
            held_since: None,
            turns: BTreeMap::new(),
        })
    }

    /// Moves a second step's first turn to the one after `turn`, the turn
    /// of the first list that holds now, when it names the same seats as
    /// the one the step began after ([`overtake`]). What the step keeps
    /// stays kept, with this node's own lists and endorsements, so it never
    /// lists or endorses twice in one turn; its turns count from
    /// the new first turn. Refused for a first step, and for a turn its
    /// first step couldn't hold a list in.
    pub fn follow(&mut self, turn: u32) -> Result<(), Error> {
        let first = turn.saturating_add(1);
        let fits = first >= self.lowest && first.saturating_add(max_turns(self.seats)) <= self.end;
        if self.step != Step::Second || !fits {
            return Err(Error::Params("a second step follows a turn of its first step"));
        }
        self.first_turn = first;
        Ok(())
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    pub fn step(&self) -> Step {
        self.step
    }

    /// The digest of the seats of the first list a second step follows;
    /// zero for a first step.
    pub fn base(&self) -> &B32 {
        &self.base
    }

    pub fn first_turn(&self) -> u32 {
        self.first_turn
    }

    /// The turn after the step's last.
    pub fn end_turn(&self) -> u32 {
        self.first_turn.saturating_add(max_turns(self.seats))
    }

    /// Whether `turn` is one of the step's own, from its first turn.
    fn in_window(&self, turn: u32) -> bool {
        (self.first_turn..self.end_turn()).contains(&turn)
    }

    /// Whether the step keeps messages for `turn`.
    fn keeps(&self, turn: u32) -> bool {
        (self.lowest..self.end).contains(&turn)
    }

    /// Starts this node's turns: at the end of the step's wait, or earlier
    /// once every seat it waits for has sent. Only the first call counts.
    pub fn begin(&mut self, slot: u64) {
        if self.listing.is_none() {
            self.listing = Some(slot);
        }
    }

    /// The turn `slot` is in; `None` before this node's turns begin.
    pub fn turn_now(&self, slot: u64) -> Option<u32> {
        let began = self.listing?;
        let k = u32::try_from(slot.saturating_sub(began) / self.turn_len.max(1)).unwrap_or(u32::MAX);
        Some(self.first_turn.saturating_add(k))
    }

    /// Whether `slot` is past the step's last turn with no list
    /// held: the attempt ends there.
    pub fn ran_out(&self, slot: u64) -> bool {
        self.held().is_none() && self.turn_now(slot).is_some_and(|t| t >= self.end_turn())
    }

    /// The turn this node lists in at `slot`: the one `slot` is in, if one of
    /// its seats `own` is that turn's lister, it hasn't listed in it, the
    /// turn isn't closed and no list holds yet.
    pub fn my_turn(&self, slot: u64, own: &[Seat]) -> Option<u32> {
        let t = self.turn_now(slot)?;
        let listed = self.turns.get(&t).is_some_and(|x| x.listed);
        let open = t >= self.closed_below;
        let mine = self.in_window(t) && open && own.contains(&lister(t, self.seats)) && !listed;
        (mine && self.held().is_none()).then_some(t)
    }

    /// Closes the turns before the one whose list holds, once a turn has
    /// passed since this node first saw that turn's list hold, at `slot`:
    /// from then on they take no list and no endorsement, so no earlier list
    /// comes to hold here. The count starts again whenever the turn whose
    /// list holds changes, and stops while none holds; the turns closed only
    /// grow.
    ///
    /// Every node counts the same slots, and the close needs no message of
    /// its own. An honest member endorses an earlier turn's list only while
    /// it sees no list hold, so it sent that endorsement before the list
    /// that holds reached it. While honest messages reach every honest node
    /// within a quarter wait, as the lists assume ([`crate::lists`],
    /// "Synchrony"), such an endorsement reaches this node within half a
    /// wait of the list that holds: within the turn. What comes later, as
    /// endorsements cheats held back, counts for nothing here. A node that
    /// took it before its own close may see the earlier list hold; the two
    /// then end with different transcripts, and the chain installs at most
    /// one key a term, the one more than two thirds endorsed.
    pub fn close(&mut self, slot: u64) {
        let Some(turn) = self.held().map(|(turn, _, _)| turn) else {
            self.held_since = None;
            return;
        };
        let since = match self.held_since {
            Some((held, since)) if held == turn => since,
            _ => {
                self.held_since = Some((turn, slot));
                slot
            }
        };
        if slot >= since.saturating_add(self.turn_len) {
            self.closed_below = self.closed_below.max(turn);
        }
    }

    /// Whether the list that holds is final here: every turn of the step
    /// before its turn is closed ([`Turns::close`]) or void, so no earlier
    /// list can come to hold.
    pub fn settled(&self) -> bool {
        let Some((turn, _, _)) = self.held() else { return false };
        (self.first_turn..turn).all(|t| t < self.closed_below || self.turns.get(&t).is_some_and(|x| x.void))
    }

    /// Notes that this node published its list for `turn`.
    pub fn note_listed(&mut self, turn: u32) {
        if self.keeps(turn) {
            self.turns.entry(turn).or_default().listed = true;
        }
    }

    /// A list that reached this node at `slot`. Kept if it is of this
    /// attempt and step, decodes, is for a turn in the step's window that
    /// isn't closed ([`Turns::close`]) and comes from that turn's lister.
    pub fn take_list(&mut self, e: &Envelope, slot: u64) -> Taken {
        if e.kind != Kind::List || e.session != self.session {
            return Taken::Dropped("not a list of this attempt");
        }
        let Ok(list) = List::decode(&e.body, self.seats) else {
            return Taken::Dropped("a list that doesn't decode");
        };
        if list.step != self.step || list.first != self.base {
            return Taken::Dropped("a list of another step or first list");
        }
        if !self.keeps(list.turn) {
            return Taken::Dropped("a list outside the step's turns");
        }
        if list.turn < self.closed_below {
            return Taken::Dropped("a list of a closed turn");
        }
        if e.seat != lister(list.turn, self.seats) {
            return Taken::Dropped("a list from a seat whose turn it isn't");
        }
        let hash = list_hash(&self.session, &e.body);
        let turn = self.turns.entry(list.turn).or_default();
        if turn.void {
            return Taken::Repeat;
        }
        match turn.list.as_ref().map(|k| k.hash) {
            Some(kept) if kept == hash => Taken::Repeat,
            Some(_) => {
                turn.void = true;
                match turn.list.take() {
                    Some(k) => Taken::TwoVersions(Box::new(k.envelope)),
                    None => Taken::Repeat,
                }
            }
            None => {
                turn.list = Some(Kept { hash, list, envelope: e.clone(), arrived: slot });
                Taken::New
            }
        }
    }

    /// An endorsement. Kept if it is of this attempt and step, decodes, is
    /// for a turn in the step's window that isn't closed ([`Turns::close`])
    /// and comes under its holder's lowest seat: it counts for every seat
    /// of that holder once its partial passes its check
    /// ([`Turns::check_partials`]). Another of the holder's in the turn is a
    /// repeat: for the same list the first is kept, whatever its partial,
    /// and if that fails its check the holder's next one is taken; for
    /// another list the holder's endorsement counts for neither from then
    /// on. Such a pair proves nothing: it puts nobody out.
    pub fn take_endorsement(&mut self, e: &Envelope) -> Taken {
        if e.kind != Kind::Endorse || e.session != self.session {
            return Taken::Dropped("not an endorsement of this attempt");
        }
        let Ok(en) = Endorsement::decode(&e.body) else {
            return Taken::Dropped("an endorsement that doesn't decode");
        };
        if en.step != self.step {
            return Taken::Dropped("an endorsement of another step");
        }
        if !self.keeps(en.turn) {
            return Taken::Dropped("an endorsement outside the step's turns");
        }
        if en.turn < self.closed_below {
            return Taken::Dropped("an endorsement of a closed turn");
        }
        let Some(holder) = self.holders.get(usize::from(e.seat)).copied() else {
            return Taken::Dropped("an endorsement from a seat past the table");
        };
        if self.weight.get(&holder).map(|w| w.0) != Some(e.seat) {
            return Taken::Dropped("an endorsement not sent under its holder's lowest seat");
        }
        let endorsements = &mut self.turns.entry(en.turn).or_default().endorsements;
        let Some(kept) = endorsements.get(&holder).map(|kept| kept.as_ref().map(|k| k.list)) else {
            let endorsement = TurnEndorsement { list: en.list, sig: e.sig, partial: en.partial, checked: false };
            endorsements.insert(holder, Some(endorsement));
            return Taken::New;
        };
        if kept.is_some_and(|list| list != en.list) {
            endorsements.insert(holder, None);
        }
        Taken::Repeat
    }

    /// Checks each endorsement this step keeps unchecked whose list it
    /// holds: `verify` gives whether the holder's partial, by its validator
    /// key, is its roster key's signature over that list's record digest.
    /// One that passes counts from now on and isn't checked again; one that
    /// fails is dropped, counting for nothing and putting nobody out, so
    /// the holder's next one for the turn is taken. One whose list the node
    /// doesn't hold waits unchecked, one a holder and turn.
    pub fn check_partials(&mut self, mut verify: impl FnMut(&List, &B32, &[u8; 96]) -> bool) {
        for t in self.turns.values_mut() {
            let Some(k) = &t.list else { continue };
            t.endorsements.retain(|holder, e| match e {
                Some(e) if !e.checked && e.list == k.hash => {
                    e.checked = verify(&k.list, holder, &e.partial);
                    e.checked
                }
                _ => true,
            });
        }
    }

    /// The seats whose holders endorse the list `hash` in `turn`, each
    /// endorsement counted once its partial passed its check.
    pub fn endorsing_seats(&self, turn: u32, hash: &B32) -> u32 {
        self.seats_of(turn, hash, false)
    }

    /// The seats whose holders' endorsements of the list `hash` in `turn`
    /// this step keeps, checked or not: a node can't check a partial before
    /// it holds the list, and asks for a list it lacks by these
    /// ([`Turns::wanted`]).
    pub fn kept_seats(&self, turn: u32, hash: &B32) -> u32 {
        self.seats_of(turn, hash, true)
    }

    /// The seats of [`Turns::endorsing_seats`], or with `unchecked` those
    /// of [`Turns::kept_seats`].
    fn seats_of(&self, turn: u32, hash: &B32, unchecked: bool) -> u32 {
        let Some(t) = self.turns.get(&turn) else { return 0 };
        t.endorsements
            .iter()
            .filter(|(_, e)| e.as_ref().is_some_and(|e| e.list == *hash && (e.checked || unchecked)))
            .map(|(h, _)| self.weight.get(h).map_or(0, |w| u32::from(w.1)))
            .sum()
    }

    /// The list that holds: the list of the earliest turn, from the step's
    /// first, that seats holding the threshold endorse, with its turn and
    /// hash. It can change after the node acted on it: to an earlier turn
    /// once endorsements held back for that turn's list arrive, or to
    /// another turn once a pair voids the turn. The node then keeps what it
    /// did only if the two lists name the same seats with the same messages
    /// and records, and otherwise ends the attempt, the seats they don't
    /// agree on sitting out ([`overtake`]). Once the turns before it are
    /// closed it no longer moves to an earlier turn ([`Turns::settled`]).
    pub fn held(&self) -> Option<(u32, B32, &List)> {
        self.turns.range(self.first_turn..).find_map(|(turn, t)| {
            let k = t.list.as_ref()?;
            (self.endorsing_seats(*turn, &k.hash) >= u32::from(self.threshold)).then_some((*turn, k.hash, &k.list))
        })
    }

    /// The list of this step whose seats digest is `digest`
    /// ([`seats_hash`]), held or not, with its turn and hash: of the
    /// earliest turn that has one. A step's record on the chain names its
    /// list by that digest ([`ListBody::digest`]).
    pub fn named(&self, digest: &B32) -> Option<(u32, B32, &List)> {
        self.turns.iter().find_map(|(turn, t)| {
            let k = t.list.as_ref()?;
            (seats_hash(&self.session, &k.list, &self.holders) == *digest).then_some((*turn, k.hash, &k.list))
        })
    }

    /// The first turn of the step after this one, once a list holds.
    pub fn next_turn(&self) -> Option<u32> {
        self.held().map(|(turn, _, _)| turn.saturating_add(1))
    }

    /// The hashes of lists that seats holding the threshold endorse but
    /// that this node doesn't hold, of turns that aren't closed: ask for
    /// them. An endorsement counts here before its check, which waits for
    /// the list ([`Turns::kept_seats`]).
    pub fn wanted(&self) -> Vec<B32> {
        let mut out = Vec::new();
        for (turn, t) in self.turns.range(self.first_turn.max(self.closed_below)..) {
            if t.void || t.list.is_some() {
                continue;
            }
            let hashes: BTreeSet<B32> = t.endorsements.values().filter_map(|e| e.map(|e| e.list)).collect();
            for hash in hashes {
                if self.kept_seats(*turn, &hash) >= u32::from(self.threshold) {
                    out.push(hash);
                }
            }
        }
        out
    }

    /// The message that carried the list `hash`, to send again when asked.
    pub fn envelope_of(&self, hash: &B32) -> Option<&Envelope> {
        self.turns.values().filter_map(|t| t.list.as_ref()).find(|k| k.hash == *hash).map(|k| &k.envelope)
    }

    /// The lists and endorsements the step keeps of the validator keys
    /// `holders`, as their messages, turn by turn, to send again: at most
    /// one list and one endorsement a holder for each turn it keeps. A turn
    /// whose lister sent two lists keeps none, and an endorsement that
    /// counts for nothing is not among them.
    pub fn sent_by(&self, holders: &[B32]) -> Vec<Envelope> {
        let mut out = Vec::new();
        for (turn, t) in &self.turns {
            if let Some(k) = &t.list {
                if self.holders.get(usize::from(k.envelope.seat)).is_some_and(|h| holders.contains(h)) {
                    out.push(k.envelope.clone());
                }
            }
            for (holder, endorsed) in &t.endorsements {
                let (Some(e), Some((seat, _))) = (endorsed, self.weight.get(holder)) else { continue };
                if holders.contains(holder) {
                    let body = Endorsement { step: self.step, turn: *turn, list: e.list, partial: e.partial }.encode();
                    out.push(Envelope { session: self.session, kind: Kind::Endorse, seat: *seat, body, sig: e.sig });
                }
            }
        }
        out
    }

    /// The lists this node endorses at `slot`, each weighed by `weigh`
    /// with the slot it reached the node at: while no list holds, of the
    /// step's turns that aren't closed, up to the one `slot` is in (the
    /// step's first turn's at any time), skipping turns whose lister sent
    /// two lists and lists it refused before. It endorses at most once in a
    /// turn: each turn has one list, and a turn it endorsed in it never
    /// weighs again, so it never signs two endorsements for one turn. In
    /// one call it may endorse the lists of several turns: a list that
    /// came late to an earlier turn is as sound as a later one, and every
    /// node follows the earliest that holds ([`Turns::held`]). Each comes
    /// with a zero partial, for the caller to put each holder's in; a turn
    /// in which it sends none it clears ([`Turns::unendorse`]).
    pub fn endorse(&mut self, slot: u64, mut weigh: impl FnMut(&List, u64) -> Verdict) -> Endorsing {
        let mut out = Endorsing::default();
        if self.held().is_some() {
            return out;
        }
        let last = self.end_turn().saturating_sub(1).max(self.first_turn);
        let up_to = self.turn_now(slot).unwrap_or(self.first_turn).clamp(self.first_turn, last);
        let from = self.first_turn.max(self.closed_below);
        if from > up_to {
            return out;
        }
        let mut refused = Vec::new();
        for (turn, t) in self.turns.range(from..=up_to) {
            if t.endorsed || t.void || t.refused.is_some() {
                continue;
            }
            let Some(k) = &t.list else { continue };
            match weigh(&k.list, k.arrived) {
                Verdict::Endorse => {
                    out.endorse.push(Endorsement { step: self.step, turn: *turn, list: k.hash, partial: [0; 96] })
                }
                Verdict::Lacks(hashes) => out.lacks.extend(hashes),
                Verdict::Wait => {}
                Verdict::Refuse(why) => refused.push((*turn, why)),
            }
        }
        for e in &out.endorse {
            self.turns.entry(e.turn).or_default().endorsed = true;
        }
        for (turn, why) in &refused {
            self.turns.entry(*turn).or_default().refused = Some(*why);
        }
        out.refused = refused;
        out
    }

    /// The list this step keeps for `turn`, if any.
    pub fn list_in(&self, turn: u32) -> Option<&List> {
        self.turns.get(&turn)?.list.as_ref().map(|k| &k.list)
    }

    /// Clears this node's mark that it endorsed in `turn`
    /// ([`Turns::endorse`]): the caller sent none of the turn's
    /// endorsements, so it weighs the turn's list again at a later call and
    /// endorses it then. A turn with one of its endorsements out keeps its
    /// mark, so the node never endorses two lists in a turn.
    pub fn unendorse(&mut self, turn: u32) {
        if let Some(t) = self.turns.get_mut(&turn) {
            t.endorsed = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msgkey::MessageKey;
    use crate::seats::threshold_for;
    use crate::wire::{is_equivocation, lists_fit};
    use crate::MAX_SEATS;

    /// A wait of 30,000 in whatever unit: the lists read waits in any one.
    /// Turns of 15,000, a first quarter of 7,500.
    const WAIT: u64 = 30_000;

    fn session() -> Session {
        Session { network_id: [1; 32], champion_id: [2; 32], term: 3, attempt: 0 }
    }

    /// 16 seats: seats 0 to 11 each held by a validator of its own, seats 12
    /// to 15 by one validator, whose lowest seat is 12.
    fn holders() -> Vec<B32> {
        (0..16u8).map(|s| if s >= 12 { [200; 32] } else { [10 + s; 32] }).collect()
    }

    fn round1_hash(s: Seat) -> B32 {
        let mut h = [0x11; 32];
        h[..2].copy_from_slice(&s.to_be_bytes());
        h
    }

    fn round2_hash(s: Seat) -> B32 {
        let mut h = [0x22; 32];
        h[..2].copy_from_slice(&s.to_be_bytes());
        h
    }

    fn record_of(key_id: &B32) -> B32 {
        let mut h = *key_id;
        h[31] ^= 0xff;
        h
    }

    fn envelope(kind: Kind, seat: Seat, body: Vec<u8>) -> Envelope {
        Envelope::new(session(), kind, seat, body, &MessageKey::from_seed(&[9; 32])).unwrap()
    }

    fn list_from(seat: Seat, list: &List) -> Envelope {
        envelope(Kind::List, seat, list.encode().unwrap())
    }

    /// An endorsement under `seat`, its partial [5; 96]: these tests pass
    /// every partial ([`pass_partials`]), as they weigh lists, not partials.
    fn endorsement(seat: Seat, step: Step, turn: u32, list: B32) -> Envelope {
        envelope(Kind::Endorse, seat, Endorsement { step, turn, list, partial: [5; 96] }.encode())
    }

    /// Every partial `turns` keeps unchecked whose list it holds passes its
    /// check.
    fn pass_partials(turns: &mut Turns) {
        turns.check_partials(|_, _, _| true);
    }

    /// Endorsements of `list` in `turn` by the holders of seats 0 to 10:
    /// eleven seats, the threshold of 16. Their partials pass, where the
    /// step holds the list.
    fn endorse_by_eleven(turns: &mut Turns, step: Step, turn: u32, list: B32) {
        for s in 0..11 {
            assert_eq!(turns.take_endorsement(&endorsement(s, step, turn, list)), Taken::New);
        }
        pass_partials(turns);
    }

    fn first_turns(first_turn: u32) -> Turns {
        Turns::new(session(), Step::First, [0; 32], holders(), threshold_for(16), first_turn, WAIT).unwrap()
    }

    /// A first list of `turn` naming `seats`, each with its round 1's hash,
    /// and every holder's record.
    fn a_first_list(turn: u32, seats: &[Seat]) -> List {
        List {
            step: Step::First,
            turn,
            start: 0,
            first: [0; 32],
            seats: seats.iter().map(|s| (*s, round1_hash(*s))).collect(),
            records: holders().into_iter().map(|h| (h, record_of(&h))).collect(),
        }
    }

    /// `e` taken, then every partial checked, each passing.
    fn take(turns: &mut Turns, e: &Envelope, now_ms: u64) -> Taken {
        let taken = match e.kind {
            Kind::List => turns.take_list(e, now_ms),
            _ => turns.take_endorsement(e),
        };
        pass_partials(turns);
        taken
    }

    /// What a member holds in the first-list tests: the round 1 of each seat
    /// it heard, at its time, and every holder's record from before the
    /// attempt. Its round-1 wait began at 0, and the attempt at slot 0, as
    /// the draw's first attempt did.
    struct Member {
        round1: BTreeMap<Seat, Heard>,
        records: BTreeMap<B32, (B32, u64)>,
        out: BTreeSet<Seat>,
        two_records: BTreeSet<B32>,
    }

    impl Member {
        fn new(heard: &[(Seat, u64)]) -> Member {
            Member {
                round1: heard.iter().map(|(s, ms)| (*s, Heard { at: *ms, hashes: vec![round1_hash(*s)] })).collect(),
                records: holders().into_iter().map(|h| (h, (record_of(&h), 0))).collect(),
                out: BTreeSet::new(),
                two_records: BTreeSet::new(),
            }
        }

        fn facts(&self) -> FirstFacts<'_> {
            FirstFacts {
                round1: &self.round1,
                records: &self.records,
                out: &self.out,
                two_records: &self.two_records,
                opened: 0,
                start: 0,
                first_start: 0,
                wait: WAIT,
            }
        }

        /// Weighs a list that reached it at `now_ms`, at `now_ms`.
        fn weigh(&self, list: &List, now_ms: u64) -> Verdict {
            weigh_first(list, now_ms, now_ms, &holders(), &self.facts())
        }
    }

    #[test]
    fn lists_endorsements_and_asks_round_trip_and_decode_strictly() {
        let list = a_first_list(5, &[1, 4]);
        let body = list.encode().unwrap();
        assert_eq!(body.len(), LIST_HEAD + 4 + 2 * 34 + 4 + 13 * 64);
        assert_eq!(List::decode(&body, 16).unwrap(), list);
        assert!(List::decode(&body[..body.len() - 1], 16).is_err(), "short");
        let mut long = body.clone();
        long.push(0);
        assert!(List::decode(&long, 16).is_err(), "a trailing byte");
        assert_eq!(List::decode(&body, 4), Err(Error::Malformed("list seats")), "seat 4 of 4");
        let mut swapped = body.clone();
        swapped[49..51].copy_from_slice(&4u16.to_be_bytes());
        swapped[83..85].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(List::decode(&swapped, 16), Err(Error::Malformed("list seats")), "seats not ascending");
        let mut step = body.clone();
        step[0] = 3;
        assert_eq!(List::decode(&step, 16), Err(Error::Malformed("list step")));
        let mut named = list.clone();
        named.first = [7; 32];
        assert_eq!(List::decode(&named.encode().unwrap(), 16), Err(Error::Malformed("list fields for its step")));

        let second = List {
            step: Step::Second,
            turn: 6,
            start: 0,
            first: [8; 32],
            seats: [(1, round2_hash(1))].into(),
            records: BTreeMap::new(),
        };
        assert_eq!(List::decode(&second.encode().unwrap(), 16).unwrap(), second);
        let mut started = second.clone();
        started.start = 1;
        assert_eq!(List::decode(&started.encode().unwrap(), 16), Err(Error::Malformed("list fields for its step")));
        let mut on_none = second.clone();
        on_none.first = [0; 32];
        assert_eq!(List::decode(&on_none.encode().unwrap(), 16), Err(Error::Malformed("list fields for its step")));

        let hash = list.hash(&session()).unwrap();
        assert_eq!(hash, list_hash(&session(), &body));
        let mut later = session();
        later.attempt = 1;
        assert_ne!(list.hash(&later).unwrap(), hash, "the attempt is bound");
        assert_ne!(second.hash(&session()).unwrap(), hash);
        // A message is named by the digest its sender signed: the seat is
        // bound as well as the body.
        let (one, other) =
            (envelope(Kind::Round1, 1, b"points".to_vec()), envelope(Kind::Round1, 2, b"points".to_vec()));
        assert_eq!(message_hash(&one), Envelope::digest(&one.session, Kind::Round1, 1, b"points"));
        assert_ne!(message_hash(&one), message_hash(&other));
        // The largest first list: 626 seats each with a holder of its own.
        let wide = |n: u16| List {
            step: Step::First,
            turn: 0,
            start: 0,
            first: [0; 32],
            seats: (0..n).map(|s| (s, [1; 32])).collect(),
            records: (0..n).map(|s| (keccak256(&s.to_be_bytes()), [2; 32])).collect(),
        };
        assert_eq!(wide(626).encode().unwrap().len(), largest_list_body(626));
        assert_eq!(wide(627).encode(), Err(Error::Params("list above 60 KiB")));

        let e = Endorsement { step: Step::Second, turn: 9, list: [4; 32], partial: [6; 96] };
        let bytes = e.encode();
        assert_eq!(bytes.len(), ENDORSE_BYTES);
        assert_eq!(Endorsement::decode(&bytes).unwrap(), e);
        assert!(Endorsement::decode(&bytes[1..]).is_err());
        assert!(Endorsement::decode(&bytes[..37]).is_err(), "no partial");
        let mut bad = bytes.clone();
        bad[0] = 0;
        assert_eq!(Endorsement::decode(&bad), Err(Error::Malformed("endorsement step")));

        let ask = Ask { session: session(), hashes: vec![[1; 32], [2; 32]] };
        let bytes = ask.encode(0).unwrap();
        assert_eq!(bytes[0], ASK);
        assert_eq!(Kind::from_code(ASK), None, "an ask's first byte is no envelope's kind");
        assert_eq!(Kind::from_code(10), Some(Kind::List));
        assert_eq!(Kind::from_code(11), Some(Kind::Endorse));
        assert_eq!(Ask::decode(&bytes).unwrap(), ask);
        assert!(Ask::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut other = bytes.clone();
        other[0] = 0x80;
        assert!(Ask::decode(&other).is_err());
        assert!(Ask { session: session(), hashes: Vec::new() }.encode(0).is_err());
        assert!(Ask { session: session(), hashes: vec![[0; 32]; MAX_ASKED as usize + 1] }.encode(0).is_err());
        assert!(Ask { session: session(), hashes: vec![[0; 32]; MAX_ASKED as usize] }.encode(0).is_ok());
    }

    /// An ask made again for the same hashes, with a new counter, is new
    /// bytes, so the network's hosts pass it on, and the same ask once
    /// decoded. Exactly the counter's 4 bytes follow the hashes: an ask
    /// without them, with part of them or with more is refused.
    #[test]
    fn an_ask_made_again_is_new_bytes_and_the_same_ask() {
        let ask = Ask { session: session(), hashes: vec![[1; 32], [2; 32]] };
        let first = ask.encode(41).unwrap();
        let again = ask.encode(42).unwrap();
        assert_eq!(first.len(), 1 + 76 + 4 + 2 * 32 + 4);
        assert_eq!(first[first.len() - 4..], 41u32.to_be_bytes());
        assert_ne!(first, again);
        assert_eq!(first[..first.len() - 4], again[..again.len() - 4]);
        assert_eq!(Ask::decode(&first).unwrap(), ask);
        assert_eq!(Ask::decode(&again).unwrap(), ask);
        for cut in 1..=4 {
            assert_eq!(Ask::decode(&first[..first.len() - cut]), Err(Error::Malformed("ask")), "{cut} bytes short");
        }
        for extra in 1..=4 {
            let mut longer = first.clone();
            longer.resize(first.len() + extra, 0);
            assert_eq!(Ask::decode(&longer), Err(Error::Malformed("ask")), "{extra} bytes over");
        }
    }

    /// A node asks for the same hash in two turns of one wait, as the pace
    /// lets it: the two asks carry the turn index of the slot each is sent
    /// in, so they are different bytes, and both are the same ask. Within
    /// one turn the pace lets it ask once, and the index is the same. A slot
    /// here is 500 ms of the node's clock, so a turn of 30 slots is the
    /// pace's turn of 15,000 ms.
    #[test]
    fn two_asks_in_two_turns_of_one_wait_are_different_bytes_and_the_same_ask() {
        let ask = Ask { session: session(), hashes: vec![[1; 32]] };
        let slot = |ms: u64| ms / 500;
        let turn_start = 40 * WAIT;
        let first_at = turn_start + 1_000;
        let again_at = first_at + turn_len(WAIT);
        assert_eq!(first_at / WAIT, again_at / WAIT, "one wait");
        let one_turn = schedule::turn_index(slot(turn_start + turn_len(WAIT) - 1));
        assert_eq!(schedule::turn_index(slot(first_at)), one_turn, "one turn, one counter");
        let mut pace = Pace::once_a_turn(WAIT, 16);
        assert!(pace.may(&ask.hashes[0], first_at));
        assert!(!pace.may(&ask.hashes[0], again_at - 1), "once a turn");
        assert!(pace.may(&ask.hashes[0], again_at));
        let first = ask.encode(schedule::turn_index(slot(first_at))).unwrap();
        let again = ask.encode(schedule::turn_index(slot(again_at))).unwrap();
        assert_ne!(first, again, "a host would drop the second ask as seen");
        assert_eq!(Ask::decode(&first).unwrap(), ask);
        assert_eq!(Ask::decode(&again).unwrap(), ask);
    }

    #[test]
    fn the_lister_takes_turns_seat_by_seat() {
        let listers: Vec<Seat> = (0..20).map(|t| lister(t, 16)).collect();
        let expected: Vec<Seat> = (0..16).chain(0..4).collect();
        assert_eq!(listers, expected);
        assert_eq!(lister(u32::MAX, 128), 127);
        assert_eq!(turn_len(30 * 60 * 1000), 15 * 60 * 1000, "the design's 15-minute turns at its 30-minute waits");
        assert_eq!(turn_len(2 * 60 * 1000), 60 * 1000);
        assert_eq!((max_turns(16), max_turns(128), max_turns(MAX_SEATS)), (32, MAX_STEP_TURNS, MAX_STEP_TURNS));
    }

    /// Seat 0, turn 0's lister, sends nothing: half a wait later the turn
    /// is seat 1's, and seat 1's list holds.
    #[test]
    fn a_silent_lister_costs_one_turn() {
        let mut turns = first_turns(0);
        turns.begin(1_000);
        assert_eq!(turns.turn_now(1_000), Some(0));
        assert_eq!(turns.my_turn(1_000, &[0]), Some(0));
        assert_eq!(turns.my_turn(1_000, &[1]), None, "turn 0 isn't seat 1's");
        let next = 1_000 + turn_len(WAIT);
        assert_eq!(turns.turn_now(next - 1), Some(0));
        assert_eq!(turns.turn_now(next), Some(1));
        assert_eq!(turns.my_turn(next, &[1]), Some(1));

        let list = a_first_list(1, &(0..12).collect::<Vec<Seat>>());
        assert_eq!(
            turns.take_list(&list_from(0, &list), next),
            Taken::Dropped("a list from a seat whose turn it isn't")
        );
        let early = a_first_list(0, &[1]);
        assert_eq!(
            turns.take_list(&list_from(1, &early), next),
            Taken::Dropped("a list from a seat whose turn it isn't")
        );
        assert_eq!(turns.take_list(&list_from(1, &list), next), Taken::New);
        turns.note_listed(1);
        assert_eq!(turns.my_turn(next, &[1]), None, "one list a turn");

        let hash = list.hash(&session()).unwrap();
        endorse_by_eleven(&mut turns, Step::First, 1, hash);
        assert_eq!(turns.held().map(|(t, h, _)| (t, h)), Some((1, hash)));
        assert_eq!(turns.next_turn(), Some(2));
        assert_eq!(turns.my_turn(next + turn_len(WAIT), &[2]), None, "no turn once a list holds");
    }

    /// The attack on the earliest held list, with seats 1 to 5 cheating, the
    /// most a committee of 16 bears. Turn 5's lister, seat 5, is a cheat.
    /// Its list names the seats every honest node heard, with a start at the
    /// edge of the slack: six honest seats endorse it, the other honest seats
    /// refuse it, and the cheats hold their endorsements back. Turn 6's
    /// honest list, with the same seats, holds, and a node deals round 2
    /// under it. Then the cheats send their endorsements of turn 5's list,
    /// and it holds too: every node follows the earlier list. It names the
    /// same seats with the same messages and records, so the round 2 stands:
    /// round 2 names a first list by the digest of its seats, which the two
    /// share. The second step's first turn moves to the one after turn 5,
    /// and a second list of turn 6 holds.
    #[test]
    fn the_earliest_held_list_wins() {
        let honest = a_first_list(6, &every_dealer());
        let mut cheat = a_first_list(5, &every_dealer());
        cheat.start = start_slack(schedule::WAIT_SLOTS);
        let (cheat_hash, honest_hash) = (cheat.hash(&session()).unwrap(), honest.hash(&session()).unwrap());
        let mut turns = first_turns(5);
        assert_eq!(turns.take_list(&list_from(5, &cheat), 0), Taken::New);
        assert_eq!(turns.take_list(&list_from(6, &honest), 0), Taken::New);
        for s in [0, 6, 7, 8, 9, 10] {
            assert_eq!(turns.take_endorsement(&endorsement(s, Step::First, 5, cheat_hash)), Taken::New);
        }
        for s in HONEST {
            assert_eq!(turns.take_endorsement(&endorsement(s, Step::First, 6, honest_hash)), Taken::New);
        }
        pass_partials(&mut turns);
        assert_eq!(turns.held().map(|(t, h, _)| (t, h)), Some((6, honest_hash)));
        // The node deals under turn 6's list: its round 2 names the list by
        // its seats' digest, and its second step begins after turn 6.
        let dealt = seats_hash(&session(), &honest, &holders());
        let mut second = turns.second_step(6, &honest).unwrap();
        assert_eq!((second.first_turn(), *second.base()), (7, dealt));

        for s in CHEATS {
            assert_eq!(turns.take_endorsement(&endorsement(s, Step::First, 5, cheat_hash)), Taken::New);
        }
        pass_partials(&mut turns);
        assert_eq!(turns.endorsing_seats(5, &cheat_hash), 11);
        let (turn, hash, held) = turns.held().unwrap();
        assert_eq!((turn, hash), (5, cheat_hash), "the earlier list holds");
        assert_eq!(overtake(&honest, held, &holders()), Overtake::Keep);
        assert_eq!(seats_hash(&session(), held, &holders()), dealt, "the round 2 dealt under turn 6's list stands");

        // A second list of turn 6 on that first list counts once the second
        // step follows turn 5's list.
        let dealing = Dealing::new(&[]);
        assert_eq!(dealing.facts().first_seats, dealt, "the digest takes no turn and no start");
        let next = second_list(6, &dealing.facts());
        let next_hash = next.hash(&session()).unwrap();
        assert_eq!(second.take_list(&list_from(6, &next), 0), Taken::New);
        for s in HONEST {
            assert_eq!(second.take_endorsement(&endorsement(s, Step::Second, 6, next_hash)), Taken::New);
        }
        pass_partials(&mut second);
        assert!(second.held().is_none(), "turn 6 is before the second step's first turn");
        second.follow(turn).unwrap();
        assert_eq!(second.first_turn(), 6);
        assert_eq!(second.held().map(|(t, h, _)| (t, h)), Some((6, next_hash)));
        assert!(second.follow(4).is_err(), "no turn before the first step's first");
        assert!(turns.follow(5).is_err(), "a first step's first turn doesn't move");

        // What the digest takes: the seats, their messages and their
        // holders' records, and nothing else.
        let mut seatless_record = honest.clone();
        seatless_record.records.insert(holders()[12], [0x77; 32]);
        assert_eq!(overtake(&honest, &seatless_record, &holders()), Overtake::Keep, "seats 12 to 15 aren't on it");
        assert_eq!(seats_hash(&session(), &seatless_record, &holders()), dealt);
        let mut other_record = honest.clone();
        other_record.records.insert(holders()[3], [0x77; 32]);
        assert_eq!(overtake(&honest, &other_record, &holders()), Overtake::End { sit_out: vec![3] });
        assert_ne!(seats_hash(&session(), &other_record, &holders()), dealt);
        let mut other_message = honest.clone();
        other_message.seats.insert(4, [0x44; 32]);
        assert_eq!(overtake(&honest, &other_message, &holders()), Overtake::End { sit_out: vec![4] });
        assert_ne!(seats_hash(&session(), &other_message, &holders()), dealt);
        let mut later = session();
        later.attempt = 1;
        assert_ne!(seats_hash(&later, &honest, &holders()), dealt, "the attempt is bound");
    }

    /// The same attack, with turn 5's list leaving out a cheat's seat Y,
    /// whose round 1 reached six honest seats just after their first
    /// quarter and the other honest seats early: the six endorse the list
    /// and the rest refuse it. Turn 6's honest list names Y and holds first.
    /// When turn 5's holds too, the two lists don't agree on Y: the attempt
    /// ends and Y sits out the term's later attempts. The cheats can do this
    /// once a seat. Once all five sit out, a list that leaves out a seat
    /// leaves out an honest one, every honest member refuses it, and turn
    /// 6's list stays held: five seats that cheat cost five attempts.
    #[test]
    fn an_overtake_that_leaves_out_a_seat_ends_the_attempt_and_sits_the_seat_out() {
        let mut sitting: BTreeSet<Seat> = BTreeSet::new();
        let mut ended = 0;
        for attempt in 0..=CHEATS.len() {
            let y = CHEATS.get(attempt).copied();
            let member = |late: bool| {
                let heard: Vec<(Seat, u64)> = (0..16)
                    .filter(|s| !sitting.contains(s))
                    .map(|s| (s, if late && Some(s) == y { quarter(WAIT) + 1 } else { 1_000 }))
                    .collect();
                let mut m = Member::new(&heard);
                m.out = sitting.clone();
                m
            };
            let (late, early) = (member(true), member(false));
            let honest = first_list(6, &holders(), &late.facts());
            let mut cheat = honest.clone();
            cheat.turn = 5;
            // With no seat of its own left in the running, it leaves out an
            // honest seat.
            cheat.seats.remove(&y.unwrap_or(7));
            let (cheat_hash, honest_hash) = (cheat.hash(&session()).unwrap(), honest.hash(&session()).unwrap());
            assert_eq!(late.weigh(&cheat, WAIT) == Verdict::Endorse, y.is_some(), "attempt {attempt}");
            assert_eq!(early.weigh(&cheat, WAIT), Verdict::Refuse("it leaves out a seat heard in the first quarter"));
            assert_eq!((late.weigh(&honest, WAIT), early.weigh(&honest, WAIT)), (Verdict::Endorse, Verdict::Endorse));

            let mut turns = first_turns(5);
            assert_eq!(turns.take_list(&list_from(5, &cheat), 0), Taken::New);
            assert_eq!(turns.take_list(&list_from(6, &honest), 0), Taken::New);
            if late.weigh(&cheat, WAIT) == Verdict::Endorse {
                for s in [0, 6, 7, 8, 9, 10] {
                    assert_eq!(turns.take_endorsement(&endorsement(s, Step::First, 5, cheat_hash)), Taken::New);
                }
            }
            for s in HONEST {
                assert_eq!(turns.take_endorsement(&endorsement(s, Step::First, 6, honest_hash)), Taken::New);
            }
            pass_partials(&mut turns);
            assert_eq!(turns.held().map(|(t, _, _)| t), Some(6), "attempt {attempt}");
            for s in CHEATS {
                assert_eq!(turns.take_endorsement(&endorsement(s, Step::First, 5, cheat_hash)), Taken::New);
            }
            pass_partials(&mut turns);
            let now = turns.held().map(|(turn, _, list)| (turn, overtake(&honest, list, &holders())));
            match y {
                Some(y) => {
                    assert_eq!(now, Some((5, Overtake::End { sit_out: vec![y] })), "attempt {attempt}");
                    sitting.insert(y);
                    ended += 1;
                }
                None => assert_eq!(now, Some((6, Overtake::Keep)), "no seat of the cheats is left to leave out"),
            }
        }
        assert_eq!(ended, CHEATS.len());
        assert_eq!(sitting, CHEATS.into_iter().collect::<BTreeSet<Seat>>());
    }

    #[test]
    fn a_list_leaving_out_a_seat_heard_in_the_first_quarter_is_refused() {
        // Seats 0 to 10 come early, seat 11 just within the first quarter
        // (7,500 ms), seat 12 just after it, seat 13 after the first half,
        // and seats 14 and 15 never.
        let mut heard: Vec<(Seat, u64)> = (0..11).map(|s| (s, 1_000)).collect();
        heard.extend([(11, quarter(WAIT) - 1), (12, quarter(WAIT) + 1), (13, half(WAIT) + 1)]);
        let mut member = Member::new(&heard);

        // The lister names what reached it within the first half: 0 to 12.
        let made = first_list(0, &holders(), &member.facts());
        assert_eq!(made, a_first_list(0, &(0..13).collect::<Vec<Seat>>()));
        assert_eq!(member.weigh(&made, WAIT), Verdict::Endorse);

        // Leaving out seat 12, heard after the quarter, is the lister's call.
        let without_12 = a_first_list(0, &(0..12).collect::<Vec<Seat>>());
        assert_eq!(member.weigh(&without_12, WAIT), Verdict::Endorse);
        // Leaving out seat 11, heard within it, is refused.
        let without_11: Vec<Seat> = (0..13).filter(|s| *s != 11).collect();
        assert_eq!(
            member.weigh(&a_first_list(0, &without_11), WAIT),
            Verdict::Refuse("it leaves out a seat heard in the first quarter")
        );
        // Before the quarter ends, with seats still to send, the member waits.
        assert_eq!(member.weigh(&made, quarter(WAIT) - 1), Verdict::Wait);

        // A seat out for the term is neither listed nor endorsed on a list.
        member.out.insert(3);
        let made = first_list(0, &holders(), &member.facts());
        assert!(!made.seats.contains_key(&3) && made.seats.contains_key(&4));
        assert_eq!(member.weigh(&made, WAIT), Verdict::Endorse);
        assert_eq!(
            member.weigh(&without_12, WAIT),
            Verdict::Refuse("it names a seat out for the term or past the table")
        );
    }

    #[test]
    fn a_member_asks_for_what_a_list_names_that_it_lacks() {
        let heard: Vec<(Seat, u64)> = (0..12).map(|s| (s, 1_000)).collect();
        let mut member = Member::new(&heard);
        let lacking = holders()[13];
        member.records.remove(&lacking);
        let list = a_first_list(0, &(0..13).collect::<Vec<Seat>>());
        // Seat 12's round 1 and its holder's record: asked for by hash.
        assert_eq!(member.weigh(&list, WAIT), Verdict::Lacks(vec![round1_hash(12), record_of(&lacking)]));
        member.round1.insert(12, Heard { at: WAIT + 1, hashes: vec![round1_hash(12)] });
        member.records.insert(lacking, (record_of(&lacking), WAIT + 1));
        assert_eq!(member.weigh(&list, WAIT + 2), Verdict::Endorse);

        // A list naming another version of seat 5's round 1: asked for. Once
        // the member holds it beside its own, seat 5 is out for the term,
        // and the list is refused.
        let mut other = list.clone();
        other.seats.insert(5, [0x55; 32]);
        assert_eq!(member.weigh(&other, WAIT + 2), Verdict::Lacks(vec![[0x55; 32]]));
        member.round1.get_mut(&5).unwrap().hashes.push([0x55; 32]);
        member.out.insert(5);
        assert_eq!(
            member.weigh(&other, WAIT + 2),
            Verdict::Refuse("it names a seat out for the term or past the table")
        );
    }

    #[test]
    fn a_first_list_names_every_record_held_in_the_first_quarter() {
        let heard: Vec<(Seat, u64)> = (0..12).map(|s| (s, 1_000)).collect();
        let mut member = Member::new(&heard);
        // The record of the holder of seats 12 to 15 came after the quarter:
        // naming it or not is the lister's call.
        let late = holders()[13];
        member.records.insert(late, (record_of(&late), quarter(WAIT) + 1));
        let mut list = a_first_list(0, &(0..12).collect::<Vec<Seat>>());
        list.records.remove(&late);
        assert_eq!(member.weigh(&list, WAIT), Verdict::Endorse);
        // One that came within the quarter must be named...
        let early = holders()[3];
        let mut leaves = list.clone();
        leaves.records.remove(&early);
        assert_eq!(member.weigh(&leaves, WAIT), Verdict::Refuse("it leaves out a record held in the first quarter"));
        // ...unless the list reached the member before the record did.
        member.records.insert(late, (record_of(&late), 5_000));
        assert_eq!(weigh_first(&list, 4_000, WAIT, &holders(), &member.facts()), Verdict::Endorse);
        assert_eq!(
            weigh_first(&list, 6_000, WAIT, &holders(), &member.facts()),
            Verdict::Refuse("it leaves out a record held in the first quarter")
        );
        member.records.insert(late, (record_of(&late), quarter(WAIT) + 1));

        // Another record for a holder than the member's, or a record of a
        // validator key that holds no seat, is refused.
        let mut another = list.clone();
        another.records.insert(early, [0x77; 32]);
        assert_eq!(
            member.weigh(&another, WAIT),
            Verdict::Refuse("it names another record than the one this node holds")
        );
        let mut stranger = list.clone();
        stranger.records.insert([0xee; 32], [0x77; 32]);
        assert_eq!(
            member.weigh(&stranger, WAIT),
            Verdict::Refuse("it names a record of a validator key that holds no seat")
        );
        // A seat whose holder's record the list doesn't name can't be dealt
        // to.
        let mut no_record = a_first_list(0, &(0..13).collect::<Vec<Seat>>());
        no_record.records.remove(&late);
        assert_eq!(member.weigh(&no_record, WAIT), Verdict::Refuse("it names a seat without its holder's record"));
        // A lister names no seat whose holder's record it lacks.
        member.round1.insert(12, Heard { at: 1_000, hashes: vec![round1_hash(12)] });
        member.records.remove(&late);
        let made = first_list(0, &holders(), &member.facts());
        assert_eq!(made.seats.keys().copied().collect::<Vec<Seat>>(), (0..12).collect::<Vec<Seat>>());
        assert!(!made.records.contains_key(&late));
    }

    /// Holder H, of seat 3, signs two records before the attempt and sends
    /// one to half the members and the other to the rest. A list naming
    /// either is refused by the half that holds the other, and one naming
    /// neither leaves out a record every member held in its first quarter:
    /// without the pair as proof, no list holds in any turn. With it, each
    /// member puts H's seat out and lets its record be left out, so the
    /// lister's list names neither record and no seat of H, and it holds. A
    /// list naming either record, or a seat of H, is refused.
    #[test]
    fn a_holder_with_two_records_is_left_out_and_the_list_holds() {
        let h = holders()[3];
        let (r1, r2) = (record_of(&h), [0x33; 32]);
        let heard: Vec<(Seat, u64)> = (0..16).map(|s| (s, 1_000)).collect();
        let member = |record: B32| {
            let mut m = Member::new(&heard);
            m.records.insert(h, (record, 0));
            m.two_records.insert(h);
            m.out.insert(3);
            m
        };
        let (one_half, other_half) = (member(r1), member(r2));
        let list = first_list(0, &holders(), &one_half.facts());
        assert!(!list.records.contains_key(&h) && !list.seats.contains_key(&3));
        assert_eq!(list.seats.len(), 15);
        let verdicts = (one_half.weigh(&list, WAIT), other_half.weigh(&list, WAIT));
        assert_eq!(verdicts, (Verdict::Endorse, Verdict::Endorse));

        let hash = list.hash(&session()).unwrap();
        let mut turns = first_turns(0);
        assert_eq!(turns.take_list(&list_from(0, &list), 0), Taken::New);
        for (m, seats) in [(&one_half, [0, 1, 2, 4, 5, 6]), (&other_half, [7, 8, 9, 10, 11, 12])] {
            if m.weigh(&list, WAIT) == Verdict::Endorse {
                for s in seats {
                    assert_eq!(turns.take_endorsement(&endorsement(s, Step::First, 0, hash)), Taken::New);
                }
            }
        }
        pass_partials(&mut turns);
        assert_eq!(turns.held().map(|(t, h, _)| (t, h)), Some((0, hash)));

        // A member that holds the pair but hasn't put H's seat out lists and
        // weighs the same.
        let mut unaware = member(r1);
        unaware.out.clear();
        assert_eq!(first_list(0, &holders(), &unaware.facts()), list);
        assert_eq!(unaware.weigh(&list, WAIT), Verdict::Endorse);
        // A list naming either record, or a seat of H, is refused.
        let refused = Verdict::Refuse("it names a holder proven to have two records, or one of its seats");
        for named in [r1, r2] {
            let mut names = list.clone();
            names.records.insert(h, named);
            for m in [&one_half, &other_half, &unaware] {
                assert_eq!(m.weigh(&names, WAIT), refused);
            }
            names.seats.insert(3, round1_hash(3));
            assert_eq!(unaware.weigh(&names, WAIT), refused);
        }

        // A list names a record by the digest its holder signed: two
        // encodings of one signed record are one record, and other keys
        // another.
        let record = Record { network_id: [1; 32], key_id: h, message_key: [4; 32], enc_key: [5; 32], sig: [6; 96] };
        assert_eq!(record_hash(&record), Record::digest(&[1; 32], &h, &[4; 32], &[5; 32]));
        assert_eq!(record_hash(&Record { sig: [7; 96], ..record.clone() }), record_hash(&record));
        assert_ne!(record_hash(&Record { enc_key: [8; 32], ..record.clone() }), record_hash(&record));
    }

    /// A first list naming every seat, each with a holder of its own, fits
    /// one body at 626 seats and not at 627: the lists' own check refuses a
    /// committee of 627, and a step for one isn't made.
    #[test]
    fn a_committee_whose_first_list_cant_fit_one_body_is_refused() {
        assert_eq!((largest_list_body(626), largest_list_body(627)), (61_401, 61_499));
        assert_eq!(lists_fit(626), Ok(()));
        assert_eq!(lists_fit(627), Err(Error::TooManySeats { seats: 627, most: 626 }));
        assert_eq!(most_listed_seats(), 626);
        assert!(largest_list_body(most_listed_seats()) <= MAX_BODY as usize);
        assert!(largest_list_body(most_listed_seats() + 1) > MAX_BODY as usize);
        let own_holders = |n: u16| (0..n).map(|s| keccak256(&s.to_be_bytes())).collect::<Vec<B32>>();
        assert!(Turns::new(session(), Step::First, [0; 32], own_holders(627), 419, 0, WAIT).is_err());
        assert!(admits(627, 419).is_err());
    }

    /// What one step's turns hold at most, counted from what each turn
    /// keeps: the list's hash, the list decoded, which is its body without
    /// the two counts, its envelope's fields and body, and when it came;
    /// each holder's key, endorsed hash, signature, partial and the flag of
    /// its check; the turn's flags; and the step's seat table, weights and
    /// own fields. A first step
    /// keeps its own turns, a second under twice as many.
    #[test]
    fn a_steps_turns_hold_at_most_their_largest_bytes() {
        let body = vec![0; 100];
        let envelope = Envelope::new(session(), Kind::List, 0, body.clone(), &MessageKey::from_seed(&[9; 32])).unwrap();
        let envelope_fields = envelope.encode().unwrap().len() - 4 - body.len() - crate::wire::COUNTER_LEN;
        assert_eq!(envelope_fields, 143, "the encoded envelope's fields, without the body's length and the counter");
        let turn = |n: usize| {
            let list_body = 53 + 98 * n;
            let decoded = list_body - 4 - 4;
            32 + decoded + envelope_fields + list_body + 8 + n * (32 + 32 + 64 + 96 + 1) + 19
        };
        let table = |n: usize| n * (32 + 32 + 2 + 2) + 141;
        assert_eq!(largest_list_body(16), 53 + 98 * 16);
        let first = Turns::new(session(), Step::First, [0; 32], holders(), threshold_for(16), 0, WAIT).unwrap();
        assert_eq!(first.end - first.lowest, max_turns(16));
        for (n, own_turns) in [(16, 32), (128, 64)] {
            let seats = u16::try_from(n).unwrap();
            assert_eq!(largest_turns_bytes(seats, Step::First), own_turns * turn(n) + table(n));
            assert_eq!(largest_turns_bytes(seats, Step::Second), (2 * own_turns - 1) * turn(n) + table(n));
        }
        assert_eq!(largest_turns_bytes(16, Step::First), 226_381);
        assert_eq!(largest_turns_bytes(16, Step::Second), 444_497);
        assert_eq!(largest_turns_bytes(128, Step::First), 3_476_877);
        assert_eq!(largest_turns_bytes(128, Step::Second), 6_890_721);
        const { assert!(TURNS_KEPT_ATTEMPTS * (3_476_877 + 6_890_721) < 20 << 20) };
    }

    fn attempt_session(n: u32) -> Session {
        Session { attempt: n, ..session() }
    }

    /// The first step of attempt `n` of the 16-seat committee, as any node
    /// builds it.
    fn attempt_turns(n: u32) -> Turns {
        let first_turn = attempt_first_turn(n, 16);
        Turns::new(attempt_session(n), Step::First, [0; 32], holders(), threshold_for(16), first_turn, WAIT).unwrap()
    }

    /// Every turn an attempt keeps comes before the next attempt's first
    /// turn, at every committee size from 1 to 130 seats, at 626 and at the
    /// most seats, up to u32's end: its first step's turns, and its second
    /// step's, which end [`max_turns`] after the first step's end
    /// ([`Turns::second_step`]).
    #[test]
    fn two_attempts_never_share_a_turn() {
        for seats in (1..=130).chain([626, MAX_SEATS]) {
            let stride = attempt_stride(seats);
            let top = u32::MAX / stride;
            for n in [0, 1, 2, 1_000, top - 1] {
                let last = attempt_first_turn(n, seats) + 2 * max_turns(seats) - 1;
                assert!(last < attempt_first_turn(n + 1, seats), "{seats} seats, attempt {n}");
            }
            assert_eq!(attempt_first_turn(top, seats), top * stride, "{seats} seats");
            assert_eq!(attempt_first_turn(top + 1, seats), u32::MAX, "{seats} seats");
        }
        let third = attempt_turns(2);
        let first_turn = attempt_first_turn(2, 16);
        assert_eq!((third.lowest, third.end), (first_turn, first_turn + max_turns(16)));
        assert_eq!((attempt_stride(1), attempt_stride(16), attempt_stride(128)), (5, 65, 129));
    }

    /// At every committee size from 1 to 130 seats, attempt n's first
    /// lister is seat n modulo the seats: each attempt starts one seat on,
    /// and of any attempts in a row as many as the seats, each seat heads
    /// one.
    #[test]
    fn each_attempt_starts_one_lister_on() {
        for seats in 1..=130u16 {
            let s = u32::from(seats);
            for n in 0..3 * s {
                let first = u32::from(lister(attempt_first_turn(n, seats), seats));
                assert_eq!(first, n % s, "{seats} seats, attempt {n}");
            }
        }
    }

    /// A node that ran attempts 0 to 2, each of which ran out of turns at a
    /// time of its own, and a node that starts cold at attempt 3 hold
    /// attempt 3's turns alike: the same turns, the same first lister,
    /// whose list both keep, and neither keeps a list of the turn after
    /// attempt 2's, where the turns went on before.
    #[test]
    fn a_node_joining_cold_holds_an_attempts_turns_as_one_that_ran_those_before() {
        let mut ran = attempt_turns(0);
        let mut now_ms = 0;
        let mut ends = Vec::new();
        for n in 1..=3u32 {
            ran.begin(now_ms);
            now_ms += u64::from(max_turns(16)) * turn_len(WAIT) + 1_000 * u64::from(n);
            assert!(ran.ran_out(now_ms), "attempt {}", n - 1);
            ends.push(ran.end_turn());
            ran = attempt_turns(n);
        }
        let step_end = |n: u32| attempt_first_turn(n, 16) + max_turns(16);
        assert_eq!(ends, (0..3).map(step_end).collect::<Vec<u32>>());
        let went_on = ends[2];
        let (first, end) = (attempt_first_turn(3, 16), step_end(3));
        assert_eq!(lister(first, 16), 3);
        let mut cold = attempt_turns(3);
        let signed = |seat: Seat, turn: u32| {
            let body = a_first_list(turn, &[0]).encode().unwrap();
            Envelope::new(attempt_session(3), Kind::List, seat, body, &MessageKey::from_seed(&[9; 32])).unwrap()
        };
        for turns in [&mut ran, &mut cold] {
            turns.begin(now_ms);
            assert_eq!((turns.first_turn(), turns.end_turn()), (first, end));
            assert_eq!(turns.my_turn(now_ms, &[3]), Some(first));
            assert_eq!(turns.take_list(&signed(3, first), now_ms), Taken::New);
            let earlier = signed(lister(went_on, 16), went_on);
            assert_eq!(turns.take_list(&earlier, now_ms), Taken::Dropped("a list outside the step's turns"));
        }
        let hash = list_hash(&attempt_session(3), &signed(3, first).body);
        assert!(cold.envelope_of(&hash).is_some());
        assert_eq!(ran.envelope_of(&hash), cold.envelope_of(&hash));
    }

    /// A first list whose start A lies later than the member's by more than
    /// the slack, 10 slots of the chain's 60-slot wait, is refused, and one
    /// within it endorsed. The slack is in slots, as the start is, on every
    /// network.
    #[test]
    fn a_first_list_whose_start_is_far_from_the_members_is_refused() {
        let heard: Vec<(Seat, u64)> = (0..12).map(|s| (s, 1_000)).collect();
        let member = Member::new(&heard);
        let mut list = a_first_list(0, &(0..12).collect::<Vec<Seat>>());
        assert_eq!(start_slack(schedule::WAIT_SLOTS), 10);
        list.start = 10;
        assert_eq!(member.weigh(&list, WAIT), Verdict::Endorse);
        list.start = 11;
        assert_eq!(member.weigh(&list, WAIT), Verdict::Refuse("its start is far from this node's"));
    }

    /// A member that started the attempt two slacks after the lister, as
    /// one that joins it or starts again does, endorses the lister's list:
    /// an earlier start reads a floor as high or higher. A start later than
    /// its own by more than the slack it still refuses.
    #[test]
    fn a_member_that_started_late_endorses_a_list_that_started_earlier() {
        let heard: Vec<(Seat, u64)> = (0..12).map(|s| (s, 1_000)).collect();
        let member = Member::new(&heard);
        let slack = start_slack(schedule::WAIT_SLOTS);
        let late = 2 * slack;
        let facts = FirstFacts { start: late, ..member.facts() };
        let weigh = |list: &List| weigh_first(list, WAIT, WAIT, &holders(), &facts);
        let mut list = a_first_list(0, &(0..12).collect::<Vec<Seat>>());
        assert_eq!(weigh(&list), Verdict::Endorse);
        list.start = late + slack;
        assert_eq!(weigh(&list), Verdict::Endorse);
        list.start = late + slack + 1;
        assert_eq!(weigh(&list), Verdict::Refuse("its start is far from this node's"));
    }

    /// No attempt of a draw starts before the draw's first, so a list that
    /// starts earlier is refused, and one that starts with it is not.
    #[test]
    fn a_first_list_that_starts_before_the_draws_first_attempt_is_refused() {
        let heard: Vec<(Seat, u64)> = (0..12).map(|s| (s, 1_000)).collect();
        let member = Member::new(&heard);
        let facts = FirstFacts { start: 1_000, first_start: 500, ..member.facts() };
        let weigh = |list: &List| weigh_first(list, WAIT, WAIT, &holders(), &facts);
        let mut list = a_first_list(0, &(0..12).collect::<Vec<Seat>>());
        list.start = 500;
        assert_eq!(weigh(&list), Verdict::Endorse);
        list.start = 499;
        assert_eq!(weigh(&list), Verdict::Refuse("its start is before the draw's first attempt"));
    }

    #[test]
    fn a_second_list_leaves_out_a_dealer_with_an_upheld_complaint() {
        let first = a_first_list(0, &(0..12).collect::<Vec<Seat>>());
        let first_seats = seats_hash(&session(), &first, &holders());
        let round2: BTreeMap<Seat, Heard> =
            (0..12).map(|s| (s, Heard { at: 1_000, hashes: vec![round2_hash(s)] })).collect();
        // A complaint against seat 4 was upheld: it is out for the term.
        let out: BTreeSet<Seat> = [4].into();
        let incomplete = BTreeSet::new();
        let complaints = BTreeMap::new();
        let facts = SecondFacts {
            first: &first,
            first_seats,
            round2: &round2,
            out: &out,
            incomplete: &incomplete,
            complaints: &complaints,
            opened: 0,
            complaints_opened: 0,
            wait: WAIT,
        };
        let made = second_list(5, &facts);
        let dealers: Vec<Seat> = (0..12).filter(|s| *s != 4).collect();
        assert_eq!(made.seats.keys().copied().collect::<Vec<Seat>>(), dealers);
        assert_eq!((made.step, made.turn, made.first), (Step::Second, 5, first_seats));
        assert_eq!(weigh_second(&made, WAIT, &facts), Verdict::Endorse);

        let mut names_4 = made.clone();
        names_4.seats.insert(4, round2_hash(4));
        assert_eq!(weigh_second(&names_4, WAIT, &facts), Verdict::Refuse("it names a dealer out for the term"));
        let mut leaves_7 = made.clone();
        leaves_7.seats.remove(&7);
        assert_eq!(weigh_second(&leaves_7, WAIT, &facts), Verdict::Refuse(LEAVES_OUT));
        let mut stranger = made.clone();
        stranger.seats.insert(13, round2_hash(13));
        assert_eq!(weigh_second(&stranger, WAIT, &facts), Verdict::Refuse("it names a seat not on the first list"));
        let mut elsewhere = made.clone();
        elsewhere.first = [0x99; 32];
        assert_eq!(
            weigh_second(&elsewhere, WAIT, &facts),
            Verdict::Refuse("not a second list on the first list this node follows")
        );

        // A dealer whose round 2 lacks a piece is left out, and a list that
        // names it is refused.
        let incomplete: BTreeSet<Seat> = [6].into();
        let facts = SecondFacts { incomplete: &incomplete, ..facts };
        let made = second_list(5, &facts);
        assert!(!made.seats.contains_key(&6) && made.seats.contains_key(&7));
        assert_eq!(weigh_second(&made, WAIT, &facts), Verdict::Endorse);
        let mut names_6 = made.clone();
        names_6.seats.insert(6, round2_hash(6));
        assert_eq!(
            weigh_second(&names_6, WAIT, &facts),
            Verdict::Refuse("it names a dealer whose round 2 lacks a piece")
        );
        // Another version of a dealer's round 2 than the member holds: asked
        // for.
        let mut lacks = made.clone();
        lacks.seats.insert(3, [0x33; 32]);
        assert_eq!(weigh_second(&lacks, WAIT, &facts), Verdict::Lacks(vec![[0x33; 32]]));
        // Before its complaint wait ends, the member weighs no second list.
        let few: BTreeMap<Seat, Heard> = round2.iter().filter(|(s, _)| **s < 3).map(|(s, h)| (*s, h.clone())).collect();
        let facts = SecondFacts { round2: &few, ..facts };
        assert_eq!(weigh_second(&made, WAIT - 1, &facts), Verdict::Wait);
    }

    /// Why a member refuses a second list that leaves out an honest dealer.
    const LEAVES_OUT: &str = "it leaves out a dealer heard in the first quarter with no complaint open";

    /// Seats 1 to 5 cheat: five of 16, the most a committee of 16 bears at
    /// its threshold of 11. The honest holders endorse under seats 0, 6 to 11
    /// and 12, which holds 12 to 15: eleven seats, the threshold, with no
    /// cheat's endorsement.
    const CHEATS: [Seat; 5] = [1, 2, 3, 4, 5];
    const HONEST: [Seat; 8] = [0, 6, 7, 8, 9, 10, 11, 12];

    /// When the complaint wait of a [`Dealing`] ends: its turns begin, and it
    /// weighs second lists from then.
    const END: u64 = 2 * WAIT;

    /// What a node holds in the second-list tests: the first list of seats 0
    /// to 11, the round 2 of each from 1,000 ms unless `heard` gives another
    /// time, and the complaints it holds. Its round-2 wait began at 0 and its
    /// complaint wait at [`WAIT`].
    struct Dealing {
        first: List,
        round2: BTreeMap<Seat, Heard>,
        out: BTreeSet<Seat>,
        incomplete: BTreeSet<Seat>,
        complaints: BTreeMap<(Seat, Seat), Complained>,
    }

    impl Dealing {
        fn new(heard: &[(Seat, u64)]) -> Dealing {
            let mut round2: BTreeMap<Seat, Heard> =
                (0..12).map(|s| (s, Heard { at: 1_000, hashes: vec![round2_hash(s)] })).collect();
            for (s, ms) in heard {
                round2.insert(*s, Heard { at: *ms, hashes: vec![round2_hash(*s)] });
            }
            Dealing {
                first: a_first_list(0, &(0..12).collect::<Vec<Seat>>()),
                round2,
                out: BTreeSet::new(),
                incomplete: BTreeSet::new(),
                complaints: BTreeMap::new(),
            }
        }

        fn facts(&self) -> SecondFacts<'_> {
            SecondFacts {
                first: &self.first,
                first_seats: seats_hash(&session(), &self.first, &holders()),
                round2: &self.round2,
                out: &self.out,
                incomplete: &self.incomplete,
                complaints: &self.complaints,
                opened: 0,
                complaints_opened: WAIT,
                wait: WAIT,
            }
        }

        /// Seat 3, a cheat, complains against `dealer`, and the complaint
        /// reaches the node `after_ms` into its complaint wait; `fits` says
        /// whether the dealer's answer with a piece that fits has come.
        fn complain(&mut self, dealer: Seat, after_ms: u64, fits: bool) {
            self.complaints.insert((dealer, 3), Complained { at: WAIT + after_ms, fits });
        }
    }

    /// A second step from turn 5, whose lister is seat 5, a cheat, on the
    /// first list whose seats' digest is `first_seats`.
    fn second_turns(first_seats: B32) -> Turns {
        Turns::new(session(), Step::Second, first_seats, holders(), threshold_for(16), 5, WAIT).unwrap()
    }

    /// `list` reaches a node from its turn's lister. The cheats endorse it if
    /// `cheats` says so, and the honest holders if `verdict`, theirs, is to
    /// endorse it. Their partials pass.
    fn play(turns: &mut Turns, list: &List, cheats: bool, verdict: &Verdict) {
        let hash = list.hash(&session()).unwrap();
        assert_eq!(turns.take_list(&list_from(lister(list.turn, 16), list), 0), Taken::New);
        let mut seats: Vec<Seat> = if cheats { CHEATS.to_vec() } else { Vec::new() };
        if *verdict == Verdict::Endorse {
            seats.extend(HONEST);
        }
        for s in seats {
            assert_eq!(turns.take_endorsement(&endorsement(s, Step::Second, list.turn, hash)), Taken::New);
        }
        pass_partials(turns);
    }

    /// The held list's turn and dealers.
    fn held_dealers(turns: &Turns) -> Option<(u32, Vec<Seat>)> {
        turns.held().map(|(turn, _, list)| (turn, list.seats.keys().copied().collect()))
    }

    fn every_dealer() -> Vec<Seat> {
        (0..12).collect()
    }

    /// The cheat listing in turn 5 leaves out dealer 7, which every honest
    /// node heard early: the honest members refuse its list, the cheats'
    /// five seats don't hold it, and the next lister's list, which names
    /// dealer 7, holds.
    #[test]
    fn a_cheating_lister_alone_cannot_leave_out_an_honest_dealer() {
        let dealing = Dealing::new(&[]);
        let facts = dealing.facts();
        let mut turns = second_turns(facts.first_seats);
        let mut cheat = second_list(5, &facts);
        cheat.seats.remove(&7);
        let verdict = weigh_second(&cheat, END, &facts);
        assert_eq!(verdict, Verdict::Refuse(LEAVES_OUT));
        play(&mut turns, &cheat, true, &verdict);
        assert_eq!(turns.endorsing_seats(5, &cheat.hash(&session()).unwrap()), 5);
        assert_eq!(held_dealers(&turns), None);

        let honest = second_list(6, &facts);
        let verdict = weigh_second(&honest, END, &facts);
        assert_eq!(verdict, Verdict::Endorse);
        play(&mut turns, &honest, false, &verdict);
        assert_eq!(held_dealers(&turns), Some((6, every_dealer())));
    }

    /// The same, with seat 3, a cheat, complaining against dealer 7 early in
    /// the complaint wait, and dealer 7 answering with a piece that fits: the
    /// complaint lets the cheating lister leave dealer 7 out no more than
    /// before, and the honest lister names it.
    #[test]
    fn a_cheating_lister_with_a_colluding_complainer_cannot_leave_out_an_honest_dealer() {
        let mut dealing = Dealing::new(&[]);
        dealing.complain(7, 1_000, true);
        let facts = dealing.facts();
        let mut turns = second_turns(facts.first_seats);
        let mut cheat = second_list(5, &facts);
        cheat.seats.remove(&7);
        assert_eq!(weigh_second(&cheat, END - 1, &facts), Verdict::Wait, "not before the complaint wait ends");
        let verdict = weigh_second(&cheat, END, &facts);
        assert_eq!(verdict, Verdict::Refuse(LEAVES_OUT));
        play(&mut turns, &cheat, true, &verdict);
        assert_eq!(held_dealers(&turns), None);

        let honest = second_list(6, &facts);
        let verdict = weigh_second(&honest, END, &facts);
        assert_eq!(verdict, Verdict::Endorse);
        play(&mut turns, &honest, false, &verdict);
        assert_eq!(held_dealers(&turns), Some((6, every_dealer())));

        // Until the answer comes, a member waits on a list that names
        // dealer 7.
        let mut open = Dealing::new(&[]);
        open.complain(7, 1_000, false);
        assert_eq!(weigh_second(&honest, END, &open.facts()), Verdict::Wait);
    }

    /// The same, with the cheat's complaint against dealer 7 reaching the
    /// members at three quarters of the complaint wait, unanswered: a
    /// complaint that late never lets a dealer be left out.
    #[test]
    fn a_late_complaint_cannot_leave_out_an_honest_dealer() {
        let mut dealing = Dealing::new(&[]);
        dealing.complain(7, three_quarters(WAIT), false);
        let facts = dealing.facts();
        let mut turns = second_turns(facts.first_seats);
        let mut cheat = second_list(5, &facts);
        cheat.seats.remove(&7);
        let verdict = weigh_second(&cheat, END, &facts);
        assert_eq!(verdict, Verdict::Refuse(LEAVES_OUT));
        play(&mut turns, &cheat, true, &verdict);
        assert_eq!(held_dealers(&turns), None);

        let honest = second_list(6, &facts);
        let verdict = weigh_second(&honest, END, &facts);
        assert_eq!(verdict, Verdict::Endorse);
        play(&mut turns, &honest, false, &verdict);
        assert_eq!(held_dealers(&turns), Some((6, every_dealer())));
    }

    /// Dealer 4, a cheat, never answers seat 3's complaint against it. Wherever
    /// in the complaint wait the complaint comes, the honest lister's list at
    /// its first turn holds: it leaves dealer 4 out for a complaint from the
    /// first half, and names it for a later one, whose complainer then holds
    /// no piece from it. A list that names dealer 4 while a complaint from the
    /// first quarter is open waits, to the step's end.
    #[test]
    fn an_unanswered_complaint_never_stalls_the_lists() {
        for (after, named) in [
            (1_000, false),
            (quarter(WAIT) + 1, false),
            (half(WAIT) - 1, false),
            (half(WAIT), true),
            (three_quarters(WAIT) - 1, true),
            (three_quarters(WAIT), true),
        ] {
            let mut dealing = Dealing::new(&[]);
            dealing.complain(4, after, false);
            let facts = dealing.facts();
            let honest = second_list(6, &facts);
            assert_eq!(honest.seats.contains_key(&4), named, "a complaint {after} ms into the wait");
            let verdict = weigh_second(&honest, END, &facts);
            assert_eq!(verdict, Verdict::Endorse, "a complaint {after} ms into the wait");
            let mut turns = second_turns(facts.first_seats);
            play(&mut turns, &honest, false, &verdict);
            assert_eq!(held_dealers(&turns).map(|(turn, _)| turn), Some(6), "a complaint {after} ms into the wait");
        }
        let mut dealing = Dealing::new(&[]);
        dealing.complain(4, 1_000, false);
        let names_4 = second_list(5, &Dealing::new(&[]).facts());
        assert_eq!(weigh_second(&names_4, u64::MAX, &dealing.facts()), Verdict::Wait);
    }

    /// The same with the complaint reaching the members up to just under a
    /// quarter wait before or after it reaches the lister, as honest clocks
    /// and the network may have it, near each mark of the complaint wait.
    /// The lister leaves dealer 4 out for a complaint before its half mark;
    /// the members then hold it from before their three-quarter mark, so
    /// they let it be left out. The lister names dealer 4 for a complaint
    /// from its half mark on; the members then hold it from after their
    /// quarter mark, so they don't wait on it. Either way the honest list
    /// at its first turn holds.
    #[test]
    fn an_unanswered_complaint_never_stalls_the_lists_whatever_the_skew() {
        let (q, h, three_q) = (quarter(WAIT), half(WAIT), three_quarters(WAIT));
        let near = |mark: u64| [mark - 1, mark, mark + 1];
        let mut lister_at = vec![0, 1_000, WAIT - 1];
        lister_at.extend(near(q).into_iter().chain(near(h)).chain(near(three_q)));
        let quarter = i64::try_from(q).unwrap();
        for after in lister_at {
            for skew in [1 - quarter, -1, 0, 1, quarter - 1] {
                let case = format!("a complaint {after} ms into the lister's wait, {skew} ms later at the members");
                let mut lister_view = Dealing::new(&[]);
                lister_view.complain(4, after, false);
                let mut members = Dealing::new(&[]);
                let at_members = (WAIT + after).checked_add_signed(skew).unwrap();
                members.complaints.insert((4, 3), Complained { at: at_members, fits: false });
                let honest = second_list(6, &lister_view.facts());
                assert_eq!(honest.seats.contains_key(&4), after >= h, "{case}");
                let verdict = weigh_second(&honest, END, &members.facts());
                assert_eq!(verdict, Verdict::Endorse, "{case}");
                let mut turns = second_turns(members.facts().first_seats);
                play(&mut turns, &honest, false, &verdict);
                assert_eq!(held_dealers(&turns).map(|(turn, _)| turn), Some(6), "{case}");
            }
        }
    }

    /// Dealer 7's round 2 reaches the members just after their first quarter
    /// and the lister just before its half mark: the list names dealer 7 and
    /// holds. When it reaches the lister only after its half mark and the
    /// members within their first quarter, that list leaves dealer 7 out and
    /// fails, and the next lister's, which heard it in time, names it and
    /// holds. A split at the marks costs a turn, not an attempt.
    #[test]
    fn a_view_split_at_the_marks_costs_at_most_a_turn() {
        let members = Dealing::new(&[(7, quarter(WAIT) + 1)]);
        let lister_view = Dealing::new(&[(7, half(WAIT) - 1)]);
        let mut turns = second_turns(members.facts().first_seats);
        let list = second_list(6, &lister_view.facts());
        assert!(list.seats.contains_key(&7));
        let verdict = weigh_second(&list, END, &members.facts());
        assert_eq!(verdict, Verdict::Endorse);
        play(&mut turns, &list, false, &verdict);
        assert_eq!(held_dealers(&turns), Some((6, every_dealer())));

        let members = Dealing::new(&[(7, quarter(WAIT) - 1)]);
        let lister_view = Dealing::new(&[(7, half(WAIT) + 1)]);
        let mut turns = second_turns(members.facts().first_seats);
        let list = second_list(6, &lister_view.facts());
        assert!(!list.seats.contains_key(&7));
        let verdict = weigh_second(&list, END, &members.facts());
        assert_eq!(verdict, Verdict::Refuse(LEAVES_OUT));
        play(&mut turns, &list, false, &verdict);
        assert_eq!(held_dealers(&turns), None);
        let next = second_list(7, &members.facts());
        let verdict = weigh_second(&next, END, &members.facts());
        assert_eq!(verdict, Verdict::Endorse);
        play(&mut turns, &next, false, &verdict);
        assert_eq!(held_dealers(&turns), Some((7, every_dealer())));
    }

    /// A holder endorses once for all its seats, under its lowest. Its
    /// endorsement of another list in the same turn is a repeat that makes
    /// its endorsement count for neither list, and proves nothing: nobody is
    /// put out, and nothing is given back. Another step's endorsement, and
    /// one of a turn outside the step's, are dropped.
    #[test]
    fn a_holders_two_endorsements_in_a_turn_count_for_neither_and_prove_nothing() {
        let list = a_first_list(0, &(0..12).collect::<Vec<Seat>>());
        let hash = list.hash(&session()).unwrap();
        let mut turns = first_turns(0);
        assert_eq!(turns.take_list(&list_from(0, &list), 0), Taken::New);
        assert_eq!(turns.take_list(&list_from(0, &list), 0), Taken::Repeat);
        // Seats 12 to 15 have one holder: it endorses under seat 12, for
        // four seats.
        assert_eq!(
            turns.take_endorsement(&endorsement(13, Step::First, 0, hash)),
            Taken::Dropped("an endorsement not sent under its holder's lowest seat")
        );
        assert_eq!(turns.take_endorsement(&endorsement(12, Step::First, 0, hash)), Taken::New);
        assert_eq!(turns.take_endorsement(&endorsement(12, Step::First, 0, hash)), Taken::Repeat);
        pass_partials(&mut turns);
        assert_eq!(turns.endorsing_seats(0, &hash), 4);
        for s in 0..7 {
            assert_eq!(turns.take_endorsement(&endorsement(s, Step::First, 0, hash)), Taken::New);
        }
        pass_partials(&mut turns);
        assert_eq!(turns.endorsing_seats(0, &hash), 11);
        assert!(turns.held().is_some());

        // The same holder endorsing another list in the turn: a repeat, and
        // its endorsement counts for neither list from then on.
        assert_eq!(turns.take_endorsement(&endorsement(12, Step::First, 0, [0x44; 32])), Taken::Repeat);
        assert_eq!(turns.take_endorsement(&endorsement(12, Step::First, 0, hash)), Taken::Repeat);
        assert_eq!((turns.endorsing_seats(0, &hash), turns.kept_seats(0, &[0x44; 32])), (7, 0));
        assert!(turns.held().is_none());
        assert!(turns.sent_by(&[[200; 32]]).is_empty(), "nothing of the holder's to send again");

        assert_eq!(
            turns.take_endorsement(&endorsement(8, Step::Second, 0, hash)),
            Taken::Dropped("an endorsement of another step")
        );
        assert_eq!(
            turns.take_endorsement(&endorsement(8, Step::First, max_turns(16), hash)),
            Taken::Dropped("an endorsement outside the step's turns")
        );
    }

    /// An endorsement counts only once its partial passes its check
    /// ([`Turns::check_partials`]). Taken, it counts for no list, and a
    /// node asks for the list by it ([`Turns::wanted`]); with the list not
    /// here, nothing is checked. Another partial of the same holder for
    /// the same list while the first waits is a repeat, and the first is
    /// kept. Once the list comes, one that fails is dropped, counting for
    /// nothing, and the holder's good one counts when it comes again; one
    /// that passed isn't checked again.
    #[test]
    fn a_partial_counts_only_once_checked_and_a_failed_one_makes_room() {
        let list = a_first_list(0, &(0..12).collect::<Vec<Seat>>());
        let hash = list.hash(&session()).unwrap();
        let with = |seat: Seat, partial: u8| {
            let body = Endorsement { step: Step::First, turn: 0, list: hash, partial: [partial; 96] };
            envelope(Kind::Endorse, seat, body.encode())
        };
        let mut turns = first_turns(0);
        assert_eq!(turns.take_endorsement(&with(0, 9)), Taken::New);
        for s in 1..11 {
            assert_eq!(turns.take_endorsement(&with(s, 5)), Taken::New);
        }
        assert_eq!(turns.take_endorsement(&with(0, 5)), Taken::Repeat, "the first is kept");
        pass_partials(&mut turns);
        assert_eq!((turns.endorsing_seats(0, &hash), turns.kept_seats(0, &hash)), (0, 11));
        assert!(turns.held().is_none());
        assert_eq!(turns.wanted(), vec![hash]);

        // The list comes: seat 0's holder's partial fails, the others pass.
        assert_eq!(turns.take_list(&list_from(0, &list), 0), Taken::New);
        let mut checked = Vec::new();
        turns.check_partials(|l, holder, partial| {
            checked.push(*holder);
            l.turn == 0 && *partial == [5; 96]
        });
        assert_eq!(checked.len(), 11);
        assert_eq!((turns.endorsing_seats(0, &hash), turns.kept_seats(0, &hash)), (10, 10));
        assert!(turns.held().is_none());
        turns.check_partials(|_, _, _| false);
        assert_eq!(turns.endorsing_seats(0, &hash), 10, "checked once");

        // The holder's good partial is taken again, and counts.
        assert_eq!(turns.take_endorsement(&with(0, 5)), Taken::New);
        pass_partials(&mut turns);
        assert_eq!(turns.endorsing_seats(0, &hash), 11);
        assert_eq!(turns.held().map(|(t, h, _)| (t, h)), Some((0, hash)));
    }

    /// A turn none of whose endorsements went out, cleared with
    /// [`Turns::unendorse`], is endorsed again at the next call, its list
    /// weighed again; clearing another turn changes nothing.
    #[test]
    fn unendorse_lets_the_turn_endorse_again() {
        let endorse_all = |_: &List, _: u64| Verdict::Endorse;
        let mut turns = first_turns(0);
        assert_eq!(turns.take_list(&list_from(0, &a_first_list(0, &[0, 1])), 0), Taken::New);
        assert_eq!((turns.list_in(0).map(|l| l.turn), turns.list_in(1)), (Some(0), None));
        let first = turns.endorse(0, endorse_all);
        assert_eq!(first.endorse.len(), 1);
        assert_eq!(turns.endorse(0, endorse_all), Endorsing::default(), "once a turn");
        turns.unendorse(1);
        assert_eq!(turns.endorse(0, endorse_all), Endorsing::default());
        turns.unendorse(0);
        assert_eq!(turns.endorse(0, endorse_all), first);
    }

    #[test]
    fn two_lists_from_one_lister_in_a_turn_void_it() {
        let list = a_first_list(0, &(0..12).collect::<Vec<Seat>>());
        let other = a_first_list(0, &(0..13).collect::<Vec<Seat>>());
        let hash = list.hash(&session()).unwrap();
        let mut turns = first_turns(0);
        let first = list_from(0, &list);
        assert_eq!(turns.take_list(&first, 0), Taken::New);
        endorse_by_eleven(&mut turns, Step::First, 0, hash);
        assert!(turns.held().is_some());
        let second = list_from(0, &other);
        assert_eq!(turns.take_list(&second, 0), Taken::TwoVersions(Box::new(first.clone())));
        assert!(turns.held().is_none(), "a void turn holds no list");
        assert_eq!(turns.take_list(&list_from(0, &list), 0), Taken::Repeat);
        assert!(turns.wanted().is_empty(), "nothing is asked for in a void turn");
        assert!(turns.envelope_of(&hash).is_none());
        // The pair is proof that the lister cheated; seat 0's list of turn 16,
        // a round of turns later, beside it is not.
        let key = MessageKey::from_seed(&[9; 32]).public();
        assert!(is_equivocation(&first, &second, &key));
        assert!(!is_equivocation(&first, &list_from(0, &a_first_list(16, &[0])), &key));
    }

    /// Turn 0's list hasn't reached the node, though seats holding the
    /// threshold endorse it; turn 1's list has six endorsing seats and turn
    /// 2's the threshold. Turn 2's list holds, but isn't final while turns 0
    /// and 1 are open ([`Turns::settled`]). A turn after the node first saw
    /// it hold, on the chain's time, they close ([`Turns::close`]): turn 0's
    /// list, when it comes, and turn 1's held-back endorsements count for
    /// nothing, and nothing is asked for there. The turn that holds and the
    /// later ones stay open. Should turn 2's list stop holding, the closed
    /// turns stay closed: the node lists, endorses and asks for nothing in
    /// them.
    #[test]
    fn the_turns_before_the_held_list_close_a_turn_after_it_holds() {
        let seats: Vec<Seat> = (0..12).collect();
        let [unseen, early, later, next] = [0, 1, 2, 3].map(|turn| a_first_list(turn, &seats));
        let hash = |list: &List| list.hash(&session()).unwrap();
        let mut turns = first_turns(0);
        for list in [&early, &later] {
            assert_eq!(turns.take_list(&list_from(lister(list.turn, 16), list), 0), Taken::New);
        }
        endorse_by_eleven(&mut turns, Step::First, 0, hash(&unseen));
        for s in 0..6 {
            assert_eq!(turns.take_endorsement(&endorsement(s, Step::First, 1, hash(&early))), Taken::New);
        }
        pass_partials(&mut turns);
        turns.close(1_000);
        assert!(turns.held().is_none() && !turns.settled());
        endorse_by_eleven(&mut turns, Step::First, 2, hash(&later));
        assert_eq!(turns.held().map(|(t, _, _)| t), Some(2));
        assert_eq!(turns.wanted(), vec![hash(&unseen)]);
        turns.close(5_000);
        turns.close(5_000 + turn_len(WAIT) - 1);
        assert!(!turns.settled(), "turns 0 and 1 are open");
        turns.close(5_000 + turn_len(WAIT));
        assert!(turns.settled());
        assert!(turns.wanted().is_empty(), "turn 0 is closed");
        assert_eq!(turns.take_list(&list_from(0, &unseen), 0), Taken::Dropped("a list of a closed turn"));
        for s in 6..11 {
            let e = endorsement(s, Step::First, 1, hash(&early));
            assert_eq!(turns.take_endorsement(&e), Taken::Dropped("an endorsement of a closed turn"));
        }
        assert_eq!(turns.endorsing_seats(1, &hash(&early)), 6);
        assert_eq!(turns.held().map(|(t, _, _)| t), Some(2));
        assert_eq!(turns.take_endorsement(&endorsement(11, Step::First, 2, hash(&later))), Taken::New);
        assert_eq!(turns.take_list(&list_from(3, &next), 0), Taken::New);

        // Turn 2's lister signs a second list: turn 2 is void, and no list
        // holds.
        let mut second = later.clone();
        second.start = 1;
        assert!(matches!(turns.take_list(&list_from(2, &second), 0), Taken::TwoVersions(_)));
        assert!(turns.held().is_none() && !turns.settled());
        turns.begin(0);
        assert_eq!(turns.my_turn(0, &[0]), None, "turn 0 is closed");
        let endorsing = turns.endorse(3 * turn_len(WAIT), |_, _| Verdict::Endorse);
        let endorsed: Vec<u32> = endorsing.endorse.iter().map(|e| e.turn).collect();
        assert_eq!(endorsed, [3], "turn 1 is closed and turn 2 void");
        assert!(turns.wanted().is_empty());
    }

    /// The close's clock starts again when the turn whose list holds
    /// changes: turn 2's list holds at 5,000 on the chain's time, and
    /// held-back endorsements make turn 1's hold at 10,000, so turn 0
    /// closes a turn after 10,000, not after 5,000. A turn whose lister
    /// sent two lists needs no close: no list of it can ever hold.
    #[test]
    fn the_close_waits_a_turn_from_each_list_that_comes_to_hold() {
        let seats: Vec<Seat> = (0..12).collect();
        let [unseen, early, later] = [0, 1, 2].map(|turn| a_first_list(turn, &seats));
        let hash = |list: &List| list.hash(&session()).unwrap();
        let mut turns = first_turns(0);
        for list in [&early, &later] {
            assert_eq!(turns.take_list(&list_from(lister(list.turn, 16), list), 0), Taken::New);
        }
        endorse_by_eleven(&mut turns, Step::First, 2, hash(&later));
        turns.close(5_000);
        endorse_by_eleven(&mut turns, Step::First, 1, hash(&early));
        assert_eq!(turns.held().map(|(t, _, _)| t), Some(1));
        turns.close(10_000);
        turns.close(5_000 + turn_len(WAIT));
        assert!(!turns.settled(), "turn 0 closes a turn after turn 1's list came to hold");
        turns.close(10_000 + turn_len(WAIT));
        assert!(turns.settled());

        let mut void = first_turns(0);
        let mut other = unseen.clone();
        other.start = 1;
        assert_eq!(void.take_list(&list_from(0, &unseen), 0), Taken::New);
        assert!(matches!(void.take_list(&list_from(0, &other), 0), Taken::TwoVersions(_)));
        assert_eq!(void.take_list(&list_from(1, &early), 0), Taken::New);
        endorse_by_eleven(&mut void, Step::First, 1, hash(&early));
        assert_eq!(void.held().map(|(t, _, _)| t), Some(1));
        assert!(void.settled(), "turn 0 is void, and turn 1's list is final with no close");
    }

    /// One node whose turns began long ago takes the messages as they come;
    /// another, whose turns haven't begun, takes the endorsements first and
    /// asks for the list they name. Both follow the same list.
    #[test]
    fn the_held_list_does_not_depend_on_the_clock_or_the_order() {
        let list = a_first_list(2, &(0..12).collect::<Vec<Seat>>());
        let hash = list.hash(&session()).unwrap();
        let mut messages = vec![list_from(2, &list)];
        messages.extend((0..11).map(|s| endorsement(s, Step::First, 2, hash)));

        let mut ahead = first_turns(0);
        ahead.begin(0);
        for e in &messages {
            take(&mut ahead, e, 1_000_000);
        }
        let mut behind = first_turns(0);
        for e in messages.iter().rev().filter(|e| e.kind == Kind::Endorse) {
            take(&mut behind, e, 5);
        }
        assert!(behind.held().is_none());
        assert_eq!(behind.wanted(), vec![hash]);
        assert_eq!(take(&mut behind, &messages[0], 5), Taken::New);
        assert!(behind.wanted().is_empty());

        let held = |t: &Turns| t.held().map(|(turn, h, l)| (turn, h, l.clone()));
        assert_eq!(held(&ahead), Some((2, hash, list.clone())));
        assert_eq!(held(&ahead), held(&behind));
        assert!(!ahead.ran_out(1_000_000));
        assert_eq!(ahead.envelope_of(&hash), Some(&messages[0]));
    }

    #[test]
    fn a_step_keeps_only_its_turns_and_runs_out_after_them() {
        let mut turns = first_turns(10);
        let end = 10 + max_turns(16);
        assert_eq!(turns.end_turn(), end);
        for turn in [9, end] {
            let list = a_first_list(turn, &[0]);
            assert_eq!(
                turns.take_list(&list_from(lister(turn, 16), &list), 0),
                Taken::Dropped("a list outside the step's turns")
            );
        }
        let last = a_first_list(end - 1, &[0]);
        assert_eq!(turns.take_list(&list_from(lister(end - 1, 16), &last), 0), Taken::New);

        // No turn before this node's turns begin; past the last with no
        // list held, the step has run out.
        assert_eq!(turns.turn_now(0), None);
        assert!(!turns.ran_out(u64::MAX));
        turns.begin(100);
        let last_ends = 100 + u64::from(max_turns(16)) * turn_len(WAIT);
        assert!(!turns.ran_out(last_ends - 1));
        assert!(turns.ran_out(last_ends));
        assert_eq!(turns.my_turn(last_ends, &(0..16).collect::<Vec<Seat>>()), None);

        // A second step follows one first list, and a first step none.
        assert!(Turns::new(session(), Step::Second, [0; 32], holders(), 11, 0, WAIT).is_err());
        assert!(Turns::new(session(), Step::First, [5; 32], holders(), 11, 0, WAIT).is_err());
        assert!(Turns::new(session(), Step::First, [0; 32], holders(), 17, 0, WAIT).is_err());
        assert!(Turns::new(session(), Step::First, [0; 32], Vec::new(), 1, 0, WAIT).is_err());
        let mut second = Turns::new(session(), Step::Second, [5; 32], holders(), 11, 3, WAIT).unwrap();
        let mut on = List {
            step: Step::Second,
            turn: 3,
            start: 0,
            first: [6; 32],
            seats: [(0, round2_hash(0))].into(),
            records: BTreeMap::new(),
        };
        assert_eq!(second.take_list(&list_from(3, &on), 0), Taken::Dropped("a list of another step or first list"));
        on.first = [5; 32];
        assert_eq!(second.take_list(&list_from(3, &on), 0), Taken::New);
        let mut later = session();
        later.attempt = 1;
        let elsewhere = Envelope::new(later, Kind::List, 3, on.encode().unwrap(), &MessageKey::from_seed(&[9; 32]));
        assert_eq!(second.take_list(&elsewhere.unwrap(), 0), Taken::Dropped("not a list of this attempt"));
    }

    #[test]
    fn a_member_endorses_once_a_turn_up_to_its_own_and_none_once_a_list_holds() {
        let first = a_first_list(0, &[0, 1]);
        let second = a_first_list(1, &[0, 1, 2]);
        let endorse_all = |_: &List, _: u64| Verdict::Endorse;
        let mut turns = first_turns(0);
        assert_eq!(turns.take_list(&list_from(0, &first), 0), Taken::New);
        assert_eq!(turns.take_list(&list_from(1, &second), 0), Taken::New);
        // Before its turns begin, the first turn's list only, and once.
        let e = turns.endorse(0, endorse_all);
        assert_eq!(e.endorse.iter().map(|x| x.turn).collect::<Vec<u32>>(), vec![0]);
        assert!(turns.endorse(0, endorse_all).endorse.is_empty(), "once a turn");
        turns.begin(0);
        let e = turns.endorse(turn_len(WAIT), endorse_all);
        let hash = second.hash(&session()).unwrap();
        assert_eq!(e.endorse, vec![Endorsement { step: Step::First, turn: 1, list: hash, partial: [0; 96] }]);

        // What a list lacks is asked for; a refusal is said once, with why,
        // and the list isn't weighed again.
        let mut turns = first_turns(0);
        assert_eq!(turns.take_list(&list_from(0, &first), 0), Taken::New);
        let e = turns.endorse(0, |_, _| Verdict::Lacks(vec![[7; 32]]));
        assert_eq!((e.lacks, e.endorse.len()), (vec![[7; 32]], 0));
        let e = turns.endorse(0, |_, _| Verdict::Refuse("why"));
        assert_eq!(e.refused, vec![(0, "why")]);
        assert_eq!(turns.endorse(0, endorse_all), Endorsing::default());

        // Once a list holds, nothing more is endorsed.
        let mut turns = first_turns(0);
        assert_eq!(turns.take_list(&list_from(0, &first), 0), Taken::New);
        endorse_by_eleven(&mut turns, Step::First, 0, first.hash(&session()).unwrap());
        assert_eq!(turns.endorse(0, endorse_all), Endorsing::default());
    }

    /// A chain of 30,000-ms slots from 0, whose next step starts 96 slots
    /// on: the floor reads only where each slot starts.
    struct Slots30;

    impl ChainClock for Slots30 {
        fn next(&self, slot: u64) -> u64 {
            slot.saturating_add(96)
        }

        fn start_ms(&self, slot: u64) -> u64 {
            slot.saturating_mul(30_000)
        }
    }

    /// Two nodes either side of a step of the floor's schedule by their own
    /// slots read the floor in force at the first list's start A. The
    /// schedule's hours are hours of the chain's time: its second step, at
    /// hour 24, comes 2,880 slots of 30 seconds after the schedule's start,
    /// here slot 5's. A start whose time is past u64 reads the floor 0,
    /// which fixes no attempt.
    #[test]
    fn the_floor_is_the_one_in_force_at_the_first_lists_start() {
        let hour_24 = SCHEDULE.ms(24, SCHEDULE.wait_ms);
        assert_eq!(hour_24, 24 * 3_600_000);
        let (seats, threshold) = (16, threshold_for(16));
        let (began_ms, step) = (5 * 30_000, 5 + 2_880);
        let mut list = a_first_list(0, &[0]);
        list.start = step - 1;
        assert_eq!(floor_at_start(&list, &Slots30, began_ms, seats, threshold), 16);
        let past = SCHEDULE.floor_at(hour_24 + 1_000, seats, threshold, SCHEDULE.wait_ms);
        assert_eq!(past, 15, "a node's own moment past the step");
        list.start = step;
        assert_eq!(floor_at_start(&list, &Slots30, began_ms, seats, threshold), 15);
        list.start = 0;
        assert_eq!(floor_at_start(&list, &Slots30, began_ms, seats, threshold), 16, "a start before the schedule's");
        list.start = u64::MAX / 30_000 + 1;
        assert_eq!(floor_at_start(&list, &Slots30, began_ms, seats, threshold), 0, "a start with no time");
    }

    /// Turn 6's first list holds, starting at hour 24 of the floor's
    /// schedule, and the node deals round 2 under it at the floor of 15.
    /// Then turn 5's list, with the same seats, messages and records and a
    /// start a slot earlier, comes to hold: what was dealt stands, and the
    /// floor is the one at turn 5's start, 16, not turn 6's. A list that
    /// leaves out a seat of the one dealt under keeps nothing: that seat sits
    /// out.
    #[test]
    fn after_an_overtake_that_keeps_round_2_the_floor_is_read_at_the_held_lists_start() {
        let step = 2_880;
        let seats: Vec<Seat> = (0..16).collect();
        let started = DkgParams {
            session: session(),
            roster_day: 1,
            seat_table: [4; 32],
            first_list: [0; 32],
            seats: 16,
            participants: seats.clone(),
            threshold: threshold_for(16),
            floor: 16,
        };
        let mut acted = a_first_list(6, &seats);
        acted.start = step;
        let mut held = a_first_list(5, &seats);
        held.start = step - 1;
        let dealt = listed_params(&started, &acted, &holders(), &Slots30, 0);
        assert_eq!((dealt.participants.clone(), dealt.floor), (seats.clone(), 15));
        assert_eq!(dealt.first_list, seats_hash(&session(), &acted, &holders()));
        assert!(dealt.check().is_ok());

        let kept = kept_params(&dealt, &acted, &held, &holders(), &Slots30, 0).unwrap();
        assert_eq!(kept.floor, 16, "the floor at the held list's start");
        assert_eq!(kept, DkgParams { floor: 16, ..dealt.clone() }, "what was dealt stands");
        assert_eq!(kept, listed_params(&started, &held, &holders(), &Slots30, 0));
        assert!(kept.check().is_ok());

        let mut short = held.clone();
        short.seats.remove(&15);
        assert_eq!(kept_params(&dealt, &acted, &short, &holders(), &Slots30, 0), Err(vec![15]));
    }

    #[test]
    fn asks_and_answers_are_paced() {
        let mut pace = Pace::new(1_000, 2);
        let (a, b, c) = ([1; 32], [2; 32], [3; 32]);
        assert!(pace.may(&a, 0));
        assert!(!pace.may(&a, 999));
        assert!(pace.may(&a, 1_000));
        assert!(pace.may(&b, 100));
        assert!(!pace.may(&c, 200), "two hashes remembered, both recent: refused");
        assert!(pace.may(&c, 1_100), "b's time is past: it is forgotten");
        assert!(!pace.may(&c, 1_200));
    }

    /// `listDigest` is the spec's two CHAMPION_LIST reference vectors, 16
    /// and 128 seats, computed apart from this crate (Python's Keccak-256),
    /// and its tag is the one they were made under. `endorsers` and
    /// `signature` don't move it; every other field does, the two bitmaps'
    /// places included, and the network binds it.
    #[test]
    fn the_list_digest_is_the_reference_vectors() {
        let h = |s: &str| chain_tx::hash::unhex(s).unwrap();
        let h32 = |s: &str| chain_tx::hash::unhex32(s).unwrap();
        assert_eq!(
            chain_tx::hash::tag(CHAMPION_LIST_TAG),
            h32("51cf5690abae0e832e0db422977f53dfd4288d137c272c36e7a3b827e2fe261c")
        );
        let nid = h32("6529652965296529652965296529652965296529652965296529652965296529");
        let cases = [
            ("eff7", "0002", "f71d", "730f7146fb8b44b58b87250537f18e9b46cde707c72f445de4cba06892a963b0"),
            (
                "fff9ffe3fffffffffcffffffffffffff",
                "80000000000004000000000000",
                "7fffcffffffffbfffffffffb0f",
                "568c401720a314b69107e02064b0d0759bcaa7d53e54f2a2b4ac289bbfefc4c3",
            ),
        ];
        for (seats, out, endorsers, digest) in cases {
            let body = ListBody {
                champion: [0x11; 32],
                term: 2,
                seat_table: [0x22; 32],
                attempt: 1,
                step: Step::First,
                turn: 3,
                digest: [0x33; 32],
                mark: 0,
                seats: h(seats),
                out: h(out),
                endorsers: h(endorsers),
                signature: [0xaa; 96],
            };
            let d = list_digest(&nid, &body);
            assert_eq!(d, h32(digest));
            let unsigned = ListBody { endorsers: Vec::new(), signature: [0; 96], ..body.clone() };
            assert_eq!(list_digest(&nid, &unsigned), d);

            let mut more = body.seats.clone();
            more.push(0x01);
            for other in [
                ListBody { champion: [0x12; 32], ..body.clone() },
                ListBody { term: 3, ..body.clone() },
                ListBody { seat_table: [0x23; 32], ..body.clone() },
                ListBody { attempt: 2, ..body.clone() },
                ListBody { step: Step::Second, ..body.clone() },
                ListBody { turn: 4, ..body.clone() },
                ListBody { digest: [0x34; 32], ..body.clone() },
                ListBody { mark: 1, ..body.clone() },
                ListBody { seats: more.clone(), ..body.clone() },
                ListBody { out: more.clone(), ..body.clone() },
                ListBody { seats: body.out.clone(), out: body.seats.clone(), ..body.clone() },
            ] {
                assert_ne!(list_digest(&nid, &other), d, "{other:?}");
            }
            assert_ne!(list_digest(&[0x65; 32], &body), d);
        }
    }

    /// A turn takes at most 360 bytes in memory on a 64-bit target, as the
    /// count of what a node holds takes it
    /// ([`crate::service::largest_held`]).
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn a_turn_takes_at_most_360_bytes() {
        let size = std::mem::size_of::<Turn>();
        assert!(size <= 360, "{size}");
    }

    /// Both formats put eight bytes after the step and turn. A member must
    /// check the time even when the other member's bytes decode.
    #[test]
    fn devnet_first_lists_in_slots_and_milliseconds_do_not_mix() {
        let member = Member::new(&(0..16).map(|s| (s, 0)).collect::<Vec<_>>());
        let slot = 24_002;
        let start_ms = 1_700_000_000_000u64 + slot * 30_000;
        let facts = FirstFacts { first_start: slot, start: slot, ..member.facts() };
        let current = first_list(0, &holders(), &facts);
        let wire = current.encode().unwrap();
        assert_eq!(&wire[5..13], &slot.to_be_bytes());
        let mut old_wire = wire.clone();
        old_wire[5..13].copy_from_slice(&start_ms.to_be_bytes());
        let old = List::decode(&old_wire, 16).unwrap();
        assert_eq!(old.start, start_ms);
        // The millisecond reader produced both hashes for these same
        // sixteen synthetic seats. It endorsed only the first list.
        assert_eq!(
            old.hash(&session()).unwrap(),
            [
                0xec, 0xfe, 0x4e, 0xdb, 0x70, 0x9b, 0x95, 0x71, 0x5a, 0x65, 0xb1, 0x21, 0x58, 0x58, 0x38, 0x89, 0x61,
                0xe9, 0x7a, 0xf6, 0xf4, 0xe0, 0x27, 0xc5, 0xe2, 0x30, 0x91, 0x24, 0xfd, 0x5d, 0x03, 0x31
            ]
        );
        assert_eq!(
            current.hash(&session()).unwrap(),
            [
                0x93, 0xff, 0x6c, 0x90, 0x30, 0xfd, 0x87, 0x02, 0x7d, 0x48, 0xc8, 0xec, 0x6f, 0xe5, 0xb5, 0xbf, 0x7b,
                0xc3, 0x51, 0x44, 0x69, 0x24, 0x95, 0x0f, 0x6c, 0x64, 0xcd, 0xb4, 0xe0, 0x00, 0xaf, 0x4f
            ]
        );

        // The earlier reader at normal speed allowed a sixth of a
        // 30-minute wait after the start, never before the draw.
        let old_accepts = |bytes: &[u8]| {
            let start = u64::from_be_bytes(bytes[5..13].try_into().unwrap());
            (start_ms..=start_ms + 300_000).contains(&start)
        };
        assert!(old_accepts(&old_wire));
        assert!(!old_accepts(&wire));
        let weigh = |bytes| weigh_first(&List::decode(bytes, 16).unwrap(), WAIT, WAIT, &holders(), &facts);
        assert_eq!(weigh(&wire), Verdict::Endorse);
        assert_eq!(weigh(&old_wire), Verdict::Refuse("its start is far from this node's"));

        // A holder's old endorsement ended after the hash. A new reader
        // needs a partial too, even for the list it would endorse.
        let e = Endorsement { step: Step::First, turn: 0, list: current.hash(&session()).unwrap(), partial: [1; 96] };
        let bytes = e.encode();
        assert!(Endorsement::decode(&bytes[..37]).is_err());
        assert_eq!(Endorsement::decode(&bytes).unwrap(), e);
    }
}
