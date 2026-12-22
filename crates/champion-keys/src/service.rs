//! A validator's signing service: every seat it holds in one champion's
//! committee, driven by the messages it receives and what its node reads of
//! the chain. Pure, as the rest of the crate: the node carries the messages
//! on one gossip topic, hands each one to [`Service::on_message`], calls
//! [`Service::step`] with a [`Reading`] of the chain a few times a second,
//! and publishes, logs and keeps what the step returns ([`Out`]). The
//! service files what it publishes itself, as a peer's message is filed,
//! so the node hands it none of its own messages back; one that comes back
//! all the same is a repeat, and dropped. What it publishes before its
//! node's record is checked is dropped, not held: a record that never
//! checks would keep it for ever, and peers count the node's seats out
//! of an attempt its record missed.
//!
//! What travels on the topic:
//! - a holder's [`Record`]: the service's message key and encryption key, for
//!   one of the node's validator keys, signed by that validator key (BLS,
//!   under the signature DST with the record's own tag, as the node's other
//!   statements are, so it never verifies as a vote: the node signs and
//!   checks, through the closures [`Service::new`] takes). A record goes
//!   out only once the node has written it to disk with the two keys it
//!   names ([`SaveRecord`]), so a node that restarts reads those keys back
//!   and sends the same record again, never another. A record with the
//!   digest of one held is a repeat, whatever its bytes. Two records of one
//!   validator key with different digests, both signed and both with
//!   usable keys, are proof that its holder cheated: every node that holds
//!   both keeps the pair, one pair per key ([`Service::two_records`]),
//!   passes it on, and puts every seat of that holder out for the term;
//! - the runner's [`Proposal`]: the unsigned transaction it asks the
//!   committee to sign, signed with the runner's message key;
//! - every [`Envelope`] of key creation and signing.
//!
//! What a peer can make a node keep is bounded, and junk takes no place an
//! honest message needs, but for one trade, on records:
//! - before the seat table is fixed, records wait, the first and the
//!   newest of each key id, so junk must come both before and after a
//!   holder's record to keep it out; once the table is fixed, a seat
//!   holder's or the runner's record is checked (those that waited for
//!   the table at its step, the rest as they come) and any other
//!   is dropped;
//! - the trade: a key id's record checks are bounded, four that fail a
//!   wait as records come and two more at one step ([`FAILED_PER_WAIT`]),
//!   and past them its records wait, again the first and the newest. So a
//!   peer that sends junk records under a holder's key id, four or more
//!   early in each wait and more after each copy of the holder's record
//!   (before the table, one before it and one after), keeps that record
//!   unchecked at this node for as long as it keeps that up: tens of
//!   records a second a key id, a few KB/s; the topic's rate, 72 messages
//!   a second through one peer, bounds the key ids one peer can cover.
//!   The holder's seats are then silent here, never out for the term; if
//!   the seats kept silent so pass seats minus the floor, key creation
//!   waits for the floor to step down. It ends when the junk stops, or
//!   once this node holds the record, which it keeps for the term. The
//!   gate ([`crate::gate::check`]) passes a holder's record on without its
//!   BLS check, so the junk spreads; that check there would end the trade;
//! - records not yet checked or refused take, with a record at 224 bytes,
//!   a place's Vec at 24 (a failed entry's counts and deque at 40) and an
//!   entry's key and node share at about 92: before the table, at
//!   most (8,192 + this node's own key ids) x 2 records waiting
//!   ([`Service::keep_unchecked`]), (8,192 + own) x 564 B, about 4.6 MB;
//!   after it, of holders' and the runner's key ids only, the newest 16
//!   failed records each, kept for the term, (holders + 1) x 3,716 B, and
//!   two deferred records each, (holders + 1) x 564 B: about 0.48 MB and
//!   73 KB at 128 seats, 3.8 MB and 0.58 MB at 1,024;
//! - an envelope waits to be filed only if it is from a seat of the
//!   committee, of an attempt or round the node files, within its kind's
//!   cap ([`crate::wire::body_cap`]), and once the key exists of signing.
//!   Two wait for each seat, kind and attempt. Once the holder's record is
//!   here, only one whose signature holds is kept; one whose holder's
//!   record doesn't come within two waits is dropped. So at most seats x
//!   11 kinds x 17 attempts x 2 envelopes wait before the key, and seats x
//!   4 kinds x 25 rounds x 2 with it, each within its cap: at 128 seats
//!   and threshold 86 the larger is 170,263,296 bytes ([`Held::early`]).
//!   Junk can fill only the places of a seat whose holder's record this
//!   node lacks;
//! - a cause a peer can repeat, a failing signature or a step that waits,
//!   is logged once.
//!
//! Of its own, not a peer's doing, a node also keeps its messages of the
//! running attempt, the newest of each kind and seat, to send again as
//! the wait index moves on ([`Service::send_again`]): at most five kinds,
//! round 1 to result, x its own seats, each within its kind's cap.
//! Those of an ended attempt go when the index next moves on, and all of
//! them once the key exists.
//!
//! Key creation follows the design's steps: the seat table from the draw,
//! round 1, the first list, round 2, the check, complaints and answers, the
//! second list, the results. Every attempt runs on the seats drawn for the
//! term:
//! - from round 1's end the members agree the first list in turns
//!   ([`crate::lists`]). The step is decided by the list's record on the
//!   chain, not by a hold on gossip: from B, as the records give it,
//!   a node deals round 2 under the list the record names, which fixes
//!   the attempt's participants and the digest round 2 is dealt under, at
//!   the floor in force at the attempt's start A
//!   ([`Service::deal_under`]). A seat the list leaves out, its round 1
//!   late or missing, deals nothing in the attempt and gets no piece of
//!   it. With no first record by the step's end, the records end the
//!   attempt;
//! - once the record decided the list, a list that holds on gossip
//!   changes nothing: no later hold moves the node, and no hold it lacks,
//!   nor a turn before one still open, holds its results back;
//! - once a node dealt, the members agree the second list in turns as
//!   well, the dealers that stay, from the end of the complaint wait, a
//!   wait after the node held every round 2 the first list calls for
//!   ([`Service::list_second_in_turn`]). That step is decided by its
//!   list's record too: from C, as the records give it, a node sends its
//!   results and takes the key under the list the second record names,
//!   one it keeps or builds from the round 2s it holds, if that list names
//!   every participant, each with the round 2 this node holds of it
//!   ([`Service::second_stands`]). This crate makes a key only from every
//!   participant's round 2, so a list that leaves one out ends the
//!   attempt, the seats it leaves out sitting out the next one as silent
//!   seats do. The results' wait ends at C + 60, and the records end the
//!   attempt there, with or without a key. They end it at the second
//!   step's end with no second record by then, and at a second record
//!   marked short;
//! - a seat silent in round 2, or whose dealer answers no complaint, ends
//!   the attempt and sits out the next one until its holder is heard from
//!   again (a record, sent again each wait, or any message of its seats),
//!   at a step after the one that ended it;
//! - a node starts the attempt the draw's records run, and no other
//!   ([`Service::begin_attempt`]): the chain's deciding list records fix
//!   where each attempt starts and ends, the same at every node
//!   ([`crate::decide`]). It starts it at its start A, or late, while its
//!   first step is undecided and before that step's end; where the records
//!   end the attempt it runs, it leaves it ([`Service::follow_records`]).
//!   Its own end of an attempt gives up only its own part: it starts the
//!   next where the records start it;
//! - a seat's round 1 goes out only once the node has written it to disk
//!   and synced it, with its other seats' round 1s of the attempt
//!   ([`Round1s`]). Each is kept as [`Envelope::encode`] writes it, under
//!   the counter 0, not the one it is sent under. A node that restarts
//!   reads them back, and the next attempt it starts is the one after the
//!   newest it saved round 1s for: it starts or joins no attempt at or
//!   below that one, so it never sends two different round 1s for one
//!   attempt. That holds when it sees that attempt's round 1s again, as it
//!   does after any restart during a running attempt, whose round 1s go
//!   out again each time the wait index moves on
//!   ([`Service::send_again`]): copies of them, its own included, fall
//!   below the attempts it files, so none moves it. It sends none of the
//!   saved round 1s again: it no longer runs their attempt, and nothing
//!   asks for one. After the restart its seats hold no round 1 secret of
//!   that attempt, so they are silent in its round 2: that costs the
//!   attempt, and they sit out the next one, as silent seats do, until
//!   their holder is heard from again. The save holds while the node's
//!   folder is its only copy and stays whole, and four things break that:
//!   a node folder copied to a second machine, where both run past the
//!   same mark and deal different round 1s for one attempt; an old backup
//!   restored, which moves the mark back; a lost disk, which leaves no
//!   mark, so the node may join the running attempt it dealt for; and the
//!   term's files deleted while the term runs
//!   ([`crate::store::ShareStore::delete_term`]), which deletes the mark
//!   with them. In each, peers file the first version and keep the second
//!   as signed evidence, so the node's seats are out for the term: that
//!   costs those seats, not the key's secrecy;
//! - a seat that sent a false round 1, a round 2 that fails its check (it
//!   breaks the format, or its fresh point's proof fails), or a piece its
//!   published answer doesn't fix, ends the attempt and is out for the
//!   rest of the term. A round 2 is signed by its dealer, so every node
//!   that holds it can check it: each node checks every participant's
//!   round 2 once, whether it holds a seat in the attempt or not, and puts
//!   every dealer whose round 2 fails out together. Complaints and answers
//!   are signed too, and each node weighs every one of the attempt, its
//!   own or not, before it takes a key: a signed answer that doesn't parse
//!   or whose piece doesn't fit puts its dealer out on every node that
//!   holds it;
//! - a seat that signed two versions of one message is out for the term
//!   on every node that holds both, but for a holder's two endorsements in
//!   one turn, which prove nothing ([`Turns::take_endorsement`]). Before
//!   round 2 ends that ends the attempt; past it the attempt goes on, and
//!   the seat's result counts for nothing;
//! - an attempt starts only with at least the floor in force of live
//!   seats, and its key counts only if at least that many finish it
//!   ([`crate::floor`]): never at the threshold alone. The floor steps
//!   down with the chain's time from the draw's start to the start of the
//!   slot the node reads it at ([`crate::schedule::floor_elapsed_ms`]),
//!   hours of the chain's time on every network, with no scale read;
//! - each node computes what the attempt ends with from the round 1s it
//!   filed ([`dkg::Outcome`]), with a seat in the attempt or not, and
//!   takes the key once at least the floor of results equal it. A result
//!   names the view it comes from, the floor and the round 1s; one that
//!   names this node's view with another key or transcript is a lie its
//!   seat signed, and that seat is out for the term. A result from another
//!   view counts for nothing and blames nobody: before the agreed lists,
//!   two honest nodes can start one attempt with different seats. An
//!   attempt that ends short of the floor leaves the seats whose results
//!   don't match out of the next attempt, as silent seats are;
//! - a node sends its messages of the running attempt again each time
//!   the wait index moves on, the same signed messages under the new
//!   index ([`Service::send_again`]), until the key exists. So a message
//!   a peer lost, to gossip or to junk that filled its places before the
//!   holder's record came, reaches it again within a wait.
//!
//! Signing follows RFC 9591's two rounds. Each round's proposal, which
//! the runner signs, names the round's collector and the seats its
//! package leaves out, so members that hold the proposal agree on both,
//! whatever else each saw. A member refuses a proposal whose collector
//! holds no share of the key or is left out, that leaves out a seat
//! outside the key, or that leaves fewer than the threshold of the key's
//! seats in. The runner proposes a request again when a round of it has
//! no signature by its wait's end, or at once when its collector's
//! signature fails the chain's check, which finishes nothing. Either way
//! no seat of that collector's holder collects a later round of the
//! request until every holder of a seat not left out has collected one,
//! which ends a cycle, and then all may collect again. A round's
//! collector is the runner's lowest seat, or else the key's lowest seat,
//! among the rest. Only the key's seats sign: the collector packages no
//! commitment from a drawn seat outside the key. A member checks every
//! proposal with [`crate::checks::may_sign`] before it commits and again
//! before it signs. It keeps only proposals the runner signed, and only
//! the last few rounds behind the newest one: older rounds, their
//! proposals and their messages are dropped.
//!
//! Not here yet, and planned with the rest of the service:
//! - round 2 to every drawn seat, the design's dealing: here round 2
//!   reaches the attempt's participants only, as the library's dealing
//!   does ([`crate::dkg`]), so a seat that missed the attempt that made the
//!   key holds no piece of it. The receivers are chosen in one place,
//!   `round2_receivers`, and dealt and checked in [`SeatDkg::deal`] and
//!   [`SeatDkg::finish`]; the node sees none of it;
//! - the design's second list deciding who was silent in round 2. The
//!   second list is agreed, and its results and key wait for it, but each
//!   member here still ends an attempt by its own slots for a dealer silent
//!   in round 2, or one that answers no complaint, before a second list
//!   holds, and decides by its own slots which seats are live for the next
//!   attempt, so a message timed at a deadline, or a holder heard by some
//!   members and not others, can split the members until a later attempt; a
//!   replayed record also counts as its holder being heard from. A copy of
//!   a record shows that someone holds the record, not that its holder is
//!   live: its counter isn't signed, so anyone can replay an offline
//!   holder's record and keep its seats in the attempts. Each attempt then
//!   waits out its round 1 for them; one whose first list doesn't hold
//!   ends with them silent, and they sit out the next
//!   ([`Service::fail_attempt`]) until word comes after their silence. Until
//!   the key exists, a round 2 that fails its check puts its dealer out for
//!   the term on each node that checks it. A node checks a round 2 only
//!   under the first list it dealt under, and only from a seat on that list
//!   ([`Service::heard_from`]): a node in round 2 of that attempt checks it
//!   when round 2 ends, which ends the attempt, and a node past its round
//!   2, or whose attempt ended, checks it as it comes. So a dealer that
//!   signs a passing and a failing round 2, or whose one round 2 comes
//!   after some nodes' wait, splits the members over the attempt it is in,
//!   as a message timed at a deadline does, and for the term only with a
//!   node the failing one never reaches. Where the second list leaves out a
//!   dealer whose round 2 fails and the attempt goes on, the attempt here
//!   ends and the next starts without that dealer;
//! - the new draw at the cap: past it the service logs that the champion
//!   counts as frozen and goes on at the last floor with the same seats;
//! - ROAST's concurrent packages. Here a round that stays unsigned past its
//!   wait is proposed again in a new round. Seats whose partial signature
//!   was wrong are left out of later packages the same collector makes. A
//!   holder with a seat chosen in a request's round that sent no partial
//!   signature has all its seats left out of the request's later rounds,
//!   which their proposals name, as many as leave in at least the
//!   threshold of the key's seats and of the seats the runner saw commit
//!   in the round just ended (a seat that didn't commit costs nothing of
//!   that); when there are more, those that withheld longest ago are put
//!   back first, and of a holder whose seats don't all fit, only the
//!   seats that withheld are left out. So a package that reached the
//!   runner and not the signers, whose seats the runner marks wrongly,
//!   still leaves the threshold of the committed seats in. The marks
//!   stay when a cycle of collectors ends, so seats that withhold in
//!   turns stay out together. A round the runner collected itself leaves
//!   no signer out: its own package is at hand whether or not it reached
//!   the others. When honest seats are fewer than the threshold beside
//!   the ones left out, rounds stay unsigned, and so they do while more
//!   seats withhold in turns than the marks have room for: those marked
//!   longest ago are back in as newer ones are marked;
//! - a holder's two records kept on disk across a restart: a node that
//!   restarts holds the pair again only once both records reach it again;
//! - the rest of the design's restart: a saved round 1 sent again when a
//!   peer asks for it, and the round 2 and the pieces dealt to the node's
//!   seats saved too, so a node that restarts stays in its attempt. Here
//!   nothing asks, so it sends none again, and its seats are silent in that
//!   attempt's round 2. Seats out for the term are kept in memory only, so
//!   a node that restarts counts them live again until they are silent in
//!   an attempt;
//! - check 7 (a TERM_SWITCH carries a key the member endorsed itself).
//!
//! The committee and the epoch whose mix fixes the draw come from the
//! node's configuration on a devnet; on a chain with released champions
//! they come from the release block (the design's section 2). Nothing here
//! is a chain rule.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use chain_tx::envelope::SignedTx;
use chain_tx::hash::{hex, keccak256, Abi, B32};
use chain_tx::schema::Reader;
use rand_core::{CryptoRng, RngCore};

use crate::checks::{self, Act, ChainView, ChampionKey, ChampionView, Limits, Refusal, Request, TxSigner};
use crate::decide::{bits, Attempt, Draw, Refused, Timeline};
use crate::dkg::{self, DkgParams, Finish, SeatDkg};
use crate::floor::SCHEDULE;
use crate::gate::GateView;
use crate::lists::{self, ListBody, ListRecords, Step, Taken, Turns};
use crate::msgkey::{EncKey, MessageKey, ServiceKeys};
use crate::schedule::{self, Ended};
use crate::seats::{self, DrawInput, RosterEntry};
use crate::sign::{self, KeyShare, Nonces};
use crate::wire::{Added, Envelope, Inbox, Kind, COUNTER_LEN, MAX_BODY};
use crate::{exact, put_bytes, Error, Seat, Session, MAX_SEATS};

/// The tag of a holder's record digest, which its validator key signs.
/// Records made when the encryption key was an X25519 key were signed
/// under the previous tag, so they don't verify under this one.
pub const RECORD_TAG: &str = "6529.ChampionKeysHolder.v2";
/// The tag of a runner's proposal digest, which its message key signs.
/// Proposals made before they named their collector were signed under
/// the previous tag, so they don't verify under this one.
pub const PROPOSAL_TAG: &str = "6529.ChampionKeysProposal.v2";
/// The first byte of a record on the topic. An envelope's is its kind, 1
/// to 11, and an ask's 0x82 ([`crate::lists::ASK`]).
pub const RECORD: u8 = 0x80;
/// The first byte of a proposal on the topic.
pub const PROPOSAL: u8 = 0x81;
/// A record's length before its counter: the byte, the network, the
/// validator key, the two keys and the BLS signature. On the topic the
/// counter's 4 bytes follow ([`crate::wire::COUNTER_LEN`]), outside what
/// is signed, and no check reads them, as for an envelope.
pub const RECORD_BYTES: usize = 1 + 32 + 32 + 32 + 32 + 96;
/// Records kept until the seat table is fixed: the first and the newest of
/// each key id, up to this many key ids. A holder sends its record again
/// each wait, and with the table fixed a holder's record is checked as it
/// comes ([`Service::take_record`]).
const EARLY_KEPT: usize = 8_192;
/// Record checks that may fail for one key id in one wait as records come
/// ([`Service::check_or_defer`]). Past them the key id's records wait, the
/// first and the newest, and are checked at the next step, once a wait;
/// those deferred after that step wait for the next wait
/// ([`Service::check_records`]). So a key id costs at most this many
/// failed checks and two more a wait, however often the node steps.
const FAILED_PER_WAIT: u8 = 4;
/// Records whose check failed, kept for each key id so the same bytes are
/// never checked again: the newest this many.
const FAILED_KEPT: usize = 16;
/// Envelopes kept for one seat, kind and attempt until they are filed: the
/// first and one other, as two versions prove a cheat
/// ([`Service::keep_early`]). The bound on what waits to be filed is the
/// committee's seats x the kinds x the attempts or rounds filed x this x
/// each kind's cap ([`crate::wire::body_cap`]).
const EARLY_PER_KEY: usize = 2;
/// Inboxes kept, one per attempt or signing round: the most attempts or
/// rounds the node files at once ([`Service::filed`]), the rounds kept
/// behind the newest, the newest and those past it. Before the key it
/// files fewer. It drops the inboxes outside them ([`Service::prune`]),
/// so the attempts of key creation hold no place the rounds need once
/// the key exists.
const INBOXES_KEPT: usize = (ROUNDS_KEPT + 1 + AHEAD) as usize;
/// Proposals kept: a backstop. Before the key they stay, as they are
/// signing rounds the node may yet join; with it, those behind the rounds
/// filed are dropped ([`Service::prune`]).
const PROPOSALS_KEPT: usize = 64;
/// Signing rounds kept behind the newest proposal: older ones are signed,
/// refused or proposed again. Service policy, not a chain rule, as is
/// [`AHEAD`]: a member further behind takes no part in those rounds.
const ROUNDS_KEPT: u32 = 8;
/// Attempts or signing rounds past this node's whose messages are filed.
/// Service policy, not a chain rule: a node further behind drops the
/// messages of attempts and rounds past it.
const AHEAD: u32 = 16;
/// A waiting message's own fields beside its envelope: when it came and
/// whether its signature was checked ([`Early`]).
const EARLY_FIELDS: usize = 8 + 1;
/// The most bytes a proposal holds: the session, the collector, the most
/// seats left out, the largest transaction, the proposer and the
/// signature.
const LARGEST_PROPOSAL: usize = 76 + 2 + 2 * MAX_SEATS as usize + MAX_BODY as usize + 32 + 64;
/// Requests the runner keeps waiting: one past them is refused, and that
/// is said ([`Service::request`]).
const REQUESTS_KEPT: usize = 64;
/// The longest name a request takes, in bytes.
const REQUEST_NAME_MOST: usize = 64;
/// Lines said between steps and kept for the next one to log: at most
/// this many ([`Service::keep_said`]).
const SAID_KEPT: usize = 64;
/// And at most this many bytes of them.
const SAID_KEPT_BYTES: usize = 8 * 1024;
/// The times of signings kept, for the hourly bound.
const SIGNED_KEPT: usize = 4_096;
/// The reasons a seat table can't be drawn ([`seats::draw`],
/// [`seats::seat_keys`]), each said once.
const DRAW_ERRORS: usize = 8;
/// The most CHAMPION_LIST records a step names by slot and place, of those
/// that count for nothing for a reason other than their order, their
/// attempt or a step decided already: the rest are only counted
/// ([`Service::take_lists`]).
const REFUSED_NAMED: usize = 5;

/// The bytes the allocator takes beyond each block, at most: the validator
/// runs on the system allocator, and glibc's malloc and the Windows heap
/// take up to this many. macOS rounds a block up to its size class, which
/// can take more: [`largest_held`] leaves that out.
const BLOCK_EXTRA: usize = 32;
/// In memory on a 64-bit target, as the tests check: an envelope, a
/// message waiting to be filed ([`Early`]), a proposal, an inbox and a
/// signing round ([`Round`]).
const ENVELOPE_IN_MEMORY: usize = 176;
const EARLY_IN_MEMORY: usize = 192;
const PROPOSAL_IN_MEMORY: usize = 232;
const INBOX_IN_MEMORY: usize = 128;
const ROUND_IN_MEMORY: usize = 432;
/// A record's fields ([`Record`]).
const RECORD_HELD: usize = 32 + 32 + 32 + 32 + 96;
/// A curve point as the curve library holds it, four field elements of
/// five 64-bit limbs, and a scalar.
const POINT_HELD: usize = 160;
const SCALAR_HELD: usize = 32;
/// A signing request's fields ([`Request`]): its act is a tag, an
/// operation and what a transaction's header names as its signer
/// ([`crate::checks::TxSigner`]).
const REQUEST_HELD: usize = 32 + 3 + (32 + 1 + 32 + 32 + 16) + 32 + 32 + 32 + 64;
/// A seat's nonces for one message ([`Nonces`]): the seat, the message,
/// the two nonces and their two commitments.
const NONCES_HELD: usize = 2 + 32 + 2 * SCALAR_HELD + 2 * POINT_HELD;
/// What the nonces take in memory beyond those, at most: padding and the
/// commitments' header.
const NONCES_EXTRA: usize = 32;
/// What a turn takes in memory beyond what
/// [`lists::largest_turns_bytes`] counts, at most: its entry in the step's
/// map of turns, at up to 11/5 of the turn's 360 bytes as the lists' tests
/// check, counted in full ([`map_entry`]), and its envelope's body block.
const TURN_EXTRA: usize = 1_024;
/// What an own seat takes in memory in key creation beyond what is
/// counted, at most: its [`SeatDkg`] and the blocks of its round 1, its
/// secrets and its seat list; its entry in the shares made
/// ([`dkg::Created`]) at up to 11/5 of its place; and its entries for the
/// complaints and answers about it. The tests check it holds them.
const SEAT_EXTRA: usize = 3_072;
/// A small map entry's place, at most: a key and a value of up to 48
/// bytes.
const MAP_PLACE: usize = 48;
/// A place in the record checks' stores with two records, the place's
/// list, and its key and node share; and one with the newest 16 records
/// whose check failed, with their counts.
const RECORD_PAIR_PLACE: usize = 2 * RECORD_HELD + 24 + 92;
const RECORDS_FAILED_PLACE: usize = 16 * RECORD_HELD + 40 + 92;

/// A map entry's place in memory, `place` bytes of key and value, less
/// the `counted` bytes the store's data already counts: a map's node holds
/// up to 11 entries and every node but the root at least 5, so an entry
/// takes up to 11/5 of its place, and 32 bytes for its share of the
/// node's links, edges and block.
fn map_entry(place: usize, counted: usize) -> usize {
    (place * 11 / 5 + 32).saturating_sub(counted)
}

/// The most bytes a node holds for one committee, store by store, under
/// messages of the largest size from every seat and with every seat its
/// own ([`largest_held`]). Each store counts the data it keeps, as
/// [`lists::largest_turns_bytes`] does; [`Held::bookkeeping`] counts what
/// the maps, the vectors and the allocator take beyond it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    /// Messages waiting to be filed, [`EARLY_PER_KEY`] for each seat, kind
    /// and attempt: before the key, every kind over the attempts filed;
    /// with it, the signing kinds over the rounds filed
    /// ([`Service::prune`]). One window: between steps the queue takes
    /// messages only of the window the last step fixed, however far ahead
    /// a runner proposes.
    pub early: usize,
    /// [`INBOXES_KEPT`] inboxes, each with two envelopes of every kind it
    /// keeps for each seat: the one kept and, from a seat that sent two
    /// versions, the second ([`Inbox::evidence`]).
    pub inboxes: usize,
    /// [`PROPOSALS_KEPT`] proposals, each leaving out the most seats and
    /// carrying the largest transaction.
    pub proposals: usize,
    /// The lists and endorsements of [`lists::TURNS_KEPT_ATTEMPTS`]
    /// attempts, a first and a second step each.
    pub turns: usize,
    /// Records, the larger of before the table and after it. Before it,
    /// the newest of each key id for [`EARLY_KEPT`] key ids and each own
    /// one. After it, each holder's and the runner's, the pairs proving two
    /// records of one key, those pairs again as they wait to be passed on,
    /// and the own ones sent since the last step. And room for the record
    /// checks' own stores: two records a key id waiting for the table, and
    /// after it two waiting for their check and the newest 16 whose check
    /// failed, kept for the term, for each holder and the runner
    /// ([`RECORD_PAIR_PLACE`]).
    pub records_checked: usize,
    /// [`PROPOSALS_KEPT`] signing rounds, each with its request, every
    /// seat's nonces and the most seats left out.
    pub rounds: usize,
    /// Key creation, or the key it made, which holds less: an attempt's
    /// round 1s, kept once for all own seats with each decoded
    /// ([`dkg::Round1s`]), and for each seat its parameters, its round 1,
    /// its secrets, the pieces dealt to it, the share it made with every
    /// seat's public part, its result, and the complaints and answers
    /// about it. And this node's own messages of the attempt, the newest
    /// of each key creation kind for each seat, kept to be sent again
    /// ([`Service::send_again`]), and when each seat's round 1 and round 2
    /// came.
    pub creation: usize,
    /// The most a step holds for a moment beyond the stores, the larger
    /// of two. As round 2 is dealt: the round 1s filed, copied out of the
    /// inbox and again by each seat as it deals, each other seat's decoded
    /// with the library's pieces for it, and the round 2s dealt, as bodies
    /// and as the messages sent. Or a step that signs every round filed:
    /// the commitments, the package, the shares and the signature it
    /// sends.
    pub transient: usize,
    /// The other maps and fields. By holder: when it was heard from and
    /// whether since the last step, the two causes said once of its
    /// record, its BLS key, whether it collected a round left unsigned,
    /// and when its record was checked. By seat: the own key ids saved,
    /// the seats out for the term, silent or whose parts failed, the
    /// table's holders, the seats that withheld or are left out, and the
    /// key's participants. By attempt or round: the causes said once of
    /// each seat and of the attempt, and when round 1 came. Once: the
    /// reasons said once that no table was drawn, the table's own fields,
    /// the request being signed and the times of signings.
    pub maps: usize,
    /// What the node is handed, capped: [`REQUESTS_KEPT`] requests of the
    /// longest name and transaction, and the lines said between steps,
    /// [`SAID_KEPT_BYTES`] kept and as many for those one message adds
    /// before the cap cuts them, each at up to twice its bytes as it is
    /// formatted.
    pub caps: usize,
    /// What the maps, the vectors and the allocator take beyond the data
    /// the other terms count ([`largest_held`]).
    pub bookkeeping: usize,
}

impl Held {
    pub fn total(&self) -> usize {
        self.early
            + self.inboxes
            + self.proposals
            + self.turns
            + self.records_checked
            + self.rounds
            + self.creation
            + self.transient
            + self.maps
            + self.caps
            + self.bookkeeping
    }
}

/// What a node holds at most for a committee of `seats` that needs
/// `threshold` ([`Held`]), each message at its kind's cap
/// ([`crate::wire::body_cap`]) and every seat its own. At 128 seats that
/// need 86, in bytes:
/// - 170,263,296 waiting to be filed;
/// - 166,451,200 in inboxes;
/// - 4,074,368 in proposals;
/// - 20,735,196 in lists and endorsements;
/// - 7,108,280 in records and the stores of their checks;
/// - 3,463,296 in signing rounds;
/// - 10,516,992 in key creation;
/// - 4,202,656 for a moment, as round 2 is dealt;
/// - 170,027 in the other maps;
/// - 3,969,024 in requests and lines said;
/// - 60,655,019 in bookkeeping;
///
/// and 451,609,354 in all. The bookkeeping assumes:
/// - the allocator takes up to [`BLOCK_EXTRA`] bytes beyond each block,
///   as glibc's malloc and the Windows heap do, and macOS's size classes,
///   which can take more, are left out;
/// - a map entry takes up to 11/5 of its key and value, and 32 bytes for
///   its share of its node ([`map_entry`]);
/// - a store takes what its type takes in memory on a 64-bit target, as
///   the tests check, beyond the data the other terms count;
/// - each vector of messages waiting holds [`EARLY_PER_KEY`] exactly, and
///   every other vector its length but those whose growth is counted.
///
/// Of its 60,655,019 bytes, 6,654,208 are the queue's, 18,267,250 the
/// inboxes', 3,086,720 the records', 28,224 the proposals', 23,997,440
/// the lists' and endorsements', 7,260,544 key creation's, 361,200 a
/// step's for a moment, 307,008 the signing rounds', 678,089 the other
/// maps' and 14,336 the requests' and lines'.
pub fn largest_held(seats: u16, threshold: u16) -> Held {
    let (n, t) = (usize::from(seats), usize::from(threshold));
    // The holders, one a seat at most, and the runner.
    let h = n + 1;
    let others = n.saturating_sub(1);
    let cap = |kind: Kind| crate::wire::body_cap(kind, seats, threshold);
    let envelope = |kind: &Kind| cap(*kind) + lists::ENVELOPE_FIELDS;
    let every: usize = Kind::ALL.iter().map(|k| envelope(k) + EARLY_FIELDS).sum();
    let signing: usize = Kind::ALL.iter().filter(|k| !for_key_creation(**k)).map(|k| envelope(k) + EARLY_FIELDS).sum();
    let before_key = (AHEAD as usize + 1) * every;
    let with_key = (ROUNDS_KEPT + 1 + AHEAD) as usize * signing;
    let early = n * EARLY_PER_KEY * before_key.max(with_key);
    let in_inbox: Vec<Kind> = Kind::ALL.into_iter().filter(|k| !matches!(k, Kind::List | Kind::Endorse)).collect();
    let inboxed: usize = in_inbox.iter().map(envelope).sum();
    let inboxes = INBOXES_KEPT * n * 2 * inboxed;
    let proposals = PROPOSALS_KEPT * LARGEST_PROPOSAL;
    let attempt = lists::largest_turns_bytes(seats, Step::First) + lists::largest_turns_bytes(seats, Step::Second);
    let turns = lists::TURNS_KEPT_ATTEMPTS * attempt;

    let before_table = (EARLY_KEPT + n) * RECORD_HELD;
    let with_table = h * RECORD_HELD + h * 2 * RECORD_HELD + 2 * h * RECORD_BYTES + n * RECORD_HELD;
    let checks = (EARLY_KEPT + n) * RECORD_PAIR_PLACE + h * RECORDS_FAILED_PLACE + h * RECORD_PAIR_PLACE;
    let records_checked = before_table.max(with_table) + checks;

    let rounds = PROPOSALS_KEPT * (32 + REQUEST_HELD + n * NONCES_HELD + 8 + 4 + 2 + 2 * n);

    let round1 = cap(Kind::Round1);
    let package = SCALAR_HELD + t * POINT_HELD + POINT_HELD + SCALAR_HELD;
    let params = 76 + 8 + 32 + 32 + 2 + 2 * n + 2 + 2;
    let secret = SCALAR_HELD + t * (SCALAR_HELD + POINT_HELD) + 4;
    let share = 2 + (2 * SCALAR_HELD + 2 * POINT_HELD + 2) + n * (SCALAR_HELD + POINT_HELD) + POINT_HELD + 2 + 32;
    let seat = params + round1 + secret + others * (2 + 32) + share + 2 + dkg::RESULT_LEN + 2 * (2 + 2 * n);
    // This node's own messages kept to be sent again ([`Service::keep_own`])
    // and when each seat's round 1 and round 2 came.
    let own_kinds = [Kind::Round1, Kind::Round2, Kind::Complaint, Kind::Answer, Kind::Result];
    let own_sent = n * own_kinds.iter().map(envelope).sum::<usize>();
    let came = 2 * n * (2 + 8);
    let creation = n * (2 + round1) + n * package + n * seat + own_sent + came;

    // An envelope's wire form beside its body ([`crate::wire::ENVELOPE_FIXED_LEN`]).
    let wire = crate::wire::ENVELOPE_FIXED_LEN;
    let round2 = cap(Kind::Round2);
    let dealing = 2 * n * (2 + round1) + others * (package + 2 * SCALAR_HELD) + n * (2 + round2 + wire + round2);
    let one_round = n * (cap(Kind::Commit) + cap(Kind::Share) + 2 * wire) + cap(Kind::Package) + cap(Kind::Signature);
    let signing_sends = INBOXES_KEPT * (one_round + 2 * wire);
    let transient = dealing.max(signing_sends);

    let by_holder = h * ((32 + 8) + 32 + 2 * 33 + (32 + 48) + 32 + (32 + 8));
    let by_seat = n * (32 + 2 + (2 + 8) + 2 + 32 + (32 + 2) + 2 + 2);
    let by_attempt = INBOXES_KEPT * (n * 7 + 5 + (4 + 8));
    let once = DRAW_ERRORS * 64 + (112 + 32 + 8 + 8) + REQUEST_NAME_MOST + MAX_BODY as usize + SIGNED_KEPT * 8;
    let maps = by_holder + by_seat + by_attempt + once;

    let caps = REQUESTS_KEPT * (REQUEST_NAME_MOST + MAX_BODY as usize) + 4 * SAID_KEPT_BYTES;

    // Each place in the queue: its entry, its vector's block, and each
    // message's place beyond what `early` counts, with its body's block.
    let signing_kinds = Kind::ALL.iter().filter(|k| !for_key_creation(**k)).count();
    let places = n * ((AHEAD as usize + 1) * Kind::ALL.len()).max(INBOXES_KEPT * signing_kinds);
    let waiting = EARLY_IN_MEMORY + BLOCK_EXTRA - lists::ENVELOPE_FIELDS - EARLY_FIELDS;
    let queue = places * (map_entry(8 + 24, 0) + BLOCK_EXTRA + EARLY_PER_KEY * waiting);
    let entries = INBOXES_KEPT * n * 2 * in_inbox.len();
    let in_inboxes = entries * (map_entry(4 + ENVELOPE_IN_MEMORY, lists::ENVELOPE_FIELDS) + BLOCK_EXTRA)
        + INBOXES_KEPT * map_entry(4 + INBOX_IN_MEMORY, 0);
    let record = map_entry(32 + RECORD_HELD, RECORD_HELD);
    let pair = map_entry(32 + 2 * RECORD_HELD, 2 * RECORD_HELD);
    let records_after = (h + n) * record + h * pair + 2 * h * (2 * 24 + BLOCK_EXTRA);
    let of_records = ((EARLY_KEPT + n) * record).max(records_after);
    let of_proposals = PROPOSALS_KEPT * (map_entry(4 + PROPOSAL_IN_MEMORY, 76 + 2 + 32 + 64) + 2 * BLOCK_EXTRA);
    let endorsed = map_entry(32 + 193, 32 + 32 + 64 + 96 + 1);
    let per_turn = n * (endorsed + map_entry(2 + 32, 2 + 32) + map_entry(32 + 32, 32 + 32)) + TURN_EXTRA;
    let one = lists::max_turns(seats) as usize;
    let of_turns = lists::TURNS_KEPT_ATTEMPTS * ((3 * one - 1) * per_turn + 2 * n * map_entry(32 + 4, 32 + 4));
    let decoded = map_entry(SCALAR_HELD + 224, 2 * SCALAR_HELD + POINT_HELD) + BLOCK_EXTRA;
    let shared = n * (map_entry(2 + 24, 2) + BLOCK_EXTRA) + n * decoded;
    let public = map_entry(SCALAR_HELD + POINT_HELD, SCALAR_HELD + POINT_HELD);
    let own_seat = n * (map_entry(2 + 32, 2 + 32) + public + 2 * map_entry(2, 2)) + SEAT_EXTRA;
    let of_own_sent = own_kinds.len() * n * (map_entry(4 + ENVELOPE_IN_MEMORY, lists::ENVELOPE_FIELDS) + BLOCK_EXTRA);
    let of_came = 2 * n * map_entry(2 + 8, 2 + 8);
    let of_creation = shared + n * own_seat + of_own_sent + of_came;
    let of_dealing = 2 * n * (map_entry(2 + 24, 2) + BLOCK_EXTRA) + others * decoded + 2 * n * (24 + BLOCK_EXTRA);
    let of_signing = INBOXES_KEPT * (2 * n + 2) * (24 + BLOCK_EXTRA);
    let of_transient = of_dealing.max(of_signing);
    let round = map_entry(4 + ROUND_IN_MEMORY, 32 + REQUEST_HELD + 8 + 4 + 2);
    let of_rounds = PROPOSALS_KEPT * (round + 2 * BLOCK_EXTRA + n * NONCES_EXTRA);
    let map_entries = 7 * h + 4 * n + INBOXES_KEPT * (n + 2) + DRAW_ERRORS;
    let vectors = DRAW_ERRORS * BLOCK_EXTRA + SIGNED_KEPT * 8 + n * (34 + 2) + 8 * BLOCK_EXTRA;
    let of_maps = map_entries * map_entry(MAP_PLACE, 0) + vectors;
    let of_caps = REQUESTS_KEPT * (48 + 2 * BLOCK_EXTRA) + 2 * SAID_KEPT * (24 + BLOCK_EXTRA);
    let bookkeeping = queue
        + in_inboxes
        + of_records
        + of_proposals
        + of_turns
        + of_creation
        + of_transient
        + of_rounds
        + of_maps
        + of_caps;
    Held { early, inboxes, proposals, turns, records_checked, rounds, creation, transient, maps, caps, bookkeeping }
}

/// A holder's record: its service's two keys, for one validator key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub network_id: B32,
    /// The validator key whose seats these keys serve.
    pub key_id: B32,
    pub message_key: [u8; 32],
    pub enc_key: [u8; 32],
    /// The validator key's BLS signature over [`Record::digest`].
    pub sig: [u8; 96],
}

impl Record {
    /// `H("6529.ChampionKeysHolder.v2", NETWORK_ID, keyId, messageKey,
    /// encKey)`.
    pub fn digest(network_id: &B32, key_id: &B32, message_key: &[u8; 32], enc_key: &[u8; 32]) -> B32 {
        Abi::tagged(RECORD_TAG).bytes32(network_id).bytes32(key_id).bytes32(message_key).bytes32(enc_key).hash()
    }

    /// This record's [`Record::digest`], what its signature covers.
    pub fn signed_digest(&self) -> B32 {
        Record::digest(&self.network_id, &self.key_id, &self.message_key, &self.enc_key)
    }

    /// Whether `other` is this record again: two records with one digest
    /// are one record, whatever bytes their signatures are in, so neither
    /// is proof against the other.
    pub fn is_repeat_of(&self, other: &Record) -> bool {
        self.signed_digest() == other.signed_digest()
    }

    /// Whether both keys are ones the service can use: a message key of
    /// prime order ([`crate::msgkey::message_key_usable`]) and an
    /// encryption key pieces can be sealed to, a canonical Ristretto255
    /// encoding of a point other than the identity. A record with either
    /// key unusable is refused as if never sent: its holder is not live
    /// until a record with usable keys comes, so it takes no part in an
    /// attempt and is dealt nothing.
    pub fn keys_usable(&self) -> bool {
        crate::msgkey::message_key_usable(&self.message_key) && crate::msgkey::enc_key_usable(&self.enc_key)
    }

    /// The wire form with a counter of 0: for the copy kept on disk, and
    /// for tests. What a node sends takes its counter from the sender
    /// ([`Record::encode_with`]).
    pub fn encode(&self) -> Vec<u8> {
        self.encode_with(0)
    }

    /// The wire form with `counter` after the signature: the index of the
    /// wait it is sent in, counted in slots ([`Envelope::encode_with`]).
    pub fn encode_with(&self, counter: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(RECORD_BYTES + COUNTER_LEN);
        out.push(RECORD);
        out.extend_from_slice(&self.network_id);
        out.extend_from_slice(&self.key_id);
        out.extend_from_slice(&self.message_key);
        out.extend_from_slice(&self.enc_key);
        out.extend_from_slice(&self.sig);
        out.extend_from_slice(&counter.to_be_bytes());
        out
    }

    /// Strict decoding: every field, then exactly the counter's 4 bytes,
    /// which are dropped.
    pub fn decode(bytes: &[u8]) -> Result<Record, Error> {
        if bytes.len() != RECORD_BYTES + COUNTER_LEN || bytes[0] != RECORD {
            return Err(Error::Malformed("record"));
        }
        let b32 = |at: usize| exact::<32>(&bytes[at..at + 32], "record");
        Ok(Record {
            network_id: b32(1)?,
            key_id: b32(33)?,
            message_key: b32(65)?,
            enc_key: b32(97)?,
            sig: exact::<96>(&bytes[129..RECORD_BYTES], "record signature")?,
        })
    }
}

/// The runner's request to sign one transaction in one round, naming the
/// round's collector and the seats its package leaves out.
///
/// `0x81 | network_id (32) | champion_id (32) | term (8) | round (4) |
/// collector (2) | left-out count (2) | left-out seats (count x 2) | tx
/// length (4) | tx | proposer (32) | signature (64)`, signed over
/// `H(PROPOSAL_TAG, network_id, champion_id, term, round, collector,
/// keccak256(left-out seats, 2 bytes each), bytes tx)`. The left-out seats
/// rise, at most [`MAX_SEATS`] of them. `tx` is the transaction's wire
/// form with an empty signature list. A member takes a round's collector
/// and left-out seats from its proposal alone, so members that hold the
/// proposal agree on them, whatever else each saw. A proposal has no
/// counter after its signature, unlike a record or an envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    /// The round is the session's attempt.
    pub session: Session,
    /// The seat that collects the round.
    pub collector: Seat,
    /// The seats the round's package leaves out, rising.
    pub left_out: Vec<Seat>,
    pub tx: Vec<u8>,
    /// The runner's message key.
    pub proposer: [u8; 32],
    pub sig: [u8; 64],
}

impl Proposal {
    pub fn digest(session: &Session, collector: Seat, left_out: &[Seat], tx: &[u8]) -> B32 {
        let seats: Vec<u8> = left_out.iter().flat_map(|s| s.to_be_bytes()).collect();
        Abi::tagged(PROPOSAL_TAG)
            .bytes32(&session.network_id)
            .bytes32(&session.champion_id)
            .uint(u128::from(session.term))
            .uint(u128::from(session.attempt))
            .uint(u128::from(collector))
            .bytes32(&keccak256(&seats))
            .hash_with_bytes(tx)
    }

    /// The digest the proposal's signature is over.
    pub fn signed_digest(&self) -> B32 {
        Proposal::digest(&self.session, self.collector, &self.left_out, &self.tx)
    }

    pub fn new(
        session: Session,
        collector: Seat,
        left_out: Vec<Seat>,
        tx: Vec<u8>,
        key: &MessageKey,
    ) -> Result<Proposal, Error> {
        if tx.len() > MAX_BODY as usize {
            return Err(Error::Params("transaction above 60 KiB"));
        }
        let sig = key.sign(&Proposal::digest(&session, collector, &left_out, &tx));
        Ok(Proposal { session, collector, left_out, tx, proposer: key.public(), sig })
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.left_out.len() > usize::from(MAX_SEATS) || !rising(&self.left_out) {
            return Err(Error::Params("left-out seats: more than the most seats, or not rising"));
        }
        let mut out = Vec::with_capacity(1 + 76 + 4 + 2 * self.left_out.len() + 4 + self.tx.len() + 96);
        out.push(PROPOSAL);
        out.extend_from_slice(&self.session.network_id);
        out.extend_from_slice(&self.session.champion_id);
        out.extend_from_slice(&self.session.term.to_be_bytes());
        out.extend_from_slice(&self.session.attempt.to_be_bytes());
        out.extend_from_slice(&self.collector.to_be_bytes());
        out.extend_from_slice(&(self.left_out.len() as u16).to_be_bytes());
        for seat in &self.left_out {
            out.extend_from_slice(&seat.to_be_bytes());
        }
        put_bytes(&mut out, &self.tx)?;
        out.extend_from_slice(&self.proposer);
        out.extend_from_slice(&self.sig);
        Ok(out)
    }

    /// A proposal, refused when it leaves out more than [`MAX_SEATS`]
    /// seats or names them other than rising, so each has one encoding.
    pub fn decode(bytes: &[u8]) -> Result<Proposal, Error> {
        let bad = |_: u16| Error::Malformed("proposal");
        let mut r = Reader::new(bytes);
        if r.u8().map_err(bad)? != PROPOSAL {
            return Err(Error::Malformed("proposal"));
        }
        let network_id = r.b32().map_err(bad)?;
        let champion_id = r.b32().map_err(bad)?;
        let term = r.u64().map_err(bad)?;
        let attempt = r.u32().map_err(bad)?;
        let collector = r.u16().map_err(bad)?;
        let count = r.u16().map_err(bad)?;
        if count > MAX_SEATS {
            return Err(Error::Malformed("proposal"));
        }
        let left_out = (0..count).map(|_| r.u16().map_err(bad)).collect::<Result<Vec<Seat>, Error>>()?;
        if !rising(&left_out) {
            return Err(Error::Malformed("proposal"));
        }
        let len = r.len_prefix(MAX_BODY).map_err(bad)?;
        let tx = r.take(len).map_err(bad)?.to_vec();
        let proposer = r.b32().map_err(bad)?;
        let sig = exact::<64>(r.take(64).map_err(bad)?, "proposal signature")?;
        r.finish().map_err(bad)?;
        let session = Session { network_id, champion_id, term, attempt };
        Ok(Proposal { session, collector, left_out, tx, proposer, sig })
    }
}

/// Whether `seats` rise: none twice, none out of order.
fn rising(seats: &[Seat]) -> bool {
    seats.windows(2).all(|w| w[0] < w[1])
}

/// One champion's committee, as the node's configuration gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Committee {
    pub champion_id: B32,
    pub term: u64,
    pub seats: u16,
    pub threshold: u16,
    /// The epoch whose RANDAO mix, with the active entries of the roster
    /// day its first slot falls in, fixes the draw.
    pub epoch: u64,
    /// The runner's validator key: members sign only its proposals.
    pub runner: B32,
    /// The operations members sign.
    pub ops: Vec<u16>,
    /// How long the runner waits on a signing round before it proposes a
    /// new one, in the node's real milliseconds. Key creation's waits are in
    /// slots ([`schedule::WAIT_SLOTS`]).
    pub wait_ms: u64,
    /// The signatures a member makes in any hour at most: the devnet's
    /// stand-in for the charter's limits and the daily cap.
    pub max_per_hour: u32,
}

/// Whether a committee runs on a devnet, as the node reads the network's
/// genesis. Mainnet, a fakenet, and any genesis the node does not know for
/// a devnet's are [`NetworkKind::NotDevnet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkKind {
    Devnet,
    NotDevnet,
}

/// How fast the chain's clock runs against real time, in chain
/// milliseconds per real millisecond. Key creation reads none of it: its
/// waits, turns and wait index count slots, and the floor's schedule
/// counts hours of the chain's time on every network. A node refuses a
/// scale other than 1 off a devnet ([`ChainScale::new`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainScale(u32);

impl ChainScale {
    /// One chain millisecond per real millisecond.
    pub const REAL_TIME: ChainScale = ChainScale(1);

    /// `scale` chain milliseconds per real millisecond on a network of
    /// `kind`: refused if it is 0, or other than 1 off a devnet.
    pub fn new(scale: u32, kind: NetworkKind) -> Result<ChainScale, Error> {
        if scale == 0 {
            return Err(Error::Params("a chain scale of 0"));
        }
        if scale != 1 && kind != NetworkKind::Devnet {
            return Err(Error::Params("a chain scale other than 1 off a devnet"));
        }
        Ok(ChainScale(scale))
    }

    pub fn get(self) -> u32 {
        self.0
    }
}

/// The draw's inputs, read at the newest finalized block once the
/// committee's epoch is final there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrawFacts {
    pub roster_day: u64,
    pub mix: B32,
    /// The chain's time, in milliseconds, the floor's schedule counts from:
    /// the start of the first slot after the committee's epoch. The design
    /// counts from the switch window's opening; the draw's block is the
    /// first at or past it, so this start is the same or later, and the
    /// floor read from it the same or higher, never lower.
    pub start_ms: u64,
    /// The draw's first attempt's start, `A`: [`ChainClock::next`] of the
    /// committee's epoch's last slot, the first slot of the third epoch
    /// after it. Never u64::MAX: the node gives no draw whose first
    /// attempt's slot is past u64, so a reader needs no check of its own.
    pub start_slot: u64,
    /// The day's active entries, ascending by keyId, with their BLS keys.
    pub entries: Vec<(RosterEntry, [u8; 48])>,
}

/// What the node reads of the chain for one step.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reading {
    pub network_id: B32,
    /// The node's monotonic clock, in milliseconds: signing's waits.
    pub now_ms: u64,
    /// Slots between the node's head and the slot the clock is in.
    pub head_lag_slots: u64,
    /// Epochs between the finality the reading's facts stand on and the
    /// slot the clock is in. Check 1 reads it
    /// ([`Limits::max_finalized_lag_epochs`]). The node counts from the
    /// finalized block `champion_block` names: while that is the block of
    /// fork choice's finalized checkpoint, from the checkpoint's epoch, not
    /// the epoch of the block's slot; else, as while the node holds a
    /// finalize back until its duties have run, from the epoch of that
    /// block's slot, or from the checkpoint's epoch where that is earlier.
    /// So the lag is never that of a later block than the one the facts are
    /// read at. u64::MAX, which refuses, where the node's schedule can't
    /// read an epoch.
    pub finalized_lag_epochs: u64,
    /// `None` until the committee's epoch is final.
    pub draw: Option<DrawFacts>,
    /// The champion's key the chain installed, with its grant and whether
    /// the champion is frozen or paused, all read at the finalized block
    /// `champion_block` names ([`checks::ChampionKey`]). Its default,
    /// [`ChampionKey::NotInstalled`], refuses every request.
    pub champion_key: ChampionKey,
    /// The finalized block `champion_key` was read at: its slot and root.
    /// The lines that say what the checks found name it.
    pub champion_block: (u64, B32),
    /// The slot the node's clock is in: key creation's time. Its waits and
    /// turns, the wait and turn indexes and the floor in force read it.
    pub slot: u64,
    /// The champion's CHAMPION_LIST records in finalized blocks: those after
    /// the block [`Out::final_lists_to`] last named, through one at or before
    /// `champion_block`. Where it has named none, as for a service just made
    /// or started again, those from the term's start: a service takes no
    /// other reading.
    pub final_lists: ListRecords,
    /// The champion's CHAMPION_LIST records in the blocks after
    /// `champion_block` through the node's head, all of them each time.
    /// Records in blocks between `final_lists`' last and `champion_block`
    /// are in neither, and a copy may have landed there unread. So the step
    /// that fills [`Out::lists_to_send`] must send no list again while
    /// `final_lists` stops short of `champion_block`.
    pub landed_lists: ListRecords,
}

/// What a step gives the node.
#[derive(Default)]
pub struct Out {
    /// Messages for the topic.
    pub publish: Vec<Vec<u8>>,
    /// Lines for the node's log.
    pub log: Vec<String>,
    /// Signatures the runner's requests got, by request name.
    pub signed: Vec<(String, [u8; 64])>,
    /// True in the step whose key creation ended: the shares are then in
    /// [`Service::shares`].
    pub created: bool,
    /// The last finalized block whose CHAMPION_LIST records the service has
    /// taken, its slot and root: the next [`Reading::final_lists`] is of the
    /// blocks after it. `None`: none taken, so from the term's start.
    pub final_lists_to: Option<(u64, B32)>,
    /// The CHAMPION_LIST bodies the service wants on the chain now, all of
    /// them at each step, each with the last slot a copy that lands still
    /// counts in. The node sends a body that has no copy of its own
    /// waiting, and none whose last slot has passed; one whose own record
    /// is final it holds until the service has taken that record's block.
    /// None is of a step a record the service has taken decides: one that
    /// passes the record checks stops its step's sends, and one that counts
    /// for nothing stops none, so the node leaves that stop to this list.
    pub lists_to_send: Vec<(ListBody, u64)>,
    /// What the gate checks the topic's messages against, in the step it
    /// changed ([`Service::gate_view`]).
    pub gate: Option<GateView>,
}

impl Out {
    fn send(&mut self, bytes: Result<Vec<u8>, Error>) {
        match bytes {
            Ok(b) => self.publish.push(b),
            Err(e) => self.log.push(format!("a message not sent: {e}")),
        }
    }
}

/// The seats an attempt's round 2 deals pieces to: its participants, since
/// the library's dealing ([`SeatDkg::deal`], `part2` and `part3`) reaches
/// no other seat. Who receives round 2 is chosen here alone.
fn round2_receivers(params: &DkgParams) -> &[Seat] {
    &params.participants
}

/// Signs a record with one of the node's validator keys: the network, the
/// validator key, the message key and the encryption key, whose
/// [`Record::digest`] the node computes and signs itself, so the node's
/// signer signs records and nothing else through it.
pub type SignRecord = Box<dyn Fn(&B32, &B32, &[u8; 32], &[u8; 32]) -> Option<[u8; 96]> + Send>;
/// Checks a record's signature, or an endorsement's partial over its
/// list's record digest ([`lists::list_digest`]), against a roster entry's
/// BLS key.
pub type CheckRecord = Box<dyn Fn(&[u8; 48], &B32, &[u8; 96]) -> bool + Send>;
/// Writes a record to disk with the two keys it names, synced, before the
/// record is sent: an error keeps the record back until the next wait.
/// The node writes the keys encrypted, as its pieces are
/// ([`crate::store::ShareStore::save_service_keys`]), the record beside
/// them ([`crate::store::ShareStore::save_record`]), and a copy of the
/// record in a folder that holds no secret ([`crate::store::write_record`]).
pub type SaveRecord = Box<dyn Fn(&Record, &ServiceKeys) -> Result<(), Error> + Send>;
/// Writes this node's round 1s of one attempt to disk, synced, over those
/// of the attempt before, before any of them is sent: an error keeps them
/// all back, and this node's seats are silent in that attempt. The node
/// writes each as [`Envelope::encode`] writes it
/// ([`crate::store::ShareStore::save_round1s`]).
pub type SaveRound1s = Box<dyn Fn(&[Envelope]) -> Result<(), Error> + Send>;

/// The chain's slot schedule, as the node reads it
/// ([`Service::set_chain_clock`]).
pub trait ChainClock {
    /// `next(slot)`: the first slot of the third epoch after `slot`'s,
    /// `firstSlot(epoch(slot) + 3)`, by the schedule's entry that holds
    /// it: where what follows a step ending at `slot` starts, every block
    /// at or before `slot` then final in normal running. It saturates at
    /// `u64::MAX` where that epoch's first slot is past u64. A `u64::MAX`
    /// from it is no start: whoever reads it starts nothing there.
    fn next(&self, slot: u64) -> u64;
    /// `slotStart(slot)`: the chain's time at which `slot` starts, in
    /// milliseconds, by the schedule's entry that holds it, the same at
    /// every node. The floor in force at an attempt's start is read there
    /// ([`crate::schedule::floor_elapsed_ms`]). It saturates at `u64::MAX`
    /// where that time is past u64, and a `u64::MAX` from it is no time:
    /// whoever reads it reads no floor there.
    fn start_ms(&self, slot: u64) -> u64;
}

/// The node's roster keys and their BLS arithmetic, for CHAMPION_LIST
/// records ([`Service::set_roster_bls`]).
pub trait RosterBls {
    /// The endorsement of `body` by validator key `key_id`, one of the
    /// node's: its roster key's signature over the body's
    /// [`lists::list_digest`] on network `network_id`, the node building
    /// that digest from the body itself, so it signs nothing else through
    /// this. `None` if it holds no such key or can't sign.
    fn sign_list(&self, key_id: &B32, network_id: &B32, body: &ListBody) -> Option<[u8; 96]>;
    /// The aggregate of `sigs`; `None` for none, for one that isn't a
    /// signature, or for a sum no decoder takes.
    fn aggregate(&self, sigs: &[[u8; 96]]) -> Option<[u8; 96]>;
    /// Whether `sig` is the aggregate of signatures over `digest` by each
    /// of `keys` once: false for no key, a key or signature that doesn't
    /// decode, or keys that sum to the point at infinity.
    fn verify_counted(&self, digest: &B32, keys: &[[u8; 48]], sig: &[u8; 96]) -> bool;
}

/// This node's round 1s on disk ([`Service::new`]).
pub struct Round1s {
    /// The round 1s the node saved for the newest attempt it saved any for,
    /// read back at the start
    /// ([`crate::store::ShareStore::load_round1s`]); none the first time.
    /// The node starts no attempt at or below theirs.
    pub saved: Vec<Envelope>,
    /// Writes the round 1s of each attempt before they are sent.
    pub save: SaveRound1s,
}

/// The fixed seat table.
struct Table {
    input: DrawInput,
    /// Each seat's holder, by validator key.
    holders: Vec<B32>,
    hash: B32,
    /// The roster's BLS keys of the seats' holders and the runner: the
    /// keys their records are checked against, and no other entry's.
    bls: BTreeMap<B32, [u8; 48]>,
    /// The slot this node fixed the table at.
    fixed: u64,
    /// The chain's time the floor's schedule counts from.
    start_ms: u64,
    /// The slot the draw's first attempt starts at: no attempt starts
    /// before it.
    start_slot: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Round1,
    Round2,
    Check,
    Result,
}

/// One attempt at key creation.
struct Creation {
    /// The attempt's params: at its start, the live seats under the zero
    /// first list; once a first list holds, as that list fixes them
    /// ([`Service::deal_under`]).
    params: DkgParams,
    /// The lists and endorsements of the attempt's first step, by turn
    /// ([`Service::take_for_turns`]). Its turns begin at round 1's end, and
    /// this node lists in its own ([`Service::list_in_turn`]) and endorses
    /// ([`Service::endorse_in_turns`]). The list the chain's first record
    /// names decides who deals and is dealt to ([`Service::first_named`]);
    /// with no such record by the step's end, the attempt ends.
    first: Turns,
    /// The first list that holds, by turn and hash, as this node last saw
    /// it ([`Service::note_held`]).
    held: Option<(u32, B32)>,
    /// The lists and endorsements of the attempt's second step, by turn,
    /// from when this node deals round 2 under the first list the chain's
    /// first record names ([`Turns::second_step`]): its first turn is the
    /// one after the record's, and no later hold on gossip moves it. Its
    /// turns begin once the complaint wait ends, and this node lists in its
    /// own ([`Service::list_second_in_turn`]) and endorses
    /// ([`Service::endorse_second_in_turns`]). The results go out and the
    /// key is taken under the list the chain's second record names: one
    /// with its seats digest, kept here or built from the round 2s held
    /// ([`Service::second_stands`]).
    second: Option<Turns>,
    /// The second list that holds, by turn and hash, as this node last saw
    /// it ([`Service::note_second_held`]).
    held_second: Option<(u32, B32)>,
    /// The first list this node dealt round 2 under, the one the chain's
    /// first record names, with the record's turn and the list's hash
    /// ([`Service::deal_under`]). None until it deals.
    acted: Option<(u32, B32, lists::List)>,
    /// Whether this node's round 1s of the attempt were saved before they
    /// went out ([`Round1s`]). Only then does it list or endorse in it: a
    /// node that starts again never runs again an attempt whose round 1s it
    /// saved, so it never signs a second, different list or endorsement for
    /// a turn, which would put its seats out for the term.
    round1s_saved: bool,
    /// The turn index this node's lists and endorsements of the attempt
    /// last went out under ([`Service::send_turns_again`]).
    turns_index: u32,
    seats: Vec<SeatDkg>,
    phase: Phase,
    /// The slot the phase's wait opened at: it times out a wait later
    /// ([`schedule::WAIT_SLOTS`]). In round 1 the attempt's start A, and in
    /// round 2 B, as the draw's records give them.
    phase_at: u64,
    /// The slot round 1 began at here: a first list names the round 1s
    /// that came in the first half of its wait ([`lists::first_list`]).
    round1_opened: u64,
    /// The attempt's start A, as the draw's records give it: a first list
    /// carries it as its start ([`lists::first_list`]).
    start_slot: u64,
    /// The slot each seat's round 1 was first filed here at;
    /// one filed before the attempt started counts as come at its start.
    /// One entry a seat of the table at most.
    round1_came: BTreeMap<Seat, u64>,
    /// When each seat's round 2 was first filed here, as
    /// [`Creation::round1_came`]: a second list names the round 2s that
    /// came in the first half of round 2's wait ([`lists::second_list`]).
    round2_came: BTreeMap<Seat, u64>,
    /// The slot round 2's wait began at here: when it dealt.
    round2_opened: u64,
    /// The slot the complaint wait began at here: once it held every
    /// round 2 the first list calls for. The second step's turns begin a
    /// wait after it.
    complaints_opened: Option<u64>,
    done: BTreeMap<Seat, dkg::Created>,
    /// Own seats waiting for answers, with the dealers they complained of.
    complained: BTreeMap<Seat, Vec<Seat>>,
    /// Own dealer seats that answered, with the complainers they answered.
    answered: BTreeMap<Seat, BTreeSet<Seat>>,
    /// What the attempt ends with, from the round 1s this node filed, once
    /// round 2 is dealt: the result every seat's must equal.
    outcome: Option<dkg::Outcome>,
    /// Whether this node's seats that finished sent their results
    /// ([`Service::send_results`]).
    results_out: bool,
    /// The wait index this node's messages of the attempt last went out
    /// under, from when the attempt began ([`Service::send_again`]).
    sent_index: u32,
}

/// Whether messages of `kind` serve key creation alone: once the key
/// exists a node takes none ([`Service::keep_early`]) and drops those
/// waiting ([`Service::prune`]).
fn for_key_creation(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::Round1 | Kind::Round2 | Kind::Complaint | Kind::Answer | Kind::Result | Kind::List | Kind::Endorse
    )
}

/// The first step of the attempt `session`, in a committee of `seats` with
/// the seat table `holders`, a list needing `threshold` endorsing seats:
/// its turns are the attempt's own, from its number
/// ([`lists::attempt_first_turn`]), so every node, one that joins the
/// attempt included, keeps the same turns. Refused only for a committee
/// [`Service::new`] refuses.
fn first_turns(session: Session, seats: u16, threshold: u16, holders: Vec<B32>) -> Result<Turns, Error> {
    let first_turn = lists::attempt_first_turn(session.attempt, seats);
    Turns::new(session, Step::First, [0; 32], holders, threshold, first_turn, schedule::WAIT_SLOTS)
}

/// What a node holds that it makes or weighs a first list of the running
/// attempt by, taken at one step ([`Service::first_held`]): each seat's
/// round 1 filed in the attempt's inbox, with its hash and when it came
/// ([`Creation::round1_came`]); each record, with its hash and when it was
/// checked ([`Service::record_at`]); and the holders proven to have two
/// records. One entry a seat or key of the table each at most.
struct FirstHeld {
    round1: BTreeMap<Seat, lists::Heard>,
    records: BTreeMap<B32, (B32, u64)>,
    two_records: BTreeSet<B32>,
}

/// The facts a first list of the attempt `c` is made and weighed by: what
/// the node holds, the seats out for the term, the slots round 1 and the
/// attempt started at here, the slot the draw's first attempt starts at
/// (the earliest any attempt starts), and the wait in slots.
fn first_facts<'a>(
    held: &'a FirstHeld,
    out: &'a BTreeSet<Seat>,
    c: &Creation,
    first_start: u64,
) -> lists::FirstFacts<'a> {
    lists::FirstFacts {
        round1: &held.round1,
        records: &held.records,
        out,
        two_records: &held.two_records,
        opened: c.round1_opened,
        start: c.start_slot,
        first_start,
        wait: schedule::WAIT_SLOTS,
    }
}

/// What a node holds that it makes or weighs a second list of the running
/// attempt by, taken at one step ([`Service::second_held`]): each
/// participant's round 2 filed in the attempt's inbox, with its hash and
/// when it came ([`Creation::round2_came`]), one entry a seat of the table
/// at most. The dealers whose round 2 lacks a piece, and the complaints,
/// are left empty: this crate handles a missing piece and a complaint by
/// the complaint and its answer, by each node's slots (the module doc), and
/// no second list acts on either.
struct SecondHeld {
    round2: BTreeMap<Seat, lists::Heard>,
    incomplete: BTreeSet<Seat>,
    complaints: BTreeMap<(Seat, Seat), lists::Complained>,
}

/// The facts a second list of the attempt `c` is made and weighed by: what
/// the node holds, the seats out for the term, the first list it dealt
/// under or follows since and the digest of its seats, when round 2's wait
/// and the complaint wait began, in slots, and the wait. `None`
/// before the complaint wait began.
fn second_facts<'a>(
    held: &'a SecondHeld,
    out: &'a BTreeSet<Seat>,
    first: &'a lists::List,
    first_seats: B32,
    c: &Creation,
) -> Option<lists::SecondFacts<'a>> {
    Some(lists::SecondFacts {
        first,
        first_seats,
        round2: &held.round2,
        out,
        incomplete: &held.incomplete,
        complaints: &held.complaints,
        opened: c.round2_opened,
        complaints_opened: c.complaints_opened?,
        wait: schedule::WAIT_SLOTS,
    })
}

/// How the attempt's second list stands for its results and key
/// ([`Service::second_stands`]).
#[derive(Clone, Debug, PartialEq, Eq)]
enum SecondStands {
    /// The list the chain's second record names, from C on, names every
    /// participant and no other seat, each with the round 2 this node holds
    /// of it.
    Agrees,
    /// No second record is read yet, or C, where the results start, is
    /// still ahead.
    Waits,
    /// No list here has the seats of the second record of `turn`, whose
    /// seats digest is `digest`, and none can be built from the round 2s
    /// this node holds.
    Lacks { turn: u32, digest: B32 },
    /// The list the second record of `turn` names leaves out the
    /// participants `left`, or names other round 2s of theirs than the
    /// ones this node holds, or names the seats `others`, which aren't
    /// participants.
    Differs { turn: u32, left: Vec<Seat>, others: Vec<Seat> },
}

/// How one complaint stands, from the attempt's messages alone
/// ([`answered`]).
enum Answered {
    /// The dealer published a piece for the complainer that fits its
    /// round-1 points.
    Fits(Vec<u8>),
    /// The dealer signed an answer that doesn't parse, or a piece for the
    /// complainer that doesn't fit: proof that puts it out for the term.
    Bad,
    /// No answer from the dealer yet, one that leaves the complainer out,
    /// or one this node can't check, as it holds no round 1 of the dealer.
    Open,
}

/// How a complaint stands for the dealer's answer kept in `answers`, with
/// the dealer's round 1 in `r1`. A dealer answers again as complaints come,
/// each answer covering the ones before ([`crate::wire::Inbox::add`] keeps
/// the fullest), so an answer that leaves the complainer out proves
/// nothing: the complaint may not have reached the dealer. The complaint
/// stays open, and its dealer is silent if it stays so to the wait's end.
/// So does a complaint whose dealer's round 1 this node doesn't hold: a
/// message missing here is no proof against the dealer.
fn answered(
    answers: &BTreeMap<Seat, Vec<u8>>,
    r1: &BTreeMap<Seat, Vec<u8>>,
    complainer: Seat,
    dealer: Seat,
) -> Answered {
    let Some(body) = answers.get(&dealer) else { return Answered::Open };
    let Ok(mut pieces) = dkg::parse_answer(body) else { return Answered::Bad };
    let Some(piece) = pieces.remove(&complainer) else { return Answered::Open };
    let Some(dealer_r1) = r1.get(&dealer) else { return Answered::Open };
    match dkg::check_answer(dealer_r1, complainer, &piece) {
        Ok(true) => Answered::Fits(piece),
        _ => Answered::Bad,
    }
}

/// Where an attempt's complaints stand ([`Service::weigh_complaints`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Standing {
    /// Every complaint is answered with a piece that fits, or none came.
    Settled,
    /// A complaint waits for its answer, and the wait isn't over.
    Open,
    /// The attempt ended: a dealer's answer is bad, or a complaint stayed
    /// open to the wait's end.
    Ended,
}

/// The record checks that failed for one key id
/// ([`Service::check_or_defer`]).
struct Failed {
    /// The wait index of the count.
    index: u32,
    /// The checks that failed in that wait.
    count: u8,
    /// Whether the records deferred past the count were checked at a step
    /// in that wait ([`Service::check_records`]).
    drained: bool,
    /// The newest records that failed, never checked again
    /// ([`FAILED_KEPT`]).
    records: VecDeque<Record>,
}

impl Failed {
    /// In a new wait, the count and the step's checks start again.
    fn roll(&mut self, index: u32) {
        if self.index != index {
            self.index = index;
            self.count = 0;
            self.drained = false;
        }
    }
}

/// An envelope kept until it is filed ([`Service::file_early`]).
struct Early {
    e: Envelope,
    /// The slot of the step before it came.
    since: u64,
    /// Whether its signature was checked as it came.
    verified: bool,
}

/// A cause this node logs once ([`say_once`]), so a peer that repeats it
/// fills no log.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Said {
    /// A record of this validator key whose signature fails.
    BadRecord(B32),
    /// A record of this validator key with a key in it that is no usable
    /// point.
    UnusableRecord(B32),
    /// A message of this seat in this attempt or round whose signature
    /// fails.
    BadSignature(Seat, u32),
    /// Round 2 of this attempt waits for a receiver's record.
    Round2Waits(u32),
    /// Round 2 of this attempt waits for a round 1 the first list that
    /// holds names.
    ListLacks(u32),
    /// Round 2 of this attempt waits for the first list its record names,
    /// which this node neither holds nor can build.
    NoNamedList(u32),
    /// The results and the key of this attempt wait for a list with the
    /// seats its second record names, which this node neither holds nor
    /// can build.
    NoSecondList(u32),
    /// The records give this attempt no floor at its start.
    NoFloorAtStart(u32),
    /// An endorsement of this attempt not sent, for this reason
    /// ([`Service::send_endorsements`]).
    NoPartial(u32, &'static str),
    /// The seat table can't be fixed, for this reason.
    NoTable(String),
    /// The next attempt is the last there is ([`Service::begin_attempt`]).
    LastAttempt,
    /// No attempt starts before the slot the draw's first attempt starts at
    /// ([`Service::begin_attempt`]).
    BeforeFirstAttempt,
    /// No floor can be read: the chain's slot schedule is unset, or gives
    /// the slot the node's clock is in no time ([`Service::floor_now`]).
    NoFloor,
    /// The draw's timeline can't be read, for this reason
    /// ([`Service::start_timeline`]).
    NoTimeline(String),
}

impl Said {
    /// The attempt or round the cause belongs to, if any: it is forgotten
    /// once that falls behind the ones filed ([`Service::prune`]).
    fn attempt(&self) -> Option<u32> {
        match self {
            Said::BadSignature(_, attempt)
            | Said::Round2Waits(attempt)
            | Said::ListLacks(attempt)
            | Said::NoNamedList(attempt)
            | Said::NoSecondList(attempt)
            | Said::NoFloorAtStart(attempt)
            | Said::NoPartial(attempt, _) => Some(*attempt),
            Said::BadRecord(_)
            | Said::UnusableRecord(_)
            | Said::NoTable(_)
            | Said::LastAttempt
            | Said::BeforeFirstAttempt
            | Said::NoFloor
            | Said::NoTimeline(_) => None,
        }
    }
}

/// Why the draw's records ended an attempt at a slot, by the step its end
/// came in ([`crate::decide`]).
fn ended_why(a: &Attempt) -> &'static str {
    match (&a.first, a.round2, &a.second) {
        (None, _, _) => "no first list's record before its first step's end",
        (Some(_), None, _) => "its first list's record names fewer dealers than the floor",
        (Some(_), Some(_), None) => "no second list's record before its second step's end",
        (Some(_), Some(_), Some(_)) => "its second list's record is marked short",
    }
}

/// Why a step takes no CHAMPION_LIST records ([`Service::take_lists`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum ListsWait {
    /// The node's roster keys aren't set.
    RosterKeys,
    /// The chain's slot schedule isn't set.
    Schedule,
    /// The reading starts elsewhere than after the last block taken: after
    /// this block, or at the term's start where it is `None`.
    Elsewhere(Option<(u64, B32)>),
}

impl ListsWait {
    /// The reason, for a node that took the records through `taken`.
    fn says(self, taken: Option<(u64, B32)>) -> String {
        match self {
            ListsWait::RosterKeys => "the node's roster keys aren't set".into(),
            ListsWait::Schedule => "the chain's slot schedule isn't set".into(),
            ListsWait::Elsewhere(after) => {
                format!("the reading starts {}, not {}", reading_start(after), reading_start(taken))
            }
        }
    }
}

/// Where a reading of CHAMPION_LIST records starts: after the block
/// `after` names, or at the term's start.
fn reading_start(after: Option<(u64, B32)>) -> String {
    match after {
        Some((slot, root)) => format!("after the block at slot {slot} (root {})", hex(&root)),
        None => "at the term's start".into(),
    }
}

/// The record body of `list`, a list of the attempt of `session`, as the
/// draw's records would give it: the fields its [`lists::list_digest`]
/// covers, which a holder's partial signs ([`RosterBls::sign_list`]). A
/// first list's out names the term's out-set, and a second list's is
/// empty; its mark is 0, and its endorsers and signature, which no digest
/// covers, are empty. `None` where the records run no attempt or another,
/// and for a term past the chain's u32.
fn list_body(timeline: &Timeline, session: &Session, list: &lists::List) -> Option<ListBody> {
    if timeline.running()?.number != session.attempt {
        return None;
    }
    let draw = timeline.draw();
    Some(ListBody {
        champion: draw.champion,
        term: u32::try_from(draw.term).ok()?,
        seat_table: draw.seat_table,
        attempt: session.attempt,
        step: list.step,
        turn: list.turn,
        digest: lists::seats_hash(session, list, &draw.holders),
        mark: 0,
        seats: bits(draw.holders.len(), list.seats.keys().map(|s| usize::from(*s))),
        out: if list.step == Step::First { timeline.out_bits() } else { Vec::new() },
        endorsers: Vec::new(),
        signature: [0; 96],
    })
}

/// Logs the line `line` gives the first time `cause` comes, and nothing
/// after.
fn say_once(said: &mut BTreeSet<Said>, log: &mut Vec<String>, cause: Said, line: impl FnOnce() -> String) {
    if said.insert(cause) {
        log.push(line());
    }
}

/// The line for a message whose signature fails, said once per seat and
/// attempt.
fn bad_signature(e: &Envelope) -> String {
    format!(
        "a {:?} message of seat {} refused: its signature fails; said once for the seat in attempt {}",
        e.kind, e.seat, e.session.attempt
    )
}

/// The created key, as this node holds it.
struct Key {
    shares: Vec<KeyShare>,
    group_key: [u8; 32],
    participants: Vec<Seat>,
    threshold: u16,
}

/// Why a proposal's collector or left-out seats don't fit the key, if
/// they don't. Every member refuses such a proposal, so none follows it.
fn misfit(key: &Key, p: &Proposal) -> Option<&'static str> {
    if !key.participants.contains(&p.collector) {
        return Some("its collector holds no share of the key");
    }
    if p.left_out.contains(&p.collector) {
        return Some("its collector is left out");
    }
    if !p.left_out.iter().all(|s| key.participants.contains(s)) {
        return Some("a seat it leaves out holds no share of the key");
    }
    if key.participants.len().saturating_sub(p.left_out.len()) < usize::from(key.threshold) {
        return Some("it leaves fewer than the threshold of the key's seats in");
    }
    None
}

/// One signing round, as a member sees it.
struct Round {
    tx_id: B32,
    request: Request,
    nonces: Vec<Nonces>,
    started_ms: u64,
    package_sent: bool,
    shared: bool,
    finished: bool,
    /// The collector's signature failed the chain's check here: the round
    /// ends unsigned, and the runner proposes the request again at once
    /// ([`Service::propose`]). On a member other than the runner it only
    /// keeps the signature from being checked again.
    failed: bool,
    /// The round's collector and the seats its package leaves out, as the
    /// round's proposal names them.
    collector: Seat,
    left_out: Vec<Seat>,
}

/// The runner's request being signed: its newest round, when the runner
/// proposed that round, and what the request's next round leaves out.
struct Active {
    name: String,
    tx: Vec<u8>,
    round: u32,
    proposed_ms: u64,
    /// The holders whose seat collected a round of the request that ended
    /// unsigned: none of their seats collects a later round of it until
    /// every holder of a seat not left out has. That ends a cycle, and all
    /// may collect again ([`collector_for`]).
    collectors_out: BTreeSet<B32>,
    /// Each seat chosen in a round of the request that sent no partial
    /// signature there, with its holder, the longest ago first: the
    /// request's later rounds leave them out as the room allows
    /// ([`left_out_for`]), past the end of a cycle too ([`collector_for`]).
    withheld: Vec<(B32, Seat)>,
    /// The seats the request's next round leaves out.
    left_out: Vec<Seat>,
}

/// The seats a request's next round leaves out, from the seats that
/// withheld their part in its rounds, with their holders, the longest ago
/// first, and the key's seats whose commitments the runner holds for the
/// round just ended. The newest first, every seat of each one's holder is
/// left out while at least the threshold of the key's seats stay in, and
/// at least the threshold of the seats that committed; of a holder whose
/// seats don't all fit, only the seat that withheld is, if it fits. So
/// those that withheld longest ago are put back first. A seat that didn't
/// commit costs nothing of the second: a mark the runner makes wrongly,
/// from a package that reached it and not the signers, leaves out no more
/// of the seats that commit than the threshold allows.
fn left_out_for(table: &Table, key: &Key, withheld: &[(B32, Seat)], committed: &BTreeSet<Seat>) -> Vec<Seat> {
    let room = key.participants.len().saturating_sub(usize::from(key.threshold));
    let spare = committed.len().saturating_sub(usize::from(key.threshold));
    let fits = |seats: &BTreeSet<Seat>| seats.len() <= room && seats.intersection(committed).count() <= spare;
    let mut out: BTreeSet<Seat> = BTreeSet::new();
    for (holder, seat) in withheld.iter().rev() {
        let held = key.participants.iter().copied().filter(|s| table.holders.get(usize::from(*s)) == Some(holder));
        let with_holder: BTreeSet<Seat> = out.iter().copied().chain(held).collect();
        let with_seat: BTreeSet<Seat> = out.iter().copied().chain([*seat]).collect();
        if fits(&with_holder) {
            out = with_holder;
        } else if fits(&with_seat) {
            out = with_seat;
        }
    }
    out.into_iter().collect()
}

/// The runner's choice of the request's next collector: its own lowest
/// seat of the key, else the key's lowest seat, among the seats the next
/// round doesn't leave out whose holder hasn't collected one of the
/// request's rounds that ended unsigned. When every such holder has, a
/// cycle ends and every holder may collect again. The seats marked for
/// withholding stay out: the marks leave the threshold of the committed
/// seats in ([`left_out_for`]), so a wrong one can't keep a round
/// unsigned alone, and clearing them would let seats that withhold in
/// turns be chosen together again each cycle.
fn collector_for(table: &Table, key: &Key, runner: &B32, a: &mut Active) -> Option<Seat> {
    let seats = seats_with_holders(table, key, &a.left_out);
    if seats.iter().all(|(_, h)| a.collectors_out.contains(h)) {
        a.collectors_out.clear();
    }
    let out = &a.collectors_out;
    let own = seats.iter().filter(|(_, h)| !out.contains(h)).find(|(_, h)| h == runner);
    let lowest = seats.iter().find(|(_, h)| !out.contains(h));
    own.or(lowest).map(|(s, _)| *s)
}

/// The key's seats not in `left_out`, each with its holder.
fn seats_with_holders(table: &Table, key: &Key, left_out: &[Seat]) -> Vec<(Seat, B32)> {
    let kept = key.participants.iter().copied().filter(|s| !left_out.contains(s));
    kept.filter_map(|s| table.holders.get(usize::from(s)).map(|h| (s, *h))).collect()
}

/// One validator's signing service.
pub struct Service {
    cfg: Committee,
    own: Vec<B32>,
    keys: ServiceKeys,
    message_key: MessageKey,
    enc_key: EncKey,
    sign_record: SignRecord,
    check_record: CheckRecord,
    save_record: SaveRecord,
    /// The validator keys whose record this run has written to disk.
    saved: BTreeSet<B32>,
    save_round1s: SaveRound1s,
    network_id: Option<B32>,
    records: BTreeMap<B32, Record>,
    /// The slot each record in `records` was checked at: a
    /// member weighs a first list by the records it held before the list came
    /// ([`lists::weigh_first`]). One key of the table each at most, as
    /// `records`.
    record_at: BTreeMap<B32, u64>,
    /// Two signed records of one validator key with different digests:
    /// proof its holder cheated, one pair per key, the held one first.
    two_records: BTreeMap<B32, [Record; 2]>,
    /// Records to pass on at the next step: each proving pair, once.
    relay: Vec<Vec<u8>>,
    /// This node's messages of the running attempt, the newest of each
    /// kind and seat, sent again as the wait index moves on
    /// ([`Service::send_again`]).
    own_sent: BTreeMap<(Kind, Seat), Envelope>,
    /// Records waiting for the seat table, by key id, the first and the
    /// newest of each ([`Service::keep_unchecked`], [`EARLY_KEPT`]).
    unchecked: BTreeMap<B32, Vec<Record>>,
    /// The record checks that failed, by key id
    /// ([`Service::check_or_defer`]).
    failed: BTreeMap<B32, Failed>,
    /// Records past their key id's failed checks for the wait, the first
    /// and the newest of each key id, checked at the next step, once a wait
    /// ([`Service::check_records`]).
    deferred: BTreeMap<B32, Vec<Record>>,
    records_sent_at: Option<u64>,
    table: Option<Table>,
    inboxes: BTreeMap<u32, Inbox>,
    /// Envelopes waiting to be filed, by seat, kind and attempt
    /// ([`EARLY_PER_KEY`]).
    early: BTreeMap<(Seat, Kind, u32), Vec<Early>>,
    creation: Option<Creation>,
    /// The params of the last attempt this node dealt round 2 under, as the
    /// first list the chain's first record names fixed them
    /// ([`Service::deal_under`]): the only first list it knows the round 2s
    /// of an attempt are dealt under ([`Service::heard_from`]).
    dealt: Option<DkgParams>,
    /// The first step of the next attempt this node would start
    /// ([`Service::next_to_start`]), with the lists and endorsements
    /// that came for it, handed to that attempt when it starts here. With
    /// the running attempt's, the only lists a node keeps
    /// ([`lists::TURNS_KEPT_ATTEMPTS`]); those of any other attempt are
    /// dropped as they come.
    ahead: Option<Turns>,
    /// The lowest attempt this node may start: one past the newest whose
    /// round 1s it saved, and past the last it began. It starts the one the
    /// draw's records run, never one below this ([`Service::begin_attempt`]).
    next_attempt: u32,
    /// Seats out for the rest of the term: proven cheats.
    out_for_term: BTreeSet<Seat>,
    /// The slot at which each seat last ended an attempt by its silence.
    silent_at: BTreeMap<Seat, u64>,
    /// The slot at which each holder was last heard from.
    heard_at: BTreeMap<B32, u64>,
    /// Holders heard from since the last step: each counts as heard at the
    /// next step's slot, so as after anything the last step marked, a
    /// silence included ([`Service::step`]).
    heard_between: BTreeSet<B32>,
    /// The slot of the last step: key creation's time, and when a message
    /// between steps came, near enough.
    slot: u64,
    /// The chain's slot schedule and the node's roster keys: `None` until
    /// the node sets them ([`Service::set_chain_clock`],
    /// [`Service::set_roster_bls`]).
    chain_clock: Option<Box<dyn ChainClock + Send>>,
    roster_bls: Option<Box<dyn RosterBls + Send>>,
    /// The draw's attempts as the chain's deciding records fix them, from
    /// the step that has the table and the chain's slot schedule
    /// ([`Service::take_lists`]).
    timeline: Option<Timeline>,
    /// The last finalized block whose CHAMPION_LIST records the timeline
    /// has taken ([`Out::final_lists_to`]).
    lists_taken: Option<(u64, B32)>,
    /// Why the steps since the last one that took CHAMPION_LIST records
    /// took none, as last said: said again only when it changes
    /// ([`Service::take_lists`]).
    lists_wait: Option<ListsWait>,
    /// The attempt and the floor last said to be in force at that attempt's
    /// start ([`Service::begin_attempt`]).
    floor_said: Option<(u32, u16)>,
    /// The causes said once ([`say_once`]), and the lines said between
    /// steps, logged at the next, with a count of those past the caps
    /// ([`Service::keep_said`]).
    said: BTreeSet<Said>,
    to_say: Vec<String>,
    said_dropped: usize,
    /// Said once: why the next attempt waits, that the cap passed, and
    /// that this node's own messages are not filed.
    waiting: Option<(usize, u16)>,
    cap_said: bool,
    unfiled_said: bool,
    /// The champion's key and its grant as the last line about them named
    /// them, `Some(None)` for none installed, so each change is said once
    /// ([`Service::say_key`]).
    key_said: Option<Option<([u8; 32], B32)>>,
    key: Option<Key>,
    proposals: BTreeMap<u32, Proposal>,
    rounds: BTreeMap<u32, Round>,
    /// The runner's: requests waiting, and the one being signed.
    requests: VecDeque<(String, Vec<u8>)>,
    active: Option<Active>,
    next_round: u32,
    /// The newest signing round the runner proposed, as this node saw it.
    newest_round: u32,
    /// The attempts or rounds filed ([`Service::filed`]) as the last step
    /// ended, from and to: what comes between steps is kept against these
    /// ([`Service::keep_early`]). A proposal moves the newest round as it
    /// comes, and the window only at the next step's end, so what waits
    /// holds one window however many rounds a runner proposes between
    /// two steps. Before the first step, the window [`Service::filed`]
    /// gives as the service starts: from the attempt after the round 1s
    /// read back from disk.
    filing: (u32, u32),
    /// Seats whose partial signatures failed: the collector leaves them out.
    bad_signers: BTreeSet<Seat>,
    /// When this member signed, for the hourly bound.
    signed_ms: VecDeque<u64>,
    /// Whether the table was fixed, and how many records were checked and
    /// pairs proven, as the last view given to the gate held them
    /// ([`Service::gate_changed`]).
    gate_sent: Option<(bool, usize, usize)>,
}

impl Service {
    /// A service for the node's validator keys `own`, with the message and
    /// encryption keys of `keys`: the ones the node read back from its folder,
    /// or new ones the first time. `sign_record` signs with one of `own`;
    /// `check_record` checks a BLS signature over a record digest;
    /// `save_record` writes a record and `keys` to disk before the record
    /// is sent. `round1s` are the round 1s this node read back from disk,
    /// each a round 1 of the committee's champion and term, and how it
    /// writes the next ones: the first attempt it starts is the one after
    /// the newest of theirs. Round 1s saved for attempt `u32::MAX` leave no
    /// attempt after them, and are an error.
    pub fn new(
        cfg: Committee,
        own: Vec<B32>,
        keys: ServiceKeys,
        sign_record: SignRecord,
        check_record: CheckRecord,
        save_record: SaveRecord,
        round1s: Round1s,
    ) -> Result<Service, Error> {
        // A key needs more seats than the threshold: the floor stays above it.
        if cfg.seats == 0 || cfg.seats > crate::MAX_SEATS || cfg.threshold < 2 || cfg.threshold >= cfg.seats {
            return Err(Error::Params("committee size"));
        }
        // And one within the committee limits stated once: its lists, its
        // packages and what a node holds for it.
        crate::wire::admits(cfg.seats, cfg.threshold)?;
        let Round1s { saved, save: save_round1s } = round1s;
        let ours = |e: &Envelope| {
            e.kind == Kind::Round1 && e.session.champion_id == cfg.champion_id && e.session.term == cfg.term
        };
        if !saved.iter().all(ours) {
            return Err(Error::Params("a saved round 1 of another champion or term"));
        }
        let mark = saved.iter().map(|e| e.session.attempt).max();
        // Round 1s saved for the last attempt there is leave none to start
        // after them: no service, rather than one that runs that attempt again.
        let next_attempt = match mark {
            Some(m) => m.checked_add(1).ok_or(Error::Params("round 1s saved for the last attempt there is"))?,
            None => 0,
        };
        let to_say = mark.map_or_else(Vec::new, |m| {
            vec![format!(
                "round 1s of attempt {m} read back from disk: this node signs no round 1 for it or an attempt \
                 before it"
            )]
        });
        let (message_key, enc_key) = (keys.message_key(), keys.enc_key());
        Ok(Service {
            cfg,
            own,
            keys,
            message_key,
            enc_key,
            sign_record,
            check_record,
            save_record,
            saved: BTreeSet::new(),
            save_round1s,
            network_id: None,
            records: BTreeMap::new(),
            record_at: BTreeMap::new(),
            two_records: BTreeMap::new(),
            relay: Vec::new(),
            own_sent: BTreeMap::new(),
            unchecked: BTreeMap::new(),
            failed: BTreeMap::new(),
            deferred: BTreeMap::new(),
            records_sent_at: None,
            table: None,
            inboxes: BTreeMap::new(),
            early: BTreeMap::new(),
            creation: None,
            dealt: None,
            ahead: None,
            next_attempt,
            out_for_term: BTreeSet::new(),
            silent_at: BTreeMap::new(),
            heard_at: BTreeMap::new(),
            heard_between: BTreeSet::new(),
            slot: 0,
            chain_clock: None,
            roster_bls: None,
            timeline: None,
            lists_taken: None,
            lists_wait: None,
            floor_said: None,
            said: BTreeSet::new(),
            to_say,
            said_dropped: 0,
            waiting: None,
            cap_said: false,
            unfiled_said: false,
            key_said: None,
            key: None,
            proposals: BTreeMap::new(),
            rounds: BTreeMap::new(),
            requests: VecDeque::new(),
            active: None,
            next_round: 0,
            newest_round: 0,
            filing: (next_attempt, next_attempt.saturating_add(AHEAD)),
            bad_signers: BTreeSet::new(),
            signed_ms: VecDeque::new(),
            gate_sent: None,
        })
    }

    /// A service for tests outside this crate, as [`Service::new`] makes it
    /// with new service keys and no saved round 1s: its record signer signs
    /// nothing, its check takes no record and its saves succeed, so it sends
    /// no record and takes none. Built only for tests and under the
    /// `test-support` feature, which only dev-dependencies enable.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_tests(cfg: Committee, own: Vec<B32>) -> Result<Service, Error> {
        Service::new(
            cfg,
            own,
            ServiceKeys::generate(&mut rand_core::OsRng),
            Box::new(|_, _, _, _| None),
            Box::new(|_, _, _| false),
            Box::new(|_, _| Ok(())),
            Round1s { saved: Vec::new(), save: Box::new(|_| Ok(())) },
        )
    }

    /// The created key's group key, once there is one.
    pub fn group_key(&self) -> Option<[u8; 32]> {
        self.key.as_ref().map(|k| k.group_key)
    }

    /// This node's shares of the created key.
    pub fn shares(&self) -> &[KeyShare] {
        self.key.as_ref().map_or(&[], |k| &k.shares[..])
    }

    /// Whether this node is the runner.
    pub fn is_runner(&self) -> bool {
        self.own.contains(&self.cfg.runner)
    }

    /// The runner's: asks the committee to sign `tx`, the transaction's
    /// wire form with an empty signature list, once the key exists. A
    /// request is refused, and that said at the next step, if its name is
    /// over [`REQUEST_NAME_MOST`] bytes, if [`REQUESTS_KEPT`] wait already,
    /// or if the members would refuse it in every round
    /// ([`Service::request_fault`]): proposed again after each wait, such a
    /// one would hold up every request behind it.
    pub fn request(&mut self, mut name: String, mut tx: Vec<u8>) {
        let refused = if name.len() > REQUEST_NAME_MOST {
            Some(format!("a request named in {} bytes refused: a name takes at most {REQUEST_NAME_MOST}", name.len()))
        } else if self.requests.len() >= REQUESTS_KEPT {
            Some(format!("request {name}: refused: {REQUESTS_KEPT} requests wait already"))
        } else {
            self.request_fault(&tx).map(|why| format!("request {name}: refused: {why}"))
        };
        match refused {
            Some(line) => {
                self.to_say.push(line);
                self.keep_said();
            }
            None => {
                name.shrink_to_fit();
                tx.shrink_to_fit();
                self.requests.push_back((name, tx));
            }
        }
    }

    /// Why the members refuse `tx` in every round, if they do
    /// ([`Service::request_of`], [`checks::may_sign`]): it is over the
    /// largest transaction, it does not decode, it is of another network or
    /// the node has no network yet, it has no txId, or its operation is not
    /// one they sign.
    fn request_fault(&self, tx: &[u8]) -> Option<String> {
        if tx.len() > MAX_BODY as usize {
            return Some("a transaction above 60 KiB".into());
        }
        let signed = match SignedTx::decode(tx) {
            Ok(signed) => signed,
            Err(e) => return Some(format!("the transaction does not decode: {e:?}")),
        };
        let Some(network_id) = self.network_id else {
            return Some("no network yet: the node has not stepped".into());
        };
        if network_id != signed.network_id {
            return Some("a transaction of another network".into());
        }
        if let Err(e) = signed.tx_id() {
            return Some(format!("no txId: {e:?}"));
        }
        if !self.cfg.ops.contains(&signed.op_type) {
            return Some(format!("operation {} is not one the members sign", signed.op_type));
        }
        None
    }

    /// Keeps the lines said between steps within [`SAID_KEPT`] lines and
    /// [`SAID_KEPT_BYTES`] bytes: from the first line past either, the
    /// lines are counted, not kept, and the next step says how many. It
    /// runs as each message, each request and each step ends, so only the
    /// lines one of them adds pass the caps, and only for a moment.
    fn keep_said(&mut self) {
        let mut bytes = 0;
        let within = |line: &&String| {
            bytes += line.len();
            bytes <= SAID_KEPT_BYTES
        };
        let kept = self.to_say.iter().take_while(within).count().min(SAID_KEPT);
        self.said_dropped = self.said_dropped.saturating_add(self.to_say.len() - kept);
        self.to_say.truncate(kept);
    }

    fn session(&self, attempt: u32) -> Option<Session> {
        Some(Session { network_id: self.network_id?, champion_id: self.cfg.champion_id, term: self.cfg.term, attempt })
    }

    /// The chain's slot schedule, set once before the first step.
    pub fn set_chain_clock(&mut self, clock: Box<dyn ChainClock + Send>) {
        self.chain_clock = Some(clock);
    }

    /// The node's roster keys, set once before the first step.
    pub fn set_roster_bls(&mut self, bls: Box<dyn RosterBls + Send>) {
        self.roster_bls = Some(bls);
    }

    /// Whether the node has set the chain's slot schedule.
    pub fn has_chain_clock(&self) -> bool {
        self.chain_clock.is_some()
    }

    /// Whether the node has set its roster keys.
    pub fn has_roster_bls(&self) -> bool {
        self.roster_bls.is_some()
    }

    /// A message from the topic. Its checks wait for the step when they
    /// need the seat table or a holder's record, and are made as it comes
    /// when the node has them ([`Service::take_record`],
    /// [`Service::keep_early`]).
    pub fn on_message(&mut self, bytes: &[u8]) {
        match bytes.first() {
            Some(&RECORD) => {
                if let Ok(r) = Record::decode(bytes) {
                    self.take_record(r);
                }
            }
            Some(&PROPOSAL) => {
                if let Ok(p) = Proposal::decode(bytes) {
                    let ours = Some(p.session.network_id) == self.network_id
                        && p.session.champion_id == self.cfg.champion_id
                        && p.session.term == self.cfg.term;
                    // Only the runner's: one that comes before the runner's
                    // record is dropped, and the runner proposes again after
                    // its wait.
                    let runners = self.runner_key() == Some(p.proposer)
                        && crate::msgkey::verify(&p.proposer, &p.signed_digest(), &p.sig);
                    if ours && runners {
                        self.newest_round = self.newest_round.max(p.session.attempt);
                        if self.proposals.len() < PROPOSALS_KEPT {
                            self.proposals.entry(p.session.attempt).or_insert(p);
                        }
                    }
                }
            }
            _ => {
                if let Ok(e) = Envelope::decode(bytes) {
                    self.keep_early(e);
                }
            }
        }
        self.keep_said();
    }

    /// A peer's record as it comes. Before the seat table is fixed, the
    /// first and the newest of each key id are kept, up to [`EARLY_KEPT`]
    /// key ids, and those of seat holders and the runner checked once the
    /// table is ([`Service::keep_unchecked`], [`Service::check_records`]);
    /// a holder sends its record again each wait. With the table fixed,
    /// only a seat holder's or the runner's is taken, and it is checked as
    /// it comes, within its key id's failed checks for the wait, or else at
    /// the next step, once a wait ([`Service::check_or_defer`]). Junk
    /// records take no place a holder's needs until they pass that bound;
    /// past it, junk before and after a holder's record keeps it out for as
    /// long as the junk comes (the module doc's trade). A record with the
    /// digest of one this node holds, come again, is word from its holder,
    /// which sends it each wait: so a holder whose seats send nothing while
    /// no attempt runs is heard from all the same. One with another digest
    /// is checked as well: it may be proof ([`Service::check_record_now`]).
    fn take_record(&mut self, r: Record) {
        if self.network_id.is_some_and(|n| n != r.network_id) {
            return;
        }
        if self.records.get(&r.key_id).is_some_and(|known| known.is_repeat_of(&r)) {
            self.heard_between.insert(r.key_id);
            return;
        }
        let wanted = self.table.as_ref().map(|t| t.holders.contains(&r.key_id) || r.key_id == self.cfg.runner);
        match wanted {
            Some(true) => {
                let mut said = std::mem::take(&mut self.to_say);
                self.check_or_defer(r, self.slot, &mut said);
                self.to_say = said;
            }
            Some(false) => {}
            None => self.keep_unchecked(r),
        }
    }

    /// A record checked now ([`Service::check_record_now`]) while its key
    /// id has had fewer than [`FAILED_PER_WAIT`] failed checks in this wait,
    /// and never if the same bytes failed before ([`FAILED_KEPT`]). Past
    /// the bound it waits, the first and the newest of its key id, for the
    /// next step, where they are checked once a wait; deferred after that
    /// step, it waits for the next wait ([`Service::check_records`]). So
    /// junk records cost this node at most that many checks a key id and
    /// wait as they come and two more at one step, however often the node
    /// steps. A holder's own record, coming after junk, is checked at the
    /// next step, or once that key id's step checks for the wait are spent
    /// at the next wait's first step, unless junk comes after it before
    /// then.
    fn check_or_defer(&mut self, r: Record, slot: u64, log: &mut Vec<String>) {
        let index = self.wait_index();
        if let Some(f) = self.failed.get_mut(&r.key_id) {
            if f.records.contains(&r) {
                return;
            }
            f.roll(index);
            if f.count >= FAILED_PER_WAIT {
                let kept = self.deferred.entry(r.key_id).or_insert_with(|| Vec::with_capacity(2));
                if !kept.contains(&r) {
                    if kept.len() < 2 {
                        kept.push(r);
                    } else {
                        kept[1] = r;
                    }
                }
                return;
            }
        }
        self.check_counted(r, index, slot, log);
    }

    /// A record checked now, its failure counted for its key id in the
    /// wait `index` and its bytes kept ([`Service::check_or_defer`]). Both
    /// callers roll the key id's entry to `index` first ([`Failed::roll`]),
    /// so the count added to is that wait's; a new entry starts at it.
    fn check_counted(&mut self, r: Record, index: u32, slot: u64, log: &mut Vec<String>) {
        if !self.check_record_now(r.clone(), slot, log) {
            return;
        }
        let f = self.failed.entry(r.key_id).or_insert_with(|| Failed {
            index,
            count: 0,
            drained: false,
            records: VecDeque::new(),
        });
        f.count = f.count.saturating_add(1);
        // The oldest out first, so the deque never grows past its 16.
        if f.records.len() >= FAILED_KEPT {
            f.records.pop_front();
        }
        f.records.push_back(r);
    }

    /// Keeps a record until the seat table is fixed: the first of its key
    /// id and the newest after it, up to [`EARLY_KEPT`] key ids. Junk sent
    /// after a holder's record can't push that record out, and junk sent
    /// before it can't keep it out, so junk has to come both first and
    /// last. A copy of a kept record in the same bytes takes no place; one
    /// in other signature bytes does, as it may be the one whose signature
    /// holds.
    fn keep_unchecked(&mut self, r: Record) {
        if self.unchecked.len() >= EARLY_KEPT && !self.unchecked.contains_key(&r.key_id) {
            return;
        }
        let kept = self.unchecked.entry(r.key_id).or_insert_with(|| Vec::with_capacity(2));
        if kept.contains(&r) {
            return;
        }
        if kept.len() < 2 {
            kept.push(r);
        } else {
            kept[1] = r;
        }
    }

    /// A peer's envelope as it comes, kept until it is filed
    /// ([`Service::file_early`]): only this network's, champion's and
    /// term's, from a seat of the committee, no larger than its kind's cap
    /// ([`crate::wire::body_cap`]), and once the key exists only a signing
    /// message: lists and endorsements, which serve key creation alone, are
    /// refused then too. Once the table is fixed and the holder's record
    /// checked, its signature is checked as it comes, and one that fails is
    /// refused, said once for its seat and attempt if the attempt is filed
    /// and not at all if not, so the said causes stay within the attempts
    /// filed. One for an attempt or round this node didn't file as the last
    /// step ended ([`Service::filing`]) is dropped, though a proposal since
    /// may have named a newer round: if its signature holds it is word from
    /// its holder, heard at the next step, and a round 2 is checked
    /// ([`Service::heard_from`]). An honest runner proposes the round after
    /// the newest, inside the window; one that proposes further ahead loses
    /// its rounds' messages until a step adopts the round.
    /// A list or an endorsement whose signature holds doesn't wait: it is
    /// word from its holder, heard at the next step, and goes to its turns
    /// as it comes if they are kept ([`Service::take_for_turns`]). Its turns
    /// keep one list a turn and one endorsement a turn and holder, so a
    /// holder's endorsements of any number of turns between two steps are
    /// all kept, where the queue would keep two. It is taken at the time of
    /// the last step, as is all that comes between steps: the next attempt
    /// is the one the records run then ([`Service::next_to_start`]), and a
    /// list carries that time as its arrival, which
    /// [`crate::lists::weigh_first`] compares with the first quarter's end:
    /// under one step before it came, where one that waits here carries the
    /// next step's time, under one step after. Which turns a step keeps goes
    /// by turn number alone, not by time. Only a list or an endorsement
    /// whose holder's record isn't here yet waits, as below, and goes to
    /// its turns at the first step that holder's record is here
    /// ([`Service::file_early`]). The node's own go to its turns in the
    /// step that sends them.
    /// Each seat, kind and attempt keeps [`EARLY_PER_KEY`]: the first, and
    /// one other. A checked one takes the other place from the one there;
    /// an unchecked one takes no place that is filled. So junk naming a
    /// seat takes at most two places, and none once its holder's record is
    /// here. A dealer's checked answer that a checked one here covers is
    /// dropped, and one that grows a checked one here takes its place, as
    /// [`Inbox::add`] keeps answers: so of a dealer's answers that come
    /// between two steps, in any order, the one that covers the others is
    /// filed, and a version it doesn't cover stays beside it as proof.
    fn keep_early(&mut self, e: Envelope) {
        let (seats, threshold) = (self.cfg.seats, self.cfg.threshold);
        let ours = e.session.champion_id == self.cfg.champion_id
            && e.session.term == self.cfg.term
            && self.network_id.is_none_or(|n| n == e.session.network_id)
            && e.seat < seats
            && e.body.len() <= crate::wire::body_cap(e.kind, seats, threshold);
        if !ours || (for_key_creation(e.kind) && self.key.is_some()) {
            return;
        }
        let holder = self.holder_of(e.seat);
        let (from, to) = self.filing;
        let filed = (from..=to).contains(&e.session.attempt);
        let verified = match holder.and_then(|h| self.records.get(&h)).map(|r| r.message_key) {
            Some(key) if e.verify(&key).is_err() => {
                if filed {
                    let cause = Said::BadSignature(e.seat, e.session.attempt);
                    say_once(&mut self.said, &mut self.to_say, cause, || bad_signature(&e));
                }
                return;
            }
            Some(_) => true,
            None => false,
        };
        if let Some(holder) = holder.filter(|_| verified && matches!(e.kind, Kind::List | Kind::Endorse)) {
            let mut said = std::mem::take(&mut self.to_say);
            self.heard_from(&e, holder, self.slot, &mut said);
            self.take_for_turns(&e, holder, self.slot, &mut said);
            self.to_say = said;
            self.heard_between.insert(holder);
            return;
        }
        if !filed {
            if let Some(holder) = holder.filter(|_| verified) {
                let mut said = std::mem::take(&mut self.to_say);
                self.heard_from(&e, holder, self.slot, &mut said);
                self.to_say = said;
                self.heard_between.insert(holder);
            }
            return;
        }
        let since = self.slot;
        let kept =
            self.early.entry((e.seat, e.kind, e.session.attempt)).or_insert_with(|| Vec::with_capacity(EARLY_PER_KEY));
        if kept.iter().any(|k| k.e == e) {
            return;
        }
        let early = Early { e, since, verified };
        if verified && early.e.kind == Kind::Answer {
            let grows = |k: &Early| if k.verified { crate::wire::answer_grows(&k.e.body, &early.e.body) } else { None };
            if kept.iter().any(|k| grows(k) == Some(false)) {
                return;
            }
            if let Some(i) = kept.iter().position(|k| grows(k) == Some(true)) {
                kept[i] = early;
                return;
            }
        }
        if kept.len() < EARLY_PER_KEY {
            kept.push(early);
        } else if verified {
            kept[EARLY_PER_KEY - 1] = early;
        }
    }

    /// The holder of `seat`, once the table is fixed.
    fn holder_of(&self, seat: Seat) -> Option<B32> {
        self.table.as_ref().and_then(|t| t.holders.get(usize::from(seat))).copied()
    }

    /// One step: records checked and sent, the table fixed, the chain's
    /// final CHAMPION_LIST records taken ([`Service::take_lists`]), key
    /// creation and signing moved on as far as the messages allow. Every
    /// envelope the step publishes is filed here at the next step, as a
    /// peer's is: the topic doesn't hand a node its own messages back. One
    /// whose seat's holder has no checked record is dropped, and that is
    /// said once.
    /// Before its own messages are kept, the step fixes the window filed
    /// until the next step ([`Service::filing`]) and prunes again: key
    /// creation or signing may have moved the window since the first prune,
    /// and what waits outside it goes now, not a step later.
    pub fn step<R: RngCore + CryptoRng>(&mut self, reading: &Reading, rng: &mut R) -> Out {
        let mut out = Out::default();
        out.log.append(&mut self.to_say);
        let unsaid = std::mem::take(&mut self.said_dropped);
        if unsaid > 0 {
            out.log.push(format!("{unsaid} more lines said since the last step: not kept"));
        }
        for holder in std::mem::take(&mut self.heard_between) {
            self.heard_at.insert(holder, reading.slot);
        }
        if self.network_id.is_none() {
            self.network_id = Some(reading.network_id);
        }
        self.slot = reading.slot;
        if self.table.is_none() {
            if let Some(draw) = &reading.draw {
                self.fix_table(draw, reading.slot, &mut out);
            }
        }
        if self.timeline.is_none() {
            self.start_timeline(&mut out);
        }
        self.take_lists(&reading.final_lists, &mut out);
        self.check_records(reading.slot, &mut out);
        out.publish.append(&mut self.relay);
        self.send_records(reading.slot, &mut out);
        self.file_early(reading.slot, &mut out);
        self.prune();
        if self.key.is_none() {
            self.create(reading.slot, rng, &mut out);
            self.check_partials();
            self.list_in_turn(reading.slot, &mut out);
            self.endorse_in_turns(reading.slot, &mut out);
            self.note_held(&mut out);
            self.list_second_in_turn(reading.slot, &mut out);
            self.endorse_second_in_turns(reading.slot, &mut out);
            self.note_second_held(&mut out);
        } else {
            self.say_key(reading, &mut out.log);
            self.run_signing(reading, rng, &mut out);
        }
        self.filing = self.filed();
        self.prune();
        self.send_again(&mut out);
        self.send_turns_again(&mut out);
        let own: Vec<Envelope> = out.publish.iter().filter_map(|m| Envelope::decode(m).ok()).collect();
        self.keep_own(&own);
        let (filed, dropped): (Vec<Envelope>, Vec<Envelope>) =
            own.into_iter().partition(|e| self.record_checked(e.seat));
        if !dropped.is_empty() && !self.unfiled_said {
            out.log.push("own messages not filed: this node's record isn't checked".into());
            self.unfiled_said = true;
        }
        for e in filed {
            self.keep_early(e);
        }
        out.gate = self.gate_changed();
        self.keep_said();
        out
    }

    /// Keeps this node's messages of key creation in the running attempt,
    /// the newest of each kind and seat, for [`Service::send_again`]. A
    /// dealer's answer that grows takes the place of the one before.
    fn keep_own(&mut self, own: &[Envelope]) {
        let Some(attempt) = self.creation.as_ref().map(|c| c.params.session.attempt) else { return };
        let creation =
            |k: Kind| matches!(k, Kind::Round1 | Kind::Round2 | Kind::Complaint | Kind::Answer | Kind::Result);
        for e in own.iter().filter(|e| e.session.attempt == attempt && creation(e.kind)) {
            self.own_sent.insert((e.kind, e.seat), e.clone());
        }
    }

    /// Each time the wait index moves on ([`Service::wait_index`]), this
    /// node sends its messages of the running attempt again: the same
    /// signed messages under the new index, so new bytes that hosts and
    /// gossip pass on. Each goes out again at most a wait after it went
    /// out, and the index moves on at the same slot on every node,
    /// so a peer whose wait began with this node's has it again before
    /// that wait ends, unless the attempt began just after the index moved
    /// on. A peer that lost one, to gossip or to junk that filled its
    /// places before the holder's record reached it
    /// ([`Service::keep_early`]), files it then; a peer that holds it takes
    /// it as a repeat. Nothing a peer sends makes a node send again, and
    /// nothing goes out again once the key exists. Signing rounds are not
    /// sent again: a lost commitment or share costs that round.
    fn send_again(&mut self, out: &mut Out) {
        let index = self.wait_index();
        // The key ends the attempt that made it: no creation runs then.
        let Some(c) = self.creation.as_mut() else {
            self.own_sent.clear();
            return;
        };
        if c.sent_index == index {
            return;
        }
        c.sent_index = index;
        let attempt = c.params.session.attempt;
        self.own_sent.retain(|_, e| e.session.attempt == attempt);
        for e in self.own_sent.values() {
            out.send(e.encode_with(index));
        }
    }

    /// Whether the record of `seat`'s holder is checked here.
    fn record_checked(&self, seat: Seat) -> bool {
        self.holder_of(seat).is_some_and(|h| self.records.contains_key(&h))
    }

    /// Fixes the seat table from the draw's facts `draw`, at `slot`. A step
    /// calls it while no table is fixed, before [`Service::take_lists`]
    /// reads the draw's block, so the table a draw's records name is fixed
    /// before they are read. A draw whose table can't be fixed gets no key
    /// creation, said once ([`Said::NoTable`]).
    fn fix_table(&mut self, draw: &DrawFacts, slot: u64, out: &mut Out) {
        let Some(network_id) = self.network_id else { return };
        let input = DrawInput {
            network_id,
            champion_id: self.cfg.champion_id,
            term: self.cfg.term,
            roster_day: draw.roster_day,
            mix: draw.mix,
        };
        let entries: Vec<RosterEntry> = draw.entries.iter().map(|(e, _)| *e).collect();
        let fixed = seats::draw(&input, &entries, self.cfg.seats)
            .and_then(|table| seats::seat_keys(&entries, &table))
            .map(|holders| (seats::seat_table_hash(&input, &holders), holders));
        match fixed {
            Ok((hash, holders)) => {
                let bls = draw
                    .entries
                    .iter()
                    .filter(|(e, _)| e.key_id == self.cfg.runner || holders.contains(&e.key_id))
                    .map(|(e, k)| (e.key_id, *k))
                    .collect();
                let mine: Vec<Seat> = self.own_seats(&holders);
                out.log.push(format!(
                    "seat table {} (roster day {}, {} entries, {} seats, threshold {}): this node holds {} seats {:?}",
                    hex(&hash),
                    draw.roster_day,
                    entries.len(),
                    self.cfg.seats,
                    self.cfg.threshold,
                    mine.len(),
                    mine
                ));
                let (start_ms, start_slot) = (draw.start_ms, draw.start_slot);
                self.table = Some(Table { input, holders, hash, bls, fixed: slot, start_ms, start_slot });
                out.log.push(format!(
                    "floor schedule from {start_ms} ms of the chain's time; no attempt before slot {start_slot}"
                ));
            }
            Err(e) => {
                let why = e.to_string();
                say_once(&mut self.said, &mut out.log, Said::NoTable(why.clone()), || format!("no seat table: {why}"));
            }
        }
    }

    /// The draw's [`Timeline`]: its attempts from attempt 0 at the slot the
    /// table's first attempt starts at, with no holder out, on the chain's
    /// slot schedule. Made once the table is fixed and the schedule set; a
    /// draw the timeline can't read is said once.
    fn start_timeline(&mut self, out: &mut Out) {
        let (Some(table), Some(network_id), Some(clock)) =
            (self.table.as_ref(), self.network_id, self.chain_clock.as_deref())
        else {
            return;
        };
        let draw = Draw {
            network_id,
            champion: self.cfg.champion_id,
            term: self.cfg.term,
            seat_table: table.hash,
            holders: table.holders.clone(),
            bls: table.bls.iter().filter(|&(k, _)| table.holders.contains(k)).map(|(k, b)| (*k, *b)).collect(),
            threshold: self.cfg.threshold,
            began_ms: table.start_ms,
        };
        match Timeline::new(draw, 0, table.start_slot, BTreeSet::new(), clock) {
            Ok(timeline) => self.timeline = Some(timeline),
            Err(e) => {
                let why = e.to_string();
                say_once(&mut self.said, &mut out.log, Said::NoTimeline(why.clone()), || {
                    format!("CHAMPION_LIST records not taken: the draw's timeline can't be read: {why}")
                });
            }
        }
    }

    /// Takes the CHAMPION_LIST records of `lists`, those of the finalized
    /// blocks after the last one taken, into the draw's [`Timeline`] in
    /// finalized order, notes every block through the last one read as
    /// read, and names that block as taken ([`Out::final_lists_to`]). It
    /// takes them only where it can read each: with the table fixed, the
    /// chain's slot schedule and the node's roster keys set, and `lists`
    /// starting at the block after the last one taken. Otherwise it takes
    /// none, and the node reads them again from that block; a schedule or
    /// roster keys not set, or a reading that starts at another block, is
    /// said when the wait starts or its reason changes, naming both blocks
    /// for a reading, and the step that takes them again says so. Each
    /// deciding record is logged, and those that count for nothing are
    /// counted by why. Up to [`REFUSED_NAMED`] of those a step are named by
    /// slot and place: those refused for a reason other than order, attempt
    /// or a decided step. Key creation follows them ([`Service::follow_records`],
    /// [`Service::begin_attempt`], [`Service::first_named`]).
    fn take_lists(&mut self, lists: &ListRecords, out: &mut Out) {
        out.final_lists_to = self.lists_taken;
        let Some(through) = lists.through else { return };
        let wait = if self.roster_bls.is_none() {
            Some(ListsWait::RosterKeys)
        } else if self.chain_clock.is_none() {
            Some(ListsWait::Schedule)
        } else if lists.after != self.lists_taken {
            Some(ListsWait::Elsewhere(lists.after))
        } else {
            None
        };
        if let Some(wait) = wait {
            if self.lists_wait != Some(wait) {
                out.log.push(format!("CHAMPION_LIST records not taken: {}", wait.says(self.lists_taken)));
                self.lists_wait = Some(wait);
            }
            return;
        }
        let (Some(timeline), Some(clock), Some(bls)) =
            (self.timeline.as_mut(), self.chain_clock.as_deref(), self.roster_bls.as_deref())
        else {
            return;
        };
        if self.lists_wait.take().is_some() {
            let from = reading_start(lists.after);
            out.log.push(format!("CHAMPION_LIST records taken again: the reading starts {from}"));
        }
        let mut refused: Vec<(Refused, u32)> = Vec::new();
        let mut named = 0;
        for record in &lists.records {
            match timeline.read(record, clock, bls) {
                Ok(step) => out.log.push(format!(
                    "attempt {}'s {} list decided by its record at slot {}, place {}, turn {}",
                    record.body.attempt,
                    if step == Step::First { "first" } else { "second" },
                    record.slot,
                    record.index,
                    record.body.turn
                )),
                Err(why) => {
                    if !matches!(why, Refused::Order | Refused::Attempt | Refused::Decided) && named < REFUSED_NAMED {
                        named += 1;
                        out.log.push(format!(
                            "CHAMPION_LIST record at slot {}, place {} counts for nothing: {why}",
                            record.slot, record.index
                        ));
                    }
                    match refused.iter_mut().find(|(r, _)| *r == why) {
                        Some((_, n)) => *n = n.saturating_add(1),
                        None => refused.push((why, 1)),
                    }
                }
            }
        }
        timeline.read_through(through.0, clock);
        if !refused.is_empty() {
            let counts: Vec<String> = refused.iter().map(|(why, n)| format!("{n} as {why}")).collect();
            out.log.push(format!(
                "CHAMPION_LIST records through slot {} that count for nothing: {}",
                through.0,
                counts.join(", ")
            ));
        }
        self.lists_taken = Some(through);
        out.final_lists_to = self.lists_taken;
    }

    fn own_seats(&self, holders: &[B32]) -> Vec<Seat> {
        (0..self.cfg.seats).filter(|s| self.own.contains(&holders[usize::from(*s)])).collect()
    }

    /// The records that waited past their key id's failed checks, each
    /// checked unless the same bytes failed before, at the first step that
    /// finds them in a wait; at a later step of that wait they wait on, for
    /// the next wait ([`Service::check_or_defer`]). Then the records that
    /// waited for the table ([`Service::take_record`]) and this node's own
    /// ([`Service::send_records`]) of seat holders and the runner, each
    /// checked or deferred as one that comes, the first of a key id before
    /// the newest. The others are dropped unchecked, as after the table: so
    /// the table's step checks at most two records a holder and the runner,
    /// however many roster key ids sent records before it.
    fn check_records(&mut self, slot: u64, out: &mut Out) {
        let Some(table) = &self.table else { return };
        let wanted: BTreeSet<B32> = table.holders.iter().copied().chain([self.cfg.runner]).collect();
        let index = self.wait_index();
        for (key_id, kept) in std::mem::take(&mut self.deferred) {
            let drained = self.failed.get_mut(&key_id).is_some_and(|f| {
                f.roll(index);
                std::mem::replace(&mut f.drained, true)
            });
            if drained {
                self.deferred.insert(key_id, kept);
                continue;
            }
            for r in kept {
                if self.failed.get(&key_id).is_some_and(|f| f.records.contains(&r)) {
                    continue;
                }
                self.check_counted(r, index, slot, &mut out.log);
            }
        }
        for r in std::mem::take(&mut self.unchecked).into_values().flatten() {
            if !wanted.contains(&r.key_id) {
                continue;
            }
            self.check_or_defer(r, slot, &mut out.log);
        }
    }

    /// A record whose key holds a seat, checked against the roster's BLS
    /// key and refused if a key in it is unusable ([`Record::keys_usable`]).
    /// A record, new or one with the digest of the held one, says its
    /// holder is live. A failing signature, or a key that is unusable, is
    /// said once per key id. A record with another digest than the held
    /// one's that passes both checks is proof its holder signed two
    /// records: the pair is kept, passed on at the next step, and every
    /// seat of the holder is out for the term. A key with a pair kept takes
    /// no further record. Says whether a check ran and refused the record.
    fn check_record_now(&mut self, r: Record, slot: u64, log: &mut Vec<String>) -> bool {
        let (Some(table), Some(network_id)) = (&self.table, self.network_id) else { return false };
        if r.network_id != network_id {
            return false;
        }
        let digest = r.signed_digest();
        if let Some(known) = self.records.get(&r.key_id) {
            if known.is_repeat_of(&r) {
                self.heard_at.insert(r.key_id, slot);
                return false;
            }
            if self.two_records.contains_key(&r.key_id) {
                return false;
            }
        }
        let Some(bls) = table.bls.get(&r.key_id) else { return false };
        if !(self.check_record)(bls, &digest, &r.sig) {
            say_once(&mut self.said, log, Said::BadRecord(r.key_id), || {
                format!(
                    "record of validator key {} refused: its signature fails; said once for the key",
                    hex(&r.key_id)
                )
            });
            true
        } else if !r.keys_usable() {
            say_once(&mut self.said, log, Said::UnusableRecord(r.key_id), || {
                format!(
                    "record of validator key {} refused: a key in it is no usable point; said once for the key",
                    hex(&r.key_id)
                )
            });
            true
        } else if let Some(known) = self.records.get(&r.key_id).cloned() {
            let key_id = r.key_id;
            let seats: Vec<Seat> = (0..self.cfg.seats).filter(|s| table.holders[usize::from(*s)] == key_id).collect();
            log.push(format!(
                "validator key {} signed two records: proof its holder cheated; seats {seats:?} out for the term",
                hex(&key_id)
            ));
            let counter = self.wait_index();
            self.relay.push(known.encode_with(counter));
            self.relay.push(r.encode_with(counter));
            self.two_records.insert(key_id, [known, r]);
            self.out_for_term.extend(seats);
            false
        } else {
            log.push(format!("record of validator key {} checked", hex(&r.key_id)));
            self.heard_at.insert(r.key_id, slot);
            self.record_at.insert(r.key_id, slot);
            self.records.insert(r.key_id, r);
            false
        }
    }

    /// The validator keys proven to have signed two records, each with its
    /// pair, the held one first ([`Service::check_record_now`]). Their
    /// seats are out for the term.
    pub fn two_records(&self) -> &BTreeMap<B32, [Record; 2]> {
        &self.two_records
    }

    /// What the gate checks the topic's messages against
    /// ([`crate::gate::check`]): the network id, the committee and its
    /// table, each checked record's message key and digest, and the
    /// validator keys proven to have signed two records. None until the
    /// network id is set.
    pub fn gate_view(&self) -> Option<GateView> {
        let mut view = GateView::genesis(self.network_id?, &self.cfg);
        if let (Some(t), Some(c)) = (&self.table, view.committees.get_mut(&(self.cfg.champion_id, self.cfg.term))) {
            c.holders = t.holders.clone();
        }
        view.keys = self.records.iter().map(|(k, r)| (*k, r.message_key)).collect();
        view.digests = self.records.iter().map(|(k, r)| (*k, r.signed_digest())).collect();
        view.two_records = self.two_records.keys().copied().collect();
        Some(view)
    }

    /// The view, if it changed since the last one given: the network id and
    /// the table are set once, and records and pairs are only added.
    fn gate_changed(&mut self) -> Option<GateView> {
        let held = (self.table.is_some(), self.records.len(), self.two_records.len());
        if self.network_id.is_none() || self.gate_sent == Some(held) {
            return None;
        }
        self.gate_sent = Some(held);
        self.gate_view()
    }

    /// The seats of the holders proven to have signed two records.
    fn seats_of_two_records(&self) -> BTreeSet<Seat> {
        let Some(table) = &self.table else { return BTreeSet::new() };
        (0..self.cfg.seats).filter(|s| self.two_records.contains_key(&table.holders[usize::from(*s)])).collect()
    }

    /// This node's records, at the start and again each wait until the key
    /// exists, for peers that came late. Each goes out only once it is on
    /// disk with its keys: one whose save fails waits for the next wait.
    fn send_records(&mut self, slot: u64, out: &mut Out) {
        let Some(network_id) = self.network_id else { return };
        if self.key.is_some() || self.records_sent_at.is_some_and(|t| slot < t.saturating_add(schedule::WAIT_SLOTS)) {
            return;
        }
        self.records_sent_at = Some(slot);
        let (mk, ek) = (self.message_key.public(), self.enc_key.public());
        for key_id in self.own.clone() {
            match (self.sign_record)(&network_id, &key_id, &mk, &ek) {
                Some(sig) => {
                    let r = Record { network_id, key_id, message_key: mk, enc_key: ek, sig };
                    if !self.saved.contains(&key_id) {
                        if let Err(e) = (self.save_record)(&r, &self.keys) {
                            out.log
                                .push(format!("record of validator key {} not saved, so not sent: {e}", hex(&key_id)));
                            continue;
                        }
                        self.saved.insert(key_id);
                    }
                    out.publish.push(r.encode_with(self.wait_index()));
                    // This node's own record takes its key id's first place, past the cap.
                    let kept = self.unchecked.entry(r.key_id).or_insert_with(|| Vec::with_capacity(2));
                    if kept.first() != Some(&r) {
                        // The newest peer record out first, so the place stays two.
                        kept.truncate(1);
                        kept.insert(0, r);
                    }
                }
                None => out.log.push(format!("validator key {} signed no record", hex(&key_id))),
            }
        }
    }

    /// Envelopes kept until the table and their holder's record are known
    /// ([`Service::keep_early`]), checked and filed by attempt. Each is
    /// word from its holder ([`Service::heard_from`]). One whose holder's
    /// record hasn't come within two waits of the later of its coming and
    /// the table's fixing is dropped: a holder sends its record each wait,
    /// so only junk, or a holder this node can't check, waits that long.
    /// So is one whose holder's record isn't here once its attempt or
    /// round falls out of the ones filed. The inboxes of attempts or rounds
    /// no longer filed go first, so they hold no place in [`INBOXES_KEPT`]
    /// that a round filed now needs. With them gone, the cap of
    /// [`INBOXES_KEPT`] new inboxes is a backstop that refuses nothing: the
    /// attempts or rounds filed are at most that many, and only their
    /// inboxes stay. A pair of versions is logged once the filing ends, and
    /// only if it still stands: a dealer's answer filed after the pair can
    /// cover the second version and end it ([`Inbox::add`]).
    fn file_early(&mut self, slot: u64, out: &mut Out) {
        let (Some(fixed), Some(network_id)) = (self.table.as_ref().map(|t| t.fixed), self.network_id) else {
            return;
        };
        let (from, to) = self.filed();
        self.inboxes.retain(|k, _| (from..=to).contains(k));
        let two_waits = 2 * schedule::WAIT_SLOTS;
        let mut keep: BTreeMap<(Seat, Kind, u32), Vec<Early>> = BTreeMap::new();
        let mut paired: Vec<(Seat, Kind, u32)> = Vec::new();
        for (place, kept) in std::mem::take(&mut self.early) {
            for Early { e, since, verified } in kept {
                if e.session.network_id != network_id {
                    continue;
                }
                let Some(holder) = self.holder_of(e.seat) else { continue };
                let Some(message_key) = self.records.get(&holder).map(|r| r.message_key) else {
                    let filed = (from..=to).contains(&e.session.attempt);
                    if filed && slot < since.max(fixed).saturating_add(two_waits) {
                        let waits = keep.entry(place).or_insert_with(|| Vec::with_capacity(EARLY_PER_KEY));
                        waits.push(Early { e, since, verified });
                    }
                    continue;
                };
                if !verified && e.verify(&message_key).is_err() {
                    let cause = Said::BadSignature(e.seat, e.session.attempt);
                    say_once(&mut self.said, &mut out.log, cause, || bad_signature(&e));
                    continue;
                }
                self.heard_from(&e, holder, slot, &mut out.log);
                if matches!(e.kind, Kind::List | Kind::Endorse) {
                    self.take_for_turns(&e, holder, slot, &mut out.log);
                    continue;
                }
                let filed = (from..=to).contains(&e.session.attempt);
                if !filed || (self.inboxes.len() >= INBOXES_KEPT && !self.inboxes.contains_key(&e.session.attempt)) {
                    continue;
                }
                let inbox = self.inboxes.entry(e.session.attempt).or_insert_with(|| Inbox::new(e.session));
                let (kind, seat, attempt) = (e.kind, e.seat, e.session.attempt);
                let added = inbox.add(e);
                if added == Added::Equivocation {
                    paired.push((seat, kind, attempt));
                }
                if added == Added::New {
                    if let Some(c) = self.creation.as_mut().filter(|c| c.params.session.attempt == attempt) {
                        let came = match kind {
                            Kind::Round1 => Some(&mut c.round1_came),
                            Kind::Round2 => Some(&mut c.round2_came),
                            _ => None,
                        };
                        if let Some(came) = came {
                            came.entry(seat).or_insert(slot);
                        }
                    }
                }
            }
        }
        for (seat, kind, attempt) in paired {
            let pairs = self.inboxes.get(&attempt).map(Inbox::evidence).unwrap_or_default();
            if pairs.iter().any(|(first, _)| first.seat == seat && first.kind == kind) {
                out.log.push(format!(
                    "seat {seat} sent two versions of its {kind:?} message: evidence kept, {} pairs",
                    pairs.len()
                ));
            }
        }
        self.early = keep;
    }

    /// A list or an endorsement of `holder`'s with its signature checked, as
    /// it comes ([`Service::keep_early`]) or at the first step its holder's
    /// record is here ([`Service::file_early`]), weighed at `slot`: kept
    /// by turn in the first step of the attempt this node runs ([`Turns`]),
    /// or of the next attempt it would start ([`Service::ahead`]), or, if
    /// its first byte names the second step, in the second step of the
    /// attempt this node runs, once it dealt there ([`Creation::second`]);
    /// never in the inbox, as a seat sends one of each a turn. One of any
    /// other attempt or step, or once the key exists, is dropped: a second
    /// step's that comes before this node deals comes again within a turn
    /// ([`Service::send_turns_again`]). Two lists from one lister for one
    /// turn are signed proof that its holder cheated, and every seat of
    /// that holder is out for the term, as for two records
    /// ([`Service::seats_of_two_records`]); the attempt goes on, as the
    /// turn counts neither list. Two endorsements from one holder in one
    /// turn prove nothing and put nobody out ([`Turns::take_endorsement`]).
    /// Where a new list or endorsement of the running attempt comes, the
    /// partials it lets this node check are checked then
    /// ([`Service::check_partials`]). All it logs is the proof of two
    /// lists, once for each turn of a step it keeps.
    fn take_for_turns(&mut self, e: &Envelope, holder: B32, slot: u64, log: &mut Vec<String>) {
        if self.key.is_some() {
            return;
        }
        let attempt = e.session.attempt;
        let running = self.creation.as_ref().is_some_and(|c| c.params.session.attempt == attempt);
        let next = !running && attempt == self.next_to_start();
        if next && self.ahead.as_ref().is_none_or(|t| t.session().attempt != attempt) {
            self.ahead = self.turns_ahead(attempt);
        }
        let second = e.body.first().and_then(|code| Step::from_code(*code)) == Some(Step::Second);
        let turns = match &mut self.creation {
            Some(c) if running && second => match c.second.as_mut() {
                Some(t) => t,
                None => return,
            },
            Some(c) if running => &mut c.first,
            _ if second => return,
            _ => match self.ahead.as_mut() {
                Some(t) if t.session().attempt == attempt => t,
                _ => return,
            },
        };
        let taken = match e.kind {
            Kind::List => turns.take_list(e, slot),
            Kind::Endorse => turns.take_endorsement(e),
            _ => return,
        };
        if running && matches!(taken, Taken::New) {
            self.check_partials();
        }
        let Taken::TwoVersions(earlier) = taken else { return };
        let seats: Vec<Seat> = self
            .table
            .as_ref()
            .map(|t| t.holders.iter().zip(0..).filter_map(|(h, s)| (*h == holder).then_some(s)).collect())
            .unwrap_or_default();
        log.push(format!(
            "seat {} sent two versions of its {:?} message for one turn of attempt {}, {} and {}: seats {seats:?} out \
             for the term",
            e.seat,
            e.kind,
            e.session.attempt,
            hex(&lists::message_hash(&earlier)),
            hex(&lists::message_hash(e))
        ));
        self.out_for_term.extend(seats);
    }

    /// This node's first list, once in each turn one of its seats lists in:
    /// while the running attempt's first step holds no list, from round 1's
    /// end, once its round 1s of the attempt were saved
    /// ([`Creation::round1s_saved`]), when the turn its clock is in has a
    /// seat of this node's, not out for the term, as lister
    /// ([`Turns::my_turn`]). The list names each seat whose round 1 was
    /// filed here within the first half of round 1's wait, not out for the
    /// term, whose holder's record this node holds, with its round 1's hash,
    /// and every record it holds of the table but those of a holder proven
    /// to have two ([`lists::first_list`]). It is signed by the turn's
    /// lister seat, goes out under the turn index, and goes to the step's
    /// turns as it goes out ([`Service::keep_early`]).
    fn list_in_turn(&mut self, slot: u64, out: &mut Out) {
        let (Some(table), Some(c)) = (&self.table, self.creation.as_ref().filter(|c| c.round1s_saved)) else { return };
        let own: Vec<Seat> =
            self.own_seats(&table.holders).into_iter().filter(|s| !self.out_for_term.contains(s)).collect();
        let Some(turn) = c.first.my_turn(slot, &own) else { return };
        let session = c.params.session;
        let held = self.first_held(c);
        let facts = first_facts(&held, &self.out_for_term, c, table.start_slot);
        let list = lists::first_list(turn, &table.holders, &facts);
        let lister = lists::lister(turn, self.cfg.seats);
        out.send(list.encode().and_then(|body| self.turns_envelope(session, Kind::List, lister, body)));
        if let Some(c) = self.creation.as_mut() {
            c.first.note_listed(turn);
        }
    }

    /// What this node holds of the running attempt `c` that a first list
    /// is made or weighed by ([`FirstHeld`]).
    fn first_held(&self, c: &Creation) -> FirstHeld {
        let session = c.params.session;
        let round1 = self
            .bodies(session.attempt, Kind::Round1)
            .into_iter()
            .filter_map(|(s, body)| {
                let at = *c.round1_came.get(&s)?;
                Some((s, lists::Heard { at, hashes: vec![Envelope::digest(&session, Kind::Round1, s, &body)] }))
            })
            .collect();
        let records = self
            .records
            .iter()
            .map(|(k, r)| (*k, (lists::record_hash(r), self.record_at.get(k).copied().unwrap_or(0))))
            .collect();
        FirstHeld { round1, records, two_records: self.two_records.keys().copied().collect() }
    }

    /// This node's endorsements of the running attempt's first lists, under
    /// each of its holders' lowest seat not out for the term, once its round
    /// 1s of the attempt were saved: of each turn's list, up to the turn its
    /// clock is in, while no list holds, once a turn, as
    /// [`lists::weigh_first`] finds by what it holds ([`Turns::endorse`]).
    /// A list it refuses it says it refused, once. One whose messages or
    /// records it lacks it weighs again at each step, and asks for nothing:
    /// the messages come again each wait or turn
    /// ([`Service::send_again`], [`Service::send_turns_again`]).
    /// Each goes with its holder's partial ([`Service::send_endorsements`]).
    fn endorse_in_turns(&mut self, slot: u64, out: &mut Out) {
        let (Some(table), Some(c)) = (&self.table, self.creation.as_ref().filter(|c| c.round1s_saved)) else { return };
        let signers: Vec<(Seat, B32)> = self
            .own
            .iter()
            .filter_map(|key| Some((Seat::try_from(table.holders.iter().position(|h| h == key)?).ok()?, *key)))
            .filter(|(s, _)| !self.out_for_term.contains(s))
            .collect();
        if signers.is_empty() {
            return;
        }
        let session = c.params.session;
        let holders = table.holders.clone();
        let held = self.first_held(c);
        let facts = first_facts(&held, &self.out_for_term, c, table.start_slot);
        let Some(c) = self.creation.as_mut() else { return };
        let endorsing =
            c.first.endorse(slot, |list, arrived| lists::weigh_first(list, arrived, slot, &holders, &facts));
        for (turn, why) in &endorsing.refused {
            out.log.push(format!(
                "key creation attempt {}: the first list of turn {turn} not endorsed: {why}",
                session.attempt
            ));
        }
        self.send_endorsements(Step::First, &endorsing.endorse, &signers, out);
    }

    /// Says when a first list of the running attempt comes to hold, and
    /// when the one that holds changes, as earlier endorsements arrive or a
    /// turn's lister proves to have sent two ([`Turns::held`]). A hold
    /// decides nothing: the node deals under the list the chain's first
    /// record names ([`Service::first_named`]). First it closes the turns
    /// before the one that holds, once a turn of slots has passed since it
    /// first saw that list hold ([`Turns::close`]).
    fn note_held(&mut self, out: &mut Out) {
        let slot = self.slot;
        let Some(c) = self.creation.as_mut() else { return };
        c.first.close(slot);
        let now = c.first.held().map(|(turn, hash, list)| (turn, hash, list.seats.len()));
        let was = c.held;
        if now.map(|(turn, hash, _)| (turn, hash)) == was {
            return;
        }
        c.held = now.map(|(turn, hash, _)| (turn, hash));
        let attempt = c.params.session.attempt;
        out.log.push(match (was, now) {
            (None, Some((turn, _, n))) => {
                format!("key creation attempt {attempt}: the first list of turn {turn} holds, {n} seats on it")
            }
            (Some((from, _)), Some((turn, _, n))) => format!(
                "key creation attempt {attempt}: the first list that holds is turn {turn}'s now, not turn \
                 {from}'s; {n} seats on it"
            ),
            (Some((from, _)), None) => {
                format!("key creation attempt {attempt}: turn {from}'s first list holds no more")
            }
            (None, None) => return,
        });
    }

    /// This node's second list, once in each turn one of its seats lists in,
    /// as its first list ([`Service::list_in_turn`]): while the running
    /// attempt's second step holds no list, from the end of the complaint
    /// wait, once its round 1s of the attempt were saved, when the turn its
    /// clock is in has a seat of this node's, not out for the term, as
    /// lister. The list names each participant of the first list it dealt
    /// under, or follows since, whose round 2 was filed here within the
    /// first half of round 2's wait and not out for the term, with its round
    /// 2's hash ([`lists::second_list`]); it weighs no complaint and no
    /// missing piece ([`SecondHeld`]).
    fn list_second_in_turn(&mut self, slot: u64, out: &mut Out) {
        let (Some(table), Some(c)) = (&self.table, self.creation.as_ref().filter(|c| c.round1s_saved)) else { return };
        let (Some(second), Some((_, _, first))) = (&c.second, &c.acted) else { return };
        let own: Vec<Seat> =
            self.own_seats(&table.holders).into_iter().filter(|s| !self.out_for_term.contains(s)).collect();
        let Some(turn) = second.my_turn(slot, &own) else { return };
        let session = c.params.session;
        let held = self.second_held(c);
        let Some(facts) = second_facts(&held, &self.out_for_term, first, *second.base(), c) else {
            return;
        };
        let list = lists::second_list(turn, &facts);
        let lister = lists::lister(turn, self.cfg.seats);
        out.send(list.encode().and_then(|body| self.turns_envelope(session, Kind::List, lister, body)));
        if let Some(second) = self.creation.as_mut().and_then(|c| c.second.as_mut()) {
            second.note_listed(turn);
        }
    }

    /// This node's endorsements of the running attempt's second lists, as
    /// of its first ([`Service::endorse_in_turns`]): under each of its
    /// holders' lowest seat not out for the term, once its round 1s of the
    /// attempt were saved, of each turn's list, up to the turn its clock is
    /// in, while no list holds, once a turn, as [`lists::weigh_second`]
    /// finds by what it holds. It weighs none before its complaint wait
    /// began, and [`lists::weigh_second`] none before it ends.
    /// Each goes with its holder's partial ([`Service::send_endorsements`]).
    fn endorse_second_in_turns(&mut self, slot: u64, out: &mut Out) {
        let (Some(table), Some(c)) = (&self.table, self.creation.as_ref().filter(|c| c.round1s_saved)) else { return };
        let (Some(second), Some((_, _, first))) = (&c.second, &c.acted) else { return };
        let signers: Vec<(Seat, B32)> = self
            .own
            .iter()
            .filter_map(|key| Some((Seat::try_from(table.holders.iter().position(|h| h == key)?).ok()?, *key)))
            .filter(|(s, _)| !self.out_for_term.contains(s))
            .collect();
        if signers.is_empty() {
            return;
        }
        let (session, first, first_seats) = (c.params.session, first.clone(), *second.base());
        let held = self.second_held(c);
        let Some(facts) = second_facts(&held, &self.out_for_term, &first, first_seats, c) else {
            return;
        };
        let Some(second) = self.creation.as_mut().and_then(|c| c.second.as_mut()) else { return };
        let endorsing = second.endorse(slot, |list, _| lists::weigh_second(list, slot, &facts));
        for (turn, why) in &endorsing.refused {
            out.log.push(format!(
                "key creation attempt {}: the second list of turn {turn} not endorsed: {why}",
                session.attempt
            ));
        }
        self.send_endorsements(Step::Second, &endorsing.endorse, &signers, out);
    }

    /// Sends `endorsements`, this node's of lists of `step` of the running
    /// attempt, each under every seat of `signers`, a seat and its holder's
    /// validator key, with that holder's partial: its roster key's
    /// signature over the list's record digest on the node's network
    /// ([`RosterBls::sign_list`], [`list_body`]). Where a holder's partial
    /// can't be made, as the node has no roster keys, the list no body or
    /// the key no partial, the endorsement doesn't go out under that
    /// holder's seat, and the cause is said once for the attempt. A turn
    /// none of whose endorsements went out is weighed and endorsed again at
    /// a later step ([`Turns::unendorse`]).
    fn send_endorsements(
        &mut self,
        step: Step,
        endorsements: &[lists::Endorsement],
        signers: &[(Seat, B32)],
        out: &mut Out,
    ) {
        let Some(c) = self.creation.as_ref() else { return };
        let session = c.params.session;
        let turns = if step == Step::First { Some(&c.first) } else { c.second.as_ref() };
        let (mut sends, mut unsent, mut causes) = (Vec::new(), Vec::new(), BTreeSet::new());
        for e in endorsements {
            let list = turns.and_then(|t| t.list_in(e.turn));
            let body = list.zip(self.timeline.as_ref()).and_then(|(list, t)| list_body(t, &session, list));
            let before = sends.len();
            for (seat, holder) in signers {
                let partial = match (self.roster_bls.as_deref(), &body) {
                    (None, _) => Err("the node's roster keys are not set"),
                    (_, None) => Err("no record body can be built for its list"),
                    (Some(bls), Some(body)) => {
                        bls.sign_list(holder, &session.network_id, body).ok_or("its roster key signed no partial")
                    }
                };
                match partial {
                    Ok(partial) => sends.push((*seat, lists::Endorsement { partial, ..*e })),
                    Err(why) => {
                        causes.insert(why);
                    }
                }
            }
            if sends.len() == before {
                unsent.push(e.turn);
            }
        }
        for (seat, e) in sends {
            out.send(self.turns_envelope(session, Kind::Endorse, seat, e.encode()));
        }
        for why in causes {
            say_once(&mut self.said, &mut out.log, Said::NoPartial(session.attempt, why), || {
                format!("key creation attempt {}: an endorsement not sent: {why}", session.attempt)
            });
        }
        let Some(c) = self.creation.as_mut() else { return };
        let turns = if step == Step::First { Some(&mut c.first) } else { c.second.as_mut() };
        if let Some(turns) = turns {
            for turn in unsent {
                turns.unendorse(turn);
            }
        }
    }

    /// Checks the partials of the running attempt's endorsements whose
    /// lists this node holds, in both steps ([`Turns::check_partials`]):
    /// each must be its holder's roster key's signature over the record
    /// digest of the list's body on the node's network, checked as a
    /// record's signature is ([`CheckRecord`], [`list_body`]). One whose
    /// holder has no roster key in the table, or whose list has no body,
    /// fails. Run where a list or an endorsement of the running attempt
    /// comes ([`Service::take_for_turns`]), and at each step before the key
    /// once the attempt is begun or followed ([`Service::create`]).
    fn check_partials(&mut self) {
        let (Some(table), Some(timeline), Some(c)) =
            (self.table.as_ref(), self.timeline.as_ref(), self.creation.as_mut())
        else {
            return;
        };
        let (check, session) = (&self.check_record, c.params.session);
        let verify = |list: &lists::List, holder: &B32, partial: &[u8; 96]| {
            let (Some(key), Some(body)) = (table.bls.get(holder), list_body(timeline, &session, list)) else {
                return false;
            };
            check(key, &lists::list_digest(&session.network_id, &body), partial)
        };
        c.first.check_partials(&verify);
        if let Some(second) = c.second.as_mut() {
            second.check_partials(&verify);
        }
    }

    /// Says when a second list of the running attempt comes to hold, and
    /// when the one that holds changes, as [`Service::note_held`] does for
    /// the first, after closing the turns before the one that holds
    /// ([`Turns::close`]).
    fn note_second_held(&mut self, out: &mut Out) {
        let slot = self.slot;
        let Some(c) = self.creation.as_mut() else { return };
        let Some(second) = c.second.as_mut() else { return };
        second.close(slot);
        let now = second.held().map(|(turn, hash, list)| (turn, hash, list.seats.len()));
        let was = c.held_second;
        if now.map(|(turn, hash, _)| (turn, hash)) == was {
            return;
        }
        c.held_second = now.map(|(turn, hash, _)| (turn, hash));
        let attempt = c.params.session.attempt;
        out.log.push(match (was, now) {
            (None, Some((turn, _, n))) => {
                format!("key creation attempt {attempt}: the second list of turn {turn} holds, {n} dealers on it")
            }
            (Some((from, _)), Some((turn, _, n))) => format!(
                "key creation attempt {attempt}: the second list that holds is turn {turn}'s now, not turn \
                 {from}'s; {n} dealers on it"
            ),
            (Some((from, _)), None) => {
                format!("key creation attempt {attempt}: turn {from}'s second list holds no more")
            }
            (None, None) => return,
        });
    }

    /// What this node holds of the running attempt `c` that a second list
    /// is made or weighed by ([`SecondHeld`]).
    fn second_held(&self, c: &Creation) -> SecondHeld {
        let session = c.params.session;
        let round2 = self
            .bodies(session.attempt, Kind::Round2)
            .into_iter()
            .filter(|(s, _)| c.params.is_participant(*s))
            .filter_map(|(s, body)| {
                let at = *c.round2_came.get(&s)?;
                Some((s, lists::Heard { at, hashes: vec![Envelope::digest(&session, Kind::Round2, s, &body)] }))
            })
            .collect();
        SecondHeld { round2, incomplete: BTreeSet::new(), complaints: BTreeMap::new() }
    }

    /// How the running attempt `c`'s second list stands for its results and
    /// key at `slot` ([`SecondStands`]): no result goes out and no key is
    /// taken before C, where the results start once the second record is
    /// read ([`Service::second_record`]). From C they go under the list that
    /// record names: the one of the second step here whose seats digest is
    /// the record's ([`Turns::named`]), or else the one the record's seats
    /// give with the round 2s this node filed ([`Service::rebuilt_second`]),
    /// if that has the digest. That list must name every participant, each
    /// with the round 2 this node holds of it, and no other seat. This
    /// crate makes a key only from every participant's round 2: where the
    /// list leaves one out, names another round 2 of one, or names a seat
    /// that isn't a participant, the attempt ends ([`Service::results`]).
    /// The turn given is the record's, in the chain's numbering.
    fn second_stands(&self, c: &Creation, slot: u64) -> SecondStands {
        let session = c.params.session;
        let Some((record, from)) = self.second_record(session.attempt) else { return SecondStands::Waits };
        if slot < from {
            return SecondStands::Waits;
        }
        let (turn, digest) = (record.body.turn, record.body.digest);
        let r2 = self.bodies(session.attempt, Kind::Round2);
        let kept = c.second.as_ref().and_then(|second| second.named(&digest)).map(|(_, _, list)| list.clone());
        let Some(list) = kept.or_else(|| self.rebuilt_second(record, c, &r2)) else {
            return SecondStands::Lacks { turn, digest };
        };
        let named = |s: &Seat| {
            let hash = list.seats.get(s);
            hash.is_some_and(|hash| r2.get(s).is_some_and(|b| Envelope::digest(&session, Kind::Round2, *s, b) == *hash))
        };
        let left: Vec<Seat> = c.params.participants.iter().copied().filter(|s| !named(s)).collect();
        let others: Vec<Seat> = list.seats.keys().copied().filter(|s| !c.params.is_participant(*s)).collect();
        if left.is_empty() && others.is_empty() {
            SecondStands::Agrees
        } else {
            SecondStands::Differs { turn, left, others }
        }
    }

    /// Each time the turn index moves on ([`Service::turn_index`]), this
    /// node sends its lists and endorsements of the running attempt's first
    /// and second steps again: the same signed messages under the new
    /// index, so new bytes that hosts and gossip pass on. A peer that lost
    /// one, or came to the attempt late, has it within a turn. They are
    /// those each step keeps of this node's holders: at most one list and
    /// one endorsement a holder for each of its turns ([`Turns::sent_by`]).
    /// The index moves on at the same slot on every node; nothing a
    /// peer sends makes a node send again, and nothing goes out again once
    /// the key exists.
    fn send_turns_again(&mut self, out: &mut Out) {
        let index = self.turn_index();
        let Some(c) = self.creation.as_mut() else { return };
        if c.turns_index == index {
            return;
        }
        c.turns_index = index;
        for e in c.first.sent_by(&self.own) {
            out.send(e.encode_with(index));
        }
        for e in c.second.iter().flat_map(|second| second.sent_by(&self.own)) {
            out.send(e.encode_with(index));
        }
    }

    /// A first step for `attempt`, to keep ahead ([`Service::ahead`]), once
    /// the table is fixed.
    fn turns_ahead(&self, attempt: u32) -> Option<Turns> {
        let (session, table) = (self.session(attempt)?, self.table.as_ref()?);
        first_turns(session, self.cfg.seats, self.cfg.threshold, table.holders.clone()).ok()
    }

    /// A message of `holder`'s whose signature holds: the holder is live.
    /// A round 2 is dealt under the digest of the seats of the first list
    /// its dealer followed ([`DkgParams::context`]), which this node knows
    /// for the attempt it last dealt under ([`Service::dealt`]) and for no
    /// other. Until the key exists, a round 2 of that attempt from one of
    /// its participants is checked as it comes, with that attempt's
    /// session, whether the attempt is filed or not ([`Service::filed`]),
    /// except one that [`Service::failing_round2`] checks when this node's
    /// round 2 ends ([`Service::checked_at_round2s_end`]). A dealer whose
    /// round 2 fails is out for the term here, as on the nodes that check
    /// it then. The attempt this node is in goes on: either the round 2 came
    /// once this node was past round 2, where ending the attempt in its
    /// checks or results would leave the node out of a key the others may
    /// make, or the attempt ended. Any other round 2 is not checked as it
    /// comes: one from a seat off the list, one of another attempt, or one
    /// that comes before this node follows a list. Its dealer may have
    /// followed a list this node never saw hold. A round 2 of the attempt
    /// this node runs that came before it dealt is in the inbox and checked
    /// when its round 2 ends.
    ///
    /// Until the key exists, every round 1 is checked as it comes too
    /// ([`dkg::check_round1`]: it decodes, holds exactly the threshold's
    /// points, and its proof holds), filed or not, by every node, a seat in
    /// the attempt or not. One that fails is a false round 1 its dealer
    /// signed, and the dealer is out for the term here. The attempt this
    /// node is in goes on to its round 1's end, which ends it if the dealer
    /// is a participant ([`SeatDkg::deal`], [`dkg::outcome_of`]). The
    /// threshold is the attempt's when this node runs that attempt, else
    /// the committee's: every attempt takes the committee's
    /// ([`Service::begin_attempt`]), so the two agree, and taking the
    /// attempt's own keeps this check on the number its round 1's end
    /// checks with.
    fn heard_from(&mut self, e: &Envelope, holder: B32, slot: u64, log: &mut Vec<String>) {
        self.heard_at.insert(holder, slot);
        if self.table.is_none() {
            return;
        }
        let context =
            self.dealt.as_ref().filter(|p| p.session == e.session && p.is_participant(e.seat)).map(DkgParams::context);
        let checks = e.kind == Kind::Round2
            && self.key.is_none()
            && !self.out_for_term.contains(&e.seat)
            && !self.checked_at_round2s_end(e.session.attempt, e.seat);
        if let Some(context) = context.filter(|_| checks) {
            if crate::encrypt::checked(&e.session, &context, e.seat, &e.body, self.cfg.seats).is_err() {
                self.out_for_term.insert(e.seat);
                log.push(format!(
                    "seat {}'s round 2 of attempt {} fails its check as it comes: out for the term",
                    e.seat, e.session.attempt
                ));
            }
        }
        if e.kind == Kind::Round1 && self.key.is_none() && !self.out_for_term.contains(&e.seat) {
            let running = self.creation.as_ref().filter(|c| c.params.session.attempt == e.session.attempt);
            let threshold = running.map_or(self.cfg.threshold, |c| c.params.threshold);
            if dkg::check_round1(threshold, e.seat, &e.body).is_err() {
                self.out_for_term.insert(e.seat);
                log.push(format!(
                    "seat {}'s round 1 of attempt {} fails its check as it comes: out for the term",
                    e.seat, e.session.attempt
                ));
            }
        }
    }

    /// The attempts or signing rounds whose messages this node files, from
    /// and to: before the key, from the attempt running or the next one to
    /// start; with the key, from [`ROUNDS_KEPT`] behind the newest
    /// proposal. Either way to [`AHEAD`] past the attempt or the newest
    /// proposal. A step files by this window as it stands; between steps,
    /// messages are kept against it as the last step ended
    /// ([`Service::filing`]). The inboxes for those, and with the key their
    /// proposals and rounds, are all the node keeps ([`Service::prune`]).
    /// Before the key, signing messages are filed by the attempts' window
    /// too, as rounds and attempts share their numbers. So a member that
    /// takes the key after the others drops the messages that came before
    /// that for rounds below the attempt that made the key. As collector it
    /// can miss a round's commitments; that request is then signed only
    /// once the runner proposes it again after its wait.
    fn filed(&self) -> (u32, u32) {
        let (from, base) = match (&self.key, &self.creation) {
            (Some(_), _) => (self.newest_round.saturating_sub(ROUNDS_KEPT), self.newest_round),
            (None, Some(c)) => (c.params.session.attempt, c.params.session.attempt),
            (None, None) => (self.next_to_start(), self.next_to_start()),
        };
        (from, base.saturating_add(AHEAD))
    }

    /// Drops what lies before the attempts or rounds this node files
    /// ([`Service::filed`]): no step reads it again, and a cause said once
    /// for one of them is forgotten. Inboxes past them go too: those of key
    /// creation's attempts past the rounds filed once the key exists, which
    /// would hold places in [`INBOXES_KEPT`] until the rounds reached them.
    /// So do messages waiting to be filed ([`Service::keep_early`]) of
    /// attempts or rounds outside them, and with the key those that serve
    /// key creation alone: as the key is made, what waits from key creation
    /// is gone before signing messages come, so the queue never holds both
    /// at their most.
    /// Before the key the proposals stay, as they are signing rounds the
    /// node may yet join. The first step kept ahead ([`Service::ahead`])
    /// goes once its attempt is no longer the next this node would start
    /// ([`Service::next_to_start`]), and with the key.
    fn prune(&mut self) {
        let (from, to) = self.filed();
        self.inboxes.retain(|k, _| (from..=to).contains(k));
        let key = self.key.is_some();
        self.early.retain(|(_, kind, attempt), _| (from..=to).contains(attempt) && !(key && for_key_creation(*kind)));
        self.said.retain(|s| s.attempt().is_none_or(|a| a >= from));
        if self.key.is_some() {
            self.proposals.retain(|k, _| *k >= from);
            self.rounds.retain(|k, _| *k >= from);
        }
        let next = self.next_to_start();
        if self.key.is_some() || self.ahead.as_ref().is_some_and(|t| t.session().attempt != next) {
            self.ahead = None;
        }
    }

    /// Whether [`Service::failing_round2`] checks the round 2 of `dealer`
    /// in `attempt` when this node's round 2 ends: the attempt is the one
    /// running here, in round 2, and the dealer takes part in it. Not in
    /// round 1, which can end the attempt before round 2 does.
    fn checked_at_round2s_end(&self, attempt: u32, dealer: Seat) -> bool {
        self.creation.as_ref().is_some_and(|c| {
            c.params.session.attempt == attempt && c.phase == Phase::Round2 && c.params.is_participant(dealer)
        })
    }

    fn bodies(&self, attempt: u32, kind: Kind) -> BTreeMap<Seat, Vec<u8>> {
        self.inboxes.get(&attempt).map(|i| i.bodies(kind)).unwrap_or_default()
    }

    /// Each receiver's encryption key, from its holder's record; `None` while
    /// a receiver's holder has none.
    fn holder_keys(&self, receivers: &[Seat]) -> Option<BTreeMap<Seat, [u8; 32]>> {
        let table = self.table.as_ref()?;
        receivers
            .iter()
            .map(|s| {
                let holder = table.holders.get(usize::from(*s))?;
                Some((*s, self.records.get(holder)?.enc_key))
            })
            .collect()
    }

    fn envelope(&self, session: Session, kind: Kind, seat: Seat, body: Vec<u8>) -> Result<Vec<u8>, Error> {
        Envelope::new(session, kind, seat, body, &self.message_key)?.encode_with(self.wait_index())
    }

    /// The counter this node writes after the signature of each record and
    /// envelope it sends now: the index of the wait of the slot of the last
    /// step ([`schedule::wait_index`]), wrapping past `u32::MAX`. A message
    /// sent again a wait later has new bytes, so hosts and gossip pass it
    /// on. A node that restarts within the same wait sends the bytes it sent
    /// before, which its peers hold already. No check reads the counter
    /// ([`crate::wire`]).
    fn wait_index(&self) -> u32 {
        schedule::wait_index(self.slot)
    }

    /// The counter this node writes after its lists and endorsements: the
    /// turn index of the slot its clock is in ([`schedule::turn_index`]).
    /// They go out again each turn ([`Service::send_turns_again`]), each
    /// time with new bytes.
    fn turn_index(&self) -> u32 {
        schedule::turn_index(self.slot)
    }

    /// A list or an endorsement, signed and under the turn index.
    fn turns_envelope(&self, session: Session, kind: Kind, seat: Seat, body: Vec<u8>) -> Result<Vec<u8>, Error> {
        Envelope::new(session, kind, seat, body, &self.message_key)?.encode_with(self.turn_index())
    }

    // Key creation.

    fn create<R: RngCore + CryptoRng>(&mut self, slot: u64, rng: &mut R, out: &mut Out) {
        self.follow_records(slot, rng, out);
        // The results' verdict at C + 60 may have made the key.
        if self.key.is_some() {
            return;
        }
        let Some(table) = &self.table else { return };
        if self.creation.is_none() {
            // The node's first attempt starts once every holder's record is
            // in, or a wait after the table was fixed, and never past its
            // first step's end ([`Service::begin_attempt`]).
            if self.next_attempt == 0 {
                let holders: BTreeSet<&B32> = table.holders.iter().collect();
                let all_in = holders.iter().all(|h| self.records.contains_key(*h));
                if !all_in && slot < table.fixed.saturating_add(schedule::WAIT_SLOTS) {
                    return;
                }
            }
            self.begin_attempt(slot, rng, out);
            return;
        }
        let Some(c) = &self.creation else { return };
        let (attempt, phase, timed_out) =
            (c.params.session.attempt, c.phase, slot >= c.phase_at.saturating_add(schedule::WAIT_SLOTS));
        let participants = c.params.participants.clone();
        let cheats = self.put_cheaters_out(out);
        if let Some(c) = self.creation.as_mut() {
            // The complaint wait's end: the second step's turns begin.
            let ended = c.complaints_opened.is_some_and(|t| slot >= t.saturating_add(schedule::WAIT_SLOTS));
            if let Some(second) = c.second.as_mut().filter(|_| ended) {
                second.begin(slot);
            }
        }
        match phase {
            Phase::Round1 => {
                let r1 = self.bodies(attempt, Kind::Round1);
                let missing: Vec<Seat> = participants.iter().copied().filter(|s| !r1.contains_key(s)).collect();
                let ended = missing.is_empty() || timed_out;
                if ended {
                    // Round 1's end: the first step's turns begin here, or at
                    // A + 60 for a node that started late, as on the chain.
                    if let Some(c) = self.creation.as_mut() {
                        c.first.begin(slot.min(c.phase_at.saturating_add(schedule::WAIT_SLOTS)));
                    }
                }
                let lost =
                    self.first_record(attempt).is_some_and(|(_, b)| slot >= b.saturating_add(schedule::WAIT_SLOTS));
                if !cheats.is_empty() {
                    // A participant proven to have sent two versions ends
                    // the attempt at round 1's end; it deals under no list.
                    if ended {
                        let silent: Vec<Seat> = missing.into_iter().filter(|s| !cheats.contains(s)).collect();
                        let why = if silent.is_empty() {
                            "two versions of one message"
                        } else {
                            "silent in round 1, and two versions of one message"
                        };
                        self.fail_attempt(&silent, &cheats, why, slot, rng, out);
                    }
                } else if let Some(named) = self.first_named(attempt, &r1, slot, out) {
                    self.deal_under(named, &r1, slot, rng, out);
                } else if lost {
                    // The record names a list this node can't find or build
                    // by round 2's wait's end: it gives up its part, each
                    // participant and each seat the record names whose round
                    // 1 it never got silent, as where it has the list
                    // ([`Service::deal_under`]). A seat whose round 1 it holds
                    // under another hash than the list's can't be found
                    // here, one digest covering every seat, and stays live.
                    let named = self.first_record(attempt).map(|(r, _)| r.body.seats.clone()).unwrap_or_default();
                    let on = |s: Seat| named.get(usize::from(s / 8)).is_some_and(|b| (b >> (s % 8)) & 1 == 1);
                    let lacking = (0..self.cfg.seats).filter(|s| on(*s) && !r1.contains_key(s));
                    let silent: BTreeSet<Seat> = missing.into_iter().chain(lacking).collect();
                    let silent: Vec<Seat> = silent.into_iter().collect();
                    let why = "no list here has the seats its first record names";
                    self.fail_attempt(&silent, &[], why, slot, rng, out);
                }
            }
            Phase::Round2 => {
                let r2 = self.bodies(attempt, Kind::Round2);
                let missing: Vec<Seat> = participants.iter().copied().filter(|s| !r2.contains_key(s)).collect();
                if missing.is_empty() || timed_out {
                    let failing = self.failing_round2(&r2);
                    let only_cheats: Vec<Seat> = cheats.iter().copied().filter(|s| !failing.contains(s)).collect();
                    if !failing.is_empty() || !only_cheats.is_empty() {
                        let silent: Vec<Seat> = missing.into_iter().filter(|s| !cheats.contains(s)).collect();
                        let mut why = Vec::new();
                        if !silent.is_empty() {
                            why.push("silent in round 2");
                        }
                        if !failing.is_empty() {
                            why.push("a round 2 that fails its check");
                        }
                        if !only_cheats.is_empty() {
                            why.push("two versions of one message");
                        }
                        let proven: BTreeSet<Seat> = failing.into_iter().chain(only_cheats).collect();
                        let proven: Vec<Seat> = proven.into_iter().collect();
                        self.fail_attempt(&silent, &proven, &why.join(", and "), slot, rng, out);
                    } else if missing.is_empty() {
                        self.check(&r2, slot, rng, out);
                    } else {
                        self.fail_attempt(&missing, &[], "silent in round 2", slot, rng, out);
                    }
                }
            }
            Phase::Check => self.settle(slot, timed_out, rng, out),
            Phase::Result => self.results(slot, rng, out),
        }
        if self.key.is_none() {
            self.answer_complaints(slot, out);
        }
    }

    fn start_attempt<R: RngCore + CryptoRng>(
        &mut self,
        params: DkgParams,
        start: u64,
        slot: u64,
        rng: &mut R,
        out: &mut Out,
    ) {
        // The lists that came for this attempt before it started here.
        let ahead = self.ahead.take().filter(|t| *t.session() == params.session);
        let Some(table) = &self.table else { return };
        let first = match ahead {
            Some(first) => Ok(first),
            None => first_turns(params.session, params.seats, params.threshold, table.holders.clone()),
        };
        let first = match first {
            Ok(first) => first,
            Err(e) => {
                out.log.push(format!("key creation attempt {} can't keep its lists: {e}", params.session.attempt));
                return;
            }
        };
        let mine: Vec<Seat> =
            self.own_seats(&table.holders).into_iter().filter(|s| params.is_participant(*s)).collect();
        out.log.push(format!(
            "key creation attempt {}: {} participants, floor {}, this node's seats {:?}",
            params.session.attempt,
            params.participants.len(),
            params.floor,
            mine
        ));
        let mut seats = Vec::with_capacity(mine.len());
        let mut round1s = Vec::new();
        for s in mine {
            match SeatDkg::start(params.clone(), s, rng) {
                Ok((dkg, body)) => {
                    match Envelope::new(params.session, Kind::Round1, s, body, &self.message_key) {
                        Ok(e) => round1s.push(e),
                        Err(e) => out.log.push(format!("a message not sent: {e}")),
                    }
                    seats.push(dkg);
                }
                Err(e) => out.log.push(format!("seat {s} can't start: {e}")),
            }
        }
        // On disk and synced before any goes out: a node that restarts
        // signs no second round 1 for this attempt ([`Round1s`]).
        let mut round1s_saved = false;
        if !round1s.is_empty() {
            match (self.save_round1s)(&round1s) {
                Ok(()) => {
                    round1s_saved = true;
                    for e in &round1s {
                        out.send(e.encode_with(self.wait_index()));
                    }
                }
                Err(e) => {
                    out.log.push(format!(
                        "round 1s of attempt {} not saved, so not sent: {e}; this node's seats are silent in it",
                        params.session.attempt
                    ));
                    seats.clear();
                }
            }
        }
        let attempt = params.session.attempt;
        let came =
            |kind| -> BTreeMap<Seat, u64> { self.bodies(attempt, kind).into_keys().map(|s| (s, slot)).collect() };
        let (round1_came, round2_came) = (came(Kind::Round1), came(Kind::Round2));
        self.creation = Some(Creation {
            params,
            first,
            held: None,
            second: None,
            held_second: None,
            acted: None,
            round1s_saved,
            turns_index: self.turn_index(),
            seats,
            phase: Phase::Round1,
            phase_at: start,
            round1_opened: slot,
            start_slot: start,
            round1_came,
            round2_came,
            round2_opened: slot,
            complaints_opened: None,
            done: BTreeMap::new(),
            complained: BTreeMap::new(),
            answered: BTreeMap::new(),
            outcome: None,
            results_out: false,
            sent_index: self.wait_index(),
        });
    }

    /// The floor in force now, whether the cap has passed, and the chain's
    /// time since the floor's schedule starts at `began_ms`, read at the
    /// start of the slot the node's clock is in
    /// ([`schedule::floor_elapsed_ms`]). The schedule's hours are hours of
    /// the chain's time on every network, as at a first list's start
    /// ([`lists::floor_at_start`]), so a node starts an attempt at the floor
    /// its lists read. `None` with no slot schedule, or where the slot's
    /// start is past u64: then no attempt starts.
    fn floor_now(&self, began_ms: u64) -> Option<(u16, bool, u64)> {
        let elapsed = schedule::floor_elapsed_ms(self.chain_clock.as_deref()?, began_ms, self.slot)?;
        let floor = SCHEDULE.floor_at(elapsed, self.cfg.seats, self.cfg.threshold, SCHEDULE.wait_ms);
        Some((floor, SCHEDULE.draws_due(elapsed, SCHEDULE.wait_ms) > 0, elapsed))
    }

    /// Whether a seat takes part in the next attempt: not out for the term,
    /// and its holder this node, or heard from within the last two waits
    /// and since the seat last ended an attempt by its silence.
    fn live(&self, seat: Seat, holder: &B32, slot: u64) -> bool {
        if self.out_for_term.contains(&seat) {
            return false;
        }
        if self.own.contains(holder) {
            return true;
        }
        let Some(heard) = self.heard_at.get(holder) else { return false };
        slot <= heard.saturating_add(2 * schedule::WAIT_SLOTS)
            && self.silent_at.get(&seat).is_none_or(|silent| heard > silent)
    }

    /// The attempt this node would start next: the one the draw's records
    /// run ([`Timeline::running`]), or its own next where that is later
    /// ([`Service::next_attempt`]).
    fn next_to_start(&self) -> u32 {
        let running = self.timeline.as_ref().and_then(|t| t.running()).map(|a| a.number);
        running.map_or(self.next_attempt, |n| n.max(self.next_attempt))
    }

    /// The chain's deciding first record of `attempt`, with B, where round
    /// 2 starts ([`Attempt::round2`]), once the draw's records read it: of
    /// the attempt they run, or of the one that ended last. `None` before
    /// then.
    fn first_record(&self, attempt: u32) -> Option<(&lists::ListRecord, u64)> {
        let timeline = self.timeline.as_ref()?;
        let a = [timeline.running(), timeline.last()].into_iter().flatten().find(|a| a.number == attempt)?;
        Some((a.first.as_ref()?, a.round2?))
    }

    /// The first list the chain's deciding record of `attempt` names, from
    /// B on ([`Service::first_record`]), with the record's turn, the list's
    /// hash, and B: the list of the first step this node keeps whose seats
    /// digest is the record's ([`Turns::named`]), or else the one the
    /// record's seats give with the round 1s `r1` this node filed and its
    /// holders' records ([`Service::rebuilt_first`]), if that has the
    /// digest. So a node that missed the list's message deals all the same.
    /// A list kept from another turn with the same seats is dealt under
    /// as the record's turn's, so every node that deals under the record
    /// starts its second step after the record's turn. Where neither has
    /// it, that is said once. `None` then, before B, and with no such
    /// record.
    fn first_named(
        &mut self,
        attempt: u32,
        r1: &BTreeMap<Seat, Vec<u8>>,
        slot: u64,
        out: &mut Out,
    ) -> Option<(u32, B32, lists::List, u64)> {
        let (record, b) = self.first_record(attempt)?;
        if slot < b {
            return None;
        }
        let (digest, c) = (record.body.digest, self.creation.as_ref()?);
        if let Some((_, hash, list)) = c.first.named(&digest) {
            return Some((record.body.turn, hash, list.clone(), b));
        }
        let session = c.params.session;
        let rebuilt = self.rebuilt_first(record, r1).filter(|list| {
            self.table.as_ref().is_some_and(|t| lists::seats_hash(&session, list, &t.holders) == digest)
        });
        if let Some(list) = rebuilt {
            // The zero hash comes only for a list that doesn't encode, and
            // nothing reads the hash of the list a node dealt under.
            let hash = list.hash(&session).unwrap_or_default();
            return Some((list.turn, hash, list, b));
        }
        say_once(&mut self.said, &mut out.log, Said::NoNamedList(attempt), || {
            format!("round 2 waits: no list here has the first record's seats; said once for attempt {attempt}")
        });
        None
    }

    /// The first list the chain's record `record` names, as this node can
    /// build it: each seat the record's seats name, with the hash of its
    /// round 1 in `r1` and its holder's record, at the attempt's start.
    /// `None` where this node lacks one of them.
    fn rebuilt_first(&self, record: &lists::ListRecord, r1: &BTreeMap<Seat, Vec<u8>>) -> Option<lists::List> {
        let (table, c) = (self.table.as_ref()?, self.creation.as_ref()?);
        let session = c.params.session;
        let mut list = lists::List {
            step: Step::First,
            turn: record.body.turn,
            start: c.start_slot,
            first: [0; 32],
            seats: BTreeMap::new(),
            records: BTreeMap::new(),
        };
        for (s, holder) in (0..self.cfg.seats).zip(&table.holders) {
            if record.body.seats.get(usize::from(s / 8)).is_some_and(|b| (b >> (s % 8)) & 1 == 1) {
                list.seats.insert(s, Envelope::digest(&session, Kind::Round1, s, r1.get(&s)?));
                list.records.insert(*holder, lists::record_hash(self.records.get(holder)?));
            }
        }
        Some(list)
    }

    /// The chain's deciding second record of `attempt`, with C, where the
    /// results start ([`Attempt::results`]), once the draw's records read
    /// it: of the attempt they run, or of the one that ended last. `None`
    /// before then, and for a record marked short, which starts no results.
    fn second_record(&self, attempt: u32) -> Option<(&lists::ListRecord, u64)> {
        let timeline = self.timeline.as_ref()?;
        let a = [timeline.running(), timeline.last()].into_iter().flatten().find(|a| a.number == attempt)?;
        Some((a.second.as_ref()?, a.results?))
    }

    /// The second list the chain's record `record` names, as this node can
    /// build it for the attempt `c`: each seat the record's seats name, with
    /// the hash of its round 2 in `r2`, under the first list `c` dealt
    /// under. `None` where this node lacks one of those round 2s, and where
    /// the list built hasn't the record's seats digest
    /// ([`lists::seats_hash`]).
    fn rebuilt_second(
        &self,
        record: &lists::ListRecord,
        c: &Creation,
        r2: &BTreeMap<Seat, Vec<u8>>,
    ) -> Option<lists::List> {
        let (table, second) = (self.table.as_ref()?, c.second.as_ref()?);
        let session = c.params.session;
        let mut list = lists::List {
            step: Step::Second,
            turn: record.body.turn,
            start: 0,
            first: *second.base(),
            seats: BTreeMap::new(),
            records: BTreeMap::new(),
        };
        for s in 0..self.cfg.seats {
            if record.body.seats.get(usize::from(s / 8)).is_some_and(|b| (b >> (s % 8)) & 1 == 1) {
                list.seats.insert(s, Envelope::digest(&session, Kind::Round2, s, r2.get(&s)?));
            }
        }
        (lists::seats_hash(&session, &list, &table.holders) == record.body.digest).then_some(list)
    }

    /// Follows the draw's records ([`Timeline`]) at the start of key
    /// creation's step. The holders the term's out-set names, from the
    /// `out` of the deciding first records of ended attempts, are out for
    /// the term with every seat they hold, so this node's next first list
    /// names them out as the record checks ask. Where the records ended the
    /// attempt this node runs, it drops it, saying at which slot and why,
    /// and starts the next where they start it ([`Service::begin_attempt`]).
    /// One that ended a wait after its results started at C is dropped only
    /// once that wait is over, at C + 60, and only after its results there
    /// gave their verdict ([`Service::results`]): the key, or the attempt's
    /// end for results short of the floor. One still running then is
    /// dropped with the records' line.
    fn follow_records<R: RngCore + CryptoRng>(&mut self, slot: u64, rng: &mut R, out: &mut Out) {
        let (Some(timeline), Some(table)) = (&self.timeline, &self.table) else { return };
        let out_set = timeline.out_set();
        let seats: Vec<Seat> = (0..self.cfg.seats)
            .filter(|s| !self.out_for_term.contains(s))
            .filter(|s| table.holders.get(usize::from(*s)).is_some_and(|h| out_set.contains(h)))
            .collect();
        if !seats.is_empty() {
            out.log.push(format!("seats {seats:?} out for the term: a first list's record names their holders out"));
            self.out_for_term.extend(seats);
        }
        let Some(n) = self.creation.as_ref().map(|c| c.params.session.attempt) else { return };
        let last = timeline.last();
        let passed = last.is_some_and(|a| a.number > n) || timeline.running().is_some_and(|a| a.number > n);
        let (wait_end, ended) = match last.filter(|a| a.number == n) {
            Some(a) => match a.ended {
                Some(Ended::AfterResults(c)) => {
                    let end = c.saturating_add(schedule::WAIT_SLOTS);
                    (Some(end), format!("ended at slot {end}, the end of its results' wait, with no key"))
                }
                Some(Ended::At(x)) => (None, format!("ended at slot {x}: {}", ended_why(a))),
                None => (None, "ended: the chain's slot schedule gives its next step no slot".to_string()),
            },
            None if passed => (None, "ended on the chain".to_string()),
            None => return,
        };
        if let Some(end) = wait_end {
            if slot < end {
                return;
            }
            if self.creation.as_ref().is_some_and(|c| c.phase == Phase::Result) {
                self.results(slot, rng, out);
                if self.creation.as_ref().is_none_or(|c| c.params.session.attempt != n) {
                    return;
                }
            }
        }
        out.log.push(format!("key creation attempt {n} {ended}"));
        self.creation = None;
    }

    /// Starts the attempt the draw's records run ([`Timeline::running`])
    /// with the live seats, if they reach the floor in force at its start
    /// A; otherwise says so once and waits. The node starts it from A, or
    /// late, while its first step is undecided and before that step's end
    /// L ([`schedule::turns_end`]); past L it waits for the records to end
    /// the attempt and starts the next at its A. Never one below this
    /// node's own next ([`Service::next_attempt`]), so never one it began
    /// already or whose round 1s it saved. None starts before the slot the
    /// draw's first attempt starts at, nor with no floor to read
    /// ([`Service::floor_now`]).
    fn begin_attempt<R: RngCore + CryptoRng>(&mut self, slot: u64, rng: &mut R, out: &mut Out) {
        let Some(table) = &self.table else { return };
        let (roster_day, seat_table, began_ms) = (table.input.roster_day, table.hash, table.start_ms);
        let first_start = table.start_slot;
        let holders = table.holders.clone();
        // No attempt of the draw starts before its first attempt's slot: a
        // first list that starts earlier is refused ([`lists::weigh_first`]).
        if self.slot < first_start {
            say_once(&mut self.said, &mut out.log, Said::BeforeFirstAttempt, || {
                format!("no attempt starts before slot {first_start}, where the draw's first attempt starts")
            });
            return;
        }
        let Some((_, past_cap, _)) = self.floor_now(began_ms) else {
            say_once(&mut self.said, &mut out.log, Said::NoFloor, || {
                format!("no floor at slot {slot}: no slot schedule, or no time for the slot; no attempt starts")
            });
            return;
        };
        if past_cap && !self.cap_said {
            out.log.push(
                "past the cap with no key: the champion counts as frozen; the new draw is not built here, so \
                 key creation goes on with the same seats at the last floor"
                    .into(),
            );
            self.cap_said = true;
        }
        let Some(a) = self.timeline.as_ref().and_then(|t| t.running()) else { return };
        let (n, start) = (a.number, a.start);
        let end = schedule::turns_end(start, lists::max_turns(self.cfg.seats));
        let open = a.first.is_none() && end.is_some_and(|end| slot < end);
        if slot < start || !open || n < self.next_attempt {
            return;
        }
        // The floor in force at A, as the records read it, said once an
        // attempt.
        let Some(floor) = a.floor else {
            say_once(&mut self.said, &mut out.log, Said::NoFloorAtStart(n), || {
                format!("no floor in force at attempt {n}'s start, slot {start}: it doesn't start; said once")
            });
            return;
        };
        if self.floor_said != Some((n, floor)) {
            out.log.push(format!("floor {floor} in force at attempt {n}'s start, slot {start}"));
            self.floor_said = Some((n, floor));
        }
        if n > self.next_attempt {
            let next = self.next_attempt;
            out.log.push(format!("the records run attempt {n}: this node starts it, not attempt {next}"));
            self.next_attempt = n;
        }
        let Some(session) = self.session(n) else { return };
        let participants: Vec<Seat> =
            (0..self.cfg.seats).filter(|s| self.live(*s, &holders[usize::from(*s)], slot)).collect();
        if participants.len() < usize::from(floor) {
            let now = (participants.len(), floor);
            if self.waiting != Some(now) {
                out.log.push(format!(
                    "key creation attempt {} waits: {} seats live, the floor is {floor}",
                    session.attempt,
                    participants.len()
                ));
                self.waiting = Some(now);
            }
            return;
        }
        self.waiting = None;
        // The attempt starts with the live seats, under the zero first list,
        // until the first record names its list: that list then fixes its
        // participants and its first list's digest ([`Service::deal_under`]).
        let first_list = [0; 32];
        let (seats, threshold) = (self.cfg.seats, self.cfg.threshold);
        let params = DkgParams { session, roster_day, seat_table, first_list, seats, participants, threshold, floor };
        if let Err(e) = params.check() {
            out.log.push(format!("key creation attempt {} can't start: {e}", session.attempt));
            return;
        }
        // The last attempt there is leaves no next one: a node that ran it
        // would run it again and sign a second round 1. None starts there.
        let Some(next) = n.checked_add(1) else {
            say_once(&mut self.said, &mut out.log, Said::LastAttempt, || {
                format!("key creation attempt {} is the last there is: it doesn't start", session.attempt)
            });
            return;
        };
        self.next_attempt = next;
        self.start_attempt(params, start, slot, rng, out);
    }

    /// Ends this node's part in the attempt. Seats `silent` sit out the next
    /// attempt until their holders are heard from again; seats `proven` are
    /// out for the term. The next attempt starts only where the draw's
    /// records start it ([`Service::begin_attempt`]).
    fn fail_attempt<R: RngCore + CryptoRng>(
        &mut self,
        silent: &[Seat],
        proven: &[Seat],
        why: &str,
        slot: u64,
        rng: &mut R,
        out: &mut Out,
    ) {
        let Some(c) = self.creation.take() else { return };
        out.log.push(format!(
            "key creation attempt {} ends: {why}; silent {silent:?}, out for the term {proven:?}",
            c.params.session.attempt
        ));
        for s in silent {
            self.silent_at.insert(*s, slot);
        }
        self.out_for_term.extend(proven.iter().copied());
        self.begin_attempt(slot, rng, out);
    }

    /// Round 2 under the first list the chain's deciding record names,
    /// `named`: its turn, hash and list, and B, where round 2 starts
    /// ([`Service::first_named`]), with the attempt's round 1s `r1` as this
    /// node filed them. The list fixes the attempt's params
    /// ([`lists::listed_params`]): its participants are the list's seats,
    /// and round 2 names the list by the digest of its seats; the floor is
    /// the one in force at the attempt's start A, as the records read it. A
    /// list below its floor fixes no attempt, and the attempt ends, the
    /// seats silent in round 1 sitting out the next one as before. The node
    /// deals only with the round 1 of each seat the list names, the message
    /// whose hash it names, and once each seat's holder has a record here:
    /// until then it waits, and the senders' messages come again each wait.
    /// A named round 1 that hasn't come by round 2's wait's end, B + 60,
    /// never will: the attempt ends, its seat silent in round 1 with those
    /// this node never heard in it. Its own seats the list leaves out deal
    /// nothing; the others follow the list ([`SeatDkg::follow`]) and deal
    /// once. A node with no seat on the list goes on to round 2 all the
    /// same, with the outcome the list's round 1s give.
    fn deal_under<R: RngCore + CryptoRng>(
        &mut self,
        named: (u32, B32, lists::List, u64),
        r1: &BTreeMap<Seat, Vec<u8>>,
        slot: u64,
        rng: &mut R,
        out: &mut Out,
    ) {
        let (turn, hash, list, b) = named;
        let (Some(table), Some(c)) = (&self.table, &self.creation) else { return };
        // An attempt runs only with the slot schedule ([`Service::floor_now`]).
        let Some(clock) = self.chain_clock.as_deref() else { return };
        // The floor is the one in force at the attempt's start A, as the
        // records read it ([`Service::begin_attempt`]).
        let listed = lists::listed_params(&c.params, &list, &table.holders, clock, table.start_ms);
        let params = DkgParams { floor: c.params.floor, ..listed };
        let attempt = params.session.attempt;
        let mut silent: BTreeSet<Seat> =
            c.params.participants.iter().copied().filter(|s| !r1.contains_key(s)).collect();
        let past_wait = slot >= b.saturating_add(schedule::WAIT_SLOTS);
        if let Err(e) = params.check() {
            let silent: Vec<Seat> = silent.into_iter().collect();
            let why = format!("the first list of turn {turn} fixes no attempt: {e}");
            return self.fail_attempt(&silent, &[], &why, slot, rng, out);
        }
        let session = params.session;
        let holds =
            |s: Seat, hash: &B32| r1.get(&s).is_some_and(|b| Envelope::digest(&session, Kind::Round1, s, b) == *hash);
        let lacking: Vec<Seat> = list.seats.iter().filter(|(s, hash)| !holds(**s, hash)).map(|(s, _)| *s).collect();
        if !lacking.is_empty() {
            if past_wait {
                // A round 1 the list names that never came by round 2's
                // wait's end: its seat is silent in round 1 here.
                silent.extend(lacking);
                let silent: Vec<Seat> = silent.into_iter().collect();
                let why = format!("the first list of turn {turn} names round 1s this node never got");
                return self.fail_attempt(&silent, &[], &why, slot, rng, out);
            }
            say_once(&mut self.said, &mut out.log, Said::ListLacks(attempt), || {
                format!(
                    "round 2 waits: the first list of turn {turn} names a round 1 this node doesn't hold; said once \
                     for attempt {attempt}"
                )
            });
            return;
        }
        let named: BTreeMap<Seat, Vec<u8>> =
            list.seats.keys().filter_map(|s| r1.get(s).map(|body| (*s, body.clone()))).collect();
        if self.holder_keys(round2_receivers(&params)).is_none() {
            say_once(&mut self.said, &mut out.log, Said::Round2Waits(attempt), || {
                format!("round 2 waits: a receiver's holder has no record; said once for attempt {attempt}")
            });
            return;
        }
        out.log.push(format!(
            "key creation attempt {attempt}: the first list of turn {turn} fixes {} participants, floor {}",
            params.participants.len(),
            params.floor
        ));
        if let Some(c) = self.creation.as_mut() {
            let mut followed = Vec::new();
            for mut dkg in std::mem::take(&mut c.seats) {
                if !params.is_participant(dkg.seat()) {
                    continue;
                }
                match dkg.follow(params.clone()) {
                    Ok(()) => followed.push(dkg),
                    Err(e) => out.log.push(format!("seat {} can't follow the first list: {e}", dkg.seat())),
                }
            }
            c.seats = followed;
            c.params = params.clone();
            c.acted = Some((turn, hash, list));
        }
        self.dealt = Some(params);
        self.deal(&named, b, slot, rng, out);
    }

    /// Deals round 2 with the round 1s `r1`, round 2's wait running from B,
    /// `b`, a wait on.
    fn deal<R: RngCore + CryptoRng>(
        &mut self,
        r1: &BTreeMap<Seat, Vec<u8>>,
        b: u64,
        slot: u64,
        rng: &mut R,
        out: &mut Out,
    ) {
        let Some(c) = &self.creation else { return };
        let Some(keys) = self.holder_keys(round2_receivers(&c.params)) else {
            let attempt = c.params.session.attempt;
            say_once(&mut self.said, &mut out.log, Said::Round2Waits(attempt), || {
                format!("round 2 waits: a receiver's holder has no record; said once for attempt {attempt}")
            });
            return;
        };
        let session = c.params.session;
        let mut bodies = Vec::new();
        let mut bad = None;
        if let Some(c) = self.creation.as_mut() {
            let mut round1s = None;
            for dkg in &mut c.seats {
                match dkg.deal_with(r1, &mut round1s, &keys, rng) {
                    Ok(body) => bodies.push((dkg.seat(), body)),
                    Err(Error::BadRound1 { seat }) => bad = Some(seat),
                    Err(e) => out.log.push(format!("seat {} can't deal: {e}", dkg.seat())),
                }
            }
        }
        if let Some(seat) = bad {
            return self.fail_attempt(&[], &[seat], "a false round 1", slot, rng, out);
        }
        let outcome = match self.creation.as_ref().map(|c| dkg::outcome_of(&c.params, r1)) {
            Some(Ok(outcome)) => outcome,
            Some(Err(Error::BadRound1 { seat })) => {
                return self.fail_attempt(&[], &[seat], "a false round 1", slot, rng, out);
            }
            Some(Err(e)) => {
                let why = format!("no key can come from its round 1s: {e}");
                return self.fail_attempt(&[], &[], &why, slot, rng, out);
            }
            None => return,
        };
        out.log.push(format!("round 1: {} of {} messages in; round 2 sent", r1.len(), r1.len()));
        for (s, body) in bodies {
            let msg = self.envelope(session, Kind::Round2, s, body);
            out.send(msg);
        }
        if let Some(c) = self.creation.as_mut() {
            c.phase = Phase::Round2;
            c.phase_at = b;
            c.round2_opened = slot;
            c.outcome = Some(outcome);
            let second = match &c.acted {
                Some((turn, _, list)) => c.first.second_step(*turn, list),
                None => Err(Error::Params("no first list named")),
            };
            match second {
                Ok(second) => c.second = Some(second),
                Err(e) => out.log.push(format!("key creation attempt {}: no second step: {e}", session.attempt)),
            }
        }
    }

    /// The participants whose round 2 fails its check
    /// ([`crate::encrypt::checked`]: it breaks the format, or its fresh
    /// point's proof fails), in the version this node kept or in another
    /// its dealer signed (the inbox's evidence). Run once an attempt, when
    /// every round 2 is in or round 2's wait ends, by every node with the
    /// attempt, a seat in it or not; the dealer's signature on the failing
    /// round 2 is the evidence that puts it out for the term. Nodes that
    /// hold the same round 2s find the same. A participant's round 2 that
    /// comes once this node is past round 2, a second version or a late
    /// first one, is checked as it comes instead ([`Service::heard_from`]),
    /// and its dealer put out for the attempts after (the module doc's
    /// list). One from a seat off the first list that holds, or of an
    /// attempt this node dealt nothing under, is not checked: this node
    /// doesn't know the list its dealer followed. One that comes before
    /// this node deals is in the inbox, and checked here.
    fn failing_round2(&self, r2: &BTreeMap<Seat, Vec<u8>>) -> Vec<Seat> {
        let Some(c) = &self.creation else { return Vec::new() };
        let (session, context, seats) = (c.params.session, c.params.context(), c.params.seats);
        let fails =
            |dealer: Seat, body: &[u8]| crate::encrypt::checked(&session, &context, dealer, body, seats).is_err();
        let mut failing: BTreeSet<Seat> = r2
            .iter()
            .filter(|(d, b)| c.params.is_participant(**d) && fails(**d, b.as_slice()))
            .map(|(d, _)| *d)
            .collect();
        if let Some(inbox) = self.inboxes.get(&session.attempt) {
            for (_, other) in inbox.evidence() {
                if other.kind == Kind::Round2 && c.params.is_participant(other.seat) && fails(other.seat, &other.body) {
                    failing.insert(other.seat);
                }
            }
        }
        failing.into_iter().collect()
    }

    /// Puts out for the term every seat that signed two versions of one
    /// message of the attempt, of any kind, as the attempt's inbox holds
    /// them ([`Inbox::cheaters`]): every node that holds both checks them
    /// alike. Returns the attempt's participants among them and among the
    /// seats of holders proven to have signed two records, which end the
    /// attempt when round 1 or round 2 ends.
    fn put_cheaters_out(&mut self, out: &mut Out) -> Vec<Seat> {
        let mut cheaters = self.seats_of_two_records();
        let Some(c) = &self.creation else { return Vec::new() };
        if let Some(inbox) = self.inboxes.get(&c.params.session.attempt) {
            cheaters.extend(inbox.cheaters());
        }
        let participants = cheaters.iter().copied().filter(|s| c.params.is_participant(*s)).collect();
        let new: Vec<Seat> = cheaters.into_iter().filter(|s| !self.out_for_term.contains(s)).collect();
        if !new.is_empty() {
            out.log.push(format!("seats {new:?} sent two versions of one message: out for the term"));
            self.out_for_term.extend(new);
        }
        participants
    }

    /// Each own seat checks its pieces: a share, or a complaint. Every
    /// participant's round 2 passed its check before this
    /// ([`Service::failing_round2`]). Should a seat's `finish` still find
    /// one that counts as missing, the attempt ends with that dealer
    /// silent, so no order of the checks leaves the attempt waiting.
    fn check<R: RngCore + CryptoRng>(&mut self, r2: &BTreeMap<Seat, Vec<u8>>, slot: u64, rng: &mut R, out: &mut Out) {
        let Some(c) = self.creation.as_mut() else { return };
        c.complaints_opened = Some(slot);
        let session = c.params.session;
        let mut complaints = Vec::new();
        let mut missing = BTreeSet::new();
        for dkg in &c.seats {
            if c.done.contains_key(&dkg.seat()) {
                continue;
            }
            match dkg.finish(r2, &self.enc_key, &BTreeMap::new()) {
                Ok(Finish::Done(created)) => {
                    c.done.insert(dkg.seat(), *created);
                }
                Ok(Finish::Complain(dealers)) => {
                    c.complained.insert(dkg.seat(), dealers.clone());
                    complaints.push((dkg.seat(), dealers));
                }
                Err(Error::Missing { seat }) => {
                    missing.insert(seat);
                }
                Err(e) => out.log.push(format!("seat {} can't check its pieces: {e}", dkg.seat())),
            }
        }
        if !missing.is_empty() {
            let missing: Vec<Seat> = missing.into_iter().collect();
            return self.fail_attempt(&missing, &[], "a round 2 that counts as missing", slot, rng, out);
        }
        let phase = if c.complained.is_empty() { Phase::Result } else { Phase::Check };
        c.phase = phase;
        c.phase_at = slot;
        let n = r2.keys().filter(|s| c.params.is_participant(**s)).count();
        out.log.push(format!("round 2: {n} of {n} messages in; {} complaints from this node", complaints.len()));
        for (s, dealers) in complaints {
            out.log.push(format!("seat {s} complains of dealers {dealers:?}"));
            let msg = dkg::complaint_body(&dealers).and_then(|b| self.envelope(session, Kind::Complaint, s, b));
            out.send(msg);
        }
        if phase == Phase::Result {
            self.send_results(slot, out);
        }
    }

    /// The attempt's complaints in its inbox, as (complainer, dealer)
    /// pairs: a participant's complaint about another participant. One
    /// that doesn't parse counts for nothing.
    fn complaints(&self, params: &DkgParams) -> BTreeSet<(Seat, Seat)> {
        let mut pairs = BTreeSet::new();
        for (complainer, body) in self.bodies(params.session.attempt, Kind::Complaint) {
            if !params.is_participant(complainer) {
                continue;
            }
            for dealer in dkg::parse_complaint(&body).unwrap_or_default() {
                if dealer != complainer && params.is_participant(dealer) {
                    pairs.insert((complainer, dealer));
                }
            }
        }
        pairs
    }

    /// Every complaint of the attempt, weighed from its inbox alone, by
    /// every node with the attempt, a seat in it or not, whether the
    /// complaint is its own or another node's: nodes that hold the same
    /// complaints and answers put the same dealers out. A dealer whose
    /// answer is bad ([`Answered::Bad`]) is out for the term, at once; one
    /// with a complaint still open when this node's wait ends is silent.
    /// Either ends the attempt. Before the agreed lists, the wait's end is
    /// each node's own: a dealer whose answer comes at that moment can
    /// split the nodes, as a message timed at a deadline does (the module
    /// doc).
    fn weigh_complaints<R: RngCore + CryptoRng>(
        &mut self,
        slot: u64,
        timed_out: bool,
        rng: &mut R,
        out: &mut Out,
    ) -> Standing {
        let Some(c) = &self.creation else { return Standing::Ended };
        let attempt = c.params.session.attempt;
        let r1 = self.bodies(attempt, Kind::Round1);
        let answers = self.bodies(attempt, Kind::Answer);
        let (mut open, mut proven) = (BTreeSet::new(), BTreeSet::new());
        for (complainer, dealer) in self.complaints(&c.params) {
            match answered(&answers, &r1, complainer, dealer) {
                Answered::Fits(_) => {}
                Answered::Bad => {
                    proven.insert(dealer);
                }
                Answered::Open => {
                    open.insert(dealer);
                }
            }
        }
        if proven.is_empty() && (open.is_empty() || !timed_out) {
            return if open.is_empty() { Standing::Settled } else { Standing::Open };
        }
        let silent: Vec<Seat> = if timed_out { open.difference(&proven).copied().collect() } else { Vec::new() };
        let proven: Vec<Seat> = proven.into_iter().collect();
        self.fail_attempt(&silent, &proven, "no answer, or an answer that does not fit", slot, rng, out);
        Standing::Ended
    }

    /// This node's seats that complained finish with the answered pieces,
    /// once every complaint of the attempt is weighed
    /// ([`Service::weigh_complaints`], which ends the attempt for a bad
    /// answer or a silent dealer); then the attempt goes on to its
    /// results. A seat whose complaint the inbox doesn't hold (this node's
    /// own messages aren't filed while its record isn't checked) holds no
    /// share of the attempt once the wait ends, and the others' results
    /// decide the key, as on the nodes that never saw the complaint.
    fn settle<R: RngCore + CryptoRng>(&mut self, slot: u64, timed_out: bool, rng: &mut R, out: &mut Out) {
        if self.weigh_complaints(slot, timed_out, rng, out) == Standing::Ended {
            return;
        }
        let Some(c) = &self.creation else { return };
        let attempt = c.params.session.attempt;
        let r1 = self.bodies(attempt, Kind::Round1);
        let r2 = self.bodies(attempt, Kind::Round2);
        let answers = self.bodies(attempt, Kind::Answer);
        let (mut silent, mut proven) = (BTreeSet::new(), BTreeSet::new());
        let mut finished = Vec::new();
        for (seat, dealers) in &c.complained {
            let pieces: BTreeMap<Seat, Vec<u8>> = dealers
                .iter()
                .filter_map(|d| match answered(&answers, &r1, *seat, *d) {
                    Answered::Fits(piece) => Some((*d, piece)),
                    Answered::Bad | Answered::Open => None,
                })
                .collect();
            if pieces.len() != dealers.len() {
                continue;
            }
            if let Some(dkg) = c.seats.iter().find(|x| x.seat() == *seat) {
                match dkg.finish(&r2, &self.enc_key, &pieces) {
                    Ok(Finish::Done(created)) => finished.push((*seat, *created)),
                    Ok(Finish::Complain(more)) => silent.extend(more),
                    Err(Error::DealerOut { dealer }) => {
                        proven.insert(dealer);
                    }
                    Err(Error::Missing { seat: dealer }) => {
                        silent.insert(dealer);
                    }
                    Err(e) => out.log.push(format!("seat {seat} can't finish: {e}")),
                }
            }
        }
        if !silent.is_empty() || !proven.is_empty() {
            let silent: Vec<Seat> = silent.difference(&proven).copied().collect();
            let proven: Vec<Seat> = proven.into_iter().collect();
            return self.fail_attempt(&silent, &proven, "no answer, or an answer that does not fit", slot, rng, out);
        }
        let mut all_done = false;
        if let Some(c) = self.creation.as_mut() {
            for (seat, created) in finished {
                out.log.push(format!("seat {seat}: the answered pieces fit; nobody is out"));
                c.complained.remove(&seat);
                c.done.insert(seat, created);
            }
            if !c.complained.is_empty() && timed_out {
                let unfiled: Vec<Seat> = c.complained.keys().copied().collect();
                out.log.push(format!("seats {unfiled:?} hold no share of this attempt: their complaints aren't filed"));
                c.complained.clear();
            }
            if c.complained.is_empty() {
                c.phase = Phase::Result;
                c.phase_at = slot;
                all_done = true;
            }
        }
        if all_done {
            self.send_results(slot, out);
        }
    }

    /// A dealer answers the complaints against it a short while after the
    /// first, so complaints that come together share one message, and
    /// again whenever a complaint comes that its answer doesn't cover. Each
    /// answer covers every complainer so far, with the same pieces, so the
    /// inbox keeps the newest in place of the one before
    /// ([`crate::wire::Inbox::add`]) and nobody counts it as two versions.
    fn answer_complaints(&mut self, slot: u64, out: &mut Out) {
        let Some(c) = &self.creation else { return };
        if c.phase == Phase::Round1 || slot < c.phase_at.saturating_add(lists::quarter(schedule::WAIT_SLOTS)) {
            return;
        }
        let session = c.params.session;
        let mut against: BTreeMap<Seat, BTreeSet<Seat>> = BTreeMap::new();
        for (complainer, dealer) in self.complaints(&c.params) {
            against.entry(dealer).or_default().insert(complainer);
        }
        let mut sent = Vec::new();
        for dkg in &c.seats {
            let Some(complainers) = against.get(&dkg.seat()) else { continue };
            let answered = c.answered.get(&dkg.seat());
            if answered.is_some_and(|a| complainers.is_subset(a)) {
                continue;
            }
            let mut all = complainers.clone();
            all.extend(answered.into_iter().flatten().copied());
            let all: Vec<Seat> = all.into_iter().collect();
            out.log.push(format!("seat {} answers complaints of seats {all:?}", dkg.seat()));
            let msg = dkg.answer(&all).and_then(|b| self.envelope(session, Kind::Answer, dkg.seat(), b));
            out.send(msg);
            sent.push((dkg.seat(), all));
        }
        if let Some(c) = self.creation.as_mut() {
            for (seat, all) in sent {
                c.answered.entry(seat).or_default().extend(all);
            }
        }
    }

    /// Each own seat that finished sends its result: the attempt's outcome
    /// as this node computed it from the round 1s ([`dkg::outcome_of`]). A
    /// seat that ended with another key or transcript, which the library's
    /// part 3 and that computation never give, sends none and holds no
    /// share of the attempt. They go out once, and only from C, where the
    /// results start, under the list the chain's second record names, if
    /// that list names every participant with the round 2 this node holds
    /// of it ([`Service::second_stands`]).
    fn send_results(&mut self, slot: u64, out: &mut Out) {
        let agrees = self.creation.as_ref().is_some_and(|c| self.second_stands(c, slot) == SecondStands::Agrees);
        let Some(c) = self.creation.as_mut() else { return };
        if c.results_out || !agrees {
            return;
        }
        let Some(outcome) = c.outcome else { return };
        c.results_out = true;
        let differ: Vec<Seat> = c.done.iter().filter(|(_, d)| d.outcome != outcome).map(|(s, _)| *s).collect();
        if !differ.is_empty() {
            out.log.push(format!(
                "seats {differ:?} ended with another key or transcript than the round 1s give: no result sent"
            ));
            c.done.retain(|s, _| !differ.contains(s));
        }
        let (session, seats): (Session, Vec<Seat>) = (c.params.session, c.done.keys().copied().collect());
        for seat in seats {
            let msg = self.envelope(session, Kind::Result, seat, outcome.encode());
            out.send(msg);
        }
    }

    /// The attempt's results, once every participant's is in or their wait
    /// ends at C + 60, C the slot they start at as the chain's second record
    /// gives it ([`Service::second_record`]). A result counts if it equals
    /// the outcome this node computed from the round 1s it filed
    /// ([`dkg::Outcome`]), with a seat in the attempt or not, so no result
    /// a seat sends becomes the one wanted. One that names this node's view
    /// with another key or transcript, or that doesn't decode, is a lie its
    /// seat signed, and that seat is out for the term. One from another
    /// view counts for nothing, as does one from a seat outside the attempt
    /// or out for the term. With at least the floor counted the key is
    /// taken, never at the threshold alone; short of it the attempt ends,
    /// and the participants whose results didn't count sit out the next one
    /// as silent seats do. No key is taken while a complaint of the attempt
    /// is open, and a bad answer or a dealer silent to the end of the
    /// phase's wait ends the attempt here as on the complainer's node
    /// ([`Service::weigh_complaints`]).
    ///
    /// No result goes out and no key is taken before C, and then only under
    /// the list the second record names ([`Service::second_stands`]): no
    /// hold on gossip, nor a turn still open, holds them back or lets them
    /// out. Where no list here has the record's seats, that is said once,
    /// and the records end the attempt at C + 60 with no seat silent
    /// ([`Service::follow_records`]). Where the list leaves a participant
    /// out, names another round 2 of one, or names a seat that isn't a
    /// participant, the attempt ends, the participants it doesn't name with
    /// their round 2 sitting out the next one as silent seats do: this crate
    /// makes a key only from every participant's round 2. With the key the
    /// node files signing rounds, not attempts, and what lies outside them
    /// goes at the end of this step ([`Service::step`]).
    fn results<R: RngCore + CryptoRng>(&mut self, slot: u64, rng: &mut R, out: &mut Out) {
        let phase_at = self.creation.as_ref().map_or(0, |c| c.phase_at);
        let timed_out = slot >= phase_at.saturating_add(schedule::WAIT_SLOTS);
        if self.weigh_complaints(slot, timed_out, rng, out) != Standing::Settled {
            return;
        }
        let Some(c) = &self.creation else { return };
        let attempt = c.params.session.attempt;
        match self.second_stands(c, slot) {
            SecondStands::Agrees => {}
            SecondStands::Waits => return,
            SecondStands::Lacks { turn, digest } => {
                say_once(&mut self.said, &mut out.log, Said::NoSecondList(attempt), || {
                    format!(
                        "key creation attempt {attempt}: no result goes out and no key is taken: no list here has \
                         the seats of the second record of turn {turn}, digest {}; said once",
                        hex(&digest)
                    )
                });
                return;
            }
            SecondStands::Differs { turn, left, others } => {
                let why = format!(
                    "the list of the second record of turn {turn} differs from the round 2s this node holds: dealers \
                     {left:?} left out or named with another round 2, seats {others:?} named that aren't participants"
                );
                return self.fail_attempt(&left, &[], &why, slot, rng, out);
            }
        }
        let start = self.second_record(attempt).map(|(_, c)| c);
        let over = start.is_some_and(|c| slot >= c.saturating_add(schedule::WAIT_SLOTS));
        self.send_results(slot, out);
        let Some(c) = &self.creation else { return };
        let mut results = self.bodies(c.params.session.attempt, Kind::Result);
        results.retain(|s, _| c.params.is_participant(*s));
        let all = results.len() == c.params.participants.len();
        if !all && !over {
            return;
        }
        let Some(want) = c.outcome else { return };
        let (mut matching, mut lied) = (BTreeSet::new(), Vec::new());
        for (seat, body) in &results {
            if self.out_for_term.contains(seat) {
                continue;
            }
            match dkg::Outcome::decode(body) {
                Ok(r) if r == want => {
                    matching.insert(*seat);
                }
                Ok(r) if !r.same_view(&want) && r.transcript != want.transcript => {}
                _ => lied.push(*seat),
            }
        }
        let floor = c.params.floor;
        if matching.len() < usize::from(floor) {
            let placed = |s: &Seat| matching.contains(s) || lied.contains(s) || self.out_for_term.contains(s);
            let silent: Vec<Seat> = c.params.participants.iter().copied().filter(|s| !placed(s)).collect();
            let why = format!("{} matching results in, below the floor of {floor}", matching.len());
            return self.fail_attempt(&silent, &lied, &why, slot, rng, out);
        }
        let endorse = dkg::endorsement_digest(&c.params, &want.group_key, &want.transcript);
        out.log.push(format!(
            "key created at attempt {}: group key {}, transcript {}, results {} of {} at the floor of {floor}, \
             endorsement digest {}",
            c.params.session.attempt,
            hex(&want.group_key),
            hex(&want.transcript),
            matching.len(),
            c.params.participants.len(),
            hex(&endorse)
        ));
        let (participants, threshold) = (c.params.participants.clone(), c.params.threshold);
        if !lied.is_empty() {
            out.log.push(format!("seats {lied:?} signed a false result: out for the term"));
            self.out_for_term.extend(lied);
        }
        if let Some(c) = self.creation.take() {
            let shares = c.done.into_values().filter(|d| d.outcome == want).map(|d| d.share).collect();
            self.key = Some(Key { shares, group_key: want.group_key, participants, threshold });
            out.created = true;
        }
    }

    // Signing.

    /// The runner's reading of its request's round that ended unsigned:
    /// the round's collector's holder collects no later round of the
    /// request, and the seats its package chose that sent no partial
    /// signature, with their holders, are left out of the request's later
    /// rounds ([`left_out_for`]), as many as leave in the threshold of the
    /// seats whose commitments for this round the runner holds. A package
    /// of the runner's own seat is here whether or not it reached the
    /// others, so a round the runner collected leaves no signer out.
    fn after_unsigned(&self, key: &Key, a: &mut Active) {
        let Some(r) = self.rounds.get(&a.round) else { return };
        let Some(table) = self.table.as_ref() else { return };
        if let Some(holder) = table.holders.get(usize::from(r.collector)) {
            a.collectors_out.insert(*holder);
        }
        let own = table.holders.get(usize::from(r.collector)) == Some(&self.cfg.runner);
        let package = if own { None } else { self.bodies(a.round, Kind::Package).remove(&r.collector) };
        let chosen = package.and_then(|p| sign::package_seats(&p, key.participants.iter().copied()).ok());
        let parts = self.bodies(a.round, Kind::Share);
        for seat in chosen.unwrap_or_default().into_iter().filter(|s| !parts.contains_key(s)) {
            let Some(holder) = table.holders.get(usize::from(seat)) else { continue };
            a.withheld.retain(|w| *w != (*holder, seat));
            a.withheld.push((*holder, seat));
        }
        let mut committed: BTreeSet<Seat> = self.bodies(a.round, Kind::Commit).into_keys().collect();
        committed.retain(|s| key.participants.contains(s));
        a.left_out = left_out_for(table, key, &a.withheld, &committed);
    }

    fn run_signing<R: RngCore + CryptoRng>(&mut self, reading: &Reading, rng: &mut R, out: &mut Out) {
        self.propose(reading.now_ms, out);
        let rounds: Vec<u32> = self.proposals.keys().copied().collect();
        for round in rounds {
            if !self.rounds.contains_key(&round) {
                self.commit(round, reading, rng, out);
            }
            self.collect(round, out);
            self.sign_package(round, reading, out);
            self.finish_round(round, out);
        }
    }

    /// The runner proposes its next request, or the same one again in a
    /// new round when the last round ran past its wait or its collector's
    /// signature failed the chain's check ([`Service::finish_round`]). The
    /// proposal names the round's collector ([`collector_for`]) and the
    /// seats its package leaves out ([`Service::after_unsigned`]).
    fn propose(&mut self, now_ms: u64, out: &mut Out) {
        if !self.is_runner() {
            return;
        }
        let Some(key) = self.key.as_ref() else { return };
        let mut a = match self.active.take() {
            None => {
                let Some((name, tx)) = self.requests.pop_front() else { return };
                let (collectors_out, withheld, left_out) = (BTreeSet::new(), Vec::new(), Vec::new());
                Active { name, tx, round: self.next_round, proposed_ms: now_ms, collectors_out, withheld, left_out }
            }
            Some(mut a) => {
                let failed = self.rounds.get(&a.round).is_some_and(|r| r.failed);
                if !failed && now_ms < a.proposed_ms.saturating_add(self.cfg.wait_ms) {
                    self.active = Some(a);
                    return;
                }
                let why =
                    if failed { ": its collector's signature failed the chain's check" } else { " after the wait" };
                out.log.push(format!("request {}: round {} unsigned{why}; a new round", a.name, a.round));
                self.after_unsigned(key, &mut a);
                a.round = self.next_round;
                a.proposed_ms = now_ms;
                a
            }
        };
        let round = a.round;
        self.next_round = round.saturating_add(1);
        let table = self.table.as_ref();
        let collector = table.and_then(|t| collector_for(t, key, &self.cfg.runner, &mut a));
        let proposal = match (collector, self.session(round)) {
            (Some(c), Some(session)) => Proposal::new(session, c, a.left_out.clone(), a.tx.clone(), &self.message_key),
            (None, _) => Err(Error::Params("no seat to collect")),
            (_, None) => Err(Error::Params("no network yet")),
        };
        match proposal.and_then(|p| p.encode().map(|b| (p, b))) {
            Ok((p, bytes)) => {
                let left_out =
                    if p.left_out.is_empty() { String::new() } else { format!(", seats {:?} left out", p.left_out) };
                let (name, collector) = (&a.name, p.collector);
                out.log.push(format!(
                    "request {name}: proposed in round {round}, collected by seat {collector}{left_out}"
                ));
                out.publish.push(bytes);
                self.proposals.insert(round, p);
                self.newest_round = self.newest_round.max(round);
            }
            Err(e) => out.log.push(format!("request {}: not proposed in round {round}: {e}", a.name)),
        }
        self.active = Some(a);
    }

    /// The runner's message key, from its record.
    fn runner_key(&self) -> Option<[u8; 32]> {
        self.records.get(&self.cfg.runner).map(|r| r.message_key)
    }

    fn request_of(&self, p: &Proposal) -> Result<(B32, Request), String> {
        let key = self.key.as_ref().ok_or("no key")?;
        if let Some(why) = misfit(key, p) {
            return Err(why.into());
        }
        let tx = SignedTx::decode(&p.tx).map_err(|e| format!("the transaction does not decode: {e:?}"))?;
        if Some(tx.network_id) != self.network_id {
            return Err("a transaction of another network".into());
        }
        let tx_id = tx.tx_id().map_err(|e| format!("no txId: {e:?}"))?;
        let h = &tx.header;
        let signer = TxSigner {
            principal: h.principal,
            key_type: h.key_type,
            key_id: h.key_id,
            auth_ref: h.auth_ref,
            max_fee: h.max_fee,
        };
        let request = Request {
            champion_id: self.cfg.champion_id,
            act: Act::Transaction { op: tx.op_type, signer },
            key: key.group_key,
            proposal: p.signed_digest(),
            proposer: p.proposer,
            proposal_sig: p.sig,
        };
        Ok((tx_id, request))
    }

    /// Says how check 4 reads the champion's key, naming the finalized
    /// block it was read at, once for each change of the key or its grant:
    /// a key other than this node's, or none installed, leaves this node's
    /// shares idle. Nothing is said before the node has its key.
    fn say_key(&mut self, reading: &Reading, log: &mut Vec<String>) {
        let Some(own) = self.key.as_ref().map(|k| k.group_key) else { return };
        let now = reading.champion_key.installed().map(|i| (i.key, i.grant_id));
        if self.key_said == Some(now) {
            return;
        }
        self.key_said = Some(now);
        let at = at_block(reading.champion_block);
        log.push(match now {
            Some((k, grant)) if k == own => {
                format!("the chain's key for the champion is this node's, {}, grant {}{at}", hex(&own), hex(&grant))
            }
            Some((k, _)) => format!(
                "the chain's key for the champion is {}, not this node's {}{at}: this node refuses every request, and \
                 its shares are idle for the term",
                hex(&k),
                hex(&own)
            ),
            None => format!(
                "the chain has installed no key for the champion{at}: this node refuses every request until it does"
            ),
        });
    }

    fn may_sign(&self, reading: &Reading, request: &Request) -> Result<(), Refusal> {
        let view = View {
            reading,
            runner_keys: self.runner_key().into_iter().collect(),
            ops: &self.cfg.ops,
            within: self.recent(reading.now_ms) < self.cfg.max_per_hour as usize,
        };
        checks::may_sign(&view, request, &Limits::default())
    }

    fn recent(&self, now_ms: u64) -> usize {
        self.signed_ms.iter().filter(|t| now_ms < t.saturating_add(3_600_000)).count()
    }

    /// Signing, round 1: the checks, then a commitment for each own seat.
    fn commit<R: RngCore + CryptoRng>(&mut self, round: u32, reading: &Reading, rng: &mut R, out: &mut Out) {
        let Some(p) = self.proposals.get(&round) else { return };
        let (collector, left_out) = (p.collector, p.left_out.clone());
        let Some(session) = self.session(round) else { return };
        let (tx_id, request) = match self.request_of(p) {
            Ok(x) => x,
            Err(why) => {
                out.log.push(format!("round {round}: proposal refused: {why}"));
                self.proposals.remove(&round);
                return;
            }
        };
        let refusal = self.may_sign(reading, &request).err();
        let mut nonces = Vec::with_capacity(self.key.as_ref().map_or(0, |k| k.shares.len()));
        let mut msgs = Vec::new();
        let at = at_block(reading.champion_block);
        if let Some(r) = refusal {
            out.log.push(format!("round {round}: tx {} refused: {r:?}{at}", hex(&tx_id)));
        } else if let Some(key) = &self.key {
            for share in &key.shares {
                match sign::commit(share, &tx_id, rng) {
                    Ok((n, body)) => {
                        msgs.push(self.envelope(session, Kind::Commit, share.seat(), body));
                        nonces.push(n);
                    }
                    Err(e) => out.log.push(format!("round {round}: seat {} can't commit: {e}", share.seat())),
                }
            }
            out.log.push(format!(
                "round {round}: tx {} passes the checks; {} commitments sent{at}",
                hex(&tx_id),
                msgs.len()
            ));
        }
        for m in msgs {
            out.send(m);
        }
        let finished = refusal.is_some();
        let started_ms = reading.now_ms;
        let (package_sent, shared, failed) = (false, false, false);
        let r =
            Round { tx_id, request, nonces, started_ms, package_sent, shared, finished, failed, collector, left_out };
        self.rounds.insert(round, r);
    }

    /// The collector: the package from the first `threshold` commitments
    /// once they are in. Only the key's seats sign: a drawn seat that
    /// missed the attempt that made the key still has a record, so its
    /// commitment checks, but the key holds no share of it and a package
    /// with it never adds up. Seats whose parts failed before are left out
    /// too, and so are the seats the round's proposal leaves out.
    fn collect(&mut self, round: u32, out: &mut Out) {
        let Some(key) = &self.key else { return };
        let Some(r) = self.rounds.get(&round) else { return };
        let collector = r.collector;
        if r.package_sent || r.finished || !key.shares.iter().any(|s| s.seat() == collector) {
            return;
        }
        let Some(session) = self.session(round) else { return };
        let seats = key.participants.iter().copied();
        let allowed: BTreeSet<Seat> =
            seats.filter(|s| !self.bad_signers.contains(s) && !r.left_out.contains(s)).collect();
        let mut commitments = self.bodies(round, Kind::Commit);
        commitments.retain(|s, _| allowed.contains(s));
        if commitments.len() < usize::from(key.threshold) {
            return;
        }
        let package = loop {
            match sign::package(&r.tx_id, &commitments, key.threshold, &allowed) {
                Ok(p) => break p,
                Err(Error::BadCommitment { seat }) => {
                    out.log.push(format!("round {round}: seat {seat}'s commitment refused"));
                    commitments.remove(&seat);
                }
                Err(e) => {
                    out.log.push(format!("round {round}: no package yet: {e}"));
                    return;
                }
            }
        };
        let chosen = sign::package_seats(&package, key.participants.iter().copied()).unwrap_or_default();
        out.log.push(format!("round {round}: package of seats {chosen:?}"));
        let msg = self.envelope(session, Kind::Package, collector, package);
        out.send(msg);
        if let Some(r) = self.rounds.get_mut(&round) {
            r.package_sent = true;
        }
    }

    /// Signing, round 2: the collector's package, checked again, signed by
    /// each own seat it chose.
    fn sign_package(&mut self, round: u32, reading: &Reading, out: &mut Out) {
        let Some(key) = &self.key else { return };
        let Some(r) = self.rounds.get(&round) else { return };
        let collector = r.collector;
        if r.shared || r.finished {
            return;
        }
        let Some(package) = self.bodies(round, Kind::Package).remove(&collector) else { return };
        let Some(session) = self.session(round) else { return };
        if let Err(refusal) = self.may_sign(reading, &r.request) {
            let at = at_block(reading.champion_block);
            out.log.push(format!("round {round}: tx {} refused at signing: {refusal:?}{at}", hex(&r.tx_id)));
            if let Some(r) = self.rounds.get_mut(&round) {
                r.finished = true;
            }
            return;
        }
        let tx_id = r.tx_id;
        let Some(r) = self.rounds.get_mut(&round) else { return };
        let nonces = std::mem::take(&mut r.nonces);
        r.shared = true;
        let mut msgs = Vec::new();
        let own: Vec<Seat> = key.shares.iter().map(KeyShare::seat).collect();
        let chosen = sign::package_seats(&package, own).unwrap_or_default();
        for n in nonces {
            let seat = n.seat();
            if !chosen.contains(&seat) {
                continue;
            }
            let Some(share) = key.shares.iter().find(|s| s.seat() == seat) else { continue };
            match sign::sign(share, n, &package, &tx_id) {
                Ok(part) => msgs.push(self.envelope(session, Kind::Share, seat, part)),
                Err(e) => out.log.push(format!("round {round}: seat {seat} can't sign: {e}")),
            }
        }
        if !msgs.is_empty() {
            self.signed_ms.push_back(reading.now_ms);
            while self.signed_ms.len() > SIGNED_KEPT {
                self.signed_ms.pop_front();
            }
        }
        out.log.push(format!("round {round}: {} partial signatures sent", msgs.len()));
        for m in msgs {
            out.send(m);
        }
    }

    /// The collector adds up the parts; everyone checks the signature with
    /// the chain's own check. A collector's signature that fails it, or
    /// that isn't 64 bytes, finishes nothing: the round ends unsigned and
    /// nothing is handed on, and the runner proposes the request again at
    /// once, naming another collector ([`Service::propose`]). A signature
    /// that passes for the transaction of the runner's request is handed
    /// on whichever of the request's rounds it ends, a late one for an
    /// earlier round too: the request is then signed, and its round in
    /// progress is left to lapse.
    fn finish_round(&mut self, round: u32, out: &mut Out) {
        let Some(key) = &self.key else { return };
        let Some(r) = self.rounds.get(&round) else { return };
        if r.finished || r.failed {
            return;
        }
        let collector = r.collector;
        let Some(session) = self.session(round) else { return };
        let tx_id = r.tx_id;
        let mut finished = None;
        if let Some(sig) = self.bodies(round, Kind::Signature).remove(&collector) {
            finished = Some(sig);
        } else if key.shares.iter().any(|s| s.seat() == collector) {
            if let Some(package) = self.bodies(round, Kind::Package).remove(&collector) {
                let chosen = sign::package_seats(&package, key.participants.iter().copied()).unwrap_or_default();
                let parts = self.bodies(round, Kind::Share);
                if chosen.iter().all(|s| parts.contains_key(s)) {
                    let parts: BTreeMap<Seat, Vec<u8>> =
                        parts.into_iter().filter(|(s, _)| chosen.contains(s)).collect();
                    let Some(share) = key.shares.first() else { return };
                    match sign::aggregate(share.public(), &package, &parts) {
                        Ok(sig) => {
                            let msg = self.envelope(session, Kind::Signature, collector, sig.to_vec());
                            out.send(msg);
                            finished = Some(sig.to_vec());
                        }
                        Err(Error::BadShare { seat }) => {
                            out.log.push(format!("round {round}: seat {seat}'s partial signature is wrong"));
                            self.bad_signers.insert(seat);
                        }
                        Err(e) => out.log.push(format!("round {round}: no signature: {e}")),
                    }
                }
            }
        }
        let Some(body) = finished else { return };
        let group_key = key.group_key;
        let check = chain_tx::sig::verify_tx_signature(
            &chain_tx::sig::Native,
            &tx_id,
            &body,
            &[],
            chain_tx::sig::SignerKey::Ed25519(&group_key),
        );
        if let Err(e) = check {
            out.log.push(format!(
                "round {round}: collector seat {collector}'s signature for tx {} fails the chain's check: {e:?}; \
                 the round ends unsigned, and the request's next round has another collector",
                hex(&tx_id)
            ));
            if let Some(r) = self.rounds.get_mut(&round) {
                r.failed = true;
            }
            return;
        }
        let Ok(sig) = exact::<64>(&body, "signature") else { return };
        out.log.push(format!(
            "round {round}: signature {} for tx {} passes the chain's keyType 2 check",
            hex(&sig),
            hex(&tx_id)
        ));
        if let Some(r) = self.rounds.get_mut(&round) {
            r.finished = true;
        }
        if let Some(a) = &self.active {
            if SignedTx::decode(&a.tx).ok().and_then(|t| t.tx_id().ok()) == Some(tx_id) {
                out.signed.push((a.name.clone(), sig));
                self.active = None;
            }
        }
    }

    /// When the last signing round of this node started, for its status.
    pub fn last_round_ms(&self) -> Option<u64> {
        self.rounds.values().map(|r| r.started_ms).max()
    }
}

/// What a member's checks read: the step's reading, with the champion's key
/// as the chain installed it, the runner's message key and the hourly
/// bound.
struct View<'a> {
    reading: &'a Reading,
    runner_keys: Vec<[u8; 32]>,
    ops: &'a [u16],
    within: bool,
}

/// The finalized block a reading's champion facts were read at, as the
/// lines that say what the checks found end.
fn at_block((slot, root): (u64, B32)) -> String {
    format!(" (finalized slot {slot}, block {})", hex(&root))
}

impl ChainView for View<'_> {
    fn head_lag_slots(&self) -> u64 {
        self.reading.head_lag_slots
    }

    fn finalized_lag_epochs(&self) -> u64 {
        self.reading.finalized_lag_epochs
    }

    /// The champion with the key the chain installed for it and what was
    /// read with it, at one finalized block; none while it has installed
    /// none.
    fn champion(&self, _champion_id: &B32) -> Option<ChampionView> {
        let i = self.reading.champion_key.installed()?;
        Some(ChampionView {
            key: i.key,
            grant_id: i.grant_id,
            ops: i.ops.clone(),
            fee_left: i.fee_left,
            frozen: i.frozen,
            paused: i.paused,
            runner_keys: self.runner_keys.clone(),
        })
    }

    fn champion_op(&self, op: u16) -> bool {
        self.ops.contains(&op)
    }

    fn within_limits(&self, _champion_id: &B32, _act: &Act) -> bool {
        self.within
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(dead_code)]
    #[path = "../../../tests/common/chain.rs"]
    mod chain;
    mod signing;

    use chain::{Chain, Endorsed};

    #[test]
    fn records_and_proposals_round_trip() {
        let r = Record { network_id: [1; 32], key_id: [2; 32], message_key: [3; 32], enc_key: [4; 32], sig: [5; 96] };
        let bytes = r.encode();
        assert_eq!(bytes.len(), RECORD_BYTES + COUNTER_LEN);
        assert_eq!(Record::decode(&bytes).unwrap(), r);
        assert!(Record::decode(&bytes[1..]).is_err());
        // Two copies under other counters differ in their last 4 bytes
        // alone and decode to one record; a record takes exactly the
        // counter's 4 bytes after its signature.
        let (one, two) = (r.encode_with(1), r.encode_with(2));
        assert_eq!((&one[..RECORD_BYTES], &one[RECORD_BYTES..]), (&bytes[..RECORD_BYTES], &[0, 0, 0, 1][..]));
        assert_eq!((&two[..RECORD_BYTES], &two[RECORD_BYTES..]), (&bytes[..RECORD_BYTES], &[0, 0, 0, 2][..]));
        assert_eq!(Record::decode(&one).unwrap(), Record::decode(&two).unwrap());
        for after in 0..=9usize {
            let mut m = bytes[..RECORD_BYTES].to_vec();
            m.extend((0..after).map(|i| i as u8));
            assert_eq!(Record::decode(&m).is_ok(), after == COUNTER_LEN, "{after} bytes after the signature");
        }

        let mut rng = rand_core::OsRng;
        let key = MessageKey::generate(&mut rng);
        let session = Session { network_id: [1; 32], champion_id: [2; 32], term: 3, attempt: 4 };
        let p = Proposal::new(session, 2, vec![1, 5], vec![9; 100], &key).unwrap();
        let bytes = p.encode().unwrap();
        assert_eq!(bytes[0], PROPOSAL);
        assert_eq!(bytes.len(), 1 + 76 + 2 + 2 + 2 * 2 + 4 + 100 + 32 + 64);
        let back = Proposal::decode(&bytes).unwrap();
        assert_eq!(back, p);
        assert!(crate::msgkey::verify(&back.proposer, &back.signed_digest(), &back.sig));
        assert!(Proposal::decode(&bytes[..bytes.len() - 1]).is_err());
    }

    /// A proposal's left-out seats rise, at most [`MAX_SEATS`] of them: one
    /// that names a seat twice or out of order, or one seat more, is
    /// neither made nor taken. The runner's signature covers the collector
    /// and the left-out seats.
    #[test]
    fn a_proposals_left_out_seats_rise_and_are_signed() {
        let key = MessageKey::generate(&mut rand_core::OsRng);
        let p = Proposal::new(round_session(4), 2, vec![1, 5], vec![9; 100], &key).unwrap();
        let bytes = p.encode().unwrap();
        // The collector is at 77, the count at 79 and the seats from 81.
        assert_eq!(bytes[77..85], [0, 2, 0, 2, 0, 1, 0, 5]);
        for seats in [[0, 5, 0, 1], [0, 5, 0, 5]] {
            let mut bad = bytes.clone();
            bad[81..85].copy_from_slice(&seats);
            assert!(Proposal::decode(&bad).is_err(), "{seats:?}");
        }
        assert!(Proposal { left_out: vec![5, 1], ..p.clone() }.encode().is_err());

        let most = Proposal::new(round_session(4), 2, (0..MAX_SEATS).collect(), vec![9; 100], &key).unwrap();
        let most_bytes = most.encode().unwrap();
        assert_eq!(Proposal::decode(&most_bytes).unwrap(), most);
        let mut over = most_bytes;
        over[79..81].copy_from_slice(&(MAX_SEATS + 1).to_be_bytes());
        let end = 81 + 2 * usize::from(MAX_SEATS);
        over.splice(end..end, MAX_SEATS.to_be_bytes());
        assert!(Proposal::decode(&over).is_err());
        assert!(Proposal { left_out: (0..=MAX_SEATS).collect(), ..most }.encode().is_err());

        assert!(crate::msgkey::verify(&p.proposer, &p.signed_digest(), &p.sig));
        for other in [Proposal { collector: 3, ..p.clone() }, Proposal { left_out: vec![1, 6], ..p.clone() }] {
            assert!(!crate::msgkey::verify(&other.proposer, &other.signed_digest(), &other.sig));
        }
    }

    /// A record goes out only once it is saved with its keys: while the
    /// save fails nothing goes out, and the record that then goes out is the
    /// one saved, naming the keys saved with it.
    #[test]
    fn a_record_is_sent_only_after_it_is_saved_with_its_keys() {
        use std::sync::{Arc, Mutex};
        // Each record saved, with the public keys of the keys saved with it.
        type Saved = Vec<(Record, [u8; 32], [u8; 32])>;

        let saved: Arc<Mutex<Saved>> = Arc::new(Mutex::new(Vec::new()));
        let failing = Arc::new(Mutex::new(true));
        let (into, fails) = (saved.clone(), failing.clone());
        let save_record: SaveRecord = Box::new(move |r, keys| {
            if *fails.lock().unwrap() {
                return Err(Error::Io("the disk is full".into()));
            }
            into.lock().unwrap().push((r.clone(), keys.message_key().public(), keys.enc_key().public()));
            Ok(())
        });
        let keys = ServiceKeys::generate(&mut rand_core::OsRng);
        let (mk, ek) = (keys.message_key().public(), keys.enc_key().public());
        let cfg = Committee {
            champion_id: [2; 32],
            term: 1,
            seats: 16,
            threshold: 11,
            epoch: 1,
            runner: [7; 32],
            ops: Vec::new(),
            wait_ms: 30_000,
            max_per_hour: 10,
        };
        let mut service = Service::new(
            cfg,
            vec![[7; 32]],
            keys,
            Box::new(|_, _, _, _| Some([5; 96])),
            Box::new(|_, _, _| true),
            save_record,
            Round1s { saved: Vec::new(), save: Box::new(|_| Ok(())) },
        )
        .unwrap();
        service.network_id = Some([1; 32]);

        let mut out = Out::default();
        service.send_records(0, &mut out);
        assert!(out.publish.is_empty(), "a record went out before it was saved");
        assert!(saved.lock().unwrap().is_empty());
        assert!(out.log.iter().any(|l| l.contains("not saved, so not sent")));

        *failing.lock().unwrap() = false;
        let mut out = Out::default();
        service.send_records(schedule::WAIT_SLOTS, &mut out);
        assert_eq!(out.publish.len(), 1);
        let kept = saved.lock().unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(Record::decode(&out.publish[0]).unwrap(), kept[0].0);
        assert_eq!((kept[0].0.message_key, kept[0].0.enc_key), (mk, ek));
        assert_eq!((kept[0].1, kept[0].2), (mk, ek));
    }

    #[test]
    fn a_record_s_keys_must_be_usable_points() {
        let good_msg = MessageKey::generate(&mut rand_core::OsRng).public();
        let good_enc = EncKey::generate(&mut rand_core::OsRng).public();
        let record =
            |message_key, enc_key| Record { network_id: [1; 32], key_id: [2; 32], message_key, enc_key, sig: [5; 96] };
        assert!(record(good_msg, good_enc).keys_usable());
        let mut one = [0u8; 32];
        one[0] = 1;
        // Encryption keys that are no usable point: the identity, a
        // negative field element, and bytes that aren't a canonical encoding.
        assert!(!record(good_msg, [0; 32]).keys_usable());
        assert!(!record(good_msg, one).keys_usable());
        assert!(!record(good_msg, [0xff; 32]).keys_usable());
        // Message keys of small order: y = 0, and y = 1, the identity.
        assert!(!record([0; 32], good_enc).keys_usable());
        assert!(!record(one, good_enc).keys_usable());
        // A message key with a part of order 2, (0, -1), added to the base
        // point: the chain's enroll test admits it, the record check doesn't.
        let mut minus_one = [0xff; 32];
        minus_one[0] = 0xec;
        minus_one[31] = 0x7f;
        let two = curve25519_dalek::edwards::CompressedEdwardsY(minus_one).decompress().unwrap();
        let mixed = (curve25519_dalek::constants::ED25519_BASEPOINT_POINT + two).compress().to_bytes();
        assert!(chain_tx::sig::is_enrollable_ed25519_key(&mixed));
        assert!(!record(mixed, good_enc).keys_usable());
    }

    /// One validator's records, one with each kind of bad key, are refused;
    /// the node's own 15 seats then make key creation's first two rounds
    /// without that validator's seat, dealing it nothing. The first list's
    /// record names the node's holder alone as endorsing, the only one whose
    /// endorsement came, and its aggregate checks under that holder's roster
    /// key alone ([`OneHolder`]).
    #[test]
    fn a_record_with_a_bad_key_is_refused_and_round_2_goes_out_without_its_holder() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (own, other) = ([7u8; 32], [9u8; 32]);
        let cfg = Committee {
            champion_id: [2; 32],
            term: 1,
            seats: 16,
            threshold: 11,
            epoch: 1,
            runner: [7; 32],
            ops: Vec::new(),
            wait_ms: 30_000,
            max_per_hour: 10,
        };
        let mut service = Service::new(
            cfg,
            vec![own],
            ServiceKeys::generate(&mut rand_core::OsRng),
            Box::new(|_, _, _, _| Some([5; 96])),
            Box::new(|_, _, _| true),
            Box::new(|_, _| Ok(())),
            Round1s { saved: Vec::new(), save: Box::new(|_| Ok(())) },
        )
        .unwrap();
        service.network_id = Some([1; 32]);
        service.set_chain_clock(Box::new(SlotsOn(1)));
        service.set_roster_bls(Box::new(OneHolder([1u8; 48])));
        service.slot = slot_at(0);
        // Seat 5 is the other validator's; the node holds the rest.
        service.table = Some(Table {
            input: DrawInput { network_id: [1; 32], champion_id: [2; 32], term: 1, roster_day: 1, mix: [3; 32] },
            holders: (0..16).map(|s| if s == 5 { other } else { own }).collect(),
            hash: [4; 32],
            bls: [(own, [1u8; 48]), (other, [2u8; 48])].into(),
            fixed: slot_at(0),
            start_ms: 0,
            start_slot: slot_at(0),
        });
        let mut chain = chain_for(&service, 0, slot_at(0), SlotsOn(1));
        let good_msg = MessageKey::generate(&mut rand_core::OsRng).public();
        let good_enc = EncKey::generate(&mut rand_core::OsRng).public();
        let bad =
            |message_key, enc_key| Record { network_id: [1; 32], key_id: other, message_key, enc_key, sig: [5; 96] };
        service.on_message(&bad(good_msg, [0; 32]).encode());
        service.on_message(&bad([0; 32], good_enc).encode());

        // Past the schedule's last step, where the floor is 12 of 16 seats:
        // the first step starts attempt 0 and the second ends round 1, where
        // the node lists. Seat 5 sends nothing, so the node endorses its
        // list once a quarter of the wait has passed, at the third step,
        // and its 15 seats hold it; its record lands in that slot, and the
        // fourth, past B, deals round 2 under it.
        let mut rng = ChaCha20Rng::seed_from_u64(5);
        let mut sent: Vec<Envelope> = Vec::new();
        let mut logs: Vec<String> = Vec::new();
        for now_ms in [30_000, 31_000, 38_000, 39_000] {
            let out = step_on_chain(&mut service, &mut chain, now_ms, &mut rng);
            for m in &out.publish {
                service.on_message(m);
                sent.extend(Envelope::decode(m).ok());
            }
            logs.extend(out.log);
        }
        assert!(!service.records.contains_key(&other));
        assert_eq!(logs.iter().filter(|l| l.contains("a key in it is no usable point")).count(), 1, "{logs:?}");
        let round1: Vec<Seat> = sent.iter().filter(|e| e.kind == Kind::Round1).map(|e| e.seat).collect();
        let round2: Vec<&Envelope> = sent.iter().filter(|e| e.kind == Kind::Round2).collect();
        let seats: Vec<Seat> = (0..16).filter(|s| *s != 5).collect();
        assert_eq!(round1, seats, "{logs:?}");
        assert_eq!(round2.iter().map(|e| e.seat).collect::<Vec<Seat>>(), seats, "{logs:?}");
        for e in round2 {
            let dealt: Vec<Seat> = crate::encrypt::parse(&e.body, 16).unwrap().pieces.keys().copied().collect();
            let others: Vec<Seat> = seats.iter().copied().filter(|s| *s != e.seat).collect();
            assert_eq!(dealt, others, "seat {}'s round 2", e.seat);
        }
    }

    /// A node holds one copy of an attempt's round 1s for all its seats
    /// in it: each of its 14 seats that dealt holds a handle to the same
    /// one ([`dkg::Round1s`]), and with them each makes its share of the
    /// key.
    #[test]
    fn a_node_keeps_one_copy_of_the_round_1s_for_all_its_seats() {
        let mine: Vec<Seat> = (0..16).filter(|s| *s != 5 && *s != 6).collect();
        let mut played = Played::play(&mine, Sends::Honest, Sends::Honest);
        let c = played.service.creation.as_ref().unwrap();
        let shared = c.seats[0].round1s().unwrap();
        assert!(c.seats.iter().all(|d| d.round1s().is_some_and(|r| std::sync::Arc::ptr_eq(r, shared))));
        assert_eq!(std::sync::Arc::strong_count(shared), mine.len());
        played.agree_second_list(62_000);
        played.send_results(63_000);
        assert!(played.logged("key created at attempt 0"), "{:?}", played.logs);
        assert_eq!(played.service.shares().len(), mine.len());
    }

    /// What seats 5 and 6, the other validator's, send in round 2 of
    /// [`Played::play`]. A copy is the seat's round 2 with another seat's
    /// fresh point and proof in it: 5 takes seat 4's and 6 takes seat 7's.
    #[derive(Clone, Copy)]
    enum Sends {
        Honest,
        Copied,
        /// The honest round 2, then the copy, kept as evidence.
        HonestThenCopied,
        /// The honest round 2; the copy is held for later.
        HonestCopiedHeld,
        /// Nothing in time; the copy is held for later.
        CopiedHeld,
        Nothing,
        /// A round 2 that passes its check with no piece for this seat,
        /// which then complains.
        LeavesOut(Seat),
    }

    /// Key creation with the seats `mine` held by the node and the rest by
    /// another validator, played here: what the node sent and logged, and
    /// the round 2s held for later. The node's roster keys sign one constant
    /// partial ([`Endorsed`]).
    struct Played {
        service: Service,
        /// The draw's records, which the chain lands from the messages it
        /// hears: what the node publishes and what the other validator
        /// sends ([`Chain`]).
        chain: Chain,
        rng: rand_chacha::ChaCha20Rng,
        /// Whether each step hands what the node published back to it, as
        /// a second host of the node's on the topic might. The service
        /// files its own messages either way, so a copy is a repeat.
        hand_back: bool,
        sent: Vec<Envelope>,
        /// The proposals the node published.
        proposed: Vec<Proposal>,
        logs: Vec<String>,
        held: Vec<Vec<u8>>,
        /// The other validator's keys and seats, and every round 2 as dealt.
        other_keys: ServiceKeys,
        theirs: BTreeMap<Seat, SeatDkg>,
        round2s: BTreeMap<Seat, Vec<u8>>,
    }

    /// The parameters of `attempt` of [`Played`]'s committee on `seats`.
    fn attempt_params(attempt: u32, seats: &[Seat]) -> DkgParams {
        DkgParams {
            session: Session { network_id: [1; 32], champion_id: [2; 32], term: 1, attempt },
            roster_day: 1,
            seat_table: [4; 32],
            first_list: [0; 32],
            seats: 16,
            participants: seats.to_vec(),
            threshold: 11,
            floor: 12,
        }
    }

    impl Played {
        /// Plays up to the step after the other validator's round 2s, at
        /// 32,000 ms; round 2's wait ends at 61,000. Round 1 ends at
        /// 30,500, where the first list of turn 0 holds and its record
        /// lands; the node deals round 2 under it at 31,000, B, the slot
        /// after the record's ([`Played::agree_first_list`]). Each step
        /// hands what the node published back to it.
        fn play(mine: &[Seat], five: Sends, six: Sends) -> Played {
            Played::play_with(mine, five, six, true)
        }

        /// [`Played::play`], handing back what the node published or not.
        fn play_with(mine: &[Seat], five: Sends, six: Sends, hand_back: bool) -> Played {
            let mut played = Played::round_2s_in(mine, five, six, hand_back);
            played.step(32_000);
            played
        }

        /// [`Played::play_with`] up to its step at 32,000 ms: the first
        /// list held at 30,500 and the node's round 2s out under its record
        /// at 31,000, with the other validator's round 2s in but not yet
        /// stepped on.
        fn round_2s_in(mine: &[Seat], five: Sends, six: Sends, hand_back: bool) -> Played {
            let (mut played, mut theirs, mut round1s) = Played::begun(mine, hand_back);
            let own = [7u8; 32];
            played.agree_first_list(30_500);
            round1s.extend(played.sent.iter().filter(|e| e.kind == Kind::Round1).map(|e| (e.seat, e.body.clone())));
            assert_eq!(round1s.len(), 16, "{:?}", played.logs);
            // The node dealt under the list the record names; the other
            // validator's seats follow it too.
            let listed = played.service.creation.as_ref().map(|c| c.params.clone()).expect("attempt 0 runs");
            assert_ne!(listed.first_list, [0; 32], "no first list held: {:?}", played.logs);
            let (session, context) = (listed.session, listed.context());
            let own_enc = played.service.records[&own].enc_key;
            let other_enc = played.other_keys.enc_key().public();
            let holder_keys: BTreeMap<Seat, [u8; 32]> =
                (0..16).map(|s| (s, if mine.contains(&s) { own_enc } else { other_enc })).collect();
            let mut round2s: BTreeMap<Seat, Vec<u8>> =
                played.sent.iter().filter(|e| e.kind == Kind::Round2).map(|e| (e.seat, e.body.clone())).collect();
            for (s, dkg) in &mut theirs {
                dkg.follow(listed.clone()).unwrap();
                round2s.insert(*s, dkg.deal(&round1s, &holder_keys, &mut played.rng).unwrap());
            }
            assert_eq!(round2s.len(), 16, "{:?}", played.logs);
            let head = crate::encrypt::HEAD_LEN - 4;
            for s in theirs.keys().copied() {
                let (sends, model) = match s {
                    5 => (five, 4),
                    6 => (six, 7),
                    _ => (Sends::Honest, s),
                };
                let honest = round2s[&s].clone();
                let mut copy = honest.clone();
                copy[..head].copy_from_slice(&round2s[&model][..head]);
                let (now, later) = match sends {
                    Sends::Honest => (vec![honest], None),
                    Sends::Copied => (vec![copy], None),
                    Sends::HonestThenCopied => (vec![honest, copy], None),
                    Sends::HonestCopiedHeld => (vec![honest], Some(copy)),
                    Sends::CopiedHeld => (Vec::new(), Some(copy)),
                    Sends::Nothing => (Vec::new(), None),
                    Sends::LeavesOut(left_out) => {
                        // The dealer's pieces in the clear, sealed again
                        // without the one for `left_out`.
                        let receivers: Vec<Seat> = (0..16).filter(|r| *r != s && *r != left_out).collect();
                        let clear = dkg::parse_answer(&theirs[&s].answer(&receivers).unwrap()).unwrap();
                        let shares: Vec<(Seat, [u8; 32])> =
                            clear.iter().map(|(r, p)| (*r, exact::<32>(p, "piece").unwrap())).collect();
                        let pieces: Vec<crate::encrypt::Piece<'_>> = shares
                            .iter()
                            .map(|(r, share)| crate::encrypt::Piece { receiver: *r, holder_key: holder_keys[r], share })
                            .collect();
                        let body = crate::encrypt::seal(&mut played.rng, &session, &context, s, &pieces).unwrap();
                        (vec![body], None)
                    }
                };
                for body in now {
                    played.send_theirs(0, Kind::Round2, s, body);
                }
                if let Some(body) = later {
                    let m = played.their_message(0, Kind::Round2, s, body);
                    played.held.push(m);
                }
            }
            played.theirs = theirs;
            played.round2s = round2s;
            played
        }

        /// Key creation with the seats `mine` held by the node and the rest
        /// by another validator, up to the step at 30,000 ms, where attempt
        /// 0 starts: the node's own record and the other validator's are
        /// in, and so are the other validator's round 1s. The other
        /// validator's seats, started on attempt 0's params, and their
        /// round 1s.
        fn begun(mine: &[Seat], hand_back: bool) -> (Played, BTreeMap<Seat, SeatDkg>, BTreeMap<Seat, Vec<u8>>) {
            let (mut played, theirs, round1s) = Played::unstarted(mine, hand_back);
            played.step(30_000);
            (played, theirs, round1s)
        }

        /// [`Played::begun`] before its step at 30,000 ms: nothing has
        /// stepped yet.
        fn unstarted(mine: &[Seat], hand_back: bool) -> (Played, BTreeMap<Seat, SeatDkg>, BTreeMap<Seat, Vec<u8>>) {
            Played::unstarted_lacking(mine, hand_back, None)
        }

        /// [`Played::unstarted`] with the round 1 of the other validator's
        /// seat `lacking`, if one, made and returned but never sent to the
        /// node.
        fn unstarted_lacking(
            mine: &[Seat],
            hand_back: bool,
            lacking: Option<Seat>,
        ) -> (Played, BTreeMap<Seat, SeatDkg>, BTreeMap<Seat, Vec<u8>>) {
            use rand_chacha::ChaCha20Rng;
            use rand_core::SeedableRng;

            let (own, other) = ([7u8; 32], [9u8; 32]);
            let cfg = Committee {
                champion_id: [2; 32],
                term: 1,
                seats: 16,
                threshold: 11,
                epoch: 1,
                runner: [7; 32],
                ops: vec![chain_tx::ops::code::IDENTITY_CREATE],
                wait_ms: 30_000,
                max_per_hour: 10,
            };
            let keys = ServiceKeys::generate(&mut rand_core::OsRng);
            let own_enc = keys.enc_key().public();
            let mut service = Service::new(
                cfg,
                vec![own],
                keys,
                Box::new(|_, _, _, _| Some([5; 96])),
                Box::new(|_, _, _| true),
                Box::new(|_, _| Ok(())),
                Round1s { saved: Vec::new(), save: Box::new(|_| Ok(())) },
            )
            .unwrap();
            service.network_id = Some([1; 32]);
            service.set_chain_clock(Box::new(SlotsOn(1)));
            service.set_roster_bls(Box::new(Endorsed));
            service.slot = slot_at(0);
            service.table = Some(Table {
                input: DrawInput { network_id: [1; 32], champion_id: [2; 32], term: 1, roster_day: 1, mix: [3; 32] },
                holders: (0..16).map(|s| if mine.contains(&s) { own } else { other }).collect(),
                hash: [4; 32],
                bls: [(own, [1u8; 48]), (other, [2u8; 48])].into(),
                fixed: slot_at(0),
                start_ms: 0,
                start_slot: slot_at(30_000),
            });
            // The node's own record, already checked, as on a running node
            // before attempt 0 starts.
            let mk = service.message_key.public();
            let mine_record =
                Record { network_id: [1; 32], key_id: own, message_key: mk, enc_key: own_enc, sig: [5; 96] };
            service.records.insert(own, mine_record);
            // The other validator's record, and its seats' round 1s.
            let other_keys = ServiceKeys::generate(&mut rand_core::OsRng);
            let (other_msg, other_enc) = (other_keys.message_key(), other_keys.enc_key().public());
            let record = Record {
                network_id: [1; 32],
                key_id: other,
                message_key: other_msg.public(),
                enc_key: other_enc,
                sig: [5; 96],
            };
            service.on_message(&record.encode());
            let session = Session { network_id: [1; 32], champion_id: [2; 32], term: 1, attempt: 0 };
            let params = DkgParams {
                session,
                roster_day: 1,
                seat_table: [4; 32],
                first_list: [0; 32],
                seats: 16,
                participants: (0..16).collect(),
                threshold: 11,
                floor: 12,
            };
            let from =
                |seat, kind, body| Envelope::new(session, kind, seat, body, &other_msg).unwrap().encode().unwrap();
            let mut rng = ChaCha20Rng::seed_from_u64(6);
            let mut theirs = BTreeMap::new();
            let mut round1s = BTreeMap::new();
            for s in (0..16).filter(|s| !mine.contains(s)) {
                let (dkg, body) = SeatDkg::start(params.clone(), s, &mut rng).unwrap();
                if Some(s) != lacking {
                    service.on_message(&from(s, Kind::Round1, body.clone()));
                }
                round1s.insert(s, body);
                theirs.insert(s, dkg);
            }

            // Past the schedule's last step, where the floor is 12 of 16
            // seats: the first step, at A, starts attempt 0. On the one-slot
            // schedule B comes a slot after the first record.
            let chain = chain_for(&service, 0, slot_at(30_000), SlotsOn(1));
            let played = Played {
                service,
                chain,
                rng,
                hand_back,
                sent: Vec::new(),
                proposed: Vec::new(),
                logs: Vec::new(),
                held: Vec::new(),
                other_keys,
                theirs: BTreeMap::new(),
                round2s: BTreeMap::new(),
            };
            (played, theirs, round1s)
        }

        /// The other validator's seats finish with every round 2 as dealt
        /// and send their results, then a step at `now_ms`. Returns the
        /// group key they agree on.
        fn send_results(&mut self, now_ms: u64) -> [u8; 32] {
            let results = self.their_results();
            let attempt = self.theirs.values().next().map_or(0, |d| d.params().session.attempt);
            for (s, body) in &results {
                self.send_theirs(attempt, Kind::Result, *s, body.clone());
            }
            self.step(now_ms);
            let keys: BTreeSet<&[u8]> = results.values().map(|r| &r[..32]).collect();
            assert_eq!(keys.len(), 1, "the other validator's seats ended with different keys");
            exact::<32>(keys.first().unwrap(), "group key").unwrap()
        }

        /// The results the other validator's seats send, each seat
        /// finishing with every round 2 as dealt: its outcome
        /// ([`dkg::Outcome::encode`]), the group key first.
        fn their_results(&self) -> BTreeMap<Seat, Vec<u8>> {
            let enc = self.other_keys.enc_key();
            let mut results = BTreeMap::new();
            for (s, dkg) in &self.theirs {
                let Ok(Finish::Done(created)) = dkg.finish(&self.round2s, &enc, &BTreeMap::new()) else {
                    panic!("seat {s} can't finish");
                };
                results.insert(*s, created.outcome.encode());
            }
            results
        }

        /// A message of the other validator's seat `seat` in `attempt`, to
        /// the node and the chain.
        fn send_theirs(&mut self, attempt: u32, kind: Kind, seat: Seat, body: Vec<u8>) {
            let m = self.their_message(attempt, kind, seat, body);
            self.chain.hear(&m);
            self.service.on_message(&m);
        }

        /// The bytes of a message of the other validator's seat `seat` in
        /// `attempt`, signed with its message key.
        fn their_message(&self, attempt: u32, kind: Kind, seat: Seat, body: Vec<u8>) -> Vec<u8> {
            let session = Session { network_id: [1; 32], champion_id: [2; 32], term: 1, attempt };
            let e = Envelope::new(session, kind, seat, body, &self.other_keys.message_key()).unwrap();
            e.encode().unwrap()
        }

        /// Round 1's end of the running attempt at `now_ms`, in three steps
        /// at that time, and B a step 500 ms on. At the first, round 1 ends
        /// and the first step's turns begin; the node lists if the lister of
        /// the attempt's first turn is its seat. Then the other validator
        /// lists, if that seat is its, and endorses the list
        /// ([`Played::their_list_and_endorsement`]). At the second the node
        /// endorses it too, if it holds a seat, and at the second or the
        /// third the list holds. Its record lands in the slot of `now_ms`
        /// ([`Chain`]), and at B, the slot after, the node deals
        /// round 2 under the list the record names.
        fn agree_first_list(&mut self, now_ms: u64) {
            self.step(now_ms);
            self.their_list_and_endorsement();
            self.step(now_ms);
            self.step(now_ms);
            self.step(now_ms + 500);
        }

        /// The other validator's part in the running attempt's first turn:
        /// if the turn's lister is its seat, the list it sends, made as the
        /// node would make it from what the node holds; else the node's own
        /// list of the turn. Then its endorsement of that list under its
        /// lowest seat, if it holds one.
        fn their_list_and_endorsement(&mut self) {
            self.their_list_and_endorsement_in(Step::First);
        }

        /// [`Played::their_list_and_endorsement`] in the first turn of the
        /// running attempt's step `step`: of its second step, once the node
        /// dealt and its complaint wait began. A second list the other
        /// validator lists is made from the round 2s the node holds, with
        /// no seat out for the term: it holds no evidence against a seat.
        fn their_list_and_endorsement_in(&mut self, step: Step) {
            let other = [9u8; 32];
            let (session, turn, lister, made, lowest) = {
                let s = &self.service;
                let (Some(table), Some(c)) = (s.table.as_ref(), s.creation.as_ref()) else { return };
                let (turn, made) = match step {
                    Step::First => {
                        let turn = c.first.first_turn();
                        let held = s.first_held(c);
                        let facts = first_facts(&held, &s.out_for_term, c, table.start_slot);
                        (turn, lists::first_list(turn, &table.holders, &facts))
                    }
                    Step::Second => {
                        let (Some(second), Some((_, _, first))) = (c.second.as_ref(), c.acted.as_ref()) else {
                            return;
                        };
                        let turn = second.first_turn();
                        let held = s.second_held(c);
                        let base = *second.base();
                        let none = BTreeSet::new();
                        let Some(facts) = second_facts(&held, &none, first, base, c) else { return };
                        (turn, lists::second_list(turn, &facts))
                    }
                };
                let lister = lists::lister(turn, 16);
                let theirs = table.holders[usize::from(lister)] == other;
                let lowest = table.holders.iter().position(|h| *h == other).and_then(|p| Seat::try_from(p).ok());
                (c.params.session, turn, theirs.then_some(lister), made, lowest)
            };
            let list = match lister {
                Some(lister) => {
                    self.send_theirs(session.attempt, Kind::List, lister, made.encode().unwrap());
                    made
                }
                None => {
                    let of_step = |e: &&Envelope| e.body.first() == Some(&step.code());
                    let sent =
                        self.sent.iter().rev().filter(of_step).find(|e| e.kind == Kind::List && e.session == session);
                    match sent.map(|e| lists::List::decode(&e.body, 16).unwrap()) {
                        Some(list) if list.turn == turn => list,
                        _ => return,
                    }
                }
            };
            if let Some(seat) = lowest {
                let endorsement =
                    lists::Endorsement { step, turn, list: list.hash(&session).unwrap(), partial: [5; 96] };
                self.send_theirs(session.attempt, Kind::Endorse, seat, endorsement.encode());
            }
        }

        /// The complaint wait's end of the running attempt at `now_ms`, a
        /// wait after the node held every round 2, in three steps at that
        /// time, as [`Played::agree_first_list`] at round 1's end, and C a
        /// step 500 ms on: at the first, the second step's turns begin, and
        /// the node lists if the lister of its first turn is its seat. Then
        /// the other validator lists, if that seat is its, and endorses the
        /// list. At the second the node endorses it too, if it holds a seat,
        /// and at the second or the third the list holds. Its record lands
        /// in the slot of `now_ms` ([`Chain`]), and at C, the slot after,
        /// the node's results go out under the list the record names.
        fn agree_second_list(&mut self, now_ms: u64) {
            self.step(now_ms);
            self.their_list_and_endorsement_in(Step::Second);
            self.step(now_ms);
            self.step(now_ms);
            self.step(now_ms + 500);
        }

        /// The other validator's seat `complainer` complains of `dealers`
        /// in attempt 0.
        fn complain(&mut self, complainer: Seat, dealers: &[Seat]) {
            self.send_theirs(0, Kind::Complaint, complainer, dkg::complaint_body(dealers).unwrap());
        }

        /// The answer the other validator's dealer seat `dealer` would
        /// send to `complainers`: their pieces in the clear.
        fn honest_answer(&self, dealer: Seat, complainers: &[Seat]) -> Vec<u8> {
            self.theirs[&dealer].answer(complainers).unwrap()
        }

        /// An answer of `dealer` for `complainer` that holds the piece it
        /// dealt to `other` instead: a canonical scalar that doesn't fit.
        fn wrong_answer(&self, dealer: Seat, complainer: Seat, other: Seat) -> Vec<u8> {
            let mut body = self.honest_answer(dealer, &[other]);
            body[4..6].copy_from_slice(&complainer.to_be_bytes());
            body
        }

        /// Every answer seat `dealer` of this node sent in attempt 0, by
        /// the complainers it covers.
        fn own_answers(&self, dealer: Seat) -> Vec<Vec<Seat>> {
            self.sent
                .iter()
                .filter(|e| e.kind == Kind::Answer && e.seat == dealer && e.session.attempt == 0)
                .map(|e| dkg::parse_answer(&e.body).unwrap().into_keys().collect())
                .collect()
        }

        /// The other validator's seats `seats`, every participant of
        /// `attempt` (the node holds none), play its round 1 and round 2
        /// honestly: their round 1s, round 1's end at `now_ms` with the
        /// first list of the attempt's first turn holding and the node
        /// dealing under its record 500 ms on
        /// ([`Played::agree_first_list`]), then their round 2s and a step
        /// 1,000 ms after `now_ms`. Their key creation then stands in for
        /// attempt 0's, for [`Played::their_results`].
        fn play_theirs(&mut self, attempt: u32, seats: &[Seat], now_ms: u64) {
            let (theirs, round1s) = self.start_theirs(attempt, seats);
            self.agree_first_list(now_ms);
            self.deal_theirs(theirs, round1s, now_ms + 1_000);
        }

        /// The other validator's seats `seats`, every participant of
        /// `attempt`, send their round 1s, with no step: the seats and the
        /// round 1s, for [`Played::deal_theirs`].
        fn start_theirs(&mut self, attempt: u32, seats: &[Seat]) -> (BTreeMap<Seat, SeatDkg>, BTreeMap<Seat, Vec<u8>>) {
            let mut theirs = BTreeMap::new();
            let mut round1s = BTreeMap::new();
            for s in seats.iter().copied() {
                let (dkg, body) = SeatDkg::start(attempt_params(attempt, seats), s, &mut self.rng).unwrap();
                self.send_theirs(attempt, Kind::Round1, s, body.clone());
                round1s.insert(s, body);
                theirs.insert(s, dkg);
            }
            (theirs, round1s)
        }

        /// The seats of [`Played::start_theirs`] follow the first list the
        /// node dealt under and send their round 2s, then a step at
        /// `now_ms`. Their key creation then stands in for attempt 0's, for
        /// [`Played::their_results`].
        fn deal_theirs(&mut self, mut theirs: BTreeMap<Seat, SeatDkg>, round1s: BTreeMap<Seat, Vec<u8>>, now_ms: u64) {
            let seats: Vec<Seat> = theirs.keys().copied().collect();
            let attempt = theirs.values().next().map_or(0, |d| d.params().session.attempt);
            let running = self.service.creation.as_ref().map(|c| c.params.clone());
            let listed = running.filter(|p| p.session.attempt == attempt && p.first_list != [0; 32]);
            let listed = listed.expect("the node dealt under a first list of the attempt");
            let enc = self.other_keys.enc_key().public();
            let holder_keys: BTreeMap<Seat, [u8; 32]> = seats.iter().map(|s| (*s, enc)).collect();
            let mut round2s = BTreeMap::new();
            for (s, dkg) in &mut theirs {
                dkg.follow(listed.clone()).unwrap();
                let body = dkg.deal(&round1s, &holder_keys, &mut self.rng).unwrap();
                self.send_theirs(attempt, Kind::Round2, *s, body.clone());
                round2s.insert(*s, body);
            }
            self.step(now_ms);
            self.theirs = theirs;
            self.round2s = round2s;
        }

        /// A step at `now_ms` on the draw's records ([`on_chain`]).
        fn step(&mut self, now_ms: u64) {
            let reading = on_chain(&self.service, &mut self.chain, now_ms);
            self.step_on(&reading);
        }

        /// A step at `now_ms` on a chain that lands `records` and nothing of
        /// [`Played::chain`]'s: no record at all where `records` is empty.
        /// For records the messages don't make; a test steps so from its
        /// first such step on, as `chain` never lands them.
        fn step_landing(&mut self, now_ms: u64, records: Vec<lists::ListRecord>) {
            let (after, through) = (self.service.lists_taken, slot_at(now_ms).saturating_sub(1));
            let final_lists = ListRecords { after, through: Some((through, [8; 32])), records };
            self.step_on(&Reading { final_lists, ..reading_at(now_ms) });
        }

        /// A step on `reading`: the chain hears what it publishes, which is
        /// handed back to the node if `hand_back`.
        fn step_on(&mut self, reading: &Reading) {
            let out = self.service.step(reading, &mut self.rng);
            for m in &out.publish {
                self.chain.hear(m);
                if self.hand_back {
                    self.service.on_message(m);
                }
                self.sent.extend(Envelope::decode(m).ok());
                self.proposed.extend(Proposal::decode(m).ok());
            }
            self.logs.extend(out.log);
        }

        /// Sets the node's slot schedule to `clock`, and the chain's: the
        /// chain begins again on it, attempt 0 running from slot 24,060, at
        /// 30,000 ms. Before any step.
        fn set_clock<C: ChainClock + Clone + Send + 'static>(&mut self, clock: C) {
            self.service.set_chain_clock(Box::new(clock.clone()));
            self.chain = chain_for(&self.service, 0, slot_at(30_000), clock);
        }

        /// The other validator sends its record again, as a holder does
        /// each wait: word from its holder, taken at the next step, from
        /// which its seats are live for two waits unless out for the term
        /// ([`Service::live`]).
        fn their_record_again(&mut self) {
            let record = Record {
                network_id: [1; 32],
                key_id: [9; 32],
                message_key: self.other_keys.message_key().public(),
                enc_key: self.other_keys.enc_key().public(),
                sig: [5; 96],
            };
            self.service.on_message(&record.encode());
        }

        /// Sends the held round 2s, then steps at `now_ms`.
        fn send_held(&mut self, now_ms: u64) {
            for m in std::mem::take(&mut self.held) {
                self.service.on_message(&m);
            }
            self.step(now_ms);
        }

        /// The seats of the node's round 1s for `attempt`.
        fn round1_seats(&self, attempt: u32) -> Vec<Seat> {
            self.sent
                .iter()
                .filter(|e| e.kind == Kind::Round1 && e.session.attempt == attempt)
                .map(|e| e.seat)
                .collect()
        }

        fn logged(&self, line: &str) -> bool {
            self.logs.iter().any(|l| l.contains(line))
        }
    }

    /// The step at which the draw's records start attempt 1 for [`Played`]
    /// where attempt 0's first list held at 30,500: its record lands in
    /// slot 24,061, B is 24,062, and with no second list's record the
    /// attempt ends at its second step's end, B + 1,020 slots, slot 25,082.
    /// Attempt 1 starts at the next slot, 25,083, at 541,500 ms. A node that
    /// gave up its part in attempt 0 waits for it until then.
    const ATTEMPT_1_MS: u64 = 541_500;

    /// Two dealers that copy fresh points are both out for the term at
    /// once: the node checks every round 2 before any seat opens a piece,
    /// sends no complaint, and attempt 1 runs on the other 14 seats.
    #[test]
    fn two_round_2s_with_copied_fresh_points_put_both_dealers_out_for_the_term() {
        let mine: Vec<Seat> = (0..16).filter(|s| *s != 5 && *s != 6).collect();
        let mut played = Played::play(&mine, Sends::Copied, Sends::Copied);
        played.step(ATTEMPT_1_MS);
        let Played { sent, logs, .. } = played;
        assert!(
            logs.iter().any(|l| l.contains("a round 2 that fails its check; silent [], out for the term [5, 6]")),
            "{logs:?}"
        );
        assert!(!sent.iter().any(|e| e.kind == Kind::Complaint), "a complaint went out");
        let next: Vec<Seat> =
            sent.iter().filter(|e| e.kind == Kind::Round1 && e.session.attempt == 1).map(|e| e.seat).collect();
        assert_eq!(next, mine, "{logs:?}");
    }

    /// A node with no seat in the attempt checks every round 2 too, and
    /// starts attempt 1 without the two dealers, as the members do.
    #[test]
    fn a_node_with_no_seat_puts_the_same_dealers_out() {
        let mut played = Played::play(&[], Sends::Copied, Sends::Copied);
        played.their_record_again();
        played.step(ATTEMPT_1_MS);
        let Played { sent, logs, .. } = played;
        assert!(logs.iter().any(|l| l.contains("silent [], out for the term [5, 6]")), "{logs:?}");
        assert!(logs.iter().any(|l| l.contains("key creation attempt 1: 14 participants")), "{logs:?}");
        assert!(sent.is_empty(), "the node holds no seat");
    }

    /// A dealer that signs an honest round 2 and then one that fails is out
    /// for the term too: the node kept the honest one, and the failing one
    /// is the inbox's evidence.
    #[test]
    fn a_failing_round_2_sent_second_puts_its_dealer_out_for_the_term() {
        let mine: Vec<Seat> = (0..16).filter(|s| *s != 5 && *s != 6).collect();
        let mut played = Played::play(&mine, Sends::HonestThenCopied, Sends::HonestThenCopied);
        played.step(ATTEMPT_1_MS);
        let Played { sent, logs, .. } = played;
        assert!(logs.iter().any(|l| l.contains("seat 5 sent two versions of its Round2 message")), "{logs:?}");
        assert!(logs.iter().any(|l| l.contains("silent [], out for the term [5, 6]")), "{logs:?}");
        let next: Vec<Seat> =
            sent.iter().filter(|e| e.kind == Kind::Round1 && e.session.attempt == 1).map(|e| e.seat).collect();
        assert_eq!(next, mine, "{logs:?}");
    }

    /// A failing round 2 that comes after the node's round-2 wait puts its
    /// dealer out for the term when it comes. The node has ended the
    /// attempt with the dealer silent; the late round 2, here just before
    /// the draw's records start attempt 1 ([`ATTEMPT_1_MS`]), is word from
    /// the dealer's holder, which ends a silence, so without its check the
    /// dealer would be back in attempt 1, while the nodes that had the
    /// round 2 in time put it out. Attempt 1 runs on the other 15 seats.
    #[test]
    fn a_failing_round_2_after_the_wait_puts_its_dealer_out_when_it_comes() {
        let mine: Vec<Seat> = (0..16).filter(|s| *s != 5 && *s != 6).collect();
        let mut played = Played::play(&mine, Sends::CopiedHeld, Sends::Honest);
        played.step(61_000);
        assert!(
            played.logged("attempt 0 ends: silent in round 2; silent [5], out for the term []"),
            "{:?}",
            played.logs
        );
        played.send_held(ATTEMPT_1_MS);
        assert!(
            played.logged("seat 5's round 2 of attempt 0 fails its check as it comes: out for the term"),
            "{:?}",
            played.logs
        );
        assert!(played.logged("key creation attempt 1: 15 participants"), "{:?}", played.logs);
        assert_eq!(played.service.out_for_term, BTreeSet::from([5]));
        let other = [9u8; 32];
        assert!(!played.service.live(5, &other, slot_at(ATTEMPT_1_MS)), "seat 5 is back");
        assert!(played.service.live(6, &other, slot_at(ATTEMPT_1_MS)));
    }

    /// A dealer whose honest round 2 the node kept, and whose failing
    /// second version comes once the node is past round 2, is out for the
    /// term when it comes, as on the nodes that had the second version in
    /// round 2. The attempt the node is in goes on with the round 2 it
    /// kept.
    #[test]
    fn a_failing_second_round_2_after_round_2_puts_its_dealer_out() {
        let mine: Vec<Seat> = (0..16).filter(|s| *s != 5 && *s != 6).collect();
        let mut played = Played::play(&mine, Sends::HonestCopiedHeld, Sends::Honest);
        assert_eq!(played.service.creation.as_ref().map(|c| c.phase), Some(Phase::Result), "{:?}", played.logs);
        played.send_held(33_000);
        assert!(
            played.logged("seat 5's round 2 of attempt 0 fails its check as it comes: out for the term"),
            "{:?}",
            played.logs
        );
        assert!(played.logged("seat 5 sent two versions of its Round2 message"), "{:?}", played.logs);
        assert_eq!(played.service.out_for_term, BTreeSet::from([5]));
        assert!(!played.logged("attempt 0 ends"), "{:?}", played.logs);
        assert_eq!(played.service.creation.as_ref().map(|c| c.phase), Some(Phase::Result), "{:?}", played.logs);
        assert!(played.round1_seats(1).is_empty(), "{:?}", played.logs);
        assert!(!played.sent.iter().any(|e| e.kind == Kind::Complaint), "a complaint went out");
    }

    /// Round 2's wait ends with one seat silent and another's round 2
    /// failing its check: the attempt ends in one call with the silent
    /// seat sitting out the next attempt and the failing dealer out for the
    /// term, not silenced.
    #[test]
    fn round_2s_wait_ends_with_a_silent_seat_and_a_failing_dealer() {
        let mine: Vec<Seat> = (0..16).filter(|s| *s != 5 && *s != 6).collect();
        let mut played = Played::play(&mine, Sends::Copied, Sends::Nothing);
        assert!(played.round1_seats(1).is_empty(), "{:?}", played.logs);
        played.step(61_000);
        let ends =
            "attempt 0 ends: silent in round 2, and a round 2 that fails its check; silent [6], out for the term [5]";
        assert!(played.logged(ends), "{:?}", played.logs);
        assert_eq!(played.service.out_for_term, BTreeSet::from([5]));
        assert_eq!(played.service.silent_at.keys().copied().collect::<Vec<Seat>>(), [6]);
        played.step(ATTEMPT_1_MS);
        assert_eq!(played.round1_seats(1), mine, "{:?}", played.logs);
    }

    /// A round 2 from a seat the first list that holds leaves out is not
    /// checked as it comes: its dealer may have followed another list, one
    /// this node never saw hold, under which it would pass. Seat 5 was
    /// silent in attempt 0's round 2, and its holder is a silent holder: it
    /// sends nothing, not even its record each wait, before the draw's
    /// records start attempt 1 ([`ATTEMPT_1_MS`]), so attempt 1 runs on the
    /// node's 15 seats, and its first list names them
    /// alone. The node endorses that list once a quarter of round 1's wait
    /// has passed, seat 5 being still to send. Seat 5's round 2 for attempt
    /// 1, its round 2 of attempt 0 again, puts nobody out; it is word from
    /// its holder, which ends seat 5's silence, and the attempt goes on.
    #[test]
    fn a_round_2_from_a_seat_off_the_first_list_is_not_checked_as_it_comes() {
        let mine: Vec<Seat> = (0..16).filter(|s| *s != 5).collect();
        let mut played = Played::play(&mine, Sends::Nothing, Sends::Honest);
        played.step(61_000);
        assert!(played.logged("attempt 0 ends: silent in round 2; silent [5]"), "{:?}", played.logs);
        played.step(ATTEMPT_1_MS);
        assert!(played.logged("key creation attempt 1: 15 participants"), "{:?}", played.logs);
        played.step(542_000);
        played.step(549_000);
        played.step(549_000);
        played.step(549_500);
        let fixes = "key creation attempt 1: the first list of turn 65 fixes 15 participants, floor 12";
        assert!(played.logged(fixes), "{:?}", played.logs);
        assert!(played.logged("round 1: 15 of 15 messages in; round 2 sent"), "{:?}", played.logs);
        let again = played.round2s[&5].clone();
        played.send_theirs(1, Kind::Round2, 5, again);
        played.step(550_000);
        assert!(!played.logged("seat 5's round 2 of attempt 1 fails its check"), "{:?}", played.logs);
        assert!(played.service.out_for_term.is_empty());
        assert!(played.service.live(5, &[9; 32], slot_at(550_000)), "seat 5 is not back");
        assert!(!played.logged("attempt 1 ends"), "{:?}", played.logs);
        assert!(played.logged("round 2: 15 of 15 messages in"), "{:?}", played.logs);
    }

    /// A participant's round 2 that comes while the node is still in round
    /// 1 of that attempt is not checked as it comes: no first list holds
    /// there yet, and a round 2 is dealt under the list its dealer
    /// followed. It waits in the inbox, and round 2's end checks it under
    /// the list that holds. The other validator's record comes again before
    /// the draw's records start attempt 1 ([`ATTEMPT_1_MS`]), which ends
    /// seat 5's silence: attempt 1 starts on all 16 seats. Seat 6's round 1
    /// for attempt 1 comes with its round 2, its round 2 of attempt 0
    /// again; seat 5 sends nothing, so round 1 ends at its wait. The first
    /// list names seat 6 and not seat 5, and when round 2 ends the attempt
    /// ends with seat 6 out for the term.
    #[test]
    fn a_round_2_that_comes_in_round_1_is_checked_when_round_2_ends() {
        let mine: Vec<Seat> = (0..16).filter(|s| *s != 5 && *s != 6).collect();
        let all: Vec<Seat> = (0..16).collect();
        let mut played = Played::play(&mine, Sends::Nothing, Sends::Honest);
        played.step(61_000);
        played.their_record_again();
        played.step(ATTEMPT_1_MS);
        assert!(played.logged("key creation attempt 1: 16 participants"), "{:?}", played.logs);
        let (_, round1) = SeatDkg::start(attempt_params(1, &all), 6, &mut played.rng).unwrap();
        played.send_theirs(1, Kind::Round1, 6, round1);
        let again = played.round2s[&6].clone();
        played.send_theirs(1, Kind::Round2, 6, again);
        played.step(542_000);
        assert!(!played.logged("seat 6's round 2 of attempt 1 fails its check"), "{:?}", played.logs);
        assert!(played.service.out_for_term.is_empty());
        // Round 1's wait ends at slot 25,143, at 571,500: the node lists
        // turn 65, its seat's, then endorses its list, which then holds; its
        // record lands in that slot, and the node deals at B, the next.
        played.step(571_500);
        played.step(571_500);
        played.step(571_500);
        played.step(572_000);
        assert!(played.logged("round 1: 15 of 15 messages in; round 2 sent"), "{:?}", played.logs);
        played.step(572_500);
        let ends = "key creation attempt 1 ends: a round 2 that fails its check; silent [], out for the term [6]";
        assert!(played.logged(ends), "{:?}", played.logs);
        assert_eq!(played.service.out_for_term, BTreeSet::from([6]));
    }

    /// [`Played::begun`] with no seat of the node's, stepped to round 1's
    /// end at 31,000. The other validator sends turn 0's first list as the
    /// node would make it, but naming seat 3's round 1 under another hash
    /// than the one the node filed, and endorses it under seat 0. Taken in
    /// as it comes, it holds, naming a round 1 the node lacks.
    fn a_list_lacking_seat_3() -> Played {
        let (mut played, _, _) = Played::begun(&[], true);
        played.step(31_000);
        let (session, mut list) = {
            let s = &played.service;
            let (table, c) = (s.table.as_ref().unwrap(), s.creation.as_ref().unwrap());
            let held = s.first_held(c);
            let facts = first_facts(&held, &s.out_for_term, c, table.start_slot);
            (c.params.session, lists::first_list(0, &table.holders, &facts))
        };
        assert_eq!(list.seats.len(), 16);
        list.seats.insert(3, [0xee; 32]);
        played.send_theirs(0, Kind::List, 0, list.encode().unwrap());
        let endorsement =
            lists::Endorsement { step: Step::First, turn: 0, list: list.hash(&session).unwrap(), partial: [5; 96] };
        played.send_theirs(0, Kind::Endorse, 0, endorsement.encode());
        played
    }

    /// A first list whose record names a round 1 this node doesn't hold:
    /// seat 3's under another hash than the one it filed
    /// ([`a_list_lacking_seat_3`]). It holds as it comes, and its record
    /// lands in slot 24,062: B is 24,063, at 31,500. The node deals nothing
    /// and says once that it waits, for the named message may come yet. By
    /// round 2's wait's end, B + 60, at 61,500, it never came: the node
    /// gives up its part, with seat 3 silent in round 1, and nobody else.
    #[test]
    fn a_node_waits_for_a_round_1_the_named_list_names_until_round_2s_wait_ends() {
        let mut played = a_list_lacking_seat_3();
        played.step(32_000);
        played.step(33_000);
        assert!(played.logged("the first list of turn 0 holds, 16 seats on it"), "{:?}", played.logs);
        let waits = "the first list of turn 0 names a round 1 this node doesn't hold; said once for attempt 0";
        assert_eq!(played.logs.iter().filter(|l| l.contains(waits)).count(), 1, "{:?}", played.logs);
        assert!(!played.logged("round 2 sent"), "{:?}", played.logs);
        played.step(61_000);
        assert!(!played.logged("attempt 0 ends"), "{:?}", played.logs);
        played.step(61_500);
        let ends = "attempt 0 ends: the first list of turn 0 names round 1s this node never got; silent [3], out";
        assert!(played.logged(ends), "{:?}", played.logs);
        assert_eq!(played.service.silent_at.keys().copied().collect::<Vec<Seat>>(), [3]);
    }

    /// A node stays in the attempt the draw's records run while its first
    /// record's list waits for a round 1, even once every other seat runs a
    /// later one: it starts no attempt the records don't run
    /// ([`Service::begin_attempt`]). The record's list names a round 1 the
    /// node lacks ([`a_list_lacking_seat_3`]), so it has dealt nothing;
    /// round 1s for attempt 1 then come from all 16 seats, the other
    /// validator's.
    #[test]
    fn a_node_moves_to_no_attempt_the_records_dont_run() {
        let mut played = a_list_lacking_seat_3();
        played.step(32_000);
        played.step(33_000);
        assert!(played.logged("the first list of turn 0 holds, 16 seats on it"), "{:?}", played.logs);
        let all: Vec<Seat> = (0..16).collect();
        for s in 0..16 {
            let (_, body) = SeatDkg::start(attempt_params(1, &all), s, &mut played.rng).unwrap();
            played.send_theirs(1, Kind::Round1, s, body);
        }
        played.step(34_000);
        assert_eq!(played.service.inboxes[&1].count(Kind::Round1), 16);
        let running = played.service.creation.as_ref().map(|c| c.params.session.attempt);
        assert_eq!(running, Some(0), "{:?}", played.logs);
        assert!(played.service.dealt.is_none());
        assert!(!played.logged("attempt 0 ends"), "{:?}", played.logs);
    }

    /// Voids turn 0 of the running attempt of `played`, whose node holds
    /// seat 0, the turn's lister, and dealt under its list: a second,
    /// different first list of turn 0 under seat 0, signed with the node's
    /// own key. Its holder, this node, is then out of the term's key
    /// creation, and the list it dealt under holds no more
    /// ([`Turns::held`]). Returns that list.
    fn void_turn_0(played: &mut Played) -> lists::List {
        let c = played.service.creation.as_ref().expect("an attempt runs");
        let (session, (turn, _, acted)) = (c.params.session, c.acted.clone().expect("the node dealt"));
        assert_eq!(turn, 0);
        let mut second = acted.clone();
        second.start += 1;
        let e = Envelope::new(session, Kind::List, 0, second.encode().unwrap(), &played.service.message_key).unwrap();
        played.service.on_message(&e.encode().unwrap());
        acted
    }

    /// The second list of `turn` in the running attempt of `played`, made
    /// as its node would make it from the round 2s it holds, once its
    /// complaint wait began.
    fn their_second_list(played: &Played, turn: u32) -> lists::List {
        let s = &played.service;
        let c = s.creation.as_ref().expect("an attempt runs");
        let (Some(second), Some((_, _, first))) = (c.second.as_ref(), c.acted.as_ref()) else {
            panic!("the node never dealt: {:?}", played.logs)
        };
        let held = s.second_held(c);
        let facts = second_facts(&held, &s.out_for_term, first, *second.base(), c);
        lists::second_list(turn, &facts.expect("the complaint wait began"))
    }

    /// The other validator's second list `list` in the running attempt of
    /// `played`, under its turn's lister, and its endorsement under seat
    /// `lowest`, its lowest: its seats alone make the list hold.
    fn hold_second(played: &mut Played, list: &lists::List, lowest: Seat) {
        let attempt = played.service.creation.as_ref().map_or(0, |c| c.params.session.attempt);
        played.send_theirs(attempt, Kind::List, lists::lister(list.turn, 16), list.encode().unwrap());
        let hash = list.hash(&round_session(attempt)).unwrap();
        let endorsement = lists::Endorsement { step: Step::Second, turn: list.turn, list: hash, partial: [5; 96] };
        played.send_theirs(attempt, Kind::Endorse, lowest, endorsement.encode());
    }

    /// The other validator's first list `list` of turn 1, under seat 1, the
    /// turn's lister, and its endorsement under that seat, its lowest: its
    /// 15 seats alone make the list hold.
    fn hold_turn_1(played: &mut Played, list: &lists::List) {
        assert_eq!(list.turn, 1);
        played.send_theirs(0, Kind::List, 1, list.encode().unwrap());
        let endorsement = lists::Endorsement {
            step: Step::First,
            turn: 1,
            list: list.hash(&round_session(0)).unwrap(),
            partial: [5; 96],
        };
        played.send_theirs(0, Kind::Endorse, 1, endorsement.encode());
    }

    /// Once the chain's record decided the first list, a list that holds
    /// on gossip later changes nothing ([`Service::deal_under`]). The node
    /// holds seat 0 and dealt under turn 0's list, the one the record
    /// names. Turn 0 is voided, and turn 1's list holds: with a start whose
    /// floor is 13, or leaving seat 15 out. The node follows neither and
    /// ends nothing: the attempt keeps turn 0's list at the floor of 12,
    /// seat 15 stays in, and its seat's result, once round 2 is in and a
    /// second list holds a wait later, is at 12.
    #[test]
    fn a_first_list_that_holds_after_the_record_changes_nothing() {
        for leaves_15 in [false, true] {
            let mut played = Played::round_2s_in(&[0], Sends::Honest, Sends::Honest, true);
            let mut held = lists::List { turn: 1, ..void_turn_0(&mut played) };
            if leaves_15 {
                held.seats.remove(&15);
            } else {
                held.start = 8_640;
            }
            hold_turn_1(&mut played, &held);
            played.step(32_000);
            assert!(played.logged("seat 0 sent two versions of its List message"), "{:?}", played.logs);
            assert!(played.logged("the first list that holds is turn 1's now, not turn 0's"), "{:?}", played.logs);
            assert!(!played.logged("follows the first list"), "{:?}", played.logs);
            assert!(!played.logged("attempt 0 ends"), "{:?}", played.logs);
            let c = played.service.creation.as_ref().expect("attempt 0 runs");
            assert_eq!((c.params.floor, c.acted.as_ref().map(|a| a.0)), (12, Some(0)), "{:?}", played.logs);
            assert!(!played.service.out_for_term.contains(&15), "{:?}", played.logs);
            played.agree_second_list(62_000);
            let results: Vec<u16> = played
                .sent
                .iter()
                .filter(|e| e.kind == Kind::Result)
                .map(|e| dkg::Outcome::decode(&e.body).unwrap().floor)
                .collect();
            assert_eq!(results, [12], "{:?}", played.logs);
        }
    }

    /// Once the chain's record decided the first list, no hold on gossip
    /// holds the results or the key back: after a pair voids turn 0, whose
    /// list the node dealt under, that list holds no more on gossip, and no
    /// other holds. The node's seat sends its result once a second list
    /// holds, a wait after round 2 was in, and the node takes the key with
    /// the other validator's results.
    #[test]
    fn no_hold_on_gossip_holds_the_key_back_once_the_record_decided() {
        let mut played = Played::play(&[0], Sends::Honest, Sends::Honest);
        void_turn_0(&mut played);
        played.step(33_000);
        assert!(played.logged("seat 0 sent two versions of its List message"), "{:?}", played.logs);
        played.agree_second_list(62_000);
        assert_eq!(played.sent.iter().filter(|e| e.kind == Kind::Result).count(), 1, "{:?}", played.logs);
        let agreed = played.send_results(63_000);
        assert!(played.logged("key created at attempt 0"), "{:?}", played.logs);
        assert_eq!(played.service.group_key(), Some(agreed));
        assert!(!played.logged("no result goes out and no key is taken while"), "{:?}", played.logs);
    }

    /// [`Played::unstarted`] with the node's 14 seats, all but 5 and 6, on
    /// the slot schedule `clock`, stepped at 30,000, where attempt 0
    /// starts, then to round 1's end at 30,500 as
    /// [`Played::agree_first_list`] steps, every step on a chain that lands
    /// no record ([`Played::step_landing`]): turn 0's first list, of all 16
    /// seats, holds on the node's gossip.
    fn held_with_no_record<C: ChainClock + Clone + Send + 'static>(clock: C) -> Played {
        let mine: Vec<Seat> = (0..16).filter(|s| *s != 5 && *s != 6).collect();
        let (mut played, _, _) = Played::unstarted(&mine, true);
        played.set_clock(clock);
        played.step_landing(30_000, Vec::new());
        played.step_landing(30_500, Vec::new());
        played.their_list_and_endorsement();
        played.step_landing(30_500, Vec::new());
        played.step_landing(30_500, Vec::new());
        assert!(played.logged("the first list of turn 0 holds, 16 seats on it"), "{:?}", played.logs);
        played
    }

    /// The first list of turn 0 that `played`'s node published.
    fn turn_0_list(played: &Played) -> lists::List {
        let sent = played.sent.iter().filter(|e| e.kind == Kind::List);
        let mut decoded = sent.filter_map(|e| lists::List::decode(&e.body, 16).ok());
        decoded.find(|l| l.step == Step::First && l.turn == 0).expect("the node listed turn 0")
    }

    /// A first list that holds on gossip deals nothing while no record of
    /// it lands: the chain's record decides the list a node deals under
    /// ([`Service::first_named`]). Turn 0's list holds at 30,500
    /// ([`held_with_no_record`]), and no round 2 goes out up to the first
    /// step's last slot, L - 1, slot 25,079, at 539,500. At 540,000 the
    /// node has read every slot before L, 25,080, and the records end the
    /// attempt there.
    #[test]
    fn a_first_list_that_holds_without_its_record_deals_nothing() {
        let mut played = held_with_no_record(SlotsOn(1));
        for now_ms in [31_000, 32_000, 539_500] {
            played.step_landing(now_ms, Vec::new());
        }
        let round2 = played.sent.iter().filter(|e| e.kind == Kind::Round2).count();
        assert_eq!(round2, 0, "round 2 went out with no record: {:?}", played.logs);
        assert!(played.service.dealt.is_none());
        played.step_landing(540_000, Vec::new());
        let ended = "key creation attempt 0 ended at slot 25080: no first list's record before its first step's end";
        assert!(played.logged(ended), "{:?}", played.logs);
        assert!(!played.sent.iter().any(|e| e.kind == Kind::Round2), "{:?}", played.logs);
    }

    /// Round 2 starts at B, next(R1), here 19 slots after the first record
    /// ([`EightSlotEpochs`]), under the list the record names, though
    /// another holds on the node's gossip. Turn 0's list of all 16 seats
    /// holds at 30,500 ([`held_with_no_record`]), and the record, in that
    /// slot, 24,061, names its seats less seat 6: a list the node never
    /// got, which it builds from the round 1s and records it holds
    /// ([`Service::rebuilt_first`]). B is slot 24,080: at 39,500, the slot
    /// before, nothing is dealt, and at 40,000 the node's 14 seats deal
    /// under the record's list, with its 15 participants.
    #[test]
    fn round_2_starts_at_b_under_the_list_the_record_names_not_the_one_held_on_gossip() {
        let mut played = held_with_no_record(EightSlotEpochs);
        let mut named = turn_0_list(&played);
        named.seats.remove(&6);
        let record = landed_first(&played, 0, 0, &named, slot_at(30_500));
        played.step_landing(31_000, vec![record]);
        played.step_landing(39_500, Vec::new());
        assert!(!played.sent.iter().any(|e| e.kind == Kind::Round2), "dealt before B: {:?}", played.logs);
        played.step_landing(40_000, Vec::new());
        let dealt: Vec<Seat> = played.sent.iter().filter(|e| e.kind == Kind::Round2).map(|e| e.seat).collect();
        assert_eq!(dealt, (0..16).filter(|s| *s != 5 && *s != 6).collect::<Vec<Seat>>(), "{:?}", played.logs);
        let fixes = "key creation attempt 0: the first list of turn 0 fixes 15 participants, floor 12";
        assert!(played.logged(fixes), "{:?}", played.logs);
        let holders = played.service.table.as_ref().expect("a table").holders.clone();
        let c = played.service.creation.as_ref().expect("attempt 0 runs");
        assert_eq!(c.params.first_list, lists::seats_hash(&round_session(0), &named, &holders));
        assert_eq!(c.params.participants, (0..16).filter(|s| *s != 6).collect::<Vec<Seat>>());
    }

    /// A node that can neither find nor build the list its first record
    /// names deals nothing, says so once, and gives up its part at round
    /// 2's wait's end, B + 60 ([`Service::first_named`]). Turn 0's list
    /// holds at 30,500 ([`held_with_no_record`]), and the record, in that
    /// slot, names its seats with another round 1 of seat 6, one the node
    /// never got. B is the slot of 31,000, and B + 60 that of 61,000. The
    /// node holds a round 1 of every seat the record names, so it puts no
    /// seat silent: it can't tell which seat's message differs.
    #[test]
    fn a_node_with_no_list_its_record_names_gives_up_its_part_at_round_2s_wait_end() {
        let mut played = held_with_no_record(SlotsOn(1));
        let mut named = turn_0_list(&played);
        named.seats.insert(6, [0xee; 32]);
        let record = landed_first(&played, 0, 0, &named, slot_at(30_500));
        played.step_landing(31_000, vec![record]);
        played.step_landing(60_500, Vec::new());
        let waits = "round 2 waits: no list here has the first record's seats; said once for attempt 0";
        assert_eq!(played.logs.iter().filter(|l| l.contains(waits)).count(), 1, "{:?}", played.logs);
        assert!(!played.logged("attempt 0 ends"), "{:?}", played.logs);
        played.step_landing(61_000, Vec::new());
        let ends = "key creation attempt 0 ends: no list here has the seats its first record names; silent [], out";
        assert!(played.logged(ends), "{:?}", played.logs);
        assert!(!played.sent.iter().any(|e| e.kind == Kind::Round2), "{:?}", played.logs);
    }

    /// [`Played::unstarted_lacking`] with no seat of the node's and seat
    /// 3's round 1 never sent to it, stepped at 30,000 and 31,000. With
    /// `silent_before`, seat 3 is silent from slot 24,060, the step at
    /// 30,000's, and its holder isn't heard from after that before attempt
    /// 0 starts there, so that the seat takes no part ([`Service::live`]).
    /// The other validator then sends turn 0's first list, the one the
    /// node would make, with its seats as `name` makes them given seat 3's
    /// round 1 digest, and endorses it under seat 0: to the node and the
    /// chain if `kept`, else to the chain alone, so that the node must
    /// build the list the record names, and can't. The record lands in
    /// slot 24,062, and B is 24,063, at 31,500. Stepped at 32,000, then to
    /// B + 60, at 61,500.
    fn seat_3_lacking(kept: bool, silent_before: bool, name: impl FnOnce(&mut lists::List, B32)) -> Played {
        let (mut played, _, round1s) = Played::unstarted_lacking(&[], true, Some(3));
        if silent_before {
            played.service.silent_at.insert(3, slot_at(30_000));
        }
        played.step(30_000);
        played.step(31_000);
        let (session, mut list) = {
            let s = &played.service;
            let (table, c) = (s.table.as_ref().unwrap(), s.creation.as_ref().unwrap());
            let held = s.first_held(c);
            let facts = first_facts(&held, &s.out_for_term, c, table.start_slot);
            (c.params.session, lists::first_list(0, &table.holders, &facts))
        };
        name(&mut list, Envelope::digest(&session, Kind::Round1, 3, &round1s[&3]));
        let endorsement =
            lists::Endorsement { step: Step::First, turn: 0, list: list.hash(&session).unwrap(), partial: [5; 96] };
        for (kind, body) in [(Kind::List, list.encode().unwrap()), (Kind::Endorse, endorsement.encode())] {
            let m = played.their_message(0, kind, 0, body);
            played.chain.hear(&m);
            if kept {
                played.service.on_message(&m);
            }
        }
        for now_ms in [32_000, 61_000, 61_500] {
            played.step(now_ms);
        }
        played
    }

    /// Names seat 3 in `list` with its round 1's digest `round1`, so that
    /// the list has all 16 seats ([`seat_3_lacking`]).
    fn name_seat_3(list: &mut lists::List, round1: B32) {
        list.seats.insert(3, round1);
        assert_eq!(list.seats.len(), 16);
    }

    /// Two nodes that lack the same round 1 the first record names end with
    /// the same seats silent, whether they kept the record's list or must
    /// build it ([`seat_3_lacking`], seat 3 named): at B + 60 each gives up
    /// its part with seat 3 silent from that slot, so that each starts its
    /// next attempt without seat 3 until its holder is heard from again.
    #[test]
    fn nodes_that_lack_a_named_round_1_end_with_the_same_seats_silent() {
        let [kept, rebuilt] = [true, false].map(|kept| seat_3_lacking(kept, false, name_seat_3));
        let ends = "the first list of turn 0 names round 1s this node never got; silent [3], out for the term []";
        assert!(kept.logged(ends), "{:?}", kept.logs);
        let ends = "no list here has the seats its first record names; silent [3], out for the term []";
        assert!(rebuilt.logged(ends), "{:?}", rebuilt.logs);
        assert_eq!(rebuilt.service.silent_at, BTreeMap::from([(3, slot_at(61_500))]));
        assert_eq!(kept.service.silent_at, rebuilt.service.silent_at);
    }

    /// A seat the record names that a node holds silent from before, so
    /// that it takes no part, is silent at B + 60 whether the node kept the
    /// record's list or must build it ([`seat_3_lacking`], seat 3 named and
    /// silent before): a node that builds it names the seat silent as the
    /// record names it, as one that kept it does for its list naming it
    /// ([`Service::deal_under`]).
    #[test]
    fn a_named_seat_silent_from_before_ends_silent_whether_the_list_was_kept_or_not() {
        let [kept, rebuilt] = [true, false].map(|kept| seat_3_lacking(kept, true, name_seat_3));
        for played in [&kept, &rebuilt] {
            assert!(played.logged("key creation attempt 0: 15 participants, floor 12"), "{:?}", played.logs);
        }
        let ends = "the first list of turn 0 names round 1s this node never got; silent [3], out for the term []";
        assert!(kept.logged(ends), "{:?}", kept.logs);
        let ends = "no list here has the seats its first record names; silent [3], out for the term []";
        assert!(rebuilt.logged(ends), "{:?}", rebuilt.logs);
        assert_eq!(rebuilt.service.silent_at, BTreeMap::from([(3, slot_at(61_500))]));
        assert_eq!(kept.service.silent_at, rebuilt.service.silent_at);
    }

    /// A seat that takes part and whose round 1 never came is silent at
    /// B + 60 on a node that can't build the list its record names, though
    /// the record leaves it out ([`seat_3_lacking`]): the record names the
    /// 15 seats whose round 1s the node holds, seat 3 left out, but with
    /// another round 1 of seat 6 than the one the node holds. Seat 6 stays
    /// live, as the node can't tell that its message differs.
    #[test]
    fn a_participant_with_no_round_1_ends_silent_where_the_record_leaves_it_out() {
        let rebuilt = seat_3_lacking(false, false, |list, _| {
            list.seats.insert(6, [0xee; 32]);
            assert_eq!(list.seats.len(), 15);
        });
        let ends = "no list here has the seats its first record names; silent [3], out for the term []";
        assert!(rebuilt.logged(ends), "{:?}", rebuilt.logs);
        assert_eq!(rebuilt.service.silent_at, BTreeMap::from([(3, slot_at(61_500))]));
    }

    /// The first record's turn is the turn of the list a node deals under,
    /// though the list it keeps with the record's seats is an earlier
    /// turn's ([`Service::first_named`]): its second step starts after the
    /// record's turn, as on every node that deals under that record. Turn
    /// 0's list of all 16 seats holds on the node's gossip at 30,500
    /// ([`held_with_no_record`]), and no record of it lands. A record of
    /// turn 1 naming the same seats lands at turn 1's first slot, A + 90,
    /// slot 24,150, and is read at 75,500, at B, the slot after: the node's
    /// 14 seats deal under turn 0's list as turn 1's, and the second step's
    /// first turn is 2.
    #[test]
    fn a_node_deals_under_a_kept_list_as_the_records_turn() {
        let mut played = held_with_no_record(SlotsOn(1));
        let record = landed_first(&played, 0, 1, &turn_0_list(&played), slot_at(75_000));
        played.step_landing(75_500, vec![record]);
        let fixes = "key creation attempt 0: the first list of turn 1 fixes 16 participants, floor 12";
        assert!(played.logged(fixes), "{:?}", played.logs);
        assert_eq!(played.sent.iter().filter(|e| e.kind == Kind::Round2).count(), 14, "{:?}", played.logs);
        let c = played.service.creation.as_ref().expect("attempt 0 runs");
        let second = c.second.as_ref().map(Turns::first_turn);
        assert_eq!((c.acted.as_ref().map(|a| a.0), second), (Some(1), Some(2)), "{:?}", played.logs);
    }

    /// Attempt 0 of [`held_with_no_record`]'s node on the one-slot
    /// schedule, ended by its first record, in the slot of round 1's end,
    /// 24,061, and read at 31,000: a list of turn 0 naming 11 dealers,
    /// seats 0 to 4 and 7 to 12, under the floor of 12, and the other
    /// validator out if `out`.
    fn ended_below_the_floor(out: bool) -> Played {
        let mut played = held_with_no_record(SlotsOn(1));
        let mut eleven = turn_0_list(&played);
        eleven.seats.retain(|s, _| *s < 13 && *s != 5 && *s != 6);
        let mut record = landed_first(&played, 0, 0, &eleven, slot_at(30_500));
        if out {
            record.body.out = bitmap(2, |j| j == 1);
        }
        played.step_landing(31_000, vec![record]);
        played
    }

    /// A first record naming fewer dealers than the floor ends its attempt
    /// at its slot, R1, and the next starts where the records put it,
    /// next(R1) ([`ended_below_the_floor`]): R1 is 24,061, and the node,
    /// which dealt nothing in attempt 0, starts attempt 1 at 31,000, slot
    /// 24,062, on all 16 seats.
    #[test]
    fn a_first_record_below_the_floor_ends_the_attempt_at_its_slot() {
        let played = ended_below_the_floor(false);
        let ended = "attempt 0 ended at slot 24061: its first list's record names fewer dealers than the floor";
        assert!(played.logged(ended), "{:?}", played.logs);
        assert!(played.logged("key creation attempt 1: 16 participants"), "{:?}", played.logs);
        assert!(!played.sent.iter().any(|e| e.kind == Kind::Round2), "{:?}", played.logs);
        assert!(played.service.out_for_term.is_empty());
    }

    /// A first record's `out` puts every seat of each holder it names out
    /// for the term once its attempt ends ([`Service::follow_records`]):
    /// the record of [`ended_below_the_floor`] names the other validator
    /// out, so its seats 5 and 6 are out, and attempt 1 runs on the node's
    /// 14 seats.
    #[test]
    fn a_first_records_out_puts_its_holders_seats_out_for_the_term() {
        let played = ended_below_the_floor(true);
        let out = "seats [5, 6] out for the term: a first list's record names their holders out";
        assert!(played.logged(out), "{:?}", played.logs);
        assert_eq!(played.service.out_for_term, BTreeSet::from([5, 6]));
        assert!(played.logged("key creation attempt 1: 14 participants"), "{:?}", played.logs);
    }

    /// Records that end two attempts in one step drop the node's attempt
    /// on the chain ([`Service::follow_records`]): [`held_with_no_record`]'s
    /// node runs attempt 0 on the one-slot schedule, and the reading at
    /// 31,500 lands two first records naming 11 dealers, under the floor of
    /// 12: attempt 0's, of turn 0, at R1, slot 24,061, and attempt 1's, of
    /// its first turn, 65, at next(R1), 24,062, where attempt 1 starts and
    /// ends. The node, still in attempt 0, deals no round 2 and starts
    /// attempt 2 at 24,063 on all 16 seats.
    #[test]
    fn records_that_end_two_attempts_in_one_step_drop_the_nodes_attempt() {
        let mut played = held_with_no_record(SlotsOn(1));
        let mut eleven = turn_0_list(&played);
        eleven.seats.retain(|s, _| *s < 13 && *s != 5 && *s != 6);
        let first = landed_first(&played, 0, 0, &eleven, slot_at(30_500));
        let next = landed_first(&played, 1, 65, &eleven, slot_at(31_000));
        played.step_landing(31_500, vec![first, next]);
        assert!(played.logged("key creation attempt 0 ended on the chain"), "{:?}", played.logs);
        assert!(!played.logged("attempt 0 ended at slot"), "{:?}", played.logs);
        assert!(played.logged("key creation attempt 2: 16 participants"), "{:?}", played.logs);
        assert!(!played.sent.iter().any(|e| e.kind == Kind::Round2), "{:?}", played.logs);
    }

    /// A step with no record ends its attempt at its L, and the next starts
    /// where the records put it: at next(L), here 24 slots on
    /// ([`EightSlotEpochs`]). The node holds seats 0 to 2 and lists turn 0,
    /// which its 3 seats don't hold, so no record lands. L is A + 1,020,
    /// slot 25,080, at 540,000, and next(L) slot 25,104, at 552,000, where
    /// the node starts attempt 1, and not before.
    #[test]
    fn a_step_with_no_record_ends_at_l_and_the_next_starts_where_the_records_put_it() {
        let (mut played, _, _) = Played::unstarted(&[0, 1, 2], true);
        played.set_clock(EightSlotEpochs);
        for now_ms in [30_000, 30_500, 31_000, 539_500] {
            played.step(now_ms);
        }
        assert!(!played.logged("attempt 0 ended"), "{:?}", played.logs);
        played.step(540_000);
        let ended = "key creation attempt 0 ended at slot 25080: no first list's record before its first step's end";
        assert!(played.logged(ended), "{:?}", played.logs);
        played.step(551_500);
        assert!(!played.logged("key creation attempt 1:"), "{:?}", played.logs);
        played.their_record_again();
        played.step(552_000);
        assert!(played.logged("key creation attempt 1: 16 participants"), "{:?}", played.logs);
    }

    /// A first record that lands at L or later brings back no attempt its
    /// L ended: the records end a step that has no record by its L before
    /// they check a record past it ([`Timeline::read`]). Turn 0's list
    /// holds at 30,500 ([`held_with_no_record`]), and no record lands until
    /// one naming it in the first step's last turn, 31, in the block at L,
    /// slot 25,080, which the node first reads at 540,500. Attempt 0 ends
    /// at L, the record counts for nothing, being of no attempt running
    /// there, and attempt 1 starts at the next slot.
    #[test]
    fn a_record_past_l_does_not_revive_the_attempt() {
        let mut played = held_with_no_record(SlotsOn(1));
        played.step_landing(539_500, Vec::new());
        let record = landed_first(&played, 0, 31, &turn_0_list(&played), slot_at(540_000));
        played.their_record_again();
        played.step_landing(540_500, vec![record]);
        let refused = "slot 25080 that count for nothing: 1 as it is not of the attempt and step running at its slot";
        assert!(played.logged(refused), "{:?}", played.logs);
        let ended = "key creation attempt 0 ended at slot 25080: no first list's record before its first step's end";
        assert!(played.logged(ended), "{:?}", played.logs);
        assert!(!played.sent.iter().any(|e| e.kind == Kind::Round2), "{:?}", played.logs);
        assert!(played.logged("key creation attempt 1: 16 participants"), "{:?}", played.logs);
    }

    /// A node that gives up its part in an attempt starts no other until
    /// the draw's records start one ([`Service::fail_attempt`]). The list
    /// its record names names a round 1 the node doesn't hold
    /// ([`a_list_lacking_seat_3`]): B is the slot of 31,500, and at B + 60,
    /// 61,500, the node gives up its part. The records run attempt 0 on to
    /// its second step's end, B + 1,020 slots, slot 25,083, which the node
    /// knows once it read the slot before, at 541,500, and start attempt 1
    /// at the next slot: the node starts it at 542,000, not before.
    #[test]
    fn a_node_that_ends_an_attempt_itself_waits_for_the_next_start() {
        let mut played = a_list_lacking_seat_3();
        for now_ms in [32_000, 33_000, 61_500] {
            played.step(now_ms);
        }
        let ends = "key creation attempt 0 ends: the first list of turn 0 names round 1s this node never got";
        assert!(played.logged(ends), "{:?}", played.logs);
        for now_ms in [62_000, 541_500] {
            played.step(now_ms);
            assert!(!played.logged("key creation attempt 1:"), "{now_ms}: {:?}", played.logs);
        }
        played.their_record_again();
        played.step(542_000);
        assert!(played.logged("key creation attempt 1: 16 participants"), "{:?}", played.logs);
    }

    /// [`Played::unstarted`] with the node's seats `mine`, its table fixed
    /// at slot `fixed` and the other validator's record not in, stepped at
    /// 30,000, A of the draw's attempt 0: the node's first attempt waits
    /// for that record, or a wait after `fixed` ([`Service::create`]). The
    /// other validator's round 1s wait for its record too
    /// ([`Service::file_early`]).
    fn records_late(mine: &[Seat], fixed: u64) -> Played {
        let (mut played, _, _) = Played::unstarted(mine, true);
        played.service.table.as_mut().expect("a table").fixed = fixed;
        played.service.records.remove(&[9; 32]);
        played.step(30_000);
        assert!(played.service.creation.is_none(), "{:?}", played.logs);
        played
    }

    /// However late the node's first attempt starts, waiting for its
    /// holders' records ([`records_late`]), it keeps the records' turns and
    /// L. The node fixed its table at 50,000, slot 24,100, A + 40, and the
    /// other validator's record comes again only after its step at A + 60,
    /// 60,000, so it starts attempt 0 at 75,000, slot 24,150, A + 90. At
    /// round 1's end, a step on, its turns begin at A + 60, as on the
    /// chain, so it lists turn 1, whose lister, seat 1, is its own. With 14
    /// seats its list holds, the list's record decides the step, and the
    /// node deals under it. With seats 1 to 3 it holds no list, and the
    /// records end the attempt at L, A + 1,020, slot 25,080, at 540,000, as
    /// for a node that started at A.
    #[test]
    fn a_node_whose_holders_records_come_after_a_plus_60_keeps_the_records_turns_and_l() {
        let fourteen: Vec<Seat> = (0..16).filter(|s| *s != 5 && *s != 6).collect();
        for mine in [fourteen, vec![1, 2, 3]] {
            let mut played = records_late(&mine, slot_at(50_000));
            played.step(60_000);
            assert!(played.service.creation.is_none(), "{:?}", played.logs);
            played.their_record_again();
            played.step(75_000);
            assert!(played.logged("key creation attempt 0: 16 participants"), "{:?}", played.logs);
            played.step(75_500);
            let turns: Vec<u32> = played
                .sent
                .iter()
                .filter(|e| e.kind == Kind::List)
                .map(|e| lists::List::decode(&e.body, 16).unwrap().turn)
                .collect();
            assert_eq!(turns, [1], "{:?}", played.logs);
            if mine.len() == 3 {
                played.step(539_500);
                assert!(!played.logged("attempt 0 ended"), "{:?}", played.logs);
                played.step(540_000);
                let ended = "attempt 0 ended at slot 25080: no first list's record before its first step's end";
                assert!(played.logged(ended), "{:?}", played.logs);
            } else {
                for now_ms in [76_000, 76_500, 77_000] {
                    played.step(now_ms);
                }
                assert!(played.logged("the first list of turn 1 holds, 16 seats on it"), "{:?}", played.logs);
                let decided = "attempt 0's first list decided by its record at slot ";
                let in_turn_1 = played.logs.iter().any(|l| l.starts_with(decided) && l.ends_with("turn 1"));
                assert!(in_turn_1, "{:?}", played.logs);
                let round2 = played.sent.iter().filter(|e| e.kind == Kind::Round2).count();
                assert_eq!(round2, 14, "{:?}", played.logs);
            }
        }
    }

    /// The wait for the node's first attempt ([`records_late`]) never keeps
    /// it in attempt 0 past that attempt's first step's end: a wait that
    /// ends past L starts the attempt the records run then, never a late
    /// attempt 0. The node fixed its table at 520,000, slot 25,040, so it
    /// waits up to 25,100, past L, 25,080, where the records end attempt 0
    /// with no record and run attempt 1 from the next slot. The wait ends
    /// as the other validator's record comes again, at 545,000, or a wait
    /// after the table, at 550,000, with only the node's 14 seats live:
    /// either way the node starts attempt 1.
    #[test]
    fn a_wait_that_ends_past_l_starts_the_records_next_attempt_never_attempt_0() {
        let mine: Vec<Seat> = (0..16).filter(|s| *s != 5 && *s != 6).collect();
        for record_comes in [true, false] {
            let mut played = records_late(&mine, slot_at(520_000));
            played.step(540_000);
            let running = played.service.timeline.as_ref().and_then(|t| t.running()).map(|a| (a.number, a.start));
            assert_eq!(running, Some((1, 25_081)), "{:?}", played.logs);
            assert!(played.service.creation.is_none(), "{:?}", played.logs);
            let (now_ms, live) = if record_comes {
                played.their_record_again();
                (545_000, 16)
            } else {
                played.step(549_500);
                assert!(played.service.creation.is_none(), "{:?}", played.logs);
                (550_000, 14)
            };
            played.step(now_ms);
            let starts = "the records run attempt 1: this node starts it, not attempt 0";
            assert!(played.logged(starts), "{record_comes}: {:?}", played.logs);
            assert!(played.logged(&format!("key creation attempt 1: {live} participants")), "{:?}", played.logs);
            assert!(!played.logged("key creation attempt 0:"), "{:?}", played.logs);
        }
    }

    /// A node with no seat in the attempt takes the key the members agree
    /// on, holding no share, where it waited in the results for ever. Here
    /// the node is the runner, which signs nothing without the key.
    #[test]
    fn a_node_with_no_seat_takes_the_agreed_key() {
        let mut played = Played::play(&[], Sends::Honest, Sends::Honest);
        assert!(played.service.is_runner());
        assert!(played.logged("round 2: 16 of 16 messages in"), "{:?}", played.logs);
        played.agree_second_list(62_000);
        let agreed = played.send_results(63_000);
        assert!(played.logged("key created at attempt 0"), "{:?}", played.logs);
        assert_eq!(played.service.group_key(), Some(agreed));
        assert!(played.service.shares().is_empty());
        assert!(played.sent.is_empty(), "the node holds no seat");
    }

    /// No result goes out and no key is taken before C, where the results
    /// start once the second list's record is read, whatever holds on
    /// gossip. The node holds seat 0; round 2 is in at 32,000, and the
    /// other validator's results come at 33,000. The second step's turns
    /// begin at 62,000, a wait after round 2 was in here; the other
    /// validator lists turn 1, the second step's first, and its 15 seats
    /// hold the list, with no result sent. Its record lands in that slot,
    /// 24,124, in the chain's turn 32, the first of its second step, and C
    /// is the next slot, at 62,500: the node's result goes out then, and
    /// the key comes once that result is filed, every result being in.
    #[test]
    fn no_result_and_no_key_before_the_second_record_starts_the_results() {
        let results_sent = |played: &Played| played.sent.iter().filter(|e| e.kind == Kind::Result).count();
        let mut played = Played::play(&[0], Sends::Honest, Sends::Honest);
        assert!(played.logged("round 2: 16 of 16 messages in"), "{:?}", played.logs);
        let c = played.service.creation.as_ref().expect("attempt 0 runs");
        assert_eq!(c.complaints_opened, Some(slot_at(32_000)));
        let agreed = played.send_results(33_000);
        played.step(61_999);
        assert_eq!((results_sent(&played), played.service.group_key()), (0, None), "{:?}", played.logs);
        let c = played.service.creation.as_ref().expect("attempt 0 runs");
        assert_eq!(c.second.as_ref().map(|second| second.turn_now(slot_at(61_999))), Some(None));
        played.step(62_000);
        played.their_list_and_endorsement_in(Step::Second);
        played.step(62_000);
        played.step(62_000);
        assert!(played.logged("the second list of turn 1 holds, 16 dealers on it"), "{:?}", played.logs);
        assert_eq!((results_sent(&played), played.service.group_key()), (0, None), "{:?}", played.logs);
        played.step(62_500);
        let decided = "attempt 0's second list decided by its record at slot 24124, place 0, turn 32";
        assert!(played.logged(decided), "{:?}", played.logs);
        assert_eq!(results_sent(&played), 1, "{:?}", played.logs);
        played.step(63_000);
        assert!(played.logged("key created at attempt 0"), "{:?}", played.logs);
        assert_eq!(played.service.group_key(), Some(agreed));
        assert!(!played.logged("attempt 0 ends"), "{:?}", played.logs);
    }

    /// Once the second list's record is read, no turn still open holds the
    /// results or the key back. The node holds seat 1, the lister of turn
    /// 1, the second step's first: at 62,000, where the second step's
    /// turns begin, it lists, and nobody endorses its list. The other
    /// validator lists turn 2 under seat 2, and its 15 seats hold that
    /// list; the record of turn 2's list lands in slot 24,124, in the
    /// chain's turn 32, the first block the node hadn't read at 62,000. At
    /// 63,000, past C, the next slot, the node reads it and sends its
    /// result while turn 1 is still open here: it closes a turn after the
    /// node saw turn 2's list hold. The key comes once that result is
    /// filed, with the other validator's results.
    #[test]
    fn no_open_turn_holds_the_results_back_once_the_second_record_is_read() {
        let results_sent = |played: &Played| played.sent.iter().filter(|e| e.kind == Kind::Result).count();
        let mut played = Played::play(&[1], Sends::Honest, Sends::Honest);
        let agreed = played.send_results(33_000);
        played.step(62_000);
        let second_code = Step::Second.code();
        let own: Vec<lists::List> = played
            .sent
            .iter()
            .filter(|e| e.kind == Kind::List && e.body.first() == Some(&second_code))
            .map(|e| lists::List::decode(&e.body, 16).unwrap())
            .collect();
        assert_eq!(own.iter().map(|l| l.turn).collect::<Vec<u32>>(), [1], "{:?}", played.logs);
        let theirs = their_second_list(&played, 2);
        assert_eq!(theirs.seats, own[0].seats);
        hold_second(&mut played, &theirs, 0);
        played.step(63_000);
        let holds = "key creation attempt 0: the second list of turn 2 holds, 16 dealers on it";
        assert!(played.logged(holds), "{:?}", played.logs);
        let decided = "attempt 0's second list decided by its record at slot 24124, place 0, turn 32";
        assert!(played.logged(decided), "{:?}", played.logs);
        let c = played.service.creation.as_ref().expect("attempt 0 runs");
        assert!(!c.second.as_ref().expect("the node dealt").settled(), "turn 1 is open: {:?}", played.logs);
        assert_eq!((results_sent(&played), played.service.group_key()), (1, None), "{:?}", played.logs);
        played.step(63_500);
        assert!(played.logged("key created at attempt 0"), "{:?}", played.logs);
        assert_eq!(played.service.group_key(), Some(agreed));
        assert!(!played.logged("attempt 0 ends"), "{:?}", played.logs);
    }

    /// A second list's record that names a list differing from the round 2s
    /// the node holds ends the attempt at C, as this crate makes a key only
    /// from every participant's round 2: no result goes out and no key is
    /// taken. The node holds seat 0, and at 62,000 the other validator
    /// lists turn 1, the second step's first, and its 15 seats hold the
    /// list: one that leaves seat 7 out, or one that names seat 7 with
    /// another round 2. Its record lands in that slot, 24,124, in the
    /// chain's turn 32, and at C, the next slot, at 62,500, attempt 0 ends
    /// with seat 7 silent, until its holder's record comes again before the
    /// draw's records start attempt 1 at C + 60, slot 24,185, at 92,500:
    /// attempt 1 runs on all 16 seats. With no seat of the node's, in
    /// attempt 1 on the 15 seats other than seat 5, out for the term, a
    /// list that also names seat 5 ends attempt 1 with nobody silent at C,
    /// at 573,500: its record lands in slot 25,146, in the chain's turn 97,
    /// the first of attempt 1's second step, and the records start attempt
    /// 2 at C + 60, slot 25,207, at 603,500, on the same seats.
    #[test]
    fn a_recorded_second_list_that_differs_from_the_round_2s_held_ends_the_attempt() {
        let results_sent = |played: &Played| played.sent.iter().filter(|e| e.kind == Kind::Result).count();
        for another in [false, true] {
            let mut played = Played::play(&[0], Sends::Honest, Sends::Honest);
            played.step(62_000);
            let mut list = their_second_list(&played, 1);
            if another {
                list.seats.insert(7, [0xee; 32]);
            } else {
                list.seats.remove(&7);
            }
            hold_second(&mut played, &list, 1);
            played.step(62_000);
            assert!(!played.logged("attempt 0 ends"), "another {another}: {:?}", played.logs);
            played.step(62_500);
            let ends = "key creation attempt 0 ends: the list of the second record of turn 32 differs from the round \
                        2s this node holds: dealers [7] left out or named with another round 2, seats [] named that \
                        aren't participants; silent [7], out for the term []";
            assert!(played.logged(ends), "another {another}: {:?}", played.logs);
            assert_eq!(played.service.silent_at.keys().copied().collect::<Vec<Seat>>(), [7], "{:?}", played.logs);
            played.their_record_again();
            played.step(92_500);
            assert!(played.logged("key creation attempt 1: 16 participants"), "{:?}", played.logs);
            assert_eq!((results_sent(&played), played.service.group_key()), (0, None), "{:?}", played.logs);
        }

        let fifteen: Vec<Seat> = (0..16).filter(|s| *s != 5).collect();
        let mut played = Played::play(&[], Sends::Copied, Sends::Honest);
        played.their_record_again();
        played.step(ATTEMPT_1_MS);
        played.play_theirs(1, &fifteen, 542_000);
        assert!(played.logged("round 2: 15 of 15 messages in"), "{:?}", played.logs);
        played.step(573_000);
        let mut list = their_second_list(&played, 66);
        assert_eq!(list.seats.keys().copied().collect::<Vec<Seat>>(), fifteen);
        list.seats.insert(5, [0xee; 32]);
        hold_second(&mut played, &list, 0);
        played.step(573_000);
        played.step(573_500);
        let ends = "key creation attempt 1 ends: the list of the second record of turn 97 differs from the round 2s \
                    this node holds: dealers [] left out or named with another round 2, seats [5] named that aren't \
                    participants; silent [], out for the term []";
        assert!(played.logged(ends), "{:?}", played.logs);
        played.their_record_again();
        played.step(603_500);
        assert!(played.logged("key creation attempt 2: 15 participants"), "{:?}", played.logs);
        assert_eq!(played.service.group_key(), None);
    }

    /// Where no list here has the seats the second list's record names, nor
    /// can one be built from the round 2s the node holds, no result goes
    /// out and no key is taken: the node says so once, naming the record's
    /// turn and seats digest, and the records end the attempt at C + 60
    /// with no seat silent. The node holds seat 0, and the other
    /// validator's results are in at 33,000. A record of the chain's turn
    /// 32 with a digest no list has, crafted as no message makes it, lands
    /// in slot 24,124, so C is the next, at 62,500, and the records end the
    /// attempt at slot 24,185, at 92,500, where attempt 1 starts.
    #[test]
    fn no_result_under_a_second_record_whose_list_the_node_lacks() {
        let mut played = Played::play(&[0], Sends::Honest, Sends::Honest);
        played.send_results(33_000);
        let mut record = landed_second(&played, 0, 32, &their_second_list(&played, 1), slot_at(62_000));
        record.body.digest = [0xdd; 32];
        played.step_landing(62_500, vec![record]);
        let says = format!(
            "key creation attempt 0: no result goes out and no key is taken: no list here has the seats of the \
             second record of turn 32, digest 0x{}; said once",
            "dd".repeat(32)
        );
        assert!(played.logged(&says), "{:?}", played.logs);
        played.step_landing(92_499, Vec::new());
        assert!(!played.logged("attempt 0 ended"), "{:?}", played.logs);
        played.their_record_again();
        played.step_landing(92_500, Vec::new());
        let ended = "key creation attempt 0 ended at slot 24185, the end of its results' wait, with no key";
        assert!(played.logged(ended), "{:?}", played.logs);
        assert_eq!(played.logs.iter().filter(|l| **l == says).count(), 1, "{:?}", played.logs);
        assert!(!played.sent.iter().any(|e| e.kind == Kind::Result), "{:?}", played.logs);
        assert!(played.service.silent_at.is_empty(), "{:?}", played.logs);
        assert!(played.logged("key creation attempt 1: 16 participants"), "{:?}", played.logs);
    }

    /// A second list's record marked short ends its attempt at its slot,
    /// R2, and no result goes out: the node holds seat 0, and the other
    /// validator's results are in at 33,000. A record of the chain's turn
    /// 32 marked short, crafted as no message makes it, lands in slot
    /// 24,124. The node reads it at 62,500, the slot after, and starts
    /// attempt 1 there, at next(R2).
    #[test]
    fn a_short_second_record_ends_the_attempt_at_its_slot() {
        let mut played = Played::play(&[0], Sends::Honest, Sends::Honest);
        played.send_results(33_000);
        let mut record = landed_second(&played, 0, 32, &their_second_list(&played, 1), slot_at(62_000));
        record.body.mark = crate::decide::SHORT;
        played.their_record_again();
        played.step_landing(62_500, vec![record]);
        let ended = "key creation attempt 0 ended at slot 24124: its second list's record is marked short";
        assert!(played.logged(ended), "{:?}", played.logs);
        assert!(!played.sent.iter().any(|e| e.kind == Kind::Result), "{:?}", played.logs);
        assert!(played.logged("key creation attempt 1: 16 participants"), "{:?}", played.logs);
        assert_eq!(played.service.group_key(), None);
    }

    /// The second list's record names the list the results go under, not a
    /// hold on gossip, as the first record names the list round 2 is dealt
    /// under. The node holds seat 0, and the other validator's results are
    /// in at 33,000. At 62,000 the other validator lists turn 1, the second
    /// step's first, leaving seat 7 out, and its 15 seats hold that list
    /// here. The record, crafted as no message makes it, lands in slot
    /// 24,124 and names instead the list of all 16 dealers, which no
    /// message carried: the node builds it from the record's seats and the
    /// round 2s it holds, sends its result at C, 62,500, and takes the key
    /// once that result is filed.
    #[test]
    fn the_second_record_names_the_list_the_results_go_under_not_a_hold() {
        let mut played = Played::play(&[0], Sends::Honest, Sends::Honest);
        let agreed = played.send_results(33_000);
        played.step(62_000);
        let all = their_second_list(&played, 2);
        let mut held = their_second_list(&played, 1);
        held.seats.remove(&7);
        hold_second(&mut played, &held, 1);
        played.step(62_000);
        assert!(played.logged("the second list of turn 1 holds, 15 dealers on it"), "{:?}", played.logs);
        let record = landed_second(&played, 0, 32, &all, slot_at(62_000));
        played.step_landing(62_500, vec![record]);
        let decided = "attempt 0's second list decided by its record at slot 24124, place 0, turn 32";
        assert!(played.logged(decided), "{:?}", played.logs);
        assert_eq!(played.sent.iter().filter(|e| e.kind == Kind::Result).count(), 1, "{:?}", played.logs);
        played.step_landing(63_000, Vec::new());
        assert!(played.logged("key created at attempt 0"), "{:?}", played.logs);
        assert_eq!(played.service.group_key(), Some(agreed));
        assert!(!played.logged("attempt 0 ends"), "{:?}", played.logs);
    }

    /// An attempt no second list's record comes for by its second step's
    /// end ends there on the draw's records, and the next one starts: no
    /// node waits for ever for a list that can't hold. The node holds seats
    /// 0 to 2, under the threshold of 11, and the other validator sends
    /// nothing of the second step. The second step's turns begin at 62,000,
    /// a wait after round 2 was in; the node lists turn 1, its seat's, and
    /// endorses its list, which 3 seats don't hold. Its lists and
    /// endorsements of both steps go out again when the turn index moves
    /// on. The second step's end, B + 1,020 slots, is slot 25,082, at
    /// 541,000: the records end the attempt there, no result having gone
    /// out, and attempt 1 starts a slot later on all 16 seats, the other
    /// validator's record having come again within two waits.
    #[test]
    fn an_attempt_ends_at_its_second_steps_end_with_no_second_record() {
        let second_sent = |played: &Played, kind: Kind| {
            let second = Some(Step::Second.code());
            played.sent.iter().filter(|e| e.kind == kind && e.body.first().copied() == second).count()
        };
        let mut played = Played::play(&[0, 1, 2], Sends::Honest, Sends::Honest);
        played.step(62_000);
        played.step(63_000);
        played.step(64_000);
        assert_eq!((second_sent(&played, Kind::List), second_sent(&played, Kind::Endorse)), (1, 1));
        assert!(!played.logged("the second list of turn 1 holds"), "{:?}", played.logs);
        played.step(75_000);
        assert_eq!((second_sent(&played, Kind::List), second_sent(&played, Kind::Endorse)), (2, 2));
        played.step(540_999);
        assert!(!played.logged("attempt 0 ended"), "{:?}", played.logs);
        played.their_record_again();
        played.step(541_000);
        let ended = "attempt 0 ended at slot 25082: no second list's record before its second step's end";
        assert!(played.logged(ended), "{:?}", played.logs);
        played.step(ATTEMPT_1_MS);
        assert!(played.logged("key creation attempt 1: 16 participants"), "{:?}", played.logs);
        assert!(!played.sent.iter().any(|e| e.kind == Kind::Result), "{:?}", played.logs);
    }

    /// Seat 3's result names the view every node computed, with one byte
    /// of its transcript changed: a lie its seat signed. Every node, with
    /// a seat or not, takes the key with the other 15 results, puts seat 3
    /// out for the term and starts no new attempt. With five such seats,
    /// 11 results match, under the floor of 12: the attempt ends with the
    /// five out for the term, and the 11 left wait for the floor.
    #[test]
    fn a_result_that_differs_is_outvoted_and_its_sender_out() {
        let member: Vec<Seat> = (0..16).filter(|s| !(3..8).contains(s)).collect();
        for mine in [Vec::new(), member] {
            let mut played = Played::play(&mine, Sends::Honest, Sends::Honest);
            let mut results = played.their_results();
            results.get_mut(&3).unwrap()[40] ^= 1;
            for (s, body) in results {
                played.send_theirs(0, Kind::Result, s, body);
            }
            played.agree_second_list(62_000);
            played.step(63_000);
            assert!(played.logged("results 15 of 16 at the floor of 12"), "seats {mine:?}: {:?}", played.logs);
            assert!(played.logged("seats [3] signed a false result: out for the term"), "{:?}", played.logs);
            assert_eq!(played.service.out_for_term, BTreeSet::from([3]), "seats {mine:?}");
            assert!(!played.logged("attempt 0 ends"), "seats {mine:?}: {:?}", played.logs);
            assert!(played.round1_seats(1).is_empty(), "seats {mine:?}: {:?}", played.logs);
            assert_eq!(played.service.shares().len(), mine.len());
        }

        let mut played = Played::play(&[], Sends::Honest, Sends::Honest);
        let mut results = played.their_results();
        for s in 3..8 {
            results.get_mut(&s).unwrap()[40] ^= 1;
        }
        for (s, body) in results {
            played.send_theirs(0, Kind::Result, s, body);
        }
        played.agree_second_list(62_000);
        let ends = "attempt 0 ends: 11 matching results in, below the floor of 12";
        assert!(played.logged(ends), "{:?}", played.logs);
        assert!(played.logged("silent [], out for the term [3, 4, 5, 6, 7]"), "{:?}", played.logs);
        assert_eq!(played.service.out_for_term, BTreeSet::from([3, 4, 5, 6, 7]));
        assert_eq!(played.service.group_key(), None);
        played.their_record_again();
        played.step(ATTEMPT_1_MS);
        assert!(played.logged("key creation attempt 1 waits: 11 seats live, the floor is 12"), "{:?}", played.logs);
    }

    /// A node with no seat computes the result it wants from the round 1s
    /// it filed, so the first result in, seat 0's, can't set it. Here seat
    /// 0's result is of another view, a floor of 13 with another key and
    /// transcript: it counts for nothing and blames nobody, and the node
    /// takes the key the other 15 agree on.
    #[test]
    fn a_forged_first_result_does_not_become_the_wanted_one() {
        let mut played = Played::play(&[], Sends::Honest, Sends::Honest);
        let mut results = played.their_results();
        let agreed = exact::<32>(&results[&1][..32], "group key").unwrap();
        let forged = results.get_mut(&0).unwrap();
        forged[..32].copy_from_slice(&[7; 32]);
        forged[32] ^= 1;
        forged[64..66].copy_from_slice(&13u16.to_be_bytes());
        for (s, body) in results {
            played.send_theirs(0, Kind::Result, s, body);
        }
        played.agree_second_list(62_000);
        assert!(played.logged("results 15 of 16 at the floor of 12"), "{:?}", played.logs);
        assert_eq!(played.service.group_key(), Some(agreed));
        assert!(played.service.out_for_term.is_empty());
    }

    /// Seat 4 signs two versions of its round 1 for attempt 1, and two
    /// nodes with no seat get them in either order, so each keeps another
    /// first version. Both put seat 4 out for the term when round 1 ends
    /// and make the key in attempt 2 without it. Attempt 0 ends with seat
    /// 5's copied round 2, so attempt 1 runs on 15 seats. Each attempt
    /// starts where the draw's records start it, the other validator's
    /// record having come again before: attempt 1 at [`ATTEMPT_1_MS`], and
    /// attempt 2, no first list having held for attempt 1, at the slot
    /// after its first step's end, slot 26,103, at 1,052,000 ms.
    #[test]
    fn a_round_1_sent_in_two_versions_puts_its_dealer_out_on_every_node() {
        let fifteen: Vec<Seat> = (0..16).filter(|s| *s != 5).collect();
        let fourteen: Vec<Seat> = fifteen.iter().copied().filter(|s| *s != 4).collect();
        for second_first in [false, true] {
            let mut played = Played::play(&[], Sends::Copied, Sends::Honest);
            played.their_record_again();
            played.step(ATTEMPT_1_MS);
            assert!(played.logged("key creation attempt 1: 15 participants"), "{:?}", played.logs);
            let (_, second) = SeatDkg::start(attempt_params(1, &fifteen), 4, &mut played.rng).unwrap();
            if second_first {
                played.send_theirs(1, Kind::Round1, 4, second.clone());
            }
            played.start_theirs(1, &fifteen);
            if !second_first {
                played.send_theirs(1, Kind::Round1, 4, second);
            }
            played.step(542_000);
            let ends = "attempt 1 ends: two versions of one message; silent [], out for the term [4]";
            assert!(played.logged(ends), "second first {second_first}: {:?}", played.logs);
            assert_eq!(played.service.out_for_term, BTreeSet::from([4, 5]));
            played.their_record_again();
            played.step(1_052_000);
            assert!(played.logged("key creation attempt 2: 14 participants"), "{:?}", played.logs);
            played.play_theirs(2, &fourteen, 1_052_500);
            assert!(played.logged("round 2: 14 of 14 messages in"), "{:?}", played.logs);
            played.agree_second_list(1_083_500);
            let agreed = played.send_results(1_084_500);
            assert!(played.logged("key created at attempt 2"), "second first {second_first}: {:?}", played.logs);
            assert_eq!(played.service.group_key(), Some(agreed));
        }
    }

    /// The key comes at attempt 2, when the node files attempts 2 to 18,
    /// and a round 1 of attempt 18 is filed. With the key the node files
    /// signing rounds 0 to 16: the inbox of attempt 18 is gone as the key
    /// is made, before any later step, and holds no place a round needs.
    #[test]
    fn key_creations_inboxes_past_the_rounds_filed_go_with_the_key() {
        let fifteen: Vec<Seat> = (0..16).filter(|s| *s != 5).collect();
        let fourteen: Vec<Seat> = fifteen.iter().copied().filter(|s| *s != 4).collect();
        let mut played = Played::play(&[], Sends::Copied, Sends::Honest);
        played.their_record_again();
        played.step(ATTEMPT_1_MS);
        let (_, second) = SeatDkg::start(attempt_params(1, &fifteen), 4, &mut played.rng).unwrap();
        played.start_theirs(1, &fifteen);
        played.send_theirs(1, Kind::Round1, 4, second);
        played.step(542_000);
        // This node ended attempt 1 in round 1, and no first list holds for
        // it: the draw's records end it at its first step's end, slot 26,103,
        // and start attempt 2 at the next slot, at 1,052,000 ms.
        played.their_record_again();
        played.step(1_052_000);
        assert!(played.logged("key creation attempt 2: 14 participants"), "{:?}", played.logs);
        played.play_theirs(2, &fourteen, 1_052_500);
        played.send_theirs(18, Kind::Round1, 15, vec![1]);
        played.step(1_054_000);
        assert_eq!(played.service.inboxes.keys().copied().collect::<Vec<u32>>(), [2, 18]);
        played.agree_second_list(1_083_500);
        assert_eq!(played.service.inboxes.keys().copied().collect::<Vec<u32>>(), [2, 18]);
        played.send_results(1_084_500);
        assert!(played.logged("key created at attempt 2"), "{:?}", played.logs);
        assert_eq!(played.service.inboxes.keys().copied().collect::<Vec<u32>>(), [2]);
    }

    /// A node with no seat in the attempt waits for every result, then
    /// ends the attempt when fewer than the floor are in once their wait
    /// ends at C + 60: here 11 of the 16, under the floor of 12. The second
    /// list's record lands in slot 24,124, at 62,000, so C is 24,125 and
    /// the wait ends at slot 24,185, at 92,500. There the results give
    /// their verdict before the records end the attempt: the node ends it
    /// below the floor, the five whose results didn't come silent, and not
    /// with the records' line.
    #[test]
    fn a_node_with_no_seat_ends_the_attempt_below_the_floor() {
        let mut played = Played::play(&[], Sends::Honest, Sends::Honest);
        let results = played.their_results();
        for (s, body) in results.into_iter().take(11) {
            played.send_theirs(0, Kind::Result, s, body);
        }
        played.step(33_000);
        assert!(!played.logged("attempt 0 ends"), "{:?}", played.logs);
        played.agree_second_list(62_000);
        assert!(played.logged("the second list of turn 1 holds, 16 dealers on it"), "{:?}", played.logs);
        played.step(92_499);
        assert!(!played.logged("attempt 0 ends"), "{:?}", played.logs);
        played.step(92_500);
        let ends = "attempt 0 ends: 11 matching results in, below the floor of 12; silent [11, 12, 13, 14, 15]";
        assert!(played.logged(ends), "{:?}", played.logs);
        assert!(!played.logged("attempt 0 ended at slot"), "{:?}", played.logs);
        assert_eq!(played.service.group_key(), None);
    }

    /// The node's seats in the three views of a complaint by seat 3: the
    /// complainer's node (it holds seat 3), another member (seat 3 is the
    /// other validator's) and a node with no seat. Seats 5 and 6 are the
    /// other validator's in each.
    fn three_views() -> [Vec<Seat>; 3] {
        [
            (0..16).filter(|s| *s != 5 && *s != 6).collect(),
            (0..16).filter(|s| ![3, 5, 6].contains(s)).collect(),
            Vec::new(),
        ]
    }

    /// Seat 5, the other validator's, deals seat 3 no piece, and seat 3
    /// complains; seat 5's answer holds a piece that doesn't fit seat 3.
    /// Every node, whether it holds seat 3 or a seat at all, puts seat 5
    /// out for the term at once and starts attempt 1 on the other 15
    /// seats, where only the complainer's node did.
    #[test]
    fn a_dealer_whose_answer_does_not_fit_is_out_on_every_node() {
        for mine in three_views() {
            let mut played = Played::play(&mine, Sends::LeavesOut(3), Sends::Honest);
            if mine.contains(&3) {
                assert!(played.logged("seat 3 complains of dealers [5]"), "{:?}", played.logs);
            } else {
                played.complain(3, &[5]);
            }
            let wrong = played.wrong_answer(5, 3, 4);
            played.send_theirs(0, Kind::Answer, 5, wrong);
            played.step(33_000);
            let ends = "attempt 0 ends: no answer, or an answer that does not fit; silent [], out for the term [5]";
            assert!(played.logged(ends), "seats {mine:?}: {:?}", played.logs);
            assert_eq!(played.service.out_for_term, BTreeSet::from([5]), "seats {mine:?}");
            played.their_record_again();
            played.step(ATTEMPT_1_MS);
            assert!(played.logged("key creation attempt 1: 15 participants"), "seats {mine:?}: {:?}", played.logs);
        }
    }

    /// The same complaint answered with the piece seat 5 dealt seat 3: on
    /// every node nobody is out, the complainer's seat finishes with the
    /// answered piece, and the key is taken with all 16 results.
    #[test]
    fn a_fitting_answer_keeps_the_dealer_on_every_node() {
        for mine in three_views() {
            let mut played = Played::play(&mine, Sends::LeavesOut(3), Sends::Honest);
            if !mine.contains(&3) {
                played.complain(3, &[5]);
            }
            let answer = played.honest_answer(5, &[3]);
            played.send_theirs(0, Kind::Answer, 5, answer);
            played.step(33_000);
            if mine.contains(&3) {
                assert!(played.logged("seat 3: the answered pieces fit; nobody is out"), "{:?}", played.logs);
            }
            for (s, body) in played.their_results() {
                played.send_theirs(0, Kind::Result, s, body);
            }
            played.step(34_000);
            played.agree_second_list(62_000);
            played.step(63_000);
            assert!(played.logged("key created at attempt 0"), "seats {mine:?}: {:?}", played.logs);
            assert!(!played.logged("attempt 0 ends"), "seats {mine:?}: {:?}", played.logs);
            assert!(played.service.out_for_term.is_empty(), "seats {mine:?}");
            assert_eq!(played.service.shares().len(), mine.len());
        }
    }

    /// No key is taken while a complaint of the attempt is open, though
    /// every result is in: seat 3 complains of seat 5 and sends its result
    /// all the same. Seat 5's fitting answer then lets the key be taken;
    /// with no answer by the wait's end, seat 5 is silent and the attempt
    /// ends.
    #[test]
    fn no_key_is_taken_while_a_complaint_is_open() {
        for answers in [true, false] {
            let mut played = Played::play(&[], Sends::Honest, Sends::Honest);
            played.complain(3, &[5]);
            for (s, body) in played.their_results() {
                played.send_theirs(0, Kind::Result, s, body);
            }
            played.step(33_000);
            assert!(!played.logged("key created"), "{:?}", played.logs);
            if answers {
                let answer = played.honest_answer(5, &[3]);
                played.send_theirs(0, Kind::Answer, 5, answer);
                played.step(34_000);
                played.agree_second_list(62_000);
                assert!(played.logged("key created at attempt 0"), "{:?}", played.logs);
            } else {
                played.step(62_000);
                let silent =
                    "attempt 0 ends: no answer, or an answer that does not fit; silent [5], out for the term []";
                assert!(played.logged(silent), "{:?}", played.logs);
                assert_eq!(played.service.group_key(), None);
            }
        }
    }

    /// A complaint that comes after a dealer answered gets an answer too:
    /// seat 5 complains of the node's seat 0, which answers; then seat 6
    /// complains of it, and seat 0 answers again, covering both. The inbox
    /// keeps the second answer in place of the first, as no second version,
    /// and the key is taken with nobody out, where seat 0 was silent.
    #[test]
    fn a_late_complaint_is_answered() {
        let mine: Vec<Seat> = (0..16).filter(|s| *s != 5 && *s != 6).collect();
        let mut played = Played::play(&mine, Sends::Honest, Sends::Honest);
        // Seat 0 answers a quarter of a wait after the node's round 2 ended
        // at 32,000.
        played.complain(5, &[0]);
        played.step(40_000);
        assert_eq!(played.own_answers(0), [vec![5]], "{:?}", played.logs);
        played.complain(6, &[0]);
        played.step(41_000);
        assert_eq!(played.own_answers(0), [vec![5], vec![5, 6]], "{:?}", played.logs);
        played.step(42_000);
        assert!(!played.logged("two versions of its Answer message"), "{:?}", played.logs);
        for (s, body) in played.their_results() {
            played.send_theirs(0, Kind::Result, s, body);
        }
        played.step(43_000);
        played.agree_second_list(62_000);
        played.step(63_000);
        assert!(played.logged("key created at attempt 0"), "{:?}", played.logs);
        assert!(played.service.out_for_term.is_empty());
    }

    /// Seats 3 and 7 complain of seat 5, which answers seat 3, seat 7
    /// alone, and both, in all six orders: one answer a step, and all three
    /// between two steps. Once the answer to both is filed, both complaints
    /// are answered and the key is taken. The first two don't nest, as an
    /// honest dealer's answers do: filed as a pair at a step before the
    /// answer to both, they put seat 5 out for the term then, and its result
    /// counts for nothing. Come between the same two steps as the answer to
    /// both, they leave no pair, and nobody is out: the queue keeps the
    /// answer that covers them ([`Service::keep_early`]). Answers that do
    /// nest, to seat 3, to seats 3, 7 and 9, and to seats 3 and 7, once
    /// seats 3, 7 and 9 complain, take the key in all six orders between
    /// two steps too: the queue keeps the fullest, which answers every
    /// complaint. Last, seats 3 and 7 complain, the answer to seat 3 is
    /// filed at a step, and answers to seat 9, to seats 3 and 7, and to
    /// seat 7 come between the next two: in all six orders the answer to 3
    /// and 7 is filed with the one to 9 beside it, a pair, so seat 5 is out
    /// and the key is taken. The answer to seat 7, which an answer in the
    /// queue covers, takes no place there, so it never pushes the one to 9
    /// out of the queue's second place.
    #[test]
    fn a_dealers_answers_take_the_key_in_any_order() {
        let play_sets = |complainers: &[Seat], sets: &[&[Seat]], steps: &[&[usize]]| {
            let mut played = Played::play(&[], Sends::Honest, Sends::Honest);
            for complainer in complainers {
                played.complain(*complainer, &[5]);
            }
            let answers: Vec<Vec<u8>> = sets.iter().map(|s| played.honest_answer(5, s)).collect();
            for (step, ms) in steps.iter().zip([33_000, 34_000, 35_000]) {
                for i in *step {
                    played.send_theirs(0, Kind::Answer, 5, answers[*i].clone());
                }
                played.step(ms);
            }
            for (s, body) in played.their_results() {
                played.send_theirs(0, Kind::Result, s, body);
            }
            played.step(36_000);
            played.agree_second_list(62_000);
            (played.logged("key created at attempt 0"), played.service.out_for_term.contains(&5))
        };
        let apart: [&[Seat]; 3] = [&[3], &[7], &[3, 7]];
        let nesting: [&[Seat]; 3] = [&[3], &[3, 7, 9], &[3, 7]];
        let play = |steps: &[&[usize]]| play_sets(&[3, 7], &apart, steps);
        let orders = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
        let got: Vec<(bool, bool)> = orders.iter().map(|o| play(&[&[o[0]], &[o[1]], &[o[2]]])).collect();
        let want: Vec<(bool, bool)> = orders.iter().map(|o| (true, o[2] == 2)).collect();
        assert_eq!(got, want, "the key taken, and seat 5 out, by order");
        assert_eq!(play(&[&[0], &[1, 2]]), (true, false));
        assert_eq!(play(&[&[1], &[0, 2]]), (true, false));
        let in_one = |complainers: &[Seat], sets: [&[Seat]; 3]| {
            orders.iter().map(|o| play_sets(complainers, &sets, &[&o[..]])).collect::<Vec<_>>()
        };
        let one_step = [in_one(&[3, 7], apart), in_one(&[3, 7, 9], nesting)];
        assert_eq!(
            one_step,
            [[(true, false); 6]; 2],
            "the key taken, and seat 5 out, all three in one step, by order: not nesting, then nesting"
        );
        let beside: Vec<(bool, bool)> = orders
            .iter()
            .map(|o| play_sets(&[3, 7], &[&[3], &[9], &[3, 7], &[7]], &[&[0], &o.map(|i| i + 1)]))
            .collect();
        assert_eq!(beside, [(true, true); 6], "the key taken, and seat 5 out, the answer to 3 filed first, by order");
    }

    /// A signed answer that doesn't parse puts its dealer out for the term
    /// at once: it is proof, not silence. One that parses but leaves the
    /// complainer out is no proof, as the complaint may not have reached the
    /// dealer: the complaint stays open, and the dealer is silent at the
    /// wait's end.
    #[test]
    fn a_malformed_answer_puts_its_dealer_out() {
        let mut played = Played::play(&[], Sends::Honest, Sends::Honest);
        played.complain(3, &[5]);
        played.send_theirs(0, Kind::Answer, 5, vec![0xff; 3]);
        played.step(33_000);
        let out = "attempt 0 ends: no answer, or an answer that does not fit; silent [], out for the term [5]";
        assert!(played.logged(out), "{:?}", played.logs);
        assert_eq!(played.service.out_for_term, BTreeSet::from([5]));

        let mut played = Played::play(&[], Sends::Honest, Sends::Honest);
        played.complain(3, &[5]);
        let leaves_out = played.honest_answer(5, &[4]);
        played.send_theirs(0, Kind::Answer, 5, leaves_out);
        played.step(33_000);
        assert!(!played.logged("attempt 0 ends"), "{:?}", played.logs);
        played.step(62_000);
        let silent = "attempt 0 ends: no answer, or an answer that does not fit; silent [5], out for the term []";
        assert!(played.logged(silent), "{:?}", played.logs);
        assert!(played.service.out_for_term.is_empty());
    }

    /// Seat 5's answer to seat 3's complaint, weighed with no round 1 of
    /// seat 5 at hand, leaves the complaint open, whether its piece fits
    /// or not: a message missing here is no proof against the dealer.
    /// With seat 5's round 1 the fitting piece fits and the other is
    /// proof.
    #[test]
    fn an_answer_with_no_round_1_of_its_dealer_here_proves_nothing() {
        let played = Played::play(&[], Sends::Honest, Sends::Honest);
        let r1 = played.service.bodies(0, Kind::Round1);
        assert!(r1.contains_key(&5), "{:?}", played.logs);
        let fits = BTreeMap::from([(5, played.honest_answer(5, &[3]))]);
        let wrong = BTreeMap::from([(5, played.wrong_answer(5, 3, 4))]);
        assert!(matches!(answered(&fits, &BTreeMap::new(), 3, 5), Answered::Open));
        assert!(matches!(answered(&wrong, &BTreeMap::new(), 3, 5), Answered::Open));
        assert!(matches!(answered(&fits, &r1, 3, 5), Answered::Fits(_)));
        assert!(matches!(answered(&wrong, &r1, 3, 5), Answered::Bad));
    }

    /// A runner with no seat, once it has the key, proposes the request it
    /// is given and keeps the round, with no seat to commit for: no
    /// commitment goes out.
    #[test]
    fn a_runner_with_no_seat_proposes_once_it_has_the_key() {
        let mut played = Played::play(&[], Sends::Honest, Sends::Honest);
        played.agree_second_list(62_000);
        played.send_results(63_000);
        assert!(played.service.group_key().is_some(), "{:?}", played.logs);
        played.service.request("first".into(), a_transaction());
        played.step(64_000);
        assert!(played.logged("request first: proposed in round 0"), "{:?}", played.logs);
        assert_eq!(played.proposed.len(), 1);
        assert_eq!((played.proposed[0].session.attempt, &played.proposed[0].tx), (0, &a_transaction()));
        assert!(played.service.rounds.contains_key(&0), "{:?}", played.logs);
        assert!(played.sent.is_empty(), "a commitment went out: {:?}", played.logs);
    }

    /// The node hands the service none of its own messages back, as the
    /// topic delivers none. A member with 14 seats still takes the key: the
    /// service files its own round 1s, round 2s and results as it files the
    /// other validator's.
    #[test]
    fn a_member_takes_the_key_with_none_of_its_messages_handed_back() {
        let mine: Vec<Seat> = (0..16).filter(|s| *s != 5 && *s != 6).collect();
        let mut played = Played::play_with(&mine, Sends::Honest, Sends::Honest, false);
        assert!(played.logged("round 2: 16 of 16 messages in"), "{:?}", played.logs);
        played.agree_second_list(62_000);
        let agreed = played.send_results(63_000);
        assert!(played.logged("key created at attempt 0"), "{:?}", played.logs);
        assert_eq!(played.service.group_key(), Some(agreed));
        assert_eq!(played.service.shares().len(), 14);
    }

    /// A service whose node holds all 16 seats of a table fixed at slot
    /// 24,000, where the draw's first attempt starts, the wait 30 s, on a
    /// one-slot schedule, nothing handed back. Its network is its table's,
    /// [1; 32], set here, so a test can build its chain on it ([`chain_for`])
    /// before its first step. Its roster keys sign one constant partial and
    /// take the draw's records the tests land ([`Endorsed`]). Its own
    /// record passes its check if `checks`.
    fn sole_holder(checks: bool) -> Service {
        sole_holder_with(checks, Round1s { saved: Vec::new(), save: Box::new(|_| Ok(())) })
    }

    /// [`sole_holder`], with the round 1s it read back and how it saves them.
    fn sole_holder_with(checks: bool, round1s: Round1s) -> Service {
        let own = [7u8; 32];
        let mut service = sole_holder_new(checks, round1s).unwrap();
        service.network_id = Some([1; 32]);
        service.set_chain_clock(Box::new(SlotsOn(1)));
        service.set_roster_bls(Box::new(Endorsed));
        service.slot = slot_at(0);
        service.table = Some(Table {
            input: DrawInput { network_id: [1; 32], champion_id: [2; 32], term: 1, roster_day: 1, mix: [3; 32] },
            holders: vec![own; 16],
            hash: [4; 32],
            bls: [(own, [1u8; 48])].into(),
            fixed: slot_at(0),
            start_ms: 0,
            start_slot: slot_at(0),
        });
        service
    }

    /// The service of [`sole_holder_with`], before its table.
    fn sole_holder_new(checks: bool, round1s: Round1s) -> Result<Service, Error> {
        let cfg = Committee {
            champion_id: [2; 32],
            term: 1,
            seats: 16,
            threshold: 11,
            epoch: 1,
            runner: [9; 32],
            ops: Vec::new(),
            wait_ms: 30_000,
            max_per_hour: 10,
        };
        Service::new(
            cfg,
            vec![[7u8; 32]],
            ServiceKeys::generate(&mut rand_core::OsRng),
            Box::new(|_, _, _, _| Some([5; 96])),
            Box::new(move |_, _, _| checks),
            Box::new(|_, _| Ok(())),
            round1s,
        )
    }

    /// Records of one holder with a key that is no usable point, three
    /// different ones, each coming three times, are refused and said once
    /// for the key id: the lines waiting for the next step hold one for
    /// the holder. Another holder's gets its own line, and a usable record
    /// of the first is then checked.
    #[test]
    fn a_record_with_an_unusable_key_is_said_once_per_key_id() {
        let mut service = sole_holder(true);
        let (other, third) = ([9u8; 32], [8u8; 32]);
        if let Some(t) = service.table.as_mut() {
            t.holders[5] = other;
            t.holders[6] = third;
            t.bls.insert(other, [2; 48]);
            t.bls.insert(third, [3; 48]);
        }
        let good_msg = MessageKey::generate(&mut rand_core::OsRng).public();
        let good_enc = EncKey::generate(&mut rand_core::OsRng).public();
        let record =
            |key_id, message_key, enc_key| Record { network_id: [1; 32], key_id, message_key, enc_key, sig: [5; 96] };
        for _ in 0..3 {
            for (message_key, enc_key) in [(good_msg, [0; 32]), (good_msg, [0xff; 32]), ([0; 32], good_enc)] {
                service.on_message(&record(other, message_key, enc_key).encode());
            }
        }
        service.on_message(&record(third, good_msg, [0; 32]).encode());
        let unusable = |key_id: &B32| {
            let line = format!("record of validator key {} refused: a key in it is no usable point", hex(key_id));
            service.to_say.iter().filter(|l| l.contains(&line)).count()
        };
        assert_eq!(unusable(&other), 1, "{:?}", service.to_say);
        assert_eq!(unusable(&third), 1, "{:?}", service.to_say);
        assert!(!service.records.contains_key(&other));
        service.on_message(&record(other, good_msg, good_enc).encode());
        assert!(service.records.contains_key(&other));
    }

    /// A node whose own record fails its check files none of its own
    /// messages, as that record never checks, and says so once. Its seats
    /// still start each attempt, as its own seats are always live. Its
    /// own round 1s never count as in here, so no first list holds: the
    /// draw's records end attempt 0 at its first step's end, slot 25,020,
    /// with no first list's record, and run attempt 1 from the next slot.
    /// The node starts it at the step at 541,000.
    #[test]
    fn a_node_whose_record_fails_files_none_of_its_own_messages() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let mut service = sole_holder(false);
        let mut chain = chain_for(&service, 0, slot_at(0), SlotsOn(1));
        let mut rng = ChaCha20Rng::seed_from_u64(12);
        let mut logs = Vec::new();
        for now_ms in [30_000, 31_000, 61_000, 62_000, 541_000] {
            logs.extend(step_on_chain(&mut service, &mut chain, now_ms, &mut rng).log);
        }
        let said = logs.iter().filter(|l| l.contains("own messages not filed")).count();
        assert_eq!(said, 1, "{logs:?}");
        assert!(logs.iter().any(|l| l.contains("key creation attempt 1: 16 participants")), "{logs:?}");
        assert!(service.early.is_empty(), "{} kept", service.early.len());
        assert!(service.inboxes.is_empty(), "{:?}", service.inboxes.keys());
    }

    /// A node's own record goes the way it does on a running node, with
    /// nothing handed back: sent at the first step, checked at the next,
    /// before attempt 0 starts. Its own messages are filed from then on,
    /// and the node, holding every seat, deals under its own first list's
    /// record and takes the key alone, with its own second list, from a
    /// wait after round 2 is in.
    #[test]
    fn a_node_checks_the_record_it_sent_and_files_its_own_messages() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let mut service = sole_holder(true);
        let mut chain = chain_for(&service, 0, slot_at(0), SlotsOn(1));
        let mut rng = ChaCha20Rng::seed_from_u64(13);
        let mut logs = Vec::new();
        let steps = [1_000, 30_000, 31_000, 32_000, 33_000, 34_000, 35_000, 64_000, 65_000, 66_000, 67_000, 68_000];
        for now_ms in steps.into_iter().chain([69_000, 70_000, 71_000]) {
            logs.extend(step_on_chain(&mut service, &mut chain, now_ms, &mut rng).log);
        }
        let checked = format!("record of validator key {} checked", hex(&[7u8; 32]));
        assert!(logs.contains(&checked), "{logs:?}");
        assert!(!logs.iter().any(|l| l.contains("own messages not filed")), "{logs:?}");
        assert!(logs.iter().any(|l| l == "round 1: 16 of 16 messages in; round 2 sent"), "{logs:?}");
        assert!(logs.iter().any(|l| l.starts_with("round 2: 16 of 16 messages in")), "{logs:?}");
        assert!(logs.iter().any(|l| l.starts_with("key created at attempt 0")), "{logs:?}");
        assert_eq!(service.shares().len(), 16);
    }

    /// The gate's view goes out at the first step, with the table, and
    /// again at the step a record is checked, holding its message key; a
    /// step that changed none of it gives none.
    #[test]
    fn the_gate_s_view_goes_out_when_it_changes() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let mut service = sole_holder(true);
        let mut rng = ChaCha20Rng::seed_from_u64(14);
        let first = service.step(&reading_at(1_000), &mut rng).gate.expect("the first step's view");
        assert_eq!(first.network_id, [1; 32]);
        assert_eq!(first.committees[&([2; 32], 1)].holders, vec![[7u8; 32]; 16]);
        assert!(first.keys.is_empty());
        let checked = service.step(&reading_at(30_000), &mut rng).gate.expect("the view with the record");
        assert_eq!(checked.keys.get(&[7; 32]), Some(&service.records[&[7; 32]].message_key));
        assert_eq!(checked.digests.get(&[7; 32]), Some(&service.records[&[7; 32]].signed_digest()));
        assert_eq!(service.step(&reading_at(31_000), &mut rng).gate, None);
        assert_eq!(service.gate_view(), Some(checked));
    }

    /// Round 1s whose save fails are not sent, and the attempt runs with no
    /// own seat. The node read back round 1s of attempt 2, so it starts at
    /// attempt 3, which the draw's records run from slot 24,000. Saving
    /// attempt 3's round 1s fails, and so does saving attempt 4's once the
    /// records end attempt 3 at its first step's end, no first list's
    /// record having come, and start attempt 4 a slot later. What is on
    /// disk stays attempt 2's, so the mark doesn't move: started again, the
    /// node starts at attempt 3, whose round 1s never went out. The slot
    /// moves with the node's clock, so the wait index moves on at 31 s, and
    /// no round 1 goes out then either.
    #[test]
    fn round_1s_not_saved_are_not_sent_and_the_mark_stays() {
        use std::sync::{Arc, Mutex};

        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let key = MessageKey::generate(&mut rand_core::OsRng);
        let on_disk: Vec<Envelope> =
            (0..16).map(|s| Envelope::new(round_session(2), Kind::Round1, s, vec![7; 8], &key).unwrap()).collect();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let failing = Arc::clone(&asked);
        let save: SaveRound1s = Box::new(move |round1s| {
            failing.lock().unwrap().push(round1s[0].session.attempt);
            Err(Error::Io("no space left on the device".into()))
        });
        let mut service = sole_holder_with(true, Round1s { saved: on_disk.clone(), save });
        records_run(&mut service, 3, slot_at(0));
        let mut chain = chain_for(&service, 3, slot_at(0), SlotsOn(1));
        let mut rng = ChaCha20Rng::seed_from_u64(15);
        let (mut logs, mut sent) = (Vec::new(), Vec::new());
        let mut step = |service: &mut Service, now_ms: u64| {
            let out = step_on_chain(service, &mut chain, now_ms, &mut rng);
            logs.extend(out.log);
            sent.extend(out.publish.iter().filter_map(|m| Envelope::decode(m).ok()));
        };
        step(&mut service, 1_000);
        step(&mut service, 2_000);
        let c = service.creation.as_ref().expect("attempt 3 runs");
        assert_eq!((c.params.session.attempt, c.params.participants.len(), c.seats.len()), (3, 16, 0));
        step(&mut service, 31_000);
        step(&mut service, 32_000);
        let running = service.creation.as_ref().map(|c| c.params.session.attempt);
        assert_eq!(running, Some(3), "attempt 3 ended at round 1's wait");
        step(&mut service, 512_000);
        assert!(logs.iter().any(|l| l.starts_with("key creation attempt 3: 16 participants")), "{logs:?}");
        assert!(logs.iter().any(|l| l.starts_with("round 1s of attempt 3 not saved, so not sent")), "{logs:?}");
        let ends = "key creation attempt 3 ended at slot 25020: no first list's record before its first step's end";
        assert!(logs.iter().any(|l| l.starts_with(ends)), "{logs:?}");
        assert!(logs.iter().any(|l| l.starts_with("round 1s of attempt 4 not saved, so not sent")), "{logs:?}");
        assert_eq!(*asked.lock().unwrap(), [3, 4]);
        assert!(sent.iter().all(|e| e.kind != Kind::Round1), "{sent:?}");
        assert!(service.creation.as_ref().is_some_and(|c| c.params.session.attempt == 4 && c.seats.is_empty()));
        let again = sole_holder_with(true, Round1s { saved: on_disk, save: Box::new(|_| Ok(())) });
        assert_eq!(again.next_attempt, 3);
    }

    /// Round 1s saved for the last attempt there is leave none to start
    /// after them, so the service doesn't start: started, it would run that
    /// attempt again. Round 1s saved for the attempt before it start a
    /// service that never starts the last one, though the draw's records
    /// run it, which would leave it no next attempt either: it says so once
    /// and starts nothing.
    #[test]
    fn no_attempt_runs_at_the_top_of_the_attempt_numbers() {
        use std::sync::{Arc, Mutex};

        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let key = MessageKey::generate(&mut rand_core::OsRng);
        let saved = |attempt: u32| -> Vec<Envelope> {
            let envelope = |s| Envelope::new(round_session(attempt), Kind::Round1, s, vec![7; 8], &key).unwrap();
            (0..16).map(envelope).collect()
        };
        let top = sole_holder_new(true, Round1s { saved: saved(u32::MAX), save: Box::new(|_| Ok(())) });
        assert_eq!(top.err(), Some(Error::Params("round 1s saved for the last attempt there is")));

        let asked = Arc::new(Mutex::new(Vec::new()));
        let saving = Arc::clone(&asked);
        let save: SaveRound1s = Box::new(move |round1s| {
            saving.lock().unwrap().push(round1s[0].session.attempt);
            Ok(())
        });
        let mut service = sole_holder_with(true, Round1s { saved: saved(u32::MAX - 1), save });
        records_run(&mut service, u32::MAX, slot_at(0));
        assert_eq!(service.next_attempt, u32::MAX);
        let mut rng = ChaCha20Rng::seed_from_u64(16);
        let mut logs = Vec::new();
        for now_ms in [1_000, 2_000, 31_000] {
            logs.extend(service.step(&reading_at(now_ms), &mut rng).log);
        }
        assert!(asked.lock().unwrap().is_empty());
        assert!(service.creation.is_none());
        let last = format!("key creation attempt {} is the last there is: it doesn't start", u32::MAX);
        assert_eq!(logs.iter().filter(|l| **l == last).count(), 1, "{logs:?}");
    }

    /// A node started again with round 1s saved for attempt 16 starts at
    /// attempt 17, and before its first step keeps what comes against the
    /// attempts it files from then, 17 to 33: a round 1 of attempt 17 or
    /// 33 waits to be filed, and one of attempt 16, which it no longer
    /// runs, or of attempt 34 doesn't.
    #[test]
    fn a_restarted_node_keeps_what_comes_before_its_first_step_against_its_own_window() {
        let key = MessageKey::generate(&mut rand_core::OsRng);
        let round1 = |attempt: u32, seat: Seat| {
            Envelope::new(round_session(attempt), Kind::Round1, seat, vec![7; 8], &key).unwrap()
        };
        let on_disk: Vec<Envelope> = (0..16).map(|s| round1(16, s)).collect();
        let mut service = sole_holder_with(true, Round1s { saved: on_disk, save: Box::new(|_| Ok(())) });
        assert_eq!((service.next_attempt, service.filing), (17, (17, 33)));
        assert_eq!(service.filing, service.filed());
        for attempt in [16, 17, 33, 34] {
            service.on_message(&round1(attempt, 3).encode().unwrap());
        }
        let waiting: Vec<u32> = service.early.keys().map(|(_, _, attempt)| *attempt).collect();
        assert_eq!(waiting, [17, 33]);
    }

    /// A result from a seat outside the attempt counts for nothing, even a
    /// copy of the agreed one. Seat 5 is out for the term after attempt 0,
    /// and attempt 1 runs on the other 15 seats from where the draw's
    /// records start it ([`ATTEMPT_1_MS`]); seat 5's holder copies the
    /// agreed result under seat 5. With 14 of the 15 in, the node waits for
    /// the last one and takes the key with the 14 once the results' wait
    /// ends at C + 60, and starts no attempt 2. The second list's record
    /// lands in slot 25,146, at 573,000, so C is 25,147, and the wait ends
    /// at slot 25,207, at 603,500. With 11 in, the attempt ends there below
    /// the floor of 12, and attempt 2 follows.
    #[test]
    fn a_result_from_a_seat_outside_the_attempt_counts_for_nothing() {
        let fifteen: Vec<Seat> = (0..16).filter(|s| *s != 5).collect();
        let cases =
            [(14, "results 14 of 15 at the floor of 12"), (11, "11 matching results in, below the floor of 12")];
        for (sent, ends) in cases {
            let mut played = Played::play(&[], Sends::Copied, Sends::Honest);
            played.their_record_again();
            played.step(ATTEMPT_1_MS);
            assert!(played.logged("key creation attempt 1: 15 participants"), "{:?}", played.logs);
            played.play_theirs(1, &fifteen, 542_000);
            assert!(played.logged("round 2: 15 of 15 messages in"), "{:?}", played.logs);
            let results = played.their_results();
            for (s, body) in results.iter().take(sent) {
                played.send_theirs(1, Kind::Result, *s, body.clone());
            }
            played.send_theirs(1, Kind::Result, 5, results[&0].clone());
            played.step(544_000);
            assert!(!played.logged("key created"), "{:?}", played.logs);
            played.agree_second_list(573_000);
            assert!(!played.logged("key created") && !played.logged(ends), "{:?}", played.logs);
            played.step(603_000);
            assert!(!played.logged("key created") && !played.logged(ends), "{:?}", played.logs);
            played.step(603_500);
            assert!(played.logged(ends), "{:?}", played.logs);
            assert_eq!(played.service.group_key().is_some(), sent == 14);
            assert_eq!(played.logged("key creation attempt 2"), sent == 11, "{:?}", played.logs);
        }
    }

    /// A committee over what a node may hold for it, or over what its lists
    /// carry, is refused as the service is made, in words that say why. At
    /// a threshold of two thirds of the seats and one, 130 seats run and
    /// 131 are over the memory budget. 627 seats, and the most the seat
    /// table holds, are over what lists carry, which is checked first.
    #[test]
    fn a_committee_over_its_memory_or_its_lists_is_refused_at_the_start() {
        let make = |seats: u16| {
            let cfg = Committee {
                champion_id: [2; 32],
                term: 1,
                seats,
                threshold: seats * 2 / 3 + 1,
                epoch: 1,
                runner: [7; 32],
                ops: Vec::new(),
                wait_ms: 30_000,
                max_per_hour: 10,
            };
            Service::new(
                cfg,
                vec![[8; 32]],
                ServiceKeys::generate(&mut rand_core::OsRng),
                Box::new(|_, _, _, _| Some([5; 96])),
                Box::new(|_, _, _| true),
                Box::new(|_, _| Ok(())),
                Round1s { saved: Vec::new(), save: Box::new(|_| Ok(())) },
            )
            .map(|_| ())
        };
        assert_eq!(make(130), Ok(()));
        let over = make(131).unwrap_err();
        assert_eq!(over, Error::OverMemory { seats: 131, threshold: 88, held: 469_803_826 });
        let words =
            "a committee of 131 seats needing 88 can't run: a node would hold up to 469803826 bytes, over its 448 MiB";
        assert_eq!(over.to_string(), words);
        let refused = make(627).unwrap_err();
        assert_eq!(refused, Error::TooManySeats { seats: 627, most: 626 });
        assert_eq!(refused.to_string(), "a committee of 627 seats can't run: lists carry at most 626 seats");
        assert_eq!(make(crate::MAX_SEATS), Err(Error::TooManySeats { seats: crate::MAX_SEATS, most: 626 }));
    }

    /// A member holding seats 0 to 7 of a 16-seat committee whose runner,
    /// another validator, holds seats 8 to 15 and has its record in, the
    /// draw's first attempt starting at slot 24,000; and the runner's
    /// message key.
    fn signing_member() -> (Service, MessageKey) {
        let (own, runner) = ([8u8; 32], [7u8; 32]);
        let cfg = Committee {
            champion_id: [2; 32],
            term: 1,
            seats: 16,
            threshold: 11,
            epoch: 1,
            runner,
            ops: Vec::new(),
            wait_ms: 30_000,
            max_per_hour: 10,
        };
        let mut service = Service::new(
            cfg,
            vec![own],
            ServiceKeys::generate(&mut rand_core::OsRng),
            Box::new(|_, _, _, _| Some([5; 96])),
            Box::new(|_, _, _| true),
            Box::new(|_, _| Ok(())),
            Round1s { saved: Vec::new(), save: Box::new(|_| Ok(())) },
        )
        .unwrap();
        service.network_id = Some([1; 32]);
        service.set_chain_clock(Box::new(SlotsOn(96)));
        service.slot = slot_at(0);
        service.table = Some(Table {
            input: DrawInput { network_id: [1; 32], champion_id: [2; 32], term: 1, roster_day: 1, mix: [3; 32] },
            holders: (0..16).map(|s| if s < 8 { own } else { runner }).collect(),
            hash: [4; 32],
            bls: [(own, [1u8; 48]), (runner, [2u8; 48])].into(),
            fixed: slot_at(0),
            start_ms: 0,
            start_slot: slot_at(0),
        });
        let runner_msg = MessageKey::generate(&mut rand_core::OsRng);
        let enc_key = EncKey::generate(&mut rand_core::OsRng).public();
        let record =
            Record { network_id: [1; 32], key_id: runner, message_key: runner_msg.public(), enc_key, sig: [5; 96] };
        service.records.insert(runner, record);
        (service, runner_msg)
    }

    fn round_session(round: u32) -> Session {
        Session { network_id: [1; 32], champion_id: [2; 32], term: 1, attempt: round }
    }

    /// The proposal of `tx` in `session` signed with `key`, naming seat 8,
    /// the runner's lowest in [`signing_member`], to collect, and leaving
    /// no seat out.
    fn proposal(session: Session, tx: Vec<u8>, key: &MessageKey) -> Proposal {
        Proposal::new(session, 8, Vec::new(), tx, key).unwrap()
    }

    /// The slot of a step at `now_ms` in these tests: 24,000 at 0, a slot
    /// each 500 ms on. On [`SlotsOn`]'s 30,000-ms slots slot 24,000 is 200
    /// hours into the floor's schedule, past its last step, so the floor is
    /// 12 of 16 seats; a wait of 60 slots is 30 s here, and a turn 15 s.
    fn slot_at(now_ms: u64) -> u64 {
        24_000 + now_ms / 500
    }

    /// A step's reading at `now_ms`, in the slot [`slot_at`] gives.
    fn reading_at(now_ms: u64) -> Reading {
        Reading { network_id: [1; 32], now_ms, slot: slot_at(now_ms), ..Reading::default() }
    }

    /// A schedule whose next step starts `self.0` slots on, with slots of
    /// 30,000 ms from 0.
    #[derive(Clone)]
    struct SlotsOn(u64);

    impl ChainClock for SlotsOn {
        fn next(&self, slot: u64) -> u64 {
            slot.saturating_add(self.0)
        }

        fn start_ms(&self, slot: u64) -> u64 {
            slot.saturating_mul(30_000)
        }
    }

    /// A schedule of 8-slot epochs, with slots of 30,000 ms from 0, whose
    /// next step starts at the first slot of the third epoch after the
    /// slot's: 17 to 24 slots on.
    #[derive(Clone)]
    struct EightSlotEpochs;

    impl ChainClock for EightSlotEpochs {
        fn next(&self, slot: u64) -> u64 {
            (slot / 8).saturating_add(3).saturating_mul(8)
        }

        fn start_ms(&self, slot: u64) -> u64 {
            slot.saturating_mul(30_000)
        }
    }

    /// A bitmap of `len` bits, least significant bit first, bit `i` set
    /// where `on(i)`.
    fn bitmap(len: usize, on: impl Fn(usize) -> bool) -> Vec<u8> {
        let mut bits = vec![0u8; len.div_ceil(8)];
        for i in (0..len).filter(|i| on(*i)) {
            bits[i / 8] |= 1 << (i % 8);
        }
        bits
    }

    /// The chain of `service`'s draw on the slot schedule `clock`, its
    /// records running `attempt` from slot `start`, none landed yet
    /// ([`Chain`]): the draw as genesis gives it, on the node's network,
    /// from the table and committee the test fixed, which no step changes.
    fn chain_for(service: &Service, attempt: u32, start: u64, clock: impl ChainClock + 'static) -> Chain {
        let (table, cfg) = (service.table.as_ref().expect("a table"), &service.cfg);
        let draw = Draw {
            network_id: service.network_id.expect("a network id"),
            champion: cfg.champion_id,
            term: cfg.term,
            seat_table: table.hash,
            holders: table.holders.clone(),
            bls: table.bls.iter().filter(|&(k, _)| table.holders.contains(k)).map(|(k, b)| (*k, *b)).collect(),
            threshold: cfg.threshold,
            began_ms: table.start_ms,
        };
        Chain::of(draw, attempt, start, Box::new(clock))
    }

    /// A step's reading at `now_ms` for `service` on `chain`: the chain
    /// lands what is due by the slot before the step's and reads through
    /// it, and the reading has its records from the block after the last
    /// one `service` took.
    fn on_chain(service: &Service, chain: &mut Chain, now_ms: u64) -> Reading {
        let through = slot_at(now_ms).saturating_sub(1);
        chain.land(through);
        Reading { final_lists: chain.records_for(service.lists_taken, through), ..reading_at(now_ms) }
    }

    /// A step of `service` at `now_ms` on `chain` ([`on_chain`]); the chain
    /// hears every message it publishes.
    fn step_on_chain<R: RngCore + CryptoRng>(
        service: &mut Service,
        chain: &mut Chain,
        now_ms: u64,
        rng: &mut R,
    ) -> Out {
        let reading = on_chain(service, chain, now_ms);
        let out = service.step(&reading, rng);
        for m in &out.publish {
            chain.hear(m);
        }
        out
    }

    /// A message on the topic, which `chain` and `service` both hear.
    fn topic(service: &mut Service, chain: &mut Chain, m: &[u8]) {
        chain.hear(m);
        service.on_message(m);
    }

    /// A first list's record of `attempt` in turn `turn`, crafted as the
    /// chain would land it at `slot`, for a test whose messages make no
    /// such record: it names `list` by the digest of its seats
    /// ([`lists::seats_hash`]) and its seats as dealers, with the term's
    /// out-set as `played`'s chain reads it out, signed as [`Endorsed`]
    /// takes it. Its endorsers are every holder, as crafted input: they
    /// need not have endorsed.
    fn landed_first(played: &Played, attempt: u32, turn: u32, list: &lists::List, slot: u64) -> lists::ListRecord {
        let timeline = played.chain.timeline();
        let (draw, keys, out_set) = (timeline.draw(), timeline.keys(), timeline.out_set());
        let n = draw.holders.len();
        let body = ListBody {
            champion: draw.champion,
            term: u32::try_from(draw.term).unwrap(),
            seat_table: draw.seat_table,
            attempt,
            step: Step::First,
            turn,
            digest: lists::seats_hash(&round_session(attempt), list, &draw.holders),
            mark: 0,
            seats: bitmap(n, |s| list.seats.keys().any(|x| usize::from(*x) == s)),
            out: bitmap(keys.len(), |j| out_set.contains(&keys[j])),
            endorsers: bitmap(keys.len(), |_| true),
            signature: [6; 96],
        };
        lists::ListRecord { slot, index: 0, body }
    }

    /// A second list's record of `attempt` in the chain's turn `turn`,
    /// crafted as the chain would land it at `slot`, for a test whose
    /// messages make no such record: it names `list` by the digest of its
    /// seats ([`lists::seats_hash`]) and its seats as dealers, with no out
    /// and no mark, signed as [`Endorsed`] takes it. Its endorsers are every
    /// holder, as crafted input: they need not have endorsed.
    fn landed_second(played: &Played, attempt: u32, turn: u32, list: &lists::List, slot: u64) -> lists::ListRecord {
        let timeline = played.chain.timeline();
        let (draw, keys) = (timeline.draw(), timeline.keys());
        let n = draw.holders.len();
        let body = ListBody {
            champion: draw.champion,
            term: u32::try_from(draw.term).unwrap(),
            seat_table: draw.seat_table,
            attempt,
            step: Step::Second,
            turn,
            digest: lists::seats_hash(&round_session(attempt), list, &draw.holders),
            mark: 0,
            seats: bitmap(n, |s| list.seats.keys().any(|x| usize::from(*x) == s)),
            out: Vec::new(),
            endorsers: bitmap(keys.len(), |_| true),
            signature: [6; 96],
        };
        lists::ListRecord { slot, index: 0, body }
    }

    /// Sets `service`'s draw records to run `attempt` from slot `start`, as
    /// once the records of the attempts before it are read, with no holder
    /// out.
    fn records_run(service: &mut Service, attempt: u32, start: u64) {
        let (table, clock) = (service.table.as_ref().unwrap(), service.chain_clock.as_deref().unwrap());
        let draw = Draw {
            network_id: [1; 32],
            champion: service.cfg.champion_id,
            term: service.cfg.term,
            seat_table: table.hash,
            holders: table.holders.clone(),
            bls: table.bls.clone(),
            threshold: service.cfg.threshold,
            began_ms: table.start_ms,
        };
        service.timeline = Some(Timeline::new(draw, attempt, start, BTreeSet::new(), clock).unwrap());
    }

    /// Roster keys that sign nothing and take nothing.
    struct NoRosterKeys;

    impl RosterBls for NoRosterKeys {
        fn sign_list(&self, _: &B32, _: &B32, _: &ListBody) -> Option<[u8; 96]> {
            None
        }

        fn aggregate(&self, _: &[[u8; 96]]) -> Option<[u8; 96]> {
            None
        }

        fn verify_counted(&self, _: &B32, _: &[[u8; 48]], _: &[u8; 96]) -> bool {
            false
        }
    }

    /// A new service, [`Service::for_tests`]'s as any other, has neither
    /// the chain's slot schedule nor the node's roster keys until the node
    /// sets each.
    #[test]
    fn the_chain_clock_and_the_roster_keys_are_unset_until_the_node_sets_them() {
        let cfg = Committee {
            champion_id: [2; 32],
            term: 1,
            seats: 16,
            threshold: 11,
            epoch: 1,
            runner: [9; 32],
            ops: Vec::new(),
            wait_ms: 30_000,
            max_per_hour: 10,
        };
        let mut service = Service::for_tests(cfg, vec![[7; 32]]).unwrap();
        assert!(!service.has_chain_clock() && !service.has_roster_bls());
        service.set_chain_clock(Box::new(SlotsOn(96)));
        assert!(service.has_chain_clock() && !service.has_roster_bls());
        service.set_roster_bls(Box::new(NoRosterKeys));
        assert!(service.has_chain_clock() && service.has_roster_bls());
    }

    /// Roster keys that sign nothing and take one aggregate, [6; 96], by
    /// both holders of [`signing_member`]'s table and no other: the
    /// runner's key, then the member's, ascending by keyId.
    struct BothHolders;

    impl RosterBls for BothHolders {
        fn sign_list(&self, _: &B32, _: &B32, _: &ListBody) -> Option<[u8; 96]> {
            None
        }

        fn aggregate(&self, _: &[[u8; 96]]) -> Option<[u8; 96]> {
            None
        }

        fn verify_counted(&self, _: &B32, keys: &[[u8; 48]], sig: &[u8; 96]) -> bool {
            keys == [[2u8; 48], [1u8; 48]] && *sig == [6u8; 96]
        }
    }

    /// Roster keys that sign one constant partial, [5; 96], whatever the
    /// key, network and body, so a partial binds nothing here, and take one
    /// aggregate, [6; 96], by the holder whose roster key is `self.0` alone:
    /// as a real aggregate one holder made verifies under that holder's
    /// key, and under no set of keys with another's in it.
    struct OneHolder([u8; 48]);

    impl RosterBls for OneHolder {
        fn sign_list(&self, _: &B32, _: &B32, _: &ListBody) -> Option<[u8; 96]> {
            Some([5; 96])
        }

        fn aggregate(&self, _: &[[u8; 96]]) -> Option<[u8; 96]> {
            None
        }

        fn verify_counted(&self, _: &B32, keys: &[[u8; 48]], sig: &[u8; 96]) -> bool {
            keys == [self.0] && *sig == [6u8; 96]
        }
    }

    /// A first list of attempt 0 of [`signing_member`]'s draw in turn 0, of
    /// every seat, with no holder out and both endorsing, signed as
    /// [`BothHolders`] takes it, its digest `digest`, first in the block at
    /// `slot`.
    fn first_list_at(slot: u64, digest: B32) -> lists::ListRecord {
        let body = ListBody {
            champion: [2; 32],
            term: 1,
            seat_table: [4; 32],
            attempt: 0,
            step: Step::First,
            turn: 0,
            digest,
            mark: 0,
            seats: vec![0xff, 0xff],
            out: vec![0],
            endorsers: vec![0x03],
            signature: [6; 96],
        };
        lists::ListRecord { slot, index: 0, body }
    }

    /// The final CHAMPION_LIST records `records`, of the blocks after
    /// `after` through the block at slot `through`.
    fn final_lists(after: Option<(u64, B32)>, through: u64, records: Vec<lists::ListRecord>) -> ListRecords {
        ListRecords { after, through: Some((through, [8; 32])), records }
    }

    /// A step takes the final CHAMPION_LIST records into the draw's
    /// timeline in finalized order and names the last block read as taken.
    /// Attempt 0 runs from A = 0, where the floor is all 16 seats: a first
    /// list of all 16 at R1 = 30 decides its first step, and round 2 starts
    /// at B = next(30) = 126. Another first list at 40, its step decided,
    /// counts for nothing, as does one at 60 in the next reading, which
    /// starts after the block taken. The step asks for no list to be sent.
    #[test]
    fn a_step_takes_the_final_list_records_in_order() {
        let (mut service, _) = signing_member();
        service.table.as_mut().unwrap().start_slot = 0;
        service.set_roster_bls(Box::new(BothHolders));
        let lists = final_lists(None, 50, vec![first_list_at(30, [5; 32]), first_list_at(40, [9; 32])]);
        let out = service.step(&Reading { final_lists: lists, ..reading_at(1_000) }, &mut rand_core::OsRng);
        assert_eq!(out.final_lists_to, Some((50, [8; 32])));
        assert!(out.lists_to_send.is_empty());
        let decided = "attempt 0's first list decided by its record at slot 30, place 0, turn 0";
        assert_eq!(out.log.iter().filter(|l| l.as_str() == decided).count(), 1, "{:?}", out.log);
        let refused = "CHAMPION_LIST records through slot 50 that count for nothing: 1 as its step is decided already";
        assert!(out.log.iter().any(|l| l.as_str() == refused), "{:?}", out.log);
        let lists = final_lists(Some((50, [8; 32])), 90, vec![first_list_at(60, [9; 32])]);
        let out = service.step(&Reading { final_lists: lists, ..reading_at(2_000) }, &mut rand_core::OsRng);
        assert_eq!(out.final_lists_to, Some((90, [8; 32])));
        let refused = "CHAMPION_LIST records through slot 90 that count for nothing: 1 as its step is decided already";
        assert!(out.log.iter().any(|l| l.as_str() == refused), "{:?}", out.log);
        let timeline = service.timeline.as_ref().unwrap();
        let first = timeline.running().map(|a| (a.number, a.first.as_ref().map(|r| (r.slot, r.body.digest)), a.round2));
        assert_eq!(first, Some((0, Some((30, [5; 32])), Some(126))));
        assert_eq!(timeline.read_below(), 91);
    }

    /// A step takes CHAMPION_LIST records only from the block after the
    /// last one it took, and a service just made only from the term's
    /// start: a reading that starts elsewhere takes none and names the same
    /// block as taken, so the node reads from there again. The wait is said
    /// once, naming where the reading starts and where it should, and again
    /// when that changes; the step that takes the records again says so.
    #[test]
    fn a_step_takes_list_records_only_from_the_block_after_the_last_taken() {
        let (mut service, _) = signing_member();
        service.table.as_mut().unwrap().start_slot = 0;
        service.set_roster_bls(Box::new(BothHolders));
        let ten = format!("after the block at slot 10 (root {})", hex(&[7; 32]));
        let twenty = format!("after the block at slot 20 (root {})", hex(&[8; 32]));
        let wait = |a: &str, b: &str| format!("CHAMPION_LIST records not taken: the reading starts {a}, not {b}");
        let from_ten = Reading { final_lists: final_lists(Some((10, [7; 32])), 20, Vec::new()), ..reading_at(500) };
        let out = service.step(&from_ten, &mut rand_core::OsRng);
        assert_eq!(out.final_lists_to, None);
        assert!(out.log.contains(&wait(&ten, "at the term's start")), "{:?}", out.log);
        let reading = Reading { final_lists: final_lists(None, 20, Vec::new()), ..reading_at(1_000) };
        let out = service.step(&reading, &mut rand_core::OsRng);
        assert_eq!(out.final_lists_to, Some((20, [8; 32])));
        let taken = "CHAMPION_LIST records taken again: the reading starts at the term's start";
        assert!(out.log.iter().any(|l| l == taken), "{:?}", out.log);
        let stale = final_lists(None, 50, vec![first_list_at(30, [5; 32])]);
        let again = Reading { final_lists: stale, ..reading_at(2_000) };
        let out = service.step(&again, &mut rand_core::OsRng);
        assert_eq!(out.final_lists_to, Some((20, [8; 32])));
        let gap = wait("at the term's start", &twenty);
        assert_eq!(out.log.iter().filter(|l| l.as_str() == gap).count(), 1, "{:?}", out.log);
        let out = service.step(&Reading { now_ms: 3_000, slot: slot_at(3_000), ..again }, &mut rand_core::OsRng);
        assert_eq!(out.final_lists_to, Some((20, [8; 32])));
        assert!(!out.log.iter().any(|l| l.as_str() == gap), "{:?}", out.log);
        let out = service.step(&Reading { now_ms: 3_500, slot: slot_at(3_500), ..from_ten }, &mut rand_core::OsRng);
        assert!(out.log.contains(&wait(&ten, &twenty)), "{:?}", out.log);
        let lists = final_lists(Some((20, [8; 32])), 50, vec![first_list_at(30, [5; 32])]);
        let out = service.step(&Reading { final_lists: lists, ..reading_at(4_000) }, &mut rand_core::OsRng);
        assert_eq!(out.final_lists_to, Some((50, [8; 32])));
        let taken = format!("CHAMPION_LIST records taken again: the reading starts {twenty}");
        assert!(out.log.contains(&taken), "{:?}", out.log);
        let first = service.timeline.as_ref().and_then(|t| t.running()).and_then(|a| a.first.as_ref()).map(|r| r.slot);
        assert_eq!(first, Some(30));
        let stale = Reading { final_lists: final_lists(None, 90, Vec::new()), ..reading_at(5_000) };
        let out = service.step(&stale, &mut rand_core::OsRng);
        assert_eq!(out.final_lists_to, Some((50, [8; 32])));
        let fifty = format!("after the block at slot 50 (root {})", hex(&[8; 32]));
        assert!(out.log.contains(&wait("at the term's start", &fifty)), "{:?}", out.log);
    }

    /// With no roster keys a step takes no CHAMPION_LIST record, as it
    /// can't check a record's aggregate, nor with no slot schedule: it names
    /// no block as taken, so the node reads from the term's start again,
    /// and says why when the wait starts and when its reason changes. Its
    /// timeline, made at the step, reads no block until a step with both
    /// takes the records and says so.
    #[test]
    fn a_step_takes_no_list_record_without_the_roster_keys() {
        let (mut service, _) = signing_member();
        let lists = final_lists(None, 50, vec![first_list_at(30, [5; 32])]);
        let reading = Reading { final_lists: lists, ..reading_at(1_000) };
        let out = service.step(&reading, &mut rand_core::OsRng);
        assert_eq!(out.final_lists_to, None);
        let line = "CHAMPION_LIST records not taken: the node's roster keys aren't set";
        assert_eq!(out.log.iter().filter(|l| l.as_str() == line).count(), 1, "{:?}", out.log);
        assert_eq!(service.timeline.as_ref().map(Timeline::read_below), Some(0));
        let out = service.step(&Reading { now_ms: 2_000, slot: slot_at(2_000), ..reading }, &mut rand_core::OsRng);
        assert_eq!(out.final_lists_to, None);
        assert!(!out.log.iter().any(|l| l.as_str() == line), "{:?}", out.log);
        service.set_roster_bls(Box::new(BothHolders));
        let clock = service.chain_clock.take();
        let lists = final_lists(None, 50, vec![first_list_at(30, [5; 32])]);
        let out = service.step(&Reading { final_lists: lists, ..reading_at(3_000) }, &mut rand_core::OsRng);
        assert_eq!(out.final_lists_to, None);
        let unset = "CHAMPION_LIST records not taken: the chain's slot schedule isn't set";
        assert!(out.log.iter().any(|l| l == unset), "{:?}", out.log);
        service.chain_clock = clock;
        let lists = final_lists(None, 50, vec![first_list_at(30, [5; 32])]);
        let out = service.step(&Reading { final_lists: lists, ..reading_at(4_000) }, &mut rand_core::OsRng);
        assert_eq!(out.final_lists_to, Some((50, [8; 32])));
        let taken = "CHAMPION_LIST records taken again: the reading starts at the term's start";
        assert!(out.log.iter().any(|l| l == taken), "{:?}", out.log);
        assert_eq!(service.timeline.as_ref().map(Timeline::read_below), Some(51));
    }

    /// The CHAMPION_LIST records that count for nothing are counted by why,
    /// and up to five a step are named by slot and place, of those refused
    /// for a reason other than their order, their attempt or a step decided
    /// already. A first list at 30 decides attempt 0's first step and one at
    /// 40 counts for nothing, its step decided. Of six lists of another
    /// champion at 41 to 46 the first five are named, and one at 44 after
    /// them comes out of order. A step later one more of another champion
    /// is named.
    #[test]
    fn records_that_count_for_nothing_are_named_up_to_five_a_step() {
        let (mut service, _) = signing_member();
        service.table.as_mut().unwrap().start_slot = 0;
        service.set_roster_bls(Box::new(BothHolders));
        let other = |slot: u64| {
            let mut record = first_list_at(slot, [9; 32]);
            record.body.champion = [3; 32];
            record
        };
        let mut records = vec![first_list_at(30, [5; 32]), first_list_at(40, [9; 32])];
        records.extend((41..47).map(&other));
        records.push(first_list_at(44, [9; 32]));
        let reading = Reading { final_lists: final_lists(None, 50, records), ..reading_at(1_000) };
        let out = service.step(&reading, &mut rand_core::OsRng);
        let draw = "it names another champion, term or seat table";
        let named = |slot: u64| format!("CHAMPION_LIST record at slot {slot}, place 0 counts for nothing: {draw}");
        let said: Vec<String> = out.log.iter().filter(|l| l.starts_with("CHAMPION_LIST record at")).cloned().collect();
        assert_eq!(said, (41..46).map(&named).collect::<Vec<String>>(), "{:?}", out.log);
        let counted = "CHAMPION_LIST records through slot 50 that count for nothing: 1 as its step is decided \
                       already, 6 as it names another champion, term or seat table, 1 as it comes out of finalized \
                       order";
        assert!(out.log.iter().any(|l| l == counted), "{:?}", out.log);
        let lists = final_lists(Some((50, [8; 32])), 90, vec![other(60)]);
        let out = service.step(&Reading { final_lists: lists, ..reading_at(2_000) }, &mut rand_core::OsRng);
        assert!(out.log.contains(&named(60)), "{:?}", out.log);
    }

    /// Check 1 counts finality in epochs, and the service reads no chain
    /// scale, so a devnet whose chain runs 120 times real time refuses at
    /// the same lag as a network at real time.
    /// With no key installed, a member past check 1 refuses with
    /// NoChampion: so finality 2 or 3 epochs behind passes check 1, and 4
    /// epochs behind, or a head 5 slots behind, is NodeBehind.
    #[test]
    fn the_finality_limit_is_three_epochs_at_any_chain_scale() {
        let request = Request {
            champion_id: [2; 32],
            act: Act::TermSwitch,
            key: [7; 32],
            proposal: [6; 32],
            proposer: [0; 32],
            proposal_sig: [0; 64],
        };
        let at = |head_lag_slots: u64, finalized_lag_epochs: u64| Reading {
            head_lag_slots,
            finalized_lag_epochs,
            ..reading_at(1_000)
        };
        let (member, _) = signing_member();
        assert_eq!(member.may_sign(&at(0, 2), &request), Err(Refusal::NoChampion), "lag 2");
        assert_eq!(member.may_sign(&at(0, 3), &request), Err(Refusal::NoChampion), "lag 3");
        assert_eq!(member.may_sign(&at(0, 4), &request), Err(Refusal::NodeBehind), "lag 4");
        assert_eq!(member.may_sign(&at(4, 2), &request), Err(Refusal::NoChampion), "head 4 behind");
        assert_eq!(member.may_sign(&at(5, 2), &request), Err(Refusal::NodeBehind), "head 5 behind");
    }

    /// The wire form, with an empty signature list, of a transaction of the
    /// test network that decodes and has a txId: an IDENTITY_CREATE, built
    /// as chain-tx's first worked example is.
    fn a_transaction() -> Vec<u8> {
        use chain_tx::ops::{code, IdentityCreate, Op};

        let header = chain_tx::TxHeader {
            rule_version: 1,
            key_type: 1,
            key_id: chain_tx::hash::address_word(&[0x11; 20]),
            not_before: 1_800_000_000_000,
            expires_at: 1_800_003_600_000,
            max_work: 60_000,
            ..chain_tx::TxHeader::default()
        };
        let mut cid = vec![0x01, 0x55, 0x12, 0x20];
        cid.extend_from_slice(&[7; 32]);
        let op =
            Op::IdentityCreate(IdentityCreate { legacy_id: [0; 16], handle: "example1".into(), profile_doc_cid: cid });
        let tx = SignedTx {
            network_id: [1; 32],
            header,
            op_type: code::IDENTITY_CREATE,
            op_version: 1,
            body: op.to_value(),
            signatures: Vec::new(),
        };
        tx.encode().unwrap()
    }

    /// The wire form, with an empty signature list, of a PROFILE_REPLACE by
    /// `champion` from its session key `key` (key type 2) under grant
    /// `grant`, its fee at most 1,000: a transaction the committee signs.
    fn a_champion_transaction(champion: B32, key: &[u8; 32], grant: B32) -> Vec<u8> {
        use chain_tx::ops::{code, Op, ProfileReplace};

        let header = chain_tx::TxHeader {
            rule_version: 1,
            principal: champion,
            key_type: 2,
            key_id: chain_tx::ids::key_id(2, key),
            auth_ref: grant,
            not_before: 1_800_000_000_000,
            expires_at: 1_800_003_600_000,
            max_fee: 1_000,
            max_work: 60_000,
            ..chain_tx::TxHeader::default()
        };
        let mut cid = vec![0x01, 0x55, 0x12, 0x20];
        cid.extend_from_slice(&[7; 32]);
        let op = Op::ProfileReplace(ProfileReplace { expected_version: 0, doc_cid: cid });
        let tx = SignedTx {
            network_id: [1; 32],
            header,
            op_type: code::PROFILE_REPLACE,
            op_version: op.version(),
            body: op.to_value(),
            signatures: Vec::new(),
        };
        tx.encode().unwrap()
    }

    /// Proposals not signed by the runner are not kept, so they can't fill
    /// the proposals kept and keep the runner's out.
    #[test]
    fn only_the_runners_proposals_are_kept() {
        let (mut member, runner) = signing_member();
        let other = MessageKey::generate(&mut rand_core::OsRng);
        for round in 0..64 {
            member.on_message(&proposal(round_session(round), vec![9; 100], &other).encode().unwrap());
        }
        assert!(member.proposals.is_empty(), "{:?}", member.proposals.keys());
        member.on_message(&proposal(round_session(64), vec![9; 100], &runner).encode().unwrap());
        assert_eq!(member.proposals.keys().copied().collect::<Vec<u32>>(), [64]);
    }

    /// A proposal that names the runner's message key as its proposer but
    /// is signed with another key is not kept, and the newest round stays
    /// put: the signature check alone stops it, where one such proposal for
    /// round u32::MAX would have every real round dropped. The runner's own
    /// proposal is kept.
    #[test]
    fn a_proposal_signed_with_another_key_is_not_kept() {
        let (mut member, runner) = signing_member();
        let other = MessageKey::generate(&mut rand_core::OsRng);
        let mut forged = proposal(round_session(u32::MAX), vec![9; 100], &other);
        forged.proposer = runner.public();
        member.on_message(&forged.encode().unwrap());
        assert!(member.proposals.is_empty(), "{:?}", member.proposals.keys());
        assert_eq!(member.newest_round, 0);
        member.on_message(&proposal(round_session(3), vec![9; 100], &runner).encode().unwrap());
        assert_eq!(member.proposals.keys().copied().collect::<Vec<u32>>(), [3]);
        assert_eq!(member.newest_round, 3);
    }

    /// A proposal of another network, though the runner's message key
    /// signed it, is not kept and moves nothing.
    #[test]
    fn a_proposal_of_another_network_is_not_kept() {
        let (mut member, runner) = signing_member();
        let session = Session { network_id: [5; 32], ..round_session(9) };
        member.on_message(&proposal(session, vec![9; 100], &runner).encode().unwrap());
        assert!(member.proposals.is_empty(), "{:?}", member.proposals.keys());
        assert_eq!(member.newest_round, 0);
    }

    /// A runner's proposal that comes before the runner's record is
    /// dropped, as the member can't check it yet; once the record is in,
    /// the runner's next proposal is kept.
    #[test]
    fn a_runner_proposal_before_its_record_is_dropped() {
        let (mut member, runner) = signing_member();
        let runner_id = member.cfg.runner;
        let record = member.records.remove(&runner_id).unwrap();
        member.on_message(&proposal(round_session(0), vec![9; 100], &runner).encode().unwrap());
        assert!(member.proposals.is_empty(), "{:?}", member.proposals.keys());
        assert_eq!(member.newest_round, 0);
        member.records.insert(runner_id, record);
        member.on_message(&proposal(round_session(1), vec![9; 100], &runner).encode().unwrap());
        assert_eq!(member.proposals.keys().copied().collect::<Vec<u32>>(), [1]);
    }

    /// A member with the key files the messages of every round the runner
    /// proposes, past 64 of them, and keeps only the last rounds' inboxes.
    #[test]
    fn a_member_files_messages_past_64_rounds() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (mut member, runner) = signing_member();
        member.key =
            Some(Key { shares: Vec::new(), group_key: [1; 32], participants: (0..16).collect(), threshold: 11 });
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        for round in 0..=70u32 {
            member.on_message(&proposal(round_session(round), vec![9; 100], &runner).encode().unwrap());
            let commit = Envelope::new(round_session(round), Kind::Commit, 8, round.to_be_bytes().to_vec(), &runner);
            member.on_message(&commit.unwrap().encode().unwrap());
            let reading = reading_at(u64::from(round) * 1_000);
            member.step(&reading, &mut rng);
        }
        assert_eq!(member.inboxes.keys().copied().collect::<Vec<u32>>(), (62..=70).collect::<Vec<u32>>());
        assert_eq!(member.bodies(70, Kind::Commit).keys().copied().collect::<Vec<Seat>>(), [8]);
    }

    /// A member with the key keeps the proposals and rounds of the last
    /// rounds only. Each proposal's transaction decodes, so each round is
    /// committed to (here refused, the member holding no share) and kept
    /// until it is 8 rounds behind the newest proposal.
    #[test]
    fn a_member_keeps_only_the_last_rounds_proposals_and_rounds() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (mut member, runner) = signing_member();
        member.key =
            Some(Key { shares: Vec::new(), group_key: [1; 32], participants: (0..16).collect(), threshold: 11 });
        let mut rng = ChaCha20Rng::seed_from_u64(8);
        let tx = a_transaction();
        for round in 0..=70u32 {
            member.on_message(&proposal(round_session(round), tx.clone(), &runner).encode().unwrap());
            member.step(&reading_at(u64::from(round) * 1_000), &mut rng);
        }
        let last: Vec<u32> = (62..=70).collect();
        assert_eq!(member.proposals.keys().copied().collect::<Vec<u32>>(), last);
        assert_eq!(member.rounds.keys().copied().collect::<Vec<u32>>(), last);
    }

    /// A member with the key files a round's messages up to 16 rounds past
    /// the newest proposal as of its last step, and drops those further on.
    #[test]
    fn a_member_files_messages_up_to_16_rounds_past_the_newest() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (mut member, runner) = signing_member();
        member.key =
            Some(Key { shares: Vec::new(), group_key: [1; 32], participants: (0..16).collect(), threshold: 11 });
        let mut rng = ChaCha20Rng::seed_from_u64(9);
        member.on_message(&proposal(round_session(5), vec![9; 100], &runner).encode().unwrap());
        assert_eq!(member.newest_round, 5);
        member.step(&reading_at(500), &mut rng);
        for round in [21, 22] {
            let commit = Envelope::new(round_session(round), Kind::Commit, 8, vec![1], &runner).unwrap();
            member.on_message(&commit.encode().unwrap());
        }
        member.step(&reading_at(1_000), &mut rng);
        assert_eq!(member.inboxes.keys().copied().collect::<Vec<u32>>(), [21]);
    }

    /// A member with the key whose newest proposal is round 10 files rounds
    /// 2 to 26, 25 inboxes, the most it keeps. Commitments come for rounds
    /// 0 to 40, and inboxes of rounds 0 and 1 and of key creation's
    /// attempts 27 and 40 are here: those go before anything is filed, so
    /// they hold no place, and every round from 2 to 26 is filed.
    #[test]
    fn a_member_keeps_inboxes_only_for_the_rounds_it_files() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (mut member, runner) = signing_member();
        member.key =
            Some(Key { shares: Vec::new(), group_key: [1; 32], participants: (0..16).collect(), threshold: 11 });
        let mut rng = ChaCha20Rng::seed_from_u64(10);
        member.on_message(&proposal(round_session(10), vec![9; 100], &runner).encode().unwrap());
        member.step(&reading_at(500), &mut rng);
        for attempt in [0, 1, 27, 40] {
            member.inboxes.insert(attempt, Inbox::new(round_session(attempt)));
        }
        for round in 0..=40 {
            let commit = Envelope::new(round_session(round), Kind::Commit, 8, vec![1], &runner).unwrap();
            member.on_message(&commit.encode().unwrap());
        }
        member.step(&reading_at(1_000), &mut rng);
        let filed: Vec<u32> = (2..=26).collect();
        assert_eq!(member.inboxes.keys().copied().collect::<Vec<u32>>(), filed);
        assert!(member.inboxes.values().all(|i| i.count(Kind::Commit) == 1));
        assert_eq!(INBOXES_KEPT, filed.len());
    }

    /// The queue keeps messages of the attempts or rounds a node files
    /// only, and with the key no message that serves key creation alone.
    /// Waiting from seat 8: a round 1 and a list of attempt 5, and
    /// commitments of rounds 1, 2, 18, 26 and 27. Before the key, with
    /// attempts 2 to 18 filed, the round 1, the list and the commitments
    /// of 2 and 18 stay. With the key and round 10 the newest, rounds 2 to
    /// 26 filed, only the commitments of 2, 18 and 26 stay.
    #[test]
    fn the_queue_keeps_what_is_filed_and_with_the_key_no_creation_message() {
        let (mut member, runner) = signing_member();
        let waiting = [(Kind::Round1, 5), (Kind::List, 5), (Kind::Commit, 1), (Kind::Commit, 2)]
            .into_iter()
            .chain([18, 26, 27].map(|round| (Kind::Commit, round)));
        let waiting: Vec<(Kind, u32)> = waiting.collect();
        let fill = |m: &mut Service| {
            for (kind, attempt) in &waiting {
                let e = Envelope::new(round_session(*attempt), *kind, 8, vec![1], &runner).unwrap();
                m.early.insert((8, *kind, *attempt), vec![Early { e, since: 0, verified: false }]);
            }
        };
        let queued = |m: &Service| m.early.keys().map(|(_, kind, attempt)| (*kind, *attempt)).collect::<Vec<_>>();
        member.next_attempt = 2;
        fill(&mut member);
        member.prune();
        assert_eq!(queued(&member), [(Kind::Round1, 5), (Kind::Commit, 2), (Kind::Commit, 18), (Kind::List, 5)]);

        member.key =
            Some(Key { shares: Vec::new(), group_key: [1; 32], participants: (0..16).collect(), threshold: 11 });
        member.newest_round = 10;
        fill(&mut member);
        member.prune();
        assert_eq!(queued(&member), [(Kind::Commit, 2), (Kind::Commit, 18), (Kind::Commit, 26)]);
    }

    /// `member`, of [`signing_member`]'s committee, running `attempt` in
    /// round 1 from [`slot_at`] 0, every seat a participant, and filing as
    /// a step's end would, the draw's records running `attempt` from there.
    fn running(member: &mut Service, attempt: u32) {
        let params = DkgParams {
            session: round_session(attempt),
            roster_day: 1,
            seat_table: [4; 32],
            first_list: [0; 32],
            seats: 16,
            participants: (0..16).collect(),
            threshold: 11,
            floor: 12,
        };
        let holders = member.table.as_ref().unwrap().holders.clone();
        let first = first_turns(params.session, 16, 11, holders).unwrap();
        member.creation = Some(Creation {
            params,
            first,
            held: None,
            second: None,
            held_second: None,
            acted: None,
            round1s_saved: true,
            turns_index: 0,
            seats: Vec::new(),
            phase: Phase::Round1,
            phase_at: slot_at(0),
            round1_opened: slot_at(0),
            start_slot: 0,
            round1_came: BTreeMap::new(),
            round2_came: BTreeMap::new(),
            round2_opened: slot_at(0),
            complaints_opened: None,
            done: BTreeMap::new(),
            complained: BTreeMap::new(),
            answered: BTreeMap::new(),
            outcome: None,
            results_out: false,
            sent_index: 0,
        });
        member.next_attempt = attempt + 1;
        records_run(member, attempt, slot_at(0));
        member.filing = member.filed();
    }

    /// Before the key, a member files the messages of the attempt running
    /// and of the 16 after it: with attempt 3 running, attempt 2's and
    /// attempt 20's are dropped, attempt 3's and attempt 19's filed.
    #[test]
    fn before_the_key_a_member_files_the_attempt_running_and_16_after() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (mut member, runner) = signing_member();
        running(&mut member, 3);
        for attempt in [2, 3, 19, 20] {
            let e = Envelope::new(round_session(attempt), Kind::Round1, 8, vec![1], &runner).unwrap();
            member.on_message(&e.encode().unwrap());
        }
        member.step(&reading_at(1_000), &mut ChaCha20Rng::seed_from_u64(10));
        assert_eq!(member.inboxes.keys().copied().collect::<Vec<u32>>(), [3, 19]);
    }

    /// What waits outside the window a step leaves goes at that step's end,
    /// not a step later. Attempt 3 runs, the draw's records running it from
    /// slot 24,000, so attempts 3 to 19 are filed. Round 1's wait ends at
    /// the step at 31,000. No list holds: the node's 8 seats are under the
    /// threshold of 11. At the step at 496,000, in the first step's last
    /// turn, nothing ends; after it a round 1 of attempt 3 and one of
    /// attempt 4 come from seat 8, whose holder's record isn't here: both
    /// wait for it. At the step at 511,000 the records end attempt 3 at its
    /// first step's end, slot 25,020, with no first list's record, and
    /// start attempt 4 a slot later on the one-slot schedule; it waits for
    /// the floor, and attempts 4 to 20 are filed from then: the round 1 of
    /// attempt 3 is gone and that of attempt 4 still waits.
    #[test]
    fn a_step_drops_what_waits_outside_the_window_it_leaves() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (mut member, runner) = signing_member();
        let runner_id = member.cfg.runner;
        member.records.remove(&runner_id);
        member.set_chain_clock(Box::new(SlotsOn(1)));
        member.set_roster_bls(Box::new(Endorsed));
        running(&mut member, 3);
        let mut chain = chain_for(&member, 3, slot_at(0), SlotsOn(1));
        let mut rng = ChaCha20Rng::seed_from_u64(12);
        for now_ms in [31_000, 496_000] {
            let logs = step_on_chain(&mut member, &mut chain, now_ms, &mut rng).log;
            assert!(!logs.iter().any(|l| l.starts_with("key creation attempt 3 ended")), "{now_ms}: {logs:?}");
            assert_eq!(member.filing, (3, 19));
        }
        for attempt in [3, 4] {
            let e = Envelope::new(round_session(attempt), Kind::Round1, 8, vec![1], &runner).unwrap();
            member.on_message(&e.encode().unwrap());
        }
        let waiting = |m: &Service| m.early.keys().map(|(_, _, attempt)| *attempt).collect::<Vec<u32>>();
        assert_eq!(waiting(&member), [3, 4]);
        let logs = step_on_chain(&mut member, &mut chain, 511_000, &mut rng).log;
        let ended = "key creation attempt 3 ended at slot 25020: no first list's record before its first step's end";
        assert!(logs.iter().any(|l| l == ended), "{logs:?}");
        let waits = "key creation attempt 4 waits: 8 seats live, the floor is 12";
        assert!(logs.iter().any(|l| l == waits), "{logs:?}");
        assert_eq!(member.filing, (4, 20));
        assert_eq!(waiting(&member), [4]);
    }

    /// With the key, the window a member files moves only at a step's end.
    /// Round 10 is the newest at the first step, so rounds 2 to 26 are
    /// filed until the next. A proposal of round 200 and commitments of
    /// rounds 190 to 216 come between the two steps: the proposal is kept,
    /// and no commitment waits. Once the next step has taken round 200 as
    /// the newest, the same commitments of rounds 192 to 216 wait.
    #[test]
    fn a_proposal_far_ahead_moves_the_window_only_at_a_step() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (mut member, runner) = signing_member();
        member.key =
            Some(Key { shares: Vec::new(), group_key: [1; 32], participants: (0..16).collect(), threshold: 11 });
        let mut rng = ChaCha20Rng::seed_from_u64(11);
        member.on_message(&proposal(round_session(10), vec![9; 100], &runner).encode().unwrap());
        member.step(&reading_at(1_000), &mut rng);
        assert_eq!(member.filing, (2, 26));
        let commitments = |m: &mut Service| {
            for round in 190..=216 {
                let commit = Envelope::new(round_session(round), Kind::Commit, 8, vec![1], &runner).unwrap();
                m.on_message(&commit.encode().unwrap());
            }
        };
        member.on_message(&proposal(round_session(200), vec![9; 100], &runner).encode().unwrap());
        commitments(&mut member);
        assert_eq!(member.newest_round, 200);
        assert!(member.proposals.contains_key(&200));
        assert!(member.early.is_empty());
        member.step(&reading_at(2_000), &mut rng);
        assert_eq!(member.filing, (192, 216));
        commitments(&mut member);
        let waiting: Vec<u32> = member.early.keys().map(|(_, _, round)| *round).collect();
        assert_eq!(waiting, (192..=216).collect::<Vec<u32>>());
    }

    /// Before the key, the lists and endorsements of the attempt a node
    /// runs go to its first step's turns, never to the inbox. The runner's
    /// endorsements of turns 0 and 1, one a turn, and its list of turn 8,
    /// its lowest seat's turn, are kept there, and nobody is put out; its
    /// endorsement of attempt 1, which this node files but doesn't run, is
    /// dropped. Its endorsements count for nothing yet: the node holds
    /// neither list, so their partials wait unchecked
    /// ([`Turns::check_partials`]). A second endorsement of turn 0, of
    /// another list, makes the runner's count for neither list there and
    /// puts nobody out, and the attempt goes on.
    #[test]
    fn lists_and_endorsements_of_the_running_attempt_go_to_its_turns() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (mut member, runner) = signing_member();
        let mut rng = ChaCha20Rng::seed_from_u64(22);
        let endorse = |attempt: u32, turn: u32, list: B32| {
            let body = lists::Endorsement { step: Step::First, turn, list, partial: [5; 96] }.encode();
            Envelope::new(round_session(attempt), Kind::Endorse, 8, body, &runner).unwrap().encode().unwrap()
        };
        // Word from the runner before attempt 0 starts, so that its seats
        // take part.
        member.on_message(&endorse(0, 0, [1; 32]));
        member.step(&reading_at(1_000), &mut rng);
        member.step(&reading_at(30_000), &mut rng);
        let running =
            |m: &Service| m.creation.as_ref().map(|c| (c.params.session.attempt, c.params.participants.len()));
        assert_eq!(running(&member), Some((0, 16)));

        let list = lists::List {
            step: Step::First,
            turn: 8,
            start: 0,
            first: [0; 32],
            seats: [(8, [3; 32])].into(),
            records: [([7; 32], [4; 32])].into(),
        };
        let list_body = list.encode().unwrap();
        let list_msg = Envelope::new(round_session(0), Kind::List, 8, list_body.clone(), &runner).unwrap();
        let sent = [endorse(0, 0, [1; 32]), endorse(0, 1, [2; 32]), list_msg.encode().unwrap(), endorse(1, 2, [5; 32])];
        for bytes in sent {
            member.on_message(&bytes);
        }
        member.step(&reading_at(30_100), &mut rng);
        let first = &member.creation.as_ref().unwrap().first;
        assert_eq!((first.kept_seats(0, &[1; 32]), first.kept_seats(1, &[2; 32])), (8, 8));
        assert_eq!(first.endorsing_seats(0, &[1; 32]), 0);
        assert_eq!(first.envelope_of(&lists::list_hash(&round_session(0), &list_body)), Some(&list_msg));
        assert_eq!(first.kept_seats(2, &[5; 32]), 0);
        assert!(member.out_for_term.is_empty(), "{:?}", member.out_for_term);
        assert!(member.inboxes.values().all(|i| i.count(Kind::Endorse) + i.count(Kind::List) == 0));

        member.on_message(&endorse(0, 0, [6; 32]));
        let logs = member.step(&reading_at(30_200), &mut rng).log;
        assert!(member.out_for_term.is_empty(), "{:?}", member.out_for_term);
        assert!(!logs.iter().any(|l| l.contains("two versions")), "{logs:?}");
        let first = &member.creation.as_ref().unwrap().first;
        assert_eq!((first.kept_seats(0, &[1; 32]), first.kept_seats(0, &[6; 32])), (0, 0));
        assert_eq!(running(&member), Some((0, 16)));
    }

    /// Before the key, a node keeps the lists and endorsements of two
    /// attempts: the one it runs, and the next one it would start. What
    /// comes for the next before it starts is handed to it as it starts;
    /// what comes for any other attempt is dropped as it comes; and the
    /// step kept ahead goes once its attempt is no longer the next.
    #[test]
    fn lists_are_kept_for_the_running_attempt_and_the_next_only() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (mut member, runner) = signing_member();
        // The node's own record, so that attempt 0 starts at the first step.
        let (message_key, enc_key) = (member.message_key.public(), member.enc_key.public());
        let own = Record { network_id: [1; 32], key_id: [8; 32], message_key, enc_key, sig: [5; 96] };
        member.records.insert([8; 32], own);
        member.set_chain_clock(Box::new(SlotsOn(1)));
        member.set_roster_bls(Box::new(Endorsed));
        let mut chain = chain_for(&member, 0, slot_at(0), SlotsOn(1));
        let mut rng = ChaCha20Rng::seed_from_u64(23);
        let endorse = |attempt: u32, k: u32, list: B32| {
            let turn = lists::attempt_first_turn(attempt, 16) + k;
            let body = lists::Endorsement { step: Step::First, turn, list, partial: [5; 96] }.encode();
            Envelope::new(round_session(attempt), Kind::Endorse, 8, body, &runner).unwrap().encode().unwrap()
        };
        let seats_for = |t: &Turns, attempt: u32, k: u32, list: B32| {
            t.kept_seats(lists::attempt_first_turn(attempt, 16) + k, &list)
        };
        let ahead = |m: &Service| m.ahead.as_ref().map(|t| t.session().attempt);

        // Attempt 0's endorsement comes before attempt 0 starts: it is kept
        // ahead and handed to attempt 0 as it starts, in the same step.
        topic(&mut member, &mut chain, &endorse(0, 0, [1; 32]));
        step_on_chain(&mut member, &mut chain, 1_000, &mut rng);
        let c = member.creation.as_ref().unwrap();
        assert_eq!((c.params.session.attempt, seats_for(&c.first, 0, 0, [1; 32])), (0, 8));
        assert_eq!(ahead(&member), None);

        // Attempt 0 runs, and the next this node would start is 1: attempt
        // 1's endorsement is kept ahead, attempt 2's dropped.
        topic(&mut member, &mut chain, &endorse(1, 0, [2; 32]));
        topic(&mut member, &mut chain, &endorse(2, 0, [3; 32]));
        step_on_chain(&mut member, &mut chain, 2_000, &mut rng);
        assert_eq!(ahead(&member), Some(1));
        assert_eq!(seats_for(member.ahead.as_ref().unwrap(), 1, 0, [2; 32]), 8);

        // The runner's seats are silent in round 1: round 1 ends at its
        // wait, at 31,000, and no first list holds on the node's eight
        // seats. The draw's records end attempt 0 at its first step's end
        // and start attempt 1 a slot later, which waits for them, its step
        // still kept ahead.
        step_on_chain(&mut member, &mut chain, 31_000, &mut rng);
        assert_eq!(member.creation.as_ref().map(|c| c.params.session.attempt), Some(0));
        step_on_chain(&mut member, &mut chain, 511_000, &mut rng);
        assert!(member.creation.is_none());
        assert_eq!(ahead(&member), Some(1));

        // The runner is heard again: attempt 1 starts with both its
        // endorsements, the one from before and the one that woke it.
        topic(&mut member, &mut chain, &endorse(1, 1, [4; 32]));
        step_on_chain(&mut member, &mut chain, 512_000, &mut rng);
        let c = member.creation.as_ref().unwrap();
        assert_eq!(c.params.session.attempt, 1);
        assert_eq!((seats_for(&c.first, 1, 0, [2; 32]), seats_for(&c.first, 1, 1, [4; 32])), (8, 8));
        assert_eq!(ahead(&member), None);

        // A step kept for an attempt this node wouldn't start next goes at
        // the next step.
        member.ahead = member.turns_ahead(7);
        assert_eq!(ahead(&member), Some(7));
        step_on_chain(&mut member, &mut chain, 513_000, &mut rng);
        assert_eq!(ahead(&member), None);
    }

    /// Once the key exists, lists and endorsements are refused as they
    /// come, as key creation's other messages are: neither takes a place
    /// waiting to be filed, whether its holder's record is here, so that it
    /// is checked as it comes, or not, so that it would wait for the
    /// record. Seat 8's holder, the runner, has its record here; seat 0's,
    /// this node, has none. A signing message of seat 8 still takes a
    /// place.
    #[test]
    fn with_the_key_lists_and_endorsements_are_refused_as_they_come() {
        let (mut member, runner) = signing_member();
        member.key =
            Some(Key { shares: Vec::new(), group_key: [0; 32], participants: (0..16).collect(), threshold: 11 });
        let list = lists::List {
            step: Step::First,
            turn: 8,
            start: 0,
            first: [0; 32],
            seats: [(8, [3; 32])].into(),
            records: [([7; 32], [4; 32])].into(),
        };
        let endorsement = lists::Endorsement { step: Step::First, turn: 0, list: [1; 32], partial: [5; 96] };
        assert!(member.records.contains_key(&[7; 32]) && !member.records.contains_key(&[8; 32]));
        for seat in [8, 0] {
            for (kind, body) in [(Kind::List, list.encode().unwrap()), (Kind::Endorse, endorsement.encode())] {
                let e = Envelope::new(round_session(0), kind, seat, body, &runner).unwrap();
                member.on_message(&e.encode().unwrap());
            }
        }
        assert!(member.early.is_empty(), "{:?}", member.early.keys());
        let commit = Envelope::new(round_session(0), Kind::Commit, 8, vec![1], &runner).unwrap();
        member.on_message(&commit.encode().unwrap());
        assert_eq!(member.early.keys().copied().collect::<Vec<_>>(), [(8, Kind::Commit, 0)]);
    }

    /// An endorsement, its holder's partial in it, is 133 bytes: one over
    /// that is refused as it comes, and one at it waits in the queue for its
    /// holder's record, here missing.
    #[test]
    fn an_endorsement_over_133_bytes_is_refused_as_it_comes() {
        let (mut member, runner) = signing_member();
        member.records.remove(&[7; 32]);
        assert_eq!(crate::wire::body_cap(Kind::Endorse, 16, 11), 133);
        for len in [134, 133] {
            let e = Envelope::new(round_session(0), Kind::Endorse, 8, vec![1; len], &runner).unwrap();
            member.on_message(&e.encode().unwrap());
        }
        let kept: Vec<usize> = member.early[&(8, Kind::Endorse, 0)].iter().map(|k| k.e.body.len()).collect();
        assert_eq!(kept, [133]);
    }

    /// [`signing_member`] with its own record in too, so that attempt 0
    /// starts at the first step the runner is heard, and an endorsement of
    /// attempt 0's first step from the runner's seat 8.
    fn member_with_both_records() -> (Service, impl Fn(u32, B32) -> Vec<u8>) {
        let (mut member, runner) = signing_member();
        let (message_key, enc_key) = (member.message_key.public(), member.enc_key.public());
        let own = Record { network_id: [1; 32], key_id: [8; 32], message_key, enc_key, sig: [5; 96] };
        member.records.insert([8; 32], own);
        let endorse = move |turn: u32, list: B32| {
            let body = lists::Endorsement { step: Step::First, turn, list, partial: [5; 96] }.encode();
            Envelope::new(round_session(0), Kind::Endorse, 8, body, &runner).unwrap().encode().unwrap()
        };
        (member, endorse)
    }

    /// The lists and endorsements waiting in `m`'s queue, by seat, kind and
    /// attempt. The node's own round 1s wait there a step too.
    fn lists_waiting(m: &Service) -> Vec<(Seat, Kind, u32)> {
        m.early.keys().filter(|k| matches!(k.1, Kind::List | Kind::Endorse)).copied().collect()
    }

    /// A holder's endorsements of three turns that come between two steps
    /// are all kept: one whose signature holds goes to its turns as it
    /// comes, which keep one a turn and holder, not to the queue, which
    /// keeps two of a seat, kind and attempt.
    #[test]
    fn endorsements_of_three_turns_between_two_steps_are_all_kept() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (mut member, endorse) = member_with_both_records();
        let mut rng = ChaCha20Rng::seed_from_u64(24);
        member.on_message(&endorse(0, [1; 32]));
        member.step(&reading_at(1_000), &mut rng);
        assert_eq!(member.creation.as_ref().map(|c| c.params.session.attempt), Some(0));

        let sent = [(1, [2; 32]), (2, [3; 32]), (3, [4; 32])];
        for (turn, list) in sent {
            member.on_message(&endorse(turn, list));
        }
        member.step(&reading_at(2_000), &mut rng);
        let first = &member.creation.as_ref().unwrap().first;
        let seats: Vec<u32> = sent.iter().map(|(turn, list)| first.kept_seats(*turn, list)).collect();
        assert_eq!(seats, [8, 8, 8]);
        assert_eq!(lists_waiting(&member), Vec::new());
    }

    /// An endorsement whose holder's record isn't here as it comes waits in
    /// the queue, and goes to its turns at the first step that record is
    /// here: none that can be checked stays in the queue.
    #[test]
    fn an_endorsement_waits_for_its_holders_record_then_goes_to_its_turns() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (mut member, endorse) = member_with_both_records();
        let record = member.records.remove(&[7; 32]).unwrap();
        let mut rng = ChaCha20Rng::seed_from_u64(25);
        member.on_message(&endorse(0, [1; 32]));
        // The runner's record isn't here: attempt 0 waits for it, and the
        // endorsement waits in the queue.
        member.step(&reading_at(1_000), &mut rng);
        assert!(member.creation.is_none());
        assert!(member.ahead.is_none());
        assert_eq!(member.early.keys().copied().collect::<Vec<_>>(), [(8, Kind::Endorse, 0)]);

        // Its record is here: the endorsement is checked, the runner heard,
        // attempt 0 starts, and the endorsement is in its turns.
        member.records.insert([7; 32], record);
        member.step(&reading_at(2_000), &mut rng);
        assert_eq!(lists_waiting(&member), Vec::new());
        let c = member.creation.as_ref().unwrap();
        assert_eq!((c.params.session.attempt, c.first.kept_seats(0, &[1; 32])), (0, 8));
    }

    /// [`signing_member`] with its own record in and roster keys that sign
    /// one constant partial ([`Endorsed`]), and the runner's round 1s of
    /// attempt 0 for seats 8 to 15 come before its first step, at 1,000, in
    /// slot 24,002, where the draw's first attempt starts: attempt 0 starts
    /// there. The member, the runner's message key, the runner's round 1
    /// bodies, and the member's random stream.
    fn attempt_0_started() -> (Service, MessageKey, BTreeMap<Seat, Vec<u8>>, rand_chacha::ChaCha20Rng) {
        use rand_core::SeedableRng;

        let (mut member, runner) = signing_member();
        member.table.as_mut().unwrap().start_slot = slot_at(1_000);
        let (message_key, enc_key) = (member.message_key.public(), member.enc_key.public());
        let own = Record { network_id: [1; 32], key_id: [8; 32], message_key, enc_key, sig: [5; 96] };
        member.records.insert([8; 32], own);
        member.set_roster_bls(Box::new(Endorsed));
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(26);
        let all: Vec<Seat> = (0..16).collect();
        let mut theirs = BTreeMap::new();
        for s in 8..16 {
            let (_, body) = SeatDkg::start(attempt_params(0, &all), s, &mut rng).unwrap();
            let e = Envelope::new(round_session(0), Kind::Round1, s, body.clone(), &runner).unwrap();
            member.on_message(&e.encode().unwrap());
            theirs.insert(s, body);
        }
        member.step(&reading_at(1_000), &mut rng);
        assert_eq!(member.creation.as_ref().map(|c| c.params.session.attempt), Some(0));
        (member, runner, theirs, rng)
    }

    /// [`attempt_0_started`], then its step at 2,000, which files this
    /// node's round 1s: round 1's end. The member, the runner's round 1
    /// bodies, the lists it sent at 2,000, and its random stream.
    fn at_round_1s_end() -> (Service, BTreeMap<Seat, Vec<u8>>, Vec<Envelope>, rand_chacha::ChaCha20Rng) {
        let (mut member, _, theirs, mut rng) = attempt_0_started();
        let lists = lists_sent(&member.step(&reading_at(2_000), &mut rng));
        (member, theirs, lists, rng)
    }

    /// The lists in what a step sent.
    fn lists_sent(out: &Out) -> Vec<Envelope> {
        out.publish.iter().filter_map(|m| Envelope::decode(m).ok()).filter(|e| e.kind == Kind::List).collect()
    }

    /// At round 1's end the first step's turns begin, and the lister of the
    /// first, seat 0 for attempt 0, is this node's: it sends one first list.
    /// The list names every seat, each with its round 1's hash, as every
    /// round 1 came within the first half of round 1's wait and both
    /// holders' records are here; both records; turn 0; and the slot
    /// attempt 0 started in. It is in the step's turns as it goes out.
    #[test]
    fn at_round_1s_end_the_first_turns_lister_sends_its_first_list() {
        let (member, theirs, lists, _) = at_round_1s_end();
        assert_eq!(lists.iter().map(|e| e.seat).collect::<Vec<Seat>>(), [0]);
        let list = lists::List::decode(&lists[0].body, 16).unwrap();
        assert_eq!((list.step, list.turn, list.start), (Step::First, 0, 24_002));
        assert_eq!(list.seats.keys().copied().collect::<Vec<Seat>>(), (0..16).collect::<Vec<Seat>>());
        assert_eq!(list.seats[&8], Envelope::digest(&round_session(0), Kind::Round1, 8, &theirs[&8]));
        assert_eq!(list.records.keys().copied().collect::<Vec<B32>>(), [[7; 32], [8; 32]]);
        let first = &member.creation.as_ref().unwrap().first;
        assert_eq!(first.envelope_of(&lists::list_hash(&round_session(0), &lists[0].body)), Some(&lists[0]));
    }

    /// A node lists once a turn: no list at the next step in the same turn,
    /// and in the next turn, 15,000 ms on, the list of turn 1 from seat 1,
    /// its lister, as no list holds. Turn 0's list goes out again then, as
    /// the turn index moves on ([`Service::send_turns_again`]).
    #[test]
    fn a_node_lists_once_in_each_turn_its_seat_lists_in() {
        let (mut member, _, lists, mut rng) = at_round_1s_end();
        assert_eq!(lists.len(), 1);
        assert!(lists_sent(&member.step(&reading_at(3_000), &mut rng)).is_empty());
        let next = lists_sent(&member.step(&reading_at(17_000), &mut rng));
        let turns: Vec<(Seat, u32)> =
            next.iter().map(|e| (e.seat, lists::List::decode(&e.body, 16).unwrap().turn)).collect();
        assert_eq!(turns, [(1, 1), (0, 0)]);
    }

    /// A member endorses a list it weighs sound under its holder's lowest
    /// seat, seat 0, at the step after the list went out. Once the runner's
    /// endorsement under seat 8 comes too, the holders of all 16 seats
    /// endorse it, over the threshold of 11: the list holds, the node says
    /// so once, and it lists no more: a turn on, only its list of turn 0
    /// goes out again, as the turn index moves on.
    #[test]
    fn a_member_endorses_under_its_lowest_seat_and_says_when_a_list_holds() {
        let (mut member, runner, _, mut rng) = attempt_0_started();
        let lists = lists_sent(&member.step(&reading_at(2_000), &mut rng));
        let hash = lists::list_hash(&round_session(0), &lists[0].body);
        let endorsement = lists::Endorsement { step: Step::First, turn: 0, list: hash, partial: [5; 96] };
        let out = member.step(&reading_at(3_000), &mut rng);
        let endorsed: Vec<(Seat, lists::Endorsement)> = out
            .publish
            .iter()
            .filter_map(|m| Envelope::decode(m).ok())
            .filter(|e| e.kind == Kind::Endorse)
            .map(|e| (e.seat, lists::Endorsement::decode(&e.body).unwrap()))
            .collect();
        assert_eq!(endorsed, [(0, endorsement)]);
        assert_eq!(member.creation.as_ref().unwrap().held, None);

        let theirs = Envelope::new(round_session(0), Kind::Endorse, 8, endorsement.encode(), &runner).unwrap();
        member.on_message(&theirs.encode().unwrap());
        let logs = member.step(&reading_at(4_000), &mut rng).log;
        let holds = "key creation attempt 0: the first list of turn 0 holds, 16 seats on it";
        assert_eq!(logs.iter().filter(|l| l.as_str() == holds).count(), 1, "{logs:?}");
        assert_eq!(member.creation.as_ref().unwrap().held, Some((0, hash)));
        let later = member.step(&reading_at(17_000), &mut rng);
        assert_eq!(lists_sent(&later), lists);
        assert!(!later.log.iter().any(|l| l.contains("first list")), "{:?}", later.log);
    }

    /// The endorsements in what a step sent, each with its seat.
    fn endorsements_sent(out: &Out) -> Vec<(Seat, lists::Endorsement)> {
        let sent = out.publish.iter().filter_map(|m| Envelope::decode(m).ok()).filter(|e| e.kind == Kind::Endorse);
        sent.map(|e| (e.seat, lists::Endorsement::decode(&e.body).unwrap())).collect()
    }

    /// [`attempt_0_started`] with the stand-in roster keys that bind a
    /// partial to its key, digest and network
    /// ([`crate::test_bls::FakeBls`]), the member's and the runner's, and
    /// partials checked as records are, so that only a holder's own over
    /// its list's digest passes; then its step at 2,000, where it lists
    /// turn 0. The member, the runner's message key, turn 0's list as sent,
    /// and the member's random stream.
    fn bound_partials() -> (Service, MessageKey, Envelope, rand_chacha::ChaCha20Rng) {
        let (mut member, runner, _, mut rng) = attempt_0_started();
        let keys = BTreeMap::from([([8; 32], [1u8; 48]), ([7; 32], [2u8; 48])]);
        member.set_roster_bls(Box::new(crate::test_bls::FakeBls::new(keys)));
        member.check_record = Box::new(crate::test_bls::check);
        let lists = lists_sent(&member.step(&reading_at(2_000), &mut rng));
        assert_eq!(lists.len(), 1);
        (member, runner, lists[0].clone(), rng)
    }

    /// The record body of turn 0's first list `list`, as sent in
    /// [`bound_partials`], as the draw's records would give it: all 16
    /// seats, and no holder out.
    fn turn_0_body(member: &Service, list: &Envelope) -> ListBody {
        let list = lists::List::decode(&list.body, 16).unwrap();
        let holders = &member.table.as_ref().unwrap().holders;
        ListBody {
            champion: [2; 32],
            term: 1,
            seat_table: [4; 32],
            attempt: 0,
            step: Step::First,
            turn: 0,
            digest: lists::seats_hash(&round_session(0), &list, holders),
            mark: 0,
            seats: vec![0xff, 0xff],
            out: vec![0],
            endorsers: Vec::new(),
            signature: [0; 96],
        }
    }

    /// A member's endorsement carries its holder's partial: its roster
    /// key's signature over the list's record digest on the node's network
    /// ([`lists::list_digest`]), of the body the draw's records would give
    /// the list ([`turn_0_body`]). With [`bound_partials`]'s keys a partial
    /// is bound to its key, list and network: the member endorses turn 0's
    /// list under seat 0 at 3,000, with its key's partial over that digest
    /// on network [1; 32], not on another.
    #[test]
    fn a_members_partial_is_over_the_lists_digest_on_its_network() {
        let (mut member, _, list, mut rng) = bound_partials();
        let body = turn_0_body(&member, &list);
        let endorsed = endorsements_sent(&member.step(&reading_at(3_000), &mut rng));
        let partial = crate::test_bls::partial(&[1; 48], &lists::list_digest(&[1; 32], &body));
        let hash = lists::list_hash(&round_session(0), &list.body);
        assert_eq!(endorsed, [(0, lists::Endorsement { step: Step::First, turn: 0, list: hash, partial })]);
        assert_ne!(partial, crate::test_bls::partial(&[1; 48], &lists::list_digest(&[9; 32], &body)));
    }

    /// A partial that fails its check counts for nothing and puts nobody
    /// out, and the holder's next endorsement of the turn is taken
    /// ([`Turns::check_partials`]). With [`bound_partials`]'s keys the
    /// member endorses turn 0's list at 3,000; the runner's endorsement of
    /// it then comes with the member's key's partial, not its own: it is
    /// dropped as it comes, the list doesn't hold, and the attempt runs on,
    /// its first step as it was. The runner's next, with its own partial,
    /// counts, and the list holds on all 16 seats.
    #[test]
    fn a_partial_that_fails_its_check_counts_for_nothing_and_a_good_one_later_counts() {
        let (mut member, runner, list, mut rng) = bound_partials();
        let digest = lists::list_digest(&[1; 32], &turn_0_body(&member, &list));
        let hash = lists::list_hash(&round_session(0), &list.body);
        assert_eq!(endorsements_sent(&member.step(&reading_at(3_000), &mut rng)).len(), 1);
        let theirs = |partial: [u8; 96]| {
            let body = lists::Endorsement { step: Step::First, turn: 0, list: hash, partial }.encode();
            Envelope::new(round_session(0), Kind::Endorse, 8, body, &runner).unwrap().encode().unwrap()
        };
        member.on_message(&theirs(crate::test_bls::partial(&[1; 48], &digest)));
        let logs = member.step(&reading_at(4_000), &mut rng).log;
        let c = member.creation.as_ref().expect("attempt 0 runs");
        assert_eq!((c.params.session.attempt, c.first.list_in(0).is_some(), c.held), (0, true, None), "{logs:?}");
        assert_eq!((c.first.endorsing_seats(0, &hash), c.first.kept_seats(0, &hash)), (8, 8));
        assert!(member.out_for_term.is_empty() && member.silent_at.is_empty(), "{logs:?}");

        member.on_message(&theirs(crate::test_bls::partial(&[2; 48], &digest)));
        let logs = member.step(&reading_at(5_000), &mut rng).log;
        let holds = "key creation attempt 0: the first list of turn 0 holds, 16 seats on it";
        assert_eq!(logs.iter().filter(|l| l.as_str() == holds).count(), 1, "{logs:?}");
        let c = member.creation.as_ref().expect("attempt 0 runs");
        assert_eq!(c.first.endorsing_seats(0, &hash), 16);
    }

    /// Without roster keys a member signs no partial, so it endorses
    /// nothing, and says so once for the attempt, though it weighs the list
    /// again at each step ([`Turns::unendorse`]).
    #[test]
    fn without_roster_keys_a_node_endorses_nothing_and_says_so_once() {
        let (mut member, _, _, mut rng) = attempt_0_started();
        member.roster_bls = None;
        assert_eq!(lists_sent(&member.step(&reading_at(2_000), &mut rng)).len(), 1);
        let mut logs = Vec::new();
        for now_ms in [3_000, 4_000] {
            let out = member.step(&reading_at(now_ms), &mut rng);
            assert!(endorsements_sent(&out).is_empty(), "{:?}", out.log);
            logs.extend(out.log);
        }
        let line = "key creation attempt 0: an endorsement not sent: the node's roster keys are not set";
        assert_eq!(logs.iter().filter(|l| l.as_str() == line).count(), 1, "{logs:?}");
    }

    /// A draw whose term is past the chain's u32 gives no record body for a
    /// list ([`list_body`]), so a member signs no partial, endorses nothing,
    /// and says so once.
    #[test]
    fn a_term_over_u32_max_endorses_nothing() {
        let (mut member, _, _, mut rng) = attempt_0_started();
        assert_eq!(lists_sent(&member.step(&reading_at(2_000), &mut rng)).len(), 1);
        let timeline = member.timeline.as_ref().unwrap();
        let draw = Draw { term: u64::from(u32::MAX) + 1, ..timeline.draw().clone() };
        let clock = member.chain_clock.as_deref().unwrap();
        member.timeline = Some(Timeline::new(draw, 0, slot_at(1_000), BTreeSet::new(), clock).unwrap());
        let mut logs = Vec::new();
        for now_ms in [3_000, 4_000] {
            let out = member.step(&reading_at(now_ms), &mut rng);
            assert!(endorsements_sent(&out).is_empty(), "{:?}", out.log);
            logs.extend(out.log);
        }
        let line = "key creation attempt 0: an endorsement not sent: no record body can be built for its list";
        assert_eq!(logs.iter().filter(|l| l.as_str() == line).count(), 1, "{logs:?}");
    }

    /// A turn none of whose endorsements went out, as its holder's roster
    /// key signed no partial, is weighed again at a later step and endorsed
    /// then ([`Turns::unendorse`]). The member's roster keys first lack its
    /// key, so at 3,000 it endorses nothing and says why once; with its key
    /// at 4,000, it endorses turn 0's list under seat 0.
    #[test]
    fn a_turn_whose_partials_could_not_be_signed_endorses_on_a_later_step() {
        let (mut member, _, _, mut rng) = attempt_0_started();
        let keys = |key: B32, bls: [u8; 48]| Box::new(crate::test_bls::FakeBls::new(BTreeMap::from([(key, bls)])));
        member.set_roster_bls(keys([7; 32], [2; 48]));
        let lists = lists_sent(&member.step(&reading_at(2_000), &mut rng));
        let out = member.step(&reading_at(3_000), &mut rng);
        assert!(endorsements_sent(&out).is_empty(), "{:?}", out.log);
        let line = "key creation attempt 0: an endorsement not sent: its roster key signed no partial";
        assert_eq!(out.log.iter().filter(|l| l.as_str() == line).count(), 1, "{:?}", out.log);
        member.set_roster_bls(keys([8; 32], [1; 48]));
        let endorsed = endorsements_sent(&member.step(&reading_at(4_000), &mut rng));
        let hash = lists::list_hash(&round_session(0), &lists[0].body);
        assert_eq!(endorsed.iter().map(|(seat, e)| (*seat, e.turn, e.list)).collect::<Vec<_>>(), [(0, 0, hash)]);
    }

    /// Round 1 ends at 2,000 with every round 1 in, and no round 2 goes out
    /// until the first record names a list: none at 2,000, where the node
    /// lists, nor at 3,000, where it endorses its list. The runner's
    /// endorsement then comes, and the list holds at once. Its record
    /// lands in slot 24,006, the first slot the node hasn't read, so B is
    /// 24,007, the slot after on this test's one-slot schedule, where the
    /// first step to read the record is already past B; a longer schedule
    /// shows no deal before B itself:
    /// [`round_2_starts_at_b_under_the_list_the_record_names_not_the_one_held_on_gossip`].
    /// At 4,000, in slot 24,008, the node's seats deal under it. The
    /// attempt's params are the list's: its 16 seats, the digest of its
    /// seats as the first list, the floor of 12 read at the attempt's
    /// start. Each round 2 passes its check under them and fails it under
    /// the zero first list the attempt started with.
    #[test]
    fn a_member_deals_round_2_only_under_the_list_its_first_record_names() {
        let round2s = |out: &Out| -> Vec<Envelope> {
            out.publish.iter().filter_map(|m| Envelope::decode(m).ok()).filter(|e| e.kind == Kind::Round2).collect()
        };
        let (mut member, runner, _, mut rng) = attempt_0_started();
        member.set_chain_clock(Box::new(SlotsOn(1)));
        member.set_roster_bls(Box::new(Endorsed));
        let mut chain = chain_for(&member, 0, slot_at(1_000), SlotsOn(1));
        let at_2 = step_on_chain(&mut member, &mut chain, 2_000, &mut rng);
        let lists = lists_sent(&at_2);
        assert_eq!(lists.len(), 1);
        assert!(round2s(&at_2).is_empty(), "{:?}", at_2.log);
        let at_3 = step_on_chain(&mut member, &mut chain, 3_000, &mut rng);
        assert!(round2s(&at_3).is_empty(), "{:?}", at_3.log);
        assert!(member.dealt.is_none());

        let hash = lists::list_hash(&round_session(0), &lists[0].body);
        let endorsement = lists::Endorsement { step: Step::First, turn: 0, list: hash, partial: [5; 96] };
        let theirs = Envelope::new(round_session(0), Kind::Endorse, 8, endorsement.encode(), &runner).unwrap();
        topic(&mut member, &mut chain, &theirs.encode().unwrap());
        let at_4 = step_on_chain(&mut member, &mut chain, 4_000, &mut rng);
        let dealt = round2s(&at_4);
        assert_eq!(
            dealt.iter().map(|e| e.seat).collect::<Vec<Seat>>(),
            (0..8).collect::<Vec<Seat>>(),
            "{:?}",
            at_4.log
        );
        let list = lists::List::decode(&lists[0].body, 16).unwrap();
        let holders = member.table.as_ref().unwrap().holders.clone();
        let all: Vec<Seat> = (0..16).collect();
        let started = attempt_params(0, &all);
        let listed = DkgParams { first_list: lists::seats_hash(&round_session(0), &list, &holders), ..started.clone() };
        assert_ne!(listed.first_list, [0; 32]);
        assert_eq!(member.creation.as_ref().map(|c| &c.params), Some(&listed));
        assert_eq!(member.dealt.as_ref(), Some(&listed));
        for e in &dealt {
            assert!(crate::encrypt::checked(&e.session, &listed.context(), e.seat, &e.body, 16).is_ok());
            assert!(crate::encrypt::checked(&e.session, &started.context(), e.seat, &e.body, 16).is_err());
        }
        let fixes = "key creation attempt 0: the first list of turn 0 fixes 16 participants, floor 12";
        assert!(at_4.log.iter().any(|l| l == fixes), "{:?}", at_4.log);
    }

    /// Round 1s for a later attempt move no node, from however many seats:
    /// a node starts the attempt the draw's records run, and leaves it only
    /// where they end it ([`Service::begin_attempt`]). The member runs
    /// attempt 0, past round 1's end at 2,000, where its 8 seats hold no
    /// list alone and it dealt nothing. Seats 8 to 12, the runner's, or 8 to
    /// 13, send round 1s for attempt 1 that it files at 3,000, and it stays
    /// in attempt 0, putting no seat silent or out.
    #[test]
    fn round_1s_of_a_later_attempt_move_no_node() {
        use rand_core::SeedableRng;

        for end in [13, 14] {
            let (mut member, runner, _, mut rng) = attempt_0_started();
            assert_eq!(lists_sent(&member.step(&reading_at(2_000), &mut rng)).len(), 1);
            let all: Vec<Seat> = (0..16).collect();
            let mut made = rand_chacha::ChaCha20Rng::seed_from_u64(29);
            for s in 8..end {
                let (_, body) = SeatDkg::start(attempt_params(1, &all), s, &mut made).unwrap();
                let e = Envelope::new(round_session(1), Kind::Round1, s, body, &runner).unwrap();
                member.on_message(&e.encode().unwrap());
            }
            let logs = member.step(&reading_at(3_000), &mut rng).log;
            assert_eq!(member.inboxes[&1].count(Kind::Round1), usize::from(end - 8));
            let c = member.creation.as_ref().expect("an attempt runs");
            let running = (c.params.session.attempt, c.phase, c.first.held().is_none());
            assert_eq!(running, (0, Phase::Round1, true), "{logs:?}");
            assert!(!logs.iter().any(|l| l.contains("attempt 0 ends")), "{logs:?}");
            assert!(member.silent_at.is_empty() && member.out_for_term.is_empty());
        }
    }

    /// Each time the turn index moves on, the slot over a turn of 30, a
    /// node sends its lists and endorsements of the attempt again: the same
    /// signed messages under the new index. While the index stays, nothing
    /// goes out again.
    #[test]
    fn lists_and_endorsements_go_out_again_each_time_the_turn_index_moves() {
        let (mut member, _, lists, mut rng) = at_round_1s_end();
        let mut step = |now_ms: u64| -> Vec<(Envelope, u32)> {
            let out = member.step(&reading_at(now_ms), &mut rng);
            out.publish
                .iter()
                .filter_map(|m| {
                    let index = u32::from_be_bytes(m[m.len() - COUNTER_LEN..].try_into().unwrap());
                    Envelope::decode(m).ok().map(|e| (e, index))
                })
                .filter(|(e, _)| matches!(e.kind, Kind::List | Kind::Endorse))
                .collect()
        };
        // The list went out at 2,000 under index 800, slot 24,004 over 30;
        // the endorsement of it goes out at 3,000, under 800 too.
        let endorsed = step(3_000);
        assert_eq!(endorsed.iter().map(|(e, index)| (e.kind, *index)).collect::<Vec<_>>(), [(Kind::Endorse, 800)]);
        assert!(step(14_500).is_empty());
        let again = step(15_000);
        assert_eq!(again, [(lists[0].clone(), 801), (endorsed[0].0.clone(), 801)]);
        assert!(step(16_500).is_empty());
    }

    /// A node lists and endorses in an attempt only once its round 1s of
    /// it were saved before they went out: a node that starts again may run
    /// again an attempt whose save failed, and a second, different list or
    /// endorsement for a turn would put its seats out for the term. Here the
    /// node holds seat 0 and its save fails: it sends no round 1, the
    /// attempt is left unmarked, and its seat is silent. Round 1 ends at its
    /// wait, in turn 0, whose lister is the node's seat: it lists nothing.
    /// The other validator lists turn 1 without seat 0, and the node, its
    /// clock in turn 1, endorses nothing. The other validator's 15 seats
    /// hold that list, its record lands at 76,000, and the attempt goes on
    /// under it without the node's seat: they deal from 76,500, B, and
    /// round 2 is in at 77,000; the second step's
    /// turns begin a wait later, at 107,000, in turn 2. The other validator
    /// lists turn 2, and the node, its clock in turn 2, endorses nothing;
    /// at 317,000 its clock is in turn 16, whose lister is its seat, and it
    /// lists nothing. The node sends no list and no endorsement throughout.
    #[test]
    fn a_node_lists_and_endorses_only_in_an_attempt_whose_round_1s_it_saved() {
        let (mut played, theirs, round1s) = Played::unstarted(&[0], true);
        played.service.save_round1s = Box::new(|_| Err(Error::Params("the disk is full")));
        played.step(30_000);
        let not_saved = "round 1s of attempt 0 not saved, so not sent: ";
        assert!(played.logged(not_saved), "{:?}", played.logs);
        let c = played.service.creation.as_ref().expect("attempt 0 runs");
        assert_eq!((c.params.session.attempt, c.round1s_saved), (0, false));
        played.step(31_000);
        played.step(60_000);
        let c = played.service.creation.as_ref().expect("attempt 0 runs");
        assert_eq!(c.first.turn_now(slot_at(60_000)), Some(0), "round 1's wait ended in turn 0, seat 0's");

        let made = {
            let s = &played.service;
            let (table, c) = (s.table.as_ref().unwrap(), s.creation.as_ref().unwrap());
            let held = s.first_held(c);
            let facts = first_facts(&held, &s.out_for_term, c, table.start_slot);
            lists::first_list(1, &table.holders, &facts)
        };
        assert_eq!(made.seats.keys().copied().collect::<Vec<Seat>>(), (1..16).collect::<Vec<Seat>>());
        played.send_theirs(0, Kind::List, 1, made.encode().unwrap());
        played.step(75_000);
        let endorsement = lists::Endorsement {
            step: Step::First,
            turn: 1,
            list: made.hash(&round_session(0)).unwrap(),
            partial: [5; 96],
        };
        played.send_theirs(0, Kind::Endorse, 1, endorsement.encode());
        played.step(76_000);
        played.step(76_500);
        let fixes = "key creation attempt 0: the first list of turn 1 fixes 15 participants, floor 12";
        assert!(played.logged(fixes), "{:?}", played.logs);

        played.deal_theirs(theirs, round1s, 77_000);
        assert!(played.logged("round 2: 15 of 15 messages in"), "{:?}", played.logs);
        played.step(107_000);
        let second = their_second_list(&played, 2);
        assert_eq!(second.seats.keys().copied().collect::<Vec<Seat>>(), (1..16).collect::<Vec<Seat>>());
        played.send_theirs(0, Kind::List, 2, second.encode().unwrap());
        played.step(108_000);
        played.step(317_000);
        let c = played.service.creation.as_ref().expect("attempt 0 runs");
        let second = c.second.as_ref().expect("the node dealt");
        assert_eq!((second.turn_now(slot_at(108_000)), second.turn_now(slot_at(317_000))), (Some(2), Some(16)));
        assert!(second.held().is_none());
        let own: Vec<Kind> =
            played.sent.iter().map(|e| e.kind).filter(|k| matches!(k, Kind::List | Kind::Endorse)).collect();
        assert!(own.is_empty(), "{own:?}: {:?}", played.logs);
    }

    /// No attempt of a draw starts before the slot its first attempt starts
    /// at, so a member refuses a first list that starts before it and says
    /// so once. Here the list starts at slot 24,002 and the draw's first
    /// attempt a slot later.
    #[test]
    fn a_member_refuses_a_first_list_that_starts_before_the_draws_first_attempt() {
        let (mut member, _, lists, mut rng) = at_round_1s_end();
        assert_eq!(lists.len(), 1);
        member.table.as_mut().unwrap().start_slot = 24_003;
        let out = member.step(&reading_at(3_000), &mut rng);
        assert!(out.publish.iter().filter_map(|m| Envelope::decode(m).ok()).all(|e| e.kind != Kind::Endorse));
        let refused = "key creation attempt 0: the first list of turn 0 not endorsed: its start is before the draw's \
                       first attempt";
        assert_eq!(out.log.iter().filter(|l| l.as_str() == refused).count(), 1, "{:?}", out.log);
        let later = member.step(&reading_at(4_000), &mut rng);
        assert!(!later.log.iter().any(|l| l.contains("not endorsed")), "{:?}", later.log);
    }

    /// [`at_round_1s_end`]: the node listed turn 0 at 2,000 with the start
    /// it read, slot 24,002. Its attempt's start is then set `earlier` slots
    /// before that, as a member's that read its start that many slots before
    /// the lister did, and it weighs the list at 3,000. Whether it endorsed
    /// the list under seat 0, and what it logged.
    fn weighed(earlier: u64) -> (bool, Vec<String>) {
        let (mut member, _, lists, mut rng) = at_round_1s_end();
        assert_eq!(lists.len(), 1);
        let list = lists::List::decode(&lists[0].body, 16).unwrap();
        assert_eq!((list.turn, list.start), (0, 24_002));
        member.creation.as_mut().unwrap().start_slot = 24_002 - earlier;
        let out = member.step(&reading_at(3_000), &mut rng);
        let hash = lists::list_hash(&round_session(0), &lists[0].body);
        let endorsement = lists::Endorsement { step: Step::First, turn: 0, list: hash, partial: [5; 96] };
        let endorsed: Vec<(Seat, lists::Endorsement)> = out
            .publish
            .iter()
            .filter_map(|m| Envelope::decode(m).ok())
            .filter(|e| e.kind == Kind::Endorse)
            .map(|e| (e.seat, lists::Endorsement::decode(&e.body).unwrap()))
            .collect();
        (endorsed == [(0, endorsement)], out.log)
    }

    /// A member weighs its own listed list by its start in slots, on every
    /// network: a list that starts a slot or two after the member's start,
    /// or the slack's 10 slots after it, is endorsed. One a slot past the
    /// slack is refused, and the node says so once.
    #[test]
    fn a_member_endorses_a_list_up_to_the_slack_later_and_refuses_one_a_slot_past_it() {
        let slack = lists::start_slack(schedule::WAIT_SLOTS);
        assert_eq!(slack, 10);
        for earlier in [1, 2, slack] {
            let (endorsed, logs) = weighed(earlier);
            assert!(endorsed, "{earlier}: {logs:?}");
            assert!(!logs.iter().any(|l| l.contains("not endorsed")), "{earlier}: {logs:?}");
        }
        let (endorsed, logs) = weighed(slack + 1);
        assert!(!endorsed, "{logs:?}");
        let refused =
            "key creation attempt 0: the first list of turn 0 not endorsed: its start is far from this node's";
        assert_eq!(logs.iter().filter(|l| l.as_str() == refused).count(), 1, "{logs:?}");
    }

    /// No attempt of a draw starts before the slot its first attempt starts
    /// at, [`DrawFacts::start_slot`]: a node whose holders' records are in
    /// and whose clock is a slot short of it starts none, and says so once.
    /// In that slot attempt 0 starts.
    #[test]
    fn attempt_0_waits_for_the_slot_the_draws_first_attempt_starts_at() {
        use rand_core::SeedableRng;

        let (mut member, _) = signing_member();
        let (message_key, enc_key) = (member.message_key.public(), member.enc_key.public());
        let own = Record { network_id: [1; 32], key_id: [8; 32], message_key, enc_key, sig: [5; 96] };
        member.records.insert([8; 32], own);
        member.heard_at.insert([7; 32], slot_at(0));
        member.table.as_mut().unwrap().start_slot = 24_005;
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(26);
        let mut logs = member.step(&reading_at(1_000), &mut rng).log;
        logs.extend(member.step(&reading_at(2_000), &mut rng).log);
        let waits = "no attempt starts before slot 24005, where the draw's first attempt starts";
        assert_eq!(logs.iter().filter(|l| l.as_str() == waits).count(), 1, "{logs:?}");
        assert!(member.creation.is_none(), "{logs:?}");
        member.step(&reading_at(2_500), &mut rng);
        let started = member.creation.as_ref().map(|c| (c.params.session.attempt, c.start_slot));
        assert_eq!(started, Some((0, 24_005)));
    }

    /// With no slot schedule there is no floor, and no attempt starts: the
    /// node says so once.
    #[test]
    fn with_no_slot_schedule_no_attempt_starts() {
        use rand_core::SeedableRng;

        let (mut member, _) = signing_member();
        member.chain_clock = None;
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(26);
        let mut logs = member.step(&reading_at(60_000), &mut rng).log;
        logs.extend(member.step(&reading_at(61_000), &mut rng).log);
        let none = "no floor at slot 24120: no slot schedule, or no time for the slot; no attempt starts";
        assert_eq!(logs.iter().filter(|l| l.as_str() == none).count(), 1, "{logs:?}");
        assert!(member.creation.is_none(), "{logs:?}");
    }

    /// A schedule as [`SlotsOn`]`(1)` that gives slot `self.0` no time.
    #[derive(Clone)]
    struct NoTimeAt(u64);

    impl ChainClock for NoTimeAt {
        fn next(&self, slot: u64) -> u64 {
            slot.saturating_add(1)
        }

        fn start_ms(&self, slot: u64) -> u64 {
            if slot == self.0 {
                return u64::MAX;
            }
            slot.saturating_mul(30_000)
        }
    }

    /// An attempt the records give no floor at its start doesn't start,
    /// and the node says so once: attempt 0 starts at slot 24,005, which
    /// the schedule gives no time, while the node's clock is in the slots
    /// after it, which have one, so the node reads a floor there but none
    /// at the attempt's start.
    #[test]
    fn an_attempt_with_no_floor_at_its_start_does_not_start() {
        use rand_core::SeedableRng;

        let (mut member, _) = signing_member();
        let (message_key, enc_key) = (member.message_key.public(), member.enc_key.public());
        let own = Record { network_id: [1; 32], key_id: [8; 32], message_key, enc_key, sig: [5; 96] };
        member.records.insert([8; 32], own);
        member.heard_at.insert([7; 32], slot_at(0));
        member.table.as_mut().unwrap().start_slot = 24_005;
        member.set_chain_clock(Box::new(NoTimeAt(24_005)));
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(26);
        let mut logs = member.step(&reading_at(3_000), &mut rng).log;
        logs.extend(member.step(&reading_at(3_500), &mut rng).log);
        let none = "no floor in force at attempt 0's start, slot 24005: it doesn't start; said once";
        assert_eq!(logs.iter().filter(|l| l.as_str() == none).count(), 1, "{logs:?}");
        assert!(member.creation.is_none(), "{logs:?}");
    }

    /// A first record of `attempt` of [`signing_member`]'s draw at `slot`,
    /// in the attempt's first turn, naming no dealer and no holder out,
    /// both holders endorsing, signed as [`Endorsed`] takes it: it ends the
    /// attempt at its slot, below its floor.
    fn ended_at(attempt: u32, slot: u64) -> lists::ListRecord {
        let body = ListBody {
            champion: [2; 32],
            term: 1,
            seat_table: [4; 32],
            attempt,
            step: Step::First,
            turn: lists::attempt_first_turn(attempt, 16),
            digest: [0; 32],
            mark: 0,
            seats: vec![0, 0],
            out: vec![0],
            endorsers: vec![0x03],
            signature: [6; 96],
        };
        lists::ListRecord { slot, index: 0, body }
    }

    /// A restarted node, [`signing_member`] on a one-slot schedule with
    /// roster keys that sign one constant partial ([`Endorsed`]), stepping
    /// at `steps`. Its own record isn't in, so its first attempt may start
    /// a wait after its table was fixed, at 30,000 ms. Its first step reads
    /// records that end attempts 0 to `runs` - 1 a slot apart from slot
    /// 24,000, where the draw's first attempt starts ([`ended_at`]), so the
    /// records run attempt `runs` from slot 24,000 + `runs`. Before step
    /// `came_before`, round 1s for each attempt come from the runner's
    /// seats in its range. What it logged, and the attempt and seat of each
    /// round 1 it sent.
    fn restarted_with(
        steps: &[u64],
        came_before: usize,
        runs: u32,
        round1s: &[(u32, std::ops::Range<Seat>)],
    ) -> (Service, Vec<String>, Vec<(u32, Seat)>) {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (mut member, runner) = signing_member();
        member.set_chain_clock(Box::new(SlotsOn(1)));
        member.set_roster_bls(Box::new(Endorsed));
        let mut ended: Vec<lists::ListRecord> = (0..runs).map(|n| ended_at(n, slot_at(0) + u64::from(n))).collect();
        // Round 1s that pass their check as they come: a false one would
        // put its seat out for the term.
        let mut made = ChaCha20Rng::seed_from_u64(13);
        let mut rng = ChaCha20Rng::seed_from_u64(14);
        let (mut logs, mut sent) = (Vec::new(), Vec::new());
        for (i, now_ms) in steps.iter().enumerate() {
            if i == came_before {
                for (attempt, seats) in round1s {
                    for seat in seats.clone() {
                        let (_, body) =
                            SeatDkg::start(attempt_params(*attempt, &(0..16).collect::<Vec<Seat>>()), seat, &mut made)
                                .unwrap();
                        let e = Envelope::new(round_session(*attempt), Kind::Round1, seat, body, &runner).unwrap();
                        member.on_message(&e.encode().unwrap());
                    }
                }
            }
            let lists = final_lists(member.lists_taken, slot_at(*now_ms) - 1, std::mem::take(&mut ended));
            let out = member.step(&Reading { final_lists: lists, ..reading_at(*now_ms) }, &mut rng);
            logs.extend(out.log);
            sent.extend(out.publish.iter().filter_map(|m| Envelope::decode(m).ok()));
        }
        let round1s = sent.iter().filter(|e| e.kind == Kind::Round1).map(|e| (e.session.attempt, e.seat)).collect();
        (member, logs, round1s)
    }

    /// A node that restarts while the draw's records run attempt 3 starts
    /// that attempt, where it would have started at attempt 0 and stayed
    /// behind ([`Service::begin_attempt`]). A round 1 for attempt 40, past
    /// the 16 attempts it files, is filed nowhere.
    #[test]
    fn a_restarted_node_starts_the_attempt_the_records_run() {
        let round1s = [(3, 8..16), (40, 8..16)];
        let (member, logs, sent) = restarted_with(&[1_500, 29_000, 30_000], 2, 3, &round1s);
        let starts = "the records run attempt 3: this node starts it, not attempt 0";
        assert!(logs.iter().any(|l| l == starts), "{logs:?}");
        assert!(logs.iter().any(|l| l.starts_with("key creation attempt 3: 16 participants")), "{logs:?}");
        assert_eq!(sent, (0..8).map(|s| (3, s)).collect::<Vec<(u32, Seat)>>());
        assert!(!member.inboxes.contains_key(&40));
    }

    /// Round 1s ahead of the attempt the draw's records run move no
    /// restarted node, from however many seats: one seat's round 1 for
    /// attempt 16, the furthest this node files, and five or six seats'
    /// round 1s for attempt 3 each leave it at attempt 0, which the records
    /// run, though it files them.
    #[test]
    fn round_1s_ahead_move_no_restarted_node() {
        let steps = [1_000, 29_000, 30_000];
        let at_0 = (0..8).map(|s| (0, s)).collect::<Vec<(u32, Seat)>>();
        for (attempt, seats) in [(16, 8..9), (3, 8..13), (3, 8..14)] {
            let (member, logs, round1s) = restarted_with(&steps, 2, 0, &[(attempt, seats.clone())]);
            assert!(!logs.iter().any(|l| l.contains("this node starts it")), "{attempt} {seats:?}: {logs:?}");
            assert!(logs.iter().any(|l| l.starts_with("key creation attempt 0: 16 participants")), "{logs:?}");
            assert_eq!(round1s, at_0, "{attempt} {seats:?}");
            assert_eq!(member.inboxes[&attempt].count(Kind::Round1), seats.len(), "{attempt} {seats:?}");
        }
    }

    /// The floor in force reads the chain's time from the floor schedule's
    /// start to the start of the slot of the step, hours of the chain's
    /// time on every network, with no scale read. An hour in, slot 120 of
    /// [`SlotsOn`]'s 30,000-ms slots, the floor is still the first step's,
    /// 16 of 16 seats at threshold 11; at hour 24, slot 2,880, it is 15;
    /// the cap passes at hour 240. With no slot schedule, or no time at the
    /// slot, there is no floor. The node says the floor an attempt starts
    /// at once, as the records read it at the attempt's start A: 16 at
    /// attempt 0's, slot 0.
    #[test]
    fn the_floor_in_force_reads_the_chains_time_with_no_scale() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (mut member, _) = signing_member();
        // The table fixed at slot 0, where the draw's first attempt starts:
        // attempt 0 may start at slot 120, more than a wait on, and the step
        // reads the floor in force there.
        member.table.as_mut().unwrap().fixed = 0;
        member.table.as_mut().unwrap().start_slot = 0;
        let reading = Reading { slot: 120, ..reading_at(60_000) };
        let logs = member.step(&reading, &mut ChaCha20Rng::seed_from_u64(22)).log;
        let line = "floor 16 in force at attempt 0's start, slot 0";
        assert!(logs.iter().any(|l| l == line), "{logs:?}");
        assert_eq!(member.floor_now(0), Some((16, false, 3_600_000)));
        member.slot = 2_880;
        assert_eq!(member.floor_now(0), Some((15, false, 86_400_000)));
        member.slot = 28_799;
        assert_eq!(member.floor_now(0), Some((12, false, 863_970_000)));
        member.slot = 28_800;
        assert_eq!(member.floor_now(0), Some((12, true, 864_000_000)));
        let wait = SCHEDULE.wait_ms;
        for slot in [0, 120, 2_880, 14_400, 28_800] {
            member.slot = slot;
            let elapsed = slot * 30_000;
            let want = (SCHEDULE.floor_at(elapsed, 16, 11, wait), SCHEDULE.draws_due(elapsed, wait) > 0, elapsed);
            assert_eq!(member.floor_now(0), Some(want), "{slot}");
        }
        member.slot = u64::MAX / 30_000 + 1;
        assert_eq!(member.floor_now(0), None, "no time at the slot");
        member.slot = 120;
        member.chain_clock = None;
        assert_eq!(member.floor_now(0), None, "no slot schedule");
    }

    /// A chain scale other than 1 is a devnet's only: it is refused for
    /// any other network, mainnet and a fakenet among them. 0 is refused
    /// everywhere, and 1 taken everywhere.
    #[test]
    fn a_chain_scale_other_than_1_is_refused_off_a_devnet() {
        for kind in [NetworkKind::Devnet, NetworkKind::NotDevnet] {
            assert_eq!(ChainScale::new(1, kind).ok(), Some(ChainScale::REAL_TIME), "{kind:?}");
            assert!(ChainScale::new(0, kind).is_err(), "{kind:?}");
        }
        assert_eq!(ChainScale::new(120, NetworkKind::Devnet).ok().map(ChainScale::get), Some(120));
        for scale in [2, 120, u32::MAX] {
            assert!(ChainScale::new(scale, NetworkKind::NotDevnet).is_err(), "{scale}");
        }
    }

    /// A devnet run's stall on one node: seats 0 to 5 are this node's, 6 to
    /// 10 a late holder's and 11 to 15 a quiet one's, at the floor of 12.
    /// Round 1's wait ends at 31,000 with ten seats silent, and the attempt
    /// goes on: no first list holds on this node's six seats, below the
    /// threshold of 11. The draw's records end it at its first step's end,
    /// slot 25,020, with no first list's record, and start attempt 1 a slot
    /// later on a one-slot schedule; it waits, the other holders heard from
    /// over two waits before. The late holder's round 1 for attempt 0 comes
    /// after that step, and the quiet holder sends only its record again,
    /// as it does each wait. Each is heard from at the next step, and
    /// attempt 1 starts with all 16 seats.
    #[test]
    fn a_late_round_1_or_a_record_again_brings_a_seat_back() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (own, late, quiet) = ([8u8; 32], [6u8; 32], [5u8; 32]);
        let cfg = Committee {
            champion_id: [2; 32],
            term: 1,
            seats: 16,
            threshold: 11,
            epoch: 1,
            runner: own,
            ops: Vec::new(),
            wait_ms: 30_000,
            max_per_hour: 10,
        };
        let mut node = Service::new(
            cfg,
            vec![own],
            ServiceKeys::generate(&mut rand_core::OsRng),
            Box::new(|_, _, _, _| Some([5; 96])),
            Box::new(|_, _, _| true),
            Box::new(|_, _| Ok(())),
            Round1s { saved: Vec::new(), save: Box::new(|_| Ok(())) },
        )
        .unwrap();
        node.network_id = Some([1; 32]);
        node.set_chain_clock(Box::new(SlotsOn(1)));
        node.set_roster_bls(Box::new(Endorsed));
        node.slot = slot_at(0);
        node.table = Some(Table {
            input: DrawInput { network_id: [1; 32], champion_id: [2; 32], term: 1, roster_day: 1, mix: [3; 32] },
            holders: (0..16)
                .map(|s| match s {
                    0..=5 => own,
                    6..=10 => late,
                    _ => quiet,
                })
                .collect(),
            hash: [4; 32],
            bls: [(own, [1u8; 48]), (late, [2u8; 48]), (quiet, [3u8; 48])].into(),
            fixed: slot_at(0),
            start_ms: 0,
            start_slot: slot_at(0),
        });
        let mut chain = chain_for(&node, 0, slot_at(0), SlotsOn(1));
        let (mk, ek) = (node.message_key.public(), node.enc_key.public());
        let mine = Record { network_id: [1; 32], key_id: own, message_key: mk, enc_key: ek, sig: [5; 96] };
        node.records.insert(own, mine);
        let (late_keys, quiet_keys) =
            (ServiceKeys::generate(&mut rand_core::OsRng), ServiceKeys::generate(&mut rand_core::OsRng));
        let record = |key_id: B32, keys: &ServiceKeys| Record {
            network_id: [1; 32],
            key_id,
            message_key: keys.message_key().public(),
            enc_key: keys.enc_key().public(),
            sig: [5; 96],
        };
        let quiet_record = record(quiet, &quiet_keys);
        node.on_message(&record(late, &late_keys).encode());
        node.on_message(&quiet_record.encode());

        let mut rng = ChaCha20Rng::seed_from_u64(19);
        let mut logs = step_on_chain(&mut node, &mut chain, 1_000, &mut rng).log;
        logs.extend(step_on_chain(&mut node, &mut chain, 31_000, &mut rng).log);
        assert!(!logs.iter().any(|l| l.contains("attempt 0 ended")), "{logs:?}");
        logs.extend(step_on_chain(&mut node, &mut chain, 511_000, &mut rng).log);
        let ended = "key creation attempt 0 ended at slot 25020: no first list's record before its first step's end";
        assert!(logs.iter().any(|l| l == ended), "{logs:?}");
        let waits = "key creation attempt 1 waits: 6 seats live, the floor is 12";
        assert!(logs.iter().any(|l| l == waits), "{logs:?}");

        let late_msg = late_keys.message_key();
        // Round 1s that pass their check as they come: a false one would
        // put its seat out for the term.
        let mut made = ChaCha20Rng::seed_from_u64(13);
        for seat in 6..11 {
            let (_, body) =
                SeatDkg::start(attempt_params(0, &(0..16).collect::<Vec<Seat>>()), seat, &mut made).unwrap();
            let e = Envelope::new(round_session(0), Kind::Round1, seat, body, &late_msg).unwrap();
            node.on_message(&e.encode().unwrap());
        }
        node.on_message(&quiet_record.encode());
        logs.extend(step_on_chain(&mut node, &mut chain, 512_000, &mut rng).log);
        assert!(logs.iter().any(|l| l.starts_with("key creation attempt 1: 16 participants")), "{logs:?}");
        let participants = node.creation.as_ref().map(|c| c.params.participants.clone());
        assert_eq!(participants, Some((0..16).collect::<Vec<Seat>>()));
    }

    /// Two validators, seats 0 to 7 and 8 to 15 of a committee of 16 with
    /// threshold 11, each holding its own record and the other's, as
    /// running nodes do once the table is fixed. At the floor of 12 each
    /// needs the other's seats. The draw's first attempt starts at slot
    /// 24,000, their first step's. Their roster keys sign one constant
    /// partial ([`Endorsed`]).
    fn pair() -> [Service; 2] {
        let ids = [[7u8; 32], [9u8; 32]];
        let cfg = Committee {
            champion_id: [2; 32],
            term: 1,
            seats: 16,
            threshold: 11,
            epoch: 1,
            runner: ids[0],
            ops: Vec::new(),
            wait_ms: 30_000,
            max_per_hour: 10,
        };
        let mut nodes = ids.map(|id| {
            let mut node = Service::new(
                cfg.clone(),
                vec![id],
                ServiceKeys::generate(&mut rand_core::OsRng),
                Box::new(|_, _, _, _| Some([5; 96])),
                Box::new(|_, _, _| true),
                Box::new(|_, _| Ok(())),
                Round1s { saved: Vec::new(), save: Box::new(|_| Ok(())) },
            )
            .unwrap();
            node.network_id = Some([1; 32]);
            node.set_chain_clock(Box::new(SlotsOn(96)));
            node.set_roster_bls(Box::new(Endorsed));
            node.slot = slot_at(0);
            node.table = Some(Table {
                input: DrawInput { network_id: [1; 32], champion_id: [2; 32], term: 1, roster_day: 1, mix: [3; 32] },
                holders: (0..16).map(|s| ids[usize::from(s >= 8)]).collect(),
                hash: [4; 32],
                bls: [(ids[0], [1u8; 48]), (ids[1], [2u8; 48])].into(),
                fixed: slot_at(0),
                start_ms: 0,
                start_slot: slot_at(0),
            });
            node
        });
        let records = [0, 1].map(|i| Record {
            network_id: [1; 32],
            key_id: ids[i],
            message_key: nodes[i].message_key.public(),
            enc_key: nodes[i].enc_key.public(),
            sig: [5; 96],
        });
        for (i, node) in nodes.iter_mut().enumerate() {
            node.records.insert(ids[i], records[i].clone());
            node.on_message(&records[1 - i].encode());
        }
        nodes
    }

    /// Runs [`pair`], the second node's steps starting `skew_ms` after the
    /// first's, a step a second each, every message a step publishes
    /// handed to the other node before its next step, a record sent again
    /// included, until both hold the key or `until_ms`. Both read one
    /// chain, which hears every message either node publishes ([`Chain`]).
    /// The nodes, the time both held the key if they did, and every line
    /// logged.
    fn run_pair(skew_ms: u64, until_ms: u64) -> ([Service; 2], Option<u64>, Vec<String>) {
        run_pair_with(1, skew_ms, until_ms)
    }

    /// [`run_pair`] with node `late` taking its first step `skew_ms` after
    /// the other's. A step at `now_ms` reads slot 24,000 + (`now_ms` -
    /// 1,000) / 500, from the first step on: both nodes read one slot at
    /// one time, and a turn is 30 of them. Each reads the chain's records
    /// from the block after the last one it took ([`Chain::records_for`]).
    fn run_pair_with(late: usize, skew_ms: u64, until_ms: u64) -> ([Service; 2], Option<u64>, Vec<String>) {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let mut nodes = pair();
        let mut chain = chain_for(&nodes[0], 0, slot_at(0), SlotsOn(96));
        let mut rng = ChaCha20Rng::seed_from_u64(18);
        let mut logs = Vec::new();
        let mut now_ms = 0;
        while now_ms < until_ms {
            now_ms += 1_000;
            let slot = 24_000 + (now_ms - 1_000) / 500;
            chain.land(slot - 1);
            for i in 0..2 {
                if i == late && now_ms <= skew_ms {
                    continue;
                }
                let final_lists = chain.records_for(nodes[i].lists_taken, slot - 1);
                let out = nodes[i].step(&Reading { slot, final_lists, ..reading_at(now_ms) }, &mut rng);
                logs.extend(out.log.into_iter().map(|l| format!("node {i} at {now_ms}: {l}")));
                for m in &out.publish {
                    chain.hear(m);
                    nodes[1 - i].on_message(m);
                }
            }
            if nodes.iter().all(|n| n.key.is_some()) {
                return (nodes, Some(now_ms), logs);
            }
        }
        (nodes, None, logs)
    }

    /// Two nodes whose key creation starts more than a wait apart, as when
    /// a node lacks a record for a wait, meet in one attempt and make one
    /// key. The first node's round 1 wait ends with the late node's seats
    /// silent, and its attempt goes on: no first list holds on its eight
    /// seats, below the threshold of 11, and its lists name its own seats
    /// alone, the other's round 1s having come after the first half of its
    /// wait. The late node starts attempt 0, which the draw's records run
    /// until its first step's end, its turns lined up with the first
    /// node's, and refuses those lists, which leave out seats it heard in
    /// its first quarter. In turn 8, its seat's, it lists all 16 seats;
    /// both endorse that list, its record lands, and the key comes from
    /// attempt 0 under it once a second list holds, a wait after round 2
    /// is in. Nodes that start together agree the list of turn 0. Here
    /// every message reaches the other node.
    #[test]
    fn nodes_that_start_more_than_a_wait_apart_make_one_key() {
        for (skew_ms, turn) in [(0, 0), (40_000, 8), (70_000, 8)] {
            let (nodes, done, logs) = run_pair(skew_ms, 20 * 30_000);
            let last: Vec<&String> = logs.iter().rev().take(40).collect();
            assert!(done.is_some(), "skew {skew_ms}: {last:#?}");
            assert_eq!(nodes[0].group_key(), nodes[1].group_key(), "skew {skew_ms}");
            assert!(!logs.iter().any(|l| l.contains("attempt 0 ends")), "skew {skew_ms}: {logs:#?}");
            let holds = format!("key creation attempt 0: the first list of turn {turn} holds, 16 seats on it");
            for i in 0..2 {
                let node = format!("node {i} at ");
                let held = logs.iter().any(|l| l.starts_with(&node) && l.ends_with(&holds));
                assert!(held, "skew {skew_ms}, node {i}: {logs:#?}");
                let made = logs.iter().any(|l| l.starts_with(&node) && l.contains("key created at attempt 0:"));
                assert!(made, "skew {skew_ms}, node {i}: {logs:#?}");
            }
        }
    }

    /// Two nodes, the lister of turn 0 late: node 0, whose seat 0 lists
    /// first, takes its first step 2 or 4 seconds after node 1. Both read
    /// the attempt's start from the draw's records, so node 1 weighs node
    /// 0's list of turn 0 by the start it reads itself and endorses it:
    /// that list holds on both nodes, its record lands, and both make one
    /// key from attempt 0.
    #[test]
    fn nodes_seconds_apart_read_one_start_from_the_records_and_make_one_key() {
        for late_ms in [2_000, 4_000] {
            let (nodes, done, logs) = run_pair_with(0, late_ms, 20 * 30_000);
            let far: Vec<&String> = logs.iter().filter(|l| l.ends_with("its start is far from this node's")).collect();
            assert!(far.is_empty(), "late {late_ms}: {far:#?}");
            let last: Vec<&String> = logs.iter().rev().take(40).collect();
            assert!(done.is_some(), "late {late_ms}: {last:#?}");
            assert_eq!(nodes[0].group_key(), nodes[1].group_key(), "late {late_ms}");
            assert!(!logs.iter().any(|l| l.contains("attempt 0 ends")), "late {late_ms}: {logs:#?}");
            let holds = "key creation attempt 0: the first list of turn 0 holds, 16 seats on it";
            for i in 0..2 {
                let node = format!("node {i} at ");
                let held = logs.iter().any(|l| l.starts_with(&node) && l.ends_with(holds));
                assert!(held, "late {late_ms}, node {i}: {logs:#?}");
                let made = logs.iter().any(|l| l.starts_with(&node) && l.contains("key created at attempt 0:"));
                assert!(made, "late {late_ms}, node {i}: {logs:#?}");
            }
        }
    }

    /// The envelopes waiting to be filed, all places together.
    fn waiting(service: &Service) -> usize {
        service.early.values().map(Vec::len).sum()
    }

    /// 10,000 junk envelopes naming seat 15, whose holder is offline and
    /// has sent no record, of every kind and every attempt the node files,
    /// come before the round 1s of seats 8 to 14. Every round 1 is filed,
    /// and the junk takes two places for each kind and attempt of seat 15:
    /// 9 x 17 x 2, the bound for one seat.
    #[test]
    fn junk_for_an_offline_holders_seat_crowds_out_nobody() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (mut member, runner) = signing_member();
        member.table.as_mut().unwrap().holders[15] = [6; 32];
        let junk = MessageKey::generate(&mut rand_core::OsRng);
        for n in 0..10_000u32 {
            let kind = Kind::from_code(u8::try_from(n % 9).unwrap() + 1).unwrap();
            let session = round_session(n / 9 % 17);
            let e = Envelope::new(session, kind, 15, n.to_be_bytes().to_vec(), &junk).unwrap();
            member.on_message(&e.encode().unwrap());
        }
        assert_eq!(waiting(&member), 9 * 17 * 2);
        for seat in 8..15 {
            let e = Envelope::new(round_session(0), Kind::Round1, seat, vec![1], &runner).unwrap();
            member.on_message(&e.encode().unwrap());
        }
        member.step(&reading_at(1_000), &mut ChaCha20Rng::seed_from_u64(15));
        assert_eq!(
            member.bodies(0, Kind::Round1).keys().copied().collect::<Vec<Seat>>(),
            (8..15).collect::<Vec<Seat>>()
        );
        assert_eq!(waiting(&member), 9 * 17 * 2);
        assert!(member.early.keys().all(|(seat, _, _)| *seat == 15));
    }

    /// Junk naming seat 15 fills its two places at a node before the
    /// record of seat 15's holder reaches it, so that holder's round 1,
    /// which comes first, takes no place there and is lost. The holder
    /// sends its messages of the attempt again once the wait index moves
    /// on, the same signed messages under the new index, and the round 1
    /// is filed then, before the node's round 1 wait ends but after its
    /// first half: the node's first list leaves seat 15 out, and its 15
    /// seats, past the threshold, hold it alone. The key comes from attempt
    /// 0 on the 15 seats, and no attempt ends. A message goes out again once
    /// for each new index, not at every step, and nothing of key creation
    /// goes out from a node that holds the key. The key comes a wait after
    /// round 2 is in, once a second list holds, so the holder's round 1
    /// goes out again at 60 s as well.
    #[test]
    fn junk_before_a_record_costs_no_round_1() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (b, h) = (0, 1);
        let ids = [[8u8; 32], [6u8; 32]];
        let cfg = Committee {
            champion_id: [2; 32],
            term: 1,
            seats: 16,
            threshold: 11,
            epoch: 1,
            runner: ids[b],
            ops: Vec::new(),
            wait_ms: 30_000,
            max_per_hour: 10,
        };
        let mut nodes = ids.map(|id| {
            let mut node = Service::new(
                cfg.clone(),
                vec![id],
                ServiceKeys::generate(&mut rand_core::OsRng),
                Box::new(|_, _, _, _| Some([5; 96])),
                Box::new(|_, _, _| true),
                Box::new(|_, _| Ok(())),
                Round1s { saved: Vec::new(), save: Box::new(|_| Ok(())) },
            )
            .unwrap();
            node.network_id = Some([1; 32]);
            node.set_chain_clock(Box::new(SlotsOn(1)));
            node.set_roster_bls(Box::new(Endorsed));
            node.slot = slot_at(0);
            node.table = Some(Table {
                input: DrawInput { network_id: [1; 32], champion_id: [2; 32], term: 1, roster_day: 1, mix: [3; 32] },
                holders: (0..16).map(|s| ids[usize::from(s == 15)]).collect(),
                hash: [4; 32],
                bls: [(ids[b], [1u8; 48]), (ids[h], [2u8; 48])].into(),
                fixed: slot_at(0),
                start_ms: 0,
                start_slot: slot_at(0),
            });
            node
        });
        let records = [b, h].map(|i| Record {
            network_id: [1; 32],
            key_id: ids[i],
            message_key: nodes[i].message_key.public(),
            enc_key: nodes[i].enc_key.public(),
            sig: [5; 96],
        });
        for i in [b, h] {
            nodes[i].records.insert(ids[i], records[i].clone());
        }
        nodes[h].on_message(&records[b].encode());
        let junk = MessageKey::generate(&mut rand_core::OsRng);
        for n in 0..2u8 {
            let e = Envelope::new(round_session(0), Kind::Round1, 15, vec![n], &junk).unwrap();
            nodes[b].on_message(&e.encode().unwrap());
        }

        // Seat 15's holder sends its record and its round 1 at 1 s. The
        // round 1 reaches the other node at once, the record at 4 s. The
        // wait index is 400 until 30 s, then 401.
        let mut rng = ChaCha20Rng::seed_from_u64(25);
        let (mut held, mut logs, mut round1s) = (Vec::<Vec<u8>>::new(), Vec::new(), Vec::new());
        let mut chain = chain_for(&nodes[b], 0, slot_at(0), SlotsOn(1));
        for now_ms in (1..=120).map(|s| s * 1_000) {
            chain.land(slot_at(now_ms) - 1);
            for i in [h, b] {
                if i == b && now_ms == 4_000 {
                    let early = &nodes[b].early[&(15, Kind::Round1, 0)];
                    assert!(early.len() == 2 && early.iter().all(|k| k.e.body.len() == 1), "a place for seat 15");
                    for m in std::mem::take(&mut held) {
                        nodes[b].on_message(&m);
                    }
                }
                let keyed = nodes[i].key.is_some();
                let final_lists = chain.records_for(nodes[i].lists_taken, slot_at(now_ms) - 1);
                let out = nodes[i].step(&Reading { final_lists, ..reading_at(now_ms) }, &mut rng);
                logs.extend(out.log.into_iter().map(|l| format!("node {i} at {now_ms}: {l}")));
                for m in out.publish {
                    match Envelope::decode(&m) {
                        Ok(e) => {
                            let creation = matches!(
                                e.kind,
                                Kind::Round1 | Kind::Round2 | Kind::Complaint | Kind::Answer | Kind::Result
                            );
                            if keyed {
                                assert!(!creation, "node {i} sent its {:?} at {now_ms} with the key", e.kind);
                            }
                            if i == h && e.kind == Kind::Round1 {
                                let counter = u32::from_be_bytes(m[m.len() - COUNTER_LEN..].try_into().unwrap());
                                round1s.push((now_ms, counter, e));
                            }
                        }
                        Err(_) if i == h && now_ms < 4_000 => {
                            held.push(m);
                            continue;
                        }
                        Err(_) => {}
                    }
                    chain.hear(&m);
                    nodes[1 - i].on_message(&m);
                }
            }
        }
        let made_at_0 = |i: usize| {
            let node = format!("node {i} at ");
            logs.iter().any(|l| l.starts_with(&node) && l.contains("key created at attempt 0:"))
        };
        assert!(made_at_0(b) && made_at_0(h), "{logs:#?}");
        assert!(!logs.iter().any(|l| l.contains("attempt 0 ends")), "{logs:#?}");
        assert_eq!(nodes[b].group_key(), nodes[h].group_key());
        let sends: Vec<(u64, u32)> = round1s.iter().map(|(t, counter, _)| (*t, *counter)).collect();
        assert_eq!(sends, [(1_000, 400), (30_000, 401), (60_000, 402)], "{logs:#?}");
        assert!(round1s.iter().all(|(_, _, e)| *e == round1s[0].2));
        assert!(nodes.iter().all(|n| n.own_sent.is_empty()));
    }

    /// Junk naming seat 8 fills its two places for attempt 0's round 1
    /// before the record of seat 8's holder reaches the node. Once the
    /// record is here, junk takes no place, and the holder's round 1, whose
    /// signature holds, takes the second place from the junk there before
    /// the next step files it.
    #[test]
    fn a_checked_message_takes_the_second_place_from_junk() {
        let (mut member, runner) = signing_member();
        let record = member.records.remove(&[7; 32]).unwrap();
        let junk = MessageKey::generate(&mut rand_core::OsRng);
        let round1 = |n: u32, key: &MessageKey| {
            Envelope::new(round_session(0), Kind::Round1, 8, n.to_be_bytes().to_vec(), key).unwrap()
        };
        let first = round1(0, &junk);
        member.on_message(&first.encode().unwrap());
        member.on_message(&round1(1, &junk).encode().unwrap());
        member.on_message(&record.encode());
        assert!(member.records.contains_key(&[7; 32]));
        member.on_message(&round1(2, &junk).encode().unwrap());
        let honest = round1(3, &runner);
        member.on_message(&honest.encode().unwrap());
        let kept = &member.early[&(8, Kind::Round1, 0)];
        assert_eq!(kept.len(), 2);
        assert!(kept[0].e == first && !kept[0].verified);
        assert!(kept[1].e == honest && kept[1].verified);
    }

    /// An envelope whose holder's record this node lacks waits two waits
    /// from when it came, or from the table's fixing if that is later, and
    /// is then dropped. One whose holder's record comes in that time is
    /// filed once it does.
    #[test]
    fn unverifiable_messages_are_dropped_after_two_waits() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (mut member, _) = signing_member();
        let table = member.table.as_mut().unwrap();
        table.holders[14] = [5; 32];
        table.holders[15] = [6; 32];
        table.bls.insert([6; 32], [3; 48]);
        let (junk, late) = (MessageKey::generate(&mut rand_core::OsRng), ServiceKeys::generate(&mut rand_core::OsRng));
        let late_msg = late.message_key();
        for (seat, key) in [(14, &junk), (15, &late_msg)] {
            let e = Envelope::new(round_session(0), Kind::Round1, seat, vec![1], key).unwrap();
            member.on_message(&e.encode().unwrap());
        }
        let mut rng = ChaCha20Rng::seed_from_u64(16);
        member.step(&reading_at(1_000), &mut rng);
        member.step(&reading_at(59_000), &mut rng);
        assert_eq!(member.early.keys().map(|(s, _, _)| *s).collect::<Vec<Seat>>(), [14, 15]);
        let record = Record {
            network_id: [1; 32],
            key_id: [6; 32],
            message_key: late_msg.public(),
            enc_key: late.enc_key().public(),
            sig: [5; 96],
        };
        member.on_message(&record.encode());
        member.step(&reading_at(60_000), &mut rng);
        assert!(member.early.is_empty(), "{:?}", member.early.keys());
        assert_eq!(member.bodies(0, Kind::Round1).keys().copied().collect::<Vec<Seat>>(), [15]);
    }

    /// Before the seat table is fixed, records wait by key id: 10,000 junk
    /// records of one key id take one key id's place, the first and the
    /// newest, and records of new key ids stop at 8,192. Once the table is
    /// fixed, a record of a key id that holds no seat takes none, and a
    /// holder's record, after any number of junk ones, is checked at the
    /// next step at the latest.
    #[test]
    fn junk_records_take_one_place_per_key_id() {
        let (mut member, _) = signing_member();
        let table = member.table.take();
        let keys = ServiceKeys::generate(&mut rand_core::OsRng);
        let (mk, ek) = (keys.message_key().public(), keys.enc_key().public());
        let record = |key_id: B32, n: u32| {
            let mut sig = [2u8; 96];
            sig[..4].copy_from_slice(&n.to_be_bytes());
            Record { network_id: [1; 32], key_id, message_key: mk, enc_key: ek, sig }
        };
        for n in 0..10_000 {
            member.on_message(&record([6; 32], n).encode());
        }
        assert_eq!(member.unchecked.len(), 1);
        assert_eq!(member.unchecked[&[6; 32]], [record([6; 32], 0), record([6; 32], 9_999)]);
        for n in 0..10_000u32 {
            let mut key_id = [0u8; 32];
            key_id[..4].copy_from_slice(&n.to_be_bytes());
            member.on_message(&record(key_id, n).encode());
        }
        assert_eq!(member.unchecked.len(), EARLY_KEPT);

        member.table = table;
        member.unchecked.clear();
        member.check_record = Box::new(|_: &[u8; 48], _: &B32, sig: &[u8; 96]| *sig == [1; 96]);
        for n in 0..10_000 {
            member.on_message(&record([8; 32], n).encode());
            member.on_message(&record([3; 32], n).encode());
        }
        assert!(member.unchecked.is_empty());
        assert!(!member.records.contains_key(&[8; 32]));
        member.on_message(&Record { sig: [1; 96], ..record([8; 32], 0) }.encode());
        member.check_records(0, &mut Out::default());
        assert!(member.records.contains_key(&[8; 32]));
        assert!(!member.records.contains_key(&[3; 32]));
    }

    /// Junk records of a holder's key id, the table fixed, cost this node
    /// at most four failed checks a key id and wait as they come, and bytes
    /// that failed are never checked again. Past the bound the first and
    /// the newest wait for the next step, so the holder's own record,
    /// coming after 10,000 junk ones, is checked there. In a new wait a key
    /// id may cost four checks again.
    #[test]
    fn junk_records_cost_four_checks_a_key_id_and_wait() {
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::sync::Arc;

        let (mut member, _) = signing_member();
        let checks = Arc::new(AtomicU32::new(0));
        let counted = Arc::clone(&checks);
        member.check_record = Box::new(move |_: &[u8; 48], _: &B32, sig: &[u8; 96]| {
            counted.fetch_add(1, Ordering::Relaxed);
            *sig == [1; 96]
        });
        let checked = || checks.load(Ordering::Relaxed);
        let bound = u32::from(FAILED_PER_WAIT);
        let keys = ServiceKeys::generate(&mut rand_core::OsRng);
        let (mk, ek) = (keys.message_key().public(), keys.enc_key().public());
        let record = |key_id: B32, n: u32| {
            let mut sig = [2u8; 96];
            sig[..4].copy_from_slice(&n.to_be_bytes());
            Record { network_id: [1; 32], key_id, message_key: mk, enc_key: ek, sig }
        };
        let good = Record { sig: [1; 96], ..record([8; 32], 0) };
        for n in 0..10_000 {
            member.on_message(&record([8; 32], n).encode());
        }
        member.on_message(&record([8; 32], 0).encode());
        member.on_message(&good.encode());
        assert_eq!(checked(), bound);
        assert_eq!(member.deferred[&[8; 32]], [record([8; 32], 4), good.clone()]);
        member.check_records(1_000, &mut Out::default());
        assert_eq!(checked(), bound + 2);
        assert_eq!(member.records.get(&[8; 32]), Some(&good));
        assert!(member.deferred.is_empty());

        for n in 0..10 {
            member.on_message(&record([7; 32], n).encode());
        }
        assert_eq!(checked(), 2 * bound + 2);
        member.slot += 2 * schedule::WAIT_SLOTS;
        for n in 0..bound {
            member.on_message(&record([7; 32], n).encode());
        }
        assert_eq!(checked(), 2 * bound + 2, "bytes that failed are not checked again");
        for n in 10..20 {
            member.on_message(&record([7; 32], n).encode());
        }
        assert_eq!(checked(), 3 * bound + 2, "in a new wait, four checks again");
    }

    /// At the seat table's step only the records of seat holders and the
    /// runner that waited for the table are checked. Records of roster key
    /// ids that hold no seat, here two of each of 1,000, a junk one and one
    /// that would pass, are dropped unchecked and take no place among the
    /// failed: the step costs two checks, not 2,002.
    #[test]
    fn the_table_step_checks_only_holders_and_the_runner() {
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::sync::Arc;

        let (mut member, _) = signing_member();
        let mut table = member.table.take().unwrap();
        let checks = Arc::new(AtomicU32::new(0));
        let counted = Arc::clone(&checks);
        member.check_record = Box::new(move |_: &[u8; 48], _: &B32, sig: &[u8; 96]| {
            counted.fetch_add(1, Ordering::Relaxed);
            *sig == [1; 96]
        });
        let keys = ServiceKeys::generate(&mut rand_core::OsRng);
        let (mk, ek) = (keys.message_key().public(), keys.enc_key().public());
        let record = |key_id: B32, n: u32| {
            let mut sig = [2u8; 96];
            sig[..4].copy_from_slice(&n.to_be_bytes());
            Record { network_id: [1; 32], key_id, message_key: mk, enc_key: ek, sig }
        };
        let good = |key_id: B32| Record { sig: [1; 96], ..record(key_id, 0) };
        let roster: Vec<B32> = (0..1_000u32)
            .map(|n| {
                let mut key_id = [0xA0; 32];
                key_id[..4].copy_from_slice(&n.to_be_bytes());
                key_id
            })
            .collect();
        for key_id in &roster {
            table.bls.insert(*key_id, [3; 48]);
            member.on_message(&record(*key_id, 1).encode());
            member.on_message(&good(*key_id).encode());
        }
        member.on_message(&record([8; 32], 1).encode());
        member.on_message(&good([8; 32]).encode());
        assert_eq!(member.unchecked.len(), 1_001);

        member.table = Some(table);
        member.check_records(0, &mut Out::default());
        assert_eq!(checks.load(Ordering::Relaxed), 2);
        assert_eq!(member.records.get(&[8; 32]), Some(&good([8; 32])));
        assert!(roster.iter().all(|k| !member.records.contains_key(k)));
        assert_eq!(member.failed.keys().copied().collect::<Vec<B32>>(), [[8u8; 32]]);
        assert!(member.unchecked.is_empty() && member.deferred.is_empty());
    }

    /// However often the node steps, junk records of a holder's key id cost
    /// it at most six failed checks a wait: four as they come and the two
    /// deferred ones at one step. Here 120 steps of one wait, with 100
    /// junk records between each two: six checks. Records deferred after
    /// that step, the holder's own last among them, wait for the next wait
    /// and are checked at its first step.
    #[test]
    fn junk_records_cost_six_checks_a_key_id_and_wait_whatever_the_steps() {
        use std::sync::atomic::{AtomicU32, Ordering};
        use std::sync::Arc;

        let (mut member, _) = signing_member();
        let checks = Arc::new(AtomicU32::new(0));
        let counted = Arc::clone(&checks);
        member.check_record = Box::new(move |_: &[u8; 48], _: &B32, sig: &[u8; 96]| {
            counted.fetch_add(1, Ordering::Relaxed);
            *sig == [1; 96]
        });
        let checked = || checks.load(Ordering::Relaxed);
        let bound = u32::from(FAILED_PER_WAIT);
        let keys = ServiceKeys::generate(&mut rand_core::OsRng);
        let (mk, ek) = (keys.message_key().public(), keys.enc_key().public());
        let record = |key_id: B32, n: u32| {
            let mut sig = [2u8; 96];
            sig[..4].copy_from_slice(&n.to_be_bytes());
            Record { network_id: [1; 32], key_id, message_key: mk, enc_key: ek, sig }
        };
        for n in 0..10_000 {
            member.on_message(&record([8; 32], n).encode());
        }
        assert_eq!(checked(), bound);
        for step in 0..120u32 {
            member.check_records(u64::from(step) * 250, &mut Out::default());
            for n in 0..100 {
                member.on_message(&record([8; 32], 10_000 + step * 100 + n).encode());
            }
        }
        assert_eq!(checked(), bound + 2);
        let good = Record { sig: [1; 96], ..record([8; 32], 0) };
        member.on_message(&good.encode());
        member.check_records(30_000, &mut Out::default());
        assert_eq!(checked(), bound + 2);
        assert_eq!(member.deferred[&[8; 32]], [record([8; 32], 10_000), good.clone()]);
        assert!(!member.records.contains_key(&[8; 32]));

        member.slot += 2 * schedule::WAIT_SLOTS;
        member.check_records(30_250, &mut Out::default());
        assert_eq!(checked(), bound + 4);
        assert_eq!(member.records.get(&[8; 32]), Some(&good));
        assert!(member.deferred.is_empty());
    }

    /// A key id's places take the memory of two records, not four: those
    /// before the table and the deferred ones are made for two, and a key
    /// id's failed records never take more than 16 slots.
    #[test]
    fn record_places_take_the_memory_of_their_records_only() {
        let (mut member, _) = signing_member();
        let table = member.table.take();
        member.check_record = Box::new(|_: &[u8; 48], _: &B32, sig: &[u8; 96]| *sig == [1; 96]);
        let keys = ServiceKeys::generate(&mut rand_core::OsRng);
        let (mk, ek) = (keys.message_key().public(), keys.enc_key().public());
        let record = |key_id: B32, n: u32| {
            let mut sig = [2u8; 96];
            sig[..4].copy_from_slice(&n.to_be_bytes());
            Record { network_id: [1; 32], key_id, message_key: mk, enc_key: ek, sig }
        };
        for n in 0..100 {
            member.on_message(&record([8; 32], n).encode());
        }
        assert_eq!(member.unchecked[&[8; 32]].capacity(), 2);

        member.table = table;
        member.unchecked.clear();
        for n in 0..100 {
            member.on_message(&record([8; 32], n).encode());
        }
        assert_eq!(member.deferred[&[8; 32]].capacity(), 2);
        // A failure in each of 99 new waits.
        for n in 0..100u32 {
            member.slot = slot_at(0) + u64::from(n) * schedule::WAIT_SLOTS;
            member.on_message(&record([8; 32], 1_000 + n).encode());
        }
        let failed = &member.failed[&[8; 32]];
        assert_eq!(failed.records.len(), FAILED_KEPT);
        assert!(failed.records.capacity() <= FAILED_KEPT, "{}", failed.records.capacity());
    }

    /// Before the seat table is fixed, a holder's record keeps its place
    /// against junk records of its key id: one that came first outlasts
    /// 10,000 junk ones after it, and one that comes after 10,000 junk
    /// ones takes the newest place. Each is checked once the table is
    /// fixed, and the junk is refused.
    #[test]
    fn a_record_before_the_table_keeps_its_place_against_junk() {
        let (mut member, _) = signing_member();
        let table = member.table.take();
        member.records.clear();
        member.check_record = Box::new(|_: &[u8; 48], _: &B32, sig: &[u8; 96]| *sig == [1; 96]);
        let keys = ServiceKeys::generate(&mut rand_core::OsRng);
        let (mk, ek) = (keys.message_key().public(), keys.enc_key().public());
        let record = |key_id: B32, n: u32| {
            let mut sig = [2u8; 96];
            sig[..4].copy_from_slice(&n.to_be_bytes());
            Record { network_id: [1; 32], key_id, message_key: mk, enc_key: ek, sig }
        };
        let good = |key_id: B32| Record { sig: [1; 96], ..record(key_id, 0) };
        member.on_message(&good([8; 32]).encode());
        for n in 0..10_000 {
            member.on_message(&record([8; 32], n).encode());
            member.on_message(&record([7; 32], n).encode());
        }
        member.on_message(&good([7; 32]).encode());
        member.on_message(&good([8; 32]).encode());
        assert_eq!(member.unchecked[&[8; 32]], [good([8; 32]), record([8; 32], 9_999)]);
        assert_eq!(member.unchecked[&[7; 32]], [record([7; 32], 0), good([7; 32])]);

        member.table = table;
        member.check_records(0, &mut Out::default());
        assert!(member.unchecked.is_empty());
        assert_eq!(member.records.get(&[8; 32]), Some(&good([8; 32])));
        assert_eq!(member.records.get(&[7; 32]), Some(&good([7; 32])));
        assert!(member.two_records.is_empty());
    }

    /// Four members hold seats 0 to 3, 4 to 7, 8 to 11 and 12 to 14 of a
    /// committee of 16 with threshold 11, and holder H seat 15. H signed
    /// two records with different keys, R1 and R2. R1 reaches the first two
    /// members and R2 the other two, so each member holds one record of H
    /// and none can tell. R1 again in other signature bytes is a repeat,
    /// no proof. Gossip brings R2 to the first member too: it keeps the
    /// pair, puts H's seat out and passes the pair on, and then every
    /// member holds the pair, has H's seat out for the term, and starts
    /// attempt 0 without it.
    #[test]
    fn two_records_of_one_holder_put_its_seats_out_on_every_node() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let ids = [[10u8; 32], [11u8; 32], [12u8; 32], [13u8; 32]];
        let h = [14u8; 32];
        let holder = |s: Seat| match s {
            0..=3 => ids[0],
            4..=7 => ids[1],
            8..=11 => ids[2],
            12..=14 => ids[3],
            _ => h,
        };
        let cfg = Committee {
            champion_id: [2; 32],
            term: 1,
            seats: 16,
            threshold: 11,
            epoch: 1,
            runner: ids[0],
            ops: Vec::new(),
            wait_ms: 30_000,
            max_per_hour: 10,
        };
        let mut nodes = ids.map(|id| {
            let mut node = Service::new(
                cfg.clone(),
                vec![id],
                ServiceKeys::generate(&mut rand_core::OsRng),
                Box::new(|_, _, _, _| Some([5; 96])),
                Box::new(|_, _, _| true),
                Box::new(|_, _| Ok(())),
                Round1s { saved: Vec::new(), save: Box::new(|_| Ok(())) },
            )
            .unwrap();
            node.network_id = Some([1; 32]);
            node.set_chain_clock(Box::new(SlotsOn(96)));
            node.slot = slot_at(0);
            node.table = Some(Table {
                input: DrawInput { network_id: [1; 32], champion_id: [2; 32], term: 1, roster_day: 1, mix: [3; 32] },
                holders: (0..16).map(holder).collect(),
                hash: [4; 32],
                bls: ids.iter().chain([&h]).map(|id| (*id, [1u8; 48])).collect(),
                fixed: slot_at(0),
                start_ms: 0,
                start_slot: slot_at(0),
            });
            node
        });
        let records: Vec<Record> = (0..4)
            .map(|i| Record {
                network_id: [1; 32],
                key_id: ids[i],
                message_key: nodes[i].message_key.public(),
                enc_key: nodes[i].enc_key.public(),
                sig: [5; 96],
            })
            .collect();
        for (i, node) in nodes.iter_mut().enumerate() {
            node.records.insert(ids[i], records[i].clone());
            for (j, r) in records.iter().enumerate() {
                if j != i {
                    node.on_message(&r.encode());
                }
            }
        }
        let of_h = |keys: ServiceKeys| Record {
            network_id: [1; 32],
            key_id: h,
            message_key: keys.message_key().public(),
            enc_key: keys.enc_key().public(),
            sig: [5; 96],
        };
        let r1 = of_h(ServiceKeys::generate(&mut rand_core::OsRng));
        let r2 = of_h(ServiceKeys::generate(&mut rand_core::OsRng));
        for (i, node) in nodes.iter_mut().enumerate() {
            let r = if i < 2 { &r1 } else { &r2 };
            node.on_message(&r.encode());
        }
        nodes[1].on_message(&Record { sig: [6; 96], ..r1.clone() }.encode());
        for node in &nodes {
            assert!(node.two_records().is_empty() && node.out_for_term.is_empty());
        }

        nodes[0].on_message(&r2.encode());
        let mut rng = ChaCha20Rng::seed_from_u64(21);
        let first = nodes[0].step(&reading_at(1_000), &mut rng);
        assert!(first.log.iter().any(|l| l.contains("signed two records")), "{:?}", first.log);
        for node in nodes.iter_mut().skip(1) {
            for m in &first.publish {
                node.on_message(m);
            }
            node.step(&reading_at(1_000), &mut rng);
        }
        for (i, node) in nodes.iter().enumerate() {
            let held = if i < 2 { &r1 } else { &r2 };
            let pair = node.two_records().get(&h);
            assert_eq!(pair.map(|p| &p[0]), Some(held), "member {i}");
            assert!(pair.is_some_and(|p| !p[1].is_repeat_of(&p[0])), "member {i}");
            assert_eq!(node.out_for_term, BTreeSet::from([15]), "member {i}");
            let participants = node.creation.as_ref().map(|c| c.params.participants.clone());
            assert_eq!(participants, Some((0..15).collect::<Vec<Seat>>()), "member {i}");
        }
    }

    /// Each wait a node sends its record again under that wait's index, the
    /// slot over [`schedule::WAIT_SLOTS`], so the copy has new bytes: the
    /// counter is 400 at slot 24,000 and 401 a wait later, and what is
    /// signed is the same. Within one wait the bytes are the same, on a
    /// node started again with the same keys too, so its peers hold them
    /// already: such a node sends at slot 24,119 the bytes sent at 24,060,
    /// and at 24,059 those sent at 24,000.
    #[test]
    fn a_record_sent_again_a_wait_later_has_the_next_waits_counter() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let own = [8u8; 32];
        let cfg = Committee {
            champion_id: [2; 32],
            term: 1,
            seats: 16,
            threshold: 11,
            epoch: 1,
            runner: own,
            ops: Vec::new(),
            wait_ms: 30_000,
            max_per_hour: 10,
        };
        let started = || {
            Service::new(
                cfg.clone(),
                vec![own],
                ServiceKeys::from_bytes(&[3; 64]),
                Box::new(|_, _, _, _| Some([5; 96])),
                Box::new(|_, _, _| true),
                Box::new(|_, _| Ok(())),
                Round1s { saved: Vec::new(), save: Box::new(|_| Ok(())) },
            )
            .unwrap()
        };
        let mut rng = ChaCha20Rng::seed_from_u64(23);
        let mut sent = |node: &mut Service, slot: u64| -> Vec<u8> {
            let reading = Reading { network_id: [1; 32], slot, ..Reading::default() };
            let publish = node.step(&reading, &mut rng).publish;
            assert_eq!(publish.len(), 1, "the record alone: no table, no attempt");
            publish[0].clone()
        };
        let mut node = started();
        let first = sent(&mut node, 24_000);
        let again = sent(&mut node, 24_060);
        assert_eq!(first[RECORD_BYTES..], 400u32.to_be_bytes());
        assert_eq!(again[RECORD_BYTES..], 401u32.to_be_bytes());
        assert_eq!(first[..RECORD_BYTES], again[..RECORD_BYTES]);
        assert_eq!(Record::decode(&first).unwrap(), Record::decode(&again).unwrap());
        assert_eq!(sent(&mut started(), 24_060), again, "started again in the same wait");
        assert_eq!(sent(&mut started(), 24_119), again, "the wait's last slot");
        assert_eq!(sent(&mut started(), 24_059), first, "the wait before");
    }

    /// Copies under other counters of a peer's round 1 and of its record,
    /// as its holder sends them again or any peer relays them: the round 1
    /// is filed once, with no second version kept and no seat out, and the
    /// record again is word from its holder, never a second record.
    #[test]
    fn copies_under_other_counters_are_repeats() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (mut node, peer_msg) = signing_member();
        let peer = [7u8; 32];
        let record = node.records[&peer].clone();
        let mut made = ChaCha20Rng::seed_from_u64(13);
        let (_, body) = SeatDkg::start(attempt_params(0, &(0..16).collect::<Vec<Seat>>()), 8, &mut made).unwrap();
        let e = Envelope::new(round_session(0), Kind::Round1, 8, body, &peer_msg).unwrap();
        node.on_message(&e.encode_with(400).unwrap());
        node.on_message(&e.encode_with(401).unwrap());
        let mut rng = ChaCha20Rng::seed_from_u64(24);
        let mut logs = node.step(&reading_at(1_000), &mut rng).log;
        node.on_message(&e.encode_with(402).unwrap());
        node.on_message(&record.encode_with(402));
        assert!(node.heard_between.contains(&peer));
        logs.extend(node.step(&reading_at(2_000), &mut rng).log);
        let inbox = &node.inboxes[&0];
        assert_eq!(inbox.bodies(Kind::Round1).get(&8), Some(&e.body));
        assert!(inbox.evidence().is_empty() && inbox.cheaters().is_empty());
        assert!(node.out_for_term.is_empty() && node.two_records().is_empty());
        assert!(!logs.iter().any(|l| l.contains("refused") || l.contains("two")), "{logs:?}");
    }

    /// A peer's message over its kind's cap is refused as it comes, and one
    /// at its cap is kept: a round 1 is the threshold's points and a proof,
    /// a result its fixed length, not 60 KiB each.
    #[test]
    fn bodies_over_their_kinds_cap_are_refused() {
        let (mut member, runner) = signing_member();
        for kind in (1..=9).filter_map(Kind::from_code) {
            let cap = crate::wire::body_cap(kind, 16, 11);
            for len in [cap + 1, cap] {
                let e = Envelope::new(round_session(0), kind, 8, vec![1; len], &runner).unwrap();
                member.on_message(&e.encode().unwrap());
            }
            let kept: Vec<usize> = member.early[&(8, kind, 0)].iter().map(|k| k.e.body.len()).collect();
            assert_eq!(kept, [cap], "{kind:?}");
        }
        assert!(crate::wire::body_cap(Kind::Round1, 16, 11) < 1_024);
        assert_eq!(crate::wire::body_cap(Kind::Result, 16, 11), dkg::RESULT_LEN);
    }

    /// A peer that floods the node with messages or records whose
    /// signatures fail fills no log: each cause is said once, per seat and
    /// attempt for a message and per key for a record, and a message of an
    /// attempt the node doesn't file, each of a new number, is not said at
    /// all. With the holder's record here, none of the flood takes a place
    /// among the messages waiting to be filed. A step that can't fix the
    /// seat table says why once.
    #[test]
    fn a_flood_of_bad_signatures_logs_once() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let (mut member, _) = signing_member();
        member.check_record = Box::new(|_: &[u8; 48], _: &B32, sig: &[u8; 96]| *sig == [1; 96]);
        let junk = MessageKey::generate(&mut rand_core::OsRng);
        let keys = ServiceKeys::generate(&mut rand_core::OsRng);
        let (mk, ek) = (keys.message_key().public(), keys.enc_key().public());
        for n in 0..1_000u32 {
            for (seat, attempt) in [(8, 0), (9, 0), (8, 1), (8, 100 + n)] {
                let body = n.to_be_bytes().to_vec();
                let e = Envelope::new(round_session(attempt), Kind::Round1, seat, body, &junk).unwrap();
                member.on_message(&e.encode().unwrap());
            }
            let mut sig = [2u8; 96];
            sig[..4].copy_from_slice(&n.to_be_bytes());
            let r = Record { network_id: [1; 32], key_id: [8; 32], message_key: mk, enc_key: ek, sig };
            member.on_message(&r.encode());
        }
        assert!(member.early.is_empty(), "{:?}", member.early.keys());
        let mut rng = ChaCha20Rng::seed_from_u64(17);
        let mut logs = Vec::new();
        for now_ms in [1_000, 2_000] {
            logs.extend(member.step(&reading_at(now_ms), &mut rng).log);
        }
        let count = |what: &str| logs.iter().filter(|l| l.contains(what)).count();
        assert_eq!(count("refused: its signature fails"), 4, "{logs:?}");
        assert_eq!(count("message of seat 8 refused"), 2, "{logs:?}");
        assert_eq!(count("message of seat 9 refused"), 1, "{logs:?}");
        assert_eq!(count(&format!("record of validator key {} refused", hex(&[8u8; 32]))), 1, "{logs:?}");

        let (mut fresh, _) = signing_member();
        fresh.table = None;
        let draw = DrawFacts { roster_day: 1, mix: [3; 32], start_ms: 0, start_slot: 0, entries: Vec::new() };
        let mut said = Vec::new();
        for now_ms in [1_000, 2_000, 3_000] {
            let reading = Reading { draw: Some(draw.clone()), ..reading_at(now_ms) };
            said.extend(fresh.step(&reading, &mut rng).log);
        }
        assert_eq!(said.iter().filter(|l| l.starts_with("no seat table")).count(), 1, "{said:?}");
    }

    /// The record digest's tag names the Ristretto255 encryption key: a
    /// record signed when that key was an X25519 key doesn't verify.
    #[test]
    fn the_record_digest_is_under_its_own_tag() {
        let (n, k, m, e) = ([1; 32], [2; 32], [3; 32], [4; 32]);
        let under = |tag: &str| Abi::tagged(tag).bytes32(&n).bytes32(&k).bytes32(&m).bytes32(&e).hash();
        assert_eq!(Record::digest(&n, &k, &m, &e), under("6529.ChampionKeysHolder.v2"));
        assert_ne!(Record::digest(&n, &k, &m, &e), under("6529.ChampionKeysHolder.v1"));
    }

    #[test]
    fn the_first_bytes_never_meet_an_envelope_kind() {
        for code in [RECORD, PROPOSAL, crate::lists::ASK] {
            assert_eq!(Kind::from_code(code), None);
        }
    }

    /// What [`largest_held`] takes each type to hold in memory on a 64-bit
    /// target holds it: no type takes more, and an own seat's places in key
    /// creation, counted in full, fit [`SEAT_EXTRA`].
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn the_sizes_counted_in_memory_hold_their_types() {
        let seat = std::mem::size_of::<SeatDkg>()
            + 5 * BLOCK_EXTRA
            + map_entry(2 + std::mem::size_of::<dkg::Created>(), 0)
            + 2 * map_entry(2 + 24, 0)
            + BLOCK_EXTRA;
        let sizes = [
            ("an envelope", std::mem::size_of::<Envelope>(), ENVELOPE_IN_MEMORY),
            ("a waiting message", std::mem::size_of::<Early>(), EARLY_IN_MEMORY),
            ("a proposal", std::mem::size_of::<Proposal>(), PROPOSAL_IN_MEMORY),
            ("an inbox", std::mem::size_of::<Inbox>(), INBOX_IN_MEMORY),
            ("a signing round", std::mem::size_of::<Round>(), ROUND_IN_MEMORY),
            ("a record", std::mem::size_of::<Record>(), RECORD_HELD),
            ("an own seat in key creation", seat, SEAT_EXTRA),
        ];
        for (what, size, counted) in sizes {
            assert!(size <= counted, "{what}: {size} bytes, counted {counted}");
        }
    }

    /// A request the members would refuse in every round is refused as it
    /// is made, and so is one with a name over 64 bytes or one past the 64
    /// waiting: each is said at the next step, and only those that pass
    /// wait.
    #[test]
    fn a_request_the_members_refuse_or_past_the_cap_is_refused_as_it_is_made() {
        let (mut runner, _) = signing_member();
        let elsewhere = SignedTx { network_id: [5; 32], ..SignedTx::decode(&a_transaction()).unwrap() };
        runner.request("large".into(), vec![0; MAX_BODY as usize + 1]);
        runner.request("junk".into(), vec![1, 2, 3]);
        runner.request("elsewhere".into(), elsewhere.encode().unwrap());
        runner.request("op".into(), a_transaction());
        runner.cfg.ops = vec![chain_tx::ops::code::IDENTITY_CREATE];
        runner.request("n".repeat(65), a_transaction());
        runner.network_id = None;
        runner.request("early".into(), a_transaction());
        runner.network_id = Some([1; 32]);
        for i in 0..65 {
            runner.request(format!("r{i}"), a_transaction());
        }
        assert_eq!(runner.requests.len(), 64);
        assert_eq!(runner.requests.front().map(|r| r.0.as_str()), Some("r0"));
        let logs = runner.step(&reading_at(1_000), &mut rand_core::OsRng).log;
        let op = chain_tx::ops::code::IDENTITY_CREATE;
        let refused = [
            "request large: refused: a transaction above 60 KiB".to_string(),
            "request elsewhere: refused: a transaction of another network".into(),
            format!("request op: refused: operation {op} is not one the members sign"),
            "a request named in 65 bytes refused: a name takes at most 64".into(),
            "request early: refused: no network yet: the node has not stepped".into(),
            "request r64: refused: 64 requests wait already".into(),
        ];
        for line in refused {
            assert!(logs.contains(&line), "{line}: {logs:?}");
        }
        assert!(logs[1].starts_with("request junk: refused: the transaction does not decode"), "{logs:?}");
    }

    /// The lines said between steps are kept up to 64 lines and 8 KiB, in
    /// the order said: from the first line past either, they are counted,
    /// not kept, and the next step says how many.
    #[test]
    fn lines_said_between_steps_are_kept_up_to_64_lines_and_8_kib() {
        let (mut member, _) = signing_member();
        member.to_say = vec!["a line".to_string(); 70];
        member.keep_said();
        assert_eq!((member.to_say.len(), member.said_dropped), (64, 6));
        member.to_say = vec!["x".repeat(1_000); 10];
        member.keep_said();
        assert_eq!((member.to_say.len(), member.said_dropped), (8, 8));
        let logs = member.step(&reading_at(1_000), &mut rand_core::OsRng).log;
        let mut said = vec!["x".repeat(1_000); 8];
        said.push("8 more lines said since the last step: not kept".into());
        assert_eq!(logs[..9], said[..]);
        assert_eq!((member.to_say.len(), member.said_dropped), (0, 0));
    }

    /// A place in the queue has room for two messages and no more, as
    /// [`largest_held`] counts it: as a message comes, and as a step keeps
    /// it waiting for its holder's record.
    #[test]
    fn a_place_in_the_queue_has_room_for_two_messages_exactly() {
        let (mut member, _) = signing_member();
        let anyone = MessageKey::generate(&mut rand_core::OsRng);
        let e = Envelope::new(round_session(0), Kind::Commit, 0, vec![1; 10], &anyone).unwrap();
        member.on_message(&e.encode().unwrap());
        assert_eq!(member.early[&(0, Kind::Commit, 0)].capacity(), EARLY_PER_KEY);
        member.step(&reading_at(1_000), &mut rand_core::OsRng);
        assert_eq!(member.early[&(0, Kind::Commit, 0)].capacity(), EARLY_PER_KEY);
    }

    /// The table keeps the roster's BLS keys of its holders and the runner
    /// only: no other entry's record is checked.
    #[test]
    fn the_table_keeps_the_bls_keys_of_its_holders_and_the_runner_only() {
        let (mut fresh, _) = signing_member();
        fresh.table = None;
        let entries: Vec<(RosterEntry, [u8; 48])> =
            (1..=40u8).map(|k| (RosterEntry { key_id: [k; 32], weight: 1 }, [k; 48])).collect();
        let draw = DrawFacts { roster_day: 1, mix: [3; 32], start_ms: 0, start_slot: 0, entries };
        fresh.step(&Reading { draw: Some(draw), ..reading_at(1_000) }, &mut rand_core::OsRng);
        let table = fresh.table.as_ref().expect("a table");
        let kept: BTreeSet<B32> = table.bls.keys().copied().collect();
        let wanted: BTreeSet<B32> = table.holders.iter().copied().chain([[7; 32]]).collect();
        assert_eq!(kept, wanted);
        assert!(kept.len() < 40, "{}", kept.len());
    }
}
