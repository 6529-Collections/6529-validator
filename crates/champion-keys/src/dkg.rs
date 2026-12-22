//! Key creation for one seat.
//!
//! The key creation of the paper that introduced FROST, as the Zcash
//! Foundation's library implements it (RFC 9591 leaves key creation out),
//! with a complaint step of our own around it:
//!
//! 1. Round 1 ([`SeatDkg::start`]): the seat picks a random secret and
//!    publishes `threshold` points that commit to it, with a proof that it
//!    knows the secret. It keeps, in memory only, the seed it made them
//!    from, not the secret, as the participants it deals to are fixed
//!    later, by the first list that holds ([`SeatDkg::follow`]).
//! 2. Round 2 ([`SeatDkg::deal`]): with every participant's round 1 in
//!    hand, the seat makes its round 1 again from its seed for that many
//!    participants, which must give the bytes it sent, and drops the seed.
//!    It checks every other round 1 ([`check_round1`]: it decodes,
//!    holds exactly `threshold` points, and its proof holds), computes a
//!    piece of its secret for every other seat and publishes them all, each
//!    sealed to its receiver's holder ([`crate::encrypt`]). A piece in the
//!    clear is the 32-byte signing share. Anyone can make that check, a
//!    seat in the attempt or not.
//! 3. Check ([`SeatDkg::finish`]): the seat opens its pieces and checks
//!    each against its dealer's round-1 points, after checking each round
//!    2's proof that its dealer knows the secret of its fresh point
//!    ([`crate::encrypt::checked`]). A round 2 that breaks the format (a
//!    fresh point that doesn't decode or is the identity point, pieces of
//!    the wrong length) or whose proof fails counts as missing, and draws
//!    no complaint.
//! 4. Complaints, only if a piece is bad: the receiver publishes the
//!    dealers it complains about ([`complaint_body`]). Each dealer answers
//!    with those pieces in the clear ([`SeatDkg::answer`]), and anyone
//!    checks them ([`check_answer`]). A dealer whose published piece is
//!    still bad, or who doesn't answer, is out, and creation restarts
//!    without it. If the piece is good, the receiver uses it and nobody is
//!    out: nobody else can tell whether the encrypted copy was bad or the
//!    complaint false. The piece is then public, which tells others only
//!    what that receiver already knew.
//! 5. Result: the seat's share of the key and its [`Outcome`], the key and
//!    the transcript hash with the view they come from, which anyone
//!    holding the round 1s computes too ([`outcome_of`]). Every
//!    validator endorses the transcript it saw ([`endorsement_digest`]),
//!    and the chain installs a key only when more than two thirds of the
//!    active weight endorsed the same one. That closes the gap the
//!    library leaves: it assumes every seat saw the same round-1 messages.
//!
//! The library fixes the number of participants in round 1, and every seat
//! needs every other participant's piece. So a seat silent in round 1 or
//! round 2 ends the attempt, and the next one starts with the seats the
//! service then counts as live. A key counts only if at least the floor in
//! force when its attempt started finished it ([`crate::floor`]); the floor
//! is in the transcript hash, so members that read another floor end with
//! another transcript and no key.

use std::collections::BTreeMap;
use std::sync::Arc;

use chain_tx::hash::{keccak256, keccak256_parts, Abi, B32};
use chain_tx::schema::Reader;
use rand_chacha::ChaCha20Rng;
use rand_core::{CryptoRng, RngCore, SeedableRng};
use zeroize::Zeroizing;

use crate::encrypt::{self, SHARE_LEN};
use crate::frost;
use crate::frost::keys::dkg::{round1, round2};
use crate::msgkey::EncKey;
use crate::sign::{KeyShare, PublicPart};
use crate::{culprit_seat, exact, frost_error, identifier, put_bytes, Error, Seat, Session, ToWire, MAX_SEATS};

/// The tag of the transcript hash.
pub const TRANSCRIPT_TAG: &str = "6529.ChampionKeysTranscript.v1";
/// The tag of the endorsement digest, 6529 AI's champions page's.
pub const ENDORSEMENT_TAG: &str = "6529.AI.ChampionKey.v1";

/// One attempt at creating a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkgParams {
    pub session: Session,
    /// The roster day the seats were drawn from.
    pub roster_day: u64,
    /// The seat table's hash (`seats::seat_table_hash`).
    pub seat_table: B32,
    /// The digest of the seats of the first list the attempt follows
    /// ([`crate::lists::seats_hash`]): its participants, each with its
    /// round 1's hash and the record the list names for its holder. The
    /// transcript takes it, and a round 2's pieces and its fresh point's
    /// proof are bound to it ([`DkgParams::context`]). An earlier list with
    /// the same seats that holds later shares it, so a round 2 dealt under
    /// one stands under the other ([`crate::lists::overtake`]); the floor
    /// is read at the start of the list followed.
    pub first_list: B32,
    /// The committee's size, the seat table's length: every participant,
    /// and every seat a round 2 holds a piece for, is below it
    /// ([`crate::encrypt::parse`]).
    pub seats: u16,
    /// The seats taking part, strictly ascending.
    pub participants: Vec<Seat>,
    /// How many seats must sign, fixed by the full committee's size.
    pub threshold: u16,
    /// The fewest participants whose results make the key: the floor in
    /// force when the attempt started, above the threshold.
    pub floor: u16,
}

impl DkgParams {
    pub fn check(&self) -> Result<(), Error> {
        if self.seats > MAX_SEATS || self.participants.len() > usize::from(self.seats) {
            return Err(Error::Params("seat count"));
        }
        if self.threshold < 2 {
            return Err(Error::Params("threshold"));
        }
        if self.participants.len() < usize::from(self.threshold) {
            return Err(Error::TooFewSigners);
        }
        if self.participants.windows(2).any(|w| matches!(w, [a, b] if a >= b)) {
            return Err(Error::Params("participants not strictly ascending"));
        }
        if self.participants.iter().any(|s| *s >= self.seats) {
            return Err(Error::Params("seat number"));
        }
        if self.floor <= self.threshold {
            return Err(Error::Params("floor at or below the threshold"));
        }
        if self.participants.len() < usize::from(self.floor) {
            return Err(Error::Params("fewer participants than the floor"));
        }
        Ok(())
    }

    pub fn is_participant(&self, seat: Seat) -> bool {
        self.participants.binary_search(&seat).is_ok()
    }

    /// The attempt's context, which a round 2's fresh point's proof, its
    /// piece keys and a complaint's proof take after the session
    /// ([`attempt_context`]).
    pub fn context(&self) -> B32 {
        attempt_context(&self.seat_table, &self.first_list)
    }

    /// The next attempt, without the seats `out`, at the same floor.
    pub fn without(&self, out: &[Seat]) -> Result<DkgParams, Error> {
        let attempt = self.session.attempt.checked_add(1).ok_or(Error::Params("attempt"))?;
        let next = DkgParams {
            session: Session { attempt, ..self.session },
            participants: self.participants.iter().copied().filter(|s| !out.contains(s)).collect(),
            ..self.clone()
        };
        next.check()?;
        Ok(next)
    }
}

/// How [`SeatDkg::finish`] ended.
pub enum Finish {
    /// Every piece fit: the seat's share of the key.
    Done(Box<Created>),
    /// Pieces from these dealers were missing from their round 2, did not
    /// decrypt or did not fit: publish a complaint against them.
    Complain(Vec<Seat>),
}

/// A created key, as one seat holds it.
pub struct Created {
    pub share: KeyShare,
    /// The key and the transcript hash this seat ended with, and the view
    /// they come from.
    pub outcome: Outcome,
}

/// The length of a result's body ([`Outcome::encode`]).
pub const RESULT_LEN: usize = 32 + 32 + 2 + 32;

/// What an attempt ends with, from the participants' round-1 bodies: the
/// group key, the transcript hash, and the view they come from, the floor
/// and the hash of those bodies ([`round1s_hash`]). Every node computes it
/// from the round 1s it filed ([`outcome_of`]), with a seat in the attempt
/// or not, and a seat's result is its own. Two outcomes of one view have
/// the same key and transcript, so a result that names this node's view
/// with another key or transcript is a lie its sender signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub group_key: [u8; 32],
    pub transcript: B32,
    pub floor: u16,
    pub round1s: B32,
}

impl Outcome {
    /// A result's body: `group key (32) | transcript (32) | floor (2) |
    /// round-1 hash (32)`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(RESULT_LEN);
        out.extend_from_slice(&self.group_key);
        out.extend_from_slice(&self.transcript);
        out.extend_from_slice(&self.floor.to_be_bytes());
        out.extend_from_slice(&self.round1s);
        out
    }

    pub fn decode(body: &[u8]) -> Result<Outcome, Error> {
        if body.len() != RESULT_LEN {
            return Err(Error::Malformed("result"));
        }
        Ok(Outcome {
            group_key: exact::<32>(&body[..32], "result")?,
            transcript: exact::<32>(&body[32..64], "result")?,
            floor: u16::from_be_bytes(exact::<2>(&body[64..66], "result")?),
            round1s: exact::<32>(&body[66..], "result")?,
        })
    }

    /// Whether `other` comes from the same view: the same floor, and the
    /// same round-1 bodies of the same seats.
    pub fn same_view(&self, other: &Outcome) -> bool {
        self.floor == other.floor && self.round1s == other.round1s
    }
}

/// An attempt's round 1s, kept once a node for all its seats in the
/// attempt ([`SeatDkg::deal_with`]): every participant's body, for the
/// transcript hash, and the library's package of each, checked
/// ([`check_round1`]). Each seat that dealt with them holds a handle to
/// them, not a copy, so a node holding many seats of a large committee
/// holds the committee's round 1s once, not once a seat.
pub struct Round1s {
    bodies: BTreeMap<Seat, Vec<u8>>,
    packages: BTreeMap<frost::Identifier, round1::Package>,
}

impl Round1s {
    /// The package of `seat`'s round 1, if this holds `body` for it.
    fn package(&self, seat: Seat, body: &[u8]) -> Option<&round1::Package> {
        if self.bodies.get(&seat).is_some_and(|kept| kept.as_slice() == body) {
            self.packages.get(&identifier(seat).ok()?)
        } else {
            None
        }
    }

    /// The packages of every participant but `seat`: the library's part 3
    /// takes the other participants' round 1s alone. Made for the call
    /// and dropped after it.
    fn others_than(&self, seat: Seat) -> Result<BTreeMap<frost::Identifier, round1::Package>, Error> {
        let id = identifier(seat)?;
        Ok(self.packages.iter().filter(|(k, _)| **k != id).map(|(k, p)| (*k, p.clone())).collect())
    }
}

/// One seat's key creation.
pub struct SeatDkg {
    params: DkgParams,
    seat: Seat,
    /// The round 1 this seat sent.
    own_round1: Vec<u8>,
    /// The seed its round 1 came from ([`round1_from`]), in memory only,
    /// until it deals: gone with the attempt, or a restart, after which
    /// this seat deals in no round 2 of the attempt.
    seed: Option<Zeroizing<[u8; 32]>>,
    round2_secret: Option<round2::SecretPackage>,
    /// The attempt's round 1s, once this seat dealt: a handle to the ones
    /// its node's seats share ([`SeatDkg::deal_with`]).
    round1s: Option<Arc<Round1s>>,
    /// The pieces this seat dealt, in the clear, kept to answer
    /// complaints until the key is installed.
    dealt: BTreeMap<Seat, Zeroizing<[u8; SHARE_LEN]>>,
}

impl SeatDkg {
    /// Round 1: picks the seat's seed, and from it its secret. Returns the
    /// round-1 body to publish. The participants are the attempt's at its
    /// start; the round 1 doesn't depend on how many there are
    /// ([`round1_from`]), so it stands when a first list fixes them
    /// ([`SeatDkg::follow`]).
    pub fn start<R: RngCore + CryptoRng>(
        params: DkgParams,
        seat: Seat,
        rng: &mut R,
    ) -> Result<(SeatDkg, Vec<u8>), Error> {
        params.check()?;
        if !params.is_participant(seat) {
            return Err(Error::Params("not a participant"));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut seed[..]);
        let (_, body) = round1_from(&seed, seat, participant_count(&params)?, params.threshold)?;
        let dkg = SeatDkg {
            params,
            seat,
            own_round1: body.clone(),
            seed: Some(seed),
            round2_secret: None,
            round1s: None,
            dealt: BTreeMap::new(),
        };
        Ok((dkg, body))
    }

    pub fn seat(&self) -> Seat {
        self.seat
    }

    /// The attempt's round 1s this seat dealt with: its node's one copy
    /// ([`SeatDkg::deal_with`]).
    pub fn round1s(&self) -> Option<&Arc<Round1s>> {
        self.round1s.as_ref()
    }

    pub fn params(&self) -> &DkgParams {
        &self.params
    }

    /// Takes the attempt's params as the first list that holds fixes them,
    /// before this seat deals: its participants, the digest of its seats and
    /// the floor read at its start. Refused unless they are the same
    /// attempt, roster day, seat table, committee and threshold, with this
    /// seat among the participants, and once this seat dealt. The round 1
    /// it sent stands; it deals from its seed for the list's count.
    pub fn follow(&mut self, params: DkgParams) -> Result<(), Error> {
        params.check()?;
        let p = &self.params;
        let same = params.session == p.session
            && params.roster_day == p.roster_day
            && params.seat_table == p.seat_table
            && params.seats == p.seats
            && params.threshold == p.threshold;
        if !same {
            return Err(Error::Params("a list of another attempt or committee"));
        }
        if !params.is_participant(self.seat) {
            return Err(Error::Params("not a participant"));
        }
        if self.seed.is_none() {
            return Err(Error::Params("round 2 already dealt"));
        }
        self.params = params;
        Ok(())
    }

    /// Takes the params of the first list that holds now, after this seat
    /// dealt under another of the attempt that names the same seats with
    /// the same messages and records ([`crate::lists::kept_params`]): what
    /// it dealt stands, and only the floor, read at the start of the list
    /// that holds now, may differ. Refused if anything else differs, or if
    /// the params fail their check.
    pub fn keep(&mut self, params: DkgParams) -> Result<(), Error> {
        params.check()?;
        if (DkgParams { floor: self.params.floor, ..params.clone() }) != self.params {
            return Err(Error::Params("a list that keeps other params than the floor"));
        }
        self.params = params;
        Ok(())
    }

    /// Round 2, with every participant's round-1 body (this seat's own
    /// included) and the encryption key of every other seat's holder.
    /// Makes this seat's round 1 again from its seed for the participants
    /// now ([`round1_from`]) and drops the seed, so it deals once. The
    /// round 1 made again must be the bytes this seat sent: if not, it
    /// deals nothing, and sends no other round 1, which would be two
    /// versions of one message. Then checks every other participant's
    /// round 1, in seat order
    /// ([`check_round1`]), so the first that fails is
    /// [`Error::BadRound1`] naming its seat and the library's part 2 never
    /// meets a commitment of the wrong length, which it refuses naming
    /// nobody. Then returns the round-2 body: a piece for every other
    /// seat, each sealed to its receiver's holder.
    ///
    /// `round1s` holds the attempt's round 1s once for all of this node's
    /// seats ([`Round1s`]). A round 1 found there with the same body was
    /// checked as it was put there, and is taken from there. The first
    /// seat to deal puts them there, every participant's, its own included,
    /// and each seat keeps a handle to them for its check and result
    /// ([`SeatDkg::finish`]). A seat that deals with round 1s other than
    /// the ones there puts its own there in their place.
    pub fn deal_with<R: RngCore + CryptoRng>(
        &mut self,
        round1_bodies: &BTreeMap<Seat, Vec<u8>>,
        round1s: &mut Option<Arc<Round1s>>,
        holder_keys: &BTreeMap<Seat, [u8; 32]>,
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        let seed = self.seed.take().ok_or(Error::Params("round 2 already dealt"))?;
        let (secret, again) = round1_from(&seed, self.seat, participant_count(&self.params)?, self.params.threshold)?;
        drop(seed);
        if again != self.own_round1 {
            return Err(Error::Params("this seat's round 1 made again from its seed differs from the one it sent"));
        }
        let mut bodies = BTreeMap::new();
        let mut others = BTreeMap::new();
        for &s in &self.params.participants {
            let body = round1_bodies.get(&s).ok_or(Error::Missing { seat: s })?;
            if s == self.seat {
                if *body != self.own_round1 {
                    return Err(Error::Params("this seat's round 1 differs from the one it published"));
                }
            } else {
                let known = round1s.as_deref().and_then(|r| r.package(s, body)).cloned();
                let package = known.map_or_else(|| check_round1(self.params.threshold, s, body), Ok)?;
                others.insert(identifier(s)?, package);
            }
            bodies.insert(s, body.clone());
        }
        let shared = if let Some(kept) = round1s.clone().filter(|r| r.bodies == bodies) {
            kept
        } else {
            let mut packages = others.clone();
            let own = check_round1(self.params.threshold, self.seat, &self.own_round1)?;
            packages.insert(identifier(self.seat)?, own);
            let made = Arc::new(Round1s { bodies, packages });
            *round1s = Some(Arc::clone(&made));
            made
        };
        let participants = self.params.participants.iter().copied();
        let (secret2, outgoing) =
            frost::keys::dkg::part2(secret, &others).map_err(|e| match culprit_seat(&e, participants) {
                Some(seat) => Error::BadRound1 { seat },
                None => frost_error(e),
            })?;
        let mut plain: BTreeMap<Seat, Zeroizing<[u8; SHARE_LEN]>> = BTreeMap::new();
        for &s in &self.params.participants {
            if s == self.seat {
                continue;
            }
            let package = outgoing.get(&identifier(s)?).ok_or(Error::Frost("no piece for a participant".into()))?;
            plain.insert(s, share_bytes(package)?);
        }
        let body = {
            let mut pieces = Vec::with_capacity(plain.len());
            for (s, bytes) in &plain {
                let holder_key = *holder_keys.get(s).ok_or(Error::Missing { seat: *s })?;
                pieces.push(encrypt::Piece { receiver: *s, holder_key, share: bytes });
            }
            encrypt::seal(rng, &self.params.session, &self.params.context(), self.seat, &pieces)?
        };
        self.round1s = Some(shared);
        self.round2_secret = Some(secret2);
        self.dealt = plain;
        Ok(body)
    }

    /// [`SeatDkg::deal_with`] for a seat that deals alone, as a node with
    /// one seat does: the round 1s it keeps are its own.
    pub fn deal<R: RngCore + CryptoRng>(
        &mut self,
        round1_bodies: &BTreeMap<Seat, Vec<u8>>,
        holder_keys: &BTreeMap<Seat, [u8; 32]>,
        rng: &mut R,
    ) -> Result<Vec<u8>, Error> {
        self.deal_with(round1_bodies, &mut None, holder_keys, rng)
    }

    /// Check and result, with every other participant's round-2 body and
    /// the pieces dealers published in answer to this seat's complaints,
    /// by dealer. An answered piece must fit, or its dealer is out. A
    /// round 2 that breaks the format or whose fresh point's proof fails
    /// is [`Error::Missing`] ([`crate::encrypt::checked`]).
    pub fn finish(
        &self,
        round2_bodies: &BTreeMap<Seat, Vec<u8>>,
        key: &EncKey,
        answers: &BTreeMap<Seat, Vec<u8>>,
    ) -> Result<Finish, Error> {
        let secret = self.round2_secret.as_ref().ok_or(Error::Params("round 2 not dealt yet"))?;
        let round1s = self.round1s.as_deref().ok_or(Error::Params("round 2 not dealt yet"))?;
        let mut received = BTreeMap::new();
        let mut complaints = Vec::new();
        let mut unchecked = Vec::new();
        for &d in &self.params.participants {
            if d == self.seat {
                continue;
            }
            if let Some(piece) = answers.get(&d) {
                let package = package_of(piece).ok_or(Error::DealerOut { dealer: d })?;
                if !piece_fits(self.seat, &package, self.round1_of(d)?)? {
                    return Err(Error::DealerOut { dealer: d });
                }
                received.insert(identifier(d)?, package);
                continue;
            }
            let body = round2_bodies.get(&d).ok_or(Error::Missing { seat: d })?;
            let p = &self.params;
            let opened = encrypt::open(&p.session, &p.context(), d, self.seat, key, body, p.seats)
                .map_err(|_| Error::Missing { seat: d })?;
            match opened.and_then(|share| package_of(&share[..])) {
                Some(package) => {
                    received.insert(identifier(d)?, package);
                    unchecked.push(d);
                }
                None => complaints.push(d),
            }
        }
        let mut failure = None;
        if complaints.is_empty() {
            match frost::keys::dkg::part3(secret, &round1s.others_than(self.seat)?, &received) {
                Ok((key_package, public)) => {
                    let share = KeyShare::new(self.seat, key_package, PublicPart::new(public)?)?;
                    let outcome = Outcome {
                        group_key: share.group_key(),
                        transcript: transcript_hash(&self.params, &round1s.bodies)?,
                        floor: self.params.floor,
                        round1s: round1s_hash(&self.params, &round1s.bodies)?,
                    };
                    return Ok(Finish::Done(Box::new(Created { share, outcome })));
                }
                Err(e) => failure = Some(e),
            }
        }
        // Check the pieces one by one, so one complaint names every bad
        // dealer.
        for d in unchecked {
            let package = received.get(&identifier(d)?).ok_or(Error::Missing { seat: d })?;
            if !piece_fits(self.seat, package, self.round1_of(d)?)? {
                complaints.push(d);
            }
        }
        if complaints.is_empty() {
            return Err(failure
                .map_or_else(|| Error::Frost("key creation failed with every piece fitting".into()), frost_error));
        }
        complaints.sort_unstable();
        Ok(Finish::Complain(complaints))
    }

    /// The dealer's answer to complaints against it: each complainer's
    /// piece in the clear, `count (4) | count x (seat (2) | piece)`.
    pub fn answer(&self, complainers: &[Seat]) -> Result<Vec<u8>, Error> {
        let mut seats = complainers.to_vec();
        seats.sort_unstable();
        seats.dedup();
        let count = u32::try_from(seats.len()).map_err(|_| Error::Params("complainers"))?;
        let mut out = count.to_be_bytes().to_vec();
        for s in seats {
            let piece = self.dealt.get(&s).ok_or(Error::Params("no piece dealt to that seat"))?;
            out.extend_from_slice(&s.to_be_bytes());
            put_bytes(&mut out, &piece[..])?;
        }
        Ok(out)
    }

    fn round1_of(&self, dealer: Seat) -> Result<&round1::Package, Error> {
        let id = identifier(dealer)?;
        self.round1s.as_deref().and_then(|r| r.packages.get(&id)).ok_or(Error::Missing { seat: dealer })
    }
}

/// A seat's round 1 from its seed: the library's part 1, for `n`
/// participants and `threshold` points, drawing from a ChaCha20 stream the
/// seed keys. Returns the round-1 secret and the body. The body doesn't
/// depend on `n`: in frost-core 2.2.0, part 1 draws the secret, the
/// threshold's coefficients and the proof's nonce from the stream alone,
/// the points are the generator times those, and the proof takes the
/// seat's identifier, the points and the nonce; `n` is only checked, at
/// least the threshold, and kept in the secret, whose count part 2 checks
/// against the round 1s it is given (`keys/dkg.rs` part1 and part2's count
/// check, `keys.rs` generate_secret_polynomial). So one seed gives one
/// round 1 for every count from the threshold up, and the secret for the
/// count it is made for. The stream's state holds the seed while part 1
/// runs and isn't wiped; the seed is.
fn round1_from(
    seed: &Zeroizing<[u8; 32]>,
    seat: Seat,
    n: u16,
    threshold: u16,
) -> Result<(round1::SecretPackage, Vec<u8>), Error> {
    let stream = ChaCha20Rng::from_seed(**seed);
    let (secret, package) = frost::keys::dkg::part1(identifier(seat)?, n, threshold, stream).map_err(frost_error)?;
    Ok((secret, package.serialize().to_wire()?))
}

/// How many seats take part in `params`' attempt.
fn participant_count(params: &DkgParams) -> Result<u16, Error> {
    u16::try_from(params.participants.len()).map_err(|_| Error::Params("seat count"))
}

/// A round-2 package's piece in the clear: its signing share.
fn share_bytes(package: &round2::Package) -> Result<Zeroizing<[u8; SHARE_LEN]>, Error> {
    let bytes = Zeroizing::new(package.signing_share().serialize().to_wire()?);
    if bytes.len() != SHARE_LEN {
        return Err(Error::Frost("a signing share not of 32 bytes".into()));
    }
    let mut out = Zeroizing::new([0u8; SHARE_LEN]);
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// A piece in the clear as the library's round-2 package, or None when it
/// is no canonical scalar.
fn package_of(share: &[u8]) -> Option<round2::Package> {
    let share = frost::keys::SigningShare::deserialize(share).ok()?;
    Some(round2::Package::new(share))
}

/// Whether a piece fits its dealer's round-1 points at the receiver's
/// identifier. (`clone`: the share type is `Copy` in some of the library's
/// versions and not in others.)
#[allow(clippy::clone_on_copy)]
fn piece_fits(receiver: Seat, piece: &round2::Package, dealer_round1: &round1::Package) -> Result<bool, Error> {
    let share = frost::keys::SecretShare::new(
        identifier(receiver)?,
        piece.signing_share().clone(),
        dealer_round1.commitment().clone(),
    );
    Ok(share.verify().is_ok())
}

/// Anyone: whether the piece a dealer published for a complainer fits the
/// dealer's round-1 points. True: the complainer uses it and nobody is out.
/// False: the dealer is out.
pub fn check_answer(dealer_round1: &[u8], complainer: Seat, piece: &[u8]) -> Result<bool, Error> {
    let round1 = round1::Package::deserialize(dealer_round1).map_err(|_| Error::Malformed("round 1 body"))?;
    let Some(piece) = package_of(piece) else {
        return Ok(false);
    };
    piece_fits(complainer, &piece, &round1)
}

/// A complaint's body: `count (4) | count x dealer (2)`.
pub fn complaint_body(dealers: &[Seat]) -> Result<Vec<u8>, Error> {
    let count = u32::try_from(dealers.len()).map_err(|_| Error::Params("dealers"))?;
    let mut out = count.to_be_bytes().to_vec();
    for d in dealers {
        out.extend_from_slice(&d.to_be_bytes());
    }
    Ok(out)
}

pub fn parse_complaint(body: &[u8]) -> Result<Vec<Seat>, Error> {
    let bad = |_: u16| Error::Malformed("complaint");
    let mut r = Reader::new(body);
    let count = r.len_prefix(u32::from(MAX_SEATS)).map_err(bad)?;
    let mut dealers = Vec::with_capacity(count);
    for _ in 0..count {
        dealers.push(r.u16().map_err(bad)?);
    }
    r.finish().map_err(bad)?;
    Ok(dealers)
}

/// A dealer's answer, parsed: each complainer's piece. The complainers'
/// seats rise, as [`SeatDkg::answer`] writes them, so an answer has one
/// encoding: a seat repeated or out of order is malformed.
pub fn parse_answer(body: &[u8]) -> Result<BTreeMap<Seat, Vec<u8>>, Error> {
    let bad = |_: u16| Error::Malformed("answer");
    let mut r = Reader::new(body);
    let count = r.len_prefix(u32::from(MAX_SEATS)).map_err(bad)?;
    let mut pieces = BTreeMap::new();
    for _ in 0..count {
        let seat = r.u16().map_err(bad)?;
        if pieces.last_key_value().is_some_and(|(last, _)| seat <= *last) {
            return Err(Error::Malformed("answer"));
        }
        let len = r.len_prefix(1024).map_err(bad)?;
        pieces.insert(seat, r.take(len).map_err(bad)?.to_vec());
    }
    r.finish().map_err(bad)?;
    Ok(pieces)
}

/// Each participant's round-1 word, in seat order: `keccak(seat ||
/// body)`.
fn round1_words(params: &DkgParams, round1_bodies: &BTreeMap<Seat, Vec<u8>>) -> Result<Vec<B32>, Error> {
    let mut words = Vec::with_capacity(params.participants.len());
    for s in &params.participants {
        let body = round1_bodies.get(s).ok_or(Error::Missing { seat: *s })?;
        words.push(keccak256_parts(&[&s.to_be_bytes()[..], &body[..]]));
    }
    Ok(words)
}

/// The hash of the participants' round-1 bodies: keccak over their words
/// in seat order, the words the transcript hash takes. It binds the seats
/// as well as the bodies.
pub fn round1s_hash(params: &DkgParams, round1_bodies: &BTreeMap<Seat, Vec<u8>>) -> Result<B32, Error> {
    Ok(keccak256(&round1_words(params, round1_bodies)?.concat()))
}

/// Anyone, a seat in the attempt or not: `body` checked as the round 1 of
/// `seat` in an attempt whose threshold is `threshold`, and the library's
/// package if it holds. It must decode, its commitment must hold exactly
/// `threshold` points, and its proof of knowledge must hold for the seat's
/// identifier. Any failure is [`Error::BadRound1`] naming the seat: a false
/// round 1 its dealer signed. The library's part 2 refuses a commitment of
/// another length with an error that names no seat, and its sum of the
/// commitments takes the first one's length, so without this check one
/// seat's round 1 of the wrong length, with a proof that holds, could end
/// every attempt with nobody out.
pub fn check_round1(threshold: u16, seat: Seat, body: &[u8]) -> Result<round1::Package, Error> {
    let bad = || Error::BadRound1 { seat };
    let id = identifier(seat)?;
    let package = round1::Package::deserialize(body).map_err(|_| bad())?;
    let points = package.commitment().serialize().map_err(|_| bad())?.len();
    if points != usize::from(threshold) {
        return Err(bad());
    }
    if !proof_holds(id, &package) {
        return Err(bad());
    }
    Ok(package)
}

/// Whether a round 1's proof of knowledge holds for the identifier `id`:
/// the library's own check, the one its part 2 runs on every round 1 it
/// takes, so this check and part 2's never disagree. frost-core's
/// `internals` feature makes it public, at the version pinned exactly.
fn proof_holds(id: frost::Identifier, package: &round1::Package) -> bool {
    frost_core::keys::dkg::verify_proof_of_knowledge(id, package.commitment(), package.proof_of_knowledge()).is_ok()
}

/// The group key the participants' round 1s make: the sum of their
/// constant points, which the library's part 3 computes for each seat.
/// Every round 1 is checked first, in seat order ([`check_round1`]), so
/// no point of a commitment of the wrong length is left out of the sum
/// unseen, and a node with no seat ends the attempt at a false round 1
/// as a seat's round 2 does ([`SeatDkg::deal`]): the first that fails is
/// [`Error::BadRound1`] naming its seat.
pub fn group_key_of(params: &DkgParams, round1_bodies: &BTreeMap<Seat, Vec<u8>>) -> Result<[u8; 32], Error> {
    let mut packages = BTreeMap::new();
    for &s in &params.participants {
        let body = round1_bodies.get(&s).ok_or(Error::Missing { seat: s })?;
        let package = check_round1(params.threshold, s, body)?;
        packages.insert(identifier(s)?, package);
    }
    let commitments: BTreeMap<frost::Identifier, _> = packages.iter().map(|(id, p)| (*id, p.commitment())).collect();
    let public = frost::keys::PublicKeyPackage::from_dkg_commitments(&commitments).map_err(frost_error)?;
    Ok(PublicPart::new(public)?.group_key())
}

/// The outcome of an attempt from its participants' round-1 bodies
/// ([`Outcome`]).
pub fn outcome_of(params: &DkgParams, round1_bodies: &BTreeMap<Seat, Vec<u8>>) -> Result<Outcome, Error> {
    Ok(Outcome {
        group_key: group_key_of(params, round1_bodies)?,
        transcript: transcript_hash(params, round1_bodies)?,
        floor: params.floor,
        round1s: round1s_hash(params, round1_bodies)?,
    })
}

/// An attempt's context: keccak-256 of the seat table's hash and the digest
/// of the seats of the first list the attempt follows
/// ([`crate::lists::seats_hash`]). A round 2's fresh point's proof and its
/// piece keys take it ([`crate::encrypt`]), as a complaint's proof does
/// ([`crate::complaint`]), so a round 2 made under one first list fails its
/// check under any that names other seats, messages or records: a dealer
/// can't carry its round 2 to such a list, of this attempt or another.
pub fn attempt_context(seat_table: &B32, first_list: &B32) -> B32 {
    keccak256_parts(&[&seat_table[..], &first_list[..]])
}

/// The transcript hash: the attempt's parameters and every participant's
/// round-1 body, in seat order, with the seat table and the first list.
pub fn transcript_hash(params: &DkgParams, round1_bodies: &BTreeMap<Seat, Vec<u8>>) -> Result<B32, Error> {
    let words = round1_words(params, round1_bodies)?;
    Ok(Abi::tagged(TRANSCRIPT_TAG)
        .bytes32(&params.session.network_id)
        .bytes32(&params.session.champion_id)
        .uint(u128::from(params.session.term))
        .uint(u128::from(params.session.attempt))
        .uint(u128::from(params.roster_day))
        .bytes32(&params.seat_table)
        .bytes32(&params.first_list)
        .uint(u128::from(params.threshold))
        .uint(u128::from(params.floor))
        .hash_with_words(&words))
}

/// What each validator signs with its roster key to endorse a new key,
/// 6529 AI's champions page's digest: `H("6529.AI.ChampionKey.v1",
/// NETWORK_ID, championId, term, rosterDay, keccak256(newKey),
/// transcriptHash)`.
pub fn endorsement_digest(params: &DkgParams, group_key: &[u8; 32], transcript: &B32) -> B32 {
    Abi::tagged(ENDORSEMENT_TAG)
        .bytes32(&params.session.network_id)
        .bytes32(&params.session.champion_id)
        .uint(u128::from(params.session.term))
        .uint(u128::from(params.roster_day))
        .bytes32(&keccak256(group_key))
        .bytes32(transcript)
        .hash()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(participants: Vec<Seat>, threshold: u16) -> DkgParams {
        DkgParams {
            session: Session { network_id: [1; 32], champion_id: [2; 32], term: 1, attempt: 0 },
            roster_day: 20_400,
            seat_table: [3; 32],
            first_list: [5; 32],
            seats: MAX_SEATS,
            participants,
            threshold,
            floor: threshold + 1,
        }
    }

    #[test]
    fn parameters_are_checked() {
        assert!(params((0..16).collect(), 11).check().is_ok());
        assert_eq!(params((0..10).collect(), 11).check(), Err(Error::TooFewSigners));
        assert_eq!(params(vec![0, 2, 1], 2).check(), Err(Error::Params("participants not strictly ascending")));
        assert_eq!(params(vec![0, 1, 1], 2).check(), Err(Error::Params("participants not strictly ascending")));
        assert_eq!(params(vec![0, 1, MAX_SEATS], 2).check(), Err(Error::Params("seat number")));
        let sixteen = |participants: Vec<Seat>| DkgParams { seats: 16, ..params(participants, 11) };
        assert!(sixteen((0..16).collect()).check().is_ok());
        assert_eq!(sixteen((1..17).collect()).check(), Err(Error::Params("seat number")));
        assert_eq!(sixteen((0..17).collect()).check(), Err(Error::Params("seat count")));
        assert_eq!(
            DkgParams { seats: MAX_SEATS + 1, ..params(vec![0, 1], 2) }.check(),
            Err(Error::Params("seat count"))
        );
        assert_eq!(params(vec![0, 1], 1).check(), Err(Error::Params("threshold")));
        let next = params((0..16).collect(), 11).without(&[3, 9]).unwrap();
        assert_eq!(next.session.attempt, 1);
        assert_eq!(next.participants.len(), 14);
        assert!(!next.is_participant(3) && !next.is_participant(9) && next.is_participant(4));
        assert_eq!(params((0..12).collect(), 11).without(&[0, 1]), Err(Error::TooFewSigners));
        let mut at = params((0..16).collect(), 11);
        at.floor = at.threshold;
        assert_eq!(at.check(), Err(Error::Params("floor at or below the threshold")));
        let mut above = params((0..16).collect(), 11);
        above.floor = 17;
        assert_eq!(above.check(), Err(Error::Params("fewer participants than the floor")));
        assert_eq!(
            params((0..12).collect(), 11).without(&[0]),
            Err(Error::Params("fewer participants than the floor"))
        );
    }

    #[test]
    fn complaints_and_answers_round_trip() {
        let body = complaint_body(&[2, 7]).unwrap();
        assert_eq!(parse_complaint(&body).unwrap(), vec![2, 7]);
        assert!(parse_complaint(&body[..body.len() - 1]).is_err());
        let mut answer = 1u32.to_be_bytes().to_vec();
        answer.extend_from_slice(&4u16.to_be_bytes());
        put_bytes(&mut answer, b"piece").unwrap();
        assert_eq!(parse_answer(&answer).unwrap().get(&4).map(Vec::as_slice), Some(&b"piece"[..]));
        answer.push(0);
        assert!(parse_answer(&answer).is_err());
    }

    /// An answer's seats rise: one that names a seat twice, or names
    /// seats out of order, is malformed, so each answer has one encoding.
    #[test]
    fn an_answer_with_seats_repeated_or_out_of_order_is_malformed() {
        let answer = |seats: &[Seat]| {
            let mut out = u32::try_from(seats.len()).unwrap().to_be_bytes().to_vec();
            for s in seats {
                out.extend_from_slice(&s.to_be_bytes());
                put_bytes(&mut out, b"piece").unwrap();
            }
            out
        };
        let rising = parse_answer(&answer(&[2, 4, 7])).unwrap();
        assert_eq!(rising.into_keys().collect::<Vec<Seat>>(), [2, 4, 7]);
        for seats in [&[4, 4][..], &[4, 2], &[2, 7, 4], &[2, 4, 4]] {
            assert_eq!(parse_answer(&answer(seats)), Err(Error::Malformed("answer")), "{seats:?}");
        }
    }

    #[test]
    fn the_digests_bind_every_field() {
        let p = params((0..16).collect(), 11);
        let bodies: BTreeMap<Seat, Vec<u8>> = (0..16).map(|s| (s, vec![s as u8; 8])).collect();
        let t = transcript_hash(&p, &bodies).unwrap();
        let mut changed = bodies.clone();
        changed.insert(5, vec![0; 8]);
        assert_ne!(transcript_hash(&p, &changed).unwrap(), t);
        assert_ne!(transcript_hash(&p.without(&[15]).unwrap(), &bodies).unwrap(), t);
        let mut higher = p.clone();
        higher.floor += 1;
        assert_ne!(transcript_hash(&higher, &bodies).unwrap(), t, "the floor is bound");
        let other_list = DkgParams { first_list: [6; 32], ..p.clone() };
        assert_ne!(transcript_hash(&other_list, &bodies).unwrap(), t, "the first list is bound");
        let mut missing = bodies.clone();
        missing.remove(&5);
        assert_eq!(transcript_hash(&p, &missing), Err(Error::Missing { seat: 5 }));
        let d = endorsement_digest(&p, &[9; 32], &t);
        assert_ne!(endorsement_digest(&p, &[8; 32], &t), d);
        assert_ne!(endorsement_digest(&p, &[9; 32], &[0; 32]), d);
    }

    /// A round 2 is bound to the first list its attempt follows: its fresh
    /// point's proof checks, and its pieces open, under that list's
    /// context, and it fails its check under another list's or another
    /// seat table's.
    #[test]
    fn a_round_2_is_bound_to_its_first_list() {
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let p = params((0..3).collect(), 2);
        let mut dkgs = Vec::new();
        let mut round1 = BTreeMap::new();
        for s in 0..3 {
            let (dkg, body) = SeatDkg::start(p.clone(), s, &mut rng).unwrap();
            round1.insert(s, body);
            dkgs.push(dkg);
        }
        let keys: BTreeMap<Seat, EncKey> = (0..3).map(|s| (s, EncKey::generate(&mut rng))).collect();
        let holder_keys: BTreeMap<Seat, [u8; 32]> = keys.iter().map(|(s, k)| (*s, k.public())).collect();
        let body = dkgs[0].deal(&round1, &holder_keys, &mut rng).unwrap();
        assert!(encrypt::checked(&p.session, &p.context(), 0, &body, p.seats).is_ok());
        let one: Seat = 1;
        assert!(encrypt::open(&p.session, &p.context(), 0, one, &keys[&one], &body, p.seats).unwrap().is_some());
        let other_list = DkgParams { first_list: [6; 32], ..p.clone() };
        assert!(encrypt::checked(&p.session, &other_list.context(), 0, &body, p.seats).is_err());
        let other_table = DkgParams { seat_table: [8; 32], ..p.clone() };
        assert!(encrypt::checked(&p.session, &other_table.context(), 0, &body, p.seats).is_err());
    }

    /// One seed gives one round 1, the same bytes for any count of
    /// participants from the threshold up: so a seat made again from its
    /// seed for the count a first list fixes sends no second version.
    /// Another seed gives another round 1.
    #[test]
    fn one_seed_gives_one_round_1_for_every_count_from_the_threshold() {
        let mut seed = Zeroizing::new([0u8; 32]);
        seeded(40).fill_bytes(&mut seed[..]);
        let (_, sent) = round1_from(&seed, 4, 16, 11).unwrap();
        assert!(check_round1(11, 4, &sent).is_ok());
        for n in [11, 12, 15, 128] {
            assert_eq!(round1_from(&seed, 4, n, 11).unwrap().1, sent, "{n} participants");
        }
        assert_ne!(round1_from(&Zeroizing::new([1; 32]), 4, 16, 11).unwrap().1, sent);
    }

    /// Sixteen seats send round 1s; the first list that holds names twelve.
    /// Each listed seat follows the list and deals from its seed to the
    /// eleven others, under the list's context, with the round 1 it sent.
    #[test]
    fn a_seat_deals_from_its_seed_to_the_seats_its_first_list_names() {
        let mut rng = seeded(41);
        let p = params((0..16).collect(), 11);
        let list = DkgParams { participants: (0..12).collect(), first_list: [6; 32], floor: 12, ..p.clone() };
        let mut dkgs = Vec::new();
        let mut round1 = BTreeMap::new();
        for s in 0..16 {
            let (dkg, body) = SeatDkg::start(p.clone(), s, &mut rng).unwrap();
            round1.insert(s, body);
            dkgs.push(dkg);
        }
        round1.retain(|s, _| list.is_participant(*s));
        let keys: BTreeMap<Seat, [u8; 32]> = (0..12).map(|s| (s, EncKey::generate(&mut rng).public())).collect();
        for dkg in dkgs.iter_mut().take(12) {
            dkg.follow(list.clone()).unwrap();
            let seat = dkg.seat();
            let body = dkg.deal(&round1, &keys, &mut rng).unwrap();
            assert!(encrypt::checked(&list.session, &list.context(), seat, &body, list.seats).is_ok(), "seat {seat}");
        }
    }

    /// A seat whose round 1, made again from its seed, isn't the one it
    /// sent deals nothing; nor does any seat a second time, or under
    /// another attempt's list, or a list that leaves it out.
    #[test]
    fn a_seat_deals_once_and_only_with_the_round_1_it_sent() {
        let mut rng = seeded(42);
        let p = params((0..4).collect(), 2);
        let mut round1 = BTreeMap::new();
        let mut dkgs = Vec::new();
        for s in 0..4 {
            let (dkg, body) = SeatDkg::start(p.clone(), s, &mut rng).unwrap();
            round1.insert(s, body);
            dkgs.push(dkg);
        }
        let keys: BTreeMap<Seat, [u8; 32]> = (0..4).map(|s| (s, EncKey::generate(&mut rng).public())).collect();
        let next = DkgParams { session: Session { attempt: 1, ..p.session }, ..p.clone() };
        assert_eq!(dkgs[0].follow(next), Err(Error::Params("a list of another attempt or committee")));
        let without = DkgParams { participants: vec![1, 2, 3], ..p.clone() };
        assert_eq!(dkgs[0].follow(without), Err(Error::Params("not a participant")));

        dkgs[0].seed = Some(Zeroizing::new([9; 32]));
        let differs = Err(Error::Params("this seat's round 1 made again from its seed differs from the one it sent"));
        assert_eq!(dkgs[0].deal(&round1, &keys, &mut rng), differs);
        assert_eq!(dkgs[0].deal(&round1, &keys, &mut rng), Err(Error::Params("round 2 already dealt")));

        assert!(dkgs[1].deal(&round1, &keys, &mut rng).is_ok());
        assert_eq!(dkgs[1].deal(&round1, &keys, &mut rng), Err(Error::Params("round 2 already dealt")));
        assert_eq!(dkgs[1].follow(p.clone()), Err(Error::Params("round 2 already dealt")));
    }

    /// A seat that dealt takes the params of a list that keeps what it
    /// dealt ([`SeatDkg::keep`]), whose floor may differ, and nothing more:
    /// not another first list, other participants, or a floor its
    /// participants fall short of.
    #[test]
    fn a_seat_that_dealt_keeps_another_floor_and_nothing_else() {
        let mut rng = seeded(43);
        let p = params((0..4).collect(), 2);
        let mut round1 = BTreeMap::new();
        let mut dkgs = Vec::new();
        for s in 0..4 {
            let (dkg, body) = SeatDkg::start(p.clone(), s, &mut rng).unwrap();
            round1.insert(s, body);
            dkgs.push(dkg);
        }
        let keys: BTreeMap<Seat, [u8; 32]> = (0..4).map(|s| (s, EncKey::generate(&mut rng).public())).collect();
        assert!(dkgs[1].deal(&round1, &keys, &mut rng).is_ok());
        let higher = DkgParams { floor: 4, ..p.clone() };
        assert_eq!(dkgs[1].keep(higher.clone()), Ok(()));
        assert_eq!(dkgs[1].params(), &higher);
        let other = Err(Error::Params("a list that keeps other params than the floor"));
        assert_eq!(dkgs[1].keep(DkgParams { first_list: [6; 32], ..p.clone() }), other);
        assert_eq!(dkgs[1].keep(DkgParams { participants: vec![0, 1, 2], ..p.clone() }), other);
        let short = Err(Error::Params("fewer participants than the floor"));
        assert_eq!(dkgs[1].keep(DkgParams { floor: 5, ..p.clone() }), short);
        assert_eq!(dkgs[1].params(), &higher);
    }

    /// A result carries its view: the round-1 hash binds each body to its
    /// seat and the set of seats, the floor rides beside it, and the body
    /// decodes only at its exact length.
    #[test]
    fn a_result_carries_its_view() {
        let p = params((0..16).collect(), 11);
        let bodies: BTreeMap<Seat, Vec<u8>> = (0..16).map(|s| (s, vec![s as u8; 8])).collect();
        let r = round1s_hash(&p, &bodies).unwrap();
        let mut changed = bodies.clone();
        changed.insert(5, vec![0; 8]);
        assert_ne!(round1s_hash(&p, &changed).unwrap(), r);
        let mut swapped = bodies.clone();
        swapped.insert(3, bodies[&4].clone());
        swapped.insert(4, bodies[&3].clone());
        assert_ne!(round1s_hash(&p, &swapped).unwrap(), r, "each body is bound to its seat");
        assert_ne!(round1s_hash(&p.without(&[15]).unwrap(), &bodies).unwrap(), r, "the seats are bound");
        assert_eq!(group_key_of(&p, &bodies), Err(Error::BadRound1 { seat: 0 }));

        let o =
            Outcome { group_key: [9; 32], transcript: transcript_hash(&p, &bodies).unwrap(), floor: 12, round1s: r };
        let body = o.encode();
        assert_eq!(body.len(), RESULT_LEN);
        assert_eq!(Outcome::decode(&body), Ok(o));
        assert_eq!(Outcome::decode(&body[..64]), Err(Error::Malformed("result")));
        assert_eq!(Outcome::decode(&[&body[..], &[0u8][..]].concat()), Err(Error::Malformed("result")));
        assert!(o.same_view(&Outcome { group_key: [8; 32], transcript: [0; 32], ..o }));
        assert!(!o.same_view(&Outcome { floor: 13, ..o }));
        assert!(!o.same_view(&Outcome { round1s: [0; 32], ..o }));
    }

    fn seeded(seed: u64) -> rand_chacha::ChaCha20Rng {
        use rand_core::SeedableRng;
        rand_chacha::ChaCha20Rng::seed_from_u64(seed)
    }

    /// A round 1 of `seat` as the library's part 1 makes it, among `n`
    /// participants with `points` points: its proof holds for the seat.
    fn made_round1(seat: Seat, n: u16, points: u16, rng: &mut rand_chacha::ChaCha20Rng) -> Vec<u8> {
        let (_, package) = frost::keys::dkg::part1(identifier(seat).unwrap(), n, points, &mut *rng).unwrap();
        package.serialize().to_wire().unwrap()
    }

    #[test]
    fn check_round1_takes_an_honest_round_1() {
        let mut rng = seeded(30);
        let body = made_round1(4, 16, 11, &mut rng);
        let package = check_round1(11, 4, &body).unwrap();
        assert_eq!(package.serialize().to_wire().unwrap(), body);
    }

    /// A round 1 a point short, made by part 1 with a proof that holds:
    /// the library's part 2 would refuse it naming nobody.
    #[test]
    fn check_round1_refuses_a_round_1_a_point_short() {
        let mut rng = seeded(31);
        let short = made_round1(4, 16, 10, &mut rng);
        assert!(check_round1(10, 4, &short).is_ok(), "its proof holds");
        assert_eq!(check_round1(11, 4, &short).err(), Some(Error::BadRound1 { seat: 4 }));
    }

    /// A round 1 a point long, made by part 1 with a proof that holds: the
    /// library's sum of commitments would leave its last point out unseen.
    #[test]
    fn check_round1_refuses_a_round_1_a_point_long() {
        let mut rng = seeded(32);
        let long = made_round1(4, 16, 12, &mut rng);
        assert!(check_round1(12, 4, &long).is_ok(), "its proof holds");
        assert_eq!(check_round1(11, 4, &long).err(), Some(Error::BadRound1 { seat: 4 }));
    }

    /// Seat 4 sends a round 1 part 1 made for seat 9: the right length, but
    /// its proof is bound to seat 9's identifier and fails for seat 4.
    #[test]
    fn check_round1_refuses_a_proof_that_fails_for_its_seat() {
        let mut rng = seeded(33);
        let nine = made_round1(9, 16, 11, &mut rng);
        assert!(check_round1(11, 9, &nine).is_ok());
        assert_eq!(check_round1(11, 4, &nine).err(), Some(Error::BadRound1 { seat: 4 }));
    }

    #[test]
    fn check_round1_refuses_bytes_that_do_not_decode() {
        let mut rng = seeded(34);
        let body = made_round1(4, 16, 11, &mut rng);
        let (cut, empty): (&[u8], &[u8]) = (&body[..body.len() - 1], &[]);
        for junk in [&b"junk"[..], cut, empty] {
            assert_eq!(check_round1(11, 4, junk).err(), Some(Error::BadRound1 { seat: 4 }), "{junk:?}");
        }
    }

    /// A seat's round 2 checks every other round 1 before the library's
    /// part 2 sees it: one a point short is named, not refused by part 2
    /// with an error that names nobody.
    #[test]
    fn deal_names_the_seat_of_a_round_1_a_point_short() {
        let mut rng = seeded(35);
        let p = params((0..16).collect(), 11);
        let mut dkgs = Vec::new();
        let mut bodies = BTreeMap::new();
        for s in 0..16 {
            let (dkg, body) = SeatDkg::start(p.clone(), s, &mut rng).unwrap();
            dkgs.push(dkg);
            bodies.insert(s, body);
        }
        let keys: BTreeMap<Seat, [u8; 32]> = (0..16).map(|s| (s, EncKey::generate(&mut rng).public())).collect();
        bodies.insert(6, made_round1(6, 16, 10, &mut rng));
        assert_eq!(dkgs[0].deal(&bodies, &keys, &mut rng), Err(Error::BadRound1 { seat: 6 }));
    }

    /// A node's seats deal with one copy of the attempt's round 1s: the
    /// first to deal puts every participant's there, checked, its node's
    /// other seats' among them, and the others take them from there, each
    /// keeping a handle to the one copy. Every seat finishes with them to
    /// the key the seats that deal alone make. A seat that deals with other
    /// round 1s puts its own in their place.
    #[test]
    fn a_nodes_seats_deal_with_one_copy_of_the_round_1s() {
        let mut rng = seeded(37);
        let p = params((0..16).collect(), 11);
        let enc: Vec<EncKey> = (0..16).map(|_| EncKey::generate(&mut rng)).collect();
        let keys: BTreeMap<Seat, [u8; 32]> = (0..16).zip(&enc).map(|(s, k)| (s, k.public())).collect();
        let mut dkgs = Vec::new();
        let mut bodies = BTreeMap::new();
        for s in 0..16 {
            let (dkg, body) = SeatDkg::start(p.clone(), s, &mut rng).unwrap();
            dkgs.push(dkg);
            bodies.insert(s, body);
        }
        // Seats 0 to 3 are one node's; the others deal alone.
        let mut round1s = None;
        let mut round2s = BTreeMap::new();
        for (s, dkg) in (0..16).zip(&mut dkgs) {
            let body = if s < 4 {
                dkg.deal_with(&bodies, &mut round1s, &keys, &mut rng)
            } else {
                dkg.deal(&bodies, &keys, &mut rng)
            };
            round2s.insert(s, body.unwrap());
        }
        let shared = round1s.clone().unwrap();
        assert_eq!(Arc::strong_count(&shared), 6, "here, the slot and the node's four seats");
        assert!(dkgs[..4].iter().all(|d| d.round1s().is_some_and(|r| Arc::ptr_eq(r, &shared))));
        assert!(dkgs[4..].iter().all(|d| d.round1s().is_some_and(|r| !Arc::ptr_eq(r, &shared))));
        assert_eq!(shared.bodies, bodies);
        assert_eq!(shared.packages.len(), 16);
        assert!((0..16).all(|s| shared.packages.contains_key(&identifier(s).unwrap())), "the node's seats' too");
        let made: Vec<[u8; 32]> = dkgs
            .iter()
            .zip(&enc)
            .map(|(d, k)| match d.finish(&round2s, k, &BTreeMap::new()) {
                Ok(Finish::Done(created)) => created.share.group_key(),
                _ => panic!("seat {} can't finish", d.seat()),
            })
            .collect();
        assert!(made.iter().all(|k| *k == made[0]), "one key");

        let (mut late, late_body) = SeatDkg::start(p.clone(), 15, &mut rng).unwrap();
        let mut other = bodies.clone();
        other.insert(15, late_body);
        late.deal_with(&other, &mut round1s, &keys, &mut rng).unwrap();
        let theirs = round1s.unwrap();
        assert!(!Arc::ptr_eq(&theirs, &shared));
        assert!(late.round1s().is_some_and(|r| Arc::ptr_eq(r, &theirs)));
        assert_eq!(theirs.bodies, other);
        assert_eq!(Arc::strong_count(&shared), 5, "the node's four seats and this test's");
    }

    /// No point of a commitment is left out of the group key unseen: a
    /// round 1 a point long or a point short is named, wherever its seat
    /// falls in the library's sum.
    #[test]
    fn group_key_of_names_the_seat_of_a_commitment_of_the_wrong_length() {
        let mut rng = seeded(36);
        let p = params((0..16).collect(), 11);
        let bodies: BTreeMap<Seat, Vec<u8>> = (0..16).map(|s| (s, made_round1(s, 16, 11, &mut rng))).collect();
        assert!(group_key_of(&p, &bodies).is_ok());
        for (seat, points) in [(5, 12), (7, 10), (0, 12), (0, 10)] {
            let mut wrong = bodies.clone();
            wrong.insert(seat, made_round1(seat, 16, points, &mut rng));
            assert_eq!(group_key_of(&p, &wrong), Err(Error::BadRound1 { seat }), "seat {seat}, {points} points");
            assert_eq!(outcome_of(&p, &wrong), Err(Error::BadRound1 { seat }), "seat {seat}, {points} points");
        }
    }

    /// A node with no seat names a round 1 whose proof fails, as a seat's
    /// round 2 does, so it ends the attempt where the seats do.
    #[test]
    fn group_key_of_names_the_seat_of_a_round_1_whose_proof_fails() {
        let mut rng = seeded(37);
        let p = params((0..16).collect(), 11);
        let mut bodies: BTreeMap<Seat, Vec<u8>> = (0..16).map(|s| (s, made_round1(s, 16, 11, &mut rng))).collect();
        bodies.insert(4, made_round1(9, 16, 11, &mut rng));
        assert_eq!(group_key_of(&p, &bodies), Err(Error::BadRound1 { seat: 4 }));
        assert_eq!(outcome_of(&p, &bodies), Err(Error::BadRound1 { seat: 4 }));
    }

    /// The round 1 cap ([`crate::wire::body_cap`]) allows 33 bytes a point
    /// and the library writes 32, so the cap's room grows a byte with each
    /// point of the threshold. A round 1 a point long, as part 1 makes it
    /// with min_signers one above the threshold, is over the cap at 16
    /// seats with threshold 11: a node refuses it as it comes, unchecked,
    /// and its seat counts as silent. From a threshold of 22, as the
    /// library's encoding reads (a 5-byte header, a 1-byte count, 32 bytes
    /// a point, a 65-byte proof), it is within the cap, at 128 seats with
    /// threshold 86 too: a node files it, and only [`check_round1`] refuses
    /// it. The service is tested on both sides of that line, at 16 seats
    /// with threshold 11 and at 39 seats with threshold 27.
    #[test]
    fn a_round_1_a_point_long_is_over_the_cap_at_threshold_11_and_within_it_at_86() {
        use crate::wire::{body_cap, Kind};
        let mut rng = seeded(38);
        let honest = made_round1(4, 16, 11, &mut rng);
        let long = made_round1(4, 16, 12, &mut rng);
        assert_eq!(long.len() - honest.len(), 32, "a point is 32 bytes");
        assert!(honest.len() <= body_cap(Kind::Round1, 16, 11));
        assert!(long.len() > body_cap(Kind::Round1, 16, 11), "{} bytes", long.len());
        let long = made_round1(4, 128, 87, &mut rng);
        assert!(long.len() <= body_cap(Kind::Round1, 128, 86), "{} bytes", long.len());
        // Once a round 1 a point long fits, it fits at every threshold
        // above, and the first one is above 11 and at most 27.
        let fits: Vec<bool> =
            (2..=40u16).map(|t| made_round1(4, 128, t + 1, &mut rng).len() <= body_cap(Kind::Round1, 128, t)).collect();
        let first = fits.iter().position(|f| *f).map(|i| i + 2);
        assert!(first.is_some_and(|t| (12..=27).contains(&t)), "it first fits at threshold {first:?}");
        assert!(fits.windows(2).all(|w| w[0] <= w[1]), "{fits:?}");
    }
}
