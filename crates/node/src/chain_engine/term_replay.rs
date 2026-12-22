//! Private deterministic replay. No gossip or I/O. The caller must bind the
//! schedule, draw and complete successful history to the selected parent.
//! An isolated result is never an authorization or a substitute for the
//! separate incoming, retiring and per-action committee endorsements.
use chain_exec::consensus::{Bls, Counted};
use chain_tx::hash::{B32, ZERO32};
use champion_keys::{
    decide::{Draw, Refused, Timeline},
    dkg::{self, DkgParams, Outcome},
    lists::{self, List, ListBody, ListRecord, Step},
    service::{ChainClock, RosterBls},
    wire::{body_cap, Envelope, Kind},
    Session,
};
use std::collections::{BTreeMap, BTreeSet};

struct VerifyOnly<'a>(&'a dyn Bls);

impl RosterBls for VerifyOnly<'_> {
    fn verify_counted(&self, digest: &B32, keys: &[[u8; 48]], sig: &[u8; 96]) -> bool {
        let counted: Vec<_> = keys.iter().map(|k| (k, 1u16)).collect();
        self.0.verify_counted(digest, &counted, sig) == Counted::Verifies
    }

    fn sign_list(&self, _: &B32, _: &B32, _: &ListBody) -> Option<[u8; 96]> {
        None
    }

    fn aggregate(&self, _: &[[u8; 96]]) -> Option<[u8; 96]> {
        None
    }
}

/// Public openings, ordered by seat, only for seats in the first list.
/// Message hashes in step two are sufficient to check the committed list.
/// No round-two ciphertext, share, signing key or local record is read.
struct Openings {
    round1: BTreeMap<u16, Vec<u8>>,
    records: BTreeMap<B32, B32>,
    round2: BTreeMap<u16, B32>,
}

struct Derived {
    first_id: B32,
    second_id: B32,
    first_digest: B32,
    second_digest: B32,
    results_slot: u64,
    outcome: Outcome,
}

fn derive(
    draw: Draw,
    roster_day: u32,
    (start, grant_slot): (u64, u64),
    clock: &dyn ChainClock,
    bls: &dyn Bls,
    history: impl IntoIterator<Item = (B32, ListRecord)>,
    opened: &Openings,
) -> Option<Derived> {
    let n = u16::try_from(draw.holders.len()).ok()?;
    let keys: BTreeSet<_> = draw.holders.iter().copied().collect();
    if !(4..=130).contains(&n)
        || draw.threshold != n * 2 / 3 + 1
        || keys.len() > 128
        || keys.contains(&ZERO32)
        || !keys.iter().eq(draw.bls.keys())
        || start >= grant_slot
        || draw.bls.values().collect::<BTreeSet<_>>().len() != keys.len()
    {
        return None;
    }
    let mut scan = Timeline::new(draw, 0, start, BTreeSet::new(), clock).ok()?;
    let mut origin = None;
    let mut chosen = None;
    let verifier = VerifyOnly(bls);
    for (id, record) in history {
        if id == ZERO32 || record.slot < start || record.slot >= grant_slot {
            return None;
        }
        match scan.read(&record, clock, &verifier) {
            Err(Refused::Order) => return None,
            Err(_) => continue,
            Ok(_) if record.body.attempt != 0 => return None,
            Ok(Step::First) => origin = Some(id),
            Ok(Step::Second) => {
                chosen = Some(id);
                break;
            }
        }
    }
    let first_id = origin?;
    let second_id = chosen?;
    let attempt = scan.last()?;
    let (r1, r2) = (attempt.first.as_ref()?, attempt.second.as_ref()?);
    let results_slot = attempt.results?;
    if first_id == second_id
        || attempt.number != 0
        || r2.body.mark != 0
        || r1.body.seats != r2.body.seats
        || results_slot > grant_slot
    {
        return None;
    }
    let draw = scan.draw();
    let session = Session { network_id: draw.network_id, champion_id: draw.champion, term: draw.term, attempt: 0 };
    let params = DkgParams {
        session,
        roster_day: u64::from(roster_day),
        seat_table: draw.seat_table,
        first_list: r1.body.digest,
        seats: n,
        threshold: draw.threshold,
        floor: attempt.floor?,
        participants: (0..n).filter(|s| r1.body.seats[usize::from(s / 8)] & (1 << (s % 8)) != 0).collect(),
    };
    params.check().ok()?;
    let cap = body_cap(Kind::Round1, n, draw.threshold);
    let seats = &params.participants;
    let holders: BTreeSet<_> = seats.iter().map(|s| draw.holders[usize::from(*s)]).collect();
    if !seats.iter().eq(opened.round1.keys())
        || !seats.iter().eq(opened.round2.keys())
        || !holders.iter().eq(opened.records.keys())
        || opened.records.values().any(|h| *h == ZERO32)
        || opened.round2.values().any(|h| *h == ZERO32)
        || opened.round1.values().any(|body| body.is_empty() || body.len() > cap)
    {
        return None;
    }
    let first = List {
        step: Step::First,
        start,
        first: ZERO32,
        turn: r1.body.turn,
        records: opened.records.clone(),
        seats: opened
            .round1
            .iter()
            .map(|(&seat, value)| (seat, Envelope::digest(&session, Kind::Round1, seat, value)))
            .collect(),
    };
    let second = List {
        step: Step::Second,
        start: 0,
        first: r1.body.digest,
        turn: r2.body.turn,
        records: BTreeMap::new(),
        seats: opened.round2.clone(),
    };
    if lists::seats_hash(&session, &first, &draw.holders) != r1.body.digest
        || lists::seats_hash(&session, &second, &draw.holders) != r2.body.digest
    {
        return None;
    }
    let outcome = dkg::outcome_of(&params, &opened.round1).ok()?;
    Some(Derived {
        first_id,
        second_id,
        first_digest: lists::list_digest(&draw.network_id, &r1.body),
        second_digest: lists::list_digest(&draw.network_id, &r2.body),
        results_slot,
        outcome,
    })
}

struct Slots;
impl ChainClock for Slots {
    fn next(&self, s: u64) -> u64 {
        (s / 8 + 3) * 8
    }
    fn start_ms(&self, s: u64) -> u64 {
        s * 30_000
    }
}

fn shape() -> Draw {
    Draw {
        network_id: [1; 32],
        champion: [2; 32],
        term: 0,
        seat_table: [3; 32],
        holders: (1u8..=4).map(|n| [n; 32]).collect(),
        bls: (1u8..=4).map(|n| ([n; 32], [n; 48])).collect(),
        threshold: 3,
        began_ms: 0,
    }
}

fn empty() -> Openings {
    Openings { round1: BTreeMap::new(), round2: BTreeMap::new(), records: BTreeMap::new() }
}

#[test]
fn empty_history() {
    assert!(derive(shape(), 0, (40, 300), &Slots, &chain_exec::consensus::NoBls, [], &empty()).is_none());
}

#[test]
fn malformed_draw() {
    let mut d = shape();
    d.threshold = 1;
    assert!(derive(d, 0, (40, 300), &Slots, &chain_exec::consensus::NoBls, [], &empty()).is_none());
}

fn fixture() -> (Draw, Vec<(B32, ListRecord)>, Openings, Outcome) {
    use keys::bls::SecretKey;
    let mut d = shape();
    let keys: Vec<_> = (1u8..=4).map(|n| SecretKey::from_ikm(&[n; 32]).unwrap()).collect();
    d.bls = keys.iter().map(|k| (k.public_key().key_id(), k.public_key().to_bytes())).collect();
    d.holders = d.bls.keys().copied().collect();
    let session = Session { network_id: d.network_id, champion_id: d.champion, term: 0, attempt: 0 };
    let mut params = DkgParams {
        session,
        roster_day: 0,
        seat_table: d.seat_table,
        first_list: ZERO32,
        seats: 4,
        participants: vec![0, 1, 2, 3],
        threshold: 3,
        floor: 4,
    };
    let mut opened = empty();
    let mut first =
        List { step: Step::First, turn: 0, start: 40, first: ZERO32, seats: BTreeMap::new(), records: BTreeMap::new() };
    for seat in 0..4u16 {
        let (_, body) = dkg::SeatDkg::start(params.clone(), seat, &mut rand_core::OsRng).unwrap();
        first.seats.insert(seat, Envelope::digest(&session, Kind::Round1, seat, &body));
        first.records.insert(d.holders[usize::from(seat)], [19; 32]);
        opened.round1.insert(seat, body);
        opened.round2.insert(seat, [seat as u8 + 20; 32]);
    }
    opened.records = first.records.clone();
    params.first_list = lists::seats_hash(&session, &first, &d.holders);
    let second = List {
        step: Step::Second,
        turn: lists::max_turns(4),
        start: 0,
        first: params.first_list,
        seats: opened.round2.clone(),
        records: BTreeMap::new(),
    };
    let expected = dkg::outcome_of(&params, &opened.round1).unwrap();
    let mut history = Vec::new();
    for (n, slot, list) in [(1u8, 100, first), (2, 180, second)] {
        let digest = lists::seats_hash(&session, &list, &d.holders);
        let mut body = ListBody {
            champion: d.champion,
            term: 0,
            seat_table: d.seat_table,
            attempt: 0,
            step: list.step,
            turn: list.turn,
            digest,
            mark: 0,
            seats: vec![15],
            out: if n == 1 { vec![0] } else { vec![] },
            endorsers: vec![15],
            signature: [0; 96],
        };
        let msg = keys::digests::ChampionList {
            champion: d.champion,
            term: 0,
            seat_table: d.seat_table,
            attempt: 0,
            step: n,
            turn: body.turn,
            digest: body.digest,
            mark: 0,
            seats: &body.seats,
            out: &body.out,
        };
        let parts: Vec<_> = keys.iter().map(|k| k.sign_champion_list(&d.network_id, &msg)).collect();
        body.signature = keys::bls::aggregate(&parts.iter().collect::<Vec<_>>()).unwrap().to_bytes();
        history.push(([n; 32], ListRecord { slot, index: 1, body }));
    }
    (d, history, opened, expected)
}

#[test]
fn missing_openings() {
    let (d, history, mut opened, _) = fixture();
    opened.round1.remove(&0);
    assert!(derive(d, 0, (40, 300), &Slots, &chain_node::bls::KeysBls::new(), history, &opened).is_none());
}

#[test]
fn verified_attempt() {
    let (d, mut history, opened, expected) = fixture();
    let mut rejected = history[0].clone();
    rejected.0 = [5; 32];
    rejected.1.index = 0;
    rejected.1.body.signature = [0; 96];
    history.insert(0, rejected);
    let first = lists::list_digest(&d.network_id, &history[1].1.body);
    let second = lists::list_digest(&d.network_id, &history[2].1.body);
    let derived = derive(d, 0, (40, 300), &Slots, &chain_node::bls::KeysBls::new(), history, &opened).unwrap();
    assert_eq!((derived.first_id, derived.second_id), ([1; 32], [2; 32]));
    assert_eq!((derived.first_digest, derived.second_digest), (first, second));
    assert_eq!(derived.results_slot, 200);
    assert_eq!(derived.outcome.encode(), expected.encode());
}
