//! Runner and auditor duties belong to the accepted Champion, independently
//! of the current key, charter, mandate, registration or fee payer. Records
//! change in the same overlay as release, admission and terminal settlement.
//! A missing release record cannot stand for a proved empty set.

use super::{invariant, read, require, write, Fail};
use crate::typed::{self, ChampionRelease};
use chain_state::{
    keys::{self, KeyBuilder},
    state::{StateView, StateWrite},
};
use chain_tx::{
    codes,
    hash::{keccak256_parts, word_address, B32, ZERO32},
};
use std::collections::{BTreeMap, BTreeSet};

const FAMILY: u16 = 0xe17b;
const HEADER: usize = 32 + 32 + 8 + 8 + 2;
// The scheduler admits at most eight concurrently funded ballots. Each
// signed choice has at most one runner and one optional auditor. All lanes
// recycle on terminal closure. A page is a packing detail only.
const BALLOTS: usize = 8;
const OPTIONS: usize = 8;
const PAIR: usize = 32 + 32 + 1;
const LIMIT: usize = HEADER + BALLOTS * (32 + 8 + 1 + OPTIONS * PAIR);
const PAGE: usize = chain_state::state::MAX_VALUE - 4;
const _: () = assert!(LIMIT == 4570 && LIMIT <= 2 * PAGE);
const RUNNER: u8 = 1;
const AUDITOR: u8 = 2;
const BOTH: u8 = RUNNER | AUDITOR;

fn key(id: &B32) -> Vec<u8> {
    KeyBuilder::new(FAMILY).b32(id).build()
}

fn continuation(id: &B32) -> Vec<u8> {
    KeyBuilder::new(FAMILY).u8(1).b32(id).build()
}

fn principal(id: &B32) -> bool {
    *id != ZERO32 && word_address(id).is_none()
}

#[derive(Clone, Copy)]
struct Pair {
    runner: B32,
    auditor: B32,
    active: u8,
}

impl Pair {
    fn valid(&self, id: &B32) -> bool {
        principal(&self.runner)
            && (principal(&self.auditor) || self.auditor == ZERO32)
            && self.runner != self.auditor
            && self.runner != *id
            && self.auditor != *id
            && self.active & !BOTH == 0
            && (self.active & AUDITOR == 0 || self.auditor != ZERO32)
    }
}

struct Assignment {
    // A deadline exists only after the counted action has a winner.
    // A delayed count still has a valid terminal transition of its own.
    pay_until: u64,
    pairs: Vec<Pair>,
}

struct Book {
    network: B32,
    champion: B32,
    slot: u64,
    time: u64,
    rows: BTreeMap<B32, Assignment>,
    overflow: bool,
}

impl Book {
    fn born(network: &B32, id: &B32, at: &ChampionRelease) -> Result<Self, Fail> {
        if *network == ZERO32 || !principal(id) || at.slot == 0 || at.time_ms == 0 {
            return Err(invariant());
        }
        Ok(Self {
            network: *network,
            champion: *id,
            slot: at.slot,
            time: at.time_ms,
            rows: BTreeMap::new(),
            overflow: false,
        })
    }

    fn encode(&self) -> Result<Vec<u8>, Fail> {
        require(self.rows.len() <= BALLOTS, codes::LIMIT)?;
        let mut out = Vec::with_capacity(LIMIT);
        out.extend(self.network);
        out.extend(self.champion);
        out.extend(self.slot.to_be_bytes());
        out.extend(self.time.to_be_bytes());
        out.extend((self.rows.len() as u16).to_be_bytes());
        for (vote, assignment) in &self.rows {
            let pairs = &assignment.pairs;
            if !(1..=OPTIONS).contains(&pairs.len()) {
                return Err(invariant());
            }
            out.extend(vote);
            out.extend(assignment.pay_until.to_be_bytes());
            out.push(pairs.len() as u8);
            for pair in pairs {
                out.extend(pair.runner);
                out.extend(pair.auditor);
                out.push(pair.active);
            }
        }
        Ok(out)
    }

    fn get(s: &dyn StateView, network: &B32, id: &B32) -> Result<Option<Self>, Fail> {
        let Some(mut raw) = read(s, &key(id))? else { return Ok(None) };
        let at = typed::get::<ChampionRelease, _>(s, &keys::champion_release(id))?;
        let mut out = Self::born(network, id, &at)?;
        if let Some(extra) = read(s, &continuation(id))? {
            if raw.len() != PAGE || extra.is_empty() || extra.len() > LIMIT - PAGE {
                return Err(invariant());
            }
            out.overflow = true;
            raw.extend(extra);
        }
        let mut r = chain_tx::schema::Reader::new(&raw);
        if r.b32() != Ok(out.network)
            || r.b32() != Ok(out.champion)
            || r.u64() != Ok(out.slot)
            || r.u64() != Ok(out.time)
        {
            return Err(invariant());
        }
        let count = usize::from(r.u16().map_err(|_| invariant())?);
        if count > BALLOTS {
            return Err(invariant());
        }
        let mut last = ZERO32;
        for _ in 0..count {
            let vote = r.b32().map_err(|_| invariant())?;
            let pay_until = r.u64().map_err(|_| invariant())?;
            if pay_until != 0 && pay_until <= out.time {
                return Err(invariant());
            }
            let n = usize::from(r.u8().map_err(|_| invariant())?);
            if vote <= last || !(1..=OPTIONS).contains(&n) {
                return Err(invariant());
            }
            let mut pairs = Vec::with_capacity(n);
            for _ in 0..n {
                let pair = Pair {
                    runner: r.b32().map_err(|_| invariant())?,
                    auditor: r.b32().map_err(|_| invariant())?,
                    active: r.u8().map_err(|_| invariant())?,
                };
                if !pair.valid(id) {
                    return Err(invariant());
                }
                pairs.push(pair);
            }
            out.rows.insert(vote, Assignment { pay_until, pairs });
            last = vote;
        }
        if r.remaining() != 0 {
            return Err(invariant());
        }
        Ok(Some(out))
    }

    fn at_time(&mut self, now_ms: u64) -> Result<(), Fail> {
        if now_ms < self.time {
            return Err(invariant());
        }
        self.rows.retain(|_, row| row.pay_until == 0 || now_ms < row.pay_until);
        Ok(())
    }

    fn save(&self, s: &mut dyn StateWrite) -> Result<(), Fail> {
        let raw = self.encode()?;
        let first = raw.len().min(PAGE);
        write(s, &key(&self.champion), &raw[..first])?;
        if first < raw.len() {
            write(s, &continuation(&self.champion), &raw[first..])?;
        } else if self.overflow {
            s.delete(&continuation(&self.champion)).map_err(chain_state::records::AccessError::State)?;
        }
        Ok(())
    }
}

/// Called only from the original accepted release. Nothing later may
/// recreate the book by observing that its key is absent.
pub(crate) fn release(s: &mut dyn StateWrite, network: &B32, id: &B32, at: &ChampionRelease) -> Result<(), Fail> {
    if read(s, &key(id))?.is_some() || read(s, &continuation(id))?.is_some() {
        return Err(invariant());
    }
    Book::born(network, id, at)?.save(s)
}

/// The verified payment and counted-vote reservation have succeeded in
/// this overlay. A direct ACT starts and ends within one transaction and
/// its two parties are checked by the approval verifier independently.
pub(crate) fn admit_all(
    s: &mut dyn StateWrite,
    network: &B32,
    id: &B32,
    vote: &B32,
    actors: &[(B32, B32)],
    now_ms: u64,
) -> Result<(), Fail> {
    admission_book(s, network, id, vote, actors, now_ms)?.save(s)
}

// A proposal needs the same capacity and duplicate checks as the final
// opening. Only the signed transaction can persist an assignment.
pub(crate) fn preflight_admit(
    s: &dyn StateView,
    network: &B32,
    id: &B32,
    vote: &B32,
    actors: &[(B32, B32)],
    now_ms: u64,
) -> Result<(), Fail> {
    admission_book(s, network, id, vote, actors, now_ms).map(drop)
}

fn admission_book(
    s: &dyn StateView,
    network: &B32,
    id: &B32,
    vote: &B32,
    actors: &[(B32, B32)],
    now_ms: u64,
) -> Result<Book, Fail> {
    let mut book = Book::get(s, network, id)?.ok_or_else(|| Fail::field(codes::NOT_RELEASED, 0))?;
    require(*vote != ZERO32 && (1..=OPTIONS).contains(&actors.len()), codes::FIELD_RULE)?;
    require(!book.rows.contains_key(vote), codes::ALREADY_EXISTS)?;
    book.at_time(now_ms)?;
    require(book.rows.len() < BALLOTS, codes::LIMIT)?;
    let mut pairs = Vec::with_capacity(actors.len());
    for &(runner, auditor) in actors {
        let pair = Pair { runner, auditor, active: if auditor == ZERO32 { RUNNER } else { BOTH } };
        require(pair.valid(id), codes::FIELD_RULE)?;
        pairs.push(pair);
    }
    book.rows.insert(*vote, Assignment { pay_until: 0, pairs });
    Ok(book)
}

/// An end of service does not release the outstanding obligation.
#[cfg(test)]
pub(crate) fn end(s: &mut dyn StateWrite, network: &B32, id: &B32, vote: &B32, actor: &B32) -> Result<(), Fail> {
    let mut book = Book::get(s, network, id)?.ok_or_else(invariant)?;
    if *actor == ZERO32 {
        return Err(invariant());
    }
    let mut changed = false;
    for pair in &mut book.rows.get_mut(vote).ok_or_else(invariant)?.pairs {
        let bit = if *actor == pair.runner {
            RUNNER
        } else if *actor == pair.auditor {
            AUDITOR
        } else {
            continue;
        };
        changed |= pair.active & bit != 0;
        pair.active &= !bit;
    }
    if !changed {
        return Err(invariant());
    }
    book.save(s)
}

/// Only the verified final tally supplies the immutable PAY deadline.
/// The slot remains occupied until payment, charged failure, or expiry.
/// Rejected and already-expired tallies instead discharge immediately.
pub(crate) fn winner(
    s: &mut dyn StateWrite,
    network: &B32,
    id: &B32,
    vote: &B32,
    pay_until_ms: u64,
) -> Result<(), Fail> {
    let mut book = Book::get(s, network, id)?.ok_or_else(invariant)?;
    let row = book.rows.get_mut(vote).ok_or_else(invariant)?;
    if row.pay_until != 0 || pay_until_ms <= book.time {
        return Err(invariant());
    }
    row.pay_until = pay_until_ms;
    book.save(s)
}

/// Only the terminal path for this exact vote may release its assignments.
/// No scan by holder, wake, age of a ballot or session expiry is enough.
pub(crate) fn discharge(s: &mut dyn StateWrite, network: &B32, id: &B32, vote: &B32) -> Result<(), Fail> {
    let mut book = Book::get(s, network, id)?.ok_or_else(invariant)?;
    book.rows.remove(vote).ok_or_else(invariant)?;
    book.save(s)
}

pub(crate) struct Duties {
    pub(crate) current: Vec<B32>,
    pub(crate) owed: Vec<B32>,
    pub(crate) evidence: B32,
}

/// Evaluate at the caller's authenticated pre-action or close snapshot.
/// Network ownership must also be resolved in this very same snapshot.
pub(crate) fn duties_at(s: &dyn StateView, network: &B32, id: &B32, now_ms: u64) -> Result<Option<Duties>, Fail> {
    let Some(mut book) = Book::get(s, network, id)? else { return Ok(None) };
    book.at_time(now_ms)?;
    let mut current = BTreeSet::new();
    let mut owed = BTreeSet::new();
    for p in book.rows.values().flat_map(|a| &a.pairs) {
        for (bit, actor) in [(RUNNER, p.runner), (AUDITOR, p.auditor)] {
            if actor == ZERO32 {
                continue;
            }
            if p.active & bit != 0 {
                current.insert(actor);
            }
            owed.insert(actor);
        }
    }
    let evidence = keccak256_parts(&[b"6529/champion/service-assignments/v1", &book.encode()?]);
    Ok(Some(Duties { current: current.into_iter().collect(), owed: owed.into_iter().collect(), evidence }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::{state::Overlay, State};

    const NOW: u64 = 1_235_000;
    const NET: B32 = [1; 32];
    const CHAMPION: B32 = [2; 32];
    const VOTE: B32 = [3; 32];
    const RUN: B32 = [4; 32];
    const AUDIT: B32 = [5; 32];

    fn origin() -> ChampionRelease {
        ChampionRelease { slot: 21, time_ms: 1_234_567 }
    }
    fn born() -> State {
        let mut state = State::new();
        release(&mut state, &NET, &CHAMPION, &origin()).unwrap();
        typed::put(&mut state, &keys::champion_release(&CHAMPION), &origin()).unwrap();
        state
    }
    fn read_duties(s: &dyn StateView) -> Duties {
        duties_at(s, &NET, &CHAMPION, NOW).unwrap().unwrap()
    }

    #[test]
    fn missing_release_cannot_be_backfilled_by_grant_registration_or_new_terms() {
        let mut legacy = State::new();
        typed::put(&mut legacy, &keys::champion_release(&CHAMPION), &origin()).unwrap();
        assert!(duties_at(&legacy, &NET, &CHAMPION, NOW).unwrap().is_none());
        assert!(admit_all(&mut legacy, &NET, &CHAMPION, &VOTE, &[(RUN, AUDIT)], NOW).is_err());
        let mut state = born();
        assert!(release(&mut state, &NET, &CHAMPION, &origin()).is_err());
        assert!(duties_at(&state, &[9; 32], &CHAMPION, NOW).is_err());
        assert!(read_duties(&state).owed.is_empty());
        let changed = ChampionRelease { slot: origin().slot + 1, ..origin() };
        typed::put(&mut state, &keys::champion_release(&CHAMPION), &changed).unwrap();
        assert!(duties_at(&state, &NET, &CHAMPION, NOW).is_err());
    }

    #[test]
    fn obligations_outlive_service_and_only_exact_terminal_closure_releases_them() {
        let mut state = born();
        let empty = read_duties(&state).evidence;
        admit_all(&mut state, &NET, &CHAMPION, &VOTE, &[(RUN, AUDIT), ([6; 32], ZERO32)], NOW).unwrap();
        let a = read_duties(&state);
        assert_eq!(a.current, vec![RUN, AUDIT, [6; 32]]);
        assert_eq!(a.current, a.owed);
        assert_ne!(a.evidence, empty);
        assert!(admit_all(&mut state, &NET, &CHAMPION, &VOTE, &[(RUN, AUDIT)], NOW).is_err());
        assert!(end(&mut state, &NET, &CHAMPION, &VOTE, &ZERO32).is_err());
        assert!(end(&mut state, &NET, &CHAMPION, &VOTE, &[77; 32]).is_err());
        assert!(discharge(&mut state, &NET, &CHAMPION, &[8; 32]).is_err());
        assert_eq!(a.evidence, read_duties(&state).evidence);
        end(&mut state, &NET, &CHAMPION, &VOTE, &RUN).unwrap();
        let b = read_duties(&state);
        assert_eq!(b.current, vec![AUDIT, [6; 32]]);
        assert_eq!(b.owed, a.owed);
        assert_ne!(b.evidence, a.evidence);
        assert!(end(&mut state, &NET, &CHAMPION, &VOTE, &RUN).is_err());
        let other = [7; 32];
        admit_all(&mut state, &NET, &CHAMPION, &other, &[(RUN, ZERO32)], NOW).unwrap();
        discharge(&mut state, &NET, &CHAMPION, &VOTE).unwrap();
        assert!(discharge(&mut state, &NET, &CHAMPION, &VOTE).is_err());
        assert_eq!(read_duties(&state).owed, vec![RUN]);
        discharge(&mut state, &NET, &CHAMPION, &other).unwrap();
        assert_eq!(empty, read_duties(&state).evidence);
    }

    #[test]
    fn fresh_replay_sibling_branch_and_failed_children_have_separate_books() {
        let state = born();
        let before = state.roots();
        let mut first = Overlay::new(&state);
        admit_all(&mut first, &NET, &CHAMPION, &VOTE, &[(RUN, AUDIT)], NOW).unwrap();
        let expected = read_duties(&first).evidence;
        {
            let mut rejected = Overlay::new(&first);
            discharge(&mut rejected, &NET, &CHAMPION, &VOTE).unwrap();
            assert!(read_duties(&rejected).owed.is_empty());
        }
        let mut sibling = Overlay::new(&state);
        admit_all(&mut sibling, &NET, &CHAMPION, &VOTE, &[(AUDIT, RUN)], NOW).unwrap();
        assert_ne!(read_duties(&sibling).evidence, expected);
        assert_eq!(read_duties(&first).evidence, expected);
        assert_eq!(state.roots(), before);
        let mut recovered = born();
        recovered.apply(first.diff()).unwrap();
        assert_eq!(read_duties(&recovered).evidence, expected);
        let mut replay = born();
        admit_all(&mut replay, &NET, &CHAMPION, &VOTE, &[(RUN, AUDIT)], NOW).unwrap();
        assert_eq!(replay.roots(), recovered.roots());
        assert!(read_duties(&state).owed.is_empty());
    }

    #[test]
    fn eight_funded_lanes_hold_all_pairs_without_a_lifetime_cap() {
        let mut state = born();
        for v in 0..8u8 {
            let pairs: Vec<_> = (0..8)
                .map(|n| {
                    let x = 10 + 16 * v + n * 2;
                    ([x; 32], [x + 1; 32])
                })
                .collect();
            admit_all(&mut state, &NET, &CHAMPION, &[v + 1; 32], &pairs, NOW).unwrap();
        }
        assert_eq!(read_duties(&state).owed.len(), 128);
        assert_eq!(state.get(&key(&CHAMPION)).unwrap().unwrap().len(), 4096);
        assert_eq!(state.get(&continuation(&CHAMPION)).unwrap().unwrap().len(), 482);
        assert!(admit_all(&mut state, &NET, &CHAMPION, &[99; 32], &[(RUN, AUDIT)], NOW).is_err());
        {
            let mut short = Overlay::new(&state);
            short.delete(&continuation(&CHAMPION)).unwrap();
            assert!(duties_at(&short, &NET, &CHAMPION, NOW).is_err());
        }
        discharge(&mut state, &NET, &CHAMPION, &[4; 32]).unwrap();
        assert_eq!(read_duties(&state).owed.len(), 112);
        assert!(state.get(&continuation(&CHAMPION)).unwrap().is_none());
        for v in 100..160 {
            admit_all(&mut state, &NET, &CHAMPION, &[v; 32], &[(RUN, AUDIT)], NOW).unwrap();
            assert_eq!(read_duties(&state).owed.len(), 114);
            discharge(&mut state, &NET, &CHAMPION, &[v; 32]).unwrap();
        }
    }

    #[test]
    fn absent_runner_bad_role_and_invalid_book_cannot_hide_an_actor() {
        let mut state = born();
        let initial = state.roots();
        let mut address = ZERO32;
        address[31] = 8;
        for actor in [(ZERO32, AUDIT), (address, AUDIT), (RUN, address), (CHAMPION, AUDIT), (RUN, CHAMPION), (RUN, RUN)]
        {
            assert!(admit_all(&mut state, &NET, &CHAMPION, &VOTE, &[actor], NOW).is_err());
        }
        assert!(admit_all(&mut state, &NET, &CHAMPION, &VOTE, &[], NOW).is_err());
        assert!(admit_all(&mut state, &NET, &CHAMPION, &VOTE, &[(RUN, ZERO32); 9], NOW).is_err());
        assert_eq!(initial, state.roots());
        admit_all(&mut state, &NET, &CHAMPION, &VOTE, &[(RUN, ZERO32)], NOW).unwrap();
        let k = key(&CHAMPION);
        let raw = read(&state, &k).unwrap().unwrap();
        for (i, value) in [(HEADER - 1, 2), (HEADER + 40, 0), (raw.len() - 1, AUDITOR), (raw.len() - 1, 4)] {
            let mut corrupt = Overlay::new(&state);
            let mut changed = raw.clone();
            changed[i] = value;
            write(&mut corrupt, &k, &changed).unwrap();
            assert!(duties_at(&corrupt, &NET, &CHAMPION, NOW).is_err());
        }
    }

    #[test]
    fn only_a_final_winner_expires_and_the_next_admission_reclaims_the_lane() {
        let mut state = born();
        for n in 1..=8 {
            admit_all(&mut state, &NET, &CHAMPION, &[n; 32], &[([n + 20; 32], ZERO32)], NOW).unwrap();
        }
        winner(&mut state, &NET, &CHAMPION, &VOTE, NOW + 10).unwrap();
        assert!(winner(&mut state, &NET, &CHAMPION, &VOTE, NOW + 20).is_err());
        assert!(winner(&mut state, &NET, &CHAMPION, &[7; 32], 0).is_err());
        let before = state.roots();
        let snapshot = |at| duties_at(&state, &NET, &CHAMPION, at).unwrap().unwrap();
        assert_eq!(snapshot(NOW + 9).owed.len(), 8);
        let expired = snapshot(NOW + 10);
        assert_eq!(expired.owed.len(), 7);
        assert!(!expired.current.contains(&[23; 32]));
        assert_eq!(snapshot(u64::MAX).owed, expired.owed);
        assert_eq!(state.roots(), before);
        assert!(admit_all(&mut state, &NET, &CHAMPION, &[9; 32], &[(RUN, AUDIT)], NOW + 9).is_err());
        assert_eq!(state.roots(), before);
        admit_all(&mut state, &NET, &CHAMPION, &[9; 32], &[(RUN, AUDIT)], NOW + 10).unwrap();
        assert!(discharge(&mut state, &NET, &CHAMPION, &VOTE).is_err());
        discharge(&mut state, &NET, &CHAMPION, &[9; 32]).unwrap();
        assert_eq!(expired.evidence, duties_at(&state, &NET, &CHAMPION, NOW + 10).unwrap().unwrap().evidence);
    }
}
