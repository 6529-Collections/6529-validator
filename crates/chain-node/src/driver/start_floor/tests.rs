use super::*;
use ::keys::chain_signer::{ProposalRecord, VoteRecord};
use chain_exec::consensus::RosterEntry;
use chain_exec::typed::TdhKeyRoot;
use chain_state::State;
use chain_tx::rules::Rules;
use chain_tx::schedule::Entry;

const NID: B32 = [0x5f; 32];
const KEY: B32 = [0x40; 32];
const DAY: u32 = 20_780;
const ROUND: u32 = 20_781;

/// Version 1's launch rules (30 s slots, 8 an epoch) from day N's start.
fn sched(n: u32) -> Schedule {
    Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, u64::from(n) * DAY_MS)], NID)
}

fn chain_rec(vote: Option<(u64, u64)>, slot: Option<u64>) -> ChainRecord {
    ChainRecord {
        key_id: KEY,
        network_id: NID,
        proposal: slot.map(|slot| ProposalRecord { slot, digest: Some([1; 32]) }),
        vote: vote.map(|(source, target)| VoteRecord { source, target, digest: Some([2; 32]) }),
    }
}

fn att(day: u32, round: u32, root: u8) -> TdhAttestation {
    TdhAttestation { day, round, agree_root: [root; 32], source_class: 1 }
}

fn attest_rec(floor: Option<u32>, held: Vec<TdhAttestation>) -> AttestRecord {
    AttestRecord { key_id: KEY, network_id: NID, floor, attestations: held }
}

fn recs(chain: Result<Option<ChainRecord>, &str>, attest: Result<Option<AttestRecord>, &str>) -> Records {
    Records { chain: chain.map_err(str::to_string), attest: attest.map_err(str::to_string) }
}

/// The table of the plan's section 3, case by case.
#[test]
fn the_start_floor_decides_by_the_records_and_the_chain() {
    let none = Evidence::default();
    let missing = Decided { chain: Some(ChainWhy::Missing), attest: Some(AttestWhy::Missing) };
    // A: no record file at all. Both floored, no read needed.
    let r = recs(Ok(None), Ok(None));
    assert!(!needs_evidence(&r));
    assert_eq!(decide(&r, None), missing);
    assert_eq!(decide(&r, Some(&none)), missing);
    // A with an attest record present: floored only when the chain shows
    // more than it holds.
    let held = attest_rec(None, vec![att(DAY, ROUND, 7)]);
    let r = recs(Ok(None), Ok(Some(held.clone())));
    assert!(needs_evidence(&r));
    assert_eq!(decide(&r, Some(&none)), Decided { chain: Some(ChainWhy::Missing), attest: None });
    assert_eq!(decide(&r, None), Decided { chain: Some(ChainWhy::Missing), attest: None }, "the read failed");
    let shows = Evidence { attests: vec![att(DAY, ROUND, 8)], ..none.clone() };
    assert_eq!(decide(&r, Some(&shows)).attest, Some(AttestWhy::Older { day: DAY, round: ROUND }));
    // B: older than the chain shows, by its votes or its blocks.
    let rec = chain_rec(Some((3, 4)), Some(30));
    let r = recs(Ok(Some(rec)), Ok(None));
    assert!(needs_evidence(&r));
    let vote_above = Evidence { vote_target: Some(5), ..none.clone() };
    assert_eq!(
        decide(&r, Some(&vote_above)),
        Decided {
            chain: Some(ChainWhy::Older { record: (Some(4), Some(30)), chain: (Some(5), None) }),
            attest: Some(AttestWhy::Missing),
        }
    );
    let block_above = Evidence { proposal_slot: Some(31), vote_target: Some(4), ..none.clone() };
    assert!(matches!(decide(&r, Some(&block_above)).chain, Some(ChainWhy::Older { .. })));
    // A record without a part is older than any the chain shows.
    let no_vote = recs(Ok(Some(chain_rec(None, Some(30)))), Ok(None));
    assert!(decide(&no_vote, Some(&Evidence { vote_target: Some(1), ..none.clone() })).chain.is_some());
    let no_block = recs(Ok(Some(chain_rec(Some((3, 4)), None))), Ok(None));
    assert!(decide(&no_block, Some(&Evidence { proposal_slot: Some(1), ..none.clone() })).chain.is_some());
    // C and E: at or above the chain, no attest file, no attestation shown:
    // nothing written.
    let level = Evidence { vote_target: Some(4), proposal_slot: Some(30), ..none.clone() };
    assert_eq!(decide(&r, Some(&level)), Decided::default());
    assert_eq!(decide(&r, Some(&none)), Decided::default());
    // D on C: the chain shows the key attesting, which no file holds.
    let attested = Evidence { attests: vec![att(DAY, ROUND, 7)], ..level.clone() };
    assert_eq!(
        decide(&r, Some(&attested)),
        Decided { chain: None, attest: Some(AttestWhy::Older { day: DAY, round: ROUND }) }
    );
    // An attest record that holds exactly what the chain shows, or has
    // closed its round, is no older; another root or source class is.
    let r = recs(Ok(Some(rec)), Ok(Some(held.clone())));
    assert_eq!(decide(&r, Some(&attested)), Decided::default());
    let closed = recs(Ok(Some(rec)), Ok(Some(attest_rec(Some(ROUND), vec![]))));
    assert_eq!(decide(&closed, Some(&attested)), Decided::default());
    let other_class = Evidence { attests: vec![TdhAttestation { source_class: 2, ..att(DAY, ROUND, 7) }], ..level };
    assert_eq!(decide(&r, Some(&other_class)).attest, Some(AttestWhy::Older { day: DAY, round: ROUND }));
    let abstained = recs(Ok(Some(rec)), Ok(Some(attest_rec(None, vec![att(DAY, ROUND, 0)]))));
    assert_eq!(decide(&abstained, Some(&attested)).attest, Some(AttestWhy::Older { day: DAY, round: ROUND }));
    // The read failed: a record present is left as it is.
    let r = recs(Ok(Some(rec)), Ok(None));
    assert_eq!(decide(&r, None), Decided::default());
    // A record that doesn't read is never written; the other part still is
    // (an attest record present: with none, its round is closed without a
    // read, as a_missing_attest_file_beside_an_unreadable_chain_record_is_closed
    // has it).
    let r = recs(Err("damaged"), Ok(Some(attest_rec(None, vec![]))));
    assert!(needs_evidence(&r));
    assert_eq!(decide(&r, Some(&none)), Decided::default());
    assert_eq!(decide(&r, Some(&attested)).attest, Some(AttestWhy::Older { day: DAY, round: ROUND }));
    let r = recs(Ok(None), Err("damaged"));
    assert!(!needs_evidence(&r));
    assert_eq!(decide(&r, None), Decided { chain: Some(ChainWhy::Missing), attest: None });
    assert!(!needs_evidence(&recs(Err("damaged"), Err("damaged"))));
}

/// The judge's S1: a root replaces the key's own ABSTAIN in its record. On
/// a normal restart the chain can still show the ABSTAIN while the record
/// has the root: that is held, not older, so nothing is closed. A root the
/// chain shows over the record's ABSTAIN is older, as before. Must fail:
/// the round closed on a plain restart, the line telling the holder to stop
/// another computer.
#[test]
fn an_abstain_the_record_replaced_with_a_root_is_held() {
    let rec = chain_rec(Some((3, 4)), Some(30));
    let level = Evidence { vote_target: Some(4), proposal_slot: Some(30), ..Evidence::default() };
    let rooted = recs(Ok(Some(rec)), Ok(Some(attest_rec(None, vec![att(DAY, ROUND, 7)]))));
    let abstain = TdhAttestation { source_class: 2, ..att(DAY, ROUND, 0) };
    let abstain_shown = Evidence { attests: vec![abstain], ..level.clone() };
    assert_eq!(decide(&rooted, Some(&abstain_shown)), Decided::default());
    let abstained = recs(Ok(Some(rec)), Ok(Some(attest_rec(None, vec![att(DAY, ROUND, 0)]))));
    let root_shown = Evidence { attests: vec![att(DAY, ROUND, 7)], ..level };
    assert_eq!(decide(&abstained, Some(&root_shown)).attest, Some(AttestWhy::Older { day: DAY, round: ROUND }));
}

/// A chain record that doesn't read is never written; a missing attest
/// file beside it is floored all the same, with no read needed: nothing
/// tells what the key attested.
#[test]
fn a_missing_attest_file_beside_an_unreadable_chain_record_is_closed() {
    let r = recs(Err("damaged"), Ok(None));
    assert!(!needs_evidence(&r));
    assert_eq!(decide(&r, None), Decided { chain: None, attest: Some(AttestWhy::Missing) });
}

/// The judge's M1, as the driver sees it: a floor cut short between its
/// writes (the attest record written first, keys' start_floor) leaves the
/// round closed and the chain record missing, or as it was. The next start
/// floors the chain record again; the round stays closed, as the attest
/// record holds it.
#[test]
fn a_floor_cut_short_between_its_writes_is_finished_at_the_next_start() {
    let closed = attest_rec(Some(ROUND), vec![]);
    let r = recs(Ok(None), Ok(Some(closed.clone())));
    assert_eq!(decide(&r, Some(&Evidence::default())), Decided { chain: Some(ChainWhy::Missing), attest: None });
    let older = chain_rec(Some((0, 1)), None);
    let r = recs(Ok(Some(older)), Ok(Some(closed)));
    let ev = Evidence { vote_target: Some(4), ..Evidence::default() };
    assert!(matches!(decide(&r, Some(&ev)).chain, Some(ChainWhy::Older { .. })));
}

/// The chain floor's source part (S4, S7): the epoch before the floor's,
/// but 0 on a chain with nothing justified, realized or not, while caught
/// up within the launch window; else the key waits, for a peer or for a
/// justified checkpoint.
#[test]
fn the_source_part_is_zero_only_at_launch_with_nothing_justified() {
    // (full, justified, unrealized, caught up, in the window)
    assert_eq!(source_part(0, 0, 0, false, false), Ok(0), "epoch 0 or 1: nothing to cap");
    assert_eq!(source_part(5, 3, 0, false, false), Ok(5), "justified: the full floor");
    assert_eq!(source_part(5, 0, 3, false, true), Ok(5), "justified only unrealized: the full floor");
    assert_eq!(source_part(5, 0, 0, true, true), Ok(0), "launch, caught up: source 0");
    assert_eq!(source_part(5, 0, 0, false, true), Err(Wait::Peer), "launch, not caught up: wait for a peer");
    assert_eq!(source_part(5, 0, 0, true, false), Err(Wait::Justified), "past the window: wait for justification");
    assert_eq!(source_part(5, 0, 0, false, false), Err(Wait::Justified));
}

/// The launch window: the floor's round, the UTC day of the clock plus the
/// margin, below T0's UTC day plus two. The boundary: the window's last
/// day is in, the next is out.
#[test]
fn the_launch_window_is_the_chains_first_two_utc_days() {
    let s = sched(DAY);
    let at = |round| At { slot: 0, epoch: 0, round };
    assert_eq!(LAUNCH_DAYS, 2);
    assert!(in_launch_window(&s, &at(DAY)));
    assert!(in_launch_window(&s, &at(DAY + 1)), "the second day");
    assert!(!in_launch_window(&s, &at(DAY + 2)), "the third day is past it");
    // By the clock plus the margin: 2 minutes before the third day starts,
    // the margin crosses into it.
    let t3 = u64::from(DAY + 2) * DAY_MS;
    assert!(in_launch_window(&s, &At::of(&s, 0, t3 - 120_001, 120_000).unwrap()));
    assert!(!in_launch_window(&s, &At::of(&s, 0, t3 - 120_000, 120_000).unwrap()));
}

/// What a key's reads found holds across passes ([`joined`]): a part either
/// decision floors stays floored, the later reason kept.
#[test]
fn a_decision_once_made_only_grows() {
    let older = Decided {
        chain: Some(ChainWhy::Older { record: (Some(1), None), chain: (Some(3), None) }),
        attest: Some(AttestWhy::Missing),
    };
    assert_eq!(joined(older, Decided::default()), older, "a later pass with nothing found floors as much");
    assert_eq!(joined(Decided::default(), older), older);
    let later_chain = ChainWhy::Older { record: (Some(1), None), chain: (Some(4), None) };
    let later = Decided { chain: Some(later_chain), attest: None };
    assert_eq!(joined(older, later), Decided { chain: later.chain, attest: Some(AttestWhy::Missing) });
}

/// The attester's closed-at-start words go on the chain signer's refusal of
/// a round at or below its attest record's floor, and on no other
/// (attest.rs's `ROUND_CLOSED`, matched in the refusal's text).
#[test]
fn the_attesters_round_closed_words_match_the_signers_refusal() {
    use crate::driver::attest::ROUND_CLOSED;
    use ::keys::chain_signer::{ChainSignerError, Refusal};
    let closed = ChainSignerError::Refused(Refusal::RoundClosed { floor: ROUND, requested: ROUND });
    assert!(closed.to_string().contains(ROUND_CLOSED), "{closed}");
    for other in [
        ChainSignerError::Stopped { seen_cycle: 3 },
        ChainSignerError::Refused(Refusal::RoundBelow { highest: ROUND + 2, requested: ROUND }),
        ChainSignerError::Refused(Refusal::OtherAttestation { day: DAY, round: ROUND }),
    ] {
        assert!(!other.to_string().contains(ROUND_CLOSED), "{other}");
    }
}

/// The time the floor is written at: now plus the margin, the later slot
/// of fork choice's and that time's, its epoch, that time's UTC day.
#[test]
fn the_floor_is_written_at_now_plus_the_margin() {
    let s = sched(DAY);
    let t0 = u64::from(DAY) * DAY_MS;
    let epoch_ms = 8 * 30_000;
    // Mid-epoch: 120 s on is the same epoch.
    let at = At::of(&s, 2, t0 + 60_000, 120_000).unwrap();
    assert_eq!(at, At { slot: 6, epoch: 0, round: DAY });
    // In an epoch's last 2 minutes: the next epoch is skipped too.
    let at = At::of(&s, 5, t0 + epoch_ms - 30_000, 120_000).unwrap();
    assert_eq!((at.slot, at.epoch), (11, 1));
    // Fork choice's slot ahead of the clock's: kept.
    assert_eq!(At::of(&s, 40, t0, 120_000).unwrap().slot, 40);
    // Within 2 minutes of midnight, the next round.
    let at = At::of(&s, 0, t0 + DAY_MS - 60_000, 120_000).unwrap();
    assert_eq!(at.round, DAY + 1);
    // With no margin, the clock's own.
    assert_eq!(At::of(&s, 0, t0 + 31_000, 0).unwrap(), At { slot: 1, epoch: 0, round: DAY });
    // Before the schedule's start: nothing to write at.
    assert_eq!(At::of(&s, 0, 0, 0), None);
}

/// Each day's roster, keys ascending.
struct Lists(BTreeMap<u32, Vec<B32>>);

impl RosterLists for Lists {
    fn len(&self, day: u32) -> Result<u32, ExecError> {
        Ok(self.0.get(&day).map_or(0, |l| l.len() as u32))
    }
    fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
        let key_id = *self.0.get(&day).and_then(|l| l.get(i as usize)).ok_or(ExecError::Invariant("no entry"))?;
        Ok(RosterEntry { key_id, pubkey: [0; 48], account: [0; 32], weight: 1, first: false, active: true })
    }
}

/// A state whose Participation counts `key`'s votes as given: for each
/// epoch, the roster indices set.
fn counted(oldest: u64, epochs: &[(u64, Vec<u32>)]) -> State {
    let mut s = State::new();
    let fin = Finality { oldest_epoch: oldest, ..Finality::default() };
    typed::put(&mut s, &chain_state::keys::finality(), &fin).unwrap();
    for (v, set) in epochs {
        let bits = chain_tx::consensus::participation_bits(4, set.iter().copied()).unwrap();
        typed::put(&mut s, &chain_state::keys::participation(*v), &Participation { bits }).unwrap();
    }
    s
}

/// The highest target the head's state counts for the key, by its index
/// in its epoch's day's roster, within the kept window.
#[test]
fn a_keys_votes_are_read_from_participation() {
    let s = sched(DAY);
    let others = [[0x10; 32], [0x20; 32], [0x50; 32]];
    // KEY is entry 2 of the day's roster (0x10, 0x20, KEY, 0x50).
    let lists = Lists([(DAY, vec![others[0], others[1], KEY, others[2]])].into());
    let state = counted(2, &[(1, vec![2]), (3, vec![0, 2]), (4, vec![2]), (5, vec![0, 1, 3])]);
    assert_eq!(vote_on(&state, &lists, &s, &KEY, 6), Ok(Some(4)), "epoch 5 doesn't count it");
    assert_eq!(vote_on(&state, &lists, &s, &others[2], 6), Ok(Some(5)));
    assert_eq!(vote_on(&state, &lists, &s, &[0x60; 32], 6), Ok(None), "not on the roster");
    // Epoch 1 is below the kept window.
    let state = counted(2, &[(1, vec![2])]);
    assert_eq!(vote_on(&state, &lists, &s, &KEY, 6), Ok(None));
    // A roster that doesn't read is an error, not a missing vote.
    let state = counted(0, &[(3, vec![2])]);
    struct Broken;
    impl RosterLists for Broken {
        fn len(&self, _: u32) -> Result<u32, ExecError> {
            Err(ExecError::Invariant("no roster list"))
        }
        fn entry(&self, _: u32, _: u32) -> Result<RosterEntry, ExecError> {
            Err(ExecError::Invariant("no roster list"))
        }
    }
    assert!(vote_on(&state, &Broken, &s, &KEY, 6).is_err());
}

/// The key's attestations the head records, by day and round.
#[test]
fn a_keys_attestations_are_read_from_its_key_roots() {
    let mut s = State::new();
    let rec = TdhKeyRoot { day_root: [3; 32], agree_root: [7; 32], source_class: 2 };
    typed::put(&mut s, &chain_state::keys::tdh_key_root(DAY, ROUND, &KEY), &rec).unwrap();
    typed::put(&mut s, &chain_state::keys::tdh_key_root(DAY + 1, ROUND + 1, &KEY), &rec).unwrap();
    typed::put(&mut s, &chain_state::keys::tdh_key_root(DAY, ROUND, &[1; 32]), &rec).unwrap();
    let want = TdhAttestation { day: DAY, round: ROUND, agree_root: [7; 32], source_class: 2 };
    assert_eq!(attests_on(&s, &KEY, Some((DAY - 1, DAY + 6)), (ROUND, ROUND)), Ok(vec![want]));
    assert_eq!(attests_on(&s, &KEY, Some((DAY - 1, DAY + 6)), (ROUND, ROUND + 1)).unwrap().len(), 2);
    assert_eq!(attests_on(&s, &KEY, None, (ROUND, ROUND)), Ok(vec![]), "no window, nothing to read");
}

/// The WARN lines name what the key skips, and the step for a copy.
#[test]
fn the_lines_say_what_the_key_skips_and_why() {
    let at = At { slot: 41, epoch: 5, round: ROUND };
    let missing = Decided { chain: Some(ChainWhy::Missing), attest: Some(AttestWhy::Missing) };
    let line = floor_line(&KEY, &at, &missing).unwrap();
    assert!(line.starts_with("chain key 0x40404040: no signing record for this chain in this folder"), "{line}");
    assert!(line.contains("no block at or before slot 41 and no vote for epoch 5 or before"), "{line}");
    assert!(line.contains(&format!("no TDH attestation before {} (UTC)", date_of(ROUND + 1))), "{line}");
    assert!(line.contains("expected for a new key") && line.contains("stop that one"), "{line}");
    let older =
        Decided { chain: Some(ChainWhy::Older { record: (Some(3), Some(20)), chain: (Some(4), None) }), attest: None };
    let line = floor_line(&KEY, &at, &older).unwrap();
    assert!(line.contains("(the record's last vote is for epoch 3, the chain counts one for epoch 4)"), "{line}");
    assert!(!line.contains("block is at") && !line.contains("TDH attestation before"), "{line}");
    let blocks = Decided {
        chain: Some(ChainWhy::Older { record: (Some(4), None), chain: (Some(4), Some(30)) }),
        attest: Some(AttestWhy::Missing),
    };
    let line = floor_line(&KEY, &at, &blocks).unwrap();
    assert!(line.contains("(the record has no block, the chain holds one at slot 30)"), "{line}");
    assert!(line.contains(", and no TDH attestation before"), "{line}");
    let attest = Decided { chain: None, attest: Some(AttestWhy::Older { day: DAY, round: ROUND }) };
    let line = floor_line(&KEY, &at, &attest).unwrap();
    assert!(line.contains(&format!("attestation of TDH day {DAY} in round {ROUND}")), "{line}");
    assert!(!line.contains("no block"), "{line}");
    assert_eq!(floor_line(&KEY, &at, &Decided::default()), None);
}
