use super::*;

use chain_exec::{
    consensus::NoRosters,
    handlers::{champion_governance as gov, Cx},
    meter::{Meter, Metered, UNMETERED},
    tdh::HeldLists,
    Block, EntryOrdinal, Fail, Signer,
};
use chain_state::{keys::KeyBuilder, state::StateWrite, State};
use chain_tx::{champion_governance::VOTE, codes, hash::address_word, schema::Value, TxHeader};

fn ballot(confirmed: &Confirmed<'_>) -> gov::Ballot {
    let p = confirmed.poll.unwrap();
    gov::Ballot {
        champion: confirmed.act.scope.champion,
        digest: confirmed.act.digest,
        opens: p.opens,
        closes: p.closes,
        expires: p.expires,
        mode: p.mode,
        quorum_bps: p.quorum_bps,
        candidates: p.candidates.clone(),
        voters: p.voters.clone(),
        recused: p.recused.clone(),
    }
}

fn vote(state: &mut State, digest: Id, voter: u8, choice: u8, params: &Params, now: u64) -> Result<(), Fail> {
    place(state, &UNMETERED, digest, voter, choice, params, now)
}

fn place(
    state: &mut dyn StateWrite,
    meter: &Meter,
    digest: Id,
    voter: u8,
    choice: u8,
    params: &Params,
    now: u64,
) -> Result<(), Fail> {
    let address = [voter; 20];
    let header = TxHeader {
        rule_version: params.rules.version,
        key_type: 1,
        key_id: address_word(&address),
        principal: [voter; 32],
        fee_mode: 3,
        ..Default::default()
    };
    let ctx = Cx {
        header: &header,
        tx_id: &[42; 32],
        signer: &Signer::Wallet { address },
        block: &Block { height: 101, time_ms: now },
        params,
        tdh: &HeldLists::new(),
        rosters: &NoRosters,
        meter,
        fee: None,
        entry_ordinal: &EntryOrdinal::new(),
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    let body = Value::Struct(vec![Value::b32(&digest), Value::Uint(choice.into())]);
    gov::run(state, &ctx, VOTE, &body)
}

fn new_ballot(proposal: Poll) -> (State, Book, Decision, CertifiedAct, gov::Ballot) {
    let (ledger, first) = opened();
    let certificate = CertifiedAct { poll: Some(proposal.clone()), ..approved(&first) };
    let live = Observed { poll: Some(&proposal), ..observe(&first, &certificate, NEXT) };
    let joined = ledger.confirm(&certificate, &live).unwrap();
    let terms = ballot(&joined);
    let mut s = State::new();
    gov::open_vote(&mut s, &terms).unwrap();
    (s, ledger, first, certificate, terms)
}

fn declined(r: Result<(), Fail>) -> u16 {
    match r {
        Err(Fail::Rule(f)) => f.code,
        _ => panic!("expected a rule refusal"),
    }
}

fn read_winner(s: &State, b: &gov::Ballot, now: u64) -> Option<Id> {
    gov::winner(s, &b.champion, &b.digest, now).unwrap()
}

#[test]
fn exact_quorum_excludes_recused_weight_and_counts_abstention() {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = parameters(version);
        let big = 1_u128 << 64;
        let terms = Poll {
            mode: 2,
            candidates: vec![],
            voters: vec![([14; 32], u128::MAX), ([15; 32], big), ([16; 32], big)],
            ..poll()
        };
        let (mut s, _, _, _, b) = new_ballot(terms);
        let start = s.roots();
        assert_eq!(declined(vote(&mut s, b.digest, 14, 1, &p, b.opens)), 0x310a);
        assert_eq!(declined(vote(&mut s, b.digest, 16, 1, &p, b.opens - 1)), 0x3120);
        assert_eq!(declined(vote(&mut s, b.digest, 17, 1, &p, b.opens)), 0x311f);
        assert_eq!(s.roots(), start);
        vote(&mut s, b.digest, 15, 1, &p, b.opens).unwrap();
        let yes = s.roots();
        assert_ne!(start, yes);
        assert_eq!(declined(vote(&mut s, b.digest, 15, 2, &p, b.opens)), codes::ALREADY_EXISTS);
        assert_eq!(declined(vote(&mut s, b.digest, 16, 2, &p, b.closes)), 0x3120);
        assert_eq!(s.roots(), yes);
        assert_eq!(read_winner(&s, &b, b.closes - 1), None);
        // Half of the eligible weight voted yes, the remainder abstained.
        assert_eq!(read_winner(&s, &b, b.closes), Some(b.digest));
        assert_eq!(read_winner(&s, &b, b.expires), None);
        let mut tie = s.fork();
        vote(&mut tie, b.digest, 16, 2, &p, b.closes - 1).unwrap();
        assert_eq!(read_winner(&tie, &b, b.closes), None);
        assert_eq!(read_winner(&s, &b, b.closes), Some(b.digest));
        assert_eq!(s.roots(), yes);
    }
}

// Compare the implementation's rounded quorum against integer ratios.
// The two small active weights fit even after scaling. The third member
// is recused and its weight must be omitted before any addition.
fn by_ratio(mode: u8, b: &gov::Ballot, votes: [u8; 2], weights: [u128; 2]) -> Option<Id> {
    let total = weights[0] + weights[1];
    let enough = |weight: u128| weight * 10_000 >= total * u128::from(b.quorum_bps);
    let sum = |v| weights.iter().zip(votes).filter(|(_, choice)| *choice == v).map(|(w, _)| *w).sum::<u128>();
    let yes = sum(1);
    let no = sum(2);
    match mode {
        1 => (!(no > yes && enough(no))).then_some(b.digest),
        2 => (yes > no && enough(yes)).then_some(b.digest),
        3 => Some(b.candidates[usize::from(enough(yes + no) && no > yes)]),
        _ => unreachable!(),
    }
}

#[test]
fn the_result_and_both_roots_are_independent_of_vote_order() {
    let mut examined = 0;
    let mut distribution = [[0_usize; 3]; 3];
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = parameters(version);
        for mode in [1, 2, 3] {
            for quorum_bps in [500, 5_000, 10_000] {
                for weights in [[1, 1], [3, 4], [1_u128 << 64, (1_u128 << 64) + 1]] {
                    let mut terms = Poll {
                        mode,
                        quorum_bps,
                        voters: vec![([14; 32], u128::MAX), ([15; 32], weights[0]), ([16; 32], weights[1])],
                        ..poll()
                    };
                    if mode != 3 {
                        terms.candidates.clear();
                    }
                    let (start, _, _, _, b) = new_ballot(terms);
                    let original = start.roots();
                    for a in 0..=2 {
                        for c in 0..=2 {
                            let votes = [a, c];
                            let expected = by_ratio(mode, &b, votes, weights);
                            let result_index = match expected {
                                None => 0,
                                Some(id) if mode == 3 && id == b.candidates[1] => 2,
                                Some(_) => 1,
                            };
                            distribution[usize::from(mode - 1)][result_index] += 1;
                            let cast = |order: [usize; 2]| {
                                let mut branch = start.fork();
                                for i in order {
                                    if votes[i] != 0 {
                                        vote(&mut branch, b.digest, [15, 16][i], votes[i], &p, b.opens).unwrap();
                                    }
                                }
                                assert_eq!(read_winner(&branch, &b, b.closes), expected);
                                branch.roots()
                            };
                            assert_eq!(cast([0, 1]), cast([1, 0]));
                            assert_eq!(start.roots(), original);
                            examined += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(examined, 486);
    // Columns count refusals, the proposal or first choice, and the second choice.
    assert_eq!(distribution, [[46, 116, 0], [116, 46, 0], [0, 112, 50]]);
}

#[test]
fn a_lift_keeps_the_recorded_winner_but_cannot_restore_a_spent_budget() {
    let p = parameters(19);
    let (mut s, mut ledger, first, cert, b) = new_ballot(poll());
    vote(&mut s, b.digest, 15, 2, &p, b.opens).unwrap();
    // A stored pause ran from 150 to 225. The proposal was created
    // before the pause and a later proposal lifted it early.
    let freeze = KeyBuilder::new(0xe160).b32(&b.champion).build();
    let mut raw = vec![0xe1, 0x60, 0, 1];
    for t in [150_u64, 225, 0, 0, 90, 215] {
        raw.extend(t.to_be_bytes());
    }
    raw.extend([1; 32]);
    raw.resize(4 + 288, 0);
    s.set(&freeze, raw).unwrap();
    let prior = s.roots();
    assert!(!gov::frozen(&s, &b.champion, 149).unwrap());
    assert!(gov::frozen(&s, &b.champion, 150).unwrap());
    let origin = ledger.admit(&cert, &observe(&first, &cert, NEXT), [91; 32]).unwrap();
    let pending = Pending { origin, act: cert.act, budget_id: [42; 32], amount: 13, submitted: b.candidates[1] };
    let review = |now, remaining| {
        let winner = read_winner(&s, &b, now);
        assert_eq!(winner, Some(pending.submitted));
        let live = Observed { now, frozen: gov::frozen(&s, &b.champion, now).unwrap(), ..observe(&first, &cert, LAST) };
        let clearance = Allowance {
            origin,
            act: cert.act,
            at: live.at,
            amount: pending.amount,
            budget: Budget { scope: SUBJECT, id: pending.budget_id, remaining },
            normal_fee: 2,
            latest_settled: None,
            winner,
            candidate: pending.submitted,
            per_act: 13,
            remaining_today: 13,
        };
        pending.resume(&ledger, &cert, &live, Some(clearance))
    };
    assert_eq!(review(224, 15), Disposition::Wait);
    assert_eq!(review(225, 14), Disposition::Discard);
    assert_eq!(review(225, 15), Disposition::SubmitForExecution);
    assert_eq!(s.roots(), prior);
}

#[test]
fn a_full_snapshot_and_its_first_vote_pay_for_different_records() {
    use chain_state::Overlay;
    use chain_tx::champion_governance as wire;

    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let params = parameters(version);
        let rate = u64::from(params.rules.state_ru_per_byte);
        assert!(rate > 0);
        let terms = Poll {
            candidates: (1..=8).map(|i| [i; 32]).collect(),
            voters: (1..=64).map(|i| ([i; 32], 1)).collect(),
            recused: (1..=63).map(|i| [i; 32]).collect(),
            ..poll()
        };
        let (plain, _, _, _, ballot) = new_ballot(terms);
        let mut s = State::new();
        let opening = Meter::unlimited();
        let mut first = Overlay::new(&s);
        gov::open_vote(&mut Metered::new(&mut first, &s, &opening), &ballot).unwrap();
        // A 34-byte key, a 3,585-byte value and the 64-byte leaf cost.
        assert_eq!(opening.handler_bytes(), 3_683);
        let opened = first.into_diff();
        s.apply(&opened).unwrap();
        assert_eq!(s.roots(), plain.roots());
        let before = s.roots();
        let units = wire::op_work(VOTE).unwrap();
        assert_eq!(wire::state_bytes(VOTE), Some(135));
        let required = units + 135 * rate;
        for limit in [required - 1, required] {
            let meter = Meter::new(limit, 0, rate);
            meter.add(units).unwrap();
            let mut overlay = Overlay::new(&s);
            place(&mut Metered::new(&mut overlay, &s, &meter), &meter, ballot.digest, 64, 8, &params, ballot.opens)
                .unwrap();
            // The fixed-size tally gains no bytes. The new ballot uses
            // a 66-byte key, five bytes of value and the same leaf cost.
            assert_eq!(meter.handler_bytes(), 135);
            assert_eq!(meter.ru_used(), required);
            assert_eq!(meter.out_of_work(), limit < required);
            let changes = overlay.into_diff();
            assert_eq!(s.roots(), before);
            if !meter.out_of_work() {
                s.apply(&changes).unwrap();
            }
        }
        assert_ne!(s.roots(), before);
        assert_eq!(read_winner(&s, &ballot, ballot.closes), Some(ballot.candidates[7]));
    }
}

// Independently computed as ceil((2^128 - 1) * basis points / 10_000)
// with exact integers. None of the products fit the implementation's
// weight type, apart from the single basis point case.
#[test]
fn a_vote_below_the_last_unit_of_the_quorum_has_a_different_result() {
    let thresholds = [
        (1, 34_028_236_692_093_846_346_337_460_743_176_822),
        (500, 17_014_118_346_046_923_173_168_730_371_588_410_573),
        (3_333, 113_416_112_894_748_789_872_342_756_657_008_344_878),
        (5_000, 170_141_183_460_469_231_731_687_303_715_884_105_728),
        (5_001, 170_175_211_697_161_325_578_033_641_176_627_282_549),
        (9_999, 340_248_338_684_246_369_617_028_269_971_025_034_634),
        (10_000, u128::MAX),
    ];
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = parameters(version);
        for (quorum_bps, threshold) in thresholds {
            for weight in [threshold - 1, threshold] {
                let mut voters = vec![([14; 32], u128::MAX), ([15; 32], weight)];
                if weight < u128::MAX {
                    voters.push(([16; 32], u128::MAX - weight));
                }
                for mode in [1, 2, 3] {
                    let mut terms = Poll { mode, quorum_bps, voters: voters.clone(), ..poll() };
                    if mode != 3 {
                        terms.candidates.clear();
                    }
                    let (mut s, _, _, _, b) = new_ballot(terms);
                    let choice = if mode == 2 { 1 } else { 2 };
                    vote(&mut s, b.digest, 15, choice, &p, b.closes - 1).unwrap();
                    let meets = weight == threshold;
                    let expected = match mode {
                        1 => (!meets).then_some(b.digest),
                        2 => meets.then_some(b.digest),
                        _ => Some(b.candidates[usize::from(meets)]),
                    };
                    assert_eq!(read_winner(&s, &b, b.closes), expected);
                    assert_eq!(read_winner(&s, &b, b.expires - 1), expected);
                    assert_eq!(read_winner(&s, &b, b.expires), None);
                    assert_eq!(gov::winner(&s, &[81; 32], &b.digest, b.closes).unwrap(), None);
                }
            }
        }
    }
}

#[test]
fn a_refused_snapshot_or_vote_changes_neither_root() {
    let (s, _, _, _, b) = new_ballot(poll());
    let p = parameters(19);
    for case in 0..17 {
        let mut invalid = b.clone();
        let mut expected = codes::FIELD_RULE;
        match case {
            0 => invalid.champion = ZERO,
            1 => invalid.digest = ZERO,
            2 => invalid.opens = invalid.closes,
            3 => invalid.expires = invalid.closes,
            4 => invalid.mode = 4,
            5 => invalid.quorum_bps = 0,
            6 => invalid.quorum_bps = 10_001,
            7 => invalid.candidates.clear(),
            8 => invalid.candidates[0] = invalid.candidates[1],
            9 => invalid.candidates = (1..=9).map(|i| [i; 32]).collect(),
            10 => invalid.recused.push([15; 32]),
            11 => invalid.recused = vec![[16; 32]],
            12 => invalid.voters.swap(0, 1),
            13 => invalid.voters[1].1 = 0,
            14 => invalid.voters[1].0 = invalid.voters[0].0,
            15 => invalid.voters = (1..=65).map(|i| ([i; 32], 1)).collect(),
            _ => {
                invalid.voters[1].1 = u128::MAX;
                invalid.voters.push(([16; 32], 1));
                expected = codes::LIMIT;
            }
        }
        let mut empty = State::new();
        let before = empty.roots();
        assert_eq!(declined(gov::open_vote(&mut empty, &invalid)), expected);
        assert_eq!(empty.roots(), before);
        assert_eq!(read_winner(&empty, &b, b.closes), None);
    }
    let mut branch = s.fork();
    let changed = gov::Ballot { closes: b.closes - 1, ..b.clone() };
    assert_eq!(declined(gov::open_vote(&mut branch, &changed)), codes::ALREADY_EXISTS);
    assert_eq!(declined(vote(&mut branch, b.digest, 15, 3, &p, b.opens)), codes::VOTE_OUT_OF_RANGE);
    assert_eq!(declined(vote(&mut branch, [17; 32], 15, 1, &p, b.opens)), codes::NOT_FOUND);
    assert_eq!(branch.roots(), s.roots());
    vote(&mut branch, b.digest, 15, 2, &p, b.closes - 1).unwrap();
    assert_eq!(read_winner(&branch, &b, b.closes), Some(b.candidates[1]));
    assert_eq!(read_winner(&s, &b, b.closes), Some(b.candidates[0]));
}
