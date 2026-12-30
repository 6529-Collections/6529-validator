//! Current 1113 preview behavior through the decision binding and original
//! vote handler. Each input is a synthetic, previously approved snapshot.
//! The tests grant no opening authority. Group policy, quorum, exclusions,
//! tie order and deadlines still require explicit product choices.
use super::*;

const DIGEST: B32 = [151; 32];
const VETO: u8 = 1;
const APPROVE: u8 = 2;
const WEIGHTED: u8 = 3;
// The second entry sorts after the third. A tie distinguishes proposal
// order from lexical order and fallback to the first entry.
const OFFERED: [B32; 3] = [[150; 32], [200; 32], [90; 32]];

fn preview(f: impl Fn(&State, &Cx<'_>)) {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = profile(version);
        let (s, list) = setup(64, &p);
        context(&p, &list, |cx| f(&s, cx));
    }
}

fn poll(mode: u8, quorum_bps: u16, weights: &[u128]) -> Proposal {
    let mut p = snapshot(DIGEST, lifecycle::CONSTITUTION);
    let b = &mut p.ballot;
    b.mode = mode;
    b.quorum_bps = quorum_bps;
    b.voters = weights.iter().enumerate().map(|(i, &w)| ([(i + 1) as u8; 32], w)).collect();
    if mode == WEIGHTED {
        b.candidates = OFFERED.to_vec();
    }
    p
}

fn ballot_at(s: &mut dyn StateWrite, cx: &Cx<'_>, voter: u8, choice: u8, now: u64) -> Result<(), Fail> {
    let address = [voter; 20];
    let h = TxHeader { principal: [voter; 32], key_id: address_word(&address), ..(*cx.header).clone() };
    let signer = Signer::Wallet { address };
    let block = Block { height: cx.block.height, time_ms: now };
    let mut tx_id = [voter; 32];
    tx_id[1] = choice;
    tx_id[2..10].copy_from_slice(&now.to_be_bytes());
    let voter = Cx { header: &h, tx_id: &tx_id, signer: &signer, block: &block, ..*cx };
    vote(s, &voter, &cast(&DIGEST, choice))
}

fn result(s: &State, when: u64) -> Option<B32> {
    winner(s, &ID, &DIGEST, 1, lifecycle::CONSTITUTION, when).unwrap()
}

fn observed(s: &State, cx: &Cx<'_>, p: &Proposal, marked: &[(u8, u8)]) -> Option<B32> {
    let mut copy = s.fork();
    open(&mut copy, cx, p).unwrap();
    for &(voter, choice) in marked {
        ballot_at(&mut copy, cx, voter, choice, NOW).unwrap();
    }
    result(&copy, p.ballot.closes)
}

fn rejected(s: &State, cx: &Cx<'_>, p: &Proposal, expected: u16) {
    let mut copy = s.fork();
    let roots = copy.roots();
    let opened = open(&mut copy, cx, p);
    assert!(matches!(opened, Err(Fail::Rule(r)) if r.code == expected));
    assert_eq!(copy.roots(), roots);
}

#[test]
fn preview_side_quorum_uses_eligible_weight_after_exclusions() {
    preview(|s, cx| {
        // Four support, three oppose and three abstain. The excluded 90
        // count neither towards quorum nor towards the winning side.
        for (bps, passes) in [(4_000, true), (4_001, false)] {
            let mut approve = poll(APPROVE, bps, &[4, 3, 3, 90]);
            approve.ballot.recused.push([4; 32]);
            assert_eq!(observed(s, cx, &approve, &[(1, 1), (2, 2)]), passes.then_some(DIGEST));
            let mut veto = poll(VETO, bps, &[4, 3, 3, 90]);
            veto.ballot.recused.push([4; 32]);
            assert_eq!(observed(s, cx, &veto, &[(1, 2), (2, 1)]), (!passes).then_some(DIGEST));
        }
        let mut p = poll(APPROVE, 4_000, &[4, 3, 3, 90]);
        p.ballot.recused.push([4; 32]);
        let mut copy = s.fork();
        open(&mut copy, cx, &p).unwrap();
        let roots = copy.roots();
        for (voter, choice, code) in [
            (4, 1, 0x310a),
            (5, 1, 0x311f),
            (1, 0, codes::FIELD_RULE),
            (1, 3, codes::VOTE_OUT_OF_RANGE),
            (1, 9, codes::FIELD_RULE),
        ] {
            let ballot = ballot_at(&mut copy, cx, voter, choice, NOW);
            assert!(matches!(ballot, Err(Fail::Rule(r)) if r.code == code));
            assert_eq!(copy.roots(), roots);
        }
    });
}

#[test]
fn preview_empty_turnout_differs_from_an_empty_or_invalid_electorate() {
    preview(|s, cx| {
        for (mode, expected) in [(VETO, Some(DIGEST)), (APPROVE, None), (WEIGHTED, Some(OFFERED[0]))] {
            let p = poll(mode, 5_000, &[1, 1]);
            assert_eq!(observed(s, cx, &p, &[]), expected);
            assert_eq!(observed(s, cx, &p, &[(1, 1), (2, 2)]), expected);
            let mut none = poll(mode, 5_000, &[1, 1]);
            none.ballot.recused = vec![[1; 32], [2; 32]];
            rejected(s, cx, &none, codes::FIELD_RULE);
            rejected(s, cx, &poll(mode, 5_000, &[]), codes::FIELD_RULE);
            rejected(s, cx, &poll(mode, 5_000, &[1, 0]), codes::FIELD_RULE);
            rejected(s, cx, &poll(mode, 0, &[1]), codes::FIELD_RULE);
            rejected(s, cx, &poll(mode, 10_001, &[1]), codes::FIELD_RULE);
        }
        for invalid in 0..6 {
            let mut p = poll(APPROVE, 5_000, &[1, 2, 3]);
            match invalid {
                0 => p.ballot.voters[1].0 = [1; 32],
                1 => p.ballot.voters.swap(0, 1),
                2 => p.ballot.voters[0].0 = ZERO32,
                3 => p.ballot.recused = vec![[1; 32], [1; 32]],
                4 => p.ballot.recused = vec![[2; 32], [1; 32]],
                _ => p.ballot.recused = vec![[4; 32]],
            }
            rejected(s, cx, &p, codes::FIELD_RULE);
        }
    });
}

#[test]
fn preview_weighted_turnout_and_equal_scores_keep_the_offered_order() {
    preview(|s, cx| {
        let choices = [(1, 2), (2, 3)];
        let at = poll(WEIGHTED, 5_000, &[2, 3, 5]);
        let below = poll(WEIGHTED, 5_001, &[2, 3, 5]);
        assert_eq!(observed(s, cx, &at, &choices), Some(OFFERED[2]));
        assert_eq!(observed(s, cx, &below, &choices), Some(OFFERED[0]));
        let tied = poll(WEIGHTED, 5_000, &[3, 3, 4]);
        for votes in [choices, [(2, 3), (1, 2)]] {
            assert_eq!(observed(s, cx, &tied, &votes), Some(OFFERED[1]));
        }
        let too_many = (1u8..=9).map(|x| [x; 32]).collect::<Vec<B32>>();
        for invalid in [vec![], vec![ZERO32], vec![DIGEST, DIGEST], too_many] {
            let mut p = poll(WEIGHTED, 5_000, &[1]);
            p.ballot.candidates = invalid;
            rejected(s, cx, &p, codes::FIELD_RULE);
        }
    });
}

#[test]
fn preview_window_endpoints_and_earlier_votes_survive_a_pause() {
    preview(|s, cx| {
        let mut copy = s.fork();
        let p = poll(APPROVE, 5_000, &[2, 2, 1, 1]);
        let end = p.ballot.closes;
        let expires = p.ballot.expires;
        open(&mut copy, cx, &p).unwrap();
        let roots = copy.roots();
        let early = ballot_at(&mut copy, cx, 1, 1, NOW - 1);
        assert!(matches!(early, Err(Fail::Rule(r)) if r.code == 0x3120));
        assert_eq!(copy.roots(), roots);
        ballot_at(&mut copy, cx, 1, 1, NOW).unwrap();
        frozen_until(&mut copy, end + 20);
        let later = Block { height: cx.block.height, time_ms: NOW + 1 };
        let paused = Cx { block: &later, ..*cx };
        let mut next = poll(APPROVE, 5_000, &[2, 2]);
        next.ballot.digest = [152; 32];
        next.ballot.opens = later.time_ms;
        rejected(&copy, &paused, &next, 0x3108);
        ballot_at(&mut copy, &paused, 2, 2, NOW + 1).unwrap();
        ballot_at(&mut copy, &paused, 3, 1, end - 1).unwrap();
        let roots = copy.roots();
        let again = ballot_at(&mut copy, &paused, 1, 2, end - 1);
        assert!(matches!(again, Err(Fail::Rule(r)) if r.code == codes::ALREADY_EXISTS));
        let late = ballot_at(&mut copy, &paused, 4, 2, end);
        assert!(matches!(late, Err(Fail::Rule(r)) if r.code == 0x3120));
        assert_eq!(result(&copy, end - 1), None);
        assert_eq!(result(&copy, end), Some(DIGEST));
        assert_eq!(result(&copy, expires - 1), Some(DIGEST));
        assert_eq!(result(&copy, expires), None);
        assert_eq!(copy.roots(), roots);
    });
}

#[test]
fn preview_u128_quorum_rounding_and_nonrecused_overflow_are_exact() {
    // Independent constants for ceil((2^128 - 1) * basis_points / 10_000).
    // No intermediate fixed-width product is needed for these inputs.
    const CASES: [(u16, u128); 6] = [
        (1, 34_028_236_692_093_846_346_337_460_743_176_822),
        (3_333, 113_416_112_894_748_789_872_342_756_657_008_344_878),
        (5_000, 170_141_183_460_469_231_731_687_303_715_884_105_728),
        (6_667, 226_866_254_026_189_673_591_031_850_774_759_866_578),
        (9_999, 340_248_338_684_246_369_617_028_269_971_025_034_634),
        (10_000, u128::MAX),
    ];
    preview(|s, cx| {
        for (bps, need) in CASES {
            for support in [need - 1, need] {
                let mut weights = vec![support];
                if support < u128::MAX {
                    weights.push(u128::MAX - support);
                }
                let pass = support == need;
                let yes = poll(APPROVE, bps, &weights);
                let no = poll(VETO, bps, &weights);
                let ranked = poll(WEIGHTED, bps, &weights);
                assert_eq!(observed(s, cx, &yes, &[(1, 1)]), pass.then_some(DIGEST));
                assert_eq!(observed(s, cx, &no, &[(1, 2)]), (!pass).then_some(DIGEST));
                let expected = OFFERED[if pass { 2 } else { 0 }];
                assert_eq!(observed(s, cx, &ranked, &[(1, 3)]), Some(expected));
            }
        }
        let mut p = poll(APPROVE, 10_000, &[u128::MAX, 1]);
        rejected(s, cx, &p, codes::LIMIT);
        p.ballot.recused.push([2; 32]);
        assert_eq!(observed(s, cx, &p, &[(1, 1)]), Some(DIGEST));
    });
}

#[test]
fn preview_sixty_fourth_voter_is_decisive_and_a_larger_list_is_rejected() {
    preview(|s, cx| {
        let mut copy = s.fork();
        let all = poll(APPROVE, 5_000, &[1; 64]);
        let prefix = poll(APPROVE, 5_000, &[1; 63]);
        let early: Vec<_> = (1..=63).map(|v| (v, if v <= 32 { 1 } else { 2 })).collect();
        assert_eq!(observed(s, cx, &prefix, &early), Some(DIGEST));
        open(&mut copy, cx, &all).unwrap();
        for (voter, choice) in early {
            ballot_at(&mut copy, cx, voter, choice, NOW).unwrap();
        }
        let (app_count, registration_count) = copy.len();
        measure(&mut copy, cx.params, "64th voter", 135, |s| ballot_at(s, cx, 64, 2, NOW));
        let (app_after, registration_after) = copy.len();
        assert_eq!(app_after + registration_after, app_count + registration_count + 1);
        let receipt = KeyBuilder::new(0xe162).b32(&DIGEST).b32(&[64; 32]).build();
        let bytes = StateView::get(&copy, &receipt).unwrap().unwrap();
        assert_eq!(bytes, [0xe1, 0x62, 0, 1, 2]);
        assert_eq!(receipt.len() + bytes.len() + 64, 135);
        assert_eq!(result(&copy, all.ballot.closes), None);
        rejected(s, cx, &poll(APPROVE, 5_000, &[1; 65]), codes::FIELD_RULE);
    });
}

#[test]
fn preview_bad_windows_and_duplicate_openings_do_not_change_the_bound_vote() {
    preview(|s, cx| {
        for invalid in 0..5 {
            let mut p = poll(APPROVE, 5_000, &[1]);
            match invalid {
                0 => p.ballot.opens = NOW - 1,
                1 => p.ballot.opens = NOW + 1,
                2 => p.ballot.closes = NOW,
                3 => p.ballot.expires = p.ballot.closes,
                _ => p.ballot.expires = p.ballot.closes - 1,
            }
            rejected(s, cx, &p, codes::FIELD_RULE);
        }

        let mut copy = s.fork();
        let approved = poll(APPROVE, 5_000, &[1, 1]);
        open(&mut copy, cx, &approved).unwrap();
        ballot_at(&mut copy, cx, 1, 1, NOW).unwrap();
        let mut substitute = poll(APPROVE, 10_000, &[1, 99]);
        substitute.source = [99; 32];
        rejected(&copy, cx, &substitute, codes::ALREADY_EXISTS);
        assert_eq!(result(&copy, approved.ballot.closes), Some(DIGEST));
    });
}
