//! The pTDH row's entry (`ptdh::ENTRY`) against rule version 7's final
//! values on this line, each worked out by the code rather than taken from
//! P65's figures: row 7's entry (`waves::ENTRY`), its `maxTxWork` floor,
//! its worst VOTE_SET and SETTLEMENT_REQUEST, and 3.2's commit rule. P65
//! section 11 gives each value's reason; section 12 the prices.

use chain_tx::header::{SigEntry, ROLE_SIGNER};
use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::ops::Op;
use chain_tx::ptdh_ops::{GrantScope, PtdhGrant, PtdhGrantee, PtdhRevoke};
use chain_tx::rules::{PTDH_MAX_VOTES_PER_VOTER, PTDH_MIN_MAX_TX_WORK, ROW7_MIN_MAX_TX_WORK};
use chain_tx::wave_ops::{SettlementRequest, VoteSet};
use chain_tx::work::{admission_bound_stored, ptdh as price, Stored};
use chain_tx::Rules;

fn ptdh() -> Rules {
    Rules::ptdh_preview(NETWORK_ID_VALIDATOR_2)
}

fn row7() -> Rules {
    Rules::row7_preview(NETWORK_ID_VALIDATOR_2)
}

fn entry(key: u16) -> u128 {
    chain_tx::ptdh::ENTRY.iter().find(|(k, _)| *k == key).map(|(_, v)| *v).expect("a key of the entry")
}

/// The worst signature, a secp256k1 one, as 5.4 counts both.
fn sig() -> [SigEntry; 1] {
    [SigEntry { role: ROLE_SIGNER, key_type: 1, sig: vec![], proof: vec![] }]
}

/// VOTE_SET at its most from a principal with a policy whose budget holds
/// `votes`: step 9's bound and the 1,044 bytes of records it writes beyond
/// it (5.4, vector `voteWalk`).
fn vote_set(rules: &Rules, votes: u32) -> u64 {
    let walk = Stored { active_votes: votes, live_pauses: 0 };
    admission_bound_stored(&Op::VoteSet(VoteSet::default()), &sig(), rules, true, &walk).unwrap()
        + 1_044 * u64::from(rules.state_ru_per_byte)
}

#[test]
fn row_7s_entry_is_what_the_row_starts_from() {
    let w = |k: u16| chain_tx::waves::ENTRY.iter().find(|(x, _)| *x == k).map(|(_, v)| *v);
    assert_eq!((w(0x061D), w(0x0668)), (Some(7_600), Some(256)));
    let r = row7();
    assert_eq!((r.import_records_per_block, r.max_votes_per_voter), (7_600, 256));
    assert_eq!((ROW7_MIN_MAX_TX_WORK, PTDH_MIN_MAX_TX_WORK), (5_870_000, 5_870_000));
    assert!(ptdh().max_tx_work >= PTDH_MIN_MAX_TX_WORK && r.max_tx_work >= ROW7_MIN_MAX_TX_WORK);
}

/// importRecordsPerBlock (0x061D): row 7's 7,600 less the grant scan's and
/// the settle's parts, each counted by its step's own rule (P61 1.38),
/// 567 + 566, and the rating scan's, 400 by its own rule as by row 7's
/// count, 6,467 (P65 11's 6,459 takes the rating scan's growth against
/// rule version 6's own-rule 392); the entry's 6,400 sits within the most
/// 3.2's commit rule allows, 6,972. The rule sets are as a chain reaches
/// them: rule version 3's vestRule 2 and offRosterWorkBps 2,000 over the
/// previews (as tests/waves_vectors.rs takes row 7's); the previews alone
/// allow 7,028.
/// The preview runs no merges, so no MERGE_WORK part and 1.14's queue: the
/// table's row 10 holds at most 6,585 (tests/commit_rule_rows.rs). Under
/// the densest-unit count these were 596 + 595, 410, 6,399, 6,904 and
/// 6,960.
#[test]
fn import_records_per_block_6_400() {
    let chain = |r: Rules| Rules { vest_rule: 2, off_roster_work_bps: 2_000, ..r };
    let (r7, r8) = (chain(row7()), chain(ptdh()));
    let (_, c7) = r7.system_commit_records();
    let (_, c8) = r8.system_commit_records();
    assert_eq!((c8.ptdh, c8.rating_scan, c7.rating_scan), (567 + 566, 400, 400));
    assert_eq!((c8.merge_work, c8.queue), (0, c7.queue));
    assert_eq!(7_600 - c8.ptdh - (c8.rating_scan - c7.rating_scan), 6_467);
    // P65 11 takes the rating scan's growth against
    // rule version 6's unit under its own rule, 392, where row 7's count is
    // 1.14's 400: 8 more, 1,141 in all, and 7,600 less them is 6,459.
    let v1 = chain_tx::work::Prices::table(chain_tx::rules::RuleSetKind::V1);
    let v6_own = price::exact_part(&[price::rating_reduced(v1, false, false).item(v1)], 2_000_000, 0, 0, None);
    assert_eq!((v6_own, 7_600 - c8.ptdh - (c8.rating_scan - v6_own)), (392, 6_459));
    let holds = |n: u32| Rules { import_records_per_block: n, ..r8.clone() }.commit_rule_holds();
    let (mut lo, mut hi) = (0u32, 8_193u32);
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if holds(mid) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let most = lo;
    assert_eq!(most, 6_972);
    assert!(Rules { import_records_per_block: 7_028, ..ptdh() }.commit_rule_holds());
    assert!(!Rules { import_records_per_block: 7_029, ..ptdh() }.commit_rule_holds());
    assert_eq!(entry(0x061D), 6_400);
    assert!(r8.commit_rule_holds() && r8.import_records_per_block == 6_400 && 6_400 <= most);
}

/// maxVotesPerVoter (0x0668): row 7's worst VOTE_SET at 256 votes is
/// 5,824,164 RU (`voteWalk`); under the pTDH row it reads 54 more records
/// and releases fewer votes, and 248 is the most whose worst fits the
/// 5,870,000 floor (P65 11).
#[test]
fn max_votes_per_voter_248() {
    assert_eq!(vote_set(&row7(), 256), 5_824_164);
    let r = ptdh();
    // A budget of 249 votes needs a rule set that allows them.
    let r249 = Rules { max_votes_per_voter: 249, ..r.clone() };
    let (at, over) = (vote_set(&r, 248), vote_set(&r249, 249));
    assert_eq!((at, over), (5_859_964, 5_880_464), "5,824,164 - 8 x 20,500 + 54 x 3,700");
    assert!(at <= PTDH_MIN_MAX_TX_WORK && over > PTDH_MIN_MAX_TX_WORK);
    assert_eq!(entry(0x0668), u128::from(PTDH_MAX_VOTES_PER_VOTER));
    assert_eq!(r.max_votes_per_voter, 248);
}

/// The floor the two rows share holds the waves row's worst
/// SETTLEMENT_REQUEST too: 27 entries from a principal with a policy at 16
/// live pauses, 5,865,614 RU (`rv7Prices`), the same under the pTDH row.
#[test]
fn the_floor_holds_settlement_request() {
    let pauses = Stored { active_votes: 0, live_pauses: 16 };
    let settle = |r: &Rules| {
        let o = Op::SettlementRequest(SettlementRequest { max_entries: 27, ..Default::default() });
        admission_bound_stored(&o, &sig(), r, true, &pauses).unwrap()
    };
    assert_eq!((settle(&row7()), settle(&ptdh())), (5_865_614, 5_865_614));
    assert!(settle(&ptdh()) <= PTDH_MIN_MAX_TX_WORK);
}

/// maxGranteesPerTx (0x0680): the owner's case as a body (one WAVE key,
/// identity grantees, one amount, the end day owner rule R2 gives every
/// grant) from a principal with a policy: 20 grantees fit the floor with
/// 57,406 RU to spare and 21 don't (P65 11 and 12). Without an end day it
/// fit 52. The other shapes under R2, as information: wallet grantees 18,
/// a DECISION key 23, UNLIMITED 24, REP or NIC only 56.
#[test]
fn max_grantees_per_tx_20() {
    let r = ptdh();
    let grant = |sc: GrantScope, kind: u8, end_day: u32, n: u8| {
        let o = Op::PtdhGrant(Box::new(PtdhGrant {
            scope: sc,
            end_day,
            grantees: (0..n)
                .map(|i| {
                    let mut id = [i + 1; 32];
                    if kind == 2 {
                        id = [0; 32];
                        id[12..].copy_from_slice(&[i + 1; 20]);
                    }
                    PtdhGrantee { kind, id }
                })
                .collect(),
            amounts: vec![10_000],
        }));
        admission_bound_stored(&o, &sig(), &r, true, &Stored::default()).unwrap()
    };
    let wave = || GrantScope { waves: vec![[9; 32]], ..GrantScope::default() };
    let owner = |n| grant(wave(), 1, 20_000, n);
    assert_eq!((owner(20), owner(21)), (5_812_594, 6_048_224));
    assert!(owner(20) <= PTDH_MIN_MAX_TX_WORK && owner(21) > PTDH_MIN_MAX_TX_WORK);
    assert_eq!(PTDH_MIN_MAX_TX_WORK - owner(20), 57_406);
    assert_eq!((grant(wave(), 1, 0, 52), grant(wave(), 1, 0, 53)), (5_784_824, 5_875_064), "no end day: 52");
    let most = |sc: &dyn Fn() -> GrantScope, kind: u8| {
        (1..=128u8).filter(|n| grant(sc(), kind, 20_000, *n) <= PTDH_MIN_MAX_TX_WORK).max().unwrap_or(0)
    };
    let decision = || GrantScope { decisions: vec![[8; 32]], ..GrantScope::default() };
    let unlimited = || GrantScope { flags: 1, ..GrantScope::default() };
    let rep = || GrantScope { flags: 4, ..GrantScope::default() };
    assert_eq!(
        (most(&wave, 1), most(&wave, 2), most(&decision, 1), most(&unlimited, 1), most(&rep, 1)),
        (20, 18, 23, 24, 56)
    );
    assert_eq!(entry(0x0680), u128::from(price::OWNER_CASE_FIT));
    assert_eq!(r.max_grantees_per_tx, 20);
}

/// maxRevokesPerTx (0x0684) and maxScopeItems (0x0682): 16 revokes of
/// grants at 8 narrow keys, 4,417,714 RU, under the floor; maxScopeItems
/// and maxNarrowScopes (0x0683) are 3.2's bounds, which admission counts
/// where a body doesn't show them.
#[test]
fn revokes_scope_items_and_narrow_scopes() {
    let r = ptdh();
    let o = Op::PtdhRevoke(PtdhRevoke { grant_ids: (1..=16u8).map(|i| [i; 32]).collect() });
    let worst = admission_bound_stored(&o, &sig(), &r, true, &Stored::default()).unwrap();
    assert_eq!(worst, 4_417_714);
    assert!(worst <= PTDH_MIN_MAX_TX_WORK);
    assert_eq!(
        (entry(0x0684), entry(0x0682), entry(0x0683)),
        (16, u128::from(price::SCOPE_ITEMS_CEILING), u128::from(price::NARROW_SCOPES_CEILING))
    );
    // The rest are no product of row 7's values: maxGrantsPerGrantor,
    // minGrantAmount and grantScanWaitMs.
    assert_eq!((entry(0x0681), entry(0x0685), entry(0x0686)), (4_096, 1, 7_200_000));
    assert_eq!(r.faults_test_only(), Vec::<String>::new());
}
