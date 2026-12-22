//! Taking a vote back without the walk (`chain_tx::vote_take_back`, P61 1.16
//! and 5.4, rule version 12, proposed): from the row that opens it, an
//! amount-0 VOTE_SET is admitted without the walk term. The rule set here
//! is the first chain's row 10, built from its schedule, with the take-back
//! opened over its definition, as row 12's `define` will open it.
//!
//! - Every row before rule version 12 keeps its bound: an amount-0
//!   VOTE_SET counts the walk as any other vote does, at each stored
//!   count. A row from 12, once the table holds one, has the take-back
//!   and counts no walk at amount 0.
//! - With the take-back, an identity and its wallet that both hold
//!   policies take a vote back with 16 passkey entries at 248 stored votes
//!   within `maxTxWork`, with VOTE_SET's 52,200 of handler state beside it;
//!   on row 10 the same vote needs the walk and is over. Any other amount
//!   and VOTE_RELEASE keep the walk.
//! - A locked default wallet takes a vote back with both its keys, at the
//!   bound with two entries; VOTE_SET keeps its class, EVERYDAY, so P alone
//!   is still refused while the wallet is locked.
//!
//! - The spec's bound cases (`rv12VoteTakeBack.bound`, the network
//!   draft A, `vectors/spec/vectors-rv12-take-back.json`): each case's
//!   admission opWork, bound, bound with the handler state and verdict,
//!   at its rule version.
//!
//! The bound is step 9's with W's AccountPolicy at its most beside it, as
//! chain-exec's step 9 adds it (`wallet_rules::WALLET_POLICY_READ_MAX`).

use chain_tx::envelope::Admitted;
use chain_tx::hash::address_word;
use chain_tx::header::{SigEntry, ROLE_COSIGNER, ROLE_SIGNER};
use chain_tx::ids::NETWORK_ID_VALIDATOR_2 as NET;
use chain_tx::ops::{code, Op};
use chain_tx::passkeys::{KEY_TYPE_P256, KEY_TYPE_WEBAUTHN};
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{rule_entry, Entry, Schedule};
use chain_tx::shared::{class, node, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::versions::{Definition, FIRST_CHAIN};
use chain_tx::wallet_rules::{self, judge, Path, WalletPolicy, WalletState, WALLET_POLICY_READ_MAX};
use chain_tx::wave_ops::{VoteRelease, VoteSet};
use chain_tx::work::{admission_bound_stored, admission_op_work_stored, check_bound, Stored};
use chain_tx::{codes, vote_take_back, SignedTx, TxHeader};
use serde_json::Value as Json;

/// The genesis day of rule version 1's values (`issuanceStartDay`).
const N0: u64 = 20_769;
/// The most votes a voter holds in a decision from the pTDH row (P65).
const MOST_VOTES: u32 = 248;
/// VOTE_SET's handler state outside its bound (5.4: 1,044 bytes at a
/// stateRuPerByte of 50), which a draft's `maxWork` adds.
const VOTE_SET_STATE: u64 = 52_200;
const ONE: u128 = 1_000_000_000_000_000_000;

/// The rule set in force at the first chain's row `v`: entry 0 and each
/// row's entry after it, a day apart.
fn row(v: u32) -> Rules {
    let mut es = vec![Entry::new(1, Rules::v1(NET).params(), 0, N0 * DAY_MS)];
    for w in 2..=v {
        let day = u32::try_from(N0).unwrap() + w - 1;
        es.push(rule_entry(&Schedule::new(es.clone(), NET), w, Some(day)).unwrap());
    }
    let last = es.len() - 1;
    Schedule::new(es, NET).rules(last).unwrap().clone()
}

/// Row 10's rule set with the take-back opened over its definition.
fn take_back() -> Rules {
    let mut r = row(10);
    let mut d = Definition::of(&r);
    vote_take_back::open(&mut d);
    r.define(&d);
    r
}

/// The rule set the vectors' rule version `v` names: the table's row `v`
/// once the table holds it. Until then, row 10's for rule version 11,
/// which changes nothing of VOTE_SET's, and row 10's with the take-back
/// opened for rule version 12, as row 12's `define` opens it.
fn rules_at(v: u32) -> Rules {
    if v <= FIRST_CHAIN.len() as u32 {
        return row(v);
    }
    if v >= vote_take_back::RULE_VERSION {
        take_back()
    } else {
        row(10)
    }
}

fn take_back_vectors() -> Json {
    let path = format!("{}/vectors/spec/vectors-rv12-take-back.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

fn vote(amount: i64) -> Op {
    Op::VoteSet(VoteSet {
        decision_id: [1; 32],
        expected_config_version: 1,
        entry_id: [2; 32],
        amount,
        prior_vote_version: 0,
        budget_scope: 0,
    })
}

fn stored(votes: u32) -> Stored {
    Stored { active_votes: votes, live_pauses: 0 }
}

/// Role 0 and `n - 1` co-signers, every one a passkey entry (keyType 6).
fn passkeys(n: usize) -> Vec<SigEntry> {
    let entry = |role| SigEntry { role, key_type: KEY_TYPE_WEBAUTHN, sig: vec![0; 64], proof: vec![] };
    std::iter::once(entry(ROLE_SIGNER)).chain((1..n).map(|_| entry(ROLE_COSIGNER))).collect()
}

/// Step 9's bound for an identity with a policy whose wallet W holds its
/// own rules, signed with `n` passkey entries at `votes` stored votes: the
/// identity's AccountPolicy at its most in the bound, and W's beside it.
fn bound(op: &Op, r: &Rules, n: usize, votes: u32) -> u64 {
    admission_bound_stored(op, &passkeys(n), r, true, &stored(votes)).unwrap() + WALLET_POLICY_READ_MAX
}

/// The walk's price a stored vote: five reads and 2,000 of compute.
fn walk_each(r: &Rules) -> u64 {
    let at_one = admission_op_work_stored(&Op::VoteRelease(release()), r, &stored(1)).unwrap();
    at_one - admission_op_work_stored(&Op::VoteRelease(release()), r, &stored(0)).unwrap()
}

fn release() -> VoteRelease {
    VoteRelease { decision_id: [1; 32], voter: [3; 32] }
}

/// Each row of the table: before rule version 12 the take-back is off and
/// an amount-0 VOTE_SET's bound is any vote's, the walk at each stored
/// count; from rule version 12, as the row that calls `open` has it, the
/// take-back is on and an amount-0 VOTE_SET counts no walk, while any
/// other amount still does. No count of rows is fixed: rows 11 and 12
/// hold as they are composed.
#[test]
fn rows_before_12_keep_the_walk_and_a_row_from_12_drops_it_at_amount_0() {
    let mut walking = 0;
    for v in 1..=FIRST_CHAIN.len() as u32 {
        let r = row(v);
        let on = v >= vote_take_back::RULE_VERSION;
        assert_eq!(r.vote_take_back, on, "rule version {v}");
        for votes in [0, 1, 147, MOST_VOTES] {
            let taken = admission_op_work_stored(&vote(0), &r, &stored(votes));
            let cast = admission_op_work_stored(&vote(5), &r, &stored(votes));
            if !r.runs(code::VOTE_SET, 1) {
                assert_eq!(taken, cast, "rule version {v} at {votes}");
                continue;
            }
            let walk = u64::from(votes) * walk_each(&r);
            let cast_none = admission_op_work_stored(&vote(5), &r, &stored(0)).unwrap();
            assert_eq!(cast.unwrap() - cast_none, walk, "rule version {v} at {votes}: any other amount walks");
            let want = if on { cast_none } else { cast.unwrap() };
            assert_eq!(taken, Some(want), "rule version {v} at {votes}: an amount-0 vote");
            walking += usize::from(!on);
        }
    }
    assert!(walking > 0, "a row before rule version 12 runs VOTE_SET");
    // Row 10's figures: 20,500 a vote, and with 16 passkeys at 248 stored
    // votes 8,037,004, over maxTxWork.
    let ten = row(10);
    assert_eq!(walk_each(&ten), 20_500);
    assert_eq!(ten.max_tx_work, 6_000_000);
    assert_eq!(bound(&vote(0), &ten, 16, MOST_VOTES), 8_037_004);
}

#[test]
fn sixteen_passkeys_take_a_vote_back_at_any_stored_count() {
    let ten = row(10);
    let r = take_back();
    assert!(r.vote_take_back && !ten.vote_take_back);
    assert_eq!((r.max_tx_work, r.max_votes_per_voter), (ten.max_tx_work, ten.max_votes_per_voter));
    // With the take-back: 2,953,004 at any stored count, 3,005,204 with
    // VOTE_SET's handler state, within maxTxWork.
    for votes in [0, 1, 146, 149, MOST_VOTES] {
        assert_eq!(bound(&vote(0), &r, 16, votes), 2_953_004, "{votes} stored");
    }
    assert!(bound(&vote(0), &r, 16, MOST_VOTES) + VOTE_SET_STATE <= r.max_tx_work);
    // Without it, row 10's: the walk, over maxTxWork.
    assert_eq!(bound(&vote(0), &ten, 16, MOST_VOTES), 8_037_004);
    assert!(bound(&vote(0), &ten, 16, MOST_VOTES) > ten.max_tx_work);
    // Any other amount keeps the walk, a negative one included, and so does
    // VOTE_RELEASE.
    for amount in [1, -1, i64::MAX, i64::MIN] {
        assert_eq!(bound(&vote(amount), &r, 16, MOST_VOTES), 8_037_004, "amount {amount}");
    }
    let rel = Op::VoteRelease(release());
    assert_eq!(bound(&rel, &r, 16, MOST_VOTES), bound(&rel, &ten, 16, MOST_VOTES));
    assert_eq!(bound(&rel, &r, 16, MOST_VOTES), 7_523_204);
    // One passkey entry: 817,004.
    assert_eq!(bound(&vote(0), &r, 1, MOST_VOTES), 817_004);
    // Only the walk moves: the rest of the bound is the same in both.
    let walk = u64::from(MOST_VOTES) * walk_each(&ten);
    assert_eq!(bound(&vote(0), &r, 16, MOST_VOTES) + walk, bound(&vote(0), &ten, 16, MOST_VOTES));
}

const P: [u8; 20] = [0x11; 20];
const B: [u8; 20] = [0x22; 20];
const R: [u8; 20] = [0x33; 20];
const W: [u8; 20] = [0x77; 20];

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}

/// The default personal wallet (B4): EVERYDAY P with a limit of 100;
/// MONEY ALL [P, B]; POLICY ALL [P, ANY [B, R]]; RECOVERY ANY [B, R];
/// STOP ANY [B, ALL [P, R]].
fn default_wallet() -> WalletPolicy {
    let member = |a: [u8; 20], kind| PolicyMember { kind, id: address_word(&a) };
    let all = |i: &[u8]| PolicyNode::new(node::ALL, i.to_vec(), vec![]);
    let any = |i: &[u8]| PolicyNode::new(node::ANY, i.to_vec(), vec![]);
    WalletPolicy::from_rules(
        vec![member(P, MEMBER_WALLET), member(B, MEMBER_WALLET), member(R, MEMBER_HELPER)],
        vec![
            (class::MONEY, vec![m(0), m(1), all(&[0, 1])]),
            (class::POLICY, vec![m(0), m(1), m(2), any(&[1, 2]), all(&[0, 3])]),
            (class::RECOVERY, vec![m(1), m(2), any(&[0, 1])]),
            (class::EVERYDAY, vec![m(0)]),
            (class::STOP, vec![m(1), m(0), m(2), all(&[1, 2]), any(&[0, 3])]),
        ],
        100 * ONE,
        7,
    )
}

/// `op` signed for wallet W.
fn by_w(op: Op) -> Admitted {
    let header =
        TxHeader { rule_version: 12, key_type: 1, key_id: address_word(&W), expires_at: 1, ..TxHeader::default() };
    let tx = SignedTx {
        network_id: NET,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    Admitted { tx, op, tx_id: [9; 32], size: 0 }
}

#[test]
fn a_locked_default_wallet_takes_a_vote_back_with_both_keys() {
    let r = take_back();
    let pol = default_wallet();
    let locked = WalletState {
        policy: &pol,
        pending: None,
        locked: true,
        bucket_left: 100 * ONE,
        spendable: 1_000 * ONE,
        solo_ok: true,
        escrow: wallet_rules::EscrowRead::NotRead,
        named_pending: None,
        control_waits: false,
        control_senior: false,
    };
    let back = by_w(vote(0));
    // VOTE_SET keeps its class at amount 0: EVERYDAY, which a locked
    // wallet meets only with MONEY's pair.
    assert_eq!(wallet_rules::wallet_op(&back.op, 1_000, &r.currency_asset), Some(wallet_rules::WalletOp::Everyday));
    assert_eq!(judge(&locked, &back, &[P, B], 1_000, &r).map(|v| v.path), Ok(Path::Money));
    assert_eq!(judge(&locked, &back, &[P], 1_000, &r).map(|v| v.path), Err(codes::Reject::new(codes::WALLET_LOCKED)));
    // Its bound with the two entries: 959,404 at any stored count, within
    // maxTxWork with the handler state; row 10's needs the walk at 248.
    for votes in [0, 245, MOST_VOTES] {
        assert_eq!(bound(&vote(0), &r, 2, votes), 959_404, "{votes} stored");
    }
    assert!(959_404 + VOTE_SET_STATE <= r.max_tx_work);
    assert_eq!(bound(&vote(0), &row(10), 2, MOST_VOTES), 959_404 + u64::from(MOST_VOTES) * 20_500);
}

/// The spec's bound cases (`rv12VoteTakeBack.bound`): its constants are the
/// code's, and each case's admission opWork, bound, bound with VOTE_SET's
/// handler state and verdict at `maxTxWork` are step 9's at the case's rule
/// version, for its signer entries (keyType 5 or 6) and stored votes.
#[test]
fn the_vectors_bound_cases() {
    let v = take_back_vectors();
    let b = &v["rv12VoteTakeBack"]["bound"];
    let n = |j: &Json| j.as_u64().unwrap();
    let ten = row(10);
    assert_eq!(n(&b["maxTxWork"]), ten.max_tx_work);
    assert_eq!(n(&b["stateRuPerByte"]), u64::from(ten.state_ru_per_byte));
    assert_eq!(n(&b["ptdhReads"]), chain_tx::work::ptdh::VOTE_SET_READS * ten.prices().read());
    for kt in [KEY_TYPE_P256, KEY_TYPE_WEBAUTHN] {
        assert_eq!(Some(n(&b["passkeySigWork"])), chain_tx::work::sig_work(kt), "keyType {kt}");
    }
    assert_eq!(n(&b["coSignerReads"]), ten.prices().cosigner());
    assert_eq!(n(&b["walletRecordRead"]), WALLET_POLICY_READ_MAX);
    assert_eq!(n(&b["identityRecordRead"]), chain_tx::work::POLICY_READ_MAX);
    assert_eq!(n(&b["handlerState"]), VOTE_SET_STATE);
    let cases = b["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 8);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let r = rules_at(u32::try_from(n(&c["ruleVersion"])).unwrap());
        let op = vote(c["amount"].as_i64().unwrap());
        let votes = u32::try_from(n(&c["storedVotes"])).unwrap();
        let entries = usize::try_from(n(&c["entries"])).unwrap();
        assert_eq!(admission_op_work_stored(&op, &r, &stored(votes)), Some(n(&c["admissionOpWork"])), "{name}");
        let got = bound(&op, &r, entries, votes);
        assert_eq!(got, n(&c["bound"]), "{name}");
        assert_eq!(got + VOTE_SET_STATE, n(&c["withHandlerState"]), "{name}");
        let verdict = match check_bound(r.max_tx_work, got) {
            Ok(()) => "admitted".to_string(),
            Err(e) => format!("0x{:04X}", e.code),
        };
        assert_eq!(verdict, c["expect"].as_str().unwrap(), "{name}");
    }
}
