//! The proxy TDH operations' classes under an identity policy (rule
//! version 12, `chain_tx::ptdh_classes`), from signed bytes to state:
//! admission (steps 1 to 8), step 9 and the handlers, under
//! `Rules::multisig_preview` (the pTDH row with identity policies) and the
//! same rule set with `Rules::with_ptdh_classes`.
//!
//! Identity X has wallets A, B and C under "any 2 of A, B, C" for MONEY
//! and POLICY. Before rule version 12 no pTDH operation is governed, so
//! one wallet lends X's TDH alone. From 12, PTDH_GRANT and PTDH_END_SET
//! are MONEY: one wallet alone is refused at step 9, and two of the three
//! pass, the handler then judging the body exactly as before. PTDH_REVOKE
//! and PTDH_RATE stay ungoverned: one wallet still takes a loan back or
//! rates through a grant.

use chain_exec::membership;
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, IdentityImport, Principal};
use chain_exec::{tx, Block, Env, Fail, Params, TxOutcome};
use chain_state::{keys, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::B32;
use chain_tx::header::TxHeader;
use chain_tx::ops::{Op, RatingSet};
use chain_tx::ptdh_ops::{scope, GrantScope, PtdhEndSet, PtdhGrant, PtdhGrantee, PtdhRate, PtdhRevoke};
use chain_tx::rules::Rules;
use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;

const NETWORK: B32 = [0x7c; 32];
const X: B32 = [0xab; 32];
const T0: u64 = 1_800_000_000_000;
const ONE: u128 = 1_000_000_000_000_000_000;

fn wallet(name: &str) -> Wallet {
    Wallet::from_seed(format!("rv12 ptdh classes wallet {name}").as_bytes())
}

fn a() -> Wallet {
    wallet("A")
}
fn b() -> Wallet {
    wallet("B")
}
fn c() -> Wallet {
    wallet("C")
}

/// Rule version 11's classes: the pTDH row with identity policies.
fn before() -> Rules {
    Rules::multisig_preview(NETWORK)
}

/// Rule version 12's: the same with `ptdh_classes::open`.
fn from_12() -> Rules {
    let r = before().with_ptdh_classes();
    assert!(r.ptdh() && r.identity_policies() && r.ptdh_classes());
    r
}

fn member(w: &Wallet) -> PolicyMember {
    PolicyMember { kind: 1, id: w.key_id() }
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(1, vec![], vec![i])
}

/// "Any 2 of" `ws`, for MONEY and POLICY.
fn two_of(ws: &[Wallet]) -> Policy {
    let n = ws.len() as u8;
    let rule = || {
        let mut nodes: Vec<PolicyNode> = (0..n).map(m).collect();
        nodes.push(PolicyNode::new(4, (0..n).collect(), vec![2]));
        nodes
    };
    Policy::from_rules(ws.iter().map(member).collect(), vec![(1, rule()), (2, rule())])
}

/// `op` for X, signed by `by` as entry 0, then `cosigners` in ascending
/// address order, as step 8 asks; `by`'s own nonce namespace, `nonce`.
fn signed(op: &Op, by: &Wallet, cosigners: &[Wallet], nonce: u64) -> Vec<u8> {
    let header = TxHeader {
        rule_version: 1,
        principal: X,
        key_type: 1,
        key_id: by.key_id(),
        nonce,
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work: 3_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: NETWORK,
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    let mut co: Vec<&Wallet> = cosigners.iter().collect();
    co.sort_by_key(|w| w.address());
    tx.signatures = std::iter::once(by.entry(&id)).chain(co.iter().map(|w| w.cosigner_entry(&id))).collect();
    tx.encode().unwrap()
}

/// Steps 1 to 10 under `rules`.
fn outcome(s: &State, rules: &Rules, bytes: &[u8]) -> TxOutcome {
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let (a, signers) = match tx::admit_signed_at(s, bytes, rules, &block, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(r)) => return TxOutcome::Inadmissible(r),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let params = Params::new(rules.clone());
    let tdh = HeldLists::new();
    let env = Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    tx::execute_signed(s, &env, &a, &signers.cosigners).unwrap()
}

/// One step 9 admits: the handler's code and detail.
fn ran(s: &State, rules: &Rules, bytes: &[u8]) -> (u16, u32) {
    match outcome(s, rules, bytes) {
        TxOutcome::Executed(e) => (e.code, e.detail),
        TxOutcome::Inadmissible(r) => panic!("inadmissible at step 9: {r}"),
    }
}

fn refused(s: &State, rules: &Rules, bytes: &[u8]) -> Reject {
    match outcome(s, rules, bytes) {
        TxOutcome::Inadmissible(r) => r,
        TxOutcome::Executed(e) => panic!("executed: 0x{:04X}", e.code),
    }
}

/// X with A, B and C bound natively, the import completed, under "any 2
/// of A, B, C", which all three set (A's nonce 0).
fn two_of_three() -> State {
    let r = before();
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let pr = Principal { kind: 1, status: 1, anchor: a().address(), ..Principal::default() };
    typed::put(&mut s, &keys::principal(&X), &pr).unwrap();
    for w in [a(), b(), c()] {
        membership::bind(&mut s, &X, &w.address(), membership::VIA_JOINED, 0, 1, r.ptdh()).unwrap();
    }
    let set = Op::PolicySet(two_of(&[a(), b(), c()]));
    match outcome(&s, &r, &signed(&set, &a(), &[b(), c()], 0)) {
        TxOutcome::Executed(e) => {
            assert_eq!(e.code, 0);
            s.apply(&e.diff).unwrap();
        }
        TxOutcome::Inadmissible(r) => panic!("the policy: {r}"),
    }
    s
}

fn grant() -> Op {
    Op::PtdhGrant(Box::new(PtdhGrant {
        scope: GrantScope { flags: scope::REP, ..GrantScope::default() },
        end_day: 0,
        grantees: vec![PtdhGrantee { kind: 1, id: [0x55; 32] }],
        amounts: vec![10],
    }))
}

fn end_set() -> Op {
    Op::PtdhEndSet(PtdhEndSet { grant_id: [0x56; 32], end_day: 0 })
}

fn revoke() -> Op {
    Op::PtdhRevoke(PtdhRevoke { grant_ids: vec![[0x56; 32]] })
}

fn rate() -> Op {
    let rating = RatingSet {
        matter: 1,
        target_kind: 1,
        target: [0x53; 32],
        category: [0x54; 32],
        category_name: String::new(),
        value: 5,
        prior_version: 0,
    };
    Op::PtdhRate(PtdhRate { rating, grant_id: [0x56; 32] })
}

/// PTDH_GRANT and PTDH_END_SET: before rule version 12 one wallet, C,
/// lends X's TDH alone; from 12 C alone is refused at step 9 (0x0212,
/// MONEY's rule not met), and A with B, two of the three, are admitted,
/// the handler judging the body as it did for C alone before.
#[test]
fn lending_needs_moneys_signers_from_rule_version_12() {
    let s = two_of_three();
    let (old, new) = (before(), from_12());
    let threshold = Reject::signatures(codes::SIGNER_THRESHOLD, 0);
    for op in [grant(), end_set()] {
        let c_alone = signed(&op, &c(), &[], 0);
        let at_11 = ran(&s, &old, &c_alone);
        assert_eq!(refused(&s, &new, &c_alone), threshold, "0x{:04X}", op.code());
        let a_and_b = signed(&op, &a(), &[b()], 1);
        assert_eq!(ran(&s, &new, &a_and_b), at_11, "0x{:04X}: the same handler verdict", op.code());
        assert_eq!(ran(&s, &old, &a_and_b), at_11, "0x{:04X}: two signers before 12 too", op.code());
    }
}

/// PTDH_REVOKE and PTDH_RATE stay ungoverned: one wallet alone is
/// admitted under both rule sets, with the same handler verdict.
#[test]
fn a_revoke_and_a_rating_stay_one_wallets() {
    let s = two_of_three();
    let (old, new) = (before(), from_12());
    for op in [revoke(), rate()] {
        let c_alone = signed(&op, &c(), &[], 0);
        assert_eq!(ran(&s, &new, &c_alone), ran(&s, &old, &c_alone), "0x{:04X}", op.code());
    }
}

/// An API draft reads a transaction's signers as step 9 does
/// (`wallet::draft_counts`, which `fees::sponsor::draft_checks` runs): C
/// alone lending X's TDH is drafted where step 9 admits it, below rule
/// version 12, and refused 0x0212 where step 9 refuses it, from 12; A with
/// B is drafted under both.
#[test]
fn a_draft_reads_the_lending_signers_as_step_9_does() {
    let s = two_of_three();
    for rules in [before(), from_12()] {
        for op in [grant(), end_set()] {
            for (by, cos, nonce) in [(c(), vec![], 0), (a(), vec![b()], 1)] {
                let bytes = signed(&op, &by, &cos, nonce);
                let at = chain_tx::envelope::admit(&bytes, &rules).unwrap();
                let keys: Vec<[u8; 20]> = std::iter::once(&by).chain(&cos).map(|w| w.address()).collect();
                let drafted = chain_exec::wallet::draft_counts(&s, &rules, &at, &keys, &[], true, T0 + 1_000);
                let drafted = match drafted {
                    Ok(_) => Ok(()),
                    Err(Fail::Rule(r)) => Err(r),
                    Err(Fail::Stop(e)) => panic!("{e}"),
                };
                let step_9 = match outcome(&s, &rules, &bytes) {
                    TxOutcome::Executed(_) => Ok(()),
                    TxOutcome::Inadmissible(r) => Err(r),
                };
                let (code, n, flag) = (op.code(), keys.len(), rules.ptdh_classes());
                assert_eq!(drafted, step_9, "0x{code:04X}, {n} signers, pTDH classes {flag}");
            }
        }
    }
}
