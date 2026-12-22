//! VOTE_SET, VOTE_RELEASE and the entries from signed bytes to state:
//! admission (steps 1 to 8), step 9 and the handler, under rule version
//! 7's rule set as the tests see it before the table holds its row
//! (`Rules::row7_preview`). A wallet votes on a REP credit; step 9's work
//! bound follows the voter's stored votes (P61 5.4); a session key whose
//! grant lists VOTE_SET votes, and the same key cannot sign an entry
//! (`wallet_only_ops`, 0x020D).

use chain_exec::decisions::{entry_status, phase, status, CREDIT_REP, NATIVE, SCOPE_DECISION};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{
    self, AddressBinding, BoundAt, Decision, DecisionEntryAt, Entry, IdentityImport, Principal, RatingTotal, Vote,
    VoterBudget, WavesImport,
};
use chain_exec::{tx, Block, EntryOrdinal, Env, Executed, Fail, Params, TxOutcome};
use chain_state::{keys, State};
use chain_tx::codes;
use chain_tx::envelope::SignedTx;
use chain_tx::hash::B32;
use chain_tx::header::TxHeader;
use chain_tx::ops::{code, BudgetLimit, CapabilityGrant, Op};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::testing::{SessionKey, Wallet};
use chain_tx::wave_ops::{DecisionConfig, SubmissionCreate, VoteSet};

const NETWORK: B32 = [0x67; 32];
const P: B32 = [0xa1; 32];
const D: B32 = [0xd1; 32];
const E: B32 = [0xe1; 32];
const CAT: B32 = [0xca; 32];
const T0: u64 = 1_800_000_000_000;

fn w1() -> Wallet {
    Wallet::from_seed(b"chain-exec decisions wallet 1")
}

fn key() -> SessionKey {
    SessionKey::from_seed(b"chain-exec decisions session key")
}

fn rules() -> Rules {
    Rules::row7_preview(NETWORK)
}

/// P with w1 bound, both imports completed; a PUBLISHED decision D on a REP
/// credit (category CAT) with one ACTIVE entry E; P's REP total in CAT is
/// 1,000.
fn genesis() -> State {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let waves = WavesImport { file_hash: [2; 32], count: 4, next: 4, start_ms: 0, done_height: 3 };
    typed::put(&mut s, &keys::waves_import(), &waves).unwrap();
    let p = Principal { kind: 1, status: 1, anchor: w1().address(), wallets: 1, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&P), &p).unwrap();
    let b = AddressBinding { principal_id: P, via: 7, index: 0, ..Default::default() };
    typed::put(&mut s, &keys::address_binding(&w1().address()), &b).unwrap();
    typed::put(&mut s, &keys::bound_at(&P, 0), &BoundAt { address: w1().address() }).unwrap();
    typed::put(&mut s, &keys::rating_total(1, &P, 1, &CAT), &RatingTotal { sum: 1_000, raters: 1 }).unwrap();
    let config = DecisionConfig {
        kind: 1,
        credit_source: CREDIT_REP,
        credit_param: CAT,
        credit_scope: SCOPE_DECISION,
        credit_mode: 1,
        min_vote: -1_000_000,
        max_vote: 1_000_000,
        first_result: T0 + 86_400_000,
        gaps: vec![86_400_000],
        rolling: true,
        winners_per_result: 1,
        max_entries_per_author: 3,
        ballots: 1,
        ..DecisionConfig::default()
    };
    let d = Decision {
        wave_id: [0x33; 32],
        config_version: 1,
        status: status::PUBLISHED,
        frozen: true,
        origin: NATIVE,
        config,
        next_result_time: T0 + 86_400_000,
        phase: phase::OPEN,
        active_entries: 1,
        ..Decision::default()
    };
    typed::put(&mut s, &keys::decision(&D), &d).unwrap();
    let e = Entry {
        decision_id: D,
        author: [0xa9; 32],
        version: 1,
        origin: NATIVE,
        manifest_hash: [0x4d; 32],
        status: entry_status::ACTIVE,
        t_last: T0 - 1_000,
        created_ms: T0 - 1_000,
        ..Entry::default()
    };
    typed::put(&mut s, &keys::entry(&E), &e).unwrap();
    typed::put(&mut s, &keys::decision_entry_at(&D, 0), &DecisionEntryAt { entry_id: E }).unwrap();
    s
}

fn wallet_header(nonce: u64, max_work: u64) -> TxHeader {
    TxHeader {
        rule_version: 1,
        principal: P,
        key_type: 1,
        key_id: w1().key_id(),
        nonce,
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_work,
        ..TxHeader::default()
    }
}

fn signed_by(h: TxHeader, op: &Op, sign: impl Fn(&B32) -> chain_tx::header::SigEntry) -> Vec<u8> {
    let mut tx = SignedTx {
        network_id: NETWORK,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![sign(&id)];
    tx.encode().unwrap()
}

fn by_wallet(h: TxHeader, op: &Op) -> Vec<u8> {
    signed_by(h, op, |id| w1().entry(id))
}

fn block() -> Block {
    Block { height: 9, time_ms: T0 + 1_000 }
}

/// Steps 1 to 8: the admitted transaction, or the refusal.
fn admit(s: &State, bytes: &[u8]) -> Result<chain_tx::envelope::Admitted, Fail> {
    tx::admit_at(s, bytes, &rules(), &block(), &Native)
}

/// Steps 9 and 10.
fn outcome(s: &State, bytes: &[u8]) -> TxOutcome {
    let a = match admit(s, bytes) {
        Ok(a) => a,
        Err(e) => panic!("refused at admission: {e:?}"),
    };
    let params = Params::new(rules());
    let tdh = HeldLists::new();
    tx::execute(s, &Env { block: block(), params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() }, &a)
        .unwrap()
}

/// Steps 9 and 10 for a transaction admitted by steps 1 to 6 alone
/// (`chain_tx::envelope::admit`): step 9's own gates, which `run` reads
/// for a caller that admits another way than `admit_signed_at`.
fn step_9_alone(s: &State, bytes: &[u8]) -> TxOutcome {
    let a = chain_tx::envelope::admit(bytes, &rules()).unwrap();
    let params = Params::new(rules());
    let tdh = HeldLists::new();
    tx::execute(s, &Env { block: block(), params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() }, &a)
        .unwrap()
}

fn executed(s: &mut State, bytes: &[u8]) -> Executed {
    match outcome(s, bytes) {
        TxOutcome::Executed(e) => {
            s.apply(&e.diff).unwrap();
            e
        }
        TxOutcome::Inadmissible(r) => panic!("inadmissible at step 9: {r}"),
    }
}

fn vote(amount: i64, prior: u64) -> Op {
    Op::VoteSet(VoteSet {
        decision_id: D,
        expected_config_version: 1,
        entry_id: E,
        amount,
        prior_vote_version: prior,
        budget_scope: SCOPE_DECISION,
    })
}

fn vote_of(s: &State) -> Vote {
    typed::get::<Vote, _>(s, &keys::vote(&P, &D, &E)).unwrap()
}

#[test]
fn a_wallet_votes_on_a_rep_credit() {
    let mut s = genesis();
    let e = executed(&mut s, &by_wallet(wallet_header(0, 1_000_000), &vote(600, 0)));
    assert_eq!((e.code, e.detail), (codes::OK, 0));
    assert_eq!(vote_of(&s), Vote { value: 600, updated_height: 9, index: 0 });
    let entry = typed::get::<Entry, _>(&s, &keys::entry(&E)).unwrap();
    assert_eq!(entry.total, 600);
    // Over the REP total of 1,000: 0x2603 naming field 4; the vote stays.
    let e = executed(&mut s, &by_wallet(wallet_header(1, 1_000_000), &vote(1_001, 9)));
    assert_eq!((e.code, e.detail), (codes::OVER_CREDIT, 4 << 16));
    assert_eq!(vote_of(&s).value, 600);
}

#[test]
fn step_9_bounds_a_vote_by_the_voters_stored_votes() {
    // P61 5.4: VOTE_SET's admission counts 20,500 RU for each of the
    // stored VoterBudget's activeVotes, at most maxVotesPerVoter, whether
    // or not a walk runs: 256 votes need 5,723,700 RU of maxWork with one
    // secp256k1 signature and no policy, past 1,000,000, the vote group's
    // isMember at its worst 68 reads (1.15).
    let mut s = genesis();
    let held = VoterBudget { spent: 256, active_votes: 256, walked_height: 5, scan_index: 0, peak: 1 };
    typed::put(&mut s, &keys::voter_budget(&P, &D), &held).unwrap();
    match outcome(&s, &by_wallet(wallet_header(0, 1_000_000), &vote(1, 0))) {
        TxOutcome::Inadmissible(r) => assert_eq!(r, chain_tx::codes::Reject::header(codes::WORK_EXHAUSTED, 14)),
        TxOutcome::Executed(e) => panic!("admitted: {:?}", e.code),
    }
    let bound = 103_800 + 68 * 3_700 + 18_500 + 256 * 20_500 + 90_000 + 236 * u64::from(rules().state_ru_per_byte);
    assert!(matches!(
        outcome(&s, &by_wallet(wallet_header(0, bound - 1), &vote(1, 0))),
        TxOutcome::Inadmissible(r) if r.code == codes::WORK_EXHAUSTED
    ));
    assert!(matches!(outcome(&s, &by_wallet(wallet_header(0, bound), &vote(1, 0))), TxOutcome::Executed(_)));
}

#[test]
fn a_session_key_whose_grant_lists_vote_set_votes_but_cannot_submit() {
    let mut s = genesis();
    let k = key();
    // P's wallet grants the key VOTE_SET with a FEE budget alone (row 7's
    // grant rules: a REP or NIC budget only for RATING_SET).
    let grant = Op::CapabilityGrant(CapabilityGrant {
        grantee_kind: 1,
        grantee: k.key_id(),
        grantee_key_type: 2,
        grantee_public_key: k.public_key().to_vec(),
        ops: vec![code::VOTE_SET],
        flags: 0,
        scopes: vec![],
        budgets: vec![BudgetLimit { kind: 4, asset_id: chain_tx::ids::asset_fake6529(), limit: 10u128.pow(19) }],
        not_before: 0,
        expires_at: T0 + 30 * 86_400_000,
        accept_mode: 1,
    });
    let gh = wallet_header(0, 1_000_000);
    let gbytes = by_wallet(gh.clone(), &grant);
    let gid = chain_tx::ids::object_id(&admit(&s, &gbytes).unwrap().tx_id, 0, chain_tx::ids::kind::CAPABILITY);
    let e = executed(&mut s, &gbytes);
    assert_eq!(e.code, codes::OK, "the grant");
    let kh = TxHeader { key_type: 2, key_id: k.key_id(), auth_ref: gid, nonce: 0, ..wallet_header(0, 1_000_000) };
    let e = executed(&mut s, &signed_by(kh.clone(), &vote(300, 0), |id| k.entry(id)));
    assert_eq!((e.code, e.detail), (codes::OK, 0));
    assert_eq!(vote_of(&s).value, 300);
    // SUBMISSION_CREATE is wallet-only: 0x020D at step 5.
    let mut cid = vec![0x01, 0x55, 0x12, 0x20];
    cid.extend([0x77; 32]);
    let entry = Op::SubmissionCreate(SubmissionCreate {
        decision_id: D,
        expected_config_version: 1,
        manifest_hash: [0x4e; 32],
        content_cid: cid,
    });
    let refused = admit(&s, &signed_by(TxHeader { nonce: 1, ..kh }, &entry, |id| k.entry(id))).err();
    assert!(matches!(&refused, Some(Fail::Rule(r)) if r.code == codes::WALLET_ONLY_OP), "{refused:?}");
}

#[test]
fn the_waves_gate_holds_the_entries_and_votes_until_the_import_completes() {
    // P61 1.15: 0x2507 WAVES_IMPORT_RUNNING at step 9, detail 0,
    // inadmissible, for every row-7 operation until WavesImport is present
    // with next == count.
    let mut cid = vec![0x01, 0x55, 0x12, 0x20];
    cid.extend([0x77; 32]);
    let ops = [
        vote(5, 0),
        Op::SubmissionCreate(SubmissionCreate {
            decision_id: D,
            expected_config_version: 1,
            manifest_hash: [0x4e; 32],
            content_cid: cid,
        }),
        Op::SubmissionWithdraw(chain_tx::wave_ops::SubmissionWithdraw { entry_id: E, expected_version: 1 }),
        Op::VoteRelease(chain_tx::wave_ops::VoteRelease { decision_id: D, voter: P }),
    ];
    let running = WavesImport { file_hash: [2; 32], count: 4, next: 3, start_ms: 0, done_height: 0 };
    for (name, import) in [("absent", None), ("running", Some(running))] {
        let mut s = genesis();
        match import {
            None => chain_state::records::remove(&mut s, &keys::waves_import()).unwrap(),
            Some(w) => typed::put(&mut s, &keys::waves_import(), &w).unwrap(),
        }
        // Admission refuses it (step 9 opens with the gates), and so does
        // step 9 itself for a transaction admitted another way.
        for op in &ops {
            let at = format!("{name} 0x{:04X}", op.code());
            let bytes = by_wallet(wallet_header(0, 1_000_000), op);
            let running = Err(Fail::Rule(codes::Reject::new(codes::WAVES_IMPORT_RUNNING)));
            assert_eq!(admit(&s, &bytes).map(|_| ()), running, "{at}");
            match step_9_alone(&s, &bytes) {
                TxOutcome::Inadmissible(r) => assert_eq!((r.code, r.detail), (codes::WAVES_IMPORT_RUNNING, 0), "{at}"),
                TxOutcome::Executed(e) => panic!("{at} executed: 0x{:04X}", e.code),
            }
        }
    }
    // Completed: VOTE_SET runs.
    let s = genesis();
    assert!(matches!(outcome(&s, &by_wallet(wallet_header(0, 1_000_000), &ops[0])), TxOutcome::Executed(_)));
}

#[test]
fn a_session_keys_vote_is_paid_from_its_grants_fee_budget() {
    // 1.15: a session key signs VOTE_SET under its grant's FEE budget alone;
    // section 6's fee step charges the vote to P's balance and adds the
    // charge to the budget's `spent`.
    use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
    use chain_exec::typed::{Balance, Capability};
    use chain_state::keys::HolderKind;
    let mut s = genesis();
    let asset = chain_tx::ids::asset_fake6529();
    typed::put(&mut s, &keys::balance(HolderKind::Principal, &P, &asset), &Balance { amount: 10u128.pow(24) }).unwrap();
    let k = key();
    let grant = Op::CapabilityGrant(CapabilityGrant {
        grantee_kind: 1,
        grantee: k.key_id(),
        grantee_key_type: 2,
        grantee_public_key: k.public_key().to_vec(),
        ops: vec![code::VOTE_SET],
        flags: 0,
        scopes: vec![],
        budgets: vec![BudgetLimit { kind: 4, asset_id: asset, limit: 10u128.pow(21) }],
        not_before: 0,
        expires_at: T0 + 30 * 86_400_000,
        accept_mode: 1,
    });
    let gbytes = by_wallet(wallet_header(0, 1_000_000), &grant);
    let gid = chain_tx::ids::object_id(&admit(&s, &gbytes).unwrap().tx_id, 0, chain_tx::ids::kind::CAPABILITY);
    assert_eq!(executed(&mut s, &gbytes).code, codes::OK);
    // The header's maxFee covers the worst fee at these base fees.
    let kh = TxHeader {
        key_type: 2,
        key_id: k.key_id(),
        auth_ref: gid,
        max_fee: 10u128.pow(19),
        ..wallet_header(0, 1_000_000)
    };
    let bytes = signed_by(kh, &vote(300, 0), |id| k.entry(id));
    let r = rules();
    let (a, signers) = tx::admit_signed_at(&s, &bytes, &r, &block(), &Native).unwrap();
    let fee_rules = FeeRules::v1();
    let fees = BlockFees {
        fee_rules: &fee_rules,
        base_fees: vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)],
        ru_so_far: 0,
        proposer: ([0xb0; 32], [0xb1; 32]),
    };
    let step = FeeStep::new(&fees, signers.fee_allowance, &r);
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    let env = Env { block: block(), params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
    let e = match tx::execute_charged(&s, &env, &a, &signers.cosigners, &step).unwrap() {
        TxOutcome::Executed(e) => e,
        TxOutcome::Inadmissible(r) => panic!("inadmissible: {r}"),
    };
    assert_eq!(e.code, codes::OK);
    let charge = e.fee.expect("a charged vote").charge;
    assert!(charge > 0);
    s.apply(&e.diff).unwrap();
    assert_eq!(vote_of(&s).value, 300);
    let g = typed::get::<Capability, _>(&s, &keys::capability(&gid)).unwrap();
    assert_eq!(g.budgets[0].spent, charge, "the FEE budget spent the vote's charge");
}
