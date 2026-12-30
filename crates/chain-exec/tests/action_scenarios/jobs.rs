//! Exercise the signed decision and job paths with a synthetic register.
//! Treat the register head as committed input. Delivery still checks the
//! event list, the opening and the issuer's record before paying a job.
use super::*;
use chain_exec::{
    decisions::export,
    eth::{events, head, lines},
    items, jobs, outbox,
    typed::{EthInput, OutboxEntry, ResultExport, ResultRecord},
};
use chain_state::state::Overlay;
use chain_tx::{
    codes,
    delivery_ops::{self as body, DecisionExport, DeliveryFeeClaim, DeliveryJobFund, DeliveryJobSettle},
    eth_input::{no_events, EthHead},
    eth_lines::{events_root, EthEvent, EthEvents, EthLineParam, EventKind},
    eth_ops::ExternalInputSubmit,
    hash::{keccak256, uint_word},
    work::{bridge as bw, delivery as dw, eth::PROOF_END},
};

const REGISTER: [u8; 20] = [0x61; 20];
const LINE: [u8; 20] = [0x56; 20];
const UNIT: u128 = 1_000_000_000_000_000_000;
const RESULT: u64 = T + DAY;

fn decision(x: &mut Run) -> B32 {
    x.funded_day();
    let wave_id = x.new_wave();
    let config = wo::DecisionConfig {
        kind: 1,
        credit_source: 1,
        credit_scope: 1,
        credit_mode: 1,
        min_vote: -1000,
        max_vote: 1000,
        first_result: RESULT,
        gaps: vec![DAY],
        rolling: true,
        time_lock: 3_600_000,
        winners_per_result: 1,
        max_entries_per_author: 3,
        outcome_template_hash: [81; 32],
        ballots: 1,
        ..Default::default()
    };
    let create = Op::DecisionCreate(Box::new(wo::DecisionCreate {
        wave_id,
        expected_version: 1,
        decision: Box::new(config),
        ..Default::default()
    }));
    let decision_id = object_id(&x.previous(1, &create, 0), 0, kind::DECISION);
    let settings = Op::DecisionExportSet(wo::DecisionExportSet {
        wave_id,
        decision_id,
        expected_export_version: 0,
        export_line: LINE,
        export_notice_sec: 86_400,
        export_window_sec: 604_800,
    });
    x.previous(2, &settings, WRONG_USER);
    x.previous(1, &settings, 0);
    x.previous(
        1,
        &Op::DecisionOpen(wo::DecisionOpen { decision_id, expected_config_version: 1, ..Default::default() }),
        0,
    );
    let submit = Op::SubmissionCreate(wo::SubmissionCreate {
        decision_id,
        expected_config_version: 1,
        manifest_hash: [70; 32],
        content_cid: [&[1u8, 0x55, 0x12, 0x20][..], &[70; 32]].concat(),
    });
    let entry_id = object_id(&x.previous(3, &submit, 0), 0, kind::ENTRY);
    x.previous(
        4,
        &Op::VoteSet(wo::VoteSet {
            decision_id,
            expected_config_version: 1,
            entry_id,
            amount: 10,
            prior_vote_version: 0,
            budget_scope: 1,
        }),
        0,
    );
    x.now = RESULT;
    x.wallet_action(
        5,
        &Op::SettlementRequest(wo::SettlementRequest { decision_id, occurrence: 0, max_entries: 10 }),
        0,
    );
    let result: ResultRecord = typed::get(&x.s, &keys::result(&decision_id, RESULT)).unwrap();
    assert!(export::exported(&result));
    assert_eq!(result.winners[0].entry_id, entry_id);
    decision_id
}

fn sample() -> (Run, B32) {
    let mut x = Run::new();
    let d = decision(&mut x);
    let publish = Op::DecisionExport(DecisionExport { decision_id: d, d: RESULT });
    assert_eq!(x.p.rules.outbox_open_register, 0);
    x.wallet_action(5, &publish, codes::REGISTER_NOT_LIVE);
    assert_eq!(outbox::count(&x.s).unwrap(), 0);
    let param = EthLineParam { role: 6, account: REGISTER, code_hash: [63; 32], rank: 1, share: 1, last_block: 0 };
    assert!(param.valid());
    x.p.rules.eth_line_params[0] = param;
    x.p.rules.outbox_open_register = 1;
    assert!(x.p.rules.delivery_faults_test_only().is_empty());
    let head = EthHead { number: 32, timestamp: x.now / 1000 - 1, ..Default::default() };
    typed::put(&mut x.s, &keys::eth_input(), &EthInput { seq: 1, head, ..Default::default() }).unwrap();
    lines::open(&mut x.s, &x.p.rules).unwrap();
    lines::set_line(&mut x.s, &x.p.rules, 1, &param, x.now).unwrap();
    assert!(!lines::register_live(&x.s, 1).unwrap());
    // The listed address still needs an ordinary signed account proof.
    prove_line(&mut x, 64, RESULT / 1000, param.code_hash);
    assert!(lines::register_live(&x.s, 1).unwrap());
    let time = x.now / 1000;
    commit_head(&mut x, 96, time, no_events(), [0x55; 32]);
    check_bound(&x, 5, &publish, 1, false);
    let origin = x.previous(1, &publish, 0);
    let e = entry(&x);
    let result: ResultRecord = typed::get(&x.s, &keys::result(&d, RESULT)).unwrap();
    assert_eq!(e.origin, origin);
    assert_eq!(e.line, LINE);
    assert_eq!(e.kind, chain_tx::outbox::kind::DECISION);
    assert_eq!(e.data_hash, body::data_hash(&d, RESULT, &result.outcome_hash, &export::winners_hash(&result)));
    assert_eq!(e.hook_ref, ids::result_id(&d, RESULT));
    assert_eq!(status(&x, &d), ResultExport { index: 0, status: jobs::PENDING_X });
    x.wallet_action(5, &publish, codes::RESULT_EXPORTED);
    assert_eq!(outbox::count(&x.s).unwrap(), 1);
    (x, d)
}

fn status(x: &Run, d: &B32) -> ResultExport {
    typed::get(&x.s, &keys::result_export(&ids::result_id(d, RESULT))).unwrap()
}

fn entry(x: &Run) -> OutboxEntry {
    typed::get(&x.s, &keys::outbox_entry(0)).unwrap()
}

fn offer(start: u128, max: u128) -> Op {
    Op::DeliveryJobFund(DeliveryJobFund { index: 0, start_amount: start, max_amount: max, rise_sec: 100 })
}

fn id(i: u8) -> B32 {
    body::job_id(0, &wallet(i).address())
}

fn escrow(x: &Run, i: u8) -> u128 {
    money::balance(&x.s, HolderKind::Escrow, &id(i), &x.cur()).unwrap()
}

fn claim(i: u8) -> Op {
    Op::DeliveryFeeClaim(DeliveryFeeClaim { job_id: id(i) })
}

fn settle(i: u8) -> Op {
    Op::DeliveryJobSettle(DeliveryJobSettle { job_id: id(i) })
}

// Sign a separate quote for boundary checks. Run the real fee step and
// compare the same verdict and journal on a compact witness, without
// applying the journal. The next signed action uses this same nonce.
pub(crate) fn quote(x: &Run, who: u8, op: &Op, max_work: u64, fee_mode: u8) -> Result<TxOutcome, chain_exec::Fail> {
    let r = &x.p.rules;
    let key = wallet(who);
    let header = TxHeader {
        rule_version: r.version,
        key_type: 1,
        key_id: key.key_id(),
        nonce: nonce::expected(&x.s, &ZERO32, &key.key_id(), 0).unwrap(),
        not_before: x.now - 1000,
        expires_at: x.now + 60_000,
        fee_mode,
        max_work,
        max_fee: 20 * UNIT,
        ..Default::default()
    };
    let mut tx = SignedTx {
        network_id: r.network_id,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    tx.signatures.push(key.entry(&tx.tx_id().unwrap()));
    let bytes = tx.encode().unwrap();
    let block = Block { height: x.height, time_ms: x.now };
    let pricing = x.pricing();
    let charges = BlockFees {
        fee_rules: &pricing,
        base_fees: fees::base_fees_of(&x.s, &pricing).unwrap(),
        ru_so_far: 0,
        proposer: (ZERO32, ZERO32),
    };
    let evaluate = |v: &dyn StateView| -> Result<TxOutcome, chain_exec::Fail> {
        let env = Env { params: &x.p, block, tdh: &x.lists, entry_ordinal: &EntryOrdinal::new() };
        let (a, s) = tx::admit_signed_at(v, &bytes, r, &block, &Native)?;
        let step = FeeStep::new(&charges, s.fee_allowance, r)
            .at_slot(chain_tx::private_groups::RefSlots::uniform(block.height, u64::from(r.slot_ms)));
        Ok(tx::execute_charged(v, &env, &a, &s.cosigners, &step)?)
    };
    let rec = Recorder::new(&x.s);
    let roots = x.s.roots();
    let verdict = evaluate(&rec);
    let witness = State::decode_witness(&x.s.witness(&rec.keys()).encode_witness(), &roots.0, &roots.1).unwrap();
    assert_eq!(evaluate(&witness), verdict);
    assert_eq!(x.s.roots(), roots);
    verdict
}

fn denied(x: &Run, who: u8, op: &Op, code: u16) {
    let verdict = quote(x, who, op, x.p.rules.max_tx_work, 3).unwrap();
    let TxOutcome::Inadmissible(reason) = verdict else { panic!("charged {verdict:?}") };
    assert_eq!(reason.code, code);
    if code != codes::FEE_UNCOVERED {
        assert_eq!(reason, codes::Reject::field(code, 1, 0));
    }
    println!("JOB_DENIED|{:04X}|{:04X}|{}", op.code(), code, reason.detail);
}

fn check_bound(x: &Run, who: u8, op: &Op, head: u32, first: bool) {
    let bound = dw::least_max_work(op.code(), &x.p.rules, head, first).unwrap();
    let ok = quote(x, who, op, bound, 3).unwrap();
    assert!(matches!(ok, TxOutcome::Executed(ref e) if e.code==0 && e.ru_used<=bound), "{ok:?}");
    let short = quote(x, who, op, bound - 1, 3).unwrap();
    assert!(matches!(short, TxOutcome::Inadmissible(e) if e.code==codes::WORK_EXHAUSTED), "{short:?}");
}

fn sweep(x: &mut Run, who: u8) {
    let cur = x.cur();
    let amount = money::balance(&x.s, HolderKind::Address, &addr(who), &cur).unwrap();
    money::debit(&mut x.s, HolderKind::Address, &addr(who), &cur, amount).unwrap();
    money::credit(&mut x.s, HolderKind::Address, &addr(10), &cur, amount).unwrap();
    assert_eq!(x.cash(who), x.paid[who as usize]);
}

// Replay both queue and register work against a compact witness and
// against a newly opened ledger, including its final committed roots.
pub(crate) fn system<T: Eq + std::fmt::Debug>(
    s: &mut State,
    height: u64,
    run: impl Fn(&dyn StateView) -> (T, Diff),
) -> T {
    let rec = Recorder::new(s);
    let out = run(&rec);
    let mut touched = rec.keys();
    touched.extend(out.1.keys().cloned());
    let (a, r) = s.roots();
    let mut witness = State::decode_witness(&s.witness(&touched).encode_witness(), &a, &r).unwrap();
    assert_eq!(run(&witness), out);
    reopened(s, height, Some(&out.1), Some(&out), |v, duplicate| (!duplicate).then(|| run(v)));
    s.apply(&out.1).unwrap();
    witness.apply(&out.1).unwrap();
    assert_eq!(s.roots(), witness.roots());
    out.0
}

fn prove_line(x: &mut Run, number: u64, time: u64, code: B32) {
    // The synthetic trie has a single account with nonce 1, zero balance,
    // empty storage and the supplied code hash. Its path is a leaf.
    let mut node = vec![0xf8, 106, 0xa1, 0x20];
    node.extend(keccak256(&REGISTER));
    node.extend([0xb8, 70, 0xf8, 68, 1, 0x80, 0xa0]);
    node.extend(chain_tx::eth_proof::empty_trie());
    node.push(0xa0);
    node.extend(code);
    commit_head(x, number, time, no_events(), keccak256(&node));
    x.wallet_action(
        4,
        &Op::ExternalInputSubmit(ExternalInputSubmit {
            trie: 1,
            number,
            account: REGISTER,
            line: 1,
            nodes: vec![node],
            ..Default::default()
        }),
        0,
    );
}

fn commit_head(x: &mut Run, number: u64, timestamp: u64, root: B32, state_root: B32) {
    let r = &x.p.rules;
    x.now = x.now.max(timestamp * 1000 + 10_000);
    let h = EthHead { number, timestamp, hash: uint_word(number.into()), state_root, ..Default::default() };
    let ran = system(&mut x.s, x.height, |v| {
        let mut s = Overlay::new(v);
        let input: EthInput = typed::get(v, &keys::eth_input()).unwrap();
        assert_eq!(number, input.head.number + u64::from(r.eth_grid_blocks));
        assert!(input.head.timestamp < timestamp);
        let done = head::commit(&mut s, &h, &root, x.now, r, input).unwrap();
        (done, s.into_diff())
    });
    assert_eq!(ran.0.is_some(), root == no_events());
    x.height += 1;
}

fn deliver(x: &mut Run, i: u8, extra: u64) {
    let e = entry(x);
    let take = |n, hash| EthEvent {
        line: 1,
        block_number: 100,
        log_index: n,
        topics: vec![EventKind::Consumed.topic0()],
        data_length: 128,
        data: [address_word(&e.line), uint_word(0), hash, addr(i)].concat(),
    };
    let events = vec![take(0, [99; 32]), take(1, e.entry_id), take(2, e.entry_id)];
    let root = events_root(&events.iter().map(|e| e.leaf(&REGISTER)).collect::<Vec<_>>());
    let at = e.not_before + u64::from(e.notice_sec) + 50;
    commit_head(x, 128, at, root, [0x55; 32]);
    let it = EthEvents { number: 128, first: 0, events, rest: no_events() };
    let r = &x.p.rules;
    let block = Block { time_ms: x.now, height: x.height };
    let done = system(&mut x.s, x.height, |v| {
        let mut s = Overlay::new(v);
        let ran = events::apply_item(&mut s, &it, r, &block).unwrap().unwrap();
        (ran, s.into_diff())
    });
    assert!(done.leaf.is_some());
    assert_eq!(done.handled, [(1, "no match"), (1, "executed"), (1, "no match")]);
    let p = r.prices();
    assert_eq!(
        done.work,
        bw::ITEM + 3 * (bw::EVENT + bw::CONSUMED) + extra + bw::completion(p.read(), p.commit(), 0, 0)
    );
    assert!(events::apply_item(&mut x.s, &it, r, &block).unwrap().is_err());
    assert!(!records::exists(&x.s, &keys::outbox_entry(0)).unwrap());
    assert!(jobs::entry_jobs(&x.s, 0).unwrap().is_none());
    x.height += 1;
}

fn next_day(ms: u64) -> u64 {
    (ms / DAY + 1) * DAY
}

fn due(x: &mut Run, time: u64, expected: &[u64]) {
    assert!(time >= x.now);
    x.now = time;
    let env = Env {
        params: &x.p,
        block: Block { time_ms: x.now, height: x.height },
        tdh: &x.lists,
        entry_ordinal: &EntryOrdinal::new(),
    };
    let result = system(&mut x.s, x.height, |v| {
        let mut s = Overlay::new(v);
        let ran = items::run_queue(&mut s, &env, 128, 1_000_000).unwrap();
        (ran, s.into_diff())
    });
    assert_eq!(result.ran.len(), expected.len(), "{result:?}");
    assert_eq!(result.work, expected.iter().sum::<u64>());
    println!("JOB_QUEUE|{time}|{}|{}", result.ran.len(), result.work);
    assert_eq!(items::run_queue(&mut x.s, &env, 128, 1_000_000).unwrap(), items::QueueRun::default());
    x.height += 1;
}

#[test]
fn a_bound_delivery_returns_the_difference_and_pays_only_once() {
    let (mut x, d) = sample();
    check_bound(&x, 3, &offer(2 * UNIT, 4 * UNIT), 0, true);
    x.wallet_action(3, &offer(2 * UNIT, 4 * UNIT), 0);
    assert_eq!((x.cash(3), escrow(&x, 3)), (BAL - 4 * UNIT, 4 * UNIT));
    x.wallet_action(3, &offer(2 * UNIT, 5 * UNIT), codes::JOB_EXISTS);
    x.wallet_action(2, &offer(2 * UNIT, BAL), codes::INSUFFICIENT_BALANCE);
    let extra = x.p.rules.prices().read() + dw::JOB_EXECUTED + dw::RELAYER_NUMBER;
    deliver(&mut x, 7, extra);
    assert_eq!((x.cash(3), x.cash(7), escrow(&x, 3)), (BAL - 3 * UNIT, BAL + 3 * UNIT, 0));
    assert!(jobs::job(&x.s, &id(3)).unwrap().is_none());
    assert_eq!(status(&x, &d), ResultExport { index: 0, status: jobs::EXECUTED_X });
    x.wallet_action(5, &Op::DecisionExport(DecisionExport { decision_id: d, d: RESULT }), codes::RESULT_EXPORTED);
}

#[test]
fn only_an_earned_job_can_pay_for_its_own_claim() {
    let (mut x, _) = sample();
    x.wallet_action(2, &offer(2 * UNIT, 4 * UNIT), 0);
    denied(&x, 2, &claim(2), codes::JOB_STATE);
    check_bound(&x, 3, &offer(1, 1), 0, false);
    x.wallet_action(3, &offer(1, 1), 0);
    let extra = x.p.rules.prices().read() + 2 * dw::JOB_EXECUTED;
    deliver(&mut x, 11, extra);
    let earned = jobs::job(&x.s, &id(2)).unwrap().unwrap();
    assert_eq!((earned.status, earned.pay, earned.relayer), (jobs::EARNED, 3 * UNIT, wallet(11).address()));
    assert_eq!(earned.claim_end_ms, x.now + x.p.rules.export_claim_window_ms);
    assert_eq!((x.cash(2), escrow(&x, 2), x.cash(11)), (BAL - 3 * UNIT, 3 * UNIT, 0));
    x.wallet_action(2, &settle(2), codes::JOB_STATE);
    denied(&x, 6, &claim(2), codes::NOT_RELAYER);
    denied(&x, 11, &claim(2), codes::RELAYER_NOT_BOUND);
    // Fund just the new identity. Move what remains back to the test
    // donor below so the claim starts with no separate balance.
    let cur = x.cur();
    money::debit(&mut x.s, HolderKind::Address, &addr(10), &cur, UNIT).unwrap();
    money::credit(&mut x.s, HolderKind::Address, &addr(11), &cur, UNIT).unwrap();
    x.wallet_action(
        11,
        &Op::IdentityCreate(chain_tx::ops::IdentityCreate {
            legacy_id: [0; 16],
            handle: String::new(),
            profile_doc_cid: vec![],
        }),
        0,
    );
    // A tiny bounty cannot spend the relayer's separate account funds.
    denied(&x, 11, &claim(3), codes::FEE_UNCOVERED);
    for mode in [1, 2] {
        assert_eq!(
            quote(&x, 11, &claim(2), x.p.rules.max_tx_work, mode),
            Err(chain_exec::Fail::Rule(codes::Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11)))
        );
    }
    sweep(&mut x, 11);
    x.p.rules.delivery_open = 0;
    let before = x.cash(11);
    check_bound(&x, 11, &claim(2), 0, false);
    x.wallet_action(11, &claim(2), 0);
    assert_eq!(x.cash(11), before + 3 * UNIT);
    assert_eq!(x.cash(10) + x.cash(11), BAL + 3 * UNIT);
    assert_eq!(escrow(&x, 2), 0);
    denied(&x, 11, &claim(2), codes::NOT_FOUND);
    x.now = earned.claim_end_ms;
    denied(&x, 11, &claim(3), codes::JOB_STATE);
    due(&mut x, earned.claim_end_ms, &[PROOF_END, bw::CHECK, dw::JOBS_ITEM]);
    assert_eq!(escrow(&x, 3), 1);
    due(&mut x, next_day(earned.claim_end_ms) - 1, &[]);
    assert_eq!(escrow(&x, 3), 1);
    due(&mut x, next_day(earned.claim_end_ms), &[dw::CLAIM_END_ITEM, dw::CLAIM_END_ITEM]);
    assert_eq!((x.cash(3), escrow(&x, 3)), (BAL, 0));
    assert_eq!((x.cash(2), x.cash(11)), (BAL - 3 * UNIT, before + 3 * UNIT));
    denied(&x, 11, &claim(3), codes::NOT_FOUND);
}

#[test]
fn an_allowance_cannot_offer_to_pay_a_claim() {
    use chain_tx::{
        sponsor::{member, FeeSponsorSet},
        wave_ops::Member,
    };

    let x = Run::new();
    let allowance = |op: Op| {
        Op::FeeSponsorSet(Box::new(FeeSponsorSet {
            beneficiaries: vec![Member { kind: member::ADDRESS, value: addr(2) }],
            ops: vec![op.code()],
            per_action_cap: UNIT,
            total_cap: 2 * UNIT,
            expires_at: x.now + DAY,
            ..Default::default()
        }))
    };
    assert_eq!(
        quote(&x, 1, &allowance(claim(2)), x.p.rules.max_tx_work, 3),
        Err(chain_exec::Fail::Rule(codes::Reject::field(codes::FIELD_RULE, 2, 1)))
    );
    let funded = quote(&x, 1, &allowance(offer(1, 1)), x.p.rules.max_tx_work, 3).unwrap();
    assert!(matches!(funded, TxOutcome::Executed(ref e) if e.code == 0), "{funded:?}");
}

#[test]
fn delayed_input_needs_settlement_and_only_the_funder_can_count_its_return() {
    let (mut x, d) = sample();
    x.wallet_action(3, &offer(UNIT, 5 * UNIT), 0);
    x.wallet_action(4, &offer(UNIT, 6 * UNIT), 0);
    let deadline = entry(&x).expires_at;
    let automatic = jobs::jobs_item(0, deadline);
    due(&mut x, next_day(automatic.due_time), &[PROOF_END, bw::CHECK, dw::JOBS_ITEM]);
    assert_eq!(escrow(&x, 3), 5 * UNIT);
    x.wallet_action(5, &offer(UNIT, 7 * UNIT), codes::ENTRY_CLOSED);
    x.wallet_action(5, &settle(3), codes::ENTRY_PENDING);
    let after = status(&x, &d);
    assert_eq!(after.status, jobs::PENDING_X);
    sweep(&mut x, 3);
    denied(&x, 3, &settle(3), codes::FEE_UNCOVERED);
    commit_head(&mut x, 128, deadline - 1, no_events(), [0x55; 32]);
    denied(&x, 3, &settle(3), codes::FEE_UNCOVERED);
    assert_eq!(escrow(&x, 4), 6 * UNIT);
    commit_head(&mut x, 160, deadline, no_events(), [0x55; 32]);
    assert_eq!(status(&x, &d), after);
    x.p.rules.delivery_open = 0;
    denied(&x, 3, &settle(4), codes::FEE_UNCOVERED);
    check_bound(&x, 3, &settle(3), 0, false);
    let before = x.cash(3);
    x.wallet_action(3, &settle(3), 0);
    assert_eq!((x.cash(3), x.cash(4)), (before + 5 * UNIT, BAL));
    assert_eq!((escrow(&x, 3), escrow(&x, 4)), (0, 0));
    assert!(!records::exists(&x.s, &keys::result_export(&ids::result_id(&d, RESULT))).unwrap());
    assert!(!records::exists(&x.s, &keys::outbox_entry(0)).unwrap());
    assert_eq!(jobs::entry_jobs(&x.s, 0).unwrap(), None);
    x.wallet_action(5, &settle(3), codes::NOT_FOUND);
}

#[test]
fn displaced_and_expired_offers_return_to_the_original_wallet() {
    let (mut x, d) = sample();
    for who in 2..=5 {
        x.wallet_action(who, &offer(UNIT, 3 * UNIT), 0);
    }
    x.wallet_action(6, &offer(UNIT, 3 * UNIT), codes::JOBS_FULL);
    x.wallet_action(6, &offer(UNIT, 4 * UNIT), 0);
    assert_eq!(jobs::entry_jobs(&x.s, 0).unwrap(), Some(vec![id(3), id(4), id(5), id(6)]));
    assert_eq!((x.cash(2), escrow(&x, 2)), (BAL, 0));
    assert_eq!(jobs::job(&x.s, &id(2)).unwrap(), None);
    let expiry = entry(&x).expires_at;
    let jobs_due = jobs::jobs_item(0, expiry).due_time;
    commit_head(&mut x, 128, expiry, no_events(), [0x55; 32]);
    due(&mut x, jobs_due, &[PROOF_END, bw::CHECK, bw::END]);
    assert!(!records::exists(&x.s, &keys::outbox_entry(0)).unwrap());
    assert!(!records::exists(&x.s, &keys::result_export(&ids::result_id(&d, RESULT))).unwrap());
    assert_eq!(escrow(&x, 6), 4 * UNIT);
    due(&mut x, next_day(jobs_due), &[dw::JOBS_ITEM]);
    for who in 2..=6 {
        assert_eq!((x.cash(who), escrow(&x, who)), (BAL, 0));
        assert_eq!(jobs::job(&x.s, &id(who)).unwrap(), None);
    }
    assert_eq!(jobs::entry_jobs(&x.s, 0).unwrap(), None);
    x.wallet_action(5, &settle(6), codes::NOT_FOUND);
}

#[test]
fn reexport_after_expiry_replaces_only_the_pending_reference() {
    let (mut x, d) = sample();
    x.wallet_action(3, &offer(UNIT, 2 * UNIT), 0);
    let expiry = entry(&x).expires_at;
    let publish = Op::DecisionExport(DecisionExport { decision_id: d, d: RESULT });
    commit_head(&mut x, 128, expiry, no_events(), [0x55; 32]);
    x.wallet_action(2, &publish, 0);
    assert_eq!(outbox::count(&x.s).unwrap(), 2);
    assert_eq!(status(&x, &d), ResultExport { index: 1, status: jobs::PENDING_X });
    assert!(!records::exists(&x.s, &keys::outbox_entry(0)).unwrap());
    assert_eq!(escrow(&x, 3), 2 * UNIT);
    x.wallet_action(9, &settle(3), 0);
    assert_eq!((x.cash(3), x.cash(9), escrow(&x, 3)), (BAL, BAL, 0));
    due(&mut x, next_day(jobs::jobs_item(0, expiry).due_time), &[PROOF_END, bw::CHECK, dw::JOBS_ITEM]);
    assert_eq!(status(&x, &d), ResultExport { index: 1, status: jobs::PENDING_X });
    assert!(records::exists(&x.s, &keys::outbox_entry(1)).unwrap());
}

#[test]
fn earlier_signed_envelopes_cannot_dispatch_the_jobs_or_their_timers() {
    let clock = actions::calendar(&chain_tx::Rules::v1(actions::NET));
    let sw = clock.entries().last().unwrap().activation_slot;
    let mut x = Run::new();
    x.height = sw - 1;
    x.now = clock.slot_start_ms(sw - 1).unwrap();
    x.p = Params::lone(clock.rules_at(sw - 1).unwrap().clone());
    let publish = Op::DecisionExport(DecisionExport { decision_id: [1; 32], d: RESULT });
    let fund = offer(1, 1);
    for op in [&publish, &fund, &claim(2), &settle(2)] {
        assert_eq!(
            quote(&x, 1, op, x.p.rules.max_tx_work, 3),
            Err(chain_exec::Fail::Stop(chain_exec::ExecError::unsupported_op(op.code())))
        );
    }
    for height in [sw - 1, sw] {
        let p = Params::lone(clock.rules_at(height).unwrap().clone());
        let now = clock.slot_start_ms(height).unwrap();
        let env = Env {
            params: &p,
            block: Block { height, time_ms: now },
            tdh: &x.lists,
            entry_ordinal: &EntryOrdinal::new(),
        };
        let costs = items::ItemCosts::of(&p);
        let a = jobs::jobs_item(1, (now - chain_tx::delivery::JOBS_LAG_MS) / 1000);
        let b = jobs::claim_end_item(&id(2), now);
        for (mut item, price) in [(a, dw::JOBS_ITEM), (b, dw::CLAIM_END_ITEM)] {
            let before = x.s.roots();
            assert_eq!(item.due_time, now);
            let outcome = items::run_item_at(&mut x.s, &item, &env);
            if height < sw {
                assert!(matches!(
                    outcome,
                    Err(chain_exec::ExecError::Unsupported { code: chain_state::queue::DELIVERY_JOB_END, .. })
                ));
            } else {
                outcome.unwrap();
                assert_eq!(costs.cost(&item), price);
                item.due_time += 1;
                assert!(matches!(items::run_item_at(&mut x.s, &item, &env), Err(chain_exec::ExecError::Invariant(_))));
            }
            assert_eq!(before, x.s.roots());
        }
    }
    x.p = Params::lone(clock.rules_at(sw).unwrap().clone());
    x.height = sw;
    x.now = clock.slot_start_ms(sw).unwrap();
    x.p.rules.delivery_open = 0;
    for op in [&publish, &fund] {
        assert_eq!(
            quote(&x, 1, op, x.p.rules.max_tx_work, 3),
            Err(chain_exec::Fail::Rule(codes::Reject::new(codes::UNKNOWN_VERSION)))
        );
    }
    denied(&x, 1, &claim(2), codes::NOT_FOUND);
    x.wallet_action(1, &settle(2), codes::NOT_FOUND);
}

#[test]
fn a_proven_change_of_register_code_holds_existing_jobs() {
    let (mut x, d) = sample();
    x.wallet_action(3, &offer(UNIT, 2 * UNIT), 0);
    let expiry = entry(&x).expires_at;
    let time = x.now / 1000 + 1;
    prove_line(&mut x, 128, time, [0x77; 32]);
    assert_eq!(lines::line(&x.s, 1).unwrap().unwrap().code_changed, 1);
    x.wallet_action(4, &offer(UNIT, 2 * UNIT), codes::ENTRY_CLOSED);
    commit_head(&mut x, 160, expiry, no_events(), [0x77; 32]);
    x.wallet_action(4, &settle(3), codes::ENTRY_PENDING);
    due(&mut x, next_day(jobs::jobs_item(0, expiry).due_time), &[PROOF_END, PROOF_END, bw::CHECK, dw::JOBS_ITEM]);
    assert_eq!(status(&x, &d).status, jobs::PENDING_X);
    assert_eq!(escrow(&x, 3), 2 * UNIT);
    assert_eq!(jobs::entry_jobs(&x.s, 0).unwrap(), Some(vec![id(3)]));
}

#[test]
fn consumption_prices_an_absence_or_four_jobs_and_one_relayer_number() {
    for count in [0, 4] {
        let (mut x, d) = sample();
        for who in 2..2 + count {
            x.wallet_action(who, &offer(UNIT, 3 * UNIT), 0);
        }
        let extra = if count == 0 { x.p.rules.prices().absent() } else { dw::CONSUMED_JOBS };
        deliver(&mut x, 9, extra);
        assert_eq!(status(&x, &d).status, jobs::EXECUTED_X);
        assert_eq!(x.cash(9), BAL + u128::from(count) * 2 * UNIT);
        for who in 2..2 + count {
            assert_eq!((x.cash(who), escrow(&x, who)), (BAL - 2 * UNIT, 0));
        }
    }
}

fn lock_and_offer() -> Run {
    use chain_tx::bridge_ops::BridgeLock;
    let mut x = super::lines::setup();
    commit_head(&mut x, 96, T / 1000 + 1, no_events(), [0x55; 32]);
    let lock = BridgeLock { line_id: chain_tx::bridge::line_id(1), amount: UNIT, recipient: addr(8) };
    x.wallet_action(1, &Op::BridgeLock(lock), 0);
    assert_eq!(x.cash(1), BAL - UNIT);
    for who in 2..=5 {
        x.wallet_action(who, &offer(UNIT, 3 * UNIT), 0);
    }
    x
}

#[test]
fn an_expired_lock_returns_five_balances_at_the_exact_settlement_bound() {
    let mut x = lock_and_offer();
    for who in 1..=5 {
        sweep(&mut x, who);
    }
    let expiry = entry(&x).expires_at;
    commit_head(&mut x, 128, expiry, no_events(), [0x55; 32]);
    let limit = dw::least_max_work(settle(2).code(), &x.p.rules, 0, false).unwrap();
    let TxOutcome::Executed(out) = quote(&x, 2, &settle(2), limit, 3).unwrap() else { panic!() };
    assert_eq!((out.code, out.handler_bytes), (codes::OK, dw::SETTLE_STATE_BYTES));
    let before = x.cash(2);
    x.wallet_action(2, &settle(2), 0);
    assert_eq!(x.cash(2), before + 3 * UNIT);
    assert_eq!(x.cash(1), x.paid[1] + UNIT);
    for who in 3..=5 {
        assert_eq!(x.cash(who), x.paid[who as usize] + 3 * UNIT);
    }
    x.wallet_action(9, &Op::BridgeRefund(chain_tx::bridge_ops::BridgeRefund { n: 1 }), codes::NOT_FOUND);
    due(&mut x, next_day(jobs::jobs_item(0, expiry).due_time), &[bw::CHECK, dw::JOBS_ITEM]);
}

#[test]
fn a_consumed_lock_keeps_the_backing_and_refunds_only_the_bounty_surplus() {
    let mut x = lock_and_offer();
    deliver(&mut x, 9, dw::CONSUMED_JOBS);
    let id = chain_tx::bridge::line_id(1);
    let line = chain_exec::bridge::line(&x.s, &id).unwrap().unwrap();
    assert_eq!(line.executed, UNIT);
    assert_eq!(chain_exec::bridge::lock_of(&x.s, &id, &line).unwrap(), UNIT);
    assert_eq!((x.cash(1), x.cash(9)), (BAL - UNIT, BAL + 8 * UNIT));
    for who in 2..=5 {
        assert_eq!(x.cash(who), BAL - 2 * UNIT);
    }
    x.wallet_action(5, &settle(5), codes::NOT_FOUND);
}
