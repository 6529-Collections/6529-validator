//! DECISION_EXPORT_SET from signed bytes to state (P61 1.28 "Decision
//! export", rule version 18): admission (steps 1 to 8), step 9 and the
//! handler, under rule version 18's rule set as a test composes it
//! (`Rules::export_preview`, rule version 17's table with the export
//! opened), before the table holds rule version 18's row. A wallet of the
//! wave's controller sets a decision's export; the signer rules (principal
//! zero 0x020C, a session key 0x020D, no grant lists it); step 9's gates
//! in their order (0x210D, then 0x2507); the price, 52,500 RU admitted and
//! charged, and the new state it writes; and step 1's refusal where the
//! rule set does not run it, rule version 17's among them. Where a check
//! needs step 9's bound to be the operation's own sum, it runs over rule
//! version 7's rule set with the export opened (`over_row_7`), whose least
//! work is below it.

use chain_exec::decisions::export;
use chain_exec::decisions::{phase, status, NATIVE};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{
    self, AddressBinding, BoundAt, Decision, DecisionExport, IdentityImport, Principal, Wave, WavesImport,
};
use chain_exec::{tx, Block, EntryOrdinal, Env, Executed, Fail, Params, TxOutcome};
use chain_state::{keys, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{code, BudgetLimit, CapabilityGrant, Op};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::testing::{SessionKey, Wallet};
use chain_tx::wave_ops::{wave, DecisionConfig, DecisionExportSet};
use chain_tx::work;

const NETWORK: B32 = [0x67; 32];
const P: B32 = [0xa1; 32];
const W: B32 = [0x33; 32];
const D: B32 = [0xd1; 32];
const T0: u64 = 1_800_000_000_000;
const LINE: [u8; 20] = [0x5a; 20];

fn w1() -> Wallet {
    Wallet::from_seed(b"chain-exec export wallet 1")
}

fn key() -> SessionKey {
    SessionKey::from_seed(b"chain-exec export session key")
}

fn rules() -> Rules {
    Rules::export_preview(NETWORK)
}

/// Rule version 7's rule set with the export opened over it, as the
/// reference's vectors run it.
fn over_row_7() -> Rules {
    chain_tx::decisions_export::opened(Rules::row7_preview(NETWORK))
}

/// P with w1 bound, both imports completed; P controls the OPEN wave W,
/// whose PUBLISHED decision D has its occurrence 2 open.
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
    let w = Wave { version: 1, controller: P, wave_type: 1, status: wave::OPEN, decisions: 1, ..Wave::default() };
    typed::put(&mut s, &keys::wave(&W), &w).unwrap();
    let config = DecisionConfig {
        kind: 1,
        credit_source: 1,
        credit_scope: 1,
        credit_mode: 1,
        min_vote: -1_000,
        max_vote: 1_000,
        first_result: T0 - 86_400_000,
        gaps: vec![86_400_000],
        rolling: true,
        winners_per_result: 1,
        max_entries_per_author: 3,
        ballots: 1,
        ..DecisionConfig::default()
    };
    let d = Decision {
        wave_id: W,
        config_version: 1,
        status: status::PUBLISHED,
        origin: NATIVE,
        config,
        next_occurrence: 2,
        next_result_time: T0 + 86_400_000,
        phase: phase::OPEN,
        ..Decision::default()
    };
    typed::put(&mut s, &keys::decision(&D), &d).unwrap();
    s
}

fn wallet_header(nonce: u64, max_work: u64) -> TxHeader {
    TxHeader {
        rule_version: chain_tx::decisions_export::RULE_VERSION,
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

fn admit_under(s: &State, bytes: &[u8], r: &Rules) -> Result<chain_tx::envelope::Admitted, Fail> {
    tx::admit_at(s, bytes, r, &block(), &Native)
}

fn admit(s: &State, bytes: &[u8]) -> Result<chain_tx::envelope::Admitted, Fail> {
    admit_under(s, bytes, &rules())
}

fn env_run_under(s: &State, a: &chain_tx::envelope::Admitted, r: &Rules) -> TxOutcome {
    let params = Params::new(r.clone());
    let tdh = HeldLists::new();
    tx::execute(s, &Env { block: block(), params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() }, a).unwrap()
}

fn env_run(s: &State, a: &chain_tx::envelope::Admitted) -> TxOutcome {
    env_run_under(s, a, &rules())
}

/// Steps 9 and 10 under `r`.
fn outcome_under(s: &State, bytes: &[u8], r: &Rules) -> TxOutcome {
    match admit_under(s, bytes, r) {
        Ok(a) => env_run_under(s, &a, r),
        Err(e) => panic!("refused at admission: {e:?}"),
    }
}

fn executed(s: &mut State, bytes: &[u8]) -> Executed {
    executed_under(s, bytes, &rules())
}

fn executed_under(s: &mut State, bytes: &[u8], r: &Rules) -> Executed {
    match outcome_under(s, bytes, r) {
        TxOutcome::Executed(e) => {
            s.apply(&e.diff).unwrap();
            e
        }
        TxOutcome::Inadmissible(r) => panic!("inadmissible at step 9: {r}"),
    }
}

fn set(expected: u32, line: [u8; 20]) -> Op {
    let (notice, window) = if line == [0; 20] { (0, 0) } else { (86_400, 604_800) };
    Op::DecisionExportSet(DecisionExportSet {
        wave_id: W,
        decision_id: D,
        expected_export_version: expected,
        export_line: line,
        export_notice_sec: notice,
        export_window_sec: window,
    })
}

#[test]
fn the_controllers_wallet_sets_the_next_version() {
    let mut s = genesis();
    let e = executed(&mut s, &by_wallet(wallet_header(0, 1_000_000), &set(0, LINE)));
    assert_eq!((e.code, e.detail), (codes::OK, 0));
    // From the occurrence after the open one, 2.
    let v1 =
        DecisionExport { export_line: LINE, export_notice_sec: 86_400, export_window_sec: 604_800, from_occurrence: 3 };
    assert_eq!(typed::get::<DecisionExport, _>(&s, &keys::decision_export(&D, 1)).unwrap(), v1);
    assert_eq!(export::head(&s, &D).unwrap(), 1);
    assert_eq!(export::settings_for(&s, &D, 2).unwrap().settings, None);
    assert_eq!(export::settings_for(&s, &D, 3).unwrap().settings.map(|x| x.version), Some(1));
    // Its price: 52,500 RU of opWork, the whole of it, and its records'
    // 138 + 106 bytes of new state beside the envelope's.
    assert_eq!(e.op_work, 52_500);
    assert_eq!(e.handler_bytes, 138 + 106);
    // The same settings again: 0x100C, the state kept.
    let e = executed(&mut s, &by_wallet(wallet_header(1, 1_000_000), &set(1, LINE)));
    assert_eq!((e.code, e.detail), (codes::NO_CHANGE, 0));
    // A stale version: 0x1001 naming field 3.
    let e = executed(&mut s, &by_wallet(wallet_header(2, 1_000_000), &set(0, [0x11; 20])));
    assert_eq!((e.code, e.detail), (codes::STALE_VERSION, 3 << 16));
    // A stop: version 2, a zero line from 3, stored since it is not all
    // zero; the head moves, and its record alone is new.
    let e = executed(&mut s, &by_wallet(wallet_header(3, 1_000_000), &set(1, [0; 20])));
    assert_eq!((e.code, e.detail, e.handler_bytes), (codes::OK, 0, 138));
    assert_eq!(export::head(&s, &D).unwrap(), 2);
    assert_eq!(export::settings_for(&s, &D, 3).unwrap().settings, None);
}

#[test]
fn its_price_is_52_500_admitted_and_charged() {
    let op = set(0, LINE);
    // 52,500 at rule version 18 and over row 7: no later row adds to it,
    // and the bound counts no handler state.
    for rs in [rules(), over_row_7()] {
        let v = rs.version;
        assert_eq!(rs.faults(), Vec::<String>::new(), "rule version {v}");
        assert_eq!(work::base_op_work_in(code::DECISION_EXPORT_SET, &rs), Some(52_500), "rule version {v}");
        assert_eq!(work::admission_op_work(&op, &rs), Some(52_500), "rule version {v}");
        assert_eq!(work::handler_bound_bytes_under(&op, &rs), 0, "rule version {v}");
    }
    // Over row 7, step 9's bound is the sum: opWork, a wallet's signature
    // and the envelope's 236 bytes. Short of it the transaction is
    // inadmissible.
    let r = over_row_7();
    let per_byte = u64::from(r.state_ru_per_byte);
    let bound = 52_500 + 90_000 + 236 * per_byte;
    let row7 = |max_work: u64| TxHeader { rule_version: 1, ..wallet_header(0, max_work) };
    let s = genesis();
    assert!(matches!(
        outcome_under(&s, &by_wallet(row7(bound - 1), &op), &r),
        TxOutcome::Inadmissible(r) if r.code == codes::WORK_EXHAUSTED
    ));
    // The bound counts no handler state (5.4 adds it for SETTLEMENT_REQUEST
    // alone), so a first set at exactly the bound runs out of work at its
    // 244 bytes of new state (DecisionExport's 138, the head's 106): 0x1009,
    // nothing written but the envelope's. With those bytes' work it runs.
    let mut at_bound = genesis();
    let e = executed_under(&mut at_bound, &by_wallet(row7(bound), &op), &r);
    assert_eq!(e.code, codes::WORK_EXHAUSTED);
    assert_eq!(export::head(&at_bound, &D).unwrap(), 0);
    let mut with_state = genesis();
    let e = executed_under(&mut with_state, &by_wallet(row7(bound + 244 * per_byte), &op), &r);
    assert_eq!((e.code, e.handler_bytes), (codes::OK, 244));
    assert_eq!(export::head(&with_state, &D).unwrap(), 1);
}

#[test]
fn principal_zero_is_refused_at_step_5() {
    let s = genesis();
    let h = TxHeader { principal: ZERO32, ..wallet_header(0, 1_000_000) };
    assert_eq!(admit(&s, &by_wallet(h, &set(0, LINE))).map(|_| ()), Err(Fail::Rule(Reject::header(0x020C, 2))));
}

/// Over row 7, whose grant rules the grant below meets; chain-tx's
/// `decisions_export` tests refuse a session key 0x020D at rule version 18.
#[test]
fn no_grant_lists_it_and_a_session_key_cannot_sign_it() {
    let r = over_row_7();
    let admit = |s: &State, bytes: &[u8]| admit_under(s, bytes, &r);
    let executed = |s: &mut State, bytes: &[u8]| executed_under(s, bytes, &r);
    let wallet_header = |nonce: u64, max_work: u64| TxHeader { rule_version: 1, ..wallet_header(nonce, max_work) };
    let mut s = genesis();
    let k = key();
    let grant = |ops: Vec<u16>| {
        Op::CapabilityGrant(CapabilityGrant {
            grantee_kind: 1,
            grantee: k.key_id(),
            grantee_key_type: 2,
            grantee_public_key: k.public_key().to_vec(),
            ops,
            flags: 0,
            scopes: vec![],
            budgets: vec![BudgetLimit { kind: 4, asset_id: chain_tx::ids::asset_fake6529(), limit: 10u128.pow(19) }],
            not_before: 0,
            expires_at: T0 + 30 * 86_400_000,
            accept_mode: 1,
        })
    };
    // A grant listing it fails step 6: 0x010D naming field 5, item 1, its
    // place in the list counted from 1.
    let listed = admit(&s, &by_wallet(wallet_header(0, 1_000_000), &grant(vec![code::DECISION_EXPORT_SET])));
    assert_eq!(listed.map(|_| ()), Err(Fail::Rule(Reject::field(codes::FIELD_RULE, 5, 1))));
    // A key whose grant lists VOTE_SET signs it: 0x020D at step 5, header
    // field 3.
    let gbytes = by_wallet(wallet_header(0, 1_000_000), &grant(vec![code::VOTE_SET]));
    let gid = chain_tx::ids::object_id(&admit(&s, &gbytes).unwrap().tx_id, 0, chain_tx::ids::kind::CAPABILITY);
    assert_eq!(executed(&mut s, &gbytes).code, codes::OK, "the grant");
    let kh = TxHeader { key_type: 2, key_id: k.key_id(), auth_ref: gid, nonce: 0, ..wallet_header(1, 1_000_000) };
    let refused = admit(&s, &signed_by(kh, &set(0, LINE), |id| k.entry(id))).map(|_| ());
    assert_eq!(refused, Err(Fail::Rule(Reject::header(codes::WALLET_ONLY_OP, 3))));
}

#[test]
fn step_9_gates_it_as_rule_version_7s_operations() {
    // 0x210D while the identity import runs, before 0x2507 while the
    // waves import runs; both inadmissible, detail 0.
    let ids_running = IdentityImport { file_hash: [1; 32], count: 3, next: 2, start_ms: 0, done_height: 0 };
    let waves_running = WavesImport { file_hash: [2; 32], count: 4, next: 3, start_ms: 0, done_height: 0 };
    let bytes = by_wallet(wallet_header(0, 1_000_000), &set(0, LINE));
    let mut s = genesis();
    typed::put(&mut s, &keys::waves_import(), &waves_running).unwrap();
    assert_eq!(admit(&s, &bytes).map(|_| ()), Err(Fail::Rule(Reject::new(codes::WAVES_IMPORT_RUNNING))));
    typed::put(&mut s, &keys::identity_import(), &ids_running).unwrap();
    assert_eq!(admit(&s, &bytes).map(|_| ()), Err(Fail::Rule(Reject::new(codes::IMPORT_RUNNING))));
    // Step 9 reads them again for a transaction admitted another way.
    let a = chain_tx::envelope::admit(&bytes, &rules()).unwrap();
    match env_run(&s, &a) {
        TxOutcome::Inadmissible(r) => assert_eq!((r.code, r.detail), (codes::IMPORT_RUNNING, 0)),
        TxOutcome::Executed(e) => panic!("executed: 0x{:04X}", e.code),
    }
}

#[test]
fn step_1_refuses_it_where_the_rule_set_does_not_run_it() {
    // Rule version 7 alone, and rule version 17 (every row of the table),
    // refuse it at step 1, 0x0107, before its body.
    let s = genesis();
    let row7 = TxHeader { rule_version: 1, ..wallet_header(0, 1_000_000) };
    let r = Rules::row7_preview(NETWORK);
    assert!(!r.decision_export());
    assert_eq!(
        admit_under(&s, &by_wallet(row7, &set(0, LINE)), &r).map(|_| ()),
        Err(Fail::Rule(Reject::new(codes::UNKNOWN_VERSION)))
    );
    let r18 = rules();
    let mut r17 = Rules { version: 17, ..r18.clone() };
    r17.define(chain_tx::versions::definition(17).expect("the table's row 17"));
    assert!(!r17.decision_export() && r18.decision_export());
    let at17 = TxHeader { rule_version: 17, ..wallet_header(0, 1_000_000) };
    assert_eq!(
        admit_under(&s, &by_wallet(at17, &set(0, LINE)), &r17).map(|_| ()),
        Err(Fail::Rule(Reject::new(codes::UNKNOWN_VERSION)))
    );
    assert!(admit(&s, &by_wallet(wallet_header(0, 1_000_000), &set(0, LINE))).is_ok());
}
