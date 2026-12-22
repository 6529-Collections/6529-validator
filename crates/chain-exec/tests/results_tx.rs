//! SETTLEMENT_REQUEST from signed bytes to state, under rule version 7's
//! rule set as the tests see it before the table holds its row
//! (`Rules::row7_preview`): an address account sends it with principal
//! zero and pays (P61 1.16, "Signers"); the waves gate holds it until the
//! waves import has completed (0x2507); step 9's work bound follows the
//! Decision's stored `livePauses` and `maxEntries`, with the Result's
//! 1,273 bytes (5.4); and a session key cannot sign it (0x020D).

use chain_exec::decisions::{phase, status, NATIVE};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, Decision, IdentityImport, PauseAt, ResultRecord, WavesImport};
use chain_exec::{tx, Block, EntryOrdinal, Env, Executed, Fail, Params, TxOutcome};
use chain_state::{keys, State};
use chain_tx::codes;
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::wave_ops::{DecisionConfig, SettlementRequest};

const NETWORK: B32 = [0x67; 32];
const D: B32 = [0xd2; 32];
const T0: u64 = 1_800_000_000_000;
const DAY: u64 = 86_400_000;

fn sender() -> Wallet {
    Wallet::from_seed(b"chain-exec results sender")
}

fn rules() -> Rules {
    Rules::row7_preview(NETWORK)
}

/// Both imports complete (the waves import's when `waves_done`); a
/// PUBLISHED decision D, due at T0, with no entries and `live` pauses that
/// ended long ago on PauseAt.
fn genesis(waves_done: bool, live: u8) -> State {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let next = if waves_done { 4 } else { 3 };
    let waves = WavesImport { file_hash: [2; 32], count: 4, next, start_ms: 0, done_height: 3 };
    typed::put(&mut s, &keys::waves_import(), &waves).unwrap();
    let config = DecisionConfig {
        kind: 1,
        credit_source: 1,
        credit_scope: 1,
        credit_mode: 1,
        min_vote: -1_000,
        max_vote: 1_000,
        first_result: T0,
        gaps: vec![DAY],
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
        origin: NATIVE,
        config,
        next_result_time: T0,
        phase: phase::OPEN,
        pause_seq: u32::from(live),
        live_pauses: live,
        ..Decision::default()
    };
    typed::put(&mut s, &keys::decision(&D), &d).unwrap();
    for i in 0..u32::from(live) {
        let p = PauseAt { pause_id: i + 1, start: T0 - 10 * DAY, end: T0 - 9 * DAY };
        typed::put(&mut s, &keys::pause_at(&D, i), &p).unwrap();
    }
    s
}

fn header(max_work: u64) -> TxHeader {
    TxHeader {
        rule_version: 1,
        principal: ZERO32,
        key_type: 1,
        key_id: sender().key_id(),
        nonce: 0,
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_work,
        ..TxHeader::default()
    }
}

fn request(max_entries: u16) -> Op {
    Op::SettlementRequest(SettlementRequest { decision_id: D, occurrence: 0, max_entries })
}

fn signed(h: TxHeader, op: &Op) -> Vec<u8> {
    let mut tx = SignedTx {
        network_id: NETWORK,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![sender().entry(&id)];
    tx.encode().unwrap()
}

fn block() -> Block {
    Block { height: 9, time_ms: T0 + 1_000 }
}

fn outcome(s: &State, bytes: &[u8]) -> TxOutcome {
    let a = match tx::admit_at(s, bytes, &rules(), &block(), &Native) {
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

#[test]
fn an_address_account_counts_a_due_result() {
    let mut s = genesis(true, 0);
    let e = executed(&mut s, &signed(header(3_000_000), &request(5)));
    assert_eq!((e.code, e.detail), (codes::OK, 0));
    let r: ResultRecord = typed::get(&s, &keys::result(&D, T0)).unwrap();
    assert_eq!((r.status, r.stage, r.settled_height), (2, 3, 9));
    let d: Decision = typed::get(&s, &keys::decision(&D)).unwrap();
    assert_eq!((d.next_occurrence, d.next_result_time), (1, T0 + DAY));
    // Its work: the base, the closing unit, no scoring unit.
    assert_eq!(e.op_work, 48_100 + 241_800);
    // A second request for the counted occurrence pays and fails.
    let e = executed(&mut s, &signed(TxHeader { nonce: 1, ..header(3_000_000) }, &request(5)));
    assert_eq!((e.code, e.detail), (codes::RESULT_NOT_DUE, 2 << 16));
}

#[test]
fn the_waves_gate_holds_it_until_the_import_completes() {
    // Admission refuses it (step 9 opens with the gates), and so does step
    // 9 itself for a transaction admitted another way.
    let s = genesis(false, 0);
    let bytes = signed(header(3_000_000), &request(5));
    let running = Err(Fail::Rule(codes::Reject::new(codes::WAVES_IMPORT_RUNNING)));
    assert_eq!(tx::admit_at(&s, &bytes, &rules(), &block(), &Native).map(|_| ()), running);
    match step_9_alone(&s, &bytes) {
        TxOutcome::Inadmissible(r) => assert_eq!((r.code, r.detail), (codes::WAVES_IMPORT_RUNNING, 0)),
        TxOutcome::Executed(e) => panic!("executed: {:?}", e.code),
    }
}

#[test]
fn step_9_bounds_a_count_by_its_stored_pauses_and_entries() {
    // 48,100 + 16 x 3,700 + 241,800 + 3 x 196,400 (R1's scoring unit, two
    // searches of 25), one secp256k1 signature (90,000), the envelope's 236
    // bytes and the Result's 1,273 at stateRuPerByte, no policy.
    let s = genesis(true, 16);
    let per_byte = u64::from(rules().state_ru_per_byte);
    let bound = 48_100 + 16 * 3_700 + 241_800 + 3 * 196_400 + 90_000 + (236 + 1_273) * per_byte;
    assert!(matches!(
        outcome(&s, &signed(header(bound - 1), &request(3))),
        TxOutcome::Inadmissible(r) if r == chain_tx::codes::Reject::header(codes::WORK_EXHAUSTED, 14)
    ));
    let mut s2 = genesis(true, 16);
    let e = executed(&mut s2, &signed(header(bound), &request(3)));
    assert_eq!(e.code, codes::OK);
    // The opening read all 16, each ended before D, and dropped them.
    assert_eq!(e.op_work, 48_100 + 16 * 3_700 + 241_800);
    let d: Decision = typed::get(&s2, &keys::decision(&D)).unwrap();
    assert_eq!(d.live_pauses, 0);
}

#[test]
fn no_session_key_sends_it() {
    // SETTLEMENT_REQUEST is wallet-only (1.16): step 5 refuses a session
    // key with 0x020D before it reads a grant.
    let s = genesis(true, 0);
    let k = chain_tx::testing::SessionKey::from_seed(b"chain-exec results key");
    let h =
        TxHeader { principal: [0xa1; 32], key_type: 2, key_id: k.key_id(), auth_ref: [0x6a; 32], ..header(3_000_000) };
    let op = request(5);
    let mut t = SignedTx {
        network_id: NETWORK,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = t.tx_id().unwrap();
    t.signatures = vec![k.entry(&id)];
    let refused = tx::admit_at(&s, &t.encode().unwrap(), &rules(), &block(), &Native).err();
    assert!(matches!(&refused, Some(Fail::Rule(r)) if r.code == codes::WALLET_ONLY_OP), "{refused:?}");
}
