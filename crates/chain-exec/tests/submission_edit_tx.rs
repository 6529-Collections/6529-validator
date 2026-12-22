//! SUBMISSION_EDIT from signed bytes to state (rule version 17, P61
//! "Submission edits: rule version 17"): admission (steps 1 to 8), step 9
//! and the handler through the executor's dispatch, under rule version 7's
//! rule set with the edits opened over it (`Rules::submission_edit_over_row_7`),
//! the edit's own rules apart from the rest of row 17; rv17_cosign.rs runs
//! it on the table's composed row 17. The author's wallet edits
//! its entry inside the window, writing the new entry, its numbers and
//! EntryEditedTo; past the window the edit executes and fails 0x261E, so
//! the block charges it, not inadmissible; step 9's gates come in their
//! order (0x210D, then 0x2507); and step 1 refuses it where the rule set
//! does not run it.

use chain_exec::decisions::{entry_status, phase, status, NATIVE};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{
    self, AddressBinding, BoundAt, Decision, DecisionEntryAt, Entry, EntryEditedTo, IdentityImport, Principal, Wave,
    WavesImport,
};
use chain_exec::{tx, Block, EntryOrdinal, Env, Executed, Fail, Params, TxOutcome};
use chain_state::{keys, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::submission_edit::EDIT_WINDOW_MS;
use chain_tx::testing::Wallet;
use chain_tx::wave_ops::{wave, DecisionConfig, SubmissionEdit};

const NETWORK: B32 = [0x67; 32];
const P: B32 = [0xa1; 32];
const Q: B32 = [0xa2; 32];
const W: B32 = [0x33; 32];
const D: B32 = [0xd1; 32];
const E: B32 = [0xe1; 32];
const T0: u64 = 1_800_000_000_000;

fn w1() -> Wallet {
    Wallet::from_seed(b"chain-exec submission edit wallet 1")
}

/// Q's wallet: Q is an identity, not E's author.
fn w2() -> Wallet {
    Wallet::from_seed(b"chain-exec submission edit wallet 2")
}

fn rules() -> Rules {
    Rules::submission_edit_over_row_7(NETWORK)
}

/// P with w1 bound and Q with w2, both imports completed; the OPEN wave W with the
/// PUBLISHED decision D, not due, whose one ACTIVE entry E is P's, first
/// submitted at T0, with its entry number.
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
    let q = Principal { kind: 1, status: 1, anchor: w2().address(), wallets: 1, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&Q), &q).unwrap();
    let b = AddressBinding { principal_id: Q, via: 7, index: 0, ..Default::default() };
    typed::put(&mut s, &keys::address_binding(&w2().address()), &b).unwrap();
    typed::put(&mut s, &keys::bound_at(&Q, 0), &BoundAt { address: w2().address() }).unwrap();
    let w = Wave { version: 1, controller: P, wave_type: 1, status: wave::OPEN, decisions: 1, ..Wave::default() };
    typed::put(&mut s, &keys::wave(&W), &w).unwrap();
    let config = DecisionConfig {
        kind: 1,
        credit_source: 1,
        credit_scope: 1,
        credit_mode: 1,
        min_vote: -1_000,
        max_vote: 1_000,
        first_result: T0 + 86_400_000,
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
        next_result_time: T0 + 86_400_000,
        phase: phase::OPEN,
        active_entries: 1,
        ..Decision::default()
    };
    typed::put(&mut s, &keys::decision(&D), &d).unwrap();
    let e = Entry {
        decision_id: D,
        author: P,
        version: 1,
        origin: NATIVE,
        manifest_hash: [0x4d; 32],
        content_cid: cid(0x4c),
        status: entry_status::ACTIVE,
        t_last: T0,
        created_ms: T0,
        ..Entry::default()
    };
    typed::put(&mut s, &keys::entry(&E), &e).unwrap();
    typed::put(&mut s, &keys::decision_entry_at(&D, 0), &DecisionEntryAt { entry_id: E }).unwrap();
    chain_exec::numbers::assign(&mut s, chain_tx::numbers::KIND_ENTRY, &ZERO32, &E, 1).unwrap();
    s
}

/// A 36-byte CID: the raw codec and a SHA-256 multihash.
fn cid(b: u8) -> Vec<u8> {
    [&[0x01, 0x55, 0x12, 0x20][..], &[b; 32]].concat()
}

/// P's wallet's header for a block at `at`.
fn wallet_header(nonce: u64, at: u64) -> TxHeader {
    TxHeader {
        rule_version: 1,
        principal: P,
        key_type: 1,
        key_id: w1().key_id(),
        nonce,
        not_before: at - 1_000,
        expires_at: at + 60_000,
        fee_mode: 3,
        max_work: 2_000_000,
        ..TxHeader::default()
    }
}

fn by_wallet(h: TxHeader, op: &Op) -> Vec<u8> {
    signed_by(&w1(), h, op)
}

fn signed_by(w: &Wallet, h: TxHeader, op: &Op) -> Vec<u8> {
    let mut tx = SignedTx {
        network_id: NETWORK,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![w.entry(&id)];
    tx.encode().unwrap()
}

fn block(at: u64) -> Block {
    Block { height: 9, time_ms: at }
}

fn admit_under(s: &State, bytes: &[u8], r: &Rules, at: u64) -> Result<chain_tx::envelope::Admitted, Fail> {
    tx::admit_at(s, bytes, r, &block(at), &Native)
}

fn env_run(s: &State, a: &chain_tx::envelope::Admitted, at: u64) -> TxOutcome {
    let params = Params::new(rules());
    let tdh = HeldLists::new();
    let env = Env { block: block(at), params: &params, tdh: &tdh, entry_ordinal: &EntryOrdinal::new() };
    tx::execute(s, &env, a).unwrap()
}

/// Steps 1 to 10 at a block at `at`; the outcome applied when executed.
fn executed(s: &mut State, bytes: &[u8], at: u64) -> Executed {
    let a = admit_under(s, bytes, &rules(), at).unwrap_or_else(|e| panic!("refused at admission: {e:?}"));
    match env_run(s, &a, at) {
        TxOutcome::Executed(e) => {
            s.apply(&e.diff).unwrap();
            e
        }
        TxOutcome::Inadmissible(r) => panic!("inadmissible at step 9: {r}"),
    }
}

fn edit(version: u32) -> Op {
    Op::SubmissionEdit(SubmissionEdit {
        entry_id: E,
        expected_version: version,
        manifest_hash: [0x5e; 32],
        content_cid: cid(0x5c),
    })
}

/// Inside the window, through the executor's dispatch: the old entry
/// EDITED at version 2, the new one ACTIVE in its place with the first
/// `createdMs`, EntryEditedTo linking them, and the handler's new state the
/// spec's 769 bytes (the `price` group's: the new Entry with a 36-byte CID,
/// its two number records and EntryEditedTo). The opWork is the base
/// 76,900 exactly: D has no submit group, so `isMember` reads nothing
/// (the draft rules: "76,900, plus the submit
/// group's `isMember`").
#[test]
fn the_authors_wallet_edits_its_entry_through_the_executor() {
    let mut s = genesis();
    let at = T0 + 5 * 60_000;
    let bytes = by_wallet(wallet_header(0, at), &edit(1));
    let tx_id = admit_under(&s, &bytes, &rules(), at).unwrap().tx_id;
    let e = executed(&mut s, &bytes, at);
    assert_eq!((e.code, e.detail), (codes::OK, 0));
    assert_eq!(e.handler_bytes, 769);
    assert_eq!(e.op_work, 76_900, "the base alone: D has no submit group, so isMember reads nothing");
    let new_id = chain_tx::ids::object_id(&tx_id, 0, chain_tx::ids::kind::ENTRY);
    let old = typed::get::<Entry, _>(&s, &keys::entry(&E)).unwrap();
    let new = typed::get::<Entry, _>(&s, &keys::entry(&new_id)).unwrap();
    assert_eq!((old.status, old.version), (entry_status::EDITED, 2));
    assert_eq!((new.status, new.version, new.created_ms, new.list_index), (entry_status::ACTIVE, 1, T0, 0));
    assert_eq!(typed::get::<EntryEditedTo, _>(&s, &keys::entry_edited_to(&E)).unwrap(), EntryEditedTo { next: new_id });
    let at0 = typed::get::<DecisionEntryAt, _>(&s, &keys::decision_entry_at(&D, 0)).unwrap();
    assert_eq!(at0.entry_id, new_id);
}

/// With a submit group the opWork is the base and exactly the reads
/// `isMember` makes, each at the rule set's read price (the draft rules:
/// "76,900, plus the submit group's `isMember`"):
/// D's group G at version 1 lists P inline, so `isMember` reads G's
/// GroupDef alone (a ref with a version reads no Group) and finds P among
/// its includes with no read more.
#[test]
fn a_submit_groups_reads_are_charged_as_made() {
    use chain_exec::typed::GroupDef;
    use chain_tx::wave_ops::{group, GroupRef, Member};
    let mut s = genesis();
    let g = [0x9a; 32];
    let def = GroupDef {
        predicate_mode: group::LIST_ONLY,
        includes: vec![Member { kind: group::PRINCIPAL, value: P }],
        ..GroupDef::default()
    };
    typed::put(&mut s, &keys::group_def(&g, 1), &def).unwrap();
    let mut d = typed::get::<Decision, _>(&s, &keys::decision(&D)).unwrap();
    d.submit_group = GroupRef { group_id: g, version: 1 };
    typed::put(&mut s, &keys::decision(&D), &d).unwrap();
    let at = T0 + 5 * 60_000;
    let e = executed(&mut s, &by_wallet(wallet_header(0, at), &edit(1)), at);
    assert_eq!((e.code, e.detail), (codes::OK, 0));
    assert_eq!(e.op_work, 76_900 + rules().prices().read(), "the base and the GroupDef's one read");
}

/// At the window's end the handler refuses it, 0x261E naming field 1, as
/// an executed transaction, which the block charges: its nonce is used and
/// its base opWork counted, the entry stays ACTIVE at version 1, and the
/// handler writes nothing.
#[test]
fn past_the_window_it_is_refused_0x261e_and_charged() {
    let mut s = genesis();
    let at = T0 + EDIT_WINDOW_MS;
    let bytes = by_wallet(wallet_header(0, at), &edit(1));
    let a = admit_under(&s, &bytes, &rules(), at).unwrap();
    let e = executed(&mut s, &bytes, at);
    assert_eq!((e.code, e.detail), (codes::EDIT_WINDOW_CLOSED, 1 << 16));
    assert_eq!(e.handler_bytes, 0);
    assert_eq!(e.op_work, 76_900, "the base opWork is charged, and no read more");
    let old = typed::get::<Entry, _>(&s, &keys::entry(&E)).unwrap();
    assert_eq!((old.status, old.version), (entry_status::ACTIVE, 1));
    assert!(!chain_state::records::exists(&s, &keys::entry_edited_to(&E)).unwrap());
    // Its nonce is used: the same transaction again is 0x0301 at step 9.
    match env_run(&s, &a, at) {
        TxOutcome::Inadmissible(r) => assert_eq!(r, Reject::header(codes::NONCE, 7)),
        TxOutcome::Executed(x) => panic!("executed again: 0x{:04X}", x.code),
    }
}

/// The window is 15 minutes of block time from the entry's first
/// submission, to the millisecond: at `createdMs + 899,999` the edit is
/// taken, and at `createdMs + 900,000` it is refused 0x261E (the test
/// above). A window one millisecond longer or shorter fails one of the
/// two.
#[test]
fn the_window_ends_at_900000_ms_to_the_millisecond() {
    assert_eq!(EDIT_WINDOW_MS, 900_000);
    let mut s = genesis();
    let at = T0 + EDIT_WINDOW_MS - 1;
    let e = executed(&mut s, &by_wallet(wallet_header(0, at), &edit(1)), at);
    assert_eq!((e.code, e.detail), (codes::OK, 0), "the last millisecond of the window");
    let old = typed::get::<Entry, _>(&s, &keys::entry(&E)).unwrap();
    assert_eq!((old.status, old.version), (entry_status::EDITED, 2));
}

/// Only the entry's author edits it: Q, another identity, signing with its
/// own bound wallet inside the window, is admitted (the wallet is Q's) and
/// refused by the handler, 0x1004 naming field 1, an executed failure the
/// block charges. E stays ACTIVE at version 1, its place and its votes as
/// they were, and nothing links it to another entry.
#[test]
fn only_the_author_edits_it() {
    let mut s = genesis();
    let at = T0 + 60_000;
    let h = TxHeader { principal: Q, key_id: w2().key_id(), ..wallet_header(0, at) };
    let e = executed(&mut s, &signed_by(&w2(), h, &edit(1)), at);
    assert_eq!((e.code, e.detail), (codes::NOT_AUTHORIZED_FOR_OBJECT, 1 << 16));
    assert_eq!(e.handler_bytes, 0);
    let old = typed::get::<Entry, _>(&s, &keys::entry(&E)).unwrap();
    assert_eq!((old.status, old.version, old.author), (entry_status::ACTIVE, 1, P));
    assert!(!chain_state::records::exists(&s, &keys::entry_edited_to(&E)).unwrap());
    let at0 = typed::get::<DecisionEntryAt, _>(&s, &keys::decision_entry_at(&D, 0)).unwrap();
    assert_eq!(at0.entry_id, E);
}

/// Step 9's gates as 1.16's operations' (`waves::gated`): 0x210D while the
/// identity import runs, before 0x2507 while the waves import runs; both
/// inadmissible, detail 0, at admission and for a transaction admitted
/// another way.
#[test]
fn step_9_gates_it_as_rule_version_7s_operations() {
    let ids_running = IdentityImport { file_hash: [1; 32], count: 3, next: 2, start_ms: 0, done_height: 0 };
    let waves_running = WavesImport { file_hash: [2; 32], count: 4, next: 3, start_ms: 0, done_height: 0 };
    let at = T0 + 60_000;
    let bytes = by_wallet(wallet_header(0, at), &edit(1));
    let mut s = genesis();
    typed::put(&mut s, &keys::waves_import(), &waves_running).unwrap();
    let r = rules();
    assert_eq!(admit_under(&s, &bytes, &r, at).map(|_| ()), Err(Fail::Rule(Reject::new(codes::WAVES_IMPORT_RUNNING))));
    let a = chain_tx::envelope::admit(&bytes, &r).unwrap();
    match env_run(&s, &a, at) {
        TxOutcome::Inadmissible(x) => assert_eq!((x.code, x.detail), (codes::WAVES_IMPORT_RUNNING, 0)),
        TxOutcome::Executed(e) => panic!("executed: 0x{:04X}", e.code),
    }
    typed::put(&mut s, &keys::identity_import(), &ids_running).unwrap();
    assert_eq!(admit_under(&s, &bytes, &r, at).map(|_| ()), Err(Fail::Rule(Reject::new(codes::IMPORT_RUNNING))));
}

/// Rule version 7 alone (and every row before 17) refuses it at step 1,
/// 0x0107, before its body; the edits' rule set admits the same bytes.
#[test]
fn step_1_refuses_it_where_the_rule_set_does_not_run_it() {
    let s = genesis();
    let at = T0 + 60_000;
    let bytes = by_wallet(wallet_header(0, at), &edit(1));
    let r = Rules::row7_preview(NETWORK);
    assert!(!r.submission_edit());
    assert_eq!(admit_under(&s, &bytes, &r, at).map(|_| ()), Err(Fail::Rule(Reject::new(codes::UNKNOWN_VERSION))));
    assert!(admit_under(&s, &bytes, &rules(), at).is_ok());
}
