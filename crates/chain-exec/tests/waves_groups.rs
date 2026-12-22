//! Rule version 7's groups and waves (P61 1.15) from signed bytes to
//! state: admission (steps 1 to 8), step 9 with the waves gate (0x2507
//! after 0x210D) and the handler, under row 7's rule set as the tests see
//! it (`Rules::row7_preview`).

use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AddressBinding, BoundAt, Group, IdentityImport, Principal, Wave, WavesImport};
use chain_exec::{tx, Block, Env, Fail, Params, TxOutcome};
use chain_state::{keys, Entries, State, StateError, StateView};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::B32;
use chain_tx::header::TxHeader;
use chain_tx::ids::{self, kind};
use chain_tx::ops::{Op, RatingSet, TARGET_WAVE};
use chain_tx::ptdh_ops as po;
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::wave_ops as wo;

const NETWORK: B32 = [0x67; 32];
const P: B32 = [0xa1; 32];
const T0: u64 = 1_800_000_000_000;

fn w1() -> Wallet {
    Wallet::from_seed(b"chain-exec waves wallet 1")
}

fn rules() -> Rules {
    Rules::row7_preview(NETWORK)
}

/// P with w1 bound, the identity import completed, and the waves import at
/// `waves` (absent, running or completed).
fn genesis(waves: Option<u64>) -> State {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    if let Some(next) = waves {
        let wi = WavesImport { file_hash: [2; 32], count: 4, next, start_ms: 0, done_height: 0 };
        typed::put(&mut s, &keys::waves_import(), &wi).unwrap();
    }
    let p = Principal { kind: 1, status: 1, anchor: w1().address(), wallets: 1, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&P), &p).unwrap();
    let b = AddressBinding { principal_id: P, via: 7, index: 0, ..Default::default() };
    typed::put(&mut s, &keys::address_binding(&w1().address()), &b).unwrap();
    typed::put(&mut s, &keys::bound_at(&P, 0), &BoundAt { address: w1().address() }).unwrap();
    s
}

fn signed(nonce: u64, op: &Op) -> Vec<u8> {
    let h = TxHeader {
        rule_version: 1,
        principal: P,
        key_type: 1,
        key_id: w1().key_id(),
        nonce,
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: NETWORK,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![w1().entry(&id)];
    tx.encode().unwrap()
}

/// Steps 1 to 10.
fn outcome(s: &State, bytes: &[u8]) -> TxOutcome {
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let a = match tx::admit_at(s, bytes, &rules(), &block, &Native) {
        Ok(a) => a,
        Err(Fail::Rule(r)) => panic!("refused at admission: {r}"),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let params = Params::new(rules());
    let tdh = HeldLists::new();
    tx::execute(s, &Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() }, &a)
        .unwrap()
}

/// Steps 9 and 10 for a transaction admitted by steps 1 to 6 alone
/// (`chain_tx::envelope::admit`): step 9's own gates, which `run` reads
/// for a caller that admits another way than `admit_signed_at`.
fn step_9_alone(s: &State, bytes: &[u8]) -> TxOutcome {
    let a = chain_tx::envelope::admit(bytes, &rules()).unwrap();
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let params = Params::new(rules());
    let tdh = HeldLists::new();
    tx::execute(s, &Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() }, &a)
        .unwrap()
}

fn wave_create() -> Op {
    Op::WaveCreate(wo::WaveCreate { wave_type: 1, ..Default::default() })
}

/// Admission refuses it (step 9 opens with the gates), and so does step 9
/// itself for a transaction admitted another way.
#[test]
fn the_waves_gate_holds_row_7_until_the_waves_import_completes() {
    let running = Err(Fail::Rule(Reject::new(codes::WAVES_IMPORT_RUNNING)));
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    for waves in [None, Some(3)] {
        let (s, bytes) = (genesis(waves), signed(0, &wave_create()));
        assert_eq!(tx::admit_at(&s, &bytes, &rules(), &block, &Native).map(|_| ()), running, "{waves:?}");
        match step_9_alone(&s, &bytes) {
            TxOutcome::Inadmissible(r) => assert_eq!((r.code, r.detail), (codes::WAVES_IMPORT_RUNNING, 0), "{waves:?}"),
            TxOutcome::Executed(e) => panic!("{waves:?}: executed with 0x{:04X}", e.code),
        }
    }
}

/// `op` signed for P by a wallet that isn't bound to it.
fn signed_by_a_stranger(op: &Op) -> Vec<u8> {
    let stranger = Wallet::from_seed(b"chain-exec waves wallet 2");
    let h = TxHeader {
        rule_version: 1,
        principal: P,
        key_type: 1,
        key_id: stranger.key_id(),
        nonce: 0,
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: NETWORK,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![stranger.entry(&id)];
    tx.encode().unwrap()
}

/// Step 9 opens with the imports' gates: 0x210D, then 0x2507 (P61 1.15),
/// then 0x2811 (P65 section 1), all before the identity checks and signer
/// resolution. While the waves import runs, a row-7 operation and a pTDH
/// decision grant signed by a wallet that isn't P's fail their gate in
/// `admit_signed_at`, not 0x0205; once it has completed they fail 0x0205.
#[test]
fn the_imports_gates_come_before_the_signer_checks() {
    let cases = [
        (rules(), wave_create(), codes::WAVES_IMPORT_RUNNING),
        (Rules::ptdh_preview(NETWORK), decision_grant(), codes::PTDH_VOTES_NOT_OPEN),
    ];
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    for (rules, op, closed) in cases {
        let bytes = signed_by_a_stranger(&op);
        let code = op.code();
        for (waves, want) in [(Some(3), closed), (Some(4), codes::KEY_NOT_BOUND)] {
            match tx::admit_signed_at(&genesis(waves), &bytes, &rules, &block, &Native) {
                Err(Fail::Rule(r)) => assert_eq!(r.code, want, "0x{code:04X} {waves:?}: 0x{:04X}", r.code),
                Ok(_) => panic!("0x{code:04X} {waves:?}: a stranger's signature passed step 9"),
                Err(Fail::Stop(e)) => panic!("{e}"),
            }
        }
    }
}

/// A state that holds nothing and counts the reads made of it.
#[derive(Default)]
struct Reads(std::cell::Cell<u32>);

impl StateView for Reads {
    fn get(&self, _: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.0.set(self.0.get() + 1);
        Ok(None)
    }
    fn range_counted(&self, _: &[u8], _: u64) -> Result<Entries, StateError> {
        self.0.set(self.0.get() + 1);
        Ok(Vec::new())
    }
}

/// Every operation either gate can refuse: each row-7 and pTDH operation's
/// zero body, a wave's RATING_SET and PTDH_RATE, and a decision grant.
fn every_gated_op() -> Vec<Op> {
    let r = chain_tx::schema::registry();
    let mut ops = Vec::new();
    for code in chain_tx::waves::ops().chain(chain_tx::ptdh::OPS) {
        let body = format!("{}Body", r.primary_type(code, 1).unwrap());
        let zero = r.zero(&chain_tx::schema::Ty::Struct(r.struct_names().find(|n| *n == body).unwrap()));
        ops.push(Op::from_value(code, &zero).unwrap_or_else(|| panic!("0x{code:04X} has no typed body")));
    }
    let wave = RatingSet {
        matter: 1,
        target_kind: TARGET_WAVE,
        target: [3; 32],
        category: [0; 32],
        category_name: String::new(),
        value: 1,
        prior_version: 0,
    };
    ops.push(Op::RatingSet(wave.clone()));
    ops.push(Op::PtdhRate(po::PtdhRate { rating: wave, grant_id: [4; 32] }));
    ops.push(decision_grant());
    ops
}

fn decision_grant() -> Op {
    Op::PtdhGrant(Box::new(po::PtdhGrant {
        scope: po::GrantScope { flags: po::scope::DECISIONS, ..po::GrantScope::default() },
        end_day: 0,
        grantees: vec![po::PtdhGrantee { kind: po::grantee::PRINCIPAL, id: [9; 32] }],
        amounts: vec![1],
    }))
}

/// Moving 0x2507 and 0x2811 to the front of step 9 changes nothing before
/// row 7: under every rule set that registers neither gate's key (rule
/// versions 1 to 6, rule set L, row 6's preview), both gates return Ok
/// and read nothing for every operation they can refuse, as
/// `import::gate_when` does without importFileHash. Row 7 has no pTDH, so
/// its pTDH gate reads nothing either. Under row 7's and the pTDH row's
/// rule sets the gates read WavesImport and refuse.
#[test]
fn the_waves_and_ptdh_gates_read_nothing_before_their_rows() {
    let ops = every_gated_op();
    let at = |v: u32| (format!("rule version {v}"), Rules { version: v, ..Rules::v1(NETWORK) });
    let mut earlier: Vec<(String, Rules)> = (1..=6).map(at).collect();
    earlier.push(("rule set L".into(), Rules::with_later_ops(NETWORK)));
    earlier.push(("row 6's preview".into(), Rules::row6_preview(NETWORK)));
    for (name, r) in &earlier {
        assert!(!r.waves() && !r.ptdh(), "{name}");
        for op in &ops {
            let view = Reads::default();
            assert_eq!(chain_exec::waves::gate(&view, r, op), Ok(()), "{name}, 0x{:04X}", op.code());
            assert_eq!(chain_exec::ptdh::gate(&view, r, op), Ok(()), "{name}, 0x{:04X}", op.code());
            assert_eq!(view.0.get(), 0, "{name}, 0x{:04X} read state", op.code());
        }
    }
    for op in &ops {
        let view = Reads::default();
        assert_eq!(chain_exec::ptdh::gate(&view, &rules(), op), Ok(()), "row 7, 0x{:04X}", op.code());
        assert_eq!(view.0.get(), 0, "row 7, 0x{:04X} read state", op.code());
    }
    let view = Reads::default();
    let running = Err(Fail::Rule(Reject::new(codes::WAVES_IMPORT_RUNNING)));
    assert_eq!(chain_exec::waves::gate(&view, &rules(), &wave_create()), running);
    assert!(view.0.get() > 0, "row 7 reads WavesImport");
    let view = Reads::default();
    let closed = Err(Fail::Rule(Reject::new(codes::PTDH_VOTES_NOT_OPEN)));
    assert_eq!(chain_exec::ptdh::gate(&view, &Rules::ptdh_preview(NETWORK), &decision_grant()), closed);
    assert!(view.0.get() > 0, "the pTDH row reads WavesImport");
}

#[test]
fn a_wave_and_a_group_from_signed_bytes() {
    let s = genesis(Some(4));
    let (code, after, ru) = match outcome(&s, &signed(0, &wave_create())) {
        TxOutcome::Executed(e) => {
            let mut after = s.fork();
            after.apply(&e.diff).unwrap();
            (e.code, after, e.ru_used)
        }
        TxOutcome::Inadmissible(r) => panic!("inadmissible: {r}"),
    };
    assert_eq!(code, 0);
    let a = tx::admit_at(&s, &signed(0, &wave_create()), &rules(), &Block { height: 9, time_ms: T0 + 1_000 }, &Native)
        .unwrap();
    let w = ids::object_id(&a.tx_id, 0, kind::WAVE);
    let wave: Wave = typed::get(&after, &keys::wave(&w)).unwrap();
    assert_eq!((wave.controller, wave.status, wave.version), (P, 1, 1));
    // 5.4's WAVE_CREATE: 53,800 with no read beyond its base, as charged.
    assert!(ru >= 53_800, "ruUsed {ru}");
    // GROUP_CREATE, then a ROLE_GRANT by a principal that manages nothing.
    let group = Op::GroupCreate(wo::GroupCreate { visibility: 1, predicate_mode: 2, ..Default::default() });
    match outcome(&after, &signed(1, &group)) {
        TxOutcome::Executed(e) => {
            assert_eq!(e.code, 0);
            let mut s2 = after.fork();
            s2.apply(&e.diff).unwrap();
            let a =
                tx::admit_at(&after, &signed(1, &group), &rules(), &Block { height: 9, time_ms: T0 + 1_000 }, &Native)
                    .unwrap();
            let g: Group = typed::get(&s2, &keys::group(&ids::object_id(&a.tx_id, 0, kind::GROUP))).unwrap();
            assert_eq!((g.version, g.controller), (1, P));
        }
        TxOutcome::Inadmissible(r) => panic!("inadmissible: {r}"),
    }
    let grant =
        Op::RoleGrant(wo::RoleGrant { scope_id: [9; 32], role: 2, member: P, expires_at: 0, expected_version: 0 });
    match outcome(&after, &signed(1, &grant)) {
        TxOutcome::Executed(e) => assert_eq!((e.code, e.detail), (codes::NOT_FOUND, 1 << 16), "no such wave"),
        TxOutcome::Inadmissible(r) => panic!("inadmissible: {r}"),
    }
}
