//! Row 8 as the table composes it (integration, 30 Nov): rule version 8's
//! handle limits (P61) alone. The pTDH row (P65) is the dormant last row
//! after it, which no schedule raises to (`versions::FIRST_CHAIN`). P61's
//! vectors run the handle limits over row 7 (`Rules::handles_preview`,
//! tests/rv8_handles.rs); this file holds them on the table's own row 8,
//! row 7's rule set raised to rule version 8 with row 8's definition and
//! entry, as a schedule's entry puts it in force:
//!
//! - (i) IDENTITY_CREATE writes its anchor's boundCycle = N, the TDH day;
//! - (ii) HANDLE_CLAIM's refusals and passes are the same as over row 7,
//!   code, detail and opWork;
//! - (iii) an imported binding stays seasoned;
//! - (v) a binding-step pass under native membership runs no unit, so no
//!   rule reads seniority, and boundCycle feeds only the seasoned cap;
//! - (vi) one IDENTITY_CREATE on row 8 is the handle limits' path alone:
//!   boundCycle = N, opWork 65,000 and its price as over row 7, and no
//!   pTDH upkeep (no receiving-mask bit); JOIN and REMOVE as under row 7.
//!
//! (iv) and pTDH's part of (vi), the composed-row checks of the pTDH row,
//! go with the train that opens pTDH (coordinator, 30 Nov).

use chain_exec::bindings::{Detail, Note};
use chain_exec::tdh::{HeldLists, TdhLeaf};
use chain_exec::typed::{
    self, AddressBinding, BoundAt, HandleClaimAt, IdentityImport, IdentitySwitch, Meta, Principal, PtdhHolder, TdhDay,
    WavesImport,
};
use chain_exec::{nonce, tx, Block, EntryOrdinal, Env, Executed, Fail, Params, TxOutcome};
use chain_state::keys;
use chain_state::State;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{HandleClaim, IdentityCreate, IdentityJoin, IdentityRemove, Op};
use chain_tx::ptdh_ops::grantee as holder;
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::work::admission_op_work;

const NETWORK: B32 = [0x69; 32];
const P: B32 = [0x8b; 32];
const T0: u64 = 1_800_000_000_000;
/// The TDH day the world reads, and day C, the identity import's.
const N: u32 = 20_800;
const DAY_C: u32 = 20_787;
const READ: u64 = 3_700;

/// The table's row 8: row 7's rule set raised to rule version 8, with row
/// 8's definition (`versions::definition(8)`) and its entry's params
/// (`versions::entry_params(8)`), as an entry raising to 8 puts it in force.
fn row8() -> Rules {
    let mut r = Rules { version: 8, ..Rules::row7_preview(NETWORK) };
    r.define(chain_tx::versions::definition(8).expect("the table's row 8"));
    r.apply_params(&chain_tx::versions::entry_params(8).expect("row 8's entry")).expect("row 8's entry applies");
    r
}

/// The handle limits over row 7, as P61's vectors run them.
fn over7() -> Rules {
    Rules::handles_preview(NETWORK)
}

fn w1() -> Wallet {
    Wallet::from_seed(b"chain-exec rv8 composed wallet 1")
}

fn w2() -> Wallet {
    Wallet::from_seed(b"chain-exec rv8 composed wallet 2")
}

/// A wallet of no identity, holding 50,000 TDH.
fn w3() -> Wallet {
    Wallet::from_seed(b"chain-exec rv8 composed wallet 3")
}

/// P (handle `alice_1`) with w1 imported and, when `w2_binding` is given,
/// w2 bound `(via, cycle)`; both imports done; day N applied, w1 holding
/// `tdh1` TDH, w2 `tdh2` and w3 50,000, each its own cluster; day C.
fn world(w2_binding: Option<(u8, u32)>, tdh1: u64, tdh2: u64) -> (State, HeldLists) {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let waves = WavesImport { file_hash: [2; 32], count: 4, next: 4, start_ms: 0, done_height: 3 };
    typed::put(&mut s, &keys::waves_import(), &waves).unwrap();
    typed::put(&mut s, &keys::identity_switch(), &IdentitySwitch { day_c: DAY_C, ..IdentitySwitch::default() })
        .unwrap();
    let pr = Principal {
        kind: 1,
        status: 1,
        anchor: w1().address(),
        wallets: 1 + u8::from(w2_binding.is_some()),
        handle: "alice_1".into(),
        ..Principal::default()
    };
    typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
    let h = typed::Handle { principal_id: P, status: typed::Handle::CLAIMED, since: 1, reserved_until: 0 };
    typed::put(&mut s, &keys::handle("alice_1"), &h).unwrap();
    let mut bind = |w: &Wallet, i: u8, via: u8, cycle: u32| {
        let b = AddressBinding { principal_id: P, via, cid: ZERO32, bound_cycle: cycle, index: i };
        typed::put(&mut s, &keys::address_binding(&w.address()), &b).unwrap();
        typed::put(&mut s, &keys::bound_at(&P, i), &BoundAt { address: w.address() }).unwrap();
    };
    bind(&w1(), 0, 7, 0);
    if let Some((via, cycle)) = w2_binding {
        bind(&w2(), 1, via, cycle);
    }
    let mut lists = HeldLists::new();
    let leaf = |w: &Wallet, tdh: u64| TdhLeaf {
        wallet: w.address(),
        cid: chain_exec::tdh::lone_cid(&w.address()),
        identity_tdh: tdh,
        wallet_tdh: tdh,
        wallet_count: 1,
    };
    let mut leaves = vec![leaf(&w1(), tdh1), leaf(&w2(), tdh2), leaf(&w3(), 50_000)];
    leaves.sort_by_key(|l| l.wallet);
    let (wallet_root, changes_root) = lists.insert(N, leaves, vec![]).unwrap();
    let day = TdhDay { wallet_root, wallet_count: 3, changes_root, ..TdhDay::default() };
    typed::put(&mut s, &keys::tdh_day(N), &day).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: N }).unwrap();
    (s, lists)
}

fn block_at(t: u64) -> Block {
    Block { height: 9, time_ms: t }
}

fn signed(s: &State, principal: B32, w: &Wallet, op: &Op, t: u64) -> Vec<u8> {
    let header = TxHeader {
        rule_version: 1,
        principal,
        key_type: 1,
        key_id: w.key_id(),
        nonce: nonce::expected(s, &principal, &w.key_id(), 0).unwrap(),
        not_before: t - 1_000,
        expires_at: t + 60_000,
        fee_mode: 3,
        max_work: 1_000_000,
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
    tx.signatures = vec![w.entry(&id)];
    tx.encode().unwrap()
}

/// Steps 1 to 10 of `op` for `principal` signed by `w` at `t` under `r`.
fn run(
    s: &State,
    lists: &HeldLists,
    r: &Rules,
    principal: B32,
    w: &Wallet,
    op: &Op,
    t: u64,
) -> Result<Executed, Reject> {
    let bytes = signed(s, principal, w, op, t);
    let a = match tx::admit_at(s, &bytes, r, &block_at(t), &Native) {
        Ok(a) => a,
        Err(Fail::Rule(e)) => return Err(e),
        Err(Fail::Stop(e)) => panic!("stopped at admission: {e:?}"),
    };
    let params = Params::new(r.clone());
    let env = Env { block: block_at(t), params: &params, tdh: lists, entry_ordinal: &EntryOrdinal::new() };
    match tx::execute(s, &env, &a).unwrap() {
        TxOutcome::Executed(e) => Ok(e),
        TxOutcome::Inadmissible(e) => Err(e),
    }
}

fn claim(handle: &str) -> Op {
    Op::HandleClaim(HandleClaim { handle: handle.into(), expected_current: "alice_1".into() })
}

fn create() -> Op {
    Op::IdentityCreate(IdentityCreate { legacy_id: [0; 16], handle: String::new(), profile_doc_cid: vec![] })
}

/// w3's wallet summary with `in_keys` > 0: a wallet that has received a
/// pTDH grant (7 UNLIMITED), so its binding sets the identity's mask bit.
fn receiving(s: &mut State) {
    let h = PtdhHolder { in_u: 7, in_keys: 1, ..PtdhHolder::default() };
    typed::put(s, &keys::ptdh_holder(holder::ADDRESS, &address_word(&w3().address())), &h).unwrap();
}

#[test]
fn row_8_is_the_handle_limits_alone() {
    let (r, h) = (row8(), over7());
    assert!(!r.ptdh() && r.handle_limits(), "row 8: the handle limits, no pTDH");
    assert!(!h.ptdh() && h.handle_limits(), "over row 7");
    let k8 = chain_tx::params::registered_keys(8);
    assert_eq!(k8.len(), chain_tx::params::registered_keys(7).len() + 3);
    for k in chain_tx::params::KEYS_HANDLES {
        assert!(k8.contains(&k) && r.keys_in_force().contains(&k), "0x{k:04X}");
    }
    for k in chain_tx::params::KEYS_PTDH {
        assert!(!k8.contains(&k) && !r.keys_in_force().contains(&k), "0x{k:04X}: row 10's, proxy TDH's");
    }
    assert_eq!(r.keys_in_force(), h.keys_in_force(), "the same registry as over row 7");
    for (k, v) in chain_tx::handles::entry_params() {
        assert_eq!(r.param(k), Some(v), "0x{k:04X}");
    }
    // The limits are keyed: row 8's definition is row 7's, and it runs no
    // pTDH operation.
    assert_eq!(chain_tx::versions::definition(8), chain_tx::versions::definition(7));
    for c in chain_tx::ptdh::OPS {
        assert!(!r.runs(c, 1), "0x{c:04X}");
    }
}

#[test]
fn the_admission_work_is_the_handle_limits_alone() {
    // IDENTITY_CREATE: rule version 7's 61,300 and the handle limits' Meta
    // read, 65,000, the same as over row 7. JOIN and REMOVE: row 7's.
    let w = |op: &Op, r: &Rules| admission_op_work(op, r).unwrap();
    let join = Op::IdentityJoin(IdentityJoin { wallet: [1; 20] });
    let remove = Op::IdentityRemove(IdentityRemove { wallet: [1; 20] });
    assert_eq!((w(&create(), &over7()), w(&create(), &row8())), (65_000, 65_000));
    assert_eq!(w(&create(), &row8()) - w(&create(), &Rules::row7_preview(NETWORK)), READ, "one Meta read");
    for op in [&join, &remove] {
        assert_eq!(w(op, &row8()), w(op, &Rules::row7_preview(NETWORK)), "the handle limits leave it alone");
    }
    assert_eq!((w(&join, &row8()), w(&remove, &row8())), (52_300, 112_300));
}

#[test]
fn a_create_on_row_8_is_the_handle_limits_path() {
    // (i) and (vi): w3, a wallet that has received pTDH, creates an identity
    // with no handle. Over row 7 and on row 8 alike: boundCycle N, opWork
    // 65,000, the same price, and no pTDH upkeep: no PtdhHolder is read or
    // written for the new identity, since no pTDH key is in force.
    let run_on = |r: &Rules| {
        let (mut s, lists) = world(None, 5_000, 0);
        receiving(&mut s);
        let e = run(&s, &lists, r, ZERO32, &w3(), &create(), T0).unwrap();
        assert_eq!(e.code, codes::OK);
        s.apply(&e.diff).unwrap();
        (s, e)
    };
    let (s7, e7) = run_on(&over7());
    let (s8, e8) = run_on(&row8());
    let b7 = typed::get::<AddressBinding, _>(&s7, &keys::address_binding(&w3().address())).unwrap();
    let b8 = typed::get::<AddressBinding, _>(&s8, &keys::address_binding(&w3().address())).unwrap();
    assert_eq!((b8.via, b8.bound_cycle, b8.index), (1, N, 0), "(i) the anchor's boundCycle is the TDH day");
    assert_eq!((b7.via, b7.bound_cycle, b7.index), (b8.via, b8.bound_cycle, b8.index));
    let q = b8.principal_id;
    let mask =
        |s: &State| -> bool { chain_state::records::exists(s, &keys::ptdh_holder(holder::PRINCIPAL, &q)).unwrap() };
    assert_eq!((mask(&s7), mask(&s8)), (false, false), "(vi) no receiving-mask summary: pTDH is not open");
    assert_eq!((e7.op_work, e8.op_work), (65_000, 65_000), "(vi) the work");
    assert_eq!((e7.handler_bytes, e8.handler_bytes), (1_503, 1_503));
    assert_eq!((e7.ru_used, e8.ru_used), (241_950, 241_950), "(vi) the price");
}

#[test]
fn handle_claims_go_the_same_on_row_8() {
    // (ii) and (iii): each case's code, detail and opWork, over row 7 and on
    // row 8.
    type Case = (&'static str, Option<(u8, u32)>, u64, u64, &'static str, bool, (u16, u32));
    let cases: [Case; 7] = [
        ("imported, seasoned at once", None, 5_000, 0, "alice_two", false, (codes::OK, 0)),
        ("a short name", None, 5_000, 0, "abcd", false, (codes::HANDLE_TOO_SHORT, 1 << 16)),
        ("within the wait", None, 5_000, 0, "alice_two", true, (codes::HANDLE_CLAIM_WAIT, 0)),
        ("999 TDH", None, 999, 0, "alice_two", false, (codes::HANDLE_TDH_LOW, 0)),
        ("joined 10 cycles ago", Some((8, N - 10)), 0, 50_000, "alice_two", false, (codes::HANDLE_TDH_LOW, 0)),
        ("joined 30 cycles ago", Some((8, N - 30)), 0, 50_000, "alice_two", false, (codes::OK, 0)),
        ("created under rule version 7", Some((1, 0)), 0, 50_000, "alice_two", false, (codes::HANDLE_TDH_LOW, 0)),
    ];
    for (name, w2b, tdh1, tdh2, handle, waiting, want) in cases {
        let (mut s, lists) = world(w2b, tdh1, tdh2);
        if waiting {
            typed::put(&mut s, &keys::handle_claim_at(&P), &HandleClaimAt { last_claim_ms: T0 - 1 }).unwrap();
        }
        let on = |r: &Rules| {
            let e = run(&s, &lists, r, P, &w1(), &claim(handle), T0).unwrap();
            (e.code, e.detail, e.op_work)
        };
        let (a, b) = (on(&over7()), on(&row8()));
        assert_eq!((a.0, a.1), want, "{name}");
        assert_eq!(a, b, "{name}: the same on row 8");
    }
    // (iii) The imported binding is seasoned on row 8's day N, and a
    // binding IDENTITY_JOIN made this cycle is not.
    let (s, _) = world(Some((8, N)), 0, 0);
    let seasoned = chain_exec::ratings::cap::seasoned_wallets(&s, &P, N, row8().handle_season_days).unwrap();
    assert_eq!(seasoned, vec![w1().address()]);
}

#[test]
fn no_binding_pass_reads_seniority_under_native_membership() {
    // (v) After a create on row 8, the binding step's pass for day N, with
    // the new identity's reconcileDay N so that phase 3 would run its rule
    // unit: it starts and ends at once (1.14), no rule runs, and nothing is
    // written but the scan's record. So `bindings::rule`'s seniority, which
    // reads boundCycle, is never reached on rule versions 6 to 8.
    let (mut s, lists) = world(None, 5_000, 0);
    let e = run(&s, &lists, &row8(), ZERO32, &w3(), &create(), T0).unwrap();
    s.apply(&e.diff).unwrap();
    let q = typed::get::<AddressBinding, _>(&s, &keys::address_binding(&w3().address())).unwrap().principal_id;
    let pr = typed::get::<Principal, _>(&s, &keys::principal(&q)).unwrap();
    typed::put(&mut s, &keys::principal(&q), &Principal { reconcile_day: N, ..pr }).unwrap();
    let before = |s: &State| {
        (
            typed::get::<Principal, _>(s, &keys::principal(&q)).unwrap(),
            typed::get::<AddressBinding, _>(s, &keys::address_binding(&w3().address())).unwrap(),
            typed::get::<Principal, _>(s, &keys::principal(&P)).unwrap(),
        )
    };
    let was = before(&s);
    let params = Params { activation_day: N, ..Params::new(row8()) };
    assert!(params.native_membership());
    let mut notes = Vec::new();
    let used =
        chain_exec::bindings::step::step(&mut s, &lists, &params, 250_000, block_at(T0), &mut notes, Detail::Spec);
    assert_eq!(used, Ok(0));
    assert_eq!(notes, vec![Note::PassStart(N), Note::PassEnd(N)], "no rule unit");
    assert_eq!(before(&s), was, "no mark, no rule");
}

/// Row 8 as a schedule puts it in force, the reviewer's M3: entry 0 and
/// each row's entry through rule version 8 (`schedule::rule_entry`, as a
/// release's cut builds them), a day apart, read from rule version 8's
/// activation, is the handle limits alone, with `row8()`'s registry and
/// entry values and IDENTITY_CREATE at 65,000; rule version 7's, a day
/// before, has no limits. The identity devnet lane's HANDLE case runs the
/// same entries through a real chain.
#[test]
fn row_8_through_a_schedule_is_the_handle_limits() {
    use chain_tx::schedule::{rule_entry, Entry, Schedule};
    const DAY_MS: u64 = 86_400_000;
    // Entry 0 on its own issuanceStartDay (3.4), as every schedule's is.
    let v1 = Rules::v1(NETWORK);
    let d0 = v1.issuance_start_day;
    let mut es = vec![Entry::new(1, v1.params(), 0, u64::from(d0) * DAY_MS)];
    for v in 2..=8 {
        es.push(rule_entry(&Schedule::new(es.clone(), NETWORK), v, Some(d0 + v - 1)).unwrap());
    }
    let sched = Schedule::new(es, NETWORK);
    assert_eq!(sched.check(), Vec::<String>::new());
    let (r7, r8) = (sched.rules(6).unwrap(), sched.rules(7).unwrap());
    assert_eq!((r7.version, r8.version), (7, 8));
    assert!(!r7.handle_limits() && r8.handle_limits() && !r8.ptdh());
    assert_eq!(r8.keys_in_force(), row8().keys_in_force());
    for (k, v) in chain_tx::handles::entry_params() {
        assert_eq!(r8.param(k), Some(v), "0x{k:04X}");
    }
    assert_eq!(admission_op_work(&create(), r8).unwrap(), 65_000);
}
