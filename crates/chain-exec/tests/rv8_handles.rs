//! Rule version 8's handle claims limited by TDH (P61), from signed bytes
//! to state under the handle limits over row 7 (`Rules::handles_preview`,
//! as P61's rv8 vectors run them; the table's row 8 composes them with the
//! pTDH row, which tests/rv8_composed.rs covers) and rule version 7's
//! beside it (`Rules::row7_preview`):
//!
//! - IDENTITY_CREATE carries no handle: 0x010D, field 2, at step 6; with
//!   none it runs, and its anchor's boundCycle is the TDH day.
//! - HANDLE_CLAIM, after P40's check 2: a 3 or 4 byte name while the
//!   currency is $fake6529 (0x2130, field 1); a claim within 30 days of the
//!   identity's last (0x2131); seasoned TDH below 1,000 (0x2132).
//! - A wallet's TDH counts once it has been bound 30 TDH cycles; an
//!   imported binding always counts; one made by IDENTITY_CREATE under
//!   rule versions 6 and 7 counts from day C.
//! - Rule version 7 keeps all three open.

use chain_exec::tdh::{HeldLists, TdhLeaf};
use chain_exec::typed::{
    self, AddressBinding, BoundAt, HandleClaimAt, IdentityImport, IdentitySwitch, Meta, Principal, TdhDay, WavesImport,
};
use chain_exec::{nonce, tx, Block, EntryOrdinal, Env, Executed, Fail, Params, TxOutcome};
use chain_state::keys;
use chain_state::State;
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{HandleClaim, IdentityCreate, Op};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;

mod common;
#[path = "common/world.rs"]
mod pricing;
#[path = "rv8_handles/rule21.rs"]
mod rule21;

const NETWORK: B32 = [0x68; 32];
const P: B32 = [0x8a; 32];
const CID: B32 = [0xc1; 32];
const T0: u64 = 1_800_000_000_000;
const DAY_MS: u64 = 86_400_000;
/// The TDH day the world reads, and day C, the identity import's.
const N: u32 = 20_800;
const DAY_C: u32 = 20_787;

fn rv8() -> Rules {
    Rules::handles_preview(NETWORK)
}

fn rv7() -> Rules {
    Rules::row7_preview(NETWORK)
}

/// The imported wallet, P's anchor.
fn w1() -> Wallet {
    Wallet::from_seed(b"chain-exec rv8 handles wallet 1")
}

/// A wallet that joins P (`joined` cycles ago).
fn w2() -> Wallet {
    Wallet::from_seed(b"chain-exec rv8 handles wallet 2")
}

/// A wallet of no identity.
fn w3() -> Wallet {
    Wallet::from_seed(b"chain-exec rv8 handles wallet 3")
}

/// P (handle `current`) with w1 imported and, when `w2_cycle` is given, w2
/// bound by a JOIN at that TDH cycle (via 8), or by IDENTITY_CREATE under
/// rule versions 6 and 7 with cycle 0 (via 1); both imports done; day N
/// applied, with w1 holding `tdh1` TDH and w2 `tdh2`, each its own
/// cluster; IdentitySwitch's day C.
fn world(current: &str, w2_binding: Option<(u8, u32)>, tdh1: u64, tdh2: u64) -> (State, HeldLists) {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let waves = WavesImport { file_hash: [2; 32], count: 4, next: 4, start_ms: 0, done_height: 3 };
    typed::put(&mut s, &keys::waves_import(), &waves).unwrap();
    typed::put(&mut s, &keys::identity_switch(), &IdentitySwitch { day_c: DAY_C, ..IdentitySwitch::default() })
        .unwrap();
    let wallets = 1 + u8::from(w2_binding.is_some());
    let pr = Principal {
        kind: 1,
        status: 1,
        anchor: w1().address(),
        wallets,
        handle: current.into(),
        ..Principal::default()
    };
    typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
    if !current.is_empty() {
        let h = typed::Handle { principal_id: P, status: typed::Handle::CLAIMED, since: 1, reserved_until: 0 };
        typed::put(&mut s, &keys::handle(current), &h).unwrap();
    }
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
    let _ = CID;
    (s, lists)
}

fn block_at(t: u64) -> Block {
    Block { height: 9, time_ms: t }
}

fn header(s: &State, principal: B32, w: &Wallet, t: u64) -> TxHeader {
    TxHeader {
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
    }
}

fn signed(h: TxHeader, op: &Op, w: &Wallet) -> Vec<u8> {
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

fn claim(handle: &str, current: &str) -> Op {
    Op::HandleClaim(HandleClaim { handle: handle.into(), expected_current: current.into() })
}

/// Steps 1 to 10 of `op` for P signed by `w` at block time `t` under `r`:
/// the refusal at admission or step 9, or the executed result.
fn run(
    s: &State,
    lists: &HeldLists,
    r: &Rules,
    principal: B32,
    w: &Wallet,
    op: &Op,
    t: u64,
) -> Result<Executed, Reject> {
    let bytes = signed(header(s, principal, w, t), op, w);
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

/// `run`, applied when it went through; its code and detail.
fn apply(s: &mut State, lists: &HeldLists, r: &Rules, principal: B32, w: &Wallet, op: &Op, t: u64) -> (u16, u32) {
    match run(s, lists, r, principal, w, op, t) {
        Ok(e) => {
            s.apply(&e.diff).unwrap();
            (e.code, e.detail)
        }
        Err(rj) => (rj.code, rj.detail),
    }
}

fn handle_of(s: &State) -> String {
    typed::get::<Principal, _>(s, &keys::principal(&P)).unwrap().handle
}

const OK: (u16, u32) = (codes::OK, 0);

#[test]
fn an_imported_identity_claims_at_once_with_seasoned_tdh() {
    // w1 is imported, so it is seasoned whatever its boundCycle; 5,000 TDH
    // clears 1,000. No HandleClaimAt: no wait. The claim writes it.
    let (mut s, lists) = world("alice_1", None, 5_000, 0);
    assert_eq!(apply(&mut s, &lists, &rv8(), P, &w1(), &claim("alice_two", "alice_1"), T0), OK);
    assert_eq!(handle_of(&s), "alice_two");
    let at = typed::get::<HandleClaimAt, _>(&s, &keys::handle_claim_at(&P)).unwrap();
    assert_eq!(at, HandleClaimAt { last_claim_ms: T0 });
}

#[test]
fn a_second_claim_waits_30_days() {
    let (mut s, lists) = world("alice_1", None, 5_000, 0);
    assert_eq!(apply(&mut s, &lists, &rv8(), P, &w1(), &claim("alice_two", "alice_1"), T0), OK);
    // A rename within 30 days: 0x2131, detail 0; the handler's failure is
    // charged, and the name stays.
    let wait = 30 * DAY_MS;
    let early = apply(&mut s, &lists, &rv8(), P, &w1(), &claim("alice_three", "alice_two"), T0 + wait - 1);
    assert_eq!(early, (codes::HANDLE_CLAIM_WAIT, 0));
    assert_eq!(handle_of(&s), "alice_two");
    // At exactly 30 days it runs.
    let on_time = apply(&mut s, &lists, &rv8(), P, &w1(), &claim("alice_three", "alice_two"), T0 + wait);
    assert_eq!(on_time, OK);
    assert_eq!(handle_of(&s), "alice_three");
}

#[test]
fn short_names_wait_for_real_money() {
    let (s, lists) = world("alice_1", None, 5_000, 0);
    // 3 and 4 bytes: 0x2130 naming field 1. 5 bytes: fine.
    for name in ["abc", "abcd"] {
        let e = run(&s, &lists, &rv8(), P, &w1(), &claim(name, "alice_1"), T0).unwrap();
        assert_eq!((e.code, e.detail), (codes::HANDLE_TOO_SHORT, 1 << 16), "{name}");
    }
    assert_eq!(run(&s, &lists, &rv8(), P, &w1(), &claim("abcde", "alice_1"), T0).map(|e| e.code), Ok(codes::OK));
    // After the switch to $6529, short names open.
    let real = Rules { currency_asset: chain_tx::ids::asset_6529(), ..rv8() };
    let r = run(&s, &lists, &real, P, &w1(), &claim("abcd", "alice_1"), T0).map(|e| (e.code, e.detail));
    assert_ne!(r, Ok((codes::HANDLE_TOO_SHORT, 1 << 16)));
}

#[test]
fn checks_run_in_order() {
    // P40's 2 before a: a taken name, short too, is 0x2103.
    let (mut s, lists) = world("alice_1", None, 0, 0);
    let taken = typed::Handle { principal_id: [9; 32], status: typed::Handle::CLAIMED, since: 1, reserved_until: 0 };
    typed::put(&mut s, &keys::handle("abc"), &taken).unwrap();
    let e = run(&s, &lists, &rv8(), P, &w1(), &claim("abc", "alice_1"), T0).unwrap();
    assert_eq!(e.code, codes::HANDLE_TAKEN);
    // a before b before c: short, waiting and no TDH at once is 0x2130;
    // waiting and no TDH, 0x2131; then 0x2132.
    typed::put(&mut s, &keys::handle_claim_at(&P), &HandleClaimAt { last_claim_ms: T0 }).unwrap();
    assert_eq!(
        run(&s, &lists, &rv8(), P, &w1(), &claim("abcd", "alice_1"), T0 + 1).unwrap().code,
        codes::HANDLE_TOO_SHORT
    );
    let e = run(&s, &lists, &rv8(), P, &w1(), &claim("alice_two", "alice_1"), T0 + 1).unwrap();
    assert_eq!((e.code, e.detail), (codes::HANDLE_CLAIM_WAIT, 0));
    let later = T0 + 30 * DAY_MS;
    let e = run(&s, &lists, &rv8(), P, &w1(), &claim("alice_two", "alice_1"), later).unwrap();
    assert_eq!((e.code, e.detail), (codes::HANDLE_TDH_LOW, 0));
}

#[test]
fn tdh_below_1000_is_refused_and_1000_passes() {
    let (s, lists) = world("alice_1", None, 999, 0);
    let e = run(&s, &lists, &rv8(), P, &w1(), &claim("alice_two", "alice_1"), T0).unwrap();
    assert_eq!((e.code, e.detail), (codes::HANDLE_TDH_LOW, 0));
    let (s, lists) = world("alice_1", None, 1_000, 0);
    assert_eq!(run(&s, &lists, &rv8(), P, &w1(), &claim("alice_two", "alice_1"), T0).map(|e| e.code), Ok(codes::OK));
}

#[test]
fn the_wallet_hop_waits_30_tdh_cycles() {
    // w2 holds 50,000 TDH but joined P 10 cycles ago (via 8): not seasoned,
    // so P, whose imported w1 holds nothing, can't claim. At 30 cycles it
    // can.
    let (s, lists) = world("alice_1", Some((8, N - 10)), 0, 50_000);
    let e = run(&s, &lists, &rv8(), P, &w1(), &claim("alice_two", "alice_1"), T0).unwrap();
    assert_eq!((e.code, e.detail), (codes::HANDLE_TDH_LOW, 0));
    let (s, lists) = world("alice_1", Some((8, N - 30)), 0, 50_000);
    assert_eq!(run(&s, &lists, &rv8(), P, &w1(), &claim("alice_two", "alice_1"), T0).map(|e| e.code), Ok(codes::OK));
    // An anchor IDENTITY_CREATE bound under rule versions 6 and 7 (via 1,
    // cycle 0) counts from day C: N is 13 cycles past it, so not yet.
    let (s, lists) = world("alice_1", Some((1, 0)), 0, 50_000);
    let e = run(&s, &lists, &rv8(), P, &w1(), &claim("alice_two", "alice_1"), T0).unwrap();
    assert_eq!((e.code, e.detail), (codes::HANDLE_TDH_LOW, 0));
}

#[test]
fn only_a_draft_may_leave_the_tdh_bar_unread() {
    // The consensus path takes the TDH lists, not an Option, and returns
    // no `Limits`: 999 seasoned TDH is refused, after the cap's work for
    // P's one wallet (7,400) is charged; 1,000 passes.
    use chain_exec::handlers::handle::claim_limits;
    use chain_exec::handlers::handle::draft::{claim_limits_draft, Limits};
    let tdh_low = Err(Fail::field(codes::HANDLE_TDH_LOW, 0));
    let r = rv8();
    let (s, lists) = world("alice_1", None, 999, 0);
    let mut charged = 0;
    let mut charge = |ru: u64| -> Result<(), Fail> {
        charged += ru;
        Ok(())
    };
    assert_eq!(claim_limits(&s, &r, &lists, &P, "alice_two", T0, &mut charge), tdh_low);
    assert_eq!(charged, 7_400);
    // A draft with the lists refuses the same; with none it says it did not
    // read the bar. Only a draft can.
    let draft_low = Err(Fail::field(codes::HANDLE_TDH_LOW, 0));
    assert_eq!(claim_limits_draft(&s, &r, Some(&lists), &P, "alice_two", T0), draft_low);
    assert_eq!(claim_limits_draft(&s, &r, None, &P, "alice_two", T0), Ok(Limits::TdhNotRead));
    let (s, lists) = world("alice_1", None, 1_000, 0);
    assert_eq!(claim_limits(&s, &r, &lists, &P, "alice_two", T0, &mut |_| Ok(())), Ok(()));
    assert_eq!(claim_limits_draft(&s, &r, Some(&lists), &P, "alice_two", T0), Ok(Limits::Checked));
    // (a) and (b) come first on both paths, with or without the lists.
    assert_eq!(claim_limits_draft(&s, &r, None, &P, "abcd", T0), Err(Fail::field(codes::HANDLE_TOO_SHORT, 1)));
    assert_eq!(
        claim_limits(&s, &r, &lists, &P, "abcd", T0, &mut |_| Ok(())),
        Err(Fail::field(codes::HANDLE_TOO_SHORT, 1))
    );
}

#[test]
fn a_node_without_the_days_lists_stops_rather_than_refusing() {
    // Check (c) reads the day's TDH lists. A node that doesn't hold them
    // can't judge it: the claim stops the block (ExecError::Input from the
    // lists), never a 0x2132 that a node holding them would not give, which
    // would split the chain. Below the bar or above it, the same.
    let none = HeldLists::new();
    for tdh in [999, 1_000] {
        let (s, _) = world("alice_1", None, tdh, 0);
        let bytes = signed(header(&s, P, &w1(), T0), &claim("alice_two", "alice_1"), &w1());
        let a = tx::admit_at(&s, &bytes, &rv8(), &block_at(T0), &Native).unwrap();
        let params = Params::new(rv8());
        let env = Env { block: block_at(T0), params: &params, tdh: &none, entry_ordinal: &EntryOrdinal::new() };
        let stop = Err(chain_exec::ExecError::Input("a TDH day this node doesn't hold"));
        assert_eq!(tx::execute(&s, &env, &a), stop, "{tdh} TDH");
    }
    // (a) and (b) read no list: without the lists a short name is still
    // 0x2130, as every node gives it.
    let (s, _) = world("alice_1", None, 999, 0);
    let bytes = signed(header(&s, P, &w1(), T0), &claim("abcd", "alice_1"), &w1());
    let a = tx::admit_at(&s, &bytes, &rv8(), &block_at(T0), &Native).unwrap();
    let params = Params::new(rv8());
    let env = Env { block: block_at(T0), params: &params, tdh: &none, entry_ordinal: &EntryOrdinal::new() };
    match tx::execute(&s, &env, &a) {
        Ok(TxOutcome::Executed(e)) => assert_eq!((e.code, e.detail), (codes::HANDLE_TOO_SHORT, 1 << 16)),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

#[test]
fn a_seasoned_claim_charges_the_cap_wallets() {
    // The opWork is rule version 6's 43,800 and three reads, 54,900; once
    // the wait passes each of P's two wallets adds 7,400.
    let (s, lists) = world("alice_1", Some((8, N - 30)), 5_000, 0);
    let e = run(&s, &lists, &rv8(), P, &w1(), &claim("alice_two", "alice_1"), T0).unwrap();
    assert_eq!(e.code, codes::OK);
    assert_eq!(e.op_work, 54_900 + 2 * 7_400);
    // A wait refusal pays the 54,900 alone.
    let (mut s, lists) = world("alice_1", Some((8, N - 30)), 5_000, 0);
    typed::put(&mut s, &keys::handle_claim_at(&P), &HandleClaimAt { last_claim_ms: T0 }).unwrap();
    let e = run(&s, &lists, &rv8(), P, &w1(), &claim("alice_two", "alice_1"), T0 + 1).unwrap();
    assert_eq!((e.code, e.op_work), (codes::HANDLE_CLAIM_WAIT, 54_900));
    // Rule version 7: 43,800, no limit read.
    let e = run(&s, &lists, &rv7(), P, &w1(), &claim("abc", "alice_1"), T0 + 1).unwrap();
    assert_eq!((e.code, e.op_work), (codes::OK, 43_800));
}

#[test]
fn rule_version_7_keeps_all_three_open() {
    // A short name, no TDH, no wait record written, and a create with a
    // handle.
    let (mut s, lists) = world("alice_1", None, 0, 0);
    assert_eq!(apply(&mut s, &lists, &rv7(), P, &w1(), &claim("abc", "alice_1"), T0), OK);
    assert!(!chain_state::records::exists(&s, &keys::handle_claim_at(&P)).unwrap());
    assert_eq!(apply(&mut s, &lists, &rv7(), P, &w1(), &claim("abd", "abc"), T0 + 1), OK);
    let create =
        Op::IdentityCreate(IdentityCreate { legacy_id: [0; 16], handle: "carol_3".into(), profile_doc_cid: vec![] });
    assert_eq!(apply(&mut s, &lists, &rv7(), ZERO32, &w3(), &create, T0), OK);
}

#[test]
fn identity_create_carries_no_handle_from_rule_version_8() {
    let (mut s, lists) = world("alice_1", None, 0, 0);
    let with =
        Op::IdentityCreate(IdentityCreate { legacy_id: [0; 16], handle: "carol_3".into(), profile_doc_cid: vec![] });
    assert_eq!(run(&s, &lists, &rv8(), ZERO32, &w3(), &with, T0).err(), Some(Reject::field(codes::FIELD_RULE, 2, 0)));
    // With none it runs, and its anchor's boundCycle is the TDH day: w3 backs
    // a claim only from N + 30.
    let without =
        Op::IdentityCreate(IdentityCreate { legacy_id: [0; 16], handle: String::new(), profile_doc_cid: vec![] });
    assert_eq!(apply(&mut s, &lists, &rv8(), ZERO32, &w3(), &without, T0), OK);
    let b = typed::get::<AddressBinding, _>(&s, &keys::address_binding(&w3().address())).unwrap();
    assert_eq!((b.via, b.bound_cycle), (1, N));
    let q = b.principal_id;
    let e = run(&s, &lists, &rv8(), q, &w3(), &claim("carol_3", ""), T0 + 1).unwrap();
    assert_eq!((e.code, e.detail), (codes::HANDLE_TDH_LOW, 0), "w3's 50,000 TDH is not seasoned yet");
}

/// P61's rv8 handles log (the network vectors-rv8.json `handles`, copied to
/// chain-tx's `vectors/spec/vectors-rv8.json`): 34 steps from rule version
/// 6 across rule versions 7 and 8, replayed as rv7_money.rs replays the rv7
/// logs. Rule version 6 is the schedule's, as the rv6 vectors' entry puts
/// it; rule version 7 is row 7 over it; rule version 8 is the handle limits
/// over row 7 (`Rules::with_handles_over_row_7`, the log's `rules8Entry`),
/// as the log runs them. Each transaction is checked for its code and
/// detail, its stage, txId, opWork, envelope and handler state bytes,
/// ruUsed, the fee line and the records it changed; each step for the app
/// state root and record count and the records it names; each `call` step
/// for its result: the seasoned wallets of the identity its records bind
/// (`cap::seasoned_wallets`), or the seasoned cap of the identity the next
/// transaction claims for (`handle::seasoned_cap`, a split cluster's share
/// among them); and the final root.
///
/// The log holds each TDH day as its `leaves` and `Meta.tdhCycleCurrent`
/// alone, with no TdhDay record: the replay holds the leaves as the node's
/// TDH lists and gives execution a view with `TdhDay[n]` over the state,
/// which the roots, built from the state alone, leave out.
#[test]
fn p61_rv8_handles_vectors() {
    use chain_exec::fees::{BlockFees, FeeStep, Payer};
    use chain_exec::tdh::Lists;
    use chain_state::state::{Overlay, StateView, StateWrite};
    use chain_tx::hash::{unhex, unhex32};
    use serde_json::Value as Json;
    use std::collections::{BTreeMap, BTreeSet};
    let dir = format!("{}/../chain-tx/vectors/spec", env!("CARGO_MANIFEST_DIR"));
    let read =
        |f: &str| -> Json { serde_json::from_str(&std::fs::read_to_string(format!("{dir}/{f}")).unwrap()).unwrap() };
    let all = read("vectors-rv8.json");
    let m = &all["handles"];
    let file_hash = unhex32(read("rv6-vectors.json")["rv6"]["file"]["keccak256"].as_str().unwrap()).unwrap();
    let hex = |v: &Json| unhex(v.as_str().unwrap()).unwrap();
    let int = |v: &Json| -> u128 {
        match v {
            Json::String(x) if x.starts_with("0x") => u128::from_str_radix(&x[2..], 16).unwrap(),
            Json::String(x) => x.parse().unwrap(),
            x => u128::from(x.as_u64().unwrap()),
        }
    };
    let code = |v: &Json| u16::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let put = |s: &mut State, records: &Json| {
        for r in records.as_array().into_iter().flatten() {
            match &r["valueBytes"] {
                Json::Null => s.delete(&hex(&r["stateKey"])).unwrap(),
                v => s.set(&hex(&r["stateKey"]), hex(v)).unwrap(),
            }
        }
    };
    let root_of = |s: &State| format!("0x{}", log::hex32(&s.roots().0));
    let mut findings: Vec<String> = Vec::new();
    let mut s = State::new();
    put(&mut s, &m["initialRecords"]);
    if root_of(&s) != m["initialAppStateRoot"].as_str().unwrap() {
        findings.push("the initial records' app state root".into());
    }
    let steps = m["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 34, "the log's steps");
    let cases: Vec<&str> = m["cases"].as_array().unwrap().iter().map(|c| c.as_str().unwrap()).collect();
    let ids: Vec<&str> = steps.iter().filter_map(|st| st["id"].as_str()).collect();
    assert_eq!(ids, cases, "each case is a step, in order");
    let mut lists = HeldLists::new();
    // The TDH day the lists hold, and its TdhDay record for execution.
    let mut tdh_day: Option<(u32, TdhDay)> = None;
    let mut rules: Option<[Rules; 3]> = None;
    let mut version = 6u32;
    let mut replayed = 0;
    for (i, st) in steps.iter().enumerate() {
        let at = format!("step {i} ({})", st["id"].as_str().unwrap_or(st["kind"].as_str().unwrap()));
        match st["kind"].as_str().unwrap() {
            "setup" => {
                put(&mut s, &st["setRecords"]);
                if let Some(leaves) = st["leaves"].as_array() {
                    let n = typed::get::<Meta, _>(&s, &keys::meta()).unwrap().tdh_cycle_current;
                    if let Some(c) = st["tdhCycleCurrent"].as_u64() {
                        assert_eq!(u64::from(n), c, "{at}: Meta.tdhCycleCurrent");
                    }
                    let mut leaves: Vec<TdhLeaf> = leaves
                        .iter()
                        .map(|l| TdhLeaf {
                            wallet: hex(&l["wallet"]).try_into().unwrap(),
                            cid: unhex32(l["cid"].as_str().unwrap()).unwrap(),
                            identity_tdh: int(&l["identityTDH"]) as u64,
                            wallet_tdh: int(&l["walletTDH"]) as u64,
                            wallet_count: int(&l["walletCount"]) as u8,
                        })
                        .collect();
                    leaves.sort_by_key(|l| l.wallet);
                    let d = lists.insert_lists(n, Lists { leaves, ..Lists::default() }).unwrap();
                    tdh_day = Some((n, d.tdh_day()));
                }
            }
            "activation" => {
                let v = st["ruleVersion"].as_u64().unwrap() as u32;
                assert_eq!(v, version + 1, "{at}: one rule version on");
                version = v;
                put(&mut s, &st["setRecords"]);
            }
            "time" => {}
            "call" => {
                let r8 = &rules.as_ref().expect("a transaction before the call")[2];
                let n = typed::get::<Meta, _>(&s, &keys::meta()).unwrap().tdh_cycle_current;
                match &st["result"] {
                    // handles.seasoned_wallets on the day applied, for the
                    // identity the step's records bind.
                    Json::Array(theirs) => {
                        let p = unhex32(st["records"][0]["value"]["principalId"].as_str().unwrap()).unwrap();
                        let ours: Vec<String> =
                            chain_exec::ratings::cap::seasoned_wallets(&s, &p, n, r8.handle_season_days)
                                .unwrap()
                                .iter()
                                .map(|w| format!("0x{}", log::hex32(w)))
                                .collect();
                        let theirs: Vec<String> = theirs.iter().map(|w| w.as_str().unwrap().to_string()).collect();
                        if ours != theirs {
                            findings.push(format!("{at}: seasoned wallets {ours:?}, the log's {theirs:?}"));
                        }
                    }
                    // handles.seasoned_cap on the day applied, for the
                    // identity the next transaction claims for, through a
                    // view with the day's TdhDay.
                    theirs => {
                        let next = steps[i + 1..].iter().find(|x| x["kind"] == "transaction").unwrap();
                        let a = chain_tx::envelope::admit(&hex(&next["signedTx"]), r8).unwrap();
                        let mut view = Overlay::new(&s);
                        if let Some((n, d)) = &tdh_day {
                            typed::put(&mut view, &keys::tdh_day(*n), d).unwrap();
                        }
                        let p = a.tx.header.principal;
                        let ours = chain_exec::handlers::handle::seasoned_cap(&view, r8, &lists, &p).unwrap();
                        if ours != int(theirs) {
                            findings.push(format!("{at}: seasoned cap {ours}, the log's {theirs}"));
                        }
                    }
                }
            }
            "transaction" => {
                let raw = hex(&st["signedTx"]);
                if rules.is_none() {
                    let net: B32 = raw[4..36].try_into().unwrap();
                    let r6 = log::rule_version_6(net, file_hash);
                    let r7 = log::row_7_over(&r6);
                    let r8 = r7.clone().with_handles_over_row_7();
                    for (k, v) in chain_tx::handles::ENTRY {
                        let name = chain_tx::params::key_name_type(k).unwrap().0;
                        assert_eq!(int(&m["rules8Entry"][name.as_str()]), v, "rules8Entry's {name}");
                    }
                    rules = Some([r6, r7, r8]);
                }
                let r = &rules.as_ref().unwrap()[(version - 6) as usize];
                assert_eq!(u64::from(r.version), st["ruleVersion"].as_u64().unwrap(), "{at}: the rule set");
                let block = Block { height: int(&st["height"]) as u64, time_ms: int(&st["atMs"]) as u64 };
                // Execution's view: the state and the day's TdhDay.
                let mut view = Overlay::new(&s);
                if let Some((n, d)) = &tdh_day {
                    typed::put(&mut view, &keys::tdh_day(*n), d).unwrap();
                }
                let fee_rules = log::rules_fees(r);
                let base_fees = chain_exec::fees::base_fees_of(&view, &fee_rules).unwrap();
                let fees = BlockFees { fee_rules: &fee_rules, base_fees, ru_so_far: 0, proposer: (ZERO32, ZERO32) };
                let want = (code(&st["code"]), int(&st["detail"]) as u32);
                let mut admitted = None;
                let mut executed = None;
                let mut terms = None;
                let got = match tx::admit_signed_at(&view, &raw, r, &block, &Native) {
                    Err(Fail::Rule(rj)) => (rj.code, rj.detail),
                    Err(Fail::Stop(e)) => panic!("{at}: stopped at admission: {e:?}"),
                    Ok((a, signers)) => {
                        let step = FeeStep::new(&fees, signers.fee_allowance, r);
                        let params = Params::new(r.clone());
                        let env = Env { block, params: &params, tdh: &lists, entry_ordinal: &EntryOrdinal::new() };
                        let out = tx::execute_charged(&view, &env, &a, &signers.cosigners, &step).unwrap();
                        terms = step.terms();
                        admitted = Some(a);
                        match out {
                            TxOutcome::Inadmissible(rj) => (rj.code, rj.detail),
                            TxOutcome::Executed(e) => {
                                let cd = (e.code, e.detail);
                                executed = Some(e);
                                cd
                            }
                        }
                    }
                };
                if got != want {
                    findings.push(format!("{at}: code and detail {got:?}, the log's {want:?}"));
                }
                let stage = if executed.is_some() { "handler" } else { "steps 1 to 8" };
                if st["stage"].as_str() != Some(stage) {
                    findings.push(format!("{at}: stage {stage}, the log's {}", st["stage"]));
                }
                // The fee part's faults: the log has none.
                if let Some(t) = &terms {
                    let faults: Vec<(String, u16, u32)> =
                        t.coverage_faults(None).iter().map(|(n, f)| (n.to_string(), f.code, f.detail)).collect();
                    let theirs = st["step9Faults"].as_array().map_or(0, |f| f.len());
                    if faults.len() != theirs {
                        findings.push(format!("{at}: fee faults {faults:?}, the log's {}", st["step9Faults"]));
                    }
                }
                if let (Some(a), Some(id)) = (&admitted, st["txId"].as_str()) {
                    if format!("0x{}", log::hex32(&a.tx_id)) != id {
                        findings.push(format!("{at}: txId"));
                    }
                }
                match (&executed, st.get("fee")) {
                    (Some(e), Some(f)) => {
                        let terms = terms.unwrap();
                        let c = e.fee.unwrap();
                        let kind = match terms.payer() {
                            Payer::Principal => "principal",
                            Payer::Address | Payer::AddressAccount => "address",
                            other => panic!("{at}: a payer this log doesn't have: {other:?}"),
                        };
                        let ours = (kind, terms.reserve(), c.charge, c.refund);
                        let theirs =
                            (f["payer"].as_str().unwrap(), int(&f["reserve"]), int(&f["charge"]), int(&f["refund"]));
                        if ours != theirs {
                            findings.push(format!("{at}: fee {ours:?}, the log's {theirs:?}"));
                        }
                        let work = (e.op_work, e.envelope_bytes, e.handler_bytes, e.ru_used);
                        let theirs = (
                            int(&st["opWork"]) as u64,
                            int(&st["envelopeStateBytes"]) as u64,
                            int(&st["stateBytes"]) as u64,
                            int(&st["ruUsed"]) as u64,
                        );
                        if work != theirs {
                            findings.push(format!(
                                "{at}: (opWork, envelope bytes, state bytes, ruUsed) {work:?}, the log's {theirs:?}"
                            ));
                        }
                    }
                    (None, None) => {}
                    (e, f) => {
                        findings.push(format!("{at}: charged {}, the log's fee line {}", e.is_some(), f.is_some()))
                    }
                }
                // The records it changed: our writes that change a value,
                // against the log's.
                let mut ours = BTreeMap::new();
                if let Some(e) = &executed {
                    for (k, v) in &e.diff {
                        if s.get(k).unwrap() != *v {
                            ours.insert(k.clone(), v.clone());
                        }
                    }
                }
                let theirs: BTreeMap<Vec<u8>, Option<Vec<u8>>> = st["changed"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|c| (hex(&c["stateKey"]), c["valueBytes"].as_str().map(|x| unhex(x).unwrap())))
                    .collect();
                for k in ours.keys().chain(theirs.keys()).collect::<BTreeSet<_>>() {
                    if ours.get(k) != theirs.get(k) {
                        let show = |v: Option<&Option<Vec<u8>>>| v.map(|v| v.as_ref().map(|b| log::hex32(b)));
                        findings.push(format!(
                            "{at}: record 0x{}: ours {:?}, the log's {:?}",
                            log::hex32(k),
                            show(ours.get(k)),
                            show(theirs.get(k))
                        ));
                    }
                }
                drop(view);
                if let Some(e) = executed {
                    s.apply(&e.diff).unwrap();
                }
                replayed += 1;
            }
            other => panic!("{at}: a step kind this replay can't read: {other}"),
        }
        if let Some(root) = st["appStateRoot"].as_str() {
            if root_of(&s) != root || u128::from(s.len().0) != int(&st["n"]) {
                findings.push(format!("{at}: app state root and record count ({})", s.len().0));
            }
        }
        // The records the step names, by family, key and value; a null
        // value is a record absent.
        for rec in st["records"].as_array().into_iter().flatten() {
            let (k, v) = log::record(rec);
            let have = s.get(&k).unwrap();
            if have != v {
                findings.push(format!(
                    "{at}: {} 0x{}: ours {:?}",
                    rec["family"],
                    log::hex32(&k),
                    have.map(|b| log::hex32(&b))
                ));
            }
        }
    }
    if replayed != 25 {
        findings.push(format!("{replayed} transactions replayed, the log's 25"));
    }
    if root_of(&s) != m["finalAppStateRoot"].as_str().unwrap() || u128::from(s.len().0) != int(&m["finalN"]) {
        findings.push("the final app state root and record count".into());
    }
    assert!(
        findings.is_empty(),
        "{} disagreements with P61's rv8 handles log:\n{}",
        findings.len(),
        findings.join("\n")
    );
}

/// The replay's helpers, as rv7_money.rs has them.
mod log {
    use chain_exec::fees::FeeRules;
    use chain_state::records::{self, encode_key, encode_value};
    use chain_tx::hash::{unhex, B32};
    use chain_tx::rules::Rules;
    use chain_tx::schema::{Ty, Value};
    use serde_json::Value as Json;

    pub fn hex32(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Rule version 6's rule set as a schedule puts it in force on
    /// `network`, row 6's entry carrying importFileHash `file_hash`: entry
    /// 0 and each row's entry after it a day apart (rv7_money.rs's).
    pub fn rule_version_6(network: B32, file_hash: B32) -> Rules {
        use chain_tx::schedule::{rule_entry, rule_entry_with_import, Entry, Schedule};
        let v1 = Rules::v1(network);
        let n0 = v1.issuance_start_day;
        let mut es = vec![Entry::new(1, v1.params(), 0, u64::from(n0) * chain_tx::rules::DAY_MS)];
        for v in 2..=6 {
            let before = Schedule::new(es.clone(), network);
            let day = Some(n0 + v - 1);
            let e = match v {
                6 => rule_entry_with_import(&before, v, day, file_hash),
                _ => rule_entry(&before, v, day),
            };
            es.push(e.unwrap());
        }
        let sched = Schedule::new(es, network);
        assert_eq!(sched.check(), Vec::<String>::new());
        let r = sched.rules(5).unwrap().clone();
        assert_eq!(r.version, 6);
        r
    }

    /// Rule version 7 over `r6`: row 7's definition and its entry's params
    /// (`waves::entry_params`), rule version 6's other values kept.
    pub fn row_7_over(r6: &Rules) -> Rules {
        let mut r = Rules { version: 7, ..r6.clone() };
        r.define(chain_tx::versions::definition(7).unwrap());
        r.apply_params(&chain_tx::waves::entry_params([0; 32])).unwrap();
        r
    }

    /// The fee resources of `rules`, as the fee step reads them (6.2).
    pub fn rules_fees(rules: &Rules) -> FeeRules {
        let resources = rules
            .fee_resources
            .iter()
            .map(|(id, r)| {
                let res = chain_econ::fees::FeeResource {
                    kind: r.kind,
                    section_id: r.section_id,
                    target_per_slot: r.target_per_slot,
                    max_per_block: r.max_per_block,
                    min_base_fee: r.min_base_fee,
                    change_denominator: r.change_denominator,
                };
                (*id, res)
            })
            .collect();
        FeeRules::new(resources).unwrap()
    }

    /// A log record `{family, key, value}` as its state key and value
    /// bytes, `None` for a null value.
    pub fn record(r: &Json) -> (Vec<u8>, Option<Vec<u8>>) {
        let name = r["family"].as_str().unwrap();
        let d = records::families().iter().find(|d| d.name == name).unwrap_or_else(|| panic!("family {name}"));
        let k = encode_key(d.id, fields(d.key_fields(), &r["key"])).unwrap();
        let v = match &r["value"] {
            Json::Null => None,
            v => Some(encode_value(d.id, fields(d.value_fields(), v)).unwrap()),
        };
        (k, v)
    }

    fn s(v: &Json) -> &str {
        v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
    }

    fn uint(v: &Json) -> u128 {
        v.as_u64().map(u128::from).unwrap_or_else(|| s(v).parse().unwrap())
    }

    /// A JSON field as a CE value of type `t` (chain-state's spec_section4).
    fn to_value(t: &Ty, j: &Json) -> Value {
        match t {
            Ty::Uint(_) => Value::Uint(uint(j)),
            Ty::Int(_) => Value::Int(j.as_i64().map(i128::from).unwrap_or_else(|| s(j).parse().unwrap())),
            Ty::Bool => Value::Bool(j.as_bool().unwrap()),
            Ty::Address | Ty::BytesN(_) | Ty::Bytes(_) => Value::Bytes(unhex(s(j)).unwrap()),
            Ty::Str(_) => Value::Str(s(j).to_string()),
            Ty::List(t, _) | Ty::Set(t, _) => {
                Value::List(j.as_array().unwrap().iter().map(|x| to_value(t, x)).collect())
            }
            Ty::Opt(t) => {
                if j.is_null() {
                    records::registry().zero(t)
                } else {
                    to_value(t, j)
                }
            }
            Ty::Struct(name) => Value::Struct(fields(records::registry().fields(name).unwrap(), j)),
        }
    }

    fn fields(f: &[(&'static str, Ty)], j: &Json) -> Vec<Value> {
        f.iter().map(|(name, t)| to_value(t, &j[*name])).collect()
    }
}

/// Use the schedule inside this release, including value changes since Rule 8.
fn handles_at_rule_19() -> Rules {
    use chain_tx::ids::NETWORK_ID_CHAIN_1;
    use chain_tx::schedule::{decode_schedule_file, node_schedule};

    let file = include_bytes!("../../chain-node/release/schedule.bin");
    let entries = decode_schedule_file(file).unwrap();
    let schedule = node_schedule(&entries, &[], &entries[0], NETWORK_ID_CHAIN_1).unwrap();
    let rules = schedule.rules_at(110_880).unwrap();
    assert_eq!(rules.version, 19);
    assert!(rules.handle_limits() && rules.identity_extras);
    rules.clone()
}

#[test]
fn rule_19_reads_tdh_today_and_the_age_of_each_wallet_link() {
    use chain_exec::handlers::handle::{claim_limits, seasoned_cap};

    let rules = handles_at_rule_19();
    assert_eq!((rules.handle_min_tdh, rules.handle_season_days), (1_000, 30));

    // The first link came from the import. The second joined later.
    // Each case supplies only the current day's TDH.
    for (age, first, second, eligible, passes) in [
        (10, 999, 50_000, 999, false),
        (10, 1_000, 50_000, 1_000, true),
        (29, 0, 1_000, 0, false),
        (30, 0, 999, 999, false),
        (30, 0, 1_000, 1_000, true),
        (40, 0, 1_000, 1_000, true),
    ] {
        let (s, lists) = world("", Some((8, N - age)), first, second);
        assert_eq!(seasoned_cap(&s, &rules, &lists, &P).unwrap(), eligible);
        let verdict = claim_limits(&s, &rules, &lists, &P, "alice", T0, &mut |_| Ok(()));
        if passes {
            assert_eq!(verdict, Ok(()));
        } else {
            assert_eq!(verdict, Err(Fail::field(codes::HANDLE_TDH_LOW, 0)));
        }
    }
}

#[test]
fn rule_19_checks_the_wait_between_claims_and_the_reservation_on_a_released_name() {
    use chain_exec::handlers::handle::{claim_checks_at, claim_limits, short_name_held};
    use chain_exec::typed::{Handle, HandleTakeBack};

    let rules = handles_at_rule_19();
    assert_eq!(rules.handle_claim_wait_ms, 30 * DAY_MS);
    assert_eq!(rules.handle_cooldown_ms, 30 * DAY_MS);
    assert!(short_name_held(&rules, "abcd"));
    assert!(!short_name_held(&rules, "alice"));

    let (mut s, lists) = world("alice", None, 1_000, 0);
    typed::put(&mut s, &keys::handle_claim_at(&P), &HandleClaimAt { last_claim_ms: T0 }).unwrap();
    let until = T0 + 30 * DAY_MS;
    let check = |now| claim_limits(&s, &rules, &lists, &P, "alice2", now, &mut |_| Ok(()));
    assert_eq!(check(until - 1), Err(Fail::field(codes::HANDLE_CLAIM_WAIT, 0)));
    assert_eq!(check(until), Ok(()));

    let held = Handle { principal_id: P, status: Handle::RESERVED, since: T0, reserved_until: until };
    typed::put(&mut s, &keys::handle("alice1"), &held).unwrap();
    typed::put(&mut s, &keys::handle_take_back(&P), &HandleTakeBack { handle: "alice1".into() }).unwrap();
    let op = HandleClaim { handle: "alice1".into(), expected_current: "alice".into() };
    let taking_back = |now| claim_checks_at(&s, &rules, &P, &op, now).unwrap().1;
    assert!(taking_back(until - 1));
    assert!(!taking_back(until));
}
