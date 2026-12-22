//! A shared account in direct mode (CHAIN-SPEC 1.9), from the signed bytes
//! on: chain-tx's admission (steps 1-8, the co-signers recovered and held
//! to the policy), then step 9 and the handler here.
//!
//! - The vectors' T6: a 2-of-3 BALANCE_TRANSFER from shared account S,
//!   signed by A with B co-signing, run against S's policy (the vectors'
//!   2-of-3), its credit pending at D's address that never signed.
//! - Transactions signed here with chain-tx's test wallets, which are the
//!   vectors' (the secret of wallet X is `keccak256("P61 multisig wallet
//!   X")`): too few signers, a signer not a member, a NONCE_SKIP of the
//!   account's namespace, and an operation a shared account never signs.
//!
//! Each run is checked on full state and again on the witness of what it
//! touched.

mod common;

use std::collections::BTreeSet;

use chain_exec::fees;
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AccountPolicy, AddressBinding, Balance, Principal};
use chain_exec::{policy, tx, Block, Env, ExecError, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::state::{Diff, StateView};
use chain_state::{records, Recorder, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, unhex, unhex32, B32, ZERO32};
use chain_tx::header::{TxHeader, ROLE_COSIGNER};
use chain_tx::ids;
use chain_tx::ops::{BalanceTransfer, NonceSkip, Op, PayoutRecipient, PayoutSet, ProfileReplace};
use chain_tx::rules::Rules;
use chain_tx::schema::{registry, Reader, Ty};
use chain_tx::shared::Policy;
use chain_tx::sig::Native;
use chain_tx::testing::{SessionKey as SessionKeySigner, Wallet};
use serde_json::Value as Json;

const ONE: u128 = 1_000_000_000_000_000_000;

fn shared() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    v["1"].clone()
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn wallet(x: &str) -> Wallet {
    Wallet::from_seed(format!("P61 multisig wallet {x}").as_bytes())
}

struct World {
    s: State,
    sa: B32,
    network: B32,
    time: u64,
}

/// Shared account S with the vectors' policy over A, B and C, each
/// proven, and 5 $fake6529.
fn world() -> World {
    let v = shared();
    let sh = &v["shared"];
    let sa = b32(&sh["sharedAccount"]);
    for x in ["A", "B", "C", "D"] {
        assert_eq!(address_word(&wallet(x).address()), address_word(&bytes(&sh["wallets"][x]).try_into().unwrap()));
    }
    let ce = bytes(&sh["policy"]["ce"]);
    let pol = Policy::from_value(&registry().decode(&Ty::Struct("Policy"), &mut Reader::new(&ce)).unwrap()).unwrap();
    let mut s = State::new();
    typed::put(&mut s, &keys::principal(&sa), &Principal { kind: 2, status: 1, ..Principal::default() }).unwrap();
    policy::put(&mut s, &sa, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    for x in ["A", "B", "C"] {
        records::write(&mut s, &keys::receivable(&wallet(x).address()), vec![]).unwrap();
    }
    let bk = keys::balance(HolderKind::Principal, &sa, &ids::asset_fake6529());
    typed::put(&mut s, &bk, &Balance { amount: 5 * ONE }).unwrap();
    // T6's window: notBefore plus a minute.
    let t6 = tx_of(&bytes(&sh["T6"]["signedTx"]));
    let network = t6.network_id;
    World { s, sa, network, time: t6.header.not_before + 60_000 }
}

/// A state of `records`, as the vectors list them.
fn load_records(records: &Json) -> State {
    let mut s = State::new();
    for r in records.as_array().unwrap() {
        use chain_state::state::StateWrite;
        s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
    }
    s
}

fn tx_of(raw: &[u8]) -> SignedTx {
    SignedTx::decode(raw).unwrap()
}

/// A stub of section 6's fee step: every transaction's charge.
type Stub = Option<u128>;

/// Steps 1-10 on `view`: the outcome, or the step-1-to-8 refusal. With a
/// `stub`, through the fee step's seam.
fn run(view: &dyn StateView, w: &World, raw: &[u8], stub: Stub) -> Result<(TxOutcome, Diff), ExecError> {
    let block = Block { height: 2, time_ms: w.time };
    let rules = Rules::with_later_ops(w.network);
    let (a, signers) = match tx::admit_signed_at(view, raw, &rules, &block, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(r)) => return Ok((TxOutcome::Inadmissible(r), Diff::new())),
        Err(Fail::Stop(e)) => return Err(e),
    };
    let params = Params::new(chain_tx::rules::Rules::with_later_ops(w.network));
    let env = Env { block, params: &params, tdh: &HeldLists::new(), entry_ordinal: &chain_exec::EntryOrdinal::new() };
    let out = match stub {
        None => tx::execute_signed(view, &env, &a, &signers.cosigners)?,
        Some(charge) => execute_stub(view, &env, &a, &signers.cosigners, signers.fee_allowance, charge, &rules)?,
    };
    let diff = match &out {
        TxOutcome::Executed(e) => e.diff.clone(),
        TxOutcome::Inadmissible(_) => Diff::new(),
    };
    Ok((out, diff))
}

/// A transaction under the model's flat charge in place of section 6's
/// (the vectors' `charge`, from before section 6): steps 9 and 10 with no
/// fee step, then 1.9's daily allowance, the last part of step 9 these
/// cases reach, and the charge to FeeSpend.
fn execute_stub(
    view: &dyn chain_state::state::StateView,
    env: &Env<'_>,
    a: &chain_tx::envelope::Admitted,
    cosigners: &[[u8; 20]],
    counts: bool,
    charge: u128,
    rules: &Rules,
) -> Result<TxOutcome, chain_exec::ExecError> {
    let out = tx::execute_signed(view, env, a, cosigners)?;
    let TxOutcome::Executed(e) = out else { return Ok(out) };
    let p = a.tx.header.principal;
    match chain_exec::fees::check(view, &p, counts, rules, env.block.time_ms) {
        Ok(()) => {}
        Err(Fail::Rule(r)) => return Ok(TxOutcome::Inadmissible(r)),
        Err(Fail::Stop(err)) => return Err(err),
    }
    let mut o = chain_state::Overlay::new(view);
    o.absorb(e.diff);
    chain_exec::fees::spend(&mut o, &p, counts, charge, env.block.time_ms)?;
    Ok(TxOutcome::Executed(chain_exec::Executed { diff: o.into_diff(), ..e }))
}

/// `run` on full state through a recorder, then on its witness; both must
/// agree. Without one record it read, it must stop the block
/// (`common::leave_one_out`). Applies the writes.
fn run_both(w: &mut World, raw: &[u8]) -> TxOutcome {
    run_both_charged(w, raw, None)
}

/// `run_both` with a stub of the fee step.
fn run_both_charged(w: &mut World, raw: &[u8], stub: Stub) -> TxOutcome {
    let rec = Recorder::new(&w.s);
    let (out, diff) = run(&rec, w, raw, stub).unwrap();
    let read = rec.keys();
    let mut touched: BTreeSet<Vec<u8>> = read.clone();
    touched.extend(diff.keys().cloned());
    let (app, reg) = w.s.roots();
    let wit = State::decode_witness(&w.s.witness(&touched).encode_witness(), &app, &reg).unwrap();
    let did = (out.clone(), diff.clone());
    assert_eq!(run(&wit, w, raw, stub).unwrap(), did);
    let step = format!("0x{:04X}", tx_of(raw).op_type);
    common::leave_one_out(&w.s, &read, &touched, &did, &step, |wit| run(wit, w, raw, stub).ok());
    w.s.apply(&diff).unwrap();
    out
}

/// A transaction for S signed by `role0` with `cosigners`, in ascending
/// address order as step 5 asks.
fn signed(w: &World, op: Op, nonce: u64, role0: &str, cosigners: &[&str]) -> Vec<u8> {
    signed_for(w, w.sa, op, nonce, role0, cosigners)
}

/// A transaction for `principal` signed as `signed` signs one.
fn signed_for(w: &World, principal: B32, op: Op, nonce: u64, role0: &str, cosigners: &[&str]) -> Vec<u8> {
    let r0 = wallet(role0);
    let h = TxHeader {
        rule_version: 1,
        principal,
        key_type: 1,
        key_id: r0.key_id(),
        nonce,
        not_before: w.time - 60_000,
        expires_at: w.time + 60_000,
        fee_mode: 3,
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: w.network,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    let mut co: Vec<Wallet> = cosigners.iter().map(|x| wallet(x)).collect();
    co.sort_by_key(|x| x.address());
    tx.signatures = vec![r0.entry(&id)];
    tx.signatures.extend(co.iter().map(|x| x.cosigner_entry(&id)));
    tx.encode().unwrap()
}

fn transfer(to: [u8; 20], amount: u128) -> Op {
    Op::BalanceTransfer(BalanceTransfer {
        asset_id: ids::asset_fake6529(),
        amount,
        recipient_kind: 2,
        recipient: address_word(&to),
        memo: ZERO32,
    })
}

fn executed(o: TxOutcome) -> chain_exec::Executed {
    match o {
        TxOutcome::Executed(e) => e,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_vectors_t6_runs_under_the_accounts_policy() {
    let v = shared();
    let mut w = world();
    let raw = bytes(&v["shared"]["T6"]["signedTx"]);
    let t6 = tx_of(&raw);
    assert_eq!(t6.tx_id().unwrap(), b32(&v["shared"]["T6"]["txId"]));
    assert_eq!(t6.signatures.iter().filter(|s| s.role == ROLE_COSIGNER).count(), 1);
    // T6 carries maxWork 100,000, below step 9's bound at draft A's prices
    // (two signatures at 90,000 RU): the same transfer, signed by the same
    // wallets with room.
    assert_eq!(t6.header.key_id, wallet("A").key_id());
    let op = Op::from_value(t6.op_type, &t6.body).unwrap();
    let raw = signed(&w, op, t6.header.nonce, "A", &["B"]);
    // Members are proven at SHARED_CREATE; were B's record gone, its
    // co-signature would prove it again (1.10: "in any role").
    records::remove(&mut w.s, &keys::receivable(&wallet("B").address())).unwrap();
    let before = w.s.copy_full();
    let e = executed(run_both(&mut w, &raw));
    assert!(records::exists(&w.s, &keys::receivable(&wallet("B").address())).unwrap());
    assert_eq!(e.code, 0);
    // 13,200 and 5,000 for the credit that pends, two signatures, and the
    // new state.
    // Step 9's read of S's AccountPolicy comes first (5.4).
    let new_bytes = chain_exec::work::new_state_bytes(&before, &e.diff).unwrap();
    let read = chain_exec::tx::policy_read_bytes(&before, &w.sa).unwrap().map_or(0, chain_exec::work::policy_read);
    assert!(read > 0);
    assert_eq!(e.ru_used, read + 13_200 + 5_000 + 2 * 90_000 + 50 * new_bytes);
    // The account's namespace is (S, 0, lane), whoever signed first.
    assert_eq!(chain_exec::nonce::expected(&w.s, &w.sa, &ZERO32, 0), Ok(1));
    assert!(!records::exists(&w.s, &keys::nonce(&w.sa, &wallet("A").key_id(), 0)).unwrap());
    let held = typed::get::<Balance, _>(&w.s, &keys::balance(HolderKind::Principal, &w.sa, &ids::asset_fake6529()));
    assert_eq!(held.unwrap().amount, 4 * ONE);
    // Run again: its nonce is used.
    assert_eq!(run_both(&mut w, &raw), TxOutcome::Inadmissible(Reject::header(codes::NONCE, 7)));
}

#[test]
fn step_9_holds_the_signers_to_the_policy() {
    let mut w = world();
    let d = wallet("D").address();
    // One signer of a 2-of-3: the minimal-set rule fails.
    let r = {
        let raw = signed(&w, transfer(d, ONE), 0, "A", &[]);
        run_both(&mut w, &raw)
    };
    assert!(matches!(r, TxOutcome::Inadmissible(Reject { code: codes::SIGNER_THRESHOLD, .. })), "{r:?}");
    // All three: C is not needed.
    let r = {
        let raw = signed(&w, transfer(d, ONE), 0, "A", &["B", "C"]);
        run_both(&mut w, &raw)
    };
    assert!(matches!(r, TxOutcome::Inadmissible(Reject { code: codes::SIGNER_THRESHOLD, .. })), "{r:?}");
    // D is no member.
    let r = {
        let raw = signed(&w, transfer(d, ONE), 0, "A", &["D"]);
        run_both(&mut w, &raw)
    };
    assert!(matches!(r, TxOutcome::Inadmissible(Reject { code: codes::KEY_NOT_BOUND, .. })), "{r:?}");
    // B signs first and A co-signs: one namespace, whoever signs first.
    let e = executed({
        let raw = signed(&w, transfer(d, ONE), 0, "B", &["A"]);
        run_both(&mut w, &raw)
    });
    assert_eq!(e.code, 0);
    assert!(records::exists(&w.s, &keys::receivable(&wallet("A").address())).unwrap());
    // A NONCE_SKIP of the account's namespace, keyId zero, under POLICY
    // (all three in the vectors' policy).
    let skip = Op::NonceSkip(NonceSkip { key_id: ZERO32, lane: 0, new_next: 5 });
    let e = executed({
        let raw = signed(&w, skip, 1, "A", &["B", "C"]);
        run_both(&mut w, &raw)
    });
    assert_eq!(e.code, 0);
    assert_eq!(chain_exec::nonce::expected(&w.s, &w.sa, &ZERO32, 0), Ok(5));
    // An operation a shared account never signs.
    let profile = Op::ProfileReplace(ProfileReplace {
        expected_version: 0,
        doc_cid: [&[1, 0x55, 0x12, 0x20][..], &[7; 32]].concat(),
    });
    let r = {
        let raw = signed(&w, profile, 5, "A", &[]);
        run_both(&mut w, &raw)
    };
    assert!(matches!(r, TxOutcome::Inadmissible(Reject { code: codes::KEY_NOT_BOUND, .. })), "{r:?}");
}

/// The vectors' identity P with wallets A, B and C bound and, when `with`,
/// its policy (`identityPolicy.records`): MONEY 2 of 3, POLICY all three.
fn identity_world(with: bool) -> (World, B32) {
    let v = shared();
    let ip = &v["shared"]["identityPolicy"];
    let mut w = world();
    let p = b32(&ip["identity"]);
    assert_eq!(p, chain_tx::hash::keccak256(b"P61 multisig principal P"));
    typed::put(&mut w.s, &keys::principal(&p), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
    // Bound as 5.7 binds, so IDENTITY_LEAVE can unbind one.
    for x in ["A", "B", "C"] {
        chain_exec::bindings::bind(
            &mut w.s,
            &p,
            &wallet(x).address(),
            AddressBinding::CLUSTER,
            ZERO32,
            0,
            1,
            &chain_tx::ids::asset_fake6529(),
        )
        .unwrap();
    }
    let bk = keys::balance(HolderKind::Principal, &p, &ids::asset_fake6529());
    typed::put(&mut w.s, &bk, &Balance { amount: 5 * ONE }).unwrap();
    if with {
        for r in ip["records"].as_array().unwrap() {
            use chain_state::state::StateWrite;
            w.s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
        }
        // The record is the vector's policy as this crate writes it.
        let rec = policy::record(&w.s, &p).unwrap().unwrap();
        let ce = bytes(&ip["policyCe"]);
        let pol =
            Policy::from_value(&registry().decode(&Ty::Struct("Policy"), &mut Reader::new(&ce)).unwrap()).unwrap();
        assert_eq!(rec, AccountPolicy { policy: pol, pending: None, seq: 0 });
    }
    (w, p)
}

#[test]
fn the_vectors_identity_policy_cases_from_admission_on() {
    let v = shared();
    let ip = &v["shared"]["identityPolicy"];
    let e = wallet("E").address();
    let cases = ip["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 15);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let (mut w, p) = identity_world(c.get("noPolicy").is_none());
        let want = u16::from_str_radix(c["expect"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let signers: Vec<String> = c["signers"].as_str().unwrap().chars().map(String::from).collect();
        let op_type = c["opType"].as_u64().unwrap() as u16;
        if op_type == 0x0903 {
            // A PENDING_CLAIM needs an item of its own to execute; step 9's
            // signer check is the case.
            let addrs: Vec<[u8; 20]> = signers.iter().map(|x| wallet(x).address()).collect();
            let pr = typed::get::<Principal, _>(&w.s, &keys::principal(&p)).unwrap();
            let h = TxHeader { principal: p, key_type: 1, key_id: address_word(&addrs[0]), ..TxHeader::default() };
            let claim = Op::PendingClaim(chain_tx::ops::PendingClaim { pending_ids: vec![[1; 32]] });
            let a = common::admitted(&h, &claim);
            let checked = chain_exec::signer::with_account(&w.s, &p, &pr, w.time, |account| {
                chain_tx::envelope::resolve(&a, &addrs[1..], account)
            });
            let got = match checked {
                Ok(_) => 0,
                Err(chain_exec::Fail::Rule(r)) => r.code,
                Err(chain_exec::Fail::Stop(e)) => panic!("{name}: {e}"),
            };
            assert_eq!(got, want, "{name}");
            continue;
        }
        let pol = policy::record(&w.s, &p).unwrap().map(|r| r.policy);
        let op = match c["opType"].as_u64().unwrap() {
            0x0901 => transfer(e, ONE),
            0x0902 => Op::PayoutSet(PayoutSet {
                validator_key_id: ZERO32,
                recipients: vec![PayoutRecipient { kind: 2, id: address_word(&e), bps: 10_000 }],
            }),
            0x0102 => Op::ProfileReplace(ProfileReplace {
                expected_version: 0,
                doc_cid: [&[1, 0x55, 0x12, 0x20][..], &[7; 32]].concat(),
            }),
            0x0105 => Op::PolicySet(pol.clone().unwrap()),
            // The signer's own namespace, skipped past the transaction's
            // nonce.
            0x0201 => Op::NonceSkip(NonceSkip { key_id: wallet("A").key_id(), lane: 0, new_next: 5 }),
            // A grant of P's to revoke.
            0x0303 => {
                let g = [0x6a; 32];
                let cap = typed::Capability {
                    version: 1,
                    grantor: p,
                    grantee_kind: 1,
                    grantee: [0x5a; 32],
                    status: typed::Capability::ACTIVE,
                    expires_at: u64::MAX,
                    ..typed::Capability::default()
                };
                typed::put(&mut w.s, &keys::capability(&g), &cap).unwrap();
                Op::CapabilityRevoke(chain_tx::ops::CapabilityRevoke {
                    grant_id: g,
                    expected_version: 1,
                    p2p_seq_cutoff: 0,
                })
            }
            other => panic!("{name}: opType 0x{other:04X}"),
        };
        let co: Vec<&str> = signers[1..].iter().map(String::as_str).collect();
        let raw = signed_for(&w, p, op, 0, &signers[0], &co);
        let out = run_both(&mut w, &raw);
        match out {
            TxOutcome::Executed(x) => assert_eq!((want, x.code), (0, 0), "{name}"),
            TxOutcome::Inadmissible(r) => assert_eq!(r.code, want, "{name}"),
        }
    }
    // A member not bound to the identity: the handler's 0x220E, at D's
    // position, signed by all three as the POLICY rule asks.
    let (mut w, p) = identity_world(true);
    // The vector's policy over A, B and D.
    let mut bad = policy::record(&w.s, &p).unwrap().unwrap().policy;
    bad.members[2].id = address_word(&wallet("D").address());
    let named = &ip["memberNotBound"]["policy"]["members"];
    for (i, m) in bad.members.iter().enumerate() {
        assert_eq!(named[i]["id"].as_str().unwrap(), chain_tx::hash::hex(&m.id));
    }
    assert_eq!(ip["memberNotBound"]["expect"], "0x220E");
    let raw = signed_for(&w, p, Op::PolicySet(bad), 0, "A", &["B", "C"]);
    let x = executed(run_both(&mut w, &raw));
    assert_eq!((x.code, x.detail), (codes::MEMBER_NOT_BOUND, Reject::field(0, 2, 3).detail));
}

#[test]
fn an_identitys_co_signers_reach_its_policy() {
    // MONEY 2 of 3 over A, B and C: A with B co-signing pays; once B's
    // binding is gone, B signs for the identity no more.
    let (mut w, p) = identity_world(true);
    let e = wallet("E").address();
    let x = executed({
        let raw = signed_for(&w, p, transfer(e, ONE), 0, "A", &["B"]);
        run_both(&mut w, &raw)
    });
    assert_eq!(x.code, 0);
    assert_eq!(chain_exec::nonce::expected(&w.s, &p, &wallet("A").key_id(), 0), Ok(1));
    records::remove(&mut w.s, &keys::address_binding(&wallet("B").address())).unwrap();
    let r = {
        let raw = signed_for(&w, p, transfer(e, ONE), 1, "A", &["B"]);
        run_both(&mut w, &raw)
    };
    assert!(matches!(r, TxOutcome::Inadmissible(Reject { code: codes::KEY_NOT_BOUND, .. })), "{r:?}");
    let x = executed({
        let raw = signed_for(&w, p, transfer(e, ONE), 1, "A", &["C"]);
        run_both(&mut w, &raw)
    });
    assert_eq!(x.code, 0);
}

#[test]
fn a_due_change_is_written_only_by_a_successful_policy_write() {
    // Ruling (spec lane, 2026-11-09): a weakening that has come due is the
    // policy in force for every reader, and only a successful POLICY_SET,
    // RECOVERY_START or POLICY_CANCEL of kind 1 or 2 writes it.
    let mut w = world();
    let rec = policy::record(&w.s, &w.sa).unwrap().unwrap();
    let pol = rec.policy.clone();
    let waiting =
        typed::PendingPolicy { kind: typed::PendingPolicy::WEAKENING, policy: pol.clone(), applies_at_ms: w.time - 1 };
    policy::put(&mut w.s, &w.sa, &AccountPolicy { pending: Some(waiting), ..rec }).unwrap();
    let before = policy::record(&w.s, &w.sa).unwrap().unwrap();
    // A transfer reads it and writes nothing to the record.
    let d = wallet("D").address();
    let x = executed({
        let raw = signed(&w, transfer(d, ONE), 0, "A", &["B"]);
        run_both(&mut w, &raw)
    });
    assert_eq!(x.code, 0);
    assert_eq!(policy::record(&w.s, &w.sa).unwrap().unwrap(), before);
    // A POLICY_SET that fails (D, a new member, is not proven) leaves it.
    let mut stray = pol.clone();
    stray.members[2].id = address_word(&d);
    let x = executed({
        let raw = signed(&w, Op::PolicySet(stray), 1, "A", &["B", "C"]);
        run_both(&mut w, &raw)
    });
    assert_eq!(x.code, codes::MEMBER_UNPROVEN);
    assert_eq!(policy::record(&w.s, &w.sa).unwrap().unwrap(), before);
    // One that succeeds moves it into force first: seq 1, then its own.
    let x = executed({
        let raw = signed(&w, Op::PolicySet(pol), 2, "A", &["B", "C"]);
        run_both(&mut w, &raw)
    });
    assert_eq!(x.code, 0);
    let after = policy::record(&w.s, &w.sa).unwrap().unwrap();
    assert_eq!((after.pending, after.seq), (None, 2));
}

/// A transaction for `principal` as `signed_for` signs one, with a tip.
fn signed_tip(w: &World, principal: B32, op: Op, nonce: u64, role0: &str, cosigners: &[&str], tip: u128) -> Vec<u8> {
    let mut tx = SignedTx::decode(&signed_for(w, principal, op, nonce, role0, cosigners)).unwrap();
    tx.header.tip_per_ru = tip;
    tx.header.max_fee = 1_000_000 * ONE;
    let id = tx.tx_id().unwrap();
    let r0 = wallet(role0);
    let mut co: Vec<Wallet> = cosigners.iter().map(|x| wallet(x)).collect();
    co.sort_by_key(|x| x.address());
    tx.signatures = vec![r0.entry(&id)];
    tx.signatures.extend(co.iter().map(|x| x.cosigner_entry(&id)));
    tx.encode().unwrap()
}

/// A transaction for `principal` signed by session key `key` under `grant`.
fn signed_by_key(w: &World, principal: B32, op: Op, nonce: u64, key: &SessionKeySigner, grant: B32) -> Vec<u8> {
    let h = TxHeader {
        rule_version: 1,
        principal,
        key_type: 2,
        key_id: key.key_id(),
        auth_ref: grant,
        nonce,
        not_before: w.time - 60_000,
        expires_at: w.time + 60_000,
        fee_mode: 3,
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: w.network,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![key.entry(&id)];
    tx.encode().unwrap()
}

/// What a fee step shows: whether chain-tx counted it, the day's spent and
/// the record.
fn fee_shown(w: &World, p: &B32, counted: bool) -> Json {
    let k = keys::fee_spend(p);
    let record = if records::exists(&w.s, &k).unwrap() {
        let r = typed::get::<typed::FeeSpend, _>(&w.s, &k).unwrap();
        serde_json::json!({"day": r.day, "spent": r.spent as u64})
    } else {
        Json::Null
    };
    let spent = fees::spent_today(&w.s, p, w.time).unwrap() as u64;
    serde_json::json!({"counted": counted, "spentToday": spent, "record": record})
}

/// Whether chain-tx counts a transaction against its allowance.
fn counted(w: &World, raw: &[u8]) -> bool {
    let block = Block { height: 2, time_ms: w.time };
    tx::admit_signed_at(&w.s, raw, &Rules::with_later_ops(w.network), &block, &Native).unwrap().1.fee_allowance
}

/// A log entry, checked against the step it should be.
fn log_at<'a>(log: &'a [Json], i: usize, name: &str) -> &'a Json {
    let e = &log[i];
    assert!(e["step"].as_str().unwrap().starts_with(name), "{i}: {}", e["step"]);
    e
}

/// P's session key from `seed`, ACTIVE under grant `grant` for
/// PROFILE_REPLACE and RATING_SET, and an ACTIVE target for its ratings.
fn session_key(w: &mut World, p: B32, seed: &[u8], grant: B32) -> SessionKeySigner {
    let key = SessionKeySigner::from_secret(chain_tx::hash::keccak256(seed));
    let cap = typed::Capability {
        version: 1,
        grantor: p,
        grantee_kind: 1,
        grantee: key.key_id(),
        ops: vec![0x0102, 0x0701],
        budgets: vec![typed::GrantBudget { kind: 1, asset_id: ZERO32, limit: 100, spent: 0 }],
        expires_at: w.time + 90 * 86_400_000,
        accept_mode: 1,
        status: typed::Capability::ACTIVE,
        ..typed::Capability::default()
    };
    typed::put(&mut w.s, &keys::capability(&grant), &cap).unwrap();
    let sk = typed::SessionKey {
        key_type: 2,
        public_key: key.public_key().to_vec(),
        grant_id: grant,
        status: typed::SessionKey::ACTIVE,
        ..typed::SessionKey::default()
    };
    typed::put(&mut w.s, &keys::session_key(&p, &key.key_id()), &sk).unwrap();
    let pk = keys::principal(&p);
    let pr = typed::get::<Principal, _>(&w.s, &pk).unwrap();
    typed::put(&mut w.s, &pk, &Principal { session_keys: 1, grants: 1, ..pr }).unwrap();
    let target = keys::principal(&RATED);
    typed::put(&mut w.s, &target, &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
    key
}

/// The target of `rate_zero`.
const RATED: B32 = [0x7a; 32];

/// A NIC rating of 0: it writes nothing and needs no TDH, so a session
/// key's transaction passes and is charged.
fn rate_zero() -> Op {
    Op::RatingSet(chain_tx::ops::RatingSet {
        matter: 2,
        target_kind: 1,
        target: RATED,
        category: ZERO32,
        category_name: String::new(),
        value: 0,
        prior_version: 0,
    })
}

fn profile(version: u32) -> Op {
    Op::ProfileReplace(ProfileReplace {
        expected_version: version,
        doc_cid: [&[1, 0x55, 0x12, 0x20][..], &[version as u8; 32]].concat(),
    })
}

#[test]
fn the_fee_allowance_through_the_fee_steps_seam() {
    // CHAIN-SPEC 1.9's daily fee allowance and the vectors'
    // feeAllowance log, with a stub of section 6's fee step charging each
    // step's `charge`: a counted transaction is admitted while the day's
    // spent is below policyFeePerDay (10), whatever it may cost.
    let v = shared();
    let fa = &v["shared"]["identityPolicy"]["feeAllowance"];
    assert_eq!(fa["policyFeePerDay"].as_u64(), Some(10_000_000_000_000_000_000));
    let log = fa["log"].as_array().unwrap();
    assert_eq!(log.len(), 16, "the initial records and 15 steps");
    let (mut w, p) = identity_world(true);
    w.time = log[1]["timeMs"].as_u64().unwrap();
    let grant = chain_tx::hash::keccak256(b"P61 the fee allowance's grant");
    let key = session_key(&mut w, p, b"P61 the fee allowance's session key", grant);
    let charge = |e: &Json| Some(u128::from(e["charge"].as_u64().unwrap()));
    // Steps 1 to 4: PROFILE_REPLACE by A alone, counted; the fourth is
    // admitted at 9, below 10, and takes spent to 12. Step 2 is P's
    // session key's RATING_SET: a session key never meets MONEY, so
    // chain-tx counts it, and it is charged the same way. A's nonce and
    // P's profile version go up with each of A's.
    let (mut nonce, mut version) = (0u64, 0u32);
    let first = [
        (1, "PROFILE_REPLACE by A alone: counted"),
        (2, "RATING_SET by a session key"),
        (3, "PROFILE_REPLACE by A alone: 6 is below 10"),
        (4, "PROFILE_REPLACE by A alone: 9 is below 10"),
    ];
    for (i, name) in first {
        let e = log_at(log, i, name);
        w.time = e["timeMs"].as_u64().unwrap();
        let raw = if i == 2 {
            assert_eq!((e["opType"].as_u64(), &e["signers"]), (Some(0x0701), &Json::Null), "{name}");
            signed_by_key(&w, p, rate_zero(), 0, &key, grant)
        } else {
            let raw = signed_for(&w, p, profile(version), nonce, "A", &[]);
            (nonce, version) = (nonce + 1, version + 1);
            raw
        };
        assert!(counted(&w, &raw), "{name}");
        assert_eq!(executed(run_both_charged(&mut w, &raw, charge(e))).code, 0, "{name}");
        assert_eq!(fee_shown(&w, &p, true), e["result"], "{name}");
    }
    // Step 5: 12 is not below 10, inadmissible, nothing written.
    let e = log_at(log, 5, "PROFILE_REPLACE by A alone: 12 is not below 10");
    let raw = signed_for(&w, p, profile(version), nonce, "A", &[]);
    let before = w.s.roots();
    assert_eq!(
        run_both_charged(&mut w, &raw, charge(e)),
        TxOutcome::Inadmissible(Reject::new(codes::FEE_ALLOWANCE_SPENT))
    );
    assert_eq!(e["result"]["refused"], "0x0214");
    assert_eq!(w.s.roots(), before);
    // Steps 6 to 8: signers who meet MONEY are not counted, a co-signed
    // PROFILE_REPLACE among them (draft B: a co-signed operation no rule
    // governs is held to MONEY).
    let e = log_at(log, 6, "BALANCE_TRANSFER by A and B");
    let raw = signed_for(&w, p, transfer(wallet("E").address(), ONE), nonce, "A", &["B"]);
    assert!(!counted(&w, &raw));
    assert_eq!(executed(run_both_charged(&mut w, &raw, charge(e))).code, 0);
    assert_eq!(fee_shown(&w, &p, false), e["result"]);
    let e = log_at(log, 7, "POLICY_SET by A, B and C");
    let pol = policy::record(&w.s, &p).unwrap().unwrap().policy;
    let raw = signed_for(&w, p, Op::PolicySet(pol), nonce + 1, "A", &["B", "C"]);
    assert!(!counted(&w, &raw));
    assert_eq!(executed(run_both_charged(&mut w, &raw, charge(e))).code, 0);
    assert_eq!(fee_shown(&w, &p, false), e["result"]);
    let e = log_at(log, 8, "PROFILE_REPLACE by A with co-signer B");
    let raw = signed_for(&w, p, profile(version), nonce + 2, "A", &["B"]);
    assert!(!counted(&w, &raw));
    assert_eq!(executed(run_both_charged(&mut w, &raw, charge(e))).code, 0);
    assert_eq!(fee_shown(&w, &p, false), e["result"]);
    // Step 9, a PENDING_CLAIM, is one of chain-tx's ALLOWANCE_FREE_OPS,
    // which chain-tx's own vectors test. Step 10: an identity with no
    // policy is not counted and has no record.
    let e = log_at(log, 10, "Q, with no policy");
    let (mut q, qp) = identity_world(false);
    q.time = w.time;
    let raw = signed_for(&q, qp, profile(0), 0, "A", &[]);
    assert!(!counted(&q, &raw));
    assert_eq!(executed(run_both_charged(&mut q, &raw, charge(e))).code, 0);
    assert!(!records::exists(&q.s, &keys::fee_spend(&qp)).unwrap());
    assert_eq!(e["result"], serde_json::json!({"counted": false, "spentToday": 0, "record": null}));
    // Steps 11 and 12: the next day reads the record of the day before as
    // 0, so its first transaction passes though it costs 11; the second
    // finds 11, not below 10.
    let e = log_at(log, 11, "the next day: the day's first");
    w.time = e["timeMs"].as_u64().unwrap();
    let raw = signed_for(&w, p, profile(version + 1), nonce + 3, "A", &[]);
    assert!(counted(&w, &raw));
    assert_eq!(executed(run_both_charged(&mut w, &raw, charge(e))).code, 0);
    assert_eq!(fee_shown(&w, &p, true), e["result"]);
    let e = log_at(log, 12, "the next day's second");
    let raw = signed_for(&w, p, profile(version + 2), nonce + 4, "A", &[]);
    assert_eq!(
        run_both_charged(&mut w, &raw, charge(e)),
        TxOutcome::Inadmissible(Reject::new(codes::FEE_ALLOWANCE_SPENT))
    );
    // With no fee step, execution neither checks nor writes FeeSpend.
    let raw = signed_for(&w, p, profile(version + 2), nonce + 4, "A", &[]);
    let before = typed::get::<typed::FeeSpend, _>(&w.s, &keys::fee_spend(&p)).unwrap();
    assert_eq!(executed(run_both(&mut w, &raw)).code, 0);
    assert_eq!(typed::get::<typed::FeeSpend, _>(&w.s, &keys::fee_spend(&p)).unwrap(), before);
    // draft C, steps 13 to 15: P is HELD by 5.7's rule the same day, its
    // status and Hold record written outside the handlers. KEEP by B and
    // LEAVE by C are not counted (chain-tx's ALLOWANCE_FREE_OPS), so the
    // spent allowance does not bar them, and spent stays 11.
    let e = log_at(log, 13, "P is HELD by 5.7's rule the same day");
    w.time = e["timeMs"].as_u64().unwrap();
    assert_eq!(e["result"], serde_json::json!({"status": "HELD"}));
    let pr = typed::get::<Principal, _>(&w.s, &keys::principal(&p)).unwrap();
    typed::put(&mut w.s, &keys::principal(&p), &Principal { status: Principal::HELD, ..pr }).unwrap();
    let mut seniors: Vec<[u8; 20]> = ["A", "B", "C"].iter().map(|x| wallet(x).address()).collect();
    seniors.sort();
    let hold =
        typed::Hold { held_day: (w.time / 86_400_000) as u32, senior_at_hold: 3, seniors, ..typed::Hold::default() };
    typed::put(&mut w.s, &keys::hold(&p), &hold).unwrap();
    for (i, op, who) in [(14, Op::IdentityKeep, "B"), (15, Op::IdentityLeave, "C")] {
        let e = log_at(log, i, if who == "B" { "IDENTITY_KEEP by B" } else { "IDENTITY_LEAVE by C" });
        w.time = e["timeMs"].as_u64().unwrap();
        assert_eq!(e["opType"].as_u64(), Some(u64::from(op.code())));
        let payer =
            chain_exec::bindings::held::payer(&w.s, &p, op.code(), 3 * ONE, &chain_tx::ids::asset_fake6529()).unwrap();
        assert_eq!(payer, chain_exec::bindings::held::Payer::Principal, "{i}");
        let raw = signed_for(&w, p, op, 0, who, &[]);
        assert!(!counted(&w, &raw), "{i}");
        assert_eq!(executed(run_both_charged(&mut w, &raw, charge(e))).code, 0, "{i}");
        let spent = fees::spent_today(&w.s, &p, w.time).unwrap() as u64;
        let shown = serde_json::json!({"payer": "principal", "counted": false, "spentToday": spent});
        assert_eq!(shown, e["result"], "{i}");
    }
}

/// A policy as the vectors print one.
fn policy_json(p: &Json) -> Policy {
    Policy {
        version: p["version"].as_u64().unwrap() as u8,
        members: p["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| chain_tx::shared::PolicyMember { kind: m["kind"].as_u64().unwrap() as u8, id: b32(&m["id"]) })
            .collect(),
        nodes: p["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| chain_tx::shared::PolicyNode {
                class: n["class"].as_u64().unwrap() as u8,
                op: n["op"].as_u64().unwrap() as u8,
                inputs: n["inputs"].as_array().unwrap().iter().map(|i| i.as_u64().unwrap() as u8).collect(),
                arg: bytes(&n["arg"]),
            })
            .collect(),
    }
}

#[test]
fn a_policy_quorum_is_not_held_to_the_allowance() {
    // CHAIN-SPEC 1.9 and the vectors' recoveryQuorum log: under
    // MONEY all of A, B and C, POLICY ALL [A, B] and RECOVERY C alone, C
    // starts a recovery to itself and spends the allowance with two
    // RECOVERY_STARTs the handler refuses, each charge counted. Then C and
    // A alone get 0x0214. A and B meet POLICY by the minimal-set rule, so
    // their POLICY_CANCEL is not counted and deletes the recovery; but they
    // don't meet MONEY, so it may not tip (0x0213).
    let v = shared();
    let rq = &v["shared"]["identityPolicy"]["recoveryQuorum"];
    let log = rq["log"].as_array().unwrap();
    assert_eq!(log.len(), 8, "the initial records and 7 steps");
    let mut w = world();
    w.s = load_records(&log[0]["initialRecords"]);
    let p = b32(&rq["identity"]);
    let rec = policy::record(&w.s, &p).unwrap().unwrap();
    assert_eq!((rec.policy, rec.pending, rec.seq), (policy_json(&rq["policy"]), None, 0));
    let (to_c, with_after) = (policy_json(&rq["recovery"]), policy_json(&rq["recoveryWithAfter"]));
    let charge = |e: &Json| Some(u128::from(e["charge"].as_u64().unwrap()));
    let pending_kind = |w: &World| policy::record(&w.s, &p).unwrap().and_then(|r| r.pending).map_or(0, |c| c.kind);
    let spent = |w: &World| fees::spent_today(&w.s, &p, w.time).unwrap() as u64;
    let at = |w: &mut World, i: usize, name: &str| -> Json {
        let e = log_at(log, i, name).clone();
        w.time = e["timeMs"].as_u64().unwrap();
        e
    };
    let refused = |w: &mut World, raw: &[u8], e: &Json, code: u16| {
        let before = w.s.roots();
        let want = if code == codes::TIP_NEEDS_MONEY { Reject::header(code, 15) } else { Reject::new(code) };
        assert_eq!(run_both_charged(w, raw, charge(e)), TxOutcome::Inadmissible(want), "{}", e["step"]);
        assert_eq!(e["result"]["refused"], format!("0x{code:04X}"));
        assert_eq!(w.s.roots(), before, "nothing written");
    };
    // C's three RECOVERY_STARTs, each counted: the first pends, the next
    // two fail 0x2210 in the handler and are charged all the same.
    for (i, (pol, code)) in
        [(&to_c, 0), (&with_after, codes::POLICY_NOT_DIRECT), (&with_after, codes::POLICY_NOT_DIRECT)]
            .iter()
            .enumerate()
    {
        let name =
            ["RECOVERY_START by C to C alone", "RECOVERY_START by C with an AFTER node", "the same: spent 12"][i];
        let e = at(&mut w, i + 1, name);
        let raw = signed_for(&w, p, Op::RecoveryStart((*pol).clone()), i as u64, "C", &[]);
        assert!(counted(&w, &raw), "{}", e["step"]);
        assert_eq!(executed(run_both_charged(&mut w, &raw, charge(&e))).code, *code, "{}", e["step"]);
        assert_eq!(Some(spent(&w)), e["result"]["spentToday"].as_u64(), "{}", e["step"]);
        assert_eq!(Some(u64::from(pending_kind(&w))), e["result"]["pendingKind"].as_u64(), "{}", e["step"]);
    }
    let e = at(&mut w, 4, "RECOVERY_START by C: 12 is not below 10");
    let raw = signed_for(&w, p, Op::RecoveryStart(to_c.clone()), 3, "C", &[]);
    refused(&mut w, &raw, &e, codes::FEE_ALLOWANCE_SPENT);
    let e = at(&mut w, 5, "PROFILE_REPLACE by A alone");
    let raw = signed_for(&w, p, profile(0), 0, "A", &[]);
    refused(&mut w, &raw, &e, codes::FEE_ALLOWANCE_SPENT);
    let cancel = Op::PolicyCancel(chain_tx::ops::PolicyCancel { kind: 2, proposal_id: ZERO32 });
    let e = at(&mut w, 6, "POLICY_CANCEL kind 2 by A and B with a tip");
    let raw = signed_tip(&w, p, cancel.clone(), 0, "A", &["B"], 1);
    refused(&mut w, &raw, &e, codes::TIP_NEEDS_MONEY);
    let e = at(&mut w, 7, "POLICY_CANCEL kind 2 by A and B: they meet POLICY");
    let raw = signed_for(&w, p, cancel, 0, "A", &["B"]);
    assert!(!counted(&w, &raw), "a POLICY quorum");
    assert_eq!(executed(run_both_charged(&mut w, &raw, charge(&e))).code, 0);
    assert_eq!(e["result"]["counted"], false);
    assert_eq!(Some(spent(&w)), e["result"]["spentToday"].as_u64(), "not counted: spent stays");
    assert_eq!(pending_kind(&w), 0, "the recovery is deleted");
}

#[test]
fn step_9_runs_in_its_one_order() {
    // CHAIN-SPEC 5.7's one order of step 9: 1. the identity
    // checks; 2. signer resolution, 0x2101 included; 3. the tip rule; 4. the
    // nonce; 5. the claim's items. chain-tx's signer checks and tip rule run
    // at the end of admission, so the identity checks run before them, and
    // a claim's 0x2101 before the nonce. Each case through admission and
    // step 9, P an identity whose policy needs 2 of A, B and C for MONEY.
    let (w0, p) = identity_world(true);
    let e = wallet("E").address();
    let refused = |w: &mut World, raw: &[u8], want: Reject, why: &str| {
        let before = w.s.roots();
        assert_eq!(run_both(w, raw), TxOutcome::Inadmissible(want), "{why}");
        assert_eq!(w.s.roots(), before, "{why}: nothing written");
    };
    let with_status = |status: u8| {
        let mut w = World { s: w0.s.copy_full(), sa: w0.sa, network: w0.network, time: w0.time };
        let k = keys::principal(&p);
        let pr = typed::get::<Principal, _>(&w.s, &k).unwrap();
        typed::put(&mut w.s, &k, &Principal { status, ..pr }).unwrap();
        w
    };
    let held = Reject::new(codes::IDENTITY_HELD);
    // HELD: a one-wallet transfer, which alone fails MONEY (0x0212); a
    // tipped PROFILE_REPLACE by one wallet, which alone may not tip
    // (0x0213); and a co-signed transfer with a tip. Each 0x2109.
    let mut w = with_status(Principal::HELD);
    let raw = signed_for(&w, p, transfer(e, ONE), 0, "A", &[]);
    refused(&mut w, &raw, held, "HELD, one wallet's transfer");
    let raw = signed_tip(&w, p, profile(0), 0, "A", &[], 1);
    refused(&mut w, &raw, held, "HELD, one wallet's tip");
    let raw = signed_tip(&w, p, transfer(e, ONE), 0, "A", &["B"], 1);
    refused(&mut w, &raw, held, "HELD, a co-signed transfer with a tip");
    // MERGING: 0x020A, not 0x0212.
    let reconciling = Reject::new(codes::PRINCIPAL_RECONCILING);
    let mut w = with_status(Principal::MERGING);
    let raw = signed_for(&w, p, transfer(e, ONE), 0, "A", &[]);
    refused(&mut w, &raw, reconciling, "MERGING");
    // Marked by the pass under way: 0x020A, not 0x0212.
    let mut w = with_status(Principal::ACTIVE);
    let k = keys::principal(&p);
    let pr = typed::get::<Principal, _>(&w.s, &k).unwrap();
    typed::put(&mut w.s, &k, &Principal { reconcile_day: 20_769, ..pr }).unwrap();
    let scan = typed::BindingScan { scan_day: 20_769, phase: 2, ..typed::BindingScan::default() };
    typed::put(&mut w.s, &keys::binding_scan(), &scan).unwrap();
    let raw = signed_for(&w, p, transfer(e, ONE), 0, "A", &[]);
    refused(&mut w, &raw, reconciling, "marked by the pass");
    // A claim by A, bound to P, signed for principal zero with a wrong
    // nonce: 0x2101 naming header field 2, before the nonce's 0x0301.
    let mut w = with_status(Principal::ACTIVE);
    let claim = Op::PendingClaim(chain_tx::ops::PendingClaim { pending_ids: vec![[0x77; 32]] });
    let raw = signed_for(&w, ZERO32, claim, 5, "A", &[]);
    refused(&mut w, &raw, Reject::header(codes::ADDRESS_BOUND, 2), "a claim from a bound address");
}

#[test]
fn the_allowance_cannot_lock_the_holder_out() {
    // CHAIN-SPEC 1.9 and the vectors' lockout log: a thief with
    // a stolen session key spends the day's allowance; the holder's
    // CAPABILITY_REVOKE by A alone is refused 0x0214, and by A with B
    // co-signing, who meet MONEY by a minimal set, it is admitted
    // uncounted, with a tip, and revokes the key.
    let v = shared();
    let lo = &v["shared"]["identityPolicy"]["lockout"];
    let log = lo["log"].as_array().unwrap();
    assert_eq!(log.len(), 7, "the initial records and 6 steps");
    let (mut w, p) = identity_world(true);
    let grant = b32(&lo["grantId"]);
    let key = session_key(&mut w, p, b"P61 the stolen session key", grant);
    assert_eq!(key.key_id(), b32(&lo["sessionKey"]));
    // The thief's NIC ratings of 0 pass and are charged.
    let rate = rate_zero;
    let charge = |e: &Json| Some(u128::from(e["charge"].as_u64().unwrap()));
    let shown = |w: &World, e: &Json, counted: bool| {
        let spent = fees::spent_today(&w.s, &p, w.time).unwrap() as u64;
        assert_eq!(serde_json::json!({"counted": counted, "spentToday": spent}), e["result"], "{}", e["step"]);
    };
    for (i, n) in [(1, 0), (2, 1), (3, 2)] {
        let e = log_at(log, i, "the thief's RATING_SET by the stolen key");
        let raw = signed_by_key(&w, p, rate(), n, &key, grant);
        assert!(counted(&w, &raw));
        assert_eq!(executed(run_both_charged(&mut w, &raw, charge(e))).code, 0);
        shown(&w, e, true);
    }
    let e = log_at(log, 4, "the thief's next RATING_SET");
    let raw = signed_by_key(&w, p, rate(), 3, &key, grant);
    assert_eq!(
        run_both_charged(&mut w, &raw, charge(e)),
        TxOutcome::Inadmissible(Reject::new(codes::FEE_ALLOWANCE_SPENT))
    );
    assert_eq!(e["result"]["refused"], "0x0214");
    let revoke = || {
        Op::CapabilityRevoke(chain_tx::ops::CapabilityRevoke {
            grant_id: grant,
            expected_version: 1,
            p2p_seq_cutoff: 0,
        })
    };
    let e = log_at(log, 5, "the holder's CAPABILITY_REVOKE by A alone");
    let raw = signed_for(&w, p, revoke(), 0, "A", &[]);
    assert_eq!(
        run_both_charged(&mut w, &raw, charge(e)),
        TxOutcome::Inadmissible(Reject::new(codes::FEE_ALLOWANCE_SPENT))
    );
    assert_eq!(e["result"]["refused"], "0x0214");
    let e = log_at(log, 6, "the holder's CAPABILITY_REVOKE by A with co-signer B and a tip");
    assert_eq!(e["tipPerRU"], 1);
    let raw = signed_tip(&w, p, revoke(), 0, "A", &["B"], 1);
    assert!(!counted(&w, &raw));
    assert_eq!(executed(run_both_charged(&mut w, &raw, charge(e))).code, 0);
    let after = typed::get::<typed::SessionKey, _>(&w.s, &keys::session_key(&p, &key.key_id())).unwrap();
    assert_eq!(serde_json::json!(after.status), e["result"]["sessionKey"]["status"]);
    assert_eq!(e["result"]["counted"], false);
    assert_eq!(fees::spent_today(&w.s, &p, w.time).unwrap() as u64, e["result"]["spentToday"].as_u64().unwrap());
}

#[test]
fn the_unproven_member_log() {
    // 1.9 and 1.10: binding proves nothing. Identity P has A, B
    // and C bound and proven, and no policy. F, a wallet of P's cluster
    // that has never signed, binds to P; a policy naming it fails 0x2206
    // until F signs once. One naming D, which is not bound, with an AFTER
    // node fails at the members (0x220E) before the nodes (0x2210). Each
    // POLICY_SET runs step 9's signer check, then the handler under the
    // log's meter: 3,000 RU for A's signature, no envelope state.
    use chain_exec::handlers::{self, Cx};
    use chain_exec::meter::{Meter, Metered};
    use chain_state::Overlay;
    let v = shared();
    let um = &v["shared"]["identityPolicy"]["unprovenMember"];
    let log = um["log"].as_array().unwrap();
    let mut s = State::new();
    for r in log[0]["initialRecords"].as_array().unwrap() {
        use chain_state::state::StateWrite;
        s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
    }
    let p = b32(&um["identity"]);
    let f = wallet("F").address();
    assert_eq!(f.to_vec(), bytes(&um["wallets"]["F"]));
    let a = wallet("A").address();
    let at = |e: &Json| Block { height: e["height"].as_u64().unwrap(), time_ms: e["timeMs"].as_u64().unwrap() };
    let check = |s: &State, e: &Json| {
        let step = e["step"].as_str().unwrap();
        assert_eq!(s.roots().0, b32(&e["appStateRoot"]), "{step}");
        assert_eq!(s.len().0, e["n"].as_u64().unwrap(), "{step}");
    };
    // 1: F binds to P, and gets no Receivable.
    let e = &log[1];
    chain_exec::bindings::bind(
        &mut s,
        &p,
        &f,
        AddressBinding::CLUSTER,
        ZERO32,
        0,
        at(e).height,
        &chain_tx::ids::asset_fake6529(),
    )
    .unwrap();
    assert!(!records::exists(&s, &keys::receivable(&f)).unwrap());
    assert_eq!(e["result"], serde_json::json!({"boundTo": chain_tx::hash::hex(&p), "receivable": false}));
    check(&s, e);
    // A POLICY_SET by A: step 9, then the handler, its writes kept on
    // success.
    let pset = |s: &mut State, e: &Json, pol: &Policy| -> Json {
        let block = at(e);
        let h = TxHeader { principal: p, key_type: 1, key_id: address_word(&a), ..TxHeader::default() };
        chain_exec::signer::resolve(&*s, &common::admitted(&h, &Op::PolicySet(pol.clone())), block.time_ms).unwrap();
        let signer = chain_exec::Signer::Wallet { address: a };
        let params = Params::with_later_ops();
        let tdh = HeldLists::new();
        let meter = Meter::new(u64::MAX, 90_000, 50);
        let cx = Cx {
            header: &h,
            tx_id: &[0x71; 32],
            signer: &signer,
            block: &block,
            params: &params,
            tdh: &tdh,
            rosters: &chain_exec::consensus::NoRosters,
            meter: &meter,
            fee: None,
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let mut o = Overlay::new(&*s);
        meter.add(chain_exec::work::base_op_work_in(0x0105, &params.rules).unwrap()).unwrap();
        let out = handlers::run(&mut Metered::new(&mut o, &*s, &meter), &cx, &Op::PolicySet(pol.clone()));
        let bytes = if out.is_ok() { meter.state_bytes() } else { 0 };
        assert_eq!(e["opWork"].as_u64(), Some(meter.op_work()), "{}", e["step"]);
        assert_eq!(e["stateBytes"].as_u64(), Some(bytes), "{}", e["step"]);
        assert_eq!(e["ruUsed"].as_u64(), Some(meter.op_work() + 90_000 + 50 * bytes), "{}", e["step"]);
        match out {
            Ok(()) => {
                let d = o.into_diff();
                s.apply(&d).unwrap();
                Json::Null
            }
            Err(Fail::Rule(r)) => serde_json::json!({"refused": format!("0x{:04X}", r.code), "detail": r.detail}),
            Err(Fail::Stop(err)) => panic!("{}: {err}", e["step"]),
        }
    };
    let (with_d, with_f) = (policy_json(&um["policies"]["withD"]), policy_json(&um["policies"]["withF"]));
    for (i, pol) in [(2, &with_d), (3, &with_f)] {
        let e = &log[i];
        assert_eq!(pset(&mut s, e, pol), e["result"], "{}", e["step"]);
        check(&s, e);
    }
    // 4: F signs a PROFILE_REPLACE for P; its envelope writes F's Nonce
    // and Receivable.
    let e = &log[4];
    let h = TxHeader { principal: p, key_type: 1, key_id: address_word(&f), ..TxHeader::default() };
    let profile = Op::ProfileReplace(chain_tx::ops::ProfileReplace { expected_version: 0, doc_cid: vec![] });
    chain_exec::signer::resolve(&s, &common::admitted(&h, &profile), at(e).time_ms).unwrap();
    let mut o = chain_state::Overlay::new(&s);
    tx::envelope_writes(&mut o, &h, &[], &h.key_id, &[]).unwrap();
    let d = o.into_diff();
    s.apply(&d).unwrap();
    assert!(records::exists(&s, &keys::receivable(&f)).unwrap());
    check(&s, e);
    // 5: the same POLICY_SET naming F: in force at once, seq 0.
    let e = &log[5];
    assert_eq!(pset(&mut s, e, &with_f), Json::Null);
    assert_eq!(e["result"], "first: in force at once, seq 0");
    check(&s, e);
    let rec = policy::record(&s, &p).unwrap().unwrap();
    assert_eq!((rec.policy, rec.seq, rec.pending), (with_f, 0, None));
}

#[test]
fn a_secp_session_key_for_a_shared_account_fails_its_key_check() {
    // 1.4, 5.7: a session key, of either key type, has 1.4's
    // three checks, and a policy's signer checks never apply to it. A
    // keyType-1 key with authRef set, signing the shared account's own
    // NONCE_SKIP, has no SessionKey under the account: 0x0206, header field
    // 4, from both of step 9's entry points, admit_signed_at's and
    // resolve_signed's.
    let w = world();
    let r0 = wallet("A");
    let op = Op::NonceSkip(chain_tx::ops::NonceSkip { key_id: r0.key_id(), lane: 1, new_next: 5 });
    let h = TxHeader {
        rule_version: 1,
        principal: w.sa,
        key_type: 1,
        key_id: r0.key_id(),
        auth_ref: [0x6a; 32],
        nonce: 0,
        not_before: w.time - 60_000,
        expires_at: w.time + 60_000,
        fee_mode: 3,
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: w.network,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![r0.entry(&id)];
    let raw = tx.encode().unwrap();
    let want = Reject::header(codes::KEY_REVOKED, 4);
    let (out, _) = run(&w.s, &w, &raw, None).unwrap();
    assert_eq!(out, TxOutcome::Inadmissible(want));
    let a = chain_tx::admit(&raw, &Rules::with_later_ops(w.network)).unwrap();
    assert_eq!(chain_exec::signer::resolve_signed(&w.s, &a, w.time, &[]).map(|_| ()), Err(Fail::Rule(want)));
}
