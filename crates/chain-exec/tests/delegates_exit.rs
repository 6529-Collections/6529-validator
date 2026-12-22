//! P61 "A contract wallet's delegate: rule version 19", "A contract
//! wallet's own way out" (proposed): IDENTITY_EXIT run whole, as a block
//! runs it, for the `exit` cases of chain-tx's pinned copy of
//! vectors-delegates.json that a contract wallet or a key wallet signs.
//! chain-exec's handler test (`the_spec_exit_cases`) runs every case at
//! the handler, the passkey wallet's among them. This one holds that
//! admission takes the exit at principal zero from a bound wallet by its
//! own approval (keyType 3) and by its delegate (keyType 24), and that the
//! handler then decides: from rule version 19 the wallet's own approval
//! leaves whatever the identity's policy lists, and 1.9's unbinding rule
//! rewrites the policy; its delegate, a key and the wallet's approval under
//! rule version 18 are held, 0x2212.

use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
use chain_exec::membership;
use chain_exec::money;
use chain_exec::tdh::HeldLists;
use chain_exec::tx;
use chain_exec::typed::{self, AccountPolicy, EthApprovalProven, IdentityImport, Meta, PendingPolicy, Principal};
use chain_exec::wallet_delegates::write_record;
use chain_exec::{Block, EntryOrdinal, Env, Executed, Fail, Params, TxOutcome};
use chain_state::keys::{self, HolderKind};
use chain_state::State;
use chain_tx::approvals::{self as ap, APPROVALS_CONTRACT, KEY_TYPE_CONTRACT};
use chain_tx::codes::Reject;
use chain_tx::cosign;
use chain_tx::envelope::{self, Admitted, SignedTx, WalletPolicy};
use chain_tx::hash::{address_word, unhex, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader};
use chain_tx::identity_extras::IdentityExit;
use chain_tx::ids::NETWORK_ID_CHAIN_1;
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::shared::{Policy, PolicyMember, PolicyNode};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::wallet_delegates::{self as wd, KEY_TYPE_DELEGATE};
use serde_json::Value as Json;

const FILE: &[u8] = include_bytes!("../../chain-tx/vectors/spec/vectors-delegates.json");

/// One token of $fake6529.
const ONE: u128 = 1_000_000_000_000_000_000;

/// The approvals' vectors' base fee floors, per byte and per RU, which the
/// exits are charged at.
const PER_BYTE: u128 = 1_600_000_000_000;
const PER_RU: u128 = 16_000_000_000;

fn a20(j: &Json) -> [u8; 20] {
    let s = j.as_str().unwrap_or_else(|| panic!("not a string: {j}"));
    unhex(s).and_then(|b| b.try_into().ok()).unwrap_or_else(|| panic!("not 20 bytes: {j}"))
}

/// The file's parties these cases sign with. W is a contract wallet and D
/// its delegate's key. K is a key wallet and T a third wallet of the
/// identity p. `tau` is the block time.
struct Parties {
    w: [u8; 20],
    d: Wallet,
    k: Wallet,
    t: [u8; 20],
    p: B32,
    tau: u64,
}

fn parties(f: &Json) -> Parties {
    let pt = &f["parties"];
    let p = chain_tx::hash::unhex32(pt["p"].as_str().unwrap()).unwrap();
    let d = Wallet::from_seed(b"P61 delegates delegate D");
    let k = Wallet::from_seed(b"P61 delegates key wallet K");
    assert_eq!(d.address(), a20(&pt["D"]), "D");
    assert_eq!(k.address(), a20(&pt["K"]), "K");
    let tau = pt["blockTime"].as_u64().unwrap();
    Parties { w: a20(&pt["W"]), d, k, t: a20(&pt["T"]), p, tau }
}

/// Rule version 19 as the delegates' vectors compose it: the champions'
/// preview, co-signing, the approvals, then the delegates. At 18 the
/// delegates are left out.
fn rules_at(version: u32) -> Rules {
    let r = Rules::champions_preview(NETWORK_ID_CHAIN_1);
    let r = cosign::opened(Rules { version: cosign::FROM_RULE_VERSION, ..r }, cosign::FROM_RULE_VERSION);
    let r = ap::opened(Rules { version: ap::RULE_VERSION, ..r }, APPROVALS_CONTRACT);
    let r = if version >= wd::RULE_VERSION {
        wd::opened(Rules { version: wd::RULE_VERSION, ..r }, APPROVALS_CONTRACT)
    } else {
        r
    };
    let exit = Op::IdentityExit(IdentityExit { from: ZERO32 });
    assert!(r.runs(exit.code(), exit.version()) && r.identity_policies(), "the exit under identity policies");
    assert_eq!(r.wallet_delegates(), version >= wd::RULE_VERSION);
    r
}

/// The policy over `xs`, each class ANY of them.
fn any_of(xs: &[[u8; 20]]) -> Policy {
    let members = xs.iter().map(|x| PolicyMember { kind: 1, id: address_word(x) }).collect();
    let m = |i: u8| PolicyNode::new(1, vec![], vec![i]);
    let any = PolicyNode::new(3, (0..xs.len() as u8).collect(), vec![]);
    let nodes: Vec<PolicyNode> = (0..xs.len() as u8).map(m).chain([any]).collect();
    Policy::from_rules(members, vec![(1, nodes.clone()), (2, nodes)])
}

/// The import done, and identity p with `leaving` and two other wallets
/// bound, `leaving` funded with 1,000 tokens. p's policy in force is ANY
/// over its three wallets, or over the two others where `in_force` is
/// false. Its pending change, not yet due, is a WEAKENING over `leaving`
/// and the first other, or over the two others where `pending` is false.
fn world(pt: &Parties, r: &Rules, leaving: [u8; 20], in_force: bool, pending: bool) -> State {
    let mut st = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut st, &keys::identity_import(), &done).unwrap();
    typed::put(&mut st, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
    money::credit(&mut st, HolderKind::Address, &address_word(&leaving), &r.currency_asset, 1_000 * ONE).unwrap();
    let others: Vec<[u8; 20]> = [pt.w, pt.k.address(), pt.t].into_iter().filter(|x| *x != leaving).collect();
    let pr = Principal { kind: 1, status: 1, anchor: others[0], ..Principal::default() };
    typed::put(&mut st, &keys::principal(&pt.p), &pr).unwrap();
    for x in [others[0], others[1], leaving] {
        membership::bind(&mut st, &pt.p, &x, membership::VIA_JOINED, 0, 1, false).unwrap();
    }
    let policy = if in_force { any_of(&[others[0], others[1], leaving]) } else { any_of(&others) };
    let waiting = if pending { any_of(&[others[0], leaving]) } else { any_of(&others) };
    let waiting = PendingPolicy { kind: PendingPolicy::WEAKENING, policy: waiting, applies_at_ms: u64::MAX };
    let rec = AccountPolicy { policy, pending: Some(waiting), seq: 4 };
    typed::put(&mut st, &keys::account_policy(&pt.p), &rec).unwrap();
    st
}

/// `leaving`'s exit from p at principal zero, nonce 0 of lane 0, its entry
/// 0 of `key_type`: its own approval (3), D's signature as its delegate
/// (24) or K's key (1).
fn exit_tx(pt: &Parties, version: u32, key_type: u8, leaving: [u8; 20]) -> SignedTx {
    let h = TxHeader {
        rule_version: version,
        principal: ZERO32,
        key_type,
        key_id: address_word(&leaving),
        nonce_lane: 0,
        nonce: 0,
        not_before: pt.tau - 600_000,
        expires_at: pt.tau + 3_600_000,
        fee_mode: 3,
        max_fee: ONE,
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    let op = Op::IdentityExit(IdentityExit { from: pt.p });
    let mut t = SignedTx {
        network_id: NETWORK_ID_CHAIN_1,
        header: h,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: Vec::new(),
    };
    let id = t.tx_id().unwrap();
    let sig = match key_type {
        KEY_TYPE_CONTRACT => Vec::new(),
        KEY_TYPE_DELEGATE => pt.d.sign(&id).to_vec(),
        _ => pt.k.sign(&id).to_vec(),
    };
    t.signatures = vec![SigEntry { role: 0, key_type, sig, proof: Vec::new() }];
    t
}

/// The wallet's approval of `t` with its list on record, live at `tau`, as
/// APPROVAL_PROVE writes it.
fn approve(st: &mut State, t: &SignedTx, tau: u64) {
    let op = Op::from_value(t.op_type, &t.body).unwrap();
    let a = Admitted { tx: t.clone(), op, tx_id: t.tx_id().unwrap(), size: t.encode().unwrap().len() };
    let entries = envelope::list_addresses(&a, WalletPolicy::Absent, &Native).unwrap();
    for (_, w, change) in ap::used(&a.tx_id, &entries) {
        let rec = EthApprovalProven { expires_ms: tau + 3_600_000, number: 1, eth_block: 1, code_at: 1, facts: 0 };
        typed::put(st, &keys::eth_approval_proven(&w, &change), &rec).unwrap();
    }
}

/// Steps 1 to 10 of `t` on `st` at block time `tau`, as a block runs them,
/// the fee charged at the floors: step 9's refusal, or what ran.
fn charged(st: &State, r: &Rules, t: &SignedTx, tau: u64) -> Result<Executed, Reject> {
    let block = Block { height: 9, time_ms: tau };
    let (adm, signers, listed) = match tx::admit_listed(st, &t.encode().unwrap(), r, &block, &Native) {
        Ok(x) => x,
        Err(Fail::Rule(e)) => return Err(e),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    let fee_rules = FeeRules::v1();
    let base_fees = vec![(1, PER_BYTE), (2, PER_RU)];
    let fees = BlockFees { fee_rules: &fee_rules, base_fees, ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let step = FeeStep::new(&fees, signers.fee_allowance, r);
    let params = Params::new(r.clone());
    let held = HeldLists::new();
    let env = Env { block, params: &params, tdh: &held, entry_ordinal: &EntryOrdinal::new() };
    let rosters = &chain_exec::consensus::NoRosters;
    match tx::execute_charged_in(st, &env, rosters, &adm, &signers.cosigners, &listed, &step).unwrap() {
        TxOutcome::Executed(e) => Ok(e),
        TxOutcome::Inadmissible(e) => Err(e),
    }
}

/// The exit cases a contract wallet or a key wallet signs, each run whole
/// on its own state, with the policy listing the leaving wallet as the
/// case says. A refusal is the handler's, 0x2212 detail 0, charged, the
/// wallet still bound. An exit leaves the wallet unbound and p's record as
/// the unbinding rule leaves it. Where the policy in force listed it, the
/// record is ALL over the two others, `seq` 5, no pending change. Where
/// the pending change alone did, that change is gone. Where neither did,
/// the record is as it was.
#[test]
fn the_exit_run_whole() {
    let f: Json = serde_json::from_slice(FILE).unwrap();
    let pt = parties(&f);
    let mut ran = 0;
    for c in f["exit"].as_array().unwrap() {
        let case = c["case"].as_str().unwrap();
        let key_type = u8::try_from(c["keyType"].as_u64().unwrap()).unwrap();
        if ![1, KEY_TYPE_CONTRACT, KEY_TYPE_DELEGATE].contains(&key_type) {
            continue;
        }
        let version = u32::try_from(c["ruleVersion"].as_u64().unwrap()).unwrap();
        let in_force = c["policyInForceListsIt"].as_bool().unwrap();
        let pending = c["pendingChangeListsIt"].as_bool().unwrap();
        let r = rules_at(version);
        let leaving = if key_type == 1 { pt.k.address() } else { pt.w };
        let mut st = world(&pt, &r, leaving, in_force, pending);
        if key_type == KEY_TYPE_DELEGATE {
            write_record(&mut st, &pt.w, pt.d.address(), pt.tau - 60_000).unwrap();
            chain_exec::approvals::prove_signer(&mut st, &pt.w).unwrap();
        }
        let t = exit_tx(&pt, version, key_type, leaving);
        if key_type == KEY_TYPE_CONTRACT {
            approve(&mut st, &t, pt.tau);
        }
        let before = typed::get::<AccountPolicy, _>(&st, &keys::account_policy(&pt.p)).unwrap();
        let e = charged(&st, &r, &t, pt.tau).unwrap_or_else(|e| panic!("{case}: inadmissible, {e:?}"));
        st.apply(&e.diff).unwrap();
        let bound = chain_exec::bindings::binding_of(&st, &leaving).unwrap().is_some();
        let after = typed::get::<AccountPolicy, _>(&st, &keys::account_policy(&pt.p)).unwrap();
        match c["code"].as_str().unwrap() {
            "0x2212" => {
                assert_eq!((e.code, e.detail), (chain_tx::codes::POLICY_ON_MEMBER, 0), "{case}");
                assert!(bound, "{case}: held, still bound");
                assert_eq!(after, before, "{case}: the policy as it was");
            }
            "0x0000" => {
                assert_eq!((e.code, e.detail), (0, 0), "{case}");
                assert!(!bound, "{case}: it left");
                let others: Vec<[u8; 20]> =
                    [pt.w, pt.k.address(), pt.t].into_iter().filter(|x| *x != leaving).collect();
                let want = match (in_force, pending) {
                    (true, _) => AccountPolicy { policy: reduced(&others), pending: None, seq: 5 },
                    (false, true) => AccountPolicy { pending: None, ..before },
                    (false, false) => before,
                };
                assert_eq!(after, want, "{case}");
            }
            other => panic!("{case}: an exit code this test doesn't know: {other}"),
        }
        ran += 1;
    }
    assert_eq!(ran, 10, "the pinned copy's cases but the passkey wallet's");
}

/// ALL over `xs`, each a MEMBER node, in every class of `any_of`'s, as
/// 1.9's unbinding rule leaves a policy.
fn reduced(xs: &[[u8; 20]]) -> Policy {
    use chain_tx::shared::node;
    let members = xs.iter().map(|x| PolicyMember { kind: 1, id: address_word(x) }).collect();
    let all = || {
        let mut nodes: Vec<PolicyNode> =
            (0..xs.len() as u8).map(|i| PolicyNode::new(node::MEMBER, vec![], vec![i])).collect();
        nodes.push(PolicyNode::new(node::ALL, (0..xs.len() as u8).collect(), vec![]));
        nodes
    };
    Policy::from_rules(members, vec![(1, all()), (2, all())])
}
