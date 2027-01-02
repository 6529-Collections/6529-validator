//! Replay the signed name changes against a witness and a reopened store.
use super::*;
use chain_exec::{
    fees::{self, BlockFees, FeeStep},
    membership, money, policy,
};
use chain_state::{
    keys::HolderKind,
    state::{Diff, Recorder, StateView},
    store::FileStore,
};
use std::{fs, path::Path};

const Q: B32 = [0x44; 32];
const CASH: u128 = 500 * 10u128.pow(18);

fn wire(s: &State, p: B32, t: u64, rules: &Rules, op: &Op) -> Vec<u8> {
    let signer = if p == P { w1() } else { w2() };
    let mut h = header(s, p, &signer, t);
    h.rule_version = rules.version;
    h.max_fee = 20 * 10u128.pow(18);
    h.max_work = rules.max_tx_work;
    let mut tx = SignedTx {
        network_id: rules.network_id,
        header: h,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    if *op == claim("t-abcdefgh", "") {
        assert!(tx.unsigned_bytes().unwrap().ends_with(b"\0\0\0\x0at-abcdefgh\0\0\0\0"));
    }
    tx.signatures.push(signer.entry(&tx.tx_id().unwrap()));
    tx.encode().unwrap()
}

#[test]
fn admission_uses_the_executing_clock_for_a_signed_rule_20_body() {
    use chain_tx::envelope::admit;
    let (old, new) = boundary();
    let (s, _) = world("", None, 0, 0);
    let t = clock().entries()[20].activation_time_ms;
    let regular = wire(&s, P, t, old, &claim("abcdefgh", ""));
    assert_eq!(admit(&regular, old).unwrap().tx_id, admit(&regular, new).unwrap().tx_id);
    let op = claim("t-abcdefgh", "");
    let previous = wire(&s, P, t, old, &op);
    assert_eq!(admit(&previous, old).err(), Some(Reject::field(codes::BAD_TEXT, 1, 0)));
    assert_eq!(admit(&previous, new).unwrap().op, op);
    let current = wire(&s, P, t, new, &op);
    assert_eq!(admit(&current, old).err(), Some(Reject::header(codes::RULE_VERSION_NOT_ACCEPTED, 1)));
    assert_eq!(admit(&current, new).unwrap().op, op);
}

fn step(store: &mut FileStore, lists: &HeldLists, time_ms: u64, p: B32, op: &Op, want: u16) {
    let slot = clock().slot_at_ms(time_ms).unwrap();
    let r = clock().rules_at(slot).unwrap();
    let block = Block { height: store.height().unwrap() + 1, time_ms };
    let bytes = wire(store.state(), p, time_ms, r, op);
    if want == codes::BAD_TEXT {
        assert_eq!(
            tx::admit_signed_at(store.state(), &bytes, r, &block, &Native).err(),
            Some(Fail::field(codes::BAD_TEXT, 1))
        );
        return;
    }
    let params = Params::new(r.clone());
    let prices = pricing::fee_rules_of(r);
    let base_fees = fees::base_fees_of(store.state(), &prices).unwrap();
    let (byte_price, work_price) = prices.txs_base_fees(&base_fees).unwrap();
    let fees = BlockFees { fee_rules: &prices, base_fees, ru_so_far: 0, proposer: (ZERO32, ZERO32) };
    let run = |view: &dyn StateView| {
        let (a, signers) = tx::admit_signed_at(view, &bytes, r, &block, &Native).unwrap();
        assert_eq!(a.op, *op);
        let fee = FeeStep::new(&fees, signers.fee_allowance, r);
        let env = Env { params: &params, block, tdh: lists, entry_ordinal: &EntryOrdinal::new() };
        tx::execute_charged(view, &env, &a, &signers.cosigners, &fee).unwrap()
    };
    let recorded = Recorder::new(store.state());
    let outcome = run(&recorded);
    let TxOutcome::Executed(e) = &outcome else { panic!("{op:?}: {outcome:?}") };
    assert_eq!(e.code, want, "{op:?}");
    let charge = e.fee.as_ref().unwrap().charge;
    assert_eq!(charge, byte_price * bytes.len() as u128 + work_price * u128::from(e.ru_used));
    assert!(charge > 0);
    let mut touched = recorded.keys();
    touched.extend(e.diff.keys().cloned());
    let mut witness = store.state().witness(&touched);
    assert_eq!(run(&witness), outcome);
    witness.apply(&e.diff).unwrap();
    let balance = |v: &State| money::balance(v, HolderKind::Principal, &p, &r.currency_asset).unwrap();
    let prior = balance(store.state());
    store.commit(block.height, &e.diff).unwrap();
    assert_eq!(store.state().roots(), witness.roots());
    assert_eq!(balance(store.state()), prior - charge);
    assert_eq!(run(store.state()), TxOutcome::Inadmissible(Reject::header(codes::NONCE, 7)));
}

#[test]
fn signed_handle_changes_survive_the_rule_boundary_and_restarts() {
    let (old, new) = boundary();
    let first = &clock().entries()[20];
    let tick = u64::from(new.slot_ms);
    let start = first.activation_time_ms;
    let before = start - 2 * tick;
    let after = start + tick; // No block at activation.
    let wait = 7 * DAY_MS;
    let prefix_claim = after + tick;
    let take_back = after + 4 * tick;
    let until = take_back + 30 * DAY_MS;
    let (mut state, lists) = world("abcdefgh", None, 0, 1_000);
    let other =
        Principal { kind: Principal::PERSON, status: Principal::ACTIVE, anchor: w2().address(), ..Default::default() };
    typed::put(&mut state, &keys::principal(&Q), &other).unwrap();
    membership::bind(&mut state, &Q, &w2().address(), membership::VIA_IMPORTED, 0, 2, old.ptdh()).unwrap();
    assert_eq!(old.currency_asset, chain_tx::ids::asset_fake6529());
    assert_eq!(old.currency_asset, new.currency_asset);
    for p in [P, Q] {
        money::credit(&mut state, HolderKind::Principal, &p, &old.currency_asset, CASH).unwrap();
    }
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let dir = root.join(format!("handle-replay-{}", std::process::id()));
    fs::create_dir_all(root).unwrap();
    fs::create_dir(&dir).unwrap();
    let seed: Diff = state.entries().unwrap().into_iter().map(|(k, v)| (k, Some(v))).collect();
    FileStore::open(&dir).unwrap().commit(99, &seed).unwrap();
    let release = |name: &str| Op::HandleRelease(HandleRelease { expected_current: name.into() });
    let test = "t-abcdefgh";
    let mut roots = state.roots();
    for (at, who, op, code) in [
        (before, Q, claim(test, ""), codes::BAD_TEXT),
        (before, Q, claim("ordinary", ""), codes::OK),
        (start - tick, P, release("abcdefgh"), codes::OK),
        (after, P, claim("T-abcdefgh", ""), codes::BAD_TEXT),
        (after, P, claim("another", ""), codes::HANDLE_LEVEL_LOW),
        (prefix_claim, P, claim(test, ""), codes::OK),
        (after + 2 * tick, Q, claim("abcdefgh", "ordinary"), codes::HANDLE_RESERVED),
        (after + 3 * tick, Q, claim(test, "ordinary"), codes::HANDLE_TAKEN),
        // P can take back its imported name despite its low level and recent claim.
        (take_back, P, claim("abcdefgh", test), codes::OK),
        (take_back + tick, P, claim(test, "abcdefgh"), codes::HANDLE_RESERVED),
        (before + wait - tick, Q, claim("t-87654321", "ordinary"), codes::HANDLE_CLAIM_WAIT),
        (before + wait, Q, claim("t-87654321", "ordinary"), codes::OK),
        (prefix_claim + wait, P, claim("t-12345678", "abcdefgh"), codes::OK),
        (before + 2 * wait - tick, Q, claim("another", "t-87654321"), codes::HANDLE_CLAIM_WAIT),
        (before + 2 * wait, Q, claim("another", "t-87654321"), codes::OK),
        (until - tick, Q, claim(test, "another"), codes::HANDLE_RESERVED),
        (until, Q, claim(test, "another"), codes::OK),
        (until + tick, Q, release(test), codes::OK),
    ] {
        let mut store = FileStore::open(&dir).unwrap();
        assert_eq!(store.state().roots(), roots);
        step(&mut store, &lists, at, who, &op, code);
        roots = store.state().roots();
        if at == take_back {
            let last: HandleClaimAt = typed::get(store.state(), &keys::handle_claim_at(&P)).unwrap();
            let held: typed::Handle = typed::get(store.state(), &keys::handle(test)).unwrap();
            assert_eq!(last.last_claim_ms, prefix_claim);
            assert_eq!((held.principal_id, held.reserved_until), (ZERO32, until));
        }
    }
    let store = FileStore::open(&dir).unwrap();
    assert_eq!(store.state().roots(), roots);
    assert_eq!(handle_of(store.state()), "t-12345678");
    assert_eq!(policy::bound_to(store.state(), &w1().address()).unwrap(), Some(P));
    assert_eq!(policy::bound_to(store.state(), &w2().address()).unwrap(), Some(Q));
    let held: typed::Handle = typed::get(store.state(), &keys::handle(test)).unwrap();
    assert_eq!(held.reserved_until, until + tick + 30 * DAY_MS);
    drop(store);
    assert_eq!(dir.canonicalize().unwrap().parent(), Some(root.canonicalize().unwrap().as_path()));
    for entry in fs::read_dir(&dir).unwrap() {
        let e = entry.unwrap();
        assert!(e.file_type().unwrap().is_file());
        fs::remove_file(e.path()).unwrap();
    }
    fs::remove_dir(dir).unwrap();
}
