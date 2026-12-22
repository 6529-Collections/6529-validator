//! Isolated test fixture only. No activation and no live account.
#[path = "champion07_fee.rs"]
mod paid;
use chain_exec::{
    membership, money,
    tdh::HeldLists,
    tx,
    typed::{self, Champion, Principal, Provider, ServingKey, ServingKeyOwner},
    Block, EntryOrdinal, Env, Params, TxOutcome,
};
use chain_state::{
    keys::{self, HolderKind},
    records, State,
};
use chain_tx::{
    ai_ops, champion_lifecycle as ch, codes,
    envelope::SignedTx,
    hash::{address_word, B32},
    header::TxHeader,
    rules::Rules,
    schema::Value::{self, Bool, Struct, Uint},
    sig::Native,
    testing::Wallet,
};
const T: u64 = 1_800_000_000_000;
const P: B32 = [17; 32];
const C: B32 = [3; 32];
const N: B32 = [18; 32];
fn rules(version: u32) -> Rules {
    let mut r = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
    for v in 1..=version {
        r.version = v;
        r.define(chain_tx::versions::definition(v).unwrap());
        if let Some(entry) = chain_tx::versions::entry_params(v) {
            r.apply_params(&entry).unwrap();
        }
    }
    r
}
fn world(w: &Wallet, other: &Wallet, r: &Rules) -> State {
    let mut s = State::new();
    typed::put(
        &mut s,
        &keys::identity_import(),
        &typed::IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 2 },
    )
    .unwrap();
    typed::put(
        &mut s,
        &keys::waves_import(),
        &typed::WavesImport { file_hash: [2; 32], count: 1, next: 1, start_ms: 0, done_height: 3 },
    )
    .unwrap();
    for (id, wallet) in [(P, w), (N, other)] {
        let flags = if id == P { chain_tx::champions::PRINCIPAL_FOUNDER } else { 0 };
        typed::put(
            &mut s,
            &keys::principal(&id),
            &Principal { kind: 1, status: Principal::ACTIVE, anchor: wallet.address(), flags, ..Default::default() },
        )
        .unwrap();
        membership::bind(&mut s, &id, &wallet.address(), membership::VIA_JOINED, 0, 1, r.ptdh()).unwrap();
        records::write(&mut s, &keys::receivable(&wallet.address()), vec![]).unwrap();
        money::credit(&mut s, HolderKind::Principal, &id, &r.currency_asset, 100_000_000_000_000_000_000).unwrap();
    }
    typed::put(
        &mut s,
        &keys::principal(&C),
        &Principal {
            kind: 1,
            status: Principal::ACTIVE,
            flags: chain_tx::champions::PRINCIPAL_CHAMPION,
            ..Default::default()
        },
    )
    .unwrap();
    typed::put(
        &mut s,
        &keys::champion(&C),
        &Champion { founder: P, charter_hash: [8; 32], daily_out_cap: 99, ..Default::default() },
    )
    .unwrap();
    s
}
fn provider(s: &mut State, w: &Wallet, valid: bool) {
    let a = address_word(&w.address());
    typed::put(
        s,
        &keys::provider(&a),
        &Provider {
            version: 1,
            status: ai_ops::status::ACTIVE,
            offers: ai_ops::offer::VM,
            keys: (1..=60).collect(),
            next_key_index: 61,
            ..Default::default()
        },
    )
    .unwrap();
    for i in 1..=60 {
        let public = [i as u8; 32];
        let sk =
            ServingKey { public_key: public, active_from: if valid && i == 60 { T } else { T + 100 }, retired_at: 0 };
        typed::put(s, &keys::serving_key(&a, i), &sk).unwrap();
        typed::put(s, &keys::serving_key_owner(&public), &ServingKeyOwner { provider: a, key_index: i }).unwrap();
    }
}
fn try_op(s: &mut State, p: &Params, who: (&Wallet, B32, u64), op: u16, b: Value, want: u16) {
    let (w, principal, nonce) = who;
    let r = &p.rules;
    let env = Env {
        block: Block { height: 100, time_ms: T },
        params: p,
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    let header = TxHeader {
        rule_version: r.version,
        principal,
        key_type: 1,
        key_id: w.key_id(),
        nonce,
        not_before: T - 1000,
        expires_at: T + 60_000,
        fee_mode: 3,
        max_fee: 20_000_000_000_000_000_000,
        max_work: r.max_tx_work,
        ..Default::default()
    };
    let mut t = SignedTx { network_id: r.network_id, header, op_type: op, op_version: 1, body: b, signatures: vec![] };
    t.signatures.push(w.entry(&t.tx_id().unwrap()));
    let bytes = t.encode().unwrap();
    let mut bad = bytes.clone();
    let i = bad.len() - 2;
    bad[i] ^= 1;
    assert!(tx::admit_signed_at(s, &bad, r, &env.block, &Native).is_err());
    assert!(tx::admit_signed_at(s, &bytes, &rules(18), &env.block, &Native).is_err());
    let mut foreign = r.clone();
    foreign.network_id = [0x44; 32];
    assert!(tx::admit_signed_at(s, &bytes, &foreign, &env.block, &Native).is_err());
    let traced = chain_state::state::Recorder::new(&*s);
    let (a, z) = tx::admit_signed_at(&traced, &bytes, r, &env.block, &Native).unwrap();
    if want == 0 {
        paid::check(s, &env, &bytes);
    }
    let out = tx::execute_signed(&traced, &env, &a, &z.cosigners).unwrap();
    let TxOutcome::Executed(done) = out else { panic!("unexpected {out:?}") };
    assert_eq!(done.code, want, "{op:04x} {:x}", done.detail);
    assert!(done.handler_bytes <= 1024 && done.ru_used <= r.max_tx_work);
    println!("CH07 {op:04x} {nonce} {want:04x} {} {} {}", bytes.len(), done.ru_used, done.handler_bytes);
    let reads = traced.keys();
    let mut witness_keys = reads.clone();
    witness_keys.extend(done.diff.keys().cloned());
    let wire = s.witness(&witness_keys).encode_witness();
    let (app, registration) = s.roots();
    let mut witness = State::decode_witness(&wire, &app, &registration).unwrap();
    let env2 = Env { entry_ordinal: &EntryOrdinal::new(), ..env };
    let (a2, z2) = tx::admit_signed_at(&witness, &bytes, r, &env2.block, &Native).unwrap();
    assert_eq!(tx::execute_signed(&witness, &env2, &a2, &z2.cosigners).unwrap(), TxOutcome::Executed(done.clone()));
    if op == ch::RUNNER && nonce == 2 {
        let key = keys::serving_key(&address_word(&w.address()), 60);
        assert!(witness_keys.remove(&key));
        let partial = s.witness(&witness_keys);
        let env3 = Env { entry_ordinal: &EntryOrdinal::new(), ..env };
        assert!(tx::execute_signed(&partial, &env3, &a2, &z2.cosigners).is_err());
    }
    println!("CH07W {op:04x} {nonce} {} {} {} {}", reads.len(), done.diff.len(), wire.len(), done.op_work);
    s.apply(&done.diff).unwrap();
    witness.apply(&done.diff).unwrap();
    assert_eq!(s.roots(), witness.roots());
}
#[test]
fn signed_founder_and_interest_only() {
    let p = Params::new(rules(19));
    assert!(ch::registration(&p.rules));
    let w = Wallet::from_seed(b"07 joint founder synthetic");
    let other = Wallet::from_seed(b"07 joint registered synthetic");
    let mut s = world(&w, &other, &p.rules);
    let resign = || Struct(vec![Value::b32(&C), Uint(0)]);
    let key = keys::founder_resignation(&C);
    try_op(&mut s, &p, (&other, N, 0), ch::RESIGN, resign(), codes::NOT_FOUNDER);
    assert!(!records::exists(&s, &key).unwrap());
    try_op(&mut s, &p, (&w, P, 0), ch::RESIGN, resign(), 0);
    try_op(&mut s, &p, (&w, P, 1), ch::RESIGN, resign(), codes::NOT_FOUNDER);
    assert_eq!(records::read(&s, &key).unwrap(), [Value::b32(&P)]);
    assert_eq!(typed::get::<Champion, _>(&s, &keys::champion(&C)).unwrap().founder, P);
    try_op(&mut s, &p, (&w, P, 2), 0x1137, Struct(vec![Value::b32(&C)]), codes::NOT_FOUNDER);
    let op = chain_tx::ops::Op::ChampionUpdate(chain_tx::champions::ChampionUpdate {
        champion: C,
        fields: chain_tx::champions::UPDATE_PAUSED,
        paused: 1,
        ..Default::default()
    });
    try_op(&mut s, &p, (&w, P, 3), 0x1135, op.to_value(), codes::NOT_FOUNDER);
    assert_eq!(typed::get::<Champion, _>(&s, &keys::champion(&C)).unwrap().paused, 0);
    assert!(!records::exists(&s, &keys::champion_release(&C)).unwrap());
    let role = |v, on| Struct(vec![Value::b32(&C), Uint(v), Bool(on)]);
    provider(&mut s, &other, false);
    try_op(&mut s, &p, (&other, N, 1), ch::RUNNER, role(0, true), codes::TARGET_INACTIVE);
    assert!(!records::exists(&s, &keys::runner_opt_in(&C, &N)).unwrap());
    provider(&mut s, &other, true);
    let next = Uint(u128::from(T / 86_400_000 + 1));
    for (seq, (op, k)) in [
        (ch::RUNNER, keys::runner_opt_in(&C, &N)),
        (ch::WATCHER, keys::watcher(&C, &N)),
        (ch::EXECUTOR, keys::executor(&C, &N)),
    ]
    .into_iter()
    .enumerate()
    {
        let n = 2 + 4 * seq as u64;
        try_op(&mut s, &p, (&other, N, n), op, role(0, true), 0);
        try_op(&mut s, &p, (&other, N, n + 1), op, role(0, false), codes::STALE_VERSION);
        try_op(&mut s, &p, (&other, N, n + 2), op, role(1, true), codes::NO_CHANGE);
        assert_eq!(records::read(&s, &k).unwrap(), [Uint(1), next.clone(), Uint(0), Uint(1)]);
        try_op(&mut s, &p, (&other, N, n + 3), op, role(1, false), 0);
        assert_eq!(records::read(&s, &k).unwrap(), [Uint(2), next.clone(), Uint(0), Uint(0)]);
    }
}
