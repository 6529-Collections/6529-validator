//! Test-clock admission, signatures and execution for AI audit operations.
#[path = "common/charged_preview.rs"]
mod charged_preview;
use chain_exec::handlers::{
    ai_audit::verdict_digest,
    ai_payments::{bond, put_bond, Bond},
};
use chain_exec::{
    membership, money,
    tdh::HeldLists,
    tx,
    typed::{self, ModelEntry, Principal, RatingTotal},
    Block, EntryOrdinal, Env, Params, TxOutcome,
};
use chain_state::{
    keys::{self, HolderKind},
    records, State,
};
use chain_tx::{
    ai_audit::{self, JOIN, UPDATE},
    envelope::SignedTx,
    hash::{Abi, B32, ZERO32},
    header::TxHeader,
    ids::{category_id, derived_id},
    rules::Rules,
    schema::Value,
    sig::Native,
    testing::{SessionKey, Wallet},
};

const P: B32 = [17; 32];
const NET: B32 = [35; 32];
const T: u64 = 1_800_000_000_000;
fn signed(r: &Rules, w: &Wallet, nonce: u64, code: u16, body: Value) -> Vec<u8> {
    signed_by(r, (w, P, nonce), T, code, body)
}
fn signed_by(r: &Rules, (w, principal, nonce): (&Wallet, B32, u64), at: u64, code: u16, body: Value) -> Vec<u8> {
    let header = TxHeader {
        rule_version: r.version,
        principal,
        key_type: 1,
        key_id: w.key_id(),
        nonce,
        not_before: at - 1000,
        expires_at: at + 60_000,
        fee_mode: 3,
        max_fee: 20_000_000_000_000_000_000,
        max_work: r.max_tx_work,
        ..Default::default()
    };
    let mut t = SignedTx { network_id: r.network_id, header, op_type: code, op_version: 1, body, signatures: vec![] };
    t.signatures.push(w.entry(&t.tx_id().unwrap()));
    t.encode().unwrap()
}
fn execute(s: &mut State, env: &Env<'_>, code: u16, bytes: &[u8]) {
    let r = &env.params.rules;
    assert!(bytes.len() <= r.max_tx_bytes);
    charged_preview::check(s, env, bytes);
    let (admitted, signers) = tx::admit_signed_at(s, bytes, r, &env.block, &Native).unwrap();
    let out = tx::execute_signed(s, env, &admitted, &signers.cosigners).unwrap();
    let TxOutcome::Executed(done) = out else { panic!("unexpected outcome {out:?}") };
    assert_eq!(done.code, 0, "op {code:x}, detail {:x}", done.detail);
    assert!(done.ru_used <= r.max_tx_work);
    assert!(done.handler_bytes <= ai_audit::state_bytes(code).unwrap());
    s.apply(&done.diff).unwrap();
}
#[test]
fn signed_auditor_join_and_exit_through_the_combined_clock() {
    let rules = Rules::rule19_devnet(NET);
    let params = Params::lone(rules.clone());
    let env = Env {
        block: Block { height: 100, time_ms: T },
        params: &params,
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    let w = Wallet::from_seed(b"auditor identity test");
    let verify = SessionKey::from_seed(b"panel key test").public_key();
    let mut state = imported();
    typed::put(
        &mut state,
        &keys::principal(&P),
        &Principal { kind: 1, status: Principal::ACTIVE, anchor: w.address(), ..Default::default() },
    )
    .unwrap();
    membership::bind(&mut state, &P, &w.address(), membership::VIA_JOINED, 0, 1, rules.ptdh()).unwrap();
    records::write(&mut state, &keys::receivable(&w.address()), vec![]).unwrap();
    typed::put(
        &mut state,
        &keys::rating_total(1, &P, 1, &category_id("AI auditor")),
        &RatingTotal { sum: 1, raters: 1 },
    )
    .unwrap();
    let models: Vec<_> = (1..=32)
        .map(|i| {
            let id = [i; 32];
            typed::put(&mut state, &keys::model_entry(&id), &ModelEntry { status: 1, ..Default::default() }).unwrap();
            Value::b32(&id)
        })
        .collect();
    money::credit(&mut state, HolderKind::Principal, &P, &rules.currency_asset, 100_000_000_000_000_000_000).unwrap();
    let join =
        signed(&rules, &w, 0, JOIN, Value::Struct(vec![Value::b32(&verify), Value::Uint(19), Value::List(models)]));
    let exit = signed(&rules, &w, 1, UPDATE, Value::Struct(vec![Value::List(vec![]), Value::Uint(1)]));
    assert!(tx::admit_signed_at(&state, &join, &Rules::rule19_preview(NET), &env.block, &Native).is_err());
    let mut altered = join.clone();
    let end = altered.len() - 2;
    altered[end] ^= 1;
    assert!(tx::admit_signed_at(&state, &altered, &rules, &env.block, &Native).is_err());
    let balance = |s: &State| money::balance(s, HolderKind::Principal, &P, &rules.currency_asset).unwrap();
    let before = balance(&state);
    execute(&mut state, &env, JOIN, &join);
    assert_eq!(balance(&state), before - 19);
    execute(&mut state, &env, UPDATE, &exit);
    assert_eq!(balance(&state), before - 19);
    assert_eq!(chain_state::queue::head(&state, chain_state::queue::EXPIRY).unwrap().pending, 1);
}

#[test]
fn twenty_proof_responses_fit_one_signed_transaction() {
    let rules = Rules::rule19_devnet(NET);
    let w = Wallet::from_seed(b"provider proof response test");
    let mut cid = vec![1, 0xb0, 1, 0x12, 32];
    cid.extend([71; 32]);
    let body = |count: u8| {
        Value::Struct(vec![Value::List(
            (1..=count)
                .map(|i| {
                    Value::Struct(vec![
                        Value::b32(&[i; 32]),
                        Value::Uint(1),
                        Value::Uint(65_535),
                        Value::b32(&[101; 32]),
                        Value::Bytes(cid.clone()),
                        Value::Bytes(vec![]),
                    ])
                })
                .collect(),
        )])
    };
    let bytes = signed(&rules, &w, 0, ai_audit::RESPONSE, body(20));
    assert!(bytes.len() <= rules.max_tx_bytes);
    let a = chain_tx::envelope::admit(&bytes, &rules).unwrap();
    assert_eq!(a.tx.body, body(20));
    assert!(ai_audit::check(ai_audit::RESPONSE, &body(21), &a.tx.header, &rules).is_err());
}

fn imported() -> State {
    let mut state = State::new();
    typed::put(
        &mut state,
        &keys::identity_import(),
        &typed::IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 2 },
    )
    .unwrap();
    typed::put(
        &mut state,
        &keys::waves_import(),
        &typed::WavesImport { file_hash: [2; 32], count: 1, next: 1, start_ms: 0, done_height: 3 },
    )
    .unwrap();
    state
}

const DAY: u64 = 86_400_000;
const C: B32 = [91; 32];
const MODEL: B32 = [90; 32];
const CHALLENGER: B32 = [18; 32];
const FUNDS: u128 = 100_000_000_000_000_000_000;

fn transition(s: &mut State, params: &Params, at: u64, account: (&Wallet, B32, u64), code: u16, body: Value) {
    let env = Env {
        block: Block { height: 100 + (at - T) / 30_000, time_ms: at },
        params,
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    let bytes = signed_by(&params.rules, account, at, code, body);
    execute(s, &env, code, &bytes);
}

fn identity(s: &mut State, params: &Params, p: B32) -> Wallet {
    let w = Wallet::from_seed(&p);
    typed::put(
        s,
        &keys::principal(&p),
        &Principal { kind: 1, status: Principal::ACTIVE, anchor: w.address(), ..Default::default() },
    )
    .unwrap();
    membership::bind(s, &p, &w.address(), membership::VIA_JOINED, 0, 1, params.rules.ptdh()).unwrap();
    records::write(s, &keys::receivable(&w.address()), vec![]).unwrap();
    money::credit(s, HolderKind::Principal, &p, &params.currency_asset, FUNDS).unwrap();
    w
}

fn cid() -> Value {
    let mut cid = vec![1, 0x55, 0x12, 32];
    cid.extend([9; 32]);
    Value::Bytes(cid)
}

fn register(s: &mut State, params: &Params) -> Wallet {
    let w = identity(s, params, P);
    let a = chain_tx::ai_models::AuditRef {
        int_files_root: [1; 32],
        int_spec_sha256: [2; 32],
        intref_build: [3; 32],
        commit_scheme: 1,
        prover_config_root: [4; 32],
        max_context: 1024,
        decode_modes: 1,
        proof_kinds: vec![1],
    };
    typed::put(s, &keys::model_entry(&MODEL), &ModelEntry { status: 1, audit_ref: vec![a], ..Default::default() })
        .unwrap();
    let provider = w.key_id();
    typed::put(s, &keys::provider(&provider), &typed::Provider { status: 1, version: 1, ..Default::default() })
        .unwrap();
    put_bond(
        s,
        &provider,
        &params.currency_asset,
        &Bond { bond: 100, bond_required: 100, status: 1, ..Default::default() },
    )
    .unwrap();
    money::credit(s, HolderKind::Bond, &provider, &params.currency_asset, 100).unwrap();
    for i in 40..75 {
        let p = [i; 32];
        let auditor = identity(s, params, p);
        typed::put(s, &keys::rating_total(1, &p, 1, &category_id("AI auditor")), &RatingTotal { sum: 1, raters: 1 })
            .unwrap();
        let verify = SessionKey::from_seed(&p).public_key();
        transition(
            s,
            params,
            T,
            (&auditor, p, 0),
            JOIN,
            Value::Struct(vec![Value::b32(&verify), Value::Uint(5), Value::List(vec![Value::b32(&MODEL)])]),
        );
    }
    transition(
        s,
        params,
        T,
        (&w, P, 0),
        ai_audit::REGISTER,
        Value::Struct(vec![Value::b32(&MODEL), Value::Uint(2), Value::b32(&C), cid()]),
    );
    w
}

fn ballot(
    s: &mut State,
    params: &Params,
    start: u64,
    round: u8,
    vote: u8,
    previous: &[B32],
    (id, proof): (B32, B32),
) -> (Vec<B32>, Value) {
    let epoch = params.epochs.epoch_at(start) + 2;
    chain_state::randao::block_end(s, epoch, &[42; 32], epoch).unwrap();
    // All members have zero TDH, so the fallback uses unique draws in order.
    let mut panel = vec![];
    let size = if round == 4 { 21 } else { 7 };
    for i in 0..size * 64 {
        let h =
            Abi::tagged("6529.AI.Panel.v1").bytes32(&[42; 32]).bytes32(&id).uint(round.into()).uint(i as u128).hash();
        let pos = h.into_iter().fold(0usize, |r, b| (256 * r + usize::from(b)) % 35);
        let p = [40 + pos as u8; 32];
        if !previous.contains(&p) && !panel.contains(&p) {
            panel.push(p);
        }
        if panel.len() == size {
            break;
        }
    }
    assert_eq!(panel.len(), size);
    let n = if round == 4 { 15 } else { 5 };
    let msg = verdict_digest(&NET, &id, round, vote, &proof, start);
    let signatures = panel[..n].iter().map(|p| Value::Bytes(SessionKey::from_seed(p).sign(&msg).to_vec())).collect();
    let item = Value::Struct(vec![
        Value::b32(&id),
        Value::Uint(round.into()),
        Value::List(vec![Value::Uint(vote.into()); n]),
        Value::Uint((1 << n) - 1),
        Value::List(signatures),
    ]);
    (panel, Value::Struct(vec![Value::List(vec![item])]))
}

fn attested() -> (Params, State, Wallet, Wallet, u64) {
    let params = Params::lone(Rules::rule19_devnet(NET));
    let mut s = imported();
    let w = register(&mut s, &params);
    let challenger = identity(&mut s, &params, CHALLENGER);
    let id = derived_id(&C, 2, 0x1207);
    let (previous, votes) = ballot(&mut s, &params, T, 1, 5, &[], (id, C));
    transition(&mut s, &params, T + DAY, (&w, P, 1), ai_audit::VERDICT, votes);
    transition(&mut s, &params, T + DAY, (&w, P, 2), ai_audit::APPEAL, Value::Struct(vec![Value::b32(&id)]));
    let (_, votes) = ballot(&mut s, &params, T + DAY, 4, 4, &previous, (id, C));
    let t = T + 2 * DAY;
    transition(&mut s, &params, t, (&w, P, 3), ai_audit::VERDICT, votes);
    (params, s, w, challenger, t)
}
#[test]
fn signed_commitment_appeal_retirement_and_challenge() {
    let (params, mut s, w, challenger, t) = attested();
    let id = derived_id(&C, 2, 0x1207);
    transition(&mut s, &params, t, (&w, P, 4), ai_audit::RETIRE, Value::Struct(vec![Value::Uint(2)]));
    let challenge = Value::Struct(vec![Value::Uint(3), Value::Bytes(vec![]), Value::Bytes(vec![]), Value::b32(&C)]);
    transition(&mut s, &params, t, (&challenger, CHALLENGER, 0), ai_audit::CHALLENGE, challenge);
    let (_, votes) = ballot(&mut s, &params, t, 4, 5, &[], (id, C));
    transition(&mut s, &params, t + DAY, (&w, P, 5), ai_audit::VERDICT, votes);
    let asset = &params.currency_asset;
    let b = bond(&s, &w.key_id(), asset).unwrap();
    assert_eq!((b.open_audits, b.bond, b.status), (0, 50, 3));
    assert_eq!(money::balance(&s, HolderKind::Bond, &w.key_id(), asset).unwrap(), 50);
    assert_eq!(money::balance(&s, HolderKind::Principal, &CHALLENGER, asset).unwrap(), FUNDS + 25);
}

fn receipt(s: &mut State, w: &Wallet, at: u64) -> (B32, Value) {
    use chain_tx::schema::Ty;
    let k = SessionKey::from_seed(b"synthetic receipt");
    typed::put(
        s,
        &keys::serving_key(&w.key_id(), 0),
        &typed::ServingKey { public_key: k.public_key(), active_from: 1, retired_at: 0 },
    )
    .unwrap();
    let reg = ai_audit::signed_types();
    let mut v: Vec<_> = reg
        .fields("AiReceipt")
        .unwrap()
        .iter()
        .map(|(_, t)| match t {
            Ty::BytesN(_) => Value::b32(&ZERO32),
            _ => Value::Uint(0),
        })
        .collect();
    v[0] = Value::Uint(1);
    v[1] = Value::b32(&w.key_id());
    v[3] = Value::Uint((at / (DAY / 24) - 1).into());
    v[8] = Value::b32(&MODEL);
    v[9] = Value::Uint(2);
    v[17] = Value::b32(&[8; 32]);
    v[18] = Value::Uint(4);
    v[19] = Value::Uint(3);
    v[27] = Value::Uint(1);
    let v = Value::Struct(v);
    let bytes = reg.encode_vec(&Ty::Struct("AiReceipt"), &v).unwrap();
    let hash = ai_audit::digest(&NET, &reg.hash_struct("AiReceipt", &v).unwrap());
    let challenge = Value::Struct(vec![
        Value::Uint(1),
        Value::Bytes(bytes),
        Value::Bytes(k.sign(&hash).to_vec()),
        Value::b32(&ZERO32),
    ]);
    (derived_id(&hash, 1, 0x1207), challenge)
}

#[test]
fn signed_receipt_challenge_response_and_verdict() {
    let (params, mut s, w, challenger, t) = attested();
    let (id, challenge) = receipt(&mut s, &w, t);
    transition(&mut s, &params, t, (&challenger, CHALLENGER, 0), ai_audit::CHALLENGE, challenge);
    let proof = [92; 32];
    let item = Value::Struct(vec![
        Value::b32(&id),
        Value::Uint(1),
        Value::Uint(2),
        Value::b32(&proof),
        cid(),
        Value::Bytes(vec![]),
    ]);
    let response = Value::Struct(vec![Value::List(vec![item])]);
    transition(&mut s, &params, t, (&w, P, 4), ai_audit::RESPONSE, response);
    let (previous, votes) = ballot(&mut s, &params, t, 1, 1, &[], (id, proof));
    transition(&mut s, &params, t + DAY / 4, (&w, P, 5), ai_audit::VERDICT, votes);
    transition(
        &mut s,
        &params,
        t + DAY / 4,
        (&challenger, CHALLENGER, 1),
        ai_audit::APPEAL,
        Value::Struct(vec![Value::b32(&id)]),
    );
    let (_, votes) = ballot(&mut s, &params, t + DAY / 4, 4, 2, &previous, (id, proof));
    transition(&mut s, &params, t + DAY / 2, (&w, P, 6), ai_audit::VERDICT, votes);
    let b = bond(&s, &w.key_id(), &params.currency_asset).unwrap();
    assert_eq!((b.open_audits, b.bond), (0, 75));
}
