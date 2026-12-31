use super::*;
use crate::{
    handlers::testkit::{code_of, cx, env, BLOCK},
    params::Params,
};
use chain_state::State;
use chain_tx::{header::TxHeader, rules::Rules};
fn params() -> Params {
    Params::new(Rules::rule19_preview([0x43; 32]))
}
fn id(v: u8) -> B32 {
    address_word(&[v; 20])
}
fn call(s: &mut State, who: u8, code: u16, values: Vec<Value>) -> Result<(), Fail> {
    let h = TxHeader { key_type: 1, key_id: id(who), rule_version: 19, ..TxHeader::default() };
    let signer = Signer::PreIdentity { address: [who; 20] };
    run(s, &cx(&h, &signer, &params()), code, &Value::Struct(values))
}
fn item(s: &mut State, id: B32, kind: u16, time_ms: u64) -> Result<(), ExecError> {
    let mut e = env();
    e.block.time_ms = time_ms;
    run_item(s, &Item { kind, due_time: time_ms, object_ref: id, data: vec![] }, &Env { params: &params(), ..e })
}
fn world() -> State {
    let mut s = State::new();
    typed::put(&mut s, &keys::provider(&id(1)), &Provider { status: 1, version: 1, ..Provider::default() }).unwrap();
    money::credit(&mut s, H::Address, &id(1), &params().currency_asset, 100).unwrap();
    s
}
#[test]
fn withdrawal_honours_the_remaining_requirement_and_open_audits() {
    let mut s = world();
    let p = id(1);
    assert_eq!(code_of(call(&mut s, 2, 0x1006, vec![Value::Uint(10)])), codes::NOT_FOUND);
    assert_eq!(code_of(call(&mut s, 1, 0x1006, vec![Value::Uint(101)])), codes::INSUFFICIENT_BALANCE);
    call(&mut s, 1, 0x1006, vec![Value::Uint(80)]).unwrap();
    call(&mut s, 1, 0x1008, vec![Value::Uint(75)]).unwrap();
    assert_eq!(code_of(call(&mut s, 1, 0x1008, vec![Value::Uint(1)])), 0x3052);
    let mut b = bond(&s, &p, &params().currency_asset).unwrap();
    b.bond_required = 15;
    b.open_audits = 1;
    put_bond(&mut s, &p, &params().currency_asset, &b).unwrap();
    let t = BLOCK.time_ms + EXIT_DELAY;
    item(&mut s, p, RELEASE, t).unwrap();
    b = bond(&s, &p, &params().currency_asset).unwrap();
    assert_eq!((b.withdraw_at, b.bond), (t + DAY, 80));
    b.open_audits = 0;
    put_bond(&mut s, &p, &params().currency_asset, &b).unwrap();
    item(&mut s, p, RELEASE, t + DAY).unwrap();
    item(&mut s, p, RELEASE, t + DAY).unwrap();
    assert_eq!(money::balance(&s, H::Address, &p, &params().currency_asset).unwrap(), 85);
    assert_eq!(bond(&s, &p, &params().currency_asset).unwrap().bond, 15);
}
#[test]
fn exit_retires_keys_and_cancels_a_pending_withdrawal() {
    let mut s = world();
    let p = id(1);
    let mut rec = typed::get::<Provider, _>(&s, &keys::provider(&p)).unwrap();
    rec.keys = vec![7];
    typed::put(&mut s, &keys::provider(&p), &rec).unwrap();
    typed::put(&mut s, &keys::serving_key(&p, 7), &ServingKey { public_key: [3; 32], active_from: 1, retired_at: 0 })
        .unwrap();
    call(&mut s, 1, 0x1006, vec![Value::Uint(80)]).unwrap();
    call(&mut s, 1, 0x1008, vec![Value::Uint(1)]).unwrap();
    let mut b = bond(&s, &p, &params().currency_asset).unwrap();
    b.last_retired = BLOCK.time_ms;
    put_bond(&mut s, &p, &params().currency_asset, &b).unwrap();
    call(&mut s, 1, 0x1007, vec![]).unwrap();
    assert_eq!(code_of(call(&mut s, 1, 0x1006, vec![Value::Uint(1)])), 0x3013);
    let key = typed::get::<ServingKey, _>(&s, &keys::serving_key(&p, 7)).unwrap();
    assert_eq!(key.retired_at, (BLOCK.time_ms / HOUR + 1) * HOUR);
    item(&mut s, p, RELEASE, BLOCK.time_ms + EXIT_DELAY).unwrap();
    assert_eq!(bond(&s, &p, &params().currency_asset).unwrap().bond, 80);
    item(&mut s, p, RELEASE, BLOCK.time_ms + 30 * DAY).unwrap();
    assert_eq!(bond(&s, &p, &params().currency_asset).unwrap().status, 5);
    assert_eq!(money::balance(&s, H::Address, &p, &params().currency_asset).unwrap(), 100);
}
use crate::handlers::{ai_channels as handler, testkit::TX_ID};
use chain_tx::{ai_channels as channels, testing::SessionKey};
use Value::{List as L, Struct as S, Uint as N};
const UNIT: u128 = 10u128.pow(18);
fn at(s: &mut State, who: u8, time_ms: u64, code: u16, values: Vec<Value>) -> Result<(), Fail> {
    let h = TxHeader { key_type: 1, key_id: id(who), rule_version: 19, ..TxHeader::default() };
    let signer = Signer::PreIdentity { address: [who; 20] };
    let block = crate::params::Block { time_ms, ..BLOCK };
    run(s, &Cx { block: &block, ..cx(&h, &signer, &params()) }, code, &S(values))
}
fn payer() -> State {
    let mut s = world();
    money::credit(&mut s, H::Address, &id(2), &params().currency_asset, 100 * UNIT).unwrap();
    s
}
fn key_value(k: &SessionKey, channel: bool) -> Value {
    let t = if channel { 0 } else { BLOCK.time_ms + 40 * DAY };
    S(vec![
        N(2),
        Value::b32(&k.public_key()),
        N(t.into()),
        N(if channel { 0 } else { 12 * UNIT }),
        N((t / 1000).into()),
    ])
}
fn signer_key() -> SessionKey {
    SessionKey::from_seed(b"payment fixture")
}
fn fund(s: &mut State) -> B32 {
    let f = vec![
        Value::b32(&[0; 32]),
        Value::b32(&params().currency_asset),
        N(2 * UNIT),
        N(2 * UNIT),
        L(vec![key_value(&signer_key(), false)]),
        L(vec![Value::b32(&id(1)), Value::b32(&id(3))]),
    ];
    call(s, 2, 0x1018, f).unwrap();
    chain_tx::ids::object_id(&TX_ID, 0, 0x120b)
}
fn balance(s: &State, k: H, id: &B32) -> u128 {
    money::balance(s, k, id, &params().currency_asset).unwrap()
}
#[test]
fn deposit_only_its_owner_can_top_up_unlock_and_withdraw_after_delay() {
    let mut s = payer();
    let d = fund(&mut s);
    let v = Value::b32(&d);
    let top = |amount| vec![v.clone(), Value::b32(&params().currency_asset), N(amount), N(0), L(vec![]), L(vec![])];
    assert_eq!(code_of(call(&mut s, 1, 0x1018, top(1))), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(code_of(call(&mut s, 2, 0x1018, top(47 * UNIT))), 0x3026);
    call(&mut s, 2, 0x1018, top(UNIT)).unwrap();
    assert_eq!(balance(&s, H::PayerDeposit, &d), 3 * UNIT);
    assert_eq!(code_of(call(&mut s, 1, 0x1019, vec![v.clone()])), codes::NOT_AUTHORIZED_FOR_OBJECT);
    call(&mut s, 2, 0x1019, vec![v.clone()]).unwrap();
    assert_eq!(code_of(call(&mut s, 2, 0x1018, top(1))), 0x3056);
    let at_ms = BLOCK.time_ms + 7 * DAY;
    assert_eq!(code_of(at(&mut s, 2, at_ms - 1, 0x101a, vec![v.clone()])), 0x3056);
    at(&mut s, 2, at_ms, 0x101a, vec![v.clone()]).unwrap();
    assert_eq!(balance(&s, H::Address, &id(2)), 100 * UNIT);
    assert_eq!(balance(&s, H::TicketReserve, &d), 0);
    assert_eq!(code_of(at(&mut s, 2, at_ms, 0x101a, vec![v])), codes::NOT_FOUND);
}
fn ticket(d: B32, face: u128, minimum: u128, win: bool) -> (Value, B32) {
    let mut t = wire::Ticket {
        id: d,
        provider: id(1),
        face,
        minimum,
        prob: 1 << 62,
        nonce: 0,
        expires: BLOCK.time_ms + 2 * DAY,
        receipt: [3; 32],
        rand: [4; 32],
        index: 0,
        sig: vec![],
    };
    for nonce in 1..100 {
        t.nonce = nonce;
        let digest = t.digest(&params().network_id);
        t.sig = signer_key().sign(&digest).to_vec();
        if t.wins() == win {
            return (
                S(vec![
                    Value::b32(&d),
                    Value::b32(&id(1)),
                    N(face),
                    N(minimum),
                    N(t.prob.into()),
                    N(t.nonce.into()),
                    N(t.expires.into()),
                    Value::b32(&t.receipt),
                    Value::b32(&t.rand),
                    N(0),
                    Value::Bytes(t.sig),
                ]),
                digest,
            );
        }
    }
    panic!("no ticket for fixture")
}
#[test]
fn ticket_reserve_share_batch_rollback_replay_and_settlement() {
    let mut s = payer();
    let d = fund(&mut s);
    let (winning, digest) = ticket(d, 4 * UNIT, 3 * UNIT, true);
    let (losing, _) = ticket(d, UNIT, 0, false);
    let (short, _) = ticket(d, 4 * UNIT, 4 * UNIT, true);
    assert_eq!(code_of(call(&mut s, 1, 0x101b, vec![L(vec![short])])), codes::INSUFFICIENT_BALANCE);
    assert_eq!(code_of(call(&mut s, 1, 0x101b, vec![L(vec![winning.clone(), losing])])), 0x3057);
    assert_eq!(balance(&s, H::PayerDeposit, &d), 2 * UNIT);
    assert_eq!(balance(&s, H::TicketReserve, &d), 2 * UNIT);
    call(&mut s, 1, 0x101b, vec![L(vec![winning.clone()])]).unwrap();
    assert_eq!(balance(&s, H::Address, &id(1)), 100 + 3 * UNIT);
    assert_eq!(balance(&s, H::TicketReserve, &d), UNIT);
    assert_eq!(code_of(call(&mut s, 1, 0x101b, vec![L(vec![winning])])), codes::TICKET_USED);
    item(&mut s, d, deposits::SETTLE, BLOCK.time_ms + DAY - 1).unwrap();
    assert_eq!(balance(&s, H::TicketReserve, &d), UNIT);
    item(&mut s, d, deposits::SETTLE, BLOCK.time_ms + DAY).unwrap();
    assert_eq!(balance(&s, H::Address, &id(2)), 97 * UNIT);
    item(&mut s, digest, deposits::EXPIRE, BLOCK.time_ms + 2 * DAY).unwrap();
    assert!(s.get(&key(0x121a, &params().currency_asset, &digest)).unwrap().is_some());
    item(&mut s, digest, deposits::EXPIRE, BLOCK.time_ms + 3 * DAY).unwrap();
    assert!(s.get(&key(0x121a, &params().currency_asset, &digest)).unwrap().is_none());
}
#[test]
fn deposit_key_removal_at_the_grace_boundary() {
    let mut s = payer();
    let d = fund(&mut s);
    let (t, _) = ticket(d, UNIT, 1, true);
    call(&mut s, 2, 0x1016, vec![N(2), Value::b32(&d), L(vec![]), L(vec![N(0)])]).unwrap();
    let mut later = s.copy_full();
    at(&mut s, 1, BLOCK.time_ms + DAY - 1, 0x101b, vec![L(vec![t.clone()])]).unwrap();
    assert_eq!(code_of(at(&mut later, 1, BLOCK.time_ms + DAY, 0x101b, vec![L(vec![t])])), 0x3025);
}
fn with_cx<T>(who: u8, time_ms: u64, f: impl FnOnce(&Cx<'_>) -> T) -> T {
    let h = TxHeader { key_type: 1, key_id: id(who), rule_version: 19, ..TxHeader::default() };
    let signer = Signer::PreIdentity { address: [who; 20] };
    let block = crate::params::Block { time_ms, ..BLOCK };
    f(&Cx { block: &block, ..cx(&h, &signer, &params()) })
}
#[test]
fn channel_topup_rotates_keys_rejects_stale_settles_and_refunds_once() {
    let mut s = payer();
    let now = BLOCK.time_ms;
    typed::put(
        &mut s,
        &keys::provider(&id(1)),
        &Provider { version: 1, status: 1, offers: 1, keys: vec![0], ..Provider::default() },
    )
    .unwrap();
    let o = channels::ChannelOpen {
        provider: id(1),
        amount: UNIT,
        expires_at: now + 10 * DAY,
        key_type: 2,
        key: signer_key().public_key(),
    };
    with_cx(2, now, |c| handler::open(&mut s, c, &o)).unwrap();
    let ch = channels::channel_id(&TX_ID);
    let v = Value::b32(&ch);
    let end = now + 11 * DAY;
    let top = vec![v.clone(), N(UNIT), N(end.into()), N((end / 1000).into())];
    assert_eq!(code_of(call(&mut s, 1, 0x1011, top.clone())), codes::NOT_AUTHORIZED_FOR_OBJECT);
    call(&mut s, 2, 0x1011, top).unwrap();
    assert_eq!(balance(&s, H::Channel, &ch), 2 * UNIT);
    let other = SessionKey::from_seed(b"rotation fixture");
    call(&mut s, 2, 0x1016, vec![N(1), v.clone(), L(vec![key_value(&other, true)]), L(vec![N(0)])]).unwrap();
    let mut claim = channels::ChannelClaim {
        channel_id: ch,
        cumulative: UNIT,
        increase: UNIT,
        seq: 1,
        last_receipt: [0; 32],
        issued_at: now,
        signature: vec![],
    };
    let digest = channels::voucher_digest(&params().network_id, &id(1), &claim).unwrap();
    claim.signature = signer_key().sign(&digest).to_vec();
    assert_eq!(code_of(with_cx(1, now + DAY, |c| handler::claim(&mut s, c, &claim))), codes::BAD_VOUCHER_SIG);
    claim.signature = other.sign(&digest).to_vec();
    let mut switched = s.copy_full();
    let mut r = params().rules;
    let old = r.currency_asset;
    r.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    r.currency_asset = chain_tx::ids::asset_6529();
    let next = Params::new(r);
    let h = TxHeader {
        key_type: 1,
        key_id: id(1),
        rule_version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION,
        ..TxHeader::default()
    };
    let signer = Signer::PreIdentity { address: [1; 20] };
    assert_eq!(code_of(handler::claim(&mut switched, &cx(&h, &signer, &next), &claim)), codes::CHANNEL_STATE);
    typed::put(
        &mut switched,
        &keys::asset(&old),
        &typed::Asset { kind: 1, decimals: 18, issued: 100 * UNIT, ..typed::Asset::default() },
    )
    .unwrap();
    let switched_due = end + next.ch_grace;
    let e = Env { params: &next, block: crate::params::Block { time_ms: switched_due, ..BLOCK }, ..env() };
    let it = handler::settle_item(&ch, switched_due);
    assert_eq!(handler::settle(&mut switched, &it, &e).unwrap(), 2);
    assert_eq!(handler::settle(&mut switched, &it, &e).unwrap(), 1);
    assert_eq!(typed::get::<typed::Asset, _>(&switched, &keys::asset(&old)).unwrap().burned, 2 * UNIT);
    assert_eq!(balance(&switched, H::Address, &id(2)), 98 * UNIT);
    assert_eq!(balance(&switched, H::Channel, &ch), 0);
    with_cx(1, now + DAY, |c| handler::claim(&mut s, c, &claim)).unwrap();
    assert_eq!(bond(&s, &id(1), &params().currency_asset).unwrap().exposure, UNIT);
    at(&mut s, 1, now + DAY, 0x1014, vec![v]).unwrap();
    // Starting the close leaves the unpaid amount reserved until settlement.
    let cover = |s: &State| bond(s, &id(1), &params().currency_asset).unwrap().exposure;
    assert_eq!(cover(&s), UNIT);
    assert_eq!(balance(&s, H::Channel, &ch), UNIT);
    let settle = |s: &mut State, at: u64| {
        handler::settle(
            s,
            &handler::settle_item(&ch, at),
            &Env { params: &params(), block: crate::params::Block { time_ms: now + 14 * DAY, ..BLOCK }, ..env() },
        )
        .unwrap()
    };
    assert_eq!(settle(&mut s, end), 1);
    assert_eq!(cover(&s), UNIT);
    assert_eq!(balance(&s, H::Channel, &ch), UNIT);
    assert_eq!(balance(&s, H::Address, &id(2)), 98 * UNIT);
    assert_eq!(settle(&mut s, now + 2 * DAY), 2);
    assert_eq!(bond(&s, &id(1), &params().currency_asset).unwrap().exposure, 0);
    assert_eq!(balance(&s, H::Channel, &ch), 0);
    let settled = s.roots();
    assert_eq!(settle(&mut s, now + 2 * DAY), 1);
    assert_eq!(s.roots(), settled);
    assert_eq!(cover(&s), 0);
    assert_eq!(balance(&s, H::Address, &id(2)), 99 * UNIT);
    assert_eq!(balance(&s, H::Address, &id(1)), 100 + UNIT);
}
#[test]
fn reserved_and_non_wallet_forms_never_authorize() {
    let mut s = world();
    for op in [0x1009, 0x1010, 0x1012, 0x1013, 0x1015, 0x1017, 0x101c] {
        assert!(wire::fields(op).is_none());
        assert_eq!(code_of(call(&mut s, 1, op, vec![])), codes::UNKNOWN_OP);
    }
    let h = TxHeader { rule_version: 19, principal: [1; 32], key_type: 1, key_id: id(1), ..TxHeader::default() };
    assert_eq!(wire::check(0x1007, &S(vec![]), &h, &params().rules).unwrap_err().code, codes::HEADER_RULE);
    assert!(!wire::preview(&Rules::v1([0; 32])));
}

// A and C1 payment vectors with the first successful body of each kind.
#[test]
fn payment_bodies_match_the_reference_bytes_and_ticket_digest() {
    use chain_tx::schema::{Registry, Ty};
    fn hex(v: &serde_json::Value) -> Vec<u8> {
        let s = v.as_str().unwrap();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
    let vectors: Vec<serde_json::Value> = serde_json::from_str(include_str!("wire.json")).unwrap();
    assert_eq!(vectors.len(), 7);
    for case in vectors {
        let code = case["code"].as_u64().unwrap() as u16;
        let mut schemas = wire::nested();
        schemas.push(("Fixture", wire::fields(code).unwrap()));
        let reg = Registry::with_structs(schemas);
        let ty = Ty::Struct("Fixture");
        let bytes = hex(&case["ce"]);
        let mut reader = Reader::new(&bytes);
        let v = reg.decode(&ty, &mut reader).unwrap();
        reader.finish().unwrap();
        assert_eq!(reg.encode_vec(&ty, &v).unwrap(), bytes);
        let domain = hex(&case["network"]).try_into().unwrap();
        let mut r = Rules::rule19_preview(domain);
        if code == 0x1018 {
            r.currency_asset = v.as_struct().unwrap()[1].as_b32().unwrap()
        }
        let h = TxHeader {
            rule_version: 19,
            key_type: 1,
            key_id: if code == 0x101b { hex(&case["provider"]).try_into().unwrap() } else { id(9) },
            ..TxHeader::default()
        };
        // Published vector bytes and digest keep their domain. It is not a
        // permitted local network. Validate the decoded shape on the test chain.
        assert_eq!(wire::parse(code, &v, &h, &r).unwrap_err().code, codes::RULE_VERSION_NOT_ACCEPTED);
        let r = params().rules;
        let checked = if code == 0x1018 {
            let mut f = v.as_struct().unwrap().to_vec();
            f[1] = Value::b32(&r.currency_asset);
            Value::Struct(f)
        } else {
            v
        };
        let op = wire::parse(code, &checked, &h, &r).unwrap();
        if let wire::Payment::Redeem(items) = op {
            assert!(items[0].wins());
            assert_eq!(items[0].digest(&domain).to_vec(), hex(&case["digest"]));
        }
    }
}

#[test]
fn malformed_key_precedes_terms_and_scope_is_a_set() {
    use chain_tx::{codes::Reject, schema::Ty};
    let h = TxHeader { rule_version: 19, key_type: 1, key_id: id(1), ..TxHeader::default() };
    let first = key_value(&signer_key(), true);
    let second = S(vec![N(2), Value::b32(&[0; 32]), N(0), N(0), N(0)]);
    let body = S(vec![N(2), Value::b32(&id(2)), L(vec![first, second]), L(vec![])]);
    assert_eq!(wire::check(0x1016, &body, &h, &params().rules), Err(Reject::field(codes::FIELD_RULE, 3, 2)));
    assert!(matches!(wire::fields(0x1018).unwrap()[5].1, Ty::Set(_, 8)));
}

#[test]
fn payment_headers_and_new_funds_follow_the_tagged_currency_switch() {
    let mut r = params().rules;
    let mut h = TxHeader { rule_version: 19, key_type: 1, key_id: id(1), ..TxHeader::default() };
    let topup = |asset: B32| S(vec![Value::b32(&id(2)), Value::b32(&asset), N(1), N(0), L(vec![]), L(vec![])]);
    let old = topup(r.currency_asset);
    wire::check(0x1018, &old, &h, &r).unwrap();
    r.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    r.currency_asset = chain_tx::ids::asset_6529();
    let new = topup(r.currency_asset);
    assert_eq!(wire::check(0x1018, &new, &h, &r).unwrap_err().code, codes::RULE_VERSION_NOT_ACCEPTED);
    h.rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    assert_eq!(wire::check(0x1018, &old, &h, &r).unwrap_err().code, codes::FIELD_RULE);
    wire::check(0x1018, &new, &h, &r).unwrap();
    r.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION + 1;
    assert!(!wire::preview(&r));
    let mut ordinary = Rules::v1([0; 32]);
    ordinary.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    assert!(!wire::preview(&ordinary));
}

#[test]
fn retired_bonds_and_refunds_do_not_move_new_money() {
    let mut s = payer();
    let d = fund(&mut s);
    call(&mut s, 1, 0x1006, vec![N(80)]).unwrap();
    call(&mut s, 1, 0x1008, vec![N(20)]).unwrap();
    let old = params().currency_asset;
    let mut r = params().rules;
    r.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    r.currency_asset = chain_tx::ids::asset_6529();
    let new = r.currency_asset;
    let p = Params::new(r);
    money::credit(&mut s, H::Address, &id(1), &new, 100).unwrap();
    let h = TxHeader {
        key_type: 1,
        key_id: id(1),
        rule_version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION,
        ..TxHeader::default()
    };
    let signer = Signer::PreIdentity { address: [1; 20] };
    run(&mut s, &cx(&h, &signer, &p), 0x1006, &S(vec![N(30)])).unwrap();
    run(&mut s, &cx(&h, &signer, &p), 0x1008, &S(vec![N(10)])).unwrap();
    let mut e = env();
    e.block.time_ms = BLOCK.time_ms + EXIT_DELAY;
    for (kind, object_ref) in [(RELEASE, id(1)), (deposits::SETTLE, d)] {
        run_item(&mut s, &Item { kind, object_ref, due_time: e.block.time_ms, data: vec![] }, &Env { params: &p, ..e })
            .unwrap();
    }
    assert_eq!(bond(&s, &id(1), &old).unwrap().bond, 80);
    assert_eq!(bond(&s, &id(1), &new).unwrap().bond, 30);
    assert_eq!(money::balance(&s, H::Address, &id(1), &new).unwrap(), 70);
    assert!(s.get(&key(0x1219, &new, &d)).unwrap().is_none());
    assert!(s.get(&key(0x1213, &new, &id(2))).unwrap().is_none());
    e.block.time_ms += DAY;
    for (currency, expected) in [(old, 30), (new, 20)] {
        let ran = queue::run(&mut s, queue::EXPIRY, e.block.time_ms, 1, 80_000, item_cost, |s, i| {
            assert_eq!(i.data, currency);
            run_item(s, &i, &Env { params: &p, ..e })
        })
        .unwrap();
        assert_eq!(ran.len(), 1);
        assert_eq!(bond(&s, &id(1), &new).unwrap().bond, expected);
    }
}

#[test]
fn queue_replay_and_bad_signatures_preserve_the_roots() {
    let mut s = payer();
    let d = fund(&mut s);
    let (t, digest) = ticket(d, 4 * UNIT, 3 * UNIT, true);
    let before = s.roots();
    let h = TxHeader { key_type: 1, key_id: id(1), rule_version: 19, ..TxHeader::default() };
    let signer = Signer::PreIdentity { address: [1; 20] };
    let wrong = Params::new(Rules::rule19_preview([0x44; 32]));
    let body = S(vec![L(vec![t.clone()])]);
    assert_eq!(code_of(run(&mut s, &cx(&h, &signer, &wrong), 0x101b, &body)), codes::BAD_VOUCHER_SIG);
    assert_eq!(before, s.roots());
    let (loser, _) = ticket(d, UNIT, 0, false);
    assert_eq!(code_of(call(&mut s, 1, 0x101b, vec![L(vec![t.clone(), loser])])), 0x3057);
    assert_eq!(before, s.roots());
    let mut replica = s.copy_full();
    for state in [&mut s, &mut replica] {
        call(state, 1, 0x101b, vec![L(vec![t.clone()])]).unwrap();
        assert_eq!(queue::head(state, queue::EXPIRY).unwrap().pending, 2);
        let drive = |state: &mut State, now: u64| {
            let e = Env { params: &params(), block: crate::params::Block { time_ms: now, ..BLOCK }, ..env() };
            queue::run(state, queue::EXPIRY, now, 10, 80_000, item_cost, |s, i| run_item(s, &i, &e)).unwrap().len()
        };
        assert_eq!(drive(state, BLOCK.time_ms + DAY), 0);
        let now = BLOCK.time_ms + 4 * DAY;
        assert_eq!(drive(state, now), 1);
        assert_eq!(balance(state, H::Address, &id(2)), 97 * UNIT);
        let key = key(0x121a, &params().currency_asset, &digest);
        assert!(state.get(&key).unwrap().is_some());
        assert_eq!(drive(state, now), 1);
        assert!(state.get(&key).unwrap().is_none());
        assert_eq!(drive(state, now), 0);
        assert_eq!(queue::head(state, queue::EXPIRY).unwrap().pending, 0);
    }
    assert_eq!(s.roots(), replica.roots());
}
