use super::*;
use crate::{
    handlers::testkit::{cx, env},
    meter::{Meter, Metered},
    params::{Env, Params},
};
use chain_state::{keys, State};
use chain_tx::{
    header::TxHeader,
    ids,
    ops::Op,
    schema::{
        joint_registry, registry, Reader, Ty,
        Value::{Bytes, Struct, Uint as U},
    },
    work,
};

fn params(version: u32) -> Params {
    let mut r = chain_tx::rules::Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for v in 1..=version {
        r.version = v;
        r.define(chain_tx::versions::definition(v).unwrap());
        if let Some(values) = chain_tx::versions::entry_params(v) {
            r.apply_params(&values).unwrap();
        }
    }
    if version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        r.currency_asset = ids::asset_6529();
        r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        r.issuance_start_day = 20_810;
    }
    assert_eq!(r.joint_19(), version >= 19);
    Params::new(r)
}
fn addr(who: u8) -> B32 {
    address_word(&[who; 20])
}
fn header(v: u32, who: u8) -> TxHeader {
    TxHeader { key_type: 1, fee_mode: 3, key_id: addr(who), rule_version: v, ..TxHeader::default() }
}
fn batch() -> Vec<Value> {
    vec![U(3), U(1), U(2), U(65535), Value::b32(&[7; 32]), U(2), U(0), U(0), Bytes(vec![])]
}
fn post(s: &mut dyn StateWrite, p: &Params, who: u8, t: u64, fields: Vec<Value>) -> Result<(), Fail> {
    let sender = Signer::PreIdentity { address: [who; 20] };
    let hd = header(p.rules.version, who);
    let mut c = cx(&hd, &sender, p);
    let mut b = env().block;
    b.time_ms = t;
    c.block = &b;
    let op = Op::from_value(wire::CODE, &Struct(fields)).unwrap();
    crate::handlers::run(s, &c, &op)
}

#[test]
fn exact_authority_and_body() {
    let p = params(19);
    let h = header(19, 2);
    let body = Struct(batch());
    let parse = |h: &TxHeader| wire::parse(&body, h, &p.rules).is_ok();
    assert!(parse(&h));
    for hd in [
        TxHeader { key_type: 2, ..header(19, 2) },
        TxHeader { principal: [4; 32], ..header(19, 2) },
        TxHeader { auth_ref: [3; 32], ..header(19, 2) },
        TxHeader { fee_mode: 1, ..header(19, 2) },
        TxHeader { sponsor_ref: [3; 32], ..header(19, 2) },
        TxHeader { key_id: [5; 32], ..header(19, 2) },
        header(19, 0),
        header(18, 2),
        header(20, 2),
    ] {
        assert!(!parse(&hd));
    }
    let mut bad = p.rules.clone();
    bad.network_id = [9; 32];
    assert!(wire::parse(&body, &h, &bad).is_err());
    let mut base = State::new();
    let signer = Signer::PreIdentity { address: [3; 20] };
    let c = cx(&h, &signer, &p);
    assert_eq!(run(&mut base, &c, &body), Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0)));
    for (i, value) in [
        (0, U(0)),
        (0, U(1)),
        (0, U(2)),
        (0, U(4)),
        (1, U(1 << 32)),
        (2, U(1)),
        (2, U(3)),
        (3, U(0)),
        (3, U(65534)),
        (4, Value::b32(&ZERO32)),
        (4, Bytes(vec![7; 33])),
        (5, U(0)),
        (5, U((1 << 20) + 1)),
        (6, U(1)),
        (7, U(1)),
        (8, Bytes(vec![3; 64])),
        (8, Bytes(vec![3; 65])),
        (8, U(0)),
    ] {
        let mut b = batch();
        b[i] = value;
        assert!(wire::parse(&Struct(b), &h, &p.rules).is_err());
    }
    for delta in 0..=11 {
        if delta != 9 {
            let mut b = batch();
            b.resize(delta, U(0));
            assert!(wire::parse(&Struct(b), &h, &p.rules).is_err());
        }
    }
    assert_eq!(queue::head(&base, queue::AI_RECLAIM).unwrap().pending, 0);
}

#[test]
fn capture_only_the_first_root_in_the_two_slots() {
    let mut base = State::new();
    let earlier = params(18);
    assert!(!wire::enabled(&earlier.rules));
    assert!(post(&mut base, &earlier, 2, 120_000, batch()).is_err());
    for v in 19..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let p = params(v);
        assert_eq!(p.rules.accepts_op(0x1015, 1), matches!(v, 20 | 21));
        assert!(p.rules.accepts_op(wire::CODE, 1));
        let close = 120_000 + 2 * u64::from(p.rules.slot_ms);
        let mut s = State::new();
        assert_eq!(post(&mut s, &p, 2, 119_999, batch()), Err(Fail::field(0x3031, 2)));
        assert_eq!(post(&mut s, &p, 2, close, batch()), Err(Fail::field(0x3032, 2)));
        assert_eq!(champion_root(&s, 1, &addr(2)).unwrap(), None);
        post(&mut s, &p, 2, 120_000, batch()).unwrap();
        let mut duplicate = batch();
        duplicate[4] = Value::b32(&[9; 32]);
        assert_eq!(post(&mut s, &p, 2, close - 1, duplicate.clone()), Err(Fail::field(0x3035, 0)));
        assert_eq!(champion_root(&s, 1, &addr(2)).unwrap(), Some(([7; 32], 2, 120_000)));
        assert_eq!(champion_root(&s, 2, &addr(2)).unwrap(), None);
        post(&mut s, &p, 3, close - 1, duplicate).unwrap();
        assert_eq!(champion_root(&s, 1, &addr(3)).unwrap(), Some(([9; 32], 2, close - 1)));
        assert_eq!(queue::head(&s, queue::AI_RECLAIM).unwrap().pending, 2);
        let key = key(1, &addr(2));
        let canonical = records::encode_key(FAMILY, vec![U(3), U(1), Value::b32(&addr(2)), U(65535)]).unwrap();
        assert_eq!(key, canonical);
        let actual = typed::get_present::<Entry, _>(&s, &key, "missing post").unwrap();
        assert_eq!(actual.posted, 120_000);
        typed::check::check(actual);
    }
}

#[test]
fn withdrawal_of_expired_state_cannot_remove_a_fresh_post() {
    let mut s = State::new();
    let p = params(19);
    let mut e = Env { params: &p, ..env() };
    let who = addr(2);
    post(&mut s, &p, 2, 120_000, batch()).unwrap();
    let mut next = batch();
    next[1] = U(31);
    post(&mut s, &p, 2, 1_920_000, next).unwrap();
    let it = queue::Item {
        kind: EXPIRE,
        due_time: 120_000 + KEEP,
        object_ref: who,
        data: [&1u32.to_be_bytes()[..], &120_000u64.to_be_bytes(), &120_000u64.to_be_bytes()].concat(),
    };
    assert!(expire(&mut s, &it, it.due_time - 1).is_err());
    let mut invalid = it;
    invalid.data[2] = 9;
    assert!(expire(&mut s, &invalid, invalid.due_time).is_err());
    assert!(champion_root(&s, 1, &who).unwrap().is_some());
    e.block.time_ms = 120_000 + KEEP + queue::BUCKET_MS;
    let work = crate::halt_clock::reclaim(&mut s, &e, 8700).unwrap();
    assert_eq!(work.work, 8700);
    assert_eq!(champion_root(&s, 1, &who).unwrap(), None);
    assert!(champion_root(&s, 31, &who).unwrap().is_some());
    e.block.time_ms = 1_920_000 + KEEP + queue::BUCKET_MS;
    assert_eq!(crate::halt_clock::reclaim(&mut s, &e, u64::MAX).unwrap().work, 8700);
    assert_eq!(champion_root(&s, 31, &who).unwrap(), None);
    assert_eq!(queue::head(&s, queue::AI_RECLAIM).unwrap().pending, 0);
}

#[test]
fn measured_limits_and_rollback() {
    let p = params(19);
    let sender = Signer::PreIdentity { address: [2; 20] };
    let hd = header(19, 2);
    for halt in [false, true] {
        let mut b = env().block;
        b.time_ms = 120_000;
        let mut base = State::new();
        if halt {
            records::write(
                &mut base,
                &keys::family::HALT_CLOCK.to_be_bytes(),
                vec![U(30000), Value::List(vec![Struct(vec![U(90000), U(30000)])])],
            )
            .unwrap();
        }
        let mut fields = batch();
        fields[5] = U(1 << 20);
        fields[8] = Bytes([&[1u8, 0x81, 1, 0x12, 32][..], &[2; 32]].concat());
        let v = Struct(fields);
        let reg = joint_registry();
        assert!(registry().op(wire::CODE).is_none());
        let raw = reg.encode_vec(&Ty::Struct("AnchorPostBody"), &v).unwrap();
        let mut reader = Reader::new(&raw);
        let decoded = reg.decode_body("AnchorPostBody", &mut reader).unwrap();
        reader.finish().unwrap();
        assert_eq!(decoded, v);
        let op = Op::from_value(wire::CODE, &decoded).unwrap();
        let bound = work::admission_op_work(&op, &p.rules).unwrap();
        let size = work::handler_bound_bytes_under(&op, &p.rules);
        let mut c = cx(&hd, &sender, &p);
        c.block = &b;
        let mut projected = Overlay::new(&base);
        let low = Meter::new(work::operation_base(&op, &p.rules).unwrap(), 0, 50);
        c.meter = &low;
        low.add(work::operation_base(&op, &p.rules).unwrap()).unwrap();
        assert!(crate::handlers::run(&mut Metered::new(&mut projected, &base, &low), &c, &op).is_err());
        assert!(low.out_of_work());
        assert!(projected.diff().is_empty());
        assert!(champion_root(&base, 1, &addr(2)).unwrap().is_none());
        let mut ov = Overlay::new(&base);
        let m = Meter::new(bound + size * 50, 0, 50);
        c.meter = &m;
        m.add(work::operation_base(&op, &p.rules).unwrap()).unwrap();
        crate::handlers::run(&mut Metered::new(&mut ov, &base, &m), &c, &op).unwrap();
        println!("NS3 halt={halt} work {}/{} bytes {}/{}", m.op_work(), bound, m.handler_bytes(), size);
        assert!(!m.out_of_work());
        assert!(m.op_work() <= bound && m.handler_bytes() <= size && m.handler_bytes() > 0);
        assert_eq!(champion_root(&ov, 1, &addr(2)).unwrap(), Some(([7; 32], wire::COUNT_LIMIT, 120_000)));
        assert_eq!(ov.into_diff().len(), 4);
        assert!(champion_root(&base, 1, &addr(2)).unwrap().is_none());
    }
}
#[test]
fn signed_record_replays_deterministically_without_audit_or_payment() {
    use crate::{money, tx, TxOutcome};
    use chain_state::keys::HolderKind;
    use chain_tx::{envelope::SignedTx, sig::Native, testing::Wallet};
    let p = params(19);
    let mut e = Env { params: &p, ..env() };
    e.block.time_ms = 1_800_000_000_000;
    let minute = (e.block.time_ms / MINUTE - 1) as u32;
    let w = Wallet::from_seed(b"test Champion minute");
    let mut base = State::new();
    let wallet = w.key_id();
    let initial = 100_000_000_000_000_000_000;
    money::credit(&mut base, HolderKind::Address, &wallet, &p.rules.currency_asset, initial).unwrap();
    let sign = |nonce, minute, max_work| {
        let header = TxHeader {
            key_id: wallet,
            nonce,
            not_before: e.block.time_ms - 1000,
            expires_at: e.block.time_ms + 60_000,
            max_fee: 20_000_000_000_000_000_000,
            max_work,
            ..header(19, 2)
        };
        let mut fields = batch();
        fields[1] = U(u128::from(minute));
        let mut t = SignedTx {
            network_id: p.rules.network_id,
            header,
            op_type: wire::CODE,
            op_version: 1,
            body: Struct(fields),
            signatures: vec![],
        };
        t.signatures.push(w.entry(&t.tx_id().unwrap()));
        t.encode().unwrap()
    };
    let execute = |base: &State, bytes: &[u8]| {
        let (a, signers) = tx::admit_signed_at(base, bytes, &p.rules, &e.block, &Native).unwrap();
        let outcome = tx::execute_signed(base, &e, &a, &signers.cosigners).unwrap();
        let TxOutcome::Executed(done) = outcome else { panic!("unexpected outcome {outcome:?}") };
        done
    };
    let encoded = sign(0, minute, p.rules.max_tx_work);
    let mut tampered = encoded.clone();
    let offset = tampered.len() - 2;
    tampered[offset] ^= 1;
    assert!(tx::admit_signed_at(&base, &tampered, &p.rules, &e.block, &Native).is_err());
    let first = execute(&base, &encoded);
    let replay = execute(&base, &encoded);
    assert_eq!(first.code, codes::OK);
    assert_eq!(first.diff, replay.diff);
    assert_eq!(first.ru_used, replay.ru_used);
    println!("NS3 signed work {} growth {} ru {}", first.op_work, first.handler_bytes, first.ru_used);
    assert_eq!(champion_root(&base, minute, &wallet).unwrap(), None);
    let mut staged = base.copy_full();
    staged.apply(&first.diff).unwrap();
    assert_eq!(champion_root(&staged, minute, &wallet).unwrap(), Some(([7; 32], 2, e.block.time_ms)));
    assert_eq!(queue::head(&staged, queue::AI_RECLAIM).unwrap().pending, 1);
    assert_eq!(queue::head(&staged, queue::AI_DECIDING).unwrap().pending, 0);
    assert_eq!(money::balance(&staged, HolderKind::Address, &wallet, &p.rules.currency_asset).unwrap(), initial);
    let dup = execute(&staged, &sign(1, minute, p.rules.max_tx_work));
    assert_eq!(dup.code, 0x3035);
    assert_eq!(dup.handler_bytes, 0);
    staged.apply(&dup.diff).unwrap();
    assert_eq!(queue::head(&staged, queue::AI_RECLAIM).unwrap().pending, 1);
    assert_eq!(champion_root(&staged, minute, &wallet).unwrap(), Some(([7; 32], 2, e.block.time_ms)));
    let closed = execute(&staged, &sign(2, minute - 2, p.rules.max_tx_work));
    assert_eq!(closed.code, 0x3032);
    assert_eq!(closed.handler_bytes, 0);
    assert_eq!(champion_root(&base, minute, &wallet).unwrap(), None);
}
