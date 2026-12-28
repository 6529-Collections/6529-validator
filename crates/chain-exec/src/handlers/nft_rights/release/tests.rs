//! Detached 1446 handler tests. Synthetic inputs, no signature verification.
use super::*;
use crate::{
    handlers::{devnet, testkit as t},
    meter::Meter,
    params::{Block, Params},
    typed::{Covenant, Power},
};
use chain_state::{Overlay, State};
use chain_tx::{
    binding_release::{self as br, CANCEL, OPEN},
    devnet::Body,
    envelope::SignedTx,
    header::TxHeader,
    nft_ops as n,
    ops::Op,
    rules::Rules,
    schema::{
        Ty,
        Value::{Struct as v, Uint as u},
    },
    versions, work,
};

const EXPECT_RELEASE: bool = true;
const W: B32 = [1; 32];
const A: B32 = [2; 32];
const B: B32 = [3; 32];
const C: B32 = [4; 32];
const SECOND: [u8; 20] = [173; 20];
const T: u64 = t::BLOCK.time_ms;
const DAY: u64 = 86_400_000;

#[cfg(feature = "test-clock")]
#[test]
fn collective_releases_and_compose_flags_require_the_trial_decoder() {
    for wallet in [ZERO32, address_word(&SECOND)] {
        for bits in [0u8, 2, 10, 15] {
            let p = Release { step: 255, due: T, by: t::P, wallet, origin: A };
            let mut b = Terms { mask: 4, release: Some(p) }.stored().unwrap();
            b[5] = bits;
            let old = wallet != ZERO32 && bits == 0;
            assert_eq!(Terms::decode(&b).is_ok(), old);
            assert_eq!(chain_state::records::decode_value_in(0x1741, &b).is_ok(), old);
            let (flags, terms) = Terms::trial_release(&b).unwrap();
            assert_eq!(flags, u16::from(bits));
            assert_eq!(terms.mask, 4);
            assert_eq!(terms.release.unwrap().origin, A);
            assert_eq!(terms.release.unwrap().wallet, wallet);
            for i in [0, 3, 4, 5, 6, 53, 54, 111, 162] {
                let mut bad = b.clone();
                bad[i] ^= 0x80;
                assert!(Terms::trial_release(&bad).is_err(), "changed byte {i}");
            }
            for r in [71..79, 79..111, 164..196] {
                let mut bad = b.clone();
                bad[r].fill(0);
                assert!(Terms::trial_release(&bad).is_err());
            }
            assert!(Terms::trial_release(&b[..195]).is_err());
        }
    }
}

fn params(target: u32) -> Params {
    let mut r = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
    for i in 1..=target {
        r.version = i;
        r.define(versions::definition(i).unwrap());
        if let Some(e) = versions::entry_params(i) {
            r.apply_params(&e).unwrap();
        }
    }
    if target == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        r.currency_asset = chain_tx::ids::asset_6529();
        r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        r.issuance_start_day = 20810;
    }
    assert_eq!(r.joint_19(), target >= 19);
    assert_eq!(release_enabled(&r), EXPECT_RELEASE && target >= 19);
    Params::new(r)
}

fn class() -> NftClass {
    NftClass {
        numbering: n::numbering::AT_MINT,
        binding: binding::IDENTITY,
        role: n::role::EDITION,
        variation: n::variation::IDENTICAL,
        supply_rule: n::supply::FIXED,
        sale_handler: n::sale::NONE,
        gift_rule: n::gift::FREE,
        cap: 10,
        ..NftClass::default()
    }
}

#[cfg(feature = "test-clock")]
#[test]
fn only_the_static_numbered_trial_path_recognizes_the_price_cap() {
    use chain_tx::{actions, beyond::classes::CAPPED};
    let r = actions::rules(&Rules::v1(actions::NET));
    let mut capped = NftClass { binding: CAPPED, gift_rule: n::gift::NONE, ..class() };
    capped.binding_ref[31] = 8;
    assert!(identity::capped_trial(&capped, &r));
    assert!(!identity::numbered_trial(&capped));
    assert!(!identity::capped_trial(&capped, &params(19).rules));
    capped.numbering = n::numbering::NONE;
    assert!(!identity::capped_trial(&capped, &r));
    capped.numbering = n::numbering::AT_MINT;
    capped.binding_ref = ZERO32;
    assert!(!identity::capped_trial(&capped, &r));
    capped.supply_rule = n::supply::WINDOW;
    capped.price = 2;
    capped.binding_arg = 4_999;
    assert!(!identity::capped_trial(&capped, &r));
    capped.binding_arg = 5_000;
    assert!(identity::capped_trial(&capped, &r));
    capped.sale_floor = 2;
    assert!(!identity::capped_trial(&capped, &r));
    capped.sale_floor = 1;
    capped.schedule_steps = 1;
    assert!(!identity::capped_trial(&capped, &r));
    capped.schedule_steps = 0;
    capped.pay_asset = A;
    assert!(!identity::capped_trial(&capped, &r));
    capped.pay_asset = ZERO32;
    capped.gift_rule = n::gift::FREE;
    assert!(!identity::capped_trial(&capped, &r));
}

fn book(params: &Params, mask: u8, delay: u8) -> State {
    let mut s = t::state();
    let w = Work {
        status: Work::OPEN,
        birth_currency: params.currency_asset,
        controller: t::P,
        creators: vec![t::P],
        ..Default::default()
    };
    let power = Power {
        power: n::power::BIND_RELEASE,
        holder: n::holder::CREATOR,
        rule: n::rule::PRIMARY,
        ..Default::default()
    };
    typed::put(&mut s, &keys::work(&W), &w).unwrap();
    typed::put(&mut s, &keys::nft_class(&W, 1), &class()).unwrap();
    typed::put(&mut s, &keys::covenant(&W), &Covenant { delay_days: delay, powers: vec![power] }).unwrap();
    if let Some(bytes) = (Terms { mask, release: None }).stored() {
        save(&mut s, &keys::class_terms(&W, 1), Some(bytes)).unwrap();
    }
    s
}

fn header_for(p: &Params, a: [u8; 20]) -> TxHeader {
    TxHeader { rule_version: p.rules.version, key_id: address_word(&a), fee_mode: 3, ..t::wallet_header() }
}
fn opening() -> Value {
    v(vec![Value::b32(&W), u(1), u(255), u(1), u(0)])
}
fn cancel_body(tx: B32) -> Value {
    v(vec![u(1), Value::b32(&W), u(7), u(1), u(255), Value::b32(&tx)])
}
fn act(s: &mut State, p: &Params, tx: B32, at: u64, who: [u8; 20], origin: Option<B32>) -> Result<u64, Fail> {
    let h = header_for(p, who);
    let signer = Signer::Wallet { address: who };
    let (code, version, body) = match origin {
        Some(id) => (CANCEL, 2, cancel_body(id)),
        None => (OPEN, 1, opening()),
    };
    let b = Body::binding(code, version, &body).unwrap();
    let block = Block { time_ms: at, ..t::BLOCK };
    let meter = Meter::unlimited();
    let cx = Cx { block: &block, tx_id: &tx, meter: &meter, ..t::cx(&h, &signer, p) };
    let mut overlay = Overlay::new(&*s);
    let result = devnet::run(&mut overlay, &cx, &b);
    let diff = overlay.into_diff();
    if result.is_err() {
        assert!(diff.is_empty());
    }
    result?;
    assert_eq!(meter.op_work(), p.prices().read());
    let grew = crate::work::new_state_bytes(&*s, &diff).unwrap();
    let op = Op::Devnet(b);
    assert_eq!(op.version(), version);
    assert_eq!(work::handler_bound_bytes_under(&op, p), if origin.is_none() { 295 } else { 0 });
    assert!(work::admission_op_work(&op, p).unwrap() >= work::operation_base(&op, p).unwrap() + meter.op_work());
    for (k, value) in diff {
        save(s, &k, value)?;
    }
    Ok(grew)
}
fn read_binding(s: &State, p: &Params, time_ms: u64) -> u8 {
    let block = Block { time_ms, ..t::BLOCK };
    let h = header_for(p, t::ADDR);
    let signer = t::wallet();
    effective_binding(s, &Cx { block: &block, ..t::cx(&h, &signer, p) }, &W, 1, &class()).unwrap()
}

#[test]
fn binding_release_legacy_terms_are_canonical_and_later_terms_are_distinct() {
    for mask in 0..=255u8 {
        let mut b = header(0x1741);
        b.resize(164, 0);
        b[6] = mask;
        assert_eq!(Terms::decode(&b).is_ok(), mask != 0 && mask & !0x3e == 0);
        if mask & !0x3e != 0 {
            continue;
        }
        assert_eq!(Terms { mask, release: None }.stored(), (mask != 0).then_some(b));
        for step in [0, 255] {
            let bytes = Terms {
                mask,
                release: Some(Release { step, due: T, by: t::P, wallet: address_word(&t::ADDR), origin: A }),
            }
            .stored()
            .unwrap();
            assert_eq!(bytes.len(), 196);
            assert!(records::decode_value(0x1741, &bytes).is_err());
            let (version, fields) = records::decode_value_in(0x1741, &bytes).unwrap();
            assert_eq!(version, 2);
            assert_eq!(records::encode_value_in(0x1741, version, fields).unwrap(), bytes);
            assert_eq!(Terms::decode(&bytes).unwrap().stored().unwrap(), bytes);
            for n in 0..bytes.len() {
                assert!(Terms::decode(&bytes[..n]).is_err());
            }
            for (i, byte) in [(3, 1), (4, 1), (6, 1), (53, 2), (54, 3), (55, 8), (111, 1), (163, 2)] {
                let mut bad = bytes.clone();
                bad[i] = byte;
                assert!(Terms::decode(&bad).is_err());
                assert!(records::decode_value_in(0x1741, &bad).is_err());
            }
        }
    }
}

#[test]
fn binding_release_wire_limits_and_guard() {
    let reg = chain_tx::schema::binding_registry();
    let ce = |t, x| reg.encode_vec(&Ty::Struct(t), &x).unwrap();
    assert_eq!(ce("PowerCancelBody", v(vec![u(1), Value::b32(&W), u(1), u(1), u(255)])).len(), 36);
    assert_eq!(ce("BindReleaseCancelBody", cancel_body(A)).len(), 68);
    assert_eq!(ce("BindReleaseBody", opening()).len(), 51);
    assert_eq!(chain_tx::schema::joint_registry().primary_type(OPEN, 1), None);
    assert_eq!(chain_tx::schema::joint_registry().primary_type(CANCEL, 2), None);
    assert_eq!(reg.primary_type(CANCEL, 2), Some("BindReleaseCancel"));
    for target in [18, 19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = params(target);
        let selected = target >= 19 && EXPECT_RELEASE;
        assert_eq!(n::Open::of(&p).powers.contains(&n::power::BIND_RELEASE), selected);
        let mut s = book(&p, 0, 1);
        for ((op_type, op_version), body) in br::FORMS.into_iter().zip([opening(), cancel_body(A)]) {
            assert_eq!(p.accepts_op(op_type, op_version), selected);
            let mut h = header_for(&p, t::ADDR);
            assert_eq!(br::check(op_type, &body, &h, &p).is_ok(), selected);
            if target >= 19 {
                let tx = SignedTx {
                    network_id: p.network_id,
                    header: h.clone(),
                    op_type,
                    op_version,
                    body: body.clone(),
                    signatures: vec![],
                };
                let bytes = tx.encode().unwrap();
                assert!(SignedTx::decode(&bytes).is_err());
                let decoded = SignedTx::decode_admitted(&bytes, &p);
                assert_eq!(decoded.is_ok(), selected);
                if selected {
                    assert_eq!(decoded.unwrap(), tx);
                }
            }
            let mut partial = p.rules.clone();
            partial.gap_min_ms = 0;
            assert!(!partial.accepts_op(op_type, op_version));
            h.auth_ref = A;
            assert!(br::check(op_type, &body, &h, &p).is_err());
        }
        assert_eq!(act(&mut s, &p, A, T, t::ADDR, None).is_ok(), selected);
    }
}

#[test]
fn binding_release_same_block_reopen_cannot_be_cancelled_by_stale_reference() {
    if !EXPECT_RELEASE {
        return;
    }
    for target in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = params(target);
        for mask in [0, 2, 62] {
            let mut s = book(&p, mask, 1);
            let mut without = book(&p, mask, 1);
            typed::put(&mut without, &keys::covenant(&W), &Covenant { delay_days: 1, powers: vec![] }).unwrap();
            assert_eq!(act(&mut without, &p, A, T, t::ADDR, None), Err(Fail::field(0x3412, 1)));
            let before = get(&s, &keys::class_terms(&W, 1)).unwrap();
            let growth = if mask == 0 { 295 } else { 32 };
            assert_eq!(act(&mut s, &p, A, T, t::ADDR, None), Ok(growth));
            assert_eq!(act(&mut s, &p, B, T, t::ADDR, None), Err(Fail::field(0x3488, 2)));
            assert_eq!(act(&mut s, &p, C, T, t::ADDR, Some(A)), Err(Fail::field(0x3420, 0)));
            assert_eq!(act(&mut s, &p, C, T, SECOND, Some(A)), Ok(0));
            assert_eq!(get(&s, &keys::class_terms(&W, 1)).unwrap(), before);
            assert_eq!(act(&mut s, &p, B, T, t::ADDR, None), Ok(growth));
            let issued = get(&s, &keys::class_terms(&W, 1)).unwrap();
            assert_eq!(act(&mut s, &p, [45; 32], T, SECOND, Some(A)), Err(Fail::field(0x341f, 6)));
            assert_eq!(get(&s, &keys::class_terms(&W, 1)).unwrap(), issued);
            let mut work: Work = typed::get(&s, &keys::work(&W)).unwrap();
            work.provenance_root = C;
            typed::put(&mut s, &keys::work(&W), &work).unwrap();
            assert_eq!(read_binding(&s, &p, T + DAY - 1), binding::IDENTITY);
            assert_eq!(read_binding(&s, &p, T + DAY), binding::FREE);
            assert_eq!(act(&mut s, &p, [46; 32], T + DAY, SECOND, Some(B)), Err(Fail::field(0x341f, 4)));
            assert_eq!(act(&mut s, &p, [47; 32], T + DAY - 1, SECOND, Some(B)), Ok(0));
            assert_eq!(get(&s, &keys::class_terms(&W, 1)).unwrap(), before);
        }
    }
}

#[test]
fn binding_release_no_delay_is_immediate_and_final() {
    if !EXPECT_RELEASE {
        return;
    }
    for target in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = params(target);
        let mut s = book(&p, 0, 0);
        assert_eq!(act(&mut s, &p, A, T, t::ADDR, None), Ok(295));
        assert_eq!(read_binding(&s, &p, T), binding::FREE);
        assert_eq!(act(&mut s, &p, C, T, SECOND, Some(A)), Err(Fail::field(0x341f, 4)));
        assert_eq!(act(&mut s, &p, B, T, t::ADDR, None), Err(Fail::field(0x347c, 4)));
    }
}

#[test]
fn binding_release_named_cancellation_cannot_alias_an_ordinary_cancel() {
    use chain_tx::schema::Reader;

    let reg = chain_tx::schema::binding_registry();
    let old = Ty::Struct("PowerCancelBody");
    let named = Ty::Struct("BindReleaseCancelBody");
    assert_eq!(reg.primary_type(CANCEL, 1), Some("PowerCancel"));
    assert_eq!(reg.primary_type(CANCEL, 2), Some("BindReleaseCancel"));
    let legacy = v(vec![u(1), Value::b32(&W), u(1), u(4), u(255)]);
    let mut expected = vec![1];
    expected.extend_from_slice(&W);
    expected.extend_from_slice(&[1, 4, 255]);
    assert_eq!(reg.encode_vec(&old, &legacy).unwrap(), expected);
    assert_eq!(chain_tx::schema::joint_registry().encode_vec(&old, &legacy).unwrap(), expected);
    assert!(reg.decode(&named, &mut Reader::new(&expected)).is_err());
    assert!(br::parse(CANCEL, &legacy).is_err());
    assert!(Body::binding(CANCEL, 1, &legacy).is_none());

    expected[33..].copy_from_slice(&[7, 1, 255]);
    for origin in [A, B, C] {
        let mut bytes = expected.clone();
        bytes.extend_from_slice(&origin);
        let body = cancel_body(origin);
        assert_eq!(reg.encode_vec(&named, &body).unwrap(), bytes);
        let mut framed = Reader::new(&bytes);
        assert_eq!(reg.decode(&named, &mut framed).unwrap(), body);
        assert_eq!(framed.remaining(), 0);
        let mut prefix = Reader::new(&bytes);
        reg.decode(&old, &mut prefix).unwrap();
        assert_eq!(prefix.remaining(), 32);
        assert_eq!(prefix.take(32).unwrap(), origin.as_slice());
        for len in 0..bytes.len() {
            assert!(reg.decode(&named, &mut Reader::new(&bytes[..len])).is_err());
        }
        assert_eq!(br::parse(CANCEL, &body).unwrap(), br::Action::Cancel { work: W, class: 1, origin });
    }
    assert!(br::parse(CANCEL, &cancel_body([0; 32])).is_err());
}

#[test]
fn binding_release_step_encoding_does_not_open_a_schedule() {
    for step in 0..=255u8 {
        let body = v(vec![Value::b32(&W), u(1), u(u128::from(step)), u(1), u(0)]);
        assert_eq!(br::parse(OPEN, &body).is_ok(), step <= 8 || step == 255);
    }
}
