//! Every listed operation must fit a signed encoding and reservation in
//! the profile where it can run. The private profile must exclude the
//! two Champion operations restricted to the joint rule.
#![cfg(feature = "test-clock")]

use chain_tx::{
    codes::{Reject, WORK_EXHAUSTED},
    devnet::ROWS,
    envelope::SignedTx,
    hash::{B32, ZERO32},
    header::TxHeader,
    ops::Op,
    rules::Rules,
    schema::{devnet_registry, Value},
    sig::recover_secp256k1,
    testing::Wallet,
    work::{self, Stored},
};
use std::collections::BTreeSet;

const NETWORK: B32 = [7; 32];

fn signed(wallet: &Wallet, op: &Op, principal: B32, r: &Rules) -> SignedTx {
    let mut t = SignedTx {
        network_id: r.network_id,
        header: TxHeader {
            rule_version: r.version,
            principal,
            key_type: 1,
            key_id: wallet.key_id(),
            not_before: 1_800_000_000_000,
            expires_at: 1_800_000_060_000,
            fee_mode: 3,
            max_fee: 10_000_000_000_000_000_000,
            max_work: r.max_tx_work,
            tip_per_ru: 1_000_000_000,
            ..TxHeader::default()
        },
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let id = t.tx_id().unwrap();
    t.signatures.push(wallet.entry(&id));
    t
}

fn round_trip(t: &SignedTx, wallet: &Wallet, r: &Rules, prior: &Rules) -> usize {
    let bytes = t.encode().unwrap();
    assert!(SignedTx::decode_admitted(&bytes, prior).is_err());
    let decoded = SignedTx::decode_admitted(&bytes, r).unwrap();
    assert_eq!(&decoded, t);
    assert_eq!(decoded.encode().unwrap(), bytes);
    let id = decoded.tx_id().unwrap();
    assert_eq!(id, t.tx_id().unwrap());
    let sig = decoded.signatures[0].sig.as_slice().try_into().unwrap();
    assert_eq!(recover_secp256k1(&id, sig).unwrap(), wallet.address());
    assert!(SignedTx::decode_admitted(&bytes[..bytes.len() - 1], r).is_err());
    bytes.len()
}

fn reserve(op: &Op, t: &SignedTx, r: &Rules) -> u64 {
    let stored = Stored::default();
    let sigs = &t.signatures;
    let draft = work::admission_bound_for(op, t.header.principal == ZERO32, sigs, r, false, &stored).unwrap();
    let bound = work::admission_bound_for_header(op, sigs, r, false, &stored, &t.header).unwrap();
    assert_eq!(draft, bound);
    assert_eq!(work::check_bound(bound, bound), Ok(()));
    assert_eq!(work::check_bound(bound - 1, bound), Err(Reject::header(WORK_EXHAUSTED, 14)));
    bound
}

#[test]
fn devnet_wire_and_admission() {
    let reg = devnet_registry();
    let prior = Rules::rule19_preview(NETWORK);
    let rules = Rules::rule19_devnet(NETWORK);
    eprintln!("max bytes {} tx work {} block {}", rules.max_tx_bytes, rules.max_tx_work, rules.txs_max_ru());
    let wallet = Wallet::from_seed(b"devnet shape");
    let mut codes = BTreeSet::new();
    let mut types = BTreeSet::new();
    let mut over = vec![];
    let mut joint = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
    for version in 1..=19 {
        joint.version = version;
        joint.define(chain_tx::versions::definition(version).unwrap());
        if version > 1 {
            joint.apply_params(&chain_tx::versions::entry_params(version).unwrap()).unwrap();
        }
    }
    assert!(joint.joint_19());
    for row in ROWS {
        let code = row.code;
        assert!(codes.insert(code), "duplicate operation {code:04x}");
        assert!(types.insert(row.primary), "duplicate type {}", row.primary);
        let fields = row.fields().unwrap();
        let body = match code {
            0x1020 => Value::Struct(vec![
                Value::Uint(3),
                Value::Uint(30_000_000),
                Value::Uint(2),
                Value::Uint(65535),
                Value::b32(&[1; 32]),
                Value::Uint(1),
                Value::Uint(0),
                Value::Uint(0),
                Value::Bytes(vec![]),
            ]),
            0x1114 => Value::Struct(vec![
                Value::b32(&[1; 32]),
                Value::Uint(2),
                Value::Uint(0),
                Value::b32(&[0; 32]),
                Value::b32(&[0; 32]),
                Value::Uint(0),
                Value::Uint(0),
                Value::Uint(0),
                Value::Uint(0),
                Value::Bytes(vec![]),
            ]),
            _ => Value::Struct(fields.iter().map(|(_, ty)| reg.zero(ty)).collect()),
        };
        let op = Op::from_value(code, &body).unwrap();
        assert_eq!(op.code(), code);
        assert_eq!(op.to_value(), body);
        let principal = if row.wallet { ZERO32 } else { [0x47; 32] };
        // The Champion anchor and finding have no rehearsal permission.
        let rules = if matches!(code, 0x1020 | 0x1114) {
            assert!(!rules.accepts_op(code, 1));
            let denied = signed(&wallet, &op, principal, &rules);
            assert!(SignedTx::decode_admitted(&denied.encode().unwrap(), &rules).is_err());
            assert!(joint.accepts_op(code, 1));
            joint.clone()
        } else {
            rules.clone()
        };
        let t = signed(&wallet, &op, principal, &rules);
        assert_eq!(t.primary_type(), Some(row.primary));
        let len = round_trip(&t, &wallet, &rules, &prior);
        let bound = reserve(&op, &t, &rules);
        let work = row.work();
        let state = row.state_bytes();
        assert_eq!(work::base_op_work_in(code, &rules), Some(work));
        assert_eq!(work::handler_bound_bytes_under(&op, &rules), state);
        assert!(work > 0);
        let priced = u128::from(work)
            + u128::from(work::signatures_work(&t.signatures).unwrap())
            + (u128::from(state) + u128::from(work::envelope_state_bytes(&t.signatures)))
                * u128::from(rules.state_ru_per_byte);
        assert!(u128::from(bound) >= priced, "{code:04x} bound {bound} below {priced}");
        eprintln!("{code:04x} {} minimum_bytes={len} op_ru={work} state_bytes={state} bound={bound}", row.name);
        if len > rules.max_tx_bytes || bound > rules.max_tx_work || bound > rules.txs_max_ru() {
            over.push((code, row.name, len, bound));
        }
    }
    assert!(!codes.is_empty());
    assert!(over.is_empty(), "operations outside devnet limits: {over:?}");
}

/// The envelope cap applies to a batch even when each proof is within
/// its own limits. The paths here test shape only, before any store read.
#[test]
fn storage_proof_batch_at_the_wire_limit() {
    use chain_tx::{codes::OVERSIZE, envelope::admit, standing};
    let r = Rules::rule19_devnet(NETWORK);
    let wallet = Wallet::from_seed(b"store proof signer");
    let batch = |paths: &[u32], openings: u32| {
        let mut raw = (paths.len() as u32).to_be_bytes().to_vec();
        for (i, &depth) in paths.iter().enumerate() {
            raw.extend_from_slice(&[i as u8 + 1; 32]);
            raw.extend_from_slice(&2u32.to_be_bytes());
            raw.extend_from_slice(&1u32.to_be_bytes());
            raw.push(if openings == 1 { 3 } else { 2 });
            raw.extend_from_slice(&openings.to_be_bytes());
            for _ in 0..openings {
                raw.extend_from_slice(&64u32.to_be_bytes());
                raw.extend_from_slice(&[3; 64]);
                raw.extend_from_slice(&depth.to_be_bytes());
                raw.extend(vec![4; depth as usize * 32]);
            }
        }
        assert_eq!(standing::proofs(&raw, false).unwrap().len(), paths.len());
        raw
    };
    let wire = |raw| {
        let op = Op::from_value(standing::PROVE, &Value::Struct(vec![Value::Bytes(raw)])).unwrap();
        signed(&wallet, &op, [7; 32], &r).encode().unwrap()
    };
    let largest = wire(batch(&[35], 2));
    assert_eq!(largest.len(), 2697);
    admit(&largest, &r).unwrap();
    let pair = wire(batch(&[35, 35], 2));
    assert_eq!(pair.len(), 5126);
    assert_eq!(admit(&pair, &r).err(), Some(Reject::new(OVERSIZE)));
    let mut raw = batch(&[26, 26, 26, 27], 1);
    let exact = wire(raw.clone());
    assert_eq!(exact.len(), r.max_tx_bytes);
    admit(&exact, &r).unwrap();
    // An extra payload byte must fail at the envelope before proof parsing.
    raw.push(0);
    let over = wire(raw);
    assert_eq!(over.len(), r.max_tx_bytes + 1);
    assert_eq!(admit(&over, &r).err(), Some(Reject::new(OVERSIZE)));
}
