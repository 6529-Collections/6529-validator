use super::*;
use chain_exec::typed::{AddressBinding, BoundAt, IdentityImport, Principal};
use chain_tx::{
    hash::{keccak256, Abi},
    nft_works::{self, blob},
    r19_assets,
    schema::Value,
};
const SPENDER: B32 = [0x77; 32];

pub(super) fn setup() -> Chain {
    let mut c = chain();
    c.sched =
        c.sched.map_rule_sets(|r| if r.version == 19 { logs_clock(Rules::rule19_devnet(NID)) } else { r.clone() });
    let s = &mut c.state;
    let done = IdentityImport { file_hash: [1; 32], count: 7, next: 7, start_ms: 0, done_height: 1 };
    typed::put(s, &keys::identity_import(), &done).unwrap();
    for i in 40..=45 {
        let p = [i; 32];
        let a = w(i).address();
        let person = Principal {
            kind: Principal::PERSON,
            status: Principal::ACTIVE,
            anchor: a,
            wallets: 1,
            ..Principal::default()
        };
        typed::put(s, &keys::principal(&p), &person).unwrap();
        let binding = AddressBinding { principal_id: p, via: 7, index: 0, ..Default::default() };
        typed::put(s, &keys::address_binding(&a), &binding).unwrap();
        typed::put(s, &keys::bound_at(&p, 0), &BoundAt { address: a }).unwrap();
    }
    let shared = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(s, &keys::principal(&SPENDER), &shared).unwrap();
    c
}

#[path = "devnet/export.rs"]
pub(super) mod export;
#[path = "devnet/stress.rs"]
mod stress;

fn put(seed: u8) -> Op {
    let chunk = vec![seed; blob::WIDTH];
    let root = Abi::tagged("6529.NftBlobLeaf.v1").uint(0).bytes32(&keccak256(&chunk)).hash();
    let fields = vec![
        Value::Uint(1),
        Value::Uint(chunk.len() as u128),
        Value::b32(&root),
        Value::Uint(0),
        Value::Bytes(chunk),
        Value::List(vec![]),
    ];
    Op::from_value(nft_works::BLOB_PUT, &Value::Struct(fields)).unwrap()
}

fn allowance() -> Op {
    let body = Value::Struct(vec![
        Value::b32(&asset_fake6529()),
        Value::b32(&SPENDER),
        Value::Uint(ONE),
        Value::List(vec![Value::Uint(r19_assets::TRANSFER.into())]),
        Value::Uint((T0 + 7 * SLOT_MS).into()),
    ]);
    Op::from_value(r19_assets::SET, &body).unwrap()
}

#[test]
fn mixed_publication_and_allowance() {
    let mut c = setup();
    let mut peer = setup();
    assert!(chain_state::records::exists(&c.state, &keys::randao_state()).unwrap());
    let (first, pool) = open(&mut c);
    assert_eq!(peer.apply(&first).system.standing_seed, 2_000);
    // Use the current draft quote. The first writes consume the full
    // allocation for a chunk and an allowance, including its expiry item.
    let rules = Rules::rule19_devnet(NID);
    let bound = |op: &Op, principal_zero| {
        let signatures = [w(40).entry(&ZERO32)];
        chain_tx::work::admission_bound_for(op, principal_zero, &signatures, &rules, false, &Default::default())
            .unwrap()
    };
    let chunk_work = bound(&put(40), false);
    let allowance_work = bound(&allowance(), false);
    let mut txs: Vec<_> = (40..=43).map(|i| signed_as(i, [i; 32], put(i), 6, chunk_work).0).collect();
    txs.push(signed_as(44, [44; 32], allowance(), 6, allowance_work).0);
    txs.push(signed(2, operation(2, pool), 6, 400000).0);
    txs.push(signed(3, operation(3, pool), 6, 400000).0);
    // A full batch of absent receipts has no matching sends to unwind.
    let ids = (1..=16).map(|i| Value::b32(&[i; 32])).collect();
    let refusal = Op::from_value(nft_works::RECEIPT_REFUSE, &Value::Struct(vec![Value::List(ids)])).unwrap();
    let refusal_work = bound(&refusal, true);
    txs.push(signed(4, refusal, 6, refusal_work).0);
    let mut over = txs.clone();
    over.push(signed_as(45, [45; 32], put(45), 6, chunk_work).0);
    let over = c.draft(6, Body { txs: over, ..Body::default() });
    assert_eq!(invalid_of(c.run_draft(&over)), Invalid::Block(chain_block::validity::Invalid::TooLarge));
    let export = export::Export::requested(&c);
    let b = c.build(6, Body { txs, ..Body::default() });
    let a = c.apply(&b);
    let other = peer.apply(&b);
    assert_eq!(a.results, other.results);
    assert_eq!(c.state.roots(), peer.state.roots());
    let work: u64 = a.results.iter().map(|r| r.ru_used).sum();
    eprintln!("publication block bytes={} RU={work}", b.block.encoded_len());
    assert_eq!(a.system.standing_seed, 0);
    assert_eq!(a.results.len(), 8);
    assert!(a.results.iter().all(|r| r.code == 0));
    assert_eq!(b.block.encoded_len(), 16000);
    assert_eq!(a.results[0].ru_used, chunk_work);
    assert_eq!(a.results[4].ru_used, allowance_work);
    let allowance_key = [&[9u8, 3][..], &[44; 32], &SPENDER, &asset_fake6529()].concat();
    assert!(chain_state::records::exists(&c.state, &allowance_key).unwrap());
    let chunks = |chain: &Chain| {
        chain
            .state
            .entries()
            .unwrap()
            .into_iter()
            .filter(|(k, _)| k.starts_with(&0xe101u16.to_be_bytes()))
            .collect::<Vec<_>>()
    };
    let stored = chunks(&c);
    assert_eq!(stored.len(), 4);
    for seed in 40..=43 {
        let expected = vec![seed; blob::WIDTH];
        assert!(stored.iter().any(|(_, v)| v.ends_with(&expected)));
    }
    if let Some(export) = export {
        export.save(&c, &b, &a);
    }
    let retry = signed_at(40, [40; 32], put(40), 7, 1, chunk_work).0;
    let next = c.build(7, Body { txs: vec![retry], ..Body::default() });
    let result = c.apply(&next);
    peer.apply(&next);
    assert_eq!(result.results[0].code, chain_tx::codes::ALREADY_EXISTS);
    assert!(chain_state::records::exists(&c.state, &allowance_key).unwrap());
    // Allowances expire at their timestamp. Removal runs after the day bucket closes.
    assert_eq!(chunks(&c), stored);
    let roll = c.build(8, Body::default());
    let a = c.apply(&roll);
    peer.apply(&roll);
    assert_eq!(a.system.standing_seed, 2_000);
    assert_eq!(a.system.queue.work, r19_assets::allowance_end());
    assert!(!chain_state::records::exists(&c.state, &allowance_key).unwrap());
    assert_eq!(c.state.roots(), peer.state.roots());
}

/// Both panels have the maximum number of seats. The outer wallet signs,
/// but the audit IDs are absent. The handler refuses them before it reads
/// the inner signatures. Those failures still spend work in the block.
fn absent_audits() -> Op {
    let item = |i| {
        Value::Struct(vec![
            Value::b32(&[i; 32]),
            Value::Uint(4),
            Value::List(vec![Value::Uint(1); 21]),
            Value::Uint((1 << 21) - 1),
            Value::List(vec![Value::Bytes(vec![0; 64]); 21]),
        ])
    };
    let body = Value::Struct(vec![Value::List(vec![item(1), item(2)])]);
    Op::from_value(chain_tx::ai_audit::VERDICT, &body).unwrap()
}

#[test]
fn failed_audits_spend_block_work() {
    use chain_tx::codes::Reject;
    let mut c = setup();
    let mut peer = setup();
    let (first, pool) = open(&mut c);
    peer.apply(&first);
    let r = Rules::rule19_devnet(NID);
    let quote = chain_tx::work::admission_bound_for(
        &absent_audits(),
        false,
        &[w(40).entry(&ZERO32)],
        &r,
        false,
        &Default::default(),
    )
    .unwrap();
    let audits: Vec<_> = (40..=43).map(|i| signed_as(i, [i; 32], absent_audits(), 6, quote).0).collect();
    let bare = c.draft(6, Body { txs: audits.clone(), ..Body::default() });
    let preview = verdict(c.run_draft(&bare));
    assert_eq!(preview.results.len(), 4);
    assert!(preview.results.iter().all(|x| x.code == 0x3045 && x.fee_paid > 0 && x.ru_used < quote));
    let used: u64 = preview.results.iter().map(|x| x.ru_used).sum();
    let remaining = r.txs_max_ru().checked_sub(used).unwrap();
    assert!(remaining < r.max_tx_work);
    let body = |reserve| {
        let mut txs = audits.clone();
        txs.push(signed(2, operation(2, pool), 6, reserve).0);
        Body { txs, ..Body::default() }
    };
    let excess = c.draft(6, body(remaining + 1));
    assert!(excess.block.encoded_len() < r.block_max_bytes as usize);
    assert_eq!(invalid_of(c.run_draft(&excess)), Invalid::Tx { item: 4, reject: Reject::header(0x030b, 14) });
    let b = c.build(6, body(remaining));
    let a = c.apply(&b);
    assert_eq!(a.results[..4], preview.results);
    assert_eq!(a.results[4].code, 0);
    assert_eq!(a.results, peer.apply(&b).results);
    assert_eq!(c.state.roots(), peer.state.roots());
    eprintln!("work cutoff block bytes={} used={used} remaining={remaining}", b.block.encoded_len());
}

#[path = "devnet/assets.rs"]
mod assets;

#[path = "devnet/market.rs"]
mod market;

#[path = "devnet/rights.rs"]
mod rights;
