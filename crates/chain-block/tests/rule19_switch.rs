//! Test-only currency transition. A replay must never convert a test balance.
#![cfg(feature = "test-chain")]

use chain_block::testing::*;
use chain_exec::{
    money, switch,
    typed::{self, Asset},
    Params,
};
use chain_state::{
    keys::{self, HolderKind as H},
    state::{StateView, StateWrite},
};
use chain_tx::{
    hash::B32,
    ids::{self, asset_6529, asset_fake6529},
    rules::Rules,
};

fn retired_families() -> impl Iterator<Item = u16> {
    use keys::family::{CHANNEL_PAY_KEYS, DEPOSIT_ESCROW, PROVIDER_BOND, REDEEMED_TICKET, WALLET_COMMITMENT};
    [PROVIDER_BOND, CHANNEL_PAY_KEYS, DEPOSIT_ESCROW, REDEEMED_TICKET, WALLET_COMMITMENT]
        .into_iter()
        .chain(0xe140..=0xe14c)
}

fn row(f: u16, a: &B32, id: &B32) -> Vec<u8> {
    [&f.to_be_bytes()[..], a, id].concat()
}
fn add(s: &mut dyn StateWrite, f: u16, a: &B32, id: &B32, body: &[u8]) {
    let k = row(f, a, id);
    let val = [&f.to_be_bytes()[..], &[0, 1], body].concat();
    switch::preview::track(s, &k).unwrap();
    s.set(&k, val).unwrap();
}

/// The devnet's rule 19 set at the rule version just before the switch, the
/// one 3.6's currency change follows.
fn before_switch() -> Rules {
    Rules { version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION - 1, ..Rules::rule19_devnet(NID) }
}

fn r20(prev: &Rules) -> Rules {
    Rules {
        version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION,
        min_tx_rule_version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION,
        issuance_start_day: N0 + 2,
        currency_asset: asset_6529(),
        ..prev.clone()
    }
}

#[test]
fn bounded_walk_preserves_current_records_and_expiring_escrows() {
    let mut c = Chain::new(sched(vec![]));
    let s = &mut c.state;
    let a = asset_fake6529();
    let b = asset_6529();
    let id = [3; 32];
    let work = [4; 32];
    let escrow = ids::derived_id(&work, 0, 0x1739);
    let old = before_switch();
    let new = r20(&old);
    let key = keys::asset(&a);
    let mut totals = typed::get::<Asset, _>(s, &key).unwrap();
    totals.issued += 129;
    typed::put(s, &key, &totals).unwrap();
    for (kind, n) in [(H::Bond, 1), (H::PayerDeposit, 2), (H::TicketReserve, 4), (H::Channel, 32), (H::Escrow, 2)] {
        money::credit(s, kind, &id, &a, n).unwrap();
    }
    money::credit(s, H::Escrow, &escrow, &a, 64).unwrap();
    for f in retired_families() {
        let who = if f == 0xe147 { a } else { id };
        let body = match f {
            0xe143 => [&id[..], &a, &8u128.to_be_bytes()].concat(),
            0xe147 => 16u128.to_be_bytes().to_vec(),
            _ => vec![1],
        };
        add(s, f, &a, &who, &body);
        add(s, f, &a, &who, &body);
        add(s, f, &b, &who, &[12]);
    }
    switch::preview::track(s, &row(0x1739, &a, &work)).unwrap();
    add(s, 0xe14d, &a, &id, &[8]);
    let before = typed::get::<Asset, _>(s, &key).unwrap().burned;
    switch::step(s, &old, &new, N0 + 2, 2).unwrap();
    let p = Params::new(new);
    let mut sum = 0;
    for _ in 0..19 {
        let d = switch::deletion_in(s, 1, &p).unwrap().unwrap();
        assert!(!d.finished);
        sum += d.burned;
    }
    assert_eq!(sum, 95);
    assert_eq!(typed::get::<Asset, _>(s, &key).unwrap().burned, before + 95);
    assert_eq!(typed::get::<Asset, _>(s, &keys::asset(&b)).unwrap().issued, 0);
    for (kind, remaining) in
        [(H::Bond, 0), (H::PayerDeposit, 0), (H::TicketReserve, 0), (H::Channel, 32), (H::Escrow, 2)]
    {
        assert_eq!(money::balance(s, kind, &id, &a).unwrap(), remaining);
        assert_eq!(money::balance(s, kind, &id, &b).unwrap(), 0);
    }
    assert_eq!(money::balance(s, H::Escrow, &escrow, &a).unwrap(), 0);
    for f in retired_families() {
        let who = if f == 0xe147 { a } else { id };
        assert_eq!(s.get(&row(f, &a, &who)).unwrap(), None);
        assert_eq!(s.get(&row(f, &b, &who)).unwrap().unwrap()[4..], [12]);
    }
    assert!(s.get(&row(0xe14d, &a, &id)).unwrap().is_some());
    assert!(s.get(&[0xe2, 0x20]).unwrap().is_none());
}

use chain_exec::numbers;
use chain_tx::{envelope::SignedTx, hash::ZERO32, header::TxHeader, schedule::Entry, schema::Value, testing::Wallet};

const ONE: u128 = 1_000_000_000_000_000_000;

fn provider() -> Wallet {
    Wallet::from_seed(b"local test provider")
}

const WRITER: B32 = [45; 32];
const SPENDER: B32 = [78; 32];
fn writer() -> Wallet {
    Wallet::from_seed(b"local writer")
}
fn chain() -> Chain {
    let mut c = Chain::new(sched(vec![]));
    let clock =
        |slot: u64, bps| Entry::new(1, Rules { system_work_bps: bps, ..rules() }.params(), slot, T0 + slot * SLOT_MS);
    let fake = logs_clock(before_switch());
    c.sched = sched(vec![clock(4, 1700), clock(8, 1800)]).map_rule_sets(|r| match r.system_work_bps {
        1700 => fake.clone(),
        1800 => r20(&fake),
        _ => r.clone(),
    });
    let s = &mut c.state;
    let key = provider().key_id();
    let old = asset_fake6529();
    let k = keys::asset(&old);
    let mut t = typed::get::<Asset, _>(s, &k).unwrap();
    t.issued += 2000 * ONE;
    typed::put(s, &k, &t).unwrap();
    numbers::assign(s, numbers::kind::ADDRESS, &ZERO32, &key, 1).unwrap();
    money::credit(s, H::Address, &key, &old, 1000 * ONE).unwrap();
    typed::put(
        s,
        &keys::provider(&key),
        &typed::Provider { version: 1, status: 1, offers: 1, keys: vec![0], ..Default::default() },
    )
    .unwrap();
    typed::put(
        s,
        &keys::serving_key(&key, 0),
        &typed::ServingKey { public_key: [5; 32], active_from: 1, retired_at: 0 },
    )
    .unwrap();
    typed::put(
        s,
        &keys::identity_import(),
        &typed::IdentityImport { file_hash: [1; 32], count: 0, next: 0, start_ms: 0, done_height: 2 },
    )
    .unwrap();
    let signer = writer();
    let wallet = signer.address();
    numbers::assign(s, numbers::kind::ADDRESS, &ZERO32, &signer.key_id(), 1).unwrap();
    numbers::assign(s, numbers::kind::PRINCIPAL, &ZERO32, &WRITER, 1).unwrap();
    money::credit(s, H::Address, &signer.key_id(), &old, 1000 * ONE).unwrap();
    let p = typed::Principal {
        kind: typed::Principal::PERSON,
        status: typed::Principal::ACTIVE,
        anchor: wallet,
        wallets: 1,
        ..Default::default()
    };
    typed::put(s, &keys::principal(&WRITER), &p).unwrap();
    typed::put(
        s,
        &keys::address_binding(&wallet),
        &typed::AddressBinding { principal_id: WRITER, via: 7, index: 0, ..Default::default() },
    )
    .unwrap();
    typed::put(s, &keys::bound_at(&WRITER, 0), &typed::BoundAt { address: wallet }).unwrap();
    typed::put(
        s,
        &keys::principal(&SPENDER),
        &typed::Principal { kind: typed::Principal::SHARED, status: typed::Principal::ACTIVE, ..Default::default() },
    )
    .unwrap();
    c
}
fn pay(code: u16, amount: u128, nonce: u64) -> Vec<u8> {
    sign(provider(), ZERO32, code, vec![Value::Uint(amount)], nonce)
}
fn sign(w: Wallet, principal: B32, code: u16, body: Vec<Value>, nonce: u64) -> Vec<u8> {
    let at = T0 + 4 * SLOT_MS;
    let header = TxHeader {
        rule_version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION - 1,
        principal,
        key_type: 1,
        key_id: w.key_id(),
        nonce,
        not_before: at,
        expires_at: at + 60_000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work: 1_500_000,
        tip_per_ru: 1_000_000_000,
        ..Default::default()
    };
    let mut tx = SignedTx {
        network_id: NID,
        header,
        op_type: code,
        op_version: 1,
        body: Value::Struct(body),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures.push(w.entry(&id));
    tx.encode().unwrap()
}

#[test]
fn signed_bond_and_pending_withdrawal_across_two_replicas() {
    let mut c = chain();
    let mut peer = chain();
    let output = std::env::var_os("RULE19_SWITCH_OUT");
    let before = output.as_ref().map(|_| snapshot(&c));
    let mut frames = Vec::new();
    let id = provider().key_id();
    let a = asset_fake6529();
    let b = asset_6529();
    use chain_tx::{
        hash::{keccak256, Abi},
        nft_works, r19_assets,
    };
    let chunk = vec![45; nft_works::blob::WIDTH];
    let root = Abi::tagged("6529.NftBlobLeaf.v1").uint(0).bytes32(&keccak256(&chunk)).hash();
    let put = sign(
        writer(),
        WRITER,
        nft_works::BLOB_PUT,
        vec![
            Value::Uint(1),
            Value::Uint(chunk.len() as u128),
            Value::b32(&root),
            Value::Uint(0),
            Value::Bytes(chunk),
            Value::List(vec![]),
        ],
        0,
    );
    let grant = sign(
        writer(),
        WRITER,
        r19_assets::SET,
        vec![
            Value::b32(&a),
            Value::b32(&SPENDER),
            Value::Uint(ONE),
            Value::List(vec![Value::Uint(r19_assets::TRANSFER.into())]),
            Value::Uint((T0 + 11 * SLOT_MS).into()),
        ],
        1,
    );
    let pre =
        c.build(4, Body { txs: vec![pay(0x1006, 2 * ONE, 0), pay(0x1008, ONE, 1), put, grant], ..Body::default() });
    let x = c.apply(&pre);
    if output.is_some() {
        frames.push(frame(&c, &pre, &x));
    }
    assert_eq!(x.results, peer.apply(&pre).results);
    assert_eq!(c.state.roots(), peer.state.roots());
    assert_eq!(x.results.iter().map(|r| r.code).collect::<Vec<_>>(), [0, 0, 0, 0]);
    assert_eq!(money::balance(&c.state, H::Bond, &id, &a).unwrap(), 2 * ONE);
    assert!(c.state.get(&keys::provider_bond(&a, &id)).unwrap().is_some());
    let allowance = [&[9u8, 3][..], &WRITER, &SPENDER, &a].concat();
    let blobs = |c: &Chain| {
        c.state
            .entries()
            .unwrap()
            .into_iter()
            .filter(|(k, _)| matches!(k[..2], [0xe1, 0x00 | 0x01 | 0x06 | 0x07 | 0x08]))
            .count()
    };
    assert!(c.state.get(&allowance).unwrap().is_some());
    assert_eq!(blobs(&c), 4);
    let mut observed_due = false;
    for slot in 8..=68 {
        let block = c.build(slot, Body::default());
        let x = c.apply(&block);
        if output.is_some() {
            frames.push(frame(&c, &block, &x));
        }
        for &(bucket, seq) in &x.system.queue.ran {
            let it = chain_state::queue::item(&peer.state, chain_state::queue::EXPIRY, bucket, seq).unwrap();
            if it.kind == 0x0f3a {
                assert_eq!(it.object_ref, id);
                assert_eq!(it.due_time, T0 + 64 * SLOT_MS);
                assert!(slot >= 64);
                assert!(!observed_due);
                observed_due = true;
            }
        }
        assert_eq!(x.results, peer.apply(&block).results);
        assert_eq!(c.state.roots(), peer.state.roots());
        if slot == 8 {
            assert_eq!(blobs(&c), 0);
            assert!(c.state.get(&allowance).unwrap().is_some());
        }
    }
    assert!(observed_due);
    let total = typed::get::<Asset, _>(&c.state, &keys::asset(&a)).unwrap();
    assert_eq!(total.issued, total.burned);
    assert!(!switch::under_way(&c.state).unwrap());
    assert!(c.state.get(&allowance).unwrap().is_none());
    assert_eq!(c.state.get(&keys::provider_bond(&a, &id)).unwrap(), None);
    assert!(c.state.get(&keys::provider(&id)).unwrap().is_some());
    for asset in [&a, &b] {
        for kind in [H::Bond, H::Address] {
            assert_eq!(money::balance(&c.state, kind, &id, asset).unwrap(), 0)
        }
    }
    if let Some(path) = output {
        let file = std::fs::File::create_new(path).unwrap();
        serde_json::to_writer(file, &serde_json::json!({"synthetic":true,"before":before,"frames":frames})).unwrap();
    }
}

fn snapshot(c: &Chain) -> serde_json::Value {
    use chain_tx::hash::hex;
    let (app, registration) = c.state.roots();
    let pairs = c.state.entries().unwrap().into_iter().map(|(k, v)| [hex(&k), hex(&v)]).collect::<Vec<_>>();
    serde_json::json!({"app":hex(&app),"registration":hex(&registration),"pairs":pairs})
}
fn frame(c: &Chain, b: &Owned, x: &chain_block::frame::Applied) -> serde_json::Value {
    use chain_tx::hash::hex;
    let mut f = snapshot(c);
    f["wire"] = hex(&b.block.encode()).into();
    f["blockRoot"] = hex(&b.root()).into();
    f["stateFields"] = hex(&x.commitment.encode()).into();
    f["slot"] = b.block.header.slot.into();
    f["results"] = x
        .results
        .iter()
        .map(|r| {
            serde_json::json!({
                "txId": hex(&r.tx_id), "code": r.code, "detail": r.detail,
                "feePaid": r.fee_paid.to_string(), "ruUsed": r.ru_used,
            })
        })
        .collect();
    f
}

#[test]
fn wrong_preview_index_or_authority_fails_before_mutation() {
    let first = before_switch();
    let right = r20(&first);
    let mut c = chain();
    let roots = c.state.roots();
    let after_table = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    assert_eq!(after_table, chain_tx::versions::FIRST_CHAIN.len() as u32 + 1);
    assert_eq!(right.version, after_table);
    for bad in [
        Rules { version: 19, ..right.clone() },
        Rules { version: after_table + 1, ..right.clone() },
        Rules { min_tx_rule_version: 19, ..right.clone() },
        Rules { currency_asset: asset_fake6529(), ..right.clone() },
    ] {
        assert!(switch::step(&mut c.state, &first, &bad, N0 + 2, 2).is_err());
        assert_eq!(c.state.roots(), roots);
    }
}

#[path = "rule19_switch/assets.rs"]
mod assets;
