//! Signed service and store operations on two local copies of the same chain.
#![cfg(feature = "test-chain")]
use chain_block::testing::*;
use chain_exec::{
    held_money, money,
    typed::{self, AddressBinding, BoundAt, IdentityImport, Principal},
};
use chain_state::{
    keys::{self, HolderKind},
    randao,
    state::StateView,
};
use chain_tx::{
    envelope::SignedTx,
    hash::{Abi, B32, ZERO32},
    header::TxHeader,
    ids::{asset_fake6529, object_id},
    ops::Op,
    rules::Rules,
    schema::Value::{self, Bytes as B, List as L, Struct as V, Uint as U},
    standing as op,
    testing::Wallet,
};

const RATE: u128 = 10 * ONE;
const ONE: u128 = 1_000_000_000_000_000_000;
fn b(x: B32) -> Value {
    B(x.to_vec())
}
fn wallet(i: u8) -> Wallet {
    Wallet::from_seed(&[b's', i])
}
fn chain() -> Chain {
    let mut c = Chain::new(sched(vec![]));
    c.sched = sched(vec![chain_tx::schedule::Entry::new(
        1,
        Rules { system_work_bps: 1700, ..rules() }.params(),
        4,
        T0 + 4 * SLOT_MS,
    )])
    .map_rule_sets(|r| if r.system_work_bps == 1700 { logs_clock(Rules::rule19_devnet(NID)) } else { r.clone() });
    let s = &mut c.state;
    typed::put(
        s,
        &keys::identity_import(),
        &IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 1 },
    )
    .unwrap();
    for i in [40, 41, 42] {
        let p = [i; 32];
        let a = wallet(i).address();
        typed::put(
            s,
            &keys::principal(&p),
            &Principal {
                kind: Principal::PERSON,
                status: Principal::ACTIVE,
                anchor: a,
                wallets: 1,
                ..Default::default()
            },
        )
        .unwrap();
        typed::put(s, &keys::address_binding(&a), &AddressBinding { principal_id: p, via: 7, ..Default::default() })
            .unwrap();
        typed::put(s, &keys::bound_at(&p, 0), &BoundAt { address: a }).unwrap();
        money::credit(s, HolderKind::Address, &wallet(i).key_id(), &asset_fake6529(), 1000 * ONE).unwrap();
    }
    c
}
fn sign(i: u8, nonce: u64, slot: u64, code: u16, fields: Vec<Value>) -> (Vec<u8>, B32) {
    let at = T0 + slot * SLOT_MS;
    let w = wallet(i);
    let header = TxHeader {
        rule_version: 19,
        principal: [i; 32],
        key_type: 1,
        key_id: w.key_id(),
        nonce,
        not_before: at,
        expires_at: at + 60000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work: 2_000_000,
        tip_per_ru: 1_000_000_000,
        ..Default::default()
    };
    let body = Op::from_value(code, &V(fields)).unwrap().to_value();
    let mut tx = SignedTx { network_id: NID, header, op_type: code, op_version: 1, body, signatures: vec![] };
    let id = tx.tx_id().unwrap();
    tx.signatures.push(w.entry(&id));
    let bytes = tx.encode().unwrap();
    eprintln!("code={code:04x} bytes={}", bytes.len());
    assert!(bytes.len() <= 4096);
    (bytes, id)
}
fn apply(c: &mut Chain, peer: &mut Chain, slot: u64, txs: Vec<Vec<u8>>, expected: &[u16]) -> u128 {
    let block = c.build(slot, Body { txs, ..Body::default() });
    let first = c.apply(&block);
    let second = peer.apply(&block);
    assert_eq!(first.results, second.results);
    assert_eq!(c.state.roots(), peer.state.roots());
    let work: Vec<_> = first.results.iter().map(|r| r.ru_used).collect();
    eprintln!("standing slot={slot} bytes={} work={work:?}", block.block.encoded_len());
    assert_eq!(first.results.iter().map(|r| r.code).collect::<Vec<_>>(), expected);
    assert!(work.iter().all(|w| *w > 0 && *w <= 2_000_000));
    first.results.iter().map(|r| r.fee_paid).sum()
}
fn proof(id: B32, d: u32, version: u32, kind: u8) -> (Vec<u8>, B32) {
    let segment = [7; 64];
    let mut h = op::sha(&[&[0][..], &segment].concat());
    let mut path = vec![];
    for _ in 0..35 {
        path.extend_from_slice(&h);
        h = op::sha(&[&[1][..], &h, &h].concat())
    }
    let root = op::sha(&[&[2][..], &(1u64 << 41).to_be_bytes(), &h].concat());

    let n: u32 = if kind <= 2 { 2 } else { 1 };
    let mut bytes = if kind == 1 { vec![] } else { 1u32.to_be_bytes().to_vec() };
    bytes.extend(id);
    bytes.extend(d.to_be_bytes());
    bytes.extend(version.to_be_bytes());
    bytes.push(kind);
    bytes.extend(n.to_be_bytes());
    for _ in 0..n {
        bytes.extend(64u32.to_be_bytes());
        bytes.extend(segment);
        bytes.extend(35u32.to_be_bytes());
        bytes.extend_from_slice(&path)
    }
    (bytes, root)
}

#[test]
fn signed_standing_replay() {
    let mut c = chain();
    let mut peer = chain();
    let prior = randao::state(&c.state).unwrap().mix;
    let d = N0 + 1;
    let cid = B([&[1, 0x55, 0x12, 0x20][..], &[1; 32]].concat());
    let (_, root) = proof(ZERO32, d, 1, 1);
    let (create, tx) =
        sign(40, 0, 4, op::CREATE, vec![cid.clone(), b(root), U(1 << 41), U(1), U(0), b(ZERO32), b(ZERO32), U(0)]);
    let id = object_id(&tx, 0, 0x0b13);
    let mut cur = op::sha(&[&[0][..], &[41; 32]].concat());
    let mut proof_data = [0u32.to_be_bytes(), 32u32.to_be_bytes()].concat();
    for i in 0..32u8 {
        let sibling = [i + 1; 32];
        proof_data.extend(sibling);
        cur = op::sha(&[&[1][..], &cur, &sibling].concat());
    }
    let count = u32::MAX.to_be_bytes();
    let list = op::sha(&[&[2][..], &count, &cur].concat());
    let allow = [&list[..], &count].concat();
    let evidence = [&1u32.to_be_bytes()[..], &[0, 1], &(proof_data.len() as u32).to_be_bytes(), &proof_data].concat();
    let (open, tx) = sign(
        40,
        1,
        4,
        op::OPEN,
        vec![
            b(asset_fake6529()),
            U(RATE),
            U(1),
            U(1),
            U(10 * RATE),
            b(id),
            B(vec![]),
            U(0),
            L(vec![
                V(vec![U(32), L(vec![]), B(vec![])]),
                V(vec![U(38), L(vec![]), B(allow)]),
                V(vec![U(2), L(vec![U(0), U(1)]), B(vec![])]),
            ]),
            L(vec![]),
            b(ZERO32),
        ],
    );
    let pay = object_id(&tx, 0, 0x0b10);
    apply(&mut c, &mut peer, 4, vec![create, open], &[0, 0]);
    let group = c.state.get(&keys::st_day_seeds(d / 32)).unwrap().unwrap();
    let i = 8 + 32 * (d % 32) as usize;
    assert_eq!(&group[i..i + 32], &Abi::tagged("6529.StandingSeed.v1").uint(d.into()).bytes32(&prior).hash());
    let held = |c: &Chain| held_money::held(&c.state, &pay, &asset_fake6529()).unwrap();
    assert_eq!(held(&c), 10 * RATE);
    let enter = |p| vec![b(pay), U(1), U(0), b(ZERO32), U(0), b(ZERO32), B(p), B(evidence.clone())];
    let (join, _) = proof(id, d, 1, 1);
    let mut bad = join.clone();
    *bad.last_mut().unwrap() ^= 1;
    let forged = sign(41, 0, 5, op::JOIN, enter(bad)).0;
    let take = sign(41, 1, 5, op::JOIN, enter(join)).0;
    let topup = sign(40, 2, 5, op::TOPUP, vec![b(pay), U(RATE)]).0;
    apply(&mut c, &mut peer, 5, vec![forged, take, topup], &[0x2b18, 0, 0]);
    assert_eq!(held(&c), 11 * RATE);
    let mv = sign(40, 3, 8, op::MOVE, vec![b(id), cid, b(root), U(1 << 41)]).0;
    let audit = sign(41, 2, 8, op::PROVE, vec![B(proof(id, d + 1, 1, 3).0)]).0;
    apply(&mut c, &mut peer, 8, vec![mv, audit], &[0, 0]);
    apply(&mut c, &mut peer, 9, vec![], &[]);
    let version = sign(41, 3, 12, op::PROVE, vec![B(proof(id, d + 2, 2, 2).0)]).0;
    let claim = sign(41, 4, 12, op::CLAIM, vec![L(vec![V(vec![b(pay), U(0)])]), B(vec![])]).0;
    let cash =
        |c: &Chain| money::balance(&c.state, HolderKind::Address, &wallet(41).key_id(), &asset_fake6529()).unwrap();
    let before = cash(&c);
    let fees = apply(&mut c, &mut peer, 12, vec![version, claim], &[0, 0]);
    assert_eq!(cash(&c) + fees, before + RATE);

    assert_eq!(held(&c), 10 * RATE);
    // The wallet still holds funds, but a spent claim cannot pay its own reservation.
    let duplicate = sign(41, 5, 13, op::CLAIM, vec![L(vec![V(vec![b(pay), U(0)])]), B(vec![])]).0;
    let draft = c.draft(13, Body { txs: vec![duplicate], ..Body::default() });
    assert!(
        matches!(invalid_of(c.run_draft(&draft)),chain_block::frame::Invalid::Tx{item:0,reject} if reject.code==0x0305)
    );
    let leave = sign(41, 5, 13, op::LEAVE, vec![L(vec![b(pay)])]).0;
    let stop = sign(40, 4, 13, op::STOP, vec![b(pay)]).0;
    apply(&mut c, &mut peer, 13, vec![leave, stop], &[0, 0]);
    // The largest store gets seven days of notice. Day two plus seven, less one already paid.
    assert_eq!(held(&c), 8 * RATE);
}

#[test]
fn signed_watcher_priced_on_both_peers() {
    use chain_tx::{envelope::domain_separator, hash::keccak256, work::admission_op_work};
    let mut c = chain();
    let mut peer = chain();
    let mut arg = vec![0; 47];
    arg[0] = 1;
    arg[45] = 1;
    arg[46] = 1;
    let (open, tx) = sign(
        40,
        0,
        4,
        op::OPEN,
        vec![
            b(asset_fake6529()),
            U(RATE),
            U(1),
            U(1),
            U(10 * RATE),
            b(ZERO32),
            B(vec![]),
            U(0),
            L(vec![V(vec![U(39), L(vec![]), B(arg)])]),
            L(vec![b([42; 32])]),
            b(ZERO32),
        ],
    );
    let pay = object_id(&tx, 0, 0x0b10);
    let join = sign(41, 0, 4, op::JOIN, vec![b(pay), U(1), U(0), b(ZERO32), U(0), b(ZERO32), B(vec![]), B(vec![])]).0;
    apply(&mut c, &mut peer, 4, vec![open, join], &[0, 0]);
    let d = N0 + 2;
    let mut words = Vec::new();
    words.extend(keccak256(b"StandingAttest(bytes32 standingId,bytes32 principal,uint32 fromDay,uint32 toDay,bytes32 reportHash,uint8 verdict)"));
    words.extend(pay);
    words.extend([41; 32]);
    words.extend(chain_tx::hash::uint_word(d.into()));
    words.extend(chain_tx::hash::uint_word(d.into()));
    words.extend(ZERO32);
    words.extend(chain_tx::hash::uint_word(1));
    let hash = keccak256(&[&[25, 1][..], &domain_separator(&NID), &keccak256(&words)].concat());
    let sig = wallet(42).sign(&hash);
    let one = 1u32.to_be_bytes();
    let data = [
        &one[..],
        &[0, 0],
        &113u32.to_be_bytes(),
        &one,
        &d.to_be_bytes(),
        &d.to_be_bytes(),
        &ZERO32,
        &65u32.to_be_bytes(),
        &sig,
    ]
    .concat();
    let claim = |e| vec![L(vec![V(vec![b(pay), U(0)])]), B(e)];
    let price =
        |e| admission_op_work(&Op::from_value(op::CLAIM, &V(claim(e))).unwrap(), &Rules::rule19_devnet(NID)).unwrap();
    assert_eq!(price(data.clone()), price(vec![]) + 120000);
    let exact = |bytes: Vec<u8>| {
        let op = Op::from_value(op::CLAIM, &V(claim(bytes.clone()))).unwrap();
        chain_exec::handlers::standing::price_bound(&c.state, &op, price(bytes)).unwrap()
    };
    assert_eq!(exact(data.clone()), 10300 + 6000 + 93000);
    assert_eq!(exact(vec![]), exact(data.clone()));
    let withdraw = sign(41, 1, 12, op::CLAIM, claim(data)).0;
    let balance =
        |c: &Chain| money::balance(&c.state, HolderKind::Address, &wallet(41).key_id(), &asset_fake6529()).unwrap();
    let before = balance(&c);
    let fee = apply(&mut c, &mut peer, 12, vec![withdraw], &[0]);
    assert_eq!(balance(&c) + fee, before + RATE);
    assert_eq!(held_money::held(&c.state, &pay, &asset_fake6529()).unwrap(), 9 * RATE);
}
