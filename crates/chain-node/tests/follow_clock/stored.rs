//! A posted and paid CREATE, its next wake, then a cold FOLLOW on the
//! same branch. Use only the ordinary wallet and committee signatures.
use super::*;
use chain_block::store_sidecar;
use chain_exec::handlers::standing::follow::{producer::SignedCreate, retained::branch::trial::Wake, Checkpoint};
use chain_state::{records, StateView};
use chain_tx::{
    champion_anchor, envelope,
    hash::{hex, keccak256, list_root},
    ids::object_id,
    schema::Value::{self, Bytes, Struct, Uint},
    standing,
};

const MINUTE: u64 = 60_000;

#[path = "stored/refusals.rs"]
mod refusals;

fn version(i: u8) -> Vec<u8> {
    let mut out = 36u32.to_be_bytes().to_vec();
    out.extend([1, 0x55, 0x12, 0x20]);
    out.extend([i; 32]);
    out.extend([i + 1; 32]);
    out.extend((1u64 << 20).to_be_bytes());
    assert!(standing::frozen(&out).is_ok());
    out
}

pub(super) fn leaf(day: u64, i: u8, previous: B32) -> (B32, Vec<u8>) {
    linked_leaf(day, i, previous, previous)
}

fn linked_leaf(day: u64, i: u8, prior_wake: B32, prior_store: B32) -> (B32, Vec<u8>) {
    let mut ce = ID.to_vec();
    ce.extend(day.to_be_bytes());
    ce.extend(prior_wake);
    ce.extend([i + 2; 32]);
    ce.extend(ZERO32);
    ce.extend(ZERO32);
    ce.extend(version(i));
    ce.extend(prior_store);
    ce.extend(ZERO32);
    ce.extend(0u32.to_be_bytes());
    let hash = Abi::tagged("6529.AI.WakeLeaf.v1").bytes32(&keccak256(&ce)).hash();
    (hash, ce)
}

fn signed_leaf(route: &Route, day: u64, i: u8, previous: B32) -> (B32, Vec<u8>) {
    signed_link(route, day, i, previous, previous)
}

fn signed_link(route: &Route, day: u64, i: u8, prior_wake: B32, prior_store: B32) -> (B32, Vec<u8>) {
    let (hash, mut bytes) = linked_leaf(day, i, prior_wake, prior_store);
    let digest = Abi::tagged("6529.AI.SignedLeaf.v1").bytes32(&NET).bytes32(&ID).bytes32(&hash).hash();
    bytes.extend(96u32.to_be_bytes());
    bytes.extend(route.sign_all(&digest));
    (hash, bytes)
}

pub(super) fn create(day: u64) -> (SignedCreate, B32) {
    let first = leaf(day, 1, ZERO32).0;
    let mut body = version(1);
    body.extend([1, 1]);
    body.extend(ID);
    body.extend(first);
    body.extend(day.to_be_bytes());
    (SignedCreate { body: body.try_into().unwrap(), signature: [0; 96] }, first)
}

// Anchor posting uses the address signer namespace. FOLLOW names the
// same wallet's PERSON principal and uses that principal's nonce.
pub(super) fn poster(c: &Chain, principal: B32, time: u64, op: u16, body: Value) -> Vec<u8> {
    let who = wallet(POSTER[0]);
    let header = TxHeader { not_before: time, expires_at: time + 120_000, ..c.header(principal, who.key_id()) };
    let mut tx = SignedTx { network_id: NET, header, op_type: op, op_version: 1, body, signatures: vec![] };
    tx.signatures.push(who.entry(&tx.tx_id().unwrap()));
    tx.encode().unwrap()
}

pub(super) fn creation(route: &mut Route, mut signed: SignedCreate) -> (B32, B32) {
    let bytes = route.direct();
    let key = route.authority();
    let c = &route.chain;
    let admitted = envelope::admit(&bytes, c.next_rules()).unwrap();
    let digest = signed.digest(&admitted, &c.root(), c.height() + 1, key);
    signed.signature = route.sign_all(&digest);
    let inner = Abi::tagged("6529.Trial.StoreTransaction.v1").bytes32(&digest).hash();
    assert_ne!(inner, admitted.tx_id);
    let id = object_id(&inner, 0, keys::family::STORE);
    let before = balances(c);
    let prior = c.root();
    let roots = c.state().roots();
    c.reject_plain(&bytes);
    let mut bad = signed.clone();
    bad.signature[30] ^= 1;
    c.reject_attachment(&bytes, &store_sidecar::creation(&bad));
    let mut other = signed.clone();
    other.body[30] ^= 1;
    c.reject_attachment(&bytes, &store_sidecar::creation(&other));
    assert_eq!(c.root(), prior);
    assert_eq!(balances(c), before);
    assert!(c.state().get(&keys::st_store(&id)).unwrap().is_none());
    c.offered(&bytes, &store_sidecar::creation(&signed));
    let out = route.chain.submit_with_sidecar(bytes, store_sidecar::creation(&signed));
    assert_eq!(out.code, 0, "ACT with CREATE detail {:08x}", out.detail);
    assert_eq!(out.tx_id, admitted.tx_id);
    assert!(out.fee_paid > 0 && out.ru_used > 0);
    assert_eq!(balances(&route.chain), (before.0 - out.fee_paid, before.1 - ONE, before.2 + ONE));
    let row = records::read(route.chain.state(), &keys::st_store(&id)).unwrap();
    assert_eq!(row[4], Uint(1));
    // The paid child receipt commits to the point after the payment
    // prefix. Neither the parent nor the end state can stand in for it.
    let old = [&[0xe1, 0x4f][..], &id].concat();
    assert!(route.chain.state().get(&old).unwrap().is_none());
    let key_bytes = [&[0x0b, 0x1b][..], &id].concat();
    let record = route.chain.state().get(&key_bytes).unwrap().unwrap();
    assert_eq!(&record[..4], &[0x0b, 0x1b, 0, 1]);
    assert_eq!(&record[4..36], &inner);
    for pair in [roots, route.chain.state().roots()] {
        assert_ne!(&record[36..100], &[pair.0, pair.1].concat()[..]);
    }
    assert_eq!(&record[100..254], &signed.body);
    assert_eq!(&record[254..], &signed.signature);
    println!("SIGNED_CREATE|{}|{}|{}|{}|{}", key.height, route.chain.height(), hex(&id), out.fee_paid, out.ru_used);
    (id, inner)
}

fn submit_anchor(route: &mut Route, id: B32, prior: B32) -> (B32, Value) {
    let carrier_height = route.chain.height();
    post(route, id, carrier_height, 9, prior, prior)
}

fn post(route: &mut Route, id: B32, carrier_height: u64, i: u8, prior_wake: B32, prior_store: B32) -> (B32, Value) {
    post_at(route, id, carrier_height, i, prior_wake, prior_store, Posting::SkipMiddle)
}

enum Posting {
    SkipMiddle,
    Continuous,
    SkipEnd,
}

fn post_at(
    route: &mut Route,
    id: B32,
    carrier_height: u64,
    i: u8,
    prior_wake: B32,
    prior_store: B32,
    timing: Posting,
) -> (B32, Value) {
    let time = (route.chain.next_ms() / DAY + 1) * DAY;
    let slot = route.chain.sched().slot_at_ms(time).unwrap();
    route.chain.advance(slot);
    let c = &route.chain;
    let key = route.authority();
    let start = Checkpoint {
        network: NET,
        rule_version: c.next_rules().version,
        height: c.height(),
        root: c.root(),
        time_ms: c.sched().slot_start_ms(c.slot()).unwrap(),
        slot_ms: c.next_rules().slot_ms,
    };
    assert_eq!(start.time_ms, time);
    assert_eq!(start.slot_ms, 30_000);
    let (hash, bytes) = signed_link(route, time / DAY, i, prior_wake, prior_store);
    let minute = u32::try_from(time / MINUTE).unwrap();
    let mut path = minute.to_be_bytes().to_vec();
    path.extend(wallet(POSTER[0]).key_id());
    path.extend(0u64.to_be_bytes());
    let follow = Struct(vec![Value::b32(&id), Bytes(bytes.clone()), Bytes(path.clone())]);
    let body =
        [&id[..], &(bytes.len() as u32).to_be_bytes(), &bytes, &(path.len() as u32).to_be_bytes(), &path].concat();

    let mut wake = Wake { body: &body, start_signature: [0; 96] };
    wake.start_signature = route.sign_all(&wake.digest(start, key));
    let root = list_root("6529.AI.ChampionRoot.v1", &[hash]);
    assert_eq!(wake.subject(), Some((ID, wallet(POSTER[0]).key_id(), minute, root)));
    let post = Struct(vec![
        Uint(3),
        Uint(minute.into()),
        Uint(2),
        Uint(65535),
        Value::b32(&root),
        Uint(1),
        Uint(0),
        Uint(0),
        Bytes(wake.cid(start, key)),
    ]);
    let bytes = poster(c, ZERO32, time + MINUTE, champion_anchor::CODE, post);
    let payer = |c: &Chain| {
        money::balance(c.state(), HolderKind::Address, &wallet(POSTER[0]).key_id(), &c.next_rules().currency_asset)
            .unwrap()
    };
    let starting = payer(c);
    let expected = match timing {
        Posting::SkipMiddle => {
            route.chain.skip(1);
            (slot + 2, start.height + 1)
        }
        Posting::Continuous => {
            route.chain.advance(slot + 1);
            (slot + 2, start.height + 2)
        }
        Posting::SkipEnd => {
            route.chain.advance(slot + 1);
            route.chain.skip(1);
            (slot + 3, start.height + 2)
        }
    };
    route.chain.reject_attachment(&bytes, &store_sidecar::posting(key.height, carrier_height, start.height - 1, &wake));
    route.chain.offered(&bytes, &store_sidecar::posting(key.height, carrier_height, start.height, &wake));
    let out =
        route.chain.submit_with_sidecar(bytes, store_sidecar::posting(key.height, carrier_height, start.height, &wake));
    assert_eq!(out.code, 0, "POST detail {:08x}", out.detail);
    assert!(out.fee_paid > 0 && out.ru_used > 0);
    assert_eq!(starting, payer(&route.chain) + out.fee_paid);
    assert_eq!((route.chain.slot(), route.chain.height()), expected);
    println!("SIGNED_WAKE|{}|{}|{}|{}|{}", start.height, route.chain.height(), hex(&hash), out.fee_paid, out.ru_used);
    (hash, follow)
}

#[test]
fn the_signed_minute_can_contain_a_block_before_its_first_eligible_post() {
    let day = schedule().entries()[19].activation_time_ms / DAY + 1;
    let (signed, mut prior) = create(day);
    let mut route = Route::installed(true, signed.cid());
    let (id, _) = creation(&mut route, signed);
    let carrier = route.chain.height();
    for (i, timing) in [(9, Posting::Continuous), (10, Posting::SkipEnd)] {
        let (hash, follow) = post_at(&mut route, id, carrier, i, prior, prior, timing);
        let c = &mut route.chain;
        let request = poster(c, POSTER, c.next_ms(), actions::FOLLOW, follow);
        let hot = c.preview(&request);
        assert_eq!(hot.code, 0);
        c.cold();
        let paid = c.submit(request.clone());
        assert_eq!(paid, hot);
        assert!(paid.fee_paid > 0 && paid.ru_used > 0);
        c.reject_plain(&request);
        c.cold();
        let row = records::read(c.state(), &keys::st_store(&id)).unwrap();
        assert_eq!(row[12], Value::b32(&hash));
        assert_eq!(row[13], Uint((c.next_ms() / DAY).into()));
        prior = hash;
    }
}

#[test]
fn signed_store_follow_reopens_at_the_paid_post() {
    let day = schedule().entries()[19].activation_time_ms / DAY + 1;
    let (signed, first) = create(day);
    let mut route = Route::installed(true, signed.cid());
    assert_eq!(route.chain.next_ms() / DAY, day);
    let (id, inner) = creation(&mut route, signed);
    let (hash, follow) = submit_anchor(&mut route, id, first);
    // Even another signed leaf for the same day cannot replace the
    // original committed by the posted root on the accepted branch.
    let (different, other) = signed_leaf(&route, day + 1, 10, first);
    assert_ne!(different, hash);
    let c = &mut route.chain;
    let old = records::read(c.state(), &keys::st_store(&id)).unwrap();
    let parent = (c.height(), c.root(), c.state().roots());
    let request = poster(c, POSTER, c.next_ms(), actions::FOLLOW, follow.clone());
    let hot = c.preview(&request);
    assert_eq!(hot.code, 0);
    c.cold();
    assert_eq!(parent, (c.height(), c.root(), c.state().roots()));
    assert_eq!(request, poster(c, POSTER, c.next_ms(), actions::FOLLOW, follow.clone()));
    let mut unposted = follow.clone();
    let Struct(ref mut fields) = unposted else { panic!("FOLLOW body") };
    fields[1] = Bytes(other);
    let rejected = c.preview(&poster(c, POSTER, c.next_ms(), actions::FOLLOW, unposted));
    assert_eq!(rejected.code, 0x2b24);
    assert_ne!(rejected.tx_id, hot.tx_id);
    assert!(rejected.fee_paid > 0 && rejected.ru_used > 0);
    println!(
        "FOLLOW_REFUSAL|{:04X}|{}|{}|{}",
        rejected.code,
        hex(&rejected.tx_id),
        rejected.fee_paid,
        rejected.ru_used
    );
    let mut wrong = follow;
    let Struct(ref mut fields) = wrong else { panic!("FOLLOW body") };
    let Bytes(ref mut proof) = fields[1] else { panic!("wake bytes") };
    *proof.last_mut().unwrap() ^= 1;
    let changed = poster(c, POSTER, c.next_ms(), actions::FOLLOW, wrong);
    let refused = c.preview(&changed);
    assert_eq!(refused.code, 0x2b26);
    assert!(refused.fee_paid > 0 && refused.ru_used > 0);
    println!("FOLLOW_REFUSAL|{:04X}|{}|{}|{}", refused.code, hex(&refused.tx_id), refused.fee_paid, refused.ru_used);
    assert_ne!(refused.tx_id, hot.tx_id);
    assert_eq!(parent, (c.height(), c.root(), c.state().roots()));
    let payer =
        |c: &Chain| money::balance(c.state(), HolderKind::Principal, &POSTER, &c.next_rules().currency_asset).unwrap();
    let starting = payer(c);
    let receipt = c.submit(request.clone());
    assert_eq!(receipt, hot);
    c.reject_plain(&request);
    assert_eq!(receipt.code, 0, "FOLLOW detail {:08x}", receipt.detail);
    assert!(receipt.fee_paid > 0 && receipt.ru_used > 0);
    assert_eq!(starting, payer(c) + receipt.fee_paid);
    let new = records::read(c.state(), &keys::st_store(&id)).unwrap();
    assert_eq!(old[4], Uint(1));
    assert_eq!(old[12], Value::b32(&first));
    assert_eq!(old[13], Uint(day.into()));
    assert_eq!(new[4], Uint(2));
    assert_eq!(old[..4], new[..4]);
    assert_eq!(new[8], Uint(0));
    assert_eq!(new[9], Uint((day + 1).into()));
    assert_eq!(old[10..12], new[10..12]);
    let latest = standing::frozen(&version(9)).unwrap();
    let expected = Struct(vec![
        Bytes(latest.cid.to_vec()),
        Value::b32(&latest.root),
        Uint(latest.size.into()),
        Uint((day + 1).into()),
    ]);
    assert_eq!(new[5], expected);
    assert_eq!(new[6], old[5]);
    assert_eq!(new[12], Value::b32(&hash));
    assert_eq!(new[13], Uint((day + 1).into()));
    c.cold();
    assert_eq!(records::read(c.state(), &keys::st_store(&id)).unwrap(), new);
    assert_eq!(starting, payer(c) + receipt.fee_paid);
    c.reject_plain(&request);
    println!(
        "SIGNED_FOLLOW|{}|{}|{}|{}|{}|{}|{}|{}",
        parent.0,
        c.height(),
        hex(&id),
        hex(&inner),
        hex(&receipt.tx_id),
        hex(&c.root()),
        receipt.fee_paid,
        receipt.ru_used
    );
    c.finalize_follow(&id, receipt);
}

#[path = "stored/delayed.rs"]
mod delayed;
