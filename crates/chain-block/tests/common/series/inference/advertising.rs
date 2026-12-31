//! Check the payer's signed request locally. On the chain, the identity
//! posts only the digest, a synthetic content identifier and the deadline.
use super::*;
use chain_tx::{envelope::domain_separator, hash::keccak256_parts, schema::Reader, sig};

const REQUEST: B32 = [41; 32];
const DEPOSIT: u128 = COIN / 10;

// AI.3.4 uses the transaction domain, but this signature is off chain.
// The request refers to the model previously listed on this branch.
fn digest(model: B32, payer: B32, end: u64) -> B32 {
    let hash = Abi::tagged(concat!(
        "AiChannelRequest(bytes32 requestId,bytes32 payer,bytes32[] modelIds,uint8 classes,",
        "uint64 volumeIn,uint64 volumeOut,uint32 termDays,uint128 maxPriceInPerM,",
        "uint128 maxPriceOutPerM,uint32 maxTtftMs,uint32 minTokensPerSec,uint16 maxConcurrent,",
        "uint8 transport,bytes32 termsHash,bytes32 replyKey,uint64 expiresAt)"
    ))
    .bytes32(&REQUEST)
    .bytes32(&payer)
    .bytes32(&keccak256(&model))
    .uint(1)
    .uint(4096)
    .uint(8192)
    .uint(1)
    .uint(COIN)
    .uint(2 * COIN)
    .uint(750)
    .uint(30)
    .uint(4)
    .uint(1)
    .bytes32(&[78; 32])
    .bytes32(&[79; 32])
    .uint(end.into())
    .hash();
    keccak256_parts(&[b"\x19\x01", &domain_separator(&actions::NET), &hash])
}

pub(super) fn body(model: B32, end: u64) -> Value {
    S(vec![b(REQUEST), b(digest(model, person(BUYER), end)), Value::Bytes(cid(42)), N(end.into())])
}

pub(super) struct Advertisement {
    id: B32,
    record: Vec<u8>,
    index: Vec<u8>,
}

pub(super) fn open(life: &mut Story<'_>, model: B32) -> Advertisement {
    let now = life.time();
    let end = now + HOUR;
    let payer = person(BUYER);
    let member: typed::Principal = typed::get(&life.chain.state, &keys::principal(&payer)).unwrap();
    let listed: typed::ModelEntry = typed::get(&life.chain.state, &keys::model_entry(&model)).unwrap();
    assert_eq!(listed.status, models::status::REGISTERED);
    let signature = wallet(BUYER).sign(&digest(model, payer, end));
    let post = |life: &mut Story<'_>, expiry, status, debit| {
        request(life, BUYER, actions::POST, body(model, expiry), status, (debit, 0))
    };
    post(life, now, codes::BAD_EXPIRY, 0);
    let id = object_id(&post(life, end, 0, DEPOSIT), 0, 0x1206);
    let record = [&[0x12, 6][..], &id].concat();
    let index = [&[0xe1, 0x4f][..], &payer, &REQUEST].concat();
    let read = |life: &Story<'_>| life.chain.state.get(&record).unwrap().unwrap();
    let posted = read(life);
    post(life, end, 0x3036, 0);
    assert_eq!(read(life), posted);
    assert_eq!(life.chain.state.get(&index).unwrap().unwrap(), [&[0xe1, 0x4f, 0, 1][..], &id].concat());
    let mut r = Reader::new(&posted);
    assert_eq!((r.u16().unwrap(), r.u16().unwrap()), (0x1206, 1));
    assert_eq!((r.b32().unwrap(), r.b32().unwrap()), (payer, REQUEST));
    let observed = r.b32().unwrap();
    let n = r.u32().unwrap();
    assert_eq!(r.take(n as usize).unwrap(), cid(42));
    let expiry = r.u64().unwrap();
    assert_eq!((expiry, r.b32().unwrap(), r.u128().unwrap()), (end, life.cur(), DEPOSIT));
    r.finish().unwrap();
    assert_eq!(observed, digest(model, payer, expiry));
    assert_eq!(sig::recover_secp256k1(&observed, &signature).unwrap(), member.anchor);
    assert_ne!(sig::recover_secp256k1(&digest(model, person(1), expiry), &signature).ok(), Some(member.anchor));
    assert_eq!(held_money::held(&life.chain.state, &id, &life.cur()).unwrap(), DEPOSIT);
    Advertisement { id, record, index }
}

impl Advertisement {
    pub(super) fn refund(&self, life: &mut Story<'_>, cut: u64) {
        let before = balance(life, HolderKind::Principal, &person(BUYER));
        until(life, cut + SLOTS);
        assert_eq!(held_money::held(&life.chain.state, &self.id, &life.cur()).unwrap(), DEPOSIT);
        life.block(life.next(), None);
        assert_eq!(held_money::held(&life.chain.state, &self.id, &life.cur()).unwrap(), 0);
        assert_eq!(balance(life, HolderKind::Principal, &person(BUYER)), before + DEPOSIT);
        for key in [&self.record, &self.index] {
            assert_eq!(life.chain.state.get(key).unwrap(), None);
        }
    }
}
