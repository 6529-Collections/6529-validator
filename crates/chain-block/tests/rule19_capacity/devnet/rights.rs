//! Signed rehearsal against the draft registry. Synthetic fixtures only.
use super::*;
use chain_exec::typed::{Covenant, Holding, NftClass, Owned as Count, Power, Resale, Unit, Work};
use chain_tx::{ids, nft_rights as rights};
use Value::{List as L, Struct as S, Uint as N};
const ART: B32 = [0x93; 32];
const DRAFT: B32 = [0x94; 32];
const ACTOR: B32 = [40; 32];
fn b(x: B32) -> Value {
    Value::b32(&x)
}
fn setup_rights() -> Chain {
    let mut c = setup();
    let s = &mut c.state;
    let open = Work {
        status: Work::OPEN,
        birth_currency: asset_fake6529(),
        class_count: 1,
        mutability: 1,
        creators: vec![ACTOR, [41; 32]],
        conservation_tier: 3,
        ..Default::default()
    };
    let draft = Work {
        status: Work::DRAFT,
        birth_currency: asset_fake6529(),
        maker: ACTOR,
        creators: vec![ACTOR],
        expires_ms: T0 + 16 * SLOT_MS,
        ..Default::default()
    };
    let class = NftClass {
        numbering: 2,
        supply_rule: 1,
        variation: 1,
        minted: 3,
        cap: 3,
        binding: 1,
        resale: Resale { base: 1, rate_bps: 1000, ..Default::default() },
        ..Default::default()
    };
    typed::put(s, &keys::work(&ART), &open).unwrap();
    typed::put(s, &keys::work(&DRAFT), &draft).unwrap();
    typed::put(s, &keys::nft_class(&ART, 1), &class).unwrap();
    let royalty = Power { power: 7, holder: 1, rule: 1, ..Default::default() };
    typed::put(s, &keys::covenant(&ART), &Covenant { delay_days: 1, powers: vec![royalty] }).unwrap();
    for (i, qty) in [(7, 2u64), (40, 1)] {
        let holder = word(i);
        let h = Holding { quantity: qty, avg_acquired_ms: T0, last_update_ms: T0, ..Default::default() };
        let o = Count { quantity: qty.into(), avg_acquired_ms: T0, last_update_ms: T0, ..Default::default() };
        typed::put(s, &keys::holding(&ART, 1, &holder), &h).unwrap();
        typed::put(s, &keys::owned(Count::WORK, &ART, &holder), &o).unwrap();
    }
    for serial in 1..=3 {
        let unit = Unit {
            holder: word(if serial == 3 { 40 } else { 7 }),
            holder_count: 1,
            status: Unit::HELD,
            acquired_ms: T0,
            ..Default::default()
        };
        typed::put(s, &keys::unit(&ART, 1, serial), &unit).unwrap();
    }
    chain_state::records::write(s, &keys::receivable(&w(8).address()), vec![]).unwrap();
    for p in [40, 41] {
        money::credit(s, HolderKind::Principal, &[p; 32], &asset_fake6529(), 100 * ONE).unwrap()
    }
    c
}
struct Replay {
    a: Chain,
    b: Chain,
    slot: u64,
    nonces: [u64; 49],
}
impl Replay {
    fn new() -> Self {
        Self { a: setup_rights(), b: setup_rights(), slot: 4, nonces: [0; 49] }
    }
    fn send(&mut self, i: u8, code: u16, fields: Vec<Value>) -> B32 {
        let op = Op::from_value(code, &S(fields)).unwrap();
        let rules = Rules::rule19_devnet(NID);
        let max =
            chain_tx::work::admission_bound_for(&op, true, &[w(i).entry(&ZERO32)], &rules, false, &Default::default())
                .unwrap();
        let p = if rights::identity(code) { [i; 32] } else { ZERO32 };
        let nonce = &mut self.nonces[i as usize];
        let (raw, id) = signed_at(i, p, op, self.slot, *nonce, max);
        *nonce += 1;
        rehearsal_tx(&raw, self.a.sched.rules_at(self.slot).unwrap(), id);
        let block = self.a.build(self.slot, Body { txs: vec![raw], ..Default::default() });
        self.slot += 1;
        let result = self.a.apply(&block);
        assert_eq!(result.results, self.b.apply(&block).results);
        assert_eq!(self.a.state.roots(), self.b.state.roots());
        assert_eq!(result.results.len(), 1);
        assert_eq!(result.results[0].code, 0, "NFT rights {code:04x}");
        eprintln!("rights {code:04x} bytes={} ru={}", block.block.encoded_len(), result.results[0].ru_used);
        id
    }
}
#[test]
fn signed_lock_grant_and_release() {
    let mut r = Replay::new();
    let end = T0 + 16 * SLOT_MS;
    let hold =
        r.send(7, rights::LOCK, vec![b(ART), N(1), N(1), N(1), N(2), b(word(8)), N(end.into()), N(0), b(ZERO32)]);
    r.send(8, rights::UNLOCK, vec![b(ids::object_id(&hold, 0, 0x1740))]);
    let from = T0 + r.slot * SLOT_MS;
    r.send(7, rights::GRANT, vec![b(ART), N(1), N(1), N(1), N(1), N(0), N(2), b(word(8)), N(end.into()), N(3), N(0)]);
    let grant = S(vec![N(1), N(0), N(3), N(0), b(word(8)), N(from.into()), N(end.into()), N(1), N(1)]);
    r.send(8, rights::END, vec![b(ART), N(1), N(1), b(ZERO32), grant]);
    let u: Unit = typed::get(&r.a.state, &keys::unit(&ART, 1, 1)).unwrap();
    assert_eq!((u.holder, u.flags, u.lock_ref), (word(7), 0, ZERO32));
}
#[test]
fn signed_composition_and_attestors() {
    let mut r = Replay::new();
    r.send(40, rights::COMPOSE, vec![b(DRAFT), L(vec![S(vec![N(1), L(vec![S(vec![b(ART), N(1)])])])]), N(0)]);
    r.send(40, rights::CITE, vec![b(DRAFT), L(vec![S(vec![N(2), b(ART)])])]);
    r.send(40, rights::SET, vec![N(2), L(vec![b(ACTOR), b([41; 32])]), Value::Bytes(vec![])]);
}
#[test]
fn signed_lien_funding_and_repayment() {
    let mut r = Replay::new();
    let w: Work = typed::get(&r.a.state, &keys::work(&ART)).unwrap();
    let u: Unit = typed::get(&r.a.state, &keys::unit(&ART, 1, 3)).unwrap();
    use chain_exec::handlers::market::{unit_bind, work_bind};
    let bind = unit_bind(&work_bind(&ART, &w), 1, 3, &u);
    let offer = || {
        vec![
            b(ART),
            N(1),
            N(3),
            b(asset_fake6529()),
            N(1000),
            N(1100),
            N(1500),
            N(3600000),
            N((T0 + 16 * SLOT_MS).into()),
            N(86400000),
            N(2000),
            N(0),
            b(ZERO32),
            b(bind),
        ]
    };
    let id = ids::object_id(&r.send(40, rights::LIEN_SET, offer()), 0, 0x1740);
    r.send(40, rights::LIEN_RELEASE, vec![b(id), N(1)]);
    let id = ids::object_id(&r.send(40, rights::LIEN_SET, offer()), 0, 0x1740);
    r.send(41, rights::LIEN_FUND, vec![b(id), N(1), N(1000), N(1100), N(0), b(bind), N(100)]);
    r.send(40, rights::LIEN_SETTLE, vec![b(id), N(2), N(1100), N(0)]);
    let unit: Unit = typed::get(&r.a.state, &keys::unit(&ART, 1, 3)).unwrap();
    assert_eq!((unit.holder, unit.flags, unit.lock_ref), (word(40), 0, ZERO32));
}

impl Replay {
    fn with(f: impl Fn(&mut Chain)) -> Self {
        let mut r = Self::new();
        f(&mut r.a);
        f(&mut r.b);
        r
    }
}
/// Immutable sidecar values of the draft's CLASS_ADD extensions.
fn fixture(c: &mut Chain, family: u16, work: B32, class: bool, bytes: &[u8]) {
    use chain_state::state::StateWrite;
    let mut k = family.to_be_bytes().to_vec();
    k.extend(work);
    if class {
        k.push(1)
    }
    let mut b = family.to_be_bytes().to_vec();
    b.extend(1u16.to_be_bytes());
    b.extend(bytes);
    c.state.set(&k, b).unwrap();
}
#[test]
fn signed_vault_and_slot() {
    let mut r = Replay::with(|c| {
        fixture(c, 0xe129, ART, true, &[]);
        let mut slots = vec![0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 1];
        slots.extend(ART);
        slots.push(1);
        fixture(c, 0xe124, ART, false, &slots);
    });
    let entry = || vec![b(ART), N(1), N(1), N(2), b(ART), N(1), N(2), N(1)];
    r.send(7, rights::DEPOSIT, entry());
    r.send(7, rights::WITHDRAW, entry());
    r.send(7, rights::EQUIP, vec![b(ART), N(1), N(1), N(1), b(ART), N(1), N(2)]);
    r.send(7, rights::REMOVE, vec![b(ART), N(1), N(1), N(1)]);
    let u: Unit = typed::get(&r.a.state, &keys::unit(&ART, 1, 2)).unwrap();
    assert_eq!((u.holder, u.holder_count, u.lock_ref), (word(7), 3, ZERO32));
}
#[test]
fn signed_recipe() {
    let out = [0x95; 32];
    let mut r = Replay::with(|c| {
        let work = Work {
            status: Work::OPEN,
            birth_currency: asset_fake6529(),
            class_count: 1,
            creators: vec![ACTOR],
            conservation_tier: 3,
            ..Default::default()
        };
        let class = NftClass {
            role: 7,
            variation: 1,
            supply_rule: 8,
            sale_handler: 8,
            numbering: 2,
            binding: 1,
            cap: 1,
            ..Default::default()
        };
        let p = Power { power: 1, holder: 1, rule: 1, ..Default::default() };
        typed::put(&mut c.state, &keys::work(&out), &work).unwrap();
        typed::put(&mut c.state, &keys::nft_class(&out, 1), &class).unwrap();
        typed::put(&mut c.state, &keys::covenant(&out), &Covenant { delay_days: 1, powers: vec![p] }).unwrap();
    });
    r.send(
        40,
        rights::DECLARE,
        vec![
            b(out),
            L(vec![S(vec![N(2), b(ART), N(1), N(1), N(1)])]),
            L(vec![S(vec![N(1), N(1)])]),
            N(0),
            N(0),
            N(1),
            L(vec![N(5000)]),
        ],
    );
    r.send(7, rights::RUN, vec![b(out), N(1), L(vec![])]);
    assert_eq!(typed::get::<Unit, _>(&r.a.state, &keys::unit(&ART, 1, 1)).unwrap().status, Unit::BURNED);
    assert_eq!(typed::get::<Unit, _>(&r.a.state, &keys::unit(&out, 1, 1)).unwrap().holder, word(7));
}
#[test]
fn signed_distribution() {
    let mut r = Replay::with(|c| {
        let mut work: Work = typed::get(&c.state, &keys::work(&ART)).unwrap();
        work.no_export = 1;
        let mut class: NftClass = typed::get(&c.state, &keys::nft_class(&ART, 1)).unwrap();
        class.pay_asset = MEME;
        typed::put(&mut c.state, &keys::work(&ART), &work).unwrap();
        typed::put(&mut c.state, &keys::nft_class(&ART, 1), &class).unwrap();
        money::credit(&mut c.state, HolderKind::Principal, &ACTOR, &MEME, 3_000_000).unwrap();
        let mut pot = ART.to_vec();
        pot.extend([1, 2, 0]);
        pot.extend(MEME);
        pot.extend([0; 49]);
        fixture(c, 0xe12d, chain_exec::handlers::market::class_id(&ART, 1), false, &pot);
    });
    r.send(40, rights::DISTRIBUTE, vec![b(ART), N(1), b(MEME), N(3000000), N(3), N(3)]);
    r.send(7, rights::CLAIM, vec![L(vec![S(vec![b(ART), N(1)])])]);
    assert_eq!(money::balance(&r.a.state, HolderKind::Address, &word(7), &MEME).unwrap(), 1000 * ONE + 2000000);
}
#[test]
fn signed_approval() {
    use chain_tx::hash::{tag, uint_word};
    let mut r = Replay::new();
    let open =
        r.send(40, rights::APPROVAL_OPEN, vec![b(ART), N(1), N(1), S(vec![N(1), N(500), N(0), N(0), N(0), N(0)])]);
    let id = ids::object_id(&open, 0, 0x1754);
    let mut preimage = tag("6529.NftResaleApproval.v1").to_vec();
    preimage.extend(ART);
    for x in [1, 1, 192, 288] {
        preimage.extend(uint_word(x))
    }
    for rate in [500u16, 1000] {
        preimage.extend(uint_word(46));
        preimage.push(1);
        preimage.extend(rate.to_be_bytes());
        preimage.extend([0; 61])
    }
    r.send(41, rights::APPROVAL_SIGN, vec![b(id), N(1), N(2), b(keccak256(&preimage))]);
    let class: NftClass = typed::get(&r.a.state, &keys::nft_class(&ART, 1)).unwrap();
    assert_eq!(class.next_resale.rate_bps, 500);
}
#[test]
fn signed_custody_and_reveal() {
    let opening = [11; 32];
    let salt = [12; 32];
    let mut r = Replay::with(|c| {
        let set = [0x96; 32];
        let mut members = vec![1, 1];
        members.extend(ACTOR);
        members.extend(T0.to_be_bytes());
        members.extend(1u32.to_be_bytes());
        members.extend(ACTOR);
        members.extend([0; 4]);
        fixture(c, 0xe123, set, false, &members);
        let mut world = vec![1];
        world.extend(set);
        world.extend(86400000u64.to_be_bytes());
        world.push(1);
        world.extend([0; 72]);
        world.extend(Abi::tagged("6529.NftSeal.v1").bytes32(&ART).uint(1).bytes32(&opening).bytes32(&salt).hash());
        world.extend([0; 40]);
        fixture(c, 0xe126, ART, true, &world);
    });
    let now = T0 + r.slot * SLOT_MS;
    r.send(
        40,
        rights::CUSTODY,
        vec![
            b(ART),
            N(1),
            N(1),
            N(now.into()),
            N((now + 60000).into()),
            b([5; 32]),
            N(1),
            N((now + 60000).into()),
            L(vec![]),
        ],
    );
    r.send(41, rights::OPEN, vec![b(ART), N(1), b(opening), b(salt)]);
}
