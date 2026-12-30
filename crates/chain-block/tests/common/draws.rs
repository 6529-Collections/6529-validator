//! Replay the seed consumer with a fixed transcript. The schedule,
//! finalization times and external results are synthetic inputs committed
//! in the test anchor. This does not exercise a randomness provider.
use super::*;
use chain_state::{state::StateWrite, State, StateView};
use chain_tx::{codes, ids, nft_works as op};

const NETWORK: B32 = [0x99; 32];
const SLOT: u64 = 30_000;
const FIRST: u64 = 38;
const LATE: u64 = 39;
const LATER: u64 = 69;

fn service(s: &mut State, parts: &[&[u8]], data: &[u8]) {
    let key = [&[0xe1, 9][..], &parts.concat()].concat();
    s.set(&key, [&[0xe1, 9, 0, 1][..], data].concat()).unwrap();
}
fn target() -> (u64, u64, B32) {
    // Derive the expected work ID with the ordinary first nonce. The
    // chain that imports the old calendar needs the same initial inputs.
    let s = calendar();
    let cut = s.entries().last().unwrap().activation_slot;
    let at = s.slot_start_ms(cut).unwrap();
    let c = Chain::anchored(s.clone(), super::accounts(&s));
    let op = work(addr(1));
    let tx = transaction(&c, cut, 1, person(1), (op.code(), 1), op.to_value(), 0);
    (cut, at, object_id(&tx.id, 0, ids::kind::WORK))
}
pub(crate) fn accounts(s: &Schedule) -> chain_block::anchor::Anchor {
    let mut a = super::accounts(s);
    let (cut, at, id) = target();
    let start = (cut - 1).div_ceil(240) + 1;
    service(
        &mut a.state,
        &[&[1], &NETWORK],
        &[&[1][..], &at.to_be_bytes(), &SLOT.to_be_bytes(), &1u64.to_be_bytes(), &900_000u64.to_be_bytes()].concat(),
    );
    // The first mint finalizes exactly one slot before its round.
    // The second finalizes inside the exclusion interval. Its first
    // finalize request must move it even if a result already exists.
    for (height, offset) in [(start + 7, 36), (start + 8, 38), (start + 12, 66)] {
        service(&mut a.state, &[&[2], &height.to_be_bytes()], &(at + offset * SLOT).to_be_bytes());
    }
    let class = ids::derived_id(&id, 1, 0x1710);
    for (r, serial, source, out) in [(FIRST, 1, 2, 7), (LATE, 2, 2, 8), (LATER, 2, 3, 9)] {
        let unit = ids::derived_id(&class, serial, 0x1711);
        service(&mut a.state, &[&[3], &NETWORK, &r.to_be_bytes()], &[source]);
        service(&mut a.state, &[&[4], &NETWORK, &r.to_be_bytes(), b"NFT_SEED", &unit], &[out; 32]);
    }
    (a.commitment.app_state_root, a.commitment.registration_root) = a.state.roots();
    a.header = chain_block::anchor::anchor_header(s.rules_at(0).unwrap(), &a.commitment.hash());
    a.root = chain_block::roots::block_root(&a.header);
    a.chain_activation_id = chain_block::roots::chain_activation_id(&actions::NET, &a.root);
    a
}

impl Story<'_> {
    fn waiting(&self, round: u64) -> u64 {
        let old = [&[0xe1, 9, 5][..], &NETWORK, &round.to_be_bytes()].concat();
        assert!(self.chain.state.get(&old).unwrap().is_none());
        let key = [&[0x1c, 4][..], &NETWORK, &round.to_be_bytes()].concat();
        let Some(v) = self.chain.state.get(&key).unwrap() else { return 0 };
        assert_eq!((key.len(), v.len()), (42, 12));
        assert_eq!(&v[..4], &[0x1c, 4, 0, 1]);
        u64::from_be_bytes(v[4..].try_into().unwrap())
    }
    fn seeded(&mut self) {
        let (cut, _, expected) = target();
        let id = object_id(&self.old(1, work(addr(1))), 0, ids::kind::WORK);
        assert_eq!(id, expected);
        let blob = vec![0; 3072];
        let leaf = Abi::tagged("6529.NftBlobLeaf.v1").uint(0).bytes32(&keccak256(&blob)).hash();
        self.pay(1, op::BLOB_PUT, S(vec![N(1), N(3072), b(leaf), N(0), Value::Bytes(blob), L(vec![])]));
        let script = Abi::tagged("6529.NftBlob.v1").bytes32(&self.cur()).uint(1).uint(3072).bytes32(&leaf).hash();
        self.pay(1, op::SCRIPT_SET, S(vec![b(id), N(1), b(script), b(ROOT), b(MANIFEST), L(vec![])]));
        let program = Abi::tagged("6529.NftScriptSet.v1")
            .uint(1)
            .bytes32(&script)
            .bytes32(&ROOT)
            .bytes32(&MANIFEST)
            .uint(192)
            .uint(0)
            .hash();
        assert_eq!(typed::get::<Work, _>(&self.chain.state, &keys::work(&id)).unwrap().script_ref, program);
        let terms = || S(vec![b(id), N(1), N(1), b(NETWORK), N(8), z(), N(0), z()]);
        self.send(2, op::SEED_TERMS_SET, terms(), codes::NOT_AUTHORIZED_FOR_OBJECT);
        self.pay(1, op::SEED_TERMS_SET, terms());
        self.old(1, class(id, true));
        self.accept(1, id, 1);
        self.old(1, mint(id, 1, addr(1), 1));
        self.old(1, mint(id, 1, addr(1), 1));
        assert_eq!((self.waiting(FIRST), self.waiting(LATE)), (1, 1));
        let finish = |serial| S(vec![b(id), N(1), L(vec![N(serial)])]);
        self.before(cut + 36);
        self.send(2, op::SEED_FINALIZE, finish(1), 0x345c);
        assert_eq!(self.unit(id, 1, 1).seed_state, 1);
        self.pay(2, op::SEED_FINALIZE, finish(1));
        let one = self.unit(id, 1, 1);
        assert_eq!(one.seed_state, 2);
        assert_eq!(self.waiting(FIRST), 0);
        self.pay(2, op::SEED_FINALIZE, finish(2));
        assert_eq!(self.chain.height, (cut - 1).div_ceil(240) + 13);
        let pending = self.unit(id, 1, 2);
        assert_eq!((pending.seed_state, pending.seed), (1, ZERO32));
        assert_eq!((self.waiting(LATE), self.waiting(LATER)), (0, 1));
        self.send(3, op::SEED_FINALIZE, finish(1), codes::NO_CHANGE);
        self.before(cut + 67);
        self.send(3, op::SEED_FINALIZE, finish(2), 0x345c);
        assert_eq!(self.unit(id, 1, 2), pending);
        // The fallback fixture is read after its full waiting interval.
        self.before(cut + 188);
        self.pay(3, op::SEED_FINALIZE, finish(2));
        let two = self.unit(id, 1, 2);
        assert_eq!(two.seed_state, 3);
        assert_eq!(self.waiting(LATER), 0);
        self.send(3, op::SEED_FINALIZE, finish(2), codes::NO_CHANGE);
        let created =
            typed::get::<typed::Principal, _>(&self.chain.state, &keys::principal(&person(1))).unwrap().created_height;
        let facts = Abi::tagged("6529.NftFacts.v1")
            .bytes32(&person(1))
            .uint(8)
            .uint(0)
            .uint(0)
            .bytes32(&ZERO32)
            .uint(created.into())
            .uint(0)
            .uint(0)
            .bytes32(&ZERO32)
            .hash();
        let seed = |out| Abi::tagged("6529.NftSeed.v1").bytes32(&[out; 32]).bytes32(&facts).hash();
        assert_ne!(two.seed, seed(8));
        for (serial, unit, out) in [(1, one, 7), (2, two, 9)] {
            assert_eq!(self.unit(id, 1, serial), unit);
            assert_eq!((unit.seed, unit.holder), (seed(out), addr(1)));
            let manifest = Abi::tagged("6529.NftUnitContent.v1").bytes32(&program).bytes32(&unit.seed).hash();
            assert_eq!(unit.unit_manifest, manifest);
            println!(
                "SEEDED|{serial}|{}|{}|{}",
                unit.seed_state,
                chain_tx::hash::hex(&unit.seed),
                chain_tx::hash::hex(&manifest)
            );
        }
    }
}
pub(crate) fn run(mut record: impl FnMut(&Chain, &[u8])) {
    let s = calendar();
    let other = Schedule::action_clock(decode_schedule_file(&encode_schedule_file(s.entries()).unwrap()).unwrap());
    let cut = s.entries().last().unwrap().activation_slot;
    let mut life = Story {
        label: "DRAW",
        chain: Chain::anchored(s.clone(), accounts(&s)),
        other: Chain::anchored(other.clone(), accounts(&other)),
        observe: &mut record,
        ok: BTreeSet::new(),
        refused: BTreeSet::new(),
        calls: 0,
    };
    life.before(cut);
    life.seeded();
    println!(
        "DRAW_END|{}|{}|{}|{}",
        life.chain.height,
        life.calls,
        life.chain.slot - cut,
        chain_tx::hash::hex(&life.chain.root)
    );
}
