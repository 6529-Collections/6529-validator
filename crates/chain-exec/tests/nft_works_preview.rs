//! Synthetic wallet signatures, admission, execution and witness replay
//! of a programmable work. Service inputs are supplied by this test only.
#![cfg(feature = "test-clock")]
#[path = "common/charged_preview.rs"]
mod charged_preview;
use chain_exec::{
    handlers::market::work_bind,
    membership, money, numbers,
    tdh::HeldLists,
    tx,
    typed::{self, Care, Holding, NftClass, Principal, Receipt, Unit, Work},
    Block, EntryOrdinal, Env, Params, TxOutcome,
};
use chain_state::{
    keys::{self, HolderKind},
    records,
    state::{Recorder, StateView, StateWrite},
    State,
};
use chain_tx::{
    envelope::SignedTx,
    hash::{address_word, keccak256, Abi, B32, ZERO32},
    header::TxHeader,
    ids,
    nft_ops::*,
    nft_works as op,
    ops::Op,
    rules::Rules,
    schema::Value::{self, Bytes, List, Struct as S, Uint as N},
    sig::Native,
    testing::Wallet,
};
const P: B32 = [0x87; 32];
const Q: B32 = [0x88; 32];
const T: u64 = 1_800_000_000_000;
const ROOT: B32 = [0x35; 32];
const MANIFEST: B32 = [0x54; 32];
const NETWORK: B32 = [0x99; 32];

fn word(x: B32) -> Value {
    Value::b32(&x)
}
fn zero() -> Value {
    word(ZERO32)
}

struct Actor {
    principal: B32,
    wallet: Wallet,
    nonce: u64,
}
impl Actor {
    fn funded(s: &mut State, r: &Rules, p: B32, seed: &[u8]) -> Self {
        let wallet = Wallet::from_seed(seed);
        let a = wallet.address();
        if p != ZERO32 {
            typed::put(
                s,
                &keys::principal(&p),
                &Principal { kind: 1, status: Principal::ACTIVE, anchor: a, ..Default::default() },
            )
            .unwrap();
            membership::bind(s, &p, &a, membership::VIA_JOINED, 0, 1, r.ptdh()).unwrap();
            records::write(s, &keys::receivable(&a), vec![]).unwrap();
            money::credit(s, HolderKind::Principal, &p, &r.currency_asset, 100_000_000_000_000_000_000).unwrap();
        }
        money::credit(s, HolderKind::Address, &address_word(&a), &r.currency_asset, 100_000_000_000_000_000_000)
            .unwrap();
        Self { principal: p, wallet, nonce: 0 }
    }
    fn original(&mut self, s: &mut State, env: &Env<'_>, op: Op) -> B32 {
        self.execute(s, env, op.code(), op.to_value())
    }
    fn execute(&mut self, s: &mut State, env: &Env<'_>, code: u16, body: Value) -> B32 {
        let r = &env.params.rules;
        let now = env.block.time_ms;
        let header = TxHeader {
            rule_version: r.version,
            principal: self.principal,
            key_type: 1,
            key_id: self.wallet.key_id(),
            nonce: self.nonce,
            not_before: now - 1000,
            expires_at: now + 60_000,
            fee_mode: 3,
            max_fee: 20_000_000_000_000_000_000,
            max_work: r.max_tx_work,
            ..Default::default()
        };
        let mut tx =
            SignedTx { network_id: r.network_id, header, op_type: code, op_version: 1, body, signatures: vec![] };
        let id = tx.tx_id().unwrap_or_else(|e| panic!("{code:x} hash {e:?}"));
        tx.signatures.push(self.wallet.entry(&id));
        let bytes = tx.encode().unwrap();
        if op::state_bytes(code).is_some() {
            charged_preview::check(s, env, &bytes);
            let historical = Rules::rule19_preview(r.network_id);
            assert!(tx::admit_signed_at(s, &bytes, &historical, &env.block, &Native).is_err());
            let mut changed = bytes.clone();
            let last = changed.len() - 2;
            changed[last] ^= 1;
            assert!(tx::admit_signed_at(s, &changed, r, &env.block, &Native).is_err());
        }
        let apply = |view: &dyn StateView| {
            let (admitted, signers) = tx::admit_signed_at(view, &bytes, r, &env.block, &Native)
                .unwrap_or_else(|e| panic!("{code:x} admission {e:?}"));
            let outcome = tx::execute_signed(view, env, &admitted, &signers.cosigners)
                .unwrap_or_else(|e| panic!("{code:x} stopped {e:?}"));
            let TxOutcome::Executed(done) = outcome else { panic!("{code:x} {outcome:?}") };
            assert_eq!((done.code, done.detail), (0, 0), "{code:x}");
            assert!(done.ru_used <= r.max_tx_work);
            if let Some(bound) = op::state_bytes(code) {
                assert!(done.handler_bytes <= bound, "{code:x} {} > {bound}", done.handler_bytes);
            }
            (done.ru_used, done.diff)
        };
        let rec = Recorder::new(s);
        let out = apply(&rec);
        let mut touched = rec.keys();
        touched.extend(out.1.keys().cloned());
        let (app, registration) = s.roots();
        let mut witness = State::decode_witness(&s.witness(&touched).encode_witness(), &app, &registration).unwrap();
        assert_eq!(apply(&witness), out);
        s.apply(&out.1).unwrap();
        witness.apply(&out.1).unwrap();
        assert_eq!(s.roots(), witness.roots());
        self.nonce += 1;
        id
    }
}

fn setup(r: &Rules) -> (State, Actor, Actor, Actor) {
    let mut s = State::new();
    typed::put(
        &mut s,
        &keys::identity_import(),
        &typed::IdentityImport { file_hash: [1; 32], count: 2, next: 2, start_ms: 0, done_height: 2 },
    )
    .unwrap();
    typed::put(
        &mut s,
        &keys::waves_import(),
        &typed::WavesImport { file_hash: [2; 32], count: 1, next: 1, start_ms: 0, done_height: 3 },
    )
    .unwrap();
    numbers::assign(&mut s, numbers::kind::ASSET, &ZERO32, &r.currency_asset, 0).unwrap();
    let maker = Actor::funded(&mut s, r, P, b"work maker fixture");
    let reviewer = Actor::funded(&mut s, r, Q, b"work reviewer fixture");
    let recipient = Actor::funded(&mut s, r, ZERO32, b"work receipt fixture");
    (s, maker, reviewer, recipient)
}

fn work(owner: B32) -> Op {
    let share = || Share { recipient_kind: recipient::ADDRESS, recipient: owner, bps: 10000 };
    Op::WorkCreate(Box::new(WorkCreate {
        creators: vec![P],
        content_root: ROOT,
        manifest_hash: MANIFEST,
        storage_grade: 3,
        mutability: 2,
        has_controller: 1,
        conservation_tier: tier::CONSERVATION_WAIVED,
        rights: Rights { basis: 1, ..Default::default() },
        powers: vec![
            PowerTerm { power: power::MINT, holder: 1, rule: 1 },
            PowerTerm { power: power::ADD_CLASS, holder: 1, rule: 1 },
        ],
        delay_days: 7,
        primary_split: vec![share()],
        resale_split: vec![share()],
        ..Default::default()
    }))
}
fn class(id: B32, seeded: bool) -> Op {
    Op::ClassAdd(Box::new(ClassAdd {
        work_id: id,
        role: role::EDITION,
        variation: if seeded { 2 } else { 1 },
        numbering: if seeded { 3 } else { 4 },
        supply_rule: supply::FIXED,
        cap: 10,
        binding: 1,
        sale_handler: sale::NONE,
        gift_rule: gift::FREE,
        ..Default::default()
    }))
}
fn mint(id: B32, index: u8, to: B32, n: u64) -> Op {
    Op::NftMint(NftMint {
        work_id: id,
        class_index: index,
        mints: vec![MintEntry { recipient_kind: recipient::ADDRESS, recipient: to, quantity: n }],
        ..Default::default()
    })
}
fn service(s: &mut State, parts: &[&[u8]], data: &[u8]) {
    let k = [&[0xe1, 9][..], &parts.concat()].concat();
    s.set(&k, [&[0xe1, 9, 0, 1][..], data].concat()).unwrap();
}

#[test]
fn signed_works_replay() {
    let before = Rules::rule19_devnet([21; 32]);
    let mut after = before.clone();
    after.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    after.currency_asset = ids::asset_6529();
    for row in [before, after] {
        replay_work(row);
    }
}

fn replay_work(row: Rules) {
    let params = Params::lone(row);
    let env = Env {
        params: &params,
        block: Block { height: 100, time_ms: T },
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    let (mut s, mut maker, mut reviewer, mut recipient) = setup(&params.rules);
    let owner = address_word(&maker.wallet.address());
    // First blob, full dependency list and largest graph exercise the state bounds.
    let mut put = |byte: u8| {
        let blob = vec![byte; 3072];
        let leaf = Abi::tagged("6529.NftBlobLeaf.v1").uint(0).bytes32(&keccak256(&blob)).hash();
        maker.execute(&mut s, &env, op::BLOB_PUT, S(vec![N(1), N(3072), word(leaf), N(0), Bytes(blob), List(vec![])]));
        Abi::tagged("6529.NftBlob.v1").bytes32(&params.currency_asset).uint(1).uint(3072).bytes32(&leaf).hash()
    };
    let script = put(0);
    let deps = (1..=8).map(|i| S(vec![N(1), word(put(i))])).collect();
    let txid = maker.original(&mut s, &env, work(owner));
    let id = ids::object_id(&txid, 0, ids::kind::WORK);
    let wid = || word(id);
    maker.execute(
        &mut s,
        &env,
        op::SCRIPT_SET,
        S(vec![wid(), N(1), word(script), word(ROOT), word(MANIFEST), List(deps)]),
    );
    let state = |manifest| S(vec![word(manifest), word(ROOT), N(0)]);
    maker.execute(
        &mut s,
        &env,
        op::MACHINE_SET,
        S(vec![
            wid(),
            N(1),
            List(std::iter::once(state(MANIFEST)).chain((1..=15).map(|i| state([i; 32]))).collect()),
            List((0..32).map(|i| S(vec![N(0), N(1), N(1), N(u128::from(T) + i), zero()])).collect()),
        ]),
    );
    service(
        &mut s,
        &[&[1], &NETWORK],
        &[&[1][..], &T.to_be_bytes(), &60000u64.to_be_bytes(), &1u64.to_be_bytes(), &60000u64.to_be_bytes()].concat(),
    );
    maker.execute(
        &mut s,
        &env,
        op::SEED_TERMS_SET,
        S(vec![wid(), N(1), N(1), word(NETWORK), N(8), zero(), N(0), zero()]),
    );
    maker.original(&mut s, &env, class(id, true));
    maker.original(&mut s, &env, class(id, false));
    maker.original(
        &mut s,
        &env,
        Op::CreatorAccept(CreatorAccept {
            work_id: id,
            manifest_hash: MANIFEST,
            class_count: 2,
            floor: floor::ALWAYS_RECORDED,
            accept: accept::ACCEPT,
        }),
    );
    maker.original(&mut s, &env, mint(id, 1, owner, 1));
    maker.original(&mut s, &env, mint(id, 2, owner, 2));
    let receipt_tx = maker.original(&mut s, &env, mint(id, 2, address_word(&recipient.wallet.address()), 1));
    let rid = ids::receipt_id(&receipt_tx, 1);
    let receipt = keys::receipt(&rid);
    assert_eq!(typed::get::<Receipt, _>(&s, &receipt).unwrap().quantity, 1);
    recipient.execute(&mut s, &env, op::RECEIPT_REFUSE, S(vec![List(vec![word(rid)])]));
    assert!(!records::exists(&s, &receipt).unwrap());
    assert_eq!(typed::get::<Holding, _>(&s, &keys::holding(&id, 2, &owner)).unwrap().quantity, 3);
    maker.execute(&mut s, &env, op::INDIVIDUATE, S(vec![wid(), N(2)]));
    assert_eq!(typed::get::<Unit, _>(&s, &keys::unit(&id, 2, 1)).unwrap().holder, owner);
    assert_eq!(typed::get::<Holding, _>(&s, &keys::holding(&id, 2, &owner)).unwrap().quantity, 2);
    reviewer.execute(&mut s, &env, op::STATE_FIRE, S(vec![wid(), N(0), N(0), N(0), N(0)]));
    // Exercise each operation as the one that creates Care.
    let pay = |maker: &mut Actor, s: &mut State| maker.execute(s, &env, op::ENDOW_PAY, S(vec![wid(), N(100)]));
    if params.rules.version == 19 {
        pay(&mut maker, &mut s);
    }
    let cid = [vec![1, 128, 1, 18, 32], vec![1; 32]].concat();
    maker.execute(
        &mut s,
        &env,
        op::CONSERVE,
        S(vec![wid(), N(9), N(0), N(1), zero(), word(Q), Bytes(cid), N(2), N(1), N(0), N(0), N(40)]),
    );
    if params.rules.version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        pay(&mut maker, &mut s);
    }
    maker.execute(
        &mut s,
        &env,
        op::ENDOW_DRAW,
        S(vec![wid(), N(2), N(40), N(1), N(1), zero(), word(Q), N(0), N(0), N(40)]),
    );
    let care = typed::get::<Care, _>(&s, &keys::care(&id)).unwrap();
    assert_eq!((care.paid_in, care.drawn), (100, 40));
    let read = |s: &State| typed::get::<Work, _>(s, &keys::work(&id)).unwrap();
    let bind = work_bind(&id, &read(&s));
    reviewer.execute(
        &mut s,
        &env,
        op::ATTEST,
        S(vec![
            N(1),
            wid(),
            N(0),
            N(0),
            N(32),
            word(bind),
            N(0),
            N(1),
            word(ROOT),
            zero(),
            Bytes(vec![1; 1024]),
            N(255),
            zero(),
        ]),
    );
    let claim = reviewer.execute(
        &mut s,
        &env,
        op::ATTEST,
        S(vec![
            N(1),
            wid(),
            N(0),
            N(0),
            N(2),
            word(bind),
            N(0),
            N(1),
            word(ROOT),
            zero(),
            Bytes(vec![]),
            N(255),
            zero(),
        ]),
    );
    let att = || word(ids::object_id(&claim, 0, 0x173b));
    maker.execute(&mut s, &env, op::ACCEPT, S(vec![att(), N(1), N(255), zero()]));
    reviewer.execute(&mut s, &env, op::REVOKE, S(vec![att(), N(0)]));
    maker.execute(&mut s, &env, op::CATALOGUE, S(vec![wid(), N(1), zero()]));
    maker.execute(&mut s, &env, op::CLASS_CLOSE, S(vec![wid(), N(2)]));
    assert!(typed::get::<NftClass, _>(&s, &keys::nft_class(&id, 2)).unwrap().closes_ms > T);
    maker.execute(&mut s, &env, op::CONTROL_OFFER, S(vec![N(1), wid(), word(Q)]));
    let delayed = Env { block: Block { height: 1000000, time_ms: T + 7 * 86400000 }, ..env };
    reviewer.execute(&mut s, &delayed, op::CONTROL_ACCEPT, S(vec![N(1), wid()]));
    assert_eq!(read(&s).controller, Q);
    let unit = ids::derived_id(&ids::derived_id(&id, 1, 0x1710), 1, 0x1711);
    let round = 2u64.to_be_bytes();
    service(&mut s, &[&[2], &100u64.to_be_bytes()], &(T + 1).to_be_bytes());
    service(&mut s, &[&[3], &NETWORK, &round], &[2]);
    service(&mut s, &[&[4], &NETWORK, &round, b"NFT_SEED", &unit], &[7; 32]);
    reviewer.execute(&mut s, &delayed, op::SEED_FINALIZE, S(vec![wid(), N(1), List(vec![N(1)])]));
    assert_eq!(typed::get::<Unit, _>(&s, &keys::unit(&id, 1, 1)).unwrap().seed_state, 2);
}
