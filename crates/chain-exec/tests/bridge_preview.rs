//! Signed, synthetic hashlocks and mirror custody on the local combined rule only.
#![cfg(feature = "test-clock")]
#[path = "common/charged_preview.rs"]
mod charged_preview;
use chain_exec::{
    items, money,
    tdh::HeldLists,
    tx,
    typed::{self, EthLine, Holding, NftClass, Owned, Unit, Work},
    Block, EntryOrdinal, Env, Params, TxOutcome,
};
use chain_state::{
    keys::{self, HolderKind as H},
    state::{Diff, Overlay, Recorder, StateView},
    State,
};
use chain_tx::{
    envelope::SignedTx,
    hash::{address_word, B32},
    header::TxHeader,
    rules::Rules,
    schema::Value::{self, Struct as S, Uint as N},
    sig::Native,
    testing::Wallet,
};
const ONE: u128 = 1_000_000_000_000_000_000;
const DAY: u64 = 86_400_000;
const NOW: u64 = 1_800_000_000_000;
fn send(s: &mut State, env: &Env<'_>, w: &Wallet, nonce: u64, op: u16, fields: Vec<Value>) -> B32 {
    let principal = if matches!(op, op::CALL | op::VOID) { [77; 32] } else { [0; 32] };
    send_as(s, env, w, nonce, op, fields, principal)
}
fn send_as(s: &mut State, env: &Env<'_>, w: &Wallet, nonce: u64, op: u16, fields: Vec<Value>, principal: B32) -> B32 {
    let now = env.block.time_ms;
    let header = TxHeader {
        rule_version: env.params.rules.version,
        principal,
        key_type: 1,
        key_id: address_word(&w.address()),
        nonce,
        not_before: now - 1000,
        expires_at: now + 60_000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        // A claim reserves its fee from the two-unit transfer.
        max_work: if op == op::CLAIM { 500_000 } else { 6_000_000 },
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: env.params.network_id,
        header,
        op_type: op,
        op_version: 1,
        body: S(fields),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures.push(w.entry(&id));
    let bytes = tx.encode().unwrap();
    charged_preview::check(s, env, &bytes);
    let execute = |view: &dyn StateView| {
        let (a, signers) = tx::admit_signed_at(view, &bytes, &env.params.rules, &env.block, &Native)
            .unwrap_or_else(|e| panic!("{op:x} admission: {e:?}"));
        match tx::execute_signed(view, env, &a, &signers.cosigners).unwrap() {
            TxOutcome::Executed(e) => {
                assert_eq!((e.code, e.detail), (0, 0), "{op:x}");
                (e.ru_used, e.diff)
            }
            TxOutcome::Inadmissible(r) => panic!("{op:x} refused: {r:?}"),
        }
    };
    replay(s, execute);
    id
}

fn settle(s: &mut State, env: &Env<'_>) {
    replay(s, |view| {
        let mut overlay = Overlay::new(view);
        let run = items::run_queue(&mut overlay, env, 10, 1_000_000).unwrap();
        assert!(!run.ran.is_empty());
        (run, overlay.into_diff())
    })
}

fn replay<T: Eq + std::fmt::Debug>(s: &mut State, execute: impl Fn(&dyn StateView) -> (T, Diff)) {
    let rec = Recorder::new(s);
    let out = execute(&rec);
    let mut keys = rec.keys();
    keys.extend(out.1.keys().cloned());
    let (app, registration) = s.roots();
    let mut witness = State::decode_witness(&s.witness(&keys).encode_witness(), &app, &registration).unwrap();
    assert_eq!(execute(&witness), out);
    s.apply(&out.1).unwrap();
    witness.apply(&out.1).unwrap();
    assert_eq!(s.roots(), witness.roots());
}
use chain_tx::r19_bridge as op;
fn rows() -> [Rules; 2] {
    let r = Rules::rule19_devnet([0x59; 32]);
    let mut next = r.clone();
    next.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    next.currency_asset = chain_tx::ids::asset_6529();
    [r, next]
}
fn bind(s: &mut State, people: &[(B32, &Wallet, &str)]) {
    use chain_exec::typed::{AddressBinding, IdentityImport, Principal};
    let count = people.len().try_into().unwrap();
    typed::put(
        s,
        &keys::identity_import(),
        &IdentityImport { file_hash: [1; 32], count, next: count, start_ms: 0, done_height: 2 },
    )
    .unwrap();
    for &(principal, w, name) in people {
        typed::put(
            s,
            &keys::principal(&principal),
            &Principal {
                kind: Principal::PERSON,
                status: Principal::ACTIVE,
                handle: name.into(),
                wallets: 1,
                anchor: w.address(),
                ..Default::default()
            },
        )
        .unwrap();
        typed::put(
            s,
            &keys::address_binding(&w.address()),
            &AddressBinding { principal_id: principal, via: AddressBinding::ANCHOR, ..Default::default() },
        )
        .unwrap();
    }
}
#[test]
fn signed_asset_claim_uses_bound_recipient_and_preserves_units() {
    use chain_exec::typed::Asset;
    for row in rows() {
        let p = Params::lone(row);
        let env = Env {
            params: &p,
            block: Block { height: 9, time_ms: NOW },
            tdh: &HeldLists::new(),
            entry_ordinal: &EntryOrdinal::new(),
        };
        let mut s = State::new();
        let sender = Wallet::from_seed(b"asset source");
        let recipient = Wallet::from_seed(b"asset destination");
        let (a, b, asset) = ([81; 32], [82; 32], [83; 32]);
        bind(&mut s, &[(a, &sender, "alice_1"), (b, &recipient, "bob_22")]);
        typed::put(
            &mut s,
            &keys::asset(&asset),
            &Asset {
                kind: chain_tx::asset_ops::kind::TEMPLATE,
                controller: a,
                decimals: 18,
                issued: 100,
                cap: 100,
                symbol: "LOCK".into(),
                ..Default::default()
            },
        )
        .unwrap();
        use chain_exec::numbers;
        for id in [p.currency_asset, asset] {
            numbers::assign(&mut s, numbers::kind::ASSET, &[0; 32], &id, 0).unwrap();
        }
        money::credit(&mut s, H::Principal, &a, &asset, 100).unwrap();
        let secret = [52; 32];
        let body = vec![
            Value::b32(&asset),
            N(70),
            Value::b32(&address_word(&recipient.address())),
            Value::b32(&op::secret_hash(&secret)),
            N((NOW + op::MIN_MS).into()),
        ];
        let create = send_as(&mut s, &env, &sender, 0, op::CREATE, body, a);
        let lock = chain_tx::ids::object_id(&create, 0, 0x0b03);
        assert_eq!(money::balance(&s, H::Escrow, &lock, &asset).unwrap(), 70);
        send_as(&mut s, &env, &recipient, 0, op::CLAIM, vec![Value::b32(&lock), Value::b32(&secret)], b);
        assert_eq!(money::balance(&s, H::Escrow, &lock, &asset).unwrap(), 0);
        assert_eq!(money::balance(&s, H::Principal, &a, &asset).unwrap(), 30);
        assert_eq!(money::balance(&s, H::Principal, &b, &asset).unwrap(), 70);
        assert_eq!(money::balance(&s, H::Address, &address_word(&recipient.address()), &asset).unwrap(), 0);
    }
}
#[test]
fn signed_hashlock_replays_with_queue_expiry() {
    for row in rows() {
        let mut s = State::new();
        let p = Params::lone(row);
        let mut env = Env {
            params: &p,
            block: Block { height: 9, time_ms: NOW },
            tdh: &HeldLists::new(),
            entry_ordinal: &EntryOrdinal::new(),
        };
        let sender = Wallet::from_seed(b"hash lock sender");
        let recipient = Wallet::from_seed(b"hash lock recipient");
        let a = address_word(&sender.address());
        let b = address_word(&recipient.address());
        let secret = [45; 32];
        money::credit(&mut s, H::Address, &a, &p.currency_asset, 10 * ONE).unwrap();
        let body = vec![
            Value::b32(&p.currency_asset),
            N(2 * ONE),
            Value::b32(&b),
            Value::b32(&op::secret_hash(&secret)),
            N((NOW + op::MIN_MS).into()),
        ];
        let id = send(&mut s, &env, &sender, 0, op::CREATE, body.clone());
        let key = chain_tx::ids::object_id(&id, 0, 0x0b03);
        send(&mut s, &env, &recipient, 0, op::CLAIM, vec![Value::b32(&key), Value::b32(&secret)]);
        let other = send(&mut s, &env, &sender, 1, op::CREATE, body.clone());
        send(&mut s, &env, &sender, 2, op::CREATE, body);
        let mut f = chain_exec::consensus::ffg::Finality::default();
        f.finalized.epoch = p.epochs.epoch_at(NOW + op::MIN_MS - 1) + 1;
        typed::put(&mut s, &keys::finality(), &f).unwrap();
        env.block.time_ms += DAY;
        send(&mut s, &env, &sender, 3, op::REFUND, vec![Value::b32(&chain_tx::ids::object_id(&other, 0, 0x0b03))]);
        env.block.time_ms += 2 * DAY;
        settle(&mut s, &env);
        assert_eq!(money::balance(&s, H::Address, &a, &p.currency_asset), Ok(8 * ONE));
        assert_eq!(money::balance(&s, H::Address, &b, &p.currency_asset), Ok(2 * ONE));
    }
}
#[test]
fn signed_export_replays_with_expiry_and_reclaim() {
    for (row, person) in rows().into_iter().flat_map(|r| [(r.clone(), [0; 32]), (r, [77; 32])]) {
        let mut s = State::new();
        let mut row = row;
        row.outbox_value_register = 1;
        let p = Params::lone(row);
        let mut env = Env {
            params: &p,
            block: Block { height: 9, time_ms: NOW },
            tdh: &HeldLists::new(),
            entry_ordinal: &EntryOrdinal::new(),
        };
        let sender = Wallet::from_seed(b"NFT sender");
        if person != [0; 32] {
            bind(&mut s, &[(person, &sender, "alice_1")]);
        }
        let a = address_word(&sender.address());
        let work = [9; 32];
        let owner = [10; 32];
        let age = NOW - 10_000;
        money::credit(&mut s, H::Address, &a, &p.currency_asset, 10 * ONE).unwrap();
        for (n, role) in [(1, 6), (2, 8), (3, 8)] {
            typed::put(
                &mut s,
                &keys::eth_line(n),
                &EthLine { role, account: [n as u8; 20], state: 2, from_block: 65, ..Default::default() },
            )
            .unwrap();
        }
        use chain_state::state::StateWrite;
        s.set(&[0xe1, 0x83, 1], vec![0xe1, 0x83, 0, 1, 0, 2, 0, 3, 0, 1, 0x51, 0x80, 0]).unwrap();
        typed::put(
            &mut s,
            &keys::work(&work),
            &Work {
                birth_currency: p.currency_asset,
                status: Work::OPEN,
                mutability: 1,
                manifest_hash: owner,
                ..Default::default()
            },
        )
        .unwrap();
        typed::put(
            &mut s,
            &keys::nft_class(&work, 1),
            &NftClass { binding: 1, role: 1, numbering: 2, gift_rule: 1, minted: 1, ..Default::default() },
        )
        .unwrap();
        typed::put(
            &mut s,
            &keys::holding(&work, 1, &a),
            &Holding { quantity: 1, avg_acquired_ms: age, last_update_ms: age, ..Default::default() },
        )
        .unwrap();
        typed::put(
            &mut s,
            &keys::owned(1, &work, &a),
            &Owned { quantity: 1, avg_acquired_ms: age, last_update_ms: age, ..Default::default() },
        )
        .unwrap();
        let k = keys::unit(&work, 1, 1);
        typed::put(&mut s, &k, &Unit { status: 1, holder: a, acquired_ms: age, ..Default::default() }).unwrap();
        send_as(&mut s, &env, &sender, 0, op::OPEN, vec![N(1)], person);
        send_as(
            &mut s,
            &env,
            &sender,
            1,
            op::EXPORT,
            vec![N(1), Value::b32(&work), N(1), N(1), N(1), Value::b32(&a)],
            person,
        );
        let sent = typed::get::<Unit, _>(&s, &k).unwrap();
        assert_eq!(sent.status, 4);
        assert_ne!(sent.history_root, [0; 32]);
        return_minted(s.fork(), &env, &sender, &work, person);
        env.block.time_ms += 2 * DAY;
        typed::put(
            &mut s,
            &keys::eth_line(1),
            &EthLine {
                role: 6,
                state: chain_tx::eth_lines::state::DRAINED,
                done_timestamp: env.block.time_ms / 1000,
                ..Default::default()
            },
        )
        .unwrap();
        send_as(&mut s, &env, &sender, 2, op::RECLAIM, vec![N(1), N(1)], person);
        let u = typed::get::<Unit, _>(&s, &k).unwrap();
        assert_ne!(sent.history_root, u.history_root);
        assert_eq!((u.nonce, u.holder_count, u.transfer_count), (2, 0, 0));
        assert_eq!((u.status, u.holder, u.acquired_ms), (Unit::HELD, a, age));
    }
}

fn return_minted(mut s: State, env: &Env<'_>, sender: &Wallet, work: &B32, person: B32) {
    use chain_exec::{
        eth::{events, lines},
        typed::{EthInput, OutboxEntry},
    };
    use chain_tx::{
        eth_input::{no_events, EthHead},
        eth_lines::{events_root, EthEvent, EthEvents, EventKind},
        hash::{keccak256, uint_word},
    };
    let r = &env.params.rules;
    let a = address_word(&sender.address());
    let burner = address_word(&[49; 20]);
    let (kind, recipient) = if person == [0; 32] { (2, a) } else { (1, person) };
    let e = typed::get::<OutboxEntry, _>(&s, &keys::outbox_entry(0)).unwrap();
    let id = chain_exec::handlers::market::unit_id(work, 1, 1);
    let mint = EthEvent {
        line: 1,
        block_number: 70,
        log_index: 0,
        topics: vec![EventKind::Consumed.topic0()],
        data_length: 128,
        data: [address_word(&e.line), [0; 32], e.entry_id, burner].concat(),
    };
    let burn = EthEvent {
        line: 2,
        block_number: 71,
        log_index: 0,
        topics: vec![keccak256(b"NftBurned(uint64,bytes32,uint64,uint8,bytes32,address)"), uint_word(1)],
        data_length: 160,
        data: [id, uint_word(1), uint_word(kind), recipient, burner].concat(),
    };
    let root = events_root(&[mint.leaf(&[1; 20]), burn.leaf(&e.line)]);
    use chain_tx::eth_lines::{events_of, root_of, Log};
    let log = |account, ev: &EthEvent| Log {
        account,
        block_number: ev.block_number,
        log_index: ev.log_index,
        topics: ev.topics.clone(),
        data: ev.data.clone(),
    };
    let mut wrong = log(e.line, &burn);
    wrong.topics.remove(1);
    let logs = [log(e.line, &burn), wrong, log([1; 20], &mint)];
    let listed = lines::listed(&s).unwrap();
    let collected = events_of(&logs, &listed, 64, 96);
    assert_eq!(collected, vec![(mint.clone(), [1; 20]), (burn.clone(), e.line)]);
    assert_eq!(root_of(&collected), root);
    let head = EthHead { number: 64, timestamp: 1000, ..Default::default() };
    typed::put(&mut s, &keys::eth_input(), &EthInput { seq: 1, head, ..Default::default() }).unwrap();
    lines::open(&mut s, r).unwrap();
    let head = EthHead { number: 96, timestamp: 1400, ..Default::default() };
    typed::put(&mut s, &keys::eth_input(), &EthInput { seq: 2, head, ..Default::default() }).unwrap();
    lines::on_commit(&mut s, r, 96, 1400, &root).unwrap();
    let item = EthEvents { number: 96, first: 0, events: vec![mint, burn], rest: no_events() };
    replay(&mut s, |v| {
        let mut o = Overlay::new(v);
        let ran = events::apply_item(&mut o, &item, r, &env.block).unwrap().unwrap();
        (ran.work, o.into_diff())
    });
    send_as(
        &mut s,
        env,
        sender,
        2,
        op::RETURN,
        vec![
            N(1),
            Value::b32(work),
            N(1),
            N(1),
            N(kind),
            Value::b32(&recipient),
            Value::b32(&burner),
            N(1),
            N(0),
            N(0),
            Value::b32(&[0; 32]),
        ],
        person,
    );
    let u = typed::get::<Unit, _>(&s, &keys::unit(work, 1, 1)).unwrap();
    assert_eq!((u.nonce, u.holder_count, u.transfer_count), (2, 0, 0));
    assert_eq!((u.holder, u.acquired_ms), (a, NOW));
}
#[test]
fn signed_ethereum_call_and_exact_void() {
    use chain_exec::typed::{AddressBinding, OutboxEntry, Principal};
    for mut r in rows() {
        let mut s = State::new();
        r.outbox_open_register = 1;
        let p = Params::lone(r);
        let env = Env {
            params: &p,
            block: Block { height: 9, time_ms: NOW },
            tdh: &HeldLists::new(),
            entry_ordinal: &EntryOrdinal::new(),
        };
        let sender = Wallet::from_seed(b"named proposer");
        let person = [77; 32];
        typed::put(
            &mut s,
            &keys::identity_import(),
            &typed::IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 },
        )
        .unwrap();

        typed::put(
            &mut s,
            &keys::principal(&person),
            &Principal {
                kind: 1,
                status: 1,
                handle: "alice_1".into(),
                wallets: 1,
                anchor: sender.address(),
                ..Default::default()
            },
        )
        .unwrap();
        typed::put(
            &mut s,
            &keys::address_binding(&sender.address()),
            &AddressBinding { principal_id: person, via: AddressBinding::ANCHOR, ..Default::default() },
        )
        .unwrap();
        typed::put(
            &mut s,
            &keys::eth_line(1),
            &EthLine { role: 6, account: [2; 20], state: 2, from_block: 65, ..Default::default() },
        )
        .unwrap();
        send(
            &mut s,
            &env,
            &sender,
            0,
            op::CALL,
            vec![
                Value::Bytes(vec![2; 20]),
                Value::Bytes(vec![3; 20]),
                Value::Bytes(vec![4; 20]),
                Value::b32(&[0; 32]),
                N(0),
                N(0),
                N(30_000),
                Value::b32(&[5; 32]),
                Value::Bytes(vec![]),
                N(0),
                N(0),
                N(86_400),
                N(0),
            ],
        );
        let e = typed::get::<OutboxEntry, _>(&s, &keys::outbox_entry(0)).unwrap();
        send(&mut s, &env, &sender, 1, op::VOID, vec![N(0), Value::b32(&e.entry_id)]);
        let v = typed::get::<OutboxEntry, _>(&s, &keys::outbox_entry(1)).unwrap();
        assert_eq!((v.kind, v.expires_at, v.issuer), (2, e.expires_at, person));
        let after = Env { block: Block { height: 10, time_ms: NOW + 3 * DAY }, ..env };
        settle(&mut s, &after);
        for n in [0, 1] {
            assert!(!chain_state::records::exists(&s, &keys::outbox_entry(n)).unwrap());
        }
    }
}
