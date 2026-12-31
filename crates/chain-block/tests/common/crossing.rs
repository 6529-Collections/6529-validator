//! Local mirror round trip. A test clock lists the consumption register.
//! The two mirror addresses and their route are synthetic anchor inputs.
//! Ethereum heads use the same stand-in signer as the other block tests.
use super::*;
use chain_exec::{
    eth::{head::EthHeadAttest, lines},
    handlers::market::unit_id,
    typed::{EthLine, EthLineOf, OutboxEntry},
};
use chain_state::state::StateWrite;
use chain_tx::{
    eth_input::{no_events, EthHead, CLASS_VERIFIED},
    eth_lines::{events_root, state, EthEvent, EthEvents, EthLineParam, EthLineRole, EventKind},
    eth_ops::ExternalInputSubmit,
    hash::address_word,
    ids::kind,
    params::{ETH_LINE_BASE, OUTBOX_VALUE_REGISTER},
    r19_bridge as op,
    schedule::Entry,
};
pub(super) const REGISTER: [u8; 20] = [1; 20];
const PROGRAM: B32 = [0xa5; 32];
const BURNER: [u8; 20] = [0x31; 20];

pub(crate) fn route() -> Schedule {
    let s = with_register(OUTBOX_VALUE_REGISTER);
    assert_eq!(s.rules_at(u64::MAX).unwrap().outbox_value_register, 1);
    s
}

pub(super) fn with_register(parameter: u16) -> Schedule {
    let mut entries = calendar().entries().to_vec();
    let e = entries.pop().unwrap();
    let line = EthLineParam {
        account: REGISTER,
        code_hash: PROGRAM,
        role: EthLineRole::CONSUMPTION_REGISTER,
        rank: 1,
        share: 1,
        last_block: 0,
    };
    let mut p = e.params;
    for (k, v) in [(ETH_LINE_BASE + 1, line.encode().to_vec()), (parameter, 1u16.to_be_bytes().to_vec())] {
        p.retain(|(i, _)| *i != k);
        p.push((k, v));
    }
    p.sort_by_key(|x| x.0);
    entries.push(Entry::new(e.rule_version, p, e.activation_slot, e.activation_time_ms));
    let s = Schedule::action_clock(entries);
    assert!(s.check().is_empty(), "{:?}", s.check());
    let r = s.rules_at(e.activation_slot).unwrap();
    assert!(actions::active(r));
    s
}
pub(crate) fn accounts(s: &Schedule) -> chain_block::anchor::Anchor {
    let mut a = super::accounts(s);
    for i in [2u16, 3] {
        let account = [i as u8; 20];
        let line = EthLine {
            account,
            code_hash: [i as u8; 32],
            role: 8,
            state: state::LIVE,
            from_block: 33,
            ..Default::default()
        };
        typed::put(&mut a.state, &keys::eth_line(i), &line).unwrap();
        typed::put(&mut a.state, &keys::eth_line_of(&account), &EthLineOf { line: i }).unwrap();
    }
    a.state.set(&[0xe1, 0x83, 1], vec![0xe1, 0x83, 0, 1, 0, 2, 0, 3, 0, 1, 0x51, 0x80, 0]).unwrap();
    (a.commitment.app_state_root, a.commitment.registration_root) = a.state.roots();
    a.header = chain_block::anchor::anchor_header(s.rules_at(0).unwrap(), &a.commitment.hash());
    a.root = chain_block::roots::block_root(&a.header);
    a.chain_activation_id = chain_block::roots::chain_activation_id(&actions::NET, &a.root);
    a
}

// Single account in a synthetic Ethereum state trie. The leaf contains
// the whole address path, nonce one, zero balance and the listed code.
fn account_proof() -> Vec<u8> {
    let empty = keccak256(&[0x80]);
    let mut node = vec![0xf8, 0x6a, 0xa1, 0x20];
    node.extend(keccak256(&REGISTER));
    node.extend([0xb8, 0x46, 0xf8, 0x44, 1, 0x80, 0xa0]);
    node.extend(empty);
    node.push(0xa0);
    node.extend(PROGRAM);
    assert_eq!(node.len(), 108);
    node
}
impl Story<'_> {
    pub(super) fn head(&mut self, n: u64, root: B32, events: B32) {
        let r = self.chain.sched.rules_at(self.next()).unwrap();
        let timestamp = (self.time() - u64::from(r.eth_min_age_ms)) / 1000;
        let head =
            EthHead { number: n, hash: [n as u8; 32], state_root: root, receipts_root: keccak256(&[0x80]), timestamp };
        let round = (self.time() / DAY) as u32;
        let list = self.chain.list(round);
        let keys: Vec<_> = list.iter().map(|e| (&e.pubkey, 1)).collect();
        let mut item = EthHeadAttest {
            head,
            round,
            events_root: events,
            source_class: CLASS_VERIFIED,
            signers: signer_bits(keys.len(), &(0..keys.len()).collect::<Vec<_>>()),
            aggregate: [0; 96],
        };
        item.aggregate = chain_block::testing::sign(&item.digest(&actions::NET, r.eth_chain_id), &keys);
        self.frame(self.next(), None, Body { system: vec![item.system_item()], ..Default::default() });
        let row = chain_exec::eth::facts::eth_header(&self.chain.state, n).unwrap().unwrap();
        assert_eq!(row.hash, head.hash);
        println!("IMPORT|{n}|{}|{timestamp}|{}", self.chain.slot, chain_tx::hash::hex(&events));
    }
    fn route_call(&mut self, code: u16, body: Value, result: u16) {
        let order = transaction(&self.chain, self.next(), 1, person(1), (code, 1), body, result);
        self.submit_signed(order, person(1), (0, 0));
    }
    fn bridge_open(&mut self) {
        let open = || S(vec![N(1)]);
        self.route_call(op::OPEN, open(), 0x34b0);
        self.prove_register();
        self.route_call(op::OPEN, open(), 0);
        self.route_call(op::OPEN, open(), 0x1003);
    }
    pub(super) fn prove_register(&mut self) {
        let proof = account_proof();
        self.head(32, keccak256(&proof), no_events());
        let input = Op::ExternalInputSubmit(ExternalInputSubmit {
            trie: 1,
            number: 32,
            account: REGISTER,
            key: ZERO32,
            skip: 0,
            nodes: vec![proof],
            log_pos: 0,
            line: 1,
            last: 0,
        });
        let order =
            transaction(&self.chain, self.next(), 1, ZERO32, (input.code(), input.version()), input.to_value(), 0);
        self.submit_signed(order, ZERO32, (0, 0));
        let line = lines::line(&self.chain.state, 1).unwrap().unwrap();
        assert_eq!((line.state, line.account, line.from_block), (state::LIVE, REGISTER, 65));
        self.head(64, [0x44; 32], no_events());
    }
    fn crossing(&mut self) {
        self.bridge_open();
        let mut o = work(addr(1));
        let Op::WorkCreate(ref mut w) = o else { unreachable!() };
        w.mutability = mutability::FROZEN;
        let id = object_id(&self.old(1, o), 0, kind::WORK);
        let mut c = class(id, false);
        let Op::ClassAdd(ref mut data) = c else { unreachable!() };
        data.numbering = numbering::AT_MINT;
        self.old(1, c);
        self.accept(1, id, 1);
        self.old(1, mint(id, 1, addr(1), 2));
        let age = self.unit(id, 1, 2).acquired_ms;
        let send = |serial| S(vec![N(1), b(id), N(1), N(serial), N(1), b(addr(1))]);
        let before = typed::get::<Holding, _>(&self.chain.state, &keys::holding(&id, 1, &addr(1))).unwrap();
        let first = self.unit(id, 1, 1);
        assert_eq!((before.quantity, before.primary_qty), (2, 0));
        assert_eq!(first.flags, Unit::PRIMARY_PENDING);
        self.route_call(op::EXPORT, send(1), 0);
        assert_eq!(self.unit(id, 1, 1).status, 4);
        self.route_call(op::EXPORT, send(1), 0x341a);
        self.route_call(op::EXPORT, send(2), 0);
        let expiration = self.chain.slot + 2880;
        let reclaim = |n| S(vec![N(1), N(n)]);
        self.route_call(op::RECLAIM, reclaim(2), 0x34b4);
        let burner = address_word(&BURNER);
        let arrival = || S(vec![N(1), b(id), N(1), N(1), N(1), b(person(1)), b(burner), N(1), N(0), N(0), z()]);
        let e = typed::get::<OutboxEntry, _>(&self.chain.state, &keys::outbox_entry(0)).unwrap();
        assert_eq!(e.line, [2; 20]);
        let mint = EthEvent {
            line: 1,
            block_number: 70,
            log_index: 0,
            topics: vec![EventKind::Consumed.topic0()],
            data_length: 128,
            data: [address_word(&e.line), ZERO32, e.entry_id, burner].concat(),
        };
        let burn = EthEvent {
            line: 2,
            block_number: 71,
            log_index: 0,
            topics: vec![keccak256(b"NftBurned(uint64,bytes32,uint64,uint8,bytes32,address)"), uint_word(1)],
            data_length: 160,
            data: [unit_id(&id, 1, 1), uint_word(1), uint_word(1), person(1), burner].concat(),
        };
        let links = events_root(&[mint.leaf(&REGISTER), burn.leaf(&e.line)]);
        // The destination must have had time to consume the exported unit.
        self.before(self.next() + 30);
        self.head(96, [0x55; 32], links);
        let bundle = EthEvents { number: 96, first: 0, events: vec![mint, burn], rest: no_events() };
        self.frame(self.next(), None, Body { system: vec![bundle.system_item()], ..Default::default() });
        self.route_call(op::RETURN, arrival(), 0);
        assert_eq!(self.unit(id, 1, 1).holder, addr(1));
        self.route_call(op::RETURN, arrival(), 0x1002);
        self.route_call(op::RECLAIM, reclaim(1), 0x1002);
        let epoch = (expiration / 2880) * 2880 - 480;
        self.before(epoch + 1);
        for i in epoch..epoch + 8 {
            self.include_votes(i);
        }
        self.before(expiration + 32);
        self.route_call(op::RECLAIM, reclaim(2), 0x34b4);
        self.head(128, [0x66; 32], no_events());
        self.route_call(op::RECLAIM, reclaim(2), 0);
        let recovered = self.unit(id, 1, 2);
        assert_eq!((recovered.holder, recovered.acquired_ms), (addr(1), age));
        self.route_call(op::RECLAIM, reclaim(2), 0x1002);
        assert_eq!(self.unit(id, 1, 2), recovered);
        let h = typed::get::<Holding, _>(&self.chain.state, &keys::holding(&id, 1, &addr(1))).unwrap();
        assert_eq!((h.quantity, h.primary_qty), (2, 0));
        assert_eq!(self.unit(id, 1, 1).flags, Unit::PRIMARY_PENDING);
        assert_eq!(recovered.flags, Unit::PRIMARY_PENDING);
    }
}
pub(crate) fn run(mut record: impl FnMut(&Chain, &[u8])) {
    let s = route();
    let other = Schedule::action_clock(decode_schedule_file(&encode_schedule_file(s.entries()).unwrap()).unwrap());
    let cut = s.entries().last().unwrap().activation_slot;
    let mut life = Story {
        label: "CROSS",
        chain: Chain::anchored(s.clone(), accounts(&s)),
        other: Chain::anchored(other.clone(), accounts(&other)),
        observe: &mut record,
        ok: BTreeSet::new(),
        refused: BTreeSet::new(),
        calls: 0,
    };
    life.eligible(cut);
    life.crossing();
    println!(
        "CROSS_END|{}|{}|{}|{}",
        life.chain.height,
        life.calls,
        life.chain.slot - cut,
        chain_tx::hash::hex(&life.chain.root)
    );
}
