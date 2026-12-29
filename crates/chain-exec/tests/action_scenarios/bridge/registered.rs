//! An ordinary calendar with synthetic listed contracts. The held header
//! and the later event commitments are the Ethereum inputs to this test.
use super::*;
use chain_exec::{
    eth::{events, lines},
    handlers::market,
    typed::{EthHeader, EthInput, OutboxEntry, SOURCE_HEAD},
};
use chain_tx::{
    eth_input::{no_events, EthHead},
    eth_lines::{events_of, root_of, state, EthEvents, EthLineParam, EthLineRole, EventKind, Log},
    eth_ops::ExternalInputSubmit,
    eth_proof::{empty_trie, trie},
    hash::{keccak256, uint_word},
    ids::NETWORK_ID_CHAIN_1,
    ops::Op,
    params::{self, NftBridgeParam},
    schedule::{decode_schedule_file, Entry, Schedule},
};

#[path = "currency.rs"]
mod currency;
#[path = "lot_carry.rs"]
mod lot_carry;
#[path = "prices.rs"]
mod prices;

const WINDOW: u64 = 2 * 86_400;
const WAIT: u64 = 3 * DAY;
const NUMBER: u64 = 64;
const REGISTER: u16 = 1;
const INDIVIDUAL: u16 = 2;
const POOLED: u16 = 3;

fn calendar(listed: bool) -> Schedule {
    let published = include_bytes!("../../../../chain-node/release/schedule.bin");
    let mut rows = decode_schedule_file(published).unwrap()[..20].to_vec();
    let opening = rows[19].activation_slot;
    let old = Schedule::new(rows.clone(), NETWORK_ID_CHAIN_1);
    let base = old.rules_at(opening).unwrap();
    assert_eq!(base.nft_bridges, [None; 3]);
    assert!(!old.rules_at(opening - 1).unwrap().nft_bridge_settings());
    assert!(base.nft_bridge_settings());
    if listed {
        let mut changes = Vec::new();
        let bridge = NftBridgeParam { mirror721_line: INDIVIDUAL, mirror1155_line: POOLED, closing: 0 };
        changes.push((params::NFT_BRIDGE_BASE + 1, bridge.encode().to_vec()));
        changes.push((params::OUTBOX_VALUE_REGISTER, REGISTER.to_be_bytes().to_vec()));
        changes.push((params::NFT_WINDOW_SEC, WINDOW.to_be_bytes().to_vec()));
        changes.push((params::NFT_RETURN_WAIT_MS, WAIT.to_be_bytes().to_vec()));
        for i in [REGISTER, INDIVIDUAL, POOLED] {
            let line = EthLineParam {
                account: [i as u8; 20],
                code_hash: [100 + i as u8; 32],
                role: if i == REGISTER { EthLineRole::CONSUMPTION_REGISTER } else { EthLineRole::NFT_MIRROR },
                rank: if i == REGISTER { 2 } else { 3 },
                share: if i == REGISTER { 13 } else { 1 },
                last_block: 0,
            };
            changes.push((params::ETH_LINE_BASE + i, line.encode().to_vec()));
        }
        changes.sort_unstable_by_key(|(k, _)| *k);
        let next = opening + DAY / u64::from(base.slot_ms);
        rows.push(Entry::new(20, changes, next, rows[19].activation_time_ms + DAY));
    }
    let schedule = Schedule::new(rows, NETWORK_ID_CHAIN_1);
    assert_eq!(schedule.check(), Vec::<String>::new());
    assert!(schedule.rules_at(u64::MAX).unwrap().nft_bridge_settings());
    schedule
}

// A branch with three hashed children. Each account path has a different
// first nibble, followed by a leaf containing the other 63 nibbles.
fn proof_rows(r: &chain_tx::Rules) -> (B32, Vec<ExternalInputSubmit>) {
    let mut slots = vec![vec![0x80]; 17];
    let mut proofs = Vec::new();
    for line in [REGISTER, INDIVIDUAL, POOLED] {
        let entry = &r.eth_line_params[usize::from(line - 1)];
        let mut path = keccak256(&entry.account);
        let i = usize::from(path[0] >> 4);
        assert_eq!(slots[i], [0x80]);
        path[0] = (path[0] & 15) | 0x30;
        let mut leaf = vec![0xf8, 105, 0xa0];
        leaf.extend(path);
        leaf.extend([0xb8, 70, 0xf8, 68, 1, 0x80, 0xa0]);
        leaf.extend(empty_trie());
        leaf.push(0xa0);
        leaf.extend(entry.code_hash);
        slots[i] = vec![0xa0];
        slots[i].extend(keccak256(&leaf));
        proofs.push(ExternalInputSubmit {
            trie: trie::STATE,
            number: NUMBER,
            account: entry.account,
            nodes: vec![leaf],
            line,
            ..Default::default()
        });
    }
    let mut branch = vec![0xf8, 113];
    branch.extend(slots.concat());
    for proof in &mut proofs {
        proof.nodes.insert(0, branch.clone());
    }
    (keccak256(&branch), proofs)
}

fn record(x: &Run, family: u16, id: &[u8]) -> Option<Vec<u8>> {
    let key = [&family.to_be_bytes()[..], id].concat();
    let proof = x.s.prove(&key).unwrap();
    proof.verify(&x.s.roots().0).unwrap();
    assert_eq!(proof.value, x.s.get(&key).unwrap());
    if let Some(value) = &proof.value {
        assert_eq!(&value[..2], &family.to_be_bytes());
        assert_eq!(&value[2..4], &[0, 1]);
    }
    proof.value
}

fn open() -> Run {
    open_with_limit(false)
}

fn open_with_limit(exact: bool) -> Run {
    let schedule = calendar(true);
    let row = schedule.entries().last().unwrap();
    let r = schedule.rules_at(row.activation_slot).unwrap();
    let mut x = Run::with_rules(4, r.clone());
    x.now = row.activation_time_ms + 1000;
    let (state_root, mut proofs) = proof_rows(r);
    let head = EthHead { number: NUMBER, state_root, hash: [0x87; 32], timestamp: x.now / 1000, ..Default::default() };
    typed::put(&mut x.s, &keys::eth_input(), &EthInput { seq: 1, head, ..Default::default() }).unwrap();
    let header = EthHeader {
        hash: head.hash,
        state_root,
        timestamp: head.timestamp,
        source: SOURCE_HEAD,
        added_ms: x.now,
        ..Default::default()
    };
    typed::put(&mut x.s, &keys::eth_header(NUMBER), &header).unwrap();
    lines::open(&mut x.s, r).unwrap();
    let listed = lines::activate_at(&mut x.s, &schedule, row.activation_slot, row.activation_time_ms).unwrap();
    assert_eq!(listed.lines, [(1, "listed"), (2, "listed"), (3, "listed")]);
    let mut wrong = proofs[1].clone();
    wrong.nodes[1][16] ^= 1;
    let proof = |x: &mut Run, p, want| {
        let p = Op::ExternalInputSubmit(p);
        x.request(2, ZERO32, (p.code(), p.version()), p.to_value(), want);
    };
    proof(&mut x, wrong, chain_tx::codes::INVALID_PROOF);
    assert_eq!(lines::line(&x.s, 2).unwrap().unwrap().state, state::LISTED);
    let attempt = |x: &mut Run, want| x.request(2, person(2), (op::OPEN, 1), S(vec![N(1)]), want);
    for p in proofs.drain(..) {
        attempt(&mut x, 0x34b0);
        let line = p.line;
        proof(&mut x, p, 0);
        assert_eq!(lines::line(&x.s, line).unwrap().unwrap().state, state::LIVE);
    }
    if exact {
        prices::priced(&mut x, 2, op::OPEN, S(vec![N(1)]), 0, 16_200);
    } else {
        attempt(&mut x, 0);
    }
    attempt(&mut x, 0x1003);
    let mut expected = vec![0x17, 0x60, 0, 1];
    expected.extend(r.currency_asset);
    expected.extend([0, 1, 0, 0, 0, 2, 0, 2, 0, 3, 0, 0, 0, 2]);
    for i in [2, 3] {
        let account = address_word(&[i; 20]);
        expected.extend(account);
        assert_eq!(record(&x, 0x1761, &account).unwrap(), [0x17, 0x61, 0, 1, 1, i - 1]);
    }
    for _ in 0..2 {
        expected.extend(2u32.to_be_bytes());
        expected.extend([0; 16]);
    }
    expected.extend([0; 52]);
    assert_eq!(expected.len(), 206);
    assert_eq!(record(&x, 0x1760, &[1]).unwrap(), expected);
    assert!(record(&x, 0xe183, &[1]).is_none());
    x
}

fn publish(x: &mut Run, serial: u64, q: u64) -> B32 {
    publish_to(x, serial, q, 2, no::ResaleTerms::default())
}

fn publish_to(x: &mut Run, serial: u64, q: u64, recipient: u8, terms: no::ResaleTerms) -> B32 {
    let signed = |x: &mut Run, action: Op| x.request(1, person(1), (action.code(), 1), action.to_value(), 0);
    let mut create = nft_builders::work(addr(1));
    let Op::WorkCreate(work) = &mut create else { unreachable!() };
    work.mutability = no::mutability::FROZEN;
    let w = ids::object_id(&signed(x, create), 0, ids::kind::WORK);
    let mut class = nft_builders::class(w, false);
    let Op::ClassAdd(c) = &mut class else { unreachable!() };
    c.numbering = if serial == 0 { no::numbering::NONE } else { no::numbering::AT_MINT };
    c.resale = terms;
    signed(x, class);
    signed(
        x,
        Op::CreatorAccept(no::CreatorAccept {
            work_id: w,
            manifest_hash: nft_builders::MANIFEST,
            class_count: 1,
            floor: no::floor::ALWAYS_RECORDED,
            accept: no::accept::ACCEPT,
        }),
    );
    signed(x, nft_builders::mint(w, 1, addr(recipient), q));
    assert_eq!(x.holding(w, recipient).quantity, q);
    w
}

#[test]
fn unlisted_bridges_cannot_be_opened() {
    let schedule = calendar(false);
    let r = schedule.rules_at(u64::MAX).unwrap();
    assert_eq!(r.nft_bridges, [None; 3]);
    let mut x = Run::with_rules(1, r.clone());
    x.now = schedule.entries().last().unwrap().activation_time_ms + 1000;
    bound(&mut x, 1, op::OPEN, S(vec![N(1)]));
    x.request(1, person(1), (op::OPEN, 1), S(vec![N(1)]), 0x1002);
    assert!(record(&x, 0x1760, &[1]).is_none());
}

fn bound(x: &mut Run, who: u8, code: u16, body: Value) {
    x.uncharged(who, ZERO32, (code, 1), body, chain_tx::codes::Reject::header(chain_tx::codes::PRE_IDENTITY_OP, 2));
}

fn next_head(x: &mut Run, seconds: u64, logs: &[Log]) -> Option<events::EventsRan> {
    let r = &x.p.rules;
    let mut input = typed::get::<EthInput, _>(&x.s, &keys::eth_input()).unwrap();
    let number = lines::top(&x.s, r).unwrap();
    let listed = lines::listed(&x.s).unwrap();
    let events = events_of(logs, &listed, input.head.number, number);
    assert_eq!(events.len(), logs.len());
    let root = root_of(&events);
    input.seq += 1;
    input.head = EthHead { number, timestamp: seconds, ..Default::default() };
    typed::put(&mut x.s, &keys::eth_input(), &input).unwrap();
    let done = lines::on_commit(&mut x.s, r, number, seconds, &root).unwrap().0;
    assert_eq!(done, logs.is_empty());
    if done {
        events::complete_at_commit(&mut x.s, r, input.seq, &input.head).unwrap();
        return None;
    }
    let item = EthEvents { number, first: 0, events: events.into_iter().map(|(e, _)| e).collect(), rest: no_events() };
    let block = Block { height: x.height, time_ms: x.now };
    let mut changed = item.clone();
    changed.events[0].data[0] ^= 1;
    let roots = x.s.roots();
    assert!(events::apply_item(&mut x.s, &changed, r, &block).unwrap().is_err());
    assert_eq!(roots, x.s.roots());
    let ran = replay(&mut x.s, |v| {
        let mut o = Overlay::new(v);
        let outcome = events::apply_item(&mut o, &item, r, &block).unwrap().unwrap();
        (outcome, o.into_diff())
    });
    assert!(events::apply_item(&mut x.s, &item, r, &block).unwrap().is_err());
    Some(ran)
}

fn word(value: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(value[offset..offset + 8].try_into().unwrap())
}

fn arrival(work: B32, serial: u64, quantity: u64, name: B32) -> Value {
    S(vec![N(1), b(work), N(1), N(serial.into()), N(1), b(name), b(addr(3)), N(quantity.into()), N(0), N(0), z()])
}

fn leave(serial: u64, q: u64) -> (Run, B32, OutboxEntry) {
    let mut x = open();
    let work = publish(&mut x, serial, q);
    let send = S(vec![N(1), b(work), N(1), N(serial.into()), N(q.into()), b(addr(3))]);
    bound(&mut x, 2, op::EXPORT, send.clone());
    if serial != 0 {
        let absent = S(vec![N(1), b(work), N(1), N(2), N(1), b(addr(3))]);
        x.request(2, person(2), (op::EXPORT, 1), absent, 0x1002);
        x.request(4, person(4), (op::EXPORT, 1), send.clone(), 0x341a);
    }
    x.request(2, person(2), (op::EXPORT, 1), send.clone(), 0);
    x.request(2, person(2), (op::EXPORT, 1), send, if serial == 0 { 0x3405 } else { 0x341a });
    let t = record(&x, 0x1762, &[1, 0, 0, 0, 0, 0, 0, 0, 1]).unwrap();
    assert_eq!(t.len(), 332);
    assert_eq!(t[4], 1);
    assert_eq!(&t[37..69], &work);
    assert_eq!(&t[86..118], &person(2));
    let entry = typed::get::<OutboxEntry, _>(&x.s, &keys::outbox_entry(0)).unwrap();
    assert_eq!(entry.register_line, REGISTER);
    assert_eq!(entry.kind, chain_tx::outbox::kind::MIRROR_MINT);
    assert_eq!(entry.expires_at, x.now / 1000 + WINDOW);
    assert_eq!(chain_exec::outbox::last_deadline(&x.s, REGISTER).unwrap(), entry.expires_at);
    assert_eq!(word(&t, 166), entry.expires_at);
    let bridge = record(&x, 0x1760, &[1]).unwrap();
    assert_eq!((word(&bridge, 154), word(&bridge, 162)), (1, q));
    let live = if serial == 0 { (0, q) } else { (q, 0) };
    assert_eq!((word(&bridge, 138), word(&bridge, 146)), live);
    let seconds = x.now / 1000 + 1;
    assert!(next_head(&mut x, seconds, &[]).is_none());
    (x, work, entry)
}

fn mint_log(x: &Run, e: &OutboxEntry) -> Log {
    Log {
        account: [REGISTER as u8; 20],
        block_number: lines::top(&x.s, &x.p.rules).unwrap(),
        log_index: 0,
        topics: vec![EventKind::Consumed.topic0()],
        data: [address_word(&e.line), ZERO32, e.entry_id, addr(3)].concat(),
    }
}

fn burn_log(x: &Run, e: &OutboxEntry, id: B32, q: u64, seq: u64) -> Log {
    Log {
        account: e.line,
        block_number: lines::top(&x.s, &x.p.rules).unwrap(),
        log_index: 0,
        topics: vec![EventKind::NftBurned.topic0(), uint_word(seq.into())],
        data: [id, uint_word(q.into()), uint_word(1), person(2), addr(3)].concat(),
    }
}

#[test]
fn both_mirrors_consume_the_original_outbox_entry_and_allow_one_return() {
    for (serial, q, mirror) in [(1, 1, INDIVIDUAL), (0, 3, POOLED)] {
        let (mut x, work, e) = leave(serial, q);
        let id = if serial == 0 { market::class_id(&work, 1) } else { market::unit_id(&work, 1, serial) };
        let abroad = [&[1][..], &id].concat();
        let a = record(&x, 0x1763, &abroad).unwrap();
        assert_eq!(a.len(), 150);
        assert_eq!(&a[4..36], &work);
        assert_eq!(word(&a, 45), q);
        let count = [&[1][..], &person(2), &work, &[1]].concat();
        if serial == 0 {
            let sent = record(&x, 0x176a, &count).unwrap();
            assert_eq!(sent.len(), 24);
            assert_eq!(word(&sent, 4), q);
        } else {
            assert_eq!(&a[118..], &person(2));
        }
        let mint = mint_log(&x, &e);
        let receipt = next_head(&mut x, e.not_before + 2, &[mint]).unwrap();
        assert_eq!(receipt.handled, [(REGISTER, "executed")]);
        assert!(!records::exists(&x.s, &keys::outbox_entry(0)).unwrap());
        assert!(record(&x, 0x1762, &[1, 0, 0, 0, 0, 0, 0, 0, 1]).is_none());
        assert_eq!(word(&record(&x, 0x1763, &abroad).unwrap(), 53), q);
        if serial == 0 {
            let sent = record(&x, 0x176a, &count).unwrap();
            assert_eq!((word(&sent, 4), word(&sent, 12)), (0, q));
        }
        let burn = burn_log(&x, &e, id, q, 1);
        x.now += 5000;
        let receipt = next_head(&mut x, e.not_before + 3, &[burn]).unwrap();
        assert_eq!(receipt.handled, [(mirror, "NFT burn")]);
        let price = x.p.rules.prices();
        use chain_tx::work::bridge as charge;
        assert_eq!(
            receipt.work,
            charge::ITEM + charge::EVENT + charge::NFT_BURNED + charge::completion(price.read(), price.commit(), 0, 0)
        );
        let arrival_key = [abroad.as_slice(), &[1], &person(2), &addr(3)].concat();
        let a = record(&x, 0x1764, &arrival_key).unwrap();
        assert_eq!(a.len(), 20);
        assert_eq!((word(&a, 4), word(&a, 12)), (q, x.now));
        let form = arrival(work, serial, q, person(2));
        bound(&mut x, 2, op::RETURN, form.clone());
        x.request(4, person(4), (op::RETURN, 1), form.clone(), 0x1004);
        x.request(2, person(2), (op::RETURN, 1), form.clone(), 0);
        x.request(2, person(2), (op::RETURN, 1), form, 0x1002);
        x.request(2, person(2), (op::RECLAIM, 1), S(vec![N(1), N(1)]), 0x1002);
        assert_eq!(x.holding(work, 2).quantity, q);
        assert!(record(&x, 0x1764, &arrival_key).is_none());
        assert!(record(&x, 0x1763, &abroad).is_none());
        assert!(record(&x, 0x176a, &count).is_none());
        let b = record(&x, 0x1760, &[1]).unwrap();
        for (i, n) in [0, 0, 1, q, q, 0, q, q].into_iter().enumerate() {
            assert_eq!(word(&b, 138 + 8 * i), n);
        }
    }
}

fn next_day(x: &mut Run, schedule: &Schedule, changes: Vec<(u16, Vec<u8>)>) -> (Schedule, lines::Listed) {
    let mut rows = schedule.entries().to_vec();
    let last = rows.last().unwrap();
    let next = last.activation_slot + DAY / u64::from(x.p.rules.slot_ms);
    x.now = last.activation_time_ms + DAY;
    rows.push(Entry::new(20, changes, next, x.now));
    let schedule = Schedule::new(rows, NETWORK_ID_CHAIN_1);
    assert_eq!(schedule.check(), Vec::<String>::new());
    let listed = lines::activate_at(&mut x.s, &schedule, next, x.now).unwrap();
    x.p = Params::lone(schedule.rules_at(next).unwrap().clone());
    (schedule, listed)
}

fn close(x: &mut Run) -> Schedule {
    let mut bridge = x.p.rules.nft_bridges[0].unwrap();
    bridge.closing = 1;
    let root = x.s.roots();
    let (s, _) = next_day(x, &calendar(true), vec![(params::NFT_BRIDGE_BASE + 1, bridge.encode().to_vec())]);
    assert_eq!(root, x.s.roots());
    s
}

#[test]
fn the_saved_register_needs_room_for_mirror_mints() {
    let mut x = open();
    let work = publish(&mut x, 1, 1);
    let send = S(vec![N(1), b(work), N(1), N(1), N(1), b(addr(3))]);
    let mut schedule = calendar(true);
    for (share, want) in [(12, 0x34b0), (13, 0)] {
        let mut reg = x.p.rules.eth_line_params[usize::from(REGISTER - 1)];
        reg.share = share;
        let pair = (params::ETH_LINE_BASE + REGISTER, reg.encode().to_vec());
        schedule = next_day(&mut x, &schedule, vec![pair]).0;
        assert_eq!(lines::line(&x.s, REGISTER).unwrap().unwrap().share, share);
        x.request(2, person(2), (op::EXPORT, 1), send.clone(), want);
        assert_eq!(x.holding(work, 2).quantity, u64::from(want != 0));
        assert_eq!(records::exists(&x.s, &keys::outbox_entry(0)).unwrap(), want == 0);
    }
}

#[test]
fn an_export_during_register_notice_extends_ethereum_delivery() {
    use chain_tx::{eth_lines::REGISTER_END_LAG_SEC, network::NetworkAction};
    let mut x = open();
    let schedule = calendar(true);
    let slot = schedule.entries().last().unwrap().activation_slot + 1;
    x.now = schedule.slot_start_ms(slot).unwrap();
    // The synthetic roster supplies two independent approvers. The register
    // is the one proven from the opening Ethereum account branch.
    governance::pair_roster(&mut x, [(1, [1; 48]), (2, [2; 48])]);
    let body = S(vec![N(REGISTER.into()), Value::Bytes(vec![REGISTER as u8; 20]), N(0), N(0)]);
    governance::decide(&mut x, NetworkAction { pair: (op::REGISTER, 1), body }, 0);
    let day = DAY / u64::from(x.p.rules.slot_ms);
    let due = slot + 7 * day;
    let at = schedule.slot_start_ms(due).unwrap();
    let end = REGISTER.to_be_bytes();
    assert_eq!(word(&record(&x, 0x1c06, &end).unwrap(), 4), at / 1000);
    assert_eq!(&record(&x, 0x1c07, &[]).unwrap()[4..], &1u32.to_be_bytes());
    x.now = schedule.slot_start_ms(due - day).unwrap();
    let work = publish(&mut x, 0, 2);
    let send = S(vec![N(1), b(work), N(1), N(0), N(1), b(addr(3))]);
    x.request(2, person(2), (op::EXPORT, 1), send.clone(), 0);
    let e = typed::get::<OutboxEntry, _>(&x.s, &keys::outbox_entry(0)).unwrap();
    assert!(e.expires_at > at / 1000);
    assert_eq!(chain_exec::outbox::last_deadline(&x.s, REGISTER).unwrap(), e.expires_at);
    for (slot, expected) in [(due - 1, vec![]), (due, vec![(REGISTER, "register ended")])] {
        x.now = schedule.slot_start_ms(slot).unwrap();
        let out = replay(&mut x.s, |s| {
            let mut overlay = Overlay::new(s);
            let ran = lines::activate_at(&mut overlay, &schedule, slot, x.now).unwrap();
            (ran, overlay.into_diff())
        });
        assert_eq!(out.lines, expected);
    }
    assert!(record(&x, 0x1c06, &end).is_none());
    assert!(record(&x, 0x1c07, &[]).is_none());
    let end_time = e.expires_at + REGISTER_END_LAG_SEC;
    let register = |x: &Run| lines::line(&x.s, REGISTER).unwrap().unwrap();
    assert_eq!((register(&x).state, register(&x).end_time), (state::ENDED, end_time));
    x.request(2, person(2), (op::EXPORT, 1), send, 0x2d08);
    assert_eq!(x.holding(work, 2).quantity, 1);
    assert_eq!(chain_exec::outbox::count(&x.s).unwrap(), 1);
    x.now = end_time * 1000;
    next_head(&mut x, end_time - 1, &[]);
    assert_eq!(register(&x).state, state::ENDED);
    next_head(&mut x, end_time, &[]);
    assert_eq!(register(&x).state, state::DRAINED);
    x.request(2, person(2), (op::RECLAIM, 1), S(vec![N(1), N(1)]), 0);
    assert_eq!(x.holding(work, 2).quantity, 2);
}

#[test]
fn each_mirror_waits_only_for_its_own_copies() {
    let (mut x, work, e) = leave(1, 1);
    let mint = mint_log(&x, &e);
    next_head(&mut x, e.not_before + 2, &[mint]);
    let closing = close(&mut x);
    let mut changes = Vec::new();
    let top = lines::top(&x.s, &x.p.rules).unwrap();
    for number in [INDIVIDUAL, POOLED] {
        let mut line = x.p.rules.eth_line_params[usize::from(number - 1)];
        line.last_block = top;
        changes.push((params::ETH_LINE_BASE + number, line.encode().to_vec()));
    }
    let (schedule, entry) = next_day(&mut x, &closing, changes);
    let read = x.p.rules.prices().read();
    let first = schedule.entries().last().unwrap().activation_slot;
    let hold = (INDIVIDUAL, "held: copies on this mirror");
    assert_eq!(entry.lines, [hold, (POOLED, "ended")]);
    // Register mask, two scheduled listings and their custody checks,
    // then the two extra reads to end just the pooled mirror.
    assert_eq!(entry.work, 11 * read);
    assert_eq!(lines::line(&x.s, POOLED).unwrap().unwrap().end_block, top + 1);
    assert_eq!(lines::line(&x.s, INDIVIDUAL).unwrap().unwrap().state, state::LIVE);
    let advance = |x: &mut Run, slot| {
        x.now = schedule.slot_start_ms(slot).unwrap();
        replay(&mut x.s, |s| {
            let mut overlay = Overlay::new(s);
            let ran = lines::activate_at(&mut overlay, &schedule, slot, x.now).unwrap();
            (ran, overlay.into_diff())
        })
    };
    let active = advance(&mut x, first + 1);
    assert_eq!(active.lines, [hold]);
    assert_eq!(active.work, 5 * read);
    let burn = burn_log(&x, &e, market::unit_id(&work, 1, 1), 1, 1);
    let time = x.now / 1000;
    let out = next_head(&mut x, time, &[burn]).unwrap();
    assert_eq!(out.handled, [(INDIVIDUAL, "NFT burn")]);
    assert_eq!(lines::line(&x.s, POOLED).unwrap().unwrap().state, state::DRAINED);
    let top = lines::top(&x.s, &x.p.rules).unwrap();
    let released = advance(&mut x, first + 2);
    assert_eq!(released.lines, [(INDIVIDUAL, "ended")]);
    assert_eq!(released.work, 7 * read);
    assert_eq!(lines::line(&x.s, INDIVIDUAL).unwrap().unwrap().end_block, top + 1);
    let time = x.now / 1000;
    next_head(&mut x, time, &[]);
    assert_eq!(lines::line(&x.s, INDIVIDUAL).unwrap().unwrap().state, state::DRAINED);
    let next = advance(&mut x, first + 3);
    assert!(next.lines.is_empty());
    assert_eq!(next.work, 3 * read);
    // Even after the line drains, the recorded burn still belongs to its taker.
    x.request(2, person(2), (op::RETURN, 1), arrival(work, 1, 1, person(2)), 0);
    assert_eq!(x.holding(work, 2).quantity, 1);
}

#[test]
fn closing_stops_new_exports_and_the_burner_waits_from_the_last_burn() {
    let (mut x, work, e) = leave(0, 3);
    let mint = mint_log(&x, &e);
    next_head(&mut x, e.not_before + 2, &[mint]);
    close(&mut x);
    let id = market::class_id(&work, 1);
    let key = [&[1][..], &id, &[1], &person(2), &addr(3)].concat();
    let first = x.now;
    for (seq, q, total) in [(1, 1, 1), (2, 2, 3)] {
        let burn = burn_log(&x, &e, id, q, seq);
        let time = x.now / 1000;
        next_head(&mut x, time, &[burn]);
        let bytes = record(&x, 0x1764, &key).unwrap();
        assert_eq!((word(&bytes, 4), word(&bytes, 12)), (total, x.now));
        x.now += 30_000;
    }
    let form = arrival(work, 0, 1, person(2));
    let S(mut fields) = form.clone() else { unreachable!() };
    fields[9] = N(1);
    x.request(2, person(2), (op::RETURN, 1), S(fields.clone()), 0x34b5);
    fields[9] = N(0);
    fields[10] = b(person(4));
    x.request(2, person(2), (op::RETURN, 1), S(fields), 0x1004);
    x.request(2, person(2), (op::RETURN, 1), form, 0);
    assert_eq!(x.holding(work, 2).quantity, 1);
    let send = S(vec![N(1), b(work), N(1), N(0), N(1), b(addr(3))]);
    x.request(2, person(2), (op::EXPORT, 1), send, 0x34b0);
    let form = arrival(work, 0, 2, person(2));
    let bytes = record(&x, 0x1764, &key).unwrap();
    let at = word(&bytes, 12);
    assert_eq!((word(&bytes, 4), at), (2, first + 30_000));
    assert_eq!(x.p.rules.nft_return_wait_ms, WAIT);
    x.now = at + WAIT - 1;
    x.request(3, person(3), (op::RETURN, 1), form.clone(), 0x1004);
    x.now += 1;
    x.request(3, person(3), (op::RETURN, 1), form.clone(), 0);
    x.request(2, person(2), (op::RETURN, 1), form, 0x1002);
    assert_eq!(x.holding(work, 3).quantity, 2);
    assert!(record(&x, 0x1764, &key).is_none());
}

#[test]
fn repeated_burn_reports_do_not_back_an_unreported_mint() {
    let (mut x, work, e) = leave(1, 1);
    let id = market::unit_id(&work, 1, 1);
    let key = [&[1][..], &id, &[1], &person(2), &addr(3)].concat();
    for (offset, expected) in [(2, "NFT burn"), (3, "old burn")] {
        let burn = burn_log(&x, &e, id, 1, 1);
        x.now += 5000;
        let report = next_head(&mut x, e.not_before + offset, &[burn]).unwrap();
        assert_eq!(report.handled, [(INDIVIDUAL, expected)]);
        assert_eq!(word(&record(&x, 0x1764, &key).unwrap(), 4), 1);
    }
    x.request(2, person(2), (op::RETURN, 1), arrival(work, 1, 1, person(2)), 0x34b7);
    assert!(records::exists(&x.s, &keys::outbox_entry(0)).unwrap());
    assert_eq!(x.holding(work, 2).quantity, 0);
}

#[test]
fn no_local_timeout_can_reclaim_before_the_register_has_reached_the_deadline() {
    for (serial, q) in [(1, 1), (0, 3)] {
        let (mut x, w, e) = leave(serial, q);
        let body = S(vec![N(1), N(1)]);
        bound(&mut x, 2, op::RECLAIM, body.clone());
        close(&mut x);
        x.now = e.expires_at * 1000;
        x.request(2, person(2), (op::RECLAIM, 1), body.clone(), 0x34b4);
        next_head(&mut x, e.expires_at - 1, &[]);
        x.request(2, person(2), (op::RECLAIM, 1), body.clone(), 0x34b4);
        next_head(&mut x, e.expires_at, &[]);
        x.request(4, person(4), (op::RECLAIM, 1), body.clone(), 0x1004);
        x.request(2, person(2), (op::RECLAIM, 1), body.clone(), 0);
        x.request(2, person(2), (op::RECLAIM, 1), body, 0x1002);
        assert_eq!(x.holding(w, 2).quantity, q);
        let b = record(&x, 0x1760, &[1]).unwrap();
        assert_eq!((word(&b, 138), word(&b, 146), word(&b, 178)), (0, 0, q));
        assert!(record(&x, 0x1762, &[1, 0, 0, 0, 0, 0, 0, 0, 1]).is_none());
    }
}
