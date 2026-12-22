//! Rule version 18's scenario vectors (P61 1.24, "Listed contracts on the
//! Ethereum input", 1.25, "Outbox", and 1.26, "Bridge"; the network
//! draft A, vectors-bridge.json from vectors_bridge.py and
//! vectors_bridge_cases.py):
//! the reference's worlds replayed on a state through this crate's own
//! steps (`eth::lines`, `eth::head::commit`, `eth::events`, `outbox`,
//! `bridge`), each step's result compared, and each snapshot the vectors
//! give compared whole; then the round's word, register, rule-set and
//! boundary cases; and 1.31's `exportSwitch`, the delivery jobs' own steps
//! once the currency is $6529 (`export_switch`).
//!
//! The reference proves a line by its `World.prove_line`, a shortcut of
//! 0x0D02's check 7 and effects with the code hash the walk reached; here
//! `eth::lines::prove_check` and `prove_effects`, the same code 0x0D02 runs
//! after its walk (tests/eth_lines_proof.rs runs it through the handler on
//! a real proof).

#[path = "common/bridge_world.rs"]
mod bridge_world;

use bridge_world::*;

#[test]
fn rv15_lines() {
    let v = vectors();
    let steps = v["rv15Lines"].as_array().unwrap();
    let step = |name: &str| steps.iter().find(|x| s(&x["step"]) == name).unwrap_or_else(|| panic!("{name}"));
    let mut w = World::new();
    w.list(1, &param(REGISTER, EthLineRole::CONSUMPTION_REGISTER));
    w.list(2, &param(GATEWAY, EthLineRole::W6529_GATEWAY));
    w.list(4, &param(0x64, EthLineRole::ASSET_ESCROW));
    for (i, l) in step("listed")["state"].as_object().unwrap() {
        check_line(&format!("listed {i}"), &w.line(i.parse().unwrap()), l);
    }
    // Check 7's refusals, each on a copy.
    let copy = copy_of;
    let mut c = copy(&w);
    assert_eq!(
        c.prove(1, GATEWAY, START, &code(&addr(GATEWAY))),
        Err(want_refused(&step("check 7.1: wrong account")["refused"]))
    );
    let mut c = copy(&w);
    let mut h = typed::get::<EthHeader, _>(&c.s, &keys::eth_header(START)).unwrap();
    h.source = 2;
    typed::put(&mut c.s, &keys::eth_header(START), &h).unwrap();
    let r = c.prove(1, REGISTER, START, &code(&addr(REGISTER)));
    assert_eq!(r, Err(want_refused(&step("check 7.2: a header 0x0D01 recorded")["refused"])));
    let mut c = copy(&w);
    c.now += 3_600_001;
    let r = c.prove(1, REGISTER, START, &code(&addr(REGISTER)));
    assert_eq!(r, Err(want_refused(&step("check 7.2: more than an hour old")["refused"])));
    let mut c = copy(&w);
    let r = c.prove(1, REGISTER, START, &keccak256(b"other"));
    assert_eq!(r, Err(want_refused(&step("check 7.3: other code")["refused"])));
    // Live.
    let live = step("live");
    let got = [
        w.prove(1, REGISTER, START, &code(&addr(REGISTER))).unwrap(),
        w.prove(2, GATEWAY, START, &code(&addr(GATEWAY))).unwrap(),
    ];
    assert_eq!(got.to_vec(), live["result"].as_array().unwrap().iter().map(s).collect::<Vec<_>>());
    assert_eq!([w.line(1).from_block, w.line(2).from_block], [n(&live["fromBlock"][0]), n(&live["fromBlock"][1])]);
    assert_eq!(w.top(), n(&live["T"]));
    // Ends by entry.
    let x = step("end by entry of a LISTED line");
    assert_eq!(lines::end_by_entry(&mut w.s, &w.r, 4, 25_000_500).unwrap(), s(&x["result"]));
    check_line("drained", &w.line(4), &x["line"]);
    let x = step("end by entry of a live register");
    assert_eq!(lines::end_by_entry(&mut w.s, &w.r, 1, 25_000_500).unwrap(), s(&x["result"]));
    let mut c = copy(&w);
    let x = step("end by entry of a gateway line");
    assert_eq!(lines::end_by_entry(&mut c.s, &c.r, 2, 25_000_010).unwrap(), s(&x["result"]));
    assert_eq!(c.line(2).end_block, n(&x["endBlock"]));
    assert_eq!(u64::from(lines::deliver(&c.s).unwrap().unwrap().ending), n(&x["ending"]));
    // Changed code on the register, after an entry with a deadline.
    typed::put(&mut w.s, &keys::outbox_register(1), &typed::OutboxRegister { last_deadline: 1_796_600_000 }).unwrap();
    w.commit(&[], None, None).unwrap();
    let hn = w.head().number;
    let mut h = typed::get::<EthHeader, _>(&w.s, &keys::eth_header(hn)).unwrap();
    h.added_ms = w.now;
    typed::put(&mut w.s, &keys::eth_header(hn), &h).unwrap();
    w.now += 30_000;
    let x = step("proof of changed code on the register");
    assert_eq!(w.prove(1, REGISTER, hn, &keccak256(b"changed")).unwrap(), s(&x["result"]));
    check_line("changed", &w.line(1), &x["line"]);
    let x = step("a head past endTime sets endBlock and drains");
    w.commit(&[], None, Some(1_796_600_000 + 86_400 + 10)).unwrap();
    check_line("drained by time", &w.line(1), &x["line"]);
    let d = lines::eth_delivered_line(&w.s, 1).unwrap().unwrap();
    let want = x["delivered"].as_array().unwrap();
    assert_eq!([d.number, d.timestamp, u64::from(d.complete)], [n(&want[0]), n(&want[1]), n(&want[2])]);
    let x = step("a proof on a DRAINED line");
    assert_eq!(w.prove(1, REGISTER, w.head().number, &keccak256(b"x")), Err(want_refused(&x["refused"])));
}

/// rv15Delivery's head on the live world: the next head's number and its
/// six logs, five events of their lines and one log of an event no line
/// role has.
fn delivery_logs(w: &World) -> (u64, Vec<Log>) {
    let nxt = w.top();
    let base = nxt - 31;
    let dep = topic(EventKind::Deposited);
    let ls = topic(EventKind::LimitSet);
    let deposit = |rcp: u8| {
        [u256(10u128.pow(16)), u256(2), w32(&addr(rcp)), u256(u128::from(base + 50_400)), w32(&addr(ALICE))].concat()
    };
    let logs = vec![
        log(ESCROW, base + 1, 0, vec![dep, word(1)], deposit(ALICE)),
        log(GATEWAY, base + 2, 3, vec![ls, word(3)], u256(10u128.pow(24))),
        log(ESCROW, base + 3, 1, vec![dep, word(2)], deposit(BOB)),
        log(ESCROW, base + 3, 7, vec![keccak256(b"Other(uint256)"), word(1)], u256(1)),
        log(ESCROW, base + 5, 0, vec![ls, word(5)], u256(10u128.pow(15))),
        log(ESCROW, base + 9, 2, vec![topic(EventKind::DepositRefunded), word(2)], vec![]),
    ];
    (nxt, logs)
}

#[test]
fn rv15_delivery() {
    let v = vectors();
    let steps = v["rv15Delivery"].as_array().unwrap();
    let step = |name: &str| steps.iter().find(|x| s(&x["step"]) == name).unwrap_or_else(|| panic!("{name}"));
    let mut w = live_world();
    let n0 = w.head().number;
    let (nxt, logs) = delivery_logs(&w);
    let evs = w.events_of(nxt, &logs);
    let root = el::root_of(&evs);
    let x = step("the head's events");
    assert_eq!(root, b32(&x["eventsRoot"]));
    assert_eq!(evs.len(), x["events"].as_array().unwrap().len());
    let ts = w.head().timestamp + 384;
    w.commit_head(&head_of(nxt, ts), &root).unwrap();
    check_deliver("committed", &w, &step("committed")["deliver"]);
    let copy = copy_of;
    let mut c = copy(&w);
    let x = step("a head while events wait");
    assert_eq!(c.commit_head(&head_of(nxt + 32, 1), &no_events()), Err(want_refused(&x["refused"])));
    // The first item at 600 bytes, and each refusal of a mutated copy.
    let it1 = el::item_for(nxt, &evs, 0, 600).unwrap();
    let muts: [(&str, Mutation); 6] = [
        ("check 1, detail 1", Box::new(|x| x.number -= 1)),
        ("check 1, detail 3", Box::new(|x| x.first = 1)),
        ("check 2: block", Box::new(move |x| x.events[0].block_number = n0)),
        ("check 2: role test", Box::new(|x| x.events[0].topics = vec![[0; 32], word(1)])),
        ("check 2: data", Box::new(|x| x.events[0].data_length = 12)),
        ("check 3: link", Box::new(|x| x.rest = [0; 32])),
    ];
    for (name, m) in muts {
        let mut bad = it1.clone();
        m(&mut bad);
        assert_eq!(copy(&w).apply(&bad).err(), Some(want_refused(&step(name)["refused"])), "{name}");
    }
    w.apply(&it1).unwrap();
    let x = step("first item");
    assert_eq!(it1.len() as u64, n(&x["itemBytes"]));
    check_input_snap("first item", &w, &x["state"]);
    check_state("first item", &w, &x["state"]);
    let d = lines::deliver(&w.s).unwrap().unwrap();
    let it2 = el::item_for(nxt, &evs, d.delivered, 2_048).unwrap();
    w.apply(&it2).unwrap();
    check_input_snap("second item", &w, &step("second item completes the head")["state"]);
    check_state("second item", &w, &step("second item completes the head")["state"]);
    let x = step("an item with nothing pending");
    assert_eq!(copy(&w).apply(&it2).err(), Some(want_refused(&x["refused"])));
    assert_eq!(chain_exec::bridge::equations(&w.s).unwrap(), Vec::<(u16, &str)>::new());
}

/// rv15Delivery's decode steps (P61 1.24, "The item": the lists' bounds
/// are decode bounds, minimums and maxima, each judged when its count is
/// read): each item's bytes, its kind first, through SYSTEM's decode under
/// the listed contracts' rule set, refused 0x0109 FIELD_BOUND with detail
/// 0 whatever bytes follow the count.
#[test]
fn rv15_delivery_decode_refusals() {
    let v = vectors();
    let w = World::new();
    assert!(w.r.eth_lines());
    let bound = (u64::from(chain_tx::codes::FIELD_BOUND), 0);
    let steps = v["rv15Delivery"].as_array().unwrap();
    let decode: Vec<&Value> = steps.iter().filter(|x| s(&x["step"]).starts_with("decode:")).collect();
    assert_eq!(decode.len(), 12);
    for x in decode {
        let name = s(&x["step"]);
        let bytes = unhex(s(&x["bytes"])).unwrap();
        assert_eq!(want_refused(&x["refused"]), bound, "{name}");
        let got = chain_exec::daily::SystemItem::decode(&bytes, &w.r).map(|_| ()).map_err(refused);
        assert_eq!(got, Err(bound), "{name}");
    }
}

/// rv15Delivery's proposer's cut (P61 1.24, "The item": a proposer with
/// room for no event carries no item): the item's 50 bytes and the head's
/// first event's, less one, give no item; one byte more, an item of that
/// one event.
#[test]
fn rv15_delivery_proposers_cut() {
    let v = vectors();
    let x = steps_of(&v, "rv15Delivery")("the proposer's cut: room for no event");
    let w = live_world();
    let (nxt, logs) = delivery_logs(&w);
    let evs = w.events_of(nxt, &logs);
    let room = usize::try_from(n(&x["room"])).unwrap();
    assert_eq!(room, el::ITEM_FRAME + evs[0].0.len() - 1);
    assert!(x["item"].is_null());
    assert_eq!(el::item_for(nxt, &evs, 0, room), None);
    let next = el::item_for(nxt, &evs, 0, usize::try_from(n(&x["next"]["room"])).unwrap()).unwrap();
    assert_eq!((next.first, next.events.len() as u64), (0, n(&x["next"]["events"])));
    assert_eq!(next.events[0], evs[0].0);
}

/// Every step of rv15Delivery is read here: `rv15_delivery` reads its
/// steps by name, `rv15_delivery_decode_refusals` the twelve "decode:"
/// steps and `rv15_delivery_proposers_cut` the cut. A step a later copy of
/// the vectors adds fails this test until a test reads it.
#[test]
fn every_rv15_delivery_step_is_read() {
    let v = vectors();
    let read = [
        "the head's events",
        "committed",
        "a head while events wait",
        "check 1, detail 1",
        "check 1, detail 3",
        "check 2: block",
        "check 2: role test",
        "check 2: data",
        "check 3: link",
        "the proposer's cut: room for no event",
        "first item",
        "second item completes the head",
        "an item with nothing pending",
    ];
    let names: Vec<&str> = v["rv15Delivery"].as_array().unwrap().iter().map(|x| s(&x["step"])).collect();
    let unread: Vec<&str> = names.iter().copied().filter(|x| !x.starts_with("decode:") && !read.contains(x)).collect();
    assert!(unread.is_empty(), "{unread:?}");
    assert!(read.iter().all(|x| names.contains(x)));
    assert_eq!(names.len(), read.len() + 12);
}

/// rv15Delivery's head replayed from its stored items (P61 1.24, "The
/// item"): the items the proposer's cut makes, 600 bytes and then 2,048,
/// kept as SYSTEM bytes, decode under the listed contracts' rule set to
/// the same items, and applied in order to the state before the first
/// they give the same state roots and `ethInputRoot`. No item a proposer
/// of ours makes is one the decode's minimums refuse.
#[test]
fn a_head_with_events_replays_from_its_stored_items() {
    use chain_exec::daily::SystemItem;
    let mut w = live_world();
    let (nxt, logs) = delivery_logs(&w);
    let evs = w.events_of(nxt, &logs);
    let ts = w.head().timestamp + 384;
    w.commit_head(&head_of(nxt, ts), &el::root_of(&evs)).unwrap();
    let mut again = copy_of(&w);
    let it1 = el::item_for(nxt, &evs, 0, 600).unwrap();
    w.apply(&it1).unwrap();
    let d = lines::deliver(&w.s).unwrap().unwrap();
    let it2 = el::item_for(nxt, &evs, d.delivered, 2_048).unwrap();
    w.apply(&it2).unwrap();
    for it in [it1, it2] {
        let bytes = it.system_item();
        let got = match SystemItem::decode(&bytes, &again.r).unwrap() {
            SystemItem::EthEvents(x) => x,
            other => panic!("{other:?}"),
        };
        assert_eq!(got, it);
        assert_eq!(got.system_item(), bytes);
        again.apply(&got).unwrap();
    }
    assert_eq!(again.s.roots(), w.s.roots());
    assert_eq!(again.input_root(), w.input_root());
}

#[test]
fn outbox_append() {
    use chain_exec::outbox::{append, Append};
    use chain_tx::outbox::EntryFields;
    let v = big_vectors();
    let step = steps_of(&v, "outboxAppend");
    let w = live_world();
    let entry = |line: u16, expires: u64| Append {
        fields: EntryFields {
            issuer_kind: 3,
            issuer: chain_tx::bridge::line_id(1),
            policy_hash: chain_tx::bridge::policy_hash(),
            line: addr(GATEWAY),
            seq: 0,
            kind: 3,
            data_hash: keccak256(b"d"),
            not_before: 1_796_000_000,
            notice_sec: 0,
            expires_at: expires,
            origin: keccak256(b"tx"),
        },
        register_line: line,
        hook_ref: word(1),
    };
    let mut c = copy_of(&w);
    typed::put(&mut c.s, &keys::outbox_state(), &typed::OutboxState { count: chain_tx::outbox::LIST_MAX }).unwrap();
    let r = append(&mut c.s, &c.r, &entry(1, 1), c.now).map_err(fail);
    assert_eq!(r.err(), Some(want_refused(&step("check 1")["refused"])));
    let mut c = copy_of(&w);
    let r = append(&mut c.s, &c.r, &entry(2, 1), c.now).map_err(fail);
    assert_eq!(r.err(), Some(want_refused(&step("check 2")["refused"])));
    let mut c = copy_of(&w);
    let (index, id) = append(&mut c.s, &c.r, &entry(1, 1_796_604_800), c.now).map_err(fail).unwrap();
    let x = step("written");
    assert_eq!((index, id), (n(&x["index"]), b32(&x["entryId"])));
    check_state("written", &c, &x["state"]);
    assert_eq!(chain_exec::outbox::last_deadline(&c.s, 1).unwrap(), 1_796_604_800);
    let q = c.queued();
    assert_eq!(q.len(), 1);
    assert_eq!((q[0].due_time, q[0].data.clone()), (1_796_604_800 * 1_000 + 3_600_000, vec![1, 1]));
}

#[test]
fn outbox_end() {
    use chain_exec::outbox::{on_consumed, run_end, settle};
    let v = big_vectors();
    let step = steps_of(&v, "outboxEnd");
    let mut w = live_world();
    let (_, index) = w.transfer(false, ALICE, 1, 5 * E18, BOB, b"lock tx").unwrap();
    let e = typed::get::<typed::OutboxEntry, _>(&w.s, &keys::outbox_entry(index)).unwrap();
    let at = w.top() - 3;
    let consumed = |line: u8, idx: u128, id: &B32| EthEvent {
        line: 1,
        block_number: at,
        log_index: 0,
        topics: vec![topic(EventKind::Consumed)],
        data_length: 128,
        data: [w32(&addr(line)), u256(idx), id.to_vec(), w32(&addr(0xEE))].concat(),
    };
    for (name, ev) in [
        ("on_consumed: another index", consumed(GATEWAY, 7, &e.entry_id)),
        ("on_consumed: another entryId", consumed(GATEWAY, 0, &[0; 32])),
        ("on_consumed: another line", consumed(ESCROW, 0, &e.entry_id)),
    ] {
        let mut c = copy_of(&w);
        assert_eq!(on_consumed(&mut c.s, 1, &ev, 10).unwrap(), s(&step(name)["result"]), "{name}");
    }
    let mut c = copy_of(&w);
    let ok = consumed(GATEWAY, 0, &e.entry_id);
    assert_eq!(on_consumed(&mut c.s, 1, &ok, 10).unwrap(), s(&step("on_consumed: executed")["result"]));
    check_state("on_consumed: executed", &c, &step("on_consumed: executed")["state"]);
    assert_eq!(on_consumed(&mut c.s, 1, &ok, 10).unwrap(), s(&step("repeat")["result"]));
    assert_eq!(chain_exec::bridge::equations(&c.s).unwrap(), Vec::<(u16, &str)>::new());
    // The automatic end.
    let item = w.queued().pop().unwrap();
    let mut c = copy_of(&w);
    let r = run_end(&mut c.s, &item, c.now, 10).unwrap();
    assert_eq!(r, s(&step("CHECK before the delivered point passes")["result"]));
    let mut c = copy_of(&w);
    let three = chain_state::queue::Item { data: vec![1, 3], ..item.clone() };
    let x = step("CHECK with tries left");
    assert_eq!(run_end(&mut c.s, &three, c.now, 10).unwrap(), s(&x["result"]));
    let q = c.queued().into_iter().find(|it| *it != item).unwrap();
    assert_eq!((q.due_time, hex_of(&q.data)), (n(&x["queued"]["dueTime"]), s(&x["queued"]["data"]).to_string()));
    let mut c = copy_of(&w);
    let (r, case) = settle(&mut c.s, index, 10).unwrap();
    let want = &step("settle before the deadline is delivered")["result"];
    assert_eq!((u64::from(r), case), (n(&want[0]), s(&want[1])));
    w.commit_until(e.expires_at);
    let x = step("CHECK after the deadline");
    assert_eq!(run_end(&mut w.s, &item, w.now, 10).unwrap(), s(&x["result"]));
    let end = w.queued().into_iter().find(|it| it.data.first() == Some(&2)).unwrap();
    assert_eq!((end.due_time, hex_of(&end.data)), (n(&x["queued"]["dueTime"]), s(&x["queued"]["data"]).to_string()));
    assert_eq!(run_end(&mut w.s, &end, w.now, 10).unwrap(), s(&step("END runs the settle")["result"]));
    check_state("END runs the settle", &w, &step("END runs the settle")["state"]);
    assert_eq!(run_end(&mut w.s, &item, w.now, 10).unwrap(), s(&step("CHECK again: absent")["result"]));
    assert_eq!(chain_exec::bridge::equations(&w.s).unwrap(), Vec::<(u16, &str)>::new());
    // A held register.
    let mut w2 = live_world();
    let (_, index) = w2.transfer(false, ALICE, 1, E18, BOB, b"t2").unwrap();
    let mut l = w2.line(1);
    l.code_changed = 1;
    w2.put_line(1, &l);
    let x = step("S3: a marked register");
    let (r, case) = settle(&mut w2.s, index, 10).unwrap();
    assert_eq!((u64::from(r), case), (n(&x["settle"][0]), s(&x["settle"][1])));
    let item = w2.queued().pop().unwrap();
    assert_eq!(run_end(&mut w2.s, &item, w2.now, 10).unwrap(), s(&x["check"]));
}

#[test]
fn bridge_lines() {
    use chain_tx::bridge::{self as cb, BridgeContractsKey, BridgeLineKey};
    let v = big_vectors();
    let step = steps_of(&v, "bridgeLines");
    let mut w = live_world();
    let x = step("two lines made");
    assert_eq!([cb::line_id(1), cb::line_id(2)], [b32(&x["lineIds"][0]), b32(&x["lineIds"][1])]);
    check_state("two lines made", &w, &x["state"]);
    assert_eq!(cb::asset_of(&cb::line_id(2)), b32(&x["wethAsset"]));
    let usdc = 0x66;
    w.list(4, &param(usdc, EthLineRole::ASSET_ESCROW));
    let hn = w.head().number;
    let mut h = typed::get::<EthHeader, _>(&w.s, &keys::eth_header(hn)).unwrap();
    h.added_ms = w.now;
    typed::put(&mut w.s, &keys::eth_header(hn), &h).unwrap();
    w.prove(4, usdc, hn, &code(&addr(usdc))).unwrap();
    let base = BridgeLineKey {
        kind: cb::kind::ESCROWED,
        status: cb::status::ACTIVE,
        decimals: 6,
        remote_token: addr(0x99),
        symbol_length: 5,
        symbol: *b"wUSDC\0\0\0\0\0\0",
        cap: 10u128.pow(12),
        min_amount: 10u128.pow(6),
    };
    let one = |c1: u8| BridgeContractsKey { c: [addr(c1), [0; 20], [0; 20]] };
    let try_line = |w: &World, i: u16, key: BridgeLineKey, cs: BridgeContractsKey| {
        let mut c = copy_of(w);
        c.r.bridge_line_keys[usize::from(i - 1)] = key;
        c.r.bridge_contracts_keys[usize::from(i - 1)] = cs;
        let rule = chain_exec::bridge::make_line(&mut c.s, &c.r, i, 10).unwrap();
        (rule, c)
    };
    for (name, i, key, cs) in [
        ("rule 1: not the next line", 4, base, one(usdc)),
        ("rule 2: a second contract", 3, base, BridgeContractsKey { c: [addr(usdc), addr(0x71), [0; 20]] }),
        ("rule 3: a contract another line has", 3, base, one(ESCROW)),
        (
            "rule 4: minimum above a thousandth of the cap",
            3,
            BridgeLineKey { min_amount: 10u128.pow(10), ..base },
            one(usdc),
        ),
        ("rule 6: an upper-case symbol", 3, BridgeLineKey { symbol: *b"WUSDC\0\0\0\0\0\0", ..base }, one(usdc)),
        ("rule 6: the same token as another line", 3, BridgeLineKey { remote_token: [0; 20], ..base }, one(usdc)),
    ] {
        let (rule, c) = try_line(&w, i, key, cs);
        let x = step(name);
        assert_eq!(rule.map(u64::from), Some(n(&x["failedRule"])), "{name}");
        assert_eq!(u64::from(chain_exec::bridge::bridge_state(&c.s).unwrap().faults), n(&x["faults"]), "{name}");
    }
    let (rule, c) = try_line(&w, 3, base, one(usdc));
    let x = step("a USDC line made");
    assert_eq!(rule.map(u64::from), Some(n(&x["failedRule"])));
    let a = typed::get::<typed::Asset, _>(&c.s, &keys::asset(&cb::asset_of(&cb::line_id(3)))).unwrap();
    let want = &x["asset"];
    assert_eq!((u64::from(a.kind), u64::from(a.decimals)), (n(&want["kind"]), n(&want["decimals"])));
    assert_eq!((a.cap, a.issued, a.burned), (big(&want["cap"]), big(&want["issued"]), big(&want["burned"])));
    assert_eq!((a.controller, a.symbol.as_str()), (b32(&want["controller"]), s(&want["symbol"])));
    // Rule 7: no live register.
    let mut c = copy_of(&w);
    c.r.outbox_value_register = 0;
    let l3 = EthLine { account: addr(0x72), ..c.line(3) };
    c.put_line(4, &l3);
    let (rule, _) = try_line(&c, 3, base, one(0x72));
    assert_eq!(rule.map(u64::from), Some(n(&step("rule 7: no live register")["failedRule"])));
    // Rule 5: a second line for the currency.
    let mut c = copy_of(&w);
    let l2 = EthLine { account: addr(0x73), ..c.line(2) };
    c.put_line(4, &l2);
    let lk = BridgeLineKey {
        kind: cb::kind::LOCKED,
        status: cb::status::ACTIVE,
        decimals: 18,
        remote_token: addr(0x78),
        symbol_length: 0,
        symbol: [0; 11],
        cap: 10u128.pow(24),
        min_amount: E18,
    };
    let (rule, _) = try_line(&c, 3, lk, one(0x73));
    assert_eq!(rule.map(u64::from), Some(n(&step("rule 5: a second line for the currency")["failedRule"])));
}

#[test]
fn bridge_lock_and_burn() {
    let v = big_vectors();
    let step = steps_of(&v, "bridgeLockBurn");
    let mut w = live_world();
    let l1 = chain_tx::bridge::line_id(1);
    let bob = chain_tx::hash::address_word(&addr(BOB));
    let lock = |w: &mut World, line_id: B32, amount: u128, recipient: B32| {
        w.transfer_body(false, ALICE, line_id, amount, recipient, b"lock tx")
    };
    let want = |name: &str| Err(want_refused(&step(name)["refused"]));
    assert_eq!(lock(&mut copy_of(&w), [0; 32], 5 * E18, bob), want("lock step 6, field 1"));
    assert_eq!(lock(&mut copy_of(&w), l1, 0, bob), want("lock step 6, field 2"));
    assert_eq!(lock(&mut copy_of(&w), l1, 5 * E18, [0; 32]), want("lock step 6, field 3"));
    // Step 5: principal zero alone, chain-tx's admission from the rule
    // set's list (tests/bridge_admission.rs).
    assert!(w.r.principal_zero_only_ops.contains(&chain_tx::ops::code::BRIDGE_LOCK));
    let principal: Refusal = (u64::from(chain_tx::codes::PRE_IDENTITY_OP), 2);
    assert_eq!(principal, want_refused(&step("lock with a principal")["refused"]));
    assert_eq!(lock(&mut copy_of(&w), keccak256(b"x"), 5 * E18, bob), want("lock check 1"));
    assert_eq!(lock(&mut copy_of(&w), chain_tx::bridge::line_id(2), 5 * E18, bob), want("lock check 2"));
    let mut c = copy_of(&w);
    let mut l = c.bline(1);
    l.status = chain_tx::bridge::status::CHANGED;
    c.put_bline(1, &l);
    assert_eq!(lock(&mut c, l1, 5 * E18, bob), want("lock check 3"));
    let mut c = copy_of(&w);
    let mut g = c.line(2);
    g.state = el::state::ENDED;
    c.put_line(2, &g);
    assert_eq!(lock(&mut c, l1, 5 * E18, bob), want("lock check 4"));
    assert_eq!(lock(&mut copy_of(&w), l1, E18 / 10, bob), want("lock check 5"));
    let mut c = copy_of(&w);
    let alice = chain_tx::hash::address_word(&addr(ALICE));
    let have = c.balance(chain_state::keys::HolderKind::Address, &alice, &fake());
    chain_exec::money::credit(
        &mut c.s,
        chain_state::keys::HolderKind::Address,
        &alice,
        &fake(),
        3 * 10u128.pow(24) - have,
    )
    .unwrap();
    assert_eq!(lock(&mut c, l1, 2 * 10u128.pow(24), bob), want("lock check 6"));
    assert_eq!(lock(&mut copy_of(&w), l1, 101 * E18, bob), want("lock check 7"));
    let mut c = copy_of(&w);
    let mut reg = c.line(1);
    reg.state = el::state::ENDED;
    c.put_line(1, &reg);
    assert_eq!(lock(&mut c, l1, 5 * E18, bob), want("lock check 8"));
    let (nn, index) = lock(&mut w, l1, 5 * E18, bob).unwrap();
    let x = &step("lock")["result"];
    let e = typed::get::<typed::OutboxEntry, _>(&w.s, &keys::outbox_entry(index)).unwrap();
    assert_eq!((nn, index), (n(&x["n"]), n(&x["index"])));
    assert_eq!((e.entry_id, e.data_hash), (b32(&x["entryId"]), b32(&x["dataHash"])));
    check_state("lock", &w, &step("lock")["state"]);
    assert_eq!(chain_exec::bridge::equations(&w.s).unwrap(), Vec::<(u16, &str)>::new());
    // A deposit to have wETH to burn.
    let nxt = w.top();
    let data =
        [u256(2 * E18 / 10), u256(2), w32(&addr(ALICE)), u256(u128::from(nxt + 50_000)), w32(&addr(ALICE))].concat();
    let dep = vec![log(ESCROW, nxt - 5, 0, vec![topic(EventKind::Deposited), word(1)], data)];
    w.deliver_logs(&dep);
    let l2 = chain_tx::bridge::line_id(2);
    let burn =
        |w: &mut World, line_id: B32, amount: u128| w.transfer_body(true, ALICE, line_id, amount, bob, b"burn tx");
    assert_eq!(burn(&mut copy_of(&w), l1, E18 / 10), want("burn check 2"));
    let mut c = copy_of(&w);
    let mut l = c.bline(2);
    l.status = chain_tx::bridge::status::CHANGED;
    c.put_bline(2, &l);
    assert_eq!(burn(&mut c, l2, E18 / 10), want("burn check 3"));
    assert_eq!(burn(&mut copy_of(&w), l2, 10), want("burn check 4"));
    assert_eq!(burn(&mut copy_of(&w), l2, 3 * E18 / 10), want("burn check 5"));
    let (nn, index) = burn(&mut w, l2, E18 / 10).unwrap();
    let x = &step("burn")["result"];
    let e = typed::get::<typed::OutboxEntry, _>(&w.s, &keys::outbox_entry(index)).unwrap();
    assert_eq!((nn, index), (n(&x["n"]), n(&x["index"])));
    assert_eq!((e.entry_id, e.data_hash), (b32(&x["entryId"]), b32(&x["dataHash"])));
    check_state("burn", &w, &step("burn")["state"]);
    assert_eq!(chain_exec::bridge::equations(&w.s).unwrap(), Vec::<(u16, &str)>::new());
}

#[test]
fn bridge_hook_and_refund() {
    use chain_exec::bridge::on_outbox_end;
    use chain_state::keys::HolderKind;
    let v = big_vectors();
    let hook = steps_of(&v, "bridgeHook");
    let mut w = live_world();
    let (n1, i1) = w.transfer(false, ALICE, 1, 5 * E18, BOB, b"a").unwrap();
    let (n2, i2) = w.transfer(false, ALICE, 1, 7 * E18, BOB, b"b").unwrap();
    let r = on_outbox_end(&mut w.s, 3, &word(u128::from(n1)), i1, 1, 10).unwrap();
    assert_eq!(r, s(&hook("EXECUTED, LOCKED")["result"]));
    let x = hook("a wrong index");
    assert_eq!(on_outbox_end(&mut w.s, 3, &word(u128::from(n2)), 99, 2, 10).unwrap(), s(&x["result"]));
    assert_eq!(u64::from(chain_exec::bridge::bridge_state(&w.s).unwrap().faults), n(&x["faults"]));
    // An over-burn eats the lock; the expiry pays what is left.
    let l1 = chain_tx::bridge::line_id(1);
    let mut ln = w.bline(1);
    let lock = w.balance(HolderKind::BridgeLock, &l1, &ln.asset_id);
    let take = lock - 2 * E18;
    chain_exec::money::debit(&mut w.s, HolderKind::BridgeLock, &l1, &ln.asset_id, take).unwrap();
    ln.in_ += take;
    w.put_bline(1, &ln);
    let x = hook("EXPIRED on a short lock");
    assert_eq!(on_outbox_end(&mut w.s, 3, &word(u128::from(n2)), i2, 2, 10).unwrap(), s(&x["result"]));
    let alice = chain_tx::hash::address_word(&addr(ALICE));
    assert_eq!(w.balance(HolderKind::Address, &alice, &fake()), big(&x["alice"]));
    let mut ln = w.bline(1);
    ln.status = chain_tx::bridge::status::RETIRED;
    w.put_bline(1, &ln);
    let t = typed::BridgeTransfer {
        line_id: l1,
        holder_kind: 2,
        holder: alice,
        amount: 1,
        outbox_index: 5,
        expires_at_sec: 0,
    };
    typed::put(&mut w.s, &keys::bridge_transfer(3), &t).unwrap();
    assert_eq!(on_outbox_end(&mut w.s, 3, &word(3), 5, 2, 10).unwrap(), s(&hook("a RETIRED line")["result"]));
    // The refund.
    let refund = steps_of(&v, "bridgeRefund");
    let want = |name: &str| Err(want_refused(&refund(name)["refused"]));
    let mut w = live_world();
    let (nn, _) = w.transfer(false, ALICE, 1, 5 * E18, BOB, b"a").unwrap();
    assert_eq!(w.refund(0), want("field 1"));
    assert_eq!(w.refund(9), want("check 1"));
    assert_eq!(copy_of(&w).refund(nn), want("check 2 before the deadline"));
    let exp = typed::get::<typed::BridgeTransfer, _>(&w.s, &keys::bridge_transfer(nn)).unwrap().expires_at_sec;
    w.commit_until(exp);
    assert_eq!(w.refund(nn), Ok(()), "{}", s(&refund("refunded")["result"]));
    check_state("refunded", &w, &refund("refunded")["state"]);
    assert_eq!(w.refund(nn), want("a second refund"));
    assert_eq!(chain_exec::bridge::equations(&w.s).unwrap(), Vec::<(u16, &str)>::new());
}

#[test]
fn bridge_escrow_and_events() {
    use chain_state::keys::HolderKind;
    let v = big_vectors();
    let mut w = live_world();
    let l2 = chain_tx::bridge::line_id(2);
    let dep = |seq: u128, amount: u128, blk: u64| {
        let data =
            [u256(amount), u256(2), w32(&addr(ALICE)), u256(u128::from(blk + 50_400)), w32(&addr(ALICE))].concat();
        log(ESCROW, blk, 0, vec![topic(EventKind::Deposited), word(seq)], data)
    };
    let mut results = Vec::new();
    let nxt = w.top();
    results.extend(w.deliver_logs(&[dep(1, 0, nxt - 30), dep(2, 3 * E18 / 10, nxt - 29)]));
    let mut reg = w.line(1);
    reg.state = el::state::ENDED;
    w.put_line(1, &reg);
    let nxt = w.top();
    results.extend(w.deliver_logs(&[dep(3, E18 / 100, nxt - 30)]));
    reg.state = el::state::LIVE;
    w.put_line(1, &reg);
    let mut l = w.bline(2);
    l.status = chain_tx::bridge::status::CHANGED;
    w.put_bline(2, &l);
    let nxt = w.top();
    results.extend(w.deliver_logs(&[dep(4, E18 / 100, nxt - 30)]));
    let mut l = w.bline(2);
    l.status = chain_tx::bridge::status::ACTIVE;
    w.put_bline(2, &l);
    let x = &v["bridgeEscrow"][0];
    let want: Vec<&str> = x["results"].as_array().unwrap().iter().map(|r| s(&r["result"])).collect();
    assert_eq!(results.iter().map(|(_, r)| *r).collect::<Vec<_>>(), want);
    check_state("deposits", &w, &x["state"]);
    assert_eq!(chain_exec::bridge::equations(&w.s).unwrap(), Vec::<(u16, &str)>::new());
    let (_, i1) = w.transfer(true, ALICE, 2, E18 / 10, BOB, b"w1").unwrap();
    let (n2, _) = w.transfer(true, ALICE, 2, E18 / 10, BOB, b"w2").unwrap();
    let e1 = typed::get::<typed::OutboxEntry, _>(&w.s, &keys::outbox_entry(i1)).unwrap();
    let ev = EthEvent {
        line: 1,
        block_number: w.top() - 3,
        log_index: 0,
        topics: vec![topic(EventKind::Consumed)],
        data_length: 128,
        data: [w32(&addr(ESCROW)), u256(u128::from(i1)), e1.entry_id.to_vec(), w32(&addr(0xEE))].concat(),
    };
    let r = chain_exec::outbox::on_consumed(&mut w.s, 1, &ev, 10).unwrap();
    let x = &v["bridgeEscrow"][1];
    assert_eq!(r, s(&x["result"]));
    let weth = chain_tx::bridge::asset_of(&l2);
    assert_eq!(family_map(&w, keys::family::BRIDGE_LINE, false)[hex_of(&l2)], x["line"], "a withdrawal executed: line");
    assert_eq!(family_map(&w, keys::family::ASSET, false)[hex_of(&weth)], x["asset"], "a withdrawal executed: asset");
    assert_eq!(chain_exec::bridge::equations(&w.s).unwrap(), Vec::<(u16, &str)>::new());
    let exp = typed::get::<typed::BridgeTransfer, _>(&w.s, &keys::bridge_transfer(n2)).unwrap().expires_at_sec;
    w.commit_until(exp);
    w.refund(n2).unwrap();
    let alice = chain_tx::hash::address_word(&addr(ALICE));
    assert_eq!(w.balance(HolderKind::Address, &alice, &weth), big(&v["bridgeEscrow"][2]["alice"]));
    assert_eq!(
        family_map(&w, keys::family::BRIDGE_LINE, false)[hex_of(&l2)],
        v["bridgeEscrow"][2]["line"],
        "a withdrawal expired: line"
    );
    assert_eq!(chain_exec::bridge::equations(&w.s).unwrap(), Vec::<(u16, &str)>::new());

    // A head of burns, deposits and reports.
    let x = &v["bridgeEvents"][0];
    let mut w = live_world();
    w.transfer(false, ALICE, 1, 50 * E18, BOB, b"t").unwrap();
    let nxt = w.top();
    let burned = |seq: u128, cls: u128, amt: u128, rk: u128, rcp: Vec<u8>, sender: u8, blk: u64| {
        let data = [u256(cls), u256(amt), u256(rk), rcp, w32(&addr(sender))].concat();
        log(GATEWAY, blk, 0, vec![topic(EventKind::Burned), word(seq)], data)
    };
    let deposit = |seq: u128, amt: u128, rk: u128, rcp: Vec<u8>, deadline: u64, blk: u64| {
        let data = [u256(amt), u256(rk), rcp, u256(u128::from(deadline)), w32(&addr(ALICE))].concat();
        log(ESCROW, blk, 1, vec![topic(EventKind::Deposited), word(seq)], data)
    };
    let ls = topic(EventKind::LimitSet);
    let logs = vec![
        burned(1, 2, 3 * E18, 2, w32(&addr(BOB)), BOB, nxt - 30),
        burned(3, 3, E18, 0, vec![0; 32], BOB, nxt - 29),
        burned(4, 2, E18, 2, w32(&addr(ALICE)), BOB, nxt - 28),
        burned(5, 9, E18, 2, w32(&addr(BOB)), BOB, nxt - 27),
        burned(6, 2, 100 * E18, 2, w32(&addr(BOB)), BOB, nxt - 26),
        deposit(1, E18 / 100, 2, w32(&addr(ALICE)), nxt + 50_000, nxt - 20),
        deposit(2, E18 / 100, 1, keccak256(b"identity").to_vec(), nxt + 50_000, nxt - 19),
        deposit(3, E18 / 100, 2, w32(&addr(ALICE)), nxt - 25, nxt - 18),
        deposit(5, E18 / 100, 2, w32(&addr(ALICE)), nxt + 50_000, nxt - 17),
        log(ESCROW, nxt - 10, 0, vec![topic(EventKind::DepositRefunded), word(2)], vec![]),
        log(GATEWAY, nxt - 9, 0, vec![ls, word(3)], u256(10u128.pow(23))),
        log(GATEWAY, nxt - 9, 1, vec![ls, word(5)], u256(10u128.pow(19))),
    ];
    let got = w.deliver_logs(&logs);
    let want: Vec<(u64, &str)> =
        x["results"].as_array().unwrap().iter().map(|r| (n(&r["line"]), s(&r["result"]))).collect();
    assert_eq!(got.iter().map(|(l, r)| (u64::from(*l), *r)).collect::<Vec<_>>(), want);
    check_state("a head of burns, deposits and reports", &w, &x["state"]);
    assert_eq!(chain_exec::bridge::equations(&w.s).unwrap(), Vec::<(u16, &str)>::new());
}

/// A deposit that two reasons fit, the register not live and the line
/// CHANGED, is skipped for the first in the section's order: reason 4,
/// not 5 (P61 1.26, the draft rules lines 12745 and 12754-12755 in
/// draft B). bridgeEscrow's deposits have each reason alone.
#[test]
fn a_deposit_two_reasons_fit_takes_the_first() {
    let mut w = live_world();
    let mut reg = w.line(1);
    reg.state = el::state::ENDED;
    w.put_line(1, &reg);
    let mut l = w.bline(2);
    l.status = chain_tx::bridge::status::CHANGED;
    w.put_bline(2, &l);
    let blk = w.top() - 30;
    let deadline = u128::from(blk + 50_400);
    let data = [u256(E18 / 100), u256(2), w32(&addr(ALICE)), u256(deadline), w32(&addr(ALICE))].concat();
    let got = w.deliver_logs(&[log(ESCROW, blk, 0, vec![topic(EventKind::Deposited), word(1)], data)]);
    assert_eq!(got.iter().map(|(_, r)| *r).collect::<Vec<_>>(), ["skipped 4"]);
    let k = keys::bridge_skip(&chain_tx::bridge::line_id(2), 0, 1);
    assert_eq!(typed::get::<typed::BridgeSkip, _>(&w.s, &k).unwrap().reason, chain_tx::bridge::skip::REGISTER);
}

// ------------------------------------------------------------ round 1's groups

/// 2^64 as a word.
fn word_2_64() -> B32 {
    let mut x = [0u8; 32];
    x[23] = 1;
    x
}

/// 2^128 as a word.
fn word_2_128() -> Vec<u8> {
    let mut x = vec![0u8; 32];
    x[15] = 1;
    x
}

/// `rv15Words`: one rule for every event's words. A gateway's `Burned`
/// and an escrow's `Deposited` and `LimitSet` with a word out of its type,
/// each handled in turn on one world after a lock of 20, the line's
/// `seen`, `faults`, `short` and `skipped` after each; then a register's
/// `Consumed` with an index or a line word out of type.
#[test]
fn rv15_words() {
    use chain_exec::bridge::{on_escrow, on_gateway};
    let v = big_vectors();
    let cases = v["rv15Words"].as_array().unwrap();
    let case = |name: &str| cases.iter().find(|c| s(&c["case"]) == name).unwrap_or_else(|| panic!("{name}"));
    let mut w = live_world();
    w.transfer(false, ALICE, 1, 20 * E18, BOB, b"lw").unwrap();
    let blk = w.top() - 20;
    let high: Vec<u8> = [&[1u8][..], &[0u8; 11], &addr(ALICE)].concat();
    let good: Vec<u8> = [u256(2), u256(E18), u256(2), w32(&addr(BOB)), w32(&addr(BOB))].concat();
    let ev = |line: u16, li: u32, k: EventKind, data: Vec<u8>, t1: B32| EthEvent {
        line,
        block_number: blk,
        log_index: li,
        topics: vec![topic(k), t1],
        data_length: data.len() as u32,
        data,
    };
    let deposit =
        |rcp: Vec<u8>, deadline: Vec<u8>, sender: Vec<u8>| [u256(E18 / 100), u256(2), rcp, deadline, sender].concat();
    let dl = u256(u128::from(blk + 50_400));
    let alice = w32(&addr(ALICE));
    let (burned, deposited, limit) = (EventKind::Burned, EventKind::Deposited, EventKind::LimitSet);
    let gateway = [
        ("Burned: seq topic of 2^64", ev(2, 0, burned, good.clone(), word_2_64())),
        ("Burned: class word of 256", ev(2, 1, burned, [u256(256), good[32..].to_vec()].concat(), word(1))),
        (
            "Burned: amount word of 2^128",
            ev(2, 2, burned, [good[..32].to_vec(), word_2_128(), good[64..].to_vec()].concat(), word(2)),
        ),
        (
            "Burned: sender word with a high byte set",
            ev(2, 3, burned, [good[..128].to_vec(), high.clone()].concat(), word(3)),
        ),
        ("Burned: sender zero", ev(2, 4, burned, [good[..128].to_vec(), vec![0; 32]].concat(), word(4))),
        ("Burned: well formed", ev(2, 5, burned, good.clone(), word(5))),
    ];
    let escrow = [
        (
            "Deposited: sender word with a high byte set: reason 6",
            ev(3, 5, deposited, deposit(high.clone(), dl.clone(), high.clone()), word(1)),
        ),
        (
            "Deposited: deadline word of 2^64: reason 6",
            ev(3, 6, deposited, deposit(alice.clone(), word_2_64().to_vec(), alice.clone()), word(2)),
        ),
        (
            "Deposited: sender zero: reason 6",
            ev(3, 7, deposited, deposit(vec![0; 32], dl.clone(), vec![0; 32]), word(3)),
        ),
        (
            "Deposited: seq topic of 2^64",
            ev(3, 8, deposited, deposit(alice.clone(), dl.clone(), alice.clone()), word_2_64()),
        ),
        ("LimitSet: limit topic of 256", ev(3, 9, limit, u256(10u128.pow(20)), word(256))),
        ("LimitSet: value word of 2^128", ev(3, 10, limit, word_2_128(), word(1))),
    ];
    let check = |w: &World, name: &str, got: &str, line: u16| {
        let x = case(name);
        let l = w.bline(line);
        assert_eq!(got, s(&x["result"]), "{name}");
        assert_eq!((l.seen0(), u64::from(l.faults)), (n(&x["seen"]), n(&x["faults"])), "{name}: seen, faults");
        assert_eq!((l.short, l.skipped), (big(&x["short"]), big(&x["skipped"])), "{name}: short, skipped");
    };
    for (name, e) in &gateway {
        let r = on_gateway(&mut w.s, &addr(GATEWAY), e, 10).unwrap();
        check(&w, name, r, 1);
    }
    for (name, e) in &escrow {
        let r = on_escrow(&mut w.s, &addr(ESCROW), e, 10).unwrap();
        check(&w, name, r, 2);
    }
    // A register's Consumed of the lock's entry with a word out of type.
    let e0 = typed::get::<typed::OutboxEntry, _>(&w.s, &keys::outbox_entry(0)).unwrap();
    let high_line: Vec<u8> = [&[1u8][..], &[0u8; 11], &e0.line].concat();
    let consumed = [
        (
            "Consumed: index word of 2^64",
            [w32(&e0.line), word_2_64().to_vec(), e0.entry_id.to_vec(), w32(&addr(BOB))].concat(),
        ),
        (
            "Consumed: line word with a high byte set",
            [high_line, u256(0), e0.entry_id.to_vec(), w32(&addr(BOB))].concat(),
        ),
    ];
    for (name, data) in consumed {
        let e = EthEvent {
            line: 1,
            block_number: blk,
            log_index: 11,
            topics: vec![topic(EventKind::Consumed)],
            data_length: 128,
            data,
        };
        assert_eq!(chain_exec::outbox::on_consumed(&mut w.s, 1, &e, 10).unwrap(), s(&case(name)["result"]), "{name}");
    }
    assert_eq!(chain_exec::bridge::equations(&w.s).unwrap(), Vec::<(u16, &str)>::new());
    assert_eq!(gateway.len() + escrow.len() + 2, cases.len(), "every case read");
}

/// `outboxRegister` (W10): the register puts its caller in the entry's
/// `line`, so a contract consumes only the entries that name it. The
/// register's own reverts are Ethereum's; each `Consumed` it emits is
/// handled here, the chain's result and whether the entry is still
/// pending compared, and the line after them all.
#[test]
fn outbox_register() {
    let v = big_vectors();
    let x = &v["outboxRegister"];
    let mut w = live_world();
    let (_, index) = w.transfer(false, ALICE, 1, 5 * E18, BOB, b"r").unwrap();
    let e = typed::get::<typed::OutboxEntry, _>(&w.s, &keys::outbox_entry(index)).unwrap();
    assert_eq!(e.entry_id, b32(&x["entryId"]));
    let blk = w.top() - 10;
    let mut handled = 0;
    for (i, c) in x["cases"].as_array().unwrap().iter().enumerate() {
        let Some(data) = c.get("consumed") else {
            assert!(s(&c["register"]).starts_with("reverts: "), "{}", s(&c["case"]));
            continue;
        };
        let data = unhex(s(data)).unwrap();
        let ev = EthEvent {
            line: 1,
            block_number: blk,
            log_index: i as u32,
            topics: vec![topic(EventKind::Consumed)],
            data_length: data.len() as u32,
            data,
        };
        let r = chain_exec::outbox::on_consumed(&mut w.s, 1, &ev, 10).unwrap();
        assert_eq!(r, s(&c["chain"]), "{}", s(&c["case"]));
        let pending = typed::get::<typed::OutboxEntry, _>(&w.s, &keys::outbox_entry(index))
            .is_ok_and(|p| p.entry_id == e.entry_id);
        assert_eq!(Value::from(pending), c["entryPending"], "{}", s(&c["case"]));
        handled += 1;
    }
    assert_eq!(handled, 2);
    let l1 = chain_tx::bridge::line_id(1);
    assert_eq!(family_map(&w, keys::family::BRIDGE_LINE, false)[hex_of(&l1)], x["line"], "the line");
    assert_eq!(chain_exec::bridge::equations(&w.s).unwrap(), Vec::<(u16, &str)>::new());
}

/// `rv15Boundaries`: one case for each edge the walks do not reach.
#[test]
fn rv15_boundaries() {
    use chain_exec::bridge::{make_line, min_now, on_escrow, on_gateway};
    use chain_exec::outbox::{append, last_deadline, run_end, settle, Append};
    use chain_state::keys::HolderKind;
    use chain_tx::bridge::{self as cb, BridgeContractsKey, BridgeLineKey};
    let v = big_vectors();
    let cases = v["rv15Boundaries"].as_array().unwrap();
    let mut read = 0;
    let mut case = |name: &str| {
        read += 1;
        cases.iter().find(|c| s(&c["case"]) == name).unwrap_or_else(|| panic!("{name}"))
    };
    let line_dict = |w: &World, i: u16| family_map(w, keys::family::ETH_LINE, false)[i.to_string()].clone();
    let (gid, wid) = (cb::line_id(1), cb::line_id(2));
    let deposit = |seq: u128, deadline: u64, blk: u64| {
        let data =
            [u256(E18 / 100), u256(2), w32(&addr(ALICE)), u256(u128::from(deadline)), w32(&addr(ALICE))].concat();
        log(ESCROW, blk, 0, vec![topic(EventKind::Deposited), word(seq)], data)
    };
    let ls = topic(EventKind::LimitSet);
    let spare = 0x66;

    // A code-changed escrow's deposit is carried, counted and handed to no
    // handler.
    let name = "a deposit of a code-changed escrow is counted and dropped";
    let x = case(name);
    let mut w = live_world();
    let mut l3 = w.line(3);
    l3.code_changed = 1;
    w.put_line(3, &l3);
    let nxt = w.top();
    let evs = w.commit(&[deposit(1, nxt + 50_400, nxt - 5)], None, None).unwrap();
    let it = el::item_for(w.head().number, &evs, 0, 2_048).unwrap();
    let ran = w.apply(&it).unwrap();
    let want = x["log"].as_array().unwrap();
    assert_eq!(s(&want[0]), "dropped", "{name}");
    assert_eq!(ran.handled, vec![(n(&want[1]) as u16, "to nobody")], "{name}");
    assert_eq!((evs[0].0.block_number, u64::from(evs[0].0.log_index)), (n(&want[2]), n(&want[3])), "{name}");
    let weth = typed::get::<typed::Asset, _>(&w.s, &keys::asset(&cb::asset_of(&wid))).unwrap();
    assert_eq!((w.bline(2).seen0(), weth.issued), (n(&x["seen"]), big(&x["issued"])), "{name}");

    // An entry cannot end a bridge line's contract.
    let name = "an entry's end of the gateway's line, a bridge line's contract";
    let x = case(name);
    let mut w = live_world();
    let t = w.top();
    assert_eq!(lines::end_by_entry(&mut w.s, &w.r, 2, t + 100).unwrap(), s(&x["result"]), "{name}");
    assert_eq!(u64::from(w.line(2).state), n(&x["state"]), "{name}");

    // Two events at one position, and a dataLength other than the data's
    // below maxData.
    let mut w = live_world();
    let nxt = w.top();
    let logs = [
        log(ESCROW, nxt - 5, 0, vec![ls, word(5)], u256(10u128.pow(15))),
        log(ESCROW, nxt - 4, 0, vec![ls, word(5)], u256(10u128.pow(15))),
    ];
    let evs = w.commit(&logs, None, None).unwrap();
    let it = el::item_for(w.head().number, &evs, 0, 2_048).unwrap();
    let name = "two events at one position";
    let x = case(name);
    let mut dup = it.clone();
    dup.events[1].block_number = dup.events[0].block_number;
    assert_eq!(copy_of(&w).apply(&dup).err(), Some(want_refused(&x["refused"])), "{name}");
    let name = "data shorter than maxData with another dataLength";
    let x = case(name);
    let mut short = it.clone();
    short.events[0].data_length = 64;
    assert_eq!(copy_of(&w).apply(&short).err(), Some(want_refused(&x["refused"])), "{name}");

    // An end by entry above the next head: block endBlock - 1 is read,
    // endBlock is not, and the drain is stamped with the head below.
    let name = "an end by entry above the next head: the block endBlock - 1 is read, endBlock is not, and the stamp is the head below";
    let x = case(name);
    let mut w = live_world();
    w.list(4, &param(spare, EthLineRole::ASSET_ESCROW));
    let hn = w.head().number;
    let mut h = typed::get::<EthHeader, _>(&w.s, &keys::eth_header(hn)).unwrap();
    h.added_ms = w.now;
    typed::put(&mut w.s, &keys::eth_header(hn), &h).unwrap();
    w.prove(4, spare, hn, &code(&addr(spare))).unwrap();
    w.commit(&[], None, None).unwrap();
    let t = w.top();
    lines::end_by_entry(&mut w.s, &w.r, 4, t + 5).unwrap();
    let eb = w.line(4).end_block;
    let logs = [
        log(spare, eb - 1, 0, vec![ls, word(5)], u256(10u128.pow(15))),
        log(spare, eb, 0, vec![ls, word(5)], u256(10u128.pow(15))),
    ];
    let first = w.commit(&logs, None, None).unwrap();
    w.deliver_all(&first, 2_048);
    let before = w.head().timestamp;
    let second = w.commit(&logs, None, None).unwrap();
    w.deliver_all(&second, 2_048);
    let carried: Vec<Value> = first.iter().chain(&second).map(|(e, _)| Value::from(e.block_number)).collect();
    assert_eq!((eb, Value::Array(carried)), (n(&x["endBlock"]), x["carried"].clone()), "{name}");
    assert_eq!(line_dict(&w, 4), x["line"], "{name}");
    assert_eq!(before, n(&x["stampBelow"]), "{name}");

    // A register's end by time at equality.
    let name = "a head stamped exactly at endTime sets endBlock";
    let x = case(name);
    let mut w = live_world();
    let mut l1 = w.line(1);
    l1.code_changed = 1;
    l1.state = el::state::ENDED;
    l1.end_time = w.head().timestamp + 384;
    w.put_line(1, &l1);
    let mut d = lines::deliver(&w.s).unwrap().unwrap();
    d.ending |= 1;
    typed::put(&mut w.s, &keys::eth_deliver(), &d).unwrap();
    w.commit(&[], None, Some(l1.end_time)).unwrap();
    assert_eq!(line_dict(&w, 1), x["line"], "{name}");

    // The outbox at equality, another register, and lastDeadline.
    let mut w = live_world();
    let (_, index) = w.transfer(false, ALICE, 1, 5 * E18, BOB, b"q").unwrap();
    let e = typed::get::<typed::OutboxEntry, _>(&w.s, &keys::outbox_entry(index)).unwrap();
    let name = "a matching Consumed from another register line";
    let x = case(name);
    let ev = EthEvent {
        line: 1,
        block_number: w.top() - 3,
        log_index: 0,
        topics: vec![topic(EventKind::Consumed)],
        data_length: 128,
        data: [w32(&e.line), u256(u128::from(index)), e.entry_id.to_vec(), w32(&addr(BOB))].concat(),
    };
    let mut c = copy_of(&w);
    assert_eq!(chain_exec::outbox::on_consumed(&mut c.s, 4, &ev, 10).unwrap(), s(&x["result"]), "{name}");
    let name = "an earlier deadline leaves lastDeadline";
    let x = case(name);
    let mut c = copy_of(&w);
    let earlier = Append {
        fields: chain_tx::outbox::EntryFields {
            issuer_kind: 3,
            issuer: gid,
            policy_hash: cb::policy_hash(),
            line: addr(GATEWAY),
            seq: 0,
            kind: 3,
            data_hash: [0; 32],
            not_before: 0,
            notice_sec: 0,
            expires_at: e.expires_at - 100,
            origin: [0; 32],
        },
        register_line: 1,
        hook_ref: [0; 32],
    };
    let (i2, _) = append(&mut c.s, &c.r, &earlier, c.now).map_err(fail).unwrap();
    let e2 = typed::get::<typed::OutboxEntry, _>(&c.s, &keys::outbox_entry(i2)).unwrap();
    assert_eq!(last_deadline(&c.s, 1).unwrap(), n(&x["lastDeadline"]), "{name}");
    assert_eq!([e.expires_at, e2.expires_at], [n(&x["deadlines"][0]), n(&x["deadlines"][1])], "{name}: deadlines");
    let name = "the delivered point stamped exactly at the deadline: CHECK adds END, and the settle ends the entry";
    let x = case(name);
    while w.head().timestamp < e.expires_at - 384 {
        let ts = (w.head().timestamp + 7 * 86_400).min(e.expires_at - 384);
        w.commit(&[], None, Some(ts)).unwrap();
    }
    w.commit(&[], None, Some(e.expires_at)).unwrap();
    let item = w.queued()[0].clone();
    let mut c = copy_of(&w);
    assert_eq!(run_end(&mut c.s, &item, c.now, 10).unwrap(), s(&x["check"]), "{name}");
    let mut c = copy_of(&w);
    let (r, why) = settle(&mut c.s, index, 10).unwrap();
    assert_eq!((u64::from(r), why), (n(&x["settle"][0]), s(&x["settle"][1])), "{name}: settle");
    let d = lines::eth_delivered(&w.s).unwrap().unwrap();
    assert_eq!([d.0, d.1], [n(&x["delivered"][0]), n(&x["delivered"][1])], "{name}: delivered");

    // The bridge's edges.
    let w = live_world();
    let alice = chain_tx::hash::address_word(&addr(ALICE));
    let bob = chain_tx::hash::address_word(&addr(BOB));
    let lock = |w: &mut World, tx: &[u8]| w.transfer_body(false, ALICE, gid, E18, bob, tx);
    let name = "a lock whose fee reservation leaves the balance short";
    let x = case(name);
    let mut c = copy_of(&w);
    let have = c.balance(HolderKind::Address, &alice, &fake());
    // Alice holds 1, and the fee's reserve of 1 left before the handler
    // (chain-exec's take_reserve).
    chain_exec::money::debit(&mut c.s, HolderKind::Address, &alice, &fake(), have - E18 + 1).unwrap();
    assert_eq!(lock(&mut c, b"f"), Err(want_refused(&x["refused"])), "{name}");
    let name = "a lock on a line whose asset is not the currency in force";
    let x = case(name);
    let mut c = copy_of(&w);
    c.r.currency_asset = keccak256(b"another currency");
    assert_eq!(lock(&mut c, b"c"), Err(want_refused(&x["refused"])), "{name}");
    let name = "a lock that fills the cap exactly";
    let x = case(name);
    let mut c = copy_of(&w);
    let mut l = c.bline(1);
    l.cap = E18;
    c.put_bline(1, &l);
    assert_eq!(lock(&mut c, b"cap").map(|r| r.0), Ok(n(&x["result"])), "{name}");
    let name = "a lock under the gateway's own minimum, above the line's";
    let x = case(name);
    let mut c = copy_of(&w);
    let mut l = c.bline(1);
    l.remote_min = 2 * E18;
    c.put_bline(1, &l);
    assert_eq!(lock(&mut c, b"m"), Err(want_refused(&x["refused"])), "{name}");
    let name = "a burn on a RETIRED line";
    let x = case(name);
    let mut c = copy_of(&w);
    let mut l = c.bline(1);
    l.status = cb::status::RETIRED;
    c.put_bline(1, &l);
    let burn = EthEvent {
        line: 2,
        block_number: c.top() - 2,
        log_index: 0,
        topics: vec![topic(EventKind::Burned), word(1)],
        data_length: 160,
        data: [u256(2), u256(E18), u256(2), w32(&addr(BOB)), w32(&addr(BOB))].concat(),
    };
    assert_eq!(on_gateway(&mut c.s, &addr(GATEWAY), &burn, 10).unwrap(), s(&x["result"]), "{name}");
    let name = "a refund event that names another escrow";
    let x = case(name);
    let mut c = copy_of(&w);
    typed::put(&mut c.s, &keys::bridge_skip(&wid, 0, 7), &typed::BridgeSkip { reason: 2 }).unwrap();
    // ref = 2^64 + 7: taker 1, seq 7.
    let mut r = [0u8; 32];
    r[23] = 1;
    r[31] = 7;
    let refund = EthEvent {
        line: 3,
        block_number: c.top() - 2,
        log_index: 0,
        topics: vec![topic(EventKind::DepositRefunded), r],
        data_length: 0,
        data: vec![],
    };
    assert_eq!(on_escrow(&mut c.s, &addr(ESCROW), &refund, 10).unwrap(), s(&x["result"]), "{name}");
    let stays = chain_state::records::exists(&c.s, &keys::bridge_skip(&wid, 0, 7)).unwrap();
    assert_eq!(Value::from(stays), x["skipStays"], "{name}");
    let mut c = copy_of(&w);
    let report = |block: u64, limit: u128, value: u128| EthEvent {
        line: 3,
        block_number: block,
        log_index: 0,
        topics: vec![ls, word(limit)],
        data_length: 32,
        data: u256(value),
    };
    let name = "a cap report older than the stored position";
    let x = case(name);
    assert_eq!(on_escrow(&mut c.s, &addr(ESCROW), &report(1, 1, 5), 10).unwrap(), s(&x["result"]), "{name}");
    assert_eq!(c.bline(2).cap, big(&x["cap"]), "{name}");
    let name = "a stored minimum of 0";
    let x = case(name);
    let top = c.top();
    assert_eq!(on_escrow(&mut c.s, &addr(ESCROW), &report(top - 1, 5, 0), 10).unwrap(), s(&x["result"]), "{name}");
    assert_eq!(c.bline(2).remote_min, big(&x["remoteMin"]), "{name}");
    let name = "a withdrawal's minimum follows what is outstanding";
    let x = case(name);
    let mut l = w.bline(2);
    (l.in_, l.min_amount, l.remote_min) = (E18 / 10, 10u128.pow(15), 10u128.pow(15));
    assert_eq!((min_now(&l, &w.r), l.in_ - l.executed), (big(&x["minNow"]), big(&x["held"])), "{name}");
    let name = "a deposit whose deadline is the head's own number is credited";
    let x = case(name);
    let mut c = copy_of(&w);
    let nxt = c.top();
    c.deliver_logs(&[deposit(1, nxt, nxt - 3)]);
    assert_eq!(c.balance(HolderKind::Address, &alice, &cb::asset_of(&wid)), big(&x["balance"]), "{name}");
    let name = "line 3's keys left unset make nothing and count nothing";
    let x = case(name);
    let mut c = copy_of(&w);
    assert_eq!(make_line(&mut c.s, &c.r, 3, 10).unwrap(), None, "{name}: {}", s(&x["result"]));
    assert_eq!(u64::from(chain_exec::bridge::bridge_state(&c.s).unwrap().faults), n(&x["faults"]), "{name}");
    let name = "a symbol with a byte after its length";
    let x = case(name);
    c.list(4, &param(spare, EthLineRole::ASSET_ESCROW));
    let hn = c.head().number;
    let mut h = typed::get::<EthHeader, _>(&c.s, &keys::eth_header(hn)).unwrap();
    h.added_ms = c.now;
    typed::put(&mut c.s, &keys::eth_header(hn), &h).unwrap();
    c.prove(4, spare, hn, &code(&addr(spare))).unwrap();
    c.r.bridge_line_keys[2] = BridgeLineKey {
        kind: cb::kind::ESCROWED,
        status: cb::status::ACTIVE,
        decimals: 6,
        remote_token: addr(0x99),
        symbol_length: 4,
        symbol: *b"wUSDC\0\0\0\0\0\0",
        cap: 10u128.pow(12),
        min_amount: 10u128.pow(6),
    };
    c.r.bridge_contracts_keys[2] = BridgeContractsKey { c: [addr(spare), [0; 20], [0; 20]] };
    assert_eq!(make_line(&mut c.s, &c.r, 3, 10).unwrap().map(u64::from), Some(n(&x["failedRule"])), "{name}");
    let name = "a refund whose entry is gone while its transfer is not";
    let x = case(name);
    let mut c = copy_of(&w);
    let (nn, index) = lock(&mut c, b"gone").unwrap();
    chain_state::records::remove(&mut c.s, &keys::outbox_entry(index)).unwrap();
    assert_eq!(c.refund(nn), Err(want_refused(&x["refused"])), "{name}");

    // Round 2: EthDeliver.root, written by the opening, by a commit and by
    // nothing else; a completion reads it.
    let name = "the opening writes EthDeliver with root NO_EVENTS";
    let x = case(name);
    let w = World::new();
    assert_eq!(singleton(&w, keys::family::ETH_DELIVER, &keys::eth_deliver()), x["deliver"], "{name}");
    let name = "a head of two events in two items: root is the head's eventsRoot from its commit, through its completion, until the next commit";
    let x = case(name);
    let mut w = live_world();
    let nxt = w.top();
    let logs = [
        log(ESCROW, nxt - 5, 0, vec![ls, word(5)], u256(10u128.pow(15))),
        log(ESCROW, nxt - 4, 0, vec![ls, word(5)], u256(10u128.pow(15))),
    ];
    let evs = w.commit(&logs, None, None).unwrap();
    let deliver = |w: &World| singleton(w, keys::family::ETH_DELIVER, &keys::eth_deliver());
    assert_eq!(deliver(&w), x["atCommit"], "{name}: at the commit");
    let first = el::item_for(w.head().number, &evs, 0, 50 + 122).unwrap();
    assert_eq!(first.events.len(), 1, "{name}: one event in the first item");
    w.apply(&first).unwrap();
    assert_eq!(deliver(&w), x["afterFirstItem"], "{name}: after the first item");
    let d = lines::deliver(&w.s).unwrap().unwrap();
    let rest = el::item_for(w.head().number, &evs, d.delivered, 2_048).unwrap();
    let ran = w.apply(&rest).unwrap();
    assert_eq!(deliver(&w), x["afterCompletion"], "{name}: after the completion");
    assert_eq!(ran.leaf.map(|l| hex_of(&l)), Some(s(&x["leaf"]).to_string()), "{name}: the head's itemLeaf");
    let name = "the next head, with no events, commits and completes at once: root is NO_EVENTS";
    let x = case(name);
    w.commit(&[], None, None).unwrap();
    assert_eq!(deliver(&w), x["deliver"], "{name}");

    // Round 2: a DESTROY that names a recipient counts a fault and is
    // applied.
    let name = "a DESTROY that names a recipient";
    let x = case(name);
    let mut w = live_world();
    w.transfer(false, ALICE, 1, 5 * E18, BOB, b"d").unwrap();
    let burn = EthEvent {
        line: 2,
        block_number: w.top() - 2,
        log_index: 0,
        topics: vec![topic(EventKind::Burned), word(1)],
        data_length: 160,
        data: [u256(3), u256(E18), u256(2), w32(&addr(BOB)), w32(&addr(BOB))].concat(),
    };
    assert_eq!(on_gateway(&mut w.s, &addr(GATEWAY), &burn, 10).unwrap(), s(&x["result"]), "{name}");
    assert_eq!(family_map(&w, keys::family::BRIDGE_LINE, false)[hex_of(&gid)], x["line"], "{name}: the line");

    // Round 2: a LimitSet with data longer than its one word is malformed.
    let name = "a cap report with 64 bytes of data";
    let x = case(name);
    let mut w = live_world();
    let long = EthEvent {
        line: 3,
        block_number: w.top() - 1,
        log_index: 0,
        topics: vec![ls, word(1)],
        data_length: 64,
        data: [u256(10u128.pow(20)), u256(0)].concat(),
    };
    assert_eq!(on_escrow(&mut w.s, &addr(ESCROW), &long, 10).unwrap(), s(&x["result"]), "{name}");
    assert_eq!(w.bline(2).cap, big(&x["cap"]), "{name}");
    assert_eq!(read, cases.len(), "every case read");
}

/// The expiry queue run at `t` (system work's step 5, `items::run_queue`),
/// at most `max_items` items within `budget`: the (bucket, seq) of each item
/// it ran.
fn run_expiry(w: &mut World, t: u64, max_items: u64, budget: u64) -> Vec<(u64, u64)> {
    let p = chain_exec::Params::new(w.r.clone());
    let tdh = chain_exec::tdh::HeldLists::new();
    let ordinal = chain_exec::EntryOrdinal::new();
    let env = chain_exec::Env {
        block: chain_exec::Block { height: 10, time_ms: t },
        params: &p,
        tdh: &tdh,
        entry_ordinal: &ordinal,
    };
    let mut o = chain_state::Overlay::new(&w.s);
    let ran = chain_exec::items::run_queue(&mut o, &env, max_items, budget).unwrap();
    let d = o.into_diff();
    w.s.apply(&d).unwrap();
    chain_exec::outbox::catch_up(&w.s, &mut w.outbox).unwrap();
    ran.ran
}

/// A vector step's `ran` as (bucket, seq), each of kind OUTBOX_END where
/// the step names its kind.
fn ran_of(x: &Value) -> Vec<(u64, u64)> {
    x["ran"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            if let Some(k) = r.get("kind") {
                assert_eq!(n(k), u64::from(chain_state::queue::OUTBOX_END), "{r}");
            }
            (n(&r["bucket"]), n(&r["seq"]))
        })
        .collect()
}

/// `outboxQueue` (P61 1.25, "Outbox", 4.4): a lock's CHECK in
/// the expiry queue's records; the runs after its bucket ends, with the
/// deadline delivered (CHECK adds END at seq 1 of the same bucket, which
/// the same run runs) and not yet delivered with tries left (a CHECK due
/// at the block's time, in the block's own bucket, which has not ended);
/// and a run's stops over two CHECKs a day apart: a budget one short of
/// both items' work, exactly both, and an item cap of 1.
#[test]
fn outbox_queue() {
    use chain_state::queue::BUCKET_MS;
    let v = big_vectors();
    let step = steps_of(&v, "outboxQueue");
    let (most, all) = (64, 10_000_000);
    let mut w = live_world();
    let (_, index) = w.transfer(false, ALICE, 1, 5 * E18, BOB, b"queue tx").unwrap();
    let e = typed::get::<typed::OutboxEntry, _>(&w.s, &keys::outbox_entry(index)).unwrap();
    assert_eq!(queue_records(&w), step("the lock's CHECK, added")["records"]);
    let due = w.queued()[0].due_time;
    let mut tries = live_world();
    tries.r.outbox_end_tries = 3;
    tries.transfer(false, ALICE, 1, 5 * E18, BOB, b"queue tx").unwrap();
    assert_eq!(tries.queued()[0].due_time, due);
    w.commit_until(e.expires_at);
    let after = (due / BUCKET_MS + 1) * BUCKET_MS;
    let x = step(
        "the run after the CHECK's bucket ends, the deadline delivered: CHECK adds END at seq 1 of the same bucket, \
         and the run runs it",
    );
    assert_eq!(run_expiry(&mut w, after, most, all), ran_of(x));
    assert_eq!(queue_records(&w), x["records"]);
    assert!(!chain_state::records::exists(&w.s, &keys::outbox_entry(index)).unwrap(), "the entry ended");
    let x = step(
        "the run with the deadline not yet delivered and tries left: CHECK adds a CHECK due at the block's time, in \
         the block's own bucket, which has not ended",
    );
    assert_eq!(run_expiry(&mut tries, after, most, all), ran_of(x));
    assert_eq!(queue_records(&tries), x["records"]);
    // The run's stops: two CHECKs a day apart, each in its own bucket.
    let mut q = live_world();
    for tx in [b"q1", b"q2"] {
        q.transfer(false, ALICE, 1, E18, BOB, tx).unwrap();
        q.now += BUCKET_MS;
    }
    let buckets: Vec<u64> = q.queued().iter().map(|it| it.due_time / BUCKET_MS).collect();
    assert_eq!(buckets.len(), 2);
    assert_eq!(buckets[1], buckets[0] + 1);
    let then = (buckets[1] + 1) * BUCKET_MS;
    let check = chain_tx::work::bridge::CHECK;
    for (name, max_items, budget) in [
        (
            "a budget that stops the run after its first item: the head moved past the finished bucket, whose \
             record is deleted, before the stop",
            most,
            2 * check - 1,
        ),
        ("a budget of exactly the two items' work: both run", most, 2 * check),
        ("an item cap of 1: the run ends at once and leaves the finished bucket to the next run", 1, all),
    ] {
        let x = step(name);
        let limits = &x["limits"];
        if let Some(b) = limits.get("budget") {
            assert_eq!(n(b), budget, "{name}");
        }
        if let Some(m) = limits.get("max_items") {
            assert_eq!(n(m), max_items, "{name}");
        }
        let mut c = copy_of(&q);
        assert_eq!(run_expiry(&mut c, then, max_items, budget), ran_of(x), "{name}");
        assert_eq!(queue_records(&c), x["records"], "{name}");
    }
}

/// `rv15Activation` (P61 1.24, "Listed contracts on the Ethereum input",
/// and 1.26, "Bridge", 5.1 step 1): an entry's line keys at its activation.
/// The vector's entries make a schedule, each entry's rule set the world's
/// with the keys of the entries up to it in force (`map_rule_sets`, a rule
/// set no row builds yet), and each block's slots from `parentSlot + 1` to
/// `slot` are walked as consensus/slot.rs's `advance` walks them: the
/// opening where `lines::opens_at`, then `lines::activate_at` and
/// `bridge::make_lines_at`. For each slot an entry activates at, the lines
/// it made and the records it changed are the vector's `applied`.
#[test]
fn activation_by_slot() {
    use chain_exec::bridge::make_lines_at;
    use chain_state::state::StateView;
    use chain_tx::bridge::{kind, line_id, status, BridgeContractsKey, BridgeLineKey};
    use chain_tx::params as k;
    use chain_tx::schedule::{Entry, Schedule};
    use std::collections::BTreeSet;
    let v = big_vectors();
    let step = steps_of(&v, "rv15Activation");
    // The world unopened (the reference's `opened=False`): its Ethereum
    // input at START, no EthDeliver.
    let mut w = World::new();
    chain_state::records::remove(&mut w.s, &keys::eth_deliver()).unwrap();
    let usdc = 0x66;
    let lk = BridgeLineKey {
        kind: kind::LOCKED,
        status: status::ACTIVE,
        decimals: 18,
        remote_token: addr(0x77),
        symbol_length: 0,
        symbol: [0; 11],
        cap: 10u128.pow(24),
        min_amount: 10u128.pow(18),
    };
    let mut weth = [0u8; 11];
    weth[..4].copy_from_slice(b"wETH");
    let ek = BridgeLineKey {
        kind: kind::ESCROWED,
        status: status::ACTIVE,
        decimals: 18,
        remote_token: [0; 20],
        symbol_length: 4,
        symbol: weth,
        cap: 10u128.pow(22),
        min_amount: 10u128.pow(15),
    };
    let contracts = |a: u8| BridgeContractsKey { c: [addr(a), [0; 20], [0; 20]] };
    // Each entry's rule set: the keys of the entries up to it in force.
    let base = Rules { max_eth_lines: 0, ..w.r.clone() };
    let mut sets = vec![base.clone()];
    let mut r = Rules { max_eth_lines: k::ETH_LINES, ..base };
    r.max_bridge_lines = 3;
    r.outbox_value_register = 0;
    sets.push(r.clone());
    r.eth_line_params[0] = param(REGISTER, EthLineRole::CONSUMPTION_REGISTER);
    r.eth_line_params[1] = param(GATEWAY, EthLineRole::W6529_GATEWAY);
    r.eth_line_params[2] = param(ESCROW, EthLineRole::ASSET_ESCROW);
    sets.push(r.clone());
    r.outbox_value_register = 1;
    r.eth_line_params[3] = param(usdc, EthLineRole::ASSET_ESCROW);
    r.bridge_line_keys[0] = lk;
    r.bridge_contracts_keys[0] = contracts(GATEWAY);
    r.bridge_line_keys[1] = ek;
    r.bridge_contracts_keys[1] = contracts(ESCROW);
    sets.push(r.clone());
    r.eth_line_params[3].rank = 2;
    sets.push(r.clone());
    r.bridge_window_sec = 604_800;
    sets.push(r.clone());
    // The entries, each its index's rule version (a tag `map_rule_sets`
    // reads), carrying the vector's keys.
    let line = |i: u16| k::ETH_LINE_BASE + i;
    let keys_of: [(u64, Vec<u16>); 5] = [
        (10, vec![k::MAX_BRIDGE_LINES, k::OUTBOX_VALUE_REGISTER]),
        (20, vec![line(1), line(2), line(3)]),
        (
            40,
            vec![
                k::OUTBOX_VALUE_REGISTER,
                line(4),
                k::BRIDGE_LINE_BASE + 1,
                k::BRIDGE_CONTRACTS_BASE + 1,
                k::BRIDGE_LINE_BASE + 2,
                k::BRIDGE_CONTRACTS_BASE + 2,
            ],
        ),
        (50, vec![line(4)]),
        (60, vec![k::BRIDGE_WINDOW_SEC]),
    ];
    let mut entries = vec![Entry::new(1, Vec::new(), 0, 0)];
    for (i, (slot, ks)) in keys_of.iter().enumerate() {
        let params = ks.iter().map(|key| (*key, Vec::new())).collect();
        entries.push(Entry::new(u32::try_from(i).unwrap() + 2, params, *slot, slot * 1_000));
    }
    let sched = Schedule::new(entries, w.r.network_id).map_rule_sets(|x| sets[x.version as usize - 1].clone());
    // The vector's entries: their slots and keys' names.
    let names = |e: &Value| -> Vec<String> { e["keys"].as_array().unwrap().iter().map(|x| s(x).to_string()).collect() };
    let listed = step("the entries")["entries"].as_array().unwrap().clone();
    assert_eq!(listed.len(), 4, "the vector's four entries before the later one");
    for (e, (slot, ks)) in listed.iter().zip(&keys_of) {
        assert_eq!(n(&e["activationSlot"]), *slot);
        assert_eq!(names(e).len(), ks.iter().collect::<BTreeSet<_>>().len(), "slot {slot}");
    }
    // A record name as the vector writes it, as the key it names.
    let key_of = |name: &str| -> Vec<u8> {
        let (fam, id) = name.split_once('.').unwrap_or((name, ""));
        let b = || unhex32(id).unwrap();
        match fam {
            "EthDeliver" => keys::eth_deliver(),
            "EthLine" => keys::eth_line(id.parse().unwrap()),
            "EthLineOf" => keys::eth_line_of(&unhex(id).unwrap().try_into().unwrap()),
            "Asset" => keys::asset(&b()),
            "BridgeContract" => keys::bridge_contract(&b()),
            "BridgeLine" => keys::bridge_line(&b()),
            "BridgeState" => keys::bridge_state(),
            other => panic!("a record this test does not name: {other}"),
        }
    };
    let numbers = [keys::family::NUMBER_COUNTER, keys::family::ID_TO_NUMBER, keys::family::NUMBER_TO_ID];
    let is_number = |key: &[u8]| numbers.iter().any(|f| key[..2] == f.to_be_bytes());
    // One block from `parent` to `slot`: for each slot an entry activates
    // at, (slot, the lines made, the keys whose value changed).
    type Applied = Vec<(u64, Vec<(u16, u8)>, BTreeSet<Vec<u8>>)>;
    let block = |w: &mut World, parent: u64, slot: u64| -> Applied {
        let mut out = Vec::new();
        for x in parent + 1..=slot {
            let mut o = chain_state::Overlay::new(&w.s);
            if lines::opens_at(&sched, x).unwrap() {
                lines::open(&mut o, sched.rules_at(x).unwrap()).unwrap();
            }
            lines::activate_at(&mut o, &sched, x, w.now).unwrap();
            let made = make_lines_at(&mut o, &sched, x, 10).unwrap();
            let d = o.into_diff();
            let changed: BTreeSet<Vec<u8>> =
                d.iter().filter(|(key, val)| w.s.get(key).unwrap() != **val).map(|(key, _)| key.clone()).collect();
            w.s.apply(&d).unwrap();
            if sched.entries().iter().skip(1).any(|e| e.activation_slot == x) {
                out.push((x, made.lines, changed));
            }
        }
        out
    };
    let check = |x: &Value, got: Applied| {
        let name = s(&x["step"]);
        let applied = x["applied"].as_array().unwrap();
        assert_eq!(got.len(), applied.len(), "{name}");
        for ((slot, made, changed), a) in got.into_iter().zip(applied) {
            assert_eq!(slot, n(&a["slot"]), "{name}");
            let want_made: Vec<(u16, u8)> = a["made"]
                .as_object()
                .unwrap()
                .iter()
                .map(|(i, r)| (i.parse().unwrap(), u8::try_from(n(r)).unwrap()))
                .collect();
            assert_eq!(made, want_made, "{name}: slot {slot}'s lines made");
            let mut want: BTreeSet<Vec<u8>> = BTreeSet::new();
            let mut asset_numbers = false;
            for r in a["writes"].as_array().unwrap() {
                match s(r) {
                    "assetNumbers" => asset_numbers = true,
                    other => {
                        want.insert(key_of(other));
                    }
                }
            }
            let (num, rest): (BTreeSet<Vec<u8>>, BTreeSet<Vec<u8>>) = changed.into_iter().partition(|k| is_number(k));
            assert_eq!(rest, want, "{name}: slot {slot}'s records");
            assert_eq!(!num.is_empty(), asset_numbers, "{name}: slot {slot}'s asset numbers");
        }
    };
    // The vector's blocks in order; before the gap block the three lines
    // are proven live and two heads committed, and before the later entry
    // a head holds a delivery.
    let mut held = None;
    for x in v["rv15Activation"].as_array().unwrap().iter().skip(1) {
        let name = s(&x["step"]);
        match name {
            "a gap block crossing two activations" => {
                for (i, a) in [(1, REGISTER), (2, GATEWAY), (3, ESCROW)] {
                    w.prove(i, a, START, &code(&addr(a))).unwrap();
                }
                w.commit(&[], None, None).unwrap();
                w.commit(&[], None, None).unwrap();
            }
            "a later entry of the opening rule version: EthDeliver unchanged" => {
                let nxt = w.top();
                let limit = log(GATEWAY, nxt - 5, 0, vec![topic(EventKind::LimitSet), word(3)], u256(10u128.pow(24)));
                w.commit(&[limit], None, None).unwrap();
                let d = lines::deliver(&w.s).unwrap().unwrap();
                assert_ne!(d.expect, no_events());
                held = Some(d);
            }
            _ => {}
        }
        let got = block(&mut w, n(&x["parentSlot"]), n(&x["slot"]));
        check(x, got);
        if name == "a gap block crossing two activations" {
            assert_eq!(w.line(4).rank, 2);
            assert_eq!(chain_exec::bridge::bridge_state(&w.s).unwrap().lines, 2);
            assert!(chain_state::records::exists(&w.s, &keys::bridge_line(&line_id(1))).unwrap());
        }
    }
    assert_eq!(lines::deliver(&w.s).unwrap(), held, "a later entry of the opening rule version keeps EthDeliver");
}

/// `exportSwitch` (P61 1.31, "At the switch to $6529" and "A listed job
/// that is gone"; the draft rules, lines 15896-15902, 15445-15454 and 15979-15982):
/// the jobs' own steps once the currency is $6529
/// (`jobs::on_entry_executed`, `check_claim`, `run_job_end`, `fund` and
/// `step_work`). A step that would pay out or return a $fake6529 job burns
/// its escrow, a claim of one fails 0x2D13, and a listed job that is gone
/// holds no place, pays nothing and is read absent. The entry stands for
/// DECISION_EXPORT's, which 1.28's and the outbox's vectors run: its
/// OutboxEntry and the count, as the jobs read them, its rise not started
/// at the head. Its execution and its end are the outbox's (`on_consumed`,
/// OUTBOX_END): the first step's `result` is that execution's, not the
/// jobs', and the last step's entry is deleted as its EXPIRED end deletes
/// it.
#[test]
fn export_switch() {
    use chain_exec::{jobs, money};
    use chain_state::keys::HolderKind;
    use chain_state::records;
    use chain_tx::delivery_ops::{job_id, DeliveryFeeClaim, DeliveryJobFund};
    use chain_tx::hash::address_word;
    // A DELIVERY_JOB_FUND on entry 0 by wallet `who`: the opWork it metered.
    fn fund(w: &mut World, who: u8, start: u128, max: u128) -> Result<u64, Refusal> {
        let o = DeliveryJobFund { index: 0, start_amount: start, max_amount: max, rise_sec: 21_600 };
        w.tx_metered(who, &keccak256(&[who]), |s, cx| jobs::fund(s, cx, &o))
    }
    let v = big_vectors();
    let steps = v["exportSwitch"].as_array().unwrap();
    assert_eq!(steps.len(), 7, "every step read");
    let step = |name: &str| {
        let hit = steps.iter().find(|x| s(&x["step"]).starts_with(name));
        hit.unwrap_or_else(|| panic!("{name}"))
    };
    let (retired, six) = (fake(), chain_tx::ids::asset_6529());
    let funders: Vec<[u8; 20]> = (0..6).map(|i| addr(0xF0 + i)).collect();
    let ids: Vec<B32> = funders.iter().map(|f| job_id(0, f)).collect();
    let relayer = addr(0xD1);
    let block = |w: &World| chain_exec::Block { height: 10, time_ms: w.now };
    let burned = |w: &World| typed::get::<typed::Asset, _>(&w.s, &keys::asset(&retired)).unwrap().burned;
    // Entry 0, its rise not started at the head, and 50 $fake6529 for each
    // funder.
    let world = || {
        let mut w = World::new();
        let e = typed::OutboxEntry {
            kind: chain_tx::outbox::kind::DECISION,
            not_before: w.head().timestamp,
            notice_sec: 3_600,
            expires_at: w.now / 1_000 + 7 * 86_400,
            register_line: 4,
            ..typed::OutboxEntry::default()
        };
        typed::put(&mut w.s, &keys::outbox_entry(0), &e).unwrap();
        typed::put(&mut w.s, &keys::outbox_state(), &typed::OutboxState { count: 1 }).unwrap();
        for f in &funders {
            money::credit(&mut w.s, HolderKind::Address, &address_word(f), &retired, 50 * E18).unwrap();
        }
        (w, e)
    };

    // A $fake6529 job on entry 0, then the switch: the entry's execution
    // deletes the job, its escrow burned.
    let (mut w, e) = world();
    fund(&mut w, 0xF0, E18, 2 * E18).unwrap();
    let mut earned = copy_of(&w);
    let x = step("executed after the switch");
    w.r.currency_asset = six;
    let (b0, at) = (burned(&w), block(&w));
    jobs::on_entry_executed(&mut w.s, 0, &e, &relayer, &w.r, &at).unwrap();
    let family = keys::delivery_job(&ids[0]);
    let held = w.s.entries().unwrap().iter().filter(|(k, _)| k.starts_with(&family[..2])).count();
    assert_eq!(held as u64, n(&x["jobs"]), "no DeliveryJob left");
    assert_eq!(burned(&w) - b0, big(&x["burnedAdded"]));

    // The same job earned before the switch by a relayer in no identity,
    // so held for its claim: after the switch its claim fails, and its
    // CLAIM_END burns what it held.
    let at = block(&earned);
    jobs::on_entry_executed(&mut earned.s, 0, &e, &relayer, &earned.r, &at).unwrap();
    let j = jobs::job(&earned.s, &ids[0]).unwrap().unwrap();
    assert_eq!(j.status, jobs::EARNED);
    earned.r.currency_asset = six;
    let x = step("claim of a $fake6529 job");
    let (header, claim) = (chain_tx::header::TxHeader::default(), DeliveryFeeClaim { job_id: ids[0] });
    let got = jobs::check_claim(&earned.s, &header, &claim, earned.now, &six);
    assert_eq!(got.map_err(fail), Err(want_refused(&x["refused"])));
    let x = step("its CLAIM_END deletes it");
    let b0 = burned(&earned);
    let item = jobs::claim_end_item(&ids[0], j.claim_end_ms);
    assert_eq!(jobs::run_job_end(&mut earned.s, &item, &earned.r).unwrap(), s(&x["result"]));
    assert_eq!(burned(&earned) - b0, big(&x["burnedAdded"]));
    assert!(jobs::job(&earned.s, &ids[0]).unwrap().is_none());

    // Entry 0 with four $fake6529 jobs after the switch, the first taken by
    // the deletion's phase 5 through a CLAIM_END item that names it:
    // EntryJobs still lists it.
    let (mut g, e) = world();
    for i in 0..4 {
        fund(&mut g, 0xF0 + i, E18, u128::from(2 + i) * E18).unwrap();
    }
    g.r.currency_asset = six;
    let taken = jobs::phase5_item(&mut g.s, &jobs::claim_end_item(&ids[0], 0), &retired).unwrap();
    assert_eq!(taken, 2 * E18, "phase 5 burned its escrow");
    assert_eq!(jobs::entry_jobs(&g.s, 0).unwrap().unwrap(), ids[..4], "the gone id stays listed");
    let g0 = copy_of(&g);

    // A $6529 fund on that entry: the gone id is dropped, so three places
    // are held and no job is displaced; the new job is no entry's first.
    let x = step("a fund on an entry with a gone job");
    money::credit(&mut g.s, HolderKind::Address, &address_word(&funders[4]), &six, 10 * E18).unwrap();
    let prepay = fund(&mut g, 0xF4, E18, E18).unwrap();
    let r = &x["result"];
    assert_eq!(ids[4], b32(&r["jobId"]));
    assert!(!r["first"].as_bool().unwrap() && r["displaced"].is_null());
    assert_eq!(prepay, n(&r["prepay"]), "a later job's prepayment");
    let want: Vec<B32> = x["entryJobs"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(jobs::entry_jobs(&g.s, 0).unwrap().unwrap(), want);
    assert_eq!(want, [ids[1], ids[2], ids[3], ids[4]], "the new job in the gone id's place");
    for id in &ids[1..4] {
        assert!(jobs::job(&g.s, id).unwrap().is_some(), "none displaced");
    }
    assert_eq!(jobs::job(&g.s, &ids[4]).unwrap().unwrap().asset, six);

    // The jobs step's work for a bound relayer with no ADDRESS number over
    // three $fake6529 jobs and the gone id: no job in the currency pays it,
    // so no 6,100.
    let x = step("the step's work over three");
    let mut bound = copy_of(&g0);
    let binding = typed::AddressBinding { principal_id: [0x7B; 32], ..typed::AddressBinding::default() };
    typed::put(&mut bound.s, &keys::address_binding(&relayer), &binding).unwrap();
    assert!(money::bound_to(&bound.s, &relayer).unwrap().is_some());
    assert_eq!(jobs::step_work(&bound.s, 0, &relayer, &bound.r).unwrap(), n(&x["work"]));

    // The entry's execution over the list with the gone id: it is skipped,
    // and the other three are deleted, their escrows burned, none paid.
    let x = step("on_consumed's step over a list");
    let mut c = copy_of(&g0);
    let listed = jobs::entry_jobs(&c.s, 0).unwrap().unwrap();
    let mut escrows = Vec::new();
    for id in &listed {
        escrows.push(jobs::job(&c.s, id).unwrap().map(|j| jobs::escrow(&c.s, id, &j).unwrap()));
    }
    let (b0, at) = (burned(&c), block(&c));
    jobs::on_entry_executed(&mut c.s, 0, &e, &relayer, &c.r, &at).unwrap();
    let fates = x["result"].as_array().unwrap();
    assert_eq!(fates.len(), listed.len());
    for ((id, was), fate) in listed.iter().zip(&escrows).zip(fates) {
        assert_eq!(s(&fate[0]), if was.is_some() { "deleted" } else { "gone" }, "{id:?}");
        assert!(jobs::job(&c.s, id).unwrap().is_none(), "{id:?}");
    }
    let paid: u128 = fates.iter().map(|f| big(&f[1])).sum();
    let to = address_word(&relayer);
    let in_six = money::balance(&c.s, HolderKind::Address, &to, &six).unwrap();
    let in_fake = money::balance(&c.s, HolderKind::Address, &to, &retired).unwrap();
    assert_eq!(in_six + in_fake, paid, "nothing paid to the relayer");
    assert_eq!(burned(&c) - b0, escrows.iter().flatten().sum::<u128>(), "the three escrows burned");
    assert!(jobs::entry_jobs(&c.s, 0).unwrap().is_none());

    // The entry ended EXPIRED (its end is the outbox's, which deletes
    // OutboxEntry and keeps EntryJobs), then the JOBS item its first fund
    // queued: the gone id is skipped, and the other three return, burned.
    let x = step("a JOBS item over a list");
    let mut ended = copy_of(&g0);
    records::remove(&mut ended.s, &keys::outbox_entry(0)).unwrap();
    let b0 = burned(&ended);
    let item = jobs::jobs_item(0, e.expires_at);
    assert_eq!(jobs::run_job_end(&mut ended.s, &item, &ended.r).unwrap(), s(&x["result"]));
    assert_eq!(burned(&ended) - b0, big(&x["burnedAdded"]));
    assert!(jobs::entry_jobs(&ended.s, 0).unwrap().is_none());
    for id in &ids[..4] {
        assert!(jobs::job(&ended.s, id).unwrap().is_none(), "{id:?}");
    }
}
