//! One aggregate per paying wallet. Synthetic network only.
use super::*;
use chain_exec::handlers::ai_payments::{bond, legacy as migration};
use chain_state::{queue, state::StateWrite};
use chain_tx::ai_channels::{channel_id, ChannelOpen};
use migration::{Mode, NETWORK};
const CUT: u64 = NOW + DAY;

fn key(tag: u16, asset: &B32, id: &B32) -> Vec<u8> {
    [&tag.to_be_bytes()[..], asset, id].concat()
}
fn read_total(s: &dyn StateView, cur: &B32, id: &B32) -> u128 {
    s.get(&key(0x1213, cur, id)).unwrap().map_or(0, |v| u128::from_be_bytes(v[4..].try_into().unwrap()))
}

fn restore(s: &State) -> State {
    let mut result = State::new();
    for (k, v) in s.entries().unwrap() {
        result.set(&k, v).unwrap();
    }
    assert_eq!(s.roots(), result.roots());
    result
}

fn block(s: &mut State, e: &Env<'_>, budget: u64) -> migration::Report {
    let report = std::cell::Cell::new(migration::Report::default());
    replay(s, |v| {
        let mut x = Overlay::new(v);
        let r = migration::run(&mut x, e, budget).unwrap();
        assert!(r.work <= budget.min(migration::LIMIT));
        assert!(r.steps <= u64::from(e.params.system_chunk_items));
        report.set(r);
        (r, x.into_diff())
    });
    report.get()
}

fn step(s: &mut State, e: &Env<'_>) {
    let r = block(s, e, migration::worst(&e.params.rules));
    assert_eq!(r.steps, 1);
}

fn complete(s: &mut State, e: &Env<'_>) -> u64 {
    let mut n = 0;
    while migration::pending(s).unwrap() {
        assert!(n < 400);
        let r = block(s, e, migration::LIMIT);
        assert!(r.steps > 0);
        n += r.steps;
    }
    n
}

fn before_legacy() -> Rules {
    Rules { network_id: NETWORK, ..before() }
}

fn fixture() -> (State, Wallet, Wallet, B32, B32) {
    fixture_at(NOW)
}

fn fixture_at(opened: u64) -> (State, Wallet, Wallet, B32, B32) {
    let old = Params::lone(before_legacy());
    let mut s = State::new();
    let (who, payer) = seed(&mut s, old.currency_asset);
    let e = Env {
        params: &old,
        block: Block { height: 9, time_ms: opened },
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    let open = chain_tx::ops::Op::ChannelOpen(ChannelOpen {
        provider: address_word(&who.address()),
        amount: 2 * ONE,
        expires_at: opened + 4 * DAY,
        key_type: 2,
        key: SessionKey::from_seed(b"legacy voucher").public_key(),
    });
    let fields = open.to_value().as_struct().unwrap().to_vec();
    let first = channel_id(&send(&mut s, &e, &payer, 0, 0x1010, fields.clone()));
    let second = channel_id(&send(&mut s, &e, &payer, 1, 0x1010, fields));
    (s, who, payer, first, second)
}

fn extension(id: &B32, amount: u128) -> Vec<Value> {
    let until = CUT + 9 * DAY;
    vec![Value::b32(id), N(amount), N(until.into()), N((until / 1000).into())]
}

fn funding(cur: &B32, provider: &B32, funds: u128) -> Vec<Value> {
    funding_at(cur, provider, funds, CUT)
}

fn funding_at(cur: &B32, provider: &B32, funds: u128, now: u64) -> Vec<Value> {
    let expires = now + 10 * DAY;
    let key = SessionKey::from_seed(b"fresh payment key").public_key();
    let slot = S(vec![N(2), Value::b32(&key), N(expires.into()), N(12 * ONE), N((expires / 1000).into())]);
    vec![Value::b32(&[0; 32]), Value::b32(cur), N(funds), N(0), L(vec![slot]), L(vec![Value::b32(provider)])]
}

fn compare(mode: Mode) {
    let (mut s, who, payer, first, second) = fixture();
    let provider = address_word(&who.address());
    let owner = address_word(&payer.address());
    let p = Params::lone(Rules::rule19_devnet(NETWORK));
    let cur = p.currency_asset;
    let mut e = Env {
        params: &p,
        block: Block { height: 10, time_ms: CUT },
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    migration::begin(&mut s, &e, mode).unwrap();
    // Both an expiry-only extension and an increase consume fees and
    // nonces but cannot touch the channel, bond or cap.
    let mut held = s.copy_full();
    for (nonce, amount) in [(2, 0), (3, ONE)] {
        let before = money::balance(&held, H::Address, &owner, &cur).unwrap();
        expect_tx(&mut held, &e, &payer, nonce, 0x1011, extension(&second, amount), chain_tx::codes::STATUS);
        assert!(money::balance(&held, H::Address, &owner, &cur).unwrap() < before);
        let k = keys::channel(&second);
        assert_eq!(s.get(&k).unwrap(), held.get(&k).unwrap());
        assert_eq!(read_total(&held, &cur, &owner), 0);
        assert_eq!(bond(&held, &provider, &cur).unwrap().exposure, 0);
    }
    {
        let fresh = chain_tx::ops::Op::ChannelOpen(ChannelOpen {
            provider,
            amount: ONE,
            expires_at: CUT + 7 * DAY,
            key_type: 2,
            key: SessionKey::from_seed(b"new voucher").public_key(),
        });
        expect_tx(
            &mut held,
            &e,
            &payer,
            4,
            0x1010,
            fresh.to_value().as_struct().unwrap().to_vec(),
            chain_tx::codes::STATUS,
        );
        assert_eq!(read_total(&held, &cur, &owner), 0);
        expect_tx(&mut held, &e, &payer, 5, 0x1018, funding(&cur, &provider, ONE), chain_tx::codes::STATUS);
        assert_eq!(read_total(&held, &cur, &owner), 0);
        // Restart after one old channel is counted, while one is pending.
        for _ in 0..8 {
            step(&mut s, &e);
            if read_total(&s, &cur, &owner) > 0 {
                break;
            }
        }
        assert_eq!(read_total(&s, &cur, &owner), 2 * ONE);
        let mut copy = restore(&s);
        let n = complete(&mut s, &e);
        assert_eq!(n, complete(&mut copy, &e));
        assert_eq!(s.roots(), copy.roots());
    }
    let old = 4 * ONE;
    assert_eq!(read_total(&s, &cur, &owner), old);
    assert_eq!(bond(&s, &provider, &cur).unwrap().exposure, old);
    let funds = 50 * ONE - old;
    send(&mut s, &e, &payer, 2, 0x1018, funding(&cur, &provider, funds));
    assert_eq!(read_total(&s, &cur, &owner), 50 * ONE);
    expect_tx(&mut s, &e, &payer, 3, 0x1018, funding(&cur, &provider, ONE), 0x3026);
    assert_eq!(read_total(&s, &cur, &owner), 50 * ONE);
    {
        let mut copy = s.copy_full();
        expect_tx(&mut copy, &e, &payer, 4, 0x1011, extension(&second, ONE), 0x3026);
        assert_eq!(money::balance(&copy, H::Channel, &second, &cur).unwrap(), 2 * ONE);
    }
    // Only the original exit allowance remains for the signed close.
    let spare = money::balance(&s, H::Address, &owner, &cur).unwrap() - ONE / 100;
    money::debit(&mut s, H::Address, &owner, &cur, spare).unwrap();
    money::credit(&mut s, H::Address, &provider, &cur, spare).unwrap();
    send(&mut s, &e, &payer, 4, 0x1014, vec![Value::b32(&first)]);
    let left = money::balance(&s, H::Address, &owner, &cur).unwrap();
    assert!(left < ONE / 100);
    let mut restarted = restore(&s);
    for st in [&mut s, &mut restarted] {
        e.block.time_ms = CUT + 2 * DAY;
        settle(st, &e);
        assert_eq!(money::balance(st, H::Address, &owner, &cur).unwrap(), left + 2 * ONE);
        assert_eq!(money::balance(st, H::Channel, &first, &cur).unwrap(), 0);
        assert_eq!(read_total(st, &cur, &owner), funds + old / 2);
        {
            let mut copy = st.copy_full();
            send(&mut copy, &e, &payer, 5, 0x1011, extension(&second, ONE));
            assert_eq!(read_total(&copy, &cur, &owner), funds + old / 2 + ONE);
            assert_eq!(bond(&copy, &provider, &cur).unwrap().exposure, 3 * ONE);
        }
        e.block.time_ms = CUT + 6 * DAY;
        settle(st, &e);
        assert_eq!(money::balance(st, H::Address, &owner, &cur).unwrap(), left + 4 * ONE);
        assert_eq!(money::balance(st, H::Channel, &second, &cur).unwrap(), 0);
        assert_eq!(read_total(st, &cur, &owner), funds);
        assert_eq!(bond(st, &provider, &cur).unwrap().exposure, 0);
        assert_eq!(queue::head(st, queue::EXPIRY).unwrap().pending, 0);
    }
    assert_eq!(s.roots(), restarted.roots());
    println!(
        "{mode:?} legacy 4, fresh {}, combined {}, close fee {}, refund 4",
        funds / ONE,
        4 + funds / ONE,
        ONE / 100 - left
    );
}

#[test]
fn index_counts_all_before_new_funding() {
    compare(Mode::Index)
}

// An early close on a channel not yet indexed inserts an extra settlement
// in a bucket behind the cursor. Its original item becomes stale. An old
// voucher may also consume part of a counted channel while the scan runs.
#[test]
fn old_claim_and_early_settlement_interleave_with_indexing() {
    let (mut s, who, payer, first, second) = fixture();
    let provider = address_word(&who.address());
    let owner = address_word(&payer.address());
    let p = Params::lone(Rules::rule19_devnet(NETWORK));
    let cur = p.currency_asset;
    let mut e = Env {
        params: &p,
        block: Block { height: 10, time_ms: CUT },
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    migration::begin(&mut s, &e, Mode::Index).unwrap();
    for _ in 0..8 {
        step(&mut s, &e);
        if read_total(&s, &cur, &owner) > 0 {
            break;
        }
    }
    assert_eq!(read_total(&s, &cur, &owner), 2 * ONE);
    let mut c = chain_tx::ai_channels::ChannelClaim {
        channel_id: first,
        cumulative: ONE,
        increase: ONE,
        seq: 1,
        last_receipt: [0; 32],
        issued_at: NOW,
        signature: vec![],
    };
    let hash = chain_tx::ai_channels::voucher_digest(&p.network_id, &provider, &c).unwrap();
    c.signature = SessionKey::from_seed(b"legacy voucher").sign(&hash).to_vec();
    let body = chain_tx::ops::Op::ChannelClaim(c).to_value();
    send(&mut s, &e, &who, 0, 0x1012, body.as_struct().unwrap().to_vec());
    assert_eq!(read_total(&s, &cur, &owner), ONE);
    send(&mut s, &e, &payer, 2, 0x1014, vec![Value::b32(&second)]);
    let left = money::balance(&s, H::Address, &owner, &cur).unwrap();
    e.block.time_ms = CUT + 2 * DAY;
    settle(&mut s, &e);
    assert_eq!(money::balance(&s, H::Address, &owner, &cur).unwrap(), left + 2 * ONE);
    let mut restart = restore(&s);
    for st in [&mut s, &mut restart] {
        complete(st, &e);
        assert_eq!(read_total(st, &cur, &owner), ONE);
        assert_eq!(bond(st, &provider, &cur).unwrap().exposure, ONE);
        e.block.time_ms = CUT + 6 * DAY;
        settle(st, &e);
        assert_eq!(read_total(st, &cur, &owner), 0);
        assert_eq!(bond(st, &provider, &cur).unwrap().exposure, 0);
        assert_eq!(money::balance(st, H::Address, &owner, &cur).unwrap(), left + 3 * ONE);
    }
    assert_eq!(s.roots(), restart.roots());
}

#[test]
fn index_preserves_an_existing_overage_and_blocks_new_funding() {
    let old = Params::lone(before_legacy());
    let cur = old.currency_asset;
    let mut s = State::new();
    let (who, payer) = seed(&mut s, cur);
    let provider = address_word(&who.address());
    let owner = address_word(&payer.address());
    let p = Params::lone(Rules::rule19_devnet(NETWORK));
    let mut e = Env {
        params: &old,
        block: Block { height: 9, time_ms: NOW },
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    let open = chain_tx::ops::Op::ChannelOpen(ChannelOpen {
        provider,
        amount: 10 * ONE,
        expires_at: NOW + 4 * DAY,
        key_type: 2,
        key: SessionKey::from_seed(b"legacy voucher").public_key(),
    });
    for nonce in 0..6 {
        send(&mut s, &e, &payer, nonce, 0x1010, open.to_value().as_struct().unwrap().to_vec());
    }
    e.params = &p;
    e.block.height += 1;
    e.block.time_ms = CUT;
    let old_wallet = |v: &State| money::balance(v, H::Address, &owner, &cur).unwrap();
    let fees = |v: &State| money::balance(v, H::System, &chain_exec::fees::fee_pool(), &cur).unwrap();
    let next_currency = chain_tx::ids::asset_6529();
    assert_ne!(next_currency, cur);
    let start = old_wallet(&s) + fees(&s) + 60 * ONE;
    assert_eq!(start, 1000 * ONE);
    {
        let mode = Mode::Index;
        e.block.time_ms = CUT;
        let mut fork = restore(&s);
        migration::begin(&mut fork, &e, mode).unwrap();
        complete(&mut fork, &e);
        let tracked = 60 * ONE;
        assert_eq!(read_total(&fork, &cur, &owner), tracked);
        let fund = |st: &mut State, env: &Env<'_>, nonce| {
            let mut fields = funding_at(&cur, &provider, 49 * ONE, env.block.time_ms);
            fields[3] = N(ONE);
            let txid = send(st, env, &payer, nonce, 0x1018, fields);
            let d = chain_tx::ids::object_id(&txid, 0, 0x120b);
            assert_eq!(money::balance(st, H::PayerDeposit, &d, &cur).unwrap(), 49 * ONE);
            assert_eq!(money::balance(st, H::TicketReserve, &d, &cur).unwrap(), ONE);
            d
        };
        let bad_nonce = 6;
        let before = old_wallet(&fork);
        let paid = fees(&fork);
        expect_tx(&mut fork, &e, &payer, bad_nonce, 0x1018, funding(&cur, &provider, ONE), 0x3026);
        let charged = fees(&fork) - paid;
        assert!(charged > 0);
        assert_eq!(old_wallet(&fork) + charged, before);
        let fresh = 0;
        assert_eq!(read_total(&fork, &cur, &owner), tracked + fresh);
        assert_eq!(old_wallet(&fork) + fees(&fork) + 60 * ONE + fresh, start);
        let left = old_wallet(&fork);
        e.block.time_ms = CUT + 6 * DAY;
        settle(&mut fork, &e);
        assert_eq!(old_wallet(&fork), left + 60 * ONE);
        assert_eq!(read_total(&fork, &cur, &owner), fresh);
        assert_eq!(bond(&fork, &provider, &cur).unwrap().exposure, 0);
        let d = fund(&mut fork, &e, 7);
        assert_eq!(read_total(&fork, &cur, &owner), 50 * ONE);
        send(&mut fork, &e, &payer, 8, 0x1019, vec![Value::b32(&d)]);
        e.block.time_ms += 7 * DAY;
        let mut restart = restore(&fork);
        for st in [&mut fork, &mut restart] {
            send(st, &e, &payer, 9, 0x101a, vec![Value::b32(&d)]);
            assert_eq!(old_wallet(st) + fees(st), start);
            for asset in [&cur, &next_currency] {
                assert_eq!(read_total(st, asset, &owner), 0);
                assert_eq!(money::balance(st, H::PayerDeposit, &d, asset).unwrap(), 0);
                assert_eq!(money::balance(st, H::TicketReserve, &d, asset).unwrap(), 0);
            }
            assert_eq!(money::balance(st, H::Address, &owner, &next_currency).unwrap(), 0);
            assert_eq!(money::balance(st, H::System, &chain_exec::fees::fee_pool(), &next_currency).unwrap(), 0);
        }
        assert_eq!(fork.roots(), restart.roots());
        println!("OVERAGE mode={mode:?} peak={} failure_fee={charged} refunded=60 withdrawn=50 reserve=1 total_fees={} end_wallet={} other=0 restart=1",60+fresh/ONE,fees(&fork),old_wallet(&fork));
    }
    e.block.time_ms = CUT;
    migration::begin(&mut s, &e, Mode::Index).unwrap();
    let n = complete(&mut s, &e);
    assert_eq!(read_total(&s, &cur, &owner), 60 * ONE);
    assert_eq!(bond(&s, &provider, &cur).unwrap().exposure, 60 * ONE);
    expect_tx(&mut s, &e, &payer, 6, 0x1018, funding(&cur, &provider, ONE), 0x3026);
    let left = money::balance(&s, H::Address, &owner, &cur).unwrap();
    e.block.time_ms = CUT + 6 * DAY;
    settle(&mut s, &e);
    assert_eq!(money::balance(&s, H::Address, &owner, &cur).unwrap(), left + 60 * ONE);
    assert_eq!(read_total(&s, &cur, &owner), 0);
    assert_eq!(bond(&s, &provider, &cur).unwrap().exposure, 0);
    send(&mut s, &e, &payer, 7, 0x1018, funding(&cur, &provider, ONE));
    assert_eq!(read_total(&s, &cur, &owner), ONE);
    println!("Six old channels, {n} bounded steps; 60 units refunded and new funding resumed");
}

#[test]
fn ordinary_networks_never_probe_the_rehearsal_cursor() {
    for rules in [before_legacy(), Rules::rule19_devnet([0x43; 32])] {
        let p = Params::lone(rules);
        let e = Env {
            params: &p,
            block: Block { height: 10, time_ms: CUT },
            tdh: &HeldLists::new(),
            entry_ordinal: &EntryOrdinal::new(),
        };
        let s = State::new();
        let rec = Recorder::new(&s);
        let mut view = Overlay::new(&rec);
        assert!(migration::begin(&mut view, &e, Mode::Index).is_err());
        assert_eq!(migration::run(&mut view, &e, u64::MAX).unwrap(), migration::Report::default());
        assert!(view.diff().is_empty() && rec.keys().is_empty());
    }
}

#[test]
fn enrollment_checks_real_funds_before_counting() {
    let (mut s, who, payer, first, _) = fixture();
    let p = Params::lone(Rules::rule19_devnet(NETWORK));
    let e = Env {
        params: &p,
        block: Block { height: 10, time_ms: CUT },
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    migration::begin(&mut s, &e, Mode::Index).unwrap();
    let cur = p.currency_asset;
    money::debit(&mut s, H::Channel, &first, &cur, 1).unwrap();
    for _ in 0..8 {
        let before = s.roots();
        if migration::run(&mut s, &e, migration::worst(&p.rules)).is_err() {
            assert_eq!(before, s.roots());
            assert_eq!(read_total(&s, &cur, &address_word(&payer.address())), 0);
            let provider = address_word(&who.address());
            let mut b = bond(&s, &provider, &cur).unwrap();
            assert_eq!(b.exposure, 0);
            b.commitments = (0..64).map(|k| [k; 32]).collect();
            chain_exec::handlers::ai_payments::put_bond(&mut s, &provider, &cur, &b).unwrap();
            money::credit(&mut s, H::Channel, &first, &cur, 1).unwrap();
            let r = block(&mut s, &e, migration::worst(&p.rules));
            assert_eq!(r.indexed, 1);
            assert_eq!(bond(&s, &provider, &cur).unwrap().exposure, 2 * ONE);
            println!("64 commitments {} reads {} bytes {} RU", r.reads, r.bytes, r.work);
            return;
        }
    }
    panic!("missed inconsistent channel");
}

#[test]
fn backlog_enforces_budget_and_does_not_chase_new_items() {
    let (mut s, _, payer, first, _) = fixture();
    let p = Params::lone(Rules::rule19_devnet(NETWORK));
    let e = Env {
        params: &p,
        block: Block { height: 10, time_ms: CUT },
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    let repeat = |s: &mut State, n| {
        for _ in 0..n {
            queue::add(s, queue::EXPIRY, CUT, chain_exec::handlers::ai_channels::settle_item(&first, CUT + 4 * DAY))
                .unwrap();
        }
    };
    repeat(&mut s, 4096);
    migration::begin(&mut s, &e, Mode::Index).unwrap();
    let max = migration::worst(&p.rules);
    let rec = Recorder::new(&s);
    let mut view = Overlay::new(&rec);
    assert_eq!(migration::run(&mut view, &e, max - 1).unwrap(), migration::Report::default());
    assert!(view.diff().is_empty() && rec.keys().is_empty());
    let mut n = 0;
    let mut max_used = 0;
    let mut nblocks = 0;
    let mut enrolled = 0;
    let mut steps = 0;
    let mut peak = 0;
    let mut peak_bytes = 0;
    let mut appended = false;
    while migration::pending(&s).unwrap() {
        let r = block(&mut s, &e, u64::MAX);
        assert!(r.steps > 0 && r.work <= migration::LIMIT);
        peak = peak.max(r.reads);
        peak_bytes = peak_bytes.max(r.bytes);
        steps += r.steps;
        enrolled += r.indexed;
        n += r.work;
        nblocks += 1;
        if enrolled == 2 && !appended {
            // Same bucket, queued after the high-water mark was captured.
            appended = true;
            repeat(&mut s, 2048);
        }
        if nblocks == 5 {
            s = restore(&s);
        }
        max_used = max_used.max(r.work);
        assert!(nblocks < 1000);
    }
    assert_eq!(enrolled, 2);
    assert_eq!(read_total(&s, &p.currency_asset, &address_word(&payer.address())), 4 * ONE);
    assert_eq!(queue::head(&s, queue::EXPIRY).unwrap().pending, 6146);
    assert!(steps < 4600);
    println!("backlog {nblocks} blocks {steps} steps {n} RU max {max_used} RU max reads {peak} max changed bytes {peak_bytes}");
}

fn register_supply(s: &mut State, cur: B32, owner: B32, provider: B32) {
    use chain_exec::numbers;
    numbers::assign(s, numbers::kind::ASSET, &[0; 32], &cur, 1).unwrap();
    for id in [owner, provider] {
        numbers::assign(s, numbers::kind::ADDRESS, &[0; 32], &id, 1).unwrap();
    }
    typed::put(
        s,
        &keys::asset(&cur),
        &typed::Asset {
            kind: 1,
            decimals: 18,
            issued: 2000 * ONE,
            cap: chain_econ::SUPPLY_CAP,
            symbol: "$fake6529".into(),
            ..Default::default()
        },
    )
    .unwrap();
}

#[test]
fn an_incomplete_index_never_blocks_switch_or_credits_retired_channels() {
    use chain_exec::switch;
    let (mut s, who, payer, _, _) = fixture();
    let mut r = Rules::rule19_devnet(NETWORK);
    r.issuance_start_day = 100;
    let p = Params::lone(r.clone());
    let cur = p.currency_asset;
    let mut e = Env {
        params: &p,
        block: Block { height: 10, time_ms: CUT },
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    let owner = address_word(&payer.address());
    let provider = address_word(&who.address());
    register_supply(&mut s, cur, owner, provider);
    migration::begin(&mut s, &e, Mode::Index).unwrap();
    for _ in 0..8 {
        step(&mut s, &e);
        if read_total(&s, &cur, &owner) > 0 {
            break;
        }
    }
    assert_eq!(read_total(&s, &cur, &owner), 2 * ONE);
    assert!(migration::pending(&s).unwrap());
    let day = (CUT / DAY) as u32 + 1;
    let next = Rules {
        version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION,
        min_tx_rule_version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION,
        currency_asset: chain_tx::ids::asset_6529(),
        issuance_start_day: day,
        system_chunk_items: 1,
        ..r.clone()
    };
    let q = Params::lone(next.clone());
    let prev = Rules { version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION - 1, ..r.clone() };
    let mut copy = restore(&s);
    for st in [&mut s, &mut copy] {
        let c = switch::step(st, &prev, &next, day, 11).unwrap().cursor;
        // At one position per block even empty award days and future queue
        // buckets take a block each. Allow the three indexed records,
        // addresses, pools, both settlement positions and phase transitions.
        let bound = u64::from(day - c.from_day) + (c.queue_to - c.queue_from + 1) + 16;
        e.params = &q;
        e.block.time_ms = day as u64 * DAY;
        let roots = st.roots();
        assert_eq!(block(st, &e, 0), migration::Report::default());
        assert_eq!(roots, st.roots());
        let result = block(st, &e, migration::LIMIT);
        assert!(result.finished && result.indexed == 0);
        assert!(!migration::pending(st).unwrap());
        for i in 1..=bound {
            let before = st.roots();
            let d = switch::deletion_in(st, 100_000_000, &q).unwrap().unwrap();
            assert_ne!(before, st.roots());
            assert_eq!(d.finished, switch::cursor(st).unwrap().is_none());
            if d.finished {
                println!("retirement {i} single-position blocks (bound {bound})");
                break;
            }
        }
        assert!(switch::cursor(st).unwrap().is_none());
        assert_eq!(read_total(st, &cur, &owner), 0);
        assert_eq!(bond(st, &provider, &cur).unwrap().exposure, 0);
        let asset = || keys::asset(&cur);
        let before = typed::get::<typed::Asset, _>(st, &asset()).unwrap().burned;
        e.block.time_ms = CUT + 6 * DAY;
        settle(st, &e);
        let after = typed::get::<typed::Asset, _>(st, &asset()).unwrap().burned;
        assert_eq!(after - before, 4 * ONE);
        assert_eq!(after, 2000 * ONE);
        assert_eq!(money::balance(st, H::Address, &owner, &q.currency_asset).unwrap(), 0);
    }
    assert_eq!(s.roots(), copy.roots());
}

fn schedule_at_cut() -> (chain_tx::schedule::Schedule, Params, u64, u64) {
    use chain_tx::schedule::{Entry, Schedule};
    let mut rows = chain_tx::schedule::released_through_eighteen();
    let prior = Schedule::new(rows.clone(), NETWORK);
    let last = rows.last().unwrap();
    let rules = prior.rules_at(last.activation_slot).unwrap();
    let slot = last.activation_slot + DAY / u64::from(rules.slot_ms);
    let t = last.activation_time_ms + DAY;
    rows.push(Entry::new(19, Rules::draft_entry(), slot, t));
    let schedule = Schedule::rule19_devnet(rows, NETWORK);
    assert!(schedule.check().is_empty());
    let p = Params {
        activation_day: (t / DAY) as u32,
        epochs: chain_exec::params::EpochClock::of(&schedule).unwrap(),
        rules: schedule.rules_at(slot).unwrap().clone(),
    };
    (schedule, p, slot, t)
}

fn parent_mix(s: &mut State) {
    typed::put(
        s,
        &keys::randao_state(),
        &typed::RandaoState { mix: [0xdd; 32], last_epoch: 0, oldest_epoch: 0, genesis_mix: [0xee; 32] },
    )
    .unwrap();
}

#[test]
fn system_runs_index_only_after_ordinary_work() {
    use chain_exec::{consensus::Cx8, system};
    let (schedule, p, slot, t) = schedule_at_cut();
    let cx = Cx8::bare(&schedule, slot);
    let mut s = State::new();
    parent_mix(&mut s);
    let mut env = Env {
        params: &p,
        block: Block { height: 10, time_ms: t },
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    migration::begin(&mut s, &env, Mode::Index).unwrap();
    for _ in 0..80 {
        queue::add(
            &mut s,
            queue::EXPIRY,
            t - DAY,
            chain_exec::handlers::ai_channels::settle_item(&[0x45; 32], t - DAY),
        )
        .unwrap();
    }
    let budget = p.system_work_ru();
    let a = system::run_with_budget(&mut s, &env, &cx, budget).unwrap();
    assert!(a.queue.work > 0);
    assert_eq!(a.payment_migration.work, 0);
    assert!(migration::pending(&s).unwrap());
    println!(
        "system budget {budget} prior {} market {} migration {}",
        a.used(),
        a.market.work,
        a.payment_migration.work
    );
    for sl in slot + 1..=slot + 5 {
        env.block.height += 1;
        env.block.time_ms += u64::from(p.slot_ms);
        let cx = Cx8::bare(&schedule, sl);
        let b = system::run_with_budget(&mut s, &env, &cx, budget).unwrap();
        if b.payment_migration.steps != 0 {
            assert!(b.used() <= budget);
            assert!(b.payment_migration.finished);
            break;
        }
    }
    assert!(!migration::pending(&s).unwrap());
}

// Both lanes run the actual system hook and real ORDER_END items for
// orders already gone. No cancellation, price, or scheduling rule changes.
// The alternative books one item only while MARKET is saturated and the
// older expiry work has cleared. A full-budget control checks every earlier
// maintenance step still does exactly the same work on those blocks.
#[test]
fn market_pressure_defers_index_and_bounded_reservation_resumes() {
    use chain_exec::{consensus::Cx8, handlers::market::order_end_item, system};
    use chain_tx::work::market::ORDER_END_RUN;

    let (schedule, p, slot, t) = schedule_at_cut();
    let (mut base, who, payer, first, second) = fixture_at(t - DAY);
    parent_mix(&mut base);
    let provider = address_word(&who.address());
    let owner = address_word(&payer.address());
    let cur = p.currency_asset;
    let cursor = |s: &State| s.get(&[0xe1, 0x35]).unwrap();
    let business = |s: &State| {
        let mut watched = vec![
            key(0x1215, &cur, &provider),
            key(0x1213, &cur, &owner),
            keys::balance(H::Address, &owner, &cur),
            keys::balance(H::Address, &provider, &cur),
        ];
        for id in [first, second] {
            watched.push(keys::channel(&id));
            watched.push(keys::balance(H::Channel, &id, &cur));
            watched.push(key(0x1216, &cur, &id));
        }
        watched.iter().map(|k| s.get(k).unwrap()).collect::<Vec<_>>()
    };
    let held = HeldLists::new();
    let frame = |n: u64| Block { height: 10 + n, time_ms: t + n * u64::from(p.slot_ms) };
    let first_frame = Env { params: &p, block: frame(0), tdh: &held, entry_ordinal: &EntryOrdinal::new() };
    migration::begin(&mut base, &first_frame, Mode::Index).unwrap();
    for _ in 0..80 {
        queue::add(
            &mut base,
            queue::EXPIRY,
            t - DAY,
            chain_exec::handlers::ai_channels::settle_item(&[0x45; 32], t - DAY),
        )
        .unwrap();
    }
    let normal = p.system_work_ru();
    let worst = migration::worst(&p.rules);
    let ordinary =
        system::run_with_budget(&mut base.fork(), &first_frame, &Cx8::bare(&schedule, slot), normal).unwrap();
    assert_eq!(ordinary.payment_migration, migration::Report::default());
    assert!(ordinary.queue.work > 0 && ordinary.used() < normal);
    // Leave just one RU after the other work for the initial stress case.
    let tight = ordinary.used() + 1;
    for i in 0..800u32 {
        let mut order = [0x5e; 32];
        order[..4].copy_from_slice(&i.to_be_bytes());
        queue::add(&mut base, queue::MARKET, t - DAY, order_end_item(&order, t - DAY)).unwrap();
    }
    let trial = |reserve: bool| {
        let tag = if reserve { "E135_RESERVE" } else { "E135" };
        let mut s = base.fork();
        let mut market_items = 0;
        let mut enrolled = 0;
        let mut overlap = false;
        let mut blocked = 0;
        for n in 0..100 {
            let env = Env { block: frame(n), params: &p, tdh: &held, entry_ordinal: &EntryOrdinal::new() };
            let sl = slot + n;
            let cx = Cx8::bare(&schedule, sl);
            let budget = if n == 0 { tight } else { normal };
            let old = cursor(&s);
            let snapshot = business(&s);
            let market_pending = queue::head(&s, queue::MARKET).unwrap().pending;
            let book = reserve
                && queue::head(&s, queue::EXPIRY).unwrap().pending == 2
                && market_pending * ORDER_END_RUN > budget;
            let mut control = s.fork();
            let allowance = if book { worst } else { 0 };
            let run = system::run_with_budget(&mut s, &env, &cx, budget - allowance).unwrap();
            let prior = run.used() - run.payment_migration.work;
            let market = run.market.work;
            market_items += run.market.ran.len();
            assert_eq!(market, run.market.ran.len() as u64 * ORDER_END_RUN);
            if n == 0 {
                assert_eq!(market, ORDER_END_RUN);
                assert_eq!(prior, tight - 1 + ORDER_END_RUN);
                assert_eq!(system::SystemRun { market: Default::default(), ..run.clone() }, ordinary);
            }
            let mut m = run.payment_migration;
            if book {
                let control_env = Env { block: frame(n), params: &p, tdh: &held, entry_ordinal: &EntryOrdinal::new() };
                let full = system::run_with_budget(&mut control, &control_env, &cx, budget).unwrap();
                assert_eq!(m, migration::Report::default());
                assert_eq!(full.payment_migration, m);
                assert!(full.market.work > market && market > 0);
                assert_eq!(system::SystemRun { market: run.market.clone(), ..full }, run);
                // Never borrow a second first-item exception.
                assert!(budget.saturating_sub(prior) >= worst);
                m = block(&mut s, &env, allowance);
                assert_eq!(m.steps, 1);
                overlap = true;
            }
            let pending = migration::pending(&s).unwrap();
            let cursor_same = cursor(&s) == old;
            let business_same = business(&s) == snapshot;
            if budget.saturating_sub(prior) < worst {
                assert_eq!(m, migration::Report::default());
                assert!(pending && cursor_same && business_same);
                blocked += 1;
            } else {
                assert!(m.steps > 0 && m.work <= migration::LIMIT && prior + m.work <= budget);
                assert!(!cursor_same);
                assert_eq!(
                    m.work,
                    m.steps * 10_300 + m.reads * p.rules.prices().read() + m.bytes * u64::from(p.state_ru_per_byte)
                );
                assert!(m.writes >= m.steps && m.writes <= 8 * m.steps);
            }
            enrolled += m.indexed;
            println!("{tag} slot={sl} prior={prior} market={market} budget={budget} reads={} writes={} bytes={} work={} steps={} pending={} indexed={} finished={} cursor_same={} business_same={} reserved={allowance} expiry={} market_items={}",
                m.reads, m.writes, m.bytes, m.work, m.steps, u8::from(pending), m.indexed,
                u8::from(m.finished), u8::from(cursor_same), u8::from(business_same), run.queue.work, run.market.ran.len());
            if !pending {
                assert!(m.finished);
                break;
            }
            if n == 1 {
                s = restore(&s);
            }
        }
        assert!(blocked > 1);
        assert_eq!(overlap, reserve);
        assert_eq!(market_items, 800);
        assert!(!migration::pending(&s).unwrap());
        assert_eq!(enrolled, 2);
        assert_eq!(read_total(&s, &cur, &owner), 4 * ONE);
        assert_eq!(bond(&s, &provider, &cur).unwrap().exposure, 4 * ONE);
        (business(&s), blocked)
    };
    let (standard, stalled) = trial(false);
    let (reserved, fewer) = trial(true);
    assert_eq!(standard, reserved);
    assert!(fewer < stalled);
}

// A finite but continuously due MARKET backlog straddles the real
// preview schedule's boundary at the switch. Neither the old index nor its
// cleanup gets a turn during these eight consecutive system runs.
#[test]
fn signed_funding_recovers_at_switch_before_delayed_index_cleanup() {
    use chain_exec::{consensus::Cx8, fees::fee_pool, handlers::market::order_end_item, switch, system};
    use chain_tx::schedule::{Entry, Schedule};

    let (prior, p, _, cut) = schedule_at_cut();
    let slot_ms = u64::from(p.slot_ms);
    let mut rows = prior.entries().to_vec();
    let (boundary, at) = chain_tx::schedule::rows_to_switch(&mut rows, DAY / slot_ms);
    let day = (at / DAY) as u32;
    let old = p.currency_asset;
    let new = chain_tx::ids::asset_6529();
    let mut next = p.rules.clone();
    next.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    next.issuance_start_day = day;
    next.currency_asset = new;
    let previous = p.rules.params();
    let changed = next.params().into_iter().filter(|v| !previous.contains(v)).collect();
    rows.push(Entry::new(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, changed, boundary, at));
    let schedule = Schedule::rule19_devnet(rows, NETWORK);
    assert!(schedule.check().is_empty());
    let q = Params {
        activation_day: p.activation_day,
        epochs: chain_exec::params::EpochClock::of(&schedule).unwrap(),
        rules: schedule.rules_at(boundary).unwrap().clone(),
    };
    let before_switch = chain_tx::schedule::rules_before_switch(&p.rules);
    assert_eq!(schedule.rules_at(boundary - 1), Some(&before_switch));
    let pb = Params { rules: before_switch.clone(), ..p.clone() };
    assert_eq!((q.rules.version, q.currency_asset), (chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, new));
    let (mut s, who, payer, first, second) = fixture_at(cut - DAY);
    let owner = address_word(&payer.address());
    let provider = address_word(&who.address());
    register_supply(&mut s, old, owner, provider);
    parent_mix(&mut s);
    let held = HeldLists::new();
    let e =
        Env { params: &p, block: Block { height: 10, time_ms: cut }, tdh: &held, entry_ordinal: &EntryOrdinal::new() };
    // A duplicate of the first channel's original settlement must be inert.
    let due = typed::get::<typed::Channel, _>(&s, &keys::channel(&first)).unwrap().settle_at;
    queue::add(&mut s, queue::EXPIRY, cut, chain_exec::handlers::ai_channels::settle_item(&first, due)).unwrap();
    migration::begin(&mut s, &e, Mode::Index).unwrap();
    for _ in 0..8 {
        step(&mut s, &e);
        if read_total(&s, &old, &owner) != 0 {
            break;
        }
    }
    assert_eq!(read_total(&s, &old, &owner), 2 * ONE);
    let checkpoint = [0xe1u8, 0x35];
    let frozen = s.get(&checkpoint).unwrap().unwrap();
    for i in 0..1200u32 {
        let mut order = [0xa5; 32];
        order[..4].copy_from_slice(&i.to_be_bytes());
        queue::add(&mut s, queue::MARKET, cut - DAY, order_end_item(&order, cut - DAY)).unwrap();
    }

    let asset = |s: &State, id: &B32| typed::get::<typed::Asset, _>(s, &keys::asset(id)).unwrap();
    let balance = |s: &State, h, id: &B32, currency: &B32| money::balance(s, h, id, currency).unwrap();
    let conservation = |s: &State, id: &B32, deposit: &B32| {
        let a = asset(s, id);
        let wallets = balance(s, H::Address, &owner, id) + balance(s, H::Address, &provider, id);
        let locked = balance(s, H::Channel, &first, id)
            + balance(s, H::Channel, &second, id)
            + balance(s, H::PayerDeposit, deposit, id);
        let fees = balance(s, H::System, &fee_pool(), id);
        assert_eq!(a.issued, a.burned + wallets + locked + fees);
    };
    let mut deposit = [0; 32];
    for sl in boundary - 4..boundary + 4 {
        let height = 11 + sl - (boundary - 4);
        let now = schedule.slot_start_ms(sl).unwrap();
        if sl == boundary {
            assert_eq!(now, at);
            switch::step(&mut s, &before_switch, &q.rules, day, height).unwrap();
            // Explicit synthetic issuance for this buyer. No value is
            // converted or taken from the old supply at the boundary.
            let mut a = asset(&s, &new);
            assert_eq!((a.issued, a.burned), (0, 0));
            assert_eq!(balance(&s, H::Address, &owner, &new), 0);
            a.issued = 10 * ONE;
            typed::put(&mut s, &keys::asset(&new), &a).unwrap();
            money::credit(&mut s, H::Address, &owner, &new, a.issued).unwrap();
        }
        let params = if sl < boundary { &pb } else { &q };
        let env =
            Env { params, block: Block { height, time_ms: now }, tdh: &held, entry_ordinal: &EntryOrdinal::new() };
        let rec = Recorder::new(&s);
        let mut overlay = Overlay::new(&rec);
        let budget = params.system_work_ru();
        let run = system::run_with_budget(&mut overlay, &env, &Cx8::bare(&schedule, sl), budget).unwrap();
        let diff = overlay.into_diff();
        let reads = rec.keys();
        assert!(!reads.contains(&checkpoint[..]) && !diff.contains_key(&checkpoint[..]));
        assert_eq!(run.payment_migration, migration::Report::default());
        assert!(run.market.work > 0 && budget.saturating_sub(run.used()) < migration::worst(&params.rules));
        s.apply(&diff).unwrap();
        let waiting = queue::head(&s, queue::MARKET).unwrap().pending;
        assert!(waiting > 0);
        println!("SWITCH_PRESSURE slot={sl} rule={} prior={} market={} budget={budget} market_pending={waiting} distinct_reads={} writes={} cursor_read=0 migration=0",params.rules.version,run.used(),run.market.work,reads.len(),diff.len());
        if sl + 1 == boundary {
            let before = balance(&s, H::Address, &owner, &old);
            expect_tx(&mut s, &env, &payer, 2, 0x1018, funding_at(&old, &provider, ONE, now), chain_tx::codes::STATUS);
            assert!(balance(&s, H::Address, &owner, &old) < before);
            assert_eq!(read_total(&s, &old, &owner), 2 * ONE);
        }
        if sl == boundary {
            assert!(switch::under_way(&s).unwrap() && migration::pending(&s).unwrap());
            let tx = send(&mut s, &env, &payer, 3, 0x1018, funding_at(&new, &provider, 2 * ONE, now));
            deposit = chain_tx::ids::object_id(&tx, 0, 0x120b);
            assert_eq!(read_total(&s, &new, &owner), 2 * ONE);
            assert_eq!(balance(&s, H::PayerDeposit, &deposit, &new), 2 * ONE);
            let fee = balance(&s, H::System, &fee_pool(), &new);
            assert!(fee > 0);
            let wallet = balance(&s, H::Address, &owner, &new);
            assert_eq!(wallet + fee + 2 * ONE, 10 * ONE);
            println!(
                "SWITCH_FUND slot={sl} pending=1 retirement=1 issued={} wallet={wallet} fee={fee} deposit={}",
                asset(&s, &new).issued,
                balance(&s, H::PayerDeposit, &deposit, &new)
            );
            s = restore(&s);
        }
        assert_eq!(s.get(&checkpoint).unwrap().unwrap(), frozen);
        conservation(&s, &old, &deposit);
        if sl >= boundary {
            conservation(&s, &new, &deposit);
        }
    }

    let mut copy = restore(&s);
    for st in [&mut s, &mut copy] {
        let mut cleanup = None;
        let mut last_height = 18;
        // Let the scheduler, not the test, decide the first slot with room
        // to clear E135. The old asset walk uses its own earlier phase.
        for offset in 4..128 {
            let sl = boundary + offset;
            last_height += 1;
            let env = Env {
                params: &q,
                block: Block { height: last_height, time_ms: schedule.slot_start_ms(sl).unwrap() },
                tdh: &held,
                entry_ordinal: &EntryOrdinal::new(),
            };
            let budget = q.system_work_ru();
            let run = system::run_with_budget(st, &env, &Cx8::bare(&schedule, sl), budget).unwrap();
            let m = run.payment_migration;
            let room = budget.saturating_sub(run.used() - m.work);
            if cleanup.is_none() {
                if room < migration::worst(&q.rules) {
                    assert_eq!(m, migration::Report::default());
                    assert_eq!(st.get(&checkpoint).unwrap().unwrap(), frozen);
                } else {
                    assert!(m.finished && m.indexed == 0 && m.work <= room);
                    assert_eq!((m.reads, m.writes), (1, 1));
                    assert!(!migration::pending(st).unwrap());
                    cleanup = Some(m);
                    println!(
                        "SWITCH_CLEANUP slot={sl} room={room} work={} reads={} writes={}",
                        m.work, m.reads, m.writes
                    );
                }
            }
            conservation(st, &old, &deposit);
            conservation(st, &new, &deposit);
            if cleanup.is_some()
                && !switch::under_way(st).unwrap()
                && queue::head(st, queue::MARKET).unwrap().pending == 0
            {
                break;
            }
        }
        let cleanup = cleanup.expect("cleanup resumes after market saturation");
        assert!(!switch::under_way(st).unwrap());
        assert_eq!(queue::head(st, queue::MARKET).unwrap().pending, 0);
        assert_eq!(asset(st, &old).burned, 1996 * ONE);
        assert_eq!(read_total(st, &old, &owner), 0);
        let mut expiry = Env {
            params: &q,
            block: Block { height: last_height + 1, time_ms: due + DAY },
            tdh: &held,
            entry_ordinal: &EntryOrdinal::new(),
        };
        for expected in [2 * ONE, 2 * ONE, 0] {
            let before = asset(st, &old).burned;
            replay(st, |view| {
                let mut o = Overlay::new(view);
                let run = items::run_queue(&mut o, &expiry, 1, q.system_work_ru()).unwrap();
                assert_eq!(run.ran.len(), 1);
                (run, o.into_diff())
            });
            let delta = asset(st, &old).burned - before;
            assert_eq!(delta, expected);
            conservation(st, &old, &deposit);
            conservation(st, &new, &deposit);
            println!(
                "SWITCH_EXPIRY burn={delta} burned={} deposit={} cleanup_reads={} cleanup_writes={}",
                asset(st, &old).burned,
                balance(st, H::PayerDeposit, &deposit, &new),
                cleanup.reads,
                cleanup.writes
            );
            expiry.block.height += 1;
            expiry.block.time_ms += slot_ms;
        }
        assert_eq!(asset(st, &old).burned, 2000 * ONE);
        assert_eq!(asset(st, &new).burned, 0);
        assert_eq!(balance(st, H::PayerDeposit, &deposit, &new), 2 * ONE);
        println!("SWITCH_CONSERVATION old_issued={} old_burned={} new_issued={} new_burned={} new_wallet={} new_fees={} new_deposit={}",
            asset(st,&old).issued,asset(st,&old).burned,asset(st,&new).issued,asset(st,&new).burned,
            balance(st,H::Address,&owner,&new),balance(st,H::System,&fee_pool(),&new),balance(st,H::PayerDeposit,&deposit,&new));
        assert_eq!(read_total(st, &new, &owner), 2 * ONE);
        assert_eq!(queue::head(st, queue::EXPIRY).unwrap().pending, 0);
    }
    assert_eq!(s.roots(), copy.roots());
}

// One funded order per scheduled slot. The starting inventory and
// provider are fixtures. Only signed operations may populate the queues.
#[test]
fn admitted_orders_delay_one_index_turn() {
    use chain_exec::{
        consensus::Cx8,
        fees::fee_pool,
        handlers::{market, nft},
        system,
        typed::{Holding, MakerOrders, NftClass, Nonce, Order, Owned, Work},
    };
    use chain_tx::{
        ids,
        market_ops::{side, OrderCreate},
        nft_ops as no,
        schedule::Schedule,
        work::market::ORDER_END_RUN,
    };

    const ART: B32 = [0x87; 32];
    const COUNT: u64 = 84;
    let (schedule, mut p, cut, t) = schedule_at_cut();
    let prior = Schedule::new(chain_tx::schedule::released_through_eighteen(), NETWORK);
    assert!(prior.check().is_empty());
    assert_eq!(t % DAY, 0);
    assert_eq!(queue::BUCKET_MS, DAY);
    let bucket = t / DAY - 1;
    p.activation_day = (prior.entries()[0].activation_time_ms / DAY) as u32;
    let old = Params {
        rules: prior.rules_at(cut - 1).unwrap().clone(),
        activation_day: p.activation_day,
        epochs: chain_exec::params::EpochClock::of(&prior).unwrap(),
    };
    assert_eq!((old.version, p.version), (18, 19));
    assert!(old.runs(0x140c, 1) && old.runs(0x1010, 1));
    assert!(COUNT <= u64::from(old.max_open_orders_per_maker));
    let cur = p.currency_asset;
    assert_eq!(old.currency_asset, cur);
    let mut s = State::new();
    let (who, payer) = seed(&mut s, cur);
    parent_mix(&mut s);
    let maker = address_word(&payer.address());
    let provider = address_word(&who.address());
    let bought = t - DAY;
    let work = Work {
        status: Work::OPEN,
        birth_currency: cur,
        born_ms: bought,
        maker: [0x28; 32],
        creators: vec![[0x28; 32]],
        accepted: 1,
        class_count: 1,
        mutability: no::mutability::FROZEN,
        conservation_tier: no::tier::CONSERVATION_WAIVED,
        rights: no::Rights { basis: 1, ..Default::default() },
        content_root: [0x22; 32],
        manifest_hash: [0x23; 32],
        ..Default::default()
    };
    let class = NftClass {
        role: no::role::EDITION,
        numbering: no::numbering::NONE,
        variation: no::variation::IDENTICAL,
        supply_rule: no::supply::FIXED,
        binding: no::binding::FREE,
        gift_rule: no::gift::FREE,
        cap: COUNT,
        minted: COUNT,
        ..Default::default()
    };
    let inventory = Holding { quantity: COUNT, last_update_ms: bought, avg_acquired_ms: bought, ..Default::default() };
    let owned = Owned { quantity: COUNT.into(), last_update_ms: bought, avg_acquired_ms: bought, ..Default::default() };
    let hk = keys::holding(&ART, 1, &maker);
    let ok = keys::owned(Owned::WORK, &ART, &maker);
    typed::put(&mut s, &keys::work(&ART), &work).unwrap();
    typed::put(&mut s, &keys::nft_class(&ART, 1), &class).unwrap();
    typed::put(&mut s, &hk, &inventory).unwrap();
    typed::put(&mut s, &ok, &owned).unwrap();

    let share = no::Share { recipient_kind: no::recipient::ADDRESS, recipient: provider, bps: 10_000 };
    let split = typed::Split { shares: vec![share] };
    for kind in [no::split::PRIMARY, no::split::RESALE] {
        typed::put(&mut s, &keys::split(&ART, kind), &split).unwrap();
    }
    let nonce = |v: &State| typed::get::<Nonce, _>(v, &keys::nonce(&[0; 32], &maker, 0)).unwrap().next;
    let wallet = |v: &State| money::balance(v, H::Address, &maker, &cur).unwrap();
    let pool = |v: &State| money::balance(v, H::System, &fee_pool(), &cur).unwrap();
    let opened = |v: &State| u64::from(typed::get::<MakerOrders, _>(v, &keys::maker_orders(&maker)).unwrap().open);
    let locked = |v: &State| typed::get::<Holding, _>(v, &hk).unwrap().locked;
    assert_eq!((nonce(&s), opened(&s), locked(&s), pool(&s)), (0, 0, 0, 0));
    let funds = wallet(&s);
    let held = HeldLists::new();
    let start = cut - COUNT - 2;
    let block_at = |sl: u64| Block { height: 10 + sl - start, time_ms: schedule.slot_start_ms(sl).unwrap() };
    let expires = t - 1;
    let order = OrderCreate {
        side: side::SELL,
        work_id: ART,
        class_index: 1,
        quantity: 1,
        unit_price: ONE,
        end_unit_price: ONE,
        pay_asset: cur,
        expires_ms: expires,
        bind: market::work_bind(&ART, &work),
        ..Default::default()
    };
    let mut short = None;
    let mut listed = Vec::new();
    let mut channels = Vec::new();
    for sl in start..cut {
        let env = Env { params: &old, block: block_at(sl), tdh: &held, entry_ordinal: &EntryOrdinal::new() };
        let now = env.block.time_ms;
        assert_eq!(prior.slot_start_ms(sl), Some(now));
        assert_eq!(now / DAY, bucket);
        assert_eq!(schedule.rules_at(sl), Some(&old.rules));
        let before = system::run_with_budget(&mut s, &env, &Cx8::bare(&prior, sl), old.system_work_ru()).unwrap();
        assert!(before.market.ran.is_empty() && before.queue.ran.is_empty());
        assert_eq!(before.payment_migration, migration::Report::default());
        let n = sl - start;
        assert_eq!(nonce(&s), n);
        let cash = wallet(&s);
        let fees = pool(&s);
        let deposit = if n < 2 {
            let op = chain_tx::ops::Op::ChannelOpen(ChannelOpen {
                provider,
                amount: 2 * ONE,
                expires_at: t + 3 * DAY,
                key_type: 2,
                key: SessionKey::from_seed(b"admitted channel").public_key(),
            });
            let fields = op.to_value().as_struct().unwrap().to_vec();
            channels.push(channel_id(&send(&mut s, &env, &payer, n, 0x1010, fields)));
            2 * ONE
        } else {
            let seq = n - 2;
            assert!(expires > now && expires - now <= old.max_order_ms);
            assert_eq!((opened(&s), locked(&s)), (seq, seq));
            if seq == 0 {
                let mut denied = s.fork();
                expect_tx(&mut denied, &env, &who, 0, 0x140c, order.to_fields(), chain_tx::codes::INSUFFICIENT_HOLDING);
                assert_eq!(queue::head(&denied, queue::MARKET).unwrap().pending, 0);
                assert_eq!(locked(&denied), 0);
                assert!(pool(&denied) > fees);
                println!("ADMIT_DENIED nonce=0 code={} pending=0 locked=0", chain_tx::codes::INSUFFICIENT_HOLDING);
            }
            if sl + 1 == cut {
                short = Some(s.fork());
            }
            let txid = send(&mut s, &env, &payer, n, 0x140c, order.to_fields());
            let id = ids::object_id(&txid, 0, keys::family::ORDER);
            let saved = typed::get::<Order, _>(&s, &keys::order(&id)).unwrap();
            assert_eq!((saved.maker, saved.quantity, saved.expires_ms, saved.bind), (maker, 1, expires, order.bind));
            assert_eq!(queue::item(&s, queue::MARKET, bucket, seq).unwrap(), market::order_end_item(&id, expires));
            assert_eq!((opened(&s), locked(&s)), (seq + 1, seq + 1));
            assert_eq!(queue::head(&s, queue::MARKET).unwrap().pending, seq + 1);
            listed.push(id);
            0
        };
        let fee = pool(&s) - fees;
        assert!(fee > 0);
        assert_eq!(cash, wallet(&s) + deposit + fee);
        assert_eq!(nonce(&s), n + 1);
        println!(
            "ADMIT slot={sl} now={now} nonce={n} deposit={deposit} fee={fee} wallet={} pool={} orders={}",
            wallet(&s),
            pool(&s),
            listed.len()
        );
    }
    let budget = p.system_work_ru();
    let worst = migration::worst(&p.rules);
    let trial = |mut state: State, count: u64| {
        assert_eq!(nonce(&state), count + 2);
        let cash = wallet(&state);
        let fees = pool(&state);
        assert_eq!(funds, cash + fees + 4 * ONE);
        assert_eq!(queue::head(&state, queue::EXPIRY).unwrap().pending, 2);
        assert!(queue::next_due(&mut state.fork(), queue::MARKET, expires).unwrap().is_none());
        let env = Env { params: &p, block: block_at(cut), tdh: &held, entry_ordinal: &EntryOrdinal::new() };
        let checkpoint = state.get(&[0xe1, 0x35]).unwrap();
        assert_eq!(checkpoint, None);
        // Absent is not complete, even when no system step fits.
        let hold = |st: &State, at: &Env<'_>| {
            let mut probe = st.fork();
            let before = wallet(st);
            expect_tx(
                &mut probe,
                at,
                &payer,
                count + 2,
                0x1018,
                funding_at(&cur, &provider, ONE, at.block.time_ms),
                chain_tx::codes::STATUS,
            );
            assert_eq!(nonce(&probe), count + 3);
            assert_eq!(before - wallet(&probe), pool(&probe) - pool(st));
            assert!(wallet(&probe) < before);
            let charge = before - wallet(&probe);
            println!(
                "HOLD count={count} at={} charge={charge} nonce={} indexed={}",
                at.block.time_ms,
                nonce(&probe),
                read_total(st, &cur, &maker)
            );
            assert_eq!(read_total(&probe, &cur, &maker), read_total(st, &cur, &maker));
        };
        let run = |st: &mut State, sl| {
            let e = Env { params: &p, block: block_at(sl), tdh: &held, entry_ordinal: &EntryOrdinal::new() };
            system::run_with_budget(st, &e, &Cx8::bare(&schedule, sl), budget).unwrap()
        };
        let mut restart = restore(&state);
        let at = run(&mut state, cut);
        assert_eq!(run(&mut restart, cut), at);
        assert_eq!(state.roots(), restart.roots());
        assert_eq!(at.queue.work, 0);
        assert_eq!(at.market.ran, (0..count).map(|seq| (bucket, seq)).collect::<Vec<_>>());
        assert_eq!(at.market.work, count * ORDER_END_RUN);
        let mut root = work.provenance_root;
        for id in &listed[..count as usize] {
            assert!(state.get(&keys::order(id)).unwrap().is_none());
            root = nft::event_root(&root, market::event::UNLISTED, t, id, &maker, id, nft::class_quantity(1, 1), 0);
        }
        assert_eq!(typed::get::<Work, _>(&state, &keys::work(&ART)).unwrap().provenance_root, root);
        assert_eq!(typed::get::<Holding, _>(&state, &hk).unwrap(), inventory);
        assert_eq!(typed::get::<Owned, _>(&state, &ok).unwrap(), owned);
        assert_eq!(typed::get::<NftClass, _>(&state, &keys::nft_class(&ART, 1)).unwrap(), class);
        assert_eq!((opened(&state), queue::head(&state, queue::MARKET).unwrap().pending), (0, 0));
        let m = at.payment_migration;
        let before = at.used() - m.work - at.market.work;
        let room = budget - before - at.market.work;
        assert_eq!((budget - before - worst) / ORDER_END_RUN + 1, COUNT);
        assert!(m.work <= room);
        let unchanged = state.get(&[0xe1, 0x35]).unwrap() == checkpoint;
        hold(&state, &env);
        restart = restore(&state);
        assert_eq!(unchanged, count == COUNT);
        if unchanged {
            assert!(room < worst);
            assert_eq!(m, migration::Report::default());
        } else {
            assert!(room >= worst && m.steps > 0);
        }
        let next = run(&mut state, cut + 1);
        assert_eq!(run(&mut restart, cut + 1), next);
        assert_eq!(state.roots(), restart.roots());
        assert!(next.market.ran.is_empty() && next.used() <= budget && next.payment_migration.steps > 0);
        assert_eq!((wallet(&state), pool(&state), nonce(&state)), (cash, fees, count + 2));
        for id in &channels {
            assert_eq!(money::balance(&state, H::Channel, id, &cur).unwrap(), 2 * ONE);
        }
        let enrolled = m.indexed + next.payment_migration.indexed;
        assert_eq!(enrolled, 2);
        assert_eq!(bond(&state, &provider, &cur).unwrap().exposure, 4 * ONE);
        assert_eq!(read_total(&state, &cur, &maker), 4 * ONE);
        let at_next = Env { params: &p, block: block_at(cut + 1), tdh: &held, entry_ordinal: &EntryOrdinal::new() };
        hold(&state, &at_next);
        assert!(migration::pending(&state).unwrap());
        let mut last = cut + 1;
        let mut steps = m.steps + next.payment_migration.steps;
        let mut total = m.work + next.payment_migration.work;
        restart = restore(&state);
        while migration::pending(&state).unwrap() {
            last += 1;
            assert!(last <= cut + 400);
            let turn = run(&mut state, last);
            assert_eq!(turn, run(&mut restart, last));
            assert_eq!(state.roots(), restart.roots());
            let work = turn.payment_migration;
            assert!(turn.used() <= budget && work.steps > 0 && work.work <= migration::LIMIT);
            assert_eq!(work.indexed, 0);
            assert_eq!(read_total(&state, &cur, &maker), 4 * ONE);
            assert_eq!(bond(&state, &provider, &cur).unwrap().exposure, 4 * ONE);
            steps += work.steps;
            total += work.work;
        }
        let done = Env { params: &p, block: block_at(last), tdh: &held, entry_ordinal: &EntryOrdinal::new() };
        let mut restored = restore(&state);
        for st in [&mut state, &mut restored] {
            let old = st.roots();
            assert!(migration::begin(st, &done, Mode::Index).is_err());
            assert_eq!(st.roots(), old);
            let n = count + 2;
            send(st, &done, &payer, n, 0x1018, funding_at(&cur, &provider, 46 * ONE, done.block.time_ms));
            assert_eq!(read_total(st, &cur, &maker), 50 * ONE);
            expect_tx(st, &done, &payer, n + 1, 0x1018, funding_at(&cur, &provider, ONE, done.block.time_ms), 0x3026);
            assert_eq!(read_total(st, &cur, &maker), 50 * ONE);
            assert_eq!(nonce(st), n + 2);
            assert_eq!(wallet(st) + pool(st) + 50 * ONE, funds);
            assert_eq!(bond(st, &provider, &cur).unwrap().exposure, 4 * ONE);
        }
        assert_eq!(state.roots(), restored.roots());
        println!("MIGRATION count={count} first={} finish={} steps={steps} work={total} legacy=4 fresh=46 aggregate=50 restart=1 extra=denied",m.steps,last-cut);
        println!(
            "ADMIT_CUT slot={cut} time={t} count={count} prior={before} budget={budget} worst={worst} \
            market={} room={room} steps={} work={} next={} indexed={enrolled} fees={fees} wallet={cash} cap={} \
            nonce={} unlocked={count} restart=1",
            at.market.work,
            m.steps,
            m.work,
            next.payment_migration.steps,
            old.max_open_orders_per_maker,
            nonce(&state)
        );
        before
    };
    assert_eq!(trial(short.unwrap(), COUNT - 1), trial(s, COUNT));
}

// The activation block has no room for even a single migration step.
// A voucher is paid anyway, leaving only the actual remainder to enroll.
#[test]
fn paid_before_the_first_checkpoint_is_never_counted_twice() {
    let (mut s, who, payer, first, second) = fixture();
    let provider = address_word(&who.address());
    let owner = address_word(&payer.address());
    let p = Params::lone(Rules::rule19_devnet(NETWORK));
    let cur = p.currency_asset;
    let mut e = Env {
        params: &p,
        block: Block { height: 10, time_ms: CUT },
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };

    assert_eq!(block(&mut s, &e, migration::worst(&p.rules) - 1), migration::Report::default());
    assert!(s.get(&[0xe1, 0x35]).unwrap().is_none());
    assert!(migration::begin(&mut s, &e, Mode::Complete).is_err());
    let slot = |st: &State, id: &B32| money::balance(st, H::Channel, id, &cur).unwrap();
    let mut stalled = restore(&s);
    for (n, amount) in [(2, 0), (3, ONE)] {
        expect_tx(&mut stalled, &e, &payer, n, 0x1011, extension(&second, amount), chain_tx::codes::STATUS);
        assert_eq!(slot(&stalled, &second), 2 * ONE);
    }
    let op = chain_tx::ops::Op::ChannelOpen(ChannelOpen {
        provider,
        amount: ONE,
        expires_at: CUT + 7 * DAY,
        key_type: 2,
        key: SessionKey::from_seed(b"new voucher").public_key(),
    });
    expect_tx(
        &mut stalled,
        &e,
        &payer,
        4,
        0x1010,
        op.to_value().as_struct().unwrap().to_vec(),
        chain_tx::codes::STATUS,
    );
    expect_tx(&mut stalled, &e, &payer, 5, 0x1018, funding(&cur, &provider, ONE), chain_tx::codes::STATUS);
    assert_eq!(read_total(&stalled, &cur, &owner), 0);
    assert_eq!(bond(&stalled, &provider, &cur).unwrap().exposure, 0);
    let mut c = chain_tx::ai_channels::ChannelClaim {
        channel_id: first,
        cumulative: ONE,
        increase: ONE,
        seq: 1,
        last_receipt: [0; 32],
        issued_at: NOW,
        signature: vec![],
    };
    let hash = chain_tx::ai_channels::voucher_digest(&p.network_id, &provider, &c).unwrap();
    c.signature = SessionKey::from_seed(b"legacy voucher").sign(&hash).to_vec();
    let body = chain_tx::ops::Op::ChannelClaim(c).to_value();
    send(&mut s, &e, &who, 0, 0x1012, body.as_struct().unwrap().to_vec());

    assert_eq!(slot(&s, &first), ONE);
    assert_eq!(read_total(&s, &cur, &owner), 0);
    assert_eq!(bond(&s, &provider, &cur).unwrap().exposure, 0);
    let mut restart = restore(&s);
    let left = money::balance(&s, H::Address, &owner, &cur).unwrap();
    for state in [&mut s, &mut restart] {
        e.block.time_ms = CUT + u64::from(p.slot_ms);
        let first_step = block(state, &e, migration::worst(&p.rules));
        assert_eq!(first_step.steps, 1);
        assert!(migration::pending(state).unwrap());
        complete(state, &e);
        assert_eq!(read_total(state, &cur, &owner), 3 * ONE);
        assert_eq!(bond(state, &provider, &cur).unwrap().exposure, 3 * ONE);
        let roots = state.roots();
        let again = block(state, &e, migration::LIMIT);
        assert!(again.finished && again.indexed == 0 && again.writes == 0);
        assert_eq!(state.roots(), roots);
        e.block.time_ms = CUT + 6 * DAY;
        settle(state, &e);
        assert_eq!(slot(state, &first) + slot(state, &second), 0);
        assert_eq!(money::balance(state, H::Address, &owner, &cur).unwrap(), left + 3 * ONE);
        assert_eq!(read_total(state, &cur, &owner), 0);
        assert_eq!(bond(state, &provider, &cur).unwrap().exposure, 0);
    }
    assert_eq!(s.roots(), restart.roots());
    println!("MIGRATION_UNSTARTED open=held extension=held deposit=held paid=1 indexed=3 refunded=3 restart=1");
}

#[test]
fn reject_noncanonical_progress() {
    let (mut s, _, _, _, _) = fixture();
    let p = Params::lone(Rules::rule19_devnet(NETWORK));
    let e = Env {
        params: &p,
        block: Block { height: 10, time_ms: CUT },
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    migration::begin(&mut s, &e, Mode::Index).unwrap();
    let key = [0xe1, 0x35];
    let raw = s.get(&key).unwrap().unwrap();
    let reject = |mut bad: Vec<u8>| {
        let mut copy = restore(&s);
        copy.set(&key, std::mem::take(&mut bad)).unwrap();
        let roots = copy.roots();
        assert!(migration::pending(&copy).is_err());
        assert!(migration::run(&mut copy, &e, migration::LIMIT).is_err());
        assert_eq!(copy.roots(), roots);
    };
    for value in [0, 2, 3, 255] {
        let mut bad = raw.clone();
        bad[4] = value;
        reject(bad);
    }
    let mut bad = raw.clone();
    bad[29..].fill(0);
    reject(bad);
    reject(raw[..36].to_vec());
    complete(&mut s, &e);
    let end = s.get(&key).unwrap().unwrap();
    assert_eq!(end[4], 3);
    assert_eq!(&end[13..21], &[255; 8]);
    assert_eq!(&end[21..], &[0; 16]);
    println!("CAP cursor invalid=6 terminal=canonical");
}

#[test]
fn mixed_cap_restarts_and_isolates_payers() {
    let (mut s, who, payer, first, second) = fixture();
    let provider = address_word(&who.address());
    let owner = address_word(&payer.address());
    let p = Params::lone(Rules::rule19_devnet(NETWORK));
    let cur = p.currency_asset;
    let e = Env {
        params: &p,
        block: Block { height: 10, time_ms: CUT },
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    let op = chain_tx::ops::Op::ChannelOpen(ChannelOpen {
        provider,
        amount: 3 * ONE,
        expires_at: CUT + 7 * DAY,
        key_type: 2,
        key: SessionKey::from_seed(b"mixed voucher").public_key(),
    });
    let open = || op.to_value().as_struct().unwrap().to_vec();
    for _ in 0..8 {
        step(&mut s, &e);
        if read_total(&s, &cur, &owner) != 0 {
            break;
        }
    }
    assert_eq!(read_total(&s, &cur, &owner), 2 * ONE);
    let mut restart = restore(&s);
    for st in [&mut s, &mut restart] {
        let checkpoint = st.get(&[0xe1, 0x35]).unwrap();
        expect_tx(st, &e, &payer, 2, 0x1010, open(), chain_tx::codes::STATUS);
        expect_tx(st, &e, &payer, 3, 0x1011, extension(&second, ONE), chain_tx::codes::STATUS);
        expect_tx(st, &e, &payer, 4, 0x1018, funding(&cur, &provider, ONE), chain_tx::codes::STATUS);
        assert_eq!(st.get(&[0xe1, 0x35]).unwrap(), checkpoint);
        assert_eq!(read_total(st, &cur, &owner), 2 * ONE);
        complete(st, &e);
        assert_eq!(read_total(st, &cur, &owner), 4 * ONE);
        let third = channel_id(&send(st, &e, &payer, 5, 0x1010, open()));
        send(st, &e, &payer, 6, 0x1011, extension(&second, ONE));
        let mut f = funding(&cur, &provider, 41 * ONE);
        f[3] = N(ONE);
        let d = chain_tx::ids::object_id(&send(st, &e, &payer, 7, 0x1018, f), 0, 0x120b);
        let mut sum = 0;
        for (kind, id, n) in [
            (H::Channel, first, 2),
            (H::Channel, second, 3),
            (H::Channel, third, 3),
            (H::PayerDeposit, d, 41),
            (H::TicketReserve, d, 1),
        ] {
            let held = money::balance(st, kind, &id, &cur).unwrap();
            assert_eq!(held, n * ONE);
            sum += held;
        }
        assert_eq!(sum, 50 * ONE);
        assert_eq!(read_total(st, &cur, &owner), sum);
        let reserve = vec![Value::b32(&d), Value::b32(&cur), N(0), N(1), L(vec![]), L(vec![])];
        expect_tx(st, &e, &payer, 8, 0x1018, reserve, 0x3026);
        expect_tx(st, &e, &payer, 9, 0x1010, open(), 0x3026);
        expect_tx(st, &e, &payer, 10, 0x1011, extension(&first, ONE), 0x3026);
        assert_eq!(money::balance(st, H::TicketReserve, &d, &cur).unwrap(), ONE);
        let other = Wallet::from_seed(b"distinct AI buyer");
        let addr = address_word(&other.address());
        money::credit(st, H::Address, &addr, &cur, 1000 * ONE).unwrap();
        send(st, &e, &other, 0, 0x1018, funding(&cur, &provider, ONE));
        assert_eq!(read_total(st, &cur, &addr), ONE);
        assert_eq!(read_total(st, &cur, &owner), sum);
    }
    assert_eq!(s.roots(), restart.roots());
    println!("CAP mixed legacy=4 open=3 topup=1 deposit=41 reserve=1 extra_base_unit=refused second=1 restart=1");
}

#[test]
fn pending_conversion_still_releases_existing_deposit_and_reserve() {
    // Seed a tracked deposit from a prior payment-enabled synthetic state.
    // No transaction crosses networks. Only its state is the test preimage.
    let (mut s, who, payer, _, _) = fixture();
    let owner = address_word(&payer.address());
    let provider = address_word(&who.address());
    let old = Params::lone(Rules::rule19_devnet([0x43; 32]));
    let p = Params::lone(Rules::rule19_devnet(NETWORK));
    let cur = p.currency_asset;
    let mut e = Env {
        params: &old,
        block: Block { height: 10, time_ms: CUT },
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    let mut f = funding(&cur, &provider, 9 * ONE);
    f[3] = N(ONE);
    let d = chain_tx::ids::object_id(&send(&mut s, &e, &payer, 2, 0x1018, f), 0, 0x120b);
    assert_eq!(read_total(&s, &cur, &owner), 10 * ONE);
    e.params = &p;
    migration::begin(&mut s, &e, Mode::Index).unwrap();
    send(&mut s, &e, &payer, 3, 0x1019, vec![Value::b32(&d)]);
    let mut restart = restore(&s);
    e.block.time_ms += 7 * DAY;
    e.block.height += 1;
    let total = |state: &State| {
        money::balance(state, H::Address, &owner, &cur).unwrap()
            + money::balance(state, H::System, &chain_exec::fees::fee_pool(), &cur).unwrap()
    };
    for st in [&mut s, &mut restart] {
        let before = total(st);
        send(st, &e, &payer, 4, 0x101a, vec![Value::b32(&d)]);
        assert_eq!(total(st), before + 10 * ONE);
        assert_eq!(read_total(st, &cur, &owner), 0);
        assert_eq!(money::balance(st, H::PayerDeposit, &d, &cur).unwrap(), 0);
        assert_eq!(money::balance(st, H::TicketReserve, &d, &cur).unwrap(), 0);
        assert!(migration::pending(st).unwrap());
        settle(st, &e);
        assert_eq!(total(st), before + 14 * ONE);
        assert!(migration::pending(st).unwrap());
        complete(st, &e);
        assert_eq!(read_total(st, &cur, &owner), 0);
    }
    assert_eq!(s.roots(), restart.roots());
    println!("CAP held withdrawal=9 reserve=1 refunds=4 restart=1");
}
