//! Independent conservation checks for the synthetic Rule 19 to 20 preview.
//! Count the full balance tree, including any unexpected recipients.
use chain_exec::{
    fees,
    handlers::{ai_channels, ai_payments, escrow, sponsor},
    money, numbers, settle, switch,
    tdh::HeldLists,
    typed::{
        self, Asset, Balance, Capability, Care, Channel, Escrow, FeeMarket, FeeShare, FeeShares, GrantBudget,
        SponsorAllowance,
    },
    Block, EntryOrdinal, Env, Params,
};
use chain_state::{
    keys::{self, HolderKind as H},
    records,
    state::{StateView, StateWrite},
    State,
};
use chain_tx::{
    hash::{address_word, B32, ZERO32},
    ids::{asset_6529 as new, asset_fake6529 as old},
    ops::budget,
    rules::Rules,
};

const P: B32 = [10; 32];
const E: B32 = [11; 32];
const S: B32 = [12; 32];
const C: B32 = [13; 32];
const G: B32 = [14; 32];
const DUE: u64 = 102 * 86400000;
const PRIOR: u128 = 37;

fn asset(s: &State, id: B32) -> Asset {
    typed::get(s, &keys::asset(&id)).unwrap()
}

fn audit(s: &State, expected: u128) {
    let mut sums = [0u128; 2];
    for (key, value) in s.entries().unwrap() {
        if (key.starts_with(&[0xe1, 0x43]) || key.starts_with(&[0xe1, 0x47])) && key[2..34] == old() {
            sums[0] += u128::from_be_bytes(value[value.len() - 16..].try_into().unwrap());
        }
        if key.starts_with(&keys::family::BALANCE.to_be_bytes()) {
            let i = if key.ends_with(&old()) {
                0
            } else {
                assert!(key.ends_with(&new()));
                1
            };
            let b = typed::from_value::<Balance>(&value).unwrap();
            assert_ne!(b.amount, 0);
            sums[i] = sums[i].checked_add(b.amount).unwrap();
        }
    }
    let a = asset(s, old());
    assert_eq!(a.burned, expected);
    assert_eq!(a.issued, sums[0] + expected);
    let b = asset(s, new());
    assert_eq!((b.issued, b.burned, sums[1]), (41, 0, 41));
    assert_eq!(money::balance(s, H::Principal, &P, &new()).unwrap(), 41);
}

fn before() -> (State, Rules) {
    let mut s = State::new();
    let mut r = Rules::rule19_devnet([7; 32]);
    r.issuance_start_day = 100;
    let w = address_word(&[8; 20]);
    for (k, id) in [(numbers::kind::ASSET, old()), (numbers::kind::PRINCIPAL, P), (numbers::kind::ADDRESS, w)] {
        assert_eq!(numbers::assign(&mut s, k, &ZERO32, &id, 1).unwrap(), 1);
    }
    let mut issued = PRIOR;
    for (h, id, n) in [
        (H::System, fees::fee_pool(), 3),
        (H::System, settle::forfeit_pool(), 5),
        (H::Principal, P, 7),
        (H::Address, w, 11),
        (H::Claimable, P, 13),
        (H::Claimable, w, 17),
        (H::Escrow, E, 19),
        (H::Escrow, S, 23),
        (H::Channel, C, 29),
    ] {
        money::credit(&mut s, h, &id, &old(), n).unwrap();
        issued += n;
    }
    typed::put(
        &mut s,
        &keys::asset(&old()),
        &Asset {
            kind: 1,
            decimals: 18,
            cap: chain_econ::SUPPLY_CAP,
            issued,
            burned: PRIOR,
            controller: ZERO32,
            symbol: "$fake6529".into(),
        },
    )
    .unwrap();
    typed::put(&mut s, &keys::fee_shares(), &FeeShares { oldest_slot: 1, newest_slot: 2, unassigned: 0 }).unwrap();
    for slot in [1, 2] {
        typed::put(
            &mut s,
            &keys::fee_share(slot),
            &FeeShare { amount: slot.into(), total_weight: 5, paid: 0, next_slot: if slot == 1 { 2 } else { 0 } },
        )
        .unwrap();
    }
    for (id, f) in &r.fee_resources {
        typed::put(&mut s, &keys::fee_market(*id), &FeeMarket { base_fee: f.min_base_fee + 99 }).unwrap();
    }
    typed::put(
        &mut s,
        &keys::escrow(&E),
        &Escrow {
            asset_id: old(),
            template: 1,
            funder: [8; 20],
            refund_to: [8; 20],
            target: 19,
            funded: 19,
            status: 1,
            deadline: DUE,
            ..Default::default()
        },
    )
    .unwrap();
    typed::put(
        &mut s,
        &keys::sponsor_allowance(&S),
        &SponsorAllowance { asset_id: old(), sponsor: [8; 20], total_cap: 23, expires_at: DUE, ..Default::default() },
    )
    .unwrap();
    typed::put(
        &mut s,
        &keys::channel(&C),
        &Channel {
            asset_id: old(),
            payer: w,
            provider: address_word(&[9; 20]),
            deposited: 31,
            paid: 2,
            settle_at: DUE,
            ..Default::default()
        },
    )
    .unwrap();
    typed::put(
        &mut s,
        &keys::capability(&G),
        &Capability {
            version: 1,
            grantor: P,
            grantee_kind: 1,
            grantee: w,
            expires_at: u64::MAX,
            status: Capability::ACTIVE,
            budgets: vec![GrantBudget { kind: budget::FEE, asset_id: old(), limit: 101, spent: 2 }],
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(fees::fee_budget_left(&s, &G, &old()).unwrap(), 99);
    (s, r)
}

fn activate(s: &mut State, r: &Rules, chunk: u32) -> Params {
    activate_with_lock(s, r, chunk, 0)
}
fn activate_with_lock(s: &mut State, r: &Rules, chunk: u32, lock: u128) -> Params {
    let next = Rules {
        version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION,
        min_tx_rule_version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION,
        currency_asset: new(),
        issuance_start_day: 101,
        system_chunk_items: chunk,
        ..r.clone()
    };
    let before = Rules { version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION - 1, ..r.clone() };
    assert!(switch::changes_currency(&before, &next).unwrap());
    assert_eq!(switch::step(s, &before, &next, 101, 2).unwrap().burned, 8 + lock);
    for key in [keys::fee_shares(), keys::fee_share(1), keys::fee_share(2)] {
        assert!(!records::exists(s, &key).unwrap());
    }
    for (id, f) in &next.fee_resources {
        assert_eq!(typed::get::<FeeMarket, _>(s, &keys::fee_market(*id)).unwrap().base_fee, f.min_base_fee);
    }
    let mut real = asset(s, new());
    assert_eq!((real.issued, real.burned), (0, 0));
    real.issued = 41;
    typed::put(s, &keys::asset(&new()), &real).unwrap();
    money::credit(s, H::Principal, &P, &new(), 41).unwrap();
    audit(s, PRIOR + 8 + lock);
    Params::new(next)
}

fn finish(s: &mut State, p: &Params, mut burned: u128) -> u128 {
    for _ in 0..100 {
        *s = s.fork();
        let d = switch::deletion_in(s, 100_000_000, p).unwrap().unwrap();
        burned += d.burned;
        audit(s, burned);
        assert_eq!(d.finished, switch::cursor(s).unwrap().is_none());
        if d.finished {
            let roots = s.roots();
            assert!(switch::deletion_in(s, 100_000_000, p).unwrap().is_none());
            assert_eq!(roots, s.roots());
            return burned;
        }
    }
    panic!("deletion did not finish")
}

fn expire(s: &mut State, p: &Params, mut burned: u128) {
    let env = Env {
        block: Block { height: 1000, time_ms: DUE },
        params: p,
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    let e = escrow::end_item(&E, DUE, 1);
    let a = sponsor::end_item(&S, DUE);
    let c = ai_channels::settle_item(&C, DUE);
    for (h, id, n) in [(H::Escrow, E, 19), (H::Escrow, S, 23), (H::Channel, C, 29)] {
        assert_eq!(money::balance(s, h, &id, &old()).unwrap(), n);
    }
    assert_eq!(fees::fee_budget_left(s, &G, &new()).unwrap(), 0);
    assert_eq!(fees::fee_budget_left(s, &G, &old()).unwrap(), 99);
    assert_eq!(escrow::end(s, &e, &env).unwrap(), 2);
    burned += 19;
    audit(s, burned);
    sponsor::end(s, &a, &env).unwrap();
    burned += 23;
    audit(s, burned);
    assert_eq!(ai_channels::settle(s, &c, &env).unwrap(), 2);
    burned += 29;
    audit(s, burned);
    assert_eq!(asset(s, old()).issued, burned);
    for k in [keys::escrow(&E), keys::sponsor_allowance(&S), keys::channel(&C)] {
        assert!(!records::exists(s, &k).unwrap());
    }
    let roots = s.roots();
    assert_eq!(escrow::end(s, &e, &env).unwrap(), 1);
    sponsor::end(s, &a, &env).unwrap();
    assert_eq!(ai_channels::settle(s, &c, &env).unwrap(), 1);
    assert_eq!(roots, s.roots());
}

#[test]
fn old_fees_grants_and_late_settlement_conserve_both_assets() {
    let (initial, r) = before();
    let run = |chunk| {
        let mut s = initial.fork();
        let p = activate(&mut s, &r, chunk);
        let burned = finish(&mut s, &p, PRIOR + 8);
        assert_eq!(burned, PRIOR + 8 + 7 + 11 + 13 + 17);
        expire(&mut s, &p, burned);
        s.roots()
    };
    assert_eq!(run(1), run(100));
}

// The preview uses two-byte family tags, then payment asset and object.
// Seed raw records independently except the bond, which checks the real writer.
fn key(tag: u16, denomination: B32, id: B32) -> Vec<u8> {
    [&tag.to_be_bytes()[..], &denomination, &id].concat()
}
fn tracked(s: &mut State, tag: u16, denomination: B32, id: B32, data: &[u8]) {
    let k = key(tag, denomination, id);
    switch::preview::track(s, &k).unwrap();
    s.set(&k, [&k[..2], &[0, 1], data].concat()).unwrap();
}
const EXTRA: u128 = 43 + 47 + 53 + 59 + 61 + 67;
fn extend(s: &mut State) {
    let w = address_word(&[9; 20]);
    let mut a = asset(s, old());
    a.issued += EXTRA;
    typed::put(s, &keys::asset(&old()), &a).unwrap();
    for (h, id, n) in [
        (H::Bond, w, 43),
        (H::PayerDeposit, P, 47),
        (H::TicketReserve, P, 53),
        (H::Escrow, chain_tx::ids::derived_id(&E, 0, 0x1739), 59),
    ] {
        money::credit(s, h, &id, &old(), n).unwrap();
    }
    ai_payments::put_bond(s, &w, &old(), &ai_payments::Bond { status: 1, bond: 43, ..Default::default() }).unwrap();
    let deposit = [
        &address_word(&[8; 20])[..],
        &old(),
        &[1],
        &DUE.to_be_bytes(),
        &53u128.to_be_bytes(),
        &[1],
        &w,
        &[0; 16],
        &[0],
    ]
    .concat();
    tracked(s, keys::family::DEPOSIT_ESCROW, old(), P, &deposit);
    typed::put(s, &keys::care(&E), &Care { paid_in: 60, drawn: 1, ..Default::default() }).unwrap();
    switch::preview::track(s, &key(0x1739, old(), E)).unwrap();
    // Metadata is opaque to the switch. Repeated writes must not add work.
    let metadata = [keys::family::WALLET_COMMITMENT, keys::family::CHANNEL_PAY_KEYS, keys::family::REDEEMED_TICKET];
    for tag in metadata.into_iter().chain(0xe140..=0xe14c) {
        let data = match tag {
            0xe143 => [&P[..], &old(), &61u128.to_be_bytes()].concat(),
            0xe147 => 67u128.to_be_bytes().to_vec(),
            _ => vec![1],
        };
        let id = if tag == 0xe147 { old() } else { P };
        tracked(s, tag, old(), id, &data);
        let roots = s.roots();
        tracked(s, tag, old(), id, &data);
        assert_eq!(s.roots(), roots);
    }
}

fn count(s: &State) -> usize {
    s.entries().unwrap().iter().filter(|(k, _)| k.starts_with(&keys::family::PAYMENT_RETIRE_LINK.to_be_bytes())).count()
}

#[test]
fn bounded_index_replay_is_asset_scoped_and_exhaustive() {
    let (mut initial, r) = before();
    extend(&mut initial);
    assert_eq!(count(&initial), 19);
    let run = |chunk, budget| {
        let mut s = initial.fork();
        let p = activate(&mut s, &r, chunk);
        let fresh = key(0xe142, new(), P);
        tracked(&mut s, 0xe142, new(), P, &[2]);
        assert_eq!(count(&s), 19);
        let mut burned = PRIOR + 8;
        let mut calls = 0;
        while count(&s) > 0 {
            let n = count(&s);
            let mut replay = s.fork();
            let step = switch::deletion_in(&mut s, budget, &p).unwrap().unwrap();
            let again = switch::deletion_in(&mut replay, budget, &p).unwrap().unwrap();
            assert_eq!(s.roots(), replay.roots());
            assert_eq!((step.burned, step.work), (again.burned, again.work));
            assert!(!step.finished);
            let prices = p.switch_work(p.is_linear()).unwrap();
            // A batch finishing under both limits probes the empty index
            // and blob count before it yields to the original walk.
            let positions = (n - count(&s)) as u64;
            let body = prices.block() + 6 * prices.share() * positions;
            let probes = if positions < u64::from(chunk) && body < budget { 2 * prices.share() } else { 0 };
            assert_eq!(step.work, body + probes);
            assert!(count(&s) < n);
            assert!(n - count(&s) <= chunk as usize);
            if budget == 1 {
                assert_eq!(n - count(&s), 1);
            }
            burned += step.burned;
            audit(&s, burned);
            s = replay;
            calls += 1;
        }
        assert_eq!(calls, if budget == 1 || chunk == 1 { 19 } else { 1 });
        assert_eq!(burned, PRIOR + 8 + EXTRA);
        assert!(!records::exists(&s, &keys::family::PAYMENT_RETIRE_HEAD.to_be_bytes()).unwrap());
        assert!(!records::exists(&s, &[0xe2, 0x20]).unwrap());
        assert_eq!(s.get(&fresh).unwrap().unwrap(), [0xe1, 0x42, 0, 1, 2]);
        for (k, _) in s.entries().unwrap() {
            if k.len() == 66
                && matches!(
                    u16::from_be_bytes([k[0], k[1]]),
                    keys::family::WALLET_COMMITMENT
                        | keys::family::PROVIDER_BOND
                        | keys::family::CHANNEL_PAY_KEYS
                        | keys::family::DEPOSIT_ESCROW
                        | keys::family::REDEEMED_TICKET
                        | 0xe130..=0xe14c
                )
            {
                assert_ne!(k[2..34], old());
            }
        }
        assert_eq!(typed::get::<Care, _>(&s, &keys::care(&E)).unwrap().paid_in, 60);
        let amount = finish(&mut s, &p, burned);
        expire(&mut s, &p, amount);
        s.roots()
    };
    let roots = run(1, 100_000_000);
    assert_eq!(run(100, 1), roots);
    assert_eq!(run(100, 100_000_000), roots);
}

#[test]
fn unreadable_escrow_is_the_exception_to_retirement() {
    let (mut s, r) = before();
    let k = keys::escrow(&E);
    let mut v = s.get(&k).unwrap().unwrap();
    v.pop();
    s.set(&k, v.clone()).unwrap();
    let p = activate(&mut s, &r, 1);
    assert!(p.escrow_read_strict);
    let burned = finish(&mut s, &p, PRIOR + 8);
    let env = Env {
        block: Block { height: 1000, time_ms: DUE },
        params: &p,
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    let roots = s.roots();
    assert_eq!(escrow::end(&mut s, &escrow::end_item(&E, DUE, 1), &env).unwrap(), 1);
    assert_eq!(s.roots(), roots);
    assert_eq!(s.get(&k).unwrap().unwrap(), v);
    assert_eq!(money::balance(&s, H::Escrow, &E, &old()).unwrap(), 19);
    audit(&s, burned);
}

#[test]
fn stale_queue_items_and_expiries_between_chunks_do_not_reissue_or_reburn() {
    let (mut s, r) = before();
    extend(&mut s);
    let p = activate(&mut s, &r, 1);
    let env = Env {
        block: Block { height: 1000, time_ms: DUE },
        params: &p,
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    let mut burned = PRIOR + 8;
    for _ in 0..3 {
        let d = switch::deletion_in(&mut s, 1, &p).unwrap().unwrap();
        burned += d.burned;
        audit(&s, burned);
    }
    let c = ai_channels::settle_item(&C, DUE);
    let e = escrow::end_item(&E, DUE, 1);
    let a = sponsor::end_item(&S, DUE);
    assert_eq!(ai_channels::settle(&mut s, &c, &env).unwrap(), 2);
    assert_eq!(escrow::end(&mut s, &e, &env).unwrap(), 2);
    sponsor::end(&mut s, &a, &env).unwrap();
    burned += 29 + 19 + 23;
    audit(&s, burned);
    let late = |s: &mut State| {
        let roots = s.roots();
        // The obsolete kind is unknown. A stale real expiry is a no-op.
        let old_kind = chain_state::queue::Item { kind: 0xe13f, object_ref: P, due_time: DUE, data: vec![] };
        assert!(ai_payments::run_item(s, &old_kind, &env).is_err());
        assert_eq!(s.roots(), roots);
        for (kind, object_ref) in [(0x0f3a, address_word(&[9; 20])), (0x0f3b, P), (0x0f53, P)] {
            ai_payments::run_item(s, &chain_state::queue::Item { kind, object_ref, due_time: DUE, data: vec![] }, &env)
                .unwrap();
        }
        assert_eq!(ai_channels::settle(s, &c, &env).unwrap(), 1);
        assert_eq!(escrow::end(s, &e, &env).unwrap(), 1);
        sponsor::end(s, &a, &env).unwrap();
        assert_eq!(s.roots(), roots);
    };
    late(&mut s);
    assert_eq!(finish(&mut s, &p, burned), asset(&s, old()).issued);
    late(&mut s);
}

// P61, Bridge, "At the switch": only a devnet may already have a LOCKED
// line. Its counters survive, and neither outcome can move the lock again.
#[test]
fn devnet_bridge_retires_at_step_before_either_outbox_outcome() {
    use chain_exec::{
        bridge,
        typed::{BridgeLine, BridgeState, BridgeTransfer},
    };
    use chain_tx::{
        bridge::{kind, line_id, status},
        hash::uint_word,
        outbox::{kind::MINT, outcome},
    };
    for prior in [status::ACTIVE, status::CLOSING, status::CHANGED] {
        let (mut s, r) = before();
        let id = line_id(2);
        let contract = address_word(&[26; 20]);
        let line = BridgeLine {
            kind: kind::LOCKED,
            status: prior,
            asset_id: old(),
            remote_token: address_word(&[25; 20]),
            contracts: vec![contract],
            seen: vec![1],
            line_address: contract,
            force_address: contract,
            next_index: 1,
            cap: 200,
            min_amount: 1,
            out: 80,
            refunded: 5,
            in_: 4,
            executed: 55,
            ..Default::default()
        };
        let other = BridgeLine {
            kind: kind::ESCROWED,
            status: status::ACTIVE,
            asset_id: chain_tx::bridge::asset_of(&line_id(1)),
            ..Default::default()
        };
        let state = BridgeState { lines: 2, transfer_count: 4, faults: 0 };
        typed::put(&mut s, &keys::bridge_state(), &state).unwrap();
        typed::put(&mut s, &keys::bridge_line(&line_id(1)), &other).unwrap();
        typed::put(&mut s, &keys::bridge_line(&id), &line).unwrap();
        let transfer = BridgeTransfer {
            line_id: id,
            holder_kind: H::Address as u8,
            holder: address_word(&[8; 20]),
            amount: 20,
            outbox_index: 9,
            expires_at_sec: DUE / 1000,
        };
        typed::put(&mut s, &keys::bridge_transfer(4), &transfer).unwrap();
        let mut a = asset(&s, old());
        a.issued += 71;
        typed::put(&mut s, &keys::asset(&old()), &a).unwrap();
        money::credit(&mut s, H::BridgeLock, &id, &old(), 71).unwrap();
        let p = activate_with_lock(&mut s, &r, 1, 71);
        let retired = BridgeLine { status: status::RETIRED, ..line };
        let check = |s: &State| {
            assert_eq!(typed::get::<BridgeState, _>(s, &keys::bridge_state()).unwrap(), state);
            assert_eq!(typed::get::<BridgeLine, _>(s, &keys::bridge_line(&id)).unwrap(), retired);
            assert_eq!(typed::get::<BridgeLine, _>(s, &keys::bridge_line(&line_id(1))).unwrap(), other);
            assert_eq!(money::balance(s, H::BridgeLock, &id, &old()).unwrap(), 0);
        };
        check(&s);
        for how in [outcome::EXPIRED, outcome::EXECUTED] {
            let mut fork = s.fork();
            assert_eq!(bridge::on_outbox_end(&mut fork, MINT, &uint_word(4u128), 9, how, 3).unwrap(), "retired");
            assert!(!records::exists(&fork, &keys::bridge_transfer(4)).unwrap());
            check(&fork);
            audit(&fork, PRIOR + 8 + 71);
            let burned = finish(&mut fork, &p, PRIOR + 8 + 71);
            expire(&mut fork, &p, burned);
            check(&fork);
        }
    }
}
