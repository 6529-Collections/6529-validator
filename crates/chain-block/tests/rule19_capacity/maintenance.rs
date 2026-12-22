//! Both queues have outstanding work during a gap. Stale callbacks still
//! have a price even though their records no longer need settlement.
use super::*;
use chain_state::queue::{self, Item, EXPIRY, MARKET};

fn backlog() -> Chain {
    let mut c = devnet::setup();
    let due_time = T0 + 5 * SLOT_MS;
    for i in 1..=24 {
        for (kind, data) in [
            (0x0f39, [&[0u8][..], &asset_fake6529()].concat()),
            (0x0f43, vec![]),
            (0x0f48, vec![]),
            (0x0f49, vec![16]),
            (0x0f46, [&[0x77u8; 32][..], &asset_fake6529()].concat()),
        ] {
            let it = Item { kind, due_time, object_ref: [i; 32], data };
            queue::add(&mut c.state, EXPIRY, T0, it).unwrap();
        }
    }
    for i in 1..=40 {
        let it = Item { kind: 0x0f88, due_time, object_ref: [i; 32], data: vec![] };
        queue::add(&mut c.state, MARKET, T0, it).unwrap();
    }
    c
}

#[test]
fn both_queues_resume_after_skipped_days() {
    let mut writer = backlog();
    let mut peer = backlog();
    let (first, pool) = open(&mut writer);
    let a = peer.apply(&first);
    assert_eq!(a.system.queue.work + a.system.market.work, 0);
    let mut expiry = 0;
    let mut auctions = 0;
    let mut total = 0;
    let mut days = 0;
    let budget = logs_clock(Rules::rule19_devnet(NID)).system_work_ru();
    for slot in 16..=32 {
        let txs = if slot == 16 {
            (2..=39).map(|i| signed(i, operation(i, pool), slot, 400_000).0).collect()
        } else {
            vec![]
        };
        let b = writer.build(slot, Body { txs, ..Body::default() });
        let a = writer.apply(&b);
        let replay = peer.apply(&b);
        assert_eq!(writer.state.roots(), peer.state.roots());
        assert_eq!(a.results, replay.results);
        assert!(a.results.iter().all(|r| r.code == 0));
        let sys = &a.system;
        let day = slot / 4 - 1;
        assert_eq!(sys.standing_seed, (day - days) * 2_000);
        days = day;
        assert_eq!(sys.used(), replay.system.used());
        // The last queue is guaranteed one item even with insufficient budget.
        if sys.used() > budget {
            assert_eq!(sys.market.ran.len(), 1);
            assert!(sys.used() - sys.market.work <= budget);
        }
        let mut work = 0;
        for &pair in &sys.queue.ran {
            assert_eq!(pair, (u64::from(N0) + 1, expiry));
            work += [500_000, 5_000, 5_000, 53_000, 5_000][expiry as usize % 5];
            expiry += 1;
        }
        assert_eq!(sys.queue.work, work);
        for &pair in &sys.market.ran {
            assert_eq!(pair, (u64::from(N0) + 1, auctions));
            auctions += 1;
        }
        assert_eq!(sys.market.work, sys.market.ran.len() as u64 * 100_000);
        total += work + sys.market.work;
        let head = |q| queue::head(&peer.state, q).unwrap();
        assert_eq!(head(EXPIRY).pending, 120 - expiry);
        assert_eq!(head(MARKET).pending, 40 - auctions);
        eprintln!("slot={slot} expiry={expiry} market={auctions} maintenance={}/{}", sys.used(), budget);
        if expiry == 120 && auctions == 40 {
            break;
        }
    }
    assert_eq!((expiry, auctions, total), (120, 40, 17_632_000));
    for q in [EXPIRY, MARKET] {
        assert_eq!(queue::head(&peer.state, q).unwrap(), queue::Head::default());
    }
}

// Two near-full blocks add to the same six grants. Exactly one expiry per
// owner removes a live record. Every later callback is still chargeable.
#[test]
fn live_grants_behind_both_queues() {
    use chain_tx::{r19_assets, schema::Value};
    let mut writer = backlog();
    let mut peer = backlog();
    let (first, _) = open(&mut writer);
    peer.apply(&first);
    let spender = [0x77; 32];
    let grant = Value::Struct(vec![
        Value::b32(&asset_fake6529()),
        Value::b32(&spender),
        Value::Uint(ONE),
        Value::List(vec![Value::Uint(r19_assets::TRANSFER.into())]),
        Value::Uint((T0 + 7 * SLOT_MS).into()),
    ]);
    let keys: Vec<_> = (40..=45).map(|i| [&[9u8, 3][..], &[i; 32], &spender, &asset_fake6529()].concat()).collect();
    let live = |c: &Chain| keys.iter().filter(|k| chain_state::records::exists(&c.state, k).unwrap()).count();
    for slot in 5..=6 {
        let mut txs = vec![];
        for nonce in 0..7 {
            for i in 40..=45 {
                let op = Op::from_value(r19_assets::SET, &grant).unwrap();
                txs.push(signed_at(i, [i; 32], op, slot, 7 * (slot - 5) + nonce, 300_000).0);
            }
        }
        let b = writer.build(slot, Body { txs, ..Default::default() });
        let a = writer.apply(&b);
        let replay = peer.apply(&b);
        assert_eq!(a.results, replay.results);
        assert_eq!(a.results.len(), 42);
        assert!(a.results.iter().all(|r| r.code == 0));
        assert_eq!(writer.state.roots(), peer.state.roots());
        assert_eq!(live(&writer), 6);
        eprintln!("grants slot={slot} bytes={}", b.block.encoded_len());
    }
    let mut paid = 0;
    let mut runs = 0;
    for slot in 16..=32 {
        let b = writer.build(slot, Body::default());
        let a = writer.apply(&b);
        let replay = peer.apply(&b);
        assert_eq!(writer.state.roots(), peer.state.roots());
        assert_eq!(a.system.used(), replay.system.used());
        paid += a.system.queue.work + a.system.market.work;
        runs += a.system.queue.ran.len();
        assert_eq!(live(&writer), 6 - (runs.saturating_sub(120)).min(6));
        if runs == 204 && queue::head(&writer.state, MARKET).unwrap().pending == 0 {
            break;
        }
    }
    assert_eq!(runs, 204);
    assert_eq!(paid, 17_632_000 + 84 * r19_assets::allowance_end());
    assert_eq!(queue::head(&writer.state, EXPIRY).unwrap(), queue::Head::default());
}
