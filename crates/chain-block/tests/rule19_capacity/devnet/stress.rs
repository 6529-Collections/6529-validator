//! A fixed workload across consecutive days. The peer commits every frame
//! independently. Work and bytes are checked, elapsed time is reported.
use super::*;

#[test]
fn successive_near_full_blocks() {
    let mut writer = setup();
    let mut peer = setup();
    let (first, pool) = open(&mut writer);
    peer.apply(&first);
    let mut times = Vec::new();
    let mut work = 0u64;
    let mut total = 0usize;
    let mut bytes = 0usize;
    let mut seeds = 0;
    for slot in 5..=12 {
        let nonce = slot - 5;
        let mut txs: Vec<_> =
            (2..=35).map(|i| signed_at(i, ZERO32, operation(i, pool), slot, nonce, 400_000).0).collect();
        txs.push(signed_at(40, [40; 32], put(slot as u8), slot, nonce, 400_000).0);
        txs.rotate_left(slot as usize);
        let b = writer.build(slot, Body { txs, ..Body::default() });
        let a = writer.apply(&b);
        let start = Instant::now();
        let replay = peer.apply(&b);
        times.push(start.elapsed().as_micros());
        assert_eq!(a.results, replay.results);
        assert_eq!(writer.state.roots(), peer.state.roots());
        assert_eq!(writer.root, peer.root);
        assert_eq!(a.results.len(), 35);
        assert!(a.results.iter().all(|r| r.code == 0 && r.ru_used <= 400_000));
        let size = b.block.encoded_len();
        assert!((16_000..=16_384).contains(&size));
        let ru: u64 = a.results.iter().map(|x| x.ru_used).sum();
        let metered = a.field13.iter().find(|row| row.resource == chain_econ::fees::RESOURCE_RU).unwrap();
        assert_eq!(ru, metered.used);
        let reserve = money::balance(&peer.state, HolderKind::PoolReserve, &pool, &MEME).unwrap();
        assert_eq!((1..=48).map(|i| account(&peer, i)).sum::<u128>() + reserve, 48_000 * ONE);
        assert_eq!(account(&peer, 1), (900 + 11 * u128::from(nonce + 1)) * ONE);
        work += ru;
        total += a.results.len();
        bytes += size;
        seeds += a.system.standing_seed;
    }
    assert_eq!(seeds, 4_000);
    times.sort_unstable();
    eprintln!("{} blocks, {total} transactions, {bytes} bytes, {work} RU, replay microseconds {times:?}", times.len());
}
