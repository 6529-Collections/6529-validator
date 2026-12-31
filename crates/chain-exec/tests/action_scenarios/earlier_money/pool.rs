use super::*;
use chain_exec::handlers::pool;
use chain_tx::{
    asset_ops::{supply, AssetCreate},
    pool_ops::{self as po, PoolAddLiquidity, PoolCreate, PoolRemoveLiquidity, PoolSwap},
};

fn token(x: &mut Run, symbol: &str) -> B32 {
    let create = Op::AssetCreate(AssetCreate {
        symbol: symbol.into(),
        cap: 500_000,
        initial_supply: 500_000,
        supply_mode: supply::FIXED,
        ..Default::default()
    });
    let token = ids::object_id(&submit(x, 1, person(1), create, 0), 0, ids::kind::ASSET);
    let send = Op::BalanceTransfer(ops::BalanceTransfer {
        asset_id: token,
        amount: 200_000,
        recipient_kind: ops::RECIPIENT_ADDRESS,
        recipient: addr(2),
        memo: ZERO32,
    });
    submit(x, 1, ZERO32, send, 0);
    token
}

fn amount(x: &Run, who: u8, asset: B32) -> u128 {
    money::balance(&x.s, HolderKind::Address, &addr(who), &asset).unwrap()
}

#[test]
fn two_liquidity_providers_keep_their_shares_and_swaps_clear_at_the_signed_limit() {
    let mut x = Run::new();
    let mut pair = [token(&mut x, "FIRST"), token(&mut x, "SECOND")];
    pair.sort();
    let [asset_a, asset_b] = pair;
    let create = Op::PoolCreate(PoolCreate { asset_a, asset_b, amount_a: 100_000, amount_b: 100_000, fee_bps: 30 });
    let pool_id = po::pool_id(&submit(&mut x, 1, ZERO32, create.clone(), 0));
    let shares = po::lp_asset(&pool_id);
    let reserve = |r: &Run| pair.map(|id| money::balance(&r.s, pool::RESERVE, &pool_id, &id).unwrap());
    let locked = money::balance(&x.s, pool::LOCKED, &pool_id, &shares).unwrap();
    assert_eq!(locked, u128::from(x.p.min_liquidity));
    assert_eq!(amount(&x, 1, shares), 100_000 - locked);
    submit(&mut x, 2, ZERO32, create, codes::ALREADY_EXISTS);
    let add = |min_shares| Op::PoolAddLiquidity(PoolAddLiquidity { pool_id, max_a: 60_000, max_b: 50_000, min_shares });
    submit(&mut x, 2, ZERO32, add(50_001), codes::SLIPPAGE);
    assert_eq!(reserve(&x), [100_000; 2]);
    assert_eq!(amount(&x, 2, shares), 0);
    submit(&mut x, 2, ZERO32, add(50_000), 0);
    assert_eq!(reserve(&x), [150_000; 2]);
    assert_eq!(amount(&x, 2, shares), 50_000);
    let redeem = |min_b| Op::PoolRemoveLiquidity(PoolRemoveLiquidity { pool_id, shares: 40_000, min_a: 40_000, min_b });
    submit(&mut x, 2, ZERO32, redeem(40_001), codes::SLIPPAGE);
    assert_eq!(reserve(&x), [150_000; 2]);
    assert_eq!(amount(&x, 2, shares), 50_000);
    submit(&mut x, 2, ZERO32, redeem(40_000), 0);
    assert_eq!(amount(&x, 2, shares), 10_000);
    let issue: typed::Asset = typed::get(&x.s, &keys::asset(&shares)).unwrap();
    assert_eq!(issue.issued, 110_000);
    let exchange = |min_out| Op::PoolSwap(PoolSwap { pool_id, asset_in: asset_a, amount_in: 10_000, min_out });
    submit(&mut x, 3, ZERO32, exchange(1), codes::INSUFFICIENT_BALANCE);
    assert_eq!(reserve(&x), [110_000; 2]);
    let output = 9_970 * 110_000 / (110_000 + 9_970);
    let swap = |r: &Run| typed::get::<typed::Swap, _>(&r.s, &keys::swap(&pool_id, &addr(2))).unwrap();
    for (limit, result, paid) in [(output + 1, po::state::RETURNED, 0), (output, po::state::CLEARED, output)] {
        let block = Block { height: x.height, time_ms: x.now };
        submit(&mut x, 2, ZERO32, exchange(limit), 0);
        assert_eq!(swap(&x).state, po::state::HELD);
        assert_eq!(reserve(&x), [120_000, 110_000]);
        assert_eq!(amount(&x, 2, asset_a), 180_000);
        system_step(&mut x.s, |s| pool::clear(s, &x.p, &block, &[3; 32]).unwrap());
        assert_eq!((swap(&x).state, swap(&x).out), (result, paid));
        let used = if paid > 0 { 10_000 } else { 0 };
        assert_eq!(reserve(&x), [110_000 + used, 110_000 - paid]);
        assert_eq!(amount(&x, 2, asset_a), 190_000 - used);
        assert_eq!(amount(&x, 2, asset_b), 190_000 + paid);
        for (held, id) in reserve(&x).into_iter().zip(pair) {
            assert_eq!(amount(&x, 1, id) + amount(&x, 2, id) + held, 500_000);
        }
    }
}
