//! A wallet issues two assets. Both providers can redeem their shares
//! after swaps in either direction. The minimum liquidity stays locked.
use super::*;
use chain_block::frame::{judge::NextSlot, slot_step};
use chain_exec::handlers::pool;
use chain_state::{records, state::StateView};
use chain_tx::{
    asset_ops::{supply, AssetCreate},
    codes, ids, ops,
    pool_ops::{self as po, PoolAddLiquidity, PoolCreate, PoolRemoveLiquidity, PoolSwap},
};

pub(crate) const CASE: Case = Case {
    name: "POOLS",
    calendar,
    anchor: accounts,
    votes: None,
    volatile: &[0, 5, 7, 10, 13],
    durable: &[3, 6, 8, 11, 14],
    blocks: 244,
    requests: run,
};

const SUPPLY: u128 = 500_000;
const FEE: u16 = 30;
const INPUT: u128 = 10_000;

fn amount(s: &dyn StateView, wallet: u8, asset: B32) -> u128 {
    money::balance(s, HolderKind::Address, &addr(wallet), &asset).unwrap()
}

fn order(life: &Story<'_>, i: u8, op: &Op, rc: u16) -> Order {
    transaction(&life.chain, life.next(), i, ZERO32, (op.code(), op.version()), op.to_value(), rc)
}

fn pay(life: &mut Story<'_>, i: u8, op: &Op, rc: u16) -> B32 {
    let debit = if rc == 0 && matches!(op, Op::PoolCreate(_)) {
        life.chain.sched.rules_at(life.next()).unwrap().pool_create_fee
    } else {
        0
    };
    life.submit_signed(order(life, i, op, rc), ZERO32, (debit, 0))
}

fn issue(life: &mut Story<'_>, symbol: &str) -> B32 {
    let op = Op::AssetCreate(AssetCreate {
        symbol: symbol.into(),
        cap: SUPPLY,
        initial_supply: SUPPLY,
        supply_mode: supply::FIXED,
        ..Default::default()
    });
    let tx = transaction(&life.chain, life.next(), 1, person(1), (op.code(), op.version()), op.to_value(), 0);
    // The principal pays for the request. The address pays the asset fee.
    let fee = life.chain.sched.rules_at(life.next()).unwrap().asset_create_fee;
    let cur = life.cur();
    let before = amount(&life.chain.state, 1, cur);
    let asset_id = object_id(&life.submit_signed(tx, person(1), (0, 0)), 0, ids::kind::ASSET);
    assert_eq!(amount(&life.chain.state, 1, cur) + fee, before);
    let record: typed::Asset = typed::get(&life.chain.state, &keys::asset(&asset_id)).unwrap();
    let source: typed::AssetMeta = typed::get(&life.chain.state, &keys::asset_meta(&asset_id)).unwrap();
    assert_eq!((record.issued, record.burned, record.controller, source.creator), (SUPPLY, 0, ZERO32, person(1)));
    assert_eq!(amount(&life.chain.state, 1, asset_id), SUPPLY);
    let transfer = Op::BalanceTransfer(ops::BalanceTransfer {
        asset_id,
        amount: 200_000,
        recipient_kind: ops::RECIPIENT_ADDRESS,
        recipient: addr(2),
        memo: ZERO32,
    });
    pay(life, 1, &transfer, 0);
    assert_eq!([1, 2].map(|i| amount(&life.chain.state, i, asset_id)), [300_000, 200_000]);
    asset_id
}

struct Pair {
    id: B32,
    assets: [B32; 2],
    shares: B32,
    lock: u128,
}

impl Pair {
    fn balances(&self, s: &dyn StateView, who: u8) -> [u128; 2] {
        self.assets.map(|id| amount(s, who, id))
    }

    fn gross(&self, s: &dyn StateView) -> [u128; 2] {
        self.assets.map(|id| money::balance(s, pool::RESERVE, &self.id, &id).unwrap())
    }

    fn check(&self, life: &Story<'_>, reserves: [u128; 2], owned: [u128; 2]) {
        let s = &life.chain.state;
        let book: typed::Pool = typed::get(s, &keys::pool(&self.id)).unwrap();
        assert_eq!([book.asset_a, book.asset_b], self.assets);
        assert_eq!((book.lp_asset, book.fee_bps, book.held_a, book.held_b), (self.shares, FEE, 0, 0));
        assert_eq!(self.gross(s), reserves);
        let lp: typed::Asset = typed::get(s, &keys::asset(&self.shares)).unwrap();
        assert_eq!(lp.controller, self.id);
        assert_eq!(money::balance(s, pool::LOCKED, &self.id, &self.shares).unwrap(), self.lock);
        assert_eq!([1, 2].map(|i| amount(s, i, self.shares)), owned);
        assert_eq!(lp.issued, self.lock + owned[0] + owned[1]);
        for (asset, held) in self.assets.into_iter().zip(reserves) {
            assert_eq!(amount(s, 1, asset) + amount(s, 2, asset) + held, SUPPLY);
        }
    }

    fn provide(&self, life: &mut Story<'_>) {
        let pool_id = self.id;
        let founder = 100_000 - self.lock;
        for (min_shares, expected, added) in [(50_001, codes::SLIPPAGE, 0), (50_000, 0, 50_000)] {
            let op = Op::PoolAddLiquidity(PoolAddLiquidity { pool_id, max_a: 60_000, max_b: 50_000, min_shares });
            pay(life, 2, &op, expected);
            self.check(life, [100_000 + added; 2], [founder, added]);
            assert_eq!(self.balances(&life.chain.state, 2), [200_000 - added; 2]);
        }
        for (min_b, expected, taken) in [(40_001, codes::SLIPPAGE, 0), (40_000, 0, 40_000)] {
            let op = Op::PoolRemoveLiquidity(PoolRemoveLiquidity { pool_id, shares: 40_000, min_a: 40_000, min_b });
            pay(life, 2, &op, expected);
            self.check(life, [150_000 - taken; 2], [founder, 50_000 - taken]);
            assert_eq!(self.balances(&life.chain.state, 2), [150_000 + taken; 2]);
        }
    }

    // Observe the same signed transaction before end-of-block clearing.
    // The input is in custody, but it cannot move the price used to quote it.
    fn held(&self, life: &Story<'_>, tx: &Order, side: usize, limit: u128) {
        let c = &life.chain;
        let (parent, inputs) = (c.parent(), c.inputs());
        let step = slot_step(&parent, life.next(), &inputs).unwrap();
        let check = NextSlot::new(&parent, &step, &inputs).unwrap().unwrap();
        let mut pending = check.state(&parent).unwrap();
        let mut ru = 0;
        check.tx(&mut pending, &parent, &inputs, &tx.bytes, false, &mut ru).unwrap().unwrap();
        assert!(ru > 0);
        let swap: typed::Swap = typed::get(&pending, &keys::swap(&self.id, &addr(tx.signer))).unwrap();
        assert_eq!(
            (swap.state, swap.height, swap.side),
            (po::state::HELD, c.height + 1, [po::side::A, po::side::B][side])
        );
        assert_eq!((swap.amount_in, swap.min_out, swap.out), (INPUT, limit, 0));
        let book: typed::Pool = typed::get(&pending, &keys::pool(&self.id)).unwrap();
        let mut held = [0; 2];
        held[side] = INPUT;
        assert_eq!([book.held_a, book.held_b], held);
        let [a, b] = self.gross(&c.state);
        assert_eq!(pool::reserves(&pending, &self.id, &book).unwrap(), (a, b));
        assert_eq!(self.gross(&pending), [a + held[0], b + held[1]]);
        let mut wallet = self.balances(&c.state, tx.signer);
        wallet[side] -= INPUT;
        assert_eq!(self.balances(&pending, tx.signer), wallet);
    }

    fn swap(&self, life: &mut Story<'_>, who: u8, side: usize, return_input: bool) {
        let mut reserve = self.gross(&life.chain.state);
        let mut balances = self.balances(&life.chain.state, who);
        let other = 1 - side;
        let net = INPUT * (10_000 - u128::from(FEE));
        let quote = net * reserve[other] / (10_000 * reserve[side] + net);
        let min_out = quote + u128::from(return_input);
        let op = Op::PoolSwap(PoolSwap { pool_id: self.id, asset_in: self.assets[side], amount_in: INPUT, min_out });
        let tx = order(life, who, &op, 0);
        self.held(life, &tx, side, min_out);
        life.submit_signed(tx, ZERO32, (0, 0));
        let s = &life.chain.state;
        let swap: typed::Swap = typed::get(s, &keys::swap(&self.id, &addr(who))).unwrap();
        assert_eq!((swap.height, swap.amount_in, swap.min_out), (life.chain.height, INPUT, min_out));
        if return_input {
            assert_eq!((swap.state, swap.out), (po::state::RETURNED, 0));
        } else {
            assert_eq!((swap.state, swap.out), (po::state::CLEARED, quote));
            let before = reserve[0] * reserve[1];
            reserve[side] += INPUT;
            reserve[other] -= quote;
            balances[side] -= INPUT;
            balances[other] += quote;
            assert!(reserve[0] * reserve[1] > before);
        }
        self.check(life, reserve, [100_000 - self.lock, 10_000]);
        assert_eq!(self.balances(s, who), balances);
    }

    fn exit(&self, life: &mut Story<'_>) {
        let mut owners = [100_000 - self.lock, 10_000];
        let mut reserves = self.gross(&life.chain.state);
        for (index, who) in [(1, 2), (0, 1)] {
            let shares = owners[index];
            let total = owners[0] + owners[1] + self.lock;
            let [min_a, min_b] = reserves.map(|r| r * shares / total);
            let [a, b] = self.balances(&life.chain.state, who);
            let op = Op::PoolRemoveLiquidity(PoolRemoveLiquidity { pool_id: self.id, shares, min_a, min_b });
            pay(life, who, &op, 0);
            owners[index] = 0;
            reserves[0] -= min_a;
            reserves[1] -= min_b;
            self.check(life, reserves, owners);
            assert_eq!(self.balances(&life.chain.state, who), [a + min_a, b + min_b]);
        }
        assert!(reserves.into_iter().all(|amount| amount > 0));
    }
}

fn run(life: &mut Story<'_>, cut: u64) {
    life.before(cut - 1);
    let mut pair = [issue(life, "FIRST"), issue(life, "SECOND")];
    pair.sort();
    let [asset_a, asset_b] = pair;
    let create = Op::PoolCreate(PoolCreate { asset_a, asset_b, amount_a: 100_000, amount_b: 100_000, fee_bps: FEE });
    let lock = u128::from(life.chain.sched.rules_at(life.next()).unwrap().min_liquidity);
    let id = po::pool_id(&pay(life, 1, &create, 0));
    let book = Pair { id, assets: pair, shares: po::lp_asset(&id), lock };
    book.check(life, [100_000; 2], [100_000 - lock, 0]);
    assert_eq!(book.balances(&life.chain.state, 1), [200_000; 2]);
    let duplicate = po::pool_id(&pay(life, 2, &create, codes::ALREADY_EXISTS));
    assert!(!records::exists(&life.chain.state, &keys::pool(&duplicate)).unwrap());
    let index: typed::PoolPair = typed::get(&life.chain.state, &keys::pool_pair(&asset_a, &asset_b, FEE)).unwrap();
    assert_eq!(index.pool_id, id);
    book.check(life, [100_000; 2], [100_000 - lock, 0]);
    book.provide(life);
    let unfunded = Op::PoolSwap(PoolSwap { pool_id: id, asset_in: asset_a, amount_in: INPUT, min_out: 1 });
    pay(life, 3, &unfunded, codes::INSUFFICIENT_BALANCE);
    assert!(!records::exists(&life.chain.state, &keys::swap(&id, &addr(3))).unwrap());
    book.check(life, [110_000; 2], [100_000 - lock, 10_000]);
    book.swap(life, 2, 0, true);
    book.swap(life, 2, 0, false);
    book.swap(life, 1, 1, false);
    book.exit(life);
}
