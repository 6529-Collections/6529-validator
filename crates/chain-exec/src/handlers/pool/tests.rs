//! The pools' handlers and clearing step on their own: the 256-bit square
//! root, the step's choice against its invariants over many books, what
//! POOL_SWAP prepays, step 9's class reads, and the step's gate. `vectors`
//! replays the reference's worlds.

use chain_state::keys::{self, HolderKind};
use chain_state::state::StateWrite;
use chain_state::{Overlay, State};
use chain_tx::asset_ops::kind;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::pool_ops::{self as po, side, PoolCreate, PoolSwap, BPS};
use chain_tx::rules::Rules;

use super::super::testkit::{BLOCK, NO_ORDINAL, NO_TDH};
use super::super::Cx;
use super::{choose, isqrt_product, wide, Book};
use crate::meter::Meter;
use crate::money;
use crate::numbers;
use crate::params::Params;
use crate::signer::Signer;
use crate::typed::{self, Asset, Swap};

const ONE: u128 = 1_000_000_000_000_000_000;
const MAX: u128 = 21_000_000_000_000_000_000_000_000_000;

#[test]
fn the_square_root_of_a_product_rounds_down() {
    for (a, b) in [(0, 5), (1, 1), (2, 2), (3, 5), (1_000, 1_001), (ONE, ONE), (MAX, MAX), (MAX, 1), (7, MAX)] {
        let r = isqrt_product(a, b);
        let (hi, lo) = wide(r, r);
        let (ph, pl) = wide(a, b);
        assert!((hi, lo) <= (ph, pl), "{a} {b}: r x r <= a x b");
        let (hi, lo) = wide(r + 1, r + 1);
        assert!((hi, lo) > (ph, pl), "{a} {b}: (r + 1)^2 > a x b");
    }
    assert_eq!(isqrt_product(MAX, MAX), MAX);
    assert_eq!(isqrt_product(100 * ONE, 100 * ONE), 100 * ONE);
}

/// A small deterministic generator for the books below.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 11
    }

    fn up_to(&mut self, n: u128) -> u128 {
        let r = (u128::from(self.next()) << 53) | u128::from(self.next());
        1 + r % n.max(1)
    }
}

#[test]
fn every_taken_swap_passes_and_x_y_never_falls() {
    let mut g = Lcg(7);
    for _ in 0..4_000 {
        let (ex, ey) = (1 + (g.next() % 28) as u32, 1 + (g.next() % 28) as u32);
        let x = g.up_to(10u128.pow(ex));
        let y = g.up_to(10u128.pow(ey));
        let fee = [0, 1, 30, 100, 9_999][(g.next() % 5) as usize];
        let book = Book { x, y, g: BPS - fee };
        let n = 1 + g.next() % 8;
        let mut swaps = Vec::new();
        for i in 0..n {
            let s = if g.next().is_multiple_of(2) { side::A } else { side::B };
            let r = if s == side::A { x } else { y };
            let cut = [1, 10, 1_000][(g.next() % 3) as usize];
            let amount_in = g.up_to(r / cut + 1);
            let spot = book.out(s, amount_in, 0, 0).unwrap();
            let min_out = (spot * [50, 90, 99, 100, 101, 120][(g.next() % 6) as usize] / 100).max(1);
            let sw = Swap { height: 1, side: s, amount_in, min_out, out: 0, state: 1 };
            swaps.push(([i as u8 + 1; 32], sw));
        }
        let (taken, a, b) = choose(&book, &swaps, &[7; 32], &[8; 32]).unwrap();
        let (mut out_a, mut out_b) = (0u128, 0u128);
        for (t, sw) in &swaps {
            if taken.contains(t) {
                let o = book.out(sw.side, sw.amount_in, a, b).unwrap();
                assert!(o >= sw.min_out && o >= 1);
                if sw.side == side::A {
                    out_b += o;
                } else {
                    out_a += o;
                }
            }
        }
        let (x2, y2) = (x + a - out_a, y + b - out_b);
        assert!(x2 > 0 && y2 > 0);
        assert!(wide(x2, y2) >= wide(x, y), "x y fell: {x} {y} {fee}");
    }
}

#[test]
fn two_swaps_that_pass_only_together_are_returned() {
    let book = Book { x: 1_000, y: 1_000, g: BPS };
    let swaps = vec![
        ([1; 32], Swap { height: 1, side: side::A, amount_in: 100, min_out: 100, out: 0, state: 1 }),
        ([2; 32], Swap { height: 1, side: side::B, amount_in: 100, min_out: 100, out: 0, state: 1 }),
    ];
    let (taken, a, b) = choose(&book, &swaps, &[7; 32], &[8; 32]).unwrap();
    assert!(taken.is_empty() && a == 0 && b == 0);
}

fn wallet(i: u8) -> [u8; 20] {
    [0xA0 + i; 20]
}

/// $fake6529 and a created asset, numbered 1 and 2, held by two wallets.
fn world(cur: &B32, meme: &B32) -> State {
    let mut s = State::new();
    for (id, k, sym) in [(cur, kind::NATIVE, "$fake6529"), (meme, kind::TEMPLATE, "MEME")] {
        let a = Asset {
            kind: k,
            decimals: 18,
            cap: MAX,
            issued: 2_000 * ONE,
            burned: 0,
            controller: ZERO32,
            symbol: sym.into(),
        };
        typed::put(&mut s, &keys::asset(id), &a).unwrap();
        numbers::assign(&mut s, numbers::kind::ASSET, &ZERO32, id, 0).unwrap();
        for w in [wallet(1), wallet(2)] {
            money::credit_unbound(&mut s, &w, id, 1_000 * ONE, 0).unwrap();
        }
    }
    s
}

fn cx_run<T>(
    s: &mut dyn StateWrite,
    w: [u8; 20],
    tx: u8,
    meter: &Meter,
    f: impl FnOnce(&mut dyn StateWrite, &Cx<'_>) -> T,
) -> T {
    let signer = Signer::PreIdentity { address: w };
    let header = TxHeader { principal: ZERO32, key_type: 1, key_id: address_word(&w), ..TxHeader::default() };
    let params = Params::new(Rules::rule19_preview([0; 32]));
    let tx_id = [tx; 32];
    let cx = Cx {
        header: &header,
        tx_id: &tx_id,
        signer: &signer,
        block: &BLOCK,
        params: &params,
        tdh: &NO_TDH,
        rosters: &crate::consensus::NoRosters,
        meter,
        fee: None,
        entry_ordinal: &NO_ORDINAL,
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    f(s, &cx)
}

#[test]
fn a_swap_prepays_the_balance_its_step_may_make_new() {
    let cur = chain_tx::ids::asset_fake6529();
    let meme = [0x33; 32];
    let st = world(&cur, &meme);
    let (lo, hi) = if cur < meme { (cur, meme) } else { (meme, cur) };
    let mut o = Overlay::new(&st);
    let free = &crate::meter::UNMETERED;
    let create = PoolCreate { asset_a: lo, asset_b: hi, amount_a: 100 * ONE, amount_b: 100 * ONE, fee_bps: 30 };
    cx_run(&mut o, wallet(1), 1, free, |s, cx| super::create(s, cx, &create)).unwrap();
    let pool_id = po::pool_id(&[1; 32]);
    // Wallet 2 holds both assets and sells part: nothing to prepay.
    let swap = PoolSwap { pool_id, asset_in: lo, amount_in: ONE, min_out: 1 };
    let m = Meter::new(u64::MAX, 0, 50);
    cx_run(&mut o, wallet(2), 2, &m, |s, cx| super::swap(s, cx, &swap)).unwrap();
    assert_eq!(m.handler_bytes(), 0);
    // A wallet that holds none of the output asset prepays one Balance.
    let w3 = wallet(3);
    money::credit_unbound(&mut o, &w3, &lo, ONE, 0).unwrap();
    let m = Meter::new(u64::MAX, 0, 50);
    cx_run(&mut o, w3, 3, &m, |s, cx| super::swap(s, cx, &swap)).unwrap();
    assert_eq!(m.handler_bytes(), chain_tx::work::asset::BALANCE_BYTES);
    // A wallet that holds both assets and sells its whole balance of the
    // input prepays the Balance a returned swap would make again.
    let w4 = wallet(4);
    money::credit_unbound(&mut o, &w4, &lo, ONE, 0).unwrap();
    money::credit_unbound(&mut o, &w4, &hi, ONE, 0).unwrap();
    let m = Meter::new(u64::MAX, 0, 50);
    cx_run(&mut o, w4, 5, &m, |s, cx| super::swap(s, cx, &swap)).unwrap();
    assert_eq!(m.handler_bytes(), chain_tx::work::asset::BALANCE_BYTES);
    // The block's step settles the three; the pool holds nothing held.
    super::clearing_step(&mut o, BLOCK.height, &[7; 32]).unwrap();
    let p = typed::get::<typed::Pool, _>(&o, &keys::pool(&pool_id)).unwrap();
    assert_eq!((p.held_a, p.held_b), (0, 0));
    let out = money::balance(&o, HolderKind::Address, &address_word(&w3), &hi).unwrap();
    assert!(out > 0);
    // A second swap of one wallet in one pool in one block is refused.
    let m = Meter::new(u64::MAX, 0, 50);
    let again = cx_run(&mut o, wallet(2), 4, &m, |s, cx| super::swap(s, cx, &swap));
    assert_eq!(again, Err(crate::error::Fail::field(chain_tx::codes::SWAP_HELD, 1)));
}

/// The step runs only under a rule set that runs pools (`clear`): a held
/// swap under rule set L's rules stays held, and the pools' preview
/// settles it.
#[test]
fn the_clearing_step_runs_only_with_pools() {
    let cur = chain_tx::ids::asset_fake6529();
    let meme = [0x33; 32];
    let st = world(&cur, &meme);
    let (lo, hi) = if cur < meme { (cur, meme) } else { (meme, cur) };
    let mut o = Overlay::new(&st);
    let free = &crate::meter::UNMETERED;
    let create = PoolCreate { asset_a: lo, asset_b: hi, amount_a: 100 * ONE, amount_b: 100 * ONE, fee_bps: 30 };
    cx_run(&mut o, wallet(1), 1, free, |s, cx| super::create(s, cx, &create)).unwrap();
    let pool_id = po::pool_id(&[1; 32]);
    // assetIn is assetA, the lower ID: the swap is held on side A.
    let swap = PoolSwap { pool_id, asset_in: lo, amount_in: ONE, min_out: 1 };
    cx_run(&mut o, wallet(2), 2, free, |s, cx| super::swap(s, cx, &swap)).unwrap();
    let pk = keys::pool(&pool_id);
    assert_eq!(typed::get::<typed::Pool, _>(&o, &pk).unwrap().held_a, ONE);
    let without = Params::new(Rules::with_later_ops([0; 32]));
    assert!(!without.pools());
    super::clear(&mut o, &without, &BLOCK, &[7; 32]).unwrap();
    assert_eq!(typed::get::<typed::Pool, _>(&o, &pk).unwrap().held_a, ONE, "no step without pools");
    let with = Params::new(Rules::rule19_preview([0; 32]));
    super::clear(&mut o, &with, &BLOCK, &[7; 32]).unwrap();
    assert_eq!(typed::get::<typed::Pool, _>(&o, &pk).unwrap().held_a, 0, "settled");
    let sw = typed::get::<Swap, _>(&o, &keys::swap(&pool_id, &address_word(&wallet(2)))).unwrap();
    assert_eq!(sw.state, chain_tx::pool_ops::state::CLEARED);
}

/// Step 9's class reads for the four (`wallet::class_reads`), which the
/// meter and both bounds count for a wallet with a policy: one
/// EverydaySpend read for a swap of the currency, a payment of `amountIn`;
/// none for a swap of another asset, a create, a deposit or a withdrawal.
#[test]
fn a_currency_swap_is_the_one_class_read() {
    use chain_tx::ops::Op;
    let rules = Rules::rule19_preview([1; 32]);
    let cur = rules.currency_asset;
    let other = [0x5a; 32];
    let pool_id = [7; 32];
    let st = State::new();
    let reads = |op: &Op| crate::wallet::class_reads(&st, &rules, op, &wallet(1), 1_000).unwrap();
    let swap = |asset_in| Op::PoolSwap(PoolSwap { pool_id, asset_in, amount_in: ONE, min_out: 1 });
    assert_eq!(reads(&swap(cur)), 1, "the currency in: a payment");
    assert_eq!(reads(&swap(other)), 0, "another asset in: MONEY");
    let (asset_a, asset_b) = (cur.min(other), cur.max(other));
    let create = Op::PoolCreate(PoolCreate { asset_a, asset_b, amount_a: ONE, amount_b: ONE, fee_bps: 30 });
    let add = Op::PoolAddLiquidity(po::PoolAddLiquidity { pool_id, max_a: ONE, max_b: ONE, min_shares: 1 });
    let remove = Op::PoolRemoveLiquidity(po::PoolRemoveLiquidity { pool_id, shares: ONE, min_a: 1, min_b: 1 });
    for op in [create, add, remove] {
        assert_eq!(reads(&op), 0, "{op:?}");
    }
}
