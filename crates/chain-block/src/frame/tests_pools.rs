//! Rule version 19's pools in blocks (P61 "Pools"; 5.1 after TXS): pool
//! transactions through admission and dispatch, and the clearing step the
//! frame runs after the block's last transaction, right after the market's,
//! with the mix from the block's header. Rule 19's preview includes the
//! wallet rules for the policy case. The closed case keeps the earlier
//! definition with created assets alone.

use chain_econ::arith::mul_div;
use chain_exec::handlers::pool::draw;
use chain_exec::money;
use chain_exec::typed::{self, Asset, Pool, Swap, SwapList, SwapListAt};
use chain_state::keys::{self, HolderKind};
use chain_state::records;
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::header::{SigEntry, ROLE_COSIGNER};
use chain_tx::ids::asset_fake6529;
use chain_tx::ops::Op;
use chain_tx::pool_ops::{self as po, side, state, PoolCreate, PoolSwap, BPS};
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::testing::Wallet;
use chain_tx::versions::Definition;
use chain_tx::wallet_rules::{Bucket, WalletPolicy, ROLE_NEW_SIGNER};

use super::*;
use crate::testing::*;

const ONE: u128 = 1_000_000_000_000_000_000;
/// A created asset, kind 2, which wallets 1 to 6 hold.
const MEME: B32 = [0x33; 32];
const FEE_BPS: u16 = 30;

fn w(i: u8) -> Wallet {
    Wallet::from_seed(&[b'p', i])
}

fn word(i: u8) -> B32 {
    address_word(&w(i).address())
}

/// The logs' chain with created assets and optional Rule 19 pools.
/// Wallets 1 to 8 each hold 1,000 $fake6529 and 1,000 MEME.
fn chain(pools: bool) -> Chain {
    let mut c = Chain::new(sched(vec![]).map_rule_sets(|r| {
        let mut r = r.clone();
        let mut d = Definition::of(&r);
        chain_tx::assets::open(&mut d);
        r.define(&d);
        r
    }));
    if pools {
        c.sched = rehearsal_schedule(Rules::rule19_preview(NID));
    }
    assert!(!c.sched.rules_at(1).unwrap().pools());
    assert!(!c.sched.rules_at(3).unwrap().pools());
    assert_eq!(c.sched.rules_at(4).unwrap().pools(), pools);
    let meme = Asset {
        kind: 2,
        decimals: 18,
        cap: 21_000_000 * ONE,
        issued: 8_000 * ONE,
        burned: 0,
        controller: [0x52; 32],
        symbol: "MEME".into(),
    };
    typed::put(&mut c.state, &keys::asset(&MEME), &meme).unwrap();
    for i in 1..=8 {
        money::credit(&mut c.state, HolderKind::Address, &word(i), &asset_fake6529(), 1_000 * ONE).unwrap();
        money::credit(&mut c.state, HolderKind::Address, &word(i), &MEME, 1_000 * ONE).unwrap();
    }
    c
}

/// `op` signed by `from`'s wallet at `nonce`, valid from slot `slot`'s
/// start for a minute; the bytes and the transaction's ID.
fn tx(from: &Wallet, op: Op, nonce: u64, slot: u64) -> (Vec<u8>, B32) {
    signed(from, (&[], &[]), op, nonce, slot, (1_000_000_000, 400_000))
}

/// As `tx`, with `cos` co-signing, `news` as NEW_SIGNER entries after them,
/// and `(tipPerRu, maxWork)`.
fn signed(
    from: &Wallet,
    (cos, news): (&[Wallet], &[Wallet]),
    op: Op,
    nonce: u64,
    slot: u64,
    (tip, max_work): (u128, u64),
) -> (Vec<u8>, B32) {
    let at = T0 + slot * SLOT_MS;
    let h = TxHeader {
        rule_version: 19,
        principal: ZERO32,
        key_type: 1,
        key_id: from.key_id(),
        nonce,
        not_before: at,
        expires_at: at + 60_000,
        fee_mode: 3,
        max_fee: 10 * ONE,
        max_work,
        tip_per_ru: tip,
        ..TxHeader::default()
    };
    let op_version = op.version();
    let (op_type, body) = (op.code(), op.to_value());
    let mut t = SignedTx { network_id: NID, header: h, op_type, op_version, body, signatures: vec![] };
    let id = t.tx_id().unwrap();
    let (mut cos, mut news) = (cos.to_vec(), news.to_vec());
    cos.sort_by_key(Wallet::address);
    news.sort_by_key(Wallet::address);
    t.signatures = std::iter::once(from.entry(&id))
        .chain(cos.iter().map(|k| SigEntry { role: ROLE_COSIGNER, ..k.entry(&id) }))
        .chain(news.iter().map(|k| SigEntry { role: ROLE_NEW_SIGNER, ..k.entry(&id) }))
        .collect();
    (t.encode().unwrap(), id)
}

/// A wallet's own policy for W, wallet 1's key, in rule version 9's
/// two-signer state: EVERYDAY P, wallet 1 itself, with a daily limit of
/// `limit`; MONEY, POLICY and STOP ALL [P, B], B wallet 9; RECOVERY B.
fn two_signers(limit: u128) -> WalletPolicy {
    let m = |i: u8| PolicyNode::new(node::MEMBER, vec![], vec![i]);
    let both = || PolicyNode::new(node::ALL, vec![0, 1], vec![]);
    let member = |k: &Wallet| PolicyMember { kind: MEMBER_WALLET, id: address_word(&k.address()) };
    WalletPolicy::from_rules(
        vec![member(&w(1)), member(&w(9))],
        vec![
            (class::MONEY, vec![m(0), m(1), both()]),
            (class::POLICY, vec![m(0), m(1), both()]),
            (class::RECOVERY, vec![m(1)]),
            (class::EVERYDAY, vec![m(0)]),
            (class::STOP, vec![m(0), m(1), both()]),
        ],
        limit,
        7,
    )
}

fn swap_of(c: &Chain, pool_id: &B32, i: u8) -> Swap {
    typed::get::<Swap, _>(&c.state, &keys::swap(pool_id, &word(i))).unwrap()
}

fn pool_of(c: &Chain, pool_id: &B32) -> Pool {
    typed::get::<Pool, _>(&c.state, &keys::pool(pool_id)).unwrap()
}

/// x and y: each side's reserve balance less what is held.
fn reserves(c: &Chain, pool_id: &B32) -> (u128, u128) {
    let p = pool_of(c, pool_id);
    let bal = |a: &B32| money::balance(&c.state, HolderKind::PoolReserve, pool_id, a).unwrap();
    (bal(&p.asset_a) - p.held_a, bal(&p.asset_b) - p.held_b)
}

/// What a taken swap of `amount_in` on `side_` gets when the block's
/// taken inputs are `a` and `b`, at reserves `(x, y)` and the pool's fee:
/// the arithmetic's `floor(a_i g Y / (X 10,000))` or its mirror.
fn out(xy: (u128, u128), side_: u8, amount_in: u128, a: u128, b: u128) -> u128 {
    let g = BPS - u128::from(FEE_BPS);
    let big_x = BPS * xy.0 + g * a;
    let big_y = BPS * xy.1 + g * b;
    let (num, den) = if side_ == side::A { (big_y, big_x) } else { (big_x, big_y) };
    mul_div(amount_in * g, num, den * BPS).unwrap()
}

#[test]
fn pool_transactions_and_the_clearing_step_run_in_blocks() {
    let mut c = chain(true);
    let fake = asset_fake6529();
    let (lo, hi) = if fake < MEME { (fake, MEME) } else { (MEME, fake) };
    let codes = |a: &Applied| a.results.iter().map(|r| r.code).collect::<Vec<_>>();

    // Block 1: wallet 1 opens a pool of 100 and 100.
    let open = PoolCreate { asset_a: lo, asset_b: hi, amount_a: 100 * ONE, amount_b: 100 * ONE, fee_bps: FEE_BPS };
    let (create, create_id) = tx(&w(1), Op::PoolCreate(open), 0, 4);
    let b = c.build(4, Body { txs: vec![create], ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(codes(&a), [0], "{:?}", a.results);
    let pool_id = po::pool_id(&create_id);
    assert_eq!(reserves(&c, &pool_id), (100 * ONE, 100 * ONE));

    // Block 2: swaps on both sides, held by their transactions and settled
    // by the step after the last: wallet 2 sells assetA, wallet 3 assetB,
    // and wallet 4 asks for more than any price gives, so it comes back.
    let xy = reserves(&c, &pool_id);
    let sell = |asset_in: B32, amount_in: u128, min_out: u128| {
        Op::PoolSwap(PoolSwap { pool_id, asset_in, amount_in, min_out })
    };
    let txs = vec![
        tx(&w(2), sell(lo, 10 * ONE, 1), 0, 5).0,
        tx(&w(3), sell(hi, 5 * ONE, 1), 0, 5).0,
        tx(&w(4), sell(lo, ONE, 10 * ONE), 0, 5).0,
    ];
    let b = c.build(5, Body { txs, ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(codes(&a), [0, 0, 0], "each held: code 0 says nothing of its outcome");
    let (two, three, four) = (swap_of(&c, &pool_id, 2), swap_of(&c, &pool_id, 3), swap_of(&c, &pool_id, 4));
    assert_eq!(
        (two.state, two.side, two.out),
        (state::CLEARED, side::A, out(xy, side::A, 10 * ONE, 10 * ONE, 5 * ONE))
    );
    assert_eq!(
        (three.state, three.side, three.out),
        (state::CLEARED, side::B, out(xy, side::B, 5 * ONE, 10 * ONE, 5 * ONE))
    );
    assert_eq!((four.state, four.out), (state::RETURNED, 0));
    let held = |c: &Chain| {
        let p = pool_of(c, &pool_id);
        (p.held_a, p.held_b)
    };
    assert_eq!(held(&c), (0, 0), "nothing stays held past the block");
    // wallet 4's input came back whole; where it is the currency, less the
    // transaction's fee alone
    let paid_back = money::balance(&c.state, HolderKind::Address, &word(4), &lo).unwrap();
    let fee = if lo == fake { a.results[2].fee_paid } else { 0 };
    assert_eq!(paid_back, 1_000 * ONE - fee);

    // Block 3: four swaps of one ratio and one amount on side A, where one
    // passes alone and no two together do: the step takes the one whose
    // draw from the block's mix is lowest, and returns the other three.
    let xy = reserves(&c, &pool_id);
    let (alone, both) = (out(xy, side::A, 10 * ONE, 10 * ONE, 0), out(xy, side::A, 10 * ONE, 20 * ONE, 0));
    assert!(alone > both + 1);
    let min_out = (alone + both) / 2;
    let tied = [5u8, 6, 7, 8];
    let txs = tied.iter().map(|&i| tx(&w(i), sell(lo, 10 * ONE, min_out), 0, 6).0).collect();
    let b = c.build(6, Body { txs, ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(codes(&a), [0, 0, 0, 0]);
    // the mix the block's header revealed, which its RANDAO state keeps
    let mix = chain_state::randao::state(&c.state).unwrap().mix;
    let first = *tied.iter().min_by_key(|&&i| draw(&mix, &pool_id, &word(i))).unwrap();
    for i in tied {
        let sw = swap_of(&c, &pool_id, i);
        if i == first {
            assert_eq!((sw.state, sw.out), (state::CLEARED, alone), "the lowest draw is taken");
        } else {
            assert_eq!((sw.state, sw.out), (state::RETURNED, 0), "wallet {i}");
        }
    }
    assert_eq!(held(&c), (0, 0));
    let list = typed::get::<SwapList, _>(&c.state, &keys::swap_list()).unwrap();
    assert_eq!((list.height, list.count), (c.height, 4), "the block's list, its own height");
}

#[test]
fn a_rule_set_without_pools_runs_no_clearing_step() {
    // Held swaps planted as a block with pools would leave them before its
    // step: under created assets alone the frame never runs the step, so
    // they stay as they are.
    let mut c = chain(false);
    let pool_id = [0x5c; 32];
    let pool = Pool {
        asset_a: MEME,
        asset_b: asset_fake6529(),
        lp_asset: po::lp_asset(&pool_id),
        fee_bps: FEE_BPS,
        pool_version: 1,
        held_a: ONE,
        held_b: 0,
    };
    typed::put(&mut c.state, &keys::pool(&pool_id), &pool).unwrap();
    let swap = Swap { height: 1, side: side::A, amount_in: ONE, min_out: 1, out: 0, state: state::HELD };
    typed::put(&mut c.state, &keys::swap(&pool_id, &word(2)), &swap).unwrap();
    typed::put(&mut c.state, &keys::swap_list(), &SwapList { height: 1, count: 1 }).unwrap();
    typed::put(&mut c.state, &keys::swap_list_at(0), &SwapListAt { pool_id, trader: word(2) }).unwrap();
    let b = c.build(1, Body::default());
    c.apply(&b);
    assert_eq!(swap_of(&c, &pool_id, 2), swap, "still held");
    assert_eq!(pool_of(&c, &pool_id).held_a, ONE);
    assert!(records::exists(&c.state, &keys::swap_list()).unwrap());
    assert_eq!(typed::get::<SwapList, _>(&c.state, &keys::swap_list()).unwrap(), SwapList { height: 1, count: 1 });
}

/// A policy wallet's swap of the currency in blocks (P61 "Pools", 1.29):
/// its phone alone pays `amountIn` under EVERYDAY, through admission, the
/// handler and the clearing step. The bucket is written when the swap is
/// held, stays charged when the clearing step returns the swap, and is not
/// written when the handler fails.
#[test]
fn a_policy_wallets_currency_swap_charges_its_bucket_when_held() {
    let mut c = chain(true);
    let fake = asset_fake6529();
    let (lo, hi) = if fake < MEME { (fake, MEME) } else { (MEME, fake) };
    let codes = |a: &Applied| a.results.iter().map(|r| r.code).collect::<Vec<_>>();
    let limit = 100 * ONE;
    let phone = (0, 600_000);

    // Block 1: wallet 2 opens a pool; wallet 1 sets its first policy, B
    // proving itself with a NEW_SIGNER entry (1.29).
    let open = PoolCreate { asset_a: lo, asset_b: hi, amount_a: 100 * ONE, amount_b: 100 * ONE, fee_bps: FEE_BPS };
    let (create, create_id) = tx(&w(2), Op::PoolCreate(open), 0, 4);
    let policy = signed(&w(1), (&[], &[w(9)]), Op::PolicySet2(two_signers(limit)), 0, 4, (0, 2_000_000)).0;
    let b = c.build(4, Body { txs: vec![create, policy], ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(codes(&a), [0, 0], "{:?}", a.results);
    let pool_id = po::pool_id(&create_id);
    let wallet = w(1).address();
    let bucket = |c: &Chain| chain_exec::wallet::bucket(&c.state, &wallet).unwrap();
    assert_eq!(bucket(&c), Bucket::default(), "no payment yet");
    let swap = |amount_in: u128, min_out: u128| Op::PoolSwap(PoolSwap { pool_id, asset_in: fake, amount_in, min_out });

    // Block 2: P alone swaps 10: held, then cleared. The bucket holds 10.
    let b =
        c.build(5, Body { txs: vec![signed(&w(1), (&[], &[]), swap(10 * ONE, 1), 1, 5, phone).0], ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(codes(&a), [0], "{:?}", a.results);
    assert_eq!(swap_of(&c, &pool_id, 1).state, state::CLEARED);
    let first = bucket(&c);
    assert_eq!(first.used, 10 * ONE);

    // Block 3: P alone swaps 5 asking more than any price gives: held,
    // then returned whole. The 5 stays charged.
    let b = c.build(
        6,
        Body { txs: vec![signed(&w(1), (&[], &[]), swap(5 * ONE, 10 * ONE), 2, 6, phone).0], ..Body::default() },
    );
    let a = c.apply(&b);
    assert_eq!(codes(&a), [0], "{:?}", a.results);
    assert_eq!(swap_of(&c, &pool_id, 1).state, state::RETURNED);
    let second = bucket(&c);
    assert!(second.at_ms > first.at_ms);
    assert_eq!(second, first.after(limit, second.at_ms, 5 * ONE), "a returned swap keeps its charge");

    // Block 4: a swap in no pool passes step 9 and fails in its handler,
    // 0x1002: no bucket is written.
    let missing = Op::PoolSwap(PoolSwap { pool_id: [0x77; 32], asset_in: fake, amount_in: ONE, min_out: 1 });
    let b = c.build(7, Body { txs: vec![signed(&w(1), (&[], &[]), missing, 3, 7, phone).0], ..Body::default() });
    let a = c.apply(&b);
    assert_eq!(codes(&a), [chain_tx::codes::NOT_FOUND], "{:?}", a.results);
    assert_eq!(bucket(&c), second, "a failed swap writes no bucket");
}

/// Replay the same bytes on a second chain and on a fresh reader.
#[test]
fn rule19_replay() {
    let new_chain = || {
        let mut c = chain(true);
        for a in [MEME, asset_fake6529()] {
            for i in 9..=45 {
                money::debit(&mut c.state, HolderKind::Address, &word(1), &a, 6 * ONE).unwrap();
                money::credit(&mut c.state, HolderKind::Address, &word(i), &a, 6 * ONE).unwrap();
            }
        }
        c
    };
    let mut writer = new_chain();
    let mut reader = new_chain();
    let fake = asset_fake6529();
    let (lo, hi) = if fake < MEME { (fake, MEME) } else { (MEME, fake) };
    let sign = |i, op: Op, slot| {
        let wallet = w(i);
        let at = T0 + slot * SLOT_MS;
        let header = TxHeader {
            rule_version: 19,
            principal: ZERO32,
            key_type: 1,
            key_id: wallet.key_id(),
            nonce: 0,
            not_before: at,
            expires_at: at + 60_000,
            fee_mode: 3,
            max_fee: 10 * ONE,
            max_work: 400_000,
            tip_per_ru: 1_000_000_000,
            ..TxHeader::default()
        };
        let mut t = SignedTx {
            network_id: NID,
            header,
            op_type: op.code(),
            op_version: op.version(),
            body: op.to_value(),
            signatures: vec![],
        };
        let id = t.tx_id().unwrap();
        t.signatures.push(wallet.entry(&id));
        (t.encode().unwrap(), id)
    };
    let open = PoolCreate { asset_a: lo, asset_b: hi, amount_a: 100 * ONE, amount_b: 100 * ONE, fee_bps: FEE_BPS };
    let (create, create_id) = sign(1, Op::PoolCreate(open), 4);
    let b1 = writer.build(4, Body { txs: vec![create], ..Body::default() });
    // A peer with the preceding definition must not accept the preview.
    let mut old = new_chain();
    old.sched = old.sched.map_rule_sets(|r| {
        if r.version != 19 {
            return r.clone();
        }
        let mut before = Rules { version: 18, ..r.clone() };
        before.define(chain_tx::versions::definition(18).unwrap());
        before
    });
    assert!(matches!(old.judge(&b1), Verdict::Invalid(_) | Verdict::BadCopy(_)));
    let a = writer.apply(&b1);
    assert_eq!(a.results[0].code, 0, "{:?}", a.results);
    reader.apply(&b1);
    let pool_id = po::pool_id(&create_id);
    let txs: Vec<_> = (2..=45)
        .map(|i| {
            sign(
                i,
                Op::PoolSwap(PoolSwap {
                    pool_id,
                    asset_in: if i % 2 == 0 { lo } else { hi },
                    amount_in: ONE,
                    min_out: if i == 7 { 10 * ONE } else { 1 },
                }),
                5,
            )
            .0
        })
        .collect();
    // These are plain wallet swaps with no other sections beyond context.
    let too_many = writer.draft(5, Body { txs: txs.clone(), ..Body::default() });
    assert_eq!(too_many.block.encoded_len(), 16_464);
    assert_eq!(invalid_of(writer.run_draft(&too_many)), Invalid::Block(crate::validity::Invalid::TooLarge));
    let txs = txs[..43].to_vec();
    let b2 = writer.build(5, Body { txs: txs.clone(), ..Body::default() });
    assert_eq!(b2.block.encoded_len(), 16_104);
    let a = writer.apply(&b2);
    assert_eq!(a.results.iter().map(|r| r.code).collect::<Vec<_>>(), vec![0; 43]);
    reader.apply(&b2);
    let mut recovered = new_chain();
    recovered.apply(&b1);
    recovered.apply(&b2);
    for replica in [&reader, &recovered] {
        assert_eq!(replica.root, writer.root);
        assert_eq!(replica.state.roots(), writer.state.roots());
    }
    let mut reversed = new_chain();
    reversed.apply(&b1);
    let mirror = reversed.build(5, Body { txs: txs.into_iter().rev().collect(), ..Body::default() });
    reversed.apply(&mirror);
    assert_ne!(mirror.root(), b2.root());
    // The reference takes 22 inputs on A and 20 on B. Wallet 7's
    // minimum is unreachable and its whole input returns.
    for replica in [&writer, &reversed] {
        assert_eq!(reserves(replica, &pool_id), (101_728_497_915_624_478_920, 98_424_689_094_100_086_948));
        for i in 2..=44 {
            let swap = swap_of(replica, &pool_id, i);
            let expected = if i == 7 {
                (state::RETURNED, 0)
            } else if i % 2 == 0 {
                (state::CLEARED, 980_695_950_268_177_866)
            } else {
                (state::CLEARED, 1_013_575_104_218_776_054)
            };
            assert_eq!((swap.state, swap.out), expected);
        }
    }
}
