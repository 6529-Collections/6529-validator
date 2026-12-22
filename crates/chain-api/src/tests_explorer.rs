//! The explorer's routes over a hand-made read, store and head state, at
//! the heights the engine test (tests/explorer.rs) can't reach: 1,100
//! blocks, final to 1,090 and safe to 1,097, so a height is found by a
//! walk from the index's mark at 1,024 or its final tip; a block off the
//! chain whose transaction the chain holds elsewhere; a block newer than
//! the read; the store missing a block below a mark; turns with votes; an
//! account's days; each kind of search.
//!
//! Every record's bytes are one real block's (a transfer from a test
//! wallet), so the header and the body decode; heights, slots and roots
//! are the records'.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use chain_block::frame::{Beside, FeePayer};
use chain_block::testing::{genesis, sched, Body, Chain as TestChain, NID};
use chain_exec::consensus::votes::First;
use chain_exec::consensus::RosterEntry;
use chain_exec::typed::{put, BlsKey, BoundAt, KeyAuth, KeyAuthAt, Principal, Roster, ValidatorAuth};
use chain_node::read::ports::Reading;
use chain_node::read::{ChainRead, OwnAccount, Point, RosterRead};
use chain_node::store::index::days::{RosterAt, TurnRows};
use chain_node::store::index::{Index, IndexBlock, IndexTx, Settled, TxOutcome};
use chain_node::store::mem::MemStore;
use chain_node::store::{BlockInfo, BlockRecord, Store};
use chain_state::keys::{self, HolderKind};
use chain_state::State;
use chain_tx::codes::OK;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;
use chain_tx::testing::Wallet;
use node_api::chain::{
    BlockId, BlockState, ChainApi, ChainApiError, ChainState, Coverage, Direction, FindMatch, Transfer, TransferState,
    TxView,
};
use node_api::hex::{h, h32};
use serde_json::{json, Value};

use crate::chain::ChainInfo;
use crate::{AskFn, EngineChainApi};

const E: u128 = 1_000_000_000_000_000_000;
const HEAD: u64 = 1_100;
const FINAL: u64 = 1_090;
/// The read's safe block: fork choice's justified checkpoint's, between the
/// finalized block and the head.
const SAFE: u64 = 1_097;
/// The store lacks this block, below the mark at 1,024: no height under it
/// can be walked to.
const GAP: u64 = 300;
/// The index lacks this block's rows, above the read's finalized block.
const UNINDEXED: u64 = 1_099;
/// The block with the transfer's row and the account's settle row.
const BUSY: u64 = 1_030;
/// The height a block lost its place at, and the root it had.
const LOST_AT: u64 = 1_050;
const LOST: B32 = [0xee; 32];
/// A block that lost its place above the read's finalized block, the only
/// one to hold [`STRAY_TX`].
const STRAY: B32 = [0xef; 32];
const STRAY_AT: u64 = 1_096;
const STRAY_TX: B32 = [0x77; 32];
/// Blocks newer than the read: one at 1,101 the live head's chain doesn't
/// take, and one above the live head.
const ASIDE: B32 = [0xec; 32];
const ABOVE: B32 = [0xed; 32];
/// An identity the head's state authorizes, with no row in the index.
const NEW_ID: B32 = [0x3f; 32];
/// An identity with a balance of its own (Balance[PRINCIPAL]), for fees.
const FUNDED_ID: B32 = [0x3d; 32];
/// FUNDED_ID's bound wallets.
const FUNDED_W1: [u8; 20] = [0x3a; 20];
const FUNDED_W2: [u8; 20] = [0x3b; 20];
/// The first slot of the second day: midnight falls between 1,092 and
/// 1,093, so the turns and the slots around them cross it.
const MIDNIGHT: u64 = 1_093;
/// The first height with a turn in the day logs.
const TURNS_FROM: u64 = 1_080;
/// The validator account, its key and the key's code.
const KEY: B32 = [0x61; 32];

/// A created asset in the head's state.
const MEME: B32 = [0xa7; 32];

fn root_of(h: u64) -> B32 {
    let mut r = [0x5a; 32];
    r[..8].copy_from_slice(&h.to_be_bytes());
    r
}

fn holder() -> Wallet {
    Wallet::from_seed(b"explorer heights")
}

fn word(a: &[u8; 20]) -> B32 {
    let mut w = [0; 32];
    w[12..].copy_from_slice(a);
    w
}

fn account() -> B32 {
    word(&holder().address())
}

const TO: [u8; 20] = [0x92; 20];

/// T0 on day 20,769 so that slot [`MIDNIGHT`] starts day 20,770.
const T0: u64 = 20_770 * chain_tx::rules::DAY_MS - MIDNIGHT * 30_000;

fn the_sched() -> Schedule {
    let rules = chain_tx::rules::Rules::v1(NID);
    Schedule::new(vec![chain_tx::schedule::Entry::new(1, rules.params(), 0, T0)], NID)
}

fn day_of(slot: u64) -> u32 {
    u32::try_from(the_sched().cycle_day(slot).unwrap()).unwrap()
}

/// One real block's bytes: a transfer of 7 from the holder to [`TO`].
fn bytes() -> Vec<u8> {
    use chain_tx::envelope::SignedTx;
    use chain_tx::header::TxHeader;
    use chain_tx::ops::{BalanceTransfer, Op, RECIPIENT_ADDRESS};
    let s = sched(vec![]);
    let mut anchor = genesis(&s);
    chain_exec::money::credit(
        &mut anchor.state,
        HolderKind::Address,
        &account(),
        &chain_tx::ids::asset_fake6529(),
        100 * E,
    )
    .unwrap();
    let tc = TestChain::anchored(s.clone(), anchor);
    let rules = chain_tx::rules::Rules::v1(NID);
    let op = Op::BalanceTransfer(BalanceTransfer {
        asset_id: rules.currency_asset,
        amount: 7 * E,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: word(&TO),
        memo: [0; 32],
    });
    let at = s.slot_start_ms(1).unwrap();
    let header = TxHeader {
        rule_version: rules.version,
        key_type: 1,
        key_id: holder().key_id(),
        not_before: at - 60_000,
        expires_at: at + 3_600_000,
        fee_mode: 3,
        max_fee: E,
        max_work: 200_000,
        ..TxHeader::default()
    };
    let (op_type, body) = (op.code(), op.to_value());
    let mut tx = SignedTx { network_id: NID, header, op_type, op_version: 1, body, signatures: vec![] };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![holder().entry(&id)];
    tc.build(1, Body { txs: vec![tx.encode().unwrap()], ..Body::default() }).block.encode()
}

fn info_at(h: u64) -> BlockInfo {
    BlockInfo { root: root_of(h), parent: root_of(h.saturating_sub(1)), slot: h, height: h, day: day_of(h) }
}

fn entry() -> RosterEntry {
    let mut pubkey = [0u8; 48];
    pubkey[44..].copy_from_slice(&[0x61, 0xc0, 0xde, 0x61]);
    RosterEntry { key_id: KEY, pubkey, account: account(), weight: 50, first: false, active: true }
}

struct Lists(Vec<RosterEntry>);

impl RosterAt for Lists {
    fn at(&self, day: u32) -> Option<(B32, &[RosterEntry])> {
        Some(([0x70 + (day % 8) as u8; 32], self.0.as_slice()))
    }
}

impl RosterRead for Lists {
    fn list(&self, day: u32, root: &B32) -> Option<&[RosterEntry]> {
        (*root == [0x70 + (day % 8) as u8; 32]).then_some(self.0.as_slice())
    }
}

/// The store: the anchor and the chain to height 1,102 (two blocks newer
/// than the read), less [`GAP`], and [`LOST`] at [`LOST_AT`].
fn store(bytes: &[u8]) -> MemStore {
    let mut st = MemStore::new();
    let rec = |i: BlockInfo| BlockRecord {
        root: i.root,
        parent: i.parent,
        slot: i.slot,
        height: i.height,
        day: i.day,
        beside: Beside::default(),
    };
    for h in (0..=HEAD + 2).filter(|h| *h != GAP) {
        st.put_block(&rec(info_at(h)), bytes).unwrap();
    }
    st.put_block(&rec(BlockInfo { root: LOST, ..info_at(LOST_AT) }), bytes).unwrap();
    st.put_block(&rec(BlockInfo { root: STRAY, ..info_at(STRAY_AT) }), bytes).unwrap();
    st.put_block(&rec(BlockInfo { root: ASIDE, ..info_at(HEAD + 1) }), bytes).unwrap();
    st.put_block(&rec(BlockInfo { root: ABOVE, parent: root_of(HEAD + 2), ..info_at(HEAD + 3) }), bytes).unwrap();
    st
}

/// The index: every block's rows to the head, final to [`FINAL`] at a
/// known time, the transfer's row with its result at [`BUSY`] and a settle
/// row paying the account; turns from [`TURNS_FROM`], each block carrying
/// the key's vote for the slot before; `busy` is given the [`BUSY`]
/// block's rows before the index keeps them.
fn index(bytes: &[u8], busy: impl FnOnce(&mut IndexBlock)) -> Index {
    let mut busy = Some(busy);
    let s = the_sched();
    let block = chain_block::codec::Block::decode(bytes).unwrap();
    let mut ix = Index::in_memory_with_days();
    for h in (1..=HEAD).filter(|h| *h != UNINDEXED) {
        let i = info_at(h);
        let mut b = IndexBlock::from_body(&i, &Default::default(), s.slot_start_ms(h).unwrap());
        b.executed = true;
        b.proposer_key = KEY;
        b.proposer_account = account();
        if h == BUSY {
            b = IndexBlock {
                executed: true,
                proposer_key: KEY,
                proposer_account: account(),
                ..IndexBlock::from_body(&i, &block.body, b.time_ms)
            };
            for t in &mut b.txs {
                t.result = Some(TxOutcome { code: 0, detail: 0, fee_paid: 5, ru_used: 1_000 });
            }
            b.settled = vec![Settled {
                account: account(),
                key_id: KEY,
                cycle: day_of(0),
                first: Some(day_of(0)),
                award: 40 * E,
                proposer_issued: 10 * E,
                voter_issued: 30 * E,
                proposer_returned: 0,
                voter_returned: 0,
                released: E,
                fees: 0,
                forfeited: 0,
                charged: 0,
                unvested: 39 * E,
                claimable_paid: 0,
            }];
            if let Some(f) = busy.take() {
                f(&mut b);
            }
        }
        let turn = (h >= TURNS_FROM).then(|| {
            let vote = First { slot: h - 1, key_id: KEY, account: account(), w: 50, index: 0, weight: 50 };
            TurnRows::of(&i, &entry(), &[vote], &s, &Lists(vec![entry()]))
        });
        ix.kept_turn(b, turn.as_ref()).unwrap();
    }
    // the stray block, kept and not on the read's chain, its transaction
    // nowhere else
    let mut stray = IndexBlock::from_body(&BlockInfo { root: STRAY, ..info_at(STRAY_AT) }, &block.body, 0);
    for t in &mut stray.txs {
        t.tx_id = STRAY_TX;
        t.result = Some(TxOutcome { code: 0, detail: 0, fee_paid: 5, ru_used: 1_000 });
    }
    stray.executed = true;
    // Its execution named a sponsor: a block off the read's chain shows none.
    stray.extra.fee_payers(&[(0, FeePayer { mode: 2, sponsor: [0xe7; 20], allowance_id: None })]);
    ix.kept(stray).unwrap();
    let fin: Vec<B32> = (1..=FINAL).map(root_of).collect();
    ix.finalized_at(&fin, &[], 123_456).unwrap();
    ix
}

/// The head's state: the account's balance, its authorization and key,
/// and the head day's list with the key on it.
fn head_state() -> State {
    let mut s = State::new();
    let a = account();
    chain_exec::money::credit(&mut s, HolderKind::Address, &a, &chain_tx::ids::asset_fake6529(), 9 * E).unwrap();
    put(&mut s, &keys::validator_auth(&a), &ValidatorAuth { keys: 1, ..ValidatorAuth::default() }).unwrap();
    put(&mut s, &keys::key_auth_at(&a, 0), &KeyAuthAt { key_id: KEY }).unwrap();
    let ka = KeyAuth {
        account: a,
        pubkey: BlsKey(entry().pubkey),
        share: 10_000,
        status: KeyAuth::NAMED,
        changed_day: 0,
        index: 0,
    };
    put(&mut s, &keys::key_auth(&KEY), &ka).unwrap();
    put(&mut s, &keys::validator_auth(&NEW_ID), &ValidatorAuth { keys: 1, ..ValidatorAuth::default() }).unwrap();
    // A funded identity: 3 in Balance[PRINCIPAL], and 1 under its word as
    // an address holder, which is not its balance.
    let fake = chain_tx::ids::asset_fake6529();
    chain_exec::money::credit(&mut s, HolderKind::Principal, &FUNDED_ID, &fake, 3 * E).unwrap();
    chain_exec::money::credit(&mut s, HolderKind::Address, &FUNDED_ID, &fake, 1).unwrap();
    // Its two bound wallets, the first holding 5 (P61 6.3's holdings).
    let pr = Principal {
        kind: Principal::PERSON,
        status: Principal::ACTIVE,
        anchor: FUNDED_W1,
        wallets: 2,
        ..Principal::default()
    };
    put(&mut s, &keys::principal(&FUNDED_ID), &pr).unwrap();
    for (i, w) in [FUNDED_W1, FUNDED_W2].into_iter().enumerate() {
        put(&mut s, &keys::bound_at(&FUNDED_ID, i as u8), &BoundAt { address: w }).unwrap();
    }
    chain_exec::money::credit(&mut s, HolderKind::Address, &word(&FUNDED_W1), &fake, 5 * E).unwrap();
    let today = day_of(HEAD);
    put(&mut s, &keys::roster(today), &Roster { roster_root: [0x70 + (today % 8) as u8; 32], ..Roster::default() })
        .unwrap();
    // A created asset of no decimal places (rule version 12).
    let meme = chain_exec::typed::Asset {
        kind: 2,
        decimals: 0,
        cap: 1_000,
        issued: 100,
        burned: 0,
        controller: FUNDED_ID,
        symbol: "MEME".into(),
    };
    put(&mut s, &keys::asset(&MEME), &meme).unwrap();
    s
}

fn info() -> ChainInfo {
    let s = the_sched();
    ChainInfo {
        state: ChainState::Live,
        reason: None,
        off_detail: None,
        proposes: true,
        proposes_why: None,
        network_id: Some(NID),
        registry_domain: [0x77; 32],
        start_day: Some(day_of(0)),
        start_ms: s.slot_start_ms(0),
        currency: node_api::chain::Currency {
            symbol: "$fake6529".into(),
            asset_id: h32(&chain_tx::ids::asset_fake6529()),
            decimals: 18,
            test: true,
        },
        switch: None,
        catch_up: None,
        schedule: Some(Arc::new(s)),
        sync: None,
        own_turns: Vec::new(),
        own_turns_day: None,
        refetch: None,
        tdh_days: None,
    }
}

/// The routes over the read (head at [`HEAD`], final at [`FINAL`]), the
/// store, whose live head is two blocks newer, and the head's state.
fn api() -> EngineChainApi {
    api_with(|_| {}).0
}

/// [`api`], with `more` written into the index first, and how many times
/// the routes asked the driver.
fn api_with(more: impl FnOnce(&mut Index)) -> (EngineChainApi, Arc<AtomicUsize>) {
    api_busy(|_| {}, more)
}

/// [`api_with`], with `busy` given the [`BUSY`] block's rows first
/// ([`index`]).
fn api_busy(busy: impl FnOnce(&mut IndexBlock), more: impl FnOnce(&mut Index)) -> (EngineChainApi, Arc<AtomicUsize>) {
    let bytes = bytes();
    let mut ix = index(&bytes, busy);
    more(&mut ix);
    let s = Arc::new(the_sched());
    let pt = |h: u64| Point { root: root_of(h), slot: h, height: h, time_ms: s.slot_start_ms(h).unwrap() };
    let read = Arc::new(ChainRead {
        head: pt(HEAD),
        finalized: pt(FINAL),
        finalized_epoch: 0,
        finalized_tdh_day: 0,
        safe: pt(SAFE),
        safe_epoch: 137,
        above_final: (FINAL + 1..=HEAD).map(root_of).collect::<BTreeSet<B32>>(),
        base_fees: Vec::new(),
        schedule: Arc::clone(&s),
        own: Arc::new(vec![OwnAccount { account: account(), address: Some(holder().address()), keys: Vec::new() }]),
        accounts: Vec::new(),
        day: None,
        state_records: 0,
        index: Arc::new(RwLock::new(ix)),
        at_ms: pt(HEAD).time_ms,
        days: Default::default(),
    });
    let st = Arc::new(store(&bytes));
    let state = Arc::new(head_state());
    let lists = Arc::new(Lists(vec![entry()]));
    let asks = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asks);
    let ask: AskFn = Arc::new(move |q| {
        counted.fetch_add(1, Ordering::SeqCst);
        q(&Reading {
            head: &*state,
            head_root: root_of(HEAD + 2),
            finalized: &*state,
            finalized_root: root_of(FINAL),
            schedule: &s,
            rosters: &*lists,
            blocks: &*st,
            tdh: None,
        });
        true
    });
    (EngineChainApi::new(Arc::new(move || Some(Arc::clone(&read))), Arc::new(info)).with_ask(ask), asks)
}

/// Final heights from the mark and from the final tip, the next block
/// from the walk, the transfer's row final with its time; above the read's
/// finalized block, safe up to its safe block and not final above it; the
/// votes and the slots around.
#[test]
fn a_block_is_found_by_its_height_at_any_depth() {
    let api = api();
    for h in [GAP + 2, 500, 1_023, 1_024, 1_025, BUSY, FINAL, FINAL + 1, SAFE, HEAD] {
        let b = api.block(&BlockId::Height(h)).unwrap_or_else(|e| panic!("height {h}: {e:?}"));
        assert_eq!((b.height, b.root.clone()), (h, h32(&root_of(h))), "height {h}");
        let want = if h <= FINAL {
            BlockState::Final
        } else if h <= SAFE {
            BlockState::Safe
        } else {
            BlockState::NotFinal
        };
        assert_eq!(b.state, want, "height {h}");
        let next = (h < HEAD).then(|| (h + 1, h32(&root_of(h + 1))));
        assert_eq!(b.next.map(|n| (n.height, n.root)), next, "height {h}'s next");
        assert_eq!(b.parent.map(|p| p.root), Some(h32(&root_of(h - 1))));
        assert_eq!(b.currency, "$fake6529");
    }
    let busy = api.block(&BlockId::Height(BUSY)).unwrap();
    let t = &busy.transactions[0];
    assert_eq!((t.state, t.final_time, t.own), (TransferState::Final, Some(123_456), Some(Direction::Out)));
    assert!(t.block.as_ref().is_some_and(|b| b.final_ && b.safe), "a final block is safe too");
    assert!(t.result.as_ref().is_some_and(|r| r.ok) && t.fee.is_some_and(|f| f.0 == 5));
    assert_eq!(busy.final_time, Some(123_456), "kept for a block with rows");
    assert_eq!(api.block(&BlockId::Height(1_025)).unwrap().final_time, None, "none kept without rows");
    // A block without the index's results: its transfer from the bytes,
    // result not recorded.
    let plain = api.block(&BlockId::Height(1_025)).unwrap();
    assert!(plain.transactions[0].result.is_none() && plain.transactions[0].fee.is_none() && plain.fees.is_none());
    // Votes, and the slots around, from the day logs.
    let b = api.block(&BlockId::Height(1_095)).unwrap();
    let votes = b.votes.expect("recorded");
    assert_eq!((votes.len(), votes[0].slot, votes[0].height, votes[0].own), (1, 1_094, Some(1_094), true));
    assert_eq!((b.votes_recorded, votes[0].key_code.as_deref()), (Coverage::All, Some("61c0de61")));
    let p = b.proposer.unwrap();
    assert!(p.recorded && p.own && p.key_code.as_deref() == Some("61c0de61"));
    let around = b.around.expect("all after the turns began");
    assert_eq!(around.iter().map(|c| c.slot).collect::<Vec<_>>(), (1_087..=HEAD).collect::<Vec<_>>());
    assert!(around.iter().all(|c| c.own == (c.slot != UNINDEXED) && c.height.is_some() == (c.slot != UNINDEXED)));
    assert_eq!(around.iter().filter(|c| c.final_).count(), 4, "1,087 to 1,090");
    let safe: Vec<u64> = around.iter().filter(|c| c.safe).map(|c| c.slot).collect();
    assert_eq!(safe, (1_087..=SAFE).collect::<Vec<_>>(), "the final slots, then up to the safe block's");
    // Before the turns: no votes, nothing around, the proposer from the
    // index's execution.
    let early = api.block(&BlockId::Height(1_000)).unwrap();
    assert_eq!((early.votes, early.votes_recorded, early.around), (None, Coverage::None, None));
    // Across midnight: the first block of the day carries a vote for the
    // last slot of the day before, placed on that day's roster copy; the
    // slots around reach back into that day's log, and forward from it.
    assert!(day_of(MIDNIGHT - 1) < day_of(MIDNIGHT));
    let after = api.block(&BlockId::Height(MIDNIGHT)).unwrap();
    let v = &after.votes.expect("recorded")[0];
    assert_eq!((v.slot, v.height, v.key_code.as_deref()), (MIDNIGHT - 1, Some(MIDNIGHT - 1), Some("61c0de61")));
    let cells = after.around.expect("recorded");
    assert!(cells.iter().filter(|c| c.slot < MIDNIGHT).all(|c| c.height == Some(c.slot)), "the day before's");
    let before = api.block(&BlockId::Height(MIDNIGHT - 3)).unwrap().around.expect("recorded");
    assert!(
        before.iter().filter(|c| c.slot >= MIDNIGHT && c.slot != UNINDEXED).all(|c| c.height == Some(c.slot)),
        "the day after's"
    );
    // The block above the one the store lacks: no parent to link to.
    assert_eq!(api.block(&BlockId::Height(GAP + 1)).unwrap().parent, None);
}

/// Off the chain: the chain's block at its height, and its transaction as
/// the chain holds it elsewhere, never about to be final. Newer than the
/// read: on the live head's chain. Gaps: below the read's finalized
/// block, not here (404); above it, not indexed yet (503).
#[test]
fn a_block_off_the_chain_newer_or_missing_says_so() {
    let api = api();
    let off = api.block(&BlockId::Root(h32(&LOST))).unwrap();
    assert_eq!((off.state, off.next.clone()), (BlockState::OffChain, None));
    assert_eq!(off.chain_block.map(|l| (l.height, l.root)), Some((LOST_AT, h32(&root_of(LOST_AT)))));
    let t = &off.transactions[0];
    assert_eq!((t.state, t.final_eta, t.final_time), (TransferState::Final, None, None), "final in block {BUSY}");
    assert_eq!((t.fee, off.fees), (None, None), "that execution didn't count");
    let newer = api.block(&BlockId::Root(h32(&root_of(HEAD + 1)))).unwrap();
    assert_eq!((newer.state, newer.next.map(|n| n.height)), (BlockState::NotFinal, Some(HEAD + 2)));
    // Off the chain below the finalized block's height: neither final nor
    // safe.
    assert!(off.transactions.iter().all(|t| t.block.as_ref().is_some_and(|b| !b.final_ && !b.safe)));
    assert_eq!(api.block(&BlockId::Height(HEAD + 1)), Err(ChainApiError::NotFound), "above the read's head");
    assert_eq!(api.block(&BlockId::Height(GAP - 100)), Err(ChainApiError::NotFound), "below a block the store lacks");
    assert_eq!(api.block(&BlockId::Height(UNINDEXED)), Err(ChainApiError::Unavailable));
    assert_eq!(api.block(&BlockId::Root(h32(&root_of(GAP)))), Err(ChainApiError::NotFound));
    // Newer than the read: aside from the live head's chain, or above it.
    let aside = api.block(&BlockId::Root(h32(&ASIDE))).unwrap();
    assert_eq!((aside.state, aside.chain_block.map(|l| l.height)), (BlockState::OffChain, Some(HEAD + 1)));
    let above = api.block(&BlockId::Root(h32(&ABOVE))).unwrap();
    assert_eq!((above.state, above.chain_block), (BlockState::OffChain, None));
    // A transaction only a block off the chain holds: that block, no
    // execution counted, found by a search too.
    let stray = api.tx(&h32(&STRAY_TX)).unwrap().tx;
    // Its block is below the safe block's height, on another branch: not
    // safe.
    const { assert!(FINAL < STRAY_AT && STRAY_AT < SAFE) };
    assert_eq!(
        (stray.state, stray.block.as_ref().map(|b| (b.height, b.root.clone(), b.safe))),
        (TransferState::WaitingForBlock, Some((STRAY_AT, h32(&STRAY), false)))
    );
    let lost = api.block(&BlockId::Root(h32(&STRAY))).unwrap();
    assert_eq!((lost.state, lost.chain_block.map(|l| l.height)), (BlockState::OffChain, Some(STRAY_AT)));
    assert!(stray.fee.is_none() && stray.result.is_none() && stray.computation.is_none());
    let found = api.find(&h32(&STRAY_TX)).unwrap().matches;
    assert!(matches!(
        &found[..],
        [FindMatch::Tx { state: TransferState::WaitingForBlock, height: Some(STRAY_AT), .. }]
    ));
    // The transaction by its ID: on the chain at BUSY.
    let id = off.transactions[0].id.clone();
    let tv = api.tx(&id).unwrap();
    assert_eq!((tv.tx.block.map(|b| b.height), tv.tx.state), (Some(BUSY), TransferState::Final));
}

/// An account at the head: its balance, its key on today's list, its
/// days from the ledger with what the settle paid, its totals.
#[test]
fn an_account_reads_its_head_and_its_ledger() {
    let api = api();
    let a = api.account(&h(&holder().address())).unwrap();
    assert_eq!((a.own, a.available.0, a.currency.as_str()), (true, 9 * E, "$fake6529"));
    let v = a.validator.expect("a validator");
    assert!(v.authorized && v.on_list);
    assert_eq!(a.keys.len(), 1);
    assert_eq!((a.keys[0].key_code.as_deref(), a.keys[0].share, a.keys[0].named), (Some("61c0de61"), 10_000, true));
    let first = a.days.last().expect("the chain's first day");
    assert_eq!(first.day, day_of(0));
    let award = first.award.as_ref().expect("paid");
    assert_eq!((award.total.0, award.blocks_part.0, award.votes_part.0), (40 * E, 10 * E, 30 * E));
    assert_eq!(first.paid_for.map(|p| (p.first_day, p.last_day)), Some((Some(day_of(0)), day_of(0))));
    assert!(a.days.iter().all(|d| d.awards_recorded));
    // This computer's account: the Awards page's earned, from its balance:
    // 9 held, 7 sent and its fee of 5 base units.
    assert_eq!((a.totals.earned.0, a.totals.from_day, a.totals.from_date), (16 * E + 5, None, None));
    let made: u64 = a.days.iter().filter_map(|d| d.blocks).map(u64::from).sum();
    assert_eq!(made, a.totals.blocks);
    assert_eq!(a.totals.blocks, HEAD - 1, "every block on the read's chain but the unindexed one");
    let to = api.account(&h(&TO)).unwrap();
    assert!(!to.own && to.validator.is_none() && to.keys.is_empty());
    assert_eq!(api.account(&h32(&[0x3e; 32])), Err(ChainApiError::NotFound));
    // An identity the head's state authorizes: its page, and an empty list.
    let new = api.account(&h32(&NEW_ID)).unwrap();
    assert!(new.validator.is_some() && new.keys.is_empty());
    assert_eq!(api.account_transfers(&h32(&NEW_ID), None, 20).unwrap().transfers, vec![]);
    // An identity's balance is its own, Balance[PRINCIPAL p].
    let funded = api.account(&h32(&FUNDED_ID)).unwrap();
    assert_eq!(funded.available.0, 3 * E);
    assert_eq!(new.available.0, 0);
    // Its holdings (P61 6.3): the leftover, each bound wallet's balance in
    // BoundAt order, and the sum; `available` stays the leftover.
    let held = funded.holdings.expect("an identity's holdings");
    assert_eq!((held.total.0, held.identity.0), (8 * E, 3 * E));
    let wallets: Vec<(String, u128)> = held.wallets.iter().map(|w| (w.address.clone(), w.amount.0)).collect();
    assert_eq!(wallets, vec![(h(&FUNDED_W1), 5 * E), (h(&FUNDED_W2), 0)]);
    let none = new.holdings.expect("an identity with no wallet");
    assert_eq!((none.total.0, none.identity.0, none.wallets.len()), (0, 0, 0));
    // An address account has none.
    assert_eq!((a.holdings.clone(), to.holdings.clone()), (None, None));
    let got = api.account_transfers(&h(&TO), None, 20).unwrap().transfers;
    assert_eq!(got.iter().map(|t| (t.dir, t.height)).collect::<Vec<_>>(), vec![(Direction::In, Some(BUSY))]);
}

/// The live head's walk stops at 64 steps: further down it places nothing.
#[test]
fn the_live_heads_walk_is_short() {
    let st = store(&bytes());
    assert_eq!(
        crate::explorer::on_live_head(&st, &root_of(HEAD + 2), HEAD - 60).map(|(b, _)| b.height),
        Some(HEAD - 60)
    );
    assert_eq!(crate::explorer::on_live_head(&st, &root_of(HEAD + 2), 1_000), None);
}

/// Each kind of search: a key code on today's list, a date, an address's
/// first digits, a whole ID without its 0x, a height the node can't place.
#[test]
fn a_search_finds_each_kind() {
    let api = api();
    let one = |q: &str| api.find(q).unwrap().matches;
    assert!(
        matches!(&one("61c0de61")[..], [FindMatch::Key { own: true, account: Some(_), .. }]),
        "{:?}",
        one("61c0de61")
    );
    let date = node_api::chain::FindText::of(&crate::date::date_of(day_of(0)), day_of(HEAD)).day;
    assert_eq!(date, Some(day_of(0)));
    assert!(one(&crate::date::date_of(day_of(0))).iter().any(|m| matches!(m, FindMatch::Day { .. })));
    let to = h(&TO);
    assert!(one(&to[..8]).iter().any(|m| matches!(m, FindMatch::Account { account, .. } if *account == to)));
    let lost = h32(&LOST);
    assert!(matches!(&one(&lost[2..])[..], [FindMatch::Block { on_chain: false, state: BlockState::OffChain, .. }]));
    assert!(one(&UNINDEXED.to_string()).is_empty());
    assert!(matches!(&one("1024")[..], [FindMatch::Block { height: 1_024, on_chain: true, .. }]));
    let busy_tx = api.block(&BlockId::Height(BUSY)).unwrap().transactions[0].id.clone();
    let found = one(&busy_tx);
    assert!(matches!(&found[..], [FindMatch::Tx { state: TransferState::Final, .. }]), "once: {found:?}");
}

/// A transaction's operation and its signer, from its item in its block:
/// the block read once, so a second view asks the driver nothing. A row
/// whose item in the block is another transaction shows neither.
#[test]
fn a_transaction_shows_its_operation_and_its_signer() {
    let (api, asks) = api_with(|_| {});
    let id = api.block(&BlockId::Height(BUSY)).unwrap().transactions[0].id.clone();
    let before = asks.load(Ordering::SeqCst);
    let tv = api.tx(&id).unwrap();
    assert_eq!(asks.load(Ordering::SeqCst), before + 1, "one read of the block");
    let currency = chain_tx::rules::Rules::v1(NID).currency_asset;
    assert_eq!(
        serde_json::to_value(&tv.op).unwrap(),
        json!({ "type": "balance_transfer", "recipient": h(&TO), "recipient_kind": "address",
                "amount": (7 * E).to_string(), "asset": h32(&currency), "memo": null })
    );
    assert_eq!(
        serde_json::to_value(&tv.signers).unwrap(),
        json!([ { "role": "signer", "key_type": 1, "key_id": h32(&holder().key_id()), "wallet": h(&holder().address()),
                  "session_key": null, "grant": null } ])
    );
    assert_eq!(api.tx(&id).unwrap(), tv, "the same view");
    assert_eq!(asks.load(Ordering::SeqCst), before + 1, "from the block's items held");
    let stray = api.tx(&h32(&STRAY_TX)).unwrap();
    assert_eq!((stray.op, stray.signers), (None, None), "its block's item is another transaction");
}

/// A transfer of a created asset is named from the head's state (rule
/// version 12): its symbol, places and kind, so no page writes it as the
/// currency. One with no Asset record keeps its bare ID; the currency's
/// rows carry their own and ask nothing; all the rows are one read.
#[test]
fn a_created_assets_transfer_is_named_from_the_head() {
    use node_api::chain::TxAsset;
    let (api, asks) = api_with(|_| {});
    let id = api.block(&BlockId::Height(BUSY)).unwrap().transactions[0].id.clone();
    let tv = api.tx(&id).unwrap();
    let cur = tv.tx.asset.clone().unwrap();
    assert_eq!((cur.symbol.as_deref(), cur.decimals, cur.kind), (Some("$fake6529"), Some(18), Some(1)));
    let before = asks.load(Ordering::SeqCst);
    let mut again = tv.tx.clone();
    crate::explorer::name_assets(&api, std::iter::once(&mut again));
    assert_eq!((asks.load(Ordering::SeqCst), &again), (before, &tv.tx), "the currency's rows ask nothing");
    let bare = |id: B32| Some(TxAsset { id: h32(&id), symbol: None, decimals: None, kind: None });
    let (mut made, mut unknown) = (tv.tx.clone(), tv.tx.clone());
    (made.asset, unknown.asset) = (bare(MEME), bare([0x77; 32]));
    crate::explorer::name_assets(&api, [&mut made, &mut unknown]);
    assert_eq!(asks.load(Ordering::SeqCst), before + 1, "one read for all the rows");
    assert_eq!(
        made.asset,
        Some(TxAsset { id: h32(&MEME), symbol: Some("MEME".into()), decimals: Some(0), kind: Some(2) })
    );
    assert_eq!(unknown.asset, bare([0x77; 32]), "no Asset record: the bare ID");
    // As JSON: a node before rule version 12 sends neither field.
    let old: TxAsset = serde_json::from_value(json!({ "id": h32(&MEME), "symbol": null })).unwrap();
    assert_eq!((old.decimals, old.kind), (None, None));
    assert_eq!(serde_json::to_value(bare(MEME)).unwrap(), json!({ "id": h32(&MEME), "symbol": null }));
}

/// Held block items stay within their bounds, newest kept.
#[test]
fn the_block_items_held_stay_within_their_bounds() {
    let held = crate::explorer::BlockItems::default();
    for i in 0..100u8 {
        held.put([i; 32], Arc::new(vec![vec![i; 10]]));
    }
    assert_eq!(held.len(), 64);
    assert!(held.get(&[0; 32]).is_none() && held.get(&[99; 32]).is_some());
    // The oldest goes first, and a read makes a block the newest.
    assert!(held.get(&[36; 32]).is_some());
    held.put([100; 32], Arc::new(vec![]));
    assert!(held.get(&[36; 32]).is_some() && held.get(&[37; 32]).is_none());
    // A block larger than the bound isn't held; the others leave for a
    // large one that fits.
    held.put([101; 32], Arc::new(vec![vec![0; 9 << 20]]));
    assert!(held.get(&[101; 32]).is_none());
    held.put([102; 32], Arc::new(vec![vec![0; 8 << 20]]));
    assert_eq!((held.len(), held.get(&[102; 32]).is_some()), (1, true));
}

/// A non-transfer row of the index, its result recorded.
fn op_row(position: u32, tx_id: B32, op_type: u16, principal: B32, key_id: B32) -> IndexTx {
    IndexTx {
        position,
        tx_id,
        op_type,
        principal,
        key_id,
        nonce_lane: 0,
        nonce: u64::from(position),
        max_fee: 9,
        transfer: None,
        result: Some(TxOutcome { code: 0, detail: 0, fee_paid: 2, ru_used: 300 }),
    }
}

/// `GET /chain/account/{account}/txs`: an identity's operations; a wallet's
/// operations with its transfers, newest first, paged by a transaction's
/// ID as `/transfers` pages; a cursor the node never saw ends the list.
#[test]
fn an_accounts_transactions_hold_its_transfers_and_the_rest() {
    let wallet = account();
    let (api, _) = api_with(|ix| {
        let time = the_sched().slot_start_ms(UNINDEXED).unwrap();
        let mut b = IndexBlock::from_body(&info_at(UNINDEXED), &Default::default(), time);
        b.executed = true;
        b.txs = vec![
            op_row(0, [0x41; 32], chain_tx::ops::code::HANDLE_CLAIM, NEW_ID, wallet),
            // A session key's: the identity's alone.
            op_row(1, [0x42; 32], chain_tx::ops::code::RATING_SET, NEW_ID, [0x5e; 32]),
        ];
        ix.kept(b).unwrap();
    });
    let rows = |a: &str, before: Option<&str>, limit| {
        let l = api.account_txs(a, before, limit).unwrap();
        (
            l.transactions.iter().map(|t| (t.block.as_ref().map(|b| b.height), t.kind.clone())).collect::<Vec<_>>(),
            l.more,
        )
    };
    let at = Some(UNINDEXED);
    assert_eq!(rows(&h32(&NEW_ID), None, 20), (vec![(at, "0x0701".to_string()), (at, "0x0103".to_string())], false));
    let first = api.account_txs(&h32(&NEW_ID), None, 1).unwrap();
    assert_eq!((first.transactions[0].from.clone(), first.transactions[0].own), (h32(&NEW_ID), None));
    let me = h(&holder().address());
    let all = (vec![(at, "0x0103".to_string()), (Some(BUSY), "transfer".to_string())], false);
    assert_eq!(rows(&me, None, 20), all);
    // Paged one at a time, by the ID of the last row.
    let one = api.account_txs(&me, None, 1).unwrap();
    assert!(one.more);
    let next = api.account_txs(&me, Some(&one.transactions[0].id), 1).unwrap();
    assert_eq!((next.transactions[0].kind.as_str(), next.more), ("transfer", false));
    assert_eq!(rows(&me, Some(&next.transactions[0].id), 1), (vec![], false));
    assert_eq!(rows(&me, Some(&h32(&[0x99; 32])), 20), (vec![], false), "a cursor the node never saw");
    // The recipient's, and an account with none.
    assert_eq!(rows(&h(&TO), None, 20), (vec![(Some(BUSY), "transfer".to_string())], false));
    assert_eq!(rows(&h32(&FUNDED_ID), None, 20), (vec![], false));
    assert!(matches!(api.account_txs(&me, Some("0x12"), 20), Err(ChainApiError::BadRequest(_))));
    assert!(matches!(api.account_txs("0x12", None, 20), Err(ChainApiError::BadRequest(_))));
}

/// A bid's result says it went in, never that it bought: its block's end
/// decides what it buys, and a held fill's code is 0 either way (rule
/// version 14's market). Any other operation that ran went through.
#[test]
fn a_bids_result_says_it_went_in_not_that_it_bought() {
    use chain_tx::ops::code;
    let tx = |op_type: u16| IndexTx {
        position: 0,
        tx_id: [1; 32],
        op_type,
        principal: [0; 32],
        key_id: [2; 32],
        nonce_lane: 0,
        nonce: 0,
        max_fee: 0,
        transfer: None,
        result: Some(TxOutcome { code: 0, detail: 0, fee_paid: 1, ru_used: 1 }),
    };
    let words = |op: u16| crate::explorer::result_of(&tx(op)).map(|r| r.words);
    assert_eq!(words(code::ORDER_FILL).as_deref(), Some("The bid went in. Its block's end decided what it bought."));
    assert_eq!(words(code::ORDER_CREATE).as_deref(), Some("It went through."));
}

/// Who paid the transfer's fee, on `/chain/tx/{id}` and on its row in
/// `/transfers`, with `payers` the [`BUSY`] block's fee payers as
/// execution gives them (`Applied::fee_payers`; none for a block from a
/// rebuild whose old extra.log record was lost)
/// and `code` its result: each view's `fee_paid_by`, and the view read
/// back from its JSON.
fn fee_paid_by(payers: Option<Vec<(u32, FeePayer)>>, code: u16) -> (Option<Value>, Option<Value>) {
    let busy = move |b: &mut IndexBlock| {
        for t in &mut b.txs {
            t.result = Some(TxOutcome { code, detail: 0, fee_paid: 5, ru_used: 1_000 });
        }
        if let Some(p) = payers {
            b.extra.fee_payers(&p);
        }
    };
    let (api, _) = api_busy(busy, |_| {});
    let id = api.block(&BlockId::Height(BUSY)).unwrap().transactions[0].id.clone();
    let tv = api.tx(&id).unwrap();
    let row = api.account_transfers(&h(&TO), None, 20).unwrap().transfers.remove(0);
    assert_eq!(row.id, id);
    let (tj, rj) = (serde_json::to_value(&tv).unwrap(), serde_json::to_value(&row).unwrap());
    assert_eq!(serde_json::from_value::<TxView>(tj.clone()).unwrap(), tv, "read back");
    assert_eq!(serde_json::from_value::<Transfer>(rj.clone()).unwrap(), row, "read back");
    (tj.get("fee_paid_by").cloned(), rj.get("fee_paid_by").cloned())
}

/// A block from a rebuild whose old extra.log record was lost, or one a
/// release before the fee sponsors' row kept, doesn't say who paid:
/// `fee_paid_by` is left out.
#[test]
fn a_rebuilt_rows_fee_payer_is_left_out() {
    assert_eq!(fee_paid_by(None, OK), (None, None));
}

/// A mode-1 fee its allowance paid names the allowance and its sponsor.
#[test]
fn a_fee_an_allowance_paid_names_it() {
    let paid = FeePayer { mode: 1, sponsor: [0xe5; 20], allowance_id: Some([0x77; 32]) };
    let want = json!({ "mode": 1, "sponsor": h(&[0xe5; 20]), "allowance_id": h32(&[0x77; 32]) });
    assert_eq!(fee_paid_by(Some(vec![(0, paid)]), OK), (Some(want.clone()), Some(want)));
}

/// A row execution named no payer for, in a block whose payers are known,
/// reads null, failed or not: a mode-3 fee, and a mode-1 failure its
/// allowance doesn't pay, which its second payer pays and which chain-block
/// leaves out of `Applied::fee_payers` (its fee_payers test).
#[test]
fn a_known_blocks_row_with_no_payer_reads_null() {
    let failed = chain_tx::codes::INSUFFICIENT_BALANCE;
    for code in [OK, failed] {
        assert_eq!(fee_paid_by(Some(vec![]), code), (Some(json!(null)), Some(json!(null))), "{code:#06x}");
    }
}

/// A transaction only a block off the read's chain holds shows no
/// execution, so no payer either, though that block's are known:
/// `fee_paid_by` is left out.
#[test]
fn a_block_off_the_chain_leaves_its_payer_out() {
    let tv = serde_json::to_value(api().tx(&h32(&STRAY_TX)).unwrap()).unwrap();
    assert_eq!(tv.get("fee_paid_by"), None, "{tv}");
    assert_eq!(tv["state"], json!("waiting_for_block"));
}

/// A mode-2 fee names the sponsor that signed, with no allowance.
#[test]
fn a_fee_a_signing_sponsor_paid_names_it() {
    let paid = FeePayer { mode: 2, sponsor: [0xe6; 20], allowance_id: None };
    let want = json!({ "mode": 2, "sponsor": h(&[0xe6; 20]), "allowance_id": null });
    assert_eq!(fee_paid_by(Some(vec![(0, paid)]), OK), (Some(want.clone()), Some(want)));
}
