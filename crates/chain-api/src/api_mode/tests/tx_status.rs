//! `GET /v1/tx/{id}`'s answers: in a block (in_block, final, failed), held
//! in the pool (pending), and neither (404) only once the node has read
//! its chain and its pool answered. Without a read, or without the pool's
//! answer, the node hasn't looked everywhere: 503, never 404, which a page
//! could take for "never landed".

use std::collections::BTreeSet;
use std::sync::RwLock;

use chain_node::read::{ChainRead, Point};
use chain_node::store::index::{Index, IndexBlock, IndexTx, TxOutcome};

use super::*;

/// In the final block, its result OK.
const FINAL: B32 = [0x11; 32];
/// In the block above the final one, its result OK.
const ABOVE: B32 = [0x22; 32];
/// In the final block, its result a refusal.
const FAILED: B32 = [0x33; 32];
/// In the block above the final one, its result a refusal: it may yet be
/// reorganised away and land again.
const FAILED_ABOVE: B32 = [0x66; 32];
/// In the pool.
const POOLED: B32 = [0x44; 32];
/// Nowhere.
const ABSENT: B32 = [0x55; 32];

fn row(position: u32, tx_id: B32, code: u16) -> IndexTx {
    IndexTx {
        position,
        tx_id,
        op_type: chain_tx::ops::code::BALANCE_TRANSFER,
        principal: ZERO32,
        key_id: [0x61; 32],
        nonce_lane: 0,
        nonce: u64::from(position),
        max_fee: 1_000,
        transfer: None,
        result: Some(TxOutcome { code, detail: 0, fee_paid: 100, ru_used: 1_000 }),
    }
}

fn block(root: u8, txs: Vec<IndexTx>) -> IndexBlock {
    let height = u64::from(root);
    IndexBlock {
        root: [root; 32],
        parent: [root - 1; 32],
        slot: height,
        height,
        day: 0,
        time_ms: T0 + height * 30_000,
        proposer_key: [0x61; 32],
        proposer_account: ZERO32,
        txs,
        settled: Vec::new(),
        fixes: Vec::new(),
        auth: Vec::new(),
        faults: Vec::new(),
        credits: Vec::new(),
        executed: true,
        extra: Default::default(),
    }
}

fn point(root: u8) -> Point {
    let height = u64::from(root);
    Point { root: [root; 32], slot: height, height, time_ms: T0 + height * 30_000 }
}

/// The node's read: block 5 final, holding FINAL and FAILED; block 6 above
/// it, holding ABOVE and FAILED_ABOVE.
fn chain_read() -> Arc<ChainRead> {
    let mut ix = Index::in_memory();
    ix.kept(block(5, vec![row(0, FINAL, chain_tx::codes::OK), row(1, FAILED, 0x2901)])).unwrap();
    ix.kept(block(6, vec![row(0, ABOVE, chain_tx::codes::OK), row(1, FAILED_ABOVE, 0x2901)])).unwrap();
    ix.finalized(&[[5; 32]], &[]).unwrap();
    Arc::new(ChainRead {
        head: point(6),
        finalized: point(5),
        finalized_epoch: 0,
        finalized_tdh_day: 0,
        safe: point(5),
        safe_epoch: 0,
        above_final: BTreeSet::from([[6; 32]]),
        base_fees: Vec::new(),
        schedule: Arc::new(schedule()),
        own: Arc::new(Vec::new()),
        accounts: Vec::new(),
        day: None,
        state_records: 0,
        index: Arc::new(RwLock::new(ix)),
        at_ms: T0 + 6 * 30_000,
        days: Default::default(),
    })
}

/// How the node's pool meets an ask whether it holds a transaction.
#[derive(Clone, Copy)]
enum Pool {
    /// It answers: it holds POOLED, and nothing else.
    Answers,
    /// It takes the ask and no answer comes (its reply dropped unsent).
    Silent,
    /// It refuses the ask.
    Refuses,
}

/// A driver with chain read `read` (none before the node's first read) and
/// pool `pool`; its relay is never asked here.
fn driver_with(read: Option<Arc<ChainRead>>, pool: Pool) -> Driver {
    let relay: RelayFn = Arc::new(|_, _| false);
    let holds: HoldsFn = Arc::new(move |ids, reply| match pool {
        Pool::Answers => {
            reply(ids.iter().map(|i| *i == POOLED).collect());
            true
        }
        Pool::Silent => {
            drop(reply);
            true
        }
        Pool::Refuses => false,
    });
    Driver { relay, holds, read: Arc::new(move || read.clone()) }
}

fn status_of(hub: &Hub, id: &B32) -> (u16, J) {
    let r = get(hub, &format!("/v1/tx/{}", h32(id)));
    (r.status, r.json())
}

#[test]
fn a_transaction_in_a_block_reads_in_block_final_or_failed() {
    let hub = hub("tx-in-block");
    hub.set_driver(driver_with(Some(chain_read()), Pool::Answers));
    let (st, j) = status_of(&hub, &FINAL);
    assert_eq!((st, j["data"]["status"].clone(), j["data"]["height"].clone()), (200, json!("final"), json!(5)));
    let (st, j) = status_of(&hub, &ABOVE);
    assert_eq!((st, j["data"]["status"].clone(), j["data"]["height"].clone()), (200, json!("in_block"), json!(6)));
    let (st, j) = status_of(&hub, &FAILED);
    assert_eq!((st, j["data"]["status"].clone()), (200, json!("failed")));
    assert_eq!(j["data"]["result"]["code"], "0x2901", "{j}");
    // `final` says whether the block is: a failed result stands only then.
    let fin = |id: &B32| status_of(&hub, id).1["data"]["final"].clone();
    assert_eq!((fin(&FINAL), fin(&ABOVE), fin(&FAILED)), (json!(true), json!(false), json!(true)));
    let (st, j) = status_of(&hub, &FAILED_ABOVE);
    assert_eq!((st, j["data"]["status"].clone(), j["data"]["final"].clone()), (200, json!("failed"), json!(false)));
}

#[test]
fn a_transaction_the_pool_holds_reads_pending_read_or_not() {
    for read in [Some(chain_read()), None] {
        let hub = hub("tx-pending");
        let had_read = read.is_some();
        hub.set_driver(driver_with(read, Pool::Answers));
        let (st, j) = status_of(&hub, &POOLED);
        assert_eq!((st, j["data"]["status"].clone()), (200, json!("pending")), "read: {had_read}");
    }
}

#[test]
fn before_its_first_chain_read_the_node_answers_503_not_404() {
    let hub = hub("tx-no-read");
    hub.set_driver(driver_with(None, Pool::Answers));
    let (st, j) = status_of(&hub, &ABSENT);
    assert_eq!((st, j["error"]["code"].clone()), (503, json!("unavailable")), "{j}");
    assert!(j["error"]["message"].as_str().unwrap().contains("hasn't read its chain yet"), "{j}");
    // Nor when the pool doesn't answer either.
    hub.set_driver(driver_with(None, Pool::Silent));
    assert_eq!(status_of(&hub, &ABSENT).0, 503);
}

#[test]
fn without_the_pools_answer_a_transaction_in_no_block_reads_503() {
    for pool in [Pool::Silent, Pool::Refuses] {
        let hub = hub("tx-pool-silent");
        hub.set_driver(driver_with(Some(chain_read()), pool));
        let (st, j) = status_of(&hub, &ABSENT);
        assert_eq!((st, j["error"]["code"].clone()), (503, json!("unavailable")), "{j}");
        assert!(j["error"]["message"].as_str().unwrap().contains("pool didn't answer"), "{j}");
        // A transaction in a block still reads from the block.
        assert_eq!(status_of(&hub, &FINAL).1["data"]["status"], "final");
    }
}

#[test]
fn only_a_transaction_in_no_block_of_a_read_chain_and_not_in_the_answering_pool_is_404() {
    let hub = hub("tx-absent");
    hub.set_driver(driver_with(Some(chain_read()), Pool::Answers));
    let (st, j) = status_of(&hub, &ABSENT);
    assert_eq!((st, j["error"]["code"].clone()), (404, json!("not_found")), "{j}");
}
