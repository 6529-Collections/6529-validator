//! `GET /v1/identities/{p}/txs`, `GET /v1/accounts/{a}/txs` and
//! `GET /v1/tx/{id}`'s `row`: an identity's transactions and its wallets'
//! merged newest first, the ratings it gave and received in the one list;
//! one account's; the row's operation as the draft takes it back; paging
//! and its limits; the refusals; the block bytes read in one ask a page;
//! a block's final and safe marks; a variant body's case; `complete` on
//! an index that counts from a later day; and a node's own routes
//! answering as API mode does.
//!
//! The test chain (made-up identities and wallets, tests.rs's `state`: A
//! is `pid(1)` with wallets 1 and 2, B `pid(2)` with wallet 3, C `pid(3)`
//! with wallet 4), blocks 8 to 10 final, those above them not:
//!
//! ```text
//!  8/0 SENT      wallet 1 sends 5 to wallet 3
//!  8/1 RECEIVED  B (signed by wallet 3) rates A, NIC
//!  9/0 GIVEN     A (signed by wallet 2) rates B, REP
//!  9/1 FAILED    wallet 2 sends 10^21 + 1 to wallet 4; its result a refusal
//! 10/0 WAVE      A (signed by wallet 2) rates a wave
//! 10/1 OTHERS    C (signed by wallet 4) rates B
//! 11/0 INCOMING  wallet 3 sends 9 to wallet 1
//! 12/0 GRANT     wallet 1 grants serving keys, SERVING_GRANT's own form
//! 12/1 APPROVE   A (signed by wallet 2) approves a proposal's transfer,
//!                PROPOSAL_APPROVE's pair form
//! ```
//!
//! Most tests read the chain to block 11; block 12 is the variant bodies'.

use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, RwLock};

use chain_block::codec::{Block, BlockBody, Section, SignedBlockHeader, BODY_ENCODING, SEC_TXS};
use chain_node::read::{ChainRead, Point};
use chain_node::store::index::{disk, Index, IndexBlock, IndexTx, TxOutcome};
use chain_node::store::BlockInfo;
use chain_tx::ai_ops::{case as grant_case, ServingGrant, ServingGrantOwn};
use chain_tx::envelope::SignedTx;
use chain_tx::header::TxHeader;
use chain_tx::ops::{code, BalanceTransfer, Op, RatingSet, RECIPIENT_ADDRESS, TARGET_PRINCIPAL, TARGET_WAVE};
use chain_tx::proposal_actions::{Action, ProposalApprove3, ACT_APPROVE, APPROVE_VERSION};
use chain_tx::schema::{registry, Ty, Value};

use super::*;

/// The test chain's transactions (the module's doc), by name.
#[derive(Clone, Copy)]
struct Ids {
    sent: B32,
    received: B32,
    given: B32,
    failed: B32,
    wave: B32,
    others: B32,
    incoming: B32,
    grant: B32,
    approve: B32,
}

/// The test chain: the node's read, each block's TXS items by height, and
/// the transactions' IDs.
struct Chain {
    read: Arc<ChainRead>,
    items: BTreeMap<u64, Vec<Vec<u8>>>,
    ids: Ids,
}

/// The wallet whose key signs every test transaction; each header names
/// the wallet it stands for, which is what the index and the rows read.
const SEED: &[u8] = b"api mode transaction lists";

/// `op` signed for `principal` by `signer`'s key ID, its nonce `nonce`:
/// its bytes and txId.
fn signed(op: &Op, principal: B32, signer: [u8; 20], nonce: u64) -> (Vec<u8>, B32) {
    let w = chain_tx::testing::Wallet::from_seed(SEED);
    let header = TxHeader {
        rule_version: 12,
        principal,
        key_type: 1,
        key_id: address_word(&signer),
        nonce,
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_fee: 7,
        max_work: 100_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: NID,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![w.entry(&id)];
    (tx.encode().unwrap(), id)
}

/// The currency at the test chain's slots.
fn currency() -> B32 {
    schedule().rules_at(9).unwrap().currency_asset
}

fn send(to: [u8; 20], amount: u128) -> Op {
    Op::BalanceTransfer(BalanceTransfer {
        asset_id: currency(),
        amount,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&to),
        memo: ZERO32,
    })
}

fn rate(matter: u8, target_kind: u8, target: B32, category: &str) -> Op {
    Op::RatingSet(RatingSet {
        matter,
        target_kind,
        target,
        category: if category.is_empty() { ZERO32 } else { chain_tx::ids::category_id(category) },
        category_name: category.into(),
        value: 5,
        prior_version: 0,
    })
}

/// GRANT's body: wallet 1 seats one serving key in SERVING_GRANT's own
/// form, a case of its variant body.
fn grant_op() -> Op {
    Op::ServingGrant(ServingGrant::Own(ServingGrantOwn {
        account: wallet(1),
        auth_version: 1,
        keys: vec![[0x61; 32]],
        key_proofs: vec![vec![0x62; 64]],
        key_count: 1,
        post_before: T0 + 86_400_000,
        post_before_seconds: (T0 + 86_400_000) / 1_000,
    }))
}

/// APPROVE's body: A approves a proposal's transfer of 4 to wallet 3 in
/// PROPOSAL_APPROVE's pair form, whose fields 3 and 4 name the action's
/// operation.
fn approve_op() -> Op {
    let action = BalanceTransfer {
        asset_id: currency(),
        amount: 4,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&wallet(3)),
        memo: ZERO32,
    };
    Op::ProposalApprove3(Box::new(ProposalApprove3 {
        proposal_id: [0x66; 32],
        account: pid(1),
        action: Action::Transfer(action),
        expires_at: T0 + 3_600_000,
        act: ACT_APPROVE,
    }))
}

fn root(height: u64) -> B32 {
    [height as u8; 32]
}

fn point(height: u64) -> Point {
    Point { root: root(height), slot: height, height, time_ms: T0 + height * 30_000 }
}

/// The node's read of an index that holds blocks 1 to `top` (8 to 11 with
/// the rows of [`Chain`]), final to `fin`.
fn read_of(ix: Index, top: u64, fin: u64) -> Arc<ChainRead> {
    Arc::new(ChainRead {
        head: point(top),
        finalized: point(fin),
        finalized_epoch: 0,
        finalized_tdh_day: 0,
        safe: point(fin),
        safe_epoch: 0,
        above_final: (fin + 1..=top).map(root).collect(),
        base_fees: Vec::new(),
        schedule: Arc::new(schedule()),
        own: Arc::new(Vec::new()),
        accounts: Vec::new(),
        day: None,
        state_records: 0,
        index: Arc::new(RwLock::new(ix)),
        at_ms: T0 + top * 30_000,
        days: Default::default(),
    })
}

/// The test chain to height `top` (the module's doc), each row's result
/// recorded (fee 3), FAILED's a refusal.
fn chain_to(top: u64) -> Chain {
    chain_in(1..=top, Index::in_memory(), None)
}

/// The test chain to height 11, its index on disk at `dir`: a release
/// before ratings named their targets kept the blocks below `from`, so the
/// index has no ratings.log record of them. (Its rows are this release's:
/// what is read here is ratings.log.)
fn chain_upgraded(dir: &std::path::Path, from: u64) -> Chain {
    chain_in(1..=11, Index::open(dir).unwrap().0, Some((dir, from)))
}

/// The test chain's blocks at `heights` in `ix`, the read's head the last
/// of them; with `earlier`, `(dir, from)`, `ix` is open on `dir` and opened
/// again at block `from` with its ratings.log gone, as a release before it
/// left it. An index that holds no block 1 is a node's that started later
/// than the chain's first block.
fn chain_in(heights: RangeInclusive<u64>, mut ix: Index, earlier: Option<(&std::path::Path, u64)>) -> Chain {
    let (first, top) = (*heights.start(), *heights.end());
    let (a, b, c) = (pid(1), pid(2), pid(3));
    let (sent, sent_id) = signed(&send(wallet(3), 5), ZERO32, wallet(1), 0);
    let (received, received_id) = signed(&rate(NIC, TARGET_PRINCIPAL, a, ""), b, wallet(3), 0);
    let (given, given_id) = signed(&rate(REP, TARGET_PRINCIPAL, b, "Builder"), a, wallet(2), 0);
    let (failed, failed_id) = signed(&send(wallet(4), 1_000_000_000_000_000_000_001), ZERO32, wallet(2), 1);
    let (wave, wave_id) = signed(&rate(REP, TARGET_WAVE, [0x77; 32], "Builder"), a, wallet(2), 1);
    let (others, others_id) = signed(&rate(REP, TARGET_PRINCIPAL, b, "Builder"), c, wallet(4), 0);
    let (incoming, incoming_id) = signed(&send(wallet(1), 9), ZERO32, wallet(3), 1);
    let (grant, grant_id) = signed(&grant_op(), ZERO32, wallet(1), 1);
    let (approve, approve_id) = signed(&approve_op(), a, wallet(2), 2);
    let ids = Ids {
        sent: sent_id,
        received: received_id,
        given: given_id,
        failed: failed_id,
        wave: wave_id,
        others: others_id,
        incoming: incoming_id,
        grant: grant_id,
        approve: approve_id,
    };
    let items: BTreeMap<u64, Vec<Vec<u8>>> = [
        (8, vec![sent, received]),
        (9, vec![given, failed]),
        (10, vec![wave, others]),
        (11, vec![incoming]),
        (12, vec![grant, approve]),
    ]
    .into_iter()
    .filter(|(h, _)| heights.contains(h))
    .collect();
    for height in heights {
        if let Some((dir, _)) = earlier.filter(|(_, from)| *from == height) {
            drop(ix);
            std::fs::remove_file(dir.join(disk::RATINGS)).unwrap();
            ix = Index::open(dir).unwrap().0;
        }
        let info = BlockInfo { root: root(height), parent: root(height - 1), slot: height, height, day: 0 };
        let body = BlockBody {
            sections: vec![Section { id: SEC_TXS, items: items.get(&height).cloned().unwrap_or_default() }],
        };
        let mut block = IndexBlock::from_body(&info, &body, T0 + height * 30_000);
        for t in &mut block.txs {
            let code = if t.tx_id == failed_id { 0x2901 } else { chain_tx::codes::OK };
            t.result = Some(TxOutcome { code, detail: 0, fee_paid: 3, ru_used: 100 });
        }
        block.executed = true;
        ix.kept(block).unwrap();
    }
    let fin = top.min(10);
    ix.finalized(&(first..=fin).map(root).collect::<Vec<_>>(), &[]).unwrap();
    Chain { read: read_of(ix, top, fin), items, ids }
}

fn chain() -> Chain {
    chain_to(11)
}

/// A driver with the chain's read; the pool holds `pooled` alone.
fn driver(read: &Arc<ChainRead>, pooled: B32) -> Driver {
    let read = read.clone();
    let relay: RelayFn = Arc::new(|_, _| false);
    let holds: HoldsFn = Arc::new(move |ids, reply| {
        reply(ids.iter().map(|i| *i == pooled).collect());
        true
    });
    Driver { relay, holds, read: Arc::new(move || Some(read.clone())) }
}

/// Hands the hub `ch`'s blocks' items at `heights`, as a page that read
/// them leaves them.
fn keep(hub: &Hub, ch: &Chain, heights: &[u64]) {
    for h in heights {
        hub.items.put(root(*h), Arc::new(ch.items[h].clone()));
    }
}

/// A hub over tests.rs's state with the chain's read, every block's items
/// kept.
fn hub_on(name: &str, ch: &Chain) -> Arc<Hub> {
    let hub = hub(name);
    hub.set_driver(driver(&ch.read, [0x44; 32]));
    keep(&hub, ch, &[8, 9, 10, 11]);
    hub
}

fn ids_of(j: &J) -> Vec<String> {
    j["data"]["transactions"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap().to_string()).collect()
}

fn hx(ids: &[B32]) -> Vec<String> {
    ids.iter().map(h32).collect()
}

fn row<'a>(j: &'a J, id: &B32) -> &'a J {
    let rows = j["data"]["transactions"].as_array().unwrap();
    rows.iter().find(|r| r["id"] == h32(id)).unwrap_or_else(|| panic!("{} not listed: {j}", h32(id)))
}

fn identity_txs(hub: &Hub, p: &B32, query: &str) -> J {
    ok(hub, &format!("/v1/identities/{}/txs{query}", h32(p)))
}

/// An identity's list holds its own transactions and its wallets', newest
/// first, each once, with the accounts that list it; a transaction of
/// others' that names none of them is not in it.
#[test]
fn an_identitys_list_merges_its_own_and_its_wallets_newest_first() {
    let ch = chain();
    let x = ch.ids;
    let hub = hub_on("txs-identity", &ch);
    let j = identity_txs(&hub, &pid(1), "");
    assert_eq!(ids_of(&j), hx(&[x.incoming, x.wave, x.failed, x.given, x.received, x.sent]), "{j}");
    let d = &j["data"];
    assert_eq!(d["principalId"], h32(&pid(1)));
    assert_eq!(d["wallets"], json!([h(&wallet(1)), h(&wallet(2))]));
    assert_eq!((d["more"].clone(), j["next"].clone(), d["complete"].clone()), (json!(false), J::Null, json!(true)));
    assert_eq!(d["asOf"]["height"], json!(11), "{d}");
    // Under the identity and the wallet that signed for it once, by both.
    assert_eq!(row(&j, &x.given)["via"], json!([h32(&pid(1)), h(&wallet(2))]));
    assert_eq!(row(&j, &x.incoming)["via"], json!([h(&wallet(1))]), "received by its wallet");
    assert_eq!(row(&j, &x.sent)["via"], json!([h(&wallet(1))]));
    assert!(!ids_of(&j).contains(&h32(&x.others)));
}

/// The ratings an identity gave and those it received, REP and NIC, are
/// rows of the one list: a given one acts for the identity (`principal`),
/// a received one names it as its target (`op.target`).
#[test]
fn the_ratings_an_identity_gave_and_received_are_one_list() {
    let ch = chain();
    let x = ch.ids;
    let hub = hub_on("txs-ratings", &ch);
    let j = identity_txs(&hub, &pid(1), "");
    let given = row(&j, &x.given);
    assert_eq!((given["principal"].clone(), given["op"]["target"].clone()), (json!(h32(&pid(1))), json!(h32(&pid(2)))));
    assert_eq!(given["op"]["matter"], json!(REP.to_string()));
    let received = row(&j, &x.received);
    assert_eq!(received["principal"], json!(h32(&pid(2))));
    assert_eq!(received["op"]["target"], json!(h32(&pid(1))));
    assert_eq!(received["op"]["targetKind"], json!(TARGET_PRINCIPAL.to_string()));
    assert_eq!(received["op"]["matter"], json!(NIC.to_string()));
    assert_eq!(received["via"], json!([h32(&pid(1))]), "listed as its target, not its signer");
    assert_eq!(row(&j, &x.wave)["op"]["targetKind"], json!(TARGET_WAVE.to_string()));
    // The rated identity B finds both ratings it received as an account.
    let b = ok(&hub, &format!("/v1/accounts/{}/txs", h32(&pid(2))));
    assert_eq!(ids_of(&b), hx(&[x.others, x.given, x.received]), "{b}");
}

/// A row: the transaction's header and result from the index, its body
/// from its block's bytes keyed by `GET /v1/ops`' field names with every
/// integer a decimal string, and each body read back by the draft's reader
/// (`json::from_json`) as the bytes hold it.
#[test]
fn a_row_carries_its_body_as_the_draft_takes_it() {
    let ch = chain();
    let x = ch.ids;
    let hub = hub_on("txs-row", &ch);
    let j = identity_txs(&hub, &pid(1), "");
    let r = row(&j, &x.failed);
    let amount = "1000000000000000000001";
    let want = json!({
        "id": h32(&x.failed),
        "kind": "transfer",
        "name": registry().op(code::BALANCE_TRANSFER).unwrap().name,
        "opType": code::BALANCE_TRANSFER,
        "opVersion": 1,
        "variant": null,
        "op": {
            "assetId": h32(&currency()),
            "amount": amount,
            "recipientKind": RECIPIENT_ADDRESS.to_string(),
            "recipient": h32(&address_word(&wallet(4))),
            "memo": h32(&ZERO32),
        },
        "signer": { "keyType": 1, "keyId": h32(&address_word(&wallet(2))), "address": h(&wallet(2)) },
        "principal": null,
        "from": h(&wallet(2)),
        "to": h(&wallet(4)),
        "amount": amount,
        "asset": { "id": h32(&currency()), "currency": true },
        "fee": "3",
        "maxFee": "7",
        "nonce": "1",
        "result": r["result"].clone(),
        "state": "failed",
        "block": {
            "height": 9, "root": h32(&root(9)), "time": T0 + 9 * 30_000,
            "position": 1, "of": 2, "final": true, "safe": true,
        },
        "via": [h(&wallet(2))],
    });
    assert_eq!(*r, want, "{r}");
    assert_eq!((r["result"]["ok"].clone(), r["result"]["code"].clone()), (json!(false), json!("0x2901")), "{r}");
    // A rating's row: no transfer's fields, its state final, its result OK.
    let g = row(&j, &x.given);
    assert_eq!(g["kind"], json!(format!("0x{:04x}", code::RATING_SET)));
    assert_eq!((g["to"].clone(), g["amount"].clone(), g["asset"].clone()), (J::Null, J::Null, J::Null));
    assert_eq!((g["state"].clone(), g["result"]["ok"].clone()), (json!("final"), json!(true)));
    assert_eq!(row(&j, &x.incoming)["state"], "in_block");
    assert_eq!(row(&j, &x.incoming)["block"]["final"], false);
    // Every body reads back as its bytes hold it.
    let bytes: BTreeMap<String, Vec<u8>> = ch
        .items
        .values()
        .flatten()
        .map(|b| {
            let tx = SignedTx::decode(b).unwrap();
            (h32(&tx.tx_id().unwrap()), b.clone())
        })
        .collect();
    for r in j["data"]["transactions"].as_array().unwrap() {
        let tx = SignedTx::decode(&bytes[r["id"].as_str().unwrap()]).unwrap();
        let body = format!("{}Body", tx.primary_type().unwrap());
        let name = registry().struct_names().find(|n| *n == body).unwrap();
        let back = super::super::json::from_json(registry(), &Ty::Struct(name), &r["op"]).unwrap();
        assert_eq!(&back, tx.payload().unwrap(), "{}", r["id"]);
        assert!(r["op"].as_object().unwrap().values().all(|v| !v.is_number()), "integers as strings: {r}");
    }
}

/// Pages follow `next`, each after the last; `limit` is held to 1 to 50,
/// 20 when not given; a limit that isn't a number is 400.
#[test]
fn pages_follow_the_cursor_and_the_limit_is_held_to_one_to_fifty() {
    let ch = chain();
    let x = ch.ids;
    let hub = hub_on("txs-pages", &ch);
    let p = pid(1);
    let first = identity_txs(&hub, &p, "?limit=2");
    assert_eq!(ids_of(&first), hx(&[x.incoming, x.wave]));
    assert_eq!((first["next"].clone(), first["data"]["more"].clone()), (json!(h32(&x.wave)), json!(true)));
    let second = identity_txs(&hub, &p, &format!("?limit=2&after={}", h32(&x.wave)));
    assert_eq!(ids_of(&second), hx(&[x.failed, x.given]));
    assert_eq!(second["next"], json!(h32(&x.given)));
    let last = identity_txs(&hub, &p, &format!("?limit=2&after={}", h32(&x.given)));
    assert_eq!(ids_of(&last), hx(&[x.received, x.sent]));
    assert_eq!((last["next"].clone(), last["data"]["more"].clone()), (J::Null, json!(false)));
    // A page that ends inside a block: the next starts right below its
    // last row there, the rest of that block first.
    let first = identity_txs(&hub, &p, "?limit=3");
    assert_eq!(ids_of(&first), hx(&[x.incoming, x.wave, x.failed]));
    assert_eq!(first["next"], json!(h32(&x.failed)));
    assert_eq!(row(&first, &x.failed)["block"]["position"], json!(1));
    let rest = identity_txs(&hub, &p, &format!("?limit=3&after={}", h32(&x.failed)));
    assert_eq!(ids_of(&rest), hx(&[x.given, x.received, x.sent]));
    assert_eq!(rest["next"], J::Null);
    assert_eq!(ids_of(&identity_txs(&hub, &p, "?limit=0")), hx(&[x.incoming]), "at least 1");
    assert_eq!(ids_of(&identity_txs(&hub, &p, "?limit=500")).len(), 6);
    let r = get(&hub, &format!("/v1/identities/{}/txs?limit=many", h32(&p)));
    assert_eq!((r.status, r.json()["error"]["code"].clone()), (400, json!("bad_request")));
    // Sixty rows of one wallet: 50 a page at most, 20 by default.
    let mut ix = Index::in_memory();
    let busy: Vec<IndexTx> = (0..60u32)
        .map(|i| {
            let mut tx_id = [0xb0; 32];
            tx_id[31] = i as u8;
            IndexTx {
                position: i,
                tx_id,
                op_type: code::HANDLE_CLAIM,
                principal: ZERO32,
                key_id: address_word(&wallet(1)),
                nonce_lane: 0,
                nonce: u64::from(i),
                max_fee: 7,
                transfer: None,
                result: None,
            }
        })
        .collect();
    let info = BlockInfo { root: root(10), parent: root(9), slot: 10, height: 10, day: 0 };
    ix.kept(IndexBlock { txs: busy, ..IndexBlock::from_body(&info, &BlockBody::default(), T0) }).unwrap();
    let read = read_of(ix, 10, 9);
    let sixty = super::hub("txs-sixty");
    sixty.set_driver(driver(&read, [0x44; 32]));
    let path = format!("/v1/accounts/{}/txs", h(&wallet(1)));
    let most = ok(&sixty, &format!("{path}?limit=500"));
    assert_eq!((ids_of(&most).len(), most["data"]["more"].clone()), (50, json!(true)));
    assert_eq!(ids_of(&ok(&sixty, &path)).len(), 20);
}

/// An `after` the index doesn't place is past the end: an empty last page.
/// One that isn't a txId is 400, as is a principal ID or an account that
/// isn't one; an identity the read's state lacks is 404 `no_identity`; a
/// `height` the node holds no state at is 409 `height_gone`.
#[test]
fn the_refusals_and_an_after_past_the_end() {
    let ch = chain();
    let hub = hub_on("txs-refusals", &ch);
    let j = identity_txs(&hub, &pid(1), &format!("?after={}", h32(&[0xEE; 32])));
    assert_eq!((ids_of(&j).len(), j["next"].clone(), j["data"]["more"].clone()), (0, J::Null, json!(false)));
    let code_of = |path: String| {
        let r = get(&hub, &path);
        (r.status, r.json()["error"]["code"].clone())
    };
    let bad = (400, json!("bad_request"));
    assert_eq!(code_of(format!("/v1/identities/{}/txs?after=0x12", h32(&pid(1)))), bad);
    assert_eq!(code_of("/v1/identities/0x12/txs".into()), bad);
    assert_eq!(code_of("/v1/accounts/0x12/txs".into()), bad);
    assert_eq!(code_of(format!("/v1/identities/{}/txs", h32(&pid(9)))), (404, json!("no_identity")));
    // A height the node holds no state at: the wallets can't be read there.
    let gone = (409, json!("height_gone"));
    assert_eq!(code_of(format!("/v1/identities/{}/txs?height=987654", h32(&pid(1)))), gone);
    assert_eq!(code_of(format!("/v1/accounts/{}/txs?height=987654", h(&wallet(1)))), gone);
    // And one below the heights it still holds: pruned.
    let held = j["read"]["height"].as_u64().unwrap();
    assert!(held > 0, "{j}");
    assert_eq!(code_of(format!("/v1/identities/{}/txs?height={}", h32(&pid(1)), held - 1)), gone);
    assert_eq!(code_of(format!("/v1/accounts/{}/txs?height={}", h(&wallet(1)), held - 1)), gone);
    // Beside the two lists, nothing under accounts: a node without them
    // answers this way for the lists themselves.
    assert_eq!(code_of(format!("/v1/accounts/{}", h(&wallet(1)))), (404, json!("not_found")));
    assert_eq!(code_of(format!("/v1/accounts/{}/txs/x", h(&wallet(1)))), (404, json!("not_found")));
    // Without the chain's read, the node can't list: 503, never an empty list.
    let blind = super::hub("txs-blind");
    let relay: RelayFn = Arc::new(|_, _| false);
    let holds: HoldsFn = Arc::new(|_, _| false);
    blind.set_driver(Driver { relay, holds, read: Arc::new(|| None) });
    let r = get(&blind, &format!("/v1/identities/{}/txs", h32(&pid(1))));
    assert_eq!((r.status, r.json()["error"]["code"].clone()), (503, json!("unavailable")));
}

/// One account's list, by a wallet's address (either case) or an
/// identity's ID; an account the index has no row of lists none.
#[test]
fn an_accounts_list_by_address_or_id_and_an_empty_one() {
    let ch = chain();
    let x = ch.ids;
    let hub = hub_on("txs-accounts", &ch);
    let want = hx(&[x.incoming, x.received, x.sent]);
    let j = ok(&hub, &format!("/v1/accounts/{}/txs", h(&wallet(3))));
    assert_eq!(ids_of(&j), want, "{j}");
    assert_eq!(j["data"]["account"], h(&wallet(3)));
    let upper = format!("0x{}", h(&wallet(3))[2..].to_ascii_uppercase());
    assert_eq!(ids_of(&ok(&hub, &format!("/v1/accounts/{upper}/txs"))), want);
    let none = ok(&hub, &format!("/v1/accounts/{}/txs", h(&wallet(7))));
    assert_eq!(none["data"]["transactions"], json!([]));
    assert_eq!((none["next"].clone(), none["data"]["more"].clone()), (J::Null, json!(false)));
}

/// `complete` is false while the index doesn't hold the read's block.
#[test]
fn a_list_is_complete_only_once_the_index_holds_the_read() {
    let ch = chain_to(9);
    let hub = hub("txs-lagging");
    hub.set_driver(driver(&ch.read, [0x44; 32]));
    let j = identity_txs(&hub, &pid(1), "");
    assert_eq!((ids_of(&j).len(), j["data"]["complete"].clone()), (4, json!(false)), "{j}");
}

/// `ratingsReceivedFrom` and `complete` of a page.
fn gap_of(j: &J) -> (J, J) {
    (j["data"]["ratingsReceivedFrom"].clone(), j["data"]["complete"].clone())
}

/// On a node whose index a release before ratings named their targets
/// kept below block 10, a list that can hold an identity's ratings says
/// so: `ratingsReceivedFrom` 10, and `complete` false on a page that
/// reaches below it (the last page reaches the chain's first block), true
/// on one that doesn't. A wallet's list lacks no rating: no height, and
/// whole. An index this release kept from the first block has no height.
#[test]
fn a_list_says_below_what_height_received_ratings_may_be_missing() {
    let ch = chain_upgraded(&super::dir("txs-upgraded-index"), 10);
    let x = ch.ids;
    let hub = hub_on("txs-upgraded", &ch);
    let p = pid(1);
    let first = identity_txs(&hub, &p, "?limit=2");
    assert_eq!(ids_of(&first), hx(&[x.incoming, x.wave]));
    assert_eq!(gap_of(&first), (json!(10), json!(true)), "its rows reach block 10: {first}");
    let second = identity_txs(&hub, &p, &format!("?limit=2&after={}", h32(&x.wave)));
    assert_eq!(ids_of(&second), hx(&[x.failed, x.given]));
    assert_eq!(gap_of(&second), (json!(10), json!(false)), "block 9");
    let all = identity_txs(&hub, &p, "");
    assert_eq!((all["data"]["more"].clone(), gap_of(&all)), (json!(false), (json!(10), json!(false))));
    // An identity's own account the same; a wallet's lacks no rating.
    assert_eq!(gap_of(&ok(&hub, &format!("/v1/accounts/{}/txs", h32(&pid(2))))), (json!(10), json!(false)));
    assert_eq!(gap_of(&ok(&hub, &format!("/v1/accounts/{}/txs", h(&wallet(3))))), (J::Null, json!(true)));
    let fresh = hub_on("txs-fresh", &chain());
    assert_eq!(gap_of(&identity_txs(&fresh, &p, "")), (J::Null, json!(true)), "this release's index");
    // The explorer's account list, which the node's own History pages
    // read, a row a page: B's are OTHERS (block 10), GIVEN (9), RECEIVED.
    let ex = |read: &ChainRead, account: &str, before: Option<&str>| {
        crate::explorer::account_txs(read, &info(), &[], &|_| None, account, before, 1).unwrap()
    };
    let top = ex(&ch.read, &h32(&pid(2)), None);
    assert_eq!((top.ratings_received_from, top.more, top.complete), (Some(10), true, true), "{top:?}");
    let next = ex(&ch.read, &h32(&pid(2)), Some(top.transactions[0].id.as_str()));
    assert_eq!((next.ratings_received_from, next.more, next.complete), (Some(10), true, false), "{next:?}");
    let w = ex(&ch.read, &h(&wallet(3)), None);
    assert_eq!((w.ratings_received_from, w.complete), (None, true));
    let f = ex(&chain().read, &h32(&pid(2)), None);
    assert_eq!((f.ratings_received_from, f.complete), (None, true));
}

/// A page the byte budget cut short is whole as far as its last row: one
/// that ends at or above `ratingsReceivedFrom` is complete, though the rows
/// it left out would reach below it.
#[test]
fn a_page_cut_by_bytes_is_complete_as_far_as_its_last_row() {
    let ch = chain_upgraded(&super::dir("txs-upgraded-cut-index"), 10);
    let hub = hub_on("txs-upgraded-cut", &ch);
    hub.set_page_bytes(1_024);
    let first = identity_txs(&hub, &pid(1), "");
    assert_eq!(ids_of(&first)[0], h32(&ch.ids.incoming));
    assert_eq!((first["data"]["more"].clone(), gap_of(&first)), (json!(true), (json!(10), json!(true))), "{first}");
}

/// The node's chain facts the explorer's list reads: a live test chain.
fn info() -> crate::ChainInfo {
    crate::ChainInfo {
        state: node_api::chain::ChainState::Live,
        reason: None,
        off_detail: None,
        proposes: true,
        proposes_why: None,
        network_id: Some(NID),
        registry_domain: [0x77; 32],
        start_day: None,
        start_ms: Some(T0),
        currency: node_api::chain::Currency {
            symbol: "$fake6529".into(),
            asset_id: "0x00".into(),
            decimals: 18,
            test: true,
        },
        switch: None,
        catch_up: None,
        schedule: None,
        sync: None,
        refetch: None,
        own_turns: Vec::new(),
        own_turns_day: None,
        tdh_days: None,
    }
}

/// A block's `final` and `safe` marks: a final block's rows are both; a
/// block above the finalized one is safe, not final, once the safe block
/// reaches it, its rows' state `in_block`; above the safe block, neither.
#[test]
fn a_block_above_final_at_or_below_safe_is_safe_and_not_final() {
    let ch = chain();
    let x = ch.ids;
    let marks = |j: &J, id: &B32| {
        let r = row(j, id);
        (r["block"]["final"].clone(), r["block"]["safe"].clone(), r["state"].clone())
    };
    let below = hub_on("txs-safe-below", &ch);
    let j = identity_txs(&below, &pid(1), "");
    assert_eq!(marks(&j, &x.incoming), (json!(false), json!(false), json!("in_block")), "safe at 10: {j}");
    assert_eq!(marks(&j, &x.wave), (json!(true), json!(true), json!("final")));
    // The safe block moves to 11; block 10 stays the finalized one.
    let mut read = (*ch.read).clone();
    read.safe = point(11);
    let at = hub("txs-safe-at");
    at.set_driver(driver(&Arc::new(read), [0x44; 32]));
    keep(&at, &ch, &[8, 9, 10, 11]);
    let j = identity_txs(&at, &pid(1), "");
    assert_eq!(marks(&j, &x.incoming), (json!(false), json!(true), json!("in_block")), "safe at 11: {j}");
    assert_eq!(marks(&j, &x.wave), (json!(true), json!(true), json!("final")));
    let w = ok(&at, &format!("/v1/accounts/{}/txs", h(&wallet(3))));
    assert_eq!(marks(&w, &x.incoming), (json!(false), json!(true), json!("in_block")), "{w}");
}

/// A variant body's row names its case as `GET /v1/ops` lists it:
/// SERVING_GRANT's `variantCase` and PROPOSAL_APPROVE's pair form's
/// `opType` and `opVersion`, each with its primary type. Its `op` drafted
/// back as `POST /v1/draft` reads a body (`json::from_json` of the
/// primary type's body struct, then for a case the case and that struct)
/// is the body its bytes hold, the operation it was signed as.
#[test]
fn a_variant_bodys_row_names_its_case_and_drafts_back() {
    let ch = chain_to(12);
    let x = ch.ids;
    let hub = hub_on("txs-variant", &ch);
    keep(&hub, &ch, &[12]);
    let j = identity_txs(&hub, &pid(1), "");
    assert_eq!(ids_of(&j)[..2].to_vec(), hx(&[x.approve, x.grant]), "{j}");
    let g = row(&j, &x.grant);
    assert_eq!((g["opType"].clone(), g["opVersion"].clone()), (json!(code::SERVING_GRANT), json!(1)), "{g}");
    let case = json!({ "variantCase": grant_case::OWN, "primaryType": "ServingGrantOwn" });
    assert_eq!(g["variant"], case, "{g}");
    let a = row(&j, &x.approve);
    let pair = (a["opType"].clone(), a["opVersion"].clone());
    assert_eq!(pair, (json!(code::PROPOSAL_APPROVE), json!(APPROVE_VERSION)), "{a}");
    let pair = json!({ "opType": code::BALANCE_TRANSFER, "opVersion": 1, "primaryType": "ProposalApprove3Transfer" });
    assert_eq!(a["variant"], pair, "{a}");
    // Drafted back, as the draft reads the request's body.
    let back = |r: &J| -> Value {
        let body = format!("{}Body", r["variant"]["primaryType"].as_str().unwrap());
        let name = registry().struct_names().find(|n| *n == body).unwrap();
        let fields = super::super::json::from_json(registry(), &Ty::Struct(name), &r["op"]).unwrap();
        match r["variant"]["variantCase"].as_u64() {
            Some(c) => Value::Struct(vec![Value::Uint(c.into()), fields]),
            None => fields,
        }
    };
    let held = |id: &B32| -> Value {
        let mut txs = ch.items[&12].iter().map(|b| SignedTx::decode(b).unwrap());
        txs.find(|t| t.tx_id().unwrap() == *id).unwrap().body
    };
    assert_eq!(back(g), held(&x.grant), "{g}");
    assert_eq!(Op::from_value(code::SERVING_GRANT, &back(g)), Some(grant_op()));
    assert_eq!(back(a), held(&x.approve), "{a}");
    assert_eq!(Op::from_value(code::PROPOSAL_APPROVE, &back(a)), Some(approve_op()));
}

/// An index that counts from a later day than the chain's first, a node's
/// that started after block 1 (`counted_from_day`), may lack any row below
/// its first held block: no list on it is complete, the gateway's or the
/// explorer's, though it holds the read and lacks no rating it holds.
#[test]
fn no_list_is_complete_while_the_index_counts_from_a_later_day() {
    let ch = chain_in(2..=11, Index::in_memory(), None);
    assert_eq!(ch.read.index.read().unwrap().counted_from_day(), Some(1));
    let hub = hub_on("txs-later-day", &ch);
    let p = pid(1);
    let j = identity_txs(&hub, &p, "");
    assert_eq!(ids_of(&j).len(), 6, "{j}");
    assert_eq!((j["data"]["more"].clone(), gap_of(&j)), (json!(false), (J::Null, json!(false))), "{j}");
    let w = ok(&hub, &format!("/v1/accounts/{}/txs", h(&wallet(3))));
    assert_eq!(gap_of(&w), (J::Null, json!(false)), "{w}");
    let e = crate::explorer::account_txs(&ch.read, &info(), &[], &|_| None, &h32(&p), None, 20).unwrap();
    assert_eq!((e.ratings_received_from, e.complete), (None, false), "{e:?}");
    // The same rows on an index kept from block 1 are whole.
    let whole = hub_on("txs-first-day", &chain());
    assert_eq!(gap_of(&identity_txs(&whole, &p, "")), (J::Null, json!(true)));
}

/// The store a test ask reads: the blocks it holds, by root, and the roots
/// it was asked for, in order.
#[derive(Default)]
struct Asked {
    held: BTreeMap<B32, Vec<u8>>,
    asked: Mutex<Vec<B32>>,
}

impl Asked {
    /// A store holding the test chain's blocks at `heights`.
    fn holding(ch: &Chain, heights: &[u64]) -> Asked {
        Asked { held: heights.iter().map(|h| (root(*h), block_bytes(ch, *h))).collect(), ..Asked::default() }
    }

    fn asked(&self) -> Vec<B32> {
        self.asked.lock().unwrap().clone()
    }
}

impl chain_node::read::BlockRead for Asked {
    fn known(&self, _: &B32) -> Option<chain_node::store::Known> {
        None
    }

    fn block_bytes(&self, root: &B32) -> Result<Option<Vec<u8>>, chain_node::store::StoreError> {
        self.asked.lock().unwrap().push(*root);
        Ok(self.held.get(root).cloned())
    }

    fn roots_at(&self, _: u64) -> Vec<B32> {
        Vec::new()
    }
}

/// Block `height`'s bytes as a store holds them: the test chain's TXS
/// items under a made-up header, as only the items are read.
fn block_bytes(ch: &Chain, height: u64) -> Vec<u8> {
    let header = SignedBlockHeader {
        network_id: NID,
        rule_version: 12,
        slot: height,
        height,
        parent_root: root(height - 1),
        proposer_key_id: ZERO32,
        randao_reveal: [0; 96],
        state_commitment: ZERO32,
        body_root: ZERO32,
        results_root: ZERO32,
        body_bytes: 0,
        body_encoding: BODY_ENCODING,
        resources: Vec::new(),
        signature: [0; 96],
    };
    let body = BlockBody { sections: vec![Section { id: SEC_TXS, items: ch.items[&height].clone() }] };
    Block { header, body }.encode()
}

/// Runs query `q` as the driver's thread does, over a reading with no
/// state and no lists, its store `blocks`.
fn run_query(q: chain_node::read::ports::Query, blocks: &dyn chain_node::read::BlockRead) {
    let state = chain_state::State::new();
    let sched = schedule();
    q(&chain_node::read::ports::Reading {
        head: &state,
        head_root: ZERO32,
        finalized: &state,
        finalized_root: ZERO32,
        schedule: &sched,
        rosters: &NoLists,
        blocks,
        tdh: None,
    });
}

struct NoLists;

impl chain_node::read::RosterRead for NoLists {
    fn list(&self, _: u32, _: &B32) -> Option<&[chain_exec::consensus::RosterEntry]> {
        None
    }
}

/// A cursor on a transaction two blocks hold, one of them off the read's
/// chain with a root that sorts first, takes its place on the chain: the
/// next page starts right below it there, the row neither repeated nor
/// passed over.
#[test]
fn a_cursor_on_a_transaction_two_blocks_hold_takes_its_place_on_the_chain() {
    let ch = chain();
    let x = ch.ids;
    // A block beside block 11, off the read's chain: another transaction,
    // then INCOMING.
    let (other, _) = signed(&send(wallet(5), 1), ZERO32, wallet(5), 0);
    let mut off = root(11);
    off[31] = 0;
    let info = BlockInfo { root: off, parent: root(10), slot: 11, height: 11, day: 0 };
    let body = BlockBody { sections: vec![Section { id: SEC_TXS, items: vec![other, ch.items[&11][0].clone()] }] };
    let mut block = IndexBlock::from_body(&info, &body, T0 + 11 * 30_000);
    block.executed = true;
    ch.read.index.write().unwrap().kept(block).unwrap();
    let hub = hub_on("txs-fork", &ch);
    let first = identity_txs(&hub, &pid(1), "?limit=1");
    assert_eq!((ids_of(&first), first["next"].clone()), (hx(&[x.incoming]), json!(h32(&x.incoming))));
    let next = identity_txs(&hub, &pid(1), &format!("?limit=2&after={}", h32(&x.incoming)));
    assert_eq!(ids_of(&next), hx(&[x.wave, x.failed]), "{next}");
}

/// A page cut by the hub's page budget of bytes ends early, `more` and
/// its `next` on its last row; the pages after it list every row once.
#[test]
fn a_page_cut_by_bytes_ends_early_and_the_pages_list_every_row_once() {
    let ch = chain();
    let x = ch.ids;
    let hub = hub_on("txs-bytes", &ch);
    hub.set_page_bytes(1_024);
    let first = identity_txs(&hub, &pid(1), "");
    let ids = ids_of(&first);
    assert!((1..6).contains(&ids.len()), "{first}");
    assert_eq!((first["data"]["more"].clone(), first["next"].clone()), (json!(true), json!(ids[ids.len() - 1])));
    let (mut all, mut next) = (ids, first["next"].clone());
    for _ in 0..6 {
        let Some(after) = next.as_str().map(str::to_string) else { break };
        let j = identity_txs(&hub, &pid(1), &format!("?after={after}"));
        all.extend(ids_of(&j));
        next = j["next"].clone();
    }
    assert_eq!(all, hx(&[x.incoming, x.wave, x.failed, x.given, x.received, x.sent]));
}

/// A page reads every block the hub doesn't keep in one ask of the
/// driver's thread, decodes their bytes and keeps their items: the page
/// asked again reads only the block the store didn't give. A block the
/// driver doesn't give leaves its rows listed with no body, and so does a
/// node with no ask.
#[test]
fn a_page_reads_the_blocks_it_lacks_in_one_ask() {
    let ch = chain();
    let x = ch.ids;
    let hub = hub("txs-ask");
    hub.set_driver(driver(&ch.read, [0x44; 32]));
    keep(&hub, &ch, &[11]);
    // No ask wired: blocks 8 to 10's rows have no body.
    let j = identity_txs(&hub, &pid(1), "");
    let wave = row(&j, &x.wave);
    assert_eq!((wave["op"].clone(), wave["opVersion"].clone(), wave["variant"].clone()), (J::Null, J::Null, J::Null));
    assert_eq!((wave["signer"]["keyType"].clone(), wave["signer"]["address"].clone()), (J::Null, J::Null));
    assert_eq!(wave["signer"]["keyId"], json!(h32(&address_word(&wallet(2)))));
    assert_eq!(wave["from"], json!(h32(&pid(1))), "the identity it acted for");
    assert_eq!(wave["state"], "final");
    assert!(row(&j, &x.incoming)["op"].is_object(), "a kept block's body");
    // The store holds blocks 8 and 10, not 9.
    let asks = Arc::new(AtomicUsize::new(0));
    let store = Arc::new(Asked::holding(&ch, &[8, 10]));
    let (n, seen) = (asks.clone(), store.clone());
    hub.set_ask(Arc::new(move |q| {
        n.fetch_add(1, Ordering::SeqCst);
        run_query(q, &*seen);
        true
    }));
    let j = identity_txs(&hub, &pid(1), "");
    assert_eq!((asks.load(Ordering::SeqCst), store.asked()), (1, vec![root(8), root(9), root(10)]));
    // Block 10's bytes, decoded: the wave rating's body and its key.
    let wave = row(&j, &x.wave);
    assert_eq!(wave["opVersion"], json!(1));
    assert_eq!(wave["op"]["targetKind"], json!(TARGET_WAVE.to_string()));
    assert_eq!(wave["signer"]["keyType"], json!(1));
    assert_eq!(wave["signer"]["address"], json!(h(&wallet(2))));
    assert_eq!(row(&j, &x.sent)["op"]["amount"], json!("5"), "block 8's");
    assert_eq!(row(&j, &x.given)["op"], J::Null, "block 9, which the store didn't give");
    // What was read is kept: the page again asks for block 9 alone.
    identity_txs(&hub, &pid(1), "");
    assert_eq!((asks.load(Ordering::SeqCst), store.asked()), (2, vec![root(8), root(9), root(10), root(9)]));
    // Wallet 3's rows are in blocks 8 and 11, both kept: no ask.
    ok(&hub, &format!("/v1/accounts/{}/txs", h(&wallet(3))));
    assert_eq!(asks.load(Ordering::SeqCst), 2);
}

/// A flood of pages holds at most [`ASKS_WAITING`] asks waiting on the
/// driver's thread: past them a page lists its rows without bodies and
/// asks nothing. An ask whose reader stopped waiting reads no block when
/// the driver gets to it, and gives its place back.
///
/// [`ASKS_WAITING`]: crate::api_mode::ASKS_WAITING
#[test]
fn a_flood_of_pages_holds_few_asks_and_one_left_reads_nothing() {
    let ch = chain();
    let x = ch.ids;
    let hub = hub("txs-flood");
    hub.set_driver(driver(&ch.read, [0x44; 32]));
    hub.set_ask_wait(std::time::Duration::from_millis(10));
    // An inbox that takes every ask and runs none yet.
    let queued = Arc::new(Mutex::new(Vec::<chain_node::read::ports::Query>::new()));
    let inbox = queued.clone();
    hub.set_ask(Arc::new(move |q| {
        inbox.lock().unwrap().push(q);
        true
    }));
    for _ in 0..crate::api_mode::ASKS_WAITING + 3 {
        let j = identity_txs(&hub, &pid(1), "");
        assert_eq!(row(&j, &x.wave)["op"], J::Null, "no body: {j}");
    }
    assert_eq!(queued.lock().unwrap().len(), crate::api_mode::ASKS_WAITING);
    // The driver gets to them after their readers left.
    let store = Asked::holding(&ch, &[8, 9, 10, 11]);
    let left = std::mem::take(&mut *queued.lock().unwrap());
    for q in left {
        run_query(q, &store);
    }
    assert_eq!(store.asked(), Vec::<B32>::new(), "no block read");
    // Their places are free again: the next page asks.
    identity_txs(&hub, &pid(1), "");
    assert_eq!(queued.lock().unwrap().len(), 1);
}

/// A signer's address is its key ID's for keyType 1, 3, 5 and 6, whose
/// IDs are address words; none for any other key type, nor with no key
/// type (its block not read).
#[test]
fn a_signers_address_is_its_key_ids_where_that_is_one() {
    let w = address_word(&wallet(2));
    for k in [1, 3, 5, 6] {
        assert_eq!(crate::api_mode::txs::signer_address(Some(k), &w), Some(wallet(2)), "keyType {k}");
    }
    for k in [0, 2, 4, 7] {
        assert_eq!(crate::api_mode::txs::signer_address(Some(k), &w), None, "keyType {k}");
    }
    assert_eq!(crate::api_mode::txs::signer_address(None, &w), None);
    assert_eq!(crate::api_mode::txs::signer_address(Some(1), &[0x51; 32]), None, "not an address word");
}

/// A list, or a transaction's row, pinned with `height` is cached no
/// longer than a latest read: its rows follow the index's latest read.
/// Another read pinned so is cached an hour.
#[test]
fn a_pinned_list_is_cached_as_a_latest_read() {
    let ch = chain();
    let hub = hub_on("txs-cache", &ch);
    let at = identity_txs(&hub, &pid(1), "")["read"]["height"].clone();
    let cached = |path: &str| {
        let r = get(&hub, path);
        assert_eq!(r.status, 200, "{path}");
        r.headers.iter().find(|(k, _)| k == "Cache-Control").map(|(_, v)| v.clone())
    };
    let two = Some("public, max-age=2".to_string());
    assert_eq!(cached(&format!("/v1/identities/{}/txs?height={at}", h32(&pid(1)))), two);
    assert_eq!(cached(&format!("/v1/accounts/{}/txs?height={at}", h(&wallet(1)))), two);
    assert_eq!(cached(&format!("/v1/tx/{}?height={at}", h32(&ch.ids.given))), two);
    assert_eq!(cached(&format!("/v1/handles/tester_two?height={at}")), Some("public, max-age=3600".to_string()));
}

/// `GET /v1/tx/{id}` keeps its fields and gains `row`, the row the lists
/// give with no `via`; null for a transaction the pool holds.
#[test]
fn a_transactions_status_carries_its_row() {
    let ch = chain();
    let x = ch.ids;
    let hub = hub_on("txs-status", &ch);
    let st = ok(&hub, &format!("/v1/tx/{}", h32(&x.failed)));
    assert_eq!((st["data"]["status"].clone(), st["data"]["height"].clone()), (json!("failed"), json!(9)));
    let mut listed = row(&identity_txs(&hub, &pid(1), ""), &x.failed).clone();
    listed["via"] = json!([]);
    assert_eq!(st["data"]["row"], listed);
    // One answer, one encoding of the code: a number, as `GET /v1/ops`'.
    assert_eq!(st["data"]["row"]["opType"], st["data"]["opType"]);
    assert_eq!(st["data"]["row"]["opType"], json!(code::BALANCE_TRANSFER));
    let pooled = ok(&hub, &format!("/v1/tx/{}", h32(&[0x44; 32])));
    assert_eq!((pooled["data"]["status"].clone(), pooled["data"]["row"].clone()), (json!("pending"), J::Null));
}

/// A node's own identity routes (`/api/v1/chain/id/`, `identity_answer`
/// over its local hub) answer both lists and a transaction's row byte for
/// byte as API mode does, refusals included.
#[test]
fn a_nodes_own_routes_answer_the_lists_as_api_mode_does() {
    let ch = chain();
    let x = ch.ids;
    let api = hub_on("txs-node", &ch);
    let local = Hub::local();
    local.set_views(views_of(&state(), None));
    local.set_driver(driver(&ch.read, [0x44; 32]));
    keep(&local, &ch, &[8, 9, 10, 11]);
    let q = |k: &str, v: String| vec![(k.to_string(), v)];
    for (route, query, status) in [
        (format!("identities/{}/txs", h32(&pid(1))), vec![], 200),
        (format!("identities/{}/txs", h32(&pid(1))), q("limit", "2".into()), 200),
        (format!("identities/{}/txs", h32(&pid(1))), q("after", h32(&x.given)), 200),
        (format!("identities/{}/txs", h32(&pid(1))), q("at", "head".into()), 200),
        (format!("accounts/{}/txs", h(&wallet(3))), vec![], 200),
        (format!("accounts/{}/txs", h32(&pid(2))), vec![], 200),
        (format!("tx/{}", h32(&x.received)), vec![], 200),
        (format!("identities/{}/txs", h32(&pid(9))), vec![], 404),
        ("accounts/0x12/txs".to_string(), vec![], 400),
    ] {
        assert!(node_api::chain::id_route_open(&route), "{route}");
        let mine = crate::identity_answer(&local, "GET", &route, &query, b"");
        let req = Request { method: "GET".into(), path: format!("/v1/{route}"), query, ..Request::default() };
        let theirs = routes::handle(&api, &req, &limits());
        assert_eq!(mine.status, status, "{route}: {}", String::from_utf8_lossy(&mine.body));
        assert_eq!(mine.body, theirs.body, "{route}");
    }
}
