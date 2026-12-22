//! An account's transactions beyond its transfers (`by_signer`): which
//! accounts a row is listed under, the merged page with the transfers,
//! the reader's chain, pruning, a reopened index, and what the set costs
//! in memory. Then who an issue or a send names (extra.log's named rows):
//! listed, the same kept and rebuilt, and read again from the blocks'
//! bytes after damage, a torn tail or a release before extra.log.

use std::collections::{BTreeMap, BTreeSet};

use super::*;

pub(super) fn b32(n: u8) -> B32 {
    [n; 32]
}

/// An address word: a wallet's key ID.
pub(super) fn word(n: u8) -> B32 {
    let mut w = [0; 32];
    w[12..].fill(n);
    w
}

fn op_tx(position: u32, tx: u8, op_type: u16, principal: B32, key_id: B32) -> IndexTx {
    IndexTx {
        position,
        tx_id: b32(tx),
        op_type,
        principal,
        key_id,
        nonce_lane: 0,
        nonce: u64::from(position),
        max_fee: 7,
        transfer: None,
        result: Some(TxOutcome { code: 0, detail: 0, fee_paid: 3, ru_used: 100 }),
    }
}

fn transfer(position: u32, tx: u8, principal: B32, key_id: B32, to: B32) -> IndexTx {
    IndexTx {
        op_type: code::BALANCE_TRANSFER,
        transfer: Some(TransferBody { asset_id: b32(0xa5), amount: 5, recipient_kind: 2, recipient: to }),
        ..op_tx(position, tx, code::BALANCE_TRANSFER, principal, key_id)
    }
}

fn block(root: u8, parent: u8, height: u64, txs: Vec<IndexTx>) -> IndexBlock {
    IndexBlock {
        root: b32(root),
        parent: b32(parent),
        slot: height * 2,
        height,
        day: 20769,
        time_ms: 1_000 * height,
        proposer_key: b32(0x90),
        proposer_account: b32(0x91),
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

fn above(roots: &[u8]) -> BTreeSet<B32> {
    roots.iter().map(|r| b32(*r)).collect()
}

/// `(height, position)` of each row of a page, and whether more follow.
fn page(ix: &Index, a: &B32, chain: &dyn OnChain, cursor: Option<(u64, u32)>, limit: usize) -> (Vec<(u64, u32)>, bool) {
    let (rows, more) = ix.txs_page(a, chain, cursor, limit);
    (rows.iter().map(|at| (ix.block(&at.root).unwrap().height, at.position)).collect(), more)
}

/// An identity's operation is listed under the identity and under the
/// wallet that signed it; a session key's under the identity alone; an
/// address account's under its wallet; an IDENTITY_CREATE under the wallet
/// and the identity it made, unless it failed; a transfer an identity sent
/// under the wallet that signed it, beside `by_account`'s rows.
#[test]
fn each_transaction_is_listed_under_who_acted_and_who_signed() {
    let (id, wallet, session) = (b32(0xe1), word(0xa1), b32(0x5e));
    let claim = op_tx(0, 0x10, code::HANDLE_CLAIM, id, wallet);
    assert_eq!(signer_keys(&claim), vec![id, wallet]);
    let by_session = op_tx(1, 0x11, code::RATING_SET, id, session);
    assert_eq!(signer_keys(&by_session), vec![id], "a session key is no account");
    let claim_credits = op_tx(2, 0x12, code::PENDING_CLAIM, [0; 32], wallet);
    assert_eq!(signer_keys(&claim_credits), vec![wallet]);
    let create = op_tx(3, 0x13, code::IDENTITY_CREATE, [0; 32], wallet);
    let made = chain_tx::ids::object_id(&b32(0x13), 0, chain_tx::ids::kind::PRINCIPAL);
    assert_eq!(signer_keys(&create), vec![wallet, made]);
    let mut failed = create.clone();
    failed.result = Some(TxOutcome { code: 0x2103, detail: 2, fee_paid: 3, ru_used: 100 });
    assert_eq!(signer_keys(&failed), vec![wallet], "no identity was made");
    let mut rebuilt = create.clone();
    rebuilt.result = None;
    assert_eq!(signer_keys(&rebuilt), vec![wallet, made], "a rebuilt row, its result unknown");
    // A SHARED_CREATE: an identity's wallet signs it, and it makes a shared
    // account, listed under all three.
    let shared = op_tx(7, 0x18, code::SHARED_CREATE, id, wallet);
    let account = chain_tx::ids::object_id(&b32(0x18), 0, chain_tx::ids::kind::PRINCIPAL);
    assert_eq!(signer_keys(&shared), vec![id, wallet, account]);
    let mut refused = shared.clone();
    refused.result = Some(TxOutcome { code: 0x1002, detail: 0, fee_paid: 3, ru_used: 100 });
    assert_eq!(signer_keys(&refused), vec![id, wallet], "no account was made");
    // Transfers: by_account holds the sender and the recipient.
    assert!(signer_keys(&transfer(4, 0x14, [0; 32], wallet, word(0xb1))).is_empty(), "the wallet is the sender");
    assert_eq!(signer_keys(&transfer(5, 0x15, id, wallet, word(0xb1))), vec![wallet], "signed for an identity");
    assert!(signer_keys(&transfer(6, 0x16, id, wallet, wallet)).is_empty(), "the wallet is the recipient");

    let mut ix = Index::in_memory();
    ix.kept(block(1, 0, 1, vec![create, claim_credits])).unwrap();
    ix.kept(block(2, 1, 2, vec![claim, by_session, transfer(2, 0x17, id, wallet, word(0xb1))])).unwrap();
    let chain = above(&[1, 2]);
    assert_eq!(page(&ix, &id, &chain, None, 10), (vec![(2, 2), (2, 1), (2, 0)], false));
    assert_eq!(page(&ix, &wallet, &chain, None, 10), (vec![(2, 2), (2, 0), (1, 3), (1, 2)], false));
    assert_eq!(page(&ix, &made, &chain, None, 10), (vec![(1, 3)], false), "made by its IDENTITY_CREATE");
    assert_eq!(page(&ix, &word(0xb1), &chain, None, 10), (vec![(2, 2)], false), "the recipient, from by_account");
    assert_eq!(page(&ix, &session, &chain, None, 10), (vec![], false));
    // The shared account a SHARED_CREATE made finds it.
    ix.kept(block(3, 2, 3, vec![shared])).unwrap();
    let chain = above(&[1, 2, 3]);
    assert_eq!(page(&ix, &account, &chain, None, 10), (vec![(3, 7)], false));
    assert!(ix.knows_account(&account));
    assert_eq!(page(&ix, &id, &chain, None, 1), (vec![(3, 7)], true));
}

/// The page merges the account's transfers with its other transactions,
/// newest first by height then position, and pages from a cursor as
/// `transfers_page` does: strictly below it, a row past the page telling
/// whether more follow.
#[test]
fn a_page_merges_transfers_and_the_rest_from_its_cursor() {
    let (id, wallet) = (b32(0xe1), word(0xa1));
    let mut ix = Index::in_memory();
    for h in 1..=4u8 {
        ix.kept(block(
            h,
            h - 1,
            u64::from(h),
            vec![
                transfer(0, h, [0; 32], wallet, word(0xb1)),
                op_tx(1, h + 0x40, code::PROFILE_REPLACE, id, wallet),
                transfer(2, h + 0x80, [0; 32], word(0xb1), wallet),
            ],
        ))
        .unwrap();
    }
    let chain = above(&[1, 2, 3, 4]);
    let all: Vec<(u64, u32)> = (1..=4u64).rev().flat_map(|h| [(h, 2), (h, 1), (h, 0)]).collect();
    assert_eq!(page(&ix, &wallet, &chain, None, 100), (all.clone(), false));
    assert_eq!(page(&ix, &wallet, &chain, None, 4), (all[..4].to_vec(), true));
    assert_eq!(page(&ix, &wallet, &chain, Some((3, 1)), 3), (vec![(3, 0), (2, 2), (2, 1)], true));
    assert_eq!(page(&ix, &wallet, &chain, Some((1, 1)), 3), (vec![(1, 0)], false));
    assert_eq!(page(&ix, &wallet, &chain, Some((1, 0)), 3), (vec![], false));
    assert_eq!(page(&ix, &wallet, &chain, Some((2, 0)), 3).0, vec![(1, 2), (1, 1), (1, 0)]);
    // The identity's: its operations only.
    assert_eq!(page(&ix, &id, &chain, Some((4, 0)), 10).0, vec![(3, 1), (2, 1), (1, 1)]);
    // The transfers page is unchanged by the rest.
    assert_eq!(ix.transfers_page(&wallet, &chain, None, 100).0.len(), 8);
}

/// A place in both walks goes once. (A row the chain never makes, a
/// principal that is an address word, puts one transfer under the same
/// account in both maps.)
#[test]
fn a_place_in_both_walks_is_listed_once() {
    let w = word(0xa1);
    let mut ix = Index::in_memory();
    ix.kept(block(1, 0, 1, vec![transfer(0, 0x10, w, w, word(0xb1)), op_tx(1, 0x11, code::NONCE_SKIP, w, w)])).unwrap();
    assert_eq!(page(&ix, &w, &above(&[1]), None, 10), (vec![(1, 1), (1, 0)], false));
}

/// Only rows on the reader's chain: a block off it shows nothing, and the
/// rows it passes over don't fill the page short.
#[test]
fn a_page_holds_the_readers_chain_only() {
    let (id, wallet) = (b32(0xe1), word(0xa1));
    let mut ix = Index::in_memory();
    ix.kept(block(1, 0, 1, vec![op_tx(0, 0x10, code::HANDLE_CLAIM, id, wallet)])).unwrap();
    ix.kept(block(2, 1, 2, vec![op_tx(0, 0x11, code::PROFILE_REPLACE, id, wallet)])).unwrap();
    ix.kept(block(3, 1, 2, vec![op_tx(0, 0x12, code::PROFILE_REPLACE, id, wallet)])).unwrap();
    ix.kept(block(4, 2, 3, vec![op_tx(0, 0x13, code::RATING_SET, id, wallet)])).unwrap();
    let (rows, more) = ix.txs_page(&id, &above(&[1, 3]), None, 1);
    assert_eq!((rows, more), (vec![At { root: b32(3), position: 0 }], true));
    let (rows, _) = ix.txs_page(&id, &above(&[1, 2, 4]), None, 10);
    assert_eq!(rows.iter().map(|a| a.root).collect::<Vec<_>>(), vec![b32(4), b32(2), b32(1)]);
}

/// A transaction two blocks hold while a fork is open places on the
/// reader's chain: the page after it starts right below it there, not
/// below the off-chain place whose root sorts first. Off every chain it
/// reads, it places where the index first holds it.
#[test]
fn a_cursor_places_on_the_readers_chain() {
    let (id, wallet) = (b32(0xe1), word(0xa1));
    let mut ix = Index::in_memory();
    ix.kept(block(1, 0, 1, vec![op_tx(0, 0x10, code::HANDLE_CLAIM, id, wallet)])).unwrap();
    ix.kept(block(2, 1, 2, vec![op_tx(0, 0x20, code::PROFILE_REPLACE, id, wallet)])).unwrap();
    ix.kept(block(3, 1, 2, vec![op_tx(0, 0x12, code::PROFILE_REPLACE, id, wallet)])).unwrap();
    let txs = vec![op_tx(0, 0x13, code::RATING_SET, id, wallet), op_tx(1, 0x20, code::PROFILE_REPLACE, id, wallet)];
    ix.kept(block(4, 3, 3, txs)).unwrap();
    let chain = above(&[1, 3, 4]);
    assert_eq!(page(&ix, &id, &chain, None, 1), (vec![(3, 1)], true));
    assert_eq!(ix.place_of(&b32(0x20)), Some((2, 0)), "the first place the index holds");
    let cursor = ix.place_on(&b32(0x20), &chain);
    assert_eq!(cursor, Some((3, 1)));
    assert_eq!(page(&ix, &id, &chain, cursor, 10), (vec![(3, 0), (2, 0), (1, 0)], false));
    assert_eq!(ix.place_on(&b32(0x20), &above(&[1, 3])), Some((2, 0)));
    assert_eq!(ix.place_on(&b32(0x99), &chain), None);
}

/// A pruned block's rows leave the set, as they leave `by_account`; a
/// final block's stay.
#[test]
fn a_pruned_blocks_rows_leave_the_set() {
    let (id, wallet) = (b32(0xe1), word(0xa1));
    let mut ix = Index::in_memory();
    ix.kept(block(1, 0, 1, vec![op_tx(0, 0x10, code::HANDLE_CLAIM, id, wallet)])).unwrap();
    ix.kept(block(2, 1, 2, vec![op_tx(0, 0x11, code::PROFILE_REPLACE, id, wallet)])).unwrap();
    ix.kept(block(3, 1, 2, vec![op_tx(0, 0x12, code::IDENTITY_CREATE, [0; 32], wallet)])).unwrap();
    assert_eq!(ix.by_signer.len(), 2 + 2 + 2);
    ix.finalized(&[b32(1), b32(2)], &[b32(3)]).unwrap();
    assert_eq!(ix.by_signer.len(), 4, "block 3's two rows left");
    let none = BTreeSet::new();
    assert_eq!(page(&ix, &wallet, &none, None, 10), (vec![(2, 0), (1, 0)], false), "final: every reader's");
    let made = chain_tx::ids::object_id(&b32(0x12), 0, chain_tx::ids::kind::PRINCIPAL);
    assert!(!ix.knows_account(&made));
}

/// An account known only by its operations is known to the index, and a
/// search's range read finds it, an address by its 20 bytes too.
#[test]
fn an_account_known_by_its_operations_is_found() {
    let (id, wallet) = (b32(0xe1), word(0xa1));
    let mut ix = Index::in_memory();
    ix.kept(block(1, 0, 1, vec![op_tx(0, 0x10, code::HANDLE_CLAIM, id, wallet)])).unwrap();
    assert!(ix.knows_account(&id) && ix.knows_account(&wallet));
    assert!(!ix.knows_account(&b32(0xe2)));
    let mut hi = b32(0xe1);
    hi[1] = 0xff;
    assert_eq!(ix.accounts_in(&[0xe1; 32], &b32(0xff), 10), vec![id]);
    assert_eq!(ix.accounts_in(&[0; 32], &hi, 10), vec![wallet, id]);
    assert_eq!(ix.accounts_in(&[0; 32], &hi, 1), vec![wallet], "at most `most`");
}

/// The set is rebuilt from the rows as an index opens: nothing of it is
/// in the files.
#[test]
fn a_reopened_index_lists_the_same() {
    let dir = std::env::temp_dir().join(format!("6529-index-signer-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (id, wallet) = (b32(0xe1), word(0xa1));
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        ix.kept(block(1, 0, 1, vec![op_tx(0, 0x10, code::HANDLE_CLAIM, id, wallet)])).unwrap();
        ix.kept(block(2, 1, 2, vec![op_tx(0, 0x11, code::IDENTITY_CREATE, [0; 32], wallet)])).unwrap();
        ix.kept(block(3, 1, 2, vec![op_tx(0, 0x12, code::PROFILE_REPLACE, id, wallet)])).unwrap();
        ix.finalized(&[b32(1), b32(2)], &[b32(3)]).unwrap();
    }
    let (ix, _) = Index::open(&dir).unwrap();
    assert_eq!(page(&ix, &wallet, &BTreeSet::new(), None, 10), (vec![(2, 0), (1, 0)], false));
    assert_eq!(page(&ix, &id, &BTreeSet::new(), None, 10), (vec![(1, 0)], false));
    assert_eq!(ix.by_signer.len(), 4, "the claim's two, the create's two");
    let _ = std::fs::remove_dir_all(&dir);
}

/// This process's resident memory in bytes, from Linux's /proc; `None`
/// elsewhere.
fn resident() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * 4096)
}

/// What the set costs: the resident memory a copy of it takes, for an
/// index of 250,000 identity operations, each under its identity and its
/// wallet (500,000 entries), against the whole index's growth for them.
/// Run by hand on Linux, alone, as the figure is the process's:
/// `cargo test -p chain-node --lib by_signer_memory -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, run by hand on Linux"]
fn by_signer_memory() {
    const BLOCKS: u32 = 2_500;
    const PER_BLOCK: u32 = 100;
    let n = u64::from(BLOCKS * PER_BLOCK);
    let blocks: Vec<IndexBlock> = (0..BLOCKS)
        .map(|b| {
            let mut root = [0x5a; 32];
            root[..4].copy_from_slice(&b.to_be_bytes());
            let txs = (0..PER_BLOCK)
                .map(|p| {
                    let i = b * PER_BLOCK + p;
                    let mut t = op_tx(p, 0, code::RATING_SET, [0xe1; 32], [0; 32]);
                    t.tx_id[..4].copy_from_slice(&i.to_be_bytes());
                    t.principal[..4].copy_from_slice(&i.to_be_bytes());
                    t.key_id = word(0xa1);
                    t.key_id[28..].copy_from_slice(&i.to_be_bytes());
                    t
                })
                .collect();
            IndexBlock { root, ..block(0, 0, u64::from(b) + 1, txs) }
        })
        .collect();
    let Some(before) = resident() else {
        println!("by_signer_memory: no /proc here, nothing measured");
        return;
    };
    let mut ix = Index::in_memory();
    for b in blocks {
        ix.kept(b).unwrap();
    }
    let grown = resident().unwrap_or(before).saturating_sub(before);
    assert_eq!(ix.by_signer.len() as u64, 2 * n);
    let at = resident().unwrap_or(0);
    let copy = ix.by_signer.clone();
    let set = resident().unwrap_or(at).saturating_sub(at);
    assert_eq!(copy.len(), ix.by_signer.len());
    // The same entries inserted in the order the index inserts them, as
    // they are, and with each block root interned as a u32 (a table of the
    // roots beside the set): what interning would save.
    let mut held: Vec<&IndexBlock> = ix.blocks.values().collect();
    held.sort_by_key(|b| b.height);
    let rows: Vec<(B32, u64, u32, B32)> = held
        .iter()
        .flat_map(|b| {
            b.txs.iter().flat_map(move |t| signer_keys(t).into_iter().map(move |k| (k, b.height, t.position, b.root)))
        })
        .collect();
    let a0 = resident().unwrap_or(0);
    let mut plain: BTreeSet<(B32, u64, u32, B32)> = BTreeSet::new();
    for r in &rows {
        plain.insert(*r);
    }
    let a1 = resident().unwrap_or(a0);
    let (mut index_of, mut roots): (BTreeMap<B32, u32>, Vec<B32>) = (BTreeMap::new(), Vec::new());
    let mut interned: BTreeSet<(B32, u64, u32, u32)> = BTreeSet::new();
    for (k, h, p, root) in &rows {
        let i = *index_of.entry(*root).or_insert_with(|| {
            roots.push(*root);
            u32::try_from(roots.len() - 1).unwrap_or(u32::MAX)
        });
        interned.insert((*k, *h, *p, i));
    }
    let a2 = resident().unwrap_or(a1);
    let (as_is, small) = (a1.saturating_sub(a0), a2.saturating_sub(a1));
    assert_eq!((plain.len(), interned.len()), (copy.len(), copy.len()));
    println!(
        "by_signer_memory: {n} transactions, {} entries; the set {set} B ({} B a transaction, {} B an entry); \
         the index's maps grew {grown} B for them ({} B a transaction); built entry by entry, the set {as_is} B \
         ({} B a transaction), with roots interned {small} B ({} B a transaction, {} roots)",
        copy.len(),
        set / n,
        set / (2 * n),
        grown / n,
        as_is / n,
        small / n,
        roots.len(),
    );
}

// ---------------------------------------- who an issue or a send names

/// The wallet that signs these tests' transactions.
const SEED: &[u8] = b"index recipients";

fn signing_word() -> B32 {
    chain_tx::testing::Wallet::from_seed(SEED).key_id()
}

/// `op`'s signed bytes, as a block's TXS item holds them: signed by the
/// test wallet for `principal`, its nonce the position.
fn tx_bytes(position: u32, op: &Op, principal: B32) -> Vec<u8> {
    let w = chain_tx::testing::Wallet::from_seed(SEED);
    let header = chain_tx::header::TxHeader {
        rule_version: 12,
        principal,
        key_type: 1,
        key_id: w.key_id(),
        nonce: u64::from(position),
        not_before: 1_000,
        expires_at: 61_000,
        fee_mode: 3,
        max_fee: 7,
        max_work: 100_000,
        ..chain_tx::header::TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: [0x4e; 32],
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: Vec::new(),
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![w.entry(&id)];
    tx.encode().unwrap()
}

/// A block body of `ops`, each signed for its principal, in order.
fn body_of(ops: &[(Op, B32)]) -> BlockBody {
    let items = ops.iter().zip(0u32..).map(|((op, p), i)| tx_bytes(i, op, *p)).collect();
    BlockBody { sections: vec![chain_block::codec::Section { id: SEC_TXS, items }] }
}

/// A block of `ops` as a rebuild reads it from its bytes
/// (`IndexBlock::from_body`): its rows, and the accounts its bodies name.
pub(super) fn read_block(root: u8, parent: u8, height: u64, ops: &[(Op, B32)]) -> IndexBlock {
    let info = crate::store::BlockInfo { root: b32(root), parent: b32(parent), slot: height * 2, height, day: 20769 };
    IndexBlock::from_body(&info, &body_of(ops), 1_000 * height)
}

fn nft_mint(to: &[B32]) -> Op {
    use chain_tx::nft_ops as no;
    Op::NftMint(no::NftMint {
        work_id: b32(0xc3),
        class_index: 1,
        mints: to.iter().map(|r| no::MintEntry { recipient_kind: 2, recipient: *r, quantity: 1 }).collect(),
        ..no::NftMint::default()
    })
}

pub(super) fn nft_send(to: B32) -> Op {
    use chain_tx::nft_ops as no;
    Op::NftTransfer(no::NftTransfer {
        work_id: b32(0xc3),
        class_index: 1,
        quantity: 1,
        recipient_kind: 2,
        recipient: to,
        ..no::NftTransfer::default()
    })
}

fn asset_mint(to: B32) -> Op {
    Op::AssetMint(chain_tx::asset_ops::AssetMint { asset_id: b32(0xa7), amount: 5, recipient_kind: 2, recipient: to })
}

fn claim() -> Op {
    Op::ReceiptAccept(chain_tx::nft_ops::ReceiptAccept { receipt_id: b32(0xd1), fee: 0 })
}

pub(super) fn tempdir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("6529-index-named-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// Each position's named accounts.
fn named(x: &extra::BlockExtra) -> Vec<(u32, Vec<B32>)> {
    x.txs.iter().filter(|t| !t.named.is_empty()).map(|t| (t.position, t.named.clone())).collect()
}

/// An issue of an asset or of units, and a send of units, name who
/// receives them (`extra::named_of`), each once in the body's order and
/// never the zero word, so the transaction is listed under each beside who
/// acted and signed: a send to a wallet that never signed (its units wait
/// in a receipt) too, and the minting wallet issuing to itself once. A
/// claim names nobody: its signer is who the units reach.
#[test]
fn an_issue_and_a_send_are_listed_under_who_they_name() {
    use super::extra::named_of;
    let (id, signer) = (b32(0xe1), signing_word());
    let (r1, r2, fresh) = (word(0xb1), word(0xb2), word(0xb9));
    assert_eq!(named_of(&nft_mint(&[r1, r2, r1, [0; 32]])), vec![r1, r2], "each once, in the body's order");
    assert_eq!(named_of(&nft_send(fresh)), vec![fresh]);
    assert_eq!(named_of(&asset_mint(r2)), vec![r2]);
    assert!(named_of(&nft_send([0; 32])).is_empty() && named_of(&asset_mint([0; 32])).is_empty());
    assert!(named_of(&claim()).is_empty());
    for c in [code::ASSET_MINT, code::NFT_MINT, code::NFT_TRANSFER] {
        assert!(extra::NAMED_OPS.contains(&c), "0x{c:04X}");
    }
    let ops = [
        (nft_mint(&[r1, r2, r1]), id),
        (nft_send(fresh), [0; 32]),
        (asset_mint(r2), id),
        (claim(), [0; 32]),
        (nft_mint(&[signer]), id),
    ];
    let b = read_block(1, 0, 1, &ops);
    assert_eq!(named(&b.extra), vec![(0, vec![r1, r2]), (1, vec![fresh]), (2, vec![r2]), (4, vec![signer])]);
    let mut ix = Index::in_memory();
    ix.kept(b).unwrap();
    let chain = above(&[1]);
    assert_eq!(page(&ix, &r1, &chain, None, 10), (vec![(1, 0)], false));
    assert_eq!(page(&ix, &r2, &chain, None, 10), (vec![(1, 2), (1, 0)], false));
    assert_eq!(page(&ix, &fresh, &chain, None, 10), (vec![(1, 1)], false));
    assert_eq!(page(&ix, &signer, &chain, None, 10), (vec![(1, 4), (1, 3), (1, 2), (1, 1), (1, 0)], false));
    assert!(ix.knows_account(&fresh));
    // the mint's identity, signer and two; the send's signer and one; the
    // asset's identity, signer and one; the claim's signer; the mint to
    // itself under its identity and signer once
    assert_eq!(ix.by_signer.len(), 4 + 2 + 3 + 1 + 2);
}

/// A rating names the identity it rates, RATING_SET's and a proxy's
/// PTDH_RATE's alike (`extra::named_of`), so the rated identity's list
/// holds the ratings it received beside its rater's list holding those it
/// gave. A wave's rating names nobody, nor does a zero target.
#[test]
fn a_rating_is_listed_under_the_identity_it_rates() {
    use super::extra::named_of;
    use chain_tx::ops::{RatingSet, TARGET_PRINCIPAL, TARGET_WAVE};
    let (rater, proxy, rated) = (b32(0xe1), b32(0xe3), b32(0xe2));
    let rate = |target_kind: u8, target: B32| RatingSet {
        matter: 1,
        target_kind,
        target,
        category: b32(0xc1),
        category_name: "rep".into(),
        value: 5,
        prior_version: 0,
    };
    let given = Op::RatingSet(rate(TARGET_PRINCIPAL, rated));
    let by_proxy =
        Op::PtdhRate(chain_tx::ptdh_ops::PtdhRate { rating: rate(TARGET_PRINCIPAL, rated), grant_id: b32(0x9a) });
    let wave = Op::RatingSet(rate(TARGET_WAVE, b32(0x77)));
    assert_eq!(named_of(&given), vec![rated]);
    assert_eq!(named_of(&by_proxy), vec![rated]);
    assert!(named_of(&wave).is_empty(), "a wave is no account");
    assert!(named_of(&Op::RatingSet(rate(TARGET_PRINCIPAL, [0; 32]))).is_empty());
    for c in [code::RATING_SET, code::PTDH_RATE] {
        assert!(extra::NAMED_OPS.contains(&c), "0x{c:04X}");
    }
    let b = read_block(1, 0, 1, &[(given, rater), (wave, rater), (by_proxy, proxy)]);
    assert_eq!(named(&b.extra), vec![(0, vec![rated]), (2, vec![rated])]);
    let mut ix = Index::in_memory();
    ix.kept(b).unwrap();
    let chain = above(&[1]);
    assert_eq!(page(&ix, &rated, &chain, None, 10), (vec![(1, 2), (1, 0)], false), "the two it received");
    assert_eq!(page(&ix, &rater, &chain, None, 10), (vec![(1, 1), (1, 0)], false), "the two it gave");
    assert_eq!(page(&ix, &proxy, &chain, None, 10), (vec![(1, 2)], false));
}

/// A kept block names what a rebuilt one does: execution's rows
/// (`BlockExtra::kept`) and the bytes' alone (`BlockExtra::from_body`,
/// `IndexBlock::from_body`) name the same accounts for each operation,
/// the line's IDENTITY_JOIN with the NFT's and the created assets', and a
/// rebuild over the old record keeps the bytes' names
/// (`BlockExtra::rebuilt`). The two indexes list the same pages.
#[test]
fn a_kept_block_and_a_rebuilt_one_name_the_same() {
    let (id, r1, r2, joining) = (b32(0xe1), word(0xb1), word(0xb2), [0xd1; 20]);
    let ops = [
        (nft_mint(&[r1, r2]), id),
        (nft_send(r1), [0; 32]),
        (asset_mint(r2), id),
        (Op::IdentityJoin(chain_tx::ops::IdentityJoin { wallet: joining }), id),
    ];
    let rebuilt = read_block(1, 0, 1, &ops);
    let base = chain_state::State::new();
    let prepared = chain_state::Overlay::new(&base).prepare().unwrap();
    let kept = extra::BlockExtra::kept(&body_of(&ops), &rebuilt.txs, &prepared);
    let want = vec![(0, vec![r1, r2]), (1, vec![r1]), (2, vec![r2]), (3, vec![word(0xd1)])];
    assert_eq!(named(&kept), want);
    assert_eq!(named(&rebuilt.extra), want);
    assert_eq!(named(&extra::BlockExtra::rebuilt(&rebuilt.extra, kept.clone())), want);
    let live = IndexBlock { extra: kept.into(), ..rebuilt.clone() };
    let (mut a, mut b) = (Index::in_memory(), Index::in_memory());
    a.kept(live).unwrap();
    b.kept(rebuilt).unwrap();
    let chain = above(&[1]);
    for who in [id, signing_word(), r1, r2, word(0xd1)] {
        assert_eq!(page(&a, &who, &chain, None, 10), page(&b, &who, &chain, None, 10));
    }
    assert_eq!(a.by_signer, b.by_signer);
}

/// A pruned block's named rows go with it.
#[test]
fn a_pruned_blocks_named_rows_leave_the_set() {
    let id = b32(0xe1);
    let (r1, r2) = (word(0xb1), word(0xb2));
    let mut ix = Index::in_memory();
    ix.kept(read_block(1, 0, 1, &[(nft_mint(&[r1]), id)])).unwrap();
    ix.kept(read_block(2, 1, 2, &[(nft_mint(&[r2]), id)])).unwrap();
    ix.kept(read_block(3, 1, 2, &[(nft_send(r2), [0; 32])])).unwrap();
    ix.finalized(&[b32(1), b32(2)], &[b32(3)]).unwrap();
    let none = BTreeSet::new();
    assert_eq!(page(&ix, &r2, &none, None, 10), (vec![(2, 0)], false), "block 3's send left");
    assert_eq!(page(&ix, &r1, &none, None, 10), (vec![(1, 0)], false));
    assert_eq!(ix.by_signer.len(), 3 + 3, "two mints, each under the identity, the wallet and its recipient");
}

/// The named rows survive a restart through extra.log. Damage in a
/// record never fails the open: the log is written again without it, its
/// copy kept, and the block is noted (`Index::named_missing`) until the
/// accounts its bodies name are set again from its bytes
/// (`Index::refill_named`), only where its rows name none, at a position
/// of an operation that names them, and written, so the next open reads
/// them. A second damage keeps the first's copy (`extra.log.damaged.1`).
#[test]
fn damage_in_extra_log_is_filled_again_from_the_bytes() {
    let dir = tempdir("damage");
    let (id, r1, r2) = (b32(0xe1), word(0xb1), word(0xb2));
    let first = [(nft_mint(&[r1, r2]), id)];
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        ix.kept(read_block(1, 0, 1, &first)).unwrap();
        ix.kept(read_block(2, 1, 2, &[(asset_mint(r2), id)])).unwrap();
        ix.finalized(&[b32(1), b32(2)], &[]).unwrap();
    }
    let none = BTreeSet::new();
    let path = dir.join(disk::EXTRA);
    {
        let (ix, opened) = Index::open(&dir).unwrap();
        assert!(!opened.extra_damaged && ix.named_missing().is_empty());
        assert_eq!(page(&ix, &r2, &none, None, 10), (vec![(2, 0), (1, 0)], false));
    }
    let mut bad = std::fs::read(&path).unwrap();
    bad[8] ^= 0xff;
    std::fs::write(&path, &bad).unwrap();
    let (mut ix, opened) = Index::open(&dir).expect("damage in extra.log never fails the open");
    assert!(opened.extra_damaged && opened.extra_rewritten);
    assert_eq!(std::fs::read(dir.join("extra.log.damaged")).unwrap(), bad, "the damaged log kept");
    assert_eq!(ix.named_missing(), vec![b32(1)]);
    assert_eq!(page(&ix, &r1, &none, None, 10), (vec![], false), "missing until read again");
    assert_eq!(page(&ix, &r2, &none, None, 10), (vec![(2, 0)], false));
    let mut from_bytes = extra::BlockExtra::from_body(&body_of(&first));
    from_bytes.txs.push(extra::TxExtra { position: 5, named: vec![word(0xb7)], ..extra::TxExtra::default() });
    assert_eq!(ix.refill_named(&b32(1), &from_bytes).unwrap(), 1);
    assert!(ix.named_missing().is_empty());
    assert_eq!(page(&ix, &r1, &none, None, 10), (vec![(1, 0)], false));
    assert_eq!(page(&ix, &r2, &none, None, 10), (vec![(2, 0), (1, 0)], false));
    assert!(!ix.knows_account(&word(0xb7)), "no transaction at position 5");
    let other = extra::BlockExtra::from_body(&body_of(&[(nft_mint(&[word(0xb8)]), id)]));
    assert_eq!(ix.refill_named(&b32(1), &other).unwrap(), 0, "it names some already");
    assert_eq!(ix.refill_named(&b32(9), &other).unwrap(), 0, "a block it doesn't hold");
    assert!(!ix.knows_account(&word(0xb8)));
    drop(ix);
    let (ix, opened) = Index::open(&dir).unwrap();
    assert!(!opened.extra_damaged && ix.named_missing().is_empty(), "the refill was written");
    assert_eq!(page(&ix, &r1, &none, None, 10), (vec![(1, 0)], false));
    drop(ix);
    let mut again = std::fs::read(&path).unwrap();
    again[8] ^= 0xff;
    std::fs::write(&path, &again).unwrap();
    let (_, opened) = Index::open(&dir).unwrap();
    assert!(opened.extra_damaged);
    assert_eq!(std::fs::read(dir.join("extra.log.damaged")).unwrap(), bad, "the first damage's copy kept");
    assert_eq!(std::fs::read(dir.join("extra.log.damaged.1")).unwrap(), again);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A batch's outputs come back from the bytes as the accounts a body names
/// do (rule version 18): a block with no extra record lists its batch under
/// the signer alone, and `refill_named` sets the outputs and lists the
/// batch under each recipient, the sender's place once. A row that has its
/// outputs is left as it is.
#[test]
fn a_batchs_outputs_are_filled_again_from_the_bytes() {
    use chain_tx::batch::{BatchOutput, BatchTransfer};
    assert!(extra::NAMED_OPS.contains(&code::BATCH_TRANSFER));
    let (r1, r2) = (word(0xb1), word(0xb2));
    let outputs = vec![BatchOutput { to: [0xb1; 20], amount: 5 }, BatchOutput { to: [0xb2; 20], amount: 6 }];
    let ops = [(Op::BatchTransfer(BatchTransfer { asset_id: b32(0xa7), outputs }), [0; 32])];
    let mut b = read_block(1, 0, 1, &ops);
    let from_bytes = extra::BlockExtra::clone(&b.extra);
    let to: Vec<(B32, u128)> = from_bytes.tx(0).and_then(|t| t.outputs.as_deref()).unwrap().to.clone();
    assert_eq!(to, vec![(r1, 5), (r2, 6)], "each output from the bytes, with its amount");
    b.extra = extra::Extra::default();
    let mut ix = Index::in_memory();
    ix.kept(b).unwrap();
    let chain = above(&[1]);
    assert_eq!(page(&ix, &r1, &chain, None, 10), (vec![], false), "missing until read again");
    assert_eq!(page(&ix, &signing_word(), &chain, None, 10), (vec![(1, 0)], false), "the signer's row");
    assert_eq!(ix.refill_named(&b32(1), &from_bytes).unwrap(), 1);
    for r in [r1, r2, signing_word()] {
        assert_eq!(page(&ix, &r, &chain, None, 10), (vec![(1, 0)], false));
        assert_eq!(ix.transfers_of(&r, &chain).len(), 1);
    }
    assert_eq!(ix.refill_named(&b32(1), &from_bytes).unwrap(), 0, "its outputs are there already");
}

/// A crash during an append to extra.log tears its last record: open cuts
/// it away and notes its block, whose bytes give its named rows back.
#[test]
fn a_torn_extra_record_is_read_again() {
    let dir = tempdir("torn");
    let (id, r1, r2) = (b32(0xe1), word(0xb1), word(0xb2));
    let second = [(nft_send(r2), [0; 32])];
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        ix.kept(read_block(1, 0, 1, &[(nft_mint(&[r1]), id)])).unwrap();
        ix.kept(read_block(2, 1, 2, &second)).unwrap();
    }
    let path = dir.join(disk::EXTRA);
    let len = std::fs::metadata(&path).unwrap().len();
    std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(len - 5).unwrap();
    let (mut ix, opened) = Index::open(&dir).unwrap();
    assert!(!opened.extra_damaged, "a torn tail is a crash's, not damage");
    assert_eq!(opened.cut.iter().filter(|(log, _)| *log == disk::EXTRA).count(), 1);
    assert_eq!(ix.named_missing(), vec![b32(2)]);
    let chain = above(&[1, 2]);
    assert_eq!(page(&ix, &r2, &chain, None, 10), (vec![], false));
    assert_eq!(ix.refill_named(&b32(2), &extra::BlockExtra::from_body(&body_of(&second))).unwrap(), 1);
    assert_eq!(page(&ix, &r2, &chain, None, 10), (vec![(2, 0)], false));
    assert_eq!(page(&ix, &r1, &chain, None, 10), (vec![(1, 0)], false));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A test store holding each `(root, ops)` as a block's bytes.
pub(super) fn store_with(blocks: &[(u8, &[(Op, B32)])]) -> crate::store::mem::MemStore {
    use crate::store::{BlockRecord, Store};
    use chain_block::testing::{genesis, sched, Body, Chain as TestChain};
    let s = sched(vec![]);
    let c = TestChain::anchored(s.clone(), genesis(&s));
    let mut st = crate::store::mem::MemStore::new();
    for (root, ops) in blocks {
        let mut blk = c.build(1, Body::default()).block;
        blk.body = body_of(ops);
        let rec =
            BlockRecord { root: b32(*root), parent: b32(0), slot: 1, height: 1, day: 1, beside: Default::default() };
        st.put_block(&rec, &blk.encode()).unwrap();
    }
    st
}

/// What the store's blocks give back (`rebuild::refill_named`): an index
/// whose extra.log is gone (a release before it) notes each block with an
/// operation that names accounts, and the store's bytes set them again; a
/// block whose operations name nobody gets its record all the same, so it
/// isn't read at the next open; a block the store doesn't hold is counted
/// and tried again then; and a pruned block isn't noted any more. The
/// records are synced once, after the last.
#[test]
fn the_store_fills_what_extra_log_lost() {
    let dir = tempdir("store");
    let (id, r1, r2) = (b32(0xe1), word(0xb1), word(0xb2));
    let ops1 = [(nft_mint(&[r1, r2]), id), (asset_mint(r2), id), (nft_send(r1), [0; 32])];
    let ops3 = [(nft_send([0; 32]), [0; 32])];
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        ix.kept(read_block(1, 0, 1, &ops1)).unwrap();
        ix.kept(read_block(2, 1, 2, &[(nft_send(r1), [0; 32])])).unwrap();
        ix.kept(read_block(3, 2, 3, &ops3)).unwrap();
        ix.kept(read_block(4, 3, 4, &[(nft_send(r2), [0; 32])])).unwrap();
        ix.finalized(&[b32(1), b32(2), b32(3)], &[]).unwrap();
    }
    std::fs::remove_file(dir.join(disk::EXTRA)).unwrap();
    let st = store_with(&[(1, &ops1[..]), (3, &ops3[..])]);
    let (mut ix, opened) = Index::open(&dir).unwrap();
    assert!(!opened.extra_damaged);
    assert_eq!(ix.named_missing(), vec![b32(1), b32(2), b32(3), b32(4)]);
    ix.finalized(&[], &[b32(4)]).unwrap();
    assert_eq!(ix.named_missing(), vec![b32(1), b32(2), b32(3)], "a pruned block's go with it");
    let done = rebuild::refill_named(&mut ix, &st).unwrap();
    // block 1's three transactions set, block 3's none, block 2 not held
    assert_eq!(done, rebuild::Refilled { blocks: 2, txs: 3, skipped: 1 });
    assert_eq!(ix.files.as_ref().unwrap().extra_syncs, 1, "one sync for both records");
    assert_eq!(ix.named_missing(), vec![b32(2)], "a block the store doesn't hold keeps none");
    let none = BTreeSet::new();
    assert_eq!(page(&ix, &r1, &none, None, 10), (vec![(1, 2), (1, 0)], false));
    assert_eq!(page(&ix, &r2, &none, None, 10), (vec![(1, 1), (1, 0)], false));
    drop(ix);
    let (mut ix, _) = Index::open(&dir).unwrap();
    assert_eq!(ix.named_missing(), vec![b32(2)], "blocks 1 and 3 have their records");
    assert_eq!(page(&ix, &r2, &none, None, 10), (vec![(1, 1), (1, 0)], false));
    // nothing read again, nothing written: no sync
    assert_eq!(rebuild::refill_named(&mut ix, &st).unwrap(), rebuild::Refilled { blocks: 0, txs: 0, skipped: 1 });
    assert_eq!(ix.files.as_ref().unwrap().extra_syncs, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// What the open says of extra.log (`rebuild::refill_after_open`), in
/// order, each a warning but a refill that left nothing for the next open:
/// a torn tail cut, then how many blocks it reads again, before it does,
/// then what it did; damage the same way; nothing when the log lost
/// nothing; and a refill the store can't serve, with what it left.
#[test]
fn the_open_says_what_extra_log_lost_and_what_the_refill_did() {
    use rebuild::{OpenSaid, Refilled};
    let dir = tempdir("said");
    let (id, r1, r2) = (b32(0xe1), word(0xb1), word(0xb2));
    let ops1 = [(nft_mint(&[r1]), id)];
    let ops2 = [(nft_send(r2), [0; 32]), (asset_mint(r1), id)];
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        ix.kept(read_block(1, 0, 1, &ops1)).unwrap();
        ix.kept(read_block(2, 1, 2, &ops2)).unwrap();
        ix.finalized(&[b32(1), b32(2)], &[]).unwrap();
    }
    let st = store_with(&[(1, &ops1[..]), (2, &ops2[..])]);
    let open = |st: &crate::store::mem::MemStore| {
        let (mut ix, opened) = Index::open(&dir).unwrap();
        let mut said = Vec::new();
        let done = rebuild::refill_after_open(&mut ix, st, &opened, |x| said.push(x)).unwrap();
        (ix, said, done)
    };
    let (ix, said, done) = open(&st);
    assert_eq!((said, done), (vec![], Refilled::default()), "nothing lost, nothing said");
    drop(ix);
    // a torn tail: block 2's record, the last, cut
    let path = dir.join(disk::EXTRA);
    let len = std::fs::metadata(&path).unwrap().len();
    std::fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(len - 5).unwrap();
    let (ix, said, done) = open(&st);
    let cut = match said.first() {
        Some(OpenSaid::ExtraCut { bytes }) => *bytes,
        x => panic!("{x:?}"),
    };
    let read = Refilled { blocks: 1, txs: 2, skipped: 0 };
    assert_eq!(
        said,
        vec![OpenSaid::ExtraCut { bytes: cut }, OpenSaid::Refilling { blocks: 1 }, OpenSaid::Refilled(read)]
    );
    assert_eq!(done, read);
    assert!(cut > 0 && cut < len);
    assert_eq!(said.iter().map(OpenSaid::warns).collect::<Vec<_>>(), [true, true, false]);
    assert!(said[0].words().contains(&format!("cut a torn last record of {cut} bytes from extra.log")));
    assert!(said[1].words().contains("named in 1 block that extra.log has no record of"));
    assert_eq!(
        said[2].words(),
        "the chain's index read again from the store the accounts named in 1 block: 2 transactions set"
    );
    assert!(ix.named_missing().is_empty());
    assert_eq!(page(&ix, &r2, &BTreeSet::new(), None, 10), (vec![(2, 0)], false));
    drop(ix);
    // damage in block 1's record, the first
    let mut bad = std::fs::read(&path).unwrap();
    bad[8] ^= 0xff;
    std::fs::write(&path, &bad).unwrap();
    let (ix, said, _) = open(&st);
    let read = Refilled { blocks: 1, txs: 1, skipped: 0 };
    assert_eq!(said, vec![OpenSaid::ExtraDamaged, OpenSaid::Refilling { blocks: 1 }, OpenSaid::Refilled(read)]);
    assert!(said[0].words().starts_with("the chain's index had a damaged record in extra.log;"));
    assert!(said[0].warns());
    assert!(ix.named_missing().is_empty());
    drop(ix);
    // extra.log gone and a store holding neither block: both left for the
    // next open, which the last line says, as a warning
    std::fs::remove_file(&path).unwrap();
    let (ix, said, done) = open(&crate::store::mem::MemStore::new());
    let left = Refilled { blocks: 0, txs: 0, skipped: 2 };
    assert_eq!((said.clone(), done), (vec![OpenSaid::Refilling { blocks: 2 }, OpenSaid::Refilled(left)], left));
    assert!(said[1].warns());
    assert_eq!(
        said[1].words(),
        "the chain's index couldn't read 2 blocks from the store, which it tries again at the next open"
    );
    assert_eq!(ix.named_missing(), vec![b32(1), b32(2)]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `n` Extra records of no block the index holds, framed as extra.log
/// holds them: enough at EXTRA_COMPACT_AT for open to compact the log.
pub(super) fn orphan_frames(n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..n {
        let x = extra::BlockExtra { fee_payers_known: true, ..extra::BlockExtra::default() };
        let orphan = codec::Record::Extra { root: [0x80 + i as u8; 32], extra: x };
        out.extend(disk::frame_for_test(&codec::encode(&orphan)));
    }
    out
}

/// An open that compacts extra.log while it notes a block with no record
/// (a release with extra.log and no refill kept it, and enough records of
/// no block pile up) writes that block no record: its refill's, appended
/// after, is the one the next open reads. With the store holding the
/// block, its named rows are listed from then on; with a store that
/// doesn't, the block is noted again at the next open.
#[test]
fn compaction_leaves_a_noted_block_to_its_refill() {
    let (id, r1) = (b32(0xe1), word(0xb1));
    let ops = [(nft_mint(&[r1]), id)];
    let held = store_with(&[(1, &ops[..])]);
    let (lost, none) = (crate::store::mem::MemStore::new(), BTreeSet::new());
    for (name, st, listed) in [("noted-held", &held, true), ("noted-lost", &lost, false)] {
        let dir = tempdir(name);
        {
            let (mut ix, _) = Index::open(&dir).unwrap();
            ix.kept(read_block(1, 0, 1, &ops)).unwrap();
            ix.finalized(&[b32(1)], &[]).unwrap();
        }
        std::fs::write(dir.join(disk::EXTRA), orphan_frames(disk::EXTRA_COMPACT_AT)).unwrap();
        let (mut ix, opened) = Index::open(&dir).unwrap();
        assert!(opened.extra_compacted, "{name}");
        assert_eq!(ix.named_missing(), vec![b32(1)], "{name}");
        let done = rebuild::refill_named(&mut ix, st).unwrap();
        assert_eq!(done.blocks, u64::from(listed), "{name}");
        drop(ix);
        let (ix, _) = Index::open(&dir).unwrap();
        if listed {
            assert!(ix.named_missing().is_empty(), "{name}: the refill's record read");
            assert_eq!(page(&ix, &r1, &none, None, 10), (vec![(1, 0)], false), "{name}");
        } else {
            assert_eq!(ix.named_missing(), vec![b32(1)], "{name}: noted again");
            assert_eq!(page(&ix, &r1, &none, None, 10), (vec![], false), "{name}");
        }
        drop(ix);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Compaction keeps the record a refill wrote for a block whose
/// transactions name nobody, an empty one: the next open doesn't note the
/// block again.
#[test]
fn compaction_keeps_a_refilled_blocks_record() {
    let dir = tempdir("compact");
    let ops = [(nft_send([0; 32]), [0; 32])];
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        ix.kept(read_block(1, 0, 1, &ops)).unwrap();
        ix.finalized(&[b32(1)], &[]).unwrap();
    }
    let st = store_with(&[(1, &ops[..])]);
    let (mut ix, _) = Index::open(&dir).unwrap();
    assert_eq!(ix.named_missing(), vec![b32(1)], "it names nobody, so it has no record");
    assert_eq!(rebuild::refill_named(&mut ix, &st).unwrap(), rebuild::Refilled { blocks: 1, txs: 0, skipped: 0 });
    drop(ix);
    // enough records of no block to compact the log
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(dir.join(disk::EXTRA)).unwrap();
        f.write_all(&orphan_frames(disk::EXTRA_COMPACT_AT)).unwrap();
    }
    let (ix, opened) = Index::open(&dir).unwrap();
    assert!(opened.extra_compacted);
    assert!(ix.named_missing().is_empty(), "its empty record read");
    drop(ix);
    let (ix, _) = Index::open(&dir).unwrap();
    assert!(ix.named_missing().is_empty(), "and kept through the compaction");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A rating of identity `target`, REP.
pub(super) fn rating(target: B32) -> Op {
    Op::RatingSet(chain_tx::ops::RatingSet {
        matter: 1,
        target_kind: chain_tx::ops::TARGET_PRINCIPAL,
        target,
        category: b32(0xc1),
        category_name: "rep".into(),
        value: 5,
        prior_version: 0,
    })
}

/// Where a rated identity's list is whole from
/// (`Index::ratings_received_from`), as open finds it in ratings.log: an
/// index this release wrote from its first block has no gap, before and
/// after a reopen, and nor does one whose log is cut at a torn record past
/// the blocks; one a release before it kept (no ratings.log) is whole
/// above its highest block with a rating, whatever it kept above that
/// without one, and a block kept since and a reopen leave it there; a
/// block with a rating kept again without its record (a release before
/// it, run again) moves it past that block.
#[test]
fn a_rated_identitys_list_is_whole_above_what_an_earlier_release_kept() {
    let (rater, rated) = (b32(0xe1), b32(0xe2));
    let rates = [(rating(rated), rater)];
    let other = [(nft_send(word(0xb1)), [0; 32])];
    let fresh = tempdir("rated-fresh");
    {
        let (mut ix, _) = Index::open(&fresh).unwrap();
        assert_eq!(ix.ratings_received_from(), None);
        ix.kept(read_block(1, 0, 1, &rates)).unwrap();
        ix.kept(read_block(2, 1, 2, &other)).unwrap();
        assert_eq!(ix.ratings_received_from(), None);
    }
    let (ix, opened) = Index::open(&fresh).unwrap();
    assert_eq!((ix.ratings_received_from(), opened.cut), (None, vec![]), "this release's from its first block");
    drop(ix);
    // A torn record: block 1 reads as kept without one, and the log is cut.
    let log = fresh.join(disk::RATINGS);
    let len = std::fs::metadata(&log).unwrap().len();
    std::fs::OpenOptions::new().write(true).open(&log).unwrap().set_len(len - 1).unwrap();
    let (ix, opened) = Index::open(&fresh).unwrap();
    assert_eq!((ix.ratings_received_from(), opened.cut), (Some(2), vec![(disk::RATINGS, len - 1)]));
    assert_eq!(std::fs::metadata(&log).unwrap().len(), 0);
    drop(ix);
    let _ = std::fs::remove_dir_all(&fresh);

    let old = tempdir("rated-old");
    {
        let (mut ix, _) = Index::open(&old).unwrap();
        ix.kept(read_block(1, 0, 1, &rates)).unwrap();
        ix.kept(read_block(2, 1, 2, &rates)).unwrap();
        ix.kept(read_block(3, 2, 3, &other)).unwrap();
        ix.finalized(&[b32(1), b32(2), b32(3)], &[]).unwrap();
    }
    // A release before ratings named their targets wrote no ratings.log.
    std::fs::remove_file(old.join(disk::RATINGS)).unwrap();
    {
        let (mut ix, _) = Index::open(&old).unwrap();
        assert_eq!(ix.ratings_received_from(), Some(3), "above its last block with a rating");
        ix.kept(read_block(4, 3, 4, &rates)).unwrap();
        assert_eq!(ix.ratings_received_from(), Some(3));
    }
    let (ix, _) = Index::open(&old).unwrap();
    assert_eq!(ix.ratings_received_from(), Some(3), "a reopen leaves it");
    drop(ix);
    // That release runs again and keeps block 5: no record of it.
    let records = std::fs::read(old.join(disk::RATINGS)).unwrap();
    {
        let (mut ix, _) = Index::open(&old).unwrap();
        ix.kept(read_block(5, 4, 5, &rates)).unwrap();
    }
    std::fs::write(old.join(disk::RATINGS), &records).unwrap();
    let (ix, _) = Index::open(&old).unwrap();
    assert_eq!(ix.ratings_received_from(), Some(6), "past the block it kept");
    drop(ix);
    let _ = std::fs::remove_dir_all(&old);
}

/// Blocks with a rating that the store fills again (their extra.log
/// records lost, by a release before ratings named their targets) name the
/// rated identity as this release reads the bytes, and are recorded in
/// ratings.log after extra.log's records, one sync of each log for all:
/// the gap closes at once, and the next open finds none.
#[test]
fn a_block_the_store_fills_again_lists_the_ratings_it_holds() {
    let dir = tempdir("rated-refill");
    let (rater, rated) = (b32(0xe1), b32(0xe2));
    let rates = [(rating(rated), rater)];
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        ix.kept(read_block(1, 0, 1, &rates)).unwrap();
        ix.kept(read_block(2, 1, 2, &rates)).unwrap();
    }
    std::fs::remove_file(dir.join(disk::EXTRA)).unwrap();
    std::fs::remove_file(dir.join(disk::RATINGS)).unwrap();
    let st = store_with(&[(1, &rates[..]), (2, &rates[..])]);
    let (mut ix, _) = Index::open(&dir).unwrap();
    assert_eq!((ix.named_missing(), ix.ratings_received_from()), (vec![b32(1), b32(2)], Some(3)));
    assert_eq!(rebuild::refill_named(&mut ix, &st).unwrap(), rebuild::Refilled { blocks: 2, txs: 2, skipped: 0 });
    let files = ix.files.as_ref().unwrap();
    assert_eq!((files.extra_syncs, files.rated_syncs), (1, 1), "one sync of each log for both blocks");
    assert_eq!(ix.ratings_received_from(), None, "at once");
    drop(ix);
    let (ix, _) = Index::open(&dir).unwrap();
    assert_eq!(ix.ratings_received_from(), None);
    assert_eq!(page(&ix, &rated, &above(&[1, 2]), None, 10), (vec![(2, 0), (1, 0)], false));
    drop(ix);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A block with a rating whose extra.log record was lost has its
/// targets unnamed, whatever ratings.log says: its height counts until the
/// store fills it again. A refill the store can't serve leaves it; one it
/// serves clears it at once.
#[test]
fn a_rating_block_that_lost_its_extra_record_counts_until_it_is_filled() {
    let dir = tempdir("rated-lost");
    let (rater, rated) = (b32(0xe1), b32(0xe2));
    let rates = [(rating(rated), rater)];
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        ix.kept(read_block(1, 0, 1, &rates)).unwrap();
    }
    std::fs::remove_file(dir.join(disk::EXTRA)).unwrap();
    let (mut ix, _) = Index::open(&dir).unwrap();
    assert_eq!(disk::read_rated(&dir.join(disk::RATINGS)).unwrap().0, BTreeSet::from([b32(1)]), "recorded");
    assert_eq!((ix.named_missing(), ix.ratings_received_from()), (vec![b32(1)], Some(2)), "its names are gone");
    let done = rebuild::refill_named(&mut ix, &store_with(&[])).unwrap();
    assert_eq!((done.skipped, ix.ratings_received_from()), (1, Some(2)), "the store couldn't fill it");
    rebuild::refill_named(&mut ix, &store_with(&[(1, &rates[..])])).unwrap();
    assert_eq!(ix.ratings_received_from(), None, "filled");
    assert_eq!(page(&ix, &rated, &above(&[1]), None, 10), (vec![(1, 0)], false));
    drop(ix);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A block's ratings.log record goes down only after its block's own
/// record: a crash right before that leaves no record of a block the index
/// doesn't hold, which a release before it could keep again with its
/// targets unnamed.
#[test]
fn a_ratings_record_goes_down_after_its_blocks_record() {
    let dir = tempdir("rated-order");
    let rates = [(rating(b32(0xe2)), b32(0xe1))];
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        ix.files.as_mut().unwrap().crash_before_block = true;
        assert!(ix.kept(read_block(1, 0, 1, &rates)).is_err());
    }
    let (ix, _) = Index::open(&dir).unwrap();
    assert!(ix.block(&b32(1)).is_none(), "its record never went down");
    assert_eq!(disk::read_rated(&dir.join(disk::RATINGS)).unwrap().0, BTreeSet::new(), "nor its ratings.log record");
    drop(ix);
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        ix.kept(read_block(1, 0, 1, &rates)).unwrap();
    }
    let recorded = disk::read_rated(&dir.join(disk::RATINGS)).unwrap().0;
    assert_eq!(recorded, BTreeSet::from([b32(1)]), "kept whole, it has one");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A rebuild of a folder a release before ratings named their targets
/// left (no ratings.log) names every rating's target from the blocks'
/// bytes and records each block: no gap, before and after a reopen.
#[test]
fn a_rebuilt_index_lacks_no_rating_received() {
    use crate::store::{BlockRecord, Store};
    use chain_block::frame::Beside;
    use chain_block::testing::{genesis, sched, Body, Chain as TestChain};
    use chain_state::state::Diff;
    let (rater, rated) = (b32(0xe1), b32(0xe2));
    let rates = [(rating(rated), rater)];
    let s = sched(vec![]);
    let g = genesis(&s);
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    let mut st = crate::store::mem::MemStore::new();
    let day = |slot: u64| u32::try_from(s.cycle_day(slot).unwrap()).unwrap();
    let rec = |root: B32, parent: B32, slot: u64| BlockRecord {
        root,
        parent,
        slot,
        height: slot,
        day: day(slot),
        beside: Beside::default(),
    };
    st.put_block(&rec(g.root, [0; 32], 0), b"anchor").unwrap();
    st.commit_finalized(&g.root, 0, &Diff::default()).unwrap();
    let mut parent = g.root;
    for slot in 1..=2 {
        let b = c.build(slot, Body::default());
        c.apply(&b);
        let mut blk = b.block.clone();
        blk.body = body_of(&rates);
        st.put_block(&rec(b.root(), parent, slot), &blk.encode()).unwrap();
        st.commit_finalized(&b.root(), slot, &Diff::default()).unwrap();
        parent = b.root();
    }
    let dir = tempdir("rated-rebuild").join("index");
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        ix.kept(read_block(1, 0, 1, &rates)).unwrap();
    }
    std::fs::remove_file(dir.join(disk::RATINGS)).unwrap();
    assert_eq!(Index::open(&dir).unwrap().0.ratings_received_from(), Some(2), "the folder before");
    let (ix, done) = rebuild::rebuild(&st, &s, Some(&dir), None, 7).unwrap();
    assert_eq!((done.blocks, ix.ratings_received_from()), (2, None));
    let none = BTreeSet::new();
    assert_eq!(page(&ix, &rated, &none, None, 10).0.len(), 2, "both ratings, under the identity rated");
    drop(ix);
    let (ix, _) = Index::open(&dir).unwrap();
    assert_eq!(ix.ratings_received_from(), None, "and after a reopen");
    drop(ix);
    let _ = std::fs::remove_dir_all(dir.parent().unwrap());
}
